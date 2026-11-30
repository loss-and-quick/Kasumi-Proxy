use std::collections::HashMap;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use tonic::transport::{Channel, Endpoint};

use super::DEFAULT_HEALTH_MAX_AGE;
use super::client::{GroupControl, GroupControlError, NativeGroupState, NativeMemberHealth};
use super::xray_api::{
    GetBalancerInfoRequest, GetOutboundStatusRequest, ObservatoryServiceClient,
    OverrideBalancerTargetRequest, RoutingServiceClient,
};

pub struct XrayClient {
    port: u16,
    request_timeout: Duration,
    health_max_age: Duration,
}

impl XrayClient {
    pub fn new(port: u16) -> Self {
        Self::with_health_max_age(port, DEFAULT_HEALTH_MAX_AGE)
    }

    pub fn with_health_max_age(port: u16, health_max_age: Duration) -> Self {
        Self {
            port,
            request_timeout: Duration::from_secs(2),
            health_max_age,
        }
    }

    #[cfg(test)]
    pub fn with_timeout(port: u16, timeout: Duration) -> Self {
        Self {
            port,
            request_timeout: timeout,
            health_max_age: DEFAULT_HEALTH_MAX_AGE,
        }
    }

    fn endpoint(&self) -> Result<Endpoint, GroupControlError> {
        let uri = format!("http://127.0.0.1:{}", self.port);
        let ep = Endpoint::from_shared(uri)
            .map_err(|_| GroupControlError::ConnectionFailed("invalid control endpoint".into()))?
            .timeout(self.request_timeout)
            .connect_timeout(self.request_timeout);
        Ok(ep)
    }

    async fn connect(&self) -> Result<Channel, GroupControlError> {
        let endpoint = self.endpoint()?;
        endpoint
            .connect()
            .await
            .map_err(|_| GroupControlError::ConnectionFailed("control endpoint unreachable".into()))
    }
}

fn map_tonic_status(status: tonic::Status) -> GroupControlError {
    match status.code() {
        tonic::Code::DeadlineExceeded => {
            GroupControlError::Timeout("control request timed out".into())
        }
        tonic::Code::Unavailable => {
            GroupControlError::ConnectionFailed("control endpoint unreachable".into())
        }
        tonic::Code::NotFound => GroupControlError::NotFound("control target not found".into()),
        code => GroupControlError::Grpc(format!("gRPC status {code:?}")),
    }
}

#[async_trait]
impl GroupControl for XrayClient {
    async fn wait_ready(&self, timeout: Duration) -> Result<(), GroupControlError> {
        let start = std::time::Instant::now();
        let poll_interval = Duration::from_millis(50);
        let mut unexpected_responses = 0u32;

        loop {
            if let Ok(channel) = self.connect().await {
                let mut client = RoutingServiceClient::new(channel);
                // Try a lightweight query to ensure the service is accepting RPCs
                let req = tonic::Request::new(GetBalancerInfoRequest { tag: String::new() });
                match client.get_balancer_info(req).await {
                    Ok(_) => return Ok(()),
                    Err(status) => {
                        // Xray's RoutingService reports missing balancer tags as plain
                        // Unknown errors rather than typed gRPC statuses.
                        let is_xray_routing_service = matches!(
                            status.code(),
                            tonic::Code::NotFound | tonic::Code::InvalidArgument
                        ) || (status.code() == tonic::Code::Unknown
                            && (status.message().contains("balancer tag not specified")
                                || status.message().contains("cannot find tag")));
                        if is_xray_routing_service {
                            return Ok(());
                        }
                        if !matches!(
                            status.code(),
                            tonic::Code::Unavailable | tonic::Code::DeadlineExceeded
                        ) {
                            unexpected_responses += 1;
                            if unexpected_responses >= 3 {
                                return Err(map_tonic_status(status));
                            }
                        } else {
                            unexpected_responses = 0;
                        }
                    }
                }
            } else {
                unexpected_responses = 0;
            }

            if start.elapsed() >= timeout {
                return Err(GroupControlError::Timeout(
                    "xray gRPC control service did not become ready".to_string(),
                ));
            }
            tokio::time::sleep(poll_interval).await;
        }
    }

    async fn select_member(
        &self,
        group_tag: &str,
        member_tag: &str,
    ) -> Result<(), GroupControlError> {
        let channel = self.connect().await?;
        let mut client = RoutingServiceClient::new(channel);
        let req = tonic::Request::new(OverrideBalancerTargetRequest {
            balancer_tag: group_tag.to_string(),
            target: member_tag.to_string(),
        });

        client
            .override_balancer_target(req)
            .await
            .map_err(map_tonic_status)?;

        Ok(())
    }

    async fn read_group_state(
        &self,
        group_tag: &str,
    ) -> Result<NativeGroupState, GroupControlError> {
        let channel = self.connect().await?;
        let mut client = RoutingServiceClient::new(channel);
        let req = tonic::Request::new(GetBalancerInfoRequest {
            tag: group_tag.to_string(),
        });

        let resp = client
            .get_balancer_info(req)
            .await
            .map_err(map_tonic_status)?
            .into_inner();

        let principle_target = resp
            .balancer
            .as_ref()
            .and_then(|b| b.principle_target.as_ref())
            .and_then(|target| match target.tag.as_slice() {
                [tag] if !tag.is_empty() => Some(tag.clone()),
                _ => None,
            });
        let effective = resp
            .balancer
            .and_then(|b| b.r#override)
            .map(|o| o.target)
            .filter(|t| !t.is_empty())
            .or(principle_target);

        Ok(NativeGroupState {
            effective_member_tag: effective,
        })
    }

    async fn read_health(&self) -> Result<HashMap<String, NativeMemberHealth>, GroupControlError> {
        let channel = self.connect().await?;
        let mut client = ObservatoryServiceClient::new(channel);
        let req = tonic::Request::new(GetOutboundStatusRequest {});

        let resp = client
            .get_outbound_status(req)
            .await
            .map_err(map_tonic_status)?
            .into_inner();

        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        let max_age_secs = i64::try_from(self.health_max_age.as_secs()).unwrap_or(i64::MAX);

        let mut out = HashMap::new();
        if let Some(status_res) = resp.status {
            for item in status_res.status {
                let tag = item.outbound_tag;
                let probe_ts = item.last_try_time.max(item.last_seen_time);
                let (alive, delay_ms, last_error) =
                    if probe_ts <= 0 || now_secs.saturating_sub(probe_ts) > max_age_secs {
                        (None, None, None)
                    } else if item.alive {
                        if item.last_seen_time <= 0
                            || now_secs.saturating_sub(item.last_seen_time) > max_age_secs
                        {
                            (None, None, None)
                        } else {
                            let delay_ms = (item.delay >= 0).then_some(item.delay as u64);
                            let last_error = (!item.last_error_reason.is_empty())
                                .then_some(item.last_error_reason);
                            (Some(true), delay_ms, last_error)
                        }
                    } else if item.last_try_time <= 0
                        || now_secs.saturating_sub(item.last_try_time) > max_age_secs
                    {
                        (None, None, None)
                    } else {
                        let delay_ms = (item.delay >= 0).then_some(item.delay as u64);
                        let last_error =
                            (!item.last_error_reason.is_empty()).then_some(item.last_error_reason);
                        (Some(false), delay_ms, last_error)
                    };
                out.insert(
                    tag,
                    NativeMemberHealth {
                        alive,
                        delay_ms,
                        last_error,
                    },
                );
            }
        }

        Ok(out)
    }
}
