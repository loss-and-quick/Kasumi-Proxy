use std::collections::HashMap;
use std::time::Duration;

use async_trait::async_trait;
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use serde::Deserialize;

use super::DEFAULT_HEALTH_MAX_AGE;
use super::client::{GroupControl, GroupControlError, NativeGroupState, NativeMemberHealth};

/// AsciiSet for URL path segments: encodes reserved characters such as `:` and `/`,
/// while keeping RFC 3986 unreserved characters (`-`, `_`, `.`, `~`) unescaped.
const PATH_SEGMENT: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');

pub struct SingboxClient {
    port: u16,
    secret: String,
    http: reqwest::Client,
    request_timeout: Duration,
    health_max_age: Duration,
}

impl SingboxClient {
    pub fn new(port: u16, secret: String) -> Self {
        Self::with_health_max_age(port, secret, DEFAULT_HEALTH_MAX_AGE)
    }

    pub fn with_health_max_age(port: u16, secret: String, health_max_age: Duration) -> Self {
        let http = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(3))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self {
            port,
            secret,
            http,
            request_timeout: Duration::from_secs(2),
            health_max_age,
        }
    }

    #[cfg(test)]
    pub fn with_timeout(port: u16, secret: String, timeout: Duration) -> Self {
        let http = reqwest::Client::builder()
            .no_proxy()
            .timeout(timeout)
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self {
            port,
            secret,
            http,
            request_timeout: timeout,
            health_max_age: DEFAULT_HEALTH_MAX_AGE,
        }
    }

    fn base_url(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    fn auth_header(&self) -> String {
        format!("Bearer {}", self.secret)
    }
}

fn map_reqwest_error(e: reqwest::Error) -> GroupControlError {
    if e.is_timeout() {
        GroupControlError::Timeout("control request timed out".into())
    } else if e.is_connect() {
        GroupControlError::ConnectionFailed("control endpoint unreachable".into())
    } else if e.is_decode() || e.is_body() {
        GroupControlError::ConnectionFailed("control response read failed".into())
    } else {
        GroupControlError::ConnectionFailed("control transport error".into())
    }
}

#[derive(Debug, Deserialize)]
struct SingboxProxyItem {
    #[allow(dead_code)]
    pub name: String,
    #[allow(dead_code)]
    #[serde(rename = "type")]
    pub proxy_type: String,
    #[serde(default)]
    pub now: Option<String>,
    #[serde(default)]
    pub history: Vec<SingboxHistoryEntry>,
}

#[derive(Debug, Deserialize)]
struct SingboxHistoryEntry {
    #[serde(default)]
    pub time: Option<String>,
    #[serde(default)]
    pub delay: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct SingboxProxiesResponse {
    pub proxies: HashMap<String, SingboxProxyItem>,
}

#[async_trait]
impl GroupControl for SingboxClient {
    async fn wait_ready(&self, timeout: Duration) -> Result<(), GroupControlError> {
        let start = std::time::Instant::now();
        let poll_interval = Duration::from_millis(50);
        let url = format!("{}/proxies", self.base_url());
        let mut unexpected_responses = 0u32;

        loop {
            let res = self
                .http
                .get(&url)
                .header(reqwest::header::AUTHORIZATION, self.auth_header())
                .timeout(Duration::from_millis(500))
                .send()
                .await;

            match res {
                Ok(resp) => {
                    let status = resp.status();
                    if status.is_success() {
                        if let Ok(bytes) = resp.bytes().await
                            && serde_json::from_slice::<SingboxProxiesResponse>(&bytes).is_ok()
                        {
                            return Ok(());
                        }
                        unexpected_responses += 1;
                        if unexpected_responses >= 3 {
                            return Err(GroupControlError::InvalidResponse(
                                "unexpected control API payload".into(),
                            ));
                        }
                    } else {
                        unexpected_responses += 1;
                        if unexpected_responses >= 3 {
                            let code = status.as_u16();
                            let reason = status.canonical_reason().unwrap_or("error").to_string();
                            return Err(GroupControlError::Http(code, reason));
                        }
                    }
                }
                Err(_) => {
                    unexpected_responses = 0;
                }
            }

            if start.elapsed() >= timeout {
                return Err(GroupControlError::Timeout(
                    "sing-box clash API did not become ready".to_string(),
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
        let encoded_tag = utf8_percent_encode(group_tag, PATH_SEGMENT).to_string();
        let url = format!("{}/proxies/{}", self.base_url(), encoded_tag);
        let body = serde_json::json!({ "name": member_tag });

        let body_bytes = serde_json::to_vec(&body).map_err(|_| {
            GroupControlError::InvalidResponse("failed to serialize request body".into())
        })?;

        let resp = self
            .http
            .put(&url)
            .header(reqwest::header::AUTHORIZATION, self.auth_header())
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .timeout(self.request_timeout)
            .body(body_bytes)
            .send()
            .await
            .map_err(map_reqwest_error)?;

        let status = resp.status();
        if status.is_success() {
            Ok(())
        } else {
            let code = status.as_u16();
            let reason = status.canonical_reason().unwrap_or("error").to_string();
            Err(GroupControlError::Http(code, reason))
        }
    }

    async fn read_group_state(
        &self,
        group_tag: &str,
    ) -> Result<NativeGroupState, GroupControlError> {
        let encoded_tag = utf8_percent_encode(group_tag, PATH_SEGMENT).to_string();
        let url = format!("{}/proxies/{}", self.base_url(), encoded_tag);

        let resp = self
            .http
            .get(&url)
            .header(reqwest::header::AUTHORIZATION, self.auth_header())
            .timeout(self.request_timeout)
            .send()
            .await
            .map_err(map_reqwest_error)?;

        let status = resp.status();
        if !status.is_success() {
            let code = status.as_u16();
            let reason = status.canonical_reason().unwrap_or("error").to_string();
            return Err(GroupControlError::Http(code, reason));
        }

        let bytes = resp.bytes().await.map_err(map_reqwest_error)?;

        let item: SingboxProxyItem = serde_json::from_slice(&bytes).map_err(|_| {
            GroupControlError::InvalidResponse("failed to parse proxy item JSON".into())
        })?;

        Ok(NativeGroupState {
            effective_member_tag: item.now,
        })
    }

    async fn read_health(&self) -> Result<HashMap<String, NativeMemberHealth>, GroupControlError> {
        let url = format!("{}/proxies", self.base_url());

        let resp = self
            .http
            .get(&url)
            .header(reqwest::header::AUTHORIZATION, self.auth_header())
            .timeout(self.request_timeout)
            .send()
            .await
            .map_err(map_reqwest_error)?;

        let status = resp.status();
        if !status.is_success() {
            let code = status.as_u16();
            let reason = status.canonical_reason().unwrap_or("error").to_string();
            return Err(GroupControlError::Http(code, reason));
        }

        let bytes = resp.bytes().await.map_err(map_reqwest_error)?;

        let parsed: SingboxProxiesResponse = serde_json::from_slice(&bytes).map_err(|_| {
            GroupControlError::InvalidResponse("failed to parse proxies JSON".into())
        })?;

        let now = chrono::Utc::now();
        let max_age = chrono::Duration::from_std(self.health_max_age)
            .unwrap_or_else(|_| chrono::Duration::seconds(600));

        let mut out = HashMap::new();
        for (tag, item) in parsed.proxies {
            // sing-box history has past delay tests. The latest entry is at the end.
            let latest = item.history.last();
            let fresh = latest
                .and_then(|h| h.time.as_deref())
                .and_then(|t| chrono::DateTime::parse_from_rfc3339(t).ok())
                .is_some_and(|ts| {
                    now.signed_duration_since(ts.with_timezone(&chrono::Utc)) <= max_age
                });
            let delay_ms = if fresh {
                latest.and_then(|h| h.delay)
            } else {
                None
            };
            let alive = delay_ms.map(|_| true);
            out.insert(
                tag,
                NativeMemberHealth {
                    alive,
                    delay_ms,
                    last_error: None,
                },
            );
        }

        Ok(out)
    }
}
