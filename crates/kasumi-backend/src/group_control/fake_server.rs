use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use percent_encoding::percent_decode_str;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{Notify, oneshot};
use tonic::{Request, Response, Status};

use super::xray_api::xray::app::router::command::{
    AddRuleRequest, AddRuleResponse, BalancerMsg, GetBalancerInfoRequest, GetBalancerInfoResponse,
    ListRuleRequest, ListRuleResponse, OverrideBalancerTargetRequest,
    OverrideBalancerTargetResponse, OverrideInfo, PrincipleTargetInfo, RemoveRuleRequest,
    RemoveRuleResponse, RoutingContext, SubscribeRoutingStatsRequest, TestRouteRequest,
};
use super::xray_api::xray::core::app::observatory::command::{
    GetOutboundStatusRequest, GetOutboundStatusResponse,
};
use super::xray_api::xray::core::app::observatory::{ObservationResult, OutboundStatus};
use super::xray_api::{
    ObservatoryService, ObservatoryServiceServer, RoutingService, RoutingServiceServer,
};

/// State of the fake sing-box clash API.
#[derive(Debug, Clone, Default)]
pub struct FakeSingboxState {
    pub selected: HashMap<String, String>,
    pub delays: HashMap<String, u64>,
    pub delay_times: HashMap<String, String>,
    pub failed_delays: HashSet<String>,
    pub force_error: bool,
    pub fail_group_get: bool,
}

/// Fake sing-box Clash API HTTP server for time-independent testing.
pub struct FakeSingboxServer {
    pub port: u16,
    pub secret: String,
    pub state: Arc<Mutex<FakeSingboxState>>,
    pub requests: Arc<Mutex<Vec<String>>>,
    shutdown_tx: Option<oneshot::Sender<()>>,
}

impl Drop for FakeSingboxServer {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

impl FakeSingboxServer {
    pub async fn start(secret: String) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        Self::with_listener(listener, port, secret).await
    }

    pub async fn start_at(port: u16, secret: String) -> Self {
        let listener = TcpListener::bind(format!("127.0.0.1:{port}"))
            .await
            .unwrap();
        Self::with_listener(listener, port, secret).await
    }

    async fn with_listener(listener: TcpListener, port: u16, secret: String) -> Self {
        let state = Arc::new(Mutex::new(FakeSingboxState::default()));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let (shutdown_tx, mut shutdown_rx) = oneshot::channel();

        let state_clone = state.clone();
        let requests_clone = requests.clone();
        let expected_secret = secret.clone();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => break,
                    accept_res = listener.accept() => {
                        let Ok((mut sock, _)) = accept_res else { break };
                        let state = state_clone.clone();
                        let requests = requests_clone.clone();
                        let secret = expected_secret.clone();

                        tokio::spawn(async move {
                            let mut buf = [0u8; 4096];
                            let mut raw = Vec::new();
                            while !raw.windows(4).any(|w| w == b"\r\n\r\n") {
                                match sock.read(&mut buf).await {
                                    Ok(0) | Err(_) => return,
                                    Ok(n) => raw.extend_from_slice(&buf[..n]),
                                }
                            }
                            let text = String::from_utf8_lossy(&raw).into_owned();
                            requests.lock().unwrap().push(text.clone());

                            let mut lines = text.lines();
                            let req_line = lines.next().unwrap_or_default();
                            let mut parts = req_line.split_whitespace();
                            let method = parts.next().unwrap_or_default();
                            let path = parts.next().unwrap_or_default();

                            let mut has_auth = false;
                            let expected_auth = format!("Bearer {secret}");
                            for line in lines {
                                if line.to_ascii_lowercase().starts_with("authorization:") {
                                    let val = line["authorization:".len()..].trim();
                                    if val == expected_auth {
                                        has_auth = true;
                                    }
                                }
                            }

                            if !has_auth {
                                let resp = "HTTP/1.1 401 Unauthorized\r\ncontent-length: 0\r\nconnection: close\r\n\r\n";
                                let _ = sock.write_all(resp.as_bytes()).await;
                                return;
                            }

                            if state.lock().unwrap().force_error {
                                let resp = "HTTP/1.1 500 Internal Server Error\r\ncontent-length: 0\r\nconnection: close\r\n\r\n";
                                let _ = sock.write_all(resp.as_bytes()).await;
                                return;
                            }

                            if method == "PUT" && path.starts_with("/proxies/") {
                                let raw_tag = &path["/proxies/".len()..];
                                let group_tag = percent_decode_str(raw_tag).decode_utf8_lossy().to_string();

                                // Read body if content-length given
                                let mut body_str = String::new();
                                if let Some(idx) = text.find("\r\n\r\n") {
                                    body_str = text[idx + 4..].to_string();
                                }
                                if let Ok(val) =
                                    serde_json::from_str::<serde_json::Value>(&body_str)
                                    && let Some(target) = val.get("name").and_then(|v| v.as_str())
                                {
                                    state
                                        .lock()
                                        .unwrap()
                                        .selected
                                        .insert(group_tag, target.to_string());
                                }
                                let resp = "HTTP/1.1 204 No Content\r\ncontent-length: 0\r\nconnection: close\r\n\r\n";
                                let _ = sock.write_all(resp.as_bytes()).await;
                            } else if method == "GET" && path.starts_with("/proxies/") {
                                if state.lock().unwrap().fail_group_get {
                                    let resp = "HTTP/1.1 500 Internal Server Error\r\ncontent-length: 0\r\nconnection: close\r\n\r\n";
                                    let _ = sock.write_all(resp.as_bytes()).await;
                                    return;
                                }
                                let raw_tag = &path["/proxies/".len()..];
                                let group_tag = percent_decode_str(raw_tag).decode_utf8_lossy().to_string();

                                let now = state.lock().unwrap().selected.get(&group_tag).cloned();
                                let body = serde_json::json!({
                                    "name": group_tag,
                                    "type": "Selector",
                                    "now": now,
                                    "history": []
                                });
                                let body_bytes = serde_json::to_vec(&body).unwrap();
                                let resp_head = format!(
                                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                                    body_bytes.len()
                                );
                                let _ = sock.write_all(resp_head.as_bytes()).await;
                                let _ = sock.write_all(&body_bytes).await;
                            } else if method == "GET" && path == "/proxies" {
                                let s = state.lock().unwrap().clone();
                                let mut proxies_map = serde_json::Map::new();
                                for (grp, target) in &s.selected {
                                    proxies_map.insert(grp.clone(), serde_json::json!({
                                        "name": grp,
                                        "type": "Selector",
                                        "now": target,
                                        "history": []
                                    }));
                                }
                                let now_rfc3339 = chrono::Utc::now().to_rfc3339();
                                for (tag, delay) in &s.delays {
                                    let time = s
                                        .delay_times
                                        .get(tag)
                                        .cloned()
                                        .unwrap_or_else(|| now_rfc3339.clone());
                                    proxies_map.insert(tag.clone(), serde_json::json!({
                                        "name": tag,
                                        "type": "Shadowsocks",
                                        "history": [ { "time": time, "delay": delay } ]
                                    }));
                                }
                                for tag in &s.failed_delays {
                                    let time = s
                                        .delay_times
                                        .get(tag)
                                        .cloned()
                                        .unwrap_or_else(|| now_rfc3339.clone());
                                    proxies_map.insert(tag.clone(), serde_json::json!({
                                        "name": tag,
                                        "type": "Shadowsocks",
                                        "history": [ { "time": time, "delay": null } ]
                                    }));
                                }
                                let body = serde_json::json!({ "proxies": proxies_map });
                                let body_bytes = serde_json::to_vec(&body).unwrap();
                                let resp_head = format!(
                                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                                    body_bytes.len()
                                );
                                let _ = sock.write_all(resp_head.as_bytes()).await;
                                let _ = sock.write_all(&body_bytes).await;
                            } else {
                                let resp = "HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\nconnection: close\r\n\r\n";
                                let _ = sock.write_all(resp.as_bytes()).await;
                            }
                        });
                    }
                }
            }
        });

        Self {
            port,
            secret,
            state,
            requests,
            shutdown_tx: Some(shutdown_tx),
        }
    }
}

/// Fake Xray gRPC Server for time-independent testing.
#[derive(Debug, Default, Clone)]
pub struct FakeXrayState {
    pub overrides: HashMap<String, String>,
    pub observatory_statuses: Vec<OutboundStatus>,
    pub principle_targets: HashMap<String, String>,
    pub readback_mismatch: bool,
    pub force_error: bool,
    pub force_observatory_error: bool,
    pub ready_status: Option<Status>,
    /// Parks the first `GetBalancerInfo` call after the target was captured, so a
    /// test can change the core's state under an in-flight read.
    pub hold_balancer_get: bool,
    pub balancer_get_entered: Arc<Notify>,
    pub balancer_get_release: Arc<Notify>,
}

#[derive(Clone)]
struct FakeRoutingService {
    state: Arc<Mutex<FakeXrayState>>,
}

#[async_trait]
impl RoutingService for FakeRoutingService {
    type SubscribeRoutingStatsStream =
        tokio_stream::wrappers::ReceiverStream<Result<RoutingContext, Status>>;

    async fn subscribe_routing_stats(
        &self,
        _request: Request<SubscribeRoutingStatsRequest>,
    ) -> Result<Response<Self::SubscribeRoutingStatsStream>, Status> {
        let (_tx, rx) = tokio::sync::mpsc::channel(1);
        Ok(Response::new(tokio_stream::wrappers::ReceiverStream::new(
            rx,
        )))
    }

    async fn test_route(
        &self,
        _request: Request<TestRouteRequest>,
    ) -> Result<Response<RoutingContext>, Status> {
        Ok(Response::new(RoutingContext::default()))
    }

    async fn get_balancer_info(
        &self,
        request: Request<GetBalancerInfoRequest>,
    ) -> Result<Response<GetBalancerInfoResponse>, Status> {
        if self.state.lock().unwrap().force_error {
            return Err(Status::internal("balancer info failed"));
        }
        let tag = request.into_inner().tag;
        if tag.is_empty()
            && let Some(status) = self.state.lock().unwrap().ready_status.clone()
        {
            return Err(status);
        }
        let snapshot = self.state.lock().unwrap().clone();
        let target = if snapshot.readback_mismatch {
            Some("mismatched-tag".to_string())
        } else {
            snapshot.overrides.get(&tag).cloned()
        };
        if snapshot.hold_balancer_get {
            self.state.lock().unwrap().hold_balancer_get = false;
            let release = snapshot.balancer_get_release.clone();
            snapshot.balancer_get_entered.notify_one();
            release.notified().await;
        }
        let override_info = target.map(|t| OverrideInfo { target: t });
        let principle_target =
            snapshot
                .principle_targets
                .get(&tag)
                .map(|target| PrincipleTargetInfo {
                    tag: vec![target.clone()],
                });

        Ok(Response::new(GetBalancerInfoResponse {
            balancer: Some(BalancerMsg {
                r#override: override_info,
                principle_target,
            }),
        }))
    }

    async fn override_balancer_target(
        &self,
        request: Request<OverrideBalancerTargetRequest>,
    ) -> Result<Response<OverrideBalancerTargetResponse>, Status> {
        let inner = request.into_inner();
        self.state
            .lock()
            .unwrap()
            .overrides
            .insert(inner.balancer_tag, inner.target);
        Ok(Response::new(OverrideBalancerTargetResponse {}))
    }

    async fn add_rule(
        &self,
        _request: Request<AddRuleRequest>,
    ) -> Result<Response<AddRuleResponse>, Status> {
        Ok(Response::new(AddRuleResponse {}))
    }

    async fn remove_rule(
        &self,
        _request: Request<RemoveRuleRequest>,
    ) -> Result<Response<RemoveRuleResponse>, Status> {
        Ok(Response::new(RemoveRuleResponse {}))
    }

    async fn list_rule(
        &self,
        _request: Request<ListRuleRequest>,
    ) -> Result<Response<ListRuleResponse>, Status> {
        Ok(Response::new(ListRuleResponse { rules: Vec::new() }))
    }
}

#[derive(Clone)]
struct FakeObservatoryService {
    state: Arc<Mutex<FakeXrayState>>,
}

#[async_trait]
impl ObservatoryService for FakeObservatoryService {
    async fn get_outbound_status(
        &self,
        _request: Request<GetOutboundStatusRequest>,
    ) -> Result<Response<GetOutboundStatusResponse>, Status> {
        let s = self.state.lock().unwrap();
        if s.force_error || s.force_observatory_error {
            return Err(Status::internal("observatory failed"));
        }
        let statuses = s.observatory_statuses.clone();
        Ok(Response::new(GetOutboundStatusResponse {
            status: Some(ObservationResult { status: statuses }),
        }))
    }
}

pub struct FakeXrayServer {
    pub port: u16,
    pub state: Arc<Mutex<FakeXrayState>>,
    shutdown_tx: Option<oneshot::Sender<()>>,
}

impl Drop for FakeXrayServer {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

impl FakeXrayServer {
    pub async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        Self::with_listener(listener, port).await
    }

    pub async fn start_at(port: u16) -> Self {
        let listener = TcpListener::bind(format!("127.0.0.1:{port}"))
            .await
            .unwrap();
        Self::with_listener(listener, port).await
    }

    async fn with_listener(listener: TcpListener, port: u16) -> Self {
        let state = Arc::new(Mutex::new(FakeXrayState::default()));
        let (shutdown_tx, shutdown_rx) = oneshot::channel();

        let routing_svc = FakeRoutingService {
            state: state.clone(),
        };
        let observatory_svc = FakeObservatoryService {
            state: state.clone(),
        };

        let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);

        tokio::spawn(async move {
            let _ = tonic::transport::Server::builder()
                .add_service(RoutingServiceServer::new(routing_svc))
                .add_service(ObservatoryServiceServer::new(observatory_svc))
                .serve_with_incoming_shutdown(incoming, async {
                    let _ = shutdown_rx.await;
                })
                .await;
        });

        Self {
            port,
            state,
            shutdown_tx: Some(shutdown_tx),
        }
    }
}
