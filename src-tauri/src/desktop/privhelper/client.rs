//! GUI side of privilege separation: a thin transport that sends a [`WireRequest`]
//! and reads back its correlated [`WireReply`] over the helper's IPC stream.
//!
//! Concurrent `Platform` calls from the Service serialize over the connection.
//! On Unix, cancelling a call drops the socket so the next call reconnects cleanly
//! without reading a stale reply. On Windows, the single named pipe must stay open
//! across caller cancellations (closing it tears down the service), so each
//! exchange runs to completion in a non-cancellable task behind the mutex.

use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(unix)]
use anyhow::Context;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::Mutex;

use super::proto::{
    PROTOCOL_VERSION, PrivReply, PrivRequest, WireReply, WireRequest, check_handshake,
};
use super::transport::{self, BoxRead, BoxWrite};

static NEXT_CLIENT_ID: AtomicU64 = AtomicU64::new(1);

fn next_client_id() -> u64 {
    let seq = NEXT_CLIENT_ID.fetch_add(1, Ordering::Relaxed);
    let id = ((std::process::id() as u64) << 32) ^ seq;
    if id == 0 { 1 } else { id }
}

/// A held-open connection to the privilege helper.
#[cfg(unix)]
pub struct Client {
    inner: Mutex<Option<Conn>>,
    addr: String,
    client_id: u64,
    next_id: AtomicU64,
}

/// A held-open connection to the privilege helper.
#[cfg(not(unix))]
pub struct Client(PersistentClient);

struct Conn {
    reader: tokio::io::Lines<BufReader<BoxRead>>,
    writer: BoxWrite,
}

impl Client {
    /// Connect to the helper listening at `addr` (a unix-socket path on Linux, a
    /// named-pipe name on Windows).
    pub async fn connect(addr: &str) -> anyhow::Result<Self> {
        let (read, writer) = transport::connect(addr).await?;
        #[cfg(unix)]
        {
            let conn = Conn {
                reader: BufReader::new(read).lines(),
                writer,
            };
            Ok(Self {
                inner: Mutex::new(Some(conn)),
                addr: addr.to_owned(),
                client_id: next_client_id(),
                next_id: AtomicU64::new(1),
            })
        }
        #[cfg(not(unix))]
        {
            Ok(Self(PersistentClient::new(read, writer, addr.to_owned())))
        }
    }

    /// Send one request on a connection of its own, for a slow request (a probe
    /// waiting out its timeout) that must not hold up the shared connection the
    /// data path is driven over. Unix only: the Windows service pipe serves one
    /// client and tears the data path down when it leaves.
    #[cfg(unix)]
    pub async fn call_oneshot(&self, req: PrivRequest) -> anyhow::Result<PrivReply> {
        Client::connect(&self.addr).await?.call(req).await
    }

    /// Ping the helper and accept it only on this build's protocol. A mismatch is a
    /// [`HelperOutdated`](super::proto::HelperOutdated) error, which retrying
    /// won't fix.
    pub async fn handshake(&self) -> anyhow::Result<()> {
        #[cfg(unix)]
        {
            check_handshake(&self.call_raw(PrivRequest::Ping).await?)
        }
        #[cfg(not(unix))]
        {
            self.0.handshake().await
        }
    }

    /// Send one request and await its reply. A `PrivReply::Err` from the helper is
    /// surfaced as an `Err` so callers see failures as failures.
    pub async fn call(&self, req: PrivRequest) -> anyhow::Result<PrivReply> {
        #[cfg(unix)]
        {
            reply_or_error(self.call_raw(req).await?)
        }
        #[cfg(not(unix))]
        {
            self.0.call(req).await
        }
    }

    /// Send one request and return the raw reply, including `PrivReply::Err`.
    #[cfg(unix)]
    pub async fn call_raw(&self, req: PrivRequest) -> anyhow::Result<PrivReply> {
        let mut guard = self.inner.lock().await;
        let conn = match guard.take() {
            Some(conn) => conn,
            None => {
                let (read, writer) = transport::connect(&self.addr).await?;
                let mut fresh = Conn {
                    reader: BufReader::new(read).lines(),
                    writer,
                };
                if !matches!(req, PrivRequest::Ping) {
                    let ping_id = self.next_id.fetch_add(1, Ordering::Relaxed);
                    let (res, next_conn) =
                        exchange_once(fresh, ping_id, self.client_id, PrivRequest::Ping).await;
                    let reply = res?;
                    check_handshake(&reply)?;
                    fresh = next_conn
                        .context("privilege helper closed the connection during handshake")?;
                }
                fresh
            }
        };

        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (res, next_conn) = exchange_once(conn, id, self.client_id, req).await;
        *guard = next_conn;
        res
    }

    /// Send one request and return the raw reply, including `PrivReply::Err`.
    #[cfg(not(unix))]
    pub async fn call_raw(&self, req: PrivRequest) -> anyhow::Result<PrivReply> {
        self.0.call_raw(req).await
    }

    #[cfg(not(unix))]
    pub(super) fn into_persistent(self) -> PersistentClient {
        self.0
    }
}

/// Returned only when a persistent connection was already closed before sending
/// the current request, so callers can reconnect without replaying a failed call.
#[cfg(any(not(unix), test))]
#[derive(Debug)]
pub(super) struct PersistentConnClosed(pub(super) String);

#[cfg(any(not(unix), test))]
impl std::fmt::Display for PersistentConnClosed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "privilege helper connection to {} closed", self.0)
    }
}

#[cfg(any(not(unix), test))]
impl std::error::Error for PersistentConnClosed {}

#[cfg(any(not(unix), test))]
pub(super) struct PersistentClient {
    inner: PersistentConn,
    addr: String,
    next_id: AtomicU64,
}

#[cfg(any(not(unix), test))]
impl PersistentClient {
    pub(super) fn new(read: BoxRead, write: BoxWrite, addr: String) -> Self {
        let conn = Conn {
            reader: BufReader::new(read).lines(),
            writer: write,
        };
        Self {
            inner: PersistentConn::new(conn, next_client_id()),
            addr,
            next_id: AtomicU64::new(1),
        }
    }

    pub(super) async fn handshake(&self) -> anyhow::Result<()> {
        check_handshake(&self.call_raw(PrivRequest::Ping).await?)
    }

    pub(super) async fn call(&self, req: PrivRequest) -> anyhow::Result<PrivReply> {
        reply_or_error(self.call_raw(req).await?)
    }

    pub(super) async fn call_raw(&self, req: PrivRequest) -> anyhow::Result<PrivReply> {
        self.inner.call_raw(&self.next_id, req, &self.addr).await
    }
}

/// A helper failure becomes an `Err`. A saved-state read failure is rebuilt as the
/// typed cause: the lifecycle maps it to its code, and the boot auto-start claim goes
/// back for a later trigger. Both clients use it, so the Windows one cannot report a
/// rolled-back start as a success.
fn reply_or_error(reply: PrivReply) -> anyhow::Result<PrivReply> {
    match reply {
        PrivReply::Err { message } => anyhow::bail!("{message}"),
        PrivReply::StateErr { code, message } => {
            Err(anyhow::Error::new(kasumi_core::state::StateReadError {
                code,
                message,
            }))
        }
        other => Ok(other),
    }
}

#[cfg(any(not(unix), test))]
struct PersistentConn {
    inner: Mutex<PipeState>,
    client_id: u64,
}

#[cfg(any(not(unix), test))]
enum PipeState {
    Idle(Conn),
    InFlight(tokio::task::JoinHandle<Option<Conn>>),
    Closed,
}

#[cfg(any(not(unix), test))]
impl Drop for PersistentConn {
    fn drop(&mut self) {
        if let PipeState::InFlight(handle) = self.inner.get_mut() {
            handle.abort();
        }
    }
}

#[cfg(any(not(unix), test))]
impl PersistentConn {
    fn new(conn: Conn, client_id: u64) -> Self {
        Self {
            inner: Mutex::new(PipeState::Idle(conn)),
            client_id,
        }
    }

    async fn call_raw(
        &self,
        next_id: &AtomicU64,
        req: PrivRequest,
        addr: &str,
    ) -> anyhow::Result<PrivReply> {
        let mut guard = self.inner.lock().await;
        let conn = loop {
            match &mut *guard {
                PipeState::Idle(_) => {
                    let PipeState::Idle(conn) = std::mem::replace(&mut *guard, PipeState::Closed)
                    else {
                        unreachable!();
                    };
                    break conn;
                }
                PipeState::InFlight(handle) => match handle.await {
                    Ok(Some(conn)) => {
                        *guard = PipeState::Idle(conn);
                    }
                    Ok(None) | Err(_) => {
                        *guard = PipeState::Closed;
                        return Err(PersistentConnClosed(addr.to_owned()).into());
                    }
                },
                PipeState::Closed => {
                    return Err(PersistentConnClosed(addr.to_owned()).into());
                }
            }
        };

        let id = next_id.fetch_add(1, Ordering::Relaxed);
        let client_id = self.client_id;
        let (tx, rx) = tokio::sync::oneshot::channel();
        let handle = tokio::spawn(async move {
            let (res, next_conn) = exchange_once(conn, id, client_id, req).await;
            let _ = tx.send(res);
            next_conn
        });
        *guard = PipeState::InFlight(handle);
        drop(guard);

        rx.await
            .map_err(|_| anyhow::anyhow!("privilege helper exchange task aborted"))?
    }
}

async fn exchange_once(
    mut conn: Conn,
    id: u64,
    client_id: u64,
    req: PrivRequest,
) -> (anyhow::Result<PrivReply>, Option<Conn>) {
    let is_ping = matches!(req, PrivRequest::Ping);
    let wire_req = WireRequest {
        id,
        client_id: Some(client_id),
        req,
    };
    let mut line = match serde_json::to_vec(&wire_req) {
        Ok(v) => v,
        Err(e) => return (Err(e.into()), None),
    };
    line.push(b'\n');
    if let Err(e) = conn.writer.write_all(&line).await {
        return (Err(e.into()), None);
    }
    if let Err(e) = conn.writer.flush().await {
        return (Err(e.into()), None);
    }
    let resp = match conn.reader.next_line().await {
        Ok(Some(line)) => line,
        Ok(None) => {
            return (
                Err(anyhow::anyhow!("privilege helper closed the connection")),
                None,
            );
        }
        Err(e) => return (Err(e.into()), None),
    };
    let wire_reply: WireReply = match serde_json::from_str(&resp) {
        Ok(r) => r,
        Err(e) => return (Err(e.into()), None),
    };
    let (res, keep_conn) = validate_reply(is_ping, id, wire_reply);
    (res, keep_conn.then_some(conn))
}

fn validate_reply(
    is_ping: bool,
    expected_id: u64,
    wire_reply: WireReply,
) -> (anyhow::Result<PrivReply>, bool) {
    if matches!(wire_reply.reply, PrivReply::OtherSession { .. }) {
        if is_ping && (wire_reply.id == Some(expected_id) || wire_reply.id.is_none()) {
            return (Ok(wire_reply.reply), false);
        }
        return (
            Err(anyhow::anyhow!(
                "unexpected OtherSession reply (expected id {expected_id}, got {:?})",
                wire_reply.id
            )),
            false,
        );
    }

    match wire_reply.id {
        Some(got) if got == expected_id => (Ok(wire_reply.reply), true),
        Some(got) => (
            Err(anyhow::anyhow!(
                "privilege helper reply id mismatch: expected {expected_id}, got {got}"
            )),
            false,
        ),
        None => {
            if is_ping
                && matches!(
                    wire_reply.reply,
                    PrivReply::Pong { protocol } if protocol != Some(PROTOCOL_VERSION)
                )
            {
                (Ok(wire_reply.reply), false)
            } else {
                (
                    Err(anyhow::anyhow!(
                        "privilege helper reply missing id for request {expected_id}"
                    )),
                    false,
                )
            }
        }
    }
}

// The end-to-end round-trip binds a real unix socket via `server::serve`; the
// Windows pipe path is exercised by the desktop-windows CI build, not here.
#[cfg(all(test, unix))]
mod tests {
    use std::sync::Arc;

    use async_trait::async_trait;
    use serde_json::Value;

    use super::super::proto::PROTOCOL_VERSION;
    use super::reply_or_error;

    #[test]
    fn a_state_error_reply_is_rebuilt_as_the_typed_cause() {
        let e = reply_or_error(PrivReply::StateErr {
            code: kasumi_core::state::StateReadErrorCode::SchemaTooNew,
            message: "app-state.json: newer schema".into(),
        })
        .unwrap_err();
        assert_eq!(
            e.downcast_ref::<kasumi_core::state::StateReadError>()
                .map(|s| s.code),
            Some(kasumi_core::state::StateReadErrorCode::SchemaTooNew)
        );

        let e = reply_or_error(PrivReply::Err {
            message: "boom".into(),
        })
        .unwrap_err();
        assert!(
            e.downcast_ref::<kasumi_core::state::StateReadError>()
                .is_none()
        );
        assert!(e.to_string().contains("boom"));
    }

    use kasumi_backend::net::ProxyStatus;
    use kasumi_backend::platform::{
        BackendPaths, Engine, InstalledCores, Platform, PlatformCapabilities, StopDataPath,
    };
    use kasumi_core::contract::{RunState, ServiceState};
    use kasumi_core::data_path_plan::{AppRouting, DataPathPlan, HostTraits};
    use kasumi_core::enums::CoreEngine;
    use kasumi_core::state::AdvancedSettings;

    use super::super::proto::{PrivReply, PrivRequest};
    use super::super::server;
    use super::Client;

    /// A Platform double that records the privileged calls dispatch makes and
    /// returns canned values. Only the privileged methods are exercised; the pure
    /// ones panic if ever reached (dispatch must not touch them).
    #[derive(Default)]
    struct StubPlatform {
        started: std::sync::Mutex<Vec<DataPathPlan>>,
        stopped: std::sync::atomic::AtomicBool,
        probe_alpns: std::sync::Mutex<Vec<Vec<String>>>,
    }

    #[async_trait]
    impl Platform for StubPlatform {
        fn paths(&self) -> &BackendPaths {
            unimplemented!("pure method must stay GUI-side, never dispatched")
        }
        fn host_traits(&self) -> HostTraits {
            unimplemented!("pure method must stay GUI-side, never dispatched")
        }
        async fn boot_init(&self) -> anyhow::Result<()> {
            Ok(())
        }
        async fn start_data_path(&self, plan: &DataPathPlan) -> anyhow::Result<()> {
            self.started.lock().unwrap().push(plan.clone());
            Ok(())
        }
        async fn stop_data_path(&self, _opts: StopDataPath) -> anyhow::Result<()> {
            self.stopped
                .store(true, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        }
        async fn service_state(&self) -> anyhow::Result<ServiceState> {
            Ok(ServiceState {
                state: RunState::Connecting,
                error: None,
                upload_bytes: 10,
                download_bytes: 20,
                uptime_sec: 5,
                engine: Some(CoreEngine::Xray),
                tether_offload_bypass: false,
            })
        }
        async fn capabilities(&self) -> anyhow::Result<PlatformCapabilities> {
            Ok(PlatformCapabilities {
                cores: InstalledCores {
                    xray: Some("x".into()),
                    singbox: None,
                },
                tun: true,
                bridge: "desktop".into(),
            })
        }
        fn core_path(&self, _engine: Engine) -> std::path::PathBuf {
            unimplemented!("pure method must stay GUI-side")
        }
        async fn proxy_status(&self) -> anyhow::Result<ProxyStatus> {
            Ok(ProxyStatus {
                running: true,
                socks_port: 10808,
                http_port: 10809,
                force_port: 10810,
            })
        }
        fn tune_config(&self, _engine: Engine, _config: &mut Value) {
            unimplemented!("pure method must stay GUI-side")
        }
        async fn tcp_ping(
            &self,
            host: &str,
            _port: u16,
            _timeout: std::time::Duration,
        ) -> Option<u64> {
            if host == "slow.example" {
                std::future::pending::<()>().await;
            }
            Some(42)
        }
        async fn data_path_healthy(&self) -> Option<bool> {
            Some(true)
        }
        async fn probe_tls_cert(
            &self,
            host: &str,
            _port: u16,
            _sni: Option<&str>,
            alpn: &[String],
            _insecure: bool,
            _disable_sni: bool,
        ) -> Result<kasumi_backend::commands::TlsCertInfo, kasumi_backend::commands::CommandError>
        {
            self.probe_alpns.lock().unwrap().push(alpn.to_vec());
            Ok(kasumi_backend::commands::TlsCertInfo {
                sha256_hex: format!("{host}-pin"),
                sha256_base64: String::new(),
                subject: "CN=probe".into(),
                issuer: "CN=issuer".into(),
                valid_until: None,
            })
        }
    }

    /// End-to-end over a real unix socket: client request → server dispatch → stub
    /// Platform → reply, for every privileged variant.
    #[tokio::test]
    async fn round_trips_over_a_socket() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("helper.sock");
        let sock_str = sock.to_string_lossy().into_owned();

        let stub = Arc::new(StubPlatform::default());
        let platform: Arc<dyn Platform> = stub.clone();
        let serve_path = sock_str.clone();
        tokio::spawn(async move {
            let _ = server::serve(platform, &serve_path, None).await;
        });

        // Wait for the listener to bind.
        let client = loop {
            if let Ok(c) = Client::connect(&sock_str).await {
                break c;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        };

        client.handshake().await.unwrap();
        assert_eq!(
            client.call(PrivRequest::BootInit).await.unwrap(),
            PrivReply::Ok
        );
        let host = HostTraits {
            proxy_modes: true,
            app_routing: AppRouting::PerProcess,
        };
        let plan = DataPathPlan::resolve(CoreEngine::SingBox, &AdvancedSettings::default(), host);
        assert_eq!(
            client
                .call(PrivRequest::StartDataPath { plan: plan.clone() })
                .await
                .unwrap(),
            PrivReply::Ok
        );
        // The helper executes the plan the GUI sent, unchanged.
        assert_eq!(stub.started.lock().unwrap()[..], [plan]);
        match client.call(PrivRequest::ServiceState).await.unwrap() {
            PrivReply::State(s) => assert_eq!(s.download_bytes, 20),
            other => panic!("expected State, got {other:?}"),
        }
        match client.call(PrivRequest::ProxyStatus).await.unwrap() {
            PrivReply::Proxy { socks_port, .. } => assert_eq!(socks_port, 10808),
            other => panic!("expected Proxy, got {other:?}"),
        }
        assert_eq!(
            client.call(PrivRequest::DataPathHealthy).await.unwrap(),
            PrivReply::Healthy {
                healthy: Some(true)
            }
        );
        assert_eq!(
            client
                .call(PrivRequest::StopDataPath {
                    keep_service_state: false
                })
                .await
                .unwrap(),
            PrivReply::Ok
        );

        // A probe stuck on its own connection leaves the shared one usable.
        let slow = tokio::spawn({
            let sock = sock_str.clone();
            async move {
                let side = Client::connect(&sock).await.unwrap();
                side.call_oneshot(PrivRequest::TcpPing {
                    host: "slow.example".into(),
                    port: 443,
                    timeout_ms: 3000,
                })
                .await
            }
        });
        assert_eq!(
            client
                .call_oneshot(PrivRequest::TcpPing {
                    host: "e.example".into(),
                    port: 443,
                    timeout_ms: 3000,
                })
                .await
                .unwrap(),
            PrivReply::Latency { ms: Some(42) }
        );
        // The probe runs where the uplink bind is possible, and its result crosses the
        // socket with the fingerprint intact.
        match client
            .call_oneshot(PrivRequest::ProbeTlsCert {
                host: "p.example".into(),
                port: 443,
                sni: Some("p.example".into()),
                alpn: vec!["h2".into(), "http/1.1".into()],
                insecure: true,
                disable_sni: false,
            })
            .await
            .unwrap()
        {
            PrivReply::TlsCert { cert: Some(cert) } => assert_eq!(cert.sha256_hex, "p.example-pin"),
            other => panic!("expected TlsCert, got {other:?}"),
        }
        client
            .call_oneshot(PrivRequest::ProbeTlsCert {
                host: "p.example".into(),
                port: 443,
                sni: Some("p.example".into()),
                alpn: vec![],
                insecure: true,
                disable_sni: false,
            })
            .await
            .unwrap();
        assert_eq!(
            stub.probe_alpns.lock().unwrap()[..],
            [vec!["h2".to_string(), "http/1.1".to_string()], Vec::new(),]
        );
        assert_eq!(
            client.call(PrivRequest::Ping).await.unwrap(),
            PrivReply::Pong {
                protocol: Some(PROTOCOL_VERSION),
            }
        );
        assert!(!slow.is_finished());
        slow.abort();
    }

    /// A helper built before the versioned handshake answers `Ping` with a bare
    /// pong; the client must refuse it with the typed error the UI explains.
    #[tokio::test]
    async fn refuses_a_helper_from_before_the_handshake() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("helper.sock");
        let listener = tokio::net::UnixListener::bind(&sock).unwrap();
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (read, mut write) = stream.into_split();
            let mut lines = BufReader::new(read).lines();
            while let Ok(Some(_)) = lines.next_line().await {
                write.write_all(b"{\"reply\":\"pong\"}\n").await.unwrap();
            }
        });

        let client = Client::connect(&sock.to_string_lossy()).await.unwrap();
        let err = client.handshake().await.unwrap_err();
        assert_eq!(
            err.downcast_ref::<super::super::proto::HelperOutdated>(),
            Some(&super::super::proto::HelperOutdated { helper: None })
        );
    }

    #[tokio::test]
    async fn cancelled_call_after_server_receives_request_does_not_desync_next_call() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::sync::Notify;

        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("helper.sock");
        let listener = tokio::net::UnixListener::bind(&sock).unwrap();

        let req_a_received = Arc::new(Notify::new());
        let release_reply_a = Arc::new(Notify::new());
        let connections = Arc::new(AtomicUsize::new(0));

        let srv_received = req_a_received.clone();
        let srv_release = release_reply_a.clone();
        let srv_conns = connections.clone();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let conn_idx = srv_conns.fetch_add(1, Ordering::SeqCst);
                let srv_received = srv_received.clone();
                let srv_release = srv_release.clone();
                tokio::spawn(async move {
                    let (read, mut write) = stream.into_split();
                    let mut lines = BufReader::new(read).lines();
                    while let Ok(Some(line)) = lines.next_line().await {
                        let wire: super::super::proto::WireRequest =
                            serde_json::from_str(&line).unwrap();
                        if conn_idx == 0 && matches!(wire.req, PrivRequest::BootInit) {
                            srv_received.notify_one();
                            srv_release.notified().await;
                            let reply = super::super::proto::WireReply {
                                id: Some(wire.id),
                                reply: PrivReply::Ok,
                            };
                            let mut buf = serde_json::to_vec(&reply).unwrap();
                            buf.push(b'\n');
                            let _ = write.write_all(&buf).await;
                            let _ = write.flush().await;
                            continue;
                        }
                        let reply = match wire.req {
                            PrivRequest::Ping => PrivReply::Pong {
                                protocol: Some(PROTOCOL_VERSION),
                            },
                            PrivRequest::DataPathHealthy => PrivReply::Healthy {
                                healthy: Some(true),
                            },
                            other => panic!("unexpected request on conn {conn_idx}: {other:?}"),
                        };
                        let wire_reply = super::super::proto::WireReply {
                            id: Some(wire.id),
                            reply,
                        };
                        let mut buf = serde_json::to_vec(&wire_reply).unwrap();
                        buf.push(b'\n');
                        if write.write_all(&buf).await.is_err() {
                            break;
                        }
                        let _ = write.flush().await;
                    }
                });
            }
        });

        let client = Client::connect(&sock.to_string_lossy()).await.unwrap();
        client.handshake().await.unwrap();

        // Start request A and cancel it only after the server has read it.
        {
            let call_a = client.call(PrivRequest::BootInit);
            tokio::pin!(call_a);
            tokio::select! {
                res = &mut call_a => panic!("request A should not finish before release: {res:?}"),
                _ = req_a_received.notified() => {}
            }
        }
        // Dropping `call_a` cancels it while the server still holds reply A.
        release_reply_a.notify_one();

        // Request B must reconnect, handshake, and receive B's reply, never A's `Ok`.
        let reply_b = client.call(PrivRequest::DataPathHealthy).await.unwrap();
        assert_eq!(
            reply_b,
            PrivReply::Healthy {
                healthy: Some(true)
            }
        );
        assert_eq!(connections.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn fake_server_wrong_id_errors_and_discards_connection() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("helper.sock");
        let listener = tokio::net::UnixListener::bind(&sock).unwrap();
        let connections = Arc::new(AtomicUsize::new(0));
        let srv_conns = connections.clone();

        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let conn_idx = srv_conns.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let (read, mut write) = stream.into_split();
                    let mut lines = BufReader::new(read).lines();
                    while let Ok(Some(line)) = lines.next_line().await {
                        let wire: super::super::proto::WireRequest =
                            serde_json::from_str(&line).unwrap();
                        let reply = match wire.req {
                            PrivRequest::Ping => PrivReply::Pong {
                                protocol: Some(PROTOCOL_VERSION),
                            },
                            PrivRequest::BootInit => PrivReply::Ok,
                            other => panic!("unexpected request: {other:?}"),
                        };
                        let id = if conn_idx == 0 {
                            Some(wire.id + 999)
                        } else {
                            Some(wire.id)
                        };
                        let mut buf =
                            serde_json::to_vec(&super::super::proto::WireReply { id, reply })
                                .unwrap();
                        buf.push(b'\n');
                        let _ = write.write_all(&buf).await;
                        let _ = write.flush().await;
                    }
                });
            }
        });

        let client = Client::connect(&sock.to_string_lossy()).await.unwrap();
        let err = client.call(PrivRequest::BootInit).await.unwrap_err();
        assert!(err.to_string().contains("mismatch"), "got: {err}");

        // Connection 0 was discarded, so the next call reconnects and succeeds.
        assert_eq!(
            client.call(PrivRequest::BootInit).await.unwrap(),
            PrivReply::Ok
        );
        assert_eq!(connections.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn fake_server_duplicate_id_errors_and_discards_connection() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("helper.sock");
        let listener = tokio::net::UnixListener::bind(&sock).unwrap();
        let connections = Arc::new(AtomicUsize::new(0));
        let srv_conns = connections.clone();

        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let conn_idx = srv_conns.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let (read, mut write) = stream.into_split();
                    let mut lines = BufReader::new(read).lines();
                    while let Ok(Some(line)) = lines.next_line().await {
                        let wire: super::super::proto::WireRequest =
                            serde_json::from_str(&line).unwrap();
                        if conn_idx == 0 {
                            // Send two replies with the same id so the next request reads the duplicate.
                            let dup = super::super::proto::WireReply {
                                id: Some(wire.id),
                                reply: PrivReply::Ok,
                            };
                            let mut buf = serde_json::to_vec(&dup).unwrap();
                            buf.push(b'\n');
                            let _ = write.write_all(&buf).await;
                            let _ = write.write_all(&buf).await;
                            let _ = write.flush().await;
                            continue;
                        }
                        let reply = match wire.req {
                            PrivRequest::Ping => PrivReply::Pong {
                                protocol: Some(PROTOCOL_VERSION),
                            },
                            PrivRequest::DataPathHealthy => PrivReply::Healthy {
                                healthy: Some(true),
                            },
                            other => panic!("unexpected request: {other:?}"),
                        };
                        let mut buf = serde_json::to_vec(&super::super::proto::WireReply {
                            id: Some(wire.id),
                            reply,
                        })
                        .unwrap();
                        buf.push(b'\n');
                        let _ = write.write_all(&buf).await;
                        let _ = write.flush().await;
                    }
                });
            }
        });

        let client = Client::connect(&sock.to_string_lossy()).await.unwrap();
        assert_eq!(
            client.call(PrivRequest::BootInit).await.unwrap(),
            PrivReply::Ok
        );

        // Second call reads the duplicate reply for id 1 instead of id 2.
        let err = client.call(PrivRequest::DataPathHealthy).await.unwrap_err();
        assert!(err.to_string().contains("mismatch"), "got: {err}");

        // Connection 0 was discarded, so the third call reconnects and succeeds.
        assert_eq!(
            client.call(PrivRequest::DataPathHealthy).await.unwrap(),
            PrivReply::Healthy {
                healthy: Some(true)
            }
        );
        assert_eq!(connections.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn cancel_during_write_reconnects_and_succeeds() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("helper.sock");
        let listener = tokio::net::UnixListener::bind(&sock).unwrap();
        let connections = Arc::new(AtomicUsize::new(0));
        let srv_conns = connections.clone();

        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let conn_idx = srv_conns.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    if conn_idx == 0 {
                        // Hold the first socket open without reading so a large write stalls.
                        let _keep_open = stream;
                        std::future::pending::<()>().await;
                        return;
                    }
                    let (read, mut write) = stream.into_split();
                    let mut lines = BufReader::new(read).lines();
                    while let Ok(Some(line)) = lines.next_line().await {
                        let wire: super::super::proto::WireRequest =
                            serde_json::from_str(&line).unwrap();
                        let reply = match wire.req {
                            PrivRequest::Ping => PrivReply::Pong {
                                protocol: Some(PROTOCOL_VERSION),
                            },
                            PrivRequest::BootInit => PrivReply::Ok,
                            other => panic!("unexpected request: {other:?}"),
                        };
                        let mut buf = serde_json::to_vec(&super::super::proto::WireReply {
                            id: Some(wire.id),
                            reply,
                        })
                        .unwrap();
                        buf.push(b'\n');
                        let _ = write.write_all(&buf).await;
                        let _ = write.flush().await;
                    }
                });
            }
        });

        let client = Client::connect(&sock.to_string_lossy()).await.unwrap();
        let big_req = PrivRequest::TcpPing {
            host: "a".repeat(4 * 1024 * 1024),
            port: 443,
            timeout_ms: 1000,
        };
        let timed_out =
            tokio::time::timeout(std::time::Duration::from_millis(20), client.call(big_req)).await;
        assert!(timed_out.is_err(), "large write should stall and cancel");

        assert_eq!(
            client.call(PrivRequest::BootInit).await.unwrap(),
            PrivReply::Ok
        );
        assert_eq!(connections.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn handshake_rejects_older_protocols_and_bare_pong() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

        for (line, expected_helper) in [
            (r#"{"reply":"pong"}"#.to_owned(), Some(None)),
            (r#"{"reply":"pong","protocol":5}"#.to_owned(), Some(Some(5))),
            (
                r#"{"id":1,"reply":"pong","protocol":5}"#.to_owned(),
                Some(Some(5)),
            ),
            (r#"{"reply":"pong","protocol":6}"#.to_owned(), Some(Some(6))),
            (
                r#"{"id":1,"reply":"pong","protocol":6}"#.to_owned(),
                Some(Some(6)),
            ),
            (
                format!(r#"{{"reply":"pong","protocol":{PROTOCOL_VERSION}}}"#),
                None,
            ),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let sock = dir.path().join("helper.sock");
            let listener = tokio::net::UnixListener::bind(&sock).unwrap();
            let reply_line = format!("{line}\n");
            tokio::spawn(async move {
                let (stream, _) = listener.accept().await.unwrap();
                let (read, mut write) = stream.into_split();
                let mut lines = BufReader::new(read).lines();
                if let Ok(Some(_)) = lines.next_line().await {
                    let _ = write.write_all(reply_line.as_bytes()).await;
                    let _ = write.flush().await;
                }
            });

            let client = Client::connect(&sock.to_string_lossy()).await.unwrap();
            let err = client.handshake().await.unwrap_err();
            assert_eq!(
                err.downcast_ref::<super::super::proto::HelperOutdated>()
                    .map(|h| h.helper),
                expected_helper,
                "unexpected handshake error for {line}: {err}"
            );
        }
    }

    #[tokio::test]
    async fn cancelled_lifecycle_rpc_does_not_auto_replay_on_reconnect() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::sync::Notify;

        struct LifecycleStub {
            starts: AtomicUsize,
            stops: AtomicUsize,
            entered: Arc<Notify>,
            release: Arc<Notify>,
        }

        #[async_trait]
        impl Platform for LifecycleStub {
            fn paths(&self) -> &BackendPaths {
                unimplemented!()
            }
            fn host_traits(&self) -> HostTraits {
                unimplemented!()
            }
            async fn start_data_path(&self, _plan: &DataPathPlan) -> anyhow::Result<()> {
                self.starts.fetch_add(1, Ordering::SeqCst);
                self.entered.notify_one();
                self.release.notified().await;
                Ok(())
            }
            async fn stop_data_path(&self, _opts: StopDataPath) -> anyhow::Result<()> {
                self.stops.fetch_add(1, Ordering::SeqCst);
                self.entered.notify_one();
                self.release.notified().await;
                Ok(())
            }
            async fn service_state(&self) -> anyhow::Result<ServiceState> {
                Ok(ServiceState {
                    state: RunState::Stopped,
                    error: None,
                    upload_bytes: 0,
                    download_bytes: 0,
                    uptime_sec: 0,
                    engine: None,
                    tether_offload_bypass: false,
                })
            }
            async fn capabilities(&self) -> anyhow::Result<PlatformCapabilities> {
                unimplemented!()
            }
            fn core_path(&self, _engine: Engine) -> std::path::PathBuf {
                unimplemented!()
            }
            async fn proxy_status(&self) -> anyhow::Result<ProxyStatus> {
                unimplemented!()
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("helper.sock");
        let sock_str = sock.to_string_lossy().into_owned();

        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let stub = Arc::new(LifecycleStub {
            starts: AtomicUsize::new(0),
            stops: AtomicUsize::new(0),
            entered: entered.clone(),
            release: release.clone(),
        });
        let platform: Arc<dyn Platform> = stub.clone();
        let serve_path = sock_str.clone();
        tokio::spawn(async move {
            let _ = server::serve(platform, &serve_path, None).await;
        });

        let client = loop {
            if let Ok(c) = Client::connect(&sock_str).await {
                break c;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        };
        client.handshake().await.unwrap();

        let host = HostTraits {
            proxy_modes: true,
            app_routing: AppRouting::PerProcess,
        };
        let plan = DataPathPlan::resolve(CoreEngine::SingBox, &AdvancedSettings::default(), host);

        // Cancel StartDataPath after the server begins executing it.
        {
            let start_fut = client.call(PrivRequest::StartDataPath { plan });
            tokio::pin!(start_fut);
            tokio::select! {
                res = &mut start_fut => panic!("StartDataPath should wait on barrier: {res:?}"),
                _ = entered.notified() => {}
            }
        }
        release.notify_one();

        // Reconnecting for ServiceState must not replay StartDataPath.
        assert!(matches!(
            client.call(PrivRequest::ServiceState).await.unwrap(),
            PrivReply::State(_)
        ));
        assert_eq!(stub.starts.load(Ordering::SeqCst), 1);

        // Cancel StopDataPath after the server begins executing it.
        {
            let stop_fut = client.call(PrivRequest::StopDataPath {
                keep_service_state: false,
            });
            tokio::pin!(stop_fut);
            tokio::select! {
                res = &mut stop_fut => panic!("StopDataPath should wait on barrier: {res:?}"),
                _ = entered.notified() => {}
            }
        }
        release.notify_one();

        assert!(matches!(
            client.call(PrivRequest::ServiceState).await.unwrap(),
            PrivReply::State(_)
        ));
        assert_eq!(stub.stops.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn cancelled_start_followed_by_stop_waits_for_start_and_leaves_no_core_running() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use tokio::sync::Notify;

        struct OrderedLifecycleStub {
            core_running: AtomicBool,
            starts: AtomicUsize,
            stops: AtomicUsize,
            start_entered: Arc<Notify>,
            release_start: Arc<Notify>,
        }

        #[async_trait]
        impl Platform for OrderedLifecycleStub {
            fn paths(&self) -> &BackendPaths {
                unimplemented!()
            }
            fn host_traits(&self) -> HostTraits {
                unimplemented!()
            }
            async fn start_data_path(&self, _plan: &DataPathPlan) -> anyhow::Result<()> {
                self.starts.fetch_add(1, Ordering::SeqCst);
                self.start_entered.notify_one();
                self.release_start.notified().await;
                self.core_running.store(true, Ordering::SeqCst);
                Ok(())
            }
            async fn stop_data_path(&self, _opts: StopDataPath) -> anyhow::Result<()> {
                self.stops.fetch_add(1, Ordering::SeqCst);
                self.core_running.store(false, Ordering::SeqCst);
                Ok(())
            }
            async fn service_state(&self) -> anyhow::Result<ServiceState> {
                unimplemented!()
            }
            async fn capabilities(&self) -> anyhow::Result<PlatformCapabilities> {
                unimplemented!()
            }
            fn core_path(&self, _engine: Engine) -> std::path::PathBuf {
                unimplemented!()
            }
            async fn proxy_status(&self) -> anyhow::Result<ProxyStatus> {
                unimplemented!()
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("helper.sock");
        let sock_str = sock.to_string_lossy().into_owned();

        let start_entered = Arc::new(Notify::new());
        let release_start = Arc::new(Notify::new());
        let stub = Arc::new(OrderedLifecycleStub {
            core_running: AtomicBool::new(false),
            starts: AtomicUsize::new(0),
            stops: AtomicUsize::new(0),
            start_entered: start_entered.clone(),
            release_start: release_start.clone(),
        });
        let platform: Arc<dyn Platform> = stub.clone();
        let serve_path = sock_str.clone();
        tokio::spawn(async move {
            let _ = server::serve(platform, &serve_path, None).await;
        });

        let client = Arc::new(loop {
            if let Ok(c) = Client::connect(&sock_str).await {
                break c;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        });
        client.handshake().await.unwrap();

        let host = HostTraits {
            proxy_modes: true,
            app_routing: AppRouting::PerProcess,
        };
        let plan = DataPathPlan::resolve(CoreEngine::SingBox, &AdvancedSettings::default(), host);

        {
            let start_fut = client.call(PrivRequest::StartDataPath { plan });
            tokio::pin!(start_fut);
            tokio::select! {
                res = &mut start_fut => panic!("StartDataPath should wait on barrier: {res:?}"),
                _ = start_entered.notified() => {}
            }
        }

        let stop_task = tokio::spawn({
            let client = client.clone();
            async move {
                client
                    .call(PrivRequest::StopDataPath {
                        keep_service_state: false,
                    })
                    .await
            }
        });

        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        assert!(
            !stop_task.is_finished(),
            "StopDataPath must wait for in-flight StartDataPath"
        );
        assert_eq!(stub.stops.load(Ordering::SeqCst), 0);

        release_start.notify_one();
        assert_eq!(stop_task.await.unwrap().unwrap(), PrivReply::Ok);
        assert!(!stub.core_running.load(Ordering::SeqCst));
        assert_eq!(stub.starts.load(Ordering::SeqCst), 1);
        assert_eq!(stub.stops.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn delayed_cancelled_start_arriving_after_stop_is_rejected_without_starting_core() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::sync::Notify;

        struct TrackingStub {
            core_running: AtomicBool,
            starts: AtomicUsize,
            stops: AtomicUsize,
        }

        #[async_trait]
        impl Platform for TrackingStub {
            fn paths(&self) -> &BackendPaths {
                unimplemented!()
            }
            fn host_traits(&self) -> HostTraits {
                unimplemented!()
            }
            async fn start_data_path(&self, _plan: &DataPathPlan) -> anyhow::Result<()> {
                self.starts.fetch_add(1, Ordering::SeqCst);
                self.core_running.store(true, Ordering::SeqCst);
                Ok(())
            }
            async fn stop_data_path(&self, _opts: StopDataPath) -> anyhow::Result<()> {
                self.stops.fetch_add(1, Ordering::SeqCst);
                self.core_running.store(false, Ordering::SeqCst);
                Ok(())
            }
            async fn service_state(&self) -> anyhow::Result<ServiceState> {
                unimplemented!()
            }
            async fn capabilities(&self) -> anyhow::Result<PlatformCapabilities> {
                unimplemented!()
            }
            fn core_path(&self, _engine: Engine) -> std::path::PathBuf {
                unimplemented!()
            }
            async fn proxy_status(&self) -> anyhow::Result<ProxyStatus> {
                unimplemented!()
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("helper.sock");
        let listener = tokio::net::UnixListener::bind(&sock).unwrap();

        let stub = Arc::new(TrackingStub {
            core_running: AtomicBool::new(false),
            starts: AtomicUsize::new(0),
            stops: AtomicUsize::new(0),
        });
        let server = server::Server::new(stub.clone(), None);

        let start_bytes_arrived = Arc::new(Notify::new());
        let release_delayed_start = Arc::new(Notify::new());

        let (conn1_done_tx, conn1_done_rx) = tokio::sync::oneshot::channel();
        tokio::spawn({
            let server = server.clone();
            let start_bytes_arrived = start_bytes_arrived.clone();
            let release_delayed_start = release_delayed_start.clone();
            async move {
                // Connection 1: pass Ping through, then hold StartDataPath until released.
                let (stream1, _) = listener.accept().await.unwrap();
                let (sock_read, sock_write) = tokio::io::split(stream1);
                let (relay_read, mut relay_write) = tokio::io::duplex(4096);
                let conn1_task = tokio::spawn(server::serve_conn(
                    server.clone(),
                    Box::new(relay_read),
                    Box::new(sock_write),
                ));
                tokio::spawn(async move {
                    let mut lines = BufReader::new(sock_read).lines();
                    if let Ok(Some(ping_line)) = lines.next_line().await {
                        relay_write.write_all(ping_line.as_bytes()).await.unwrap();
                        relay_write.write_all(b"\n").await.unwrap();
                        relay_write.flush().await.unwrap();
                    }
                    if let Ok(Some(start_line)) = lines.next_line().await {
                        start_bytes_arrived.notify_one();
                        release_delayed_start.notified().await;
                        let _ = relay_write.write_all(start_line.as_bytes()).await;
                        let _ = relay_write.write_all(b"\n").await;
                        let _ = relay_write.flush().await;
                    }
                    let _ = relay_write.shutdown().await;
                });
                let _ = conn1_done_tx.send(conn1_task);

                // Connection 2+: serve normally.
                while let Ok((stream, _)) = listener.accept().await {
                    let (read, write) = tokio::io::split(stream);
                    let server = server.clone();
                    tokio::spawn(async move {
                        let _ = server::serve_conn(server, Box::new(read), Box::new(write)).await;
                    });
                }
            }
        });

        let client = Client::connect(&sock.to_string_lossy()).await.unwrap();
        client.handshake().await.unwrap();

        let host = HostTraits {
            proxy_modes: true,
            app_routing: AppRouting::PerProcess,
        };
        let plan = DataPathPlan::resolve(CoreEngine::SingBox, &AdvancedSettings::default(), host);

        {
            let start_fut = client.call(PrivRequest::StartDataPath { plan });
            tokio::pin!(start_fut);
            tokio::select! {
                res = &mut start_fut => panic!("StartDataPath should be held by relay: {res:?}"),
                _ = start_bytes_arrived.notified() => {}
            }
        }

        assert_eq!(
            client
                .call(PrivRequest::StopDataPath {
                    keep_service_state: false,
                })
                .await
                .unwrap(),
            PrivReply::Ok
        );

        release_delayed_start.notify_one();
        let conn1_task = conn1_done_rx.await.unwrap();
        let _ = conn1_task.await.unwrap();

        assert_eq!(stub.starts.load(Ordering::SeqCst), 0);
        assert_eq!(stub.stops.load(Ordering::SeqCst), 1);
        assert!(!stub.core_running.load(Ordering::SeqCst));
    }
}

#[cfg(test)]
mod persistent_conn_tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicU64};

    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::sync::Notify;

    use super::super::proto::{PROTOCOL_VERSION, PrivReply, PrivRequest, WireReply, WireRequest};
    use super::{Conn, PersistentConn};

    #[tokio::test]
    async fn a_persistent_client_rejects_a_state_error_reply() {
        // The Windows client reads the same replies as the unix one: a rolled-back
        // start must not be reported as success.
        let (persistent, server_stream) = persistent_from_duplex(4096);
        let client = super::PersistentClient {
            inner: persistent,
            addr: "pipe".into(),
            next_id: AtomicU64::new(1),
        };
        tokio::spawn(async move {
            let (read, mut write) = tokio::io::split(server_stream);
            let mut lines = BufReader::new(read).lines();
            let line = lines.next_line().await.unwrap().unwrap();
            let wire: WireRequest = serde_json::from_str(&line).unwrap();
            let mut buf = serde_json::to_vec(&WireReply {
                id: Some(wire.id),
                reply: PrivReply::StateErr {
                    code: kasumi_core::state::StateReadErrorCode::SchemaTooNew,
                    message: "app-state.json: newer schema".into(),
                },
            })
            .unwrap();
            buf.push(b'\n');
            write.write_all(&buf).await.unwrap();
            write.flush().await.unwrap();
        });

        let e = client.call(PrivRequest::BootInit).await.unwrap_err();
        assert_eq!(
            e.downcast_ref::<kasumi_core::state::StateReadError>()
                .map(|s| s.code),
            Some(kasumi_core::state::StateReadErrorCode::SchemaTooNew)
        );
    }

    fn persistent_from_duplex(buf: usize) -> (PersistentConn, tokio::io::DuplexStream) {
        let (client_stream, server_stream) = tokio::io::duplex(buf);
        let (read, write) = tokio::io::split(client_stream);
        let conn = Conn {
            reader: BufReader::new(Box::new(read) as super::BoxRead).lines(),
            writer: Box::new(write) as super::BoxWrite,
        };
        (PersistentConn::new(conn, 1), server_stream)
    }

    #[tokio::test]
    async fn keeps_single_stream_open_and_synchronized_across_cancellation() {
        let (persistent, server_stream) = persistent_from_duplex(4096);
        let next_id = Arc::new(AtomicU64::new(1));

        let req_a_received = Arc::new(Notify::new());
        let release_reply_a = Arc::new(Notify::new());
        let saw_eof = Arc::new(AtomicBool::new(false));

        let srv_received = req_a_received.clone();
        let srv_release = release_reply_a.clone();
        let srv_eof = saw_eof.clone();
        let server_task = tokio::spawn(async move {
            let (read, mut write) = tokio::io::split(server_stream);
            let mut lines = BufReader::new(read).lines();

            let line_a = lines.next_line().await.unwrap().unwrap();
            let wire_a: WireRequest = serde_json::from_str(&line_a).unwrap();
            assert_eq!(wire_a.id, 1);
            assert_eq!(wire_a.req, PrivRequest::BootInit);
            srv_received.notify_one();
            srv_release.notified().await;

            let mut buf_a = serde_json::to_vec(&WireReply {
                id: Some(wire_a.id),
                reply: PrivReply::Ok,
            })
            .unwrap();
            buf_a.push(b'\n');
            write.write_all(&buf_a).await.unwrap();
            write.flush().await.unwrap();

            let Some(line_b) = lines.next_line().await.unwrap() else {
                srv_eof.store(true, std::sync::atomic::Ordering::SeqCst);
                return;
            };
            let wire_b: WireRequest = serde_json::from_str(&line_b).unwrap();
            assert_eq!(wire_b.id, 2);
            assert_eq!(wire_b.req, PrivRequest::DataPathHealthy);

            let mut buf_b = serde_json::to_vec(&WireReply {
                id: Some(wire_b.id),
                reply: PrivReply::Healthy {
                    healthy: Some(true),
                },
            })
            .unwrap();
            buf_b.push(b'\n');
            write.write_all(&buf_b).await.unwrap();
            write.flush().await.unwrap();
        });

        // Cancel request A after the server received it, before reply A is sent.
        {
            let call_a = persistent.call_raw(&next_id, PrivRequest::BootInit, "pipe");
            tokio::pin!(call_a);
            tokio::select! {
                res = &mut call_a => panic!("request A should not finish before release: {res:?}"),
                _ = req_a_received.notified() => {}
            }
        }

        // Issue request B while A's exchange is still waiting for reply A.
        let call_b = tokio::spawn({
            let next_id = next_id.clone();
            async move {
                persistent
                    .call_raw(&next_id, PrivRequest::DataPathHealthy, "pipe")
                    .await
            }
        });

        // Let the server send reply A, then handle B on the same stream.
        release_reply_a.notify_one();
        let reply_b = call_b.await.unwrap().unwrap();
        assert_eq!(
            reply_b,
            PrivReply::Healthy {
                healthy: Some(true)
            }
        );
        server_task.await.unwrap();
        assert!(!saw_eof.load(std::sync::atomic::Ordering::SeqCst));
    }

    #[tokio::test]
    async fn poisons_connection_on_wrong_or_duplicate_id() {
        // Wrong id poisons the persistent connection.
        {
            let (persistent, server_stream) = persistent_from_duplex(4096);
            let next_id = AtomicU64::new(1);
            tokio::spawn(async move {
                let (read, mut write) = tokio::io::split(server_stream);
                let mut lines = BufReader::new(read).lines();
                while let Ok(Some(_)) = lines.next_line().await {
                    let mut buf = serde_json::to_vec(&WireReply {
                        id: Some(99),
                        reply: PrivReply::Ok,
                    })
                    .unwrap();
                    buf.push(b'\n');
                    if write.write_all(&buf).await.is_err() {
                        break;
                    }
                    let _ = write.flush().await;
                }
            });

            let err = persistent
                .call_raw(&next_id, PrivRequest::BootInit, "pipe")
                .await
                .unwrap_err();
            assert!(err.to_string().contains("mismatch"), "got: {err}");
            assert!(!err.is::<super::PersistentConnClosed>());

            let err2 = persistent
                .call_raw(&next_id, PrivRequest::Ping, "pipe")
                .await
                .unwrap_err();
            assert!(err2.is::<super::PersistentConnClosed>(), "got: {err2}");
        }

        // Duplicate id poisons the persistent connection.
        {
            let (persistent, server_stream) = persistent_from_duplex(4096);
            let next_id = AtomicU64::new(1);
            tokio::spawn(async move {
                let (read, mut write) = tokio::io::split(server_stream);
                let mut lines = BufReader::new(read).lines();
                let mut sent = false;
                while let Ok(Some(line)) = lines.next_line().await {
                    if sent {
                        continue;
                    }
                    sent = true;
                    let wire: WireRequest = serde_json::from_str(&line).unwrap();
                    let mut buf = serde_json::to_vec(&WireReply {
                        id: Some(wire.id),
                        reply: PrivReply::Pong {
                            protocol: Some(PROTOCOL_VERSION),
                        },
                    })
                    .unwrap();
                    buf.push(b'\n');
                    let _ = write.write_all(&buf).await;
                    let _ = write.write_all(&buf).await;
                    let _ = write.flush().await;
                }
            });

            assert_eq!(
                persistent
                    .call_raw(&next_id, PrivRequest::Ping, "pipe")
                    .await
                    .unwrap(),
                PrivReply::Pong {
                    protocol: Some(PROTOCOL_VERSION),
                }
            );
            let err = persistent
                .call_raw(&next_id, PrivRequest::BootInit, "pipe")
                .await
                .unwrap_err();
            assert!(err.to_string().contains("mismatch"), "got: {err}");
            assert!(!err.is::<super::PersistentConnClosed>());

            let err2 = persistent
                .call_raw(&next_id, PrivRequest::BootInit, "pipe")
                .await
                .unwrap_err();
            assert!(err2.is::<super::PersistentConnClosed>(), "got: {err2}");
        }
    }

    #[tokio::test]
    async fn handles_other_session_on_ping_and_closes() {
        let (persistent, server_stream) = persistent_from_duplex(4096);
        let next_id = AtomicU64::new(1);
        tokio::spawn(async move {
            let (read, mut write) = tokio::io::split(server_stream);
            let mut lines = BufReader::new(read).lines();
            if let Ok(Some(line)) = lines.next_line().await {
                let wire: WireRequest = serde_json::from_str(&line).unwrap();
                let mut buf = serde_json::to_vec(&WireReply {
                    id: Some(wire.id),
                    reply: PrivReply::OtherSession { owner: Some(2) },
                })
                .unwrap();
                buf.push(b'\n');
                let _ = write.write_all(&buf).await;
                let _ = write.flush().await;
            }
        });

        assert_eq!(
            persistent
                .call_raw(&next_id, PrivRequest::Ping, "pipe")
                .await
                .unwrap(),
            PrivReply::OtherSession { owner: Some(2) }
        );
        let err = persistent
            .call_raw(&next_id, PrivRequest::BootInit, "pipe")
            .await
            .unwrap_err();
        assert!(err.is::<super::PersistentConnClosed>(), "got: {err}");
    }
}
