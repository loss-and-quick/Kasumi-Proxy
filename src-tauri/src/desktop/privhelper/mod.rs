//! Privilege separation for the desktop data-path.
//!
//! Instead of running the whole WebKit GUI elevated, the GUI stays unprivileged and
//! drives a small privileged process that owns the data-path. They speak [`proto`]
//! over an OS transport ([`transport`]): a unix socket to a pkexec'd root helper on
//! Linux, a named pipe to a LocalSystem service on Windows. The request loop
//! ([`server`]), the client ([`client`]) and the GUI-side [`RemotePlatform`] are
//! shared; only the transport and the launch/lifecycle differ per OS.

pub mod client;
pub mod proto;
pub mod remote;
pub mod server;
pub mod session;
pub mod transport;

pub use client::Client;
pub use remote::RemotePlatform;

#[cfg(any(target_os = "linux", target_os = "windows"))]
pub mod hlog;

// Linux: the GUI spawns the root helper through pkexec/sudo and it exits with the
// GUI. Windows hosts the same data-path in a LocalSystem service under the SCM.
#[cfg(target_os = "linux")]
pub mod entry;
#[cfg(target_os = "linux")]
pub mod spawn;
#[cfg(target_os = "linux")]
pub use entry::run_helper;
#[cfg(target_os = "linux")]
pub use spawn::spawn_and_connect;

#[cfg(target_os = "windows")]
pub mod connect;
#[cfg(target_os = "windows")]
pub mod service;
#[cfg(target_os = "windows")]
pub use connect::connect_service;

/// Acquire an exclusive cross-process lock in `run_dir` so a replacement portable
/// helper waits for the previous helper's teardown before binding its pipe.
#[cfg(any(target_os = "windows", test))]
pub(crate) async fn acquire_runtime_lock(
    run_dir: &std::path::Path,
    timeout: std::time::Duration,
) -> anyhow::Result<std::fs::File> {
    use anyhow::Context;
    tokio::fs::create_dir_all(run_dir)
        .await
        .with_context(|| format!("create run dir {}", run_dir.display()))?;
    let lock_path = run_dir.join("transient.lock");
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)
        .with_context(|| format!("open transient lock {}", lock_path.display()))?;
    let deadline = std::time::Instant::now() + timeout;
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(file),
            Err(std::fs::TryLockError::WouldBlock) => {
                if std::time::Instant::now() >= deadline {
                    anyhow::bail!(
                        "timed out waiting for previous transient helper teardown ({})",
                        lock_path.display()
                    );
                }
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
            Err(std::fs::TryLockError::Error(e)) => {
                return Err(e)
                    .with_context(|| format!("lock transient helper {}", lock_path.display()));
            }
        }
    }
}

#[cfg(target_os = "windows")]
pub(crate) const OVERLAP_RETRY_WINDOW: std::time::Duration = std::time::Duration::from_secs(2);
#[cfg(target_os = "windows")]
pub(crate) const OVERLAP_RETRY_INTERVAL: std::time::Duration =
    std::time::Duration::from_millis(150);

/// The service holds the data-path for another GUI (see [`session`]).
#[cfg(any(target_os = "windows", test))]
#[derive(Debug)]
pub(crate) struct OtherSession {
    pub(crate) owner: Option<u32>,
    pub(crate) mine: Option<u32>,
    pub(crate) message: String,
}

#[cfg(any(target_os = "windows", test))]
impl OtherSession {
    pub(crate) fn new(owner: Option<u32>, mine: Option<u32>) -> Self {
        Self {
            owner,
            mine,
            message: session::refusal_message(owner, mine),
        }
    }

    pub(crate) fn is_same_session(&self) -> bool {
        self.owner.is_none() || self.owner == self.mine
    }
}

#[cfg(any(target_os = "windows", test))]
impl std::fmt::Display for OtherSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

#[cfg(any(target_os = "windows", test))]
impl std::error::Error for OtherSession {}

/// Retry `connect_once` within `overlap_window` when the helper reports a
/// same-session `OtherSession` (which can happen if the previous client's EOF
/// arrives slightly after the server's disconnect grace period). Different-session
/// refusals and non-`OtherSession` errors return immediately.
#[cfg(any(target_os = "windows", test))]
pub(crate) async fn connect_with_overlap_retry<T, F, Fut>(
    overlap_window: std::time::Duration,
    retry_interval: std::time::Duration,
    mut connect_once: F,
) -> anyhow::Result<T>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = anyhow::Result<T>>,
{
    let deadline = std::time::Instant::now() + overlap_window;
    loop {
        match connect_once().await {
            Ok(client) => return Ok(client),
            Err(e)
                if e.downcast_ref::<OtherSession>()
                    .is_some_and(OtherSession::is_same_session) =>
            {
                let now = std::time::Instant::now();
                if now >= deadline {
                    return Err(e);
                }
                tokio::time::sleep(retry_interval.min(deadline - now)).await;
            }
            Err(e) => return Err(e),
        }
    }
}

/// Connect to an installed service, retrying transient same-session `OtherSession`
/// overlaps and demand-starting the service once a previous instance exits.
#[cfg(any(target_os = "windows", test))]
pub(crate) async fn connect_installed_with<T, C, CFut, S>(
    deadline: std::time::Instant,
    overlap_window: std::time::Duration,
    retry_interval: std::time::Duration,
    mut connect_once: C,
    mut start_if_stopped: S,
) -> anyhow::Result<T>
where
    C: FnMut() -> CFut,
    CFut: std::future::Future<Output = anyhow::Result<T>>,
    S: FnMut() -> anyhow::Result<()>,
{
    loop {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        let mut last_err = match connect_with_overlap_retry(
            overlap_window.min(remaining),
            retry_interval,
            &mut connect_once,
        )
        .await
        {
            Ok(client) => return Ok(client),
            Err(e) if e.is::<OtherSession>() => return Err(e),
            Err(e) => format!("{e:#}"),
        };
        if let Err(e) = start_if_stopped() {
            last_err = format!("{e:#}");
        }
        let now = std::time::Instant::now();
        if now >= deadline {
            anyhow::bail!("{last_err}");
        }
        tokio::time::sleep(retry_interval.min(deadline - now)).await;
    }
}

#[cfg(any(target_os = "windows", test))]
pub(crate) async fn teardown(platform: &std::sync::Arc<dyn kasumi_backend::platform::Platform>) {
    let _ = platform
        .stop_data_path(kasumi_backend::platform::StopDataPath {
            keep_service_state: false,
        })
        .await;
}

/// Answer a refused GUI's first request with who owns the data-path, then hang up.
#[cfg(any(target_os = "windows", test))]
pub(crate) async fn refuse<S>(stream: S, owner: Option<u32>)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let (read, mut write) = tokio::io::split(stream);
    let mut lines = BufReader::new(read).lines();
    let Ok(Ok(Some(line))) =
        tokio::time::timeout(std::time::Duration::from_secs(5), lines.next_line()).await
    else {
        return;
    };
    let id = serde_json::from_str::<proto::WireRequest>(&line)
        .map(|w| w.id)
        .ok()
        .or_else(|| proto::extract_request_id(&line));
    let reply = proto::WireReply {
        id,
        reply: proto::PrivReply::OtherSession { owner },
    };
    if let Ok(mut buf) = serde_json::to_vec(&reply) {
        buf.push(b'\n');
        let _ = write.write_all(&buf).await;
        let _ = write.flush().await;
    }
}

#[cfg(any(target_os = "windows", test))]
async fn finish_disconnected_conn(
    active: &mut Option<server::ActiveConn>,
    shutdown: &tokio::sync::Notify,
    platform: &std::sync::Arc<dyn kasumi_backend::platform::Platform>,
    finish_timeout: std::time::Duration,
) -> bool {
    use kasumi_log::{Area, ks_warn};

    let shut_down = if let Some(conn) = active.as_ref() {
        tokio::select! {
            _ = conn.wait_finished() => false,
            _ = shutdown.notified() => true,
            _ = tokio::time::sleep(finish_timeout) => {
                ks_warn!(
                    Area::Helper,
                    "timed out waiting for disconnected client task; aborting"
                );
                false
            }
        }
    } else {
        false
    };
    if let Some(conn) = active.take() {
        if conn.is_finished() {
            conn.finish().await;
        } else {
            conn.abort_and_wait().await;
        }
    }
    if shut_down {
        return true;
    }
    teardown(platform).await;
    false
}

/// Serve one GUI connection at a time over an accepted stream, coordinating
/// overlapping disconnects and reconnects before admitting or refusing a client.
#[cfg(any(target_os = "windows", test))]
pub(crate) async fn serve_pipe_with<S, F, Fut>(
    platform: std::sync::Arc<dyn kasumi_backend::platform::Platform>,
    shutdown: std::sync::Arc<tokio::sync::Notify>,
    owner: Option<u32>,
    disconnect_grace: std::time::Duration,
    finish_timeout: std::time::Duration,
    mut accept: F,
) -> anyhow::Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = anyhow::Result<(S, Option<u32>)>>,
{
    use kasumi_log::{Area, ks_warn};

    let srv = server::Server::new(platform.clone(), None);
    let mut active: Option<server::ActiveConn> = None;
    // A GUI that started the service but died before connecting must not leave it
    // owned forever.
    let first_client = tokio::time::sleep(std::time::Duration::from_secs(60));
    tokio::pin!(first_client);
    let mut served_any = false;

    loop {
        if active.as_ref().is_some_and(server::ActiveConn::is_finished) {
            if let Some(conn) = active.take() {
                conn.finish().await;
            }
            teardown(&platform).await;
            if owner.is_some() {
                break;
            }
            continue;
        }

        let accept_fut = accept();
        tokio::pin!(accept_fut);

        let accepted = tokio::select! {
            res = &mut accept_fut => Some(res?),
            _ = shutdown.notified() => None,
            _ = async {
                if let Some(conn) = active.as_ref() {
                    conn.wait_disconnected_or_finished().await;
                }
            }, if active.is_some() => {
                let shut_down =
                    finish_disconnected_conn(&mut active, &shutdown, &platform, finish_timeout)
                        .await;
                if shut_down || owner.is_some() {
                    break;
                }
                continue;
            }
            _ = &mut first_client, if owner.is_some() && !served_any => {
                ks_warn!(Area::Helper, "no GUI connected within 60s; exiting");
                break;
            }
        };
        let Some((stream, client)) = accepted else {
            break;
        };

        if let Some(conn) = active.as_ref() {
            if owner.is_some() && client != owner {
                if let session::Admission::Refuse { owner } =
                    session::admit(owner, client, Some(conn.session))
                {
                    ks_warn!(
                        Area::Helper,
                        "refusing a GUI in session {client:?}: the data-path is held"
                    );
                    tokio::spawn(refuse(stream, owner));
                }
                continue;
            }
            let disconnected = tokio::select! {
                res = conn.wait_disconnect_or_grace(disconnect_grace) => Some(res),
                _ = shutdown.notified() => None,
            };
            let Some(disconnected) = disconnected else {
                break;
            };
            if disconnected {
                let shut_down =
                    finish_disconnected_conn(&mut active, &shutdown, &platform, finish_timeout)
                        .await;
                if shut_down || owner.is_some() {
                    break;
                }
            }
        }

        let serving = active.as_ref().map(|conn| conn.session);
        match session::admit(owner, client, serving) {
            session::Admission::Serve => {
                served_any = true;
                let (read, write) = tokio::io::split(stream);
                active = Some(server::spawn_active_conn(
                    srv.clone(),
                    Box::new(read),
                    Box::new(write),
                    client,
                ));
            }
            session::Admission::Refuse { owner } => {
                ks_warn!(
                    Area::Helper,
                    "refusing a GUI in session {client:?}: the data-path is held"
                );
                tokio::spawn(refuse(stream, owner));
            }
        }
    }

    if let Some(conn) = active {
        conn.abort_and_wait().await;
    }
    teardown(&platform).await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::future::Future;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    use async_trait::async_trait;
    use kasumi_backend::net::ProxyStatus;
    use kasumi_backend::platform::{
        BackendPaths, Engine, Platform, PlatformCapabilities, StopDataPath,
    };
    use kasumi_core::contract::ServiceState as DataPathState;
    use kasumi_core::data_path_plan::{AppRouting, DataPathPlan, HostTraits};
    use kasumi_core::enums::CoreEngine;
    use kasumi_core::state::AdvancedSettings;
    use tokio::sync::{Mutex, Notify, mpsc};

    use super::client::PersistentClient;
    use super::proto::{PROTOCOL_VERSION, PrivReply, PrivRequest, check_handshake};
    use super::{
        OtherSession, acquire_runtime_lock, connect_installed_with, connect_with_overlap_retry,
        serve_pipe_with,
    };

    #[derive(Default)]
    struct StubPlatform {
        stops: AtomicUsize,
        start_entered: Option<Arc<Notify>>,
        release_start: Option<Arc<Notify>>,
    }

    #[async_trait]
    impl Platform for StubPlatform {
        fn paths(&self) -> &BackendPaths {
            unimplemented!()
        }
        fn host_traits(&self) -> HostTraits {
            unimplemented!()
        }
        async fn start_data_path(&self, _plan: &DataPathPlan) -> anyhow::Result<()> {
            if let Some(entered) = &self.start_entered {
                entered.notify_one();
            }
            if let Some(release) = &self.release_start {
                release.notified().await;
            }
            Ok(())
        }
        async fn stop_data_path(&self, _opts: StopDataPath) -> anyhow::Result<()> {
            self.stops.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
        async fn service_state(&self) -> anyhow::Result<DataPathState> {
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

    fn test_plan() -> DataPathPlan {
        let host = HostTraits {
            proxy_modes: true,
            app_routing: AppRouting::PerProcess,
        };
        DataPathPlan::resolve(CoreEngine::SingBox, &AdvancedSettings::default(), host)
    }

    fn duplex_client(stream: tokio::io::DuplexStream, label: &str) -> PersistentClient {
        let (read, write) = tokio::io::split(stream);
        PersistentClient::new(Box::new(read), Box::new(write), label.to_owned())
    }

    async fn connect_and_ping_duplex(
        accept_tx: &mpsc::UnboundedSender<(tokio::io::DuplexStream, Option<u32>)>,
        client_session: Option<u32>,
        label: &str,
    ) -> anyhow::Result<PersistentClient> {
        let (server_stream, client_stream) = tokio::io::duplex(4096);
        accept_tx
            .send((server_stream, client_session))
            .map_err(|_| anyhow::anyhow!("acceptor closed"))?;
        let client = duplex_client(client_stream, label);
        let reply = client.call_raw(PrivRequest::Ping).await?;
        match reply {
            PrivReply::OtherSession { owner } => {
                Err(OtherSession::new(owner, client_session).into())
            }
            _ => {
                check_handshake(&reply)?;
                Ok(client)
            }
        }
    }

    async fn run_loop(
        service: impl Future<Output = anyhow::Result<()>>,
        clients: impl Future<Output = ()>,
    ) {
        tokio::time::timeout(Duration::from_secs(10), async {
            tokio::try_join!(service, async {
                clients.await;
                Ok(())
            })
        })
        .await
        .expect("serve_pipe_with timed out")
        .unwrap();
    }

    #[tokio::test]
    async fn second_runtime_lock_waits_until_first_is_dropped() {
        let dir = tempfile::tempdir().unwrap();
        let first = acquire_runtime_lock(dir.path(), Duration::from_secs(5))
            .await
            .unwrap();

        assert!(
            acquire_runtime_lock(dir.path(), Duration::from_millis(60))
                .await
                .is_err()
        );

        let path = dir.path().to_path_buf();
        let second =
            tokio::spawn(async move { acquire_runtime_lock(&path, Duration::from_secs(5)).await });
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert!(!second.is_finished());

        drop(first);
        let _second_lock = second.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn overlap_disconnect_and_reconnect_with_no_owner_serves_reconnecting_client() {
        let start_entered = Arc::new(Notify::new());
        let release_start = Arc::new(Notify::new());
        let stub = Arc::new(StubPlatform {
            stops: AtomicUsize::new(0),
            start_entered: Some(start_entered.clone()),
            release_start: Some(release_start.clone()),
        });
        let platform: Arc<dyn Platform> = stub.clone();
        let shutdown = Arc::new(Notify::new());
        let (accept_tx, accept_rx) = mpsc::unbounded_channel();
        let accept_rx = Arc::new(Mutex::new(accept_rx));

        let service = serve_pipe_with(
            platform,
            shutdown.clone(),
            None,
            Duration::from_millis(250),
            Duration::from_secs(10),
            || {
                let rx = accept_rx.clone();
                async move {
                    rx.lock()
                        .await
                        .recv()
                        .await
                        .ok_or_else(|| anyhow::anyhow!("acceptor closed"))
                }
            },
        );

        let clients = async {
            let (s1, c1_stream) = tokio::io::duplex(4096);
            accept_tx.send((s1, Some(2))).unwrap();
            let c1 = duplex_client(c1_stream, "duplex-1");
            assert_eq!(
                c1.call_raw(PrivRequest::Ping).await.unwrap(),
                PrivReply::Pong {
                    protocol: Some(PROTOCOL_VERSION),
                }
            );

            {
                let start_fut = c1.call_raw(PrivRequest::StartDataPath { plan: test_plan() });
                tokio::pin!(start_fut);
                tokio::select! {
                    res = &mut start_fut => panic!("StartDataPath should block: {res:?}"),
                    _ = start_entered.notified() => {}
                }
            }
            drop(c1);

            let (s2, c2_stream) = tokio::io::duplex(4096);
            accept_tx.send((s2, Some(2))).unwrap();
            let c2 = duplex_client(c2_stream, "duplex-2");
            let ping2 = tokio::spawn(async move {
                let res = c2.call_raw(PrivRequest::Ping).await;
                (c2, res)
            });

            tokio::time::sleep(Duration::from_millis(20)).await;
            assert_eq!(stub.stops.load(Ordering::SeqCst), 0);
            release_start.notify_one();

            let (c2, res) = ping2.await.unwrap();
            assert_eq!(
                res.unwrap(),
                PrivReply::Pong {
                    protocol: Some(PROTOCOL_VERSION),
                }
            );
            assert!(stub.stops.load(Ordering::SeqCst) >= 1);
            drop(c2);
            shutdown.notify_one();
        };

        run_loop(service, clients).await;
    }

    #[tokio::test]
    async fn overlap_disconnect_and_reconnect_with_owner_exits_without_other_session() {
        let start_entered = Arc::new(Notify::new());
        let release_start = Arc::new(Notify::new());
        let stub = Arc::new(StubPlatform {
            stops: AtomicUsize::new(0),
            start_entered: Some(start_entered.clone()),
            release_start: Some(release_start.clone()),
        });
        let platform: Arc<dyn Platform> = stub.clone();
        let shutdown = Arc::new(Notify::new());
        let (accept_tx, accept_rx) = mpsc::unbounded_channel();
        let accept_rx = Arc::new(Mutex::new(accept_rx));

        let service = serve_pipe_with(
            platform,
            shutdown,
            Some(2),
            Duration::from_millis(250),
            Duration::from_secs(10),
            || {
                let rx = accept_rx.clone();
                async move {
                    rx.lock()
                        .await
                        .recv()
                        .await
                        .ok_or_else(|| anyhow::anyhow!("acceptor closed"))
                }
            },
        );

        let clients = async {
            let (s1, c1_stream) = tokio::io::duplex(4096);
            accept_tx.send((s1, Some(2))).unwrap();
            let c1 = duplex_client(c1_stream, "duplex-1");
            assert_eq!(
                c1.call_raw(PrivRequest::Ping).await.unwrap(),
                PrivReply::Pong {
                    protocol: Some(PROTOCOL_VERSION),
                }
            );

            {
                let start_fut = c1.call_raw(PrivRequest::StartDataPath { plan: test_plan() });
                tokio::pin!(start_fut);
                tokio::select! {
                    res = &mut start_fut => panic!("StartDataPath should block: {res:?}"),
                    _ = start_entered.notified() => {}
                }
            }
            drop(c1);

            let (s2, c2_stream) = tokio::io::duplex(4096);
            accept_tx.send((s2, Some(2))).unwrap();
            let c2 = duplex_client(c2_stream, "duplex-2");

            tokio::time::sleep(Duration::from_millis(20)).await;
            release_start.notify_one();

            let res = c2.call_raw(PrivRequest::Ping).await;
            assert!(
                !matches!(res, Ok(PrivReply::OtherSession { .. })),
                "overlapping owner reconnect must not receive OtherSession: {res:?}"
            );
            assert!(res.is_err(), "expected closed stream, got {res:?}");
        };

        run_loop(service, clients).await;
        assert!(stub.stops.load(Ordering::SeqCst) >= 1);
    }

    #[tokio::test]
    async fn active_first_connection_refuses_second_connection_with_other_session() {
        let stub = Arc::new(StubPlatform::default());
        let platform: Arc<dyn Platform> = stub.clone();
        let shutdown = Arc::new(Notify::new());
        let (accept_tx, accept_rx) = mpsc::unbounded_channel();
        let accept_rx = Arc::new(Mutex::new(accept_rx));

        let service = serve_pipe_with(
            platform,
            shutdown,
            Some(2),
            Duration::from_millis(50),
            Duration::from_secs(10),
            || {
                let rx = accept_rx.clone();
                async move {
                    rx.lock()
                        .await
                        .recv()
                        .await
                        .ok_or_else(|| anyhow::anyhow!("acceptor closed"))
                }
            },
        );

        let clients = async {
            let (s1, c1_stream) = tokio::io::duplex(4096);
            accept_tx.send((s1, Some(2))).unwrap();
            let c1 = duplex_client(c1_stream, "duplex-1");
            assert_eq!(
                c1.call_raw(PrivRequest::Ping).await.unwrap(),
                PrivReply::Pong {
                    protocol: Some(PROTOCOL_VERSION),
                }
            );

            let (s2a, c2a_stream) = tokio::io::duplex(4096);
            accept_tx.send((s2a, Some(2))).unwrap();
            let c2a = duplex_client(c2a_stream, "duplex-2a");
            assert_eq!(
                c2a.call_raw(PrivRequest::Ping).await.unwrap(),
                PrivReply::OtherSession { owner: Some(2) }
            );

            let (s2b, c2b_stream) = tokio::io::duplex(4096);
            accept_tx.send((s2b, Some(3))).unwrap();
            let c2b = duplex_client(c2b_stream, "duplex-2b");
            assert_eq!(
                c2b.call_raw(PrivRequest::Ping).await.unwrap(),
                PrivReply::OtherSession { owner: Some(2) }
            );

            drop(c1);
        };

        run_loop(service, clients).await;
        assert!(stub.stops.load(Ordering::SeqCst) >= 1);
    }

    #[tokio::test]
    async fn shutdown_aborts_hung_disconnected_task_and_runs_teardown() {
        let start_entered = Arc::new(Notify::new());
        let release_start = Arc::new(Notify::new());
        let stub = Arc::new(StubPlatform {
            stops: AtomicUsize::new(0),
            start_entered: Some(start_entered.clone()),
            release_start: Some(release_start),
        });
        let platform: Arc<dyn Platform> = stub.clone();
        let shutdown = Arc::new(Notify::new());
        let (accept_tx, accept_rx) = mpsc::unbounded_channel();
        let accept_rx = Arc::new(Mutex::new(accept_rx));

        let service = serve_pipe_with(
            platform,
            shutdown.clone(),
            Some(2),
            Duration::from_millis(250),
            Duration::from_secs(10),
            || {
                let rx = accept_rx.clone();
                async move {
                    rx.lock()
                        .await
                        .recv()
                        .await
                        .ok_or_else(|| anyhow::anyhow!("acceptor closed"))
                }
            },
        );

        let clients = async {
            let (s1, c1_stream) = tokio::io::duplex(4096);
            accept_tx.send((s1, Some(2))).unwrap();
            let c1 = duplex_client(c1_stream, "duplex-1");
            assert_eq!(
                c1.call_raw(PrivRequest::Ping).await.unwrap(),
                PrivReply::Pong {
                    protocol: Some(PROTOCOL_VERSION),
                }
            );

            {
                let start_fut = c1.call_raw(PrivRequest::StartDataPath { plan: test_plan() });
                tokio::pin!(start_fut);
                tokio::select! {
                    res = &mut start_fut => panic!("StartDataPath should block: {res:?}"),
                    _ = start_entered.notified() => {}
                }
            }
            drop(c1);

            let (s2, c2_stream) = tokio::io::duplex(4096);
            accept_tx.send((s2, Some(2))).unwrap();
            let c2 = duplex_client(c2_stream, "duplex-2");

            tokio::time::sleep(Duration::from_millis(20)).await;
            shutdown.notify_one();

            let res = c2.call_raw(PrivRequest::Ping).await;
            assert!(res.is_err(), "expected closed stream on shutdown: {res:?}");
        };

        run_loop(service, clients).await;
        assert!(stub.stops.load(Ordering::SeqCst) >= 1);
    }

    #[tokio::test]
    async fn disconnect_without_reconnect_aborts_hung_task_after_timeout_and_runs_teardown() {
        let start_entered = Arc::new(Notify::new());
        let release_start = Arc::new(Notify::new());
        let stub = Arc::new(StubPlatform {
            stops: AtomicUsize::new(0),
            start_entered: Some(start_entered.clone()),
            release_start: Some(release_start),
        });
        let platform: Arc<dyn Platform> = stub.clone();
        let shutdown = Arc::new(Notify::new());
        let (accept_tx, accept_rx) = mpsc::unbounded_channel();
        let accept_rx = Arc::new(Mutex::new(accept_rx));

        let service = serve_pipe_with(
            platform,
            shutdown,
            Some(2),
            Duration::from_millis(50),
            Duration::from_millis(50),
            || {
                let rx = accept_rx.clone();
                async move {
                    rx.lock()
                        .await
                        .recv()
                        .await
                        .ok_or_else(|| anyhow::anyhow!("acceptor closed"))
                }
            },
        );

        let clients = async {
            let (s1, c1_stream) = tokio::io::duplex(4096);
            accept_tx.send((s1, Some(2))).unwrap();
            let c1 = duplex_client(c1_stream, "duplex-1");
            assert_eq!(
                c1.call_raw(PrivRequest::Ping).await.unwrap(),
                PrivReply::Pong {
                    protocol: Some(PROTOCOL_VERSION),
                }
            );

            {
                let start_fut = c1.call_raw(PrivRequest::StartDataPath { plan: test_plan() });
                tokio::pin!(start_fut);
                tokio::select! {
                    res = &mut start_fut => panic!("StartDataPath should block: {res:?}"),
                    _ = start_entered.notified() => {}
                }
            }
            drop(c1);
        };

        run_loop(service, clients).await;
        assert!(stub.stops.load(Ordering::SeqCst) >= 1);
    }

    #[tokio::test]
    async fn delayed_disconnect_beyond_grace_with_no_owner_admits_reconnecting_client() {
        let stub = Arc::new(StubPlatform::default());
        let platform: Arc<dyn Platform> = stub.clone();
        let shutdown = Arc::new(Notify::new());
        let (accept_tx, accept_rx) = mpsc::unbounded_channel();
        let accept_rx = Arc::new(Mutex::new(accept_rx));

        let service = serve_pipe_with(
            platform,
            shutdown.clone(),
            None,
            Duration::from_millis(30),
            Duration::from_secs(10),
            || {
                let rx = accept_rx.clone();
                async move {
                    rx.lock()
                        .await
                        .recv()
                        .await
                        .ok_or_else(|| anyhow::anyhow!("acceptor closed"))
                }
            },
        );

        let clients = async {
            let c1 = connect_and_ping_duplex(&accept_tx, Some(2), "duplex-1")
                .await
                .unwrap();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(120)).await;
                drop(c1);
            });

            let attempts = AtomicUsize::new(0);
            let c2 =
                connect_with_overlap_retry(
                    Duration::from_secs(2),
                    Duration::from_millis(40),
                    || {
                        let n = attempts.fetch_add(1, Ordering::SeqCst) + 1;
                        let tx = accept_tx.clone();
                        async move {
                            connect_and_ping_duplex(&tx, Some(2), &format!("duplex-2-{n}")).await
                        }
                    },
                )
                .await
                .unwrap();

            assert!(attempts.load(Ordering::SeqCst) >= 2);
            assert_eq!(
                c2.call_raw(PrivRequest::Ping).await.unwrap(),
                PrivReply::Pong {
                    protocol: Some(PROTOCOL_VERSION),
                }
            );
            assert!(stub.stops.load(Ordering::SeqCst) >= 1);
            drop(c2);
            shutdown.notify_one();
        };

        run_loop(service, clients).await;
    }

    #[tokio::test]
    async fn delayed_disconnect_beyond_grace_with_owner_restarts_and_admits_reconnecting_client() {
        let stub1 = Arc::new(StubPlatform::default());
        let stub2 = Arc::new(StubPlatform::default());
        let platform1: Arc<dyn Platform> = stub1.clone();
        let platform2: Arc<dyn Platform> = stub2.clone();
        let shutdown1 = Arc::new(Notify::new());
        let shutdown2 = Arc::new(Notify::new());
        let (accept_tx1, accept_rx1) = mpsc::unbounded_channel();
        let accept_rx1 = Arc::new(Mutex::new(accept_rx1));
        let (accept_tx2, accept_rx2) = mpsc::unbounded_channel();
        let accept_rx2 = Arc::new(Mutex::new(accept_rx2));
        let server1_done = Arc::new(AtomicBool::new(false));
        let start_server2 = Arc::new(Notify::new());

        let servers = async {
            serve_pipe_with(
                platform1,
                shutdown1,
                Some(2),
                Duration::from_millis(30),
                Duration::from_secs(10),
                move || {
                    let rx = accept_rx1.clone();
                    async move {
                        rx.lock()
                            .await
                            .recv()
                            .await
                            .ok_or_else(|| anyhow::anyhow!("acceptor closed"))
                    }
                },
            )
            .await?;
            server1_done.store(true, Ordering::Release);
            start_server2.notified().await;
            serve_pipe_with(
                platform2,
                shutdown2,
                Some(2),
                Duration::from_millis(30),
                Duration::from_secs(10),
                move || {
                    let rx = accept_rx2.clone();
                    async move {
                        rx.lock()
                            .await
                            .recv()
                            .await
                            .ok_or_else(|| anyhow::anyhow!("acceptor closed"))
                    }
                },
            )
            .await
        };

        let clients = async {
            let c1 = connect_and_ping_duplex(&accept_tx1, Some(2), "duplex-1")
                .await
                .unwrap();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(120)).await;
                drop(c1);
            });

            let current_tx = std::sync::Mutex::new(accept_tx1);
            let started2 = AtomicBool::new(false);
            let attempts = AtomicUsize::new(0);
            let c2 =
                connect_installed_with(
                    Instant::now() + Duration::from_secs(5),
                    Duration::from_secs(2),
                    Duration::from_millis(40),
                    || {
                        let n = attempts.fetch_add(1, Ordering::SeqCst) + 1;
                        let tx = current_tx.lock().unwrap().clone();
                        async move {
                            connect_and_ping_duplex(&tx, Some(2), &format!("duplex-2-{n}")).await
                        }
                    },
                    || {
                        if server1_done.load(Ordering::Acquire)
                            && !started2.swap(true, Ordering::AcqRel)
                        {
                            *current_tx.lock().unwrap() = accept_tx2.clone();
                            start_server2.notify_one();
                        }
                        Ok(())
                    },
                )
                .await
                .unwrap();

            assert!(attempts.load(Ordering::SeqCst) >= 2);
            assert!(started2.load(Ordering::Acquire));
            assert!(stub1.stops.load(Ordering::SeqCst) >= 1);
            assert_eq!(
                c2.call_raw(PrivRequest::Ping).await.unwrap(),
                PrivReply::Pong {
                    protocol: Some(PROTOCOL_VERSION),
                }
            );
            drop(c2);
        };

        run_loop(servers, clients).await;
        assert!(stub2.stops.load(Ordering::SeqCst) >= 1);
    }

    #[tokio::test]
    async fn genuinely_active_first_connection_fails_with_other_session_after_overlap_window() {
        let stub = Arc::new(StubPlatform::default());
        let platform: Arc<dyn Platform> = stub.clone();
        let shutdown = Arc::new(Notify::new());
        let (accept_tx, accept_rx) = mpsc::unbounded_channel();
        let accept_rx = Arc::new(Mutex::new(accept_rx));

        let service = serve_pipe_with(
            platform,
            shutdown,
            Some(2),
            Duration::from_millis(30),
            Duration::from_secs(10),
            || {
                let rx = accept_rx.clone();
                async move {
                    rx.lock()
                        .await
                        .recv()
                        .await
                        .ok_or_else(|| anyhow::anyhow!("acceptor closed"))
                }
            },
        );

        let clients = async {
            let c1 = connect_and_ping_duplex(&accept_tx, Some(2), "duplex-1")
                .await
                .unwrap();

            let attempts = AtomicUsize::new(0);
            let starts = AtomicUsize::new(0);
            let started_at = Instant::now();
            let err =
                match connect_installed_with(
                    Instant::now() + Duration::from_secs(5),
                    Duration::from_millis(150),
                    Duration::from_millis(30),
                    || {
                        let n = attempts.fetch_add(1, Ordering::SeqCst) + 1;
                        let tx = accept_tx.clone();
                        async move {
                            connect_and_ping_duplex(&tx, Some(2), &format!("duplex-2-{n}")).await
                        }
                    },
                    || {
                        starts.fetch_add(1, Ordering::SeqCst);
                        Ok(())
                    },
                )
                .await
                {
                    Ok(_) => panic!("expected OtherSession refusal"),
                    Err(e) => e,
                };

            assert!(err.is::<OtherSession>(), "unexpected error: {err:#}");
            assert!(attempts.load(Ordering::SeqCst) >= 2);
            assert_eq!(starts.load(Ordering::SeqCst), 0);
            assert!(started_at.elapsed() >= Duration::from_millis(150));
            drop(c1);
        };

        run_loop(service, clients).await;
        assert!(stub.stops.load(Ordering::SeqCst) >= 1);
    }

    #[tokio::test]
    async fn different_session_other_session_fails_immediately_without_overlap_retry() {
        let stub = Arc::new(StubPlatform::default());
        let platform: Arc<dyn Platform> = stub.clone();
        let shutdown = Arc::new(Notify::new());
        let (accept_tx, accept_rx) = mpsc::unbounded_channel();
        let accept_rx = Arc::new(Mutex::new(accept_rx));

        let service = serve_pipe_with(
            platform,
            shutdown,
            Some(2),
            Duration::from_millis(30),
            Duration::from_secs(10),
            || {
                let rx = accept_rx.clone();
                async move {
                    rx.lock()
                        .await
                        .recv()
                        .await
                        .ok_or_else(|| anyhow::anyhow!("acceptor closed"))
                }
            },
        );

        let clients = async {
            let c1 = connect_and_ping_duplex(&accept_tx, Some(2), "duplex-1")
                .await
                .unwrap();

            let attempts = AtomicUsize::new(0);
            let started_at = Instant::now();
            let err =
                match connect_with_overlap_retry(
                    Duration::from_secs(5),
                    Duration::from_millis(50),
                    || {
                        let n = attempts.fetch_add(1, Ordering::SeqCst) + 1;
                        let tx = accept_tx.clone();
                        async move {
                            connect_and_ping_duplex(&tx, Some(3), &format!("duplex-2-{n}")).await
                        }
                    },
                )
                .await
                {
                    Ok(_) => panic!("expected immediate OtherSession refusal"),
                    Err(e) => e,
                };

            assert!(err.is::<OtherSession>(), "unexpected error: {err:#}");
            assert_eq!(attempts.load(Ordering::SeqCst), 1);
            assert!(started_at.elapsed() < Duration::from_millis(500));
            drop(c1);
        };

        run_loop(service, clients).await;
        assert!(stub.stops.load(Ordering::SeqCst) >= 1);
    }
}
