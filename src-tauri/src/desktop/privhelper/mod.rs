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

#[cfg(any(target_os = "windows", test))]
pub(crate) struct AcceptedClient<S> {
    pub(crate) stream: S,
    pub(crate) session: Option<u32>,
    pub(crate) peer_closed: server::PeerClosedProbe,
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
    finish_timeout: std::time::Duration,
    mut accept: F,
) -> anyhow::Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = anyhow::Result<AcceptedClient<S>>>,
{
    use kasumi_log::{Area, ks_warn};

    let srv = server::Server::new(platform.clone(), None);
    let mut active: Option<server::ActiveConn> = None;
    let mut pending_accept: Option<std::pin::Pin<Box<Fut>>> = None;
    let mut accept_err = None;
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

        let accept_fut = pending_accept.get_or_insert_with(|| Box::pin(accept()));

        let accepted = tokio::select! {
            res = accept_fut.as_mut() => {
                pending_accept = None;
                match res {
                    Ok(client) => Some(client),
                    Err(e) => {
                        accept_err = Some(e);
                        None
                    }
                }
            }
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
        let Some(AcceptedClient {
            stream,
            session: client,
            peer_closed,
        }) = accepted
        else {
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
            if conn.is_disconnected_or_finished() || conn.is_peer_closed() {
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
                    peer_closed,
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
    match accept_err {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

#[cfg(test)]
pub(super) struct DelayedEofRead<R> {
    inner: R,
    eof_blocked: std::sync::Arc<tokio::sync::Notify>,
    eof_release: std::sync::Arc<tokio::sync::Notify>,
    waiting: Option<std::pin::Pin<Box<tokio::sync::futures::OwnedNotified>>>,
    deferred: Option<std::io::Result<()>>,
    released: bool,
}

#[cfg(test)]
impl<R> DelayedEofRead<R> {
    pub(super) fn new(
        inner: R,
        eof_blocked: std::sync::Arc<tokio::sync::Notify>,
        eof_release: std::sync::Arc<tokio::sync::Notify>,
    ) -> Self {
        Self {
            inner,
            eof_blocked,
            eof_release,
            waiting: None,
            deferred: None,
            released: false,
        }
    }
}

#[cfg(test)]
impl<R: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for DelayedEofRead<R> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        use std::future::Future;
        use std::task::Poll;

        if self.released {
            return Poll::Ready(Ok(()));
        }
        if let Some(fut) = self.waiting.as_mut() {
            return match fut.as_mut().poll(cx) {
                Poll::Ready(()) => {
                    self.waiting = None;
                    self.released = true;
                    Poll::Ready(self.deferred.take().unwrap_or(Ok(())))
                }
                Poll::Pending => Poll::Pending,
            };
        }
        let before = buf.filled().len();
        match std::pin::Pin::new(&mut self.inner).poll_read(cx, buf) {
            Poll::Ready(res)
                if matches!(&res, Ok(()) if buf.filled().len() == before)
                    || matches!(&res, Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe) =>
            {
                self.deferred = Some(res);
                let mut fut = Box::pin(self.eof_release.clone().notified_owned());
                self.eof_blocked.notify_one();
                match fut.as_mut().poll(cx) {
                    Poll::Ready(()) => {
                        self.released = true;
                        Poll::Ready(self.deferred.take().unwrap_or(Ok(())))
                    }
                    Poll::Pending => {
                        self.waiting = Some(fut);
                        Poll::Pending
                    }
                }
            }
            other => other,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::task::{Context, Poll};
    use std::time::Duration;

    use async_trait::async_trait;
    use kasumi_backend::net::ProxyStatus;
    use kasumi_backend::platform::{
        BackendPaths, Engine, Platform, PlatformCapabilities, StopDataPath,
    };
    use kasumi_core::contract::ServiceState as DataPathState;
    use kasumi_core::data_path_plan::{AppRouting, DataPathPlan, HostTraits};
    use kasumi_core::enums::CoreEngine;
    use kasumi_core::state::AdvancedSettings;
    use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
    use tokio::sync::{Mutex, Notify, mpsc};

    use super::client::PersistentClient;
    use super::proto::{PROTOCOL_VERSION, PrivReply, PrivRequest, WireRequest};
    use super::{AcceptedClient, DelayedEofRead, acquire_runtime_lock, serve_pipe_with};

    #[derive(Default)]
    struct StubPlatform {
        stops: AtomicUsize,
        start_entered: Option<Arc<Notify>>,
        release_start: Option<Arc<Notify>>,
        start_dropped: Option<Arc<AtomicBool>>,
        stop_entered: Option<Arc<Notify>>,
        release_stop: Option<Arc<Notify>>,
        stop_saw_aborted_task: Option<Arc<AtomicBool>>,
    }

    #[async_trait]
    impl Platform for StubPlatform {
        fn paths(&self) -> &BackendPaths {
            unimplemented!()
        }
        fn host_traits(&self) -> HostTraits {
            unimplemented!()
        }
        async fn sync_dir(&self, _dir: &std::path::Path) -> std::io::Result<()> {
            Ok(())
        }
        async fn start_data_path(&self, _plan: &DataPathPlan) -> anyhow::Result<()> {
            struct DropFlag(Option<Arc<AtomicBool>>);
            impl Drop for DropFlag {
                fn drop(&mut self) {
                    if let Some(flag) = &self.0 {
                        flag.store(true, Ordering::SeqCst);
                    }
                }
            }
            let _guard = DropFlag(self.start_dropped.clone());
            if let Some(entered) = &self.start_entered {
                entered.notify_one();
            }
            if let Some(release) = &self.release_start {
                release.notified().await;
            }
            Ok(())
        }
        async fn stop_data_path(&self, _opts: StopDataPath) -> anyhow::Result<()> {
            if let (Some(dropped), Some(saw)) = (&self.start_dropped, &self.stop_saw_aborted_task) {
                saw.store(dropped.load(Ordering::SeqCst), Ordering::SeqCst);
            }
            let n = self.stops.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                if let Some(entered) = &self.stop_entered {
                    entered.notify_one();
                }
                if let Some(release) = &self.release_stop {
                    release.notified().await;
                }
            }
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

    struct TrackedDuplex {
        inner: tokio::io::DuplexStream,
        closed: Arc<AtomicBool>,
        closed_notify: Arc<Notify>,
    }

    impl Drop for TrackedDuplex {
        fn drop(&mut self) {
            self.closed.store(true, Ordering::Release);
            self.closed_notify.notify_one();
        }
    }

    impl AsyncRead for TrackedDuplex {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for TrackedDuplex {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Pin::new(&mut self.inner).poll_write(cx, buf)
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    fn duplex_client(stream: tokio::io::DuplexStream, label: &str) -> PersistentClient {
        let (read, write) = tokio::io::split(stream);
        PersistentClient::new(Box::new(read), Box::new(write), label.to_owned())
    }

    fn tracked_duplex_pair(
        session: Option<u32>,
        label: &str,
    ) -> (
        AcceptedClient<tokio::io::DuplexStream>,
        PersistentClient,
        Arc<Notify>,
    ) {
        let (server_stream, client_stream) = tokio::io::duplex(4096);
        let closed = Arc::new(AtomicBool::new(false));
        let closed_notify = Arc::new(Notify::new());
        let probe_closed = closed.clone();
        let (read, write) = tokio::io::split(TrackedDuplex {
            inner: client_stream,
            closed,
            closed_notify: closed_notify.clone(),
        });
        let client = PersistentClient::new(Box::new(read), Box::new(write), label.to_owned());
        let accepted = AcceptedClient {
            stream: server_stream,
            session,
            peer_closed: Arc::new(move || probe_closed.load(Ordering::Acquire)),
        };
        (accepted, client, closed_notify)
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
            ..Default::default()
        });
        let platform: Arc<dyn Platform> = stub.clone();
        let shutdown = Arc::new(Notify::new());
        let (accept_tx, accept_rx) = mpsc::unbounded_channel();
        let accept_rx = Arc::new(Mutex::new(accept_rx));

        let service = serve_pipe_with(
            platform,
            shutdown.clone(),
            None,
            Duration::from_secs(10),
            move || {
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
            let (a1, c1, c1_closed) = tracked_duplex_pair(Some(2), "duplex-1");
            accept_tx.send(a1).unwrap();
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
            c1_closed.notified().await;

            let (a2, c2, _c2_closed) = tracked_duplex_pair(Some(2), "duplex-2");
            accept_tx.send(a2).unwrap();
            let ping2 = tokio::spawn(async move {
                let res = c2.call_raw(PrivRequest::Ping).await;
                (c2, res)
            });

            tokio::task::yield_now().await;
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
            ..Default::default()
        });
        let platform: Arc<dyn Platform> = stub.clone();
        let shutdown = Arc::new(Notify::new());
        let (accept_tx, accept_rx) = mpsc::unbounded_channel();
        let accept_rx = Arc::new(Mutex::new(accept_rx));

        let service = serve_pipe_with(
            platform,
            shutdown,
            Some(2),
            Duration::from_secs(10),
            move || {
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
            let (a1, c1, c1_closed) = tracked_duplex_pair(Some(2), "duplex-1");
            accept_tx.send(a1).unwrap();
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
            c1_closed.notified().await;

            let (a2, c2, _c2_closed) = tracked_duplex_pair(Some(2), "duplex-2");
            accept_tx.send(a2).unwrap();

            tokio::task::yield_now().await;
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
            Duration::from_secs(10),
            move || {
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
            let (a1, c1, _c1_closed) = tracked_duplex_pair(Some(2), "duplex-1");
            accept_tx.send(a1).unwrap();
            assert_eq!(
                c1.call_raw(PrivRequest::Ping).await.unwrap(),
                PrivReply::Pong {
                    protocol: Some(PROTOCOL_VERSION),
                }
            );

            let (a2a, c2a, _c2a_closed) = tracked_duplex_pair(Some(2), "duplex-2a");
            accept_tx.send(a2a).unwrap();
            assert_eq!(
                c2a.call_raw(PrivRequest::Ping).await.unwrap(),
                PrivReply::OtherSession { owner: Some(2) }
            );

            let (a2b, c2b, _c2b_closed) = tracked_duplex_pair(Some(3), "duplex-2b");
            accept_tx.send(a2b).unwrap();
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
            ..Default::default()
        });
        let platform: Arc<dyn Platform> = stub.clone();
        let shutdown = Arc::new(Notify::new());
        let (accept_tx, accept_rx) = mpsc::unbounded_channel();
        let accept_rx = Arc::new(Mutex::new(accept_rx));

        let service = serve_pipe_with(
            platform,
            shutdown.clone(),
            Some(2),
            Duration::from_secs(10),
            move || {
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
            let (a1, c1, c1_closed) = tracked_duplex_pair(Some(2), "duplex-1");
            accept_tx.send(a1).unwrap();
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
            c1_closed.notified().await;

            let (a2, c2, _c2_closed) = tracked_duplex_pair(Some(2), "duplex-2");
            accept_tx.send(a2).unwrap();

            tokio::task::yield_now().await;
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
            ..Default::default()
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
            move || {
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
            let (a1, c1, _c1_closed) = tracked_duplex_pair(Some(2), "duplex-1");
            accept_tx.send(a1).unwrap();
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
    async fn delayed_eof_after_peer_close_finishes_and_admits_without_other_session() {
        let stub = Arc::new(StubPlatform::default());
        let platform: Arc<dyn Platform> = stub.clone();
        let shutdown = Arc::new(Notify::new());
        let (accept_tx, accept_rx) = mpsc::unbounded_channel();
        let accept_rx = Arc::new(Mutex::new(accept_rx));

        let service = serve_pipe_with(
            platform,
            shutdown.clone(),
            None,
            Duration::from_secs(10),
            move || {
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
            let (s1_read, s1_write) = tokio::io::split(s1);
            let eof_blocked = Arc::new(Notify::new());
            let eof_release = Arc::new(Notify::new());
            let peer_closed = Arc::new(AtomicBool::new(false));
            let probe_checked = Arc::new(Notify::new());
            let probe_flag = peer_closed.clone();
            let probe_notify = probe_checked.clone();
            let delayed_s1 = tokio::io::join(
                Box::new(DelayedEofRead::new(
                    s1_read,
                    eof_blocked.clone(),
                    eof_release.clone(),
                )) as Box<dyn AsyncRead + Unpin + Send>,
                s1_write,
            );
            let (c1_read, c1_write) = tokio::io::split(c1_stream);
            let c1 =
                PersistentClient::new(Box::new(c1_read), Box::new(c1_write), "duplex-1".to_owned());
            accept_tx
                .send(AcceptedClient {
                    stream: delayed_s1,
                    session: Some(2),
                    peer_closed: Arc::new(move || {
                        let closed = probe_flag.load(Ordering::Acquire);
                        probe_notify.notify_one();
                        closed
                    }),
                })
                .unwrap();
            assert_eq!(
                c1.call_raw(PrivRequest::Ping).await.unwrap(),
                PrivReply::Pong {
                    protocol: Some(PROTOCOL_VERSION),
                }
            );

            peer_closed.store(true, Ordering::Release);
            drop(c1);
            eof_blocked.notified().await;

            let (s2, c2_stream) = tokio::io::duplex(4096);
            let (s2_read, s2_write) = tokio::io::split(s2);
            let c2 = duplex_client(c2_stream, "duplex-2");
            accept_tx
                .send(AcceptedClient {
                    stream: tokio::io::join(
                        Box::new(s2_read) as Box<dyn AsyncRead + Unpin + Send>,
                        s2_write,
                    ),
                    session: Some(2),
                    peer_closed: Arc::new(|| false),
                })
                .unwrap();

            probe_checked.notified().await;
            assert_eq!(stub.stops.load(Ordering::SeqCst), 0);
            eof_release.notify_one();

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
    async fn queued_line_flood_during_hung_rpc_still_triggers_finish_timeout_and_teardown() {
        let start_entered = Arc::new(Notify::new());
        let release_start = Arc::new(Notify::new());
        let stub = Arc::new(StubPlatform {
            stops: AtomicUsize::new(0),
            start_entered: Some(start_entered.clone()),
            release_start: Some(release_start),
            ..Default::default()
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
            move || {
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
            let (s1, mut c1_stream) = tokio::io::duplex(16384);
            accept_tx
                .send(AcceptedClient {
                    stream: s1,
                    session: Some(2),
                    peer_closed: Arc::new(|| false),
                })
                .unwrap();

            let mut start_line = serde_json::to_vec(&WireRequest {
                id: 1,
                client_id: Some(1),
                req: PrivRequest::StartDataPath { plan: test_plan() },
            })
            .unwrap();
            start_line.push(b'\n');
            c1_stream.write_all(&start_line).await.unwrap();
            c1_stream.flush().await.unwrap();
            start_entered.notified().await;

            for id in 2..=21 {
                let mut ping_line = serde_json::to_vec(&WireRequest {
                    id,
                    client_id: Some(1),
                    req: PrivRequest::Ping,
                })
                .unwrap();
                ping_line.push(b'\n');
                c1_stream.write_all(&ping_line).await.unwrap();
            }
            c1_stream.flush().await.unwrap();
            drop(c1_stream);
        };

        run_loop(service, clients).await;
        assert!(stub.stops.load(Ordering::SeqCst) >= 1);
    }

    #[tokio::test]
    async fn client_connecting_during_disconnect_wait_is_served_without_dropping_bound_stream() {
        let stop_entered = Arc::new(Notify::new());
        let release_stop = Arc::new(Notify::new());
        let stub = Arc::new(StubPlatform {
            stop_entered: Some(stop_entered.clone()),
            release_stop: Some(release_stop.clone()),
            ..Default::default()
        });
        let platform: Arc<dyn Platform> = stub.clone();
        let shutdown = Arc::new(Notify::new());
        let bound_queue = Arc::new(std::sync::Mutex::new(std::collections::VecDeque::new()));
        let bound_notify = Arc::new(Notify::new());
        let accept_calls = Arc::new(AtomicUsize::new(0));

        let bound_queue_srv = bound_queue.clone();
        let bound_notify_srv = bound_notify.clone();
        let accept_calls_srv = accept_calls.clone();
        let service = serve_pipe_with(
            platform,
            shutdown.clone(),
            None,
            Duration::from_secs(10),
            move || {
                let n = accept_calls_srv.fetch_add(1, Ordering::SeqCst) + 1;
                let (accepted, client, closed) =
                    tracked_duplex_pair(Some(2), &format!("duplex-{n}"));
                let connect_notify = Arc::new(Notify::new());
                bound_queue_srv
                    .lock()
                    .unwrap()
                    .push_back((client, closed, connect_notify.clone()));
                bound_notify_srv.notify_one();
                async move {
                    connect_notify.notified().await;
                    Ok(accepted)
                }
            },
        );

        let clients = async {
            bound_notify.notified().await;
            let (c1, c1_closed, connect1) = bound_queue.lock().unwrap().pop_front().unwrap();
            connect1.notify_one();
            assert_eq!(
                c1.call_raw(PrivRequest::Ping).await.unwrap(),
                PrivReply::Pong {
                    protocol: Some(PROTOCOL_VERSION),
                }
            );

            bound_notify.notified().await;
            let (c2, _c2_closed, connect2) = bound_queue.lock().unwrap().pop_front().unwrap();

            drop(c1);
            c1_closed.notified().await;
            stop_entered.notified().await;
            assert_eq!(accept_calls.load(Ordering::SeqCst), 2);

            connect2.notify_one();
            let ping2 = tokio::spawn(async move {
                let res = c2.call_raw(PrivRequest::Ping).await;
                (c2, res)
            });
            tokio::task::yield_now().await;
            release_stop.notify_one();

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
    async fn client_connecting_during_disconnect_wait_with_owner_exits_without_serving() {
        let stop_entered = Arc::new(Notify::new());
        let release_stop = Arc::new(Notify::new());
        let stub = Arc::new(StubPlatform {
            stop_entered: Some(stop_entered.clone()),
            release_stop: Some(release_stop.clone()),
            ..Default::default()
        });
        let platform: Arc<dyn Platform> = stub.clone();
        let shutdown = Arc::new(Notify::new());
        let bound_queue = Arc::new(std::sync::Mutex::new(std::collections::VecDeque::new()));
        let bound_notify = Arc::new(Notify::new());
        let accept_calls = Arc::new(AtomicUsize::new(0));

        let bound_queue_srv = bound_queue.clone();
        let bound_notify_srv = bound_notify.clone();
        let accept_calls_srv = accept_calls.clone();
        let service = serve_pipe_with(
            platform,
            shutdown,
            Some(2),
            Duration::from_secs(10),
            move || {
                let n = accept_calls_srv.fetch_add(1, Ordering::SeqCst) + 1;
                let (accepted, client, closed) =
                    tracked_duplex_pair(Some(2), &format!("duplex-{n}"));
                let connect_notify = Arc::new(Notify::new());
                bound_queue_srv
                    .lock()
                    .unwrap()
                    .push_back((client, closed, connect_notify.clone()));
                bound_notify_srv.notify_one();
                async move {
                    connect_notify.notified().await;
                    Ok(accepted)
                }
            },
        );

        let clients = async {
            bound_notify.notified().await;
            let (c1, c1_closed, connect1) = bound_queue.lock().unwrap().pop_front().unwrap();
            connect1.notify_one();
            assert_eq!(
                c1.call_raw(PrivRequest::Ping).await.unwrap(),
                PrivReply::Pong {
                    protocol: Some(PROTOCOL_VERSION),
                }
            );

            bound_notify.notified().await;
            let (c2, _c2_closed, connect2) = bound_queue.lock().unwrap().pop_front().unwrap();

            drop(c1);
            c1_closed.notified().await;
            stop_entered.notified().await;
            assert_eq!(accept_calls.load(Ordering::SeqCst), 2);

            connect2.notify_one();
            let ping2 = tokio::spawn(async move { c2.call_raw(PrivRequest::Ping).await });
            tokio::task::yield_now().await;
            release_stop.notify_one();

            let res = ping2.await.unwrap();
            assert!(
                !matches!(res, Ok(PrivReply::OtherSession { .. })),
                "owner disconnect must not send OtherSession: {res:?}"
            );
            assert!(res.is_err(), "expected closed stream, got {res:?}");
        };

        run_loop(service, clients).await;
        assert!(stub.stops.load(Ordering::SeqCst) >= 1);
    }

    #[tokio::test]
    async fn accept_error_while_connection_active_aborts_conn_and_runs_teardown() {
        let start_entered = Arc::new(Notify::new());
        let release_start = Arc::new(Notify::new());
        let start_dropped = Arc::new(AtomicBool::new(false));
        let stop_saw_aborted_task = Arc::new(AtomicBool::new(false));
        let stub = Arc::new(StubPlatform {
            start_entered: Some(start_entered.clone()),
            release_start: Some(release_start),
            start_dropped: Some(start_dropped.clone()),
            stop_saw_aborted_task: Some(stop_saw_aborted_task.clone()),
            ..Default::default()
        });
        let platform: Arc<dyn Platform> = stub.clone();
        let shutdown = Arc::new(Notify::new());
        let fail_accept = Arc::new(Notify::new());
        let accept_calls = Arc::new(AtomicUsize::new(0));
        let (accepted1, c1, _c1_closed) = tracked_duplex_pair(Some(2), "duplex-1");
        let first_accepted = Arc::new(std::sync::Mutex::new(Some(accepted1)));

        let fail_accept_srv = fail_accept.clone();
        let accept_calls_srv = accept_calls.clone();
        let service = serve_pipe_with(
            platform,
            shutdown,
            Some(2),
            Duration::from_secs(10),
            move || {
                let n = accept_calls_srv.fetch_add(1, Ordering::SeqCst);
                let first = first_accepted.clone();
                let fail = fail_accept_srv.clone();
                async move {
                    if n == 0 {
                        Ok(first.lock().unwrap().take().unwrap())
                    } else {
                        fail.notified().await;
                        Err(anyhow::anyhow!("accept failed"))
                    }
                }
            },
        );

        let clients = async {
            let start_call = tokio::spawn(async move {
                let res = c1
                    .call_raw(PrivRequest::StartDataPath { plan: test_plan() })
                    .await;
                (c1, res)
            });
            start_entered.notified().await;
            fail_accept.notify_one();

            let (_c1, start_res) = start_call.await.unwrap();
            assert!(
                start_res.is_err(),
                "expected aborted active connection to fail in-flight call, got {start_res:?}"
            );
        };

        let (service_res, ()) = tokio::time::timeout(Duration::from_secs(10), async {
            tokio::join!(service, clients)
        })
        .await
        .expect("serve_pipe_with timed out");

        let err = service_res.expect_err("expected accept error to propagate");
        assert!(err.to_string().contains("accept failed"), "got {err:#}");
        assert!(start_dropped.load(Ordering::SeqCst));
        assert!(stop_saw_aborted_task.load(Ordering::SeqCst));
        assert_eq!(stub.stops.load(Ordering::SeqCst), 1);
    }
}
