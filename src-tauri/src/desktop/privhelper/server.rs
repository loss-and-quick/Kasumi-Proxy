//! Root side of privilege separation: serve [`proto`] requests against a real
//! [`Platform`] (the in-helper [`DesktopPlatform`]) over a unix socket.
//!
//! The helper runs as root and owns the data-path; the unprivileged GUI is the
//! only client. Each connection is a sequence of newline-delimited
//! [`PrivRequest`]s, each answered with exactly one [`PrivReply`]. Request handling
//! lives in [`Server::dispatch`] — a method on the owned serving state, so it can be
//! exercised without a socket.

use std::collections::HashMap;
#[cfg(target_os = "linux")]
use std::path::Path;
use std::sync::Arc;
#[cfg(any(target_os = "windows", test))]
use std::sync::atomic::AtomicBool;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::Mutex as AsyncMutex;

use kasumi_backend::platform::{Platform, StopDataPath, TestCore};
use kasumi_log::{ks_debug, ks_warn};

use crate::targets::HELPER as AREA;

use super::proto::{
    PROTOCOL_VERSION, PrivReply, PrivRequest, WireReply, WireRequest, extract_request_id,
};
use super::transport::{BoxRead, BoxWrite};

/// Generous vs the longest single test (~18 s): a core still registered this long
/// after spawn is an orphan, so the sweep can safely reap it.
const TEST_CORE_MAX_LIFETIME: Duration = Duration::from_secs(60);

/// The helper's serving state: the privileged [`Platform`] plus the test cores it
/// has spawned. One instance is shared across every connection, so a `KillTestCore`
/// reaches a core spawned on any connection and the orphan sweep shares the same
/// map. Owning this rather than a process global keeps [`Server::dispatch`] a
/// function of its inputs — each test builds its own `Server`.
pub struct Server {
    platform: Arc<dyn Platform>,
    /// Serializes lifecycle mutations (`BootInit`, `StartDataPath`, `StopDataPath`)
    /// across connections so a cancelled start followed by a stop on a fresh
    /// socket cannot overtake the in-flight start.
    lifecycle_lock: AsyncMutex<()>,
    /// Highest lifecycle request ID seen per `client_id`, checked under
    /// `lifecycle_lock` so a delayed cancelled request on an old socket cannot
    /// execute after a newer lifecycle request from the same client.
    last_lifecycle: AsyncMutex<HashMap<u64, u64>>,
    /// Test cores spawned via `SpawnTestCore`, keyed by handle. The GUI releases each
    /// with `KillTestCore`; the orphan sweep backstops a GUI that vanishes mid-test.
    test_cores: AsyncMutex<HashMap<u64, Box<dyn TestCore>>>,
    /// Monotonic source of test-core handles.
    next_handle: AtomicU64,
    /// The unprivileged GUI user runtime files created by the privileged data-path
    /// are handed back to (see [`Server::hand_files_to_owner`]). `None` for a
    /// same-user run (tests, or a caps-only wrapper already running as the user).
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    owner_uid: Option<u32>,
}

impl Server {
    /// Wrap a platform for serving. `Arc` so connections and orphan-sweep tasks share
    /// the one registry. `owner_uid` is the unprivileged user helper-created files are
    /// handed to; `None` where the helper runs as that user already.
    pub fn new(platform: Arc<dyn Platform>, owner_uid: Option<u32>) -> Arc<Self> {
        Arc::new(Self {
            platform,
            lifecycle_lock: AsyncMutex::new(()),
            last_lifecycle: AsyncMutex::new(HashMap::new()),
            test_cores: AsyncMutex::new(HashMap::new()),
            next_handle: AtomicU64::new(1),
            owner_uid,
        })
    }

    /// Map one request to its reply by calling into the platform. Errors are folded
    /// into `PrivReply::Err` so a failing operation never drops the connection.
    pub async fn dispatch(self: &Arc<Self>, req: PrivRequest) -> PrivReply {
        self.dispatch_request(None, None, req).await
    }

    pub(crate) async fn dispatch_request(
        self: &Arc<Self>,
        client_id: Option<u64>,
        req_id: Option<u64>,
        req: PrivRequest,
    ) -> PrivReply {
        let is_lifecycle = matches!(
            req,
            PrivRequest::BootInit
                | PrivRequest::StartDataPath { .. }
                | PrivRequest::StopDataPath { .. }
        );
        let lifecycle_guard = if is_lifecycle {
            let guard = self.lifecycle_lock.lock().await;
            if let (Some(cid), Some(rid)) = (client_id, req_id) {
                let mut last = self.last_lifecycle.lock().await;
                if let Some(&prev) = last.get(&cid)
                    && rid <= prev
                {
                    ks_warn!(
                        AREA,
                        "rejecting stale lifecycle request {rid} for client {cid} (superseded by {prev})"
                    );
                    return PrivReply::Err {
                        message: format!("stale lifecycle request {rid} superseded by {prev}"),
                    };
                }
                last.insert(cid, rid);
            }
            Some(guard)
        } else {
            None
        };
        // Which helper-created files this request leaves behind, resolved before `req`
        // is consumed so they can be handed to the GUI owner once it is handled.
        #[cfg(target_os = "linux")]
        let handoff = Handoff::for_request(&req);
        let reply = match req {
            PrivRequest::Ping => PrivReply::Pong {
                protocol: Some(PROTOCOL_VERSION),
            },
            PrivRequest::BootInit => to_reply(self.platform.boot_init().await),
            PrivRequest::StartDataPath { plan } => {
                // The helper never starts a core from a caller-named path:
                // a launch config is accepted only at the one runtime path
                // this platform derives for the engine. Anything else is a
                // confused (or hostile) GUI asking the privileged side to
                // execute a config it did not materialize.
                match &plan.launch_config {
                    Some(path) if *path != self.platform.paths().runtime_config(plan.engine) => {
                        PrivReply::Err {
                            message: format!(
                                "refusing a launch config outside the runtime path: {}",
                                path.display()
                            ),
                        }
                    }
                    _ => to_reply(self.platform.start_data_path(&plan).await),
                }
            }
            PrivRequest::StopDataPath { keep_service_state } => to_reply(
                self.platform
                    .stop_data_path(StopDataPath { keep_service_state })
                    .await,
            ),
            PrivRequest::ServiceState => match self.platform.service_state().await {
                Ok(s) => PrivReply::State(s),
                Err(e) => PrivReply::Err {
                    message: e.to_string(),
                },
            },
            PrivRequest::RunningRoot => PrivReply::RunningRoot {
                root: self.platform.running_root().await,
            },
            PrivRequest::ProxyStatus => match self.platform.proxy_status().await {
                Ok(p) => PrivReply::Proxy {
                    running: p.running,
                    socks_port: p.socks_port,
                    http_port: p.http_port,
                    force_port: Some(p.force_port),
                },
                Err(e) => PrivReply::Err {
                    message: e.to_string(),
                },
            },
            PrivRequest::DataPathHealthy => PrivReply::Healthy {
                healthy: self.platform.data_path_healthy().await,
            },
            PrivRequest::SpawnTestCore {
                engine,
                port,
                config,
            } => match self.platform.spawn_test_core(engine, port, &config).await {
                Ok(core) => {
                    let handle = self.next_handle.fetch_add(1, Ordering::Relaxed);
                    self.test_cores.lock().await.insert(handle, core);
                    // Backstop: reap the core if the GUI never sends KillTestCore.
                    let server = self.clone();
                    tokio::spawn(async move {
                        tokio::time::sleep(TEST_CORE_MAX_LIFETIME).await;
                        if let Some(mut c) = server.test_cores.lock().await.remove(&handle) {
                            ks_warn!(AREA, "orphan test core {handle} swept after timeout");
                            c.kill().await;
                        }
                    });
                    PrivReply::TestCoreSpawned { handle }
                }
                Err(e) => PrivReply::Err {
                    message: e.to_string(),
                },
            },
            PrivRequest::KillTestCore { handle } => {
                if let Some(mut c) = self.test_cores.lock().await.remove(&handle) {
                    c.kill().await;
                }
                PrivReply::Ok
            }
            PrivRequest::TcpPing {
                host,
                port,
                timeout_ms,
            } => PrivReply::Latency {
                ms: self
                    .platform
                    .tcp_ping(&host, port, Duration::from_millis(timeout_ms))
                    .await,
            },
            PrivRequest::ProbeTlsCert {
                host,
                port,
                sni,
                alpn,
                insecure,
                disable_sni,
            } => PrivReply::TlsCert {
                cert: self
                    .platform
                    .probe_tls_cert(&host, port, sni.as_deref(), &alpn, insecure, disable_sni)
                    .await
                    .ok()
                    .map(Box::new),
            },
        };
        #[cfg(target_os = "linux")]
        self.hand_files_to_owner(handoff).await;
        drop(lifecycle_guard);
        reply
    }
}

/// The helper-created files one request leaves behind, so [`Server::hand_files_to_owner`]
/// can chown exactly those to the GUI user after the request is handled.
#[cfg(target_os = "linux")]
enum Handoff {
    /// Nothing helper-owned was written.
    None,
    /// The ephemeral run-dir state, engine configs and core logs of a data-path
    /// start/stop (the fixed [`DesktopPaths::helper_owned_files`] list).
    RuntimeFiles,
    /// A single test core's config and log, derived from its port inside the
    /// helper-owned runtime directory (never a caller-chosen path).
    TestFiles(u16),
}

#[cfg(target_os = "linux")]
impl Handoff {
    fn for_request(req: &PrivRequest) -> Self {
        match req {
            PrivRequest::StartDataPath { .. } | PrivRequest::StopDataPath { .. } => {
                Handoff::RuntimeFiles
            }
            PrivRequest::SpawnTestCore { port, .. } => Handoff::TestFiles(*port),
            _ => Handoff::None,
        }
    }
}

/// The uid to hand files to: the owner, unless it is our own euid (a caps-only
/// wrapper runs as the GUI user already, so chowning would be a needless no-op).
#[cfg(target_os = "linux")]
fn hand_off_target(owner_uid: Option<u32>, euid: u32) -> Option<u32> {
    owner_uid.filter(|&uid| uid != euid)
}

/// Chown `path` to `uid` without following any symlink component. When
/// `trusted_root` is provided and `path` is under it, the path is resolved
/// descriptor-relative with `openat` + `O_NOFOLLOW` at each component so a
/// symlinked ancestor (not just a symlinked leaf) cannot redirect the chown
/// outside the helper-owned runtime directory. Missing files and type/symlink
/// errors are ignored — handoff is best-effort per file.
#[cfg(target_os = "linux")]
fn chown_nofollow(path: &Path, trusted_root: Option<&Path>, uid: u32) {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::{AsRawFd, FromRawFd};

    fn open_nofollow_path(c_path: &CString, dir: bool) -> Result<std::fs::File, std::io::Error> {
        let mut flags = libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        if dir {
            flags |= libc::O_DIRECTORY;
        }
        let fd = unsafe { libc::open(c_path.as_ptr(), flags) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(unsafe { std::fs::File::from_raw_fd(fd) })
    }

    fn openat_nofollow(
        dirfd: i32,
        name: &std::ffi::OsStr,
        dir: bool,
    ) -> Result<std::fs::File, std::io::Error> {
        let Ok(c_name) = CString::new(name.as_bytes()) else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "invalid path component",
            ));
        };
        let mut flags = libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        if dir {
            flags |= libc::O_DIRECTORY;
        }
        let fd = unsafe { libc::openat(dirfd, c_name.as_ptr(), flags) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(unsafe { std::fs::File::from_raw_fd(fd) })
    }

    // If we have a trusted root and the path is under it, resolve relative to the
    // root so no intermediate symlink is followed.
    if let Some(root) = trusted_root
        && let Ok(rel) = path.strip_prefix(root)
    {
        let Ok(c_root) = CString::new(root.as_os_str().as_bytes()) else {
            return;
        };
        let root_file = match open_nofollow_path(&c_root, true) {
            Ok(f) => f,
            Err(e) => {
                if e.raw_os_error() == Some(libc::ELOOP) {
                    ks_warn!(AREA, "refusing to chown symlinked helper runtime dir");
                }
                return;
            }
        };
        let components: Vec<_> = rel
            .components()
            .filter_map(|c| match c {
                std::path::Component::Normal(s) => Some(s),
                _ => None,
            })
            .collect();
        if components.is_empty() {
            let _ = unsafe { libc::fchown(root_file.as_raw_fd(), uid, u32::MAX) };
            return;
        }
        let mut cur = root_file;
        for (i, comp) in components.iter().enumerate() {
            let last = i + 1 == components.len();
            match openat_nofollow(cur.as_raw_fd(), comp, false) {
                Ok(f) => {
                    if last {
                        let _ = unsafe { libc::fchown(f.as_raw_fd(), uid, u32::MAX) };
                        return;
                    }
                    cur = f;
                }
                Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
                    ks_warn!(AREA, "refusing to chown symlinked helper file");
                    return;
                }
                Err(_) if last => {
                    // Maybe a directory leaf.
                    match openat_nofollow(cur.as_raw_fd(), comp, true) {
                        Ok(f) => {
                            let _ = unsafe { libc::fchown(f.as_raw_fd(), uid, u32::MAX) };
                        }
                        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
                            ks_warn!(AREA, "refusing to chown symlinked helper file");
                        }
                        Err(_) => {}
                    }
                    return;
                }
                Err(_) => return,
            }
        }
        return;
    }

    // Fallback (no trusted root): open by full path with O_NOFOLLOW (leaf only).
    let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
        return;
    };
    match open_nofollow_path(&c_path, false) {
        Ok(f) => {
            let _ = unsafe { libc::fchown(f.as_raw_fd(), uid, u32::MAX) };
        }
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
            ks_warn!(AREA, "refusing to chown symlinked helper file");
        }
        Err(_) => {
            if let Ok(f) = open_nofollow_path(&c_path, true) {
                let _ = unsafe { libc::fchown(f.as_raw_fd(), uid, u32::MAX) };
            }
        }
    }
}

#[cfg(target_os = "linux")]
impl Server {
    /// Chown the files a just-handled request left behind to the GUI owner, so an
    /// unprivileged in-process data-path owner can later read/replace them without
    /// EACCES. Missing files and per-file errors are ignored (a file the run didn't
    /// create is normal); only the exact known paths are touched — the regular-file
    /// list plus the app-owned run-dir inodes (create/unlink rights live on the
    /// containing directory, not the files) — never anything recursive. Each file
    /// is opened with `O_NOFOLLOW` so a planted symlink cannot redirect the chown.
    async fn hand_files_to_owner(&self, handoff: Handoff) {
        let Some(uid) = hand_off_target(self.owner_uid, unsafe { libc::geteuid() }) else {
            return;
        };
        let (files, run_dir, data_dir) = match handoff {
            Handoff::None => return,
            Handoff::TestFiles(port) => match crate::desktop::paths::DesktopPaths::resolve() {
                Ok(paths) => {
                    let run_dir = paths.backend.run_dir.clone();
                    (
                        vec![
                            paths.backend.test_config(port),
                            paths.backend.test_log(port),
                        ],
                        run_dir,
                        paths.backend.data_dir.clone(),
                    )
                }
                Err(e) => {
                    ks_warn!(
                        AREA,
                        "could not resolve paths to hand test files to the owner: {e}"
                    );
                    return;
                }
            },
            Handoff::RuntimeFiles => match crate::desktop::paths::DesktopPaths::resolve() {
                Ok(paths) => {
                    let run_dir = paths.backend.run_dir.clone();
                    let data_dir = paths.backend.data_dir.clone();
                    let mut all = paths.helper_owned_files();
                    all.extend(paths.helper_owned_dirs());
                    (all, run_dir, data_dir)
                }
                Err(e) => {
                    ks_warn!(
                        AREA,
                        "could not resolve paths to hand files to the owner: {e}"
                    );
                    return;
                }
            },
        };
        for path in files {
            let root = if path.starts_with(&run_dir) {
                Some(run_dir.as_path())
            } else if path.starts_with(&data_dir) {
                Some(data_dir.as_path())
            } else {
                None
            };
            chown_nofollow(&path, root, uid);
        }
    }
}

/// `Ok(())` → `PrivReply::Ok`, otherwise the error. A saved-state read failure keeps
/// its code, so the GUI can map it onto the state command error; every other failure
/// is stringified.
fn to_reply(r: anyhow::Result<()>) -> PrivReply {
    match r {
        Ok(()) => PrivReply::Ok,
        Err(e) => match e.downcast::<kasumi_core::state::StateReadError>() {
            Ok(state) => PrivReply::StateErr {
                code: state.code,
                message: state.message,
            },
            Err(other) => PrivReply::Err {
                message: other.to_string(),
            },
        },
    }
}

/// Bind `socket_path` and serve requests against `platform` until the process
/// exits. Removes any stale socket first. Connections are served concurrently;
/// within a connection requests are answered in order.
///
/// `owner_uid` is the unprivileged user that may drive the helper: the socket is
/// `chown`ed to it and locked to `0600`, so that user can connect but no other
/// local account can reach the root data-path. `None` leaves the socket owned by
/// the running user (tests, or a same-user run).
#[cfg(unix)]
pub async fn serve(
    platform: Arc<dyn Platform>,
    socket_path: &str,
    owner_uid: Option<u32>,
) -> anyhow::Result<()> {
    use anyhow::Context;
    use tokio::net::UnixListener;

    let _ = tokio::fs::remove_file(socket_path).await;
    let listener = UnixListener::bind(socket_path)
        .with_context(|| format!("bind privilege-helper socket {socket_path}"))?;
    // Lock the socket to 0600 right after bind rather than toggling the process-global
    // umask around it — a mask that any concurrent file creation on another thread
    // would inherit. The bind→restrict window is harmless: connecting to a unix socket
    // needs write permission, which the helper's inherited (pkexec) 022 umask denies
    // group/other, and `restrict_socket` pins 0600 immediately regardless.
    restrict_socket(socket_path, owner_uid)
        .with_context(|| format!("restrict privilege-helper socket {socket_path}"))?;
    let server = Server::new(platform, owner_uid);
    loop {
        let (stream, _addr) = listener.accept().await?;
        let (read, write) = tokio::io::split(stream);
        let server = server.clone();
        tokio::spawn(async move {
            if let Err(e) = serve_conn(server, Box::new(read), Box::new(write)).await {
                ks_warn!(AREA, "connection ended: {e}");
            }
        });
    }
}

/// Lock the freshly-bound socket to the owning user: `0600` so only its owner can
/// connect, and `chown` to `owner_uid` so that owner is the unprivileged GUI user
/// rather than root (which bound it).
#[cfg(unix)]
fn restrict_socket(socket_path: &str, owner_uid: Option<u32>) -> anyhow::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o600))?;
    if let Some(uid) = owner_uid {
        // Leave the gid untouched — 0600 already excludes group/other, so the
        // user's (unknown here) primary group is immaterial.
        std::os::unix::fs::chown(socket_path, Some(uid), None)?;
    }
    Ok(())
}

/// Read requests line by line off one connection and write one reply per request.
/// Transport-neutral: the caller supplies the already-split halves (a unix socket
/// on Linux, a named pipe on Windows).
pub(crate) async fn serve_conn(
    server: Arc<Server>,
    read: BoxRead,
    mut write: BoxWrite,
) -> anyhow::Result<()> {
    let mut lines = BufReader::new(read).lines();
    while let Some(line) = lines.next_line().await? {
        if line.trim().is_empty() {
            continue;
        }
        handle_line(&server, &line, &mut write).await?;
    }
    Ok(())
}

async fn handle_line(server: &Arc<Server>, line: &str, write: &mut BoxWrite) -> anyhow::Result<()> {
    let wire_reply = match serde_json::from_str::<WireRequest>(line) {
        Ok(wire) => {
            ks_debug!(AREA, "request {}: {:?}", wire.id, wire.req);
            let reply = server
                .dispatch_request(wire.client_id, Some(wire.id), wire.req)
                .await;
            WireReply {
                id: Some(wire.id),
                reply,
            }
        }
        Err(_) if is_legacy_ping(line) => {
            ks_debug!(AREA, "legacy ping without id");
            WireReply {
                id: None,
                reply: PrivReply::Pong {
                    protocol: Some(PROTOCOL_VERSION),
                },
            }
        }
        Err(e) => {
            ks_warn!(AREA, "malformed request: {e}");
            WireReply {
                id: extract_request_id(line),
                reply: PrivReply::Err {
                    message: format!("malformed request: {e}"),
                },
            }
        }
    };
    if let PrivReply::Err { message } = &wire_reply.reply {
        ks_warn!(AREA, "reply error: {message}");
    }
    let mut buf = serde_json::to_vec(&wire_reply)?;
    buf.push(b'\n');
    write.write_all(&buf).await?;
    write.flush().await?;
    Ok(())
}

#[cfg(any(target_os = "windows", test))]
pub(crate) type PeerClosedProbe = Arc<dyn Fn() -> bool + Send + Sync>;

/// Active single-client connection whose read EOF is observed independently of
/// in-flight request dispatch so overlapping reconnects can coordinate teardown.
#[cfg(any(target_os = "windows", test))]
pub(crate) struct ActiveConn {
    task: Option<tokio::task::JoinHandle<()>>,
    pub(crate) session: Option<u32>,
    disconnected: Arc<AtomicBool>,
    disconnect_notify: Arc<tokio::sync::Notify>,
    finished: Arc<AtomicBool>,
    finish_notify: Arc<tokio::sync::Notify>,
    peer_closed: PeerClosedProbe,
}

#[cfg(any(target_os = "windows", test))]
impl Drop for ActiveConn {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

#[cfg(any(target_os = "windows", test))]
impl ActiveConn {
    pub(crate) fn is_finished(&self) -> bool {
        self.finished.load(Ordering::Acquire)
            || self
                .task
                .as_ref()
                .is_some_and(tokio::task::JoinHandle::is_finished)
    }

    pub(crate) fn is_disconnected_or_finished(&self) -> bool {
        self.disconnected.load(Ordering::Acquire) || self.is_finished()
    }

    pub(crate) fn is_peer_closed(&self) -> bool {
        (self.peer_closed)()
    }

    pub(crate) async fn wait_finished(&self) {
        let notified = self.finish_notify.notified();
        tokio::pin!(notified);
        loop {
            notified.as_mut().enable();
            if self.is_finished() {
                return;
            }
            notified.as_mut().await;
            notified.set(self.finish_notify.notified());
        }
    }

    pub(crate) async fn wait_disconnected_or_finished(&self) {
        let disc = self.disconnect_notify.notified();
        let fin = self.finish_notify.notified();
        tokio::pin!(disc);
        tokio::pin!(fin);
        loop {
            disc.as_mut().enable();
            fin.as_mut().enable();
            if self.is_disconnected_or_finished() {
                return;
            }
            tokio::select! {
                _ = disc.as_mut() => {
                    disc.set(self.disconnect_notify.notified());
                }
                _ = fin.as_mut() => {
                    fin.set(self.finish_notify.notified());
                }
            }
        }
    }

    pub(crate) async fn finish(mut self) {
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }

    pub(crate) async fn abort_and_wait(mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
            let _ = task.await;
        }
    }
}

#[cfg(any(target_os = "windows", test))]
pub(crate) fn spawn_active_conn(
    server: Arc<Server>,
    read: BoxRead,
    mut write: BoxWrite,
    session: Option<u32>,
    peer_closed: PeerClosedProbe,
) -> ActiveConn {
    let disconnected = Arc::new(AtomicBool::new(false));
    let disconnect_notify = Arc::new(tokio::sync::Notify::new());
    let finished = Arc::new(AtomicBool::new(false));
    let finish_notify = Arc::new(tokio::sync::Notify::new());

    let (line_tx, mut line_rx) = tokio::sync::mpsc::channel::<anyhow::Result<String>>(16);
    let reader_disconnected = disconnected.clone();
    let reader_notify = disconnect_notify.clone();
    let reader_task = tokio::spawn(async move {
        let mut lines = BufReader::new(read).lines();
        loop {
            match lines.next_line().await {
                Ok(Some(line)) => match line_tx.try_send(Ok(line)) {
                    Ok(()) => {}
                    Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                        ks_warn!(
                            AREA,
                            "client exceeded queued request limit; closing connection"
                        );
                        break;
                    }
                    Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => break,
                },
                Ok(None) => break,
                Err(e) => {
                    reader_disconnected.store(true, Ordering::Release);
                    reader_notify.notify_waiters();
                    let _ = line_tx.try_send(Err(e.into()));
                    break;
                }
            }
        }
        reader_disconnected.store(true, Ordering::Release);
        reader_notify.notify_waiters();
    });

    let task_finished = finished.clone();
    let task_notify = finish_notify.clone();
    let task = tokio::spawn(async move {
        struct FinishGuard {
            reader: tokio::task::JoinHandle<()>,
            finished: Arc<AtomicBool>,
            notify: Arc<tokio::sync::Notify>,
        }
        impl Drop for FinishGuard {
            fn drop(&mut self) {
                self.reader.abort();
                self.finished.store(true, Ordering::Release);
                self.notify.notify_waiters();
            }
        }
        let _guard = FinishGuard {
            reader: reader_task,
            finished: task_finished,
            notify: task_notify,
        };

        while let Some(item) = line_rx.recv().await {
            match item {
                Ok(line) => {
                    if line.trim().is_empty() {
                        continue;
                    }
                    if let Err(e) = handle_line(&server, &line, &mut write).await {
                        ks_warn!(AREA, "connection ended: {e}");
                        break;
                    }
                }
                Err(e) => {
                    ks_warn!(AREA, "connection ended: {e}");
                    break;
                }
            }
        }
    });

    ActiveConn {
        task: Some(task),
        session,
        disconnected,
        disconnect_notify,
        finished,
        finish_notify,
        peer_closed,
    }
}

fn is_legacy_ping(line: &str) -> bool {
    matches!(
        serde_json::from_str::<PrivRequest>(line),
        Ok(PrivRequest::Ping)
    ) && serde_json::from_str::<serde_json::Value>(line)
        .ok()
        .is_some_and(|v| v.get("id").is_none())
}

#[cfg(test)]
mod serve_conn_tests {
    use async_trait::async_trait;
    use kasumi_backend::net::ProxyStatus;
    use kasumi_backend::platform::{BackendPaths, Engine, PlatformCapabilities, StopDataPath};
    use kasumi_core::contract::ServiceState;
    use kasumi_core::data_path_plan::{DataPathPlan, HostTraits};

    use super::*;

    struct DummyPlatform;

    #[async_trait]
    impl Platform for DummyPlatform {
        fn paths(&self) -> &BackendPaths {
            unimplemented!()
        }
        fn host_traits(&self) -> HostTraits {
            unimplemented!()
        }
        async fn start_data_path(&self, _plan: &DataPathPlan) -> anyhow::Result<()> {
            Ok(())
        }
        async fn stop_data_path(&self, _opts: StopDataPath) -> anyhow::Result<()> {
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

    #[tokio::test]
    async fn serve_conn_echoes_id_and_preserves_id_on_malformed_requests() {
        let (client_stream, server_stream) = tokio::io::duplex(4096);
        let (srv_read, srv_write) = tokio::io::split(server_stream);
        let (cli_read, mut cli_write) = tokio::io::split(client_stream);

        let server = Server::new(Arc::new(DummyPlatform), None);
        let task = tokio::spawn(serve_conn(server, Box::new(srv_read), Box::new(srv_write)));

        let mut lines = BufReader::new(cli_read).lines();

        cli_write
            .write_all(b"{\"id\":11,\"op\":\"ping\"}\n")
            .await
            .unwrap();
        cli_write
            .write_all(b"{\"id\":12,\"op\":\"unknown_op\"}\n")
            .await
            .unwrap();
        cli_write.write_all(b"{not json\n").await.unwrap();
        cli_write.flush().await.unwrap();
        cli_write.shutdown().await.unwrap();

        let r1: WireReply =
            serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
        assert_eq!(
            r1,
            WireReply {
                id: Some(11),
                reply: PrivReply::Pong {
                    protocol: Some(PROTOCOL_VERSION),
                },
            }
        );

        let r2: WireReply =
            serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
        assert_eq!(r2.id, Some(12));
        assert!(matches!(r2.reply, PrivReply::Err { .. }));

        let r3: WireReply =
            serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
        assert_eq!(r3.id, None);
        assert!(matches!(r3.reply, PrivReply::Err { .. }));

        task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn serve_conn_answers_legacy_ping_without_id_and_rejects_other_idless_requests() {
        let (client_stream, server_stream) = tokio::io::duplex(4096);
        let (srv_read, srv_write) = tokio::io::split(server_stream);
        let (cli_read, mut cli_write) = tokio::io::split(client_stream);

        let server = Server::new(Arc::new(DummyPlatform), None);
        let task = tokio::spawn(serve_conn(server, Box::new(srv_read), Box::new(srv_write)));

        let mut lines = BufReader::new(cli_read).lines();

        cli_write.write_all(b"{\"op\":\"ping\"}\n").await.unwrap();
        cli_write
            .write_all(b"{\"op\":\"boot_init\"}\n")
            .await
            .unwrap();
        cli_write.flush().await.unwrap();
        cli_write.shutdown().await.unwrap();

        let raw_ping = lines.next_line().await.unwrap().unwrap();
        assert_eq!(
            raw_ping,
            format!(r#"{{"reply":"pong","protocol":{PROTOCOL_VERSION}}}"#)
        );
        let ping_reply: WireReply = serde_json::from_str(&raw_ping).unwrap();
        assert_eq!(
            ping_reply,
            WireReply {
                id: None,
                reply: PrivReply::Pong {
                    protocol: Some(PROTOCOL_VERSION),
                },
            }
        );

        let boot_reply: WireReply =
            serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
        assert_eq!(boot_reply.id, None);
        assert!(matches!(boot_reply.reply, PrivReply::Err { .. }));

        task.await.unwrap().unwrap();
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use kasumi_backend::net::ProxyStatus;
    use kasumi_backend::platform::{BackendPaths, Engine, PlatformCapabilities};
    use kasumi_core::contract::ServiceState;
    use kasumi_core::data_path_plan::{DataPathPlan, HostTraits};
    use std::sync::Mutex;

    #[test]
    fn a_state_read_failure_keeps_its_code_across_the_reply() {
        // The GUI maps this back to a state command error; an ordinary failure stays
        // a plain message.
        let reply = to_reply(Err(anyhow::Error::new(
            kasumi_core::state::StateReadError {
                code: kasumi_core::state::StateReadErrorCode::SchemaTooNew,
                message: "app-state.json: newer schema".into(),
            },
        )));
        assert!(matches!(reply, PrivReply::StateErr { .. }), "{reply:?}");

        let reply = to_reply(Err(anyhow::anyhow!("boom")));
        assert!(matches!(reply, PrivReply::Err { .. }), "{reply:?}");
    }

    /// Minimal platform that records SpawnTestCore calls and returns a dummy core.
    struct RecordingPlatform {
        spawned: Mutex<Vec<(u16, String)>>,
        started: Mutex<Vec<Option<std::path::PathBuf>>>,
        paths: BackendPaths,
    }

    impl RecordingPlatform {
        fn new() -> Arc<Self> {
            let root =
                std::env::temp_dir().join(format!("kasumi-privhelper-test-{}", std::process::id()));
            Arc::new(Self {
                spawned: Mutex::new(Vec::new()),
                started: Mutex::new(Vec::new()),
                paths: BackendPaths {
                    data_dir: root.clone(),
                    srs_dir: root.join("srs"),
                    dat_dir: root.join("dat"),
                    app_state: root.join("app-state.json"),
                    profiles: root.join("profiles.json"),
                    xray_config: root.join("xray.json"),
                    singbox_config: root.join("singbox.json"),
                    run_dir: root.join("run"),
                    ws_info: root.join("ws.json"),
                    webroot: None,
                },
            })
        }
    }

    struct DummyTestCore;

    #[async_trait]
    impl TestCore for DummyTestCore {
        async fn kill(&mut self) {}
    }

    #[async_trait]
    impl Platform for RecordingPlatform {
        fn paths(&self) -> &BackendPaths {
            &self.paths
        }
        fn host_traits(&self) -> HostTraits {
            unimplemented!()
        }
        async fn start_data_path(&self, plan: &DataPathPlan) -> anyhow::Result<()> {
            self.started
                .lock()
                .unwrap()
                .push(plan.launch_config.clone());
            Ok(())
        }
        async fn stop_data_path(&self, _opts: StopDataPath) -> anyhow::Result<()> {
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
        async fn spawn_test_core(
            &self,
            _engine: Engine,
            port: u16,
            config: &str,
        ) -> anyhow::Result<Box<dyn TestCore>> {
            self.spawned.lock().unwrap().push((port, config.to_owned()));
            Ok(Box::new(DummyTestCore))
        }
    }

    #[tokio::test]
    async fn launch_config_paths_are_derived_never_caller_named() {
        // The helper accepts a launch config only at the runtime path it
        // derives itself for the engine; any other path is refused before
        // the platform is touched.
        let platform = RecordingPlatform::new();
        let server = Server::new(platform.clone(), None);
        let host = HostTraits {
            proxy_modes: true,
            app_routing: kasumi_core::data_path_plan::AppRouting::PerProcess,
        };
        let mut plan = DataPathPlan::resolve(
            kasumi_core::enums::CoreEngine::SingBox,
            &kasumi_core::state::AdvancedSettings::default(),
            host,
        );
        plan.launch_config = Some(std::path::PathBuf::from("/tmp/evil.json"));
        let reply = server
            .dispatch(PrivRequest::StartDataPath { plan: plan.clone() })
            .await;
        assert!(
            matches!(&reply, PrivReply::Err { message } if message.contains("runtime path")),
            "an arbitrary launch path is rejected: {reply:?}"
        );
        assert!(
            platform.started.lock().unwrap().is_empty(),
            "the platform was never asked to start"
        );

        let derived = platform.paths.runtime_config(plan.engine);
        plan.launch_config = Some(derived.clone());
        let reply = server.dispatch(PrivRequest::StartDataPath { plan }).await;
        assert!(
            matches!(reply, PrivReply::Ok),
            "the derived runtime path is accepted: {reply:?}"
        );
        assert_eq!(platform.started.lock().unwrap().as_slice(), [Some(derived)]);
    }

    #[test]
    fn hand_off_skips_a_same_user_run() {
        // No owner set, or an owner that is our own euid: nothing to hand off.
        assert_eq!(hand_off_target(None, 1000), None);
        assert_eq!(hand_off_target(Some(1000), 1000), None);
        // A distinct unprivileged owner while running privileged: hand off to it.
        assert_eq!(hand_off_target(Some(1000), 0), Some(1000));
    }

    #[test]
    fn handoff_classifies_file_creating_requests() {
        assert!(matches!(
            Handoff::for_request(&PrivRequest::StopDataPath {
                keep_service_state: false,
            }),
            Handoff::RuntimeFiles
        ));
        assert!(matches!(
            Handoff::for_request(&PrivRequest::SpawnTestCore {
                engine: kasumi_backend::platform::Engine::Xray,
                port: 43210,
                config: "{}".into(),
            }),
            Handoff::TestFiles(43210)
        ));
        assert!(matches!(
            Handoff::for_request(&PrivRequest::Ping),
            Handoff::None
        ));
    }

    /// Acceptance #1: no caller-selected path crosses the boundary. The helper
    /// derives test config/log from the port inside its own runtime directory;
    /// the protocol carries only (engine, port, config), never a filesystem path.
    #[tokio::test]
    async fn spawn_test_core_uses_helper_owned_port_paths() {
        let platform = RecordingPlatform::new();
        let server = Server::new(platform.clone(), None);
        let reply = server
            .dispatch(PrivRequest::SpawnTestCore {
                engine: kasumi_backend::platform::Engine::Xray,
                port: 43210,
                config: r#"{"log":{}}"#.into(),
            })
            .await;
        assert!(
            matches!(reply, PrivReply::TestCoreSpawned { handle: 1 }),
            "valid port-based spawn should succeed, got: {reply:?}"
        );
        assert_eq!(
            *platform.spawned.lock().unwrap(),
            vec![(43210u16, r#"{"log":{}}"#.to_string())],
            "platform must receive only the port/config, never caller paths"
        );
    }
}
