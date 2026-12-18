//! Shared test scaffolding: a [`Platform`] backed by a tempdir, and a couple of
//! sample profiles. Compiled only under `cfg(test)`.

use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use async_trait::async_trait;
use tempfile::TempDir;

use kasumi_core::contract::{RunState, ServiceState};
use kasumi_core::enums::CoreEngine;
use kasumi_core::profile::{Profile, Protocol};
use kasumi_core::request_identity::DeviceFacts;
use kasumi_core::share::parse_share_link;

use crate::net::ProxyStatus;
use crate::platform::{
    BackendPaths, Engine, InstalledCores, Platform, PlatformCapabilities, StopDataPath,
};
use kasumi_core::data_path_plan::{AppRouting, DataPathPlan, HostTraits};

/// What the identity hooks of [`TestPlatform`] return, and the calls they saw.
#[derive(Default)]
pub struct IdentityFixture {
    pub facts: DeviceFacts,
    pub stored_ssaid: Option<String>,
    pub user_key: Option<String>,
    pub machine_id: Option<String>,
    pub calls: Vec<String>,
}

#[derive(Clone, Debug)]
struct IoFault {
    kind: std::io::ErrorKind,
    path_match: Option<String>,
}

#[derive(Default)]
struct IoFaults {
    read: Option<IoFault>,
    write: Option<IoFault>,
    remove: Option<IoFault>,
    sync_dir: Option<IoFault>,
    rename: Option<IoFault>,
}

/// What [`TestPlatform::service_state`] reports, so a test can drive the
/// difference between an unavailable observation and a confirmed exit.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub enum ServiceStateBehavior {
    /// An engine is running (the ordinary case).
    #[default]
    EngineRunning,
    /// A successful report that names no engine: the core is confirmed gone.
    EngineGone,
    /// The status request itself fails, as a helper that is unreachable or
    /// still reconnecting does: unavailable evidence, not proof of exit.
    Unavailable,
    /// The status request stalls for this long before answering.
    Stalled(std::time::Duration),
}

fn check_fault(slot: &Option<IoFault>, path: &std::path::Path, op: &str) -> std::io::Result<()> {
    let Some(fault) = slot else {
        return Ok(());
    };
    if let Some(needle) = &fault.path_match
        && !path.to_string_lossy().contains(needle.as_str())
    {
        return Ok(());
    }
    Err(std::io::Error::new(
        fault.kind,
        format!("injected {op} failure on {}", path.display()),
    ))
}

/// A `Platform` whose paths live in a tempdir. `core_path` points under a `bin/`
/// dir that doesn't exist, so diagnostics that require a real core binary take
/// their failure path deterministically.
pub struct TestPlatform {
    paths: BackendPaths,
    bin_dir: PathBuf,
    /// Filenames handed to `convert_asset`, in call order.
    converted: Mutex<Vec<String>>,
    /// When set, `convert_asset` errors — for the asset-update rollback path.
    convert_fails: AtomicBool,
    identity: Mutex<IdentityFixture>,
    /// What `unavailable_protocols` reports; none unless a test sets it.
    unavailable: Mutex<&'static [Protocol]>,
    /// Engines `tune_config` was called for, in order.
    tuned: Mutex<Vec<CoreEngine>>,
    io_faults: Mutex<IoFaults>,
    /// When set, `tcp_ping` pauses until released, so a test can commit a
    /// state change between a probe's preflight and its result.
    tcp_ping_block: AtomicBool,
    tcp_ping_entered: tokio::sync::Notify,
    tcp_ping_release: tokio::sync::Notify,
    service_state: Mutex<ServiceStateBehavior>,
}

impl TestPlatform {
    /// Pause `tcp_ping` until [`release_tcp_ping`](Self::release_tcp_ping).
    pub fn block_tcp_ping(&self) {
        self.tcp_ping_block.store(true, Ordering::SeqCst);
    }

    /// Resolves once a blocked `tcp_ping` has started.
    pub async fn tcp_ping_entered(&self) {
        self.tcp_ping_entered.notified().await;
    }

    pub fn release_tcp_ping(&self) {
        self.tcp_ping_release.notify_one();
    }

    /// Choose what `service_state` reports (running engine by default).
    pub fn set_service_state(&self, behavior: ServiceStateBehavior) {
        *self.service_state.lock().unwrap() = behavior;
    }

    /// Make `convert_asset` fail (or succeed again), so a test can drive the
    /// "downloaded but not converted" branch.
    pub fn fail_conversions(&self, yes: bool) {
        self.convert_fails.store(yes, Ordering::SeqCst);
    }

    /// Filenames `convert_asset` was called with, in order.
    pub fn converted(&self) -> Vec<String> {
        self.converted.lock().unwrap().clone()
    }

    /// Set what the identity hooks return.
    pub fn identity(&self, f: impl FnOnce(&mut IdentityFixture)) {
        f(&mut self.identity.lock().unwrap());
    }

    /// Report `protocols` as ones this platform's cores can't run.
    pub fn set_unavailable(&self, protocols: &'static [Protocol]) {
        *self.unavailable.lock().unwrap() = protocols;
    }

    /// Engines `tune_config` was called for, in order.
    pub fn tuned(&self) -> Vec<CoreEngine> {
        self.tuned.lock().unwrap().clone()
    }

    /// The identity hooks called, in order.
    pub fn identity_calls(&self) -> Vec<String> {
        self.identity.lock().unwrap().calls.clone()
    }

    /// Inject (or clear with `None`) an I/O error on every `read_file` call.
    pub fn fail_read(&self, kind: Option<std::io::ErrorKind>) {
        self.io_faults.lock().unwrap().read = kind.map(|kind| IoFault {
            kind,
            path_match: None,
        });
    }

    /// Inject an I/O error on `read_file` calls whose path contains `path_match`.
    pub fn fail_read_on(&self, path_match: impl Into<String>, kind: std::io::ErrorKind) {
        self.io_faults.lock().unwrap().read = Some(IoFault {
            kind,
            path_match: Some(path_match.into()),
        });
    }

    /// Inject (or clear with `None`) an I/O error on `write_file` / `write_file_atomic`.
    pub fn fail_write(&self, kind: Option<std::io::ErrorKind>) {
        self.io_faults.lock().unwrap().write = kind.map(|kind| IoFault {
            kind,
            path_match: None,
        });
    }

    /// Inject an I/O error on `write_file` / `write_file_atomic` calls whose path
    /// contains `path_match`.
    pub fn fail_write_on(&self, path_match: impl Into<String>, kind: std::io::ErrorKind) {
        self.io_faults.lock().unwrap().write = Some(IoFault {
            kind,
            path_match: Some(path_match.into()),
        });
    }

    /// Inject (or clear with `None`) an I/O error on `remove_file`.
    pub fn fail_remove(&self, kind: Option<std::io::ErrorKind>) {
        self.io_faults.lock().unwrap().remove = kind.map(|kind| IoFault {
            kind,
            path_match: None,
        });
    }

    /// Inject an I/O error on `remove_file` calls whose path contains `path_match`.
    #[allow(dead_code)]
    pub fn fail_remove_on(&self, path_match: impl Into<String>, kind: std::io::ErrorKind) {
        self.io_faults.lock().unwrap().remove = Some(IoFault {
            kind,
            path_match: Some(path_match.into()),
        });
    }

    /// Inject (or clear with `None`) an I/O error on `sync_dir`.
    pub fn fail_sync_dir(&self, kind: Option<std::io::ErrorKind>) {
        self.io_faults.lock().unwrap().sync_dir = kind.map(|kind| IoFault {
            kind,
            path_match: None,
        });
    }

    /// Inject an I/O error on `sync_dir` calls whose path contains `path_match`.
    #[allow(dead_code)]
    /// Inject an I/O error on `commit_staged_file` / rename calls whose path contains
    /// `path_match`.
    #[cfg_attr(not(test), expect(dead_code))]
    pub fn fail_rename_on(&self, path_match: impl Into<String>, kind: std::io::ErrorKind) {
        self.io_faults.lock().unwrap().rename = Some(IoFault {
            kind,
            path_match: Some(path_match.into()),
        });
    }

    /// Inject an I/O error on `sync_dir` calls whose path contains `path_match`.
    #[allow(dead_code)]
    pub fn fail_sync_dir_on(&self, path_match: impl Into<String>, kind: std::io::ErrorKind) {
        self.io_faults.lock().unwrap().sync_dir = Some(IoFault {
            kind,
            path_match: Some(path_match.into()),
        });
    }

    /// A second platform over the same directories, with its own fault slots:
    /// the stand-in for another process sharing one data dir, so only the
    /// cross-process file lock (not in-process state) serializes the two.
    pub fn sibling(&self) -> Self {
        Self {
            paths: self.paths.clone(),
            bin_dir: self.bin_dir.clone(),
            converted: Mutex::new(Vec::new()),
            convert_fails: AtomicBool::new(false),
            identity: Mutex::new(IdentityFixture::default()),
            unavailable: Mutex::new(&[]),
            tuned: Mutex::new(Vec::new()),
            io_faults: Mutex::new(IoFaults::default()),
            tcp_ping_block: AtomicBool::new(false),
            tcp_ping_entered: tokio::sync::Notify::new(),
            tcp_ping_release: tokio::sync::Notify::new(),
            service_state: Mutex::new(ServiceStateBehavior::default()),
        }
    }

    pub fn new() -> (Self, TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path().to_path_buf();
        std::fs::create_dir_all(d.join("dat")).unwrap();
        std::fs::create_dir_all(d.join("srs")).unwrap();
        std::fs::create_dir_all(d.join("run")).unwrap();
        let paths = BackendPaths {
            data_dir: d.clone(),
            srs_dir: d.join("srs"),
            dat_dir: d.join("dat"),
            app_state: d.join("app-state.json"),
            profiles: d.join("profiles.json"),
            xray_config: d.join("xray.json"),
            singbox_config: d.join("singbox.json"),
            run_dir: d.join("run"),
            ws_info: d.join("ws.json"),
            webroot: None,
        };
        let bin_dir = d.join("bin");
        (
            Self {
                paths,
                bin_dir,
                converted: Mutex::new(Vec::new()),
                convert_fails: AtomicBool::new(false),
                identity: Mutex::new(IdentityFixture::default()),
                unavailable: Mutex::new(&[]),
                tuned: Mutex::new(Vec::new()),
                io_faults: Mutex::new(IoFaults::default()),
                tcp_ping_block: AtomicBool::new(false),
                tcp_ping_entered: tokio::sync::Notify::new(),
                tcp_ping_release: tokio::sync::Notify::new(),
                service_state: Mutex::new(ServiceStateBehavior::default()),
            },
            dir,
        )
    }
}

#[async_trait]
impl Platform for TestPlatform {
    fn paths(&self) -> &BackendPaths {
        &self.paths
    }
    fn host_traits(&self) -> HostTraits {
        HostTraits {
            proxy_modes: false,
            app_routing: AppRouting::PerUid,
        }
    }
    fn unavailable_protocols(&self) -> &'static [Protocol] {
        *self.unavailable.lock().unwrap()
    }
    fn tune_config(&self, engine: Engine, _config: &mut serde_json::Value) {
        self.tuned.lock().unwrap().push(engine);
    }
    async fn tcp_ping(&self, host: &str, port: u16, timeout: std::time::Duration) -> Option<u64> {
        if self.tcp_ping_block.load(Ordering::SeqCst) {
            self.tcp_ping_entered.notify_one();
            self.tcp_ping_release.notified().await;
        }
        crate::net::tcp_ping(host, port, timeout).await
    }
    async fn start_data_path(&self, _plan: &DataPathPlan) -> anyhow::Result<()> {
        Ok(())
    }
    async fn stop_data_path(&self, _opts: StopDataPath) -> anyhow::Result<()> {
        Ok(())
    }
    async fn service_state(&self) -> anyhow::Result<ServiceState> {
        let behavior = *self.service_state.lock().unwrap();
        let engine = match behavior {
            ServiceStateBehavior::EngineRunning => Some(CoreEngine::Xray),
            ServiceStateBehavior::EngineGone => None,
            ServiceStateBehavior::Unavailable => {
                anyhow::bail!("service state unavailable (test)")
            }
            ServiceStateBehavior::Stalled(delay) => {
                tokio::time::sleep(delay).await;
                Some(CoreEngine::Xray)
            }
        };
        Ok(ServiceState {
            // Process-up truth; the Service refines this to Connected/NoInternet.
            state: RunState::Connecting,
            error: None,
            upload_bytes: 1,
            download_bytes: 2,
            uptime_sec: 3,
            engine,
            tether_offload_bypass: false,
        })
    }
    async fn capabilities(&self) -> anyhow::Result<PlatformCapabilities> {
        Ok(PlatformCapabilities {
            cores: InstalledCores {
                xray: Some("Xray 25.5.16".into()),
                singbox: Some("1.10.0".into()),
            },
            tun: true,
            bridge: "test".into(),
        })
    }
    fn core_path(&self, engine: Engine) -> PathBuf {
        let name = match engine {
            CoreEngine::Xray => "xray",
            CoreEngine::SingBox => "sing-box",
        };
        self.bin_dir
            .join(format!("{name}{}", std::env::consts::EXE_SUFFIX))
    }
    async fn convert_asset(&self, filename: &str) -> anyhow::Result<()> {
        if self.convert_fails.load(Ordering::SeqCst) {
            anyhow::bail!("convert_asset failed (test)");
        }
        self.converted.lock().unwrap().push(filename.to_owned());
        Ok(())
    }
    async fn proxy_status(&self) -> anyhow::Result<ProxyStatus> {
        Ok(ProxyStatus {
            running: false,
            socks_port: 1080,
            http_port: 1081,
            force_port: 1082,
        })
    }
    async fn device_facts(&self) -> DeviceFacts {
        self.identity.lock().unwrap().facts.clone()
    }
    async fn stored_ssaid(&self, user: u32, package: &str) -> Option<String> {
        let mut i = self.identity.lock().unwrap();
        i.calls.push(format!("stored:{user}:{package}"));
        i.stored_ssaid.clone()
    }
    async fn ssaid_user_key(&self, user: u32) -> Option<String> {
        let mut i = self.identity.lock().unwrap();
        i.calls.push(format!("userkey:{user}"));
        i.user_key.clone()
    }
    async fn machine_id(&self) -> Option<String> {
        self.identity.lock().unwrap().machine_id.clone()
    }
    async fn read_file(&self, path: &std::path::Path) -> std::io::Result<Option<Vec<u8>>> {
        check_fault(&self.io_faults.lock().unwrap().read, path, "read")?;
        crate::fs::os::read_file(path).await
    }
    async fn write_file(&self, path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
        check_fault(&self.io_faults.lock().unwrap().write, path, "write")?;
        crate::fs::os::write_file(path, bytes).await
    }
    async fn write_file_atomic(&self, path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
        let fault = self.io_faults.lock().unwrap().write.clone();
        crate::fsjson::os::write_bytes_atomic_stage_with(path, bytes, || {
            check_fault(&fault, path, "write")
        })
        .await?;
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            self.sync_dir(parent).await?;
        }
        Ok(())
    }

    async fn write_file_atomic_owner_only(
        &self,
        path: &std::path::Path,
        bytes: &[u8],
    ) -> std::io::Result<()> {
        let fault = self.io_faults.lock().unwrap().write.clone();
        crate::fsjson::os::write_bytes_atomic_stage_with_owner_only(path, bytes, || {
            check_fault(&fault, path, "write")
        })
        .await?;
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty())
            && let Err(sync_err) = self.sync_dir(parent).await
        {
            // Same contract as the trait default: a published-but-unsynced
            // owner-only file is unlinked before the error surfaces.
            let _ = crate::fs::os::remove_file(path).await;
            return Err(sync_err);
        }
        Ok(())
    }

    async fn stage_file_atomic(
        &self,
        path: &std::path::Path,
        bytes: &[u8],
    ) -> std::io::Result<std::path::PathBuf> {
        let fault = self.io_faults.lock().unwrap().write.clone();
        crate::fsjson::os::stage_bytes_atomic_with(path, bytes, || {
            check_fault(&fault, path, "write")
        })
        .await
    }

    async fn commit_staged_file(
        &self,
        tmp: &std::path::Path,
        path: &std::path::Path,
    ) -> std::io::Result<()> {
        check_fault(&self.io_faults.lock().unwrap().rename, path, "rename")?;
        crate::fsjson::os::commit_staged_file(tmp, path).await
    }

    async fn write_file_if_absent(
        &self,
        path: &std::path::Path,
        bytes: &[u8],
    ) -> std::io::Result<bool> {
        check_fault(&self.io_faults.lock().unwrap().write, path, "write")?;
        crate::fs::os::write_file_if_absent(path, bytes).await
    }
    async fn remove_file(&self, path: &std::path::Path) -> std::io::Result<()> {
        check_fault(&self.io_faults.lock().unwrap().remove, path, "remove")?;
        crate::fs::os::remove_file(path).await
    }
    async fn sync_dir(&self, dir: &std::path::Path) -> std::io::Result<()> {
        check_fault(&self.io_faults.lock().unwrap().sync_dir, dir, "sync_dir")?;
        crate::fs::os::sync_dir(dir).await
    }
}

/// A representative xray profile (vless/tcp/tls).
pub fn sample_vless() -> Profile {
    parse_share_link(
        "vless://11111111-1111-1111-1111-111111111111@e.example:443?type=tcp&security=tls&sni=s#Home",
        None,
    )
    .unwrap()
}

/// A vless profile whose endpoint is `127.0.0.1:port` (for TCP-ping tests).
pub fn vless_at(port: u16) -> Profile {
    parse_share_link(
        &format!(
            "vless://11111111-1111-1111-1111-111111111111@127.0.0.1:{port}?type=tcp&security=tls&sni=s#Local"
        ),
        None,
    )
    .unwrap()
}

/// A [`serve`] response that resets the connection instead of answering.
pub const RESET: &[u8] = b"\0reset";

/// A [`serve`] response that keeps the connection open and never answers.
pub const STALL: &[u8] = b"\0stall";

/// Raw request heads [`serve`] received, in arrival order.
pub type Requests = std::sync::Arc<Mutex<Vec<String>>>;

/// A local HTTP/1.1 server answering successive connections with `responses` in
/// order (the last one repeats). Returns its base URL and the requests it saw.
pub async fn serve(responses: Vec<Vec<u8>>) -> (String, Requests) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    assert!(!responses.is_empty());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let requests = Requests::default();
    let seen = requests.clone();
    tokio::spawn(async move {
        for i in 0.. {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let mut head = Vec::new();
            let mut buf = [0u8; 1024];
            while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                match sock.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => head.extend_from_slice(&buf[..n]),
                }
            }
            seen.lock()
                .unwrap()
                .push(String::from_utf8_lossy(&head).into_owned());
            let res = &responses[i.min(responses.len() - 1)];
            if res.as_slice() == RESET {
                // SO_LINGER 0 turns the close into a TCP reset.
                let _ = sock.set_zero_linger();
                drop(sock);
                continue;
            }
            if res.as_slice() == STALL {
                tokio::spawn(async move {
                    let _held = sock;
                    std::future::pending::<()>().await;
                });
                continue;
            }
            let _ = sock.write_all(res).await;
            let _ = sock.shutdown().await;
        }
    });
    (base, requests)
}

/// An HTTP/1.1 response with a `content-length` computed from `body`.
pub fn http_response(status: u16, headers: &[(&str, &str)], body: &[u8]) -> Vec<u8> {
    let mut out = format!("HTTP/1.1 {status} X\r\n");
    for (k, v) in headers {
        out.push_str(&format!("{k}: {v}\r\n"));
    }
    out.push_str(&format!(
        "content-length: {}\r\nconnection: close\r\n\r\n",
        body.len()
    ));
    let mut out = out.into_bytes();
    out.extend_from_slice(body);
    out
}

/// What a [`serve_tls`] server saw of one request: the protocol ALPN agreed on,
/// the HTTP version the request came in and its header names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsRequest {
    pub alpn: Option<String>,
    pub version: &'static str,
    pub headers: Vec<String>,
}

pub type TlsRequests = std::sync::Arc<Mutex<Vec<TlsRequest>>>;

/// An HTTPS server on 127.0.0.1 with a self-signed `localhost` certificate that
/// offers `h2` and `http/1.1` over ALPN and answers every request with `body`.
pub async fn serve_tls(body: &'static [u8]) -> (String, TlsRequests) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_rustls::rustls::pki_types::pem::PemObject;
    use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer};
    use tokio_rustls::rustls::{ServerConfig, crypto::ring};

    const CERT: &[u8] = include_bytes!("../tests/fixtures/localhost-cert.pem");
    const KEY: &[u8] = include_bytes!("../tests/fixtures/localhost-key.pem");
    let certs = CertificateDer::pem_slice_iter(CERT)
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let key = PrivateKeyDer::from_pem_slice(KEY).unwrap();
    let mut config = ServerConfig::builder_with_provider(ring::default_provider().into())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap();
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(config));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("https://{}", listener.local_addr().unwrap());
    let requests = TlsRequests::default();
    let seen = requests.clone();
    tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            let (acceptor, seen) = (acceptor.clone(), seen.clone());
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(sock).await else {
                    return;
                };
                let alpn = tls
                    .get_ref()
                    .1
                    .alpn_protocol()
                    .map(|p| String::from_utf8_lossy(p).into_owned());
                if alpn.as_deref() == Some("h2") {
                    let Ok(mut conn) = h2::server::handshake(tls).await else {
                        return;
                    };
                    while let Some(Ok((req, mut respond))) = conn.accept().await {
                        seen.lock().unwrap().push(TlsRequest {
                            alpn: alpn.clone(),
                            version: "HTTP/2",
                            headers: req.headers().keys().map(|k| k.to_string()).collect(),
                        });
                        let head = http::Response::builder().status(200).body(()).unwrap();
                        let mut send = respond.send_response(head, false).unwrap();
                        let _ = send.send_data(bytes::Bytes::from_static(body), true);
                    }
                    return;
                }
                let mut head = Vec::new();
                let mut buf = [0u8; 1024];
                while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                    match tls.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => head.extend_from_slice(&buf[..n]),
                    }
                }
                let head = String::from_utf8_lossy(&head).into_owned();
                let version = if head.lines().next().is_some_and(|l| l.ends_with("HTTP/1.1")) {
                    "HTTP/1.1"
                } else {
                    "other"
                };
                seen.lock().unwrap().push(TlsRequest {
                    alpn,
                    version,
                    headers: head
                        .lines()
                        .skip(1)
                        .filter_map(|l| l.split_once(": "))
                        .map(|(n, _)| n.to_owned())
                        .collect(),
                });
                let _ = tls.write_all(&http_response(200, &[], body)).await;
                let _ = tls.shutdown().await;
            });
        }
    });
    (base, requests)
}

/// A captured provider response from the core fixtures, replayed over HTTP/1.1.
pub fn fixture_response(name: &str) -> Vec<u8> {
    let path = format!(
        "{}/../kasumi-core/tests/fixtures/happ/{name}.http",
        env!("CARGO_MANIFEST_DIR")
    );
    let raw = std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let head = String::from_utf8(raw[..split].to_vec()).unwrap();
    let headers: Vec<(&str, &str)> = head
        .lines()
        .skip(1)
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim(), v.trim()))
        .filter(|(k, _)| !k.eq_ignore_ascii_case("content-length"))
        .collect();
    http_response(200, &headers, &raw[split + 4..])
}

/// A `happ://crypt/` link to `url`, made with the public half of happ-sub's built-in
/// `crypt` key, so a test can point an encrypted link at a local server.
pub fn crypt1_link(url: &str) -> String {
    use base64::Engine;
    use happ_sub::url_crypt::{Keyring, builtin_keyring};
    use rsa::Pkcs1v15Encrypt;

    let key = builtin_keyring()
        .get_ordinal_key(0)
        .unwrap()
        .to_public_key();
    let cipher = key
        .encrypt(&mut rsa::rand_core::OsRng, Pkcs1v15Encrypt, url.as_bytes())
        .unwrap();
    let payload = base64::engine::general_purpose::STANDARD.encode(cipher);
    format!("happ://crypt/{payload}")
}

/// An `incy://crypt1/` link to `url` under Incy's built-in key.
pub fn incy_link(url: &str, name: Option<&str>) -> String {
    use happ_sub::incy_crypt::{IV_LEN, builtin_key, encrypt_link};
    encrypt_link(url, name, builtin_key(), [7; IV_LEN])
}
