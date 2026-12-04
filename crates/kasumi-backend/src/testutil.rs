//! Shared test scaffolding: a [`Platform`] backed by a tempdir, and a couple of
//! sample profiles. Compiled only under `cfg(test)`.

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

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

/// Serializes tests that clear or inspect the process-wide `kasumi_log` buffer.
pub(crate) static LOG_BUFFER_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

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
    /// When set, the write queue reports its failure at the flush, as a `write_all` that
    /// only queued its last write does. `Some(0)` fails the next flush, `Some(n)` skips n.
    fail_file_flush: Mutex<Option<usize>>,
    /// A stamp reported instead of the filesystem's, so a test can tell which source the
    /// status cache used.
    stamp_override: Mutex<Option<crate::platform::StateFileStamp>>,
    /// How many times the status cache asked for a stamp.
    stamp_reads: AtomicUsize,
    /// State file names whose removal fails, for the "marker could not be removed"
    /// branch.
    fail_removals: Mutex<Vec<String>>,
    /// State file names whose read fails once, as an unreadable file would.
    fail_reads: Mutex<Vec<String>>,
    /// State file names whose read fails once after N successful reads (0 = fail next).
    fail_reads_after: Mutex<Vec<(String, usize)>>,
    /// Optional countdown of `sync_dir` calls before failing once (0 = fail next call).
    fail_sync_after: Mutex<Option<usize>>,
    /// Engine reported by `service_state`; defaults to a running Xray.
    service_engine: Mutex<Option<CoreEngine>>,
}

/// What the identity hooks of [`TestPlatform`] return, and the calls they saw.
#[derive(Default)]
pub struct IdentityFixture {
    pub facts: DeviceFacts,
    pub stored_ssaid: Option<String>,
    pub user_key: Option<String>,
    pub machine_id: Option<String>,
    pub calls: Vec<String>,
}

impl TestPlatform {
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

    /// Fail one `sync_dir` call after `skip` successful calls (`0` fails the next call).
    pub fn fail_next_sync_dir(&self, skip: usize) {
        *self.fail_sync_after.lock().unwrap() = Some(skip);
    }

    /// Refuse to read the state file with this file name (once).
    pub fn fail_state_file_read(&self, name: &str) {
        self.fail_reads.lock().unwrap().push(name.to_owned());
    }

    /// Refuse to read the state file with this file name once, after `skip`
    /// successful reads of that name.
    pub fn fail_state_file_read_after(&self, name: &str, skip: usize) {
        self.fail_reads_after
            .lock()
            .unwrap()
            .push((name.to_owned(), skip));
    }

    /// Report this stamp for every state file instead of the filesystem's.
    pub fn report_stamp(&self, stamp: crate::platform::StateFileStamp) {
        *self.stamp_override.lock().unwrap() = Some(stamp);
    }

    /// How many stamps the status cache asked for.
    pub fn stamp_reads(&self) -> usize {
        self.stamp_reads.load(Ordering::SeqCst)
    }

    /// Make the next durable write fail at its flush, before the rename publishes it.
    pub fn fail_file_flush(&self) {
        *self.fail_file_flush.lock().unwrap() = Some(0);
    }

    /// Fail one durable write at its flush after `skip` successful flushes.
    pub fn fail_file_flush_after(&self, skip: usize) {
        *self.fail_file_flush.lock().unwrap() = Some(skip);
    }

    /// Refuse to remove the state file with this file name (once).
    pub fn fail_state_file_removal(&self, name: &str) {
        self.fail_removals.lock().unwrap().push(name.to_owned());
    }

    pub fn new() -> (Self, TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path().to_path_buf();
        std::fs::create_dir_all(d.join("dat")).unwrap();
        std::fs::create_dir_all(d.join("srs")).unwrap();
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
                fail_removals: Mutex::new(Vec::new()),
                fail_file_flush: Mutex::new(None),
                stamp_override: Mutex::new(None),
                stamp_reads: AtomicUsize::new(0),
                fail_reads: Mutex::new(Vec::new()),
                fail_reads_after: Mutex::new(Vec::new()),
                fail_sync_after: Mutex::new(None),
                service_engine: Mutex::new(Some(CoreEngine::Xray)),
            },
            dir,
        )
    }

    /// Set the engine reported by `service_state`.
    pub fn set_service_engine(&self, engine: Option<CoreEngine>) {
        *self.service_engine.lock().unwrap() = engine;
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
    async fn start_data_path(&self, _plan: &DataPathPlan) -> anyhow::Result<()> {
        Ok(())
    }
    async fn stop_data_path(&self, _opts: StopDataPath) -> anyhow::Result<()> {
        Ok(())
    }
    async fn service_state(&self) -> anyhow::Result<ServiceState> {
        let engine = *self.service_engine.lock().unwrap();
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
    async fn state_file_stamp(&self, path: &Path) -> Option<crate::platform::StateFileStamp> {
        self.stamp_reads.fetch_add(1, Ordering::SeqCst);
        if let Some(stamp) = *self.stamp_override.lock().unwrap() {
            return Some(stamp);
        }
        let meta = match tokio::fs::metadata(path).await {
            Ok(meta) => meta,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return match tokio::fs::symlink_metadata(path).await {
                    Ok(_) => Some(crate::platform::StateFileStamp {
                        len: 0,
                        modified: None,
                        mode: None,
                        identity: None,
                        change_ns: None,
                    }),
                    Err(meta_err) if meta_err.kind() == std::io::ErrorKind::NotFound => None,
                    Err(_) => Some(crate::platform::StateFileStamp {
                        len: 0,
                        modified: None,
                        mode: None,
                        identity: None,
                        change_ns: None,
                    }),
                };
            }
            Err(_) => {
                return Some(crate::platform::StateFileStamp {
                    len: 0,
                    modified: None,
                    mode: None,
                    identity: None,
                    change_ns: None,
                });
            }
        };
        #[cfg(unix)]
        let (mode, identity, change_ns) = {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            let mode = Some(meta.permissions().mode());
            let identity = Some(meta.ino());
            let change_ns = meta
                .ctime()
                .checked_mul(1_000_000_000)
                .and_then(|s| s.checked_add(meta.ctime_nsec()))
                .map(i128::from);
            (mode, identity, change_ns)
        };
        #[cfg(not(unix))]
        let (mode, identity, change_ns) = (None, None, None);
        Some(crate::platform::StateFileStamp {
            len: meta.len(),
            modified: meta.modified().ok(),
            mode,
            identity,
            change_ns,
        })
    }

    fn fail_file_flush(&self) -> bool {
        let mut armed = self.fail_file_flush.lock().unwrap();
        match *armed {
            Some(0) => {
                *armed = None;
                true
            }
            Some(n) => {
                *armed = Some(n - 1);
                false
            }
            None => false,
        }
    }

    fn fail_state_file_read(&self, path: &Path) -> bool {
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        let mut armed = self.fail_reads.lock().unwrap();
        if let Some(i) = armed.iter().position(|n| *n == name) {
            armed.remove(i);
            return true;
        }
        drop(armed);
        let mut armed = self.fail_reads_after.lock().unwrap();
        if let Some(i) = armed.iter().position(|(n, _)| *n == name) {
            if armed[i].1 == 0 {
                armed.remove(i);
                return true;
            }
            armed[i].1 -= 1;
        }
        false
    }

    fn fail_state_file_removal(&self, path: &Path) -> bool {
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        let mut armed = self.fail_removals.lock().unwrap();
        match armed.iter().position(|n| *n == name) {
            Some(i) => {
                armed.remove(i);
                true
            }
            None => false,
        }
    }
    async fn sync_dir(&self, _dir: &Path) -> std::io::Result<()> {
        let mut guard = self.fail_sync_after.lock().unwrap();
        if let Some(remaining) = *guard {
            if remaining == 0 {
                *guard = None;
                return Err(std::io::Error::other("injected sync_dir failure"));
            }
            *guard = Some(remaining - 1);
        }
        Ok(())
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

/// How a state file is left on disk by [`seed_state`]: its bytes, a directory in
/// its place (a file that cannot be read), or nothing at all.
#[derive(Clone, Copy)]
pub enum Seeded<'a> {
    Bytes(&'a [u8]),
    Dir,
    Absent,
}

/// Put `app-state.json` and `profiles.json` on disk in the given shapes.
pub async fn seed_state(platform: &impl Platform, app_state: Seeded<'_>, profiles: Seeded<'_>) {
    let paths = platform.paths();
    for (path, seed) in [(&paths.app_state, app_state), (&paths.profiles, profiles)] {
        match seed {
            Seeded::Bytes(bytes) => tokio::fs::write(path, bytes).await.unwrap(),
            Seeded::Dir => tokio::fs::create_dir_all(path).await.unwrap(),
            Seeded::Absent => {}
        }
    }
}

/// Every way the stored pair can be unreadable — corrupt, non-array, unreadable,
/// and missing — as the bytes to seed, with the fixed message a read owes the
/// caller for it.
pub fn unreadable_state_files<'a>(
    app_state: &'a [u8],
    profiles: &'a [u8],
) -> Vec<(Seeded<'a>, Seeded<'a>, &'static str)> {
    vec![
        (
            Seeded::Bytes(b"{ not json"),
            Seeded::Bytes(profiles),
            "app-state.json is not valid JSON",
        ),
        (
            Seeded::Bytes(b"{}"),
            Seeded::Bytes(profiles),
            "app-state.json is not a valid app state",
        ),
        (
            Seeded::Dir,
            Seeded::Bytes(profiles),
            "app-state.json cannot be read",
        ),
        (
            Seeded::Absent,
            Seeded::Bytes(profiles),
            "app-state.json is missing while profiles.json exists",
        ),
        (
            Seeded::Bytes(app_state),
            Seeded::Bytes(b"{ not json"),
            "profiles.json is not valid JSON",
        ),
        (
            Seeded::Bytes(app_state),
            Seeded::Bytes(b"{}"),
            "profiles.json is not a valid profile list",
        ),
        (
            Seeded::Bytes(app_state),
            Seeded::Dir,
            "profiles.json cannot be read",
        ),
    ]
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
