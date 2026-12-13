//! `RemotePlatform`: the GUI's [`Platform`], privilege-separated.
//!
//! It wraps a local [`DesktopPlatform`] for everything unprivileged (path lookups,
//! config tuning, core-version probes, the netlink uplink watch, on-demand test
//! cores, asset conversion) and forwards only the privileged data-path methods to
//! the root helper over [`Client`]. The split mirrors the file-domain split in
//! `paths`: the GUI owns `datadir`, the helper owns `run_dir`, and data-path state
//! comes back in RPC replies rather than through root-owned files.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use serde_json::Value;
use tokio::sync::mpsc;

use kasumi_backend::commands::CommandError;
#[cfg(unix)]
use kasumi_backend::commands::err;
use kasumi_backend::net::ProxyStatus;
use kasumi_backend::platform::{
    AppFilterCapability, BackendPaths, Engine, Platform, PlatformCapabilities, StopDataPath,
    TestCore,
};
use kasumi_core::contract::ServiceState;
use kasumi_core::data_path_plan::{DataPathPlan, HostTraits};

use super::client::Client;
#[cfg(any(not(unix), test))]
use super::client::{PersistentClient, PersistentConnClosed};
use super::proto::{PrivReply, PrivRequest};
use crate::desktop::DesktopPlatform;
#[cfg(unix)]
use kasumi_log::ks_warn;

#[cfg(unix)]
use crate::targets::HELPER as AREA;

/// How long the GUI waits for the helper's answer to a TLS probe. The helper's own
/// five-second deadline covers the probe; this covers the wait for its reply, so a
/// silent helper can't hold the request open.
#[cfg(unix)]
const HELPER_PROBE_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReconnectPolicy {
    Never,
    WithoutElevation,
    AllowElevation,
}

#[cfg(any(not(unix), test))]
type ReconnectFn = Box<
    dyn Fn(
            bool,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = anyhow::Result<PersistentClient>> + Send>,
        > + Send
        + Sync,
>;

#[cfg(any(not(unix), test))]
struct RecoverableSession {
    client: std::sync::RwLock<Arc<PersistentClient>>,
    reconnect_lock: tokio::sync::Mutex<()>,
    reconnect: ReconnectFn,
}

#[cfg(any(not(unix), test))]
impl RecoverableSession {
    fn new(initial: PersistentClient, reconnect: ReconnectFn) -> Self {
        Self {
            client: std::sync::RwLock::new(Arc::new(initial)),
            reconnect_lock: tokio::sync::Mutex::new(()),
            reconnect,
        }
    }

    fn current(&self) -> Arc<PersistentClient> {
        self.client
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    async fn call(&self, req: PrivRequest, policy: ReconnectPolicy) -> anyhow::Result<PrivReply> {
        self.call_with_client(req, policy)
            .await
            .map(|(reply, _)| reply)
    }

    async fn call_with_client(
        &self,
        req: PrivRequest,
        policy: ReconnectPolicy,
    ) -> anyhow::Result<(PrivReply, Arc<PersistentClient>)> {
        let failed = self.current();
        match failed.call(req.clone()).await {
            Ok(reply) => Ok((reply, failed)),
            Err(e) if policy != ReconnectPolicy::Never && e.is::<PersistentConnClosed>() => {
                let allow_elevation = policy == ReconnectPolicy::AllowElevation;
                let _guard = self.reconnect_lock.lock().await;
                let current = self.current();
                let fresh = if Arc::ptr_eq(&current, &failed) {
                    let next = Arc::new((self.reconnect)(allow_elevation).await?);
                    *self.client.write().unwrap_or_else(|e| e.into_inner()) = next.clone();
                    next
                } else {
                    current
                };
                drop(_guard);
                let reply = fresh.call(req).await?;
                Ok((reply, fresh))
            }
            Err(e) => Err(e),
        }
    }
}

pub struct RemotePlatform {
    /// Unprivileged half: paths, config tuning, core probes, watcher.
    local: DesktopPlatform,
    /// Privileged half: the connection to the root helper. `Arc` so a spawned test
    /// core can hold its own reference to release itself.
    #[cfg(unix)]
    client: Arc<Client>,
    #[cfg(not(unix))]
    session: RecoverableSession,
}

impl RemotePlatform {
    /// Build the GUI-side platform over an already-connected helper `client`.
    /// Constructing the local half needs no privilege (it only resolves paths and
    /// the OS seam).
    pub fn new(client: Client) -> anyhow::Result<Self> {
        let local = DesktopPlatform::new()?;
        #[cfg(unix)]
        let platform = Self {
            local,
            client: Arc::new(client),
        };
        #[cfg(not(unix))]
        let platform = {
            let paths = local.desktop_paths().clone();
            let reconnect: ReconnectFn = Box::new(move |allow_elevation| {
                let paths = paths.clone();
                Box::pin(async move {
                    let client = if allow_elevation {
                        super::connect::connect_service(&paths).await?
                    } else {
                        super::connect::reconnect_service_no_elevation(&paths).await?
                    };
                    Ok(client.into_persistent())
                })
            });
            Self {
                local,
                session: RecoverableSession::new(client.into_persistent(), reconnect),
            }
        };
        Ok(platform)
    }

    async fn call(&self, req: PrivRequest) -> anyhow::Result<PrivReply> {
        self.call_with_policy(req, ReconnectPolicy::AllowElevation)
            .await
    }

    async fn call_with_policy(
        &self,
        req: PrivRequest,
        #[cfg_attr(unix, allow(unused_variables))] policy: ReconnectPolicy,
    ) -> anyhow::Result<PrivReply> {
        #[cfg(unix)]
        {
            self.client.call(req).await
        }
        #[cfg(not(unix))]
        {
            self.session.call(req, policy).await
        }
    }
}

#[async_trait]
impl Platform for RemotePlatform {
    fn paths(&self) -> &BackendPaths {
        self.local.paths()
    }

    // Deliberately answered by the local half, NOT forwarded: the OS proxy lives in
    // the logged-in user's session (gsettings/D-Bus/HKCU) — the GUI's, not the
    // helper's root/LocalSystem one.
    async fn set_os_proxy(
        &self,
        mode: kasumi_core::state::ProxyMode,
        plan: &DataPathPlan,
    ) -> Result<(), String> {
        self.local.set_os_proxy(mode, plan).await
    }

    async fn clear_os_proxy(&self) -> Result<(), String> {
        self.local.clear_os_proxy().await
    }

    async fn boot_init(&self) -> anyhow::Result<()> {
        // The GUI owns datadir (profiles, built configs); create it before the
        // Service writes there. The helper's BootInit creates run_dir + seeds the
        // lifecycle state on the root side.
        self.create_dir_all(&self.local.paths().data_dir).await?;
        self.call(PrivRequest::BootInit).await?;
        Ok(())
    }

    async fn start_data_path(&self, plan: &DataPathPlan) -> anyhow::Result<()> {
        self.call(PrivRequest::StartDataPath { plan: plan.clone() })
            .await?;
        Ok(())
    }

    fn host_traits(&self) -> HostTraits {
        self.local.host_traits()
    }

    async fn stop_data_path(&self, opts: StopDataPath) -> anyhow::Result<()> {
        self.call(PrivRequest::StopDataPath {
            keep_service_state: opts.keep_service_state,
        })
        .await?;
        Ok(())
    }

    async fn service_state(&self) -> anyhow::Result<ServiceState> {
        match self
            .call_with_policy(PrivRequest::ServiceState, ReconnectPolicy::WithoutElevation)
            .await?
        {
            PrivReply::State(s) => Ok(s),
            other => anyhow::bail!("unexpected reply to ServiceState: {other:?}"),
        }
    }

    // The recorded root lives on the helper side with the rest of the
    // data-path state: a GUI that did not start the core learns what it
    // dials (a proxy group included) from the helper, never from a local
    // record it cannot read. Any helper failure reads as unknown.
    async fn running_root(&self) -> Option<kasumi_core::proxy_group::ActiveTarget> {
        match self
            .call_with_policy(PrivRequest::RunningRoot, ReconnectPolicy::WithoutElevation)
            .await
        {
            Ok(PrivReply::RunningRoot { root }) => root,
            _ => None,
        }
    }

    async fn capabilities(&self) -> anyhow::Result<PlatformCapabilities> {
        // Unprivileged: running `<core> version` and checking /dev/net/tun need no
        // root, so answer locally and skip a socket round-trip on this hot path.
        self.local.capabilities().await
    }

    fn core_path(&self, engine: Engine) -> PathBuf {
        // On-demand test cores (ping / speed test) are plain SOCKS — no tun, so the
        // GUI spawns them unprivileged from the same bundled binaries.
        self.local.core_path(engine)
    }

    async fn proxy_status(&self) -> anyhow::Result<ProxyStatus> {
        match self
            .call_with_policy(PrivRequest::ProxyStatus, ReconnectPolicy::Never)
            .await?
        {
            PrivReply::Proxy {
                running,
                socks_port,
                http_port,
                force_port,
            } => Ok(ProxyStatus {
                running,
                socks_port,
                http_port,
                force_port: force_port
                    .unwrap_or_else(|| kasumi_core::state::force_socks_port(socks_port, http_port)),
            }),
            other => anyhow::bail!("unexpected reply to ProxyStatus: {other:?}"),
        }
    }

    async fn convert_asset(&self, filename: &str) -> anyhow::Result<()> {
        self.local.convert_asset(filename).await
    }

    fn tune_config(&self, engine: Engine, config: &mut Value) {
        self.local.tune_config(engine, config);
    }

    async fn open_url(&self, url: &str) -> anyhow::Result<()> {
        // The browser opens in the user's session, which is this process's.
        self.local.open_url(url).await
    }

    fn watch_system_resume(&self) -> Option<mpsc::Receiver<()>> {
        // logind's `PrepareForSleep` is a system-bus signal any user may watch.
        self.local.watch_system_resume()
    }

    // What a subscription request says about this device: world-readable files and
    // the user's own environment.
    async fn device_facts(&self) -> kasumi_core::request_identity::DeviceFacts {
        self.local.device_facts().await
    }

    async fn machine_id(&self) -> Option<String> {
        self.local.machine_id().await
    }

    fn app_filter(&self) -> Option<&dyn AppFilterCapability> {
        self.local.app_filter()
    }

    fn watch_network_change(&self) -> Option<mpsc::Receiver<()>> {
        // `ip monitor route` reads the netlink route group — unprivileged.
        self.local.watch_network_change()
    }

    // Decided from the plan alone; the helper runs the same `DesktopPlatform`.
    fn uplink_change_restarts(&self, plan: Option<&DataPathPlan>) -> bool {
        self.local.uplink_change_restarts(plan)
    }

    async fn data_path_healthy(&self) -> Option<bool> {
        match self
            .call_with_policy(PrivRequest::DataPathHealthy, ReconnectPolicy::Never)
            .await
        {
            Ok(PrivReply::Healthy { healthy }) => healthy,
            // A dropped/broken helper means the data-path can't be healthy.
            _ => Some(false),
        }
    }

    async fn spawn_test_core(
        &self,
        engine: Engine,
        port: u16,
        config: &str,
    ) -> anyhow::Result<Box<dyn TestCore>> {
        // Always run test cores in the root helper: it binds their outbound to the
        // physical uplink so they escape an active tun (needs CAP_NET_RAW), the same
        // way the active core already runs as root. No tun up ⇒ binding the uplink is
        // a no-op (it *is* the default route), so this one path covers both states.
        // The helper writes config/log in its own runtime dir, derived from `port`.
        let req = PrivRequest::SpawnTestCore {
            engine,
            port,
            config: config.to_owned(),
        };
        #[cfg(unix)]
        let (reply, client) = (self.client.call(req).await?, self.client.clone());
        #[cfg(not(unix))]
        let (reply, client) = self
            .session
            .call_with_client(req, ReconnectPolicy::AllowElevation)
            .await?;
        let handle = match reply {
            PrivReply::TestCoreSpawned { handle } => handle,
            other => anyhow::bail!("unexpected reply to SpawnTestCore: {other:?}"),
        };
        Ok(Box::new(RemoteTestCore {
            client,
            handle,
            killed: false,
        }))
    }

    async fn probe_tls_cert(
        &self,
        host: &str,
        port: u16,
        sni: Option<&str>,
        alpn: &[String],
        insecure: bool,
        disable_sni: bool,
    ) -> Result<kasumi_backend::commands::TlsCertInfo, CommandError> {
        // Linux binds the uplink with `SO_BINDTODEVICE` (`CAP_NET_RAW`), so the probe
        // runs where the capability is, the same reason `tcp_ping` goes through the
        // helper. The helper probe fails closed: unexpected reply, helper error, or
        // timeout returns a CommandError rather than falling back to an unbound local dial.
        #[cfg(unix)]
        {
            let req = PrivRequest::ProbeTlsCert {
                host: host.to_owned(),
                port,
                sni: sni.map(str::to_owned),
                alpn: alpn.to_vec(),
                insecure,
                disable_sni,
            };
            // Bounded: a helper that accepts the request but never answers would
            // otherwise hold the probe open. The deadline inside the helper covers its
            // own probe, not this wait for the reply.
            match tokio::time::timeout(HELPER_PROBE_TIMEOUT, self.client.call_oneshot(req)).await {
                Ok(Ok(PrivReply::TlsCert { cert: Some(cert) })) => return Ok(*cert),
                Ok(Ok(PrivReply::TlsCert { cert: None })) => {
                    return Err(err(format!(
                        "TLS probe of {host}:{port} failed in the privileged helper"
                    )));
                }
                Ok(Ok(other)) => {
                    ks_warn!(AREA, "unexpected reply to ProbeTlsCert: {other:?}");
                    return Err(err(format!(
                        "TLS probe through helper returned unexpected reply: {other:?}"
                    )));
                }
                Ok(Err(e)) => {
                    ks_warn!(AREA, "TLS probe through the helper failed: {e}");
                    return Err(err(format!(
                        "TLS probe through privileged helper failed: {e}"
                    )));
                }
                Err(_) => {
                    ks_warn!(
                        AREA,
                        "TLS probe: the helper did not answer in {}s",
                        HELPER_PROBE_TIMEOUT.as_secs()
                    );
                    return Err(err(format!(
                        "TLS probe timed out waiting for privileged helper after {}s",
                        HELPER_PROBE_TIMEOUT.as_secs()
                    )));
                }
            }
        }
        #[cfg(not(unix))]
        self.local
            .probe_tls_cert(host, port, sni, alpn, insecure, disable_sni)
            .await
    }

    async fn tcp_ping(&self, host: &str, port: u16, timeout: Duration) -> Option<u64> {
        // Linux: the uplink bind needs CAP_NET_RAW, so the helper connects, the way
        // it runs test cores. A helper too old for the op falls back to the plain
        // connect below.
        #[cfg(unix)]
        {
            let req = PrivRequest::TcpPing {
                host: host.to_owned(),
                port,
                timeout_ms: u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX),
            };
            match self.client.call_oneshot(req).await {
                Ok(PrivReply::Latency { ms }) => return ms,
                Ok(other) => ks_warn!(AREA, "unexpected reply to TcpPing: {other:?}"),
                Err(e) => ks_warn!(AREA, "tcp-ping through the helper failed: {e}"),
            }
        }
        // Windows binds the uplink (`IP_UNICAST_IF`) without privilege.
        self.local.tcp_ping(host, port, timeout).await
    }
}

#[cfg(unix)]
type TestCoreClient = Client;
#[cfg(not(unix))]
type TestCoreClient = PersistentClient;

/// A test core living in the root helper, addressed by handle. `kill` releases it
/// over the wire; `Drop` is the cancel-safety backstop (a probe future dropped
/// before `kill` still frees the core), with the helper's orphan sweep behind that.
struct RemoteTestCore {
    client: Arc<TestCoreClient>,
    handle: u64,
    killed: bool,
}

#[async_trait]
impl TestCore for RemoteTestCore {
    async fn kill(&mut self) {
        if self.killed {
            return;
        }
        self.killed = true;
        let _ = self
            .client
            .call(PrivRequest::KillTestCore {
                handle: self.handle,
            })
            .await;
    }
}

impl Drop for RemoteTestCore {
    fn drop(&mut self) {
        if self.killed {
            return;
        }
        let client = self.client.clone();
        let handle = self.handle;
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            rt.spawn(async move {
                let _ = client.call(PrivRequest::KillTestCore { handle }).await;
            });
        }
    }
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    use kasumi_core::data_path_plan::AppRouting;
    #[cfg(unix)]
    use kasumi_core::enums::CoreEngine;
    #[cfg(unix)]
    use kasumi_core::state::{AdvancedSettings, ProxyMode};

    use super::*;

    /// A `RemotePlatform` over a socket that only accepts: enough for what the
    /// GUI answers itself, which never reaches the helper. Keep the guard alive.
    #[cfg(unix)]
    async fn remote() -> (tempfile::TempDir, tokio::net::UnixListener, RemotePlatform) {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("helper.sock");
        let listener = tokio::net::UnixListener::bind(&sock).unwrap();
        let client = Client::connect(&sock.to_string_lossy()).await.unwrap();
        (dir, listener, RemotePlatform::new(client).unwrap())
    }

    /// The GUI decides about an uplink change through `RemotePlatform`: it must
    /// answer as the `DesktopPlatform` behind it, not with the trait's default.
    #[cfg(unix)]
    #[tokio::test]
    async fn uplink_change_policy_is_the_local_platforms() {
        let (_dir, _listener, remote) = remote().await;

        let host = HostTraits {
            proxy_modes: true,
            app_routing: AppRouting::PerProcess,
        };
        let plan = |engine, mode| {
            let s = AdvancedSettings {
                proxy_mode: mode,
                ..Default::default()
            };
            DataPathPlan::resolve(engine, &s, host)
        };
        let native = plan(CoreEngine::SingBox, ProxyMode::Tun);
        let no_tun = plan(CoreEngine::Xray, ProxyMode::ProxyOnly);
        assert!(!remote.uplink_change_restarts(Some(&native)));
        assert!(!remote.uplink_change_restarts(Some(&no_tun)));
        for p in [
            Some(&native),
            Some(&no_tun),
            Some(&plan(CoreEngine::Xray, ProxyMode::Tun)),
            None,
        ] {
            assert_eq!(
                remote.uplink_change_restarts(p),
                remote.local.uplink_change_restarts(p)
            );
        }
    }

    /// The resume watch runs in the GUI too: the trait's default has none, and the
    /// data path would never be rebuilt after a sleep.
    #[cfg(unix)]
    #[tokio::test]
    async fn the_resume_watch_is_the_local_platforms() {
        let (_dir, _listener, remote) = remote().await;
        assert!(remote.watch_system_resume().is_some());
    }

    /// A subscription request describes this machine, not the trait's empty
    /// defaults, which read as an Android client.
    #[cfg(unix)]
    #[tokio::test]
    async fn device_identity_is_the_local_platforms() {
        let (_dir, _listener, remote) = remote().await;
        assert_eq!(
            remote.device_facts().await,
            remote.local.device_facts().await
        );
        assert!(!remote.device_facts().await.os.is_empty());
        assert_eq!(remote.machine_id().await, remote.local.machine_id().await);
    }

    /// The typed running root is the helper's to answer: a GUI that did not
    /// start the core reads it over the wire (a proxy-group root included),
    /// never from a local default that would read as "no group running".
    #[cfg(unix)]
    #[tokio::test]
    async fn running_root_comes_from_the_helper() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

        use super::super::proto::{WireReply, WireRequest};

        let (_dir, listener, remote) = remote().await;
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (read, mut write) = tokio::io::split(stream);
            let mut lines = BufReader::new(read).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                let wire: WireRequest = serde_json::from_str(&line).unwrap();
                let reply = match wire.req {
                    PrivRequest::RunningRoot => PrivReply::RunningRoot {
                        root: Some(kasumi_core::proxy_group::ActiveTarget::proxy_group("pg1")),
                    },
                    other => panic!("unexpected request: {other:?}"),
                };
                let mut buf = serde_json::to_vec(&WireReply {
                    id: Some(wire.id),
                    reply,
                })
                .unwrap();
                buf.push(b'\n');
                if write.write_all(&buf).await.is_err() {
                    break;
                }
                let _ = write.flush().await;
            }
        });
        assert_eq!(
            remote.running_root().await,
            Some(kasumi_core::proxy_group::ActiveTarget::proxy_group("pg1"))
        );
    }

    /// The probe fails closed on Unix when the helper connection fails, rather
    /// than falling back to an unbound local dial.
    #[cfg(unix)]
    #[tokio::test]
    async fn probe_tls_cert_fails_closed_when_helper_disconnects() {
        let (_dir, listener, remote) = remote().await;
        drop(listener);
        let res = remote
            .probe_tls_cert("127.0.0.1", 443, None, &[], true, false)
            .await;
        assert!(res.is_err());
        let err = res.unwrap_err().message;
        assert!(
            err.contains("privileged helper"),
            "expected helper error message, got: {err}"
        );
    }

    fn duplex_persistent_client(addr: &str) -> (PersistentClient, tokio::io::DuplexStream) {
        let (client_stream, server_stream) = tokio::io::duplex(4096);
        let (read, write) = tokio::io::split(client_stream);
        (
            PersistentClient::new(Box::new(read), Box::new(write), addr.to_owned()),
            server_stream,
        )
    }

    #[tokio::test]
    async fn malformed_reply_fails_without_replay_and_next_explicit_call_reconnects() {
        use std::sync::Mutex;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

        use super::super::proto::{PROTOCOL_VERSION, WireReply, WireRequest};

        let (initial, initial_srv) = duplex_persistent_client("pipe-0");
        tokio::spawn(async move {
            let (read, mut write) = tokio::io::split(initial_srv);
            let mut lines = BufReader::new(read).lines();
            if let Ok(Some(_)) = lines.next_line().await {
                let _ = write.write_all(b"{not json\n").await;
                let _ = write.flush().await;
            }
        });

        let elevation_args = Arc::new(Mutex::new(Vec::new()));
        let pings = Arc::new(AtomicUsize::new(0));
        let boot_inits = Arc::new(AtomicUsize::new(0));
        let proxy_calls = Arc::new(AtomicUsize::new(0));

        let reconnect: ReconnectFn = {
            let elevation_args = elevation_args.clone();
            let pings = pings.clone();
            let boot_inits = boot_inits.clone();
            let proxy_calls = proxy_calls.clone();
            Box::new(move |allow_elevation| {
                let elevation_args = elevation_args.clone();
                let pings = pings.clone();
                let boot_inits = boot_inits.clone();
                let proxy_calls = proxy_calls.clone();
                Box::pin(async move {
                    elevation_args.lock().unwrap().push(allow_elevation);
                    let (client, srv) = duplex_persistent_client("pipe-1");
                    tokio::spawn(async move {
                        let (read, mut write) = tokio::io::split(srv);
                        let mut lines = BufReader::new(read).lines();
                        while let Ok(Some(line)) = lines.next_line().await {
                            let wire: WireRequest = serde_json::from_str(&line).unwrap();
                            let reply = match wire.req {
                                PrivRequest::Ping => {
                                    pings.fetch_add(1, Ordering::SeqCst);
                                    PrivReply::Pong {
                                        protocol: Some(PROTOCOL_VERSION),
                                    }
                                }
                                PrivRequest::BootInit => {
                                    boot_inits.fetch_add(1, Ordering::SeqCst);
                                    PrivReply::Ok
                                }
                                PrivRequest::ProxyStatus => {
                                    proxy_calls.fetch_add(1, Ordering::SeqCst);
                                    PrivReply::Proxy {
                                        running: true,
                                        socks_port: 10808,
                                        http_port: 10809,
                                        force_port: Some(10810),
                                    }
                                }
                                other => panic!("unexpected request: {other:?}"),
                            };
                            let mut buf = serde_json::to_vec(&WireReply {
                                id: Some(wire.id),
                                reply,
                            })
                            .unwrap();
                            buf.push(b'\n');
                            if write.write_all(&buf).await.is_err() {
                                break;
                            }
                            let _ = write.flush().await;
                        }
                    });
                    client.handshake().await?;
                    Ok(client)
                })
            })
        };

        let session = RecoverableSession::new(initial, reconnect);

        // The operation that received the malformed reply fails and is not replayed.
        assert!(
            session
                .call(PrivRequest::BootInit, ReconnectPolicy::AllowElevation)
                .await
                .is_err()
        );
        assert!(elevation_args.lock().unwrap().is_empty());

        // A Never-policy call fails without invoking reconnect.
        let err = session
            .call(PrivRequest::ProxyStatus, ReconnectPolicy::Never)
            .await
            .unwrap_err();
        assert!(err.is::<PersistentConnClosed>(), "got: {err}");
        assert!(elevation_args.lock().unwrap().is_empty());

        // The next AllowElevation operation reconnects, completes Ping, and succeeds.
        match session
            .call(PrivRequest::ProxyStatus, ReconnectPolicy::AllowElevation)
            .await
            .unwrap()
        {
            PrivReply::Proxy { socks_port, .. } => assert_eq!(socks_port, 10808),
            other => panic!("expected Proxy, got {other:?}"),
        }
        assert_eq!(&*elevation_args.lock().unwrap(), &[true]);
        assert_eq!(pings.load(Ordering::SeqCst), 1);
        assert_eq!(boot_inits.load(Ordering::SeqCst), 0);
        assert_eq!(proxy_calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn cancelled_call_with_malformed_reply_respects_reconnect_policies() {
        use std::sync::Mutex;
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::sync::Notify;

        use super::super::proto::{PROTOCOL_VERSION, WireReply, WireRequest};

        let req_received = Arc::new(Notify::new());
        let release_reply = Arc::new(Notify::new());
        let (initial, initial_srv) = duplex_persistent_client("pipe-0");
        tokio::spawn({
            let req_received = req_received.clone();
            let release_reply = release_reply.clone();
            async move {
                let (read, mut write) = tokio::io::split(initial_srv);
                let mut lines = BufReader::new(read).lines();
                if let Ok(Some(_)) = lines.next_line().await {
                    req_received.notify_one();
                    release_reply.notified().await;
                    let _ = write.write_all(b"{bad\n").await;
                    let _ = write.flush().await;
                }
            }
        });

        let elevation_args = Arc::new(Mutex::new(Vec::new()));
        let reconnect: ReconnectFn = {
            let elevation_args = elevation_args.clone();
            Box::new(move |allow_elevation| {
                let elevation_args = elevation_args.clone();
                Box::pin(async move {
                    elevation_args.lock().unwrap().push(allow_elevation);
                    if !allow_elevation {
                        anyhow::bail!("elevation required");
                    }
                    let (client, srv) = duplex_persistent_client("pipe-1");
                    tokio::spawn(async move {
                        let (read, mut write) = tokio::io::split(srv);
                        let mut lines = BufReader::new(read).lines();
                        while let Ok(Some(line)) = lines.next_line().await {
                            let wire: WireRequest = serde_json::from_str(&line).unwrap();
                            let reply = match wire.req {
                                PrivRequest::Ping => PrivReply::Pong {
                                    protocol: Some(PROTOCOL_VERSION),
                                },
                                PrivRequest::BootInit => PrivReply::Ok,
                                other => panic!("unexpected request: {other:?}"),
                            };
                            let mut buf = serde_json::to_vec(&WireReply {
                                id: Some(wire.id),
                                reply,
                            })
                            .unwrap();
                            buf.push(b'\n');
                            if write.write_all(&buf).await.is_err() {
                                break;
                            }
                            let _ = write.flush().await;
                        }
                    });
                    client.handshake().await?;
                    Ok(client)
                })
            })
        };

        let session = RecoverableSession::new(initial, reconnect);

        {
            let call_a = session.call(PrivRequest::BootInit, ReconnectPolicy::AllowElevation);
            tokio::pin!(call_a);
            tokio::select! {
                res = &mut call_a => panic!("call A should wait on barrier: {res:?}"),
                _ = req_received.notified() => {}
            }
        }
        release_reply.notify_one();

        // Never policy observes the closed pipe without invoking reconnect.
        let err = session
            .call(PrivRequest::DataPathHealthy, ReconnectPolicy::Never)
            .await
            .unwrap_err();
        assert!(err.is::<PersistentConnClosed>(), "got: {err}");
        assert!(elevation_args.lock().unwrap().is_empty());

        // WithoutElevation invokes reconnect(false); when that fails, the session stays closed.
        let err = session
            .call(PrivRequest::ServiceState, ReconnectPolicy::WithoutElevation)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("elevation required"), "got: {err}");
        assert_eq!(&*elevation_args.lock().unwrap(), &[false]);

        // A subsequent AllowElevation call invokes reconnect(true) and succeeds.
        assert_eq!(
            session
                .call(PrivRequest::BootInit, ReconnectPolicy::AllowElevation)
                .await
                .unwrap(),
            PrivReply::Ok
        );
        assert_eq!(&*elevation_args.lock().unwrap(), &[false, true]);
    }

    #[tokio::test]
    async fn without_elevation_reconnects_when_service_is_available() {
        use std::sync::Mutex;
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

        use super::super::proto::{PROTOCOL_VERSION, WireReply, WireRequest};

        let (initial, initial_srv) = duplex_persistent_client("pipe-0");
        tokio::spawn(async move {
            let (read, mut write) = tokio::io::split(initial_srv);
            let mut lines = BufReader::new(read).lines();
            if let Ok(Some(_)) = lines.next_line().await {
                let _ = write.write_all(b"{bad\n").await;
                let _ = write.flush().await;
            }
        });

        let elevation_args = Arc::new(Mutex::new(Vec::new()));
        let reconnect: ReconnectFn = {
            let elevation_args = elevation_args.clone();
            Box::new(move |allow_elevation| {
                let elevation_args = elevation_args.clone();
                Box::pin(async move {
                    elevation_args.lock().unwrap().push(allow_elevation);
                    let (client, srv) = duplex_persistent_client("pipe-1");
                    tokio::spawn(async move {
                        let (read, mut write) = tokio::io::split(srv);
                        let mut lines = BufReader::new(read).lines();
                        while let Ok(Some(line)) = lines.next_line().await {
                            let wire: WireRequest = serde_json::from_str(&line).unwrap();
                            let reply = match wire.req {
                                PrivRequest::Ping => PrivReply::Pong {
                                    protocol: Some(PROTOCOL_VERSION),
                                },
                                PrivRequest::DataPathHealthy => PrivReply::Healthy {
                                    healthy: Some(true),
                                },
                                other => panic!("unexpected request: {other:?}"),
                            };
                            let mut buf = serde_json::to_vec(&WireReply {
                                id: Some(wire.id),
                                reply,
                            })
                            .unwrap();
                            buf.push(b'\n');
                            if write.write_all(&buf).await.is_err() {
                                break;
                            }
                            let _ = write.flush().await;
                        }
                    });
                    client.handshake().await?;
                    Ok(client)
                })
            })
        };

        let session = RecoverableSession::new(initial, reconnect);
        assert!(
            session
                .call(PrivRequest::BootInit, ReconnectPolicy::AllowElevation)
                .await
                .is_err()
        );

        assert_eq!(
            session
                .call(
                    PrivRequest::DataPathHealthy,
                    ReconnectPolicy::WithoutElevation
                )
                .await
                .unwrap(),
            PrivReply::Healthy {
                healthy: Some(true)
            }
        );
        assert_eq!(&*elevation_args.lock().unwrap(), &[false]);
    }

    #[tokio::test]
    async fn concurrent_explicit_calls_after_close_reconnect_only_once() {
        use std::sync::Mutex;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::sync::Notify;

        use super::super::proto::{PROTOCOL_VERSION, WireReply, WireRequest};

        let (initial, initial_srv) = duplex_persistent_client("pipe-0");
        tokio::spawn(async move {
            let (read, mut write) = tokio::io::split(initial_srv);
            let mut lines = BufReader::new(read).lines();
            if let Ok(Some(_)) = lines.next_line().await {
                let _ = write.write_all(b"{bad\n").await;
                let _ = write.flush().await;
            }
        });

        let reconnects = Arc::new(AtomicUsize::new(0));
        let elevation_args = Arc::new(Mutex::new(Vec::new()));
        let reconnect_entered = Arc::new(Notify::new());
        let release_reconnect = Arc::new(Notify::new());

        let reconnect: ReconnectFn = {
            let reconnects = reconnects.clone();
            let elevation_args = elevation_args.clone();
            let reconnect_entered = reconnect_entered.clone();
            let release_reconnect = release_reconnect.clone();
            Box::new(move |allow_elevation| {
                let reconnects = reconnects.clone();
                let elevation_args = elevation_args.clone();
                let reconnect_entered = reconnect_entered.clone();
                let release_reconnect = release_reconnect.clone();
                Box::pin(async move {
                    reconnects.fetch_add(1, Ordering::SeqCst);
                    elevation_args.lock().unwrap().push(allow_elevation);
                    reconnect_entered.notify_one();
                    release_reconnect.notified().await;
                    let (client, srv) = duplex_persistent_client("pipe-1");
                    tokio::spawn(async move {
                        let (read, mut write) = tokio::io::split(srv);
                        let mut lines = BufReader::new(read).lines();
                        while let Ok(Some(line)) = lines.next_line().await {
                            let wire: WireRequest = serde_json::from_str(&line).unwrap();
                            let reply = match wire.req {
                                PrivRequest::Ping => PrivReply::Pong {
                                    protocol: Some(PROTOCOL_VERSION),
                                },
                                PrivRequest::BootInit => PrivReply::Ok,
                                PrivRequest::DataPathHealthy => PrivReply::Healthy {
                                    healthy: Some(true),
                                },
                                PrivRequest::ProxyStatus => PrivReply::Proxy {
                                    running: false,
                                    socks_port: 10808,
                                    http_port: 10809,
                                    force_port: None,
                                },
                                other => panic!("unexpected request: {other:?}"),
                            };
                            let mut buf = serde_json::to_vec(&WireReply {
                                id: Some(wire.id),
                                reply,
                            })
                            .unwrap();
                            buf.push(b'\n');
                            if write.write_all(&buf).await.is_err() {
                                break;
                            }
                            let _ = write.flush().await;
                        }
                    });
                    client.handshake().await?;
                    Ok(client)
                })
            })
        };

        let session = Arc::new(RecoverableSession::new(initial, reconnect));
        assert!(
            session
                .call(PrivRequest::BootInit, ReconnectPolicy::AllowElevation)
                .await
                .is_err()
        );

        let c1 = tokio::spawn({
            let session = session.clone();
            async move {
                session
                    .call(PrivRequest::BootInit, ReconnectPolicy::AllowElevation)
                    .await
            }
        });
        reconnect_entered.notified().await;

        let c2 = tokio::spawn({
            let session = session.clone();
            async move {
                session
                    .call(PrivRequest::ProxyStatus, ReconnectPolicy::AllowElevation)
                    .await
            }
        });
        let c3 = tokio::spawn({
            let session = session.clone();
            async move {
                session
                    .call(
                        PrivRequest::DataPathHealthy,
                        ReconnectPolicy::AllowElevation,
                    )
                    .await
            }
        });
        tokio::task::yield_now().await;

        release_reconnect.notify_one();

        assert_eq!(c1.await.unwrap().unwrap(), PrivReply::Ok);
        assert!(matches!(
            c2.await.unwrap().unwrap(),
            PrivReply::Proxy { .. }
        ));
        assert_eq!(
            c3.await.unwrap().unwrap(),
            PrivReply::Healthy {
                healthy: Some(true)
            }
        );
        assert_eq!(reconnects.load(Ordering::SeqCst), 1);
        assert_eq!(&*elevation_args.lock().unwrap(), &[true]);
    }
}
