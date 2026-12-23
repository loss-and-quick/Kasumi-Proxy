use super::status::ProbeOrigin;
use super::*;
use crate::commands::CommandErrorCode;
use crate::fs::read_text;
use crate::platform::{BackendPaths, Engine, InstalledCores, PlatformCapabilities, StopDataPath};
use crate::testutil::sample_vless;
use kasumi_core::contract::{ConnectionProbe, ProxyGroupRuntimeStatus, RunState, ServiceState};
use kasumi_core::data_path_plan::{AppRouting, DataPathPlan, HostTraits};
use kasumi_core::enums::CoreEngine;
use kasumi_core::state::{ProxyMode, StateReadError, StateReadErrorCode, default_app_state};
use std::path::PathBuf;
use std::sync::Mutex as StdMutex;
use std::sync::atomic::{AtomicU16, AtomicUsize, Ordering};
use std::time::Duration;
use tempfile::TempDir;

/// Records lifecycle calls and reports a running state on demand.
struct RecordingPlatform {
    paths: BackendPaths,
    calls: StdMutex<Vec<String>>,
    running: AtomicBool,
    /// When set, `start_data_path` parks until `release` so a test can act while
    /// a start is in flight.
    hold_start: AtomicBool,
    entered: tokio::sync::Notify,
    release: tokio::sync::Notify,
    /// When set, `stop_data_path` parks until `stop_release` so a test can act
    /// while a stop is in flight.
    hold_stop: AtomicBool,
    stop_entered: tokio::sync::Notify,
    stop_release: tokio::sync::Notify,
    /// When set, `set_os_proxy` parks until `os_proxy_release` so a test can act
    /// while a live OS-proxy update is in flight.
    hold_os_proxy: AtomicBool,
    os_proxy_entered: tokio::sync::Notify,
    os_proxy_release: tokio::sync::Notify,
    /// The running core's `force-in` port the connectivity probe goes through;
    /// 0 = no proxy to probe.
    core_socks: AtomicU16,
    /// Reads of the app-state file so far, and the one read (1-based) that
    /// reports a revision one newer, as a concurrent process's commit would.
    app_state_reads: AtomicUsize,
    bump_state_read_at: AtomicUsize,
    /// The plan of the last start.
    started: StdMutex<Option<DataPathPlan>>,
    /// Handed out once by `watch_network_change`.
    network: StdMutex<Option<tokio::sync::mpsc::Receiver<()>>>,
    uplink_restarts: AtomicBool,
    /// When set, `stop_data_path` fails and leaves the data path running.
    fail_stop: AtomicBool,
    /// When set, only a finalizing stop (`keep_service_state == false`, as
    /// the proof-failure teardown issues) fails.
    fail_finalize_stop: AtomicBool,
    /// The recorded data path still claims to run but its core process is gone, as
    /// after a crash or an OOM kill.
    core_dead: AtomicBool,
    /// The profile the recorded data path names, as a fresh process would read it.
    recorded_profile: StdMutex<Option<String>>,
    /// The typed root the recorded data path names, as a fresh process
    /// would read it cross-process.
    recorded_root: StdMutex<Option<kasumi_core::proxy_group::ActiveTarget>>,
    /// When set, `start_data_path` fails with this typed cause instead of starting.
    start_state_error: StdMutex<Option<kasumi_core::state::StateReadError>>,
    /// When set, `set_os_proxy` fails after recording the attempt.
    fail_os_proxy: AtomicBool,
    /// When set, the post-rename directory sync fails, so a commit lands as
    /// committed-with-durability-warning.
    fail_sync_dir: AtomicBool,
    /// When set, `sync_dir` fails only for `run_dir` — the parent the
    /// runtime launch config is published into.
    fail_run_sync_dir: AtomicBool,
    /// An error the platform state probe reports, when set.
    state_error: StdMutex<Option<String>>,
    /// Fake control servers spawned for a materialized launch; aborted on stop.
    control_handles: StdMutex<Vec<tokio::task::JoinHandle<()>>>,
    /// How the fake control endpoint answers; `None` serves nothing there.
    control_mode: StdMutex<Option<crate::group_control::fake::Mode>>,
    /// The live fake endpoints' state, retained so a test can change how
    /// the running fake answers (rejected selects, failing readbacks,
    /// delayed selections) after the startup proof already passed.
    control_clash_state:
        StdMutex<Option<std::sync::Arc<StdMutex<crate::group_control::fake::ClashState>>>>,
    control_xray_state:
        StdMutex<Option<std::sync::Arc<StdMutex<crate::group_control::fake::XrayState>>>>,
    /// When set, `tune_config` stamps a pre-existing clash_api surface into
    /// every sing-box build, so launch materialization must refuse it.
    inject_clash_api: AtomicBool,
    /// Protocols `unavailable_protocols` reports; none unless a test sets them.
    unavailable: StdMutex<&'static [kasumi_core::profile::Protocol]>,
}

impl RecordingPlatform {
    /// Serve the fake control endpoint the just-written launch config
    /// declares — the same contract the real core's listener would meet —
    /// so a group start runs its selection proof end to end.
    async fn spawn_control_fake(&self, plan: &DataPathPlan) {
        let engine = plan.engine;
        let Some(mode) = *self.control_mode.lock().unwrap() else {
            return;
        };
        // Like a real core, the fake starts from the config the plan names:
        // the runtime launch file for a materialized start, the canonical
        // semantic file otherwise.
        let canonical = match engine {
            CoreEngine::SingBox => &self.paths.singbox_config,
            CoreEngine::Xray => &self.paths.xray_config,
        };
        let cfg_path = plan.launch_config.as_deref().unwrap_or(canonical);
        let Some(text) = read_text(self, cfg_path).await else {
            return;
        };
        let Ok(config) = serde_json::from_str::<serde_json::Value>(&text) else {
            return;
        };
        match engine {
            CoreEngine::SingBox => {
                let Some(clash_api) = config.get("experimental").and_then(|e| e.get("clash_api"))
                else {
                    return;
                };
                let port = clash_api
                    .get("external_controller")
                    .and_then(|c| c.as_str())
                    .and_then(|c| c.rsplit(':').next())
                    .and_then(|p| p.parse::<u16>().ok());
                let secret = clash_api
                    .get("secret")
                    .and_then(|s| s.as_str())
                    .unwrap_or_default()
                    .to_string();
                let (Some(port), Some(outbounds)) =
                    (port, config.get("outbounds").and_then(|o| o.as_array()))
                else {
                    return;
                };
                let mut selectors = std::collections::HashMap::new();
                for outbound in outbounds {
                    if matches!(
                        outbound.get("type").and_then(|t| t.as_str()),
                        Some("selector") | Some("urltest")
                    ) && let Some(tag) = outbound.get("tag").and_then(|t| t.as_str())
                        && let Some(members) = outbound.get("outbounds").and_then(|m| m.as_array())
                    {
                        selectors.insert(
                            tag.to_string(),
                            members
                                .iter()
                                .filter_map(|m| m.as_str().map(str::to_string))
                                .collect(),
                        );
                    }
                }
                let fake =
                    crate::group_control::fake::spawn_clash(port, secret, selectors, mode).await;
                *self.control_clash_state.lock().unwrap() = Some(fake.state.clone());
                self.control_handles.lock().unwrap().push(fake.handle);
            }
            CoreEngine::Xray => {
                let port = config
                    .get("inbounds")
                    .and_then(|i| i.as_array())
                    .and_then(|inbounds| {
                        inbounds
                            .iter()
                            .find(|ib| ib.get("tag").and_then(|t| t.as_str()) == Some("api"))
                    })
                    .and_then(|ib| ib.get("port"))
                    .and_then(|p| p.as_u64())
                    .map(|p| p as u16);
                let balancers = config
                    .get("routing")
                    .and_then(|r| r.get("balancers"))
                    .and_then(|b| b.as_array());
                let (Some(port), Some(balancers)) = (port, balancers) else {
                    return;
                };
                let mut map = std::collections::HashMap::new();
                for balancer in balancers {
                    if let (Some(tag), Some(selector)) = (
                        balancer.get("tag").and_then(|t| t.as_str()),
                        balancer.get("selector").and_then(|s| s.as_array()),
                    ) {
                        map.insert(
                            tag.to_string(),
                            selector
                                .iter()
                                .filter_map(|m| m.as_str().map(str::to_string))
                                .collect(),
                        );
                    }
                }
                let fake = crate::group_control::fake::spawn_xray(port, map, mode).await;
                *self.control_xray_state.lock().unwrap() = Some(fake.state.clone());
                self.control_handles.lock().unwrap().push(fake.handle);
            }
        }
    }

    fn new() -> (Arc<Self>, TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path().to_path_buf();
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
        (
            Arc::new(Self {
                paths,
                calls: StdMutex::new(vec![]),
                running: AtomicBool::new(false),
                hold_start: AtomicBool::new(false),
                entered: tokio::sync::Notify::new(),
                release: tokio::sync::Notify::new(),
                hold_stop: AtomicBool::new(false),
                stop_entered: tokio::sync::Notify::new(),
                stop_release: tokio::sync::Notify::new(),
                hold_os_proxy: AtomicBool::new(false),
                os_proxy_entered: tokio::sync::Notify::new(),
                os_proxy_release: tokio::sync::Notify::new(),
                core_socks: AtomicU16::new(0),
                app_state_reads: AtomicUsize::new(0),
                bump_state_read_at: AtomicUsize::new(0),
                started: StdMutex::new(None),
                network: StdMutex::new(None),
                uplink_restarts: AtomicBool::new(true),
                fail_stop: AtomicBool::new(false),
                fail_finalize_stop: AtomicBool::new(false),
                recorded_profile: StdMutex::new(None),
                recorded_root: StdMutex::new(None),
                core_dead: AtomicBool::new(false),
                start_state_error: StdMutex::new(None),
                fail_os_proxy: AtomicBool::new(false),
                fail_sync_dir: AtomicBool::new(false),
                fail_run_sync_dir: AtomicBool::new(false),
                state_error: StdMutex::new(None),
                unavailable: StdMutex::new(&[]),
                control_handles: StdMutex::new(Vec::new()),
                control_mode: StdMutex::new(Some(crate::group_control::fake::Mode::Normal)),
                control_clash_state: StdMutex::new(None),
                control_xray_state: StdMutex::new(None),
                inject_clash_api: AtomicBool::new(false),
            }),
            dir,
        )
    }
    fn log(&self, s: &str) {
        self.calls.lock().unwrap().push(s.into());
    }

    /// Change how the already-running fake control endpoint answers, and
    /// how the next spawned one will.
    fn set_control_mode(&self, mode: crate::group_control::fake::Mode) {
        *self.control_mode.lock().unwrap() = Some(mode);
        if let Some(state) = self.control_clash_state.lock().unwrap().clone() {
            state.lock().unwrap().mode = mode;
        }
        if let Some(state) = self.control_xray_state.lock().unwrap().clone() {
            state.lock().unwrap().mode = mode;
        }
    }

    fn set_fail_next_readbacks(&self, count: usize) {
        if let Some(state) = self.control_clash_state.lock().unwrap().clone() {
            state.lock().unwrap().fail_next_readbacks = count;
        }
        if let Some(state) = self.control_xray_state.lock().unwrap().clone() {
            state.lock().unwrap().fail_next_readbacks = count;
        }
    }

    fn set_select_delay(&self, delay: Duration) {
        if let Some(state) = self.control_clash_state.lock().unwrap().clone() {
            state.lock().unwrap().select_delay = delay;
        }
        if let Some(state) = self.control_xray_state.lock().unwrap().clone() {
            state.lock().unwrap().select_delay = delay;
        }
    }

    fn clash_state(
        &self,
    ) -> Option<std::sync::Arc<StdMutex<crate::group_control::fake::ClashState>>> {
        self.control_clash_state.lock().unwrap().clone()
    }

    fn xray_state(
        &self,
    ) -> Option<std::sync::Arc<StdMutex<crate::group_control::fake::XrayState>>> {
        self.control_xray_state.lock().unwrap().clone()
    }

    fn start_count(&self) -> usize {
        self.calls
            .lock()
            .unwrap()
            .iter()
            .filter(|call| call.starts_with("start:"))
            .count()
    }
}

#[async_trait::async_trait]
impl Platform for RecordingPlatform {
    fn paths(&self) -> &BackendPaths {
        &self.paths
    }
    fn tune_config(&self, engine: CoreEngine, config: &mut serde_json::Value) {
        if self.inject_clash_api.load(Ordering::SeqCst) && engine == CoreEngine::SingBox {
            config["experimental"]["clash_api"] = serde_json::json!({
                "external_controller": "127.0.0.1:9999",
                "secret": "injected-bytes",
            });
        }
    }
    fn host_traits(&self) -> HostTraits {
        HostTraits {
            proxy_modes: true,
            app_routing: AppRouting::PerProcess,
        }
    }
    fn unavailable_protocols(&self) -> &'static [kasumi_core::profile::Protocol] {
        *self.unavailable.lock().unwrap()
    }
    async fn read_file(&self, path: &std::path::Path) -> std::io::Result<Option<Vec<u8>>> {
        if path == self.paths.app_state {
            let n = self.app_state_reads.fetch_add(1, Ordering::SeqCst) + 1;
            if self.bump_state_read_at.load(Ordering::SeqCst) == n
                && let Some(bytes) = crate::fs::os::read_file(path).await?
            {
                let mut doc: serde_json::Value = serde_json::from_slice(&bytes)?;
                if let Some(rev) = doc.get_mut("revision") {
                    *rev = serde_json::json!(rev.as_u64().unwrap_or(0) + 1);
                }
                return Ok(Some(serde_json::to_vec(&doc)?));
            }
        }
        crate::fs::os::read_file(path).await
    }
    async fn set_os_proxy(&self, mode: ProxyMode, _plan: &DataPathPlan) -> Result<(), String> {
        self.log(&format!("os_proxy:{mode:?}"));
        if self.fail_os_proxy.load(Ordering::SeqCst) {
            return Err("set_os_proxy failed".into());
        }
        if self.hold_os_proxy.load(Ordering::SeqCst) {
            self.os_proxy_entered.notify_one();
            self.os_proxy_release.notified().await;
        }
        Ok(())
    }
    async fn sync_dir(&self, dir: &std::path::Path) -> std::io::Result<()> {
        if self.fail_run_sync_dir.load(Ordering::SeqCst) && dir == self.paths.run_dir {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "runtime directory sync failed",
            ));
        }
        if self.fail_sync_dir.load(Ordering::SeqCst) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "directory sync failed",
            ));
        }
        crate::fs::os::sync_dir(dir).await
    }
    async fn clear_os_proxy(&self) -> Result<(), String> {
        self.log("clear_os_proxy");
        Ok(())
    }
    async fn start_data_path(&self, plan: &DataPathPlan) -> anyhow::Result<()> {
        self.log(&format!("start:{:?}", plan.engine));
        if let Some(e) = self.start_state_error.lock().unwrap().take() {
            return Err(anyhow::Error::new(e).context("cannot read the policy"));
        }
        *self.started.lock().unwrap() = Some(plan.clone());
        if self.hold_start.load(Ordering::SeqCst) {
            self.entered.notify_one();
            self.release.notified().await;
        }
        // A real core refuses to start without its config file; the fake
        // holds the same line for the path the plan named.
        let canonical = match plan.engine {
            CoreEngine::SingBox => &self.paths.singbox_config,
            CoreEngine::Xray => &self.paths.xray_config,
        };
        let cfg_path = plan.launch_config.as_deref().unwrap_or(canonical);
        if !crate::fs::exists(self, cfg_path).await {
            return Err(anyhow::anyhow!("config missing: {}", cfg_path.display()));
        }
        self.running.store(true, Ordering::SeqCst);
        *self.recorded_root.lock().unwrap() = plan.active_target.clone();
        self.spawn_control_fake(plan).await;
        Ok(())
    }
    async fn stop_data_path(&self, opts: StopDataPath) -> anyhow::Result<()> {
        for handle in self.control_handles.lock().unwrap().drain(..) {
            handle.abort();
        }
        self.log(&format!("stop:keep={}", opts.keep_service_state));
        if self.hold_stop.load(Ordering::SeqCst) {
            self.stop_entered.notify_one();
            self.stop_release.notified().await;
        }
        if self.fail_stop.load(Ordering::SeqCst)
            || (self.fail_finalize_stop.load(Ordering::SeqCst) && !opts.keep_service_state)
        {
            anyhow::bail!("stop failed");
        }
        self.running.store(false, Ordering::SeqCst);
        Ok(())
    }
    async fn service_state(&self) -> anyhow::Result<ServiceState> {
        let running = self.running.load(Ordering::SeqCst);
        Ok(ServiceState {
            // Process-up truth; current_status refines it via the connectivity probe.
            state: if running {
                RunState::Connecting
            } else {
                RunState::Stopped
            },
            error: self.state_error.lock().unwrap().clone(),
            upload_bytes: 0,
            download_bytes: 0,
            uptime_sec: 0,
            engine: (running && !self.core_dead.load(Ordering::SeqCst)).then_some(CoreEngine::Xray),
            tether_offload_bypass: false,
        })
    }
    async fn running_profile_id(&self) -> Option<String> {
        self.recorded_profile.lock().unwrap().clone()
    }
    async fn running_root(&self) -> Option<kasumi_core::proxy_group::ActiveTarget> {
        self.recorded_root.lock().unwrap().clone()
    }
    async fn data_path_healthy(&self) -> Option<bool> {
        self.core_dead.load(Ordering::SeqCst).then_some(false)
    }
    async fn capabilities(&self) -> anyhow::Result<PlatformCapabilities> {
        Ok(PlatformCapabilities {
            cores: InstalledCores {
                xray: Some("Xray 1.0".into()),
                singbox: None,
            },
            tun: true,
            bridge: "test".into(),
        })
    }
    fn core_path(&self, _engine: Engine) -> PathBuf {
        PathBuf::new()
    }
    fn watch_network_change(&self) -> Option<tokio::sync::mpsc::Receiver<()>> {
        self.network.lock().unwrap().take()
    }
    fn uplink_change_restarts(&self, plan: Option<&DataPathPlan>) -> bool {
        let seen = match plan {
            None => "no-plan",
            Some(p) if self.started.lock().unwrap().as_ref() == Some(p) => "running-plan",
            Some(_) => "other-plan",
        };
        self.log(&format!("uplink-check:{seen}"));
        self.uplink_restarts.load(Ordering::SeqCst)
    }
    async fn proxy_status(&self) -> anyhow::Result<crate::net::ProxyStatus> {
        let port = self.core_socks.load(Ordering::SeqCst);
        Ok(crate::net::ProxyStatus {
            running: port != 0 && self.running.load(Ordering::SeqCst),
            socks_port: port,
            http_port: 0,
            force_port: port,
        })
    }
}

async fn seed_active(platform: &RecordingPlatform) {
    let prof = sample_vless();
    let mut state = default_app_state();
    state.active_id = Some(prof.meta().id.clone());
    crate::state::seed_app_state(platform, &{
        let mut s = state.clone();
        s.profiles = vec![prof];
        s
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn start_stops_first_then_writes_config_and_starts() {
    let (platform, _d) = RecordingPlatform::new();
    seed_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;

    let r = svc
        .dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    assert!(matches!(r, Response::Ok));
    {
        let calls = platform.calls.lock().unwrap();
        // A start clears any prior OS proxy and tears down first (keep_service_state)
        // before spawning the core.
        assert_eq!(calls[0], "clear_os_proxy");
        assert_eq!(calls[1], "stop:keep=true");
        assert!(calls.iter().any(|c| c.starts_with("start:")));
    }
    let cfg = read_text(&*platform, &platform.paths.xray_config)
        .await
        .unwrap();
    assert!(cfg.contains("outbounds"));
}

/// The lifecycle calls a running data-path gets for one uplink change.
async fn calls_on_uplink_change(restarts: bool) -> Vec<String> {
    let (platform, _d) = RecordingPlatform::new();
    seed_active(&platform).await;
    platform.uplink_restarts.store(restarts, Ordering::SeqCst);
    let (tx, rx) = tokio::sync::mpsc::channel(1);
    *platform.network.lock().unwrap() = Some(rx);
    let svc = Arc::new(Service::new(platform.clone() as Arc<dyn Platform>).await);
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    svc.spawn_network_watch();
    platform.calls.lock().unwrap().clear();
    tx.send(()).await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(platform.running.load(Ordering::SeqCst));
    platform.calls.lock().unwrap().clone()
}

#[tokio::test]
async fn uplink_change_keeps_the_data_path_where_the_platform_repins_it() {
    let calls = calls_on_uplink_change(false).await;
    assert!(
        !calls
            .iter()
            .any(|c| c.starts_with("stop:") || c.starts_with("start:")),
        "{calls:?}"
    );
}

#[tokio::test]
async fn uplink_change_rebuilds_the_data_path_elsewhere() {
    let calls = calls_on_uplink_change(true).await;
    assert!(calls.iter().any(|c| c.starts_with("stop:")), "{calls:?}");
    assert!(calls.iter().any(|c| c.starts_with("start:")), "{calls:?}");
}

#[tokio::test]
async fn an_uplink_change_waits_for_a_lifecycle_in_flight() {
    let (platform, _d) = RecordingPlatform::new();
    seed_active(&platform).await;
    let (tx, rx) = tokio::sync::mpsc::channel(1);
    *platform.network.lock().unwrap() = Some(rx);
    let svc = Arc::new(Service::new(platform.clone() as Arc<dyn Platform>).await);
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    svc.spawn_network_watch();

    // A start holds the lock: the plan it is about to run decides, not the old one.
    let start = svc.serialize.lock().await;
    platform.calls.lock().unwrap().clear();
    tx.send(()).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(platform.calls.lock().unwrap().is_empty());
    drop(start);
    tokio::time::sleep(Duration::from_millis(100)).await;
    let calls = platform.calls.lock().unwrap().clone();
    assert_eq!(
        calls.first().map(String::as_str),
        Some("uplink-check:running-plan")
    );
}

#[tokio::test]
async fn the_platform_decides_on_the_plan_that_runs() {
    let calls = calls_on_uplink_change(false).await;
    assert_eq!(
        calls.first().map(String::as_str),
        Some("uplink-check:running-plan")
    );
}

#[tokio::test]
async fn stop_tears_down_without_keep() {
    let (platform, _d) = RecordingPlatform::new();
    seed_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.dispatch(Command::Stop).await.unwrap();
    assert!(
        platform
            .calls
            .lock()
            .unwrap()
            .iter()
            .any(|c| c == "stop:keep=false")
    );
}

#[tokio::test]
async fn status_event_carries_core_label_after_start() {
    let (platform, _d) = RecordingPlatform::new();
    seed_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    let mut rx = svc.subscribe();
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    // dispatch emits a status frame after the lifecycle change.
    let frame = rx.recv().await.unwrap();
    let PushFrame::Status { value } = frame else {
        panic!("expected status")
    };
    // Process up + no connectivity probe yet → Connecting (refined later).
    assert_eq!(value.service.state, RunState::Connecting);
    assert_eq!(value.core, "Xray 1.0");
    assert!(value.active_id.is_some());
}

#[tokio::test]
async fn concurrent_mutations_serialize_without_lost_update() {
    use kasumi_core::mutate::MutationIntent;
    let (platform, _d) = RecordingPlatform::new();
    crate::state::seed_app_state(&*platform, &default_app_state())
        .await
        .unwrap();
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;

    let mut a = sample_vless();
    a.meta_mut().id = "a".into();
    let mut b = sample_vless();
    b.meta_mut().id = "b".into();

    // Two edits race; without the state-write lock both read the empty list and
    // one overwrites the other. The lock must settle them to both profiles.
    let (r1, r2) = tokio::join!(
        svc.dispatch(Command::Mutate {
            intent: Box::new(MutationIntent::AddProfiles { profiles: vec![a] }),
        }),
        svc.dispatch(Command::Mutate {
            intent: Box::new(MutationIntent::AddProfiles { profiles: vec![b] }),
        }),
    );
    r1.unwrap();
    r2.unwrap();

    let Response::State(reply) = svc.dispatch(Command::ReadState).await.unwrap() else {
        panic!()
    };
    let state = reply.state;
    let mut ids: Vec<&str> = state
        .profiles
        .iter()
        .map(|p| p.meta().id.as_str())
        .collect();
    ids.sort_unstable();
    assert_eq!(ids, vec!["a", "b"]);
}

#[tokio::test]
async fn move_group_at_revision_allows_only_one_same_base_write() {
    use kasumi_core::mutate::{MutationIntent, RulePlacement};
    use kasumi_core::state::Group;
    let (platform, _d) = RecordingPlatform::new();
    let mut state = default_app_state();
    for id in ["a", "b", "c"] {
        state.groups.push(Group {
            id: id.into(),
            name: id.into(),
            sub_id: None,
        });
    }
    crate::state::seed_app_state(&*platform, &state)
        .await
        .unwrap();
    let revision = crate::state::try_read_state_snapshot(&*platform)
        .await
        .unwrap()
        .unwrap()
        .revision;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    let command = |id: &str| Command::MutateAtRevision {
        expected_revision: revision,
        intent: Box::new(MutationIntent::MoveGroup {
            id: id.into(),
            placement: RulePlacement::Append,
        }),
    };
    let (first, second) = tokio::join!(svc.dispatch(command("a")), svc.dispatch(command("b")));
    let expected = match (first, second) {
        (Ok(Response::State(reply)), Err(error)) => {
            assert_eq!(reply.revision, revision + 1);
            assert_eq!(error.code, CommandErrorCode::RevisionConflict);
            vec!["g-main", "b", "c", "a"]
        }
        (Err(error), Ok(Response::State(reply))) => {
            assert_eq!(reply.revision, revision + 1);
            assert_eq!(error.code, CommandErrorCode::RevisionConflict);
            vec!["g-main", "a", "c", "b"]
        }
        result => panic!("expected one commit and one conflict, got {result:?}"),
    };
    let snapshot = crate::state::try_read_state_snapshot(&*platform)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(snapshot.revision, revision + 1);
    assert_eq!(
        snapshot
            .state
            .groups
            .iter()
            .map(|group| group.id.as_str())
            .collect::<Vec<_>>(),
        expected
    );
}

#[tokio::test]
async fn move_group_at_revision_rejects_invalid_placements_without_writing() {
    use kasumi_core::mutate::{MutationIntent, RulePlacement};
    use kasumi_core::state::Group;
    let (platform, _d) = RecordingPlatform::new();
    let mut state = default_app_state();
    state.groups.push(Group {
        id: "a".into(),
        name: "A".into(),
        sub_id: None,
    });
    crate::state::seed_app_state(&*platform, &state)
        .await
        .unwrap();
    let revision = crate::state::try_read_state_snapshot(&*platform)
        .await
        .unwrap()
        .unwrap()
        .revision;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    for (id, placement) in [
        ("gone", RulePlacement::Append),
        ("a", RulePlacement::After { id: "gone".into() }),
        ("a", RulePlacement::Before { id: "a".into() }),
        ("g-main", RulePlacement::Append),
        (
            "a",
            RulePlacement::Before {
                id: "g-main".into(),
            },
        ),
    ] {
        let error = svc
            .dispatch(Command::MutateAtRevision {
                expected_revision: revision,
                intent: Box::new(MutationIntent::MoveGroup {
                    id: id.into(),
                    placement,
                }),
            })
            .await
            .unwrap_err();
        assert!(error.message.contains("group"));
    }
    let snapshot = crate::state::try_read_state_snapshot(&*platform)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(snapshot.revision, revision);
    assert_eq!(snapshot.state.groups, state.groups);
}

#[tokio::test]
async fn mutate_at_revision_rejects_a_stale_revision_without_writing() {
    use kasumi_core::mutate::{MutationIntent, RulePlacement};
    let (platform, _d) = RecordingPlatform::new();
    let revision = seed_rules(&platform, &["r1", "r2"]).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    let error = svc
        .dispatch(Command::MutateAtRevision {
            expected_revision: revision + 1,
            intent: Box::new(MutationIntent::MoveRoutingRule {
                block_id: "b1".into(),
                id: "r2".into(),
                placement: RulePlacement::Before { id: "r1".into() },
            }),
        })
        .await
        .unwrap_err();
    assert_eq!(error.code, CommandErrorCode::RevisionConflict);
    let snapshot = crate::state::try_read_state_snapshot(&*platform)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(snapshot.revision, revision);
    assert_eq!(rule_ids(&snapshot.state), vec!["r1", "r2"]);
}

#[tokio::test]
async fn mutate_at_revision_fails_closed_when_a_writer_commits_between_read_and_commit() {
    use kasumi_core::mutate::{MutationIntent, RulePlacement};
    let (platform, _d) = RecordingPlatform::new();
    let revision = seed_rules(&platform, &["r1", "r2"]).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    // The first app-state read is the guarded snapshot, the second the commit's
    // own check: report a newer revision on that one, as another process's
    // commit would. A retry or a re-derivation on newer state would then commit
    // successfully, so a typed conflict proves the command failed closed.
    platform.app_state_reads.store(0, Ordering::SeqCst);
    platform.bump_state_read_at.store(2, Ordering::SeqCst);
    let error = svc
        .dispatch(Command::MutateAtRevision {
            expected_revision: revision,
            intent: Box::new(MutationIntent::MoveRoutingRule {
                block_id: "b1".into(),
                id: "r2".into(),
                placement: RulePlacement::Before { id: "r1".into() },
            }),
        })
        .await
        .unwrap_err();
    assert_eq!(error.code, CommandErrorCode::RevisionConflict);
    platform.bump_state_read_at.store(0, Ordering::SeqCst);
    let snapshot = crate::state::try_read_state_snapshot(&*platform)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(snapshot.revision, revision);
    assert_eq!(rule_ids(&snapshot.state), vec!["r1", "r2"]);
}

#[tokio::test]
async fn mutate_at_revision_commits_on_the_expected_generation() {
    use kasumi_core::mutate::{MutationIntent, RulePlacement};
    let (platform, _d) = RecordingPlatform::new();
    let revision = seed_rules(&platform, &["r1", "r2"]).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    let Response::State(reply) = svc
        .dispatch(Command::MutateAtRevision {
            expected_revision: revision,
            intent: Box::new(MutationIntent::MoveRoutingRule {
                block_id: "b1".into(),
                id: "r2".into(),
                placement: RulePlacement::Before { id: "r1".into() },
            }),
        })
        .await
        .unwrap()
    else {
        panic!("expected state")
    };
    assert_eq!(reply.revision, revision + 1);
    assert_eq!(rule_ids(&reply.state), vec!["r2", "r1"]);
}

#[tokio::test]
async fn create_routing_rule_lands_before_a_catch_all_through_the_conditional_write() {
    use kasumi_core::mutate::MutationIntent;
    let (platform, _d) = RecordingPlatform::new();
    let revision = seed_rules(&platform, &["r1"]).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    let mut catch_all = kasumi_core::state::RoutingRule {
        id: "all".into(),
        remarks: "all".into(),
        enabled: true,
        outbound_tag: "proxy".into(),
        target: None,
        domain: None,
        ip: None,
        port: Some("0-65535".into()),
        network: None,
        protocol: None,
        process: None,
        package_name: None,
        source_ip: None,
    };
    let create =
        |expected_revision: u64, rule: kasumi_core::state::RoutingRule| Command::MutateAtRevision {
            expected_revision,
            intent: Box::new(MutationIntent::CreateRoutingRule {
                block_id: "b1".into(),
                rule: Box::new(rule),
            }),
        };
    let Response::State(reply) = svc
        .dispatch(create(revision, catch_all.clone()))
        .await
        .unwrap()
    else {
        panic!("expected state")
    };
    assert_eq!(reply.revision, revision + 1);
    assert_eq!(rule_ids(&reply.state), vec!["r1", "all"]);
    // A second ordinary rule lands above the catch-all in the same commit.
    catch_all.id = "r2".into();
    catch_all.remarks = "r2".into();
    catch_all.port = None;
    let Response::State(reply) = svc.dispatch(create(revision + 1, catch_all)).await.unwrap()
    else {
        panic!("expected state")
    };
    assert_eq!(reply.revision, revision + 2);
    assert_eq!(rule_ids(&reply.state), vec!["r1", "r2", "all"]);
}

#[tokio::test]
async fn two_moves_at_the_same_revision_commit_only_the_first() {
    use kasumi_core::mutate::{MutationIntent, RulePlacement};
    let (platform, _d) = RecordingPlatform::new();
    let revision = seed_rules(&platform, &["r1", "r2", "r3"]).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    let move_rule = |id: &str, anchor: &str| Command::MutateAtRevision {
        expected_revision: revision,
        intent: Box::new(MutationIntent::MoveRoutingRule {
            block_id: "b1".into(),
            id: id.into(),
            placement: RulePlacement::Before { id: anchor.into() },
        }),
    };
    // The first reply is dropped, as a transport would lose it: its commit is
    // still the persisted winner.
    svc.dispatch(move_rule("r2", "r1")).await.unwrap();
    let calls_before = platform.calls.lock().unwrap().len();
    let error = svc.dispatch(move_rule("r3", "r1")).await.unwrap_err();
    assert_eq!(error.code, CommandErrorCode::RevisionConflict);
    // The loser ran no reconciliation or lifecycle work.
    assert_eq!(platform.calls.lock().unwrap().len(), calls_before);
    let snapshot = crate::state::try_read_state_snapshot(&*platform)
        .await
        .unwrap()
        .unwrap();
    // Exactly the winner landed, at exactly one new revision.
    assert_eq!(snapshot.revision, revision + 1);
    assert_eq!(rule_ids(&snapshot.state), vec!["r2", "r1", "r3"]);
}

/// Persist one block `b1` holding rules `ids`, and return the committed revision.
async fn seed_rules(platform: &RecordingPlatform, ids: &[&str]) -> u64 {
    let mut state = default_app_state();
    state.rule_blocks = vec![kasumi_core::route::RuleBlock {
        id: "b1".into(),
        name: "B".into(),
        source_sub_id: None,
        rules: ids
            .iter()
            .map(|id| kasumi_core::state::RoutingRule {
                id: (*id).into(),
                remarks: (*id).into(),
                enabled: true,
                outbound_tag: "proxy".into(),
                target: None,
                domain: None,
                ip: None,
                port: None,
                network: None,
                protocol: None,
                process: None,
                package_name: None,
                source_ip: None,
            })
            .collect(),
    }];
    crate::state::seed_app_state(platform, &state)
        .await
        .unwrap();
    crate::state::try_read_state_snapshot(platform)
        .await
        .unwrap()
        .unwrap()
        .revision
}

fn rule_ids(state: &kasumi_core::state::AppState) -> Vec<&str> {
    state.rule_blocks[0]
        .rules
        .iter()
        .map(|r| r.id.as_str())
        .collect()
}

#[tokio::test]
async fn importing_a_backup_reports_the_profiles_left_out() {
    let (platform, _d) = RecordingPlatform::new();
    crate::state::seed_app_state(&*platform, &default_app_state())
        .await
        .unwrap();
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    let mut backup = serde_json::to_value(default_app_state()).unwrap();
    backup["profiles"] = serde_json::json!([
        serde_json::to_value(sample_vless()).unwrap(),
        { "protocol": "vless", "meta": { "id": "broken" } },
    ]);
    let cmd: Command = serde_json::from_value(serde_json::json!({
        "cmd": "importBackup", "backup": backup, "mode": "merge"
    }))
    .unwrap();
    let Response::BackupRestored(restored) = svc.dispatch(cmd).await.unwrap() else {
        panic!("expected backupRestored")
    };
    assert_eq!(restored.skipped_profiles, 1);
    assert_eq!(restored.state.profiles.len(), 1);
    let Response::State(reply) = svc.dispatch(Command::ReadState).await.unwrap() else {
        panic!()
    };
    let state = reply.state;
    assert_eq!(state.profiles.len(), 1);
}

#[tokio::test]
async fn conditional_import_with_a_stale_revision_changes_nothing() {
    use kasumi_core::mutate::{Backup, ImportMode};
    let (platform, _d) = RecordingPlatform::new();
    crate::state::seed_app_state(&*platform, &default_app_state())
        .await
        .unwrap();
    let revision = crate::state::try_read_state_snapshot(&*platform)
        .await
        .unwrap()
        .unwrap()
        .revision;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    let mut incoming = default_app_state();
    incoming.profiles = vec![sample_vless()];
    for mode in [ImportMode::Replace, ImportMode::Merge] {
        let calls_before = platform.calls.lock().unwrap().len();
        let error = svc
            .dispatch(Command::ImportBackupAtRevision {
                expected_revision: revision + 1,
                backup: Box::new(Backup {
                    state: incoming.clone(),
                    skipped_profiles: 0,
                }),
                mode,
            })
            .await
            .unwrap_err();
        assert_eq!(error.code, CommandErrorCode::RevisionConflict);
        // No lifecycle or reconciliation side effect ran for the loser.
        assert_eq!(platform.calls.lock().unwrap().len(), calls_before);
    }
    let snapshot = crate::state::try_read_state_snapshot(&*platform)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(snapshot.revision, revision);
    assert!(snapshot.state.profiles.is_empty());
}

#[tokio::test]
async fn conditional_import_at_the_current_revision_commits() {
    use kasumi_core::mutate::{Backup, ImportMode};
    let (platform, _d) = RecordingPlatform::new();
    crate::state::seed_app_state(&*platform, &default_app_state())
        .await
        .unwrap();
    let revision = crate::state::try_read_state_snapshot(&*platform)
        .await
        .unwrap()
        .unwrap()
        .revision;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    let mut incoming = default_app_state();
    incoming.profiles = vec![sample_vless()];
    let Response::BackupRestored(restored) = svc
        .dispatch(Command::ImportBackupAtRevision {
            expected_revision: revision,
            backup: Box::new(Backup {
                state: incoming,
                skipped_profiles: 2,
            }),
            mode: ImportMode::Replace,
        })
        .await
        .unwrap()
    else {
        panic!("expected backupRestored")
    };
    assert_eq!(restored.revision, revision + 1);
    assert_eq!(restored.skipped_profiles, 2);
    assert_eq!(restored.state.profiles.len(), 1);
}

/// Mutate the persisted settings through the service (the UI's write path).
async fn set_settings(svc: &Service, edit: impl FnOnce(&mut kasumi_core::state::AdvancedSettings)) {
    let Response::State(reply) = svc.dispatch(Command::ReadState).await.unwrap() else {
        panic!()
    };
    let state = reply.state;
    let mut settings = state.settings.clone();
    edit(&mut settings);
    svc.dispatch(Command::Mutate {
        intent: Box::new(kasumi_core::mutate::MutationIntent::SetSettings {
            settings: Box::new(settings),
        }),
    })
    .await
    .unwrap();
}

async fn pending_restart(svc: &Service) -> bool {
    svc.current_status().await.unwrap().pending_restart
}

#[tokio::test]
async fn a_stopped_service_cannot_be_flagged_pending() {
    let (platform, _d) = RecordingPlatform::new();
    seed_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    assert!(!pending_restart(&svc).await);

    svc.dispatch(Command::Stop).await.unwrap();
    assert!(!pending_restart(&svc).await);

    // A refresh that cloned the running baseline before the stop reaches its flag write
    // with nothing running: the stop's clear stands, and nothing is reported pending.
    assert!(!svc.set_pending_restart(true));
    assert!(!pending_restart(&svc).await);

    // Once a start lands again, the same call flags the new baseline.
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    assert!(svc.set_pending_restart(true));
    assert!(pending_restart(&svc).await);
}

#[tokio::test]
async fn config_mutation_flags_pending_restart_until_restart() {
    let (platform, _d) = RecordingPlatform::new();
    seed_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;

    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    assert!(!pending_restart(&svc).await);

    // A setting that lands in the built core config → the running path is stale.
    let mut rx = svc.subscribe();
    set_settings(&svc, |s| s.fragment = true).await;
    assert!(pending_restart(&svc).await);
    // The flag flip pushed a status frame immediately.
    let PushFrame::Status { value } = rx.recv().await.unwrap() else {
        panic!("expected status")
    };
    assert!(value.pending_restart);

    // Reverting the edit settles the running path back to non-stale.
    set_settings(&svc, |s| s.fragment = false).await;
    assert!(!pending_restart(&svc).await);

    // Restart applies whatever is saved and clears the flag.
    set_settings(&svc, |s| s.fragment = true).await;
    assert!(pending_restart(&svc).await);
    svc.dispatch(Command::Restart { profile_id: None })
        .await
        .unwrap();
    assert!(!pending_restart(&svc).await);
}

#[tokio::test]
async fn an_ordinary_restart_clears_a_published_refresh_restart_failure() {
    let (platform, _d) = RecordingPlatform::new();
    seed_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    *svc.refresh_restart_error.lock().unwrap() =
        Some(("subscription refresh restart failed: boom".to_string(), 0));
    let status = svc.current_status().await.unwrap();
    assert!(
        status
            .service
            .error
            .as_deref()
            .is_some_and(|e| e.contains("refresh restart failed")),
        "{:?}",
        status.service.error
    );

    svc.dispatch(Command::Restart { profile_id: None })
        .await
        .unwrap();
    let status = svc.current_status().await.unwrap();
    assert!(
        status
            .service
            .error
            .as_deref()
            .is_none_or(|e| !e.contains("refresh restart failed")),
        "ordinary restart superseded the published failure: {:?}",
        status.service.error
    );
}

#[tokio::test]
async fn changed_geo_data_flags_pending_restart_until_the_next_start() {
    use crate::updater::LifecycleControl;
    let (platform, _d) = RecordingPlatform::new();
    seed_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    platform.calls.lock().unwrap().clear();

    let mut rx = svc.subscribe();
    svc.note_assets_changed().await;
    assert!(pending_restart(&svc).await);
    let PushFrame::Status { value } = rx.recv().await.unwrap() else {
        panic!("expected status")
    };
    assert!(value.pending_restart);
    // Nothing was restarted behind the user's back.
    assert!(platform.calls.lock().unwrap().is_empty());

    // A settings edit that settles back to the running build keeps the geo flag.
    set_settings(&svc, |s| s.fragment = true).await;
    set_settings(&svc, |s| s.fragment = false).await;
    assert!(pending_restart(&svc).await);

    svc.dispatch(Command::Restart { profile_id: None })
        .await
        .unwrap();
    assert!(!pending_restart(&svc).await);
}

#[tokio::test]
async fn a_failed_stop_keeps_the_geo_flag() {
    use crate::updater::LifecycleControl;
    let (platform, _d) = RecordingPlatform::new();
    seed_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    svc.note_assets_changed().await;

    platform.fail_stop.store(true, Ordering::SeqCst);
    assert!(svc.dispatch(Command::Stop).await.is_err());
    // The core still runs on the old data.
    assert!(pending_restart(&svc).await);

    platform.fail_stop.store(false, Ordering::SeqCst);
    svc.dispatch(Command::Stop).await.unwrap();
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    assert!(!pending_restart(&svc).await);
}

#[tokio::test]
async fn failed_stop_preserves_running_config_and_pending_restart() {
    let (platform, _d) = RecordingPlatform::new();
    seed_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();

    set_settings(&svc, |s| s.fragment = true).await;
    assert!(svc.running_config.lock().unwrap().is_some());
    assert!(pending_restart(&svc).await);

    platform.calls.lock().unwrap().clear();
    platform.fail_stop.store(true, Ordering::SeqCst);
    assert!(svc.dispatch(Command::Stop).await.is_err());
    assert!(
        platform
            .calls
            .lock()
            .unwrap()
            .iter()
            .any(|c| c == "clear_os_proxy")
    );
    assert!(svc.running_config.lock().unwrap().is_some());
    assert!(pending_restart(&svc).await);
    assert!(platform.running.load(Ordering::SeqCst));

    // The baseline is still intact, so reverting the edit clears pending_restart
    // and re-applying it raises pending_restart again.
    set_settings(&svc, |s| s.fragment = false).await;
    assert!(!pending_restart(&svc).await);
    set_settings(&svc, |s| s.fragment = true).await;
    assert!(pending_restart(&svc).await);

    platform.fail_stop.store(false, Ordering::SeqCst);
    svc.dispatch(Command::Stop).await.unwrap();
    assert!(svc.running_config.lock().unwrap().is_none());
    assert!(!pending_restart(&svc).await);
}

#[tokio::test]
async fn stop_blocks_live_os_proxy_reenable_during_and_after_failed_stop() {
    let (platform, _d) = RecordingPlatform::new();
    seed_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;

    set_settings(&svc, |s| s.proxy_mode = ProxyMode::ProxyOnly).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();

    // Concurrent mutation while Stop is awaiting stop_data_path must not re-enable OS proxy.
    platform.calls.lock().unwrap().clear();
    platform.hold_stop.store(true, Ordering::SeqCst);
    let stopping = tokio::spawn({
        let svc = Arc::clone(&svc);
        async move { svc.dispatch(Command::Stop).await }
    });
    platform.stop_entered.notified().await;
    set_settings(&svc, |s| s.proxy_mode = ProxyMode::System).await;
    assert!(
        !platform
            .calls
            .lock()
            .unwrap()
            .iter()
            .any(|c| c == "os_proxy:System")
    );
    platform.stop_release.notify_one();
    stopping.await.unwrap().unwrap();
    assert!(
        !platform
            .calls
            .lock()
            .unwrap()
            .iter()
            .any(|c| c == "os_proxy:System")
    );

    // Failed Stop keeps OS proxy blocked against subsequent live mode switches until Start succeeds.
    platform.hold_stop.store(false, Ordering::SeqCst);
    set_settings(&svc, |s| s.proxy_mode = ProxyMode::ProxyOnly).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    platform.calls.lock().unwrap().clear();
    platform.fail_stop.store(true, Ordering::SeqCst);
    assert!(svc.dispatch(Command::Stop).await.is_err());
    assert!(
        platform
            .calls
            .lock()
            .unwrap()
            .iter()
            .any(|c| c == "clear_os_proxy")
    );

    set_settings(&svc, |s| s.proxy_mode = ProxyMode::System).await;
    assert!(
        !platform
            .calls
            .lock()
            .unwrap()
            .iter()
            .any(|c| c == "os_proxy:System")
    );
    assert!(pending_restart(&svc).await);

    platform.fail_stop.store(false, Ordering::SeqCst);
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    assert!(
        platform
            .calls
            .lock()
            .unwrap()
            .iter()
            .any(|c| c == "os_proxy:System")
    );

    // Start/Restart also clears the OS proxy before stop_data_path and keeps live
    // mode switches blocked if stop_data_path fails.
    set_settings(&svc, |s| s.proxy_mode = ProxyMode::ProxyOnly).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    platform.calls.lock().unwrap().clear();
    platform.fail_stop.store(true, Ordering::SeqCst);
    assert!(
        svc.dispatch(Command::Restart { profile_id: None })
            .await
            .is_err()
    );
    {
        let calls = platform.calls.lock().unwrap();
        let clear_idx = calls.iter().position(|c| c == "clear_os_proxy").unwrap();
        let stop_idx = calls.iter().position(|c| c == "stop:keep=true").unwrap();
        assert!(clear_idx < stop_idx, "{calls:?}");
    }
    set_settings(&svc, |s| s.proxy_mode = ProxyMode::System).await;
    assert!(
        !platform
            .calls
            .lock()
            .unwrap()
            .iter()
            .any(|c| c == "os_proxy:System")
    );
    assert!(pending_restart(&svc).await);
}

#[tokio::test]
async fn a_manual_geo_download_flags_pending_restart_only_when_it_changes() {
    let (platform, _d) = RecordingPlatform::new();
    seed_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    platform.calls.lock().unwrap().clear();
    tokio::fs::create_dir_all(&platform.paths.dat_dir)
        .await
        .unwrap();
    let (base, _) = crate::testutil::serve(vec![
        crate::testutil::http_response(200, &[], b"geo-v1"),
        crate::testutil::http_response(200, &[], b"geo-v1"),
    ])
    .await;
    let download = || Command::DownloadAsset {
        filename: "geoip.dat".into(),
        url: format!("{base}/geoip.dat"),
        mode: Default::default(),
    };

    svc.dispatch(download()).await.unwrap();
    assert!(pending_restart(&svc).await);
    assert!(platform.calls.lock().unwrap().is_empty());

    // The same bytes again leave a fresh start with nothing pending.
    svc.dispatch(Command::Restart { profile_id: None })
        .await
        .unwrap();
    svc.dispatch(download()).await.unwrap();
    assert!(!pending_restart(&svc).await);
}

#[tokio::test]
async fn tun_engine_tuning_flags_pending_restart() {
    let (platform, _d) = RecordingPlatform::new();
    seed_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();

    // The xray core runs behind tun2socks, which reads its MTU only at start.
    set_settings(&svc, |s| s.tun_mtu = 1280).await;
    assert!(pending_restart(&svc).await);

    let defaults = kasumi_core::state::AdvancedSettings::default();
    set_settings(&svc, |s| s.tun_mtu = defaults.tun_mtu).await;
    assert!(!pending_restart(&svc).await);
}

#[tokio::test]
async fn ui_only_mutation_keeps_pending_restart_clear() {
    let (platform, _d) = RecordingPlatform::new();
    seed_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();

    // None of these settings reaches the built config: no restart needed.
    set_settings(&svc, |s| {
        s.delay_test_url = Some("https://probe.example/gen".into())
    })
    .await;
    set_settings(&svc, |s| s.log_rotate_max_kb = 1024).await;
    set_settings(&svc, |s| s.connectivity_check = false).await;
    assert!(!pending_restart(&svc).await);
}

#[tokio::test]
async fn mutation_while_stopped_keeps_pending_restart_clear() {
    let (platform, _d) = RecordingPlatform::new();
    seed_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;

    // Nothing runs, so nothing can be stale — even for a config-level edit.
    set_settings(&svc, |s| s.fragment = true).await;
    assert!(!pending_restart(&svc).await);

    // A start from the mutated state runs it as saved: still nothing pending.
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    assert!(!pending_restart(&svc).await);

    // Stop drops the baseline and the flag stays down for later edits.
    svc.dispatch(Command::Stop).await.unwrap();
    set_settings(&svc, |s| s.fragment = false).await;
    assert!(!pending_restart(&svc).await);
}

#[tokio::test]
async fn non_tun_mode_switch_applies_live_without_pending_restart() {
    let (platform, _d) = RecordingPlatform::new();
    seed_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;

    set_settings(&svc, |s| s.proxy_mode = ProxyMode::ProxyOnly).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    platform.calls.lock().unwrap().clear();

    // proxy-only → system: identical build, no tun involved — re-point the OS
    // proxy live instead of demanding a restart.
    set_settings(&svc, |s| s.proxy_mode = ProxyMode::System).await;
    assert!(!pending_restart(&svc).await);
    assert!(
        platform
            .calls
            .lock()
            .unwrap()
            .iter()
            .any(|c| c == "os_proxy:System")
    );

    // system → tun crosses the tun boundary: a restart is required.
    set_settings(&svc, |s| s.proxy_mode = ProxyMode::Tun).await;
    assert!(pending_restart(&svc).await);
}

#[tokio::test]
async fn read_state_is_not_blocked_while_set_os_proxy_is_in_flight() {
    let (platform, _d) = RecordingPlatform::new();
    seed_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;

    set_settings(&svc, |s| s.proxy_mode = ProxyMode::ProxyOnly).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();

    platform.hold_os_proxy.store(true, Ordering::SeqCst);
    let mut switching = tokio::spawn({
        let svc = Arc::clone(&svc);
        async move {
            set_settings(&svc, |s| s.proxy_mode = ProxyMode::System).await;
        }
    });
    platform.os_proxy_entered.notified().await;

    // ReadState takes state_write; it must complete immediately even while
    // set_os_proxy is parked inside os_proxy_blocked.
    let read = tokio::time::timeout(Duration::from_millis(200), svc.dispatch(Command::ReadState))
        .await
        .expect("ReadState must not wait for in-flight set_os_proxy");
    assert!(read.is_ok());
    assert!(!switching.is_finished());

    platform.hold_os_proxy.store(false, Ordering::SeqCst);
    platform.os_proxy_release.notify_one();
    (&mut switching).await.unwrap();
    assert!(!pending_restart(&svc).await);
}

#[tokio::test]
async fn delayed_older_reconciliation_cannot_overwrite_the_newer_decision() {
    let (platform, _d) = RecordingPlatform::new();
    seed_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;

    set_settings(&svc, |s| s.proxy_mode = ProxyMode::ProxyOnly).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    platform.calls.lock().unwrap().clear();

    // An older committed generation whose reconciliation completes late: it
    // would have applied a live System re-point. The newer Tun mutation
    // reconciles first and demands a restart.
    let snapshot = crate::state::try_read_state_snapshot(&*platform)
        .await
        .unwrap()
        .unwrap();
    let older = {
        let mut state = snapshot.state.clone();
        state.settings.proxy_mode = ProxyMode::System;
        crate::state::CommittedState {
            revision: snapshot.revision,
            state,
            origin: crate::state::CommitOrigin::UiMutation,
            durability_warning: None,
        }
    };

    set_settings(&svc, |s| s.proxy_mode = ProxyMode::Tun).await;
    assert!(pending_restart(&svc).await);

    svc.reconcile_committed(&older).await;
    assert!(
        !platform
            .calls
            .lock()
            .unwrap()
            .iter()
            .any(|c| c == "os_proxy:System"),
        "a delayed older revision must not apply its live action"
    );
    assert!(pending_restart(&svc).await);

    // Reconciling the newest generation again is harmless: same decision.
    let newest = crate::state::try_read_state_snapshot(&*platform)
        .await
        .unwrap()
        .unwrap();
    svc.reconcile_committed(&crate::state::CommittedState {
        revision: newest.revision,
        state: newest.state,
        origin: crate::state::CommitOrigin::UiMutation,
        durability_warning: None,
    })
    .await;
    assert!(pending_restart(&svc).await);
}

#[tokio::test]
async fn a_paused_older_reconciliation_cannot_decide_after_a_newer_one() {
    let _seam = super::lifecycle::WATERMARK_PAUSE_TESTS.lock().await;
    let (platform, _d) = RecordingPlatform::new();
    seed_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();

    // A real committed edit raises pending restart; its revision is the older
    // generation the paused reconciliation below would clear again.
    set_settings(&svc, |s| s.fragment = true).await;
    assert!(pending_restart(&svc).await);
    let committed = crate::state::try_read_state_snapshot(&*platform)
        .await
        .unwrap()
        .unwrap();
    let older = {
        let mut state = committed.state.clone();
        state.settings.fragment = false;
        crate::state::CommittedState {
            revision: committed.revision,
            state,
            origin: crate::state::CommitOrigin::UiMutation,
            durability_warning: None,
        }
    };
    let newer = crate::state::CommittedState {
        revision: committed.revision + 1,
        state: committed.state.clone(),
        origin: crate::state::CommitOrigin::UiMutation,
        durability_warning: None,
    };

    platform.calls.lock().unwrap().clear();
    // Hold the older reconciliation right after it claimed the watermark —
    // the exact window where it used to decide last, after the newer one.
    let (reached, reached_rx) = tokio::sync::oneshot::channel();
    let (release, release_rx) = tokio::sync::oneshot::channel();
    *svc.watermark_pause.lock().unwrap() = Some(super::lifecycle::WatermarkPause {
        revision: committed.revision,
        reached,
        release: release_rx,
    });
    // A parallel service over the same platform reaching the same revision
    // must not consume this service's pause: it reconciles straight through
    // (nothing is running under it), leaving the armed pause for `svc`.
    let other = Service::new(platform.clone() as Arc<dyn Platform>).await;
    other.reconcile_committed(&older).await;
    let older_task = {
        let svc = Arc::clone(&svc);
        tokio::spawn(async move { svc.reconcile_committed(&older).await })
    };
    tokio::time::timeout(Duration::from_secs(5), reached_rx)
        .await
        .expect("older reconciliation reaches the seam")
        .unwrap();

    let newer_task = {
        let svc = Arc::clone(&svc);
        tokio::spawn(async move { svc.reconcile_committed(&newer).await })
    };
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        !newer_task.is_finished(),
        "the newer reconciliation must queue behind the paused older one"
    );

    drop(release);
    older_task.await.unwrap();
    newer_task.await.unwrap();

    // The newer generation decided last: restart stays pending, and neither
    // generation produced a live OS-proxy call.
    assert!(pending_restart(&svc).await);
    assert!(
        !platform
            .calls
            .lock()
            .unwrap()
            .iter()
            .any(|c| c.starts_with("os_proxy:")),
        "no stale live OS-proxy action may be applied"
    );
}

#[tokio::test]
async fn stale_live_proxy_action_is_skipped_after_newer_mutation() {
    let (platform, _d) = RecordingPlatform::new();
    seed_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;

    set_settings(&svc, |s| s.proxy_mode = ProxyMode::ProxyOnly).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    platform.calls.lock().unwrap().clear();

    // Precompute a live-mode action, then supersede it with a newer mutation
    // before applying: the generation guard must skip the stale action.
    let stale_action = {
        let _write = svc.state_write.lock().await;
        let snapshot = crate::state::try_read_state_snapshot(&*platform)
            .await
            .unwrap()
            .unwrap();
        let mut state = snapshot.state;
        state.settings.proxy_mode = ProxyMode::System;
        svc.refresh_pending_restart(&state, snapshot.revision, None)
            .await
            .live_proxy
            .expect("live mode switch produces an action")
    };

    set_settings(&svc, |s| s.proxy_mode = ProxyMode::Tun).await;
    assert!(pending_restart(&svc).await);

    svc.apply_live_proxy_action(stale_action).await;
    assert!(
        !platform
            .calls
            .lock()
            .unwrap()
            .iter()
            .any(|c| c == "os_proxy:System"),
        "stale live-proxy action must not run after a newer mutation"
    );
    assert!(pending_restart(&svc).await);
}

#[tokio::test]
async fn ui_and_backup_routes_reconcile_their_actual_committed_revisions() {
    let (platform, _d) = RecordingPlatform::new();
    seed_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    let before = crate::state::try_read_state_snapshot(&*platform)
        .await
        .unwrap()
        .unwrap();

    // The UI mutation route: one commit, and pending restart follows it.
    set_settings(&svc, |s| s.fragment = true).await;
    assert!(pending_restart(&svc).await);
    let after_ui = crate::state::try_read_state_snapshot(&*platform)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(after_ui.revision, before.revision + 1);
    assert!(after_ui.state.settings.fragment);

    // The backup-import route: replacing with the baseline settings is again
    // one commit, and reconciliation clears the pending flag from it.
    let mut backup_state = after_ui.state.clone();
    backup_state.settings.fragment = false;
    let restored = svc
        .dispatch(Command::ImportBackup {
            backup: Box::new(kasumi_core::mutate::Backup {
                state: backup_state,
                skipped_profiles: 0,
            }),
            mode: kasumi_core::mutate::ImportMode::Replace,
        })
        .await
        .unwrap();
    let Response::BackupRestored(restored) = restored else {
        panic!("expected backupRestored")
    };
    assert!(!restored.state.settings.fragment);
    assert!(!pending_restart(&svc).await);
    let after_backup = crate::state::try_read_state_snapshot(&*platform)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(after_backup.revision, after_ui.revision + 1);
    assert!(!after_backup.state.settings.fragment);

    // The wire replies carry the committed revision with the exact state it
    // committed, so a client can order snapshots from either transport by
    // generation instead of by completion order.
    assert_eq!(restored.revision, after_backup.revision);
    assert_eq!(restored.state, after_backup.state);
    let Response::State(reply) = svc.dispatch(Command::ReadState).await.unwrap() else {
        panic!("expected State response");
    };
    assert_eq!(reply.revision, after_backup.revision);
    assert_eq!(reply.state, after_backup.state);
    let Response::State(reply) = svc
        .dispatch(Command::Mutate {
            intent: Box::new(MutationIntent::SetSettings {
                settings: Box::new(after_backup.state.settings.clone()),
            }),
        })
        .await
        .unwrap()
    else {
        panic!("expected State response");
    };
    assert_eq!(reply.revision, after_backup.revision + 1);
}

#[tokio::test]
async fn apply_subscription_reply_pairs_its_revision_with_the_committed_state() {
    let (platform, _d) = RecordingPlatform::new();
    let mut state = default_app_state();
    state.subscriptions = vec![kasumi_core::state::Subscription {
        id: "s1".into(),
        remarks: "Sub".into(),
        // An empty URL takes the soft-failure path: the error is recorded as
        // one commit, with no network fetch involved.
        url: String::new(),
        ..Default::default()
    }];
    crate::state::seed_app_state(&*platform, &state)
        .await
        .unwrap();
    let before = crate::state::try_read_state_snapshot(&*platform)
        .await
        .unwrap()
        .unwrap();
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;

    let Response::State(reply) = svc
        .dispatch(Command::ApplySubscription {
            sub_id: "s1".into(),
        })
        .await
        .unwrap()
    else {
        panic!("expected State response");
    };

    let after = crate::state::try_read_state_snapshot(&*platform)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(after.revision, before.revision + 1);
    assert_eq!(reply.revision, after.revision);
    assert_eq!(reply.state, after.state);
    assert_eq!(
        reply.state.subscriptions[0].last_error.as_deref(),
        Some("subscription URL is required")
    );
}

#[tokio::test]
async fn a_durability_warning_still_reconciles_without_replaying_the_mutation() {
    let (platform, _d) = RecordingPlatform::new();
    seed_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();

    let before = crate::state::try_read_state_snapshot(&*platform)
        .await
        .unwrap()
        .unwrap();
    // The rename lands but the directory sync fails: the commit is a
    // durability warning, never an uncommitted error a caller could replay.
    platform.fail_sync_dir.store(true, Ordering::SeqCst);
    set_settings(&svc, |s| s.fragment = true).await;
    platform.fail_sync_dir.store(false, Ordering::SeqCst);

    // Reconciliation ran for the committed state despite the warning...
    assert!(pending_restart(&svc).await);
    // ...and the mutation landed exactly once.
    let after = crate::state::try_read_state_snapshot(&*platform)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(after.revision, before.revision + 1);
    assert!(after.state.settings.fragment);
}

#[tokio::test]
async fn a_failed_live_apply_leaves_the_commit_intact_and_pending() {
    let (platform, _d) = RecordingPlatform::new();
    seed_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    set_settings(&svc, |s| s.proxy_mode = ProxyMode::ProxyOnly).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();

    // The mode switch commits, then its live re-point fails: the failure is
    // reconciliation's, not the write's — the state stays committed.
    platform.fail_os_proxy.store(true, Ordering::SeqCst);
    set_settings(&svc, |s| s.proxy_mode = ProxyMode::System).await;
    platform.fail_os_proxy.store(false, Ordering::SeqCst);

    assert!(pending_restart(&svc).await);
    let stored = crate::state::try_read_state_snapshot(&*platform)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.state.settings.proxy_mode, ProxyMode::System);
}

#[tokio::test]
async fn every_origin_reconciles_to_the_same_pending_decision() {
    use crate::state::CommitOrigin;
    for origin in [
        CommitOrigin::UiMutation,
        CommitOrigin::BackupImport,
        CommitOrigin::SubscriptionApply,
        CommitOrigin::SubscriptionError,
        CommitOrigin::AssetUpdate,
    ] {
        let (platform, _d) = RecordingPlatform::new();
        seed_active(&platform).await;
        let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
        svc.dispatch(Command::Start { profile_id: None })
            .await
            .unwrap();
        assert!(!pending_restart(&svc).await, "{origin:?}");

        let snapshot = crate::state::try_read_state_snapshot(&*platform)
            .await
            .unwrap()
            .unwrap();
        let mut changed = snapshot.state.clone();
        changed.settings.fragment = true;
        svc.reconcile_committed(&crate::state::CommittedState {
            revision: snapshot.revision + 1,
            state: changed,
            origin,
            durability_warning: None,
        })
        .await;
        assert!(pending_restart(&svc).await, "{origin:?}");
    }
}

#[tokio::test]
async fn restoring_the_active_profile_after_a_mode_only_change_clears_pending_restart() {
    let (platform, _d) = RecordingPlatform::new();
    seed_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    set_settings(&svc, |s| s.proxy_mode = ProxyMode::ProxyOnly).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    assert!(!pending_restart(&svc).await);
    let active_id = crate::state::read_app_state_or_skip(&*platform)
        .await
        .unwrap()
        .active_id
        .expect("the seeded profile is active");

    // Dropping the saved selection makes the running core stale.
    svc.dispatch(Command::Mutate {
        intent: Box::new(kasumi_core::mutate::MutationIntent::SetActive { id: None }),
    })
    .await
    .unwrap();
    assert!(pending_restart(&svc).await);

    // With no active profile that mode change cannot be applied, so it stays pending.
    set_settings(&svc, |s| s.proxy_mode = ProxyMode::System).await;
    assert!(pending_restart(&svc).await);

    // Restoring the same profile applies the mode change live: nothing is pending.
    save_active(&svc, &active_id).await;
    assert!(!pending_restart(&svc).await);
    assert!(
        platform
            .calls
            .lock()
            .unwrap()
            .iter()
            .any(|c| c == "os_proxy:System")
    );
}

#[tokio::test]
async fn stateless_command_still_works_through_service() {
    let (platform, _d) = RecordingPlatform::new();
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    let r = svc.dispatch(Command::Capabilities).await.unwrap();
    let Response::Capabilities(c) = r else {
        panic!()
    };
    assert_eq!(c.xray_version, "Xray 1.0");
}

/// Save profiles `a` (active) and `b`.
async fn seed_two(platform: &RecordingPlatform) {
    let mut a = sample_vless();
    a.meta_mut().id = "a".into();
    let mut b = crate::testutil::vless_at(8443);
    b.meta_mut().id = "b".into();
    let mut state = default_app_state();
    state.active_id = Some("a".into());
    state.profiles = vec![a, b];
    crate::state::seed_app_state(platform, &state)
        .await
        .unwrap();
}

/// A state whose active target is a Manual group over profiles `a` and `b`.
fn group_active_state() -> kasumi_core::state::AppState {
    use kasumi_core::proxy_group::{
        ActiveTarget, ProfileIdentity, ProxyGroup, ProxyGroupMember, ProxyGroupMembership,
        ProxyGroupMode, ProxyGroupOrigin,
    };
    let mut a = crate::testutil::vless_at(443);
    a.meta_mut().id = "a".into();
    let mut b = crate::testutil::vless_at(8443);
    b.meta_mut().id = "b".into();
    let member = |key: &str, prof: &kasumi_core::profile::Profile| ProxyGroupMember {
        key: key.into(),
        profile_id: Some(prof.meta().id.clone()),
        identity: ProfileIdentity::from_profile(prof),
        source_tag: None,
        withdrawn: false,
        source_sub_id: None,
        preserved: false,
    };
    let mut state = default_app_state();
    state.profiles = vec![a.clone(), b.clone()];
    state.proxy_groups = vec![ProxyGroup {
        id: "pg1".into(),
        name: "Group".into(),
        engine: CoreEngine::Xray,
        origin: ProxyGroupOrigin::User,
        mode: ProxyGroupMode::Manual,
        membership: ProxyGroupMembership::Explicit,
        members: vec![member("ka", &a), member("kb", &b)],
        selected_member_key: Some("ka".into()),
        probe_url: None,
        probe_interval_secs: None,
    }];
    state.active_target = Some(ActiveTarget::proxy_group("pg1"));
    state
}

async fn seed_group_active(platform: &RecordingPlatform) {
    crate::state::seed_app_state(platform, &group_active_state())
        .await
        .unwrap();
}

#[tokio::test]
async fn start_with_a_group_active_target_records_the_typed_root() {
    let (platform, _d) = RecordingPlatform::new();
    seed_group_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;

    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    let running = svc.running_config.lock().unwrap().clone().unwrap();
    assert_eq!(
        running.root,
        kasumi_core::proxy_group::ActiveTarget::proxy_group("pg1")
    );
    // A group root names no running profile anywhere in status.
    assert_eq!(svc.running_profile_id(), None);
    let status = svc.current_status().await.unwrap();
    assert_eq!(status.running_id, None);
    assert!(!status.pending_restart);
    let cfg = read_text(&*platform, &platform.paths.xray_config)
        .await
        .unwrap();
    assert!(
        cfg.contains("group:pg1"),
        "the group config was written: {cfg}"
    );
}

#[tokio::test]
async fn group_start_verifies_the_nonfirst_persisted_selection_live() {
    let (platform, _d) = RecordingPlatform::new();
    let mut state = group_active_state();
    state.proxy_groups[0].selected_member_key = Some("kb".into());
    crate::state::seed_app_state(&*platform, &state)
        .await
        .unwrap();
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;

    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    let running = svc.running_config.lock().unwrap().clone().unwrap();
    assert!(running.control.is_some(), "the live control handle is kept");
    // The canonical file stays the exact semantic document: no api surface,
    // no control port, ever.
    let canonical = read_text(&*platform, &platform.paths.xray_config)
        .await
        .unwrap();
    let canonical: serde_json::Value = serde_json::from_str(&canonical).unwrap();
    assert!(canonical.get("api").is_none());
    assert!(
        canonical["inbounds"]
            .as_array()
            .unwrap()
            .iter()
            .all(|ib| ib["tag"] != "api"),
        "the canonical semantic config has no control inbound"
    );
    // The core really started from the runtime launch file: the plan the
    // platform was handed names it, and that file (not the canonical one)
    // carries the api inbound.
    let started = platform.started.lock().unwrap().clone().unwrap();
    let runtime = started
        .launch_config
        .clone()
        .expect("the start plan names the runtime launch config");
    let runtime_cfg = read_text(&*platform, &runtime).await.unwrap();
    assert!(
        runtime_cfg.contains("\"tag\": \"api\"") || runtime_cfg.contains("\"tag\":\"api\""),
        "the runtime launch file carries the api inbound: {runtime_cfg}"
    );
}

#[tokio::test]
async fn group_start_readback_failure_tears_the_core_down() {
    let (platform, _d) = RecordingPlatform::new();
    *platform.control_mode.lock().unwrap() = Some(crate::group_control::fake::Mode::WrongReadback);
    seed_group_active(&platform).await;
    let mut svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    Arc::get_mut(&mut svc).unwrap().startup_selection_timeout = Duration::from_millis(1200);

    let result = svc.dispatch(Command::Start { profile_id: None }).await;
    assert!(
        result.is_err(),
        "an unverified selection must fail the start"
    );
    assert!(
        !platform.running.load(Ordering::SeqCst),
        "the just-started core was torn down"
    );
    assert!(svc.running_config.lock().unwrap().is_none());
    let calls = platform.calls.lock().unwrap();
    assert!(
        calls.iter().any(|c| c == "stop:keep=false"),
        "teardown stopped the platform data path: {calls:?}"
    );
}

#[tokio::test]
async fn group_start_without_a_control_endpoint_tears_the_core_down() {
    let (platform, _d) = RecordingPlatform::new();
    *platform.control_mode.lock().unwrap() = None;
    seed_group_active(&platform).await;
    let mut svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    Arc::get_mut(&mut svc).unwrap().startup_selection_timeout = Duration::from_millis(1200);

    let result = svc.dispatch(Command::Start { profile_id: None }).await;
    assert!(result.is_err());
    assert!(!platform.running.load(Ordering::SeqCst));
    assert!(svc.running_config.lock().unwrap().is_none());
}

#[tokio::test]
async fn changing_only_the_group_selection_never_sets_pending_restart() {
    let (platform, _d) = RecordingPlatform::new();
    seed_group_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    assert!(!pending_restart(&svc).await);
    let running_before = svc.running_config.lock().unwrap().clone().unwrap();

    // The persisted Manual selection flips to the other member; a no-op
    // settings edit then forces the standard reconciliation pass. The
    // semantic build is selection-independent, so nothing is owed.
    let mut flipped = group_active_state();
    flipped.proxy_groups[0].selected_member_key = Some("kb".into());
    crate::state::seed_app_state(&*platform, &flipped)
        .await
        .unwrap();
    set_settings(&svc, |s| s.fragment = true).await;
    set_settings(&svc, |s| s.fragment = false).await;
    assert!(
        !pending_restart(&svc).await,
        "a selection-only change must not restart"
    );
    let running_after = svc.running_config.lock().unwrap().clone().unwrap();
    assert!(
        std::sync::Arc::ptr_eq(
            running_before.control.as_ref().unwrap(),
            running_after.control.as_ref().unwrap()
        ),
        "the running core and its control session were never replaced"
    );
}

async fn select_group_member(
    svc: &Service,
    group_id: &str,
    key: &str,
) -> Result<Response, CommandError> {
    svc.dispatch(Command::Mutate {
        intent: Box::new(
            kasumi_core::mutate::MutationIntent::SetProxyGroupMemberSelection {
                group_id: group_id.into(),
                member_key: Some(key.into()),
            },
        ),
    })
    .await
}

async fn runtime_group(svc: &Service, group_id: &str) -> ProxyGroupRuntimeStatus {
    svc.current_status()
        .await
        .unwrap()
        .proxy_groups
        .into_iter()
        .find(|group| group.group_id == group_id)
        .expect("the materialized group is in status")
}

fn running_group_tag(svc: &Service, group_id: &str, key: &str) -> String {
    let running = svc.running_config.lock().unwrap().clone().unwrap();
    let entry = running
        .groups
        .iter()
        .find(|group| group.group_id == group_id)
        .unwrap();
    entry
        .members
        .iter()
        .find(|(member_key, _)| member_key == key)
        .map(|(_, tag)| tag.clone())
        .unwrap()
}

fn xray_override(platform: &RecordingPlatform, balancer: &str) -> Option<String> {
    platform
        .xray_state()?
        .lock()
        .unwrap()
        .overrides
        .get(balancer)
        .cloned()
}

fn xray_select_count(platform: &RecordingPlatform) -> usize {
    platform
        .xray_state()
        .map(|state| {
            state
                .lock()
                .unwrap()
                .seen
                .iter()
                .filter(|seen| seen.contains("OverrideBalancerTarget"))
                .count()
        })
        .unwrap_or(0)
}

/// A Manual group reached only through a routing rule: profile `a` is the
/// active root and the group (members `a`/`b`, selected `ka`) is the
/// rule's destination.
fn rule_group_state(engine: CoreEngine) -> kasumi_core::state::AppState {
    use kasumi_core::proxy_group::{ActiveTarget, RouteTarget};
    use kasumi_core::route::{RouteBlockRef, RuleBlock};
    use kasumi_core::state::{RoutingMode, RoutingRule};
    let mut state = group_active_state();
    state.proxy_groups[0].engine = engine;
    if engine == CoreEngine::SingBox {
        // The launch engine follows the root profile, so the members must
        // resolve to sing-box too or the group is cross-engine.
        for profile in &mut state.profiles {
            profile.meta_mut().core_type = Some(CoreEngine::SingBox);
        }
    }
    state.active_target = Some(ActiveTarget::profile("a"));
    state.active_id = Some("a".into());
    state.settings.routing_mode = RoutingMode::Rules;
    let mut rule = RoutingRule {
        id: "r1".into(),
        remarks: "to group".into(),
        enabled: true,
        outbound_tag: String::new(),
        target: None,
        domain: Some(vec!["x.example".into()]),
        ip: None,
        port: None,
        network: None,
        protocol: None,
        process: None,
        package_name: None,
        source_ip: None,
    };
    rule.set_route_target(RouteTarget::proxy_group("pg1"));
    state.rule_blocks = vec![RuleBlock {
        id: "b1".into(),
        name: "block1".into(),
        rules: vec![rule],
        source_sub_id: None,
    }];
    state.routes[0].blocks = vec![RouteBlockRef {
        block_id: "b1".into(),
        enabled: true,
    }];
    state
}

#[tokio::test]
async fn live_member_switch_on_a_running_root_group_needs_no_restart() {
    for engine in [CoreEngine::Xray, CoreEngine::SingBox] {
        let (platform, _d) = RecordingPlatform::new();
        let mut state = group_active_state();
        state.proxy_groups[0].engine = engine;
        crate::state::seed_app_state(&*platform, &state)
            .await
            .unwrap();
        let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
        svc.dispatch(Command::Start { profile_id: None })
            .await
            .unwrap();
        let before = runtime_group(&svc, "pg1").await;
        assert_eq!(
            before.desired_member_key.as_deref(),
            Some("ka"),
            "{engine:?}"
        );
        assert_eq!(
            before.effective_member_key.as_deref(),
            Some("ka"),
            "{engine:?}"
        );
        assert!(
            before.effective_known && before.error.is_none(),
            "{engine:?}"
        );
        let control_before = svc
            .running_config
            .lock()
            .unwrap()
            .clone()
            .unwrap()
            .control
            .unwrap();
        let starts_before = platform.start_count();

        let reply = match select_group_member(&svc, "pg1", "kb").await.unwrap() {
            Response::State(reply) => reply,
            other => panic!("unexpected reply: {other:?}"),
        };
        assert_eq!(
            reply.state.proxy_groups[0].selected_member_key.as_deref(),
            Some("kb"),
            "{engine:?}: the desire committed"
        );
        let switched = reply
            .proxy_groups
            .iter()
            .find(|group| group.group_id == "pg1")
            .expect("the command reply carries the group runtime state");
        assert_eq!(
            switched.desired_member_key.as_deref(),
            Some("kb"),
            "{engine:?}"
        );
        assert_eq!(
            switched.effective_member_key.as_deref(),
            Some("kb"),
            "{engine:?}"
        );
        assert!(
            switched.effective_known && switched.error.is_none(),
            "{engine:?}"
        );

        let status = svc.current_status().await.unwrap();
        assert!(!status.pending_restart, "{engine:?}: no restart is owed");
        let after = runtime_group(&svc, "pg1").await;
        assert_eq!(
            after.effective_member_key.as_deref(),
            Some("kb"),
            "{engine:?}"
        );
        assert_eq!(platform.start_count(), starts_before, "{engine:?}");
        let control_after = svc
            .running_config
            .lock()
            .unwrap()
            .clone()
            .unwrap()
            .control
            .unwrap();
        assert!(
            std::sync::Arc::ptr_eq(&control_before, &control_after),
            "{engine:?}: the same core and control session kept running"
        );
        // The core really applied the switch, not just our bookkeeping.
        let kb_tag = running_group_tag(&svc, "pg1", "kb");
        match engine {
            CoreEngine::Xray => {
                let config_tag = svc.running_config.lock().unwrap().clone().unwrap().groups[0]
                    .config_tag
                    .clone();
                assert_eq!(
                    xray_override(&platform, &config_tag).as_deref(),
                    Some(kb_tag.as_str())
                );
            }
            CoreEngine::SingBox => {
                let fake = platform.clash_state().unwrap();
                let fake = fake.lock().unwrap();
                assert_eq!(
                    fake.current.get("proxy").map(String::as_str),
                    Some(kb_tag.as_str())
                );
            }
        }
    }
}

#[tokio::test]
async fn live_member_switch_on_a_rule_target_group_needs_no_restart() {
    for engine in [CoreEngine::Xray, CoreEngine::SingBox] {
        let (platform, _d) = RecordingPlatform::new();
        crate::state::seed_app_state(&*platform, &rule_group_state(engine))
            .await
            .unwrap();
        let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
        svc.dispatch(Command::Start { profile_id: None })
            .await
            .unwrap();
        let before = runtime_group(&svc, "pg1").await;
        assert_eq!(
            before.effective_member_key.as_deref(),
            Some("ka"),
            "{engine:?}"
        );
        let starts_before = platform.start_count();

        select_group_member(&svc, "pg1", "kb").await.unwrap();
        let after = runtime_group(&svc, "pg1").await;
        assert_eq!(
            after.desired_member_key.as_deref(),
            Some("kb"),
            "{engine:?}"
        );
        assert_eq!(
            after.effective_member_key.as_deref(),
            Some("kb"),
            "{engine:?}"
        );
        assert!(after.effective_known && after.error.is_none(), "{engine:?}");
        assert_eq!(platform.start_count(), starts_before, "{engine:?}");
        assert!(
            !svc.current_status().await.unwrap().pending_restart,
            "{engine:?}"
        );
    }
}

#[tokio::test]
async fn a_rejected_live_switch_keeps_the_previous_effective_member() {
    let (platform, _d) = RecordingPlatform::new();
    seed_group_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();

    platform.set_control_mode(crate::group_control::fake::Mode::RejectSelect);
    let reply = match select_group_member(&svc, "pg1", "kb").await.unwrap() {
        Response::State(reply) => reply,
        other => panic!("unexpected reply: {other:?}"),
    };
    // The selection committed (the mutation succeeded and persisted);
    // only its live application failed, and that failure is the status.
    assert_eq!(
        reply.state.proxy_groups[0].selected_member_key.as_deref(),
        Some("kb")
    );
    let pg = runtime_group(&svc, "pg1").await;
    assert_eq!(pg.desired_member_key.as_deref(), Some("kb"));
    assert_eq!(pg.effective_member_key.as_deref(), Some("ka"));
    assert!(pg.effective_known, "the previous member is still proven");
    let error = pg.error.expect("the mismatch carries its reason");
    assert!(error.contains("failed"), "{error}");
    assert!(!svc.current_status().await.unwrap().pending_restart);

    // A new explicit selection of the same member is a new revision and
    // retries the mismatch instead of replaying the old mutation.
    platform.set_control_mode(crate::group_control::fake::Mode::Normal);
    select_group_member(&svc, "pg1", "kb").await.unwrap();
    let pg = runtime_group(&svc, "pg1").await;
    assert_eq!(pg.effective_member_key.as_deref(), Some("kb"));
    assert!(pg.effective_known && pg.error.is_none());
}

#[tokio::test]
async fn an_ambiguous_switch_rolls_back_and_verifies_the_previous_member() {
    let (platform, _d) = RecordingPlatform::new();
    seed_group_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    let balancer = svc.running_config.lock().unwrap().clone().unwrap().groups[0]
        .config_tag
        .clone();
    let ka_tag = running_group_tag(&svc, "pg1", "ka");

    // The selection applies remotely but its readback fails once: without
    // a rollback the core would silently sit on `kb` while we believed
    // `ka` never left, so the switch must roll back and verify.
    platform.set_fail_next_readbacks(1);
    select_group_member(&svc, "pg1", "kb").await.unwrap();
    let pg = runtime_group(&svc, "pg1").await;
    assert_eq!(pg.desired_member_key.as_deref(), Some("kb"));
    assert_eq!(pg.effective_member_key.as_deref(), Some("ka"));
    assert!(pg.effective_known, "the rollback was verified");
    let error = pg.error.expect("the failed switch stays visible");
    assert!(error.contains("rolled back"), "{error}");
    assert_eq!(
        xray_override(&platform, &balancer).as_deref(),
        Some(ka_tag.as_str()),
        "the core itself was rolled back"
    );
    assert!(!svc.current_status().await.unwrap().pending_restart);
}

#[tokio::test]
async fn an_unverifiable_rollback_reports_the_effective_member_unknown() {
    let (platform, _d) = RecordingPlatform::new();
    seed_group_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();

    // Every readback fails: the selection may have applied and the
    // rollback cannot be verified, so no effective member may be claimed.
    platform.set_fail_next_readbacks(10);
    select_group_member(&svc, "pg1", "kb").await.unwrap();
    let pg = runtime_group(&svc, "pg1").await;
    assert_eq!(pg.desired_member_key.as_deref(), Some("kb"));
    assert_eq!(pg.effective_member_key, None);
    assert!(!pg.effective_known);
    assert!(pg.error.is_some(), "the ambiguity is explicit");
    assert!(!svc.current_status().await.unwrap().pending_restart);

    // Once readbacks work again, a new explicit selection converges from
    // unknown instead of trusting the unverified state.
    platform.set_fail_next_readbacks(0);
    select_group_member(&svc, "pg1", "kb").await.unwrap();
    let pg = runtime_group(&svc, "pg1").await;
    assert_eq!(pg.effective_member_key.as_deref(), Some("kb"));
    assert!(pg.effective_known && pg.error.is_none());
}

#[tokio::test]
async fn a_delayed_switch_cannot_publish_after_a_newer_selection_commits() {
    let (platform, _d) = RecordingPlatform::new();
    seed_group_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    let mut frames = svc.subscribe();
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    let balancer = svc.running_config.lock().unwrap().clone().unwrap().groups[0]
        .config_tag
        .clone();
    let ka_tag = running_group_tag(&svc, "pg1", "ka");

    platform.set_select_delay(Duration::from_millis(300));
    let first_svc = svc.clone();
    let first = tokio::spawn(async move { select_group_member(&first_svc, "pg1", "kb").await });
    // Hold the newer selection until the older switch is inside its RPC.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let in_flight = platform
            .xray_state()
            .is_some_and(|state| state.lock().unwrap().in_flight_selects > 0);
        if in_flight {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "the delayed switch never reached the fake core"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    // The newer explicit selection commits while revision N is in flight;
    // its reconciliation queues behind N's.
    select_group_member(&svc, "pg1", "ka").await.unwrap();
    let first_reply = first.await.unwrap().unwrap();
    platform.set_select_delay(Duration::ZERO);

    let pg = runtime_group(&svc, "pg1").await;
    assert_eq!(pg.desired_member_key.as_deref(), Some("ka"));
    assert_eq!(pg.effective_member_key.as_deref(), Some("ka"));
    assert!(pg.effective_known && pg.error.is_none());
    assert_eq!(
        xray_override(&platform, &balancer).as_deref(),
        Some(ka_tag.as_str()),
        "the core ends on the newest selection"
    );
    // Revision N's reply and every status frame published along the way
    // must never have claimed `kb` effective after N+1 committed.
    if let Response::State(reply) = first_reply {
        for group in &reply.proxy_groups {
            assert_ne!(group.effective_member_key.as_deref(), Some("kb"));
        }
    }
    while let Ok(kasumi_core::contract::PushFrame::Status { value }) = frames.try_recv() {
        for group in &value.proxy_groups {
            assert_ne!(
                group.effective_member_key.as_deref(),
                Some("kb"),
                "no status frame published the stale revision effective"
            );
        }
    }
}

#[tokio::test]
async fn a_switch_outcome_from_a_replaced_run_never_publishes_into_the_new_run() {
    let (platform, _d) = RecordingPlatform::new();
    seed_group_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    assert_eq!(
        runtime_group(&svc, "pg1")
            .await
            .effective_member_key
            .as_deref(),
        Some("ka")
    );
    let balancer = svc.running_config.lock().unwrap().clone().unwrap().groups[0]
        .config_tag
        .clone();
    let kb_tag = running_group_tag(&svc, "pg1", "kb");

    // Hold run A's switch inside its RPC (the delay lives on A's fake
    // endpoint; run B's fake spawns fresh without it), then replace the
    // whole baseline with a restart whose startup proof applies the
    // committed `kb` selection itself.
    platform.set_select_delay(Duration::from_secs(3));
    let first_svc = svc.clone();
    let first = tokio::spawn(async move { select_group_member(&first_svc, "pg1", "kb").await });
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let in_flight = platform
            .xray_state()
            .is_some_and(|state| state.lock().unwrap().in_flight_selects > 0);
        if in_flight {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "switch never reached run A core"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    svc.dispatch(Command::Restart { profile_id: None })
        .await
        .unwrap();
    let proven = runtime_group(&svc, "pg1").await;
    assert_eq!(proven.desired_member_key.as_deref(), Some("kb"));
    assert_eq!(
        proven.effective_member_key.as_deref(),
        Some("kb"),
        "run B proof"
    );
    assert!(proven.effective_known && proven.error.is_none());

    // Run A's late outcome now lands (its core connection is long gone, so
    // at best ambiguous): it must not overwrite run B's proven state.
    let first_reply = first.await.unwrap().unwrap();
    platform.set_select_delay(Duration::ZERO);
    if let Response::State(reply) = first_reply {
        for group in &reply.proxy_groups {
            assert_eq!(group.effective_member_key.as_deref(), Some("kb"));
            assert!(group.effective_known && group.error.is_none());
        }
    }
    let pg = runtime_group(&svc, "pg1").await;
    assert_eq!(pg.effective_member_key.as_deref(), Some("kb"));
    assert!(
        pg.effective_known && pg.error.is_none(),
        "run A published nothing into run B"
    );
    assert_eq!(
        xray_override(&platform, &balancer).as_deref(),
        Some(kb_tag.as_str())
    );
}

#[tokio::test]
async fn a_commit_in_the_gap_between_rpc_and_publish_supersedes_the_outcome() {
    let (platform, _d) = RecordingPlatform::new();
    seed_group_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    let mut frames = svc.subscribe();
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    let balancer = svc.running_config.lock().unwrap().clone().unwrap().groups[0]
        .config_tag
        .clone();
    let ka_tag = running_group_tag(&svc, "pg1", "ka");
    let base_revision = crate::state::try_read_state_snapshot(&*platform)
        .await
        .unwrap()
        .unwrap()
        .revision;

    // Arm the publish-gap pause for the switch's own revision, then run
    // the switch: its RPC completes (the fake core applies `kb`) and the
    // application parks before taking the publication lock.
    let (reached, reached_rx) = tokio::sync::oneshot::channel();
    let (release, release_rx) = tokio::sync::oneshot::channel();
    *svc.member_publish_pause.lock().unwrap() = Some(super::lifecycle::WatermarkPause {
        revision: base_revision + 1,
        reached,
        release: release_rx,
    });
    let first_svc = svc.clone();
    let first = tokio::spawn(async move { select_group_member(&first_svc, "pg1", "kb").await });
    tokio::time::timeout(Duration::from_secs(5), reached_rx)
        .await
        .expect("the switch reaches the publish gap")
        .unwrap();

    // Commit the newer selection while the outcome sits unpublished: its
    // commit lands (the publication lock is not held yet), and its
    // reconciliation queues behind the switch lock.
    let second_svc = svc.clone();
    let second = tokio::spawn(async move { select_group_member(&second_svc, "pg1", "ka").await });
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let saved = crate::state::try_read_state_snapshot(&*platform)
            .await
            .unwrap()
            .unwrap();
        if saved.revision > base_revision + 1 {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "newer selection never committed"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    drop(release);
    second.await.unwrap().unwrap();
    let first_reply = first.await.unwrap().unwrap();

    let pg = runtime_group(&svc, "pg1").await;
    assert_eq!(pg.desired_member_key.as_deref(), Some("ka"));
    assert_eq!(pg.effective_member_key.as_deref(), Some("ka"));
    assert!(pg.effective_known && pg.error.is_none());
    assert_eq!(
        xray_override(&platform, &balancer).as_deref(),
        Some(ka_tag.as_str())
    );
    if let Response::State(reply) = first_reply {
        for group in &reply.proxy_groups {
            assert_ne!(group.effective_member_key.as_deref(), Some("kb"));
        }
    }
    while let Ok(kasumi_core::contract::PushFrame::Status { value }) = frames.try_recv() {
        for group in &value.proxy_groups {
            assert_ne!(
                group.effective_member_key.as_deref(),
                Some("kb"),
                "no frame published the superseded outcome effective"
            );
        }
    }
}

#[tokio::test]
async fn background_commits_do_not_retry_a_failed_switch_but_explicit_selection_does() {
    let (platform, _d) = RecordingPlatform::new();
    crate::state::seed_app_state(&*platform, &root_and_rule_group_state())
        .await
        .unwrap();
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();

    // pg1's switch to `kb` fails outright (published attempt): effective
    // stays the verified `ka` with the failure visible.
    platform.set_control_mode(crate::group_control::fake::Mode::RejectSelect);
    select_group_member(&svc, "pg1", "kb").await.unwrap();
    let pg1 = runtime_group(&svc, "pg1").await;
    assert_eq!(pg1.effective_member_key.as_deref(), Some("ka"));
    assert!(pg1.effective_known && pg1.error.is_some());
    let selects_after_failure = xray_select_count(&platform);
    platform.set_control_mode(crate::group_control::fake::Mode::Normal);
    platform.set_select_delay(Duration::from_millis(300));

    // pg2's switch goes in flight; an unrelated settings commit (fragment
    // on — a UiMutation, but not a selection) lands beneath it. That
    // commit must not replay pg1's failed attempt.
    let second_svc = svc.clone();
    let second = tokio::spawn(async move { select_group_member(&second_svc, "pg2", "kb").await });
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let in_flight = platform
            .xray_state()
            .is_some_and(|state| state.lock().unwrap().in_flight_selects > 0);
        if in_flight {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "pg2 switch never in flight"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    set_settings(&svc, |s| s.fragment = true).await;
    second.await.unwrap().unwrap();
    platform.set_select_delay(Duration::ZERO);

    // Exactly one new selection RPC happened in the window: pg2's own.
    assert_eq!(xray_select_count(&platform), selects_after_failure + 1);
    let pg1 = runtime_group(&svc, "pg1").await;
    assert_eq!(pg1.desired_member_key.as_deref(), Some("kb"));
    assert_eq!(
        pg1.effective_member_key.as_deref(),
        Some("ka"),
        "no background retry"
    );
    assert!(pg1.effective_known && pg1.error.is_some());
    assert_eq!(
        runtime_group(&svc, "pg2")
            .await
            .effective_member_key
            .as_deref(),
        Some("kb"),
        "pg2 converged despite the unrelated commit beneath it"
    );

    // One more unrelated commit, this time returning the build to the
    // running baseline (fragment off): still not a selection retry, even
    // though pg1's desire is now live-applicable again.
    set_settings(&svc, |s| s.fragment = false).await;
    assert_eq!(xray_select_count(&platform), selects_after_failure + 1);
    let pg1 = runtime_group(&svc, "pg1").await;
    assert_eq!(
        pg1.effective_member_key.as_deref(),
        Some("ka"),
        "no background retry"
    );
    assert!(pg1.effective_known && pg1.error.is_some());

    // A fresh explicit selection of the same member is the retry signal.
    select_group_member(&svc, "pg1", "kb").await.unwrap();
    let pg1 = runtime_group(&svc, "pg1").await;
    assert_eq!(pg1.effective_member_key.as_deref(), Some("kb"));
    assert!(pg1.effective_known && pg1.error.is_none());
    assert_eq!(xray_select_count(&platform), selects_after_failure + 2);
}

#[tokio::test]
async fn a_delayed_old_reconciliation_cannot_false_converge_a_failed_switch() {
    let (platform, _d) = RecordingPlatform::new();
    seed_group_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    // The ka-era generation, captured before the failed switch below.
    let older = crate::state::try_read_state_snapshot(&*platform)
        .await
        .unwrap()
        .unwrap();

    platform.set_control_mode(crate::group_control::fake::Mode::RejectSelect);
    select_group_member(&svc, "pg1", "kb").await.unwrap();
    let pg = runtime_group(&svc, "pg1").await;
    assert_eq!(pg.desired_member_key.as_deref(), Some("kb"));
    assert_eq!(pg.effective_member_key.as_deref(), Some("ka"));
    assert!(
        pg.effective_known && pg.error.is_some(),
        "the failed mismatch"
    );
    let selects_after_failure = xray_select_count(&platform);
    platform.set_control_mode(crate::group_control::fake::Mode::Normal);

    // A delayed reconciliation carrying the older (ka) snapshot arrives
    // after the failure published. It must not replan from its own stale
    // state: that would match ka==ka, clear the error and report a false
    // convergence while the persisted desire is still kb.
    Service::reconcile_committed(
        &svc,
        &crate::state::CommittedState {
            revision: older.revision,
            state: older.state,
            origin: crate::state::CommitOrigin::UiMutation,
            durability_warning: None,
        },
    )
    .await;
    let pg = runtime_group(&svc, "pg1").await;
    assert_eq!(
        pg.desired_member_key.as_deref(),
        Some("kb"),
        "the stale call did not rewrite the desire"
    );
    assert_eq!(pg.effective_member_key.as_deref(), Some("ka"));
    assert!(pg.effective_known, "the verified previous member stands");
    assert!(
        pg.error.is_some(),
        "the failure diagnostic survives the stale call"
    );
    assert_eq!(
        xray_select_count(&platform),
        selects_after_failure,
        "no stale RPC ran"
    );

    // The explicit retry path still converges afterwards.
    select_group_member(&svc, "pg1", "kb").await.unwrap();
    let pg = runtime_group(&svc, "pg1").await;
    assert_eq!(pg.effective_member_key.as_deref(), Some("kb"));
    assert!(pg.effective_known && pg.error.is_none());
}

#[tokio::test]
async fn a_superseded_verified_rollback_keeps_its_failure_diagnostic() {
    let (platform, _d) = RecordingPlatform::new();
    seed_group_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    let balancer = svc.running_config.lock().unwrap().clone().unwrap().groups[0]
        .config_tag
        .clone();
    let ka_tag = running_group_tag(&svc, "pg1", "ka");
    let base_revision = crate::state::try_read_state_snapshot(&*platform)
        .await
        .unwrap()
        .unwrap()
        .revision;

    // The switch's readback fails once after the selection applied, so
    // the switch rolls back to `ka` and verifies it — a verified outcome
    // whose error explains desired kb != effective ka.
    platform.set_fail_next_readbacks(1);
    let (reached, reached_rx) = tokio::sync::oneshot::channel();
    let (release, release_rx) = tokio::sync::oneshot::channel();
    *svc.member_publish_pause.lock().unwrap() = Some(super::lifecycle::WatermarkPause {
        revision: base_revision + 1,
        reached,
        release: release_rx,
    });
    let switch_svc = svc.clone();
    let switching =
        tokio::spawn(async move { select_group_member(&switch_svc, "pg1", "kb").await });
    tokio::time::timeout(Duration::from_secs(5), reached_rx)
        .await
        .expect("the switch reaches the publish gap")
        .unwrap();

    // An unrelated commit lands in the gap (fragment on): the desire is
    // still kb, so supersession must not silently drop the rollback's
    // failure diagnostic.
    let frag_svc = svc.clone();
    let frag = tokio::spawn(async move { set_settings(&frag_svc, |s| s.fragment = true).await });
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let saved = crate::state::try_read_state_snapshot(&*platform)
            .await
            .unwrap()
            .unwrap();
        if saved.revision > base_revision + 1 {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "unrelated commit never landed"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    drop(release);
    switching.await.unwrap().unwrap();
    frag.await.unwrap();

    let pg = runtime_group(&svc, "pg1").await;
    assert_eq!(pg.desired_member_key.as_deref(), Some("kb"));
    assert_eq!(
        pg.effective_member_key.as_deref(),
        Some("ka"),
        "verified rollback member"
    );
    assert!(pg.effective_known);
    let error = pg
        .error
        .expect("the rollback diagnostic survives supersession");
    assert!(error.contains("rolled back"), "{error}");
    assert_eq!(
        xray_override(&platform, &balancer).as_deref(),
        Some(ka_tag.as_str())
    );
    // Startup select + switch select + rollback select, and no more.
    let selects = xray_select_count(&platform);
    assert_eq!(selects, 3);

    // Returning the build to baseline (another unrelated commit) still
    // does not retry the published attempt or clear its diagnostic.
    set_settings(&svc, |s| s.fragment = false).await;
    assert_eq!(xray_select_count(&platform), selects);
    let pg = runtime_group(&svc, "pg1").await;
    assert_eq!(pg.effective_member_key.as_deref(), Some("ka"));
    assert!(pg.error.is_some());

    // Only the explicit selection retries it.
    select_group_member(&svc, "pg1", "kb").await.unwrap();
    let pg = runtime_group(&svc, "pg1").await;
    assert_eq!(pg.effective_member_key.as_deref(), Some("kb"));
    assert!(pg.effective_known && pg.error.is_none());
}

#[tokio::test]
async fn a_commit_between_snapshot_read_and_convergence_cannot_wedge_a_stale_pass() {
    let (platform, _d) = RecordingPlatform::new();
    seed_group_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    let older = crate::state::try_read_state_snapshot(&*platform)
        .await
        .unwrap()
        .unwrap();

    // Publish a failed mismatch first: desired kb, effective ka, error.
    platform.set_control_mode(crate::group_control::fake::Mode::RejectSelect);
    select_group_member(&svc, "pg1", "kb").await.unwrap();
    let failed = runtime_group(&svc, "pg1").await;
    assert_eq!(failed.desired_member_key.as_deref(), Some("kb"));
    assert_eq!(failed.effective_member_key.as_deref(), Some("ka"));
    assert!(failed.effective_known && failed.error.is_some());
    let selects_after_failure = xray_select_count(&platform);
    platform.set_control_mode(crate::group_control::fake::Mode::Normal);
    let failed_revision = older.revision + 1;

    // A delayed ka-era reconciliation enters its decision phase, reads the
    // latest snapshot (the kb failure's revision) and parks *inside* the
    // state-write critical section, before convergence planning runs.
    let (reached, reached_rx) = tokio::sync::oneshot::channel();
    let (release, release_rx) = tokio::sync::oneshot::channel();
    *svc.member_decision_pause.lock().unwrap() = Some(super::lifecycle::WatermarkPause {
        revision: failed_revision,
        reached,
        release: release_rx,
    });
    let delayed_svc = svc.clone();
    let delayed = tokio::spawn(async move {
        Service::reconcile_committed(
            &delayed_svc,
            &crate::state::CommittedState {
                revision: older.revision,
                state: older.state,
                origin: crate::state::CommitOrigin::UiMutation,
                durability_warning: None,
            },
        )
        .await
    });
    tokio::time::timeout(Duration::from_secs(5), reached_rx)
        .await
        .expect("the delayed pass reaches its decision snapshot")
        .unwrap();

    // A new explicit selection tries to commit exactly in that gap. The
    // decision section holds state_write, so the commit cannot land until
    // the stale pass has finished deciding — it cannot wedge between the
    // snapshot read and convergence.
    let explicit_svc = svc.clone();
    let explicit =
        tokio::spawn(async move { select_group_member(&explicit_svc, "pg1", "kb").await });
    tokio::time::sleep(Duration::from_millis(150)).await;
    let saved = crate::state::try_read_state_snapshot(&*platform)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        saved.revision, failed_revision,
        "the new commit is serialized behind the decision section"
    );
    let during = runtime_group(&svc, "pg1").await;
    assert_eq!(during.desired_member_key.as_deref(), Some("kb"));
    assert_eq!(during.effective_member_key.as_deref(), Some("ka"));
    assert!(during.effective_known && during.error.is_some());
    assert_eq!(xray_select_count(&platform), selects_after_failure);

    drop(release);
    explicit.await.unwrap().unwrap();
    delayed.await.unwrap();

    // The delayed pass decided empty from the latest snapshot and returned
    // inside its section; the explicit selection then converged cleanly.
    let pg = runtime_group(&svc, "pg1").await;
    assert_eq!(pg.desired_member_key.as_deref(), Some("kb"));
    assert_eq!(pg.effective_member_key.as_deref(), Some("kb"));
    assert!(pg.effective_known && pg.error.is_none());
    assert_eq!(
        xray_select_count(&platform),
        selects_after_failure + 1,
        "exactly one RPC: the explicit retry"
    );
}

#[tokio::test]
async fn a_stale_committed_selection_does_not_switch_the_running_group() {
    let (platform, _d) = RecordingPlatform::new();
    seed_group_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    let older = crate::state::try_read_state_snapshot(&*platform)
        .await
        .unwrap()
        .unwrap();
    select_group_member(&svc, "pg1", "kb").await.unwrap();
    assert_eq!(
        runtime_group(&svc, "pg1")
            .await
            .effective_member_key
            .as_deref(),
        Some("kb")
    );
    let selects_before = xray_select_count(&platform);

    Service::reconcile_committed(
        &svc,
        &crate::state::CommittedState {
            revision: older.revision,
            state: older.state,
            origin: crate::state::CommitOrigin::UiMutation,
            durability_warning: None,
        },
    )
    .await;
    assert_eq!(
        xray_select_count(&platform),
        selects_before,
        "no stale RPC ran"
    );
    assert_eq!(
        runtime_group(&svc, "pg1")
            .await
            .effective_member_key
            .as_deref(),
        Some("kb"),
        "the newer effective state stands"
    );
}

#[tokio::test]
async fn selection_on_a_stopped_group_only_persists_for_the_next_start() {
    let (platform, _d) = RecordingPlatform::new();
    seed_group_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    let before = crate::state::try_read_state_snapshot(&*platform)
        .await
        .unwrap()
        .unwrap();

    select_group_member(&svc, "pg1", "kb").await.unwrap();
    let saved = crate::state::try_read_state_snapshot(&*platform)
        .await
        .unwrap()
        .unwrap();
    assert!(saved.revision > before.revision, "the desire committed");
    assert_eq!(
        saved.state.proxy_groups[0].selected_member_key.as_deref(),
        Some("kb")
    );
    assert_eq!(platform.start_count(), 0, "no core was started for it");
    assert!(
        svc.current_status().await.unwrap().proxy_groups.is_empty(),
        "nothing running means nothing effective to report"
    );

    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    let pg = runtime_group(&svc, "pg1").await;
    assert_eq!(
        pg.effective_member_key.as_deref(),
        Some("kb"),
        "the startup proof applied it"
    );
    assert!(pg.effective_known);
}

#[tokio::test]
async fn a_structural_group_edit_skips_the_live_switch_and_keeps_restart_semantics() {
    use kasumi_core::proxy_group::ProfileIdentity;
    let (platform, _d) = RecordingPlatform::new();
    seed_group_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    let balancer = svc.running_config.lock().unwrap().clone().unwrap().groups[0]
        .config_tag
        .clone();
    let ka_tag = running_group_tag(&svc, "pg1", "ka");
    let selects_before = xray_select_count(&platform);
    let starts_before = platform.start_count();

    // A third member joins the group: the semantic build changes, so the
    // new selection belongs to the next start, not to a live switch.
    let mut c = crate::testutil::vless_at(9443);
    c.meta_mut().id = "c".into();
    svc.dispatch(Command::Mutate {
        intent: Box::new(kasumi_core::mutate::MutationIntent::AddProfiles {
            profiles: vec![c.clone()],
        }),
    })
    .await
    .unwrap();
    let mut group = group_active_state().proxy_groups[0].clone();
    group
        .members
        .push(kasumi_core::proxy_group::ProxyGroupMember {
            key: "kc".into(),
            profile_id: Some("c".into()),
            identity: ProfileIdentity::from_profile(&c),
            source_tag: None,
            withdrawn: false,
            source_sub_id: None,
            preserved: false,
        });
    group.selected_member_key = Some("kb".into());
    svc.dispatch(Command::Mutate {
        intent: Box::new(kasumi_core::mutate::MutationIntent::UpsertProxyGroup {
            group: Box::new(group),
        }),
    })
    .await
    .unwrap();

    assert!(svc.current_status().await.unwrap().pending_restart);
    assert_eq!(platform.start_count(), starts_before);
    assert_eq!(
        xray_select_count(&platform),
        selects_before,
        "no live selection was attempted for the structural edit"
    );
    assert_eq!(
        xray_override(&platform, &balancer).as_deref(),
        Some(ka_tag.as_str())
    );
    let pg = runtime_group(&svc, "pg1").await;
    assert_eq!(
        pg.desired_member_key.as_deref(),
        Some("kb"),
        "desire follows the commit"
    );
    assert_eq!(
        pg.effective_member_key.as_deref(),
        Some("ka"),
        "the running core is untouched"
    );
    assert!(pg.effective_known);
}

#[tokio::test]
async fn a_group_rename_with_a_selection_change_keeps_restart_semantics() {
    let (platform, _d) = RecordingPlatform::new();
    seed_group_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    let selects_before = xray_select_count(&platform);

    // Rename + selection in one commit: the name is not in the emitted
    // build, so only the structural comparison can keep this off the
    // live path and demand the restart a rename has always demanded.
    let mut group = group_active_state().proxy_groups[0].clone();
    group.name = "Renamed".into();
    group.selected_member_key = Some("kb".into());
    svc.dispatch(Command::Mutate {
        intent: Box::new(kasumi_core::mutate::MutationIntent::UpsertProxyGroup {
            group: Box::new(group),
        }),
    })
    .await
    .unwrap();

    assert!(svc.current_status().await.unwrap().pending_restart);
    assert_eq!(
        xray_select_count(&platform),
        selects_before,
        "no live selection was attempted for the rename"
    );
    let pg = runtime_group(&svc, "pg1").await;
    assert_eq!(pg.desired_member_key.as_deref(), Some("kb"));
    assert_eq!(
        pg.effective_member_key.as_deref(),
        Some("ka"),
        "the running core is untouched"
    );
    assert!(pg.effective_known);
}

#[tokio::test]
async fn a_key_profile_remap_keeps_restart_semantics() {
    let (platform, _d) = RecordingPlatform::new();
    seed_group_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    let selects_before = xray_select_count(&platform);

    // Swap which profile each key names (ka->b, kb->a) and select kb: the
    // launch key/tag mapping would send the wrong member live, so this
    // must demand a restart instead.
    let mut group = group_active_state().proxy_groups[0].clone();
    group.members[0].profile_id = Some("b".into());
    group.members[1].profile_id = Some("a".into());
    group.selected_member_key = Some("kb".into());
    svc.dispatch(Command::Mutate {
        intent: Box::new(kasumi_core::mutate::MutationIntent::UpsertProxyGroup {
            group: Box::new(group),
        }),
    })
    .await
    .unwrap();

    assert!(svc.current_status().await.unwrap().pending_restart);
    assert_eq!(
        xray_select_count(&platform),
        selects_before,
        "no live selection under a remapped key->profile mapping"
    );
    let pg = runtime_group(&svc, "pg1").await;
    assert_eq!(pg.desired_member_key.as_deref(), Some("kb"));
    assert_eq!(pg.effective_member_key.as_deref(), Some("ka"));
    assert!(pg.effective_known);
}

#[tokio::test]
async fn a_selection_committed_during_a_start_settles_even_when_os_proxy_fails() {
    let (platform, _d) = RecordingPlatform::new();
    seed_group_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    platform.fail_os_proxy.store(true, Ordering::SeqCst);
    platform.hold_start.store(true, Ordering::SeqCst);

    let starting = tokio::spawn({
        let svc = svc.clone();
        async move {
            let _ = svc.dispatch(Command::Start { profile_id: None }).await;
        }
    });
    platform.entered.notified().await;
    // Committed while the start is parked (no baseline to plan against):
    // only the post-start settle can converge this selection.
    select_group_member(&svc, "pg1", "kb").await.unwrap();
    platform.hold_start.store(false, Ordering::SeqCst);
    platform.release.notify_one();
    starting.await.unwrap();

    let pg = runtime_group(&svc, "pg1").await;
    assert_eq!(pg.desired_member_key.as_deref(), Some("kb"));
    assert_eq!(
        pg.effective_member_key.as_deref(),
        Some("kb"),
        "the settle converged the during-start selection despite the OS-proxy failure"
    );
    assert!(pg.effective_known && pg.error.is_none(), "{pg:?}");
    // pending_restart may legitimately be set by the failed OS-proxy apply
    // (os_proxy_valid=false) — independent of the member convergence above.
}

#[tokio::test]
async fn a_dead_core_suppresses_cached_group_members() {
    let (platform, _d) = RecordingPlatform::new();
    seed_group_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    assert_eq!(
        runtime_group(&svc, "pg1")
            .await
            .effective_member_key
            .as_deref(),
        Some("ka")
    );

    // The core exits while the baseline is still held: no verified
    // effective member may be reported for a dead process.
    platform.core_dead.store(true, Ordering::SeqCst);
    let status = svc.current_status().await.unwrap();
    assert_eq!(status.service.engine, None);
    assert!(status.running_id.is_none());
    assert!(
        status.proxy_groups.is_empty(),
        "dead core suppresses cached members: {:?}",
        status.proxy_groups
    );
}

#[tokio::test]
async fn an_explicit_retry_survives_an_unrelated_commit() {
    let (platform, _d) = RecordingPlatform::new();
    crate::state::seed_app_state(&*platform, &root_and_rule_group_state())
        .await
        .unwrap();
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();

    // pg1's switch to kb fails outright (published attempt).
    platform.set_control_mode(crate::group_control::fake::Mode::RejectSelect);
    select_group_member(&svc, "pg1", "kb").await.unwrap();
    assert!(runtime_group(&svc, "pg1").await.error.is_some());
    let selects_after_failure = xray_select_count(&platform);
    platform.set_control_mode(crate::group_control::fake::Mode::Normal);
    platform.set_select_delay(Duration::from_millis(300));

    // pg2's switch holds the switch lock; pg1's explicit reselection
    // queues its retry behind it, then a build-neutral unrelated commit
    // (auto_start off) advances the revision before the retry's decision.
    // The retry must survive the adoption.
    let second_svc = svc.clone();
    let second = tokio::spawn(async move { select_group_member(&second_svc, "pg2", "kb").await });
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let in_flight = platform
            .xray_state()
            .is_some_and(|state| state.lock().unwrap().in_flight_selects > 0);
        if in_flight {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "pg2 switch never in flight"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let retry_svc = svc.clone();
    let retry = tokio::spawn(async move { select_group_member(&retry_svc, "pg1", "kb").await });
    set_settings(&svc, |s| s.auto_start = false).await;
    retry.await.unwrap().unwrap();
    second.await.unwrap().unwrap();
    platform.set_select_delay(Duration::ZERO);

    let pg1 = runtime_group(&svc, "pg1").await;
    assert_eq!(
        pg1.effective_member_key.as_deref(),
        Some("kb"),
        "the explicit retry survived the unrelated commit"
    );
    assert!(pg1.effective_known && pg1.error.is_none(), "{pg1:?}");
    assert_eq!(
        runtime_group(&svc, "pg2")
            .await
            .effective_member_key
            .as_deref(),
        Some("kb")
    );
    assert_eq!(
        xray_select_count(&platform),
        selects_after_failure + 2,
        "exactly pg2's switch and pg1's retried switch ran"
    );
}

#[tokio::test]
async fn an_unverifiable_switch_is_not_replayed_after_an_unrelated_commit() {
    let (platform, _d) = RecordingPlatform::new();
    seed_group_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    let selects_before = xray_select_count(&platform);

    // Every readback fails: the kb attempt (and its rollback) cannot be
    // verified, so the outcome is unknown with the failure retained.
    platform.set_fail_next_readbacks(10);
    platform.set_select_delay(Duration::from_millis(300));
    let selecting = tokio::spawn({
        let svc = svc.clone();
        async move { select_group_member(&svc, "pg1", "kb").await }
    });
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let in_flight = platform
            .xray_state()
            .is_some_and(|state| state.lock().unwrap().in_flight_selects > 0);
        if in_flight {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "the kb switch never in flight"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    // An unrelated build-neutral commit lands while the attempt is in
    // flight: publication is superseded, but the unverifiable switch
    // must not replay against the unchanged desire in the same pass.
    set_settings(&svc, |s| s.auto_start = false).await;
    selecting.await.unwrap().unwrap();
    platform.set_select_delay(Duration::ZERO);
    platform.set_fail_next_readbacks(0);

    let pg = runtime_group(&svc, "pg1").await;
    assert_eq!(pg.desired_member_key.as_deref(), Some("kb"));
    assert_eq!(
        pg.effective_member_key, None,
        "still unknown, claimed nothing"
    );
    assert!(!pg.effective_known);
    let error = pg.error.clone().expect("the switch failure is retained");
    assert!(
        !error.contains("superseded by a newer committed selection"),
        "no false supersession claim: {error}"
    );
    assert_eq!(
        xray_select_count(&platform),
        selects_before + 2,
        "initial select + rollback only; no replay after the unrelated commit"
    );
}

#[tokio::test]
async fn a_return_to_a_failed_desire_after_interruption_switches_again() {
    let (platform, _d) = RecordingPlatform::new();
    seed_group_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();

    // kb fails outright (published attempt): suppressed for background
    // commits while the desire stays kb.
    platform.set_control_mode(crate::group_control::fake::Mode::RejectSelect);
    select_group_member(&svc, "pg1", "kb").await.unwrap();
    let pg = runtime_group(&svc, "pg1").await;
    assert!(pg.effective_known && pg.error.is_some(), "{pg:?}");
    platform.set_control_mode(crate::group_control::fake::Mode::Normal);

    // Selecting ka again clears the error (verified match) — but must not
    // leave kb permanently suppressed.
    select_group_member(&svc, "pg1", "ka").await.unwrap();
    let pg = runtime_group(&svc, "pg1").await;
    assert_eq!(pg.effective_member_key.as_deref(), Some("ka"));
    assert!(pg.effective_known && pg.error.is_none(), "{pg:?}");
    let selects_before = xray_select_count(&platform);

    // An upsert (no explicit group) changes the selection back to kb: a
    // genuinely changed desire, so the switch runs.
    let mut group = group_active_state().proxy_groups[0].clone();
    group.selected_member_key = Some("kb".into());
    svc.dispatch(Command::Mutate {
        intent: Box::new(kasumi_core::mutate::MutationIntent::UpsertProxyGroup {
            group: Box::new(group),
        }),
    })
    .await
    .unwrap();
    let pg = runtime_group(&svc, "pg1").await;
    assert_eq!(
        pg.effective_member_key.as_deref(),
        Some("kb"),
        "the interrupted failed desire is not suppressed forever"
    );
    assert!(pg.effective_known && pg.error.is_none(), "{pg:?}");
    assert!(xray_select_count(&platform) > selects_before);
}

#[tokio::test]
async fn manual_selection_on_an_auto_group_is_rejected_without_persisting() {
    use kasumi_core::proxy_group::ProxyGroupMode;
    let (platform, _d) = RecordingPlatform::new();
    let mut state = group_active_state();
    state.proxy_groups[0].mode = ProxyGroupMode::AutoLatency;
    state.proxy_groups[0].selected_member_key = None;
    state.proxy_groups[0].probe_url = Some("https://www.gstatic.com/generate_204".into());
    state.proxy_groups[0].probe_interval_secs = Some(120);
    crate::state::seed_app_state(&*platform, &state)
        .await
        .unwrap();
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    let before = crate::state::try_read_state_snapshot(&*platform)
        .await
        .unwrap()
        .unwrap();

    let error = select_group_member(&svc, "pg1", "kb").await.unwrap_err();
    assert!(
        error
            .message
            .contains("auto-latency proxy group cannot have a selected member"),
        "{}",
        error.message
    );
    let after = crate::state::try_read_state_snapshot(&*platform)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(after.revision, before.revision, "nothing was committed");
    assert_eq!(after.state.proxy_groups[0].selected_member_key, None);
    // The Auto group reports runtime health state, but no Manual
    // selection state: no desire, nothing a switch could have applied.
    let groups = svc.current_status().await.unwrap().proxy_groups;
    assert_eq!(groups.len(), 1, "the Auto group is materialized for health");
    assert_eq!(groups[0].mode, ProxyGroupMode::AutoLatency);
    assert_eq!(groups[0].desired_member_key, None);
    assert_eq!(groups[0].error, None);
}

/// A root Manual group (`pg1`) plus a second Manual group (`pg2`) reached
/// only through a routing rule, both selected on `ka`.
fn root_and_rule_group_state() -> kasumi_core::state::AppState {
    use kasumi_core::proxy_group::ProxyGroup;
    let mut state = group_active_state();
    state.proxy_groups.push(ProxyGroup {
        id: "pg2".into(),
        ..state.proxy_groups[0].clone()
    });
    state.settings.routing_mode = kasumi_core::state::RoutingMode::Rules;
    let mut rule = kasumi_core::state::RoutingRule {
        id: "r1".into(),
        remarks: "to pg2".into(),
        enabled: true,
        outbound_tag: String::new(),
        target: None,
        domain: Some(vec!["x.example".into()]),
        ip: None,
        port: None,
        network: None,
        protocol: None,
        process: None,
        package_name: None,
        source_ip: None,
    };
    rule.set_route_target(kasumi_core::proxy_group::RouteTarget::proxy_group("pg2"));
    state.rule_blocks = vec![kasumi_core::route::RuleBlock {
        id: "b1".into(),
        name: "block1".into(),
        rules: vec![rule],
        source_sub_id: None,
    }];
    state.routes[0].blocks = vec![kasumi_core::route::RouteBlockRef {
        block_id: "b1".into(),
        enabled: true,
    }];
    state
}

#[tokio::test]
async fn live_switches_serialize_across_materialized_groups() {
    let (platform, _d) = RecordingPlatform::new();
    let state = root_and_rule_group_state();
    crate::state::seed_app_state(&*platform, &state)
        .await
        .unwrap();
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    assert_eq!(
        runtime_group(&svc, "pg1")
            .await
            .effective_member_key
            .as_deref(),
        Some("ka")
    );
    assert_eq!(
        runtime_group(&svc, "pg2")
            .await
            .effective_member_key
            .as_deref(),
        Some("ka")
    );

    platform.set_select_delay(Duration::from_millis(150));
    {
        let state = platform.xray_state().unwrap();
        let mut state = state.lock().unwrap();
        state.max_in_flight_selects = 0;
        state.in_flight_selects = 0;
    }
    let first_svc = svc.clone();
    let first = tokio::spawn(async move { select_group_member(&first_svc, "pg1", "kb").await });
    let second_svc = svc.clone();
    let second = tokio::spawn(async move { select_group_member(&second_svc, "pg2", "kb").await });
    first.await.unwrap().unwrap();
    second.await.unwrap().unwrap();
    platform.set_select_delay(Duration::ZERO);

    assert_eq!(
        runtime_group(&svc, "pg1")
            .await
            .effective_member_key
            .as_deref(),
        Some("kb")
    );
    assert_eq!(
        runtime_group(&svc, "pg2")
            .await
            .effective_member_key
            .as_deref(),
        Some("kb")
    );
    let max_in_flight = platform
        .xray_state()
        .unwrap()
        .lock()
        .unwrap()
        .max_in_flight_selects;
    assert_eq!(
        max_in_flight, 1,
        "group switches never overlap on the control plane"
    );
}

#[tokio::test]
async fn singbox_group_start_materializes_a_secret_loopback_clash_api() {
    let (platform, _d) = RecordingPlatform::new();
    let mut state = group_active_state();
    state.proxy_groups[0].engine = CoreEngine::SingBox;
    state.proxy_groups[0].selected_member_key = Some("kb".into());
    crate::state::seed_app_state(&*platform, &state)
        .await
        .unwrap();
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;

    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    let running = svc.running_config.lock().unwrap().clone().unwrap();
    assert!(running.control.is_some());
    assert!(
        running
            .config
            .config
            .get("experimental")
            .is_none_or(|e| { e.get("clash_api").is_none() }),
        "the semantic baseline carries no clash api"
    );
    // The canonical file stays semantic; the runtime launch file carries
    // the materialized surface and the start was served from it.
    let canonical = read_text(&*platform, &platform.paths.singbox_config)
        .await
        .unwrap();
    let canonical: serde_json::Value = serde_json::from_str(&canonical).unwrap();
    assert!(
        canonical
            .get("experimental")
            .and_then(|e| e.get("clash_api"))
            .is_none(),
        "the canonical semantic config has no clash api"
    );
    let started = platform.started.lock().unwrap().clone().unwrap();
    let runtime = started
        .launch_config
        .clone()
        .expect("the start plan names the runtime launch config");
    let cfg = read_text(&*platform, &runtime).await.unwrap();
    let launched: serde_json::Value = serde_json::from_str(&cfg).unwrap();
    let clash_api = &launched["experimental"]["clash_api"];
    let controller = clash_api["external_controller"].as_str().unwrap();
    assert!(controller.starts_with("127.0.0.1:"), "{controller}");
    let secret = clash_api["secret"].as_str().unwrap();
    assert_eq!(secret.len(), 64);
    assert!(secret.chars().all(|c| c.is_ascii_hexdigit()));
    // The runtime file is owner-only: the secret never sits in a
    // world-readable config.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&runtime).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "runtime launch config is 0600");
    }
    assert!(
        !format!("{:?}", running.control.as_ref().unwrap()).contains(secret),
        "the control handle never prints its secret"
    );
    // The control port dodges the semantic listeners too.
    let control_port: u16 = controller
        .rsplit(':')
        .next()
        .and_then(|p| p.parse().ok())
        .unwrap();
    assert_ne!(control_port, started.ports.socks);
    assert_ne!(control_port, started.ports.http);
    assert_ne!(control_port, started.ports.force);
}

#[tokio::test]
async fn a_failed_proof_leaves_the_canonical_config_semantic_and_runtime_removed() {
    let (platform, _d) = RecordingPlatform::new();
    *platform.control_mode.lock().unwrap() = Some(crate::group_control::fake::Mode::WrongReadback);
    seed_group_active(&platform).await;
    let mut svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    Arc::get_mut(&mut svc).unwrap().startup_selection_timeout = Duration::from_millis(1200);

    let result = svc.dispatch(Command::Start { profile_id: None }).await;
    assert!(result.is_err());
    // The canonical document never carried the control surface, during the
    // failed start or after it, and the runtime file is gone.
    let canonical = read_text(&*platform, &platform.paths.xray_config)
        .await
        .unwrap();
    let canonical: serde_json::Value = serde_json::from_str(&canonical).unwrap();
    assert!(canonical.get("api").is_none());
    assert!(
        !canonical.to_string().contains("dokodemo-door"),
        "the canonical semantic config never carries the api inbound"
    );
    for engine in [CoreEngine::SingBox, CoreEngine::Xray] {
        assert!(
            !crate::fs::exists(&*platform, platform.paths.runtime_config(engine)).await,
            "the runtime launch config was removed"
        );
    }
    assert!(!platform.running.load(Ordering::SeqCst));
    assert!(svc.running_config.lock().unwrap().is_none());
}

#[tokio::test]
async fn status_stays_connecting_from_inside_the_platform_start() {
    let (platform, _d) = RecordingPlatform::new();
    // Connectivity check off: absent the gate, a running core would be
    // promoted straight to Connected.
    let mut state = group_active_state();
    state.settings.connectivity_check = false;
    crate::state::seed_app_state(&*platform, &state)
        .await
        .unwrap();
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    platform.hold_start.store(true, Ordering::SeqCst);

    let handle = tokio::spawn({
        let svc = svc.clone();
        async move {
            let _ = svc.dispatch(Command::Start { profile_id: None }).await;
        }
    });
    // Parked inside the platform start — the desktop platform already
    // records Connecting from in there. The gate must already be shut.
    platform.entered.notified().await;
    assert!(
        svc.startup_proof_pending.load(Ordering::SeqCst),
        "the gate is raised before the platform start is awaited"
    );
    platform.running.store(true, Ordering::SeqCst);
    let status = svc.current_status().await.unwrap();
    assert_eq!(
        status.service.state,
        kasumi_core::contract::RunState::Connecting,
        "no Connected promotion from inside the platform start"
    );

    platform.release.notify_one();
    handle.await.unwrap();
    assert!(
        !svc.startup_proof_pending.load(Ordering::SeqCst),
        "the gate released after the successful proof"
    );
    let status = svc.current_status().await.unwrap();
    assert_eq!(
        status.service.state,
        kasumi_core::contract::RunState::Connected,
        "once the proof ends, the normal rules apply"
    );
}

#[tokio::test]
async fn a_failed_runtime_sync_unlinks_the_published_launch_config() {
    let (platform, _d) = RecordingPlatform::new();
    platform.fail_run_sync_dir.store(true, Ordering::SeqCst);
    seed_group_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;

    let err = svc
        .dispatch(Command::Start { profile_id: None })
        .await
        .unwrap_err();
    assert!(
        err.message
            .contains("writing the runtime launch config failed"),
        "{err:?}"
    );
    // The rename already published the file when its directory sync
    // failed; it is unlinked before the error surfaces, so no secret
    // waits on disk for a later cleanup event.
    assert!(
        !crate::fs::exists(&*platform, platform.paths.runtime_config(CoreEngine::Xray)).await,
        "the published runtime config was unlinked on the sync failure"
    );
}
#[tokio::test]
async fn runtime_launch_config_is_removed_on_stop_and_on_replacement() {
    let (platform, _d) = RecordingPlatform::new();
    seed_group_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    let runtime = platform.paths.runtime_config(CoreEngine::Xray);
    assert!(
        crate::fs::exists(&*platform, &runtime).await,
        "the runtime launch file exists while the group run lives"
    );

    // Replacement by a group-less start: the previous run's runtime file
    // is gone and the new run never writes one.
    svc.dispatch(Command::Start {
        profile_id: Some("a".into()),
    })
    .await
    .unwrap();
    assert!(
        !crate::fs::exists(&*platform, &runtime).await,
        "replacement removed the previous runtime launch config"
    );

    // A fresh group start writes it again (owner-only from creation,
    // also across the replace); an explicit stop removes it.
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    assert!(crate::fs::exists(&*platform, &runtime).await);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&runtime).unwrap().permissions().mode();
        assert_eq!(
            mode & 0o777,
            0o600,
            "the replaced runtime launch config is still owner-only"
        );
    }
    svc.dispatch(Command::Stop).await.unwrap();
    assert!(
        !crate::fs::exists(&*platform, &runtime).await,
        "stop removed the runtime launch config"
    );
}

#[tokio::test]
async fn a_verdict_measured_before_the_proof_is_discarded() {
    let (platform, _d) = RecordingPlatform::new();
    seed_group_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    // A verdict that landed while the core served its default member.
    *svc.connectivity.lock().unwrap() = crate::service::status::ProbeVerdict {
        profile_id: None,
        connectivity: crate::service::status::Connectivity::Reachable {
            latency_ms: 12,
            checked_at_ms: 1,
        },
    };

    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    let verdict = svc.connectivity.lock().unwrap().clone();
    assert!(
        matches!(
            verdict.connectivity,
            crate::service::status::Connectivity::Unknown
        ),
        "the pre-proof verdict must not be attributed to the persisted member"
    );
}

#[tokio::test]
async fn proof_failure_with_failed_teardown_reports_both_and_keeps_core_state() {
    let (platform, _d) = RecordingPlatform::new();
    *platform.control_mode.lock().unwrap() = Some(crate::group_control::fake::Mode::WrongReadback);
    platform.fail_finalize_stop.store(true, Ordering::SeqCst);
    seed_group_active(&platform).await;
    let mut svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    Arc::get_mut(&mut svc).unwrap().startup_selection_timeout = Duration::from_millis(1200);

    let err = svc
        .dispatch(Command::Start { profile_id: None })
        .await
        .unwrap_err();
    assert!(
        err.message.contains("verification failed"),
        "the proof failure is reported: {err:?}"
    );
    assert!(
        err.message.contains("tearing the core down also failed"),
        "the teardown failure is reported alongside, not swallowed: {err:?}"
    );
    assert!(
        platform.running.load(Ordering::SeqCst),
        "the core whose teardown failed is still running and is not claimed stopped"
    );
    assert!(svc.running_config.lock().unwrap().is_none());
    assert!(
        svc.startup_proof_pending.load(Ordering::SeqCst),
        "hold_closed: the proof gate stays shut after the failed teardown"
    );
    let held_port = svc
        .held_port_lease
        .lock()
        .unwrap()
        .as_ref()
        .expect("the rejected launch kept its control-port lease")
        .base();
    assert!(
        crate::net::claim_ports(&[held_port]).is_none(),
        "the cooperative registry still refuses the port a surviving core may hold"
    );
    let status = svc.current_status().await.unwrap();
    assert_eq!(
        status.service.state,
        kasumi_core::contract::RunState::Connecting,
        "status does not promote the still-running unverified core"
    );

    // The watchdog reaps the still-running unverified core; its teardown
    // failing must not release the gate: `note_data_path_stopped` drops
    // the baseline record, but a failed stop is not a confirmed shutdown.
    platform.core_dead.store(true, Ordering::SeqCst);
    let sample = watchdog_sample(&svc).await;
    assert!(svc.reap_dead_data_path(&sample).await);
    assert!(
        svc.startup_proof_pending.load(Ordering::SeqCst),
        "a failed watchdog teardown leaves the gate shut"
    );
    assert!(
        svc.held_port_lease.lock().unwrap().is_some(),
        "a failed teardown keeps the reservation"
    );
    assert!(crate::net::claim_ports(&[held_port]).is_none());

    // An explicit stop whose teardown fails is no confirmed release either.
    svc.dispatch(Command::Stop).await.unwrap_err();
    assert!(svc.startup_proof_pending.load(Ordering::SeqCst));
    assert!(
        svc.held_port_lease.lock().unwrap().is_some(),
        "the failed stop did not lose the reservation"
    );
    assert!(crate::net::claim_ports(&[held_port]).is_none());

    // A later confirmed stop is the cleanup that releases the gate.
    platform.fail_finalize_stop.store(false, Ordering::SeqCst);
    svc.dispatch(Command::Stop).await.unwrap();
    assert!(
        !svc.startup_proof_pending.load(Ordering::SeqCst),
        "the confirmed stop released the held-closed gate"
    );
    assert!(
        svc.held_port_lease.lock().unwrap().is_none(),
        "the confirmed stop released the held lease"
    );
    let released = crate::net::claim_ports(&[held_port])
        .expect("the confirmed stop returned the port to the registry");
    drop(released);
}

#[tokio::test]
async fn a_successful_group_start_leaves_no_held_port_lease() {
    let (platform, _d) = RecordingPlatform::new();
    seed_group_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;

    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    assert!(!svc.startup_proof_pending.load(Ordering::SeqCst));
    assert!(
        svc.held_port_lease.lock().unwrap().is_none(),
        "a proven start does not keep its control port reserved"
    );
}

#[tokio::test]
async fn a_new_launch_does_not_reuse_the_port_of_a_rejected_launch() {
    let (platform, _d) = RecordingPlatform::new();
    *platform.control_mode.lock().unwrap() = Some(crate::group_control::fake::Mode::WrongReadback);
    platform.fail_finalize_stop.store(true, Ordering::SeqCst);
    seed_group_active(&platform).await;
    let mut svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    Arc::get_mut(&mut svc).unwrap().startup_selection_timeout = Duration::from_millis(1200);

    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap_err();
    let held_port = svc
        .held_port_lease
        .lock()
        .unwrap()
        .as_ref()
        .expect("the rejected launch kept its control-port lease")
        .base();
    assert!(
        crate::net::claim_ports(&[held_port]).is_none(),
        "the gate-shut launch still owns its control port"
    );

    // The next start materializes its control endpoint before bring_up can
    // stop the old core, so the cooperative allocator must hand it another
    // port while the gate is still shut. The forced candidate makes that
    // deterministic: without the exclusion the allocator would lease exactly
    // the port of the unverified core.
    platform
        .control_mode
        .lock()
        .unwrap()
        .replace(crate::group_control::fake::Mode::Normal);
    platform.fail_finalize_stop.store(false, Ordering::SeqCst);
    crate::net::FORCED_EPHEMERAL_PORT
        .scope(
            Some(held_port),
            svc.dispatch(Command::Start { profile_id: None }),
        )
        .await
        .unwrap();

    let plan = platform.started.lock().unwrap().clone().unwrap();
    let runtime = plan
        .launch_config
        .as_ref()
        .expect("the new group launch runs from a runtime config");
    let cfg: serde_json::Value =
        serde_json::from_str(&read_text(&*platform, runtime).await.unwrap()).unwrap();
    let new_port = cfg["inbounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|ib| ib["tag"] == "api")
        .and_then(|ib| ib["port"].as_u64())
        .unwrap() as u16;
    assert_ne!(
        new_port, held_port,
        "the next launch must not be handed the port of an unverified core"
    );

    assert!(!svc.startup_proof_pending.load(Ordering::SeqCst));
    assert!(
        svc.held_port_lease.lock().unwrap().is_none(),
        "the successful start replaced the held lease"
    );
    // The seam itself is real: with the lease gone, the same forced candidate
    // is handed out, so the assertion above cannot pass for the wrong reason.
    let reclaimed = crate::net::FORCED_EPHEMERAL_PORT
        .scope(Some(held_port), crate::net::lease_ephemeral_port(&[]))
        .await
        .expect("the released port is leasable again");
    assert_eq!(
        reclaimed.base(),
        held_port,
        "the seam forces its candidate once nothing holds the port"
    );
    drop(reclaimed);
}

#[tokio::test]
async fn materialization_failure_preserves_the_judged_retry_record() {
    let (platform, _d) = RecordingPlatform::new();
    platform.inject_clash_api.store(true, Ordering::SeqCst);
    let mut state = group_active_state();
    state.proxy_groups[0].engine = CoreEngine::SingBox;
    crate::state::seed_app_state(&*platform, &state)
        .await
        .unwrap();
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    // A judged record on file, as a subscription refresh would leave it.
    let artifact = crate::lifecycle::build_judged_candidate(
        &*platform,
        &state,
        kasumi_core::proxy_group::ActiveTarget::proxy_group("pg1"),
        3,
    )
    .unwrap();
    crate::lifecycle::write_judged_record(&*platform, &artifact)
        .await
        .unwrap();
    let record_path = platform.paths.judged_refresh_record();

    let err = svc
        .dispatch(Command::Start { profile_id: None })
        .await
        .unwrap_err();
    assert!(err.message.contains("clash_api"), "{err:?}");
    assert!(
        crate::fs::exists(&*platform, &record_path).await,
        "materialization ran before invalidation, so the retry record survives"
    );
    assert!(
        !platform
            .calls
            .lock()
            .unwrap()
            .iter()
            .any(|c| c.starts_with("start:")),
        "no core was started over the preserved record"
    );
}

#[tokio::test]
async fn boot_removes_stale_runtime_launch_configs() {
    let (platform, _d) = RecordingPlatform::new();
    for engine in [CoreEngine::SingBox, CoreEngine::Xray] {
        let path = platform.paths.runtime_config(engine);
        if let Some(parent) = path.parent() {
            tokio::fs::create_dir_all(parent).await.unwrap();
        }
        tokio::fs::write(&path, b"{}").await.unwrap();
        assert!(crate::fs::exists(&*platform, &path).await);
    }
    let _svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    for engine in [CoreEngine::SingBox, CoreEngine::Xray] {
        assert!(
            !crate::fs::exists(&*platform, platform.paths.runtime_config(engine)).await,
            "a stale runtime launch config does not survive boot"
        );
    }
}

#[tokio::test]
async fn pending_restart_diffs_a_running_group_root() {
    let (platform, _d) = RecordingPlatform::new();
    seed_group_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    assert!(!pending_restart(&svc).await);

    // A settings edit lands in the group build: restart pending. Reverting it
    // settles again — with a group active there is no profile id to fall back
    // to, so the diff must run against the group build itself.
    set_settings(&svc, |s| s.fragment = true).await;
    assert!(pending_restart(&svc).await);
    set_settings(&svc, |s| s.fragment = false).await;
    assert!(!pending_restart(&svc).await);

    // Selection gap: the saved state stops building (its group is gone). The
    // restart is owed, but the working group core keeps running untouched.
    let Response::State(reply) = svc.dispatch(Command::ReadState).await.unwrap() else {
        panic!()
    };
    let mut gap = reply.state;
    gap.proxy_groups.clear();
    crate::state::seed_app_state(&*platform, &gap)
        .await
        .unwrap();
    set_settings(&svc, |s| s.fragment = true).await;
    assert!(pending_restart(&svc).await);
    assert!(platform.running.load(Ordering::SeqCst));
    assert_eq!(
        svc.running_config.lock().unwrap().clone().unwrap().root,
        kasumi_core::proxy_group::ActiveTarget::proxy_group("pg1")
    );

    // Restoring the group (and reverting the edit) settles the pending flag
    // against the still-running build, without any restart.
    crate::state::seed_app_state(&*platform, &group_active_state())
        .await
        .unwrap();
    set_settings(&svc, |s| s.fragment = false).await;
    assert!(!pending_restart(&svc).await);
}

#[tokio::test]
async fn a_restart_into_an_unavailable_rule_group_member_leaves_the_core_untouched() {
    use kasumi_core::proxy_group::{
        ProfileIdentity, ProxyGroup, ProxyGroupMember, ProxyGroupMembership, ProxyGroupMode,
        ProxyGroupOrigin, RouteTarget,
    };
    use kasumi_core::route::{RouteBlockRef, RuleBlock};
    use kasumi_core::state::{RoutingMode, RoutingRule};

    let (platform, _d) = RecordingPlatform::new();
    let mut root_profile =
        kasumi_core::share::parse_share_link("tuic://u:pw@t.example:443?sni=t.example#Root", None)
            .unwrap();
    root_profile.meta_mut().id = "root".into();
    let mut state = default_app_state();
    state.profiles = vec![root_profile];
    state.active_id = Some("root".into());
    crate::state::seed_app_state(&*platform, &state)
        .await
        .unwrap();
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    assert!(platform.running.load(Ordering::SeqCst));

    // The saved state now routes to a group whose only member this platform
    // cannot run (the Android/Naive shape): the replacement build must
    // refuse before any teardown, judged candidate included.
    *platform.unavailable.lock().unwrap() = &[kasumi_core::profile::Protocol::Naive];
    let mut naive =
        kasumi_core::share::parse_share_link("naive+https://u:p@n.example:443#NaiveNode", None)
            .unwrap();
    naive.meta_mut().id = "naive-member".into();
    let mut changed = state.clone();
    changed.profiles.push(naive.clone());
    changed.proxy_groups = vec![ProxyGroup {
        id: "pg1".into(),
        name: "Group".into(),
        engine: CoreEngine::SingBox,
        origin: ProxyGroupOrigin::User,
        mode: ProxyGroupMode::Manual,
        membership: ProxyGroupMembership::Explicit,
        members: vec![ProxyGroupMember {
            key: "k1".into(),
            profile_id: Some("naive-member".into()),
            identity: ProfileIdentity::from_profile(&naive),
            source_tag: None,
            withdrawn: false,
            source_sub_id: None,
            preserved: false,
        }],
        selected_member_key: Some("k1".into()),
        probe_url: None,
        probe_interval_secs: None,
    }];
    changed.settings.routing_mode = RoutingMode::Rules;
    let mut rule = RoutingRule {
        id: "r1".into(),
        remarks: "to group".into(),
        enabled: true,
        outbound_tag: String::new(),
        target: None,
        domain: Some(vec!["x.example".into()]),
        ip: None,
        port: None,
        network: None,
        protocol: None,
        process: None,
        package_name: None,
        source_ip: None,
    };
    rule.set_route_target(RouteTarget::proxy_group("pg1"));
    changed.rule_blocks = vec![RuleBlock {
        id: "b1".into(),
        name: "block1".into(),
        rules: vec![rule],
        source_sub_id: None,
    }];
    changed.routes[0].blocks = vec![RouteBlockRef {
        block_id: "b1".into(),
        enabled: true,
    }];
    crate::state::seed_app_state(&*platform, &changed)
        .await
        .unwrap();

    platform.calls.lock().unwrap().clear();
    let err = svc
        .dispatch(Command::Restart { profile_id: None })
        .await
        .unwrap_err();
    assert!(
        err.message.contains("Naive isn't available on Android"),
        "{err}"
    );
    // The refusal landed in the build, before bring-up's first visible
    // effect: no OS-proxy clear, no stop, no start — the working core, its
    // OS proxy and the running baseline are exactly as they were.
    assert!(
        platform.calls.lock().unwrap().is_empty(),
        "{:?}",
        platform.calls.lock().unwrap()
    );
    assert!(platform.running.load(Ordering::SeqCst));
    assert_eq!(
        svc.running_config.lock().unwrap().clone().unwrap().root,
        kasumi_core::proxy_group::ActiveTarget::profile("root")
    );
}

#[tokio::test]
async fn a_group_probe_is_never_attributed_to_a_saved_profile() {
    let (platform, _d) = RecordingPlatform::new();
    seed_group_active(&platform).await;
    let _core = FakeCoreSocks::attach(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    set_settings(&svc, |s| {
        s.delay_test_url = Some("http://probe.example/generate_204".into())
    })
    .await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();

    let reply = probe(&svc).await;
    assert_eq!(reply.profile_id, None, "a group root names no profile");
    assert!(reply.latency_ms.is_some());

    // The user saves a different profile as active (restart still pending):
    // the running group core's probe must not borrow that profile's name.
    save_active(&svc, "b").await;
    let reply = probe(&svc).await;
    assert_eq!(reply.profile_id, None);
    let status = svc.current_status().await.unwrap();
    assert_eq!(status.active_id.as_deref(), Some("b"));
    assert_eq!(status.latency_ms, None);
    assert_eq!(status.service.state, RunState::Connected);
}

/// Save `id` as the active profile without restarting — the first half of a
/// UI profile switch.
async fn save_active(svc: &Service, id: &str) {
    svc.dispatch(Command::Mutate {
        intent: Box::new(kasumi_core::mutate::MutationIntent::SetActive {
            id: Some(id.into()),
        }),
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn profile_switch_restart_never_shows_pending_restart() {
    let (platform, _d) = RecordingPlatform::new();
    seed_two(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();

    // The UI switches by saving the new active id, then starting it. On its own
    // the saved switch is stale against what runs.
    save_active(&svc, "b").await;
    assert!(pending_restart(&svc).await);

    // Once the switching start is under way nothing is pending — not even for
    // an edit that lands mid-start.
    platform.hold_start.store(true, Ordering::SeqCst);
    let starting = tokio::spawn({
        let svc = Arc::clone(&svc);
        async move {
            svc.dispatch(Command::Start {
                profile_id: Some("b".into()),
            })
            .await
        }
    });
    platform.entered.notified().await;
    assert!(!pending_restart(&svc).await);
    set_settings(&svc, |s| s.fragment = true).await;
    assert!(!pending_restart(&svc).await);

    // The start built its config before that edit, so once it lands the edit is
    // the one thing still unapplied.
    platform.release.notify_one();
    starting.await.unwrap().unwrap();
    assert!(pending_restart(&svc).await);

    // A plain switch-and-start with nothing else edited ends clean.
    platform.hold_start.store(false, Ordering::SeqCst);
    svc.dispatch(Command::Restart { profile_id: None })
        .await
        .unwrap();
    assert!(!pending_restart(&svc).await);
}

#[tokio::test]
async fn status_names_the_running_profile_not_the_saved_one() {
    let (_d, svc, _core) = running_first_of_two().await;
    let status = svc.current_status().await.unwrap();
    assert_eq!(status.active_id.as_deref(), Some("a"));
    assert_eq!(status.running_id.as_deref(), Some("a"));

    // A switch is saved before the restart that runs it: the frame keeps naming the
    // profile the core actually dials, which is what a client acting on it needs.
    save_active(&svc, "b").await;
    let status = svc.current_status().await.unwrap();
    assert_eq!(status.active_id.as_deref(), Some("b"));
    assert_eq!(status.running_id.as_deref(), Some("a"));

    svc.dispatch(Command::Stop).await.unwrap();
    let stopped = svc.current_status().await.unwrap();
    assert!(stopped.running_id.is_none());
}

#[tokio::test]
async fn a_core_that_outlived_the_process_is_named_by_the_recorded_data_path() {
    let (platform, _d) = RecordingPlatform::new();
    seed_two(&platform).await;
    // A previous process started `a` and recorded it; this one has no baseline, and
    // the saved selection meanwhile names `b` (a switch that was never started).
    platform.running.store(true, Ordering::SeqCst);
    *platform.recorded_profile.lock().unwrap() = Some("a".into());
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    let status = svc.current_status().await.unwrap();
    assert_eq!(status.active_id.as_deref(), Some("a"));
    assert_eq!(status.running_id.as_deref(), Some("a"));

    save_active(&svc, "b").await;
    let status = svc.current_status().await.unwrap();
    assert_eq!(status.active_id.as_deref(), Some("b"));
    // The saved switch is not what dials: the record still names the profile running.
    assert_eq!(status.running_id.as_deref(), Some("a"));
}

#[tokio::test]
async fn a_data_path_record_without_a_profile_leaves_the_running_one_unknown() {
    let (platform, _d) = RecordingPlatform::new();
    seed_two(&platform).await;
    // A document written before the field existed: unknown, never the saved selection.
    platform.running.store(true, Ordering::SeqCst);
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    let status = svc.current_status().await.unwrap();
    assert_eq!(status.active_id.as_deref(), Some("a"));
    assert!(status.running_id.is_none());
}

#[tokio::test]
async fn a_core_that_died_is_not_named_even_with_a_live_baseline() {
    let (platform, _d) = RecordingPlatform::new();
    seed_two(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    assert_eq!(
        svc.current_status().await.unwrap().running_id.as_deref(),
        Some("a")
    );

    // The core exits while this process still holds the baseline it started with:
    // nothing is dialing, so nothing is named.
    platform.core_dead.store(true, Ordering::SeqCst);
    let status = svc.current_status().await.unwrap();
    assert_eq!(status.service.engine, None);
    assert!(status.running_id.is_none());
}

#[tokio::test]
async fn reachable_verdict_carries_latency_until_restart() {
    let (_d, svc, _core) = running_first_of_two().await;

    svc.dispatch(Command::ProbeConnection).await.unwrap();
    let status = svc.current_status().await.unwrap();
    assert_eq!(status.service.state, RunState::Connected);
    assert!(status.latency_ms.is_some());

    // A restart replaces the core: the old verdict and its latency are dropped.
    svc.dispatch(Command::Restart { profile_id: None })
        .await
        .unwrap();
    let status = svc.current_status().await.unwrap();
    assert_eq!(status.service.state, RunState::Connecting);
    assert_eq!(status.latency_ms, None);
}

#[tokio::test]
async fn reachable_verdict_carries_check_time_until_restart() {
    let (_d, svc, _core) = running_first_of_two().await;

    let before = crate::updater::now_ms() as u64;
    svc.dispatch(Command::ProbeConnection).await.unwrap();
    let after = crate::updater::now_ms() as u64;
    let status = svc.current_status().await.unwrap();
    assert_eq!(status.service.state, RunState::Connected);
    assert!(status.latency_ms.is_some());
    let checked_at = status.latency_checked_at_ms.unwrap();
    assert!(checked_at >= before && checked_at <= after + 1000);

    svc.dispatch(Command::Restart { profile_id: None })
        .await
        .unwrap();
    let status = svc.current_status().await.unwrap();
    assert_eq!(status.latency_ms, None);
    assert_eq!(status.latency_checked_at_ms, None);
}

/// Stands in for the running core's SOCKS5 inbound: every CONNECT succeeds and
/// the tunnelled HTTP request gets a 204. With `hold` set, the reply waits for
/// `release` so a test can act while a probe is in flight.
struct FakeCoreSocks {
    port: u16,
    hold: AtomicBool,
    entered: tokio::sync::Notify,
    release: tokio::sync::Notify,
}

impl FakeCoreSocks {
    /// Listen on a free port and point `platform`'s proxy status at it.
    async fn attach(platform: &RecordingPlatform) -> Arc<Self> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let this = Arc::new(Self {
            port: listener.local_addr().unwrap().port(),
            hold: AtomicBool::new(false),
            entered: tokio::sync::Notify::new(),
            release: tokio::sync::Notify::new(),
        });
        platform.core_socks.store(this.port, Ordering::SeqCst);
        let server = Arc::clone(&this);
        tokio::spawn(async move {
            while let Ok((mut conn, _)) = listener.accept().await {
                let server = Arc::clone(&server);
                tokio::spawn(async move {
                    let _ = server.serve(&mut conn).await;
                });
            }
        });
        this
    }

    async fn serve(&self, s: &mut tokio::net::TcpStream) -> std::io::Result<()> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        // Greeting: VER NMETHODS METHODS… → no auth.
        let mut head = [0u8; 2];
        s.read_exact(&mut head).await?;
        s.read_exact(&mut vec![0u8; head[1].into()]).await?;
        s.write_all(&[5, 0]).await?;
        // Request: VER CMD RSV ATYP ADDR PORT → succeeded.
        let mut req = [0u8; 4];
        s.read_exact(&mut req).await?;
        let addr_len = match req[3] {
            1 => 4,
            4 => 16,
            _ => usize::from(s.read_u8().await?),
        };
        s.read_exact(&mut vec![0u8; addr_len + 2]).await?;
        s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        let mut http = Vec::new();
        while !http.ends_with(b"\r\n\r\n") {
            http.push(s.read_u8().await?);
        }
        if self.hold.load(Ordering::SeqCst) {
            self.entered.notify_one();
            self.release.notified().await;
        }
        s.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await
    }
}

/// Two saved profiles with the first one running behind a [`FakeCoreSocks`].
async fn running_first_of_two() -> (TempDir, Arc<Service>, Arc<FakeCoreSocks>) {
    let (platform, dir) = RecordingPlatform::new();
    seed_two(&platform).await;
    let core = FakeCoreSocks::attach(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    set_settings(&svc, |s| {
        s.delay_test_url = Some("http://probe.example/generate_204".into())
    })
    .await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    (dir, svc, core)
}

fn as_probe(reply: Response) -> ConnectionProbe {
    let Response::Probe(p) = reply else {
        panic!("expected a probe reply, got {reply:?}")
    };
    p
}

async fn probe(svc: &Service) -> ConnectionProbe {
    as_probe(svc.dispatch(Command::ProbeConnection).await.unwrap())
}

#[tokio::test]
async fn probe_reply_names_the_running_profile() {
    let (_d, svc, _core) = running_first_of_two().await;
    let reply = probe(&svc).await;
    assert_eq!(reply.profile_id.as_deref(), Some("a"));
    assert!(reply.latency_ms.is_some());

    // A saved switch doesn't change what runs: the answer is still the old
    // profile's, never attributed to the new active one.
    save_active(&svc, "b").await;
    assert_eq!(probe(&svc).await.profile_id.as_deref(), Some("a"));

    svc.dispatch(Command::Start {
        profile_id: Some("b".into()),
    })
    .await
    .unwrap();
    assert_eq!(probe(&svc).await.profile_id.as_deref(), Some("b"));
}

#[tokio::test]
async fn saved_switch_does_not_inherit_the_running_profiles_ping() {
    let (_d, svc, _core) = running_first_of_two().await;
    let mut rx = svc.subscribe();

    assert!(probe(&svc).await.latency_ms.is_some());
    let status = svc.current_status().await.unwrap();
    assert_eq!(status.service.state, RunState::Connected);
    assert!(status.latency_ms.is_some());

    // The switch is saved, the old profile's core still runs: nothing measured
    // the new one yet — not in the frame the save pushes, nor after re-probing
    // the old core.
    save_active(&svc, "b").await;
    let pushed = loop {
        if let PushFrame::Status { value } = rx.recv().await.unwrap()
            && value.active_id.as_deref() == Some("b")
        {
            break value;
        }
    };
    assert_eq!(pushed.latency_ms, None);
    assert_eq!(pushed.service.state, RunState::Connecting);
    svc.dispatch(Command::ProbeConnection).await.unwrap();
    let status = svc.current_status().await.unwrap();
    assert_eq!(status.active_id.as_deref(), Some("b"));
    assert_eq!(status.latency_ms, None);
    assert_eq!(status.service.state, RunState::Connecting);

    // Once the new profile runs, its own probe is reported.
    svc.dispatch(Command::Start {
        profile_id: Some("b".into()),
    })
    .await
    .unwrap();
    svc.dispatch(Command::ProbeConnection).await.unwrap();
    let status = svc.current_status().await.unwrap();
    assert_eq!(status.service.state, RunState::Connected);
    assert!(status.latency_ms.is_some());
}

#[tokio::test]
async fn a_running_profile_recreated_under_a_new_id_keeps_its_verdict() {
    let (_d, svc, _core) = running_first_of_two().await;
    assert!(probe(&svc).await.latency_ms.is_some());

    // A subscription refresh re-creates the running profile under a new id and
    // moves the selection to it, without a restart: the build is the same.
    let mut state = crate::state::read_app_state_or_skip(svc.platform())
        .await
        .unwrap();
    state.profiles[0].meta_mut().id = "a2".into();
    state.active_id = Some("a2".into());
    crate::state::seed_app_state(svc.platform(), &state)
        .await
        .unwrap();
    let snapshot = crate::state::try_read_state_snapshot(svc.platform())
        .await
        .unwrap()
        .unwrap();
    svc.reconcile_committed(&crate::state::CommittedState::from_outcome(
        &crate::state::CommitOutcome::Committed {
            revision: snapshot.revision,
        },
        snapshot.state,
        crate::state::CommitOrigin::SubscriptionApply,
    ))
    .await;

    let status = svc.current_status().await.unwrap();
    assert_eq!(status.active_id.as_deref(), Some("a2"));
    assert_eq!(status.service.state, RunState::Connected);
    assert!(status.latency_ms.is_some());
    assert!(!status.pending_restart);
    assert_eq!(probe(&svc).await.profile_id.as_deref(), Some("a2"));
}

#[tokio::test]
async fn probe_in_flight_across_a_saved_switch_is_not_reported_for_the_new_profile() {
    let (_d, svc, core) = running_first_of_two().await;

    core.hold.store(true, Ordering::SeqCst);
    let probing = tokio::spawn({
        let svc = Arc::clone(&svc);
        async move { svc.dispatch(Command::ProbeConnection).await }
    });
    tokio::time::timeout(Duration::from_secs(5), core.entered.notified())
        .await
        .expect("probe reached the core");
    save_active(&svc, "b").await;
    core.release.notify_one();
    let reply = as_probe(probing.await.unwrap().unwrap());
    assert_eq!(reply.profile_id.as_deref(), Some("a"));

    let status = svc.current_status().await.unwrap();
    assert_eq!(status.active_id.as_deref(), Some("b"));
    assert_eq!(status.latency_ms, None);
    assert_eq!(status.service.state, RunState::Connecting);
}

#[tokio::test]
async fn a_probe_that_started_first_cannot_overwrite_a_later_verdict() {
    let (_d, svc, core) = running_first_of_two().await;

    // The watchdog's probe parks inside the core...
    core.hold.store(true, Ordering::SeqCst);
    let older = tokio::spawn({
        let svc = Arc::clone(&svc);
        async move { svc.probe_and_store(ProbeOrigin::Explicit).await }
    });
    tokio::time::timeout(Duration::from_secs(5), core.entered.notified())
        .await
        .expect("the first probe reached the core");
    // ...while an explicit check starts later and answers first.
    core.hold.store(false, Ordering::SeqCst);
    let newer = probe(&svc).await;
    let stored = svc.current_status().await.unwrap().latency_ms;
    assert_eq!(stored, newer.latency_ms);

    // The first probe now finishes, slower: its older answer is dropped.
    tokio::time::sleep(Duration::from_millis(50)).await;
    core.release.notify_one();
    let (_, changed) = older.await.unwrap();
    assert!(!changed, "an older probe must not replace a newer verdict");
    assert_eq!(svc.current_status().await.unwrap().latency_ms, stored);
}

#[tokio::test]
async fn a_replaced_data_path_gets_its_own_probe_slot() {
    let (platform, _d) = RecordingPlatform::new();
    let svc = Service::new(platform as Arc<dyn Platform>).await;

    let old = svc.claim_probe_slot().expect("a free slot is claimed");
    assert!(
        svc.claim_probe_slot().is_none(),
        "one probe per data path at a time"
    );

    // The data path is replaced while the old probe still runs: the new one need
    // not wait for it, and the old probe ending must not free the new one's slot.
    svc.reset_connectivity();
    let new = svc
        .claim_probe_slot()
        .expect("the new data path probes at once");
    drop(old);
    assert!(
        svc.claim_probe_slot().is_none(),
        "the old probe released the new data path's slot"
    );

    // Once the new probe ends, the slot is free again.
    drop(new);
    assert!(svc.claim_probe_slot().is_some());
}

#[tokio::test]
async fn check_off_trusts_the_process_state() {
    let (platform, _d) = RecordingPlatform::new();
    seed_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    set_settings(&svc, |s| s.connectivity_check = false).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();

    let status = svc.current_status().await.unwrap();
    assert_eq!(status.service.state, RunState::Connected);
    assert_eq!(status.latency_ms, None);
}

#[tokio::test]
async fn probe_connection_without_a_running_proxy_is_no_result() {
    let (platform, _d) = RecordingPlatform::new();
    seed_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    assert_eq!(probe(&svc).await.latency_ms, None);
}

#[tokio::test]
async fn status_request_carries_the_probe_verdict() {
    let (_d, svc, _core) = running_first_of_two().await;
    let state_of = |r: Response| match r {
        Response::Status(s) => s.service.state,
        other => panic!("expected status, got {other:?}"),
    };

    // No verdict yet: the core is up but connectivity is unknown.
    let r = svc.dispatch(Command::Status).await.unwrap();
    assert_eq!(state_of(r), RunState::Connecting);

    svc.dispatch(Command::ProbeConnection).await.unwrap();
    let r = svc.dispatch(Command::Status).await.unwrap();
    assert_eq!(state_of(r), RunState::Connected);
}

#[tokio::test]
async fn start_hands_the_platform_the_baseline_plan() {
    let (platform, _d) = RecordingPlatform::new();
    seed_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    let started = platform.started.lock().unwrap().clone();
    let baseline = svc
        .running_config
        .lock()
        .unwrap()
        .as_ref()
        .map(|r| r.config.plan.clone());
    assert!(started.is_some());
    assert_eq!(started, baseline);
}

#[tokio::test]
async fn app_filter_reload_restarts_a_running_data_path() {
    let (platform, _d) = RecordingPlatform::new();
    seed_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    let starts = || {
        platform
            .calls
            .lock()
            .unwrap()
            .iter()
            .filter(|c| c.starts_with("start:"))
            .count()
    };

    // Nothing running: the next start picks the filter up.
    svc.dispatch(Command::ReloadAppFilter).await.unwrap();
    assert_eq!(starts(), 0);

    // Running: the filter is part of what a start builds, so it restarts.
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    svc.dispatch(Command::ReloadAppFilter).await.unwrap();
    assert_eq!(starts(), 2);
}

/// One watchdog sample of the platform, as `spawn_watchdog` takes it.
async fn watchdog_sample(svc: &Service) -> ServiceState {
    svc.platform.service_state().await.unwrap()
}

#[tokio::test]
async fn watchdog_tears_down_a_data_path_whose_core_died() {
    let (platform, _d) = RecordingPlatform::new();
    seed_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    platform.calls.lock().unwrap().clear();

    // The core is killed; the record still says the data path runs.
    platform.core_dead.store(true, Ordering::SeqCst);
    let sample = watchdog_sample(&svc).await;
    assert!(sample.engine.is_none());
    assert_eq!(sample.state, RunState::Connecting);

    assert!(svc.reap_dead_data_path(&sample).await);
    assert_eq!(*platform.calls.lock().unwrap(), ["stop:keep=false"]);
    assert!(svc.running_config.lock().unwrap().is_none());
}

#[tokio::test]
async fn watchdog_leaves_a_stopped_data_path_alone() {
    let (platform, _d) = RecordingPlatform::new();
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;

    let sample = watchdog_sample(&svc).await;
    assert_eq!(sample.state, RunState::Stopped);
    assert!(!svc.reap_dead_data_path(&sample).await);
    assert!(platform.calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn watchdog_leaves_a_start_in_progress_alone() {
    let (platform, _d) = RecordingPlatform::new();
    seed_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;

    // Mid-start the data path is recorded as connecting but the core is not up yet.
    platform.running.store(true, Ordering::SeqCst);
    platform.core_dead.store(true, Ordering::SeqCst);
    let sample = watchdog_sample(&svc).await;
    let start = svc.serialize.lock().await;

    let reaping = tokio::spawn({
        let svc = Arc::clone(&svc);
        async move { svc.reap_dead_data_path(&sample).await }
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(!reaping.is_finished(), "the watchdog waits for the start");

    // The start finishes with a live core and releases the lifecycle lock.
    platform.core_dead.store(false, Ordering::SeqCst);
    drop(start);
    assert!(!reaping.await.unwrap());
    assert!(platform.calls.lock().unwrap().is_empty());
    assert!(platform.running.load(Ordering::SeqCst));
}

#[tokio::test]
async fn state_reads_wait_for_in_flight_state_write_lock() {
    let (platform, _d) = RecordingPlatform::new();
    seed_active(&platform).await;
    let svc = Service::new(platform as Arc<dyn Platform>).await;

    let write_guard = svc.state_write.lock().await;
    let read_state = tokio::spawn({
        let svc = Arc::clone(&svc);
        async move { svc.dispatch(Command::ReadState).await }
    });
    let resolve_routes = tokio::spawn({
        let svc = Arc::clone(&svc);
        async move { svc.dispatch(Command::ResolveRoutes).await }
    });
    let sub_ownership = tokio::spawn({
        let svc = Arc::clone(&svc);
        async move {
            svc.dispatch(Command::SubOwnership {
                sub_id: "s1".into(),
            })
            .await
        }
    });

    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(!read_state.is_finished());
    assert!(!resolve_routes.is_finished());
    assert!(!sub_ownership.is_finished());

    drop(write_guard);
    assert!(read_state.await.unwrap().is_ok());
    assert!(resolve_routes.await.unwrap().is_ok());
    assert!(sub_ownership.await.unwrap().is_ok());
}

#[tokio::test]
async fn concurrent_mutate_and_asset_update_mark_updated_survive() {
    use kasumi_core::mutate::MutationIntent;
    use kasumi_core::state::AssetFile;

    let (platform, _d) = RecordingPlatform::new();
    let mut state = default_app_state();
    let asset = AssetFile {
        id: "geoip-lock-test".into(),
        remarks: "geoip.dat".into(),
        url: "http://example.com/geoip.dat".into(),
        last_updated: None,
        locked: false,
    };
    state.asset_files = vec![asset];
    crate::state::seed_app_state(&*platform, &state)
        .await
        .unwrap();

    let _seam = crate::asset_update::MARK_UPDATED_PAUSE_TESTS.lock().await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;

    let (reached, reached_rx) = tokio::sync::oneshot::channel();
    let (release, release_rx) = tokio::sync::oneshot::channel();
    *crate::asset_update::MARK_UPDATED_PAUSE.lock().unwrap() =
        Some(crate::asset_update::MarkUpdatedPause {
            asset_id: "geoip-lock-test".into(),
            reached,
            release: release_rx,
        });

    let marking = tokio::spawn({
        let p = platform.clone() as Arc<dyn Platform>;
        let svc = Arc::clone(&svc);
        async move {
            crate::asset_update::mark_updated(
                &*p,
                &svc.state_write,
                "geoip-lock-test",
                "http://example.com/geoip.dat",
                "geoip.dat",
                123456789,
            )
            .await
        }
    });
    reached_rx.await.unwrap();

    let mut new_prof = sample_vless();
    new_prof.meta_mut().id = "mutated-profile".into();
    let mut mutating = tokio::spawn({
        let svc = Arc::clone(&svc);
        async move {
            svc.dispatch(Command::Mutate {
                intent: Box::new(MutationIntent::AddProfiles {
                    profiles: vec![new_prof],
                }),
            })
            .await
        }
    });

    assert!(
        tokio::time::timeout(Duration::from_millis(50), &mut mutating)
            .await
            .is_err(),
        "mutation must wait for state_write lock held by mark_updated"
    );
    // Poll the competing mutation while mark_updated still holds state_write,
    // so we prove it reached lock acquisition rather than a scheduling delay.
    assert!(!mutating.is_finished());
    tokio::task::yield_now().await;
    assert!(!mutating.is_finished());

    drop(release);
    marking.await.unwrap();
    assert!(mutating.await.unwrap().is_ok());

    let final_state = crate::state::read_app_state_or_skip(&*platform)
        .await
        .unwrap();
    assert_eq!(final_state.asset_files[0].last_updated, Some(123456789));
    assert!(
        final_state
            .profiles
            .iter()
            .any(|p| p.meta().id == "mutated-profile")
    );
}

#[tokio::test]
async fn a_revocation_cannot_land_inside_an_apply_and_be_overwritten() {
    use kasumi_core::mutate::MutationIntent;
    use kasumi_core::profile::Profile;
    use kasumi_core::state::{Group, Subscription};

    let provider_raw = serde_json::json!({
        "outbounds": [{
            "tag": "proxy",
            "protocol": "vless",
            "settings": {
                "vnext": [{
                    "address": "srv.example",
                    "port": 443,
                    "users": [{ "id": "11111111-1111-1111-1111-111111111111", "encryption": "none" }]
                }]
            }
        }]
    })
    .to_string();
    let body =
        serde_json::json!([serde_json::from_str::<serde_json::Value>(&provider_raw).unwrap()])
            .to_string()
            .into_bytes();
    let (base, _) =
        crate::testutil::serve(vec![crate::testutil::http_response(200, &[], &body)]).await;

    let sub = Subscription {
        id: "apply-lock-sub".into(),
        remarks: "Sub".into(),
        url: format!("{base}/s"),
        group_id: Some("gs".into()),
        allow_provider_configs: true,
        ..Default::default()
    };
    let provider: Profile = serde_json::from_value(serde_json::json!({
        "protocol": "custom",
        "meta": { "id": "c1", "remarks": "Prov", "groupId": "gs", "subId": "apply-lock-sub" },
        "raw": provider_raw,
        "origin": "provider",
    }))
    .unwrap();

    // A manual profile runs, so the refresh itself touches no lifecyle: only the
    // read-modify-write window matters here.
    let (platform, _d) = RecordingPlatform::new();
    let mut manual = sample_vless();
    manual.meta_mut().id = "manual".into();
    let mut state = default_app_state();
    state.groups.push(Group {
        id: "gs".into(),
        name: "Sub".into(),
        sub_id: Some("apply-lock-sub".into()),
    });
    state.subscriptions.push(sub.clone());
    state.profiles = vec![provider, manual];
    state.active_id = Some("manual".into());
    crate::state::seed_app_state(&*platform, &state)
        .await
        .unwrap();

    // The seam is global: a test arming it must not race another one.
    let _seam = crate::sub_update::APPLY_PAUSE_TESTS.lock().await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    assert!(!pending_restart(&svc).await);

    // Hold the apply right after it read the state, then revoke the permission from
    // another task while the read-modify-write window is open.
    let (reached, reached_rx) = tokio::sync::oneshot::channel();
    let (release, release_rx) = tokio::sync::oneshot::channel();
    *crate::sub_update::APPLY_PAUSE.lock().unwrap() = Some(crate::sub_update::ApplyPause {
        sub_id: "apply-lock-sub".into(),
        reached,
        release: release_rx,
    });
    let applying = tokio::spawn({
        let svc = Arc::clone(&svc);
        async move {
            svc.dispatch(Command::ApplySubscription {
                sub_id: "apply-lock-sub".into(),
            })
            .await
        }
    });
    reached_rx.await.unwrap();

    let mut revoked = sub.clone();
    revoked.allow_provider_configs = false;
    let original = sub.clone();
    let mut revoking = tokio::spawn({
        let svc = Arc::clone(&svc);
        async move {
            svc.dispatch(Command::Mutate {
                intent: Box::new(MutationIntent::UpsertSub {
                    subscription: Box::new(revoked),
                    original: Some(Box::new(original)),
                    create_group: None,
                }),
            })
            .await
        }
    });
    assert!(
        tokio::time::timeout(Duration::from_millis(50), &mut revoking)
            .await
            .is_err(),
        "the revocation must wait for the apply's read-modify-write window"
    );

    drop(release);
    assert!(applying.await.unwrap().is_ok());
    assert!(revoking.await.unwrap().is_ok());

    // The apply's write did not resurrect what the revocation removed.
    let after = crate::state::read_app_state_or_skip(&*platform)
        .await
        .unwrap();
    assert!(!after.subscriptions[0].allow_provider_configs);
    assert!(
        after.profiles.iter().all(|p| p.meta().id != "c1"),
        "the withdrawn provider config must not come back: {:?}",
        after
            .profiles
            .iter()
            .map(|p| p.meta().id.clone())
            .collect::<Vec<_>>()
    );
    assert!(
        after.profiles.iter().all(|p| !matches!(
            p,
            Profile::Custom(c) if c.origin == kasumi_core::profile::CustomOrigin::Provider
        )),
        "no provider config survives the revocation"
    );
    // The running profile was never touched, so nothing is pending a restart.
    assert_eq!(after.active_id.as_deref(), Some("manual"));
    assert!(!pending_restart(&svc).await);
    assert_eq!(
        svc.current_status().await.unwrap().active_id.as_deref(),
        Some("manual")
    );
}

#[tokio::test]
async fn withdrawing_running_provider_config_via_upsert_sub_flags_pending_restart() {
    use kasumi_core::mutate::MutationIntent;
    use kasumi_core::profile::Profile;
    use kasumi_core::state::{Group, Subscription};

    let valid_provider_raw = serde_json::json!({
        "outbounds": [{
            "tag": "proxy",
            "protocol": "vless",
            "settings": {
                "vnext": [{
                    "address": "srv.example",
                    "port": 443,
                    "users": [{ "id": "11111111-1111-1111-1111-111111111111", "encryption": "none" }]
                }]
            }
        }]
    })
    .to_string();

    let make_sub = || Subscription {
        id: "s1".into(),
        remarks: "Sub".into(),
        url: "https://sub.example/1".into(),
        group_id: Some("gs".into()),
        allow_provider_configs: true,
        ..Default::default()
    };
    let make_provider = |raw: &str| -> Profile {
        serde_json::from_value(serde_json::json!({
            "protocol": "custom",
            "meta": { "id": "c1", "remarks": "Prov", "groupId": "gs", "subId": "s1" },
            "raw": raw,
            "origin": "provider",
        }))
        .unwrap()
    };

    // Case 1: withdrawing allow_provider_configs removes the running provider config and
    // leaves active_id = None -> pending_restart must flip to true.
    let (platform, _d) = RecordingPlatform::new();
    let mut state = default_app_state();
    state.groups.push(Group {
        id: "gs".into(),
        name: "Sub".into(),
        sub_id: Some("s1".into()),
    });
    state.subscriptions.push(make_sub());
    state.profiles.push(make_provider(&valid_provider_raw));
    state.active_id = Some("c1".into());
    crate::state::seed_app_state(&*platform, &state)
        .await
        .unwrap();

    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    assert!(!pending_restart(&svc).await);

    let mut edited = make_sub();
    edited.allow_provider_configs = false;
    let Response::State(reply) = svc
        .dispatch(Command::Mutate {
            intent: Box::new(MutationIntent::UpsertSub {
                subscription: Box::new(edited.clone()),
                original: Some(Box::new(make_sub())),
                create_group: None,
            }),
        })
        .await
        .unwrap()
    else {
        panic!("expected State response");
    };
    let after = reply.state;
    assert_eq!(after.active_id, None);
    assert!(after.profiles.is_empty());
    assert!(pending_restart(&svc).await);

    // Case 2: withdrawing allow_provider_configs moves active_id to a fallback profile
    // that fails to build -> pending_restart must still flip to true.
    let (platform2, _d2) = RecordingPlatform::new();
    let mut state2 = default_app_state();
    state2.groups.push(Group {
        id: "gs".into(),
        name: "Sub".into(),
        sub_id: Some("s1".into()),
    });
    state2.subscriptions.push(make_sub());
    let unbuildable_fallback: Profile = serde_json::from_value(serde_json::json!({
        "protocol": "custom",
        "meta": { "id": "fallback", "remarks": "Prov", "groupId": "gs", "subId": "s1" },
        "raw": "{not valid json",
        "origin": "user",
    }))
    .unwrap();
    state2.profiles = vec![make_provider(&valid_provider_raw), unbuildable_fallback];
    state2.active_id = Some("c1".into());
    crate::state::seed_app_state(&*platform2, &state2)
        .await
        .unwrap();

    let svc2 = Service::new(platform2.clone() as Arc<dyn Platform>).await;
    svc2.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    assert!(!pending_restart(&svc2).await);

    let Response::State(reply) = svc2
        .dispatch(Command::Mutate {
            intent: Box::new(MutationIntent::UpsertSub {
                subscription: Box::new(edited),
                original: Some(Box::new(make_sub())),
                create_group: None,
            }),
        })
        .await
        .unwrap()
    else {
        panic!("expected State response");
    };
    let after2 = reply.state;
    assert_eq!(after2.active_id.as_deref(), Some("fallback"));
    assert!(pending_restart(&svc2).await);
}

#[tokio::test]
async fn trim_logs_once_uses_shell_state_when_profiles_json_is_corrupt() {
    use crate::platform::Platform;

    let (p, _d) = crate::testutil::TestPlatform::new();
    let mut state = kasumi_core::state::default_app_state();
    state.settings.log_rotate_max_kb = 1;
    let lock = crate::state::StateWriteLock::new();
    let write = lock.lock().await;
    crate::state::write_app_state(&p, &state, &write)
        .await
        .unwrap();
    drop(write);
    crate::fs::write_text(&p, &p.paths().profiles, "{ not valid json")
        .await
        .unwrap();

    let target = kasumi_core::contract::LogTarget::Daemon;
    let path = p.paths().log(target);
    let big = "x".repeat(4096);
    crate::fs::write_text(&p, &path, &big).await.unwrap();

    super::watchers::trim_logs_once(&p).await;

    let after = crate::fs::read_text(&p, &path).await.unwrap();
    assert!(after.len() < big.len(), "log should be trimmed");
}

/// Break the saved document the way a torn write or a newer daemon leaves it.
async fn corrupt_app_state(platform: &dyn Platform) {
    crate::fs::write_text(platform, &platform.paths().app_state, "{ not json")
        .await
        .unwrap();
}

#[tokio::test]
async fn status_reports_an_unreadable_state_beside_process_liveness() {
    let (platform, _d) = RecordingPlatform::new();
    seed_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    corrupt_app_state(&*platform).await;

    let Response::Status(status) = svc.dispatch(Command::Status).await.unwrap() else {
        panic!("expected a status reply");
    };
    // Liveness is process truth and does not depend on the document.
    assert_eq!(status.service.engine, Some(CoreEngine::Xray));
    // The saved selection is not "none": it could not be read, and the code says so
    // instead of leaving a client to guess from a null active id.
    assert!(status.active_id.is_none());
    let error = status.state_error.expect("the read failure is reported");
    assert_eq!(error.code, StateReadErrorCode::NotJson);
    assert!(error.message.contains("app-state.json"), "{error}");
}

#[tokio::test]
async fn stop_still_works_while_the_state_is_unreadable() {
    let (platform, _d) = RecordingPlatform::new();
    seed_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    corrupt_app_state(&*platform).await;

    // Nothing to read is no reason to keep a core running.
    let r = svc.dispatch(Command::Stop).await.unwrap();
    assert!(matches!(r, Response::Ok));
    assert!(!platform.running.load(Ordering::SeqCst));
}

#[tokio::test]
async fn auto_start_retries_a_state_it_could_not_read() {
    let (platform, _d) = RecordingPlatform::new();
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    corrupt_app_state(&*platform).await;

    // The one boot attempt must not be spent on a document unreadable right now.
    {
        let _g = svc.serialize.lock().await;
        svc.maybe_auto_start().await;
    }
    assert!(!svc.auto_started.load(Ordering::SeqCst));
    assert!(
        !platform
            .calls
            .lock()
            .unwrap()
            .iter()
            .any(|c| c.starts_with("start:")),
        "nothing starts from an unreadable document"
    );

    // Readable again: the next trigger starts the saved profile. The corrupt
    // bytes are removed first — a commit never paves over a damaged document.
    platform
        .remove_file(&platform.paths().app_state)
        .await
        .unwrap();
    seed_active(&platform).await;
    {
        let _g = svc.serialize.lock().await;
        svc.maybe_auto_start().await;
    }
    assert!(svc.auto_started.load(Ordering::SeqCst));
    assert!(
        platform
            .calls
            .lock()
            .unwrap()
            .iter()
            .any(|c| c.starts_with("start:"))
    );
}

#[tokio::test]
async fn a_start_failure_on_an_unreadable_document_keeps_its_code() {
    let (platform, _d) = RecordingPlatform::new();
    seed_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    *platform.start_state_error.lock().unwrap() = Some(StateReadError {
        code: StateReadErrorCode::SchemaTooNew,
        message: "app-state.json: newer schema".into(),
    });

    // The platform lost the exclusion/capture policy to a damaged document: the
    // code must reach the client, or it reads as an unknown outcome and never
    // retries.
    let e = svc
        .dispatch(Command::Start { profile_id: None })
        .await
        .unwrap_err();
    assert_eq!(e.code, CommandErrorCode::StateSchemaTooNew);
    assert!(!platform.running.load(Ordering::SeqCst));
}

#[tokio::test]
async fn auto_start_hands_its_attempt_back_when_the_start_cannot_read_the_state() {
    let (platform, _d) = RecordingPlatform::new();
    seed_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    // The boot shell read succeeds (the document on disk is valid), but the
    // start itself hits an unreadable-state failure — the platform seam
    // stands in for the document turning unreadable between the two reads.
    *platform.start_state_error.lock().unwrap() = Some(StateReadError {
        code: StateReadErrorCode::SchemaTooNew,
        message: "app-state.json: newer schema".into(),
    });

    {
        let _g = svc.serialize.lock().await;
        svc.maybe_auto_start().await;
    }
    // A start that failed on the state is not a spent attempt: the claim goes
    // back so a later trigger retries, exactly as a boot-time unreadable
    // document does — but through the start-failure branch, not the read loop.
    assert!(!svc.auto_started.load(Ordering::SeqCst));
    assert!(!platform.running.load(Ordering::SeqCst));

    // The injected failure is consumed: the next trigger starts the profile.
    {
        let _g = svc.serialize.lock().await;
        svc.maybe_auto_start().await;
    }
    assert!(svc.auto_started.load(Ordering::SeqCst));
    assert!(platform.running.load(Ordering::SeqCst));
    assert!(
        platform
            .calls
            .lock()
            .unwrap()
            .iter()
            .any(|c| c.starts_with("start:"))
    );
}

#[tokio::test]
async fn the_connectivity_check_pauses_while_the_state_is_unreadable() {
    let (platform, _d) = RecordingPlatform::new();
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    // Absent state: the documented default stands, so a fresh install probes.
    assert!(svc.connectivity_check_enabled().await.unwrap());

    seed_active(&platform).await;
    set_settings(&svc, |s| s.connectivity_check = false).await;
    assert!(!svc.connectivity_check_enabled().await.unwrap());

    corrupt_app_state(&*platform).await;
    // Unknown, not "enabled": a probe is a request through the user's server, so the
    // watchdog skips the tick instead of sending one on a guessed setting.
    assert!(svc.connectivity_check_enabled().await.is_err());
}

#[tokio::test]
async fn the_cached_shell_projection_revalidates_when_the_document_changes() {
    let (platform, _d) = RecordingPlatform::new();
    seed_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;

    // Validation still runs on the first read (the seeded profile is in the
    // document), but the published projection carries no profiles.
    let first = svc.cached_state_shell().await.unwrap().unwrap();
    assert!(first.active_id.is_some());
    assert!(first.profiles.is_empty());
    // An unchanged document serves the same projection.
    let second = svc.cached_state_shell().await.unwrap().unwrap();
    assert_eq!(first.active_id, second.active_id);

    // A changed document is revalidated and its new settings win.
    set_settings(&svc, |s| s.connectivity_check = false).await;
    assert!(!svc.connectivity_check_enabled().await.unwrap());

    // A document that turns corrupt is reported, never served stale.
    corrupt_app_state(&*platform).await;
    assert!(svc.cached_state_shell().await.is_err());
    assert!(svc.current_status().await.unwrap().state_error.is_some());
}

/// Build the judged artifact for the seeded profile after replacing it in the
/// saved state with `port`'s profile. Returns the artifact and the canonical
/// config text the running core was started from before the edit.
async fn judged_artifact_at_port(
    platform: &RecordingPlatform,
    port: u16,
) -> (crate::lifecycle::JudgedArtifact, String) {
    let before = read_text(platform, &platform.paths.xray_config)
        .await
        .unwrap_or_default();
    let mut snapshot = crate::state::try_read_state_snapshot(platform)
        .await
        .unwrap()
        .unwrap();
    let mut changed = crate::testutil::vless_at(port);
    changed.meta_mut().id = snapshot.state.active_id.clone().unwrap();
    snapshot.state.profiles = vec![changed];
    crate::state::seed_app_state(platform, &snapshot.state)
        .await
        .unwrap();
    let committed = crate::state::try_read_state_snapshot(platform)
        .await
        .unwrap()
        .unwrap();
    let artifact = crate::lifecycle::build_judged_artifact(
        platform,
        &committed.state,
        kasumi_core::proxy_group::ActiveTarget::profile(committed.state.active_id.clone().unwrap()),
        committed.revision,
    )
    .await
    .unwrap();
    (artifact, before)
}

#[tokio::test]
async fn judged_install_starts_the_exact_artifact_and_clears_the_record() {
    let (platform, _d) = RecordingPlatform::new();
    seed_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    let (artifact, _before) = judged_artifact_at_port(&platform, 9443).await;
    let expected_hash = artifact.config_hash().unwrap();

    svc.install_judged_artifact(&artifact, false).await.unwrap();

    // The canonical config is byte-for-byte the judged artifact's text, the
    // baseline is that build, and no retry record survives a landed install.
    let text = read_text(&*platform, &platform.paths.xray_config)
        .await
        .unwrap();
    assert_eq!(text, artifact.config_text().unwrap());
    let baseline = svc.running_config.lock().unwrap().clone().unwrap();
    assert_eq!(baseline.config.semantic_hash().unwrap(), expected_hash);
    assert_eq!(baseline.root, artifact.root);
    assert!(
        crate::lifecycle::read_judged_record(&*platform)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        platform.started.lock().unwrap().as_ref().unwrap().ports,
        artifact.config.plan.ports
    );
}

#[tokio::test]
async fn judged_install_aborts_when_the_saved_revision_advances_in_the_gap() {
    let (platform, _d) = RecordingPlatform::new();
    seed_active(&platform).await;
    let svc = Arc::new(Service::new(platform.clone() as Arc<dyn Platform>).await);
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    let (artifact, before) = judged_artifact_at_port(&platform, 9443).await;
    let baseline_hash = svc
        .running_config
        .lock()
        .unwrap()
        .as_ref()
        .unwrap()
        .config
        .semantic_hash()
        .unwrap();
    platform.calls.lock().unwrap().clear();

    // Hold the install at its revision guard, commit a ports edit inside the
    // gap, then let it proceed: it must refuse the stale artifact before any
    // visible side effect.
    let (reached, reached_rx) = tokio::sync::oneshot::channel();
    let (release, release_rx) = tokio::sync::oneshot::channel();
    *svc.judged_pause.lock().unwrap() = Some(super::lifecycle::WatermarkPause {
        revision: artifact.revision,
        reached,
        release: release_rx,
    });
    let task = {
        let svc = Arc::clone(&svc);
        let artifact = artifact.clone();
        tokio::spawn(async move { svc.install_judged_artifact(&artifact, false).await })
    };
    tokio::time::timeout(Duration::from_secs(5), reached_rx)
        .await
        .expect("install reaches the seam")
        .unwrap();
    set_settings(&svc, |s| s.local_socks_port = Some(21080)).await;
    drop(release);
    let err = task.await.unwrap().unwrap_err();
    assert!(
        err.message.contains("unjudged"),
        "stale install must fail closed: {err}"
    );

    let calls = platform.calls.lock().unwrap().clone();
    assert!(
        !calls
            .iter()
            .any(|c| c.starts_with("stop:") || c.starts_with("start:") || c == "clear_os_proxy"),
        "nothing visible may happen after the abort: {calls:?}"
    );
    assert_eq!(
        read_text(&*platform, &platform.paths.xray_config)
            .await
            .unwrap(),
        before
    );
    assert_eq!(
        svc.running_config
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .config
            .semantic_hash()
            .unwrap(),
        baseline_hash
    );
    // The intervening edit is the pending one now (a new verdict's business).
    assert!(pending_restart(&svc).await);
}

#[tokio::test]
async fn a_restart_whose_build_fails_never_tears_down_the_running_core() {
    let (platform, _d) = RecordingPlatform::new();
    seed_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    platform.calls.lock().unwrap().clear();

    // The saved state no longer builds (the active profile is gone).
    let mut unbuildable = crate::state::try_read_state_snapshot(&*platform)
        .await
        .unwrap()
        .unwrap()
        .state;
    unbuildable.profiles.clear();
    crate::state::seed_app_state(&*platform, &unbuildable)
        .await
        .unwrap();

    let err = svc
        .dispatch(Command::Restart { profile_id: None })
        .await
        .unwrap_err();
    assert!(!err.message.is_empty(), "{err}");
    // Wholesale: the build failed before teardown, so the old core and its
    // OS proxy were never touched.
    assert!(
        platform.calls.lock().unwrap().is_empty(),
        "failed build must not clear the OS proxy or stop the core: {:?}",
        platform.calls.lock().unwrap()
    );
    assert!(platform.running.load(Ordering::SeqCst));
}

#[tokio::test]
async fn os_proxy_failure_keeps_the_judged_record_for_recovery_after_a_process_restart() {
    let (platform, _d) = RecordingPlatform::new();
    seed_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    let (artifact, _before) = judged_artifact_at_port(&platform, 9443).await;
    let expected_hash = artifact.config_hash().unwrap();
    platform.fail_os_proxy.store(true, Ordering::SeqCst);

    let err = svc
        .install_judged_artifact(&artifact, false)
        .await
        .unwrap_err();
    assert!(
        err.message.contains("OS proxy"),
        "OS proxy failure must be explicit: {err}"
    );
    // The record survives with exactly the judged revision and hash.
    let record = crate::lifecycle::read_judged_record(&*platform)
        .await
        .unwrap()
        .expect("record kept for retry");
    assert_eq!(record.revision, artifact.revision);
    assert_eq!(record.config_hash, expected_hash);

    // A fresh process over the same dir recovers the recorded artifact —
    // no subscription fetch anywhere in this path.
    platform.fail_os_proxy.store(false, Ordering::SeqCst);
    let restarted = Service::new(platform.clone() as Arc<dyn Platform>).await;
    let outcome = {
        let _g = restarted.serialize.lock().await;
        restarted
            .recover_judged_refresh(super::lifecycle::RecoveryOrigin::Ordinary)
            .await
            .unwrap()
    };
    assert_eq!(outcome, super::lifecycle::JudgedRecovery::Installed);
    assert!(
        crate::lifecycle::read_judged_record(&*platform)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        read_text(&*platform, &platform.paths.xray_config)
            .await
            .unwrap(),
        artifact.config_text().unwrap()
    );
    assert_eq!(
        restarted
            .running_config
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .config
            .semantic_hash()
            .unwrap(),
        expected_hash
    );
}

#[tokio::test]
async fn recovery_fails_closed_when_saved_revision_moved_past_the_record() {
    let (platform, _d) = RecordingPlatform::new();
    seed_active(&platform).await;
    let (artifact, _before) = judged_artifact_at_port(&platform, 9443).await;
    crate::lifecycle::write_judged_record(&*platform, &artifact)
        .await
        .unwrap();

    // A newer save supersedes the recorded artifact: recovery must drop the
    // record, never install the newest saved build under its cover.
    let mut newer = crate::state::try_read_state_snapshot(&*platform)
        .await
        .unwrap()
        .unwrap()
        .state;
    newer.settings.local_socks_port = Some(21081);
    crate::state::seed_app_state(&*platform, &newer)
        .await
        .unwrap();

    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    let outcome = {
        let _g = svc.serialize.lock().await;
        svc.recover_judged_refresh(super::lifecycle::RecoveryOrigin::Ordinary)
            .await
            .unwrap()
    };
    assert_eq!(outcome, super::lifecycle::JudgedRecovery::Stale);
    assert!(
        crate::lifecycle::read_judged_record(&*platform)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        !platform
            .calls
            .lock()
            .unwrap()
            .iter()
            .any(|c| c.starts_with("start:")),
        "stale recovery must not start anything"
    );
}

#[tokio::test]
async fn recovery_fails_closed_when_the_staged_config_was_tampered() {
    let (platform, _d) = RecordingPlatform::new();
    seed_active(&platform).await;
    let (artifact, _before) = judged_artifact_at_port(&platform, 9443).await;
    crate::lifecycle::write_judged_record(&*platform, &artifact)
        .await
        .unwrap();
    // The staged document no longer matches the recorded hash.
    std::fs::write(platform.paths.judged_refresh_staged(), "{}").unwrap();
    // And the recorded hash: with the stage alone tampered, recovery would
    // now reconstruct it exactly from saved state — corrupt both so the
    // fail-closed path is the one under test.
    let mut tampered = crate::lifecycle::read_judged_record(&*platform)
        .await
        .unwrap()
        .unwrap();
    tampered.config_hash = "00".repeat(32);
    std::fs::write(
        platform.paths.judged_refresh_record(),
        serde_json::to_vec(&tampered).unwrap(),
    )
    .unwrap();

    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    let outcome = {
        let _g = svc.serialize.lock().await;
        svc.recover_judged_refresh(super::lifecycle::RecoveryOrigin::Ordinary)
            .await
    };
    assert!(outcome.is_err(), "tampered artifact must fail closed");
    assert!(
        crate::lifecycle::read_judged_record(&*platform)
            .await
            .unwrap()
            .is_some(),
        "the record is kept for diagnosis, never silently dropped"
    );
    assert!(
        !platform
            .calls
            .lock()
            .unwrap()
            .iter()
            .any(|c| c.starts_with("start:")),
        "tampered recovery must not start anything"
    );
}

#[tokio::test]
async fn recovery_of_an_already_running_artifact_only_clears_the_record() {
    let (platform, _d) = RecordingPlatform::new();
    seed_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    let (artifact, _before) = judged_artifact_at_port(&platform, 9443).await;
    svc.install_judged_artifact(&artifact, false).await.unwrap();
    // Simulate a crash between the successful install and clearing its record.
    crate::lifecycle::write_judged_record(&*platform, &artifact)
        .await
        .unwrap();
    platform.calls.lock().unwrap().clear();

    let outcome = {
        let _g = svc.serialize.lock().await;
        svc.recover_judged_refresh(super::lifecycle::RecoveryOrigin::Ordinary)
            .await
            .unwrap()
    };
    assert_eq!(outcome, super::lifecycle::JudgedRecovery::AlreadyRunning);
    assert!(
        !platform
            .calls
            .lock()
            .unwrap()
            .iter()
            .any(|c| c.starts_with("stop:") || c.starts_with("start:")),
        "already running exactly this artifact: no churn"
    );
    assert!(
        crate::lifecycle::read_judged_record(&*platform)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn boot_recovery_failure_blocks_auto_start_and_publishes_the_error() {
    let (platform, _d) = RecordingPlatform::new();
    seed_active(&platform).await;
    let (artifact, _before) = judged_artifact_at_port(&platform, 9443).await;
    crate::lifecycle::write_judged_record(&*platform, &artifact)
        .await
        .unwrap();
    // The staged config no longer matches the record: recovery fails closed.
    std::fs::write(platform.paths.judged_refresh_staged(), "{}").unwrap();
    // And the recorded hash: with the stage alone tampered, recovery would
    // now reconstruct it exactly from saved state — corrupt both so the
    // fail-closed path is the one under test.
    let mut tampered = crate::lifecycle::read_judged_record(&*platform)
        .await
        .unwrap()
        .unwrap();
    tampered.config_hash = "00".repeat(32);
    std::fs::write(
        platform.paths.judged_refresh_record(),
        serde_json::to_vec(&tampered).unwrap(),
    )
    .unwrap();
    platform.calls.lock().unwrap().clear();

    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    {
        let _g = svc.serialize.lock().await;
        svc.recover_then_auto_start().await;
    }
    // No fallback start of the newest saved build, and the claim is spent so
    // a later trigger cannot retry past the failed recovery either.
    assert!(
        !platform
            .calls
            .lock()
            .unwrap()
            .iter()
            .any(|c| c.starts_with("start:")),
        "tampered record must block auto-start: {:?}",
        platform.calls.lock().unwrap()
    );
    assert!(svc.running_config.lock().unwrap().is_none());
    let status = svc.current_status().await.unwrap();
    assert!(
        status
            .service
            .error
            .as_deref()
            .is_some_and(|e| e.contains("recovery failed")),
        "status must surface the recovery error: {:?}",
        status.service.error
    );
    svc.maybe_auto_start().await;
    assert!(
        !platform
            .calls
            .lock()
            .unwrap()
            .iter()
            .any(|c| c.starts_with("start:"))
    );
}

#[tokio::test]
async fn boot_auto_start_proceeds_when_the_record_is_stale() {
    let (platform, _d) = RecordingPlatform::new();
    seed_active(&platform).await;
    let (artifact, _before) = judged_artifact_at_port(&platform, 9443).await;
    crate::lifecycle::write_judged_record(&*platform, &artifact)
        .await
        .unwrap();
    // A newer save supersedes the record: dropping it is the whole policy,
    // and the ordinary boot auto-start applies to the saved state.
    let mut newer = crate::state::try_read_state_snapshot(&*platform)
        .await
        .unwrap()
        .unwrap()
        .state;
    newer.settings.local_socks_port = Some(21081);
    crate::state::seed_app_state(&*platform, &newer)
        .await
        .unwrap();

    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    {
        let _g = svc.serialize.lock().await;
        svc.recover_then_auto_start().await;
    }
    assert!(
        platform
            .calls
            .lock()
            .unwrap()
            .iter()
            .any(|c| c.starts_with("start:")),
        "stale record must not block the boot auto-start"
    );
    assert!(svc.running_config.lock().unwrap().is_some());
}

#[tokio::test]
async fn user_stop_invalidates_the_judged_record_even_when_platform_stop_fails() {
    let (platform, _d) = RecordingPlatform::new();
    seed_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    let (artifact, _before) = judged_artifact_at_port(&platform, 9443).await;
    platform.fail_os_proxy.store(true, Ordering::SeqCst);
    svc.install_judged_artifact(&artifact, false)
        .await
        .unwrap_err();
    assert!(
        crate::lifecycle::read_judged_record(&*platform)
            .await
            .unwrap()
            .is_some(),
        "failed install keeps the record"
    );

    // The user stops — and the platform stop itself fails. The record is
    // still invalidated first, so a reboot cannot resurrect the core.
    platform.fail_stop.store(true, Ordering::SeqCst);
    assert!(svc.dispatch(Command::Stop).await.is_err());
    assert!(
        crate::lifecycle::read_judged_record(&*platform)
            .await
            .unwrap()
            .is_none(),
        "user stop must clear the judged record before any platform stop"
    );

    // A fresh process over the same dir finds nothing to recover.
    platform.fail_stop.store(false, Ordering::SeqCst);
    platform.fail_os_proxy.store(false, Ordering::SeqCst);
    let restarted = Service::new(platform.clone() as Arc<dyn Platform>).await;
    let outcome = {
        let _g = restarted.serialize.lock().await;
        restarted
            .recover_judged_refresh(super::lifecycle::RecoveryOrigin::Ordinary)
            .await
            .unwrap()
    };
    assert_eq!(outcome, super::lifecycle::JudgedRecovery::Nothing);
}

#[tokio::test]
async fn manual_start_supersedes_a_recorded_judged_artifact() {
    let (platform, _d) = RecordingPlatform::new();
    seed_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    let (artifact, _before) = judged_artifact_at_port(&platform, 9443).await;
    platform.fail_os_proxy.store(true, Ordering::SeqCst);
    svc.install_judged_artifact(&artifact, false)
        .await
        .unwrap_err();
    assert!(
        crate::lifecycle::read_judged_record(&*platform)
            .await
            .unwrap()
            .is_some()
    );

    // An explicit user start builds from saved state now and replaces the
    // recorded artifact outright.
    platform.fail_os_proxy.store(false, Ordering::SeqCst);
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    assert!(
        crate::lifecycle::read_judged_record(&*platform)
            .await
            .unwrap()
            .is_none(),
        "manual start must clear the superseded judged record"
    );
}

#[tokio::test]
async fn auto_start_claim_is_spent_when_a_data_path_is_already_up() {
    let (platform, _d) = RecordingPlatform::new();
    seed_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();

    // A boot-start attempt while something already runs consumes the claim…
    svc.maybe_auto_start().await;
    svc.dispatch(Command::Stop).await.unwrap();
    platform.calls.lock().unwrap().clear();
    // …so a later stop cannot make a deferred auto-start fire.
    svc.maybe_auto_start().await;
    assert!(
        !platform
            .calls
            .lock()
            .unwrap()
            .iter()
            .any(|c| c.starts_with("start:")),
        "no deferred auto-start after stop: {:?}",
        platform.calls.lock().unwrap()
    );
    assert!(!platform.running.load(Ordering::SeqCst));
}

#[tokio::test]
async fn an_edit_after_the_final_revision_check_never_starts_unjudged() {
    let (platform, _d) = RecordingPlatform::new();
    seed_active(&platform).await;
    let svc = Arc::new(Service::new(platform.clone() as Arc<dyn Platform>).await);
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    // The judged snapshot carries an app-filter entry; the post-check edit
    // below replaces it and the ports. Both must stay out of the start.
    set_settings(&svc, |s| {
        s.app_filter.insert(
            "com.example:1000".into(),
            kasumi_core::state::AppFilterMode::Bypass,
        );
    })
    .await;
    let (artifact, _before) = judged_artifact_at_port(&platform, 9443).await;
    let expected_hash = artifact.config_hash().unwrap();
    assert_eq!(
        artifact
            .config
            .plan
            .policy
            .as_ref()
            .unwrap()
            .app_filter
            .len(),
        1,
        "the judged artifact carries the snapshot's launch policy"
    );

    // Hold the install right after its final revision recheck (the
    // linearization point), then commit a ports + app-filter edit.
    let (reached, reached_rx) = tokio::sync::oneshot::channel();
    let (release, release_rx) = tokio::sync::oneshot::channel();
    *svc.judged_pause_after_check.lock().unwrap() = Some(super::lifecycle::WatermarkPause {
        revision: artifact.revision,
        reached,
        release: release_rx,
    });
    let task = {
        let svc = Arc::clone(&svc);
        let artifact = artifact.clone();
        tokio::spawn(async move { svc.install_judged_artifact(&artifact, false).await })
    };
    tokio::time::timeout(Duration::from_secs(5), reached_rx)
        .await
        .expect("install reaches the post-check seam")
        .unwrap();
    set_settings(&svc, |s| {
        s.local_socks_port = Some(21082);
        s.app_filter.clear();
        s.app_filter.insert(
            "org.other:2000".into(),
            kasumi_core::state::AppFilterMode::ForceProxy,
        );
    })
    .await;
    drop(release);

    // The judged artifact installs exactly; the later edit is not started
    // with it and stays pending for its own verdict.
    task.await.unwrap().unwrap();
    assert_eq!(
        read_text(&*platform, &platform.paths.xray_config)
            .await
            .unwrap(),
        artifact.config_text().unwrap()
    );
    assert_eq!(
        svc.running_config
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .config
            .semantic_hash()
            .unwrap(),
        expected_hash
    );
    assert!(pending_restart(&svc).await);
    // The platform started from the judged plan — launch policy included:
    // the post-check app-filter edit is nowhere in the started plan.
    let started = platform.started.lock().unwrap().clone().unwrap();
    assert_eq!(started.policy, artifact.config.plan.policy);
    assert!(
        started
            .policy
            .unwrap()
            .app_filter
            .contains_key("com.example:1000")
    );
}

#[tokio::test]
async fn a_failed_stop_leaves_the_canonical_config_at_the_running_build() {
    let (platform, _d) = RecordingPlatform::new();
    seed_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    let (artifact, before) = judged_artifact_at_port(&platform, 9443).await;
    assert_ne!(artifact.config_text().unwrap(), before);

    // The replacement builds fine, but stopping the old core fails: the
    // canonical file must still hold the running (old) build, byte for byte.
    platform.fail_stop.store(true, Ordering::SeqCst);
    assert!(
        svc.dispatch(Command::Restart { profile_id: None })
            .await
            .is_err()
    );
    assert_eq!(
        read_text(&*platform, &platform.paths.xray_config)
            .await
            .unwrap(),
        before,
        "canonical config must not advance past a still-running old core"
    );
    assert!(platform.running.load(Ordering::SeqCst));
}

#[tokio::test]
async fn a_canonical_write_failure_finalizes_stopped_and_resume_recovers_the_judged() {
    let (platform, _d) = RecordingPlatform::new();
    seed_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    let (artifact, _before) = judged_artifact_at_port(&platform, 9443).await;

    // The canonical path becomes a directory: the write after teardown fails.
    let cfg_path = platform.paths.xray_config.clone();
    std::fs::remove_file(&cfg_path).unwrap();
    std::fs::create_dir(&cfg_path).unwrap();
    platform.calls.lock().unwrap().clear();

    let err = svc
        .install_judged_artifact(&artifact, false)
        .await
        .unwrap_err();
    assert!(
        err.message.contains("writing the core config failed"),
        "{err}"
    );
    // Terminal platform state: the failed attempt finalized a plain stop, so
    // no Connecting record survives for a later watcher to misread.
    assert!(
        platform
            .calls
            .lock()
            .unwrap()
            .iter()
            .any(|c| c == "stop:keep=false"),
        "canonical failure must finalize stopped: {:?}",
        platform.calls.lock().unwrap()
    );
    // The judged record survived for recovery.
    let record = crate::lifecycle::read_judged_record(&*platform)
        .await
        .unwrap()
        .expect("record kept after canonical failure");
    assert_eq!(record.config_hash, artifact.config_hash().unwrap());

    // Resume path: recover-first installs the judged artifact — never a bare
    // Restart(None) onto the newest saved build.
    std::fs::remove_dir(&cfg_path).unwrap();
    let restarted = Service::new(platform.clone() as Arc<dyn Platform>).await;
    platform.calls.lock().unwrap().clear();
    let handled = {
        let _g = restarted.serialize.lock().await;
        restarted.restart_if_up_locked(false).await
    };
    assert!(handled);
    let starts: Vec<String> = platform
        .calls
        .lock()
        .unwrap()
        .iter()
        .filter(|c| c.starts_with("start:"))
        .cloned()
        .collect();
    assert_eq!(
        starts.len(),
        1,
        "exactly the judged install starts: {starts:?}"
    );
    assert_eq!(
        platform.started.lock().unwrap().as_ref().unwrap().ports,
        artifact.config.plan.ports
    );
}

#[tokio::test]
async fn watcher_first_with_a_tampered_record_never_starts_anything() {
    let (platform, _d) = RecordingPlatform::new();
    seed_active(&platform).await;
    let (artifact, _before) = judged_artifact_at_port(&platform, 9443).await;
    crate::lifecycle::write_judged_record(&*platform, &artifact)
        .await
        .unwrap();
    std::fs::write(platform.paths.judged_refresh_staged(), "{}").unwrap();
    // And the recorded hash: with the stage alone tampered, recovery would
    // now reconstruct it exactly from saved state — corrupt both so the
    // fail-closed path is the one under test.
    let mut tampered = crate::lifecycle::read_judged_record(&*platform)
        .await
        .unwrap()
        .unwrap();
    tampered.config_hash = "00".repeat(32);
    std::fs::write(
        platform.paths.judged_refresh_record(),
        serde_json::to_vec(&tampered).unwrap(),
    )
    .unwrap();
    platform.calls.lock().unwrap().clear();

    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    // A network/resume watcher winning the serializer before the boot task:
    // recover-first inside the watcher path fails closed.
    let handled = {
        let _g = svc.serialize.lock().await;
        svc.restart_if_up_locked(false).await
    };
    assert!(handled);
    {
        let _g = svc.serialize.lock().await;
        svc.recover_then_auto_start().await;
    }
    assert!(
        !platform
            .calls
            .lock()
            .unwrap()
            .iter()
            .any(|c| c.starts_with("start:")),
        "tampered record must never be bypassed by watcher or auto-start: {:?}",
        platform.calls.lock().unwrap()
    );
    assert!(svc.running_config.lock().unwrap().is_none());
}

#[tokio::test]
async fn stop_reports_a_surviving_judged_record_instead_of_clean_success() {
    let (platform, _d) = RecordingPlatform::new();
    seed_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    // Obstruct record removal: a non-empty directory at the record path.
    let record_path = platform.paths.judged_refresh_record();
    std::fs::create_dir(&record_path).unwrap();
    std::fs::write(record_path.join("blocker"), b"x").unwrap();

    let err = svc.dispatch(Command::Stop).await.unwrap_err();
    assert!(
        err.message
            .contains("removing the judged refresh record failed"),
        "{err}"
    );
    // The stop itself still happened…
    assert!(!platform.running.load(Ordering::SeqCst));
    // …but status carries the resurrection risk until invalidation succeeds.
    let status = svc.current_status().await.unwrap();
    assert!(
        status
            .service
            .error
            .as_deref()
            .is_some_and(|e| e.contains("resurrect")),
        "{:?}",
        status.service.error
    );
    // Clearing the obstruction and stopping again settles it.
    std::fs::remove_dir_all(&record_path).unwrap();
    svc.dispatch(Command::Stop).await.unwrap();
    let status = svc.current_status().await.unwrap();
    assert!(
        status.service.error.is_none(),
        "deliberate stop after successful invalidation clears it: {:?}",
        status.service.error
    );
}

#[tokio::test]
async fn recovery_error_combines_with_platform_error_and_stop_clears_its_part() {
    let (platform, _d) = RecordingPlatform::new();
    seed_active(&platform).await;
    let (artifact, _before) = judged_artifact_at_port(&platform, 9443).await;
    crate::lifecycle::write_judged_record(&*platform, &artifact)
        .await
        .unwrap();
    std::fs::write(platform.paths.judged_refresh_staged(), "{}").unwrap();
    // And the recorded hash: with the stage alone tampered, recovery would
    // now reconstruct it exactly from saved state — corrupt both so the
    // fail-closed path is the one under test.
    let mut tampered = crate::lifecycle::read_judged_record(&*platform)
        .await
        .unwrap()
        .unwrap();
    tampered.config_hash = "00".repeat(32);
    std::fs::write(
        platform.paths.judged_refresh_record(),
        serde_json::to_vec(&tampered).unwrap(),
    )
    .unwrap();

    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    {
        let _g = svc.serialize.lock().await;
        svc.recover_then_auto_start().await;
    }
    let status = svc.current_status().await.unwrap();
    let combined = status.service.error.clone().unwrap_or_default();
    assert!(combined.contains("recovery failed"), "{combined}");
    // A platform error does not swallow the recovery error (nor vice versa).
    *platform.state_error.lock().unwrap() = Some("core died".into());
    let status = svc.current_status().await.unwrap();
    let combined = status.service.error.clone().unwrap_or_default();
    assert!(combined.contains("core died"), "{combined}");
    assert!(combined.contains("recovery failed"), "{combined}");

    // A deliberate Stop with successful invalidation clears the recovery part.
    svc.dispatch(Command::Stop).await.unwrap();
    let status = svc.current_status().await.unwrap();
    let combined = status.service.error.clone().unwrap_or_default();
    assert!(combined.contains("core died"), "{combined}");
    assert!(!combined.contains("recovery failed"), "{combined}");
}

#[tokio::test]
async fn a_failed_subscription_dispatch_still_emits_completion_status() {
    let (platform, _d) = RecordingPlatform::new();
    let mut state = default_app_state();
    state.subscriptions = vec![kasumi_core::state::Subscription {
        id: "s1".into(),
        url: "http://127.0.0.1:1/s".into(),
        ..Default::default()
    }];
    crate::state::seed_app_state(&*platform, &state)
        .await
        .unwrap();
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    let mut rx = svc.subscribe();

    // The saved state becomes unreadable: the manual refresh fails.
    let app_state = platform.paths.app_state.clone();
    std::fs::remove_file(&app_state).unwrap();
    std::fs::create_dir(&app_state).unwrap();

    let err = svc
        .dispatch(Command::ApplySubscription {
            sub_id: "s1".into(),
        })
        .await
        .unwrap_err();
    assert!(!err.message.is_empty(), "{err}");
    // Subscribers learn of the completion immediately, not on the 1 Hz tick.
    let frame = tokio::time::timeout(Duration::from_secs(2), rx.recv())
        .await
        .expect("status frame emitted on the error path")
        .unwrap();
    assert!(matches!(frame, PushFrame::Status { .. }));
}

#[tokio::test]
async fn a_cleanup_failure_after_install_still_settles_and_reports_separately() {
    let (platform, _d) = RecordingPlatform::new();
    seed_active(&platform).await;
    let svc = Arc::new(Service::new(platform.clone() as Arc<dyn Platform>).await);
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    let (artifact, _before) = judged_artifact_at_port(&platform, 9443).await;
    let expected_hash = artifact.config_hash().unwrap();

    // Hold the install after its final revision recheck; inside that pause,
    // commit a ports edit AND obstruct removal of the judged record.
    let (reached, reached_rx) = tokio::sync::oneshot::channel();
    let (release, release_rx) = tokio::sync::oneshot::channel();
    *svc.judged_pause_after_check.lock().unwrap() = Some(super::lifecycle::WatermarkPause {
        revision: artifact.revision,
        reached,
        release: release_rx,
    });
    let task = {
        let svc = Arc::clone(&svc);
        let artifact = artifact.clone();
        tokio::spawn(async move { svc.install_judged_artifact(&artifact, false).await })
    };
    tokio::time::timeout(Duration::from_secs(5), reached_rx)
        .await
        .expect("install reaches the post-check seam")
        .unwrap();
    set_settings(&svc, |s| s.local_socks_port = Some(21083)).await;
    let record_path = platform.paths.judged_refresh_record();
    std::fs::remove_file(&record_path).unwrap();
    std::fs::create_dir(&record_path).unwrap();
    std::fs::write(record_path.join("blocker"), b"x").unwrap();
    drop(release);

    let err = task.await.unwrap().unwrap_err();
    assert!(
        err.message
            .contains("removing the judged refresh record failed"),
        "cleanup error is reported as itself, not as a failed start: {err}"
    );
    // The judged build DID start…
    assert_eq!(
        svc.running_config
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .config
            .semantic_hash()
            .unwrap(),
        expected_hash
    );
    assert_eq!(
        platform.started.lock().unwrap().as_ref().unwrap().ports,
        artifact.config.plan.ports
    );
    // …and settle still ran: the gap edit is pending, not lost.
    assert!(pending_restart(&svc).await);
}

#[tokio::test]
async fn a_failed_start_invalidation_survives_the_successful_start() {
    let (platform, _d) = RecordingPlatform::new();
    seed_active(&platform).await;
    // Obstruct judged-record removal before any start.
    let record_path = platform.paths.judged_refresh_record();
    std::fs::create_dir(&record_path).unwrap();
    std::fs::write(record_path.join("blocker"), b"x").unwrap();

    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    assert!(
        platform.running.load(Ordering::SeqCst),
        "the manual start proceeded"
    );
    // The invalidation warning was not erased by publishing the baseline.
    let status = svc.current_status().await.unwrap();
    assert!(
        status
            .service
            .error
            .as_deref()
            .is_some_and(|e| e.contains("resurrect")),
        "surviving obstructed record stays visible: {:?}",
        status.service.error
    );

    std::fs::remove_dir_all(&record_path).unwrap();
    svc.dispatch(Command::Stop).await.unwrap();
    let status = svc.current_status().await.unwrap();
    assert!(status.service.error.is_none(), "{:?}", status.service.error);
}

#[tokio::test]
async fn recovery_context_survives_the_connectivity_refinement() {
    let (platform, _d) = RecordingPlatform::new();
    seed_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    // A live-but-dead proxy: the explicit probe stores an Unreachable verdict
    // for the active profile. The probe target is a listener this test owns
    // on an ephemeral port that accepts and immediately drops connections —
    // no dependence on whatever else may listen on the host.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    platform
        .core_socks
        .store(listener.local_addr().unwrap().port(), Ordering::SeqCst);
    tokio::spawn(async move { while let Ok((_conn, _)) = listener.accept().await {} });
    let (_verdict, _changed) = svc.probe_and_store(ProbeOrigin::Explicit).await;
    *svc.judged_recovery_error.lock().unwrap() =
        Some("judged refresh recovery failed: staged hash mismatch".into());

    let status = svc.current_status().await.unwrap();
    let error = status.service.error.clone().unwrap_or_default();
    assert_eq!(status.service.state, RunState::NoInternet, "{error}");
    assert!(
        error.contains("recovery failed"),
        "context kept after refinement: {error}"
    );
}

#[tokio::test]
async fn an_unreadable_judged_record_blocks_auto_start() {
    let (platform, _d) = RecordingPlatform::new();
    seed_active(&platform).await;
    // A directory where the record file belongs: reading it errors.
    let record_path = platform.paths.judged_refresh_record();
    std::fs::create_dir(&record_path).unwrap();
    platform.calls.lock().unwrap().clear();

    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.maybe_auto_start().await;
    assert!(
        !platform
            .calls
            .lock()
            .unwrap()
            .iter()
            .any(|c| c.starts_with("start:")),
        "read error must not fall back to the newest saved build: {:?}",
        platform.calls.lock().unwrap()
    );
    let status = svc.current_status().await.unwrap();
    assert!(
        status
            .service
            .error
            .as_deref()
            .is_some_and(|e| e.contains("judged refresh")),
        "{:?}",
        status.service.error
    );
}

#[tokio::test]
async fn an_already_running_recovery_does_not_suppress_the_resume_repin() {
    let (platform, _d) = RecordingPlatform::new();
    seed_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    let (artifact, _before) = judged_artifact_at_port(&platform, 9443).await;
    svc.install_judged_artifact(&artifact, false).await.unwrap();
    // Crash-before-clear simulation: the record is back, the artifact runs.
    crate::lifecycle::write_judged_record(&*platform, &artifact)
        .await
        .unwrap();
    platform.calls.lock().unwrap().clear();

    let handled = {
        let _g = svc.serialize.lock().await;
        svc.restart_if_up_locked(true).await
    };
    assert!(handled);
    // Cleanup-only recovery fell through to the ordinary resume re-pin.
    let starts: Vec<String> = platform
        .calls
        .lock()
        .unwrap()
        .iter()
        .filter(|c| c.starts_with("start:"))
        .cloned()
        .collect();
    assert_eq!(starts.len(), 1, "resume re-pin still happens: {starts:?}");
}

#[tokio::test]
async fn recovery_reconstructs_a_missing_stage_only_on_exact_match() {
    let (platform, _d) = RecordingPlatform::new();
    seed_active(&platform).await;
    let (artifact, _before) = judged_artifact_at_port(&platform, 9443).await;
    crate::lifecycle::write_judged_record(&*platform, &artifact)
        .await
        .unwrap();
    // Record-first/stage-second failure shape: record durable, stage gone.
    std::fs::remove_file(platform.paths.judged_refresh_staged()).unwrap();

    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    let outcome = {
        let _g = svc.serialize.lock().await;
        svc.recover_judged_refresh(super::lifecycle::RecoveryOrigin::Ordinary)
            .await
            .unwrap()
    };
    assert_eq!(outcome, super::lifecycle::JudgedRecovery::Installed);
    assert_eq!(
        read_text(&*platform, &platform.paths.xray_config)
            .await
            .unwrap(),
        artifact.config_text().unwrap(),
        "reconstructed exactly the recorded artifact"
    );
}

#[tokio::test]
async fn recovery_reconstruction_fails_closed_on_hash_mismatch() {
    let (platform, _d) = RecordingPlatform::new();
    seed_active(&platform).await;
    let (artifact, _before) = judged_artifact_at_port(&platform, 9443).await;
    crate::lifecycle::write_judged_record(&*platform, &artifact)
        .await
        .unwrap();
    std::fs::remove_file(platform.paths.judged_refresh_staged()).unwrap();
    // Tamper the recorded hash: the saved state at the recorded revision no
    // longer rebuilds to it.
    let mut record = crate::lifecycle::read_judged_record(&*platform)
        .await
        .unwrap()
        .unwrap();
    record.config_hash = "00".repeat(32);
    std::fs::write(
        platform.paths.judged_refresh_record(),
        serde_json::to_vec(&record).unwrap(),
    )
    .unwrap();
    platform.calls.lock().unwrap().clear();

    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    let outcome = {
        let _g = svc.serialize.lock().await;
        svc.recover_judged_refresh(super::lifecycle::RecoveryOrigin::Ordinary)
            .await
    };
    assert!(
        outcome.is_err(),
        "mismatched reconstruction must fail closed"
    );
    assert!(
        !platform
            .calls
            .lock()
            .unwrap()
            .iter()
            .any(|c| c.starts_with("start:")),
        "nothing starts on a reconstruction mismatch"
    );
}

#[tokio::test]
async fn process_restart_recovery_of_a_deferred_record_starts_nothing() {
    let (platform, _d) = RecordingPlatform::new();
    seed_active(&platform).await;
    let (artifact, _before) = judged_artifact_at_port(&platform, 9443).await;
    crate::lifecycle::persist_judged_candidate(&*platform, &artifact, true)
        .await
        .unwrap();
    platform.calls.lock().unwrap().clear();

    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    let outcome = {
        let _g = svc.serialize.lock().await;
        svc.recover_judged_refresh(super::lifecycle::RecoveryOrigin::Ordinary)
            .await
            .unwrap()
    };
    assert_eq!(outcome, super::lifecycle::JudgedRecovery::Deferred);
    {
        let _g = svc.serialize.lock().await;
        svc.recover_then_auto_start().await;
    }
    assert!(
        !platform
            .calls
            .lock()
            .unwrap()
            .iter()
            .any(|c| c.starts_with("start:")),
        "deferred recovery must not start anything: {:?}",
        platform.calls.lock().unwrap()
    );
    let record = crate::lifecycle::read_judged_record(&*platform)
        .await
        .unwrap()
        .expect("deferred record retained across recovery");
    assert!(record.deferred_ports);
    assert_eq!(record.config_hash, artifact.config_hash().unwrap());
}

#[tokio::test]
async fn explicit_start_runs_the_deferred_config_and_clears_the_record() {
    let (platform, _d) = RecordingPlatform::new();
    seed_active(&platform).await;
    let (artifact, _before) = judged_artifact_at_port(&platform, 9443).await;
    crate::lifecycle::persist_judged_candidate(&*platform, &artifact, true)
        .await
        .unwrap();

    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    assert_eq!(
        platform.started.lock().unwrap().as_ref().unwrap().ports,
        artifact.config.plan.ports,
        "explicit Start is the authorization: the deferred config runs"
    );
    assert!(
        crate::lifecycle::read_judged_record(&*platform)
            .await
            .unwrap()
            .is_none(),
        "manual start supersedes and clears the deferred record"
    );
}

#[tokio::test]
async fn stop_suppresses_a_deferred_record_without_resurrection() {
    let (platform, _d) = RecordingPlatform::new();
    seed_active(&platform).await;
    let (artifact, _before) = judged_artifact_at_port(&platform, 9443).await;
    crate::lifecycle::persist_judged_candidate(&*platform, &artifact, true)
        .await
        .unwrap();

    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.dispatch(Command::Stop).await.unwrap();
    assert!(
        crate::lifecycle::read_judged_record(&*platform)
            .await
            .unwrap()
            .is_none(),
        "deliberate Stop suppresses the deferred record"
    );
    let restarted = Service::new(platform.clone() as Arc<dyn Platform>).await;
    let outcome = {
        let _g = restarted.serialize.lock().await;
        restarted
            .recover_judged_refresh(super::lifecycle::RecoveryOrigin::Ordinary)
            .await
            .unwrap()
    };
    assert_eq!(outcome, super::lifecycle::JudgedRecovery::Nothing);
}

#[tokio::test]
async fn a_resume_repin_authorizes_a_deferred_record() {
    let (platform, _d) = RecordingPlatform::new();
    seed_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    let (artifact, _before) = judged_artifact_at_port(&platform, 9443).await;
    crate::lifecycle::persist_judged_candidate(&*platform, &artifact, true)
        .await
        .unwrap();
    platform.calls.lock().unwrap().clear();

    // Variant (a): the resume re-pin's Restart(None) counts as an explicit
    // safety authorization — it rebuilds from saved state (the deferred
    // config) and its Start arm clears the record.
    let handled = {
        let _g = svc.serialize.lock().await;
        svc.restart_if_up_locked(true).await
    };
    assert!(handled);
    let starts: Vec<String> = platform
        .calls
        .lock()
        .unwrap()
        .iter()
        .filter(|c| c.starts_with("start:"))
        .cloned()
        .collect();
    assert_eq!(starts.len(), 1, "re-pin starts exactly once: {starts:?}");
    assert_eq!(
        platform.started.lock().unwrap().as_ref().unwrap().ports,
        artifact.config.plan.ports
    );
    assert!(
        crate::lifecycle::read_judged_record(&*platform)
            .await
            .unwrap()
            .is_none(),
        "the authorizing re-pin superseded the deferred record"
    );
}

#[tokio::test]
async fn a_deferred_record_survives_an_unrelated_revision_advance() {
    let (platform, _d) = RecordingPlatform::new();
    seed_active(&platform).await;
    let (artifact, _before) = judged_artifact_at_port(&platform, 9443).await;
    crate::lifecycle::persist_judged_candidate(&*platform, &artifact, true)
        .await
        .unwrap();

    // An unrelated settings edit advances the saved revision past the
    // record: stale cleanup must not delete the deferral.
    let mut newer = crate::state::try_read_state_snapshot(&*platform)
        .await
        .unwrap()
        .unwrap()
        .state;
    newer.settings.local_socks_port = Some(21081);
    crate::state::seed_app_state(&*platform, &newer)
        .await
        .unwrap();
    platform.calls.lock().unwrap().clear();

    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    let outcome = {
        let _g = svc.serialize.lock().await;
        svc.recover_judged_refresh(super::lifecycle::RecoveryOrigin::Ordinary)
            .await
            .unwrap()
    };
    assert_eq!(outcome, super::lifecycle::JudgedRecovery::Deferred);
    {
        let _g = svc.serialize.lock().await;
        svc.recover_then_auto_start().await;
    }
    assert!(
        !platform
            .calls
            .lock()
            .unwrap()
            .iter()
            .any(|c| c.starts_with("start:")),
        "boot must not start the deferred ports after an unrelated edit: {:?}",
        platform.calls.lock().unwrap()
    );
    let record = crate::lifecycle::read_judged_record(&*platform)
        .await
        .unwrap()
        .expect("deferred record retained across the revision advance");
    assert!(record.deferred_ports);
    assert_eq!(record.config_hash, artifact.config_hash().unwrap());
}

#[tokio::test]
async fn an_uplink_repin_does_not_authorize_a_deferred_record() {
    let (platform, _d) = RecordingPlatform::new();
    seed_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    let running_ports = platform.started.lock().unwrap().as_ref().unwrap().ports;
    let (artifact, _before) = judged_artifact_at_port(&platform, 9443).await;
    crate::lifecycle::persist_judged_candidate(&*platform, &artifact, true)
        .await
        .unwrap();
    platform.calls.lock().unwrap().clear();

    // An ordinary uplink change (authorize_deferred=false) must neither
    // re-pin onto the unstarted ports nor clear the deferred record.
    let handled = {
        let _g = svc.serialize.lock().await;
        svc.restart_if_up_locked(false).await
    };
    assert!(handled);
    assert!(
        !platform
            .calls
            .lock()
            .unwrap()
            .iter()
            .any(|c| c.starts_with("start:")),
        "uplink re-pin must not start the deferred config: {:?}",
        platform.calls.lock().unwrap()
    );
    assert_eq!(
        platform.started.lock().unwrap().as_ref().unwrap().ports,
        running_ports,
        "the authorized running build is untouched"
    );
    assert!(
        platform.running.load(Ordering::SeqCst),
        "the core is still running after the uplink event"
    );
    assert!(
        !platform
            .calls
            .lock()
            .unwrap()
            .iter()
            .any(|c| c.starts_with("stop")),
        "the uplink event issued no stop: {:?}",
        platform.calls.lock().unwrap()
    );
    let record = crate::lifecycle::read_judged_record(&*platform)
        .await
        .unwrap()
        .expect("deferred record retained after the uplink change");
    assert!(record.deferred_ports);
}

#[tokio::test]
async fn an_uplink_retry_respects_auto_start_off_for_a_stopped_core() {
    let (platform, _d) = RecordingPlatform::new();
    seed_active(&platform).await;
    // autoStart off, saved at the revision the artifact will be built at.
    let mut off = crate::state::try_read_state_snapshot(&*platform)
        .await
        .unwrap()
        .unwrap()
        .state;
    off.settings.auto_start = false;
    crate::state::seed_app_state(&*platform, &off)
        .await
        .unwrap();
    let (artifact, _before) = judged_artifact_at_port(&platform, 9443).await;
    crate::lifecycle::write_judged_record(&*platform, &artifact)
        .await
        .unwrap();
    platform.calls.lock().unwrap().clear();

    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    let handled = {
        let _g = svc.serialize.lock().await;
        svc.restart_if_up_locked(false).await
    };
    assert!(!handled, "falls through to the auto-start policy check");
    assert!(
        !platform
            .calls
            .lock()
            .unwrap()
            .iter()
            .any(|c| c.starts_with("start:")),
        "uplink retry must not launch a stopped core when autoStart is off: {:?}",
        platform.calls.lock().unwrap()
    );
    assert!(
        crate::lifecycle::read_judged_record(&*platform)
            .await
            .unwrap()
            .is_some(),
        "the retry record is preserved when startup is disabled"
    );
}

fn auto_group_state(engine: CoreEngine) -> kasumi_core::state::AppState {
    let mut state = group_active_state();
    let group = &mut state.proxy_groups[0];
    group.engine = engine;
    group.mode = kasumi_core::proxy_group::ProxyGroupMode::AutoLatency;
    group.selected_member_key = None;
    group.probe_url = Some("https://www.gstatic.com/generate_204".into());
    group.probe_interval_secs = Some(120);
    state
}

fn kill_control_fakes(platform: &RecordingPlatform) {
    for handle in platform.control_handles.lock().unwrap().drain(..) {
        handle.abort();
    }
}

#[tokio::test]
async fn singbox_auto_group_reports_the_core_choice_and_member_health() {
    let (platform, _d) = RecordingPlatform::new();
    crate::state::seed_app_state(&*platform, &auto_group_state(CoreEngine::SingBox))
        .await
        .unwrap();
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();

    // Before any collection the Auto group has no desire and no known
    // effective member; its verdicts are unknown and stale.
    let group = runtime_group(&svc, "pg1").await;
    assert_eq!(
        group.mode,
        kasumi_core::proxy_group::ProxyGroupMode::AutoLatency
    );
    assert_eq!(group.desired_member_key, None);
    assert_eq!(group.effective_member_key, None);
    assert!(!group.effective_known);
    assert!(group.stale);
    assert_eq!(group.members.len(), 2);
    assert!(group.members.iter().all(|m| m.alive.is_none() && m.stale));

    let tag_a = running_group_tag(&svc, "pg1", "ka");
    let tag_b = running_group_tag(&svc, "pg1", "kb");
    let group_tag = svc.running_config.lock().unwrap().clone().unwrap().groups[0]
        .config_tag
        .clone();
    {
        let clash = platform.clash_state().expect("sing-box fake");
        let mut st = clash.lock().unwrap();
        st.histories.insert(tag_a.clone(), vec![0]);
        st.histories.insert(tag_b.clone(), vec![120]);
        st.current.insert(group_tag.clone(), tag_b.clone());
    }
    assert!(
        svc.poll_group_health().await,
        "the first collection publishes new verdicts"
    );
    let group = runtime_group(&svc, "pg1").await;
    assert_eq!(
        group.effective_member_key.as_deref(),
        Some("kb"),
        "the core's own urltest choice is the effective member"
    );
    assert!(group.effective_known);
    assert!(!group.stale);
    let ka = group.members.iter().find(|m| m.member_key == "ka").unwrap();
    let kb = group.members.iter().find(|m| m.member_key == "kb").unwrap();
    assert_eq!(ka.alive, Some(false));
    assert_eq!(ka.delay_ms, None);
    assert_eq!(kb.alive, Some(true));
    assert_eq!(kb.delay_ms, Some(120));
    // A group verdict is never attributed to a saved profile: the run's
    // latency stays the connectivity probe's, and no profile is named.
    let status = svc.current_status().await.unwrap();
    assert_eq!(status.running_id, None);

    // The core moves its choice; the next collection follows it.
    {
        let clash = platform.clash_state().unwrap();
        let mut st = clash.lock().unwrap();
        st.histories.insert(tag_a.clone(), vec![55]);
        st.current.insert(group_tag, tag_a);
    }
    assert!(svc.poll_group_health().await);
    let group = runtime_group(&svc, "pg1").await;
    assert_eq!(group.effective_member_key.as_deref(), Some("ka"));
    assert!(
        !svc.poll_group_health().await,
        "an identical repeat collection publishes nothing"
    );
}

#[tokio::test]
async fn xray_auto_group_effective_member_comes_from_observatory_verdicts() {
    let (platform, _d) = RecordingPlatform::new();
    crate::state::seed_app_state(&*platform, &auto_group_state(CoreEngine::Xray))
        .await
        .unwrap();
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    assert!(
        svc.running_config
            .lock()
            .unwrap()
            .clone()
            .unwrap()
            .control
            .is_some(),
        "an Auto-only launch materializes a control endpoint for polling"
    );

    let tag_a = running_group_tag(&svc, "pg1", "ka");
    let tag_b = running_group_tag(&svc, "pg1", "kb");
    {
        let xray = platform.xray_state().expect("xray fake");
        let mut st = xray.lock().unwrap();
        st.set_observation(&tag_a, (false, 0, "connection refused".into()));
        st.set_observation(&tag_b, (true, 87, String::new()));
    }
    assert!(svc.poll_group_health().await);
    let group = runtime_group(&svc, "pg1").await;
    assert_eq!(group.desired_member_key, None, "Auto has no desired member");
    assert_eq!(
        group.effective_member_key.as_deref(),
        Some("kb"),
        "the only alive member in the core's verdicts is effective"
    );
    let ka = group.members.iter().find(|m| m.member_key == "ka").unwrap();
    assert_eq!(ka.alive, Some(false));
    assert_eq!(ka.last_error.as_deref(), Some("connection refused"));
    assert_eq!(ka.delay_ms, None);
    let kb = group.members.iter().find(|m| m.member_key == "kb").unwrap();
    assert_eq!(kb.alive, Some(true));
    assert_eq!(kb.delay_ms, Some(87));

    // A lower-delay alive verdict moves the core's leastPing choice.
    {
        let xray = platform.xray_state().unwrap();
        let mut st = xray.lock().unwrap();
        st.set_observation(&tag_a, (true, 40, String::new()));
    }
    assert!(svc.poll_group_health().await);
    let group = runtime_group(&svc, "pg1").await;
    assert_eq!(group.effective_member_key.as_deref(), Some("ka"));
    // An identical repeat collection publishes nothing new.
    assert!(
        !svc.poll_group_health().await,
        "unchanged verdicts must not emit a fresh status frame"
    );
}

#[tokio::test]
async fn manual_group_health_poll_never_switches_or_restarts() {
    let (platform, _d) = RecordingPlatform::new();
    seed_group_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    let starts = platform.start_count();

    // The undesired member looks healthier: polling must still only
    // observe, never select it.
    let tag_b = running_group_tag(&svc, "pg1", "kb");
    {
        let xray = platform.xray_state().unwrap();
        let mut st = xray.lock().unwrap();
        st.seen.clear();
        st.set_observation(&tag_b, (true, 10, String::new()));
    }
    assert!(svc.poll_group_health().await);
    let group = runtime_group(&svc, "pg1").await;
    assert_eq!(group.desired_member_key.as_deref(), Some("ka"));
    assert_eq!(
        group.effective_member_key.as_deref(),
        Some("ka"),
        "health alone never moves a Manual group's effective member"
    );
    let kb = group.members.iter().find(|m| m.member_key == "kb").unwrap();
    assert_eq!(kb.alive, Some(true), "the verdict is still reported");
    assert!(
        !platform
            .xray_state()
            .unwrap()
            .lock()
            .unwrap()
            .seen
            .iter()
            .any(|line| line.contains("OverrideBalancerTarget")),
        "no selection RPC rode the health collection"
    );
    assert_eq!(platform.start_count(), starts, "no restart rode it either");
}

#[tokio::test]
async fn failed_health_collection_surfaces_stale_and_error_without_restart() {
    let (platform, _d) = RecordingPlatform::new();
    seed_group_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    let starts = platform.start_count();

    // One failed collection: error visible, verdicts stale by age, and
    // no restart — a transient failure is not a lost session.
    kill_control_fakes(&platform);
    assert!(
        svc.poll_group_health().await,
        "the failure itself publishes"
    );
    let group = runtime_group(&svc, "pg1").await;
    assert!(
        group.health_error.is_some(),
        "the collection failure is named"
    );
    {
        let mut running = svc.running_config.lock().unwrap();
        let entry = &mut running.as_mut().unwrap().groups[0];
        entry.health_checked_at = Some(
            std::time::Instant::now()
                .checked_sub(Duration::from_secs(31))
                .unwrap_or_else(std::time::Instant::now),
        );
        // A wall clock stepped far into the future must not make the
        // aged verdicts fresh again: freshness is monotonic.
        entry.health_checked_at_ms = Some(u64::MAX / 2);
    }
    let group = runtime_group(&svc, "pg1").await;
    assert!(group.stale, "aged verdicts read stale, never fresh");
    assert!(group.members.iter().all(|m| m.stale));
    {
        // And a wall clock stepped backwards must not age fresh verdicts.
        let mut running = svc.running_config.lock().unwrap();
        let entry = &mut running.as_mut().unwrap().groups[0];
        entry.health_checked_at = Some(std::time::Instant::now());
        entry.health_checked_at_ms = Some(0);
    }
    let group = runtime_group(&svc, "pg1").await;
    assert!(
        !group.stale,
        "fresh verdicts stay fresh under a backwards wall clock"
    );
    assert_eq!(
        platform.start_count(),
        starts,
        "a transient health failure never restarts the core"
    );
}

#[tokio::test]
async fn lost_control_session_recovers_once_and_stays_bounded() {
    let (platform, _d) = RecordingPlatform::new();
    seed_group_active(&platform).await;
    let mut svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    Arc::get_mut(&mut svc).unwrap().startup_selection_timeout = Duration::from_millis(1200);
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    assert_eq!(platform.start_count(), 1);

    // Endpoint gone, core up: the recovery bound is three dead polls,
    // then exactly one restart of the running baseline.
    kill_control_fakes(&platform);
    for _ in 0..3 {
        svc.poll_group_health().await;
    }
    assert_eq!(
        platform.start_count(),
        2,
        "session loss restarted the baseline exactly once"
    );
    assert!(
        svc.running_config.lock().unwrap().is_some(),
        "the recovered run is the new baseline"
    );

    // Boundedness with the endpoint dying again before any collection
    // ever succeeds in between: exactly one more recovery restart is
    // allowed (two attempts since the last success), and the third loss
    // is refused — the baseline from the second recovery stays put.
    kill_control_fakes(&platform);
    for _ in 0..3 {
        svc.poll_group_health().await;
    }
    assert_eq!(
        platform.start_count(),
        3,
        "a second consecutive loss earns the second budgeted restart"
    );
    assert!(svc.running_config.lock().unwrap().is_some());
    kill_control_fakes(&platform);
    for _ in 0..3 {
        svc.poll_group_health().await;
    }
    assert_eq!(
        platform.start_count(),
        3,
        "no third restart attempt without an intervening success"
    );
    assert!(
        svc.running_config.lock().unwrap().is_some(),
        "the refused recovery leaves the running baseline untouched"
    );
}

#[tokio::test]
async fn deferred_judged_record_and_user_stop_suppress_session_recovery() {
    let (platform, _d) = RecordingPlatform::new();
    seed_group_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    let starts = platform.start_count();

    // A deferred judged record on file owns the next start: recovery
    // must not restart past it.
    let state = group_active_state();
    let artifact = crate::lifecycle::build_judged_candidate(
        &*platform,
        &state,
        kasumi_core::proxy_group::ActiveTarget::proxy_group("pg1"),
        1,
    )
    .unwrap();
    let mut record = crate::lifecycle::JudgedRecord::of(&artifact).unwrap();
    record.deferred_ports = true;
    platform
        .write_file_atomic(
            &platform.paths.judged_refresh_record(),
            &serde_json::to_vec(&record).unwrap(),
        )
        .await
        .unwrap();
    kill_control_fakes(&platform);
    for _ in 0..3 {
        svc.poll_group_health().await;
    }
    assert_eq!(
        platform.start_count(),
        starts,
        "a deferred record suppresses control-session recovery"
    );
    assert!(
        svc.running_config.lock().unwrap().is_some(),
        "the authorized run keeps running untouched"
    );

    // Suppressed attempts must not spend the recovery budget: once the
    // deferral clears, the very next dead poll recovers — with two
    // suppressed attempts behind it, a budget spent on suppression
    // would have refused this.
    platform
        .remove_file(&platform.paths.judged_refresh_record())
        .await
        .unwrap();
    svc.poll_group_health().await;
    assert_eq!(
        platform.start_count(),
        starts + 1,
        "the first eligible loss recovers; suppression spent nothing"
    );
    let starts = platform.start_count();

    // A user Stop suppresses recovery outright: nothing is running, so
    // polling is a no-op and never resurrects the core.
    svc.dispatch(Command::Stop).await.unwrap();
    for _ in 0..3 {
        svc.poll_group_health().await;
    }
    assert_eq!(
        platform.start_count(),
        starts,
        "Stop is never recovered past"
    );
}

#[tokio::test]
async fn health_collection_finishing_after_replacement_never_stamps_the_new_run() {
    let (platform, _d) = RecordingPlatform::new();
    let mut state = group_active_state();
    state.proxy_groups[0].engine = CoreEngine::SingBox;
    crate::state::seed_app_state(&*platform, &state)
        .await
        .unwrap();
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();

    // A slow collection starts against run one; the run is replaced
    // while it is in flight.
    let tag_a = running_group_tag(&svc, "pg1", "ka");
    {
        let clash = platform.clash_state().unwrap();
        let mut st = clash.lock().unwrap();
        st.health_delay = Duration::from_millis(500);
        st.histories.insert(tag_a, vec![77]);
    }
    let polling = {
        let svc = Arc::clone(&svc);
        tokio::spawn(async move { svc.poll_group_health().await })
    };
    tokio::time::sleep(Duration::from_millis(100)).await;
    svc.dispatch(Command::Restart { profile_id: None })
        .await
        .unwrap();
    let _ = polling.await;
    tokio::time::sleep(Duration::from_millis(600)).await;

    // The replaced run starts clean: the stale collection neither
    // stamped its health nor its error.
    let group = runtime_group(&svc, "pg1").await;
    assert!(
        group.members.iter().all(|m| m.alive.is_none()),
        "a superseded collection never publishes into the replacement run"
    );
    assert_eq!(group.health_error, None);
}

#[tokio::test]
async fn orphaned_group_core_recovers_its_session_cross_process() {
    let (platform, _d) = RecordingPlatform::new();
    seed_group_active(&platform).await;
    // A core from a previous process is up dialing the group; this
    // process has no baseline and no control session for it. Pending
    // edits have since landed in the saved state.
    platform.running.store(true, Ordering::SeqCst);
    *platform.recorded_root.lock().unwrap() =
        Some(kasumi_core::proxy_group::ActiveTarget::proxy_group("pg1"));
    let mut pending = group_active_state();
    pending.proxy_groups[0].selected_member_key = Some("kb".into());
    crate::state::seed_app_state(&*platform, &pending)
        .await
        .unwrap();
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    assert!(svc.running_config.lock().unwrap().is_none());

    // Without a judged record there is no verified artifact to install:
    // building one from the current saved state would restart the core
    // onto unjudged pending edits. The orphan is left exactly as found.
    assert!(
        !svc.recover_orphaned_group_session().await,
        "no judged record, no verified artifact, no recovery"
    );
    assert_eq!(
        platform.start_count(),
        0,
        "pending edits never ride an automatic orphan restart"
    );

    // With a judged record on file (hash-bound to the saved revision),
    // recovery installs exactly that artifact.
    let snapshot = crate::state::try_read_state_snapshot(&*platform)
        .await
        .unwrap()
        .unwrap();
    let artifact = crate::lifecycle::build_judged_candidate(
        &*platform,
        &snapshot.state,
        kasumi_core::proxy_group::ActiveTarget::proxy_group("pg1"),
        snapshot.revision,
    )
    .unwrap();
    crate::lifecycle::write_judged_record(&*platform, &artifact)
        .await
        .unwrap();
    // Without verifiable endpoint coordinates the surviving core is left
    // alone: a missing local handle is not endpoint loss.
    assert!(
        !svc.recover_orphaned_group_session().await,
        "no verifiable endpoint loss, no orphan reinstall"
    );
    assert_eq!(platform.start_count(), 0);
    // Point the recorded runtime endpoint at a dead port: a bound,
    // non-listening socket refuses connects while reserving the port, so the
    // refusal probe has no probe-and-release window. The held socket lives
    // until the end of the test.
    let dead = kasumi_testport::HeldPort::reserve_v4().unwrap();
    let dead_port = dead.port();
    let runtime_path = platform.paths.runtime_config(artifact.config.engine());
    std::fs::create_dir_all(runtime_path.parent().unwrap()).unwrap();
    std::fs::write(
        &runtime_path,
        serde_json::json!({
            "inbounds": [{
                "tag": "api",
                "listen": "127.0.0.1",
                "port": dead_port,
                "protocol": "dokodemo-door",
                "settings": { "address": "127.0.0.1" }
            }]
        })
        .to_string(),
    )
    .unwrap();
    // A fresh process captures the coordinates at construction (before
    // its lifetime cleanup deletes the runtime file). Recovery still
    // requires the full dead-poll streak: one or two refusals restart
    // nothing.
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    for poll in 1..3 {
        assert!(
            !svc.recover_orphaned_group_session().await,
            "refused poll {poll} of 3 restarts nothing"
        );
        assert_eq!(platform.start_count(), 0);
    }
    assert_eq!(*svc.orphan_dead_streak.lock().unwrap(), 2);
    // A watchdog observation gap (data path down / no orphaned root this
    // tick) resets the streak through the same helper the watchdog calls.
    svc.reset_orphan_dead_streak();
    assert_eq!(*svc.orphan_dead_streak.lock().unwrap(), 0);
    for poll in 1..3 {
        assert!(
            !svc.recover_orphaned_group_session().await,
            "refused poll {poll} after the gap restarts nothing"
        );
        assert_eq!(platform.start_count(), 0);
    }
    assert_eq!(*svc.orphan_dead_streak.lock().unwrap(), 2);
    // The orphan disappears: the streak resets with it, so the next
    // orphaned core needs its own three refusals.
    *platform.recorded_root.lock().unwrap() = None;
    assert!(!svc.recover_orphaned_group_session().await);
    assert_eq!(
        *svc.orphan_dead_streak.lock().unwrap(),
        0,
        "no orphan observed, no carried-over streak"
    );
    *platform.recorded_root.lock().unwrap() =
        Some(kasumi_core::proxy_group::ActiveTarget::proxy_group("pg1"));
    for poll in 1..3 {
        assert!(
            !svc.recover_orphaned_group_session().await,
            "refused poll {poll} of the new orphan's own streak restarts nothing"
        );
        assert_eq!(platform.start_count(), 0);
    }
    assert!(
        svc.recover_orphaned_group_session().await,
        "the orphaned group session is recovered once via its judged record"
    );
    assert_eq!(
        *svc.orphan_dead_streak.lock().unwrap(),
        0,
        "a completed recovery clears the streak"
    );
    let running = svc.running_config.lock().unwrap().clone().unwrap();
    assert_eq!(
        running.root,
        kasumi_core::proxy_group::ActiveTarget::proxy_group("pg1")
    );
    assert_eq!(platform.start_count(), 1);
    assert!(
        !svc.recover_orphaned_group_session().await,
        "with a baseline published there is no orphan left to recover"
    );
    assert_eq!(platform.start_count(), 1);
}

#[tokio::test]
async fn orphaned_group_core_recovery_respects_a_deferred_record() {
    let (platform, _d) = RecordingPlatform::new();
    seed_group_active(&platform).await;
    platform.running.store(true, Ordering::SeqCst);
    *platform.recorded_root.lock().unwrap() =
        Some(kasumi_core::proxy_group::ActiveTarget::proxy_group("pg1"));
    // Even the orphan recovery path must not install past a deferral.
    let artifact = crate::lifecycle::build_judged_candidate(
        &*platform,
        &group_active_state(),
        kasumi_core::proxy_group::ActiveTarget::proxy_group("pg1"),
        1,
    )
    .unwrap();
    let mut record = crate::lifecycle::JudgedRecord::of(&artifact).unwrap();
    record.deferred_ports = true;
    platform
        .write_file_atomic(
            &platform.paths.judged_refresh_record(),
            &serde_json::to_vec(&record).unwrap(),
        )
        .await
        .unwrap();
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;

    assert!(!svc.recover_orphaned_group_session().await);
    assert_eq!(
        platform.start_count(),
        0,
        "nothing was started past the deferral"
    );
    assert!(svc.running_config.lock().unwrap().is_none());
}

#[tokio::test]
async fn session_recovery_reproves_the_verified_member_never_the_failed_desire() {
    let (platform, _d) = RecordingPlatform::new();
    seed_group_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    let balancer = svc.running_config.lock().unwrap().clone().unwrap().groups[0]
        .config_tag
        .clone();
    let ka_tag = running_group_tag(&svc, "pg1", "ka");
    let kb_tag = running_group_tag(&svc, "pg1", "kb");

    // The ka -> kb live switch fails: kb is desired, ka stays proven
    // effective, and the failure is the tracked last attempt.
    platform.set_control_mode(crate::group_control::fake::Mode::RejectSelect);
    select_group_member(&svc, "pg1", "kb").await.unwrap();
    let pg = runtime_group(&svc, "pg1").await;
    assert_eq!(pg.desired_member_key.as_deref(), Some("kb"));
    assert_eq!(pg.effective_member_key.as_deref(), Some("ka"));
    assert!(pg.error.is_some());
    platform.set_control_mode(crate::group_control::fake::Mode::Normal);

    // The control session dies. Recovery restarts the baseline proving
    // the last verified member (ka) — replaying the failed kb desire
    // through the restart proof would resurrect a rejected member.
    kill_control_fakes(&platform);
    for _ in 0..3 {
        svc.poll_group_health().await;
    }
    assert_eq!(platform.start_count(), 2, "exactly one recovery restart");
    assert_eq!(
        xray_override(&platform, &balancer).as_deref(),
        Some(ka_tag.as_str()),
        "the recovery proof re-selected the verified member, not kb"
    );
    assert_ne!(
        xray_override(&platform, &balancer).as_deref(),
        Some(kb_tag.as_str())
    );
    // The failed desire survives recovery as visible divergence: desired
    // kb beside proven-effective ka, its error retained, and the settle
    // reconciliation must not replay the failed switch on its own.
    let pg = runtime_group(&svc, "pg1").await;
    assert_eq!(pg.desired_member_key.as_deref(), Some("kb"));
    assert_eq!(pg.effective_member_key.as_deref(), Some("ka"));
    assert!(pg.effective_known);
    assert!(
        pg.error.is_some(),
        "the failed switch stays explained: {pg:?}"
    );
}

#[tokio::test]
async fn failed_stop_suppresses_session_recovery_until_an_explicit_start() {
    let (platform, _d) = RecordingPlatform::new();
    seed_group_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    assert_eq!(platform.start_count(), 1);

    // The stop itself fails; the core may still be running, but the user
    // asked for it to be down. No record-side suppression is involved:
    // the in-memory stop intent is what blocks recovery now.
    platform.fail_stop.store(true, Ordering::SeqCst);
    assert!(svc.dispatch(Command::Stop).await.is_err());
    assert!(
        svc.user_stop_suppressed.load(Ordering::SeqCst),
        "stop intent is recorded before the attempt"
    );
    assert!(
        svc.running_config.lock().unwrap().is_some(),
        "the failed stop leaves the baseline (and possibly the core) in place"
    );
    kill_control_fakes(&platform);
    for _ in 0..3 {
        svc.poll_group_health().await;
    }
    assert_eq!(
        platform.start_count(),
        1,
        "a failed Stop still suppresses control-session recovery"
    );

    // An explicit successful Start spends the suppression.
    platform.fail_stop.store(false, Ordering::SeqCst);
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    assert!(!svc.user_stop_suppressed.load(Ordering::SeqCst));
    assert_eq!(platform.start_count(), 2);
    kill_control_fakes(&platform);
    for _ in 0..3 {
        svc.poll_group_health().await;
    }
    assert_eq!(
        platform.start_count(),
        3,
        "after the explicit start, a later loss recovers again"
    );
}

#[tokio::test]
async fn stop_marker_write_failure_fails_closed_without_touching_anything() {
    let (platform, _d) = RecordingPlatform::new();
    seed_group_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();

    // A valid judged record on file, and the marker path occupied by a
    // directory so recording the stop intent must fail on any platform,
    // privilege or not (path-specific, not permission-based).
    let snapshot = crate::state::try_read_state_snapshot(&*platform)
        .await
        .unwrap()
        .unwrap();
    let artifact = crate::lifecycle::build_judged_candidate(
        &*platform,
        &snapshot.state,
        kasumi_core::proxy_group::ActiveTarget::proxy_group("pg1"),
        snapshot.revision,
    )
    .unwrap();
    let record = crate::lifecycle::JudgedRecord::of(&artifact).unwrap();
    platform
        .write_file_atomic(
            &platform.paths.judged_refresh_record(),
            &serde_json::to_vec(&record).unwrap(),
        )
        .await
        .unwrap();
    let marker = platform.paths.user_stop_marker();
    std::fs::create_dir_all(marker.parent().unwrap()).unwrap();
    std::fs::create_dir(&marker).unwrap();
    let calls_before = platform.calls.lock().unwrap().len();

    let err = svc.dispatch(Command::Stop).await.unwrap_err();
    assert!(
        err.message
            .contains("recording the user stop intent failed"),
        "{err:?}"
    );
    // Fail closed means fail before touching anything: the record was not
    // invalidated or removed, the platform stop never ran, the in-memory
    // suppression was never set, and the baseline is untouched.
    let surviving = crate::lifecycle::read_judged_record(&*platform)
        .await
        .unwrap()
        .expect("the record survives a markerless stop untouched");
    assert!(!surviving.invalidated);
    assert!(
        platform.calls.lock().unwrap()[calls_before..]
            .iter()
            .all(|c| !c.starts_with("stop:")),
        "no teardown ran behind the failed marker write"
    );
    assert!(!svc.user_stop_suppressed.load(Ordering::SeqCst));
    assert!(svc.running_config.lock().unwrap().is_some());

    // Recovery remains in its previous authorized state: the lost
    // endpoint still runs the recovery path (first the on-file judged
    // record's AlreadyRunning cleanup, then the bare-baseline restart).
    // The obstructing directory itself reads as a present marker (any
    // non-NotFound read fails closed), so remove it — the failed write
    // never recorded a marker to speak of.
    std::fs::remove_dir(&marker).unwrap();
    kill_control_fakes(&platform);
    for _ in 0..3 {
        svc.poll_group_health().await;
    }
    assert_eq!(
        platform.start_count(),
        1,
        "the judged cleanup alone restarts nothing"
    );
    svc.poll_group_health().await;
    assert_eq!(
        platform.start_count(),
        2,
        "a stop that could not record its intent changed no recovery state"
    );
}

#[tokio::test]
async fn dead_poll_streak_does_not_cross_a_run_replacement() {
    let (platform, _d) = RecordingPlatform::new();
    seed_group_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();

    // Two dead polls against run one.
    kill_control_fakes(&platform);
    for _ in 0..2 {
        svc.poll_group_health().await;
    }
    assert_eq!(platform.start_count(), 1);

    // The run is replaced. One dead poll against the new run must not
    // complete the old run's streak.
    svc.dispatch(Command::Restart { profile_id: None })
        .await
        .unwrap();
    assert_eq!(platform.start_count(), 2);
    kill_control_fakes(&platform);
    svc.poll_group_health().await;
    assert_eq!(
        platform.start_count(),
        2,
        "two dead polls from the previous run plus one from this one is not a loss"
    );

    // Two more against this run complete its own streak and recover.
    for _ in 0..2 {
        svc.poll_group_health().await;
    }
    assert_eq!(
        platform.start_count(),
        3,
        "the new run's own streak recovers"
    );
}

#[tokio::test]
async fn listening_endpoint_failures_never_count_toward_session_loss() {
    let (platform, _d) = RecordingPlatform::new();
    seed_group_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();

    // Replace the fake endpoint with a blackhole listener: TCP connects
    // succeed, the protocol never answers. Collection fails by timeout —
    // inconclusive evidence that must not grow the dead-poll streak.
    let control = svc
        .running_config
        .lock()
        .unwrap()
        .clone()
        .unwrap()
        .control
        .clone()
        .unwrap();
    let generation = svc
        .running_config
        .lock()
        .unwrap()
        .clone()
        .unwrap()
        .generation;
    let port: u16 = control
        .endpoint_addr()
        .rsplit(':')
        .next()
        .and_then(|p| p.parse().ok())
        .expect("endpoint port");
    kill_control_fakes(&platform);
    let listener = {
        let mut bound = None;
        for _ in 0..50 {
            match std::net::TcpListener::bind(("127.0.0.1", port)) {
                Ok(listener) => {
                    bound = Some(listener);
                    break;
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(20)).await,
            }
        }
        bound.expect("rebind the endpoint port with a blackhole listener")
    };
    std::thread::spawn(move || {
        let mut held = Vec::new();
        while let Ok((stream, _)) = listener.accept() {
            held.push(stream);
        }
    });
    {
        let mut runtime = svc.group_health.lock().unwrap();
        runtime.consecutive_dead_polls = 2;
        runtime.dead_streak_generation = generation;
    }

    svc.poll_group_health().await;

    assert_eq!(
        platform.start_count(),
        1,
        "a listening-but-silent endpoint is not a lost session"
    );
    let runtime = svc.group_health.lock().unwrap();
    assert_eq!(
        runtime.consecutive_dead_polls, 0,
        "an inconclusive/listening poll breaks the confirmed-refusal streak"
    );
}

#[tokio::test]
async fn xray_leastping_tie_keeps_observatory_response_order() {
    let (platform, _d) = RecordingPlatform::new();
    crate::state::seed_app_state(&*platform, &auto_group_state(CoreEngine::Xray))
        .await
        .unwrap();
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();

    // Equal delays: the member the core listed first in its response
    // (kb here) wins the tie, exactly as its own leastPing order would.
    let tag_a = running_group_tag(&svc, "pg1", "ka");
    let tag_b = running_group_tag(&svc, "pg1", "kb");
    let generation = svc
        .running_config
        .lock()
        .unwrap()
        .clone()
        .unwrap()
        .generation;
    let obs = |delay| crate::group_control::MemberHealthObs {
        alive: Some(true),
        delay_ms: Some(delay),
        last_error: None,
    };
    let health = crate::group_control::ControlHealth {
        members: vec![(tag_b.clone(), obs(50)), (tag_a.clone(), obs(50))],
        current: Default::default(),
    };
    assert_eq!(svc.publish_group_health(generation, &health), Some(true));
    let group = runtime_group(&svc, "pg1").await;
    assert_eq!(
        group.effective_member_key.as_deref(),
        Some("kb"),
        "the response-order-first member wins an equal-delay tie"
    );
}

#[tokio::test]
async fn auto_group_key_only_remap_updates_health_projection_without_restart() {
    let (platform, _d) = RecordingPlatform::new();
    crate::state::seed_app_state(&*platform, &auto_group_state(CoreEngine::Xray))
        .await
        .unwrap();
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    let tag_b = running_group_tag(&svc, "pg1", "kb");
    {
        let xray = platform.xray_state().unwrap();
        xray.lock()
            .unwrap()
            .set_observation(&tag_b, (true, 87, String::new()));
    }
    assert!(svc.poll_group_health().await);
    assert_eq!(
        runtime_group(&svc, "pg1")
            .await
            .effective_member_key
            .as_deref(),
        Some("kb")
    );
    let starts = platform.start_count();

    // Same profiles, same order, same tags — only the member keys were
    // re-authored. The semantic build is untouched, so nothing restarts;
    // the health projection follows the new keys instead of reporting
    // the stale authoring forever.
    let mut remapped = auto_group_state(CoreEngine::Xray);
    remapped.proxy_groups[0].members[0].key = "ka2".into();
    remapped.proxy_groups[0].members[1].key = "kb2".into();
    crate::state::seed_app_state(&*platform, &remapped)
        .await
        .unwrap();
    set_settings(&svc, |s| s.fragment = true).await;
    set_settings(&svc, |s| s.fragment = false).await;

    assert_eq!(
        platform.start_count(),
        starts,
        "a key-only remap never restarts"
    );
    let status = svc.current_status().await.unwrap();
    assert!(!status.pending_restart);
    let group = status
        .proxy_groups
        .iter()
        .find(|g| g.group_id == "pg1")
        .expect("the Auto group is in status");
    let keys: Vec<&str> = group
        .members
        .iter()
        .map(|m| m.member_key.as_str())
        .collect();
    assert_eq!(keys, vec!["ka2", "kb2"], "status follows the remapped keys");
    assert_eq!(group.effective_member_key.as_deref(), Some("kb2"));
    let kb2 = group
        .members
        .iter()
        .find(|m| m.member_key == "kb2")
        .unwrap();
    assert_eq!(kb2.delay_ms, Some(87), "the verdict follows its profile");
}

#[tokio::test]
async fn group_root_suppresses_saved_profile_attribution() {
    let (platform, _d) = RecordingPlatform::new();
    seed_group_active(&platform).await;
    // A previous process left a group core running; the saved/recorded
    // profile id still names a profile the group core does not dial.
    platform.running.store(true, Ordering::SeqCst);
    *platform.recorded_profile.lock().unwrap() = Some("savedp".into());
    *platform.recorded_root.lock().unwrap() =
        Some(kasumi_core::proxy_group::ActiveTarget::proxy_group("pg1"));
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;

    let status = svc.current_status().await.unwrap();
    assert_eq!(
        status.running_id, None,
        "a typed group root suppresses the recorded profile fallback"
    );

    // Same with this process's own group baseline published.
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    assert_eq!(
        svc.current_status().await.unwrap().running_id,
        None,
        "an in-memory group baseline names no running profile either"
    );
}

#[tokio::test]
async fn legacy_auto_judged_artifact_without_health_projection_still_installs() {
    let (platform, _d) = RecordingPlatform::new();
    let state = auto_group_state(CoreEngine::Xray);
    crate::state::seed_app_state(&*platform, &state)
        .await
        .unwrap();
    let snapshot = crate::state::try_read_state_snapshot(&*platform)
        .await
        .unwrap()
        .unwrap();
    let artifact = crate::lifecycle::build_judged_candidate(
        &*platform,
        &state,
        kasumi_core::proxy_group::ActiveTarget::proxy_group("pg1"),
        snapshot.revision,
    )
    .unwrap();
    assert_eq!(artifact.health_groups.len(), 1);
    crate::lifecycle::write_judged_record(&*platform, &artifact)
        .await
        .unwrap();

    // A pre-health record: same artifact, health projection stripped
    // (the shape an older build left on disk).
    let mut record = crate::lifecycle::read_judged_record(&*platform)
        .await
        .unwrap()
        .unwrap();
    record.health_groups.clear();
    platform
        .write_file_atomic(
            &platform.paths.judged_refresh_record(),
            &serde_json::to_vec(&record).unwrap(),
        )
        .await
        .unwrap();

    // The honest rebuild adopts the health projection.
    let adopted =
        crate::lifecycle::load_or_reconstruct_judged_artifact(&*platform, &snapshot.state, &record)
            .await
            .unwrap();
    assert_eq!(
        adopted.health_groups.len(),
        1,
        "health adopted when the hash reproduces"
    );

    // A rebuild that no longer reproduces the recorded hash must not
    // reject an artifact that was installable before health existed:
    // it installs with an empty health projection instead.
    let record = crate::lifecycle::read_judged_record(&*platform)
        .await
        .unwrap()
        .unwrap();
    let mut record = record;
    record.health_groups.clear();
    platform
        .write_file_atomic(
            &platform.paths.judged_refresh_record(),
            &serde_json::to_vec(&record).unwrap(),
        )
        .await
        .unwrap();
    let mut drifted = snapshot.state.clone();
    drifted.proxy_groups[0].probe_interval_secs = Some(130);
    let loaded =
        crate::lifecycle::load_or_reconstruct_judged_artifact(&*platform, &drifted, &record)
            .await
            .expect("a pre-health artifact stays installable when health cannot be rebuilt");
    assert!(
        loaded.health_groups.is_empty(),
        "health is optional: absent, never a fabricated projection"
    );
    assert!(
        loaded.control_groups.is_empty(),
        "an Auto artifact carries no Manual projection either way"
    );
}

#[tokio::test]
async fn manual_to_auto_mode_flip_never_rewrites_the_running_manual_projection() {
    let (platform, _d) = RecordingPlatform::new();
    seed_group_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    let balancer = svc.running_config.lock().unwrap().clone().unwrap().groups[0]
        .config_tag
        .clone();
    let starts = platform.start_count();

    // The saved group flips Manual -> Auto with re-authored member keys:
    // a structural edit. The running Manual projection (keys, desire,
    // proven effective) must survive untouched until a restart, and no
    // live switch may ride the flip.
    let mut flipped = auto_group_state(CoreEngine::Xray);
    flipped.proxy_groups[0].members[0].key = "ka2".into();
    flipped.proxy_groups[0].members[1].key = "kb2".into();
    crate::state::seed_app_state(&*platform, &flipped)
        .await
        .unwrap();
    set_settings(&svc, |s| s.fragment = true).await;
    set_settings(&svc, |s| s.fragment = false).await;

    let status = svc.current_status().await.unwrap();
    assert!(status.pending_restart, "a mode flip is a structural edit");
    assert_eq!(platform.start_count(), starts, "nothing restarted");
    let group = status
        .proxy_groups
        .iter()
        .find(|g| g.group_id == "pg1")
        .expect("the running group is still reported");
    assert_eq!(group.mode, kasumi_core::proxy_group::ProxyGroupMode::Manual);
    let keys: Vec<&str> = group
        .members
        .iter()
        .map(|m| m.member_key.as_str())
        .collect();
    assert_eq!(keys, vec!["ka", "kb"], "the launch keys were not rewritten");
    assert_eq!(group.desired_member_key.as_deref(), Some("ka"));
    assert_eq!(group.effective_member_key.as_deref(), Some("ka"));
    assert_eq!(
        xray_override(&platform, &balancer).as_deref(),
        Some(running_group_tag(&svc, "pg1", "ka").as_str()),
        "no live switch rode the mode flip"
    );

    // Reverting the saved edit restores the exact running build: no
    // pending restart, projection still the original Manual one.
    crate::state::seed_app_state(&*platform, &group_active_state())
        .await
        .unwrap();
    set_settings(&svc, |s| s.fragment = true).await;
    set_settings(&svc, |s| s.fragment = false).await;
    let status = svc.current_status().await.unwrap();
    assert!(
        !status.pending_restart,
        "the revert matches the running build again"
    );
    let group = status
        .proxy_groups
        .iter()
        .find(|g| g.group_id == "pg1")
        .expect("still running");
    assert_eq!(group.mode, kasumi_core::proxy_group::ProxyGroupMode::Manual);
    assert_eq!(group.effective_member_key.as_deref(), Some("ka"));
}

#[tokio::test]
async fn auto_to_manual_mode_flip_never_rewrites_the_running_auto_projection() {
    let (platform, _d) = RecordingPlatform::new();
    crate::state::seed_app_state(&*platform, &auto_group_state(CoreEngine::Xray))
        .await
        .unwrap();
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    let tag_b = running_group_tag(&svc, "pg1", "kb");
    {
        let xray = platform.xray_state().unwrap();
        xray.lock()
            .unwrap()
            .set_observation(&tag_b, (true, 64, String::new()));
    }
    assert!(svc.poll_group_health().await);
    assert_eq!(
        runtime_group(&svc, "pg1")
            .await
            .effective_member_key
            .as_deref(),
        Some("kb")
    );
    let starts = platform.start_count();

    // Saved flips Auto -> Manual with re-authored keys and a selection:
    // structural. The running Auto projection and its core-reported
    // effective member stay exactly as they are; no Manual switch is
    // planned against a urltest/leastPing core.
    let mut flipped = group_active_state();
    flipped.proxy_groups[0].members[0].key = "ka2".into();
    flipped.proxy_groups[0].members[1].key = "kb2".into();
    flipped.proxy_groups[0].selected_member_key = Some("kb2".into());
    crate::state::seed_app_state(&*platform, &flipped)
        .await
        .unwrap();
    set_settings(&svc, |s| s.fragment = true).await;
    set_settings(&svc, |s| s.fragment = false).await;

    let status = svc.current_status().await.unwrap();
    assert!(status.pending_restart, "a mode flip is a structural edit");
    assert_eq!(platform.start_count(), starts);
    let group = status
        .proxy_groups
        .iter()
        .find(|g| g.group_id == "pg1")
        .expect("the running group is still reported");
    assert_eq!(
        group.mode,
        kasumi_core::proxy_group::ProxyGroupMode::AutoLatency
    );
    assert_eq!(group.desired_member_key, None);
    assert_eq!(group.effective_member_key.as_deref(), Some("kb"));
    let keys: Vec<&str> = group
        .members
        .iter()
        .map(|m| m.member_key.as_str())
        .collect();
    assert_eq!(keys, vec!["ka", "kb"], "the launch keys were not rewritten");

    // Reverting restores the running build exactly.
    crate::state::seed_app_state(&*platform, &auto_group_state(CoreEngine::Xray))
        .await
        .unwrap();
    set_settings(&svc, |s| s.fragment = true).await;
    set_settings(&svc, |s| s.fragment = false).await;
    let status = svc.current_status().await.unwrap();
    assert!(!status.pending_restart);
    assert_eq!(
        status
            .proxy_groups
            .iter()
            .find(|g| g.group_id == "pg1")
            .expect("still running")
            .effective_member_key
            .as_deref(),
        Some("kb")
    );
}

#[tokio::test]
async fn reattached_group_core_leaves_connecting_on_its_anonymous_verdict() {
    let (platform, _d) = RecordingPlatform::new();
    seed_active(&platform).await;
    // A previous process left a group core up; the saved selection names
    // a plain profile, and this process has no baseline for the run.
    platform.running.store(true, Ordering::SeqCst);
    *platform.recorded_root.lock().unwrap() =
        Some(kasumi_core::proxy_group::ActiveTarget::proxy_group("pg1"));
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    assert!(svc.running_config.lock().unwrap().is_none());

    // The connectivity probe through that core landed anonymous (a group
    // names no profile) and reachable.
    {
        let mut verdict = svc.connectivity.lock().unwrap();
        *verdict = super::status::ProbeVerdict {
            profile_id: None,
            connectivity: super::status::Connectivity::Reachable {
                latency_ms: 42,
                checked_at_ms: crate::updater::now_ms() as u64,
            },
        };
    }
    let status = svc.current_status().await.unwrap();
    assert_eq!(
        status.service.state,
        RunState::Connected,
        "the typed group root lets the anonymous verdict promote the reattached core"
    );
    assert_eq!(
        status.latency_ms, None,
        "the group verdict is never attributed to the saved profile"
    );
    assert_eq!(status.running_id, None);
}

#[tokio::test]
async fn judged_cleanup_outcomes_spend_no_recovery_budget() {
    let (platform, _d) = RecordingPlatform::new();
    seed_group_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    assert_eq!(platform.start_count(), 1);

    // A leftover judged record for exactly the running artifact: its
    // recovery outcome is AlreadyRunning cleanup, not a restart.
    let snapshot = crate::state::try_read_state_snapshot(&*platform)
        .await
        .unwrap()
        .unwrap();
    let artifact = crate::lifecycle::build_judged_candidate(
        &*platform,
        &snapshot.state,
        kasumi_core::proxy_group::ActiveTarget::proxy_group("pg1"),
        snapshot.revision,
    )
    .unwrap();
    crate::lifecycle::write_judged_record(&*platform, &artifact)
        .await
        .unwrap();

    kill_control_fakes(&platform);
    for _ in 0..3 {
        svc.poll_group_health().await;
    }
    assert_eq!(
        platform.start_count(),
        1,
        "the AlreadyRunning cleanup restarts nothing"
    );
    assert_eq!(
        svc.group_health
            .lock()
            .unwrap()
            .recovery_attempts_since_success,
        0,
        "cleanup outcomes spend no recovery budget"
    );
    assert!(
        crate::lifecycle::read_judged_record(&*platform)
            .await
            .unwrap()
            .is_none(),
        "the leftover record was cleaned up"
    );

    // Two real losses after the cleanup both recover: had the cleanup
    // spent budget, the second would already be refused.
    svc.poll_group_health().await;
    assert_eq!(platform.start_count(), 2, "first real recovery");
    kill_control_fakes(&platform);
    for _ in 0..3 {
        svc.poll_group_health().await;
    }
    assert_eq!(
        platform.start_count(),
        3,
        "second real recovery still fits the budget"
    );
}

#[tokio::test]
async fn recorded_user_stop_suppresses_the_next_process_until_an_explicit_start() {
    let (platform, _d) = RecordingPlatform::new();
    seed_group_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();

    // The stop is attempted and the platform teardown fails: the core may
    // still be up, the durable marker is on disk, and this process's
    // in-memory flag is set.
    platform.fail_stop.store(true, Ordering::SeqCst);
    assert!(svc.dispatch(Command::Stop).await.is_err());
    let marker = platform.paths.user_stop_marker();
    assert!(
        matches!(platform.read_file(&marker).await, Ok(Some(_))),
        "the durable stop marker was recorded"
    );

    // A fresh process over the same platform: no in-memory flag, no
    // baseline, a judged record on file, core still recorded up dialing
    // the group. Every automatic path must stand down.
    let snapshot = crate::state::try_read_state_snapshot(&*platform)
        .await
        .unwrap()
        .unwrap();
    let artifact = crate::lifecycle::build_judged_candidate(
        &*platform,
        &snapshot.state,
        kasumi_core::proxy_group::ActiveTarget::proxy_group("pg1"),
        snapshot.revision,
    )
    .unwrap();
    crate::lifecycle::write_judged_record(&*platform, &artifact)
        .await
        .unwrap();
    platform.fail_stop.store(false, Ordering::SeqCst);
    let starts = platform.start_count();
    let svc2 = Service::new(platform.clone() as Arc<dyn Platform>).await;
    assert!(!svc2.user_stop_suppressed.load(Ordering::SeqCst));
    assert!(svc2.running_config.lock().unwrap().is_none());
    assert!(
        !svc2.recover_orphaned_group_session().await,
        "the recorded stop suppresses orphan recovery in the next process"
    );
    {
        let _g = svc2.serialize.lock().await;
        svc2.recover_then_auto_start().await;
    }
    assert_eq!(
        platform.start_count(),
        starts,
        "boot recovery and auto-start stand down behind the marker"
    );
    assert!(svc2.running_config.lock().unwrap().is_none());

    // An explicit Start spends the marker and runs.
    svc2.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    assert!(svc2.running_config.lock().unwrap().is_some());
    assert!(
        matches!(platform.read_file(&marker).await, Ok(None)),
        "a successful start removes the marker"
    );
}

#[tokio::test]
async fn failed_start_leaves_the_stop_marker_and_suppression_in_place() {
    let (platform, _d) = RecordingPlatform::new();
    seed_group_active(&platform).await;
    let mut svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    Arc::get_mut(&mut svc).unwrap().startup_selection_timeout = Duration::from_millis(1200);
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    svc.dispatch(Command::Stop).await.unwrap();
    let marker = platform.paths.user_stop_marker();
    assert!(matches!(platform.read_file(&marker).await, Ok(Some(_))));

    // The next start cannot prove its selection (nothing serves the
    // control endpoint): it fails, and the marker must survive it.
    *platform.control_mode.lock().unwrap() = None;
    assert!(
        svc.dispatch(Command::Start { profile_id: None })
            .await
            .is_err()
    );
    assert!(
        matches!(platform.read_file(&marker).await, Ok(Some(_))),
        "a failed start never spends the stop marker"
    );
    assert!(svc.user_stop_suppressed.load(Ordering::SeqCst));
}

#[tokio::test]
async fn judged_reinstall_budget_is_claimed_at_the_install_boundary() {
    let (platform, _d) = RecordingPlatform::new();
    seed_group_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    let snapshot = crate::state::try_read_state_snapshot(&*platform)
        .await
        .unwrap()
        .unwrap();
    let artifact = crate::lifecycle::build_judged_candidate(
        &*platform,
        &snapshot.state,
        kasumi_core::proxy_group::ActiveTarget::proxy_group("pg1"),
        snapshot.revision,
    )
    .unwrap();
    crate::lifecycle::write_judged_record(&*platform, &artifact)
        .await
        .unwrap();
    // Every reinstall gets the core up but fails the OS-proxy apply, so
    // the artifact stays recorded for retry — the loop admission must
    // bound, not the watchdog's polling cadence.
    platform.fail_os_proxy.store(true, Ordering::SeqCst);

    for attempt in 1..=2 {
        let _g = svc.serialize.lock().await;
        let result = svc
            .recover_judged_refresh(super::lifecycle::RecoveryOrigin::ControlSession)
            .await;
        assert!(
            result.is_err(),
            "install attempt {attempt} reaches the OS-proxy failure"
        );
        assert_eq!(
            platform.start_count(),
            attempt,
            "attempt {attempt} actually brought the core up"
        );
        assert_eq!(
            svc.group_health
                .lock()
                .unwrap()
                .recovery_attempts_since_success,
            attempt as u32,
            "an actual install attempt spends exactly one budget unit"
        );
    }
    // Third recovery: budget exhausted at the install boundary — no new
    // start, no further spend.
    {
        let _g = svc.serialize.lock().await;
        let result = svc
            .recover_judged_refresh(super::lifecycle::RecoveryOrigin::ControlSession)
            .await;
        assert!(
            result.is_err(),
            "the budget refusal is an error, not a silent skip"
        );
    }
    assert_eq!(
        platform.start_count(),
        2,
        "no third reinstall was attempted"
    );
    assert_eq!(
        svc.group_health
            .lock()
            .unwrap()
            .recovery_attempts_since_success,
        2,
        "a refused admission spends nothing"
    );

    // Cleanup stays free even at exhausted budget: advance the saved
    // revision past the record and the stale drop still lands.
    set_settings(&svc, |s| s.fragment = true).await;
    let outcome = {
        let _g = svc.serialize.lock().await;
        svc.recover_judged_refresh(super::lifecycle::RecoveryOrigin::ControlSession)
            .await
            .unwrap()
    };
    assert_eq!(outcome, super::lifecycle::JudgedRecovery::Stale);
    assert!(
        crate::lifecycle::read_judged_record(&*platform)
            .await
            .unwrap()
            .is_none(),
        "the stale record was dropped at exhausted budget"
    );
    assert_eq!(platform.start_count(), 2, "cleanup restarted nothing");
}

#[tokio::test]
async fn automatic_judged_install_never_overrides_or_spends_a_recorded_user_stop() {
    use crate::updater::LifecycleControl as _;

    let (platform, _d) = RecordingPlatform::new();
    seed_group_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    svc.dispatch(Command::Stop).await.unwrap();
    let marker = platform.paths.user_stop_marker();
    assert!(matches!(platform.read_file(&marker).await, Ok(Some(_))));
    let starts = platform.start_count();

    // A subscription refresh judged a changed artifact and tries to
    // install it automatically: the recorded stop wins, the marker
    // survives, and nothing starts.
    let mut changed = group_active_state();
    changed.proxy_groups[0].selected_member_key = Some("kb".into());
    crate::state::seed_app_state(&*platform, &changed)
        .await
        .unwrap();
    let snapshot = crate::state::try_read_state_snapshot(&*platform)
        .await
        .unwrap()
        .unwrap();
    let artifact = crate::lifecycle::build_judged_candidate(
        &*platform,
        &snapshot.state,
        kasumi_core::proxy_group::ActiveTarget::proxy_group("pg1"),
        snapshot.revision,
    )
    .unwrap();
    let err = svc.install_judged(artifact).await.unwrap_err();
    assert!(err.contains("user stop"), "{err}");
    assert_eq!(
        platform.start_count(),
        starts,
        "no automatic install started"
    );
    assert!(
        matches!(platform.read_file(&marker).await, Ok(Some(_))),
        "the marker is neither spent nor removed by an automatic install"
    );
}

#[tokio::test]
async fn internal_teardown_stops_without_recording_user_stop_intent() {
    use crate::updater::LifecycleControl as _;

    let (platform, _d) = RecordingPlatform::new();
    seed_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    assert!(svc.running_config.lock().unwrap().is_some());

    // The refresh-removed-profile teardown: core stops, no marker, no
    // suppression — boot auto-start stays authorized in a fresh process.
    svc.teardown().await.unwrap();
    assert!(svc.running_config.lock().unwrap().is_none());
    let marker = platform.paths.user_stop_marker();
    assert!(
        matches!(platform.read_file(&marker).await, Ok(None)),
        "an internal teardown never creates a user-stop marker"
    );
    assert!(!svc.user_stop_suppressed.load(Ordering::SeqCst));

    let svc2 = Service::new(platform.clone() as Arc<dyn Platform>).await;
    {
        let _g = svc2.serialize.lock().await;
        svc2.recover_then_auto_start().await;
    }
    assert!(
        svc2.running_config.lock().unwrap().is_some(),
        "auto-start proceeds after an internal teardown"
    );
}

#[tokio::test]
async fn marker_sync_failure_after_rename_still_performs_the_stop_with_a_warning() {
    let (platform, _d) = RecordingPlatform::new();
    seed_group_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    let snapshot = crate::state::try_read_state_snapshot(&*platform)
        .await
        .unwrap()
        .unwrap();
    let artifact = crate::lifecycle::build_judged_candidate(
        &*platform,
        &snapshot.state,
        kasumi_core::proxy_group::ActiveTarget::proxy_group("pg1"),
        snapshot.revision,
    )
    .unwrap();
    crate::lifecycle::write_judged_record(&*platform, &artifact)
        .await
        .unwrap();

    // Every directory sync fails from here: the marker's rename publishes
    // it, then its parent sync reports the failure.
    platform.fail_sync_dir.store(true, Ordering::SeqCst);
    let result = svc.dispatch(Command::Stop).await;
    platform.fail_sync_dir.store(false, Ordering::SeqCst);

    if let Err(e) = &result {
        assert!(
            !e.message.contains("was not performed"),
            "a published marker must never be reported as not performed: {e:?}"
        );
    }
    let marker = platform.paths.user_stop_marker();
    assert!(
        matches!(platform.read_file(&marker).await, Ok(Some(_))),
        "the marker is visible despite the sync failure"
    );
    assert!(
        svc.user_stop_suppressed_now().await,
        "suppression is honestly active"
    );
    assert!(
        platform
            .calls
            .lock()
            .unwrap()
            .iter()
            .any(|c| c.starts_with("stop:")),
        "the stop itself proceeded"
    );
    let invalidation = svc
        .judged_invalidation_error
        .lock()
        .unwrap()
        .clone()
        .expect("the sync warning is kept in status");
    assert!(
        invalidation.contains("user-stop marker recorded but its directory sync failed"),
        "{invalidation}"
    );
}

#[tokio::test]
async fn start_marker_removal_failure_surfaces_and_the_next_start_retries() {
    let (platform, _d) = RecordingPlatform::new();
    seed_group_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    svc.dispatch(Command::Stop).await.unwrap();

    // The marker path is occupied by a directory: the start succeeds but
    // removing the marker fails, and that failure must be visible, with
    // suppression honestly still in effect.
    let marker = platform.paths.user_stop_marker();
    std::fs::remove_file(&marker).unwrap();
    std::fs::create_dir(&marker).unwrap();
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    assert!(svc.running_config.lock().unwrap().is_some());
    let slot = svc
        .user_stop_marker_error
        .lock()
        .unwrap()
        .clone()
        .expect("the removal failure is surfaced, not only logged");
    assert!(slot.contains("user-stop marker removal failed"), "{slot}");
    assert!(
        svc.user_stop_suppressed_now().await,
        "while the marker remains, suppression stays honest"
    );

    // Clearing the obstruction and starting again retries the removal
    // and clears the surfaced failure.
    std::fs::remove_dir(&marker).unwrap();
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    let slot = svc.user_stop_marker_error.lock().unwrap().clone();
    assert!(
        slot.as_deref()
            .is_none_or(|s| !s.contains("user-stop marker removal failed")),
        "a successful retry clears the marker-removal failure: {slot:?}"
    );
    assert!(!svc.user_stop_suppressed_now().await);
}

#[tokio::test]
async fn judged_install_budget_ignores_pre_start_failures() {
    let (platform, _d) = RecordingPlatform::new();
    seed_group_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    let root = kasumi_core::proxy_group::ActiveTarget::proxy_group("pg1");

    // Pre-start failure one: the saved revision advances past the
    // artifact before its install ever reaches bring_up.
    let snapshot = crate::state::try_read_state_snapshot(&*platform)
        .await
        .unwrap()
        .unwrap();
    let stale_artifact = crate::lifecycle::build_judged_candidate(
        &*platform,
        &snapshot.state,
        root.clone(),
        snapshot.revision,
    )
    .unwrap();
    set_settings(&svc, |s| s.fragment = true).await;
    let err = svc
        .install_judged_artifact(&stale_artifact, true)
        .await
        .unwrap_err();
    assert!(err.message.contains("advanced to revision"), "{err:?}");
    assert_eq!(
        svc.group_health
            .lock()
            .unwrap()
            .recovery_attempts_since_success,
        0,
        "a revision-mismatch failure spends no recovery budget"
    );

    // Pre-start failure two: materialization refuses the launch copy.
    platform.inject_clash_api.store(true, Ordering::SeqCst);
    let mut singbox_state = group_active_state();
    singbox_state.proxy_groups[0].engine = CoreEngine::SingBox;
    crate::state::seed_app_state(&*platform, &singbox_state)
        .await
        .unwrap();
    let snapshot = crate::state::try_read_state_snapshot(&*platform)
        .await
        .unwrap()
        .unwrap();
    let refused_artifact = crate::lifecycle::build_judged_candidate(
        &*platform,
        &snapshot.state,
        root.clone(),
        snapshot.revision,
    )
    .unwrap();
    let err = svc
        .install_judged_artifact(&refused_artifact, true)
        .await
        .unwrap_err();
    assert!(err.message.contains("clash_api"), "{err:?}");
    assert_eq!(
        svc.group_health
            .lock()
            .unwrap()
            .recovery_attempts_since_success,
        0,
        "a materialization failure spends no recovery budget"
    );
    platform.inject_clash_api.store(false, Ordering::SeqCst);
    assert_eq!(
        platform.start_count(),
        0,
        "neither failure reached bring_up"
    );

    // An eligible record now installs for real — and fails only at the
    // OS-proxy apply, past the admission point. Two such actual
    // failures fit the budget; the third recovery is refused.
    crate::state::seed_app_state(&*platform, &group_active_state())
        .await
        .unwrap();
    let snapshot = crate::state::try_read_state_snapshot(&*platform)
        .await
        .unwrap()
        .unwrap();
    let artifact = crate::lifecycle::build_judged_candidate(
        &*platform,
        &snapshot.state,
        root,
        snapshot.revision,
    )
    .unwrap();
    crate::lifecycle::write_judged_record(&*platform, &artifact)
        .await
        .unwrap();
    platform.fail_os_proxy.store(true, Ordering::SeqCst);
    for attempt in 1..=2 {
        let _g = svc.serialize.lock().await;
        assert!(
            svc.recover_judged_refresh(super::lifecycle::RecoveryOrigin::ControlSession)
                .await
                .is_err(),
            "actual install attempt {attempt} reaches the OS-proxy failure"
        );
        assert_eq!(platform.start_count(), attempt);
        assert_eq!(
            svc.group_health
                .lock()
                .unwrap()
                .recovery_attempts_since_success,
            attempt as u32,
            "each actual install spends exactly one attempt"
        );
    }
    {
        let _g = svc.serialize.lock().await;
        assert!(
            svc.recover_judged_refresh(super::lifecycle::RecoveryOrigin::ControlSession)
                .await
                .is_err()
        );
    }
    assert_eq!(
        platform.start_count(),
        2,
        "the budget refuses the third actual install"
    );
    assert_eq!(
        svc.group_health
            .lock()
            .unwrap()
            .recovery_attempts_since_success,
        2,
        "the refusal itself spends nothing"
    );
}
