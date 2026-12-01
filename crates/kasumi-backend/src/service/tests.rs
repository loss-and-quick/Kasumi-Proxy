use super::*;
use crate::fs::read_text;
use crate::platform::{BackendPaths, Engine, InstalledCores, PlatformCapabilities, StopDataPath};
use crate::testutil::sample_vless;
use kasumi_core::contract::{ConnectionProbe, RunState, ServiceState};
use kasumi_core::data_path_plan::{AppRouting, DataPathPlan, HostTraits};
use kasumi_core::enums::CoreEngine;
use kasumi_core::state::{ProxyMode, default_app_state};
use std::path::PathBuf;
use std::sync::Mutex as StdMutex;
use std::sync::atomic::{AtomicU16, Ordering};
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
    /// The running core's `force-in` port the connectivity probe goes through;
    /// 0 = no proxy to probe.
    core_socks: AtomicU16,
    /// The plan of the last start.
    started: StdMutex<Option<DataPathPlan>>,
    /// Handed out once by `watch_network_change`.
    network: StdMutex<Option<tokio::sync::mpsc::Receiver<()>>>,
    uplink_restarts: AtomicBool,
    /// When set, `stop_data_path` fails and leaves the data path running.
    fail_stop: AtomicBool,
    /// The recorded data path still claims to run but its core process is gone, as
    /// after a crash or an OOM kill.
    core_dead: AtomicBool,
    fail_xray_verify: AtomicBool,
    fail_xray_observatory: AtomicBool,
    fail_service_state: AtomicBool,
    fail_singbox_group_get: AtomicBool,
    fake_xray: StdMutex<Option<crate::group_control::fake_server::FakeXrayServer>>,
    fake_singbox: StdMutex<Option<crate::group_control::fake_server::FakeSingboxServer>>,
}

impl RecordingPlatform {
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
                core_socks: AtomicU16::new(0),
                started: StdMutex::new(None),
                network: StdMutex::new(None),
                uplink_restarts: AtomicBool::new(true),
                fail_stop: AtomicBool::new(false),
                core_dead: AtomicBool::new(false),
                fail_xray_verify: AtomicBool::new(false),
                fail_xray_observatory: AtomicBool::new(false),
                fail_service_state: AtomicBool::new(false),
                fail_singbox_group_get: AtomicBool::new(false),
                fake_xray: StdMutex::new(None),
                fake_singbox: StdMutex::new(None),
            }),
            dir,
        )
    }
    fn log(&self, s: &str) {
        self.calls.lock().unwrap().push(s.into());
    }
}

#[async_trait::async_trait]
impl Platform for RecordingPlatform {
    fn paths(&self) -> &BackendPaths {
        &self.paths
    }
    fn host_traits(&self) -> HostTraits {
        HostTraits {
            proxy_modes: true,
            app_routing: AppRouting::PerProcess,
            pinned_singbox_stack: None,
        }
    }
    async fn set_os_proxy(&self, mode: ProxyMode, _plan: &DataPathPlan) {
        self.log(&format!("os_proxy:{mode:?}"));
    }
    async fn clear_os_proxy(&self) {
        self.log("clear_os_proxy");
    }
    async fn start_data_path(&self, plan: &DataPathPlan) -> anyhow::Result<()> {
        self.log(&format!("start:{:?}", plan.engine));
        *self.started.lock().unwrap() = Some(plan.clone());
        if self.hold_start.load(Ordering::SeqCst) {
            self.entered.notify_one();
            self.release.notified().await;
        }
        self.running.store(true, Ordering::SeqCst);
        if let Some(text) = crate::fs::read_text(&self.paths.xray_config).await
            && let Ok(val) = serde_json::from_str::<serde_json::Value>(&text)
            && let Some(listen) = val
                .get("api")
                .and_then(|a| a.get("listen"))
                .and_then(|l| l.as_str())
            && let Some(port_str) = listen.split(':').next_back()
            && let Ok(port) = port_str.parse::<u16>()
        {
            let fake = crate::group_control::fake_server::FakeXrayServer::start_at(port).await;
            if self.fail_xray_verify.load(Ordering::SeqCst) {
                fake.state.lock().unwrap().readback_mismatch = true;
            }
            if self.fail_xray_observatory.load(Ordering::SeqCst) {
                fake.state.lock().unwrap().force_observatory_error = true;
            }
            *self.fake_xray.lock().unwrap() = Some(fake);
        }
        if let Some(text) = crate::fs::read_text(&self.paths.singbox_config).await
            && let Ok(val) = serde_json::from_str::<serde_json::Value>(&text)
            && let Some(ctrl) = val
                .get("experimental")
                .and_then(|e| e.get("clash_api"))
                .and_then(|c| c.get("external_controller"))
                .and_then(|ec| ec.as_str())
            && let Some(port_str) = ctrl.split(':').next_back()
            && let Ok(port) = port_str.parse::<u16>()
        {
            let secret = val
                .get("experimental")
                .and_then(|e| e.get("clash_api"))
                .and_then(|c| c.get("secret"))
                .and_then(|s| s.as_str())
                .unwrap_or_default();
            let fake = crate::group_control::fake_server::FakeSingboxServer::start_at(
                port,
                secret.to_string(),
            )
            .await;
            if self.fail_singbox_group_get.load(Ordering::SeqCst) {
                fake.state.lock().unwrap().fail_group_get = true;
            }
            *self.fake_singbox.lock().unwrap() = Some(fake);
        }
        Ok(())
    }
    async fn stop_data_path(&self, opts: StopDataPath) -> anyhow::Result<()> {
        self.log(&format!("stop:keep={}", opts.keep_service_state));
        if self.fail_stop.load(Ordering::SeqCst) {
            anyhow::bail!("stop failed");
        }
        self.fake_xray.lock().unwrap().take();
        self.fake_singbox.lock().unwrap().take();
        self.running.store(false, Ordering::SeqCst);
        Ok(())
    }
    async fn service_state(&self) -> anyhow::Result<ServiceState> {
        if self.fail_service_state.load(Ordering::SeqCst) {
            anyhow::bail!("service state probe failed");
        }
        let running = self.running.load(Ordering::SeqCst);
        Ok(ServiceState {
            // Process-up truth; current_status refines it via the connectivity probe.
            state: if running {
                RunState::Connecting
            } else {
                RunState::Stopped
            },
            error: None,
            upload_bytes: 0,
            download_bytes: 0,
            uptime_sec: 0,
            engine: (running && !self.core_dead.load(Ordering::SeqCst)).then_some(CoreEngine::Xray),
            tether_offload_bypass: false,
        })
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
    state.set_active_profile(Some(prof.meta().id.clone()));
    crate::state::write_app_state(platform, &{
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
        .dispatch(Command::Start {
            profile_id: None,
            target: None,
        })
        .await
        .unwrap();
    assert!(matches!(r, Response::Ok));
    {
        let calls = platform.calls.lock().unwrap();
        // A start always tears down first (keep_service_state) then spawns the core.
        assert_eq!(calls[0], "stop:keep=true");
        assert!(calls.iter().any(|c| c.starts_with("start:")));
    }
    let cfg = read_text(&platform.paths.xray_config).await.unwrap();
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
    svc.dispatch(Command::Start {
        profile_id: None,
        target: None,
    })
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
    svc.dispatch(Command::Start {
        profile_id: None,
        target: None,
    })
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
    svc.dispatch(Command::Start {
        profile_id: None,
        target: None,
    })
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
    crate::state::write_app_state(&*platform, &default_app_state())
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

    let Response::State(state) = svc.dispatch(Command::ReadState).await.unwrap() else {
        panic!()
    };
    let mut ids: Vec<&str> = state
        .profiles
        .iter()
        .map(|p| p.meta().id.as_str())
        .collect();
    ids.sort_unstable();
    assert_eq!(ids, vec!["a", "b"]);
}

#[tokio::test]
async fn importing_a_backup_reports_the_profiles_left_out() {
    let (platform, _d) = RecordingPlatform::new();
    crate::state::write_app_state(&*platform, &default_app_state())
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
    let Response::State(state) = svc.dispatch(Command::ReadState).await.unwrap() else {
        panic!()
    };
    assert_eq!(state.profiles.len(), 1);
}

/// Mutate the persisted settings through the service (the UI's write path).
async fn set_settings(svc: &Service, edit: impl FnOnce(&mut kasumi_core::state::AdvancedSettings)) {
    let Response::State(state) = svc.dispatch(Command::ReadState).await.unwrap() else {
        panic!()
    };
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
async fn config_mutation_flags_pending_restart_until_restart() {
    let (platform, _d) = RecordingPlatform::new();
    seed_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;

    svc.dispatch(Command::Start {
        profile_id: None,
        target: None,
    })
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
    svc.dispatch(Command::Restart {
        profile_id: None,
        target: None,
    })
    .await
    .unwrap();
    assert!(!pending_restart(&svc).await);
}

#[tokio::test]
async fn changed_geo_data_flags_pending_restart_until_the_next_start() {
    use crate::updater::LifecycleControl;
    let (platform, _d) = RecordingPlatform::new();
    seed_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.dispatch(Command::Start {
        profile_id: None,
        target: None,
    })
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

    svc.dispatch(Command::Restart {
        profile_id: None,
        target: None,
    })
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
    svc.dispatch(Command::Start {
        profile_id: None,
        target: None,
    })
    .await
    .unwrap();
    svc.note_assets_changed().await;

    platform.fail_stop.store(true, Ordering::SeqCst);
    assert!(svc.dispatch(Command::Stop).await.is_err());
    // The core still runs on the old data.
    assert!(pending_restart(&svc).await);

    platform.fail_stop.store(false, Ordering::SeqCst);
    svc.dispatch(Command::Stop).await.unwrap();
    svc.dispatch(Command::Start {
        profile_id: None,
        target: None,
    })
    .await
    .unwrap();
    assert!(!pending_restart(&svc).await);
}

#[tokio::test]
async fn a_manual_geo_download_flags_pending_restart_only_when_it_changes() {
    let (platform, _d) = RecordingPlatform::new();
    seed_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.dispatch(Command::Start {
        profile_id: None,
        target: None,
    })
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
    svc.dispatch(Command::Restart {
        profile_id: None,
        target: None,
    })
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
    svc.dispatch(Command::Start {
        profile_id: None,
        target: None,
    })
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
    svc.dispatch(Command::Start {
        profile_id: None,
        target: None,
    })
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
    svc.dispatch(Command::Start {
        profile_id: None,
        target: None,
    })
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
    svc.dispatch(Command::Start {
        profile_id: None,
        target: None,
    })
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
    state.set_active_profile(Some("a".into()));
    state.profiles = vec![a, b];
    crate::state::write_app_state(platform, &state)
        .await
        .unwrap();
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
    svc.dispatch(Command::Start {
        profile_id: None,
        target: None,
    })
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
                target: None,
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
    svc.dispatch(Command::Restart {
        profile_id: None,
        target: None,
    })
    .await
    .unwrap();
    assert!(!pending_restart(&svc).await);
}

#[tokio::test]
async fn reachable_verdict_carries_latency_until_restart() {
    let (_d, svc, _core) = running_first_of_two().await;

    svc.dispatch(Command::ProbeConnection).await.unwrap();
    let status = svc.current_status().await.unwrap();
    assert_eq!(status.service.state, RunState::Connected);
    assert!(status.latency_ms.is_some());

    // A restart replaces the core: the old verdict and its latency are dropped.
    svc.dispatch(Command::Restart {
        profile_id: None,
        target: None,
    })
    .await
    .unwrap();
    let status = svc.current_status().await.unwrap();
    assert_eq!(status.service.state, RunState::Connecting);
    assert_eq!(status.latency_ms, None);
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
    svc.dispatch(Command::Start {
        profile_id: None,
        target: None,
    })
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
        target: None,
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
        target: None,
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
    let mut state = crate::state::read_app_state(svc.platform()).await.unwrap();
    state.profiles[0].meta_mut().id = "a2".into();
    state.set_active_profile(Some("a2".into()));
    crate::state::write_app_state(svc.platform(), &state)
        .await
        .unwrap();
    svc.note_state_saved(&state).await;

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
        async move { svc.probe_and_store().await }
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
async fn a_probe_from_a_replaced_generation_cannot_store_its_verdict() {
    let (_d, svc, core) = running_first_of_two().await;
    core.hold.store(true, Ordering::SeqCst);
    let old_probe = tokio::spawn({
        let svc = Arc::clone(&svc);
        async move { svc.probe_and_store().await }
    });
    tokio::time::timeout(Duration::from_secs(5), core.entered.notified())
        .await
        .expect("probe reached the core");
    svc.note_data_path_stopped();
    core.release.notify_one();
    let (verdict, changed) = old_probe.await.unwrap();
    assert!(!changed);
    assert_eq!(verdict, status::ProbeVerdict::default());
    assert_eq!(
        svc.connectivity.lock().unwrap().connectivity,
        status::Connectivity::Unknown
    );
}

#[tokio::test]
async fn stop_does_not_clear_os_proxy_or_verdict_until_the_core_is_down() {
    let (platform, _d) = RecordingPlatform::new();
    seed_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.dispatch(Command::Start {
        profile_id: None,
        target: None,
    })
    .await
    .unwrap();
    platform.calls.lock().unwrap().clear();
    platform.fail_stop.store(true, Ordering::SeqCst);
    assert!(svc.dispatch(Command::Stop).await.is_err());
    assert!(
        !platform
            .calls
            .lock()
            .unwrap()
            .iter()
            .any(|c| c == "clear_os_proxy")
    );
    assert!(svc.running_config.lock().unwrap().is_some());
}

#[tokio::test]
async fn cancelling_a_queued_selection_leaves_the_preference_unchanged() {
    let (platform, _d) = RecordingPlatform::new();
    seed_group(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    start_group_core(&svc, &platform).await;
    let serializer = svc.serialize.lock().await;
    let queued = tokio::spawn({
        let svc = Arc::clone(&svc);
        async move {
            svc.dispatch(Command::SelectProxyGroupMember {
                group_id: "grp-1".into(),
                member_key: Some("k2".into()),
            })
            .await
        }
    });
    tokio::task::yield_now().await;
    queued.abort();
    assert!(queued.await.unwrap_err().is_cancelled());
    drop(serializer);
    let state = crate::state::read_app_state(&*platform).await.unwrap();
    assert_eq!(
        state.proxy_groups[0].selected_member_key.as_deref(),
        Some("k1")
    );
    assert_eq!(
        group_runtime_of(&svc.current_status().await.unwrap(), "grp-1")
            .desired_member_key
            .as_deref(),
        Some("k1")
    );
}

#[tokio::test]
async fn singbox_manual_start_applies_the_desired_launch_selection() {
    let (platform, _d) = RecordingPlatform::new();
    seed_group(&platform).await;
    let mut state = crate::state::read_app_state(&*platform).await.unwrap();
    state.proxy_groups[0].engine = CoreEngine::SingBox;
    state.proxy_groups[0].selected_member_key = Some("k2".into());
    state
        .settings
        .core_by_protocol
        .insert(kasumi_core::profile::Protocol::Vless, CoreEngine::SingBox);
    crate::state::write_app_state(&*platform, &state)
        .await
        .unwrap();
    let svc = Service::new(platform as Arc<dyn Platform>).await;
    svc.dispatch(Command::Start {
        profile_id: None,
        target: Some(ActiveTarget::proxy_group("grp-1")),
    })
    .await
    .unwrap();
    let status = svc.current_status().await.unwrap();
    let runtime = group_runtime_of(&status, "grp-1");
    assert_eq!(runtime.desired_member_key.as_deref(), Some("k2"));
    assert_eq!(runtime.effective_member_key.as_deref(), Some("k2"));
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
    svc.dispatch(Command::Start {
        profile_id: None,
        target: None,
    })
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
        Response::Status(s) => s.state,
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
    svc.dispatch(Command::Start {
        profile_id: None,
        target: None,
    })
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
    svc.dispatch(Command::Start {
        profile_id: None,
        target: None,
    })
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
    svc.dispatch(Command::Start {
        profile_id: None,
        target: None,
    })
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

async fn seed_group(platform: &RecordingPlatform) {
    let mut p1 = sample_vless();
    p1.meta_mut().id = "p1".into();
    let mut p2 = crate::testutil::vless_at(8443);
    p2.meta_mut().id = "p2".into();

    let group = kasumi_core::proxy_group::ProxyGroup {
        id: "grp-1".into(),
        name: "Group 1".into(),
        engine: CoreEngine::Xray,
        origin: kasumi_core::proxy_group::ProxyGroupOrigin::User,
        mode: kasumi_core::proxy_group::ProxyGroupMode::Manual,
        membership: kasumi_core::proxy_group::ProxyGroupMembership::Explicit,
        members: vec![
            kasumi_core::proxy_group::ProxyGroupMember {
                key: "k1".into(),
                profile_id: Some("p1".into()),
                identity: kasumi_core::proxy_group::ProfileIdentity::from_profile(&p1).unwrap(),
                source_tag: None,
            },
            kasumi_core::proxy_group::ProxyGroupMember {
                key: "k2".into(),
                profile_id: Some("p2".into()),
                identity: kasumi_core::proxy_group::ProfileIdentity::from_profile(&p2).unwrap(),
                source_tag: None,
            },
        ],
        selected_member_key: Some("k1".into()),
        singbox_options: None,
    };

    let mut state = default_app_state();
    state.profiles = vec![p1, p2];
    state.proxy_groups = vec![group];
    state.active_target = Some(ActiveTarget::proxy_group("grp-1"));
    crate::state::write_app_state(platform, &state)
        .await
        .unwrap();
}

#[tokio::test]
async fn group_start_stop_restart_and_selection_lifecycle() {
    let (platform, _d) = RecordingPlatform::new();
    seed_group(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;

    let target = ActiveTarget::proxy_group("grp-1");
    // Start group
    svc.dispatch(Command::Start {
        profile_id: None,
        target: Some(target.clone()),
    })
    .await
    .unwrap();

    let status = svc.current_status().await.unwrap();
    assert_eq!(status.active_target, Some(target.clone()));
    let grp = status
        .groups
        .iter()
        .find(|g| g.group_id == "grp-1")
        .unwrap();
    assert_eq!(grp.desired_member_key.as_deref(), Some("k1"));
    assert_eq!(grp.effective_member_key.as_deref(), Some("k1"));
    assert!(!status.pending_restart);

    // Live selection of member k2
    svc.dispatch(Command::SelectProxyGroupMember {
        group_id: "grp-1".into(),
        member_key: Some("k2".into()),
    })
    .await
    .unwrap();

    let status_after = svc.current_status().await.unwrap();
    let grp_after = status_after
        .groups
        .iter()
        .find(|g| g.group_id == "grp-1")
        .unwrap();
    assert_eq!(grp_after.desired_member_key.as_deref(), Some("k2"));
    assert_eq!(grp_after.effective_member_key.as_deref(), Some("k2"));
    assert!(
        !status_after.pending_restart,
        "selection must not set pending_restart"
    );

    // Restart group
    svc.dispatch(Command::Restart {
        profile_id: None,
        target: Some(target),
    })
    .await
    .unwrap();

    // Stop
    svc.dispatch(Command::Stop).await.unwrap();
    let stopped_status = svc.current_status().await.unwrap();
    let stopped_grp = stopped_status
        .groups
        .iter()
        .find(|g| g.group_id == "grp-1")
        .unwrap();
    assert_eq!(
        stopped_grp.effective_member_key, None,
        "stopped group has no fabricated effective member"
    );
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
async fn group_structural_mutation_flags_pending_restart() {
    let (platform, _d) = RecordingPlatform::new();
    seed_group(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;

    let target = ActiveTarget::proxy_group("grp-1");
    svc.dispatch(Command::Start {
        profile_id: None,
        target: Some(target),
    })
    .await
    .unwrap();
    assert!(!pending_restart(&svc).await);

    // Selection does NOT flag pending_restart
    svc.dispatch(Command::SelectProxyGroupMember {
        group_id: "grp-1".into(),
        member_key: Some("k2".into()),
    })
    .await
    .unwrap();
    assert!(!pending_restart(&svc).await);

    // Adding a member is a structural change that flags pending_restart
    let mut p3 = sample_vless();
    p3.meta_mut().id = "p3".into();
    let mut state = crate::state::read_app_state(&*platform).await.unwrap();
    state.profiles.push(p3.clone());
    state.proxy_groups[0]
        .members
        .push(kasumi_core::proxy_group::ProxyGroupMember {
            key: "k3".into(),
            profile_id: Some("p3".into()),
            identity: kasumi_core::proxy_group::ProfileIdentity::from_profile(&p3).unwrap(),
            source_tag: None,
        });
    crate::state::write_app_state(&*platform, &state)
        .await
        .unwrap();
    svc.note_state_saved(&state).await;

    assert!(
        pending_restart(&svc).await,
        "structural group edit must flag pending_restart"
    );
}

#[tokio::test]
async fn a_member_added_before_restart_is_not_replaced_by_launch_fallback() {
    let (platform, _d) = RecordingPlatform::new();
    seed_group(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    let target = ActiveTarget::proxy_group("grp-1");
    svc.dispatch(Command::Start {
        profile_id: None,
        target: Some(target.clone()),
    })
    .await
    .unwrap();
    root_verdict_reachable(&svc, "k1");

    let mut p3 = sample_vless();
    p3.meta_mut().id = "p3".into();
    let mut state = crate::state::read_app_state(&*platform).await.unwrap();
    state.profiles.push(p3.clone());
    state.proxy_groups[0]
        .members
        .push(kasumi_core::proxy_group::ProxyGroupMember {
            key: "k3".into(),
            profile_id: Some("p3".into()),
            identity: kasumi_core::proxy_group::ProfileIdentity::from_profile(&p3).unwrap(),
            source_tag: None,
        });
    crate::state::write_app_state(&*platform, &state)
        .await
        .unwrap();
    svc.note_state_saved(&state).await;
    assert!(pending_restart(&svc).await);

    let (group_tag, original_override) = {
        let running = svc.running_config.lock().unwrap();
        let running = running.as_ref().unwrap();
        let group = running
            .control_session
            .as_ref()
            .unwrap()
            .groups
            .get("grp-1")
            .unwrap();
        let fake = platform.fake_xray.lock().unwrap();
        let fake = fake.as_ref().unwrap();
        (
            group.tag.clone(),
            fake.state
                .lock()
                .unwrap()
                .overrides
                .get(&group.tag)
                .cloned(),
        )
    };

    let err = svc
        .dispatch(Command::SelectProxyGroupMember {
            group_id: "grp-1".into(),
            member_key: Some("k3".into()),
        })
        .await
        .unwrap_err();
    assert!(err.0.contains("not materialized"), "{err:?}");
    assert!(err.0.contains("restart"), "{err:?}");
    let saved = crate::state::read_app_state(&*platform).await.unwrap();
    assert_eq!(
        saved.proxy_groups[0].selected_member_key.as_deref(),
        Some("k3")
    );
    let status = svc.current_status().await.unwrap();
    let runtime = group_runtime_of(&status, "grp-1");
    assert_eq!(runtime.desired_member_key.as_deref(), Some("k3"));
    assert_eq!(runtime.effective_member_key.as_deref(), Some("k1"));
    assert!(runtime.error.as_ref().unwrap().contains("not materialized"));
    assert!(!runtime.stale);
    assert_eq!(status.service.state, RunState::Connected);
    {
        let fake = platform.fake_xray.lock().unwrap();
        let fake = fake.as_ref().unwrap();
        assert_eq!(
            fake.state.lock().unwrap().overrides.get(&group_tag),
            original_override.as_ref()
        );
    }

    svc.spawn_group_watcher();
    tokio::time::sleep(Duration::from_millis(3500)).await;
    let status = svc.current_status().await.unwrap();
    let runtime = group_runtime_of(&status, "grp-1");
    assert_eq!(runtime.desired_member_key.as_deref(), Some("k3"));
    assert_eq!(runtime.effective_member_key.as_deref(), Some("k1"));
    assert!(runtime.error.as_ref().unwrap().contains("not materialized"));

    svc.dispatch(Command::Restart {
        profile_id: None,
        target: Some(target),
    })
    .await
    .unwrap();
    let status = svc.current_status().await.unwrap();
    let runtime = group_runtime_of(&status, "grp-1");
    assert_eq!(runtime.desired_member_key.as_deref(), Some("k3"));
    assert_eq!(runtime.effective_member_key.as_deref(), Some("k3"));
    assert!(runtime.error.is_none());
    assert!(!status.pending_restart);
}

#[tokio::test]
async fn a_member_with_a_deleted_profile_is_reported_as_unavailable_without_changing_the_runtime() {
    let (platform, _d) = RecordingPlatform::new();
    seed_group(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.dispatch(Command::Start {
        profile_id: None,
        target: Some(ActiveTarget::proxy_group("grp-1")),
    })
    .await
    .unwrap();
    svc.dispatch(Command::SelectProxyGroupMember {
        group_id: "grp-1".into(),
        member_key: Some("k2".into()),
    })
    .await
    .unwrap();

    let mut state = crate::state::read_app_state(&*platform).await.unwrap();
    state.profiles.retain(|profile| profile.meta().id != "p2");
    crate::state::write_app_state(&*platform, &state)
        .await
        .unwrap();
    svc.note_state_saved(&state).await;

    let err = svc
        .dispatch(Command::SelectProxyGroupMember {
            group_id: "grp-1".into(),
            member_key: Some("k2".into()),
        })
        .await
        .unwrap_err();
    assert!(err.0.contains("unavailable"), "{err:?}");
    assert!(err.0.contains("profile is missing"), "{err:?}");
    assert!(!err.0.contains("not materialized"), "{err:?}");
    let saved = crate::state::read_app_state(&*platform).await.unwrap();
    assert_eq!(
        saved.proxy_groups[0].selected_member_key.as_deref(),
        Some("k2")
    );
    let status = svc.current_status().await.unwrap();
    let runtime = group_runtime_of(&status, "grp-1");
    assert_eq!(runtime.desired_member_key.as_deref(), Some("k2"));
    assert_eq!(runtime.effective_member_key.as_deref(), Some("k2"));
    assert!(runtime.error.is_none());
}

#[tokio::test]
async fn root_member_change_invalidates_connectivity_verdict_but_secondary_does_not() {
    let (platform, _d) = RecordingPlatform::new();
    seed_group(&platform).await;

    // Add a secondary group
    let mut state = crate::state::read_app_state(&*platform).await.unwrap();
    let mut p3 = sample_vless();
    p3.meta_mut().id = "p3".into();
    let mut p4 = sample_vless();
    p4.meta_mut().id = "p4".into();
    let sec_group = kasumi_core::proxy_group::ProxyGroup {
        id: "grp-2".into(),
        name: "Group 2".into(),
        engine: CoreEngine::Xray,
        origin: kasumi_core::proxy_group::ProxyGroupOrigin::User,
        mode: kasumi_core::proxy_group::ProxyGroupMode::Manual,
        membership: kasumi_core::proxy_group::ProxyGroupMembership::Explicit,
        members: vec![
            kasumi_core::proxy_group::ProxyGroupMember {
                key: "k3".into(),
                profile_id: Some("p3".into()),
                identity: kasumi_core::proxy_group::ProfileIdentity::from_profile(&p3).unwrap(),
                source_tag: None,
            },
            kasumi_core::proxy_group::ProxyGroupMember {
                key: "k4".into(),
                profile_id: Some("p4".into()),
                identity: kasumi_core::proxy_group::ProfileIdentity::from_profile(&p4).unwrap(),
                source_tag: None,
            },
        ],
        selected_member_key: Some("k3".into()),
        singbox_options: None,
    };
    state.profiles.extend(vec![p3, p4]);
    state.proxy_groups.push(sec_group);
    state.settings.routing_mode = kasumi_core::state::RoutingMode::Rules;
    state.routing_rules = vec![kasumi_core::state::RoutingRule {
        id: "to-secondary".into(),
        remarks: "Secondary".into(),
        enabled: true,
        target: kasumi_core::proxy_group::RouteTarget::ProxyGroup { id: "grp-2".into() },
        domain: Some(vec!["example.com".into()]),
        ip: None,
        port: None,
        network: None,
        protocol: None,
        process: None,
        package_name: None,
        source_ip: None,
    }];
    crate::state::write_app_state(&*platform, &state)
        .await
        .unwrap();

    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;

    // Start on root group grp-1
    let target = ActiveTarget::proxy_group("grp-1");
    svc.dispatch(Command::Start {
        profile_id: None,
        target: Some(target),
    })
    .await
    .unwrap();

    // Store a successful probe verdict for root member k1
    {
        let mut guard = svc.connectivity.lock().unwrap();
        *guard = status::ProbeVerdict {
            profile_id: None,
            target: Some(ActiveTarget::proxy_group("grp-1")),
            root_member_key: Some("k1".into()),
            connectivity: status::Connectivity::Reachable { latency_ms: 50 },
        };
    }
    assert_eq!(
        svc.current_status().await.unwrap().service.state,
        RunState::Connected
    );

    // Switching secondary group grp-2 does NOT invalidate root verdict
    svc.dispatch(Command::SelectProxyGroupMember {
        group_id: "grp-2".into(),
        member_key: Some("k4".into()),
    })
    .await
    .unwrap();
    assert_eq!(
        svc.current_status().await.unwrap().service.state,
        RunState::Connected,
        "secondary group switch must not invalidate root verdict"
    );

    // Switching root group grp-1 DOES invalidate root verdict -> Connecting
    svc.dispatch(Command::SelectProxyGroupMember {
        group_id: "grp-1".into(),
        member_key: Some("k2".into()),
    })
    .await
    .unwrap();
    assert_eq!(
        svc.current_status().await.unwrap().service.state,
        RunState::Connecting,
        "root group switch must invalidate verdict to Connecting"
    );
}

#[tokio::test]
async fn group_startup_verify_failure_tears_down_data_path() {
    let (platform, _d) = RecordingPlatform::new();
    seed_group(&platform).await;
    platform.fail_xray_verify.store(true, Ordering::SeqCst);
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;

    let target = ActiveTarget::proxy_group("grp-1");
    let err = svc
        .dispatch(Command::Start {
            profile_id: None,
            target: Some(target),
        })
        .await
        .unwrap_err();

    assert!(
        err.0.contains("startup selection verification failed"),
        "{}",
        err.0
    );

    // Platform must have stopped data path and cleared OS proxy
    let calls = platform.calls.lock().unwrap().clone();
    assert!(
        calls.iter().any(|c| c.contains("stop:keep=false")),
        "stop_data_path must be called: {calls:?}"
    );
    assert!(
        calls.iter().any(|c| c == "clear_os_proxy"),
        "clear_os_proxy must be called: {calls:?}"
    );
    assert!(!platform.running.load(Ordering::SeqCst));
}

async fn seed_auto_group(platform: &RecordingPlatform, engine: CoreEngine) {
    let mut p1 = sample_vless();
    p1.meta_mut().id = "p1".into();
    let mut p2 = sample_vless();
    p2.meta_mut().id = "p2".into();

    let group = kasumi_core::proxy_group::ProxyGroup {
        id: "grp-auto".into(),
        name: "Auto Group".into(),
        engine,
        origin: kasumi_core::proxy_group::ProxyGroupOrigin::User,
        mode: kasumi_core::proxy_group::ProxyGroupMode::AutoLatency,
        membership: kasumi_core::proxy_group::ProxyGroupMembership::Explicit,
        members: vec![
            kasumi_core::proxy_group::ProxyGroupMember {
                key: "k1".into(),
                profile_id: Some("p1".into()),
                identity: kasumi_core::proxy_group::ProfileIdentity::from_profile(&p1).unwrap(),
                source_tag: None,
            },
            kasumi_core::proxy_group::ProxyGroupMember {
                key: "k2".into(),
                profile_id: Some("p2".into()),
                identity: kasumi_core::proxy_group::ProfileIdentity::from_profile(&p2).unwrap(),
                source_tag: None,
            },
        ],
        selected_member_key: None,
        singbox_options: None,
    };

    let mut state = default_app_state();
    state.profiles = vec![p1, p2];
    state.proxy_groups = vec![group];
    state.active_target = Some(ActiveTarget::proxy_group("grp-auto"));
    crate::state::write_app_state(platform, &state)
        .await
        .unwrap();
}

#[tokio::test]
async fn select_member_twice_in_a_row_applies_second_selection() {
    let (platform, _d) = RecordingPlatform::new();
    seed_group(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;

    let target = ActiveTarget::proxy_group("grp-1");
    svc.dispatch(Command::Start {
        profile_id: None,
        target: Some(target),
    })
    .await
    .unwrap();

    let status = svc.current_status().await.unwrap();
    let grp = status
        .groups
        .iter()
        .find(|g| g.group_id == "grp-1")
        .unwrap();
    assert_eq!(grp.effective_member_key.as_deref(), Some("k1"));

    // First selection
    svc.dispatch(Command::SelectProxyGroupMember {
        group_id: "grp-1".into(),
        member_key: Some("k2".into()),
    })
    .await
    .unwrap();

    let status_mid = svc.current_status().await.unwrap();
    let grp_mid = status_mid
        .groups
        .iter()
        .find(|g| g.group_id == "grp-1")
        .unwrap();
    assert_eq!(grp_mid.effective_member_key.as_deref(), Some("k2"));

    // Second selection in a row
    svc.dispatch(Command::SelectProxyGroupMember {
        group_id: "grp-1".into(),
        member_key: Some("k1".into()),
    })
    .await
    .unwrap();

    let status_end = svc.current_status().await.unwrap();
    let grp_end = status_end
        .groups
        .iter()
        .find(|g| g.group_id == "grp-1")
        .unwrap();
    assert_eq!(
        grp_end.effective_member_key.as_deref(),
        Some("k1"),
        "second selection in a row must apply and update effective_member_key"
    );
}

#[tokio::test]
async fn watchdog_does_not_restart_plain_profile_when_unrelated_group_exists() {
    let (platform, _d) = RecordingPlatform::new();
    let mut p1 = sample_vless();
    p1.meta_mut().id = "p1".into();
    let group = kasumi_core::proxy_group::ProxyGroup {
        id: "unrelated-grp".into(),
        name: "Unrelated".into(),
        engine: CoreEngine::Xray,
        origin: kasumi_core::proxy_group::ProxyGroupOrigin::User,
        mode: kasumi_core::proxy_group::ProxyGroupMode::Manual,
        membership: kasumi_core::proxy_group::ProxyGroupMembership::Explicit,
        members: vec![kasumi_core::proxy_group::ProxyGroupMember {
            key: "k1".into(),
            profile_id: Some("p1".into()),
            identity: kasumi_core::proxy_group::ProfileIdentity::from_profile(&p1).unwrap(),
            source_tag: None,
        }],
        selected_member_key: Some("k1".into()),
        singbox_options: None,
    };
    let mut state = default_app_state();
    state.profiles = vec![p1];
    state.proxy_groups = vec![group];
    state.active_target = Some(ActiveTarget::profile("p1"));
    crate::state::write_app_state(&*platform, &state)
        .await
        .unwrap();

    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;

    // Start plain profile
    svc.dispatch(Command::Start {
        profile_id: Some("p1".into()),
        target: Some(ActiveTarget::profile("p1")),
    })
    .await
    .unwrap();

    platform.calls.lock().unwrap().clear();

    svc.spawn_watchdog();
    tokio::time::sleep(Duration::from_millis(5200)).await;

    let calls = platform.calls.lock().unwrap().clone();
    assert!(
        !calls
            .iter()
            .any(|c| c.contains("start:") || c.contains("stop:")),
        "watchdog must not restart plain profile when unrelated group is in state: {calls:?}"
    );
}

#[tokio::test]
async fn watchdog_deliberately_restarts_surviving_group_core_without_session() {
    let (platform, _d) = RecordingPlatform::new();
    seed_group(&platform).await;

    // Simulate surviving group core: engine is up, but backend's running_config is None
    platform.running.store(true, Ordering::SeqCst);
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    assert!(svc.running_config.lock().unwrap().is_none());

    platform.calls.lock().unwrap().clear();

    svc.spawn_watchdog();
    tokio::time::sleep(Duration::from_millis(5500)).await;

    let calls = platform.calls.lock().unwrap().clone();
    assert!(
        calls.iter().any(|c| c.contains("start:")),
        "watchdog must deliberately restart surviving group core: {calls:?}"
    );
    let has_session = svc
        .running_config
        .lock()
        .unwrap()
        .as_ref()
        .and_then(|r| r.control_session.clone())
        .is_some();
    assert!(
        has_session,
        "restarted core must acquire live control session"
    );
}

#[tokio::test]
async fn auto_group_startup_read_failure_records_error_without_fabricating_member() {
    let (platform, _d) = RecordingPlatform::new();
    seed_auto_group(&platform, CoreEngine::SingBox).await;
    platform
        .fail_singbox_group_get
        .store(true, Ordering::SeqCst);
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;

    let target = ActiveTarget::proxy_group("grp-auto");
    svc.dispatch(Command::Start {
        profile_id: None,
        target: Some(target),
    })
    .await
    .unwrap();

    assert!(platform.running.load(Ordering::SeqCst));
    let status = svc.current_status().await.unwrap();
    let grp = status
        .groups
        .iter()
        .find(|g| g.group_id == "grp-auto")
        .unwrap();
    assert_eq!(
        grp.effective_member_key, None,
        "failed initial read must not fabricate effective member"
    );
    assert!(grp.stale, "failed initial read must mark stale=true");
    assert!(grp.error.is_some(), "failed initial read must record error");
}

#[tokio::test]
async fn watcher_control_read_failure_marks_stale_and_preserves_last_effective_without_reemitting()
{
    let (platform, _d) = RecordingPlatform::new();
    seed_group(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;

    let target = ActiveTarget::proxy_group("grp-1");
    svc.dispatch(Command::Start {
        profile_id: None,
        target: Some(target),
    })
    .await
    .unwrap();

    let status = svc.current_status().await.unwrap();
    let grp = status
        .groups
        .iter()
        .find(|g| g.group_id == "grp-1")
        .unwrap();
    assert_eq!(grp.effective_member_key.as_deref(), Some("k1"));
    assert!(!grp.stale);
    assert!(grp.error.is_none());

    let mut rx = svc.subscribe();

    // Force error in fake xray server
    let fake_xray = platform
        .fake_xray
        .lock()
        .unwrap()
        .as_ref()
        .unwrap()
        .state
        .clone();
    fake_xray.lock().unwrap().force_error = true;

    svc.spawn_group_watcher();

    // Tick 1 (~3.5s): watcher polls, encounters error, updates runtime to stale=true + error, emits status
    tokio::time::sleep(Duration::from_millis(3500)).await;

    let received = tokio::time::timeout(Duration::from_millis(500), rx.recv()).await;
    assert!(
        received.is_ok(),
        "status must be emitted on error transition"
    );
    match received.unwrap().unwrap() {
        PushFrame::Status { value } => {
            let grp = value.groups.iter().find(|g| g.group_id == "grp-1").unwrap();
            assert_eq!(
                grp.effective_member_key.as_deref(),
                Some("k1"),
                "control read failure must preserve last known effective for display"
            );
            assert!(grp.stale, "control read failure must mark stale=true");
            assert!(
                grp.error.is_some(),
                "control read failure must record error"
            );
        }
        other => panic!("expected PushFrame::Status, got {other:?}"),
    }

    // Tick 2 (~3.5s): persistent unchanged polling error
    tokio::time::sleep(Duration::from_millis(3500)).await;

    let second_rx = tokio::time::timeout(Duration::from_millis(500), rx.recv()).await;
    assert!(
        second_rx.is_err(),
        "unchanged persistent polling error must not re-emit status: {second_rx:?}"
    );

    // Restore fake server to healthy
    fake_xray.lock().unwrap().force_error = false;

    // Tick 3: recovery transition must emit status
    tokio::time::sleep(Duration::from_millis(3500)).await;

    let recovery_rx = tokio::time::timeout(Duration::from_millis(500), rx.recv()).await;
    assert!(
        recovery_rx.is_ok(),
        "status must be emitted on recovery transition"
    );
    match recovery_rx.unwrap().unwrap() {
        PushFrame::Status { value } => {
            let grp = value.groups.iter().find(|g| g.group_id == "grp-1").unwrap();
            assert_eq!(grp.effective_member_key.as_deref(), Some("k1"));
            assert!(!grp.stale, "recovered read must mark stale=false");
            assert!(grp.error.is_none(), "recovered read must clear error");
        }
        other => panic!("expected PushFrame::Status, got {other:?}"),
    }
}

#[tokio::test]
async fn auto_group_effective_member_change_propagates_via_watcher() {
    let (platform, _d) = RecordingPlatform::new();
    seed_auto_group(&platform, CoreEngine::SingBox).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;

    let target = ActiveTarget::proxy_group("grp-auto");
    svc.dispatch(Command::Start {
        profile_id: None,
        target: Some(target),
    })
    .await
    .unwrap();

    let fake_singbox = platform
        .fake_singbox
        .lock()
        .unwrap()
        .as_ref()
        .unwrap()
        .state
        .clone();

    // Initially fake singbox has no selected tag, effective member is None (not fabricated)
    let initial_status = svc.current_status().await.unwrap();
    let grp = initial_status
        .groups
        .iter()
        .find(|g| g.group_id == "grp-auto")
        .unwrap();
    assert_eq!(grp.effective_member_key, None);

    let mut rx = svc.subscribe();

    // Now fake singbox native state selects member 2 tag
    let singbox_cfg = crate::fs::read_text(&platform.paths().singbox_config)
        .await
        .unwrap();
    let cfg_json: serde_json::Value = serde_json::from_str(&singbox_cfg).unwrap();
    let outbounds = cfg_json
        .get("outbounds")
        .and_then(|o| o.as_array())
        .unwrap();
    let group_outbound = outbounds
        .iter()
        .find(|o| o.get("type").and_then(|t| t.as_str()) == Some("urltest"))
        .unwrap();
    let group_tag = group_outbound
        .get("tag")
        .and_then(|t| t.as_str())
        .unwrap()
        .to_string();
    let member_outbounds: Vec<String> = group_outbound
        .get("outbounds")
        .and_then(|o| o.as_array())
        .unwrap()
        .iter()
        .filter_map(|t| t.as_str().map(String::from))
        .collect();
    let member_2_tag = member_outbounds[1].clone();

    fake_singbox
        .lock()
        .unwrap()
        .selected
        .insert(group_tag, member_2_tag);

    svc.spawn_group_watcher();

    // Wait for watcher poll tick (~3.5s)
    tokio::time::sleep(Duration::from_millis(3500)).await;

    let received = tokio::time::timeout(Duration::from_millis(500), rx.recv()).await;
    assert!(
        received.is_ok(),
        "status must be pushed when effective member changes"
    );
    let status = svc.current_status().await.unwrap();
    let grp = status
        .groups
        .iter()
        .find(|g| g.group_id == "grp-auto")
        .unwrap();
    assert_eq!(
        grp.effective_member_key.as_deref(),
        Some("k2"),
        "watcher must propagate Auto effective member change"
    );
}

#[tokio::test]
async fn xray_auto_watcher_follows_native_principle_target_on_equal_delays() {
    let (platform, _d) = RecordingPlatform::new();
    seed_auto_group(&platform, CoreEngine::Xray).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.dispatch(Command::Start {
        profile_id: None,
        target: Some(ActiveTarget::proxy_group("grp-auto")),
    })
    .await
    .unwrap();

    let (group_tag, member_tags, is_root) = {
        let running = svc.running_config.lock().unwrap();
        let group = running
            .as_ref()
            .unwrap()
            .control_session
            .as_ref()
            .unwrap()
            .groups
            .get("grp-auto")
            .unwrap();
        (
            group.tag.clone(),
            group
                .members
                .iter()
                .map(|member| member.tag.clone())
                .collect::<Vec<_>>(),
            group.is_root,
        )
    };
    assert!(is_root);
    let initial = svc.current_status().await.unwrap();
    assert_eq!(
        group_runtime_of(&initial, "grp-auto").effective_member_key,
        None
    );
    let fake = platform
        .fake_xray
        .lock()
        .unwrap()
        .as_ref()
        .unwrap()
        .state
        .clone();
    {
        let mut state = fake.lock().unwrap();
        state
            .principle_targets
            .insert(group_tag.clone(), member_tags[0].clone());
        let now_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        state.observatory_statuses = member_tags
            .iter()
            .map(|tag| crate::group_control::xray_api::OutboundStatus {
                alive: true,
                delay: 10,
                last_error_reason: String::new(),
                outbound_tag: tag.clone(),
                last_seen_time: now_secs,
                last_try_time: now_secs,
                health_ping: None,
            })
            .collect();
    }
    let mut rx = svc.subscribe();
    svc.spawn_group_watcher();
    let status = tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("the watcher must observe the first native principle target")
        .unwrap();
    let PushFrame::Status { value } = status else {
        panic!("expected a status push");
    };
    assert_eq!(
        group_runtime_of(&value, "grp-auto")
            .effective_member_key
            .as_deref(),
        Some("k1")
    );
    {
        let mut guard = svc.connectivity.lock().unwrap();
        *guard = status::ProbeVerdict {
            profile_id: None,
            target: Some(ActiveTarget::proxy_group("grp-auto")),
            root_member_key: Some("k1".into()),
            connectivity: status::Connectivity::Reachable { latency_ms: 40 },
        };
    }
    fake.lock()
        .unwrap()
        .principle_targets
        .insert(group_tag, member_tags[1].clone());

    let status = tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("the watcher must observe the changed native principle target")
        .unwrap();
    let PushFrame::Status { value } = status else {
        panic!("expected a status push");
    };
    let runtime = group_runtime_of(&value, "grp-auto");
    assert_eq!(runtime.effective_member_key.as_deref(), Some("k2"));
    assert!(!runtime.stale);
    assert!(runtime.error.is_none());
    assert!(
        runtime
            .members
            .iter()
            .all(|member| { member.alive == Some(true) && member.delay_ms == Some(10) })
    );
    assert_eq!(
        svc.connectivity.lock().unwrap().connectivity,
        status::Connectivity::Unknown,
        "a native root member change must invalidate the old verdict"
    );
}

async fn start_group_core(svc: &Service, platform: &RecordingPlatform) {
    seed_group(platform).await;
    svc.dispatch(Command::Start {
        profile_id: None,
        target: Some(ActiveTarget::proxy_group("grp-1")),
    })
    .await
    .unwrap();
}

fn root_verdict_reachable(svc: &Service, member: &str) {
    let mut guard = svc.connectivity.lock().unwrap();
    *guard = status::ProbeVerdict {
        profile_id: None,
        target: Some(ActiveTarget::proxy_group("grp-1")),
        root_member_key: Some(member.to_string()),
        connectivity: status::Connectivity::Reachable { latency_ms: 40 },
    };
}

fn group_runtime_of<'a>(
    status: &'a kasumi_core::contract::ServiceStatus,
    id: &str,
) -> &'a kasumi_core::contract::GroupRuntime {
    status.groups.iter().find(|g| g.group_id == id).unwrap()
}

#[tokio::test]
async fn a_transient_service_state_error_keeps_the_running_path_and_verdict() {
    let (platform, _d) = RecordingPlatform::new();
    seed_group(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    start_group_core(&svc, &platform).await;

    root_verdict_reachable(&svc, "k1");
    let generation = svc.data_path_generation.load(Ordering::SeqCst);

    platform.fail_service_state.store(true, Ordering::SeqCst);
    let mut offload_bypass = false;
    let mut last_running_generation = None;
    svc.watchdog_tick(&mut offload_bypass, &mut last_running_generation)
        .await;

    {
        let running = svc.running_config.lock().unwrap();
        let running = running.as_ref().unwrap();
        assert!(
            running.control_session.is_some(),
            "a probe error must not read as a stopped core"
        );
        assert_eq!(running.generation, generation);
    }
    assert_eq!(
        svc.connectivity.lock().unwrap().root_member_key.as_deref(),
        Some("k1"),
        "a probe error must not drop the stored verdict"
    );

    // The probe recovers and a later selection still applies to the same core.
    platform.fail_service_state.store(false, Ordering::SeqCst);
    svc.dispatch(Command::SelectProxyGroupMember {
        group_id: "grp-1".into(),
        member_key: Some("k2".into()),
    })
    .await
    .unwrap();
    let status = svc.current_status().await.unwrap();
    let grp = group_runtime_of(&status, "grp-1");
    assert_eq!(grp.effective_member_key.as_deref(), Some("k2"));
    assert!(!status.pending_restart);
}

#[tokio::test]
async fn a_real_stop_transition_clears_the_running_path_once_confirmed() {
    let (platform, _d) = RecordingPlatform::new();
    seed_group(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    start_group_core(&svc, &platform).await;

    root_verdict_reachable(&svc, "k1");
    let generation = svc.data_path_generation.load(Ordering::SeqCst);

    // The platform stopped the core through a path this process queued.
    platform.running.store(false, Ordering::SeqCst);
    let mut offload_bypass = false;
    let mut last_running_generation = None;
    svc.watchdog_tick(&mut offload_bypass, &mut last_running_generation)
        .await;

    assert!(svc.running_config.lock().unwrap().is_none());
    assert!(
        svc.data_path_generation.load(Ordering::SeqCst) > generation,
        "a confirmed stop must drop verdicts for in-flight probes"
    );
    assert_eq!(
        svc.connectivity.lock().unwrap().connectivity,
        status::Connectivity::Unknown
    );
}

#[tokio::test]
async fn a_selection_during_a_watcher_poll_is_not_regressed_by_the_poll() {
    let (platform, _d) = RecordingPlatform::new();
    seed_group(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    start_group_core(&svc, &platform).await;

    let fake_xray = platform
        .fake_xray
        .lock()
        .unwrap()
        .as_ref()
        .unwrap()
        .state
        .clone();
    fake_xray.lock().unwrap().hold_balancer_get = true;

    svc.spawn_group_watcher();

    let (entered, release) = {
        let state = fake_xray.lock().unwrap();
        (
            state.balancer_get_entered.clone(),
            state.balancer_get_release.clone(),
        )
    };
    tokio::time::timeout(Duration::from_secs(5), entered.notified())
        .await
        .expect("the watcher should reach the in-flight balancer read");

    // The switch runs and verifies while the watcher's read is parked, having
    // captured the pre-switch member.
    svc.dispatch(Command::SelectProxyGroupMember {
        group_id: "grp-1".into(),
        member_key: Some("k2".into()),
    })
    .await
    .unwrap();
    let status = svc.current_status().await.unwrap();
    let grp = group_runtime_of(&status, "grp-1");
    assert_eq!(grp.effective_member_key.as_deref(), Some("k2"));
    assert!(!grp.stale);

    release.notify_waiters();
    tokio::time::sleep(Duration::from_millis(500)).await;

    let status = svc.current_status().await.unwrap();
    let grp = group_runtime_of(&status, "grp-1");
    assert_eq!(
        grp.effective_member_key.as_deref(),
        Some("k2"),
        "a poll that straddled the switch must not regress the applied member"
    );
    assert!(!grp.stale);
    assert!(grp.error.is_none());
}

#[tokio::test]
async fn lost_session_recovery_does_not_restart_a_core_that_since_acquired_a_session() {
    let (platform, _d) = RecordingPlatform::new();
    seed_group(&platform).await;

    // A start is in flight on a platform that already reports a live core.
    platform.running.store(true, Ordering::SeqCst);
    platform.hold_start.store(true, Ordering::SeqCst);
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    let generation = svc.data_path_generation.load(Ordering::SeqCst);

    let start = {
        let svc = Arc::clone(&svc);
        tokio::spawn(async move {
            svc.dispatch(Command::Start {
                profile_id: None,
                target: Some(ActiveTarget::proxy_group("grp-1")),
            })
            .await
            .unwrap();
        })
    };
    tokio::time::timeout(Duration::from_secs(5), platform.entered.notified())
        .await
        .expect("the start should park inside the platform");
    // Mid-start the platform reports a coming-up core with a record that claims
    // nothing yet.
    platform.running.store(true, Ordering::SeqCst);

    let sample = watchdog_sample(&svc).await;
    assert!(svc.needs_group_session(&sample).await);

    // The start completes and acquires the control session.
    platform.release.notify_one();
    start.await.unwrap();

    // The stale sample must not restart the core that just got its session.
    assert!(
        !svc.recover_lost_group_session(&sample, generation).await,
        "a sample from before the start must not restart the acquired session"
    );
    let generation = svc.data_path_generation.load(Ordering::SeqCst);
    let sample = watchdog_sample(&svc).await;
    assert!(
        !svc.recover_lost_group_session(&sample, generation).await,
        "a core with a live session needs no restart"
    );
    let calls = platform.calls.lock().unwrap().clone();
    assert_eq!(
        calls.iter().filter(|c| c.starts_with("start:")).count(),
        1,
        "only the user's start ran: {calls:?}"
    );
    assert!(
        svc.running_config
            .lock()
            .unwrap()
            .as_ref()
            .and_then(|r| r.control_session.clone())
            .is_some()
    );
}

#[tokio::test]
async fn lost_session_recovery_does_not_revive_a_core_the_user_stopped() {
    let (platform, _d) = RecordingPlatform::new();
    seed_group(&platform).await;

    // A surviving group-bearing core with no control session.
    platform.running.store(true, Ordering::SeqCst);
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    let sample = watchdog_sample(&svc).await;
    let generation = svc.data_path_generation.load(Ordering::SeqCst);
    assert!(svc.needs_group_session(&sample).await);

    platform.calls.lock().unwrap().clear();

    // The user's stop is queued ahead of the recovery.
    let lock = svc.serialize.lock().await;
    let recovery = {
        let svc = Arc::clone(&svc);
        let sample = sample.clone();
        tokio::spawn(async move { svc.recover_lost_group_session(&sample, generation).await })
    };
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(!recovery.is_finished(), "the recovery waits for the stop");

    platform.running.store(false, Ordering::SeqCst);
    drop(lock);

    assert!(
        !recovery.await.unwrap(),
        "the recovery must not revive the core after a queued stop"
    );
    let calls = platform.calls.lock().unwrap().clone();
    assert!(
        !calls.iter().any(|c| c.starts_with("start:")),
        "no start may run: {calls:?}"
    );
}

#[tokio::test]
async fn a_profile_core_routing_through_a_group_restarts_to_regain_control() {
    let (platform, _d) = RecordingPlatform::new();
    seed_group(&platform).await;
    let mut state = crate::state::read_app_state(&*platform).await.unwrap();
    state.active_target = Some(ActiveTarget::profile("p1"));
    state.settings.routing_mode = kasumi_core::state::RoutingMode::Rules;
    state.routing_rules = vec![kasumi_core::state::RoutingRule {
        id: "r1".into(),
        remarks: "r1".into(),
        enabled: true,
        target: kasumi_core::proxy_group::RouteTarget::ProxyGroup { id: "grp-1".into() },
        domain: Some(vec!["example.com".into()]),
        ip: None,
        port: None,
        network: None,
        protocol: None,
        process: None,
        package_name: None,
        source_ip: None,
    }];
    crate::state::write_app_state(&*platform, &state)
        .await
        .unwrap();

    // A profile-rooted core survived a backend restart; its route still targets the group.
    platform.running.store(true, Ordering::SeqCst);
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    let sample = watchdog_sample(&svc).await;
    assert!(
        svc.needs_group_session(&sample).await,
        "a profile core whose enabled rule targets a group needs control"
    );

    platform.calls.lock().unwrap().clear();
    svc.spawn_watchdog();
    tokio::time::sleep(Duration::from_millis(5500)).await;

    let calls = platform.calls.lock().unwrap().clone();
    assert!(
        calls.iter().any(|c| c.starts_with("start:")),
        "the surviving profile-rooted core must be restarted for control: {calls:?}"
    );
    assert!(
        svc.running_config
            .lock()
            .unwrap()
            .as_ref()
            .and_then(|r| r.control_session.clone())
            .is_some()
    );
}

#[tokio::test]
async fn an_auto_group_startup_health_failure_is_reported_not_presented_as_fresh() {
    let (platform, _d) = RecordingPlatform::new();
    seed_auto_group(&platform, CoreEngine::Xray).await;
    platform.fail_xray_observatory.store(true, Ordering::SeqCst);
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;

    svc.dispatch(Command::Start {
        profile_id: None,
        target: Some(ActiveTarget::proxy_group("grp-auto")),
    })
    .await
    .unwrap();

    assert!(platform.running.load(Ordering::SeqCst));
    let status = svc.current_status().await.unwrap();
    let grp = group_runtime_of(&status, "grp-auto");
    assert_eq!(grp.effective_member_key, None);
    assert!(grp.stale, "a failed health read must not look fresh");
    assert!(
        grp.error.is_some(),
        "a failed health read must record its error"
    );
    assert!(
        grp.members.iter().all(|m| m.alive.is_none()),
        "a failed health read must not present members as healthy"
    );
}

#[tokio::test]
async fn a_poll_that_no_longer_resolves_an_effective_member_marks_it_stale() {
    let (platform, _d) = RecordingPlatform::new();
    seed_auto_group(&platform, CoreEngine::SingBox).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;

    svc.dispatch(Command::Start {
        profile_id: None,
        target: Some(ActiveTarget::proxy_group("grp-auto")),
    })
    .await
    .unwrap();

    let fake_singbox = platform
        .fake_singbox
        .lock()
        .unwrap()
        .as_ref()
        .unwrap()
        .state
        .clone();

    let singbox_cfg = crate::fs::read_text(&platform.paths.singbox_config)
        .await
        .unwrap();
    let cfg_json: serde_json::Value = serde_json::from_str(&singbox_cfg).unwrap();
    let group_tag = cfg_json
        .get("outbounds")
        .and_then(|o| o.as_array())
        .unwrap()
        .iter()
        .find(|o| o.get("type").and_then(|t| t.as_str()) == Some("urltest"))
        .unwrap()
        .get("tag")
        .and_then(|t| t.as_str())
        .unwrap()
        .to_string();
    let member_tags: Vec<String> = cfg_json
        .get("outbounds")
        .and_then(|o| o.as_array())
        .unwrap()
        .iter()
        .find(|o| o.get("type").and_then(|t| t.as_str()) == Some("urltest"))
        .unwrap()
        .get("outbounds")
        .and_then(|o| o.as_array())
        .unwrap()
        .iter()
        .filter_map(|t| t.as_str().map(String::from))
        .collect();

    fake_singbox
        .lock()
        .unwrap()
        .selected
        .insert(group_tag.clone(), member_tags[1].clone());

    let mut rx = svc.subscribe();
    svc.spawn_group_watcher();
    tokio::time::sleep(Duration::from_millis(3500)).await;
    tokio::time::timeout(Duration::from_secs(2), rx.recv())
        .await
        .expect("the first poll must push the observed member")
        .expect("the status channel must be live");
    let status = svc.current_status().await.unwrap();
    let grp = group_runtime_of(&status, "grp-auto");
    assert_eq!(grp.effective_member_key.as_deref(), Some("k2"));
    assert!(!grp.stale);

    // The core loses its selection: an unresolved group must not keep showing the
    // previous member as verified.
    fake_singbox.lock().unwrap().selected.remove(&group_tag);
    tokio::time::sleep(Duration::from_millis(3500)).await;
    let received = tokio::time::timeout(Duration::from_millis(500), rx.recv()).await;
    assert!(
        received.is_ok(),
        "the unresolved group must push a status change"
    );
    match received.unwrap().unwrap() {
        PushFrame::Status { value } => {
            let grp = group_runtime_of(&value, "grp-auto");
            assert_eq!(
                grp.effective_member_key.as_deref(),
                Some("k2"),
                "the last known member is retained only as stale display data"
            );
            assert!(grp.stale);
            assert!(grp.error.is_some());
        }
        other => panic!("expected PushFrame::Status, got {other:?}"),
    }
}

#[tokio::test]
async fn a_failed_selection_verification_keeps_desired_and_marks_the_runtime_stale() {
    let (platform, _d) = RecordingPlatform::new();
    seed_group(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    start_group_core(&svc, &platform).await;

    let fake_xray = platform
        .fake_xray
        .lock()
        .unwrap()
        .as_ref()
        .unwrap()
        .state
        .clone();

    root_verdict_reachable(&svc, "k1");
    assert_eq!(
        svc.current_status().await.unwrap().service.state,
        RunState::Connected
    );

    // The native switch succeeds, but the read-back no longer matches.
    fake_xray.lock().unwrap().readback_mismatch = true;

    let err = svc
        .dispatch(Command::SelectProxyGroupMember {
            group_id: "grp-1".into(),
            member_key: Some("k2".into()),
        })
        .await
        .unwrap_err();
    assert!(
        err.0.contains("failed to switch member"),
        "unexpected error: {}",
        err.0
    );

    let status = svc.current_status().await.unwrap();
    let grp = group_runtime_of(&status, "grp-1");
    assert_eq!(
        grp.desired_member_key.as_deref(),
        Some("k2"),
        "the desired preference stays persisted"
    );
    assert_eq!(
        grp.effective_member_key.as_deref(),
        Some("k1"),
        "the last verified member stays for display"
    );
    assert!(grp.stale, "the core may already use the new member");
    assert!(grp.error.is_some());

    // The old member's verdict no longer certifies the connection.
    assert_eq!(
        svc.current_status().await.unwrap().service.state,
        RunState::Connecting
    );

    // Verification recovers: a retry applies and clears the staleness.
    fake_xray.lock().unwrap().readback_mismatch = false;
    svc.dispatch(Command::SelectProxyGroupMember {
        group_id: "grp-1".into(),
        member_key: Some("k2".into()),
    })
    .await
    .unwrap();
    let status = svc.current_status().await.unwrap();
    let grp = group_runtime_of(&status, "grp-1");
    assert_eq!(grp.effective_member_key.as_deref(), Some("k2"));
    assert!(!grp.stale);
    assert!(grp.error.is_none());
}

#[tokio::test]
async fn a_dead_group_control_api_recovers_only_after_persistent_failures() {
    let (platform, _d) = RecordingPlatform::new();
    seed_group(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    start_group_core(&svc, &platform).await;
    platform.fake_xray.lock().unwrap().take();
    svc.group_watcher_tick().await;
    assert!(
        svc.running_config
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .control_session
            .is_some()
    );
    svc.group_watcher_tick().await;
    assert!(
        svc.running_config
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .control_session
            .is_some()
    );
    svc.group_watcher_tick().await;
    assert!(
        svc.running_config
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .control_session
            .is_some()
    );
    assert!(
        platform.fake_xray.lock().unwrap().is_some(),
        "a fresh control session must replace the dead one"
    );
    assert_eq!(svc.lost_session_recoveries.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn failed_boot_auto_start_remains_retryable() {
    let (platform, _d) = RecordingPlatform::new();
    seed_group(&platform).await;
    platform.fail_xray_verify.store(true, Ordering::SeqCst);
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.maybe_auto_start().await;
    assert!(!svc.auto_started.load(Ordering::SeqCst));
    platform.fail_xray_verify.store(false, Ordering::SeqCst);
    svc.maybe_auto_start().await;
    assert!(svc.auto_started.load(Ordering::SeqCst));
    assert!(platform.running.load(Ordering::SeqCst));
}

#[tokio::test]
async fn launch_metadata_recovers_the_group_target_instead_of_an_unrelated_saved_target() {
    let (platform, _d) = RecordingPlatform::new();
    seed_group(&platform).await;
    let mut state = crate::state::read_app_state(&*platform).await.unwrap();
    state.set_active_profile(Some("p1".into()));
    crate::state::write_app_state(&*platform, &state)
        .await
        .unwrap();
    crate::fsjson::write_json_atomic(
        &platform.paths.xray_config,
        &serde_json::json!({"api": {"listen": "127.0.0.1:1"}}),
    )
    .await
    .unwrap();
    crate::lifecycle::write_launch_meta(
        &platform.paths,
        &crate::lifecycle::LaunchMeta {
            target: ActiveTarget::proxy_group("grp-1"),
            engine: CoreEngine::Xray,
            has_groups: true,
        },
    )
    .await;
    platform.running.store(true, Ordering::SeqCst);
    let svc = Service::new(platform as Arc<dyn Platform>).await;
    let running = svc.platform.service_state().await.unwrap();
    assert!(svc.recover_lost_group_session(&running, 0).await);
    let running = svc.running_config.lock().unwrap().clone().unwrap();
    assert_eq!(running.target, ActiveTarget::proxy_group("grp-1"));
    assert!(running.control_session.is_some());
}
