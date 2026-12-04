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
use std::sync::atomic::{AtomicU16, AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;
use tempfile::TempDir;

/// The request id these tests' client sends. A retry of the same edit repeats it.
const REQ: &str = "req-1";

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
    /// The profile the recorded data path names, as a fresh process would read it.
    recorded_profile: StdMutex<Option<String>>,
    /// A countdown of `sync_dir` calls before one fails (0 = fail the next call).
    fail_sync_after: StdMutex<Option<usize>>,
    /// When set, the next durable write fails at its flush.
    fail_flush: AtomicBool,
    /// State files whose next read fails, by file name.
    fail_reads: StdMutex<Vec<String>>,
    /// Reads of `app-state.json` through the platform: the shell a status frame reads,
    /// which a cached frame must not repeat.
    shell_reads: AtomicUsize,
    /// The core config each `start_data_path` found on disk, in call order: what the
    /// restarted core was actually given.
    started_configs: StdMutex<Vec<String>>,
    /// How many injected `sync_dir` failures actually fired.
    sync_failures: AtomicUsize,
    unavailable: StdMutex<&'static [kasumi_core::profile::Protocol]>,
    stamp_version: AtomicU64,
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
                hold_stop: AtomicBool::new(false),
                stop_entered: tokio::sync::Notify::new(),
                stop_release: tokio::sync::Notify::new(),
                core_socks: AtomicU16::new(0),
                started: StdMutex::new(None),
                network: StdMutex::new(None),
                uplink_restarts: AtomicBool::new(true),
                fail_stop: AtomicBool::new(false),
                recorded_profile: StdMutex::new(None),
                core_dead: AtomicBool::new(false),
                fail_sync_after: StdMutex::new(None),
                fail_flush: AtomicBool::new(false),
                fail_reads: StdMutex::new(vec![]),
                shell_reads: AtomicUsize::new(0),
                started_configs: StdMutex::new(vec![]),
                sync_failures: AtomicUsize::new(0),
                unavailable: StdMutex::new(&[]),
                stamp_version: AtomicU64::new(0),
            }),
            dir,
        )
    }
    /// Fail one `sync_dir` call after `skip` successful ones.
    fn fail_next_sync_dir(&self, skip: usize) {
        *self.fail_sync_after.lock().unwrap() = Some(skip);
    }

    /// Make the next durable write fail at its flush, before the rename publishes it.
    fn fail_file_flush(&self) {
        self.fail_flush.store(true, Ordering::SeqCst);
    }

    /// Refuse the next read of the state file with this file name.
    fn fail_state_file_read(&self, name: &str) {
        self.fail_reads.lock().unwrap().push(name.to_owned());
    }

    /// How many injected `sync_dir` failures fired so far.
    fn sync_failures(&self) -> usize {
        self.sync_failures.load(Ordering::SeqCst)
    }

    /// Reads of the app-state shell performed through the platform so far.
    fn shell_reads(&self) -> usize {
        self.shell_reads.load(Ordering::SeqCst)
    }

    fn set_unavailable(&self, protocols: &'static [kasumi_core::profile::Protocol]) {
        *self.unavailable.lock().unwrap() = protocols;
    }
    /// The core config each start was handed, in call order.
    fn started_configs(&self) -> Vec<String> {
        self.started_configs.lock().unwrap().clone()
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
        }
    }
    fn unavailable_protocols(&self) -> &'static [kasumi_core::profile::Protocol] {
        *self.unavailable.lock().unwrap()
    }
    async fn set_os_proxy(&self, mode: ProxyMode, _plan: &DataPathPlan) {
        self.log(&format!("os_proxy:{mode:?}"));
    }
    async fn clear_os_proxy(&self) {
        self.log("clear_os_proxy");
    }
    async fn start_data_path(&self, plan: &DataPathPlan) -> anyhow::Result<()> {
        self.log(&format!("start:{:?}", plan.engine));
        let cfg = match plan.engine {
            kasumi_core::enums::CoreEngine::SingBox => &self.paths.singbox_config,
            kasumi_core::enums::CoreEngine::Xray => &self.paths.xray_config,
        };
        let text = tokio::fs::read_to_string(cfg).await.unwrap_or_default();
        self.started_configs.lock().unwrap().push(text);
        *self.started.lock().unwrap() = Some(plan.clone());
        if self.hold_start.load(Ordering::SeqCst) {
            self.entered.notify_one();
            self.release.notified().await;
        }
        self.running.store(true, Ordering::SeqCst);
        Ok(())
    }
    async fn stop_data_path(&self, opts: StopDataPath) -> anyhow::Result<()> {
        self.log(&format!("stop:keep={}", opts.keep_service_state));
        if self.hold_stop.load(Ordering::SeqCst) {
            self.stop_entered.notify_one();
            self.stop_release.notified().await;
        }
        if self.fail_stop.load(Ordering::SeqCst) {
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
            error: None,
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
    fn fail_file_flush(&self) -> bool {
        self.fail_flush.swap(false, Ordering::SeqCst)
    }

    fn fail_state_file_read(&self, path: &std::path::Path) -> bool {
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        let mut armed = self.fail_reads.lock().unwrap();
        match armed.iter().position(|n| *n == name) {
            Some(i) => {
                armed.remove(i);
                true
            }
            None => false,
        }
    }
    async fn read_file(&self, path: &std::path::Path) -> std::io::Result<Option<Vec<u8>>> {
        if Platform::fail_state_file_read(self, path) {
            return Err(std::io::Error::other("injected read failure"));
        }
        if path
            .file_name()
            .is_some_and(|name| name == "app-state.json")
        {
            self.shell_reads.fetch_add(1, Ordering::SeqCst);
        }
        match tokio::fs::read(path).await {
            Ok(bytes) => Ok(Some(bytes)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }
    async fn sync_dir(&self, _dir: &std::path::Path) -> std::io::Result<()> {
        let mut guard = self.fail_sync_after.lock().unwrap();
        if let Some(remaining) = *guard {
            if remaining == 0 {
                *guard = None;
                self.sync_failures.fetch_add(1, Ordering::SeqCst);
                return Err(std::io::Error::other("injected sync_dir failure"));
            }
            *guard = Some(remaining - 1);
        }
        drop(guard);
        self.stamp_version.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    async fn state_file_stamp(
        &self,
        path: &std::path::Path,
    ) -> Option<crate::platform::StateFileStamp> {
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
        Some(crate::platform::StateFileStamp {
            len: meta.len(),
            modified: meta.modified().ok(),
            mode: None,
            identity: None,
            change_ns: Some(self.stamp_version.load(Ordering::SeqCst) as i128),
        })
    }
}

async fn seed_active(platform: &RecordingPlatform) {
    let prof = sample_vless();
    let mut state = default_app_state();
    state.active_id = Some(prof.meta().id.clone());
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
            request_id: "req-1".into(),
            intent: Box::new(MutationIntent::AddProfiles { profiles: vec![a] }),
        }),
        svc.dispatch(Command::Mutate {
            request_id: "req-1".into(),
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
        "cmd": "importBackup", "backup": backup, "mode": "merge", "requestId": "req-1"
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
    static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let request = format!(
        "settings-{}",
        NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    );
    let Response::State(state) = svc.dispatch(Command::ReadState).await.unwrap() else {
        panic!()
    };
    let mut settings = state.settings.clone();
    edit(&mut settings);
    svc.dispatch(Command::Mutate {
        request_id: request,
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

/// Join a test's background task, failing the test instead of hanging when it never
/// finishes, and aborting it so the failure is not hidden behind a leaked task.
async fn join_bounded<T>(handle: &mut tokio::task::JoinHandle<T>, what: &str) -> T {
    match tokio::time::timeout(Duration::from_secs(10), &mut *handle).await {
        Ok(joined) => joined.unwrap_or_else(|e| panic!("{what} panicked: {e}")),
        Err(_) => {
            handle.abort();
            panic!("{what} did not finish");
        }
    }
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
async fn a_config_that_cannot_be_published_leaves_the_core_running() {
    let (platform, _d) = RecordingPlatform::new();
    seed_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    platform.calls.lock().unwrap().clear();

    // The launch config is published through the platform, after validation and before
    // the old core is stopped: a publish that fails must leave the running data path
    // alone instead of tearing it down for a start that cannot finish.
    platform.fail_file_flush();
    let refused = svc
        .dispatch(Command::Restart { profile_id: None })
        .await
        .unwrap_err();
    assert_eq!(
        refused.0, "injected write failure",
        "the publish itself has to be what failed, not a step before it"
    );
    let calls = platform.calls.lock().unwrap().clone();
    assert!(
        !calls.iter().any(|c| c.starts_with("stop:")),
        "the core was stopped before the config was published: {calls:?}"
    );
    assert!(platform.running.load(Ordering::SeqCst));
}

#[tokio::test]
async fn a_failed_stop_reconciles_under_the_state_write_lock() {
    let (platform, _d) = RecordingPlatform::new();
    seed_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();

    platform.fail_stop.store(true, Ordering::SeqCst);
    platform.hold_stop.store(true, Ordering::SeqCst);
    let mut restarting = tokio::spawn({
        let svc = Arc::clone(&svc);
        async move { svc.dispatch(Command::Restart { profile_id: None }).await }
    });
    tokio::select! {
        () = platform.stop_entered.notified() => {}
        finished = &mut restarting => {
            panic!("the restart finished before it reached the stop: {finished:?}");
        }
        () = tokio::time::sleep(Duration::from_secs(10)) => {
            panic!("the restart never reached stop_data_path");
        }
    }

    // Reads of the saved state from this point on belong to the reconcile.
    let reads_before = platform.shell_reads();
    // Stand in for a mutation in its commit: the reconcile a failing stop runs reads the
    // saved pair and compares it with the running path, so it must not run beside a save
    // that sets the flag — that comparison could clear it again.
    let guard = match tokio::time::timeout(Duration::from_secs(10), svc.state_write.lock()).await {
        Ok(guard) => guard,
        Err(_) => {
            // A restart that keeps the lock while it waits in `stop_data_path` would hold
            // this acquisition forever, so the task is aborted rather than waited on.
            restarting.abort();
            panic!("the restart kept the state-write lock while the stop was paused");
        }
    };
    platform.stop_release.notify_one();
    for _ in 0..256 {
        tokio::task::yield_now().await;
    }
    assert!(
        !restarting.is_finished(),
        "the reconcile ran without the state-write lock"
    );
    // The task being unfinished is not proof on its own — a read that already started and
    // is merely waiting on I/O would look the same. The reconcile must not have started a
    // read of the saved state while the lock is held.
    assert_eq!(
        platform.shell_reads(),
        reads_before,
        "the reconcile read the saved state without the state-write lock"
    );
    drop(guard);
    assert!(join_bounded(&mut restarting, "restart").await.is_err());
    assert!(
        platform.shell_reads() > reads_before,
        "the reconcile never read the saved state after the lock was released"
    );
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
async fn restoring_the_active_profile_after_a_mode_only_change_clears_pending_restart() {
    let (platform, _d) = RecordingPlatform::new();
    seed_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    set_settings(&svc, |s| s.proxy_mode = ProxyMode::ProxyOnly).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    assert!(!pending_restart(&svc).await);
    let active_id = crate::state::read_app_state(&*platform)
        .await
        .unwrap()
        .active_id
        .expect("the seeded profile is active");

    // Dropping the saved selection makes the running core stale.
    svc.dispatch(Command::Mutate {
        request_id: REQ.into(),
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
    crate::state::write_app_state(platform, &state)
        .await
        .unwrap();
}

/// Save `id` as the active profile without restarting — the first half of a
/// UI profile switch.
async fn save_active(svc: &Service, id: &str) {
    svc.dispatch(Command::Mutate {
        request_id: "req-1".into(),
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
async fn manual_probe_reports_state_read_error_instead_of_unreachable() {
    let (platform, _dir) = RecordingPlatform::new();
    seed_two(&platform).await;
    let _core = FakeCoreSocks::attach(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    set_settings(&svc, |s| {
        s.delay_test_url = Some("http://probe.example/generate_204".into())
    })
    .await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();

    // Corrupt only profiles.json; the running core and the app-state shell remain valid.
    tokio::fs::write(&platform.paths().profiles, b"{ not json")
        .await
        .unwrap();

    let err = svc.dispatch(Command::ProbeConnection).await.unwrap_err();
    assert!(
        err.0.contains("profiles.json") || err.0.contains("state"),
        "a skipped probe must report the read error, got: {}",
        err.0
    );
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
    let mut state = crate::state::read_app_state(svc.platform()).await.unwrap();
    state.profiles[0].meta_mut().id = "a2".into();
    state.active_id = Some("a2".into());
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
        async move { svc.probe_and_store(false).await }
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
    let (_, changed) = older.await.unwrap().unwrap();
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
    crate::state::write_app_state(&*platform, &state)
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
                request_id: REQ.into(),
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
    let after = crate::state::read_app_state(&*platform).await.unwrap();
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
    crate::state::write_app_state(&*platform, &state)
        .await
        .unwrap();

    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    assert!(!pending_restart(&svc).await);

    let mut edited = make_sub();
    edited.allow_provider_configs = false;
    let Response::State(after) = svc
        .dispatch(Command::Mutate {
            request_id: "req-1".into(),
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
    crate::state::write_app_state(&*platform2, &state2)
        .await
        .unwrap();

    let svc2 = Service::new(platform2.clone() as Arc<dyn Platform>).await;
    svc2.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    assert!(!pending_restart(&svc2).await);

    let Response::State(after2) = svc2
        .dispatch(Command::Mutate {
            request_id: "req-1".into(),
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
    assert_eq!(after2.active_id.as_deref(), Some("fallback"));
    assert!(pending_restart(&svc2).await);
}

#[tokio::test]
async fn service_mutate_and_merge_fail_closed_while_replace_recovers_corrupt_state() {
    use kasumi_core::mutate::{Backup, ImportMode, MutationIntent};

    let (platform, _d) = RecordingPlatform::new();
    let valid_profiles = serde_json::to_vec(&vec![sample_vless()]).unwrap();
    tokio::fs::write(&platform.paths.app_state, b"{ not json")
        .await
        .unwrap();
    tokio::fs::write(&platform.paths.profiles, &valid_profiles)
        .await
        .unwrap();
    let orphan_log = platform
        .paths
        .retained_test_log("orphan-id", kasumi_core::contract::TestKind::RealPing);
    tokio::fs::write(&orphan_log, b"stale log\n").await.unwrap();

    let mut restored_profile = sample_vless();
    restored_profile.meta_mut().id = "restored-1".into();
    let mut incoming = default_app_state();
    incoming.profiles = vec![restored_profile];
    incoming.active_id = Some("restored-1".into());
    incoming.settings.local_socks_port = Some(10908);

    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    assert!(
        svc.dispatch(Command::Mutate {
            request_id: "req-1".into(),
            intent: Box::new(MutationIntent::SetActive { id: None }),
        })
        .await
        .is_err()
    );
    assert!(
        svc.dispatch(Command::Mutate {
            request_id: "req-1".into(),
            intent: Box::new(MutationIntent::ImportBackup {
                incoming: Box::new(incoming.clone()),
                mode: ImportMode::Replace,
            }),
        })
        .await
        .is_err()
    );
    assert!(
        svc.dispatch(Command::ImportBackup {
            request_id: REQ.into(),
            backup: Box::new(Backup {
                state: incoming.clone(),
                skipped_profiles: 0,
            }),
            mode: ImportMode::Merge,
        })
        .await
        .is_err()
    );
    assert_eq!(
        tokio::fs::read(&platform.paths.app_state).await.unwrap(),
        b"{ not json"
    );
    assert_eq!(
        tokio::fs::read(&platform.paths.profiles).await.unwrap(),
        valid_profiles
    );
    assert!(
        !platform
            .paths
            .data_dir
            .join("app-state.json.corrupt")
            .exists()
    );

    let Response::BackupRestored(restored) = svc
        .dispatch(Command::ImportBackup {
            request_id: REQ.into(),
            backup: Box::new(Backup {
                state: incoming,
                skipped_profiles: 2,
            }),
            mode: ImportMode::Replace,
        })
        .await
        .unwrap()
    else {
        panic!("expected BackupRestored response")
    };
    assert_eq!(restored.skipped_profiles, 2);
    assert_eq!(restored.state.active_id.as_deref(), Some("restored-1"));
    assert_eq!(restored.state.settings.local_socks_port, Some(10908));
    assert_eq!(restored.state.profiles.len(), 1);
    assert_eq!(restored.state.profiles[0].meta().id, "restored-1");

    let Response::State(read_back) = svc.dispatch(Command::ReadState).await.unwrap() else {
        panic!("expected State response")
    };
    assert_eq!(read_back.active_id.as_deref(), Some("restored-1"));
    assert_eq!(read_back.settings.local_socks_port, Some(10908));
    assert_eq!(
        tokio::fs::read(platform.paths.data_dir.join("app-state.json.corrupt"))
            .await
            .unwrap(),
        b"{ not json"
    );
    assert_eq!(
        tokio::fs::read(platform.paths.data_dir.join("profiles.json.corrupt"))
            .await
            .unwrap(),
        valid_profiles
    );
    assert!(!orphan_log.exists());
}

#[tokio::test]
async fn service_import_backup_replace_stays_fail_closed_when_existing_file_is_unreadable() {
    use kasumi_core::mutate::{Backup, ImportMode};

    // A directory in place of app-state.json cannot be read to preserve its bytes.
    let (platform, _d) = RecordingPlatform::new();
    let valid_profiles = serde_json::to_vec(&vec![sample_vless()]).unwrap();
    tokio::fs::create_dir_all(&platform.paths.app_state)
        .await
        .unwrap();
    tokio::fs::write(&platform.paths.profiles, &valid_profiles)
        .await
        .unwrap();

    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    let err = svc
        .dispatch(Command::ImportBackup {
            request_id: REQ.into(),
            backup: Box::new(Backup {
                state: default_app_state(),
                skipped_profiles: 0,
            }),
            mode: ImportMode::Replace,
        })
        .await
        .unwrap_err();
    assert_eq!(err.0, "app-state.json cannot be read");
    assert!(platform.paths.app_state.is_dir());
    assert_eq!(
        tokio::fs::read(&platform.paths.profiles).await.unwrap(),
        valid_profiles
    );
    assert!(
        !platform
            .paths
            .data_dir
            .join("profiles.json.corrupt")
            .exists()
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let (platform, _d) = RecordingPlatform::new();
        tokio::fs::write(&platform.paths.app_state, b"{ not json")
            .await
            .unwrap();
        tokio::fs::write(&platform.paths.profiles, &valid_profiles)
            .await
            .unwrap();
        std::fs::set_permissions(
            &platform.paths.app_state,
            std::fs::Permissions::from_mode(0o000),
        )
        .unwrap();

        // Skip the chmod assertion only when running as a privileged user that bypasses 0o000.
        if tokio::fs::read(&platform.paths.app_state).await.is_err() {
            let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
            let err = svc
                .dispatch(Command::ImportBackup {
                    request_id: REQ.into(),
                    backup: Box::new(Backup {
                        state: default_app_state(),
                        skipped_profiles: 0,
                    }),
                    mode: ImportMode::Replace,
                })
                .await
                .unwrap_err();
            assert_eq!(err.0, "app-state.json cannot be read");
            assert!(
                !platform
                    .paths
                    .data_dir
                    .join("app-state.json.corrupt")
                    .exists()
            );
            assert!(
                !platform
                    .paths
                    .data_dir
                    .join("profiles.json.corrupt")
                    .exists()
            );
            assert_eq!(
                tokio::fs::read(&platform.paths.profiles).await.unwrap(),
                valid_profiles
            );
        }

        std::fs::set_permissions(
            &platform.paths.app_state,
            std::fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        assert_eq!(
            tokio::fs::read(&platform.paths.app_state).await.unwrap(),
            b"{ not json"
        );
    }
}

#[tokio::test]
async fn spawn_background_finishes_interrupted_commit_before_auto_start() {
    let (platform, _d) = RecordingPlatform::new();
    let prof = sample_vless();
    let id = prof.meta().id.clone();

    // Initial state has auto_start disabled; an interrupted commit enabled it.
    let mut initial = default_app_state();
    initial.profiles = vec![prof.clone()];
    initial.active_id = Some(id.clone());
    initial.settings.auto_start = false;
    crate::state::write_app_state(&*platform, &initial)
        .await
        .unwrap();

    let mut staged_state = initial.clone();
    staged_state.settings.auto_start = true;
    crate::state::stage(&*platform, &staged_state)
        .await
        .unwrap();

    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.spawn_background();

    tokio::time::timeout(Duration::from_secs(5), async {
        while !platform.running.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("spawn_background should finish the interrupted commit and auto-start");

    assert!(!platform.paths.app_state.with_extension("commit").exists());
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
async fn spawn_background_retries_transient_boot_recovery() {
    let (platform, _d) = RecordingPlatform::new();
    let prof = sample_vless();
    let id = prof.meta().id.clone();

    let mut initial = default_app_state();
    initial.profiles = vec![prof.clone()];
    initial.active_id = Some(id.clone());
    initial.settings.auto_start = false;
    crate::state::write_app_state(&*platform, &initial)
        .await
        .unwrap();

    let mut staged_state = initial.clone();
    staged_state.settings.auto_start = true;
    crate::state::stage(&*platform, &staged_state)
        .await
        .unwrap();

    // The first recovery attempt hits a transient sync_dir failure; the retry must
    // finish the commit before auto-start reads the pair.
    platform.fail_next_sync_dir(0);

    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.spawn_background();

    tokio::time::timeout(Duration::from_secs(5), async {
        while !platform.running.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("spawn_background should retry transient recovery and auto-start");

    assert!(!platform.paths.app_state.with_extension("commit").exists());
    assert!(
        platform.sync_failures() >= 1,
        "the test must exercise a transient sync_dir failure"
    );
}

#[tokio::test]
async fn spawn_background_gives_up_on_persistent_boot_recovery() {
    let (platform, _d) = RecordingPlatform::new();
    let prof = sample_vless();
    let id = prof.meta().id.clone();

    let mut initial = default_app_state();
    initial.profiles = vec![prof.clone()];
    initial.active_id = Some(id.clone());
    initial.settings.auto_start = false;
    crate::state::write_app_state(&*platform, &initial)
        .await
        .unwrap();

    let mut staged_state = initial.clone();
    staged_state.settings.auto_start = true;
    crate::state::stage(&*platform, &staged_state)
        .await
        .unwrap();

    // Make a staged payload permanently unreadable so every recovery attempt stays
    // transiently blocked and the marker must remain for an explicit recovery path.
    let staged_app = platform.paths.app_state.with_extension("staged");
    tokio::fs::remove_file(&staged_app).await.unwrap();
    tokio::fs::create_dir_all(&staged_app).await.unwrap();

    // Prove recovery actually attempted to read the blocked staged payload.
    platform
        .fail_reads
        .lock()
        .unwrap()
        .push("app-state.staged".into());

    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    let mut rx = svc.subscribe();
    svc.spawn_background();

    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let PushFrame::Status { .. } = rx.recv().await.unwrap() {
                break;
            }
        }
    })
    .await
    .expect("boot recovery should settle");

    assert!(
        platform.paths.app_state.with_extension("commit").exists(),
        "a persistently blocked commit must keep its marker"
    );
    assert!(
        !platform
            .fail_reads
            .lock()
            .unwrap()
            .iter()
            .any(|n| n == "app-state.staged"),
        "boot recovery must attempt to read the blocked staged payload"
    );
    assert!(
        !platform.running.load(Ordering::SeqCst),
        "auto-start must not run while the commit is unfinished"
    );
}

#[tokio::test]
async fn current_status_reports_failed_when_core_running_and_state_unreadable() {
    let (platform, _d) = RecordingPlatform::new();
    seed_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();

    // Missing state still behaves as before (Connecting when check is on).
    tokio::fs::remove_file(&platform.paths.app_state)
        .await
        .unwrap();
    tokio::fs::remove_file(&platform.paths.profiles)
        .await
        .unwrap();
    let missing_status = svc.current_status().await.unwrap();
    assert_eq!(missing_status.service.state, RunState::Connecting);
    assert_eq!(missing_status.service.error, None);

    // Corrupt app-state.json while core is running reports Failed with the read error.
    tokio::fs::write(&platform.paths.app_state, b"{ not json")
        .await
        .unwrap();
    let corrupt_status = svc.current_status().await.unwrap();
    assert_eq!(corrupt_status.service.state, RunState::Failed);
    assert_eq!(
        corrupt_status.service.error.as_deref(),
        Some("app-state.json is not valid JSON")
    );
    assert!(corrupt_status.active_id.is_some());
    // The engine is still there, which is what lets the UI offer Stop while the run
    // state fails closed on the unreadable pair.
    assert!(
        corrupt_status.service.engine.is_some(),
        "a failed-closed status has to keep naming the running engine"
    );
    platform.core_socks.store(10808, Ordering::SeqCst);
    assert!(
        svc.probe_connectivity().await.is_err(),
        "a corrupt pair must not be probed"
    );

    // Interrupted commit marker while core is running also reports Failed.
    seed_active(&platform).await;
    let mut next = default_app_state();
    next.active_id = Some("next".into());
    crate::state::stage(&*platform, &next).await.unwrap();
    let interrupted_status = svc.current_status().await.unwrap();
    assert_eq!(interrupted_status.service.state, RunState::Failed);
    assert_eq!(
        interrupted_status.service.error.as_deref(),
        Some("app-state.json write was interrupted; retry a state-changing operation")
    );
}

#[tokio::test]
async fn should_probe_connectivity_handles_missing_configured_and_unreadable_state() {
    let (platform, _d) = RecordingPlatform::new();

    // Ok(None) -> true
    assert!(watchers::should_probe_connectivity(&*platform).await);

    // Ok(Some(false)) -> false
    let mut state = default_app_state();
    state.settings.connectivity_check = false;
    crate::state::write_app_state(&*platform, &state)
        .await
        .unwrap();
    assert!(!watchers::should_probe_connectivity(&*platform).await);

    // Ok(Some(true)) -> true
    state.settings.connectivity_check = true;
    crate::state::write_app_state(&*platform, &state)
        .await
        .unwrap();
    assert!(watchers::should_probe_connectivity(&*platform).await);

    // Err(_) -> false
    tokio::fs::write(&platform.paths.app_state, b"{ not json")
        .await
        .unwrap();
    assert!(!watchers::should_probe_connectivity(&*platform).await);
}

async fn stage_interrupted_reorder(
    platform: &RecordingPlatform,
) -> kasumi_core::mutate::MutationIntent {
    use kasumi_core::mutate::{MutationIntent, apply_mutation};

    commands::run_mutation(
        platform,
        &MutationIntent::AddGroup {
            id: "g-a".into(),
            name: "A".into(),
            sub_id: None,
        },
        REQ,
    )
    .await
    .unwrap();
    let initial = commands::run_mutation(
        platform,
        &MutationIntent::AddGroup {
            id: "g-b".into(),
            name: "B".into(),
            sub_id: None,
        },
        REQ,
    )
    .await
    .unwrap();
    assert_eq!(
        initial
            .groups
            .iter()
            .map(|g| g.id.as_str())
            .collect::<Vec<_>>(),
        vec!["g-main", "g-a", "g-b"]
    );

    let reorder = MutationIntent::ReorderGroups { from: 1, to: 2 };
    let reorder_sha = crate::state::sha256(&serde_json::to_vec(&reorder).unwrap());
    let mut reordered = initial.clone();
    apply_mutation(&mut reordered, &reorder);
    crate::state_mw::default_chain().run(&initial, &mut reordered);
    crate::state::stage_with_intent(
        platform,
        &reordered,
        Some(&crate::state::CommitIntent::new(reorder_sha.clone(), REQ)),
        false,
    )
    .await
    .unwrap();
    tokio::fs::rename(
        platform.paths.profiles.with_extension("staged"),
        &platform.paths.profiles,
    )
    .await
    .unwrap();
    reorder
}

#[tokio::test]
async fn spawn_background_preserves_recovered_intent_until_retried_mutation() {
    use kasumi_core::mutate::MutationIntent;

    let (platform, _d) = RecordingPlatform::new();
    let reorder = stage_interrupted_reorder(&platform).await;

    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.spawn_background();

    tokio::time::timeout(Duration::from_secs(5), async {
        while platform.paths.app_state.with_extension("commit").exists() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("spawn_background should finish the interrupted commit");

    // A failing unrelated mutation must not drop the remembered recovered intent.
    let dup = sample_vless();
    assert!(
        svc.dispatch(Command::Mutate {
            request_id: "req-1".into(),
            intent: Box::new(MutationIntent::AddProfiles {
                profiles: vec![dup.clone(), dup],
            }),
        })
        .await
        .is_err()
    );

    // Retrying the interrupted ReorderGroups without calling ReadState first returns
    // the recovered [g-main, B, A] order without replaying the swap.
    let Response::State(retried) = svc
        .dispatch(Command::Mutate {
            request_id: "req-1".into(),
            intent: Box::new(reorder.clone()),
        })
        .await
        .unwrap()
    else {
        panic!("expected State response");
    };
    assert_eq!(
        retried
            .groups
            .iter()
            .map(|g| g.id.as_str())
            .collect::<Vec<_>>(),
        vec!["g-main", "g-b", "g-a"]
    );

    // A second ReorderGroups under a new request id is a genuinely new edit and swaps
    // back to [g-main, A, B].
    let Response::State(second) = svc
        .dispatch(Command::Mutate {
            request_id: "req-2".into(),
            intent: Box::new(reorder),
        })
        .await
        .unwrap()
    else {
        panic!("expected State response");
    };
    assert_eq!(
        second
            .groups
            .iter()
            .map(|g| g.id.as_str())
            .collect::<Vec<_>>(),
        vec!["g-main", "g-a", "g-b"]
    );
}

#[tokio::test]
async fn a_read_leaves_the_recovered_intent_receipt_for_the_retrying_client() {
    let (platform, _d) = RecordingPlatform::new();
    let reorder = stage_interrupted_reorder(&platform).await;

    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.spawn_background();

    tokio::time::timeout(Duration::from_secs(5), async {
        while platform.paths.app_state.with_extension("commit").exists() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("spawn_background should finish the interrupted commit");
    let receipt = platform.paths.app_state.with_extension("receipt");
    assert!(receipt.exists());

    // Loading state shows the recovered [g-main, B, A] order and leaves the receipt
    // alone: it belongs to the client that made the mutation, and a read by anyone
    // else must not destroy the only record that would stop a double apply.
    let Response::State(loaded) = svc.dispatch(Command::ReadState).await.unwrap() else {
        panic!("expected State response");
    };
    assert_eq!(
        loaded
            .groups
            .iter()
            .map(|g| g.id.as_str())
            .collect::<Vec<_>>(),
        vec!["g-main", "g-b", "g-a"]
    );
    assert!(receipt.exists());

    // The matching retry still returns the recovered order without replaying; the
    // record stays, because its answer could be lost on the way back too.
    let Response::State(retried) = svc
        .dispatch(Command::Mutate {
            request_id: "req-1".into(),
            intent: Box::new(reorder.clone()),
        })
        .await
        .unwrap()
    else {
        panic!("expected State response");
    };
    assert_eq!(
        retried
            .groups
            .iter()
            .map(|g| g.id.as_str())
            .collect::<Vec<_>>(),
        vec!["g-main", "g-b", "g-a"]
    );
    assert!(receipt.exists());

    // Another request id is a deliberate edit and applies.
    let Response::State(next) = svc
        .dispatch(Command::Mutate {
            request_id: "req-2".into(),
            intent: Box::new(reorder),
        })
        .await
        .unwrap()
    else {
        panic!("expected State response");
    };
    assert_eq!(
        next.groups
            .iter()
            .map(|g| g.id.as_str())
            .collect::<Vec<_>>(),
        vec!["g-main", "g-a", "g-b"]
    );
}

#[tokio::test]
async fn a_restart_reports_the_switch_it_recovered_before_failing_to_read_it() {
    let (platform, _d) = RecordingPlatform::new();
    let first = sample_vless();
    let mut second = kasumi_core::share::parse_share_link(
        "vless://22222222-2222-2222-2222-222222222222@e2.example:8443?type=tcp&security=tls&sni=s#Other",
        None,
    )
    .unwrap();
    second.meta_mut().id = "p2".into();
    let mut seeded = default_app_state();
    seeded.profiles = vec![first.clone(), second];
    seeded.active_id = Some(first.meta().id.clone());
    crate::state::write_app_state(&*platform, &seeded)
        .await
        .unwrap();
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    assert!(!pending_restart(&svc).await);

    // A crash left a switch to the other profile staged, and the read that follows the
    // recovery fails: the core keeps running the old profile, so the switch has to be
    // reported even though the command cannot go on.
    let mut switched = seeded.clone();
    switched.active_id = Some("p2".into());
    crate::state::stage(&*platform, &switched).await.unwrap();
    platform.fail_state_file_read("profiles.json");
    platform.fail_state_file_read("profiles.json");
    let refused = svc
        .dispatch(Command::Restart { profile_id: None })
        .await
        .unwrap_err();
    assert!(refused.0.contains("profiles.json"), "{refused:?}");
    assert!(pending_restart(&svc).await);
    assert!(platform.running.load(Ordering::SeqCst));
}

#[tokio::test]
async fn a_refused_restart_reports_the_switch_it_recovered() {
    let (platform, _d) = RecordingPlatform::new();
    let first = sample_vless();
    // A different endpoint, so switching to it is a restart, not a live re-point.
    let mut second = kasumi_core::share::parse_share_link(
        "vless://22222222-2222-2222-2222-222222222222@e2.example:8443?type=tcp&security=tls&sni=s#Other",
        None,
    )
    .unwrap();
    second.meta_mut().id = "p2".into();
    let mut seeded = default_app_state();
    seeded.profiles = vec![first.clone(), second];
    seeded.active_id = Some(first.meta().id.clone());
    crate::state::write_app_state(&*platform, &seeded)
        .await
        .unwrap();
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    assert!(!pending_restart(&svc).await);

    // A crash left a switch to the other profile staged. The restart's read finishes it
    // and then rejects the profile it was asked for: the core keeps running the old
    // profile, so what is saved must show up as a restart away rather than as the
    // running state.
    let mut switched = seeded.clone();
    switched.active_id = Some("p2".into());
    crate::state::stage(&*platform, &switched).await.unwrap();

    let refused = svc
        .dispatch(Command::Restart {
            profile_id: Some("missing".into()),
        })
        .await;
    let refused = refused.unwrap_err();
    // The reason has to be the profile that was asked for: an error from the commit
    // marker would mean the recovery never happened, and the flag below would then be
    // set by the unreadable-state fallback instead.
    assert!(
        refused.0.contains("missing"),
        "the restart has to fail on the requested profile: {refused:?}"
    );
    // The commit was finished: its marker is gone and the pair it installed is what a
    // strict read returns.
    assert!(!platform.paths().app_state.with_extension("commit").exists());
    let saved = crate::state::try_read_app_state(&*platform)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(saved.active_id.as_deref(), Some("p2"));
    assert!(pending_restart(&svc).await);
    assert!(platform.running.load(Ordering::SeqCst));
}

#[tokio::test]
async fn a_restart_keeps_the_pair_it_checked_when_a_save_lands_during_its_stop() {
    let (platform, _d) = RecordingPlatform::new();
    seed_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();

    // A setting the restart must carry into the launch config it prepares. It is saved
    // before the stop, so it belongs to the snapshot the restart checks.
    set_settings(&svc, |s| s.local_socks_port = Some(23456)).await;

    platform.hold_stop.store(true, Ordering::SeqCst);
    let mut restarting = tokio::spawn({
        let svc = Arc::clone(&svc);
        async move { svc.dispatch(Command::Restart { profile_id: None }).await }
    });
    // The rendezvous is the point of the test, so both sides are bounded: a restart that
    // never reaches the stop fails here, and one that never finishes fails below.
    tokio::select! {
        () = platform.stop_entered.notified() => {}
        finished = &mut restarting => {
            panic!("the restart finished before it reached the stop: {finished:?}");
        }
        () = tokio::time::sleep(Duration::from_secs(10)) => {
            panic!("the restart never reached stop_data_path");
        }
    }

    // The old core is being torn down when a save lands whose final flush fails: the
    // commit marker it leaves is refused by any read made after the stop, so a restart
    // that read the pair at that point would fail with nothing running.
    let mut edited = crate::state::try_read_app_state(&*platform)
        .await
        .unwrap()
        .unwrap();
    edited.settings.fragment = true;
    crate::state::stage_with_intent(
        &*platform,
        &edited,
        Some(&crate::state::CommitIntent::new("intent-edit", "req-4")),
        false,
    )
    .await
    .unwrap();
    assert!(platform.paths().app_state.with_extension("commit").exists());

    platform.hold_stop.store(false, Ordering::SeqCst);
    platform.stop_release.notify_one();
    join_bounded(&mut restarting, "restart").await.unwrap();

    // The config came from the pair checked before the stop, so the restart lands a
    // core instead of dying on the marker — and the edit saved after that snapshot is
    // still reported as a restart away.
    assert!(platform.running.load(Ordering::SeqCst));
    // Which config the restarted core was given: the pre-stop change is in it, and the
    // edit staged during the stop is not — a core handed a config from either wrong
    // snapshot would show up here, whatever the process state says.
    let configs = platform.started_configs();
    assert_eq!(
        configs.len(),
        2,
        "the restart has to be its own start: {configs:?}"
    );
    let launched = &configs[1];
    assert!(
        launched.contains("23456"),
        "the pre-stop change is missing: {launched}"
    );
    assert!(
        !launched.contains("fragment"),
        "the restart picked up the edit staged during the stop: {launched}"
    );
    assert!(pending_restart(&svc).await);
}

#[tokio::test]
async fn a_transient_status_read_failure_does_not_stick_under_an_unchanged_stamp() {
    let (platform, _d) = RecordingPlatform::new();
    seed_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    let healthy = svc.current_status().await.unwrap();
    assert_ne!(healthy.service.state, RunState::Failed);
    assert!(healthy.service.error.is_none());

    // A save changes the stamp, so the next frame decodes the pair again — and one of
    // those reads fails. Nothing touches the files afterwards, which is exactly why the
    // failure must not be what every later frame reports until the metadata moves.
    let mut saved = crate::state::try_read_app_state(&*platform)
        .await
        .unwrap()
        .unwrap();
    saved.settings.fragment = true;
    crate::state::write_app_state(&*platform, &saved)
        .await
        .unwrap();
    platform.fail_state_file_read("profiles.json");
    let failed = svc.current_status().await.unwrap();
    assert_eq!(failed.service.state, RunState::Failed);
    assert!(failed.service.error.is_some());

    // Readable again without a metadata change: the very next frame recovers.
    let back = svc.current_status().await.unwrap();
    assert_ne!(back.service.state, RunState::Failed);
    assert!(back.service.error.is_none());
    assert_eq!(back.active_id, healthy.active_id);
}

#[tokio::test]
async fn an_unreadable_pair_still_settles_pending_restart() {
    let (platform, _d) = RecordingPlatform::new();
    seed_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    assert!(!pending_restart(&svc).await);

    // The status frame reports the stored flag, so a read that keeps failing must not
    // leave it false: a running core nobody can prove matches needs a restart.
    tokio::fs::write(&platform.paths.app_state, b"{ not json")
        .await
        .unwrap();
    svc.note_state_saved(&default_app_state()).await;
    assert!(pending_restart(&svc).await);
}

#[tokio::test]
async fn apply_subscription_and_tick_for_removed_sub_preserve_commit_receipt_for_retry() {
    let (platform, _d) = RecordingPlatform::new();
    let reorder = stage_interrupted_reorder(&platform).await;

    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.spawn_background();

    tokio::time::timeout(Duration::from_secs(5), async {
        while platform.paths.app_state.with_extension("commit").exists() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("spawn_background should finish the interrupted commit");

    // Background sub_update tick and ApplySubscription for a removed subscription
    // must not clear the commit receipt.
    let mut last = HashMap::new();
    sub_update::tick(
        &*platform,
        &*svc,
        &svc.serialize,
        &svc.state_write,
        &svc.sub_cookies,
        &mut last,
        &|_| {},
    )
    .await;
    let err = svc
        .dispatch(Command::ApplySubscription {
            sub_id: "removed-sub".into(),
        })
        .await
        .unwrap_err();
    assert_eq!(err.0, "subscription not found: removed-sub");

    // Retrying the interrupted ReorderGroups still returns [g-main, B, A] without replaying.
    let Response::State(retried) = svc
        .dispatch(Command::Mutate {
            request_id: "req-1".into(),
            intent: Box::new(reorder.clone()),
        })
        .await
        .unwrap()
    else {
        panic!("expected State response");
    };
    assert_eq!(
        retried
            .groups
            .iter()
            .map(|g| g.id.as_str())
            .collect::<Vec<_>>(),
        vec!["g-main", "g-b", "g-a"]
    );

    // A deliberate ReorderGroups under a new request id applies and swaps back.
    let Response::State(second) = svc
        .dispatch(Command::Mutate {
            request_id: "req-2".into(),
            intent: Box::new(reorder),
        })
        .await
        .unwrap()
    else {
        panic!("expected State response");
    };
    assert_eq!(
        second
            .groups
            .iter()
            .map(|g| g.id.as_str())
            .collect::<Vec<_>>(),
        vec!["g-main", "g-a", "g-b"]
    );
}

#[tokio::test]
async fn status_and_watchdog_accept_canonical_split_profiles_and_reject_corrupt_profiles() {
    let (platform, _d) = RecordingPlatform::new();
    seed_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();

    // A real listener that stays bound for the whole test: the port cannot be taken
    // by another test, and the probe's connection is accepted and dropped without a
    // SOCKS handshake, so the probe fails as unreachable rather than as refused.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a probe port");
    let probe_port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();
    let listener = tokio::net::TcpListener::from_std(listener).unwrap();
    platform.core_socks.store(probe_port, Ordering::SeqCst);
    let served = tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            // Closing without a handshake is enough: the probe only has to fail.
            drop(sock);
        }
    });

    // Non-array inline profiles in app-state.json are overridden by valid profiles.json.
    let mut doc: serde_json::Value =
        serde_json::from_slice(&tokio::fs::read(&platform.paths.app_state).await.unwrap()).unwrap();
    doc.as_object_mut().unwrap().insert(
        "profiles".into(),
        serde_json::Value::String("malformed-inline".into()),
    );
    tokio::fs::write(&platform.paths.app_state, serde_json::to_vec(&doc).unwrap())
        .await
        .unwrap();

    let status = svc.current_status().await.unwrap();
    assert_eq!(status.service.state, RunState::Connecting);
    assert!(status.active_id.is_some());
    assert!(watchers::should_probe_connectivity(&*platform).await);
    assert!(matches!(
        svc.probe_connectivity().await,
        Ok(status::Connectivity::Unreachable(_))
    ));

    // Corrupt profiles.json fails closed across current_status, watchdog, and probe.
    tokio::fs::write(&platform.paths.profiles, b"{ not json")
        .await
        .unwrap();
    let corrupt_status = svc.current_status().await.unwrap();
    assert_eq!(corrupt_status.service.state, RunState::Failed);
    assert_eq!(
        corrupt_status.service.error.as_deref(),
        Some("profiles.json is not valid JSON")
    );
    assert!(!watchers::should_probe_connectivity(&*platform).await);
    // The state is read before any connection, so a corrupt pair answers without one.
    assert!(
        svc.probe_connectivity().await.is_err(),
        "a corrupt pair must not be probed"
    );
    served.abort();
}

#[tokio::test]
async fn apply_subscription_mid_fetch_does_not_clear_concurrent_pending_restart() {
    // One deadline over the whole body: a server that never answers, or a mutation
    // that blocks, fails the test instead of hanging it.
    tokio::time::timeout(Duration::from_secs(60), async {
        apply_mid_fetch_over_concurrent_mutation().await;
    })
    .await
    .expect("the mid-fetch apply test has to finish");
}

async fn apply_mid_fetch_over_concurrent_mutation() {
    use kasumi_core::state::Subscription;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    for status_ok in [true, false] {
        let (platform, _d) = RecordingPlatform::new();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/s", listener.local_addr().unwrap());

        let prof = sample_vless();
        let mut initial = default_app_state();
        initial.profiles = vec![prof.clone()];
        initial.active_id = Some(prof.meta().id.clone());
        initial.settings.local_socks_port = Some(10808);
        initial.subscriptions = vec![Subscription {
            id: "s1".into(),
            remarks: "Sub".into(),
            url: url.clone(),
            enabled: true,
            group_id: Some("g-main".into()),
            auto_update: true,
            interval: 60,
            ..Default::default()
        }];
        crate::state::write_app_state(&*platform, &initial)
            .await
            .unwrap();

        let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
        svc.dispatch(Command::Start { profile_id: None })
            .await
            .unwrap();
        assert!(!svc.current_status().await.unwrap().pending_restart);

        // Stage an interrupted commit that keeps s1 and the running port so
        // update_subscription recovers it before pausing mid-fetch.
        let mut staged = initial.clone();
        staged.subscriptions[0].remarks = "Sub-recovered".into();
        crate::state::stage(&*platform, &staged).await.unwrap();

        let fetch_entered = Arc::new(tokio::sync::Notify::new());
        let release_fetch = Arc::new(tokio::sync::Notify::new());
        let server = tokio::spawn({
            let fetch_entered = Arc::clone(&fetch_entered);
            let release_fetch = Arc::clone(&release_fetch);
            async move {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                fetch_entered.notify_one();
                release_fetch.notified().await;
                if status_ok {
                    let body = b"vless://22222222-2222-2222-2222-222222222222@e.example:443?type=tcp&security=tls&sni=s#New";
                    let head = format!(
                        "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = sock.write_all(head.as_bytes()).await;
                    let _ = sock.write_all(body).await;
                } else {
                    sock.write_all(
                        b"HTTP/1.1 503 Service Unavailable\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
                    )
                    .await
                    .unwrap();
                }
            }
        });

        let apply_task = tokio::spawn({
            let svc = Arc::clone(&svc);
            async move {
                svc.dispatch(Command::ApplySubscription {
                    sub_id: "s1".into(),
                })
                .await
            }
        });
        let mut apply_task = apply_task;
        let mut server = server;

        // Wait for the fetch, but never past the apply finishing: an apply that
        // returned early (no connection made) would otherwise hang the test here.
        tokio::select! {
            _ = fetch_entered.notified() => {}
            joined = &mut apply_task => {
                panic!("ApplySubscription finished before the fetch started: {joined:?}")
            }
        }

        // A concurrent mutation changes the active config, so a pending restart is set
        // while the fetch is in flight. The subscription itself stays, so the two branches
        // are told apart below by what each of them did with the result.
        let mut next_settings = staged.settings.clone();
        next_settings.local_socks_port = Some(10999);
        svc.dispatch(Command::Mutate {
            request_id: "req-1".into(),
            intent: Box::new(kasumi_core::mutate::MutationIntent::SetSettings {
                settings: Box::new(next_settings),
            }),
        })
        .await
        .unwrap();
        assert!(svc.current_status().await.unwrap().pending_restart);

        release_fetch.notify_one();
        join_bounded(&mut apply_task, "ApplySubscription")
            .await
            .unwrap();
        join_bounded(&mut server, "the subscription server").await;

        // Which branch the client took, before anything else is asserted: a body that
        // arrived is applied, a 503 is recorded on the subscription. Without this the 503
        // case would pass through the same tail as a truncated 200 and prove nothing.
        let saved = crate::state::try_read_app_state(&*platform)
            .await
            .unwrap()
            .unwrap();
        let applied = saved
            .profiles
            .iter()
            .any(|p| p.meta().sub_id.as_deref() == Some("s1") && p.meta().id != prof.meta().id);
        let sub = saved.subscriptions.iter().find(|s| s.id == "s1").unwrap();
        if status_ok {
            assert!(applied, "a 200 with a body has to reach the apply branch");
            assert!(
                sub.last_error.is_none(),
                "a fetched body must not be recorded as a fetch error: {:?}",
                sub.last_error
            );
        } else {
            assert!(!applied, "a 503 must not apply anything");
            let last_error = sub.last_error.as_deref().unwrap_or("");
            assert!(
                last_error.contains("503"),
                "a 503 has to reach the error-recording branch: {last_error}"
            );
        }
        assert!(
            svc.current_status().await.unwrap().pending_restart,
            "early exit after concurrent mutation must not clear pending_restart (status_ok={status_ok})"
        );
    }
}

#[tokio::test]
async fn apply_subscription_direct_recovery_for_removed_sub_preserves_commit_receipt_for_retry() {
    let (platform, _d) = RecordingPlatform::new();
    let reorder = stage_interrupted_reorder(&platform).await;

    // Do not call spawn_background(): ApplySubscription itself recovers the interrupted commit.
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    let err = svc
        .dispatch(Command::ApplySubscription {
            sub_id: "removed-sub".into(),
        })
        .await
        .unwrap_err();
    assert_eq!(err.0, "subscription not found: removed-sub");
    assert!(!platform.paths.app_state.with_extension("commit").exists());
    assert!(platform.paths.app_state.with_extension("receipt").exists());

    let Response::State(retried) = svc
        .dispatch(Command::Mutate {
            request_id: "req-1".into(),
            intent: Box::new(reorder.clone()),
        })
        .await
        .unwrap()
    else {
        panic!("expected State response");
    };
    assert_eq!(
        retried
            .groups
            .iter()
            .map(|g| g.id.as_str())
            .collect::<Vec<_>>(),
        vec!["g-main", "g-b", "g-a"]
    );

    // A new request id is a deliberate edit: it applies and swaps back.
    let Response::State(second) = svc
        .dispatch(Command::Mutate {
            request_id: "req-2".into(),
            intent: Box::new(reorder),
        })
        .await
        .unwrap()
    else {
        panic!("expected State response");
    };
    assert_eq!(
        second
            .groups
            .iter()
            .map(|g| g.id.as_str())
            .collect::<Vec<_>>(),
        vec!["g-main", "g-a", "g-b"]
    );
}

#[tokio::test]
async fn a_mutation_without_a_request_id_is_refused() {
    let (platform, _d) = RecordingPlatform::new();
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;

    let err = svc
        .dispatch(Command::Mutate {
            intent: Box::new(kasumi_core::mutate::MutationIntent::SetActive { id: None }),
            request_id: "  ".into(),
        })
        .await
        .unwrap_err();
    assert_eq!(err.0, "mutation request id is required");
    assert!(
        !platform.paths.app_state.exists(),
        "a refused request writes nothing"
    );
}

#[tokio::test]
async fn a_restart_keeps_a_core_running_when_it_has_to_finish_a_commit_first() {
    // A3: a save crashed between its payloads. The restart has to finish it before it
    // touches the running core, or it stops a healthy one and then fails to read.
    let (platform, _d) = RecordingPlatform::new();
    seed_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    assert!(platform.running.load(Ordering::SeqCst));

    let mut next = crate::state::try_read_app_state(&*platform)
        .await
        .unwrap()
        .unwrap();
    next.settings.local_socks_port = Some(10999);
    crate::state::stage(&*platform, &next).await.unwrap();

    svc.dispatch(Command::Restart { profile_id: None })
        .await
        .expect("a restart has to finish the save and start again");

    // The commit was finished, the core is up again, and the marker is gone.
    assert!(
        platform.running.load(Ordering::SeqCst),
        "a restart must not leave the device without a core"
    );
    assert!(!platform.paths.app_state.with_extension("commit").exists());
}

#[tokio::test]
async fn a_recovered_commit_that_makes_the_running_profile_unbuildable_marks_pending() {
    let (platform, _d) = RecordingPlatform::new();
    seed_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    assert!(platform.running.load(Ordering::SeqCst));

    let running = svc.running_config.lock().unwrap().clone().unwrap();
    let mut saved = crate::state::try_read_app_state(&*platform)
        .await
        .unwrap()
        .unwrap();
    let prof = saved
        .profiles
        .iter_mut()
        .find(|p| p.meta().id == running.profile_id)
        .unwrap();
    let naive = kasumi_core::profile::switch_protocol(prof, kasumi_core::profile::Protocol::Naive);
    *prof = naive;
    // The saved profile is the same id but now unbuildable on this platform.
    platform.set_unavailable(&[kasumi_core::profile::Protocol::Naive]);
    crate::state::stage(&*platform, &saved).await.unwrap();

    let err = svc
        .dispatch(Command::Restart { profile_id: None })
        .await
        .unwrap_err();
    assert!(
        !err.0.is_empty(),
        "the original config-preparation error must be returned"
    );
    assert!(
        platform.running.load(Ordering::SeqCst),
        "the old core must keep running"
    );
    let status = svc.current_status().await.unwrap();
    assert_eq!(
        status.active_id.as_deref(),
        Some(running.profile_id.as_str())
    );
    assert!(
        status.pending_restart,
        "a running config that no longer matches the saved profile must be pending"
    );
}

#[tokio::test]
async fn an_asset_stamp_waits_for_the_mutation_write_lock() {
    // The production updater finishes an interrupted commit under the mutation
    // state-write lock: a tick must not start its recovery read while that lock is held.
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let (platform, _d) = RecordingPlatform::new();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/geo.dat", listener.local_addr().unwrap());
    let request_seen = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let request_seen2 = Arc::clone(&request_seen);
    let release2 = Arc::clone(&release);
    tokio::spawn(async move {
        if let Ok((mut sock, _)) = listener.accept().await {
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            request_seen2.notify_one();
            release2.notified().await;
            let body = b"geo-bytes";
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = sock.write_all(head.as_bytes()).await;
            let _ = sock.write_all(body).await;
            let _ = sock.shutdown().await;
        }
    });

    let prof = sample_vless();
    let mut state = default_app_state();
    state.active_id = Some(prof.meta().id.clone());
    state.profiles = vec![prof];
    state.asset_files = vec![kasumi_core::state::AssetFile {
        id: "core".into(),
        remarks: "geoip.dat".into(),
        url,
        last_updated: None,
        locked: false,
    }];
    state.settings.asset_auto_update = true;
    state.settings.asset_update_interval = kasumi_core::state::MIN_ASSET_UPDATE_INTERVAL;
    crate::state::write_app_state(&*platform, &state)
        .await
        .unwrap();
    tokio::fs::create_dir_all(&platform.paths.dat_dir)
        .await
        .unwrap();
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;

    let mut tick = tokio::spawn({
        let svc = Arc::clone(&svc);
        let platform = Arc::clone(&platform);
        async move {
            let mut last = std::collections::HashMap::new();
            asset_update::tick(
                &*platform,
                &*svc,
                &svc.serialize,
                &svc.state_write,
                &mut last,
                &|_| {},
            )
            .await;
        }
    });

    tokio::time::timeout(std::time::Duration::from_secs(10), request_seen.notified())
        .await
        .expect("tick should fetch the asset");

    // A mutation is inside its commit: the lock is held and a save is staged.
    let guard = svc.state_write.lock().await;
    let mut next = state.clone();
    next.settings.local_socks_port = Some(10999);
    crate::state::stage(&*platform, &next).await.unwrap();
    let staged = platform.paths.profiles.with_extension("staged");
    let staged_before = tokio::fs::read(&staged).await.unwrap();

    release.notify_one();
    for _ in 0..64 {
        tokio::task::yield_now().await;
    }
    assert!(
        !tick.is_finished(),
        "the updater has to wait for the mutation write lock"
    );
    assert_eq!(
        tokio::fs::read(&staged).await.unwrap(),
        staged_before,
        "the staged payload must still be there"
    );

    drop(guard);
    join_bounded(&mut tick, "the asset updater").await;
    // Released, the tick finishes the commit and the update completes.
    assert!(!platform.paths.app_state.with_extension("commit").exists());
    let after = crate::state::read_app_state(&*platform).await.unwrap();
    assert!(
        after.asset_files[0].last_updated.is_some(),
        "the update should complete after the lock is released"
    );
}

#[tokio::test]
async fn a_subscription_apply_waits_for_the_state_write_lock_before_its_recovery_read() {
    // The fetch-decision read finishes an interrupted commit, which is only safe while
    // nobody stages a payload: it takes the mutation path's state-write lock first, so
    // the fetch cannot even start while a mutation holds it.
    use std::sync::atomic::AtomicBool;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let (platform, _d) = RecordingPlatform::new();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/s", listener.local_addr().unwrap());
    let mut state = default_app_state();
    state.subscriptions = vec![kasumi_core::state::Subscription {
        id: "s1".into(),
        remarks: "Sub".into(),
        url,
        enabled: true,
        group_id: Some("g-main".into()),
        ..Default::default()
    }];
    crate::state::write_app_state(&*platform, &state)
        .await
        .unwrap();
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;

    let reached_fetch = Arc::new(AtomicBool::new(false));
    let mut server = tokio::spawn({
        let reached_fetch = Arc::clone(&reached_fetch);
        async move {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            reached_fetch.store(true, Ordering::SeqCst);
            let mut buf = [0u8; 4096];
            let _ = sock.read(&mut buf).await;
            let _ = sock
                .write_all(b"HTTP/1.1 503 Service Unavailable\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")
                .await;
        }
    });

    // A mutation in flight holds the lock.
    let guard = svc.state_write.lock().await;
    let mut apply = tokio::spawn({
        let svc = Arc::clone(&svc);
        async move {
            svc.dispatch(Command::ApplySubscription {
                sub_id: "s1".into(),
            })
            .await
        }
    });
    for _ in 0..32 {
        tokio::task::yield_now().await;
    }
    assert!(
        !reached_fetch.load(Ordering::SeqCst),
        "the fetch must not start while a mutation holds the state-write lock"
    );

    drop(guard);
    join_bounded(&mut apply, "the subscription apply")
        .await
        .unwrap();
    join_bounded(&mut server, "the subscription server").await;
    assert!(
        reached_fetch.load(Ordering::SeqCst),
        "the fetch runs once free"
    );
}

#[tokio::test]
async fn a_failed_stop_still_reports_the_commit_the_restart_recovered() {
    // A restart reads (and finishes) the saved pair before it stops the core. When the
    // stop fails, the recovered profile switch must still be reported as pending.
    let (platform, _d) = RecordingPlatform::new();
    seed_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    assert!(!pending_restart(&svc).await);

    // A crash left a save that switches to another server between its payloads.
    let mut other = crate::testutil::vless_at(8443);
    other.meta_mut().id = "other".into();
    let mut switched = default_app_state();
    let prof = sample_vless();
    switched.profiles = vec![prof, other];
    switched.active_id = Some("other".into());
    crate::state::stage(&*platform, &switched).await.unwrap();

    // The stop fails, so the old core keeps running.
    platform.fail_stop.store(true, Ordering::SeqCst);
    assert!(
        svc.dispatch(Command::Restart { profile_id: None })
            .await
            .is_err()
    );
    assert!(platform.running.load(Ordering::SeqCst));

    let status = svc.current_status().await.unwrap();
    assert_eq!(status.active_id.as_deref(), Some("other"));
    assert!(
        status.pending_restart,
        "the recovered switch has to be reported while the old core runs"
    );
}

#[tokio::test]
async fn the_status_frame_reuses_its_state_read_until_a_save_changes_it() {
    let (platform, _d) = RecordingPlatform::new();
    seed_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    // A running core, so a corrupt pair shows up as a failed frame rather than as a
    // stopped service that never reads the pair at all.
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();

    // First frame reads the pair; a second frame with the files untouched reuses it,
    // which is what a large profile list would otherwise be decoded for every second.
    assert!(svc.current_status().await.unwrap().active_id.is_some());
    let reads = platform.shell_reads();
    assert!(svc.current_status().await.unwrap().active_id.is_some());
    assert_eq!(
        platform.shell_reads(),
        reads,
        "an unchanged pair must not be decoded again for the next frame"
    );

    // A save that changes the pair invalidates the projection.
    let mut next = default_app_state();
    let mut prof = sample_vless();
    prof.meta_mut().id = "switched".into();
    next.profiles = vec![prof];
    next.active_id = Some("switched".into());
    crate::state::write_app_state(&*platform, &next)
        .await
        .unwrap();
    let reads = platform.shell_reads();
    assert_eq!(
        svc.current_status().await.unwrap().active_id.as_deref(),
        Some("switched")
    );
    assert!(
        platform.shell_reads() > reads,
        "a save has to invalidate the projection"
    );

    // A corrupt pair is still reported, not served from the projection.
    tokio::fs::write(&platform.paths.profiles, b"{ not json")
        .await
        .unwrap();
    let failed = svc.current_status().await.unwrap();
    assert_eq!(failed.service.state, RunState::Failed);
    assert_eq!(
        failed.service.error.as_deref(),
        Some("profiles.json is not valid JSON")
    );
}

#[tokio::test]
async fn auto_start_gets_its_chance_after_a_transient_state_read_error() {
    let (platform, _d) = RecordingPlatform::new();
    let prof = sample_vless();
    let mut state = default_app_state();
    state.profiles = vec![prof.clone()];
    state.active_id = Some(prof.meta().id.clone());
    state.settings.auto_start = true;
    crate::state::write_app_state(&*platform, &state)
        .await
        .unwrap();

    // Boot reads a pair that cannot be read right now: the attempt stays available.
    let saved = tokio::fs::read(&platform.paths.profiles).await.unwrap();
    tokio::fs::write(&platform.paths.profiles, b"{ not json")
        .await
        .unwrap();
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    {
        let _g = svc.serialize.lock().await;
        svc.maybe_auto_start().await;
    }
    assert!(!platform.running.load(Ordering::SeqCst));

    // Once it reads, the saved preference takes effect on the next attempt.
    tokio::fs::write(&platform.paths.profiles, &saved)
        .await
        .unwrap();
    {
        let _g = svc.serialize.lock().await;
        svc.maybe_auto_start().await;
    }
    assert!(
        platform.running.load(Ordering::SeqCst),
        "auto-start has to happen once the state reads"
    );

    // And it stays a one-shot: nothing starts a second core.
    platform.running.store(false, Ordering::SeqCst);
    {
        let _g = svc.serialize.lock().await;
        svc.maybe_auto_start().await;
    }
    assert!(!platform.running.load(Ordering::SeqCst));
}

#[tokio::test]
async fn a_rejected_mutation_still_reports_the_commit_it_recovered() {
    use kasumi_core::state::AdvancedSettings;

    let (platform, _d) = RecordingPlatform::new();
    let prof = sample_vless();
    let mut running = default_app_state();
    running.profiles = vec![prof.clone()];
    running.active_id = Some(prof.meta().id.clone());
    running.settings.local_socks_port = Some(10808);
    crate::state::write_app_state(&*platform, &running)
        .await
        .unwrap();
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    assert!(!pending_restart(&svc).await);

    // A crash left a save that switches to another server between its payloads.
    let mut other = crate::testutil::vless_at(8443);
    other.meta_mut().id = "other".into();
    let mut switched = running.clone();
    switched.profiles = vec![prof, other];
    switched.active_id = Some("other".into());
    crate::state::stage(&*platform, &switched).await.unwrap();

    // The edit itself is refused (the SOCKS and HTTP ports would clash), but the
    // commit it finished on the way is on disk and the running core no longer matches
    // it.
    let err = svc
        .dispatch(Command::Mutate {
            request_id: REQ.into(),
            intent: Box::new(kasumi_core::mutate::MutationIntent::SetSettings {
                settings: Box::new(AdvancedSettings {
                    local_http_port: Some(10808),
                    ..Default::default()
                }),
            }),
        })
        .await
        .unwrap_err();
    assert_eq!(err.0, "the SOCKS and HTTP ports are both 10808");

    let status = svc.current_status().await.unwrap();
    assert_eq!(status.active_id.as_deref(), Some("other"));
    assert!(status.pending_restart);
}

#[tokio::test]
async fn a_reference_to_an_unreadable_pair_still_flags_the_running_core() {
    // B2: the refusal cannot read the saved pair to diff against, so the fallback has to
    // assume the running core may not match it.
    let (platform, _d) = RecordingPlatform::new();
    seed_active(&platform).await;
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    assert!(!pending_restart(&svc).await);

    // The pair turns unreadable, then a mutation is refused.
    tokio::fs::write(&platform.paths.app_state, b"{ not json")
        .await
        .unwrap();
    let err = svc
        .dispatch(Command::Mutate {
            request_id: REQ.into(),
            intent: Box::new(kasumi_core::mutate::MutationIntent::SetActive { id: None }),
        })
        .await
        .unwrap_err();
    assert!(!err.0.is_empty());
    assert!(
        pending_restart(&svc).await,
        "an unreadable saved pair must leave the running core marked stale"
    );
}

#[tokio::test]
async fn a_rejected_merge_import_still_reports_the_commit_it_recovered() {
    use kasumi_core::mutate::ImportMode;

    let (platform, _d) = RecordingPlatform::new();
    let prof = sample_vless();
    let mut running = default_app_state();
    running.profiles = vec![prof.clone()];
    running.active_id = Some(prof.meta().id.clone());
    running.settings.local_socks_port = Some(10808);
    crate::state::write_app_state(&*platform, &running)
        .await
        .unwrap();
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    assert!(!pending_restart(&svc).await);

    // A crash left a save that switches to another server between its payloads.
    let mut other = crate::testutil::vless_at(8443);
    other.meta_mut().id = "other".into();
    let mut switched = running.clone();
    switched.profiles = vec![prof, other];
    switched.active_id = Some("other".into());
    crate::state::stage(&*platform, &switched).await.unwrap();

    // The merge is refused for the port clash its settings would introduce, but it
    // finished that commit on the way.
    let mut clashing = default_app_state().settings;
    clashing.local_http_port = Some(10808);
    let err = svc
        .dispatch(Command::ImportBackup {
            backup: Box::new(Backup {
                state: kasumi_core::state::AppState {
                    settings: clashing,
                    ..default_app_state()
                },
                skipped_profiles: 0,
            }),
            mode: ImportMode::Merge,
            request_id: REQ.into(),
        })
        .await
        .unwrap_err();
    assert!(
        err.0.contains("SOCKS and HTTP ports"),
        "the import has to be refused: {:?}",
        err
    );

    let status = svc.current_status().await.unwrap();
    assert_eq!(status.active_id.as_deref(), Some("other"));
    assert!(status.pending_restart);
}

#[tokio::test]
async fn a_refused_subscription_apply_still_reports_the_recovered_state() {
    use kasumi_core::state::Subscription;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let (platform, _d) = RecordingPlatform::new();
    let prof = sample_vless();
    let mut running = default_app_state();
    running.profiles = vec![prof.clone()];
    running.active_id = Some(prof.meta().id.clone());
    running.settings.local_socks_port = Some(10808);
    crate::state::write_app_state(&*platform, &running)
        .await
        .unwrap();
    let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
    svc.dispatch(Command::Start { profile_id: None })
        .await
        .unwrap();
    assert!(!pending_restart(&svc).await);

    // A second profile the interrupted commit switches to, so the running core no
    // longer matches what is saved.
    let mut other = crate::testutil::vless_at(8443);
    other.meta_mut().id = "other".into();
    other.meta_mut().remarks = "Other".into();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/s", listener.local_addr().unwrap());
    let mut with_sub = running.clone();
    with_sub.profiles = vec![prof, other.clone()];
    with_sub.subscriptions = vec![Subscription {
        id: "s1".into(),
        remarks: "Sub".into(),
        url: url.clone(),
        enabled: true,
        group_id: Some("g-main".into()),
        ..Default::default()
    }];
    crate::state::write_app_state(&*platform, &with_sub)
        .await
        .unwrap();
    let mut switched = with_sub.clone();
    switched.active_id = Some("other".into());

    let mut server = tokio::spawn({
        let platform = Arc::clone(&platform);
        async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let _ = sock.read(&mut buf).await;
            // A crash left this save between its payloads, and the apply that follows
            // cannot write: the write's own staging is what fails.
            crate::state::stage(&*platform, &switched).await.unwrap();
            // The recovery the apply's read finishes syncs the marker first, so the
            // apply's own staging is the 5th sync_dir call.
            platform.fail_next_sync_dir(4);
            let body = b"vless://22222222-2222-2222-2222-222222222222@e.example:443?type=tcp&security=tls&sni=s#New";
            let head = format!(
                "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                body.len()
            );
            let _ = sock.write_all(head.as_bytes()).await;
            let _ = sock.write_all(body).await;
        }
    });

    let err = svc
        .dispatch(Command::ApplySubscription {
            sub_id: "s1".into(),
        })
        .await
        .unwrap_err();
    assert_eq!(
        platform.sync_failures(),
        1,
        "the injected sync_dir failure has to be what the apply hit, not an earlier read"
    );
    assert!(
        err.0.contains("injected sync_dir failure"),
        "the apply failed on the injected write error: {err:?}"
    );
    join_bounded(&mut server, "the subscription server").await;

    // The refused write still leaves the recovered state on disk, and the service
    // reconciles with it instead of keeping the config it started with.
    let status = svc.current_status().await.unwrap();
    assert_eq!(status.active_id.as_deref(), Some("other"));
    assert!(status.pending_restart);
}

#[tokio::test]
async fn sub_update_tick_direct_recovery_preserves_commit_receipt_for_retry() {
    use kasumi_core::mutate::{MutationIntent, apply_mutation};
    use kasumi_core::state::Subscription;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    for status_ok in [true, false] {
        let (platform, _d) = RecordingPlatform::new();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/s", listener.local_addr().unwrap());

        commands::run_mutation(
            &*platform,
            &MutationIntent::AddGroup {
                id: "g-a".into(),
                name: "A".into(),
                sub_id: None,
            },
            REQ,
        )
        .await
        .unwrap();
        commands::run_mutation(
            &*platform,
            &MutationIntent::AddGroup {
                id: "g-b".into(),
                name: "B".into(),
                sub_id: None,
            },
            REQ,
        )
        .await
        .unwrap();
        let initial = commands::run_mutation(
            &*platform,
            &MutationIntent::UpsertSub {
                subscription: Box::new(Subscription {
                    id: "s1".into(),
                    remarks: "Sub".into(),
                    url,
                    enabled: true,
                    group_id: Some("g-main".into()),
                    auto_update: true,
                    interval: 60,
                    ..Default::default()
                }),
                original: None,
                create_group: None,
            },
            REQ,
        )
        .await
        .unwrap();

        // Stage an interrupted ReorderGroups commit mid-fetch, so sub_update::tick's
        // apply / record_error recovers it directly without spawn_background(). The
        // subscription stays, so the two branches stay distinguishable: `apply` goes on
        // to import the fetched profile, `record_error` only records the failure.
        let reorder = MutationIntent::ReorderGroups { from: 1, to: 2 };
        let reorder_sha = crate::state::sha256(&serde_json::to_vec(&reorder).unwrap());
        let mut reordered = initial.clone();
        apply_mutation(&mut reordered, &reorder);
        crate::state_mw::default_chain().run(&initial, &mut reordered);

        let server = tokio::spawn({
            let platform = Arc::clone(&platform);
            let reorder_sha = reorder_sha.clone();
            async move {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                crate::state::stage_with_intent(
                    &*platform,
                    &reordered,
                    Some(&crate::state::CommitIntent::new(reorder_sha.clone(), REQ)),
                    false,
                )
                .await
                .unwrap();
                tokio::fs::rename(
                    platform.paths.profiles.with_extension("staged"),
                    &platform.paths.profiles,
                )
                .await
                .unwrap();
                if status_ok {
                    let body = b"vless://22222222-2222-2222-2222-222222222222@e.example:443?type=tcp&security=tls&sni=s#New";
                    let head = format!(
                        "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = sock.write_all(head.as_bytes()).await;
                    let _ = sock.write_all(body).await;
                } else {
                    sock.write_all(
                        b"HTTP/1.1 503 Service Unavailable\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
                    )
                    .await
                    .unwrap();
                }
            }
        });

        let svc = Service::new(platform.clone() as Arc<dyn Platform>).await;
        let mut last = HashMap::new();
        let mut server = server;
        sub_update::tick(
            &*platform,
            &*svc,
            &svc.serialize,
            &svc.state_write,
            &svc.sub_cookies,
            &mut last,
            &|_| {},
        )
        .await;
        join_bounded(&mut server, "the subscription server").await;

        assert!(!platform.paths.app_state.with_extension("commit").exists());
        assert!(platform.paths.app_state.with_extension("receipt").exists());

        // The branch the tick took is visible in the saved state: only `apply` imports
        // the fetched profile, while `record_error` records the 503 on the subscription.
        let stored = crate::state::read_app_state(&*platform).await.unwrap();
        let imported = stored
            .profiles
            .iter()
            .any(|p| p.meta().sub_id.as_deref() == Some("s1"));
        if status_ok {
            assert!(
                imported,
                "the fetched body has to reach apply, not the error branch"
            );
            assert_eq!(stored.subscriptions[0].last_error, None);
            assert_eq!(stored.subscriptions[0].count, 1);
        } else {
            assert!(!imported, "a failed fetch must not import anything");
            let last_error = stored.subscriptions[0].last_error.as_deref().unwrap_or("");
            assert!(
                last_error.contains("503"),
                "a failed fetch must record the HTTP 503: {last_error}"
            );
        }

        let Response::State(retried) = svc
            .dispatch(Command::Mutate {
                request_id: "req-1".into(),
                intent: Box::new(reorder.clone()),
            })
            .await
            .unwrap()
        else {
            panic!("expected State response");
        };
        assert_eq!(
            retried
                .groups
                .iter()
                .map(|g| g.id.as_str())
                .collect::<Vec<_>>(),
            vec!["g-main", "g-b", "g-a"]
        );

        // A new request id is a deliberate edit: it applies and swaps back.
        let Response::State(second) = svc
            .dispatch(Command::Mutate {
                request_id: "req-2".into(),
                intent: Box::new(reorder),
            })
            .await
            .unwrap()
        else {
            panic!("expected State response");
        };
        assert_eq!(
            second
                .groups
                .iter()
                .map(|g| g.id.as_str())
                .collect::<Vec<_>>(),
            vec!["g-main", "g-a", "g-b"]
        );
    }
}
