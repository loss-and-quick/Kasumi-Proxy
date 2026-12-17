//! The platform boundary: every OS-specific operation the orchestration layer
//! needs. This crate is platform-neutral; each shell (Android via the root module,
//! desktop via the native network stack) provides a [`Platform`] implementation.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::Duration;

use async_trait::async_trait;
use serde_json::Value;
use tokio::sync::mpsc;

use kasumi_core::contract::{LogTarget, ServiceState, TestKind};
use kasumi_core::data_path_plan::{DataPathPlan, HostTraits};
use kasumi_core::enums::CoreEngine;
use kasumi_core::profile::Protocol;
use kasumi_core::request_identity::DeviceFacts;
use kasumi_core::state::ProxyMode;

use crate::lifecycle::spawn_core;
use crate::net::ProxyStatus;

pub type Engine = CoreEngine;

/// A spawned on-demand test core, owned by whoever started it. `kill` (or dropping
/// the handle) tears the throwaway core down — the platform decides whether that
/// process lives in-process or behind a privileged helper.
#[async_trait]
pub trait TestCore: Send + Sync {
    /// Kill the core and reap it. Idempotent.
    async fn kill(&mut self);
}

/// A test core running in this very process — the Android root daemon, the desktop
/// privileged helper, or an in-process dev run. Kill-on-drop (set at spawn) means a
/// cancelled probe future tears it down without an explicit `kill`.
pub struct LocalTestCore {
    child: tokio::process::Child,
}

#[async_trait]
impl TestCore for LocalTestCore {
    async fn kill(&mut self) {
        let _ = self.child.start_kill();
        let _ = self.child.wait().await;
    }
}

/// Spawn a test core in this process (kill-on-drop) and box it as a [`TestCore`].
/// The building block for [`Platform::spawn_test_core`] and any privileged override
/// that first rewrites the config (e.g. the desktop helper injecting an uplink bind).
/// The child dies with its parent (see [`proc::spawn_logged`]); any capability it
/// needs across exec comes from the helper's ambient set, so there's no per-spawn
/// `pre_exec` variant.
pub async fn spawn_local_test_core(
    bin: &str,
    cfg_path: &Path,
    log_path: &Path,
    dat_dir: &str,
    trust: crate::proc::ExecTrust,
) -> anyhow::Result<Box<dyn TestCore>> {
    let child = spawn_core(
        bin,
        &cfg_path.to_string_lossy(),
        log_path,
        dat_dir,
        true,
        trust,
    )
    .await?;
    Ok(Box::new(LocalTestCore { child }))
}

/// Sanitise a profile id for use as a filename component. Ids are normally UUIDs,
/// but imported profiles can carry arbitrary strings, so keep only safe chars and
/// fold the rest to `_`.
pub fn safe_id(id: &str) -> String {
    id.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect()
}

pub fn test_kind_slug(kind: TestKind) -> &'static str {
    match kind {
        TestKind::TcpPing => "tcpping",
        TestKind::RealPing => "realping",
        TestKind::Speed => "speed",
    }
}

/// Absolute on-disk locations the backend reads and writes.
#[derive(Debug, Clone)]
pub struct BackendPaths {
    pub data_dir: PathBuf,
    /// Directory of sing-box `.srs` rule-set files (the path is baked into its
    /// config). Distinct from `data_dir` so a platform can place geo assets anywhere.
    pub srs_dir: PathBuf,
    /// Directory of xray geoip/geosite `.dat` files (passed as `XRAY_LOCATION_ASSET`).
    pub dat_dir: PathBuf,
    pub app_state: PathBuf,
    pub profiles: PathBuf,
    pub xray_config: PathBuf,
    pub singbox_config: PathBuf,
    pub run_dir: PathBuf,
    /// JSON file the daemon writes its WS `{port, token}` to, for the UI to read.
    pub ws_info: PathBuf,
    /// Static UI root the daemon serves over HTTP. `None` where the host serves the
    /// UI itself (Android KSU WebUI) — there the daemon exposes only WS.
    pub webroot: Option<PathBuf>,
}

impl BackendPaths {
    /// Per-target log file, `<data_dir>/<target>.log`.
    pub fn log(&self, target: LogTarget) -> PathBuf {
        let name = match target {
            LogTarget::Daemon => "daemon",
            LogTarget::Xray => "xray",
            LogTarget::Singbox => "singbox",
            LogTarget::TunEngine => "tun-engine",
        };
        self.data_dir.join(format!("{name}.log"))
    }

    /// The active sing-box core's cache file. Under `run_dir`, which the privileged
    /// data path owns on every platform, since the core writes it as root.
    pub fn singbox_cache(&self) -> PathBuf {
        self.run_dir.join("singbox-cache.db")
    }

    /// The per-run launch config a materialized control plane starts the
    /// core from. Beside the canonical semantic configs (which never carry
    /// control ports or secrets), under `run_dir` with the same ownership
    /// as the cache file; written owner-only and removed whenever the run
    /// ends, fails, or is replaced.
    pub fn runtime_config(&self, engine: CoreEngine) -> PathBuf {
        let name = match engine {
            CoreEngine::SingBox => "singbox.launch.json",
            CoreEngine::Xray => "xray.launch.json",
        };
        self.run_dir.join(name)
    }

    /// Provider meta per subscription; see [`crate::sub_meta`].
    pub fn sub_meta(&self) -> PathBuf {
        self.data_dir.join("sub-meta.json")
    }

    /// The stable cross-process lock file serializing state readers and writers.
    pub fn state_lock(&self) -> PathBuf {
        self.data_dir.join("app-state.lock")
    }

    /// The durable record of a judged refresh artifact whose install has not
    /// landed yet (revision + semantic hash + root + plan). Written before
    /// any teardown so a process restart can retry exactly that artifact or
    /// fail closed on a mismatch, never a newer saved build.
    pub fn judged_refresh_record(&self) -> PathBuf {
        self.data_dir.join("judged-refresh.json")
    }

    /// The staged core config of the judged artifact the record names,
    /// written before the record so the record never points at a missing or
    /// half-written config.
    pub fn judged_refresh_staged(&self) -> PathBuf {
        self.data_dir.join("judged-refresh-config.json")
    }

    /// The durable user-stop intent marker: written before any teardown of
    /// an explicit Stop, removed only by a successful start. Its presence
    /// suppresses every automatic start/recovery path across processes —
    /// a failed Stop (record removal, flagging, or teardown all failing)
    /// must not let the next process resurrect what the user stopped.
    pub fn user_stop_marker(&self) -> PathBuf {
        self.data_dir.join("user-stop")
    }

    /// The random Happ HWID used when the device yields none; see [`crate::identity`].
    pub fn happ_device_id(&self) -> PathBuf {
        self.data_dir.join("happ-device-id")
    }

    /// The random seed of Incy's HWID when Incy's SSAID is unknown.
    pub fn incy_seed(&self) -> PathBuf {
        self.data_dir.join("incy-seed")
    }

    /// Temporary SOCKS-only config file for an on-demand test core on `port`.
    /// Kept in the runtime dir (the privileged helper owns it) rather than the
    /// GUI's data dir, so the helper never acts on a caller-chosen path.
    pub fn test_config(&self, port: u16) -> PathBuf {
        self.run_dir.join(format!("test-{port}.json"))
    }

    /// Temporary log file written by an on-demand test core on `port`.
    /// Kept in the runtime dir (the privileged helper owns it) rather than the
    /// GUI's data dir, so the helper never acts on a caller-chosen path.
    pub fn test_log(&self, port: u16) -> PathBuf {
        self.run_dir.join(format!("test-{port}.log"))
    }

    /// Stable path of the retained test-core log for one (profile, kind). Overwritten
    /// on each test of that kind: kept when the test failed (so the UI can show why),
    /// removed when it passed — always in sync with the `err` the row shows.
    pub fn retained_test_log(&self, profile_id: &str, kind: TestKind) -> PathBuf {
        self.data_dir.join(format!(
            "test-last-{}-{}.log",
            test_kind_slug(kind),
            safe_id(profile_id)
        ))
    }
}

/// Installed core versions probed off the host. `CoreEngine` isn't hashable, so the
/// two engines are explicit fields rather than a map.
#[derive(Debug, Clone, Default)]
pub struct InstalledCores {
    pub xray: Option<String>,
    pub singbox: Option<String>,
}

/// Raw platform probe (installed cores + runtime features); the `capabilities`
/// command shapes it into the wire `Capabilities` for the UI.
#[derive(Debug, Clone)]
pub struct PlatformCapabilities {
    pub cores: InstalledCores,
    pub tun: bool,
    /// UI-runtime tag for this host (e.g. `"ksu"` on Android, `"desktop"` elsewhere).
    pub bridge: String,
}

/// One app in the per-app filter list. On Android a package and its uid (matched by
/// `iptables --uid-owner`, keyed `pkg:uid`); on desktop a launcher entry and the
/// program it runs (matched by process name, keyed `exe:<path>` — see
/// `kasumi_core::app_process`). The `appFilter` key is the only contract the
/// routing reads.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub struct AppInfo {
    /// Android package name; on desktop the launcher entry's id.
    pub pkg: String,
    /// Android uid; `0` on desktop.
    pub uid: i32,
    pub system: bool,
    /// Desktop: the program's resolved path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exe: Option<String>,
    /// Desktop: the launcher's display name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// Desktop: the launcher icon as a `data:` URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon: Option<String>,
}

/// Basic filesystem metadata returned by [`Platform::file_metadata`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileMeta {
    pub len: u64,
    pub modified_secs: u64,
}

/// An advisory cross-process file lock held for the lifetime of the value.
///
/// Backed by [`std::fs::File::lock`], which Android only supports from Rust 1.98
/// (flock). With an older std the lock fails with `Unsupported`, and the state
/// layer fails closed instead of reading or committing unlocked.
pub struct StateFileLock(#[allow(dead_code)] pub(crate) std::fs::File);

/// Options for [`Platform::stop_data_path`].
#[derive(Debug, Clone, Default)]
pub struct StopDataPath {
    /// Skip the terminal "stopped" status so a restart doesn't blip the UI.
    pub keep_service_state: bool,
}

/// Per-app filtering — present only where the OS can route per app (Android).
#[async_trait]
pub trait AppFilterCapability: Send + Sync {
    /// Enumerate installed apps for the app-filter UI.
    async fn list_apps(&self) -> anyhow::Result<Vec<AppInfo>>;
}

/// OS-specific operations. The defaulted methods aren't meaningful on every
/// platform; a host overrides only the ones it supports.
#[async_trait]
pub trait Platform: Send + Sync {
    /// Trust policy for spawned executables. Privileged helper launches keep
    /// strict ownership/writability checks; unprivileged user launches must
    /// allow a user-owned core.
    fn exec_trust(&self) -> crate::proc::ExecTrust {
        crate::proc::ExecTrust::Privileged
    }

    fn paths(&self) -> &BackendPaths;

    /// One-time boot setup before any command is served (sysctl locks, `/dev/net/tun`…).
    async fn boot_init(&self) -> anyhow::Result<()> {
        Ok(())
    }

    /// The host facts a data-path plan is resolved against.
    fn host_traits(&self) -> HostTraits;

    /// Whether this platform honours the non-tun proxy modes (proxy-only / system /
    /// pac). Where it doesn't (the Android root module), the plan normalizes
    /// `proxyMode` to `tun` — so e.g. a restored desktop backup carrying a non-tun
    /// mode can't strip the tun inbound out from under the data path.
    fn supports_proxy_modes(&self) -> bool {
        self.host_traits().proxy_modes
    }

    /// Protocols this host's cores can't run. The UI hides them, imports and
    /// subscriptions skip them with a reason, and a start refuses a profile that uses
    /// one, instead of a core failing on it.
    fn unavailable_protocols(&self) -> &'static [Protocol] {
        &[]
    }

    /// Spawn the core from the on-disk config and bring up the data path `plan`
    /// describes. Resolves once the core is confirmed up, or errors with a reason.
    async fn start_data_path(&self, plan: &DataPathPlan) -> anyhow::Result<()>;

    /// Stop the core/helpers and remove all routing. Idempotent.
    async fn stop_data_path(&self, opts: StopDataPath) -> anyhow::Result<()>;

    /// Align the OS-level proxy with `mode` after a successful data-path start:
    /// point the OS at the core's local inbound where the mode asks for it
    /// (`system`/`pac`, at the ports in `plan`), clear any previously-set one
    /// otherwise — so a mode switch can't leave a stale OS proxy behind. Runs in the
    /// client process (GUI / daemon), never the privileged helper: the OS proxy lives
    /// in the logged-in user's session (gsettings / D-Bus / HKCU), which the helper's isn't.
    /// The first apply records the pre-existing OS proxy so [`Platform::clear_os_proxy`]
    /// can restore it rather than blank a proxy the user configured by hand.
    /// Default: no-op for platforms without an OS-proxy integration.
    async fn set_os_proxy(&self, _mode: ProxyMode, _plan: &DataPathPlan) -> Result<(), String> {
        Ok(())
    }

    /// Undo [`Platform::set_os_proxy`]: restore the OS proxy from the record it wrote,
    /// or leave the OS proxy untouched when there is no record (it isn't ours).
    /// Idempotent; called on every data-path stop whatever the mode. Default: no-op.
    async fn clear_os_proxy(&self) -> Result<(), String> {
        Ok(())
    }

    /// Current data-path status (liveness + traffic counters).
    async fn service_state(&self) -> anyhow::Result<ServiceState>;

    /// The profile the recorded data path was started with — what its core dials,
    /// for a process that did not start it. `None` when the record is absent or
    /// predates the field, so an older document reads as "unknown", never as the
    /// saved selection. Default: no record to read.
    async fn running_profile_id(&self) -> Option<String> {
        None
    }

    /// The typed root the recorded data path was started with, for a process
    /// that did not start it. A proxy-group root names no profile, so
    /// `running_profile_id` cannot express it; the typed projection is what
    /// tells a later process the running core dials a group. `None` when the
    /// record is absent or predates the projection. Default: no record.
    async fn running_root(&self) -> Option<kasumi_core::proxy_group::ActiveTarget> {
        None
    }

    /// Probe installed cores and runtime features.
    async fn capabilities(&self) -> anyhow::Result<PlatformCapabilities>;

    /// Absolute path to a core binary, for spawning on-demand test cores.
    fn core_path(&self, engine: Engine) -> PathBuf;

    /// Whether a core is live and the local SOCKS port to reach it on, for the
    /// proxy-vs-direct decision in subscription/asset fetches.
    async fn proxy_status(&self) -> anyhow::Result<ProxyStatus>;

    /// Open an already-validated http(s) URL in the user's browser.
    async fn open_url(&self, _url: &str) -> anyhow::Result<()> {
        anyhow::bail!("opening links is not supported here")
    }

    /// What this device reports in a subscription request (OS, version, model, locale).
    async fn device_facts(&self) -> DeviceFacts {
        DeviceFacts::default()
    }

    /// The SSAID Android stored for `package` under `user`, when it is installed.
    async fn stored_ssaid(&self, _user: u32, _package: &str) -> Option<String> {
        None
    }

    /// The hex SSAID key of Android `user` (`userkey` in `settings_ssaid.xml`).
    async fn ssaid_user_key(&self, _user: u32) -> Option<String> {
        None
    }

    /// A stable host id (Linux `/etc/machine-id`, Windows `MachineGuid`), raw.
    async fn machine_id(&self) -> Option<String> {
        None
    }

    /// Post-process a downloaded asset (geoip/geosite → `.srs` for sing-box).
    async fn convert_asset(&self, _filename: &str) -> anyhow::Result<()> {
        Ok(())
    }

    /// Whether a geo asset file exists in the platform's dat directory.
    async fn has_asset(&self, filename: &str) -> bool {
        let p = self.paths().dat_dir.join(filename);
        tokio::fs::metadata(p)
            .await
            .map(|m| m.is_file())
            .unwrap_or(false)
    }

    /// Mutate a freshly built core config in place to apply OS-specific knobs the
    /// neutral builder must not assume (e.g. sing-box's root-binary tun needs
    /// `auto_redirect` + `strict_route` on Android).
    fn tune_config(&self, _engine: Engine, _config: &mut Value) {}

    /// Per-app filtering, where the OS supports it.
    fn app_filter(&self) -> Option<&dyn AppFilterCapability> {
        None
    }

    /// A receiver that yields once each time the active uplink changes, so the
    /// `Service` can re-pin routing. `None` where the platform can't watch links.
    fn watch_network_change(&self) -> Option<mpsc::Receiver<()>> {
        None
    }

    /// Whether an uplink change needs the running data-path rebuilt. `plan` is the
    /// one it was started with, `None` when this process did not start it. A data
    /// path that names nothing about the uplink keeps its cores and their
    /// connections; one whose configs or routes bind to the uplink can't.
    fn uplink_change_restarts(&self, _plan: Option<&DataPathPlan>) -> bool {
        true
    }

    /// A receiver that yields once each time the machine wakes from suspend/hibernate,
    /// so the `Service` can restart the data-path: a core left running across a sleep can
    /// hold stale routing/DNS state that only a restart re-pins. `None` where the platform
    /// has no resume signal (e.g. Android, which handles wake another way).
    fn watch_system_resume(&self) -> Option<mpsc::Receiver<()>> {
        None
    }

    /// Whether all data-path processes are still alive (drives the watchdog).
    /// `None` where the platform can't report it.
    async fn data_path_healthy(&self) -> Option<bool> {
        None
    }

    /// Spawn a throwaway test core for `port`, logging to the helper-owned test
    /// log path. The platform writes `config` to the helper-owned config path for
    /// `port` (never a caller-chosen path) before spawning. A platform that splits
    /// privilege overrides this to run the core in its root helper — so the core
    /// can bind its outbound to the physical uplink (`SO_BINDTODEVICE`, which needs
    /// `CAP_NET_RAW`) and escape an active tun. The default is the plain in-process
    /// spawn (kill-on-drop): right for the Android root daemon (its iptables mark
    /// chain already spares root test traffic) and in-process dev.
    async fn spawn_test_core(
        &self,
        engine: Engine,
        port: u16,
        config: &str,
    ) -> anyhow::Result<Box<dyn TestCore>> {
        self.write_test_config(port, config)
            .await
            .map_err(|e| anyhow::anyhow!("failed to write test config: {e}"))?;
        let bin = self.core_path(engine);
        let dat = self.paths().dat_dir.to_string_lossy().into_owned();
        let cfg_path = self.paths().test_config(port);
        let log_path = self.paths().test_log(port);
        spawn_local_test_core(
            &bin.to_string_lossy(),
            &cfg_path,
            &log_path,
            &dat,
            self.exec_trust(),
        )
        .await
    }

    /// TCP-connect latency to `host:port` in ms, `None` when unreachable. The
    /// connect must leave over the physical uplink, not an active tun, or it
    /// measures the tunnel. The default plain connect is right where this
    /// process is never captured: the Android daemon runs as root, which the
    /// mark chain and the sing-box tun spare, and a desktop run with no tun.
    async fn tcp_ping(&self, host: &str, port: u16, timeout: Duration) -> Option<u64> {
        crate::net::tcp_ping(host, port, timeout).await
    }

    /// Dial `host:port` for the TLS probe. Where the platform's own tun would capture
    /// a plain connect, it must escape that the way `tcp_ping` does: a probe caught by
    /// the tunnel answers with whatever the proxy terminates, not the node's
    /// certificate, and the pin would be taken from the wrong server.
    async fn probe_tls_dial(
        &self,
        host: &str,
        port: u16,
    ) -> std::io::Result<tokio::net::TcpStream> {
        tokio::net::TcpStream::connect((host, port)).await
    }

    /// Leaf certificate fingerprint and subject of `host:port`, with `disable_sni`
    /// dropping the server name from the ClientHello to match a profile that sends
    /// none.
    async fn probe_tls_cert(
        &self,
        host: &str,
        port: u16,
        sni: Option<&str>,
        alpn: &[String],
        insecure: bool,
        disable_sni: bool,
    ) -> Result<crate::commands::TlsCertInfo, crate::commands::CommandError> {
        crate::tls_probe::probe_with(
            host,
            port,
            sni,
            alpn,
            insecure,
            disable_sni,
            self.probe_tls_dial(host, port),
        )
        .await
    }

    /// Read `path` as raw bytes, returning `Ok(None)` when missing (`NotFound`)
    /// and `Err` on other I/O failures (e.g. `PermissionDenied`).
    async fn read_file(&self, path: &Path) -> std::io::Result<Option<Vec<u8>>> {
        crate::fs::os::read_file(path).await
    }

    /// Overwrite `path` with `bytes`.
    async fn write_file(&self, path: &Path, bytes: &[u8]) -> std::io::Result<()> {
        crate::fs::os::write_file(path, bytes).await
    }

    /// Atomically write `bytes` to `path` via a temp sibling, flush + `sync_all`,
    /// rename, and `sync_dir` on the parent directory, cleaning up the temp file
    /// on failure.
    async fn write_file_atomic(&self, path: &Path, bytes: &[u8]) -> std::io::Result<()> {
        crate::fsjson::os::write_bytes_atomic_stage(path, bytes).await?;
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            self.sync_dir(parent).await?;
        }
        Ok(())
    }

    /// [`Platform::write_file_atomic`] for secret-bearing files: the temp
    /// sibling is created owner-only before any byte lands in it, so the
    /// rename never publishes a world-readable moment or file.
    async fn write_file_atomic_owner_only(&self, path: &Path, bytes: &[u8]) -> std::io::Result<()> {
        crate::fsjson::os::write_bytes_atomic_stage_owner_only(path, bytes).await?;
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty())
            && let Err(sync_err) = self.sync_dir(parent).await
        {
            // The rename already published the file: a failed durability
            // sync must not leave secret bytes on disk until some later
            // event happens to clean them up. Unlink first, then report.
            if let Err(remove_err) = self.remove_file(path).await
                && remove_err.kind() != std::io::ErrorKind::NotFound
            {
                kasumi_log::ks_warn!(
                    crate::targets::SERVICE,
                    "removing the owner-only file {} after a failed sync_dir also failed: {remove_err}",
                    path.display()
                );
            }
            return Err(sync_err);
        }
        Ok(())
    }

    /// Write `bytes` into a temp sibling and flush + `sync_all`, returning the temp
    /// path without renaming it into place.
    async fn stage_file_atomic(
        &self,
        path: &Path,
        bytes: &[u8],
    ) -> std::io::Result<std::path::PathBuf> {
        crate::fsjson::os::stage_bytes_atomic(path, bytes).await
    }

    /// Rename a staged temp file into place, removing the temp on failure.
    async fn commit_staged_file(&self, tmp: &Path, path: &Path) -> std::io::Result<()> {
        crate::fsjson::os::commit_staged_file(tmp, path).await
    }

    /// Create `path` with `bytes` only if it does not already exist.
    async fn write_file_if_absent(&self, path: &Path, bytes: &[u8]) -> std::io::Result<bool> {
        crate::fs::os::write_file_if_absent(path, bytes).await
    }

    /// Acquire a shared cross-process lock for reading the state document.
    /// `Ok(None)` means no lock file exists yet (nobody has written); an
    /// acquisition failure is an error the caller must surface, not continue
    /// unlocked past.
    async fn lock_state_shared(&self) -> std::io::Result<Option<StateFileLock>> {
        crate::fs::os::lock_file_shared(&self.paths().state_lock()).await
    }

    /// Acquire an exclusive cross-process lock for writing the state document.
    /// `Ok(None)` only when the parent directory is missing, so the real
    /// write surfaces that error; any other failure is an error.
    async fn lock_state_exclusive(&self) -> std::io::Result<Option<StateFileLock>> {
        crate::fs::os::lock_file_exclusive(&self.paths().state_lock()).await
    }

    /// Rename or move `from` to `to`.
    async fn rename_file(&self, from: &Path, to: &Path) -> std::io::Result<()> {
        crate::fs::os::rename_file(from, to).await
    }

    /// Remove `path`, propagating errors including `NotFound`.
    async fn remove_file(&self, path: &Path) -> std::io::Result<()> {
        crate::fs::os::remove_file(path).await
    }

    /// Flush directory entries for `dir` (no-op on Windows).
    async fn sync_dir(&self, dir: &Path) -> std::io::Result<()> {
        crate::fs::os::sync_dir(dir).await
    }

    /// List entry names directly under `dir`.
    async fn list_dir(&self, dir: &Path) -> std::io::Result<Vec<String>> {
        crate::fs::os::list_dir(dir).await
    }

    /// Recursively create `dir` and any missing parent directories.
    async fn create_dir_all(&self, dir: &Path) -> std::io::Result<()> {
        crate::fs::os::create_dir_all(dir).await
    }

    /// Recursively remove `dir` and all of its contents.
    async fn remove_dir_all(&self, dir: &Path) -> std::io::Result<()> {
        crate::fs::os::remove_dir_all(dir).await
    }

    /// Query metadata for `path`, returning `Ok(None)` when missing (`NotFound`).
    async fn file_metadata(&self, path: &Path) -> std::io::Result<Option<FileMeta>> {
        crate::fs::os::file_metadata(path).await
    }

    /// Whether the core binary for `engine` exists on the host.
    async fn core_exists(&self, engine: Engine) -> bool {
        matches!(
            self.file_metadata(&self.core_path(engine)).await,
            Ok(Some(_))
        )
    }

    /// Write the temporary SOCKS-only config for a test core on `port`. Rejects
    /// symlink path components so a caller cannot redirect a privileged write.
    async fn write_test_config(&self, port: u16, cfg: &str) -> std::io::Result<()> {
        let path = self.paths().test_config(port);
        if let Some(parent) = path.parent() {
            // Validate existing ancestors before creation; reject_symlink_components
            // ignores missing components, so we also re-check after creation.
            crate::proc::reject_symlink_components(parent)?;
            self.create_dir_all(parent).await?;
            crate::proc::reject_symlink_components(parent)?;
        }
        crate::proc::reject_symlink_components(&path)?;
        self.write_file_atomic(&path, cfg.as_bytes()).await
    }

    /// Read the temporary log of a test core on `port`, if present.
    async fn read_temp_test_log(&self, port: u16) -> Option<String> {
        let path = self.paths().test_log(port);
        if crate::proc::reject_symlink_components(&path).is_err() {
            return None;
        }
        match self.read_file(&path).await {
            Ok(Some(bytes)) => Some(String::from_utf8_lossy(&bytes).into_owned()),
            _ => None,
        }
    }

    /// Clean up the temporary config and log files of a test core on `port`.
    /// Rejects symlinked parent components but removes a symlink leaf by name
    /// (without following it) so a planted symlink cannot block the next run.
    async fn cleanup_test_core(&self, port: u16) {
        let cfg = self.paths().test_config(port);
        let log = self.paths().test_log(port);
        for p in [cfg, log] {
            if let Some(parent) = p.parent()
                && crate::proc::reject_symlink_components(parent).is_err()
            {
                continue;
            }
            // remove_file removes the directory entry itself; a symlink leaf is
            // unlinked, not followed to its target.
            let _ = self.remove_file(&p).await;
        }
    }

    /// Read the retained test-core log for a profile's last failed real-ping/speed-test,
    /// or empty if none (it passed, was never run, or has no log).
    async fn read_test_log(&self, profile_id: &str, kind: TestKind) -> String {
        let path = self.paths().retained_test_log(profile_id, kind);
        self.read_file(&path)
            .await
            .ok()
            .flatten()
            .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
            .unwrap_or_default()
    }

    /// Write the retained test-core log for a profile's failed probe.
    async fn write_test_log(&self, profile_id: &str, kind: TestKind, content: &str) {
        let path = self.paths().retained_test_log(profile_id, kind);
        let _ = self.write_file_atomic(&path, content.as_bytes()).await;
    }

    /// Record why a test failed when it failed without a core log worth reading, so the
    /// row's log sheet explains the failure instead of showing an empty file. A core log
    /// with content is left alone.
    async fn note_test_failure(&self, profile_id: &str, kind: TestKind, err: &str) {
        let said = self.read_test_log(profile_id, kind).await;
        if said.trim().is_empty() {
            self.write_test_log(profile_id, kind, &format!("{err}\n"))
                .await;
        }
    }

    /// Drop the retained test-core log for one test kind of a profile.
    async fn remove_test_log(&self, profile_id: &str, kind: TestKind) {
        let path = self.paths().retained_test_log(profile_id, kind);
        let _ = self.remove_file(&path).await;
    }

    /// Drop every retained test-core log for a profile across all test kinds.
    async fn remove_test_logs(&self, profile_id: &str) {
        for kind in [TestKind::TcpPing, TestKind::RealPing, TestKind::Speed] {
            self.remove_test_log(profile_id, kind).await;
        }
    }

    /// Delete every retained test log whose profile isn't in `live_ids`.
    async fn sweep_orphan_test_logs(&self, live_ids: &HashSet<String>) {
        let data_dir = &self.paths().data_dir;
        let names = self.list_dir(data_dir).await.unwrap_or_default();
        for name in names {
            let Some(rest) = name
                .strip_prefix("test-last-")
                .and_then(|r| r.strip_suffix(".log"))
            else {
                continue;
            };
            let id = [TestKind::TcpPing, TestKind::RealPing, TestKind::Speed]
                .iter()
                .find_map(|k| rest.strip_prefix(test_kind_slug(*k))?.strip_prefix('-'));
            if id.is_some_and(|id| !live_ids.contains(id)) {
                let _ = self.remove_file(&data_dir.join(&name)).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kasumi_core::contract::RunState;

    fn paths() -> BackendPaths {
        let d = PathBuf::from("/data");
        BackendPaths {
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
        }
    }

    #[test]
    fn log_paths_are_under_data_dir() {
        let p = paths();
        assert_eq!(p.log(LogTarget::Daemon), PathBuf::from("/data/daemon.log"));
        assert_eq!(
            p.log(LogTarget::Singbox),
            PathBuf::from("/data/singbox.log")
        );
        assert_eq!(
            p.log(LogTarget::TunEngine),
            PathBuf::from("/data/tun-engine.log")
        );
    }

    #[test]
    fn retained_test_log_path() {
        let p = paths();
        assert_eq!(
            p.retained_test_log("p1", TestKind::RealPing),
            PathBuf::from("/data/test-last-realping-p1.log")
        );
        assert_eq!(
            p.retained_test_log("p/1:x", TestKind::Speed),
            PathBuf::from("/data/test-last-speed-p_1_x.log")
        );
        // Temp test config/log live in the helper-owned runtime dir, not data_dir.
        assert_eq!(
            p.test_config(10808),
            PathBuf::from("/data/run/test-10808.json")
        );
        assert_eq!(p.test_log(10808), PathBuf::from("/data/run/test-10808.log"));
    }

    /// A minimal implementor: proves the trait is object-safe and the defaulted
    /// methods are usable as-is.
    struct Stub(BackendPaths);

    #[async_trait]
    impl Platform for Stub {
        fn paths(&self) -> &BackendPaths {
            &self.0
        }
        fn host_traits(&self) -> HostTraits {
            HostTraits {
                proxy_modes: false,
                app_routing: kasumi_core::data_path_plan::AppRouting::PerUid,
            }
        }
        async fn start_data_path(&self, _plan: &DataPathPlan) -> anyhow::Result<()> {
            Ok(())
        }
        async fn stop_data_path(&self, _opts: StopDataPath) -> anyhow::Result<()> {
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
            Ok(PlatformCapabilities {
                cores: InstalledCores::default(),
                tun: false,
                bridge: "stub".into(),
            })
        }
        fn core_path(&self, _engine: Engine) -> PathBuf {
            PathBuf::new()
        }
        async fn proxy_status(&self) -> anyhow::Result<ProxyStatus> {
            Ok(ProxyStatus {
                running: false,
                socks_port: 0,
                http_port: 0,
                force_port: 0,
            })
        }
    }

    #[tokio::test]
    async fn stub_uses_trait_defaults() {
        let p: Box<dyn Platform> = Box::new(Stub(paths()));
        p.boot_init().await.unwrap();
        p.convert_asset("geoip.dat").await.unwrap();
        assert!(p.app_filter().is_none());
        assert!(p.watch_network_change().is_none());
        assert!(p.watch_system_resume().is_none());
        assert_eq!(p.data_path_healthy().await, None);
        assert_eq!(p.service_state().await.unwrap().state, RunState::Stopped);
    }
}
