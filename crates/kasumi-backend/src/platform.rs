//! The platform boundary: every OS-specific operation the orchestration layer
//! needs. This crate is platform-neutral; each shell (Android via the root module,
//! desktop via the native network stack) provides a [`Platform`] implementation.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::io::AsyncWriteExt;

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
) -> anyhow::Result<Box<dyn TestCore>> {
    let child = spawn_core(bin, &cfg_path.to_string_lossy(), log_path, dat_dir, true).await?;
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

    /// Provider meta per subscription; see [`crate::sub_meta`].
    pub fn sub_meta(&self) -> PathBuf {
        self.data_dir.join("sub-meta.json")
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
    pub fn test_config(&self, port: u16) -> PathBuf {
        self.data_dir.join(format!("test-{port}.json"))
    }

    /// Temporary log file written by an on-demand test core on `port`.
    pub fn test_log(&self, port: u16) -> PathBuf {
        self.data_dir.join(format!("test-{port}.log"))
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
    async fn set_os_proxy(&self, _mode: ProxyMode, _plan: &DataPathPlan) {}

    /// Undo [`Platform::set_os_proxy`]: restore the OS proxy from the record it wrote,
    /// or leave the OS proxy untouched when there is no record (it isn't ours).
    /// Idempotent; called on every data-path stop whatever the mode. Default: no-op.
    async fn clear_os_proxy(&self) {}

    /// Current data-path status (liveness + traffic counters).
    async fn service_state(&self) -> anyhow::Result<ServiceState>;

    /// The profile the recorded data path was started with — what its core dials,
    /// for a process that did not start it. `None` when the record is absent or
    /// predates the field, so an older document reads as "unknown", never as the
    /// saved selection. Default: no record to read.
    async fn running_profile_id(&self) -> Option<String> {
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
    fn has_asset(&self, filename: &str) -> bool {
        self.paths().dat_dir.join(filename).is_file()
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

    /// Spawn a throwaway test core for `cfg_path`, logging to `log_path`. A platform
    /// that splits privilege overrides this to run the core in its root helper — so
    /// the core can bind its outbound to the physical uplink (`SO_BINDTODEVICE`,
    /// which needs `CAP_NET_RAW`) and escape an active tun. The default is the plain
    /// in-process spawn (kill-on-drop): right for the Android root daemon (its
    /// iptables mark chain already spares root test traffic) and in-process dev.
    async fn spawn_test_core(
        &self,
        engine: Engine,
        cfg_path: &Path,
        log_path: &Path,
    ) -> anyhow::Result<Box<dyn TestCore>> {
        let bin = self.core_path(engine);
        let dat = self.paths().dat_dir.to_string_lossy().into_owned();
        spawn_local_test_core(&bin.to_string_lossy(), cfg_path, log_path, &dat).await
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

    /// Whether the core binary for `engine` exists on the host.
    async fn core_exists(&self, engine: Engine) -> bool {
        crate::fs::exists(self.core_path(engine)).await
    }

    /// Write the temporary SOCKS-only config for a test core on `port`.
    async fn write_test_config(&self, port: u16, cfg: &str) -> std::io::Result<()> {
        let path = self.paths().test_config(port);
        crate::fsjson::write_text_atomic(&path, cfg).await
    }

    /// Read the temporary log of a test core on `port`, if present.
    async fn read_temp_test_log(&self, port: u16) -> Option<String> {
        let path = self.paths().test_log(port);
        crate::fs::read_text(&path).await
    }

    /// Clean up the temporary config and log files of a test core on `port`.
    async fn cleanup_test_core(&self, port: u16) {
        crate::fs::remove_file(self.paths().test_config(port)).await;
        crate::fs::remove_file(self.paths().test_log(port)).await;
    }

    /// Read the retained test-core log for a profile's last failed real-ping/speed-test,
    /// or empty if none (it passed, was never run, or has no log).
    async fn read_test_log(&self, profile_id: &str, kind: TestKind) -> String {
        let path = self.paths().retained_test_log(profile_id, kind);
        crate::fs::read_text(&path).await.unwrap_or_default()
    }

    /// Write the retained test-core log for a profile's failed probe.
    async fn write_test_log(&self, profile_id: &str, kind: TestKind, content: &str) {
        let path = self.paths().retained_test_log(profile_id, kind);
        let _ = crate::fsjson::write_text_atomic(&path, content).await;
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
        crate::fs::remove_file(&path).await;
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
        for name in crate::fs::list_names(data_dir).await {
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
                crate::fs::remove_file(data_dir.join(&name)).await;
            }
        }
    }

    /// Flush a directory entry so renames into or out of it survive a power loss.
    async fn sync_dir(&self, dir: &Path) -> std::io::Result<()>;

    /// Replace `path` with `bytes` durably: write a synced temporary sibling, rename it
    /// into place and flush the directory, so a crash leaves the old content or the new
    /// one and never a torn file. The temporary file is removed on any failure.
    ///
    /// This and [`Platform::rename_file`] / [`Platform::remove_file`] are the file
    /// primitives of a state commit: which file is written and in what order is the
    /// backend's policy, the operations themselves are the platform's.
    async fn write_file(&self, path: &Path, bytes: &[u8], mode: WriteMode) -> std::io::Result<()> {
        write_file_durably(self, path, bytes, mode).await
    }

    /// Rename one file over another.
    async fn rename_file(&self, from: &Path, to: &Path) -> std::io::Result<()> {
        tokio::fs::rename(from, to).await
    }

    /// Remove a file. A caller that needs a missing file to be nothing to do handles
    /// `NotFound` itself, as the commit path does.
    async fn remove_file(&self, path: &Path) -> std::io::Result<()> {
        if self.fail_state_file_removal(path) {
            return Err(std::io::Error::other("injected file removal failure"));
        }
        tokio::fs::remove_file(path).await
    }

    /// Read a file whole. `Ok(None)` is a file that is not there; any other failure is
    /// an error, because a state file that exists and cannot be read is not the empty
    /// case. Test platforms override [`Platform::fail_state_file_read`] to drive it.
    async fn read_file(&self, path: &Path) -> std::io::Result<Option<Vec<u8>>> {
        if self.fail_state_file_read(path) {
            return Err(std::io::Error::other("injected file read failure"));
        }
        match tokio::fs::read(path).await {
            Ok(bytes) => Ok(Some(bytes)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                // A dangling symlink reads as NotFound through the link but the
                // directory entry exists: treating it as absent lets a later save
                // replace the link, which is not the verified-absence #463 needs.
                match tokio::fs::symlink_metadata(path).await {
                    Ok(_) => Err(std::io::Error::other(format!(
                        "state file entry exists but cannot be read: {e}"
                    ))),
                    Err(meta_err) if meta_err.kind() == std::io::ErrorKind::NotFound => Ok(None),
                    Err(meta_err) => Err(meta_err),
                }
            }
            Err(e) => Err(e),
        }
    }

    /// [`StateFileStamp`] for a state file: the fingerprint the status cache keys on. A
    /// platform whose filesystem is not this process's (a privileged helper's, a device
    /// over a socket) overrides it so the cache sees the same files the reader reads.
    /// `None` means the file is verified absent. An existing but unreadable entry (for
    /// example a dangling symlink) returns a stamp with no identity/change, so callers
    /// can treat it as inconclusive rather than as absence.
    async fn state_file_stamp(&self, path: &Path) -> Option<StateFileStamp> {
        let meta = match tokio::fs::metadata(path).await {
            Ok(meta) => meta,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return match tokio::fs::symlink_metadata(path).await {
                    // The name exists but cannot be stat'ed through the link (a dangling
                    // symlink): inconclusive, not verified absence.
                    Ok(_) => Some(StateFileStamp {
                        len: 0,
                        modified: None,
                        mode: None,
                        identity: None,
                        change_ns: None,
                    }),
                    Err(meta_err) if meta_err.kind() == std::io::ErrorKind::NotFound => None,
                    Err(_) => Some(StateFileStamp {
                        len: 0,
                        modified: None,
                        mode: None,
                        identity: None,
                        change_ns: None,
                    }),
                };
            }
            Err(_) => {
                return Some(StateFileStamp {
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
        Some(StateFileStamp {
            len: meta.len(),
            modified: meta.modified().ok(),
            mode,
            identity,
            change_ns,
        })
    }

    /// Test hook: whether reading this state file should fail as unreadable (as a
    /// directory in its place would). Always `false` on a real platform.
    fn fail_state_file_read(&self, _path: &Path) -> bool {
        false
    }

    /// Test hook: whether the write queue should report a failure at the flush, as a
    /// `write_all` that only queued its last write does. Always `false` on a real
    /// platform.
    fn fail_file_flush(&self) -> bool {
        false
    }

    /// Test hook: whether removing this state file should fail. Always `false` on a
    /// real platform; a test platform overrides it to drive the "the marker could not
    /// be removed" branch, which no filesystem permission can express portably.
    fn fail_state_file_removal(&self, _path: &Path) -> bool {
        false
    }
}

/// Whether a durable write may replace an existing file or must fail if one is there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteMode {
    Replace,
    CreateNew,
}

/// Flush the queued write so its failure reaches the caller before the rename.
/// `write_all` may return with the last write still queued — its error then surfaces at
/// the next flush or write, and `sync_all` performs one, so a sync could report success
/// while the bytes it was given never reached the file. Test platforms override
/// [`Platform::fail_file_flush`] to stand in for a queued write failing here.
async fn flush_queued(
    platform: &(impl Platform + ?Sized),
    file: &mut tokio::fs::File,
) -> std::io::Result<()> {
    if platform.fail_file_flush() {
        return Err(std::io::Error::other("injected write failure"));
    }
    file.flush().await
}

/// What a state file looks like to the status cache: its size, its modification time,
/// its permission bits and, where the platform provides them, its identity and metadata
/// change time. Size, mtime and mode are not enough on their own: a file can be replaced
/// with content of the same length at the same mtime and mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StateFileStamp {
    pub len: u64,
    pub modified: Option<std::time::SystemTime>,
    /// The permission bits where the platform has them.
    pub mode: Option<u32>,
    /// Filesystem identity where the platform provides it (inode on Unix, file index on
    /// Windows).
    pub identity: Option<u64>,
    /// Metadata change time in nanoseconds since the Unix epoch, where available.
    pub change_ns: Option<i128>,
}

fn sync_parent_path(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

/// The one durable-write implementation: a synced temporary sibling renamed into
/// place, with the directory flushed. A failure at any step — including the rename,
/// which is where a full payload could otherwise be left beside the real file —
/// removes the temporary before the error goes out, but only after this write
/// created it.
async fn write_file_durably(
    platform: &(impl Platform + ?Sized),
    path: &Path,
    bytes: &[u8],
    mode: WriteMode,
) -> std::io::Result<()> {
    static TMP_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let tmp = loop {
        let n = TMP_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let candidate = path.with_extension(format!("tmp.{}.{n}", std::process::id()));
        let mut options = tokio::fs::OpenOptions::new();
        options.write(true).create_new(true);
        match options.open(&candidate).await {
            Ok(file) => break (candidate, file),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    };
    let (tmp, mut file) = tmp;
    let written = async {
        file.write_all(bytes).await?;
        flush_queued(platform, &mut file).await?;
        file.sync_all().await
    }
    .await;
    if let Err(e) = written {
        let _ = tokio::fs::remove_file(&tmp).await;
        return Err(e);
    }
    // A create must not replace whatever holds the name — a `metadata` check followed by
    // a rename can be beaten by another writer, and follows symlinks, so a dangling one
    // would be overwritten. A hard link publishes the synced bytes without replacing: it
    // fails with `AlreadyExists` when the name is taken, however that happened.
    if matches!(mode, WriteMode::CreateNew) {
        if let Err(e) = tokio::fs::hard_link(&tmp, path).await {
            let _ = tokio::fs::remove_file(&tmp).await;
            return Err(e);
        }
        let _ = tokio::fs::remove_file(&tmp).await;
        return platform.sync_dir(sync_parent_path(path)).await;
    }
    if let Err(e) = tokio::fs::rename(&tmp, path).await {
        let _ = tokio::fs::remove_file(&tmp).await;
        return Err(e);
    }
    // The rename happened, so the new content is live; only its directory entry may
    // still be missing. Nothing to clean up, and the caller is told.
    platform.sync_dir(sync_parent_path(path)).await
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

    #[tokio::test]
    async fn a_create_never_replaces_what_holds_the_name() {
        let (p, _d) = crate::testutil::TestPlatform::new();
        let path = p.paths().app_state.with_extension("snapshot");
        p.write_file(&path, b"first", WriteMode::CreateNew)
            .await
            .unwrap();

        // The name is taken — by a file, or by a dangling link whose target does not
        // exist. Both make `CreateNew` fail: publishing must not replace either.
        let err = p
            .write_file(&path, b"second", WriteMode::CreateNew)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(tokio::fs::read(&path).await.unwrap(), b"first");

        #[cfg(unix)]
        {
            let dangling = p.paths().app_state.with_extension("dangling");
            std::os::unix::fs::symlink(p.paths().app_state.with_extension("gone"), &dangling)
                .unwrap();
            let err = p
                .write_file(&dangling, b"content", WriteMode::CreateNew)
                .await
                .unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
            assert!(
                tokio::fs::symlink_metadata(&dangling)
                    .await
                    .unwrap()
                    .file_type()
                    .is_symlink(),
                "the link itself must survive"
            );
        }

        // Replacement is a different promise and still replaces.
        p.write_file(&path, b"third", WriteMode::Replace)
            .await
            .unwrap();
        assert_eq!(tokio::fs::read(&path).await.unwrap(), b"third");
        let leftovers: Vec<String> = std::fs::read_dir(path.parent().unwrap())
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.contains(".tmp."))
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_dangling_symlink_reads_as_an_error_not_absence() {
        let (p, _d) = crate::testutil::TestPlatform::new();
        let dangling = p.paths().app_state.with_extension("dangling-read");
        std::os::unix::fs::symlink(p.paths().app_state.with_extension("gone"), &dangling).unwrap();

        let err = p.read_file(&dangling).await.unwrap_err();
        assert_ne!(
            err.kind(),
            std::io::ErrorKind::NotFound,
            "a dangling symlink exists on disk; it must not read as absent"
        );
        assert!(
            tokio::fs::symlink_metadata(&dangling)
                .await
                .unwrap()
                .file_type()
                .is_symlink(),
            "the link itself must survive the read"
        );
    }

    #[tokio::test]
    async fn create_new_write_does_not_remove_a_preexisting_temp_name() {
        let (p, _d) = crate::testutil::TestPlatform::new();
        let path = p.paths().app_state.with_extension("snapshot-clean");
        let stale_tmp = path.with_extension(format!("tmp.{}", std::process::id()));
        tokio::fs::write(&stale_tmp, b"stale").await.unwrap();

        p.write_file(&path, b"fresh", WriteMode::CreateNew)
            .await
            .unwrap();

        assert_eq!(tokio::fs::read(&path).await.unwrap(), b"fresh");
        assert_eq!(
            tokio::fs::read(&stale_tmp).await.unwrap(),
            b"stale",
            "a temp name this write never created must survive"
        );
    }

    #[tokio::test]
    async fn a_write_that_fails_at_the_flush_never_reaches_the_rename() {
        let (p, _d) = crate::testutil::TestPlatform::new();
        let path = p.paths().app_state.clone();
        p.write_file(&path, b"old", WriteMode::Replace)
            .await
            .unwrap();

        // `write_all` can return with the last write still queued, and its failure then
        // surfaces at the flush. The flush has to happen before the rename, or the sync
        // reports success and incomplete bytes become the file.
        p.fail_file_flush();
        let err = p
            .write_file(&path, b"new", WriteMode::Replace)
            .await
            .unwrap_err();
        assert_eq!(err.to_string(), "injected write failure");
        assert_eq!(tokio::fs::read(&path).await.unwrap(), b"old");
        let leftovers: Vec<String> = std::fs::read_dir(path.parent().unwrap())
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.contains(".tmp."))
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
    }

    #[test]
    fn sync_parent_path_uses_current_dir_for_bare_filenames() {
        assert_eq!(sync_parent_path(Path::new("bare.json")), Path::new("."));
        assert_eq!(
            sync_parent_path(Path::new("data/bare.json")),
            Path::new("data")
        );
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
        assert_eq!(p.test_config(10808), PathBuf::from("/data/test-10808.json"));
        assert_eq!(p.test_log(10808), PathBuf::from("/data/test-10808.log"));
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
        async fn sync_dir(&self, _dir: &Path) -> std::io::Result<()> {
            Ok(())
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
