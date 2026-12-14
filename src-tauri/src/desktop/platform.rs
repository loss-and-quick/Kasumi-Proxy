//! The desktop `Platform`: thin orchestration over the neutral lifecycle steps,
//! shared by Linux and Windows. The bring-up flow, status reporting and teardown are
//! identical across both OSes; the handful of genuine differences (tun-up wait, byte
//! counters, tun capability, sing-box stack, the wintun precheck) are funnelled
//! through the [`DesktopOs`] seam, implemented per-OS in `linux::os` /
//! `windows::os`. The native tun + routing live in `routing`/`network`. Neutral
//! lifecycle steps (config build, geo sync, core/tun2socks spawn, liveness verify)
//! come from `kasumi-backend`.

use std::path::{Path, PathBuf};
use std::time::Duration;

use async_trait::async_trait;
use serde_json::Value;
use tokio::sync::mpsc;

use kasumi_backend::fs::os::{exists, read_text, remove_file, write_text};
use kasumi_backend::fsjson::{
    fail_data_path, mark_data_path_failed, read_data_path_state, write_data_path_state,
    write_data_path_state_logged,
};
use kasumi_backend::lifecycle::{
    missing_rule_sets, random_tun_iface, referenced_srs, spawn_core, sync_geo_asset,
    verify_core_alive,
};
use kasumi_backend::net::ProxyStatus;
use kasumi_backend::platform::{
    AppFilterCapability, AppInfo, BackendPaths, Engine, InstalledCores, Platform,
    PlatformCapabilities, StopDataPath, TestCore, spawn_local_test_core,
};
use kasumi_backend::proc::{
    kill_if_running, pid_record_matches_any, pid_record_matches_bin, read_pid_record, write_pidfile,
};
use kasumi_backend::updater::now_secs;
use kasumi_core::contract::{LogTarget, RunState, ServiceState};
use kasumi_core::data_path_plan::{AppRouting, DataPathPlan, HostTraits, TunPlan};
use kasumi_core::data_path_state::DataPathState;
use kasumi_core::enums::CoreEngine;
use kasumi_core::request_identity::DeviceFacts;
use kasumi_core::state::ProxyMode;

use crate::desktop::paths::DesktopPaths;
use crate::desktop::singbox::prepare_singbox_config;
use crate::desktop::{OsSeam, network, resume, routing, tun_engine};
use kasumi_log::{ks_error, ks_info};

use crate::targets::PLATFORM as AREA;

/// The per-OS seam: only the parts of the data-path that genuinely differ between
/// Linux and Windows. Everything else lives in the shared [`DesktopPlatform`].
#[async_trait]
pub(crate) trait DesktopOs: Send + Sync {
    fn new() -> anyhow::Result<Self>
    where
        Self: Sized;

    /// Extra precheck before the external-tun path (Windows: the bundled
    /// `wintun.dll` must be on disk). Linux has nothing to check.
    async fn precheck_external_tun(&self, p: &DesktopPaths) -> anyhow::Result<()>;

    /// Wait for the freshly-created tun `name` to come up before addressing/routing.
    /// Linux is best-effort (proceeds even on timeout, matching its `ip` flow);
    /// Windows errors if the wintun adapter never appears.
    async fn await_tun_up(&self, name: &str) -> anyhow::Result<()>;

    /// RX/TX byte counters for `iface`, or `(0, 0)` where unsupported (Windows has
    /// no `/proc/net/dev`).
    async fn iface_traffic(&self, iface: Option<&str>) -> (u64, u64);

    /// Whether a tun is creatable right now (Linux checks `/dev/net/tun`; Windows
    /// always can — sing-box embeds wintun, the external-tun path checks the DLL at
    /// start).
    async fn tun_capable(&self) -> bool;

    /// The host id: `/etc/machine-id` on Linux, `MachineGuid` on Windows.
    async fn machine_id(&self) -> Option<String>;

    /// OS name and release, a generic model and the UI locale.
    async fn device_facts(&self) -> DeviceFacts;
}

pub struct DesktopPlatform {
    p: DesktopPaths,
    os: OsSeam,
    /// This in-process data-path runs unprivileged because the saved proxy mode needs
    /// no privileges, so no privileged helper was brought up. A live switch to tun
    /// then can't succeed and is refused with a restart-required error (see
    /// [`Platform::start_data_path`]); the helper-backed and skip-elevation instances
    /// leave this `false` and behave exactly as before.
    gated_unprivileged: bool,
    /// Constructed for the privileged helper/service (Windows LocalSystem service or
    /// the Linux helper process). This drives executable trust independently of the
    /// target OS so a service-launched core is still verified as privileged.
    privileged_service: bool,
    /// Portable/AppImage helper: the process is elevated, but co-located core
    /// binaries may be user-owned. `resolve_bin_dir` still confines any
    /// `--bin-dir` override to a verified trusted directory in release builds.
    portable_exec_trust: bool,
}

impl DesktopPlatform {
    pub fn new() -> anyhow::Result<Self> {
        Self::build(false, false, false)
    }

    /// An in-process platform for a session that came up with no privileged helper
    /// (the saved proxy mode needs none). It serves the non-tun modes fully but
    /// refuses a live switch to tun, which the helper-less process can't bring up.
    pub fn new_gated() -> anyhow::Result<Self> {
        Self::build(true, false, false)
    }

    /// Platform for the privileged helper/service process (Windows LocalSystem
    /// service, Linux helper). Executable launches use the Privileged trust policy.
    pub fn privileged() -> anyhow::Result<Self> {
        Self::build(false, true, false)
    }

    /// Platform for an explicitly elevated portable/AppImage helper session. The
    /// process is privileged, but co-located core binaries may be user-owned; an
    /// untrusted `--bin-dir` override is still rejected by `DesktopPaths::resolve()`.
    #[cfg(target_os = "linux")]
    pub(crate) fn privileged_portable() -> anyhow::Result<Self> {
        Self::build(false, true, true)
    }

    #[cfg_attr(target_os = "windows", allow(dead_code))]
    fn build(
        gated_unprivileged: bool,
        privileged_service: bool,
        portable_exec_trust: bool,
    ) -> anyhow::Result<Self> {
        Self::with_paths_mode(
            DesktopPaths::resolve()?,
            gated_unprivileged,
            privileged_service,
            portable_exec_trust,
        )
    }

    /// Construct over prebuilt paths, bypassing the env/exe reads in
    /// [`DesktopPaths::resolve`] (tests inject a tempdir layout).
    #[cfg(test)]
    pub(crate) fn with_paths(p: DesktopPaths, gated_unprivileged: bool) -> anyhow::Result<Self> {
        Self::with_paths_mode(p, gated_unprivileged, false, false)
    }

    /// Construct over prebuilt paths with an explicit privileged-service flag.
    pub(crate) fn with_paths_mode(
        p: DesktopPaths,
        gated_unprivileged: bool,
        privileged_service: bool,
        portable_exec_trust: bool,
    ) -> anyhow::Result<Self> {
        Ok(Self {
            p,
            os: OsSeam::new()?,
            gated_unprivileged,
            privileged_service,
            portable_exec_trust,
        })
    }

    #[cfg(target_os = "windows")]
    pub(crate) fn desktop_paths(&self) -> &DesktopPaths {
        &self.p
    }

    fn core_bin(&self, engine: CoreEngine) -> &str {
        match engine {
            CoreEngine::SingBox => &self.p.singbox_bin,
            CoreEngine::Xray => &self.p.xray_bin,
        }
    }

    async fn read_state(&self) -> Option<DataPathState> {
        read_data_path_state(self, &self.p.data_path_state_file).await
    }

    /// Mark the running data-path failed, keeping the engine/tun it recorded so
    /// teardown still reaps the right helper. No bail (the caller decides).
    async fn set_failed(&self, reason: &str) {
        mark_data_path_failed(self, &self.p.data_path_state_file, reason).await;
    }

    async fn fail(&self, reason: &str) -> anyhow::Result<()> {
        ks_error!(AREA, "data-path start failed: {reason}");
        fail_data_path(self, &self.p.data_path_state_file, reason).await
    }

    /// The user's TUN-exclude CIDRs (e.g. docker bridge networks) from the saved
    /// settings, parsed into a list. Empty when unset — the proxy-server bypass still
    /// applies on its own. An unreadable state is an error, not an empty list: those
    /// CIDRs are the user's routing policy, and dropping them sends that traffic
    /// through the proxy.
    async fn tun_exclude_cidrs(&self) -> anyhow::Result<Vec<String>> {
        tun_exclude_cidrs_of(kasumi_backend::state::try_read_state_shell_on(self).await)
    }

    async fn core_version(&self, engine: CoreEngine) -> Option<String> {
        let bin = self.core_bin(engine);
        if !exists(bin).await {
            return None;
        }
        let (code, out) = crate::desktop::run_out(&[bin, "version"]).await;
        if code != 0 {
            return None;
        }
        out.lines()
            .next()
            .map(|l| l.trim().to_string())
            .filter(|s| !s.is_empty())
    }

    /// Which core is actually running (PID truth), or `None`.
    async fn running_engine(&self) -> Option<CoreEngine> {
        let record = read_pid_record(&self.p.pidfile).await?;
        if pid_record_matches_bin(record, &self.p.xray_bin).await {
            return Some(CoreEngine::Xray);
        }
        if pid_record_matches_bin(record, &self.p.singbox_bin).await {
            return Some(CoreEngine::SingBox);
        }
        None
    }

    /// Keep sing-box's geo `.srs` rule-sets in step with their `.dat` sources and
    /// fail fast if any referenced rule-set is still missing. Shared by the native
    /// and the socks-only (external-tun) sing-box paths.
    async fn singbox_geo_prep(&self, cfg_text: &str) -> anyhow::Result<()> {
        let needed = referenced_srs(cfg_text);
        let geo = Path::new(&self.p.geodat2srs_bin);
        let dat = self.p.backend.dat_dir.as_path();
        let srs = self.p.backend.srs_dir.as_path();
        sync_geo_asset(self, "geoip", dat, srs, geo, &needed).await;
        sync_geo_asset(self, "geosite", dat, srs, geo, &needed).await;
        if !missing_rule_sets(self, cfg_text).await.is_empty() {
            return self.fail("missing rule_set assets").await;
        }
        Ok(())
    }

    /// Spawn the proxy core (`<bin> run -c <cfg>`), persist its pid and confirm it
    /// stayed up. Shared by the native and external-tun bring-ups.
    async fn spawn_core_verify(&self, bin: &str, cfg: &str, log: &Path) -> anyhow::Result<()> {
        let dat_dir = self.p.backend.dat_dir.to_string_lossy().into_owned();
        let mut child = spawn_core(bin, cfg, log, &dat_dir, false, self.exec_trust()).await?;
        let pid = child.id().unwrap_or(0) as i32;
        if let Err(e) = write_pidfile(&self.p.pidfile, pid).await {
            let _ = child.kill().await;
            let _ = child.wait().await;
            return self
                .fail(&format!("failed to record core pidfile: {e}"))
                .await;
        }
        if !verify_core_alive(pid, bin, 6, Duration::from_millis(250)).await {
            return self
                .fail(&format!("core exited on startup — see {}", log.display()))
                .await;
        }
        Ok(())
    }

    /// Bring up the data-path a plan describes. The shared steps (binary/config
    /// checks, geo prep, core spawn) live here; the genuinely different shapes are
    /// the plan's tun: none (the core's local inbound is the whole data path), native
    /// (the sing-box core owns it), or external (a helper fronts a socks-only core).
    /// Engine-specific spawn details live solely in [`super::tun_engine`].
    async fn start_proxy(&self, plan: &DataPathPlan) -> anyhow::Result<()> {
        let engine = plan.engine;
        let is_singbox = engine == CoreEngine::SingBox;
        let core_bin = self.core_bin(engine).to_owned();
        // A materialized launch starts (and is tuned in place) from its own
        // runtime file; the canonical path stays the semantic document.
        let cfg = match &plan.launch_config {
            Some(path) => path.to_string_lossy().into_owned(),
            None => {
                if is_singbox {
                    self.p.backend.singbox_config.to_string_lossy().into_owned()
                } else {
                    self.p.backend.xray_config.to_string_lossy().into_owned()
                }
            }
        };
        let log = self.p.backend.log(if is_singbox {
            LogTarget::Singbox
        } else {
            LogTarget::Xray
        });
        if !exists(&core_bin).await {
            return self.fail("core binary missing").await;
        }
        if !exists(&cfg).await {
            return self.fail("config missing").await;
        }

        let cfg_text = read_text(&cfg).await.unwrap_or_default();
        if let Err(e) =
            kasumi_backend::lifecycle::validate_geo_assets(self, engine, &cfg_text).await
        {
            return self.fail(&e.message).await;
        }
        if is_singbox {
            self.singbox_geo_prep(&cfg_text).await?;
        }

        let ext = match &plan.tun {
            TunPlan::None => {
                // proxy-only/system/pac: the core's local socks/http inbound is the
                // whole data path — no tun device, no routing rewrite, and nothing to
                // escape (the core's own egress rides the physical default route).
                return self.spawn_core_verify(&core_bin, &cfg, &log).await;
            }
            TunPlan::Native {
                force_tun,
                bypass_lan,
            } => {
                // Native sing-box tun: the core owns the tun; the server bypass is baked
                // into the config (route_exclude_address) by prepare_singbox_config.
                prepare_singbox_config(
                    self,
                    &cfg,
                    &self.p.tun_iface_file,
                    &self.p.tun2_iface_file,
                    *force_tun,
                )
                .await?;

                // Defensive sweep before bring-up: if a previous core crashed (so
                // stop_data_path never ran its teardown), its orphaned auto_route rules
                // would otherwise survive and black-hole the fresh tun. Idempotent —
                // clears nothing on a clean start.
                routing::clear_singbox_autoroute(&self.p.tun_iface_file, &self.p.tun2_iface_file)
                    .await;

                // The escape rule must exist before the core dials anything: its very
                // first connections (DNS bring-up, the server uplink) already carry the
                // egress mark. Everything unmarked — any uid, root included — stays
                // captured by the tun.
                routing::apply_escape_rules(*bypass_lan).await;

                return self.spawn_core_verify(&core_bin, &cfg, &log).await;
            }
            TunPlan::External(ext) => ext,
        };

        // External userspace tun in front of a socks-only core.
        self.os.precheck_external_tun(&self.p).await?;
        // Resolve the proxy servers before any tun route is up (needs DNS). They,
        // plus the user's TUN-exclude CIDRs (e.g. docker networks), route straight
        // out instead of through the proxy.
        let servers = crate::desktop::net::resolve_servers(&cfg_text).await;
        // An xray core whose egress escapes the tun takes the system's DNS through
        // the tun too, so it follows the core's DNS settings instead of going
        // straight to the network's resolver. It reaches its own servers through
        // the addresses pinned below, not through that DNS. A socks-only sing-box
        // resolves server names through the system resolver itself, so its
        // resolvers stay off the tun.
        let escapes = can_escape_tun();
        let capture_dns = escapes && engine == CoreEngine::Xray;
        // The TUN exclusions ride the plan, resolved from the same committed
        // snapshot as the config — a judged start must not mix them with a
        // newer saved edit. Only a plan deserialized from before the policy
        // field existed falls back to the saved read.
        let tun_excludes = match &plan.policy {
            Some(policy) => policy.tun_excludes.clone(),
            None => self.tun_exclude_cidrs().await?,
        };
        let bypass = routing::bypass_cidrs(&servers, &tun_excludes, !capture_dns).await;

        // Every outbound the core dials the network with (servers + direct) must
        // escape the tun instead of looping back through the external tun helper.
        // Without this, the `direct` outbound carrying geo-`direct` (e.g. RU)
        // traffic, or a server other than `proxy`, is captured and loops. On Linux
        // the outbounds carry the escape mark and the main table picks the uplink,
        // so they follow an uplink change; elsewhere they are bound to the uplink.
        // A harmless no-op in unprivileged in-process dev, where there's no managed
        // tun to escape. (sing-box's native `auto_route` path escapes on its own.)
        // It runs after the DNS pinning so the `dns` outbound that adds escapes too.
        if capture_dns {
            pin_xray_servers(Path::new(&cfg), &servers).await;
        }
        if escapes {
            if routing::CORE_ESCAPES_BY_MARK {
                // Nothing else keeps an unmarked core off the tun: it would loop.
                if !inject_escape_mark(engine, Path::new(&cfg)).await {
                    return self.fail("could not mark the core's egress").await;
                }
            } else {
                inject_uplink_bind(engine, Path::new(&cfg)).await;
            }
        }

        self.spawn_core_verify(&core_bin, &cfg, &log).await?;

        let iface = random_tun_iface();
        let _ = write_text(&self.p.tun_iface_file, &iface).await;
        let helper_log = self.p.backend.log(LogTarget::TunEngine);
        // The core's own outbounds escape the tun (see above), so the helper needs no
        // fwmark — its upstream is loopback (the core's SOCKS) and never hits routing
        // anyway.
        let mut helper = tun_engine::spawn(
            self,
            ext.engine,
            &self.p,
            &iface,
            plan.ports.socks,
            &helper_log,
            &ext.opts,
            self.exec_trust(),
        )
        .await?;
        if let Err(e) =
            write_pidfile(&self.p.tun2socks_pidfile, helper.id().unwrap_or(0) as i32).await
        {
            let _ = helper.kill().await;
            let _ = helper.wait().await;
            return self
                .fail(&format!("failed to record tun helper pidfile: {e}"))
                .await;
        }
        // The helper creates the tun device; wait for it before addressing/routing.
        self.os.await_tun_up(&iface).await?;
        routing::apply_external_tun_routing(
            &iface,
            &bypass,
            capture_dns,
            &core_bin,
            ext.bypass_lan,
            &self.p.route_state_file,
        )
        .await?;
        Ok(())
    }
}

impl Default for DesktopPlatform {
    fn default() -> Self {
        Self::new().expect("desktop paths resolve")
    }
}

/// Whether a core spawned from *this* process will hold an effective `CAP_NET_RAW`,
/// so its uplink bind (`SO_BINDTODEVICE` / `bind_interface`) can escape an active tun.
/// Gates the test-core bind, and the main bridged core's where it binds. Only the
/// privileged data-path owner qualifies: the root helper on Linux, the LocalSystem
/// service on Windows. In-process dev on unix is unprivileged and skips the bind
/// (there's no managed tun to escape there anyway).
///
/// It checks the effective `CAP_NET_RAW` directly (which reads true under a root *or*
/// caps-only helper whose bounding set keeps `NET_RAW`, and false for unprivileged
/// dev) instead of the old `geteuid() == 0` proxy — so the gate stays honest whether
/// the helper is launched as root (pkexec) or as the GUI uid with file caps (NixOS
/// wrappers). Fails closed on a query error (see
/// [`capabilities::has_effective_net_raw`]).
/// The trust policy for executables this platform launches. A platform
/// constructed for the privileged service or the Linux capability helper uses
/// Privileged; a plain in-process GUI platform falls back to the Linux
/// capability check (for the in-process cap-run case) and is otherwise UserOwned.
pub(crate) fn exec_trust_for(privileged_service: bool) -> kasumi_backend::proc::ExecTrust {
    if privileged_service {
        return kasumi_backend::proc::ExecTrust::Privileged;
    }
    #[cfg(target_os = "linux")]
    {
        if crate::desktop::capabilities::is_privileged_data_path() {
            kasumi_backend::proc::ExecTrust::Privileged
        } else {
            kasumi_backend::proc::ExecTrust::UserOwned
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        kasumi_backend::proc::ExecTrust::UserOwned
    }
}

fn can_bind_uplink() -> bool {
    #[cfg(target_os = "linux")]
    {
        crate::desktop::capabilities::has_effective_net_raw()
    }
    #[cfg(not(target_os = "linux"))]
    {
        // The Windows data-path runs in the LocalSystem service; there's no
        // unprivileged in-process tun path to distinguish.
        true
    }
}

/// The helper binary a recorded data path runs, if any.
fn expected_helper<'a>(state: &DataPathState, p: &'a DesktopPaths) -> Option<&'a str> {
    let helper = state.helpers().into_iter().next()?;
    tun_engine::helper_bin(helper.engine, p)
}

/// When the data-path record is missing/corrupt/stale but the core is alive,
/// only explicit external-tun evidence means a helper must still be running.
/// `route_state_exists` is written only by the external-tun routing path.
/// `xray_core_with_tun_iface` covers an xray external tun whose routing state
/// was never written: xray never owns a tun natively and a proxy-only/no-tun
/// xray never creates a tun iface, so this is never a native or no-tun data path.
fn unknown_record_needs_helper(route_state_exists: bool, xray_core_with_tun_iface: bool) -> bool {
    route_state_exists || xray_core_with_tun_iface
}

/// Desktop per-app filter: the launcher's programs, matched by process name in the
/// core's own routing (`kasumi_core::app_process`). The filter is baked into the
/// built config, so a change shows up as a pending restart.
#[async_trait]
impl AppFilterCapability for DesktopPlatform {
    async fn list_apps(&self) -> anyhow::Result<Vec<AppInfo>> {
        Ok(crate::desktop::apps::list_apps().await)
    }
}

#[async_trait]
impl Platform for DesktopPlatform {
    fn paths(&self) -> &BackendPaths {
        &self.p.backend
    }

    fn exec_trust(&self) -> kasumi_backend::proc::ExecTrust {
        if self.portable_exec_trust {
            return kasumi_backend::proc::ExecTrust::UserOwned;
        }
        exec_trust_for(self.privileged_service)
    }

    fn host_traits(&self) -> HostTraits {
        HostTraits {
            proxy_modes: true,
            app_routing: AppRouting::PerProcess,
        }
    }

    async fn set_os_proxy(&self, mode: ProxyMode, plan: &DataPathPlan) -> Result<(), String> {
        let ports = &plan.ports;
        crate::desktop::apply_os_proxy(mode, ports.socks, plan.os_proxy_http_port(), ports.pac)
            .await
    }

    async fn clear_os_proxy(&self) -> Result<(), String> {
        crate::desktop::clear_os_proxy().await
    }

    async fn boot_init(&self) -> anyhow::Result<()> {
        use anyhow::Context;
        // Unlike Android (RUN_DIR ⊂ DATADIR), the desktop runtime dir may live under
        // a different base (XDG_RUNTIME_DIR / %LOCALAPPDATA%), so both must be created
        // explicitly. Propagate failures: a run-dir that can't be created surfaces as a
        // `failed:` state instead of silently misbehaving downstream.
        self.create_dir_all(std::path::Path::new(&self.p.datadir))
            .await
            .with_context(|| format!("create data dir {}", self.p.datadir))?;
        self.create_dir_all(std::path::Path::new(&self.p.run_dir))
            .await
            .with_context(|| format!("create run dir {}", self.p.run_dir))?;
        // Fresh start: seed a stopped document so a stale value can't make status lie
        // before the first command. Drop the pre-document `service-started` marker.
        // Nothing is running yet, so a write failure is propagated rather than leaving
        // a stale record behind.
        write_data_path_state(
            self,
            &self.p.data_path_state_file,
            &DataPathState::default(),
        )
        .await
        .with_context(|| format!("write data-path state {}", self.p.data_path_state_file))?;
        let _ = remove_file(&format!("{}/service-started", self.p.run_dir)).await;
        // Older versions recorded the core engine in a marker file next to the configs.
        let _ = remove_file(&Path::new(&self.p.datadir).join("engine")).await;
        Ok(())
    }

    async fn start_data_path(&self, plan: &DataPathPlan) -> anyhow::Result<()> {
        let engine = plan.engine;
        ks_info!(
            AREA,
            "starting data-path: engine={engine:?} tun={:?} ports={:?} mode={:?}",
            plan.tun,
            plan.ports,
            plan.mode
        );
        // A helper-less in-process session can't bring up a tun; refuse the switch with
        // an actionable reason before any bring-up, so the UI shows a `failed:<reason>`
        // rather than a cryptic tun-creation error. Only the tun direction needs this —
        // the reverse (a helper-backed session running a non-tun mode) works fine, since
        // the mode rides the plan and the privileged path serves every mode.
        if self.gated_unprivileged && plan.mode == ProxyMode::Tun {
            return self
                .fail("tun mode needs an app restart (the privileged helper is not running)")
                .await;
        }
        // Record the bring-up (no started_at yet) so teardown/status know the engine +
        // tun before the core is even up. A no-tun mode records `NoTun`, so no helper
        // is ever expected. Propagate the write: starting an untracked core would leave
        // the watchdog and teardown blind to it.
        write_data_path_state(
            self,
            &self.p.data_path_state_file,
            &plan.state(RunState::Connecting),
        )
        .await
        .map_err(|e| anyhow::anyhow!("failed to record data-path state: {e}"))?;
        let result = self.start_proxy(plan).await;
        match result {
            Ok(()) => {
                let mut state = self.read_state().await.unwrap_or_default();
                // Process-up: `started_at` marks it (vs the bring-up `connecting`) and
                // drives uptime; the wire state stays Connecting until the Service's
                // connectivity probe refines it to Connected / NoInternet.
                state.started_at = Some(now_secs());
                // The core is already running; tearing it down because the bookkeeping
                // write failed would be worse than running with a missing started_at.
                write_data_path_state_logged(self, &self.p.data_path_state_file, &state).await;
                ks_info!(AREA, "data-path running ({engine:?})");
                Ok(())
            }
            Err(e) => {
                // Roll back a half-built data-path; keep any recorded failure reason.
                let already_failed = self
                    .read_state()
                    .await
                    .is_some_and(|s| s.run == RunState::Failed);
                if !already_failed {
                    self.set_failed(&e.to_string()).await;
                }
                let _ = self
                    .stop_data_path(StopDataPath {
                        keep_service_state: true,
                    })
                    .await;
                Err(e)
            }
        }
    }

    async fn stop_data_path(&self, opts: StopDataPath) -> anyhow::Result<()> {
        ks_info!(
            AREA,
            "stopping data-path (keep_state={})",
            opts.keep_service_state
        );
        // Stop the core first, gracefully: a sing-box auto_route core removes its
        // own routes + tun on terminate. Then tear down the manual routing (no-op
        // for a native sing-box — no route-state file) and the external tun helper.
        kill_if_running(&self.p.pidfile, &self.p.core_bins(), true).await?;
        routing::clear_external_tun_routing(&self.p.route_state_file).await;
        // Fallback: a native sing-box core that didn't exit cleanly (crash / SIGKILL)
        // leaves its auto_route ip-rules/tables behind; sweep them so they don't
        // wedge the next bring-up. No-op for external-tun cores (no rules at those
        // priorities).
        routing::clear_singbox_autoroute(&self.p.tun_iface_file, &self.p.tun2_iface_file).await;
        // Stop the tun helper gracefully too: a sidecar sing-box tears its tun down
        // only on a clean exit. Passing `helper_bins()` verifies identity and launch
        // time inside `kill_if_running` so a recycled PID is never signalled.
        kill_if_running(&self.p.tun2socks_pidfile, &self.p.helper_bins(), true).await?;
        // Drop the pre-document `tun-engine` marker if an old version left one.
        let _ = remove_file(&format!("{}/tun-engine", self.p.run_dir)).await;
        let _ = remove_file(&self.p.tun_iface_file).await;
        let _ = remove_file(&self.p.tun2_iface_file).await;
        if !opts.keep_service_state {
            // Teardown must not abort because the state record couldn't be cleared;
            // the processes are already gone, which is the important part.
            write_data_path_state_logged(
                self,
                &self.p.data_path_state_file,
                &DataPathState::default(),
            )
            .await;
        }
        Ok(())
    }

    async fn running_profile_id(&self) -> Option<String> {
        self.read_state().await.and_then(|s| s.profile_id)
    }

    async fn running_root(&self) -> Option<kasumi_core::proxy_group::ActiveTarget> {
        self.read_state().await.and_then(|s| s.active_target)
    }

    async fn service_state(&self) -> anyhow::Result<ServiceState> {
        // The recorded document is authoritative for the base state; the Service's
        // connectivity probe later refines a running Connecting → Connected / NoInternet.
        let doc = self.read_state().await;
        let state = doc.as_ref().map(|d| d.run).unwrap_or(RunState::Stopped);
        let error = doc.as_ref().and_then(|d| d.failure_reason.clone());
        let tun = read_text(&self.p.tun_iface_file)
            .await
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let (rx, tx) = self.os.iface_traffic(tun.as_deref()).await;
        // `started_at` is set only once the core is up, so uptime counts from there.
        let uptime_sec = doc
            .as_ref()
            .and_then(|d| d.started_at)
            .map(|s| now_secs().saturating_sub(s))
            .unwrap_or(0);
        Ok(ServiceState {
            state,
            error,
            download_bytes: rx,
            upload_bytes: tx,
            uptime_sec,
            engine: self.running_engine().await,
            tether_offload_bypass: false,
        })
    }

    async fn capabilities(&self) -> anyhow::Result<PlatformCapabilities> {
        let xray = self.core_version(CoreEngine::Xray).await;
        let singbox = self.core_version(CoreEngine::SingBox).await;
        Ok(PlatformCapabilities {
            cores: InstalledCores { xray, singbox },
            tun: self.os.tun_capable().await,
            bridge: "desktop".into(),
        })
    }

    fn core_path(&self, engine: Engine) -> PathBuf {
        PathBuf::from(self.core_bin(engine))
    }

    async fn proxy_status(&self) -> anyhow::Result<ProxyStatus> {
        let doc = self.read_state().await.unwrap_or_default();
        let (socks_port, http_port, force_port) =
            doc.listening_ports(kasumi_backend::state::read_http_port(self).await);
        let running = match read_pid_record(&self.p.pidfile).await {
            Some(record) => pid_record_matches_any(record, &self.p.core_bins()).await,
            None => false,
        };
        Ok(ProxyStatus {
            running,
            socks_port,
            http_port,
            force_port,
        })
    }

    fn app_filter(&self) -> Option<&dyn AppFilterCapability> {
        Some(self)
    }

    async fn open_url(&self, url: &str) -> anyhow::Result<()> {
        // This runs in the GUI process, inside the user's session.
        open::that_detached(url)?;
        Ok(())
    }

    async fn device_facts(&self) -> DeviceFacts {
        self.os.device_facts().await
    }

    async fn machine_id(&self) -> Option<String> {
        self.os.machine_id().await
    }

    fn tune_config(&self, engine: Engine, config: &mut Value) {
        if engine != CoreEngine::SingBox {
            return;
        }
        // Strip any legacy `stack` field from `tun` inbounds so sing-box 1.15+
        // always uses sing-tun's built-in TCP/IP stack without deprecation
        // warnings or missing-gVisor errors.
        if let Some(inbounds) = config.get_mut("inbounds").and_then(Value::as_array_mut) {
            for ib in inbounds {
                if ib.get("type").and_then(Value::as_str) == Some("tun")
                    && let Some(obj) = ib.as_object_mut()
                {
                    obj.remove("stack");
                }
            }
        }
    }

    fn watch_network_change(&self) -> Option<mpsc::Receiver<()>> {
        let (tx, rx) = mpsc::channel(1);
        tokio::spawn(network::run_watcher(tx));
        Some(rx)
    }

    fn uplink_change_restarts(&self, plan: Option<&DataPathPlan>) -> bool {
        rebuild_on_uplink_change(plan)
    }

    fn watch_system_resume(&self) -> Option<mpsc::Receiver<()>> {
        let (tx, rx) = mpsc::channel(1);
        tokio::spawn(resume::run_watcher(tx));
        Some(rx)
    }

    async fn data_path_healthy(&self) -> Option<bool> {
        let Some(core_record) = read_pid_record(&self.p.pidfile).await else {
            return Some(false);
        };
        if !pid_record_matches_any(core_record, &self.p.core_bins()).await {
            return Some(false);
        }
        // The core is up; an external-tun data path also needs its helper. A known
        // record names the exact helper. A missing/corrupt/stale record (e.g. a
        // version bump across an upgrade) must not disable the check: a live helper
        // pidfile proves one was started, and on-disk external-tun markers without a
        // pidfile prove one is missing. No-tun (proxy/system/pac) and native
        // sing-box leave neither a helper pidfile nor external-tun markers.
        let state = read_data_path_state(self, &self.p.data_path_state_file).await;
        match state {
            Some(state) => {
                if let Some(helper_bin) = expected_helper(&state, &self.p) {
                    let Some(helper_record) = read_pid_record(&self.p.tun2socks_pidfile).await
                    else {
                        return Some(false);
                    };
                    if !pid_record_matches_bin(helper_record, helper_bin).await {
                        return Some(false);
                    }
                }
            }
            None => {
                if let Some(helper_record) = read_pid_record(&self.p.tun2socks_pidfile).await {
                    // A helper pidfile means an external helper was started for this
                    // data path; it must still be the live helper process.
                    if !pid_record_matches_any(helper_record, &self.p.helper_bins()).await {
                        return Some(false);
                    }
                } else {
                    let route_state_exists = exists(&self.p.route_state_file).await;
                    let core_is_xray = pid_record_matches_bin(core_record, &self.p.xray_bin).await;
                    let tun_iface_exists = exists(&self.p.tun_iface_file).await;
                    if unknown_record_needs_helper(
                        route_state_exists,
                        core_is_xray && tun_iface_exists,
                    ) {
                        return Some(false);
                    }
                }
            }
        }
        Some(true)
    }

    async fn spawn_test_core(
        &self,
        engine: Engine,
        port: u16,
        config: &str,
    ) -> anyhow::Result<Box<dyn TestCore>> {
        // The helper owns the test config/log: derive paths inside its runtime dir,
        // never use a caller-supplied path. Write the config before spawning so the
        // core reads what the caller asked for.
        let cfg_path = self.p.backend.test_config(port);
        let log_path = self.p.backend.test_log(port);
        if let Some(parent) = cfg_path.parent() {
            // Validate before and after creation: reject_symlink_components
            // ignores missing components, so a pre-existing symlinked ancestor is
            // caught before create_dir_all follows it, and the post-check catches
            // a race where the path became a symlink during creation.
            kasumi_backend::proc::reject_symlink_components(parent)
                .map_err(|e| anyhow::anyhow!("refusing unsafe test config dir: {e}"))?;
            std::fs::create_dir_all(parent)
                .map_err(|e| anyhow::anyhow!("failed to prepare test config dir: {e}"))?;
            kasumi_backend::proc::reject_symlink_components(parent)
                .map_err(|e| anyhow::anyhow!("refusing unsafe test config dir: {e}"))?;
        }
        // Running privileged (the helper), bind the test core's outbound to the
        // physical uplink so it escapes an active tun at the socket layer
        // (SO_BINDTODEVICE / bind_interface) — no per-test OS routing, no collision
        // with the active server's routes. When no tun is up the uplink *is* the
        // default route, so the bind is a harmless no-op. (In-process dev runs
        // unprivileged: skip the bind — it'd need CAP_NET_RAW and there's no managed
        // tun to escape anyway.)
        //
        // CAP_NET_RAW for the bind is inherited from the helper's ambient set (raised
        // once at startup), so there's no per-spawn cap handling here: under root the
        // child already has every cap; under the caps-only launcher it gets NET_RAW
        // from the ambient set; unprivileged dev skips the bind entirely (above).
        //
        // Transform in memory and write once so a failure cannot leave a protected
        // config behind that was never uplink-bound, and so there is no read/rewrite
        // window on the helper-owned path.
        let cfg_text = bound_test_config_text(engine, config).await;
        crate::desktop::privhelper::fs::write_regular_nofollow(&cfg_path, cfg_text.as_bytes())
            .map_err(|e| anyhow::anyhow!("failed to write test config: {e}"))?;
        let bin = self.core_bin(engine).to_owned();
        let dat = self.p.backend.dat_dir.to_string_lossy().into_owned();
        spawn_local_test_core(&bin, &cfg_path, &log_path, &dat, self.exec_trust()).await
    }

    async fn probe_tls_dial(
        &self,
        host: &str,
        port: u16,
    ) -> std::io::Result<tokio::net::TcpStream> {
        // Persisted service state cannot prove that an unbound dial escapes the TUN.
        if !can_bind_uplink() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "certificate probing requires permission to bind the uplink",
            ));
        }
        crate::desktop::net::uplink_connect_bound(host, port).await
    }

    async fn tcp_ping(&self, host: &str, port: u16, timeout: Duration) -> Option<u64> {
        // Same escape as the test cores above; an unprivileged in-process run has
        // no managed tun to escape.
        if can_bind_uplink() {
            crate::desktop::net::uplink_tcp_ping(host, port, timeout).await
        } else {
            kasumi_backend::net::tcp_ping(host, port, timeout).await
        }
    }
}

/// Whether an uplink change must rebuild the data path `plan` started. Only an
/// external tun whose core escapes by binding names the uplink: its outbounds are
/// bound to the uplink's device and source address (Windows). Where the core
/// escapes by mark (Linux), the main table picks the uplink per dial. A native
/// sing-box tun escapes by fwmark and follows the uplink itself
/// (`auto_detect_interface`), and without a tun the core rides the default route.
/// A data path this process didn't start is rebuilt to be safe.
fn rebuild_on_uplink_change(plan: Option<&DataPathPlan>) -> bool {
    plan.is_none_or(|p| matches!(p.tun, TunPlan::External(_)) && !routing::CORE_ESCAPES_BY_MARK)
}

/// The user's TUN-exclude CIDRs from a settings read. Absent state means nothing is
/// saved yet, so there is no policy to honour; a failed read is an error, because an
/// empty list would route the traffic the user excluded through the proxy.
fn tun_exclude_cidrs_of(
    read: Result<Option<kasumi_core::state::AppState>, kasumi_core::state::StateReadError>,
) -> anyhow::Result<Vec<String>> {
    match read {
        Ok(Some(state)) => Ok(state.settings.tun_exclude_cidrs()),
        Ok(None) => Ok(Vec::new()),
        // Typed, not formatted: the lifecycle maps a StateReadError to its coded
        // command error, so a repaired document can auto-start on the next trigger.
        Err(e) => Err(anyhow::Error::new(e).context("cannot read the saved TUN exclusions")),
    }
}

/// Whether the main bridged core can escape the tun: by mark where the core
/// escapes that way (`SO_MARK` needs `CAP_NET_ADMIN`, the privileged data-path
/// owner's), by binding elsewhere (see [`can_bind_uplink`]).
fn can_escape_tun() -> bool {
    #[cfg(target_os = "linux")]
    {
        crate::desktop::capabilities::is_privileged_data_path()
    }
    #[cfg(not(target_os = "linux"))]
    {
        can_bind_uplink()
    }
}

/// Compute the test-core config with uplink binding applied in memory, so the
/// caller can write the final config once without a read/rewrite window. Returns
/// the original config when no uplink bind is available or applicable.
async fn bound_test_config_text(engine: Engine, config: &str) -> String {
    if !can_bind_uplink() {
        return config.to_owned();
    }
    let Some(dev) = routing::uplink_device().await else {
        return config.to_owned();
    };
    let source = routing::uplink_source(&dev).await;
    let Ok(mut cfg) = serde_json::from_str::<Value>(config) else {
        return config.to_owned();
    };
    kasumi_core::outbound_bind::bind_uplink_outbounds(engine, &mut cfg, &dev, &source);
    serde_json::to_string(&cfg).unwrap_or_else(|_| config.to_owned())
}

/// Rewrite a core's config to bind every outbound that dials the network (see
/// `bind_uplink_outbounds`) to the physical uplink (`SO_BINDTODEVICE` /
/// `bind_interface`) so its traffic escapes an active tun. Used for both the main bridged core (so its `direct` outbound doesn't
/// loop the split-default tun) and helper-spawned test cores. Returns whether a bind
/// was actually written (needs a resolved uplink device and a writable JSON config);
/// for a test core the caller grants the matching `CAP_NET_RAW` only when this is
/// true, so the test core never carries the cap without using it.
async fn inject_uplink_bind(engine: Engine, cfg_path: &Path) -> bool {
    let Some(dev) = routing::uplink_device().await else {
        return false;
    };
    // Pin the source addresses too, so the device bind escapes the tun deterministically
    // on a multi-homed host (see `bind_uplink_outbounds`). A family that can't be
    // resolved keeps the device-only behaviour.
    let source = routing::uplink_source(&dev).await;
    let Some(text) = read_text(cfg_path).await else {
        return false;
    };
    let Ok(mut cfg) = serde_json::from_str::<Value>(&text) else {
        return false;
    };
    kasumi_core::outbound_bind::bind_uplink_outbounds(engine, &mut cfg, &dev, &source);
    match serde_json::to_string(&cfg) {
        Ok(s) => write_text(cfg_path, &s).await.is_ok(),
        Err(_) => false,
    }
}

/// Mark every outbound a bind would bind (see `mark_egress_outbounds`) so the
/// escape rules send its dials past the tun to the main table. Returns whether the
/// mark was written.
async fn inject_escape_mark(engine: Engine, cfg_path: &Path) -> bool {
    let Some(text) = read_text(cfg_path).await else {
        return false;
    };
    let Ok(mut cfg) = serde_json::from_str::<Value>(&text) else {
        return false;
    };
    kasumi_core::outbound_bind::mark_egress_outbounds(
        engine,
        &mut cfg,
        kasumi_core::singbox_config::SINGBOX_ESCAPE_MARK,
    );
    match serde_json::to_string(&cfg) {
        Ok(s) => write_text(cfg_path, &s).await.is_ok(),
        Err(_) => false,
    }
}

/// Prepare the on-disk xray config for DNS sent through the tun: pin the proxy
/// servers' pre-resolved addresses (see
/// `kasumi_core::outbound_bind::pin_xray_server_hosts`) and answer inbound DNS
/// with the core's DNS module.
async fn pin_xray_servers(
    cfg_path: &Path,
    servers: &std::collections::BTreeMap<String, Vec<String>>,
) -> bool {
    let Some(text) = read_text(cfg_path).await else {
        return false;
    };
    let Ok(mut cfg) = serde_json::from_str::<Value>(&text) else {
        return false;
    };
    kasumi_core::outbound_bind::pin_xray_server_hosts(&mut cfg, servers);
    // The system's DNS now arrives at the core addressed to whatever the network
    // resolver is (often the LAN router, which the proxy server can't reach), so
    // answer it with xray's DNS module rather than forwarding it there.
    kasumi_core::xray_config::hijack_inbound_dns(&mut cfg);
    match serde_json::to_string(&cfg) {
        Ok(s) => write_text(cfg_path, &s).await.is_ok(),
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn now_secs_is_nonzero() {
        assert!(now_secs() > 0);
    }

    #[test]
    fn privileged_service_platform_uses_privileged_exec_trust_on_every_target() {
        assert_eq!(
            exec_trust_for(true),
            kasumi_backend::proc::ExecTrust::Privileged
        );
    }

    #[test]
    fn plain_gui_platform_does_not_use_privileged_exec_trust() {
        // The privileged-service flag is what grants Privileged trust. A plain GUI
        // platform on Windows is never the privileged owner; on Linux it follows the
        // in-process capability check, and the test binary runs unprivileged.
        #[cfg(not(target_os = "linux"))]
        assert_eq!(
            exec_trust_for(false),
            kasumi_backend::proc::ExecTrust::UserOwned
        );
        #[cfg(target_os = "linux")]
        assert_eq!(
            exec_trust_for(false) == kasumi_backend::proc::ExecTrust::Privileged,
            crate::desktop::capabilities::is_privileged_data_path()
        );
    }

    /// An unreadable state must not become an empty exclusion list: that routes the
    /// user's excluded networks through the proxy instead of out of it.
    #[test]
    fn tun_exclusions_fail_closed_when_the_state_is_unreadable() {
        use kasumi_core::state::StateReadError;

        assert!(tun_exclude_cidrs_of(Ok(None)).unwrap().is_empty());

        let mut state = kasumi_core::state::default_app_state();
        state.settings.tun_exclude_addresses = Some("10.42.0.0/16, 192.168.99.0/24".into());
        assert_eq!(
            tun_exclude_cidrs_of(Ok(Some(state))).unwrap(),
            ["10.42.0.0/16", "192.168.99.0/24"]
        );

        let err = tun_exclude_cidrs_of(Err(StateReadError {
            code: kasumi_core::state::StateReadErrorCode::NotJson,
            message: "app-state.json is not valid JSON".into(),
        }))
        .unwrap_err();
        assert!(err.to_string().contains("TUN exclusions"), "{err}");
        // The typed cause survives the platform boundary, so the lifecycle can
        // answer with the state code instead of an unknown outcome.
        let cause = err.downcast_ref::<StateReadError>().expect("typed cause");
        assert_eq!(cause.code, kasumi_core::state::StateReadErrorCode::NotJson);
    }

    /// A start must not go on with a core it could not mark (it would loop).
    #[tokio::test]
    async fn escape_mark_reports_a_config_it_cannot_mark() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = dir.path().join("config.json");
        assert!(!inject_escape_mark(CoreEngine::Xray, &cfg).await);
        std::fs::write(&cfg, "not json").unwrap();
        assert!(!inject_escape_mark(CoreEngine::Xray, &cfg).await);

        std::fs::write(
            &cfg,
            r#"{"outbounds":[{"tag":"direct","protocol":"freedom"}]}"#,
        )
        .unwrap();
        assert!(inject_escape_mark(CoreEngine::Xray, &cfg).await);
        let marked: Value = serde_json::from_str(&std::fs::read_to_string(&cfg).unwrap()).unwrap();
        assert_eq!(
            marked["outbounds"][0]["streamSettings"]["sockopt"]["mark"],
            kasumi_core::singbox_config::SINGBOX_ESCAPE_MARK
        );
    }

    #[test]
    fn only_a_bound_bridge_is_rebuilt_on_an_uplink_change() {
        use kasumi_core::state::AdvancedSettings;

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

        // xray can't own a tun, so its tun mode is bridged: rebuilt only where its
        // core is bound to the uplink rather than marked.
        let bridged = plan(CoreEngine::Xray, ProxyMode::Tun);
        assert!(matches!(bridged.tun, TunPlan::External(_)));
        assert_eq!(
            rebuild_on_uplink_change(Some(&bridged)),
            !routing::CORE_ESCAPES_BY_MARK
        );
        #[cfg(target_os = "linux")]
        assert!(!rebuild_on_uplink_change(Some(&bridged)));

        let native = plan(CoreEngine::SingBox, ProxyMode::Tun);
        assert!(matches!(native.tun, TunPlan::Native { .. }));
        assert!(!rebuild_on_uplink_change(Some(&native)));

        for mode in [ProxyMode::ProxyOnly, ProxyMode::System, ProxyMode::Pac] {
            for engine in [CoreEngine::Xray, CoreEngine::SingBox] {
                assert!(
                    !rebuild_on_uplink_change(Some(&plan(engine, mode))),
                    "{engine:?} {mode:?}"
                );
            }
        }

        assert!(rebuild_on_uplink_change(None));
    }

    #[test]
    fn start_and_watchdog_expect_the_same_helper() {
        use kasumi_core::enums::TunEngine;
        use kasumi_core::state::AdvancedSettings;
        use strum::IntoEnumIterator;

        let p = DesktopPaths::from_bases("data".into(), "run".into(), "bin", false, None);
        let host = HostTraits {
            proxy_modes: true,
            app_routing: AppRouting::PerProcess,
        };
        for engine in CoreEngine::iter() {
            for tun in TunEngine::iter() {
                for mode in [ProxyMode::Tun, ProxyMode::System] {
                    let mut s = AdvancedSettings {
                        proxy_mode: mode,
                        ..Default::default()
                    };
                    s.tun_by_core.insert(engine, tun);
                    let plan = DataPathPlan::resolve(engine, &s, host);
                    let spawned = plan
                        .external()
                        .and_then(|e| tun_engine::helper_bin(e.engine, &p));
                    let doc = plan.state(RunState::Connecting).to_json();
                    let recorded = DataPathState::from_json(doc.as_bytes()).unwrap();
                    assert_eq!(
                        expected_helper(&recorded, &p),
                        spawned,
                        "{engine:?} + {tun:?}, {mode:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn unknown_record_proxy_only_xray_has_no_external_tun_evidence() {
        // Proxy-only/system/pac xray: no route state, no tun iface file. A missing
        // record must not make the watchdog expect a helper.
        let route_state_exists = false;
        let core_is_xray = true;
        let tun_iface_exists = false;
        assert!(!unknown_record_needs_helper(
            route_state_exists,
            core_is_xray && tun_iface_exists
        ));
    }

    #[test]
    fn unknown_record_native_singbox_tun_has_no_external_tun_evidence() {
        // Native sing-box tun writes the tun iface name but never writes external
        // routing state and never needs a helper.
        let route_state_exists = false;
        let core_is_xray = false;
        let tun_iface_exists = true;
        assert!(!unknown_record_needs_helper(
            route_state_exists,
            core_is_xray && tun_iface_exists
        ));
    }

    #[test]
    fn unknown_record_external_tun_evidence_requires_helper() {
        // Fully started external tun: routing state exists.
        assert!(unknown_record_needs_helper(true, false));
        // Xray external tun that lost its routing state but still has its tun iface.
        assert!(unknown_record_needs_helper(false, true));
    }

    #[test]
    fn tune_config_strips_stack_from_tun_inbounds() {
        let p = DesktopPaths::from_bases("data".into(), "run".into(), "bin", false, None);
        let platform = DesktopPlatform::with_paths(p, false).unwrap();
        for stack in ["gvisor", "mixed", "system"] {
            let mut cfg = serde_json::json!({
                "inbounds": [
                    { "type": "tun", "tag": "tun-in", "stack": stack },
                    { "type": "mixed", "tag": "socks-in" },
                ]
            });
            platform.tune_config(CoreEngine::SingBox, &mut cfg);
            assert!(cfg["inbounds"][0].get("stack").is_none(), "{stack}");
            assert_eq!(cfg["inbounds"][1]["type"], "mixed");
        }
    }

    /// A symlinked run_dir must not be followed by the privileged config write;
    /// a genuinely missing run_dir must still be created.
    #[cfg(unix)]
    #[tokio::test]
    async fn spawn_test_core_refuses_symlinked_run_dir_and_creates_missing_dir() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("data");
        let bin = dir.path().join("bin");
        std::fs::create_dir_all(&data).unwrap();
        std::fs::create_dir_all(&bin).unwrap();

        // Symlinked run_dir -> refused before any write into the target.
        let real = dir.path().join("real-run");
        std::fs::create_dir_all(&real).unwrap();
        let run = dir.path().join("run-link");
        std::os::unix::fs::symlink(&real, &run).unwrap();
        let p = DesktopPaths::from_bases(
            data.to_string_lossy().into_owned(),
            run.to_string_lossy().into_owned(),
            bin.to_string_lossy().as_ref(),
            false,
            None,
        );
        let platform = DesktopPlatform::with_paths(p, false).unwrap();
        let err = match platform
            .spawn_test_core(CoreEngine::Xray, 12345, "{}")
            .await
        {
            Ok(_) => panic!("expected symlinked run_dir to be refused"),
            Err(e) => e,
        };
        let msg = err.to_string();
        assert!(
            msg.contains("unsafe test config dir") || msg.contains("symlink"),
            "unexpected: {msg}"
        );
        assert!(
            !real.join("test-12345.json").exists(),
            "config must not be written into symlink target"
        );

        // Missing run_dir -> created, then fail only on missing binary (not on dir validation).
        let run2 = dir.path().join("run-missing");
        let p2 = DesktopPaths::from_bases(
            data.to_string_lossy().into_owned(),
            run2.to_string_lossy().into_owned(),
            bin.to_string_lossy().as_ref(),
            false,
            None,
        );
        let platform2 = DesktopPlatform::with_paths(p2, false).unwrap();
        let err2 = match platform2
            .spawn_test_core(CoreEngine::Xray, 12346, "{}")
            .await
        {
            Ok(_) => panic!("expected missing-dir case to fail only on missing binary"),
            Err(e) => e,
        };
        let msg2 = err2.to_string();
        assert!(run2.is_dir(), "missing run_dir should have been created");
        assert!(
            !msg2.contains("unsafe test config dir"),
            "missing dir should not be rejected as unsafe: {msg2}"
        );
    }
}
