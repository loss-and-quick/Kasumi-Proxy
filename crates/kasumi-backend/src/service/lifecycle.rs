//! The lifecycle switch (start/stop/restart + OS-proxy alignment) and the
//! running-config baseline behind `pending_restart`.

use std::sync::atomic::Ordering;

use kasumi_core::core_config::{CoreConfig, MutationEffect, mutation_effect};
use kasumi_core::data_path_plan::DataPathPlan;
use kasumi_core::proxy_group::ActiveTarget;
use kasumi_core::state::{AppState, ProxyMode, StateReadError};

use crate::commands::{self, CommandError, Response, err};
use crate::lifecycle::build_launch_snapshot;
use crate::platform::StopDataPath;
use crate::updater::LifecycleControl;

use kasumi_log::{ks_error, ks_info, ks_warn};

use crate::targets::{LIFECYCLE as AREA, SERVICE as SERVICE_AREA};

use super::Service;

/// The lifecycle operations, run directly (no locking) by [`Service`]. Callers that
/// need serialization take the lock first.
#[derive(Debug, Clone)]
pub(super) enum LifecycleCmd {
    Start(Option<String>),
    Stop,
    Restart(Option<String>),
    ReloadAppFilter,
}

/// What a running data path was started from: the exact build and the typed
/// root it dials (a profile, or a proxy group).
#[derive(Clone)]
pub(super) struct RunningPath {
    pub config: CoreConfig,
    pub root: ActiveTarget,
    /// The live control client of this run, when its launch materialized a
    /// Manual group endpoint. In-memory only: the port and secret it holds
    /// are this run's, and dropping the path (stop, replace, teardown)
    /// drops them with it. Read by live member switching, the next stage
    /// of the runtime control plane.
    #[allow(dead_code)]
    pub control: Option<std::sync::Arc<crate::group_control::RunningControl>>,
}

/// Owns the [`Service::startup_proof_pending`] gate for one bring-up.
/// Raised synchronously before `start_data_path` is even called (a desktop
/// platform already records Connecting inside it) and cleared on drop —
/// except in hold-closed mode: when the proof failed AND tearing the core
/// down failed too, the core may still be up serving its default member,
/// so the gate stays shut until a confirmed shutdown
/// (`release_startup_proof_gate`) or a later successful start releases it.
struct StartupProofGuard<'a> {
    service: &'a Service,
    hold_closed: bool,
}

impl<'a> StartupProofGuard<'a> {
    fn new(service: &'a Service) -> Self {
        service.startup_proof_pending.store(true, Ordering::SeqCst);
        Self {
            service,
            hold_closed: false,
        }
    }

    fn hold_closed(&mut self) {
        self.hold_closed = true;
    }
}

impl Drop for StartupProofGuard<'_> {
    fn drop(&mut self) {
        if !self.hold_closed {
            self.service
                .startup_proof_pending
                .store(false, Ordering::SeqCst);
        }
    }
}

/// Re-restrict a runtime launch config after a platform start: platform
/// tuning may have rewritten the file in place, resetting its creation
/// permissions. It carries the control endpoint and, on sing-box, the
/// per-run secret. Unix modes only; Windows creation-time DACLs are set
/// by the owner-only write itself.
async fn restrict_runtime_config(path: &std::path::Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(e) =
            tokio::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).await
        {
            ks_warn!(
                SERVICE_AREA,
                "restricting the runtime launch config {} failed: {e}",
                path.display()
            );
        }
    }
    #[cfg(not(unix))]
    let _ = path;
}

/// The running baseline's config is a full core document; show identity
/// fields only (the control handle's own Debug carries no secret).
impl std::fmt::Debug for RunningPath {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RunningPath")
            .field("config", &self.config)
            .field("root", &self.root)
            .field("control", &self.control)
            .finish()
    }
}

impl RunningPath {
    pub(super) fn profile_id(&self) -> Option<&str> {
        self.root.profile_id()
    }
}

/// What a judged-refresh recovery attempt did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum JudgedRecovery {
    Nothing,
    Installed,
    /// The recorded artifact carries a still-unstarted ports edit: it stays
    /// on record untouched (no install, no clear, no reconstruction) until an
    /// explicit Start/Restart/Stop authorizes or suppresses it.
    Deferred,
    /// The recorded artifact was already running with a valid OS proxy; only
    /// its leftover record was cleaned up. Callers with their own work to do
    /// (a resume re-pin) must not treat this as a completed install.
    AlreadyRunning,
    Stale,
}

/// A live OS-proxy re-point computed while holding `state_write`, to be applied
/// only after the write guard is released so external commands never block state
/// readers.
#[derive(Debug, Clone)]
pub(super) struct LiveProxyApply {
    pub mode: ProxyMode,
    pub plan: DataPathPlan,
    pub generation: u64,
}

/// Test seam: hold a reconciliation right after it claimed the watermark, so a
/// test can start a newer reconciliation and observe it queue behind the lock
/// instead of deciding in between. Armed only for one revision.
#[cfg(test)]
pub(super) struct WatermarkPause {
    pub revision: u64,
    pub reached: tokio::sync::oneshot::Sender<()>,
    pub release: tokio::sync::oneshot::Receiver<()>,
}

/// Serializes the tests that arm a service's watermark pause, as with the
/// other seams. The pause itself lives on the service being tested.
#[cfg(test)]
pub(super) static WATERMARK_PAUSE_TESTS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

impl Service {
    /// Run a lifecycle command under the serializer, then emit the new status.
    pub(super) async fn serialized(&self, lc: LifecycleCmd) -> Result<Response, CommandError> {
        let result = {
            let _g = self.serialize.lock().await;
            self.run_lifecycle(lc).await
        };
        // Publish even on failure: subscribers must see the stopped state and
        // warning immediately, not only on the next periodic push.
        self.emit_status().await;
        result?;
        Ok(Response::Ok)
    }

    /// The lifecycle switch, run without the lock (the caller holds the one).
    pub(super) async fn run_lifecycle(&self, cmd: LifecycleCmd) -> Result<(), CommandError> {
        // One record per lifecycle command, before anything can fail: the funnel
        // every start, stop, restart and auto-update passes through, and the only
        // place that knows which profile and mode were asked for.
        let verb = match &cmd {
            LifecycleCmd::Start(_) => "start",
            LifecycleCmd::Stop => "stop",
            LifecycleCmd::Restart(_) => "restart",
            LifecycleCmd::ReloadAppFilter => "reload-app-filter",
        };
        ks_info!(AREA, "{verb} requested");
        match cmd {
            LifecycleCmd::Start(id) | LifecycleCmd::Restart(id) => {
                // Build and preflight the replacement before any teardown: a
                // build that fails leaves the working core and its OS proxy
                // exactly as they were instead of stopping into a failed start.
                // Nothing is written to the canonical config path yet — that
                // install happens inside bring_up only after the old core
                // stopped, so a failed stop never leaves a new config beside
                // the still-running old core.
                let (built, root, control_groups) =
                    build_launch_snapshot(&*self.platform, id.as_deref(), Some(&self.state_write))
                        .await?;
                ks_info!(
                    AREA,
                    "{verb}: root={root:?} mode={:?} engine={:?}",
                    built.plan.mode,
                    built.plan.engine,
                );
                // Launch-only materialization (control endpoint, port,
                // secret) is part of preflight: it runs on the semantic
                // config's clone before any teardown, so a config that
                // refuses it leaves the working core untouched. Only once
                // it has succeeded may the judged record be superseded: a
                // materialization failure must preserve the retry record
                // exactly as a build failure does.
                let runtime_path = self.platform.paths().runtime_config(built.engine());
                let reserved_ports = [
                    built.plan.ports.socks,
                    built.plan.ports.http,
                    built.plan.ports.force,
                    built.plan.ports.pac,
                ];
                let materialized = crate::group_control::materialize_launch(
                    built.engine(),
                    &built.config,
                    &control_groups,
                    &runtime_path,
                    &reserved_ports,
                )
                .await?;
                // An explicit user start supersedes any judged refresh
                // artifact still on record: it builds from saved state now,
                // and the recorded artifact must not be resurrected later. A
                // removal failure is flagged in status; the start proceeds.
                if let Err(e) = self.invalidate_judged_record().await {
                    ks_warn!(
                        SERVICE_AREA,
                        "judged record removal failed before start: {e}"
                    );
                }
                let os_proxy_applied = self.bring_up(built, root, verb, materialized).await?;
                if os_proxy_applied {
                    self.settle_pending_restart().await;
                    // The data path restarted successfully (judged record
                    // invalidation above already ran separately): a refresh
                    // restart failure published earlier is superseded.
                    self.refresh_restart_error.lock().unwrap().take();
                }
                ks_info!(AREA, "{verb} complete");
                Ok(())
            }
            LifecycleCmd::Stop => {
                // An explicit user stop invalidates any judged refresh
                // artifact on record *first*: even if the platform stop then
                // fails, a later recovery must never resurrect a core the
                // user just stopped. The stop itself always proceeds; a
                // failed invalidation is reported (and kept in status)
                // instead of silently claiming a clean stop.
                let clear_result = self.invalidate_judged_record().await;
                {
                    let mut blocked = self.os_proxy_blocked.lock().await;
                    *blocked = true;
                    // A stopped core must never leave the OS pointed at a dead port.
                    if let Err(e) = self.platform.clear_os_proxy().await {
                        ks_warn!(SERVICE_AREA, "OS proxy clear on stop failed: {e}");
                        self.os_proxy_valid.store(false, Ordering::SeqCst);
                    } else {
                        self.os_proxy_valid.store(true, Ordering::SeqCst);
                    }
                }
                let stop_result = self
                    .platform
                    .stop_data_path(StopDataPath::default())
                    .await
                    .map_err(|e| err(e.to_string()));
                // The stop was attempted: no runtime launch config (which
                // may hold a control secret) outlives it, success or not.
                // A still-running core already loaded its config, so
                // unlinking the path cannot disturb it.
                self.remove_runtime_configs().await;
                match (clear_result, stop_result) {
                    (Ok(()), Ok(())) => {
                        // Only once the data path is down: drop the running-config
                        // baseline and clear the stale-assets flag.
                        self.note_data_path_stopped();
                        self.release_startup_proof_gate();
                        self.assets_stale.store(false, Ordering::SeqCst);
                        Ok(())
                    }
                    (Err(clear_err), Ok(())) => {
                        self.note_data_path_stopped();
                        self.release_startup_proof_gate();
                        self.assets_stale.store(false, Ordering::SeqCst);
                        Err(clear_err)
                    }
                    (Ok(()), Err(stop_err)) => Err(stop_err),
                    (Err(clear_err), Err(stop_err)) => {
                        Err(err(format!("{clear_err}; stop also failed: {stop_err}")))
                    }
                }
            }
            LifecycleCmd::ReloadAppFilter => {
                // The filter is part of what a start builds (the core config, or the OS
                // routing in front of an external helper), so applying it is a restart.
                let running = self.running_config.lock().unwrap().is_some();
                if !running && !self.data_path_up().await {
                    return Ok(());
                }
                Box::pin(self.run_lifecycle(LifecycleCmd::Restart(None))).await
            }
        }
    }

    /// Tear down whatever runs and bring `built` up: clear the OS proxy,
    /// stop, write the exact semantic text to the canonical path, start
    /// from the built plan and re-align the OS proxy. A materialized
    /// control plane never touches the canonical file: its launch copy
    /// goes to the per-run runtime config (owner-only, removed when the
    /// run ends) and the start's plan names that path, so the core really
    /// runs it while the canonical document, records and diffs keep
    /// describing the semantic artifact. A materialized Manual selection
    /// is applied and read back against the live core before the start
    /// counts as successful; a failed proof tears the just-started core
    /// down instead of leaving its own chosen member effective. Returns
    /// whether the OS proxy apply landed; publishing the baseline happens
    /// under the OS-proxy lock either way, as before.
    async fn bring_up(
        &self,
        built: CoreConfig,
        root: ActiveTarget,
        verb: &str,
        launch: Option<crate::group_control::MaterializedLaunch>,
    ) -> Result<bool, CommandError> {
        let (launch_config, control) = match launch {
            Some(materialized) => (
                Some(materialized.config),
                Some((materialized.control, materialized.groups)),
            ),
            None => (None, None),
        };
        {
            let mut blocked = self.os_proxy_blocked.lock().await;
            *blocked = true;
            // Clear any previously-set OS proxy before tearing down the old
            // data path so a failed stop never leaves the OS pointed at a
            // dead port.
            if let Err(e) = self.platform.clear_os_proxy().await {
                ks_warn!(SERVICE_AREA, "OS proxy clear before start failed: {e}");
                self.os_proxy_valid.store(false, Ordering::SeqCst);
            } else {
                self.os_proxy_valid.store(true, Ordering::SeqCst);
            }
        }
        self.platform
            .stop_data_path(StopDataPath {
                keep_service_state: true,
            })
            .await
            .map_err(|e| err(e.to_string()))?;
        // Nothing runs until the new start lands, so nothing can be stale:
        // an edit made just before (a profile switch) or during this start
        // must not raise "restart to apply" over the restart itself.
        self.note_data_path_stopped();
        self.release_startup_proof_gate();
        *self.starting_root.lock().await = Some(root.clone());
        // The replaced run's runtime config (either engine's) ends here:
        // a stale launch file must never be mistaken for this run's.
        self.remove_runtime_configs().await;
        {
            // The canonical file is always the exact semantic document.
            let text =
                serde_json::to_string_pretty(&built.config).map_err(|e| err(e.to_string()))?;
            let cfg_path = match built.engine() {
                kasumi_core::enums::CoreEngine::SingBox => &self.platform.paths().singbox_config,
                kasumi_core::enums::CoreEngine::Xray => &self.platform.paths().xray_config,
            };
            if let Err(e) = self
                .platform
                .write_file_atomic(cfg_path, text.as_bytes())
                .await
            {
                // The old core is already torn down: finalize the platform
                // record as stopped so no Connecting state survives into a
                // resume/watcher path that might restart the newest saved
                // build past the judged record. The record itself stays for
                // recovery of exactly this artifact.
                if let Err(stop_err) = self.platform.stop_data_path(StopDataPath::default()).await {
                    ks_warn!(
                        SERVICE_AREA,
                        "finalizing stop after canonical write failure failed: {stop_err}"
                    );
                } else {
                    // Stopped is final on this path, as on a normal Stop:
                    // asset staleness must not survive into the next status.
                    self.assets_stale.store(false, Ordering::SeqCst);
                }
                *self.starting_root.lock().await = None;
                return Err(err(format!("writing the core config failed: {e}")));
            }
        }
        // The materialized launch copy is a separate per-run file: the
        // core starts from it via the plan, and it is removed when this
        // run ends, fails, or is replaced.
        let mut launch_plan = built.plan.clone();
        if let (Some(config), Some((running_control, _))) = (&launch_config, &control) {
            let text = serde_json::to_string_pretty(config).map_err(|e| err(e.to_string()))?;
            let runtime_path = running_control.runtime_path().to_path_buf();
            // `run_dir` exists on every real shell (boot init creates it);
            // keep the guarantee here too instead of failing a start on
            // an environment that never came up.
            if let Some(parent) = runtime_path.parent() {
                let _ = self.platform.create_dir_all(parent).await;
            }
            // Owner-only from creation: the temp sibling is born 0600 on
            // Unix, so the secret is never in a umask-default file.
            if let Err(e) = self
                .platform
                .write_file_atomic_owner_only(&runtime_path, text.as_bytes())
                .await
            {
                if let Err(stop_err) = self.platform.stop_data_path(StopDataPath::default()).await {
                    ks_warn!(
                        SERVICE_AREA,
                        "finalizing stop after runtime write failure failed: {stop_err}"
                    );
                } else {
                    self.assets_stale.store(false, Ordering::SeqCst);
                }
                *self.starting_root.lock().await = None;
                return Err(err(format!(
                    "writing the runtime launch config failed: {e}"
                )));
            }
            launch_plan.launch_config = Some(runtime_path);
        }
        // Raise the proof gate before the platform start is awaited: a
        // desktop platform records Connecting from inside its start, and
        // the gate must already be shut by then. Pre-core failures (the
        // writes above, a failed platform start) drop the guard and clear
        // it normally.
        let mut proof_guard = if control.is_some() {
            Some(StartupProofGuard::new(self))
        } else {
            None
        };
        if let Err(e) = self.platform.start_data_path(&launch_plan).await {
            *self.starting_root.lock().await = None;
            ks_error!(AREA, "{verb} failed: {e}");
            // A failed bring-up must not leave a previously-set OS proxy
            // pointing at a dead port.
            let mut blocked = self.os_proxy_blocked.lock().await;
            *blocked = true;
            if let Err(clear_err) = self.platform.clear_os_proxy().await {
                ks_warn!(
                    SERVICE_AREA,
                    "OS proxy clear after failed start failed: {clear_err}"
                );
                self.os_proxy_valid.store(false, Ordering::SeqCst);
            } else {
                self.os_proxy_valid.store(true, Ordering::SeqCst);
            }
            drop(blocked);
            self.remove_runtime_configs().await;
            self.note_data_path_stopped();
            // A typed cause survives the platform boundary: the code is what
            // tells a retrying caller this was the document, not the start.
            return Err(match e.downcast::<StateReadError>() {
                Ok(state_err) => crate::commands::state_error(state_err),
                Err(other) => err(other.to_string()),
            });
        }
        // The core is up but the start is not reported successful yet: a
        // materialized Manual selection must be applied and read back
        // before anything publishes this run. Failure tears the
        // just-started core down — leaving it running would keep serving
        // whatever member the core chose for itself. No state-write lock
        // is held here; the serializer is the only guard, as everywhere
        // else in bring_up. The proof gate was raised before the platform
        // start; it releases only after proof + verdict reset on success,
        // or after a confirmed teardown on failure.
        if let Some((running_control, groups)) = &control {
            // Platforms may rewrite the runtime file in place while
            // tuning it for this host; re-restrict it before the proof
            // window, so the secret's permissions are owner-only for the
            // whole run.
            restrict_runtime_config(running_control.runtime_path()).await;
            let proof = crate::group_control::apply_and_verify_startup(
                running_control,
                groups,
                self.startup_selection_timeout,
            )
            .await;
            if let Err(e) = proof {
                ks_error!(
                    AREA,
                    "{verb} failed: proxy-group startup selection verification failed: {e}"
                );
                let stop_result = self.platform.stop_data_path(StopDataPath::default()).await;
                self.remove_runtime_configs().await;
                let mut blocked = self.os_proxy_blocked.lock().await;
                *blocked = true;
                if let Err(clear_err) = self.platform.clear_os_proxy().await {
                    ks_warn!(
                        SERVICE_AREA,
                        "OS proxy clear after failed startup selection verification failed: {clear_err}"
                    );
                    self.os_proxy_valid.store(false, Ordering::SeqCst);
                } else {
                    self.os_proxy_valid.store(true, Ordering::SeqCst);
                }
                drop(blocked);
                *self.starting_root.lock().await = None;
                return Err(match stop_result {
                    Ok(()) => {
                        // Teardown confirmed the core down: the gate
                        // releases (here and in `note_data_path_stopped`).
                        drop(proof_guard);
                        self.note_data_path_stopped();
                        err(format!(
                            "proxy-group startup selection verification failed: {e}"
                        ))
                    }
                    // The core may still be running: report both failures,
                    // do not claim a stopped baseline over it, and leave
                    // the gate shut — its later confirmed stop releases it.
                    Err(stop_err) => {
                        if let Some(guard) = &mut proof_guard {
                            guard.hold_closed();
                        }
                        err(format!(
                            "proxy-group startup selection verification failed: {e}; tearing the core down also failed: {stop_err}"
                        ))
                    }
                });
            }
            // A probe that landed while the core still served its default
            // member measured that member, not the persisted one: discard
            // the verdict and stale in-flight probes before this run is
            // published or promoted. Only then does the gate release.
            self.reset_connectivity();
            drop(proof_guard);
        }
        // With the data-path up, align the OS proxy with the mode (set for
        // system/pac, cleared otherwise — covers mode switches).
        let os_proxy_applied = {
            let mut blocked = self.os_proxy_blocked.lock().await;
            *blocked = false;
            // Supersede live actions captured for the replaced data path.
            self.os_proxy_generation.fetch_add(1, Ordering::SeqCst);
            let applied_mode = built.plan.mode;
            let plan = built.plan.clone();
            // Publish baseline BEFORE the OS-proxy await (still under
            // `os_proxy_blocked`): the core can already accept probes, and a
            // probe starting during the wait must attribute to the group
            // actually running, not fall back to a saved profile.
            self.note_data_path_started(built, root, control.map(|(c, _)| std::sync::Arc::new(c)));
            *self.starting_root.lock().await = None;
            let os_proxy_applied = match self.platform.set_os_proxy(applied_mode, &plan).await {
                Ok(()) => true,
                Err(e) => {
                    ks_warn!(SERVICE_AREA, "OS proxy apply after start failed: {e}");
                    false
                }
            };
            if os_proxy_applied {
                self.os_proxy_valid.store(true, Ordering::SeqCst);
            } else {
                // The new apply failed. It may have written some OS settings before
                // failing, so the live OS state is unknown. Keep `applied_mode` as the
                // baseline so a later selection of another mode re-applies (including a
                // clear for ProxyOnly).
                self.os_proxy_valid.store(false, Ordering::SeqCst);
                if applied_mode != ProxyMode::ProxyOnly {
                    self.pending_restart.store(true, Ordering::SeqCst);
                } else {
                    // ProxyOnly means "no OS proxy", which matches the cleared state.
                    self.pending_restart.store(false, Ordering::SeqCst);
                }
            }
            drop(blocked);
            os_proxy_applied
        };
        Ok(os_proxy_applied)
    }

    /// Invalidate any judged refresh artifact on record (a deliberate user
    /// Stop/Start supersedes it). Success also clears a previously published
    /// recovery error; failure keeps one in status, because a surviving
    /// record could resurrect the core at the next recovery.
    async fn invalidate_judged_record(&self) -> Result<(), CommandError> {
        match crate::lifecycle::clear_judged_record(&*self.platform).await {
            Ok(()) => {
                *self.judged_recovery_error.lock().unwrap() = None;
                *self.judged_invalidation_error.lock().unwrap() = None;
                Ok(())
            }
            Err(e) => {
                *self.judged_invalidation_error.lock().unwrap() = Some(format!(
                    "judged record removal failed; recovery may resurrect a stopped core: {e}"
                ));
                // Durably suppress automatic recovery of this record (best
                // effort): rewrite it flagged invalidated so no later
                // resume/boot path resurrects the stopped core from it.
                if let Ok(Some(mut record)) =
                    crate::lifecycle::read_judged_record(&*self.platform).await
                    && !record.invalidated
                {
                    record.invalidated = true;
                    if let Ok(bytes) = serde_json::to_vec(&record) {
                        let path = self.platform.paths().judged_refresh_record();
                        let _ = self.platform.write_file_atomic(&path, &bytes).await;
                    }
                }
                Err(e)
            }
        }
    }

    /// Install one judged artifact exactly as judged. The caller holds the
    /// lifecycle serializer. Order matters: the saved-revision guard and the
    /// durable record land under one `state_write` hold, then the revision is
    /// rechecked under a fresh hold immediately before the first visible
    /// effect (the OS-proxy clear inside `bring_up`). That final recheck is
    /// the linearization point: `state_write` is never held across external
    /// OS-proxy/core operations, so a commit landing in the small window
    /// after it cannot be started unjudged either — only this judged artifact
    /// installs, and the newer edit becomes pending via its own
    /// reconciliation. The running core only ever starts from the artifact's
    /// own config text and plan — never a fresh snapshot rebuild. Any failure
    /// after the record lands leaves it in place for recovery; a stale
    /// revision at either check leaves the old core untouched (the first
    /// check records nothing).
    pub(super) async fn install_judged_artifact(
        &self,
        artifact: &crate::lifecycle::JudgedArtifact,
    ) -> Result<(), CommandError> {
        #[cfg(test)]
        self.pause_before_judged_install(artifact.revision).await;
        let hash = artifact.config_hash()?;
        {
            let _write = self.state_write.lock().await;
            self.check_judged_revision(artifact).await?;
            crate::lifecycle::write_judged_record(&*self.platform, artifact).await?;
        }
        {
            let _write = self.state_write.lock().await;
            self.check_judged_revision(artifact).await?;
        }
        #[cfg(test)]
        self.pause_after_judged_check(artifact.revision).await;
        ks_info!(
            AREA,
            "restart: judged artifact root={:?} revision={} hash={}",
            artifact.root,
            artifact.revision,
            &hash[..8]
        );
        // Materialize from the artifact's own semantic config and recorded
        // selection projection — installing never re-reads saved state to
        // build or select anything (#546); the projection rides the
        // artifact precisely so this stays true.
        let runtime_path = self
            .platform
            .paths()
            .runtime_config(artifact.config.engine());
        let reserved_ports = [
            artifact.config.plan.ports.socks,
            artifact.config.plan.ports.http,
            artifact.config.plan.ports.force,
            artifact.config.plan.ports.pac,
        ];
        let materialized = crate::group_control::materialize_launch(
            artifact.config.engine(),
            &artifact.config.config,
            &artifact.control_groups,
            &runtime_path,
            &reserved_ports,
        )
        .await?;
        let os_proxy_applied = self
            .bring_up(
                artifact.config.clone(),
                artifact.root.clone(),
                "restart",
                materialized,
            )
            .await?;
        if !os_proxy_applied {
            // The core runs the judged build but the OS proxy state is
            // unknown: keep the record so recovery retries this artifact.
            return Err(err(
                "OS proxy apply failed after restart; the judged artifact is recorded for retry",
            ));
        }
        // The judged build is running either way from here: always settle
        // the pending-restart decision, and only then surface a cleanup
        // failure — as its own error, never as if the build had not started.
        let clear_result = crate::lifecycle::clear_judged_record(&*self.platform).await;
        self.settle_pending_restart().await;
        clear_result?;
        self.judged_recovery_error.lock().unwrap().take();
        self.judged_invalidation_error.lock().unwrap().take();
        self.refresh_restart_error.lock().unwrap().take();
        ks_info!(AREA, "restart complete");
        Ok(())
    }

    /// Refuse the judged artifact when the saved revision has advanced past
    /// the judged one. Caller holds `state_write`.
    async fn check_judged_revision(
        &self,
        artifact: &crate::lifecycle::JudgedArtifact,
    ) -> Result<(), CommandError> {
        let snapshot = crate::state::try_read_state_snapshot(&*self.platform)
            .await
            .map_err(crate::commands::state_error)?
            .ok_or_else(|| err("app-state not found"))?;
        if snapshot.revision != artifact.revision {
            return Err(err(format!(
                "saved state advanced to revision {} past the judged revision {}; \
                 refusing to start an unjudged build",
                snapshot.revision, artifact.revision
            )));
        }
        Ok(())
    }

    /// Test seam: hold a judged install right after its final revision
    /// recheck, so a test can commit an edit after the linearization point
    /// and watch only the judged artifact install (the edit stays pending).
    #[cfg(test)]
    async fn pause_after_judged_check(&self, revision: u64) {
        let pause = {
            let mut armed = self.judged_pause_after_check.lock().unwrap();
            match armed.as_ref() {
                Some(p) if p.revision == revision => armed.take(),
                _ => None,
            }
        };
        let Some(pause) = pause else {
            return;
        };
        let _ = pause.reached.send(());
        let _ = pause.release.await;
    }

    /// Test seam: hold a judged install at its revision guard, so a test can
    /// commit an edit in the verdict→execution gap and watch the install
    /// abort instead of starting the unjudged build.
    #[cfg(test)]
    async fn pause_before_judged_install(&self, revision: u64) {
        let pause = {
            let mut armed = self.judged_pause.lock().unwrap();
            match armed.as_ref() {
                Some(p) if p.revision == revision => armed.take(),
                _ => None,
            }
        };
        let Some(pause) = pause else {
            return;
        };
        let _ = pause.reached.send(());
        let _ = pause.release.await;
    }

    /// Recover a judged artifact whose install never landed (a failed
    /// restart, or a process that died between record and clear). Runs under
    /// the serializer. Matching revision and staged hash reinstall exactly
    /// the recorded artifact — no subscription fetch, no snapshot rebuild;
    /// a saved revision past the record fails closed and drops the stale
    /// record instead of selecting the newest saved build.
    pub(super) async fn recover_judged_refresh(&self) -> Result<JudgedRecovery, CommandError> {
        let Some(record) = crate::lifecycle::read_judged_record(&*self.platform).await? else {
            return Ok(JudgedRecovery::Nothing);
        };
        if record.invalidated {
            // A deliberate Stop failed to clear this record: stay suppressed
            // (the record itself stays durable until a manual start clears it).
            return Ok(JudgedRecovery::Nothing);
        }
        if record.deferred_ports {
            // Deferred: the candidate carries a pending ports edit nobody has
            // authorized a restart for. Recovery neither installs nor clears
            // nor reconstructs it — checked before the stale-revision cleanup
            // below, so an unrelated settings edit advancing the revision can
            // never delete the deferral and let boot auto-start run the
            // unstarted ports. The record stays until an explicit Start/
            // Restart/Stop settles it.
            return Ok(JudgedRecovery::Deferred);
        }
        let snapshot = {
            let _write = self.state_write.lock().await;
            crate::state::try_read_state_snapshot(&*self.platform)
                .await
                .map_err(crate::commands::state_error)?
        };
        let Some(snapshot) = snapshot else {
            return Ok(JudgedRecovery::Nothing);
        };
        if snapshot.revision != record.revision {
            ks_warn!(
                AREA,
                "judged refresh record at revision {} is superseded by saved revision {}; dropping it",
                record.revision,
                snapshot.revision
            );
            crate::lifecycle::clear_judged_record(&*self.platform).await?;
            self.judged_recovery_error.lock().unwrap().take();
            self.judged_invalidation_error.lock().unwrap().take();
            return Ok(JudgedRecovery::Stale);
        }
        // Already running exactly this artifact: the record only outlived
        // its clear. Require the record's root binding to validate, the
        // recorded root to be the running root, and a live data path (the
        // cached baseline alone can outlive a dead core until the watchdog
        // tick) — otherwise fall through to the validated reinstall below.
        let already = match self.running_config.lock().unwrap().as_ref() {
            Some(running) => {
                running.config.semantic_hash().map_err(err)? == record.config_hash
                    && running.root == record.root
            }
            None => false,
        };
        if already
            && record.check_root_binding().is_ok()
            && self.os_proxy_valid.load(Ordering::SeqCst)
            && self.data_path_up().await
        {
            crate::lifecycle::clear_judged_record(&*self.platform).await?;
            self.judged_recovery_error.lock().unwrap().take();
            self.judged_invalidation_error.lock().unwrap().take();
            // The matching refresh failure (same committed revision) is
            // resolved by this cleanup; an error belonging to another
            // artifact stays published.
            {
                let mut slot = self.refresh_restart_error.lock().unwrap();
                if slot
                    .as_ref()
                    .is_some_and(|(_, revision)| *revision == record.revision)
                {
                    slot.take();
                }
            }
            return Ok(JudgedRecovery::AlreadyRunning);
        }
        let artifact = crate::lifecycle::load_or_reconstruct_judged_artifact(
            &*self.platform,
            &snapshot.state,
            &record,
        )
        .await?;
        self.install_judged_artifact(&artifact).await?;
        self.judged_recovery_error.lock().unwrap().take();
        Ok(JudgedRecovery::Installed)
    }

    async fn data_path_up(&self) -> bool {
        self.platform
            .service_state()
            .await
            .is_ok_and(|s| s.engine.is_some())
    }

    /// Record a successful data-path start: the given build and profile
    /// become the baseline mutations are diffed against, and nothing is pending
    /// anymore.
    fn note_data_path_started(
        &self,
        config: CoreConfig,
        root: ActiveTarget,
        control: Option<std::sync::Arc<crate::group_control::RunningControl>>,
    ) {
        *self.running_config.lock().unwrap() = Some(RunningPath {
            config,
            root,
            control,
        });
        self.pending_restart.store(false, Ordering::SeqCst);
        self.assets_stale.store(false, Ordering::SeqCst);
        *self.judged_recovery_error.lock().unwrap() = None;
    }

    /// Remove both engines' per-run launch configs. The files may hold a
    /// control secret, so no run's file outlives its run: removal happens
    /// at replacement (after the old stop), on failed starts, on teardown
    /// after a failed proof, on an explicit stop, and at boot. A still-live
    /// core whose path is unlinked already loaded its config and is
    /// unaffected.
    async fn remove_runtime_configs(&self) {
        for engine in [
            kasumi_core::enums::CoreEngine::SingBox,
            kasumi_core::enums::CoreEngine::Xray,
        ] {
            let path = self.platform.paths().runtime_config(engine);
            if let Err(e) = self.platform.remove_file(&path).await
                && e.kind() != std::io::ErrorKind::NotFound
            {
                ks_warn!(
                    SERVICE_AREA,
                    "removing the runtime launch config {} failed: {e}",
                    path.display()
                );
            }
        }
    }

    /// Release a startup-proof gate held closed by a failed teardown.
    /// Called only where a stop is confirmed — never from
    /// `note_data_path_stopped`, which also runs after failed teardowns
    /// (the watchdog's reap): the gate tracks whether an unverified core
    /// may still be serving, not whether the baseline was dropped.
    pub(super) fn release_startup_proof_gate(&self) {
        self.startup_proof_pending.store(false, Ordering::SeqCst);
    }

    /// Drop the running-config baseline: with nothing running there is nothing
    /// that could be stale, so the pending flag clears too. The proof gate
    /// is not part of this record — see `release_startup_proof_gate`.
    pub(super) fn note_data_path_stopped(&self) {
        *self.running_config.lock().unwrap() = None;
        // The old core's verdict (and its latency) says nothing about the next one.
        self.reset_connectivity();
        self.pending_restart.store(false, Ordering::SeqCst);
    }

    /// Re-diff the fresh baseline against the saved state. The start built its
    /// config from the state it read up front; an edit that landed after that read
    /// (while the baseline was empty, so it flagged nothing) is still unapplied.
    async fn settle_pending_restart(&self) {
        // The reconcile lock is taken before `state_write`, matching the
        // order the apply path below it uses, so deciding and applying one
        // generation stays atomic without inverting lock order anywhere.
        let _reconcile = self.reconcile_lock.lock().await;
        let action = {
            let _g = self.state_write.lock().await;
            let snapshot = match crate::state::try_read_state_snapshot(&*self.platform).await {
                Ok(Some(snapshot)) => snapshot,
                Ok(None) => return,
                Err(_) => return,
            };
            self.refresh_pending_restart(&snapshot.state, snapshot.revision)
                .await
        };
        if let Some(action) = action {
            self.apply_live_proxy_action(action).await;
        }
    }

    /// After a settings mutation, decide what it means for the running data path:
    /// nothing (stopped, or the mutated state doesn't build), a live OS-proxy
    /// re-point (mode moved within the non-tun family, identical build), or a
    /// flip of `pending_restart`. Emits a status frame when the flag changes so
    /// clients react immediately instead of waiting for the next push tick.
    ///
    /// The one post-commit coordination entry point: take the runtime decision
    /// for exactly the committed generation, then apply any live OS-proxy
    /// re-point it produced. Callers hand over the committed snapshot directly
    /// and call after releasing `state_write`; a delayed completion carrying an
    /// older revision never overwrites the decision a newer revision took.
    pub(super) async fn reconcile_committed(&self, committed: &crate::state::CommittedState) {
        // Decision and application run as one serialized unit: holding the
        // lock across both is what stops an older revision that loaded the
        // watermark first from deciding (and flipping pending state) after
        // a newer revision already did. Writers call this only after
        // releasing `state_write`, so external effects stay outside that lock.
        let _reconcile = self.reconcile_lock.lock().await;
        let action = self
            .refresh_pending_restart(&committed.state, committed.revision)
            .await;
        if let Some(action) = action {
            self.apply_live_proxy_action(action).await;
        }
    }

    /// Returns a live OS-proxy action when the mode switch can be applied without a
    /// restart. The caller must apply it only after releasing `state_write`, because
    /// `set_os_proxy` runs external commands. Production callers hold
    /// `reconcile_lock` across this decision and its application.
    /// Hold this service's reconciliation at the armed revision, if a test
    /// armed it on this service. Another service reaching the same revision
    /// has its own empty pause slot and is unaffected.
    #[cfg(test)]
    async fn pause_after_watermark_claim(&self, revision: u64) {
        let pause = {
            let mut armed = self.watermark_pause.lock().unwrap();
            match armed.as_ref() {
                Some(p) if p.revision == revision => armed.take(),
                _ => None,
            }
        };
        let Some(pause) = pause else {
            return;
        };
        let _ = pause.reached.send(());
        let _ = pause.release.await;
    }

    pub(super) async fn refresh_pending_restart(
        &self,
        state: &AppState,
        revision: u64,
    ) -> Option<LiveProxyApply> {
        // A generation older than the newest one already decided for is stale
        // news: its decision must not overwrite the newer revision's. The newest
        // revision itself re-decides freely, because a baseline change (a start
        // settling) can make the same generation mean something new.
        if revision < self.last_reconciled_revision.load(Ordering::SeqCst) {
            return None;
        }
        self.last_reconciled_revision
            .fetch_max(revision, Ordering::SeqCst);
        #[cfg(test)]
        self.pause_after_watermark_claim(revision).await;
        // Clone the baseline out so no std lock is held across the build below.
        let running = self.running_config.lock().unwrap().clone()?;
        // Any decision we make here supersedes a previously produced live-proxy action.
        let generation = self.os_proxy_generation.fetch_add(1, Ordering::SeqCst) + 1;
        // The desired root is the state's typed active target — a proxy
        // group included; the legacy profile id is the fallback for a state
        // whose typed field was never materialized. No target at all leaves
        // the running core stale.
        let Some(desired_root) = desired_root(state) else {
            if self.set_pending_restart(true) {
                self.emit_status().await;
            }
            return None;
        };
        // A state that can't build (e.g. the active profile was just removed,
        // switched to an unbuildable fallback, or its group no longer builds)
        // still leaves the running core stale. The build failure never stops
        // the working core: pending restart is the whole consequence. A failed
        // build can also invalidate an already-deferred live proxy action
        // (generation bumped, action skipped), so keep restart pending rather
        // than silently discarding it.
        let Ok(next_cfg) = commands::build_root_config(&*self.platform, state, &desired_root)
        else {
            if self.set_pending_restart(true) {
                self.emit_status().await;
            }
            return None;
        };
        let effect = mutation_effect(&running.config, &next_cfg);
        if effect != MutationEffect::SetPending(true) && running.root != desired_root {
            self.adopt_root(&running.root, &desired_root);
        }
        match effect {
            MutationEffect::LiveModeSwitch(mode) => {
                let plan = next_cfg.plan.clone();
                Some(LiveProxyApply {
                    mode,
                    plan,
                    generation,
                })
            }
            MutationEffect::SetPending(pending) => {
                let pending = pending || !self.os_proxy_valid.load(Ordering::SeqCst);
                if self.set_pending_restart(pending) {
                    self.emit_status().await;
                }
                None
            }
        }
    }

    /// Apply a live OS-proxy re-point after `state_write` has been released.
    ///
    /// The OS proxy is re-pointed only when the action is still current: a newer
    /// mutation may have produced a later action, or Stop may have cleared/blocked
    /// the data path.
    pub(super) async fn apply_live_proxy_action(&self, action: LiveProxyApply) {
        let blocked = self.os_proxy_blocked.lock().await;
        if *blocked {
            drop(blocked);
            if self.set_pending_restart(true) {
                self.emit_status().await;
            }
            return;
        }
        let stale = {
            let running = self.running_config.lock().unwrap();
            running.is_none()
        };
        if stale || self.os_proxy_generation.load(Ordering::SeqCst) != action.generation {
            return;
        }
        if let Err(e) = self.platform.set_os_proxy(action.mode, &action.plan).await {
            ks_warn!(SERVICE_AREA, "live OS proxy apply failed: {e}");
            let write = self.state_write.lock().await;
            self.os_proxy_valid.store(false, Ordering::SeqCst);
            let changed = self.set_pending_restart(true);
            drop(write);
            if changed {
                self.emit_status().await;
            }
            drop(blocked);
            return;
        }

        // Commit the completed OS-proxy change under the state-write guard so a
        // concurrent mutation cannot read or write the baseline/pending flag between
        // the generation check and the update.
        let write = self.state_write.lock().await;
        let current = self.os_proxy_generation.load(Ordering::SeqCst);
        let mut changed = false;
        if let Some(running) = self.running_config.lock().unwrap().as_mut() {
            // The OS call above changed the real system proxy to `action.mode`.
            // Record that even when a newer mutation superseded this action, so the
            // next decision compares against the actual OS state and can produce a
            // corrective action.
            running.config.plan.mode = action.mode;
            self.os_proxy_valid.store(true, Ordering::SeqCst);
            if current == action.generation {
                changed = self.pending_restart.swap(false, Ordering::SeqCst);
            } else {
                // A newer mutation superseded this action after the OS call changed the
                // real proxy. The baseline now reflects that real OS state; flag restart so
                // the next decision can produce a corrective action if needed.
                changed = !self.pending_restart.swap(true, Ordering::SeqCst);
            }
        }
        drop(write);
        if changed {
            self.emit_status().await;
        }
        drop(blocked);
    }

    /// Flip `pending_restart` under the running-path lock and answer whether it
    /// changed. A concurrent `note_data_path_stopped` clears the baseline and the flag
    /// under that same lock, so re-checking it here keeps the two consistent: with
    /// nothing running there is nothing stale to flag, and the stop's clear stands.
    pub(super) fn set_pending_restart(&self, pending: bool) -> bool {
        let running = self.running_config.lock().unwrap();
        let target = pending && running.is_some();
        self.pending_restart.swap(target, Ordering::SeqCst) != target
    }

    /// The saved active target builds exactly what runs, under another root:
    /// a subscription refresh that re-created the profile, or a switch to a
    /// duplicate. The running core is that target now, and so is its verdict
    /// when both roots name a profile; otherwise the status would wait for a
    /// restart that nothing asks for.
    fn adopt_root(&self, running_root: &ActiveTarget, desired_root: &ActiveTarget) {
        if let Some(running) = self.running_config.lock().unwrap().as_mut()
            && running.root == *running_root
        {
            running.root = desired_root.clone();
        }
        if let (Some(from), Some(to)) = (running_root.profile_id(), desired_root.profile_id()) {
            self.reassign_verdict(from, to);
        }
    }
}

/// The root a saved state selects for its next start: the typed active
/// target, with the legacy profile id as the fallback for a state whose
/// typed field was never materialized.
pub(super) fn desired_root(state: &AppState) -> Option<ActiveTarget> {
    state
        .active_target
        .clone()
        .or_else(|| state.active_id.clone().map(ActiveTarget::profile))
}

#[async_trait::async_trait]
impl LifecycleControl for Service {
    async fn report_refresh_restart(&self, failure: Option<(String, u64)>) {
        *self.refresh_restart_error.lock().unwrap() = failure;
    }

    async fn start(&self, profile_id: Option<String>) -> Result<(), String> {
        self.run_lifecycle(LifecycleCmd::Start(profile_id))
            .await
            .map_err(|e| e.message)
    }
    async fn stop(&self) -> Result<(), String> {
        self.run_lifecycle(LifecycleCmd::Stop)
            .await
            .map_err(|e| e.message)
    }
    async fn restart(&self, profile_id: Option<String>) -> Result<(), String> {
        self.run_lifecycle(LifecycleCmd::Restart(profile_id))
            .await
            .map_err(|e| e.message)
    }
    async fn reload_app_filter(&self) -> Result<(), String> {
        self.run_lifecycle(LifecycleCmd::ReloadAppFilter)
            .await
            .map_err(|e| e.message)
    }
    async fn running_profile_id(&self) -> Option<String> {
        Service::running_profile_id(self)
    }
    async fn running_baseline(&self) -> Option<crate::lifecycle::RunningBaseline> {
        let running = self.running_config.lock().unwrap().clone()?;
        Some(crate::lifecycle::RunningBaseline {
            config: running.config,
            root: running.root,
        })
    }
    async fn install_judged(
        &self,
        artifact: crate::lifecycle::JudgedArtifact,
    ) -> Result<(), String> {
        self.install_judged_artifact(&artifact)
            .await
            .map_err(|e| e.message)
    }
    async fn note_assets_changed(&self) {
        if !self.assets_stale.swap(true, Ordering::SeqCst) {
            self.emit_status().await;
        }
    }
    async fn reconcile_committed(&self, committed: &crate::state::CommittedState) {
        self.reconcile_committed(committed).await;
    }
}
