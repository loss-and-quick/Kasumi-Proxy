//! The lifecycle switch (start/stop/restart + OS-proxy alignment) and the
//! running-config baseline behind `pending_restart`.

use std::sync::atomic::Ordering;
use std::time::Duration;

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

/// Outer bound for one group's live switch (selection, readback and any
/// rollback-verification reads share it): past it the effective member is
/// reported unknown rather than guessed, because a timed-out RPC may
/// still land on the core afterwards.
const LIVE_MEMBER_SWITCH_TIMEOUT: Duration = Duration::from_secs(10);

/// The lifecycle operations, run directly (no locking) by [`Service`]. Callers that
/// need serialization take the lock first.
#[derive(Debug, Clone)]
pub(super) enum LifecycleCmd {
    Start(Option<String>),
    /// An explicit user stop: records durable stop intent first and
    /// suppresses automatic starts until an explicit successful start.
    Stop,
    /// An internal teardown (a subscription refresh removed the running
    /// profile): stops the core without recording user-stop intent, so
    /// boot/recovery stay authorized afterwards.
    Teardown,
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
    pub control: Option<std::sync::Arc<crate::group_control::RunningControl>>,
    /// The Manual groups this run materialized (as root or through a
    /// routing rule), with their desired/effective selection state.
    /// Empty when the launch materialized no Manual endpoint.
    pub groups: Vec<LiveGroupState>,
    /// Identity of this baseline publication: bumped on every
    /// `note_data_path_started`, so an outcome decided against a previous
    /// run can be told apart from the replacement run's proven state.
    pub generation: u64,
}

/// One member's health verdict as the running core last reported it,
/// beside its stable key. Observation only — health never selects.
#[derive(Debug, Clone, Default, PartialEq)]
pub(super) struct LiveMemberHealth {
    pub alive: Option<bool>,
    pub delay_ms: Option<u64>,
    pub last_error: Option<String>,
}

/// One materialized group's live state for a run: for a Manual group, the
/// committed desire last reconciled, the member last verified effective
/// in the running core, and the failure that keeps them apart; for an
/// Auto group, the core's own effective choice as last collected. Both
/// carry per-member health verdicts from the core's probe surface. Keys
/// are stable member keys; tags are the running config's own names.
/// In-memory only — a restart re-proves the effective member at startup
/// instead of trusting a previous process's word for it.
#[derive(Debug, Clone)]
pub(super) struct LiveGroupState {
    pub group_id: String,
    pub mode: kasumi_core::proxy_group::ProxyGroupMode,
    /// The group's name at launch.
    pub name: String,
    /// Launch-time key -> profile resolution, in launch member order.
    pub launch_members: Vec<(String, String)>,
    pub config_tag: String,
    /// Member key beside its config tag, launch-time resolution.
    pub members: Vec<(String, String)>,
    /// Desired member key from the newest reconciliation that decided for
    /// this group (the committed selection resolved against the build).
    pub desired_member_key: Option<String>,
    /// Member last verified effective by startup proof or a live
    /// readback; `None` while no verified readback names one.
    pub effective_member_key: Option<String>,
    /// Whether `effective_member_key` is proven knowledge. False after an
    /// ambiguous switch whose rollback could not be verified: the core's
    /// member is then unknown, and claiming the previous one would be a
    /// guess the user acts on.
    pub effective_known: bool,
    /// Why the last switch did not converge desired and effective.
    pub error: Option<String>,
    /// The newest committed revision whose decision this entry carries.
    pub revision: u64,
    /// The desire the last *published* switch attempt was for. A retry of
    /// a failed attempt against the same desire is only taken when a later
    /// explicit selection mutation asks for it, so background commits
    /// never replay it. A superseded attempt whose outcome could not be
    /// published does not advance this, leaving the desire unattempted.
    pub last_attempted_member_key: Option<String>,
    /// The last attempt was superseded by a newer commit before it could
    /// publish a verified outcome, leaving the effective member unknown.
    /// The next convergence may re-attempt the current desire once — that
    /// completes the interrupted attempt, it does not replay a failure.
    pub superseded: bool,
    /// Per-member health in launch member order, as last collected.
    /// Unknown (all `None`) until the first successful collection.
    pub health: Vec<LiveMemberHealth>,
    /// When the last successful health collection landed (epoch ms,
    /// display only — freshness itself is judged on the monotonic
    /// `health_checked_at`, so a wall-clock step cannot extend it).
    pub health_checked_at_ms: Option<u64>,
    pub health_checked_at: Option<std::time::Instant>,
    /// Why the latest health collection failed, when it did.
    pub health_error: Option<String>,
}

/// Whether a freshly compiled group diverged structurally from the launch
/// projection: its name changed, or the key->profile mapping did (member
/// keys re-attached to different profiles). Neither is visible in the
/// semantic build — group names are not emitted and a selection-only edit
/// leaves the build untouched — so without this check a rename+selection
/// commit, or a key swap, would switch live and clear `pending_restart`.
/// A selection-only edit keeps the name and mapping and stays live.
fn group_structurally_diverged(
    compiled: &kasumi_core::routing_plan::CompiledProxyGroup,
    entry: &LiveGroupState,
) -> bool {
    compiled.name != entry.name
        || compiled
            .members
            .iter()
            .map(|member| (member.key.clone(), member.profile_id.clone()))
            .collect::<Vec<_>>()
            != entry.launch_members
}

impl LiveGroupState {
    fn from_launch(group: &crate::group_control::ManualGroupControl, revision: u64) -> Self {
        let desired_member_key = group.desired_member_key.clone().or_else(|| {
            group
                .members
                .iter()
                .find(|member| member.tag == group.desired_member_tag)
                .map(|member| member.key.clone())
        });
        Self {
            group_id: group.group_id.clone(),
            mode: kasumi_core::proxy_group::ProxyGroupMode::Manual,
            name: group.name.clone(),
            launch_members: group
                .members
                .iter()
                .map(|member| (member.key.clone(), member.profile_id.clone()))
                .collect(),
            config_tag: group.config_tag.clone(),
            members: group
                .members
                .iter()
                .map(|member| (member.key.clone(), member.tag.clone()))
                .collect(),
            effective_member_key: desired_member_key.clone(),
            desired_member_key: desired_member_key.clone(),
            effective_known: true,
            error: None,
            revision,
            // The startup proof already attempted (and verified) exactly
            // this desire, so it counts as the last published attempt.
            last_attempted_member_key: desired_member_key,
            superseded: false,
            health: group
                .members
                .iter()
                .map(|_| LiveMemberHealth::default())
                .collect(),
            health_checked_at_ms: None,
            health_checked_at: None,
            health_error: None,
        }
    }

    /// The entry an Auto group's launch publishes: no desire exists, and
    /// the effective member is unknown until the first health collection
    /// reports the core's own choice.
    fn from_health_launch(group: &crate::group_control::GroupHealthControl, revision: u64) -> Self {
        Self {
            group_id: group.group_id.clone(),
            mode: group.mode,
            name: group.name.clone(),
            launch_members: group
                .members
                .iter()
                .map(|member| (member.key.clone(), member.profile_id.clone()))
                .collect(),
            config_tag: group.config_tag.clone(),
            members: group
                .members
                .iter()
                .map(|member| (member.key.clone(), member.tag.clone()))
                .collect(),
            effective_member_key: None,
            desired_member_key: None,
            effective_known: false,
            error: None,
            revision,
            last_attempted_member_key: None,
            superseded: false,
            health: group
                .members
                .iter()
                .map(|_| LiveMemberHealth::default())
                .collect(),
            health_checked_at_ms: None,
            health_checked_at: None,
            health_error: None,
        }
    }

    pub(super) fn tag_for_key(&self, key: &str) -> Option<&str> {
        self.members
            .iter()
            .find(|(member_key, _)| member_key == key)
            .map(|(_, tag)| tag.as_str())
    }

    pub(super) fn key_for_tag(&self, tag: &str) -> Option<&str> {
        self.members
            .iter()
            .find(|(_, member_tag)| member_tag == tag)
            .map(|(key, _)| key.as_str())
    }
}

/// One live member switch reconciliation decided for: select `desired`
/// in the running core, starting from the member last verified effective.
#[derive(Debug, Clone)]
pub(super) struct MemberSwitchPlan {
    pub group_id: String,
    pub config_tag: String,
    pub desired_member_key: String,
    pub desired_member_tag: String,
    pub previous_member_tag: Option<String>,
    /// The key last verified effective for this group, when known. Two keys
    /// can resolve to one tag; a readback confirming the previous tag must
    /// preserve this key, not whichever key the launch mapping lists first.
    pub previous_member_key: Option<String>,
    /// The running baseline this switch was decided against. An outcome
    /// may only publish into that same run; a replacement run's startup
    /// proof already established its own effective members.
    pub run_generation: u64,
}

/// What one committed generation's reconciliation decided: a live
/// OS-proxy re-point and/or live member switches, both applied after the
/// decision, outside the state-write lock.
#[derive(Debug, Default)]
pub(super) struct PendingDecision {
    pub live_proxy: Option<LiveProxyApply>,
    pub member_switches: Vec<MemberSwitchPlan>,
    /// Desired/effective bookkeeping changed without any RPC (a matched
    /// group clearing a stale error, an unresolvable member), so status
    /// owes its subscribers a frame.
    pub member_state_changed: bool,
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
            // A confirmed release also frees any control-port lease kept
            // from an earlier rejected launch.
            self.service.release_startup_proof_gate();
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
            .field("groups", &self.groups)
            .field("generation", &self.generation)
            .finish()
    }
}

impl RunningPath {
    pub(super) fn profile_id(&self) -> Option<&str> {
        self.root.profile_id()
    }
}

/// Why a judged-artifact recovery is running. Only control-session loss
/// recovery charges the bounded restart budget at the install boundary;
/// boot/resume judged recovery is ordinary lifecycle work (a plain-profile
/// run with no control session must never be budget-blocked from retrying
/// its recorded artifact when a transient failure clears).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RecoveryOrigin {
    ControlSession,
    Ordinary,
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

/// Interpret a marker read: only an authoritative NotFound (or a clean
/// empty read) says the marker is absent. Every other error — permission,
/// IsADirectory, host-unreachable, an unnamed platform kind — counts as
/// present, because suppressing automatic starts on uncertain evidence
/// is the fail-closed direction on every platform.
fn marker_read_is_present(read: std::io::Result<Option<Vec<u8>>>) -> bool {
    match read {
        Ok(Some(_)) => true,
        Ok(None) => false,
        Err(e) => e.kind() != std::io::ErrorKind::NotFound,
    }
}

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
            LifecycleCmd::Teardown => "teardown",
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
                let (built, root, control_groups, health_groups) =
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
                    &health_groups,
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
                // Member convergence settles regardless of the OS-proxy
                // outcome: a selection committed during the start (while
                // no baseline existed to plan against) must still converge
                // or flag pending here. The OS-proxy result stays its own
                // fact — only a fully applied start supersedes a published
                // refresh restart failure.
                self.settle_pending_restart().await;
                if os_proxy_applied {
                    // The data path restarted successfully (judged record
                    // invalidation above already ran separately): a refresh
                    // restart failure published earlier is superseded.
                    self.refresh_restart_error.lock().unwrap().take();
                }
                ks_info!(AREA, "{verb} complete");
                Ok(())
            }
            LifecycleCmd::Stop => self.stop_data_path_command(true).await,
            LifecycleCmd::Teardown => self.stop_data_path_command(false).await,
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

    /// Stop the data path (user stop or internal teardown). The two differ
    /// only in intent recording: a user stop lands the durable marker
    /// first (fail-closed if it cannot be recorded or verified visible),
    /// while an internal teardown records nothing and suppresses nothing.
    async fn stop_data_path_command(&self, user_stop: bool) -> Result<(), CommandError> {
        let mut marker_sync_warning: Option<String> = None;
        if user_stop {
            let marker_path = self.platform.paths().user_stop_marker();
            if let Some(parent) = marker_path.parent() {
                let _ = self.platform.create_dir_all(parent).await;
            }
            match self
                .platform
                .write_file_atomic(&marker_path, b"user-stop\n")
                .await
            {
                Ok(()) => {}
                Err(e) => {
                    // A failure after the rename (the parent-directory sync
                    // inside write_file_atomic) still published the marker:
                    // the stop intent IS recorded, so this stop proceeds and
                    // the sync failure rides along as a warning — claiming
                    // "not performed" while suppression is active would lie.
                    if matches!(self.platform.read_file(&marker_path).await, Ok(Some(_))) {
                        marker_sync_warning = Some(format!(
                            "user-stop marker recorded but its directory sync failed: {e}"
                        ));
                    } else {
                        ks_warn!(
                            SERVICE_AREA,
                            "recording the user stop intent failed; stop not performed: {e}"
                        );
                        return Err(err(format!(
                            "recording the user stop intent failed; the stop was not performed: {e}"
                        )));
                    }
                }
            }
            self.user_stop_suppressed.store(true, Ordering::SeqCst);
        }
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
        let result = match (clear_result, stop_result) {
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
        };
        if let Some(warning) = marker_sync_warning {
            ks_warn!(SERVICE_AREA, "{warning}");
            let mut slot = self.judged_invalidation_error.lock().unwrap();
            match &*slot {
                Some(existing) => *slot = Some(format!("{existing}; {warning}")),
                None => *slot = Some(warning),
            }
        }
        result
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
    pub(super) async fn bring_up(
        &self,
        built: CoreConfig,
        root: ActiveTarget,
        verb: &str,
        launch: Option<crate::group_control::MaterializedLaunch>,
    ) -> Result<bool, CommandError> {
        // The control-port lease must outlive the startup proof (or the
        // teardown of a failed start): it is bound to this scope, never
        // dropped with the materialized config it arrived in.
        let (launch_config, control, mut port_lease) = match launch {
            Some(materialized) => (
                Some(materialized.config),
                Some((
                    materialized.control,
                    materialized.groups,
                    materialized.health_groups,
                )),
                Some(materialized.port_lease),
            ),
            None => (None, None, None),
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
        if let (Some(config), Some((running_control, ..))) = (&launch_config, &control) {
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
        if let Some((running_control, groups, health_groups)) = &control {
            // Platforms may rewrite the runtime file in place while
            // tuning it for this host; re-restrict it before the proof
            // window, so the secret's permissions are owner-only for the
            // whole run.
            restrict_runtime_config(running_control.runtime_path()).await;
            let mut proof = crate::group_control::apply_and_verify_startup(
                running_control,
                groups,
                self.startup_selection_timeout,
            )
            .await;
            // A launch that materialized only health obligations has no
            // Manual selection to prove: the control session itself is the
            // readiness proof, and the port lease must not drop before it
            // answers. The proof is tied to this launch's own group tags, so a
            // foreign binder that won the port cannot stand in for it.
            if proof.is_ok() && groups.is_empty() && !health_groups.is_empty() {
                proof = crate::group_control::wait_until_control_ready(
                    running_control,
                    health_groups,
                    self.startup_selection_timeout,
                    &*self.platform,
                )
                .await;
            }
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
                        // The core may still hold the control port: hand the
                        // lease to the service so the cooperative registry
                        // keeps refusing it until the gate is confirmed
                        // released. Dropping it here would let the next
                        // in-process allocation reuse a port a live core may
                        // still be serving.
                        if let Some(lease) = port_lease.take() {
                            *self.held_port_lease.lock().unwrap() = Some(lease);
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
            let (control, groups) = match control {
                Some((control, manual_groups, health_groups)) => {
                    let revision = self.last_reconciled_revision.load(Ordering::SeqCst);
                    let mut entries: Vec<LiveGroupState> = manual_groups
                        .iter()
                        .map(|group| LiveGroupState::from_launch(group, revision))
                        .collect();
                    // Auto groups publish health entries beside the proven
                    // Manual ones; a Manual group already in the list keeps
                    // its switch-managed entry.
                    for group in &health_groups {
                        if group.mode == kasumi_core::proxy_group::ProxyGroupMode::AutoLatency
                            && !entries.iter().any(|e| e.group_id == group.group_id)
                        {
                            entries.push(LiveGroupState::from_health_launch(group, revision));
                        }
                    }
                    (Some(std::sync::Arc::new(control)), entries)
                }
                None => (None, Vec::new()),
            };
            self.note_data_path_started(built, root, control, groups);
            // The start landed: any recorded user-stop intent is spent. A
            // removal failure is not fatal to the start, but it is honest
            // suppression state: surface it in its own status slot (never
            // overwriting or cleared by the judged-record warning) for as
            // long as the marker survives, and let the next authorized
            // start retry the removal. The parent directory is synced after
            // a successful unlink (and after NotFound, so a previously
            // unsynced deletion is retried) — an unsynced deletion could
            // resurrect the marker after a crash and suppress the next
            // process's boot recovery.
            let marker_path = self.platform.paths().user_stop_marker();
            let removal = self.platform.remove_file(&marker_path).await;
            let removal_failed = match &removal {
                Ok(()) => None,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                Err(e) => Some(format!("user-stop marker removal failed: {e}")),
            };
            let sync_failed = if removal_failed.is_none()
                && let Some(parent) = marker_path.parent().filter(|p| !p.as_os_str().is_empty())
            {
                match self.platform.sync_dir(parent).await {
                    Ok(()) => None,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                    Err(e) => Some(format!("user-stop marker removal failed: {e}")),
                }
            } else {
                None
            };
            match removal_failed.or(sync_failed) {
                Some(msg) => {
                    ks_warn!(SERVICE_AREA, "{msg}");
                    *self.user_stop_marker_error.lock().unwrap() = Some(msg);
                }
                None => {
                    self.user_stop_marker_error.lock().unwrap().take();
                }
            }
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

    /// Whether the durable user-stop intent marker is present. Any read
    /// outcome other than a clean NotFound counts as present: on Windows
    /// the same missing-file condition can surface as a different io
    /// error kind, and an unreadable marker must fail closed (suppress)
    /// rather than fail open. Only an authoritative NotFound says absent.
    pub(super) async fn user_stop_marker_present(&self) -> bool {
        let path = self.platform.paths().user_stop_marker();
        marker_read_is_present(self.platform.read_file(&path).await)
    }

    /// Whether automatic recovery/start paths are suppressed by user stop
    /// intent right now: the in-memory flag (this process) or the durable
    /// marker (a previous process whose stop intent was never spent by a
    /// successful start).
    pub(super) async fn user_stop_suppressed_now(&self) -> bool {
        self.user_stop_suppressed.load(Ordering::SeqCst) || self.user_stop_marker_present().await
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
                // Durably suppress automatic recovery of this record: rewrite
                // it flagged invalidated so no later resume/boot path
                // resurrects the stopped core from it. The rewrite is
                // best-effort — the in-memory user-stop suppression is what
                // actually gates this process's recovery — but its failure
                // is reported beside the removal failure, never swallowed:
                // a record that could neither be removed nor flagged is a
                // resurrection risk a later process must be able to see.
                let mut message = format!(
                    "judged record removal failed; recovery may resurrect a stopped core: {e}"
                );
                if let Ok(Some(mut record)) =
                    crate::lifecycle::read_judged_record(&*self.platform).await
                    && !record.invalidated
                {
                    record.invalidated = true;
                    match serde_json::to_vec(&record) {
                        Ok(bytes) => {
                            let path = self.platform.paths().judged_refresh_record();
                            if let Err(write_err) =
                                self.platform.write_file_atomic(&path, &bytes).await
                            {
                                message.push_str(&format!(
                                    "; flagging the surviving record also failed: {write_err}"
                                ));
                            }
                        }
                        Err(ser_err) => {
                            message.push_str(&format!(
                                "; flagging the surviving record also failed: {ser_err}"
                            ));
                        }
                    }
                }
                *self.judged_invalidation_error.lock().unwrap() = Some(message);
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
        recovery_install: bool,
    ) -> Result<(), CommandError> {
        // An automatic judged install never overrides a recorded user
        // stop, and never spends it: only an explicit Start clears the
        // marker (in bring_up, after its own successful start). This gate
        // is what stands between a subscription refresh and a core the
        // user already stopped.
        if self.user_stop_marker_present().await {
            return Err(err(
                "a recorded user stop suppresses automatic judged installs until an explicit start",
            ));
        }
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
            &artifact.health_groups,
            &runtime_path,
            &reserved_ports,
        )
        .await?;
        // Recovery-budget admission lives here, immediately before the
        // teardown inside bring_up and after every preparatory failure
        // above (revision guards, record write, materialization): those
        // spend no cap and no cooldown, while any outcome from bring_up
        // onward has spent exactly one attempt. Subscription-refresh
        // installs pass recovery_install=false and are never charged.
        // Callers hold the serializer, so no concurrent recovery can
        // overrun the claim.
        if recovery_install {
            let generation = self
                .running_config
                .lock()
                .unwrap()
                .as_ref()
                .map(|running| running.generation)
                .unwrap_or(0);
            if !self.claim_recovery_budget(generation) {
                return Err(err(
                    "automatic judged reinstall refused: the recovery budget is exhausted",
                ));
            }
        }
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
    pub(super) async fn recover_judged_refresh(
        &self,
        origin: RecoveryOrigin,
    ) -> Result<JudgedRecovery, CommandError> {
        if self.user_stop_marker_present().await {
            return Ok(JudgedRecovery::Nothing);
        }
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
        self.install_judged_artifact(&artifact, matches!(origin, RecoveryOrigin::ControlSession))
            .await?;
        self.judged_recovery_error.lock().unwrap().take();
        Ok(JudgedRecovery::Installed)
    }

    pub(super) async fn data_path_up(&self) -> bool {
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
        groups: Vec<LiveGroupState>,
    ) {
        let generation = self.run_generation_counter.fetch_add(1, Ordering::SeqCst) + 1;
        *self.running_config.lock().unwrap() = Some(RunningPath {
            config,
            root,
            control,
            groups,
            generation,
        });
        self.pending_restart.store(false, Ordering::SeqCst);
        self.assets_stale.store(false, Ordering::SeqCst);
        *self.judged_recovery_error.lock().unwrap() = None;
        // A published baseline is an authorized start: any earlier user
        // Stop intent is spent, and a dead-poll streak collected against a
        // previous run counts for nothing in this one.
        self.user_stop_suppressed.store(false, Ordering::SeqCst);
        {
            let mut health = self.group_health.lock().unwrap();
            health.consecutive_dead_polls = 0;
            health.dead_streak_generation = generation;
        }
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
    /// Releasing the gate also drops the control-port lease kept from the
    /// rejected launch: the port is only free once the core that may have
    /// held it is confirmed down.
    pub(super) fn release_startup_proof_gate(&self) {
        self.startup_proof_pending.store(false, Ordering::SeqCst);
        self.held_port_lease.lock().unwrap().take();
    }

    /// Drop the running-config baseline: with nothing running there is nothing
    /// that could be stale, so the pending flag clears too. The proof gate
    /// is not part of this record — see `release_startup_proof_gate`.
    pub(super) fn note_data_path_stopped(&self) {
        *self.running_config.lock().unwrap() = None;
        // The old core's verdict (and its latency) says nothing about the next one.
        self.reset_connectivity();
        self.reset_orphan_dead_streak();
        self.pending_restart.store(false, Ordering::SeqCst);
        // A stopped run's dead polls are not evidence about the next one.
        {
            let mut health = self.group_health.lock().unwrap();
            health.consecutive_dead_polls = 0;
            health.dead_streak_generation = 0;
        }
    }

    /// Re-diff the fresh baseline against the saved state. The start built its
    /// config from the state it read up front; an edit that landed after that read
    /// (while the baseline was empty, so it flagged nothing) is still unapplied.
    pub(super) async fn settle_pending_restart(&self) {
        // The reconcile lock is taken before `state_write`, matching the
        // order the apply path below it uses, so deciding one generation
        // stays atomic without inverting lock order anywhere. Both locks
        // are released before any live effect is applied.
        let (decision, state, revision) = {
            let _reconcile = self.reconcile_lock.lock().await;
            let _g = self.state_write.lock().await;
            let snapshot = match crate::state::try_read_state_snapshot(&*self.platform).await {
                Ok(Some(snapshot)) => snapshot,
                Ok(None) => return,
                Err(_) => return,
            };
            let decision = self
                .refresh_pending_restart(&snapshot.state, snapshot.revision, None)
                .await;
            (decision, snapshot.state, snapshot.revision)
        };
        // A member-only edit that landed during the start is applied live
        // here, after both locks released, exactly as a mutation's
        // reconciliation applies it. A settle carries no explicit
        // selection, so it never retries a failed switch by itself.
        let mut changed = decision.member_state_changed;
        if !decision.member_switches.is_empty() || self.member_attention_needed() {
            changed |= self
                .apply_member_switches(decision.member_switches, revision, &state, None)
                .await;
        }
        if let Some(action) = decision.live_proxy {
            self.apply_live_proxy_action(action).await;
        }
        if changed {
            self.emit_status().await;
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
        self.reconcile_committed_inner(committed, None).await;
    }

    /// The post-commit coordination entry point with the explicit-selection
    /// metadata a user mutation carries: `explicit_group` names the group
    /// whose member selection this commit explicitly (re-)requested, and
    /// is the only thing that may retry a previously failed switch
    /// against an unchanged desire. Background writers (subscription and
    /// asset refreshes, restores) pass `None`.
    ///
    /// Lock order, established by every writer: `reconcile_lock` decides
    /// (and applies the live OS-proxy re-point) first, then
    /// `member_switch_lock` serializes the member RPCs, then `state_write`
    /// validates and publishes their outcomes. No path takes them in the
    /// reverse order: writers drop `state_write` before reconciling, and
    /// the member apply never waits on `reconcile_lock`.
    pub(super) async fn reconcile_committed_inner(
        &self,
        committed: &crate::state::CommittedState,
        explicit_group: Option<String>,
    ) {
        let (member_switches, mut changed) = {
            let _reconcile = self.reconcile_lock.lock().await;
            let decision = self
                .refresh_pending_restart(
                    &committed.state,
                    committed.revision,
                    explicit_group.clone(),
                )
                .await;
            let PendingDecision {
                live_proxy,
                member_switches,
                member_state_changed,
            } = decision;
            if let Some(action) = live_proxy {
                self.apply_live_proxy_action(action).await;
            }
            (member_switches, member_state_changed)
        };
        if !member_switches.is_empty() || self.member_attention_needed() {
            changed |= self
                .apply_member_switches(
                    member_switches,
                    committed.revision,
                    &committed.state,
                    explicit_group,
                )
                .await;
        }
        if changed {
            self.emit_status().await;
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
        explicit_group: Option<String>,
    ) -> PendingDecision {
        // A generation older than the newest one already decided for is stale
        // news: its decision must not overwrite the newer revision's. The newest
        // revision itself re-decides freely, because a baseline change (a start
        // settling) can make the same generation mean something new.
        if revision < self.last_reconciled_revision.load(Ordering::SeqCst) {
            return PendingDecision::default();
        }
        self.last_reconciled_revision
            .fetch_max(revision, Ordering::SeqCst);
        #[cfg(test)]
        self.pause_after_watermark_claim(revision).await;
        // Clone the baseline out so no std lock is held across the build below.
        let Some(running) = self.running_config.lock().unwrap().clone() else {
            return PendingDecision::default();
        };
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
            return PendingDecision::default();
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
            return PendingDecision::default();
        };
        let effect = mutation_effect(&running.config, &next_cfg);
        if effect != MutationEffect::SetPending(true) && running.root != desired_root {
            self.adopt_root(&running.root, &desired_root);
        }
        // A member-only selection change leaves the semantic build
        // untouched, so the effect above is never a restart demand for it:
        // the running core's materialized groups switch live instead. Any
        // structural difference (the build changed) keeps the ordinary
        // restart semantics — the next start's proof applies the new
        // selection, and no live RPC pretends otherwise; the tracked
        // desire still follows the committed selection so status never
        // reports a desire the saved state no longer holds.
        let live = effect != MutationEffect::SetPending(true);
        let mut diverged = false;
        let (member_switches, member_state_changed) = if !running.groups.is_empty() {
            match kasumi_core::core_config::compiled_routing_plan_for_root(state, &desired_root) {
                Ok(Some(plan)) => {
                    // Structural divergence is a Manual live-switch boundary;
                    // an Auto entry carries no selection to switch, so its
                    // rename/remap does not demand a restart here.
                    diverged = running.groups.iter().any(|entry| {
                        entry.mode == kasumi_core::proxy_group::ProxyGroupMode::Manual
                            && plan.groups.by_id(&entry.group_id).is_some_and(|compiled| {
                                group_structurally_diverged(compiled, entry)
                            })
                    });
                    self.member_switch_plans(
                        &plan,
                        revision,
                        explicit_group.as_deref(),
                        live && !diverged,
                        running.generation,
                    )
                }
                Ok(None) => (Vec::new(), false),
                Err(e) => {
                    // The build just succeeded through this same plan;
                    // a disagreement here means no live switch may be
                    // attempted on a guess.
                    ks_warn!(AREA, "member-switch planning failed: {e}");
                    (Vec::new(), false)
                }
            }
        } else {
            (Vec::new(), false)
        };
        // A structural group divergence (rename or key->profile remap)
        // keeps full restart semantics even when the semantic build is
        // unchanged: pending restart, no live mode switch on top of it.
        let effect = if diverged {
            MutationEffect::SetPending(true)
        } else {
            effect
        };
        match effect {
            MutationEffect::LiveModeSwitch(mode) => {
                let plan = next_cfg.plan.clone();
                PendingDecision {
                    live_proxy: Some(LiveProxyApply {
                        mode,
                        plan,
                        generation,
                    }),
                    member_switches,
                    member_state_changed,
                }
            }
            MutationEffect::SetPending(pending) => {
                let pending = pending || !self.os_proxy_valid.load(Ordering::SeqCst);
                if self.set_pending_restart(pending) {
                    self.emit_status().await;
                }
                PendingDecision {
                    live_proxy: None,
                    member_switches,
                    member_state_changed,
                }
            }
        }
    }

    pub(super) fn member_attention_needed(&self) -> bool {
        let running = self.running_config.lock().unwrap();
        let Some(running) = running.as_ref() else {
            return false;
        };
        // Only Manual entries converge by switching; an Auto entry's
        // unknown effective member is health knowledge, not switch work.
        running.groups.iter().any(|entry| {
            entry.mode == kasumi_core::proxy_group::ProxyGroupMode::Manual
                && (entry.superseded
                    || !entry.effective_known
                    || entry.effective_member_key != entry.desired_member_key)
        })
    }

    /// Decide the live member switches one committed state's compiled plan
    /// demands of the running core's materialized Manual groups, and fold
    /// the decision into their tracked state: the committed desire is
    /// recorded now (it stands even when the switch fails), a verified
    /// match clears a stale error, and a switch is planned when effective
    /// is unknown or differs from desire and this desire was not already
    /// attempted by a published switch. A retry of an already-attempted
    /// desire happens only for the group an explicit selection mutation
    /// named (`explicit_group`), never because an unrelated commit
    /// advanced the revision; a superseded attempt (never published)
    /// keeps its desire unattempted, so converging it once is not a
    /// replay. Runs under the std baseline lock briefly; the RPCs happen
    /// in [`Self::apply_member_switches`].
    fn member_switch_plans(
        &self,
        plan: &kasumi_core::routing_plan::CompiledRoutingPlan,
        revision: u64,
        explicit_group: Option<&str>,
        live: bool,
        checked_generation: u64,
    ) -> (Vec<MemberSwitchPlan>, bool) {
        use kasumi_core::proxy_group::ProxyGroupMode;
        let mut running = self.running_config.lock().unwrap();
        let Some(running) = running.as_mut() else {
            return (Vec::new(), false);
        };
        // The compatibility checks behind this plan ran against the caller's
        // cloned baseline; if the run was replaced since, those checks say
        // nothing about the current baseline — plan nothing here and let
        // the replacement's own settle/reconcile decide.
        if running.generation != checked_generation {
            return (Vec::new(), false);
        }
        let run_generation = running.generation;
        let mut changed = false;
        let mut plans = Vec::new();
        for entry in &mut running.groups {
            let Some(compiled) = plan.groups.by_id(&entry.group_id) else {
                continue;
            };
            // A mode flip (Manual saved as Auto or the reverse) is a
            // structural edit: the running entry keeps its launch-mode
            // projection untouched and the restart semantics own the
            // change. Key remapping below is only ever within one mode.
            if entry.mode != compiled.mode {
                continue;
            }
            if compiled.mode == ProxyGroupMode::AutoLatency {
                // An Auto group has no selection to switch, but a key-only
                // remap (same profiles in the same order, same tags — the
                // semantic build carries neither keys nor names for Auto)
                // must still follow: re-point the entry's key mapping at
                // the new keys instead of reporting the stale authoring
                // forever. Health verdicts stay index-aligned; the
                // effective key follows its profile.
                let same_shape = compiled.tag == entry.config_tag
                    && compiled.members.len() == entry.launch_members.len()
                    && entry.members.len() == entry.launch_members.len()
                    && compiled
                        .members
                        .iter()
                        .zip(entry.launch_members.iter())
                        .all(|(member, (_, profile_id))| member.profile_id == *profile_id);
                if same_shape {
                    let keys_changed = compiled
                        .members
                        .iter()
                        .zip(entry.launch_members.iter())
                        .any(|(member, (old_key, _))| member.key != *old_key);
                    if keys_changed {
                        if entry.effective_known
                            && let Some(old_key) = &entry.effective_member_key
                            && let Some(index) = entry
                                .launch_members
                                .iter()
                                .position(|(key, _)| key == old_key)
                        {
                            entry.effective_member_key = Some(compiled.members[index].key.clone());
                        }
                        for (member, slot) in compiled.members.iter().zip(entry.members.iter_mut())
                        {
                            slot.0 = member.key.clone();
                        }
                        entry.launch_members = compiled
                            .members
                            .iter()
                            .map(|member| (member.key.clone(), member.profile_id.clone()))
                            .collect();
                        changed = true;
                    }
                }
                continue;
            }
            if compiled.mode != ProxyGroupMode::Manual || compiled.tag != entry.config_tag {
                // The running shape no longer matches this plan (a target
                // move the unchanged-build check already vetted): leave
                // the tracked state to the restart that will re-materialize
                // rather than switching a group the core no longer has.
                continue;
            }
            // Structural divergence is not live-switchable (see
            // `group_structurally_diverged`): record the desire like the
            // !live branch below, plan nothing.
            let group_live = live && !group_structurally_diverged(compiled, entry);
            let Some(desired) = compiled.initial_member() else {
                continue;
            };
            let desired_key = desired.key.clone();
            let desired_tag = entry.tag_for_key(&desired_key).map(str::to_string);
            if entry.desired_member_key.as_deref() != Some(desired_key.as_str()) {
                // The desire changed: any failed attempt at the PREVIOUS
                // desire no longer suppresses a later return to it (via
                // upsert/restore, which carry no explicit group). An
                // uninterrupted failed desire stays suppressed below.
                if entry.last_attempted_member_key == entry.desired_member_key {
                    entry.last_attempted_member_key = None;
                }
                entry.desired_member_key = Some(desired_key.clone());
                changed = true;
            }
            if !group_live {
                // Structural divergence: the desire above is recorded, but
                // no switch is planned — the restart this state demands
                // re-materializes the group and its proof applies the new
                // selection there. The entry revision deliberately does
                // not advance: it tracks published switch outcomes, and a
                // decision that publishes nothing must not make a newer
                // in-flight attempt look stale to its own publish guard.
                entry.superseded = false;
                continue;
            }
            let Some(desired_tag) = desired_tag else {
                // The launch-time key/tag mapping cannot name the desired
                // member (a record predating the mapping): switching blind
                // would guess, so surface the mismatch instead.
                entry.error = Some(format!(
                    "proxy group \"{}\" member \"{}\" has no control tag in the running build",
                    entry.group_id, desired_key
                ));
                entry.revision = revision.max(entry.revision);
                changed = true;
                continue;
            };
            let matched = entry.effective_known
                && entry.effective_member_key.as_deref() == Some(desired_key.as_str());
            if matched {
                if entry.error.is_some() || entry.superseded {
                    entry.error = None;
                    entry.superseded = false;
                    changed = true;
                }
                // Deliberately not recording the desire as attempted: a
                // match observed here can be based on the tracked
                // effective member while another attempt is still in
                // flight against the core, and marking it attempted would
                // block the convergence that attempt's supersession needs.
                // The entry revision likewise stays at the last published
                // outcome: decisions that publish nothing must not make
                // an in-flight attempt look stale to its publish guard.
                continue;
            }
            let explicit = explicit_group == Some(entry.group_id.as_str());
            let never_attempted =
                entry.last_attempted_member_key.as_deref() != Some(desired_key.as_str());
            if !explicit && !never_attempted && !entry.superseded {
                // This exact desire already failed a published attempt;
                // only a fresh explicit selection of this group retries it.
                continue;
            }
            entry.superseded = false;
            plans.push(MemberSwitchPlan {
                group_id: entry.group_id.clone(),
                config_tag: entry.config_tag.clone(),
                desired_member_key: desired_key,
                desired_member_tag: desired_tag,
                previous_member_tag: entry
                    .effective_member_key
                    .as_deref()
                    .filter(|_| entry.effective_known)
                    .and_then(|key| entry.tag_for_key(key).map(str::to_string)),
                previous_member_key: if entry.effective_known {
                    entry.effective_member_key.clone()
                } else {
                    None
                },
                run_generation,
            });
        }
        (plans, changed)
    }

    /// Recompute switch plans from one saved state against the *current*
    /// running baseline. `None` means the state is structural against the
    /// running build (or does not build, or names no root): a live switch
    /// may not run for it and its own queued reconciliation owns the
    /// restart decision. Used both to replan after a baseline replacement
    /// and to adopt a newer snapshot that superseded an in-flight attempt;
    /// `explicit_group` is the adopting attempt's own explicit selection,
    /// never inherited from the superseded one.
    async fn converge_member_plans(
        &self,
        state: &AppState,
        revision: u64,
        explicit_group: Option<&str>,
    ) -> Option<(Vec<MemberSwitchPlan>, bool)> {
        let running = self.running_config.lock().unwrap().clone()?;
        if running.groups.is_empty() {
            return Some((Vec::new(), false));
        }
        let desired_root = desired_root(state)?;
        let next_cfg = commands::build_root_config(&*self.platform, state, &desired_root).ok()?;
        if mutation_effect(&running.config, &next_cfg) == MutationEffect::SetPending(true) {
            return None;
        }
        if desired_root != running.root {
            self.adopt_root(&running.root, &desired_root);
        }
        let plan = kasumi_core::core_config::compiled_routing_plan_for_root(state, &desired_root)
            .ok()??;
        if running.groups.iter().any(|entry| {
            entry.mode == kasumi_core::proxy_group::ProxyGroupMode::Manual
                && plan
                    .groups
                    .by_id(&entry.group_id)
                    .is_some_and(|compiled| group_structurally_diverged(compiled, entry))
        }) {
            return None;
        }
        Some(self.member_switch_plans(&plan, revision, explicit_group, true, running.generation))
    }

    /// Whether the baseline currently in `running_config` is the run the
    /// given plans were decided against, and its generation.
    fn current_run_generation(&self) -> Option<u64> {
        self.running_config
            .lock()
            .unwrap()
            .as_ref()
            .map(|running| running.generation)
    }

    /// Test seam: hold a member-switch decision right after its snapshot
    /// read, inside the publication critical section, so a test can try to
    /// commit a newer revision in exactly the gap the section must close.
    #[cfg(test)]
    async fn pause_after_decision_snapshot(&self, revision: u64) {
        let pause = {
            let mut armed = self.member_decision_pause.lock().unwrap();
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

    /// Test seam: hold a member-switch application right after its RPCs
    /// returned, before the publication lock, so a test can commit a newer
    /// revision in exactly the gap the publication must validate against.
    #[cfg(test)]
    async fn pause_before_member_publish(&self, revision: u64) {
        let pause = {
            let mut armed = self.member_publish_pause.lock().unwrap();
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

    /// Apply live member switches on the running core. The RPCs run under
    /// `member_switch_lock` alone — never under `state_write` or
    /// `reconcile_lock` — so writers keep committing while a switch is in
    /// flight. Two short `state_write` sections bracket them: the decision
    /// (latest-snapshot adoption, convergence planning, empty-plan return)
    /// and the publication (revision re-read, then outcome store). No
    /// commit can land inside either section, so a newer commit either
    /// lands before a section (the attempt replans from it, or is
    /// superseded at publication and publishes no decision of its own)
    /// or after it (its own reconciliation converges from the published
    /// state). Every plan
    /// also carries its run generation: an outcome decided against a
    /// replaced run publishes nothing into the replacement, whose startup
    /// proof already established its effective members. Returns whether
    /// any tracked group state changed.
    async fn apply_member_switches(
        &self,
        mut plans: Vec<MemberSwitchPlan>,
        mut revision: u64,
        state: &AppState,
        mut explicit_group: Option<String>,
    ) -> bool {
        let _switch = self.member_switch_lock.lock().await;
        let mut attempt_state = state.clone();
        // The member key the explicit selection asked for: the retry stays
        // tied to it across revision adoptions below and is consumed only
        // when an attempt for that group actually executes.
        let explicit_key = explicit_group
            .as_ref()
            .and_then(|g| group_desired_key(state, g));
        let mut changed = false;
        let mut iterations = 0usize;
        let mut first_pass = true;
        loop {
            iterations += 1;
            // Decision phase, atomic under `state_write`: latest-snapshot
            // adoption, convergence planning and the empty-plan return all
            // happen inside one critical section, so no newer commit can
            // land between the snapshot read and the decision it feeds. A
            // delayed attempt therefore never replans from its triggering
            // snapshot (which could "converge" a desire the saved state no
            // longer holds and clear a real failure behind a false match),
            // and a new selection's own reconciliation — which must commit
            // under the same lock — cannot wedge itself between the read
            // and the empty-plan return either. The RPCs below run after
            // the section releases; publication re-acquires it to validate
            // and store, exactly as before.
            let (generation, control) = {
                let _write = self.state_write.lock().await;
                match crate::state::try_read_state_snapshot(&*self.platform).await {
                    Ok(Some(saved)) => {
                        if saved.revision != revision {
                            revision = saved.revision;
                            attempt_state = saved.state;
                            if explicit_group.as_deref().is_some_and(|g| {
                                group_desired_key(&attempt_state, g) != explicit_key
                            }) {
                                explicit_group = None;
                            }
                            plans = Vec::new();
                            first_pass = true;
                        }
                    }
                    Ok(None) => return changed,
                    Err(_) => return changed,
                }
                #[cfg(test)]
                self.pause_after_decision_snapshot(revision).await;
                // Decide against the entries as they are now, not as they
                // were when the triggering reconciliation ran: while this
                // attempt waited for the control lock, another
                // reconciliation may have converged the same desire, failed
                // it, or replaced the whole baseline. Replanning here (the
                // gate inside `member_switch_plans` decides convergence vs
                // replay) keeps exactly one RPC per unpublished desire.
                // Structural against the current baseline means the new
                // run's own settle/reconcile owns what follows. An empty
                // plan set returns here, still inside the section.
                let stale_plans = !plans.is_empty()
                    && self.current_run_generation() != Some(plans[0].run_generation);
                if first_pass || plans.is_empty() || stale_plans {
                    first_pass = false;
                    match self
                        .converge_member_plans(&attempt_state, revision, explicit_group.as_deref())
                        .await
                    {
                        Some((new_plans, converged_changed)) => {
                            // Bookkeeping changes (a newer desire adopted,
                            // a stale error cleared) must surface even when
                            // no RPC is planned, or subscribers wait for the
                            // periodic push to see them.
                            changed |= converged_changed;
                            plans = new_plans;
                        }
                        None => return changed,
                    }
                    if plans.is_empty() {
                        return changed;
                    }
                }
                // Capture the control client together with its run identity
                // inside the same section: after a replacement the plans'
                // generation no longer matches and the loop replans instead
                // of RPCing the wrong core.
                let running = self.running_config.lock().unwrap();
                match running.as_ref() {
                    Some(running) => (running.generation, running.control.clone()),
                    None => return changed,
                }
            };
            if generation != plans[0].run_generation {
                if iterations >= 16 {
                    return changed;
                }
                continue;
            }
            let Some(control) = control else {
                return changed;
            };
            let mut outcomes: Vec<(MemberSwitchPlan, crate::group_control::MemberSwitchOutcome)> =
                Vec::with_capacity(plans.len());
            for plan in &plans {
                // Revalidate before each RPC: a commit landing mid-batch may
                // have superseded this plan (or replaced the run), and an
                // obsolete selection the core cannot undo must not be sent.
                // Completed outcomes still publish below; the loop replans
                // from the newest state instead.
                if self.current_run_generation() != Some(plan.run_generation)
                    || !matches!(
                        crate::state::try_read_state_snapshot(&*self.platform).await,
                        Ok(Some(saved)) if saved.revision == revision
                    )
                {
                    break;
                }
                let outcome = tokio::time::timeout(
                    LIVE_MEMBER_SWITCH_TIMEOUT,
                    crate::group_control::switch_member(
                        &*control,
                        &plan.config_tag,
                        &plan.desired_member_tag,
                        plan.previous_member_tag.as_deref(),
                    ),
                )
                .await
                .unwrap_or_else(|_| crate::group_control::MemberSwitchOutcome {
                    effective_member_tag: None,
                    effective_known: false,
                    transient: false,
                    error: Some(format!(
                        "live member switch for proxy group \"{}\" timed out and could not be verified",
                        plan.group_id
                    )),
                });
                outcomes.push((plan.clone(), outcome));
            }
            if let Some(g) = &explicit_group
                && outcomes.iter().any(|(plan, _)| &plan.group_id == g)
            {
                explicit_group = None;
            }
            #[cfg(test)]
            self.pause_before_member_publish(revision).await;
            // Atomic validation + publication under `state_write`: no
            // commit can land between the revision read and the store, so
            // the outcome either publishes at its own revision or is
            // superseded by a strictly newer one — never a torn mix.
            let mut root_path_changed = false;
            let (published_current, superseding) = {
                let _write = self.state_write.lock().await;
                let snapshot = crate::state::try_read_state_snapshot(&*self.platform).await;
                let current = matches!(&snapshot, Ok(Some(saved)) if saved.revision == revision);
                let mut published_any = false;
                {
                    let mut running = self.running_config.lock().unwrap();
                    let root_group_id = running
                        .as_ref()
                        .and_then(|r| r.root.group_id().map(str::to_string));
                    if let Some(running) = running.as_mut() {
                        for (plan, outcome) in &outcomes {
                            if running.generation != plan.run_generation {
                                continue;
                            }
                            let Some(entry) = running
                                .groups
                                .iter_mut()
                                .find(|g| g.group_id == plan.group_id)
                            else {
                                continue;
                            };
                            if revision < entry.revision {
                                continue;
                            }
                            let key = match outcome.effective_member_tag.as_deref() {
                                Some(tag) if tag == plan.desired_member_tag => {
                                    Some(plan.desired_member_key.clone())
                                }
                                // A refusal/rollback readback confirms the
                                // previous tag: preserve the key that was
                                // verified effective for it, even when another
                                // key resolves to the same tag.
                                Some(tag) if Some(tag) == plan.previous_member_tag.as_deref() => {
                                    plan.previous_member_key
                                        .clone()
                                        .or_else(|| entry.key_for_tag(tag).map(str::to_string))
                                }
                                Some(tag) => entry.key_for_tag(tag).map(str::to_string),
                                None => None,
                            };
                            let before_effective =
                                (entry.effective_known, entry.effective_member_key.clone());
                            let saved_desire = match &snapshot {
                                Ok(Some(saved)) => {
                                    group_desired_key(&saved.state, &plan.group_id).map(Some)
                                }
                                _ => None,
                            };
                            if current {
                                entry.effective_known = outcome.effective_known && key.is_some();
                                entry.effective_member_key =
                                    if entry.effective_known { key } else { None };
                                entry.error = outcome.error.clone();
                                entry.last_attempted_member_key =
                                    Some(plan.desired_member_key.clone());
                                entry.superseded = false;
                            } else if outcome.effective_known && key.is_some() {
                                // Superseded, but the readback is verified
                                // knowledge about the core: publish the
                                // member. This attempt's *decision* never
                                // publishes, but its failure diagnostic
                                // does when the newest desire is still the
                                // attempted member and the verified member
                                // differs (e.g. a verified rollback): the
                                // divergence must stay explained, not
                                // collapse to desired != effective with no
                                // error. When the desire has since changed,
                                // the old error belongs to the old decision
                                // and is dropped.
                                let effective_key = key.clone();
                                entry.effective_member_key = key;
                                entry.effective_known = true;
                                entry.last_attempted_member_key =
                                    Some(plan.desired_member_key.clone());
                                entry.superseded = false;
                                match &saved_desire {
                                    Some(Some(desired))
                                        if *desired == plan.desired_member_key
                                            && effective_key.as_deref()
                                                != Some(plan.desired_member_key.as_str()) =>
                                    {
                                        entry.error = outcome.error.clone();
                                    }
                                    Some(Some(_)) => {
                                        entry.error = None;
                                    }
                                    _ if effective_key.as_deref()
                                        != Some(plan.desired_member_key.as_str()) =>
                                    {
                                        entry.error = outcome.error.clone();
                                    }
                                    _ => {}
                                }
                            } else {
                                // Superseded with no verified outcome: the
                                // remote may already apply this attempt's
                                // member, so claim nothing — effective stays
                                // unknown. The attempt counts as published
                                // for this desire (`last_attempted` advances):
                                // an unchanged newer desire must not replay
                                // the unverifiable switch in this same pass,
                                // and an unreadable validation snapshot must
                                // not masquerade as supersession. Only a
                                // confirmed newer revision whose desire
                                // actually changed marks the entry
                                // superseded for the convergence below; the
                                // failure reason is retained either way.
                                let confirmed_newer = matches!(&snapshot, Ok(Some(saved)) if saved.revision > revision);
                                let desire_changed = matches!(&saved_desire, Some(Some(d)) if *d != plan.desired_member_key);
                                entry.effective_member_key = None;
                                entry.effective_known = false;
                                entry.last_attempted_member_key =
                                    Some(plan.desired_member_key.clone());
                                entry.error = outcome.error.clone();
                                entry.superseded = confirmed_newer && desire_changed;
                            }
                            if root_group_id.as_deref() == Some(entry.group_id.as_str())
                                && (before_effective
                                    != (entry.effective_known, entry.effective_member_key.clone())
                                    || outcome.transient)
                            {
                                root_path_changed = true;
                            }
                            entry.revision = revision;
                            published_any = true;
                        }
                    }
                }
                changed |= published_any;
                let superseding = match snapshot {
                    Ok(Some(saved)) if saved.revision > revision => Some(saved),
                    _ => None,
                };
                (current, superseding)
            };
            if root_path_changed && self.reset_connectivity() {
                changed = true;
            }
            // A batch interrupted mid-way (per-RPC revalidation stopped it)
            // is not complete, even at the same revision: fall through to
            // the replan path for the remaining switches.
            if published_current && outcomes.len() == plans.len() {
                return changed;
            }
            // Superseded: converge to the newest desire in this same
            // serialized pass (the queued reconciliation for that revision
            // will find it already converged). An explicit retry survives
            // only while the newest desire is still the requested member
            // (checked below); supersession alone never retries a desire
            // that already failed a published attempt.
            if iterations >= 16 {
                return changed;
            }
            match superseding {
                Some(saved) => {
                    attempt_state = saved.state;
                    revision = saved.revision;
                }
                None => {
                    // The validation read itself failed or the document
                    // vanished: loop back and replan from the attempt
                    // state; `last_attempted` just published keeps the
                    // gate from replaying the unverifiable attempt.
                }
            }
            if explicit_group
                .as_deref()
                .is_some_and(|g| group_desired_key(&attempt_state, g) != explicit_key)
            {
                explicit_group = None;
            }
            plans = Vec::new();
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
/// The member key a saved state desires for one group: the persisted
/// selection, or the first member when unset (the compiled initial member).
fn group_desired_key(state: &AppState, group_id: &str) -> Option<String> {
    let group = state.proxy_groups.iter().find(|g| g.id == group_id)?;
    group
        .selected_member_key
        .clone()
        .or_else(|| group.members.first().map(|m| m.key.clone()))
}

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
    async fn teardown(&self) -> Result<(), String> {
        self.run_lifecycle(LifecycleCmd::Teardown)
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
        self.install_judged_artifact(&artifact, false)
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

#[cfg(test)]
mod marker_read_tests {
    use super::marker_read_is_present;

    #[test]
    fn only_not_found_says_the_marker_is_absent() {
        assert!(marker_read_is_present(Ok(Some(b"user-stop\n".to_vec()))));
        assert!(!marker_read_is_present(Ok(None)));
        assert!(
            !marker_read_is_present(Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "gone"
            ))),
            "NotFound is the one authoritative absence"
        );
        // Platform-neutral: every other kind suppresses, on Windows
        // included (where a missing file need not surface as NotFound).
        for kind in [
            std::io::ErrorKind::IsADirectory,
            std::io::ErrorKind::PermissionDenied,
            std::io::ErrorKind::HostUnreachable,
            std::io::ErrorKind::InvalidInput,
            std::io::ErrorKind::Other,
        ] {
            assert!(
                marker_read_is_present(Err(std::io::Error::new(kind, "boom"))),
                "{kind:?} must fail closed"
            );
        }
    }
}
