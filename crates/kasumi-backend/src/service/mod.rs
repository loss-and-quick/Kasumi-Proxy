//! The `Service`: one owner of the data-path lifecycle, shared by both shells.
//!
//! It serializes lifecycle jobs through a single lock so a restart can't interleave
//! with a concurrent start/stop, drives the headless sub- and asset-updaters, auto-starts on
//! boot, re-pins on uplink changes, and watchdogs a dead data-path. There is no
//! control socket — lifecycle commands are in-process calls. It also owns the
//! status/`subApplied` event stream both
//! transports subscribe to (desktop re-emits via Tauri, Android over WS).

mod lifecycle;
mod status;
mod watchers;

#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::sync::{Arc, Mutex as StdMutex};

use tokio::sync::{Mutex, broadcast};

use kasumi_core::contract::PushFrame;
use kasumi_core::mutate::{Backup, MutationIntent};
use kasumi_core::state::AppState;

use crate::commands::{self, Command, CommandError, Response, err};
use crate::platform::Platform;
use crate::state::StateWriteLock;
use crate::sub_cookies::SubCookies;
use crate::updater::LifecycleControl;
use crate::{asset_update, sub_update};

use kasumi_log::ks_warn;

use self::lifecycle::{LifecycleCmd, RunningPath};
use self::status::ProbeVerdict;

const EVENT_CHANNEL_CAP: usize = 64;

/// The last validated shell projection and the exact document bytes it was
/// validated from. The 1 Hz status push re-reads the file each tick, but only
/// a byte change re-runs the full parse; the cached projection has its
/// profiles stripped after validation, since the status/watchdog readers
/// consume only `settings` and `active_id`.
struct CachedShell {
    bytes: Vec<u8>,
    state: AppState,
}

pub struct Service {
    platform: Arc<dyn Platform>,
    /// The single in-flight lifecycle chain; held across a start/stop/restart.
    serialize: Mutex<()>,
    /// Serializes every persisted-state writer (and locked reader) so
    /// concurrent edits and background updaters cannot read-modify-write over
    /// each other.
    state_write: StateWriteLock,
    events: broadcast::Sender<PushFrame>,
    /// Installed core version labels, probed once at construction.
    cores: crate::platform::InstalledCores,
    /// Per-subscription last fetch attempt (ms), for the updater's backoff.
    sub_attempts: Mutex<HashMap<String, i64>>,
    /// Per-asset last fetch attempt (ms), for the asset updater's backoff.
    asset_attempts: Mutex<HashMap<String, i64>>,
    auto_started: AtomicBool,
    /// Latest connectivity-probe result; the watchdog refreshes it, `current_status`
    /// overlays it onto a process-up state to tell Connected from NoInternet.
    connectivity: StdMutex<ProbeVerdict>,
    /// Bumped each time the data path stops or is replaced, so a probe that was in
    /// flight across the change drops its (now stale) verdict.
    data_path_generation: AtomicU64,
    /// The data path whose watchdog probe is running, as `data_path_generation + 1`;
    /// 0 when none is. The probe runs on its own task so the watchdog never waits on
    /// it; this keeps the next tick from starting a second one for the same data path,
    /// while a replaced data path gets its own probe without waiting for the old one.
    probe_slot: AtomicU64,
    /// Numbers each probe as it starts, and the number of the newest one whose verdict
    /// was stored. An explicit `ProbeConnection` can run alongside the watchdog's, and
    /// with a long timeout the one that started first can finish last: its answer is
    /// older, so it must not replace a verdict a later-started probe already gave.
    probe_seq: AtomicU64,
    stored_probe_seq: AtomicU64,
    /// The exact post-tune build, proxy mode and profile the running data path was
    /// started with — the baseline settings mutations are diffed against. `None` while
    /// stopped. Deliberately in-memory (not the on-disk config): the start path
    /// may tune the written file further, so a disk diff would never settle.
    running_config: StdMutex<Option<RunningPath>>,
    /// Set once boot recovery has concluded; uplink events before that only
    /// queue a retry instead of handling immediately.
    boot_recovery_done: std::sync::atomic::AtomicBool,
    uplink_retry_pending: std::sync::atomic::AtomicBool,
    resume_retry_pending: std::sync::atomic::AtomicBool,
    /// The root a start in flight is bringing up, published after teardown
    /// so probes cannot attribute the starting core to a saved profile.
    starting_root: Mutex<Option<kasumi_core::proxy_group::ActiveTarget>>,
    /// Whether the running data path no longer matches the saved settings (one
    /// restart applies them). Recomputed on mutations and lifecycle edges only;
    /// `current_status` just reports it.
    pending_restart: AtomicBool,
    /// Geo data the running core loaded at start changed on disk since; reported
    /// as a pending restart until the next start or stop.
    assets_stale: AtomicBool,
    /// Serializes OS-proxy updates and blocks live `set_os_proxy` re-enables while
    /// a stop/teardown is in flight or failed after clearing the OS proxy.
    os_proxy_blocked: Mutex<bool>,
    /// Generation bumped for each live OS-proxy action, so a stale action cannot
    /// overwrite a newer one.
    os_proxy_generation: AtomicU64,
    /// Whether the OS proxy currently reflects the running baseline's mode. Set
    /// false on any failed apply (the real OS state may be partial or unchanged)
    /// and true only after a successful apply, so a config save cannot clear
    /// `pending_restart` while the OS proxy is still un-applied.
    os_proxy_valid: AtomicBool,
    /// The newest committed revision whose runtime decision has been taken.
    /// A delayed reconciliation carrying an older revision is dropped against
    /// this watermark instead of overwriting the newer decision; the newest
    /// revision itself may reconcile again when the running baseline changed
    /// underneath it (a start settling against the same generation it built).
    last_reconciled_revision: AtomicU64,
    /// Serializes one whole committed-generation decision with applying it:
    /// the watermark claim, the pending-restart flip and the live OS-proxy
    /// generation bump must land as one unit, or an older revision that
    /// loaded the watermark first could still decide last. `state_write` is
    /// always dropped before this lock is taken by a writer; the settle path
    /// takes it first and `state_write` second, matching the apply path's
    /// `os_proxy_blocked` -> `state_write` order underneath it.
    reconcile_lock: Mutex<()>,
    /// Serializes live member-switch RPCs on the running core's control
    /// plane. Taken only around the RPCs themselves and the brief
    /// publication that follows them; never held together with
    /// `reconcile_lock` on the apply path, and ordered before
    /// `state_write` everywhere it meets it (writers drop `state_write`
    /// before reconciling, so no cycle can form).
    member_switch_lock: Mutex<()>,
    /// Bumped every time a running baseline is published, so a member
    /// switch decided against one run can never publish its outcome into
    /// the replacement run that superseded it.
    run_generation_counter: AtomicU64,
    /// Test seam armed on this service only, so a parallel service reaching
    /// the same revision can never consume another service's pause.
    #[cfg(test)]
    watermark_pause: std::sync::Mutex<Option<lifecycle::WatermarkPause>>,
    /// Test seam armed like the watermark pause: holds a member-switch
    /// application right after its RPCs, before the publication lock, so
    /// a test can commit in exactly that gap.
    #[cfg(test)]
    member_publish_pause: std::sync::Mutex<Option<lifecycle::WatermarkPause>>,
    /// Test seam armed like the other pauses: holds a member-switch
    /// decision right after its snapshot read, inside the state-write
    /// critical section, so a test can try to commit in that gap.
    #[cfg(test)]
    member_decision_pause: std::sync::Mutex<Option<lifecycle::WatermarkPause>>,
    /// Test seam armed on this service only (see the watermark pause): holds
    /// a judged install at its revision guard so a test can commit an edit
    /// in the verdict→execution gap.
    #[cfg(test)]
    judged_pause: std::sync::Mutex<Option<lifecycle::WatermarkPause>>,
    /// Test seam armed like the other pauses: holds a judged install right
    /// after its final revision recheck.
    #[cfg(test)]
    judged_pause_after_check: std::sync::Mutex<Option<lifecycle::WatermarkPause>>,
    /// Why boot recovery of a judged refresh artifact failed, when it did.
    /// While set, no boot auto-start may fall back to the newest saved build;
    /// status surfaces it beside process liveness. Cleared by the next
    /// successful start.
    judged_recovery_error: StdMutex<Option<String>>,
    /// Why invalidating a judged record (deliberate Stop/Start) failed, when
    /// it did. Tracked apart from the recovery error: a successful start must
    /// not erase it while the obstructed record survives, because recovery
    /// could still resurrect that artifact. Cleared only by a successful
    /// invalidation.
    judged_invalidation_error: StdMutex<Option<String>>,
    /// Non-secret control endpoint addresses captured from a previous
    /// process's runtime launch configs at construction, before those
    /// files were deleted: the surviving run's coordinates, used to verify
    /// endpoint loss before any orphan reinstall.
    orphan_control_addrs: std::sync::Mutex<Vec<(kasumi_core::enums::CoreEngine, String)>>,
    /// Consecutive refused probes of the orphaned core's control endpoint:
    /// orphan reinstalls wait for the same dead-poll streak the owned
    /// session path requires, so one transient refusal never restarts a
    /// surviving core. Reset on any listening/inconclusive probe.
    orphan_dead_streak: std::sync::Mutex<u32>,
    /// Why clearing the durable user-stop marker failed at the last start,
    /// when it did. Tracked apart from the judged-record invalidation
    /// error: a surviving marker suppresses automatic recovery, so its
    /// warning must outlive (and never overwrite) the record warning.
    user_stop_marker_error: StdMutex<Option<String>>,
    /// Why the latest subscription refresh's restart onto the refreshed
    /// build failed, when it did. The refresh still commits and returns its
    /// snapshot; this keeps the failure observable in status until a later
    /// successful restart clears it.
    refresh_restart_error: StdMutex<Option<(String, u64)>>,
    /// Cookies providers set, shared by every subscription fetch and nothing else.
    sub_cookies: Arc<SubCookies>,
    /// Whether the unreadable-state warning was already logged for the current
    /// outage. The status push runs every second, so a corrupt document would
    /// otherwise repeat the same line for as long as it stays broken.
    state_error_reported: AtomicBool,
    /// How long a start retries the Manual selection proof against a
    /// just-started core before tearing the start down. A core that cannot
    /// confirm the persisted member inside this window is not a successful
    /// start, whatever else came up.
    startup_selection_timeout: std::time::Duration,
    /// A Manual startup selection proof is in flight against the
    /// just-started core. While it runs, status must not promote the core
    /// to Connected: until the persisted member is read back, the core may
    /// still be serving its own default member.
    startup_proof_pending: AtomicBool,
    /// The control-port lease of a launch whose proof failed AND whose
    /// teardown failed: the core may still be bound to that port, so the
    /// lease moves here from the bring-up scope instead of dropping with it.
    /// Released only when the proof gate is confirmed released (a later
    /// confirmed stop/start/teardown). One slot suffices: a bring-up reaches
    /// that path only after stopping the previous core, which already
    /// released whatever was held here.
    held_port_lease: StdMutex<Option<crate::net::PortLease>>,
    /// The last validated shell projection, keyed by the exact document bytes
    /// it came from, so unchanged status ticks skip the full re-parse.
    shell_cache: Mutex<Option<CachedShell>>,
    /// Proxy-group health collection and control-session recovery budget:
    /// consecutive dead-endpoint polls and recovery attempts since the last
    /// successful collection. Bounds session recovery so a core whose
    /// endpoint never comes back is restarted a bounded number of times,
    /// never in a loop.
    group_health: StdMutex<GroupHealthRuntime>,
    /// A user Stop was requested and no explicit Start has succeeded since.
    /// Set before the stop is even attempted, so a failed stop (which may
    /// leave the core running) still suppresses control-session recovery:
    /// the user asked for this data path to be down, and no automatic
    /// restart may second-guess that. Cleared by the next successful start
    /// (any path that publishes a running baseline); a fresh process starts
    /// clear, where the absence of a baseline itself blocks recovery.
    user_stop_suppressed: AtomicBool,
}

/// The bounded-recovery ledger for proxy-group control sessions.
#[derive(Default)]
pub(super) struct GroupHealthRuntime {
    /// Consecutive health polls that found the endpoint not listening
    /// while the core itself is up.
    consecutive_dead_polls: u32,
    /// The run generation the dead-poll streak belongs to. A streak
    /// collected against a replaced run counts for nothing in the new one.
    dead_streak_generation: u64,
    /// Recovery restarts attempted since the last successful collection.
    recovery_attempts_since_success: u32,
    /// When the last recovery restart was attempted.
    last_recovery_at: Option<std::time::Instant>,
    /// The run generation the last recovery was attempted for (0 for a
    /// cross-process orphan with no in-memory run).
    last_recovery_generation: u64,
}

impl Service {
    /// Build a service over `platform`, probing core versions once for status labels.
    pub async fn new(platform: Arc<dyn Platform>) -> Arc<Self> {
        let cores = platform
            .capabilities()
            .await
            .map(|c| c.cores)
            .unwrap_or_default();
        // Capture the surviving run's non-secret control endpoint
        // coordinates before deleting the stale runtime launch files
        // below: orphan recovery needs them to verify endpoint loss.
        let mut orphan_control_addrs: Vec<(kasumi_core::enums::CoreEngine, String)> = Vec::new();
        for engine in [
            kasumi_core::enums::CoreEngine::SingBox,
            kasumi_core::enums::CoreEngine::Xray,
        ] {
            let path = platform.paths().runtime_config(engine);
            if let Ok(Some(bytes)) = platform.read_file(&path).await
                && let Ok(cfg) = serde_json::from_slice::<serde_json::Value>(&bytes)
                && let Some(addr) = status::runtime_endpoint_addr(engine, &cfg)
            {
                orphan_control_addrs.push((engine, addr));
            }
        }
        // A runtime launch config is per-run material (control port and,
        // on sing-box, its secret): a previous process's file must not
        // survive into this boot, whatever state that process left.
        for engine in [
            kasumi_core::enums::CoreEngine::SingBox,
            kasumi_core::enums::CoreEngine::Xray,
        ] {
            let path = platform.paths().runtime_config(engine);
            if let Err(e) = platform.remove_file(&path).await
                && e.kind() != std::io::ErrorKind::NotFound
            {
                let shown = path.display();
                ks_warn!(
                    crate::targets::SERVICE,
                    "removing the stale runtime launch config {shown} failed: {e}"
                );
            }
        }
        let (events, _) = broadcast::channel(EVENT_CHANNEL_CAP);
        Arc::new(Self {
            platform,
            serialize: Mutex::new(()),
            state_write: StateWriteLock::new(),
            events,
            cores,
            sub_attempts: Mutex::new(HashMap::new()),
            asset_attempts: Mutex::new(HashMap::new()),
            auto_started: AtomicBool::new(false),
            connectivity: StdMutex::new(ProbeVerdict::default()),
            data_path_generation: AtomicU64::new(0),
            probe_slot: AtomicU64::new(0),
            probe_seq: AtomicU64::new(0),
            stored_probe_seq: AtomicU64::new(0),
            running_config: StdMutex::new(None),
            boot_recovery_done: std::sync::atomic::AtomicBool::new(true),
            uplink_retry_pending: std::sync::atomic::AtomicBool::new(false),
            resume_retry_pending: std::sync::atomic::AtomicBool::new(false),
            starting_root: Mutex::new(None),
            pending_restart: AtomicBool::new(false),
            assets_stale: AtomicBool::new(false),
            os_proxy_blocked: Mutex::new(false),
            os_proxy_generation: AtomicU64::new(0),
            os_proxy_valid: AtomicBool::new(true),
            last_reconciled_revision: AtomicU64::new(0),
            reconcile_lock: Mutex::new(()),
            member_switch_lock: Mutex::new(()),
            run_generation_counter: AtomicU64::new(0),
            #[cfg(test)]
            member_publish_pause: std::sync::Mutex::new(None),
            #[cfg(test)]
            member_decision_pause: std::sync::Mutex::new(None),
            #[cfg(test)]
            watermark_pause: std::sync::Mutex::new(None),
            #[cfg(test)]
            judged_pause: std::sync::Mutex::new(None),
            #[cfg(test)]
            judged_pause_after_check: std::sync::Mutex::new(None),
            judged_recovery_error: StdMutex::new(None),
            judged_invalidation_error: StdMutex::new(None),
            orphan_control_addrs: std::sync::Mutex::new(orphan_control_addrs),
            orphan_dead_streak: std::sync::Mutex::new(0),
            user_stop_marker_error: StdMutex::new(None),
            refresh_restart_error: StdMutex::new(None),
            sub_cookies: Arc::default(),
            state_error_reported: AtomicBool::new(false),
            startup_selection_timeout: std::time::Duration::from_secs(10),
            startup_proof_pending: AtomicBool::new(false),
            held_port_lease: StdMutex::new(None),
            shell_cache: Mutex::new(None),
            group_health: StdMutex::new(GroupHealthRuntime::default()),
            user_stop_suppressed: AtomicBool::new(false),
        })
    }

    pub fn platform(&self) -> &dyn Platform {
        &*self.platform
    }

    /// The validated shell projection (`settings` + `active_id`) for the
    /// status and watchdog readers. The file is re-read every call, but when
    /// its bytes are unchanged the cached projection is returned without
    /// re-decoding every profile; a changed document is fully validated
    /// before its projection is published, and a parse failure is reported,
    /// never served stale. The returned state's `profiles` is empty by
    /// construction — callers must not rely on it.
    pub(super) async fn cached_state_shell(
        &self,
    ) -> Result<Option<AppState>, kasumi_core::state::StateReadError> {
        let path = self.platform.paths().app_state.clone();
        let bytes = match self.platform.read_file(&path).await {
            Ok(Some(bytes)) => bytes,
            Ok(None) => {
                *self.shell_cache.lock().await = None;
                return Ok(None);
            }
            Err(e) => {
                return Err(kasumi_core::state::StateReadError::unreadable(
                    &path,
                    e.to_string(),
                ));
            }
        };
        let mut guard = self.shell_cache.lock().await;
        if let Some(cached) = guard.as_ref()
            && cached.bytes == bytes
        {
            return Ok(Some(cached.state.clone()));
        }
        match crate::state::parse_shell_bytes(&path, &bytes) {
            Ok(Some(mut state)) => {
                state.profiles.clear();
                *guard = Some(CachedShell {
                    bytes,
                    state: state.clone(),
                });
                Ok(Some(state))
            }
            Ok(None) => {
                *guard = None;
                Ok(None)
            }
            Err(e) => {
                *guard = None;
                Err(e)
            }
        }
    }

    /// Run one command. Lifecycle commands go through the serialized chain; every
    /// other command is the stateless dispatch.
    pub async fn dispatch(&self, cmd: Command) -> Result<Response, CommandError> {
        match cmd {
            Command::Start { profile_id } => self.serialized(LifecycleCmd::Start(profile_id)).await,
            Command::Stop => self.serialized(LifecycleCmd::Stop).await,
            Command::Restart { profile_id } => {
                self.serialized(LifecycleCmd::Restart(profile_id)).await
            }
            Command::ReloadAppFilter => self.serialized(LifecycleCmd::ReloadAppFilter).await,
            Command::Mutate { intent } => self.mutate_intent(*intent, None).await,
            Command::MutateAtRevision {
                expected_revision,
                intent,
            } => self.mutate_intent(*intent, Some(expected_revision)).await,
            Command::ImportBackup { backup, mode } => self.import_backup(*backup, mode, None).await,
            Command::ImportBackupAtRevision {
                expected_revision,
                backup,
                mode,
            } => {
                self.import_backup(*backup, mode, Some(expected_revision))
                    .await
            }
            Command::ApplySubscription { sub_id } => {
                let outcome = sub_update::update_subscription(
                    &*self.platform,
                    self,
                    &self.serialize,
                    &self.state_write,
                    &self.sub_cookies,
                    &sub_id,
                )
                .await;
                // Completion is emitted on success and on error alike (a
                // RestartFailed still committed its state): subscribers must
                // not wait for the 1 Hz push to learn the outcome.
                self.emit_status().await;
                let outcome = outcome?;
                // An unchanged snapshot (nothing committed) replies with its
                // current revision paired to its state, without claiming the
                // commit this call never made.
                let core_live = self.core_live().await;
                let reply = match outcome {
                    sub_update::SubscriptionOutcome::Committed(committed) => {
                        crate::commands::StateReply {
                            revision: committed.revision,
                            proxy_groups: self.proxy_group_statuses(core_live, None),
                            state: committed.state,
                        }
                    }
                    sub_update::SubscriptionOutcome::Current { revision, state } => {
                        crate::commands::StateReply {
                            revision,
                            proxy_groups: self.proxy_group_statuses(core_live, None),
                            state,
                        }
                    }
                };
                Ok(Response::State(Box::new(reply)))
            }
            Command::DownloadAsset {
                filename,
                url,
                mode,
            } => {
                let body = asset_update::fetch_asset(&*self.platform, &filename, &url, mode)
                    .await
                    .map_err(err)?;
                // As on the background update: the running core keeps the old data
                // until its next start, decided under the lifecycle lock with the write.
                let _g = self.serialize.lock().await;
                let changed = asset_update::apply_asset(&*self.platform, &filename, &body)
                    .await
                    .map_err(err)?;
                if changed && asset_update::core_running(&*self.platform).await {
                    self.note_assets_changed().await;
                }
                Ok(Response::Ok)
            }
            Command::Status => Ok(Response::Status(Box::new(
                self.current_status()
                    .await
                    .ok_or_else(|| err("service state unavailable"))?,
            ))),
            Command::ProbeConnection => {
                // An explicit check through the running core — also when the
                // background check is off.
                let (verdict, changed) = self.probe_and_store(status::ProbeOrigin::Explicit).await;
                if changed {
                    self.emit_status().await;
                }
                Ok(Response::Probe(verdict.into()))
            }
            cmd @ (Command::ReadState
            | Command::ResolveRoutes
            | Command::SubOwnership { .. }
            | Command::CheckReadiness { .. }
            | Command::DumpConfig { .. }
            | Command::ResolveRequestIdentity { .. }
            | Command::ResolveCores { .. }
            | Command::ChainCandidates { .. }
            | Command::ChainConflicts { .. }) => {
                let result = {
                    let _g = self.state_write.lock().await;
                    commands::dispatch(&*self.platform, &self.state_write, cmd).await
                };
                self.fill_state_projection(result).await
            }
            other => {
                let result = commands::dispatch(&*self.platform, &self.state_write, other).await;
                self.fill_state_projection(result).await
            }
        }
    }

    /// The one write path for `Mutate` and its revision-guarded sibling: hold the
    /// state-write lock across the whole read-modify-write, and reconcile only
    /// once a commit actually landed. A guarded miss returns its typed conflict
    /// with the lock released and nothing reconciled.
    async fn mutate_intent(
        &self,
        intent: MutationIntent,
        expected_revision: Option<u64>,
    ) -> Result<Response, CommandError> {
        // A member-selection mutation is the explicit retry signal for exactly
        // its group: reconciliation may re-attempt a desire that already failed
        // once, but only for this group.
        let explicit_group = match &intent {
            MutationIntent::SetProxyGroupMemberSelection { group_id, .. } => Some(group_id.clone()),
            _ => None,
        };
        let write = self.state_write.lock().await;
        let outcome = match expected_revision {
            Some(revision) => {
                commands::run_mutation_at_revision(
                    &*self.platform,
                    &intent,
                    &write,
                    revision,
                    crate::state::CommitOrigin::UiMutation,
                )
                .await
            }
            None => {
                commands::run_mutation_committed(
                    &*self.platform,
                    &intent,
                    &write,
                    crate::state::CommitOrigin::UiMutation,
                )
                .await
            }
        };
        drop(write);
        let committed = outcome?;
        // A mutation never restarts the data path; reconciliation compares what
        // runs against the committed state, outside the write lock.
        self.reconcile_committed_inner(&committed, explicit_group)
            .await;
        Ok(Response::State(Box::new(crate::commands::StateReply {
            revision: committed.revision,
            proxy_groups: self.proxy_group_statuses(self.core_live().await, None),
            state: committed.state,
        })))
    }

    /// The one import path for `ImportBackup` and its revision-guarded
    /// sibling. A conditional replace commits first and stops the data path
    /// only after the commit lands, all under the lifecycle serializer, so a
    /// stale replace touches no runtime state and no start or reconcile can
    /// interleave between the commit and the stop. A failed stop after a
    /// landed commit is logged, never reported as a failed import. Merge
    /// imports reconcile like any other commit.
    async fn import_backup(
        &self,
        backup: Backup,
        mode: kasumi_core::mutate::ImportMode,
        expected_revision: Option<u64>,
    ) -> Result<Response, CommandError> {
        let Backup {
            state: incoming,
            skipped_profiles,
        } = backup;
        let is_replace = mode == kasumi_core::mutate::ImportMode::Replace;
        let intent = MutationIntent::ImportBackup {
            incoming: Box::new(incoming),
            mode,
        };
        let committed = if is_replace && let Some(revision) = expected_revision {
            let committed = {
                let _serialize = self.serialize.lock().await;
                let _reconcile = self.reconcile_lock.lock().await;
                let write = self.state_write.lock().await;
                let was_up = self.data_path_up().await;
                let committed = commands::run_mutation_at_revision(
                    &*self.platform,
                    &intent,
                    &write,
                    revision,
                    crate::state::CommitOrigin::BackupImport,
                )
                .await?;
                drop(write);
                if was_up && let Err(e) = self.run_lifecycle(LifecycleCmd::Stop).await {
                    ks_warn!(
                        crate::targets::SERVICE,
                        "backup replace committed at revision {} but stopping the service failed: {e}",
                        committed.revision
                    );
                }
                committed
            };
            self.emit_status().await;
            committed
        } else {
            let write = self.state_write.lock().await;
            let committed = match expected_revision {
                Some(revision) => {
                    commands::run_mutation_at_revision(
                        &*self.platform,
                        &intent,
                        &write,
                        revision,
                        crate::state::CommitOrigin::BackupImport,
                    )
                    .await
                }
                None => {
                    commands::run_mutation_committed(
                        &*self.platform,
                        &intent,
                        &write,
                        crate::state::CommitOrigin::BackupImport,
                    )
                    .await
                }
            }?;
            drop(write);
            self.reconcile_committed(&committed).await;
            committed
        };
        Ok(Response::BackupRestored(Box::new(
            crate::commands::BackupRestoredReply {
                state: committed.state,
                skipped_profiles,
                revision: committed.revision,
            },
        )))
    }

    /// Whether a core process is currently alive, from the same process-truth
    /// sample the status path uses to suppress `running_id` for a dead core.
    async fn core_live(&self) -> bool {
        self.platform
            .service_state()
            .await
            .is_ok_and(|s| s.engine.is_some())
    }

    /// Attach the running core's materialized-group projection to a state
    /// reply the stateless dispatch produced: the runtime facts live on
    /// the service, never in the saved document the dispatch read.
    async fn fill_state_projection(
        &self,
        result: Result<Response, CommandError>,
    ) -> Result<Response, CommandError> {
        match result {
            Ok(Response::State(mut reply)) => {
                reply.proxy_groups = self.proxy_group_statuses(self.core_live().await, None);
                Ok(Response::State(reply))
            }
            other => other,
        }
    }

    /// Spawn the daemon loops: auto-start, network re-pin, watchdog, the sub- and
    /// asset-updaters and the 1 Hz status push. Both shells call this after construction.
    pub fn spawn_background(self: &Arc<Self>) {
        let this = Arc::clone(self);
        tokio::spawn(async move {
            if let Some(state) = crate::state::read_app_state_or_skip(&*this.platform).await {
                crate::jobs::sweep_orphan_test_logs(&*this.platform, &state).await;
            }
        });

        // Register the uplink watcher BEFORE boot recovery runs (so the
        // platform captures its initial baseline now and no change is lost),
        // but gate its handling until recovery concludes: a queued change is
        // replayed as one retry right after the gate opens. The recovery
        // gate still runs before any watcher event can win the serializer.
        // Gate is open by default (tests and non-boot embeddings drive the
        // watcher directly); spawn_background closes it around recovery.
        self.boot_recovery_done
            .store(false, std::sync::atomic::Ordering::SeqCst);
        self.spawn_network_watch();
        self.spawn_resume_watch();
        let this = Arc::clone(self);
        tokio::spawn(async move {
            {
                let _g = this.serialize.lock().await;
                this.recover_then_auto_start().await;
            }
            this.boot_recovery_done
                .store(true, std::sync::atomic::Ordering::SeqCst);
            if this
                .resume_retry_pending
                .swap(false, std::sync::atomic::Ordering::SeqCst)
            {
                let this2 = Arc::clone(&this);
                tokio::spawn(async move {
                    if this2.restart_if_up().await {
                        this2.emit_status().await;
                    }
                });
            }
            if this
                .uplink_retry_pending
                .swap(false, std::sync::atomic::Ordering::SeqCst)
            {
                let this2 = Arc::clone(&this);
                tokio::spawn(async move {
                    let _g = this2.serialize.lock().await;
                    if !this2.restart_if_up_locked(false).await {
                        this2.maybe_auto_start().await;
                    }
                    drop(_g);
                    this2.emit_status().await;
                });
            }
            this.emit_status().await;
            this.spawn_watchdog();
            this.spawn_sub_updater();
            this.spawn_asset_updater();
            this.spawn_status_push();
            this.spawn_log_trim();
        });
    }
}
