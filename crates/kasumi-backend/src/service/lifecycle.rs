//! The lifecycle switch (start/stop/restart + OS-proxy alignment) and the
//! running-config baseline behind `pending_restart`.

use std::sync::atomic::Ordering;

use kasumi_core::core_config::{CoreConfig, MutationEffect, mutation_effect};
use kasumi_core::data_path_plan::DataPathPlan;
use kasumi_core::state::{AppState, ProxyMode, StateReadError};

use crate::commands::{self, CommandError, Response, err};
use crate::lifecycle::{
    RunningRoot, discard_staged_config, install_staged_config, resolve_and_stage_config,
};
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
    /// Restart one named proxy group as the root, whatever the saved
    /// selection currently is (a subscription-refresh verdict judged for
    /// that group must not be retargeted by an edit landing in the gap).
    RestartGroup(String),
    ReloadAppFilter,
}

/// What a running data path was started from.
#[derive(Debug, Clone)]
pub(super) struct RunningPath {
    pub config: CoreConfig,
    pub root: RunningRoot,
}

impl RunningPath {
    pub(super) fn profile_id(&self) -> Option<&str> {
        self.root.profile_id()
    }

    pub(super) fn group_id(&self) -> Option<&str> {
        self.root.group_id()
    }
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
        {
            let _g = self.serialize.lock().await;
            self.run_lifecycle(lc).await?;
        }
        self.emit_status().await;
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
            LifecycleCmd::Restart(_) | LifecycleCmd::RestartGroup(_) => "restart",
            LifecycleCmd::ReloadAppFilter => "reload-app-filter",
        };
        ks_info!(AREA, "{verb} requested");
        match cmd {
            LifecycleCmd::Start(id) | LifecycleCmd::Restart(id) => {
                self.start_data_path(id.as_deref(), None, verb).await
            }
            LifecycleCmd::RestartGroup(group_id) => {
                self.start_data_path(None, Some(&group_id), verb).await
            }
            LifecycleCmd::Stop => {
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
                self.platform
                    .stop_data_path(StopDataPath::default())
                    .await
                    .map_err(|e| err(e.to_string()))?;
                // Only once the data path is down: drop the running-config baseline
                // and clear the stale-assets flag.
                self.note_data_path_stopped();
                self.assets_stale.store(false, Ordering::SeqCst);
                Ok(())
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

    /// Build and preflight the replacement config first, and only then tear
    /// down the running data path: a build that fails (a refresh left the
    /// target unbuildable) leaves the working core running untouched instead\n    /// of stopping it into a failed start.
    async fn start_data_path(
        &self,
        profile_id: Option<&str>,
        forced_group: Option<&str>,
        verb: &str,
    ) -> Result<(), CommandError> {
        // Stage only: the live config path keeps the previous generation
        // until teardown below succeeds and the staged file is installed.
        let (built, root, staged) = resolve_and_stage_config(
            &*self.platform,
            profile_id,
            forced_group,
            Some(&self.state_write),
        )
        .await?;
        {
            let mut blocked = self.os_proxy_blocked.lock().await;
            *blocked = true;
            // Clear any previously-set OS proxy before tearing down the old
            // data path so a failed stop never leaves the OS pointed at a
            // dead port. (A failed build above never reaches here: the old
            // core and its OS proxy both stay as they were.)
            if let Err(e) = self.platform.clear_os_proxy().await {
                ks_warn!(SERVICE_AREA, "OS proxy clear before start failed: {e}");
                self.os_proxy_valid.store(false, Ordering::SeqCst);
            } else {
                self.os_proxy_valid.store(true, Ordering::SeqCst);
            }
        }
        if let Err(e) = self
            .platform
            .stop_data_path(StopDataPath {
                keep_service_state: true,
            })
            .await
        {
            // Teardown failed: the live config still holds the previous
            // generation; drop the staged replacement untouched.
            discard_staged_config(&*self.platform, &staged).await;
            return Err(err(e.to_string()));
        }
        // Publish the starting root before advancing the probe generation:
        // while the old core could still answer probes it stayed attributed
        // to the old root; from here the replacement core is the only one
        // that can answer, and probes observing the new generation must also
        // observe the replacement root.
        *self.starting_root.lock().await = Some(root.clone());
        // Nothing runs until the new start lands, so nothing can be stale:
        // an edit made just before (a profile switch) or during this start
        // must not raise "restart to apply" over the restart itself.
        self.note_data_path_stopped();
        // Install only now that teardown succeeded: a pre-rename failure
        // leaves the live file at the previous generation (reported as an
        // error), while a post-rename sync failure is a logged warning.
        if let Err(e) = install_staged_config(&*self.platform, &staged).await {
            ks_error!(AREA, "{verb} failed to install staged config: {e}");
            // Terminal for this attempt: the old core is already down, so
            // finalize the platform record as stopped and publish that,
            // preserving the install error for the caller.
            *self.starting_root.lock().await = None;
            if let Err(stop_err) = self.platform.stop_data_path(StopDataPath::default()).await {
                ks_warn!(
                    SERVICE_AREA,
                    "finalize stop after install failure failed: {stop_err}"
                );
            } else {
                // Stopped is final on this path, as on a normal Stop: asset
                // staleness must not survive into the published frame.
                self.assets_stale.store(false, Ordering::SeqCst);
            }
            self.emit_status().await;
            return Err(e);
        }

        ks_info!(
            AREA,
            "{verb}: root={root:?} mode={:?} engine={:?}",
            built.plan.mode,
            built.plan.engine,
        );
        if let Err(e) = self.platform.start_data_path(&built.plan).await {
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
            self.note_data_path_stopped();
            *self.starting_root.lock().await = None;
            // A typed cause survives the platform boundary: the code is what
            // tells a retrying caller this was the document, not the start.
            return Err(match e.downcast::<StateReadError>() {
                Ok(state_err) => crate::commands::state_error(state_err),
                Err(other) => err(other.to_string()),
            });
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
            // Publish the running root BEFORE the OS-proxy await: the core can
            // already accept probes, and a probe starting during the wait must
            // attribute to the group actually running, not fall back to a
            // profile saved in the meantime. Validity below still publishes
            // under the same lock, so no live action can overwrite it.
            self.note_data_path_started(built, root);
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
        if os_proxy_applied {
            self.settle_pending_restart().await;
        }
        ks_info!(AREA, "{verb} complete");
        Ok(())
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
    fn note_data_path_started(&self, config: CoreConfig, root: RunningRoot) {
        *self.running_config.lock().unwrap() = Some(RunningPath { config, root });
        self.pending_restart.store(false, Ordering::SeqCst);
        self.assets_stale.store(false, Ordering::SeqCst);
    }

    /// Drop the running-config baseline: with nothing running there is nothing
    /// that could be stale, so the pending flag clears too.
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
        // A group active target has no profile id: build it from the state
        // instead. Its semantic config does not depend on the Manual
        // selection, so a selection change alone reads as no restart pending.
        let group_active = matches!(
            state.active_target,
            Some(kasumi_core::proxy_group::ActiveTarget::ProxyGroup { .. })
        );
        let active_id = state.active_id.as_deref();
        if active_id.is_none() && !group_active {
            if self.set_pending_restart(true) {
                self.emit_status().await;
            }
            return None;
        }
        // A state that can't build (e.g. the active profile was just removed or
        // switched to an unbuildable fallback) still leaves the running core stale
        // when the running profile is gone or no longer active. A failed build can
        // also invalidate an already-deferred live proxy action (generation bumped,
        // action skipped), so keep restart pending rather than silently discarding it.
        let next_cfg = match active_id {
            Some(id) => commands::build_profile_config(&*self.platform, state, id),
            None => commands::build_state_config(&*self.platform, state, None),
        };
        let Ok(next_cfg) = next_cfg else {
            if self.set_pending_restart(true) {
                self.emit_status().await;
            }
            return None;
        };
        let effect = mutation_effect(&running.config, &next_cfg);
        if effect != MutationEffect::SetPending(true)
            && let Some(id) = active_id
            && let Some(running_id) = running.profile_id()
            && running_id != id
        {
            self.adopt_active_id(running_id, id);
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

    /// The saved active profile builds exactly what runs, under another id: a
    /// subscription refresh that re-created the profile, or a switch to a
    /// duplicate. The running core is that profile now, and so is its verdict;
    /// otherwise the status would wait for a restart that nothing asks for.
    fn adopt_active_id(&self, running_id: &str, active_id: &str) {
        if let Some(running) = self.running_config.lock().unwrap().as_mut()
            && let RunningRoot::Profile(id) = &mut running.root
            && id == running_id
        {
            *id = active_id.to_owned();
        }
        self.reassign_verdict(running_id, active_id);
    }
}

#[async_trait::async_trait]
impl LifecycleControl for Service {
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
    async fn running_group_id(&self) -> Option<String> {
        Service::running_group_id(self)
    }
    async fn running_config(&self) -> Option<CoreConfig> {
        self.running_config
            .lock()
            .unwrap()
            .as_ref()
            .map(|r| r.config.clone())
    }
    async fn mark_group_refresh_retry(&self, group_id: &str) {
        self.refresh_retry_groups
            .lock()
            .await
            .insert(group_id.to_string());
    }
    async fn group_refresh_retry_pending(&self, group_id: &str) -> bool {
        self.refresh_retry_groups.lock().await.contains(group_id)
    }
    async fn clear_group_refresh_retry(&self, group_id: &str) {
        self.refresh_retry_groups.lock().await.remove(group_id);
    }
    async fn restart_group(&self, group_id: &str) -> Result<(), String> {
        let result = self
            .run_lifecycle(LifecycleCmd::RestartGroup(group_id.to_string()))
            .await
            .map_err(|e| e.message);
        // Like `serialized`: publish the settled status (the successful
        // restart clears pending_restart) instead of leaving subscribers on
        // the pre-restart frame until the next periodic push.
        if result.is_ok() {
            self.emit_status().await;
        }
        result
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
