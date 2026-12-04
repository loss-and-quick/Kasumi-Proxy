//! The lifecycle switch (start/stop/restart + OS-proxy alignment) and the
//! running-config baseline behind `pending_restart`.

use std::sync::atomic::Ordering;
use std::time::Duration;

use kasumi_core::core_config::{CoreConfig, MutationEffect, mutation_effect};
use kasumi_core::state::AppState;

use crate::commands::{self, CommandError, Response};
use crate::lifecycle::resolve_and_write_config_from_state;
use crate::platform::StopDataPath;
use crate::updater::LifecycleControl;

use kasumi_log::{Area, ks_error, ks_info, ks_warn};

use super::Service;

/// How often [`Service::settle_pending_restart`] re-reads the saved pair before
/// assuming it is stale, and how long it waits between attempts.
const SETTLE_READ_ATTEMPTS: usize = 3;
const SETTLE_READ_BACKOFF: Duration = Duration::from_millis(10);

/// The lifecycle operations, run directly (no locking) by [`Service`]. Callers that
/// need serialization take the lock first.
#[derive(Debug, Clone)]
pub(super) enum LifecycleCmd {
    Start(Option<String>),
    Stop,
    Restart(Option<String>),
    ReloadAppFilter,
}

/// What a running data path was started from.
#[derive(Debug, Clone)]
pub(super) struct RunningPath {
    pub config: CoreConfig,
    pub profile_id: String,
}

impl Service {
    /// Run a lifecycle command under the serializer, then emit the new status.
    pub(super) async fn serialized(&self, lc: LifecycleCmd) -> Result<Response, CommandError> {
        {
            let _g = self.serialize.lock().await;
            self.run_lifecycle(lc).await.map_err(CommandError)?;
        }
        self.emit_status().await;
        Ok(Response::Ok)
    }

    /// The lifecycle switch, run without the lock (the caller holds the one).
    pub(super) async fn run_lifecycle(&self, cmd: LifecycleCmd) -> Result<(), String> {
        // One record per lifecycle command, before anything can fail: the funnel
        // every start, stop, restart and auto-update passes through, and the only
        // place that knows which profile and mode were asked for.
        let verb = match &cmd {
            LifecycleCmd::Start(_) => "start",
            LifecycleCmd::Stop => "stop",
            LifecycleCmd::Restart(_) => "restart",
            LifecycleCmd::ReloadAppFilter => "reload-app-filter",
        };
        ks_info!(Area::Lifecycle, "{verb} requested");
        match cmd {
            LifecycleCmd::Start(id) | LifecycleCmd::Restart(id) => {
                // The pair this start builds from is read — and a save a crash left
                // unfinished is finished — before the running core is touched, and the
                // config is written from that same snapshot right away. Tearing a healthy
                // core down and only then reading the state could fail there (a save that
                // leaves an interrupted commit is refused) with nothing left running, and
                // a read after the stop would let the config and the exclusions disagree.
                let (built, profile_id) = {
                    let _state = self.state_write.lock().await;
                    let saved =
                        match crate::state::try_read_app_state_for_write(&*self.platform).await {
                            Ok(saved) => saved,
                            Err(e) => {
                                ks_error!(Area::Lifecycle, "{verb} refused: {e}");
                                // The read finishes an interrupted commit before it can fail,
                                // and that commit may have switched the active profile: the core
                                // keeps running the old one, so reconcile before the error goes
                                // out. The guard is already held.
                                self.refresh_from_saved_state().await;
                                return Err(e);
                            }
                        };
                    let Some(saved) = saved else {
                        ks_error!(Area::Lifecycle, "{verb} refused: app-state not found");
                        return Err("app-state not found".to_string());
                    };
                    match resolve_and_write_config_from_state(
                        &*self.platform,
                        &saved,
                        id.as_deref(),
                    )
                    .await
                    {
                        Ok(built) => built,
                        Err(e) => {
                            ks_error!(Area::Lifecycle, "{verb} refused: {}", e.0);
                            // The read above may have finished a commit that switched the
                            // active profile: the core keeps running the old one, so what
                            // is saved has to be reconciled here rather than reported as
                            // the running profile with nothing pending. The guard is
                            // already held, and the core is left running.
                            self.refresh_from_saved_state().await;
                            return Err(e.0);
                        }
                    }
                };
                {
                    let mut blocked = self.os_proxy_blocked.lock().await;
                    *blocked = true;
                    // Clear any previously-set OS proxy before tearing down the old
                    // data path so a failed stop or config build never leaves the OS
                    // pointed at a dead port.
                    self.platform.clear_os_proxy().await;
                }
                if let Err(e) = self
                    .platform
                    .stop_data_path(StopDataPath {
                        keep_service_state: true,
                    })
                    .await
                {
                    // The old core is still running, and the read above may have
                    // finished a commit that changed the active profile: reconcile the
                    // data path with what is saved before the error goes out. Under the
                    // state-write lock, or a save landing between the read and the
                    // comparison would let this clear the flag it just set.
                    {
                        let _state = self.state_write.lock().await;
                        self.refresh_from_saved_state().await;
                    }
                    return Err(e.to_string());
                }
                // Nothing runs until the new start lands, so nothing can be stale:
                // an edit made just before (a profile switch) or during this start
                // must not raise "restart to apply" over the restart itself.
                self.note_data_path_stopped();
                ks_info!(
                    Area::Lifecycle,
                    "{verb}: profile={profile_id} mode={:?} engine={:?}",
                    built.plan.mode,
                    built.plan.engine,
                );
                if let Err(e) = self.platform.start_data_path(&built.plan).await {
                    ks_error!(Area::Lifecycle, "{verb} failed: {e}");
                    // A failed bring-up must not leave a previously-set OS proxy
                    // pointing at a dead port.
                    let mut blocked = self.os_proxy_blocked.lock().await;
                    *blocked = true;
                    self.platform.clear_os_proxy().await;
                    drop(blocked);
                    self.note_data_path_stopped();
                    return Err(e.to_string());
                }
                // With the data-path up, align the OS proxy with the mode (set for
                // system/pac, cleared otherwise — covers mode switches).
                {
                    let mut blocked = self.os_proxy_blocked.lock().await;
                    *blocked = false;
                    self.platform
                        .set_os_proxy(built.plan.mode, &built.plan)
                        .await;
                }
                self.note_data_path_started(built, profile_id);
                self.settle_pending_restart().await;
                ks_info!(Area::Lifecycle, "{verb} complete");
                Ok(())
            }
            LifecycleCmd::Stop => {
                {
                    let mut blocked = self.os_proxy_blocked.lock().await;
                    *blocked = true;
                    // A stopped core must never leave the OS pointed at a dead port.
                    self.platform.clear_os_proxy().await;
                }
                self.platform
                    .stop_data_path(StopDataPath::default())
                    .await
                    .map_err(|e| e.to_string())?;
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

    async fn data_path_up(&self) -> bool {
        self.platform
            .service_state()
            .await
            .is_ok_and(|s| s.engine.is_some())
    }

    /// Record a successful data-path start: the given build and profile
    /// become the baseline mutations are diffed against, and nothing is pending
    /// anymore.
    fn note_data_path_started(&self, config: CoreConfig, profile_id: String) {
        *self.running_config.lock().unwrap() = Some(RunningPath { config, profile_id });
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

    /// Reconcile the running data path with the saved pair, for a refusal that may have
    /// finished an interrupted commit on its way out. The caller holds `state_write`
    /// (routing through `settle_pending_restart` would take it again), and a pair that
    /// cannot be read leaves the flag as it is.
    pub(super) async fn refresh_from_saved_state(&self) {
        if let Some(saved) = crate::state::read_app_state(&*self.platform).await {
            self.refresh_pending_restart(&saved).await;
            return;
        }
        // A pair that cannot be read says nothing, and the caller has no other
        // reconciliation on this path: a running core nobody can prove matches is
        // exactly what the flag is for (the same fallback `settle_pending_restart` uses).
        if self.set_pending_restart(true) {
            ks_warn!(
                Area::Lifecycle,
                "saved state is unreadable; a restart is pending"
            );
            self.emit_status().await;
        }
    }

    /// Re-diff the fresh baseline against the saved state. The start built its
    /// config from the state it read up front; an edit that landed after that read
    /// (while the baseline was empty, so it flagged nothing) is still unapplied.
    async fn settle_pending_restart(&self) {
        let _g = self.state_write.lock().await;
        // The saved pair is the only truth about what should run, and the status frame
        // reports the stored flag instead of recomputing it: a transiently unreadable
        // pair must not leave the flag stale for good. Read the latest snapshot a few
        // times, then assume it is stale — a running core nobody can prove matches is
        // exactly what the flag is for. An older snapshot is never used: each attempt
        // re-reads rather than reusing one taken before the lock.
        for attempt in 0..SETTLE_READ_ATTEMPTS {
            if let Some(state) = crate::state::read_app_state(&*self.platform).await {
                self.refresh_pending_restart(&state).await;
                return;
            }
            if attempt + 1 < SETTLE_READ_ATTEMPTS {
                tokio::time::sleep(SETTLE_READ_BACKOFF).await;
            }
        }
        if self.set_pending_restart(true) {
            ks_warn!(
                Area::Lifecycle,
                "saved state is unreadable; a restart is pending"
            );
            self.emit_status().await;
        }
    }

    /// After a settings mutation, decide what it means for the running data path:
    /// nothing (stopped, or the mutated state doesn't build), a live OS-proxy
    /// re-point (mode moved within the non-tun family, identical build), or a
    /// flip of `pending_restart`. Emits a status frame when the flag changes so
    /// clients react immediately instead of waiting for the next push tick.
    pub(super) async fn refresh_pending_restart(&self, state: &AppState) {
        // Clone the baseline out so no std lock is held across the build below.
        let Some(running) = self.running_config.lock().unwrap().clone() else {
            return;
        };
        let running_missing = !state
            .profiles
            .iter()
            .any(|p| p.meta().id == running.profile_id);
        let Some(active_id) = state.active_id.as_deref() else {
            if self.set_pending_restart(true) {
                self.emit_status().await;
            }
            return;
        };
        // A state that can't build (e.g. the active profile was just removed or
        // switched to an unbuildable fallback) still leaves the running core stale
        // when the running profile is gone or no longer active.
        let Ok(next_cfg) =
            commands::build_profile_config_from_state(&*self.platform, state, active_id)
        else {
            if (running_missing || active_id != running.profile_id)
                && self.set_pending_restart(true)
            {
                self.emit_status().await;
            }
            return;
        };
        let effect = mutation_effect(&running.config, &next_cfg);
        if effect != MutationEffect::SetPending(true) && running.profile_id != active_id {
            self.adopt_active_id(&running.profile_id, active_id);
        }
        match effect {
            MutationEffect::LiveModeSwitch(mode) => {
                let blocked = self.os_proxy_blocked.lock().await;
                if *blocked {
                    drop(blocked);
                    if !self.pending_restart.swap(true, Ordering::SeqCst) {
                        self.emit_status().await;
                    }
                    return;
                }
                self.platform.set_os_proxy(mode, &next_cfg.plan).await;
                drop(blocked);
                if let Some(running) = self.running_config.lock().unwrap().as_mut() {
                    running.config.plan.mode = mode;
                }
                // The live re-point applies what was outstanding too (an earlier save
                // left no active profile), so nothing is pending any more.
                if self.set_pending_restart(false) {
                    self.emit_status().await;
                }
            }
            MutationEffect::SetPending(pending) => {
                if self.set_pending_restart(pending) {
                    self.emit_status().await;
                }
            }
        }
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
            && running.profile_id == running_id
        {
            running.profile_id = active_id.to_owned();
        }
        self.reassign_verdict(running_id, active_id);
    }
}

#[async_trait::async_trait]
impl LifecycleControl for Service {
    async fn start(&self, profile_id: Option<String>) -> Result<(), String> {
        self.run_lifecycle(LifecycleCmd::Start(profile_id)).await
    }
    async fn stop(&self) -> Result<(), String> {
        self.run_lifecycle(LifecycleCmd::Stop).await
    }
    async fn restart(&self, profile_id: Option<String>) -> Result<(), String> {
        self.run_lifecycle(LifecycleCmd::Restart(profile_id)).await
    }
    async fn reload_app_filter(&self) -> Result<(), String> {
        self.run_lifecycle(LifecycleCmd::ReloadAppFilter).await
    }
    async fn running_profile_id(&self) -> Option<String> {
        Service::running_profile_id(self)
    }
    async fn note_assets_changed(&self) {
        if !self.assets_stale.swap(true, Ordering::SeqCst) {
            self.emit_status().await;
        }
    }
    async fn note_state_saved(&self, _state: &AppState) {
        *self.status_projection.lock().unwrap() = None;
        self.settle_pending_restart().await;
    }
    async fn reconcile_saved_state(&self) {
        *self.status_projection.lock().unwrap() = None;
        self.settle_pending_restart().await;
    }
}
