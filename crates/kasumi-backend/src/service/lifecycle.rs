//! The lifecycle switch (start/stop/restart + OS-proxy alignment) and the
//! running-config baseline behind `pending_restart`.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use kasumi_core::contract::GroupRuntime;
use kasumi_core::core_config::{CoreConfig, MutationEffect, mutation_effect};
use kasumi_core::enums::CoreEngine;
use kasumi_core::proxy_group::{ActiveTarget, ProxyGroupMode};
use kasumi_core::state::AppState;

use crate::commands::{self, CommandError, Response};
use crate::group_control::{
    ControlSession, GroupControl, GroupControlError, reported_member_health,
};
use crate::lifecycle::{
    LaunchMeta, remove_launch_meta_sync, resolve_and_write_config, write_launch_meta,
};
use crate::platform::StopDataPath;
use crate::updater::LifecycleControl;

use kasumi_log::{Area, ks_error, ks_info, ks_warn};

use super::Service;

/// The lifecycle operations, run directly (no locking) by [`Service`]. Callers that
/// need serialization take the lock first.
#[derive(Debug, Clone)]
pub(super) enum LifecycleCmd {
    Start(Option<ActiveTarget>),
    Stop,
    Restart(Option<ActiveTarget>),
    ReloadAppFilter,
}

/// What a running data path was started from.
#[derive(Debug, Clone)]
pub(super) struct RunningPath {
    pub target: ActiveTarget,
    pub config: CoreConfig,
    pub control_session: Option<ControlSession>,
    pub generation: u64,
    pub selection_revision: u64,
    pub consecutive_control_failures: u32,
    pub group_runtimes: BTreeMap<String, GroupRuntime>,
}

impl RunningPath {
    #[allow(dead_code)]
    pub fn profile_id(&self) -> String {
        self.target.profile_id().unwrap_or_default().to_string()
    }
}

impl Service {
    /// Run a lifecycle command under the serializer inside a cancellation-shielded
    /// task, then emit the new status.
    pub(super) async fn serialized(&self, lc: LifecycleCmd) -> Result<Response, CommandError> {
        let ser = Arc::clone(&self.serialize).lock_owned().await;
        let this = self
            .self_ref
            .upgrade()
            .ok_or_else(|| CommandError("service unavailable".into()))?;
        let res = tokio::spawn(async move {
            let _ser = ser;
            this.lost_session_recoveries.store(0, Ordering::SeqCst);
            let out = this.run_lifecycle(lc).await;
            this.emit_status().await;
            out
        })
        .await
        .map_err(|_| CommandError("lifecycle task failed".into()))?;
        res.map(|()| Response::Ok).map_err(CommandError)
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
            LifecycleCmd::Start(target) | LifecycleCmd::Restart(target) => {
                self.platform
                    .stop_data_path(StopDataPath {
                        keep_service_state: true,
                    })
                    .await
                    .map_err(|e| e.to_string())?;
                // Nothing runs until the new start lands, so nothing can be stale:
                // an edit made just before (a profile switch) or during this start
                // must not raise "restart to apply" over the restart itself.
                self.note_data_path_stopped();

                match self.start_after_stop(verb, target).await {
                    Ok(()) => Ok(()),
                    Err(e) => {
                        let _ = self.platform.stop_data_path(StopDataPath::default()).await;
                        self.platform.clear_os_proxy().await;
                        self.note_data_path_stopped();
                        Err(e)
                    }
                }
            }
            LifecycleCmd::Stop => {
                self.platform
                    .stop_data_path(StopDataPath::default())
                    .await
                    .map_err(|e| e.to_string())?;
                // Only once the core is confirmed down: clear the OS proxy, drop the
                // running baseline, and clear the stale-assets flag.
                self.platform.clear_os_proxy().await;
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

    async fn start_after_stop(
        &self,
        verb: &str,
        target: Option<ActiveTarget>,
    ) -> Result<(), String> {
        let mut attempts = 0;
        let (launch, group_runtimes) = loop {
            attempts += 1;
            let mut resolved = resolve_and_write_config(&*self.platform, target.as_ref())
                .await
                .map_err(|e| e.0)?;

            if let Some(res) = resolved.port_reservation.as_mut() {
                res.release();
            }

            if let Err(e) = self.platform.start_data_path(&resolved.semantic.plan).await {
                if attempts < 3 && resolved.control_session.is_some() {
                    ks_warn!(
                        Area::Lifecycle,
                        "start data path attempt {attempts} failed: {e}; retrying port allocation"
                    );
                    continue;
                }
                ks_error!(Area::Lifecycle, "{verb} failed: {e}");
                return Err(e.to_string());
            }

            ks_info!(
                Area::Lifecycle,
                "{verb}: target={:?} mode={:?} engine={:?}",
                resolved.target,
                resolved.semantic.plan.mode,
                resolved.semantic.plan.engine,
            );

            let mut group_runtimes = BTreeMap::new();
            if let Some(session) = &resolved.control_session {
                let client = session.client();
                if let Err(e) = client.wait_ready(std::time::Duration::from_secs(5)).await {
                    let retryable_port_conflict = attempts < 3
                        && matches!(
                            e,
                            GroupControlError::InvalidResponse(_)
                                | GroupControlError::Http(_, _)
                                | GroupControlError::Grpc(_)
                        );
                    if retryable_port_conflict {
                        ks_warn!(
                            Area::Lifecycle,
                            "control API readiness attempt {attempts} hit unexpected listener ({e}); retrying port allocation"
                        );
                        let _ = self.platform.stop_data_path(StopDataPath::default()).await;
                        continue;
                    }
                    ks_error!(Area::Lifecycle, "startup control API readiness failed: {e}");
                    return Err(format!("control API readiness failed: {e}"));
                }

                let needs_health = session.engine == CoreEngine::SingBox
                    || session
                        .groups
                        .values()
                        .any(|g| g.mode == ProxyGroupMode::AutoLatency);
                let health = if needs_health {
                    Some(client.read_health().await)
                } else {
                    None
                };

                for (gid, group) in &session.groups {
                    let members = reported_member_health(
                        group,
                        health.as_ref().and_then(|h| h.as_ref().ok()),
                    );
                    match group.mode {
                        ProxyGroupMode::Manual => {
                            let initial = group.initial_member().ok_or_else(|| {
                                if group.selected_member_key.is_some() {
                                    format!("manual group {gid} desired member is not materialized")
                                } else {
                                    format!("manual group {gid} has no members")
                                }
                            })?;
                            let verified_key = client
                                .apply_and_verify_manual(group, initial)
                                .await
                                .map_err(|e| {
                                    ks_error!(
                                        Area::Lifecycle,
                                        "startup verification failed for manual group {gid}: {e}"
                                    );
                                    format!(
                                        "group {gid} startup selection verification failed: {e}"
                                    )
                                })?;
                            if let Some(desired) = &group.selected_member_key
                                && &verified_key != desired
                            {
                                return Err(format!(
                                    "group {gid} startup selection verification failed: desired member mismatch"
                                ));
                            }
                            group_runtimes.insert(
                                gid.clone(),
                                GroupRuntime {
                                    group_id: gid.clone(),
                                    desired_member_key: group
                                        .selected_member_key
                                        .clone()
                                        .or_else(|| Some(initial.key.clone())),
                                    effective_member_key: Some(verified_key),
                                    members,
                                    error: None,
                                    stale: false,
                                },
                            );
                        }
                        ProxyGroupMode::AutoLatency => {
                            let health_res = health
                                .as_ref()
                                .expect("auto-latency group always reads health");
                            let observed = client.observe_effective_member(group, health_res).await;
                            let (effective, error, stale) = match (observed, health_res) {
                                (Ok(key), Ok(_)) => (Some(key), None, false),
                                (Ok(key), Err(he)) => (Some(key), Some(he.to_string()), true),
                                (Err(e), _) => (None, Some(e.to_string()), true),
                            };
                            group_runtimes.insert(
                                gid.clone(),
                                GroupRuntime {
                                    group_id: gid.clone(),
                                    desired_member_key: None,
                                    effective_member_key: effective,
                                    members,
                                    error,
                                    stale,
                                },
                            );
                        }
                    }
                }
            }

            break (resolved, group_runtimes);
        };

        // With the data-path up and Manual selections verified, align the OS proxy
        // with the mode (set for system/pac, cleared otherwise — covers mode switches).
        self.platform
            .set_os_proxy(launch.semantic.plan.mode, &launch.semantic.plan)
            .await;

        write_launch_meta(
            self.platform.paths(),
            &LaunchMeta {
                target: launch.target.clone(),
                engine: launch.semantic.engine(),
                has_groups: !launch.semantic.groups.is_empty(),
            },
        )
        .await;

        self.note_data_path_started(
            launch.target,
            launch.semantic,
            launch.control_session,
            group_runtimes,
        );
        self.settle_pending_restart().await;
        ks_info!(Area::Lifecycle, "{verb} complete");
        Ok(())
    }

    async fn data_path_up(&self) -> bool {
        self.platform
            .service_state()
            .await
            .is_ok_and(|s| s.engine.is_some())
    }

    /// Record a successful data-path start: the given build and target
    /// become the baseline mutations are diffed against, and nothing is pending
    /// anymore.
    fn note_data_path_started(
        &self,
        target: ActiveTarget,
        config: CoreConfig,
        control_session: Option<ControlSession>,
        group_runtimes: BTreeMap<String, GroupRuntime>,
    ) {
        let mut running = self.running_config.lock().unwrap();
        let generation = self.data_path_generation.fetch_add(1, Ordering::SeqCst) + 1;
        *running = Some(RunningPath {
            target,
            config,
            control_session,
            generation,
            selection_revision: 0,
            consecutive_control_failures: 0,
            group_runtimes,
        });
        self.auto_started.store(true, Ordering::SeqCst);
        self.pending_restart.store(false, Ordering::SeqCst);
        self.assets_stale.store(false, Ordering::SeqCst);
    }

    /// Drop the running-config baseline: with nothing running there is nothing
    /// that could be stale, so the pending flag clears too.
    pub(super) fn note_data_path_stopped(&self) {
        let mut running = self.running_config.lock().unwrap();
        *running = None;
        remove_launch_meta_sync(self.platform.paths());
        // The old core's verdict (and its latency) says nothing about the next one.
        self.reset_connectivity();
        self.pending_restart.store(false, Ordering::SeqCst);
    }

    /// Re-diff the fresh baseline against the saved state. The start built its
    /// config from the state it read up front; an edit that landed after that read
    /// (while the baseline was empty, so it flagged nothing) is still unapplied.
    /// Uses `try_lock` so callers that already hold `state_write` across a
    /// lifecycle restart (e.g. subscription apply) never deadlock.
    async fn settle_pending_restart(&self) {
        // If the writer is currently held (e.g. by a subscription apply that
        // holds it across a restart), defer the recompute until it releases
        // instead of silently dropping the baseline diff.
        let guard = match self.state_write.try_lock() {
            Ok(g) => g,
            Err(_) => {
                let this = match self.self_ref.upgrade() {
                    Some(s) => s,
                    None => return,
                };
                tokio::spawn(async move {
                    let _g = this.state_write.lock().await;
                    if let Some(state) = crate::state::read_app_state(&*this.platform).await {
                        this.refresh_pending_restart(&state).await;
                    }
                });
                return;
            }
        };
        drop(guard);
        if let Some(state) = crate::state::read_app_state(&*self.platform).await {
            self.refresh_pending_restart(&state).await;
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
        let captured_gen = running.generation;
        let Some(target) = state.active_target.as_ref() else {
            return;
        };
        // A state that can't build (e.g. the active profile was just removed) says
        // nothing about the running path — leave the flag as it is.
        let Ok(next_cfg) = commands::build_config_for_target(&*self.platform, target).await else {
            return;
        };
        if self
            .running_config
            .lock()
            .unwrap()
            .as_ref()
            .is_none_or(|r| r.generation != captured_gen)
        {
            return;
        }
        let effect = mutation_effect(&running.config, &next_cfg);
        if effect != MutationEffect::SetPending(true) && &running.target != target {
            self.adopt_active_target(captured_gen, &running.target, target);
        }
        match effect {
            MutationEffect::LiveModeSwitch(mode) => {
                if self
                    .running_config
                    .lock()
                    .unwrap()
                    .as_ref()
                    .is_none_or(|r| r.generation != captured_gen)
                {
                    return;
                }
                self.platform.set_os_proxy(mode, &next_cfg.plan).await;
                if let Some(running) = self
                    .running_config
                    .lock()
                    .unwrap()
                    .as_mut()
                    .filter(|r| r.generation == captured_gen)
                {
                    running.config.plan.mode = mode;
                }
            }
            MutationEffect::SetPending(pending) => {
                let changed = {
                    let guard = self.running_config.lock().unwrap();
                    if guard.as_ref().is_some_and(|r| r.generation == captured_gen) {
                        self.pending_restart.swap(pending, Ordering::SeqCst) != pending
                    } else {
                        false
                    }
                };
                if changed {
                    self.emit_status().await;
                }
            }
        }
    }

    /// The saved active target builds exactly what runs, under another identity: a
    /// subscription refresh that re-created the profile, or a switch to a
    /// duplicate. The running core is that target now, and so is its verdict;
    /// otherwise the status would wait for a restart that nothing asks for.
    fn adopt_active_target(
        &self,
        generation: u64,
        running_target: &ActiveTarget,
        target: &ActiveTarget,
    ) {
        let adopted = {
            let mut guard = self.running_config.lock().unwrap();
            if let Some(running) = guard
                .as_mut()
                .filter(|r| r.generation == generation && &r.target == running_target)
            {
                running.target = target.clone();
                true
            } else {
                false
            }
        };
        if adopted
            && let (Some(from), Some(to)) = (running_target.profile_id(), target.profile_id())
        {
            self.reassign_verdict(generation, from, to);
        }
    }
}

#[async_trait::async_trait]
impl LifecycleControl for Service {
    async fn start(&self, profile_id: Option<String>) -> Result<(), String> {
        let this = self
            .self_ref
            .upgrade()
            .ok_or_else(|| "service unavailable".to_string())?;
        let lc = LifecycleCmd::Start(profile_id.map(ActiveTarget::profile));
        tokio::spawn(async move {
            let r = this.run_lifecycle(lc).await;
            this.emit_status().await;
            r
        })
        .await
        .map_err(|_| "lifecycle task failed".to_string())?
    }
    async fn stop(&self) -> Result<(), String> {
        let this = self
            .self_ref
            .upgrade()
            .ok_or_else(|| "service unavailable".to_string())?;
        tokio::spawn(async move {
            let r = this.run_lifecycle(LifecycleCmd::Stop).await;
            this.emit_status().await;
            r
        })
        .await
        .map_err(|_| "lifecycle task failed".to_string())?
    }
    async fn restart(&self, profile_id: Option<String>) -> Result<(), String> {
        let this = self
            .self_ref
            .upgrade()
            .ok_or_else(|| "service unavailable".to_string())?;
        let lc = LifecycleCmd::Restart(profile_id.map(ActiveTarget::profile));
        tokio::spawn(async move {
            let r = this.run_lifecycle(lc).await;
            this.emit_status().await;
            r
        })
        .await
        .map_err(|_| "lifecycle task failed".to_string())?
    }
    async fn reload_app_filter(&self) -> Result<(), String> {
        self.run_lifecycle(LifecycleCmd::ReloadAppFilter).await
    }
    async fn note_assets_changed(&self) {
        if !self.assets_stale.swap(true, Ordering::SeqCst) {
            self.emit_status().await;
        }
    }
    async fn note_state_saved(&self, state: &AppState) {
        self.refresh_pending_restart(state).await;
    }
}
