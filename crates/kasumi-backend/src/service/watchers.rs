//! The background loops: boot auto-start, network/resume re-pin, watchdog,
//! sub-updater and the 1 Hz status push.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use kasumi_core::contract::{
    AssetsUpdatedEvent, PushFrame, RunState, ServiceState, SubAppliedEvent,
};
use kasumi_core::enums::CoreEngine;
use kasumi_core::proxy_group::{ActiveTarget, ProxyGroupMode};

use kasumi_log::{Area, ks_warn};

use crate::group_control::{GroupControl, reported_member_health};
use crate::lifecycle::{launch_doc_has_groups, read_launch_meta};
use crate::platform::StopDataPath;
use crate::{asset_update, sub_update, updater};

use super::Service;
use super::lifecycle::LifecycleCmd;
use super::status::Connectivity;

const MAX_LOST_SESSION_RECOVERIES: u32 = 3;
const CONTROL_FAILURE_RECOVERY_THRESHOLD: u32 = 3;
const GROUP_POLL_CONCURRENCY: usize = 8;
const GROUP_POLL_BUDGET: Duration = Duration::from_secs(5);

const WATCHDOG_INTERVAL: Duration = Duration::from_secs(5);
/// How often a healthy connection is re-checked over the network. The local
/// process check stays on the 5 s watchdog tick; this one sends a request through
/// the proxy, so it runs rarely — a fixed few-second rhythm of tiny requests to the
/// server is a traffic pattern of its own and keeps a phone's radio awake.
const PROBE_INTERVAL: Duration = Duration::from_secs(60);

/// The watchdog's claim on `probe_slot` for one data path, released when the probe
/// task ends: on success, error or unwind. Without it a panicking probe would hold the
/// slot and silently stop the background connectivity checks for good. Release only
/// clears the slot while it still names this data path, so a probe of a replaced data
/// path can't free the slot the new one's probe holds.
pub(super) struct ProbeSlot {
    service: Arc<Service>,
    tag: u64,
}

impl Drop for ProbeSlot {
    fn drop(&mut self) {
        let _ = self.service.probe_slot.compare_exchange(
            self.tag,
            0,
            Ordering::SeqCst,
            Ordering::SeqCst,
        );
    }
}

const STATUS_INTERVAL: Duration = Duration::from_secs(1);
/// How often the log files are trimmed to `settings.log_rotate_max_kb`. A phone can
/// run for days between app launches, and nothing else bounds a log that only this
/// process writes.
const TRIM_INTERVAL: Duration = Duration::from_secs(300);

/// Whether a recorded state means a data-path was brought up (or is coming up) and
/// not yet stopped; `Stopped` and `Failed` leave nothing running to reap.
fn recorded_running(state: RunState) -> bool {
    matches!(
        state,
        RunState::Connecting | RunState::Connected | RunState::NoInternet
    )
}

impl Service {
    /// Claim the watchdog's probe slot for the current data path, or `None` while a
    /// probe of this same data path is still running. A probe left over from a
    /// replaced data path does not count: its answer will be dropped anyway, and the
    /// new one should not sit unprobed until that probe's timeout runs out.
    pub(super) fn claim_probe_slot(self: &Arc<Self>) -> Option<ProbeSlot> {
        let tag = self.data_path_generation.load(Ordering::SeqCst) + 1;
        if self.probe_slot.swap(tag, Ordering::SeqCst) == tag {
            return None;
        }
        Some(ProbeSlot {
            service: Arc::clone(self),
            tag,
        })
    }

    /// Start the active profile once on boot, if `autoStart` allows. Caller holds
    /// the lifecycle lock. Failed starts leave `auto_started` unset so a later
    /// network change can retry.
    pub(super) async fn maybe_auto_start(&self) {
        if self.auto_started.load(Ordering::SeqCst) {
            return;
        }
        let Some(state) = crate::state::read_state_shell(&self.platform.paths().app_state).await
        else {
            return;
        };
        if state.active_target.is_none() || !state.settings.auto_start {
            self.auto_started.store(true, Ordering::SeqCst);
            return;
        }
        if self.data_path_up_or_coming().await {
            self.auto_started.store(true, Ordering::SeqCst);
            return;
        }
        // A boot-time start that fails is invisible otherwise: nothing else runs at
        // this point, and the UI only ever sees "stopped".
        match self.run_lifecycle(LifecycleCmd::Start(None)).await {
            Ok(()) => {
                self.auto_started.store(true, Ordering::SeqCst);
            }
            Err(e) => {
                ks_warn!(Area::Service, "auto-start failed: {e}");
            }
        }
    }

    /// Restart the data-path if it's up or coming up — re-pinning routing and rebuilding
    /// the core after the network or system changed under it. Returns whether it ran, so
    /// a caller can fall back to the boot auto-start. Takes the lifecycle lock itself.
    async fn restart_if_up(&self) -> bool {
        let _g = self.serialize.lock().await;
        self.restart_if_up_locked().await
    }

    /// [`Self::restart_if_up`] for a caller that holds the lifecycle lock.
    async fn restart_if_up_locked(&self) -> bool {
        let coming_up = self.data_path_up_or_coming().await;
        if coming_up && let Err(e) = self.run_lifecycle(LifecycleCmd::Restart(None)).await {
            ks_warn!(Area::Service, "restart after a change failed: {e}");
        }
        coming_up
    }

    /// Whether the data-path is up or coming up.
    async fn data_path_up_or_coming(&self) -> bool {
        self.platform
            .service_state()
            .await
            .ok()
            .is_some_and(|s| s.engine.is_some() || s.state == RunState::Connecting)
    }

    pub(super) fn spawn_network_watch(self: &Arc<Self>) {
        let Some(mut rx) = self.platform.watch_network_change() else {
            return;
        };
        let this = Arc::clone(self);
        tokio::spawn(async move {
            while rx.recv().await.is_some() {
                // Rebuild a running data-path where the platform needs it; otherwise
                // a new network is the moment to try the boot auto-start. Decided
                // under the lifecycle lock: a start in flight changes the plan.
                let _g = this.serialize.lock().await;
                let plan = this
                    .running_config
                    .lock()
                    .unwrap()
                    .as_ref()
                    .map(|r| r.config.plan.clone());
                let handled = if this.platform.uplink_change_restarts(plan.as_ref()) {
                    this.restart_if_up_locked().await
                } else {
                    this.data_path_up_or_coming().await
                };
                if !handled {
                    this.maybe_auto_start().await;
                }
                drop(_g);
                this.emit_status().await;
            }
        });
    }

    /// Restart the data-path each time the machine wakes from suspend/hibernate: a core
    /// left running across a sleep can hold stale routing/DNS state, and the uplink
    /// watcher doesn't fire when the default route survives the sleep. Driven by the
    /// platform's resume signal (logind `PrepareForSleep(false)` on Linux, a power
    /// notification on Windows); `None` where the platform has no such signal.
    pub(super) fn spawn_resume_watch(self: &Arc<Self>) {
        let Some(mut rx) = self.platform.watch_system_resume() else {
            return;
        };
        let this = Arc::clone(self);
        tokio::spawn(async move {
            while rx.recv().await.is_some() {
                if this.restart_if_up().await {
                    this.emit_status().await;
                }
            }
        });
    }

    /// Tear down a data-path whose processes died, so the UI doesn't show a zombie
    /// "connected" and the tun, routing rules and firewall don't black-hole the
    /// device's traffic. Returns whether it did, from the watchdog's `state` sample.
    ///
    /// Two shapes of dead. A core still running with a vanished tun helper is caught
    /// by [`Platform::data_path_healthy`]. A vanished core reads as `engine: None`,
    /// the same as a data-path nobody started, so it is told apart by the recorded
    /// state still claiming to run.
    ///
    /// Either verdict is confirmed again under the lifecycle lock before anything is
    /// stopped. A start in flight records `Connecting` before it spawns the core, and
    /// a restart replaces the data path while holding the lock, so whatever the
    /// watchdog saw before waiting for it may be gone: a data path that came up
    /// meanwhile is healthy and left alone.
    pub(super) async fn reap_dead_data_path(&self, state: &ServiceState) -> bool {
        if !Self::claims_a_data_path(state)
            || self.platform.data_path_healthy().await != Some(false)
        {
            return false;
        }
        let g = self.serialize.lock().await;
        let still_dead = self
            .platform
            .service_state()
            .await
            .is_ok_and(|s| Self::claims_a_data_path(&s))
            && self.platform.data_path_healthy().await == Some(false);
        if !still_dead {
            return false;
        }
        self.tear_down_dead_data_path(g).await;
        true
    }

    /// Whether a data path is running or recorded as running: a live core, or a
    /// record that still claims one after the core vanished.
    fn claims_a_data_path(state: &ServiceState) -> bool {
        state.engine.is_some() || recorded_running(state.state)
    }

    /// Tears down under the lifecycle lock `guard`, then releases it before the status
    /// push: building a status can probe the network.
    async fn tear_down_dead_data_path(&self, guard: tokio::sync::MutexGuard<'_, ()>) {
        // Teardown that fails leaves the zombie the watchdog is here to clear, and
        // nothing else would say so.
        if let Err(e) = self.platform.stop_data_path(StopDataPath::default()).await {
            ks_warn!(
                Area::Lifecycle,
                "could not tear the dead data path down: {e}"
            );
        }
        self.note_data_path_stopped();
        drop(guard);
        self.emit_status().await;
    }

    pub(super) fn spawn_watchdog(self: &Arc<Self>) {
        let this = Arc::clone(self);
        tokio::spawn(async move {
            let mut last_probe = None;
            let mut last_offload_bypass = false;
            let mut last_running_generation = None;
            loop {
                tokio::time::sleep(WATCHDOG_INTERVAL).await;
                if !this
                    .watchdog_tick(&mut last_offload_bypass, &mut last_running_generation)
                    .await
                {
                    continue;
                }
                // Process is up: probe end-to-end connectivity (outside the lifecycle
                // lock — it can take seconds) and re-emit only when the verdict changes.
                // Probe at once for a fresh core, every tick while it can't reach the
                // internet (so recovery shows quickly), and every PROBE_INTERVAL once
                // it can. Nothing is sent when the user turned the check off.
                let check = crate::state::read_state_shell(&this.platform.paths().app_state)
                    .await
                    .is_none_or(|s| s.settings.connectivity_check);
                if !check {
                    continue;
                }
                let due = match this.connectivity() {
                    Connectivity::Unknown | Connectivity::Unreachable(_) => true,
                    Connectivity::Reachable { .. } => {
                        last_probe.is_none_or(|t: Instant| t.elapsed() >= PROBE_INTERVAL)
                    }
                };
                if !due {
                    continue;
                }
                last_probe = Some(Instant::now());
                // Probe on its own task, not inline: it can take as long as the user's
                // connectivity timeout, and the watchdog has to keep checking the data
                // path meanwhile — a dead core must be torn down within a tick, not
                // after a stalled probe. One probe per data path; a verdict that the
                // data path changed under is dropped by `probe_and_store` itself.
                let Some(slot) = this.claim_probe_slot() else {
                    continue;
                };
                let probe = Arc::clone(&this);
                tokio::spawn(async move {
                    let _slot = slot;
                    if probe.probe_and_store().await.1 {
                        probe.emit_status().await;
                    }
                });
            }
        });
    }

    /// One watchdog sample: reconcile the running-path record with the platform's
    /// process truth and re-acquire control of a surviving group-bearing core.
    /// A probe that fails is not evidence of anything — the data path keeps running
    /// untouched and is re-checked on the next tick. Returns whether the data path is
    /// up and unchanged, so the caller decides about the connectivity probe.
    pub(super) async fn watchdog_tick(
        &self,
        last_offload_bypass: &mut bool,
        last_running_generation: &mut Option<u64>,
    ) -> bool {
        let generation = self.data_path_generation.load(Ordering::SeqCst);
        let Ok(state) = self.platform.service_state().await else {
            return false;
        };
        if state.tether_offload_bypass != *last_offload_bypass {
            *last_offload_bypass = state.tether_offload_bypass;
            self.emit_status().await;
        }
        if self.reap_dead_data_path(&state).await {
            *last_running_generation = None;
            return false;
        }
        if !Self::claims_a_data_path(&state) {
            let had_running_path = self.running_config.lock().unwrap().is_some()
                || *last_running_generation == Some(generation);
            if had_running_path {
                let guard = self.serialize.lock().await;
                if self.data_path_generation.load(Ordering::SeqCst) == generation
                    && self
                        .platform
                        .service_state()
                        .await
                        .is_ok_and(|s| !Self::claims_a_data_path(&s))
                {
                    self.note_data_path_stopped();
                    *last_running_generation = None;
                    drop(guard);
                    self.emit_status().await;
                }
            }
            return false;
        }
        if state.engine.is_none() {
            return false;
        }
        *last_running_generation = Some(generation);
        !self.recover_lost_group_session(&state, generation).await
    }

    /// Inspect whether the running core routes through a materialized group without
    /// a live control session, returning the target to restart into (`Some(None)`
    /// falls back to the saved target when no launch metadata exists).
    async fn inspect_lost_group_session(
        &self,
        state: &ServiceState,
    ) -> Option<Option<ActiveTarget>> {
        let engine = state.engine?;
        if let Some(running) = self.running_config.lock().unwrap().as_ref() {
            return (running.control_session.is_none() && !running.config.groups.is_empty())
                .then(|| Some(running.target.clone()));
        }
        let paths = self.platform.paths();
        let launch_meta = read_launch_meta(paths).await;
        let doc_has_groups = launch_doc_has_groups(paths, engine).await;
        match doc_has_groups {
            Some(false) => None,
            Some(true) => {
                let target = launch_meta.filter(|m| m.engine == engine).map(|m| m.target);
                Some(target)
            }
            None => {
                if let Some(meta) = launch_meta.filter(|m| m.engine == engine) {
                    return meta.has_groups.then_some(Some(meta.target));
                }
                let target = crate::state::read_state_shell(&paths.app_state)
                    .await
                    .and_then(|s| s.active_target)?;
                crate::commands::build_config_for_target(&*self.platform, &target)
                    .await
                    .ok()
                    .filter(|config| !config.groups.is_empty())
                    .map(|_| None)
            }
        }
    }

    /// Whether the running core routes through a materialized group but has no live
    /// control session.
    #[cfg(test)]
    pub(super) async fn needs_group_session(&self, state: &ServiceState) -> bool {
        self.inspect_lost_group_session(state).await.is_some()
    }

    /// Restart a surviving group-bearing core to re-acquire its control session.
    /// Re-checked under the lifecycle lock and bounded by `MAX_LOST_SESSION_RECOVERIES`.
    pub(super) async fn recover_lost_group_session(
        &self,
        state: &ServiceState,
        generation: u64,
    ) -> bool {
        if self.lost_session_recoveries.load(Ordering::SeqCst) >= MAX_LOST_SESSION_RECOVERIES {
            return false;
        }
        if self.inspect_lost_group_session(state).await.is_none() {
            return false;
        }
        let guard = self.serialize.lock().await;
        if self.data_path_generation.load(Ordering::SeqCst) != generation {
            return false;
        }
        if self.lost_session_recoveries.load(Ordering::SeqCst) >= MAX_LOST_SESSION_RECOVERIES {
            return false;
        }
        let Ok(current_state) = self.platform.service_state().await else {
            return false;
        };
        let Some(recovery_target) = self.inspect_lost_group_session(&current_state).await else {
            return false;
        };
        let restart_target = match recovery_target {
            Some(t) => {
                let exists = crate::state::read_app_state(&*self.platform)
                    .await
                    .is_some_and(|s| match &t {
                        ActiveTarget::Profile { id } => {
                            s.profiles.iter().any(|p| p.meta().id == *id)
                        }
                        ActiveTarget::ProxyGroup { id } => {
                            s.proxy_groups.iter().any(|g| g.id == *id)
                        }
                    });
                exists.then_some(t)
            }
            None => None,
        };
        self.lost_session_recoveries.fetch_add(1, Ordering::SeqCst);
        ks_warn!(
            Area::Lifecycle,
            "surviving group-bearing core found without live control session; restarting deliberately"
        );
        let result = self
            .run_lifecycle(LifecycleCmd::Restart(restart_target))
            .await;
        drop(guard);
        if let Err(e) = result {
            ks_warn!(
                Area::Lifecycle,
                "restart after losing group control failed: {e}"
            );
        }
        self.emit_status().await;
        true
    }

    /// One group-watcher poll tick: reads health (when needed), polls the root
    /// group first and remaining groups with bounded concurrency and a fixed
    /// budget, propagates health failures while preserving verified effective
    /// members, and triggers bounded lost-session recovery if the control API
    /// becomes persistently unreachable.
    pub(super) async fn group_watcher_tick(&self) {
        let poll_target = {
            let r_lock = self.running_config.lock().unwrap();
            r_lock.as_ref().and_then(|r| {
                let session = r.control_session.as_ref()?;
                if session.groups.is_empty() {
                    None
                } else {
                    let needs_health = session.engine == CoreEngine::SingBox
                        || session
                            .groups
                            .values()
                            .any(|g| g.mode == ProxyGroupMode::AutoLatency);
                    Some((session.clone(), r.generation, needs_health))
                }
            })
        };

        let Some((session, generation, needs_health)) = poll_target else {
            return;
        };

        let client = session.client();
        let health = if needs_health {
            Some(client.read_health().await)
        } else {
            None
        };

        // Groups are re-read under the lock: a selection that finished while
        // the health read ran may have advanced the observed member, and the
        // answer below is merged back against the same runtime.
        let groups = {
            let r_lock = self.running_config.lock().unwrap();
            match r_lock.as_ref() {
                Some(r) if r.generation == generation => r
                    .control_session
                    .as_ref()
                    .map(|s| (s.groups.clone(), r.selection_revision)),
                _ => None,
            }
        };
        let Some((groups, observed_revision)) = groups else {
            return;
        };

        let health_ok_ref = health.as_ref().and_then(|h| h.as_ref().ok());
        let health_for_observe = match &health {
            Some(res) => res.clone(),
            None => Ok(std::collections::HashMap::new()),
        };

        let mut observed = BTreeMap::new();
        let poll_start = Instant::now();

        // Prioritize the root group so secondary groups never cause head-of-line
        // latency on root-member invalidation.
        if let Some((root_gid, root_group)) = groups.iter().find(|(_, g)| g.is_root) {
            let result = client
                .observe_effective_member(root_group, &health_for_observe)
                .await;
            observed.insert(
                root_gid.clone(),
                (result, reported_member_health(root_group, health_ok_ref)),
            );
        }

        let remaining_budget = GROUP_POLL_BUDGET.saturating_sub(poll_start.elapsed());
        let mut secondary: Vec<_> = groups
            .iter()
            .filter(|(_, g)| !g.is_root)
            .map(|(gid, g)| (gid.clone(), g.clone()))
            .collect();
        secondary.sort_by_key(|(_, group)| std::cmp::Reverse(group.members.len()));

        if !secondary.is_empty() && !remaining_budget.is_zero() {
            let sem = Arc::new(tokio::sync::Semaphore::new(GROUP_POLL_CONCURRENCY));
            let mut join_set = tokio::task::JoinSet::new();
            for (gid, group) in secondary {
                let sem = Arc::clone(&sem);
                let client = session.client();
                let health_clone = health_for_observe.clone();
                join_set.spawn(async move {
                    let _permit = sem.acquire_owned().await.ok();
                    let result = client.observe_effective_member(&group, &health_clone).await;
                    (gid, group, result)
                });
            }

            let _ = tokio::time::timeout(remaining_budget, async {
                while let Some(joined) = join_set.join_next().await {
                    if let Ok((gid, group, result)) = joined {
                        observed
                            .insert(gid, (result, reported_member_health(&group, health_ok_ref)));
                    }
                }
            })
            .await;
            join_set.abort_all();
        }

        let health_unreachable = health
            .as_ref()
            .is_some_and(|h| h.as_ref().is_err_and(|e| e.is_unreachable()));
        let all_groups_unreachable = !observed.is_empty()
            && observed
                .values()
                .all(|(res, _)| res.as_ref().is_err_and(|e| e.is_unreachable()));
        let control_unreachable = (all_groups_unreachable
            && (health.is_none() || health_unreachable))
            || (observed.is_empty() && health_unreachable);

        let mut root_changed = false;
        let mut status_changed = false;
        let mut trigger_recovery = false;

        {
            let mut r_lock = self.running_config.lock().unwrap();
            let Some(r) = r_lock.as_mut() else {
                return;
            };
            if r.generation != generation {
                return;
            }
            // A selection that landed while this poll was running already
            // wrote the newer runtime; this poll's answers describe the core
            // before it, so the next tick reconciles instead of regressing.
            if r.selection_revision != observed_revision {
                return;
            }

            if control_unreachable {
                r.consecutive_control_failures = r.consecutive_control_failures.saturating_add(1);
            } else if observed.values().any(|(res, _)| res.is_ok()) {
                r.consecutive_control_failures = 0;
                if health.as_ref().is_none_or(|h| h.is_ok()) {
                    self.lost_session_recoveries.store(0, Ordering::SeqCst);
                }
            }

            for (gid, (result, members)) in observed {
                let group_meta = groups.get(&gid);
                let is_root = group_meta.is_some_and(|g| g.is_root);
                let is_auto = group_meta.is_some_and(|g| g.mode == ProxyGroupMode::AutoLatency);
                let health_err = if is_auto {
                    health.as_ref().and_then(|h| h.as_ref().err())
                } else {
                    None
                };
                let Some(existing) = r.group_runtimes.get_mut(&gid) else {
                    continue;
                };
                let before = existing.clone();

                let selection_unmaterialized = existing.error.is_some()
                    && existing.desired_member_key.as_ref().is_some_and(|key| {
                        group_meta.is_some_and(|group| {
                            !group.members.iter().any(|member| member.key == *key)
                        })
                    });
                match result.as_ref() {
                    Ok(effective) => {
                        existing.effective_member_key = Some(effective.clone());
                        if !selection_unmaterialized {
                            if let Some(he) = health_err {
                                let reason = he.to_string();
                                if existing.error.as_deref() != Some(reason.as_str()) {
                                    existing.error = Some(reason);
                                }
                                existing.stale = true;
                            } else {
                                existing.error = None;
                                existing.stale = false;
                            }
                        }
                    }
                    // The core could not be asked: the last verified member
                    // stays for display, marked stale rather than fresh.
                    Err(e) => {
                        if !selection_unmaterialized {
                            let reason = e.to_string();
                            if existing.error.as_deref() != Some(reason.as_str()) {
                                existing.error = Some(reason);
                            }
                            existing.stale = true;
                        }
                    }
                }
                existing.members = members;

                if is_root
                    && existing.effective_member_key != before.effective_member_key
                    && (before.effective_member_key.is_some()
                        || existing.effective_member_key.is_none())
                {
                    root_changed = true;
                }
                if *existing != before {
                    status_changed = true;
                }
            }

            if r.consecutive_control_failures >= CONTROL_FAILURE_RECOVERY_THRESHOLD {
                r.control_session = None;
                trigger_recovery = true;
            }
        }

        if root_changed {
            self.invalidate_root_connectivity();
        }

        if status_changed {
            self.emit_status().await;
        }

        if trigger_recovery && let Ok(svc_state) = self.platform.service_state().await {
            self.recover_lost_group_session(&svc_state, generation)
                .await;
        }
    }

    /// Background watcher task for materialized proxy groups:
    /// polls status/health without overlapping queries and generation-guards every async return.
    pub(super) fn spawn_group_watcher(self: &Arc<Self>) {
        let this = Arc::clone(self);
        tokio::spawn(async move {
            const GROUP_POLL_INTERVAL: Duration = Duration::from_secs(3);
            loop {
                tokio::time::sleep(GROUP_POLL_INTERVAL).await;
                this.group_watcher_tick().await;
            }
        });
    }

    pub(super) fn spawn_sub_updater(self: &Arc<Self>) {
        let this = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(updater::TICK).await;
                let events = this.events.clone();
                let on_applied = move |info: SubAppliedEvent| {
                    let _ = events.send(PushFrame::SubApplied { value: info });
                };
                let mut attempts = this.sub_attempts.lock().await;
                sub_update::tick(
                    &*this.platform,
                    this.as_ref(),
                    &this.serialize,
                    &this.state_write,
                    &this.sub_cookies,
                    &mut attempts,
                    &on_applied,
                )
                .await;
            }
        });
    }

    /// Re-fetch the geo assets on the shared updater cadence. Runs on its own task
    /// (and its own backoff map) so a slow multi-megabyte download never delays the
    /// subscription pass; both take the lifecycle lock only to write or restart.
    pub(super) fn spawn_asset_updater(self: &Arc<Self>) {
        let this = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(updater::TICK).await;
                let events = this.events.clone();
                let on_updated = move |info: AssetsUpdatedEvent| {
                    let _ = events.send(PushFrame::AssetsUpdated { value: info });
                };
                let mut attempts = this.asset_attempts.lock().await;
                asset_update::tick(
                    &*this.platform,
                    this.as_ref(),
                    &this.serialize,
                    &mut attempts,
                    &on_updated,
                )
                .await;
            }
        });
    }

    pub(super) fn spawn_status_push(self: &Arc<Self>) {
        let this = Arc::clone(self);
        tokio::spawn(async move {
            let mut last = String::new();
            loop {
                tokio::time::sleep(STATUS_INTERVAL).await;
                if let Some(status) = this.current_status().await
                    && let Ok(json) = serde_json::to_string(&status)
                    && json != last
                {
                    last = json;
                    let _ = this.events.send(PushFrame::Status { value: status });
                }
            }
        });
    }

    /// Trim the log files to the configured cap on a slow tick. `Command::Log` and
    /// the shell scripts do the same, but only when someone looks — a log nobody
    /// opens still has to stay inside its cap.
    pub(super) fn spawn_log_trim(self: &Arc<Self>) {
        let this = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(TRIM_INTERVAL).await;
                let Some(state) = crate::state::read_app_state(&*this.platform).await else {
                    continue;
                };
                let limit = u64::try_from(state.settings.log_rotate_max_kb).unwrap_or(0) * 1024;
                for target in crate::commands::LOG_TARGETS {
                    let path = this.platform.paths().log(target);
                    if let Err(e) = kasumi_log::rotate::trim_in_place(&path, limit) {
                        ks_warn!(Area::Sys, "could not trim {}: {e}", path.display());
                    }
                }
            }
        });
    }
}
