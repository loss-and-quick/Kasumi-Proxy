//! The background loops: boot auto-start, network/resume re-pin, watchdog,
//! sub-updater and the 1 Hz status push.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use kasumi_core::contract::{
    AssetsUpdatedEvent, PushFrame, RunState, ServiceState, SubAppliedEvent,
};

use kasumi_log::{ks_debug, ks_warn};

use crate::targets::{
    LIFECYCLE as LIFECYCLE_AREA, SERVICE as SERVICE_AREA, STATE as STATE_AREA, SYS as SYS_AREA,
};

use crate::commands::CommandErrorCode;
use crate::platform::{Platform, StopDataPath};
use crate::{asset_update, sub_update, updater};

use super::Service;
use super::lifecycle::{JudgedRecovery, LifecycleCmd};
use super::status::{Connectivity, GROUP_HEALTH_INTERVAL, ProbeOrigin};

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
/// How many times the boot auto-start re-reads a state it could not read. The first
/// boot read can race the data dir being mounted or written; a permanent failure must
/// still not turn into a spin.
const AUTO_START_READ_ATTEMPTS: u32 = 3;
const AUTO_START_READ_BACKOFF: Duration = Duration::from_millis(200);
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

    /// Whether the watchdog should probe connectivity now. A document that cannot be
    /// read answers `Err` instead of "enabled": the check is a request through the
    /// user's server, and a read failure must not start sending them.
    pub(super) async fn connectivity_check_enabled(
        &self,
    ) -> Result<bool, kasumi_core::state::StateReadError> {
        Ok(self
            .cached_state_shell()
            .await?
            .is_none_or(|s| s.settings.connectivity_check))
    }

    /// Boot sequence under the lifecycle lock: recover a judged refresh
    /// artifact first — exactly as recorded, without a fetch — and only a
    /// clean recovery (or no record) may fall through to the boot auto-start.
    /// A recovery error is fail-closed: the claim is spent, the error is
    /// published in status, and the newest saved build is never started as a
    /// fallback under the record's name.
    pub(super) async fn recover_then_auto_start(&self) {
        // A recorded user stop from a previous process suppresses every
        // automatic start path until an explicit Start spends it.
        if self.user_stop_marker_present().await {
            ks_debug!(
                SERVICE_AREA,
                "boot recovery and auto-start suppressed by a recorded user stop"
            );
            return;
        }
        // Boot recovery must not launch a core the user opted out of at boot:
        // with autoStart off, leave the retry record untouched for a later
        // explicit/resume recovery instead of treating the skipped launch as
        // an install. An unreadable shell keeps the previous flow (recovery
        // itself re-reads state and fails closed on errors).
        if let Ok(Some(state)) = self.cached_state_shell().await
            && !state.settings.auto_start
        {
            ks_debug!(
                SERVICE_AREA,
                "boot judged-refresh recovery deferred: autoStart is off"
            );
            return;
        }
        match self
            .recover_judged_refresh(super::lifecycle::RecoveryOrigin::Ordinary)
            .await
        {
            Ok(_) => {
                self.maybe_auto_start().await;
            }
            Err(e) => {
                ks_warn!(SERVICE_AREA, "judged refresh recovery failed: {e}");
                *self.judged_recovery_error.lock().unwrap() =
                    Some(format!("judged refresh recovery failed: {e}"));
                // Spend the boot claim so no later trigger (uplink change,
                // resume) retries the auto-start past the failed recovery.
                self.auto_started.store(true, Ordering::SeqCst);
            }
        }
    }

    /// Start the active profile once on boot, if `autoStart` allows. Caller holds
    /// the lifecycle lock.
    pub(super) async fn maybe_auto_start(&self) {
        // A judged-refresh record this process has not recovered yet owns the
        // next start: never spend the claim starting the newest saved build
        // past it (the boot recovery gate, or a watcher's recover-first path,
        // settles the record before any auto-start may proceed).
        match crate::lifecycle::read_judged_record(&*self.platform).await {
            // A Stop-invalidated record stays suppressed for recovery but
            // must not block the ordinary boot auto-start past it.
            Ok(Some(record)) if !record.invalidated => return,
            Ok(Some(_)) | Ok(None) => {}
            Err(e) => {
                // An unreadable record is not an absent one: block the
                // auto-start and publish the error instead of falling back
                // to the newest saved build.
                *self.judged_recovery_error.lock().unwrap() =
                    Some(format!("judged refresh recovery failed: {e}"));
                return;
            }
        }
        if self.user_stop_marker_present().await {
            return;
        }
        if self.auto_started.swap(true, Ordering::SeqCst) {
            return;
        }
        // A recovery (or any start) already brought a data path up in this
        // process: the boot start must not churn it with a fresh rebuild.
        // The claim is already spent above, so a later stop cannot make a
        // deferred boot start fire.
        if self.running_config.lock().unwrap().is_some() {
            return;
        }
        // The boot start is a single attempt: a document that cannot be read right now
        // (the data dir still settling, a slow disk) must not spend it. Retry briefly,
        // then give the claim back so a later uplink change tries again.
        let mut attempt = 0;
        let state = loop {
            match self.cached_state_shell().await {
                Ok(state) => break state,
                Err(e) => {
                    attempt += 1;
                    if attempt > AUTO_START_READ_ATTEMPTS {
                        self.auto_started.store(false, Ordering::SeqCst);
                        ks_warn!(SERVICE_AREA, "auto-start deferred: {e}");
                        return;
                    }
                    ks_debug!(SERVICE_AREA, "auto-start read failed, retrying: {e}");
                    tokio::time::sleep(AUTO_START_READ_BACKOFF).await;
                }
            }
        };
        let Some(state) = state else {
            return;
        };
        if state.active_id.is_none() || !state.settings.auto_start {
            return;
        }
        // A boot-time start that fails is invisible otherwise: nothing else runs at
        // this point, and the UI only ever sees "stopped".
        if let Err(e) = self.run_lifecycle(LifecycleCmd::Start(None)).await {
            // A document that cannot be read is not a failed start: hand the single
            // attempt back so a later trigger (an uplink change) can try again.
            if matches!(
                e.code,
                CommandErrorCode::StateUnreadable | CommandErrorCode::StateSchemaTooNew
            ) {
                self.auto_started.store(false, Ordering::SeqCst);
            }
            ks_warn!(SERVICE_AREA, "auto-start failed: {e}");
        }
    }

    /// Restart the data-path if it's up or coming up — re-pinning routing and rebuilding
    /// the core after the network or system changed under it. Returns whether it ran, so
    /// a caller can fall back to the boot auto-start. Takes the lifecycle lock itself.
    /// This is the resume path: its re-pin counts as explicit authorization
    /// for a deferred record.
    pub(super) async fn restart_if_up(&self) -> bool {
        let _g = self.serialize.lock().await;
        self.restart_if_up_locked(true).await
    }

    /// [`Self::restart_if_up`] for a caller that holds the lifecycle lock.
    /// `authorize_deferred` is true only for the resume re-pin (an explicit
    /// safety restart from saved state); ordinary uplink changes pass false
    /// and never authorize a deferred candidate.
    pub(super) async fn restart_if_up_locked(&self, authorize_deferred: bool) -> bool {
        // A recorded user stop is not overridden by network/resume events:
        // report handled so no fallthrough auto-start sneaks past it.
        if self.user_stop_marker_present().await {
            return true;
        }
        if !authorize_deferred
            && !self.data_path_up_or_coming().await
            && matches!(self.cached_state_shell().await, Ok(Some(state)) if !state.settings.auto_start)
        {
            // Ordinary uplink retry with nothing running and autoStart off:
            // recovery must not launch a stopped core here (boot recovery
            // skipped it for the same reason, and maybe_auto_start applies
            // the same policy). The record stays for an explicit start or
            // the resume path. Returning false lets the caller fall through
            // to that policy check instead of treating recovery as handled.
            return false;
        }
        // A judged refresh artifact on record is recovered first, exactly as
        // recorded — never retried as a bare Restart(None) onto whatever is
        // saved now (which would also clear the record as a manual start).
        // The one exception is a deferred record on the resume path (below):
        // that re-pin Restart(None) is itself the explicit safety
        // authorization. A failed recovery fails closed and reports handled,
        // so the caller does not fall through to the boot auto-start past it
        // either.
        match self
            .recover_judged_refresh(super::lifecycle::RecoveryOrigin::Ordinary)
            .await
        {
            Ok(JudgedRecovery::Installed) => return true,
            Ok(JudgedRecovery::Deferred) => {
                if !authorize_deferred {
                    // An ordinary network change never authorizes a deferred
                    // candidate: leave the authorized running build alone
                    // and report handled, so neither a re-pin onto the
                    // unstarted ports nor a fallthrough auto-start happens.
                    return true;
                }
                // Resume re-pin: fall through — the Restart(None) below is
                // an explicit safety restart from saved state, which counts
                // as authorization (its Start arm supersedes and clears the
                // deferred record).
            }
            // Cleanup-only (the artifact already runs): the ordinary re-pin
            // below still applies.
            Ok(
                JudgedRecovery::Nothing | JudgedRecovery::Stale | JudgedRecovery::AlreadyRunning,
            ) => {}
            Err(e) => {
                ks_warn!(SERVICE_AREA, "judged refresh recovery failed: {e}");
                *self.judged_recovery_error.lock().unwrap() =
                    Some(format!("judged refresh recovery failed: {e}"));
                return true;
            }
        }
        let coming_up = self.data_path_up_or_coming().await;
        if coming_up && let Err(e) = self.run_lifecycle(LifecycleCmd::Restart(None)).await {
            ks_warn!(SERVICE_AREA, "restart after a change failed: {e}");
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
                if !this.boot_recovery_done.load(Ordering::SeqCst) {
                    // Boot recovery still owns the serializer decision: queue
                    // one retry to run right after the gate opens.
                    this.uplink_retry_pending.store(true, Ordering::SeqCst);
                    continue;
                }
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
                    // An uplink change is not an explicit user action: it
                    // never authorizes a deferred candidate.
                    this.restart_if_up_locked(false).await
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
                if !this.boot_recovery_done.load(Ordering::SeqCst) {
                    // Registered before boot recovery so no wake is missed;
                    // the re-pin runs once, right after the gate opens.
                    this.resume_retry_pending.store(true, Ordering::SeqCst);
                    continue;
                }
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
        let stopped = match self.platform.stop_data_path(StopDataPath::default()).await {
            Ok(()) => true,
            Err(e) => {
                ks_warn!(
                    LIFECYCLE_AREA,
                    "could not tear the dead data path down: {e}"
                );
                false
            }
        };
        self.note_data_path_stopped();
        // The baseline record drops either way; the proof gate releases
        // only on a confirmed shutdown — a failed teardown may leave an
        // unverified core serving, and the gate is what says so.
        if stopped {
            self.release_startup_proof_gate();
        }
        drop(guard);
        self.emit_status().await;
    }

    pub(super) fn spawn_watchdog(self: &Arc<Self>) {
        let this = Arc::clone(self);
        tokio::spawn(async move {
            let mut last_probe = None;
            let mut last_group_poll: Option<Instant> = None;
            let mut group_poll_handle: Option<tokio::task::JoinHandle<()>> = None;
            let mut last_offload_bypass = false;
            // One warn per outage, not one per tick: a corrupt document would otherwise
            // repeat the same line every 5 s for as long as it stays broken.
            let mut state_error_reported = false;
            loop {
                tokio::time::sleep(WATCHDOG_INTERVAL).await;
                let state = this.platform.service_state().await.ok();
                let up = state.as_ref().is_some_and(|s| s.engine.is_some());
                // The platform raises this on its own schedule; push it when it flips.
                let offload_bypass = state.as_ref().is_some_and(|s| s.tether_offload_bypass);
                if offload_bypass != last_offload_bypass {
                    last_offload_bypass = offload_bypass;
                    this.emit_status().await;
                }
                if let Some(state) = &state
                    && this.reap_dead_data_path(state).await
                {
                    continue;
                }
                if !up {
                    this.reset_orphan_dead_streak();
                    if this.reset_connectivity() {
                        this.emit_status().await;
                    }
                    continue;
                }
                // Proxy-group health rides this same watchdog on its own
                // bounded cadence, independent of the connectivity-check
                // setting below: one collection task in flight at a time,
                // its result published into the run it started against. A
                // core this process did not start (no baseline) dialing a
                // recorded group has no verified control session here, so
                // the bounded orphan recovery gets the same cadence.
                let group_due = last_group_poll
                    .is_none_or(|t: Instant| t.elapsed() >= GROUP_HEALTH_INTERVAL)
                    && group_poll_handle.as_ref().is_none_or(|h| h.is_finished());
                if group_due && this.group_health_generation().is_some() {
                    last_group_poll = Some(Instant::now());
                    let poll = Arc::clone(&this);
                    group_poll_handle = Some(tokio::spawn(async move {
                        if poll.poll_group_health().await {
                            poll.emit_status().await;
                        }
                    }));
                } else if group_due && this.orphaned_group_root().await.is_some() {
                    last_group_poll = Some(Instant::now());
                    let recover = Arc::clone(&this);
                    group_poll_handle = Some(tokio::spawn(async move {
                        if recover.recover_orphaned_group_session().await {
                            recover.emit_status().await;
                        }
                    }));
                } else if group_due {
                    // No orphaned core is being observed this tick: any
                    // streak counted against a previous one is void.
                    this.reset_orphan_dead_streak();
                }
                // Process is up: probe end-to-end connectivity (outside the lifecycle
                // lock — it can take seconds) and re-emit only when the verdict changes.
                // Probe at once for a fresh core, every tick while it can't reach the
                // internet (so recovery shows quickly), and every PROBE_INTERVAL once
                // it can. Nothing is sent when the user turned the check off.
                //
                // An unreadable document does not say whether the check is on, and a
                // probe is a request through the user's server: skip the tick and retry
                // rather than treat the failure as "enabled". The status frame carries
                // the failure, so it is not silent.
                let check = match this.connectivity_check_enabled().await {
                    Ok(check) => check,
                    Err(e) => {
                        if !state_error_reported {
                            state_error_reported = true;
                            ks_warn!(STATE_AREA, "connectivity check paused: {e}");
                        }
                        continue;
                    }
                };
                state_error_reported = false;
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
                    if probe.probe_and_store(ProbeOrigin::Background).await.1 {
                        probe.emit_status().await;
                    }
                });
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
                    &this.state_write,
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
                trim_logs_once(&*this.platform).await;
            }
        });
    }
}

/// One warning per outage while the saved state cannot be read.
static TRIM_WARN: crate::state::OutageWarn = crate::state::OutageWarn::new();

/// One trim pass: apply the configured cap to every log file. Best-effort like the
/// loop that calls it — a missing state just means "no cap known"; a corrupt one
/// is still logged so it doesn't fail silently.
pub(super) async fn trim_logs_once(platform: &dyn Platform) {
    // The settings-only projection, not a raw parse: it validates the schema stamp
    // before the ladder can clamp a newer document, and it survives a corrupt
    // profiles file — a broken profile list must not stop logs from being trimmed.
    let state = match crate::state::try_read_state_shell_on(platform).await {
        Ok(Some(state)) => {
            TRIM_WARN.clear();
            state
        }
        Ok(None) => return,
        Err(e) => {
            // One warning per outage, not one per trim pass.
            if TRIM_WARN.report() {
                ks_warn!(STATE_AREA, "no log cap applied: {e}");
            }
            return;
        }
    };
    let limit = u64::try_from(state.settings.log_rotate_max_kb).unwrap_or(0) * 1024;
    for target in crate::commands::LOG_TARGETS {
        let path = platform.paths().log(target);
        if let Err(e) = kasumi_log::rotate::trim_in_place(&path, limit) {
            ks_warn!(SYS_AREA, "could not trim {}: {e}", path.display());
        }
    }
}
