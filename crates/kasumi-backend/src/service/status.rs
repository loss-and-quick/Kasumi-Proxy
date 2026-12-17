//! Status assembly: the status frame, the connectivity overlay, and the event
//! stream both transports subscribe to.

use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use tokio::sync::broadcast;

use kasumi_core::contract::{
    ConnectionProbe, FetchMode, ProxyGroupMemberHealthStatus, ProxyGroupRuntimeStatus, PushFrame,
    RunState, ServiceStatus,
};
use kasumi_core::proxy_group::ProxyGroupMode;
use kasumi_core::state::{DEFAULT_CONNECTIVITY_CHECK_TIMEOUT_MS, DEFAULT_DELAY_TEST_URL};

use crate::group_control::ProxyGroupControl;
use crate::net::{BodyMode, FetchUrlOptions, PROBE_BODY_CAP, fetch_url};
use kasumi_log::{Area, ks_debug, ks_warn};

/// How often the watchdog collects proxy-group health from the running
/// core. One bounded collection per tick at most, on the existing watchdog
/// task — health polling owns no lifecycle of its own.
pub(super) const GROUP_HEALTH_INTERVAL: Duration = Duration::from_secs(10);
/// A health collection older than this is stale in status: three missed
/// polls mean the verdicts may no longer describe the core.
pub(super) const GROUP_HEALTH_STALE_MS: u64 = 30_000;
/// Consecutive polls that find the control endpoint not listening (while
/// the core itself is up) before the session counts as lost. A single
/// refusal, and every timeout, stays a health error only.
const GROUP_HEALTH_DEAD_POLLS: u32 = 3;
/// Minimum spacing between control-session recovery restarts.
const GROUP_RECOVERY_COOLDOWN: Duration = Duration::from_secs(60);
/// Recovery restarts allowed between successful health collections.
const GROUP_RECOVERY_MAX_ATTEMPTS: u32 = 2;

/// What a TCP probe of the run's own control endpoint actually proved.
/// Only `Refused` confirms the listener is gone; everything else (a
/// listening endpoint, a timeout, an unreachable host) is inconclusive
/// evidence that must never grow a session-loss streak.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EndpointProbe {
    Listening,
    Refused,
    Inconclusive,
}

fn classify_connect_result(result: std::io::Result<tokio::net::TcpStream>) -> EndpointProbe {
    match result {
        Ok(_) => EndpointProbe::Listening,
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => EndpointProbe::Refused,
        Err(_) => EndpointProbe::Inconclusive,
    }
}

const PLATFORM_AREA: Area = Area::new("kasumi::platform");
const STATE_AREA: Area = Area::new("kasumi::state");
const NET_AREA: Area = Area::new("kasumi::net");

use super::Service;

/// Result of the latest end-to-end connectivity probe (a fetch through the active
/// core's SOCKS). `Unknown` until the first probe lands after the core comes up.
#[derive(Debug, Clone, PartialEq, Default)]
pub(super) enum Connectivity {
    #[default]
    Unknown,
    /// Reached the test URL; the fetch's round trip in ms.
    Reachable {
        latency_ms: u64,
        checked_at_ms: u64,
    },
    Unreachable(String),
}

/// A stored [`Connectivity`] and the profile whose core it measured. A profile
/// switch is saved before the restart that runs it, so the active profile can
/// briefly differ from the one the verdict describes.
#[derive(Debug, Clone, PartialEq, Default)]
pub(super) struct ProbeVerdict {
    pub(super) profile_id: Option<String>,
    pub(super) connectivity: Connectivity,
}

/// Who asked for a connectivity probe. It decides what an unreadable document
/// means: the watchdog's periodic probe pauses, while a check the user asked for
/// runs with the documented defaults.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ProbeOrigin {
    /// The watchdog's periodic probe.
    Background,
    /// An explicit `ProbeConnection` request.
    Explicit,
}

impl From<ProbeVerdict> for ConnectionProbe {
    fn from(v: ProbeVerdict) -> Self {
        Self {
            profile_id: v.profile_id,
            latency_ms: match v.connectivity {
                Connectivity::Reachable { latency_ms, .. } => Some(latency_ms),
                _ => None,
            },
        }
    }
}

/// The control endpoint address ("host:port") a materialized runtime launch
/// config declares for `engine`, without its secret: sing-box's clash_api
/// controller or xray's `api` inbound. `None` when the config declares none.
/// One probe outcome for an orphaned core's control endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OrphanEndpointProbe {
    /// The recorded endpoint refused the connection.
    Refused,
    /// Something is listening at the recorded endpoint.
    Alive,
    /// Coordinates unavailable or the probe timed out/errored otherwise:
    /// loss is unverified either way.
    Inconclusive,
}

pub(super) fn runtime_endpoint_addr(
    engine: kasumi_core::enums::CoreEngine,
    cfg: &serde_json::Value,
) -> Option<String> {
    match engine {
        kasumi_core::enums::CoreEngine::SingBox => cfg
            .pointer("/experimental/clash_api/external_controller")
            .and_then(|v| v.as_str())
            .map(str::to_string),
        kasumi_core::enums::CoreEngine::Xray => cfg["inbounds"]
            .as_array()
            .and_then(|arr| {
                arr.iter().find(|ib| ib["tag"] == "api").map(|ib| {
                    (
                        ib["listen"].as_str().unwrap_or("127.0.0.1").to_string(),
                        ib["port"].as_u64(),
                    )
                })
            })
            .and_then(|(listen, port)| port.map(|p| format!("{listen}:{p}"))),
    }
}

impl Service {
    /// Subscribe to the status / `subApplied` event stream.
    pub fn subscribe(&self) -> broadcast::Receiver<PushFrame> {
        self.events.subscribe()
    }

    /// Build the full status frame (runtime facts + active id + running-core label).
    /// `None` when the platform's state probe fails. Both shells use it for the
    /// initial frame a client gets on connect.
    pub async fn current_status(&self) -> Option<ServiceStatus> {
        // Capture the run identity before sampling liveness: the frame must
        // never pair one run's engine with another run's verified groups.
        let run_generation = self
            .running_config
            .lock()
            .unwrap()
            .as_ref()
            .map(|running| running.generation);
        let mut service = match self.platform.service_state().await {
            Ok(service) => service,
            // The caller gets no frame at all, so a probe that keeps failing looks
            // like a quiet daemon rather than a broken one.
            Err(e) => {
                ks_warn!(PLATFORM_AREA, "service state unavailable: {e}");
                return None;
            }
        };
        // Status is answered from process truth, so an unreadable saved state does not
        // stop it: the state-derived parts fall away and the failure itself is reported
        // in `state_error`, so a client can tell "nothing selected" from "cannot read".
        let (state, state_error) = match self.cached_state_shell().await {
            Ok(state) => {
                self.state_error_reported.store(false, Ordering::Relaxed);
                (state, None)
            }
            Err(e) => {
                // One warning per outage: clients poll this frame every second,
                // and the repeated line would push other diagnostics out.
                if !self.state_error_reported.swap(true, Ordering::Relaxed) {
                    ks_warn!(STATE_AREA, "status without the saved state: {e}");
                }
                (None, Some(e))
            }
        };
        // The check is unknown when the document cannot be read. Assume it is on, so a
        // running core is not called Connected without a probe that actually landed.
        let check = state
            .as_ref()
            .map(|s| s.settings.connectivity_check)
            .unwrap_or(true);
        let active_id = state.and_then(|s| s.active_id);
        // A core that outlived the process which started it leaves no in-memory
        // baseline here: what it dials is then whatever the data-path record says it
        // was started with. Nothing running means no profile to name, whatever a
        // stale baseline holds, and a document that predates the field leaves it
        // unknown rather than pretending the saved selection is running.
        // The typed running root, known wherever the baseline or the typed
        // data-path record knows it. A group root names no profile — it
        // suppresses profile attribution below: falling back to a
        // recorded/saved profile id would name a profile the group core
        // never dialed as a profile.
        let baseline_root = self
            .running_config
            .lock()
            .unwrap()
            .as_ref()
            .map(|running| running.root.clone());
        let running_target = if service.engine.is_none() {
            None
        } else {
            match baseline_root {
                Some(root) => Some(root),
                None => self.platform.running_root().await,
            }
        };
        let running_id = if service.engine.is_none()
            || matches!(
                running_target,
                Some(kasumi_core::proxy_group::ActiveTarget::ProxyGroup { .. })
            ) {
            None
        } else {
            match self.running_profile_id() {
                Some(id) => Some(id),
                None => self.platform.running_profile_id().await,
            }
        };
        let mut latency_ms = None;
        let mut latency_checked_at_ms = None;
        // The platform reports process-truth (Connecting once the core is up). Refine
        // it with the latest connectivity probe of the active profile: a running core
        // that actually reaches the internet is Connected; one that can't is
        // NoInternet; before the first probe lands it stays Connecting. With the
        // check off there is no probe to wait for, so a running core counts as
        // Connected.
        // While a startup selection proof is in flight the core may still
        // be serving its own default member, so it stays Connecting even
        // when the connectivity check is off or a probe already landed.
        if service.state == RunState::Connecting
            && service.engine.is_some()
            && !self.startup_proof_pending.load(Ordering::SeqCst)
        {
            if !check {
                service.state = RunState::Connected;
            } else {
                let verdict = self.connectivity.lock().unwrap().clone();
                // A verdict on another profile's core says nothing about this one.
                // An anonymous (group) verdict is trusted while a group owns the
                // probed generation (starting root during bring-up, else the
                // running baseline), even after the saved selection switched —
                // but its latency is never attributed to that profile.
                let baseline_root = self
                    .running_config
                    .lock()
                    .unwrap()
                    .as_ref()
                    .map(|running| running.root.clone());
                let generation_group = match self.starting_root.lock().await.clone() {
                    Some(root) => root.group_id().is_some(),
                    None => match baseline_root {
                        Some(root) => root.group_id().is_some(),
                        // No baseline in this process (the core outlived
                        // it): the typed record names the running root.
                        // Without it a reattached group core whose saved
                        // selection names a profile would never leave
                        // Connecting on its anonymous verdict.
                        None => self
                            .platform
                            .running_root()
                            .await
                            .is_some_and(|root| root.group_id().is_some()),
                    },
                };
                let verdict_applies = match &verdict.profile_id {
                    Some(id) => active_id.as_deref() == Some(id.as_str()),
                    None => generation_group || active_id.is_none(),
                };
                if verdict_applies {
                    match verdict.connectivity {
                        Connectivity::Reachable {
                            latency_ms: ms,
                            checked_at_ms,
                        } => {
                            service.state = RunState::Connected;
                            if verdict.profile_id.is_some()
                                && verdict.profile_id.as_deref() == active_id.as_deref()
                            {
                                latency_ms = Some(ms);
                                latency_checked_at_ms = Some(checked_at_ms);
                            }
                        }
                        Connectivity::Unreachable(reason) => {
                            service.state = RunState::NoInternet;
                            service.error = Some(reason);
                        }
                        Connectivity::Unknown => {}
                    }
                }
            }
        }
        // Judged-refresh error context (a failed boot recovery, or a record
        // invalidation that could not be completed) is combined *after* the
        // connectivity refinement above: an Unreachable verdict writes
        // `service.error` and must not overwrite this context away, and a
        // platform error must not swallow it either.
        let judged_context: Vec<String> = [
            self.judged_recovery_error.lock().unwrap().clone(),
            self.judged_invalidation_error.lock().unwrap().clone(),
            self.user_stop_marker_error.lock().unwrap().clone(),
            self.refresh_restart_error
                .lock()
                .unwrap()
                .clone()
                .map(|(message, _revision)| message),
        ]
        .into_iter()
        .flatten()
        .collect();
        if !judged_context.is_empty() {
            let context = judged_context.join("; ");
            service.error = Some(match &service.error {
                Some(existing) => format!("{existing}; {context}"),
                None => context,
            });
        }
        let core = match service.engine {
            Some(kasumi_core::enums::CoreEngine::Xray) => self.cores.xray.clone(),
            Some(kasumi_core::enums::CoreEngine::SingBox) => self.cores.singbox.clone(),
            None => None,
        }
        .unwrap_or_default();
        let core_live = service.engine.is_some();
        Some(ServiceStatus {
            service,
            active_id,
            running_id,
            running_target,
            core,
            pending_restart: self.pending_restart.load(Ordering::SeqCst)
                || self.assets_stale.load(Ordering::SeqCst),
            latency_ms,
            latency_checked_at_ms,
            state_error,
            proxy_groups: self.proxy_group_statuses(core_live, run_generation),
        })
    }

    pub(super) fn proxy_group_statuses(
        &self,
        core_live: bool,
        expected_generation: Option<u64>,
    ) -> Vec<ProxyGroupRuntimeStatus> {
        // A dead core's cached effective members are not knowledge: with no
        // process running, nothing is verified effective (the watchdog
        // still cleans the baseline up afterwards).
        if !core_live {
            return Vec::new();
        }
        let running = self.running_config.lock().unwrap();
        let Some(running) = running.as_ref() else {
            return Vec::new();
        };
        // The caller sampled liveness for one run; if the baseline has since
        // been replaced, this frame would mix runs — omit the groups.
        if let Some(generation) = expected_generation
            && running.generation != generation
        {
            return Vec::new();
        }
        running
            .groups
            .iter()
            .map(|group| {
                // Freshness is monotonic: a wall-clock step in either
                // direction cannot make old verdicts fresh or fresh ones
                // stale (the epoch-ms stamp rides along for display only).
                let stale = group.health_checked_at.is_none_or(|checked| {
                    checked.elapsed() > Duration::from_millis(GROUP_HEALTH_STALE_MS)
                });
                let manual = group.mode == ProxyGroupMode::Manual;
                ProxyGroupRuntimeStatus {
                    group_id: group.group_id.clone(),
                    mode: group.mode,
                    // An Auto group has no desired member, by definition.
                    desired_member_key: if manual {
                        group.desired_member_key.clone()
                    } else {
                        None
                    },
                    effective_member_key: if group.effective_known {
                        group.effective_member_key.clone()
                    } else {
                        None
                    },
                    effective_known: group.effective_known,
                    error: group.error.clone(),
                    members: group
                        .members
                        .iter()
                        .enumerate()
                        .map(|(index, (key, _tag))| {
                            let health = group.health.get(index);
                            ProxyGroupMemberHealthStatus {
                                member_key: key.clone(),
                                alive: health.and_then(|h| h.alive),
                                delay_ms: health.and_then(|h| h.delay_ms),
                                last_error: health.and_then(|h| h.last_error.clone()),
                                stale,
                            }
                        })
                        .collect(),
                    health_error: group.health_error.clone(),
                    stale,
                }
            })
            .collect()
    }

    /// Whether the running baseline materialized any group whose health
    /// is worth collecting, with the run's generation.
    pub(super) fn group_health_generation(&self) -> Option<u64> {
        let running = self.running_config.lock().unwrap();
        let running = running.as_ref()?;
        (!running.groups.is_empty()).then_some(running.generation)
    }

    /// Collect one round of core-reported group health into the running
    /// baseline. Observation only: this never selects a Manual member,
    /// never writes saved state and never restarts the core by itself —
    /// the one exception is bounded control-session recovery when the
    /// endpoint is verifiably gone while the core is up (see
    /// [`Self::recover_control_session`]). Runs outside every lifecycle
    /// and state lock; the outcome publishes only into the run the
    /// collection started against, so a replacement run's state is never
    /// overwritten by a stale answer. Returns whether published status
    /// changed, so the caller emits on real changes only.
    pub(super) async fn poll_group_health(&self) -> bool {
        if self.startup_proof_pending.load(Ordering::SeqCst) {
            return false;
        }
        let (generation, control) = {
            let running = self.running_config.lock().unwrap();
            let Some(running) = running.as_ref() else {
                return false;
            };
            if running.groups.is_empty() {
                return false;
            }
            (running.generation, running.control.clone())
        };
        let Some(control) = control else {
            // Materialized groups without a control session is a lost
            // session by construction: count it like a dead endpoint.
            return self.note_dead_poll(generation).await;
        };
        let collected = tokio::time::timeout(Duration::from_secs(8), control.health()).await;
        match collected {
            Ok(Ok(health)) => match self.publish_group_health(generation, &health) {
                Some(changed) => {
                    // A collection that actually landed in this run re-arms
                    // the recovery budget; a superseded run's late answer
                    // must not reset the replacement run's ledger.
                    let mut runtime = self.group_health.lock().unwrap();
                    runtime.consecutive_dead_polls = 0;
                    runtime.recovery_attempts_since_success = 0;
                    changed
                }
                None => false,
            },
            Ok(Err(e)) => self.note_poll_failure(generation, &control, e).await,
            Err(_) => {
                self.note_poll_failure(generation, &control, "health collection timed out".into())
                    .await
            }
        }
    }

    pub(super) fn publish_group_health(
        &self,
        generation: u64,
        health: &crate::group_control::ControlHealth,
    ) -> Option<bool> {
        let now_ms = crate::updater::now_ms() as u64;
        let now = Instant::now();
        let stale_after = Duration::from_millis(GROUP_HEALTH_STALE_MS);
        // Lookup by tag for per-member assignment; the Vec order itself is
        // preserved for the Auto tie-break below.
        let by_tag: std::collections::HashMap<&str, &crate::group_control::MemberHealthObs> =
            health
                .members
                .iter()
                .map(|(tag, obs)| (tag.as_str(), obs))
                .collect();
        let mut running = self.running_config.lock().unwrap();
        let running = running.as_mut()?;
        if running.generation != generation {
            return None;
        }
        let mut changed = false;
        for entry in &mut running.groups {
            let was_stale = entry
                .health_checked_at
                .is_none_or(|checked| checked.elapsed() > stale_after);
            let new_health: Vec<super::lifecycle::LiveMemberHealth> = entry
                .members
                .iter()
                .map(|(_, tag)| match by_tag.get(tag.as_str()) {
                    Some(obs) => super::lifecycle::LiveMemberHealth {
                        alive: obs.alive,
                        delay_ms: obs.delay_ms,
                        last_error: obs.last_error.clone(),
                    },
                    None => super::lifecycle::LiveMemberHealth::default(),
                })
                .collect();
            if entry.health != new_health {
                entry.health = new_health;
                changed = true;
            }
            // Freshness always refreshes internally (monotonic), but only a
            // stale→fresh transition is wire-visible: an identical repeat
            // collection must not publish a new status frame.
            entry.health_checked_at = Some(now);
            entry.health_checked_at_ms = Some(now_ms);
            if was_stale {
                changed = true;
            }
            if entry.health_error.is_some() {
                entry.health_error = None;
                changed = true;
            }
            if entry.mode == ProxyGroupMode::AutoLatency {
                let effective = match health.current.get(&entry.config_tag) {
                    Some(tag) => entry.key_for_tag(tag).map(str::to_string),
                    // No core-reported current member (Xray leastPing):
                    // the lowest-delay alive member in the core's own
                    // verdicts, enumerated in response order so an equal
                    // delay tie keeps the member the core listed first —
                    // the same order its own balancer picks in.
                    None => health
                        .members
                        .iter()
                        .filter(|(tag, obs)| {
                            obs.alive.unwrap_or(false)
                                && entry.members.iter().any(|(_, t)| t == tag)
                        })
                        .fold(None::<(&String, u64)>, |best, (tag, obs)| {
                            let delay = obs.delay_ms.unwrap_or(u64::MAX);
                            match best {
                                Some((_, best_delay)) if delay >= best_delay => best,
                                _ => Some((tag, delay)),
                            }
                        })
                        .and_then(|(tag, _)| entry.key_for_tag(tag).map(str::to_string)),
                };
                let known = effective.is_some();
                if entry.effective_member_key != effective || entry.effective_known != known {
                    entry.effective_member_key = effective;
                    entry.effective_known = known;
                    changed = true;
                }
            }
        }
        Some(changed)
    }

    async fn note_poll_failure(
        &self,
        generation: u64,
        control: &crate::group_control::RunningControl,
        error: String,
    ) -> bool {
        let message: String = error.chars().take(160).collect();
        let changed = {
            let mut running = self.running_config.lock().unwrap();
            let Some(running) = running.as_mut() else {
                return false;
            };
            if running.generation != generation {
                return false;
            }
            let mut changed = false;
            for entry in &mut running.groups {
                if entry.health_error.as_deref() != Some(message.as_str()) {
                    entry.health_error = Some(message.clone());
                    changed = true;
                }
            }
            changed
        };
        match self.probe_endpoint(control).await {
            // The endpoint answers TCP or the probe itself is inconclusive
            // (timeout, unreachable host, DNS): neither confirms a lost
            // session, and neither may grow the dead-poll streak. A
            // confirmed-refusal streak must be consecutive to count.
            EndpointProbe::Listening | EndpointProbe::Inconclusive => {
                self.reset_dead_streak(generation);
                changed
            }
            EndpointProbe::Refused => {
                // Refused: session loss only if the core itself is still
                // up. A dead core is the watchdog reap's business.
                if !self.data_path_up().await {
                    self.reset_dead_streak(generation);
                    return changed;
                }
                self.note_dead_poll(generation).await || changed
            }
        }
    }

    async fn note_dead_poll(&self, generation: u64) -> bool {
        // A failure collected against a superseded run counts for nothing:
        // the replacement run's session may be perfectly healthy.
        let current = self
            .running_config
            .lock()
            .unwrap()
            .as_ref()
            .map(|running| running.generation);
        if current != Some(generation) {
            return false;
        }
        let dead = {
            let mut runtime = self.group_health.lock().unwrap();
            if runtime.dead_streak_generation != generation {
                runtime.dead_streak_generation = generation;
                runtime.consecutive_dead_polls = 0;
            }
            runtime.consecutive_dead_polls = runtime.consecutive_dead_polls.saturating_add(1);
            runtime.consecutive_dead_polls
        };
        if dead >= GROUP_HEALTH_DEAD_POLLS {
            self.recover_control_session(generation).await;
        }
        false
    }

    /// Zero the dead-poll streak, bound to `generation` so a stale poll
    /// cannot erase a newer run's streak by accident.
    fn reset_dead_streak(&self, generation: u64) {
        let mut runtime = self.group_health.lock().unwrap();
        if runtime.dead_streak_generation == generation {
            runtime.consecutive_dead_polls = 0;
        }
    }

    async fn probe_endpoint(
        &self,
        control: &crate::group_control::RunningControl,
    ) -> EndpointProbe {
        let addr = control.endpoint_addr();
        match tokio::time::timeout(
            Duration::from_secs(1),
            tokio::net::TcpStream::connect(&addr),
        )
        .await
        {
            Ok(result) => classify_connect_result(result),
            Err(_) => EndpointProbe::Inconclusive,
        }
    }

    /// Whether a recovery restart may be attempted for `generation`
    /// inside the budget, marking the attempt when it may.
    pub(super) fn claim_recovery_budget(&self, generation: u64) -> bool {
        let mut runtime = self.group_health.lock().unwrap();
        if runtime.recovery_attempts_since_success >= GROUP_RECOVERY_MAX_ATTEMPTS {
            return false;
        }
        if runtime.last_recovery_generation == generation
            && runtime
                .last_recovery_at
                .is_some_and(|at| at.elapsed() < GROUP_RECOVERY_COOLDOWN)
        {
            return false;
        }
        runtime.recovery_attempts_since_success += 1;
        runtime.last_recovery_at = Some(Instant::now());
        runtime.last_recovery_generation = generation;
        runtime.consecutive_dead_polls = 0;
        true
    }

    pub(super) async fn recover_control_session(&self, generation: u64) -> bool {
        if self.startup_proof_pending.load(Ordering::SeqCst)
            || self.user_stop_suppressed_now().await
        {
            return false;
        }
        let _serialize = self.serialize.lock().await;
        // Every eligibility check runs before the budget is claimed: a
        // suppressed or ineligible attempt must not spend the bounded
        // recovery budget a later, eligible loss may need.
        if self.startup_proof_pending.load(Ordering::SeqCst)
            || self.user_stop_suppressed_now().await
        {
            return false;
        }
        let running = self.running_config.lock().unwrap().clone();
        let Some(running) = running else {
            return false;
        };
        if running.generation != generation || running.groups.is_empty() {
            return false;
        }
        if !self.data_path_up().await {
            return false;
        }
        // A judged record on file owns the next start: deferred or
        // user-invalidated records suppress recovery outright; any other
        // record recovers through the judged path below.
        enum RecoveryPath {
            Judged,
            BareBaseline,
        }
        let path = match crate::lifecycle::read_judged_record(&*self.platform).await {
            Ok(Some(record)) if record.invalidated || record.deferred_ports => {
                ks_debug!(
                    crate::targets::LIFECYCLE,
                    "control-session recovery suppressed by a judged record decision"
                );
                return false;
            }
            Ok(Some(_)) => RecoveryPath::Judged,
            Ok(None) => RecoveryPath::BareBaseline,
            Err(e) => {
                ks_warn!(
                    crate::targets::SERVICE,
                    "control-session recovery refused: the judged record cannot be read: {e}"
                );
                return false;
            }
        };
        // The bare-baseline restart must re-prove the member the core was
        // last verified to apply — never the tracked desire, which may be
        // a switch that already failed live (replaying it through a
        // restart would resurrect the rejected member), and never a member
        // no verified readback names. Without proven knowledge for every
        // Manual group, recovery skips rather than guessing.
        if matches!(path, RecoveryPath::BareBaseline) {
            for entry in &running.groups {
                if entry.mode != ProxyGroupMode::Manual {
                    continue;
                }
                let proven = entry.effective_known
                    && entry
                        .effective_member_key
                        .as_deref()
                        .is_some_and(|key| entry.tag_for_key(key).is_some());
                if !proven {
                    ks_warn!(
                        crate::targets::SERVICE,
                        "control-session recovery skipped: proxy group {} has no verified effective member to re-prove",
                        entry.group_id
                    );
                    return false;
                }
            }
        }
        if matches!(path, RecoveryPath::Judged) {
            // Record-only outcomes (AlreadyRunning cleanup, Stale drop,
            // Nothing) restart nothing and spend no budget; only an actual
            // reinstall (or a failed attempt at one) counts. The increment
            // lands here, under the serializer this function holds, so no
            // concurrent recovery can overrun the budget in between.
            return match self
                .recover_judged_refresh(super::lifecycle::RecoveryOrigin::ControlSession)
                .await
            {
                Ok(_) => true,
                Err(e) => {
                    ks_warn!(
                        crate::targets::SERVICE,
                        "control-session recovery via the judged artifact failed: {e}"
                    );
                    false
                }
            };
        }
        // Restart the exact running baseline (its own config and root) with
        // a fresh endpoint. The Manual projections carry the proven
        // effective member as their startup-proof desire; nothing is
        // re-read from saved state, so a pending edit cannot ride this
        // restart in.
        let engine = running.config.engine();
        let member_projection = |entry: &super::lifecycle::LiveGroupState| {
            entry
                .members
                .iter()
                .map(
                    |(key, tag)| crate::group_control::ManualGroupMemberControl {
                        key: key.clone(),
                        tag: tag.clone(),
                        profile_id: entry
                            .launch_members
                            .iter()
                            .find(|(k, _)| k == key)
                            .map(|(_, p)| p.clone())
                            .unwrap_or_default(),
                    },
                )
                .collect()
        };
        let manual_groups: Vec<crate::group_control::ManualGroupControl> = running
            .groups
            .iter()
            .filter(|entry| entry.mode == ProxyGroupMode::Manual)
            .map(|entry| {
                let effective_key = entry
                    .effective_member_key
                    .clone()
                    .expect("proven effective checked above");
                crate::group_control::ManualGroupControl {
                    group_id: entry.group_id.clone(),
                    name: entry.name.clone(),
                    config_tag: entry.config_tag.clone(),
                    desired_member_tag: entry
                        .tag_for_key(&effective_key)
                        .expect("proven effective checked above")
                        .to_string(),
                    member_tags: entry.members.iter().map(|(_, tag)| tag.clone()).collect(),
                    desired_member_key: Some(effective_key),
                    members: member_projection(entry),
                }
            })
            .collect();
        let health_groups: Vec<crate::group_control::GroupHealthControl> = running
            .groups
            .iter()
            .map(|entry| crate::group_control::GroupHealthControl {
                group_id: entry.group_id.clone(),
                name: entry.name.clone(),
                config_tag: entry.config_tag.clone(),
                mode: entry.mode,
                members: member_projection(entry),
            })
            .collect();
        let runtime_path = self.platform.paths().runtime_config(engine);
        let reserved_ports = [
            running.config.plan.ports.socks,
            running.config.plan.ports.http,
            running.config.plan.ports.force,
            running.config.plan.ports.pac,
        ];
        let materialized = match crate::group_control::materialize_launch(
            engine,
            &running.config.config,
            &manual_groups,
            &health_groups,
            &runtime_path,
            &reserved_ports,
        )
        .await
        {
            Ok(materialized) => materialized,
            Err(e) => {
                ks_warn!(
                    crate::targets::SERVICE,
                    "control-session recovery could not re-materialize the endpoint: {e}"
                );
                return false;
            }
        };
        // Claim only now that materialization succeeded: an attempt that
        // reaches bring_up. A socket-allocation failure above spends
        // nothing and starts no cooldown.
        if !self.claim_recovery_budget(generation) {
            return false;
        }
        match self
            .bring_up(
                running.config.clone(),
                running.root.clone(),
                "restart",
                materialized,
            )
            .await
        {
            Ok(_) => {
                // The new baseline's startup proof established the proven
                // member effective. Restore each Manual group's tracked
                // desire and last-attempted marker from the lost run, so a
                // failed switch stays failed-and-visible (desired !=
                // effective, with its error) instead of being replayed by the
                // settle reconciliation below or forgotten entirely.
                {
                    let mut spawned = self.running_config.lock().unwrap();
                    if let Some(spawned) = spawned.as_mut() {
                        for entry in &mut spawned.groups {
                            if entry.mode != ProxyGroupMode::Manual {
                                continue;
                            }
                            if let Some(old) = running
                                .groups
                                .iter()
                                .find(|old| old.group_id == entry.group_id)
                            {
                                entry.desired_member_key = old.desired_member_key.clone();
                                entry.last_attempted_member_key =
                                    old.last_attempted_member_key.clone();
                                entry.error = old.error.clone();
                            }
                        }
                    }
                }
                self.settle_pending_restart().await;
                true
            }
            Err(e) => {
                ks_warn!(
                    crate::targets::SERVICE,
                    "control-session recovery restart of the running baseline failed: {e}"
                );
                false
            }
        }
    }

    /// The typed running root recorded cross-process, when this process
    /// has no baseline for the run but a core is up dialing a group: its
    /// control session belongs to the process that started it (or to no
    /// one), so group supervision here has no verified session.
    pub(super) async fn orphaned_group_root(
        &self,
    ) -> Option<kasumi_core::proxy_group::ActiveTarget> {
        if self.running_config.lock().unwrap().is_some() {
            return None;
        }
        let root = self.platform.running_root().await?;
        root.is_group().then_some(root)
    }

    /// One probe of the orphaned core's recorded control endpoint.
    async fn orphan_endpoint_probe(
        &self,
        record: &crate::lifecycle::JudgedRecord,
    ) -> OrphanEndpointProbe {
        let engine = record.plan.engine;
        // Coordinates captured at construction (before the stale runtime
        // launch files were deleted) bind to this process's boot: they are
        // the surviving run's, not a later run's. Fall back to the file
        // only when nothing was captured.
        let captured = self
            .orphan_control_addrs
            .lock()
            .unwrap()
            .iter()
            .find(|(e, _)| *e == engine)
            .map(|(_, addr)| addr.clone());
        let addr = match captured {
            Some(addr) => Some(addr),
            None => {
                let path = self.platform.paths().runtime_config(engine);
                match self.platform.read_file(&path).await {
                    Ok(Some(bytes)) => serde_json::from_slice::<serde_json::Value>(&bytes)
                        .ok()
                        .and_then(|cfg| runtime_endpoint_addr(engine, &cfg)),
                    _ => None,
                }
            }
        };
        let Some(addr) = addr else {
            return OrphanEndpointProbe::Inconclusive;
        };
        match tokio::time::timeout(
            std::time::Duration::from_millis(500),
            tokio::net::TcpStream::connect(&addr),
        )
        .await
        {
            Ok(Ok(_stream)) => OrphanEndpointProbe::Alive,
            Ok(Err(e)) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
                OrphanEndpointProbe::Refused
            }
            _ => OrphanEndpointProbe::Inconclusive,
        }
    }

    /// Clear the orphaned core's refused-probe streak: called whenever no
    /// orphaned core is being observed (watchdog gaps included), so a
    /// later orphan always needs its own full dead-poll streak.
    pub(super) fn reset_orphan_dead_streak(&self) {
        *self.orphan_dead_streak.lock().unwrap() = 0;
    }

    pub(super) async fn recover_orphaned_group_session(&self) -> bool {
        if self.startup_proof_pending.load(Ordering::SeqCst)
            || self.user_stop_suppressed_now().await
        {
            return false;
        }
        let _serialize = self.serialize.lock().await;
        if self.startup_proof_pending.load(Ordering::SeqCst)
            || self.user_stop_suppressed_now().await
        {
            return false;
        }
        let Some(_root) = self.orphaned_group_root().await else {
            // No orphaned core is being observed: a streak counted against
            // a previous one must not carry over to the next.
            self.reset_orphan_dead_streak();
            return false;
        };
        if !self.data_path_up().await {
            self.reset_orphan_dead_streak();
            return false;
        }
        // Without a judged record there is no verified artifact to install:
        // this process never built the running core, so it holds neither
        // its semantic hash nor an authorization to restart it. Building
        // from the current saved state here would let pending edits (ports,
        // routing, group changes made since) ride an automatic restart
        // nobody judged — so the orphan is left exactly as found. The
        // typed root still feeds status and suppression decisions.
        let record = match crate::lifecycle::read_judged_record(&*self.platform).await {
            Ok(Some(record)) if record.invalidated || record.deferred_ports => {
                return false;
            }
            Ok(Some(record)) => record,
            Ok(None) => {
                ks_debug!(
                    crate::targets::LIFECYCLE,
                    "orphaned group core has no judged record; leaving its session unrecovered rather than building from saved state"
                );
                return false;
            }
            Err(e) => {
                ks_warn!(
                    crate::targets::SERVICE,
                    "orphaned group recovery refused: the judged record cannot be read: {e}"
                );
                return false;
            }
        };
        // This process merely lacks a local control handle for the surviving
        // core; that is not endpoint loss. Only a streak of refused probes
        // against the recorded runtime endpoint (the same dead-poll bar the
        // owned session path uses) may spend a reinstall on it — a live
        // listener, missing coordinates, or an inconclusive probe leaves
        // the healthy core exactly as found and resets the streak.
        match self.orphan_endpoint_probe(&record).await {
            OrphanEndpointProbe::Refused => {
                let streak = {
                    let mut streak = self.orphan_dead_streak.lock().unwrap();
                    *streak = streak.saturating_add(1);
                    *streak
                };
                if streak < GROUP_HEALTH_DEAD_POLLS {
                    ks_debug!(
                        crate::targets::LIFECYCLE,
                        "orphaned group endpoint refused {streak} poll(s); awaiting confirmed loss before any reinstall"
                    );
                    return false;
                }
            }
            OrphanEndpointProbe::Alive | OrphanEndpointProbe::Inconclusive => {
                self.reset_orphan_dead_streak();
                ks_debug!(
                    crate::targets::LIFECYCLE,
                    "orphaned group core endpoint could not be verified dead; leaving it running"
                );
                return false;
            }
        }
        match self
            .recover_judged_refresh(super::lifecycle::RecoveryOrigin::ControlSession)
            .await
        {
            Ok(_) => {
                self.reset_orphan_dead_streak();
                true
            }
            Err(e) => {
                ks_warn!(
                    crate::targets::SERVICE,
                    "orphaned group recovery via the judged artifact failed: {e}"
                );
                false
            }
        }
    }

    pub(super) async fn emit_status(&self) {
        if let Some(status) = self.current_status().await {
            let _ = self.events.send(PushFrame::Status { value: status });
        }
    }

    /// One end-to-end connectivity probe through the active core's SOCKS — the same
    /// fetch a real client would do, so it tells whether the proxy actually reaches
    /// the internet (Connected) or only looks up (NoInternet). Engine-agnostic.
    ///
    /// `None` means the probe did not run: a background probe whose settings could not
    /// be read sends nothing, because an unreadable document does not say whether the
    /// check is on. An explicit request still runs with the default URL and timeout.
    pub(super) async fn probe_connectivity(&self, origin: ProbeOrigin) -> Option<Connectivity> {
        let proxy = match self.platform.proxy_status().await {
            Ok(p) if p.running => p,
            _ => return Some(Connectivity::Unknown),
        };
        let state = match self.cached_state_shell().await {
            Ok(state) => state,
            Err(e) => {
                if origin == ProbeOrigin::Background {
                    ks_debug!(STATE_AREA, "background probe paused: {e}");
                    return None;
                }
                // The user asked for this check: measuring with the defaults beats
                // silently measuring nothing. Only settings are involved — no probe
                // runs "because the read failed".
                ks_debug!(STATE_AREA, "probing with default URL and timeout: {e}");
                None
            }
        };
        let url = state
            .as_ref()
            .and_then(|s| s.settings.delay_test_url.clone())
            .filter(|u| !u.is_empty())
            .unwrap_or_else(|| DEFAULT_DELAY_TEST_URL.to_owned());
        // The user's connectivity-check timeout; fall back to the default when the
        // state can't be read at all.
        let timeout = state
            .as_ref()
            .map(|s| s.settings.connectivity_check_timeout())
            .unwrap_or_else(|| Duration::from_millis(DEFAULT_CONNECTIVITY_CHECK_TIMEOUT_MS as u64));
        let t0 = Instant::now();
        match fetch_url(
            &url,
            FetchUrlOptions {
                mode: FetchMode::Proxy,
                proxy: Some(proxy),
                // The probe uses only that the request came back, never the body.
                max_body_bytes: Some(PROBE_BODY_CAP),
                body_mode: BodyMode::Count,
                ..Default::default()
            }
            .with_timeout_budget(timeout),
        )
        .await
        {
            Ok(_) => Some(Connectivity::Reachable {
                latency_ms: t0.elapsed().as_millis() as u64,
                checked_at_ms: crate::updater::now_ms() as u64,
            }),
            Err(e) => {
                // The UI shows only the capped reason; the chain says why the probe
                // itself could not run, which is the part that needs the log.
                ks_debug!(NET_AREA, "connectivity probe failed: {e:#}");
                // Root cause, capped — e.g. "connection timed out", "connection refused".
                let reason = e.to_string();
                let reason = reason.chars().take(120).collect::<String>();
                Some(Connectivity::Unreachable(reason))
            }
        }
    }

    /// Probe now and store the verdict, unless the data path was stopped or
    /// restarted while the probe ran (its answer would describe the old core), or a
    /// probe that started later already stored its answer (this one is older news).
    /// Returns the verdict and whether the stored one changed, so a caller only
    /// re-emits status when there's something new. A probe that did not run (see
    /// [`Self::probe_connectivity`]) stores nothing.
    pub(super) async fn probe_and_store(&self, origin: ProbeOrigin) -> (ProbeVerdict, bool) {
        let generation = self.data_path_generation.load(Ordering::SeqCst);
        let seq = self.probe_seq.fetch_add(1, Ordering::SeqCst) + 1;
        // The measured profile is captured before the probe: a switch during the
        // fetch must not relabel this verdict with the profile that started later.
        let profile_id = self.probed_profile().await;
        let Some(connectivity) = self.probe_connectivity(origin).await else {
            return (ProbeVerdict::default(), false);
        };
        let verdict = ProbeVerdict {
            profile_id,
            connectivity,
        };
        // Both checks and the store happen under the verdict lock, so two probes
        // finishing together can't interleave between the check and the write.
        let mut guard = self.connectivity.lock().unwrap();
        if self.data_path_generation.load(Ordering::SeqCst) != generation
            || seq < self.stored_probe_seq.load(Ordering::SeqCst)
        {
            return (verdict, false);
        }
        self.stored_probe_seq.store(seq, Ordering::SeqCst);
        if *guard == verdict {
            return (verdict, false);
        }
        *guard = verdict.clone();
        (verdict, true)
    }

    /// The profile a probe started now measures: the one this process started the
    /// running core with, else (a core still coming up, or one that outlived the
    /// process that started it) the saved active one.
    async fn probed_profile(&self) -> Option<String> {
        // A start in flight publishes its root first: probes reaching the
        // starting core attribute to it (a group names no profile), never to
        // whatever profile the saved selection currently names.
        if let Some(starting) = self.starting_root.lock().await.clone() {
            return starting.profile_id().map(str::to_owned);
        }
        // A running baseline this process started answers for itself: a group
        // root names no profile, and the saved selection must not borrow the
        // verdict (the user may have switched the saved selection to a
        // profile whose restart is still pending).
        if let Some(running) = self.running_config.lock().unwrap().clone() {
            return running.root.profile_id().map(str::to_owned);
        }
        // No baseline here, but the typed record may still name a group
        // root for the core that outlived its process: a group verdict is
        // anonymous, never borrowed from the saved active profile.
        if self
            .platform
            .running_root()
            .await
            .is_some_and(|root| root.is_group())
        {
            return None;
        }
        match self.cached_state_shell().await {
            Ok(state) => state.and_then(|s| s.active_id),
            Err(e) => {
                ks_debug!(STATE_AREA, "probe verdict names no profile: {e}");
                None
            }
        }
    }

    /// The profile the running core was started with, `None` while nothing runs.
    pub(super) fn running_profile_id(&self) -> Option<String> {
        self.running_config
            .lock()
            .unwrap()
            .as_ref()
            .and_then(|r| r.profile_id().map(str::to_owned))
    }

    /// Forget the last verdict (the data path went down or is being replaced). Bumps
    /// the generation so a probe still in flight can't store a stale answer.
    pub(super) fn reset_connectivity(&self) -> bool {
        self.data_path_generation.fetch_add(1, Ordering::SeqCst);
        let mut guard = self.connectivity.lock().unwrap();
        let changed = guard.connectivity != Connectivity::Unknown;
        *guard = ProbeVerdict::default();
        changed
    }

    /// Hand the stored verdict from `from` to `to`, a profile that runs the same core.
    pub(super) fn reassign_verdict(&self, from: &str, to: &str) {
        let mut verdict = self.connectivity.lock().unwrap();
        if verdict.profile_id.as_deref() == Some(from) {
            verdict.profile_id = Some(to.to_owned());
        }
    }

    pub(super) fn connectivity(&self) -> Connectivity {
        self.connectivity.lock().unwrap().connectivity.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn only_a_refused_connect_confirms_a_lost_endpoint() {
        // One socket owns the port from `bind` to the end of the test: a
        // probe-and-release allocation would leave a window in which a
        // parallel test could bind the freed port and turn the expected
        // refusal into a successful connect.
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = socket.local_addr().unwrap();

        // Refused: bound but not listening, so the endpoint rejects the
        // connection while the port stays reserved.
        match tokio::net::TcpStream::connect(addr).await {
            Ok(_) => panic!("connecting to a non-listening endpoint must fail"),
            Err(e) => assert_eq!(classify_connect_result(Err(e)), EndpointProbe::Refused),
        }

        // Listening: the same endpoint accepts once it starts listening.
        let listener = socket.listen(1024).unwrap();
        let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        assert_eq!(
            classify_connect_result(Ok(stream)),
            EndpointProbe::Listening
        );
        drop(listener);

        // Everything else — timeout, unreachable host, DNS/address
        // failures — is inconclusive evidence, never a confirmed loss.
        for kind in [
            std::io::ErrorKind::TimedOut,
            std::io::ErrorKind::HostUnreachable,
            std::io::ErrorKind::AddrNotAvailable,
            std::io::ErrorKind::InvalidInput,
        ] {
            assert_eq!(
                classify_connect_result(Err(std::io::Error::new(kind, "probe failed"))),
                EndpointProbe::Inconclusive,
                "{kind:?} must stay inconclusive"
            );
        }
    }
}
