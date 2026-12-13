//! Status assembly: the status frame, the connectivity overlay, and the event
//! stream both transports subscribe to.

use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use tokio::sync::broadcast;

use kasumi_core::contract::{
    ConnectionProbe, FetchMode, ProxyGroupRuntimeStatus, PushFrame, RunState, ServiceStatus,
};
use kasumi_core::proxy_group::ProxyGroupMode;
use kasumi_core::state::{DEFAULT_CONNECTIVITY_CHECK_TIMEOUT_MS, DEFAULT_DELAY_TEST_URL};

use crate::net::{BodyMode, FetchUrlOptions, PROBE_BODY_CAP, fetch_url};
use kasumi_log::{Area, ks_debug, ks_warn};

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
        let running_id = if service.engine.is_none() {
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
                let generation_group = match self.starting_root.lock().await.clone() {
                    Some(root) => root.group_id().is_some(),
                    None => self
                        .running_config
                        .lock()
                        .unwrap()
                        .as_ref()
                        .is_some_and(|r| r.root.group_id().is_some()),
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
            core,
            pending_restart: self.pending_restart.load(Ordering::SeqCst)
                || self.assets_stale.load(Ordering::SeqCst),
            latency_ms,
            latency_checked_at_ms,
            state_error,
            proxy_groups: self.proxy_group_statuses(core_live, run_generation),
        })
    }

    /// The running core's materialized Manual groups as the wire status
    /// carries them: desired beside proven-effective, with the failure
    /// that keeps them apart. Empty while nothing runs — a stopped group's
    /// desire lives in saved state alone and nothing is effective.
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
            .map(|group| ProxyGroupRuntimeStatus {
                group_id: group.group_id.clone(),
                mode: ProxyGroupMode::Manual,
                desired_member_key: group.desired_member_key.clone(),
                effective_member_key: if group.effective_known {
                    group.effective_member_key.clone()
                } else {
                    None
                },
                effective_known: group.effective_known,
                error: group.error.clone(),
            })
            .collect()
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
