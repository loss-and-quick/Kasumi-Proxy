//! Status assembly: the status frame, the connectivity overlay, and the event
//! stream both transports subscribe to.

use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use tokio::sync::broadcast;

use kasumi_core::contract::{ConnectionProbe, FetchMode, PushFrame, RunState, ServiceStatus};
use kasumi_core::proxy_group::ActiveTarget;
use kasumi_core::state::{DEFAULT_CONNECTIVITY_CHECK_TIMEOUT_MS, DEFAULT_DELAY_TEST_URL};

use crate::net::{BodyMode, FetchUrlOptions, PROBE_BODY_CAP, fetch_url};
use kasumi_log::{Area, ks_debug, ks_warn};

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
    },
    Unreachable(String),
}

/// A stored [`Connectivity`] and the profile whose core it measured. A profile
/// switch is saved before the restart that runs it, so the active profile can
/// briefly differ from the one the verdict describes.
#[derive(Debug, Clone, PartialEq, Default)]
pub(super) struct ProbeVerdict {
    pub profile_id: Option<String>,
    pub target: Option<ActiveTarget>,
    pub root_member_key: Option<String>,
    pub connectivity: Connectivity,
}

impl From<ProbeVerdict> for ConnectionProbe {
    fn from(v: ProbeVerdict) -> Self {
        Self {
            profile_id: v.profile_id,
            latency_ms: match v.connectivity {
                Connectivity::Reachable { latency_ms } => Some(latency_ms),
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
        let mut service = match self.platform.service_state().await {
            Ok(service) => service,
            // The caller gets no frame at all, so a probe that keeps failing looks
            // like a quiet daemon rather than a broken one.
            Err(e) => {
                ks_warn!(Area::Platform, "service state unavailable: {e}");
                return None;
            }
        };
        let state = crate::state::read_state_shell(&self.platform.paths().app_state).await;
        let check = state.as_ref().is_none_or(|s| s.settings.connectivity_check);
        let active_target = state.as_ref().and_then(|s| s.active_target.clone());
        let active_id = active_target.as_ref().and_then(|t| match t {
            kasumi_core::proxy_group::ActiveTarget::Profile { id } => Some(id.clone()),
            _ => None,
        });
        let mut latency_ms = None;
        // The platform reports process-truth (Connecting once the core is up). Refine
        // it with the latest connectivity probe of the active profile: a running core
        // that actually reaches the internet is Connected; one that can't is
        // NoInternet; before the first probe lands it stays Connecting. With the
        // check off there is no probe to wait for, so a running core counts as
        // Connected.
        if service.state == RunState::Connecting && service.engine.is_some() {
            if !check {
                service.state = RunState::Connected;
            } else {
                let verdict = self.connectivity.lock().unwrap().clone();
                let matches = if let Some(target) = &active_target {
                    if let Some(v_target) = &verdict.target {
                        if target == v_target {
                            match target {
                                ActiveTarget::ProxyGroup { id } => {
                                    let current_eff = self
                                        .running_config
                                        .lock()
                                        .unwrap()
                                        .as_ref()
                                        .and_then(|r| r.group_runtimes.get(id))
                                        .filter(|gr| !gr.stale)
                                        .and_then(|gr| gr.effective_member_key.clone());
                                    verdict.root_member_key.is_some()
                                        && verdict.root_member_key == current_eff
                                }
                                ActiveTarget::Profile { .. } => true,
                            }
                        } else {
                            false
                        }
                    } else {
                        verdict.profile_id == active_id
                    }
                } else {
                    false
                };

                if matches {
                    match verdict.connectivity {
                        Connectivity::Reachable { latency_ms: ms } => {
                            service.state = RunState::Connected;
                            latency_ms = Some(ms);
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
        let core = match service.engine {
            Some(kasumi_core::enums::CoreEngine::Xray) => self.cores.xray.clone(),
            Some(kasumi_core::enums::CoreEngine::SingBox) => self.cores.singbox.clone(),
            None => None,
        }
        .unwrap_or_default();

        let groups = if let Some(st) = &state {
            let runtimes = self
                .running_config
                .lock()
                .unwrap()
                .as_ref()
                .map(|r| r.group_runtimes.clone())
                .unwrap_or_default();

            st.proxy_groups
                .iter()
                .map(|g| {
                    if let Some(runtime) = runtimes.get(&g.id) {
                        runtime.clone()
                    } else {
                        kasumi_core::contract::GroupRuntime {
                            group_id: g.id.clone(),
                            desired_member_key: g.selected_member_key.clone(),
                            effective_member_key: None,
                            members: Vec::new(),
                            error: None,
                            stale: false,
                        }
                    }
                })
                .collect()
        } else {
            Vec::new()
        };

        Some(ServiceStatus {
            service,
            active_id,
            active_target,
            core,
            pending_restart: self.pending_restart.load(Ordering::SeqCst)
                || self.assets_stale.load(Ordering::SeqCst),
            latency_ms,
            groups,
        })
    }

    pub(super) async fn emit_status(&self) {
        if let Some(status) = self.current_status().await {
            let _ = self.events.send(PushFrame::Status { value: status });
        }
    }

    /// One end-to-end connectivity probe through the active core's SOCKS — the same
    /// fetch a real client would do, so it tells whether the proxy actually reaches
    /// the internet (Connected) or only looks up (NoInternet). Engine-agnostic.
    pub(super) async fn probe_connectivity(&self) -> Connectivity {
        let proxy = match self.platform.proxy_status().await {
            Ok(p) if p.running => p,
            _ => return Connectivity::Unknown,
        };
        let state = crate::state::read_state_shell(&self.platform.paths().app_state).await;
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
            Ok(_) => Connectivity::Reachable {
                latency_ms: t0.elapsed().as_millis() as u64,
            },
            Err(e) => {
                // The UI shows only the capped reason; the chain says why the probe
                // itself could not run, which is the part that needs the log.
                ks_debug!(Area::Net, "connectivity probe failed: {e:#}");
                // Root cause, capped — e.g. "connection timed out", "connection refused".
                let reason = e.to_string();
                let reason = reason.chars().take(120).collect::<String>();
                Connectivity::Unreachable(reason)
            }
        }
    }

    /// Probe now and store the verdict, unless the data path was stopped or
    /// restarted while the probe ran (its answer would describe the old core), or a
    /// probe that started later already stored its answer (this one is older news).
    /// Returns the verdict and whether the stored one changed, so a caller only
    /// re-emits status when there's something new.
    pub(super) async fn probe_and_store(&self) -> (ProbeVerdict, bool) {
        let generation = self.data_path_generation.load(Ordering::SeqCst);
        let seq = self.probe_seq.fetch_add(1, Ordering::SeqCst) + 1;
        let (target, profile_id, root_member_key) = self.probed_target().await;
        let verdict = ProbeVerdict {
            profile_id,
            target,
            root_member_key,
            connectivity: self.probe_connectivity().await,
        };
        // Both checks and the store happen under the verdict lock, so two probes
        // finishing together can't interleave between the check and the write.
        let mut guard = self.connectivity.lock().unwrap();
        if self.data_path_generation.load(Ordering::SeqCst) != generation
            || seq < self.stored_probe_seq.load(Ordering::SeqCst)
        {
            return (ProbeVerdict::default(), false);
        }
        self.stored_probe_seq.store(seq, Ordering::SeqCst);
        if *guard == verdict {
            return (verdict, false);
        }
        *guard = verdict.clone();
        (verdict, true)
    }

    /// The active target and profile a probe started now measures.
    async fn probed_target(&self) -> (Option<ActiveTarget>, Option<String>, Option<String>) {
        let running_snap = self.running_config.lock().unwrap().clone();
        if let Some(r) = running_snap {
            let target = Some(r.target.clone());
            let profile_id = r.target.profile_id().map(str::to_owned);
            let root_member_key = match &r.target {
                ActiveTarget::ProxyGroup { id } => r
                    .group_runtimes
                    .get(id)
                    .filter(|gr| !gr.stale)
                    .and_then(|gr| gr.effective_member_key.clone()),
                _ => None,
            };
            (target, profile_id, root_member_key)
        } else {
            let state = crate::state::read_state_shell(&self.platform.paths().app_state).await;
            let target = state.as_ref().and_then(|s| s.active_target.clone());
            let profile_id = target
                .as_ref()
                .and_then(|t| t.profile_id().map(str::to_owned));
            (target, profile_id, None)
        }
    }

    /// Reject in-flight probes without changing the identity of the running core.
    pub(super) fn invalidate_root_connectivity(&self) {
        let mut guard = self.connectivity.lock().unwrap();
        let seq = self.probe_seq.fetch_add(1, Ordering::SeqCst) + 1;
        self.stored_probe_seq.store(seq, Ordering::SeqCst);
        *guard = ProbeVerdict::default();
    }

    pub(super) fn reset_connectivity(&self) {
        self.data_path_generation.fetch_add(1, Ordering::SeqCst);
        self.invalidate_root_connectivity();
    }

    /// Hand the stored verdict from `from` to `to`, a profile that runs the same core.
    pub(super) fn reassign_verdict(&self, generation: u64, from: &str, to: &str) {
        let mut verdict = self.connectivity.lock().unwrap();
        if self.data_path_generation.load(Ordering::SeqCst) == generation
            && verdict.profile_id.as_deref() == Some(from)
        {
            verdict.profile_id = Some(to.to_owned());
            verdict.target = Some(ActiveTarget::profile(to));
        }
    }

    pub(super) fn connectivity(&self) -> Connectivity {
        self.connectivity.lock().unwrap().connectivity.clone()
    }
}
