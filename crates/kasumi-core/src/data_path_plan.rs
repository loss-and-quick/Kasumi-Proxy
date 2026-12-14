//! What a data-path start brings up, decided once from the resolved core and the
//! settings. The shells execute a plan, and the state they record for the watchdog
//! and teardown is derived from it, so start and supervision read one decision.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::contract::RunState;
use crate::core::{owns_native_tun, resolve_tun};
use crate::data_path_state::{DataPathState, HelperSlot, TunSelection};
use crate::enums::{CoreEngine, TunEngine};
use crate::state::{
    AdvancedSettings, AppCaptureMode, AppFilterMode, DEFAULT_LOCAL_HTTP_PORT,
    DEFAULT_LOCAL_PAC_PORT, DEFAULT_LOCAL_SOCKS_PORT, ProxyMode, app_filter_uid, force_socks_port,
};
use crate::tun::TunOptions;

/// How a host enforces the per-app filter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppRouting {
    /// By uid in the OS routing (Android `iptables --uid-owner`), with a second tun
    /// for force-proxy apps.
    PerUid,
    /// By program in the core's own routing (desktop process rules).
    PerProcess,
}

/// The facts about a host that shape its data path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostTraits {
    /// The non-tun proxy modes are honoured; without them every start runs a tun.
    pub proxy_modes: bool,
    pub app_routing: AppRouting,
}

/// A host that honours every mode, for tests that only build configs.
#[cfg(test)]
pub(crate) const TEST_HOST: HostTraits = HostTraits {
    proxy_modes: true,
    app_routing: AppRouting::PerProcess,
};

impl HostTraits {
    pub fn effective_mode(self, saved: ProxyMode) -> ProxyMode {
        if self.proxy_modes {
            saved
        } else {
            ProxyMode::Tun
        }
    }
}

/// An external tun→socks engine in front of the core.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExternalTun {
    /// `SingboxTun` here is a sidecar sing-box, never the core's own tun.
    pub engine: TunEngine,
    pub opts: TunOptions,
    /// A second helper bridges the force-proxy tun.
    pub force_tun: bool,
    /// Keep private LAN subnets off the TUN via OS policy routing.
    pub bypass_lan: bool,
    /// The per-uid app filter the OS routing in front of the helper applies, on a
    /// host that routes apps by uid.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid_filter: Option<UidFilter>,
}

/// The per-uid app filter as the OS routing applies it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UidFilter {
    pub capture_mode: AppCaptureMode,
    /// `"pkg:uid"` → mode.
    pub entries: BTreeMap<String, AppFilterMode>,
    /// Kill-switch: capture every uid but root, not just system + apps.
    pub strict: bool,
}

/// The tun a data path runs.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum TunPlan {
    /// proxy-only / system / pac: the core's local inbounds are the data path.
    None,
    /// The sing-box core owns `tun-in`, plus `tun-force` when `force_tun`.
    #[serde(rename_all = "camelCase")]
    Native {
        force_tun: bool,
        bypass_lan: bool,
    },
    External(ExternalTun),
}

/// The local listeners the core and the OS proxy use.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalPorts {
    pub socks: u16,
    pub http: u16,
    pub force: u16,
    pub pac: u16,
}

impl LocalPorts {
    pub fn from_settings(s: &AdvancedSettings) -> Self {
        let socks = s.local_socks_port.unwrap_or(DEFAULT_LOCAL_SOCKS_PORT);
        let http = s.local_http_port.unwrap_or(DEFAULT_LOCAL_HTTP_PORT);
        Self {
            socks,
            http,
            force: force_socks_port(socks, http),
            pac: s.local_pac_port.unwrap_or(DEFAULT_LOCAL_PAC_PORT),
        }
    }
}

/// The runtime launch policies a platform applies around the core itself
/// (per-app capture carve-outs, TUN-excluded CIDRs), resolved from the same
/// settings snapshot the build came from. A start executes the policy its
/// plan carries; it never re-reads saved settings mid-start, so a judged
/// artifact's policy and an edit landing after its verdict cannot mix
/// generations inside one bring-up.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LaunchPolicy {
    pub app_filter: BTreeMap<String, AppFilterMode>,
    pub app_capture_mode: AppCaptureMode,
    pub strict_route: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tun_excludes: Vec<String>,
}

impl LaunchPolicy {
    pub fn from_settings(s: &AdvancedSettings) -> Self {
        Self {
            app_filter: s.app_filter.clone(),
            app_capture_mode: s.app_capture_mode,
            strict_route: s.strict_route,
            tun_excludes: s.tun_exclude_cidrs(),
        }
    }
}

/// Everything a start brings up, as one serializable value. Holds no paths: the
/// executor (possibly a privileged helper) resolves those itself.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DataPathPlan {
    pub engine: CoreEngine,
    /// Already normalized for the host (see [`HostTraits::effective_mode`]).
    pub mode: ProxyMode,
    pub tun: TunPlan,
    pub ports: LocalPorts,
    /// The profile this plan runs; a shell records it with the data path so a later
    /// process can tell what the core dials. `None` in a plan built without one,
    /// and for a proxy-group root (which names no single profile).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_id: Option<String>,
    /// The typed root this plan runs. A durable judged record binds its root
    /// against this projection: the semantic hash does not see a profile id,
    /// so without it a group root could be swapped on disk invisibly.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_target: Option<crate::proxy_group::ActiveTarget>,
    /// The launch policies resolved with this plan (see [`LaunchPolicy`]).
    /// `None` only on a plan deserialized from before the field existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<LaunchPolicy>,
    /// The launch-only config file a platform should start the core from,
    /// when this run materialized one (a proxy-group control endpoint
    /// lives there, never in the canonical semantic config). Set only on
    /// the throwaway plan clone handed to a start: judged artifacts,
    /// records and hashes are computed from plans that carry `None`, and
    /// the canonical config file stays the semantic document.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launch_config: Option<std::path::PathBuf>,
}

impl DataPathPlan {
    pub fn resolve(engine: CoreEngine, s: &AdvancedSettings, host: HostTraits) -> Self {
        let mode = host.effective_mode(s.proxy_mode);
        let tun_engine = resolve_tun(engine, s);
        let force_tun = host.app_routing == AppRouting::PerUid
            && s.app_filter
                .iter()
                .any(|(k, m)| *m == AppFilterMode::ForceProxy && app_filter_uid(k).is_some());
        let tun = if mode != ProxyMode::Tun {
            TunPlan::None
        } else if owns_native_tun(engine, tun_engine) {
            TunPlan::Native {
                force_tun,
                bypass_lan: s.tun_bypass_lan,
            }
        } else {
            TunPlan::External(ExternalTun {
                engine: tun_engine,
                opts: s.tun_options(),
                force_tun,
                bypass_lan: s.tun_bypass_lan,
                uid_filter: (host.app_routing == AppRouting::PerUid).then(|| UidFilter {
                    capture_mode: s.app_capture_mode,
                    entries: s.app_filter.clone(),
                    strict: s.strict_route,
                }),
            })
        };
        Self {
            engine,
            mode,
            tun,
            ports: LocalPorts::from_settings(s),
            profile_id: None,
            active_target: None,
            policy: Some(LaunchPolicy::from_settings(s)),
            launch_config: None,
        }
    }

    /// The plan for `profile_id`: the same build, naming the profile it runs.
    pub fn for_profile(self, profile_id: &str) -> Self {
        self.for_root(crate::proxy_group::ActiveTarget::profile(profile_id))
    }

    /// The plan for a typed root: the same build, naming the target it runs.
    /// A profile root also fills the legacy `profile_id` naming; a group root
    /// leaves it `None` because the group dials no single profile.
    pub fn for_root(mut self, root: crate::proxy_group::ActiveTarget) -> Self {
        self.profile_id = root.profile_id().map(str::to_owned);
        self.active_target = Some(root);
        self
    }

    pub fn external(&self) -> Option<&ExternalTun> {
        match &self.tun {
            TunPlan::External(ext) => Some(ext),
            _ => None,
        }
    }

    /// The record a start writes before bring-up; the watchdog and teardown read
    /// their expectations back from it.
    pub fn state(&self, run: RunState) -> DataPathState {
        let tun = match &self.tun {
            TunPlan::None => TunSelection::NoTun,
            TunPlan::Native { .. } => TunSelection::Engine(TunEngine::SingboxTun),
            TunPlan::External(ext) => TunSelection::Engine(ext.engine),
        };
        DataPathState {
            run,
            engine: Some(self.engine),
            tun,
            socks_port: self.ports.socks,
            http_port: self.ports.http,
            force_port: self.ports.force,
            force_tun: self.external().is_some_and(|e| e.force_tun),
            profile_id: self.profile_id.clone(),
            active_target: self.active_target.clone(),
            ..Default::default()
        }
    }

    /// The helper processes this plan brings up.
    pub fn helpers(&self) -> Vec<HelperSlot> {
        self.state(RunState::Connecting).helpers()
    }

    /// The HTTP port to point an OS proxy at: sing-box serves HTTP on its `mixed`
    /// socks inbound, xray on a separate `http-in`.
    pub fn os_proxy_http_port(&self) -> u16 {
        match self.engine {
            CoreEngine::SingBox => self.ports.socks,
            CoreEngine::Xray => self.ports.http,
        }
    }

    /// Whether the core accepts connections itself and so can see the program
    /// behind each; behind an external helper every connection comes from it.
    pub fn sees_processes(&self) -> bool {
        self.external().is_none()
    }

    /// What of the plan, beyond the core config itself, needs a restart to change:
    /// everything about an external helper and the OS routing in front of it.
    pub(crate) fn restart_key(&self) -> Option<&ExternalTun> {
        self.external()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::data_path_state::TunSlot;

    const ANDROID: HostTraits = HostTraits {
        proxy_modes: false,
        app_routing: AppRouting::PerUid,
    };
    const DESKTOP: HostTraits = HostTraits {
        proxy_modes: true,
        app_routing: AppRouting::PerProcess,
    };

    fn settings(tun: TunEngine, mode: ProxyMode) -> AdvancedSettings {
        let mut s = AdvancedSettings {
            proxy_mode: mode,
            ..Default::default()
        };
        s.tun_by_core.insert(CoreEngine::Xray, tun);
        s.tun_by_core.insert(CoreEngine::SingBox, tun);
        s
    }

    #[test]
    fn only_singbox_on_its_own_tun_is_native() {
        let s = settings(TunEngine::SingboxTun, ProxyMode::Tun);
        let native = DataPathPlan::resolve(CoreEngine::SingBox, &s, ANDROID);
        assert_eq!(
            native.tun,
            TunPlan::Native {
                force_tun: false,
                bypass_lan: true,
            }
        );
        let sidecar = DataPathPlan::resolve(CoreEngine::Xray, &s, ANDROID);
        assert_eq!(
            sidecar.external().map(|e| e.engine),
            Some(TunEngine::SingboxTun)
        );
        let s = settings(TunEngine::Hev, ProxyMode::Tun);
        let hev = DataPathPlan::resolve(CoreEngine::SingBox, &s, ANDROID);
        assert_eq!(hev.external().map(|e| e.engine), Some(TunEngine::Hev));
    }

    #[test]
    fn a_host_without_proxy_modes_always_runs_a_tun() {
        let s = settings(TunEngine::Tun2socks, ProxyMode::System);
        let android = DataPathPlan::resolve(CoreEngine::Xray, &s, ANDROID);
        assert_eq!(android.mode, ProxyMode::Tun);
        assert!(android.external().is_some());
        let desktop = DataPathPlan::resolve(CoreEngine::Xray, &s, DESKTOP);
        assert_eq!(desktop.mode, ProxyMode::System);
        assert_eq!(desktop.tun, TunPlan::None);
        assert_eq!(desktop.state(RunState::Connecting).tun, TunSelection::NoTun);
    }

    #[test]
    fn force_tun_needs_a_uid_entry_on_a_per_uid_host() {
        let mut s = settings(TunEngine::Tun2socks, ProxyMode::Tun);
        s.app_filter
            .insert("exe:/usr/bin/curl".into(), AppFilterMode::ForceProxy);
        let plan = DataPathPlan::resolve(CoreEngine::Xray, &s, ANDROID);
        assert!(!plan.external().unwrap().force_tun);
        s.app_filter
            .insert("org.game:10200".into(), AppFilterMode::ForceProxy);
        let plan = DataPathPlan::resolve(CoreEngine::Xray, &s, ANDROID);
        assert!(plan.external().unwrap().force_tun);
        let slots: Vec<_> = plan.helpers().iter().map(|h| h.slot).collect();
        assert_eq!(slots, [TunSlot::Main, TunSlot::Force]);
        // Desktop routes programs in the core, never through a second tun.
        let plan = DataPathPlan::resolve(CoreEngine::Xray, &s, DESKTOP);
        assert!(!plan.external().unwrap().force_tun);
    }

    #[test]
    fn os_proxy_http_follows_the_inbound_layout() {
        let s = AdvancedSettings {
            local_socks_port: Some(2000),
            local_http_port: Some(2002),
            ..Default::default()
        };
        let xray = DataPathPlan::resolve(CoreEngine::Xray, &s, DESKTOP);
        assert_eq!(xray.os_proxy_http_port(), 2002);
        assert_eq!(xray.ports.force, 2003);
        let sing_box = DataPathPlan::resolve(CoreEngine::SingBox, &s, DESKTOP);
        assert_eq!(sing_box.os_proxy_http_port(), 2000);
    }

    #[test]
    fn plan_round_trips() {
        let mut s = settings(TunEngine::Hev, ProxyMode::Tun);
        s.app_filter
            .insert("org.game:10200".into(), AppFilterMode::ForceProxy);
        let plan = DataPathPlan::resolve(CoreEngine::Xray, &s, ANDROID);
        let line = serde_json::to_string(&plan).unwrap();
        assert!(!line.contains('\n'));
        assert_eq!(serde_json::from_str::<DataPathPlan>(&line).unwrap(), plan);
    }

    #[test]
    fn bypass_lan_propagates_to_native_and_external_tun_plans() {
        let mut s = settings(TunEngine::SingboxTun, ProxyMode::Tun);
        s.tun_bypass_lan = false;
        let native = DataPathPlan::resolve(CoreEngine::SingBox, &s, DESKTOP);
        assert_eq!(
            native.tun,
            TunPlan::Native {
                force_tun: false,
                bypass_lan: false,
            }
        );

        let ext = DataPathPlan::resolve(CoreEngine::Xray, &s, DESKTOP);
        assert!(!ext.external().unwrap().bypass_lan);

        s.proxy_mode = ProxyMode::System;
        let non_tun = DataPathPlan::resolve(CoreEngine::SingBox, &s, DESKTOP);
        assert_eq!(non_tun.tun, TunPlan::None);
    }
}
