//! Resolve the core engine for an active target and build its exact launch
//! config. Shared by the backend (to launch the core) and config-diffing
//! (restart-on-change).

use std::collections::BTreeMap;

use serde_json::Value;

use crate::core::resolve_core;
use crate::data_path_plan::{DataPathPlan, HostTraits, TunPlan};
use crate::enums::{CoreEngine, TunEngine};
use crate::group_compile::{
    CompiledGroups, CoreRoot, GroupBuildError, MaterializedGroup, compile_groups,
};
use crate::profile::{CustomOrigin, Profile};
use crate::proxy_group::ActiveTarget;
use crate::singbox_config::{SingboxBuildOpts, build_singbox_config_from};
use crate::state::{AdvancedSettings, ProxyGroup, ProxyMode, RoutingRule};
use crate::xray_config::build_xray_config_from;

/// The data-path plan and config JSON for an active target, mirroring what the
/// core is launched with.
#[derive(Debug, Clone, PartialEq)]
pub struct CoreConfig {
    pub plan: DataPathPlan,
    /// The TUN engine the settings resolve for this core, also when the plan runs
    /// no tun.
    pub tun: TunEngine,
    /// The built config as a JSON value (serialize to a string when writing it
    /// to disk; comparing values is order-independent for restart diffing).
    pub config: Value,
    /// The proxy groups the config materializes, by group id, with the native
    /// tags the running core knows them and their members by. Selection state is
    /// not part of the config: two builds that differ only in the saved Manual
    /// preference produce the same `config`.
    pub groups: BTreeMap<String, MaterializedGroup>,
}

impl CoreConfig {
    pub fn engine(&self) -> CoreEngine {
        self.plan.engine
    }
}

/// Everything a build reads: the active target and the state it resolves against.
#[derive(Debug, Clone)]
pub struct CoreBuildInput<'a> {
    /// What the data path runs: the active profile or proxy group.
    pub target: ActiveTarget,
    pub profiles: &'a [Profile],
    pub proxy_groups: &'a [ProxyGroup],
    /// The flat rules of the target's route
    /// ([`crate::route::resolve_route_for_target`]).
    pub rules: &'a [RoutingRule],
    pub settings: &'a AdvancedSettings,
    /// The platform's rule-set directory (sing-box only); pass `""` when only
    /// diffing configs.
    pub srs_dir: &'a str,
    pub host: HostTraits,
}

/// Build the launch config for `input.target`. A profile root runs on the core it
/// resolves to ([`resolve_core`]); a group root on the group's own engine, and so
/// does every group a routing rule names — one that runs on the other core is an
/// error, never a reroute through `proxy`. Only the root group and the groups the
/// route's rules name are materialized; an unrelated broken group in state
/// changes nothing here.
pub fn build_target_config(input: CoreBuildInput<'_>) -> Result<CoreConfig, String> {
    let CoreBuildInput {
        target,
        profiles,
        proxy_groups,
        rules,
        settings,
        srs_dir,
        host,
    } = input;
    let profile = match &target {
        ActiveTarget::Profile { id } => Some(
            profiles
                .iter()
                .find(|p| p.meta().id == *id)
                .ok_or_else(|| format!("profile not found: {id}"))?,
        ),
        ActiveTarget::ProxyGroup { .. } => None,
    };
    let engine = match profile {
        Some(p) => resolve_core(p, settings, profiles).map_err(|e| e.to_string())?,
        None => match &target {
            ActiveTarget::ProxyGroup { id } => proxy_groups
                .iter()
                .find(|g| g.id == *id)
                .map(|g| g.engine)
                .ok_or_else(|| GroupBuildError::NotFound { id: id.clone() }.to_string())?,
            ActiveTarget::Profile { .. } => unreachable!("a profile root has a profile"),
        },
    };
    // A user's own Xray config runs as written: none of our routing reaches it,
    // so none of its rule targets are materialized either.
    let own_config = matches!(
        profile,
        Some(Profile::Custom(c)) if c.origin == CustomOrigin::User
    );
    let mut groups = if own_config {
        CompiledGroups::default()
    } else {
        compile_groups(&target, engine, profiles, proxy_groups, rules, settings)
            .map_err(|e| e.to_string())?
    };
    if engine == CoreEngine::SingBox
        && let Some(root) = groups.root_mut()
    {
        // sing-box has no separate name for the root group's construct: the
        // selector/urltest itself is `proxy`.
        root.tag = "proxy".to_string();
    }
    let root = match (&target, profile) {
        (_, Some(p)) => CoreRoot::Profile(p),
        (ActiveTarget::ProxyGroup { id }, None) => CoreRoot::Group(
            groups
                .root()
                .ok_or_else(|| GroupBuildError::NotFound { id: id.clone() }.to_string())?,
        ),
        (ActiveTarget::Profile { .. }, None) => unreachable!("a profile root has a profile"),
    };
    let plan = DataPathPlan::resolve(engine, settings, host);
    let config = match engine {
        CoreEngine::SingBox => build_singbox_config_from(
            root,
            &groups,
            settings,
            rules,
            profiles,
            SingboxBuildOpts {
                // Only the native tun lives in the core's config; an external
                // engine or a non-tun mode leaves sing-box socks-only.
                no_tun: !matches!(plan.tun, TunPlan::Native { .. }),
                force_tun: matches!(plan.tun, TunPlan::Native { force_tun: true }),
                srs_dir,
            },
        )?,
        CoreEngine::Xray => build_xray_config_from(root, &groups, settings, rules, profiles)?,
    };
    Ok(CoreConfig {
        tun: crate::core::resolve_tun(engine, settings),
        plan,
        config,
        groups: groups.materialized(),
    })
}

/// Build the launch config for an active profile in a state with no proxy
/// groups. See [`build_target_config`] for a group root and for the groups a
/// routing rule names.
pub fn build_core_config(
    profile: &Profile,
    settings: &AdvancedSettings,
    routing_rules: &[RoutingRule],
    profiles: &[Profile],
    srs_dir: &str,
    host: HostTraits,
) -> Result<CoreConfig, String> {
    build_target_config(CoreBuildInput {
        target: ActiveTarget::profile(profile.meta().id.clone()),
        profiles,
        proxy_groups: &[],
        rules: routing_rules,
        settings,
        srs_dir,
        host,
    })
}

/// True when two resolved core configs differ — i.e. the core must be restarted.
/// A TUN-engine switch or a retuned external engine counts too: it changes how the
/// data-path is brought up even when the core config JSON is identical.
pub fn active_config_changed(prev: &CoreConfig, next: &CoreConfig) -> bool {
    prev.engine() != next.engine()
        || prev.tun != next.tun
        || prev.config != next.config
        || prev.plan.restart_key() != next.plan.restart_key()
}

/// What a settings mutation means for a running data path, decided against the
/// build + proxy mode it was started with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MutationEffect {
    /// The core config is unchanged and the mode moved within the non-tun family
    /// (proxy-only ↔ system ↔ pac): re-point the OS proxy live, no restart.
    LiveModeSwitch(ProxyMode),
    /// Whether the running data path still matches the saved settings — i.e. a
    /// restart is (`true`) or is no longer (`false`) needed to apply them.
    SetPending(bool),
}

/// Compare the running data path's build + mode against the ones the saved
/// settings now produce. Entering or leaving tun mode always needs a restart
/// (the tun device and routing are start-time constructs), as does any change
/// to the resolved core config; a mode move within the non-tun family is the
/// one live-applicable case.
pub fn mutation_effect(running: &CoreConfig, next: &CoreConfig) -> MutationEffect {
    let (running_mode, next_mode) = (running.plan.mode, next.plan.mode);
    let config_changed = active_config_changed(running, next);
    let tunness_changed = (running_mode == ProxyMode::Tun) != (next_mode == ProxyMode::Tun);
    if !config_changed && !tunness_changed && next_mode != running_mode {
        MutationEffect::LiveModeSwitch(next_mode)
    } else {
        MutationEffect::SetPending(config_changed || tunness_changed)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::data_path_plan::AppRouting;
    use crate::share::parse_share_link;

    const HOST: HostTraits = HostTraits {
        proxy_modes: true,
        app_routing: AppRouting::PerProcess,
        pinned_singbox_stack: None,
    };

    fn with_mode(c: &CoreConfig, mode: ProxyMode) -> CoreConfig {
        let mut c = c.clone();
        c.plan.mode = mode;
        c
    }

    #[test]
    fn dispatches_by_resolved_engine() {
        let s = AdvancedSettings::default();
        let xray = parse_share_link("vless://u@e.x:443?type=tcp&security=tls&sni=s", None).unwrap();
        let sb = parse_share_link("tuic://u:pw@t.ex:443?sni=t.ex", None).unwrap();

        let cx = build_core_config(&xray, &s, &[], std::slice::from_ref(&xray), "", HOST).unwrap();
        assert_eq!(cx.engine(), CoreEngine::Xray);
        assert!(cx.config["outbounds"].is_array());

        let cs = build_core_config(&sb, &s, &[], std::slice::from_ref(&sb), "", HOST).unwrap();
        assert_eq!(cs.engine(), CoreEngine::SingBox);
        assert!(cs.config["route"].is_object());
    }

    #[test]
    fn singbox_external_tun_is_socks_only() {
        let sb = parse_share_link("tuic://u:pw@t.ex:443?sni=t.ex", None).unwrap();
        let tun_inbounds = |c: &CoreConfig| {
            c.config["inbounds"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|i| i["type"] == "tun")
                .count()
        };

        // Default: sing-box keeps its native tun inbound.
        let s = AdvancedSettings::default();
        let native = build_core_config(&sb, &s, &[], std::slice::from_ref(&sb), "", HOST).unwrap();
        assert_eq!(native.tun, TunEngine::SingboxTun);
        assert_eq!(tun_inbounds(&native), 1);

        // tun2socks for sing-box → socks-only config, no tun inbound, mixed kept.
        let mut s2 = AdvancedSettings::default();
        s2.tun_by_core
            .insert(CoreEngine::SingBox, TunEngine::Tun2socks);
        let ext = build_core_config(&sb, &s2, &[], std::slice::from_ref(&sb), "", HOST).unwrap();
        assert_eq!(ext.tun, TunEngine::Tun2socks);
        assert_eq!(tun_inbounds(&ext), 0);
        assert!(
            ext.config["inbounds"]
                .as_array()
                .unwrap()
                .iter()
                .any(|i| i["type"] == "mixed")
        );
    }

    #[test]
    fn non_tun_proxy_mode_is_socks_only() {
        let sb = parse_share_link("tuic://u:pw@t.ex:443?sni=t.ex", None).unwrap();
        // Any non-tun mode drops the native tun inbound even for SingboxTun; the
        // local mixed inbound stays as the whole data path.
        for mode in [ProxyMode::ProxyOnly, ProxyMode::System, ProxyMode::Pac] {
            let s = AdvancedSettings {
                proxy_mode: mode,
                ..Default::default()
            };
            let c = build_core_config(&sb, &s, &[], std::slice::from_ref(&sb), "", HOST).unwrap();
            assert_eq!(c.tun, TunEngine::SingboxTun);
            let inbounds = c.config["inbounds"].as_array().unwrap();
            assert!(inbounds.iter().all(|i| i["type"] != "tun"), "{mode:?}");
            assert!(inbounds.iter().any(|i| i["type"] == "mixed"), "{mode:?}");
        }
    }

    #[test]
    fn change_detection() {
        let s = AdvancedSettings::default();
        let p = parse_share_link("vless://u@e.x:443?type=tcp&security=tls&sni=s", None).unwrap();
        let a = build_core_config(&p, &s, &[], std::slice::from_ref(&p), "", HOST).unwrap();
        let b = a.clone();
        assert!(!active_config_changed(&a, &b));

        let mut s2 = s.clone();
        s2.fragment = true; // changes the built config
        let c = build_core_config(&p, &s2, &[], std::slice::from_ref(&p), "", HOST).unwrap();
        assert!(active_config_changed(&a, &c));
    }

    #[test]
    fn external_tun_tuning_counts_as_change() {
        let p = parse_share_link("vless://u@e.x:443?type=tcp&security=tls&sni=s", None).unwrap();
        let build = |s: &AdvancedSettings| {
            build_core_config(&p, s, &[], std::slice::from_ref(&p), "", HOST).unwrap()
        };
        let s = AdvancedSettings::default();
        let base = build(&s);
        assert_eq!(
            base.plan.external().map(|e| &e.opts),
            Some(&s.tun_options())
        );

        // The xray config is identical, but tun2socks would start with other knobs.
        for edit in [
            |s: &mut AdvancedSettings| s.tun_mtu = 1280,
            |s: &mut AdvancedSettings| s.tun_tcp_buffer_size = 131_072,
            |s: &mut AdvancedSettings| s.tun_udp_rw_timeout_ms = 30_000,
        ] {
            let mut s2 = s.clone();
            edit(&mut s2);
            let next = build(&s2);
            assert_eq!(next.config, base.config);
            assert!(active_config_changed(&base, &next));
            assert_eq!(
                mutation_effect(
                    &with_mode(&base, ProxyMode::Tun),
                    &with_mode(&next, ProxyMode::Tun)
                ),
                MutationEffect::SetPending(true)
            );
        }
    }

    #[test]
    fn tun_tuning_without_an_external_engine_is_not_a_change() {
        let xray = parse_share_link("vless://u@e.x:443?type=tcp&security=tls&sni=s", None).unwrap();
        let sb = parse_share_link("tuic://u:pw@t.ex:443?sni=t.ex", None).unwrap();
        let retune = |s: &AdvancedSettings| AdvancedSettings {
            tun_tcp_buffer_size: 131_072,
            tun_connect_timeout_ms: 2_000,
            ..s.clone()
        };

        // No tun at all in a non-tun mode.
        let proxy_only = AdvancedSettings {
            proxy_mode: ProxyMode::ProxyOnly,
            ..Default::default()
        };
        let a = build_core_config(
            &xray,
            &proxy_only,
            &[],
            std::slice::from_ref(&xray),
            "",
            HOST,
        )
        .unwrap();
        let b = build_core_config(
            &xray,
            &retune(&proxy_only),
            &[],
            std::slice::from_ref(&xray),
            "",
            HOST,
        )
        .unwrap();
        assert_eq!(a.plan.external().map(|e| &e.opts), None);
        assert!(!active_config_changed(&a, &b));

        // sing-box owns its native tun; the external-engine knobs never reach it.
        let s = AdvancedSettings::default();
        let a = build_core_config(&sb, &s, &[], std::slice::from_ref(&sb), "", HOST).unwrap();
        let b =
            build_core_config(&sb, &retune(&s), &[], std::slice::from_ref(&sb), "", HOST).unwrap();
        assert_eq!(a.plan.external().map(|e| &e.opts), None);
        assert!(!active_config_changed(&a, &b));
    }

    #[test]
    fn mutation_effect_decides_live_apply_vs_pending() {
        let s = AdvancedSettings::default();
        let p = parse_share_link("vless://u@e.x:443?type=tcp&security=tls&sni=s", None).unwrap();
        let cfg = build_core_config(&p, &s, &[], std::slice::from_ref(&p), "", HOST).unwrap();

        // Identical build + mode: nothing is stale.
        assert_eq!(
            mutation_effect(
                &with_mode(&cfg, ProxyMode::Tun),
                &with_mode(&cfg, ProxyMode::Tun)
            ),
            MutationEffect::SetPending(false)
        );

        // A changed build needs a restart whatever the mode.
        let mut s2 = s.clone();
        s2.fragment = true;
        let changed = build_core_config(&p, &s2, &[], std::slice::from_ref(&p), "", HOST).unwrap();
        assert_eq!(
            mutation_effect(
                &with_mode(&cfg, ProxyMode::Tun),
                &with_mode(&changed, ProxyMode::Tun)
            ),
            MutationEffect::SetPending(true)
        );

        // Entering/leaving tun mode needs a restart even with an identical build.
        assert_eq!(
            mutation_effect(
                &with_mode(&cfg, ProxyMode::Tun),
                &with_mode(&cfg, ProxyMode::System)
            ),
            MutationEffect::SetPending(true)
        );
        assert_eq!(
            mutation_effect(
                &with_mode(&cfg, ProxyMode::ProxyOnly),
                &with_mode(&cfg, ProxyMode::Tun)
            ),
            MutationEffect::SetPending(true)
        );

        // Same build, mode moved within the non-tun family: live apply.
        assert_eq!(
            mutation_effect(
                &with_mode(&cfg, ProxyMode::ProxyOnly),
                &with_mode(&cfg, ProxyMode::System)
            ),
            MutationEffect::LiveModeSwitch(ProxyMode::System)
        );
        assert_eq!(
            mutation_effect(
                &with_mode(&cfg, ProxyMode::System),
                &with_mode(&cfg, ProxyMode::Pac)
            ),
            MutationEffect::LiveModeSwitch(ProxyMode::Pac)
        );

        // Config change + non-tun mode move: the restart wins over the live apply.
        assert_eq!(
            mutation_effect(
                &with_mode(&cfg, ProxyMode::ProxyOnly),
                &with_mode(&changed, ProxyMode::System)
            ),
            MutationEffect::SetPending(true)
        );
    }

    #[test]
    fn the_routing_in_front_of_a_helper_counts_as_change() {
        use crate::data_path_plan::AppRouting;
        use crate::state::{AppFilterMode, SingboxStack};

        let android = HostTraits {
            proxy_modes: false,
            app_routing: AppRouting::PerUid,
            pinned_singbox_stack: None,
        };
        let p = parse_share_link("vless://u@e.x:443?type=tcp&security=tls&sni=s", None).unwrap();
        let build = |s: &AdvancedSettings, host| {
            build_core_config(&p, s, &[], std::slice::from_ref(&p), "", host).unwrap()
        };
        let mut s = AdvancedSettings::default();
        s.tun_by_core
            .insert(CoreEngine::Xray, TunEngine::SingboxTun);
        let base = build(&s, android);

        // The xray config is identical, but the OS routing or the sidecar would change.
        for edit in [
            |s: &mut AdvancedSettings| {
                s.app_filter
                    .insert("org.game:10200".into(), AppFilterMode::ForceProxy);
            },
            |s: &mut AdvancedSettings| {
                s.app_filter
                    .insert("org.bank:10300".into(), AppFilterMode::Bypass);
            },
            |s: &mut AdvancedSettings| s.strict_route = true,
            |s: &mut AdvancedSettings| s.singbox_stack = SingboxStack::System,
        ] {
            let mut s2 = s.clone();
            edit(&mut s2);
            let next = build(&s2, android);
            assert_eq!(next.config, base.config);
            assert!(active_config_changed(&base, &next));
        }

        // A host that routes apps in the core has no uid routing to rebuild.
        let mut s2 = s.clone();
        s2.app_filter
            .insert("org.bank:10300".into(), AppFilterMode::Bypass);
        assert!(!active_config_changed(&build(&s, HOST), &build(&s2, HOST)));
    }

    #[test]
    fn engine_switch_counts_as_change() {
        // A switch of resolved engine is a restart trigger on its own, regardless
        // of how the two cores' config JSON compare.
        let s = AdvancedSettings::default();
        let xray = parse_share_link("vless://u@e.x:443?type=tcp&security=tls&sni=s", None).unwrap();
        let sb = parse_share_link("tuic://u:pw@t.ex:443?sni=t.ex", None).unwrap();
        let a = build_core_config(&xray, &s, &[], std::slice::from_ref(&xray), "", HOST).unwrap();
        let b = build_core_config(&sb, &s, &[], std::slice::from_ref(&sb), "", HOST).unwrap();
        assert_ne!(a.engine(), b.engine());
        assert!(active_config_changed(&a, &b));
    }
}
