//! Resolve the core engine for a profile and build its exact launch config.
//! Shared by the backend (to launch the core) and config-diffing
//! (restart-on-change).

use serde_json::Value;

use crate::app_process::sees_processes;
use crate::contract::{CoreResolution, resolve_tls_probe_descriptor};
use crate::core::{
    chain_forced_core, core_conflict, forced_core, preferred_core, resolve_core,
    rule_target_fallbacks, xray_only_settings,
};
use crate::data_path_plan::{DataPathPlan, HostTraits, TunPlan};
use crate::enums::{CoreEngine, TunEngine};
use crate::profile::Profile;
use crate::proxy_group::ActiveTarget;
use crate::routing_plan::{CompiledRoutingPlan, compile_routing_plan};
use crate::singbox_config::{SingboxBuildOpts, SingboxRoot, build_singbox_config_rooted};
use crate::state::{AdvancedSettings, AppState, ProxyMode, RoutingRule};
use crate::xray_config::{XrayRoot, build_xray_config_grouped};

/// The data-path plan and config JSON for a profile, mirroring what the core is
/// launched with.
#[derive(Clone, PartialEq)]
pub struct CoreConfig {
    pub plan: DataPathPlan,
    /// The TUN engine the settings resolve for this core, also when the plan runs
    /// no tun.
    pub tun: TunEngine,
    /// The built config as a JSON value (serialize to a string when writing it
    /// to disk; comparing values is order-independent for restart diffing).
    pub config: Value,
}

/// The config document carries profile credentials (UUIDs, passwords), so
/// a derived Debug would leak them into any log or panic that formats a
/// build. The plan and tun are safe to show; the document is not.
impl std::fmt::Debug for CoreConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CoreConfig")
            .field("plan", &self.plan)
            .field("tun", &self.tun)
            .field("config", &"<redacted>")
            .finish()
    }
}

impl CoreConfig {
    pub fn engine(&self) -> CoreEngine {
        self.plan.engine
    }

    /// A stable identity for this exact build: the engine, the resolved TUN
    /// engine, the plan and the config document, canonicalized. Two builds
    /// with the same hash are the same artifact; a verdict recorded against
    /// one hash must never be executed as a different build. The plan's
    /// runtime profile id is excluded: it is naming, not semantics — a
    /// subscription refresh can re-create the same profile under a fresh id,
    /// and the stable root binding lives in the judged record's validation,
    /// not in this hash. A proxy-group root projection stays in the hash: a
    /// group id is stable domain identity (never re-created by a refresh),
    /// so binding it here makes a swapped group root hash-visible. A
    /// serialization failure is an error, never an empty hash two different
    /// builds could accidentally share.
    pub fn semantic_hash(&self) -> Result<String, String> {
        use sha2::{Digest, Sha256};
        let mut plan = serde_json::to_value(&self.plan)
            .map_err(|e| format!("cannot serialize plan for hashing: {e}"))?;
        if let Some(obj) = plan.as_object_mut() {
            obj.remove("profileId");
            let profile_root = obj
                .get("activeTarget")
                .and_then(|target| target.get("kind"))
                .and_then(|kind| kind.as_str())
                == Some("profile");
            if profile_root {
                obj.remove("activeTarget");
            }
        }
        let canonical = serde_json::json!({
            "engine": self.engine(),
            "tun": self.tun,
            "plan": plan,
            "config": self.config,
        });
        let bytes = canonical_json_bytes(&canonical)?;
        let mut out = String::with_capacity(64);
        for b in Sha256::digest(&bytes) {
            out.push_str(&format!("{b:02x}"));
        }
        Ok(out)
    }
}

/// Serialize a value for hashing. Split out so the failure channel is testable
/// with a deliberately unserializable value: a real build's canonical form
/// serializes today, but a hash of empty bytes must never pass for one.
fn canonical_json_bytes<T: serde::Serialize>(value: &T) -> Result<Vec<u8>, String> {
    serde_json::to_vec(value).map_err(|e| format!("cannot serialize build for hashing: {e}"))
}

/// Build the launch config for a profile. `srs_dir` is the platform's rule-set
/// directory (sing-box only); pass `""` when only diffing configs.
///
/// This profile-only entry point has no compiled routing plan: a rule
/// targeting a proxy group fails closed in the builders. Launches that may
/// reference groups go through [`build_core_config_for_state`].
pub fn build_core_config(
    profile: &Profile,
    settings: &AdvancedSettings,
    routing_rules: &[RoutingRule],
    profiles: &[Profile],
    srs_dir: &str,
    host: HostTraits,
) -> Result<CoreConfig, String> {
    let engine = resolve_core(profile, settings, profiles).map_err(|e| e.to_string())?;
    build_with_root(
        Root::Profile(profile),
        None,
        engine,
        settings,
        routing_rules,
        profiles,
        srs_dir,
        host,
    )
}

/// Build the launch config for a state's active target: the active profile,
/// or the active proxy group when one is selected. `profile_override` builds
/// one named profile instead (config dumps, diagnostics), compiling only the
/// groups that profile's rules reference.
///
/// Reachability is decided here: only the root group and groups the chosen
/// route's rules target are compiled (structured rules count only in Rules
/// mode, matching where the builders consume them), so an unrelated broken
/// group never blocks the launch.
pub fn build_core_config_for_state(
    state: &AppState,
    profile_override: Option<&str>,
    srs_dir: &str,
    host: HostTraits,
) -> Result<CoreConfig, String> {
    build_for_state(state, profile_override, None, srs_dir, host)
}

/// Build the launch config for one named proxy group as the root, whatever
/// the state's active target is.
pub fn build_core_config_for_group(
    state: &AppState,
    group_id: &str,
    srs_dir: &str,
    host: HostTraits,
) -> Result<CoreConfig, String> {
    build_for_state(state, None, Some(group_id), srs_dir, host)
}

struct SelectedRoot<'a> {
    root: Root<'a>,
    engine: CoreEngine,
    rules: Vec<RoutingRule>,
    compile_active: Option<ActiveTarget>,
}

enum Root<'a> {
    Profile(&'a Profile),
    Group(String),
}

fn select_root<'a>(
    state: &'a AppState,
    profile_override: Option<&str>,
    forced_group: Option<&str>,
) -> Result<SelectedRoot<'a>, String> {
    let settings = &state.settings;
    let active = forced_group
        .map(ActiveTarget::proxy_group)
        .or_else(|| state.active_target.clone())
        .or_else(|| state.active_id.clone().map(ActiveTarget::profile));
    let (root, engine, rules, compile_active) = if let Some(id) = profile_override {
        let profile = state
            .profiles
            .iter()
            .find(|p| p.meta().id == id)
            .ok_or_else(|| format!("profile not found: {id}"))?;
        let engine = resolve_core(profile, settings, &state.profiles).map_err(|e| e.to_string())?;
        let rules = crate::route::resolve_route(state, profile);
        (
            Root::Profile(profile),
            engine,
            rules,
            Some(ActiveTarget::profile(id.to_string())),
        )
    } else {
        match &active {
            Some(ActiveTarget::ProxyGroup { id }) => {
                let group = crate::routing_plan::active_group(state, active.as_ref())
                    .ok_or_else(|| format!("active target targets a missing proxy group: {id}"))?;
                let rules = crate::route::resolve_default_route(state);
                (Root::Group(id.clone()), group.engine, rules, active.clone())
            }
            Some(ActiveTarget::Profile { id }) => {
                let profile = state
                    .profiles
                    .iter()
                    .find(|p| p.meta().id == *id)
                    .ok_or_else(|| format!("active profile not found: {id}"))?;
                let engine =
                    resolve_core(profile, settings, &state.profiles).map_err(|e| e.to_string())?;
                let rules = crate::route::resolve_route(state, profile);
                (Root::Profile(profile), engine, rules, active.clone())
            }
            None => return Err("no active profile or proxy group".to_string()),
        }
    };
    Ok(SelectedRoot {
        root,
        engine,
        rules,
        compile_active,
    })
}

/// The compiled routing plan a launch for `root` would build from this
/// state, without building its config: the same selection and reachability
/// rules decide it, so a caller materializing launch-only runtime state
/// (control endpoints, ports, secrets) derives that state from exactly the
/// groups the semantic config compiles — never from a second reachability
/// pass of its own.
pub fn compiled_routing_plan_for_root(
    state: &AppState,
    root: &ActiveTarget,
) -> Result<Option<CompiledRoutingPlan>, String> {
    let selected = match root {
        ActiveTarget::Profile { id } => select_root(state, Some(id.as_str()), None)?,
        ActiveTarget::ProxyGroup { id } => select_root(state, None, Some(id.as_str()))?,
    };
    compile_for(state, &selected)
}

fn compile_for(
    state: &AppState,
    selected: &SelectedRoot,
) -> Result<Option<CompiledRoutingPlan>, String> {
    let settings = &state.settings;
    let user_custom = matches!(
        &selected.root,
        Root::Profile(p) if matches!(p, Profile::Custom(c) if c.origin == crate::profile::CustomOrigin::User)
    );
    let rules_consumed = settings.routing_mode == crate::state::RoutingMode::Rules;
    if rules_consumed && !user_custom {
        let compiled = compile_routing_plan(
            state,
            selected.engine,
            selected.compile_active.as_ref(),
            &selected.rules,
        )
        .map_err(|e| e.to_string())?;
        if !compiled.is_empty()
            && matches!(&selected.root, Root::Profile(p) if matches!(p, Profile::Custom(_)))
        {
            return Err("proxy groups can't be combined with a custom profile launch".to_string());
        }
        return Ok(Some(compiled));
    }
    if matches!(selected.root, Root::Group(_)) {
        return Ok(Some(
            compile_routing_plan(
                state,
                selected.engine,
                selected.compile_active.as_ref(),
                &[],
            )
            .map_err(|e| e.to_string())?,
        ));
    }
    Ok(None)
}

/// The profiles of every proxy-group member the selected launch would
/// compile in — the reachable set only, so an unrelated group never needs
/// its members checked.
pub fn reachable_group_member_profiles(
    state: &AppState,
    profile_override: Option<&str>,
    forced_group: Option<&str>,
) -> Result<Vec<Profile>, String> {
    let selected = select_root(state, profile_override, forced_group)?;
    let Some(plan) = compile_for(state, &selected)? else {
        return Ok(Vec::new());
    };
    Ok(plan
        .groups
        .groups
        .iter()
        .flat_map(|g| g.members.iter())
        .filter_map(|m| {
            state
                .profiles
                .iter()
                .find(|p| p.meta().id == m.profile_id)
                .cloned()
        })
        .collect())
}

fn build_for_state(
    state: &AppState,
    profile_override: Option<&str>,
    forced_group: Option<&str>,
    srs_dir: &str,
    host: HostTraits,
) -> Result<CoreConfig, String> {
    let settings = &state.settings;
    let selected = select_root(state, profile_override, forced_group)?;
    let plan = compile_for(state, &selected)?;
    let SelectedRoot {
        root,
        engine,
        rules,
        ..
    } = selected;
    build_with_root(
        root,
        plan.as_ref(),
        engine,
        settings,
        &rules,
        &state.profiles,
        srs_dir,
        host,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_with_root(
    root: Root,
    plan: Option<&CompiledRoutingPlan>,
    engine: CoreEngine,
    settings: &AdvancedSettings,
    routing_rules: &[RoutingRule],
    profiles: &[Profile],
    srs_dir: &str,
    host: HostTraits,
) -> Result<CoreConfig, String> {
    let path_plan = DataPathPlan::resolve(engine, settings, host);
    let config = match engine {
        CoreEngine::SingBox => {
            let sb_root = match &root {
                Root::Profile(p) => SingboxRoot::Profile(p),
                Root::Group(id) => SingboxRoot::Group(
                    plan.and_then(|plan| plan.groups.by_id(id))
                        .expect("group root is compiled into the plan"),
                ),
            };
            build_singbox_config_rooted(
                sb_root,
                settings,
                routing_rules,
                profiles,
                SingboxBuildOpts {
                    no_tun: !matches!(path_plan.tun, TunPlan::Native { .. }),
                    force_tun: matches!(
                        path_plan.tun,
                        TunPlan::Native {
                            force_tun: true,
                            ..
                        }
                    ),
                    loopback_only: false,
                    no_private_bypass: !matches!(path_plan.tun, TunPlan::None)
                        && !settings.tun_bypass_lan,
                    srs_dir,
                },
                plan,
            )?
        }
        CoreEngine::Xray => {
            let x_root = match &root {
                Root::Profile(p) => XrayRoot::Profile(p),
                Root::Group(id) => XrayRoot::Group(
                    plan.and_then(|plan| plan.groups.by_id(id))
                        .expect("group root is compiled into the plan"),
                ),
            };
            build_xray_config_grouped(x_root, settings, routing_rules, profiles, plan)?
        }
    };
    Ok(CoreConfig {
        tun: crate::core::resolve_tun(engine, settings),
        plan: path_plan,
        config,
    })
}

/// True when two resolved core configs differ — i.e. the core must be restarted.
/// A TUN-engine switch or a retuned external engine counts too: it changes how the
/// data-path is brought up even when the core config JSON is identical.
pub fn active_config_changed(prev: &CoreConfig, next: &CoreConfig) -> bool {
    prev.engine() != next.engine()
        || prev.tun != next.tun
        || prev.config != next.config
        || prev.plan.tun != next.plan.tun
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

/// Resolve core selection, conflicts, fallbacks, and TLS probe descriptors for
/// `profiles` (which may be unsaved drafts standing in for their stored copies).
pub fn resolve_core_resolutions(
    profiles: &[Profile],
    stored_profiles: &[Profile],
    settings: &AdvancedSettings,
) -> Vec<CoreResolution> {
    let draft_ids: std::collections::HashSet<&str> =
        profiles.iter().map(|p| p.meta().id.as_str()).collect();
    let mut all: Vec<Profile> = stored_profiles
        .iter()
        .filter(|s| !draft_ids.contains(s.meta().id.as_str()))
        .cloned()
        .collect();
    all.extend(profiles.iter().cloned());
    profiles
        .iter()
        .map(|p| {
            let (resolved, forced, forced_by_hop, conflict) = match chain_forced_core(p, &all) {
                Ok(Some((engine, by))) => (
                    engine,
                    Some(engine),
                    (by.meta().id != p.meta().id).then(|| by.meta().remarks.clone()),
                    core_conflict(p),
                ),
                Ok(None) => (preferred_core(p, settings), None, None, core_conflict(p)),
                Err(c) => {
                    let own = forced_core(p);
                    let resolved = own.unwrap_or_else(|| preferred_core(p, settings));
                    (resolved, own, None, Some(c))
                }
            };
            let tls_descriptor = p
                .tls()
                .map(|_| resolve_tls_probe_descriptor(p, settings, &all));
            CoreResolution {
                resolved,
                forced,
                forced_by_hop,
                conflict,
                sees_processes: sees_processes(resolved, settings),
                rule_target_fallback: rule_target_fallbacks(p, &all),
                xray_only_settings: xray_only_settings(p),
                tls_descriptor,
            }
        })
        .collect()
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::data_path_plan::AppRouting;
    use crate::share::parse_share_link;

    const HOST: HostTraits = HostTraits {
        proxy_modes: true,
        app_routing: AppRouting::PerProcess,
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
    fn semantic_hash_identifies_the_exact_build() {
        let s = AdvancedSettings::default();
        let p = parse_share_link("vless://u@e.x:443?type=tcp&security=tls&sni=s", None).unwrap();
        let a = build_core_config(&p, &s, &[], std::slice::from_ref(&p), "", HOST).unwrap();
        assert_eq!(a.semantic_hash().unwrap().len(), 64);
        assert_eq!(a.semantic_hash(), a.clone().semantic_hash());

        let mut s2 = s.clone();
        s2.fragment = true;
        let c = build_core_config(&p, &s2, &[], std::slice::from_ref(&p), "", HOST).unwrap();
        assert_ne!(a.semantic_hash(), c.semantic_hash());

        // The runtime profile id is naming only: the same build under a
        // re-created id (subscription churn) hashes identically, while the
        // plan's ports — part of the artifact — still distinguish builds.
        let mut renamed = a.clone();
        renamed.plan = renamed.plan.for_profile("another-profile");
        assert_eq!(a.semantic_hash(), renamed.semantic_hash());
        let mut report = a.clone();
        report.plan.ports.socks += 1;
        assert_ne!(a.semantic_hash(), report.semantic_hash());
    }

    #[test]
    fn semantic_hash_binds_a_group_root_but_not_a_profile_id() {
        let s = AdvancedSettings::default();
        let p = parse_share_link("vless://u@e.x:443?type=tcp&sni=s#P", None).unwrap();
        let a = build_core_config(&p, &s, &[], std::slice::from_ref(&p), "", HOST).unwrap();

        // A profile root projection is naming only (ids churn on refresh):
        // the same build under another profile id or profile projection
        // hashes identically, as the legacy `profileId` always did.
        let mut renamed = a.clone();
        renamed.plan = renamed
            .plan
            .for_root(crate::proxy_group::ActiveTarget::profile("other"));
        assert_eq!(a.semantic_hash(), renamed.semantic_hash());

        // A proxy-group root is stable domain identity: naming another group
        // is a different artifact and must hash differently, so a record
        // whose root was swapped on disk cannot load under the old hash.
        let mut g1 = a.clone();
        g1.plan = g1
            .plan
            .for_root(crate::proxy_group::ActiveTarget::proxy_group("pg1"));
        let mut g2 = a.clone();
        g2.plan = g2
            .plan
            .for_root(crate::proxy_group::ActiveTarget::proxy_group("pg2"));
        assert_ne!(g1.semantic_hash(), g2.semantic_hash());
        assert_ne!(a.semantic_hash(), g1.semantic_hash());
    }

    #[test]
    fn debug_redacts_the_config_document() {
        // A TUIC profile carries a password in its built outbound; the
        // build's Debug form must never print the document.
        let p = parse_share_link("tuic://u:marker-secret@t.ex:443?sni=t.ex", None).unwrap();
        let s = AdvancedSettings::default();
        let built = build_core_config(&p, &s, &[], std::slice::from_ref(&p), "", HOST).unwrap();
        let shown = format!("{built:?}");
        assert!(!shown.contains("marker-secret"), "{shown}");
        assert!(shown.contains("<redacted>"), "{shown}");
    }

    #[test]
    fn canonical_json_bytes_surfaces_serialization_failure() {
        struct Unserializable;
        impl serde::Serialize for Unserializable {
            fn serialize<S: serde::Serializer>(&self, _serializer: S) -> Result<S::Ok, S::Error> {
                Err(serde::ser::Error::custom("refusing to serialize"))
            }
        }
        let err = canonical_json_bytes(&Unserializable).unwrap_err();
        assert!(err.contains("cannot serialize"), "{err}");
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
        use crate::state::AppFilterMode;

        let android = HostTraits {
            proxy_modes: false,
            app_routing: AppRouting::PerUid,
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

    #[test]
    fn toggling_tun_bypass_lan_triggers_restart_only_in_tun_mode() {
        let xray = parse_share_link("vless://u@e.x:443?type=tcp&security=tls&sni=s", None).unwrap();
        let sb = parse_share_link("tuic://u:pw@t.ex:443?sni=t.ex", None).unwrap();

        for profile in [&xray, &sb] {
            let s_on = AdvancedSettings {
                proxy_mode: ProxyMode::Tun,
                tun_bypass_lan: true,
                ..Default::default()
            };
            let s_off = AdvancedSettings {
                tun_bypass_lan: false,
                ..s_on.clone()
            };
            let a = build_core_config(profile, &s_on, &[], std::slice::from_ref(profile), "", HOST)
                .unwrap();
            let b = build_core_config(
                profile,
                &s_off,
                &[],
                std::slice::from_ref(profile),
                "",
                HOST,
            )
            .unwrap();
            assert!(active_config_changed(&a, &b));
            assert_eq!(mutation_effect(&a, &b), MutationEffect::SetPending(true));

            for mode in [ProxyMode::ProxyOnly, ProxyMode::System, ProxyMode::Pac] {
                let m_on = AdvancedSettings {
                    proxy_mode: mode,
                    tun_bypass_lan: true,
                    ..Default::default()
                };
                let m_off = AdvancedSettings {
                    tun_bypass_lan: false,
                    ..m_on.clone()
                };
                let ma =
                    build_core_config(profile, &m_on, &[], std::slice::from_ref(profile), "", HOST)
                        .unwrap();
                let mb = build_core_config(
                    profile,
                    &m_off,
                    &[],
                    std::slice::from_ref(profile),
                    "",
                    HOST,
                )
                .unwrap();
                assert!(!active_config_changed(&ma, &mb), "{mode:?}");
                assert_eq!(
                    mutation_effect(&ma, &mb),
                    MutationEffect::SetPending(false),
                    "{mode:?}"
                );
            }
        }
    }
}
