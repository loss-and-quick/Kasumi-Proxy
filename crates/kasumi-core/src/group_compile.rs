//! Collecting the proxy groups a core config materializes.
//!
//! Only the groups a build needs are compiled: the active root and every group
//! a routing rule of its route names. An unrelated broken group in state can
//! therefore never stop a start. A compiled group names the members the config
//! carries, each with the native tag the config builders emit it under, and
//! every member's full proxy chain, already checked to build on the group's
//! engine. The builders do the lowering ([`crate::singbox_config`],
//! [`crate::xray_config`]); this module decides what they lower.
//!
//! Nothing here reads the saved Manual selection into what a config contains:
//! a group's members come out in their stored order whether or not a member is
//! selected, so selecting a member is never a config change.

use std::collections::BTreeMap;

use crate::chain::chain_hops;
use crate::contract::CoreConflict;
use crate::core::{can_profile_build_on_engine, chain_forced_core, default_core_for, forced_core};
use crate::enums::{CoreEngine, wire_value};
use crate::profile::Profile;
use crate::provider_graph::{parse_duration_string, validate_probe_url};
use crate::proxy_group::{
    ActiveTarget, ProxyGroup, ProxyGroupMember, ProxyGroupMode, RouteTarget, SingboxGroupOptions,
    native_group_tag, native_member_tag,
};
use crate::state::{
    AdvancedSettings, MAX_GROUP_PROBE_INTERVAL_SECS, MIN_GROUP_PROBE_INTERVAL_SECS, RoutingMode,
    RoutingRule,
};

/// Build-safety bound on the outbounds a config carries for groups: members plus
/// their chain hops. Generous, and not a user-facing limit.
pub const MAX_MATERIALIZED_NODES: usize = 4096;

/// Why a proxy group can't be materialized into a core config.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GroupBuildError {
    NotFound {
        id: String,
    },
    EngineMismatch {
        group_id: String,
        group_engine: CoreEngine,
        root_engine: CoreEngine,
    },
    NoAvailableMembers {
        group_id: String,
    },
    DuplicateMemberKey {
        group_id: String,
        key: String,
    },
    NodeLimitExceeded {
        count: usize,
    },
    InvalidProbeUrl {
        group_id: String,
    },
    InvalidProbeInterval {
        group_id: String,
    },
    SelectedMemberUnavailable {
        group_id: String,
        key: String,
    },
    InvalidDuration {
        group_id: String,
        field: &'static str,
    },
    /// A provider config brings its own observatory, and xray runs one: an
    /// auto-latency group, which needs it, can't be added beside that.
    ProviderObservatoryConflict,
}

impl std::fmt::Display for GroupBuildError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotFound { id } => write!(f, "proxy group \"{id}\" not found"),
            Self::EngineMismatch {
                group_id,
                group_engine,
                root_engine,
            } => write!(
                f,
                "proxy group \"{group_id}\" runs on {}, but only a {} config can \
                 route through it",
                wire_value(group_engine),
                wire_value(root_engine)
            ),
            Self::NoAvailableMembers { group_id } => write!(
                f,
                "proxy group \"{group_id}\" has no member this core can run"
            ),
            Self::DuplicateMemberKey { group_id, key } => {
                write!(
                    f,
                    "proxy group \"{group_id}\" has two members keyed \"{key}\""
                )
            }
            Self::NodeLimitExceeded { count } => write!(
                f,
                "proxy groups would need {count} outbounds, more than the \
                 {MAX_MATERIALIZED_NODES} a config can carry"
            ),
            Self::InvalidProbeUrl { group_id } => write!(
                f,
                "proxy group \"{group_id}\": the probe URL is not a valid http(s) URL"
            ),
            Self::InvalidProbeInterval { group_id } => write!(
                f,
                "proxy group \"{group_id}\": the probe interval must be between \
                 {MIN_GROUP_PROBE_INTERVAL_SECS} and {MAX_GROUP_PROBE_INTERVAL_SECS} seconds"
            ),
            Self::SelectedMemberUnavailable { group_id, key } => write!(
                f,
                "proxy group \"{group_id}\": selected member \"{key}\" is not available"
            ),
            Self::InvalidDuration { group_id, field } => write!(
                f,
                "proxy group \"{group_id}\": \"{field}\" is not a valid duration"
            ),
            Self::ProviderObservatoryConflict => write!(
                f,
                "an auto-latency proxy group needs the config's observatory, which the \
                 active provider config already runs its own"
            ),
        }
    }
}

impl std::error::Error for GroupBuildError {}

/// Why a group member can't be materialized on an engine. Such a member is left
/// out of the config (and shown as unavailable) rather than failing the group;
/// a group with no member left is the error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MemberUnavailable {
    /// Nothing resolves for it: its profile was deleted, or hasn't come back
    /// from a subscription refresh yet.
    Missing,
    /// A custom multi-outbound config, which is never a group member.
    Custom,
    /// No core can run the profile, or its chain, as configured.
    CantStart { conflict: CoreConflict },
    /// The profile, or a hop of its chain, needs another engine than the
    /// group's.
    NeedsEngine(CoreEngine),
    /// The proxy chain is broken: a missing hop, a loop, or a custom hop.
    BrokenChain(String),
}

impl std::fmt::Display for MemberUnavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Missing => f.write_str("its profile is missing"),
            Self::Custom => f.write_str("a custom config can't be a group member"),
            Self::CantStart { conflict } => write!(f, "{conflict}"),
            Self::NeedsEngine(engine) => {
                write!(f, "it needs the {} core", wire_value(engine))
            }
            Self::BrokenChain(reason) => write!(f, "{reason}"),
        }
    }
}

/// The engine a profile's chain pins it to, else the one its own capabilities
/// pin it to, else the protocol default: what to report when a member can't
/// build on the group's engine.
fn needed_engine(p: &Profile, profiles: &[Profile]) -> CoreEngine {
    chain_forced_core(p, profiles)
        .ok()
        .flatten()
        .map(|(engine, _)| engine)
        .or_else(|| forced_core(p))
        .unwrap_or_else(|| default_core_for(p.protocol()))
}

/// Why one profile of a chain (the member or a hop) can't be built on `engine`:
/// the negation of [`can_profile_build_on_engine`], with the reason.
fn profile_unavailable(
    p: &Profile,
    profiles: &[Profile],
    engine: CoreEngine,
) -> Option<MemberUnavailable> {
    if can_profile_build_on_engine(p, profiles, engine) {
        return None;
    }
    if matches!(p, Profile::Custom(_)) {
        return Some(MemberUnavailable::Custom);
    }
    if let Some(conflict) = crate::core::core_conflict(p) {
        return Some(MemberUnavailable::CantStart { conflict });
    }
    match chain_forced_core(p, profiles) {
        Err(conflict) => Some(MemberUnavailable::CantStart { conflict }),
        _ => Some(MemberUnavailable::NeedsEngine(needed_engine(p, profiles))),
    }
}

/// Why `member` can't be materialized on `engine`, if it can't. A member is
/// available when its profile resolves, and it and every hop of its chain can
/// be built on the engine with the actual outbound builders — the same check
/// the config builders make, so readiness and the build never disagree.
pub fn unavailable_member(
    member: &ProxyGroupMember,
    profiles: &[Profile],
    engine: CoreEngine,
) -> Option<MemberUnavailable> {
    let profile = profiles
        .iter()
        .find(|p| Some(p.meta().id.as_str()) == member.profile_id.as_deref());
    let Some(profile) = profile else {
        return Some(MemberUnavailable::Missing);
    };
    let unavailable = profile_unavailable(profile, profiles, engine);
    if unavailable.is_some() {
        return unavailable;
    }
    match chain_hops(profile, profiles) {
        Err(reason) => Some(MemberUnavailable::BrokenChain(reason)),
        Ok(hops) => hops
            .iter()
            .find_map(|hop| profile_unavailable(hop, profiles, engine)),
    }
}

/// A group member as the config carries it.
#[derive(Debug, Clone, PartialEq)]
pub struct CompiledMember {
    /// The group-local stable key.
    pub key: String,
    /// The native tag of the member's outbound (a sing-box endpoint for WireGuard).
    pub tag: String,
    /// The profile the member resolves to.
    pub profile: Profile,
    /// The member's proxy chain, nearest first ([`chain_hops`]); every hop
    /// builds on the group's engine.
    pub chain: Vec<Profile>,
}

/// A proxy group as the config builders materialize it.
#[derive(Debug, Clone, PartialEq)]
pub struct CompiledGroup {
    pub id: String,
    pub engine: CoreEngine,
    pub mode: ProxyGroupMode,
    /// The native tag of the group's own construct: a sing-box selector or
    /// urltest, an Xray balancer. The root group of a sing-box config is tagged
    /// `proxy`, since the core has nothing else to name it by and `proxy` is what
    /// everything else points at.
    pub tag: String,
    /// Whether `proxy` — the force inbound, DNS via proxy, the final route — is
    /// this group.
    pub is_root: bool,
    /// The members the config carries, in their stored order.
    pub members: Vec<CompiledMember>,
    /// The saved Manual preference, whether or not it names an available member.
    pub selected_member_key: Option<String>,
    /// The provider's sing-box urltest options, for an imported sing-box group.
    pub singbox_options: Option<SingboxGroupOptions>,
}

/// The groups a build materializes.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct CompiledGroups {
    /// The root group first, then every group a routing rule names, in the
    /// order the rules name them.
    pub groups: Vec<CompiledGroup>,
}

/// What a core config's `proxy` is: the active profile, or the active group.
#[derive(Debug, Clone, Copy)]
pub enum CoreRoot<'a> {
    Profile(&'a Profile),
    Group(&'a CompiledGroup),
}

impl CompiledGroups {
    pub fn get(&self, id: &str) -> Option<&CompiledGroup> {
        self.groups.iter().find(|g| g.id == id)
    }

    /// The active group, when the build is rooted at one.
    pub fn root(&self) -> Option<&CompiledGroup> {
        self.groups.iter().find(|g| g.is_root)
    }

    pub fn root_mut(&mut self) -> Option<&mut CompiledGroup> {
        self.groups.iter_mut().find(|g| g.is_root)
    }

    /// The native tag of group `id`, if the build materializes it.
    pub fn tag_of(&self, id: &str) -> Option<&str> {
        let clean = id.strip_prefix("group:").unwrap_or(id);
        self.get(clean).map(|g| g.tag.as_str())
    }

    /// Whether any group picks its member by native latency.
    pub fn has_auto(&self) -> bool {
        self.groups
            .iter()
            .any(|g| g.mode == ProxyGroupMode::AutoLatency)
    }

    /// Every member of every auto-latency group: the subjects of the one Xray
    /// observatory.
    pub fn auto_members(&self) -> impl Iterator<Item = &CompiledMember> {
        self.groups
            .iter()
            .filter(|g| g.mode == ProxyGroupMode::AutoLatency)
            .flat_map(|g| g.members.iter())
    }

    /// The runtime view of these groups: what the control plane of a running
    /// core addresses them and their members by.
    pub fn materialized(&self) -> BTreeMap<String, MaterializedGroup> {
        self.groups
            .iter()
            .map(|g| {
                (
                    g.id.clone(),
                    MaterializedGroup {
                        id: g.id.clone(),
                        engine: g.engine,
                        mode: g.mode,
                        tag: g.tag.clone(),
                        is_root: g.is_root,
                        members: g
                            .members
                            .iter()
                            .map(|m| MaterializedMember {
                                key: m.key.clone(),
                                profile_id: m.profile.meta().id.clone(),
                                tag: m.tag.clone(),
                            })
                            .collect(),
                        selected_member_key: g.selected_member_key.clone(),
                    },
                )
            })
            .collect()
    }
}

/// A materialized proxy group of a built config, for the runtime control plane.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MaterializedGroup {
    pub id: String,
    pub engine: CoreEngine,
    pub mode: ProxyGroupMode,
    /// The tag the core knows the group by (sing-box `GET /proxies/{tag}`,
    /// Xray `balancerTag`).
    pub tag: String,
    pub is_root: bool,
    pub members: Vec<MaterializedMember>,
    /// The saved Manual preference; compilation guarantees it names a carried member.
    pub selected_member_key: Option<String>,
}

impl MaterializedGroup {
    /// The member a start makes effective before any live selection: the saved
    /// preference, or the first member only when no preference exists.
    pub fn initial_member(&self) -> Option<&MaterializedMember> {
        match self.selected_member_key.as_deref() {
            Some(key) => self.members.iter().find(|m| m.key == key),
            None => self.members.first(),
        }
    }
}

/// A materialized group member.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MaterializedMember {
    pub key: String,
    pub profile_id: String,
    /// The native tag of the member's outbound.
    pub tag: String,
}

pub fn compile_groups(
    target: &ActiveTarget,
    engine: CoreEngine,
    profiles: &[Profile],
    proxy_groups: &[ProxyGroup],
    rules: &[RoutingRule],
    settings: &AdvancedSettings,
) -> Result<CompiledGroups, GroupBuildError> {
    let mut out = CompiledGroups::default();
    if let ActiveTarget::ProxyGroup { id } = target {
        out.groups
            .push(compile_group(id, true, engine, profiles, proxy_groups)?);
    }
    if settings.routing_mode == RoutingMode::Rules {
        for rule in rules.iter().filter(|r| r.enabled) {
            if let RouteTarget::ProxyGroup { id } = &rule.target
                && out.get(id).is_none()
            {
                out.groups
                    .push(compile_group(id, false, engine, profiles, proxy_groups)?);
            }
        }
    }
    for group in out
        .groups
        .iter()
        .filter(|g| g.mode == ProxyGroupMode::AutoLatency)
    {
        if !validate_probe_url(probe_url(group, settings)) {
            return Err(GroupBuildError::InvalidProbeUrl {
                group_id: group.id.clone(),
            });
        }
    }
    Ok(out)
}

fn compile_group(
    id: &str,
    is_root: bool,
    engine: CoreEngine,
    profiles: &[Profile],
    proxy_groups: &[ProxyGroup],
) -> Result<CompiledGroup, GroupBuildError> {
    let Some(group) = proxy_groups.iter().find(|g| g.id == id) else {
        return Err(GroupBuildError::NotFound { id: id.into() });
    };
    if group.engine != engine {
        return Err(GroupBuildError::EngineMismatch {
            group_id: id.into(),
            group_engine: group.engine,
            root_engine: engine,
        });
    }
    let mut members = Vec::new();
    let mut keys = std::collections::HashSet::new();
    for member in &group.members {
        if !keys.insert(member.key.as_str()) {
            return Err(GroupBuildError::DuplicateMemberKey {
                group_id: id.into(),
                key: member.key.clone(),
            });
        }
        if unavailable_member(member, profiles, engine).is_some() {
            continue;
        }
        // Checked available above: the profile resolves and the chain builds.
        let profile = profiles
            .iter()
            .find(|p| Some(p.meta().id.as_str()) == member.profile_id.as_deref())
            .cloned()
            .ok_or_else(|| GroupBuildError::NoAvailableMembers {
                group_id: id.into(),
            })?;
        let chain = chain_hops(&profile, profiles)
            .map(|hops| hops.into_iter().cloned().collect())
            .map_err(|_| GroupBuildError::NoAvailableMembers {
                group_id: id.into(),
            })?;
        members.push(CompiledMember {
            key: member.key.clone(),
            tag: native_member_tag(id, &member.key),
            profile,
            chain,
        });
    }
    if members.is_empty() {
        return Err(GroupBuildError::NoAvailableMembers {
            group_id: id.into(),
        });
    }
    if group.mode == ProxyGroupMode::Manual
        && let Some(key) = group.selected_member_key.as_deref()
        && !members.iter().any(|m| m.key == key)
    {
        return Err(GroupBuildError::SelectedMemberUnavailable {
            group_id: id.into(),
            key: key.into(),
        });
    }
    if engine == CoreEngine::SingBox {
        check_singbox_options(id, group.singbox_options.as_ref())?;
    }
    Ok(CompiledGroup {
        id: id.into(),
        engine,
        mode: group.mode,
        tag: native_group_tag(id),
        is_root,
        members,
        selected_member_key: group.selected_member_key.clone(),
        singbox_options: group.singbox_options.clone(),
    })
}

/// An imported group's urltest options must be values sing-box accepts: a
/// public http(s) probe URL, durations where durations go, and a probe interval
/// inside the global bounds.
fn check_singbox_options(
    group_id: &str,
    options: Option<&SingboxGroupOptions>,
) -> Result<(), GroupBuildError> {
    let Some(options) = options else {
        return Ok(());
    };
    if let Some(url) = &options.url
        && !validate_probe_url(url)
    {
        return Err(GroupBuildError::InvalidProbeUrl {
            group_id: group_id.into(),
        });
    }
    for (field, value) in [
        ("interval", &options.interval),
        ("idle_timeout", &options.idle_timeout),
    ] {
        let Some(value) = value else {
            continue;
        };
        let Some(duration) = parse_duration_string(value) else {
            return Err(GroupBuildError::InvalidDuration {
                group_id: group_id.into(),
                field,
            });
        };
        let secs = i64::try_from(duration.as_secs()).unwrap_or(i64::MAX);
        if field == "interval"
            && !(MIN_GROUP_PROBE_INTERVAL_SECS..=MAX_GROUP_PROBE_INTERVAL_SECS).contains(&secs)
        {
            return Err(GroupBuildError::InvalidProbeInterval {
                group_id: group_id.into(),
            });
        }
    }
    Ok(())
}

/// The probe URL of an auto-latency group: the common one, unless an imported
/// sing-box group brings its own.
pub fn probe_url<'a>(group: &'a CompiledGroup, settings: &'a AdvancedSettings) -> &'a str {
    if group.engine == CoreEngine::SingBox
        && let Some(url) = group
            .singbox_options
            .as_ref()
            .and_then(|options| options.url.as_deref())
    {
        return url;
    }
    settings.group_probe_url()
}

/// The probe interval of an auto-latency group as a core duration string: the
/// common one, unless an imported sing-box group brings its own.
pub fn probe_interval(group: &CompiledGroup, settings: &AdvancedSettings) -> String {
    if group.engine == CoreEngine::SingBox
        && let Some(interval) = group
            .singbox_options
            .as_ref()
            .and_then(|options| options.interval.as_deref())
    {
        return interval.to_string();
    }
    format!("{}s", settings.group_probe_interval().as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxy_group::{ProxyGroupMember, ProxyGroupMembership, ProxyGroupOrigin};
    use crate::share::parse_share_link;
    use crate::state::{MAX_GROUP_PROBE_INTERVAL_SECS, MIN_GROUP_PROBE_INTERVAL_SECS};
    use serde_json::json;

    const HOST_URL: &str = "https://www.gstatic.com/generate_204";

    fn profile(uri: &str, id: &str) -> Profile {
        let mut p = parse_share_link(uri, None).unwrap();
        p.meta_mut().id = id.into();
        p
    }

    /// A member entry. The identity snapshot is only used to recover a member
    /// whose profile went missing, which no test here exercises.
    fn member(key: &str, profile_id: Option<&str>) -> ProxyGroupMember {
        ProxyGroupMember {
            key: key.into(),
            profile_id: profile_id.map(str::to_string),
            identity: crate::proxy_group::ProfileIdentity::from_profile(&trojan("x")).unwrap(),
            source_tag: None,
        }
    }

    fn group(
        id: &str,
        engine: CoreEngine,
        mode: ProxyGroupMode,
        members: Vec<ProxyGroupMember>,
    ) -> ProxyGroup {
        ProxyGroup {
            id: id.into(),
            name: id.into(),
            engine,
            origin: ProxyGroupOrigin::User,
            mode,
            membership: ProxyGroupMembership::Explicit,
            members,
            selected_member_key: None,
            singbox_options: None,
        }
    }

    fn rule_to(target: RouteTarget, domain: &str) -> RoutingRule {
        serde_json::from_value(json!({
            "id": domain, "remarks": domain, "enabled": true,
            "target": target, "domain": [domain],
        }))
        .unwrap()
    }

    fn rules_mode() -> AdvancedSettings {
        AdvancedSettings {
            routing_mode: RoutingMode::Rules,
            ..Default::default()
        }
    }

    fn trojan(id: &str) -> Profile {
        profile("trojan://pw@1.2.3.4:443#t", id)
    }

    fn tuic(id: &str) -> Profile {
        profile("tuic://u:pw@t.ex:443?sni=t.ex", id)
    }

    #[test]
    fn collects_the_root_and_the_groups_its_rules_name() {
        let profiles = vec![trojan("a"), trojan("b"), trojan("c")];
        let groups = vec![
            group(
                "root",
                CoreEngine::Xray,
                ProxyGroupMode::Manual,
                vec![member("k-a", Some("a"))],
            ),
            group(
                "streaming",
                CoreEngine::Xray,
                ProxyGroupMode::AutoLatency,
                vec![member("k-b", Some("b"))],
            ),
            // Named by a disabled rule and by nobody: never materialized.
            group(
                "idle",
                CoreEngine::Xray,
                ProxyGroupMode::Manual,
                vec![member("k-c", Some("c"))],
            ),
        ];
        let target = ActiveTarget::proxy_group("root");
        let mut rules = vec![
            rule_to(RouteTarget::ProxyGroup { id: "idle".into() }, "off.example"),
            rule_to(
                RouteTarget::ProxyGroup {
                    id: "streaming".into(),
                },
                "video.example",
            ),
        ];
        // The user switched the first rule off: it names nothing.
        rules[0].enabled = false;
        let compiled = compile_groups(
            &target,
            CoreEngine::Xray,
            &profiles,
            &groups,
            &rules,
            &rules_mode(),
        )
        .unwrap();
        let ids: Vec<&str> = compiled.groups.iter().map(|g| g.id.as_str()).collect();
        assert_eq!(ids, ["root", "streaming"]);
        assert!(compiled.get("root").unwrap().is_root);
        assert!(!compiled.get("streaming").unwrap().is_root);
        assert!(compiled.has_auto());

        // With both rules on, the groups come in the order the rules name them.
        rules[0].enabled = true;
        let compiled = compile_groups(
            &target,
            CoreEngine::Xray,
            &profiles,
            &groups,
            &rules,
            &rules_mode(),
        )
        .unwrap();
        let ids: Vec<&str> = compiled.groups.iter().map(|g| g.id.as_str()).collect();
        assert_eq!(ids, ["root", "idle", "streaming"]);

        // Outside Rules mode no rule routes to a group, so none is materialized.
        let compiled = compile_groups(
            &target,
            CoreEngine::Xray,
            &profiles,
            &groups,
            &rules,
            &AdvancedSettings::default(),
        )
        .unwrap();
        assert_eq!(compiled.groups.len(), 1);
    }

    #[test]
    fn a_profile_root_materializes_only_the_groups_its_rules_name() {
        let profiles = vec![trojan("a"), trojan("b")];
        let groups = vec![group(
            "side",
            CoreEngine::SingBox,
            ProxyGroupMode::Manual,
            vec![member("k-b", Some("b"))],
        )];
        let rules = vec![rule_to(
            RouteTarget::ProxyGroup { id: "side".into() },
            "side.example",
        )];
        let compiled = compile_groups(
            &ActiveTarget::profile("a"),
            CoreEngine::SingBox,
            &profiles,
            &groups,
            &rules,
            &rules_mode(),
        )
        .unwrap();
        assert_eq!(compiled.groups.len(), 1);
        assert!(!compiled.groups[0].is_root);
    }

    #[test]
    fn a_group_of_another_engine_is_refused_never_rerouted() {
        let profiles = vec![trojan("a"), tuic("b")];
        let groups = vec![
            group(
                "root",
                CoreEngine::Xray,
                ProxyGroupMode::Manual,
                vec![member("k-a", Some("a"))],
            ),
            group(
                "sb",
                CoreEngine::SingBox,
                ProxyGroupMode::Manual,
                vec![member("k-b", Some("b"))],
            ),
        ];
        let target = ActiveTarget::proxy_group("root");
        let rules = vec![rule_to(
            RouteTarget::ProxyGroup { id: "sb".into() },
            "x.example",
        )];
        let err = compile_groups(
            &target,
            CoreEngine::Xray,
            &profiles,
            &groups,
            &rules,
            &rules_mode(),
        )
        .unwrap_err();
        assert_eq!(
            err,
            GroupBuildError::EngineMismatch {
                group_id: "sb".into(),
                group_engine: CoreEngine::SingBox,
                root_engine: CoreEngine::Xray
            }
        );
        assert!(
            err.to_string().contains("runs on sing-box") && err.to_string().contains("xray config"),
            "{err}"
        );

        // As the root on the wrong engine too: the engine comes from the group
        // itself, so this is only reachable through a rule of another root.
        let err = compile_groups(
            &ActiveTarget::profile("a"),
            CoreEngine::Xray,
            &profiles,
            &groups,
            &rules,
            &rules_mode(),
        )
        .unwrap_err();
        assert_eq!(
            err,
            GroupBuildError::EngineMismatch {
                group_id: "sb".into(),
                group_engine: CoreEngine::SingBox,
                root_engine: CoreEngine::Xray
            }
        );
    }

    #[test]
    fn a_missing_group_is_a_typed_error() {
        let profiles = vec![trojan("a")];
        let err = compile_groups(
            &ActiveTarget::proxy_group("gone"),
            CoreEngine::Xray,
            &profiles,
            &[],
            &[],
            &AdvancedSettings::default(),
        )
        .unwrap_err();
        assert_eq!(err, GroupBuildError::NotFound { id: "gone".into() });

        let rules = vec![rule_to(
            RouteTarget::ProxyGroup { id: "gone".into() },
            "x.example",
        )];
        let err = compile_groups(
            &ActiveTarget::profile("a"),
            CoreEngine::Xray,
            &profiles,
            &[],
            &rules,
            &rules_mode(),
        )
        .unwrap_err();
        assert_eq!(err, GroupBuildError::NotFound { id: "gone".into() });
    }

    #[test]
    fn members_the_engine_cannot_run_are_left_out_and_an_emptied_group_is_an_error() {
        let mut custom: Profile = serde_json::from_value(json!({
            "protocol": "custom",
            "meta": { "id": "raw", "remarks": "raw", "groupId": "g-main" },
            "raw": "{}",
        }))
        .unwrap();
        let mut chained = trojan("chained");
        chained.meta_mut().via = Some("hop".into());
        // XHTTP runs on xray only, so this chain picks xray for its member.
        let mut hop = profile("vless://u@e.x:443?type=xhttp&security=tls&sni=e.x", "hop");
        hop.meta_mut().remarks = "the hop".into();
        let profiles = vec![
            trojan("a"),
            tuic("b"),
            custom.clone(),
            trojan("gone-soon"),
            chained,
            hop,
        ];
        let members = vec![
            member("k-a", Some("a")),
            member("k-b", Some("b")),
            member("k-raw", Some("raw")),
            member("k-lost", Some("deleted")),
            member("k-none", None),
            member("k-chained", Some("chained")),
        ];
        let groups = vec![group(
            "mixed",
            CoreEngine::Xray,
            ProxyGroupMode::Manual,
            members,
        )];
        let target = ActiveTarget::proxy_group("mixed");
        let compiled = compile_groups(
            &target,
            CoreEngine::Xray,
            &profiles,
            &groups,
            &[],
            &AdvancedSettings::default(),
        )
        .unwrap();
        let keys: Vec<&str> = compiled.groups[0]
            .members
            .iter()
            .map(|m| m.key.as_str())
            .collect();
        assert_eq!(keys, ["k-a", "k-chained"]);
        // The chain comes along, nearest first.
        assert_eq!(
            compiled.groups[0].members[1]
                .chain
                .iter()
                .map(|h| h.meta().remarks.as_str())
                .collect::<Vec<_>>(),
            ["the hop"]
        );

        // Why each left-out member is unavailable.
        let why = |m: &ProxyGroupMember| unavailable_member(m, &profiles, CoreEngine::Xray);
        assert_eq!(
            why(&groups[0].members[1]),
            Some(MemberUnavailable::NeedsEngine(CoreEngine::SingBox))
        );
        assert_eq!(why(&groups[0].members[2]), Some(MemberUnavailable::Custom));
        assert_eq!(why(&groups[0].members[3]), Some(MemberUnavailable::Missing));
        assert_eq!(why(&groups[0].members[4]), Some(MemberUnavailable::Missing));

        // On sing-box the tuic member builds, and the member whose chain needs
        // xray stays out with its hop.
        let mut sb = groups.clone();
        sb[0].engine = CoreEngine::SingBox;
        let compiled = compile_groups(
            &target,
            CoreEngine::SingBox,
            &profiles,
            &sb,
            &[],
            &AdvancedSettings::default(),
        )
        .unwrap();
        let keys: Vec<&str> = compiled.groups[0]
            .members
            .iter()
            .map(|m| m.key.as_str())
            .collect();
        assert_eq!(keys, ["k-a", "k-b"]);
        assert_eq!(
            unavailable_member(&groups[0].members[5], &profiles, CoreEngine::SingBox),
            Some(MemberUnavailable::NeedsEngine(CoreEngine::Xray))
        );

        // Nothing left: the group is an error, not an empty selector.
        custom.meta_mut().id = "only".into();
        let only = vec![member("k-raw", Some("only"))];
        let groups = vec![group(
            "mixed",
            CoreEngine::Xray,
            ProxyGroupMode::Manual,
            only,
        )];
        let err = compile_groups(
            &target,
            CoreEngine::Xray,
            &[custom.clone()],
            &groups,
            &[],
            &AdvancedSettings::default(),
        )
        .unwrap_err();
        assert_eq!(
            err,
            GroupBuildError::NoAvailableMembers {
                group_id: "mixed".into()
            }
        );
    }

    #[test]
    fn a_broken_chain_keeps_its_member_out() {
        let mut exit = trojan("exit");
        exit.meta_mut().via = Some("nowhere".into());
        let mut looped = trojan("loop");
        looped.meta_mut().via = Some("loop".into());
        let custom: Profile = serde_json::from_value(json!({
            "protocol": "custom",
            "meta": { "id": "raw", "remarks": "raw", "groupId": "g-main" },
            "raw": "{}",
        }))
        .unwrap();
        let mut via_custom = trojan("via-raw");
        via_custom.meta_mut().via = Some("raw".into());
        let profiles = vec![trojan("ok"), exit, looped, custom, via_custom];
        let members = vec![
            member("ok", Some("ok")),
            member("exit", Some("exit")),
            member("loop", Some("loop")),
            member("via-raw", Some("via-raw")),
        ];
        let groups = vec![group(
            "g",
            CoreEngine::Xray,
            ProxyGroupMode::Manual,
            members.clone(),
        )];
        let compiled = compile_groups(
            &ActiveTarget::proxy_group("g"),
            CoreEngine::Xray,
            &profiles,
            &groups,
            &[],
            &AdvancedSettings::default(),
        )
        .unwrap();
        assert_eq!(compiled.groups[0].members.len(), 1);
        assert_eq!(compiled.groups[0].members[0].key, "ok");
        for m in &members[1..] {
            assert!(
                matches!(
                    unavailable_member(m, &profiles, CoreEngine::Xray),
                    Some(MemberUnavailable::BrokenChain(_))
                ),
                "{}",
                m.key
            );
        }
    }

    #[test]
    fn member_keys_are_unique_per_group() {
        let profiles = vec![trojan("a"), trojan("b")];
        let groups = vec![group(
            "g",
            CoreEngine::Xray,
            ProxyGroupMode::Manual,
            vec![member("same", Some("a")), member("same", Some("b"))],
        )];
        let err = compile_groups(
            &ActiveTarget::proxy_group("g"),
            CoreEngine::Xray,
            &profiles,
            &groups,
            &[],
            &AdvancedSettings::default(),
        )
        .unwrap_err();
        assert_eq!(
            err,
            GroupBuildError::DuplicateMemberKey {
                group_id: "g".into(),
                key: "same".into()
            }
        );
    }

    #[test]
    fn duplicate_member_key_fails_even_when_one_member_is_unavailable() {
        let profiles = vec![trojan("a")];
        // member 1 has available profile "a", member 2 has unavailable profile (None)
        let groups = vec![group(
            "g",
            CoreEngine::Xray,
            ProxyGroupMode::Manual,
            vec![member("dup", Some("a")), member("dup", None)],
        )];
        let err = compile_groups(
            &ActiveTarget::proxy_group("g"),
            CoreEngine::Xray,
            &profiles,
            &groups,
            &[],
            &AdvancedSettings::default(),
        )
        .unwrap_err();
        assert_eq!(
            err,
            GroupBuildError::DuplicateMemberKey {
                group_id: "g".into(),
                key: "dup".into()
            }
        );
    }

    #[test]
    fn imported_singbox_options_are_checked_and_win_over_the_common_probe() {
        let profiles = vec![trojan("a")];
        let mut auto = group(
            "g",
            CoreEngine::SingBox,
            ProxyGroupMode::AutoLatency,
            vec![member("k-a", Some("a"))],
        );
        auto.singbox_options = Some(SingboxGroupOptions {
            url: Some("https://cp.cloudflare.com/generate_204".into()),
            interval: Some("3m".into()),
            tolerance: Some(50),
            idle_timeout: Some("5m".into()),
            interrupt_exist_connections: Some(true),
        });
        let settings = AdvancedSettings::default();
        let compiled = compile_groups(
            &ActiveTarget::proxy_group("g"),
            CoreEngine::SingBox,
            &profiles,
            std::slice::from_ref(&auto),
            &[],
            &settings,
        )
        .unwrap();
        assert_eq!(
            probe_url(&compiled.groups[0], &settings),
            "https://cp.cloudflare.com/generate_204"
        );
        assert_eq!(probe_interval(&compiled.groups[0], &settings), "3m");

        // Without native options the common probe settings apply.
        let mut plain = auto.clone();
        plain.singbox_options = None;
        let compiled = compile_groups(
            &ActiveTarget::proxy_group("g"),
            CoreEngine::SingBox,
            &profiles,
            &[plain],
            &[],
            &settings,
        )
        .unwrap();
        assert_eq!(probe_url(&compiled.groups[0], &settings), HOST_URL);
        assert_eq!(probe_interval(&compiled.groups[0], &settings), "180s");

        let compile = |options: SingboxGroupOptions| {
            let mut g = auto.clone();
            g.singbox_options = Some(options);
            compile_groups(
                &ActiveTarget::proxy_group("g"),
                CoreEngine::SingBox,
                &profiles,
                std::slice::from_ref(&g),
                &[],
                &settings,
            )
            .map(|_| ())
        };
        assert_eq!(
            compile(SingboxGroupOptions {
                url: Some("ftp://probe.example".into()),
                ..Default::default()
            })
            .unwrap_err(),
            GroupBuildError::InvalidProbeUrl {
                group_id: "g".into()
            }
        );
        for bad in ["1s", "2d", "soon", "0"] {
            assert!(
                matches!(
                    compile(SingboxGroupOptions {
                        interval: Some(bad.into()),
                        ..Default::default()
                    })
                    .unwrap_err(),
                    GroupBuildError::InvalidProbeInterval { .. }
                        | GroupBuildError::InvalidDuration { .. }
                ),
                "{bad}"
            );
        }
        assert!(
            compile(SingboxGroupOptions {
                interval: Some(format!("{}s", MAX_GROUP_PROBE_INTERVAL_SECS)),
                ..Default::default()
            })
            .is_ok()
        );
        assert!(
            compile(SingboxGroupOptions {
                interval: Some(format!("{}s", MIN_GROUP_PROBE_INTERVAL_SECS)),
                ..Default::default()
            })
            .is_ok()
        );
        assert_eq!(
            compile(SingboxGroupOptions {
                idle_timeout: Some("a bit".into()),
                ..Default::default()
            })
            .unwrap_err(),
            GroupBuildError::InvalidDuration {
                group_id: "g".into(),
                field: "idle_timeout"
            }
        );
        // An xray group carries no sing-box options: nothing to check.
        let mut xray = auto.clone();
        xray.engine = CoreEngine::Xray;
        xray.singbox_options = Some(SingboxGroupOptions {
            url: Some("ftp://probe.example".into()),
            ..Default::default()
        });
        assert!(
            compile_groups(
                &ActiveTarget::proxy_group("g"),
                CoreEngine::Xray,
                &profiles,
                std::slice::from_ref(&xray),
                &[],
                &settings,
            )
            .is_ok()
        );
    }

    #[test]
    fn tags_are_assigned_once_and_stable_across_compilations() {
        let profiles = vec![trojan("a"), trojan("b")];
        let mut g = group(
            "g",
            CoreEngine::Xray,
            ProxyGroupMode::Manual,
            vec![member("k-a", Some("a"))],
        );
        g.selected_member_key = Some("k-a".into());
        let compile = |g: &ProxyGroup, sel: Option<&str>| {
            let mut g = g.clone();
            g.selected_member_key = sel.map(str::to_string);
            compile_groups(
                &ActiveTarget::proxy_group("g"),
                CoreEngine::Xray,
                &profiles,
                std::slice::from_ref(&g),
                &[],
                &AdvancedSettings::default(),
            )
            .unwrap()
        };
        let a = compile(&g, Some("k-a"));
        let b = compile(&g, None);
        // The preference is the only thing that differs: it is carried for the
        // control plane and decides nothing about the config itself.
        let without_selection = |c: &CompiledGroups| CompiledGroups {
            groups: c
                .groups
                .iter()
                .cloned()
                .map(|mut g| {
                    g.selected_member_key = None;
                    g
                })
                .collect(),
        };
        assert_eq!(without_selection(&a), without_selection(&b));
        assert_eq!(a.groups[0].selected_member_key.as_deref(), Some("k-a"));
        let map = a.materialized();
        let mg = &map["g"];
        assert_eq!(mg.tag, native_group_tag("g"));
        assert_eq!(mg.members[0].tag, native_member_tag("g", "k-a"));
        assert_eq!(mg.members[0].profile_id, "a");
        assert!(mg.is_root);
        assert_eq!(mg.initial_member().unwrap().key, "k-a");
        g.selected_member_key = Some("k-gone".into());
        let err = compile_groups(
            &ActiveTarget::proxy_group("g"),
            CoreEngine::Xray,
            &profiles,
            std::slice::from_ref(&g),
            &[],
            &AdvancedSettings::default(),
        )
        .unwrap_err();
        assert_eq!(
            err,
            GroupBuildError::SelectedMemberUnavailable {
                group_id: "g".into(),
                key: "k-gone".into(),
            }
        );
        let mut mg = mg.clone();
        mg.selected_member_key = Some("k-gone".into());
        assert!(mg.initial_member().is_none());
    }
}
