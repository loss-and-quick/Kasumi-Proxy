//! Pure compilation of the proxy groups a launch actually references.
//!
//! [`compile_proxy_groups`] turns the reachable subset of the state's proxy
//! groups — the active root group plus every group an enabled routing rule
//! targets — into a launch plan both config builders consume. Groups nothing
//! references are not compiled, so an unrelated broken group can neither
//! block a start nor require a control plane. Reachable groups fail closed:
//! a missing group, an unavailable or engine-incompatible member (its whole
//! `via` chain included), or an unresolvable Manual selection is a
//! [`GroupBuildError`], never a silent direct/block/proxy fallback.
//!
//! The plan is the semantic half of a group launch. It carries the initial
//! Manual member as data for the runtime stage to apply and verify; the
//! builders deliberately do not encode it (no sing-box `default`, no balancer
//! reordering), so changing the Manual selection never changes the built
//! config or looks like a pending restart. Until that runtime stage exists,
//! a persisted Manual selection is a request, not an applied state: nothing
//! here makes the core's actual pick the selected member. Random control
//! ports/secrets are likewise launch-only materialization layered on later,
//! not part of this plan.

use std::collections::HashSet;
use std::fmt;
use std::time::Duration;

use crate::enums::CoreEngine;
use crate::proxy_group::{
    ActiveTarget, PROXY_GROUP_TAG_PREFIX, ProxyGroup, ProxyGroupMode, RouteTarget,
    member_incompatibility_reason, resolve_proxy_group_members, validated_probe_options,
};
use crate::state::{AppState, RoutingRule};

/// The config tag a compiled group is referenced by: a sing-box outbound tag
/// or an Xray balancer tag. The active root group on sing-box is tagged
/// `proxy` instead (see [`CompiledProxyGroups::root`]); on Xray the root
/// balancer keeps this tag and a loopback `proxy` alias forwards to it, the
/// same shape provider configs use.
pub fn group_tag(id: &str) -> String {
    format!("{PROXY_GROUP_TAG_PREFIX}{id}")
}

/// Tags a routing rule may name that are never a member outbound.
const SPECIAL_TAGS: [&str; 3] = ["proxy", "direct", "block"];

/// Reserved prefix of generated Xray member outbound tags.
pub const XRAY_MEMBER_TAG_PREFIX: &str = "ksg:";

/// One compiled member: its stable key and the profile it resolved to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledGroupMember {
    pub key: String,
    pub profile_id: String,
    /// The member outbound's tag in a built config. On sing-box (exact tag
    /// matching) this is the profile id, like rule targets and chain hops.
    /// On Xray it is a namespaced `ksg:<fixed-width index>:<profile id>`
    /// tag: Xray balancer selectors and observatory subjects match by
    /// prefix, so a raw profile id (`node`) would silently also select a
    /// non-member outbound (`node-backup`). The fixed-width index makes no
    /// member tag a prefix of another, and the reserved prefix keeps raw
    /// profile outbound tags out of the namespace. The runtime stage maps
    /// member key → profile id → this tag.
    pub tag: String,
}

/// One reachable proxy group, lowered to a launch plan.
#[derive(Debug, Clone, PartialEq)]
pub struct CompiledProxyGroup {
    pub id: String,
    pub name: String,
    pub engine: CoreEngine,
    pub mode: ProxyGroupMode,
    /// The sing-box outbound / Xray balancer tag routing references.
    pub tag: String,
    /// Resolved members in deterministic resolution order. The order is
    /// selection-independent: it is the semantic config order.
    pub members: Vec<CompiledGroupMember>,
    /// Manual only: the persisted selection (else the first member), carried
    /// as a request for the runtime stage to apply and verify. It is not
    /// encoded in the semantic config and is not claimed to be in effect in
    /// the running core until that stage lands.
    pub initial_member_key: Option<String>,
    /// AutoLatency only: effective probe URL and interval (defaults filled).
    pub probe_url: Option<String>,
    pub probe_interval: Option<Duration>,
}

impl CompiledProxyGroup {
    pub fn is_manual(&self) -> bool {
        self.mode == ProxyGroupMode::Manual
    }

    /// The member the initial Manual selection names, when compiled.
    pub fn initial_member(&self) -> Option<&CompiledGroupMember> {
        let key = self.initial_member_key.as_deref()?;
        self.members.iter().find(|m| m.key == key)
    }

    /// Distinct member outbound tags in member order.
    pub fn member_tags(&self) -> Vec<&str> {
        let mut tags: Vec<&str> = Vec::new();
        for member in &self.members {
            if !tags.contains(&member.tag.as_str()) {
                tags.push(member.tag.as_str());
            }
        }
        tags
    }
}

/// The reachable groups of one launch, in first-reference order (root first).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct CompiledProxyGroups {
    pub groups: Vec<CompiledProxyGroup>,
    /// The active root group, when the launch target is a group.
    pub root_group_id: Option<String>,
}

impl CompiledProxyGroups {
    pub fn is_empty(&self) -> bool {
        self.groups.is_empty()
    }

    pub fn by_id(&self, id: &str) -> Option<&CompiledProxyGroup> {
        self.groups.iter().find(|g| g.id == id)
    }

    pub fn root(&self) -> Option<&CompiledProxyGroup> {
        self.root_group_id.as_deref().and_then(|id| self.by_id(id))
    }

    /// The config tag for a group id, when the group was compiled.
    pub fn tag_for(&self, group_id: &str) -> Option<&str> {
        self.by_id(group_id).map(|g| g.tag.as_str())
    }

    /// Member outbound tags every AutoLatency group probes, in first-seen
    /// order: the subjects of the one shared observatory.
    pub fn auto_member_tags(&self) -> Vec<&str> {
        let mut tags: Vec<&str> = Vec::new();
        for group in &self.groups {
            if group.mode == ProxyGroupMode::AutoLatency {
                for tag in group.member_tags() {
                    if !tags.contains(&tag) {
                        tags.push(tag);
                    }
                }
            }
        }
        tags
    }

    /// The shared probe options of the AutoLatency groups, when any compiled.
    /// Compilation rejects reachable Auto groups that disagree, because one
    /// observatory has one probe configuration.
    pub fn shared_probe_options(&self) -> Option<(String, Duration)> {
        self.groups
            .iter()
            .find(|g| g.mode == ProxyGroupMode::AutoLatency)
            .and_then(|g| match (&g.probe_url, g.probe_interval) {
                (Some(url), Some(interval)) => Some((url.clone(), interval)),
                _ => None,
            })
    }
}

/// Why a reachable proxy group cannot be compiled into a launch config.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GroupBuildError {
    /// A referenced group id has no group in the state.
    MissingGroup { id: String, context: String },
    /// Two groups share one id, so references to it are ambiguous.
    DuplicateGroupId { id: String },
    /// The group is bound to the other engine than the launch runs on.
    EngineMismatch {
        id: String,
        expected: CoreEngine,
        actual: CoreEngine,
    },
    /// The group's membership source cannot be resolved (missing folder or
    /// subscription, invalid filter).
    MembershipResolution { id: String, reason: String },
    /// The group resolves to no members at all.
    EmptyGroup { id: String },
    /// A member no longer resolves to any profile.
    UnavailableMember { id: String, member_key: String },
    /// A member (or a hop of its `via` chain) cannot build on the engine.
    IncompatibleMember {
        id: String,
        member_key: String,
        profile_id: String,
        reason: String,
    },
    /// Two resolved members share one key.
    DuplicateMemberKey { id: String, key: String },
    /// The Manual selection names no resolved member.
    MissingInitialSelection { id: String, key: String },
    /// The Manual selection names more than one resolved member.
    AmbiguousSelection { id: String, key: String },
    /// An AutoLatency group carries a Manual selection.
    AutoSelectedMember { id: String },
    /// Probe options are invalid, or disagree across Auto groups sharing
    /// one observatory.
    InvalidProbeOptions { id: String, reason: String },
    /// A group or member tag would collide with a profile outbound tag or a
    /// special outbound in the built config.
    TagCollision { tag: String, reason: String },
}

impl fmt::Display for GroupBuildError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingGroup { id, context } => {
                write!(f, "{context} targets a missing proxy group: {id}")
            }
            Self::DuplicateGroupId { id } => write!(f, "duplicate proxy group id: {id}"),
            Self::EngineMismatch {
                id,
                expected,
                actual,
            } => write!(
                f,
                "proxy group \"{id}\" runs on {actual:?}, not on the launch engine {expected:?}"
            ),
            Self::MembershipResolution { id, reason } => {
                write!(f, "proxy group \"{id}\": {reason}")
            }
            Self::EmptyGroup { id } => write!(f, "proxy group \"{id}\" has no members"),
            Self::UnavailableMember { id, member_key } => write!(
                f,
                "proxy group \"{id}\" member \"{member_key}\" is unavailable"
            ),
            Self::IncompatibleMember {
                id,
                member_key,
                profile_id,
                reason,
            } => write!(
                f,
                "proxy group \"{id}\" member \"{member_key}\" (profile \"{profile_id}\"): {reason}"
            ),
            Self::DuplicateMemberKey { id, key } => {
                write!(f, "proxy group \"{id}\" has duplicate member key: {key}")
            }
            Self::MissingInitialSelection { id, key } => write!(
                f,
                "proxy group \"{id}\" selected member \"{key}\" is not a resolved member"
            ),
            Self::AmbiguousSelection { id, key } => write!(
                f,
                "proxy group \"{id}\" selected member \"{key}\" is ambiguous"
            ),
            Self::AutoSelectedMember { id } => {
                write!(f, "auto-latency proxy group \"{id}\" has a selected member")
            }
            Self::InvalidProbeOptions { id, reason } => {
                write!(f, "proxy group \"{id}\": invalid probe options: {reason}")
            }
            Self::TagCollision { tag, reason } => write!(f, "tag \"{tag}\": {reason}"),
        }
    }
}

impl std::error::Error for GroupBuildError {}

/// The group a state selects as its active target, when it selects one.
pub fn active_group<'a>(
    state: &'a AppState,
    active: Option<&ActiveTarget>,
) -> Option<&'a ProxyGroup> {
    let id = active.and_then(|t| t.group_id())?;
    state.proxy_groups.iter().find(|g| g.id == id)
}

struct GroupRef {
    id: String,
    context: String,
}

/// Whether `engine`'s renderer emits anything for this rule at all: a rule
/// whose domain/IP entries are all blank or `#` comments builds to nothing on
/// either core (and suppresses the port/network-only fallback), and a rule
/// with no match fields builds to a condition-less object both drop. Such a
/// rule must not make its target group mandatory.
fn rule_renderable_on(rule: &RoutingRule, engine: CoreEngine) -> bool {
    // Usable list entries per renderer: Xray discards blank and `#`-comment
    // entries in both lists; sing-box's IP parser does not treat `#` as a
    // comment (it emits the entry as an ip_cidr matcher), while its domain
    // parser does.
    let usable = |list: &Option<Vec<String>>, hash_is_comment: bool| {
        list.as_ref().is_some_and(|entries| {
            entries.iter().any(|e| {
                let t = e.trim();
                !t.is_empty() && (!hash_is_comment || !t.starts_with('#'))
            })
        })
    };
    let domain_present = rule.domain.as_ref().is_some_and(|d| !d.is_empty());
    let ip_present = rule.ip.as_ref().is_some_and(|ip| !ip.is_empty());
    let domain_valid = usable(&rule.domain, true);
    let other = rule.port.as_ref().is_some_and(|p| !p.is_empty())
        || rule.network.is_some()
        || rule
            .protocol
            .as_ref()
            .is_some_and(|protocols| !protocols.is_empty())
        || rule
            .process
            .as_ref()
            .is_some_and(|processes| !processes.is_empty())
        || rule
            .source_ip
            .as_ref()
            .is_some_and(|sources| !sources.is_empty());
    match engine {
        CoreEngine::Xray => {
            // `build_rule_object` returns None when a present domain/IP list
            // filters to nothing — even alongside a valid counterpart list.
            if (domain_present && !domain_valid) || (ip_present && !usable(&rule.ip, true)) {
                return false;
            }
            domain_valid || usable(&rule.ip, true) || other
        }
        CoreEngine::SingBox => {
            if domain_valid || usable(&rule.ip, false) {
                return true;
            }
            if domain_present || ip_present {
                return false;
            }
            other
                || rule
                    .package_name
                    .as_ref()
                    .is_some_and(|packages| !packages.is_empty())
        }
    }
}

/// Reachable group references: the active root first, then each enabled
/// routing rule's group target in rule order, duplicates dropped. A rule
/// naming Android packages never reaches an Xray config (the Xray builder
/// drops package-scoped rules wholesale, since it cannot match them), so on
/// Xray it makes no group reachable; sing-box does emit package rules. Rules
/// neither renderer can emit (see [`rule_renderable_on`]) make no group
/// reachable on either engine.
fn reachable_refs(
    active: Option<&ActiveTarget>,
    rules: &[RoutingRule],
    engine: CoreEngine,
) -> Vec<GroupRef> {
    let mut refs: Vec<GroupRef> = Vec::new();
    let push = |id: &str, context: String, refs: &mut Vec<GroupRef>| {
        if !refs.iter().any(|r| r.id == id) {
            refs.push(GroupRef {
                id: id.to_string(),
                context,
            });
        }
    };
    if let Some(id) = active.and_then(|t| t.group_id()) {
        push(id, "active target".into(), &mut refs);
    }
    for rule in rules {
        if !rule.enabled || !rule_renderable_on(rule, engine) {
            continue;
        }
        if engine == CoreEngine::Xray
            && rule
                .package_name
                .as_ref()
                .is_some_and(|packages| !packages.is_empty())
        {
            continue;
        }
        if let RouteTarget::ProxyGroup { id } = rule.route_target() {
            push(&id, format!("routing rule \"{}\"", rule.id), &mut refs);
        }
    }
    refs
}

/// Compile every proxy group reachable from `active` and `rules` for a launch
/// on `engine`. `rules` must be the rule list the builders will consume (in
/// Rules mode the route's rules plus its catch-all; builders in other modes
/// never read structured rules, so only the root group is reachable there).
pub fn compile_proxy_groups(
    state: &AppState,
    engine: CoreEngine,
    active: Option<&ActiveTarget>,
    rules: &[RoutingRule],
) -> Result<CompiledProxyGroups, GroupBuildError> {
    let refs = reachable_refs(active, rules, engine);
    let root_group_id = active.and_then(|t| t.group_id()).map(str::to_string);
    let mut compiled: Vec<CompiledProxyGroup> = Vec::new();
    let mut shared_probe: Option<(String, Duration)> = None;
    let mut shared_singbox_probes: std::collections::HashMap<String, Option<(String, Duration)>> =
        std::collections::HashMap::new();
    for reference in &refs {
        // Duplicate ids in the source state (hand-edited or restored state
        // bypasses mutation validation) make the reference ambiguous — fail
        // before any lookup can silently pick the first copy. Checked on the
        // raw state, per referenced id, so unreachable duplicates stay inert.
        if state
            .proxy_groups
            .iter()
            .filter(|g| g.id == reference.id)
            .count()
            > 1
        {
            return Err(GroupBuildError::DuplicateGroupId {
                id: reference.id.clone(),
            });
        }
        let group = state
            .proxy_groups
            .iter()
            .find(|g| g.id == reference.id)
            .ok_or_else(|| GroupBuildError::MissingGroup {
                id: reference.id.clone(),
                context: reference.context.clone(),
            })?;
        if group.engine != engine {
            return Err(GroupBuildError::EngineMismatch {
                id: group.id.clone(),
                expected: engine,
                actual: group.engine,
            });
        }
        let compiled_group = compile_group(state, group, engine, root_group_id.as_deref())?;
        // Sing-box urltest history is keyed by member outbound tag, not by
        // probe URL: two Auto groups sharing a member tag with different
        // effective probe options would let one group's probe result stand
        // in for the other's. Require agreement for overlapping groups.
        if engine == CoreEngine::SingBox && compiled_group.mode == ProxyGroupMode::AutoLatency {
            let options = compiled_group.shared_probe_options();
            for member in &compiled_group.members {
                match shared_singbox_probes.get(member.tag.as_str()) {
                    Some(existing) if existing != &options => {
                        return Err(GroupBuildError::InvalidProbeOptions {
                            id: group.id.clone(),
                            reason: "shares a member outbound with another auto-latency \
                                     group that uses different probe options"
                                .into(),
                        });
                    }
                    Some(_) => {}
                    None => {
                        shared_singbox_probes.insert(member.tag.clone(), options.clone());
                    }
                }
            }
        }
        // Only Xray shares one observatory across Auto groups, so only there
        // must their probe options agree; sing-box urltests each carry their
        // own validated options (subject to the shared-tag rule above).
        if engine == CoreEngine::Xray && compiled_group.mode == ProxyGroupMode::AutoLatency {
            let options = compiled_group.shared_probe_options();
            match (&shared_probe, &options) {
                (None, Some(options)) => shared_probe = Some(options.clone()),
                (Some(existing), Some(options)) if existing != options => {
                    return Err(GroupBuildError::InvalidProbeOptions {
                        id: group.id.clone(),
                        reason: "disagrees with another auto-latency group on the shared \
                             observatory probe options"
                            .into(),
                    });
                }
                _ => {}
            }
        }
        compiled.push(compiled_group);
    }
    // Xray member tags get the collision-resistant namespace (see
    // `CompiledGroupMember::tag`): fixed-width index per distinct member
    // profile in first-seen order, so no selector entry is a prefix of
    // another member's tag or of a raw profile outbound.
    if engine == CoreEngine::Xray {
        let mut index_by_pid: std::collections::HashMap<String, usize> =
            std::collections::HashMap::new();
        for group in compiled.iter_mut() {
            for member in group.members.iter_mut() {
                let next = index_by_pid.len();
                let index = *index_by_pid
                    .entry(member.profile_id.clone())
                    .or_insert(next);
                member.tag = format!("ksg:{index:08x}:{}", member.profile_id);
            }
        }
        // Only tags the builder actually emits can collide: check emitted
        // tags after the rule-target/member mappings (members ride their
        // generated tags; the root profile rides `proxy`; disabled rules
        // emit nothing), and only when this config generates member tags.
        if compiled.iter().any(|g| !g.members.is_empty()) {
            let by_id = crate::chain::index_profiles(state.profiles.iter());
            let generated: HashSet<&str> = compiled
                .iter()
                .flat_map(|g| g.members.iter().map(|m| m.tag.as_str()))
                .collect();
            let member_tag_of: std::collections::HashMap<&str, &str> = compiled
                .iter()
                .flat_map(|g| {
                    g.members
                        .iter()
                        .map(|m| (m.profile_id.as_str(), m.tag.as_str()))
                })
                .collect();
            // (profile id, is-root): the root's own tag is `proxy`, every
            // other visited profile emits its member tag or its raw id.
            let mut queue: Vec<(&str, bool)> = compiled
                .iter()
                .flat_map(|g| g.members.iter().map(|m| (m.profile_id.as_str(), false)))
                .collect();
            if let Some(pid) = active.and_then(|t| t.profile_id()) {
                queue.push((pid, true));
            }
            for rule in rules.iter().filter(|r| r.enabled) {
                // Only targets the builder actually emits count: a profile
                // the fallback decision resolves away (to proxy) never
                // becomes an outbound, so neither it nor its unused hops can
                // collide with a generated tag.
                let seed = match &rule.target {
                    Some(RouteTarget::Profile { id }) => {
                        by_id.contains_key(id.as_str()).then_some(id.as_str())
                    }
                    Some(_) => None,
                    None => {
                        let tag = rule.outbound_tag.trim();
                        by_id.contains_key(tag).then_some(tag)
                    }
                };
                if let Some(pid) = seed
                    && let Some(profile) = by_id.get(pid)
                    && crate::core::rule_target_fallback(profile, engine, &state.profiles).is_none()
                {
                    queue.push((pid, false));
                }
            }
            let mut visited: HashSet<&str> = HashSet::new();
            while let Some((pid, is_root)) = queue.pop() {
                if !visited.insert(pid) {
                    continue;
                }
                let emitted_tag = if is_root {
                    "proxy"
                } else if let Some(tag) = member_tag_of.get(pid) {
                    tag
                } else {
                    pid
                };
                if emitted_tag.starts_with(XRAY_MEMBER_TAG_PREFIX)
                    && !generated.contains(emitted_tag)
                {
                    return Err(GroupBuildError::TagCollision {
                        tag: emitted_tag.to_string(),
                        reason:
                            "emitted outbound tag uses the reserved proxy-group member tag prefix"
                                .into(),
                    });
                }
                if let Some(profile) = by_id.get(pid)
                    && let Some(via) = profile.meta().via.as_deref()
                {
                    queue.push((via, false));
                }
            }
        }
    }
    // Tags share one namespace with profile outbounds (tagged by profile id)
    // and the special outbounds; a collision would silently merge two
    // different destinations, so it is an error.
    let profile_ids: HashSet<&str> = state
        .profiles
        .iter()
        .map(|p| p.meta().id.as_str())
        .collect();
    let by_id = crate::chain::index_profiles(state.profiles.iter());
    for group in &compiled {
        if SPECIAL_TAGS.contains(&group.tag.as_str()) && group.tag != "proxy" {
            return Err(GroupBuildError::TagCollision {
                tag: group.tag.clone(),
                reason: "collides with a special outbound".into(),
            });
        }
        if group.tag != "proxy" && profile_ids.contains(group.tag.as_str()) {
            return Err(GroupBuildError::TagCollision {
                tag: group.tag.clone(),
                reason: format!("collides with profile \"{}\" outbound", group.tag),
            });
        }
        for member in &group.members {
            if SPECIAL_TAGS.contains(&member.tag.as_str())
                || compiled.iter().any(|g| g.tag == member.tag)
            {
                return Err(GroupBuildError::TagCollision {
                    tag: member.tag.clone(),
                    reason: format!(
                        "member of proxy group \"{}\" collides with a group or special outbound",
                        group.id
                    ),
                });
            }
            // The member's chain hops are emitted outbounds too: a hop whose
            // id is a reserved tag (direct/block/proxy) would silently merge
            // with the built-in outbound or the root alias.
            if let Some(&member_profile) = by_id.get(member.profile_id.as_str())
                && let Ok(hops) = crate::chain::hops_indexed(member_profile, &by_id)
            {
                for hop in hops {
                    if SPECIAL_TAGS.contains(&hop.meta().id.as_str()) {
                        return Err(GroupBuildError::TagCollision {
                            tag: hop.meta().id.clone(),
                            reason: format!(
                                "chain hop of proxy group \"{}\" member \"{}\" collides with a special outbound",
                                group.id, member.profile_id
                            ),
                        });
                    }
                }
            }
        }
    }
    // Rule-target and root profile chains emit hops under their raw ids too:
    // a hop literally named with a reserved tag (above all `proxy`, the sing-box
    // root alias) would silently merge with the built-in outbound on either
    // engine. Reject only colliding hops; unrelated chains stay untouched.
    {
        let mut seeds: Vec<&str> = Vec::new();
        if let Some(pid) = active.and_then(|t| t.profile_id()) {
            seeds.push(pid);
        }
        for rule in rules.iter().filter(|r| r.enabled) {
            // Same fallback decision as the builders: a fallback-only target
            // resolves to proxy and emits neither its outbound nor its hops.
            let seed = match &rule.target {
                Some(RouteTarget::Profile { id }) => {
                    by_id.contains_key(id.as_str()).then_some(id.as_str())
                }
                Some(_) => None,
                None => {
                    let tag = rule.outbound_tag.trim();
                    by_id.contains_key(tag).then_some(tag)
                }
            };
            if let Some(pid) = seed
                && let Some(profile) = by_id.get(pid)
                && crate::core::rule_target_fallback(profile, engine, &state.profiles).is_none()
            {
                seeds.push(pid);
            }
        }
        for pid in seeds {
            if let Some(&seed_profile) = by_id.get(pid)
                && let Ok(hops) = crate::chain::hops_indexed(seed_profile, &by_id)
            {
                for hop in hops {
                    if SPECIAL_TAGS.contains(&hop.meta().id.as_str()) {
                        return Err(GroupBuildError::TagCollision {
                            tag: hop.meta().id.clone(),
                            reason: format!(
                                "chain hop of profile \"{pid}\" collides with a special outbound"
                            ),
                        });
                    }
                }
            }
        }
    }
    Ok(CompiledProxyGroups {
        groups: compiled,
        root_group_id: root_group_id.filter(|id| refs.iter().any(|r| &r.id == id)),
    })
}

impl CompiledProxyGroup {
    fn shared_probe_options(&self) -> Option<(String, Duration)> {
        match (&self.probe_url, self.probe_interval) {
            (Some(url), Some(interval)) => Some((url.clone(), interval)),
            _ => None,
        }
    }
}

fn compile_group(
    state: &AppState,
    group: &ProxyGroup,
    engine: CoreEngine,
    root_group_id: Option<&str>,
) -> Result<CompiledProxyGroup, GroupBuildError> {
    // Resolution drops engine-incompatible dynamic candidates (a folder may
    // mix engines; the group keeps the buildable subset), but an explicitly
    // authored member stays listed even when incompatible — that retention is
    // exactly what must fail a reachable launch here instead of vanishing.
    let outcome = resolve_proxy_group_members(state, group).map_err(|reason| {
        GroupBuildError::MembershipResolution {
            id: group.id.clone(),
            reason,
        }
    })?;
    if outcome.members.is_empty() {
        return Err(GroupBuildError::EmptyGroup {
            id: group.id.clone(),
        });
    }
    let mut members: Vec<CompiledGroupMember> = Vec::with_capacity(outcome.members.len());
    let mut seen_keys: HashSet<&str> = HashSet::new();
    for member in &outcome.members {
        if !seen_keys.insert(member.key.as_str()) {
            return Err(GroupBuildError::DuplicateMemberKey {
                id: group.id.clone(),
                key: member.key.clone(),
            });
        }
        let Some(profile_id) = member.profile_id.clone() else {
            return Err(GroupBuildError::UnavailableMember {
                id: group.id.clone(),
                member_key: member.key.clone(),
            });
        };
        let Some(profile) = state.profiles.iter().find(|p| p.meta().id == profile_id) else {
            return Err(GroupBuildError::UnavailableMember {
                id: group.id.clone(),
                member_key: member.key.clone(),
            });
        };
        if let Some(reason) = member_incompatibility_reason(profile, &state.profiles, engine) {
            return Err(GroupBuildError::IncompatibleMember {
                id: group.id.clone(),
                member_key: member.key.clone(),
                profile_id,
                reason,
            });
        }
        members.push(CompiledGroupMember {
            key: member.key.clone(),
            tag: profile_id.clone(),
            profile_id,
        });
    }
    let (initial_member_key, probe_url, probe_interval) = match group.mode {
        ProxyGroupMode::Manual => {
            // Stored probe fields on a Manual group are invalid state, not
            // silently discarded options: the same rejection the mutation
            // boundary applies on upsert.
            validated_probe_options(group).map_err(|reason| {
                GroupBuildError::InvalidProbeOptions {
                    id: group.id.clone(),
                    reason,
                }
            })?;
            let initial = match group.selected_member_key.as_deref() {
                Some(key) => {
                    let matches: Vec<&CompiledGroupMember> =
                        members.iter().filter(|m| m.key == key).collect();
                    match matches.len() {
                        0 => {
                            return Err(GroupBuildError::MissingInitialSelection {
                                id: group.id.clone(),
                                key: key.to_string(),
                            });
                        }
                        1 => key.to_string(),
                        _ => {
                            return Err(GroupBuildError::AmbiguousSelection {
                                id: group.id.clone(),
                                key: key.to_string(),
                            });
                        }
                    }
                }
                // No persisted selection yet: the first resolved member is
                // the deterministic initial member.
                None => members[0].key.clone(),
            };
            (Some(initial), None, None)
        }
        ProxyGroupMode::AutoLatency => {
            if group.selected_member_key.is_some() {
                return Err(GroupBuildError::AutoSelectedMember {
                    id: group.id.clone(),
                });
            }
            let (url, interval) = validated_probe_options(group).map_err(|reason| {
                GroupBuildError::InvalidProbeOptions {
                    id: group.id.clone(),
                    reason,
                }
            })?;
            (None, Some(url), Some(interval))
        }
    };
    let is_root = root_group_id == Some(group.id.as_str());
    // The sing-box root group takes the `proxy` tag every final rule already
    // names; an Xray root balancer keeps its group tag behind the loopback
    // `proxy` alias the Xray builder emits.
    let tag = if is_root && engine == CoreEngine::SingBox {
        "proxy".to_string()
    } else {
        group_tag(&group.id)
    };
    Ok(CompiledProxyGroup {
        id: group.id.clone(),
        name: group.name.clone(),
        engine,
        mode: group.mode,
        tag,
        members,
        initial_member_key,
        probe_url,
        probe_interval,
    })
}

/// Fail closed when an enabled rule targets a group the supplied plan does
/// not carry (or no plan was supplied at all). Builders call this exactly
/// where structured rules are consumed.
pub fn ensure_rules_compiled(
    rules: &[RoutingRule],
    plan: Option<&CompiledProxyGroups>,
    engine: CoreEngine,
) -> Result<(), GroupBuildError> {
    for rule in rules.iter().filter(|r| {
        r.enabled
            // Mirror `reachable_refs`: package-scoped rules never reach an
            // Xray config, so they demand no compiled group there; rules the
            // renderer cannot emit demand none anywhere.
            && rule_renderable_on(r, engine)
            && !(engine == CoreEngine::Xray
                && r.package_name
                    .as_ref()
                    .is_some_and(|packages| !packages.is_empty()))
    }) {
        if let RouteTarget::ProxyGroup { id } = rule.route_target()
            && plan.is_none_or(|plan| plan.by_id(&id).is_none())
        {
            return Err(GroupBuildError::MissingGroup {
                id,
                context: format!("routing rule \"{}\"", rule.id),
            });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxy_group::{
        ActiveTarget, ProfileIdentity, ProxyGroup, ProxyGroupMember, ProxyGroupMembership,
        ProxyGroupMode, ProxyGroupOrigin, RouteTarget,
    };
    use crate::share::parse_share_link;
    use crate::state::default_app_state;

    pub(super) fn profile(id: &str, uri: &str) -> crate::profile::Profile {
        let mut p = parse_share_link(uri, None).unwrap();
        p.meta_mut().id = id.into();
        p
    }

    pub(super) fn member(key: &str, p: &crate::profile::Profile) -> ProxyGroupMember {
        ProxyGroupMember {
            key: key.into(),
            profile_id: Some(p.meta().id.clone()),
            identity: ProfileIdentity::from_profile(p),
            source_tag: None,
        }
    }

    pub(super) fn group(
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
            probe_url: None,
            probe_interval_secs: None,
        }
    }

    fn rule(id: &str, target: RouteTarget) -> RoutingRule {
        let mut rule = RoutingRule {
            id: id.into(),
            remarks: id.into(),
            enabled: true,
            outbound_tag: String::new(),
            target: None,
            domain: Some(vec!["x.example".into()]),
            ip: None,
            port: None,
            network: None,
            protocol: None,
            process: None,
            package_name: None,
            source_ip: None,
        };
        rule.set_route_target(target);
        rule
    }

    pub(super) fn two_member_state(
        engine: CoreEngine,
        mode: ProxyGroupMode,
    ) -> (AppState, ProxyGroup) {
        let a = profile("a", "vless://u@a.example:443?type=tcp#A");
        let b = profile("b", "vless://u@b.example:443?type=tcp#B");
        let mut state = default_app_state();
        state.profiles = vec![a.clone(), b.clone()];
        let mut g = group(
            "pg1",
            engine,
            mode,
            vec![member("k1", &a), member("k2", &b)],
        );
        if mode == ProxyGroupMode::Manual {
            g.selected_member_key = Some("k2".into());
        }
        state.proxy_groups = vec![g.clone()];
        (state, g)
    }

    #[test]
    fn compiles_root_and_rule_groups_but_not_unrelated() {
        let (mut state, g) = two_member_state(CoreEngine::Xray, ProxyGroupMode::Manual);
        let _ = g;
        // An unrelated broken group (its only member is gone) must not fail.
        let ghost = profile("ghost", "vless://u@g.example:443?type=tcp#G");
        state.proxy_groups.push(group(
            "broken",
            CoreEngine::SingBox,
            ProxyGroupMode::Manual,
            vec![member("k1", &ghost)],
        ));
        let rules = vec![rule("r1", RouteTarget::proxy_group("pg1"))];
        let compiled = compile_proxy_groups(
            &state,
            CoreEngine::Xray,
            Some(&ActiveTarget::proxy_group("pg1")),
            &rules,
        )
        .unwrap();
        assert_eq!(compiled.groups.len(), 1);
        let root = compiled.root().unwrap();
        assert_eq!(root.initial_member().unwrap().profile_id, "b");
        assert_eq!(root.members.len(), 2);
    }

    #[test]
    fn missing_group_is_structured_with_context() {
        let (state, _) = two_member_state(CoreEngine::Xray, ProxyGroupMode::Manual);
        let rules = vec![rule("r9", RouteTarget::proxy_group("nope"))];
        let err = compile_proxy_groups(&state, CoreEngine::Xray, None, &rules).unwrap_err();
        assert_eq!(
            err,
            GroupBuildError::MissingGroup {
                id: "nope".into(),
                context: "routing rule \"r9\"".into(),
            }
        );
        let err = compile_proxy_groups(
            &state,
            CoreEngine::Xray,
            Some(&ActiveTarget::proxy_group("nope")),
            &[],
        )
        .unwrap_err();
        assert!(err.to_string().contains("active target"), "{err}");
    }

    #[test]
    fn engine_mismatch_and_cross_engine_member_fail_closed() {
        let (state, _) = two_member_state(CoreEngine::SingBox, ProxyGroupMode::Manual);
        // The sing-box group compiled for an xray launch.
        let err = compile_proxy_groups(
            &state,
            CoreEngine::Xray,
            Some(&ActiveTarget::proxy_group("pg1")),
            &[],
        )
        .unwrap_err();
        assert!(
            matches!(err, GroupBuildError::EngineMismatch { .. }),
            "{err}"
        );

        // A sing-box-only member inside an xray group.
        let h = profile("h", "hysteria2://pw@h.example:443?hysteria2port=443#H");
        let mut state2 = default_app_state();
        state2.profiles = vec![h.clone()];
        state2.proxy_groups = vec![group(
            "pg1",
            CoreEngine::Xray,
            ProxyGroupMode::Manual,
            vec![member("k1", &h)],
        )];
        let err = compile_proxy_groups(
            &state2,
            CoreEngine::Xray,
            Some(&ActiveTarget::proxy_group("pg1")),
            &[],
        )
        .unwrap_err();
        assert!(
            matches!(err, GroupBuildError::IncompatibleMember { .. }),
            "{err}"
        );
    }

    #[test]
    fn duplicate_group_id_in_state_fails_closed() {
        // Hand-edited/restored state bypasses mutation validation: two groups
        // sharing the referenced id must not silently resolve to the first.
        let (mut state, g) = two_member_state(CoreEngine::Xray, ProxyGroupMode::Manual);
        state.proxy_groups.push(g);
        let err = compile_proxy_groups(
            &state,
            CoreEngine::Xray,
            Some(&ActiveTarget::proxy_group("pg1")),
            &[],
        )
        .unwrap_err();
        assert_eq!(err, GroupBuildError::DuplicateGroupId { id: "pg1".into() });

        // An unreachable duplicate stays inert, like any unreachable group.
        let (mut state, _) = two_member_state(CoreEngine::Xray, ProxyGroupMode::Manual);
        let ghost = profile("ghost", "vless://u@g.example:443?type=tcp#G");
        let dup = group(
            "broken",
            CoreEngine::SingBox,
            ProxyGroupMode::Manual,
            vec![member("k1", &ghost)],
        );
        state.proxy_groups.push(dup.clone());
        state.proxy_groups.push(dup);
        assert!(
            compile_proxy_groups(
                &state,
                CoreEngine::Xray,
                Some(&ActiveTarget::proxy_group("pg1")),
                &[],
            )
            .is_ok()
        );
    }

    #[test]
    fn manual_group_with_probe_fields_is_rejected() {
        // A restored Manual group carrying probe fields: the same rejection
        // the upsert boundary applies, never a silent discard.
        let (mut state, _) = two_member_state(CoreEngine::Xray, ProxyGroupMode::Manual);
        state.proxy_groups[0].probe_url = Some("https://probe.example/check".into());
        let err = compile_proxy_groups(
            &state,
            CoreEngine::Xray,
            Some(&ActiveTarget::proxy_group("pg1")),
            &[],
        )
        .unwrap_err();
        assert!(
            matches!(err, GroupBuildError::InvalidProbeOptions { .. }),
            "{err}"
        );
    }

    #[test]
    fn probe_option_agreement_is_only_required_for_the_shared_xray_observatory() {
        // Two Auto groups with different valid intervals: sing-box urltests
        // carry their own options; Xray's one observatory cannot.
        let a = profile("a", "vless://u@a.example:443?type=tcp#A");
        let b = profile("b", "vless://u@b.example:443?type=tcp#B");
        let mut state = default_app_state();
        state.profiles = vec![a.clone(), b.clone()];
        let mut g1 = group(
            "pg1",
            CoreEngine::SingBox,
            ProxyGroupMode::AutoLatency,
            vec![member("k1", &a)],
        );
        g1.probe_interval_secs = Some(60);
        let mut g2 = group(
            "pg2",
            CoreEngine::SingBox,
            ProxyGroupMode::AutoLatency,
            vec![member("k1", &b)],
        );
        g2.probe_interval_secs = Some(120);
        state.proxy_groups = vec![g1, g2];
        let rules = vec![rule("r1", RouteTarget::proxy_group("pg2"))];
        assert!(
            compile_proxy_groups(
                &state,
                CoreEngine::SingBox,
                Some(&ActiveTarget::proxy_group("pg1")),
                &rules,
            )
            .is_ok()
        );
        // The same disagreement on Xray (groups rebound to Xray) fails.
        for g in &mut state.proxy_groups {
            g.engine = CoreEngine::Xray;
        }
        let err = compile_proxy_groups(
            &state,
            CoreEngine::Xray,
            Some(&ActiveTarget::proxy_group("pg1")),
            &rules,
        )
        .unwrap_err();
        assert!(
            matches!(err, GroupBuildError::InvalidProbeOptions { .. }),
            "{err}"
        );
    }

    #[test]
    fn package_scoped_rule_reachability_is_engine_specific() {
        // Xray drops package-scoped rules wholesale, so a group only they
        // reference cannot block an Xray launch; sing-box emits them.
        let (state, _) = two_member_state(CoreEngine::Xray, ProxyGroupMode::Manual);
        let mut package_rule = rule("r1", RouteTarget::proxy_group("missing"));
        package_rule.package_name = Some(vec!["com.example.app".into()]);
        let compiled = compile_proxy_groups(
            &state,
            CoreEngine::Xray,
            None,
            std::slice::from_ref(&package_rule),
        )
        .unwrap();
        assert!(compiled.is_empty());
        let err = compile_proxy_groups(
            &state,
            CoreEngine::SingBox,
            None,
            std::slice::from_ref(&package_rule),
        )
        .unwrap_err();
        assert!(matches!(err, GroupBuildError::MissingGroup { .. }), "{err}");
        // The same rule without a package reaches both engines.
        let plain = rule("r1", RouteTarget::proxy_group("missing"));
        assert!(
            compile_proxy_groups(&state, CoreEngine::Xray, None, std::slice::from_ref(&plain))
                .is_err()
        );
    }

    #[test]
    fn via_chain_hop_on_the_other_engine_fails() {
        let hop = profile("hop", "hysteria2://pw@h.example:443?hysteria2port=443#H");
        let mut a = profile("a", "trojan://pw@a.example:443#A");
        a.meta_mut().via = Some("hop".into());
        let mut state = default_app_state();
        state.profiles = vec![a.clone(), hop];
        state.proxy_groups = vec![group(
            "pg1",
            CoreEngine::Xray,
            ProxyGroupMode::Manual,
            vec![member("k1", &a)],
        )];
        let err = compile_proxy_groups(
            &state,
            CoreEngine::Xray,
            Some(&ActiveTarget::proxy_group("pg1")),
            &[],
        )
        .unwrap_err();
        assert!(
            matches!(err, GroupBuildError::IncompatibleMember { .. }),
            "{err}"
        );
    }

    #[test]
    fn unavailable_and_empty_members_fail_closed() {
        let a = profile("a", "vless://u@a.example:443?type=tcp#A");
        let mut state = default_app_state();
        state.proxy_groups = vec![group(
            "pg1",
            CoreEngine::Xray,
            ProxyGroupMode::Manual,
            vec![member("k1", &a)],
        )];
        let err = compile_proxy_groups(
            &state,
            CoreEngine::Xray,
            Some(&ActiveTarget::proxy_group("pg1")),
            &[],
        )
        .unwrap_err();
        assert!(
            matches!(err, GroupBuildError::UnavailableMember { .. }),
            "{err}"
        );

        let mut state2 = default_app_state();
        state2.proxy_groups = vec![group(
            "pg1",
            CoreEngine::Xray,
            ProxyGroupMode::Manual,
            vec![],
        )];
        let err = compile_proxy_groups(
            &state2,
            CoreEngine::Xray,
            Some(&ActiveTarget::proxy_group("pg1")),
            &[],
        )
        .unwrap_err();
        assert_eq!(err, GroupBuildError::EmptyGroup { id: "pg1".into() });
    }

    #[test]
    fn manual_selection_resolution_is_deterministic() {
        // No persisted selection: the first resolved member is initial.
        let (mut state, _) = two_member_state(CoreEngine::Xray, ProxyGroupMode::Manual);
        state.proxy_groups[0].selected_member_key = None;
        let compiled = compile_proxy_groups(
            &state,
            CoreEngine::Xray,
            Some(&ActiveTarget::proxy_group("pg1")),
            &[],
        )
        .unwrap();
        assert_eq!(
            compiled.root().unwrap().initial_member_key.as_deref(),
            Some("k1")
        );

        // A selection naming a missing member fails instead of picking one.
        state.proxy_groups[0].selected_member_key = Some("nope".into());
        let err = compile_proxy_groups(
            &state,
            CoreEngine::Xray,
            Some(&ActiveTarget::proxy_group("pg1")),
            &[],
        )
        .unwrap_err();
        assert!(
            matches!(err, GroupBuildError::MissingInitialSelection { .. }),
            "{err}"
        );
    }

    #[test]
    fn auto_probe_options_are_validated_and_shared() {
        let (mut state, _) = two_member_state(CoreEngine::Xray, ProxyGroupMode::AutoLatency);
        let compiled = compile_proxy_groups(
            &state,
            CoreEngine::Xray,
            Some(&ActiveTarget::proxy_group("pg1")),
            &[],
        )
        .unwrap();
        let (url, interval) = compiled.shared_probe_options().unwrap();
        assert_eq!(url, crate::state::DEFAULT_DELAY_TEST_URL);
        assert_eq!(interval, Duration::from_secs(60));

        state.proxy_groups[0].probe_url = Some("http://127.0.0.1/check".into());
        let err = compile_proxy_groups(
            &state,
            CoreEngine::Xray,
            Some(&ActiveTarget::proxy_group("pg1")),
            &[],
        )
        .unwrap_err();
        assert!(
            matches!(err, GroupBuildError::InvalidProbeOptions { .. }),
            "{err}"
        );

        state.proxy_groups[0].probe_url = None;
        state.proxy_groups[0].probe_interval_secs = Some(5);
        let err = compile_proxy_groups(
            &state,
            CoreEngine::Xray,
            Some(&ActiveTarget::proxy_group("pg1")),
            &[],
        )
        .unwrap_err();
        assert!(
            matches!(err, GroupBuildError::InvalidProbeOptions { .. }),
            "{err}"
        );

        state.proxy_groups[0].probe_interval_secs = None;
        state.proxy_groups[0].selected_member_key = Some("k1".into());
        let err = compile_proxy_groups(
            &state,
            CoreEngine::Xray,
            Some(&ActiveTarget::proxy_group("pg1")),
            &[],
        )
        .unwrap_err();
        assert_eq!(
            err,
            GroupBuildError::AutoSelectedMember { id: "pg1".into() }
        );
    }

    #[test]
    fn disabled_rules_do_not_make_a_group_reachable() {
        let (mut state, _) = two_member_state(CoreEngine::Xray, ProxyGroupMode::Manual);
        state.proxy_groups[0].members.clear();
        let mut disabled = rule("r1", RouteTarget::proxy_group("pg1"));
        disabled.enabled = false;
        let compiled = compile_proxy_groups(
            &state,
            CoreEngine::Xray,
            None,
            std::slice::from_ref(&disabled),
        )
        .unwrap();
        assert!(compiled.is_empty());
    }

    #[test]
    fn root_tag_depends_on_engine_but_never_on_selection() {
        let (state, _) = two_member_state(CoreEngine::SingBox, ProxyGroupMode::Manual);
        let compiled = compile_proxy_groups(
            &state,
            CoreEngine::SingBox,
            Some(&ActiveTarget::proxy_group("pg1")),
            &[],
        )
        .unwrap();
        assert_eq!(compiled.root().unwrap().tag, "proxy");

        let (state, _) = two_member_state(CoreEngine::Xray, ProxyGroupMode::Manual);
        let compiled = compile_proxy_groups(
            &state,
            CoreEngine::Xray,
            Some(&ActiveTarget::proxy_group("pg1")),
            &[],
        )
        .unwrap();
        assert_eq!(compiled.root().unwrap().tag, "group:pg1");
        assert_eq!(compiled.tag_for("pg1"), Some("group:pg1"));
    }
}

#[cfg(test)]
mod builder_tests {
    use super::tests::{group, member, profile, two_member_state};
    use super::*;
    use crate::core_config::{build_core_config, build_core_config_for_state};
    use crate::data_path_plan::{AppRouting, HostTraits};
    use crate::route::{RouteBlockRef, RuleBlock};
    use crate::state::default_app_state;
    use crate::state::{RoutingMode, RoutingRule};

    pub(super) const HOST: HostTraits = HostTraits {
        proxy_modes: true,
        app_routing: AppRouting::PerProcess,
    };

    fn build(state: &AppState) -> Result<crate::core_config::CoreConfig, String> {
        build_core_config_for_state(state, None, "", HOST)
    }

    fn outbounds<'a>(cfg: &'a serde_json::Value, key: &str) -> &'a [serde_json::Value] {
        cfg[key].as_array().map(|v| v.as_slice()).unwrap_or(&[])
    }

    fn rule_group_state(engine: CoreEngine, active_uri: &str) -> AppState {
        let active = profile("active", active_uri);
        let m1 = profile("m1", "vless://u@m1.example:443?type=tcp#M1");
        let m2 = profile("m2", "vless://u@m2.example:443?type=tcp#M2");
        let mut state = default_app_state();
        state.profiles = vec![active.clone(), m1.clone(), m2.clone()];
        let mut g = group(
            "pg1",
            engine,
            ProxyGroupMode::Manual,
            vec![member("k1", &m1), member("k2", &m2)],
        );
        g.selected_member_key = Some("k1".into());
        state.proxy_groups = vec![g];
        state.active_id = Some(active.meta().id.clone());
        state.settings.routing_mode = RoutingMode::Rules;
        let mut rule = RoutingRule {
            id: "r1".into(),
            remarks: "to group".into(),
            enabled: true,
            outbound_tag: String::new(),
            target: None,
            domain: Some(vec!["x.example".into()]),
            ip: None,
            port: None,
            network: None,
            protocol: None,
            process: None,
            package_name: None,
            source_ip: None,
        };
        rule.set_route_target(RouteTarget::proxy_group("pg1"));
        state.rule_blocks = vec![RuleBlock {
            id: "b1".into(),
            name: "b1".into(),
            rules: vec![rule],
            source_sub_id: None,
        }];
        state.routes[0].blocks = vec![RouteBlockRef {
            block_id: "b1".into(),
            enabled: true,
        }];
        state
    }

    #[test]
    fn singbox_manual_root_is_a_selector_without_a_pinned_default() {
        let (mut state, _) = two_member_state(CoreEngine::SingBox, ProxyGroupMode::Manual);
        state.active_target = Some(ActiveTarget::proxy_group("pg1"));
        let cfg = build(&state).unwrap();
        assert_eq!(cfg.engine(), CoreEngine::SingBox);
        let selector = outbounds(&cfg.config, "outbounds")
            .iter()
            .find(|o| o["tag"] == "proxy")
            .unwrap();
        assert_eq!(selector["type"], "selector");
        assert_eq!(selector["outbounds"], serde_json::json!(["a", "b"]));
        // The Manual selection is launch-only materialization: never a
        // sing-box `default`, so the semantic config is selection-independent.
        assert!(selector.get("default").is_none());
        assert_eq!(cfg.config["route"]["final"], "proxy");
        let mut reselected = state.clone();
        reselected.proxy_groups[0].selected_member_key = Some("k1".into());
        assert_eq!(build(&reselected).unwrap().config, cfg.config);
    }

    #[test]
    fn renderer_eligibility_matches_each_builder() {
        let rule = |domain: Option<Vec<String>>, ip: Option<Vec<String>>| RoutingRule {
            id: "r".into(),
            remarks: String::new(),
            enabled: true,
            outbound_tag: String::new(),
            target: None,
            domain,
            ip,
            port: None,
            network: None,
            protocol: None,
            process: None,
            package_name: None,
            source_ip: None,
        };
        let some = |v: &str| Some(vec![v.to_string()]);
        // Xray drops the whole rule when a present IP list filters to
        // nothing, even beside a valid domain; sing-box emits the `#` IP
        // entry as an ip_cidr matcher, so the rule renders there.
        let mixed = rule(some("example.com"), some("# 10.0.0.0/8"));
        assert!(!rule_renderable_on(&mixed, CoreEngine::Xray));
        assert!(rule_renderable_on(&mixed, CoreEngine::SingBox));
        let comment_ip = rule(None, some("# 10.0.0.0/8"));
        assert!(!rule_renderable_on(&comment_ip, CoreEngine::Xray));
        assert!(rule_renderable_on(&comment_ip, CoreEngine::SingBox));
        // Comment-only domains render on neither core.
        let comment_domain = rule(some("# disabled.example"), None);
        assert!(!rule_renderable_on(&comment_domain, CoreEngine::Xray));
        assert!(!rule_renderable_on(&comment_domain, CoreEngine::SingBox));
        // Valid domains render on both.
        let valid = rule(some("example.com"), None);
        assert!(rule_renderable_on(&valid, CoreEngine::Xray));
        assert!(rule_renderable_on(&valid, CoreEngine::SingBox));
    }

    #[test]
    fn singbox_auto_root_is_a_urltest_with_validated_probe_options() {
        let (mut state, _) = two_member_state(CoreEngine::SingBox, ProxyGroupMode::AutoLatency);
        state.active_target = Some(ActiveTarget::proxy_group("pg1"));
        let cfg = build(&state).unwrap();
        let urltest = outbounds(&cfg.config, "outbounds")
            .iter()
            .find(|o| o["tag"] == "proxy")
            .unwrap();
        assert_eq!(urltest["type"], "urltest");
        assert_eq!(urltest["outbounds"], serde_json::json!(["a", "b"]));
        assert_eq!(urltest["url"], crate::state::DEFAULT_DELAY_TEST_URL);
        assert_eq!(urltest["interval"], "60s");
        assert_eq!(urltest["idle_timeout"], "1800s");

        state.proxy_groups[0].probe_url = Some("https://probe.example/check".into());
        state.proxy_groups[0].probe_interval_secs = Some(30);
        let cfg = build(&state).unwrap();
        let urltest = outbounds(&cfg.config, "outbounds")
            .iter()
            .find(|o| o["tag"] == "proxy")
            .unwrap();
        assert_eq!(urltest["url"], "https://probe.example/check");
        assert_eq!(urltest["interval"], "30s");
        assert_eq!(urltest["idle_timeout"], "1800s");

        // Past sing-box's 30m idle default (1860s = 31m): the idle timeout
        // follows the interval (plus a margin so the scheduled probe runs
        // before the idle cutoff) instead of expiring results between probes.
        state.proxy_groups[0].probe_interval_secs = Some(1860);
        let cfg = build(&state).unwrap();
        let urltest = outbounds(&cfg.config, "outbounds")
            .iter()
            .find(|o| o["tag"] == "proxy")
            .unwrap();
        assert_eq!(urltest["interval"], "1860s");
        assert_eq!(urltest["idle_timeout"], "1920s");
    }

    #[test]
    fn singbox_root_group_rule_stays_group_when_profile_shares_its_legacy_tag() {
        // pg1 is the root group (tag `proxy`) and a profile is literally
        // named `group:pg1`: a typed ProxyGroup rule must render to the
        // group, not to that profile's outbound.
        let mut state = rule_group_state(
            CoreEngine::SingBox,
            "vless://u@active.example:443?type=tcp#Active",
        );
        state.active_target = Some(ActiveTarget::proxy_group("pg1"));
        state.active_id = None;
        let shadow = profile("group:pg1", "vless://u@shadow.example:443?type=tcp#Shadow");
        state.profiles.push(shadow);
        // The typed rule carries no legacy projection at all.
        state.rule_blocks[0].rules[0].outbound_tag = String::new();
        let cfg = build(&state).unwrap();
        assert_eq!(cfg.engine(), CoreEngine::SingBox);
        let rules = cfg.config["route"]["rules"].as_array().unwrap();
        let rule = rules
            .iter()
            .find(|r| r["domain_keyword"] == serde_json::json!(["x.example"]))
            .expect("domain rule emitted");
        assert_eq!(rule["outbound"], "proxy");
    }

    #[test]
    fn singbox_rule_targets_the_group_outbound() {
        // TUIC only runs on sing-box, so the launch engine is sing-box.
        let state = rule_group_state(
            CoreEngine::SingBox,
            "tuic://u:pw@a.example:443?sni=a.example#A",
        );
        let cfg = build(&state).unwrap();
        let selector = outbounds(&cfg.config, "outbounds")
            .iter()
            .find(|o| o["tag"] == "group:pg1")
            .unwrap();
        assert_eq!(selector["type"], "selector");
        assert_eq!(selector["outbounds"], serde_json::json!(["m1", "m2"]));
        let rule = cfg.config["route"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["outbound"] == "group:pg1" && r["domain_keyword"].is_array())
            .expect("rule routes to the group outbound");
        assert_eq!(rule["domain_keyword"], serde_json::json!(["x.example"]));
    }

    #[test]
    fn xray_manual_root_is_a_balancer_behind_the_loopback_alias() {
        let (mut state, _) = two_member_state(CoreEngine::Xray, ProxyGroupMode::Manual);
        state.active_target = Some(ActiveTarget::proxy_group("pg1"));
        let cfg = build(&state).unwrap();
        assert_eq!(cfg.engine(), CoreEngine::Xray);
        let balancers = cfg.config["routing"]["balancers"].as_array().unwrap();
        assert_eq!(balancers.len(), 1);
        assert_eq!(balancers[0]["tag"], "group:pg1");
        assert_eq!(
            balancers[0]["selector"],
            serde_json::json!(["ksg:00000000:a", "ksg:00000001:b"])
        );
        assert_eq!(balancers[0]["strategy"]["type"], "roundRobin");
        assert!(balancers[0].get("fallbackTag").is_none());
        // The loopback `proxy` alias re-enters routing, where the
        // proxy-select rule hands off to the balancer; the final rule keeps
        // naming `proxy` unchanged.
        let alias = outbounds(&cfg.config, "outbounds")
            .iter()
            .find(|o| o["tag"] == "proxy")
            .unwrap();
        assert_eq!(alias["protocol"], "loopback");
        let rules = cfg.config["routing"]["rules"].as_array().unwrap();
        assert!(
            rules
                .iter()
                .any(|r| r["inboundTag"] == serde_json::json!(["proxy-select"])
                    && r["balancerTag"] == "group:pg1"),
            "{rules:?}"
        );
        assert!(rules.iter().any(|r| r["outboundTag"] == "proxy"));
        // Semantic config independence from the Manual selection.
        let mut reselected = state.clone();
        reselected.proxy_groups[0].selected_member_key = Some("k1".into());
        assert_eq!(build(&reselected).unwrap().config, cfg.config);
        // ...while the plan still carries the initial member for runtime.
        let plan = compile_proxy_groups(
            &reselected,
            CoreEngine::Xray,
            reselected.active_target.as_ref(),
            &[],
        )
        .unwrap();
        assert_eq!(plan.root().unwrap().initial_member().unwrap().key, "k1");
    }

    #[test]
    fn xray_auto_root_is_least_ping_over_the_shared_observatory() {
        let (mut state, _) = two_member_state(CoreEngine::Xray, ProxyGroupMode::AutoLatency);
        state.active_target = Some(ActiveTarget::proxy_group("pg1"));
        state.proxy_groups[0].probe_interval_secs = Some(45);
        let cfg = build(&state).unwrap();
        let balancers = cfg.config["routing"]["balancers"].as_array().unwrap();
        assert_eq!(balancers[0]["strategy"]["type"], "leastPing");
        let obs = &cfg.config["observatory"];
        assert_eq!(
            obs["subjectSelector"],
            serde_json::json!(["ksg:00000000:a", "ksg:00000001:b"])
        );
        assert_eq!(obs["probeURL"], crate::state::DEFAULT_DELAY_TEST_URL);
        assert_eq!(obs["probeInterval"], "45s");
        // With no alive observation leastPing has no pick: the balancer must
        // fail closed into the blackhole outbound, never direct or a member.
        assert_eq!(balancers[0]["fallbackTag"], "block");
    }

    #[test]
    fn xray_rule_targets_the_group_balancer() {
        let state = rule_group_state(CoreEngine::Xray, "trojan://pw@a.example:443#A");
        let cfg = build(&state).unwrap();
        let rules = cfg.config["routing"]["rules"].as_array().unwrap();
        let rule = rules
            .iter()
            .find(|r| r["balancerTag"] == "group:pg1")
            .expect("rule routes to the group balancer");
        assert!(rule.get("outboundTag").is_none(), "{rule:?}");
        assert_eq!(rule["domain"], serde_json::json!(["x.example"]));
    }

    #[test]
    fn group_referenced_twice_compiles_once() {
        let mut state = rule_group_state(CoreEngine::Xray, "trojan://pw@a.example:443#A");
        state.routes[0].set_final_target(RouteTarget::proxy_group("pg1"));
        let cfg = build(&state).unwrap();
        let balancers = cfg.config["routing"]["balancers"].as_array().unwrap();
        assert_eq!(balancers.len(), 1);
    }

    #[test]
    fn broken_reachable_group_fails_the_build_unrelated_one_does_not() {
        let (mut state, _) = two_member_state(CoreEngine::Xray, ProxyGroupMode::Manual);
        state.active_target = Some(ActiveTarget::proxy_group("pg1"));
        let ghost = profile("ghost", "vless://u@g.example:443?type=tcp#G");
        state.proxy_groups.push(group(
            "broken",
            CoreEngine::SingBox,
            ProxyGroupMode::Manual,
            vec![member("k1", &ghost)],
        ));
        assert!(build(&state).is_ok());

        // Removing a reachable member breaks the launch: no fallback.
        state.profiles.retain(|p| p.meta().id != "b");
        state.proxy_groups[1].members.clear();
        let err = build(&state).unwrap_err();
        assert!(
            err.contains("member \"k2\"") && err.contains("unavailable"),
            "{err}"
        );
    }

    #[test]
    fn cross_engine_rule_group_fails_the_build() {
        // A sing-box group targeted from an xray profile's rules.
        let state = rule_group_state(CoreEngine::SingBox, "trojan://pw@a.example:443#A");
        // Trojan resolves to xray by preference only when forced... force by
        // building as sing-box root is not possible here; instead flip the
        // group to sing-box while the active profile is vless (xray).
        let mut state = state;
        state.profiles[0] = profile("active", "vless://u@a.example:443?type=tcp#A");
        let err = build(&state).unwrap_err();
        assert!(
            err.contains("runs on SingBox") && err.contains("Xray"),
            "{err}"
        );
    }

    #[test]
    fn no_group_state_builds_identically_to_the_legacy_entry() {
        let p = profile("a", "vless://u@a.example:443?type=tcp#A");
        let mut state = default_app_state();
        state.profiles = vec![p.clone()];
        state.active_id = Some("a".into());
        let via_state = build(&state).unwrap();
        let via_legacy =
            build_core_config(&p, &state.settings, &[], std::slice::from_ref(&p), "", HOST)
                .unwrap();
        assert_eq!(via_state.config, via_legacy.config);
        assert_eq!(via_state.engine(), via_legacy.engine());
    }

    fn readiness(
        state: &AppState,
        unavailable: &[crate::profile::Protocol],
    ) -> crate::contract::ReadinessReport {
        crate::readiness::check_readiness_with(state, None, HOST, unavailable, "", |_, _| {}, None)
            .unwrap()
    }

    #[test]
    fn readiness_accepts_a_valid_group_root() {
        let (mut state, _) = two_member_state(CoreEngine::SingBox, ProxyGroupMode::Manual);
        state.active_target = Some(ActiveTarget::proxy_group("pg1"));
        let report = readiness(&state, &[]);
        assert!(report.ok, "{:?}", report.issues);
        assert_eq!(report.engine, Some(CoreEngine::SingBox));
        assert_eq!(report.profile_id, None);
    }

    #[test]
    fn readiness_reports_structured_group_errors_not_no_active_profile() {
        let mut state = default_app_state();
        state.proxy_groups = vec![group(
            "pg1",
            CoreEngine::Xray,
            ProxyGroupMode::Manual,
            vec![],
        )];
        state.active_target = Some(ActiveTarget::proxy_group("pg1"));
        let report = readiness(&state, &[]);
        assert!(!report.ok);
        assert!(
            report.issues.iter().any(|i| matches!(
                i,
                crate::contract::ReadinessIssue::ConfigError { message }
                if message.contains("pg1") && message.contains("has no members")
            )),
            "{:?}",
            report.issues
        );
        assert_eq!(report.engine, Some(CoreEngine::Xray));
    }

    #[test]
    fn readiness_ignores_an_unrelated_broken_group() {
        let (mut state, _) = two_member_state(CoreEngine::Xray, ProxyGroupMode::Manual);
        state.active_target = Some(ActiveTarget::proxy_group("pg1"));
        let ghost = profile("ghost", "vless://u@g.example:443?type=tcp#G");
        state.proxy_groups.push(group(
            "broken",
            CoreEngine::SingBox,
            ProxyGroupMode::Manual,
            vec![member("k1", &ghost)],
        ));
        let report = readiness(&state, &[]);
        assert!(report.ok, "{:?}", report.issues);
    }

    #[test]
    fn readiness_collects_port_collision_for_a_group_root() {
        let (mut state, _) = two_member_state(CoreEngine::Xray, ProxyGroupMode::Manual);
        state.active_target = Some(ActiveTarget::proxy_group("pg1"));
        state.settings.local_socks_port = Some(10808);
        state.settings.local_http_port = Some(10808);
        let report = readiness(&state, &[]);
        assert!(!report.ok);
        assert!(
            report
                .issues
                .iter()
                .any(|i| matches!(i, crate::contract::ReadinessIssue::PortCollision(_)))
        );
    }

    #[test]
    fn readiness_refuses_an_unavailable_member_protocol() {
        let naive = profile("n", "naive+https://u:p@n.example:443#NaiveNode");
        let ok = profile("a", "vless://u@a.example:443?type=tcp#A");
        let mut state = default_app_state();
        state.profiles = vec![naive.clone(), ok.clone()];
        state.proxy_groups = vec![group(
            "pg1",
            CoreEngine::SingBox,
            ProxyGroupMode::Manual,
            vec![member("k1", &naive), member("k2", &ok)],
        )];
        state.active_target = Some(ActiveTarget::proxy_group("pg1"));
        let report = readiness(&state, &[crate::profile::Protocol::Naive]);
        assert!(!report.ok);
        assert!(
            report.issues.iter().any(|i| matches!(
                i,
                crate::contract::ReadinessIssue::ConfigError { message }
                if message.contains("Naive")
            )),
            "{:?}",
            report.issues
        );
    }

    #[test]
    fn readiness_refuses_an_unavailable_member_of_a_rule_targeted_group() {
        // A profile root whose rules target a group with an unavailable member:
        // readiness must refuse over the reachable members, not just the root.
        let mut state = rule_group_state(
            CoreEngine::SingBox,
            "tuic://u:pw@a.example:443?sni=a.example#A",
        );
        let naive = profile("n", "naive+https://u:p@n.example:443#NaiveNode");
        state.profiles.push(naive.clone());
        state.proxy_groups[0].members = vec![member("k1", &naive)];
        let report = readiness(&state, &[crate::profile::Protocol::Naive]);
        assert!(!report.ok, "{:?}", report.issues);
        assert!(report.issues.iter().any(|i| matches!(
            i,
            crate::contract::ReadinessIssue::ConfigError { message }
            if message.contains("Naive")
        )));

        // The same group unreferenced by any rule: its unavailable member must
        // not block the unrelated profile launch.
        state.rule_blocks[0].rules[0].set_route_target(RouteTarget::Direct);
        let report = readiness(&state, &[crate::profile::Protocol::Naive]);
        assert!(report.ok, "{:?}", report.issues);
    }

    #[test]
    fn xray_non_root_group_naming_the_active_profile_selects_member_tag() {
        // The active profile also rides its namespaced member tag (emitted as
        // a clone of the shared `proxy` outbound): selectors must name member
        // tags only, because a bare `proxy` selector entry prefix-matches
        // unrelated outbounds like `proxy-backup`. Covers the single-member
        // group and a mixed group (active must not drop).
        for (mode, member_ids, selector, subjects) in [
            (
                ProxyGroupMode::Manual,
                vec!["active"],
                vec!["ksg:00000000:active"],
                None,
            ),
            (
                ProxyGroupMode::Manual,
                vec!["active", "b"],
                vec!["ksg:00000000:active", "ksg:00000001:b"],
                None,
            ),
            (
                ProxyGroupMode::AutoLatency,
                vec!["active", "b"],
                vec!["ksg:00000000:active", "ksg:00000001:b"],
                Some(vec!["ksg:00000000:active", "ksg:00000001:b"]),
            ),
        ] {
            let active = profile("active", "trojan://pw@a.example:443#A");
            let b = profile("b", "vless://u@b.example:443?type=tcp#B");
            let by_id = |id: &str| if id == "active" { &active } else { &b };
            let mut state = default_app_state();
            state.profiles = vec![active.clone(), b.clone()];
            let mut g = group(
                "pg1",
                CoreEngine::Xray,
                mode,
                member_ids
                    .iter()
                    .enumerate()
                    .map(|(i, id)| member(&format!("k{i}"), by_id(id)))
                    .collect(),
            );
            if mode == ProxyGroupMode::Manual {
                g.selected_member_key = Some("k0".into());
            }
            state.proxy_groups = vec![g];
            state.active_id = Some("active".into());
            state.settings.routing_mode = RoutingMode::Rules;
            let mut rule = RoutingRule {
                id: "r1".into(),
                remarks: "to group".into(),
                enabled: true,
                outbound_tag: String::new(),
                target: None,
                domain: Some(vec!["x.example".into()]),
                ip: None,
                port: None,
                network: None,
                protocol: None,
                process: None,
                package_name: None,
                source_ip: None,
            };
            rule.set_route_target(RouteTarget::proxy_group("pg1"));
            state.rule_blocks = vec![RuleBlock {
                id: "b1".into(),
                name: "b1".into(),
                rules: vec![rule],
                source_sub_id: None,
            }];
            state.routes[0].blocks = vec![RouteBlockRef {
                block_id: "b1".into(),
                enabled: true,
            }];
            let cfg = build(&state).unwrap();
            let balancers = cfg.config["routing"]["balancers"].as_array().unwrap();
            assert_eq!(balancers.len(), 1, "{mode:?}");
            assert_eq!(
                balancers[0]["selector"],
                serde_json::json!(selector),
                "{mode:?} {member_ids:?}"
            );
            let proxy_outbounds = outbounds(&cfg.config, "outbounds")
                .iter()
                .filter(|o| o["tag"] == "proxy")
                .count();
            assert_eq!(proxy_outbounds, 1, "{mode:?} {member_ids:?}");
            let ksg_active = outbounds(&cfg.config, "outbounds")
                .iter()
                .filter(|o| o["tag"] == "ksg:00000000:active")
                .count();
            assert_eq!(ksg_active, 1, "{mode:?} {member_ids:?}");
            if let Some(subjects) = subjects {
                assert_eq!(
                    cfg.config["observatory"]["subjectSelector"],
                    serde_json::json!(subjects),
                    "{mode:?}"
                );
            }
        }
    }

    #[test]
    fn xray_root_member_via_another_member_emits_the_hop_once() {
        // Root group {A via B, B}: B is both a member outbound (in head) and
        // A's hop. Emitting it twice would duplicate the tag in one config.
        let mut a = profile("a", "vless://u@a.example:443?type=tcp#A");
        a.meta_mut().via = Some("b".into());
        let b = profile("b", "vless://u@b.example:443?type=tcp#B");
        let mut state = default_app_state();
        state.profiles = vec![a.clone(), b.clone()];
        let mut g = group(
            "pg1",
            CoreEngine::Xray,
            ProxyGroupMode::Manual,
            vec![member("k1", &a), member("k2", &b)],
        );
        g.selected_member_key = Some("k1".into());
        state.proxy_groups = vec![g];
        state.active_target = Some(ActiveTarget::proxy_group("pg1"));
        let cfg = build(&state).unwrap();
        let tags: Vec<&str> = outbounds(&cfg.config, "outbounds")
            .iter()
            .filter_map(|o| o["tag"].as_str())
            .collect();
        let mut sorted = tags.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(
            sorted.len(),
            tags.len(),
            "duplicate outbound tags: {tags:?}"
        );
        let a_ob = outbounds(&cfg.config, "outbounds")
            .iter()
            .find(|o| o["tag"] == "ksg:00000000:a")
            .unwrap();
        assert_eq!(
            a_ob["streamSettings"]["sockopt"]["dialerProxy"],
            "ksg:00000001:b"
        );
    }

    #[test]
    fn xray_selector_prefix_never_selects_a_non_member() {
        // Xray balancer selectors match by prefix: raw member tag `node`
        // would also select the non-member outbound `node-backup`. The
        // namespaced member tags must match exactly one outbound each.
        let active = profile("active", "trojan://pw@a.example:443#A");
        let node = profile("node", "vless://u@n.example:443?type=tcp#Node");
        let backup = profile("node-backup", "vless://u@nb.example:443?type=tcp#Backup");
        let mut state = default_app_state();
        state.profiles = vec![active.clone(), node.clone(), backup.clone()];
        let mut g = group(
            "pg1",
            CoreEngine::Xray,
            ProxyGroupMode::Manual,
            vec![member("k1", &node)],
        );
        g.selected_member_key = Some("k1".into());
        state.proxy_groups = vec![g];
        state.active_id = Some("active".into());
        state.settings.routing_mode = RoutingMode::Rules;
        let rule_to = |id: &str, domain: &str, target: RouteTarget| {
            let mut rule = RoutingRule {
                id: id.into(),
                remarks: id.into(),
                enabled: true,
                outbound_tag: String::new(),
                target: None,
                domain: Some(vec![domain.into()]),
                ip: None,
                port: None,
                network: None,
                protocol: None,
                process: None,
                package_name: None,
                source_ip: None,
            };
            rule.set_route_target(target);
            rule
        };
        state.rule_blocks = vec![RuleBlock {
            id: "b1".into(),
            name: "b1".into(),
            rules: vec![
                rule_to("r1", "x.example", RouteTarget::proxy_group("pg1")),
                rule_to("r2", "y.example", RouteTarget::profile("node-backup")),
            ],
            source_sub_id: None,
        }];
        state.routes[0].blocks = vec![RouteBlockRef {
            block_id: "b1".into(),
            enabled: true,
        }];
        let cfg = build(&state).unwrap();
        let balancers = cfg.config["routing"]["balancers"].as_array().unwrap();
        assert_eq!(balancers.len(), 1);
        let selector: Vec<String> = balancers[0]["selector"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect();
        assert_eq!(selector, vec!["ksg:00000000:node".to_string()]);
        let outbound_tags: Vec<&str> = outbounds(&cfg.config, "outbounds")
            .iter()
            .filter_map(|o| o["tag"].as_str())
            .collect();
        for entry in &selector {
            let matched: Vec<&&str> = outbound_tags
                .iter()
                .filter(|tag| tag.starts_with(entry.as_str()))
                .collect();
            assert_eq!(matched.len(), 1, "selector {entry} matched {matched:?}");
            assert_eq!(*matched[0], entry.as_str());
        }
        assert!(outbound_tags.contains(&"node-backup"));
    }

    #[test]
    fn typed_only_group_rule_renders_on_both_engines() {
        // A restored rule whose typed target names the group but whose legacy
        // projection is empty: both builders render the effective typed
        // target, exactly as the compiler reaches it.
        let mut sb_state = rule_group_state(
            CoreEngine::SingBox,
            "tuic://u:pw@a.example:443?sni=a.example#A",
        );
        sb_state.rule_blocks[0].rules[0].outbound_tag.clear();
        let cfg = build(&sb_state).unwrap();
        assert!(
            cfg.config["route"]["rules"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["outbound"] == "group:pg1"),
            "{:?}",
            cfg.config["route"]["rules"]
        );

        let mut xr_state = rule_group_state(CoreEngine::Xray, "trojan://pw@a.example:443#A");
        xr_state.rule_blocks[0].rules[0].outbound_tag.clear();
        let cfg = build(&xr_state).unwrap();
        assert!(
            cfg.config["routing"]["rules"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["balancerTag"] == "group:pg1"),
            "{:?}",
            cfg.config["routing"]["rules"]
        );
    }

    #[test]
    fn package_scoped_broken_group_blocks_only_sing_box() {
        // A package-scoped rule targeting a missing group: sing-box emits the
        // rule and fails closed; Xray drops the rule and launches.
        let mut xr_state = rule_group_state(CoreEngine::Xray, "trojan://pw@a.example:443#A");
        xr_state.rule_blocks[0].rules[0].set_route_target(RouteTarget::proxy_group("missing"));
        xr_state.rule_blocks[0].rules[0].package_name = Some(vec!["com.example.app".into()]);
        assert!(build(&xr_state).is_ok());

        let mut sb_state = rule_group_state(
            CoreEngine::SingBox,
            "tuic://u:pw@a.example:443?sni=a.example#A",
        );
        sb_state.rule_blocks[0].rules[0].set_route_target(RouteTarget::proxy_group("missing"));
        sb_state.rule_blocks[0].rules[0].package_name = Some(vec!["com.example.app".into()]);
        let err = build(&sb_state).unwrap_err();
        assert!(err.contains("missing proxy group"), "{err}");
    }
}
