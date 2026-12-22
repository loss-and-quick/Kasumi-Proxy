//! The compiled routing/destination plan: the one place typed-vs-legacy
//! destinations are resolved, proxy groups are compiled, and emitted outbound
//! tags are assigned.
//!
//! Reachability, renderer eligibility, reserved-hop analysis and both config
//! builders consume this plan. Builders never decode destination strings
//! again and never apply a profile-existence precedence of their own: each
//! rule arrives with its final resolved destination (target, fallback
//! decision and emitted outbound/balancer/direct/block tag), and each profile
//! arrives with the emitted tag the [`EmittedTags`] registry assigned it.
//! Legacy decoding happens only here, at the compiler boundary.
//!
//! Groups nothing references are never compiled, so an unrelated broken group
//! cannot block a start. Reachable groups fail closed with a structured
//! [`GroupBuildError`]: never a silent direct/block/proxy fallback. A Manual
//! selection is carried as plan data only (initial member key); the semantic
//! config is selection-independent until the runtime stage (#540) applies it.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::time::Duration;

use crate::contract::TargetFallback;
use crate::core::rule_target_fallback_indexed;
use crate::enums::CoreEngine;
use crate::profile::Profile;
use crate::proxy_group::{
    ActiveTarget, PROXY_GROUP_TAG_PREFIX, ProxyGroup, ProxyGroupMode, RouteTarget,
    member_incompatibility_reason_indexed, resolve_proxy_group_members, resolve_route_target,
    validated_probe_options,
};
use crate::state::{AppState, RoutingRule};

/// The config tag a compiled group is referenced by: a sing-box outbound tag
/// or an Xray balancer tag. The active root group on sing-box is tagged
/// `proxy` instead (see [`CompiledProxyGroups::root`]); on Xray the root
/// balancer keeps this tag and a loopback `proxy` alias forwards to it.
pub fn group_tag(id: &str) -> String {
    format!("{PROXY_GROUP_TAG_PREFIX}{id}")
}

/// Tags a routing rule may name that are never a member outbound.
const SPECIAL_TAGS: [&str; 3] = ["proxy", "direct", "block"];

/// Reserved prefix of generated member outbound tags (both engines).
pub const XRAY_MEMBER_TAG_PREFIX: &str = "ksg:";

// ---------------------------------------------------------------------------
// Emitted-tag registry
// ---------------------------------------------------------------------------

/// Who owns an emitted config tag. Identity is what makes two emissions of
/// the same tag a collision (different owners) or a shared outbound (the
/// same profile emitted as member, rule target and hop).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TagOwner {
    Special(String),
    Group(String),
    RootProfile(String),
    Profile(String),
    Member {
        group: String,
        key: String,
        profile: String,
    },
}

impl TagOwner {
    /// The profile this owner ultimately emits, for profile-shaped owners.
    fn profile_id(&self) -> Option<&str> {
        match self {
            TagOwner::RootProfile(id) | TagOwner::Profile(id) => Some(id),
            TagOwner::Member { profile, .. } => Some(profile),
            TagOwner::Special(_) | TagOwner::Group(_) => None,
        }
    }

    /// Two owners share a tag legitimately only when they are the same owner
    /// or two shapes of the same profile's emission.
    fn compatible(&self, other: &TagOwner) -> bool {
        if self == other {
            return true;
        }
        // The root profile (and the sing-box root group) legitimately own the
        // seeded `proxy` special tag; every other claimant collides with it.
        let proxy_shared = |a: &TagOwner, b: &TagOwner| matches!((a, b), (TagOwner::Special(s), TagOwner::RootProfile(_)) | (TagOwner::RootProfile(_), TagOwner::Special(s)) if s == "proxy");
        if proxy_shared(self, other) {
            return true;
        }
        match (self.profile_id(), other.profile_id()) {
            (Some(a), Some(b)) => a == b,
            _ => false,
        }
    }
}

/// The single registry of outbound/balancer tags a compiled launch emits:
/// owner identity + emitted tag, seeded with the special outbounds.
/// Registering a tag for a different owner is a structured
/// [`GroupBuildError::TagCollision`], which is what makes a raw profile id
/// inside the generated `ksg:` namespace, a `group:<id>`-named profile, or a
/// `block`-named sing-box member collide explicitly instead of silently
/// merging two destinations.
#[derive(Debug, Clone, Default)]
pub struct EmittedTags {
    by_tag: HashMap<String, TagOwner>,
    /// Canonical emitted tag per profile id (its stable member tag when it
    /// rides as a group member, raw id elsewhere): what hops dial and
    /// selector lists name.
    by_profile: HashMap<String, String>,
    /// Member tag per profile id, for dialer purposes: a hop dials the
    /// member outbound, never the root profile's shared `proxy` alias.
    member_tag: HashMap<String, String>,
}

impl EmittedTags {
    pub fn new() -> Self {
        Self::default()
    }

    /// Seed the special outbounds (`proxy`/`direct`/`block`). A tag a group
    /// already owns (the sing-box root group owns `proxy`) is not reseeded.
    pub fn seed_specials(&mut self) {
        for tag in SPECIAL_TAGS {
            self.by_tag
                .entry(tag.to_string())
                .or_insert_with(|| TagOwner::Special(tag.to_string()));
        }
    }

    pub fn register(&mut self, owner: TagOwner, tag: &str) -> Result<(), GroupBuildError> {
        if let Some(existing) = self.by_tag.get(tag) {
            if existing.compatible(&owner) {
                return Ok(());
            }
            return Err(GroupBuildError::TagCollision {
                tag: tag.to_string(),
                reason: format!("already emitted by {existing:?}"),
            });
        }
        if let Some(pid) = owner.profile_id() {
            self.by_profile
                .entry(pid.to_string())
                .or_insert_with(|| tag.to_string());
            if matches!(owner, TagOwner::Member { .. }) {
                self.member_tag
                    .entry(pid.to_string())
                    .or_insert_with(|| tag.to_string());
            }
        }
        self.by_tag.insert(tag.to_string(), owner);
        Ok(())
    }

    pub fn owner_of(&self, tag: &str) -> Option<&TagOwner> {
        self.by_tag.get(tag)
    }

    pub fn contains(&self, tag: &str) -> bool {
        self.by_tag.contains_key(tag)
    }

    /// The emitted tag for a profile (its member tag when it rides as a
    /// group member, otherwise its raw id), when the plan emits it.
    pub fn tag_for_profile(&self, profile_id: &str) -> Option<&str> {
        self.by_profile.get(profile_id).map(String::as_str)
    }

    /// The member tag a profile rides under, when it is a group member.
    pub fn member_tag(&self, profile_id: &str) -> Option<&str> {
        self.member_tag.get(profile_id).map(String::as_str)
    }

    /// Xray owner-aware prefix policy: balancer selectors and observatory
    /// subjects match outbound tags by prefix, so no other emitted tag may
    /// extend a member tag (a profile tagged `ksg:00000000-backup` would be
    /// captured by the `ksg:00000000` selector entry) — that would silently
    /// route a non-member into the group. Sing-box selectors match exactly,
    /// so this check is Xray-only and exact-tag semantics elsewhere are
    /// unchanged.
    pub fn check_selector_prefixes(&self) -> Result<(), GroupBuildError> {
        for (member_tag, owner) in &self.by_tag {
            if !matches!(owner, TagOwner::Member { .. }) {
                continue;
            }
            for tag in self.by_tag.keys() {
                if tag != member_tag && tag.starts_with(member_tag.as_str()) {
                    return Err(GroupBuildError::TagCollision {
                        tag: tag.clone(),
                        reason: format!(
                            "Xray selector for member tag \"{member_tag}\" would prefix-match \
                             this outbound, which is not that member"
                        ),
                    });
                }
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Compiled groups
// ---------------------------------------------------------------------------

/// One compiled member: its stable key and the profile it resolved to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledGroupMember {
    pub key: String,
    pub profile_id: String,
    /// The member outbound's tag in a built config: a namespaced
    /// `ksg:<fixed-width index>` tag on both engines — never the profile id,
    /// which is re-created on every subscription refresh and would change
    /// the built config (and semantic hash) for an unchanged group. Xray
    /// balancer selectors and observatory subjects also match by prefix, and
    /// a raw id would select unrelated outbounds. The registry owns
    /// collision checks against this namespace.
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
    /// Resolved members in deterministic resolution order.
    pub members: Vec<CompiledGroupMember>,
    /// Manual only: the persisted selection (else the first member), carried
    /// as a request for the runtime stage. Not encoded in the semantic
    /// config, so changing it never changes the built config.
    pub initial_member_key: Option<String>,
    /// AutoLatency only: effective (normalized) probe URL and interval.
    pub probe_url: Option<String>,
    pub probe_interval: Option<Duration>,
}

impl CompiledProxyGroup {
    pub fn is_manual(&self) -> bool {
        self.mode == ProxyGroupMode::Manual
    }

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

    /// Distinct member profile ids in member order.
    pub fn member_profile_ids(&self) -> Vec<&str> {
        let mut ids: Vec<&str> = Vec::new();
        for member in &self.members {
            if !ids.contains(&member.profile_id.as_str()) {
                ids.push(member.profile_id.as_str());
            }
        }
        ids
    }
}

/// The reachable groups of one launch, in first-reference order (root first).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct CompiledProxyGroups {
    pub groups: Vec<CompiledProxyGroup>,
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

    pub fn tag_for(&self, group_id: &str) -> Option<&str> {
        self.by_id(group_id).map(|g| g.tag.as_str())
    }

    /// Member tags every AutoLatency group probes, in first-seen order.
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

// ---------------------------------------------------------------------------
// Errors and destinations
// ---------------------------------------------------------------------------

/// Why a reachable routing destination cannot be compiled into a launch plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GroupBuildError {
    MissingGroup {
        id: String,
        context: String,
    },
    DuplicateGroupId {
        id: String,
    },
    EngineMismatch {
        id: String,
        expected: CoreEngine,
        actual: CoreEngine,
    },
    MembershipResolution {
        id: String,
        reason: String,
    },
    EmptyGroup {
        id: String,
    },
    UnavailableMember {
        id: String,
        member_key: String,
    },
    IncompatibleMember {
        id: String,
        member_key: String,
        profile_id: String,
        reason: String,
    },
    DuplicateMemberKey {
        id: String,
        key: String,
    },
    MissingInitialSelection {
        id: String,
        key: String,
    },
    AmbiguousSelection {
        id: String,
        key: String,
    },
    AutoSelectedMember {
        id: String,
    },
    InvalidProbeOptions {
        id: String,
        reason: String,
    },
    TagCollision {
        tag: String,
        reason: String,
    },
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
            Self::UnavailableMember { id, member_key } => {
                write!(
                    f,
                    "proxy group \"{id}\" member \"{member_key}\" is unavailable"
                )
            }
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
            Self::MissingInitialSelection { id, key } => {
                write!(
                    f,
                    "proxy group \"{id}\" selected member \"{key}\" is not a resolved member"
                )
            }
            Self::AmbiguousSelection { id, key } => {
                write!(
                    f,
                    "proxy group \"{id}\" selected member \"{key}\" is ambiguous"
                )
            }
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

/// The final destination of one rule (or the launch root), resolved once by
/// the compiler: the unified typed target, the profile fallback decision, and
/// the exact outbound/balancer tag the builders must emit. `emitted_tag` is
/// `None` only for a destination no renderer emits (disabled or unrenderable
/// rule); Auto groups failing closed live in the group/balancer shape, not
/// here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedDestination {
    pub target: RouteTarget,
    pub emitted_tag: Option<String>,
    pub fallback: Option<TargetFallback>,
    /// Whether this engine's renderer emits the rule at all.
    pub renderable: bool,
    pub enabled: bool,
}

impl ResolvedDestination {
    pub fn is_group(&self) -> bool {
        self.target.is_group()
    }

    /// The outbound a rule with this destination would dial in a built
    /// config (`proxy` when nothing renderable remains).
    pub fn outbound(&self) -> &str {
        self.emitted_tag.as_deref().unwrap_or("proxy")
    }
}

/// The compiled launch plan both builders consume.
#[derive(Debug, Clone)]
pub struct CompiledRoutingPlan {
    pub groups: CompiledProxyGroups,
    /// One destination per rule of the compiled rule slice, index-aligned.
    pub destinations: Vec<ResolvedDestination>,
    /// The resolved active-root destination.
    pub root: ResolvedDestination,
    /// Every tag this launch emits, with its owner.
    pub emitted: EmittedTags,
}

impl CompiledRoutingPlan {
    pub fn is_empty(&self) -> bool {
        self.groups.is_empty()
    }

    pub fn destination_for<'a>(
        &'a self,
        rules: &'a [RoutingRule],
        rule: &RoutingRule,
    ) -> Option<&'a ResolvedDestination> {
        rules
            .iter()
            .position(|r| std::ptr::eq(r, rule))
            .and_then(|i| self.destinations.get(i))
    }
}

/// The group a state selects as its active target, when it selects one.
pub fn active_group<'a>(
    state: &'a AppState,
    active: Option<&ActiveTarget>,
) -> Option<&'a ProxyGroup> {
    let id = active.and_then(|t| t.group_id())?;
    state.proxy_groups.iter().find(|g| g.id == id)
}

/// Whether `engine`'s renderer emits anything for this rule at all.
fn rule_renderable_on(rule: &RoutingRule, engine: CoreEngine) -> bool {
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
    // Sing-box's domain parser rejects `ext:`/`ext-domain:` entries outright
    // (they produce no matcher), so they never count as usable domains there.
    let domain_valid_singbox = rule.domain.as_ref().is_some_and(|entries| {
        entries.iter().any(|e| {
            let t = e.trim();
            !t.is_empty()
                && !t.starts_with('#')
                && !t.starts_with("ext:")
                && !t.starts_with("ext-domain:")
        })
    });
    // Sing-box's IP parser likewise rejects `ext:`/`ext-ip:` entries: they
    // produce no matcher and must not count as usable IP entries.
    let ip_usable_singbox = rule.ip.as_ref().is_some_and(|entries| {
        entries.iter().any(|e| {
            let t = e.trim();
            !t.is_empty() && !t.starts_with("ext:") && !t.starts_with("ext-ip:")
        })
    });
    let other = rule.port.as_ref().is_some_and(|p| !p.is_empty())
        || rule.network.is_some()
        || rule.protocol.as_ref().is_some_and(|p| !p.is_empty())
        || rule.process.as_ref().is_some_and(|p| !p.is_empty())
        || rule.source_ip.as_ref().is_some_and(|s| !s.is_empty());
    match engine {
        CoreEngine::Xray => {
            if (domain_present && !domain_valid) || (ip_present && !usable(&rule.ip, true)) {
                return false;
            }
            domain_valid || usable(&rule.ip, true) || other
        }
        CoreEngine::SingBox => {
            if domain_valid_singbox || ip_usable_singbox {
                return true;
            }
            if domain_present || ip_present {
                return false;
            }
            other || rule.package_name.as_ref().is_some_and(|p| !p.is_empty())
        }
    }
}

fn rule_renderable(rule: &RoutingRule, engine: CoreEngine) -> bool {
    if !rule_renderable_on(rule, engine) {
        return false;
    }
    // Package-scoped rules never reach an Xray config.
    !(engine == CoreEngine::Xray && rule.package_name.as_ref().is_some_and(|p| !p.is_empty()))
}

struct DestInput {
    target: RouteTarget,
    fallback: Option<TargetFallback>,
    renderable: bool,
    enabled: bool,
}

/// Resolve one destination from its typed target + legacy projection (the
/// shared precedence), its profile fallback on `engine`, and renderability.
fn resolve_destination(
    typed: Option<&RouteTarget>,
    legacy: &str,
    profile_ids: &HashSet<String>,
    by_id: &HashMap<&str, &crate::profile::Profile>,
    engine: CoreEngine,
    renderable: bool,
    enabled: bool,
) -> DestInput {
    let target = resolve_route_target(typed, legacy, profile_ids);
    let fallback = match &target {
        RouteTarget::Profile { id } => by_id
            .get(id.as_str())
            .and_then(|p| rule_target_fallback_indexed(p, engine, by_id)),
        _ => None,
    };
    DestInput {
        target,
        fallback,
        renderable,
        enabled,
    }
}

fn dest_emitted_tag(
    d: &DestInput,
    groups: &CompiledProxyGroups,
    member_tag_of: &HashMap<&str, &str>,
    root_profile: Option<&str>,
    by_id: &HashMap<&str, &crate::profile::Profile>,
) -> Option<String> {
    if !d.enabled || !d.renderable {
        return None;
    }
    Some(match &d.target {
        RouteTarget::Active => "proxy".to_string(),
        RouteTarget::Direct => "direct".to_string(),
        RouteTarget::Block => "block".to_string(),
        RouteTarget::Profile { id } => {
            if d.fallback.is_some()
                || !by_id.contains_key(id.as_str())
                || Some(id.as_str()) == root_profile
            {
                "proxy".to_string()
            } else if let Some(tag) = member_tag_of.get(id.as_str()) {
                (*tag).to_string()
            } else {
                id.clone()
            }
        }
        RouteTarget::ProxyGroup { id } => groups
            .tag_for(id)
            .map(str::to_string)
            .unwrap_or_else(|| group_tag(id)),
    })
}

/// Compile the full routing plan for a launch: destinations, reachable
/// groups, and the emitted-tag registry, in that dependency order.
pub fn compile_routing_plan(
    state: &AppState,
    engine: CoreEngine,
    active: Option<&ActiveTarget>,
    rules: &[RoutingRule],
) -> Result<CompiledRoutingPlan, GroupBuildError> {
    let profile_ids: HashSet<String> = state.profiles.iter().map(|p| p.meta().id.clone()).collect();
    let by_id = crate::chain::index_profiles(state.profiles.iter());

    // 1. Resolve every destination once (root first, then rules in order).
    let root_input = {
        let legacy = match active {
            Some(ActiveTarget::Profile { id }) => id.clone(),
            Some(ActiveTarget::ProxyGroup { id }) => group_tag(id),
            None => "proxy".to_string(),
        };
        let typed = match active {
            Some(ActiveTarget::Profile { id }) => Some(RouteTarget::profile(id.clone())),
            Some(ActiveTarget::ProxyGroup { id }) => Some(RouteTarget::proxy_group(id.clone())),
            None => None,
        };
        resolve_destination(
            typed.as_ref(),
            &legacy,
            &profile_ids,
            &by_id,
            engine,
            true,
            true,
        )
    };
    let root_profile: Option<String> = match active {
        Some(ActiveTarget::Profile { id }) => Some(id.clone()),
        _ => None,
    };
    let mut inputs: Vec<DestInput> = Vec::with_capacity(rules.len());
    for rule in rules {
        inputs.push(resolve_destination(
            rule.target.as_ref(),
            &rule.outbound_tag,
            &profile_ids,
            &by_id,
            engine,
            rule_renderable(rule, engine),
            rule.enabled,
        ));
    }

    // 2. Reachable groups: root first, then enabled renderable rule targets.
    struct GroupRef {
        id: String,
        context: String,
    }
    let mut refs: Vec<GroupRef> = Vec::new();
    let push_ref = |id: &str, context: String, refs: &mut Vec<GroupRef>| {
        if !refs.iter().any(|r| r.id == id) {
            refs.push(GroupRef {
                id: id.to_string(),
                context,
            });
        }
    };
    if let RouteTarget::ProxyGroup { id } = &root_input.target {
        push_ref(id, "active target".into(), &mut refs);
    }
    for (rule, input) in rules.iter().zip(&inputs) {
        if input.enabled
            && input.renderable
            && let RouteTarget::ProxyGroup { id } = &input.target
        {
            push_ref(id, format!("routing rule \"{}\"", rule.id), &mut refs);
        }
    }
    let root_group_id = match &root_input.target {
        RouteTarget::ProxyGroup { id } => Some(id.clone()),
        _ => None,
    };

    // 3. Compile the reachable groups. One profile index serves every group:
    // member lookup/admission must not rebuild it per member.
    let by_id = crate::chain::index_profiles(state.profiles.iter());
    let mut compiled: Vec<CompiledProxyGroup> = Vec::new();
    let mut shared_probe_xray: Option<(String, Duration)> = None;
    let mut shared_probe_by_tag: HashMap<String, Option<(String, Duration)>> = HashMap::new();
    for reference in &refs {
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
        let compiled_group = compile_group(state, group, engine, root_group_id.as_deref(), &by_id)?;
        if engine == CoreEngine::SingBox && compiled_group.mode == ProxyGroupMode::AutoLatency {
            let options = (
                compiled_group.probe_url.clone(),
                compiled_group.probe_interval,
            );
            let options = match (options.0, options.1) {
                (Some(u), Some(i)) => Some((u, i)),
                _ => None,
            };
            for member in &compiled_group.members {
                match shared_probe_by_tag.get(member.tag.as_str()) {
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
                        shared_probe_by_tag.insert(member.tag.clone(), options.clone());
                    }
                }
            }
        }
        if engine == CoreEngine::Xray && compiled_group.mode == ProxyGroupMode::AutoLatency {
            let options = match (&compiled_group.probe_url, compiled_group.probe_interval) {
                (Some(u), Some(i)) => Some((u.clone(), i)),
                _ => None,
            };
            match (&shared_probe_xray, &options) {
                (None, Some(o)) => shared_probe_xray = Some(o.clone()),
                (Some(existing), Some(o)) if existing != o => {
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

    // 4. Assign stable member tags on both engines: the fixed-width index
    // only, never the profile id. Profile ids are re-created on every
    // subscription refresh, so embedding one in the tag would change the
    // built config (and its semantic hash) for an unchanged group — the
    // refresh judge would restart the core on every fetch. The index is
    // assigned in deterministic resolution order, so an unchanged group
    // keeps its tags; an endpoint change still changes the outbound body.
    {
        let mut index_by_pid: HashMap<String, usize> = HashMap::new();
        for group in compiled.iter_mut() {
            for member in group.members.iter_mut() {
                let next = index_by_pid.len();
                let index = *index_by_pid
                    .entry(member.profile_id.clone())
                    .or_insert(next);
                member.tag = format!("ksg:{index:08x}");
            }
        }
    }

    let groups = CompiledProxyGroups {
        groups: compiled,
        root_group_id: root_group_id.filter(|id| refs.iter().any(|r| &r.id == id)),
    };
    let member_tag_of: HashMap<&str, &str> = groups
        .groups
        .iter()
        .flat_map(|g| {
            g.members
                .iter()
                .map(|m| (m.profile_id.as_str(), m.tag.as_str()))
        })
        .collect();
    let member_owner_of: HashMap<&str, TagOwner> = groups
        .groups
        .iter()
        .flat_map(|g| {
            g.members.iter().map(|m| {
                (
                    m.profile_id.as_str(),
                    TagOwner::Member {
                        group: g.id.clone(),
                        key: m.key.clone(),
                        profile: m.profile_id.clone(),
                    },
                )
            })
        })
        .collect();

    // 5. The emitted-tag registry: group tags, specials, members, root,
    // destination profiles and their hops — the complete emission set of
    // this launch, registered once here instead of predicted by builders.
    let mut emitted = EmittedTags::new();
    for group in &groups.groups {
        emitted.register(TagOwner::Group(group.id.clone()), &group.tag)?;
    }
    emitted.seed_specials();
    for group in &groups.groups {
        for member in &group.members {
            emitted.register(
                member_owner_of[member.profile_id.as_str()].clone(),
                &member.tag,
            )?;
        }
    }
    if let Some(pid) = &root_profile
        && by_id.contains_key(pid.as_str())
        && !matches!(root_input.target, RouteTarget::ProxyGroup { .. })
    {
        emitted.register(TagOwner::RootProfile(pid.clone()), "proxy")?;
    }
    // Profiles a renderable, non-fallback destination emits, in order.
    fn note_profile<'x>(pid: &'x str, emitted_profiles: &mut Vec<&'x str>) {
        if !emitted_profiles.contains(&pid) {
            emitted_profiles.push(pid);
        }
    }
    let mut emitted_profiles: Vec<&str> = Vec::new();
    if let Some(pid) = root_profile.as_deref()
        && by_id.contains_key(pid)
    {
        note_profile(pid, &mut emitted_profiles);
    }
    for group in &groups.groups {
        for pid in group.member_profile_ids() {
            note_profile(pid, &mut emitted_profiles);
        }
    }
    for input in &inputs {
        if input.enabled
            && input.renderable
            && input.fallback.is_none()
            && let RouteTarget::Profile { id } = &input.target
            && by_id.contains_key(id.as_str())
        {
            note_profile(id, &mut emitted_profiles);
        }
    }
    for pid in &emitted_profiles {
        if Some(*pid) == root_profile.as_deref() && !member_tag_of.contains_key(pid) {
            continue; // rides `proxy`, registered above
        }
        let owner = member_owner_of
            .get(pid)
            .cloned()
            .unwrap_or_else(|| TagOwner::Profile((*pid).to_string()));
        let tag = member_tag_of.get(pid).copied().unwrap_or(pid);
        emitted.register(owner, tag)?;
    }
    // Hops of every emitted profile ride the registry too: a hop whose
    // emitted tag is reserved (or claimed by a different owner) collides
    // here, judged by its emitted tag — a member hop named `block` rides its
    // namespaced Xray tag and is fine.
    for pid in &emitted_profiles {
        let Some(profile) = by_id.get(pid) else {
            continue;
        };
        let Ok(hops) = crate::chain::hops_indexed(profile, &by_id) else {
            continue;
        };
        for hop in hops {
            let hop_id = hop.meta().id.as_str();
            let owner = member_owner_of
                .get(hop_id)
                .cloned()
                .unwrap_or_else(|| TagOwner::Profile(hop_id.to_string()));
            let tag = member_tag_of.get(hop_id).copied().unwrap_or(hop_id);
            emitted.register(owner, tag)?;
        }
    }

    // Xray selectors/subjects match by prefix: no emitted tag may extend a
    // member tag (see `EmittedTags::check_selector_prefixes`).
    if engine == CoreEngine::Xray {
        emitted.check_selector_prefixes()?;
    }

    // 6. Final destinations with emitted tags.
    let root = ResolvedDestination {
        emitted_tag: dest_emitted_tag(
            &root_input,
            &groups,
            &member_tag_of,
            root_profile.as_deref(),
            &by_id,
        ),
        fallback: root_input.fallback.clone(),
        target: root_input.target.clone(),
        renderable: true,
        enabled: true,
    };
    let destinations = inputs
        .iter()
        .map(|input| ResolvedDestination {
            emitted_tag: dest_emitted_tag(
                input,
                &groups,
                &member_tag_of,
                root_profile.as_deref(),
                &by_id,
            ),
            fallback: input.fallback.clone(),
            target: input.target.clone(),
            renderable: input.renderable,
            enabled: input.enabled,
        })
        .collect();

    Ok(CompiledRoutingPlan {
        groups,
        destinations,
        root,
        emitted,
    })
}

fn compile_group(
    state: &AppState,
    group: &ProxyGroup,
    engine: CoreEngine,
    root_group_id: Option<&str>,
    by_id: &std::collections::HashMap<&str, &Profile>,
) -> Result<CompiledProxyGroup, GroupBuildError> {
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
    let pending_subs = crate::proxy_group::pending_sub_ids(state, group);
    for member in &outcome.members {
        // Withdrawn historical rows stay in saved state for display and
        // re-offer matching, but never enter a build: a selected survivor
        // must not fail the whole group over a member the provider withdrew.
        // Currently-offered members that fail to resolve still error below.
        if member.withdrawn {
            continue;
        }
        // A preserved anchor holds its key while its profile is outside this
        // resolution: it must not run, and the Manual selection stays missing.
        if member.preserved {
            continue;
        }
        // A snapshot preserved for a not-yet-fetched source is not runnable
        // here: it must not block the group while its selected profile may
        // already have recovered elsewhere.
        if crate::proxy_group::member_is_pending_snapshot(state, &pending_subs, member) {
            continue;
        }
        if !seen_keys.insert(member.key.as_str()) {
            return Err(GroupBuildError::DuplicateMemberKey {
                id: group.id.clone(),
                key: member.key.clone(),
            });
        }
        // A preserved selected anchor whose owner already fetched is
        // deliberately not skipped above: it stays UnavailableMember until the
        // owner re-offers the identity, so the selection never moves to a twin.
        let Some(profile_id) = member.profile_id.clone() else {
            return Err(GroupBuildError::UnavailableMember {
                id: group.id.clone(),
                member_key: member.key.clone(),
            });
        };
        let Some(profile) = by_id.get(profile_id.as_str()).copied() else {
            return Err(GroupBuildError::UnavailableMember {
                id: group.id.clone(),
                member_key: member.key.clone(),
            });
        };
        if let Some(reason) = member_incompatibility_reason_indexed(profile, by_id, engine) {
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
    if members.is_empty() {
        // The selected anchor held its key but could not run: this is a
        // missing selection, not a group without members.
        if let Some(key) = group.selected_member_key.as_deref()
            && outcome.members.iter().any(|m| m.key == key && m.preserved)
        {
            return Err(GroupBuildError::MissingInitialSelection {
                id: group.id.clone(),
                key: key.to_string(),
            });
        }
        return Err(GroupBuildError::EmptyGroup {
            id: group.id.clone(),
        });
    }
    let (initial_member_key, probe_url, probe_interval) = match group.mode {
        ProxyGroupMode::Manual => {
            validated_probe_options(group).map_err(|reason| {
                GroupBuildError::InvalidProbeOptions {
                    id: group.id.clone(),
                    reason,
                }
            })?;
            let initial = match group.selected_member_key.as_deref() {
                Some(key) => {
                    let count = members.iter().filter(|m| m.key == key).count();
                    match count {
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

/// Fail closed when an enabled, renderable rule targets a group the supplied
/// plan does not carry (or no plan was supplied at all). The plan-less path
/// resolves destinations with the same shared resolver over `profiles`.
pub fn ensure_rules_compiled(
    rules: &[RoutingRule],
    plan: Option<&CompiledRoutingPlan>,
    engine: CoreEngine,
    profiles: &[crate::profile::Profile],
) -> Result<(), GroupBuildError> {
    if let Some(plan) = plan {
        for (rule, dest) in rules.iter().zip(&plan.destinations) {
            if dest.enabled
                && dest.renderable
                && let RouteTarget::ProxyGroup { id } = &dest.target
                && plan.groups.by_id(id).is_none()
            {
                return Err(GroupBuildError::MissingGroup {
                    id: id.clone(),
                    context: format!("routing rule \"{}\"", rule.id),
                });
            }
        }
        return Ok(());
    }
    let profile_ids: HashSet<String> = profiles.iter().map(|p| p.meta().id.clone()).collect();
    for rule in rules
        .iter()
        .filter(|r| r.enabled && rule_renderable(r, engine))
    {
        let target = resolve_route_target(rule.target.as_ref(), &rule.outbound_tag, &profile_ids);
        if let RouteTarget::ProxyGroup { id } = target {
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
        ActiveTarget, ProfileIdentity, ProxyGroupMember, ProxyGroupMembership, ProxyGroupOrigin,
        RouteTarget,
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
            withdrawn: false,
            source_sub_id: None,
            preserved: false,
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

    pub(super) fn rule(id: &str, target: RouteTarget) -> RoutingRule {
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

    pub(super) fn two_member_state(engine: CoreEngine, mode: ProxyGroupMode) -> AppState {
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
        state.proxy_groups = vec![g];
        state
    }

    #[test]
    fn compiles_root_and_rule_groups_but_not_unrelated() {
        let mut state = two_member_state(CoreEngine::Xray, ProxyGroupMode::Manual);
        let ghost = profile("ghost", "vless://u@g.example:443?type=tcp#G");
        state.proxy_groups.push(group(
            "broken",
            CoreEngine::SingBox,
            ProxyGroupMode::Manual,
            vec![member("k1", &ghost)],
        ));
        let rules = vec![rule("r1", RouteTarget::proxy_group("pg1"))];
        let plan = compile_routing_plan(
            &state,
            CoreEngine::Xray,
            Some(&ActiveTarget::proxy_group("pg1")),
            &rules,
        )
        .unwrap();
        assert_eq!(plan.groups.groups.len(), 1);
        let root = plan.groups.root().unwrap();
        assert_eq!(root.initial_member().unwrap().profile_id, "b");
        assert_eq!(plan.destinations[0].outbound(), "group:pg1");
        assert_eq!(plan.root.outbound(), "group:pg1");
    }

    #[test]
    fn pending_members_do_not_block_a_recovered_group_but_never_replace_its_selection() {
        let mut state = default_app_state();
        state.subscriptions.push(crate::state::Subscription {
            id: "s1".into(),
            remarks: "S".into(),
            url: "https://s1.example/sub".into(),
            enabled: true,
            ..Default::default()
        });
        let mut live = profile("live", "vless://u@live.example:443?type=tcp#Live");
        live.meta_mut().group_id = "g-main".into();
        let gone = profile("gone", "vless://u@gone.example:443?type=tcp#Gone");
        state.profiles = vec![live];
        let mut g = group("pg1", CoreEngine::Xray, ProxyGroupMode::Manual, vec![]);
        g.membership = ProxyGroupMembership::Dynamic {
            folder_ids: vec!["g-main".into()],
            sub_ids: vec!["s1".into()],
            filter: None,
        };
        // A snapshot preserved for the not-yet-fetched subscription.
        g.members = vec![ProxyGroupMember {
            key: "pending".into(),
            profile_id: None,
            identity: ProfileIdentity::from_profile(&gone),
            source_tag: None,
            source_sub_id: Some("s1".into()),
            withdrawn: false,
            preserved: false,
        }];
        let outcome = resolve_proxy_group_members(&state, &g).unwrap();
        assert!(outcome.members.iter().any(|m| m.key == "pending"));
        let live_key = outcome
            .members
            .iter()
            .find(|m| m.profile_id.is_some())
            .unwrap()
            .key
            .clone();
        g.members = outcome.members;
        g.selected_member_key = Some(live_key.clone());
        state.proxy_groups = vec![g];
        let rules = vec![rule("r1", RouteTarget::proxy_group("pg1"))];
        let plan = compile_routing_plan(
            &state,
            CoreEngine::Xray,
            Some(&ActiveTarget::proxy_group("pg1")),
            &rules,
        )
        .unwrap();
        let root = plan.groups.root().unwrap();
        assert_eq!(root.initial_member_key.as_deref(), Some(live_key.as_str()));
        assert_eq!(
            root.members.len(),
            1,
            "the preserved snapshot is not a runnable member"
        );

        // A selection naming the preserved snapshot is not substituted.
        state.proxy_groups[0].selected_member_key = Some("pending".into());
        let err = compile_routing_plan(
            &state,
            CoreEngine::Xray,
            Some(&ActiveTarget::proxy_group("pg1")),
            &rules,
        )
        .unwrap_err();
        assert!(
            matches!(err, GroupBuildError::MissingInitialSelection { .. }),
            "{err:?}"
        );
    }

    #[test]
    fn an_unresolved_member_without_a_pending_source_still_fails_closed() {
        let a = profile("a", "vless://u@a.example:443?type=tcp#A");
        let gone = profile("gone", "vless://u@gone.example:443?type=tcp#Gone");
        let mut state = default_app_state();
        state.profiles = vec![a.clone()];
        let mut g = group(
            "pg1",
            CoreEngine::Xray,
            ProxyGroupMode::Manual,
            vec![
                member("k-a", &a),
                ProxyGroupMember {
                    key: "k-gone".into(),
                    profile_id: None,
                    identity: ProfileIdentity::from_profile(&gone),
                    source_tag: None,
                    source_sub_id: None,
                    withdrawn: false,
                    preserved: false,
                },
            ],
        );
        g.selected_member_key = Some("k-a".into());
        state.proxy_groups = vec![g];
        let rules = vec![rule("r1", RouteTarget::proxy_group("pg1"))];
        let err = compile_routing_plan(
            &state,
            CoreEngine::Xray,
            Some(&ActiveTarget::proxy_group("pg1")),
            &rules,
        )
        .unwrap_err();
        assert!(
            matches!(err, GroupBuildError::UnavailableMember { .. }),
            "{err:?}"
        );
    }

    #[test]
    fn a_fetched_owner_anchor_never_redirects_the_manual_selection_to_a_twin() {
        let mut state = default_app_state();
        for id in ["sA", "sB"] {
            state.subscriptions.push(crate::state::Subscription {
                id: id.into(),
                remarks: id.into(),
                url: format!("https://{id}.example/sub"),
                enabled: true,
                // sA fetches into the ordinary folder holding the anchor.
                group_id: (id == "sA").then(|| "g-plain".to_string()),
                ..Default::default()
            });
        }
        state.groups.push(crate::state::Group {
            id: "g-plain".into(),
            name: "Plain".into(),
            sub_id: None,
        });
        let saved = profile("saved", "vless://u@twin.example:443?type=tcp#Twin");
        let identity = ProfileIdentity::from_profile(&saved);
        let selected_key = identity.deterministic_key();
        // The destination has an unrelated sA profile...
        let mut unrelated = profile("a-other", "vless://u@other.example:443?type=tcp#Other");
        unrelated.meta_mut().group_id = "g-plain".into();
        unrelated.meta_mut().sub_id = Some("sA".into());
        // ...and a compatible sB twin of the saved identity.
        let mut twin = saved.clone();
        twin.meta_mut().id = "b-twin".into();
        twin.meta_mut().group_id = "g-main".into();
        twin.meta_mut().sub_id = Some("sB".into());
        state.profiles = vec![unrelated, twin];
        let mut g = group(
            "pg1",
            CoreEngine::Xray,
            ProxyGroupMode::Manual,
            vec![ProxyGroupMember {
                key: selected_key.clone(),
                profile_id: None,
                identity: identity.clone(),
                source_tag: None,
                source_sub_id: Some("sA".into()),
                withdrawn: false,
                preserved: false,
            }],
        );
        g.membership = ProxyGroupMembership::Dynamic {
            folder_ids: vec!["g-plain".into()],
            sub_ids: vec!["sB".into()],
            filter: None,
        };
        g.selected_member_key = Some(selected_key.clone());
        state.proxy_groups = vec![g];
        let rules = vec![rule("r1", RouteTarget::proxy_group("pg1"))];
        let compile = |state: &AppState| {
            compile_routing_plan(
                state,
                CoreEngine::Xray,
                Some(&ActiveTarget::proxy_group("pg1")),
                &rules,
            )
        };
        let assert_anchor_kept = |state: &AppState| {
            let fixed = &state.proxy_groups[0];
            assert_eq!(
                fixed.selected_member_key.as_deref(),
                Some(selected_key.as_str())
            );
            assert!(
                fixed.member_by_key(&selected_key).is_some(),
                "the anchor stays listed"
            );
            assert!(
                fixed
                    .members
                    .iter()
                    .filter(|m| m.profile_id.as_deref() == Some("b-twin"))
                    .all(|m| m.key != selected_key),
                "the foreign twin never takes the selected key"
            );
        };

        // Fail closed on the saved selection instead of routing to the twin.
        let err = compile(&state).unwrap_err();
        assert!(
            matches!(err, GroupBuildError::UnavailableMember { ref member_key, .. } if member_key == &selected_key),
            "{err:?}"
        );
        crate::proxy_group::fixup_proxy_groups(&mut state);
        assert_anchor_kept(&state);
        assert_eq!(
            state.proxy_groups[0]
                .member_by_key(&selected_key)
                .unwrap()
                .profile_id,
            None,
            "an unresolved anchor stores no profile id"
        );

        // An unbuildable owner twin keeps the anchor too: no redirect.
        let hop = profile("hop", "hysteria2://pw@h.example:443?hysteria2port=443#H");
        let mut bad = saved.clone();
        bad.meta_mut().id = "a-bad".into();
        bad.meta_mut().group_id = "g-plain".into();
        bad.meta_mut().sub_id = Some("sA".into());
        bad.meta_mut().via = Some("hop".into());
        state.profiles.push(hop);
        state.profiles.push(bad);
        // The anchor still points at that live but unbuildable profile.
        state.proxy_groups[0]
            .members
            .iter_mut()
            .find(|m| m.key == selected_key)
            .unwrap()
            .profile_id = Some("a-bad".into());
        crate::proxy_group::fixup_proxy_groups(&mut state);
        assert_anchor_kept(&state);
        // The owner twin really matches the saved identity, and is unbuildable
        // through its chain on this engine: it is excluded, not a candidate.
        let outcome = resolve_proxy_group_members(&state, &state.proxy_groups[0]).unwrap();
        assert!(
            outcome.excluded.iter().any(|e| e.profile_id == "a-bad"),
            "{outcome:?}"
        );
        assert_eq!(
            state.proxy_groups[0]
                .member_by_key(&selected_key)
                .unwrap()
                .profile_id
                .as_deref(),
            Some("a-bad"),
            "the live unbuildable profile keeps the anchor's reservation"
        );
        let err = compile(&state).unwrap_err();
        assert!(
            matches!(
                err,
                GroupBuildError::IncompatibleMember { .. }
                    | GroupBuildError::UnavailableMember { .. }
            ),
            "{err:?}"
        );

        // The owner's profile becomes buildable again: the selection recovers.
        state
            .profiles
            .iter_mut()
            .find(|p| p.meta().id == "a-bad")
            .unwrap()
            .meta_mut()
            .via = None;
        crate::proxy_group::fixup_proxy_groups(&mut state);
        let plan = compile(&state).unwrap();
        let root = plan.groups.root().unwrap();
        assert_eq!(
            root.initial_member_key.as_deref(),
            Some(selected_key.as_str())
        );
        assert_eq!(root.initial_member().unwrap().profile_id, "a-bad");
    }

    #[test]
    fn a_deleted_owner_leaves_the_selection_unavailable_until_the_operator_changes_it() {
        let mut state = default_app_state();
        state.subscriptions.push(crate::state::Subscription {
            id: "sB".into(),
            remarks: "B".into(),
            url: "https://sB.example/sub".into(),
            enabled: true,
            ..Default::default()
        });
        // sA owned the selection but was deleted.
        let saved = profile("saved", "vless://u@twin.example:443?type=tcp#Twin");
        let identity = ProfileIdentity::from_profile(&saved);
        let selected_key = identity.deterministic_key();
        let mut twin = saved.clone();
        twin.meta_mut().id = "b-twin".into();
        twin.meta_mut().group_id = "g-main".into();
        twin.meta_mut().sub_id = Some("sB".into());
        state.profiles = vec![twin];
        let mut g = group(
            "pg1",
            CoreEngine::Xray,
            ProxyGroupMode::Manual,
            vec![ProxyGroupMember {
                key: selected_key.clone(),
                profile_id: None,
                identity,
                source_tag: None,
                source_sub_id: Some("sA".into()),
                withdrawn: false,
                preserved: false,
            }],
        );
        g.membership = ProxyGroupMembership::Dynamic {
            folder_ids: vec![],
            sub_ids: vec!["sB".into()],
            filter: None,
        };
        g.selected_member_key = Some(selected_key.clone());
        state.proxy_groups = vec![g];
        let rules = vec![rule("r1", RouteTarget::proxy_group("pg1"))];
        let compile = |state: &AppState| {
            compile_routing_plan(
                state,
                CoreEngine::Xray,
                Some(&ActiveTarget::proxy_group("pg1")),
                &rules,
            )
        };

        let err = compile(&state).unwrap_err();
        assert!(
            matches!(err, GroupBuildError::MissingInitialSelection { ref key, .. } if key == &selected_key),
            "{err:?}"
        );
        crate::proxy_group::fixup_proxy_groups(&mut state);
        let twin_key = state.proxy_groups[0]
            .members
            .iter()
            .find(|m| m.profile_id.as_deref() == Some("b-twin"))
            .unwrap()
            .key
            .clone();
        assert_ne!(twin_key, selected_key, "the twin never inherits the key");

        // The operator chooses the twin: normal resolution resumes.
        state.proxy_groups[0].selected_member_key = Some(twin_key.clone());
        let plan = compile(&state).unwrap();
        assert_eq!(
            plan.groups.root().unwrap().initial_member_key.as_deref(),
            Some(twin_key.as_str())
        );
    }

    #[test]
    fn a_selected_profile_outside_the_resolution_is_not_routed_by_its_anchor() {
        for moved_out in [false, true] {
            let case = if moved_out { "moved" } else { "filtered" };
            let mut state = default_app_state();
            state.subscriptions.push(crate::state::Subscription {
                id: "sA".into(),
                remarks: "A".into(),
                url: "https://sA.example/sub".into(),
                enabled: true,
                group_id: Some("g-main".into()),
                ..Default::default()
            });
            state.groups.push(crate::state::Group {
                id: "g-other".into(),
                name: "Other".into(),
                sub_id: None,
            });
            let saved = profile("saved", "vless://u@twin.example:443?type=tcp#Twin");
            let identity = ProfileIdentity::from_profile(&saved);
            let selected_key = identity.deterministic_key();
            let mut saved = saved;
            saved.meta_mut().sub_id = Some("sA".into());
            saved.meta_mut().group_id = if moved_out {
                "g-other".into()
            } else {
                "g-main".into()
            };
            // A runnable member keeps the group non-empty either way.
            let mut other = profile("other", "vless://u@other.example:443?type=tcp#Other");
            other.meta_mut().group_id = "g-main".into();
            other.meta_mut().sub_id = Some("sA".into());
            state.profiles = vec![saved, other];
            let mut g = group(
                "pg1",
                CoreEngine::Xray,
                ProxyGroupMode::Manual,
                vec![ProxyGroupMember {
                    key: selected_key.clone(),
                    profile_id: Some("saved".into()),
                    identity: ProfileIdentity::from_profile(&state.profiles[0]),
                    source_tag: None,
                    source_sub_id: Some("sA".into()),
                    withdrawn: false,
                    preserved: false,
                }],
            );
            g.membership = ProxyGroupMembership::Dynamic {
                folder_ids: vec!["g-main".into()],
                sub_ids: vec![],
                filter: (!moved_out).then(|| "(?i)^other".to_string()),
            };
            g.selected_member_key = Some(selected_key.clone());
            state.proxy_groups = vec![g];
            let rules = vec![rule("r1", RouteTarget::proxy_group("pg1"))];
            let err = compile_routing_plan(
                &state,
                CoreEngine::Xray,
                Some(&ActiveTarget::proxy_group("pg1")),
                &rules,
            )
            .unwrap_err();
            assert!(
                matches!(err, GroupBuildError::MissingInitialSelection { ref key, .. } if key == &selected_key),
                "{case}: {err:?}"
            );

            // The exact live binding persists, but stays non-runnable and is
            // reported unavailable instead of being routed.
            crate::proxy_group::fixup_proxy_groups(&mut state);
            let fixed = &state.proxy_groups[0];
            assert_eq!(
                fixed
                    .member_by_key(&selected_key)
                    .unwrap()
                    .profile_id
                    .as_deref(),
                Some("saved"),
                "{case}"
            );
            let outcome = resolve_proxy_group_members(&state, fixed).unwrap();
            assert!(
                outcome
                    .members
                    .iter()
                    .find(|m| m.key == selected_key)
                    .unwrap()
                    .preserved,
                "{case}: the anchor is preserved, not routed"
            );
            assert!(
                crate::proxy_group::proxy_group_target_errors(&state)
                    .iter()
                    .any(|e| e.contains(&format!("member \"{selected_key}\" is unavailable"))),
                "{case}"
            );
        }
    }

    #[test]
    fn a_preserved_only_selection_reports_missing_selection_not_empty_group() {
        let mut state = default_app_state();
        state.subscriptions.push(crate::state::Subscription {
            id: "sA".into(),
            remarks: "A".into(),
            url: "https://sA.example/sub".into(),
            enabled: true,
            group_id: Some("g-main".into()),
            ..Default::default()
        });
        state.groups.push(crate::state::Group {
            id: "g-other".into(),
            name: "Other".into(),
            sub_id: None,
        });
        let saved = profile("saved", "vless://u@twin.example:443?type=tcp#Twin");
        let identity = ProfileIdentity::from_profile(&saved);
        let selected_key = identity.deterministic_key();
        let mut saved = saved;
        saved.meta_mut().group_id = "g-other".into();
        saved.meta_mut().sub_id = Some("sA".into());
        state.profiles = vec![saved];
        let mut g = group(
            "pg1",
            CoreEngine::Xray,
            ProxyGroupMode::Manual,
            vec![ProxyGroupMember {
                key: selected_key.clone(),
                profile_id: Some("saved".into()),
                identity,
                source_tag: None,
                source_sub_id: Some("sA".into()),
                withdrawn: false,
                preserved: false,
            }],
        );
        g.membership = ProxyGroupMembership::Dynamic {
            folder_ids: vec!["g-main".into()],
            sub_ids: vec![],
            filter: None,
        };
        g.selected_member_key = Some(selected_key.clone());
        state.proxy_groups = vec![g];
        let rules = vec![rule("r1", RouteTarget::proxy_group("pg1"))];
        let err = compile_routing_plan(
            &state,
            CoreEngine::Xray,
            Some(&ActiveTarget::proxy_group("pg1")),
            &rules,
        )
        .unwrap_err();
        assert!(
            matches!(err, GroupBuildError::MissingInitialSelection { ref key, .. } if key == &selected_key),
            "{err:?}"
        );
    }

    #[test]
    fn typed_profile_named_like_a_group_never_becomes_a_group() {
        let p = profile("group:pg1", "vless://u@a.example:443?type=tcp#A");
        let mut state = default_app_state();
        state.profiles = vec![p];
        let rules = vec![rule("r1", RouteTarget::profile("group:pg1"))];
        for engine in [CoreEngine::Xray, CoreEngine::SingBox] {
            let plan = compile_routing_plan(&state, engine, None, &rules).unwrap();
            assert_eq!(
                plan.destinations[0].target,
                RouteTarget::profile("group:pg1"),
                "{engine:?}"
            );
            assert_eq!(plan.destinations[0].outbound(), "group:pg1", "{engine:?}");
            assert!(plan.groups.is_empty(), "{engine:?}");
        }
    }

    #[test]
    fn legacy_mismatch_and_typed_selection_agree() {
        let a = profile("a", "vless://u@a.example:443?type=tcp#A");
        let mut state = default_app_state();
        state.profiles = vec![a.clone()];
        state.proxy_groups = vec![group(
            "pg1",
            CoreEngine::Xray,
            ProxyGroupMode::Manual,
            vec![member("k1", &a)],
        )];
        // Typed group, legacy string says a profile: the legacy (later) edit wins.
        let mut r1 = rule("r1", RouteTarget::proxy_group("pg1"));
        r1.outbound_tag = "a".into();
        // Typed profile, empty legacy: typed wins.
        let mut r2 = rule("r2", RouteTarget::profile("a"));
        r2.outbound_tag = String::new();
        let plan = compile_routing_plan(&state, CoreEngine::Xray, None, &[r1, r2]).unwrap();
        assert_eq!(plan.destinations[0].target, RouteTarget::profile("a"));
        assert_eq!(plan.destinations[1].target, RouteTarget::profile("a"));
        assert!(plan.groups.is_empty());
    }

    #[test]
    fn raw_ksg_profile_id_collides_with_generated_member_tag() {
        let a = profile("a", "vless://u@a.example:443?type=tcp#A");
        let raw = profile("ksg:00000000:a", "vless://u@b.example:443?type=tcp#B");
        let mut state = default_app_state();
        state.profiles = vec![a.clone(), raw];
        state.proxy_groups = vec![group(
            "pg1",
            CoreEngine::Xray,
            ProxyGroupMode::Manual,
            vec![member("k1", &a)],
        )];
        let rules = vec![
            rule("r1", RouteTarget::profile("ksg:00000000:a")),
            rule("r2", RouteTarget::proxy_group("pg1")),
        ];
        let err = compile_routing_plan(&state, CoreEngine::Xray, None, &rules).unwrap_err();
        assert!(matches!(err, GroupBuildError::TagCollision { .. }), "{err}");
    }

    #[test]
    fn member_named_block_is_judged_by_emitted_tag() {
        let blk = profile("block", "vless://u@a.example:443?type=tcp#A");
        let mut state = default_app_state();
        state.profiles = vec![blk.clone()];
        state.proxy_groups = vec![group(
            "pg1",
            CoreEngine::Xray,
            ProxyGroupMode::Manual,
            vec![member("k1", &blk)],
        )];
        let plan = compile_routing_plan(
            &state,
            CoreEngine::Xray,
            Some(&ActiveTarget::proxy_group("pg1")),
            &[],
        )
        .unwrap();
        assert_eq!(plan.groups.root().unwrap().members[0].tag, "ksg:00000000");

        // Sing-box namespaces member tags the same way, so a member whose
        // profile id is `block` is judged by its emitted tag, not its id.
        state.proxy_groups[0].engine = CoreEngine::SingBox;
        let plan = compile_routing_plan(
            &state,
            CoreEngine::SingBox,
            Some(&ActiveTarget::proxy_group("pg1")),
            &[],
        )
        .unwrap();
        assert_eq!(plan.groups.root().unwrap().members[0].tag, "ksg:00000000");
    }

    #[test]
    fn member_id_churn_keeps_group_build_and_hash_stable() {
        for engine in [CoreEngine::Xray, CoreEngine::SingBox] {
            let mut state = two_member_state(engine, ProxyGroupMode::Manual);
            state.active_target = Some(ActiveTarget::proxy_group("pg1"));
            let before = crate::core_config::build_core_config_for_state(
                &state,
                None,
                "",
                crate::data_path_plan::TEST_HOST,
            )
            .unwrap();

            // The same member re-created under a fresh profile id (what
            // every subscription refresh does): the built config and its
            // semantic hash must not move.
            let mut churned = state.clone();
            churned.profiles[0].meta_mut().id = "a2".into();
            churned.proxy_groups[0].members[0].profile_id = Some("a2".into());
            let after = crate::core_config::build_core_config_for_state(
                &churned,
                None,
                "",
                crate::data_path_plan::TEST_HOST,
            )
            .unwrap();
            assert_eq!(before.config, after.config, "{engine:?} config churned");
            assert_eq!(
                before.semantic_hash().unwrap(),
                after.semantic_hash().unwrap(),
                "{engine:?} hash churned"
            );
        }
    }

    #[test]
    fn probe_url_is_normalized_and_credentials_never_in_diagnostics() {
        let mut state = two_member_state(CoreEngine::Xray, ProxyGroupMode::AutoLatency);
        state.proxy_groups[0].probe_url =
            Some("  https://user:secret@Probe.Example:443/check?a=1#frag ".into());
        let plan = compile_routing_plan(
            &state,
            CoreEngine::Xray,
            Some(&ActiveTarget::proxy_group("pg1")),
            &[],
        )
        .unwrap();
        assert_eq!(
            plan.groups.root().unwrap().probe_url.as_deref(),
            Some("https://probe.example/check?a=1")
        );

        state.proxy_groups[0].probe_url = Some("ftp://user:secret@probe.example/x".into());
        let err = compile_routing_plan(
            &state,
            CoreEngine::Xray,
            Some(&ActiveTarget::proxy_group("pg1")),
            &[],
        )
        .unwrap_err();
        assert!(!err.to_string().contains("secret"), "{err}");
        assert!(
            matches!(err, GroupBuildError::InvalidProbeOptions { .. }),
            "{err}"
        );
    }

    #[test]
    fn missing_group_is_structured_with_context() {
        let state = two_member_state(CoreEngine::Xray, ProxyGroupMode::Manual);
        let rules = vec![rule("r9", RouteTarget::proxy_group("nope"))];
        let err = compile_routing_plan(&state, CoreEngine::Xray, None, &rules).unwrap_err();
        assert_eq!(
            err,
            GroupBuildError::MissingGroup {
                id: "nope".into(),
                context: "routing rule \"r9\"".into()
            }
        );
    }

    // ---- builder-level tests through the state entry point ----

    use crate::route::{RouteBlockRef, RuleBlock};
    use crate::state::RoutingMode;

    fn build(state: &AppState) -> serde_json::Value {
        crate::core_config::build_core_config_for_state(
            state,
            None,
            "",
            crate::data_path_plan::TEST_HOST,
        )
        .unwrap()
        .config
    }

    fn with_rules(state: &mut AppState, rules: Vec<RoutingRule>) {
        state.settings.routing_mode = RoutingMode::Rules;
        state.rule_blocks = vec![RuleBlock {
            id: "b1".into(),
            name: "b1".into(),
            rules,
            source_sub_id: None,
        }];
        state.routes[0].blocks = vec![RouteBlockRef {
            block_id: "b1".into(),
            enabled: true,
        }];
    }

    fn tagged<'v>(cfg: &'v serde_json::Value, tag: &str) -> Option<&'v serde_json::Value> {
        cfg["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tag"] == tag)
    }

    fn tagged_count(cfg: &serde_json::Value, tag: &str) -> usize {
        cfg["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|o| o["tag"] == tag)
            .count()
    }

    #[test]
    fn singbox_manual_root_is_a_selector_and_selection_independent() {
        let mut state = two_member_state(CoreEngine::SingBox, ProxyGroupMode::Manual);
        state.active_target = Some(ActiveTarget::proxy_group("pg1"));
        let cfg = build(&state);
        let selector = tagged(&cfg, "proxy").unwrap();
        assert_eq!(selector["type"], "selector");
        assert_eq!(
            selector["outbounds"],
            serde_json::json!(["ksg:00000000", "ksg:00000001"])
        );
        assert!(selector.get("default").is_none());
        assert!(tagged(&cfg, "ksg:00000000").is_some() && tagged(&cfg, "ksg:00000001").is_some());
        // Changing only the persisted selection changes nothing semantically.
        state.proxy_groups[0].selected_member_key = Some("k1".into());
        assert_eq!(build(&state), cfg);
    }

    #[test]
    fn singbox_auto_root_is_a_urltest_with_normalized_probe_and_idle_margin() {
        let mut state = two_member_state(CoreEngine::SingBox, ProxyGroupMode::AutoLatency);
        state.proxy_groups[0].probe_url = Some(" HTTPS://user:secret@Probe.Example/check ".into());
        state.proxy_groups[0].probe_interval_secs = Some(3600);
        state.active_target = Some(ActiveTarget::proxy_group("pg1"));
        let cfg = build(&state);
        let urltest = tagged(&cfg, "proxy").unwrap();
        assert_eq!(urltest["type"], "urltest");
        assert_eq!(urltest["url"], "https://probe.example/check");
        assert_eq!(urltest["interval"], "3600s");
        assert_eq!(urltest["idle_timeout"], "3660s");
        assert!(!serde_json::to_string(&cfg).unwrap().contains("secret"));
    }

    #[test]
    fn xray_manual_root_is_a_round_robin_balancer_behind_the_proxy_alias() {
        let mut state = two_member_state(CoreEngine::Xray, ProxyGroupMode::Manual);
        state.active_target = Some(ActiveTarget::proxy_group("pg1"));
        let cfg = build(&state);
        let proxy = tagged(&cfg, "proxy").unwrap();
        assert_eq!(proxy["protocol"], "loopback");
        let balancers = cfg["routing"]["balancers"].as_array().unwrap();
        assert_eq!(balancers.len(), 1);
        assert_eq!(balancers[0]["tag"], "group:pg1");
        assert_eq!(balancers[0]["strategy"]["type"], "roundRobin");
        assert!(balancers[0].get("fallbackTag").is_none());
        assert_eq!(
            balancers[0]["selector"],
            serde_json::json!(["ksg:00000000", "ksg:00000001"])
        );
        assert_eq!(tagged_count(&cfg, "ksg:00000000"), 1);
        assert_eq!(tagged_count(&cfg, "ksg:00000001"), 1);
        state.proxy_groups[0].selected_member_key = Some("k1".into());
        assert_eq!(build(&state), cfg);
    }

    #[test]
    fn xray_auto_root_fails_closed_with_concurrent_observatory() {
        let mut state = two_member_state(CoreEngine::Xray, ProxyGroupMode::AutoLatency);
        state.proxy_groups[0].probe_url = Some("https://user:secret@probe.example/check".into());
        state.active_target = Some(ActiveTarget::proxy_group("pg1"));
        let cfg = build(&state);
        let balancers = cfg["routing"]["balancers"].as_array().unwrap();
        assert_eq!(balancers[0]["strategy"]["type"], "leastPing");
        assert_eq!(balancers[0]["fallbackTag"], "block");
        let obs = &cfg["observatory"];
        assert_eq!(obs["enableConcurrency"], true);
        assert_eq!(obs["probeURL"], "https://probe.example/check");
        assert_eq!(
            obs["subjectSelector"],
            serde_json::json!(["ksg:00000000", "ksg:00000001"])
        );
        assert!(!serde_json::to_string(&cfg).unwrap().contains("secret"));
    }

    #[test]
    fn xray_rule_target_group_uses_balancer_tag_and_emits_members_once() {
        let mut state = two_member_state(CoreEngine::Xray, ProxyGroupMode::Manual);
        state.active_id = Some("a".into());
        with_rules(
            &mut state,
            vec![rule("r1", RouteTarget::proxy_group("pg1"))],
        );
        let cfg = build(&state);
        let rules = cfg["routing"]["rules"].as_array().unwrap();
        let group_rule = rules
            .iter()
            .find(|r| r["balancerTag"] == "group:pg1")
            .expect("balancer rule");
        assert!(group_rule.get("outboundTag").is_none());
        assert_eq!(tagged_count(&cfg, "ksg:00000000"), 1);
        assert_eq!(tagged_count(&cfg, "ksg:00000001"), 1);
        assert_eq!(tagged_count(&cfg, "proxy"), 1);
    }

    #[test]
    fn singbox_rule_target_group_uses_the_selector_outbound() {
        let mut state = two_member_state(CoreEngine::SingBox, ProxyGroupMode::Manual);
        let tuic = profile("sb-root", "tuic://u:pw@t.example:443?sni=t.example#S");
        state.profiles.push(tuic);
        state.active_id = Some("sb-root".into());
        with_rules(
            &mut state,
            vec![rule("r1", RouteTarget::proxy_group("pg1"))],
        );
        let cfg = build(&state);
        let selector = tagged(&cfg, "group:pg1").unwrap();
        assert_eq!(selector["type"], "selector");
        assert_eq!(
            selector["outbounds"],
            serde_json::json!(["ksg:00000000", "ksg:00000001"])
        );
        let route_rules = cfg["route"]["rules"].as_array().unwrap();
        assert!(route_rules.iter().any(|r| r["outbound"] == "group:pg1"));
    }

    #[test]
    fn singbox_profile_target_uses_registry_tag_not_raw_id() {
        // A's raw id equals the stable tag the registry assigns to B. The
        // profile-target builder must emit A under its registry tag, or B's
        // member outbound is skipped as already emitted and both selector
        // entries resolve to A.
        let a = profile("ksg:00000001", "vless://u@a.example:443?type=tcp#A");
        let b = profile("b", "vless://u@b.example:443?type=tcp#B");
        let mut state = default_app_state();
        state.profiles = vec![a.clone(), b.clone()];
        state.proxy_groups = vec![group(
            "pg1",
            CoreEngine::SingBox,
            ProxyGroupMode::Manual,
            vec![member("k1", &a), member("k2", &b)],
        )];
        state.active_target = Some(ActiveTarget::proxy_group("pg1"));
        with_rules(
            &mut state,
            vec![rule("r1", RouteTarget::profile("ksg:00000001"))],
        );
        let cfg = build(&state);
        assert_eq!(
            tagged_count(&cfg, "ksg:00000000"),
            1,
            "A emitted once, as member"
        );
        assert_eq!(
            tagged_count(&cfg, "ksg:00000001"),
            1,
            "B emitted once, as member"
        );
        let selector = tagged(&cfg, "proxy").unwrap();
        assert_eq!(
            selector["outbounds"],
            serde_json::json!(["ksg:00000000", "ksg:00000001"])
        );
        let route_rules = cfg["route"]["rules"].as_array().unwrap();
        assert!(route_rules.iter().any(|r| r["outbound"] == "ksg:00000000"));
    }

    #[test]
    fn singbox_target_chain_lookup_ignores_unregistered_raw_tag_collisions() {
        // An unemitted profile whose raw id equals a generated member tag
        // must not claim that member's outbound in the chain-attachment
        // lookup (its own via hops would attach to the wrong profile).
        let mut rogue = profile("ksg:00000000", "vless://u@c.example:443?type=tcp#C");
        rogue.meta_mut().via = Some("hopx".into());
        let mut a = profile("a", "vless://u@a.example:443?type=tcp#A");
        a.meta_mut().via = Some("hopy".into());
        let b = profile("b", "vless://u@b.example:443?type=tcp#B");
        let hopx = profile("hopx", "vless://u@x.example:443?type=tcp#X");
        let hopy = profile("hopy", "vless://u@y.example:443?type=tcp#Y");
        let mut state = default_app_state();
        state.profiles = vec![rogue, a.clone(), b.clone(), hopx, hopy];
        state.proxy_groups = vec![group(
            "pg1",
            CoreEngine::SingBox,
            ProxyGroupMode::Manual,
            vec![member("k1", &a), member("k2", &b)],
        )];
        state.active_target = Some(ActiveTarget::proxy_group("pg1"));
        with_rules(&mut state, vec![rule("r1", RouteTarget::profile("a"))]);
        let cfg = build(&state);
        let a_out = tagged(&cfg, "ksg:00000000").unwrap();
        assert_eq!(
            a_out["detour"], "hopy",
            "the member's own hop attaches, not the rogue profile's"
        );
        assert_eq!(tagged_count(&cfg, "hopy"), 1);
        assert_eq!(tagged_count(&cfg, "hopx"), 0, "rogue hops never attach");
    }

    #[test]
    fn typed_profile_named_like_a_group_builds_as_a_profile_on_both_engines() {
        for engine in [CoreEngine::Xray, CoreEngine::SingBox] {
            let p = profile("group:pg1", "vless://u@a.example:443?type=tcp#A");
            let root_uri = match engine {
                CoreEngine::Xray => "vless://u@r.example:443?type=tcp#R",
                CoreEngine::SingBox => "tuic://u:pw@t.example:443?sni=t.example#R",
            };
            let root = profile("root", root_uri);
            let mut state = default_app_state();
            state.profiles = vec![p, root];
            state.active_id = Some("root".into());
            with_rules(
                &mut state,
                vec![rule("r1", RouteTarget::profile("group:pg1"))],
            );
            let cfg = build(&state);
            assert!(tagged(&cfg, "group:pg1").is_some(), "{engine:?}");
            let ob = tagged(&cfg, "group:pg1").unwrap();
            match engine {
                CoreEngine::Xray => assert_eq!(ob["protocol"], "vless", "{engine:?}"),
                CoreEngine::SingBox => assert_eq!(ob["type"], "vless", "{engine:?}"),
            }
            if engine == CoreEngine::Xray {
                assert!(cfg["routing"]["balancers"].is_null(), "no balancer");
            }
        }
    }

    #[test]
    fn root_member_as_hop_emits_once_and_dials_the_member_tag() {
        // b dials via a; both are members of the root group.
        let mut state = two_member_state(CoreEngine::Xray, ProxyGroupMode::Manual);
        state.profiles[1].meta_mut().via = Some("a".into());
        state.active_target = Some(ActiveTarget::proxy_group("pg1"));
        let cfg = build(&state);
        assert_eq!(tagged_count(&cfg, "ksg:00000000"), 1);
        let b = tagged(&cfg, "ksg:00000001").unwrap();
        assert_eq!(
            b["streamSettings"]["sockopt"]["dialerProxy"],
            "ksg:00000000"
        );

        let mut state = two_member_state(CoreEngine::SingBox, ProxyGroupMode::Manual);
        state.profiles[1].meta_mut().via = Some("a".into());
        state.active_target = Some(ActiveTarget::proxy_group("pg1"));
        let cfg = build(&state);
        assert_eq!(tagged_count(&cfg, "ksg:00000000"), 1);
        assert_eq!(
            tagged(&cfg, "ksg:00000001").unwrap()["detour"],
            "ksg:00000000"
        );
    }

    #[test]
    fn prefix_related_member_ids_get_exact_selector_entries() {
        let node = profile("node", "vless://u@a.example:443?type=tcp#A");
        let backup = profile("node-backup", "vless://u@b.example:443?type=tcp#B");
        let mut state = default_app_state();
        state.profiles = vec![node.clone(), backup.clone()];
        state.proxy_groups = vec![group(
            "pg1",
            CoreEngine::Xray,
            ProxyGroupMode::Manual,
            vec![member("k1", &node), member("k2", &backup)],
        )];
        state.active_target = Some(ActiveTarget::proxy_group("pg1"));
        let cfg = build(&state);
        let balancer = &cfg["routing"]["balancers"][0];
        assert_eq!(
            balancer["selector"],
            serde_json::json!(["ksg:00000000", "ksg:00000001"])
        );
    }

    #[test]
    fn package_only_group_rule_reaches_singbox_but_not_xray() {
        let mut pkg_rule = rule("r1", RouteTarget::proxy_group("pg1"));
        pkg_rule.domain = None;
        pkg_rule.package_name = Some(vec!["com.example.app".into()]);

        let mut sb = two_member_state(CoreEngine::SingBox, ProxyGroupMode::Manual);
        sb.profiles.push(profile(
            "sb-root",
            "tuic://u:pw@t.example:443?sni=t.example#S",
        ));
        sb.active_id = Some("sb-root".into());
        with_rules(&mut sb, vec![pkg_rule.clone()]);
        let cfg = build(&sb);
        assert!(
            tagged(&cfg, "group:pg1").is_some(),
            "sing-box emits package rules"
        );

        let mut xr = two_member_state(CoreEngine::Xray, ProxyGroupMode::Manual);
        xr.active_id = Some("a".into());
        with_rules(&mut xr, vec![pkg_rule]);
        let cfg = build(&xr);
        assert!(
            cfg["routing"]["balancers"].is_null(),
            "xray drops package rules wholesale"
        );
    }

    #[test]
    fn unreachable_broken_group_does_not_block_a_valid_launch() {
        let mut state = two_member_state(CoreEngine::Xray, ProxyGroupMode::Manual);
        let ghost = profile("ghost", "vless://u@g.example:443?type=tcp#G");
        state.proxy_groups.push(group(
            "broken",
            CoreEngine::Xray,
            ProxyGroupMode::Manual,
            vec![member("k1", &ghost)],
        ));
        state.active_id = Some("a".into());
        let cfg = build(&state);
        assert!(tagged(&cfg, "proxy").is_some());
    }

    #[test]
    fn hop_named_block_collides_unless_it_rides_a_member_tag() {
        let blk = profile("block", "vless://u@h.example:443?type=tcp#H");
        let a = profile("a", "vless://u@a.example:443?type=tcp#A");
        let mut a_via = a.clone();
        a_via.meta_mut().via = Some("block".into());
        let mut state = default_app_state();
        state.profiles = vec![a_via.clone(), blk.clone()];
        state.proxy_groups = vec![group(
            "pg1",
            CoreEngine::Xray,
            ProxyGroupMode::Manual,
            vec![member("k1", &a_via)],
        )];
        state.active_target = Some(ActiveTarget::proxy_group("pg1"));
        // The hop is not a member: it would emit the raw `block` tag.
        let err = compile_routing_plan(&state, CoreEngine::Xray, state.active_target.as_ref(), &[])
            .unwrap_err();
        assert!(matches!(err, GroupBuildError::TagCollision { .. }), "{err}");

        // As a member on Xray it rides its namespaced tag: no collision.
        state.profiles = vec![a_via, blk.clone()];
        state.proxy_groups = vec![group(
            "pg1",
            CoreEngine::Xray,
            ProxyGroupMode::Manual,
            vec![member("k1", &state.profiles[0].clone()), member("k2", &blk)],
        )];
        assert!(
            compile_routing_plan(&state, CoreEngine::Xray, state.active_target.as_ref(), &[])
                .is_ok()
        );
    }

    fn legacy_rule(id: &str, tag: &str) -> RoutingRule {
        RoutingRule {
            id: id.into(),
            remarks: id.into(),
            enabled: true,
            outbound_tag: tag.into(),
            target: None,
            domain: Some(vec!["x.example".into()]),
            ip: None,
            port: None,
            network: None,
            protocol: None,
            process: None,
            package_name: None,
            source_ip: None,
        }
    }

    #[test]
    fn plan_less_builders_resolve_legacy_profiles_with_stored_context() {
        // Stored profiles named `active` / `group:pg1` referenced by
        // legacy-only rules (no typed target) must build as those profiles
        // through the public profile-only builders, agreeing with the
        // compiled plan — not as the proxy root or a group. A legacy-only
        // `direct` stays the direct special on both paths.
        let mk = |engine: CoreEngine| {
            let root_uri = match engine {
                CoreEngine::Xray => "vless://u@r.example:443?type=tcp#R",
                CoreEngine::SingBox => "tuic://u:pw@t.example:443?sni=t.example#R",
            };
            let profiles = vec![
                profile("root", root_uri),
                profile("active", "vless://u@a.example:443?type=tcp#A"),
                profile("group:pg1", "vless://u@g.example:443?type=tcp#G"),
                profile("direct", "vless://u@d.example:443?type=tcp#D"),
            ];
            let rules = vec![
                legacy_rule("r1", "active"),
                legacy_rule("r2", "group:pg1"),
                legacy_rule("r3", "direct"),
            ];
            let settings = crate::state::AdvancedSettings {
                routing_mode: RoutingMode::Rules,
                ..Default::default()
            };
            (profiles, rules, settings)
        };

        // Xray (plan-less public builder).
        let (profiles, rules, settings) = mk(CoreEngine::Xray);
        let cfg = crate::xray_config::build_xray_config(&profiles[0], &settings, &rules, &profiles)
            .unwrap();
        assert!(tagged(&cfg, "active").is_some(), "active profile outbound");
        assert_eq!(tagged(&cfg, "active").unwrap()["protocol"], "vless");
        assert!(
            tagged(&cfg, "group:pg1").is_some(),
            "group-named profile outbound"
        );
        assert_eq!(tagged(&cfg, "group:pg1").unwrap()["protocol"], "vless");
        assert_eq!(
            tagged_count(&cfg, "direct"),
            1,
            "only the special direct outbound"
        );
        assert_eq!(tagged(&cfg, "direct").unwrap()["protocol"], "freedom");
        assert!(cfg["routing"]["balancers"].is_null(), "no balancer");
        let outbound_tags: Vec<&str> = cfg["routing"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|r| r["outboundTag"].as_str())
            .collect();
        assert!(outbound_tags.contains(&"active"), "{outbound_tags:?}");
        assert!(outbound_tags.contains(&"group:pg1"), "{outbound_tags:?}");
        assert!(outbound_tags.contains(&"direct"), "{outbound_tags:?}");

        // Sing-box (plan-less public builder).
        let (profiles, rules, settings) = mk(CoreEngine::SingBox);
        let cfg = crate::singbox_config::build_singbox_config(
            &profiles[0],
            &settings,
            &rules,
            &profiles,
            crate::singbox_config::SingboxBuildOpts::default(),
        )
        .unwrap();
        assert!(tagged(&cfg, "active").is_some(), "active profile outbound");
        assert_eq!(tagged(&cfg, "active").unwrap()["type"], "vless");
        assert!(
            tagged(&cfg, "group:pg1").is_some(),
            "group-named profile outbound"
        );
        assert_eq!(tagged(&cfg, "group:pg1").unwrap()["type"], "vless");
        assert_eq!(
            tagged_count(&cfg, "direct"),
            1,
            "only the special direct outbound"
        );
        let route_outbounds: Vec<&str> = cfg["route"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|r| r["outbound"].as_str())
            .collect();
        assert!(route_outbounds.contains(&"active"), "{route_outbounds:?}");
        assert!(
            route_outbounds.contains(&"group:pg1"),
            "{route_outbounds:?}"
        );
        assert!(route_outbounds.contains(&"direct"), "{route_outbounds:?}");
    }

    #[test]
    fn catch_all_final_resolves_with_stored_profile_context() {
        // Unsynced legacy-only finalOutbound naming a stored profile must
        // synthesize a typed Profile catch-all, not a group/proxy one.
        for stored in ["group:pg1", "active"] {
            let stored_profile = profile(stored, "vless://u@a.example:443?type=tcp#A");
            let mut state = default_app_state();
            state.profiles = vec![stored_profile];
            state.routes[0].final_outbound = stored.into();
            state.routes[0].final_target = None;
            let rules = crate::route::resolve_default_route(&state);
            let catch_all = rules.last().expect("catch-all synthesized");
            assert_eq!(
                catch_all.target,
                Some(RouteTarget::profile(stored)),
                "stored profile {stored}"
            );
        }
        // Without a stored profile of that name the legacy group encoding
        // keeps its meaning.
        let mut state = default_app_state();
        state.routes[0].final_outbound = "group:pg1".into();
        let rules = crate::route::resolve_default_route(&state);
        assert_eq!(
            rules.last().unwrap().target,
            Some(RouteTarget::proxy_group("pg1"))
        );
    }

    #[test]
    fn xray_selector_prefix_extension_by_raw_profile_collides() {
        // A raw emitted profile extending a member tag would be captured by
        // the Xray balancer/observatory prefix selector.
        let a = profile("a", "vless://u@a.example:443?type=tcp#A");
        let raw = profile(
            "ksg:00000000:a-backup",
            "vless://u@b.example:443?type=tcp#B",
        );
        let mut state = default_app_state();
        state.profiles = vec![a.clone(), raw];
        state.proxy_groups = vec![group(
            "pg1",
            CoreEngine::Xray,
            ProxyGroupMode::Manual,
            vec![member("k1", &a)],
        )];
        let rules = vec![
            rule("r1", RouteTarget::profile("ksg:00000000:a-backup")),
            rule("r2", RouteTarget::proxy_group("pg1")),
        ];
        let err = compile_routing_plan(&state, CoreEngine::Xray, None, &rules).unwrap_err();
        assert!(
            matches!(&err, GroupBuildError::TagCollision { tag, .. } if tag == "ksg:00000000:a-backup"),
            "{err}"
        );

        // Sing-box selectors match exactly: the same state compiles there.
        state.proxy_groups[0].engine = CoreEngine::SingBox;
        assert!(compile_routing_plan(&state, CoreEngine::SingBox, None, &rules).is_ok());

        // Xray again, but the raw profile is never emitted (no rule, not a
        // member or hop): no collision, it simply is not in the config.
        state.proxy_groups[0].engine = CoreEngine::Xray;
        let rules = vec![rule("r2", RouteTarget::proxy_group("pg1"))];
        assert!(compile_routing_plan(&state, CoreEngine::Xray, None, &rules).is_ok());
    }
}
