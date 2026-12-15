//! Native proxy groups: a selectable or latency-tested set of member profiles
//! a core runs as one target.
//!
//! A [`ProxyGroup`] is distinct from the organizational [`Group`](crate::state::Group)
//! folders profiles are listed in. It is owned by the user or by a subscription,
//! bound to one engine, and holds members either explicitlylisted or derived
//! from a folder/subscription. Members carry a stable key plus a profile
//! identity snapshot, so a Manual selection survives subscription refreshes
//! that re-create profile ids.
//!
//! This module owns the domain invariants: structure validation, dynamic
//! membership resolution, written-state fixups and explicit unresolved
//! references. Config lowering and runtime control are later stages and are
//! not implemented here; a group target is therefore never silently turned
//! into a direct/block/proxy fallback.

use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::core::rule_target_fallback_indexed;
use crate::enums::CoreEngine;
use crate::profile::{Profile, Protocol};
use crate::state::AppState;
use crate::sub_apply::{compile_subscription_filter, profile_matches_filter};

pub const MAX_PROXY_GROUPS: usize = 64;
pub const MAX_PROXY_GROUP_MEMBERS: usize = 64;
pub const MAX_PROXY_GROUP_NAME_LEN: usize = 128;
pub const MAX_PROXY_GROUP_KEY_LEN: usize = 128;

/// Reserved legacy-tag prefix encoding a proxy-group target in the string
/// projections (`outboundTag`/`finalOutbound`) older readers still consume.
pub const PROXY_GROUP_TAG_PREFIX: &str = "group:";

/// The globally active target: one profile, or one proxy group.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, specta::Type)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum ActiveTarget {
    Profile { id: String },
    ProxyGroup { id: String },
}

impl ActiveTarget {
    pub fn profile(id: impl Into<String>) -> Self {
        Self::Profile { id: id.into() }
    }

    pub fn proxy_group(id: impl Into<String>) -> Self {
        Self::ProxyGroup { id: id.into() }
    }

    pub fn profile_id(&self) -> Option<&str> {
        match self {
            Self::Profile { id } => Some(id.as_str()),
            Self::ProxyGroup { .. } => None,
        }
    }

    pub fn group_id(&self) -> Option<&str> {
        match self {
            Self::Profile { .. } => None,
            Self::ProxyGroup { id } => Some(id.as_str()),
        }
    }

    pub fn is_group(&self) -> bool {
        matches!(self, Self::ProxyGroup { .. })
    }
}

/// Destination of a routing rule or a route's final outbound.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, specta::Type)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum RouteTarget {
    /// The active root target (the legacy `proxy` outbound).
    #[default]
    Active,
    Direct,
    Block,
    Profile {
        id: String,
    },
    ProxyGroup {
        id: String,
    },
}

impl RouteTarget {
    pub fn profile(id: impl Into<String>) -> Self {
        Self::Profile { id: id.into() }
    }

    pub fn proxy_group(id: impl Into<String>) -> Self {
        Self::ProxyGroup { id: id.into() }
    }

    pub fn profile_id(&self) -> Option<&str> {
        match self {
            Self::Profile { id } => Some(id),
            _ => None,
        }
    }

    pub fn group_id(&self) -> Option<&str> {
        match self {
            Self::ProxyGroup { id } => Some(id),
            _ => None,
        }
    }

    pub fn is_group(&self) -> bool {
        matches!(self, Self::ProxyGroup { .. })
    }

    pub fn is_special(&self) -> bool {
        matches!(self, Self::Active | Self::Direct | Self::Block)
    }

    /// Decode a legacy string outbound tag. `"group:<id>"` is the reserved
    /// encoding of a proxy-group target; anything else that is not a special
    /// outbound names a profile.
    pub fn from_legacy_tag(tag: &str) -> Self {
        let trimmed = tag.trim();
        match trimmed {
            "" | "proxy" | "active" => Self::Active,
            "direct" => Self::Direct,
            "block" => Self::Block,
            other => match other.strip_prefix(PROXY_GROUP_TAG_PREFIX) {
                Some(id) if !id.is_empty() => Self::ProxyGroup { id: id.into() },
                _ => Self::Profile { id: other.into() },
            },
        }
    }

    /// The legacy string projection of this target. The single encoding point
    /// between the typed domain and the string fields older readers consume.
    pub fn legacy_tag(&self) -> String {
        match self {
            Self::Active => "proxy".into(),
            Self::Direct => "direct".into(),
            Self::Block => "block".into(),
            Self::Profile { id } => id.clone(),
            Self::ProxyGroup { id } => format!("{PROXY_GROUP_TAG_PREFIX}{id}"),
        }
    }
}

/// Stable snapshot of a profile's endpoint identity, used to re-resolve a
/// member after its profile id was re-created by a subscription refresh,
/// deduplication or a move.
#[derive(
    Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, specta::Type,
)]
#[serde(rename_all = "camelCase")]
pub struct ProfileIdentity {
    pub protocol: Protocol,
    pub address: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    pub remarks: String,
}

impl ProfileIdentity {
    pub fn from_profile(p: &Profile) -> Self {
        Self {
            protocol: p.protocol(),
            address: p.address().to_string(),
            port: p.port(),
            remarks: p.meta().remarks.clone(),
        }
    }

    pub fn matches_profile(&self, p: &Profile) -> bool {
        self.protocol == p.protocol()
            && self.address == p.address()
            && self.port == p.port()
            && self.remarks == p.meta().remarks
    }

    /// Deterministic group-local member key for a dynamically resolved
    /// profile: two profiles with the same identity share a key, so the key
    /// survives id re-creation.
    pub fn deterministic_key(&self) -> String {
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        for part in [
            serde_json::to_string(&self.protocol).unwrap_or_default(),
            self.address.clone(),
            self.port.map(|p| p.to_string()).unwrap_or_default(),
            self.remarks.clone(),
        ] {
            hasher.update((part.len() as u64).to_le_bytes());
            hasher.update(part.as_bytes());
        }
        format!("dyn-{}", &format!("{:x}", hasher.finalize())[..16])
    }
}

/// How a proxy group's members are determined.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, specta::Type)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum ProxyGroupMembership {
    /// An authored member list stored on the group.
    #[default]
    Explicit,
    /// Profiles in an organizational folder ([`Group`](crate::state::Group)),
    /// optionally filtered by a name regex over the profile search text.
    #[serde(rename_all = "camelCase")]
    Folder {
        folder_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        filter: Option<String>,
    },
    /// Profiles owned by one subscription, optionally filtered the same way.
    #[serde(rename_all = "camelCase")]
    Subscription {
        sub_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        filter: Option<String>,
    },
}

impl ProxyGroupMembership {
    pub fn filter(&self) -> Option<&str> {
        match self {
            Self::Explicit => None,
            Self::Folder { filter, .. } | Self::Subscription { filter, .. } => {
                filter.as_deref().filter(|f| !f.trim().is_empty())
            }
        }
    }

    pub fn is_dynamic(&self) -> bool {
        !matches!(self, Self::Explicit)
    }
}

/// Who owns a proxy group. Subscription-owned groups are reconciled by the
/// subscription pipeline (a later stage); stage 1 only models the ownership
/// and validates it, it does not import or reconcile provider groups.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, specta::Type)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum ProxyGroupOrigin {
    #[default]
    User,
    #[serde(rename_all = "camelCase")]
    Subscription {
        sub_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        source_tag: Option<String>,
    },
}

/// Manual selection is persisted as a member key; AutoLatency has no desired
/// member ─ the core's effective choice is authoritative.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub enum ProxyGroupMode {
    Manual,
    AutoLatency,
}

/// One member of a proxy group.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub struct ProxyGroupMember {
    /// Stable group-local key. Manual selection references this, never an
    /// array index or a profile id.
    pub key: String,
    /// The currently resolved profile, or `None` while the member is
    /// unavailable (its profile is gone or not yet re-resolved). The member
    /// stays listed so the reference remains visible and recoverable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_id: Option<String>,
    /// Identity snapshot used to re-resolve after profile ids are re-created.
    pub identity: ProfileIdentity,
    /// Provider outbound tag this member was imported from, when any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_tag: Option<String>,
    /// Subscription-origin only: the provider no longer offers this member,
    /// so its identity snapshot no longer resolves against any profile (the
    /// server outbound can still be there for other purposes). Re-offering
    /// the member clears the mark and re-resolves stably, because the member
    /// key never changed. Unset on user-authored members.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub withdrawn: bool,
}

impl ProxyGroupMember {
    /// Whether the member currently resolves to a live profile in `profiles`.
    pub fn resolved_profile<'a>(&self, profiles: &'a [Profile]) -> Option<&'a Profile> {
        self.profile_id
            .as_deref()
            .and_then(|id| profiles.iter().find(|p| p.meta().id == id))
    }

    pub fn is_available(&self, profiles: &[Profile]) -> bool {
        self.resolved_profile(profiles).is_some()
    }
}

/// A native proxy group bound to one engine.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub struct ProxyGroup {
    pub id: String,
    pub name: String,
    pub engine: CoreEngine,
    #[serde(default)]
    pub origin: ProxyGroupOrigin,
    pub mode: ProxyGroupMode,
    #[serde(default)]
    pub membership: ProxyGroupMembership,
    #[serde(default)]
    pub members: Vec<ProxyGroupMember>,
    /// Manual only. `None` on an AutoLatency group, always.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected_member_key: Option<String>,
    /// AutoLatency only: latency-probe URL override. `None` probes the
    /// shared default used by the manual delay test.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probe_url: Option<String>,
    /// AutoLatency only: probe interval in seconds, `None` for the default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probe_interval_secs: Option<u64>,
}

/// The probe a group without explicit options runs: the same URL the delay
/// test defaults to, on a one-minute cadence both engines accept.
pub const DEFAULT_PROBE_INTERVAL_SECS: u64 = 60;

/// Resolve a group's effective probe options (defaults filled, URL in its
/// normalized accepted form) or the reason they are invalid. Probe options
/// exist only on AutoLatency groups. Diagnostics never echo the raw URL:
/// it may carry credentials.
pub fn validated_probe_options(
    group: &ProxyGroup,
) -> Result<(String, std::time::Duration), String> {
    if group.mode == ProxyGroupMode::Manual
        && (group.probe_url.is_some() || group.probe_interval_secs.is_some())
    {
        return Err("manual proxy group can't have probe options".into());
    }
    let raw_url = group
        .probe_url
        .as_deref()
        .unwrap_or(crate::state::DEFAULT_DELAY_TEST_URL);
    let url = crate::provider_graph::normalized_probe_url(raw_url)
        .ok_or_else(|| "invalid probe URL".to_string())?;
    let secs = group
        .probe_interval_secs
        .unwrap_or(DEFAULT_PROBE_INTERVAL_SECS);
    const MAX_PROBE_INTERVAL_SECS: u64 = 9_223_372_036;
    if secs > MAX_PROBE_INTERVAL_SECS {
        return Err(format!(
            "probe interval {secs}s exceeds the maximum {MAX_PROBE_INTERVAL_SECS}s"
        ));
    }
    let interval = std::time::Duration::from_secs(secs);
    if interval < crate::provider_graph::MIN_PROBE_INTERVAL {
        return Err(format!(
            "probe interval {}s is below the {}s minimum",
            secs,
            crate::provider_graph::MIN_PROBE_INTERVAL.as_secs()
        ));
    }
    Ok((url, interval))
}

impl ProxyGroup {
    pub fn member_by_key(&self, key: &str) -> Option<&ProxyGroupMember> {
        self.members.iter().find(|m| m.key == key)
    }

    /// The member a Manual selection references, when that key is listed.
    pub fn selected_member(&self) -> Option<&ProxyGroupMember> {
        let key = self.selected_member_key.as_deref()?;
        self.member_by_key(key)
    }

    pub fn is_subscription_owned(&self) -> bool {
        matches!(self.origin, ProxyGroupOrigin::Subscription { .. })
    }
}

/// The outcome of resolving a group's membership against a profile set:
/// the members that belong, the candidates excluded as unbuildable on the
/// group's engine, every other profile in the state that is likewise
/// unbuildable as a member (`unavailable`, for pickers that offer any
/// profile), and whether the deterministic limit truncated the list.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub struct ResolvedProxyGroupMembers {
    pub members: Vec<ProxyGroupMember>,
    pub excluded: Vec<ExcludedProxyGroupMember>,
    pub unavailable: Vec<ExcludedProxyGroupMember>,
    pub truncated: bool,
}

/// The structured cause of an `Unbuildable` member, so pickers can
/// localize *why* in every locale instead of showing resolver English.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, specta::Type)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum UnbuildableCause {
    /// A chain hop id named by `via` does not exist in the state.
    BrokenChain { profile_id: String },
    /// The chain loops back on itself.
    ChainLoop,
    /// A chain hop is a Custom profile, which cannot be a hop.
    CustomHop { profile_id: String },
    /// The profile's core conflict (pinned TLS, naive pin, ...).
    CoreConflict {
        conflict: crate::contract::CoreConflict,
    },
    /// A sing-box-only protocol/transport can never build on this engine.
    SingBoxOnly,
    /// A custom whole-config profile as a rule target.
    CustomConfig,
}

/// Why a profile cannot be a member of a group on some engine, structured
/// so frontends localize the display instead of showing resolver English.
/// `WrongEngine` names the profile that locks the build (the member
/// itself, or a chain hop); `Unbuildable` names the member and its cause.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, specta::Type)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum MemberIncompatibility {
    /// A Custom profile has no outbound a group can route through.
    Custom { profile_id: String },
    /// The named profile (or chain hop) runs only on `locked`, not `engine`.
    WrongEngine {
        profile_id: String,
        locked: CoreEngine,
        engine: CoreEngine,
    },
    /// The profile's chain/build cannot be constructed on `engine`;
    /// `detail` keeps the resolver's cause (broken hop, core conflict)
    /// for the English diagnostic in `describe`, and `cause` is its
    /// structured form for localized picker display.
    Unbuildable {
        profile_id: String,
        engine: CoreEngine,
        detail: String,
        cause: UnbuildableCause,
    },
}

impl MemberIncompatibility {
    /// The resolver's English sentence (logs and non-UI diagnostics). The
    /// picker localizes from the structured form instead.
    pub fn describe(&self) -> String {
        match self {
            Self::Custom { profile_id } => {
                format!("custom profile \"{profile_id}\" can't be a proxy group member")
            }
            Self::WrongEngine {
                profile_id,
                locked,
                engine,
            } => format!("profile \"{profile_id}\" runs only on {locked:?}, not on {engine:?}"),
            Self::Unbuildable {
                profile_id,
                engine,
                detail,
                ..
            } => {
                format!("profile \"{profile_id}\" can't be built on {engine:?}: {detail}")
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub struct ExcludedProxyGroupMember {
    pub profile_id: String,
    pub reason: String,
    /// Structured form of `reason` for localized display. Absent on rows
    /// persisted before this field existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub structured: Option<MemberIncompatibility>,
}

/// Why a profile cannot be a member of a group on `engine`, if it cannot.
pub fn member_incompatibility_reason(
    profile: &Profile,
    profiles: &[Profile],
    engine: CoreEngine,
) -> Option<String> {
    let by_id = crate::chain::index_profiles(profiles.iter());
    member_incompatibility_reason_indexed(profile, &by_id, engine)
}

/// [`member_incompatibility_reason`] over a caller-built profile index, so
/// resolving/validating many members builds the index once per pass.
/// Map a typed chain-walk failure to its structured cause. Identity
/// travels in the typed error (never parsed out of the English text, whose
/// remarks are user-controlled).
fn classify_chain_error(e: &crate::chain::ChainWalkError) -> UnbuildableCause {
    match e {
        crate::chain::ChainWalkError::Loop { .. } => UnbuildableCause::ChainLoop,
        crate::chain::ChainWalkError::Missing { profile_id } => UnbuildableCause::BrokenChain {
            profile_id: profile_id.clone(),
        },
        crate::chain::ChainWalkError::CustomHop { profile_id, .. } => UnbuildableCause::CustomHop {
            profile_id: profile_id.clone(),
        },
    }
}

pub(crate) fn member_incompatibility_indexed(
    profile: &Profile,
    by_id: &HashMap<&str, &Profile>,
    engine: CoreEngine,
) -> Option<MemberIncompatibility> {
    if matches!(profile, Profile::Custom(_)) {
        return Some(MemberIncompatibility::Custom {
            profile_id: profile.meta().id.clone(),
        });
    }
    if let Some(locked) = crate::core::locked_core_for(profile.protocol())
        && locked != engine
    {
        return Some(MemberIncompatibility::WrongEngine {
            profile_id: profile.meta().id.clone(),
            locked,
            engine,
        });
    }
    // Every hop of the member's chain becomes an outbound of the same
    // config, so a hop locked to the other engine (or a broken chain) makes
    // the member unbuildable on this engine too.
    match crate::chain::hops_indexed(profile, by_id) {
        Err(e) => {
            return Some(MemberIncompatibility::Unbuildable {
                profile_id: profile.meta().id.clone(),
                engine,
                detail: crate::chain::chain_walk_diagnostic(profile, &e),
                cause: classify_chain_error(&e),
            });
        }
        Ok(hops) => {
            for hop in hops {
                if let Some(locked) = crate::core::locked_core_for(hop.protocol())
                    && locked != engine
                {
                    return Some(MemberIncompatibility::WrongEngine {
                        profile_id: hop.meta().id.clone(),
                        locked,
                        engine,
                    });
                }
            }
        }
    }
    match crate::core::chain_forced_core_indexed(profile, by_id) {
        Err(conflict) => {
            return Some(MemberIncompatibility::Unbuildable {
                profile_id: profile.meta().id.clone(),
                engine,
                detail: conflict.to_string(),
                cause: UnbuildableCause::CoreConflict { conflict },
            });
        }
        Ok(Some((forced, _))) if forced != engine => {
            return Some(MemberIncompatibility::WrongEngine {
                profile_id: profile.meta().id.clone(),
                locked: forced,
                engine,
            });
        }
        _ => {}
    }
    rule_target_fallback_indexed(profile, engine, by_id).map(|fallback| {
        MemberIncompatibility::Unbuildable {
            profile_id: profile.meta().id.clone(),
            engine,
            detail: format!("{fallback:?}"),
            cause: match &fallback {
                crate::contract::TargetFallback::CustomConfig => UnbuildableCause::CustomConfig,
                crate::contract::TargetFallback::SingBoxOnly => UnbuildableCause::SingBoxOnly,
                crate::contract::TargetFallback::CantStart { conflict } => {
                    UnbuildableCause::CoreConflict {
                        conflict: conflict.clone(),
                    }
                }
            },
        }
    })
}

/// The resolver's English sentence for a profile's incompatibility, if any:
/// logs and non-UI diagnostics keep the composed text.
pub(crate) fn member_incompatibility_reason_indexed(
    profile: &Profile,
    by_id: &HashMap<&str, &Profile>,
    engine: CoreEngine,
) -> Option<String> {
    member_incompatibility_indexed(profile, by_id, engine).map(|reason| reason.describe())
}

/// Compile a membership filter, rejecting a non-empty pattern that does not
/// compile (the same rule subscription filters follow).
pub fn validate_membership_filter(filter: &str) -> Result<(), String> {
    compile_subscription_filter(filter).map(|_| ())
}

/// Resolve `group`'s membership against `state`'s profiles and folders,
/// deterministically: candidates are ordered by identity, then profile id,
/// and truncated to [`MAX_PROXY_GROUP_MEMBERS`].
pub fn resolve_proxy_group_members(
    state: &AppState,
    group: &ProxyGroup,
) -> Result<ResolvedProxyGroupMembers, String> {
    resolve_proxy_group_members_inner(state, group, true)
}

/// Member-only resolution for write fixups: identical `members`, but the
/// picker-facing `unavailable` projection (a full compatibility scan over
/// every profile) is skipped — fixups only consume `members`, and the
/// projection is built on demand for pickers/builds instead.
pub(crate) fn resolve_proxy_group_members_inner(
    state: &AppState,
    group: &ProxyGroup,
    include_unavailable: bool,
) -> Result<ResolvedProxyGroupMembers, String> {
    match &group.membership {
        ProxyGroupMembership::Explicit => Ok(resolve_explicit(state, group, include_unavailable)),
        ProxyGroupMembership::Folder { folder_id, filter } => {
            if !state.groups.iter().any(|g| g.id == *folder_id) {
                return Err(format!("folder not found: {folder_id}"));
            }
            let candidates: Vec<&Profile> = state
                .profiles
                .iter()
                .filter(|p| p.meta().group_id == *folder_id)
                .collect();
            resolve_dynamic(
                state,
                group,
                candidates,
                filter.as_deref(),
                include_unavailable,
            )
        }
        ProxyGroupMembership::Subscription { sub_id, filter } => {
            if !state.subscriptions.iter().any(|s| s.id == *sub_id) {
                return Err(format!("subscription not found: {sub_id}"));
            }
            let candidates: Vec<&Profile> = state
                .profiles
                .iter()
                .filter(|p| p.meta().sub_id.as_deref() == Some(sub_id.as_str()))
                .collect();
            resolve_dynamic(
                state,
                group,
                candidates,
                filter.as_deref(),
                include_unavailable,
            )
        }
    }
}

fn resolve_explicit(
    state: &AppState,
    group: &ProxyGroup,
    include_unavailable: bool,
) -> ResolvedProxyGroupMembers {
    let by_id = crate::chain::index_profiles(state.profiles.iter());
    let mut members = Vec::with_capacity(group.members.len());
    let mut excluded = Vec::new();
    for member in &group.members {
        let mut member = member.clone();
        match resolve_member_profile_scoped(state, &member, &group.origin) {
            Some(profile) => {
                member.profile_id = Some(profile.meta().id.clone());
                member.identity = ProfileIdentity::from_profile(profile);
                if let Some(reason) = member_incompatibility_indexed(profile, &by_id, group.engine)
                {
                    excluded.push(ExcludedProxyGroupMember {
                        profile_id: profile.meta().id.clone(),
                        reason: reason.describe(),
                        structured: Some(reason),
                    });
                }
                // An explicitly authored member stays listed even when it
                // cannot currently build on the group's engine: it remains a
                // visible incompatible entry (reported by
                // `proxy_group_target_errors`), never silently dropped. A
                // Manual selection naming it therefore stays meaningful.
                members.push(member);
            }
            None => {
                member.profile_id = None;
                members.push(member);
            }
        }
    }
    ResolvedProxyGroupMembers {
        unavailable: if include_unavailable {
            unavailable_profiles(state, group.engine, &by_id)
        } else {
            Vec::new()
        },
        members,
        excluded,
        truncated: false,
    }
}

/// Every profile in the state that cannot be a member of a group on
/// `engine`, with why — the same judgement the membership candidates get,
/// projected over profiles no membership source has nominated.
fn unavailable_profiles(
    state: &AppState,
    engine: CoreEngine,
    by_id: &HashMap<&str, &Profile>,
) -> Vec<ExcludedProxyGroupMember> {
    state
        .profiles
        .iter()
        .filter_map(|p| {
            member_incompatibility_indexed(p, by_id, engine).map(|reason| {
                ExcludedProxyGroupMember {
                    profile_id: p.meta().id.clone(),
                    reason: reason.describe(),
                    structured: Some(reason),
                }
            })
        })
        .collect()
}

fn resolve_dynamic(
    state: &AppState,
    group: &ProxyGroup,
    mut candidates: Vec<&Profile>,
    filter: Option<&str>,
    include_unavailable: bool,
) -> Result<ResolvedProxyGroupMembers, String> {
    let compiled = match filter {
        Some(f) if !f.trim().is_empty() => Some(
            compile_subscription_filter(f)
                .map_err(|_| format!("invalid proxy group filter: {f}"))?,
        ),
        _ => None,
    };
    if let Some(compiled) = &compiled {
        candidates.retain(|p| profile_matches_filter(p, compiled));
    }
    // Deterministic order independent of profile ids and storage order up to
    // the id tiebreak for true identity twins.
    candidates.sort_by(|a, b| {
        ProfileIdentity::from_profile(a)
            .cmp(&ProfileIdentity::from_profile(b))
            .then_with(|| a.meta().id.cmp(&b.meta().id))
    });
    let truncated = candidates.len() > MAX_PROXY_GROUP_MEMBERS;
    // Keys belonging to profile ids that still exist anywhere in the state
    // stay reserved for them, even when the current source no longer lists
    // that profile: identity twins share a snapshot, and the fallback must
    // not hand a surviving profile the key of a still-live twin (the
    // selection then stays unresolved instead of silently moving).
    let reserved_keys: HashMap<&str, &str> = group
        .members
        .iter()
        .filter_map(|m| {
            let id = m.profile_id.as_deref()?;
            state
                .profiles
                .iter()
                .any(|p| p.meta().id == id)
                .then_some((id, m.key.as_str()))
        })
        .collect();
    let mut members = Vec::new();
    let mut excluded = Vec::new();
    let by_id = crate::chain::index_profiles(state.profiles.iter());
    let mut seen_keys: HashSet<String> = HashSet::new();
    for profile in candidates.into_iter().take(MAX_PROXY_GROUP_MEMBERS) {
        if let Some(reason) = member_incompatibility_indexed(profile, &by_id, group.engine) {
            excluded.push(ExcludedProxyGroupMember {
                profile_id: profile.meta().id.clone(),
                reason: reason.describe(),
                structured: Some(reason),
            });
            continue;
        }
        let identity = ProfileIdentity::from_profile(profile);
        // A previously stored member with the same identity keeps its key, so
        // a Manual selection survives a refresh that reorders or re-creates.
        // Identity fallback only serves recreated ids: never a key reserved
        // for a surviving profile.
        let stored_key = reserved_keys
            .get(profile.meta().id.as_str())
            .filter(|k| !seen_keys.contains(**k))
            .map(|k| (*k).to_string())
            .or_else(|| {
                group
                    .members
                    .iter()
                    .find(|m| {
                        m.identity == identity
                            && !seen_keys.contains(&m.key)
                            && !m
                                .profile_id
                                .as_ref()
                                .is_some_and(|id| reserved_keys.contains_key(id.as_str()))
                    })
                    .map(|m| m.key.clone())
            });
        let mut key = stored_key.unwrap_or_else(|| identity.deterministic_key());
        // Identity twins (same endpoint and name) still get distinct keys by
        // occurrence order, which is deterministic after the sort above.
        let mut n = 2u32;
        while !seen_keys.insert(key.clone()) {
            key = format!("{}-{n}", identity.deterministic_key());
            n += 1;
        }
        members.push(ProxyGroupMember {
            key,
            profile_id: Some(profile.meta().id.clone()),
            identity,
            source_tag: None,
            withdrawn: false,
        });
    }
    Ok(ResolvedProxyGroupMembers {
        unavailable: if include_unavailable {
            unavailable_profiles(state, group.engine, &by_id)
        } else {
            Vec::new()
        },
        members,
        excluded,
        truncated,
    })
}

/// The live profile a member resolves to. A stored profile id that still
/// exists is authoritative — a rename (or other snapshot drift) refreshes
/// the identity snapshot instead of making the member unavailable. Only
/// when the id is gone does resolution fall back to the identity snapshot
/// anywhere in the state (the profile id was re-created or the profile
/// moved).
pub fn resolve_member_profile<'a>(
    state: &'a AppState,
    member: &ProxyGroupMember,
) -> Option<&'a Profile> {
    if let Some(id) = &member.profile_id
        && let Some(p) = state.profiles.iter().find(|p| p.meta().id == *id)
    {
        return Some(p);
    }
    state
        .profiles
        .iter()
        .find(|p| member.identity.matches_profile(p))
}

/// Whether `profile` is one the subscription's apply installed: owned by
/// the subscription and still in its effective group (a copy the user moved
/// elsewhere is theirs, not the subscription's).
fn installed_for_subscription(state: &AppState, sub_id: &str, profile: &Profile) -> bool {
    state
        .subscriptions
        .iter()
        .find(|s| s.id == sub_id)
        .is_some_and(|sub| crate::sub_apply::owned_by_sub(profile, sub_id, sub.group_id.as_deref()))
}

/// [`resolve_member_profile`] scoped by group origin. An explicit profile
/// id is authoritative for every origin — that is how a dedup survivor
/// (possibly another owner's copy the pipeline explicitly mapped the
/// dropped copy to) and a moved profile resolve. The identity fallback,
/// however, is how an unresolved member could silently bind to an
/// arbitrary look-alike twin, so for a subscription-owned group it may only
/// find profiles that subscription's apply actually installed; a user
/// group keeps the anywhere-in-state fallback its authored members rely on.
fn resolve_member_profile_scoped<'a>(
    state: &'a AppState,
    member: &ProxyGroupMember,
    origin: &ProxyGroupOrigin,
) -> Option<&'a Profile> {
    // A member the provider withdrew never re-resolves by identity: the
    // provider may still ship the same server outbound for other purposes,
    // and rebinding would resurrect a selection over a group it dismantled.
    // Its explicit profile id stays authoritative (a dedup survivor), and a
    // re-offer clears the mark in reconciliation, restoring resolution.
    if member.withdrawn && matches!(origin, ProxyGroupOrigin::Subscription { .. }) {
        return member
            .profile_id
            .as_deref()
            .and_then(|id| state.profiles.iter().find(|p| p.meta().id == id));
    }
    if let Some(id) = &member.profile_id
        && let Some(p) = state.profiles.iter().find(|p| p.meta().id == *id)
    {
        return Some(p);
    }
    // Placeholder identities (see `unavailable_entry_identity`: Custom
    // protocol, empty address, no port) are ineligible for identity
    // fallback until the user assigns a profile: they would otherwise
    // bind to an unrelated Custom profile with the same empty endpoint.
    let placeholder = member.identity.protocol == crate::profile::Protocol::Custom
        && member.identity.address.is_empty()
        && member.identity.port.is_none();
    if placeholder {
        return None;
    }
    match origin {
        ProxyGroupOrigin::User => state
            .profiles
            .iter()
            .find(|p| member.identity.matches_profile(p)),
        ProxyGroupOrigin::Subscription { sub_id, .. } => state.profiles.iter().find(|p| {
            installed_for_subscription(state, sub_id, p) && member.identity.matches_profile(p)
        }),
    }
}

fn validate_member_key(key: &str) -> Result<(), String> {
    if key.trim().is_empty() {
        return Err("proxy group member key cannot be empty".into());
    }
    if key.chars().count() > MAX_PROXY_GROUP_KEY_LEN {
        return Err(format!(
            "proxy group member key exceeds {MAX_PROXY_GROUP_KEY_LEN} characters"
        ));
    }
    Ok(())
}

/// Structural validation of one group against a state, for a mutation about
/// to persist it. `previous` is the stored copy being replaced, if any: a
/// Manual selection left dangling by removing its member stays acceptable
/// (it remains a visible unresolved reference), while a selection naming a
/// key that never existed is rejected.
pub fn validate_proxy_group(
    state: &AppState,
    group: &ProxyGroup,
    previous: Option<&ProxyGroup>,
) -> Result<(), String> {
    if group.id.trim().is_empty() {
        return Err("proxy group id cannot be empty".into());
    }
    // Surrounding whitespace would be trimmed by legacy-tag projection and
    // reconciliation, silently retargeting references to a different id.
    if group.id != group.id.trim() {
        return Err("proxy group id cannot have surrounding whitespace".into());
    }
    if group.id.chars().count() > MAX_PROXY_GROUP_KEY_LEN {
        return Err(format!(
            "proxy group id exceeds {MAX_PROXY_GROUP_KEY_LEN} characters"
        ));
    }
    if group.name.trim().is_empty() {
        return Err("proxy group name cannot be empty".into());
    }
    if group.name.chars().count() > MAX_PROXY_GROUP_NAME_LEN {
        return Err(format!(
            "proxy group name exceeds {MAX_PROXY_GROUP_NAME_LEN} characters"
        ));
    }
    let is_new = previous.is_none();
    if is_new && state.proxy_groups.len() >= MAX_PROXY_GROUPS {
        return Err(format!(
            "proxy group count limit of {MAX_PROXY_GROUPS} reached"
        ));
    }
    if group.members.len() > MAX_PROXY_GROUP_MEMBERS {
        return Err(format!(
            "proxy group members limit of {MAX_PROXY_GROUP_MEMBERS} exceeded"
        ));
    }
    if let Some(filter) = group.membership.filter() {
        validate_membership_filter(filter)?;
    }
    match &group.origin {
        ProxyGroupOrigin::User => {}
        ProxyGroupOrigin::Subscription { sub_id, .. } => {
            if !state.subscriptions.iter().any(|s| s.id == *sub_id) {
                return Err(format!("subscription not found: {sub_id}"));
            }
            let dynamic_other = match &group.membership {
                ProxyGroupMembership::Explicit => false,
                ProxyGroupMembership::Folder { .. } => true,
                ProxyGroupMembership::Subscription {
                    sub_id: member_sub, ..
                } => member_sub != sub_id,
            };
            if dynamic_other {
                return Err(
                    "subscription-owned proxy group must use explicit or its own subscription membership"
                        .into(),
                );
            }
        }
    }
    match &group.membership {
        ProxyGroupMembership::Folder { folder_id, .. } => {
            if !state.groups.iter().any(|g| g.id == *folder_id) {
                return Err(format!("folder not found: {folder_id}"));
            }
        }
        ProxyGroupMembership::Subscription { sub_id, .. } => {
            if !state.subscriptions.iter().any(|s| s.id == *sub_id) {
                return Err(format!("subscription not found: {sub_id}"));
            }
        }
        ProxyGroupMembership::Explicit => {}
    }
    if group.mode == ProxyGroupMode::AutoLatency && group.selected_member_key.is_some() {
        return Err("auto-latency proxy group cannot have a selected member".into());
    }
    validated_probe_options(group)?;
    let by_id = crate::chain::index_profiles(state.profiles.iter());
    let mut seen_keys: HashSet<&str> = HashSet::new();
    for member in &group.members {
        validate_member_key(&member.key)?;
        if !seen_keys.insert(member.key.as_str()) {
            return Err(format!("duplicate member key: {}", member.key));
        }
        if let Some(profile_id) = &member.profile_id {
            let Some(profile) = state.profiles.iter().find(|p| p.meta().id == *profile_id) else {
                // A member carried over unchanged from the stored group may
                // legitimately not resolve — a backup restored onto a fresh
                // install keeps its subscription members until the first
                // fetch re-creates them. Fixup re-resolves it to an
                // unavailable entry (profileId=None, identity snapshot and
                // selection kept) instead of blocking unrelated edits like a
                // rename. A member this edit newly points at a missing
                // profile still fails.
                let unchanged = previous.is_some_and(|p| {
                    p.members.iter().any(|pm| {
                        pm.key == member.key
                            && pm.identity == member.identity
                            // The stored form may already be the resolved
                            // unresolved entry (profileId=None after a read
                            // fixup): the same missing member, unchanged.
                            && (pm.profile_id == member.profile_id || pm.profile_id.is_none())
                    })
                });
                if !unchanged {
                    return Err(format!("member profile not found: {profile_id}"));
                }
                continue;
            };
            // A stored id that still resolves is authoritative even if the
            // identity snapshot drifted (resolution refreshes it); there is no
            // identity-mismatch rejection here.
            if let Some(reason) =
                member_incompatibility_reason_indexed(profile, &by_id, group.engine)
            {
                // An incompatible member the previous version of this group
                // already carried unchanged (fixup deliberately retains it)
                // must not block unrelated edits like a rename: report it via
                // proxy_group_target_errors instead. Newly added members, and
                // members made incompatible by an engine change, still fail.
                let unchanged = previous.is_some_and(|p| {
                    p.engine == group.engine
                        && p.members.iter().any(|pm| {
                            pm.key == member.key
                                && pm.profile_id == member.profile_id
                                && pm.identity == member.identity
                        })
                });
                if !unchanged {
                    return Err(reason);
                }
            }
        }
    }
    if let (ProxyGroupMode::Manual, Some(key)) = (group.mode, &group.selected_member_key) {
        validate_member_key(key)?;
        let listed = group.members.iter().any(|m| m.key == *key);
        let was_selected =
            previous.and_then(|p| p.selected_member_key.as_deref()) == Some(key.as_str());
        if !listed && !was_selected {
            return Err(format!("selected member not found: {key}"));
        }
    }
    Ok(())
}

/// Validate a typed target against a state: the referenced profile or group
/// must exist. Cross-engine group references are checked by
/// [`validate_proxy_group_targets`], which knows the referencing context.
pub fn validate_active_target(state: &AppState, target: &ActiveTarget) -> Result<(), String> {
    match target {
        ActiveTarget::Profile { id } => {
            if state.profiles.iter().any(|p| p.meta().id == *id) {
                Ok(())
            } else {
                Err(format!("active profile not found: {id}"))
            }
        }
        ActiveTarget::ProxyGroup { id } => {
            if state.proxy_groups.iter().any(|g| g.id == *id) {
                Ok(())
            } else {
                Err(format!("active proxy group not found: {id}"))
            }
        }
    }
}

pub fn validate_route_target(state: &AppState, target: &RouteTarget) -> Result<(), String> {
    match target {
        RouteTarget::Profile { id } => {
            if state.profiles.iter().any(|p| p.meta().id == *id) {
                Ok(())
            } else {
                Err(format!("route target profile not found: {id}"))
            }
        }
        RouteTarget::ProxyGroup { id } => {
            if state.proxy_groups.iter().any(|g| g.id == *id) {
                Ok(())
            } else {
                Err(format!("route target proxy group not found: {id}"))
            }
        }
        RouteTarget::Active | RouteTarget::Direct | RouteTarget::Block => Ok(()),
    }
}

/// Every unresolved or invalid proxy-group reference in a state, as explicit
/// errors: dangling active/route targets, groups whose members are
/// unavailable or unbuildable, and Auto groups carrying a selection. Pure;
/// used by readiness-facing checks.
pub fn proxy_group_target_errors(state: &AppState) -> Vec<String> {
    let by_id = crate::chain::index_profiles(state.profiles.iter());
    let mut errors = Vec::new();
    if let Some(target) = &state.active_target
        && let Err(e) = validate_active_target(state, target)
    {
        errors.push(e);
    }
    if state.proxy_groups.len() > MAX_PROXY_GROUPS {
        errors.push(format!(
            "proxy group count {} exceeds the limit of {MAX_PROXY_GROUPS}",
            state.proxy_groups.len()
        ));
    }
    for group in &state.proxy_groups {
        if group.members.len() > MAX_PROXY_GROUP_MEMBERS {
            errors.push(format!(
                "proxy group \"{}\" has {} members, over the limit of {MAX_PROXY_GROUP_MEMBERS}",
                group.id,
                group.members.len()
            ));
        }
        // The origin is validated separately from the membership source: an
        // Explicit (or empty) group with a subscription origin still names a
        // subscription that must exist.
        if let ProxyGroupOrigin::Subscription { sub_id, .. } = &group.origin
            && !state.subscriptions.iter().any(|s| s.id == *sub_id)
        {
            errors.push(format!(
                "proxy group \"{}\" origin subscription not found: {sub_id}",
                group.id
            ));
        }
        match &group.membership {
            ProxyGroupMembership::Folder { folder_id, .. } => {
                if !state.groups.iter().any(|g| g.id == *folder_id) {
                    errors.push(format!(
                        "proxy group \"{}\" membership folder not found: {folder_id}",
                        group.id
                    ));
                }
            }
            ProxyGroupMembership::Subscription { sub_id, .. } => {
                if !state.subscriptions.iter().any(|s| s.id == *sub_id) {
                    errors.push(format!(
                        "proxy group \"{}\" membership subscription not found: {sub_id}",
                        group.id
                    ));
                }
            }
            ProxyGroupMembership::Explicit => {}
        }
        if let Some(filter) = group.membership.filter()
            && let Err(e) = validate_membership_filter(filter)
        {
            errors.push(format!("proxy group \"{}\": {e}", group.id));
        }
        if group.mode == ProxyGroupMode::AutoLatency && group.selected_member_key.is_some() {
            errors.push(format!(
                "auto-latency proxy group \"{}\" has a selected member",
                group.id
            ));
        }
        if let Err(e) = validated_probe_options(group) {
            errors.push(format!("proxy group \"{}\": {e}", group.id));
        }
        for member in &group.members {
            match resolve_member_profile_scoped(state, member, &group.origin) {
                None => errors.push(format!(
                    "proxy group \"{}\" member \"{}\" is unavailable",
                    group.id, member.key
                )),
                Some(profile) => {
                    if let Some(reason) =
                        member_incompatibility_reason_indexed(profile, &by_id, group.engine)
                    {
                        errors.push(format!("proxy group \"{}\": {reason}", group.id));
                    }
                }
            }
        }
        if let (ProxyGroupMode::Manual, Some(key)) =
            (group.mode, group.selected_member_key.as_deref())
        {
            // Two compatible members sharing the selected key (possible via a
            // hand-edited/restored state, which bypasses duplicate-key
            // validation) make the selection ambiguous: resolution would
            // silently keep whichever comes first.
            let compatible = group
                .members
                .iter()
                .filter(|m| m.key == key)
                .filter(|m| {
                    resolve_member_profile_scoped(state, m, &group.origin).is_some_and(|p| {
                        member_incompatibility_reason_indexed(p, &by_id, group.engine).is_none()
                    })
                })
                .count();
            if compatible > 1 {
                errors.push(format!(
                    "proxy group \"{}\" selected member \"{key}\" is ambiguous",
                    group.id
                ));
            } else if group.member_by_key(key).is_none() {
                errors.push(format!(
                    "proxy group \"{}\" selected member \"{key}\" is not listed",
                    group.id
                ));
            }
        }
    }
    let profile_ids: HashSet<String> = state.profiles.iter().map(|p| p.meta().id.clone()).collect();
    for rule in state
        .rule_blocks
        .iter()
        .flat_map(|b| b.rules.iter())
        .chain(state.routing_rules.iter())
    {
        // Disabled rules never reach a builder (they are skipped there too),
        // so they must not fail readiness either.
        if !rule.enabled {
            continue;
        }
        if let RouteTarget::ProxyGroup { id } =
            resolve_route_target(rule.target.as_ref(), &rule.outbound_tag, &profile_ids)
            && !state.proxy_groups.iter().any(|g| g.id == *id)
        {
            errors.push(format!(
                "routing rule \"{}\" targets a missing proxy group: {id}",
                rule.id
            ));
        }
    }
    for route in &state.routes {
        if let RouteTarget::ProxyGroup { id } = resolve_route_target(
            route.final_target.as_ref(),
            &route.final_outbound,
            &profile_ids,
        ) && !state.proxy_groups.iter().any(|g| g.id == *id)
        {
            errors.push(format!(
                "route \"{}\" targets a missing proxy group: {id}",
                route.id
            ));
        }
    }
    errors
}

/// Fail closed when a rule set targets a proxy group. Config compilation for
/// groups is a later stage; until then a group target is an explicit build
/// error, never a silent direct/block/proxy fallback.
pub fn ensure_no_group_targets(rules: &[crate::state::RoutingRule]) -> Result<(), String> {
    // Only enabled rules reach a builder; a disabled group rule is inert.
    if let Some(rule) = rules
        .iter()
        .find(|r| r.enabled && r.route_target().is_group())
    {
        let target = rule.route_target();
        return Err(format!(
            "routing rule \"{}\" targets proxy group \"{}\", which can't be built yet",
            rule.id,
            target.group_id().unwrap_or_default()
        ));
    }
    Ok(())
}

/// Repoint member profile ids after profiles were replaced by kept ids
/// (`replaced`: dropped id -> kept id). Identity follows the survivor.
pub fn repoint_members_after_dedup(
    groups: &mut [ProxyGroup],
    profiles: &[Profile],
    replaced: &HashMap<String, String>,
) {
    if replaced.is_empty() {
        return;
    }
    for group in groups.iter_mut() {
        for member in &mut group.members {
            if let Some(old) = member.profile_id.as_deref()
                && let Some(kept) = replaced.get(old)
            {
                member.profile_id = Some(kept.clone());
                if let Some(p) = profiles.iter().find(|p| p.meta().id == *kept) {
                    member.identity = ProfileIdentity::from_profile(p);
                }
            }
        }
    }
}

/// Reconcile the typed targets with their legacy string projections.
///
/// The typed fields ([`AppState::active_target`], rule `target`, route
/// `final_target`) are authoritative for Rust domain logic; the legacy
/// strings (`active_id`, `outbound_tag`, `final_outbound`) are kept in sync
/// for readers that still consume them. The reconciliation is deterministic:
/// a typed setter always writes both sides, so a mismatch can only come from
/// a legacy writer (the frontend payloads, the subscription pipeline, dedup
/// repointing), and the legacy side wins that mismatch. A proxy-group active
/// target has no profile id, so its legacy projection is `None`.
/// The typed target a legacy tag derives to when `profile_ids` are the stored
/// profile ids: a tag that names a stored profile keeps that meaning even
/// when it collides with the reserved `group:<id>` encoding or the special
/// `active`, matching the v5 builders (which looked the tag up as a profile
/// first).
pub(crate) fn derived_target(profile_ids: &HashSet<String>, legacy: &str) -> RouteTarget {
    resolve_legacy_target(profile_ids, legacy)
}

/// The one typed-vs-legacy precedence every destination consumer shares
/// (state sync, mutation fixups, the compiled routing plan, export/sub
/// helpers): a non-empty legacy projection that disagrees with the typed
/// target is the later edit and wins, decoded with stored-profile precedence
/// over the reserved encodings; an empty projection leaves the typed target
/// authoritative; with no typed target the legacy string derives the same way.
pub fn resolve_route_target(
    typed: Option<&RouteTarget>,
    legacy: &str,
    profile_ids: &HashSet<String>,
) -> RouteTarget {
    // An exact raw projection match preserves the typed target untouched
    // (matching sync_typed_targets): trimming first could retarget a
    // whitespace-carrying id to a different stored profile.
    if let Some(target) = typed
        && target.legacy_tag() == legacy
    {
        return target.clone();
    }
    let legacy = legacy.trim();
    match typed {
        Some(target) if target.legacy_tag() != legacy && !legacy.is_empty() => {
            resolve_legacy_target(profile_ids, legacy)
        }
        Some(target) => target.clone(),
        None => resolve_legacy_target(profile_ids, legacy),
    }
}

/// Legacy decoding with stored-profile precedence: a tag naming a stored
/// profile keeps that meaning even when it collides with the reserved
/// `group:<id>` encoding or the special `active`.
pub fn resolve_legacy_target(profile_ids: &HashSet<String>, legacy: &str) -> RouteTarget {
    let tag = legacy.trim();
    if profile_ids.contains(tag)
        && (tag == "active" || tag.strip_prefix(PROXY_GROUP_TAG_PREFIX).is_some())
    {
        return RouteTarget::Profile { id: tag.into() };
    }
    RouteTarget::from_legacy_tag(tag)
}

pub fn sync_typed_targets(state: &mut AppState) {
    match &state.active_target {
        Some(ActiveTarget::ProxyGroup { .. }) => state.active_id = None,
        Some(ActiveTarget::Profile { id }) => match &state.active_id {
            // An empty legacy projection does not overwrite a typed profile:
            // the same rule the rule/route targets follow below.
            None => state.active_id = Some(id.clone()),
            Some(active_id) if active_id != id => {
                state.active_target = Some(ActiveTarget::profile(active_id.clone()));
            }
            _ => {}
        },
        None => {
            state.active_target = state.active_id.clone().map(ActiveTarget::profile);
        }
    }
    // Materialize the typed field only where a typed target is already
    // stored or the target is a proxy group: a legacy profile/special target
    // stays represented by its string until a typed mutation writes it, so
    // configurations without groups keep their previous persisted shape.
    let profile_ids: HashSet<String> = state.profiles.iter().map(|p| p.meta().id.clone()).collect();
    for rule in state
        .rule_blocks
        .iter_mut()
        .flat_map(|b| b.rules.iter_mut())
        .chain(state.routing_rules.iter_mut())
    {
        let raw = rule.outbound_tag.clone();
        let legacy = raw.trim().to_string();
        let derived = derived_target(&profile_ids, &legacy);
        match &rule.target {
            // An exact raw projection match is preserved as-is: trimming it
            // could silently retarget a group id that legitimately carries
            // surrounding whitespace.
            Some(target) if target.legacy_tag() == raw => {}
            Some(target) if target.legacy_tag() != legacy && !legacy.is_empty() => {
                rule.target = Some(derived);
            }
            // Also materialize when profile precedence changed the reading
            // versus context-free decoding, so the accepted interpretation
            // is the one that persists.
            None if derived.is_group() || derived != RouteTarget::from_legacy_tag(&legacy) => {
                rule.target = Some(derived);
            }
            _ => {}
        }
        if let Some(target) = &rule.target {
            rule.outbound_tag = target.legacy_tag();
        }
    }
    for route in &mut state.routes {
        let raw = route.final_outbound.clone();
        let legacy = raw.trim().to_string();
        let derived = derived_target(&profile_ids, &legacy);
        match &route.final_target {
            Some(target) if target.legacy_tag() == raw => {}
            Some(target) if target.legacy_tag() != legacy && !legacy.is_empty() => {
                route.final_target = Some(derived);
            }
            None if derived.is_group() || derived != RouteTarget::from_legacy_tag(&legacy) => {
                route.final_target = Some(derived);
            }
            _ => {}
        }
        if let Some(target) = &route.final_target {
            route.final_outbound = target.legacy_tag();
        }
    }
}

/// Write/read fixups for proxy groups, in dependency order:
/// typed-target sync happens in the caller, then here dynamic membership is
/// re-resolved, explicit members re-resolve by identity, Auto selections are
/// dropped, and a subscription origin whose subscription is gone becomes a
/// user group so a partial restore stays repairable.
pub fn fixup_proxy_groups(state: &mut AppState) {
    // A missing folder/subscription source makes a dynamic group unresolvable
    // rather than empty-by-silence: keep its stored members as the visible
    // unresolved entries and let validation report the missing source.
    let mut resolved: Vec<ProxyGroup> = Vec::with_capacity(state.proxy_groups.len());
    for group in &state.proxy_groups {
        let mut group = group.clone();
        if group.mode == ProxyGroupMode::AutoLatency {
            group.selected_member_key = None;
        }
        if let ProxyGroupOrigin::Subscription { sub_id, .. } = &group.origin
            && !state.subscriptions.iter().any(|s| s.id == *sub_id)
        {
            group.origin = ProxyGroupOrigin::User;
        }
        {
            match resolve_proxy_group_members_inner(state, &group, false) {
                Ok(outcome) => {
                    // A subscription source with no profiles in state yet (a
                    // fresh restore before its first refresh) must not wipe
                    // the saved members: their keys/identities stay as
                    // unresolved restore data until the resolver can match
                    // them (a Manual selection naming a suffixed twin key
                    // would otherwise dangle once the profile returns alone).
                    // Only genuinely unresolved members (their profiles are not
                    // in state at all) are preserved: a live profile that left
                    // the subscription is dropped by this resolution, and
                    // preserving it would keep stale membership alive across
                    // repeated fixups.
                    let all_unresolved = group.members.iter().all(|m| {
                        m.profile_id
                            .as_ref()
                            .is_none_or(|id| !state.profiles.iter().any(|p| p.meta().id == *id))
                    });
                    let preserve_unfetched = matches!(
                        &group.membership,
                        ProxyGroupMembership::Subscription { sub_id, .. }
                        if !group.members.is_empty()
                            && outcome.members.is_empty()
                            && all_unresolved
                            && !state.profiles.iter().any(|p| p.meta().sub_id.as_deref() == Some(sub_id.as_str()))
                    );
                    if !preserve_unfetched {
                        group.members = outcome.members;
                    }
                }
                Err(_) => {
                    // Explicit members still re-resolve by identity even when a
                    // dynamic source is missing; stored members stay otherwise.
                    if matches!(group.membership, ProxyGroupMembership::Explicit) {
                        group.members = resolve_explicit(state, &group, false).members;
                    }
                }
            }
        }
        resolved.push(group);
    }
    state.proxy_groups = resolved;
    // No silent truncation here: group/member limits are enforced at the
    // mutation boundary (validation rejects over-limit writes and imports),
    // while a hand-edited over-limit state stays intact and is reported by
    // `proxy_group_target_errors` instead of losing entities.
}

/// Short deterministic hash of length-prefixed parts, the same recipe
/// [`ProfileIdentity::deterministic_key`] uses, for provider-derived ids.
fn deterministic_hash16(parts: &[&str]) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update((part.len() as u64).to_le_bytes());
        hasher.update(part.as_bytes());
    }
    format!("{:x}", hasher.finalize())[..16].to_string()
}

/// The stable id of the proxy group a subscription's provider tag maps to.
/// Deriving it from the subscription id and the tag keeps the group's
/// identity across refreshes that re-create profile ids around it.
pub fn provider_group_id(sub_id: &str, source_tag: &str) -> String {
    format!("pg-sub-{}", deterministic_hash16(&[sub_id, source_tag]))
}

/// The stable member key a provider member tag maps to inside its group.
fn provider_member_key(source_tag: &str) -> String {
    format!("src-{}", deterministic_hash16(&[source_tag]))
}

/// The member key a clone-as-editable copy gets for `member_key`: derived
/// from the clone's group id and the source key, so the copy's keys are new
/// (a later provider refresh can never claim them) yet reproducible.
pub fn cloned_member_key(group_id: &str, member_key: &str) -> String {
    format!("clone-{}", deterministic_hash16(&[group_id, member_key]))
}

/// Identity of a member entry that never became a profile (a nested group, a
/// service outbound, an unknown tag). It names the entry by its tag and
/// matches no real profile's endpoint, so it stays visibly unavailable.
pub fn unavailable_entry_identity(source_tag: &str) -> ProfileIdentity {
    ProfileIdentity {
        protocol: Protocol::Custom,
        address: String::new(),
        port: None,
        remarks: source_tag.to_string(),
    }
}

/// Reconcile `state`'s subscription-owned proxy groups for `sub_id` against
/// the groups one fetch imported.
///
/// Only groups whose origin is this subscription are touched; user-owned
/// groups and other subscriptions' groups keep their stored form. A group
/// the fetch still offers is rebuilt from the import: member keys a previous
/// version assigned survive (matched by source tag, then by resolved
/// profile, then by identity snapshot), so a Manual selection keeps naming
/// the same member while that member is still offered — including when the
/// provider merely re-created the profile under a fresh id. Previous
/// members the provider no longer offers stay as unavailable entries at the
/// end, never silently deleted; a group the provider dropped entirely is
/// removed instead, leaving references to it as explicit unresolved targets
/// rather than a group that silently keeps working. New groups are appended
/// in import order; a replaced group keeps its position and id.
pub fn reconcile_subscription_proxy_groups(
    state: &mut AppState,
    sub_id: &str,
    imported: &[crate::singbox_import::ImportedProxyGroup],
) -> u32 {
    // Groups this fetch still offers, by source tag (first offer wins).
    let mut offered: HashMap<&str, &crate::singbox_import::ImportedProxyGroup> = HashMap::new();
    for group in imported {
        offered.entry(group.source_tag.as_str()).or_insert(group);
    }
    // Provider groups refused by the state's group limit: counted (not
    // detailed — the aggregate warning carries counts only) so the caller
    // can fold them into the existing skipped-outbounds warning.
    let mut dropped_groups: u32 = 0;
    let mut rebuilt: Vec<ProxyGroup> = Vec::with_capacity(state.proxy_groups.len());
    for previous in &state.proxy_groups {
        let ProxyGroupOrigin::Subscription {
            sub_id: owner,
            source_tag: previous_tag,
        } = &previous.origin
        else {
            rebuilt.push(previous.clone());
            continue;
        };
        if owner != sub_id {
            rebuilt.push(previous.clone());
            continue;
        }
        let tag = previous_tag.clone().unwrap_or_default();
        if let Some(imported_group) = offered.get(tag.as_str()) {
            rebuilt.push(reconcile_provider_group(
                state,
                previous,
                imported_group,
                sub_id,
            ));
        }
        // A group the provider no longer offers is dropped: it is
        // provider-owned, so its existence is the provider's to decide.
        // References to it stay as explicit unresolved targets (readiness
        // reports them) instead of silently falling back, and the
        // deterministic id makes a later re-offer rebuild the same group.
    }
    // Groups new to this subscription, in import order, until the group
    // limit — a group past the limit is dropped whole rather than evicting
    // an existing one.
    for group in imported {
        if offered.get(group.source_tag.as_str()) != Some(&group) {
            continue;
        }
        if rebuilt.iter().any(|g| {
            matches!(&g.origin, ProxyGroupOrigin::Subscription { sub_id: owner, source_tag: Some(tag) } if owner == sub_id && tag == &group.source_tag)
        }) {
            continue;
        }
        if rebuilt.len() >= MAX_PROXY_GROUPS {
            dropped_groups += 1;
            continue;
        }
        rebuilt.push(reconcile_provider_group(
            state,
            &empty_provider_group(sub_id, group, &rebuilt),
            group,
            sub_id,
        ));
    }
    state.proxy_groups = rebuilt;
    dropped_groups
}

/// A placeholder previous group for an import with no stored counterpart:
/// its id is the deterministic provider id, already disambiguated against
/// the groups that exist, and it carries no members or selection.
fn empty_provider_group(
    sub_id: &str,
    imported: &crate::singbox_import::ImportedProxyGroup,
    existing: &[ProxyGroup],
) -> ProxyGroup {
    let mut id = provider_group_id(sub_id, &imported.source_tag);
    let mut n = 2u32;
    while existing.iter().any(|g| g.id == id) {
        id = format!("{}-{n}", provider_group_id(sub_id, &imported.source_tag));
        n += 1;
    }
    ProxyGroup {
        id,
        name: imported.name.clone(),
        engine: CoreEngine::SingBox,
        origin: ProxyGroupOrigin::Subscription {
            sub_id: sub_id.to_string(),
            source_tag: Some(imported.source_tag.clone()),
        },
        mode: imported.mode,
        membership: ProxyGroupMembership::Explicit,
        members: Vec::new(),
        selected_member_key: None,
        probe_url: None,
        probe_interval_secs: None,
    }
}

/// Resolve one imported member entry to a profile this subscription's
/// apply installed (by the entry's fetched profile id, then by its identity
/// snapshot). `None` leaves the member visibly unavailable.
fn resolve_entry_profile<'a>(
    state: &'a AppState,
    sub_id: &str,
    entry: &crate::singbox_import::ImportedGroupMember,
) -> Option<&'a Profile> {
    entry
        .profile_id
        .as_deref()
        .and_then(|id| {
            state
                .profiles
                .iter()
                .find(|p| p.meta().id == id && installed_for_subscription(state, sub_id, p))
        })
        .or_else(|| {
            // Identity fallback is only for entries that never carried a
            // fetched profile id. An entry whose id was filtered/withheld
            // out of this apply must stay unavailable — falling back by
            // identity would bind it to a surviving twin with the same
            // endpoint and different credentials.
            if entry.profile_id.is_some() {
                return None;
            }
            entry.identity.as_ref().and_then(|identity| {
                state.profiles.iter().find(|p| {
                    installed_for_subscription(state, sub_id, p) && identity.matches_profile(p)
                })
            })
        })
}

/// Rebuild one provider group from its previous stored form and the import.
/// `previous` is either the stored group for this tag or the placeholder
/// from [`empty_provider_group`].
fn reconcile_provider_group(
    state: &AppState,
    previous: &ProxyGroup,
    imported: &crate::singbox_import::ImportedProxyGroup,
    sub_id: &str,
) -> ProxyGroup {
    // Offers are resolved once, against profiles this subscription's apply
    // installed: an arbitrary identity twin (a user copy, another
    // subscription's profile) never claims a member, so a filtered or
    // withheld member stays visibly unavailable. A dedup survivor of
    // another owner still resolves legitimately, but explicitly — the
    // member points at the installed fresh copy and the dedup pass
    // repoints that id to the survivor.
    let resolved: Vec<Option<&Profile>> = imported
        .members
        .iter()
        .map(|entry| resolve_entry_profile(state, sub_id, entry))
        .collect();
    // Key claims are assigned tier by tier, strongest first: source tag,
    // resolved profile id, identity snapshot, endpoint (a renamed member).
    // Within one tier the offers are processed in the provider's order and
    // only unclaimed previous members are considered, so a weak earlier
    // offer can never steal a key a stronger later match owns.
    let mut assigned: Vec<Option<usize>> = vec![None; imported.members.len()];
    let mut claimed = vec![false; previous.members.len()];
    let tier = |assigned: &mut Vec<Option<usize>>,
                claimed: &mut [bool],
                pred: &dyn Fn(usize, usize, &ProxyGroupMember) -> bool| {
        for (i, _entry) in imported.members.iter().enumerate() {
            if assigned[i].is_some() {
                continue;
            }
            if let Some(mi) = previous
                .members
                .iter()
                .enumerate()
                .find(|(mi, m)| !claimed[*mi] && pred(i, *mi, m))
                .map(|(mi, _)| mi)
            {
                claimed[mi] = true;
                assigned[i] = Some(mi);
            }
        }
    };
    // Tier 1: the provider's own stable member identity.
    tier(&mut assigned, &mut claimed, &|offer, _, m| {
        m.source_tag.as_deref() == Some(imported.members[offer].source_tag.as_str())
    });
    // Tier 2: the profile the entry resolved to (a recreated id).
    tier(&mut assigned, &mut claimed, &|offer, _, m| {
        resolved[offer].is_some_and(|p| m.profile_id.as_deref() == Some(p.meta().id.as_str()))
    });
    // Tier 3: exact identity snapshot match. Withdrawn rows are excluded:
    // a later offer with the same endpoint must not silently inherit a
    // withdrawn member's key and selection (only an exact-tag re-offer,
    // tier 1, may claim it back).
    tier(&mut assigned, &mut claimed, &|offer, _, m| {
        if m.withdrawn {
            return false;
        }
        let entry = &imported.members[offer];
        let identity = resolved[offer]
            .map(ProfileIdentity::from_profile)
            .or_else(|| entry.identity.clone());
        identity.is_some_and(|identity| m.identity == identity)
    });
    // Tier 4: endpoint alone (a renamed member: new tag and remarks, same endpoint).
    tier(&mut assigned, &mut claimed, &|offer, _, m| {
        if m.withdrawn {
            return false;
        }
        let entry = &imported.members[offer];
        let identity = resolved[offer]
            .map(ProfileIdentity::from_profile)
            .or_else(|| entry.identity.clone());
        identity.is_some_and(|identity| {
            m.identity.protocol == identity.protocol
                && m.identity.address == identity.address
                && m.identity.port == identity.port
        })
    });

    let mut used_keys: HashSet<String> = HashSet::new();
    let mut key_map: HashMap<String, String> = HashMap::new();
    let mut members: Vec<ProxyGroupMember> = Vec::with_capacity(imported.members.len());
    // A deterministic, finite key allocator: the candidate key, then
    // `-2`, `-3`, … suffixes. Every other key in the group is distinct, so
    // a candidate exhausts at most one suffix and the loop ends within the
    // member count — never a repeat of the same base candidate.
    fn allocate_key(candidate: &str, used: &mut HashSet<String>) -> String {
        if used.insert(candidate.to_string()) {
            return candidate.to_string();
        }
        for n in 2.. {
            let next = format!("{candidate}-{n}");
            if used.insert(next.clone()) {
                return next;
            }
        }
        unreachable!("suffixes above the member count are never all taken")
    }
    // Reserve every tier-assigned member's saved key before allocating
    // keys for unassigned offers, so a new offer processed earlier in the
    // list can never take a key a later exact match owns.
    let mut keys: Vec<String> = vec![String::new(); imported.members.len()];
    for (i, _entry) in imported.members.iter().enumerate() {
        if let Some(mi) = assigned[i] {
            let key = allocate_key(&previous.members[mi].key, &mut used_keys);
            key_map.insert(previous.members[mi].key.clone(), key.clone());
            keys[i] = key;
        }
    }
    for (i, entry) in imported.members.iter().enumerate() {
        if assigned[i].is_none() {
            keys[i] = allocate_key(&provider_member_key(&entry.source_tag), &mut used_keys);
        }
    }
    for (i, entry) in imported.members.iter().enumerate() {
        let resolved_profile = resolved[i];
        let identity = resolved_profile
            .map(ProfileIdentity::from_profile)
            .or_else(|| {
                if entry.profile_id.is_some() {
                    // Filtered/withheld out of this apply: keep the
                    // placeholder identity so later write fixups cannot
                    // bind this entry to a surviving identity twin.
                    Some(unavailable_entry_identity(&entry.source_tag))
                } else {
                    entry
                        .identity
                        .clone()
                        .or_else(|| Some(unavailable_entry_identity(&entry.source_tag)))
                }
            })
            .expect("an entry always yields an identity");
        let key = keys[i].clone();
        members.push(ProxyGroupMember {
            key,
            profile_id: resolved_profile.map(|p| p.meta().id.clone()),
            identity,
            source_tag: Some(entry.source_tag.clone()),
            withdrawn: false,
        });
    }
    // Members the provider stopped offering stay listed, unavailable, so a
    // selection naming one remains visible and recoverable. A withdrawn
    // member never re-resolves by identity: the provider may still ship
    // the same server outbound for other purposes, and the write fixups
    // must not resurrect the selection over a group the provider
    // dismantled. Re-offering the member claims its key by tag (tier 1),
    // so recovery is stable.
    for (mi, member) in previous.members.iter().enumerate() {
        if claimed[mi] {
            continue;
        }
        let mut member = member.clone();
        member.profile_id = None;
        member.withdrawn = true;
        let key = allocate_key(&member.key, &mut used_keys);
        key_map.insert(previous.members[mi].key.clone(), key.clone());
        member.key = key;
        members.push(member);
    }

    let name: String = {
        let source = if imported.name.trim().is_empty() {
            imported.source_tag.as_str()
        } else {
            imported.name.as_str()
        };
        source.chars().take(MAX_PROXY_GROUP_NAME_LEN).collect()
    };
    let mut group = ProxyGroup {
        id: previous.id.clone(),
        name,
        engine: CoreEngine::SingBox,
        origin: ProxyGroupOrigin::Subscription {
            sub_id: sub_id.to_string(),
            source_tag: Some(imported.source_tag.clone()),
        },
        mode: imported.mode,
        membership: ProxyGroupMembership::Explicit,
        members,
        selected_member_key: None,
        probe_url: imported.probe_url.clone(),
        probe_interval_secs: imported.probe_interval_secs,
    };
    if group.mode == ProxyGroupMode::AutoLatency {
        // Probe options that don't validate fall back to the shared
        // defaults instead of failing the whole subscription apply.
        let probe_ok = validated_probe_options(&group).is_ok();
        if !probe_ok {
            group.probe_url = None;
            group.probe_interval_secs = None;
        }
    } else {
        group.probe_url = None;
        group.probe_interval_secs = None;
    }
    if group.mode == ProxyGroupMode::Manual {
        group.selected_member_key = manual_selection(&group, previous, &key_map, imported);
    }
    if group.members.len() > MAX_PROXY_GROUP_MEMBERS {
        // Keep the selected member inside the deterministic limit; the
        // entries past it are the tail of the provider's list.
        let selected = group
            .selected_member_key
            .as_deref()
            .and_then(|key| group.members.iter().find(|m| m.key == key).cloned());
        group.members.truncate(MAX_PROXY_GROUP_MEMBERS);
        if let Some(member) = selected
            && !group.members.iter().any(|m| m.key == member.key)
        {
            if group.members.len() >= MAX_PROXY_GROUP_MEMBERS {
                group.members.pop();
            }
            group.members.push(member);
        }
    }
    group
}

/// The Manual selection for a reconciled provider group: the previous
/// selection while its member is still offered, else the provider's
/// selector default, else the first resolved member (the core's own
/// first-member fallback, made explicit so desired state is visible).
fn manual_selection(
    group: &ProxyGroup,
    previous: &ProxyGroup,
    key_map: &HashMap<String, String>,
    imported: &crate::singbox_import::ImportedProxyGroup,
) -> Option<String> {
    if let Some(previous_key) = previous.selected_member_key.as_deref()
        && let Some(mapped) = key_map.get(previous_key)
        && group
            .members
            .iter()
            .any(|m| &m.key == mapped && !m.withdrawn)
    {
        return Some(mapped.clone());
    }
    if let Some(default) = imported.default_source_tag.as_deref()
        && let Some(member) = group
            .members
            .iter()
            .find(|m| m.source_tag.as_deref() == Some(default) && !m.withdrawn)
    {
        return Some(member.key.clone());
    }
    group
        .members
        .iter()
        .find(|m| m.profile_id.is_some() && !m.withdrawn)
        .or_else(|| group.members.iter().find(|m| !m.withdrawn))
        .map(|m| m.key.clone())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::share::parse_share_link;
    use crate::state::default_app_state;

    fn profile(id: &str, uri: &str) -> Profile {
        let mut p = parse_share_link(uri, None).unwrap();
        p.meta_mut().id = id.into();
        p
    }

    fn explicit_group(members: Vec<ProxyGroupMember>) -> ProxyGroup {
        ProxyGroup {
            id: "pg1".into(),
            name: "Group".into(),
            engine: CoreEngine::Xray,
            origin: ProxyGroupOrigin::User,
            mode: ProxyGroupMode::Manual,
            membership: ProxyGroupMembership::Explicit,
            members,
            selected_member_key: None,
            probe_url: None,
            probe_interval_secs: None,
        }
    }

    fn member(key: &str, p: &Profile) -> ProxyGroupMember {
        ProxyGroupMember {
            key: key.into(),
            profile_id: Some(p.meta().id.clone()),
            identity: ProfileIdentity::from_profile(p),
            source_tag: None,
            withdrawn: false,
        }
    }

    #[test]
    fn legacy_tag_round_trips_every_variant() {
        for target in [
            RouteTarget::Active,
            RouteTarget::Direct,
            RouteTarget::Block,
            RouteTarget::profile("p1"),
            RouteTarget::proxy_group("pg1"),
        ] {
            assert_eq!(
                RouteTarget::from_legacy_tag(&target.legacy_tag()),
                target,
                "{target:?}"
            );
        }
        assert_eq!(RouteTarget::from_legacy_tag(""), RouteTarget::Active);
        assert_eq!(RouteTarget::from_legacy_tag("active"), RouteTarget::Active);
        assert_eq!(
            RouteTarget::from_legacy_tag(" some-profile "),
            RouteTarget::profile("some-profile")
        );
    }

    #[test]
    fn explicit_member_resolving_by_identity_survives_id_recreation() {
        let mut state = default_app_state();
        let a = profile("a", "vless://u@a.example:443?type=tcp#A");
        state.profiles = vec![a.clone()];
        let mut group = explicit_group(vec![member("k1", &a)]);
        group.selected_member_key = Some("k1".into());
        state.proxy_groups = vec![group];
        // The profile is re-created under a new id (subscription refresh).
        let mut recreated = a.clone();
        recreated.meta_mut().id = "a-new".into();
        state.profiles = vec![recreated];
        fixup_proxy_groups(&mut state);
        let group = &state.proxy_groups[0];
        assert_eq!(group.members[0].profile_id.as_deref(), Some("a-new"));
        assert_eq!(group.selected_member_key.as_deref(), Some("k1"));
        assert!(
            group
                .member_by_key("k1")
                .unwrap()
                .is_available(&state.profiles)
        );
    }

    #[test]
    fn removed_member_stays_listed_as_unavailable() {
        let mut state = default_app_state();
        let a = profile("a", "vless://u@a.example:443?type=tcp#A");
        state.proxy_groups = vec![explicit_group(vec![member("k1", &a)])];
        fixup_proxy_groups(&mut state);
        let group = &state.proxy_groups[0];
        assert_eq!(group.members.len(), 1);
        assert_eq!(group.members[0].profile_id, None);
        assert!(
            proxy_group_target_errors(&state)
                .iter()
                .any(|e| e.contains("unavailable"))
        );
    }

    #[test]
    fn dynamic_folder_membership_respects_filter_and_limit() {
        let mut state = default_app_state();
        state.profiles = (0..70)
            .map(|i| {
                let mut p = profile(
                    &format!("p{i}"),
                    &format!("vless://u@a{i}.example:443?type=tcp#Node {i}"),
                );
                p.meta_mut().remarks = format!("Node {i}");
                p
            })
            .collect();
        state.profiles[0].meta_mut().remarks = "special one".into();
        let group = ProxyGroup {
            membership: ProxyGroupMembership::Folder {
                folder_id: "g-main".into(),
                filter: Some("(?i)Node".into()),
            },
            ..explicit_group(vec![])
        };
        let outcome = resolve_proxy_group_members(&state, &group).unwrap();
        assert_eq!(outcome.members.len(), MAX_PROXY_GROUP_MEMBERS);
        assert!(outcome.truncated);
        assert!(outcome.members.iter().all(|m| m.profile_id.is_some()));
    }

    #[test]
    fn auto_group_selection_is_stripped_by_fixup() {
        let mut state = default_app_state();
        let mut group = explicit_group(vec![]);
        group.mode = ProxyGroupMode::AutoLatency;
        group.selected_member_key = Some("k1".into());
        state.proxy_groups = vec![group];
        fixup_proxy_groups(&mut state);
        assert_eq!(state.proxy_groups[0].selected_member_key, None);
    }

    #[test]
    fn unavailable_lists_every_profile_unbuildable_on_the_group_engine() {
        // The projection a member picker filters by: every profile the
        // group's engine cannot build as a member, nominated or not.
        let mut state = default_app_state();
        let custom: Profile = serde_json::from_value(serde_json::json!({
            "protocol": "custom",
            "meta": { "id": "c1", "remarks": "C", "groupId": "g-main" },
            "raw": "{}",
            "origin": "user",
        }))
        .unwrap();
        let a = profile("a", "vless://u@a.example:443?type=tcp#A");
        let h = profile("h", "hysteria2://pw@h.example:443?hysteria2port=443#H");
        state.profiles = vec![a, custom, h];

        let xray = resolve_proxy_group_members(&state, &explicit_group(vec![])).unwrap();
        let unavailable: Vec<&str> = xray
            .unavailable
            .iter()
            .map(|e| e.profile_id.as_str())
            .collect();
        assert_eq!(unavailable, ["c1", "h"], "{:?}", xray.unavailable);
        assert!(
            xray.unavailable
                .iter()
                .any(|e| e.profile_id == "h" && e.reason.contains("runs only on")),
            "{:?}",
            xray.unavailable
        );

        let mut singbox = explicit_group(vec![]);
        singbox.engine = CoreEngine::SingBox;
        let outcome = resolve_proxy_group_members(&state, &singbox).unwrap();
        let unavailable: Vec<&str> = outcome
            .unavailable
            .iter()
            .map(|e| e.profile_id.as_str())
            .collect();
        assert_eq!(unavailable, ["c1"], "{:?}", outcome.unavailable);
    }

    #[test]
    fn cross_engine_member_is_rejected() {
        // Hysteria2 is sing-box only; an xray group cannot contain it.
        let mut state = default_app_state();
        let h = profile("h", "hysteria2://pw@h.example:443?hysteria2port=443#H");
        state.profiles = vec![h.clone()];
        let group = explicit_group(vec![member("k1", &h)]);
        let err = validate_proxy_group(&state, &group, None).unwrap_err();
        assert!(err.contains("runs only on"), "{err}");
    }

    #[test]
    fn dedup_repoints_member_to_the_survivor_and_keeps_the_key() {
        let mut state = default_app_state();
        let a = profile("a", "trojan://pw@a.example:443#A");
        let dup = profile("a-dup", "trojan://pw@a.example:443#A");
        state.profiles = vec![a.clone(), dup];
        let mut group = explicit_group(vec![member("k1", &a)]);
        group.selected_member_key = Some("k1".into());
        state.proxy_groups = vec![group];
        crate::sub_apply::dedup_profiles_in_state(
            &mut state,
            None,
            crate::sub_apply::DedupScope::All,
        );
        crate::state::apply_write_fixups(&mut state);
        assert_eq!(state.profiles.len(), 1);
        let group = &state.proxy_groups[0];
        assert_eq!(group.members[0].key, "k1");
        assert_eq!(
            group.members[0].profile_id.as_deref(),
            Some(state.profiles[0].meta().id.as_str())
        );
        assert_eq!(group.selected_member_key.as_deref(), Some("k1"));
    }

    #[test]
    fn moving_a_profile_keeps_explicit_member_and_folder_resolution_follows() {
        let mut state = default_app_state();
        state.groups.push(crate::state::Group {
            id: "g2".into(),
            name: "Two".into(),
            sub_id: None,
        });
        let a = profile("a", "trojan://pw@a.example:443#A");
        state.profiles = vec![a.clone()];
        let folder_group = ProxyGroup {
            id: "pg-f".into(),
            membership: ProxyGroupMembership::Folder {
                folder_id: "g2".into(),
                filter: None,
            },
            ..explicit_group(vec![])
        };
        state.proxy_groups = vec![explicit_group(vec![member("k1", &a)]), folder_group];
        crate::state::apply_write_fixups(&mut state);
        assert!(state.proxy_groups[1].members.is_empty());

        // Move the profile into g2 through the mutation pipeline.
        state = crate::mutate::run_mutation_in_memory(
            &state,
            &crate::mutate::MutationIntent::MoveProfiles {
                ids: vec!["a".into()],
                group_id: "g2".into(),
            },
            false,
        )
        .unwrap();
        let explicit = &state.proxy_groups[0];
        assert_eq!(explicit.members[0].key, "k1");
        assert!(explicit.members[0].is_available(&state.profiles));
        assert_eq!(state.proxy_groups[1].members.len(), 1);
        assert_eq!(
            state.proxy_groups[1].members[0].profile_id.as_deref(),
            Some("a")
        );
    }

    #[test]
    fn group_active_target_is_an_explicit_readiness_error_not_no_active() {
        let mut state = default_app_state();
        state.proxy_groups = vec![explicit_group(vec![])];
        state.active_target = Some(ActiveTarget::proxy_group("pg1"));
        let report = crate::readiness::check_readiness_with(
            &state,
            None,
            crate::data_path_plan::HostTraits {
                proxy_modes: false,
                app_routing: crate::data_path_plan::AppRouting::PerProcess,
            },
            &[],
            "",
            |_, _| {},
            None,
        )
        .unwrap();
        assert!(!report.ok);
        assert!(report.issues.iter().any(|i| matches!(
            i,
            crate::contract::ReadinessIssue::ConfigError { message }
            if message.contains("pg1")
        )));
    }

    #[test]
    fn builder_rejects_a_rule_targeting_a_proxy_group() {
        let mut state = default_app_state();
        // The guard applies where structured rules are consumed (not Global).
        state.settings.routing_mode = crate::state::RoutingMode::Rules;
        let a = profile("a", "trojan://pw@a.example:443#A");
        state.profiles = vec![a.clone()];
        let mut rule = crate::state::RoutingRule {
            id: "r1".into(),
            remarks: "R".into(),
            enabled: true,
            outbound_tag: "group:pg1".into(),
            target: Some(RouteTarget::proxy_group("pg1")),
            domain: Some(vec!["x.example".into()]),
            ip: None,
            port: None,
            network: None,
            protocol: None,
            process: None,
            package_name: None,
            source_ip: None,
        };
        let err = crate::core_config::build_core_config(
            &a,
            &state.settings,
            std::slice::from_ref(&rule),
            &state.profiles,
            "",
            crate::data_path_plan::HostTraits {
                proxy_modes: false,
                app_routing: crate::data_path_plan::AppRouting::PerProcess,
            },
        )
        .unwrap_err();
        assert!(err.contains("targets a missing proxy group"), "{err}");
        rule.set_route_target(RouteTarget::Direct);
        assert!(ensure_no_group_targets(std::slice::from_ref(&rule)).is_ok());
    }

    #[test]
    fn explicit_member_with_singbox_only_via_stays_visible_and_errors() {
        // An Xray group member whose chain hop is sing-box-only cannot build
        // on Xray, but the authored member must not vanish in a fixup.
        let mut state = default_app_state();
        let hop = profile("hop", "hysteria2://pw@h.example:443?hysteria2port=443#H");
        let mut a = profile("a", "trojan://pw@a.example:443#A");
        a.meta_mut().via = Some("hop".into());
        state.profiles = vec![a.clone(), hop];
        let mut group = explicit_group(vec![member("k1", &a)]);
        group.selected_member_key = Some("k1".into());
        state.proxy_groups = vec![group];
        crate::state::apply_write_fixups(&mut state);
        let group = &state.proxy_groups[0];
        assert_eq!(group.members.len(), 1, "incompatible explicit member kept");
        assert_eq!(group.members[0].key, "k1");
        assert_eq!(group.members[0].profile_id.as_deref(), Some("a"));
        assert_eq!(group.selected_member_key.as_deref(), Some("k1"));
        assert!(
            proxy_group_target_errors(&state)
                .iter()
                .any(|e| e.contains("forced to SingBox") || e.contains("SingBox")),
            "{:?}",
            proxy_group_target_errors(&state)
        );
        // Read-side normalization must not drop it either.
        crate::normalize::normalize_app_state(&mut state);
        assert_eq!(state.proxy_groups[0].members.len(), 1);
    }

    #[test]
    fn chain_classification_ignores_user_controlled_remarks() {
        // A head whose remarks contain "loops back to" but whose hop is a
        // Custom profile must classify as CustomHop (with the hop's real
        // id), not ChainLoop — classification comes from the typed walk
        // error, never from parsing the diagnostic text.
        let mut head = profile("a", "vless://u@a.example:443?type=tcp#loops back to work");
        head.meta_mut().via = Some("c1".into());
        let custom: crate::profile::Profile = serde_json::from_value(serde_json::json!({
            "protocol": "custom",
            "meta": { "id": "c1", "remarks": "Office", "groupId": "g-main" }
        }))
        .unwrap();
        let state = {
            let mut st = default_app_state();
            st.profiles = vec![head.clone(), custom];
            st
        };
        let by_id = crate::chain::index_profiles(state.profiles.iter());
        let reason = member_incompatibility_indexed(&head, &by_id, CoreEngine::Xray)
            .expect("custom hop is incompatible");
        match reason {
            MemberIncompatibility::Unbuildable { cause, detail, .. } => {
                assert_eq!(
                    cause,
                    UnbuildableCause::CustomHop {
                        profile_id: "c1".to_string()
                    }
                );
                assert!(
                    detail.contains("loops back to work"),
                    "the English diagnostic still names the head: {detail}"
                );
            }
            other => panic!("expected Unbuildable, got {other:?}"),
        }
    }

    #[test]
    fn unresolved_imported_members_stay_visible_when_incompatible() {
        // profile_id=None members whose identity resolves to a custom or
        // cross-engine profile are kept as incompatible entries.
        let mut state = default_app_state();
        let custom: Profile = serde_json::from_value(serde_json::json!({
            "protocol": "custom",
            "meta": { "id": "c1", "remarks": "C", "groupId": "g-main" },
            "raw": "{}",
            "origin": "provider",
        }))
        .unwrap();
        let h = profile("h", "hysteria2://pw@h.example:443?hysteria2port=443#H");
        state.profiles = vec![custom.clone(), h.clone()];
        let unresolved = |key: &str, p: &Profile| ProxyGroupMember {
            key: key.into(),
            profile_id: None,
            identity: ProfileIdentity::from_profile(p),
            source_tag: Some(key.into()),
            withdrawn: false,
        };
        state.proxy_groups = vec![explicit_group(vec![
            unresolved("k-custom", &custom),
            unresolved("k-h", &h),
        ])];
        crate::state::apply_write_fixups(&mut state);
        let group = &state.proxy_groups[0];
        assert_eq!(group.members.len(), 2);
        let errors = proxy_group_target_errors(&state);
        assert!(errors.iter().any(|e| e.contains("custom")), "{errors:?}");
        assert!(
            errors.iter().any(|e| e.contains("runs only on")),
            "{errors:?}"
        );
    }

    #[test]
    fn rename_preserves_membership_via_authoritative_profile_id() {
        let mut state = default_app_state();
        let mut a = profile("a", "trojan://pw@a.example:443#A");
        state.profiles = vec![a.clone()];
        state.proxy_groups = vec![explicit_group(vec![member("k1", &a)])];
        a.meta_mut().remarks = "Renamed".into();
        state.profiles = vec![a];
        crate::state::apply_write_fixups(&mut state);
        let member = &state.proxy_groups[0].members[0];
        assert_eq!(member.profile_id.as_deref(), Some("a"));
        assert!(member.is_available(&state.profiles));
        assert_eq!(member.identity.remarks, "Renamed");
        assert!(proxy_group_target_errors(&state).is_empty());
    }

    #[test]
    fn empty_legacy_active_does_not_erase_typed_profile() {
        let mut state = default_app_state();
        state.profiles = vec![profile("p1", "trojan://pw@a.example:443#A")];
        state.active_target = Some(ActiveTarget::profile("p1"));
        state.active_id = None;
        sync_typed_targets(&mut state);
        assert_eq!(state.active_id.as_deref(), Some("p1"));
        assert_eq!(state.active_target, Some(ActiveTarget::profile("p1")));
        // A non-empty legacy value still wins, as with rules/routes.
        state.active_id = Some("p2".into());
        sync_typed_targets(&mut state);
        assert_eq!(state.active_target, Some(ActiveTarget::profile("p2")));
        // Migration-shaped state (typed present, legacy null) survives normalize.
        let mut migrated = default_app_state();
        migrated.profiles = vec![profile("p1", "trojan://pw@a.example:443#A")];
        migrated.active_target = Some(ActiveTarget::profile("p1"));
        crate::normalize::normalize_app_state(&mut migrated);
        assert_eq!(migrated.active_id.as_deref(), Some("p1"));
        assert_eq!(migrated.active_target, Some(ActiveTarget::profile("p1")));
    }

    #[test]
    fn target_errors_report_missing_sources_and_invalid_filters() {
        let mut state = default_app_state();
        let folder_group = ProxyGroup {
            id: "pg-f".into(),
            membership: ProxyGroupMembership::Folder {
                folder_id: "g-gone".into(),
                filter: None,
            },
            ..explicit_group(vec![])
        };
        let sub_group = ProxyGroup {
            id: "pg-s".into(),
            membership: ProxyGroupMembership::Subscription {
                sub_id: "s-gone".into(),
                filter: Some("[invalid".into()),
            },
            ..explicit_group(vec![])
        };
        state.proxy_groups = vec![folder_group, sub_group];
        let errors = proxy_group_target_errors(&state);
        assert!(
            errors
                .iter()
                .any(|e| e.contains("membership folder not found")),
            "{errors:?}"
        );
        assert!(
            errors
                .iter()
                .any(|e| e.contains("membership subscription not found")),
            "{errors:?}"
        );
        assert!(errors.iter().any(|e| e.contains("invalid")), "{errors:?}");
    }
}
