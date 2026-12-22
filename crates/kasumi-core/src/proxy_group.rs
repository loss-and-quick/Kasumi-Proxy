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
    /// Profiles in one or more organizational folders
    /// ([`Group`](crate::state::Group)), optionally filtered by a shared name
    /// regex over the profile search text.
    #[serde(rename_all = "camelCase")]
    Folder {
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        folder_ids: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        filter: Option<String>,
    },
    /// Profiles owned by one or more subscriptions, optionally filtered the
    /// same way.
    #[serde(rename_all = "camelCase")]
    Subscription {
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        sub_ids: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        filter: Option<String>,
    },
    /// A live union of several folders AND subscriptions under one shared
    /// filter. A profile reachable from several sources joins the member list
    /// once.
    ///
    /// Documents written before multi-source support carry the legacy
    /// single-source encoding (`kind: "folder"` with `folderId`, or
    /// `kind: "subscription"` with `subId`); the v6→v7 state migration
    /// rewrites the id into the list, so an old saved state or backup keeps
    /// its members and Manual selection.
    #[serde(rename_all = "camelCase")]
    Dynamic {
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        folder_ids: Vec<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        sub_ids: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        filter: Option<String>,
    },
}

impl ProxyGroupMembership {
    pub fn filter(&self) -> Option<&str> {
        match self {
            Self::Explicit => None,
            Self::Folder { filter, .. }
            | Self::Subscription { filter, .. }
            | Self::Dynamic { filter, .. } => filter.as_deref().filter(|f| !f.trim().is_empty()),
        }
    }

    pub fn is_dynamic(&self) -> bool {
        !matches!(self, Self::Explicit)
    }

    /// Stored folder sources, in order (`&[]` for an explicit or
    /// subscription-only membership).
    pub fn folder_ids(&self) -> &[String] {
        match self {
            Self::Folder { folder_ids, .. } | Self::Dynamic { folder_ids, .. } => folder_ids,
            Self::Subscription { .. } | Self::Explicit => &[],
        }
    }

    /// Stored subscription sources, in order.
    pub fn sub_ids(&self) -> &[String] {
        match self {
            Self::Subscription { sub_ids, .. } | Self::Dynamic { sub_ids, .. } => sub_ids,
            Self::Folder { .. } | Self::Explicit => &[],
        }
    }

    /// Distinct, non-empty folder ids in stored order.
    pub fn unique_folder_ids(&self) -> Vec<&str> {
        unique_source_ids(self.folder_ids())
    }

    /// Distinct, non-empty subscription ids in stored order.
    pub fn unique_sub_ids(&self) -> Vec<&str> {
        unique_source_ids(self.sub_ids())
    }
}

/// Distinct, non-empty source ids in stored order.
fn unique_source_ids(ids: &[String]) -> Vec<&str> {
    let mut seen = HashSet::new();
    ids.iter()
        .map(String::as_str)
        .filter(|id| !id.trim().is_empty() && seen.insert(*id))
        .collect()
}

/// The subscription sources that cannot be resolved yet because no profile of
/// theirs is in state (a restored backup before their first refresh): their
/// stored members are preserved instead of dropped. A source that fetched but
/// happens to offer nothing is indistinguishable from an unfetched one;
/// keeping its old snapshots is the safe direction.
pub(crate) fn pending_sub_ids<'a>(state: &'a AppState, group: &'a ProxyGroup) -> Vec<&'a str> {
    let membership = &group.membership;
    let folder_ids = membership.unique_folder_ids();
    let mut ids = membership.unique_sub_ids();
    // A folder can be owned by a subscription the group does not list
    // directly: its profiles arrive with that subscription, so an empty
    // folder is pending while the owner has none.
    for folder in &folder_ids {
        if let Some(owner) = state
            .groups
            .iter()
            .find(|g| g.id == *folder)
            .and_then(|g| g.sub_id.as_deref())
            && !ids.contains(&owner)
        {
            ids.push(owner);
        }
    }
    // An ordinary folder can receive a subscription's profiles without the
    // folder record naming it. A stored member still knows its owner, so a
    // backup restored without those profiles keeps the member (and its key)
    // while that subscription exists but has not fetched. Only a membership
    // with folders can receive those profiles, and only an owner the
    // membership actually admits: a subscription-only member whose source was
    // removed, or an owner fetching into an unlisted folder, is not pending.
    if !folder_ids.is_empty() {
        for member in &group.members {
            if let Some(owner) = member.source_sub_id.as_deref()
                && !ids.contains(&owner)
                && member_is_unresolved(state, member)
                && state.subscriptions.iter().any(|s| s.id == owner)
                && source_reaches_group(state, group, owner)
            {
                ids.push(owner);
            }
        }
    }
    ids.retain(|id| {
        !state
            .profiles
            .iter()
            .any(|p| p.meta().sub_id.as_deref() == Some(*id))
    });
    ids
}

/// Whether a stored member can still be waiting on a pending source: it was
/// resolved from one of them, or (pre-ownership data) from an unknown source.
fn member_source_pending(member: &ProxyGroupMember, pending: &[&str]) -> bool {
    member
        .source_sub_id
        .as_deref()
        .is_none_or(|source| pending.contains(&source))
}

/// Whether a stored member is a snapshot preserved for a source that has not
/// fetched yet, rather than a runnable member or a removed one.
pub(crate) fn member_is_pending_snapshot(
    state: &AppState,
    pending: &[&str],
    member: &ProxyGroupMember,
) -> bool {
    // No pending source means nothing is preserved for later: an unresolved
    // member is then unavailable, exactly as append_pending_members treats it.
    !pending.is_empty()
        && member_is_unresolved(state, member)
        && member_source_pending(member, pending)
}

/// Whether a stored member currently points at no profile in state.
fn member_is_unresolved(state: &AppState, member: &ProxyGroupMember) -> bool {
    member
        .profile_id
        .as_ref()
        .is_none_or(|id| !state.profiles.iter().any(|p| p.meta().id == *id))
}

/// Whether `owner` can still supply profiles to `group`: it is listed
/// directly, owns a listed folder, or fetches into a listed folder (the
/// effective folder its apply stamps profiles with).
fn source_reaches_group(state: &AppState, group: &ProxyGroup, owner: &str) -> bool {
    let membership = &group.membership;
    if membership.unique_sub_ids().contains(&owner) {
        return true;
    }
    let folder_ids = membership.unique_folder_ids();
    if folder_ids.iter().any(|folder| {
        state
            .groups
            .iter()
            .any(|g| g.id == *folder && g.sub_id.as_deref() == Some(owner))
    }) {
        return true;
    }
    let effective_folder = state
        .subscriptions
        .iter()
        .find(|s| s.id == owner)
        .and_then(|s| s.group_id.as_deref())
        .unwrap_or(crate::state::BASE_GROUP_ID);
    folder_ids.contains(&effective_folder)
}

/// Whether an unresolved selected member may still be reclaimed by its own
/// source: the source still exists and reaches the group. Its key is then
/// reserved against fresh allocation, so a same-identity twin from another
/// source cannot take over the Manual selection in the meantime. The anchor is
/// kept even when the owner's matching profile is unbuildable: that must fail
/// closed on the saved selection, never redirect to a compatible foreign twin.
fn selected_member_is_restorable(
    state: &AppState,
    group: &ProxyGroup,
    member: &ProxyGroupMember,
) -> bool {
    let Some(owner) = member.source_sub_id.as_deref() else {
        return false;
    };
    state.subscriptions.iter().any(|s| s.id == owner) && source_reaches_group(state, group, owner)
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
    /// The subscription source this member was resolved from, when the group
    /// reads one. Kept on an unresolved member (its profile is not in state
    /// yet) so a restored multi-source group knows which source is still
    /// pending: a fetched source may rebind its key, a pending one keeps it
    /// reserved instead of handing it to an identity twin.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_sub_id: Option<String>,
    /// Subscription-origin only: the provider no longer offers this member,
    /// so its identity snapshot no longer resolves against any profile (the
    /// server outbound can still be there for other purposes). Re-offering
    /// the member clears the mark and re-resolves stably, because the member
    /// key never changed. Unset on user-authored members.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub withdrawn: bool,
    /// True when this member only holds a Manual key: its exact profile is
    /// outside the current membership (filtered out or moved), so it must not
    /// run or be pinged, while its stored id keeps the key reserved for that
    /// exact profile. Cleared once that profile returns or the selection moves.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub preserved: bool,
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
        _ => {
            let filter = group.membership.filter();
            let folder_ids = group.membership.unique_folder_ids();
            let sub_ids = group.membership.unique_sub_ids();
            if folder_ids.is_empty() && sub_ids.is_empty() {
                return Err("proxy group has no membership source".into());
            }
            for id in &folder_ids {
                if !state.groups.iter().any(|g| g.id == *id) {
                    return Err(format!("folder not found: {id}"));
                }
            }
            for id in &sub_ids {
                if !state.subscriptions.iter().any(|s| s.id == *id) {
                    return Err(format!("subscription not found: {id}"));
                }
            }
            // The live union of every source, each profile once: a profile
            // can match its folder and its subscription at the same time.
            let mut seen = HashSet::new();
            let candidates: Vec<&Profile> = state
                .profiles
                .iter()
                .filter(|p| {
                    let meta = p.meta();
                    let in_folder = folder_ids.contains(&meta.group_id.as_str());
                    let in_sub = meta.sub_id.as_deref().is_some_and(|s| sub_ids.contains(&s));
                    (in_folder || in_sub) && seen.insert(meta.id.as_str())
                })
                .collect();
            resolve_dynamic(state, group, candidates, filter, include_unavailable)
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
        // `preserved` only marks a dynamic anchor: an explicit list materializes
        // the member, and its id/owner resolution below decides availability.
        member.preserved = false;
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
    let mut truncated = false;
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
    // While a subscription source has no profiles in state yet, its stored
    // members cannot be re-resolved. Reserve their keys so a look-alike from
    // another source can never claim one and silently redirect a Manual
    // selection. Ownership is per source: a member whose source already
    // fetched is released so it can rebind, while the still-pending ones stay
    // reserved.
    let pending_subs = pending_sub_ids(state, group);
    let reserved_unresolved: HashSet<&str> = if pending_subs.is_empty() {
        HashSet::new()
    } else {
        group
            .members
            .iter()
            .filter(|m| member_is_unresolved(state, m) && member_source_pending(m, &pending_subs))
            .map(|m| m.key.as_str())
            .collect()
    };
    let by_id = crate::chain::index_profiles(state.profiles.iter());
    // The cap counts compatible candidates only: an incompatible profile must
    // not take a slot from a compatible one further down the order. It is
    // still reported as excluded.
    let mut excluded = Vec::new();
    let mut compatible: Vec<&Profile> = Vec::with_capacity(candidates.len());
    for profile in candidates {
        match member_incompatibility_indexed(profile, &by_id, group.engine) {
            Some(reason) => excluded.push(ExcludedProxyGroupMember {
                profile_id: profile.meta().id.clone(),
                reason: reason.describe(),
                structured: Some(reason),
            }),
            None => compatible.push(profile),
        }
    }
    truncated |= compatible.len() > MAX_PROXY_GROUP_MEMBERS;
    // Keys for the full compatible order, under the group's claim rules:
    // every profile that can keep a stored key claims it first (its own
    // reserved key, then an eligible identity match, the selected snapshot
    // preferred), and only then are fresh deterministic keys generated. A key
    // held by a live profile stays reserved for it throughout, so a twin can
    // never take it and redirect the Manual selection.
    let mut reserved_live: HashSet<&str> = reserved_keys.values().copied().collect();
    let mut seen_keys: HashSet<String> = reserved_unresolved
        .iter()
        .map(|k| (*k).to_string())
        .collect();
    let mut claimed_keys: Vec<Option<String>> = Vec::with_capacity(compatible.len());
    for profile in &compatible {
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
                let eligible = |m: &&ProxyGroupMember| {
                    if m.identity != identity
                        || seen_keys.contains(&m.key)
                        || reserved_unresolved.contains(m.key.as_str())
                        || reserved_live.contains(m.key.as_str())
                        || m.profile_id
                            .as_ref()
                            .is_some_and(|id| reserved_keys.contains_key(id.as_str()))
                    {
                        return false;
                    }
                    // Provider members keep their tag-based identity
                    // semantics.
                    if m.source_tag.is_some() {
                        return true;
                    }
                    match m.source_sub_id.as_deref() {
                        // An ownership-bound member only rebinds to a
                        // profile of its own source: an identity twin from
                        // another subscription must not steal the key
                        // (and the Manual selection).
                        Some(owner) => profile.meta().sub_id.as_deref() == Some(owner),
                        // Legacy/unowned records keep the old fallback.
                        None => true,
                    }
                };
                // Several unresolved snapshots can share one identity; the
                // selected one must win the first fetch, not the first in
                // storage order.
                let selected = group.selected_member_key.as_deref();
                group
                    .members
                    .iter()
                    .filter(|m| eligible(m))
                    .find(|m| selected == Some(m.key.as_str()))
                    .or_else(|| group.members.iter().find(|m| eligible(m)))
                    .map(|m| m.key.clone())
            });
        match stored_key {
            Some(key) => {
                seen_keys.insert(key.clone());
                reserved_live.remove(key.as_str());
                claimed_keys.push(Some(key));
            }
            None => claimed_keys.push(None),
        }
    }
    // Per-base next suffix: duplicates of one identity continue where the
    // previous one stopped instead of retrying from -2, so generating keys for
    // many identical profiles stays linear.
    let mut next_suffix: HashMap<String, u32> = HashMap::new();
    let all_keys: Vec<String> = compatible
        .iter()
        .zip(claimed_keys)
        .map(|(profile, claimed)| {
            claimed.unwrap_or_else(|| {
                // Identity twins (same endpoint and name) still get distinct
                // keys by occurrence order, which is deterministic after the
                // sort above, and never a key another live profile owns.
                let base = ProfileIdentity::from_profile(profile).deterministic_key();
                let mut key = base.clone();
                let mut n = *next_suffix.get(&base).unwrap_or(&2);
                // The selected key is never generated fresh: only an
                // owner-scoped identity claim may assign it, so a deleted
                // owner leaves it dangling instead of handing it to a twin.
                while seen_keys.contains(&key)
                    || reserved_live.contains(key.as_str())
                    || group.selected_member_key.as_deref() == Some(key.as_str())
                {
                    key = format!("{base}-{n}");
                    n += 1;
                }
                next_suffix.insert(base, n);
                seen_keys.insert(key.clone());
                key
            })
        })
        .collect();
    // Keep the Manual selection inside the cap: protect the candidate that
    // actually reclaims the selected key under those rules, not merely the
    // first identity match. When it sorts past the limit it replaces the
    // lowest-priority (last) candidate. Deterministic: the sorted tail is the
    // first to go, never a reordering of the kept prefix.
    let selected_pos = group
        .selected_member_key
        .as_deref()
        .and_then(|key| all_keys.iter().position(|k| k == key));
    let kept: Vec<usize> = match selected_pos {
        Some(pos) if pos >= MAX_PROXY_GROUP_MEMBERS => (0..MAX_PROXY_GROUP_MEMBERS - 1)
            .chain(std::iter::once(pos))
            .collect(),
        _ => (0..compatible.len().min(MAX_PROXY_GROUP_MEMBERS)).collect(),
    };
    let mut members = Vec::with_capacity(kept.len());
    for index in kept {
        let profile = compatible[index];
        members.push(ProxyGroupMember {
            key: all_keys[index].clone(),
            profile_id: Some(profile.meta().id.clone()),
            identity: ProfileIdentity::from_profile(profile),
            source_tag: None,
            // A profile admitted through a folder still belongs to its
            // subscription: ownership must not depend on the membership kind.
            source_sub_id: profile.meta().sub_id.clone(),
            withdrawn: false,
            preserved: false,
        });
    }
    append_pending_members(
        state,
        group,
        &pending_subs,
        &excluded,
        &mut members,
        &mut truncated,
    );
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

/// Keep the stored members of a not-yet-fetched subscription visible beside
/// the resolved ones, under the same member cap:
/// - only genuinely unresolved members whose source is still pending, never
///   a live removed/excluded one;
/// - the selected anchor is kept while its owner can still reclaim it, even
///   when the owner's matching profile is unbuildable: the selection fails
///   closed instead of moving to a foreign twin;
/// - an identity twin that already resolved does not cancel the pending
///   member (its key was reserved, so the Manual selection stays on it);
/// - the Manual selection always fits: it displaces the last other member.
fn append_pending_members(
    state: &AppState,
    group: &ProxyGroup,
    pending_subs: &[&str],
    excluded: &[ExcludedProxyGroupMember],
    members: &mut Vec<ProxyGroupMember>,
    truncated: &mut bool,
) {
    let selected = group.selected_member_key.as_deref();
    // The selected anchor stays listed while its source can still reclaim
    // it, even when that source already fetched unrelated profiles or an
    // unbuildable matching one: losing the record would let a same-identity
    // twin take its key for good.
    let preserved_selected: Option<&str> = selected
        .and_then(|key| group.member_by_key(key))
        .filter(|m| selected_member_is_restorable(state, group, m))
        .map(|m| m.key.as_str());
    if pending_subs.is_empty() && preserved_selected.is_none() {
        return;
    }
    let mut taken_keys: HashSet<String> = members.iter().map(|m| m.key.clone()).collect();
    let taken_ids: HashSet<String> = members
        .iter()
        .filter_map(|m| m.profile_id.clone())
        .chain(excluded.iter().map(|e| e.profile_id.clone()))
        .collect();
    let excluded_ids: HashSet<&str> = excluded.iter().map(|e| e.profile_id.as_str()).collect();
    let resolved_ids: HashSet<&str> = members
        .iter()
        .filter_map(|m| m.profile_id.as_deref())
        .collect();
    let mut pending: Vec<ProxyGroupMember> = Vec::new();
    for member in &group.members {
        let selected_preserved = preserved_selected == Some(member.key.as_str());
        if taken_keys.contains(&member.key) {
            continue;
        }
        if !selected_preserved {
            if member
                .profile_id
                .as_deref()
                .is_some_and(|id| taken_ids.contains(id))
                || !member_is_unresolved(state, member)
                || !member_source_pending(member, pending_subs)
            {
                continue;
            }
            let identity = &member.identity;
            // An ownership-tagged member only judges profiles from its recorded
            // subscription: a twin from another source can neither kill it as
            // excluded nor satisfy it as resolved.
            let owner = member.source_sub_id.as_deref();
            let matching: Vec<&Profile> = state
                .profiles
                .iter()
                .filter(|p| identity.matches_profile(p))
                .filter(|p| owner.is_none() || p.meta().sub_id.as_deref() == owner)
                .collect();
            if !matching.is_empty() {
                // An excluded twin means this member is dead, not pending.
                if matching
                    .iter()
                    .any(|p| excluded_ids.contains(p.meta().id.as_str()))
                {
                    continue;
                }
                // A live profile outside every source was removed: drop it. A
                // resolved twin is fine: the pending member keeps its own key.
                if !matching
                    .iter()
                    .any(|p| resolved_ids.contains(p.meta().id.as_str()))
                {
                    continue;
                }
            }
        }
        let mut anchor = member.clone();
        // The exact live binding survives membership ineligibility: keeping the
        // id reserves the key for that profile alone, so a same-owner identity
        // twin can never reclaim it. A profile outside the resolution is also
        // marked non-runnable; an excluded one stays listed so compile reports
        // it as incompatible. Any other preserved member is an unresolved
        // snapshot and clears its dead id.
        let live_id = member
            .profile_id
            .as_deref()
            .filter(|id| state.profiles.iter().any(|p| p.meta().id == *id));
        match (selected_preserved, live_id) {
            (true, Some(id)) => {
                anchor.preserved = !excluded_ids.contains(id);
            }
            _ => {
                anchor.profile_id = None;
                anchor.preserved = false;
            }
        }
        taken_keys.insert(anchor.key.clone());
        pending.push(anchor);
    }
    for member in pending {
        if members.len() < MAX_PROXY_GROUP_MEMBERS {
            members.push(member);
            continue;
        }
        if selected == Some(member.key.as_str())
            && let Some(pos) = members
                .iter()
                .rposition(|m| Some(m.key.as_str()) != selected)
        {
            members.remove(pos);
            members.push(member);
            *truncated = true;
        } else {
            *truncated = true;
        }
    }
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
/// find profiles that subscription's apply actually installed. A user group
/// keeps the anywhere-in-state fallback for legacy unowned members, while a
/// member with a recorded owner only binds to that owner.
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
        ProxyGroupOrigin::User => state.profiles.iter().find(|p| {
            member
                .source_sub_id
                .as_deref()
                .is_none_or(|owner| p.meta().sub_id.as_deref() == Some(owner))
                && member.identity.matches_profile(p)
        }),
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

/// One source list of a dynamic membership: non-empty ids, no repeats.
fn checked_source_ids<'a>(kind: &str, ids: &'a [String]) -> Result<Vec<&'a str>, String> {
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(ids.len());
    for id in ids {
        let id = id.as_str();
        if id.trim().is_empty() {
            return Err(format!("proxy group {kind} source cannot be empty"));
        }
        if !seen.insert(id) {
            return Err(format!("duplicate proxy group {kind} source: {id}"));
        }
        out.push(id);
    }
    Ok(out)
}

/// Validate a dynamic membership's sources: at least one, each listed once,
/// and every folder/subscription still present in the state.
fn validate_membership_sources(
    state: &AppState,
    membership: &ProxyGroupMembership,
) -> Result<(), String> {
    if !membership.is_dynamic() {
        return Ok(());
    }
    let folder_ids = checked_source_ids("folder", membership.folder_ids())?;
    let sub_ids = checked_source_ids("subscription", membership.sub_ids())?;
    if folder_ids.is_empty() && sub_ids.is_empty() {
        return Err("proxy group needs at least one folder or subscription source".into());
    }
    for id in folder_ids {
        if !state.groups.iter().any(|g| g.id == id) {
            return Err(format!("folder not found: {id}"));
        }
    }
    for id in sub_ids {
        if !state.subscriptions.iter().any(|s| s.id == id) {
            return Err(format!("subscription not found: {id}"));
        }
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
    validate_membership_sources(state, &group.membership)?;
    match &group.origin {
        ProxyGroupOrigin::User => {}
        ProxyGroupOrigin::Subscription { sub_id, .. } => {
            if !state.subscriptions.iter().any(|s| s.id == *sub_id) {
                return Err(format!("subscription not found: {sub_id}"));
            }
            // A provider-owned group may only read its own subscription:
            // never a folder, another subscription, or a mix of them.
            let own_membership = !group.membership.is_dynamic()
                || (group.membership.folder_ids().is_empty()
                    && !group.membership.sub_ids().is_empty()
                    && group.membership.sub_ids().iter().all(|id| id == sub_id));
            if !own_membership {
                return Err(
                    "subscription-owned proxy group must use explicit or its own subscription membership"
                        .into(),
                );
            }
        }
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
            ProxyGroupMembership::Explicit => {}
            _ => {
                let folder_ids = group.membership.folder_ids();
                let sub_ids = group.membership.sub_ids();
                if folder_ids.is_empty() && sub_ids.is_empty() {
                    errors.push(format!(
                        "proxy group \"{}\" membership has no source",
                        group.id
                    ));
                }
                for id in folder_ids {
                    if id.trim().is_empty() {
                        errors.push(format!(
                            "proxy group \"{}\" membership folder source is empty",
                            group.id
                        ));
                    } else if !state.groups.iter().any(|g| g.id == *id) {
                        errors.push(format!(
                            "proxy group \"{}\" membership folder not found: {id}",
                            group.id
                        ));
                    }
                }
                for id in sub_ids {
                    if id.trim().is_empty() {
                        errors.push(format!(
                            "proxy group \"{}\" membership subscription source is empty",
                            group.id
                        ));
                    } else if !state.subscriptions.iter().any(|s| s.id == *id) {
                        errors.push(format!(
                            "proxy group \"{}\" membership subscription not found: {id}",
                            group.id
                        ));
                    }
                }
                let distinct =
                    |ids: &[String]| ids.iter().collect::<HashSet<_>>().len() == ids.len();
                if !distinct(folder_ids) {
                    errors.push(format!(
                        "proxy group \"{}\" has duplicate folder sources",
                        group.id
                    ));
                }
                if !distinct(sub_ids) {
                    errors.push(format!(
                        "proxy group \"{}\" has duplicate subscription sources",
                        group.id
                    ));
                }
                if let ProxyGroupOrigin::Subscription { sub_id, .. } = &group.origin
                    && (!folder_ids.is_empty() || sub_ids.iter().any(|id| id != sub_id))
                {
                    errors.push(format!(
                        "proxy group \"{}\" subscription origin may only read its own subscription",
                        group.id
                    ));
                }
            }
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
        let dynamic_resolution = match &group.membership {
            ProxyGroupMembership::Explicit => None,
            _ => resolve_proxy_group_members_inner(state, group, false).ok(),
        };
        for member in &group.members {
            if let Some(outcome) = &dynamic_resolution {
                // Dynamic availability is what the resolver (and compile)
                // says it is: the identity fallback would re-find a profile
                // the filter or a moved folder already dropped.
                let runnable = outcome
                    .members
                    .iter()
                    .find(|m| m.key == member.key)
                    .filter(|m| !m.preserved)
                    .and_then(|m| m.profile_id.as_deref())
                    .and_then(|id| by_id.get(id).copied());
                match runnable {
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
                continue;
            }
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
                    // Resolution already keeps pending subscription members
                    // (bounded, selection reserved) and drops removed or
                    // excluded ones: one policy for the editor and the store.
                    group.members = outcome.members;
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
            source_sub_id: None,
            preserved: false,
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
            source_sub_id: None,
            preserved: false,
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
    fn explicit_resolution_clears_a_preserved_dynamic_anchor() {
        let mut state = default_app_state();
        state.subscriptions.push(subscription("sA"));
        state.subscriptions.push(subscription("sB"));
        let base = profile("base", "vless://u@twin.example:443?type=tcp#Twin");
        let mut foreign = base.clone();
        foreign.meta_mut().id = "a-sB".into();
        foreign.meta_mut().sub_id = Some("sB".into());
        foreign.meta_mut().group_id = "g-main".into();
        let mut own = base.clone();
        own.meta_mut().id = "z-sA".into();
        own.meta_mut().sub_id = Some("sA".into());
        own.meta_mut().group_id = "g-main".into();
        state.profiles = vec![foreign, own];

        let mut by_id = stored_member("k", Some("z-sA"), &base, Some("sA"));
        by_id.preserved = true;
        let outcome = resolve_explicit(&state, &explicit_group(vec![by_id]), false);
        assert!(!outcome.members[0].preserved);
        assert_eq!(outcome.members[0].profile_id.as_deref(), Some("z-sA"));

        let mut by_owner = stored_member("k2", None, &base, Some("sA"));
        by_owner.preserved = true;
        let outcome = resolve_explicit(&state, &explicit_group(vec![by_owner]), false);
        assert!(!outcome.members[0].preserved);
        assert_eq!(
            outcome.members[0].profile_id.as_deref(),
            Some("z-sA"),
            "the recorded owner still wins over the foreign twin"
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
            membership: ProxyGroupMembership::Dynamic {
                folder_ids: vec!["g-main".into()],
                sub_ids: vec![],
                filter: Some("(?i)Node".into()),
            },
            ..explicit_group(vec![])
        };
        let outcome = resolve_proxy_group_members(&state, &group).unwrap();
        assert_eq!(outcome.members.len(), MAX_PROXY_GROUP_MEMBERS);
        assert!(outcome.truncated);
        assert!(outcome.members.iter().all(|m| m.profile_id.is_some()));
    }

    fn subscription(id: &str) -> crate::state::Subscription {
        crate::state::Subscription {
            id: id.into(),
            remarks: id.into(),
            url: format!("https://{id}.example/sub"),
            enabled: true,
            group_id: Some("g-main".into()),
            ..Default::default()
        }
    }

    fn dynamic(
        folder_ids: &[&str],
        sub_ids: &[&str],
        filter: Option<&str>,
    ) -> ProxyGroupMembership {
        ProxyGroupMembership::Dynamic {
            folder_ids: folder_ids.iter().map(|s| (*s).to_string()).collect(),
            sub_ids: sub_ids.iter().map(|s| (*s).to_string()).collect(),
            filter: filter.map(str::to_string),
        }
    }

    #[test]
    fn legacy_single_source_membership_migrates_into_the_multi_source_model() {
        // A saved state or backup written before multi-source support.
        let mut group = explicit_group(vec![]);
        group.membership = ProxyGroupMembership::Folder {
            folder_ids: vec!["g-main".into()],
            filter: Some("(?i)Node".into()),
        };
        group.selected_member_key = Some("k1".into());
        let mut state = default_app_state();
        state.proxy_groups = vec![group.clone()];
        let mut doc = serde_json::to_value(&state).unwrap();
        doc["schemaVersion"] = serde_json::json!(6);
        doc["proxyGroups"][0]["membership"] = serde_json::json!({
            "kind": "folder", "folderId": "g-main", "filter": "(?i)Node"
        });
        crate::migrate::migrate_app_state(&mut doc);
        let migrated: AppState = serde_json::from_value(doc).unwrap();
        assert_eq!(migrated.proxy_groups[0].membership, group.membership);
        assert_eq!(
            migrated.proxy_groups[0].selected_member_key.as_deref(),
            Some("k1"),
            "the Manual selection survives the migration"
        );
        // The canonical form round-trips through the plural fields.
        let canonical = dynamic(&["g-main", "g2"], &["s1"], Some("NL"));
        let json = serde_json::to_value(&canonical).unwrap();
        assert_eq!(json["kind"], "dynamic");
        assert_eq!(json["folderIds"], serde_json::json!(["g-main", "g2"]));
        assert_eq!(json["subIds"], serde_json::json!(["s1"]));
        assert_eq!(
            serde_json::from_value::<ProxyGroupMembership>(json).unwrap(),
            canonical
        );
    }

    #[test]
    fn mixed_sources_resolve_as_one_live_union_without_duplicates() {
        let mut state = default_app_state();
        state.groups.push(crate::state::Group {
            id: "g2".into(),
            name: "Two".into(),
            sub_id: None,
        });
        state.subscriptions.push(subscription("s1"));
        let mut in_folder = profile("a", "vless://u@a.example:443?type=tcp#NL one");
        in_folder.meta_mut().group_id = "g2".into();
        // In a source folder AND the source subscription: must join once.
        let mut in_both = profile("b", "vless://u@b.example:443?type=tcp#DE two");
        in_both.meta_mut().group_id = "g-main".into();
        in_both.meta_mut().sub_id = Some("s1".into());
        let mut filtered_out = profile("c", "vless://u@c.example:443?type=tcp#US three");
        filtered_out.meta_mut().group_id = "g-main".into();
        filtered_out.meta_mut().sub_id = Some("s1".into());
        state.profiles = vec![in_folder, in_both, filtered_out];
        let group = ProxyGroup {
            membership: dynamic(&["g2", "g-main"], &["s1"], Some("(?i)^(NL|DE)")),
            ..explicit_group(vec![])
        };
        let outcome = resolve_proxy_group_members(&state, &group).unwrap();
        let mut ids: Vec<&str> = outcome
            .members
            .iter()
            .map(|m| m.profile_id.as_deref().unwrap())
            .collect();
        ids.sort_unstable();
        assert_eq!(
            ids,
            ["a", "b"],
            "union, shared filter, one entry per profile"
        );
        let keys: HashSet<&str> = outcome.members.iter().map(|m| m.key.as_str()).collect();
        assert_eq!(
            keys.len(),
            outcome.members.len(),
            "member keys are distinct"
        );
    }

    #[test]
    fn the_member_cap_counts_only_compatible_candidates() {
        let mut state = default_app_state();
        let mut profiles: Vec<Profile> = (0..MAX_PROXY_GROUP_MEMBERS)
            .map(|i| {
                let mut p = profile(
                    &format!("c{i:02}"),
                    &format!("vless://u@b{i:02}.example:443?type=tcp#Node {i:02}"),
                );
                p.meta_mut().group_id = "g-main".into();
                p
            })
            .collect();
        // Sorts first by address and cannot build on Xray: a missing chain hop.
        let mut broken = profile("broken", "vless://u@a000.example:443?type=tcp#Broken");
        broken.meta_mut().group_id = "g-main".into();
        broken.meta_mut().via = Some("missing-hop".into());
        profiles.push(broken);
        state.profiles = profiles;
        let group = ProxyGroup {
            membership: dynamic(&["g-main"], &[], None),
            ..explicit_group(vec![])
        };
        let outcome = resolve_proxy_group_members(&state, &group).unwrap();
        assert!(
            outcome.excluded.iter().any(|e| e.profile_id == "broken"),
            "the incompatible candidate is still reported"
        );
        assert_eq!(
            outcome.members.len(),
            MAX_PROXY_GROUP_MEMBERS,
            "the cap is filled with compatible candidates"
        );
        assert!(
            outcome
                .members
                .iter()
                .any(|m| m.profile_id.as_deref() == Some("c63")),
            "a compatible candidate past the raw cap is included"
        );
        assert!(!outcome.truncated);
    }

    #[test]
    fn the_cap_protects_the_candidate_that_can_reclaim_the_selected_key() {
        let mut state = default_app_state();
        state.subscriptions.push(subscription("s1"));
        let base = profile("base", "vless://u@twin.example:443?type=tcp#Twin");
        let identity = ProfileIdentity::from_profile(&base);
        let selected_key = identity.deterministic_key();
        // 63 unrelated compatible profiles sort first, so the twins sit at the
        // cap boundary: `a` at MAX-1, `z` just past it.
        state.profiles = (0..MAX_PROXY_GROUP_MEMBERS - 1)
            .map(|i| {
                let mut p = profile(
                    &format!("f{i:02}"),
                    &format!("vless://u@a{i:02}.example:443?type=tcp#Filler {i:02}"),
                );
                p.meta_mut().group_id = "g-main".into();
                p
            })
            .collect();
        // Same owner: `a` is live and holds the authoritative key `ka`, while
        // `z` is the only candidate that can reclaim the selected key `ks`.
        let mut a = base.clone();
        a.meta_mut().id = "a".into();
        a.meta_mut().group_id = "g-main".into();
        a.meta_mut().sub_id = Some("s1".into());
        let mut z = a.clone();
        z.meta_mut().id = "z".into();
        state.profiles.push(a);
        state.profiles.push(z);
        let group = ProxyGroup {
            membership: dynamic(&["g-main"], &[], None),
            members: vec![
                ProxyGroupMember {
                    key: "ka".into(),
                    profile_id: Some("a".into()),
                    identity: identity.clone(),
                    source_tag: None,
                    source_sub_id: Some("s1".into()),
                    withdrawn: false,
                    preserved: false,
                },
                ProxyGroupMember {
                    key: selected_key.clone(),
                    // The selected member's old id no longer exists.
                    profile_id: Some("ks-old".into()),
                    identity,
                    source_tag: None,
                    source_sub_id: Some("s1".into()),
                    withdrawn: false,
                    preserved: false,
                },
            ],
            selected_member_key: Some(selected_key.clone()),
            ..explicit_group(vec![])
        };
        let outcome = resolve_proxy_group_members(&state, &group).unwrap();
        assert_eq!(outcome.members.len(), MAX_PROXY_GROUP_MEMBERS);
        let selected = outcome
            .members
            .iter()
            .find(|m| m.key == selected_key)
            .expect("the selected key is kept");
        assert_eq!(selected.profile_id.as_deref(), Some("z"));
        assert!(
            outcome
                .members
                .iter()
                .all(|m| m.key != selected_key || m.profile_id.as_deref() != Some("a")),
            "the live twin never takes the selected key"
        );
    }

    #[test]
    fn many_identical_profiles_generate_distinct_keys_in_bounded_time() {
        const COUNT: usize = 16_384;
        let mut state = default_app_state();
        let base = profile("base", "vless://u@twin.example:443?type=tcp#Twin");
        let identity = ProfileIdentity::from_profile(&base);
        state.profiles = (0..COUNT)
            .map(|i| {
                let mut p = base.clone();
                p.meta_mut().id = format!("p{i:05}");
                p.meta_mut().group_id = "g-main".into();
                p
            })
            .collect();
        let group = ProxyGroup {
            membership: dynamic(&["g-main"], &[], None),
            members: vec![ProxyGroupMember {
                key: "sel".into(),
                profile_id: None,
                identity,
                source_tag: None,
                source_sub_id: None,
                withdrawn: false,
                preserved: false,
            }],
            selected_member_key: Some("sel".into()),
            ..explicit_group(vec![])
        };
        let start = std::time::Instant::now();
        let first = resolve_proxy_group_members(&state, &group).unwrap();
        let elapsed = start.elapsed();
        // A quadratic suffix retry over 16k twins takes many seconds even in
        // debug builds; the linear allocation finishes far sooner. The bound
        // is a blow-up guard, not a benchmark.
        assert!(
            elapsed < std::time::Duration::from_secs(5),
            "resolution took {elapsed:?}"
        );
        assert_eq!(first.members.len(), MAX_PROXY_GROUP_MEMBERS);
        let keys: HashSet<&str> = first.members.iter().map(|m| m.key.as_str()).collect();
        assert_eq!(keys.len(), first.members.len(), "keys are distinct");
        assert!(keys.contains("sel"), "the selection keeps its key");
        let second = resolve_proxy_group_members(&state, &group).unwrap();
        let first_keys: Vec<&str> = first.members.iter().map(|m| m.key.as_str()).collect();
        let second_keys: Vec<&str> = second.members.iter().map(|m| m.key.as_str()).collect();
        assert_eq!(first_keys, second_keys, "keys are deterministic");
    }

    #[test]
    fn a_member_owner_absent_from_membership_is_still_pending() {
        let mut state = default_app_state();
        // sA fetches into the ordinary folder without being listed there.
        let mut a = subscription("sA");
        a.group_id = Some("g-plain".into());
        state.subscriptions.push(a);
        state.subscriptions.push(subscription("sB"));
        state.groups.push(crate::state::Group {
            id: "g-plain".into(),
            name: "Plain".into(),
            sub_id: None,
        });
        let base = profile("base", "vless://u@twin.example:443?type=tcp#Twin");
        let identity = ProfileIdentity::from_profile(&base);
        let pending_key = identity.deterministic_key();
        let mut b = base.clone();
        b.meta_mut().id = "b".into();
        b.meta_mut().group_id = "g-main".into();
        b.meta_mut().sub_id = Some("sB".into());
        state.profiles = vec![b];
        let group = ProxyGroup {
            membership: dynamic(&["g-plain"], &["sB"], None),
            members: vec![ProxyGroupMember {
                key: pending_key.clone(),
                profile_id: None,
                identity,
                source_tag: None,
                source_sub_id: Some("sA".into()),
                withdrawn: false,
                preserved: false,
            }],
            selected_member_key: Some(pending_key.clone()),
            ..explicit_group(vec![])
        };
        let outcome = resolve_proxy_group_members(&state, &group).unwrap();
        let twin = outcome
            .members
            .iter()
            .find(|m| m.profile_id.as_deref() == Some("b"))
            .unwrap();
        assert_ne!(
            twin.key, pending_key,
            "the listed twin must not take the pending owner's key"
        );
        assert!(
            outcome.members.iter().any(|m| m.key == pending_key),
            "the restored member is preserved for its unfetched owner"
        );
    }

    #[test]
    fn a_removed_subscription_owner_is_not_reinferred_for_subscription_only_membership() {
        let mut state = default_app_state();
        state.subscriptions.push(subscription("sA"));
        state.subscriptions.push(subscription("sB"));
        let mut b = profile("b", "vless://u@b.example:443?type=tcp#B");
        b.meta_mut().group_id = "g-main".into();
        b.meta_mut().sub_id = Some("sB".into());
        state.profiles = vec![b];
        let stale = profile("stale", "vless://u@stale.example:443?type=tcp#Stale");
        // sA was removed from the membership; only its saved member remains.
        let group = ProxyGroup {
            membership: dynamic(&[], &["sB"], None),
            members: vec![stored_member("stale-key", None, &stale, Some("sA"))],
            selected_member_key: Some("stale-key".into()),
            ..explicit_group(vec![])
        };
        assert!(
            !pending_sub_ids(&state, &group).contains(&"sA"),
            "a subscription-only membership must not infer a removed owner"
        );
        state.proxy_groups = vec![group];
        fixup_proxy_groups(&mut state);
        let fixed = &state.proxy_groups[0];
        assert!(
            fixed.member_by_key("stale-key").is_none(),
            "the removed source's member is not reintroduced"
        );
        // The same result as a membership created with only sB from the start.
        let mut baseline = fixed.clone();
        baseline.members.clear();
        let expected = resolve_proxy_group_members(&state, &baseline).unwrap();
        let keys = |members: &[ProxyGroupMember]| {
            members.iter().map(|m| m.key.clone()).collect::<Vec<_>>()
        };
        assert_eq!(keys(&fixed.members), keys(&expected.members));
    }

    #[test]
    fn changing_sources_keeps_stable_member_keys_and_the_selection() {
        let mut state = default_app_state();
        state.groups.push(crate::state::Group {
            id: "g2".into(),
            name: "Two".into(),
            sub_id: None,
        });
        let mut a = profile("a", "vless://u@a.example:443?type=tcp#A");
        a.meta_mut().group_id = "g2".into();
        let mut b = profile("b", "vless://u@b.example:443?type=tcp#B");
        b.meta_mut().group_id = "g-main".into();
        state.profiles = vec![a, b];
        let mut group = ProxyGroup {
            membership: dynamic(&["g2"], &[], None),
            ..explicit_group(vec![])
        };
        group.members = resolve_proxy_group_members(&state, &group).unwrap().members;
        group.selected_member_key = Some(group.members[0].key.clone());
        let selected = group.selected_member_key.clone().unwrap();
        let key_a = group.members[0].key.clone();
        // Add a second folder: the old member keeps its key, the new one joins.
        group.membership = dynamic(&["g2", "g-main"], &[], None);
        let outcome = resolve_proxy_group_members(&state, &group).unwrap();
        assert_eq!(outcome.members.len(), 2);
        let kept = outcome
            .members
            .iter()
            .find(|m| m.profile_id.as_deref() == Some("a"))
            .unwrap();
        assert_eq!(kept.key, key_a, "the existing member key is preserved");
        assert_eq!(
            group.selected_member_key.as_deref(),
            Some(selected.as_str())
        );
        assert!(outcome.members.iter().any(|m| m.key == selected));
    }

    #[test]
    fn a_new_identity_twin_never_takes_a_live_profile_key() {
        let mut state = default_app_state();
        let mut old = profile("z-old", "vless://u@twin.example:443?type=tcp#Twin");
        old.meta_mut().group_id = "g-main".into();
        let identity = ProfileIdentity::from_profile(&old);
        // The stored key is the one the allocator would generate for this
        // identity: a twin processed first must not claim it.
        let stored_key = identity.deterministic_key();
        let mut twin = old.clone();
        twin.meta_mut().id = "a-new".into();
        state.profiles = vec![twin, old];
        let group = ProxyGroup {
            membership: dynamic(&["g-main"], &[], None),
            members: vec![ProxyGroupMember {
                key: stored_key.clone(),
                profile_id: Some("z-old".into()),
                identity,
                source_tag: None,
                source_sub_id: None,
                withdrawn: false,
                preserved: false,
            }],
            selected_member_key: Some(stored_key.clone()),
            ..explicit_group(vec![])
        };
        let outcome = resolve_proxy_group_members(&state, &group).unwrap();
        let kept = outcome
            .members
            .iter()
            .find(|m| m.profile_id.as_deref() == Some("z-old"))
            .unwrap();
        assert_eq!(kept.key, stored_key, "the live profile keeps its key");
        let added = outcome
            .members
            .iter()
            .find(|m| m.profile_id.as_deref() == Some("a-new"))
            .unwrap();
        assert_ne!(added.key, stored_key, "the twin gets a distinct key");
        assert_eq!(
            outcome
                .members
                .iter()
                .filter(|m| m.key == stored_key)
                .count(),
            1
        );
    }

    #[test]
    fn a_saved_owner_key_is_reserved_before_a_twin_can_take_it() {
        let mut state = default_app_state();
        state.subscriptions.push(subscription("s1"));
        state.subscriptions.push(subscription("s2"));
        let base = profile("base", "vless://u@twin.example:443?type=tcp#Twin");
        let identity = ProfileIdentity::from_profile(&base);
        let saved_key = identity.deterministic_key();
        // The saved member's profile is gone (recreated); the s2 twin sorts
        // first and would take the deterministic key by generation.
        let mut twin = base.clone();
        twin.meta_mut().id = "a-s2".into();
        twin.meta_mut().sub_id = Some("s2".into());
        twin.meta_mut().group_id = "g-main".into();
        let mut owner = base.clone();
        owner.meta_mut().id = "z-s1".into();
        owner.meta_mut().sub_id = Some("s1".into());
        owner.meta_mut().group_id = "g-main".into();
        state.profiles = vec![twin, owner];
        let group = ProxyGroup {
            membership: dynamic(&[], &["s1", "s2"], None),
            members: vec![ProxyGroupMember {
                key: saved_key.clone(),
                profile_id: Some("gone".into()),
                identity,
                source_tag: None,
                source_sub_id: Some("s1".into()),
                withdrawn: false,
                preserved: false,
            }],
            selected_member_key: Some(saved_key.clone()),
            ..explicit_group(vec![])
        };
        let outcome = resolve_proxy_group_members(&state, &group).unwrap();
        let owner_member = outcome
            .members
            .iter()
            .find(|m| m.profile_id.as_deref() == Some("z-s1"))
            .unwrap();
        assert_eq!(owner_member.key, saved_key, "the saved owner keeps its key");
        let twin_member = outcome
            .members
            .iter()
            .find(|m| m.profile_id.as_deref() == Some("a-s2"))
            .unwrap();
        assert_ne!(twin_member.key, saved_key, "the twin gets a distinct key");
    }

    #[test]
    fn a_selected_snapshot_survives_a_fetched_owner_and_is_later_reclaimed() {
        let mut state = default_app_state();
        // sA fetches into the ordinary folder the selected member came from.
        let mut a_sub = subscription("sA");
        a_sub.group_id = Some("g-plain".into());
        state.subscriptions.push(a_sub);
        state.subscriptions.push(subscription("sB"));
        // The selected member came from sA through an ordinary folder.
        state.groups.push(crate::state::Group {
            id: "g-plain".into(),
            name: "Plain".into(),
            sub_id: None,
        });
        let saved = profile("saved", "vless://u@twin.example:443?type=tcp#Twin");
        let identity = ProfileIdentity::from_profile(&saved);
        let selected_key = identity.deterministic_key();
        // The destination already has an unrelated sA profile, so sA counts as
        // fetched even though the selected identity is missing...
        let mut unrelated = profile("a-other", "vless://u@other.example:443?type=tcp#Other");
        unrelated.meta_mut().group_id = "g-plain".into();
        unrelated.meta_mut().sub_id = Some("sA".into());
        // ...and a compatible sB twin of the selected identity.
        let mut twin = saved.clone();
        twin.meta_mut().id = "b-twin".into();
        twin.meta_mut().group_id = "g-main".into();
        twin.meta_mut().sub_id = Some("sB".into());
        state.profiles = vec![unrelated, twin];
        let group = ProxyGroup {
            membership: dynamic(&["g-plain"], &["sB"], None),
            members: vec![stored_member(&selected_key, None, &saved, Some("sA"))],
            selected_member_key: Some(selected_key.clone()),
            ..explicit_group(vec![])
        };
        state.proxy_groups = vec![group.clone()];

        fixup_proxy_groups(&mut state);
        let fixed = &state.proxy_groups[0];
        assert_eq!(
            fixed.selected_member_key.as_deref(),
            Some(selected_key.as_str())
        );
        assert_eq!(
            fixed.member_by_key(&selected_key).unwrap().profile_id,
            None,
            "the selected snapshot survives its fetched owner"
        );
        let twin_member = fixed
            .members
            .iter()
            .find(|m| m.profile_id.as_deref() == Some("b-twin"))
            .unwrap();
        assert_ne!(
            twin_member.key, selected_key,
            "the foreign twin never takes the selected key"
        );

        // A later refresh of sA offers the saved identity: the selection is
        // reclaimed by its own source, not redirected to the twin.
        let mut own = saved.clone();
        own.meta_mut().id = "a-own".into();
        own.meta_mut().group_id = "g-plain".into();
        own.meta_mut().sub_id = Some("sA".into());
        state.profiles.push(own);
        fixup_proxy_groups(&mut state);
        let refreshed = &state.proxy_groups[0];
        assert_eq!(
            refreshed.selected_member_key.as_deref(),
            Some(selected_key.as_str())
        );
        assert_eq!(
            refreshed.selected_member().unwrap().profile_id.as_deref(),
            Some("a-own")
        );
        // Reclaimed: the saved member is no longer an unresolved snapshot.
        assert!(
            refreshed
                .members
                .iter()
                .all(|m| m.key != selected_key || m.profile_id.as_deref() == Some("a-own"))
        );
    }

    #[test]
    fn a_selected_owner_outside_the_listed_folders_is_released() {
        let mut state = default_app_state();
        let mut a = subscription("sA");
        a.group_id = Some("g-a".into());
        let mut other = subscription("sOther");
        other.group_id = Some("g-other".into());
        state.subscriptions = vec![a, other];
        state.groups.push(crate::state::Group {
            id: "g-other".into(),
            name: "Other".into(),
            sub_id: Some("sOther".into()),
        });
        let saved = profile("saved", "vless://u@twin.example:443?type=tcp#Twin");
        let identity = ProfileIdentity::from_profile(&saved);
        let selected_key = identity.deterministic_key();
        let mut twin = saved.clone();
        twin.meta_mut().id = "other-twin".into();
        twin.meta_mut().group_id = "g-other".into();
        twin.meta_mut().sub_id = Some("sOther".into());
        // sA fetched, but into a folder this group does not list.
        let mut unrelated = profile("a-other", "vless://u@other.example:443?type=tcp#Other");
        unrelated.meta_mut().group_id = "g-a".into();
        unrelated.meta_mut().sub_id = Some("sA".into());
        state.profiles = vec![twin, unrelated];
        let mut group = ProxyGroup {
            membership: dynamic(&["g-other"], &[], None),
            members: vec![stored_member(&selected_key, None, &saved, Some("sA"))],
            selected_member_key: Some(selected_key.clone()),
            ..explicit_group(vec![])
        };
        assert!(
            !source_reaches_group(&state, &group, "sA"),
            "sA fetches into g-a, not a listed folder"
        );
        let outcome = resolve_proxy_group_members(&state, &group).unwrap();
        assert!(outcome.members.iter().all(|m| m.key != selected_key));
        let twin_member = outcome
            .members
            .iter()
            .find(|m| m.profile_id.as_deref() == Some("other-twin"))
            .unwrap();
        assert_ne!(twin_member.key, selected_key);
        group.members = outcome.members;
        state.proxy_groups = vec![group];
        fixup_proxy_groups(&mut state);
        assert!(state.proxy_groups[0].member_by_key(&selected_key).is_none());
    }

    #[test]
    fn an_unfetched_owner_outside_the_listed_folders_is_not_pending() {
        let mut state = default_app_state();
        let mut a = subscription("sA");
        a.group_id = Some("g-a".into());
        let mut other = subscription("sOther");
        other.group_id = Some("g-other".into());
        state.subscriptions = vec![a, other];
        state.groups.push(crate::state::Group {
            id: "g-other".into(),
            name: "Other".into(),
            sub_id: Some("sOther".into()),
        });
        let saved = profile("saved", "vless://u@twin.example:443?type=tcp#Twin");
        let identity = ProfileIdentity::from_profile(&saved);
        let selected_key = identity.deterministic_key();
        let mut twin = saved.clone();
        twin.meta_mut().id = "other-twin".into();
        twin.meta_mut().group_id = "g-other".into();
        twin.meta_mut().sub_id = Some("sOther".into());
        // sA has no profiles yet, but it fetches into g-a, which is not listed.
        state.profiles = vec![twin];
        let mut group = ProxyGroup {
            membership: dynamic(&["g-other"], &[], None),
            members: vec![stored_member(&selected_key, None, &saved, Some("sA"))],
            selected_member_key: Some(selected_key.clone()),
            ..explicit_group(vec![])
        };
        assert!(
            !pending_sub_ids(&state, &group).contains(&"sA"),
            "an owner fetching into an unlisted folder is not pending"
        );
        let outcome = resolve_proxy_group_members(&state, &group).unwrap();
        assert!(outcome.members.iter().all(|m| m.key != selected_key));
        let twin_member = outcome
            .members
            .iter()
            .find(|m| m.profile_id.as_deref() == Some("other-twin"))
            .unwrap();
        assert_ne!(twin_member.key, selected_key);
        group.members = outcome.members;
        state.proxy_groups = vec![group];
        fixup_proxy_groups(&mut state);
        assert!(state.proxy_groups[0].member_by_key(&selected_key).is_none());
    }

    #[test]
    fn a_selected_anchor_survives_its_live_unbuildable_owner() {
        let mut state = default_app_state();
        state.subscriptions.push(subscription("sA"));
        let hop = profile("hop", "hysteria2://pw@h.example:443?hysteria2port=443#H");
        let saved = profile("saved", "vless://u@twin.example:443?type=tcp#Twin");
        let identity = ProfileIdentity::from_profile(&saved);
        let selected_key = identity.deterministic_key();
        let mut original = saved.clone();
        original.meta_mut().id = "a-orig".into();
        original.meta_mut().group_id = "g-main".into();
        original.meta_mut().sub_id = Some("sA".into());
        original.meta_mut().via = Some("hop".into());
        // Same-subscription identity twin, also unbuildable at first.
        let mut twin = original.clone();
        twin.meta_mut().id = "a-twin".into();
        state.profiles = vec![hop, original, twin];
        let group = ProxyGroup {
            membership: dynamic(&["g-main"], &["sA"], None),
            members: vec![stored_member(
                &selected_key,
                Some("a-orig"),
                &saved,
                Some("sA"),
            )],
            selected_member_key: Some(selected_key.clone()),
            ..explicit_group(vec![])
        };
        state.proxy_groups = vec![group];

        fixup_proxy_groups(&mut state);
        assert_eq!(
            state.proxy_groups[0]
                .member_by_key(&selected_key)
                .expect("anchor kept")
                .profile_id
                .as_deref(),
            Some("a-orig"),
            "the live profile stays on the anchor and keeps its key reserved"
        );

        // Repair only the twin: it must not inherit the selected credentials.
        state
            .profiles
            .iter_mut()
            .find(|p| p.meta().id == "a-twin")
            .unwrap()
            .meta_mut()
            .via = None;
        fixup_proxy_groups(&mut state);
        let fixed = &state.proxy_groups[0];
        assert_eq!(
            fixed.selected_member_key.as_deref(),
            Some(selected_key.as_str())
        );
        assert_eq!(
            fixed
                .member_by_key(&selected_key)
                .unwrap()
                .profile_id
                .as_deref(),
            Some("a-orig")
        );
        assert!(
            fixed
                .members
                .iter()
                .filter(|m| m.profile_id.as_deref() == Some("a-twin"))
                .all(|m| m.key != selected_key),
            "the same-owner twin never takes the selected key"
        );

        // The original becomes buildable: the selection recovers to it.
        state
            .profiles
            .iter_mut()
            .find(|p| p.meta().id == "a-orig")
            .unwrap()
            .meta_mut()
            .via = None;
        fixup_proxy_groups(&mut state);
        assert_eq!(
            state.proxy_groups[0]
                .member_by_key(&selected_key)
                .unwrap()
                .profile_id
                .as_deref(),
            Some("a-orig")
        );
    }

    #[test]
    fn a_moved_selected_profile_keeps_its_key_from_a_same_owner_twin() {
        let mut state = default_app_state();
        state.subscriptions.push(subscription("sA"));
        state.groups.push(crate::state::Group {
            id: "g-other".into(),
            name: "Other".into(),
            sub_id: None,
        });
        let saved = profile("saved", "vless://u@twin.example:443?type=tcp#Twin");
        let identity = ProfileIdentity::from_profile(&saved);
        let selected_key = identity.deterministic_key();
        let mut moved = saved.clone();
        moved.meta_mut().group_id = "g-other".into();
        moved.meta_mut().sub_id = Some("sA".into());
        // Same owner and identity, but a different profile id.
        let mut twin = saved.clone();
        twin.meta_mut().id = "a-twin".into();
        twin.meta_mut().group_id = "g-main".into();
        twin.meta_mut().sub_id = Some("sA".into());
        state.profiles = vec![moved, twin];
        let group = ProxyGroup {
            membership: dynamic(&["g-main"], &[], None),
            members: vec![stored_member(
                &selected_key,
                Some("saved"),
                &saved,
                Some("sA"),
            )],
            selected_member_key: Some(selected_key.clone()),
            ..explicit_group(vec![])
        };
        state.proxy_groups = vec![group];

        fixup_proxy_groups(&mut state);
        let fixed = &state.proxy_groups[0];
        assert_eq!(
            fixed
                .member_by_key(&selected_key)
                .unwrap()
                .profile_id
                .as_deref(),
            Some("saved"),
            "the exact live binding survives"
        );
        assert!(
            resolve_proxy_group_members(&state, fixed)
                .unwrap()
                .members
                .iter()
                .find(|m| m.key == selected_key)
                .unwrap()
                .preserved,
            "the moved profile is preserved as non-runnable"
        );
        assert!(
            fixed
                .members
                .iter()
                .filter(|m| m.profile_id.as_deref() == Some("a-twin"))
                .all(|m| m.key != selected_key),
            "the same-owner twin never takes the key"
        );

        // The original returns to the folder: it reclaims its own key.
        state
            .profiles
            .iter_mut()
            .find(|p| p.meta().id == "saved")
            .unwrap()
            .meta_mut()
            .group_id = "g-main".into();
        fixup_proxy_groups(&mut state);
        assert_eq!(
            state.proxy_groups[0]
                .selected_member()
                .unwrap()
                .profile_id
                .as_deref(),
            Some("saved")
        );
    }

    #[test]
    fn explicit_materialization_binds_the_member_to_its_recorded_subscription() {
        let mut state = default_app_state();
        state.subscriptions.push(subscription("sA"));
        state.subscriptions.push(subscription("sB"));
        let base = profile("base", "vless://u@twin.example:443?type=tcp#Twin");
        let mut foreign = base.clone();
        foreign.meta_mut().id = "a-sB".into();
        foreign.meta_mut().sub_id = Some("sB".into());
        let mut own = base.clone();
        own.meta_mut().id = "z-sA".into();
        own.meta_mut().sub_id = Some("sA".into());
        state.profiles = vec![foreign, own];
        let group = explicit_group(vec![stored_member("k", None, &base, Some("sA"))]);
        assert_eq!(
            resolve_explicit(&state, &group, false).members[0]
                .profile_id
                .as_deref(),
            Some("z-sA"),
            "the recorded owner wins over a look-alike twin"
        );
        // An authoritative explicit id still wins over ownership.
        let pinned = explicit_group(vec![stored_member("k", Some("a-sB"), &base, Some("sA"))]);
        assert_eq!(
            resolve_explicit(&state, &pinned, false).members[0]
                .profile_id
                .as_deref(),
            Some("a-sB")
        );
        // Legacy unowned members keep the anywhere fallback.
        let legacy = explicit_group(vec![stored_member("k", None, &base, None)]);
        assert!(
            resolve_explicit(&state, &legacy, false).members[0]
                .profile_id
                .is_some()
        );
    }

    #[test]
    fn folder_admitted_profiles_keep_their_subscription_ownership() {
        let mut state = default_app_state();
        state.subscriptions.push(subscription("s1"));
        state.subscriptions.push(subscription("s2"));
        let mut a = profile("a", "vless://u@owner.example:443?type=tcp#Owner");
        a.meta_mut().group_id = "g-main".into();
        a.meta_mut().sub_id = Some("s1".into());
        let mut twin = a.clone();
        twin.meta_mut().id = "z-twin".into();
        twin.meta_mut().sub_id = Some("s2".into());
        state.profiles = vec![a.clone(), twin];
        let mut group = ProxyGroup {
            // s1 is admitted through the folder only, never named directly.
            membership: dynamic(&["g-main"], &[], None),
            ..explicit_group(vec![])
        };
        let outcome = resolve_proxy_group_members(&state, &group).unwrap();
        let owner = outcome
            .members
            .iter()
            .find(|m| m.profile_id.as_deref() == Some("a"))
            .unwrap();
        assert_eq!(
            owner.source_sub_id.as_deref(),
            Some("s1"),
            "a folder-admitted profile keeps its subscription ownership"
        );

        // The owner is unfetched on restore: the s2 twin must not inherit its
        // saved key through the identity fallback.
        group.members = vec![ProxyGroupMember {
            key: "saved".into(),
            profile_id: None,
            identity: owner.identity.clone(),
            source_tag: None,
            source_sub_id: Some("s1".into()),
            withdrawn: false,
            preserved: false,
        }];
        group.selected_member_key = Some("saved".into());
        state.proxy_groups = vec![group];
        state.profiles.retain(|p| p.meta().id != "a");
        fixup_proxy_groups(&mut state);
        let fixed = &state.proxy_groups[0];
        assert!(
            fixed
                .member_by_key("saved")
                .is_none_or(|m| m.profile_id.is_none()),
            "the foreign twin never takes the saved key"
        );
    }

    #[test]
    fn unfetched_subscription_selection_survives_mixed_source_fixups() {
        let mut state = default_app_state();
        state.subscriptions.push(subscription("s1"));
        let mut in_folder = profile("f", "vless://u@f.example:443?type=tcp#Folder");
        in_folder.meta_mut().group_id = "g-main".into();
        let gone = profile("gone", "vless://u@gone.example:443?type=tcp#Gone");
        state.profiles = vec![in_folder];
        let mut group = ProxyGroup {
            membership: dynamic(&["g-main"], &["s1"], None),
            ..explicit_group(vec![])
        };
        group.members = vec![ProxyGroupMember {
            key: "sub-key".into(),
            profile_id: Some("gone".into()),
            identity: ProfileIdentity::from_profile(&gone),
            source_tag: None,
            withdrawn: false,
            source_sub_id: None,
            preserved: false,
        }];
        group.selected_member_key = Some("sub-key".into());
        state.proxy_groups = vec![group];

        // Backup restore: the folder source resolves a member, the
        // subscription is not fetched yet.
        fixup_proxy_groups(&mut state);
        let fixed = &state.proxy_groups[0];
        assert!(
            fixed
                .members
                .iter()
                .any(|m| m.profile_id.as_deref() == Some("f")),
            "the fetched source still resolves"
        );
        let kept = fixed
            .member_by_key("sub-key")
            .expect("selection member kept");
        assert_eq!(kept.profile_id, None, "kept unresolved, not redirected");
        assert_eq!(fixed.selected_member_key.as_deref(), Some("sub-key"));

        // Edit (rename) validates the preserved selection as a listed member.
        let mut edited = fixed.clone();
        edited.name = "Renamed".into();
        validate_proxy_group(&state, &edited, Some(fixed)).unwrap();

        // Refetch: the provider re-creates the profile under a new id.
        let mut fetched = gone.clone();
        fetched.meta_mut().id = "sub-new".into();
        fetched.meta_mut().group_id = "g-main".into();
        fetched.meta_mut().sub_id = Some("s1".into());
        state.profiles.push(fetched);
        fixup_proxy_groups(&mut state);
        let refreshed = &state.proxy_groups[0];
        assert_eq!(refreshed.selected_member_key.as_deref(), Some("sub-key"));
        assert_eq!(
            refreshed.selected_member().unwrap().profile_id.as_deref(),
            Some("sub-new"),
            "the selection follows the re-created profile, not a look-alike"
        );
    }

    #[test]
    fn unfetched_preservation_skips_removed_and_excluded_members() {
        let mut state = default_app_state();
        state.subscriptions.push(subscription("s1"));
        // Live but unbuildable on this Xray group, and live outside every source.
        let h = profile("h", "hysteria2://pw@h.example:443?hysteria2port=443#H");
        let mut removed = profile("removed", "vless://u@rem.example:443?type=tcp#Removed");
        removed.meta_mut().group_id = "g-other".into();
        state.profiles = vec![h.clone(), removed.clone()];
        let never_seen = profile("never", "vless://u@never.example:443?type=tcp#Never");
        let stored = |key: &str, profile_id: Option<&str>, p: &Profile| ProxyGroupMember {
            key: key.into(),
            profile_id: profile_id.map(str::to_string),
            identity: ProfileIdentity::from_profile(p),
            source_tag: None,
            withdrawn: false,
            source_sub_id: None,
            preserved: false,
        };
        let group = ProxyGroup {
            membership: dynamic(&["g-main"], &["s1"], None),
            members: vec![
                stored("excl", Some("h"), &h),
                stored("removed", None, &removed),
                stored("kept", None, &never_seen),
            ],
            ..explicit_group(vec![])
        };
        state.proxy_groups = vec![group];
        let outcome = resolve_proxy_group_members(&state, &state.proxy_groups[0]).unwrap();
        assert!(
            outcome.excluded.iter().any(|e| e.profile_id == "h"),
            "the excluded profile is reported as excluded"
        );
        fixup_proxy_groups(&mut state);
        let fixed = &state.proxy_groups[0];
        let keys: Vec<&str> = fixed.members.iter().map(|m| m.key.as_str()).collect();
        assert!(
            !keys.contains(&"excl"),
            "an excluded live profile is not kept: {keys:?}"
        );
        assert!(
            !keys.contains(&"removed"),
            "a removed profile is not kept: {keys:?}"
        );
        assert!(
            keys.contains(&"kept"),
            "a truly unfetched member is kept: {keys:?}"
        );
    }

    #[test]
    fn a_foreign_identity_twin_does_not_cancel_a_pending_member() {
        let mut state = default_app_state();
        state.subscriptions.push(subscription("s1"));
        state.subscriptions.push(subscription("s2"));
        // s2 fetched an identity twin Xray cannot build; s1 has not fetched yet.
        let mut twin = profile(
            "h",
            "hysteria2://pw@twin.example:443?hysteria2port=443#Twin",
        );
        twin.meta_mut().group_id = "g-main".into();
        twin.meta_mut().sub_id = Some("s2".into());
        state.profiles = vec![twin.clone()];
        let group = ProxyGroup {
            membership: dynamic(&["g-main"], &["s1", "s2"], None),
            members: vec![
                stored_member("pend", None, &twin, Some("s1")),
                stored_member("own", None, &twin, Some("s2")),
            ],
            selected_member_key: Some("pend".into()),
            ..explicit_group(vec![])
        };
        state.proxy_groups = vec![group];
        fixup_proxy_groups(&mut state);
        let fixed = &state.proxy_groups[0];
        let kept = fixed
            .member_by_key("pend")
            .expect("the pending member keeps its snapshot");
        assert_eq!(kept.profile_id, None);
        assert_eq!(fixed.selected_member_key.as_deref(), Some("pend"));
        assert!(
            fixed.member_by_key("own").is_none(),
            "an excluded twin from the member's own source still kills it"
        );
    }

    fn stored_member(
        key: &str,
        profile_id: Option<&str>,
        p: &Profile,
        source_sub_id: Option<&str>,
    ) -> ProxyGroupMember {
        ProxyGroupMember {
            key: key.into(),
            profile_id: profile_id.map(str::to_string),
            identity: ProfileIdentity::from_profile(p),
            source_tag: None,
            source_sub_id: source_sub_id.map(str::to_string),
            withdrawn: false,
            preserved: false,
        }
    }

    #[test]
    fn two_subscriptions_fetch_in_either_order_without_redirecting_the_selection() {
        for first in ["s1", "s2"] {
            let mut state = default_app_state();
            state.subscriptions.push(subscription("s1"));
            state.subscriptions.push(subscription("s2"));
            let mut folder = profile("f", "vless://u@f.example:443?type=tcp#Folder");
            folder.meta_mut().group_id = "g-main".into();
            state.profiles = vec![folder];
            let owner = profile("owner", "vless://u@twin.example:443?type=tcp#Twin");
            let mut group = ProxyGroup {
                membership: dynamic(&["g-main"], &["s1", "s2"], None),
                ..explicit_group(vec![])
            };
            group.members = vec![
                stored_member("k1", Some("gone1"), &owner, Some("s1")),
                stored_member("k2", Some("gone2"), &owner, Some("s2")),
            ];
            group.selected_member_key = Some("k1".into());
            state.proxy_groups = vec![group];

            // First refresh offers an identity twin under one source.
            let mut twin = owner.clone();
            twin.meta_mut().id = format!("{first}-twin");
            twin.meta_mut().group_id = "g-main".into();
            twin.meta_mut().sub_id = Some(first.into());
            state.profiles.push(twin.clone());
            fixup_proxy_groups(&mut state);
            let fixed = &state.proxy_groups[0];
            assert_eq!(fixed.selected_member_key.as_deref(), Some("k1"), "{first}");
            if first == "s2" {
                // s1 is still pending: its key must not move to the s2 twin.
                assert_eq!(fixed.member_by_key("k1").unwrap().profile_id, None);
                let twin_member = fixed
                    .members
                    .iter()
                    .find(|m| m.profile_id.as_deref() == Some(twin.meta().id.as_str()))
                    .unwrap();
                assert_ne!(twin_member.key, "k1");
            }

            // Second refresh brings the selected member's own source.
            let owner_sub = if first == "s1" { "s2" } else { "s1" };
            let mut own = owner.clone();
            own.meta_mut().id = "owner-new".into();
            own.meta_mut().group_id = "g-main".into();
            own.meta_mut().sub_id = Some(owner_sub.into());
            state.profiles.push(own);
            fixup_proxy_groups(&mut state);
            let fixed = &state.proxy_groups[0];
            assert_eq!(fixed.selected_member_key.as_deref(), Some("k1"), "{first}");
            // Once the selected member's own source is fetched its key rebinds
            // there; the other source's twin never takes it.
            let expected = if first == "s1" {
                "s1-twin"
            } else {
                "owner-new"
            };
            assert_eq!(
                fixed.selected_member().unwrap().profile_id.as_deref(),
                Some(expected),
                "the selection stays on its own source ({first})"
            );
        }
    }

    #[test]
    fn ownership_binds_recreated_identity_twins_to_their_own_subscription() {
        // Both subscriptions re-created the same server under new ids before a
        // fixup: the stored member's source ownership decides, not id order.
        for (s1_id, s2_id) in [("z-s1", "a-s2"), ("a-s1", "z-s2")] {
            let mut state = default_app_state();
            state.subscriptions.push(subscription("s1"));
            state.subscriptions.push(subscription("s2"));
            let base = profile("base", "vless://u@twin.example:443?type=tcp#Twin");
            let identity = ProfileIdentity::from_profile(&base);
            let mut s1_profile = base.clone();
            s1_profile.meta_mut().id = s1_id.into();
            s1_profile.meta_mut().sub_id = Some("s1".into());
            s1_profile.meta_mut().group_id = "g-main".into();
            let mut s2_profile = base.clone();
            s2_profile.meta_mut().id = s2_id.into();
            s2_profile.meta_mut().sub_id = Some("s2".into());
            s2_profile.meta_mut().group_id = "g-main".into();
            assert_eq!(
                ProfileIdentity::from_profile(&s1_profile),
                ProfileIdentity::from_profile(&s2_profile)
            );
            state.profiles = vec![s1_profile, s2_profile];
            let mut group = ProxyGroup {
                membership: dynamic(&[], &["s1", "s2"], None),
                ..explicit_group(vec![])
            };
            group.members = vec![
                ProxyGroupMember {
                    key: "k1".into(),
                    profile_id: None,
                    identity: identity.clone(),
                    source_tag: None,
                    source_sub_id: Some("s1".into()),
                    withdrawn: false,
                    preserved: false,
                },
                ProxyGroupMember {
                    key: "k2".into(),
                    profile_id: None,
                    identity,
                    source_tag: None,
                    source_sub_id: Some("s2".into()),
                    withdrawn: false,
                    preserved: false,
                },
            ];
            group.selected_member_key = Some("k1".into());
            state.proxy_groups = vec![group];
            fixup_proxy_groups(&mut state);
            let fixed = &state.proxy_groups[0];
            assert_eq!(
                fixed.member_by_key("k1").unwrap().profile_id.as_deref(),
                Some(s1_id),
                "k1 stays with s1 ({s1_id} vs {s2_id})"
            );
            assert_eq!(
                fixed.member_by_key("k2").unwrap().profile_id.as_deref(),
                Some(s2_id),
                "k2 stays with s2 ({s1_id} vs {s2_id})"
            );
            assert_eq!(
                fixed.selected_member().unwrap().profile_id.as_deref(),
                Some(s1_id)
            );
        }
    }

    #[test]
    fn pending_members_stay_within_the_member_cap_and_reserve_the_selection() {
        let mut state = default_app_state();
        state.subscriptions.push(subscription("s1"));
        state.profiles = (0..MAX_PROXY_GROUP_MEMBERS)
            .map(|i| {
                let mut p = profile(
                    &format!("p{i}"),
                    &format!("vless://u@a{i}.example:443?type=tcp#Node {i}"),
                );
                p.meta_mut().group_id = "g-main".into();
                p
            })
            .collect();
        let pending = profile("pend", "vless://u@pending.example:443?type=tcp#Pending");
        let other = profile("other", "vless://u@other.example:443?type=tcp#Other");
        let mut group = ProxyGroup {
            membership: dynamic(&["g-main"], &["s1"], None),
            members: vec![
                stored_member("sel-key", None, &pending, Some("s1")),
                stored_member("other-key", None, &other, Some("s1")),
            ],
            selected_member_key: Some("sel-key".into()),
            ..explicit_group(vec![])
        };
        let outcome = resolve_proxy_group_members(&state, &group).unwrap();
        assert!(outcome.truncated);
        assert_eq!(outcome.members.len(), MAX_PROXY_GROUP_MEMBERS);
        assert!(outcome.members.iter().any(|m| m.key == "sel-key"));
        assert!(
            !outcome.members.iter().any(|m| m.key == "other-key"),
            "a non-selected pending member yields to the cap"
        );
        let keys: HashSet<&str> = outcome.members.iter().map(|m| m.key.as_str()).collect();
        assert_eq!(
            keys.len(),
            outcome.members.len(),
            "no duplicate member keys"
        );

        // The persisted fixup stays valid and saveable.
        group.members = outcome.members;
        state.proxy_groups = vec![group.clone()];
        fixup_proxy_groups(&mut state);
        let fixed = &state.proxy_groups[0];
        assert_eq!(fixed.members.len(), MAX_PROXY_GROUP_MEMBERS);
        validate_proxy_group(&state, fixed, Some(&group)).unwrap();
    }

    #[test]
    fn selected_live_member_beyond_the_cap_displaces_the_sorted_tail() {
        let mut state = default_app_state();
        state.profiles = (0..MAX_PROXY_GROUP_MEMBERS + 1)
            .map(|i| {
                let mut p = profile(
                    &format!("p{i:02}"),
                    &format!("vless://u@a{i:02}.example:443?type=tcp#Node {i:02}"),
                );
                p.meta_mut().group_id = "g-main".into();
                p
            })
            .collect();
        // The selected member's profile sorts last, past the cap.
        let selected = state
            .profiles
            .iter()
            .max_by(|a, b| ProfileIdentity::from_profile(a).cmp(&ProfileIdentity::from_profile(b)))
            .unwrap()
            .clone();
        let mut group = ProxyGroup {
            membership: dynamic(&["g-main"], &[], None),
            members: vec![stored_member(
                "sel-key",
                Some(selected.meta().id.as_str()),
                &selected,
                None,
            )],
            selected_member_key: Some("sel-key".into()),
            ..explicit_group(vec![])
        };
        let outcome = resolve_proxy_group_members(&state, &group).unwrap();
        assert!(outcome.truncated);
        assert_eq!(outcome.members.len(), MAX_PROXY_GROUP_MEMBERS);
        let chosen = outcome
            .members
            .iter()
            .find(|m| m.key == "sel-key")
            .expect("the selected member survives the cap");
        assert_eq!(
            chosen.profile_id.as_deref(),
            Some(selected.meta().id.as_str())
        );
        // The deterministic policy drops the sorted tail (the 64th), not the
        // selection.
        let sorted_tail = state
            .profiles
            .iter()
            .filter(|p| p.meta().id != selected.meta().id)
            .max_by(|a, b| ProfileIdentity::from_profile(a).cmp(&ProfileIdentity::from_profile(b)))
            .unwrap();
        assert!(
            !outcome
                .members
                .iter()
                .any(|m| m.profile_id.as_deref() == Some(sorted_tail.meta().id.as_str())),
            "the lowest-priority non-selected candidate is the one dropped"
        );

        // The persisted group stays saveable and routable.
        group.members = outcome.members;
        state.proxy_groups = vec![group.clone()];
        validate_proxy_group(&state, &group, None).unwrap();
        let errors = proxy_group_target_errors(&state);
        assert!(errors.is_empty(), "{errors:?}");
    }

    #[test]
    fn folder_owner_pending_protects_the_deterministic_key_from_a_listed_twin() {
        let mut state = default_app_state();
        state.subscriptions.push(subscription("sA"));
        state.subscriptions.push(subscription("sB"));
        // The folder is owned by sA, which the group never lists directly.
        state.groups.push(crate::state::Group {
            id: "g-owned".into(),
            name: "Owned".into(),
            sub_id: Some("sA".into()),
        });
        let base = profile("base", "vless://u@twin.example:443?type=tcp#Twin");
        let identity = ProfileIdentity::from_profile(&base);
        let pending_key = identity.deterministic_key();
        // B is directly listed and fetched, with the same identity.
        let mut b = base.clone();
        b.meta_mut().id = "b".into();
        b.meta_mut().group_id = "g-main".into();
        b.meta_mut().sub_id = Some("sB".into());
        state.profiles = vec![b];
        let mut group = ProxyGroup {
            membership: dynamic(&["g-owned"], &["sB"], None),
            ..explicit_group(vec![])
        };
        group.members = vec![ProxyGroupMember {
            key: pending_key.clone(),
            profile_id: None,
            identity,
            source_tag: None,
            source_sub_id: None,
            withdrawn: false,
            preserved: false,
        }];
        group.selected_member_key = Some(pending_key.clone());
        let outcome = resolve_proxy_group_members(&state, &group).unwrap();
        let twin = outcome
            .members
            .iter()
            .find(|m| m.profile_id.as_deref() == Some("b"))
            .unwrap();
        assert_ne!(
            twin.key, pending_key,
            "the twin must not regenerate the pending member's deterministic key"
        );
        assert!(
            outcome.members.iter().any(|m| m.key == pending_key),
            "the pending member keeps its key"
        );
    }

    #[test]
    fn selected_beyond_cap_binds_its_own_subscription_twin() {
        // Two subscriptions re-create the same ProfileIdentity. Whichever twin
        // sorts first, the selected member owned by s1 must map to s1 and fit
        // under the cap.
        for (s1_id, s2_id) in [("z-s1", "a-s2"), ("a-s1", "z-s2")] {
            let mut state = default_app_state();
            state.subscriptions.push(subscription("s1"));
            state.subscriptions.push(subscription("s2"));
            let base = profile("base", "vless://u@z.example:443?type=tcp#Twin");
            let identity = ProfileIdentity::from_profile(&base);
            let mut profiles: Vec<Profile> = (0..MAX_PROXY_GROUP_MEMBERS - 1)
                .map(|i| {
                    let mut p = profile(
                        &format!("f{i:02}"),
                        &format!("vless://u@a{i:02}.example:443?type=tcp#Node {i:02}"),
                    );
                    p.meta_mut().group_id = "g-main".into();
                    p
                })
                .collect();
            let mut s1_profile = base.clone();
            s1_profile.meta_mut().id = s1_id.into();
            s1_profile.meta_mut().sub_id = Some("s1".into());
            s1_profile.meta_mut().group_id = "g-main".into();
            let mut s2_profile = base.clone();
            s2_profile.meta_mut().id = s2_id.into();
            s2_profile.meta_mut().sub_id = Some("s2".into());
            s2_profile.meta_mut().group_id = "g-main".into();
            assert_eq!(
                ProfileIdentity::from_profile(&s1_profile),
                ProfileIdentity::from_profile(&s2_profile)
            );
            profiles.push(s1_profile);
            profiles.push(s2_profile);
            state.profiles = profiles;
            let mut group = ProxyGroup {
                membership: dynamic(&["g-main"], &["s1", "s2"], None),
                ..explicit_group(vec![])
            };
            group.members = vec![ProxyGroupMember {
                key: "k1".into(),
                profile_id: None,
                identity,
                source_tag: None,
                source_sub_id: Some("s1".into()),
                withdrawn: false,
                preserved: false,
            }];
            group.selected_member_key = Some("k1".into());
            let outcome = resolve_proxy_group_members(&state, &group).unwrap();
            assert_eq!(outcome.members.len(), MAX_PROXY_GROUP_MEMBERS);
            assert!(outcome.truncated);
            let chosen = outcome
                .members
                .iter()
                .find(|m| m.key == "k1")
                .unwrap_or_else(|| panic!("selection kept ({s1_id} vs {s2_id})"));
            assert_eq!(
                chosen.profile_id.as_deref(),
                Some(s1_id),
                "the selection binds its own subscription ({s1_id} vs {s2_id})"
            );
        }
    }

    #[test]
    fn dynamic_sources_are_validated() {
        let mut state = default_app_state();
        state.subscriptions.push(subscription("s1"));
        let base = explicit_group(vec![]);
        let with = |membership: ProxyGroupMembership| ProxyGroup {
            membership,
            ..base.clone()
        };
        let err =
            validate_proxy_group(&state, &with(dynamic(&["g-gone"], &[], None)), None).unwrap_err();
        assert!(err.contains("folder not found: g-gone"), "{err}");
        let err =
            validate_proxy_group(&state, &with(dynamic(&[], &["s-gone"], None)), None).unwrap_err();
        assert!(err.contains("subscription not found: s-gone"), "{err}");
        let err = validate_proxy_group(
            &state,
            &with(dynamic(&["g-main", "g-main"], &[], None)),
            None,
        )
        .unwrap_err();
        assert!(err.contains("duplicate"), "{err}");
        let err = validate_proxy_group(&state, &with(dynamic(&[], &[], None)), None).unwrap_err();
        assert!(err.contains("at least one"), "{err}");
        assert!(
            validate_proxy_group(&state, &with(dynamic(&["g-main"], &["s1"], None)), None).is_ok()
        );

        // A provider-owned group may only read its own subscription.
        let mut provider = with(dynamic(&["g-main"], &[], None));
        provider.origin = ProxyGroupOrigin::Subscription {
            sub_id: "s1".into(),
            source_tag: None,
        };
        let err = validate_proxy_group(&state, &provider, None).unwrap_err();
        assert!(err.contains("own subscription"), "{err}");
        provider.membership = dynamic(&[], &["s1"], None);
        assert!(validate_proxy_group(&state, &provider, None).is_ok());
        state.subscriptions.push(subscription("s2"));
        provider.membership = dynamic(&[], &["s1", "s2"], None);
        let err = validate_proxy_group(&state, &provider, None).unwrap_err();
        assert!(err.contains("own subscription"), "{err}");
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
            membership: ProxyGroupMembership::Dynamic {
                folder_ids: vec!["g2".into()],
                sub_ids: vec![],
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
            source_sub_id: None,
            preserved: false,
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
            membership: ProxyGroupMembership::Dynamic {
                folder_ids: vec!["g-gone".into()],
                sub_ids: vec![],
                filter: None,
            },
            ..explicit_group(vec![])
        };
        let sub_group = ProxyGroup {
            id: "pg-s".into(),
            membership: ProxyGroupMembership::Dynamic {
                folder_ids: vec![],
                sub_ids: vec!["s-gone".into()],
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
