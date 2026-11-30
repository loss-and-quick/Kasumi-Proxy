//! Native proxy groups for Xray and sing-box.
//!
//! A [`ProxyGroup`] is a selectable or latency-tested collection of member profiles
//! executed natively by the chosen [`CoreEngine`]. Groups can serve as the global
//! active target ([`ActiveTarget::ProxyGroup`]) or as the target of individual
//! routing rules ([`RouteTarget::ProxyGroup`]).

use serde::{Deserialize, Serialize};

use crate::chain::chain_hops;
use crate::core::{
    can_profile_build_on_engine, chain_forced_core, core_conflict, rule_target_fallback,
};
use crate::enums::CoreEngine;
use crate::profile::{Profile, Protocol};
use crate::singbox_import::ImportedGroup;
use crate::state::{AppState, Group, Subscription};

/// Bound on total proxy groups permitted in state.
pub const MAX_PROXY_GROUPS: usize = 64;
/// Bound on user-visible group name length.
pub const MAX_PROXY_GROUP_NAME_LEN: usize = 128;
/// Bound on group IDs and member keys.
pub const MAX_PROXY_GROUP_KEY_LEN: usize = 64;

/// Why a proxy group can't be started as the active target yet.
pub const GROUP_START_UNAVAILABLE: &str = "a proxy group can't be started yet: its member selection needs the core control API, \
     which isn't wired up";

/// Prefix for native outbound tags allocated for per-rule profile route targets
/// in core configs. Distinct from the hop namespace so a route target can never
/// be mistaken for (or collapse onto) one of its own chain hops.
pub const KS_ROUTE_TARGET_TAG_PREFIX: &str = "ks-route-target:";

/// Prefix for native outbound tags allocated for proxy groups in core configs.
pub const KS_GROUP_TAG_PREFIX: &str = "ks-group:";
/// Prefix for native outbound tags allocated for group member profiles.
pub const KS_MEMBER_TAG_PREFIX: &str = "ks-grp-node:";
/// Prefix for native outbound tags allocated for the chain hops of group members.
pub const KS_HOP_TAG_PREFIX: &str = "ks-grp-hop:";

/// A 16-hex digest of length-framed string components.
fn stable_hash(parts: &[&str]) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update((part.len() as u64).to_le_bytes());
        hasher.update(part.as_bytes());
    }
    let full = format!("{:x}", hasher.finalize());
    full[..16].to_string()
}

/// The native outbound tag of a proxy group's own construct (a sing-box
/// selector/urltest or an Xray balancer).
///
/// Xray balancer selectors and observatory subjects match outbound tags by
/// prefix, so every native tag is fixed-width and ends in a colon: no tag can be
/// a prefix of another, and an exact tag names exactly one outbound. The digest
/// is over the group id alone — never a profile UUID, name, position or selection.
/// A group's members carry the same digest in [`native_member_tag`], which keeps
/// a config readable as belonging together.
pub fn native_group_tag(group_id: &str) -> String {
    format!("{KS_GROUP_TAG_PREFIX}{}:", stable_hash(&[group_id]))
}

/// The native outbound tag of a group member, from its group id and member key.
pub fn native_member_tag(group_id: &str, member_key: &str) -> String {
    format!(
        "{KS_MEMBER_TAG_PREFIX}{}:{}:",
        stable_hash(&[group_id]),
        stable_hash(&[member_key])
    )
}

/// The native outbound tag of a proxy-chain hop shared by group members. A hop
/// is not a group member and has no member key, and its profile UUID or name
/// must not reach the config (a subscription refresh that re-creates either
/// would then read as a config change), so it is identified by what it dials: the
/// digest of its built outbound without the tag. Two hops with the same content
/// are one outbound.
pub fn native_hop_tag(outbound: &serde_json::Value) -> String {
    let mut ob = outbound.clone();
    if let Some(o) = ob.as_object_mut() {
        o.remove("tag");
    }
    format!("{KS_HOP_TAG_PREFIX}{}:", stable_hash(&[&ob.to_string()]))
}

pub fn native_route_target_tag(chain_outbounds: &[serde_json::Value]) -> String {
    let mut parts: Vec<String> = Vec::new();
    for ob in chain_outbounds {
        let mut o = ob.clone();
        if let Some(obj) = o.as_object_mut() {
            obj.remove("tag");
        }
        parts.push(o.to_string());
    }
    format!(
        "{KS_ROUTE_TARGET_TAG_PREFIX}{}:",
        stable_hash(&parts.iter().map(String::as_str).collect::<Vec<_>>())
    )
}

/// Proxy-group limits exposed to clients without duplicating domain constants.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub struct ProxyGroupLimits {
    pub max_groups: usize,
    pub max_name_len: usize,
}

pub fn proxy_group_limits() -> ProxyGroupLimits {
    ProxyGroupLimits {
        max_groups: MAX_PROXY_GROUPS,
        max_name_len: MAX_PROXY_GROUP_NAME_LEN,
    }
}

/// Derive a bounded group ID from a subscription ID and source tag tuple.
pub fn deterministic_sub_group_id(sub_id: &str, source_tag: &str) -> String {
    format!(
        "pg-{}",
        stable_hash(&["proxy-group-id-v1", sub_id, source_tag])
    )
}

/// The globally active proxy target: a single profile or a proxy group.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, specta::Type)]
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
            _ => None,
        }
    }

    pub fn group_id(&self) -> Option<&str> {
        match self {
            Self::ProxyGroup { id } => Some(id.as_str()),
            _ => None,
        }
    }
}

impl<'de> Deserialize<'de> for ActiveTarget {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Helper {
            String(String),
            Tagged(TaggedActiveTarget),
        }

        #[derive(Deserialize)]
        #[serde(tag = "kind", rename_all = "camelCase")]
        enum TaggedActiveTarget {
            Profile { id: String },
            ProxyGroup { id: String },
        }

        match Helper::deserialize(deserializer)? {
            Helper::String(s) => Ok(ActiveTarget::Profile { id: s }),
            Helper::Tagged(t) => match t {
                TaggedActiveTarget::Profile { id } => Ok(ActiveTarget::Profile { id }),
                TaggedActiveTarget::ProxyGroup { id } => Ok(ActiveTarget::ProxyGroup { id }),
            },
        }
    }
}

/// Destination target for a routing rule or a route's final destination.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, specta::Type)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum RouteTarget {
    /// The root active target (legacy "proxy" outbound).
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
    /// Map a legacy string outbound tag ("proxy", "direct", "block", "group:<id>", or profile ID) to a typed target.
    ///
    /// Notes on decoding:
    /// - Tags with a `"group:"` prefix are decoded into [`RouteTarget::ProxyGroup`].
    /// - An intentional/known collision: a profile literally named `"group:x"` will be decoded as
    ///   a proxy group `ProxyGroup { id: "x" }`. This is acceptable because `"group:"` is a reserved prefix.
    /// - Bare unknown IDs default to [`RouteTarget::Profile`].
    pub fn from_legacy_tag(tag: &str) -> Self {
        let trimmed = tag.trim();
        match trimmed {
            "proxy" | "active" | "" => Self::Active,
            "direct" => Self::Direct,
            "block" => Self::Block,
            other => {
                if let Some(id) = other.strip_prefix("group:") {
                    Self::ProxyGroup { id: id.to_string() }
                } else {
                    Self::Profile {
                        id: other.to_string(),
                    }
                }
            }
        }
    }

    /// Portable string representation for legacy wire formats, routes, and configs.
    pub fn legacy_tag(&self) -> String {
        match self {
            Self::Active => "proxy".to_string(),
            Self::Direct => "direct".to_string(),
            Self::Block => "block".to_string(),
            Self::Profile { id } => id.clone(),
            Self::ProxyGroup { id } => format!("group:{id}"),
        }
    }

    /// True if this target represents a special core keyword (`Active`, `Direct`, or `Block`).
    pub fn is_special(&self) -> bool {
        matches!(self, Self::Active | Self::Direct | Self::Block)
    }

    /// Profile ID if this target pins to a specific profile.
    pub fn profile_id(&self) -> Option<&str> {
        match self {
            Self::Profile { id } => Some(id.as_str()),
            _ => None,
        }
    }

    /// Proxy group ID if this target points to a proxy group.
    pub fn group_id(&self) -> Option<&str> {
        match self {
            Self::ProxyGroup { id } => Some(id.as_str()),
            _ => None,
        }
    }
}

impl<'de> Deserialize<'de> for RouteTarget {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Helper {
            String(String),
            Tagged(TaggedRouteTarget),
        }

        #[derive(Deserialize)]
        #[serde(tag = "kind", rename_all = "camelCase")]
        enum TaggedRouteTarget {
            Active,
            Direct,
            Block,
            Profile { id: String },
            ProxyGroup { id: String },
        }

        match Helper::deserialize(deserializer)? {
            Helper::String(s) => Ok(RouteTarget::from_legacy_tag(&s)),
            Helper::Tagged(t) => match t {
                TaggedRouteTarget::Active => Ok(RouteTarget::Active),
                TaggedRouteTarget::Direct => Ok(RouteTarget::Direct),
                TaggedRouteTarget::Block => Ok(RouteTarget::Block),
                TaggedRouteTarget::Profile { id } => Ok(RouteTarget::Profile { id }),
                TaggedRouteTarget::ProxyGroup { id } => Ok(RouteTarget::ProxyGroup { id }),
            },
        }
    }
}

/// Stable snapshot of a profile's endpoint and identity for matching across subscription updates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub struct ProfileIdentity {
    pub protocol: Protocol,
    pub address: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    pub remarks: String,
}

impl ProfileIdentity {
    /// Extract the typed profile identity. Returns `None` for custom multi-outbound configs.
    pub fn from_profile(p: &Profile) -> Option<Self> {
        match p {
            Profile::Custom(_) => None,
            _ => Some(Self {
                protocol: p.protocol(),
                address: p.address().to_string(),
                port: p.port(),
                remarks: p.meta().remarks.clone(),
            }),
        }
    }

    /// True if the profile matches this identity snapshot.
    pub fn matches_profile(&self, p: &Profile) -> bool {
        match Self::from_profile(p) {
            Some(ref other) => self == other,
            None => false,
        }
    }

    /// Compute a deterministic 16-hex-character identity key.
    pub fn deterministic_key(&self) -> String {
        let protocol = serde_json::to_string(&self.protocol).unwrap_or_default();
        stable_hash(&[
            &protocol,
            &self.address,
            &self.port.unwrap_or(0).to_string(),
            &self.remarks,
        ])
    }

    /// Construct a placeholder identity for an unavailable or unresolved member with known remarks/tag.
    pub fn unresolved(tag: &str) -> Self {
        Self {
            protocol: Protocol::Vless,
            address: String::new(),
            port: None,
            remarks: tag.to_string(),
        }
    }
}

/// Membership mode of a proxy group.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, specta::Type, Default)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum ProxyGroupMembership {
    /// Explicit, authored member list.
    #[default]
    Explicit,
    /// Derived dynamically from profiles in a folder.
    #[serde(rename_all = "camelCase")]
    Folder {
        folder_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        filter: Option<String>,
    },
    /// Derived dynamically from profiles belonging to a subscription.
    #[serde(rename_all = "camelCase")]
    Subscription {
        sub_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        filter: Option<String>,
    },
}

/// Ownership and provenance of a proxy group.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, specta::Type)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum ProxyGroupOrigin {
    /// Created and owned by the user; structure is freely editable.
    User,
    /// Imported from a subscription (e.g. sing-box selector/urltest); structure is owned by provider.
    #[serde(rename_all = "camelCase")]
    Subscription { sub_id: String, source_tag: String },
}

/// Selection mode for a proxy group.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub enum ProxyGroupMode {
    /// Manual member selection via control plane.
    Manual,
    /// Automated latency/health selection native to the core.
    AutoLatency,
}

/// Provider-owned options imported from a sing-box selector or urltest outbound.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub struct SingboxGroupOptions {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interval: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tolerance: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idle_timeout: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interrupt_exist_connections: Option<bool>,
}

/// A member of a proxy group.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub struct ProxyGroupMember {
    /// Group-local stable identity key.
    pub key: String,
    /// Currently resolved profile ID in `state.profiles`, or `None` if temporarily unavailable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_id: Option<String>,
    /// Typed snapshot for matching across subscription refresh and recovery.
    pub identity: ProfileIdentity,
    /// Provider source tag when imported from a subscription.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_tag: Option<String>,
}

/// A native proxy group executed on Xray or sing-box.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub struct ProxyGroup {
    pub id: String,
    pub name: String,
    pub engine: CoreEngine,
    pub origin: ProxyGroupOrigin,
    pub mode: ProxyGroupMode,
    #[serde(default)]
    pub membership: ProxyGroupMembership,
    pub members: Vec<ProxyGroupMember>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected_member_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub singbox_options: Option<SingboxGroupOptions>,
}

/// Fill a blank dynamic group name from its selected folder or subscription.
/// Explicit groups and groups that already have a user-visible name are unchanged.
pub fn fill_proxy_group_name_from_source(
    group: &mut ProxyGroup,
    groups: &[Group],
    subscriptions: &[Subscription],
) {
    if !group.name.trim().is_empty() {
        return;
    }
    let source_name = match &group.membership {
        ProxyGroupMembership::Folder { folder_id, .. } => groups
            .iter()
            .find(|group| group.id == *folder_id)
            .map(|group| group.name.as_str()),
        ProxyGroupMembership::Subscription { sub_id, .. } => subscriptions
            .iter()
            .find(|subscription| subscription.id == *sub_id)
            .map(|subscription| subscription.remarks.as_str()),
        ProxyGroupMembership::Explicit => None,
    };
    let Some(source_name) = source_name.map(str::trim).filter(|name| !name.is_empty()) else {
        return;
    };
    group.name = source_name.chars().take(MAX_PROXY_GROUP_NAME_LEN).collect();
}

pub(crate) fn imported_member_key(source_tag: &str) -> String {
    if source_tag.chars().count() <= MAX_PROXY_GROUP_KEY_LEN {
        if source_tag.starts_with("tag-") {
            format!(
                "tag-r-{}",
                stable_hash(&["proxy-group-member-raw-prefix-v1", source_tag])
            )
        } else {
            source_tag.to_string()
        }
    } else {
        format!(
            "tag-h-{}",
            stable_hash(&["proxy-group-member-long-v1", source_tag])
        )
    }
}

/// Allocate bounded, domain-separated member keys, disambiguating distinct tags
/// whose bounded digests collide. Identical source tags intentionally share a key.
pub fn imported_member_keys(source_tags: &[String]) -> Vec<String> {
    allocate_imported_member_keys(source_tags, imported_member_key)
}

fn allocate_imported_member_keys(
    source_tags: &[String],
    key_for: impl Fn(&str) -> String,
) -> Vec<String> {
    use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

    let mut by_digest: BTreeMap<String, BTreeSet<&str>> = BTreeMap::new();
    for tag in source_tags {
        by_digest.entry(key_for(tag)).or_default().insert(tag);
    }
    let mut keys = HashMap::new();
    let mut used = HashSet::new();
    for (base, tags) in by_digest {
        let colliding = tags.len() > 1;
        for (index, tag) in tags.into_iter().enumerate() {
            let key = if colliding {
                (0u32..)
                    .map(|nonce| {
                        format!(
                            "tag-c-{}",
                            stable_hash(&[
                                "proxy-group-member-collision-v1",
                                tag,
                                &index.to_string(),
                                &nonce.to_string(),
                            ])
                        )
                    })
                    .find(|candidate| !used.contains(candidate))
                    .expect("a fresh salted member key")
            } else {
                base.clone()
            };
            used.insert(key.clone());
            keys.insert(tag.to_string(), key);
        }
    }
    source_tags
        .iter()
        .map(|tag| {
            keys.get(tag)
                .expect("every source tag has a member key")
                .clone()
        })
        .collect()
}

/// Truncate a provider display name at a Unicode character boundary.
pub fn truncate_proxy_group_name(name: &str) -> String {
    name.chars().take(MAX_PROXY_GROUP_NAME_LEN).collect()
}

/// Turn provider groups whose subscription no longer exists into editable user
/// groups, so malformed or partial restores remain repairable and deletable.
pub fn repair_proxy_group_ownership(state: &mut AppState) {
    for group in &mut state.proxy_groups {
        if let ProxyGroupOrigin::Subscription { sub_id, .. } = &group.origin
            && !state.subscriptions.iter().any(|sub| sub.id == *sub_id)
        {
            group.origin = ProxyGroupOrigin::User;
        }
    }
}

/// Stamp imported sing-box groups with subscription context, deterministic IDs,
/// member keys, identity snapshots, and initial selection defaults.
pub fn stamp_imported_groups(
    imported_groups: &[ImportedGroup],
    profiles: &[Profile],
    sub_id: &str,
) -> Vec<ProxyGroup> {
    let source_tags: Vec<String> = imported_groups
        .iter()
        .flat_map(|group| {
            group
                .members
                .iter()
                .map(|member| member.source_tag.clone())
                .chain(group.selector_default.iter().cloned())
        })
        .collect();
    let allocated_keys = imported_member_keys(&source_tags);
    let mut keys = std::collections::HashMap::new();
    for (tag, key) in source_tags.iter().zip(allocated_keys) {
        keys.insert(tag.as_str(), key);
    }
    imported_groups
        .iter()
        .map(|ig| {
            let id = deterministic_sub_group_id(sub_id, &ig.source_tag);
            let members: Vec<ProxyGroupMember> = ig
                .members
                .iter()
                .map(|im| {
                    let resolved = im
                        .profile_id
                        .as_deref()
                        .and_then(|pid| profiles.iter().find(|p| p.meta().id == pid))
                        .or_else(|| {
                            im.identity
                                .as_ref()
                                .and_then(|snap| profiles.iter().find(|p| snap.matches_profile(p)))
                        });
                    let (profile_id, identity) = match resolved {
                        Some(p) => (
                            Some(p.meta().id.clone()),
                            ProfileIdentity::from_profile(p)
                                .unwrap_or_else(|| ProfileIdentity::unresolved(&im.source_tag)),
                        ),
                        None => (
                            None,
                            im.identity
                                .clone()
                                .unwrap_or_else(|| ProfileIdentity::unresolved(&im.source_tag)),
                        ),
                    };
                    ProxyGroupMember {
                        key: keys
                            .get(im.source_tag.as_str())
                            .expect("every imported member has an allocated key")
                            .clone(),
                        profile_id,
                        identity,
                        source_tag: Some(im.source_tag.clone()),
                    }
                })
                .collect();

            let selected_member_key = if ig.mode == ProxyGroupMode::Manual {
                ig.selector_default
                    .as_deref()
                    .and_then(|tag| keys.get(tag).cloned())
            } else {
                None
            };

            ProxyGroup {
                id,
                name: truncate_proxy_group_name(&ig.name),
                engine: CoreEngine::SingBox,
                origin: ProxyGroupOrigin::Subscription {
                    sub_id: sub_id.to_string(),
                    source_tag: ig.source_tag.clone(),
                },
                mode: ig.mode,
                membership: ProxyGroupMembership::Explicit,
                members,
                selected_member_key,
                singbox_options: ig.options.clone(),
            }
        })
        .collect()
}

/// Structural or semantic validation error for a proxy group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProxyGroupValidationError {
    EmptyName,
    NameTooLong,
    EmptyId,
    IdTooLong,
    GroupCountLimitExceeded,
    MemberCountLimitExceeded,
    DuplicateMemberKey(String),
    EmptyMemberKey,
    MemberKeyTooLong,
    MemberProfileNotFound(String),
    MemberProfileCustom(String),
    MemberEngineMismatch {
        profile_id: String,
        group_engine: CoreEngine,
    },
    StructuralEditToSubscriptionGroup,
    AutoGroupHasSelectedMemberKey,
    SubscriptionGroupCannotHaveDynamicMembership,
    DynamicGroupMembersCannotBeSetDirectly,
    InvalidMembershipFilter,
}

impl std::fmt::Display for ProxyGroupValidationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::EmptyName => f.write_str("proxy group name cannot be empty"),
            Self::NameTooLong => write!(
                f,
                "proxy group name exceeds {MAX_PROXY_GROUP_NAME_LEN} characters"
            ),
            Self::EmptyId => f.write_str("proxy group id cannot be empty"),
            Self::IdTooLong => write!(
                f,
                "proxy group id exceeds {MAX_PROXY_GROUP_KEY_LEN} characters"
            ),
            Self::GroupCountLimitExceeded => {
                write!(f, "proxy group count limit of {MAX_PROXY_GROUPS} reached")
            }
            Self::MemberCountLimitExceeded => write!(f, "proxy group members limit exceeded"),
            Self::DuplicateMemberKey(k) => write!(f, "duplicate member key in group: \"{k}\""),
            Self::EmptyMemberKey => f.write_str("member key cannot be empty"),
            Self::MemberKeyTooLong => {
                write!(f, "member key exceeds {MAX_PROXY_GROUP_KEY_LEN} characters")
            }
            Self::MemberProfileNotFound(id) => write!(f, "member profile not found: \"{id}\""),
            Self::MemberProfileCustom(id) => write!(
                f,
                "custom multi-outbound profile \"{id}\" cannot be a group member"
            ),
            Self::MemberEngineMismatch {
                profile_id,
                group_engine,
            } => write!(
                f,
                "profile \"{profile_id}\" cannot be built on group engine {:?}",
                group_engine
            ),
            Self::StructuralEditToSubscriptionGroup => {
                f.write_str("cannot structurally modify subscription-owned proxy group")
            }
            Self::AutoGroupHasSelectedMemberKey => {
                f.write_str("auto-latency proxy group cannot have a manual selection preference")
            }
            Self::SubscriptionGroupCannotHaveDynamicMembership => {
                f.write_str("subscription-owned proxy group must have explicit membership")
            }
            Self::DynamicGroupMembersCannotBeSetDirectly => {
                f.write_str("cannot set members directly on a dynamic proxy group")
            }
            Self::InvalidMembershipFilter => {
                f.write_str("proxy group membership filter is invalid")
            }
        }
    }
}

impl std::error::Error for ProxyGroupValidationError {}

/// Validate whether a proxy group may be removed.
///
/// Subscription-origin groups are structural read-only: they can only be removed
/// by [`crate::mutate::MutationIntent::RemoveSub`] or clone-then-delete.
pub fn validate_remove_proxy_group(group: &ProxyGroup) -> Result<(), ProxyGroupValidationError> {
    if matches!(group.origin, ProxyGroupOrigin::Subscription { .. }) {
        return Err(ProxyGroupValidationError::StructuralEditToSubscriptionGroup);
    }
    Ok(())
}

pub fn validate_proxy_group_membership_filter(
    group: &ProxyGroup,
) -> Result<(), ProxyGroupValidationError> {
    let filter = match &group.membership {
        ProxyGroupMembership::Folder { filter, .. }
        | ProxyGroupMembership::Subscription { filter, .. } => filter.as_deref(),
        ProxyGroupMembership::Explicit => None,
    };
    if filter.is_some_and(|filter| !crate::sub_apply::validate_filter_regex(filter)) {
        Err(ProxyGroupValidationError::InvalidMembershipFilter)
    } else {
        Ok(())
    }
}

/// Validate the structure, limits, and member compatibility of a proxy group.
pub fn validate_proxy_group_structure(
    group: &ProxyGroup,
    profiles: &[Profile],
    total_groups: usize,
    member_limit: usize,
    is_new: bool,
) -> Result<(), ProxyGroupValidationError> {
    validate_proxy_group_membership_filter(group)?;
    if group.name.trim().is_empty() {
        return Err(ProxyGroupValidationError::EmptyName);
    }
    if group.name.chars().count() > MAX_PROXY_GROUP_NAME_LEN {
        return Err(ProxyGroupValidationError::NameTooLong);
    }
    if group.id.trim().is_empty() {
        return Err(ProxyGroupValidationError::EmptyId);
    }
    if group.id.chars().count() > MAX_PROXY_GROUP_KEY_LEN {
        return Err(ProxyGroupValidationError::IdTooLong);
    }
    if is_new && total_groups >= MAX_PROXY_GROUPS {
        return Err(ProxyGroupValidationError::GroupCountLimitExceeded);
    }
    if group.members.len() > member_limit {
        return Err(ProxyGroupValidationError::MemberCountLimitExceeded);
    }
    if group.origin != ProxyGroupOrigin::User && group.membership != ProxyGroupMembership::Explicit
    {
        return Err(ProxyGroupValidationError::SubscriptionGroupCannotHaveDynamicMembership);
    }
    if group.mode == ProxyGroupMode::AutoLatency && group.selected_member_key.is_some() {
        return Err(ProxyGroupValidationError::AutoGroupHasSelectedMemberKey);
    }

    let mut seen_keys = std::collections::HashSet::new();
    let mut seen_identities = std::collections::HashSet::new();
    for member in &group.members {
        if member.key.trim().is_empty() {
            return Err(ProxyGroupValidationError::EmptyMemberKey);
        }
        if member.key.chars().count() > MAX_PROXY_GROUP_KEY_LEN {
            return Err(ProxyGroupValidationError::MemberKeyTooLong);
        }
        if !seen_keys.insert(member.key.clone()) {
            return Err(ProxyGroupValidationError::DuplicateMemberKey(
                member.key.clone(),
            ));
        }
        let det_key = member.identity.deterministic_key();
        if !seen_identities.insert(det_key) {
            return Err(ProxyGroupValidationError::DuplicateMemberKey(
                member.key.clone(),
            ));
        }
        if let Some(ref pid) = member.profile_id {
            let Some(p) = profiles.iter().find(|p| p.meta().id == *pid) else {
                return Err(ProxyGroupValidationError::MemberProfileNotFound(
                    pid.clone(),
                ));
            };
            if matches!(p, Profile::Custom(_)) {
                return Err(ProxyGroupValidationError::MemberProfileCustom(pid.clone()));
            }
            if !can_profile_build_on_engine(p, profiles, group.engine) {
                return Err(ProxyGroupValidationError::MemberEngineMismatch {
                    profile_id: pid.clone(),
                    group_engine: group.engine,
                });
            }
        }
    }

    Ok(())
}

/// Resolve dynamic members from matching profiles in state according to `group.membership`.
pub fn resolve_dynamic_members(
    profiles: &[Profile],
    group: &ProxyGroup,
    limit: usize,
) -> Vec<ProxyGroupMember> {
    resolve_proxy_group_members(profiles, group, limit).members
}

/// An excluded candidate profile with its incompatibility reason.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub struct ExcludedProxyGroupMember {
    pub profile_id: String,
    pub reason: ProxyGroupMemberIncompatibilityReason,
}

/// Resolved members for a proxy group draft or saved group, including capability checks and exclusions.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub struct ResolvedProxyGroupMembers {
    pub members: Vec<ProxyGroupMember>,
    pub excluded: Vec<ExcludedProxyGroupMember>,
    pub truncated: bool,
}

/// Resolve members for a proxy group draft or saved group.
pub fn resolve_proxy_group_members(
    profiles: &[Profile],
    group: &ProxyGroup,
    limit: usize,
) -> ResolvedProxyGroupMembers {
    if validate_proxy_group_membership_filter(group).is_err() {
        return ResolvedProxyGroupMembers::default();
    }
    match &group.membership {
        ProxyGroupMembership::Explicit => {
            let mut members = Vec::new();
            let mut excluded = Vec::new();
            for m in &group.members {
                if let Some(ref pid) = m.profile_id {
                    let Some(p) = profiles.iter().find(|p| p.meta().id == *pid) else {
                        members.push(m.clone());
                        continue;
                    };
                    if let Some(reason) = member_incompatibility_reason(p, profiles, group.engine) {
                        excluded.push(ExcludedProxyGroupMember {
                            profile_id: pid.clone(),
                            reason,
                        });
                    } else {
                        members.push(m.clone());
                    }
                } else {
                    members.push(m.clone());
                }
            }
            ResolvedProxyGroupMembers {
                members,
                excluded,
                truncated: false,
            }
        }
        ProxyGroupMembership::Folder { folder_id, filter } => {
            let filter_regex = filter
                .as_deref()
                .map(crate::sub_apply::profile_filter_regex);
            let mut members = Vec::new();
            let mut excluded = Vec::new();
            let mut seen_keys = std::collections::HashSet::new();
            let mut valid_count = 0;

            for p in profiles {
                if p.meta().group_id != *folder_id {
                    continue;
                }
                if let Some(ref re) = filter_regex
                    && !crate::sub_apply::profile_matches_filter(p, re)
                {
                    continue;
                }
                if let Some(reason) = member_incompatibility_reason(p, profiles, group.engine) {
                    excluded.push(ExcludedProxyGroupMember {
                        profile_id: p.meta().id.clone(),
                        reason,
                    });
                    continue;
                }
                let Some(identity) = ProfileIdentity::from_profile(p) else {
                    excluded.push(ExcludedProxyGroupMember {
                        profile_id: p.meta().id.clone(),
                        reason: ProxyGroupMemberIncompatibilityReason::CustomMultiOutbound,
                    });
                    continue;
                };
                let key = identity.deterministic_key();
                if seen_keys.insert(key.clone()) {
                    valid_count += 1;
                    if members.len() < limit {
                        members.push(ProxyGroupMember {
                            key,
                            profile_id: Some(p.meta().id.clone()),
                            identity,
                            source_tag: None,
                        });
                    }
                }
            }

            let truncated = valid_count > limit;
            ResolvedProxyGroupMembers {
                members,
                excluded,
                truncated,
            }
        }
        ProxyGroupMembership::Subscription { sub_id, filter } => {
            let filter_regex = filter
                .as_deref()
                .map(crate::sub_apply::profile_filter_regex);
            let mut members = Vec::new();
            let mut excluded = Vec::new();
            let mut seen_keys = std::collections::HashSet::new();
            let mut valid_count = 0;

            for p in profiles {
                if p.meta().sub_id.as_deref() != Some(sub_id.as_str()) {
                    continue;
                }
                if let Some(ref re) = filter_regex
                    && !crate::sub_apply::profile_matches_filter(p, re)
                {
                    continue;
                }
                if let Some(reason) = member_incompatibility_reason(p, profiles, group.engine) {
                    excluded.push(ExcludedProxyGroupMember {
                        profile_id: p.meta().id.clone(),
                        reason,
                    });
                    continue;
                }
                let Some(identity) = ProfileIdentity::from_profile(p) else {
                    excluded.push(ExcludedProxyGroupMember {
                        profile_id: p.meta().id.clone(),
                        reason: ProxyGroupMemberIncompatibilityReason::CustomMultiOutbound,
                    });
                    continue;
                };
                let key = identity.deterministic_key();
                if seen_keys.insert(key.clone()) {
                    valid_count += 1;
                    if members.len() < limit {
                        members.push(ProxyGroupMember {
                            key,
                            profile_id: Some(p.meta().id.clone()),
                            identity,
                            source_tag: None,
                        });
                    }
                }
            }

            let truncated = valid_count > limit;
            ResolvedProxyGroupMembers {
                members,
                excluded,
                truncated,
            }
        }
    }
}

/// Incompatibility reason when a candidate profile cannot be a proxy group member.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub enum ProxyGroupMemberIncompatibilityReason {
    CustomMultiOutbound,
    CoreConflict,
    ForcedCoreMismatch,
    SingBoxUnsupported,
    EngineMismatch,
}

/// Compatibility status of a candidate profile for membership in a proxy group.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub struct ProxyGroupMemberCompatibility {
    pub profile_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<ProfileIdentity>,
    pub compatible: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<ProxyGroupMemberIncompatibilityReason>,
}

pub fn member_incompatibility_reason(
    p: &Profile,
    profiles: &[Profile],
    engine: CoreEngine,
) -> Option<ProxyGroupMemberIncompatibilityReason> {
    if matches!(p, Profile::Custom(_)) {
        return Some(ProxyGroupMemberIncompatibilityReason::CustomMultiOutbound);
    }
    if core_conflict(p).is_some() {
        return Some(ProxyGroupMemberIncompatibilityReason::CoreConflict);
    }
    match chain_forced_core(p, profiles) {
        Err(_) => return Some(ProxyGroupMemberIncompatibilityReason::CoreConflict),
        Ok(Some((forced_engine, _))) if forced_engine != engine => {
            return Some(ProxyGroupMemberIncompatibilityReason::ForcedCoreMismatch);
        }
        _ => {}
    }
    if engine == CoreEngine::SingBox
        && rule_target_fallback(p, CoreEngine::SingBox, profiles).is_some()
    {
        return Some(ProxyGroupMemberIncompatibilityReason::SingBoxUnsupported);
    }
    if let Some(reason) = chain_hop_incompatibility(p, profiles, engine) {
        return Some(reason);
    }
    if !can_profile_build_on_engine(p, profiles, engine) {
        return Some(ProxyGroupMemberIncompatibilityReason::EngineMismatch);
    }
    None
}

/// A config materializes a member together with every hop of its via-chain, so a
/// hop the builders would drop makes the member unavailable: a broken chain
/// (missing hop or loop), a custom hop, or one no core can build.
fn chain_hop_incompatibility(
    p: &Profile,
    profiles: &[Profile],
    engine: CoreEngine,
) -> Option<ProxyGroupMemberIncompatibilityReason> {
    let Ok(hops) = chain_hops(p, profiles) else {
        return Some(if via_chain_contains_custom(p, profiles) {
            ProxyGroupMemberIncompatibilityReason::CustomMultiOutbound
        } else {
            ProxyGroupMemberIncompatibilityReason::CoreConflict
        });
    };
    hops.iter()
        .find(|hop| !can_profile_build_on_engine(hop, profiles, engine))
        .map(|_| ProxyGroupMemberIncompatibilityReason::CoreConflict)
}

fn via_chain_contains_custom(p: &Profile, profiles: &[Profile]) -> bool {
    let mut seen = std::collections::HashSet::new();
    let mut next = p.meta().via.as_deref();
    while let Some(id) = next {
        if !seen.insert(id) {
            return false;
        }
        let Some(hop) = profiles.iter().find(|x| x.meta().id == id) else {
            return false;
        };
        if matches!(hop, Profile::Custom(_)) {
            return true;
        }
        next = hop.meta().via.as_deref();
    }
    false
}

/// Statelessly validate candidate profiles for proxy group membership on the given engine.
pub fn validate_proxy_group_members(
    engine: CoreEngine,
    profiles: &[Profile],
) -> Vec<ProxyGroupMemberCompatibility> {
    profiles
        .iter()
        .map(|p| {
            let pid = p.meta().id.clone();
            let identity = ProfileIdentity::from_profile(p);
            let member_key = identity.as_ref().map(|id| id.deterministic_key());
            if let Some(reason) = member_incompatibility_reason(p, profiles, engine) {
                ProxyGroupMemberCompatibility {
                    profile_id: pid,
                    member_key,
                    identity,
                    compatible: false,
                    reason: Some(reason),
                }
            } else {
                ProxyGroupMemberCompatibility {
                    profile_id: pid,
                    member_key,
                    identity,
                    compatible: true,
                    reason: None,
                }
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::enums::CoreEngine;
    use crate::profile::Profile;
    use crate::share::parse_share_link;

    fn sample_trojan(id: &str, remarks: &str, folder: &str) -> Profile {
        let mut p = parse_share_link("trojan://pw@1.2.3.4:443#sample", None).unwrap();
        let m = p.meta_mut();
        m.id = id.into();
        m.remarks = remarks.into();
        m.group_id = folder.into();
        p
    }

    #[test]
    fn blank_dynamic_group_name_comes_from_its_source() {
        let mut group = ProxyGroup {
            id: "pg-dynamic".into(),
            name: String::new(),
            engine: CoreEngine::Xray,
            origin: ProxyGroupOrigin::User,
            mode: ProxyGroupMode::Manual,
            membership: ProxyGroupMembership::Folder {
                folder_id: "folder-1".into(),
                filter: None,
            },
            members: Vec::new(),
            selected_member_key: None,
            singbox_options: None,
        };
        let groups = vec![Group {
            id: "folder-1".into(),
            name: "Work profiles".into(),
            sub_id: None,
        }];

        fill_proxy_group_name_from_source(&mut group, &groups, &[]);
        assert_eq!(group.name, "Work profiles");

        group.name = "My group".into();
        group.membership = ProxyGroupMembership::Subscription {
            sub_id: "sub-1".into(),
            filter: None,
        };
        let subscriptions = vec![Subscription {
            id: "sub-1".into(),
            remarks: "Provider".into(),
            ..Subscription::default()
        }];
        fill_proxy_group_name_from_source(&mut group, &groups, &subscriptions);
        assert_eq!(group.name, "My group");

        group.name.clear();
        fill_proxy_group_name_from_source(&mut group, &groups, &subscriptions);
        assert_eq!(group.name, "Provider");

        group.name.clear();
        group.membership = ProxyGroupMembership::Explicit;
        fill_proxy_group_name_from_source(&mut group, &groups, &subscriptions);
        assert!(group.name.is_empty());
    }

    #[test]
    fn active_target_serializes_tagged_and_deserializes_legacy_string() {
        let p_target = ActiveTarget::Profile { id: "p1".into() };
        let g_target = ActiveTarget::ProxyGroup { id: "g1".into() };

        let p_json = serde_json::to_value(&p_target).unwrap();
        assert_eq!(p_json, serde_json::json!({ "kind": "profile", "id": "p1" }));
        let g_json = serde_json::to_value(&g_target).unwrap();
        assert_eq!(
            g_json,
            serde_json::json!({ "kind": "proxyGroup", "id": "g1" })
        );

        // Deserializing tagged objects
        assert_eq!(
            serde_json::from_value::<ActiveTarget>(p_json).unwrap(),
            p_target
        );
        assert_eq!(
            serde_json::from_value::<ActiveTarget>(g_json).unwrap(),
            g_target
        );

        // Deserializing legacy string (bare ID maps to Profile)
        let legacy_str = serde_json::json!("legacy-id");
        assert_eq!(
            serde_json::from_value::<ActiveTarget>(legacy_str).unwrap(),
            ActiveTarget::Profile {
                id: "legacy-id".into()
            }
        );
    }

    #[test]
    fn route_target_serializes_tagged_and_deserializes_legacy_string() {
        let targets = [
            (
                RouteTarget::Active,
                serde_json::json!({ "kind": "active" }),
                "proxy",
            ),
            (
                RouteTarget::Direct,
                serde_json::json!({ "kind": "direct" }),
                "direct",
            ),
            (
                RouteTarget::Block,
                serde_json::json!({ "kind": "block" }),
                "block",
            ),
            (
                RouteTarget::Profile { id: "p1".into() },
                serde_json::json!({ "kind": "profile", "id": "p1" }),
                "p1",
            ),
            (
                RouteTarget::ProxyGroup { id: "g1".into() },
                serde_json::json!({ "kind": "proxyGroup", "id": "g1" }),
                "group:g1",
            ),
        ];

        for (target, expected_json, expected_legacy) in targets {
            let json = serde_json::to_value(&target).unwrap();
            assert_eq!(json, expected_json);
            assert_eq!(serde_json::from_value::<RouteTarget>(json).unwrap(), target);
            assert_eq!(target.legacy_tag(), expected_legacy);

            let legacy_val = serde_json::json!(expected_legacy);
            let parsed: RouteTarget = serde_json::from_value(legacy_val).unwrap();
            assert_eq!(parsed, target);
            assert_eq!(RouteTarget::from_legacy_tag(expected_legacy), target);
        }

        // Test whitespace trimming and known collision
        assert_eq!(
            RouteTarget::from_legacy_tag("  group:spaced  "),
            RouteTarget::ProxyGroup {
                id: "spaced".into()
            }
        );
        // Collision: profile literally named "group:x" decodes as a ProxyGroup
        assert_eq!(
            RouteTarget::from_legacy_tag("group:profile_colliding"),
            RouteTarget::ProxyGroup {
                id: "profile_colliding".into()
            }
        );
        // Bare tag defaults to Profile
        assert_eq!(
            RouteTarget::from_legacy_tag("bare-profile-id"),
            RouteTarget::Profile {
                id: "bare-profile-id".into()
            }
        );
    }

    #[test]
    fn deterministic_identity_key_survives_uuid_churn() {
        let p1 = sample_trojan("uuid-1111", "Edge Node", "g-main");
        let p2 = sample_trojan("uuid-2222", "Edge Node", "g-main");

        let id1 = ProfileIdentity::from_profile(&p1).unwrap();
        let id2 = ProfileIdentity::from_profile(&p2).unwrap();

        assert_eq!(id1, id2);
        assert_eq!(id1.deterministic_key(), id2.deterministic_key());
        assert_eq!(id1.deterministic_key().len(), 16);
    }

    #[test]
    fn dynamic_resolution_filters_and_truncates_at_limit() {
        let profiles = vec![
            sample_trojan("p1", "US Fast 1", "f-us"),
            sample_trojan("p2", "US Slow 1", "f-us"),
            sample_trojan("p3", "US Fast 2", "f-us"),
            sample_trojan("p4", "EU Fast 1", "f-eu"),
        ];

        let group = ProxyGroup {
            id: "pg-us".into(),
            name: "US Fast".into(),
            engine: CoreEngine::Xray,
            origin: ProxyGroupOrigin::User,
            mode: ProxyGroupMode::Manual,
            membership: ProxyGroupMembership::Folder {
                folder_id: "f-us".into(),
                filter: Some("(?i)fast".into()),
            },
            members: Vec::new(),
            selected_member_key: None,
            singbox_options: None,
        };

        // Limit of 1: only first match
        let resolved = resolve_dynamic_members(&profiles, &group, 1);
        assert_eq!(resolved.len(), 1);
        assert_eq!(resolved[0].profile_id.as_deref(), Some("p1"));

        // Limit of 10: both US Fast matches, ignoring Slow and EU
        let resolved = resolve_dynamic_members(&profiles, &group, 10);
        assert_eq!(resolved.len(), 2);
        assert_eq!(resolved[0].profile_id.as_deref(), Some("p1"));
        assert_eq!(resolved[1].profile_id.as_deref(), Some("p3"));
    }

    #[test]
    fn native_tags_are_prefix_free_and_fixed_width() {
        // Ids and keys that contain each other, and each other's separators.
        let tags = [
            native_group_tag("pg-a"),
            native_group_tag("pg-a:sub"),
            native_member_tag("pg-a", "k"),
            native_member_tag("pg-a", "k:2"),
            native_member_tag("pg-a", "k2"),
            native_member_tag("pg-a:sub", "k"),
            native_hop_tag(&serde_json::json!({ "type": "trojan", "tag": "x" })),
        ];
        for (prefix, width) in [
            (KS_GROUP_TAG_PREFIX, KS_GROUP_TAG_PREFIX.len() + 17),
            (KS_MEMBER_TAG_PREFIX, KS_MEMBER_TAG_PREFIX.len() + 34),
        ] {
            for t in tags.iter().filter(|t| t.starts_with(prefix)) {
                assert_eq!(t.len(), width, "{t}");
                assert!(t.ends_with(':'));
            }
        }
        assert!(tags[6].starts_with(KS_HOP_TAG_PREFIX) && tags[6].ends_with(':'));
        // Xray matches balancer selectors and observatory subjects by prefix:
        // no tag may be a prefix of another, or a selector would name two outbounds.
        for (i, a) in tags.iter().enumerate() {
            for (j, b) in tags.iter().enumerate() {
                if i != j {
                    assert!(!b.starts_with(a.as_str()), "{b} starts with {a}");
                }
            }
        }
    }

    #[test]
    fn native_tags_derive_from_group_and_member_keys_only() {
        let group = native_group_tag("pg-a");
        let member = native_member_tag("pg-a", "k1");
        assert_eq!(group, native_group_tag("pg-a"));
        assert_eq!(member, native_member_tag("pg-a", "k1"));
        // The same key under another group is another native outbound.
        assert_ne!(member, native_member_tag("pg-b", "k1"));
        // A group's members carry its digest, so a config reads as one group.
        let seed = &group[KS_GROUP_TAG_PREFIX.len()..group.len() - 1];
        assert!(member.starts_with(&format!("{KS_MEMBER_TAG_PREFIX}{seed}:")));
    }

    #[test]
    fn hop_tag_follows_what_the_hop_dials_not_its_tag() {
        let hop = serde_json::json!({
            "tag": "proxy", "type": "trojan", "server": "1.2.3.4", "server_port": 443,
        });
        let retagged = serde_json::json!({
            "tag": "anything", "type": "trojan", "server": "1.2.3.4", "server_port": 443,
        });
        assert_eq!(native_hop_tag(&hop), native_hop_tag(&retagged));
        assert_eq!(native_hop_tag(&hop), native_hop_tag(&hop));
        let other = serde_json::json!({
            "tag": "proxy", "type": "trojan", "server": "1.2.3.5", "server_port": 443,
        });
        assert_ne!(native_hop_tag(&hop), native_hop_tag(&other));
    }

    #[test]
    fn validate_proxy_group_members_detects_incompatibilities() {
        let normal = sample_trojan("p-normal", "Normal Trojan", "g-main");
        let mut forced_sb = parse_share_link(
            "tuic://11111111-1111-1111-1111-111111111111:password123@t.example:8443?congestion_control=bbr&udp_relay_mode=native&zero_rtt_handshake=1&sni=t.example&alpn=h3#tuic",
            None,
        )
        .unwrap();
        forced_sb.meta_mut().id = "p-sb".into();

        let custom = Profile::Custom(crate::profile::Custom {
            meta: crate::mixins::Meta {
                id: "p-custom".into(),
                remarks: "Custom".into(),
                group_id: "g-main".into(),
                sub_id: None,
                core_type: None,
                via: None,
            },
            raw: "{}".into(),
            origin: Default::default(),
        });

        let profiles = vec![normal, forced_sb, custom];

        let xray_compat = validate_proxy_group_members(CoreEngine::Xray, &profiles);
        assert_eq!(xray_compat.len(), 3);
        assert_eq!(xray_compat[0].profile_id, "p-normal");
        assert!(xray_compat[0].compatible);
        assert_eq!(xray_compat[0].reason, None);
        assert!(xray_compat[0].member_key.is_some());
        assert_eq!(
            xray_compat[0].identity,
            ProfileIdentity::from_profile(&profiles[0])
        );

        assert_eq!(xray_compat[1].profile_id, "p-sb");
        assert!(!xray_compat[1].compatible);
        assert!(xray_compat[1].member_key.is_some());
        assert_eq!(
            xray_compat[1].reason,
            Some(ProxyGroupMemberIncompatibilityReason::ForcedCoreMismatch)
        );

        assert_eq!(xray_compat[2].profile_id, "p-custom");
        assert!(!xray_compat[2].compatible);
        assert_eq!(xray_compat[2].member_key, None);
        assert_eq!(xray_compat[2].identity, None);
    }

    #[test]
    fn member_compatibility_spans_the_whole_via_chain() {
        let unbuildable_hop = parse_share_link(
            "vless://11111111-1111-1111-1111-111111111111@hop.example:443?type=xhttp&security=tls&sni=hop.example&allowInsecure=1",
            None,
        )
        .unwrap();
        let custom_hop = Profile::Custom(crate::profile::Custom {
            meta: crate::mixins::Meta {
                id: "p-custom-hop".into(),
                remarks: "Custom hop".into(),
                group_id: "g-main".into(),
                sub_id: None,
                core_type: None,
                via: None,
            },
            raw: "{}".into(),
            origin: Default::default(),
        });

        for (via, reason) in [
            (
                "p-custom-hop",
                ProxyGroupMemberIncompatibilityReason::CustomMultiOutbound,
            ),
            ("p-hop", ProxyGroupMemberIncompatibilityReason::CoreConflict),
            (
                "p-gone",
                ProxyGroupMemberIncompatibilityReason::CoreConflict,
            ),
        ] {
            let mut member = sample_trojan("p-member", "Member", "g-main");
            member.meta_mut().via = Some(via.into());
            let profiles = vec![member.clone(), unbuildable_hop.clone(), custom_hop.clone()];

            let compat = validate_proxy_group_members(CoreEngine::Xray, &profiles);
            assert_eq!(compat[0].profile_id, "p-member");
            assert!(!compat[0].compatible, "via {via}");
            assert_eq!(compat[0].reason, Some(reason), "via {via}");

            let group = ProxyGroup {
                id: "g".into(),
                name: "G".into(),
                engine: CoreEngine::Xray,
                origin: ProxyGroupOrigin::User,
                mode: ProxyGroupMode::Manual,
                membership: ProxyGroupMembership::Explicit,
                members: vec![ProxyGroupMember {
                    key: "k".into(),
                    profile_id: Some("p-member".into()),
                    identity: ProfileIdentity::from_profile(&member).unwrap(),
                    source_tag: None,
                }],
                selected_member_key: Some("k".into()),
                singbox_options: None,
            };
            let resolved = resolve_proxy_group_members(&profiles, &group, 16);
            assert!(resolved.members.is_empty(), "via {via}");
            assert_eq!(
                resolved.excluded,
                vec![ExcludedProxyGroupMember {
                    profile_id: "p-member".into(),
                    reason,
                }],
                "via {via}"
            );
        }
    }

    #[test]
    fn invalid_dynamic_filter_is_rejected_and_never_matches_all() {
        let profiles = vec![sample_trojan("p1", "US Fast", "f-us")];
        let mut group = ProxyGroup {
            id: "pg".into(),
            name: "Dynamic".into(),
            engine: CoreEngine::Xray,
            origin: ProxyGroupOrigin::User,
            mode: ProxyGroupMode::Manual,
            membership: ProxyGroupMembership::Folder {
                folder_id: "f-us".into(),
                filter: Some("[".into()),
            },
            members: Vec::new(),
            selected_member_key: None,
            singbox_options: None,
        };
        assert_eq!(
            validate_proxy_group_membership_filter(&group),
            Err(ProxyGroupValidationError::InvalidMembershipFilter)
        );
        assert_eq!(
            resolve_proxy_group_members(&profiles, &group, 16),
            Default::default()
        );

        let mut state = crate::state::default_app_state();
        state.profiles = profiles;
        assert_eq!(
            crate::mutate::apply_mutation(
                &mut state,
                &crate::mutate::MutationIntent::AddProxyGroup {
                    group: Box::new(group.clone()),
                },
            ),
            Err(ProxyGroupValidationError::InvalidMembershipFilter)
        );
        assert!(state.proxy_groups.is_empty());

        group.membership = ProxyGroupMembership::Subscription {
            sub_id: "s1".into(),
            filter: Some("(".into()),
        };
        group.members = resolve_dynamic_members(&state.profiles, &group, 16);
        state.proxy_groups.push(group.clone());
        crate::normalize::normalize_proxy_groups(&mut state);
        assert!(state.proxy_groups[0].members.is_empty());
        assert_eq!(
            crate::mutate::apply_mutation(
                &mut state,
                &crate::mutate::MutationIntent::UpdateProxyGroup {
                    group: Box::new(group),
                },
            ),
            Err(ProxyGroupValidationError::InvalidMembershipFilter)
        );
    }

    #[test]
    fn imported_group_ids_are_bounded_and_tuple_unambiguous() {
        let long_sub = "subscription-".repeat(30);
        let long_tag = "selector-".repeat(30);
        let id = deterministic_sub_group_id(&long_sub, &long_tag);
        assert!(id.chars().count() <= MAX_PROXY_GROUP_KEY_LEN);
        assert_eq!(id, deterministic_sub_group_id(&long_sub, &long_tag));
        assert_ne!(
            id,
            deterministic_sub_group_id("a\0b", "c"),
            "component boundaries must be framed"
        );
        assert_ne!(
            deterministic_sub_group_id("a\0b", "c"),
            deterministic_sub_group_id("a", "b\0c")
        );
        assert_eq!(
            proxy_group_limits(),
            ProxyGroupLimits {
                max_groups: MAX_PROXY_GROUPS,
                max_name_len: MAX_PROXY_GROUP_NAME_LEN,
            }
        );
    }

    #[test]
    fn imported_names_are_truncated_at_character_boundaries() {
        let profile = sample_trojan("p1", "Node", "g-main");
        let name = "界".repeat(MAX_PROXY_GROUP_NAME_LEN + 1);
        let imported = crate::singbox_import::ImportedGroup {
            source_tag: "selector".into(),
            name: name.clone(),
            mode: ProxyGroupMode::Manual,
            members: vec![crate::singbox_import::ImportedGroupMember {
                source_tag: "node".into(),
                profile_id: Some("p1".into()),
                identity: ProfileIdentity::from_profile(&profile),
                status: crate::singbox_import::ImportedMemberStatus::Available,
            }],
            selector_default: None,
            options: None,
        };
        let stamped = stamp_imported_groups(&[imported], &[profile], "s1");
        assert_eq!(stamped[0].name.chars().count(), MAX_PROXY_GROUP_NAME_LEN);
        assert_eq!(stamped[0].name, truncate_proxy_group_name(&name));
    }

    #[test]
    fn imported_member_keys_separate_raw_and_hashed_tag_namespaces() {
        let long_tag = "x".repeat(65);
        let literal = "tag-9537c5fdf120482f";
        let keys = imported_member_keys(&[long_tag.clone(), literal.into(), long_tag.clone()]);
        assert_ne!(keys[0], keys[1]);
        assert_eq!(keys[0], keys[2]);
        assert!(
            keys.iter()
                .all(|key| key.chars().count() <= MAX_PROXY_GROUP_KEY_LEN)
        );
    }

    #[test]
    fn imported_member_key_allocation_resolves_forced_digest_collisions() {
        let tags = vec!["b".to_string(), "a".to_string(), "b".to_string()];
        let keys = allocate_imported_member_keys(&tags, |_| "tag-collision".to_string());
        assert_ne!(keys[0], keys[1]);
        assert_eq!(keys[0], keys[2]);
        let reordered = allocate_imported_member_keys(&["a".to_string(), "b".to_string()], |_| {
            "tag-collision".to_string()
        });
        assert_eq!(keys[..2], [reordered[1].clone(), reordered[0].clone()]);
        assert!(
            keys.iter()
                .all(|key| key.chars().count() <= MAX_PROXY_GROUP_KEY_LEN)
        );
    }

    #[test]
    fn imported_long_member_tags_use_stable_bounded_keys() {
        let profile = sample_trojan("p1", "Node", "g-main");
        let long_tag = "node-".repeat(20);
        let imported = crate::singbox_import::ImportedGroup {
            source_tag: "selector".into(),
            name: "Selector".into(),
            mode: ProxyGroupMode::Manual,
            members: vec![crate::singbox_import::ImportedGroupMember {
                source_tag: long_tag.clone(),
                profile_id: Some("p1".into()),
                identity: ProfileIdentity::from_profile(&profile),
                status: crate::singbox_import::ImportedMemberStatus::Available,
            }],
            selector_default: Some(long_tag.clone()),
            options: None,
        };
        let stamped = stamp_imported_groups(&[imported], std::slice::from_ref(&profile), "s1");
        let group = &stamped[0];
        let key = &group.members[0].key;
        assert!(key.chars().count() <= MAX_PROXY_GROUP_KEY_LEN);
        assert_ne!(key, &long_tag);
        assert_eq!(
            group.members[0].source_tag.as_deref(),
            Some(long_tag.as_str())
        );
        assert_eq!(group.selected_member_key.as_deref(), Some(key.as_str()));
        assert_eq!(
            stamp_imported_groups(
                &[crate::singbox_import::ImportedGroup {
                    source_tag: "selector".into(),
                    name: "Selector".into(),
                    mode: ProxyGroupMode::Manual,
                    members: vec![crate::singbox_import::ImportedGroupMember {
                        source_tag: long_tag.clone(),
                        profile_id: Some("p1".into()),
                        identity: ProfileIdentity::from_profile(&profile),
                        status: crate::singbox_import::ImportedMemberStatus::Available,
                    }],
                    selector_default: None,
                    options: None,
                }],
                std::slice::from_ref(&profile),
                "s1",
            )[0]
            .members[0]
                .key,
            *key
        );
        validate_proxy_group_structure(group, std::slice::from_ref(&profile), 0, 16, true).unwrap();

        let mut legacy = group.clone();
        legacy.members[0].key.clone_from(&long_tag);
        legacy.selected_member_key = Some(long_tag);
        let reconciled = crate::sub_apply::reconcile_subscription_proxy_groups(
            std::slice::from_ref(&legacy),
            &stamped,
            "s1",
            std::slice::from_ref(&profile),
            std::slice::from_ref(&profile),
        );
        assert_eq!(
            reconciled[0].selected_member_key.as_deref(),
            Some(key.as_str())
        );
    }
}
