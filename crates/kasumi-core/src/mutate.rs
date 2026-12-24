//! Intent-based state mutation: the single source of truth for *how* an edit
//! changes [`AppState`].
//!
//! The UI dispatches a [`MutationIntent`] (a verb: "remove these profiles", "move
//! this subscription's group", "set the active profile") rather than computing and
//! shipping a whole new state. [`apply_mutation`] applies that verb to the state in
//! place — pure, no I/O, so the desktop IPC handler and the Android daemon apply it
//! identically. Cross-cutting *invariants* (a dangling `active_id` is nulled, a
//! deleted group's profiles are pruned) are enforced after the verb by the backend's
//! write-side middleware chain, not here, so each intent only expresses its own
//! intended change.
//!
//! Id generation and i18n stay on the caller: intents that create entities carry
//! the new id (and any localized text) as fields, so this module needs no `uid()`
//! and no locale.

use serde::{Deserialize, Serialize};

use crate::profile::{CustomOrigin, Profile};
use crate::proxy_group::{
    ActiveTarget, ProxyGroup, ProxyGroupMembership, ProxyGroupMode, RouteTarget,
    validate_active_target, validate_proxy_group, validate_route_target,
};
use crate::route::{
    DEFAULT_ROUTE_ID, Route, RouteBlockRef, RoutePackage, RuleBlock, fold_legacy_rules_avoiding,
    portable_outbound, reuse_equivalent_folded_block, same_block, set_profile_route,
    unique_block_id, unique_route_id, upsert_route,
};
use crate::singbox_config::matches_every_connection;
use crate::state::{
    AdvancedSettings, AppState, AssetFile, BASE_GROUP_ID, Group, RoutingRule, Subscription,
};
use crate::sub_apply::{
    DedupScope, dedup_profiles_in_state, migrate_profiles_to_new_group, remove_profiles_by_sub_id,
};
use crate::sub_changes::{
    import_routing_link, remove_provider_routing, resolve_changes, withdraw_provider_configs,
};
use crate::sub_meta_types::RoutingImport;

/// Merge vs replace, shared by list-import and backup-restore intents.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, specta::Type)]
#[serde(rename_all = "lowercase")]
pub enum ImportMode {
    Merge,
    Replace,
}

/// Stable neighbour placement shared by folder and routing-rule moves.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, specta::Type)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum RulePlacement {
    /// Directly before the item with this id.
    Before { id: String },
    /// Directly after the item with this id.
    After { id: String },
    /// At the end of the list.
    Append,
}

/// Where a block goes inside a route, addressed by the stable id of a neighbour
/// rather than an index, so a concurrent reorder cannot retarget the edit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, specta::Type)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum BlockPlacement {
    /// Directly before the route block with this id.
    Before { id: String },
    /// Directly after the route block with this id.
    After { id: String },
    /// At the end of the route.
    End,
}

/// Group to create (or reuse case-insensitively by name) atomically when saving
/// a subscription.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub struct NewGroup {
    pub id: String,
    pub name: String,
}

/// A single state-changing verb dispatched by the UI. The tag `kind` selects the
/// variant; fields are its inputs. Applied by [`apply_mutation`].
#[derive(Debug, Clone, Serialize, Deserialize, specta::Type)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum MutationIntent {
    // ---- profiles ----
    /// Add a profile (front) or replace the one with the same `meta.id`.
    UpsertProfile {
        profile: Box<Profile>,
    },
    /// Remove every profile whose id is listed.
    RemoveProfiles {
        ids: Vec<String>,
    },
    /// Copy the profile `id` into a fresh one (`new_id`, `remarks`), inserted right
    /// after the source; the copy is detached from any subscription and untested.
    #[serde(rename_all = "camelCase")]
    CloneProfile {
        id: String,
        new_id: String,
        remarks: String,
    },
    /// Move the listed profiles into `group_id`.
    #[serde(rename_all = "camelCase")]
    MoveProfiles {
        ids: Vec<String>,
        group_id: String,
    },
    /// Prepend a batch of profiles (share-link / file import).
    AddProfiles {
        profiles: Vec<Profile>,
    },
    /// Drop duplicate endpoints within the scope, always keeping the active one.
    #[serde(rename_all = "camelCase")]
    DeduplicateProfiles {
        #[serde(default)]
        active_id: Option<String>,
        #[serde(default)]
        group_id: Option<String>,
    },

    // ---- groups ----
    /// Add a group. `sub_id` marks a group made for that subscription: it follows
    /// the subscription's renames and can be removed along with it.
    #[serde(rename_all = "camelCase")]
    AddGroup {
        id: String,
        name: String,
        #[serde(default)]
        sub_id: Option<String>,
    },
    /// Reuse an existing group matching `name` (trimmed, case-insensitive), or
    /// create a new one with `id`, trimmed `name`, and optional `sub_id`. An empty
    /// trimmed name is a no-op.
    #[serde(rename_all = "camelCase")]
    EnsureGroup {
        id: String,
        name: String,
        #[serde(default)]
        sub_id: Option<String>,
    },
    RenameGroup {
        id: String,
        name: String,
    },
    /// Remove a group and its profiles. Subscriptions that fetched into it move to
    /// the base group.
    RemoveGroup {
        id: String,
    },
    /// Reorder by index; `g-main` stays pinned at 0.
    ReorderGroups {
        from: u32,
        to: u32,
    },
    /// Move a folder by stable id, never moving or targeting before the base group.
    MoveGroup {
        id: String,
        placement: RulePlacement,
    },

    // ---- proxy groups ----
    /// Add or replace a proxy group (by `id`). Explicit members are stored as
    /// given and re-resolved by the write fixups; dynamic membership is
    /// derived from the folder/subscription it names.
    UpsertProxyGroup {
        group: Box<ProxyGroup>,
    },
    /// Remove a user-owned proxy group. Targets that referenced it stay as
    /// explicit unresolved references; they never fall back silently.
    RemoveProxyGroup {
        id: String,
    },
    /// Copy a proxy group into a fresh user-owned one (`new_id`, `name`),
    /// inserted right after the source.
    #[serde(rename_all = "camelCase")]
    CloneProxyGroup {
        id: String,
        new_id: String,
        name: String,
    },
    /// Reorder by index.
    ReorderProxyGroups {
        from: u32,
        to: u32,
    },
    /// Set (or clear) a Manual group's selected member, by stable member key.
    #[serde(rename_all = "camelCase")]
    SetProxyGroupMemberSelection {
        group_id: String,
        #[serde(default)]
        member_key: Option<String>,
    },
    /// Set (or clear) the typed active target: a profile or a proxy group.
    SetActiveTarget {
        #[serde(default)]
        target: Option<ActiveTarget>,
    },
    /// Point a routing rule at a typed target (profile or proxy group).
    #[serde(rename_all = "camelCase")]
    SetRoutingRuleTarget {
        block_id: String,
        rule_id: String,
        target: RouteTarget,
    },
    /// Point a route's final destination at a typed target.
    #[serde(rename_all = "camelCase")]
    SetRouteFinalTarget {
        route_id: String,
        target: RouteTarget,
    },

    // ---- subscriptions ----
    /// Add a subscription, or replace the user's settings of the one with the
    /// same `id`. Fetch results and the provider proposals with their answers
    /// stay as stored.
    #[serde(rename_all = "camelCase")]
    UpsertSub {
        subscription: Box<Subscription>,
        /// The copy the edit started from. With it, only the settings that differ
        /// from it are applied, so a fetch that changed the others meanwhile stays.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        original: Option<Box<Subscription>>,
        /// Create (or reuse case-insensitively) a group for this subscription in
        /// the same atomic mutation so `fixup_dangling_groups` sees the subscription.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        create_group: Option<NewGroup>,
    },
    /// Show `message` as the subscription's last error, for a failure the UI
    /// detects itself (the backend wasn't reached, or the proxy isn't running).
    SetSubError {
        id: String,
        message: String,
    },
    /// Remove a subscription and prune the profiles it still owns in its group.
    /// With `delete_group`, also remove the group made for it when nothing else
    /// is left in it.
    #[serde(rename_all = "camelCase")]
    RemoveSub {
        id: String,
        #[serde(default)]
        delete_group: bool,
    },
    /// Accept or reject provider-proposed changes of a subscription, by digest.
    /// `activate` is the user's choice for a routing import; `at` stamps the answer.
    #[serde(rename_all = "camelCase")]
    ResolveSubChange {
        sub_id: String,
        digests: Vec<String>,
        accept: bool,
        #[serde(default)]
        activate: Option<bool>,
        at: String,
    },
    /// Take back the permission to import a subscription's full Xray configs and
    /// remove the ones it imported.
    #[serde(rename_all = "camelCase")]
    WithdrawProviderConfigs {
        sub_id: String,
    },

    // ---- routing rules (inside a block) ----
    /// Add or replace a routing rule (by `id`) in block `block_id`.
    #[serde(rename_all = "camelCase")]
    UpsertRoutingRule {
        block_id: String,
        rule: Box<RoutingRule>,
    },
    #[serde(rename_all = "camelCase")]
    RemoveRoutingRule {
        block_id: String,
        id: String,
    },
    #[serde(rename_all = "camelCase")]
    ReorderRoutingRules {
        block_id: String,
        from: u32,
        to: u32,
    },
    /// Move rule `id` inside block `block_id` to `placement`, addressing rules
    /// by stable id. Unlike [`MutationIntent::ReorderRoutingRules`], a missing
    /// block, rule or anchor is rejected instead of silently doing nothing.
    #[serde(rename_all = "camelCase")]
    MoveRoutingRule {
        block_id: String,
        id: String,
        placement: RulePlacement,
    },
    /// Insert a new rule into block `block_id`. A rule that does not match every
    /// connection lands above the block's first enabled catch-all rule (it
    /// could never match below it); one that does, or a block without a
    /// catch-all, appends. The id must be fresh: this never replaces a rule.
    #[serde(rename_all = "camelCase")]
    CreateRoutingRule {
        block_id: String,
        rule: Box<RoutingRule>,
    },
    /// Replace rule `id` of block `block_id` in place, keeping its index. Unlike
    /// [`MutationIntent::UpsertRoutingRule`] a rule that is gone is rejected
    /// instead of being brought back at the end of the block.
    #[serde(rename_all = "camelCase")]
    EditRoutingRule {
        block_id: String,
        id: String,
        rule: Box<RoutingRule>,
    },
    /// Append (merge) or replace block `block_id`'s rules with `rules`.
    #[serde(rename_all = "camelCase")]
    ImportRoutingRules {
        block_id: String,
        rules: Vec<RoutingRule>,
        mode: ImportMode,
    },

    // ---- rule blocks and routes ----
    /// Add or replace a rule block (by `id`), rules included.
    UpsertRuleBlock {
        block: Box<RuleBlock>,
    },
    /// Remove a block and take it out of every route.
    RemoveRuleBlock {
        id: String,
    },
    /// Add or replace a route (by `id`). The profiles and groups it lists leave
    /// every other route.
    UpsertRoute {
        route: Box<Route>,
    },
    /// Replace an existing route; a missing id is rejected instead of
    /// inserted, so editing a deleted route cannot resurrect it.
    UpdateRoute {
        route: Box<Route>,
    },
    /// Remove a route; its profiles fall back to their group's route or the
    /// default. The default route stays.
    RemoveRoute {
        id: String,
    },
    /// Add block `block` (fresh id, rules included) to route `route_id` at
    /// `placement` in one mutation: either both land or neither does.
    #[serde(rename_all = "camelCase")]
    CreateRuleBlockInRoute {
        block: Box<RuleBlock>,
        route_id: String,
        placement: BlockPlacement,
    },
    /// Copy block `block_id` into `new_block` and point route `route_id`'s
    /// reference at the copy in one mutation, keeping the reference's position
    /// and enabled flag. The copy's id and rule ids are the caller's.
    #[serde(rename_all = "camelCase")]
    ForkRuleBlockInRoute {
        block_id: String,
        route_id: String,
        new_block: Box<RuleBlock>,
    },
    /// Put block `block_id` at `placement` in route `route_id`: inserted when
    /// the route does not list it, moved when it does (keeping its enabled
    /// flag). A placement whose anchor is missing is rejected, never appended.
    #[serde(rename_all = "camelCase")]
    PlaceRouteBlock {
        route_id: String,
        block_id: String,
        placement: BlockPlacement,
    },
    /// Take block `block_id` out of route `route_id` (the block itself stays).
    #[serde(rename_all = "camelCase")]
    RemoveRouteBlock {
        route_id: String,
        block_id: String,
    },
    #[serde(rename_all = "camelCase")]
    RemoveRouteBlocks {
        route_id: String,
        block_ids: Vec<String>,
    },
    #[serde(rename_all = "camelCase")]
    RenameRuleBlock {
        id: String,
        name: String,
    },
    /// Switch block `block_id` on or off in route `route_id`.
    #[serde(rename_all = "camelCase")]
    SetRouteBlockEnabled {
        route_id: String,
        block_id: String,
        enabled: bool,
    },
    /// Make a routing profile from a pasted `happ://routing` link the route of
    /// `group_id`, switched on when `activate`.
    #[serde(rename_all = "camelCase")]
    ImportRoutingLink {
        routing: Box<RoutingImport>,
        group_id: String,
        activate: bool,
    },
    /// Import a shared route package, creating or reusing rule blocks.
    #[serde(rename_all = "camelCase")]
    ImportRoutePackage {
        #[serde(default)]
        id: Option<String>,
        package: Box<RoutePackage>,
    },
    /// Run profile `profile_id` with route `route_id` (`None` or the default:
    /// whatever its group gets).
    #[serde(rename_all = "camelCase")]
    SetProfileRoute {
        profile_id: String,
        #[serde(default)]
        route_id: Option<String>,
    },

    // ---- asset files ----
    /// Add or replace an asset entry (by `id`).
    UpsertAssetFile {
        asset: Box<AssetFile>,
    },
    RemoveAssetFile {
        id: String,
    },

    // ---- settings / active ----
    /// Replace the whole settings block (the UI builds the next one from the prev).
    SetSettings {
        settings: Box<AdvancedSettings>,
    },
    /// Set (or clear) the active profile id.
    SetActive {
        #[serde(default)]
        id: Option<String>,
    },

    // ---- bulk ----
    /// Restore a backup, merging into or replacing the current state. Replace keeps
    /// the current profiles (backups carry none).
    ImportBackup {
        // Same wire shape; the deserializer only upgrades older documents first.
        #[serde(deserialize_with = "migrated_backup")]
        #[specta(type = Box<AppState>)]
        incoming: Box<AppState>,
        mode: ImportMode,
    },
    /// Replace the whole persisted state wholesale (profiles included). The bulk
    /// escape hatch for one-time client migrations on hydrate; not the per-edit path.
    ReplaceState {
        state: Box<AppState>,
    },
}

/// A backup read for a restore: migrated like stored state and typed. A profile
/// that still doesn't fit is left out and counted, so one bad entry doesn't cost
/// the whole restore.
#[derive(Debug, Clone, PartialEq)]
pub struct Backup {
    pub state: AppState,
    pub skipped_profiles: u32,
}

impl Backup {
    /// Read a backup document of any past schema; a newer one is refused.
    pub fn read(mut doc: serde_json::Value) -> Result<Self, String> {
        crate::migrate::migrate_backup(&mut doc)?;
        // Taken out to be typed one at a time.
        let profiles = doc
            .as_object_mut()
            .and_then(|o| o.remove("profiles"))
            .and_then(|v| match v {
                serde_json::Value::Array(items) => Some(items),
                _ => None,
            })
            .unwrap_or_default();
        let mut state: AppState = serde_json::from_value(doc).map_err(|e| e.to_string())?;
        let total = profiles.len();
        state.profiles = profiles
            .into_iter()
            .filter_map(|p| serde_json::from_value(p).ok())
            .collect();
        let skipped_profiles = u32::try_from(total - state.profiles.len()).unwrap_or(u32::MAX);
        Ok(Self {
            state,
            skipped_profiles,
        })
    }
}

impl<'de> Deserialize<'de> for Backup {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        use serde::de::Error;
        Self::read(serde_json::Value::deserialize(d)?).map_err(D::Error::custom)
    }
}

/// Written as the state it carries, the shape [`Backup::read`] takes back.
impl Serialize for Backup {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.state.serialize(s)
    }
}

/// Read a backup of any past schema through the migration ladder before typing
/// it, since typing would default the fields the migrations read.
fn migrated_backup<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Box<AppState>, D::Error> {
    Backup::deserialize(d).map(|b| Box::new(b.state))
}

/// The group whose name matches `name` case-insensitively, ignoring surrounding
/// whitespace — the one lookup both validation and application use, so a name
/// validation expects to reuse is the name application reuses.
fn group_by_name<'a>(state: &'a AppState, name: &str) -> Option<&'a Group> {
    let key = name.trim().to_lowercase();
    state
        .groups
        .iter()
        .find(|g| g.name.trim().to_lowercase() == key)
}

/// Group/member limits for a wholesale incoming group list (backup import,
/// state replace). Over-limit input is rejected here, at the mutation
/// boundary, instead of being silently truncated by a later fixup.
fn validate_proxy_group_limits(groups: &[ProxyGroup]) -> Result<(), String> {
    if groups.len() > crate::proxy_group::MAX_PROXY_GROUPS {
        return Err(format!(
            "proxy group count {} exceeds the limit of {}",
            groups.len(),
            crate::proxy_group::MAX_PROXY_GROUPS
        ));
    }
    let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
    for group in groups {
        if !seen.insert(group.id.as_str()) {
            return Err(format!("duplicate proxy group id: {}", group.id));
        }
        if group.members.len() > crate::proxy_group::MAX_PROXY_GROUP_MEMBERS {
            return Err(format!(
                "proxy group \"{}\" has {} members, over the limit of {}",
                group.id,
                group.members.len(),
                crate::proxy_group::MAX_PROXY_GROUP_MEMBERS
            ));
        }
    }
    Ok(())
}

fn validate_new_group_id(state: &AppState, id: &str, name: &str) -> Result<(), String> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    if group_by_name(state, trimmed).is_some() {
        return Ok(());
    }
    if state.groups.iter().any(|g| g.id == id) {
        return Err(format!("duplicate group id: {id}"));
    }
    Ok(())
}

/// The destination write fixup will actually persist for a typed/legacy pair,
/// mirroring `sync_typed_targets`: a non-empty legacy projection that disagrees
/// with the typed target wins (it is the later edit), an empty one leaves the
/// typed target authoritative, and with no typed target the legacy string
/// derives (with stored-profile precedence over the reserved encodings).
fn effective_saved_target(
    state: &AppState,
    typed: &Option<crate::proxy_group::RouteTarget>,
    legacy: &str,
) -> crate::proxy_group::RouteTarget {
    let profile_ids: std::collections::HashSet<String> =
        state.profiles.iter().map(|p| p.meta().id.clone()).collect();
    crate::proxy_group::resolve_route_target(typed.as_ref(), legacy, &profile_ids)
}

/// Check the destination a rule write will save, not just the typed field: a
/// legacy `group:<missing>` with no typed target is saved as that group, and a
/// typed group a conflicting legacy string replaces must not be validated in
/// its place. A rule already stored with the same unresolved destination stays
/// editable.
fn validate_saved_rule_target(
    state: &AppState,
    block_id: &str,
    rule: &RoutingRule,
) -> Result<(), String> {
    let effective = effective_saved_target(state, &rule.target, &rule.outbound_tag);
    if effective.is_group() {
        let unchanged = state
            .rule_blocks
            .iter()
            .find(|b| b.id == block_id)
            .and_then(|b| b.rules.iter().find(|r| r.id == rule.id))
            .is_some_and(|prev| {
                effective_saved_target(state, &prev.target, &prev.outbound_tag) == effective
            });
        if !unchanged {
            return validate_route_target(state, &effective);
        }
    }
    Ok(())
}

/// A block created or forked by the UI carries its own rule ids: they must be
/// present and unique inside the block.
fn validate_block_rule_ids(block: &RuleBlock) -> Result<(), String> {
    let mut seen = std::collections::HashSet::with_capacity(block.rules.len());
    for rule in &block.rules {
        if rule.id.trim().is_empty() {
            return Err(format!("routing rule id is empty in block: {}", block.id));
        }
        if !seen.insert(rule.id.as_str()) {
            return Err(format!(
                "duplicate routing rule id in block {}: {}",
                block.id, rule.id
            ));
        }
    }
    Ok(())
}

/// The anchor of a route-block placement must be in that route, and never the
/// block being placed itself.
fn validate_block_anchor(
    route: &Route,
    placement: &BlockPlacement,
    moving: Option<&str>,
) -> Result<(), String> {
    let (BlockPlacement::Before { id } | BlockPlacement::After { id }) = placement else {
        return Ok(());
    };
    if moving == Some(id.as_str()) {
        return Err(format!("route block cannot move relative to itself: {id}"));
    }
    if !route.blocks.iter().any(|b| b.block_id == *id) {
        return Err(format!("route block anchor not found: {}/{id}", route.id));
    }
    Ok(())
}

/// Validate invariants that must reject an invalid [`MutationIntent`] before
/// applying or persisting it.
pub fn validate_mutation(state: &AppState, intent: &MutationIntent) -> Result<(), String> {
    match intent {
        MutationIntent::EnsureGroup { id, name, .. } => validate_new_group_id(state, id, name),
        MutationIntent::MoveGroup { id, placement } => {
            if !state.groups.iter().any(|group| group.id == *id) {
                return Err(format!("group not found: {id}"));
            }
            if id == BASE_GROUP_ID {
                return Err("base group cannot move".into());
            }
            if let RulePlacement::Before { id: anchor } | RulePlacement::After { id: anchor } =
                placement
            {
                if anchor == id {
                    return Err(format!("group cannot move relative to itself: {id}"));
                }
                if !state.groups.iter().any(|group| group.id == *anchor) {
                    return Err(format!("group anchor not found: {anchor}"));
                }
                if anchor == BASE_GROUP_ID && matches!(placement, RulePlacement::Before { .. }) {
                    return Err("group cannot move before the base group".into());
                }
            }
            Ok(())
        }
        MutationIntent::UpsertSub {
            create_group: Some(spec),
            ..
        } => validate_new_group_id(state, &spec.id, &spec.name),
        MutationIntent::UpsertProxyGroup { group } => {
            let previous = state.proxy_groups.iter().find(|g| g.id == group.id);
            validate_proxy_group(state, group, previous)
        }
        MutationIntent::RemoveProxyGroup { id } => {
            if let Some(group) = state.proxy_groups.iter().find(|g| g.id == *id)
                && group.is_subscription_owned()
            {
                return Err(format!(
                    "subscription-owned proxy group cannot be removed directly: {id}"
                ));
            }
            Ok(())
        }
        MutationIntent::CloneProxyGroup { id, new_id, name } => {
            if state.proxy_groups.iter().any(|g| g.id == *new_id) {
                return Err(format!("duplicate proxy group id: {new_id}"));
            }
            if new_id.trim().is_empty()
                || new_id.chars().count() > crate::proxy_group::MAX_PROXY_GROUP_KEY_LEN
            {
                return Err("proxy group id is empty or too long".into());
            }
            if new_id != new_id.trim() {
                return Err("proxy group id cannot have surrounding whitespace".into());
            }
            if name.trim().is_empty() {
                return Err("proxy group name cannot be empty".into());
            }
            if name.chars().count() > crate::proxy_group::MAX_PROXY_GROUP_NAME_LEN {
                return Err(format!(
                    "proxy group name exceeds {} characters",
                    crate::proxy_group::MAX_PROXY_GROUP_NAME_LEN
                ));
            }
            if state.proxy_groups.len() >= crate::proxy_group::MAX_PROXY_GROUPS {
                return Err(format!(
                    "proxy group count limit of {} reached",
                    crate::proxy_group::MAX_PROXY_GROUPS
                ));
            }
            let source = state
                .proxy_groups
                .iter()
                .find(|g| g.id == *id)
                .ok_or_else(|| format!("proxy group not found: {id}"))?;
            if source.members.len() > crate::proxy_group::MAX_PROXY_GROUP_MEMBERS {
                return Err(format!(
                    "proxy group \"{id}\" has {} members, over the limit of {}",
                    source.members.len(),
                    crate::proxy_group::MAX_PROXY_GROUP_MEMBERS
                ));
            }
            Ok(())
        }
        MutationIntent::SetProxyGroupMemberSelection {
            group_id,
            member_key,
        } => {
            let group = state
                .proxy_groups
                .iter()
                .find(|g| g.id == *group_id)
                .ok_or_else(|| format!("proxy group not found: {group_id}"))?;
            if group.mode == ProxyGroupMode::AutoLatency && member_key.is_some() {
                return Err(format!(
                    "auto-latency proxy group cannot have a selected member: {group_id}"
                ));
            }
            if let Some(key) = member_key
                && group.member_by_key(key).is_none()
            {
                return Err(format!("selected member not found: {key}"));
            }
            Ok(())
        }
        MutationIntent::SetActiveTarget {
            target: Some(target),
        } => validate_active_target(state, target),
        MutationIntent::SetRoutingRuleTarget {
            block_id,
            rule_id,
            target,
        } => {
            if !state
                .rule_blocks
                .iter()
                .any(|b| b.id == *block_id && b.rules.iter().any(|r| r.id == *rule_id))
            {
                return Err(format!("routing rule not found: {block_id}/{rule_id}"));
            }
            validate_route_target(state, target)
        }
        MutationIntent::SetRouteFinalTarget { route_id, target } => {
            if !state.routes.iter().any(|r| r.id == *route_id) {
                return Err(format!("route not found: {route_id}"));
            }
            validate_route_target(state, target)
        }
        MutationIntent::UpsertRoutingRule { block_id, rule } => {
            validate_saved_rule_target(state, block_id, rule)
        }
        MutationIntent::UpsertRoute { route } | MutationIntent::UpdateRoute { route } => {
            if matches!(intent, MutationIntent::UpdateRoute { .. })
                && !state.routes.iter().any(|r| r.id == route.id)
            {
                return Err(format!("route not found: {}", route.id));
            }
            let effective =
                effective_saved_target(state, &route.final_target, &route.final_outbound);
            if effective.is_group() {
                let unchanged =
                    state
                        .routes
                        .iter()
                        .find(|r| r.id == route.id)
                        .is_some_and(|prev| {
                            effective_saved_target(state, &prev.final_target, &prev.final_outbound)
                                == effective
                        });
                if !unchanged {
                    return validate_route_target(state, &effective);
                }
            }
            Ok(())
        }
        MutationIntent::CloneProfile { new_id, .. } => {
            if state.profiles.iter().any(|p| p.meta().id == *new_id) {
                return Err(format!("duplicate profile id: {new_id}"));
            }
            Ok(())
        }
        MutationIntent::AddProfiles { profiles } => {
            let mut seen: std::collections::HashSet<&str> = state
                .profiles
                .iter()
                .map(|p| p.meta().id.as_str())
                .collect();
            for p in profiles {
                let id = p.meta().id.as_str();
                if !seen.insert(id) {
                    return Err(format!("duplicate profile id: {id}"));
                }
            }
            Ok(())
        }
        MutationIntent::ImportBackup { incoming, mode } => match mode {
            // A replace keeps the profiles already here and adds the backup's own; a
            // repeated id among the rows it adds would land twice.
            ImportMode::Replace => {
                let existing: std::collections::HashSet<&str> = state
                    .profiles
                    .iter()
                    .map(|p| p.meta().id.as_str())
                    .collect();
                let mut seen = std::collections::HashSet::with_capacity(incoming.profiles.len());
                for p in &incoming.profiles {
                    let id = p.meta().id.as_str();
                    if existing.contains(id) {
                        continue;
                    }
                    if !seen.insert(id) {
                        return Err(format!("duplicate profile id: {id}"));
                    }
                }
                validate_proxy_group_limits(&incoming.proxy_groups)
            }
            // A merge discards every incoming row that resolves to a profile already
            // stored here, by id or by identity, so a repeated id is only a problem
            // when it leaves more than one row to add.
            ImportMode::Merge => {
                let mut resolved: std::collections::HashMap<&str, Option<&str>> =
                    std::collections::HashMap::with_capacity(incoming.profiles.len());
                for p in &incoming.profiles {
                    let id = p.meta().id.as_str();
                    // The same precedence `merge_backup`'s `matched_ids` uses: an exact
                    // id wins over an identity match elsewhere in the stored set.
                    let kept = state
                        .profiles
                        .iter()
                        .find(|old| old.meta().id == id)
                        .or_else(|| {
                            state
                                .profiles
                                .iter()
                                .find(|old| crate::sub_apply::same_profile_identity(old, p))
                        })
                        .map(|old| old.meta().id.as_str());
                    if resolved
                        .get(id)
                        .is_some_and(|previous| *previous != kept || kept.is_none())
                    {
                        return Err(format!("duplicate profile id: {id}"));
                    }
                    resolved.insert(id, kept);
                }
                validate_proxy_group_limits(&incoming.proxy_groups)?;
                // The merged total must also fit: incoming groups matched to a
                // kept one (the same `matched_ids` mapping `merge_backup`
                // inserts with) are not added on top of it.
                let proxy_groups = matched_ids(
                    &state.proxy_groups,
                    &incoming.proxy_groups,
                    |a, b| a.id == b.id || (a.name == b.name && a.engine == b.engine),
                    |g| &g.id,
                    true,
                );
                let unmatched = incoming
                    .proxy_groups
                    .iter()
                    .filter(|g| !proxy_groups.contains_key(&g.id))
                    .count();
                if state.proxy_groups.len() + unmatched > crate::proxy_group::MAX_PROXY_GROUPS {
                    return Err(format!(
                        "proxy group count {} exceeds the limit of {}",
                        state.proxy_groups.len() + unmatched,
                        crate::proxy_group::MAX_PROXY_GROUPS
                    ));
                }
                Ok(())
            }
        },
        MutationIntent::ReplaceState { state: replacement } => {
            let mut seen = std::collections::HashSet::with_capacity(replacement.profiles.len());
            for p in &replacement.profiles {
                let id = p.meta().id.as_str();
                if !seen.insert(id) {
                    return Err(format!("duplicate profile id: {id}"));
                }
            }
            validate_proxy_group_limits(&replacement.proxy_groups)
        }
        MutationIntent::MoveRoutingRule {
            block_id,
            id,
            placement,
        } => {
            let block = state
                .rule_blocks
                .iter()
                .find(|b| b.id == *block_id)
                .ok_or_else(|| format!("rule block not found: {block_id}"))?;
            if !block.rules.iter().any(|r| r.id == *id) {
                return Err(format!("routing rule not found: {block_id}/{id}"));
            }
            if let RulePlacement::Before { id: anchor } | RulePlacement::After { id: anchor } =
                placement
            {
                if anchor == id {
                    return Err(format!("routing rule cannot move relative to itself: {id}"));
                }
                if !block.rules.iter().any(|r| r.id == *anchor) {
                    return Err(format!(
                        "routing rule anchor not found: {block_id}/{anchor}"
                    ));
                }
            }
            Ok(())
        }
        MutationIntent::CreateRoutingRule { block_id, rule } => {
            let block = state
                .rule_blocks
                .iter()
                .find(|b| b.id == *block_id)
                .ok_or_else(|| format!("rule block not found: {block_id}"))?;
            if rule.id.trim().is_empty() {
                return Err("routing rule id is empty".into());
            }
            if block.rules.iter().any(|r| r.id == rule.id) {
                return Err(format!(
                    "routing rule already exists: {block_id}/{}",
                    rule.id
                ));
            }
            validate_saved_rule_target(state, block_id, rule)
        }
        MutationIntent::EditRoutingRule { block_id, id, rule } => {
            let block = state
                .rule_blocks
                .iter()
                .find(|b| b.id == *block_id)
                .ok_or_else(|| format!("rule block not found: {block_id}"))?;
            if !block.rules.iter().any(|r| r.id == *id) {
                return Err(format!("routing rule not found: {block_id}/{id}"));
            }
            if rule.id != *id {
                return Err(format!(
                    "routing rule id cannot change: {id} -> {}",
                    rule.id
                ));
            }
            validate_saved_rule_target(state, block_id, rule)
        }
        MutationIntent::CreateRuleBlockInRoute {
            block,
            route_id,
            placement,
        } => {
            if block.id.trim().is_empty() {
                return Err("rule block id is empty".into());
            }
            if state.rule_blocks.iter().any(|b| b.id == block.id) {
                return Err(format!("rule block already exists: {}", block.id));
            }
            validate_block_rule_ids(block)?;
            let route = state
                .routes
                .iter()
                .find(|r| r.id == *route_id)
                .ok_or_else(|| format!("route not found: {route_id}"))?;
            if route.blocks.iter().any(|r| r.block_id == block.id) {
                return Err(format!(
                    "route already lists block: {route_id}/{}",
                    block.id
                ));
            }
            validate_block_anchor(route, placement, None)
        }
        MutationIntent::ForkRuleBlockInRoute {
            block_id,
            route_id,
            new_block,
        } => {
            if !state.rule_blocks.iter().any(|b| b.id == *block_id) {
                return Err(format!("rule block not found: {block_id}"));
            }
            let route = state
                .routes
                .iter()
                .find(|r| r.id == *route_id)
                .ok_or_else(|| format!("route not found: {route_id}"))?;
            if !route.blocks.iter().any(|r| r.block_id == *block_id) {
                return Err(format!("route does not list block: {route_id}/{block_id}"));
            }
            if new_block.id.trim().is_empty() {
                return Err("rule block id is empty".into());
            }
            if new_block.id == *block_id || state.rule_blocks.iter().any(|b| b.id == new_block.id) {
                return Err(format!("rule block already exists: {}", new_block.id));
            }
            validate_block_rule_ids(new_block)
        }
        MutationIntent::PlaceRouteBlock {
            route_id,
            block_id,
            placement,
        } => {
            if !state.rule_blocks.iter().any(|b| b.id == *block_id) {
                return Err(format!("rule block not found: {block_id}"));
            }
            let route = state
                .routes
                .iter()
                .find(|r| r.id == *route_id)
                .ok_or_else(|| format!("route not found: {route_id}"))?;
            validate_block_anchor(route, placement, Some(block_id))
        }
        MutationIntent::RemoveRouteBlock { route_id, block_id } => {
            let route = state
                .routes
                .iter()
                .find(|r| r.id == *route_id)
                .ok_or_else(|| format!("route not found: {route_id}"))?;
            if !route.blocks.iter().any(|r| r.block_id == *block_id) {
                return Err(format!("route does not list block: {route_id}/{block_id}"));
            }
            Ok(())
        }
        MutationIntent::RemoveRouteBlocks {
            route_id,
            block_ids,
        } => {
            let route = state
                .routes
                .iter()
                .find(|r| r.id == *route_id)
                .ok_or_else(|| format!("route not found: {route_id}"))?;
            let mut seen = std::collections::HashSet::new();
            for id in block_ids {
                if !seen.insert(id) || !route.blocks.iter().any(|b| b.block_id == *id) {
                    return Err(format!("invalid route block: {route_id}/{id}"));
                }
            }
            if block_ids.is_empty() {
                return Err("no route blocks selected".into());
            }
            Ok(())
        }
        MutationIntent::RenameRuleBlock { id, .. } => {
            if !state.rule_blocks.iter().any(|b| b.id == *id) {
                return Err(format!("rule block not found: {id}"));
            }
            Ok(())
        }
        MutationIntent::SetRouteBlockEnabled {
            route_id, block_id, ..
        } => {
            let route = state
                .routes
                .iter()
                .find(|r| r.id == *route_id)
                .ok_or_else(|| format!("route not found: {route_id}"))?;
            if !route.blocks.iter().any(|r| r.block_id == *block_id) {
                return Err(format!("route does not list block: {route_id}/{block_id}"));
            }
            Ok(())
        }
        MutationIntent::ImportRoutingRules { block_id, .. } => {
            if state.rule_blocks.iter().any(|b| b.id == *block_id) {
                Ok(())
            } else {
                Err(format!("rule block not found: {block_id}"))
            }
        }
        _ => Ok(()),
    }
}

/// Apply one mutation to `prev` and return the canonical next state: validate,
/// apply the intent, reject a newly introduced local-port collision, then run the
/// write fixups. A backup import also stamps the current schema version so every
/// shell persists the same restored state.
pub fn run_mutation_in_memory(
    prev: &AppState,
    intent: &MutationIntent,
    supports_proxy_modes: bool,
) -> Result<AppState, String> {
    validate_mutation(prev, intent)?;
    let mut next = prev.clone();
    apply_mutation(&mut next, intent);
    if let Some(clash) = next
        .settings
        .new_port_collision(&prev.settings, supports_proxy_modes)
    {
        return Err(clash.to_string());
    }
    crate::state::apply_write_fixups(&mut next);
    if matches!(intent, MutationIntent::ImportBackup { .. }) {
        next.schema_version = crate::migrate::SCHEMA_VERSION;
    }
    Ok(next)
}

/// Drop a removed folder or subscription id from every proxy group's source
/// lists, so a mixed group keeps its other valid sources instead of a dangling
/// reference.
fn prune_membership_sources(state: &mut AppState, folder: Option<&str>, sub: Option<&str>) {
    for group in &mut state.proxy_groups {
        match &mut group.membership {
            ProxyGroupMembership::Folder { folder_ids, .. } => {
                if let Some(id) = folder {
                    folder_ids.retain(|g| g != id);
                }
            }
            ProxyGroupMembership::Subscription { sub_ids, .. } => {
                if let Some(id) = sub {
                    sub_ids.retain(|s| s != id);
                }
            }
            ProxyGroupMembership::Dynamic {
                folder_ids,
                sub_ids,
                ..
            } => {
                if let Some(id) = folder {
                    folder_ids.retain(|g| g != id);
                }
                if let Some(id) = sub {
                    sub_ids.retain(|s| s != id);
                }
            }
            ProxyGroupMembership::Explicit => {}
        }
    }
}

/// Apply one [`MutationIntent`] to `state` in place. Pure: no I/O. Invariants that
/// span the edit (dangling `active_id`, orphaned-group profiles) are left to the
/// write-side middleware chain, which runs after this.
pub fn apply_mutation(state: &mut AppState, intent: &MutationIntent) {
    match intent {
        MutationIntent::UpsertProfile { profile } => {
            upsert_profile_front(&mut state.profiles, (**profile).clone());
        }
        MutationIntent::RemoveProfiles { ids } => {
            let remove: std::collections::HashSet<&str> = ids.iter().map(String::as_str).collect();
            state
                .profiles
                .retain(|p| !remove.contains(p.meta().id.as_str()));
        }
        MutationIntent::CloneProfile {
            id,
            new_id,
            remarks,
        } => {
            if let Some(idx) = state.profiles.iter().position(|p| p.meta().id == *id) {
                let mut copy = state.profiles[idx].clone();
                let m = copy.meta_mut();
                m.id = new_id.clone();
                m.remarks = remarks.clone();
                m.sub_id = None;
                state.profiles.insert(idx + 1, copy);
            }
        }
        MutationIntent::MoveProfiles { ids, group_id } => {
            let sub_target: std::collections::HashMap<&str, &str> = state
                .subscriptions
                .iter()
                .map(|s| {
                    (
                        s.id.as_str(),
                        s.group_id.as_deref().unwrap_or(BASE_GROUP_ID),
                    )
                })
                .collect();
            let selected: std::collections::HashSet<&str> =
                ids.iter().map(String::as_str).collect();
            for p in state.profiles.iter_mut() {
                if selected.contains(p.meta().id.as_str()) {
                    let m = p.meta_mut();
                    m.group_id = group_id.clone();
                    if let Some(sid) = m.sub_id.as_deref()
                        && sub_target.get(sid).copied() != Some(group_id.as_str())
                    {
                        m.sub_id = None;
                    }
                }
            }
        }
        MutationIntent::AddProfiles { profiles } => {
            let mut next = profiles.clone();
            next.append(&mut state.profiles);
            state.profiles = next;
        }
        MutationIntent::DeduplicateProfiles {
            active_id,
            group_id,
        } => {
            let scope = DedupScope::for_manual_dedup(group_id.as_deref());
            dedup_profiles_in_state(state, active_id.as_deref(), scope);
        }

        MutationIntent::AddGroup { id, name, sub_id } => {
            state.groups.push(Group {
                id: id.clone(),
                name: name.clone(),
                sub_id: sub_id.clone(),
            });
        }
        MutationIntent::EnsureGroup { id, name, sub_id } => {
            let trimmed = name.trim();
            if trimmed.is_empty() {
                return;
            }
            if group_by_name(state, trimmed).is_some() {
                return;
            }
            state.groups.push(Group {
                id: id.clone(),
                name: trimmed.to_string(),
                sub_id: sub_id.clone(),
            });
        }
        MutationIntent::RenameGroup { id, name } => {
            if let Some(g) = state.groups.iter_mut().find(|g| g.id == *id) {
                g.name = name.clone();
            }
        }
        MutationIntent::RemoveGroup { id } => {
            // The base group can never be removed.
            if id == BASE_GROUP_ID {
                return;
            }
            state.groups.retain(|g| g.id != *id);
            state.profiles.retain(|p| p.meta().group_id != *id);
            // A proxy group names folders by id: a removed folder must not keep
            // disabling a group that still has other valid sources.
            prune_membership_sources(state, Some(id), None);
            // A subscription left pointing at the removed group would stamp its
            // next fetch with a group nobody lists, and its profiles would vanish.
            for sub in &mut state.subscriptions {
                if sub.group_id.as_deref() == Some(id.as_str()) {
                    sub.group_id = Some(BASE_GROUP_ID.into());
                }
            }
        }
        MutationIntent::ReorderGroups { from, to } => {
            // g-main stays pinned at index 0: never move it, never drop above it.
            let pinned = usize::from(
                state
                    .groups
                    .first()
                    .map(|g| g.id == BASE_GROUP_ID)
                    .unwrap_or(false),
            );
            let from = *from as usize;
            if from < pinned {
                return;
            }
            move_item_by_index(&mut state.groups, from, (*to as usize).max(pinned));
        }

        MutationIntent::MoveGroup { id, placement } => {
            if validate_mutation(state, intent).is_ok() {
                move_item_by_id(&mut state.groups, id, placement);
            }
        }

        MutationIntent::UpsertProxyGroup { group } => {
            let mut group = (**group).clone();
            if group.mode == ProxyGroupMode::AutoLatency {
                group.selected_member_key = None;
            }
            upsert_by_id(&mut state.proxy_groups, group);
        }
        MutationIntent::RemoveProxyGroup { id } => {
            state.proxy_groups.retain(|g| g.id != *id);
        }
        MutationIntent::CloneProxyGroup { id, new_id, name } => {
            if let Some(idx) = state.proxy_groups.iter().position(|g| g.id == *id) {
                let source = state.proxy_groups[idx].clone();
                // Clone-as-editable: the copy is a user group with an
                // explicit member list materialized from the source's
                // resolution, so no later provider refresh rewrites it.
                // Dynamic membership (folder/subscription) becomes the
                // members it resolves to right now.
                let members = crate::proxy_group::resolve_proxy_group_members(state, &source)
                    .map(|outcome| outcome.members)
                    .unwrap_or_else(|_| source.members.clone());
                let mut used_keys: std::collections::HashSet<String> = Default::default();
                let mut key_map: std::collections::HashMap<String, String> = Default::default();
                let mut remapped = Vec::with_capacity(members.len());
                for mut member in members {
                    let base = crate::proxy_group::cloned_member_key(new_id, &member.key);
                    let mut key = base.clone();
                    let mut n = 2u32;
                    while !used_keys.insert(key.clone()) {
                        key = format!("{base}-{n}");
                        n += 1;
                    }
                    key_map.insert(member.key.clone(), key.clone());
                    member.key = key;
                    // An unresolved source member (a withdrawn provider
                    // entry) becomes an explicit unavailable placeholder: a
                    // user group's identity fallback is anywhere in state,
                    // and an inherited provider identity snapshot would let
                    // the clone silently bind to an arbitrary user twin. The
                    // user can assign a profile by editing the member later.
                    if member.profile_id.is_none() {
                        member.withdrawn = false;
                        let placeholder = member
                            .source_tag
                            .clone()
                            .filter(|t| !t.trim().is_empty())
                            .unwrap_or_else(|| member.key.clone());
                        member.identity =
                            crate::proxy_group::unavailable_entry_identity(&placeholder);
                    } else {
                        member.withdrawn = false;
                    }
                    remapped.push(member);
                }
                let mut copy = source;
                copy.id = new_id.clone();
                copy.name = name.clone();
                copy.origin = crate::proxy_group::ProxyGroupOrigin::User;
                copy.membership = crate::proxy_group::ProxyGroupMembership::Explicit;
                copy.members = remapped;
                if copy.mode == ProxyGroupMode::Manual {
                    copy.selected_member_key = copy
                        .selected_member_key
                        .as_deref()
                        .and_then(|key| key_map.get(key).cloned());
                }
                state.proxy_groups.insert(idx + 1, copy);
            }
        }
        MutationIntent::ReorderProxyGroups { from, to } => {
            move_item_by_index(&mut state.proxy_groups, *from as usize, *to as usize);
        }
        MutationIntent::SetProxyGroupMemberSelection {
            group_id,
            member_key,
        } => {
            if let Some(group) = state.proxy_groups.iter_mut().find(|g| g.id == *group_id) {
                group.selected_member_key = member_key.clone();
            }
        }
        MutationIntent::SetActiveTarget { target } => {
            state.active_target = target.clone();
            state.active_id = target
                .as_ref()
                .and_then(ActiveTarget::profile_id)
                .map(str::to_string);
        }
        MutationIntent::SetRoutingRuleTarget {
            block_id,
            rule_id,
            target,
        } => {
            if let Some(rule) = state
                .rule_blocks
                .iter_mut()
                .find(|b| b.id == *block_id)
                .and_then(|b| b.rules.iter_mut().find(|r| r.id == *rule_id))
            {
                rule.set_route_target(target.clone());
            }
        }
        MutationIntent::SetRouteFinalTarget { route_id, target } => {
            if let Some(route) = state.routes.iter_mut().find(|r| r.id == *route_id) {
                route.set_final_target(target.clone());
            }
        }

        MutationIntent::UpsertSub {
            subscription,
            original,
            create_group,
        } => {
            let mut next = (**subscription).clone();
            if let Some(stored) = state.subscriptions.iter().find(|s| s.id == next.id) {
                merge_sub_edit(&mut next, stored, original.as_deref());
            }
            if let Some(spec) = create_group {
                let trimmed = spec.name.trim();
                if trimmed.is_empty() {
                    next.group_id = Some(BASE_GROUP_ID.into());
                } else if let Some(existing) = group_by_name(state, trimmed) {
                    next.group_id = Some(existing.id.clone());
                } else {
                    state.groups.push(Group {
                        id: spec.id.clone(),
                        name: trimmed.to_string(),
                        sub_id: Some(next.id.clone()),
                    });
                    next.group_id = Some(spec.id.clone());
                }
            }
            // Only a real revocation removes the imported provider configs. A save that
            // merely carries the already-withdrawn permission leaves them alone, so a
            // filter edit cannot delete configs the user moved to another group.
            let saved_permission = original
                .as_deref()
                .or_else(|| state.subscriptions.iter().find(|s| s.id == next.id))
                .is_some_and(|s| s.allow_provider_configs);
            if saved_permission && !next.allow_provider_configs {
                withdraw_provider_configs(state, &next.id);
            }
            let subscription = &next;
            rename_owned_group(state, subscription);
            // A subscription drags its profiles with its group. The sub currently in
            // state is still the old one here, so compare groups and move the
            // profiles before replacing it — the intent owns its own migration.
            //
            // - `Some(old) → Some(new)`: profiles still in `old` follow; ones the
            //   user dragged to a third group stay put.
            // - `None → Some(new)`: first group assignment — pull *all* of the sub's
            //   profiles in (no previous target to preserve).
            if let Some(old_group) = state
                .subscriptions
                .iter()
                .find(|s| s.id == subscription.id)
                .map(|s| s.group_id.clone())
            {
                match (old_group, &subscription.group_id) {
                    (Some(old_g), Some(new_g)) if old_g != *new_g => {
                        migrate_profiles_to_new_group(
                            &mut state.profiles,
                            &subscription.id,
                            &old_g,
                            new_g,
                        );
                    }
                    (None, Some(new_g)) => {
                        for p in state.profiles.iter_mut() {
                            if p.meta().sub_id.as_deref() == Some(subscription.id.as_str())
                                && p.meta().group_id != *new_g
                            {
                                p.meta_mut().group_id = new_g.clone();
                            }
                        }
                    }
                    _ => {}
                }
            }
            upsert_by_id(&mut state.subscriptions, next);
        }
        MutationIntent::SetSubError { id, message } => {
            if let Some(sub) = state.subscriptions.iter_mut().find(|s| s.id == *id) {
                sub.last_error = Some(message.clone());
                sub.last_error_kind = None;
            }
        }
        MutationIntent::RemoveSub { id, delete_group } => {
            let group = state
                .subscriptions
                .iter()
                .find(|s| s.id == *id)
                .and_then(|s| s.group_id.clone());
            state.profiles = remove_profiles_by_sub_id(&state.profiles, id, group.as_deref());
            state.subscriptions.retain(|s| s.id != *id);
            // Proxy groups name subscriptions by id: a removed subscription
            // must not keep disabling a group that still has other sources.
            // The folder its deletion removes is pruned the same way.
            let removed_group = if *delete_group {
                group.filter(|g| owned_group_is_empty(state, id, g))
            } else {
                None
            };
            prune_membership_sources(state, removed_group.as_deref(), Some(id));
            remove_provider_routing(state, id);
            if let Some(g) = removed_group {
                state.groups.retain(|x| x.id != g);
            }
            // A group this subscription made is an ordinary one from now on.
            for g in &mut state.groups {
                if g.sub_id.as_deref() == Some(id.as_str()) {
                    g.sub_id = None;
                }
            }
        }

        MutationIntent::ResolveSubChange {
            sub_id,
            digests,
            accept,
            activate,
            at,
        } => resolve_changes(state, sub_id, digests, *accept, *activate, at),
        MutationIntent::WithdrawProviderConfigs { sub_id } => {
            withdraw_provider_configs(state, sub_id);
        }

        MutationIntent::UpsertRoutingRule { block_id, rule } => {
            if let Some(b) = block_mut(state, block_id) {
                upsert_by_id(&mut b.rules, (**rule).clone());
            }
        }
        MutationIntent::RemoveRoutingRule { block_id, id } => {
            if let Some(b) = block_mut(state, block_id) {
                b.rules.retain(|r| r.id != *id);
            }
        }
        MutationIntent::ReorderRoutingRules { block_id, from, to } => {
            if let Some(b) = block_mut(state, block_id) {
                move_item_by_index(&mut b.rules, *from as usize, *to as usize);
            }
        }
        MutationIntent::MoveRoutingRule {
            block_id,
            id,
            placement,
        } => {
            if let Some(b) = block_mut(state, block_id) {
                move_item_by_id(&mut b.rules, id, placement);
            }
        }
        MutationIntent::CreateRoutingRule { block_id, rule } => {
            if let Some(b) = block_mut(state, block_id) {
                // Same classifier the catch-all report uses: a rule that keeps
                // every condition matches everything, and below another such
                // rule it would never see a connection.
                let at = if matches_every_connection(rule) {
                    b.rules.len()
                } else {
                    b.rules
                        .iter()
                        .position(|r| r.enabled && matches_every_connection(r))
                        .unwrap_or(b.rules.len())
                };
                b.rules.insert(at, (**rule).clone());
            }
        }
        MutationIntent::EditRoutingRule { block_id, id, rule } => {
            if let Some(slot) =
                block_mut(state, block_id).and_then(|b| b.rules.iter_mut().find(|r| r.id == *id))
            {
                *slot = (**rule).clone();
            }
        }
        MutationIntent::ImportRoutingRules {
            block_id,
            rules,
            mode,
        } => {
            if let Some(b) = block_mut(state, block_id) {
                match mode {
                    ImportMode::Replace => b.rules = rules.clone(),
                    ImportMode::Merge => b.rules.extend(rules.iter().cloned()),
                }
            }
        }

        MutationIntent::UpsertRuleBlock { block } => {
            upsert_by_id(&mut state.rule_blocks, (**block).clone());
        }
        MutationIntent::RemoveRuleBlock { id } => {
            state.rule_blocks.retain(|b| b.id != *id);
            for r in &mut state.routes {
                r.blocks.retain(|b| b.block_id != *id);
            }
        }
        MutationIntent::UpsertRoute { route } | MutationIntent::UpdateRoute { route } => {
            upsert_route(state, (**route).clone());
        }
        MutationIntent::RemoveRoute { id } => {
            if id != DEFAULT_ROUTE_ID {
                state.routes.retain(|r| r.id != *id);
            }
        }
        MutationIntent::CreateRuleBlockInRoute {
            block,
            route_id,
            placement,
        } => {
            state.rule_blocks.push((**block).clone());
            place_route_block(state, route_id, &block.id, placement);
        }
        MutationIntent::ForkRuleBlockInRoute {
            block_id,
            route_id,
            new_block,
        } => {
            // Re-point the route first: a reference is only swapped once its
            // replacement block is in the state, so no reader sees a dangling id.
            state.rule_blocks.push((**new_block).clone());
            if let Some(route) = state.routes.iter_mut().find(|r| r.id == *route_id)
                && let Some(slot) = route.blocks.iter_mut().find(|b| b.block_id == *block_id)
            {
                slot.block_id = new_block.id.clone();
            }
        }
        MutationIntent::PlaceRouteBlock {
            route_id,
            block_id,
            placement,
        } => place_route_block(state, route_id, block_id, placement),
        MutationIntent::RemoveRouteBlock { route_id, block_id } => {
            if let Some(route) = state.routes.iter_mut().find(|r| r.id == *route_id) {
                route.blocks.retain(|b| b.block_id != *block_id);
            }
        }
        MutationIntent::RemoveRouteBlocks {
            route_id,
            block_ids,
        } => {
            if let Some(route) = state.routes.iter_mut().find(|r| r.id == *route_id) {
                route.blocks.retain(|b| !block_ids.contains(&b.block_id));
            }
        }
        MutationIntent::RenameRuleBlock { id, name } => {
            if let Some(block) = block_mut(state, id) {
                block.name = name.clone();
            }
        }
        MutationIntent::SetRouteBlockEnabled {
            route_id,
            block_id,
            enabled,
        } => {
            if let Some(route) = state.routes.iter_mut().find(|r| r.id == *route_id)
                && let Some(slot) = route.blocks.iter_mut().find(|b| b.block_id == *block_id)
            {
                slot.enabled = *enabled;
            }
        }
        MutationIntent::ImportRoutingLink {
            routing,
            group_id,
            activate,
        } => import_routing_link(state, group_id, routing, *activate),
        MutationIntent::ImportRoutePackage { id, package } => {
            let route_id = match id {
                Some(given) if !given.trim().is_empty() => {
                    let given = given.trim();
                    if state.routes.iter().any(|r| r.id == given) {
                        unique_route_id(state, given)
                    } else {
                        given.to_string()
                    }
                }
                _ => unique_route_id(state, "route"),
            };
            let mut block_refs = Vec::new();
            // Block dedup compares destinations resolved with this state's
            // stored profiles, so an imported portable rule only reuses a
            // local block whose rules read the same way here.
            let profile_ids: std::collections::HashSet<String> =
                state.profiles.iter().map(|p| p.meta().id.clone()).collect();
            for incoming in &package.blocks {
                let same = state.rule_blocks.iter().find(|b| {
                    b.source_sub_id.is_none()
                        && same_block(b, &incoming.name, &incoming.rules, &profile_ids)
                });
                let block_id = match same {
                    Some(existing) => existing.id.clone(),
                    None => {
                        let b_id = unique_block_id(state, "block");
                        state.rule_blocks.push(RuleBlock {
                            id: b_id.clone(),
                            name: incoming.name.clone(),
                            rules: incoming.rules.clone(),
                            source_sub_id: None,
                        });
                        b_id
                    }
                };
                block_refs.push(RouteBlockRef {
                    block_id,
                    enabled: incoming.enabled,
                });
            }
            // A portable final names only a special outbound; anything else
            // (a group or profile tag in a hand-built package) flattens to
            // the proxy here instead of becoming a typed target that names
            // nothing on this device.
            let final_outbound = portable_outbound(&package.final_outbound);
            let route = Route {
                id: route_id,
                name: package.name.clone(),
                enabled: true,
                profiles: Vec::new(),
                groups: Vec::new(),
                blocks: block_refs,
                final_outbound: final_outbound.clone(),
                final_target: Some(RouteTarget::from_legacy_tag(&final_outbound)),
                source_sub_id: None,
            };
            state.routes.push(route);
        }
        MutationIntent::SetProfileRoute {
            profile_id,
            route_id,
        } => set_profile_route(state, profile_id, route_id.as_deref()),

        MutationIntent::UpsertAssetFile { asset } => {
            upsert_by_id(&mut state.asset_files, (**asset).clone());
        }
        MutationIntent::RemoveAssetFile { id } => {
            state.asset_files.retain(|a| a.id != *id);
        }

        MutationIntent::SetSettings { settings } => {
            state.settings = (**settings).clone();
        }
        MutationIntent::SetActive { id } => {
            state.active_id = id.clone();
            state.active_target = id.clone().map(ActiveTarget::profile);
        }

        MutationIntent::ImportBackup { incoming, mode } => match mode {
            ImportMode::Replace => {
                // Take everything else from the backup, but never drop a profile:
                // keep the current ones and add the backup's (its hand-made
                // profiles; subscription ones are fetched again). A profile the
                // backup shares by id is the one already here. A now-dangling
                // active_id, or a profile whose group the backup lacks, is fixed
                // by the middleware that runs after this.
                let mut profiles = std::mem::take(&mut state.profiles);
                let known: std::collections::HashSet<String> =
                    profiles.iter().map(|p| p.meta().id.clone()).collect();
                profiles.extend(
                    incoming
                        .profiles
                        .iter()
                        .filter(|p| !known.contains(&p.meta().id))
                        .cloned(),
                );
                *state = (**incoming).clone();
                state.profiles = profiles;
            }
            ImportMode::Merge => {
                merge_backup(state, incoming);
                // Per-field override by the backup, matching the UI's prior merge.
                state.settings = incoming.settings.clone();
            }
        },
        MutationIntent::ReplaceState { state: replacement } => {
            *state = (**replacement).clone();
        }
    }
}

fn block_mut<'a>(state: &'a mut AppState, id: &str) -> Option<&'a mut RuleBlock> {
    state.rule_blocks.iter_mut().find(|b| b.id == id)
}

/// Insert or move `block_id` inside route `route_id` at `placement`, keeping the
/// reference's enabled flag. Validation has already checked the anchor.
fn place_route_block(
    state: &mut AppState,
    route_id: &str,
    block_id: &str,
    placement: &BlockPlacement,
) {
    let Some(route) = state.routes.iter_mut().find(|r| r.id == route_id) else {
        return;
    };
    let existing = route.blocks.iter().position(|b| b.block_id == block_id);
    let (reference, from) = match existing {
        Some(index) => (route.blocks.remove(index), Some(index)),
        None => (
            RouteBlockRef {
                block_id: block_id.to_string(),
                enabled: true,
            },
            None,
        ),
    };
    let at = match placement {
        BlockPlacement::End => Some(route.blocks.len()),
        BlockPlacement::Before { id } => route.blocks.iter().position(|b| b.block_id == *id),
        BlockPlacement::After { id } => route
            .blocks
            .iter()
            .position(|b| b.block_id == *id)
            .map(|index| index + 1),
    };
    match at {
        Some(at) => route.blocks.insert(at, reference),
        // Applied without validation: the anchor is gone, so put the block
        // back where it was rather than guessing a slot.
        None => {
            let at = from.unwrap_or(route.blocks.len()).min(route.blocks.len());
            route.blocks.insert(at, reference);
        }
    }
}

/// Add a backup's groups, subscriptions, resource files, profiles, blocks and
/// routes to the current ones. An incoming item that is already here is
/// skipped, and the backup's references to it follow the current one:
/// - a group: the same id or the same name;
/// - a subscription: the same id or URL, since it would fetch the same profiles;
/// - a resource file: the same id or URL;
/// - a profile: the same id, or the same protocol, endpoint and name
///   (`same_profile_identity`, the match a subscription refresh uses).
fn merge_backup(state: &mut AppState, incoming: &AppState) {
    let mut incoming = incoming.clone();
    // Legacy rules can name profiles, so they are folded before the re-pointing.
    let folded_id = fold_legacy_rules_avoiding(&mut incoming, &state.rule_blocks);

    let groups = matched_ids(
        &state.groups,
        &incoming.groups,
        |a, b| a.id == b.id || a.name == b.name,
        |g| &g.id,
        false,
    );
    let subs = matched_ids(
        &state.subscriptions,
        &incoming.subscriptions,
        |a, b| a.id == b.id || (!a.url.is_empty() && a.url == b.url),
        |s| &s.id,
        false,
    );
    let assets = matched_ids(
        &state.asset_files,
        &incoming.asset_files,
        |a, b| a.id == b.id || (!a.url.is_empty() && a.url == b.url),
        |a| &a.id,
        false,
    );
    let profiles = matched_ids(
        &state.profiles,
        &incoming.profiles,
        |a, b| a.meta().id == b.meta().id || crate::sub_apply::same_profile_identity(a, b),
        |p| &p.meta().id,
        false,
    );
    // Name+engine is not an identity (distinct groups can share both), so
    // exact-id matches reserve their group against the fallback.
    let proxy_groups = matched_ids(
        &state.proxy_groups,
        &incoming.proxy_groups,
        |a, b| a.id == b.id || (a.name == b.name && a.engine == b.engine),
        |g| &g.id,
        true,
    );
    let follow = |map: &std::collections::HashMap<String, String>, id: &mut String| {
        if let Some(kept) = map.get(id.as_str()) {
            id.clone_from(kept);
        }
    };
    // Two incoming sources can merge into the same kept one, so a remapped
    // list drops the repeats while keeping first-occurrence order.
    let follow_all = |map: &std::collections::HashMap<String, String>, ids: &mut Vec<String>| {
        let mut seen = std::collections::HashSet::new();
        ids.retain_mut(|id| {
            follow(map, id);
            seen.insert(id.clone())
        });
    };

    for g in &mut incoming.groups {
        g.sub_id.iter_mut().for_each(|s| follow(&subs, s));
    }
    for s in &mut incoming.subscriptions {
        s.group_id.iter_mut().for_each(|g| follow(&groups, g));
    }
    for p in &mut incoming.profiles {
        let meta = p.meta_mut();
        follow(&groups, &mut meta.group_id);
        meta.sub_id.iter_mut().for_each(|s| follow(&subs, s));
        meta.via.iter_mut().for_each(|v| follow(&profiles, v));
    }
    for route in &mut incoming.routes {
        route.groups.iter_mut().for_each(|g| follow(&groups, g));
        route
            .source_sub_id
            .iter_mut()
            .for_each(|s| follow(&subs, s));
    }
    for block in &mut incoming.rule_blocks {
        block
            .source_sub_id
            .iter_mut()
            .for_each(|s| follow(&subs, s));
    }
    // Proxy groups: remap folder/subscription sources and member profiles,
    // and follow group references in typed targets to the kept group. Member
    // keys and Manual selections are stable within a group, so they carry
    // over unchanged; an Auto group never carries a selection.
    for group in &mut incoming.proxy_groups {
        match &mut group.origin {
            crate::proxy_group::ProxyGroupOrigin::User => {}
            crate::proxy_group::ProxyGroupOrigin::Subscription { sub_id, .. } => {
                follow(&subs, sub_id);
            }
        }
        match &mut group.membership {
            crate::proxy_group::ProxyGroupMembership::Explicit => {}
            crate::proxy_group::ProxyGroupMembership::Folder { folder_ids, .. } => {
                follow_all(&groups, folder_ids);
            }
            crate::proxy_group::ProxyGroupMembership::Subscription { sub_ids, .. } => {
                follow_all(&subs, sub_ids);
            }
            crate::proxy_group::ProxyGroupMembership::Dynamic {
                folder_ids,
                sub_ids,
                ..
            } => {
                follow_all(&groups, folder_ids);
                follow_all(&subs, sub_ids);
            }
        }
        let explicit_membership = matches!(
            group.membership,
            crate::proxy_group::ProxyGroupMembership::Explicit
        );
        for member in &mut group.members {
            // Ownership of an unresolved member follows the same subscription
            // merge: a kept source would otherwise look pending forever and the
            // member's Manual selection would be lost before its first fetch.
            member
                .source_sub_id
                .iter_mut()
                .for_each(|s| follow(&subs, s));
            // A remapped profile stays only within its member's owner: an
            // identity match from another subscription would hand it the
            // selected key and silently switch the Manual route.
            let remapped = member
                .profile_id
                .as_deref()
                .and_then(|id| profiles.get(id))
                .cloned();
            if let Some(remapped) = remapped {
                let dest_owner = state
                    .profiles
                    .iter()
                    .find(|p| p.meta().id == remapped)
                    .and_then(|p| p.meta().sub_id.clone());
                let had_owner = member.source_sub_id.is_some();
                let same_id = member.profile_id.as_deref() == Some(remapped.as_str());
                let owner_ok = match (member.source_sub_id.as_deref(), dest_owner.as_deref()) {
                    // A detached profile (no subscription owner) is the exact
                    // binding only when the id did not change: an identity
                    // match to another unowned profile is not the selection.
                    (Some(_), None) => same_id,
                    (Some(owner), Some(dest)) => owner == dest,
                    (None, _) => true,
                };
                if owner_ok {
                    member.profile_id = Some(remapped);
                    // A dynamic group's owner is the restorable anchor: only
                    // an explicit list materialized the member past it.
                    if had_owner && dest_owner.is_none() && explicit_membership {
                        member.source_sub_id = None;
                    }
                } else {
                    member.profile_id = None;
                }
            }
        }
        // Two incoming snapshots can merge onto the same kept profile. Keep
        // the one the group selects, so the Manual selection still names a
        // stored member once the source is fetched; otherwise keep the first.
        let selected = group.selected_member_key.as_deref();
        let mut kept: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
        let mut drop = vec![false; group.members.len()];
        for (i, member) in group.members.iter().enumerate() {
            let Some(profile_id) = member.profile_id.clone() else {
                continue;
            };
            match kept.get(&profile_id).copied() {
                None => {
                    kept.insert(profile_id, i);
                }
                Some(j) => {
                    let kept_selected = selected == Some(group.members[j].key.as_str());
                    let new_selected = selected == Some(member.key.as_str());
                    if new_selected && !kept_selected {
                        drop[j] = true;
                        kept.insert(profile_id, i);
                    } else {
                        drop[i] = true;
                    }
                }
            }
        }
        let mut index = 0;
        group.members.retain(|_| {
            let keep = !drop[index];
            index += 1;
            keep
        });
        if group.mode == ProxyGroupMode::AutoLatency {
            group.selected_member_key = None;
        }
    }
    let follow_target = |target: &mut RouteTarget| {
        if let RouteTarget::ProxyGroup { id } = target {
            follow(&proxy_groups, id);
        }
    };
    for rule in incoming
        .rule_blocks
        .iter_mut()
        .flat_map(|b| b.rules.iter_mut())
        .chain(incoming.routing_rules.iter_mut())
    {
        // A legacy-only `group:<id>` string (no typed target) remaps too:
        // derive the typed target from the string, follow it to the kept
        // group, and write both projections back.
        if rule.target.is_none()
            && let RouteTarget::ProxyGroup { id } = RouteTarget::from_legacy_tag(&rule.outbound_tag)
        {
            match proxy_groups.get(&id) {
                Some(kept) => {
                    rule.set_route_target(RouteTarget::proxy_group(kept.clone()));
                }
                None => {
                    rule.target = Some(RouteTarget::proxy_group(id));
                }
            }
            continue;
        }
        if let Some(target) = &mut rule.target {
            follow_target(target);
            rule.outbound_tag = target.legacy_tag();
        }
    }
    for route in &mut incoming.routes {
        if route.final_target.is_none()
            && let RouteTarget::ProxyGroup { id } =
                RouteTarget::from_legacy_tag(&route.final_outbound)
        {
            match proxy_groups.get(&id) {
                Some(kept) => {
                    route.set_final_target(RouteTarget::proxy_group(kept.clone()));
                }
                None => {
                    route.final_target = Some(RouteTarget::proxy_group(id));
                }
            }
            continue;
        }
        if let Some(target) = &mut route.final_target {
            follow_target(target);
            route.final_outbound = target.legacy_tag();
        }
    }
    crate::route::repoint_profile_ids(&mut incoming, &|id| {
        Some(profiles.get(id).cloned().unwrap_or_else(|| id.to_owned()))
    });
    if let Some(folded_id) = folded_id {
        reuse_equivalent_folded_block(&mut incoming, &folded_id, &state.rule_blocks, &state.routes);
    }

    state.groups.extend(
        incoming
            .groups
            .iter()
            .filter(|g| !groups.contains_key(&g.id))
            .cloned(),
    );
    state.subscriptions.extend(
        incoming
            .subscriptions
            .iter()
            .filter(|s| !subs.contains_key(&s.id))
            .cloned(),
    );
    state.asset_files.extend(
        incoming
            .asset_files
            .iter()
            .filter(|a| !assets.contains_key(&a.id))
            .cloned(),
    );
    state.profiles.extend(
        incoming
            .profiles
            .iter()
            .filter(|p| !profiles.contains_key(&p.meta().id))
            .cloned(),
    );
    state.proxy_groups.extend(
        incoming
            .proxy_groups
            .iter()
            .filter(|g| !proxy_groups.contains_key(&g.id))
            .cloned(),
    );
    merge_routes(state, &incoming);
}

/// Each incoming item that matches a current one, keyed by its id, mapped to the
/// id of the current item it matches. Exact-id matches are resolved first; the
/// `same` fallback then only claims a still-unclaimed item, and only when it is
/// the unambiguous one. With `exact_reserves`, an exact-id match also removes
/// its item from fallback eligibility: two distinct incoming items must never
/// be merged into (or redirected to) the same kept item. That matters where
/// the fallback key is not an identity (a proxy group's name+engine, which
/// distinct groups can share); where it is one (a subscription/asset URL, a
/// profile identity), many-to-one fallback dedup is the merge contract.
fn matched_ids<T>(
    current: &[T],
    incoming: &[T],
    same: impl Fn(&T, &T) -> bool,
    id: impl Fn(&T) -> &String,
    exact_reserves: bool,
) -> std::collections::HashMap<String, String> {
    if !exact_reserves {
        // Identity-keyed categories (subscription/asset URLs, profile
        // identity): independent first-match per incoming item, many-to-one
        // dedup as before — equivalent incoming rows are discarded, not added.
        return incoming
            .iter()
            .filter_map(|new| {
                let kept = current
                    .iter()
                    .find(|old| id(old) == id(new))
                    .or_else(|| current.iter().find(|old| same(old, new)))?;
                Some((id(new).clone(), id(kept).clone()))
            })
            .collect();
    }
    let mut exact_claimed: std::collections::HashSet<usize> = std::collections::HashSet::new();
    let mut fallback_claimed: std::collections::HashSet<usize> = std::collections::HashSet::new();
    let mut matched: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    for new in incoming {
        if let Some(pos) = current.iter().position(|old| id(old) == id(new))
            && exact_claimed.insert(pos)
        {
            matched.insert(id(new).clone(), id(&current[pos]).clone());
        }
    }
    for new in incoming {
        if matched.contains_key(id(new)) {
            continue;
        }
        let mut candidates = current.iter().enumerate().filter(|(pos, old)| {
            !fallback_claimed.contains(pos)
                && (!exact_reserves || !exact_claimed.contains(pos))
                && same(old, new)
        });
        if let Some((pos, kept)) = candidates.next()
            && candidates.next().is_none()
        {
            fallback_claimed.insert(pos);
            matched.insert(id(new).clone(), id(kept).clone());
        }
    }
    matched
}

/// Add a backup's blocks and routes to the current ones. Its default route's
/// blocks join the end of the current default route; a block or route already
/// here by id is the one kept. A backup from before routes brings a flat rule
/// list, which becomes a block first.
fn merge_routes(state: &mut AppState, incoming: &AppState) {
    let mut incoming = incoming.clone();
    if let Some(folded_id) = fold_legacy_rules_avoiding(&mut incoming, &state.rule_blocks) {
        reuse_equivalent_folded_block(&mut incoming, &folded_id, &state.rule_blocks, &state.routes);
    }
    for block in incoming.rule_blocks {
        if !state.rule_blocks.iter().any(|b| b.id == block.id) {
            state.rule_blocks.push(block);
        }
    }
    for route in incoming.routes {
        if route.id == DEFAULT_ROUTE_ID {
            if let Some(default) = state.routes.iter_mut().find(|r| r.id == DEFAULT_ROUTE_ID) {
                for block_ref in route.blocks {
                    if !default
                        .blocks
                        .iter()
                        .any(|b| b.block_id == block_ref.block_id)
                    {
                        default.blocks.push(block_ref);
                    }
                }
            } else {
                state.routes.insert(0, route);
            }
        } else if !state.routes.iter().any(|r| r.id == route.id) {
            state.routes.push(route);
        }
    }
}

/// Whether `group` was made for subscription `sub_id` and holds nothing else: no
/// profiles and no other subscription fetching into it. Only such a group goes
/// away with its subscription.
pub fn owned_group_is_empty(state: &AppState, sub_id: &str, group: &str) -> bool {
    group != BASE_GROUP_ID
        && state
            .groups
            .iter()
            .any(|g| g.id == group && g.sub_id.as_deref() == Some(sub_id))
        && !state.profiles.iter().any(|p| p.meta().group_id == group)
        && !state
            .subscriptions
            .iter()
            .any(|s| s.id != sub_id && s.group_id.as_deref() == Some(group))
}

/// The group made for `sub_id` if removing `sub_id` would leave it empty (no
/// other profiles and no other subscription fetching into it).
pub fn owned_group_left_empty(state: &AppState, sub_id: &str) -> Option<Group> {
    let sub = state.subscriptions.iter().find(|s| s.id == sub_id)?;
    let group_id = sub.group_id.as_deref()?;
    if group_id == BASE_GROUP_ID {
        return None;
    }
    let group = state
        .groups
        .iter()
        .find(|g| g.id == group_id && g.sub_id.as_deref() == Some(sub_id))?;
    let has_other_profiles = state.profiles.iter().any(|p| {
        p.meta().group_id == group_id && !crate::sub_apply::owned_by_sub(p, sub_id, Some(group_id))
    });
    let shared_with_sub = state
        .subscriptions
        .iter()
        .any(|s| s.id != sub_id && s.group_id.as_deref() == Some(group_id));
    if has_other_profiles || shared_with_sub {
        None
    } else {
        Some(group.clone())
    }
}

/// Number of provider-imported custom configs owned by `sub_id` in its group.
pub fn provider_configs_count(state: &AppState, sub_id: &str) -> u32 {
    let Some(sub) = state.subscriptions.iter().find(|s| s.id == sub_id) else {
        return 0;
    };
    u32::try_from(crate::sub_changes::provider_configs_of(&state.profiles, sub).count())
        .unwrap_or(u32::MAX)
}

/// Ownership details for a subscription, computed from the canonical state.
pub fn sub_ownership_info(state: &AppState, sub_id: &str) -> crate::contract::SubOwnershipInfo {
    crate::contract::SubOwnershipInfo {
        empty_owned_group: owned_group_left_empty(state, sub_id),
        provider_config_count: provider_configs_count(state, sub_id),
    }
}

/// A group made for a subscription carries its name until the user renames the
/// group: when the subscription's name changes and the group still has the old
/// one, the group follows.
pub fn rename_owned_group(state: &mut AppState, next: &Subscription) {
    let Some(prev) = state.subscriptions.iter().find(|s| s.id == next.id) else {
        return;
    };
    if prev.remarks == next.remarks {
        return;
    }
    let old = prev.remarks.clone();
    if let Some(g) = state.groups.iter_mut().find(|g| {
        Some(g.id.as_str()) == next.group_id.as_deref()
            && g.sub_id.as_deref() == Some(next.id.as_str())
            && g.name == old
    }) {
        g.name = next.remarks.clone();
    }
}

/// Merge `next`, the UI's copy of a subscription, with `stored`. A fetch can land
/// while the edit sheet is open, and saving the older copy must not undo it: the
/// fetch results and the provider proposals with their answers always stay as
/// stored, and with `original`, the copy the edit started from, so does every
/// setting the user left as it was. The destructuring is exhaustive, so a new
/// field has to be sorted to one side.
fn merge_sub_edit(next: &mut Subscription, stored: &Subscription, original: Option<&Subscription>) {
    let Subscription {
        last_updated,
        count,
        last_error,
        last_error_kind,
        prev_profile,
        next_profile,
        provider,
        provider_interval_hours,
        request_timeout_secs,
        body_encrypted,
        warnings,
        pending_changes,
        decisions,
        audit,
        // The user's settings. Taking back an accepted provider setting
        // (`fallback_url`, `insecure_by_provider`, `allow_provider_configs`)
        // is an edit too.
        id: _,
        remarks,
        url,
        enabled,
        group_id,
        auto_update,
        interval,
        allow_insecure,
        user_agent,
        filter,
        update_mode,
        manual_title,
        interval_override,
        request,
        client,
        fallback_url,
        insecure_by_provider,
        allow_provider_configs,
    } = stored.clone();
    next.last_updated = last_updated;
    next.count = count;
    next.last_error = last_error;
    next.last_error_kind = last_error_kind;
    next.prev_profile = prev_profile;
    next.next_profile = next_profile;
    next.provider = provider;
    next.provider_interval_hours = provider_interval_hours;
    next.request_timeout_secs = request_timeout_secs;
    next.body_encrypted = body_encrypted;
    next.warnings = warnings;
    next.pending_changes = pending_changes;
    next.decisions = decisions;
    next.audit = audit;
    let Some(original) = original else {
        return;
    };
    macro_rules! keep_unedited {
        ($($field:ident),* $(,)?) => {$(
            if next.$field == original.$field {
                next.$field = $field;
            }
        )*};
    }
    keep_unedited!(
        remarks,
        url,
        enabled,
        group_id,
        auto_update,
        interval,
        allow_insecure,
        user_agent,
        filter,
        update_mode,
        manual_title,
        interval_override,
        request,
        client,
        fallback_url,
        insecure_by_provider,
        allow_provider_configs,
    );
}

/// Add `profile` at the front, or replace the existing one with the same `meta.id`.
fn upsert_profile_front(profiles: &mut Vec<Profile>, mut profile: Profile) {
    if let Some(slot) = profiles
        .iter_mut()
        .find(|p| p.meta().id == profile.meta().id)
    {
        // Saving a provider's config from the editor must not make it trusted.
        if let (Profile::Custom(old), Profile::Custom(new)) = (&*slot, &mut profile)
            && old.origin == CustomOrigin::Provider
        {
            new.origin = CustomOrigin::Provider;
        }
        *slot = profile;
    } else {
        profiles.insert(0, profile);
    }
}

/// Trait for the `{ id }`-keyed entities (subs, rules, blocks, assets) so one
/// upsert serves them all: replace in place by id, else append.
trait HasId {
    fn entity_id(&self) -> &str;
}
impl HasId for Group {
    fn entity_id(&self) -> &str {
        &self.id
    }
}
impl HasId for Subscription {
    fn entity_id(&self) -> &str {
        &self.id
    }
}
impl HasId for RoutingRule {
    fn entity_id(&self) -> &str {
        &self.id
    }
}
impl HasId for RuleBlock {
    fn entity_id(&self) -> &str {
        &self.id
    }
}
impl HasId for AssetFile {
    fn entity_id(&self) -> &str {
        &self.id
    }
}
impl HasId for ProxyGroup {
    fn entity_id(&self) -> &str {
        &self.id
    }
}

fn upsert_by_id<T: HasId>(items: &mut Vec<T>, item: T) {
    if let Some(slot) = items.iter_mut().find(|x| x.entity_id() == item.entity_id()) {
        *slot = item;
    } else {
        items.push(item);
    }
}

fn move_item_by_id<T: HasId>(items: &mut [T], id: &str, placement: &RulePlacement) {
    let Some(from) = items.iter().position(|item| item.entity_id() == id) else {
        return;
    };
    let to = match placement {
        RulePlacement::Append => items.len() - 1,
        RulePlacement::Before { id: anchor } | RulePlacement::After { id: anchor } => {
            let Some(at) = items.iter().position(|item| item.entity_id() == anchor) else {
                return;
            };
            if at == from {
                return;
            }
            let after = usize::from(matches!(placement, RulePlacement::After { .. }));
            at + after - usize::from(from < at)
        }
    };
    move_item_by_index(items, from, to);
}

/// Move `items[from]` to index `to`, clamping out-of-range / no-op moves to nothing.
fn move_item_by_index<T>(items: &mut [T], from: usize, to: usize) {
    if from == to || from >= items.len() || to >= items.len() {
        return;
    }
    if from < to {
        items[from..=to].rotate_left(1);
    } else {
        items[to..=from].rotate_right(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::route::PackageBlock;
    use crate::share::parse_share_link;
    use crate::state::{Group, default_app_state};
    use serde_json::{Value, json};

    fn p(uri: &str) -> Profile {
        parse_share_link(uri, None).unwrap()
    }

    fn with_id(uri: &str, id: &str, group: &str) -> Profile {
        let mut prof = p(uri);
        prof.meta_mut().id = id.into();
        prof.meta_mut().group_id = group.into();
        prof
    }

    fn base() -> AppState {
        let mut s = default_app_state();
        s.groups.push(Group {
            id: "g2".into(),
            name: "Two".into(),
            sub_id: None,
        });
        s
    }

    #[test]
    fn upsert_profile_adds_front_then_replaces() {
        let mut s = base();
        let mut a = with_id("trojan://pw@a.com:443#A", "a", "g-main");
        apply_mutation(
            &mut s,
            &MutationIntent::UpsertProfile {
                profile: Box::new(a.clone()),
            },
        );
        assert_eq!(s.profiles.len(), 1);
        // Same id replaces, doesn't duplicate.
        a.meta_mut().remarks = "A2".into();
        apply_mutation(
            &mut s,
            &MutationIntent::UpsertProfile {
                profile: Box::new(a),
            },
        );
        assert_eq!(s.profiles.len(), 1);
        assert_eq!(s.profiles[0].meta().remarks, "A2");
    }

    #[test]
    fn upsert_keeps_a_provider_custom_untrusted() {
        let custom = |origin: &str| -> Profile {
            serde_json::from_value(serde_json::json!({
                "protocol": "custom",
                "meta": { "id": "c", "remarks": "C", "groupId": "g-main" },
                "raw": "{}",
                "origin": origin,
            }))
            .unwrap()
        };
        let mut s = base();
        s.profiles = vec![custom("provider")];
        apply_mutation(
            &mut s,
            &MutationIntent::UpsertProfile {
                profile: Box::new(custom("user")),
            },
        );
        let Profile::Custom(c) = &s.profiles[0] else {
            panic!()
        };
        assert_eq!(c.origin, CustomOrigin::Provider);
    }

    #[test]
    fn remove_profiles_drops_by_id() {
        let mut s = base();
        s.profiles = vec![
            with_id("trojan://pw@a.com:443#A", "a", "g-main"),
            with_id("trojan://pw@b.com:443#B", "b", "g-main"),
        ];
        apply_mutation(
            &mut s,
            &MutationIntent::RemoveProfiles {
                ids: vec!["a".into()],
            },
        );
        let ids: Vec<&str> = s.profiles.iter().map(|p| p.meta().id.as_str()).collect();
        assert_eq!(ids, vec!["b"]);
    }

    #[test]
    fn clone_profile_inserts_after_and_detaches() {
        let mut s = base();
        let mut src = with_id("trojan://pw@a.com:443#A", "a", "g-main");
        src.meta_mut().sub_id = Some("s1".into());
        s.profiles = vec![src, with_id("trojan://pw@b.com:443#B", "b", "g-main")];
        apply_mutation(
            &mut s,
            &MutationIntent::CloneProfile {
                id: "a".into(),
                new_id: "a-copy".into(),
                remarks: "A (copy)".into(),
            },
        );
        let ids: Vec<&str> = s.profiles.iter().map(|p| p.meta().id.as_str()).collect();
        assert_eq!(ids, vec!["a", "a-copy", "b"]);
        let copy = &s.profiles[1];
        assert_eq!(copy.meta().remarks, "A (copy)");
        assert_eq!(copy.meta().sub_id, None);
    }

    #[test]
    fn move_profiles_changes_group() {
        let mut s = base();
        s.profiles = vec![
            with_id("trojan://pw@a.com:443#A", "a", "g-main"),
            with_id("trojan://pw@b.com:443#B", "b", "g-main"),
        ];
        apply_mutation(
            &mut s,
            &MutationIntent::MoveProfiles {
                ids: vec!["a".into()],
                group_id: "g2".into(),
            },
        );
        assert_eq!(s.profiles[0].meta().group_id, "g2");
        assert_eq!(s.profiles[1].meta().group_id, "g-main");
    }

    #[test]
    fn move_profiles_detaches_sub_id_unless_destination_is_subs_effective_group() {
        let mut s = base();
        owned_group(&mut s, "gs1", "Sub 1", "s1");
        owned_group(&mut s, "gs1-alt", "Sub 1 Alt", "s1");
        owned_group(&mut s, "gs2", "Sub 2", "s2");
        s.subscriptions = vec![
            mksub("s1", Some("gs1")),
            mksub("s2", Some("gs2")),
            mksub("s-none", None),
            mksub("s-manual", Some("g2")),
        ];
        s.profiles = vec![
            owned("trojan://pw@a.com:443#A", "a", "gs1", "s1"),
            owned("trojan://pw@b.com:443#B", "b", "gs1", "s1"),
            owned("trojan://pw@c.com:443#C", "c", "gs1", "s1"),
            owned("trojan://pw@d.com:443#D", "d", "gs1", "s1"),
            owned("trojan://pw@e.com:443#E", "e", "gs1", "s1"),
            owned("trojan://pw@f.com:443#F", "f", "g2", "s1"),
            owned("trojan://pw@g.com:443#G", "g", "g2", "s-none"),
            owned("trojan://pw@h.com:443#H", "h", "g-main", "s-none"),
            owned("trojan://pw@i.com:443#I", "i", "g-main", "s-manual"),
            owned("trojan://pw@j.com:443#J", "j", "g-main", "s-missing"),
            with_id("trojan://pw@u.com:443#U", "u", "g-main"),
        ];

        // Hand-made group (not s1's target) clears sub_id.
        apply_mutation(
            &mut s,
            &MutationIntent::MoveProfiles {
                ids: vec!["a".into()],
                group_id: "g2".into(),
            },
        );
        // Base group g-main (not s1's target) clears sub_id.
        apply_mutation(
            &mut s,
            &MutationIntent::MoveProfiles {
                ids: vec!["b".into()],
                group_id: "g-main".into(),
            },
        );
        // Missing group clears sub_id.
        apply_mutation(
            &mut s,
            &MutationIntent::MoveProfiles {
                ids: vec!["c".into()],
                group_id: "missing".into(),
            },
        );
        // Another subscription's group clears sub_id.
        apply_mutation(
            &mut s,
            &MutationIntent::MoveProfiles {
                ids: vec!["d".into()],
                group_id: "gs2".into(),
            },
        );
        // Another group with g.sub_id == Some("s1") that is NOT s1's effective group clears sub_id.
        apply_mutation(
            &mut s,
            &MutationIntent::MoveProfiles {
                ids: vec!["e".into()],
                group_id: "gs1-alt".into(),
            },
        );
        // Moving back into s1's effective group gs1 keeps sub_id.
        apply_mutation(
            &mut s,
            &MutationIntent::MoveProfiles {
                ids: vec!["f".into()],
                group_id: "gs1".into(),
            },
        );
        // s-none (group_id: None -> effective g-main): moving into g-main keeps sub_id; into g2 clears it.
        apply_mutation(
            &mut s,
            &MutationIntent::MoveProfiles {
                ids: vec!["g".into()],
                group_id: "g-main".into(),
            },
        );
        apply_mutation(
            &mut s,
            &MutationIntent::MoveProfiles {
                ids: vec!["h".into()],
                group_id: "g2".into(),
            },
        );
        // s-manual (group_id: Some("g2"), manual group with g2.sub_id == None): moving into g2 keeps sub_id.
        apply_mutation(
            &mut s,
            &MutationIntent::MoveProfiles {
                ids: vec!["i".into()],
                group_id: "g2".into(),
            },
        );
        // Missing subscription clears sub_id even when moving into g-main.
        apply_mutation(
            &mut s,
            &MutationIntent::MoveProfiles {
                ids: vec!["j".into()],
                group_id: "g-main".into(),
            },
        );
        // Untagged profile moved into a subscription's group stays untagged.
        apply_mutation(
            &mut s,
            &MutationIntent::MoveProfiles {
                ids: vec!["u".into()],
                group_id: "gs1".into(),
            },
        );

        let meta_of = |state: &AppState, id: &str| {
            state
                .profiles
                .iter()
                .find(|p| p.meta().id == id)
                .unwrap()
                .meta()
                .clone()
        };
        assert_eq!(meta_of(&s, "a").group_id, "g2");
        assert_eq!(meta_of(&s, "a").sub_id, None);
        assert_eq!(meta_of(&s, "b").group_id, "g-main");
        assert_eq!(meta_of(&s, "b").sub_id, None);
        assert_eq!(meta_of(&s, "c").group_id, "missing");
        assert_eq!(meta_of(&s, "c").sub_id, None);
        assert_eq!(meta_of(&s, "d").group_id, "gs2");
        assert_eq!(meta_of(&s, "d").sub_id, None);
        assert_eq!(meta_of(&s, "e").group_id, "gs1-alt");
        assert_eq!(meta_of(&s, "e").sub_id, None);
        assert_eq!(meta_of(&s, "f").group_id, "gs1");
        assert_eq!(meta_of(&s, "f").sub_id.as_deref(), Some("s1"));
        assert_eq!(meta_of(&s, "g").group_id, "g-main");
        assert_eq!(meta_of(&s, "g").sub_id.as_deref(), Some("s-none"));
        assert_eq!(meta_of(&s, "h").group_id, "g2");
        assert_eq!(meta_of(&s, "h").sub_id, None);
        assert_eq!(meta_of(&s, "i").group_id, "g2");
        assert_eq!(meta_of(&s, "i").sub_id.as_deref(), Some("s-manual"));
        assert_eq!(meta_of(&s, "j").group_id, "g-main");
        assert_eq!(meta_of(&s, "j").sub_id, None);
        assert_eq!(meta_of(&s, "u").group_id, "gs1");
        assert_eq!(meta_of(&s, "u").sub_id, None);

        // Assigning a group to a subscription that previously had None does not
        // pull profiles that were moved out and detached.
        s.subscriptions[0].group_id = None;
        apply_mutation(
            &mut s,
            &MutationIntent::UpsertSub {
                subscription: Box::new(mksub("s1", Some("gs1"))),
                original: None,
                create_group: None,
            },
        );
        assert_eq!(meta_of(&s, "a").group_id, "g2");
        assert_eq!(meta_of(&s, "b").group_id, "g-main");
    }

    #[test]
    fn add_profiles_prepends() {
        let mut s = base();
        s.profiles = vec![with_id("trojan://pw@b.com:443#B", "b", "g-main")];
        apply_mutation(
            &mut s,
            &MutationIntent::AddProfiles {
                profiles: vec![with_id("trojan://pw@a.com:443#A", "a", "g-main")],
            },
        );
        let ids: Vec<&str> = s.profiles.iter().map(|p| p.meta().id.as_str()).collect();
        assert_eq!(ids, vec!["a", "b"]);
    }

    #[test]
    fn dedup_keeps_active() {
        let mut s = base();
        let a = with_id("trojan://pw@e.com:443#A", "a", "g-main");
        let b = with_id("trojan://pw@e.com:443#B", "b", "g-main"); // dup endpoint of a
        s.profiles = vec![a, b];
        apply_mutation(
            &mut s,
            &MutationIntent::DeduplicateProfiles {
                active_id: Some("b".into()),
                group_id: None,
            },
        );
        assert_eq!(s.profiles.len(), 1);
        assert_eq!(s.profiles[0].meta().id, "b"); // active survived the dedup
    }

    #[test]
    fn group_add_rename_remove_prunes_profiles() {
        let mut s = base();
        s.profiles = vec![with_id("trojan://pw@a.com:443#A", "a", "g2")];
        apply_mutation(
            &mut s,
            &MutationIntent::AddGroup {
                id: "g3".into(),
                name: "Three".into(),
                sub_id: None,
            },
        );
        assert!(s.groups.iter().any(|g| g.id == "g3"));
        apply_mutation(
            &mut s,
            &MutationIntent::RenameGroup {
                id: "g3".into(),
                name: "Tri".into(),
            },
        );
        assert_eq!(s.groups.iter().find(|g| g.id == "g3").unwrap().name, "Tri");
        // Removing g2 drops its profile too.
        apply_mutation(&mut s, &MutationIntent::RemoveGroup { id: "g2".into() });
        assert!(!s.groups.iter().any(|g| g.id == "g2"));
        assert!(s.profiles.is_empty());
        // The base group is protected.
        apply_mutation(
            &mut s,
            &MutationIntent::RemoveGroup {
                id: "g-main".into(),
            },
        );
        assert!(s.groups.iter().any(|g| g.id == "g-main"));
    }

    #[test]
    fn reorder_groups_pins_g_main() {
        let mut s = default_app_state(); // [g-main]
        for (i, name) in ["A", "B", "C"].iter().enumerate() {
            s.groups.push(Group {
                id: format!("g{i}"),
                name: (*name).into(),
                sub_id: None,
            });
        }
        // groups: g-main, g0, g1, g2 → move g2 (idx 3) to front; clamps to idx 1.
        apply_mutation(&mut s, &MutationIntent::ReorderGroups { from: 3, to: 0 });
        let ids: Vec<&str> = s.groups.iter().map(|g| g.id.as_str()).collect();
        assert_eq!(ids, vec!["g-main", "g2", "g0", "g1"]);
        // Trying to move g-main itself is a no-op.
        apply_mutation(&mut s, &MutationIntent::ReorderGroups { from: 0, to: 2 });
        assert_eq!(s.groups[0].id, "g-main");
    }

    fn with_groups(ids: &[&str]) -> AppState {
        let mut state = default_app_state();
        state.groups = ids
            .iter()
            .map(|id| Group {
                id: (*id).into(),
                name: (*id).into(),
                sub_id: None,
            })
            .collect();
        state
    }

    #[test]
    fn move_group_places_before_after_and_at_end() {
        let mut state = with_groups(&[BASE_GROUP_ID, "a", "b", "c"]);
        for (id, placement, expected) in [
            (
                "c",
                RulePlacement::Before { id: "a".into() },
                vec![BASE_GROUP_ID, "c", "a", "b"],
            ),
            (
                "c",
                RulePlacement::After { id: "b".into() },
                vec![BASE_GROUP_ID, "a", "b", "c"],
            ),
            (
                "a",
                RulePlacement::Append,
                vec![BASE_GROUP_ID, "b", "c", "a"],
            ),
            (
                "a",
                RulePlacement::After {
                    id: BASE_GROUP_ID.into(),
                },
                vec![BASE_GROUP_ID, "a", "b", "c"],
            ),
        ] {
            state = run_mutation_in_memory(
                &state,
                &MutationIntent::MoveGroup {
                    id: id.into(),
                    placement,
                },
                false,
            )
            .unwrap();
            assert_eq!(
                state
                    .groups
                    .iter()
                    .map(|group| group.id.as_str())
                    .collect::<Vec<_>>(),
                expected
            );
        }
    }

    #[test]
    fn move_group_rejects_missing_ids_self_anchors_and_base_group_boundaries() {
        let state = with_groups(&[BASE_GROUP_ID, "a", "b"]);
        for (id, placement) in [
            ("gone", RulePlacement::Append),
            ("a", RulePlacement::Before { id: "gone".into() }),
            ("a", RulePlacement::After { id: "gone".into() }),
            ("a", RulePlacement::Before { id: "a".into() }),
            ("a", RulePlacement::After { id: "a".into() }),
            (BASE_GROUP_ID, RulePlacement::Append),
            (BASE_GROUP_ID, RulePlacement::Before { id: "a".into() }),
            (BASE_GROUP_ID, RulePlacement::After { id: "b".into() }),
            (
                "b",
                RulePlacement::Before {
                    id: BASE_GROUP_ID.into(),
                },
            ),
        ] {
            let intent = MutationIntent::MoveGroup {
                id: id.into(),
                placement,
            };
            assert!(run_mutation_in_memory(&state, &intent, false).is_err());
            let mut unchecked = state.clone();
            apply_mutation(&mut unchecked, &intent);
            assert_eq!(unchecked.groups, state.groups);
        }
    }

    #[test]
    fn move_group_preserves_movable_order_when_legacy_base_group_is_not_first() {
        let state = with_groups(&["a", BASE_GROUP_ID, "b", "c"]);
        let moved = run_mutation_in_memory(
            &state,
            &MutationIntent::MoveGroup {
                id: "c".into(),
                placement: RulePlacement::Before { id: "a".into() },
            },
            false,
        )
        .unwrap();
        assert_eq!(
            moved
                .groups
                .iter()
                .filter(|group| group.id != BASE_GROUP_ID)
                .map(|group| group.id.as_str())
                .collect::<Vec<_>>(),
            vec!["c", "a", "b"]
        );
        assert_eq!(
            moved
                .groups
                .iter()
                .filter(|group| group.id == BASE_GROUP_ID)
                .count(),
            1
        );
    }

    #[test]
    fn remove_sub_prunes_owned_profiles() {
        let mut s = base();
        s.subscriptions.push(Subscription {
            id: "s1".into(),
            remarks: "S".into(),
            url: String::new(),
            enabled: true,
            group_id: Some("g-main".into()),
            auto_update: false,
            interval: 60,
            allow_insecure: false,
            user_agent: String::new(),
            filter: String::new(),
            update_mode: Default::default(),
            last_updated: String::new(),
            count: 0,
            last_error: None,
            prev_profile: None,
            next_profile: None,
            ..Default::default()
        });
        let mut owned = with_id("trojan://pw@a.com:443#A", "a", "g-main");
        owned.meta_mut().sub_id = Some("s1".into());
        // Dragged out of the sub's group → must survive the removal.
        let mut moved = with_id("trojan://pw@b.com:443#B", "b", "g2");
        moved.meta_mut().sub_id = Some("s1".into());
        s.profiles = vec![owned, moved];
        apply_mutation(
            &mut s,
            &MutationIntent::RemoveSub {
                id: "s1".into(),
                delete_group: false,
            },
        );
        assert!(s.subscriptions.is_empty());
        let ids: Vec<&str> = s.profiles.iter().map(|p| p.meta().id.as_str()).collect();
        assert_eq!(ids, vec!["b"]);
    }

    fn mksub(id: &str, group: Option<&str>) -> Subscription {
        Subscription {
            id: id.into(),
            remarks: "S".into(),
            url: String::new(),
            enabled: true,
            group_id: group.map(str::to_string),
            auto_update: false,
            interval: 60,
            allow_insecure: false,
            user_agent: String::new(),
            filter: String::new(),
            update_mode: Default::default(),
            last_updated: String::new(),
            count: 0,
            last_error: None,
            prev_profile: None,
            next_profile: None,
            ..Default::default()
        }
    }

    fn owned(uri: &str, id: &str, group: &str, sub: &str) -> Profile {
        let mut p = with_id(uri, id, group);
        p.meta_mut().sub_id = Some(sub.into());
        p
    }

    #[test]
    fn upsert_sub_group_change_drags_profiles_preserving_manual_moves() {
        let mut s = base(); // groups: g-main, g2
        s.groups.push(crate::state::Group {
            id: "g3".into(),
            name: "Three".into(),
            sub_id: None,
        });
        s.subscriptions = vec![mksub("s1", Some("g-main"))];
        s.profiles = vec![
            owned("trojan://pw@a.com:443#A", "a", "g-main", "s1"), // follows
            owned("trojan://pw@b.com:443#B", "b", "g3", "s1"),     // dragged out → stays
            owned("trojan://pw@c.com:443#C", "c", "g-main", "s2"), // other sub → untouched
        ];
        // Edit the sub: g-main → g2.
        apply_mutation(
            &mut s,
            &MutationIntent::UpsertSub {
                subscription: Box::new(mksub("s1", Some("g2"))),
                original: None,
                create_group: None,
            },
        );
        let group_of = |id: &str| {
            s.profiles
                .iter()
                .find(|p| p.meta().id == id)
                .unwrap()
                .meta()
                .group_id
                .clone()
        };
        assert_eq!(group_of("a"), "g2");
        assert_eq!(group_of("b"), "g3");
        assert_eq!(group_of("c"), "g-main");
        assert_eq!(s.subscriptions[0].group_id.as_deref(), Some("g2"));
    }

    #[test]
    fn upsert_sub_first_group_assignment_pulls_all_profiles() {
        let mut s = base();
        s.subscriptions = vec![mksub("s1", None)];
        s.profiles = vec![
            owned("trojan://pw@a.com:443#A", "a", "g-main", "s1"),
            owned("trojan://pw@b.com:443#B", "b", "g2", "s1"),
        ];
        apply_mutation(
            &mut s,
            &MutationIntent::UpsertSub {
                subscription: Box::new(mksub("s1", Some("g2"))),
                original: None,
                create_group: None,
            },
        );
        assert!(s.profiles.iter().all(|p| p.meta().group_id == "g2"));
    }

    #[test]
    fn upsert_new_sub_leaves_profiles_alone() {
        let mut s = base();
        s.profiles = vec![owned("trojan://pw@a.com:443#A", "a", "g-main", "s1")];
        // s1 is new (not in state) → nothing to migrate from.
        apply_mutation(
            &mut s,
            &MutationIntent::UpsertSub {
                subscription: Box::new(mksub("s1", Some("g2"))),
                original: None,
                create_group: None,
            },
        );
        assert_eq!(s.profiles[0].meta().group_id, "g-main");
        assert_eq!(s.subscriptions.len(), 1);
    }

    type SubField = (&'static str, fn(&mut Subscription));

    /// Each field a fetch or a provider answer writes, set to a non-default value.
    const FETCH_RESULTS: &[SubField] = &[
        ("last_updated", |s| {
            s.last_updated = "2026-10-13T10:00:00Z".into()
        }),
        ("count", |s| s.count = 7),
        ("last_error", |s| s.last_error = Some("timed out".into())),
        ("last_error_kind", |s| {
            s.last_error_kind = Some(crate::state::SubErrorKind::Network);
        }),
        ("prev_profile", |s| s.prev_profile = Some("p0".into())),
        ("next_profile", |s| s.next_profile = Some("p2".into())),
        ("provider", |s| {
            s.provider = Some(crate::state::ProviderInfo {
                title: Some("Provider".into()),
                ..Default::default()
            });
        }),
        ("provider_interval_hours", |s| {
            s.provider_interval_hours = Some(12);
        }),
        ("request_timeout_secs", |s| {
            s.request_timeout_secs = Some(10)
        }),
        ("body_encrypted", |s| s.body_encrypted = true),
        ("warnings", |s| {
            s.warnings = vec![crate::state::SubWarning::LegacyParser];
        }),
        ("pending_changes", |s| {
            crate::sub_changes::offer_provider_configs(s, "2026-10-13T10:00:00Z");
        }),
        ("decisions", |s| {
            s.decisions = vec![crate::state::ChangeDecision {
                key: "fallback-url".into(),
                digest: "d".into(),
                accepted: false,
                at: "2026-10-13T10:00:00Z".into(),
            }];
        }),
        ("audit", |s| {
            s.audit = vec![crate::state::AuditEntry {
                at: "2026-10-13T10:00:00Z".into(),
                key: "profile-title".into(),
                outcome: crate::state::AuditOutcome::AutoApplied,
                summary: "Provider".into(),
            }];
        }),
    ];

    /// The edit sheet's copy, taken before the fetch, with the user's edits.
    fn edited_copy() -> Subscription {
        let mut s = mksub("s1", Some("g-main"));
        s.remarks = "Mine".into();
        s.manual_title = true;
        s.filter = "DE".into();
        s
    }

    #[test]
    fn upsert_sub_keeps_each_fetch_result_a_stale_copy_lacks() {
        for (field, set) in FETCH_RESULTS {
            let mut s = base();
            let mut fetched = mksub("s1", Some("g-main"));
            set(&mut fetched);
            s.subscriptions = vec![fetched];
            apply_mutation(
                &mut s,
                &MutationIntent::UpsertSub {
                    subscription: Box::new(edited_copy()),
                    original: None,
                    create_group: None,
                },
            );
            let mut want = edited_copy();
            set(&mut want);
            assert_eq!(s.subscriptions[0], want, "{field}");
        }
    }

    #[test]
    fn upsert_sub_does_not_bring_back_what_a_fetch_cleared() {
        for (field, set) in FETCH_RESULTS {
            let mut s = base();
            s.subscriptions = vec![mksub("s1", Some("g-main"))];
            let mut stale = edited_copy();
            set(&mut stale);
            apply_mutation(
                &mut s,
                &MutationIntent::UpsertSub {
                    subscription: Box::new(stale),
                    original: None,
                    create_group: None,
                },
            );
            assert_eq!(s.subscriptions[0], edited_copy(), "{field}");
        }
    }

    #[test]
    fn upsert_sub_takes_back_accepted_provider_settings() {
        let mut s = base();
        let mut granted = mksub("s1", Some("g-main"));
        granted.fallback_url = Some("https://backup.example/sub".into());
        granted.allow_insecure = true;
        granted.insecure_by_provider = true;
        granted.allow_provider_configs = true;
        s.subscriptions = vec![granted];
        apply_mutation(
            &mut s,
            &MutationIntent::UpsertSub {
                subscription: Box::new(mksub("s1", Some("g-main"))),
                original: None,
                create_group: None,
            },
        );
        assert_eq!(s.subscriptions[0], mksub("s1", Some("g-main")));
    }

    /// The sheet opened on `opened`; then a fetch renamed the subscription (and
    /// the group made for it) and switched auto-update on.
    fn fetched_while_editing() -> (AppState, Subscription) {
        let mut s = base();
        let mut opened = mksub("s1", Some("gs"));
        opened.remarks = "Old Title".into();
        let mut fetched = opened.clone();
        fetched.remarks = "New Title".into();
        fetched.auto_update = true;
        fetched.provider_interval_hours = Some(12);
        owned_group(&mut s, "gs", "New Title", "s1");
        s.subscriptions = vec![fetched];
        (s, opened)
    }

    fn save_edit(s: &mut AppState, edited: Subscription, opened: &Subscription) {
        apply_mutation(
            s,
            &MutationIntent::UpsertSub {
                subscription: Box::new(edited),
                original: Some(Box::new(opened.clone())),
                create_group: None,
            },
        );
    }

    #[test]
    fn an_edit_keeps_the_settings_a_fetch_changed_meanwhile() {
        let (mut s, opened) = fetched_while_editing();
        let mut edited = opened.clone();
        edited.filter = "DE".into();
        save_edit(&mut s, edited, &opened);
        let sub = &s.subscriptions[0];
        assert_eq!(sub.filter, "DE");
        assert_eq!(sub.remarks, "New Title");
        assert!(sub.auto_update);
        assert_eq!(sub.provider_interval_hours, Some(12));
        assert_eq!(
            s.groups.iter().find(|g| g.id == "gs").unwrap().name,
            "New Title"
        );
    }

    #[test]
    fn an_edit_applies_what_the_user_changed() {
        let (mut s, opened) = fetched_while_editing();
        s.groups.push(Group {
            id: "g3".into(),
            name: "Three".into(),
            sub_id: None,
        });
        s.profiles = vec![owned("trojan://pw@a.com:443#A", "a", "gs", "s1")];
        let mut edited = opened.clone();
        edited.remarks = "Mine".into();
        edited.manual_title = true;
        edited.group_id = Some("g3".into());
        save_edit(&mut s, edited, &opened);
        let sub = &s.subscriptions[0];
        assert_eq!(sub.remarks, "Mine");
        assert!(sub.manual_title);
        assert_eq!(sub.group_id.as_deref(), Some("g3"));
        assert_eq!(s.profiles[0].meta().group_id, "g3");
    }

    #[test]
    fn set_sub_error_replaces_the_error_and_its_kind() {
        let mut s = base();
        let mut sub = mksub("s1", Some("g-main"));
        sub.last_error = Some("HTTP 404".into());
        sub.last_error_kind = Some(crate::state::SubErrorKind::Network);
        s.subscriptions = vec![sub];
        apply_mutation(
            &mut s,
            &MutationIntent::SetSubError {
                id: "s1".into(),
                message: "proxy is not running".into(),
            },
        );
        assert_eq!(
            s.subscriptions[0].last_error.as_deref(),
            Some("proxy is not running")
        );
        assert_eq!(s.subscriptions[0].last_error_kind, None);
        apply_mutation(
            &mut s,
            &MutationIntent::SetSubError {
                id: "gone".into(),
                message: "x".into(),
            },
        );
        assert_eq!(s.subscriptions.len(), 1);
    }

    fn rule(id: &str) -> RoutingRule {
        RoutingRule {
            id: id.into(),
            remarks: id.into(),
            enabled: true,
            outbound_tag: "proxy".into(),
            target: None,
            domain: None,
            ip: None,
            port: None,
            network: None,
            protocol: None,
            process: None,
            package_name: None,
            source_ip: None,
        }
    }

    fn with_block(rules: &[&str]) -> AppState {
        let mut s = base();
        s.rule_blocks = vec![RuleBlock {
            id: "b1".into(),
            name: "B".into(),
            rules: rules.iter().map(|id| rule(id)).collect(),
            source_sub_id: None,
        }];
        s
    }

    fn rule_ids(s: &AppState) -> Vec<&str> {
        s.rule_blocks[0]
            .rules
            .iter()
            .map(|r| r.id.as_str())
            .collect()
    }

    #[test]
    fn import_routing_rules_merge_and_replace() {
        let mut s = with_block(&["r1"]);
        apply_mutation(
            &mut s,
            &MutationIntent::ImportRoutingRules {
                block_id: "b1".into(),
                rules: vec![rule("r2")],
                mode: ImportMode::Merge,
            },
        );
        assert_eq!(rule_ids(&s), vec!["r1", "r2"]);
        apply_mutation(
            &mut s,
            &MutationIntent::ImportRoutingRules {
                block_id: "b1".into(),
                rules: vec![rule("r3")],
                mode: ImportMode::Replace,
            },
        );
        assert_eq!(rule_ids(&s), vec!["r3"]);
        // A missing block rejects instead of silently applying nothing.
        let missing = MutationIntent::ImportRoutingRules {
            block_id: "gone".into(),
            rules: vec![rule("r4")],
            mode: ImportMode::Merge,
        };
        assert!(run_mutation_in_memory(&s, &missing, false).is_err());
    }

    #[test]
    fn rule_edits_land_in_their_block_and_skip_an_unknown_one() {
        let mut s = with_block(&["r1", "r2"]);
        let upsert = |block: &str, id: &str| MutationIntent::UpsertRoutingRule {
            block_id: block.into(),
            rule: Box::new(rule(id)),
        };
        apply_mutation(&mut s, &upsert("b1", "r3"));
        apply_mutation(&mut s, &upsert("nope", "r4"));
        assert_eq!(rule_ids(&s), vec!["r1", "r2", "r3"]);
        apply_mutation(
            &mut s,
            &MutationIntent::ReorderRoutingRules {
                block_id: "b1".into(),
                from: 2,
                to: 0,
            },
        );
        apply_mutation(
            &mut s,
            &MutationIntent::RemoveRoutingRule {
                block_id: "b1".into(),
                id: "r1".into(),
            },
        );
        assert_eq!(rule_ids(&s), vec!["r3", "r2"]);
    }

    #[test]
    fn move_routing_rule_places_by_anchor_id() {
        let move_rule = |id: &str, placement: RulePlacement| MutationIntent::MoveRoutingRule {
            block_id: "b1".into(),
            id: id.into(),
            placement,
        };
        let mut s = with_block(&["r1", "r2", "r3"]);
        apply_mutation(
            &mut s,
            &move_rule("r3", RulePlacement::Before { id: "r1".into() }),
        );
        assert_eq!(rule_ids(&s), vec!["r3", "r1", "r2"]);
        apply_mutation(
            &mut s,
            &move_rule("r3", RulePlacement::After { id: "r2".into() }),
        );
        assert_eq!(rule_ids(&s), vec!["r1", "r2", "r3"]);
        apply_mutation(&mut s, &move_rule("r1", RulePlacement::Append));
        assert_eq!(rule_ids(&s), vec!["r2", "r3", "r1"]);
    }

    #[test]
    fn move_routing_rule_rejects_a_missing_block_rule_or_anchor() {
        let s = with_block(&["r1", "r2"]);
        let move_rule =
            |block: &str, id: &str, placement: RulePlacement| MutationIntent::MoveRoutingRule {
                block_id: block.into(),
                id: id.into(),
                placement,
            };
        let before = |anchor: &str| RulePlacement::Before { id: anchor.into() };
        assert!(run_mutation_in_memory(&s, &move_rule("nope", "r1", before("r2")), false).is_err());
        assert!(run_mutation_in_memory(&s, &move_rule("b1", "gone", before("r2")), false).is_err());
        assert!(run_mutation_in_memory(&s, &move_rule("b1", "r1", before("gone")), false).is_err());
        assert!(run_mutation_in_memory(&s, &move_rule("b1", "r1", before("r1")), false).is_err());
        // The rejected intents left the block untouched.
        assert_eq!(rule_ids(&s), vec!["r1", "r2"]);
    }

    fn catch_all(id: &str) -> RoutingRule {
        let mut r = rule(id);
        r.port = Some("0-65535".into());
        r
    }

    fn with_rules(rules: Vec<RoutingRule>) -> AppState {
        let mut s = base();
        s.rule_blocks = vec![RuleBlock {
            id: "b1".into(),
            name: "B".into(),
            rules,
            source_sub_id: None,
        }];
        s
    }

    fn mblock(id: &str, rules: &[&str]) -> RuleBlock {
        RuleBlock {
            id: id.into(),
            name: id.into(),
            rules: rules.iter().map(|r| rule(r)).collect(),
            source_sub_id: None,
        }
    }

    fn ref_of(id: &str, enabled: bool) -> crate::route::RouteBlockRef {
        crate::route::RouteBlockRef {
            block_id: id.into(),
            enabled,
        }
    }

    fn route_refs(s: &AppState) -> Vec<(&str, bool)> {
        s.routes[0]
            .blocks
            .iter()
            .map(|b| (b.block_id.as_str(), b.enabled))
            .collect()
    }

    fn create_rule(id: &str) -> MutationIntent {
        MutationIntent::CreateRoutingRule {
            block_id: "b1".into(),
            rule: Box::new(rule(id)),
        }
    }

    #[test]
    fn create_routing_rule_lands_above_the_first_enabled_catch_all() {
        let s = with_rules(vec![rule("r1"), catch_all("all"), rule("r2")]);
        // An ordinary rule goes above the catch-all, where it can still match.
        let s = run_mutation_in_memory(&s, &create_rule("new"), false).unwrap();
        assert_eq!(rule_ids(&s), vec!["r1", "new", "all", "r2"]);
        // A second one goes above the catch-all too, below the first.
        let s = run_mutation_in_memory(&s, &create_rule("new2"), false).unwrap();
        assert_eq!(rule_ids(&s), vec!["r1", "new", "new2", "all", "r2"]);
        // A rule that itself matches everything is appended like any other.
        let intent = MutationIntent::CreateRoutingRule {
            block_id: "b1".into(),
            rule: Box::new(catch_all("all2")),
        };
        let s = run_mutation_in_memory(&s, &intent, false).unwrap();
        assert_eq!(rule_ids(&s), vec!["r1", "new", "new2", "all", "r2", "all2"]);
        // No catch-all: plain append.
        let s = with_rules(vec![rule("r1")]);
        let s = run_mutation_in_memory(&s, &create_rule("new"), false).unwrap();
        assert_eq!(rule_ids(&s), vec!["r1", "new"]);
    }

    #[test]
    fn create_routing_rule_skips_disabled_catch_alls() {
        let mut off = catch_all("off");
        off.enabled = false;
        let s = with_rules(vec![rule("r1"), off, catch_all("on")]);
        let s = run_mutation_in_memory(&s, &create_rule("new"), false).unwrap();
        assert_eq!(rule_ids(&s), vec!["r1", "off", "new", "on"]);
    }

    #[test]
    fn create_routing_rule_never_replaces_an_existing_rule() {
        let s = with_rules(vec![rule("r1")]);
        assert!(run_mutation_in_memory(&s, &create_rule("r1"), false).is_err());
        assert!(run_mutation_in_memory(&s, &create_rule(""), false).is_err());
        assert_eq!(rule_ids(&s), vec!["r1"]);
    }

    #[test]
    fn edit_routing_rule_replaces_in_place_and_never_resurrects() {
        let s = with_rules(vec![rule("r1"), rule("r2"), catch_all("all")]);
        let edit = |id: &str, rule: RoutingRule| MutationIntent::EditRoutingRule {
            block_id: "b1".into(),
            id: id.into(),
            rule: Box::new(rule),
        };
        let mut edited = rule("r1");
        edited.remarks = "edited".into();
        let s = run_mutation_in_memory(&s, &edit("r1", edited), false).unwrap();
        assert_eq!(rule_ids(&s), vec!["r1", "r2", "all"]);
        assert_eq!(s.rule_blocks[0].rules[0].remarks, "edited");
        // Even an edit that turns a rule into a catch-all keeps its index.
        let s = run_mutation_in_memory(&s, &edit("r2", catch_all("r2")), false).unwrap();
        assert_eq!(rule_ids(&s), vec!["r1", "r2", "all"]);
        // A stale edit for a rule that is gone is rejected, not re-added at the end.
        assert!(run_mutation_in_memory(&s, &edit("gone", rule("gone")), false).is_err());
        assert_eq!(rule_ids(&s), vec!["r1", "r2", "all"]);
        // The id of an edit cannot change.
        assert!(run_mutation_in_memory(&s, &edit("r2", rule("other")), false).is_err());
    }

    #[test]
    fn create_rule_block_in_route_is_one_mutation() {
        let mut s = with_block(&["r1"]);
        s.routes[0].blocks = vec![ref_of("b1", true)];
        let intent = MutationIntent::CreateRuleBlockInRoute {
            block: Box::new(mblock("b2", &["n1", "n2"])),
            route_id: DEFAULT_ROUTE_ID.into(),
            placement: BlockPlacement::Before { id: "b1".into() },
        };
        let s = run_mutation_in_memory(&s, &intent, false).unwrap();
        assert_eq!(route_refs(&s), vec![("b2", true), ("b1", true)]);
        assert_eq!(
            s.rule_blocks
                .iter()
                .find(|b| b.id == "b2")
                .unwrap()
                .rules
                .len(),
            2
        );
        // A missing anchor rejects the whole thing: no orphan block is left.
        let bad = MutationIntent::CreateRuleBlockInRoute {
            block: Box::new(mblock("b3", &["n3"])),
            route_id: DEFAULT_ROUTE_ID.into(),
            placement: BlockPlacement::After { id: "gone".into() },
        };
        assert!(run_mutation_in_memory(&s, &bad, false).is_err());
        assert!(!s.rule_blocks.iter().any(|b| b.id == "b3"));
        // An id already taken, or repeated rule ids inside the block, are rejected.
        let dup_block = MutationIntent::CreateRuleBlockInRoute {
            block: Box::new(mblock("b1", &["n4"])),
            route_id: DEFAULT_ROUTE_ID.into(),
            placement: BlockPlacement::End,
        };
        assert!(run_mutation_in_memory(&s, &dup_block, false).is_err());
        let dup_rules = MutationIntent::CreateRuleBlockInRoute {
            block: Box::new(mblock("b4", &["same", "same"])),
            route_id: DEFAULT_ROUTE_ID.into(),
            placement: BlockPlacement::End,
        };
        assert!(run_mutation_in_memory(&s, &dup_rules, false).is_err());
        assert!(!s.rule_blocks.iter().any(|b| b.id == "b4"));
        // A route that does not exist rejects the block too.
        let no_route = MutationIntent::CreateRuleBlockInRoute {
            block: Box::new(mblock("b5", &["n5"])),
            route_id: "nope".into(),
            placement: BlockPlacement::End,
        };
        assert!(run_mutation_in_memory(&s, &no_route, false).is_err());
        assert!(!s.rule_blocks.iter().any(|b| b.id == "b5"));
    }

    #[test]
    fn fork_rule_block_in_route_swaps_the_reference_in_place() {
        let mut s = with_block(&["r1", "r2"]);
        s.rule_blocks.push(mblock("b0", &["x"]));
        s.routes[0].blocks = vec![ref_of("b0", true), ref_of("b1", false)];
        let intent = MutationIntent::ForkRuleBlockInRoute {
            block_id: "b1".into(),
            route_id: DEFAULT_ROUTE_ID.into(),
            new_block: Box::new(mblock("b9", &["n1", "n2"])),
        };
        let s = run_mutation_in_memory(&s, &intent, false).unwrap();
        assert_eq!(route_refs(&s), vec![("b0", true), ("b9", false)]);
        // The source block stays for the other routes sharing it.
        assert!(s.rule_blocks.iter().any(|b| b.id == "b1"));
        assert_eq!(
            s.rule_blocks
                .iter()
                .find(|b| b.id == "b9")
                .unwrap()
                .rules
                .len(),
            2
        );
        // A source the route does not list, or a taken copy id, is rejected.
        let missing = MutationIntent::ForkRuleBlockInRoute {
            block_id: "b1".into(),
            route_id: DEFAULT_ROUTE_ID.into(),
            new_block: Box::new(mblock("b10", &["n3"])),
        };
        assert!(run_mutation_in_memory(&s, &missing, false).is_err());
        let taken = MutationIntent::ForkRuleBlockInRoute {
            block_id: "b9".into(),
            route_id: DEFAULT_ROUTE_ID.into(),
            new_block: Box::new(mblock("b0", &["n3"])),
        };
        assert!(run_mutation_in_memory(&s, &taken, false).is_err());
        assert_eq!(s.rule_blocks.len(), 3);
    }

    #[test]
    fn batch_removal_and_fork_validate_before_mutation() {
        let mut s = with_block(&["r1"]);
        s.rule_blocks.push(mblock("b2", &[]));
        s.routes[0].blocks = vec![ref_of("b1", true), ref_of("b2", false)];
        let batch = |ids: &[&str]| MutationIntent::RemoveRouteBlocks {
            route_id: DEFAULT_ROUTE_ID.into(),
            block_ids: ids.iter().map(|id| (*id).into()).collect(),
        };
        assert!(run_mutation_in_memory(&s, &batch(&["b1", "gone"]), false).is_err());
        assert_eq!(route_refs(&s), vec![("b1", true), ("b2", false)]);
        assert!(run_mutation_in_memory(&s, &batch(&["b1", "b1"]), false).is_err());
        let next = run_mutation_in_memory(&s, &batch(&["b1", "b2"]), false).unwrap();
        assert!(route_refs(&next).is_empty());
        for id in ["", "  "] {
            let fork = MutationIntent::ForkRuleBlockInRoute {
                block_id: "b1".into(),
                route_id: DEFAULT_ROUTE_ID.into(),
                new_block: Box::new(mblock(id, &[])),
            };
            assert!(run_mutation_in_memory(&s, &fork, false).is_err());
        }
        assert_eq!(s.rule_blocks.len(), 2);
    }

    #[test]
    fn place_route_block_inserts_moves_and_keeps_enabled() {
        let mut s = with_block(&["r1"]);
        s.rule_blocks.push(mblock("b2", &["x"]));
        s.rule_blocks.push(mblock("b3", &["y"]));
        s.routes[0].blocks = vec![ref_of("b1", false), ref_of("b2", true)];
        let place = |id: &str, placement| MutationIntent::PlaceRouteBlock {
            route_id: DEFAULT_ROUTE_ID.into(),
            block_id: id.into(),
            placement,
        };
        let s = run_mutation_in_memory(&s, &place("b1", BlockPlacement::End), false).unwrap();
        assert_eq!(route_refs(&s), vec![("b2", true), ("b1", false)]);
        let s = run_mutation_in_memory(
            &s,
            &place("b3", BlockPlacement::Before { id: "b2".into() }),
            false,
        )
        .unwrap();
        assert_eq!(
            route_refs(&s),
            vec![("b3", true), ("b2", true), ("b1", false)]
        );
        // A missing anchor, a self anchor or a missing block changes nothing.
        let before = route_refs(&s);
        assert!(
            run_mutation_in_memory(
                &s,
                &place("b1", BlockPlacement::After { id: "gone".into() }),
                false
            )
            .is_err()
        );
        assert!(
            run_mutation_in_memory(
                &s,
                &place("b1", BlockPlacement::Before { id: "b1".into() }),
                false
            )
            .is_err()
        );
        assert!(run_mutation_in_memory(&s, &place("gone", BlockPlacement::End), false).is_err());
        assert_eq!(route_refs(&s), before);
    }

    #[test]
    fn remove_route_block_and_set_enabled_are_narrow() {
        let mut s = with_block(&["r1"]);
        s.rule_blocks.push(mblock("b2", &["x"]));
        s.profiles
            .push(with_id("trojan://pw@a.com:443#A", "a", "g-main"));
        s.routes[0].profiles = vec!["a".into()];
        s.routes[0].blocks = vec![ref_of("b1", true), ref_of("b2", true)];
        let s = run_mutation_in_memory(
            &s,
            &MutationIntent::SetRouteBlockEnabled {
                route_id: DEFAULT_ROUTE_ID.into(),
                block_id: "b1".into(),
                enabled: false,
            },
            false,
        )
        .unwrap();
        assert_eq!(route_refs(&s), vec![("b1", false), ("b2", true)]);
        let s = run_mutation_in_memory(
            &s,
            &MutationIntent::RemoveRouteBlock {
                route_id: DEFAULT_ROUTE_ID.into(),
                block_id: "b2".into(),
            },
            false,
        )
        .unwrap();
        assert_eq!(route_refs(&s), vec![("b1", false)]);
        // The block itself stays and the route's assignments are untouched.
        assert!(s.rule_blocks.iter().any(|b| b.id == "b2"));
        assert_eq!(s.routes[0].profiles, vec!["a"]);
        assert!(
            run_mutation_in_memory(
                &s,
                &MutationIntent::RemoveRouteBlock {
                    route_id: DEFAULT_ROUTE_ID.into(),
                    block_id: "b2".into(),
                },
                false
            )
            .is_err()
        );
    }

    #[test]
    fn removing_a_block_takes_it_out_of_every_route() {
        let mut s = with_block(&["r1"]);
        let link = crate::route::RouteBlockRef {
            block_id: "b1".into(),
            enabled: true,
        };
        s.routes[0].blocks = vec![link.clone()];
        apply_mutation(
            &mut s,
            &MutationIntent::UpsertRoute {
                route: Box::new(Route {
                    id: "work".into(),
                    name: "Work".into(),
                    blocks: vec![link],
                    ..crate::route::default_route()
                }),
            },
        );
        apply_mutation(&mut s, &MutationIntent::RemoveRuleBlock { id: "b1".into() });
        assert!(s.rule_blocks.is_empty());
        assert!(s.routes.iter().all(|r| r.blocks.is_empty()));
    }

    #[test]
    fn update_route_rejects_a_missing_route_instead_of_inserting_it() {
        let s = with_block(&[]);
        let ghost = Route {
            id: "gone".into(),
            name: "Ghost".into(),
            ..crate::route::default_route()
        };
        let intent = MutationIntent::UpdateRoute {
            route: Box::new(ghost.clone()),
        };
        assert!(run_mutation_in_memory(&s, &intent, false).is_err());
        assert!(s.routes.iter().all(|r| r.id != "gone"));
        // Upsert still creates, and update then replaces it in place.
        let created = run_mutation_in_memory(
            &s,
            &MutationIntent::UpsertRoute {
                route: Box::new(ghost.clone()),
            },
            false,
        )
        .unwrap();
        let mut renamed = ghost;
        renamed.name = "Renamed".into();
        let updated = run_mutation_in_memory(
            &created,
            &MutationIntent::UpdateRoute {
                route: Box::new(renamed),
            },
            false,
        )
        .unwrap();
        assert_eq!(
            updated.routes.iter().find(|r| r.id == "gone").unwrap().name,
            "Renamed"
        );
    }

    #[test]
    fn import_route_package_reuses_existing_matching_block() {
        let mut s = with_block(&["r1"]);
        let pkg = RoutePackage {
            name: "Imported Route".into(),
            final_outbound: "direct".into(),
            blocks: vec![
                PackageBlock {
                    name: "B".into(),
                    enabled: true,
                    rules: vec![rule("r1")],
                },
                PackageBlock {
                    name: "Fresh Block".into(),
                    enabled: false,
                    rules: vec![rule("r2")],
                },
            ],
        };
        apply_mutation(
            &mut s,
            &MutationIntent::ImportRoutePackage {
                id: Some("custom-imported-id".into()),
                package: Box::new(pkg),
            },
        );

        assert_eq!(s.routes.len(), 2);
        let imported = s
            .routes
            .iter()
            .find(|r| r.id == "custom-imported-id")
            .unwrap();
        assert_eq!(imported.name, "Imported Route");
        assert_eq!(imported.final_outbound, "direct");
        assert_eq!(imported.blocks.len(), 2);
        // The first block reused existing "b1"
        assert_eq!(imported.blocks[0].block_id, "b1");
        assert!(imported.blocks[0].enabled);
        // The second block was created anew
        assert_ne!(imported.blocks[1].block_id, "b1");
        assert!(!imported.blocks[1].enabled);
        assert_eq!(s.rule_blocks.len(), 2);
    }

    #[test]
    fn the_default_route_cannot_be_removed() {
        let mut s = base();
        apply_mutation(
            &mut s,
            &MutationIntent::RemoveRoute {
                id: DEFAULT_ROUTE_ID.into(),
            },
        );
        assert_eq!(s.routes.len(), 1);
    }

    #[test]
    fn merging_an_old_backup_folds_its_rules_into_the_default_route() {
        let mut s = with_block(&["r1"]);
        s.routes[0].blocks = vec![crate::route::RouteBlockRef {
            block_id: "b1".into(),
            enabled: true,
        }];
        let mut incoming = base();
        incoming.routes.clear();
        incoming.rule_blocks.clear();
        incoming.routing_rules = vec![rule("old")];
        apply_mutation(
            &mut s,
            &MutationIntent::ImportBackup {
                incoming: Box::new(incoming),
                mode: ImportMode::Merge,
            },
        );
        let blocks: Vec<&str> = s.routes[0]
            .blocks
            .iter()
            .map(|b| b.block_id.as_str())
            .collect();
        assert_eq!(blocks, vec!["b1", "block-main"]);
        assert_eq!(s.rule_blocks[1].rules[0].id, "old");
    }

    #[test]
    fn set_active_and_settings() {
        let mut s = base();
        apply_mutation(
            &mut s,
            &MutationIntent::SetActive {
                id: Some("x".into()),
            },
        );
        assert_eq!(s.active_id.as_deref(), Some("x"));
        let mut settings = s.settings.clone();
        settings.tun_mtu = 1280;
        apply_mutation(
            &mut s,
            &MutationIntent::SetSettings {
                settings: Box::new(settings),
            },
        );
        assert_eq!(s.settings.tun_mtu, 1280);
    }

    #[test]
    fn import_backup_replace_keeps_current_profiles() {
        let mut s = base();
        s.profiles = vec![with_id("trojan://pw@a.com:443#A", "a", "g-main")];
        let mut incoming = default_app_state();
        incoming.active_id = Some("ghost".into());
        incoming.groups.push(Group {
            id: "gx".into(),
            name: "X".into(),
            sub_id: None,
        });
        apply_mutation(
            &mut s,
            &MutationIntent::ImportBackup {
                incoming: Box::new(incoming),
                mode: ImportMode::Replace,
            },
        );
        // Current profiles preserved, backup's groups adopted, dangling active left
        // for the middleware to null.
        assert_eq!(s.profiles.len(), 1);
        assert!(s.groups.iter().any(|g| g.id == "gx"));
        assert_eq!(s.active_id.as_deref(), Some("ghost"));
    }

    #[test]
    fn import_backup_replace_adds_the_backups_profiles() {
        let mut s = base();
        s.profiles = vec![with_id("trojan://pw@a.com:443#A", "a", "g-main")];
        let mut incoming = default_app_state();
        incoming.profiles = vec![
            // Already here by id: the current one wins.
            with_id("trojan://pw@other.com:443#A2", "a", "g-main"),
            with_id("trojan://pw@b.com:443#B", "b", "g-main"),
        ];
        apply_mutation(
            &mut s,
            &MutationIntent::ImportBackup {
                incoming: Box::new(incoming),
                mode: ImportMode::Replace,
            },
        );
        let ids: Vec<&str> = s.profiles.iter().map(|p| p.meta().id.as_str()).collect();
        assert_eq!(ids, vec!["a", "b"]);
        assert_eq!(s.profiles[0].meta().remarks, "A");
    }

    #[test]
    fn import_backup_merge_concats_lists() {
        let mut s = base();
        s.subscriptions.clear();
        let mut incoming = default_app_state();
        incoming.subscriptions.push(Subscription {
            id: "s9".into(),
            remarks: "S".into(),
            url: String::new(),
            enabled: true,
            group_id: None,
            auto_update: false,
            interval: 60,
            allow_insecure: false,
            user_agent: String::new(),
            filter: String::new(),
            update_mode: Default::default(),
            last_updated: String::new(),
            count: 0,
            last_error: None,
            prev_profile: None,
            next_profile: None,
            ..Default::default()
        });
        apply_mutation(
            &mut s,
            &MutationIntent::ImportBackup {
                incoming: Box::new(incoming),
                mode: ImportMode::Merge,
            },
        );
        assert!(s.subscriptions.iter().any(|x| x.id == "s9"));
    }

    fn subscription(id: &str, url: &str, group: Option<&str>) -> Subscription {
        Subscription {
            id: id.into(),
            remarks: id.into(),
            url: url.into(),
            enabled: true,
            group_id: group.map(str::to_owned),
            interval: 60,
            ..Default::default()
        }
    }

    fn asset(id: &str, url: &str) -> AssetFile {
        AssetFile {
            id: id.into(),
            remarks: id.into(),
            url: url.into(),
            last_updated: None,
            locked: false,
        }
    }

    fn merge(state: &mut AppState, incoming: AppState) {
        apply_mutation(
            state,
            &MutationIntent::ImportBackup {
                incoming: Box::new(incoming),
                mode: ImportMode::Merge,
            },
        );
    }

    #[test]
    fn import_backup_merge_skips_what_is_already_here() {
        let mut s = base();
        s.subscriptions = vec![subscription("s1", "https://sub.example/a", Some("g2"))];
        s.asset_files = vec![asset("geoip", "https://geo.example/geoip.dat")];
        s.profiles = vec![with_id("trojan://pw@a.com:443#A", "a", "g-main")];

        let mut incoming = default_app_state();
        incoming.groups.push(Group {
            id: "g-two".into(),
            name: "Two".into(),
            sub_id: None,
        });
        incoming.subscriptions = vec![
            subscription("s9", "https://sub.example/a", Some("g-two")),
            subscription("s10", "https://sub.example/b", None),
        ];
        incoming.asset_files = vec![
            asset("geoip", "https://mirror.example/geoip.dat"),
            asset("geo-copy", "https://geo.example/geoip.dat"),
        ];
        let mut chained = with_id("trojan://pw@c.com:443#C", "c", "g-two");
        chained.meta_mut().sub_id = Some("s9".into());
        chained.meta_mut().via = Some("a-copy".into());
        incoming.profiles = vec![
            // Same id, other server: the current one stays.
            with_id("trojan://pw@other.com:443#Other", "a", "g-main"),
            // Same server and name under a new id: the same profile.
            with_id("trojan://pw@a.com:443#A", "a-copy", "g-main"),
            chained,
        ];
        let mut work = crate::route::default_route();
        work.id = "work".into();
        work.profiles = vec!["a-copy".into()];
        work.groups = vec!["g-two".into()];
        work.final_outbound = "a-copy".into();
        incoming.routes.push(work);

        merge(&mut s, incoming);

        let ids = |v: Vec<&str>| v.join(",");
        assert_eq!(
            ids(s.groups.iter().map(|g| g.id.as_str()).collect()),
            "g-main,g2"
        );
        assert_eq!(
            ids(s.subscriptions.iter().map(|x| x.id.as_str()).collect()),
            "s1,s10"
        );
        assert_eq!(
            ids(s.asset_files.iter().map(|a| a.id.as_str()).collect()),
            "geoip"
        );
        assert_eq!(
            s.asset_files[0].url, "https://geo.example/geoip.dat",
            "the current file wins"
        );
        assert_eq!(
            ids(s.profiles.iter().map(|p| p.meta().id.as_str()).collect()),
            "a,c"
        );
        assert_eq!(s.profiles[0].address(), "a.com");

        // What the backup pointed at follows the item that stayed.
        let c = s.profiles[1].meta();
        assert_eq!(
            (c.group_id.as_str(), c.sub_id.as_deref(), c.via.as_deref()),
            ("g2", Some("s1"), Some("a"))
        );
        let work = s.routes.iter().find(|r| r.id == "work").unwrap();
        assert_eq!(work.profiles, vec!["a".to_string()]);
        assert_eq!(work.groups, vec!["g2".to_string()]);
        assert_eq!(work.final_outbound, "a");
    }

    #[test]
    fn import_backup_merge_of_the_same_state_changes_nothing() {
        let mut s = base();
        s.subscriptions = vec![subscription("s1", "https://sub.example/a", Some("g2"))];
        s.asset_files = vec![asset("geoip", "https://geo.example/geoip.dat")];
        s.profiles = vec![with_id("trojan://pw@a.com:443#A", "a", "g2")];
        let before = s.clone();
        merge(&mut s, before.clone());
        assert_eq!(s.groups, before.groups);
        assert_eq!(s.subscriptions, before.subscriptions);
        assert_eq!(s.asset_files, before.asset_files);
        assert_eq!(s.profiles, before.profiles);
        assert_eq!(s.routes, before.routes);
    }

    fn import_intent(incoming: &Value, mode: &str) -> Result<MutationIntent, serde_json::Error> {
        serde_json::from_value(
            json!({ "kind": "importBackup", "incoming": incoming, "mode": mode }),
        )
    }

    fn import(state: &mut AppState, incoming: &Value, mode: &str) {
        apply_mutation(state, &import_intent(incoming, mode).unwrap());
    }

    fn sub(state: &AppState, id: &str) -> Subscription {
        state
            .subscriptions
            .iter()
            .find(|s| s.id == id)
            .cloned()
            .unwrap_or_else(|| panic!("subscription {id} missing"))
    }

    /// What the Backup screen exported before `manualTitle` (schema v1): no
    /// `schemaVersion`, a flat rule list, settings without the request identity.
    fn v1_backup() -> Value {
        let mut settings = serde_json::to_value(AdvancedSettings::default()).unwrap();
        settings.as_object_mut().unwrap().remove("requestIdentity");
        let v1_sub = |id: &str, remarks: &str, url: &str, ua: &str| {
            json!({
                "id": id, "remarks": remarks, "url": url, "enabled": true,
                "autoUpdate": false, "interval": 60, "allowInsecure": false,
                "userAgent": ua, "filter": "", "lastUpdated": "", "count": 3,
            })
        };
        json!({
            "profiles": [],
            "groups": [{ "id": "g-main", "name": "Main" }],
            "subscriptions": [
                v1_sub("s1", "My VPN", "https://sub.example.org/s/1", "v2rayNG/1.10.16"),
                v1_sub("s2", "sub.example.org", "https://sub.example.org/s/2", ""),
            ],
            "routingRules": [],
            "assetFiles": [],
            "settings": settings,
            "activeId": null,
        })
    }

    /// A backup written by this build, with a provider-renamed subscription that
    /// sends a custom User-Agent and inherits the device headers.
    fn current_backup() -> Value {
        let mut state = default_app_state();
        state.subscriptions.push(Subscription {
            id: "s1".into(),
            remarks: "Provider Title".into(),
            url: "https://sub.example.org/s/1".into(),
            user_agent: "v2rayNG/1.10.16".into(),
            manual_title: false,
            ..Default::default()
        });
        serde_json::to_value(state).unwrap()
    }

    #[test]
    fn importing_a_v1_backup_runs_the_migrations() {
        for mode in ["replace", "merge"] {
            let mut s = base();
            import(&mut s, &v1_backup(), mode);
            let typed = sub(&s, "s1");
            assert!(typed.manual_title, "{mode}: a typed name stays the user's");
            assert_eq!(typed.request.send_hwid, Some(false), "{mode}: custom UA");
            let host = sub(&s, "s2");
            assert!(
                !host.manual_title,
                "{mode}: the host default stays replaceable"
            );
            assert_eq!(host.request.send_hwid, None, "{mode}");
            assert_eq!(s.schema_version, crate::migrate::SCHEMA_VERSION, "{mode}");
        }
    }

    #[test]
    fn importing_a_current_backup_changes_nothing() {
        let stamped = current_backup();
        // A stamped current-schema backup deserializes directly: the
        // expectation must not be derived through migration, or a migration
        // that wrongly rewrites a current field would stay invisible here.
        let expected: AppState = serde_json::from_value(stamped.clone()).unwrap();
        let MutationIntent::ImportBackup { incoming, .. } =
            import_intent(&stamped, "replace").unwrap()
        else {
            panic!("not an import");
        };
        assert_eq!(*incoming, expected);

        // The Backup screen has never written `schemaVersion`: the unstamped
        // document is expected to gain only the current schema stamp.
        let mut unstamped = stamped;
        unstamped.as_object_mut().unwrap().remove("schemaVersion");
        let mut unstamped_expected: AppState = serde_json::from_value(unstamped.clone()).unwrap();
        unstamped_expected.schema_version = crate::migrate::SCHEMA_VERSION;
        let MutationIntent::ImportBackup { incoming, .. } =
            import_intent(&unstamped, "replace").unwrap()
        else {
            panic!("not an import");
        };
        assert_eq!(*incoming, unstamped_expected);
    }

    #[test]
    fn importing_a_backup_from_a_newer_schema_is_refused() {
        let mut backup = current_backup();
        backup["schemaVersion"] = json!(crate::migrate::SCHEMA_VERSION + 1);
        let err = import_intent(&backup, "merge").unwrap_err().to_string();
        assert!(err.contains("newer"), "{err}");
    }

    #[test]
    fn a_backup_profile_that_does_not_fit_is_left_out_and_counted() {
        let mut backup = current_backup();
        let good = serde_json::to_value(p("trojan://pw@a.com:443#A")).unwrap();
        let bad = json!({ "protocol": "vless", "meta": { "id": "x" } });
        backup["profiles"] = json!([good, bad]);
        let read = Backup::read(backup.clone()).unwrap();
        assert_eq!(read.skipped_profiles, 1);
        assert_eq!(read.state.profiles.len(), 1);
        // The intent reads it the same way rather than failing the restore.
        let mut s = base();
        import(&mut s, &backup, "merge");
        assert_eq!(s.profiles.len(), 1);
    }

    #[test]
    fn importing_a_v0_backup_lifts_its_flat_profiles() {
        // The first Backup screen exported profiles with every field at the top level.
        let flat = json!({
            "protocol": "trojan", "id": "t1", "remarks": "Home", "groupId": "g-main",
            "address": "ex.com", "port": 443, "network": "tcp", "headerType": "none",
            "security": "tls", "sni": "ex.com", "fingerprint": "chrome", "alpn": "",
            "password": "pw", "muxEnabled": false
        });
        let mut backup = v1_backup();
        backup["profiles"] = json!([flat]);
        let mut s = base();
        import(&mut s, &backup, "merge");
        let Some(Profile::Trojan(t)) = s.profiles.iter().find(|p| p.meta().id == "t1") else {
            panic!("{:?}", s.profiles);
        };
        assert_eq!(t.endpoint.address, "ex.com");
        assert_eq!(t.tls.sni, "ex.com");
    }

    #[test]
    fn replace_state_swaps_wholesale() {
        let mut s = base();
        s.profiles = vec![with_id("trojan://pw@a.com:443#A", "a", "g-main")];
        let mut replacement = default_app_state();
        replacement.active_id = Some("z".into());
        apply_mutation(
            &mut s,
            &MutationIntent::ReplaceState {
                state: Box::new(replacement),
            },
        );
        assert!(s.profiles.is_empty());
        assert_eq!(s.active_id.as_deref(), Some("z"));
    }

    fn owned_group(s: &mut AppState, id: &str, name: &str, sub: &str) {
        s.groups.push(Group {
            id: id.into(),
            name: name.into(),
            sub_id: Some(sub.into()),
        });
    }

    #[test]
    fn remove_group_moves_its_subs_to_main() {
        let mut s = base();
        s.subscriptions = vec![mksub("s1", Some("g2")), mksub("s2", Some("g-main"))];
        apply_mutation(&mut s, &MutationIntent::RemoveGroup { id: "g2".into() });
        assert_eq!(s.subscriptions[0].group_id.as_deref(), Some("g-main"));
        assert_eq!(s.subscriptions[1].group_id.as_deref(), Some("g-main"));
    }

    #[test]
    fn removing_a_source_drops_it_from_proxy_group_membership() {
        use crate::proxy_group::{ProxyGroupMembership, ProxyGroupMode, ProxyGroupOrigin};

        let mut s = base();
        s.subscriptions = vec![mksub("s1", Some("g-main"))];
        s.proxy_groups = vec![ProxyGroup {
            id: "pg1".into(),
            name: "G".into(),
            engine: crate::enums::CoreEngine::Xray,
            origin: ProxyGroupOrigin::User,
            mode: ProxyGroupMode::Manual,
            membership: ProxyGroupMembership::Dynamic {
                folder_ids: vec!["g2".into()],
                sub_ids: vec!["s1".into()],
                filter: None,
            },
            members: vec![],
            selected_member_key: None,
            probe_url: None,
            probe_interval_secs: None,
        }];
        apply_mutation(
            &mut s,
            &MutationIntent::RemoveSub {
                id: "s1".into(),
                delete_group: false,
            },
        );
        assert!(
            s.proxy_groups[0].membership.sub_ids().is_empty(),
            "the removed subscription is no longer a source"
        );
        assert_eq!(s.proxy_groups[0].membership.unique_folder_ids(), ["g2"]);
        apply_mutation(&mut s, &MutationIntent::RemoveGroup { id: "g2".into() });
        assert!(s.proxy_groups[0].membership.folder_ids().is_empty());
    }

    #[test]
    fn remove_sub_takes_its_own_empty_group() {
        let mut s = base();
        owned_group(&mut s, "gs", "S", "s1");
        s.subscriptions = vec![mksub("s1", Some("gs"))];
        s.profiles = vec![owned("trojan://pw@a.com:443#A", "a", "gs", "s1")];
        apply_mutation(
            &mut s,
            &MutationIntent::RemoveSub {
                id: "s1".into(),
                delete_group: true,
            },
        );
        assert!(!s.groups.iter().any(|g| g.id == "gs"));
        assert!(s.profiles.is_empty());
    }

    #[test]
    fn remove_sub_with_its_group_prunes_that_folder_from_mixed_groups() {
        let mut s = base();
        owned_group(&mut s, "gs", "S", "s1");
        s.subscriptions = vec![mksub("s1", Some("gs"))];
        let mut group = pg_value("pg", 0);
        group.membership = ProxyGroupMembership::Dynamic {
            folder_ids: vec!["gs".into(), "g-main".into()],
            sub_ids: vec!["s1".into()],
            filter: None,
        };
        s.proxy_groups = vec![group];
        apply_mutation(
            &mut s,
            &MutationIntent::RemoveSub {
                id: "s1".into(),
                delete_group: true,
            },
        );
        assert!(!s.groups.iter().any(|g| g.id == "gs"));
        let membership = &s.proxy_groups[0].membership;
        assert_eq!(membership.folder_ids(), ["g-main"]);
        assert!(membership.sub_ids().is_empty());
    }

    #[test]
    fn remove_sub_keeps_a_group_that_still_holds_something() {
        // A hand-added profile in the group.
        let mut s = base();
        owned_group(&mut s, "gs", "S", "s1");
        s.subscriptions = vec![mksub("s1", Some("gs"))];
        s.profiles = vec![with_id("trojan://pw@b.com:443#B", "b", "gs")];
        apply_mutation(
            &mut s,
            &MutationIntent::RemoveSub {
                id: "s1".into(),
                delete_group: true,
            },
        );
        let g = s.groups.iter().find(|g| g.id == "gs").unwrap();
        assert_eq!(g.sub_id, None);

        // Another subscription fetching into it.
        let mut s = base();
        owned_group(&mut s, "gs", "S", "s1");
        s.subscriptions = vec![mksub("s1", Some("gs")), mksub("s2", Some("gs"))];
        apply_mutation(
            &mut s,
            &MutationIntent::RemoveSub {
                id: "s1".into(),
                delete_group: true,
            },
        );
        assert!(s.groups.iter().any(|g| g.id == "gs"));

        // A group the subscription didn't make.
        let mut s = base();
        s.subscriptions = vec![mksub("s1", Some("g2"))];
        apply_mutation(
            &mut s,
            &MutationIntent::RemoveSub {
                id: "s1".into(),
                delete_group: true,
            },
        );
        assert!(s.groups.iter().any(|g| g.id == "g2"));
    }

    #[test]
    fn renaming_a_sub_renames_the_group_made_for_it() {
        let mut s = base();
        owned_group(&mut s, "gs", "S", "s1");
        s.subscriptions = vec![mksub("s1", Some("gs"))];
        let mut next = mksub("s1", Some("gs"));
        next.remarks = "Provider".into();
        apply_mutation(
            &mut s,
            &MutationIntent::UpsertSub {
                subscription: Box::new(next.clone()),
                original: None,
                create_group: None,
            },
        );
        assert_eq!(
            s.groups.iter().find(|g| g.id == "gs").unwrap().name,
            "Provider"
        );

        // Once the user names the group themselves, it keeps that name.
        apply_mutation(
            &mut s,
            &MutationIntent::RenameGroup {
                id: "gs".into(),
                name: "Mine".into(),
            },
        );
        next.remarks = "Other".into();
        apply_mutation(
            &mut s,
            &MutationIntent::UpsertSub {
                subscription: Box::new(next),
                original: None,
                create_group: None,
            },
        );
        assert_eq!(s.groups.iter().find(|g| g.id == "gs").unwrap().name, "Mine");
    }

    #[test]
    fn intent_wire_shape_is_kind_tagged() {
        let intent: MutationIntent = serde_json::from_value(serde_json::json!({
            "kind": "removeProfiles",
            "ids": ["a", "b"]
        }))
        .unwrap();
        assert!(matches!(intent, MutationIntent::RemoveProfiles { .. }));
        let v = serde_json::to_value(MutationIntent::SetActive { id: None }).unwrap();
        assert_eq!(v, serde_json::json!({ "kind": "setActive", "id": null }));
        let intent: MutationIntent = serde_json::from_value(serde_json::json!({
            "kind": "resolveSubChange",
            "subId": "s1",
            "digests": ["d"],
            "accept": true,
            "at": "2026-10-13T00:00:00Z"
        }))
        .unwrap();
        assert!(matches!(
            intent,
            MutationIntent::ResolveSubChange { activate: None, .. }
        ));
        let intent: MutationIntent = serde_json::from_value(serde_json::json!({
            "kind": "withdrawProviderConfigs",
            "subId": "s1"
        }))
        .unwrap();
        assert!(matches!(
            intent,
            MutationIntent::WithdrawProviderConfigs { sub_id } if sub_id == "s1"
        ));
        let intent: MutationIntent = serde_json::from_value(serde_json::json!({
            "kind": "importRoutingLink",
            "routing": { "name": "R", "directSites": [], "directIp": [], "proxySites": [],
                "proxyIp": [], "blockSites": ["geosite:ads"], "blockIp": [] },
            "groupId": "g-main",
            "activate": true
        }))
        .unwrap();
        let mut s = default_app_state();
        apply_mutation(&mut s, &intent);
        assert!(
            s.routes
                .iter()
                .any(|r| r.id == "link-route-g-main" && r.enabled)
        );
    }

    #[test]
    fn ensure_group_trims_reuses_case_insensitively_and_skips_empty() {
        let mut s = base();
        apply_mutation(
            &mut s,
            &MutationIntent::EnsureGroup {
                id: "g-prov".into(),
                name: "  Provider  ".into(),
                sub_id: Some("s1".into()),
            },
        );
        assert_eq!(s.groups.len(), 3);
        assert_eq!(s.groups[2].id, "g-prov");
        assert_eq!(s.groups[2].name, "Provider");
        assert_eq!(s.groups[2].sub_id.as_deref(), Some("s1"));

        // Case-insensitive match reuses existing group without creating a duplicate.
        apply_mutation(
            &mut s,
            &MutationIntent::EnsureGroup {
                id: "g-dup".into(),
                name: " provider ".into(),
                sub_id: Some("s2".into()),
            },
        );
        assert_eq!(s.groups.len(), 3);
        assert!(!s.groups.iter().any(|g| g.id == "g-dup"));

        // Empty / whitespace-only name is a no-op.
        apply_mutation(
            &mut s,
            &MutationIntent::EnsureGroup {
                id: "g-empty".into(),
                name: "   ".into(),
                sub_id: None,
            },
        );
        assert_eq!(s.groups.len(), 3);
    }

    #[test]
    fn owned_group_left_empty_and_provider_configs_count_helpers() {
        let mut s = base();
        owned_group(&mut s, "gs", "Sub", "s1");
        s.subscriptions = vec![mksub("s1", Some("gs"))];
        s.profiles = vec![owned("trojan://pw@a.com:443#A", "a", "gs", "s1")];
        assert_eq!(
            owned_group_left_empty(&s, "s1").map(|g| g.id),
            Some("gs".into())
        );

        // A manual profile in the group keeps it non-empty.
        s.profiles
            .push(with_id("trojan://pw@b.com:443#B", "b", "gs"));
        assert_eq!(owned_group_left_empty(&s, "s1"), None);

        // Another subscription sharing the group keeps it non-empty.
        s.profiles.pop();
        s.subscriptions.push(mksub("s2", Some("gs")));
        assert_eq!(owned_group_left_empty(&s, "s1"), None);

        // Provider configs count only counts provider custom configs in the sub's group.
        s.subscriptions.pop();
        let custom = |id: &str, group: &str, origin: &str| -> Profile {
            serde_json::from_value(json!({
                "protocol": "custom",
                "meta": { "id": id, "remarks": id, "groupId": group, "subId": "s1" },
                "raw": "{}",
                "origin": origin,
            }))
            .unwrap()
        };
        s.profiles.push(custom("c1", "gs", "provider"));
        s.profiles.push(custom("c2", "g-main", "provider"));
        s.profiles.push(custom("c3", "gs", "user"));
        assert_eq!(provider_configs_count(&s, "s1"), 1);
        assert_eq!(provider_configs_count(&s, "missing"), 0);
    }

    #[test]
    fn validate_mutation_rejects_duplicate_profile_ids() {
        let mut s = base();
        s.profiles = vec![with_id("trojan://pw@a.com:443#A", "p1", "g-main")];

        let dup_existing = MutationIntent::AddProfiles {
            profiles: vec![with_id("trojan://pw@b.com:443#B", "p1", "g2")],
        };
        assert!(
            validate_mutation(&s, &dup_existing)
                .unwrap_err()
                .contains("p1")
        );

        let dup_batch = MutationIntent::AddProfiles {
            profiles: vec![
                with_id("trojan://pw@b.com:443#B", "p2", "g-main"),
                with_id("trojan://pw@c.com:443#C", "p2", "g2"),
            ],
        };
        assert!(
            validate_mutation(&s, &dup_batch)
                .unwrap_err()
                .contains("p2")
        );

        let mut replacement = default_app_state();
        replacement.profiles = vec![
            with_id("trojan://pw@a.com:443#A", "p3", "g-main"),
            with_id("trojan://pw@b.com:443#B", "p3", "g-main"),
        ];
        let dup_replace = MutationIntent::ReplaceState {
            state: Box::new(replacement),
        };
        assert!(
            validate_mutation(&s, &dup_replace)
                .unwrap_err()
                .contains("p3")
        );

        let unique_add = MutationIntent::AddProfiles {
            profiles: vec![with_id("trojan://pw@b.com:443#B", "p2", "g2")],
        };
        assert!(validate_mutation(&s, &unique_add).is_ok());

        let dup_clone = MutationIntent::CloneProfile {
            id: "p1".into(),
            new_id: "p1".into(),
            remarks: "Copy".into(),
        };
        assert!(
            validate_mutation(&s, &dup_clone)
                .unwrap_err()
                .contains("p1")
        );

        let unique_clone = MutationIntent::CloneProfile {
            id: "p1".into(),
            new_id: "p1-copy".into(),
            remarks: "Copy".into(),
        };
        assert!(validate_mutation(&s, &unique_clone).is_ok());

        let mut backup = default_app_state();
        backup.profiles = vec![
            with_id("trojan://pw@c.com:443#C", "b-dup", "g-main"),
            with_id("trojan://pw@b.com:443#B", "b-dup", "g2"),
        ];
        let dup_backup = MutationIntent::ImportBackup {
            incoming: Box::new(backup),
            mode: ImportMode::Merge,
        };
        assert!(
            validate_mutation(&s, &dup_backup)
                .unwrap_err()
                .contains("b-dup")
        );
    }

    #[test]
    fn merge_backup_remaps_group_targets_to_the_kept_group() {
        use crate::proxy_group::{
            ActiveTarget, ProfileIdentity, ProxyGroup, ProxyGroupMember, ProxyGroupMembership,
            ProxyGroupMode, ProxyGroupOrigin, RouteTarget,
        };
        let member = |key: &str, pid: &str| ProxyGroupMember {
            key: key.into(),
            profile_id: Some(pid.into()),
            identity: ProfileIdentity {
                protocol: crate::profile::Protocol::Trojan,
                address: "a.com".into(),
                port: Some(443),
                remarks: "A".into(),
            },
            source_tag: None,
            withdrawn: false,
            source_sub_id: None,
            preserved: false,
        };
        let group = |id: &str| ProxyGroup {
            id: id.into(),
            name: "Group".into(),
            engine: crate::enums::CoreEngine::Xray,
            origin: ProxyGroupOrigin::User,
            mode: ProxyGroupMode::Manual,
            membership: ProxyGroupMembership::Explicit,
            members: vec![member("k1", "p1")],
            selected_member_key: Some("k1".into()),
            probe_url: None,
            probe_interval_secs: None,
        };
        let mut s = base();
        s.profiles = vec![with_id("trojan://pw@a.com:443#A", "p1", "g-main")];
        s.proxy_groups = vec![group("pg-cur")];
        s.active_target = Some(ActiveTarget::proxy_group("pg-cur"));

        let mut incoming = default_app_state();
        incoming.proxy_groups = vec![group("pg-old")];
        let mut rule = rule("win");
        rule.set_route_target(RouteTarget::proxy_group("pg-old"));
        incoming.rule_blocks = vec![RuleBlock {
            id: "b-new".into(),
            name: "New".into(),
            rules: vec![rule],
            source_sub_id: None,
        }];

        let next = run_mutation_in_memory(
            &s,
            &MutationIntent::ImportBackup {
                incoming: Box::new(incoming),
                mode: ImportMode::Merge,
            },
            false,
        )
        .unwrap();
        assert_eq!(next.proxy_groups.len(), 1);
        assert_eq!(next.proxy_groups[0].id, "pg-cur");
        assert_eq!(
            next.proxy_groups[0].selected_member_key.as_deref(),
            Some("k1")
        );
        let rules = &next
            .rule_blocks
            .iter()
            .find(|b| b.id == "b-new")
            .unwrap()
            .rules;
        assert_eq!(rules[0].outbound_tag, "group:pg-cur");
        assert_eq!(rules[0].route_target(), RouteTarget::proxy_group("pg-cur"));
    }

    #[test]
    fn merge_backup_remaps_member_source_ownership_to_the_kept_subscription() {
        use crate::proxy_group::{
            ProfileIdentity, ProxyGroup, ProxyGroupMember, ProxyGroupMembership, ProxyGroupMode,
            ProxyGroupOrigin,
        };
        let mut s = base();
        s.subscriptions.push(Subscription {
            id: "s-new".into(),
            remarks: "Sub".into(),
            url: "https://sub.example/1".into(),
            enabled: true,
            ..Default::default()
        });
        let mut incoming = default_app_state();
        incoming.subscriptions.push(Subscription {
            id: "s-old".into(),
            remarks: "Sub".into(),
            url: "https://sub.example/1".into(),
            enabled: true,
            ..Default::default()
        });
        incoming.proxy_groups.push(ProxyGroup {
            id: "pg-backup".into(),
            name: "Backup".into(),
            engine: crate::enums::CoreEngine::Xray,
            origin: ProxyGroupOrigin::User,
            mode: ProxyGroupMode::Manual,
            membership: ProxyGroupMembership::Dynamic {
                folder_ids: vec![],
                sub_ids: vec!["s-old".into()],
                filter: None,
            },
            members: vec![ProxyGroupMember {
                key: "k1".into(),
                profile_id: None,
                identity: ProfileIdentity {
                    protocol: crate::profile::Protocol::Trojan,
                    address: "a.com".into(),
                    port: Some(443),
                    remarks: "A".into(),
                },
                source_tag: None,
                source_sub_id: Some("s-old".into()),
                withdrawn: false,
                preserved: false,
            }],
            selected_member_key: Some("k1".into()),
            probe_url: None,
            probe_interval_secs: None,
        });
        let mut next = run_mutation_in_memory(
            &s,
            &MutationIntent::ImportBackup {
                incoming: Box::new(incoming),
                mode: ImportMode::Merge,
            },
            false,
        )
        .unwrap();
        let group = next
            .proxy_groups
            .iter()
            .find(|g| g.id == "pg-backup")
            .unwrap();
        assert_eq!(group.membership.unique_sub_ids(), ["s-new"]);
        let kept = group
            .member_by_key("k1")
            .expect("unresolved member survives");
        assert_eq!(kept.source_sub_id.as_deref(), Some("s-new"));
        assert_eq!(kept.profile_id, None);
        assert_eq!(group.selected_member_key.as_deref(), Some("k1"));

        // First fetch of the merged subscription rebinds the selection.
        let mut fetched = crate::share::parse_share_link("trojan://pw@a.com:443#A", None).unwrap();
        fetched.meta_mut().id = "a-new".into();
        fetched.meta_mut().group_id = "g-main".into();
        fetched.meta_mut().sub_id = Some("s-new".into());
        next.profiles.push(fetched);
        crate::state::apply_write_fixups(&mut next);
        let group = next
            .proxy_groups
            .iter()
            .find(|g| g.id == "pg-backup")
            .unwrap();
        assert_eq!(group.selected_member_key.as_deref(), Some("k1"));
        assert_eq!(
            group.selected_member().unwrap().profile_id.as_deref(),
            Some("a-new")
        );
    }

    #[test]
    fn merge_backup_keeps_a_selected_member_on_its_own_subscription() {
        use crate::proxy_group::{
            ProfileIdentity, ProxyGroup, ProxyGroupMember, ProxyGroupMembership, ProxyGroupMode,
            ProxyGroupOrigin,
        };
        let mut s = base();
        for id in ["sA", "sB"] {
            s.subscriptions.push(Subscription {
                id: id.into(),
                remarks: id.into(),
                url: format!("https://{id}.example/sub"),
                enabled: true,
                ..Default::default()
            });
        }
        let a = crate::share::parse_share_link("trojan://pw-a@a.com:443#A", None).unwrap();
        let identity = ProfileIdentity::from_profile(&a);
        // Only sB's same-identity profile exists in the destination.
        let mut b = a.clone();
        b.meta_mut().id = "b-live".into();
        b.meta_mut().sub_id = Some("sB".into());
        b.meta_mut().group_id = "g-main".into();
        s.profiles.push(b);

        let mut incoming = default_app_state();
        for id in ["sA", "sB"] {
            incoming.subscriptions.push(Subscription {
                id: id.into(),
                remarks: id.into(),
                url: format!("https://{id}.example/sub"),
                enabled: true,
                ..Default::default()
            });
        }
        let mut backup_profile = a;
        backup_profile.meta_mut().id = "a-backup".into();
        backup_profile.meta_mut().sub_id = Some("sA".into());
        backup_profile.meta_mut().group_id = "g-main".into();
        incoming.profiles.push(backup_profile);
        incoming.proxy_groups.push(ProxyGroup {
            id: "pg-backup".into(),
            name: "Backup".into(),
            engine: crate::enums::CoreEngine::Xray,
            origin: ProxyGroupOrigin::User,
            mode: ProxyGroupMode::Manual,
            membership: ProxyGroupMembership::Dynamic {
                folder_ids: vec![],
                sub_ids: vec!["sA".into(), "sB".into()],
                filter: None,
            },
            members: vec![ProxyGroupMember {
                key: "k1".into(),
                profile_id: Some("a-backup".into()),
                identity,
                source_tag: None,
                source_sub_id: Some("sA".into()),
                withdrawn: false,
                preserved: false,
            }],
            selected_member_key: Some("k1".into()),
            probe_url: None,
            probe_interval_secs: None,
        });

        let mut next = run_mutation_in_memory(
            &s,
            &MutationIntent::ImportBackup {
                incoming: Box::new(incoming),
                mode: ImportMode::Merge,
            },
            false,
        )
        .unwrap();
        let group = next
            .proxy_groups
            .iter()
            .find(|g| g.id == "pg-backup")
            .unwrap();
        let kept = group.member_by_key("k1").expect("selected member survives");
        assert_eq!(
            kept.profile_id, None,
            "a foreign owner never receives the selected key"
        );
        assert_eq!(kept.source_sub_id.as_deref(), Some("sA"));
        assert_eq!(group.selected_member_key.as_deref(), Some("k1"));
        assert_ne!(
            group.selected_member().unwrap().profile_id.as_deref(),
            Some("b-live")
        );

        // The owning subscription fetches later: it reclaims the selection.
        let mut fetched =
            crate::share::parse_share_link("trojan://pw-a@a.com:443#A", None).unwrap();
        fetched.meta_mut().id = "a-new".into();
        fetched.meta_mut().group_id = "g-main".into();
        fetched.meta_mut().sub_id = Some("sA".into());
        next.profiles.push(fetched);
        crate::state::apply_write_fixups(&mut next);
        let group = next
            .proxy_groups
            .iter()
            .find(|g| g.id == "pg-backup")
            .unwrap();
        assert_eq!(group.selected_member_key.as_deref(), Some("k1"));
        assert_eq!(
            group.selected_member().unwrap().profile_id.as_deref(),
            Some("a-new")
        );
    }

    #[test]
    fn merge_backup_keeps_a_detached_selected_profile_binding() {
        use crate::proxy_group::{
            ProfileIdentity, ProxyGroup, ProxyGroupMember, ProxyGroupMembership, ProxyGroupMode,
            ProxyGroupOrigin,
        };
        let mut s = base();
        s.subscriptions.push(Subscription {
            id: "sA".into(),
            remarks: "A".into(),
            url: "https://sA.example/sub".into(),
            enabled: true,
            ..Default::default()
        });
        // The user moved the selected profile out of its subscription: the
        // profile is detached (sub_id None) but still present here.
        let mut detached =
            crate::share::parse_share_link("trojan://pw-a@a.com:443#A", None).unwrap();
        detached.meta_mut().id = "detached".into();
        detached.meta_mut().group_id = "g-main".into();
        detached.meta_mut().sub_id = None;
        s.profiles.push(detached.clone());

        let mut incoming = default_app_state();
        incoming.subscriptions.push(Subscription {
            id: "sA".into(),
            remarks: "A".into(),
            url: "https://sA.example/sub".into(),
            enabled: true,
            ..Default::default()
        });
        let mut backup_profile = detached.clone();
        backup_profile.meta_mut().sub_id = Some("sA".into());
        incoming.profiles.push(backup_profile);
        incoming.proxy_groups.push(ProxyGroup {
            id: "pg-backup-detached".into(),
            name: "Detached".into(),
            engine: crate::enums::CoreEngine::Xray,
            origin: ProxyGroupOrigin::User,
            mode: ProxyGroupMode::Manual,
            membership: ProxyGroupMembership::Explicit,
            members: vec![ProxyGroupMember {
                key: "k1".into(),
                profile_id: Some("detached".into()),
                identity: ProfileIdentity::from_profile(&detached),
                source_tag: None,
                source_sub_id: Some("sA".into()),
                withdrawn: false,
                preserved: false,
            }],
            selected_member_key: Some("k1".into()),
            probe_url: None,
            probe_interval_secs: None,
        });

        let next = run_mutation_in_memory(
            &s,
            &MutationIntent::ImportBackup {
                incoming: Box::new(incoming),
                mode: ImportMode::Merge,
            },
            false,
        )
        .unwrap();
        let group = next
            .proxy_groups
            .iter()
            .find(|g| g.id == "pg-backup-detached")
            .unwrap();
        let kept = group.member_by_key("k1").expect("selected member kept");
        assert_eq!(
            kept.profile_id.as_deref(),
            Some("detached"),
            "a detached profile keeps the selected binding"
        );
        assert_eq!(kept.source_sub_id, None, "the stale owner is normalized");
        assert_eq!(group.selected_member_key.as_deref(), Some("k1"));
    }

    #[test]
    fn merge_backup_keeps_a_dynamic_anchor_owner_for_a_detached_profile() {
        use crate::proxy_group::{
            ProfileIdentity, ProxyGroup, ProxyGroupMember, ProxyGroupMembership, ProxyGroupMode,
            ProxyGroupOrigin,
        };
        let mut s = base();
        s.subscriptions.push(Subscription {
            id: "sA".into(),
            remarks: "A".into(),
            url: "https://sA.example/sub".into(),
            enabled: true,
            group_id: Some("g-main".into()),
            ..Default::default()
        });
        let mut detached =
            crate::share::parse_share_link("trojan://pw-a@a.com:443#A", None).unwrap();
        detached.meta_mut().id = "detached".into();
        // Moved outside the dynamic group's folder.
        detached.meta_mut().group_id = "g-other".into();
        detached.meta_mut().sub_id = None;
        s.groups.push(Group {
            id: "g-other".into(),
            name: "Other".into(),
            sub_id: None,
        });
        s.profiles.push(detached.clone());

        let mut incoming = default_app_state();
        incoming.subscriptions.push(Subscription {
            id: "sA".into(),
            remarks: "A".into(),
            url: "https://sA.example/sub".into(),
            enabled: true,
            group_id: Some("g-main".into()),
            ..Default::default()
        });
        let mut backup_profile = detached.clone();
        backup_profile.meta_mut().sub_id = Some("sA".into());
        incoming.profiles.push(backup_profile);
        incoming.proxy_groups.push(ProxyGroup {
            id: "pg-backup-dynamic".into(),
            name: "Dynamic".into(),
            engine: crate::enums::CoreEngine::Xray,
            origin: ProxyGroupOrigin::User,
            mode: ProxyGroupMode::Manual,
            membership: ProxyGroupMembership::Dynamic {
                folder_ids: vec!["g-main".into()],
                sub_ids: vec![],
                filter: None,
            },
            members: vec![ProxyGroupMember {
                key: "k1".into(),
                profile_id: Some("detached".into()),
                identity: ProfileIdentity::from_profile(&detached),
                source_tag: None,
                source_sub_id: Some("sA".into()),
                withdrawn: false,
                preserved: false,
            }],
            selected_member_key: Some("k1".into()),
            probe_url: None,
            probe_interval_secs: None,
        });

        let mut next = run_mutation_in_memory(
            &s,
            &MutationIntent::ImportBackup {
                incoming: Box::new(incoming),
                mode: ImportMode::Merge,
            },
            false,
        )
        .unwrap();
        let group = next
            .proxy_groups
            .iter()
            .find(|g| g.id == "pg-backup-dynamic")
            .unwrap();
        let kept = group.member_by_key("k1").expect("selected member kept");
        assert_eq!(kept.profile_id.as_deref(), Some("detached"));
        assert_eq!(
            kept.source_sub_id.as_deref(),
            Some("sA"),
            "a dynamic anchor keeps its owner for restoration"
        );
        assert_eq!(group.selected_member_key.as_deref(), Some("k1"));
        crate::state::apply_write_fixups(&mut next);
        let group = next
            .proxy_groups
            .iter()
            .find(|g| g.id == "pg-backup-dynamic")
            .unwrap();
        assert!(group.member_by_key("k1").is_some());
    }

    #[test]
    fn merge_backup_rejects_an_unowned_identity_twin() {
        use crate::proxy_group::{
            ProfileIdentity, ProxyGroup, ProxyGroupMember, ProxyGroupMembership, ProxyGroupMode,
            ProxyGroupOrigin,
        };
        let mut s = base();
        s.subscriptions.push(Subscription {
            id: "sA".into(),
            remarks: "A".into(),
            url: "https://sA.example/sub".into(),
            enabled: true,
            ..Default::default()
        });
        // An unowned look-alike, not the profile the backup selected.
        let mut twin = crate::share::parse_share_link("trojan://pw-a@a.com:443#A", None).unwrap();
        twin.meta_mut().id = "u-live".into();
        twin.meta_mut().group_id = "g-main".into();
        twin.meta_mut().sub_id = None;
        s.profiles.push(twin.clone());

        let mut incoming = default_app_state();
        incoming.subscriptions.push(Subscription {
            id: "sA".into(),
            remarks: "A".into(),
            url: "https://sA.example/sub".into(),
            enabled: true,
            ..Default::default()
        });
        let mut backup_profile = twin.clone();
        backup_profile.meta_mut().id = "a-backup".into();
        backup_profile.meta_mut().sub_id = Some("sA".into());
        incoming.profiles.push(backup_profile);
        incoming.proxy_groups.push(ProxyGroup {
            id: "pg-backup-twin".into(),
            name: "Twin".into(),
            engine: crate::enums::CoreEngine::Xray,
            origin: ProxyGroupOrigin::User,
            mode: ProxyGroupMode::Manual,
            membership: ProxyGroupMembership::Explicit,
            members: vec![ProxyGroupMember {
                key: "k1".into(),
                profile_id: Some("a-backup".into()),
                identity: ProfileIdentity::from_profile(&twin),
                source_tag: None,
                source_sub_id: Some("sA".into()),
                withdrawn: false,
                preserved: false,
            }],
            selected_member_key: Some("k1".into()),
            probe_url: None,
            probe_interval_secs: None,
        });

        let mut next = run_mutation_in_memory(
            &s,
            &MutationIntent::ImportBackup {
                incoming: Box::new(incoming),
                mode: ImportMode::Merge,
            },
            false,
        )
        .unwrap();
        let group = next
            .proxy_groups
            .iter()
            .find(|g| g.id == "pg-backup-twin")
            .unwrap();
        let kept = group.member_by_key("k1").expect("selected member kept");
        assert_eq!(
            kept.profile_id, None,
            "an unowned identity-only twin is not the selection"
        );
        assert_eq!(kept.source_sub_id.as_deref(), Some("sA"));
        assert_eq!(group.selected_member_key.as_deref(), Some("k1"));

        // The real owner can still supply the profile later.
        let mut fetched =
            crate::share::parse_share_link("trojan://pw-a@a.com:443#A", None).unwrap();
        fetched.meta_mut().id = "a-new".into();
        fetched.meta_mut().group_id = "g-main".into();
        fetched.meta_mut().sub_id = Some("sA".into());
        next.profiles.push(fetched);
        crate::state::apply_write_fixups(&mut next);
        let group = next
            .proxy_groups
            .iter()
            .find(|g| g.id == "pg-backup-twin")
            .unwrap();
        assert_eq!(
            group.selected_member().unwrap().profile_id.as_deref(),
            Some("a-new")
        );
    }

    #[test]
    fn rename_after_backup_restore_preserves_unresolved_subscription_member() {
        use crate::proxy_group::{
            ProfileIdentity, ProxyGroup, ProxyGroupMember, ProxyGroupMembership, ProxyGroupMode,
            ProxyGroupOrigin,
        };
        let identity = ProfileIdentity {
            protocol: crate::profile::Protocol::Trojan,
            address: "a.com".into(),
            port: Some(443),
            remarks: "A".into(),
        };
        let restored_group = |name: &str| ProxyGroup {
            id: "pg1".into(),
            name: name.into(),
            engine: crate::enums::CoreEngine::Xray,
            origin: ProxyGroupOrigin::Subscription {
                sub_id: "s1".into(),
                source_tag: Some("sel".into()),
            },
            mode: ProxyGroupMode::Manual,
            membership: ProxyGroupMembership::Explicit,
            members: vec![ProxyGroupMember {
                key: "k1".into(),
                // The backup's profile id: this install has no such profile
                // (the subscription was never fetched here).
                profile_id: Some("gone".into()),
                identity: identity.clone(),
                source_tag: Some("a".into()),
                withdrawn: false,
                source_sub_id: None,
                preserved: false,
            }],
            selected_member_key: Some("k1".into()),
            probe_url: None,
            probe_interval_secs: None,
        };
        let sub = || Subscription {
            id: "s1".into(),
            remarks: "S".into(),
            url: "https://x.example/sub".into(),
            enabled: true,
            group_id: None,
            auto_update: false,
            interval: 60,
            allow_insecure: false,
            user_agent: String::new(),
            filter: String::new(),
            update_mode: Default::default(),
            last_updated: String::new(),
            count: 0,
            last_error: None,
            prev_profile: None,
            next_profile: None,
            ..Default::default()
        };
        for mode in [ImportMode::Replace, ImportMode::Merge] {
            let mut s = base();
            s.subscriptions = vec![sub()];
            let mut incoming = default_app_state();
            incoming.subscriptions = vec![sub()];
            incoming.proxy_groups = vec![restored_group("Original")];
            let restored = run_mutation_in_memory(
                &s,
                &MutationIntent::ImportBackup {
                    incoming: Box::new(incoming),
                    mode,
                },
                false,
            )
            .unwrap();
            let stored = restored
                .proxy_groups
                .iter()
                .find(|g| g.id == "pg1")
                .expect("restored group survives both modes")
                .clone();

            // A rename that carries the stale member over unchanged must not
            // fail on the missing profile: it stays as an unresolved entry.
            let mut renamed = stored.clone();
            renamed.name = "Renamed".into();
            let next = run_mutation_in_memory(
                &restored,
                &MutationIntent::UpsertProxyGroup {
                    group: Box::new(renamed),
                },
                false,
            )
            .unwrap();
            let member = &next.proxy_groups[0].members[0];
            assert_eq!(member.profile_id, None, "{mode:?}");
            assert_eq!(member.identity, identity, "{mode:?}");
            assert_eq!(
                next.proxy_groups[0].selected_member_key.as_deref(),
                Some("k1"),
                "{mode:?}"
            );

            // A NEW member key pointing at a missing profile is still an
            // error. (Repointing the carried-over unresolved member at
            // another missing id is indistinguishable from carrying it over
            // after read-fixup nulled the stored id, and simply stays
            // unresolved — visible, identity snapshot kept.)
            let mut bogus = next.proxy_groups[0].clone();
            bogus.members.push(crate::proxy_group::ProxyGroupMember {
                key: "k-bogus".into(),
                profile_id: Some("still-gone".into()),
                identity: identity.clone(),
                source_tag: None,
                withdrawn: false,
                source_sub_id: None,
                preserved: false,
            });
            assert!(
                run_mutation_in_memory(
                    &next,
                    &MutationIntent::UpsertProxyGroup {
                        group: Box::new(bogus),
                    },
                    false,
                )
                .is_err(),
                "{mode:?}"
            );
            let with_profile = run_mutation_in_memory(
                &next,
                &MutationIntent::UpsertProfile {
                    profile: Box::new(with_id("trojan://pw@a.com:443#A", "p-new", "g-main")),
                },
                false,
            )
            .unwrap();
            let mut assigned = with_profile.proxy_groups[0].clone();
            assigned.members[0].profile_id = Some("p-new".into());
            let assigned = run_mutation_in_memory(
                &with_profile,
                &MutationIntent::UpsertProxyGroup {
                    group: Box::new(assigned),
                },
                false,
            )
            .unwrap();
            assert_eq!(
                assigned.proxy_groups[0].members[0].profile_id.as_deref(),
                Some("p-new"),
                "{mode:?}"
            );
        }
    }

    fn pg_value(id: &str, members: usize) -> ProxyGroup {
        serde_json::from_value(serde_json::json!({
            "id": id, "name": id, "engine": "xray",
            "origin": { "kind": "user" }, "mode": "manual",
            "membership": { "kind": "explicit" },
            "members": (0..members).map(|i| serde_json::json!({
                "key": format!("k{i}"),
                "identity": { "protocol": "trojan", "address": "a.com", "port": 443, "remarks": "A" }
            })).collect::<Vec<_>>(),
        }))
        .unwrap()
    }

    #[test]
    fn clone_proxy_group_enforces_limits_before_mutation() {
        // At the group-count limit, cloning is rejected rather than applied
        // and silently truncated by a fixup.
        let mut s = base();
        s.proxy_groups = (0..crate::proxy_group::MAX_PROXY_GROUPS)
            .map(|i| pg_value(&format!("pg{i}"), 0))
            .collect();
        let err = run_mutation_in_memory(
            &s,
            &MutationIntent::CloneProxyGroup {
                id: "pg0".into(),
                new_id: "pg-new".into(),
                name: "New".into(),
            },
            false,
        )
        .unwrap_err();
        assert!(err.contains("count limit"), "{err}");

        // Over-long clone names are rejected too.
        let mut s = base();
        s.proxy_groups = vec![pg_value("pg1", 0)];
        let err = run_mutation_in_memory(
            &s,
            &MutationIntent::CloneProxyGroup {
                id: "pg1".into(),
                new_id: "pg2".into(),
                name: "x".repeat(crate::proxy_group::MAX_PROXY_GROUP_NAME_LEN + 1),
            },
            false,
        )
        .unwrap_err();
        assert!(err.contains("name exceeds"), "{err}");

        // A source already over the member limit cannot be cloned.
        let mut s = base();
        s.proxy_groups = vec![pg_value(
            "pg1",
            crate::proxy_group::MAX_PROXY_GROUP_MEMBERS + 1,
        )];
        let err = run_mutation_in_memory(
            &s,
            &MutationIntent::CloneProxyGroup {
                id: "pg1".into(),
                new_id: "pg2".into(),
                name: "Two".into(),
            },
            false,
        )
        .unwrap_err();
        assert!(err.contains("members, over the limit"), "{err}");
        assert_eq!(s.proxy_groups.len(), 1, "nothing was applied");
    }

    #[test]
    fn backup_and_replace_reject_over_limit_group_lists() {
        let too_many: Vec<ProxyGroup> = (0..crate::proxy_group::MAX_PROXY_GROUPS + 1)
            .map(|i| pg_value(&format!("pg{i}"), 0))
            .collect();
        let mut incoming = default_app_state();
        incoming.proxy_groups = too_many.clone();
        for mode in [ImportMode::Replace, ImportMode::Merge] {
            let err = validate_mutation(
                &base(),
                &MutationIntent::ImportBackup {
                    incoming: Box::new(incoming.clone()),
                    mode,
                },
            )
            .unwrap_err();
            assert!(err.contains("exceeds the limit"), "{mode:?}: {err}");
        }
        // One group over the member limit is rejected on replace too.
        let mut incoming = default_app_state();
        incoming.proxy_groups = vec![pg_value(
            "pg1",
            crate::proxy_group::MAX_PROXY_GROUP_MEMBERS + 1,
        )];
        let err = validate_mutation(
            &base(),
            &MutationIntent::ImportBackup {
                incoming: Box::new(incoming),
                mode: ImportMode::Replace,
            },
        )
        .unwrap_err();
        assert!(err.contains("members, over the limit"), "{err}");

        // Merge whose unmatched groups would push the total over the limit.
        let mut s = base();
        s.proxy_groups = (0..crate::proxy_group::MAX_PROXY_GROUPS)
            .map(|i| pg_value(&format!("pg{i}"), 0))
            .collect();
        // pg_value names groups by id, so a fresh id is unmatched.
        let mut incoming = default_app_state();
        incoming.proxy_groups = vec![pg_value("pg-brand-new", 0)];
        let err = validate_mutation(
            &s,
            &MutationIntent::ImportBackup {
                incoming: Box::new(incoming),
                mode: ImportMode::Merge,
            },
        )
        .unwrap_err();
        assert!(err.contains("exceeds the limit"), "{err}");

        // ReplaceState applies the same limits.
        let mut replacement = default_app_state();
        replacement.proxy_groups = too_many;
        let err = validate_mutation(
            &base(),
            &MutationIntent::ReplaceState {
                state: Box::new(replacement),
            },
        )
        .unwrap_err();
        assert!(err.contains("exceeds the limit"), "{err}");
    }

    #[test]
    fn merge_backup_deduplicates_remapped_proxy_group_sources() {
        use crate::proxy_group::{
            ProxyGroup, ProxyGroupMembership, ProxyGroupMode, ProxyGroupOrigin,
        };
        let group = |id: &str, membership: ProxyGroupMembership| ProxyGroup {
            id: id.into(),
            name: id.into(),
            engine: crate::enums::CoreEngine::Xray,
            origin: ProxyGroupOrigin::User,
            mode: ProxyGroupMode::Manual,
            membership,
            members: vec![],
            selected_member_key: None,
            probe_url: None,
            probe_interval_secs: None,
        };
        let sub = |id: &str| Subscription {
            id: id.into(),
            remarks: "Sub".into(),
            url: "https://sub.example/1".into(),
            enabled: true,
            ..Default::default()
        };
        let mut s = base();
        s.subscriptions.push(sub("s-kept"));
        let mut incoming = default_app_state();
        // Two incoming folders share the kept folder's name, and two incoming
        // subscriptions share the kept subscription's URL: both remap onto one.
        incoming.groups = vec![
            Group {
                id: "g-a".into(),
                name: "Main".into(),
                sub_id: None,
            },
            Group {
                id: "g-b".into(),
                name: "Main".into(),
                sub_id: None,
            },
        ];
        incoming.subscriptions = vec![sub("s-a"), sub("s-b")];
        incoming.proxy_groups = vec![
            group(
                "pg-folder",
                ProxyGroupMembership::Folder {
                    folder_ids: vec!["g-a".into(), "g-b".into()],
                    filter: None,
                },
            ),
            group(
                "pg-sub",
                ProxyGroupMembership::Subscription {
                    sub_ids: vec!["s-a".into(), "s-b".into()],
                    filter: None,
                },
            ),
            group(
                "pg-dyn",
                ProxyGroupMembership::Dynamic {
                    folder_ids: vec!["g-a".into(), "g-b".into()],
                    sub_ids: vec!["s-a".into(), "s-b".into()],
                    filter: None,
                },
            ),
        ];
        let next = run_mutation_in_memory(
            &s,
            &MutationIntent::ImportBackup {
                incoming: Box::new(incoming),
                mode: ImportMode::Merge,
            },
            false,
        )
        .unwrap();
        let find = |id: &str| next.proxy_groups.iter().find(|g| g.id == id).unwrap();
        let kept = vec!["g-main".to_string()];
        let kept_sub = vec!["s-kept".to_string()];
        assert_eq!(find("pg-folder").membership.folder_ids().to_vec(), kept);
        assert_eq!(find("pg-sub").membership.sub_ids().to_vec(), kept_sub);
        assert_eq!(find("pg-dyn").membership.folder_ids().to_vec(), kept);
        assert_eq!(find("pg-dyn").membership.sub_ids().to_vec(), kept_sub);
    }

    #[test]
    fn merge_backup_keeps_the_selected_snapshot_when_members_share_a_profile() {
        use crate::proxy_group::{
            ProfileIdentity, ProxyGroup, ProxyGroupMember, ProxyGroupMembership, ProxyGroupMode,
            ProxyGroupOrigin,
        };
        let member = |key: &str, pid: &str| ProxyGroupMember {
            key: key.into(),
            profile_id: Some(pid.into()),
            identity: ProfileIdentity {
                protocol: crate::profile::Protocol::Trojan,
                address: "a.com".into(),
                port: Some(443),
                remarks: "A".into(),
            },
            source_tag: None,
            source_sub_id: None,
            withdrawn: false,
            preserved: false,
        };
        let mut s = base();
        s.profiles = vec![with_id("trojan://pw@a.com:443#A", "p-kept", "g-main")];
        let mut incoming = default_app_state();
        // Both incoming profiles merge into the kept one by identity.
        incoming.profiles = vec![
            with_id("trojan://pw@a.com:443#A", "p-a", "g-main"),
            with_id("trojan://pw@a.com:443#A", "p-b", "g-main"),
        ];
        incoming.proxy_groups = vec![ProxyGroup {
            id: "pg-backup".into(),
            name: "Backup".into(),
            engine: crate::enums::CoreEngine::Xray,
            origin: ProxyGroupOrigin::User,
            mode: ProxyGroupMode::Manual,
            membership: ProxyGroupMembership::Explicit,
            members: vec![member("k-a", "p-a"), member("k-b", "p-b")],
            selected_member_key: Some("k-b".into()),
            probe_url: None,
            probe_interval_secs: None,
        }];
        let next = run_mutation_in_memory(
            &s,
            &MutationIntent::ImportBackup {
                incoming: Box::new(incoming),
                mode: ImportMode::Merge,
            },
            false,
        )
        .unwrap();
        let group = next
            .proxy_groups
            .iter()
            .find(|g| g.id == "pg-backup")
            .unwrap();
        assert_eq!(group.members.len(), 1, "one snapshot per kept profile");
        assert_eq!(group.members[0].key, "k-b", "the selected snapshot wins");
        assert_eq!(group.members[0].profile_id.as_deref(), Some("p-kept"));
        assert_eq!(group.selected_member_key.as_deref(), Some("k-b"));
    }

    #[test]
    fn merge_backup_prefers_the_selected_unresolved_snapshot_after_fetch() {
        use crate::proxy_group::{
            ProfileIdentity, ProxyGroup, ProxyGroupMember, ProxyGroupMembership, ProxyGroupMode,
            ProxyGroupOrigin,
        };
        let identity = ProfileIdentity::from_profile(&p("trojan://pw@a.com:443#A"));
        let member = |key: &str| ProxyGroupMember {
            key: key.into(),
            profile_id: None,
            identity: identity.clone(),
            source_tag: None,
            source_sub_id: Some("s-old".into()),
            withdrawn: false,
            preserved: false,
        };
        let sub = |id: &str| Subscription {
            id: id.into(),
            remarks: "Sub".into(),
            url: "https://sub.example/1".into(),
            enabled: true,
            ..Default::default()
        };
        let mut s = base();
        s.subscriptions.push(sub("s-kept"));
        let mut incoming = default_app_state();
        incoming.subscriptions.push(sub("s-old"));
        incoming.proxy_groups.push(ProxyGroup {
            id: "pg-backup".into(),
            name: "Backup".into(),
            engine: crate::enums::CoreEngine::Xray,
            origin: ProxyGroupOrigin::User,
            mode: ProxyGroupMode::Manual,
            membership: ProxyGroupMembership::Subscription {
                sub_ids: vec!["s-old".into()],
                filter: None,
            },
            // Two unresolved snapshots of the same identity, the second one
            // selected: the merge cannot tell them apart by profile id.
            members: vec![member("k-first"), member("k-selected")],
            selected_member_key: Some("k-selected".into()),
            probe_url: None,
            probe_interval_secs: None,
        });
        let mut next = run_mutation_in_memory(
            &s,
            &MutationIntent::ImportBackup {
                incoming: Box::new(incoming),
                mode: ImportMode::Merge,
            },
            false,
        )
        .unwrap();
        let group = next
            .proxy_groups
            .iter()
            .find(|g| g.id == "pg-backup")
            .unwrap();
        assert_eq!(group.members.len(), 2, "both unresolved snapshots survive");
        assert_eq!(group.selected_member_key.as_deref(), Some("k-selected"));

        // First fetch of the merged subscription resolves the shared identity.
        let mut fetched = p("trojan://pw@a.com:443#A");
        fetched.meta_mut().id = "a-new".into();
        fetched.meta_mut().group_id = "g-main".into();
        fetched.meta_mut().sub_id = Some("s-kept".into());
        next.profiles.push(fetched);
        crate::state::apply_write_fixups(&mut next);
        let group = next
            .proxy_groups
            .iter()
            .find(|g| g.id == "pg-backup")
            .unwrap();
        assert_eq!(group.selected_member_key.as_deref(), Some("k-selected"));
        assert_eq!(
            group
                .selected_member()
                .and_then(|m| m.profile_id.as_deref()),
            Some("a-new"),
            "the selected snapshot wins the first fetch, not the first stored"
        );
    }

    #[test]
    fn merge_backup_remaps_legacy_group_targets_without_typed_field() {
        use crate::proxy_group::{ProxyGroupMode, RouteTarget};
        // Current group pg-cur; the backup's pg-old matches it by name+engine.
        // Its references exist only as legacy `group:pg-old` strings.
        let mut s = base();
        s.proxy_groups = vec![pg_value("pg-cur", 0)];
        s.proxy_groups[0].name = "Group".into();

        let mut incoming = default_app_state();
        let mut old = pg_value("pg-old", 0);
        old.name = "Group".into();
        old.mode = ProxyGroupMode::Manual;
        incoming.proxy_groups = vec![old];
        let mut legacy_rule = rule("win");
        legacy_rule.outbound_tag = "group:pg-old".into();
        legacy_rule.target = None;
        incoming.rule_blocks = vec![RuleBlock {
            id: "b-new".into(),
            name: "New".into(),
            rules: vec![legacy_rule],
            source_sub_id: None,
        }];
        let mut work = crate::route::default_route();
        work.id = "work".into();
        work.name = "Work".into();
        work.final_outbound = "group:pg-old".into();
        work.final_target = None;
        incoming.routes = vec![work];

        let next = run_mutation_in_memory(
            &s,
            &MutationIntent::ImportBackup {
                incoming: Box::new(incoming),
                mode: ImportMode::Merge,
            },
            false,
        )
        .unwrap();
        assert_eq!(next.proxy_groups.len(), 1);
        assert_eq!(next.proxy_groups[0].id, "pg-cur");
        let merged = next.rule_blocks.iter().find(|b| b.id == "b-new").unwrap();
        assert_eq!(merged.rules[0].outbound_tag, "group:pg-cur");
        assert_eq!(
            merged.rules[0].route_target(),
            RouteTarget::proxy_group("pg-cur")
        );
        let work = next.routes.iter().find(|r| r.id == "work").unwrap();
        assert_eq!(work.final_outbound, "group:pg-cur");
        assert_eq!(
            work.final_target_value(),
            RouteTarget::proxy_group("pg-cur")
        );
        // No dangling reference to the matched-away id survives the fixups.
        assert!(
            !crate::proxy_group::proxy_group_target_errors(&next)
                .iter()
                .any(|e| e.contains("pg-old")),
            "{:?}",
            crate::proxy_group::proxy_group_target_errors(&next)
        );
    }

    #[test]
    fn merge_backup_avoids_block_main_collision_for_legacy_rules() {
        let mut s = base();
        s.rule_blocks.push(RuleBlock {
            id: "block-main".into(),
            name: "Existing".into(),
            rules: vec![rule("r-existing")],
            source_sub_id: None,
        });
        s.routes[0].blocks.push(RouteBlockRef {
            block_id: "block-main".into(),
            enabled: true,
        });

        let mut incoming = v1_backup();
        incoming["routingRules"] = json!([{
            "id": "r-imported",
            "remarks": "Imported",
            "enabled": true,
            "outboundTag": "block",
            "domain": ["example.org"]
        }]);
        import(&mut s, &incoming, "merge");

        assert_eq!(s.rule_blocks.len(), 2);
        assert_eq!(s.rule_blocks[0].id, "block-main");
        assert_eq!(s.rule_blocks[0].rules[0].id, "r-existing");
        assert_eq!(s.rule_blocks[1].id, "block-main-2");
        assert_eq!(s.rule_blocks[1].rules[0].id, "r-imported");
        let block_ids: Vec<&str> = s.routes[0]
            .blocks
            .iter()
            .map(|b| b.block_id.as_str())
            .collect();
        assert_eq!(block_ids, vec!["block-main", "block-main-2"]);
    }

    #[test]
    fn validate_mutation_allows_discarded_backup_duplicates_and_rejects_new_duplicates() {
        let mut s = base();
        s.profiles = vec![with_id("trojan://pw@a.com:443#A", "p-cur", "g-main")];

        // Replace mode: duplicate entries for an already-existing profile ID are discarded,
        // while a distinct new profile is accepted.
        let mut replace_ok = default_app_state();
        replace_ok.profiles = vec![
            with_id("trojan://pw@b.com:443#B", "p-cur", "g-main"),
            with_id("trojan://pw@c.com:443#C", "p-cur", "g2"),
            with_id("trojan://pw@d.com:443#D", "p-new", "g-main"),
        ];
        assert!(
            validate_mutation(
                &s,
                &MutationIntent::ImportBackup {
                    incoming: Box::new(replace_ok),
                    mode: ImportMode::Replace,
                },
            )
            .is_ok()
        );

        // Replace mode still rejects duplicate IDs among entries that would be added.
        let mut replace_dup_new = default_app_state();
        replace_dup_new.profiles = vec![
            with_id("trojan://pw@b.com:443#B", "p-cur", "g-main"),
            with_id("trojan://pw@c.com:443#C", "p-new", "g-main"),
            with_id("trojan://pw@d.com:443#D", "p-new", "g2"),
        ];
        assert!(
            validate_mutation(
                &s,
                &MutationIntent::ImportBackup {
                    incoming: Box::new(replace_dup_new),
                    mode: ImportMode::Replace,
                },
            )
            .unwrap_err()
            .contains("p-new")
        );

        // Merge mode: duplicate entries matching existing ID or same_profile_identity are
        // discarded, while a distinct new profile is accepted.
        let mut merge_ok = default_app_state();
        merge_ok.profiles = vec![
            with_id("trojan://pw@b.com:443#B", "p-cur", "g-main"),
            with_id("trojan://pw@c.com:443#C", "p-cur", "g2"),
            with_id("trojan://pw@a.com:443#A", "p-same-1", "g-main"),
            with_id("trojan://pw@a.com:443#A", "p-same-2", "g2"),
            with_id("trojan://pw@d.com:443#D", "p-new", "g-main"),
        ];
        assert!(
            validate_mutation(
                &s,
                &MutationIntent::ImportBackup {
                    incoming: Box::new(merge_ok),
                    mode: ImportMode::Merge,
                },
            )
            .is_ok()
        );

        // Merge mode still rejects duplicate IDs among entries that would be added,
        // including when the first entry matches an existing profile by identity and
        // the second entry shares that new ID with a distinct endpoint/name.
        let mut merge_dup_new = default_app_state();
        merge_dup_new.profiles = vec![
            with_id("trojan://pw@a.com:443#A", "p-same", "g-main"),
            with_id("trojan://pw@d.com:443#D", "p-new", "g-main"),
            with_id("trojan://pw@e.com:443#E", "p-new", "g2"),
        ];
        assert!(
            validate_mutation(
                &s,
                &MutationIntent::ImportBackup {
                    incoming: Box::new(merge_dup_new),
                    mode: ImportMode::Merge,
                },
            )
            .unwrap_err()
            .contains("p-new")
        );

        let mut merge_dup_after_identity = default_app_state();
        merge_dup_after_identity.profiles = vec![
            with_id("trojan://pw@a.com:443#A", "dup", "g-main"),
            with_id("trojan://pw@d.com:443#D", "dup", "g2"),
        ];
        assert!(
            validate_mutation(
                &s,
                &MutationIntent::ImportBackup {
                    incoming: Box::new(merge_dup_after_identity),
                    mode: ImportMode::Merge,
                },
            )
            .unwrap_err()
            .contains("dup")
        );

        // Merge mode accepts a repeated incoming ID when every row resolves to the same
        // stored profile: the merge discards them all, so no duplicate is added.
        let mut merge_repeated_identity = default_app_state();
        merge_repeated_identity.profiles = vec![
            with_id("trojan://pw@a.com:443#A", "same-twice", "g-main"),
            with_id("trojan://pw@a.com:443#A", "same-twice", "g2"),
        ];
        assert!(
            validate_mutation(
                &s,
                &MutationIntent::ImportBackup {
                    incoming: Box::new(merge_repeated_identity),
                    mode: ImportMode::Merge,
                },
            )
            .is_ok()
        );
    }

    #[test]
    fn merge_validation_prefers_an_exact_id_over_an_identity_match() {
        // b is the identity match, c carries the incoming id; the merge itself keeps
        // rows by id first, so both copies are discarded by c.
        let mut s = base();
        s.profiles = vec![
            with_id("trojan://pw@b.com:443#B", "y", "g-main"),
            with_id("trojan://pw@c.com:443#C", "dup", "g-main"),
        ];
        let mut incoming = default_app_state();
        incoming.profiles = vec![
            with_id("trojan://pw@b.com:443#B", "dup", "g-main"),
            with_id("trojan://pw@d.com:443#D", "dup", "g2"),
        ];
        assert!(
            validate_mutation(
                &s,
                &MutationIntent::ImportBackup {
                    incoming: Box::new(incoming.clone()),
                    mode: ImportMode::Merge,
                },
            )
            .is_ok(),
            "both rows resolve to the stored `dup` by id, so the merge discards them"
        );

        // The merge really does leave the stored set alone.
        apply_mutation(
            &mut s,
            &MutationIntent::ImportBackup {
                incoming: Box::new(incoming),
                mode: ImportMode::Merge,
            },
        );
        let ids: Vec<&str> = s.profiles.iter().map(|p| p.meta().id.as_str()).collect();
        assert_eq!(ids, ["y", "dup"]);
    }

    #[test]
    fn a_filter_only_sub_edit_keeps_the_provider_configs_the_user_moved() {
        let mut s = base();
        s.groups.push(Group {
            id: "g-a".into(),
            name: "Group A".into(),
            sub_id: Some("s1".into()),
        });
        s.groups.push(Group {
            id: "g-b".into(),
            name: "Group B".into(),
            sub_id: None,
        });
        let mut sub = mksub("s1", Some("g-a"));
        sub.allow_provider_configs = true;
        s.subscriptions = vec![sub.clone()];
        let config = |id: &str, group: &str| -> Profile {
            serde_json::from_value(json!({
                "protocol": "custom",
                "meta": { "id": id, "remarks": id, "groupId": group, "subId": "s1" },
                "raw": "{}",
                "origin": "provider",
            }))
            .unwrap()
        };
        s.profiles = vec![config("x-in-a", "g-a"), config("y-in-b", "g-b")];

        // Move the subscription to the other group and revoke the permission in one save.
        let mut edited = sub.clone();
        edited.group_id = Some("g-b".into());
        edited.allow_provider_configs = false;
        apply_mutation(
            &mut s,
            &MutationIntent::UpsertSub {
                subscription: Box::new(edited.clone()),
                original: Some(Box::new(sub.clone())),
                create_group: None,
            },
        );
        assert_eq!(
            s.profiles
                .iter()
                .map(|p| p.meta().id.as_str())
                .collect::<Vec<_>>(),
            ["y-in-b"]
        );

        // A later, unrelated edit carries the already-withdrawn permission: it must not
        // withdraw again, which would delete the config the user moved to the new group.
        let mut filter_only = edited.clone();
        filter_only.filter = "keep".into();
        apply_mutation(
            &mut s,
            &MutationIntent::UpsertSub {
                subscription: Box::new(filter_only),
                original: Some(Box::new(edited)),
                create_group: None,
            },
        );
        assert_eq!(
            s.profiles
                .iter()
                .map(|p| p.meta().id.as_str())
                .collect::<Vec<_>>(),
            ["y-in-b"]
        );
        assert_eq!(s.profiles[0].meta().group_id, "g-b");
    }

    #[test]
    fn upsert_sub_with_create_group_creates_owned_group_and_reuses_case_insensitively() {
        let mut s = base();
        // Creating a new subscription with create_group creates an owned group.
        apply_mutation(
            &mut s,
            &MutationIntent::UpsertSub {
                subscription: Box::new(mksub("s1", None)),
                original: None,
                create_group: Some(NewGroup {
                    id: "g-prov".into(),
                    name: "  Provider  ".into(),
                }),
            },
        );
        let created = s.groups.iter().find(|g| g.id == "g-prov").unwrap();
        assert_eq!(created.name, "Provider");
        assert_eq!(created.sub_id.as_deref(), Some("s1"));
        assert_eq!(s.subscriptions[0].group_id.as_deref(), Some("g-prov"));

        // Reusing an existing group case-insensitively preserves its existing sub_id.
        apply_mutation(
            &mut s,
            &MutationIntent::UpsertSub {
                subscription: Box::new(mksub("s2", None)),
                original: None,
                create_group: Some(NewGroup {
                    id: "g-unused".into(),
                    name: "provider".into(),
                }),
            },
        );
        assert!(!s.groups.iter().any(|g| g.id == "g-unused"));
        assert_eq!(
            s.groups
                .iter()
                .find(|g| g.id == "g-prov")
                .unwrap()
                .sub_id
                .as_deref(),
            Some("s1")
        );
        assert_eq!(s.subscriptions[1].group_id.as_deref(), Some("g-prov"));

        // Empty/whitespace create_group falls back to g-main.
        apply_mutation(
            &mut s,
            &MutationIntent::UpsertSub {
                subscription: Box::new(mksub("s3", None)),
                original: None,
                create_group: Some(NewGroup {
                    id: "g-empty".into(),
                    name: "   ".into(),
                }),
            },
        );
        assert!(!s.groups.iter().any(|g| g.id == "g-empty"));
        assert_eq!(s.subscriptions[2].group_id.as_deref(), Some(BASE_GROUP_ID));
    }

    #[test]
    fn merge_backup_reuses_equivalent_folded_block_and_allocates_new_id_when_rules_differ() {
        let mut s = base();
        s.profiles = vec![with_id("trojan://pw@a.com:443#A", "p-cur", "g-main")];

        let mut legacy = v1_backup();
        legacy["profiles"] = json!([{
            "protocol": "trojan",
            "meta": { "id": "p-bak", "remarks": "A", "groupId": "g-main" },
            "endpoint": { "address": "a.com", "port": 443 },
            "password": "pw"
        }]);
        legacy["routingRules"] = json!([{
            "id": "r-profile",
            "remarks": "Via A",
            "enabled": true,
            "outboundTag": "p-bak",
            "domain": ["example.org"]
        }]);

        // First merge folds legacy rules into block-main and repoints p-bak -> p-cur.
        import(&mut s, &legacy, "merge");
        assert_eq!(s.rule_blocks.len(), 1);
        assert_eq!(s.rule_blocks[0].id, "block-main");
        assert_eq!(s.rule_blocks[0].rules[0].outbound_tag, "p-cur");
        assert_eq!(
            s.routes[0]
                .blocks
                .iter()
                .map(|b| b.block_id.as_str())
                .collect::<Vec<_>>(),
            vec!["block-main"]
        );

        // Second merge of the same legacy backup reuses block-main without creating
        // block-main-2 or duplicate default-route block refs.
        import(&mut s, &legacy, "merge");
        assert_eq!(s.rule_blocks.len(), 1);
        assert_eq!(s.rule_blocks[0].id, "block-main");
        assert_eq!(
            s.routes[0]
                .blocks
                .iter()
                .map(|b| b.block_id.as_str())
                .collect::<Vec<_>>(),
            vec!["block-main"]
        );

        // Merging a legacy backup with different rules still allocates block-main-2.
        let mut different = v1_backup();
        different["routingRules"] = json!([{
            "id": "r-other",
            "remarks": "Other",
            "enabled": true,
            "outboundTag": "direct",
            "domain": ["other.example"]
        }]);
        import(&mut s, &different, "merge");
        assert_eq!(s.rule_blocks.len(), 2);
        assert_eq!(s.rule_blocks[1].id, "block-main-2");
        assert_eq!(
            s.routes[0]
                .blocks
                .iter()
                .map(|b| b.block_id.as_str())
                .collect::<Vec<_>>(),
            vec!["block-main", "block-main-2"]
        );
    }

    #[test]
    fn upsert_sub_create_group_wins_over_stale_original_group_id() {
        let mut s = base();
        s.groups.push(Group {
            id: "g3".into(),
            name: "Three".into(),
            sub_id: None,
        });
        // Edit opened on g2, then another save moved stored sub to g3.
        let opened = mksub("s1", Some("g2"));
        s.subscriptions = vec![mksub("s1", Some("g3"))];
        s.profiles = vec![owned("trojan://pw@a.com:443#A", "a", "g3", "s1")];

        // User picks "New group..." and types "Two", which resolves back to g2.
        apply_mutation(
            &mut s,
            &MutationIntent::UpsertSub {
                subscription: Box::new(mksub("s1", None)),
                original: Some(Box::new(opened)),
                create_group: Some(NewGroup {
                    id: "g-unused".into(),
                    name: "Two".into(),
                }),
            },
        );

        assert!(!s.groups.iter().any(|g| g.id == "g-unused"));
        assert_eq!(s.subscriptions[0].group_id.as_deref(), Some("g2"));
        assert_eq!(s.profiles[0].meta().group_id, "g2");
    }

    #[test]
    fn merge_backup_does_not_reuse_disabled_equivalent_block_on_default_route() {
        let mut s = base();
        let mut legacy = v1_backup();
        legacy["routingRules"] = json!([{
            "id": "r-legacy",
            "remarks": "Legacy",
            "enabled": true,
            "outboundTag": "direct",
            "domain": ["example.org"]
        }]);

        // First merge creates block-main enabled on default route.
        import(&mut s, &legacy, "merge");
        assert_eq!(s.rule_blocks.len(), 1);
        assert_eq!(s.rule_blocks[0].id, "block-main");

        // User disables block-main on the default route.
        s.routes[0].blocks[0].enabled = false;

        // Re-importing the legacy backup must not reuse the disabled block-main ref;
        // it allocates an enabled block-main-2 instead, and a third import reuses block-main-2.
        import(&mut s, &legacy, "merge");
        assert_eq!(s.rule_blocks.len(), 2);
        assert_eq!(s.rule_blocks[1].id, "block-main-2");
        assert_eq!(
            s.routes[0]
                .blocks
                .iter()
                .map(|b| (b.block_id.as_str(), b.enabled))
                .collect::<Vec<_>>(),
            vec![("block-main", false), ("block-main-2", true)]
        );

        import(&mut s, &legacy, "merge");
        assert_eq!(s.rule_blocks.len(), 2);
        assert_eq!(
            s.routes[0]
                .blocks
                .iter()
                .map(|b| (b.block_id.as_str(), b.enabled))
                .collect::<Vec<_>>(),
            vec![("block-main", false), ("block-main-2", true)]
        );
    }

    #[test]
    fn upsert_sub_atomically_withdraws_provider_configs_when_disabled() {
        let mut s = base();
        owned_group(&mut s, "gs", "Sub", "s1");
        let mut sub = mksub("s1", Some("gs"));
        sub.allow_provider_configs = true;
        s.subscriptions = vec![sub.clone()];
        let custom: Profile = serde_json::from_value(json!({
            "protocol": "custom",
            "meta": { "id": "c1", "remarks": "Prov", "groupId": "gs", "subId": "s1" },
            "raw": "{}",
            "origin": "provider",
        }))
        .unwrap();
        let node = owned("trojan://pw@a.com:443#A", "v1", "gs", "s1");
        s.profiles = vec![custom, node];
        s.active_id = Some("c1".into());

        let mut edited = sub.clone();
        edited.allow_provider_configs = false;
        apply_mutation(
            &mut s,
            &MutationIntent::UpsertSub {
                subscription: Box::new(edited),
                original: Some(Box::new(sub)),
                create_group: None,
            },
        );

        assert!(!s.subscriptions[0].allow_provider_configs);
        assert_eq!(
            s.profiles
                .iter()
                .map(|p| p.meta().id.as_str())
                .collect::<Vec<_>>(),
            vec!["v1"]
        );
        assert_eq!(s.active_id, None);
    }

    #[test]
    fn validate_mutation_rejects_occupied_group_id_unless_reused_by_name() {
        let mut s = base();
        owned_group(&mut s, "g-prov", "Provider", "s1");

        // Creating a new group with an already-occupied ID is rejected.
        let dup_ensure = MutationIntent::EnsureGroup {
            id: "g-prov".into(),
            name: "Brand New".into(),
            sub_id: Some("s2".into()),
        };
        assert!(
            validate_mutation(&s, &dup_ensure)
                .unwrap_err()
                .contains("g-prov")
        );

        let dup_upsert = MutationIntent::UpsertSub {
            subscription: Box::new(mksub("s2", None)),
            original: None,
            create_group: Some(NewGroup {
                id: "g-main".into(),
                name: "Brand New".into(),
            }),
        };
        assert!(
            validate_mutation(&s, &dup_upsert)
                .unwrap_err()
                .contains("g-main")
        );

        // Name-based reuse succeeds even if the caller's candidate ID matches an existing group,
        // and preserves the existing group's sub_id.
        let reuse_ensure = MutationIntent::EnsureGroup {
            id: "g-main".into(),
            name: "  provider  ".into(),
            sub_id: Some("s2".into()),
        };
        assert!(validate_mutation(&s, &reuse_ensure).is_ok());
        apply_mutation(&mut s, &reuse_ensure);
        assert_eq!(
            s.groups
                .iter()
                .find(|g| g.id == "g-prov")
                .unwrap()
                .sub_id
                .as_deref(),
            Some("s1")
        );

        let reuse_upsert = MutationIntent::UpsertSub {
            subscription: Box::new(mksub("s2", None)),
            original: None,
            create_group: Some(NewGroup {
                id: "g-main".into(),
                name: "provider".into(),
            }),
        };
        assert!(validate_mutation(&s, &reuse_upsert).is_ok());
        apply_mutation(&mut s, &reuse_upsert);
        assert_eq!(
            s.groups
                .iter()
                .find(|g| g.id == "g-prov")
                .unwrap()
                .sub_id
                .as_deref(),
            Some("s1")
        );
        assert_eq!(s.subscriptions[0].group_id.as_deref(), Some("g-prov"));
    }

    #[test]
    fn merge_backup_does_not_reuse_block_disabled_on_incoming_default_route() {
        let mut s = base();
        let shared_rule = rule("r-shared");
        s.rule_blocks.push(RuleBlock {
            id: "shared".into(),
            name: "My rules".into(),
            rules: vec![shared_rule.clone()],
            source_sub_id: None,
        });

        let mut incoming = default_app_state();
        incoming.rule_blocks.push(RuleBlock {
            id: "shared".into(),
            name: "My rules".into(),
            rules: vec![shared_rule.clone()],
            source_sub_id: None,
        });
        incoming.routes[0].blocks.push(RouteBlockRef {
            block_id: "shared".into(),
            enabled: false,
        });
        incoming.routing_rules = vec![shared_rule];

        apply_mutation(
            &mut s,
            &MutationIntent::ImportBackup {
                incoming: Box::new(incoming),
                mode: ImportMode::Merge,
            },
        );

        assert_eq!(s.rule_blocks.len(), 2);
        assert_eq!(s.rule_blocks[1].id, "block-main");
        assert_eq!(
            s.routes[0]
                .blocks
                .iter()
                .map(|b| (b.block_id.as_str(), b.enabled))
                .collect::<Vec<_>>(),
            vec![("shared", false), ("block-main", true)]
        );
    }

    #[test]
    fn upsert_sub_withdraws_persisted_group_provider_configs_before_migration() {
        let mut s = base();
        s.groups.push(Group {
            id: "g-a".into(),
            name: "Group A".into(),
            sub_id: Some("s1".into()),
        });
        s.groups.push(Group {
            id: "g-b".into(),
            name: "Group B".into(),
            sub_id: None,
        });
        let mut sub = mksub("s1", Some("g-a"));
        sub.allow_provider_configs = true;
        s.subscriptions = vec![sub.clone()];

        let custom = |id: &str, group: &str| -> Profile {
            serde_json::from_value(json!({
                "protocol": "custom",
                "meta": { "id": id, "remarks": id, "groupId": group, "subId": "s1" },
                "raw": "{}",
                "origin": "provider",
            }))
            .unwrap()
        };
        // X is in persisted group A (owned by S); Y was manually moved to destination group B;
        // V is a regular node in A that should still migrate to B.
        s.profiles = vec![
            custom("x-in-a", "g-a"),
            custom("y-in-b", "g-b"),
            owned("trojan://pw@a.com:443#V", "v-in-a", "g-a", "s1"),
        ];

        let mut edited = sub.clone();
        edited.group_id = Some("g-b".into());
        edited.allow_provider_configs = false;
        apply_mutation(
            &mut s,
            &MutationIntent::UpsertSub {
                subscription: Box::new(edited),
                original: Some(Box::new(sub)),
                create_group: None,
            },
        );

        assert!(!s.subscriptions[0].allow_provider_configs);
        assert_eq!(s.subscriptions[0].group_id.as_deref(), Some("g-b"));
        assert!(!s.profiles.iter().any(|p| p.meta().id == "x-in-a"));
        assert_eq!(
            s.profiles
                .iter()
                .find(|p| p.meta().id == "y-in-b")
                .unwrap()
                .meta()
                .group_id,
            "g-b"
        );
        assert_eq!(
            s.profiles
                .iter()
                .find(|p| p.meta().id == "v-in-a")
                .unwrap()
                .meta()
                .group_id,
            "g-b"
        );
    }
}
