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
    ActiveTarget, MAX_PROXY_GROUP_KEY_LEN, MAX_PROXY_GROUP_NAME_LEN, MAX_PROXY_GROUPS, ProxyGroup,
    ProxyGroupMember, ProxyGroupMembership, ProxyGroupMode, ProxyGroupOrigin,
    ProxyGroupValidationError, RouteTarget, fill_proxy_group_name_from_source,
    member_incompatibility_reason, repair_proxy_group_ownership, resolve_dynamic_members,
    validate_proxy_group_membership_filter, validate_proxy_group_structure,
    validate_remove_proxy_group,
};
use crate::route::{
    DEFAULT_ROUTE_ID, Route, RouteBlockRef, RoutePackage, RuleBlock, fold_legacy_rules,
    repoint_profile_ids, same_block, set_profile_route, unique_block_id, unique_route_id,
    upsert_route,
};
use crate::state::{
    AdvancedSettings, AppState, AssetFile, BASE_GROUP_ID, RoutingRule, Subscription,
};
use crate::sub_apply::{
    deduplicate_profiles_scoped_with_remap, migrate_profiles_to_new_group,
    remove_profiles_by_sub_id,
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

    // ---- subscriptions ----
    /// Add a subscription, or replace the user's settings of the one with the
    /// same `id`. Fetch results and the provider proposals with their answers
    /// stay as stored.
    UpsertSub {
        subscription: Box<Subscription>,
        /// The copy the edit started from. With it, only the settings that differ
        /// from it are applied, so a fetch that changed the others meanwhile stays.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        original: Option<Box<Subscription>>,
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
    /// Remove a route; its profiles fall back to their group's route or the
    /// default. The default route stays.
    RemoveRoute {
        id: String,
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

    // ---- proxy groups ----
    /// Add a new proxy group.
    #[serde(rename_all = "camelCase")]
    AddProxyGroup {
        group: Box<ProxyGroup>,
    },
    /// Update an existing proxy group. Rejects structural edits on subscription-origin groups.
    #[serde(rename_all = "camelCase")]
    UpdateProxyGroup {
        group: Box<ProxyGroup>,
    },
    /// Remove a proxy group. References in routes and rules remain dangling (fail-closed);
    /// active target pointing at it is cleared by middleware.
    #[serde(rename_all = "camelCase")]
    RemoveProxyGroup {
        id: String,
    },
    /// Reorder proxy groups by index.
    #[serde(rename_all = "camelCase")]
    ReorderProxyGroups {
        from: u32,
        to: u32,
    },
    /// Replace member list of a user-origin proxy group.
    #[serde(rename_all = "camelCase")]
    SetProxyGroupMembers {
        id: String,
        members: Vec<ProxyGroupMember>,
    },
    /// Persist the desired selection preference for a Manual proxy group.
    #[serde(rename_all = "camelCase")]
    SelectProxyGroupMember {
        id: String,
        #[serde(default)]
        member_key: Option<String>,
    },
    /// Clone a proxy group into an editable user-owned group.
    #[serde(rename_all = "camelCase")]
    CloneProxyGroup {
        id: String,
        new_id: String,
        name: String,
    },

    // ---- settings / active ----
    /// Replace the whole settings block (the UI builds the next one from the prev).
    SetSettings {
        settings: Box<AdvancedSettings>,
    },
    /// Set (or clear) the active target (profile or proxy group).
    #[serde(rename_all = "camelCase")]
    SetActiveTarget {
        #[serde(default)]
        target: Option<ActiveTarget>,
    },
    /// Set (or clear) the active profile id (legacy alias).
    #[serde(rename_all = "camelCase")]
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

/// Apply one [`MutationIntent`] to `state` in place. Pure: no I/O. Invariants that
/// span the edit (dangling `active_id`, orphaned-group profiles) are left to the
/// write-side middleware chain, which runs after this.
pub fn apply_mutation(
    state: &mut AppState,
    intent: &MutationIntent,
) -> Result<(), ProxyGroupValidationError> {
    match intent {
        MutationIntent::UpsertProfile { profile } => {
            upsert_profile_front(&mut state.profiles, (**profile).clone());
        }
        MutationIntent::RemoveProfiles { ids } => {
            let remove: std::collections::HashSet<&str> = ids.iter().map(String::as_str).collect();
            state
                .profiles
                .retain(|p| !remove.contains(p.meta().id.as_str()));
            for group in &mut state.proxy_groups {
                for member in &mut group.members {
                    if let Some(ref pid) = member.profile_id
                        && remove.contains(pid.as_str())
                    {
                        member.profile_id = None;
                    }
                }
            }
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
            let selected: std::collections::HashSet<&str> =
                ids.iter().map(String::as_str).collect();
            for p in state.profiles.iter_mut() {
                if selected.contains(p.meta().id.as_str()) {
                    p.meta_mut().group_id = group_id.clone();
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
            let active = active_id.as_deref().or_else(|| state.active_profile_id());
            let (kept, _, remap) = deduplicate_profiles_scoped_with_remap(
                &state.profiles,
                active,
                group_id.as_deref(),
            );
            state.profiles = kept;
            repoint_profile_ids(state, &|id| {
                remap.get(id).cloned().or_else(|| Some(id.to_string()))
            });
        }

        MutationIntent::AddGroup { id, name, sub_id } => {
            state.groups.push(crate::state::Group {
                id: id.clone(),
                name: name.clone(),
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
                return Ok(());
            }
            state.groups.retain(|g| g.id != *id);
            state.profiles.retain(|p| p.meta().group_id != *id);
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
                return Ok(());
            }
            move_item_by_index(&mut state.groups, from, (*to as usize).max(pinned));
        }

        MutationIntent::UpsertSub {
            subscription,
            original,
        } => {
            let mut next = (**subscription).clone();
            if let Some(stored) = state.subscriptions.iter().find(|s| s.id == next.id) {
                merge_sub_edit(&mut next, stored, original.as_deref());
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
            remove_provider_routing(state, id);
            if *delete_group && let Some(g) = group.filter(|g| owned_group_is_empty(state, id, g)) {
                state.groups.retain(|x| x.id != g);
            }
            // A group this subscription made is an ordinary one from now on.
            for g in &mut state.groups {
                if g.sub_id.as_deref() == Some(id.as_str()) {
                    g.sub_id = None;
                }
            }
            // Explicitly remove subscription-origin proxy groups belonging to this subscription.
            state.proxy_groups.retain(|pg| match &pg.origin {
                ProxyGroupOrigin::Subscription { sub_id, .. } => sub_id != id,
                ProxyGroupOrigin::User => true,
            });
            // Prune removed profile references from remaining user groups.
            for pg in &mut state.proxy_groups {
                for member in &mut pg.members {
                    if let Some(ref pid) = member.profile_id
                        && !state.profiles.iter().any(|p| p.meta().id == *pid)
                    {
                        member.profile_id = None;
                    }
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
        MutationIntent::UpsertRoute { route } => {
            upsert_route(state, (**route).clone());
        }
        MutationIntent::RemoveRoute { id } => {
            if id != DEFAULT_ROUTE_ID {
                state.routes.retain(|r| r.id != *id);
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
            for incoming in &package.blocks {
                let same = state.rule_blocks.iter().find(|b| {
                    b.source_sub_id.is_none() && same_block(b, &incoming.name, &incoming.rules)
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
            let route = Route {
                id: route_id,
                name: package.name.clone(),
                enabled: true,
                profiles: Vec::new(),
                groups: Vec::new(),
                proxy_groups: Vec::new(),
                blocks: block_refs,
                final_target: package.final_target.clone(),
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

        MutationIntent::AddProxyGroup { group } => {
            if state.proxy_groups.iter().any(|g| g.id == group.id) {
                return Ok(());
            }
            let limit = state.settings.group_member_limit();
            let mut g = (**group).clone();
            fill_proxy_group_name_from_source(&mut g, &state.groups, &state.subscriptions);
            validate_proxy_group_membership_filter(&g)?;
            if g.membership != ProxyGroupMembership::Explicit {
                g.members = resolve_dynamic_members(&state.profiles, &g, limit);
            }
            validate_proxy_group_structure(
                &g,
                &state.profiles,
                state.proxy_groups.len(),
                limit,
                true,
            )?;
            state.proxy_groups.push(g);
        }
        MutationIntent::UpdateProxyGroup { group } => {
            validate_proxy_group_membership_filter(group)?;
            let limit = state.settings.group_member_limit();
            let Some(idx) = state.proxy_groups.iter().position(|g| g.id == group.id) else {
                return Ok(());
            };
            let existing = &state.proxy_groups[idx];
            let live_sub_owner = match &existing.origin {
                ProxyGroupOrigin::Subscription { sub_id, .. } => {
                    state.subscriptions.iter().any(|s| s.id == *sub_id)
                }
                ProxyGroupOrigin::User => false,
            };
            if live_sub_owner {
                // Reject structural edits to Subscription-origin groups.
                if existing.origin != group.origin
                    || existing.name != group.name
                    || existing.engine != group.engine
                    || existing.mode != group.mode
                    || existing.membership != group.membership
                    || existing.members != group.members
                    || existing.singbox_options != group.singbox_options
                {
                    return Err(ProxyGroupValidationError::StructuralEditToSubscriptionGroup);
                }
                // Allow selected_member_key change on Manual groups only; reject on Auto.
                if existing.mode == ProxyGroupMode::Manual {
                    if let Some(ref k) = group.selected_member_key {
                        if k.trim().is_empty() {
                            return Err(ProxyGroupValidationError::EmptyMemberKey);
                        }
                        if k.chars().count() > MAX_PROXY_GROUP_KEY_LEN {
                            return Err(ProxyGroupValidationError::MemberKeyTooLong);
                        }
                    }
                    state.proxy_groups[idx].selected_member_key = group.selected_member_key.clone();
                } else if group.selected_member_key.is_some() {
                    return Err(ProxyGroupValidationError::AutoGroupHasSelectedMemberKey);
                }
                return Ok(());
            }
            let mut g = (**group).clone();
            if matches!(existing.origin, ProxyGroupOrigin::Subscription { .. }) {
                g.origin = ProxyGroupOrigin::User;
            }
            fill_proxy_group_name_from_source(&mut g, &state.groups, &state.subscriptions);
            if g.membership != ProxyGroupMembership::Explicit {
                g.members = resolve_dynamic_members(&state.profiles, &g, limit);
            }
            validate_proxy_group_structure(
                &g,
                &state.profiles,
                state.proxy_groups.len(),
                limit,
                false,
            )?;
            state.proxy_groups[idx] = g;
        }
        MutationIntent::RemoveProxyGroup { id } => {
            if let Some(g) = state.proxy_groups.iter().find(|g| g.id == *id) {
                let live_sub_owner = match &g.origin {
                    ProxyGroupOrigin::Subscription { sub_id, .. } => {
                        state.subscriptions.iter().any(|s| s.id == *sub_id)
                    }
                    ProxyGroupOrigin::User => false,
                };
                if live_sub_owner {
                    validate_remove_proxy_group(g)?;
                }
            }
            // Remove group. Rules and final targets referencing it are preserved as
            // dangling (fail-closed for readiness and build); active_target pointing
            // at it is nulled by the write-side chain.
            state.proxy_groups.retain(|g| g.id != *id);
        }
        MutationIntent::ReorderProxyGroups { from, to } => {
            move_item_by_index(&mut state.proxy_groups, *from as usize, *to as usize);
        }
        MutationIntent::SetProxyGroupMembers { id, members } => {
            let total_groups = state.proxy_groups.len();
            let limit = state.settings.group_member_limit();
            let live_subs: std::collections::HashSet<String> =
                state.subscriptions.iter().map(|s| s.id.clone()).collect();
            let Some(g) = state.proxy_groups.iter_mut().find(|g| g.id == *id) else {
                return Ok(());
            };
            if let ProxyGroupOrigin::Subscription { sub_id, .. } = &g.origin {
                if live_subs.contains(sub_id) {
                    return Err(ProxyGroupValidationError::StructuralEditToSubscriptionGroup);
                }
                g.origin = ProxyGroupOrigin::User;
            }
            if g.membership != ProxyGroupMembership::Explicit {
                return Err(ProxyGroupValidationError::DynamicGroupMembersCannotBeSetDirectly);
            }
            let mut candidate = g.clone();
            candidate.members = members.clone();
            validate_proxy_group_structure(
                &candidate,
                &state.profiles,
                total_groups,
                limit,
                false,
            )?;
            g.members = members.clone();
            if g.mode == ProxyGroupMode::AutoLatency {
                g.selected_member_key = None;
            }
        }
        MutationIntent::SelectProxyGroupMember { id, member_key } => {
            let Some(g) = state.proxy_groups.iter_mut().find(|g| g.id == *id) else {
                return Ok(());
            };
            if g.mode != ProxyGroupMode::Manual {
                return Ok(());
            }
            if let Some(k) = member_key
                && (k.trim().is_empty() || k.chars().count() > MAX_PROXY_GROUP_KEY_LEN)
            {
                return Ok(());
            }
            g.selected_member_key = member_key.clone();
        }
        MutationIntent::CloneProxyGroup { id, new_id, name } => {
            let name = name.trim();
            let new_id = new_id.trim();
            if name.is_empty()
                || name.chars().count() > MAX_PROXY_GROUP_NAME_LEN
                || new_id.is_empty()
                || new_id.chars().count() > MAX_PROXY_GROUP_KEY_LEN
            {
                return Ok(());
            }
            if state.proxy_groups.len() >= MAX_PROXY_GROUPS {
                return Ok(());
            }
            if state.proxy_groups.iter().any(|g| g.id == new_id) {
                return Ok(());
            }
            let Some(idx) = state.proxy_groups.iter().position(|g| g.id == *id) else {
                return Ok(());
            };
            let source = &state.proxy_groups[idx];
            let limit = state.settings.group_member_limit();
            let members = if source.membership == ProxyGroupMembership::Explicit {
                source.members.clone()
            } else {
                resolve_dynamic_members(&state.profiles, source, limit)
            };
            let selected_member_key = source
                .selected_member_key
                .as_ref()
                .filter(|sel| members.iter().any(|m| m.key == **sel))
                .cloned();

            let cloned = ProxyGroup {
                id: new_id.to_string(),
                name: name.to_string(),
                engine: source.engine,
                origin: ProxyGroupOrigin::User,
                mode: source.mode,
                membership: ProxyGroupMembership::Explicit,
                members,
                selected_member_key,
                singbox_options: source.singbox_options.clone(),
            };
            state.proxy_groups.insert(idx + 1, cloned);
        }

        MutationIntent::SetSettings { settings } => {
            let prev_limit = state.settings.group_member_limit();
            let limit = settings.group_member_limit();
            if limit < prev_limit
                && state.proxy_groups.iter().any(|group| {
                    group.membership == ProxyGroupMembership::Explicit
                        && group.members.len() > limit
                })
            {
                return Err(ProxyGroupValidationError::MemberCountLimitExceeded);
            }
            state.settings = (**settings).clone();
        }
        MutationIntent::SetActiveTarget { target } => {
            state.active_target = target.clone();
        }
        MutationIntent::SetActive { id } => {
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
                let prev_subs = std::mem::take(&mut state.subscriptions);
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
                // The backup's group members and profile references can name
                // subscription profiles the backup never carried; remap them
                // against the retained set before normalization runs.
                *state = (**incoming).clone();
                state.profiles = profiles;
                remap_retained_sub_ids(&prev_subs, state);
                remap_backup_replace_references(state);
                // A subscription-origin group whose subscription did not come
                // along becomes user-owned so the owner can repair or delete it.
                repair_proxy_group_ownership(state);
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
    Ok(())
}

fn block_mut<'a>(state: &'a mut AppState, id: &str) -> Option<&'a mut RuleBlock> {
    state.rule_blocks.iter_mut().find(|b| b.id == id)
}

/// When Replace restores a subscription under a new id for the same URL,
/// rebind retained profiles from the old subscription id to the restored one.
fn remap_retained_sub_ids(prev_subs: &[Subscription], state: &mut AppState) {
    let mut sub_remap = std::collections::HashMap::new();
    for prev in prev_subs {
        if prev.url.is_empty() || state.subscriptions.iter().any(|s| s.id == prev.id) {
            continue;
        }
        let mut matches = state
            .subscriptions
            .iter()
            .filter(|s| !s.url.is_empty() && s.url == prev.url);
        if let Some(next) = matches.next().filter(|_| matches.next().is_none()) {
            sub_remap.insert(prev.id.as_str(), next.id.clone());
        }
    }
    if sub_remap.is_empty() {
        return;
    }
    for profile in &mut state.profiles {
        if let Some(old_sub) = profile.meta().sub_id.as_deref()
            && let Some(new_sub) = sub_remap.get(old_sub)
        {
            profile.meta_mut().sub_id = Some(new_sub.clone());
        }
    }
}

/// Repoint an imported backup's proxy-group members and profile references at
/// the retained profile set. Canonical backups carry no subscription profiles,
/// so a member can name a profile id that was never fetched on this device; its
/// stored identity finds the one retained profile with that identity, and an
/// ambiguous or absent match leaves the member unavailable for later recovery
/// instead of pointing at an arbitrary profile.
fn remap_backup_replace_references(state: &mut AppState) {
    let profiles = state.profiles.clone();
    let mut id_remap: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    let mut ambiguous_ids: std::collections::HashSet<String> = std::collections::HashSet::new();
    for group in &mut state.proxy_groups {
        for member in &mut group.members {
            let Some(pid) = member.profile_id.as_deref() else {
                continue;
            };
            if profiles.iter().any(|p| p.meta().id == pid) {
                continue;
            }
            let mut matches = profiles.iter().filter(|p| {
                let eligible = match &group.origin {
                    ProxyGroupOrigin::Subscription { sub_id, .. } => {
                        p.meta().sub_id.as_deref() == Some(sub_id.as_str())
                    }
                    ProxyGroupOrigin::User => true,
                };
                eligible
                    && member.identity.matches_profile(p)
                    && member_incompatibility_reason(p, &profiles, group.engine).is_none()
            });
            let resolved = matches
                .next()
                .filter(|_| matches.next().is_none())
                .map(|p| p.meta().id.clone());
            if let Some(ref new_id) = resolved {
                match id_remap.get(pid) {
                    Some(prev) if prev != new_id => {
                        ambiguous_ids.insert(pid.to_string());
                    }
                    _ => {
                        id_remap.insert(pid.to_string(), new_id.clone());
                    }
                }
            }
            member.profile_id = resolved;
        }
    }
    for id in ambiguous_ids {
        id_remap.remove(&id);
    }
    if id_remap.is_empty() {
        return;
    }
    for route in &mut state.routes {
        for id in &mut route.profiles {
            if let Some(next) = id_remap.get(id.as_str()) {
                id.clone_from(next);
            }
        }
        if let RouteTarget::Profile { id } = &mut route.final_target
            && let Some(next) = id_remap.get(id.as_str())
        {
            id.clone_from(next);
        }
    }
    for rule in state
        .rule_blocks
        .iter_mut()
        .flat_map(|b| b.rules.iter_mut())
    {
        if let RouteTarget::Profile { id } = &mut rule.target
            && let Some(next) = id_remap.get(id.as_str())
        {
            id.clone_from(next);
        }
    }
    if let Some(ActiveTarget::Profile { id }) = &mut state.active_target
        && let Some(next) = id_remap.get(id.as_str())
    {
        id.clone_from(next);
    }
    for profile in &mut state.profiles {
        if let Some(via) = profile.meta().via.as_deref()
            && let Some(new_via) = id_remap.get(via)
        {
            profile.meta_mut().via = Some(new_via.clone());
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
    fold_legacy_rules(&mut incoming);

    let groups = matched_ids(
        &state.groups,
        &incoming.groups,
        |a, b| a.id == b.id || a.name == b.name,
        |g| &g.id,
    );
    let subs = matched_ids(
        &state.subscriptions,
        &incoming.subscriptions,
        |a, b| a.id == b.id || (!a.url.is_empty() && a.url == b.url),
        |s| &s.id,
    );
    let assets = matched_ids(
        &state.asset_files,
        &incoming.asset_files,
        |a, b| a.id == b.id || (!a.url.is_empty() && a.url == b.url),
        |a| &a.id,
    );
    let profiles = matched_ids(
        &state.profiles,
        &incoming.profiles,
        |a, b| a.meta().id == b.meta().id || crate::sub_apply::same_profile_identity(a, b),
        |p| &p.meta().id,
    );
    let follow = |map: &std::collections::HashMap<String, String>, id: &mut String| {
        if let Some(kept) = map.get(id.as_str()) {
            id.clone_from(kept);
        }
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
    crate::route::repoint_profile_ids(&mut incoming, &|id| {
        Some(profiles.get(id).cloned().unwrap_or_else(|| id.to_owned()))
    });

    state.profiles.extend(
        incoming
            .profiles
            .iter()
            .filter(|p| !profiles.contains_key(&p.meta().id))
            .cloned(),
    );
    for pg in &mut incoming.proxy_groups {
        if let ProxyGroupOrigin::Subscription { sub_id, .. } = &mut pg.origin {
            follow(&subs, sub_id);
        }
        match &mut pg.membership {
            ProxyGroupMembership::Folder { folder_id, .. } => follow(&groups, folder_id),
            ProxyGroupMembership::Subscription { sub_id, .. } => follow(&subs, sub_id),
            ProxyGroupMembership::Explicit => {}
        }
        for m in &mut pg.members {
            if m.profile_id
                .as_ref()
                .is_some_and(|id| state.profiles.iter().any(|p| p.meta().id == *id))
            {
                continue;
            }
            let mut retained = state.profiles.iter().filter(|p| {
                let eligible = match &pg.origin {
                    ProxyGroupOrigin::Subscription { sub_id, .. } => {
                        p.meta().sub_id.as_ref() == Some(sub_id)
                    }
                    ProxyGroupOrigin::User => p.meta().sub_id.is_some(),
                };
                eligible && m.identity.matches_profile(p)
            });
            m.profile_id = retained
                .next()
                .filter(|_| retained.next().is_none())
                .map(|p| p.meta().id.clone());
        }
    }
    let mut pg_map = matched_ids(
        &state.proxy_groups,
        &incoming.proxy_groups,
        |a, b| {
            matches!((&a.origin, &b.origin),
                (
                    ProxyGroupOrigin::Subscription { sub_id: s1, source_tag: t1 },
                    ProxyGroupOrigin::Subscription { sub_id: s2, source_tag: t2 },
                ) if s1 == s2 && t1 == t2
            )
        },
        |g| &g.id,
    );
    let mut kept_incoming_sub_groups: std::collections::HashMap<(String, String), String> =
        std::collections::HashMap::new();
    let mut kept_incoming_ids: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut kept_incoming_groups = Vec::new();
    for group in &incoming.proxy_groups {
        if pg_map.contains_key(&group.id) {
            continue;
        }
        if let ProxyGroupOrigin::Subscription { sub_id, source_tag } = &group.origin {
            let key = (sub_id.clone(), source_tag.clone());
            if let Some(kept_id) = kept_incoming_sub_groups.get(&key) {
                pg_map.insert(group.id.clone(), kept_id.clone());
                continue;
            }
            kept_incoming_sub_groups.insert(key, group.id.clone());
        }
        if kept_incoming_ids.insert(group.id.clone()) {
            kept_incoming_groups.push(group.clone());
        }
    }
    crate::route::repoint_proxy_group_ids(&mut incoming, &|id| pg_map.get(id).cloned());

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
    state.proxy_groups.extend(kept_incoming_groups);
    repair_proxy_group_ownership(state);
    merge_routes(state, &incoming);
}

/// Each incoming item that matches a current one, keyed by its id, mapped to the
/// id of the current item it matches.
fn matched_ids<T>(
    current: &[T],
    incoming: &[T],
    same: impl Fn(&T, &T) -> bool,
    id: impl Fn(&T) -> &String,
) -> std::collections::HashMap<String, String> {
    incoming
        .iter()
        .filter_map(|new| {
            let kept = current
                .iter()
                .find(|old| id(old) == id(new))
                .or_else(|| current.iter().find(|old| same(old, new)))?;
            Some((id(new).clone(), id(kept).clone()))
        })
        .collect()
}

/// Add a backup's blocks and routes to the current ones. Its default route's
/// blocks join the end of the current default route; a block or route already
/// here by id is the one kept. A backup from before routes brings a flat rule
/// list, which becomes a block first.
fn merge_routes(state: &mut AppState, incoming: &AppState) {
    let mut incoming = incoming.clone();
    fold_legacy_rules(&mut incoming);
    for block in incoming.rule_blocks {
        if !state.rule_blocks.iter().any(|b| b.id == block.id) {
            state.rule_blocks.push(block);
        }
    }
    for route in incoming.routes {
        if route.id == DEFAULT_ROUTE_ID {
            if let Some(default) = state.routes.iter_mut().find(|r| r.id == DEFAULT_ROUTE_ID) {
                default.blocks.extend(route.blocks);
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

fn upsert_by_id<T: HasId>(items: &mut Vec<T>, item: T) {
    if let Some(slot) = items.iter_mut().find(|x| x.entity_id() == item.entity_id()) {
        *slot = item;
    } else {
        items.push(item);
    }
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
    use crate::proxy_group::RouteTarget;
    use crate::route::PackageBlock;
    use crate::share::parse_share_link;
    use crate::state::{Group, default_app_state};
    use serde_json::{Value, json};

    fn apply_mutation(state: &mut AppState, intent: &MutationIntent) {
        super::apply_mutation(state, intent).unwrap();
    }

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
            target: RouteTarget::Active,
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
    fn import_route_package_reuses_existing_matching_block() {
        let mut s = with_block(&["r1"]);
        let pkg = RoutePackage {
            name: "Imported Route".into(),
            final_target: RouteTarget::Direct,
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
        assert_eq!(imported.final_outbound(), "direct");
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
        assert_eq!(s.active_profile_id(), Some("x"));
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
        incoming.set_active_profile(Some("ghost".into()));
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
        assert_eq!(s.active_profile_id(), Some("ghost"));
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
        work.final_target = RouteTarget::Profile {
            id: "a-copy".into(),
        };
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
        assert_eq!(work.final_outbound(), "a");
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

    #[test]
    fn import_backup_merge_keeps_distinct_same_named_user_groups() {
        use crate::enums::CoreEngine;

        let current = ProxyGroup {
            id: "current".into(),
            name: "Shared Name".into(),
            engine: CoreEngine::Xray,
            origin: ProxyGroupOrigin::User,
            mode: ProxyGroupMode::Manual,
            membership: ProxyGroupMembership::Explicit,
            members: vec![],
            selected_member_key: None,
            singbox_options: None,
        };
        let imported = ProxyGroup {
            id: "imported".into(),
            engine: CoreEngine::SingBox,
            ..current.clone()
        };
        let target = RouteTarget::ProxyGroup {
            id: imported.id.clone(),
        };
        let mut s = base();
        s.proxy_groups = vec![current.clone()];
        let mut incoming = with_block(&["group-rule"]);
        incoming.rule_blocks[0].rules[0].target = target.clone();
        incoming.proxy_groups = vec![imported.clone()];

        merge(&mut s, incoming);

        assert_eq!(s.proxy_groups, [current, imported]);
        assert_eq!(s.rule_blocks[0].rules[0].target, target);
    }

    #[test]
    fn import_backup_merge_preserves_subscription_group_references_on_refresh() {
        use crate::enums::CoreEngine;
        use crate::proxy_group::{ProfileIdentity, deterministic_sub_group_id};
        use crate::sub_apply::reconcile_subscription_proxy_groups;

        let mut s = base();
        s.subscriptions = vec![subscription(
            "sub-curr",
            "https://sub.example/feed",
            Some("g2"),
        )];
        let uri = "trojan://pw@node1.com:443#N1";
        let prof_curr = owned(uri, "p-curr", "g2", "sub-curr");
        s.profiles = vec![with_id(uri, "manual", "g2"), prof_curr.clone()];

        let mut incoming = with_block(&["group-rule"]);
        incoming.subscriptions = vec![subscription(
            "sub-backup",
            "https://sub.example/feed",
            Some("g2"),
        )];
        let id = deterministic_sub_group_id("sub-backup", "auto");
        let target = RouteTarget::ProxyGroup { id: id.clone() };
        incoming.rule_blocks[0].rules[0].target = target.clone();
        incoming.routes[0].id = "imported-route".into();
        incoming.routes[0].proxy_groups = vec![id.clone()];
        incoming.routes[0].final_target = target.clone();

        let imported_group = ProxyGroup {
            id: id.clone(),
            name: "Auto Group".into(),
            engine: CoreEngine::SingBox,
            origin: ProxyGroupOrigin::Subscription {
                sub_id: "sub-backup".into(),
                source_tag: "auto".into(),
            },
            mode: ProxyGroupMode::Manual,
            membership: ProxyGroupMembership::Explicit,
            members: vec![ProxyGroupMember {
                key: "auto".into(),
                profile_id: Some("p-backup".into()),
                identity: ProfileIdentity::from_profile(&prof_curr).unwrap(),
                source_tag: Some("auto".into()),
            }],
            selected_member_key: None,
            singbox_options: None,
        };
        incoming.proxy_groups = vec![imported_group];

        merge(&mut s, incoming);

        assert_eq!(s.proxy_groups.len(), 1);
        let merged_group = &s.proxy_groups[0];
        assert_eq!(
            merged_group.origin,
            ProxyGroupOrigin::Subscription {
                sub_id: "sub-curr".into(),
                source_tag: "auto".into(),
            }
        );
        assert_eq!(
            merged_group.members[0].profile_id.as_deref(),
            Some("p-curr")
        );

        let active = ActiveTarget::proxy_group(&id);
        s.active_target = Some(active.clone());
        let mut fresh_group = merged_group.clone();
        fresh_group.id = deterministic_sub_group_id("sub-curr", "auto");
        fresh_group.members[0].profile_id = Some("p-fresh".into());
        let prof_fresh = owned(uri, "p-fresh", "g2", "sub-curr");
        s.proxy_groups = reconcile_subscription_proxy_groups(
            &s.proxy_groups,
            &[fresh_group],
            "sub-curr",
            &s.profiles,
            std::slice::from_ref(&prof_fresh),
        );
        s.profiles[1] = prof_fresh;
        crate::normalize::normalize_app_state(&mut s);

        assert_eq!(s.proxy_groups.len(), 1);
        assert_eq!(s.proxy_groups[0].id, id);
        assert_eq!(
            s.proxy_groups[0].members[0].profile_id.as_deref(),
            Some("p-fresh")
        );
        assert_eq!(s.active_target, Some(active));
        assert_eq!(s.rule_blocks[0].rules[0].target, target);
        let route = s
            .routes
            .iter()
            .find(|route| route.id == "imported-route")
            .unwrap();
        assert_eq!(route.proxy_groups, [id]);
        assert_eq!(route.final_target, target);
    }

    #[test]
    fn import_backup_merge_dynamic_groups_follow_folder_and_sub_remap() {
        use crate::enums::CoreEngine;
        use crate::proxy_group::{
            ProxyGroup, ProxyGroupMembership, ProxyGroupMode, ProxyGroupOrigin,
        };

        let mut s = base();
        // Base has folder "g-main" (Folder A) and sub "s1"
        s.groups[0].name = "Folder A".into();
        s.subscriptions = vec![subscription("s1", "https://sub.example/a", None)];

        let mut incoming = base();
        // Incoming has folder "g-backup" (Folder A) and sub "s-backup" (same URL)
        incoming.groups[0].id = "g-backup".into();
        incoming.groups[0].name = "Folder A".into();
        incoming.subscriptions = vec![subscription("s-backup", "https://sub.example/a", None)];

        let dyn_folder_group = ProxyGroup {
            id: "pg-dyn-f".into(),
            name: "Dyn Folder".into(),
            engine: CoreEngine::Xray,
            origin: ProxyGroupOrigin::User,
            mode: ProxyGroupMode::Manual,
            membership: ProxyGroupMembership::Folder {
                folder_id: "g-backup".into(),
                filter: None,
            },
            members: vec![],
            selected_member_key: None,
            singbox_options: None,
        };
        let dyn_sub_group = ProxyGroup {
            id: "pg-dyn-s".into(),
            name: "Dyn Sub".into(),
            engine: CoreEngine::Xray,
            origin: ProxyGroupOrigin::User,
            mode: ProxyGroupMode::Manual,
            membership: ProxyGroupMembership::Subscription {
                sub_id: "s-backup".into(),
                filter: None,
            },
            members: vec![],
            selected_member_key: None,
            singbox_options: None,
        };
        incoming.proxy_groups = vec![dyn_folder_group, dyn_sub_group];

        merge(&mut s, incoming);

        let f_group = s.proxy_groups.iter().find(|g| g.id == "pg-dyn-f").unwrap();
        assert_eq!(
            f_group.membership,
            ProxyGroupMembership::Folder {
                folder_id: "g-main".into(),
                filter: None,
            }
        );
        let s_group = s.proxy_groups.iter().find(|g| g.id == "pg-dyn-s").unwrap();
        assert_eq!(
            s_group.membership,
            ProxyGroupMembership::Subscription {
                sub_id: "s1".into(),
                filter: None,
            }
        );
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
        // The Backup screen has never written `schemaVersion`.
        let mut unstamped = stamped.clone();
        unstamped.as_object_mut().unwrap().remove("schemaVersion");
        let expected: AppState = serde_json::from_value(stamped.clone()).unwrap();
        for backup in [stamped, unstamped] {
            let MutationIntent::ImportBackup { incoming, .. } =
                import_intent(&backup, "replace").unwrap()
            else {
                panic!("not an import");
            };
            assert_eq!(*incoming, expected);
        }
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
        replacement.set_active_profile(Some("z".into()));
        apply_mutation(
            &mut s,
            &MutationIntent::ReplaceState {
                state: Box::new(replacement),
            },
        );
        assert!(s.profiles.is_empty());
        assert_eq!(s.active_profile_id(), Some("z"));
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
    fn proxy_group_add_and_validation() {
        use crate::enums::CoreEngine;
        use crate::proxy_group::{
            ProfileIdentity, ProxyGroup, ProxyGroupMember, ProxyGroupMembership, ProxyGroupMode,
            ProxyGroupOrigin,
        };

        let mut s = default_app_state();
        let prof = with_id("trojan://pw@1.1.1.1:443#P1", "p1", "g-main");
        s.profiles = vec![prof.clone()];
        let id1 = ProfileIdentity::from_profile(&prof).unwrap();

        let valid_group = ProxyGroup {
            id: "pg1".into(),
            name: "Valid Group".into(),
            engine: CoreEngine::Xray,
            origin: ProxyGroupOrigin::User,
            mode: ProxyGroupMode::Manual,
            membership: ProxyGroupMembership::Explicit,
            members: vec![ProxyGroupMember {
                key: "k1".into(),
                profile_id: Some("p1".into()),
                identity: id1.clone(),
                source_tag: None,
            }],
            selected_member_key: Some("k1".into()),
            singbox_options: None,
        };

        // 1. Add succeeds
        apply_mutation(
            &mut s,
            &MutationIntent::AddProxyGroup {
                group: Box::new(valid_group.clone()),
            },
        );
        assert_eq!(s.proxy_groups.len(), 1);

        // 2. Duplicate id rejected
        apply_mutation(
            &mut s,
            &MutationIntent::AddProxyGroup {
                group: Box::new(ProxyGroup {
                    name: "Dup Group".into(),
                    ..valid_group.clone()
                }),
            },
        );
        assert_eq!(s.proxy_groups.len(), 1);
        assert_eq!(s.proxy_groups[0].name, "Valid Group");

        // 3. Empty explicit name rejected with descriptive error
        let invalid_empty_name = ProxyGroup {
            id: "pg2".into(),
            name: "".into(),
            ..valid_group.clone()
        };
        assert_eq!(
            super::apply_mutation(
                &mut s,
                &MutationIntent::AddProxyGroup {
                    group: Box::new(invalid_empty_name),
                },
            ),
            Err(ProxyGroupValidationError::EmptyName)
        );
        assert_eq!(s.proxy_groups.len(), 1);

        // 4. AutoLatency with selected_member_key rejected with descriptive error
        let invalid_auto_selected = ProxyGroup {
            id: "pg3".into(),
            mode: ProxyGroupMode::AutoLatency,
            selected_member_key: Some("k1".into()),
            ..valid_group.clone()
        };
        assert_eq!(
            super::apply_mutation(
                &mut s,
                &MutationIntent::AddProxyGroup {
                    group: Box::new(invalid_auto_selected),
                },
            ),
            Err(ProxyGroupValidationError::AutoGroupHasSelectedMemberKey)
        );
        assert_eq!(s.proxy_groups.len(), 1);

        // 5. Subscription origin with dynamic membership rejected with descriptive error
        let invalid_sub_dynamic = ProxyGroup {
            id: "pg4".into(),
            origin: ProxyGroupOrigin::Subscription {
                sub_id: "s1".into(),
                source_tag: "tag".into(),
            },
            membership: ProxyGroupMembership::Folder {
                folder_id: "g-main".into(),
                filter: None,
            },
            ..valid_group.clone()
        };
        assert_eq!(
            super::apply_mutation(
                &mut s,
                &MutationIntent::AddProxyGroup {
                    group: Box::new(invalid_sub_dynamic),
                },
            ),
            Err(ProxyGroupValidationError::SubscriptionGroupCannotHaveDynamicMembership)
        );
        assert_eq!(s.proxy_groups.len(), 1);

        // 6. Duplicate member identity rejected with duplicate key error
        let invalid_dup_identity = ProxyGroup {
            id: "pg5".into(),
            members: vec![
                ProxyGroupMember {
                    key: id1.deterministic_key(),
                    profile_id: Some("p1".into()),
                    identity: id1.clone(),
                    source_tag: None,
                },
                ProxyGroupMember {
                    key: "different-key".into(),
                    profile_id: Some("p1".into()),
                    identity: id1.clone(),
                    source_tag: None,
                },
            ],
            ..valid_group
        };
        assert_eq!(
            super::apply_mutation(
                &mut s,
                &MutationIntent::AddProxyGroup {
                    group: Box::new(invalid_dup_identity),
                },
            ),
            Err(ProxyGroupValidationError::DuplicateMemberKey(
                "different-key".into()
            ))
        );
        assert_eq!(s.proxy_groups.len(), 1);
    }

    #[test]
    fn proxy_group_blank_dynamic_names_follow_the_selected_source() {
        use crate::enums::CoreEngine;
        use crate::proxy_group::{
            ProfileIdentity, ProxyGroup, ProxyGroupMember, ProxyGroupMembership, ProxyGroupMode,
            ProxyGroupOrigin,
        };

        let mut s = default_app_state();
        let prof = with_id("trojan://pw@1.1.1.1:443#P1", "p1", "g-main");
        s.profiles = vec![prof.clone()];
        s.groups[0].name = "Main folder".into();
        s.subscriptions = vec![Subscription {
            id: "s1".into(),
            remarks: "My subscription".into(),
            ..Subscription::default()
        }];
        let base = ProxyGroup {
            id: "pg-dynamic".into(),
            name: String::new(),
            engine: CoreEngine::Xray,
            origin: ProxyGroupOrigin::User,
            mode: ProxyGroupMode::Manual,
            membership: ProxyGroupMembership::Explicit,
            members: vec![ProxyGroupMember {
                key: "k1".into(),
                profile_id: Some("p1".into()),
                identity: ProfileIdentity::from_profile(&prof).unwrap(),
                source_tag: None,
            }],
            selected_member_key: Some("k1".into()),
            singbox_options: None,
        };

        let folder_group = ProxyGroup {
            id: "pg-folder".into(),
            membership: ProxyGroupMembership::Folder {
                folder_id: "g-main".into(),
                filter: None,
            },
            ..base.clone()
        };
        apply_mutation(
            &mut s,
            &MutationIntent::AddProxyGroup {
                group: Box::new(folder_group),
            },
        );
        assert_eq!(s.proxy_groups[0].name, "Main folder");

        let sub_group = ProxyGroup {
            id: "pg-sub".into(),
            membership: ProxyGroupMembership::Subscription {
                sub_id: "s1".into(),
                filter: None,
            },
            ..base
        };
        apply_mutation(
            &mut s,
            &MutationIntent::AddProxyGroup {
                group: Box::new(sub_group),
            },
        );
        assert_eq!(s.proxy_groups[1].name, "My subscription");
    }

    #[test]
    fn proxy_group_update_rejects_structural_edits_on_subscription_origin() {
        use crate::enums::CoreEngine;
        use crate::proxy_group::{
            ProfileIdentity, ProxyGroup, ProxyGroupMember, ProxyGroupMembership, ProxyGroupMode,
            ProxyGroupOrigin,
        };

        let mut s = default_app_state();
        s.subscriptions = vec![mksub("s1", None)];
        let prof = with_id("trojan://pw@1.1.1.1:443#P1", "p1", "g-main");
        s.profiles = vec![prof.clone()];
        let id1 = ProfileIdentity::from_profile(&prof).unwrap();

        let sub_group = ProxyGroup {
            id: "sub-g1".into(),
            name: "Sub Group".into(),
            engine: CoreEngine::Xray,
            origin: ProxyGroupOrigin::Subscription {
                sub_id: "s1".into(),
                source_tag: "tag1".into(),
            },
            mode: ProxyGroupMode::Manual,
            membership: ProxyGroupMembership::Explicit,
            members: vec![ProxyGroupMember {
                key: "k1".into(),
                profile_id: Some("p1".into()),
                identity: id1,
                source_tag: Some("tag1".into()),
            }],
            selected_member_key: None,
            singbox_options: None,
        };
        s.proxy_groups = vec![sub_group.clone()];

        // 1. Structural edit (name rename) rejected on subscription-origin group
        let mut structural_edit = sub_group.clone();
        structural_edit.name = "Renamed By User".into();
        assert_eq!(
            super::apply_mutation(
                &mut s,
                &MutationIntent::UpdateProxyGroup {
                    group: Box::new(structural_edit),
                },
            ),
            Err(ProxyGroupValidationError::StructuralEditToSubscriptionGroup)
        );
        assert_eq!(s.proxy_groups[0].name, "Sub Group");

        // 2. Selection preference change on Manual subscription group allowed
        let mut selection_edit = sub_group.clone();
        selection_edit.selected_member_key = Some("k1".into());
        apply_mutation(
            &mut s,
            &MutationIntent::UpdateProxyGroup {
                group: Box::new(selection_edit),
            },
        );
        assert_eq!(s.proxy_groups[0].selected_member_key.as_deref(), Some("k1"));

        // 3. Selection change on AutoLatency group rejected
        s.proxy_groups[0].mode = ProxyGroupMode::AutoLatency;
        s.proxy_groups[0].selected_member_key = None;
        let mut auto_selection = s.proxy_groups[0].clone();
        auto_selection.selected_member_key = Some("k1".into());
        assert_eq!(
            super::apply_mutation(
                &mut s,
                &MutationIntent::UpdateProxyGroup {
                    group: Box::new(auto_selection),
                },
            ),
            Err(ProxyGroupValidationError::AutoGroupHasSelectedMemberKey)
        );
        assert_eq!(s.proxy_groups[0].selected_member_key, None);
    }

    #[test]
    fn proxy_group_set_members_rejects_dynamic_groups() {
        use crate::enums::CoreEngine;
        use crate::proxy_group::{
            ProfileIdentity, ProxyGroup, ProxyGroupMember, ProxyGroupMembership, ProxyGroupMode,
            ProxyGroupOrigin,
        };

        let mut s = default_app_state();
        let prof = with_id("trojan://pw@1.1.1.1:443#P1", "p1", "g-main");
        s.profiles = vec![prof.clone()];
        let id1 = ProfileIdentity::from_profile(&prof).unwrap();

        let dyn_group = ProxyGroup {
            id: "dyn1".into(),
            name: "Dynamic Group".into(),
            engine: CoreEngine::Xray,
            origin: ProxyGroupOrigin::User,
            mode: ProxyGroupMode::Manual,
            membership: ProxyGroupMembership::Folder {
                folder_id: "g-main".into(),
                filter: None,
            },
            members: Vec::new(),
            selected_member_key: None,
            singbox_options: None,
        };
        s.proxy_groups = vec![dyn_group];

        // Setting members directly on a dynamic group is rejected
        assert_eq!(
            super::apply_mutation(
                &mut s,
                &MutationIntent::SetProxyGroupMembers {
                    id: "dyn1".into(),
                    members: vec![ProxyGroupMember {
                        key: "k1".into(),
                        profile_id: Some("p1".into()),
                        identity: id1,
                        source_tag: None,
                    }],
                },
            ),
            Err(ProxyGroupValidationError::DynamicGroupMembersCannotBeSetDirectly)
        );
        assert!(s.proxy_groups[0].members.is_empty());
    }

    #[test]
    fn proxy_group_clone_and_remove() {
        use crate::enums::CoreEngine;
        use crate::proxy_group::{
            ProfileIdentity, ProxyGroup, ProxyGroupMember, ProxyGroupMembership, ProxyGroupMode,
            ProxyGroupOrigin,
        };

        let mut s = default_app_state();
        s.subscriptions = vec![mksub("s1", None)];
        let prof = with_id("trojan://pw@1.1.1.1:443#P1", "p1", "g-main");
        s.profiles = vec![prof.clone()];
        let id1 = ProfileIdentity::from_profile(&prof).unwrap();

        let sub_group = ProxyGroup {
            id: "sub-orig".into(),
            name: "Provider Auto".into(),
            engine: CoreEngine::SingBox,
            origin: ProxyGroupOrigin::Subscription {
                sub_id: "s1".into(),
                source_tag: "auto".into(),
            },
            mode: ProxyGroupMode::AutoLatency,
            membership: ProxyGroupMembership::Explicit,
            members: vec![ProxyGroupMember {
                key: "k1".into(),
                profile_id: Some("p1".into()),
                identity: id1,
                source_tag: Some("auto".into()),
            }],
            selected_member_key: None,
            singbox_options: None,
        };
        s.proxy_groups = vec![sub_group];

        // Clone to user group preserves keys and engine, sets origin to User
        apply_mutation(
            &mut s,
            &MutationIntent::CloneProxyGroup {
                id: "sub-orig".into(),
                new_id: "user-copy".into(),
                name: "My Copy".into(),
            },
        );
        assert_eq!(s.proxy_groups.len(), 2);
        let copy = &s.proxy_groups[1];
        assert_eq!(copy.id, "user-copy");
        assert_eq!(copy.name, "My Copy");
        assert_eq!(copy.origin, ProxyGroupOrigin::User);
        assert_eq!(copy.engine, CoreEngine::SingBox);
        assert_eq!(copy.members.len(), 1);
        assert_eq!(copy.members[0].key, "k1");

        // Remove proxy group preserves rules referencing it as dangling (fail-closed)
        apply_mutation(
            &mut s,
            &MutationIntent::RemoveProxyGroup {
                id: "user-copy".into(),
            },
        );
        assert_eq!(s.proxy_groups.len(), 1);
        assert_eq!(s.proxy_groups[0].id, "sub-orig");

        assert_eq!(
            super::apply_mutation(
                &mut s,
                &MutationIntent::RemoveProxyGroup {
                    id: "sub-orig".into(),
                },
            ),
            Err(ProxyGroupValidationError::StructuralEditToSubscriptionGroup)
        );
        assert_eq!(s.proxy_groups.len(), 1);
        assert_eq!(s.proxy_groups[0].id, "sub-orig");
    }

    #[test]
    fn proxy_group_members_profile_removal_and_dedup_remap() {
        use crate::enums::CoreEngine;
        use crate::proxy_group::{
            ProfileIdentity, ProxyGroup, ProxyGroupMember, ProxyGroupMembership, ProxyGroupMode,
            ProxyGroupOrigin,
        };

        let mut s = default_app_state();
        let mut p1 = with_id("trojan://pw@1.1.1.1:443#P1", "p1", "g-main");
        let mut p2 = with_id("trojan://pw@1.1.1.1:443#P1", "p2", "g-main"); // duplicate of p1
        p1.meta_mut().id = "p1".into();
        p2.meta_mut().id = "p2".into();
        s.profiles = vec![p1.clone(), p2.clone()];

        let id1 = ProfileIdentity::from_profile(&p1).unwrap();

        let group = ProxyGroup {
            id: "pg1".into(),
            name: "Group 1".into(),
            engine: CoreEngine::Xray,
            origin: ProxyGroupOrigin::User,
            mode: ProxyGroupMode::Manual,
            membership: ProxyGroupMembership::Explicit,
            members: vec![ProxyGroupMember {
                key: "k-p2".into(),
                profile_id: Some("p2".into()),
                identity: id1.clone(),
                source_tag: None,
            }],
            selected_member_key: Some("k-p2".into()),
            singbox_options: None,
        };
        s.proxy_groups = vec![group.clone()];
        s.set_active_profile(Some("p1".into()));

        // Dedup: p1 is active so p1 is kept, p2 is removed and remapped to p1.
        // Group member key and selected_member_key must stay stable, profile_id remapped to "p1".
        apply_mutation(
            &mut s,
            &MutationIntent::DeduplicateProfiles {
                active_id: Some("p1".into()),
                group_id: Some("g-main".into()),
            },
        );
        assert_eq!(s.profiles.len(), 1);
        assert_eq!(s.profiles[0].meta().id, "p1");
        assert_eq!(s.proxy_groups[0].members[0].key, "k-p2");
        assert_eq!(
            s.proxy_groups[0].members[0].profile_id.as_deref(),
            Some("p1")
        );
        assert_eq!(
            s.proxy_groups[0].selected_member_key.as_deref(),
            Some("k-p2")
        );

        // Remove profile: group member retains entry with profile_id=None
        apply_mutation(
            &mut s,
            &MutationIntent::RemoveProfiles {
                ids: vec!["p1".into()],
            },
        );
        assert!(s.profiles.is_empty());
        assert_eq!(s.proxy_groups[0].members[0].profile_id, None);
        assert_eq!(s.proxy_groups[0].members[0].identity, id1);
        assert_eq!(
            s.proxy_groups[0].selected_member_key.as_deref(),
            Some("k-p2")
        );
    }

    #[test]
    fn remove_sub_removes_own_proxy_groups_and_preserves_user_groups() {
        use crate::enums::CoreEngine;
        use crate::proxy_group::{
            ProfileIdentity, ProxyGroup, ProxyGroupMember, ProxyGroupMembership, ProxyGroupMode,
            ProxyGroupOrigin,
        };
        use crate::state::Subscription;

        let mut s = default_app_state();
        let mut p1 = with_id("trojan://pw@1.1.1.1:443#P1", "p1", "g-main");
        p1.meta_mut().sub_id = Some("s1".into());
        s.profiles = vec![p1.clone()];
        let id1 = ProfileIdentity::from_profile(&p1).unwrap();

        s.subscriptions = vec![
            Subscription {
                id: "s1".into(),
                url: "https://s1.example".into(),
                remarks: "Sub 1".into(),
                enabled: true,
                ..default_app_state()
                    .subscriptions
                    .into_iter()
                    .next()
                    .unwrap_or_default()
            },
            Subscription {
                id: "s2".into(),
                url: "https://s2.example".into(),
                remarks: "Sub 2".into(),
                enabled: true,
                ..default_app_state()
                    .subscriptions
                    .into_iter()
                    .next()
                    .unwrap_or_default()
            },
        ];

        // 1. Subscription-origin group belonging to s1
        let sub1_group = ProxyGroup {
            id: "pg-s1-auto".into(),
            name: "Sub 1 Auto".into(),
            engine: CoreEngine::SingBox,
            origin: ProxyGroupOrigin::Subscription {
                sub_id: "s1".into(),
                source_tag: "auto".into(),
            },
            mode: ProxyGroupMode::AutoLatency,
            membership: ProxyGroupMembership::Explicit,
            members: vec![ProxyGroupMember {
                key: "k1".into(),
                profile_id: Some("p1".into()),
                identity: id1.clone(),
                source_tag: Some("auto".into()),
            }],
            selected_member_key: None,
            singbox_options: None,
        };

        // 2. Subscription-origin group belonging to s2
        let sub2_group = ProxyGroup {
            id: "pg-s2-auto".into(),
            name: "Sub 2 Auto".into(),
            engine: CoreEngine::SingBox,
            origin: ProxyGroupOrigin::Subscription {
                sub_id: "s2".into(),
                source_tag: "auto".into(),
            },
            mode: ProxyGroupMode::AutoLatency,
            membership: ProxyGroupMembership::Explicit,
            members: vec![],
            selected_member_key: None,
            singbox_options: None,
        };

        // 3. User group referencing s1 profile
        let user_group = ProxyGroup {
            id: "user-group".into(),
            name: "My Group".into(),
            engine: CoreEngine::SingBox,
            origin: ProxyGroupOrigin::User,
            mode: ProxyGroupMode::Manual,
            membership: ProxyGroupMembership::Explicit,
            members: vec![ProxyGroupMember {
                key: "k1".into(),
                profile_id: Some("p1".into()),
                identity: id1.clone(),
                source_tag: None,
            }],
            selected_member_key: Some("k1".into()),
            singbox_options: None,
        };

        // 4. Dynamic group over s1
        let dyn_group = ProxyGroup {
            id: "dyn-s1".into(),
            name: "Dynamic S1".into(),
            engine: CoreEngine::SingBox,
            origin: ProxyGroupOrigin::User,
            mode: ProxyGroupMode::Manual,
            membership: ProxyGroupMembership::Subscription {
                sub_id: "s1".into(),
                filter: None,
            },
            members: vec![ProxyGroupMember {
                key: "k1".into(),
                profile_id: Some("p1".into()),
                identity: id1.clone(),
                source_tag: None,
            }],
            selected_member_key: None,
            singbox_options: None,
        };

        s.proxy_groups = vec![sub1_group, sub2_group, user_group, dyn_group];

        // Remove subscription s1
        apply_mutation(
            &mut s,
            &MutationIntent::RemoveSub {
                id: "s1".into(),
                delete_group: false,
            },
        );

        // s1's subscription group was removed
        assert!(!s.proxy_groups.iter().any(|g| g.id == "pg-s1-auto"));
        // s2's subscription group was preserved
        assert!(s.proxy_groups.iter().any(|g| g.id == "pg-s2-auto"));
        // user group was preserved, member profile_id set to None, identity kept
        let ug = s
            .proxy_groups
            .iter()
            .find(|g| g.id == "user-group")
            .unwrap();
        assert_eq!(ug.members[0].profile_id, None);
        assert_eq!(ug.members[0].identity, id1);
        // dynamic group over s1 has its dynamic members emptied after normalize
        crate::normalize::normalize_proxy_groups(&mut s);
        let dg = s.proxy_groups.iter().find(|g| g.id == "dyn-s1").unwrap();
        assert!(dg.members.is_empty());
    }

    #[test]
    fn move_profiles_updates_dynamic_folder_groups() {
        use crate::enums::CoreEngine;
        use crate::proxy_group::{
            ProxyGroup, ProxyGroupMembership, ProxyGroupMode, ProxyGroupOrigin,
        };
        use crate::state::Group;

        let mut s = default_app_state();
        s.groups.push(Group {
            id: "f1".into(),
            name: "Folder 1".into(),
            sub_id: None,
        });
        s.groups.push(Group {
            id: "f2".into(),
            name: "Folder 2".into(),
            sub_id: None,
        });

        let mut p1 = with_id("trojan://pw@1.1.1.1:443#P1", "p1", "f1");
        let mut p2 = with_id("trojan://pw@2.2.2.2:443#P2", "p2", "f2");
        p1.meta_mut().group_id = "f1".into();
        p2.meta_mut().group_id = "f2".into();
        s.profiles = vec![p1, p2];

        let dyn_f1 = ProxyGroup {
            id: "dyn-f1".into(),
            name: "Dyn F1".into(),
            engine: CoreEngine::SingBox,
            origin: ProxyGroupOrigin::User,
            mode: ProxyGroupMode::Manual,
            membership: ProxyGroupMembership::Folder {
                folder_id: "f1".into(),
                filter: None,
            },
            members: vec![],
            selected_member_key: None,
            singbox_options: None,
        };
        let dyn_f2 = ProxyGroup {
            id: "dyn-f2".into(),
            name: "Dyn F2".into(),
            engine: CoreEngine::SingBox,
            origin: ProxyGroupOrigin::User,
            mode: ProxyGroupMode::Manual,
            membership: ProxyGroupMembership::Folder {
                folder_id: "f2".into(),
                filter: None,
            },
            members: vec![],
            selected_member_key: None,
            singbox_options: None,
        };
        s.proxy_groups = vec![dyn_f1, dyn_f2];

        // Before move: dyn-f1 has p1, dyn-f2 has p2
        crate::normalize::normalize_proxy_groups(&mut s);
        assert_eq!(s.proxy_groups[0].members.len(), 1);
        assert_eq!(
            s.proxy_groups[0].members[0].profile_id.as_deref(),
            Some("p1")
        );
        assert_eq!(s.proxy_groups[1].members.len(), 1);
        assert_eq!(
            s.proxy_groups[1].members[0].profile_id.as_deref(),
            Some("p2")
        );

        // Move p1 to f2
        apply_mutation(
            &mut s,
            &MutationIntent::MoveProfiles {
                ids: vec!["p1".into()],
                group_id: "f2".into(),
            },
        );

        // Normalize re-derives dynamic members: p1 left f1 and joined f2
        crate::normalize::normalize_proxy_groups(&mut s);
        assert_eq!(s.proxy_groups[0].members.len(), 0);
        assert_eq!(s.proxy_groups[1].members.len(), 2);
    }

    #[test]
    fn clone_subscription_group_creates_explicit_user_group_and_preserves_selection() {
        use crate::enums::CoreEngine;
        use crate::proxy_group::{
            ProfileIdentity, ProxyGroup, ProxyGroupMember, ProxyGroupMembership, ProxyGroupMode,
            ProxyGroupOrigin,
        };

        let mut s = default_app_state();
        let p1 = with_id("trojan://pw@1.1.1.1:443#P1", "p1", "g-main");
        let id1 = ProfileIdentity::from_profile(&p1).unwrap();
        s.profiles = vec![p1];

        let sub_group = ProxyGroup {
            id: "sub-orig".into(),
            name: "Provider Selector".into(),
            engine: CoreEngine::SingBox,
            origin: ProxyGroupOrigin::Subscription {
                sub_id: "s1".into(),
                source_tag: "sel".into(),
            },
            mode: ProxyGroupMode::Manual,
            membership: ProxyGroupMembership::Explicit,
            members: vec![ProxyGroupMember {
                key: "k1".into(),
                profile_id: Some("p1".into()),
                identity: id1,
                source_tag: Some("sel".into()),
            }],
            selected_member_key: Some("k1".into()),
            singbox_options: None,
        };
        s.proxy_groups = vec![sub_group];

        apply_mutation(
            &mut s,
            &MutationIntent::CloneProxyGroup {
                id: "sub-orig".into(),
                new_id: "cloned-user".into(),
                name: "Editable Copy".into(),
            },
        );

        assert_eq!(s.proxy_groups.len(), 2);
        let copy = &s.proxy_groups[1];
        assert_eq!(copy.id, "cloned-user");
        assert_eq!(copy.origin, ProxyGroupOrigin::User);
        assert_eq!(copy.membership, ProxyGroupMembership::Explicit);
        assert_eq!(copy.members.len(), 1);
        assert_eq!(copy.members[0].key, "k1");
        assert_eq!(copy.selected_member_key.as_deref(), Some("k1"));
    }

    #[test]
    fn import_backup_replace_remaps_group_members_and_references_against_retained_profiles() {
        use crate::enums::CoreEngine;
        use crate::proxy_group::{
            ProfileIdentity, ProxyGroup, ProxyGroupMember, ProxyGroupMembership, ProxyGroupMode,
            ProxyGroupOrigin,
        };

        let mut s = base();
        s.subscriptions = vec![subscription(
            "s-curr",
            "https://sub.example/feed",
            Some("g2"),
        )];
        let uri = "trojan://pw@node1.com:443#N1";
        let retained = owned(uri, "p-curr", "g2", "s-curr");
        let mut chained = with_id("trojan://pw@exit.com:443#Exit", "p-exit", "g2");
        chained.meta_mut().via = Some("p-backup".into());
        s.profiles = vec![retained.clone(), chained];

        let mut incoming = with_block(&["rule-1"]);
        incoming.subscriptions = vec![subscription(
            "s-backup",
            "https://sub.example/feed",
            Some("g2"),
        )];
        incoming.active_target = Some(ActiveTarget::profile("p-backup"));
        incoming.routes[0].profiles = vec!["p-backup".into()];
        incoming.routes[0].final_target = RouteTarget::Profile {
            id: "p-backup".into(),
        };
        incoming.rule_blocks[0].rules[0].target = RouteTarget::Profile {
            id: "p-backup".into(),
        };
        incoming.proxy_groups = vec![ProxyGroup {
            id: "pg-sub".into(),
            name: "Sub Group".into(),
            engine: CoreEngine::SingBox,
            origin: ProxyGroupOrigin::Subscription {
                sub_id: "s-backup".into(),
                source_tag: "sel".into(),
            },
            mode: ProxyGroupMode::Manual,
            membership: ProxyGroupMembership::Explicit,
            members: vec![ProxyGroupMember {
                key: "n1".into(),
                profile_id: Some("p-backup".into()),
                identity: ProfileIdentity::from_profile(&retained).unwrap(),
                source_tag: Some("n1".into()),
            }],
            selected_member_key: Some("n1".into()),
            singbox_options: None,
        }];

        apply_mutation(
            &mut s,
            &MutationIntent::ImportBackup {
                incoming: Box::new(incoming),
                mode: ImportMode::Replace,
            },
        );

        assert_eq!(s.profiles[0].meta().sub_id.as_deref(), Some("s-backup"));
        assert_eq!(s.profiles[1].meta().via.as_deref(), Some("p-curr"));
        assert_eq!(
            s.proxy_groups[0].members[0].profile_id.as_deref(),
            Some("p-curr")
        );
        assert_eq!(s.active_target, Some(ActiveTarget::profile("p-curr")));
        assert_eq!(s.routes[0].profiles, vec!["p-curr".to_string()]);
        assert_eq!(
            s.routes[0].final_target,
            RouteTarget::Profile {
                id: "p-curr".into()
            }
        );
        assert_eq!(
            s.rule_blocks[0].rules[0].target,
            RouteTarget::Profile {
                id: "p-curr".into()
            }
        );
    }

    #[test]
    fn import_backup_merge_deduplicates_duplicate_url_subscription_groups_and_repoints() {
        use crate::enums::CoreEngine;
        use crate::proxy_group::{
            ProxyGroup, ProxyGroupMembership, ProxyGroupMode, ProxyGroupOrigin,
        };

        let mut s = base();
        s.subscriptions = vec![subscription(
            "s-curr",
            "https://sub.example/feed",
            Some("g2"),
        )];

        let mut incoming = with_block(&["rule-dup"]);
        incoming.subscriptions = vec![
            subscription("s-b1", "https://sub.example/feed", Some("g2")),
            subscription("s-b2", "https://sub.example/feed", Some("g2")),
        ];
        incoming.proxy_groups = vec![
            ProxyGroup {
                id: "pg-b1".into(),
                name: "Auto 1".into(),
                engine: CoreEngine::SingBox,
                origin: ProxyGroupOrigin::Subscription {
                    sub_id: "s-b1".into(),
                    source_tag: "auto".into(),
                },
                mode: ProxyGroupMode::AutoLatency,
                membership: ProxyGroupMembership::Explicit,
                members: vec![],
                selected_member_key: None,
                singbox_options: None,
            },
            ProxyGroup {
                id: "pg-b2".into(),
                name: "Auto 2".into(),
                engine: CoreEngine::SingBox,
                origin: ProxyGroupOrigin::Subscription {
                    sub_id: "s-b2".into(),
                    source_tag: "auto".into(),
                },
                mode: ProxyGroupMode::AutoLatency,
                membership: ProxyGroupMembership::Explicit,
                members: vec![],
                selected_member_key: None,
                singbox_options: None,
            },
        ];
        incoming.rule_blocks[0].rules[0].target = RouteTarget::ProxyGroup { id: "pg-b2".into() };
        let mut r = crate::route::default_route();
        r.id = "r-dup".into();
        r.proxy_groups = vec!["pg-b1".into(), "pg-b2".into()];
        r.final_target = RouteTarget::ProxyGroup { id: "pg-b2".into() };
        incoming.routes.push(r);

        merge(&mut s, incoming);

        assert_eq!(s.proxy_groups.len(), 1);
        assert_eq!(s.proxy_groups[0].id, "pg-b1");
        assert_eq!(
            s.rule_blocks[0].rules[0].target,
            RouteTarget::ProxyGroup { id: "pg-b1".into() }
        );
        let merged_route = s.routes.iter().find(|r| r.id == "r-dup").unwrap();
        assert_eq!(merged_route.proxy_groups, vec!["pg-b1".to_string()]);
        assert_eq!(
            merged_route.final_target,
            RouteTarget::ProxyGroup { id: "pg-b1".into() }
        );
    }

    #[test]
    fn lowering_group_member_limit_rejects_explicit_truncation_but_allows_dynamic_cap() {
        use crate::enums::CoreEngine;
        use crate::proxy_group::{
            ProfileIdentity, ProxyGroup, ProxyGroupMember, ProxyGroupMembership, ProxyGroupMode,
            ProxyGroupOrigin,
        };

        let mut s = default_app_state();
        let p1 = with_id("trojan://pw@1.1.1.1:443#P1", "p1", "g-main");
        let p2 = with_id("trojan://pw@2.2.2.2:443#P2", "p2", "g-main");
        let p3 = with_id("trojan://pw@3.3.3.3:443#P3", "p3", "g-main");
        s.profiles = vec![p1.clone(), p2.clone(), p3.clone()];

        let explicit = ProxyGroup {
            id: "pg-explicit".into(),
            name: "Explicit".into(),
            engine: CoreEngine::Xray,
            origin: ProxyGroupOrigin::User,
            mode: ProxyGroupMode::Manual,
            membership: ProxyGroupMembership::Explicit,
            members: vec![
                ProxyGroupMember {
                    key: "k1".into(),
                    profile_id: Some("p1".into()),
                    identity: ProfileIdentity::from_profile(&p1).unwrap(),
                    source_tag: None,
                },
                ProxyGroupMember {
                    key: "k2".into(),
                    profile_id: Some("p2".into()),
                    identity: ProfileIdentity::from_profile(&p2).unwrap(),
                    source_tag: None,
                },
                ProxyGroupMember {
                    key: "k3".into(),
                    profile_id: Some("p3".into()),
                    identity: ProfileIdentity::from_profile(&p3).unwrap(),
                    source_tag: None,
                },
            ],
            selected_member_key: Some("k3".into()),
            singbox_options: None,
        };
        s.proxy_groups = vec![explicit];

        let mut lower = s.settings.clone();
        lower.group_member_limit = 2;
        assert_eq!(
            super::apply_mutation(
                &mut s,
                &MutationIntent::SetSettings {
                    settings: Box::new(lower.clone()),
                },
            ),
            Err(ProxyGroupValidationError::MemberCountLimitExceeded)
        );
        assert_eq!(s.settings.group_member_limit(), 256);
        assert_eq!(s.proxy_groups[0].members.len(), 3);
        assert_eq!(s.proxy_groups[0].selected_member_key.as_deref(), Some("k3"));

        // Dynamic groups can still be capped lower by lowering group_member_limit.
        s.proxy_groups[0].membership = ProxyGroupMembership::Folder {
            folder_id: "g-main".into(),
            filter: None,
        };
        apply_mutation(
            &mut s,
            &MutationIntent::SetSettings {
                settings: Box::new(lower),
            },
        );
        crate::normalize::normalize_proxy_groups(&mut s);
        assert_eq!(s.settings.group_member_limit(), 2);
        assert_eq!(s.proxy_groups[0].members.len(), 2);
    }

    #[test]
    fn proxy_group_mutations_propagate_descriptive_validation_errors() {
        use crate::enums::CoreEngine;
        use crate::proxy_group::{
            ProfileIdentity, ProxyGroup, ProxyGroupMember, ProxyGroupMembership, ProxyGroupMode,
            ProxyGroupOrigin,
        };

        let mut s = default_app_state();
        let xray_prof = with_id("trojan://pw@1.1.1.1:443#P1", "p1", "g-main");
        let mut sb_only = parse_share_link("tuic://u:pw@t.ex:443?sni=t.ex", None).unwrap();
        sb_only.meta_mut().id = "p-sb".into();
        s.profiles = vec![xray_prof.clone(), sb_only];
        let id1 = ProfileIdentity::from_profile(&xray_prof).unwrap();

        let valid = ProxyGroup {
            id: "pg1".into(),
            name: "Group".into(),
            engine: CoreEngine::Xray,
            origin: ProxyGroupOrigin::User,
            mode: ProxyGroupMode::Manual,
            membership: ProxyGroupMembership::Explicit,
            members: vec![ProxyGroupMember {
                key: "k1".into(),
                profile_id: Some("p1".into()),
                identity: id1.clone(),
                source_tag: None,
            }],
            selected_member_key: Some("k1".into()),
            singbox_options: None,
        };
        apply_mutation(
            &mut s,
            &MutationIntent::AddProxyGroup {
                group: Box::new(valid.clone()),
            },
        );

        let mut bad_update = valid.clone();
        bad_update.members[0].profile_id = Some("missing".into());
        assert_eq!(
            super::apply_mutation(
                &mut s,
                &MutationIntent::UpdateProxyGroup {
                    group: Box::new(bad_update),
                },
            ),
            Err(ProxyGroupValidationError::MemberProfileNotFound(
                "missing".into()
            ))
        );

        let sb_identity = ProfileIdentity::from_profile(&s.profiles[1]).unwrap();
        assert_eq!(
            super::apply_mutation(
                &mut s,
                &MutationIntent::SetProxyGroupMembers {
                    id: "pg1".into(),
                    members: vec![ProxyGroupMember {
                        key: "k-sb".into(),
                        profile_id: Some("p-sb".into()),
                        identity: sb_identity,
                        source_tag: None,
                    }],
                },
            ),
            Err(ProxyGroupValidationError::MemberEngineMismatch {
                profile_id: "p-sb".into(),
                group_engine: CoreEngine::Xray,
            })
        );
        assert_eq!(s.proxy_groups[0].members[0].key, "k1");
    }

    #[test]
    fn orphaned_subscription_proxy_group_is_repairable_and_deletable() {
        use crate::enums::CoreEngine;
        use crate::proxy_group::{
            ProxyGroup, ProxyGroupMembership, ProxyGroupMode, ProxyGroupOrigin,
        };

        let mut s = default_app_state();
        s.proxy_groups = vec![ProxyGroup {
            id: "pg-orphan".into(),
            name: "Orphan".into(),
            engine: CoreEngine::SingBox,
            origin: ProxyGroupOrigin::Subscription {
                sub_id: "missing-sub".into(),
                source_tag: "auto".into(),
            },
            mode: ProxyGroupMode::AutoLatency,
            membership: ProxyGroupMembership::Explicit,
            members: vec![],
            selected_member_key: None,
            singbox_options: None,
        }];

        let mut edited = s.proxy_groups[0].clone();
        edited.name = "Repaired".into();
        apply_mutation(
            &mut s,
            &MutationIntent::UpdateProxyGroup {
                group: Box::new(edited),
            },
        );
        assert_eq!(s.proxy_groups[0].origin, ProxyGroupOrigin::User);
        assert_eq!(s.proxy_groups[0].name, "Repaired");

        s.proxy_groups[0].origin = ProxyGroupOrigin::Subscription {
            sub_id: "missing-sub".into(),
            source_tag: "auto".into(),
        };
        apply_mutation(
            &mut s,
            &MutationIntent::RemoveProxyGroup {
                id: "pg-orphan".into(),
            },
        );
        assert!(s.proxy_groups.is_empty());
    }
}
