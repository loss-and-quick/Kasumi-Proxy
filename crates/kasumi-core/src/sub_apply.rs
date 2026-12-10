//! Pure subscription-apply logic, shared by the UI (manual update) and the
//! daemon (headless auto-update). No I/O — a function of its inputs, so both
//! consumers apply identically.

use std::collections::{HashMap, HashSet};

use fancy_regex::Regex;

use crate::custom_sanitize::{differs_only_in_reality_pick, provider_outbounds_identity};
use crate::enums::Security;
use crate::profile::{CustomOrigin, Profile};
use crate::state::{AppState, BASE_GROUP_ID, Subscription};

/// A compiled profile filter (a leading `(?i)` selects case-insensitive).
#[derive(Debug)]
pub struct ProfileFilter(Option<Regex>);

impl ProfileFilter {
    /// True when no regex is in force — either the filter was empty or it failed to
    /// compile. Paired with a non-empty source string, this flags a broken filter.
    pub fn is_unfiltered(&self) -> bool {
        self.0.is_none()
    }
}

/// Parse a subscription's profile filter (`None`/invalid → match-all).
///
/// Uses `fancy_regex` (backtracking) rather than the `regex` crate so that
/// lookahead/backreference filters compile and match as written. Real
/// subscriptions commonly use a negative lookahead to drop expiry/notice
/// pseudo-nodes (e.g. `(?i)^(?!.*(expire|官网)).*`); under the linear `regex`
/// engine that pattern fails to compile and silently matches everything.
pub fn profile_filter_regex(filter: &str) -> ProfileFilter {
    let trimmed = filter.trim();
    if trimmed.is_empty() {
        return ProfileFilter(None);
    }
    // A leading `(?i)` selects case-insensitive for the whole pattern; strip and
    // re-prepend it as an inline flag so it applies even after the prefix split.
    let (source, ci) = match trimmed.strip_prefix("(?i)") {
        Some(rest) => (rest, true),
        None => (trimmed, false),
    };
    let pattern = if ci {
        format!("(?i){source}")
    } else {
        source.to_string()
    };
    ProfileFilter(Regex::new(&pattern).ok())
}

/// Compile a subscription filter, rejecting a non-empty pattern that does not
/// compile so a typo never silently imports the whole subscription.
pub fn compile_subscription_filter(filter: &str) -> Result<ProfileFilter, String> {
    let compiled = profile_filter_regex(filter);
    if !filter.trim().is_empty() && compiled.is_unfiltered() {
        return Err("invalid profile filter".into());
    }
    Ok(compiled)
}

/// Validate whether a filter string compiles under the linear `regex` engine using
/// the same syntax rules as `profile_filter_regex` (including `(?i)` flag prefix).
pub fn validate_filter_regex(filter: &str) -> bool {
    let trimmed = filter.trim();
    if trimmed.is_empty() {
        return true;
    }
    let (source, ci) = match trimmed.strip_prefix("(?i)") {
        Some(rest) => (rest, true),
        None => (trimmed, false),
    };
    let pattern = if ci {
        format!("(?i){source}")
    } else {
        source.to_string()
    };
    Regex::new(&pattern).is_ok()
}

/// Lower-cased searchable haystack used by name/host filters.
fn profile_search_text(p: &Profile) -> String {
    let mut parts: Vec<String> = vec![p.meta().remarks.clone(), wire(&p.protocol())];
    if p.endpoint().is_some() {
        parts.push(p.address().to_string());
        parts.push(p.port().map(|x| x.to_string()).unwrap_or_default());
    }
    if let Some(t) = p.transport() {
        parts.push(wire(&t.network()));
        parts.push(t.host().to_string());
        parts.push(t.path().to_string());
    }
    if let Some(tls) = p.tls() {
        parts.push(wire(&tls.security));
        parts.push(tls.sni.clone());
    }
    parts
        .into_iter()
        .filter(|x| !x.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase()
}

fn wire<T: serde::Serialize>(v: &T) -> String {
    serde_json::to_value(v)
        .ok()
        .and_then(|x| x.as_str().map(str::to_string))
        .unwrap_or_default()
}

pub fn profile_matches_filter(profile: &Profile, filter: &ProfileFilter) -> bool {
    let Some(re) = &filter.0 else {
        return true;
    };
    let haystack = format!(
        "{} {} {}",
        profile_search_text(profile),
        profile.uuid().unwrap_or(""),
        profile.password().unwrap_or(""),
    );
    re.is_match(&haystack).unwrap_or(false)
}

/// Same endpoint identity: protocol + address + port + name, or for a provider's
/// Xray config the same outbounds. Lets the active selection survive a refresh
/// that re-creates ids.
pub fn same_profile_identity(a: &Profile, b: &Profile) -> bool {
    match (provider_config_identity(a), provider_config_identity(b)) {
        (None, None) => {
            a.protocol() == b.protocol()
                && a.address() == b.address()
                && a.port() == b.port()
                && a.meta().remarks == b.meta().remarks
        }
        (Some(Some(x)), Some(Some(y))) => x == y,
        _ => false,
    }
}

/// `None` for every profile but a provider's Custom; that one has no endpoint of
/// its own, so it is known by its outbounds.
fn provider_config_identity(p: &Profile) -> Option<Option<String>> {
    match p {
        Profile::Custom(c) if c.origin == CustomOrigin::Provider => {
            Some(provider_outbounds_identity(&c.raw))
        }
        _ => None,
    }
}

fn profile_dedup_key(p: &Profile) -> String {
    let mut v = serde_json::to_value(p).expect("profile serializes");
    if let Some(meta) = v.get_mut("meta").and_then(|m| m.as_object_mut()) {
        for k in ["id", "remarks", "subId", "groupId", "coreType", "via"] {
            meta.remove(k);
        }
    }
    v.to_string()
}

/// Drop duplicate endpoints, keeping the first (or the active one).
pub fn deduplicate_profiles(
    profiles: &[Profile],
    active_id: Option<&str>,
) -> (Vec<Profile>, usize) {
    let (kept, replaced) = deduplicate_profiles_with_map(profiles, active_id);
    let removed = profiles.len() - kept.len();
    debug_assert_eq!(removed, replaced.len());
    (kept, removed)
}

/// [`deduplicate_profiles`] plus the re-creation map: for every dropped copy, the id
/// of the copy that stayed. Two profiles are copies by [`profile_dedup_key`], so this
/// is the only exact answer to "what replaced the profile you dropped" — remarks and
/// other meta may differ between the copies.
pub fn deduplicate_profiles_with_map(
    profiles: &[Profile],
    active_id: Option<&str>,
) -> (Vec<Profile>, HashMap<String, String>) {
    let mut seen: HashMap<String, String> = HashMap::new(); // key -> kept profile id
    for p in profiles {
        let key = profile_dedup_key(p);
        let is_active = active_id == Some(p.meta().id.as_str());
        if !seen.contains_key(&key) || is_active {
            seen.insert(key, p.meta().id.clone());
        }
    }
    let kept: Vec<Profile> = profiles
        .iter()
        .filter(|p| {
            seen.get(&profile_dedup_key(p)).map(String::as_str) == Some(p.meta().id.as_str())
        })
        .cloned()
        .collect();
    let replaced: HashMap<String, String> = profiles
        .iter()
        .filter(|p| {
            seen.get(&profile_dedup_key(p)).map(String::as_str) != Some(p.meta().id.as_str())
        })
        .map(|p| {
            let kept_id = seen[&profile_dedup_key(p)].clone();
            (p.meta().id.clone(), kept_id)
        })
        .collect();
    (kept, replaced)
}

/// Group selector sent by the frontend "All profiles" view for manual dedup.
pub const DEDUP_ALL_GROUPS_SENTINEL: &str = "all";

/// Which profiles a scoped dedup compares. Making this explicit at the call site
/// avoids the old `Option<&str>` trap where `None` silently meant "every group",
/// which is wrong for a subscription that simply has no explicit group id (its
/// profiles live in the base group).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DedupScope<'a> {
    /// Only profiles whose `group_id` equals this value.
    Group(&'a str),
    /// Every profile in the state.
    All,
}

impl<'a> DedupScope<'a> {
    /// Scope for the manual "remove duplicates" action. The frontend sends
    /// [`DEDUP_ALL_GROUPS_SENTINEL`] for the All view; a real group id scopes to
    /// that group only.
    pub fn for_manual_dedup(group_id: Option<&'a str>) -> Self {
        match group_id {
            Some(DEDUP_ALL_GROUPS_SENTINEL) | None => Self::All,
            Some(g) => Self::Group(g),
        }
    }

    /// The dedup scope for a subscription: its own group, or the base group when
    /// it has none. A groupless subscription's profiles are stamped into the base
    /// group, so scoping to `All` would wrongly dedup copies in unrelated groups.
    pub fn for_subscription_group(group_id: Option<&'a str>) -> Self {
        Self::Group(group_id.unwrap_or(BASE_GROUP_ID))
    }
}

/// Dedup only within `scope`, keeping profiles outside the scope untouched.
/// Returns the surviving profiles and the ids that were dropped.
pub fn deduplicate_profiles_scoped(
    profiles: &[Profile],
    active_id: Option<&str>,
    scope: DedupScope<'_>,
) -> (Vec<Profile>, HashSet<String>) {
    let (kept, replaced) = deduplicate_profiles_scoped_with_map(profiles, active_id, scope);
    (kept, replaced.into_keys().collect())
}

/// [`deduplicate_profiles_scoped`] plus the re-creation map (see
/// [`deduplicate_profiles_with_map`]): every dropped id and the copy that stayed.
pub fn deduplicate_profiles_scoped_with_map(
    profiles: &[Profile],
    active_id: Option<&str>,
    scope: DedupScope<'_>,
) -> (Vec<Profile>, HashMap<String, String>) {
    let affected: Vec<Profile> = match scope {
        DedupScope::All => profiles.to_vec(),
        DedupScope::Group(g) => profiles
            .iter()
            .filter(|p| p.meta().group_id == g)
            .cloned()
            .collect(),
    };
    let (kept_affected, replaced) = deduplicate_profiles_with_map(&affected, active_id);
    let kept_ids: HashSet<&str> = kept_affected.iter().map(|p| p.meta().id.as_str()).collect();
    debug_assert!(
        affected
            .iter()
            .all(|p| kept_ids.contains(p.meta().id.as_str()) || replaced.contains_key(&p.meta().id))
    );
    let kept = profiles
        .iter()
        .filter(|p| !replaced.contains_key(&p.meta().id))
        .cloned()
        .collect();
    (kept, replaced)
}

/// Remove a subscription's profiles, preserving any manually moved to another group.
pub fn remove_profiles_by_sub_id(
    profiles: &[Profile],
    sub_id: &str,
    sub_group_id: Option<&str>,
) -> Vec<Profile> {
    profiles
        .iter()
        .filter(|p| !owned_by_sub(p, sub_id, sub_group_id))
        .cloned()
        .collect()
}

/// `p` came from `sub_id` and still sits in its effective group (`None` is
/// [`BASE_GROUP_ID`]); one the user moved elsewhere is theirs.
pub fn owned_by_sub(p: &Profile, sub_id: &str, sub_group_id: Option<&str>) -> bool {
    let m = p.meta();
    m.sub_id.as_deref() == Some(sub_id) && m.group_id == sub_group_id.unwrap_or(BASE_GROUP_ID)
}

/// Whether the active profile, or any hop its `via` chain dials through, comes from
/// `sub_id`: the running core is affected by a refresh even when the selection
/// itself belongs to someone else. Cycle-safe, like [`crate::chain::chain_hops`].
pub fn active_chain_uses_sub(
    profiles: &[Profile],
    active_id: Option<&str>,
    sub_id: &str,
    sub_group_id: Option<&str>,
) -> bool {
    let mut cur = active_id;
    let mut seen = HashSet::new();
    while let Some(id) = cur {
        if !seen.insert(id) {
            break;
        }
        let Some(p) = profiles.iter().find(|p| p.meta().id == id) else {
            break;
        };
        if owned_by_sub(p, sub_id, sub_group_id) {
            return true;
        }
        cur = p.meta().via.as_deref();
    }
    false
}

/// Move a subscription's profiles from `old_group` to `new_group` in place,
/// returning how many moved. Profiles manually dragged to a *third* group are
/// left untouched — only the ones still in the subscription's previous target
/// group follow it to the new one. Pure: no I/O.
pub fn migrate_profiles_to_new_group(
    profiles: &mut [Profile],
    sub_id: &str,
    old_group: &str,
    new_group: &str,
) -> usize {
    let mut moved = 0;
    for p in profiles.iter_mut() {
        if p.meta().sub_id.as_deref() == Some(sub_id) && p.meta().group_id == old_group {
            p.meta_mut().group_id = new_group.to_string();
            moved += 1;
        }
    }
    moved
}

/// Filter a freshly fetched batch and stamp each with the subscription's id/group.
pub fn map_fetched_subscription_profiles(
    fresh_raw: &[Profile],
    sub: &Subscription,
    filter: &ProfileFilter,
) -> Vec<Profile> {
    fresh_raw
        .iter()
        .filter(|p| profile_matches_filter(p, filter))
        .cloned()
        .map(|mut p| {
            let m = p.meta_mut();
            m.sub_id = Some(sub.id.clone());
            m.group_id = sub.group_id.as_deref().unwrap_or(BASE_GROUP_ID).to_string();
            p
        })
        .collect()
}

/// Compile the subscription's filter and map fresh profiles into its group.
/// Rejects an invalid non-empty filter so a typo never silently imports the whole
/// subscription.
pub fn map_subscription_profiles(
    sub: &Subscription,
    fresh_raw: &[Profile],
) -> Result<Vec<Profile>, String> {
    let filter = compile_subscription_filter(&sub.filter)?;
    Ok(map_fetched_subscription_profiles(fresh_raw, sub, &filter))
}

/// Apply the shared safety filters to mapped subscription profiles: drop
/// protocols the target cannot run (when requested) and drop provider-owned
/// custom configs when the subscription is not allowed to keep them.
pub fn apply_profile_safety_filters(
    profiles: &mut Vec<Profile>,
    unavailable_protocols: &[crate::profile::Protocol],
    withhold_unavailable: bool,
    allow_provider_configs: bool,
) {
    if withhold_unavailable && !unavailable_protocols.is_empty() {
        profiles.retain(|p| !unavailable_protocols.contains(&p.protocol()));
    }
    if !allow_provider_configs {
        profiles.retain(|p| !provider_config_profile(p));
    }
}

/// Whether `p` is a provider's whole Xray config — the kind `sub_id` may only keep
/// while its `allow_provider_configs` permission is on.
pub fn provider_config_profile(p: &Profile) -> bool {
    matches!(p, Profile::Custom(c) if c.origin == CustomOrigin::Provider)
}

/// Point every `via` whose hop the dedup dropped at the copy that stayed, by the map
/// [`deduplicate_profiles_scoped_with_map`] returns — the exact answer, since two
/// copies may differ in remarks or other meta. A hop the map doesn't know is dropped,
/// as [`crate::chain::fixup_dangling_via`] would do.
pub fn repoint_dropped_via(profiles: &mut [Profile], replaced: &HashMap<String, String>) {
    if replaced.is_empty() {
        return;
    }
    let alive: HashSet<&str> = profiles.iter().map(|p| p.meta().id.as_str()).collect();
    let next: Vec<Option<String>> = profiles
        .iter()
        .map(|p| {
            let via = p.meta().via.clone()?;
            if alive.contains(via.as_str()) {
                return Some(via);
            }
            replaced
                .get(&via)
                .filter(|kept| **kept != p.meta().id)
                .cloned()
        })
        .collect();
    for (p, via) in profiles.iter_mut().zip(next) {
        p.meta_mut().via = via;
    }
}

/// Dedup profiles in `scope` and repoint every surviving reference to a dropped copy
/// at the copy that stayed. The replacement map is the dedup's own answer, so two
/// copies that differ only in meta still resolve to the right survivor. A no-op when
/// nothing was deduplicated.
pub fn dedup_profiles_in_state(
    state: &mut AppState,
    active_id: Option<&str>,
    scope: DedupScope<'_>,
) {
    let (kept, replaced) = deduplicate_profiles_scoped_with_map(&state.profiles, active_id, scope);
    if replaced.is_empty() {
        return;
    }
    // Capture each destination's profile-aware reading BEFORE the dropped
    // profiles leave the state: after deletion, a legacy tag naming a dropped
    // profile (`group:p`, `active`) would classify as a group/active target
    // instead of the profile it named.
    let profile_ids_before: std::collections::HashSet<String> =
        state.profiles.iter().map(|p| p.meta().id.clone()).collect();
    let effective = |typed: &Option<crate::proxy_group::RouteTarget>, legacy: &str| {
        typed
            .clone()
            .unwrap_or_else(|| crate::proxy_group::derived_target(&profile_ids_before, legacy))
    };
    let route_dests: Vec<crate::proxy_group::RouteTarget> = state
        .routes
        .iter()
        .map(|r| effective(&r.final_target, &r.final_outbound))
        .collect();
    let rule_dests: Vec<crate::proxy_group::RouteTarget> = state
        .rule_blocks
        .iter()
        .flat_map(|b| b.rules.iter())
        .chain(state.routing_rules.iter())
        .map(|rule| effective(&rule.target, &rule.outbound_tag))
        .collect();
    state.profiles = kept;
    repoint_dropped_profile_refs(state, &replaced, &route_dests, &rule_dests);
}

/// Repoint every profile-id reference in `state` that names a dropped duplicate to
/// the surviving copy named by `replaced` (dropped id -> kept id).
///
/// This covers every place an `AppState` can name a profile id: profile `via`
/// chain links, route profile pins (`routes[*].profiles`), route `final_outbound`,
/// rule-block rule `outbound_tag`s, legacy flat `routing_rules[*].outbound_tag`s,
/// and `active_id`.
///
/// Precedence for route profile pins: when a dropped duplicate is pinned but its
/// surviving copy is already pinned somewhere in any route, the survivor's own pin
/// wins and the duplicate's pin is dropped. This keeps a single route ownership for
/// the survivor instead of creating two routes pointing at the same profile. When
/// the survivor is not pinned anywhere, the duplicate's pin is moved to the
/// survivor.
pub fn repoint_dropped_profile_refs(
    state: &mut AppState,
    replaced: &HashMap<String, String>,
    route_dests: &[crate::proxy_group::RouteTarget],
    rule_dests: &[crate::proxy_group::RouteTarget],
) {
    if replaced.is_empty() {
        return;
    }

    repoint_dropped_via(&mut state.profiles, replaced);

    if let Some(id) = state.active_id.as_deref()
        && let Some(kept) = replaced.get(id)
    {
        state.active_id = Some(kept.clone());
    }

    // A survivor that is already pinned keeps its own pin; a dropped copy's pin only
    // moves to the survivor when the survivor is not pinned anywhere yet.
    let survivor_already_pinned: HashSet<String> = state
        .routes
        .iter()
        .flat_map(|r| r.profiles.iter())
        .filter(|id| !replaced.contains_key(id.as_str()))
        .cloned()
        .collect();
    let mut emitted: HashSet<String> = HashSet::new();
    for route in &mut state.routes {
        let mut next = Vec::with_capacity(route.profiles.len());
        for id in std::mem::take(&mut route.profiles) {
            if let Some(kept) = replaced.get(&id) {
                if survivor_already_pinned.contains(kept) || !emitted.insert(kept.clone()) {
                    continue;
                }
                next.push(kept.clone());
            } else if emitted.insert(id.clone()) {
                next.push(id);
            }
            // else: duplicate pin, drop.
        }
        route.profiles = next;
    }

    // Repoint only destinations captured (before deletion) as naming a dropped
    // profile: an explicitly typed group destination survives even when a
    // dropped profile id equals its tag, and a repointed profile updates its
    // typed target and legacy projection together so write fixup cannot
    // resurrect the drop.
    for (route, dest) in state.routes.iter_mut().zip(route_dests.iter()) {
        if let crate::proxy_group::RouteTarget::Profile { id } = dest
            && let Some(kept) = replaced.get(id)
        {
            route.set_final_target(crate::proxy_group::RouteTarget::profile(kept.clone()));
        }
    }

    let mut all_rules: Vec<&mut crate::state::RoutingRule> = state
        .rule_blocks
        .iter_mut()
        .flat_map(|b| b.rules.iter_mut())
        .chain(state.routing_rules.iter_mut())
        .collect();
    for (rule, dest) in all_rules.iter_mut().zip(rule_dests.iter()) {
        if let crate::proxy_group::RouteTarget::Profile { id } = dest
            && let Some(kept) = replaced.get(id)
        {
            rule.outbound_tag = kept.clone();
            rule.target = Some(crate::proxy_group::RouteTarget::profile(kept.clone()));
        }
    }

    crate::proxy_group::repoint_members_after_dedup(
        &mut state.proxy_groups,
        &state.profiles,
        replaced,
    );
    if let Some(crate::proxy_group::ActiveTarget::Profile { id }) = &state.active_target
        && let Some(kept) = replaced.get(id)
    {
        state.active_target = Some(crate::proxy_group::ActiveTarget::profile(kept.clone()));
        state.active_id = Some(kept.clone());
    }
}

#[cfg(test)]
thread_local! {
    /// How many times this thread resolved a refresh map; a test reads it to hold the
    /// apply to one resolution.
    static RESOLUTIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Re-resolve the active id after a subscription refresh (exact identity, else
/// same-name fallback so the selection follows an endpoint change).
pub fn next_active_id_after_subscription_update(
    profiles: &[Profile],
    active_id: Option<&str>,
    sub_id: &str,
    sub_group_id: Option<&str>,
    fresh_mapped: &[Profile],
) -> Option<String> {
    refreshed_id(profiles, active_id?, sub_id, sub_group_id, fresh_mapped)
}

/// Where every reference into `sub_id`'s profiles points once the fetch re-created
/// them: each old profile is matched to at most one fresh one, and each fresh one is
/// claimed at most once. The tiers are resolved for every old profile before the next
/// tier, so a configuration-equivalent replacement always wins over a name-only one,
/// and two old profiles never end up on the same replacement. Old profiles the
/// subscription doesn't own keep their id.
pub fn refreshed_ids(
    profiles: &[Profile],
    sub_id: &str,
    sub_group_id: Option<&str>,
    fresh_mapped: &[Profile],
) -> HashMap<String, Option<String>> {
    #[cfg(test)]
    RESOLUTIONS.with(|c| c.set(c.get() + 1));
    let mut resolved: HashMap<String, Option<String>> = profiles
        .iter()
        .map(|p| {
            let id = p.meta().id.clone();
            (id.clone(), Some(id))
        })
        .collect();
    let owned: Vec<&Profile> = profiles
        .iter()
        .filter(|p| owned_by_sub(p, sub_id, sub_group_id))
        .collect();
    let mut claimed = vec![false; fresh_mapped.len()];
    let mut pending: Vec<&Profile> = owned.clone();
    for tier in 0..=2u8 {
        let mut left = Vec::with_capacity(pending.len());
        for old in pending {
            let found = fresh_mapped
                .iter()
                .enumerate()
                .find(|(i, fresh)| !claimed[*i] && match_tier(old, fresh) == Some(tier));
            match found {
                Some((i, fresh)) => {
                    claimed[i] = true;
                    resolved.insert(old.meta().id.clone(), Some(fresh.meta().id.clone()));
                }
                None => left.push(old),
            }
        }
        pending = left;
        if pending.is_empty() {
            return resolved;
        }
    }
    for old in pending {
        resolved.insert(old.meta().id.clone(), None);
    }
    resolved
}

/// How closely one of `sub_id`'s old profiles resembles a fresh one: the whole
/// configuration, then the endpoint and name, then only the name.
fn match_tier(old: &Profile, fresh: &Profile) -> Option<u8> {
    if same_profile_config(old, fresh) {
        return Some(0);
    }
    if same_profile_identity(old, fresh) {
        return Some(1);
    }
    (old.protocol() == fresh.protocol() && old.meta().remarks == fresh.meta().remarks).then_some(2)
}

/// Same configuration: equal apart from the meta that only says where the profile
/// sits and what it is called by the app (its id, group, subscription and chain).
fn same_profile_config(a: &Profile, b: &Profile) -> bool {
    let strip = |p: &Profile| {
        let mut p = p.clone();
        let m = p.meta_mut();
        m.id.clear();
        m.group_id.clear();
        m.sub_id = None;
        m.via = None;
        p
    };
    strip(a) == strip(b)
}

/// One id's answer from a [`refreshed_ids`] map: the replacement it was given, or the
/// id itself when the map doesn't know it (a reference outside `profiles`).
fn refreshed_value(refreshed: &HashMap<String, Option<String>>, id: &str) -> Option<String> {
    refreshed
        .get(id)
        .cloned()
        .unwrap_or_else(|| Some(id.to_string()))
}

/// Where a reference to profile `id` points after `sub_id`'s profiles were
/// re-created with new ids: unchanged when `id` isn't owned by `sub_id`, else the
/// refreshed profile the shared [`refreshed_ids`] resolution hands it, else `None`.
pub fn refreshed_id(
    profiles: &[Profile],
    id: &str,
    sub_id: &str,
    sub_group_id: Option<&str>,
    fresh_mapped: &[Profile],
) -> Option<String> {
    refreshed_value(
        &refreshed_ids(profiles, sub_id, sub_group_id, fresh_mapped),
        id,
    )
}

pub struct SubApplyResult {
    pub profiles: Vec<Profile>,
    pub subscriptions: Vec<Subscription>,
    pub active_id: Option<String>,
    /// The pre-update active profile belonged to this subscription.
    pub active_affected: bool,
}

/// Apply one fetched-and-mapped subscription body to the current state.
///
/// This is the *fetch* path's profile reconciliation (read-modify-write under the
/// lifecycle lock). The *save* path has its own counterpart — the `UpsertSub` arm of
/// [`crate::mutate::apply_mutation`], which keeps a sub's profiles with its group when
/// a plain edit (no fetch) changes `group_id` (via [`migrate_profiles_to_new_group`]).
/// Two mechanisms by design: a save never goes through here, and a fetch never goes
/// through `apply_mutation`.
pub fn apply_subscription_profiles(
    profiles: &[Profile],
    subscriptions: &[Subscription],
    active_id: Option<&str>,
    sub: &Subscription,
    fresh_mapped: &[Profile],
    fetched_at: &str,
) -> SubApplyResult {
    let old_active = profiles
        .iter()
        .find(|p| Some(p.meta().id.as_str()) == active_id)
        .filter(|p| owned_by_sub(p, &sub.id, sub.group_id.as_deref()));
    // A hop the active profile's chain dials through is enough: the running core
    // then depends on this subscription's profiles as much as on the selection.
    let active_affected =
        active_chain_uses_sub(profiles, active_id, &sub.id, sub.group_id.as_deref());
    // One resolution for the whole apply: the selection and every chain reference are
    // the same question asked of the same batch, and resolving it repeatedly could
    // answer differently for a reference that the active id already claimed.
    let refreshed = refreshed_ids(profiles, &sub.id, sub.group_id.as_deref(), fresh_mapped);
    let next_active = active_id.and_then(|id| refreshed_value(&refreshed, id));

    // A share link carries no chain, so a refreshed profile keeps the `via` the
    // user gave its previous copy; then every `via` into this subscription follows
    // its hop to the hop's new id (or is dropped when the hop is gone).
    let target_group = sub.group_id.as_deref().unwrap_or(BASE_GROUP_ID);
    let mut fresh: Vec<Profile> = fresh_mapped.to_vec();
    for f in &mut fresh {
        let m = f.meta_mut();
        m.sub_id = Some(sub.id.clone());
        m.group_id = target_group.to_string();
        if let Some(old) = profiles.iter().find(|p| {
            owned_by_sub(p, &sub.id, sub.group_id.as_deref()) && same_profile_identity(p, f)
        }) {
            f.meta_mut().via = old.meta().via.clone();
        }
        if let Some(old) = old_active
            && next_active.as_deref() == Some(f.meta().id.as_str())
        {
            keep_reality_pick(old, f);
        }
    }
    let mut new_profiles = remove_profiles_by_sub_id(profiles, &sub.id, sub.group_id.as_deref());
    new_profiles.extend(fresh);
    for p in &mut new_profiles {
        if let Some(via) = p.meta().via.clone() {
            p.meta_mut().via = refreshed_value(&refreshed, &via);
        }
    }

    let new_subs = subscriptions
        .iter()
        .map(|x| {
            if x.id == sub.id {
                let mut x = x.clone();
                x.last_updated = fetched_at.to_string();
                x.count = fresh_mapped.len() as i64;
                x.last_error = None;
                x.last_error_kind = None;
                x
            } else {
                x.clone()
            }
        })
        .collect();

    SubApplyResult {
        profiles: new_profiles,
        subscriptions: new_subs,
        active_id: next_active,
        active_affected,
    }
}

/// Providers hand out a REALITY `sni` and `sid` from a pool on every request. The
/// active profile keeps the pair it runs with when nothing else changed, so a
/// refresh does not restart the core over a value that was equally valid before.
fn keep_reality_pick(old: &Profile, fresh: &mut Profile) {
    let mut kept = fresh.clone();
    if !take_reality_pick(old, &mut kept) {
        return;
    }
    kept.meta_mut().id.clone_from(&old.meta().id);
    if kept == *old {
        kept.meta_mut().id.clone_from(&fresh.meta().id);
        *fresh = kept;
    }
}

/// Copy `old`'s REALITY pick into `fresh`; false when there is none to copy.
fn take_reality_pick(old: &Profile, fresh: &mut Profile) -> bool {
    if let (Profile::Custom(o), Profile::Custom(f)) = (old, &mut *fresh) {
        // A provider config carries its picks inside the JSON, so it is kept whole.
        if !differs_only_in_reality_pick(&o.raw, &f.raw) {
            return false;
        }
        f.raw.clone_from(&o.raw);
        return true;
    }
    let (Some(o), Some(f)) = (old.tls(), fresh.tls_mut()) else {
        return false;
    };
    if o.security != Security::Reality || f.security != Security::Reality {
        return false;
    }
    f.sni.clone_from(&o.sni);
    f.short_id.clone_from(&o.short_id);
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::share::parse_share_link;

    fn p(uri: &str) -> Profile {
        parse_share_link(uri, None).unwrap()
    }

    #[test]
    fn filter_validation_syntax() {
        assert!(validate_filter_regex(""));
        assert!(validate_filter_regex("   "));
        assert!(validate_filter_regex("de|nl|fr"));
        assert!(validate_filter_regex("(?i)germany"));
        assert!(!validate_filter_regex("[a-z"));
        assert!(!validate_filter_regex("(?i)[a-z"));
    }

    #[test]
    fn filter_case_insensitive_and_haystack() {
        let prof = p("vless://11111111-1111-1111-1111-111111111111@de.ex:443?type=tcp#DE Node");
        assert!(profile_matches_filter(
            &prof,
            &profile_filter_regex("(?i)de node")
        ));
        assert!(profile_matches_filter(
            &prof,
            &profile_filter_regex("de\\.ex")
        ));
        assert!(!profile_matches_filter(
            &prof,
            &profile_filter_regex("^NL$")
        ));
        // empty / invalid → match all
        assert!(profile_matches_filter(&prof, &profile_filter_regex("")));
        assert!(profile_matches_filter(&prof, &profile_filter_regex("(")));
    }

    #[test]
    fn filter_supports_js_lookahead() {
        // A negative-lookahead exclude filter (valid JS RegExp) must compile and
        // actually filter — the linear `regex` engine would reject it and degrade
        // to match-all, importing the very nodes the user meant to drop.
        let keep = p("vless://11111111-1111-1111-1111-111111111111@de.ex:443?type=tcp#DE Premium");
        let drop =
            p("vless://11111111-1111-1111-1111-111111111111@x.ex:443?type=tcp#Expire 2026-01-01");
        let filter = profile_filter_regex("(?i)^(?!.*expire).*");
        assert!(!filter.is_unfiltered(), "lookahead filter must compile");
        assert!(profile_matches_filter(&keep, &filter));
        assert!(!profile_matches_filter(&drop, &filter));
    }

    #[test]
    fn dedup_keeps_first_or_active() {
        let mut a = p("trojan://pw@ex.com:443#A");
        let mut b = p("trojan://pw@ex.com:443#B"); // same endpoint+secret → dup of a
        let c = p("trojan://pw@other.com:443#C");
        a.meta_mut().id = "a".into();
        b.meta_mut().id = "b".into();
        let (kept, removed) = deduplicate_profiles(&[a.clone(), b.clone(), c.clone()], None);
        assert_eq!(removed, 1);
        let kept_ids: Vec<String> = kept.iter().map(|x| x.meta().id.clone()).collect();
        assert_eq!(kept_ids, vec!["a".to_string(), c.meta().id.clone()]);
        // active dup wins
        let (kept2, _) = deduplicate_profiles(&[a, b], Some("b"));
        assert_eq!(kept2[0].meta().id, "b");
    }

    #[test]
    fn dedup_distinguishes_transport_variants_on_one_endpoint() {
        let host = "node.example.net";
        let uid = "11111111-1111-1111-1111-111111111111";
        let trojan_pw = "s3cret-pw";
        let links = vec![
            // vless on :443 — reality / ws / xhttp / grpc differ only by transport + tls
            format!(
                "vless://{uid}@{host}:443?type=tcp&security=reality&pbk=PK0&sni=s0&sid=aa#vless-reality"
            ),
            format!(
                "vless://{uid}@{host}:443?type=ws&security=tls&host={host}&path=%2Fws#vless-ws"
            ),
            format!(
                "vless://{uid}@{host}:443?type=xhttp&security=tls&path=%2Fxh&mode=packet-up#vless-xhttp"
            ),
            format!("vless://{uid}@{host}:443?type=grpc&security=tls&serviceName=%2Fg1#vless-grpc"),
            // vmess on :443 — grpc vs ws, same uuid
            vmess_link(host, uid, 443, "grpc", "/g2", "vmess-grpc"),
            vmess_link(host, uid, 443, "ws", "/w2", "vmess-ws"),
            // vmess on a distinct port — plain tcp
            vmess_link(host, uid, 26867, "tcp", "", "vmess-tcp"),
            // trojan on :443 — grpc vs ws, same password
            format!(
                "trojan://{trojan_pw}@{host}:443?type=grpc&security=tls&serviceName=%2Fg3#trojan-grpc"
            ),
            format!("trojan://{trojan_pw}@{host}:443?type=ws&security=tls&path=%2Ftw#trojan-ws"),
            // trojan on a distinct port — plain tcp, no tls
            format!("trojan://{trojan_pw}@{host}:26869?type=tcp&security=none#trojan-tcp"),
        ];
        let profiles: Vec<Profile> = links.iter().map(|u| p(u)).collect();
        assert_eq!(profiles.len(), 10, "all synthetic links must parse");
        let (kept, removed) = deduplicate_profiles(&profiles, None);
        assert_eq!(
            removed,
            0,
            "transport/tls variants are not dups; got {} kept",
            kept.len()
        );
        assert_eq!(kept.len(), 10);
    }

    /// Build a synthetic vmess `vmess://<base64-json>` link from parts, so the
    /// fixture does not carry a hand-encoded blob.
    fn vmess_link(host: &str, uid: &str, port: u16, net: &str, path: &str, ps: &str) -> String {
        use base64::{Engine, engine::general_purpose::STANDARD};
        let json = serde_json::json!({
            "v": "2", "ps": ps, "add": host, "port": port, "id": uid,
            "aid": 0, "net": net, "type": "none", "host": "", "path": path,
            "tls": if net == "tcp" { "none" } else { "tls" }, "scy": "auto"
        });
        format!("vmess://{}", STANDARD.encode(json.to_string()))
    }

    #[test]
    fn apply_resolves_the_refresh_map_once() {
        let s = sub("s1", Some("g-main"));
        let mut hop = p("trojan://pw@hop.example:443#Hop");
        hop.meta_mut().id = "hop".into();
        hop.meta_mut().sub_id = Some("s1".into());
        // Three profiles chain through the subscription's hop, and one is active: the
        // selection and every reference answer from the same single resolution.
        let mut chained = Vec::new();
        for id in ["c1", "c2", "c3"] {
            let mut c = p("vless://u@exit.example:443?type=tcp#Exit");
            c.meta_mut().id = id.into();
            c.meta_mut().via = Some("hop".into());
            chained.push(c);
        }
        let mut profiles = vec![hop];
        profiles.extend(chained);
        let fresh = vec![p("trojan://pw@hop.example:443#Hop")];
        let mapped = map_fetched_subscription_profiles(&fresh, &s, &profile_filter_regex(""));

        let before = RESOLUTIONS.with(std::cell::Cell::get);
        let r = apply_subscription_profiles(
            &profiles,
            std::slice::from_ref(&s),
            Some("c1"),
            &s,
            &mapped,
            "now",
        );
        let resolved = RESOLUTIONS.with(std::cell::Cell::get) - before;
        assert_eq!(resolved, 1, "one resolution serves the whole apply");
        for id in ["c1", "c2", "c3"] {
            assert_eq!(
                r.profiles
                    .iter()
                    .find(|p| p.meta().id == id)
                    .unwrap()
                    .meta()
                    .via
                    .as_deref(),
                Some(mapped[0].meta().id.as_str())
            );
        }
    }

    #[test]
    fn dedup_map_pairs_copies_that_differ_only_in_remarks() {
        let mut sub_hop = p("trojan://pw@hop.example:443#A sub");
        sub_hop.meta_mut().id = "sub-hop".into();
        sub_hop.meta_mut().group_id = "g1".into();
        let mut manual_hop = p("trojan://pw@hop.example:443#B manual");
        manual_hop.meta_mut().id = "manual-hop".into();
        manual_hop.meta_mut().group_id = "g1".into();
        let mut chained = p("vless://u@exit.example:443?type=tcp#Exit");
        chained.meta_mut().id = "chained".into();
        chained.meta_mut().group_id = "g1".into();
        chained.meta_mut().via = Some("sub-hop".into());

        let mut profiles = vec![manual_hop, sub_hop, chained];
        let (kept, replaced) =
            deduplicate_profiles_scoped_with_map(&profiles, None, DedupScope::Group("g1"));
        // The copies are equal to dedup, so the map is the only link between them.
        assert_eq!(
            replaced.get("sub-hop").map(String::as_str),
            Some("manual-hop")
        );
        assert!(kept.iter().all(|p| p.meta().id != "sub-hop"));

        // Without a map the dropped hop leaves a dangling reference, as before.
        let mut without_map = kept.clone();
        repoint_dropped_via(&mut without_map, &HashMap::new());
        assert_eq!(
            without_map
                .iter()
                .find(|p| p.meta().id == "chained")
                .unwrap()
                .meta()
                .via,
            Some("sub-hop".into())
        );

        profiles = kept;
        repoint_dropped_via(&mut profiles, &replaced);
        assert_eq!(
            profiles
                .iter()
                .find(|p| p.meta().id == "chained")
                .unwrap()
                .meta()
                .via
                .as_deref(),
            Some("manual-hop")
        );
    }

    #[test]
    fn manual_dedup_scope_recognizes_all_sentinel() {
        assert_eq!(
            DedupScope::for_manual_dedup(Some(DEDUP_ALL_GROUPS_SENTINEL)),
            DedupScope::All
        );
        assert_eq!(DedupScope::for_manual_dedup(None), DedupScope::All);
        assert_eq!(
            DedupScope::for_manual_dedup(Some("g1")),
            DedupScope::Group("g1")
        );
    }

    #[test]
    fn manual_dedup_all_sentinel_dedups_across_groups() {
        let mut a = p("trojan://pw@ex.com:443#A");
        let mut b = p("trojan://pw@ex.com:443#B");
        let mut c = p("trojan://pw@ex.com:443#C");
        a.meta_mut().id = "a".into();
        a.meta_mut().group_id = "g1".into();
        b.meta_mut().id = "b".into();
        b.meta_mut().group_id = "g1".into();
        c.meta_mut().id = "c".into();
        c.meta_mut().group_id = "g2".into();

        let (kept_all, _) = deduplicate_profiles_scoped(
            &[a.clone(), b.clone(), c.clone()],
            None,
            DedupScope::for_manual_dedup(Some(DEDUP_ALL_GROUPS_SENTINEL)),
        );
        let ids: Vec<String> = kept_all.iter().map(|x| x.meta().id.clone()).collect();
        assert_eq!(ids, vec!["a".to_string()]);

        let (kept_none, _) = deduplicate_profiles_scoped(
            &[a.clone(), b.clone(), c.clone()],
            None,
            DedupScope::for_manual_dedup(None),
        );
        let ids_none: Vec<String> = kept_none.iter().map(|x| x.meta().id.clone()).collect();
        assert_eq!(ids_none, vec!["a".to_string()]);

        let (kept_group, _) =
            deduplicate_profiles_scoped(&[a, b, c], None, DedupScope::for_manual_dedup(Some("g1")));
        let ids_group: Vec<String> = kept_group.iter().map(|x| x.meta().id.clone()).collect();
        assert_eq!(ids_group, vec!["a".to_string(), "c".to_string()]);
    }

    #[test]
    fn dedup_scoped_leaves_other_groups_untouched() {
        let mut a = p("trojan://pw@ex.com:443#A");
        let mut b = p("trojan://pw@ex.com:443#B"); // dup of a in group g1
        let mut c = p("trojan://pw@ex.com:443#C"); // same endpoint but other group
        a.meta_mut().id = "a".into();
        a.meta_mut().group_id = "g1".into();
        b.meta_mut().id = "b".into();
        b.meta_mut().group_id = "g1".into();
        c.meta_mut().id = "c".into();
        c.meta_mut().group_id = "g2".into();

        // Scope g1: b dropped, c (other group) kept even though it's a dup endpoint.
        let (kept, removed) = deduplicate_profiles_scoped(
            &[a.clone(), b.clone(), c.clone()],
            None,
            DedupScope::Group("g1"),
        );
        let ids: Vec<String> = kept.iter().map(|x| x.meta().id.clone()).collect();
        assert_eq!(ids, vec!["a".to_string(), "c".to_string()]);
        assert_eq!(removed, HashSet::from(["b".to_string()]));

        // No scope → dedup across everything (only first endpoint survives).
        let (kept_all, _) = deduplicate_profiles_scoped(&[a, b, c], None, DedupScope::All);
        assert_eq!(kept_all.len(), 1);
    }

    fn route(id: &str, profiles: &[&str], final_outbound: &str) -> crate::route::Route {
        crate::route::Route {
            id: id.into(),
            name: id.into(),
            enabled: true,
            profiles: profiles.iter().map(|s| (*s).to_string()).collect(),
            groups: Vec::new(),
            blocks: vec![crate::route::RouteBlockRef {
                block_id: "b1".into(),
                enabled: true,
            }],
            final_outbound: final_outbound.into(),
            final_target: None,
            source_sub_id: None,
        }
    }

    fn rule(id: &str, outbound_tag: &str) -> crate::state::RoutingRule {
        crate::state::RoutingRule {
            id: id.into(),
            remarks: String::new(),
            enabled: true,
            outbound_tag: outbound_tag.into(),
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

    fn assert_no_stale_profile_ref(state: &AppState, stale: &str) {
        assert!(
            !state.profiles.iter().any(|p| p.meta().id == stale),
            "stale profile still present"
        );
        assert_ne!(state.active_id.as_deref(), Some(stale));
        for p in &state.profiles {
            assert_ne!(
                p.meta().via.as_deref(),
                Some(stale),
                "stale via in {}",
                p.meta().id
            );
        }
        for r in &state.routes {
            assert!(
                !r.profiles.iter().any(|id| id == stale),
                "stale route pin in {}",
                r.id
            );
            assert_ne!(r.final_outbound, stale, "stale finalOutbound in {}", r.id);
        }
        for b in &state.rule_blocks {
            for rule in &b.rules {
                assert_ne!(
                    rule.outbound_tag, stale,
                    "stale outboundTag in block {} rule {}",
                    b.id, rule.id
                );
            }
        }
        for rule in &state.routing_rules {
            assert_ne!(rule.outbound_tag, stale, "stale legacy outboundTag");
        }
    }

    #[test]
    fn refresh_dedup_repoints_rule_and_final_outbound_to_survivor() {
        // Existing manual hop (survivor) and a sub-owned old copy. The refresh
        // recreates the sub copy under a new id; dedup collapses it against the
        // manual survivor. A rule and a route final outbound that ended up naming
        // the fresh duplicate must name the survivor after dedup.
        let mut manual = p("trojan://pw@hop.example:443#Manual%20Hop");
        manual.meta_mut().id = "manual-hop".into();
        manual.meta_mut().group_id = "g-main".into();
        let mut old = p("trojan://pw@hop.example:443#Hop");
        old.meta_mut().id = "old-hop".into();
        old.meta_mut().sub_id = Some("s1".into());
        old.meta_mut().group_id = "g-main".into();

        let s = sub("s1", Some("g-main"));

        // Refresh creates a fresh copy (new id) of the same endpoint. Same remarks as
        // the old sub profile so the refresh identity match resolves it; different
        // remarks from the manual copy so the dedup relies on the config key, not name.
        let fresh = vec![p("trojan://pw@hop.example:443#Hop")];
        let mapped = map_fetched_subscription_profiles(&fresh, &s, &profile_filter_regex(""));

        let mut state = crate::state::default_app_state();
        state.profiles = vec![manual.clone(), old.clone()];
        state.subscriptions = vec![s.clone()];
        state.rule_blocks = vec![crate::route::RuleBlock {
            id: "b1".into(),
            name: "Main".into(),
            rules: vec![rule("r1", "old-hop")],
            source_sub_id: None,
        }];
        state.routes = vec![
            crate::route::default_route(),
            route("route-work", &[], "old-hop"),
        ];

        let res = apply_subscription_profiles(
            &state.profiles,
            &state.subscriptions,
            state.active_id.as_deref(),
            &s,
            &mapped,
            "now",
        );
        let old_profiles = std::mem::replace(&mut state.profiles, res.profiles);
        state.subscriptions = res.subscriptions;
        state.active_id = res.active_id;
        let refreshed = refreshed_ids(&old_profiles, &s.id, s.group_id.as_deref(), &mapped);
        crate::route::repoint_profile_ids(&mut state, &|id| {
            refreshed
                .get(id)
                .cloned()
                .unwrap_or_else(|| Some(id.to_owned()))
        });

        // After refresh repoint (before dedup) the refs name the fresh id.
        let fresh_id = state
            .profiles
            .iter()
            .find(|p| p.meta().id != "manual-hop")
            .unwrap()
            .meta()
            .id
            .clone();
        assert_eq!(state.rule_blocks[0].rules[0].outbound_tag, fresh_id);
        assert_eq!(state.routes[1].final_outbound, fresh_id);

        let active_id = state.active_id.clone();
        dedup_profiles_in_state(
            &mut state,
            active_id.as_deref(),
            DedupScope::for_subscription_group(s.group_id.as_deref()),
        );
        crate::state::apply_write_fixups(&mut state);

        assert!(state.profiles.iter().any(|p| p.meta().id == "manual-hop"));
        assert!(!state.profiles.iter().any(|p| p.meta().id == fresh_id));
        assert_eq!(state.rule_blocks[0].rules[0].outbound_tag, "manual-hop");
        assert_eq!(state.routes[1].final_outbound, "manual-hop");
        assert_no_stale_profile_ref(&state, &fresh_id);
        assert_no_stale_profile_ref(&state, "old-hop");
    }

    #[test]
    fn dedup_repoints_route_pin_and_drops_duplicate_when_survivor_already_pinned() {
        // The survivor is already pinned to route A. The duplicate is pinned to
        // route B. After dedup the survivor's own pin (route A) wins and the
        // duplicate's pin is dropped, so no two routes point at the same profile.
        let mut survivor = p("trojan://pw@hop.example:443#Hop");
        survivor.meta_mut().id = "survivor".into();
        survivor.meta_mut().group_id = "g-main".into();
        let mut dup = p("trojan://pw@hop.example:443#Hop-dup");
        dup.meta_mut().id = "dup".into();
        dup.meta_mut().group_id = "g-main".into();

        let mut state = crate::state::default_app_state();
        state.profiles = vec![survivor, dup];
        state.rule_blocks = vec![crate::route::RuleBlock {
            id: "b1".into(),
            name: "Main".into(),
            rules: vec![rule("r1", "dup")],
            source_sub_id: None,
        }];
        state.routes = vec![
            crate::route::default_route(),
            route("route-a", &["survivor"], "proxy"),
            route("route-b", &["dup"], "dup"),
        ];

        dedup_profiles_in_state(&mut state, None, DedupScope::Group("g-main"));
        crate::state::apply_write_fixups(&mut state);

        assert!(state.profiles.iter().any(|p| p.meta().id == "survivor"));
        assert!(!state.profiles.iter().any(|p| p.meta().id == "dup"));
        let a = state.routes.iter().find(|r| r.id == "route-a").unwrap();
        let b = state.routes.iter().find(|r| r.id == "route-b").unwrap();
        assert_eq!(a.profiles, vec!["survivor".to_string()]);
        assert!(
            b.profiles.is_empty(),
            "duplicate pin must not steal survivor's route"
        );
        // The rule/outbound ref is repointed (single-valued, no pin conflict).
        assert_eq!(state.rule_blocks[0].rules[0].outbound_tag, "survivor");
        // The route final_outbound is repointed too.
        assert_eq!(b.final_outbound, "survivor");
        assert_no_stale_profile_ref(&state, "dup");
    }

    #[test]
    fn apply_replaces_sub_profiles_and_follows_active() {
        let mut old = p("vless://u@ex.com:443?type=tcp#Server");
        old.meta_mut().id = "old".into();
        old.meta_mut().sub_id = Some("s1".into());
        let sub = Subscription {
            id: "s1".into(),
            remarks: "Sub".into(),
            url: "u".into(),
            enabled: true,
            group_id: Some("g-main".into()),
            auto_update: false,
            interval: 60,
            allow_insecure: false,
            user_agent: String::new(),
            filter: String::new(),
            update_mode: crate::contract::FetchMode::Auto,
            last_updated: String::new(),
            count: 1,
            last_error: None,
            prev_profile: None,
            next_profile: None,
            ..Default::default()
        };
        // fresh batch: same name, different port (endpoint changed)
        let fresh = vec![p("vless://u@ex.com:8443?type=tcp#Server")];
        let mapped = map_fetched_subscription_profiles(&fresh, &sub, &profile_filter_regex(""));
        assert_eq!(mapped[0].meta().sub_id.as_deref(), Some("s1"));

        let r = apply_subscription_profiles(
            &[old],
            std::slice::from_ref(&sub),
            Some("old"),
            &sub,
            &mapped,
            "2026-06-14",
        );
        assert!(r.active_affected);
        assert_eq!(r.profiles.len(), 1); // old removed, fresh added
        assert_eq!(r.active_id.as_deref(), Some(mapped[0].meta().id.as_str())); // followed by name
        assert_eq!(r.subscriptions[0].count, 1);
        assert_eq!(r.subscriptions[0].last_updated, "2026-06-14");
    }

    #[test]
    fn apply_keeps_proxy_chains_across_the_refresh() {
        let s = sub("s1", Some("g-main"));
        // `exit` (from the sub) dials through the manual `entry`; the manual
        // `local` dials through the sub's `hop`. Both sub profiles get new ids.
        let mut exit = p("vless://u@exit.ex:443?type=tcp#Exit");
        exit.meta_mut().id = "exit".into();
        exit.meta_mut().sub_id = Some("s1".into());
        exit.meta_mut().via = Some("entry".into());
        let mut hop = p("trojan://pw@hop.ex:443#Hop");
        hop.meta_mut().id = "hop".into();
        hop.meta_mut().sub_id = Some("s1".into());
        let mut entry = p("trojan://pw@entry.ex:443#Entry");
        entry.meta_mut().id = "entry".into();
        let mut local = p("trojan://pw@local.ex:443#Local");
        local.meta_mut().id = "local".into();
        local.meta_mut().via = Some("hop".into());

        let fresh = vec![
            p("vless://u@exit.ex:443?type=tcp#Exit"),
            p("trojan://pw@hop.ex:443#Hop"),
        ];
        let mapped = map_fetched_subscription_profiles(&fresh, &s, &profile_filter_regex(""));
        let r = apply_subscription_profiles(
            &[exit, hop, entry, local],
            std::slice::from_ref(&s),
            None,
            &s,
            &mapped,
            "now",
        );
        let find = |remarks: &str| {
            r.profiles
                .iter()
                .find(|x| x.meta().remarks == remarks)
                .unwrap()
                .meta()
                .clone()
        };
        assert_eq!(find("Exit").via.as_deref(), Some("entry"));
        assert_eq!(find("Local").via, Some(find("Hop").id));

        // A hop the refresh dropped leaves no dangling reference behind.
        let r = apply_subscription_profiles(
            &r.profiles,
            std::slice::from_ref(&s),
            None,
            &s,
            &mapped[..1],
            "later",
        );
        assert_eq!(find_in(&r.profiles, "Local").via, None);
    }

    fn find_in(profiles: &[Profile], remarks: &str) -> crate::mixins::Meta {
        profiles
            .iter()
            .find(|x| x.meta().remarks == remarks)
            .unwrap()
            .meta()
            .clone()
    }

    fn sub(id: &str, group: Option<&str>) -> Subscription {
        Subscription {
            id: id.into(),
            remarks: "Sub".into(),
            url: "u".into(),
            enabled: true,
            group_id: group.map(str::to_string),
            auto_update: false,
            interval: 60,
            allow_insecure: false,
            user_agent: String::new(),
            filter: String::new(),
            update_mode: crate::contract::FetchMode::Auto,
            last_updated: String::new(),
            count: 0,
            last_error: None,
            prev_profile: None,
            next_profile: None,
            ..Default::default()
        }
    }

    #[test]
    fn same_profile_identity_keys_on_endpoint_and_name() {
        let a = p("vless://u1@e.x:443?type=tcp#Name");
        // Different credential but identical endpoint + name → same identity.
        let b = p("vless://u2@e.x:443?type=tcp#Name");
        assert!(same_profile_identity(&a, &b));
        // A different port or a different name breaks identity.
        assert!(!same_profile_identity(
            &a,
            &p("vless://u1@e.x:8443?type=tcp#Name")
        ));
        assert!(!same_profile_identity(
            &a,
            &p("vless://u1@e.x:443?type=tcp#Other")
        ));
    }

    fn provider_custom(id: &str, name: &str, tag: &str, host: &str) -> Profile {
        let raw = serde_json::json!({ "outbounds": [
            { "tag": tag, "protocol": "trojan",
              "settings": { "servers": [{ "address": host, "port": 443, "password": "pw" }] } },
            { "tag": "direct", "protocol": "freedom" },
        ]});
        serde_json::from_value(serde_json::json!({
            "protocol": "custom",
            "meta": { "id": id, "remarks": name, "groupId": "g-main", "subId": "s1" },
            "raw": raw.to_string(),
            "origin": "provider",
        }))
        .unwrap()
    }

    #[test]
    fn provider_custom_identity_stable_across_tag_changes() {
        let old = provider_custom("old", "DE", "proxy", "de.example");
        // A refresh that renames the config and its tags is the same server.
        let fresh = provider_custom("new", "Germany", "de-1", "de.example");
        assert!(same_profile_identity(&old, &fresh));
        assert!(!same_profile_identity(
            &old,
            &provider_custom("x", "DE", "proxy", "nl.example")
        ));

        let next = next_active_id_after_subscription_update(
            std::slice::from_ref(&old),
            Some("old"),
            "s1",
            Some("g-main"),
            &[provider_custom("nl", "NL", "proxy", "nl.example"), fresh],
        );
        assert_eq!(next.as_deref(), Some("new"));

        // The user's own Custom with the same config is not the provider's.
        let mut user = old.clone();
        if let Profile::Custom(c) = &mut user {
            c.origin = CustomOrigin::User;
        }
        assert!(!same_profile_identity(&old, &user));
    }

    #[test]
    fn remove_by_sub_id_preserves_moved_and_other_subs() {
        let mut in_group = p("trojan://pw@a.com:443#A");
        in_group.meta_mut().id = "in".into();
        in_group.meta_mut().sub_id = Some("s1".into());
        in_group.meta_mut().group_id = "g1".into();

        // User dragged this one out of the subscription's group; it must survive.
        let mut moved = p("trojan://pw@b.com:443#B");
        moved.meta_mut().id = "moved".into();
        moved.meta_mut().sub_id = Some("s1".into());
        moved.meta_mut().group_id = "g2".into();

        let mut other_sub = p("trojan://pw@c.com:443#C");
        other_sub.meta_mut().id = "other".into();
        other_sub.meta_mut().sub_id = Some("s2".into());
        other_sub.meta_mut().group_id = "g1".into();

        let kept = remove_profiles_by_sub_id(&[in_group, moved, other_sub], "s1", Some("g1"));
        let ids: Vec<&str> = kept.iter().map(|x| x.meta().id.as_str()).collect();
        assert_eq!(ids, vec!["moved", "other"]);
    }

    #[test]
    fn a_groupless_subscription_owns_the_base_group_only() {
        // Legacy states kept `sub_id` on a copy the user had already moved out: the
        // subscription owns what sits in its effective group (the base one), not that.
        let mut in_base = p("trojan://pw@a.com:443#A");
        in_base.meta_mut().id = "in".into();
        in_base.meta_mut().sub_id = Some("s1".into());
        in_base.meta_mut().group_id = BASE_GROUP_ID.into();

        let mut moved = p("trojan://pw@b.com:443#B");
        moved.meta_mut().id = "moved".into();
        moved.meta_mut().sub_id = Some("s1".into());
        moved.meta_mut().group_id = "g2".into();

        assert!(owned_by_sub(&in_base, "s1", None));
        assert!(!owned_by_sub(&moved, "s1", None));

        // A refresh therefore re-creates the base copy and leaves the moved one be.
        let kept = remove_profiles_by_sub_id(&[in_base, moved.clone()], "s1", None);
        let ids: Vec<&str> = kept.iter().map(|x| x.meta().id.as_str()).collect();
        assert_eq!(ids, vec!["moved"]);
    }

    #[test]
    fn active_chain_uses_sub_follows_hops_and_survives_cycles() {
        let mut hop = p("trojan://pw@hop.ex:443#Hop");
        hop.meta_mut().id = "hop".into();
        hop.meta_mut().sub_id = Some("s1".into());
        hop.meta_mut().group_id = "g1".into();

        let mut manual = p("vless://u@exit.ex:443?type=tcp#Exit");
        manual.meta_mut().id = "manual".into();
        manual.meta_mut().via = Some("hop".into());

        let profiles = vec![hop.clone(), manual.clone()];
        // The selection is manual's; the hop two steps down is the sub's.
        assert!(active_chain_uses_sub(
            &profiles,
            Some("manual"),
            "s1",
            Some("g1")
        ));
        assert!(!active_chain_uses_sub(
            &profiles,
            Some("manual"),
            "s2",
            Some("g1")
        ));

        // A loop through profiles answers instead of spinning.
        let mut looped = manual.clone();
        looped.meta_mut().via = Some("manual".into());
        assert!(!active_chain_uses_sub(
            &[looped],
            Some("manual"),
            "s1",
            Some("g1")
        ));
    }

    #[test]
    fn map_fetched_filters_and_stamps_sub_and_group() {
        let fresh = vec![
            p("vless://u@e.x:443?type=tcp#Keep"),
            p("vless://u@e.x:443?type=tcp#Drop"),
        ];
        let s = sub("s1", Some("g-main"));
        // The haystack is lower-cased, so the filter source must be too.
        let mapped = map_fetched_subscription_profiles(&fresh, &s, &profile_filter_regex("keep"));
        assert_eq!(mapped.len(), 1);
        assert_eq!(mapped[0].meta().remarks, "Keep");
        assert_eq!(mapped[0].meta().sub_id.as_deref(), Some("s1"));
        assert_eq!(mapped[0].meta().group_id, "g-main");
    }

    #[test]
    fn next_active_id_name_fallback_and_other_sub_passthrough() {
        // Active belongs to s1; the refresh moved the endpoint but kept the name,
        // so the selection follows by name.
        let mut active = p("vless://u@e.x:443?type=tcp#Server");
        active.meta_mut().id = "active".into();
        active.meta_mut().sub_id = Some("s1".into());
        let fresh = vec![p("vless://u@e.x:9443?type=tcp#Server")];
        let profiles = vec![active.clone()];
        let next = next_active_id_after_subscription_update(
            &profiles,
            Some("active"),
            "s1",
            Some("g-main"),
            &fresh,
        );
        assert_eq!(next.as_deref(), Some(fresh[0].meta().id.as_str()));

        // When the active profile belongs to another subscription, it's untouched.
        let mut other = active.clone();
        other.meta_mut().sub_id = Some("s2".into());
        let keep = next_active_id_after_subscription_update(
            &[other],
            Some("active"),
            "s1",
            Some("g-main"),
            &fresh,
        );
        assert_eq!(keep.as_deref(), Some("active"));
    }

    #[test]
    fn moved_out_profile_keeps_active_via_and_route_references_when_dropped_from_feed() {
        use crate::route::{Route, RuleBlock, repoint_profile_ids};
        use crate::state::{AppState, RoutingRule, default_app_state};

        let s = sub("s1", Some("g-sub"));
        let mut moved =
            p("vless://u@moved.ex:443?type=tcp&security=reality&sni=old.sni&pbk=k&sid=11#Moved");
        moved.meta_mut().id = "moved".into();
        moved.meta_mut().sub_id = Some("s1".into());
        moved.meta_mut().group_id = "g-main".into();

        let mut in_sub = p("trojan://pw@sub.ex:443#InSub");
        in_sub.meta_mut().id = "in-sub".into();
        in_sub.meta_mut().sub_id = Some("s1".into());
        in_sub.meta_mut().group_id = "g-sub".into();

        let mut manual = p("trojan://pw@manual.ex:443#Manual");
        manual.meta_mut().id = "manual".into();
        manual.meta_mut().group_id = "g-main".into();
        manual.meta_mut().via = Some("moved".into());

        let fresh = vec![p("trojan://pw@other.ex:443#Other")];
        let mapped = map_fetched_subscription_profiles(&fresh, &s, &profile_filter_regex(""));

        let profiles = vec![moved.clone(), in_sub, manual];
        let res = apply_subscription_profiles(
            &profiles,
            std::slice::from_ref(&s),
            Some("moved"),
            &s,
            &mapped,
            "now",
        );
        assert!(!res.active_affected);
        assert_eq!(res.active_id.as_deref(), Some("moved"));
        assert!(res.profiles.iter().any(|x| x.meta().id == "moved"));
        assert_eq!(
            res.profiles
                .iter()
                .find(|x| x.meta().id == "manual")
                .unwrap()
                .meta()
                .via
                .as_deref(),
            Some("moved")
        );

        let mut state = AppState {
            profiles: res.profiles,
            subscriptions: res.subscriptions,
            active_id: res.active_id,
            routes: vec![Route {
                id: "r1".into(),
                name: "Work".into(),
                enabled: true,
                profiles: vec!["moved".into()],
                groups: vec![],
                blocks: vec![],
                final_outbound: "moved".into(),
                final_target: None,
                source_sub_id: None,
            }],
            rule_blocks: vec![RuleBlock {
                id: "rb1".into(),
                name: "Block".into(),
                rules: vec![RoutingRule {
                    id: "rule1".into(),
                    remarks: "Rule".into(),
                    enabled: true,
                    outbound_tag: "moved".into(),
                    target: None,
                    domain: Some(vec!["example.com".into()]),
                    ip: None,
                    port: None,
                    network: None,
                    protocol: None,
                    process: None,
                    package_name: None,
                    source_ip: None,
                }],
                source_sub_id: None,
            }],
            ..default_app_state()
        };
        repoint_profile_ids(&mut state, &|id| {
            refreshed_id(&profiles, id, &s.id, s.group_id.as_deref(), &mapped)
        });
        assert_eq!(state.routes[0].profiles, vec!["moved"]);
        assert_eq!(state.routes[0].final_outbound, "moved");
        assert_eq!(state.rule_blocks[0].rules[0].outbound_tag, "moved");

        // Even if the feed re-emits a node with the same identity and a different REALITY pick,
        // the moved-out active profile stays untouched and does not donate its pick.
        let re_emitted = vec![p(
            "vless://u@moved.ex:443?type=tcp&security=reality&sni=new.sni&pbk=k&sid=22#Moved",
        )];
        let re_mapped =
            map_fetched_subscription_profiles(&re_emitted, &s, &profile_filter_regex(""));
        let res2 = apply_subscription_profiles(
            &profiles,
            std::slice::from_ref(&s),
            Some("moved"),
            &s,
            &re_mapped,
            "later",
        );
        assert!(!res2.active_affected);
        assert_eq!(res2.active_id.as_deref(), Some("moved"));
        let fresh_copy = res2
            .profiles
            .iter()
            .find(|x| x.meta().group_id == "g-sub")
            .unwrap();
        assert_eq!(fresh_copy.tls().unwrap().sni, "new.sni");
    }

    /// The live fixture's profiles, as a fresh fetch maps them for `s1`.
    fn fixture_batch(s: &Subscription) -> Vec<Profile> {
        let (headers, body) = crate::sub_ingest::tests::http_fixture("01-happ-full");
        let ing = crate::sub_ingest::ingest(&crate::sub_ingest::IngestInput {
            url: "https://sub.example.org/s",
            headers: &headers,
            body: &body,
            stored: None,
            merge: happ_sub::MergeMode::Full,
            allow_provider_configs: false,
            title: "",
        })
        .unwrap();
        map_fetched_subscription_profiles(&ing.profiles, s, &profile_filter_regex(""))
    }

    fn refresh_active(edit: impl Fn(&mut Profile)) -> (Profile, Profile) {
        let s = sub("s1", Some("g-main"));
        let mut second = fixture_batch(&s);
        edit(&mut second[0]);
        refresh_first(fixture_batch(&s), second)
    }

    /// Apply `second` over `first` with `first[0]` active; the active profile
    /// before and after.
    fn refresh_first(first: Vec<Profile>, second: Vec<Profile>) -> (Profile, Profile) {
        let s = sub("s1", Some("g-main"));
        let active = first[0].clone();
        let r = apply_subscription_profiles(
            &first,
            std::slice::from_ref(&s),
            Some(&active.meta().id),
            &s,
            &second,
            "later",
        );
        let id = r.active_id.expect("the selection follows the refresh");
        let next = r.profiles.into_iter().find(|p| p.meta().id == id).unwrap();
        (active, next)
    }

    fn without_id(mut p: Profile) -> Profile {
        p.meta_mut().id.clear();
        p
    }

    #[test]
    fn active_profile_keeps_its_reality_pick() {
        let (active, next) = refresh_active(|p| {
            let tls = p.tls_mut().unwrap();
            tls.sni = "q1w2e3r4t5.sni.example.com".into();
            tls.short_id = "0123456789abcdef".into();
        });
        assert_eq!(without_id(next), without_id(active));
    }

    #[test]
    fn other_changes_to_the_active_profile_still_apply() {
        let (active, next) = refresh_active(|p| {
            p.tls_mut().unwrap().sni = "q1w2e3r4t5.sni.example.com".into();
            p.tls_mut().unwrap().fingerprint = crate::enums::Fingerprint::Chrome;
        });
        assert_eq!(next.tls().unwrap().sni, "q1w2e3r4t5.sni.example.com");
        assert_ne!(without_id(next), without_id(active));
    }

    fn reality_custom(id: &str, sni: &str, sid: &str, port: u16) -> Profile {
        let raw = serde_json::json!({ "outbounds": [
            { "tag": "proxy", "protocol": "vless",
              "settings": { "vnext": [{ "address": "r.example", "port": port,
                  "users": [{ "id": "11111111-1111-1111-1111-111111111111", "encryption": "none" }] }] },
              "streamSettings": { "network": "tcp", "security": "reality",
                  "realitySettings": { "serverName": sni, "shortId": sid, "publicKey": "PK" } } },
            { "tag": "direct", "protocol": "freedom" },
        ]});
        serde_json::from_value(serde_json::json!({
            "protocol": "custom",
            "meta": { "id": id, "remarks": "Node", "groupId": "g-main", "subId": "s1" },
            "raw": raw.to_string(),
            "origin": "provider",
        }))
        .unwrap()
    }

    #[test]
    fn active_provider_config_keeps_its_reality_pick() {
        let old = reality_custom("old", "a1.sni.example.com", "aaaa", 443);
        let fresh = reality_custom("new", "b2.sni.example.com", "bbbb", 443);
        assert!(same_profile_identity(&old, &fresh));
        let (active, next) = refresh_first(vec![old], vec![fresh]);
        assert_eq!(next.meta().id, "new");
        assert_eq!(without_id(next), without_id(active));
    }

    #[test]
    fn other_changes_to_the_active_provider_config_still_apply() {
        let old = reality_custom("old", "a1.sni.example.com", "aaaa", 443);
        let fresh = reality_custom("new", "b2.sni.example.com", "bbbb", 8443);
        let (_, next) = refresh_first(vec![old], vec![fresh.clone()]);
        assert_eq!(next, fresh);
    }

    #[test]
    fn inactive_profiles_take_the_fresh_reality_pick() {
        let s = sub("s1", Some("g-main"));
        let first = fixture_batch(&s);
        let mut second = fixture_batch(&s);
        second[1].tls_mut().unwrap().sni = "q1w2e3r4t5.sni.example.com".into();
        let r = apply_subscription_profiles(
            &first,
            std::slice::from_ref(&s),
            Some(&first[0].meta().id),
            &s,
            &second,
            "later",
        );
        assert!(r.profiles.iter().any(|p| {
            p.tls()
                .is_some_and(|t| t.sni == "q1w2e3r4t5.sni.example.com")
        }));
    }

    #[test]
    fn apply_restamps_fetched_profiles_when_sub_group_changed_mid_fetch() {
        let sub_before = sub("s1", Some("g-old"));
        let sub_after = sub("s1", Some("g-new"));
        let fresh = vec![p("trojan://pw@node.example:443#Node")];
        let mapped_before =
            map_fetched_subscription_profiles(&fresh, &sub_before, &profile_filter_regex(""));
        assert_eq!(mapped_before[0].meta().group_id, "g-old");

        let r1 = apply_subscription_profiles(
            &[],
            std::slice::from_ref(&sub_after),
            None,
            &sub_after,
            &mapped_before,
            "t1",
        );
        assert_eq!(r1.profiles.len(), 1);
        assert_eq!(r1.profiles[0].meta().sub_id.as_deref(), Some("s1"));
        assert_eq!(r1.profiles[0].meta().group_id, "g-new");

        let fresh2 = vec![p("trojan://pw@node2.example:443#Node2")];
        let mapped2 =
            map_fetched_subscription_profiles(&fresh2, &sub_after, &profile_filter_regex(""));
        let r2 = apply_subscription_profiles(
            &r1.profiles,
            &r1.subscriptions,
            None,
            &sub_after,
            &mapped2,
            "t2",
        );
        assert_eq!(r2.profiles.len(), 1);
        assert_eq!(r2.profiles[0].meta().remarks, "Node2");
        assert_eq!(r2.profiles[0].meta().group_id, "g-new");
    }

    #[test]
    fn name_fallback_does_not_steal_exact_identity_route_pin() {
        use crate::route::{Route, normalize_routes, repoint_profile_ids};
        use crate::state::{AppState, default_app_state};

        let s = sub("s1", Some("g-main"));
        let mut a = p("vless://u@ep1.example:443?type=tcp#Node");
        a.meta_mut().id = "a".into();
        a.meta_mut().sub_id = Some("s1".into());
        let mut b = p("vless://u@ep2.example:443?type=tcp#Node");
        b.meta_mut().id = "b".into();
        b.meta_mut().sub_id = Some("s1".into());

        let fresh = vec![p("vless://u@ep2.example:443?type=tcp#Node")];
        let mapped = map_fetched_subscription_profiles(&fresh, &s, &profile_filter_regex(""));
        let b_new_id = mapped[0].meta().id.clone();

        let profiles = vec![a, b];
        assert_eq!(
            refreshed_id(&profiles, "b", "s1", Some("g-main"), &mapped).as_deref(),
            Some(b_new_id.as_str())
        );
        assert_eq!(
            refreshed_id(&profiles, "a", "s1", Some("g-main"), &mapped),
            None
        );

        let res = apply_subscription_profiles(
            &profiles,
            std::slice::from_ref(&s),
            None,
            &s,
            &mapped,
            "now",
        );
        let mut state = AppState {
            profiles: res.profiles,
            subscriptions: res.subscriptions,
            routes: vec![
                crate::route::default_route(),
                Route {
                    id: "work".into(),
                    name: "Work".into(),
                    enabled: true,
                    profiles: vec!["b".into()],
                    groups: vec![],
                    blocks: vec![],
                    final_outbound: "proxy".into(),
                    final_target: None,
                    source_sub_id: None,
                },
            ],
            ..default_app_state()
        };
        state.routes[0].profiles = vec!["a".into()];
        repoint_profile_ids(&mut state, &|id| {
            refreshed_id(&profiles, id, &s.id, s.group_id.as_deref(), &mapped)
        });
        normalize_routes(&mut state);
        assert!(state.routes[0].profiles.is_empty());
        assert_eq!(state.routes[1].profiles, vec![b_new_id]);
    }

    /// Two old profiles sharing only their name: one replacement cannot be given to
    /// both, so the later one's pin is cleared instead of moved onto the survivor.
    #[test]
    fn two_olds_sharing_a_name_take_one_replacement_between_them() {
        use crate::route::{Route, normalize_routes, repoint_profile_ids};
        use crate::state::{AppState, default_app_state};

        let s = sub("s1", Some("g-main"));
        let mut a = p("vless://u@ep1.example:443?type=tcp#Node");
        a.meta_mut().id = "a".into();
        a.meta_mut().sub_id = Some("s1".into());
        let mut b = p("vless://u@ep2.example:443?type=tcp#Node");
        b.meta_mut().id = "b".into();
        b.meta_mut().sub_id = Some("s1".into());
        let profiles = vec![a, b];

        let fresh = vec![p("vless://u@ep3.example:443?type=tcp#Node")];
        let mapped = map_fetched_subscription_profiles(&fresh, &s, &profile_filter_regex(""));
        let replacement = mapped[0].meta().id.clone();
        let refreshed = refreshed_ids(&profiles, "s1", Some("g-main"), &mapped);
        assert_eq!(refreshed["a"].as_deref(), Some(replacement.as_str()));
        assert_eq!(refreshed["b"], None);

        let res = apply_subscription_profiles(
            &profiles,
            std::slice::from_ref(&s),
            None,
            &s,
            &mapped,
            "now",
        );
        let mut state = AppState {
            profiles: res.profiles,
            subscriptions: res.subscriptions,
            routes: vec![
                crate::route::default_route(),
                Route {
                    id: "work".into(),
                    name: "Work".into(),
                    enabled: true,
                    profiles: vec!["b".into()],
                    groups: vec![],
                    blocks: vec![],
                    final_outbound: "proxy".into(),
                    final_target: None,
                    source_sub_id: None,
                },
            ],
            ..default_app_state()
        };
        state.routes[0].profiles = vec!["a".into()];
        let kept = refreshed_ids(&profiles, &s.id, s.group_id.as_deref(), &mapped);
        repoint_profile_ids(&mut state, &|id| {
            kept.get(id).cloned().unwrap_or_else(|| Some(id.to_owned()))
        });
        normalize_routes(&mut state);
        assert_eq!(state.routes[0].profiles, vec![replacement]);
        assert!(state.routes[1].profiles.is_empty());
    }

    /// Two VLESS profiles equal in endpoint and name but differing in `flow` are two
    /// different configurations: each pin follows its own replacement.
    #[test]
    fn flow_distinguished_duplicates_keep_their_own_pins() {
        use crate::route::{Route, normalize_routes, repoint_profile_ids};
        use crate::state::{AppState, default_app_state};

        let s = sub("s1", Some("g-main"));
        let vision =
            "vless://u@e.example:443?type=tcp&security=tls&sni=s&flow=xtls-rprx-vision#Node";
        let plain = "vless://u@e.example:443?type=tcp&security=tls&sni=s#Node";
        let mut a = p(vision);
        a.meta_mut().id = "a".into();
        a.meta_mut().sub_id = Some("s1".into());
        let mut b = p(plain);
        b.meta_mut().id = "b".into();
        b.meta_mut().sub_id = Some("s1".into());
        let profiles = vec![a, b];

        // The batch lists them in the other order on purpose.
        let fresh = vec![
            p(plain),
            p("vless://u@e.example:443?type=tcp&security=tls&sni=s&flow=xtls-rprx-vision#Node"),
        ];
        let mapped = map_fetched_subscription_profiles(&fresh, &s, &profile_filter_regex(""));
        assert!(same_profile_identity(&mapped[0], &mapped[1]));
        let kept = refreshed_ids(&profiles, &s.id, s.group_id.as_deref(), &mapped);
        assert_eq!(kept["a"].as_deref(), Some(mapped[1].meta().id.as_str()));
        assert_eq!(kept["b"].as_deref(), Some(mapped[0].meta().id.as_str()));

        let res = apply_subscription_profiles(
            &profiles,
            std::slice::from_ref(&s),
            None,
            &s,
            &mapped,
            "now",
        );
        let mut state = AppState {
            profiles: res.profiles,
            subscriptions: res.subscriptions,
            routes: vec![
                crate::route::default_route(),
                Route {
                    id: "work".into(),
                    name: "Work".into(),
                    enabled: true,
                    profiles: vec!["b".into()],
                    groups: vec![],
                    blocks: vec![],
                    final_outbound: "proxy".into(),
                    final_target: None,
                    source_sub_id: None,
                },
            ],
            ..default_app_state()
        };
        state.routes[0].profiles = vec!["a".into()];
        repoint_profile_ids(&mut state, &|id| {
            kept.get(id).cloned().unwrap_or_else(|| Some(id.to_owned()))
        });
        normalize_routes(&mut state);
        assert_eq!(state.routes[0].profiles, vec![mapped[1].meta().id.clone()]);
        assert_eq!(state.routes[1].profiles, vec![mapped[0].meta().id.clone()]);
    }

    #[test]
    fn compile_subscription_filter_rejects_invalid_non_empty() {
        assert!(compile_subscription_filter("").is_ok());
        assert!(compile_subscription_filter("   ").is_ok());
        assert!(compile_subscription_filter("(?i)de|nl").is_ok());
        let err = compile_subscription_filter("[broken").unwrap_err();
        assert_eq!(err, "invalid profile filter");
    }

    #[test]
    fn map_subscription_profiles_rejects_invalid_filter() {
        let mut sub = sub("s1", Some("g-main"));
        sub.filter = "[broken".into();
        let fresh = vec![p("vless://u@ex.com:443?type=tcp#Node")];
        let err = map_subscription_profiles(&sub, &fresh).unwrap_err();
        assert_eq!(err, "invalid profile filter");
    }

    #[test]
    fn map_subscription_profiles_maps_when_filter_valid() {
        let mut sub = sub("s1", Some("g-main"));
        sub.filter = "(?i)keep".into();
        let fresh = vec![
            p("vless://u@ex.com:443?type=tcp#Keep"),
            p("vless://u@ex.com:443?type=tcp#Drop"),
        ];
        let mapped = map_subscription_profiles(&sub, &fresh).unwrap();
        assert_eq!(mapped.len(), 1);
        assert_eq!(mapped[0].meta().remarks, "Keep");
        assert_eq!(mapped[0].meta().sub_id.as_deref(), Some("s1"));
        assert_eq!(mapped[0].meta().group_id, "g-main");
    }

    #[test]
    fn safety_filters_withhold_unavailable_and_provider_configs() {
        let mut naive = p("naive+https://user:pass@n.example:443#Naive");
        naive.meta_mut().sub_id = Some("s1".into());
        let mut ok = p("vless://u@ex.com:443?type=tcp#OK");
        ok.meta_mut().sub_id = Some("s1".into());
        let provider = Profile::Custom(crate::profile::Custom {
            meta: {
                let mut m = ok.meta().clone();
                m.id = "provider".into();
                m.remarks = "Provider".into();
                m
            },
            origin: crate::profile::CustomOrigin::Provider,
            raw: r#"{"outbounds":[{"protocol":"vless","tag":"proxy"}]}"#.into(),
        });

        let mut mapped = vec![naive.clone(), ok.clone(), provider.clone()];
        apply_profile_safety_filters(&mut mapped, &[crate::profile::Protocol::Naive], true, false);
        let remarks: Vec<&str> = mapped.iter().map(|p| p.meta().remarks.as_str()).collect();
        assert_eq!(remarks, vec!["OK"]);

        // No withholding when not requested; provider configs kept when allowed.
        let mut mapped2 = vec![naive, ok, provider];
        apply_profile_safety_filters(
            &mut mapped2,
            &[crate::profile::Protocol::Naive],
            false,
            true,
        );
        let remarks2: Vec<&str> = mapped2.iter().map(|p| p.meta().remarks.as_str()).collect();
        assert_eq!(remarks2, vec!["Naive", "OK", "Provider"]);
    }
}
