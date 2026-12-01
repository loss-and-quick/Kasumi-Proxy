//! Pure subscription-apply logic, shared by the UI (manual update) and the
//! daemon (headless auto-update). No I/O — a function of its inputs, so both
//! consumers apply identically.

use std::collections::{HashMap, HashSet};

use fancy_regex::Regex;
use serde_json::Value;

use crate::custom_sanitize::{differs_only_in_reality_pick, provider_outbounds_identity};
use crate::enums::Security;
use crate::profile::{CustomOrigin, Profile};
pub use crate::proxy_group::{
    ActiveTarget, ProfileIdentity, ProxyGroup, ProxyGroupMember, ProxyGroupMembership,
    ProxyGroupMode, ProxyGroupOrigin, stamp_imported_groups,
};
use crate::singbox_import::{ImportedGroup, ImportedMemberStatus};
use crate::state::{BASE_GROUP_ID, Subscription};

/// A compiled profile filter (a leading `(?i)` selects case-insensitive).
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
        (None, None) => match (
            ProfileIdentity::from_profile(a),
            ProfileIdentity::from_profile(b),
        ) {
            (Some(ida), Some(idb)) => ida == idb,
            _ => false,
        },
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

fn profile_dedup_value(p: &Profile) -> Value {
    let mut v = serde_json::to_value(p).expect("profile serializes");
    if let Some(meta) = v.get_mut("meta").and_then(|m| m.as_object_mut()) {
        for k in ["id", "remarks", "subId", "groupId", "coreType", "via"] {
            meta.remove(k);
        }
    }
    v
}

fn profile_dedup_key_with_chain(p: &Profile, profiles: &[Profile]) -> String {
    let mut chain = Vec::new();
    let mut seen = HashSet::new();
    let mut current = Some(p);
    while let Some(profile) = current {
        if !seen.insert(profile.meta().id.as_str()) {
            chain.push(serde_json::json!({ "cycle": profile.meta().id }));
            break;
        }
        chain.push(profile_dedup_value(profile));
        current = profile
            .meta()
            .via
            .as_deref()
            .and_then(|id| profiles.iter().find(|candidate| candidate.meta().id == id));
        if current.is_none() && profile.meta().via.is_some() {
            chain.push(serde_json::json!({ "missing": profile.meta().via }));
        }
    }
    serde_json::to_string(&chain).expect("dedup chain serializes")
}

pub fn deduplicate_profiles(
    profiles: &[Profile],
    active_id: Option<&str>,
) -> (Vec<Profile>, usize) {
    let (kept, removed, _) = deduplicate_profiles_scoped_with_remap(profiles, active_id, None);
    (kept, removed.len())
}

/// Dedup only within `group_id` (or everything when it's `None`/`"all"`), keeping
/// profiles outside the scope untouched. Returns the surviving profiles and the ids
/// that were dropped.
pub fn deduplicate_profiles_scoped(
    profiles: &[Profile],
    active_id: Option<&str>,
    group_id: Option<&str>,
) -> (Vec<Profile>, HashSet<String>) {
    let (kept, removed_ids, _) =
        deduplicate_profiles_scoped_with_remap(profiles, active_id, group_id);
    (kept, removed_ids)
}

pub fn deduplicate_profiles_scoped_with_remap(
    profiles: &[Profile],
    active_id: Option<&str>,
    group_id: Option<&str>,
) -> (Vec<Profile>, HashSet<String>, HashMap<String, String>) {
    let affected: Vec<Profile> = match group_id {
        None | Some("all") => profiles.to_vec(),
        Some(g) => profiles
            .iter()
            .filter(|p| p.meta().group_id == g)
            .cloned()
            .collect(),
    };
    let mut seen: HashMap<String, String> = HashMap::new();
    for p in &affected {
        let key = profile_dedup_key_with_chain(p, profiles);
        let is_active = active_id == Some(p.meta().id.as_str());
        if !seen.contains_key(&key) || is_active {
            seen.insert(key, p.meta().id.clone());
        }
    }
    let mut removed_ids = HashSet::new();
    let mut remapped_ids = HashMap::new();
    for p in &affected {
        let key = profile_dedup_key_with_chain(p, profiles);
        let kept_id = seen.get(&key).expect("key was inserted");
        if *kept_id != p.meta().id {
            removed_ids.insert(p.meta().id.clone());
            remapped_ids.insert(p.meta().id.clone(), kept_id.clone());
        }
    }
    let mut kept = profiles
        .iter()
        .filter(|p| !removed_ids.contains(&p.meta().id))
        .cloned()
        .collect::<Vec<_>>();
    for p in &mut kept {
        if let Some(via) = p.meta().via.clone() {
            p.meta_mut().via = remapped_ids.get(&via).cloned().or(Some(via));
        }
    }
    (kept, removed_ids, remapped_ids)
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

/// `p` came from `sub_id` and still sits in its effective group; one the user
/// moved elsewhere is theirs.
pub(crate) fn owned_by_sub(p: &Profile, sub_id: &str, sub_group_id: Option<&str>) -> bool {
    let m = p.meta();
    m.sub_id.as_deref() == Some(sub_id) && m.group_id == sub_group_id.unwrap_or(BASE_GROUP_ID)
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

pub fn next_active_id_after_subscription_update(
    profiles: &[Profile],
    active_id: Option<&str>,
    sub_id: &str,
    fresh_mapped: &[Profile],
) -> Option<String> {
    refreshed_id(profiles, active_id?, sub_id, fresh_mapped)
}

pub fn refreshed_id(
    profiles: &[Profile],
    id: &str,
    sub_id: &str,
    fresh_mapped: &[Profile],
) -> Option<String> {
    let Some(old) = profiles.iter().find(|p| p.meta().id == id) else {
        return Some(id.to_string());
    };
    if old.meta().sub_id.as_deref() != Some(sub_id) {
        return Some(id.to_string());
    }
    if let Some(exact) = fresh_mapped.iter().find(|p| same_profile_identity(p, old)) {
        return Some(exact.meta().id.clone());
    }
    fresh_mapped
        .iter()
        .find(|p| p.protocol() == old.protocol() && p.meta().remarks == old.meta().remarks)
        .map(|p| p.meta().id.clone())
}

pub fn refreshed_id_in_group(
    profiles: &[Profile],
    id: &str,
    sub_id: &str,
    sub_group_id: Option<&str>,
    fresh_mapped: &[Profile],
) -> Option<String> {
    let Some(old) = profiles.iter().find(|p| p.meta().id == id) else {
        return Some(id.to_string());
    };
    if !owned_by_sub(old, sub_id, sub_group_id) {
        return Some(id.to_string());
    }
    if let Some(exact) = fresh_mapped.iter().find(|p| same_profile_identity(p, old)) {
        return Some(exact.meta().id.clone());
    }
    fresh_mapped
        .iter()
        .find(|p| p.protocol() == old.protocol() && p.meta().remarks == old.meta().remarks)
        .map(|p| p.meta().id.clone())
}

fn matching_old_profile<'a>(
    profiles: &'a [Profile],
    fresh: &Profile,
    sub_id: &str,
    sub_group_id: Option<&str>,
) -> Option<&'a Profile> {
    profiles
        .iter()
        .find(|p| owned_by_sub(p, sub_id, sub_group_id) && same_profile_identity(p, fresh))
        .or_else(|| {
            profiles.iter().find(|p| {
                owned_by_sub(p, sub_id, sub_group_id)
                    && p.protocol() == fresh.protocol()
                    && p.meta().remarks == fresh.meta().remarks
            })
        })
}

pub struct SubApplyResult {
    pub profiles: Vec<Profile>,
    pub subscriptions: Vec<Subscription>,
    pub active_id: Option<String>,
    pub active_target: Option<ActiveTarget>,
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
        .filter(|p| owned_by_sub(p, sub.id.as_str(), sub.group_id.as_deref()));
    let active_affected = old_active.is_some();
    let next_active = active_id.and_then(|id| {
        refreshed_id_in_group(profiles, id, &sub.id, sub.group_id.as_deref(), fresh_mapped)
    });

    // A share link carries no chain, so a refreshed profile keeps the `via` the
    // user gave its previous copy; then every `via` into this subscription follows
    // its hop to the hop's new id (or is dropped when the hop is gone).
    let mut fresh: Vec<Profile> = fresh_mapped.to_vec();
    for f in &mut fresh {
        if let Some(old) =
            matching_old_profile(profiles, f, sub.id.as_str(), sub.group_id.as_deref())
            && f.meta().via.is_none()
        {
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
            p.meta_mut().via = refreshed_id_in_group(
                profiles,
                &via,
                &sub.id,
                sub.group_id.as_deref(),
                fresh_mapped,
            );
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
        active_target: next_active
            .as_ref()
            .map(|id| ActiveTarget::Profile { id: id.clone() }),
        active_id: next_active,
        active_affected,
    }
}

/// Filter imported group members against the surviving mapped profiles before
/// stamping or applying member limits. Members that were valid servers in the
/// provider config but dropped by the subscription filter or platform protocol
/// withholding are removed so they do not consume member slots or appear as
/// broken entries; unsupported/missing tags stay unavailable.
pub fn filter_imported_groups_for_profiles(
    groups: &[ImportedGroup],
    mapped: &[Profile],
) -> Vec<ImportedGroup> {
    groups
        .iter()
        .map(|ig| {
            let mut dropped_tags = HashSet::new();
            let members =
                ig.members
                    .iter()
                    .filter(|im| {
                        if im.status != ImportedMemberStatus::Available {
                            return true;
                        }
                        let resolved =
                            im.profile_id
                                .as_deref()
                                .is_some_and(|pid| mapped.iter().any(|p| p.meta().id == pid))
                                || im.identity.as_ref().is_some_and(|snap| {
                                    mapped.iter().any(|p| snap.matches_profile(p))
                                });
                        if !resolved {
                            dropped_tags.insert(im.source_tag.as_str());
                        }
                        resolved
                    })
                    .cloned()
                    .collect();
            let selector_default = ig
                .selector_default
                .as_ref()
                .filter(|tag| !dropped_tags.contains(tag.as_str()))
                .cloned();
            ImportedGroup {
                source_tag: ig.source_tag.clone(),
                name: ig.name.clone(),
                mode: ig.mode,
                members,
                selector_default,
                options: ig.options.clone(),
            }
        })
        .collect()
}

/// Enforce `member_limit` on subscription-owned proxy groups while prioritizing
/// the selected member and available members over unavailable entries. Returns
/// the total number of dropped members across all groups of `sub_id`.
pub fn bound_subscription_group_members(
    groups: &mut [ProxyGroup],
    sub_id: &str,
    member_limit: usize,
) -> usize {
    let mut dropped = 0;
    for group in groups.iter_mut() {
        let ProxyGroupOrigin::Subscription { sub_id: s, .. } = &group.origin else {
            continue;
        };
        if s != sub_id || group.members.len() <= member_limit {
            continue;
        }
        let mut keep = vec![false; group.members.len()];
        let mut kept = 0usize;
        if let Some(sel) = group.selected_member_key.as_deref()
            && let Some(idx) = group.members.iter().position(|m| m.key == sel)
            && kept < member_limit
        {
            keep[idx] = true;
            kept += 1;
        }
        for (idx, member) in group.members.iter().enumerate() {
            if kept >= member_limit {
                break;
            }
            if !keep[idx] && member.profile_id.is_some() {
                keep[idx] = true;
                kept += 1;
            }
        }
        for (idx, _) in group.members.iter().enumerate() {
            if kept >= member_limit {
                break;
            }
            if !keep[idx] {
                keep[idx] = true;
                kept += 1;
            }
        }
        let before = group.members.len();
        let mut iter = keep.into_iter();
        group.members.retain(|_| iter.next().unwrap_or(false));
        dropped += before - group.members.len();
    }
    dropped
}

fn is_hashed_member_key(key: &str) -> bool {
    (key.starts_with("tag-r-") || key.starts_with("tag-h-") || key.starts_with("tag-c-"))
        && key.len() == 22
        && key[6..].bytes().all(|b| b.is_ascii_hexdigit())
}

fn recover_unavailable_member(
    member: &mut ProxyGroupMember,
    sub_id: &str,
    sub_group_id: Option<&str>,
    fresh_profiles: &[Profile],
) {
    if member.profile_id.is_some() {
        return;
    }
    if let Some(p) = fresh_profiles
        .iter()
        .find(|p| owned_by_sub(p, sub_id, sub_group_id) && member.identity.matches_profile(p))
        .or_else(|| {
            fresh_profiles.iter().find(|p| {
                owned_by_sub(p, sub_id, sub_group_id)
                    && p.protocol() == member.identity.protocol
                    && p.meta().remarks == member.identity.remarks
            })
        })
        .or_else(|| {
            member.source_tag.as_deref().and_then(|tag| {
                fresh_profiles
                    .iter()
                    .find(|p| owned_by_sub(p, sub_id, sub_group_id) && p.meta().remarks == tag)
            })
        })
    {
        member.profile_id = Some(p.meta().id.clone());
        if let Some(snap) = ProfileIdentity::from_profile(p) {
            member.identity = snap;
        }
    }
}

/// Reconcile proxy groups after a successful subscription update.
pub fn reconcile_subscription_proxy_groups(
    existing_groups: &[ProxyGroup],
    stamped_fresh_groups: &[ProxyGroup],
    sub_id: &str,
    old_profiles: &[Profile],
    fresh_profiles: &[Profile],
) -> Vec<ProxyGroup> {
    let sub_group_id = fresh_profiles.first().map(|p| p.meta().group_id.as_str());
    reconcile_subscription_proxy_groups_in_group(
        existing_groups,
        stamped_fresh_groups,
        sub_id,
        sub_group_id,
        true,
        old_profiles,
        fresh_profiles,
    )
}

/// Reconcile proxy groups for `sub_id` using its effective `sub_group_id`.
/// When `authoritative_groups` is false (e.g. legacy share-link fallback),
/// existing subscription-owned groups are preserved and repointed rather than
/// deleted.
pub fn reconcile_subscription_proxy_groups_in_group(
    existing_groups: &[ProxyGroup],
    stamped_fresh_groups: &[ProxyGroup],
    sub_id: &str,
    sub_group_id: Option<&str>,
    authoritative_groups: bool,
    old_profiles: &[Profile],
    fresh_profiles: &[Profile],
) -> Vec<ProxyGroup> {
    let mut out = Vec::new();
    let mut handled_fresh_tags = HashSet::new();

    for existing in existing_groups {
        match &existing.origin {
            ProxyGroupOrigin::Subscription {
                sub_id: s,
                source_tag,
            } if s == sub_id => {
                if !authoritative_groups {
                    let mut kept = existing.clone();
                    repoint_group_members(
                        &mut kept,
                        sub_id,
                        sub_group_id,
                        old_profiles,
                        fresh_profiles,
                    );
                    let selected = kept.selected_member_key.as_deref().and_then(|sel| {
                        kept.members
                            .iter()
                            .find(|m| m.key == sel)
                            .and_then(|m| m.profile_id.clone())
                    });
                    let mut missing = Vec::new();
                    for member in &mut kept.members {
                        let Some(previous_id) = member.profile_id.take() else {
                            continue;
                        };
                        let replaced = old_profiles.iter().any(|p| {
                            owned_by_sub(p, sub_id, sub_group_id) && p.meta().id == previous_id
                        });
                        if !replaced || selected.as_deref() == Some(previous_id.as_str()) {
                            member.profile_id = Some(previous_id);
                        } else {
                            missing.push(member.clone());
                        }
                    }
                    kept.members.extend(missing);
                    out.push(kept);
                    continue;
                }
                if !authoritative_groups {
                    out.push(existing.clone());
                    continue;
                }
                if let Some(fresh) = stamped_fresh_groups.iter().find(|fg| match &fg.origin {
                    ProxyGroupOrigin::Subscription {
                        sub_id: fs,
                        source_tag: ft,
                    } => fs == sub_id && ft == source_tag,
                    _ => false,
                }) {
                    handled_fresh_tags.insert(source_tag.clone());
                    let mut updated = fresh.clone();
                    updated.id.clone_from(&existing.id);
                    if fresh.mode == ProxyGroupMode::Manual {
                        // A group that just became Manual has no preference yet:
                        // the provider's selector default applies once. An existing
                        // Manual group keeps default-once behaviour instead.
                        let preserved = existing.selected_member_key.as_deref().and_then(|sel| {
                            let existing_member = existing.members.iter().find(|m| m.key == sel);
                            let existing_tag =
                                existing_member.and_then(|m| m.source_tag.as_deref());
                            existing_tag
                                .and_then(|tag| {
                                    fresh
                                        .members
                                        .iter()
                                        .find(|fm| fm.source_tag.as_deref() == Some(tag))
                                        .map(|fm| fm.key.clone())
                                })
                                .or_else(|| {
                                    fresh
                                        .members
                                        .iter()
                                        .find(|fm| fm.key == sel)
                                        .map(|fm| fm.key.clone())
                                })
                                .or_else(|| {
                                    existing_tag.map(crate::proxy_group::imported_member_key)
                                })
                                .or_else(|| {
                                    if existing_member.is_none() && is_hashed_member_key(sel) {
                                        Some(sel.to_string())
                                    } else {
                                        Some(crate::proxy_group::imported_member_key(sel))
                                    }
                                })
                        });
                        updated.selected_member_key = if existing.mode == ProxyGroupMode::Manual {
                            preserved
                        } else {
                            preserved.or_else(|| fresh.selected_member_key.clone())
                        };
                        // Retain a missing selected member as unavailable so the
                        // group keeps its preference without pointing at a ghost key.
                        if let Some(ref sel_key) = updated.selected_member_key
                            && !updated.members.iter().any(|m| m.key == *sel_key)
                        {
                            let missing = existing
                                .members
                                .iter()
                                .find(|m| {
                                    m.key == *sel_key
                                        || existing.selected_member_key.as_deref()
                                            == Some(m.key.as_str())
                                })
                                .cloned()
                                .map(|mut m| {
                                    m.key = sel_key.clone();
                                    m.profile_id = None;
                                    m
                                })
                                .unwrap_or_else(|| {
                                    let raw_sel =
                                        existing.selected_member_key.as_deref().unwrap_or(sel_key);
                                    ProxyGroupMember {
                                        key: sel_key.clone(),
                                        profile_id: None,
                                        identity: ProfileIdentity::unresolved(raw_sel),
                                        source_tag: (!is_hashed_member_key(raw_sel))
                                            .then(|| raw_sel.to_string()),
                                    }
                                });
                            updated.members.push(missing);
                        }
                        for member in &mut updated.members {
                            recover_unavailable_member(
                                member,
                                sub_id,
                                sub_group_id,
                                fresh_profiles,
                            );
                        }
                    } else {
                        updated.selected_member_key = None;
                    }
                    out.push(updated);
                }
                // Absent from fresh body -> dropped
            }
            ProxyGroupOrigin::Subscription { .. } => {
                let mut kept = existing.clone();
                repoint_group_members(
                    &mut kept,
                    sub_id,
                    sub_group_id,
                    old_profiles,
                    fresh_profiles,
                );
                out.push(kept);
            }
            ProxyGroupOrigin::User => {
                let mut kept = existing.clone();
                if kept.membership == ProxyGroupMembership::Explicit {
                    repoint_group_members(
                        &mut kept,
                        sub_id,
                        sub_group_id,
                        old_profiles,
                        fresh_profiles,
                    );
                }
                out.push(kept);
            }
        }
    }

    // Append new groups from fresh import:
    for fresh in stamped_fresh_groups {
        if let ProxyGroupOrigin::Subscription {
            sub_id: s,
            source_tag,
        } = &fresh.origin
            && s == sub_id
            && !handled_fresh_tags.contains(source_tag)
        {
            out.push(fresh.clone());
        }
    }

    out
}

fn repoint_group_members(
    group: &mut ProxyGroup,
    sub_id: &str,
    sub_group_id: Option<&str>,
    old_profiles: &[Profile],
    fresh_profiles: &[Profile],
) {
    for member in &mut group.members {
        if let Some(ref pid) = member.profile_id {
            let was_in_sub = old_profiles
                .iter()
                .any(|p| owned_by_sub(p, sub_id, sub_group_id) && p.meta().id == *pid);
            if was_in_sub {
                let new_id =
                    refreshed_id_in_group(old_profiles, pid, sub_id, sub_group_id, fresh_profiles);
                member.profile_id = new_id.clone();
                if let Some(ref nid) = new_id
                    && let Some(p) = fresh_profiles.iter().find(|p| p.meta().id == *nid)
                    && let Some(snap) = ProfileIdentity::from_profile(p)
                {
                    member.identity = snap;
                }
            }
        } else {
            recover_unavailable_member(member, sub_id, sub_group_id, fresh_profiles);
        }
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
        let (kept, removed) =
            deduplicate_profiles_scoped(&[a.clone(), b.clone(), c.clone()], None, Some("g1"));
        let ids: Vec<String> = kept.iter().map(|x| x.meta().id.clone()).collect();
        assert_eq!(ids, vec!["a".to_string(), "c".to_string()]);
        assert_eq!(removed, HashSet::from(["b".to_string()]));

        // No scope → dedup across everything (only first endpoint survives).
        let (kept_all, _) = deduplicate_profiles_scoped(&[a, b, c], None, None);
        assert_eq!(kept_all.len(), 1);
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
        let next =
            next_active_id_after_subscription_update(&profiles, Some("active"), "s1", &fresh);
        assert_eq!(next.as_deref(), Some(fresh[0].meta().id.as_str()));

        // When the active profile belongs to another subscription, it's untouched.
        let mut other = active.clone();
        other.meta_mut().sub_id = Some("s2".into());
        let keep = next_active_id_after_subscription_update(&[other], Some("active"), "s1", &fresh);
        assert_eq!(keep.as_deref(), Some("active"));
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
    fn stamp_imported_groups_sets_deterministic_id_and_initial_selection() {
        use crate::singbox_import::{ImportedGroup, ImportedGroupMember, ImportedMemberStatus};

        let mut prof =
            p("vless://11111111-1111-1111-1111-111111111111@de.example:443?type=tcp#Node 1");
        prof.meta_mut().id = "p-1".into();
        prof.meta_mut().sub_id = Some("s1".into());

        let imported = vec![
            ImportedGroup {
                source_tag: "proxy".into(),
                name: "Proxy Selector".into(),
                mode: ProxyGroupMode::Manual,
                members: vec![ImportedGroupMember {
                    source_tag: "node-1".into(),
                    profile_id: Some("p-1".into()),
                    identity: ProfileIdentity::from_profile(&prof),
                    status: ImportedMemberStatus::Available,
                }],
                selector_default: Some("node-1".into()),
                options: None,
            },
            ImportedGroup {
                source_tag: "auto".into(),
                name: "Auto Urltest".into(),
                mode: ProxyGroupMode::AutoLatency,
                members: vec![ImportedGroupMember {
                    source_tag: "node-1".into(),
                    profile_id: Some("p-1".into()),
                    identity: ProfileIdentity::from_profile(&prof),
                    status: ImportedMemberStatus::Available,
                }],
                selector_default: Some("node-1".into()),
                options: Some(crate::proxy_group::SingboxGroupOptions {
                    url: Some("https://cp.example.com".into()),
                    interval: Some("5m".into()),
                    ..Default::default()
                }),
            },
        ];

        let stamped = stamp_imported_groups(&imported, &[prof.clone()], "s1");
        assert_eq!(stamped.len(), 2);

        // Group 1: Manual selector
        assert_eq!(
            stamped[0].id,
            crate::proxy_group::deterministic_sub_group_id("s1", "proxy")
        );
        assert_eq!(stamped[0].name, "Proxy Selector");
        assert_eq!(stamped[0].mode, ProxyGroupMode::Manual);
        assert_eq!(stamped[0].selected_member_key.as_deref(), Some("node-1"));
        assert_eq!(stamped[0].members.len(), 1);
        assert_eq!(stamped[0].members[0].key, "node-1");
        assert_eq!(stamped[0].members[0].profile_id.as_deref(), Some("p-1"));
        assert_eq!(stamped[0].members[0].source_tag.as_deref(), Some("node-1"));

        // Group 2: AutoLatency urltest
        assert_eq!(
            stamped[1].id,
            crate::proxy_group::deterministic_sub_group_id("s1", "auto")
        );
        assert_eq!(stamped[1].mode, ProxyGroupMode::AutoLatency);
        assert_eq!(stamped[1].selected_member_key, None); // AutoLatency has no selected_member_key
        assert_eq!(
            stamped[1]
                .singbox_options
                .as_ref()
                .unwrap()
                .interval
                .as_deref(),
            Some("5m")
        );
    }

    #[test]
    fn reconcile_preserves_user_selection_across_uuid_churn() {
        use crate::singbox_import::{ImportedGroup, ImportedGroupMember, ImportedMemberStatus};

        let mut old_p1 =
            p("vless://11111111-1111-1111-1111-111111111111@de.example:443?type=tcp#Node 1");
        old_p1.meta_mut().id = "old-p1".into();
        old_p1.meta_mut().sub_id = Some("s1".into());

        let mut old_p2 =
            p("vless://22222222-2222-2222-2222-222222222222@nl.example:443?type=tcp#Node 2");
        old_p2.meta_mut().id = "old-p2".into();
        old_p2.meta_mut().sub_id = Some("s1".into());

        let old_profiles = vec![old_p1.clone(), old_p2.clone()];

        // Existing group has user selection preference on "node-2"
        let existing_group = ProxyGroup {
            id: "pg-s1-sel".into(),
            name: "Selector".into(),
            engine: crate::enums::CoreEngine::SingBox,
            origin: ProxyGroupOrigin::Subscription {
                sub_id: "s1".into(),
                source_tag: "sel".into(),
            },
            mode: ProxyGroupMode::Manual,
            membership: ProxyGroupMembership::Explicit,
            members: vec![
                ProxyGroupMember {
                    key: "node-1".into(),
                    profile_id: Some("old-p1".into()),
                    identity: ProfileIdentity::from_profile(&old_p1).unwrap(),
                    source_tag: Some("node-1".into()),
                },
                ProxyGroupMember {
                    key: "node-2".into(),
                    profile_id: Some("old-p2".into()),
                    identity: ProfileIdentity::from_profile(&old_p2).unwrap(),
                    source_tag: Some("node-2".into()),
                },
            ],
            selected_member_key: Some("node-2".into()),
            singbox_options: None,
        };

        // Fresh fetch re-creates profiles with new UUIDs
        let mut fresh_p1 = old_p1.clone();
        fresh_p1.meta_mut().id = "fresh-p1".into();
        let mut fresh_p2 = old_p2.clone();
        fresh_p2.meta_mut().id = "fresh-p2".into();
        let fresh_profiles = vec![fresh_p1.clone(), fresh_p2.clone()];

        let fresh_imported = vec![ImportedGroup {
            source_tag: "sel".into(),
            name: "Selector".into(),
            mode: ProxyGroupMode::Manual,
            members: vec![
                ImportedGroupMember {
                    source_tag: "node-1".into(),
                    profile_id: Some("fresh-p1".into()),
                    identity: ProfileIdentity::from_profile(&fresh_p1),
                    status: ImportedMemberStatus::Available,
                },
                ImportedGroupMember {
                    source_tag: "node-2".into(),
                    profile_id: Some("fresh-p2".into()),
                    identity: ProfileIdentity::from_profile(&fresh_p2),
                    status: ImportedMemberStatus::Available,
                },
            ],
            selector_default: Some("node-1".into()), // default is node-1, but user had chosen node-2
            options: None,
        }];

        let stamped = stamp_imported_groups(&fresh_imported, &fresh_profiles, "s1");
        let reconciled = reconcile_subscription_proxy_groups(
            &[existing_group],
            &stamped,
            "s1",
            &old_profiles,
            &fresh_profiles,
        );

        assert_eq!(reconciled.len(), 1);
        // User selection "node-2" must be preserved, not overwritten by selector_default "node-1"
        assert_eq!(reconciled[0].selected_member_key.as_deref(), Some("node-2"));
        // Member keys are unchanged, and profile_ids point to fresh UUIDs
        assert_eq!(reconciled[0].members[0].key, "node-1");
        assert_eq!(
            reconciled[0].members[0].profile_id.as_deref(),
            Some("fresh-p1")
        );
        assert_eq!(reconciled[0].members[1].key, "node-2");
        assert_eq!(
            reconciled[0].members[1].profile_id.as_deref(),
            Some("fresh-p2")
        );
    }

    #[test]
    fn reconcile_preserves_user_selection_when_member_temporarily_missing() {
        use crate::singbox_import::{ImportedGroup, ImportedGroupMember, ImportedMemberStatus};

        let mut old_p1 =
            p("vless://11111111-1111-1111-1111-111111111111@de.example:443?type=tcp#Node 1");
        old_p1.meta_mut().id = "old-p1".into();
        old_p1.meta_mut().sub_id = Some("s1".into());

        let existing_group = ProxyGroup {
            id: "pg-s1-sel".into(),
            name: "Selector".into(),
            engine: crate::enums::CoreEngine::SingBox,
            origin: ProxyGroupOrigin::Subscription {
                sub_id: "s1".into(),
                source_tag: "sel".into(),
            },
            mode: ProxyGroupMode::Manual,
            membership: ProxyGroupMembership::Explicit,
            members: vec![ProxyGroupMember {
                key: "node-1".into(),
                profile_id: Some("old-p1".into()),
                identity: ProfileIdentity::from_profile(&old_p1).unwrap(),
                source_tag: Some("node-1".into()),
            }],
            selected_member_key: Some("node-temp-gone".into()),
            singbox_options: None,
        };

        let mut fresh_p1 = old_p1.clone();
        fresh_p1.meta_mut().id = "fresh-p1".into();

        let fresh_imported = vec![ImportedGroup {
            source_tag: "sel".into(),
            name: "Selector Updated".into(),
            mode: ProxyGroupMode::Manual,
            members: vec![ImportedGroupMember {
                source_tag: "node-1".into(),
                profile_id: Some("fresh-p1".into()),
                identity: ProfileIdentity::from_profile(&fresh_p1),
                status: ImportedMemberStatus::Available,
            }],
            selector_default: Some("node-1".into()),
            options: None,
        }];

        let stamped = stamp_imported_groups(&fresh_imported, &[fresh_p1.clone()], "s1");
        let reconciled = reconcile_subscription_proxy_groups(
            &[existing_group],
            &stamped,
            "s1",
            &[old_p1],
            &[fresh_p1],
        );

        assert_eq!(reconciled.len(), 1);
        // Recovery semantics: preserve preference even when temporarily missing
        assert_eq!(
            reconciled[0].selected_member_key.as_deref(),
            Some("node-temp-gone")
        );
    }

    #[test]
    fn reconcile_adds_new_groups_and_removes_absent_groups() {
        use crate::singbox_import::{ImportedGroup, ImportedGroupMember, ImportedMemberStatus};

        let mut p1 =
            p("vless://11111111-1111-1111-1111-111111111111@de.example:443?type=tcp#Node 1");
        p1.meta_mut().id = "p-1".into();
        p1.meta_mut().sub_id = Some("s1".into());

        let old_group = ProxyGroup {
            id: "pg-s1-old-tag".into(),
            name: "Old Group".into(),
            engine: crate::enums::CoreEngine::SingBox,
            origin: ProxyGroupOrigin::Subscription {
                sub_id: "s1".into(),
                source_tag: "old-tag".into(),
            },
            mode: ProxyGroupMode::Manual,
            membership: ProxyGroupMembership::Explicit,
            members: vec![],
            selected_member_key: None,
            singbox_options: None,
        };

        let fresh_imported = vec![ImportedGroup {
            source_tag: "new-tag".into(),
            name: "New Group".into(),
            mode: ProxyGroupMode::Manual,
            members: vec![ImportedGroupMember {
                source_tag: "node-1".into(),
                profile_id: Some("p-1".into()),
                identity: ProfileIdentity::from_profile(&p1),
                status: ImportedMemberStatus::Available,
            }],
            selector_default: Some("node-1".into()),
            options: None,
        }];

        let stamped = stamp_imported_groups(&fresh_imported, &[p1.clone()], "s1");
        let reconciled = reconcile_subscription_proxy_groups(
            &[old_group],
            &stamped,
            "s1",
            &[p1.clone()],
            &[p1.clone()],
        );

        assert_eq!(reconciled.len(), 1);
        assert_eq!(
            reconciled[0].id,
            crate::proxy_group::deterministic_sub_group_id("s1", "new-tag")
        );
        assert_eq!(reconciled[0].selected_member_key.as_deref(), Some("node-1"));
    }

    #[test]
    fn reconcile_recovers_unavailable_member_in_user_group_when_profile_returns() {
        let mut prof =
            p("vless://11111111-1111-1111-1111-111111111111@de.example:443?type=tcp#Node 1");
        prof.meta_mut().id = "fresh-p1".into();
        prof.meta_mut().sub_id = Some("s1".into());

        let ident = ProfileIdentity::from_profile(&prof).unwrap();

        // User group has an unavailable member (profile_id is None) with matching identity
        let user_group = ProxyGroup {
            id: "user-group".into(),
            name: "My Group".into(),
            engine: crate::enums::CoreEngine::SingBox,
            origin: ProxyGroupOrigin::User,
            mode: ProxyGroupMode::Manual,
            membership: ProxyGroupMembership::Explicit,
            members: vec![ProxyGroupMember {
                key: "k1".into(),
                profile_id: None,
                identity: ident,
                source_tag: None,
            }],
            selected_member_key: Some("k1".into()),
            singbox_options: None,
        };

        let reconciled =
            reconcile_subscription_proxy_groups(&[user_group], &[], "s1", &[], &[prof]);

        assert_eq!(reconciled.len(), 1);
        assert_eq!(
            reconciled[0].members[0].profile_id.as_deref(),
            Some("fresh-p1")
        );
    }

    #[test]
    fn reconcile_refresh_adding_default_to_existing_group_with_none_selection_stays_none() {
        use crate::singbox_import::{ImportedGroup, ImportedGroupMember, ImportedMemberStatus};

        let mut p1 =
            p("vless://11111111-1111-1111-1111-111111111111@de.example:443?type=tcp#Node 1");
        p1.meta_mut().id = "p-1".into();
        p1.meta_mut().sub_id = Some("s1".into());

        let existing_group = ProxyGroup {
            id: "pg-s1-sel".into(),
            name: "Selector".into(),
            engine: crate::enums::CoreEngine::SingBox,
            origin: ProxyGroupOrigin::Subscription {
                sub_id: "s1".into(),
                source_tag: "sel".into(),
            },
            mode: ProxyGroupMode::Manual,
            membership: ProxyGroupMembership::Explicit,
            members: vec![ProxyGroupMember {
                key: "node-1".into(),
                profile_id: Some("p-1".into()),
                identity: ProfileIdentity::from_profile(&p1).unwrap(),
                source_tag: Some("node-1".into()),
            }],
            selected_member_key: None,
            singbox_options: None,
        };

        let fresh_imported = vec![ImportedGroup {
            source_tag: "sel".into(),
            name: "Selector".into(),
            mode: ProxyGroupMode::Manual,
            members: vec![ImportedGroupMember {
                source_tag: "node-1".into(),
                profile_id: Some("p-1".into()),
                identity: ProfileIdentity::from_profile(&p1),
                status: ImportedMemberStatus::Available,
            }],
            selector_default: Some("node-1".into()),
            options: None,
        }];

        let stamped = stamp_imported_groups(&fresh_imported, &[p1.clone()], "s1");
        let reconciled = reconcile_subscription_proxy_groups(
            &[existing_group],
            &stamped,
            "s1",
            &[p1.clone()],
            &[p1.clone()],
        );

        assert_eq!(reconciled.len(), 1);
        assert_eq!(reconciled[0].selected_member_key, None);
    }

    #[test]
    fn moved_profiles_stay_untouched_when_sub_group_is_none_or_assigned() {
        for sub_group in [None, Some("g-sub")] {
            let effective = sub_group.unwrap_or(BASE_GROUP_ID);
            let s = sub("s1", sub_group);

            let mut owned = p("vless://11111111-1111-1111-1111-111111111111@a.ex:443?type=tcp#A");
            owned.meta_mut().id = "owned-old".into();
            owned.meta_mut().sub_id = Some("s1".into());
            owned.meta_mut().group_id = effective.into();

            let mut moved = p("vless://11111111-1111-1111-1111-111111111111@a.ex:443?type=tcp#A");
            moved.meta_mut().id = "moved-id".into();
            moved.meta_mut().sub_id = Some("s1".into());
            moved.meta_mut().group_id = "g-custom".into();

            let mut fresh = p("vless://22222222-2222-2222-2222-222222222222@a.ex:443?type=tcp#A");
            fresh.meta_mut().id = "fresh-id".into();
            let mapped = map_fetched_subscription_profiles(&[fresh], &s, &profile_filter_regex(""));

            let res = apply_subscription_profiles(
                &[owned.clone(), moved.clone()],
                std::slice::from_ref(&s),
                Some("moved-id"),
                &s,
                &mapped,
                "now",
            );
            assert_eq!(res.active_id.as_deref(), Some("moved-id"));
            assert!(!res.active_affected);
            assert!(res.profiles.iter().any(|x| x.meta().id == "moved-id"));
            assert!(res.profiles.iter().any(|x| x.meta().id == "fresh-id"));
            assert!(!res.profiles.iter().any(|x| x.meta().id == "owned-old"));

            assert_eq!(
                refreshed_id_in_group(
                    &[owned.clone(), moved.clone()],
                    "moved-id",
                    "s1",
                    sub_group,
                    &mapped,
                )
                .as_deref(),
                Some("moved-id")
            );

            let user_group = ProxyGroup {
                id: "ug".into(),
                name: "User".into(),
                engine: crate::enums::CoreEngine::SingBox,
                origin: ProxyGroupOrigin::User,
                mode: ProxyGroupMode::Manual,
                membership: ProxyGroupMembership::Explicit,
                members: vec![ProxyGroupMember {
                    key: "k-moved".into(),
                    profile_id: Some("moved-id".into()),
                    identity: ProfileIdentity::from_profile(&moved).unwrap(),
                    source_tag: None,
                }],
                selected_member_key: Some("k-moved".into()),
                singbox_options: None,
            };
            let reconciled = reconcile_subscription_proxy_groups_in_group(
                &[user_group],
                &[],
                "s1",
                sub_group,
                true,
                &[owned, moved],
                &mapped,
            );
            assert_eq!(
                reconciled[0].members[0].profile_id.as_deref(),
                Some("moved-id")
            );
        }
    }

    #[test]
    fn via_preserved_across_endpoint_change_with_same_name() {
        let s = sub("s1", Some("g-main"));
        let mut old = p("vless://11111111-1111-1111-1111-111111111111@old.ex:443?type=tcp#Exit");
        old.meta_mut().id = "old-exit".into();
        old.meta_mut().sub_id = Some("s1".into());
        old.meta_mut().via = Some("manual-hop".into());

        let mut hop = p("trojan://pw@hop.ex:443#Hop");
        hop.meta_mut().id = "manual-hop".into();

        let mut fresh = p("vless://22222222-2222-2222-2222-222222222222@new.ex:8443?type=tcp#Exit");
        fresh.meta_mut().id = "new-exit".into();
        let mapped = map_fetched_subscription_profiles(&[fresh], &s, &profile_filter_regex(""));

        let res = apply_subscription_profiles(
            &[old, hop],
            std::slice::from_ref(&s),
            None,
            &s,
            &mapped,
            "now",
        );
        let updated = res
            .profiles
            .iter()
            .find(|x| x.meta().id == "new-exit")
            .unwrap();
        assert_eq!(updated.meta().via.as_deref(), Some("manual-hop"));
    }

    #[test]
    fn dedup_preserves_distinct_via_chains_and_remaps_via_references() {
        let mut hop_a1 = p("trojan://pw@hop-a.ex:443#HopA1");
        hop_a1.meta_mut().id = "hop-a1".into();
        let mut hop_a2 = p("trojan://pw@hop-a.ex:443#HopA2");
        hop_a2.meta_mut().id = "hop-a2".into();
        let mut hop_b = p("trojan://pw@hop-b.ex:443#HopB");
        hop_b.meta_mut().id = "hop-b".into();

        let mut exit_direct =
            p("vless://11111111-1111-1111-1111-111111111111@exit.ex:443?type=tcp#Direct");
        exit_direct.meta_mut().id = "exit-direct".into();
        let mut exit_via_a2 =
            p("vless://11111111-1111-1111-1111-111111111111@exit.ex:443?type=tcp#ViaA2");
        exit_via_a2.meta_mut().id = "exit-via-a2".into();
        exit_via_a2.meta_mut().via = Some("hop-a2".into());
        let mut exit_via_b =
            p("vless://11111111-1111-1111-1111-111111111111@exit.ex:443?type=tcp#ViaB");
        exit_via_b.meta_mut().id = "exit-via-b".into();
        exit_via_b.meta_mut().via = Some("hop-b".into());

        let (kept, removed, remap) = deduplicate_profiles_scoped_with_remap(
            &[hop_a1, hop_a2, hop_b, exit_direct, exit_via_a2, exit_via_b],
            None,
            None,
        );
        assert_eq!(removed.len(), 1);
        assert_eq!(remap.get("hop-a2").map(String::as_str), Some("hop-a1"));
        assert_eq!(kept.len(), 5);
        let kept_via_a = kept.iter().find(|x| x.meta().id == "exit-via-a2").unwrap();
        assert_eq!(kept_via_a.meta().via.as_deref(), Some("hop-a1"));
        assert!(kept.iter().any(|x| x.meta().id == "exit-direct"));
        assert!(kept.iter().any(|x| x.meta().id == "exit-via-b"));
    }

    #[test]
    fn reconcile_retains_missing_selected_member_and_recovers_by_name_or_source_tag() {
        use crate::singbox_import::{ImportedGroup, ImportedGroupMember, ImportedMemberStatus};

        let mut p1 =
            p("vless://11111111-1111-1111-1111-111111111111@de.example:443?type=tcp#Node 1");
        p1.meta_mut().id = "p-1".into();
        p1.meta_mut().sub_id = Some("s1".into());

        let mut p2 =
            p("vless://22222222-2222-2222-2222-222222222222@nl.example:443?type=tcp#Node 2");
        p2.meta_mut().id = "p-2".into();
        p2.meta_mut().sub_id = Some("s1".into());

        let existing_group = ProxyGroup {
            id: crate::proxy_group::deterministic_sub_group_id("s1", "sel"),
            name: "Selector".into(),
            engine: crate::enums::CoreEngine::SingBox,
            origin: ProxyGroupOrigin::Subscription {
                sub_id: "s1".into(),
                source_tag: "sel".into(),
            },
            mode: ProxyGroupMode::Manual,
            membership: ProxyGroupMembership::Explicit,
            members: vec![
                ProxyGroupMember {
                    key: "node-1".into(),
                    profile_id: Some("p-1".into()),
                    identity: ProfileIdentity::from_profile(&p1).unwrap(),
                    source_tag: Some("node-1".into()),
                },
                ProxyGroupMember {
                    key: "node-2".into(),
                    profile_id: Some("p-2".into()),
                    identity: ProfileIdentity::from_profile(&p2).unwrap(),
                    source_tag: Some("node-2".into()),
                },
            ],
            selected_member_key: Some("node-2".into()),
            singbox_options: None,
        };

        // Refresh drops node-2 from fresh members: node-2 must stay in members as unavailable.
        let fresh_imported = vec![ImportedGroup {
            source_tag: "sel".into(),
            name: "Selector".into(),
            mode: ProxyGroupMode::Manual,
            members: vec![ImportedGroupMember {
                source_tag: "node-1".into(),
                profile_id: Some("p-1".into()),
                identity: ProfileIdentity::from_profile(&p1),
                status: ImportedMemberStatus::Available,
            }],
            selector_default: Some("node-1".into()),
            options: None,
        }];
        let stamped = stamp_imported_groups(&fresh_imported, std::slice::from_ref(&p1), "s1");
        let reconciled = reconcile_subscription_proxy_groups(
            &[existing_group],
            &stamped,
            "s1",
            &[p1.clone(), p2],
            std::slice::from_ref(&p1),
        );
        assert_eq!(reconciled[0].selected_member_key.as_deref(), Some("node-2"));
        let retained = reconciled[0]
            .members
            .iter()
            .find(|m| m.key == "node-2")
            .expect("missing selected member retained as unavailable");
        assert_eq!(retained.profile_id, None);

        // Next refresh brings back Node 2 on a new endpoint: user group recovers by name.
        let mut p2_moved_ep =
            p("vless://33333333-3333-3333-3333-333333333333@nl2.example:8443?type=tcp#Node 2");
        p2_moved_ep.meta_mut().id = "p-2-new".into();
        p2_moved_ep.meta_mut().sub_id = Some("s1".into());
        let user_group = ProxyGroup {
            id: "ug".into(),
            name: "User".into(),
            engine: crate::enums::CoreEngine::SingBox,
            origin: ProxyGroupOrigin::User,
            mode: ProxyGroupMode::Manual,
            membership: ProxyGroupMembership::Explicit,
            members: vec![retained.clone()],
            selected_member_key: Some("node-2".into()),
            singbox_options: None,
        };
        let recovered =
            reconcile_subscription_proxy_groups(&[user_group], &[], "s1", &[], &[p1, p2_moved_ep]);
        assert_eq!(
            recovered[0].members[0].profile_id.as_deref(),
            Some("p-2-new")
        );
    }

    #[test]
    fn reconcile_auto_to_manual_transition_applies_selector_default() {
        use crate::singbox_import::{ImportedGroup, ImportedGroupMember, ImportedMemberStatus};

        let mut p1 =
            p("vless://11111111-1111-1111-1111-111111111111@de.example:443?type=tcp#Node 1");
        p1.meta_mut().id = "p-1".into();
        p1.meta_mut().sub_id = Some("s1".into());

        let existing_auto = ProxyGroup {
            id: crate::proxy_group::deterministic_sub_group_id("s1", "grp"),
            name: "Group".into(),
            engine: crate::enums::CoreEngine::SingBox,
            origin: ProxyGroupOrigin::Subscription {
                sub_id: "s1".into(),
                source_tag: "grp".into(),
            },
            mode: ProxyGroupMode::AutoLatency,
            membership: ProxyGroupMembership::Explicit,
            members: vec![ProxyGroupMember {
                key: "node-1".into(),
                profile_id: Some("p-1".into()),
                identity: ProfileIdentity::from_profile(&p1).unwrap(),
                source_tag: Some("node-1".into()),
            }],
            selected_member_key: None,
            singbox_options: None,
        };

        let fresh_manual = vec![ImportedGroup {
            source_tag: "grp".into(),
            name: "Group".into(),
            mode: ProxyGroupMode::Manual,
            members: vec![ImportedGroupMember {
                source_tag: "node-1".into(),
                profile_id: Some("p-1".into()),
                identity: ProfileIdentity::from_profile(&p1),
                status: ImportedMemberStatus::Available,
            }],
            selector_default: Some("node-1".into()),
            options: None,
        }];
        let stamped = stamp_imported_groups(&fresh_manual, std::slice::from_ref(&p1), "s1");
        let reconciled = reconcile_subscription_proxy_groups(
            &[existing_auto],
            &stamped,
            "s1",
            std::slice::from_ref(&p1),
            std::slice::from_ref(&p1),
        );
        assert_eq!(reconciled[0].mode, ProxyGroupMode::Manual);
        assert_eq!(reconciled[0].selected_member_key.as_deref(), Some("node-1"));
    }

    #[test]
    fn legacy_fallback_preserves_and_repoints_existing_subscription_groups() {
        let mut old_p =
            p("vless://11111111-1111-1111-1111-111111111111@de.example:443?type=tcp#Node 1");
        old_p.meta_mut().id = "old-p".into();
        old_p.meta_mut().sub_id = Some("s1".into());

        let mut fresh_p = old_p.clone();
        fresh_p.meta_mut().id = "fresh-p".into();

        let existing_group = ProxyGroup {
            id: crate::proxy_group::deterministic_sub_group_id("s1", "sel"),
            name: "Selector".into(),
            engine: crate::enums::CoreEngine::SingBox,
            origin: ProxyGroupOrigin::Subscription {
                sub_id: "s1".into(),
                source_tag: "sel".into(),
            },
            mode: ProxyGroupMode::Manual,
            membership: ProxyGroupMembership::Explicit,
            members: vec![ProxyGroupMember {
                key: "node-1".into(),
                profile_id: Some("old-p".into()),
                identity: ProfileIdentity::from_profile(&old_p).unwrap(),
                source_tag: Some("node-1".into()),
            }],
            selected_member_key: Some("node-1".into()),
            singbox_options: None,
        };

        let reconciled = reconcile_subscription_proxy_groups_in_group(
            &[existing_group],
            &[],
            "s1",
            None,
            false,
            &[old_p],
            &[fresh_p],
        );
        assert_eq!(reconciled.len(), 1);
        assert_eq!(
            reconciled[0].members[0].profile_id.as_deref(),
            Some("fresh-p")
        );
    }

    #[test]
    fn filter_and_bound_imported_groups_prioritizes_selected_and_available_members() {
        use crate::singbox_import::{ImportedGroup, ImportedGroupMember, ImportedMemberStatus};

        let mut keep = p("vless://11111111-1111-1111-1111-111111111111@us.example:443?type=tcp#US");
        keep.meta_mut().id = "keep-id".into();
        let mut dropped =
            p("vless://22222222-2222-2222-2222-222222222222@hk.example:443?type=tcp#HK");
        dropped.meta_mut().id = "drop-id".into();

        let imported = vec![ImportedGroup {
            source_tag: "sel".into(),
            name: "Selector".into(),
            mode: ProxyGroupMode::Manual,
            members: vec![
                ImportedGroupMember {
                    source_tag: "hk".into(),
                    profile_id: Some("drop-id".into()),
                    identity: ProfileIdentity::from_profile(&dropped),
                    status: ImportedMemberStatus::Available,
                },
                ImportedGroupMember {
                    source_tag: "unknown-1".into(),
                    profile_id: None,
                    identity: None,
                    status: ImportedMemberStatus::UnknownTag,
                },
                ImportedGroupMember {
                    source_tag: "unknown-2".into(),
                    profile_id: None,
                    identity: None,
                    status: ImportedMemberStatus::UnknownTag,
                },
                ImportedGroupMember {
                    source_tag: "us".into(),
                    profile_id: Some("keep-id".into()),
                    identity: ProfileIdentity::from_profile(&keep),
                    status: ImportedMemberStatus::Available,
                },
            ],
            selector_default: Some("hk".into()),
            options: None,
        }];

        let filtered = filter_imported_groups_for_profiles(&imported, std::slice::from_ref(&keep));
        assert_eq!(filtered[0].selector_default, None);
        assert_eq!(filtered[0].members.len(), 3);
        assert!(!filtered[0].members.iter().any(|m| m.source_tag == "hk"));

        let mut stamped = stamp_imported_groups(&filtered, &[keep], "s1");
        let truncated = bound_subscription_group_members(&mut stamped, "s1", 2);
        assert_eq!(truncated, 1);
        assert_eq!(stamped[0].members.len(), 2);
        assert!(stamped[0].members.iter().any(|m| m.key == "us"));
    }
}
