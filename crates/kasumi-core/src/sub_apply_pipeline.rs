//! Pure subscription-apply pipeline shared by the WASM web shell and the
//! daemon/backend. It owns the state mutation (profile replacement, repointing,
//! dedup, write fixups); callers keep their own IO, locks, metadata and restart
//! policy.

use std::collections::{HashMap, HashSet};

use crate::profile::Profile;
use crate::route::repoint_profile_ids;
use crate::state::{AppState, Subscription, apply_write_fixups};
use crate::sub_apply::{
    DedupScope, apply_profile_safety_filters, apply_subscription_profiles, dedup_profiles_in_state,
    refreshed_ids,
};

/// Platform-provided decisions for one subscription apply.
#[derive(Debug, Clone, Copy)]
pub struct SubApplyOptions<'a> {
    /// Dedup scope when `dedup_on_update` is enabled. Use
    /// [`DedupScope::for_subscription_group`] so a subscription with no explicit
    /// group stays in the base group instead of being deduped across every group.
    pub dedup_scope: DedupScope<'a>,
    /// Protocols this target cannot run. Withheld only when
    /// `withhold_unavailable` is true.
    pub unavailable_protocols: &'a [crate::profile::Protocol],
    /// Whether unavailable-protocol withholding applies for this caller/target.
    pub withhold_unavailable: bool,
    /// Whether this subscription may keep provider-owned custom configs.
    pub allow_provider_configs: bool,
    /// Deduplicate resulting profiles within `dedup_scope`.
    pub dedup_on_update: bool,
}

/// Result of the pure apply pipeline.
#[derive(Debug, Clone)]
pub struct SubApplyPipelineResult {
    /// The next canonicalized state (fixups already applied).
    pub state: AppState,
    /// Where each old profile id points after the refresh.
    pub refreshed_ids: HashMap<String, Option<String>>,
    /// The updated subscription record from the new state.
    pub changed_sub: Subscription,
    /// Profile ids that were owned by this subscription before the refresh but
    /// are no longer present afterwards (not matched to a fresh profile).
    pub refresh_dropped_profile_ids: Vec<String>,
    /// Profile ids removed by the post-apply dedup pass.
    pub dedup_dropped_profile_ids: Vec<String>,
    /// Profiles withheld because their protocol is unavailable on the target.
    pub unavailable_profiles_withheld: usize,
    /// Whether the active profile, or a hop it uses, belonged to this
    /// subscription before the refresh.
    pub active_affected: bool,
    /// The write-side invariants were applied before this result was returned.
    pub write_fixups_applied: bool,
}

/// Apply already-mapped fetched profiles to `state` for `sub_id`.
///
/// `mapped_profiles` are the subscription profiles already selected/mapped for
/// this subscription (filter applied, group/sub stamped). The pipeline applies
/// the shared safety rules (provider-config withdrawal, optional unavailable
/// withholding), replaces the subscription's owned profiles, repoints profile
/// references, optionally dedups, and applies write fixups.
///
/// `before_finalize` runs after profiles/subscriptions/active_id are replaced
/// and references repointed, but before dedup and write fixups. The backend uses
/// it to apply subscription metadata that must remain backend-only; WASM passes a
/// no-op.
pub fn run_subscription_apply_pipeline<F>(
    state: &AppState,
    sub_id: &str,
    mapped_profiles: &[Profile],
    fetched_at: &str,
    options: SubApplyOptions<'_>,
    mut before_finalize: F,
) -> Result<SubApplyPipelineResult, String>
where
    F: FnMut(&mut AppState, &Subscription),
{
    let sub = state
        .subscriptions
        .iter()
        .find(|s| s.id == sub_id)
        .cloned()
        .ok_or_else(|| format!("subscription not found: {sub_id}"))?;

    let mut mapped: Vec<Profile> = mapped_profiles.to_vec();
    let unavailable_profiles_withheld = if options.withhold_unavailable {
        mapped
            .iter()
            .filter(|p| options.unavailable_protocols.contains(&p.protocol()))
            .count()
    } else {
        0
    };
    apply_profile_safety_filters(
        &mut mapped,
        options.unavailable_protocols,
        options.withhold_unavailable,
        options.allow_provider_configs,
    );

    let refreshed = refreshed_ids(&state.profiles, &sub.id, sub.group_id.as_deref(), &mapped);
    let refresh_dropped_profile_ids: Vec<String> = refreshed
        .iter()
        .filter_map(|(old, new)| new.is_none().then_some(old.clone()))
        .collect();

    let res = apply_subscription_profiles(
        &state.profiles,
        &state.subscriptions,
        state.active_id.as_deref(),
        &sub,
        &mapped,
        fetched_at,
    );

    let mut next = state.clone();
    repoint_profile_ids(&mut next, &|id| {
        refreshed
            .get(id)
            .cloned()
            .unwrap_or_else(|| Some(id.to_owned()))
    });
    next.profiles = res.profiles;
    next.subscriptions = res.subscriptions;
    next.active_id = res.active_id;

    // Explicit group members ride the same authoritative mapping as routes:
    // a member re-created under a fresh id resolves to its successor before
    // group fixups build the candidate (identity fallback alone cannot —
    // a changed endpoint changes the identity too). A member the mapping
    // explicitly removes stays listed but unresolved, never silently
    // dropped or left pointing at a dangling id.
    for group in &mut next.proxy_groups {
        for member in &mut group.members {
            let Some(profile_id) = member.profile_id.clone() else {
                continue;
            };
            match refreshed.get(&profile_id) {
                Some(Some(successor)) => {
                    member.profile_id = Some(successor.clone());
                    if let Some(profile) = next.profiles.iter().find(|p| p.meta().id == *successor)
                    {
                        member.identity =
                            crate::proxy_group::ProfileIdentity::from_profile(profile);
                    }
                }
                Some(None) => member.profile_id = None,
                None => {}
            }
        }
    }

    let changed_sub = next
        .subscriptions
        .iter()
        .find(|s| s.id == sub_id)
        .cloned()
        .ok_or_else(|| format!("subscription not found after apply: {sub_id}"))?;
    before_finalize(&mut next, &changed_sub);

    let mut dedup_dropped_profile_ids = Vec::new();
    if options.dedup_on_update {
        let before: HashSet<String> = next.profiles.iter().map(|p| p.meta().id.clone()).collect();
        let active_id = next.active_id.clone();
        dedup_profiles_in_state(&mut next, active_id.as_deref(), options.dedup_scope);
        let after: HashSet<String> = next.profiles.iter().map(|p| p.meta().id.clone()).collect();
        dedup_dropped_profile_ids = before.difference(&after).cloned().collect();
        dedup_dropped_profile_ids.sort();
    }

    apply_write_fixups(&mut next);

    let changed_sub = next
        .subscriptions
        .iter()
        .find(|s| s.id == sub_id)
        .cloned()
        .ok_or_else(|| format!("subscription not found after finalize: {sub_id}"))?;

    Ok(SubApplyPipelineResult {
        state: next,
        refreshed_ids: refreshed,
        changed_sub,
        refresh_dropped_profile_ids,
        dedup_dropped_profile_ids,
        unavailable_profiles_withheld,
        active_affected: res.active_affected,
        write_fixups_applied: true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::share::parse_share_link;
    use crate::state::{BASE_GROUP_ID, Subscription, default_app_state};

    fn p(uri: &str) -> Profile {
        parse_share_link(uri, None).unwrap()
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
    fn pipeline_withholds_unavailable_protocols_when_requested() {
        let mut state = default_app_state();
        let mut s = sub("s1", Some("g-main"));
        s.allow_provider_configs = true;
        state.subscriptions.push(s.clone());
        let naive = p("naive+https://user:pass@n.example:443#Naive");
        let ok = p("vless://11111111-1111-1111-1111-111111111111@e.example:443?security=tls#OK");
        let mapped = crate::sub_apply::map_subscription_profiles(&s, &[naive, ok]).unwrap();

        let out = run_subscription_apply_pipeline(
            &state,
            "s1",
            &mapped,
            "2026-06-14T00:00:00Z",
            SubApplyOptions {
                dedup_scope: DedupScope::for_subscription_group(s.group_id.as_deref()),
                unavailable_protocols: &[crate::profile::Protocol::Naive],
                withhold_unavailable: true,
                allow_provider_configs: true,
                dedup_on_update: false,
            },
            |_next, _changed| {},
        )
        .unwrap();

        let remarks: Vec<&str> = out
            .state
            .profiles
            .iter()
            .map(|p| p.meta().remarks.as_str())
            .collect();
        assert_eq!(remarks, vec!["OK"]);
    }

    #[test]
    fn pipeline_groupless_sub_dedups_in_base_group_not_globally() {
        let mut state = default_app_state();
        state.settings.dedup_on_update = true;
        state.groups.push(crate::state::Group {
            id: "g2".into(),
            name: "Two".into(),
            sub_id: None,
        });
        let mut s = sub("s1", None);
        s.group_id = None;
        state.subscriptions.push(s.clone());

        // A copy the user moved out of the subscription's effective group (base).
        let mut moved =
            p("vless://11111111-1111-1111-1111-111111111111@e.example:443?security=tls#Node");
        moved.meta_mut().id = "moved".into();
        moved.meta_mut().remarks = "Moved".into();
        moved.meta_mut().sub_id = Some("s1".into());
        moved.meta_mut().group_id = "g2".into();
        state.profiles = vec![moved];

        let fresh =
            p("vless://11111111-1111-1111-1111-111111111111@e.example:443?security=tls#Fresh");
        let mapped = crate::sub_apply::map_subscription_profiles(&s, &[fresh]).unwrap();
        let out = run_subscription_apply_pipeline(
            &state,
            "s1",
            &mapped,
            "2026-06-14T00:00:00Z",
            SubApplyOptions {
                dedup_scope: DedupScope::for_subscription_group(s.group_id.as_deref()),
                unavailable_protocols: &[],
                withhold_unavailable: false,
                allow_provider_configs: s.allow_provider_configs,
                dedup_on_update: state.settings.dedup_on_update,
            },
            |_next, _changed| {},
        )
        .unwrap();

        let ids: Vec<&str> = out
            .state
            .profiles
            .iter()
            .map(|p| p.meta().id.as_str())
            .collect();
        assert!(ids.contains(&"moved"), "{ids:?}");
        assert_eq!(out.state.profiles.len(), 2, "{ids:?}");
        let base_profile = out
            .state
            .profiles
            .iter()
            .find(|p| p.meta().id != "moved")
            .unwrap();
        assert_eq!(base_profile.meta().group_id, BASE_GROUP_ID);
    }

    #[test]
    fn pipeline_rejects_invalid_filter_via_mapping_helper() {
        let mut s = sub("s1", Some("g-main"));
        s.filter = "[broken".into();
        let fresh =
            p("vless://11111111-1111-1111-1111-111111111111@e.example:443?security=tls#Node");
        let err = crate::sub_apply::map_subscription_profiles(&s, &[fresh]).unwrap_err();
        assert_eq!(err, "invalid profile filter");
    }
}
