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
    /// The provider proxy groups this fetch imported, when the caller
    /// carries them. `Some` makes the fetch authoritative for this
    /// subscription's owned groups (reconciled in the pipeline, before
    /// dedup so dropped members repoint to survivors); `None` is a caller
    /// with no group source, and existing provider-owned groups are left
    /// as the profile repointing above leaves them.
    pub provider_groups: Option<&'a [crate::singbox_import::ImportedProxyGroup]>,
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
    /// Provider groups this fetch could not add because the group limit was reached.
    pub reconciliation_skipped_outbounds: u32,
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

    // Provider-owned proxy groups reconcile in the same transaction as the
    // profiles: a fetch that fails earlier never reaches here, and the
    // caller commits profiles and groups together or not at all. This runs
    // before dedup so a member dedup drops repoints to the survivor.
    let mut reconciliation_skipped_outbounds = 0;
    if let Some(provider_groups) = options.provider_groups {
        let dropped: u32 = crate::proxy_group::reconcile_subscription_proxy_groups(
            &mut next,
            &sub.id,
            provider_groups,
        );
        // Groups the state limit refused fold into the aggregate
        // skipped-outbounds warning: a count, no provider details, so no
        // URLs or config fragments are exposed.
        reconciliation_skipped_outbounds = dropped;
        if let Some(sub_rec) = next.subscriptions.iter_mut().find(|s| s.id == sub_id) {
            // This apply's refusal count replaces any carried-over one —
            // including removing the warning entirely when this apply
            // refused nothing, so a stale count never reports groups the
            // current apply did not refuse.
            sub_rec
                .warnings
                .retain(|w| !matches!(w, crate::state::SubWarning::SkippedOutbounds { .. }));
            if dropped > 0 {
                sub_rec
                    .warnings
                    .push(crate::state::SubWarning::SkippedOutbounds { count: dropped });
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
        reconciliation_skipped_outbounds,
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
                provider_groups: None,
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
                provider_groups: None,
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

    // ---- provider-owned proxy groups through the shared pipeline ----

    use crate::proxy_group::{
        ProxyGroupMembership, ProxyGroupMode, ProxyGroupOrigin, provider_group_id,
    };

    const UUID_A: &str = "11111111-1111-1111-1111-111111111111";
    const UUID_B: &str = "22222222-2222-2222-2222-222222222222";
    const UUID_C: &str = "33333333-3333-3333-3333-333333333333";

    fn server(tag: &str, uuid: &str, host: &str) -> serde_json::Value {
        serde_json::json!({
            "type": "vless", "tag": tag, "server": host, "server_port": 443,
            "uuid": uuid,
        })
    }

    /// One sing-box fetch: selector `Proxy` (default B) and urltest `Auto`.
    fn singbox_body() -> serde_json::Value {
        serde_json::json!({ "outbounds": [
            { "type": "selector", "tag": "Proxy", "outbounds": ["A", "B"], "default": "B" },
            { "type": "urltest", "tag": "Auto", "outbounds": ["A", "C"],
              "url": "https://probe.example/check", "interval": "2m" },
            server("A", UUID_A, "a.example"),
            server("B", UUID_B, "b.example"),
            server("C", UUID_C, "c.example"),
            { "type": "direct", "tag": "direct" },
        ]})
    }

    /// Import `body` and map it onto `s`, exactly as a fetch handler does.
    fn fetched(
        s: &Subscription,
        body: &serde_json::Value,
    ) -> (Vec<Profile>, Vec<crate::singbox_import::ImportedProxyGroup>) {
        let imported = crate::singbox_import::import_singbox(body);
        let mapped = crate::sub_apply::map_subscription_profiles(s, &imported.profiles).unwrap();
        (mapped, imported.groups)
    }

    fn provider_group_mut<'a>(
        state: &'a mut AppState,
        sub_id: &str,
        tag: &str,
    ) -> &'a mut crate::proxy_group::ProxyGroup {
        state
            .proxy_groups
            .iter_mut()
            .find(|g| {
                matches!(&g.origin, crate::proxy_group::ProxyGroupOrigin::Subscription { sub_id: owner, source_tag } if owner == sub_id && source_tag.as_deref() == Some(tag))
            })
            .unwrap()
    }

    fn provider_group<'a>(
        state: &'a AppState,
        sub_id: &str,
        tag: &str,
    ) -> &'a crate::proxy_group::ProxyGroup {
        state
            .proxy_groups
            .iter()
            .find(|g| {
                matches!(&g.origin, ProxyGroupOrigin::Subscription { sub_id: owner, source_tag } if owner == sub_id && source_tag.as_deref() == Some(tag))
            })
            .unwrap_or_else(|| panic!("provider group {tag} missing: {:?}", state.proxy_groups.iter().map(|g| &g.id).collect::<Vec<_>>()))
    }

    fn member_by_tag<'a>(
        group: &'a crate::proxy_group::ProxyGroup,
        tag: &str,
    ) -> &'a crate::proxy_group::ProxyGroupMember {
        group
            .members
            .iter()
            .find(|m| m.source_tag.as_deref() == Some(tag))
            .unwrap_or_else(|| panic!("member {tag} missing in {:?}", group.members))
    }

    /// Apply with provider groups actually supplied (the helper above keeps
    /// the options shape in one place; this is the real entry).
    fn apply_fetched(
        state: &AppState,
        s: &Subscription,
        mapped: &[Profile],
        groups: &[crate::singbox_import::ImportedProxyGroup],
    ) -> AppState {
        run_subscription_apply_pipeline(
            state,
            &s.id,
            mapped,
            "2026-06-14T00:00:00Z",
            SubApplyOptions {
                dedup_scope: DedupScope::for_subscription_group(s.group_id.as_deref()),
                unavailable_protocols: &[],
                withhold_unavailable: false,
                allow_provider_configs: s.allow_provider_configs,
                dedup_on_update: state.settings.dedup_on_update,
                provider_groups: Some(groups),
            },
            |_next, _changed| {},
        )
        .unwrap()
        .state
    }

    #[test]
    fn pipeline_imports_provider_selector_and_urltest_groups() {
        let mut state = default_app_state();
        let s = sub("s1", Some("g-main"));
        state.subscriptions.push(s.clone());
        let (mapped, groups) = fetched(&s, &singbox_body());
        let next = apply_fetched(&state, &s, &mapped, &groups);

        let manual = provider_group(&next, "s1", "Proxy");
        assert_eq!(manual.id, provider_group_id("s1", "Proxy"));
        assert_eq!(manual.engine, crate::enums::CoreEngine::SingBox);
        assert_eq!(manual.mode, ProxyGroupMode::Manual);
        assert_eq!(manual.membership, ProxyGroupMembership::Explicit);
        let b = member_by_tag(manual, "B");
        assert_eq!(manual.selected_member_key.as_deref(), Some(b.key.as_str()));
        for tag in ["A", "B"] {
            let member = member_by_tag(manual, tag);
            let profile = member.resolved_profile(&next.profiles).unwrap();
            assert_eq!(profile.meta().remarks, tag);
            assert_eq!(profile.meta().sub_id.as_deref(), Some("s1"));
        }

        let auto = provider_group(&next, "s1", "Auto");
        assert_eq!(auto.mode, ProxyGroupMode::AutoLatency);
        assert_eq!(auto.selected_member_key, None);
        assert_eq!(auto.probe_interval_secs, Some(120));
        let (url, interval) = crate::proxy_group::validated_probe_options(auto).unwrap();
        assert_eq!(url, "https://probe.example/check");
        assert_eq!(interval, std::time::Duration::from_secs(120));
        assert!(crate::proxy_group::proxy_group_target_errors(&next).is_empty());
    }

    #[test]
    fn pipeline_refresh_with_recreated_ids_keeps_manual_selection() {
        let mut state = default_app_state();
        let s = sub("s1", Some("g-main"));
        state.subscriptions.push(s.clone());
        let (mapped, groups) = fetched(&s, &singbox_body());
        let mut next = apply_fetched(&state, &s, &mapped, &groups);
        // The user switches the Manual selection to A inside the provider group.
        let a_key = member_by_tag(provider_group(&next, "s1", "Proxy"), "A")
            .key
            .clone();
        next.proxy_groups
            .iter_mut()
            .find(|g| g.id == provider_group_id("s1", "Proxy"))
            .unwrap()
            .selected_member_key = Some(a_key.clone());

        // Refresh: the parser re-creates every profile id and the provider
        // reorders the selector members.
        let body = serde_json::json!({ "outbounds": [
            { "type": "selector", "tag": "Proxy", "outbounds": ["B", "A"], "default": "B" },
            server("A", UUID_A, "a.example"),
            server("B", UUID_B, "b.example"),
            server("C", UUID_C, "c.example"),
        ]});
        let (mapped2, groups2) = fetched(&s, &body);
        assert!(
            mapped2
                .iter()
                .all(|p| !next.profiles.iter().any(|o| o.meta().id == p.meta().id))
        );
        let after = apply_fetched(&next, &s, &mapped2, &groups2);

        let manual = provider_group(&after, "s1", "Proxy");
        assert_eq!(manual.id, provider_group_id("s1", "Proxy"));
        assert_eq!(manual.selected_member_key.as_deref(), Some(a_key.as_str()));
        let a = member_by_tag(manual, "A");
        assert!(a.profile_id.is_some());
        let resolved = a.resolved_profile(&after.profiles).unwrap();
        assert_ne!(resolved.meta().id, a_key);
        assert!(mapped2.iter().any(|p| p.meta().id == resolved.meta().id));
        // The urltest group this fetch no longer offers is gone; a later
        // re-offer rebuilds it under the same deterministic id.
        assert!(
            after
                .proxy_groups
                .iter()
                .all(|g| g.id != provider_group_id("s1", "Auto")),
            "{:?}",
            after.proxy_groups.iter().map(|g| &g.id).collect::<Vec<_>>()
        );
    }

    #[test]
    fn pipeline_refresh_removed_member_stays_unavailable_and_selected() {
        let mut state = default_app_state();
        let s = sub("s1", Some("g-main"));
        state.subscriptions.push(s.clone());
        let (mapped, groups) = fetched(&s, &singbox_body());
        let next = apply_fetched(&state, &s, &mapped, &groups);
        let b_key = member_by_tag(provider_group(&next, "s1", "Proxy"), "B")
            .key
            .clone();

        // B disappears from the provider config entirely.
        let body = serde_json::json!({ "outbounds": [
            { "type": "selector", "tag": "Proxy", "outbounds": ["A"], "default": "A" },
            server("A", UUID_A, "a.example"),
        ]});
        let (mapped2, groups2) = fetched(&s, &body);
        let after = apply_fetched(&next, &s, &mapped2, &groups2);

        let manual = provider_group(&after, "s1", "Proxy");
        let b = member_by_tag(manual, "B");
        assert_eq!(b.key, b_key);
        assert_eq!(b.profile_id, None);
        assert!(b.withdrawn, "the removed member stays listed as withdrawn");
        // The withdrawn selection is not retained: the new selector's
        // default (A) applies instead.
        assert_eq!(
            manual.selected_member_key.as_deref(),
            Some(member_by_tag(manual, "A").key.as_str())
        );
        let errors = crate::proxy_group::proxy_group_target_errors(&after);
        assert!(
            errors.iter().any(|e| e.contains("unavailable")),
            "{errors:?}"
        );
    }

    #[test]
    fn pipeline_refresh_renamed_tag_keeps_member_key_by_endpoint() {
        let mut state = default_app_state();
        let s = sub("s1", Some("g-main"));
        state.subscriptions.push(s.clone());
        let (mapped, groups) = fetched(&s, &singbox_body());
        let next = apply_fetched(&state, &s, &mapped, &groups);
        let a_key = member_by_tag(provider_group(&next, "s1", "Proxy"), "A")
            .key
            .clone();

        // A is renamed to A2 (tag and remarks), same endpoint and uuid.
        let body = serde_json::json!({ "outbounds": [
            { "type": "selector", "tag": "Proxy", "outbounds": ["A2", "B"], "default": "B" },
            server("A2", UUID_A, "a.example"),
            server("B", UUID_B, "b.example"),
        ]});
        let (mapped2, groups2) = fetched(&s, &body);
        let after = apply_fetched(&next, &s, &mapped2, &groups2);

        let manual = provider_group(&after, "s1", "Proxy");
        let renamed = member_by_tag(manual, "A2");
        assert_eq!(renamed.key, a_key);
        assert!(renamed.profile_id.is_some());
    }

    #[test]
    fn pipeline_dedup_repoints_provider_members_to_survivor() {
        let mut state = default_app_state();
        state.settings.dedup_on_update = true;
        let s = sub("s1", Some("g-main"));
        state.subscriptions.push(s.clone());
        // X and Y are the same configuration under different names.
        let body = serde_json::json!({ "outbounds": [
            { "type": "selector", "tag": "Proxy", "outbounds": ["X", "Y"] },
            server("X", UUID_A, "a.example"),
            server("Y", UUID_A, "a.example"),
        ]});
        let (mapped, groups) = fetched(&s, &body);
        let after = apply_fetched(&state, &s, &mapped, &groups);
        assert_eq!(after.profiles.len(), 1);
        let manual = provider_group(&after, "s1", "Proxy");
        let survivor = after.profiles[0].meta().id.clone();
        assert_eq!(
            member_by_tag(manual, "X").profile_id.as_deref(),
            Some(survivor.as_str())
        );
        assert_eq!(
            member_by_tag(manual, "Y").profile_id.as_deref(),
            Some(survivor.as_str())
        );
    }

    #[test]
    fn pipeline_provider_refresh_never_rewrites_other_groups() {
        let mut state = default_app_state();
        let s1 = sub("s1", Some("g-main"));
        let s2 = sub("s2", Some("g-main"));
        state.subscriptions = vec![s1.clone(), s2.clone()];
        let (mapped, groups) = fetched(&s1, &singbox_body());
        let mut next = apply_fetched(&state, &s1, &mapped, &groups);

        // A user-owned group and s2's provider group share the state.
        let user_group = crate::proxy_group::ProxyGroup {
            id: "pg-user".into(),
            name: "Mine".into(),
            engine: crate::enums::CoreEngine::SingBox,
            origin: ProxyGroupOrigin::User,
            mode: ProxyGroupMode::Manual,
            membership: ProxyGroupMembership::Explicit,
            members: vec![member_by_tag(provider_group(&next, "s1", "Proxy"), "A").clone()],
            selected_member_key: member_by_tag(provider_group(&next, "s1", "Proxy"), "A")
                .key
                .clone()
                .into(),
            probe_url: None,
            probe_interval_secs: None,
        };
        let mut s2_profile =
            p("vless://44444444-4444-4444-4444-444444444444@z.example:443?security=tls#Zed");
        s2_profile.meta_mut().id = "s2-zed".into();
        s2_profile.meta_mut().sub_id = Some("s2".into());
        next.profiles.push(s2_profile.clone());
        let other = crate::proxy_group::ProxyGroup {
            id: provider_group_id("s2", "Auto"),
            name: "Auto".into(),
            engine: crate::enums::CoreEngine::SingBox,
            origin: ProxyGroupOrigin::Subscription {
                sub_id: "s2".into(),
                source_tag: Some("Auto".into()),
            },
            mode: ProxyGroupMode::AutoLatency,
            membership: ProxyGroupMembership::Explicit,
            members: vec![crate::proxy_group::ProxyGroupMember {
                key: "s2-zed-key".into(),
                profile_id: Some("s2-zed".into()),
                identity: crate::proxy_group::ProfileIdentity::from_profile(&s2_profile),
                source_tag: Some("Zed".into()),
                withdrawn: false,
                source_sub_id: None,
                preserved: false,
            }],
            selected_member_key: None,
            probe_url: Some("https://probe.example/check".into()),
            probe_interval_secs: Some(120),
        };
        let user_a_key = member_by_tag(&user_group, "A").key.clone();
        next.proxy_groups.push(user_group);
        next.proxy_groups.push(other.clone());

        let (mapped2, groups2) = fetched(&s1, &singbox_body());
        let after = apply_fetched(&next, &s1, &mapped2, &groups2);

        let user_after = after
            .proxy_groups
            .iter()
            .find(|g| g.id == "pg-user")
            .unwrap();
        assert_eq!(user_after.name, "Mine");
        assert_eq!(user_after.origin, ProxyGroupOrigin::User);
        assert_eq!(user_after.members.len(), 1);
        assert_eq!(
            user_after.selected_member_key.as_deref(),
            Some(user_a_key.as_str())
        );
        let other_after = provider_group(&after, "s2", "Auto");
        assert_eq!(other_after, &other);
    }

    #[test]
    fn pipeline_unsupported_members_stay_visible_unavailable() {
        let mut state = default_app_state();
        let s = sub("s1", Some("g-main"));
        state.subscriptions.push(s.clone());
        // The selector names a nested urltest, a service outbound and a
        // missing tag alongside one real server; the default is the nested
        // group, so the selection names that unavailable entry.
        let body = serde_json::json!({ "outbounds": [
            { "type": "selector", "tag": "Proxy",
              "outbounds": ["Auto", "direct", "ghost", "A"], "default": "Auto" },
            { "type": "urltest", "tag": "Auto", "outbounds": ["A"] },
            server("A", UUID_A, "a.example"),
            { "type": "direct", "tag": "direct" },
        ]});
        let (mapped, groups) = fetched(&s, &body);
        let after = apply_fetched(&state, &s, &mapped, &groups);

        let manual = provider_group(&after, "s1", "Proxy");
        for tag in ["Auto", "direct", "ghost"] {
            let member = member_by_tag(manual, tag);
            assert_eq!(member.profile_id, None, "{tag}");
        }
        assert!(member_by_tag(manual, "A").profile_id.is_some());
        assert_eq!(
            manual.selected_member_key.as_deref(),
            Some(member_by_tag(manual, "Auto").key.as_str())
        );
        let errors = crate::proxy_group::proxy_group_target_errors(&after);
        assert!(
            errors.iter().any(|e| e.contains("unavailable")),
            "{errors:?}"
        );
    }

    #[test]
    fn pipeline_clone_as_editable_detaches_from_provider_refresh() {
        let mut state = default_app_state();
        let s = sub("s1", Some("g-main"));
        state.subscriptions.push(s.clone());
        let (mapped, groups) = fetched(&s, &singbox_body());
        let mut next = apply_fetched(&state, &s, &mapped, &groups);
        let (source_id, source_keys, source_selected) = {
            let source = provider_group(&next, "s1", "Proxy");
            (
                source.id.clone(),
                source
                    .members
                    .iter()
                    .map(|m| m.key.clone())
                    .collect::<Vec<_>>(),
                source.selected_member_key.clone(),
            )
        };
        crate::mutate::apply_mutation(
            &mut next,
            &crate::mutate::MutationIntent::CloneProxyGroup {
                id: source_id,
                new_id: "pg-clone".into(),
                name: "My Proxy".into(),
            },
        );
        let clone = next
            .proxy_groups
            .iter()
            .find(|g| g.id == "pg-clone")
            .unwrap();
        assert_eq!(clone.origin, ProxyGroupOrigin::User);
        assert_eq!(clone.membership, ProxyGroupMembership::Explicit);
        assert_ne!(clone.selected_member_key, source_selected);
        let remapped_selected = clone.selected_member_key.clone().unwrap();
        assert!(
            clone.members.iter().all(|m| !source_keys.contains(&m.key)),
            "clone members keep no source key"
        );
        assert!(clone.members.iter().any(|m| m.key == remapped_selected));

        // A later provider refresh never rewrites the clone.
        let clone_before = clone.clone();
        let (mapped2, groups2) = fetched(&s, &singbox_body());
        let after = apply_fetched(&next, &s, &mapped2, &groups2);
        let clone_after = after
            .proxy_groups
            .iter()
            .find(|g| g.id == "pg-clone")
            .unwrap();
        assert_eq!(clone_after.origin, ProxyGroupOrigin::User);
        assert_eq!(clone_after.members.len(), clone_before.members.len());
        assert_eq!(
            clone_after.selected_member_key,
            clone_before.selected_member_key
        );
    }

    /// A profile imported from one sing-box server outbound, for seeding
    /// look-alike copies already in the state.
    fn imported_server(tag: &str, uuid: &str, host: &str) -> Profile {
        let imported = crate::singbox_import::import_singbox(&serde_json::json!({ "outbounds": [
            server(tag, uuid, host),
        ]}));
        imported.profiles.into_iter().next().unwrap()
    }

    #[test]
    fn pipeline_filtered_member_never_binds_to_a_user_owned_twin() {
        let mut state = default_app_state();
        let mut s = sub("s1", Some("g-main"));
        // The subscription filter keeps only B; A is fetched but filtered out.
        s.filter = "b\\.example".into();
        state.subscriptions.push(s.clone());
        // A user-owned copy of A (identical identity) already exists.
        let mut user_copy = imported_server("A", UUID_A, "a.example");
        user_copy.meta_mut().id = "user-a".into();
        user_copy.meta_mut().group_id = "g-main".into();
        state.profiles = vec![user_copy];

        let (mapped, groups) = fetched(&s, &singbox_body());
        assert_eq!(mapped.len(), 1);
        assert_eq!(mapped[0].meta().remarks, "B");
        let after = apply_fetched(&state, &s, &mapped, &groups);

        let manual = provider_group(&after, "s1", "Proxy");
        let a = member_by_tag(manual, "A");
        assert_eq!(a.profile_id, None, "filtered member must stay unresolved");
        assert!(member_by_tag(manual, "B").profile_id.is_some());
        let errors = crate::proxy_group::proxy_group_target_errors(&after);
        assert!(
            errors.iter().any(|e| e.contains("unavailable")),
            "{errors:?}"
        );
        // Resolution for compilation agrees: A has no profile id to build.
        let outcome = crate::proxy_group::resolve_proxy_group_members(&after, manual).unwrap();
        let resolved_a = outcome
            .members
            .iter()
            .find(|m| m.source_tag.as_deref() == Some("A"))
            .unwrap();
        assert_eq!(resolved_a.profile_id, None);
    }

    #[test]
    fn pipeline_dedup_survivor_of_another_owner_keeps_member_and_selection() {
        let mut state = default_app_state();
        state.settings.dedup_on_update = true;
        let s = sub("s1", Some("g-main"));
        state.subscriptions.push(s.clone());
        // A user-owned copy of A with the same configuration (different
        // remarks, so dedup — not identity — is what links them).
        let mut user_copy = imported_server("A", UUID_A, "a.example");
        user_copy.meta_mut().id = "user-a".into();
        user_copy.meta_mut().remarks = "A user copy".into();
        user_copy.meta_mut().group_id = "g-main".into();
        state.profiles = vec![user_copy];

        let body = serde_json::json!({ "outbounds": [
            { "type": "selector", "tag": "Proxy", "outbounds": ["A", "B"], "default": "A" },
            server("A", UUID_A, "a.example"),
            server("B", UUID_B, "b.example"),
            server("C", UUID_C, "c.example"),
        ]});
        let (mapped, groups) = fetched(&s, &body);
        let fresh_a = mapped
            .iter()
            .find(|p| p.meta().remarks == "A")
            .unwrap()
            .meta()
            .id
            .clone();
        let after = apply_fetched(&state, &s, &mapped, &groups);

        // The fresh A collapsed into the user's surviving copy.
        assert!(!after.profiles.iter().any(|p| p.meta().id == fresh_a));
        let manual = provider_group(&after, "s1", "Proxy");
        let a = member_by_tag(manual, "A");
        assert_eq!(a.profile_id.as_deref(), Some("user-a"));
        assert_eq!(manual.selected_member_key.as_deref(), Some(a.key.as_str()));
        let resolved = a.resolved_profile(&after.profiles).unwrap();
        assert_eq!(resolved.meta().remarks, "A user copy");
        assert_eq!(resolved.meta().sub_id, None);
    }

    #[test]
    fn pipeline_clone_with_withdrawn_unavailable_members_gets_synthetic_placeholder() {
        let mut state = default_app_state();
        let s = sub("s1", Some("g-main"));
        state.subscriptions.push(s.clone());
        let (mapped, groups) = fetched(&s, &singbox_body());
        let mut next = apply_fetched(&state, &s, &mapped, &groups);

        let body = serde_json::json!({ "outbounds": [
            { "type": "selector", "tag": "Proxy", "outbounds": ["A"], "default": "A" },
            server("A", UUID_A, "a.example"),
        ]});
        let (mapped2, groups2) = fetched(&s, &body);
        next = apply_fetched(&next, &s, &mapped2, &groups2);

        let source_id = {
            let source = provider_group(&next, "s1", "Proxy");
            source.id.clone()
        };
        crate::mutate::apply_mutation(
            &mut next,
            &crate::mutate::MutationIntent::CloneProxyGroup {
                id: source_id,
                new_id: "pg-clone".into(),
                name: "Cloned".into(),
            },
        );
        let clone = next
            .proxy_groups
            .iter()
            .find(|g| g.id == "pg-clone")
            .unwrap();
        let cloned_b = clone
            .members
            .iter()
            .find(|m| m.source_tag.as_deref() == Some("B"))
            .unwrap();
        assert!(!cloned_b.withdrawn);
        assert_eq!(cloned_b.identity.protocol, crate::profile::Protocol::Custom);
        assert_eq!(cloned_b.identity.remarks, "B");
    }

    #[test]
    fn pipeline_withdrawn_member_leaves_server_outbound_unavailable() {
        let mut state = default_app_state();
        let s = sub("s1", Some("g-main"));
        state.subscriptions.push(s.clone());
        let (mapped, groups) = fetched(&s, &singbox_body());
        let mut next = apply_fetched(&state, &s, &mapped, &groups);

        let body = serde_json::json!({ "outbounds": [
            { "type": "selector", "tag": "Proxy", "outbounds": ["A"], "default": "A" },
            server("A", UUID_A, "a.example"),
            server("B", UUID_B, "b.example"),
        ]});
        let (mapped2, groups2) = fetched(&s, &body);
        next = apply_fetched(&next, &s, &mapped2, &groups2);

        let manual = provider_group(&next, "s1", "Proxy");
        let b = member_by_tag(manual, "B");
        assert!(b.withdrawn);
        assert_eq!(
            b.profile_id, None,
            "withdrawn member must not resolve by identity"
        );
        let outcome = crate::proxy_group::resolve_proxy_group_members(&next, manual).unwrap();
        let resolved_b = outcome
            .members
            .iter()
            .find(|m| m.source_tag.as_deref() == Some("B"))
            .unwrap();
        assert_eq!(resolved_b.profile_id, None);
    }

    #[test]
    fn pipeline_zero_refusals_clear_a_carried_skipped_outbounds_warning() {
        let mut state = default_app_state();
        let mut s = sub("s1", Some("g-main"));
        s.warnings = vec![crate::state::SubWarning::SkippedOutbounds { count: 2 }];
        state.subscriptions.push(s.clone());
        let (mapped, groups) = fetched(&s, &singbox_body());
        let next = apply_fetched(&state, &s, &mapped, &groups);
        let sub_rec = next.subscriptions.iter().find(|x| x.id == "s1").unwrap();
        assert!(
            !sub_rec
                .warnings
                .iter()
                .any(|w| matches!(w, crate::state::SubWarning::SkippedOutbounds { .. })),
            "a zero-refusal apply reports zero refusals: {:?}",
            sub_rec.warnings
        );
    }

    #[test]
    fn tiered_claim_prefers_source_tag_over_endpoint_twin() {
        let mut state = default_app_state();
        let s = sub("s1", Some("g-main"));
        state.subscriptions.push(s.clone());
        let (mapped, groups) = fetched(&s, &singbox_body());
        let mut next = apply_fetched(&state, &s, &mapped, &groups);
        // Save A's key and select A before refreshing.
        let a_key = member_by_tag(provider_group(&next, "s1", "Proxy"), "A")
            .key
            .clone();
        provider_group_mut(&mut next, "s1", "Proxy").selected_member_key = Some(a_key.clone());

        let body = serde_json::json!({ "outbounds": [
            { "type": "selector", "tag": "Proxy", "outbounds": ["A", "B"], "default": "A" },
            server("A", UUID_B, "b.example"),
            server("B", UUID_A, "a.example"),
        ]});
        let (mapped2, groups2) = fetched(&s, &body);
        let after = apply_fetched(&next, &s, &mapped2, &groups2);

        let manual = provider_group(&after, "s1", "Proxy");
        let a = member_by_tag(manual, "A");
        // The saved key still names A (not positional inheritance) and A
        // remains selected; the endpoint assertion only supplements this.
        assert_eq!(a.key, a_key);
        assert_eq!(manual.selected_member_key.as_deref(), Some(a_key.as_str()));
        let profile_a = a.resolved_profile(&after.profiles).unwrap();
        assert_eq!(profile_a.address(), "b.example");
    }

    #[test]
    fn earlier_endpoint_only_offer_does_not_steal_key_from_later_exact_identity() {
        // Previous has [A, B]. New offer has [X, Y]: X is a new tag whose endpoint
        // matches A's address/port, and Y carries A's exact identity snapshot.
        // Under separate Tier 3 (exact identity) and Tier 4 (endpoint), Y claims
        // A's key in Tier 3 before Tier 4 runs X.
        let mut state = default_app_state();
        let s = sub("s1", Some("g-main"));
        state.subscriptions.push(s.clone());
        let body1 = serde_json::json!({ "outbounds": [
            { "type": "selector", "tag": "Proxy", "outbounds": ["A", "B"], "default": "A" },
            server("A", UUID_A, "a.example"),
            server("B", UUID_B, "b.example"),
        ]});
        let (mapped1, groups1) = fetched(&s, &body1);
        let next1 = apply_fetched(&state, &s, &mapped1, &groups1);
        let g1 = provider_group(&next1, "s1", "Proxy");
        let key_a = member_by_tag(g1, "A").key.clone();
        let identity_a = member_by_tag(g1, "A").identity.clone();

        let body2 = serde_json::json!({ "outbounds": [
            { "type": "selector", "tag": "Proxy", "outbounds": ["X", "Y"], "default": "X" },
            { "type": "vless", "tag": "X", "server": "a.example", "server_port": 443, "uuid": "99999999-9999-9999-9999-999999999999" }, // endpoint match for A's address/port with different UUID
            server("Y", UUID_A, "a.example"),
        ]});
        let (mapped2, mut groups2) = fetched(&s, &body2);
        let y = groups2[0]
            .members
            .iter_mut()
            .find(|member| member.source_tag == "Y")
            .unwrap();
        y.profile_id = None;
        y.identity = Some(identity_a);
        let next2 = apply_fetched(&next1, &s, &mapped2, &groups2);
        let g2 = provider_group(&next2, "s1", "Proxy");

        let y_member = g2
            .members
            .iter()
            .find(|m| m.source_tag.as_deref() == Some("Y"))
            .unwrap();
        assert_eq!(
            y_member.key, key_a,
            "Y (exact identity for A) must claim A's key in Tier 3 before Tier 4 endpoint match"
        );
    }

    #[test]
    fn withdrawn_selection_is_not_reassigned_to_a_new_member() {
        let mut state = default_app_state();
        let s = sub("s1", Some("g-main"));
        state.subscriptions.push(s.clone());
        let body1 = serde_json::json!({ "outbounds": [
            { "type": "selector", "tag": "Proxy", "outbounds": ["A", "B"], "default": "A" },
            server("A", UUID_A, "a.example"),
            server("B", UUID_B, "b.example"),
        ]});
        let (mapped1, groups1) = fetched(&s, &body1);
        let mut next1 = apply_fetched(&state, &s, &mapped1, &groups1);
        let group = next1
            .proxy_groups
            .iter_mut()
            .find(|group| group.id == provider_group_id("s1", "Proxy"))
            .unwrap();
        let key_a = member_by_tag(group, "A").key.clone();
        let key_b = member_by_tag(group, "B").key.clone();
        group.selected_member_key = Some(key_b.clone());

        let body2 = serde_json::json!({ "outbounds": [
            { "type": "selector", "tag": "Proxy", "outbounds": ["A", "C"], "default": "A" },
            server("A", UUID_A, "a.example"),
            server("C", UUID_C, "c.example"),
        ]});
        let (mapped2, groups2) = fetched(&s, &body2);
        let next2 = apply_fetched(&next1, &s, &mapped2, &groups2);
        let group = provider_group(&next2, "s1", "Proxy");

        assert_eq!(member_by_tag(group, "A").key, key_a);
        assert_ne!(member_by_tag(group, "C").key, key_b);
        assert!(member_by_tag(group, "B").withdrawn);
        // B's selection does not survive withdrawal onto C (or onto B's
        // historical row): the new selector's default A applies.
        assert_eq!(group.selected_member_key.as_deref(), Some(key_a.as_str()));
    }
}
