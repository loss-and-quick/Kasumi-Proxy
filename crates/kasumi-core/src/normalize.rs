//! Read-side normalization: bring a deserialized [`AppState`] to a canonical,
//! invariant-holding shape before the UI sees it.
//!
//! This is the read counterpart to the write-side middleware chain
//! (`kasumi-backend::state_mw`). The write chain canonicalizes on *save*; this
//! canonicalizes on *load*, so the frontend stops patching up stale persisted state
//! in TypeScript and just renders what the backend returns.
//!
//! Two distinct read layers exist and must not be conflated: schema migration
//! ([`crate::migrate::migrate_app_state`]) runs on the raw JSON `Value`
//! *before* deserialization (it reshapes things that wouldn't deserialize at all);
//! this module runs *after* deserialization on a typed [`AppState`] (valid-but-stale
//! fixes). Pure and idempotent — running it twice equals running it once.

use crate::chain::fixup_dangling_via;
use crate::proxy_group::{
    MAX_PROXY_GROUPS, ProxyGroupMembership, ProxyGroupMode, fill_proxy_group_name_from_source,
    member_incompatibility_reason, repair_proxy_group_ownership, resolve_dynamic_members,
};
use crate::route::normalize_routes;
use crate::state::{
    AppState, BASE_GROUP_ID, BASE_GROUP_NAME, Group, fixup_active_target, fixup_dangling_groups,
};

/// Legacy locked asset ids that used to ship as built-in defaults; dropped on read.
const LEGACY_DEFAULT_ASSET_IDS: [&str; 2] = ["asset-geoip", "asset-geosite"];

/// Normalize a freshly-read [`AppState`] in place: ensure the base group exists
/// and nothing names a missing group, drop legacy default assets, normalize proxy
/// groups, null a dangling active target and `via`s, and bring routes to shape.
pub fn normalize_app_state(state: &mut AppState) {
    ensure_base_group(state);
    fixup_dangling_groups(state);
    strip_legacy_default_assets(state);
    repair_proxy_group_ownership(state);
    normalize_proxy_groups(state);
    fixup_active_target(state);
    normalize_routes(state);
}

/// Normalization for proxy groups:
/// - Dedupe group IDs defensively (keep first occurrence)
/// - Clamp group count to `MAX_PROXY_GROUPS`
/// - For each group, dedupe member keys defensively (keep first occurrence)
/// - Resolve dynamic members at the configured `group_member_limit` without truncating explicit membership
/// - Clear `selected_member_key` on Auto groups (Manual keeps preference for recovery)
/// - Member profile_id cleared to None if profile no longer exists in `state.profiles`
pub fn normalize_proxy_groups(state: &mut AppState) {
    fixup_dangling_via(state);
    repair_proxy_group_ownership(state);
    let mut seen_group_ids = std::collections::HashSet::new();
    state
        .proxy_groups
        .retain(|g| seen_group_ids.insert(g.id.clone()));
    state.proxy_groups.truncate(MAX_PROXY_GROUPS);

    let member_limit = state.settings.group_member_limit();

    for group in &mut state.proxy_groups {
        fill_proxy_group_name_from_source(group, &state.groups, &state.subscriptions);
    }

    let groups_snapshot = state.proxy_groups.clone();
    for (idx, group) in state.proxy_groups.iter_mut().enumerate() {
        if group.membership != ProxyGroupMembership::Explicit {
            group.members =
                resolve_dynamic_members(&state.profiles, &groups_snapshot[idx], member_limit);
        }
    }

    let profile_ids: std::collections::HashSet<&str> = state
        .profiles
        .iter()
        .map(|p| p.meta().id.as_str())
        .collect();

    for group in &mut state.proxy_groups {
        let mut seen_member_keys = std::collections::HashSet::new();
        group
            .members
            .retain(|m| seen_member_keys.insert(m.key.clone()));

        if group.mode == ProxyGroupMode::AutoLatency {
            group.selected_member_key = None;
        }

        for member in &mut group.members {
            if let Some(ref pid) = member.profile_id
                && !profile_ids.contains(pid.as_str())
            {
                member.profile_id = None;
            }
            if member.profile_id.is_none() && group.membership == ProxyGroupMembership::Explicit {
                let mut matches = state.profiles.iter().filter(|profile| {
                    member.identity.matches_profile(profile)
                        && member_incompatibility_reason(profile, &state.profiles, group.engine)
                            .is_none()
                });
                member.profile_id = matches
                    .next()
                    .filter(|_| matches.next().is_none())
                    .map(|profile| profile.meta().id.clone());
            }
        }
    }
}

/// The `g-main` base group must always exist (the share-import / emptyProfile
/// default that can't be deleted); insert it at the front when missing.
fn ensure_base_group(state: &mut AppState) {
    if !state.groups.iter().any(|g| g.id == BASE_GROUP_ID) {
        state.groups.insert(
            0,
            Group {
                id: BASE_GROUP_ID.into(),
                name: BASE_GROUP_NAME.into(),
                sub_id: None,
            },
        );
    }
}

/// Drop the locked geoip/geosite entries that used to be seeded as defaults.
fn strip_legacy_default_assets(state: &mut AppState) {
    state
        .asset_files
        .retain(|a| !(a.locked && LEGACY_DEFAULT_ASSET_IDS.contains(&a.id.as_str())));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxy_group::ActiveTarget;
    use crate::state::{AssetFile, Group, default_app_state};

    #[test]
    fn inserts_missing_base_group_at_front() {
        let mut s = default_app_state();
        s.groups = vec![Group {
            id: "g2".into(),
            name: "Two".into(),
            sub_id: None,
        }];
        normalize_app_state(&mut s);
        assert_eq!(s.groups[0].id, BASE_GROUP_ID);
        assert_eq!(s.groups[0].name, BASE_GROUP_NAME);
        assert_eq!(s.groups.len(), 2);
    }

    #[test]
    fn keeps_existing_base_group_in_place() {
        let mut s = default_app_state(); // already has g-main at 0
        s.groups.push(Group {
            id: "g2".into(),
            name: "Two".into(),
            sub_id: None,
        });
        normalize_app_state(&mut s);
        assert_eq!(s.groups.iter().filter(|g| g.id == BASE_GROUP_ID).count(), 1);
        assert_eq!(s.groups[0].id, BASE_GROUP_ID);
    }

    #[test]
    fn strips_only_locked_legacy_default_assets() {
        let mut s = default_app_state();
        s.asset_files = vec![
            AssetFile {
                id: "asset-geoip".into(),
                remarks: "GeoIP".into(),
                url: "u".into(),
                last_updated: None,
                locked: true,
            },
            // Same id but user-unlocked → kept.
            AssetFile {
                id: "asset-geosite".into(),
                remarks: "GeoSite".into(),
                url: "u".into(),
                last_updated: None,
                locked: false,
            },
            AssetFile {
                id: "custom".into(),
                remarks: "Custom".into(),
                url: "u".into(),
                last_updated: None,
                locked: true,
            },
        ];
        normalize_app_state(&mut s);
        let ids: Vec<&str> = s.asset_files.iter().map(|a| a.id.as_str()).collect();
        assert_eq!(ids, vec!["asset-geosite", "custom"]);
    }

    #[test]
    fn nulls_dangling_active_target() {
        let mut s = default_app_state();
        s.active_target = Some(ActiveTarget::profile("ghost"));
        normalize_app_state(&mut s);
        assert_eq!(s.active_target, None);

        s.active_target = Some(ActiveTarget::proxy_group("ghost-group"));
        normalize_app_state(&mut s);
        assert_eq!(s.active_target, None);
    }

    #[test]
    fn points_whatever_names_a_missing_group_at_main() {
        let mut s = default_app_state();
        let mut p = crate::share::parse_share_link("trojan://pw@a.com:443#A", None).unwrap();
        p.meta_mut().group_id = "gone".into();
        s.profiles = vec![p];
        s.subscriptions = vec![
            serde_json::from_value(serde_json::json!({
                "id": "s1", "remarks": "S", "url": "", "enabled": true, "groupId": "gone",
                "autoUpdate": false, "interval": 60, "allowInsecure": false,
                "userAgent": "", "filter": "", "lastUpdated": "", "count": 0
            }))
            .unwrap(),
        ];
        s.groups.push(Group {
            id: "g2".into(),
            name: "Two".into(),
            sub_id: Some("removed-sub".into()),
        });
        normalize_app_state(&mut s);
        assert_eq!(s.profiles[0].meta().group_id, BASE_GROUP_ID);
        assert_eq!(s.subscriptions[0].group_id.as_deref(), Some(BASE_GROUP_ID));
        assert_eq!(s.groups[1].sub_id, None);
    }

    #[test]
    fn is_idempotent() {
        let mut s = default_app_state();
        s.groups.clear();
        s.active_target = Some(ActiveTarget::profile("ghost"));
        normalize_app_state(&mut s);
        let once = s.clone();
        normalize_app_state(&mut s);
        assert_eq!(s, once);
    }

    #[test]
    fn normalize_proxy_groups_invariants_and_dynamic_resolution() {
        use crate::enums::CoreEngine;
        use crate::proxy_group::{
            ProfileIdentity, ProxyGroup, ProxyGroupMember, ProxyGroupMembership, ProxyGroupMode,
            ProxyGroupOrigin,
        };

        let mut s = default_app_state();
        let mut p1 = crate::share::parse_share_link("trojan://pw@1.1.1.1:443#P1", None).unwrap();
        p1.meta_mut().id = "p1".into();
        p1.meta_mut().group_id = "f1".into();
        let mut p2 = crate::share::parse_share_link("trojan://pw@2.2.2.2:443#P2", None).unwrap();
        p2.meta_mut().id = "p2".into();
        p2.meta_mut().group_id = "f1".into();
        s.profiles = vec![p1.clone(), p2.clone()];
        s.groups.push(crate::state::Group {
            id: "f1".into(),
            name: "Folder 1".into(),
            sub_id: None,
        });
        s.settings.group_member_limit = 10;

        let id1 = ProfileIdentity::from_profile(&p1).unwrap();
        let gone_prof =
            crate::share::parse_share_link("trojan://pw@3.3.3.3:443#Gone", None).unwrap();
        let gone_id = ProfileIdentity::from_profile(&gone_prof).unwrap();

        // 1. Group deduplication (two groups with id "dup-group")
        let g1 = ProxyGroup {
            id: "dup-group".into(),
            name: "First".into(),
            engine: CoreEngine::Xray,
            origin: ProxyGroupOrigin::User,
            mode: ProxyGroupMode::Manual,
            membership: ProxyGroupMembership::Explicit,
            members: vec![
                ProxyGroupMember {
                    key: "k1".into(),
                    profile_id: Some("p1".into()),
                    identity: id1.clone(),
                    source_tag: None,
                },
                // duplicate key "k1"
                ProxyGroupMember {
                    key: "k1".into(),
                    profile_id: Some("p2".into()),
                    identity: ProfileIdentity::from_profile(&p2).unwrap(),
                    source_tag: None,
                },
            ],
            selected_member_key: Some("ghost-key".into()),
            singbox_options: None,
        };
        let g1_clone = ProxyGroup {
            name: "Second".into(),
            ..g1.clone()
        };

        // 2. AutoLatency group with selected_member_key
        let g_auto = ProxyGroup {
            id: "auto-group".into(),
            name: "Auto".into(),
            engine: CoreEngine::Xray,
            origin: ProxyGroupOrigin::User,
            mode: ProxyGroupMode::AutoLatency,
            membership: ProxyGroupMembership::Explicit,
            members: vec![ProxyGroupMember {
                key: "k2".into(),
                profile_id: Some("gone-profile".into()),
                identity: gone_id.clone(),
                source_tag: None,
            }],
            selected_member_key: Some("k2".into()),
            singbox_options: None,
        };

        // 3. Dynamic group resolving folder "f1"
        let g_dyn = ProxyGroup {
            id: "dyn-group".into(),
            name: String::new(),
            engine: CoreEngine::Xray,
            origin: ProxyGroupOrigin::User,
            mode: ProxyGroupMode::Manual,
            membership: ProxyGroupMembership::Folder {
                folder_id: "f1".into(),
                filter: None,
            },
            members: Vec::new(),
            selected_member_key: None,
            singbox_options: None,
        };

        s.proxy_groups = vec![g1, g1_clone, g_auto, g_dyn];

        normalize_app_state(&mut s);

        // Group id deduplicated: "dup-group" kept once (the first)
        assert_eq!(s.proxy_groups.len(), 3);
        assert_eq!(s.proxy_groups[0].name, "First");

        // Member key "k1" deduplicated
        assert_eq!(s.proxy_groups[0].members.len(), 1);
        assert_eq!(s.proxy_groups[0].members[0].key, "k1");

        // Manual keeps preference even if not in members
        assert_eq!(
            s.proxy_groups[0].selected_member_key.as_deref(),
            Some("ghost-key")
        );

        // AutoLatency group cleared its selected_member_key
        assert_eq!(s.proxy_groups[1].selected_member_key, None);

        // Member with gone profile had profile_id set to None, identity retained
        assert_eq!(s.proxy_groups[1].members[0].profile_id, None);
        assert_eq!(s.proxy_groups[1].members[0].identity, gone_id);

        // Dynamic group inherited its source name and resolved 2 members
        assert_eq!(s.proxy_groups[2].name, "Folder 1");
        assert_eq!(s.proxy_groups[2].members.len(), 2);
        assert_eq!(
            s.proxy_groups[2].members[0].profile_id.as_deref(),
            Some("p1")
        );
        assert_eq!(
            s.proxy_groups[2].members[1].profile_id.as_deref(),
            Some("p2")
        );

        // Idempotent
        let once = s.clone();
        normalize_app_state(&mut s);
        assert_eq!(s, once);
    }

    #[test]
    fn dangling_via_is_repaired_before_dynamic_group_resolution_in_one_pass() {
        use crate::enums::CoreEngine;
        use crate::proxy_group::{
            ProxyGroup, ProxyGroupMembership, ProxyGroupMode, ProxyGroupOrigin,
        };

        let mut s = default_app_state();
        let mut exit =
            crate::share::parse_share_link("trojan://pw@1.1.1.1:443#Exit", None).unwrap();
        exit.meta_mut().id = "exit".into();
        exit.meta_mut().group_id = "g-main".into();
        exit.meta_mut().via = Some("deleted-hop".into());
        s.profiles = vec![exit];
        s.proxy_groups = vec![ProxyGroup {
            id: "pg-dyn".into(),
            name: "Dynamic".into(),
            engine: CoreEngine::Xray,
            origin: ProxyGroupOrigin::User,
            mode: ProxyGroupMode::Manual,
            membership: ProxyGroupMembership::Folder {
                folder_id: "g-main".into(),
                filter: None,
            },
            members: vec![],
            selected_member_key: None,
            singbox_options: None,
        }];

        normalize_app_state(&mut s);
        assert_eq!(s.profiles[0].meta().via, None);
        assert_eq!(s.proxy_groups[0].members.len(), 1);
        assert_eq!(
            s.proxy_groups[0].members[0].profile_id.as_deref(),
            Some("exit")
        );

        let once = s.clone();
        normalize_app_state(&mut s);
        assert_eq!(s, once);
    }

    #[test]
    fn normalization_recovers_unique_compatible_readded_profile_for_explicit_member() {
        use crate::enums::CoreEngine;
        use crate::proxy_group::{
            ProfileIdentity, ProxyGroup, ProxyGroupMember, ProxyGroupMembership, ProxyGroupMode,
            ProxyGroupOrigin,
        };

        let mut s = default_app_state();
        let mut readded =
            crate::share::parse_share_link("trojan://pw@1.1.1.1:443#Node", None).unwrap();
        readded.meta_mut().id = "new-uuid".into();
        let ident = ProfileIdentity::from_profile(&readded).unwrap();

        let mut incompatible =
            crate::share::parse_share_link("tuic://u:pw@t.ex:443?sni=t.ex", None).unwrap();
        incompatible.meta_mut().id = "tuic-uuid".into();
        let tuic_ident = ProfileIdentity::from_profile(&incompatible).unwrap();

        let mut dup_a =
            crate::share::parse_share_link("trojan://pw@2.2.2.2:443#Dup", None).unwrap();
        dup_a.meta_mut().id = "dup-a".into();
        let mut dup_b = dup_a.clone();
        dup_b.meta_mut().id = "dup-b".into();
        let dup_ident = ProfileIdentity::from_profile(&dup_a).unwrap();

        s.profiles = vec![readded, incompatible, dup_a, dup_b];
        s.proxy_groups = vec![ProxyGroup {
            id: "pg-explicit".into(),
            name: "Explicit".into(),
            engine: CoreEngine::Xray,
            origin: ProxyGroupOrigin::User,
            mode: ProxyGroupMode::Manual,
            membership: ProxyGroupMembership::Explicit,
            members: vec![
                ProxyGroupMember {
                    key: "k-recover".into(),
                    profile_id: None,
                    identity: ident,
                    source_tag: None,
                },
                ProxyGroupMember {
                    key: "k-incompat".into(),
                    profile_id: None,
                    identity: tuic_ident,
                    source_tag: None,
                },
                ProxyGroupMember {
                    key: "k-ambig".into(),
                    profile_id: None,
                    identity: dup_ident,
                    source_tag: None,
                },
            ],
            selected_member_key: Some("k-recover".into()),
            singbox_options: None,
        }];

        normalize_app_state(&mut s);
        assert_eq!(
            s.proxy_groups[0].members[0].profile_id.as_deref(),
            Some("new-uuid")
        );
        assert_eq!(s.proxy_groups[0].members[1].profile_id, None);
        assert_eq!(s.proxy_groups[0].members[2].profile_id, None);
    }

    #[test]
    fn normalization_preserves_explicit_members_and_repairs_orphaned_sub_groups() {
        use crate::enums::CoreEngine;
        use crate::proxy_group::{
            ProfileIdentity, ProxyGroup, ProxyGroupMember, ProxyGroupMembership, ProxyGroupMode,
            ProxyGroupOrigin,
        };

        let mut s = default_app_state();
        s.settings.group_member_limit = 2;
        let mut p1 = crate::share::parse_share_link("trojan://pw@1.1.1.1:443#P1", None).unwrap();
        p1.meta_mut().id = "p1".into();
        let mut p2 = crate::share::parse_share_link("trojan://pw@2.2.2.2:443#P2", None).unwrap();
        p2.meta_mut().id = "p2".into();
        let mut p3 = crate::share::parse_share_link("trojan://pw@3.3.3.3:443#P3", None).unwrap();
        p3.meta_mut().id = "p3".into();
        s.profiles = vec![p1.clone(), p2.clone(), p3.clone()];

        s.proxy_groups = vec![ProxyGroup {
            id: "pg-orphan".into(),
            name: "Orphan".into(),
            engine: CoreEngine::Xray,
            origin: ProxyGroupOrigin::Subscription {
                sub_id: "gone-sub".into(),
                source_tag: "sel".into(),
            },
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
        }];

        normalize_app_state(&mut s);
        assert_eq!(s.proxy_groups[0].origin, ProxyGroupOrigin::User);
        assert_eq!(s.proxy_groups[0].members.len(), 3);
        assert_eq!(s.proxy_groups[0].selected_member_key.as_deref(), Some("k3"));
    }
}
