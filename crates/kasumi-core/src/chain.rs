//! Proxy chains: a profile can dial its server through another profile
//! ([`crate::mixins::Meta::via`]), which can itself dial through a third, and so
//! on. The config builders turn each link into the core's own mechanism —
//! sing-box `detour`, xray `sockopt.dialerProxy` — so the first hop in the list is
//! the only server the device connects to directly.

use std::collections::{HashMap, HashSet};

use crate::profile::Profile;
use crate::state::AppState;

/// The profiles `p` dials through, nearest first: `p.via`, then that profile's
/// `via`, and so on. Empty when `p` connects directly.
///
/// A missing hop, a loop, or a custom (raw JSON) hop is an error rather than a
/// silently shorter chain: dropping a link would connect straight to a server the
/// user chose to reach only through another one.
pub fn chain_hops<'a>(p: &Profile, profiles: &'a [Profile]) -> Result<Vec<&'a Profile>, String> {
    hops_indexed(p, &index_profiles(profiles.iter())).map_err(|e| chain_walk_diagnostic(p, &e))
}

/// Index profiles by id, first occurrence winning — the same pick a linear
/// `find` would make. Shared by callers that walk many profiles' chains
/// (proxy-group resolution) so the index is built once, not per member.
pub(crate) fn index_profiles<'a>(
    profiles: impl Iterator<Item = &'a Profile>,
) -> HashMap<&'a str, &'a Profile> {
    let mut by_id = HashMap::new();
    for p in profiles {
        by_id.entry(p.meta().id.as_str()).or_insert(p);
    }
    by_id
}

/// Why a chain walk failed, typed so callers classify without parsing the
/// English diagnostic (whose remarks are user-controlled text).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ChainWalkError {
    Loop {
        profile_id: String,
    },
    Missing {
        profile_id: String,
    },
    CustomHop {
        profile_id: String,
        /// The hop's remarks for the English diagnostic only — identity
        /// classification uses `profile_id`, never this user text.
        remarks: String,
    },
}

impl std::fmt::Display for ChainWalkError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The chain head's remarks prefix every arm in the composed
        // diagnostic; `describe` for the String form is built by the walk.
        match self {
            Self::Loop { profile_id } => write!(f, "loops back to {profile_id}"),
            Self::Missing { profile_id } => write!(f, "profile {profile_id} not found"),
            Self::CustomHop { remarks, .. } => {
                write!(f, "custom profile \"{remarks}\" can't be a hop")
            }
        }
    }
}

pub(crate) fn hops_indexed<'a>(
    p: &Profile,
    by_id: &HashMap<&str, &'a Profile>,
) -> Result<Vec<&'a Profile>, ChainWalkError> {
    let mut hops: Vec<&Profile> = Vec::new();
    let mut seen = vec![p.meta().id.as_str()];
    let mut next = p.meta().via.as_deref();
    while let Some(id) = next {
        if seen.contains(&id) {
            return Err(ChainWalkError::Loop {
                profile_id: id.to_string(),
            });
        }
        let hop = by_id
            .get(id)
            .copied()
            .ok_or_else(|| ChainWalkError::Missing {
                profile_id: id.to_string(),
            })?;
        if matches!(hop, Profile::Custom(_)) {
            return Err(ChainWalkError::CustomHop {
                profile_id: hop.meta().id.clone(),
                remarks: hop.meta().remarks.clone(),
            });
        }
        seen.push(id);
        hops.push(hop);
        next = hop.meta().via.as_deref();
    }
    Ok(hops)
}

/// The walk's English diagnostic for an existing `hops_indexed` failure
/// shape: `proxy chain of "<head remarks>": <cause>`.
pub(crate) fn chain_walk_diagnostic(p: &Profile, e: &ChainWalkError) -> String {
    match e {
        ChainWalkError::Loop { .. } | ChainWalkError::Missing { .. } => {
            format!("proxy chain of \"{}\": {}", p.meta().remarks, e)
        }
        ChainWalkError::CustomHop { remarks, .. } => {
            format!(
                "proxy chain of \"{}\": custom profile \"{}\" can't be a hop",
                p.meta().remarks,
                remarks
            )
        }
    }
}

/// Ids of the profiles `p` could dial through: every profile that, set as
/// `p.via`, gives a chain [`chain_hops`] accepts — so the picker offers exactly
/// what the config builders will take. `p` may be an unsaved draft; it stands in
/// for its stored copy (same id) while the chains are walked.
pub fn chain_candidates(p: &Profile, profiles: &[Profile]) -> Vec<String> {
    // The draft itself is never looked up mid-walk: its id is in `seen` from
    // the start, so a chain reaching it errors as a loop first.
    let by_id = index_profiles(profiles.iter().filter(|x| x.meta().id != p.meta().id));
    let mut draft = p.clone();
    profiles
        .iter()
        .map(|c| c.meta().id.clone())
        .filter(|id| {
            draft.meta_mut().via = Some(id.clone());
            hops_indexed(&draft, &by_id).is_ok()
        })
        .collect()
}

/// Null every `via` that no longer points at another existing profile (the hop was
/// deleted, dropped by a subscription update, or is the profile itself) or that
/// leads back to the profile through a cycle of hops, so a removed hop or a
/// circular chain turns the participants back into direct connections instead of
/// leaving profiles that can't start. A tail running into a cycle keeps its `via`:
/// once the cycle is broken, the tail is a valid chain. Pure; idempotent.
///
/// Exception: profiles reachable from a proxy-group member (the member and its
/// existing hop chain) keep a dangling `via`. Group compilation fails closed on
/// incomplete chains, so erasing the link would silently turn the member into a
/// direct connection; keeping it preserves a detectable missing-hop condition.
pub fn fixup_dangling_via(state: &mut AppState) {
    let mut vias: HashMap<&str, Option<&str>> = HashMap::new();
    for p in &state.profiles {
        let meta = p.meta();
        vias.entry(meta.id.as_str()).or_insert(meta.via.as_deref());
    }
    let mut protected: HashSet<&str> = HashSet::new();
    let mut stack: Vec<&str> = Vec::new();
    fn protect<'a>(
        pid: &'a str,
        vias: &HashMap<&'a str, Option<&'a str>>,
        protected: &mut HashSet<&'a str>,
        stack: &mut Vec<&'a str>,
    ) {
        if vias.contains_key(pid) && protected.insert(pid) {
            stack.push(pid);
        }
    }
    for group in &state.proxy_groups {
        for member in &group.members {
            let resolved = member
                .profile_id
                .as_deref()
                .filter(|pid| vias.contains_key(pid))
                .or_else(|| {
                    state
                        .profiles
                        .iter()
                        .find(|p| member.identity.matches_profile(p))
                        .map(|p| p.meta().id.as_str())
                });
            if let Some(pid) = resolved {
                protect(pid, &vias, &mut protected, &mut stack);
            }
        }
        let compiled_filter = group
            .membership
            .filter()
            .and_then(|f| crate::sub_apply::compile_subscription_filter(f).ok());
        // Every source of the group's live union, each profile once.
        let folder_ids = group.membership.unique_folder_ids();
        let sub_ids = group.membership.unique_sub_ids();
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
        for p in candidates {
            if compiled_filter
                .as_ref()
                .is_none_or(|f| crate::sub_apply::profile_matches_filter(p, f))
            {
                protect(p.meta().id.as_str(), &vias, &mut protected, &mut stack);
            }
        }
    }
    while let Some(id) = stack.pop() {
        if let Some(Some(via)) = vias.get(id)
            && vias.contains_key(via)
            && protected.insert(via)
        {
            stack.push(via);
        }
    }
    let on_cycle = |id: &str| {
        let mut seen = vec![id];
        let mut cur = id;
        while let Some(next) = vias.get(cur).copied().flatten() {
            if next == id {
                return true;
            }
            if seen.contains(&next) {
                return false;
            }
            seen.push(next);
            cur = next;
        }
        false
    };
    let clear: Vec<bool> = state
        .profiles
        .iter()
        .map(|p| {
            let meta = p.meta();
            !protected.contains(meta.id.as_str())
                && meta
                    .via
                    .as_deref()
                    .is_some_and(|via| !vias.contains_key(via) || on_cycle(&meta.id))
        })
        .collect();
    for (p, clear) in state.profiles.iter_mut().zip(clear) {
        if clear {
            p.meta_mut().via = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn profile(id: &str, via: Option<&str>) -> Profile {
        serde_json::from_value(json!({
            "protocol": "trojan",
            "meta": { "id": id, "remarks": id, "groupId": "g-main", "via": via },
            "endpoint": { "address": format!("{id}.example"), "port": 443 },
            "password": "pw",
        }))
        .unwrap()
    }

    fn ids(hops: &[&Profile]) -> Vec<String> {
        hops.iter().map(|p| p.meta().id.clone()).collect()
    }

    #[test]
    fn hops_follow_via_nearest_first() {
        let all = vec![
            profile("exit", Some("mid")),
            profile("mid", Some("entry")),
            profile("entry", None),
        ];
        assert_eq!(ids(&chain_hops(&all[0], &all).unwrap()), ["mid", "entry"]);
        assert_eq!(ids(&chain_hops(&all[1], &all).unwrap()), ["entry"]);
        assert!(chain_hops(&all[2], &all).unwrap().is_empty());
    }

    #[test]
    fn broken_chains_are_errors() {
        let looped = vec![profile("a", Some("b")), profile("b", Some("a"))];
        assert!(
            chain_hops(&looped[0], &looped)
                .unwrap_err()
                .contains("loops")
        );
        let own = vec![profile("a", Some("a"))];
        assert!(chain_hops(&own[0], &own).unwrap_err().contains("loops"));
        let missing = vec![profile("a", Some("gone"))];
        assert!(
            chain_hops(&missing[0], &missing)
                .unwrap_err()
                .contains("not found")
        );

        let custom: Profile = serde_json::from_value(json!({
            "protocol": "custom",
            "meta": { "id": "c", "remarks": "c", "groupId": "g-main" },
            "raw": "{}",
        }))
        .unwrap();
        let all = vec![profile("a", Some("c")), custom];
        assert!(chain_hops(&all[0], &all).unwrap_err().contains("custom"));
    }

    #[test]
    fn candidates_are_the_hops_the_builders_accept() {
        let custom: Profile = serde_json::from_value(json!({
            "protocol": "custom",
            "meta": { "id": "raw", "remarks": "raw", "groupId": "g-main" },
            "raw": "{}",
        }))
        .unwrap();
        // c -> b -> a, plus an unrelated d and a custom profile.
        let all = vec![
            profile("a", None),
            profile("b", Some("a")),
            profile("c", Some("b")),
            profile("d", None),
            custom,
        ];
        // a can't dial through b or c (they already go through a), itself, or raw.
        assert_eq!(chain_candidates(&all[0], &all), ["d"]);
        assert_eq!(chain_candidates(&all[2], &all), ["a", "b", "d"]);
        // An unsaved draft (id not stored yet) may use anything but the custom one.
        let draft = profile("new", None);
        assert_eq!(chain_candidates(&draft, &all), ["a", "b", "c", "d"]);
        // The draft's edits count, not its stored copy: once a dials through d,
        // d can no longer dial through a.
        let mut a_via_d = all[0].clone();
        a_via_d.meta_mut().via = Some("d".into());
        let mut edited = all.clone();
        edited[0] = a_via_d;
        assert!(!chain_candidates(&edited[3], &edited).contains(&"a".to_string()));
    }

    #[test]
    fn dangling_and_self_via_are_cleared() {
        let mut state = crate::state::default_app_state();
        state.profiles = vec![
            profile("a", Some("b")),
            profile("b", Some("gone")),
            profile("c", Some("c")),
        ];
        fixup_dangling_via(&mut state);
        let via: Vec<Option<String>> = state
            .profiles
            .iter()
            .map(|p| p.meta().via.clone())
            .collect();
        assert_eq!(via, [Some("b".to_string()), None, None]);
    }

    fn vias(state: &crate::state::AppState) -> Vec<Option<String>> {
        state
            .profiles
            .iter()
            .map(|p| p.meta().via.clone())
            .collect()
    }

    #[test]
    fn two_hop_cycle_is_broken() {
        let mut state = crate::state::default_app_state();
        state.profiles = vec![profile("a", Some("b")), profile("b", Some("a"))];
        fixup_dangling_via(&mut state);
        assert_eq!(vias(&state), [None, None]);
        assert!(
            chain_hops(&state.profiles[0], &state.profiles)
                .unwrap()
                .is_empty()
        );
        assert!(
            chain_hops(&state.profiles[1], &state.profiles)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn three_hop_cycle_is_broken() {
        let mut state = crate::state::default_app_state();
        state.profiles = vec![
            profile("a", Some("b")),
            profile("b", Some("c")),
            profile("c", Some("a")),
        ];
        fixup_dangling_via(&mut state);
        assert_eq!(vias(&state), [None, None, None]);
        for p in &state.profiles {
            assert!(chain_hops(p, &state.profiles).unwrap().is_empty());
        }
    }

    #[test]
    fn tail_into_cycle_keeps_its_via_once_the_cycle_is_broken() {
        let mut state = crate::state::default_app_state();
        state.profiles = vec![
            profile("x", Some("a")),
            profile("a", Some("b")),
            profile("b", Some("a")),
        ];
        fixup_dangling_via(&mut state);
        assert_eq!(vias(&state), [Some("a".to_string()), None, None]);
        assert_eq!(
            ids(&chain_hops(&state.profiles[0], &state.profiles).unwrap()),
            ["a"]
        );
    }

    #[test]
    fn valid_linear_chains_are_left_untouched() {
        let mut state = crate::state::default_app_state();
        state.profiles = vec![
            profile("exit", Some("mid")),
            profile("mid", Some("entry")),
            profile("entry", None),
            profile("solo", None),
        ];
        let before = state.clone();
        fixup_dangling_via(&mut state);
        assert_eq!(state, before);
    }

    #[test]
    fn fixup_is_idempotent_on_mixed_state() {
        let mut state = crate::state::default_app_state();
        state.profiles = vec![
            profile("x", Some("a")),
            profile("a", Some("b")),
            profile("b", Some("c")),
            profile("c", Some("a")),
            profile("self", Some("self")),
            profile("gone", Some("missing")),
            profile("exit", Some("mid")),
            profile("mid", Some("entry")),
            profile("entry", None),
        ];
        fixup_dangling_via(&mut state);
        let once = state.clone();
        fixup_dangling_via(&mut state);
        assert_eq!(state, once);
        for p in &state.profiles {
            assert!(chain_hops(p, &state.profiles).is_ok());
        }
    }
}
