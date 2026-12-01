//! Write-side middleware for [`AppState`].
//!
//! Every persisted edit flows through one path: the `Mutate` command applies a
//! domain intent (`kasumi_core::mutate`) and then runs this chain before the write.
//! That makes the chain the natural sink for cross-cutting *invariants* that must
//! hold whenever state is saved — "a dangling active_id is nulled", "a deleted
//! group's profiles are pruned" — regardless of which intent triggered the save. An
//! intent's *own* consequences (e.g. a subscription dragging its profiles when its
//! group changes) belong in `apply_mutation`, next to that intent; the chain is only
//! for rules that span every edit. Collected here as small, pure, individually
//! testable rules, they stay next to the domain they express.
//!
//! Each rule sees both the state currently on disk (`prev`) and the state about
//! to replace it (`next`), so it can react to a *transition* — something a
//! read-side normalizer can't do, since on read there is no "before". Rules that
//! only need a single state are of course free to ignore `prev`.
//!
//! Rules are *pure*: they only rearrange in-memory data and return `()`. A rule that
//! needs a side-effect — e.g. "the active profile was removed, so stop the
//! data-path" — does not belong here; that lives in the `Service`, which owns the
//! lifecycle. Keep this layer about state invariants only.
//!
//! Registration order is load-bearing: a rule that assumes another already ran
//! must be pushed after it (see [`WriteChain::run`]). Keep that order in one
//! place — the [`default_chain`] constructor — so it is visible at a glance and
//! not scattered across init sites.

use kasumi_core::chain::fixup_dangling_via;
use kasumi_core::normalize::normalize_proxy_groups;
use kasumi_core::route::normalize_routes;
use kasumi_core::state::{AppState, fixup_active_target, fixup_dangling_groups};

/// A single write-side rule. Pure: no I/O, deterministic, trivially unit-testable.
///
/// Implementors mutate `next` in place based on the `prev` → `next` transition.
/// Returning early when the rule doesn't apply keeps the chain cheap.
pub trait WriteMiddleware: Send + Sync {
    /// Stable identifier for logs/diagnostics; not load-bearing for behaviour.
    fn name(&self) -> &'static str;
    /// Apply the rule, mutating `next` as needed.
    fn apply(&self, prev: &AppState, next: &mut AppState);
}

/// An ordered collection of write-side rules, run before persistence.
pub struct WriteChain {
    rules: Vec<Box<dyn WriteMiddleware>>,
}

impl WriteChain {
    pub fn new() -> Self {
        Self { rules: Vec::new() }
    }

    /// Append a rule. Rules run in push order.
    pub fn push<R: WriteMiddleware + 'static>(&mut self, rule: R) -> &mut Self {
        self.rules.push(Box::new(rule));
        self
    }

    /// Run every rule in registration order. A panicking rule aborts the write;
    /// rules are expected to be infallible (they only rearrange in-memory data).
    pub fn run(&self, prev: &AppState, next: &mut AppState) {
        for rule in &self.rules {
            rule.apply(prev, next);
        }
    }

    /// Number of registered rules (diagnostics / tests).
    pub fn len(&self) -> usize {
        self.rules.len()
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }
}

impl Default for WriteChain {
    fn default() -> Self {
        default_chain()
    }
}

/// Null a dangling active target after the edit. Runs last, after any rule that removes profiles or groups.
pub struct FixupDanglingActiveId;

impl WriteMiddleware for FixupDanglingActiveId {
    fn name(&self) -> &'static str {
        "fixup-dangling-active-id"
    }

    fn apply(&self, _prev: &AppState, next: &mut AppState) {
        fixup_active_target(next);
    }
}

/// Normalize proxy groups: dedupe group IDs/member keys, clamp member/group counts,
/// drop selected_member_key on Auto groups, and clear dangling member profile IDs.
pub struct FixupProxyGroups;

impl WriteMiddleware for FixupProxyGroups {
    fn name(&self) -> &'static str {
        "fixup-proxy-groups"
    }

    fn apply(&self, _prev: &AppState, next: &mut AppState) {
        normalize_proxy_groups(next);
    }
}

/// Null every proxy-chain `via` whose hop profile no longer exists, for the same
/// sources of removal as the active id. A deleted hop turns the chain back into a
/// direct connection; left dangling, the profile would refuse to start.
pub struct FixupDanglingVia;

impl WriteMiddleware for FixupDanglingVia {
    fn name(&self) -> &'static str {
        "fixup-dangling-via"
    }

    fn apply(&self, _prev: &AppState, next: &mut AppState) {
        fixup_dangling_via(next);
    }
}

/// Point profiles and subscriptions that name a missing group at the base group,
/// and forget a group's owner once that subscription is gone. A backup restore or
/// a hand edit can leave such references; left alone, the profiles would be
/// listed nowhere.
pub struct FixupDanglingGroups;

impl WriteMiddleware for FixupDanglingGroups {
    fn name(&self) -> &'static str {
        "fixup-dangling-groups"
    }

    fn apply(&self, _prev: &AppState, next: &mut AppState) {
        fixup_dangling_groups(next);
    }
}

/// Keep routes in shape: the default route first, no route naming a deleted
/// block, profile or group, each profile and group in one route, and a flat
/// rule list from an old backup folded into a block.
pub struct FixupRoutes;

impl WriteMiddleware for FixupRoutes {
    fn name(&self) -> &'static str {
        "fixup-routes"
    }

    fn apply(&self, _prev: &AppState, next: &mut AppState) {
        normalize_routes(next);
    }
}

/// Build the canonical chain of write-side rules, in dependency order.
///
/// Centralizing construction here keeps rule ordering auditable in one spot;
/// individual modules own their rule's *implementation* but not where it sits in
/// the sequence. Add new rules here as the dependency graph grows.
pub fn default_chain() -> WriteChain {
    let mut chain = WriteChain::new();
    chain.push(FixupDanglingGroups);
    chain.push(FixupDanglingVia);
    chain.push(FixupProxyGroups);
    chain.push(FixupDanglingActiveId);
    // After every rule that removes profiles or groups.
    chain.push(FixupRoutes);
    chain
}

#[cfg(test)]
mod tests {
    use super::*;
    use kasumi_core::profile::Profile;
    use kasumi_core::share::parse_share_link;
    use kasumi_core::state::default_app_state;

    fn p(uri: &str) -> Profile {
        parse_share_link(uri, None).unwrap()
    }

    #[test]
    fn fixup_nulls_dangling_active_id() {
        let mut a = p("vless://u1@e.x:443?type=tcp#A");
        a.meta_mut().id = "live".into();
        let prev = default_app_state();
        let mut next = default_app_state();
        next.profiles = vec![a];
        next.set_active_profile(Some("ghost".into())); // not in profiles
        default_chain().run(&prev, &mut next);
        assert_eq!(next.active_target, None);

        // A live active id survives.
        next.set_active_profile(Some("live".into()));
        default_chain().run(&prev, &mut next);
        assert_eq!(next.active_profile_id(), Some("live"));
    }

    #[test]
    fn fixup_nulls_a_via_whose_hop_is_gone() {
        let mut a = p("vless://u1@e.x:443?type=tcp#A");
        a.meta_mut().id = "a".into();
        a.meta_mut().via = Some("b".into());
        let mut b = p("trojan://pw@h.x:443#B");
        b.meta_mut().id = "b".into();
        let prev = default_app_state();
        let mut next = default_app_state();
        next.profiles = vec![a, b];
        default_chain().run(&prev, &mut next);
        assert_eq!(next.profiles[0].meta().via.as_deref(), Some("b"));

        // Deleting the hop turns the chain back into a direct connection.
        next.profiles.pop();
        default_chain().run(&prev, &mut next);
        assert_eq!(next.profiles[0].meta().via, None);
    }

    #[test]
    fn fixup_moves_profiles_of_a_missing_group_to_main() {
        let mut a = p("vless://u1@e.x:443?type=tcp#A");
        a.meta_mut().group_id = "gone".into();
        let prev = default_app_state();
        let mut next = default_app_state();
        next.profiles = vec![a];
        default_chain().run(&prev, &mut next);
        assert_eq!(next.profiles[0].meta().group_id, "g-main");
    }

    #[test]
    fn fixup_drops_a_deleted_profile_from_its_route() {
        let mut a = p("vless://u1@e.x:443?type=tcp#A");
        a.meta_mut().id = "a".into();
        let prev = default_app_state();
        let mut next = default_app_state();
        next.profiles = vec![a];
        next.routes.push(kasumi_core::route::Route {
            id: "work".into(),
            name: "Work".into(),
            profiles: vec!["a".into()],
            ..kasumi_core::route::default_route()
        });
        default_chain().run(&prev, &mut next);
        assert_eq!(next.routes[1].profiles, ["a"]);

        next.profiles.clear();
        default_chain().run(&prev, &mut next);
        assert!(next.routes[1].profiles.is_empty());
    }

    #[test]
    fn default_chain_has_the_fixup_rules() {
        assert_eq!(default_chain().len(), 5);
    }

    #[test]
    fn chain_runs_rules_in_registration_order() {
        // Two sentinels writing the same field; the later one wins, proving order.
        struct SetMtu(i64);
        impl WriteMiddleware for SetMtu {
            fn name(&self) -> &'static str {
                "set-mtu"
            }
            fn apply(&self, _prev: &AppState, next: &mut AppState) {
                next.settings.tun_mtu = self.0;
            }
        }
        let mut chain = WriteChain::new();
        chain.push(SetMtu(1111));
        chain.push(SetMtu(2222));
        assert_eq!(chain.len(), 2);
        let prev = default_app_state();
        let mut next = default_app_state();
        chain.run(&prev, &mut next);
        assert_eq!(next.settings.tun_mtu, 2222);
    }

    #[test]
    fn write_chain_repairs_dangling_via_before_dynamic_proxy_group_resolution() {
        use kasumi_core::enums::CoreEngine;
        use kasumi_core::proxy_group::{
            ProxyGroup, ProxyGroupMembership, ProxyGroupMode, ProxyGroupOrigin,
        };

        let mut exit = p("vless://u1@e.x:443?type=tcp#Exit");
        exit.meta_mut().id = "exit".into();
        exit.meta_mut().group_id = "g-main".into();
        exit.meta_mut().via = Some("deleted-hop".into());

        let prev = default_app_state();
        let mut next = default_app_state();
        next.profiles = vec![exit];
        next.proxy_groups = vec![ProxyGroup {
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

        default_chain().run(&prev, &mut next);
        assert_eq!(next.profiles[0].meta().via, None);
        assert_eq!(next.proxy_groups[0].members.len(), 1);
        assert_eq!(
            next.proxy_groups[0].members[0].profile_id.as_deref(),
            Some("exit")
        );

        let once = next.clone();
        default_chain().run(&prev, &mut next);
        assert_eq!(next, once);
    }
}
