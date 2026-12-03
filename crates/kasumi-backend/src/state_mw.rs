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

use kasumi_core::state::{AppState, apply_write_fixups};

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

/// Run every write-side state invariant in dependency order:
/// dangling groups -> dangling active_id -> dangling via -> route normalization.
pub struct ApplyWriteFixups;

impl WriteMiddleware for ApplyWriteFixups {
    fn name(&self) -> &'static str {
        "apply-write-fixups"
    }

    fn apply(&self, _prev: &AppState, next: &mut AppState) {
        apply_write_fixups(next);
    }
}

/// Build the canonical chain of write-side rules, in dependency order.
///
/// Centralizing construction here keeps rule ordering auditable in one spot;
/// individual modules own their rule's *implementation* but not where it sits in
/// the sequence. Add new rules here as the dependency graph grows.
pub fn default_chain() -> WriteChain {
    let mut chain = WriteChain::new();
    chain.push(ApplyWriteFixups);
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
        next.active_id = Some("ghost".into()); // not in profiles
        default_chain().run(&prev, &mut next);
        assert_eq!(next.active_id, None);

        // A live active id survives.
        next.active_id = Some("live".into());
        default_chain().run(&prev, &mut next);
        assert_eq!(next.active_id.as_deref(), Some("live"));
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
        assert_eq!(default_chain().len(), 1);
    }

    /// The chain must stay the shared helper: a second copy of the step order here
    /// would let the persisted write path drift from what the parity harness and the
    /// WASM mock run. The input carries one defect per fixup, so dropping any step —
    /// from the chain or from the helper — shows up in the assertions below instead of
    /// comparing two no-ops.
    #[test]
    fn the_chain_runs_the_same_fixups_as_the_shared_helper() {
        let mut a = p("vless://u1@e.x:443?type=tcp#A");
        a.meta_mut().id = "a".into();
        a.meta_mut().group_id = "gone".into();
        a.meta_mut().via = Some("gone-hop".into());
        let prev = default_app_state();
        let mut next = default_app_state();
        next.profiles = vec![a];
        // No profile has this id, so only `fixup_active_id` clears it.
        next.active_id = Some("ghost".into());
        next.subscriptions = vec![kasumi_core::state::Subscription {
            id: "s1".into(),
            group_id: Some("gone".into()),
            ..Default::default()
        }];
        next.groups.push(kasumi_core::state::Group {
            id: "ownerless".into(),
            name: "Ownerless".into(),
            sub_id: Some("missing".into()),
        });
        next.routes[0].groups.push("gone".into());
        next.routes[0].profiles.push("missing".into());

        // One defect per fixup, so a fixup that does nothing cannot make this pass.
        assert_eq!(next.active_id.as_deref(), Some("ghost"));
        assert_eq!(next.profiles[0].meta().group_id, "gone");
        assert_eq!(next.profiles[0].meta().via.as_deref(), Some("gone-hop"));
        assert_eq!(next.subscriptions[0].group_id.as_deref(), Some("gone"));
        assert_eq!(next.routes[0].groups, ["gone"]);
        assert_eq!(next.routes[0].profiles, ["missing"]);

        let mut via_chain = next.clone();
        default_chain().run(&prev, &mut via_chain);
        kasumi_core::state::apply_write_fixups(&mut next);
        assert_eq!(via_chain, next, "the chain must run exactly the helper");

        // What each step leaves behind, named so a missing step says which one.
        assert_eq!(via_chain.active_id, None, "fixup-dangling-active-id");
        assert_eq!(via_chain.profiles[0].meta().via, None, "fixup-dangling-via");
        assert_eq!(
            via_chain.profiles[0].meta().group_id,
            kasumi_core::state::BASE_GROUP_ID,
            "fixup-dangling-groups"
        );
        assert_eq!(
            via_chain.subscriptions[0].group_id.as_deref(),
            Some(kasumi_core::state::BASE_GROUP_ID),
            "fixup-dangling-groups"
        );
        assert!(
            via_chain.groups.iter().all(|g| g.sub_id.is_none()),
            "fixup-dangling-groups"
        );
        assert!(
            via_chain.routes[0].groups.is_empty() && via_chain.routes[0].profiles.is_empty(),
            "fixup-routes"
        );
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
}
