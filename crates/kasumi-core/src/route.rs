//! Routes: which routing rules a profile runs with.
//!
//! Rules live in named [`RuleBlock`]s ("Block ads", "Work domains direct"). A
//! [`Route`] lines blocks up in order and says what happens to the traffic no
//! rule matched; one block can sit in several routes, so a shared piece of the
//! rules is written once. A route applies to the profiles and groups it lists;
//! the default route (always present, always first) covers everyone else.
//!
//! The cores check rules top to bottom and stop at the first match, so however
//! routes are drawn, what a profile gets is still one flat list:
//! [`resolve_route`] picks the profile's route and concatenates its blocks.
//!
//! A profile or group is listed by at most one route, so picking the route is
//! never ambiguous: the route listing the profile, else the one listing its
//! group, else the default.

use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::profile::Profile;
use crate::state::{AppState, RoutingRule, RuleNetwork};

/// The route that covers every profile no other route lists.
pub const DEFAULT_ROUTE_ID: &str = "route-default";
const DEFAULT_ROUTE_NAME: &str = "Default";
/// The block the flat rule list of older versions is folded into.
const LEGACY_BLOCK_ID: &str = "block-main";
const LEGACY_BLOCK_NAME: &str = "My rules";
/// Id of the rule [`resolve_route`] appends for a route's final outbound.
const FINAL_RULE_ID: &str = "route-final";
/// The outbound that unmatched traffic takes when a route names none: the
/// builders end every rule list with this already.
pub const PROXY_OUTBOUND: &str = "proxy";

/// A named, ordered list of routing rules that routes can share.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub struct RuleBlock {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub rules: Vec<RoutingRule>,
    /// The subscription whose provider routing this block was imported from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_sub_id: Option<String>,
}

/// A route as it travels between devices: its blocks come along, the profiles
/// and groups it applies to don't.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub struct RoutePackage {
    pub name: String,
    pub final_outbound: String,
    pub blocks: Vec<PackageBlock>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub struct PackageBlock {
    pub name: String,
    pub enabled: bool,
    pub rules: Vec<RoutingRule>,
}

/// The export texts and profile-outbound warning for sharing a route.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub struct RouteSharePayload {
    pub export_json: String,
    pub flat_json: String,
    pub names_profiles: bool,
}

/// One rule of a built-in block template: a [`RoutingRule`] without the id,
/// enabled flag and remarks, which the frontend fills in when the block is
/// created. `remarks_key` is a translation key, not user text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub struct TemplateRuleDef {
    pub remarks_key: String,
    pub outbound_tag: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub domain: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ip: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<String>,
}

/// A ready-made block offered when adding a block to a route. `name_key` /
/// `hint_key` are translation keys; the block and its rules are named in the
/// user's language. Single source for the frontend's `BLOCK_TEMPLATES`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub struct BlockTemplateDef {
    pub id: String,
    pub name_key: String,
    pub hint_key: String,
    pub icon: String,
    pub rules: Vec<TemplateRuleDef>,
}

/// The built-in blocks the "add a block" sheet offers, in display order.
pub fn builtin_block_templates() -> Vec<BlockTemplateDef> {
    vec![
        BlockTemplateDef {
            id: "ads".into(),
            name_key: "routes.template.ads".into(),
            hint_key: "routes.template.adsHint".into(),
            icon: "block".into(),
            rules: vec![TemplateRuleDef {
                remarks_key: "routes.template.ads".into(),
                outbound_tag: "block".into(),
                domain: vec!["geosite:category-ads-all".into()],
                ip: vec![],
                network: None,
                port: None,
            }],
        },
        BlockTemplateDef {
            id: "lan".into(),
            name_key: "routes.template.lan".into(),
            hint_key: "routes.template.lanHint".into(),
            icon: "lan".into(),
            rules: vec![TemplateRuleDef {
                remarks_key: "routes.template.lan".into(),
                outbound_tag: "direct".into(),
                domain: vec![],
                ip: vec!["geoip:private".into()],
                network: None,
                port: None,
            }],
        },
        BlockTemplateDef {
            id: "ru".into(),
            name_key: "routes.template.ru".into(),
            hint_key: "routes.template.ruHint".into(),
            icon: "public".into(),
            rules: vec![
                TemplateRuleDef {
                    remarks_key: "routes.template.sites".into(),
                    outbound_tag: "direct".into(),
                    domain: vec!["geosite:category-ru".into()],
                    ip: vec![],
                    network: None,
                    port: None,
                },
                TemplateRuleDef {
                    remarks_key: "routes.template.addresses".into(),
                    outbound_tag: "direct".into(),
                    domain: vec![],
                    ip: vec!["geoip:ru".into()],
                    network: None,
                    port: None,
                },
            ],
        },
        BlockTemplateDef {
            id: "cn".into(),
            name_key: "routes.template.cn".into(),
            hint_key: "routes.template.cnHint".into(),
            icon: "public".into(),
            rules: vec![
                TemplateRuleDef {
                    remarks_key: "routes.template.sites".into(),
                    outbound_tag: "direct".into(),
                    domain: vec!["geosite:cn".into()],
                    ip: vec![],
                    network: None,
                    port: None,
                },
                TemplateRuleDef {
                    remarks_key: "routes.template.addresses".into(),
                    outbound_tag: "direct".into(),
                    domain: vec![],
                    ip: vec!["geoip:cn".into()],
                    network: None,
                    port: None,
                },
            ],
        },
        BlockTemplateDef {
            id: "quic".into(),
            name_key: "routes.template.quic".into(),
            hint_key: "routes.template.quicHint".into(),
            icon: "block".into(),
            rules: vec![TemplateRuleDef {
                remarks_key: "routes.template.quic".into(),
                outbound_tag: "block".into(),
                domain: vec![],
                ip: vec![],
                network: Some("udp".into()),
                port: Some("443".into()),
            }],
        },
    ]
}

/// One block's place in a route. Turning it off keeps it in place (and in
/// other routes) while this route skips its rules.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub struct RouteBlockRef {
    pub block_id: String,
    #[serde(default = "enabled_by_default")]
    pub enabled: bool,
}

/// Which blocks, in what order, a set of profiles runs with.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub struct Route {
    pub id: String,
    pub name: String,
    /// A switched-off route lets its profiles fall back to the default route.
    #[serde(default = "enabled_by_default")]
    pub enabled: bool,
    /// Profile ids this route applies to. On the default route: profiles pinned
    /// to it against their group's route.
    #[serde(default)]
    pub profiles: Vec<String>,
    /// Group ids this route applies to (every profile in them, unless a route
    /// lists the profile itself). Empty on the default route.
    #[serde(default)]
    pub groups: Vec<String>,
    #[serde(default)]
    pub blocks: Vec<RouteBlockRef>,
    /// Where traffic no rule matched goes: `proxy`, `direct`, `block` or a
    /// profile id. Legacy string projection of `final_target`. Empty when
    /// omitted on the wire: deserialization must not invent a `proxy` legacy
    /// edit over a supplied typed target (see [`Route::final_target_value`]);
    /// sync derives the projection from the typed target, and with neither
    /// field present the destination is the active proxy.
    #[serde(default)]
    pub final_outbound: String,
    /// Typed form of `final_outbound`; domain logic reads this (see
    /// [`Route::final_target_value`]). Omitted from the persisted shape
    /// when absent, as `RoutingRule::target` does.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub final_target: Option<crate::proxy_group::RouteTarget>,
    /// The subscription whose provider routing this route was imported from.
    #[serde(default)]
    pub source_sub_id: Option<String>,
}

fn enabled_by_default() -> bool {
    true
}

fn proxy_outbound() -> String {
    PROXY_OUTBOUND.into()
}

/// The default route of a fresh install: no blocks, everything to the proxy.
pub fn default_route() -> Route {
    Route {
        id: DEFAULT_ROUTE_ID.into(),
        name: DEFAULT_ROUTE_NAME.into(),
        enabled: true,
        profiles: Vec::new(),
        groups: Vec::new(),
        blocks: Vec::new(),
        final_outbound: PROXY_OUTBOUND.into(),
        final_target: None,
        source_sub_id: None,
    }
}

impl Route {
    /// The typed final destination: the stored typed target when present,
    /// otherwise decoded from the legacy `final_outbound` projection. This
    /// decoding is context-free; callers that know the stored profiles
    /// (export, builders) resolve through [`Self::final_target_in`] so a
    /// legacy-only destination naming a stored profile (`active`,
    /// `group:<id>`) keeps its profile meaning.
    pub fn final_target_value(&self) -> crate::proxy_group::RouteTarget {
        self.final_target.clone().unwrap_or_else(|| {
            crate::proxy_group::RouteTarget::from_legacy_tag(&self.final_outbound)
        })
    }

    /// The final destination under the shared typed-vs-legacy precedence
    /// with stored-profile context (`resolve_route_target`): the same
    /// reading the compiled routing plan gives this route.
    pub fn final_target_in(
        &self,
        profile_ids: &HashSet<String>,
    ) -> crate::proxy_group::RouteTarget {
        crate::proxy_group::resolve_route_target(
            self.final_target.as_ref(),
            &self.final_outbound,
            profile_ids,
        )
    }

    /// Set the typed final destination and its legacy projection together.
    pub fn set_final_target(&mut self, target: crate::proxy_group::RouteTarget) {
        self.final_outbound = target.legacy_tag();
        self.final_target = Some(target);
    }
}

/// How a profile came to its route: listed itself, through its group, or the default.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub enum RouteReason {
    Profile,
    Group,
    Default,
}

/// The route a profile runs with and why it was chosen.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub struct RouteAssignment {
    pub route_id: String,
    pub reason: RouteReason,
}

/// The route `profile` runs with and why it was selected: the enabled route
/// listing it (the default route too, which pins it there), else the one
/// listing its group, else the default. `None` only when state has no routes at
/// all (before [`normalize_routes`] ran).
pub fn route_for_with_reason<'a>(
    state: &'a AppState,
    profile: &Profile,
) -> Option<(&'a Route, RouteReason)> {
    let meta = profile.meta();
    let live = || state.routes.iter().filter(|r| r.enabled);
    live()
        .find(|r| r.profiles.contains(&meta.id))
        .map(|r| (r, RouteReason::Profile))
        .or_else(|| {
            live()
                .find(|r| r.groups.contains(&meta.group_id))
                .map(|r| (r, RouteReason::Group))
        })
        .or_else(|| {
            state
                .routes
                .iter()
                .find(|r| r.id == DEFAULT_ROUTE_ID)
                .map(|r| (r, RouteReason::Default))
        })
}

/// The route `profile` runs with: the enabled route listing it (the default
/// route too, which pins it there), else the one listing its group, else the
/// default. `None` only when state has no routes at all (before
/// [`normalize_routes`] ran).
pub fn route_for<'a>(state: &'a AppState, profile: &Profile) -> Option<&'a Route> {
    route_for_with_reason(state, profile).map(|(r, _)| r)
}

/// Resolve the active route and assignment reason for every profile in `state`.
pub fn resolve_route_assignments(state: &AppState) -> HashMap<String, RouteAssignment> {
    let mut out = HashMap::with_capacity(state.profiles.len());
    let mut seen = HashSet::with_capacity(state.profiles.len());
    for profile in &state.profiles {
        if !seen.insert(profile.meta().id.as_str()) {
            continue;
        }
        if let Some((route, reason)) = route_for_with_reason(state, profile) {
            out.insert(
                profile.meta().id.clone(),
                RouteAssignment {
                    route_id: route.id.clone(),
                    reason,
                },
            );
        }
    }
    out
}

/// The flat rule list `profile` runs with: the rules of its route's enabled
/// blocks in order, then a catch-all to the route's final outbound when that
/// isn't the proxy (the builders already end with one to the proxy).
pub fn resolve_route(state: &AppState, profile: &Profile) -> Vec<RoutingRule> {
    let Some(route) = route_for(state, profile) else {
        return Vec::new();
    };
    rules_of_route(state, route)
}

/// The flat rule list of the default route: what a launch with no profile of
/// its own (a proxy-group root) runs with, since per-profile routes key off
/// profiles and their organizational groups, neither of which a proxy group
/// is.
pub fn resolve_default_route(state: &AppState) -> Vec<RoutingRule> {
    let Some(route) = state.routes.iter().find(|r| r.id == DEFAULT_ROUTE_ID) else {
        return Vec::new();
    };
    rules_of_route(state, route)
}

fn rules_of_route(state: &AppState, route: &Route) -> Vec<RoutingRule> {
    let mut rules: Vec<RoutingRule> = route
        .blocks
        .iter()
        .filter(|b| b.enabled)
        .filter_map(|b| state.rule_blocks.iter().find(|x| x.id == b.block_id))
        .flat_map(|b| b.rules.iter().cloned())
        .collect();
    // The catch-all is synthesized on the compile path, so resolve the
    // final destination here with the shared profile-aware precedence: an
    // unsynced legacy-only final naming a stored profile (`active`,
    // `group:<id>`) stays that profile instead of becoming the proxy/group.
    let profile_ids: std::collections::HashSet<String> =
        state.profiles.iter().map(|p| p.meta().id.clone()).collect();
    let target = crate::proxy_group::resolve_route_target(
        route.final_target.as_ref(),
        &route.final_outbound,
        &profile_ids,
    );
    if target != crate::proxy_group::RouteTarget::Active {
        rules.push(catch_all_rule(&target));
    }
    rules
}

/// A rule that every connection matches: both transports, no other condition.
/// Takes the typed target directly: its legacy tag alone is ambiguous (a
/// profile can be named `group:<id>` or `active`), and re-decoding it would
/// retarget the catch-all.
fn catch_all_rule(target: &crate::proxy_group::RouteTarget) -> RoutingRule {
    RoutingRule {
        id: FINAL_RULE_ID.into(),
        remarks: String::new(),
        enabled: true,
        outbound_tag: target.legacy_tag(),
        target: Some(target.clone()),
        domain: None,
        ip: None,
        port: None,
        network: Some(RuleNetwork::TcpUdp),
        protocol: None,
        process: None,
        package_name: None,
        source_ip: None,
    }
}

/// Bring routes to their invariant shape. Pure; idempotent.
///
/// - The flat rule list of older versions (and of older backups) becomes a
///   block at the end of the default route.
/// - The default route exists, comes first, is on, and lists no group (it covers
///   whoever the others don't); the profiles it lists are pinned to it.
/// - A route only names blocks that exist, each once.
/// - A profile or group is listed by one route only (the first that lists it),
///   and only while it exists.
pub fn normalize_routes(state: &mut AppState) {
    fold_legacy_rules(state);
    ensure_default_route(state);

    let blocks: HashSet<&str> = state.rule_blocks.iter().map(|b| b.id.as_str()).collect();
    let profiles: HashSet<&str> = state
        .profiles
        .iter()
        .map(|p| p.meta().id.as_str())
        .collect();
    let groups: HashSet<&str> = state.groups.iter().map(|g| g.id.as_str()).collect();
    let mut taken_profiles: HashSet<String> = HashSet::new();
    let mut taken_groups: HashSet<String> = HashSet::new();
    for route in &mut state.routes {
        let mut seen: HashSet<String> = HashSet::new();
        route
            .blocks
            .retain(|b| blocks.contains(b.block_id.as_str()) && seen.insert(b.block_id.clone()));
        if route.id == DEFAULT_ROUTE_ID {
            route.groups.clear();
            route.enabled = true;
        }
        route
            .profiles
            .retain(|id| profiles.contains(id.as_str()) && taken_profiles.insert(id.clone()));
        route
            .groups
            .retain(|id| groups.contains(id.as_str()) && taken_groups.insert(id.clone()));
    }
}

fn ensure_default_route(state: &mut AppState) {
    match state.routes.iter().position(|r| r.id == DEFAULT_ROUTE_ID) {
        Some(0) => {}
        Some(i) => {
            let route = state.routes.remove(i);
            state.routes.insert(0, route);
        }
        None => state.routes.insert(0, default_route()),
    }
}

/// Move a flat `routing_rules` list (pre-routes state or backup) into a block
/// at the end of the default route.
pub fn fold_legacy_rules(state: &mut AppState) {
    let _ = fold_legacy_rules_avoiding(state, &[]);
}

/// Like [`fold_legacy_rules`], while also avoiding block IDs already present in
/// `extra_blocks` (used when merging a legacy backup into an existing state).
/// Returns the ID of the newly folded block when `routing_rules` was non-empty.
pub fn fold_legacy_rules_avoiding(
    state: &mut AppState,
    extra_blocks: &[RuleBlock],
) -> Option<String> {
    if state.routing_rules.is_empty() {
        return None;
    }
    ensure_default_route(state);
    let id = unique_block_id_avoiding(state, extra_blocks, LEGACY_BLOCK_ID);
    state.rule_blocks.push(RuleBlock {
        id: id.clone(),
        name: LEGACY_BLOCK_NAME.into(),
        rules: std::mem::take(&mut state.routing_rules),
        source_sub_id: None,
    });
    state.routes[0].blocks.push(RouteBlockRef {
        block_id: id.clone(),
        enabled: true,
    });
    Some(id)
}

/// If `existing_blocks` already contains a user-owned block with the same name
/// and rules as the newly folded block `folded_id` (and it is not disabled on
/// either `existing_routes`'s or `state.routes`'s default route), rewrite
/// `folded_id` and any route block refs pointing to it to reuse that existing
/// block's ID.
pub fn reuse_equivalent_folded_block(
    state: &mut AppState,
    folded_id: &str,
    existing_blocks: &[RuleBlock],
    existing_routes: &[Route],
) {
    let Some(folded) = state.rule_blocks.iter().find(|b| b.id == folded_id) else {
        return;
    };
    let disabled_on_default = |routes: &[Route], block_id: &str| {
        routes
            .iter()
            .find(|r| r.id == DEFAULT_ROUTE_ID)
            .is_some_and(|r| {
                r.blocks
                    .iter()
                    .any(|b| b.block_id == block_id && !b.enabled)
            })
    };
    let Some(existing) = existing_blocks.iter().find(|b| {
        b.source_sub_id.is_none()
            && b.name == folded.name
            && b.rules == folded.rules
            && !disabled_on_default(existing_routes, &b.id)
            && !disabled_on_default(&state.routes, &b.id)
    }) else {
        return;
    };
    let existing_id = existing.id.clone();
    if let Some(folded_mut) = state.rule_blocks.iter_mut().find(|b| b.id == folded_id) {
        folded_mut.id = existing_id.clone();
    }
    for route in &mut state.routes {
        for block_ref in &mut route.blocks {
            if block_ref.block_id == folded_id {
                block_ref.block_id = existing_id.clone();
            }
        }
    }
}

pub fn unique_block_id(state: &AppState, base: &str) -> String {
    unique_block_id_avoiding(state, &[], base)
}

pub fn unique_block_id_avoiding(
    state: &AppState,
    extra_blocks: &[RuleBlock],
    base: &str,
) -> String {
    let taken = |id: &str| {
        state.rule_blocks.iter().any(|b| b.id == id) || extra_blocks.iter().any(|b| b.id == id)
    };
    if !taken(base) {
        return base.to_string();
    }
    (2..)
        .map(|n| format!("{base}-{n}"))
        .find(|id| !taken(id))
        .expect("an unused id")
}

pub fn unique_route_id(state: &AppState, base: &str) -> String {
    let taken = |id: &str| state.routes.iter().any(|r| r.id == id);
    if !taken(base) {
        return base.to_string();
    }
    (2..)
        .map(|n| format!("{base}-{n}"))
        .find(|id| !taken(id))
        .expect("an unused id")
}

pub const PACKAGE_KEY: &str = "kasumiRoute";
pub const PACKAGE_VERSION: u32 = 1;

const SPECIAL_OUTBOUNDS: &[&str] = &["proxy", "direct", "block"];

pub fn is_special_outbound(tag: &str) -> bool {
    SPECIAL_OUTBOUNDS.contains(&tag)
}

/// The portable form of a typed destination, by variant: only Direct and
/// Block survive sharing; every profile/group target flattens to the proxy —
/// including a profile literally named `direct`, whose legacy tag would
/// otherwise be mistaken for the special outbound.
fn portable_target(target: &crate::proxy_group::RouteTarget) -> String {
    match target {
        crate::proxy_group::RouteTarget::Direct => "direct".into(),
        crate::proxy_group::RouteTarget::Block => "block".into(),
        _ => PROXY_OUTBOUND.into(),
    }
}

pub fn portable_outbound(tag: &str) -> String {
    if is_special_outbound(tag) {
        tag.to_string()
    } else {
        PROXY_OUTBOUND.to_string()
    }
}

/// Whether sharing the route turns some profile outbound into the proxy.
/// Destinations resolve with stored-profile context (`profile_ids`, the
/// ids of the profiles the route is shared from): a legacy-only tag
/// naming a stored profile (`active`, `group:<id>`) counts as that
/// profile, exactly as the compiled routing plan reads it, while a
/// legacy `direct`/`block` stays the special outbound there too.
pub fn route_names_profiles(
    route: &Route,
    blocks: &[RuleBlock],
    profile_ids: &HashSet<String>,
) -> bool {
    // By destination variant, not legacy tag: a typed Profile named `direct`
    // still exports to the proxy, while genuine Direct/Block stay exempt.
    if !route.final_target_in(profile_ids).is_special() {
        return true;
    }
    route.blocks.iter().any(|r_ref| {
        blocks
            .iter()
            .find(|b| b.id == r_ref.block_id)
            .map(|b| {
                b.rules
                    .iter()
                    .any(|r| !r.route_target_in(profile_ids).is_special())
            })
            .unwrap_or(false)
    })
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SerializedRoutePackage {
    #[serde(rename = "kasumiRoute")]
    version: u32,
    name: String,
    #[serde(default = "proxy_outbound")]
    final_outbound: String,
    blocks: Vec<PackageBlock>,
}

/// Rewrite a rule for a portable package: the destination becomes its legacy
/// string (a profile or group target names nothing on another device, so it
/// becomes the proxy) and the typed target is cleared, so the exported JSON
/// never carries a typed group target next to a `proxy` string for a later
/// legacy-wins sync to flip. The destination resolves with stored-profile
/// context (`profile_ids` of the exporting state), so a legacy-only tag
/// naming a stored profile flattens as that profile instead of leaking
/// through as the special/group it resembles.
fn portable_rule(r: &mut RoutingRule, profile_ids: &HashSet<String>) {
    r.outbound_tag = portable_target(&r.route_target_in(profile_ids));
    r.target = None;
}

/// Export a route and its referenced blocks into a portable JSON package string.
pub fn export_route_package(
    route: &Route,
    blocks: &[RuleBlock],
    profile_ids: &HashSet<String>,
) -> String {
    let package_blocks: Vec<PackageBlock> = route
        .blocks
        .iter()
        .filter_map(|r_ref| {
            let block = blocks.iter().find(|b| b.id == r_ref.block_id)?;
            let rules: Vec<RoutingRule> = block
                .rules
                .iter()
                .cloned()
                .map(|mut r| {
                    portable_rule(&mut r, profile_ids);
                    r
                })
                .collect();
            Some(PackageBlock {
                name: block.name.clone(),
                enabled: r_ref.enabled,
                rules,
            })
        })
        .collect();

    let export = SerializedRoutePackage {
        version: PACKAGE_VERSION,
        name: route.name.clone(),
        // The destination resolved with stored-profile context, not the
        // raw legacy projection or the stored typed target alone.
        final_outbound: portable_target(&route.final_target_in(profile_ids)),
        blocks: package_blocks,
    };

    serde_json::to_string_pretty(&export).unwrap_or_default()
}

/// The route's rules as one flat list for clients taking a plain rule array.
pub fn flatten_route(route: &Route, blocks: &[RuleBlock], profile_ids: &HashSet<String>) -> String {
    let mut rules: Vec<RoutingRule> = route
        .blocks
        .iter()
        .filter(|r_ref| r_ref.enabled)
        .filter_map(|r_ref| blocks.iter().find(|b| b.id == r_ref.block_id))
        .flat_map(|b| b.rules.iter().cloned())
        .map(|mut r| {
            portable_rule(&mut r, profile_ids);
            r
        })
        .collect();

    // The final destination resolved with stored-profile context:
    // profile/group destinations flatten to the proxy catch-all the
    // portable form already ends with; only Direct/Block need an explicit
    // final rule.
    let target = route.final_target_in(profile_ids);
    if portable_target(&target) != PROXY_OUTBOUND {
        rules.push(catch_all_rule(&target));
    }

    serde_json::to_string_pretty(&rules).unwrap_or_default()
}

/// Parse a shared route package from JSON text, returning `None` if invalid.
pub fn parse_route_package(text: &str) -> Option<RoutePackage> {
    let raw: SerializedRoutePackage = serde_json::from_str(text).ok()?;
    if raw.version != PACKAGE_VERSION {
        return None;
    }
    // A portable package names no profiles of the importing device, so its
    // destinations normalize context-free: conforming exports carry only
    // special outbounds, and a hand-crafted typed group/profile leftover
    // flattens to the proxy instead of surviving as a typed target.
    let no_profiles: HashSet<String> = HashSet::new();
    let blocks: Vec<PackageBlock> = raw
        .blocks
        .into_iter()
        .map(|mut b| {
            for rule in &mut b.rules {
                portable_rule(rule, &no_profiles);
            }
            b
        })
        .collect();
    let name = if raw.name.trim().is_empty() {
        "Route".to_string()
    } else {
        raw.name
    };
    Some(RoutePackage {
        name,
        final_outbound: portable_outbound(&raw.final_outbound),
        blocks,
    })
}

/// Build both the exported package JSON and flat JSON, with profile outbound detection.
pub fn build_route_share(
    route: &Route,
    blocks: &[RuleBlock],
    profile_ids: &HashSet<String>,
) -> RouteSharePayload {
    RouteSharePayload {
        export_json: export_route_package(route, blocks, profile_ids),
        flat_json: flatten_route(route, blocks, profile_ids),
        names_profiles: route_names_profiles(route, blocks, profile_ids),
    }
}

/// Check if an existing block has the same name and rule contents (ids aside).
/// Destinations compare as resolved with stored-profile context
/// (`profile_ids`): the legacy strings alone cannot tell a typed profile
/// named `direct` from the direct special, or a legacy-only `active`
/// profile from the active proxy, so raw-tag equality could dedup an
/// imported portable block onto a local block with a different destination.
pub fn same_block(
    a: &RuleBlock,
    b_name: &str,
    b_rules: &[RoutingRule],
    profile_ids: &HashSet<String>,
) -> bool {
    if a.name != b_name || a.rules.len() != b_rules.len() {
        return false;
    }
    a.rules.iter().zip(b_rules.iter()).all(|(r1, r2)| {
        r1.remarks == r2.remarks
            && r1.enabled == r2.enabled
            && r1.route_target_in(profile_ids) == r2.route_target_in(profile_ids)
            && r1.domain == r2.domain
            && r1.ip == r2.ip
            && r1.port == r2.port
            && r1.network == r2.network
            && r1.protocol == r2.protocol
            && r1.process == r2.process
            && r1.package_name == r2.package_name
            && r1.source_ip == r2.source_ip
    })
}

/// List `route` as given, taking its profiles and groups away from every other
/// route: picking a route for a profile moves it there.
pub fn upsert_route(state: &mut AppState, route: Route) {
    let profiles: HashSet<&str> = route.profiles.iter().map(String::as_str).collect();
    let groups: HashSet<&str> = route.groups.iter().map(String::as_str).collect();
    for other in state.routes.iter_mut().filter(|r| r.id != route.id) {
        other.profiles.retain(|id| !profiles.contains(id.as_str()));
        other.groups.retain(|id| !groups.contains(id.as_str()));
    }
    match state.routes.iter_mut().find(|r| r.id == route.id) {
        Some(slot) => *slot = route,
        None => state.routes.push(route),
    }
}

/// Make `profile_id` run with `route_id`: listed there and nowhere else, the
/// default route included (which pins it against its group's route). `None`
/// only takes it off every route, so its group's route or the default applies.
pub fn set_profile_route(state: &mut AppState, profile_id: &str, route_id: Option<&str>) {
    for route in &mut state.routes {
        route.profiles.retain(|id| id != profile_id);
    }
    if let Some(route) = route_id.and_then(|id| state.routes.iter_mut().find(|r| r.id == id)) {
        route.profiles.push(profile_id.to_string());
    }
}

/// Where profile references in routes and rules point after a subscription
/// refresh gave its profiles new ids. `refreshed` maps an old id to its new one
/// (or `None` when the profile is gone); ids it doesn't know are kept.
pub fn repoint_profile_ids(state: &mut AppState, refreshed: &dyn Fn(&str) -> Option<String>) {
    use crate::proxy_group::RouteTarget;
    for route in &mut state.routes {
        route.profiles = route
            .profiles
            .iter()
            .filter_map(|id| refreshed(id))
            .collect();
        // Only a typed Profile destination is remapped (both fields written
        // from the result); decoding other typed destinations again could
        // turn a Profile named `active`/`group:x` into Active/ProxyGroup or
        // vice versa. Direct/Block/Active/ProxyGroup pass through unchanged,
        // and a removed profile falls back to the proxy.
        match &route.final_target {
            Some(RouteTarget::Profile { id }) => {
                let next = refreshed(id)
                    .map(RouteTarget::profile)
                    .unwrap_or(RouteTarget::Active);
                route.set_final_target(next);
            }
            Some(_) => {}
            None => {
                // Classify the ORIGINAL destination before remapping: a legacy
                // profile destination stays a typed Profile after the remap,
                // instead of being re-decoded from its new id.
                match RouteTarget::from_legacy_tag(&route.final_outbound) {
                    RouteTarget::Profile { .. } => {
                        // Lookup by the exact stored tag (no trimming): a
                        // profile id with surrounding whitespace must match
                        // its own refreshed mapping key.
                        route.final_outbound = refreshed(&route.final_outbound)
                            .unwrap_or_else(|| PROXY_OUTBOUND.into());
                    }
                    _ => {
                        if let Some(next) = refreshed(&route.final_outbound) {
                            route.final_outbound = next;
                        } else {
                            route.final_outbound = PROXY_OUTBOUND.into();
                        }
                        let derived = RouteTarget::from_legacy_tag(&route.final_outbound);
                        if derived.is_group() {
                            route.final_target = Some(derived);
                        }
                    }
                }
            }
        }
    }
    for rule in state
        .rule_blocks
        .iter_mut()
        .flat_map(|b| b.rules.iter_mut())
    {
        match &rule.target {
            Some(RouteTarget::Profile { id }) => {
                let next = refreshed(id)
                    .map(RouteTarget::profile)
                    .unwrap_or(RouteTarget::Active);
                rule.outbound_tag = next.legacy_tag();
                rule.target = Some(next);
            }
            Some(_) => {}
            None => {
                // Classify the ORIGINAL destination before remapping (as for
                // routes above); a rule whose profile is gone falls back to
                // the proxy, as the builders already treat a missing profile.
                match RouteTarget::from_legacy_tag(&rule.outbound_tag) {
                    RouteTarget::Profile { .. } => {
                        rule.outbound_tag =
                            refreshed(&rule.outbound_tag).unwrap_or_else(|| PROXY_OUTBOUND.into());
                    }
                    _ => {
                        rule.outbound_tag =
                            refreshed(&rule.outbound_tag).unwrap_or_else(|| PROXY_OUTBOUND.into());
                        let derived = RouteTarget::from_legacy_tag(&rule.outbound_tag);
                        if derived.is_group() {
                            rule.target = Some(derived);
                        }
                    }
                }
            }
        }
    }
}

/// Analysis of a rule block's catch-all rules and whether the primary catch-all is redundant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub struct BlockCatchAllReport {
    pub block_id: String,
    pub catch_all_rule_ids: Vec<String>,
    pub redundant: bool,
}

/// Analyze a block's rules for catch-all matching and whether the first catch-all is redundant.
pub fn analyze_rule_block(block_id: &str, rules: &[RoutingRule]) -> BlockCatchAllReport {
    let mut catch_all_rule_ids = Vec::new();
    let mut first_catch_all_idx = None;

    for (idx, rule) in rules.iter().enumerate() {
        if crate::singbox_config::matches_every_connection(rule) {
            catch_all_rule_ids.push(rule.id.clone());
            if first_catch_all_idx.is_none() {
                first_catch_all_idx = Some(idx);
            }
        }
    }

    let redundant = match first_catch_all_idx {
        Some(idx) => {
            let tag = rules[idx].outbound_tag.trim();
            (tag.is_empty() || tag == PROXY_OUTBOUND) && !rules[idx + 1..].iter().any(|r| r.enabled)
        }
        None => false,
    };

    BlockCatchAllReport {
        block_id: block_id.to_string(),
        catch_all_rule_ids,
        redundant,
    }
}

/// Parse routing rules from JSON, accepting native Kasumi rules or third-party (e.g. V2rayNG) format.
pub fn parse_routing_rules_json(text: &str) -> Vec<RoutingRule> {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(text) else {
        return Vec::new();
    };
    let Some(arr) = val.as_array() else {
        return Vec::new();
    };
    if arr.is_empty() {
        return Vec::new();
    }

    let mut rules = Vec::with_capacity(arr.len());
    for item in arr {
        let Some(obj) = item.as_object() else {
            return Vec::new();
        };
        let Some(outbound_tag) = obj.get("outboundTag").and_then(|v| v.as_str()) else {
            return Vec::new();
        };
        if outbound_tag.is_empty() {
            return Vec::new();
        }

        let mut rule_val = serde_json::Value::Object(obj.clone());
        let id_is_valid = obj
            .get("id")
            .and_then(|v| v.as_str())
            .map(|s| !s.trim().is_empty())
            .unwrap_or(false);

        if !id_is_valid {
            rule_val["id"] = serde_json::Value::String(uuid::Uuid::new_v4().to_string());
        }
        if !obj.contains_key("remarks") {
            rule_val["remarks"] = serde_json::Value::String(String::new());
        }
        if !obj.contains_key("enabled") {
            rule_val["enabled"] = serde_json::Value::Bool(true);
        }

        let Ok(rule) = serde_json::from_value::<RoutingRule>(rule_val) else {
            return Vec::new();
        };
        rules.push(rule);
    }
    rules
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::share::parse_share_link;
    use crate::state::{Group, default_app_state};

    fn rule(id: &str, outbound: &str) -> RoutingRule {
        RoutingRule {
            id: id.into(),
            remarks: id.into(),
            enabled: true,
            outbound_tag: outbound.into(),
            target: None,
            domain: Some(vec![format!("{id}.example")]),
            ip: None,
            port: None,
            network: None,
            protocol: None,
            process: None,
            package_name: None,
            source_ip: None,
        }
    }

    fn block(id: &str, rules: &[&str]) -> RuleBlock {
        RuleBlock {
            id: id.into(),
            name: id.into(),
            rules: rules.iter().map(|r| rule(r, "direct")).collect(),
            source_sub_id: None,
        }
    }

    fn refs(ids: &[&str]) -> Vec<RouteBlockRef> {
        ids.iter()
            .map(|id| RouteBlockRef {
                block_id: (*id).into(),
                enabled: true,
            })
            .collect()
    }

    fn route(id: &str, blocks: &[&str]) -> Route {
        Route {
            id: id.into(),
            name: id.into(),
            blocks: refs(blocks),
            ..default_route()
        }
    }

    fn profile(id: &str, group: &str) -> Profile {
        let mut p = parse_share_link("vless://u@e.x:443?type=tcp#P", None).unwrap();
        p.meta_mut().id = id.into();
        p.meta_mut().group_id = group.into();
        p
    }

    /// Profiles a (group g-main), b and c (group g2); blocks ads, work, ru;
    /// default runs ads → ru.
    fn state() -> AppState {
        let mut s = default_app_state();
        s.groups.push(Group {
            id: "g2".into(),
            name: "Two".into(),
            sub_id: None,
        });
        s.profiles = vec![
            profile("a", "g-main"),
            profile("b", "g2"),
            profile("c", "g2"),
        ];
        s.rule_blocks = vec![
            block("ads", &["ad"]),
            block("work", &["corp"]),
            block("ru", &["ru"]),
        ];
        s.routes = vec![route(DEFAULT_ROUTE_ID, &["ads", "ru"])];
        s
    }

    fn ids(rules: &[RoutingRule]) -> Vec<&str> {
        rules.iter().map(|r| r.id.as_str()).collect()
    }

    #[test]
    fn profile_route_beats_group_route_beats_default() {
        let mut s = state();
        let mut by_group = route("team", &["ads"]);
        by_group.groups = vec!["g2".into()];
        let mut by_profile = route("work", &["work", "ads", "ru"]);
        by_profile.profiles = vec!["c".into()];
        s.routes.extend([by_group, by_profile]);

        assert_eq!(ids(&resolve_route(&s, &s.profiles[0])), ["ad", "ru"]);
        assert_eq!(ids(&resolve_route(&s, &s.profiles[1])), ["ad"]);
        assert_eq!(
            ids(&resolve_route(&s, &s.profiles[2])),
            ["corp", "ad", "ru"]
        );
    }

    #[test]
    fn a_switched_off_route_falls_back_to_the_default() {
        let mut s = state();
        let mut work = route("work", &["work"]);
        work.profiles = vec!["a".into()];
        work.enabled = false;
        s.routes.push(work);
        assert_eq!(ids(&resolve_route(&s, &s.profiles[0])), ["ad", "ru"]);
    }

    #[test]
    fn a_switched_off_block_is_skipped_in_that_route_only() {
        let mut s = state();
        s.routes[0].blocks[0].enabled = false;
        let mut work = route("work", &["ads"]);
        work.profiles = vec!["a".into()];
        s.routes.push(work);
        assert_eq!(ids(&resolve_route(&s, &s.profiles[0])), ["ad"]);
        assert_eq!(ids(&resolve_route(&s, &s.profiles[1])), ["ru"]);
    }

    #[test]
    fn a_shared_block_edit_reaches_every_route() {
        let mut s = state();
        let mut work = route("work", &["ads"]);
        work.profiles = vec!["a".into()];
        s.routes.push(work);
        s.rule_blocks[0].rules.push(rule("tracker", "block"));
        assert_eq!(ids(&resolve_route(&s, &s.profiles[0])), ["ad", "tracker"]);
        assert_eq!(
            ids(&resolve_route(&s, &s.profiles[1])),
            ["ad", "tracker", "ru"]
        );
    }

    #[test]
    fn a_final_outbound_other_than_proxy_ends_with_a_catch_all() {
        let mut s = state();
        s.routes[0].final_outbound = "direct".into();
        let rules = resolve_route(&s, &s.profiles[0]);
        let last = rules.last().unwrap();
        assert_eq!(last.outbound_tag, "direct");
        assert_eq!(last.network, Some(RuleNetwork::TcpUdp));
        assert!(last.domain.is_none() && last.ip.is_none() && last.port.is_none());

        s.routes[0].final_outbound = PROXY_OUTBOUND.into();
        assert_eq!(ids(&resolve_route(&s, &s.profiles[0])), ["ad", "ru"]);
    }

    #[test]
    fn legacy_rules_fold_into_a_block_of_the_default_route() {
        let mut s = default_app_state();
        s.routes.clear();
        s.routing_rules = vec![rule("r1", "direct"), rule("r2", "block")];
        normalize_routes(&mut s);
        assert!(s.routing_rules.is_empty());
        assert_eq!(s.routes[0].id, DEFAULT_ROUTE_ID);
        assert_eq!(s.rule_blocks.len(), 1);
        assert_eq!(s.routes[0].blocks, refs(&[LEGACY_BLOCK_ID]));
        let p = profile("x", "g-main");
        assert_eq!(ids(&resolve_route(&s, &p)), ["r1", "r2"]);

        // Folding again (an old backup merged in) never reuses the id.
        s.routing_rules = vec![rule("r3", "direct")];
        normalize_routes(&mut s);
        assert_eq!(s.routes[0].blocks, refs(&[LEGACY_BLOCK_ID, "block-main-2"]));
        assert_eq!(ids(&resolve_route(&s, &p)), ["r1", "r2", "r3"]);
    }

    #[test]
    fn normalize_puts_the_default_first_and_drops_what_is_gone() {
        let mut s = state();
        let mut work = route("work", &["work", "gone", "work"]);
        work.profiles = vec!["a".into(), "deleted".into()];
        work.groups = vec!["g2".into(), "g-gone".into()];
        let mut late = route("late", &[]);
        late.profiles = vec!["a".into()];
        late.groups = vec!["g2".into()];
        let mut default = s.routes.remove(0);
        default.profiles = vec!["b".into(), "deleted".into()];
        default.enabled = false;
        s.routes = vec![work, default, late];

        normalize_routes(&mut s);
        let again = s.clone();
        normalize_routes(&mut s);
        assert_eq!(s, again, "idempotent");

        assert_eq!(s.routes[0].id, DEFAULT_ROUTE_ID);
        assert!(s.routes[0].enabled);
        assert_eq!(
            s.routes[0].profiles,
            ["b"],
            "a pin to the default route stays"
        );
        let work = &s.routes[1];
        assert_eq!(work.blocks, refs(&["work"]));
        assert_eq!(work.profiles, ["a"]);
        assert_eq!(work.groups, ["g2"]);
        let late = &s.routes[2];
        assert!(late.profiles.is_empty() && late.groups.is_empty());
    }

    #[test]
    fn upsert_and_set_profile_route_move_the_profile() {
        let mut s = state();
        let mut work = route("work", &["work"]);
        work.profiles = vec!["a".into()];
        work.groups = vec!["g2".into()];
        upsert_route(&mut s, work);
        let mut team = route("team", &["ads"]);
        team.groups = vec!["g2".into()];
        upsert_route(&mut s, team);
        assert!(s.routes[1].groups.is_empty(), "g2 moved to team");
        assert_eq!(s.routes[2].groups, ["g2"]);

        set_profile_route(&mut s, "a", Some("team"));
        assert!(s.routes[1].profiles.is_empty());
        assert_eq!(s.routes[2].profiles, ["a"]);
        set_profile_route(&mut s, "a", Some(DEFAULT_ROUTE_ID));
        assert_eq!(s.routes[0].profiles, ["a"]);
        assert!(s.routes[1..].iter().all(|r| r.profiles.is_empty()));
        set_profile_route(&mut s, "a", None);
        assert!(s.routes.iter().all(|r| r.profiles.is_empty()));
    }

    #[test]
    fn a_profile_pinned_to_the_default_route_leaves_its_groups_route() {
        let mut s = state();
        let mut team = route("team", &["work"]);
        team.groups = vec!["g2".into()];
        s.routes.push(team);
        let (b, c) = (s.profiles[1].clone(), s.profiles[2].clone());

        set_profile_route(&mut s, "b", Some(DEFAULT_ROUTE_ID));
        normalize_routes(&mut s);
        assert_eq!(route_for(&s, &b).unwrap().id, DEFAULT_ROUTE_ID);
        assert_eq!(ids(&resolve_route(&s, &b)), ["ad", "ru"]);
        // The rest of the group still runs the group's route.
        assert_eq!(route_for(&s, &c).unwrap().id, "team");

        // Listing the profile on another route takes the pin away.
        let mut solo = route("solo", &["ru"]);
        solo.profiles = vec!["b".into()];
        upsert_route(&mut s, solo);
        assert!(s.routes[0].profiles.is_empty());
        assert_eq!(route_for(&s, &b).unwrap().id, "solo");
    }

    #[test]
    fn repoint_follows_refreshed_ids_and_drops_gone_ones() {
        let mut s = state();
        let mut work = route("work", &["work"]);
        work.profiles = vec!["a".into(), "b".into(), "manual".into()];
        work.final_outbound = "b".into();
        s.routes.push(work);
        s.rule_blocks[1].rules[0].outbound_tag = "a".into();
        s.rule_blocks[0].rules[0].outbound_tag = "b".into();
        let refreshed = |id: &str| match id {
            "a" => Some("a2".to_string()),
            "b" => None,
            other => Some(other.to_string()),
        };
        repoint_profile_ids(&mut s, &refreshed);
        assert_eq!(s.routes[1].profiles, ["a2", "manual"]);
        assert_eq!(s.routes[1].final_outbound, PROXY_OUTBOUND);
        assert_eq!(s.rule_blocks[1].rules[0].outbound_tag, "a2");
        assert_eq!(s.rule_blocks[0].rules[0].outbound_tag, PROXY_OUTBOUND);
        assert_eq!(s.rule_blocks[2].rules[0].outbound_tag, "direct");
    }

    #[test]
    fn route_sharing_export_parse_roundtrip_and_flatten() {
        let mut r = route("r1", &["ads", "work"]);
        r.name = "My Route".into();
        r.final_outbound = "direct".into();

        let mut blocks = vec![block("ads", &["ad"]), block("work", &["corp"])];
        // One rule points to a profile id
        blocks[0].rules[0].outbound_tag = "profile-123".into();

        let profiles: HashSet<String> = ["profile-123".to_string()].into_iter().collect();
        assert!(route_names_profiles(&r, &blocks, &profiles));

        let payload = build_route_share(&r, &blocks, &profiles);
        assert!(payload.names_profiles);

        let parsed = parse_route_package(&payload.export_json).expect("valid route package");
        assert_eq!(parsed.name, "My Route");
        assert_eq!(parsed.final_outbound, "direct");
        assert_eq!(parsed.blocks.len(), 2);
        // Profile id was ported to proxy
        assert_eq!(parsed.blocks[0].rules[0].outbound_tag, "proxy");
        assert_eq!(parsed.blocks[1].rules[0].outbound_tag, "direct");

        let flat_rules: Vec<RoutingRule> =
            serde_json::from_str(&payload.flat_json).expect("valid flat rules JSON");
        assert_eq!(flat_rules.len(), 3); // 2 rules + 1 catch-all route-final
        assert_eq!(flat_rules[0].outbound_tag, "proxy");
        assert_eq!(flat_rules[1].outbound_tag, "direct");
        assert_eq!(flat_rules[2].id, FINAL_RULE_ID);
        assert_eq!(flat_rules[2].outbound_tag, "direct");

        // Invalid package checks
        assert!(parse_route_package("not json").is_none());
        let missing_key = format!(r#"{{"otherKey": {PACKAGE_VERSION}}}"#);
        assert!(parse_route_package(&missing_key).is_none());
        let invalid_version = format!(r#"{{"{PACKAGE_KEY}": 99}}"#);
        assert!(parse_route_package(&invalid_version).is_none());
    }

    #[test]
    fn portable_export_never_carries_a_typed_group_target() {
        // A group-targeted rule exported to a portable package becomes the
        // proxy with no typed target beside it, so re-importing it cannot
        // flip the destination through the legacy-wins sync.
        let mut r = route("r1", &["ads"]);
        r.final_outbound = "group:pg1".into();
        r.final_target = Some(crate::proxy_group::RouteTarget::proxy_group("pg1"));
        let mut blocks = vec![block("ads", &["ad"])];
        blocks[0].rules[0].outbound_tag = "group:pg1".into();
        blocks[0].rules[0].target = Some(crate::proxy_group::RouteTarget::proxy_group("pg1"));

        // No stored profile is named `group:pg1`, so these stay group targets.
        let payload = build_route_share(&r, &blocks, &HashSet::new());
        assert!(
            !payload.export_json.contains("proxyGroup"),
            "{}",
            payload.export_json
        );
        assert!(
            !payload.export_json.contains("group:pg1"),
            "{}",
            payload.export_json
        );
        assert!(
            !payload.flat_json.contains("proxyGroup"),
            "{}",
            payload.flat_json
        );

        let parsed = parse_route_package(&payload.export_json).expect("valid package");
        assert_eq!(parsed.final_outbound, "proxy");
        assert_eq!(parsed.blocks[0].rules[0].outbound_tag, "proxy");
        assert_eq!(
            parsed.blocks[0].rules[0].route_target(),
            crate::proxy_group::RouteTarget::Active
        );

        // A hand-crafted payload pairing a typed group target with the proxy
        // string is normalized the same way on parse.
        let crafted = r#"{
            "kasumiRoute": 1, "name": "X", "finalOutbound": "proxy",
            "blocks": [{ "name": "B", "enabled": true, "rules": [{
                "id": "rx", "remarks": "", "enabled": true,
                "outboundTag": "proxy",
                "target": { "kind": "proxyGroup", "id": "pg1" }
            }] }]
        }"#;
        let parsed = parse_route_package(crafted).expect("valid crafted package");
        assert_eq!(
            parsed.blocks[0].rules[0].route_target(),
            crate::proxy_group::RouteTarget::Active
        );
    }

    #[test]
    fn same_block_detects_equivalent_rules_regardless_of_ids() {
        let b1 = block("b1", &["r1", "r2"]);
        let mut b2_rules = b1.rules.clone();
        b2_rules[0].id = "different-id-1".into();
        b2_rules[1].id = "different-id-2".into();

        assert!(same_block(&b1, "b1", &b2_rules, &HashSet::new()));

        // Different remarks
        b2_rules[0].remarks = "Changed".into();
        assert!(!same_block(&b1, "b1", &b2_rules, &HashSet::new()));

        // Different name
        assert!(!same_block(&b1, "b2", &b1.rules, &HashSet::new()));
    }

    #[test]
    fn analyze_rule_block_finds_catch_alls_and_redundancy() {
        let mut r_dns = rule("dns", "direct");
        r_dns.port = Some("53".into());

        let mut r_catchall_proxy = rule("all-proxy", "proxy");
        r_catchall_proxy.ip = Some(vec!["geoip:private".into()]); // not catch all
        let mut r_plain_catchall = rule("plain-all", "proxy");
        r_plain_catchall.domain = None;
        r_plain_catchall.port = Some("0-65535".into()); // matches every connection

        // No catch-all
        let rep1 = analyze_rule_block("b1", &[r_dns.clone(), r_catchall_proxy.clone()]);
        assert_eq!(rep1.catch_all_rule_ids.len(), 0);
        assert!(!rep1.redundant);

        // Catch-all to proxy with no enabled rule after -> redundant
        let rep2 = analyze_rule_block("b2", &[r_dns.clone(), r_plain_catchall.clone()]);
        assert_eq!(rep2.catch_all_rule_ids, vec!["plain-all"]);
        assert!(rep2.redundant);

        // Catch-all to proxy with enabled rule after -> not redundant
        let rep3 = analyze_rule_block("b3", &[r_plain_catchall.clone(), r_dns.clone()]);
        assert_eq!(rep3.catch_all_rule_ids, vec!["plain-all"]);
        assert!(!rep3.redundant);

        // Catch-all to direct -> not redundant
        let mut r_catchall_direct = r_plain_catchall.clone();
        r_catchall_direct.outbound_tag = "direct".into();
        let rep4 = analyze_rule_block("b4", &[r_catchall_direct]);
        assert!(!rep4.redundant);
    }

    #[test]
    fn parse_routing_rules_json_accepts_native_and_v2rayng() {
        let native = r#"[{
            "id": "abc-123",
            "remarks": "block ads",
            "enabled": true,
            "outboundTag": "block",
            "domain": ["geosite:category-ads"]
        }]"#;
        let rules = parse_routing_rules_json(native);
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].id, "abc-123");
        assert_eq!(rules[0].remarks, "block ads");
        assert_eq!(rules[0].outbound_tag, "block");

        let v2rayng = r#"[{
            "remarks": "direct cn",
            "enabled": true,
            "outboundTag": "direct",
            "ip": ["geoip:cn"]
        }]"#;
        let rules = parse_routing_rules_json(v2rayng);
        assert_eq!(rules.len(), 1);
        assert!(!rules[0].id.is_empty());
        assert_eq!(rules[0].remarks, "direct cn");
        assert_eq!(rules[0].outbound_tag, "direct");

        // Unique IDs for v2rayng items
        let multi = format!(
            r#"[{v2rayng_inner}, {v2rayng_inner}]"#,
            v2rayng_inner = r#"{"outboundTag": "proxy"}"#
        );
        let multi_rules = parse_routing_rules_json(&multi);
        assert_eq!(multi_rules.len(), 2);
        assert_ne!(multi_rules[0].id, multi_rules[1].id);

        // Invalid cases
        assert!(parse_routing_rules_json("[]").is_empty());
        assert!(parse_routing_rules_json("not json").is_empty());
        assert!(parse_routing_rules_json(r#"[{"foo": "bar"}]"#).is_empty());
    }

    #[test]
    fn resolve_route_assignments_reports_route_and_reason() {
        let mut s = state();
        let mut by_group = route("team", &["ads"]);
        by_group.groups = vec!["g2".into()];
        let mut by_profile = route("work", &["work"]);
        by_profile.profiles = vec!["c".into()];
        s.routes.extend([by_group, by_profile]);
        s.profiles.push(profile("d", "g2"));
        set_profile_route(&mut s, "d", Some(DEFAULT_ROUTE_ID));

        let assignments = resolve_route_assignments(&s);
        assert_eq!(
            assignments.get("a"),
            Some(&RouteAssignment {
                route_id: DEFAULT_ROUTE_ID.into(),
                reason: RouteReason::Default,
            })
        );
        assert_eq!(
            assignments.get("b"),
            Some(&RouteAssignment {
                route_id: "team".into(),
                reason: RouteReason::Group,
            })
        );
        assert_eq!(
            assignments.get("c"),
            Some(&RouteAssignment {
                route_id: "work".into(),
                reason: RouteReason::Profile,
            })
        );
        assert_eq!(
            assignments.get("d"),
            Some(&RouteAssignment {
                route_id: DEFAULT_ROUTE_ID.into(),
                reason: RouteReason::Profile,
            })
        );

        // Disabling the profile's route falls back to its group's route.
        s.routes[2].enabled = false;
        let assignments = resolve_route_assignments(&s);
        assert_eq!(
            assignments.get("c"),
            Some(&RouteAssignment {
                route_id: "team".into(),
                reason: RouteReason::Group,
            })
        );
    }

    #[test]
    fn resolve_route_assignments_keeps_first_entry_for_duplicate_profile_ids() {
        let mut s = state();
        let mut team = route("team", &["ads"]);
        team.groups = vec!["g2".into()];
        s.routes.push(team);
        // First "dup" is in g-main (Default), second "dup" is in g2 (Group "team").
        s.profiles = vec![profile("dup", "g-main"), profile("dup", "g2")];

        let assignments = resolve_route_assignments(&s);
        assert_eq!(
            assignments.get("dup"),
            Some(&RouteAssignment {
                route_id: DEFAULT_ROUTE_ID.into(),
                reason: RouteReason::Default,
            })
        );
    }

    #[test]
    fn resolve_route_assignments_keeps_first_absent_route_for_duplicate_profile_ids() {
        let mut s = state();
        let mut team = route("team", &["ads"]);
        team.groups = vec!["g2".into()];
        // Remove the default route so the first "dup" (in g-main) has no route.
        s.routes = vec![team];
        s.profiles = vec![profile("dup", "g-main"), profile("dup", "g2")];

        let assignments = resolve_route_assignments(&s);
        assert!(!assignments.contains_key("dup"));
    }

    #[test]
    fn route_for_with_reason_distinguishes_disabled_default_fallback_from_pin() {
        let mut s = state();
        s.routes[0].profiles = vec!["a".into()];
        s.routes[0].enabled = false;

        // Unnormalized state with a disabled default route falls back to Default, not Profile.
        let assignments = resolve_route_assignments(&s);
        assert_eq!(
            assignments.get("a"),
            Some(&RouteAssignment {
                route_id: DEFAULT_ROUTE_ID.into(),
                reason: RouteReason::Default,
            })
        );

        // Enabling the default route makes the explicit pin report Profile.
        s.routes[0].enabled = true;
        let assignments = resolve_route_assignments(&s);
        assert_eq!(
            assignments.get("a"),
            Some(&RouteAssignment {
                route_id: DEFAULT_ROUTE_ID.into(),
                reason: RouteReason::Profile,
            })
        );
    }

    fn profile_set(ids: &[&str]) -> HashSet<String> {
        ids.iter().map(|id| (*id).to_string()).collect()
    }

    /// One route whose only rule and final destination both carry `tag`
    /// (optionally with a typed target beside the legacy projection).
    fn tagged_route(
        tag: &str,
        typed: Option<crate::proxy_group::RouteTarget>,
    ) -> (Route, Vec<RuleBlock>) {
        let mut r = route("r1", &["ads"]);
        r.final_outbound = tag.into();
        r.final_target = typed.clone();
        let mut rules = block("ads", &["ad"]);
        rules.rules[0].outbound_tag = tag.into();
        rules.rules[0].target = typed;
        (r, vec![rules])
    }

    fn flat_tags(payload: &RouteSharePayload) -> Vec<String> {
        serde_json::from_str::<Vec<RoutingRule>>(&payload.flat_json)
            .expect("valid flat rules JSON")
            .iter()
            .map(|r| r.outbound_tag.clone())
            .collect()
    }

    #[test]
    fn ambiguous_ids_round_trip_as_typed_profiles_and_as_legacy_profiles() {
        use crate::proxy_group::RouteTarget;
        // A typed Profile destination flattens to the proxy however its id
        // is spelled; a legacy-only tag resolves through the stored-profile
        // precedence the compiled plan uses (`active`/`group:<id>` naming a
        // stored profile are profiles, `direct`/`block` stay special).
        for (id, legacy_portable, legacy_names_profiles) in [
            ("direct", "direct", false),
            ("block", "block", false),
            ("active", "proxy", true),
            ("group:pg1", "proxy", true),
        ] {
            let profiles = profile_set(&[id]);

            let (r, blocks) = tagged_route(id, Some(RouteTarget::profile(id)));
            let payload = build_route_share(&r, &blocks, &profiles);
            assert!(payload.names_profiles, "typed profile {id}");
            assert!(
                !payload.flat_json.contains(&format!("\"{id}\"")),
                "typed {id}"
            );
            let parsed = parse_route_package(&payload.export_json).expect("valid package");
            assert_eq!(parsed.final_outbound, "proxy", "typed profile {id}");
            assert_eq!(
                parsed.blocks[0].rules[0].outbound_tag, "proxy",
                "typed profile {id}"
            );
            assert_eq!(flat_tags(&payload), ["proxy"], "typed profile {id}");

            let (r, blocks) = tagged_route(id, None);
            let payload = build_route_share(&r, &blocks, &profiles);
            assert_eq!(
                payload.names_profiles, legacy_names_profiles,
                "legacy-only {id}"
            );
            let parsed = parse_route_package(&payload.export_json).expect("valid package");
            assert_eq!(parsed.final_outbound, legacy_portable, "legacy-only {id}");
            assert_eq!(
                parsed.blocks[0].rules[0].outbound_tag, legacy_portable,
                "legacy-only {id}"
            );
            if legacy_portable == "proxy" {
                assert_eq!(flat_tags(&payload), ["proxy"], "legacy-only {id}");
            } else {
                assert_eq!(
                    flat_tags(&payload),
                    [legacy_portable, legacy_portable],
                    "legacy-only {id}: rule plus final catch-all"
                );
            }
        }
    }

    #[test]
    fn typed_legacy_mismatch_exports_the_resolved_destination() {
        use crate::proxy_group::RouteTarget;
        // A disagreeing non-empty legacy projection is the later edit and
        // wins, decoded with stored-profile precedence over both the typed
        // target and context-free decoding.
        let cases = vec![
            // Stored profile `active` behind a typed Direct.
            (
                Some(RouteTarget::Direct),
                "active",
                &["active"][..],
                "proxy",
                true,
            ),
            // Stored profile `group:pg1` behind a typed Block.
            (
                Some(RouteTarget::Block),
                "group:pg1",
                &["group:pg1"][..],
                "proxy",
                true,
            ),
            // A legacy `block` edit over a typed profile.
            (
                Some(RouteTarget::profile("active")),
                "block",
                &["active"][..],
                "block",
                false,
            ),
            // A legacy `direct` edit over a typed profile.
            (
                Some(RouteTarget::profile("p1")),
                "direct",
                &["p1"][..],
                "direct",
                false,
            ),
            // An empty legacy projection leaves the typed target in charge.
            (Some(RouteTarget::Direct), "", &[][..], "direct", false),
            // A missing profile behind a typed Direct still flattens.
            (Some(RouteTarget::Direct), "ghost", &[][..], "proxy", true),
        ];
        for (typed, legacy, stored, portable, names) in cases {
            let (mut r, mut blocks) = tagged_route("direct", None);
            r.final_target = typed.clone();
            blocks[0].rules[0].target = typed.clone();
            r.final_outbound = legacy.into();
            blocks[0].rules[0].outbound_tag = legacy.into();
            let profiles = profile_set(stored);
            let payload = build_route_share(&r, &blocks, &profiles);
            assert_eq!(
                payload.names_profiles, names,
                "typed {typed:?} legacy {legacy}"
            );
            let parsed = parse_route_package(&payload.export_json).expect("valid package");
            assert_eq!(
                parsed.final_outbound, portable,
                "typed {typed:?} legacy {legacy}"
            );
            assert_eq!(
                parsed.blocks[0].rules[0].outbound_tag, portable,
                "typed {typed:?} legacy {legacy}"
            );
            // The same destination reached context-free from its typed form
            // must not survive beside the resolved legacy edit.
            assert!(
                !payload.export_json.contains("proxyGroup"),
                "{}",
                payload.export_json
            );
        }
    }

    #[test]
    fn export_without_the_named_profiles_keeps_special_and_group_semantics() {
        use crate::proxy_group::RouteTarget;
        // `active` with no such stored profile is the active proxy.
        let (r, blocks) = tagged_route("active", None);
        let payload = build_route_share(&r, &blocks, &HashSet::new());
        assert!(!payload.names_profiles);
        let parsed = parse_route_package(&payload.export_json).expect("valid package");
        assert_eq!(parsed.final_outbound, "proxy");
        assert_eq!(flat_tags(&payload), ["proxy"]);

        // `group:pg1` with no such stored profile is a group target: it
        // flattens to the proxy on export and must not re-import as a typed
        // group (or silently as anything but the proxy).
        let (r, blocks) = tagged_route("group:pg1", None);
        let payload = build_route_share(&r, &blocks, &HashSet::new());
        assert!(payload.names_profiles);
        assert!(
            !payload.export_json.contains("group:pg1"),
            "{}",
            payload.export_json
        );
        let parsed = parse_route_package(&payload.export_json).expect("valid package");
        assert_eq!(parsed.final_outbound, "proxy");
        assert_eq!(
            parsed.blocks[0].rules[0].route_target(),
            RouteTarget::Active
        );
        assert_eq!(flat_tags(&payload), ["proxy"]);

        // A hand-crafted package naming a group final flattens the same way.
        let crafted = r#"{
            "kasumiRoute": 1, "name": "X", "finalOutbound": "group:pg1",
            "blocks": [{ "name": "B", "enabled": true, "rules": [{
                "id": "rx", "remarks": "", "enabled": true,
                "outboundTag": "group:pg1",
                "target": { "kind": "proxyGroup", "id": "pg1" }
            }] }]
        }"#;
        let parsed = parse_route_package(crafted).expect("valid crafted package");
        assert_eq!(parsed.final_outbound, "proxy");
        assert_eq!(
            parsed.blocks[0].rules[0].route_target(),
            RouteTarget::Active
        );
    }

    #[test]
    fn same_block_compares_resolved_destinations_not_raw_tags() {
        use crate::proxy_group::RouteTarget;
        let profiles = profile_set(&["direct", "active"]);

        // A typed profile named `direct` is not the direct special, though
        // both carry the legacy tag `direct`.
        let mut local = block("b1", &["r1"]);
        local.rules[0].target = Some(RouteTarget::profile("direct"));
        let incoming = vec![rule("r1", "direct")];
        assert!(!same_block(&local, "b1", &incoming, &profiles));

        // A legacy-only `active` naming a stored profile is not the active
        // proxy a portable `proxy` rule imports as.
        let mut local = block("b1", &["r1"]);
        local.rules[0].outbound_tag = "active".into();
        let incoming = vec![rule("r1", "proxy")];
        assert!(!same_block(&local, "b1", &incoming, &profiles));

        // The same legacy-only destination spelled typed is the same block.
        let mut incoming = vec![rule("r1", "active")];
        incoming[0].target = Some(RouteTarget::profile("active"));
        assert!(same_block(&local, "b1", &incoming, &profiles));

        // Genuine special destinations still dedup.
        let local = block("b1", &["r1"]);
        let incoming = vec![rule("r1", "direct")];
        assert!(same_block(&local, "b1", &incoming, &profiles));
    }
}
