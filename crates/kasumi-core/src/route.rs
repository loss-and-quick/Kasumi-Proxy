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

use std::collections::HashSet;

use serde::{Deserialize, Serialize};

use crate::enums::CoreEngine;
use crate::profile::Profile;
use crate::proxy_group::{ActiveTarget, RouteTarget};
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
    #[serde(default)]
    pub final_target: RouteTarget,
    pub blocks: Vec<PackageBlock>,
}

impl RoutePackage {
    pub fn final_outbound(&self) -> String {
        self.final_target.legacy_tag()
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub struct PackageBlock {
    pub name: String,
    pub enabled: bool,
    pub rules: Vec<RoutingRule>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct LegacyRoutingRule {
    id: String,
    remarks: String,
    enabled: bool,
    #[serde(default)]
    target: Option<RouteTarget>,
    #[serde(rename = "outboundTag")]
    outbound_tag: Option<String>,
    domain: Option<Vec<String>>,
    ip: Option<Vec<String>>,
    port: Option<String>,
    network: Option<RuleNetwork>,
    protocol: Option<Vec<String>>,
    process: Option<Vec<String>>,
    package_name: Option<Vec<String>>,
    source_ip: Option<Vec<String>>,
}

impl From<LegacyRoutingRule> for RoutingRule {
    fn from(rule: LegacyRoutingRule) -> Self {
        Self {
            id: rule.id,
            remarks: rule.remarks,
            enabled: rule.enabled,
            target: rule.target.unwrap_or_else(|| {
                rule.outbound_tag
                    .as_deref()
                    .map(RouteTarget::from_legacy_tag)
                    .unwrap_or_default()
            }),
            domain: rule.domain,
            ip: rule.ip,
            port: rule.port,
            network: rule.network,
            protocol: rule.protocol,
            process: rule.process,
            package_name: rule.package_name,
            source_ip: rule.source_ip,
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct LegacyPackageBlock {
    name: String,
    enabled: bool,
    rules: Vec<LegacyRoutingRule>,
}

impl<'de> Deserialize<'de> for PackageBlock {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let block = LegacyPackageBlock::deserialize(deserializer)?;
        Ok(Self {
            name: block.name,
            enabled: block.enabled,
            rules: block.rules.into_iter().map(Into::into).collect(),
        })
    }
}

/// The export texts and device-local target warnings for sharing a route.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub struct RouteSharePayload {
    pub export_json: String,
    pub flat_json: String,
    pub names_profiles: bool,
    pub names_groups: bool,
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
    /// Proxy group ids this route applies to.
    #[serde(default)]
    pub proxy_groups: Vec<String>,
    #[serde(default)]
    pub blocks: Vec<RouteBlockRef>,
    /// Where traffic no rule matched goes: active target, direct, block, or a
    /// pinned profile/group.
    #[serde(default)]
    pub final_target: RouteTarget,
    /// The subscription whose provider routing this route was imported from.
    #[serde(default)]
    pub source_sub_id: Option<String>,
}

impl Route {
    pub fn final_outbound(&self) -> String {
        self.final_target.legacy_tag()
    }
}

fn enabled_by_default() -> bool {
    true
}

/// The default route of a fresh install: no blocks, everything to the active target.
pub fn default_route() -> Route {
    Route {
        id: DEFAULT_ROUTE_ID.into(),
        name: DEFAULT_ROUTE_NAME.into(),
        enabled: true,
        profiles: Vec::new(),
        groups: Vec::new(),
        proxy_groups: Vec::new(),
        blocks: Vec::new(),
        final_target: RouteTarget::Active,
        source_sub_id: None,
    }
}

/// The route `target` runs with: for a profile, the enabled route listing it,
/// else its folder group's route, else default. For a proxy group, the enabled
/// route listing it in `proxy_groups`, else default.
pub fn route_for_target<'a>(state: &'a AppState, target: &ActiveTarget) -> Option<&'a Route> {
    let live = || state.routes.iter().filter(|r| r.enabled);
    match target {
        ActiveTarget::Profile { id } => {
            let profile = state.profiles.iter().find(|p| p.meta().id == *id)?;
            route_for(state, profile)
        }
        ActiveTarget::ProxyGroup { id } => live()
            .find(|r| r.proxy_groups.contains(id))
            .or_else(|| state.routes.iter().find(|r| r.id == DEFAULT_ROUTE_ID)),
    }
}

/// The route `profile` runs with: the enabled route listing it (the default
/// route too, which pins it there), else the one listing its group, else the
/// default. `None` only when state has no routes at all (before
/// [`normalize_routes`] ran).
pub fn route_for<'a>(state: &'a AppState, profile: &Profile) -> Option<&'a Route> {
    let meta = profile.meta();
    let live = || state.routes.iter().filter(|r| r.enabled);
    live()
        .find(|r| r.profiles.contains(&meta.id))
        .or_else(|| live().find(|r| r.groups.contains(&meta.group_id)))
        .or_else(|| state.routes.iter().find(|r| r.id == DEFAULT_ROUTE_ID))
}

/// Engines of every profile and proxy group whose active route is in `route_ids`
/// (or the default route when `route_ids` is `None`).
pub fn route_root_engines(state: &AppState, route_ids: Option<&[String]>) -> Vec<CoreEngine> {
    let mut engines = std::collections::BTreeSet::new();
    let matches_scope = |assigned: Option<&Route>| -> bool {
        let assigned_id = assigned.map(|r| r.id.as_str()).unwrap_or(DEFAULT_ROUTE_ID);
        match route_ids {
            None => assigned_id == DEFAULT_ROUTE_ID,
            Some(ids) => ids.iter().any(|id| id == assigned_id),
        }
    };

    for profile in &state.profiles {
        if matches_scope(route_for(state, profile))
            && let Ok(engine) = crate::core::resolve_core(profile, &state.settings, &state.profiles)
        {
            engines.insert(engine);
        }
    }

    for group in &state.proxy_groups {
        let target = ActiveTarget::ProxyGroup {
            id: group.id.clone(),
        };
        if matches_scope(route_for_target(state, &target)) {
            engines.insert(group.engine);
        }
    }

    engines.into_iter().collect()
}

/// The flat rule list an active target runs with: the rules of its route's enabled
/// blocks in order, then a catch-all to the route's final target when that
/// isn't `Active` (the builders already end with one to the active proxy).
pub fn resolve_route_for_target(state: &AppState, target: &ActiveTarget) -> Vec<RoutingRule> {
    let Some(route) = route_for_target(state, target) else {
        return Vec::new();
    };
    rules_from_route(state, route)
}

/// The flat rule list `profile` runs with: the rules of its route's enabled
/// blocks in order, then a catch-all to the route's final target when that
/// isn't `Active` (the builders already end with one to the active proxy).
pub fn resolve_route(state: &AppState, profile: &Profile) -> Vec<RoutingRule> {
    let Some(route) = route_for(state, profile) else {
        return Vec::new();
    };
    rules_from_route(state, route)
}

fn rules_from_route(state: &AppState, route: &Route) -> Vec<RoutingRule> {
    let mut rules: Vec<RoutingRule> = route
        .blocks
        .iter()
        .filter(|b| b.enabled)
        .filter_map(|b| state.rule_blocks.iter().find(|x| x.id == b.block_id))
        .flat_map(|b| b.rules.iter().cloned())
        .collect();
    if route.final_target != RouteTarget::Active {
        rules.push(catch_all_rule(route.final_target.clone()));
    }
    rules
}

/// A rule that every connection matches: both transports, no other condition.
fn catch_all_rule(target: RouteTarget) -> RoutingRule {
    RoutingRule {
        id: FINAL_RULE_ID.into(),
        remarks: String::new(),
        enabled: true,
        target,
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
    let proxy_groups: HashSet<&str> = state.proxy_groups.iter().map(|g| g.id.as_str()).collect();
    let mut taken_profiles: HashSet<String> = HashSet::new();
    let mut taken_groups: HashSet<String> = HashSet::new();
    let mut taken_proxy_groups: HashSet<String> = HashSet::new();
    for route in &mut state.routes {
        let mut seen: HashSet<String> = HashSet::new();
        route
            .blocks
            .retain(|b| blocks.contains(b.block_id.as_str()) && seen.insert(b.block_id.clone()));
        if route.id == DEFAULT_ROUTE_ID {
            route.groups.clear();
            route.proxy_groups.clear();
            route.enabled = true;
        }
        route
            .profiles
            .retain(|id| profiles.contains(id.as_str()) && taken_profiles.insert(id.clone()));
        route
            .groups
            .retain(|id| groups.contains(id.as_str()) && taken_groups.insert(id.clone()));
        route.proxy_groups.retain(|id| {
            proxy_groups.contains(id.as_str()) && taken_proxy_groups.insert(id.clone())
        });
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
    if state.routing_rules.is_empty() {
        return;
    }
    ensure_default_route(state);
    let id = unique_block_id(state, LEGACY_BLOCK_ID);
    state.rule_blocks.push(RuleBlock {
        id: id.clone(),
        name: LEGACY_BLOCK_NAME.into(),
        rules: std::mem::take(&mut state.routing_rules),
        source_sub_id: None,
    });
    state.routes[0].blocks.push(RouteBlockRef {
        block_id: id,
        enabled: true,
    });
}

pub fn unique_block_id(state: &AppState, base: &str) -> String {
    let taken = |id: &str| state.rule_blocks.iter().any(|b| b.id == id);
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

pub fn portable_outbound(tag: &str) -> String {
    tag.to_string()
}

/// Whether sharing the route references external profile targets.
pub fn route_names_profiles(route: &Route, blocks: &[RuleBlock]) -> bool {
    if matches!(route.final_target, RouteTarget::Profile { .. }) {
        return true;
    }
    route.blocks.iter().any(|r_ref| {
        blocks
            .iter()
            .find(|b| b.id == r_ref.block_id)
            .map(|b| {
                b.rules
                    .iter()
                    .any(|r| matches!(r.target, RouteTarget::Profile { .. }))
            })
            .unwrap_or(false)
    })
}

/// Whether sharing the route references external proxy group targets.
pub fn route_names_groups(route: &Route, blocks: &[RuleBlock]) -> bool {
    if matches!(route.final_target, RouteTarget::ProxyGroup { .. }) {
        return true;
    }
    route.blocks.iter().any(|r_ref| {
        blocks
            .iter()
            .find(|b| b.id == r_ref.block_id)
            .map(|b| {
                b.rules
                    .iter()
                    .any(|r| matches!(r.target, RouteTarget::ProxyGroup { .. }))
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    final_target: Option<RouteTarget>,
    blocks: Vec<PackageBlock>,
}

fn proxy_outbound() -> String {
    PROXY_OUTBOUND.into()
}

/// Export a route and its referenced blocks into a portable JSON package string.
pub fn export_route_package(route: &Route, blocks: &[RuleBlock]) -> String {
    let package_blocks: Vec<PackageBlock> = route
        .blocks
        .iter()
        .filter_map(|r_ref| {
            let block = blocks.iter().find(|b| b.id == r_ref.block_id)?;
            Some(PackageBlock {
                name: block.name.clone(),
                enabled: r_ref.enabled,
                rules: block.rules.clone(),
            })
        })
        .collect();

    let export = SerializedRoutePackage {
        version: PACKAGE_VERSION,
        name: route.name.clone(),
        final_outbound: route.final_target.legacy_tag(),
        final_target: Some(route.final_target.clone()),
        blocks: package_blocks,
    };

    serde_json::to_string_pretty(&export).unwrap_or_default()
}

/// The route's rules as one flat list for clients taking a plain rule array.
pub fn flatten_route(route: &Route, blocks: &[RuleBlock]) -> String {
    let mut rules: Vec<RoutingRule> = route
        .blocks
        .iter()
        .filter(|r_ref| r_ref.enabled)
        .filter_map(|r_ref| blocks.iter().find(|b| b.id == r_ref.block_id))
        .flat_map(|b| b.rules.iter().cloned())
        .collect();

    if route.final_target != RouteTarget::Active {
        rules.push(catch_all_rule(route.final_target.clone()));
    }

    serde_json::to_string_pretty(&rules).unwrap_or_default()
}

/// Parse a shared route package from JSON text, returning `None` if invalid.
pub fn parse_route_package(text: &str) -> Option<RoutePackage> {
    let raw: SerializedRoutePackage = serde_json::from_str(text).ok()?;
    if raw.version != PACKAGE_VERSION {
        return None;
    }
    let final_target = raw
        .final_target
        .unwrap_or_else(|| RouteTarget::from_legacy_tag(&raw.final_outbound));
    let name = if raw.name.trim().is_empty() {
        "Route".to_string()
    } else {
        raw.name
    };
    Some(RoutePackage {
        name,
        final_target,
        blocks: raw.blocks,
    })
}

/// Build both the exported package JSON and flat JSON, with profile outbound detection.
pub fn build_route_share(route: &Route, blocks: &[RuleBlock]) -> RouteSharePayload {
    RouteSharePayload {
        export_json: export_route_package(route, blocks),
        flat_json: flatten_route(route, blocks),
        names_profiles: route_names_profiles(route, blocks),
        names_groups: route_names_groups(route, blocks),
    }
}

/// Check if an existing block has the same name and rule contents (ids aside).
pub fn same_block(a: &RuleBlock, b_name: &str, b_rules: &[RoutingRule]) -> bool {
    if a.name != b_name || a.rules.len() != b_rules.len() {
        return false;
    }
    a.rules.iter().zip(b_rules.iter()).all(|(r1, r2)| {
        r1.remarks == r2.remarks
            && r1.enabled == r2.enabled
            && r1.target == r2.target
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
    let proxy_groups: HashSet<&str> = route.proxy_groups.iter().map(String::as_str).collect();
    for other in state.routes.iter_mut().filter(|r| r.id != route.id) {
        other.profiles.retain(|id| !profiles.contains(id.as_str()));
        other.groups.retain(|id| !groups.contains(id.as_str()));
        other
            .proxy_groups
            .retain(|id| !proxy_groups.contains(id.as_str()));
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

/// Where profile references in routes, rules, active target and proxy group members point
/// after a subscription refresh gave its profiles new ids. `refreshed` maps an old id to its new one
/// (or `None` when the profile is gone); ids it doesn't know are kept.
pub fn repoint_profile_ids(state: &mut AppState, refreshed: &dyn Fn(&str) -> Option<String>) {
    for route in &mut state.routes {
        route.profiles = route
            .profiles
            .iter()
            .filter_map(|id| refreshed(id))
            .collect();
        if let RouteTarget::Profile { id } = &route.final_target {
            if let Some(next) = refreshed(id) {
                route.final_target = RouteTarget::Profile { id: next };
            } else {
                route.final_target = RouteTarget::Active;
            }
        }
    }
    for rule in state
        .rule_blocks
        .iter_mut()
        .flat_map(|b| b.rules.iter_mut())
    {
        if let RouteTarget::Profile { id } = &rule.target {
            if let Some(next) = refreshed(id) {
                rule.target = RouteTarget::Profile { id: next };
            } else {
                rule.target = RouteTarget::Active;
            }
        }
    }
    if let Some(ActiveTarget::Profile { ref id }) = state.active_target {
        state.active_target = refreshed(id).map(|next| ActiveTarget::Profile { id: next });
    }
    for group in &mut state.proxy_groups {
        for member in &mut group.members {
            if let Some(ref pid) = member.profile_id {
                member.profile_id = refreshed(pid);
            }
        }
    }
}

/// Repoint proxy group references across routes, rules, and active target.
pub fn repoint_proxy_group_ids(state: &mut AppState, remapped: &dyn Fn(&str) -> Option<String>) {
    for route in &mut state.routes {
        let mut seen = HashSet::new();
        route.proxy_groups = route
            .proxy_groups
            .iter()
            .map(|id| remapped(id).unwrap_or_else(|| id.clone()))
            .filter(|id| seen.insert(id.clone()))
            .collect();
        if let RouteTarget::ProxyGroup { id } = &route.final_target
            && let Some(next) = remapped(id)
        {
            route.final_target = RouteTarget::ProxyGroup { id: next };
        }
    }
    for rule in state
        .rule_blocks
        .iter_mut()
        .flat_map(|b| b.rules.iter_mut())
    {
        if let RouteTarget::ProxyGroup { id } = &rule.target
            && let Some(next) = remapped(id)
        {
            rule.target = RouteTarget::ProxyGroup { id: next };
        }
    }
    if let Some(ActiveTarget::ProxyGroup { ref id }) = state.active_target
        && let Some(next) = remapped(id)
    {
        state.active_target = Some(ActiveTarget::ProxyGroup { id: next });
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
            rules[idx].target == RouteTarget::Active && !rules[idx + 1..].iter().any(|r| r.enabled)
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
        let target_val = obj.get("target").or_else(|| obj.get("outboundTag"));
        let Some(target_val) = target_val else {
            return Vec::new();
        };
        let target: RouteTarget = match target_val {
            serde_json::Value::String(s) if !s.trim().is_empty() => RouteTarget::from_legacy_tag(s),
            serde_json::Value::Object(_) => {
                match serde_json::from_value::<RouteTarget>(target_val.clone()) {
                    Ok(t) => t,
                    Err(_) => return Vec::new(),
                }
            }
            _ => return Vec::new(),
        };

        let mut rule_obj = obj.clone();
        rule_obj.remove("outboundTag");
        let id_is_valid = rule_obj
            .get("id")
            .and_then(|v| v.as_str())
            .map(|s| !s.trim().is_empty())
            .unwrap_or(false);

        if !id_is_valid {
            rule_obj.insert(
                "id".into(),
                serde_json::Value::String(uuid::Uuid::new_v4().to_string()),
            );
        }
        if !rule_obj.contains_key("remarks") {
            rule_obj.insert("remarks".into(), serde_json::Value::String(String::new()));
        }
        if !rule_obj.contains_key("enabled") {
            rule_obj.insert("enabled".into(), serde_json::Value::Bool(true));
        }
        let Ok(target_json) = serde_json::to_value(&target) else {
            return Vec::new();
        };
        rule_obj.insert("target".into(), target_json);

        let Ok(rule) = serde_json::from_value::<RoutingRule>(serde_json::Value::Object(rule_obj))
        else {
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
            target: RouteTarget::from_legacy_tag(outbound),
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
        s.routes[0].final_target = RouteTarget::Direct;
        let rules = resolve_route(&s, &s.profiles[0]);
        let last = rules.last().unwrap();
        assert_eq!(last.target, RouteTarget::Direct);
        assert_eq!(last.outbound_tag(), "direct");
        assert_eq!(last.network, Some(RuleNetwork::TcpUdp));
        assert!(last.domain.is_none() && last.ip.is_none() && last.port.is_none());

        s.routes[0].final_target = RouteTarget::Active;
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
        work.final_target = RouteTarget::Profile { id: "b".into() };
        s.routes.push(work);
        s.rule_blocks[1].rules[0].target = RouteTarget::Profile { id: "a".into() };
        s.rule_blocks[0].rules[0].target = RouteTarget::Profile { id: "b".into() };
        let refreshed = |id: &str| match id {
            "a" => Some("a2".to_string()),
            "b" => None,
            other => Some(other.to_string()),
        };
        repoint_profile_ids(&mut s, &refreshed);
        assert_eq!(s.routes[1].profiles, ["a2", "manual"]);
        assert_eq!(s.routes[1].final_target, RouteTarget::Active);
        assert_eq!(
            s.rule_blocks[1].rules[0].target,
            RouteTarget::Profile { id: "a2".into() }
        );
        assert_eq!(s.rule_blocks[0].rules[0].target, RouteTarget::Active);
        assert_eq!(s.rule_blocks[2].rules[0].target, RouteTarget::Direct);
    }

    #[test]
    fn route_sharing_export_parse_roundtrip_and_flatten() {
        let mut r = route("r1", &["ads", "work"]);
        r.name = "My Route".into();
        r.final_target = RouteTarget::Direct;

        let mut blocks = vec![block("ads", &["ad"]), block("work", &["corp"])];
        // One rule points to a profile id
        blocks[0].rules[0].target = RouteTarget::Profile {
            id: "profile-123".into(),
        };

        assert!(route_names_profiles(&r, &blocks));

        let payload = build_route_share(&r, &blocks);
        assert!(payload.names_profiles);

        let parsed = parse_route_package(&payload.export_json).expect("valid route package");
        assert_eq!(parsed.name, "My Route");
        assert_eq!(parsed.final_target, RouteTarget::Direct);
        assert_eq!(parsed.blocks.len(), 2);
        // The typed profile target survives the portable package.
        assert_eq!(
            parsed.blocks[0].rules[0].target,
            RouteTarget::Profile {
                id: "profile-123".into()
            }
        );
        assert_eq!(parsed.blocks[1].rules[0].target, RouteTarget::Direct);

        let flat_rules: Vec<RoutingRule> =
            serde_json::from_str(&payload.flat_json).expect("valid flat rules JSON");
        assert_eq!(flat_rules.len(), 3); // 2 rules + 1 catch-all route-final
        assert_eq!(
            flat_rules[0].target,
            RouteTarget::Profile {
                id: "profile-123".into()
            }
        );
        assert_eq!(flat_rules[1].target, RouteTarget::Direct);
        assert_eq!(flat_rules[2].id, FINAL_RULE_ID);
        assert_eq!(flat_rules[2].target, RouteTarget::Direct);

        // Invalid package checks
        assert!(parse_route_package("not json").is_none());
        let missing_key = format!(r#"{{"otherKey": {PACKAGE_VERSION}}}"#);
        assert!(parse_route_package(&missing_key).is_none());
        let invalid_version = format!(r#"{{"{PACKAGE_KEY}": 99}}"#);
        assert!(parse_route_package(&invalid_version).is_none());
    }

    #[test]
    fn legacy_route_package_decodes_every_rule_target_kind() {
        let targets = [
            ("proxy", RouteTarget::Active),
            ("direct", RouteTarget::Direct),
            ("block", RouteTarget::Block),
            (
                "profile-local",
                RouteTarget::Profile {
                    id: "profile-local".into(),
                },
            ),
            (
                "group:group-local",
                RouteTarget::ProxyGroup {
                    id: "group-local".into(),
                },
            ),
        ];
        let rules: Vec<_> = targets
            .iter()
            .enumerate()
            .map(|(index, (tag, _))| {
                serde_json::json!({
                    "id": format!("rule-{index}"),
                    "remarks": tag,
                    "enabled": true,
                    "outboundTag": tag,
                    "domain": ["example.org"],
                })
            })
            .collect();
        let text = serde_json::json!({
            "kasumiRoute": PACKAGE_VERSION,
            "name": "Legacy",
            "finalOutbound": "direct",
            "blocks": [{ "name": "Legacy block", "enabled": true, "rules": rules }],
        })
        .to_string();

        let parsed = parse_route_package(&text).expect("legacy package");
        assert_eq!(parsed.final_target, RouteTarget::Direct);
        assert_eq!(
            parsed.blocks[0]
                .rules
                .iter()
                .map(|rule| rule.target.clone())
                .collect::<Vec<_>>(),
            targets
                .iter()
                .map(|(_, target)| target.clone())
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn legacy_route_package_prefers_typed_targets_and_converts_final_outbounds() {
        let text = serde_json::json!({
            "kasumiRoute": PACKAGE_VERSION,
            "name": "Typed",
            "finalOutbound": "group:group-local",
            "blocks": [{
                "name": "Typed block",
                "enabled": true,
                "rules": [{
                    "id": "typed",
                    "remarks": "Typed wins",
                    "enabled": true,
                    "outboundTag": "direct",
                    "target": { "kind": "profile", "id": "profile-local" },
                }],
            }],
        })
        .to_string();
        let parsed = parse_route_package(&text).expect("typed package");
        assert_eq!(
            parsed.final_target,
            RouteTarget::ProxyGroup {
                id: "group-local".into()
            }
        );
        assert_eq!(parsed.final_outbound(), "group:group-local");
        assert_eq!(
            parsed.blocks[0].rules[0].target,
            RouteTarget::Profile {
                id: "profile-local".into()
            }
        );

        for target in [
            RouteTarget::Active,
            RouteTarget::Direct,
            RouteTarget::Block,
            RouteTarget::Profile {
                id: "profile-local".into(),
            },
            RouteTarget::ProxyGroup {
                id: "group-local".into(),
            },
        ] {
            let tag = target.legacy_tag();
            let legacy = serde_json::json!({
                "kasumiRoute": PACKAGE_VERSION,
                "name": "Legacy final",
                "finalOutbound": tag,
                "blocks": [],
            })
            .to_string();
            assert_eq!(parse_route_package(&legacy).unwrap().final_target, target);
            assert_eq!(portable_outbound(&tag), tag);
        }
    }

    #[test]
    fn route_share_and_parse_roundtrips_proxy_groups() {
        let r = Route {
            id: "route-pg".into(),
            name: "Route With Groups".into(),
            enabled: true,
            profiles: vec![],
            groups: vec![],
            proxy_groups: vec!["pg-streaming".into()],
            blocks: vec![RouteBlockRef {
                block_id: "b-pg".into(),
                enabled: true,
            }],
            final_target: RouteTarget::ProxyGroup {
                id: "pg-fallback".into(),
            },
            source_sub_id: None,
        };

        let blocks = vec![RuleBlock {
            id: "b-pg".into(),
            name: "Block With Group Rule".into(),
            rules: vec![RoutingRule {
                id: "rule-pg".into(),
                remarks: "To Streaming Group".into(),
                enabled: true,
                target: RouteTarget::ProxyGroup {
                    id: "pg-streaming".into(),
                },
                domain: Some(vec!["netflix.com".into()]),
                ip: None,
                port: None,
                network: None,
                protocol: None,
                process: None,
                package_name: None,
                source_ip: None,
            }],
            source_sub_id: None,
        }];

        assert!(!route_names_profiles(&r, &blocks));
        assert!(route_names_groups(&r, &blocks));

        let payload = build_route_share(&r, &blocks);
        assert!(!payload.names_profiles);
        assert!(payload.names_groups);

        let parsed = parse_route_package(&payload.export_json).expect("valid route package");
        assert_eq!(parsed.name, "Route With Groups");
        assert_eq!(
            parsed.final_target,
            RouteTarget::ProxyGroup {
                id: "pg-fallback".into()
            }
        );
        assert_eq!(parsed.final_outbound(), "group:pg-fallback");
        assert_eq!(
            parsed.blocks[0].rules[0].target,
            RouteTarget::ProxyGroup {
                id: "pg-streaming".into()
            }
        );

        let flat_rules: Vec<RoutingRule> =
            serde_json::from_str(&payload.flat_json).expect("valid flat rules JSON");
        assert_eq!(
            flat_rules[0].target,
            RouteTarget::ProxyGroup {
                id: "pg-streaming".into()
            }
        );
        assert_eq!(flat_rules[0].outbound_tag(), "group:pg-streaming");

        // Parse legacy format with outboundTag: "group:pg-streaming"
        let legacy_rules_json =
            r#"[{"remarks":"stream","outboundTag":"group:pg-streaming","domain":["netflix.com"]}]"#;
        let parsed_rules = parse_routing_rules_json(legacy_rules_json);
        assert_eq!(parsed_rules.len(), 1);
        assert_eq!(
            parsed_rules[0].target,
            RouteTarget::ProxyGroup {
                id: "pg-streaming".into()
            }
        );
    }

    #[test]
    fn same_block_detects_equivalent_rules_regardless_of_ids() {
        let b1 = block("b1", &["r1", "r2"]);
        let mut b2_rules = b1.rules.clone();
        b2_rules[0].id = "different-id-1".into();
        b2_rules[1].id = "different-id-2".into();

        assert!(same_block(&b1, "b1", &b2_rules));

        // Different remarks
        b2_rules[0].remarks = "Changed".into();
        assert!(!same_block(&b1, "b1", &b2_rules));

        // Different name
        assert!(!same_block(&b1, "b2", &b1.rules));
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
        r_catchall_direct.target = RouteTarget::Direct;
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
        assert_eq!(rules[0].outbound_tag(), "block");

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
        assert_eq!(rules[0].outbound_tag(), "direct");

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
    fn route_selection_for_group_targets_and_target_precedence() {
        let mut s = state();
        let mut group_route = route("grp-route", &["work"]);
        group_route.proxy_groups = vec!["pg-custom".into()];
        group_route.final_target = RouteTarget::Direct;
        s.routes.push(group_route);

        let target_listed = ActiveTarget::proxy_group("pg-custom");
        let target_unlisted = ActiveTarget::proxy_group("pg-other");

        // Listed group gets explicit group route
        let r1 = route_for_target(&s, &target_listed).unwrap();
        assert_eq!(r1.id, "grp-route");
        let rules1 = resolve_route_for_target(&s, &target_listed);
        assert_eq!(rules1.last().unwrap().target, RouteTarget::Direct);

        // Unlisted group falls back to default route
        let r2 = route_for_target(&s, &target_unlisted).unwrap();
        assert_eq!(r2.id, DEFAULT_ROUTE_ID);

        // Profile target uses profile -> folder -> default precedence
        let p_target = ActiveTarget::profile("a");
        assert_eq!(
            route_for_target(&s, &p_target).unwrap().id,
            DEFAULT_ROUTE_ID
        );
    }

    #[test]
    fn route_root_engines_avoids_false_mixed_engine_when_folder_member_is_pinned_elsewhere() {
        use crate::proxy_group::{
            ProxyGroup, ProxyGroupMembership, ProxyGroupMode, ProxyGroupOrigin,
        };

        let mut s = default_app_state();
        s.groups.push(Group {
            id: "g-work".into(),
            name: "Work".into(),
            sub_id: None,
        });

        let mut p_xray = profile("p-xray", "g-work");
        p_xray.meta_mut().core_type = Some(CoreEngine::Xray);
        let mut p_sb = parse_share_link("tuic://u:pw@t.ex:443?sni=t.ex", None).unwrap();
        p_sb.meta_mut().id = "p-sb".into();
        p_sb.meta_mut().group_id = "g-work".into();
        s.profiles = vec![p_xray, p_sb];

        let mut folder_route = route("r-work", &[]);
        folder_route.groups = vec!["g-work".into()];
        let mut pinned_route = route("r-pinned", &[]);
        pinned_route.profiles = vec!["p-sb".into()];
        s.routes.extend([folder_route, pinned_route]);

        // Folder route only owns p-xray because p-sb is pinned to r-pinned.
        assert_eq!(
            route_root_engines(&s, Some(&["r-work".into()])),
            vec![CoreEngine::Xray]
        );
        assert_eq!(
            route_root_engines(&s, Some(&["r-pinned".into()])),
            vec![CoreEngine::SingBox]
        );

        // Pinning p-sb to the default route also removes it from the folder route.
        s.routes[2].profiles.clear();
        s.routes[0].profiles = vec!["p-sb".into()];
        assert_eq!(
            route_root_engines(&s, Some(&["r-work".into()])),
            vec![CoreEngine::Xray]
        );
        assert_eq!(route_root_engines(&s, None), vec![CoreEngine::SingBox]);

        // Disabled routes fall back to default and contribute no engines of their own.
        s.routes[0].profiles.clear();
        s.routes[1].enabled = false;
        s.proxy_groups.push(ProxyGroup {
            id: "pg-sb".into(),
            name: "SB".into(),
            engine: CoreEngine::SingBox,
            origin: ProxyGroupOrigin::User,
            mode: ProxyGroupMode::Manual,
            membership: ProxyGroupMembership::Explicit,
            members: vec![],
            selected_member_key: None,
            singbox_options: None,
        });
        s.routes[1].proxy_groups = vec!["pg-sb".into()];
        assert!(route_root_engines(&s, Some(&["r-work".into()])).is_empty());
        assert_eq!(
            route_root_engines(&s, None),
            vec![CoreEngine::Xray, CoreEngine::SingBox]
        );

        // Re-enabling r-work moves both g-work profiles and pg-sb onto r-work,
        // leaving default empty and unioning deterministically across routes.
        s.routes[1].enabled = true;
        assert!(route_root_engines(&s, None).is_empty());
        assert_eq!(
            route_root_engines(&s, Some(&["r-work".into()])),
            vec![CoreEngine::Xray, CoreEngine::SingBox]
        );
        assert_eq!(
            route_root_engines(&s, Some(&["r-work".into(), DEFAULT_ROUTE_ID.into()])),
            vec![CoreEngine::Xray, CoreEngine::SingBox]
        );
        assert!(route_root_engines(&s, Some(&[])).is_empty());
    }
}
