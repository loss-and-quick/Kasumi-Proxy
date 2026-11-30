//! Emitted-config regressions for native proxy groups on both cores.
//!
//! A proxy group is lowered to what the core runs natively — a sing-box
//! `selector`/`urltest`, an Xray balancer — and the semantic config must be:
//! 1. Selection-independent: the saved Manual preference, a profile rename and a
//!    profile UUID churn all leave the config JSON as it was, so none of them is a
//!    restart; only structure (members, mode, engine, probing) is.
//! 2. Fail-closed: a missing, empty or cross-engine group is an error, never a
//!    reroute through `proxy`, `direct` or `block`.
//! 3. Prefix-free in its native tags, since Xray matches balancer selectors and
//!    observatory subjects by prefix.
//! 4. Linked at `proxy` for the root group: the force inbound, DNS via proxy and
//!    the final route keep naming `proxy`.

use serde_json::{Value, json};

use kasumi_core::core_config::{
    CoreBuildInput, CoreConfig, active_config_changed, build_core_config, build_target_config,
};
use kasumi_core::data_path_plan::{AppRouting, HostTraits};
use kasumi_core::enums::CoreEngine;
use kasumi_core::profile::{CustomOrigin, Profile};
use kasumi_core::proxy_group::{
    ActiveTarget, KS_GROUP_TAG_PREFIX, KS_HOP_TAG_PREFIX, KS_MEMBER_TAG_PREFIX, ProfileIdentity,
    ProxyGroup, ProxyGroupMember, ProxyGroupMembership, ProxyGroupMode, ProxyGroupOrigin,
    RouteTarget, SingboxGroupOptions, native_group_tag, native_hop_tag, native_member_tag,
};
use kasumi_core::share::parse_share_link;
use kasumi_core::state::{AdvancedSettings, DEFAULT_DELAY_TEST_URL, RoutingMode, RoutingRule};
use kasumi_core::xray_config::hijack_inbound_dns;

const HOST: HostTraits = HostTraits {
    proxy_modes: true,
    app_routing: AppRouting::PerProcess,
    pinned_singbox_stack: None,
};

const UUID: &str = "11111111-1111-1111-1111-111111111111";

fn link(uri: &str, id: &str) -> Profile {
    let mut p = parse_share_link(uri, None).unwrap();
    p.meta_mut().id = id.into();
    p
}

fn wireguard(id: &str) -> Profile {
    serde_json::from_value(json!({
        "protocol": "wireguard",
        "meta": { "id": id, "remarks": "wg", "groupId": "g-main" },
        "endpoint": { "address": "127.0.0.1", "port": 51820 },
        "secretKey": "sOs7Qk6VSmoowjvnQw37LUnV39bIG2rOjmmVItntGUw=",
        "peerPublicKey": "xK8Tw4nv6TBWHl3WlVqoMLVrNsejQdC7/7jiTlR2rg8=",
        "localAddress": "10.0.0.2/32",
    }))
    .unwrap()
}

fn custom(id: &str, origin: CustomOrigin, raw: &Value) -> Profile {
    serde_json::from_value(json!({
        "protocol": "custom",
        "meta": { "id": id, "remarks": id, "groupId": "g-main" },
        "raw": raw.to_string(),
        "origin": origin,
    }))
    .unwrap()
}

fn member(key: &str, profile_id: Option<&str>) -> ProxyGroupMember {
    ProxyGroupMember {
        key: key.into(),
        profile_id: profile_id.map(str::to_string),
        identity: ProfileIdentity::from_profile(&link("trojan://pw@1.2.3.4:443#t", "x")).unwrap(),
        source_tag: None,
    }
}

fn group(
    id: &str,
    engine: CoreEngine,
    mode: ProxyGroupMode,
    members: Vec<ProxyGroupMember>,
) -> ProxyGroup {
    ProxyGroup {
        id: id.into(),
        name: id.into(),
        engine,
        origin: ProxyGroupOrigin::User,
        mode,
        membership: ProxyGroupMembership::Explicit,
        members,
        selected_member_key: None,
        singbox_options: None,
    }
}

fn rule(id: &str, target: RouteTarget, domain: Option<&str>) -> RoutingRule {
    serde_json::from_value(json!({
        "id": id, "remarks": id, "enabled": true, "target": target,
        "domain": domain.map(|d| vec![d]),
    }))
    .unwrap()
}

fn rules_mode() -> AdvancedSettings {
    AdvancedSettings {
        routing_mode: RoutingMode::Rules,
        ..Default::default()
    }
}

/// A profile root with a routing rule naming `group`, for the rule-target cases.
fn rule_to_group(id: &str) -> Vec<RoutingRule> {
    vec![rule(
        id,
        RouteTarget::ProxyGroup { id: id.into() },
        Some("x.example"),
    )]
}

/// `profiles` with `id` pinned to `engine`, as the per-profile override does.
fn pinned(mut profiles: Vec<Profile>, id: &str, engine: CoreEngine) -> Vec<Profile> {
    for p in &mut profiles {
        if p.meta().id == id {
            p.meta_mut().core_type = Some(engine);
        }
    }
    profiles
}

/// The rule `resolve_route` appends for a route whose unmatched traffic goes
/// somewhere other than `proxy`: both transports, nothing else.
fn catch_all_to(group: &str) -> RoutingRule {
    let mut r = rule(
        "route-final",
        RouteTarget::ProxyGroup { id: group.into() },
        None,
    );
    r.network = Some(kasumi_core::state::RuleNetwork::TcpUdp);
    r
}

/// Two members on both cores: a plain trojan and a vless over WebSocket, and a
/// WireGuard profile that is a sing-box endpoint and an Xray outbound.
fn three_profiles() -> Vec<Profile> {
    vec![
        link("trojan://pw@a.example:443#A", "a"),
        link(
            "vless://u@b.example:443?type=ws&security=tls&sni=b.example#B",
            "b",
        ),
        wireguard("w"),
    ]
}

fn build(
    target: ActiveTarget,
    profiles: &[Profile],
    groups: &[ProxyGroup],
    rules: &[RoutingRule],
    settings: &AdvancedSettings,
) -> Result<CoreConfig, String> {
    build_target_config(CoreBuildInput {
        target,
        profiles,
        proxy_groups: groups,
        rules,
        settings,
        srs_dir: "",
        host: HOST,
    })
}

fn build_ok(
    target: ActiveTarget,
    profiles: &[Profile],
    groups: &[ProxyGroup],
    rules: &[RoutingRule],
    settings: &AdvancedSettings,
) -> CoreConfig {
    build(target, profiles, groups, rules, settings).expect("the build succeeds")
}

fn tag_of(cfg: &CoreConfig, group: &str, key: &str) -> String {
    cfg.groups
        .get(group)
        .unwrap()
        .members
        .iter()
        .find(|m| m.key == key)
        .unwrap()
        .tag
        .clone()
}

/// Every native tag of a config: outbounds, sing-box endpoints and Xray balancers.
fn all_tags(cfg: &Value) -> Vec<String> {
    let mut tags: Vec<String> = [
        &cfg["outbounds"],
        &cfg["endpoints"],
        &cfg["routing"]["balancers"],
    ]
    .into_iter()
    .flat_map(|array| {
        array
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|o| o["tag"].as_str().map(str::to_string))
            .collect::<Vec<_>>()
    })
    .collect();
    tags.sort();
    tags.dedup();
    tags
}

fn by_tag<'a>(cfg: &'a Value, key: &str, tag: &str) -> &'a Value {
    cfg[key]
        .as_array()
        .and_then(|a| a.iter().find(|o| o["tag"] == tag))
        .unwrap_or_else(|| panic!("no {key} tagged {tag}: {cfg}"))
}

fn rule_at(cfg: &Value, pred: impl Fn(&Value) -> bool) -> &Value {
    cfg["routing"]["rules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| pred(r))
        .unwrap_or_else(|| panic!("no such routing rule: {}", cfg["routing"]))
}

fn sb_rule_at(cfg: &Value, pred: impl Fn(&Value) -> bool) -> &Value {
    cfg["route"]["rules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| pred(r))
        .unwrap_or_else(|| panic!("no such route rule: {}", cfg["route"]))
}

#[test]
fn a_manual_root_group_is_the_proxy_selector_on_singbox() {
    let profiles = three_profiles();
    let root = group(
        "root",
        CoreEngine::SingBox,
        ProxyGroupMode::Manual,
        vec![member("a", Some("a")), member("w", Some("w"))],
    );
    let cfg = build_ok(
        ActiveTarget::proxy_group("root"),
        &profiles,
        std::slice::from_ref(&root),
        &[],
        &AdvancedSettings::default(),
    );
    assert_eq!(cfg.engine(), CoreEngine::SingBox);
    let (a, w) = (tag_of(&cfg, "root", "a"), tag_of(&cfg, "root", "w"));
    assert_eq!(a, native_member_tag("root", "a"));

    // The selector is `proxy` itself, in stored order, with no `default`.
    assert_eq!(
        cfg.config["outbounds"][0],
        json!({ "type": "selector", "tag": "proxy", "outbounds": [a, w] })
    );
    // Everything that names `proxy` still does.
    assert_eq!(cfg.config["route"]["final"], "proxy");
    assert_eq!(
        sb_rule_at(&cfg.config, |r| r["inbound"] == json!(["force-in"]))["outbound"],
        "proxy"
    );
    for server in cfg.config["dns"]["servers"].as_array().unwrap() {
        if server["tag"]
            .as_str()
            .is_some_and(|t| t.starts_with("remote"))
        {
            assert_eq!(server["detour"], "proxy");
        }
    }
    // The members, under their own tags; WireGuard as an endpoint.
    assert_eq!(by_tag(&cfg.config, "outbounds", &a)["type"], "trojan");
    assert_eq!(by_tag(&cfg.config, "endpoints", &w)["type"], "wireguard");
    assert!(by_tag(&cfg.config, "endpoints", &w).get("detour").is_none());

    // The runtime map names the root and its members as the core knows them.
    let root = &cfg.groups["root"];
    assert!(root.is_root);
    assert_eq!(root.tag, "proxy");
    assert_eq!(root.mode, ProxyGroupMode::Manual);
    assert_eq!(
        root.initial_member().map(|m| m.tag.as_str()),
        Some(a.as_str())
    );
    assert_eq!(cfg.groups.len(), 1);
}

#[test]
fn a_manual_root_group_is_a_balancer_behind_the_proxy_loopback_on_xray() {
    let profiles = three_profiles();
    let root = group(
        "root",
        CoreEngine::Xray,
        ProxyGroupMode::Manual,
        vec![member("a", Some("a")), member("b", Some("b"))],
    );
    let cfg = build_ok(
        ActiveTarget::proxy_group("root"),
        &profiles,
        std::slice::from_ref(&root),
        &[],
        &AdvancedSettings::default(),
    );
    assert_eq!(cfg.engine(), CoreEngine::Xray);
    let (a, b, tag) = (
        tag_of(&cfg, "root", "a"),
        tag_of(&cfg, "root", "b"),
        native_group_tag("root"),
    );

    // `proxy` loops into a virtual inbound whose rule targets the balancer.
    assert_eq!(
        cfg.config["outbounds"][0],
        json!({ "tag": "proxy", "protocol": "loopback", "settings": { "inboundTag": "proxy-select" } })
    );
    assert_eq!(
        cfg.config["routing"]["balancers"],
        json!([{ "tag": tag, "selector": [a, b], "strategy": { "type": "roundRobin" } }])
    );
    let rules = cfg.config["routing"]["rules"].as_array().unwrap();
    let select = rules
        .iter()
        .position(|r| r["inboundTag"] == json!(["proxy-select"]))
        .expect("the proxy-select rule");
    assert_eq!(
        rules[select],
        json!({ "type": "field", "inboundTag": ["proxy-select"], "network": "tcp,udp", "balancerTag": tag })
    );
    let final_rule = rules
        .iter()
        .position(|r| {
            r["inboundTag"] == json!(["socks-in", "http-in"]) && r["network"] == "tcp,udp"
        })
        .unwrap();
    assert!(
        select < final_rule,
        "the group's rule precedes the user rules"
    );
    assert_eq!(rules[final_rule]["outboundTag"], "proxy");
    assert_eq!(
        rule_at(&cfg.config, |r| r["inboundTag"] == json!(["force-in"]))["outboundTag"],
        "proxy"
    );
    // Manual is round-robin over every member with no fallback and no observatory.
    assert!(cfg.config.get("observatory").is_none());
    assert!(
        cfg.config["routing"]["balancers"][0]
            .get("fallbackTag")
            .is_none()
    );

    // The members, under their own tags, as ordinary outbounds.
    assert_eq!(by_tag(&cfg.config, "outbounds", &a)["protocol"], "trojan");
    assert_eq!(by_tag(&cfg.config, "outbounds", &b)["protocol"], "vless");

    let root = &cfg.groups["root"];
    assert!(root.is_root);
    assert_eq!(root.tag, tag);
}

#[test]
fn desktop_dns_hijack_keeps_resolving_through_the_root_group() {
    let profiles = three_profiles();
    let root = group(
        "root",
        CoreEngine::Xray,
        ProxyGroupMode::Manual,
        vec![member("a", Some("a"))],
    );
    let mut cfg = build_ok(
        ActiveTarget::proxy_group("root"),
        &profiles,
        std::slice::from_ref(&root),
        &[],
        &AdvancedSettings::default(),
    )
    .config;
    hijack_inbound_dns(&mut cfg);
    let rules = cfg["routing"]["rules"].as_array().unwrap();
    // The DNS module's own queries leave through `proxy` — the group.
    assert_eq!(
        rules[0],
        json!({ "type": "field", "inboundTag": ["dns-module"], "outboundTag": "proxy" })
    );
    assert_eq!(
        rule_at(&cfg, |r| r["port"] == 53
            && r["inboundTag"] == json!(["socks-in", "http-in"]))["outboundTag"],
        "dns-out"
    );
}

#[test]
fn an_auto_root_group_is_a_urltest_on_singbox() {
    let profiles = three_profiles();
    let mut auto = group(
        "root",
        CoreEngine::SingBox,
        ProxyGroupMode::AutoLatency,
        vec![member("a", Some("a")), member("w", Some("w"))],
    );
    let build = |auto: &ProxyGroup, settings: &AdvancedSettings| {
        build_ok(
            ActiveTarget::proxy_group("root"),
            &profiles,
            std::slice::from_ref(auto),
            &[],
            settings,
        )
    };
    let (a, w) = (
        native_member_tag("root", "a"),
        native_member_tag("root", "w"),
    );

    // Common probing: the delay-test URL (or its default) and the global interval.
    let cfg = build(&auto, &AdvancedSettings::default());
    assert_eq!(
        cfg.config["outbounds"][0],
        json!({
            "type": "urltest", "tag": "proxy", "outbounds": [a, w],
            "url": DEFAULT_DELAY_TEST_URL, "interval": "180s",
        })
    );
    let mut settings = AdvancedSettings {
        delay_test_url: Some("https://probe.example/2048".into()),
        group_probe_interval_secs: 600,
        ..Default::default()
    };
    let cfg = build(&auto, &settings);
    assert_eq!(
        cfg.config["outbounds"][0]["url"],
        "https://probe.example/2048"
    );
    assert_eq!(cfg.config["outbounds"][0]["interval"], "600s");

    // An imported group's native urltest options win where it brings them.
    auto.singbox_options = Some(SingboxGroupOptions {
        url: Some("http://cp.cloudflare.com/generate_204".into()),
        interval: Some("3m".into()),
        tolerance: Some(50),
        idle_timeout: Some("5m".into()),
        interrupt_exist_connections: Some(true),
    });
    settings.group_probe_interval_secs = 30;
    let cfg = build(&auto, &settings);
    assert_eq!(
        cfg.config["outbounds"][0],
        json!({
            "type": "urltest", "tag": "proxy", "outbounds": [a, w],
            "url": "http://cp.cloudflare.com/generate_204", "interval": "3m",
            "tolerance": 50, "idle_timeout": "5m", "interrupt_exist_connections": true,
        })
    );
}

#[test]
fn an_auto_root_group_is_a_leastping_balancer_with_one_observatory_on_xray() {
    let profiles = three_profiles();
    let auto = group(
        "root",
        CoreEngine::Xray,
        ProxyGroupMode::AutoLatency,
        vec![member("a", Some("a")), member("b", Some("b"))],
    );
    let side = group(
        "side",
        CoreEngine::Xray,
        ProxyGroupMode::AutoLatency,
        vec![member("w", Some("w"))],
    );
    let settings = AdvancedSettings {
        delay_test_url: Some("https://probe.example/2048".into()),
        group_probe_interval_secs: 90,
        ..rules_mode()
    };
    let groups = vec![auto, side];
    let cfg = build_ok(
        ActiveTarget::proxy_group("root"),
        &profiles,
        &groups,
        &rule_to_group("side"),
        &settings,
    );
    let (a, b, w) = (
        tag_of(&cfg, "root", "a"),
        tag_of(&cfg, "root", "b"),
        tag_of(&cfg, "side", "w"),
    );
    let (root_tag, side_tag) = (native_group_tag("root"), native_group_tag("side"));
    assert_eq!(
        cfg.config["routing"]["balancers"],
        json!([
            { "tag": root_tag, "selector": [a, b], "strategy": { "type": "leastPing" }, "fallbackTag": a },
            { "tag": side_tag, "selector": [w], "strategy": { "type": "leastPing" }, "fallbackTag": w },
        ])
    );
    // One observatory covers the union of every auto group's members, with the
    // common probe settings: xray's probe settings are global.
    assert_eq!(
        cfg.config["observatory"],
        json!({
            "subjectSelector": [a, b, w],
            "probeURL": "https://probe.example/2048",
            "probeInterval": "90s",
            "enableConcurrency": true,
        })
    );
}

#[test]
fn a_group_a_rule_names_is_an_extra_selector_or_a_balancer_rule_target() {
    let profiles = three_profiles();
    let side = group(
        "side",
        CoreEngine::SingBox,
        ProxyGroupMode::Manual,
        vec![member("b", Some("b"))],
    );
    let (tag, b) = (native_group_tag("side"), native_member_tag("side", "b"));
    // Profile root: `proxy` stays the profile's own outbound; the group is extra.
    let sb_profiles = pinned(profiles.clone(), "a", CoreEngine::SingBox);
    let cfg = build_ok(
        ActiveTarget::profile("a"),
        &sb_profiles,
        std::slice::from_ref(&side),
        &rule_to_group("side"),
        &rules_mode(),
    );
    assert_eq!(cfg.engine(), CoreEngine::SingBox);
    assert_eq!(cfg.config["outbounds"][0]["type"], "trojan");
    assert_eq!(cfg.config["outbounds"][0]["tag"], "proxy");
    assert_eq!(
        *by_tag(&cfg.config, "outbounds", &tag),
        json!({ "type": "selector", "tag": tag, "outbounds": [b] })
    );
    assert_eq!(
        sb_rule_at(&cfg.config, |r| r["domain_keyword"] == json!(["x.example"]))["outbound"],
        tag
    );
    assert!(!cfg.groups["side"].is_root);

    let side = ProxyGroup {
        engine: CoreEngine::Xray,
        ..side
    };
    let cfg = build_ok(
        ActiveTarget::profile("a"),
        &profiles,
        std::slice::from_ref(&side),
        &rule_to_group("side"),
        &rules_mode(),
    );
    assert_eq!(cfg.config["outbounds"][0]["protocol"], "trojan");
    assert!(
        cfg.config["outbounds"][0].get("streamSettings").is_none()
            || cfg.config["outbounds"][0]["protocol"] != "loopback"
    );
    // A group rule targets the balancer, not an outbound.
    let rule = rule_at(&cfg.config, |r| r["domain"] == json!(["x.example"]));
    assert_eq!(rule["balancerTag"], tag);
    assert!(rule.get("outboundTag").is_none());
    assert_eq!(
        cfg.config["routing"]["balancers"],
        json!([{ "tag": tag, "selector": [b], "strategy": { "type": "roundRobin" } }])
    );
    // No root group: nothing loops through `proxy`.
    assert!(
        cfg.config["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .all(|o| o["protocol"] != "loopback")
    );
}

#[test]
fn a_route_final_target_can_be_a_group() {
    let profiles = three_profiles();
    let side = group(
        "side",
        CoreEngine::SingBox,
        ProxyGroupMode::Manual,
        vec![member("b", Some("b"))],
    );
    let tag = native_group_tag("side");
    let rules = vec![catch_all_to("side")];
    let cfg = build_ok(
        ActiveTarget::profile("a"),
        &pinned(profiles.clone(), "a", CoreEngine::SingBox),
        std::slice::from_ref(&side),
        &rules,
        &rules_mode(),
    );
    assert_eq!(cfg.engine(), CoreEngine::SingBox);
    // A route's final target is its catch-all rule, wherever the builder puts it.
    assert!(
        sb_rule_at(&cfg.config, |r| r["outbound"] == tag)["network"] == json!(["tcp", "udp"]),
        "{}",
        cfg.config["route"]["rules"]
    );

    let side = ProxyGroup {
        engine: CoreEngine::Xray,
        ..side
    };
    let rules = vec![catch_all_to("side")];
    let cfg = build_ok(
        ActiveTarget::profile("a"),
        &profiles,
        std::slice::from_ref(&side),
        &rules,
        &rules_mode(),
    );
    assert_eq!(
        *rule_at(&cfg.config, |r| r["network"] == "tcp,udp"
            && r.get("inboundTag").is_none()),
        json!({ "type": "field", "network": "tcp,udp", "balancerTag": tag })
    );
}

#[test]
fn every_member_and_chain_hop_is_emitted_once_under_a_stable_tag() {
    let mut hop = link("trojan://pw@hop.example:443#H", "hop");
    hop.meta_mut().remarks = "the hop".into();
    let mut a = link("trojan://pw@a.example:443#A", "a");
    a.meta_mut().via = Some("hop".into());
    let mut b = link(
        "vless://u@b.example:443?type=ws&security=tls&sni=b.example#B",
        "b",
    );
    b.meta_mut().via = Some("hop".into());
    let w = wireguard("w");
    let profiles = vec![a, b, w, hop];
    let root = group(
        "root",
        CoreEngine::SingBox,
        ProxyGroupMode::Manual,
        vec![
            member("a", Some("a")),
            member("b", Some("b")),
            member("w", Some("w")),
        ],
    );
    let cfg = build_ok(
        ActiveTarget::proxy_group("root"),
        &profiles,
        std::slice::from_ref(&root),
        &[],
        &AdvancedSettings::default(),
    );
    let (ta, tb, tw) = (
        tag_of(&cfg, "root", "a"),
        tag_of(&cfg, "root", "b"),
        tag_of(&cfg, "root", "w"),
    );
    let hops: Vec<&Value> = cfg.config["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|o| {
            o["tag"]
                .as_str()
                .is_some_and(|t| t.starts_with(KS_HOP_TAG_PREFIX))
        })
        .collect();
    // Shared by two members: one outbound, reached through each one's detour.
    assert_eq!(hops.len(), 1);
    let hop_tag = hops[0]["tag"].as_str().unwrap();
    assert_eq!(by_tag(&cfg.config, "outbounds", &ta)["detour"], hop_tag);
    assert_eq!(by_tag(&cfg.config, "outbounds", &tb)["detour"], hop_tag);
    assert!(hops[0].get("detour").is_none());
    assert!(
        by_tag(&cfg.config, "endpoints", &tw)
            .get("detour")
            .is_none()
    );
    // The hop is identified by what it dials, not by its profile.
    let mut plain_hop = profiles[3].clone();
    plain_hop.meta_mut().via = None;
    let expected = native_hop_tag(&kasumi_core::singbox_config::build_singbox_outbound(
        &plain_hop,
        &AdvancedSettings::default(),
    ));
    assert_eq!(hop_tag, expected);

    let root = ProxyGroup {
        engine: CoreEngine::Xray,
        ..root
    };
    let cfg = build_ok(
        ActiveTarget::proxy_group("root"),
        &profiles,
        std::slice::from_ref(&root),
        &[],
        &AdvancedSettings::default(),
    );
    let (ta, tb, tw) = (
        tag_of(&cfg, "root", "a"),
        tag_of(&cfg, "root", "b"),
        tag_of(&cfg, "root", "w"),
    );
    let hops: Vec<&Value> = cfg.config["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|o| {
            o["tag"]
                .as_str()
                .is_some_and(|t| t.starts_with(KS_HOP_TAG_PREFIX))
        })
        .collect();
    assert_eq!(hops.len(), 1);
    let hop_tag = hops[0]["tag"].as_str().unwrap();
    assert_eq!(
        by_tag(&cfg.config, "outbounds", &ta)["streamSettings"]["sockopt"]["dialerProxy"],
        hop_tag
    );
    assert_eq!(
        by_tag(&cfg.config, "outbounds", &tb)["streamSettings"]["sockopt"]["dialerProxy"],
        hop_tag
    );
    assert_eq!(
        by_tag(&cfg.config, "outbounds", &tw)["protocol"],
        "wireguard"
    );
    assert!(
        by_tag(&cfg.config, "outbounds", &tw)["streamSettings"]["sockopt"]["dialerProxy"].is_null()
    );
    // WireGuard is a plain outbound on xray: no endpoints array at all.
    assert!(cfg.config.get("endpoints").is_none());
}

#[test]
fn native_tags_in_a_config_are_prefix_free() {
    let profiles = three_profiles();
    let root = group(
        "root:sub",
        CoreEngine::Xray,
        ProxyGroupMode::AutoLatency,
        vec![member("a", Some("a")), member("a:2", Some("b"))],
    );
    let side = group(
        "root",
        CoreEngine::Xray,
        ProxyGroupMode::Manual,
        vec![member("a", Some("w"))],
    );
    let groups = vec![root, side];
    let cfg = build_ok(
        ActiveTarget::proxy_group("root:sub"),
        &profiles,
        &groups,
        &rule_to_group("root"),
        &rules_mode(),
    );
    let tags = all_tags(&cfg.config);
    // Every group, member and hop tag is fixed-width and colon-terminated.
    for tag in tags.iter().filter(|t| t.starts_with("ks-")) {
        assert!(tag.ends_with(':'), "{tag}");
        for prefix in [KS_GROUP_TAG_PREFIX, KS_MEMBER_TAG_PREFIX, KS_HOP_TAG_PREFIX] {
            if let Some(rest) = tag.strip_prefix(prefix) {
                let expected = match prefix {
                    KS_GROUP_TAG_PREFIX | KS_HOP_TAG_PREFIX => 17,
                    _ => 34,
                };
                assert_eq!(rest.len(), expected, "{tag}");
            }
        }
    }
    // Xray matches balancer selectors and observatory subjects by prefix: no tag
    // may be the prefix of another, or a selector would name two outbounds.
    for (i, a) in tags.iter().enumerate() {
        for (j, b) in tags.iter().enumerate() {
            if i != j {
                assert!(!b.starts_with(a.as_str()), "{b} starts with {a}");
            }
        }
    }
    // Balancer selectors and observatory subjects name exactly one outbound each.
    let outbounds: Vec<&str> = cfg.config["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|o| o["tag"].as_str())
        .collect();
    for selector in cfg.config["routing"]["balancers"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|b| b["selector"].as_array().unwrap())
        .chain(
            cfg.config["observatory"]["subjectSelector"]
                .as_array()
                .unwrap(),
        )
    {
        let selector = selector.as_str().unwrap();
        assert!(
            outbounds.iter().filter(|t| t.starts_with(selector)).count() == 1,
            "{selector}"
        );
    }
}

fn selection_variants() -> (Vec<Profile>, Vec<ProxyGroup>) {
    let mut hop = link("trojan://pw@hop.example:443#H", "hop");
    hop.meta_mut().remarks = "the hop".into();
    let mut a = link("trojan://pw@a.example:443#A", "a");
    a.meta_mut().via = Some("hop".into());
    let profiles = vec![a, link("vless://u@b.example:443#A", "b"), hop];
    let root = group(
        "root",
        CoreEngine::SingBox,
        ProxyGroupMode::Manual,
        vec![member("a", Some("a")), member("b", Some("b"))],
    );
    (profiles, vec![root])
}

#[test]
fn selection_renames_and_profile_uuid_churn_leave_the_config_unchanged() {
    let (profiles, groups) = selection_variants();
    let settings = AdvancedSettings::default();
    let build = |profiles: &[Profile], groups: &[ProxyGroup]| {
        build_ok(
            ActiveTarget::proxy_group("root"),
            profiles,
            groups,
            &[],
            &settings,
        )
    };
    let base = build(&profiles, &groups);

    // 1. Which member is selected changes nothing in the config.
    for key in [Some("a"), Some("b"), None] {
        let mut g = groups.clone();
        g[0].selected_member_key = key.map(str::to_string);
        let next = build(&profiles, &g);
        assert_eq!(next.config, base.config, "selected {key:?}");
        assert!(!active_config_changed(&base, &next));
        // Only the control plane's view of the desired member moves.
        assert_eq!(
            next.groups["root"].selected_member_key,
            key.map(str::to_string)
        );
    }

    let mut unavailable = groups.clone();
    unavailable[0].selected_member_key = Some("not-a-member".into());
    let err = build_target_config(CoreBuildInput {
        target: ActiveTarget::proxy_group("root"),
        profiles: &profiles,
        proxy_groups: &unavailable,
        rules: &[],
        settings: &settings,
        srs_dir: "",
        host: HOST,
    })
    .unwrap_err()
    .to_string();
    assert!(err.contains("selected member \"not-a-member\" is not available"));

    // 2. Renaming a member or a chain hop changes nothing.
    let mut renamed = profiles.clone();
    renamed[0].meta_mut().remarks = "Renamed A".into();
    renamed[1].meta_mut().remarks = "Renamed B".into();
    renamed[2].meta_mut().remarks = "Renamed hop".into();
    let next = build(&renamed, &groups);
    assert_eq!(next.config, base.config);
    assert!(!active_config_changed(&base, &next));

    // 3. A subscription refresh that re-created every profile under a new UUID
    //    (same endpoints) changes nothing, not even through a chain hop.
    let remap = |from: &str| format!("{from}-new");
    let mut churned = profiles.clone();
    for p in &mut churned {
        p.meta_mut().id = remap(&p.meta().id);
    }
    churned[0].meta_mut().via = Some(remap("hop"));
    let mut g = groups.clone();
    for m in &mut g[0].members {
        m.profile_id = m.profile_id.as_deref().map(remap);
    }
    let next = build(&churned, &g);
    assert_eq!(next.config, base.config);
    assert!(!active_config_changed(&base, &next));
    // The runtime map follows the members to their new profiles.
    assert_eq!(next.groups["root"].members[0].profile_id, "a-new");
}

#[test]
fn structural_changes_change_the_config() {
    let (profiles, groups) = selection_variants();
    let settings = AdvancedSettings::default();
    let build = |groups: &[ProxyGroup], settings: &AdvancedSettings| {
        build_ok(
            ActiveTarget::proxy_group("root"),
            &profiles,
            groups,
            &[],
            settings,
        )
    };
    let base = build(&groups, &settings);

    // A member added.
    let mut g = groups.clone();
    g[0].members.push(member("c", Some("b")));
    assert!(active_config_changed(&base, &build(&g, &settings)));
    // A member removed.
    let mut g = groups.clone();
    g[0].members.pop();
    let removed = build(&g, &settings);
    assert!(active_config_changed(&base, &removed));
    // Members reordered.
    let mut g = groups.clone();
    g[0].members.reverse();
    assert!(active_config_changed(&base, &build(&g, &settings)));

    // Manual → auto-latency.
    let mut g = groups.clone();
    g[0].mode = ProxyGroupMode::AutoLatency;
    let auto = build(&g, &settings);
    assert!(active_config_changed(&base, &auto));
    // Probe settings only reach an auto-latency group.
    let mut probing = settings.clone();
    probing.delay_test_url = Some("https://probe.example/2048".into());
    probing.group_probe_interval_secs = 60;
    assert!(!active_config_changed(&base, &build(&groups, &probing)));
    assert!(active_config_changed(&auto, &build(&g, &probing)));
    // Native urltest options.
    g[0].singbox_options = Some(SingboxGroupOptions {
        tolerance: Some(50),
        ..Default::default()
    });
    assert!(active_config_changed(&auto, &build(&g, &settings)));
    // A chain change is structural too.
    let mut rehooked = profiles.clone();
    rehooked[0].meta_mut().via = None;
    let mut rehooked = build_ok(
        ActiveTarget::proxy_group("root"),
        &rehooked,
        &groups,
        &[],
        &settings,
    );
    rehooked.plan.mode = base.plan.mode;
    assert!(active_config_changed(&base, &rehooked));

    // Another engine is another config, whatever else matches.
    let mut g = groups.clone();
    g[0].engine = CoreEngine::Xray;
    let xray = build(&g, &settings);
    assert_ne!(xray.engine(), base.engine());
    assert!(active_config_changed(&base, &xray));
}

#[test]
fn a_missing_empty_or_cross_engine_group_is_an_error_never_a_fallback() {
    let profiles = three_profiles();
    let settings = rules_mode();

    // A root group that doesn't exist.
    let err = build(
        ActiveTarget::proxy_group("gone"),
        &profiles,
        &[],
        &[],
        &settings,
    )
    .unwrap_err();
    assert!(err.contains("proxy group \"gone\" not found"), "{err}");

    // A root group whose members are all unavailable or unbuildable.
    let empty = group(
        "root",
        CoreEngine::Xray,
        ProxyGroupMode::Manual,
        vec![member("a", None), member("b", Some("deleted"))],
    );
    let err = build(
        ActiveTarget::proxy_group("root"),
        &profiles,
        std::slice::from_ref(&empty),
        &[],
        &settings,
    )
    .unwrap_err();
    assert!(
        err.contains("proxy group \"root\" has no member this core can run"),
        "{err}"
    );
    let side = group(
        "side",
        CoreEngine::SingBox,
        ProxyGroupMode::Manual,
        vec![member("b", Some("b"))],
    );

    // A rule naming a group that doesn't exist.
    let err = build(
        ActiveTarget::profile("a"),
        &profiles,
        &[],
        &rule_to_group("gone"),
        &settings,
    )
    .unwrap_err();
    assert!(err.contains("proxy group \"gone\" not found"), "{err}");
    // The legacy profile-only entry fails closed the same way.
    let err = build_core_config(
        &profiles[0],
        &settings,
        &rule_to_group("gone"),
        &profiles,
        "",
        HOST,
    )
    .unwrap_err();
    assert!(err.contains("not found"), "{err}");

    // A rule naming a group of the other engine.
    let err = build(
        ActiveTarget::profile("a"),
        &profiles,
        std::slice::from_ref(&side),
        &rule_to_group("side"),
        &settings,
    )
    .unwrap_err();
    assert!(
        err.contains("proxy group \"side\" runs on sing-box") && err.contains("xray config"),
        "{err}"
    );

    // Outside Rules mode no rule reaches a group, so nothing is consulted.
    let cfg = build_ok(
        ActiveTarget::profile("a"),
        &profiles,
        &[],
        &rule_to_group("gone"),
        &AdvancedSettings::default(),
    );
    assert!(cfg.groups.is_empty());

    // An unrelated broken group — empty, another engine — blocks nothing.
    let broken = vec![
        group("empty", CoreEngine::Xray, ProxyGroupMode::Manual, vec![]),
        group(
            "other-engine",
            CoreEngine::SingBox,
            ProxyGroupMode::Manual,
            vec![member("b", Some("b"))],
        ),
    ];
    let cfg = build_ok(
        ActiveTarget::profile("a"),
        &profiles,
        &broken,
        &[],
        &settings,
    );
    assert!(cfg.groups.is_empty());
    let root = group(
        "root",
        CoreEngine::Xray,
        ProxyGroupMode::Manual,
        vec![member("a", Some("a"))],
    );
    let mut with_broken = broken.clone();
    with_broken.push(root);
    let cfg = build_ok(
        ActiveTarget::proxy_group("root"),
        &profiles,
        &with_broken,
        &[],
        &settings,
    );
    assert_eq!(cfg.groups.len(), 1);
    assert!(cfg.groups.contains_key("root"));
}

#[test]
fn auto_groups_reject_an_invalid_effective_xray_probe_url() {
    let profiles = three_profiles();
    let root = group(
        "root",
        CoreEngine::Xray,
        ProxyGroupMode::AutoLatency,
        vec![member("a", Some("a"))],
    );
    let err = build(
        ActiveTarget::proxy_group("root"),
        &profiles,
        &[root],
        &[],
        &AdvancedSettings {
            delay_test_url: Some("://".into()),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert!(
        err.contains("probe URL is not a valid http(s) URL"),
        "{err}"
    );
}

#[test]
fn singbox_auto_groups_make_idle_timeout_compatible_with_the_effective_interval() {
    let profiles = three_profiles();
    let mut root = group(
        "root",
        CoreEngine::SingBox,
        ProxyGroupMode::AutoLatency,
        vec![member("a", Some("a"))],
    );
    let cfg = build_ok(
        ActiveTarget::proxy_group("root"),
        &profiles,
        std::slice::from_ref(&root),
        &[],
        &AdvancedSettings {
            group_probe_interval_secs: 3600,
            ..Default::default()
        },
    );
    assert_eq!(cfg.config["outbounds"][0]["interval"], "3600s");
    assert_eq!(cfg.config["outbounds"][0]["idle_timeout"], "3600s");

    root.singbox_options = Some(SingboxGroupOptions {
        interval: Some("3m".into()),
        idle_timeout: Some("1m".into()),
        ..Default::default()
    });
    let cfg = build_ok(
        ActiveTarget::proxy_group("root"),
        &profiles,
        std::slice::from_ref(&root),
        &[],
        &AdvancedSettings::default(),
    );
    assert_eq!(cfg.config["outbounds"][0]["interval"], "3m");
    assert_eq!(cfg.config["outbounds"][0]["idle_timeout"], "3m");
}

#[test]
fn mixed_group_and_profile_route_graphs_stay_stable_across_profile_uuid_churn() {
    for engine in [CoreEngine::Xray, CoreEngine::SingBox] {
        let mut profiles = three_profiles();
        profiles[1].meta_mut().via = Some("hop".into());
        profiles.push(link("trojan://pw@hop.example:443#Hop", "hop"));
        let root = group(
            "root",
            engine,
            ProxyGroupMode::Manual,
            vec![member("a", Some("a"))],
        );
        let rules = vec![rule(
            "profile-target",
            RouteTarget::Profile { id: "b".into() },
            Some("target.example"),
        )];
        let settings = rules_mode();
        let base = build_ok(
            ActiveTarget::proxy_group("root"),
            &profiles,
            std::slice::from_ref(&root),
            &rules,
            &settings,
        );

        let mut churned = profiles.clone();
        for profile in &mut churned {
            profile.meta_mut().id = format!("new-{}", profile.meta().id);
        }
        churned[1].meta_mut().via = Some("new-hop".into());
        let mut churned_root = root.clone();
        churned_root.members[0].profile_id = Some("new-a".into());
        let mut churned_rules = rules;
        churned_rules[0].target = RouteTarget::Profile { id: "new-b".into() };
        let next = build_ok(
            ActiveTarget::proxy_group("root"),
            &churned,
            std::slice::from_ref(&churned_root),
            &churned_rules,
            &settings,
        );
        assert_eq!(next.config, base.config, "{engine:?}");
        assert!(!active_config_changed(&base, &next), "{engine:?}");
    }
}

#[test]
fn shared_group_hops_count_once_toward_materialization_limit() {
    let mut profiles = Vec::new();
    for i in 0..16 {
        let id = format!("hop-{i}");
        let mut hop = link(&format!("trojan://pw@{id}.example:443#{id}"), &id);
        hop.meta_mut().via = (i + 1 < 16).then(|| format!("hop-{}", i + 1));
        profiles.push(hop);
    }
    let mut members = Vec::new();
    for i in 0..256 {
        let id = format!("member-{i}");
        let mut profile = link(&format!("trojan://pw@{id}.example:443#{id}"), &id);
        profile.meta_mut().via = Some("hop-0".into());
        profiles.push(profile);
        members.push(member(&format!("key-{i}"), Some(&id)));
    }
    let root = group("root", CoreEngine::Xray, ProxyGroupMode::Manual, members);
    let cfg = build_ok(
        ActiveTarget::proxy_group("root"),
        &profiles,
        &[root],
        &[],
        &AdvancedSettings::default(),
    );
    let nodes = cfg.config["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|outbound| {
            outbound["tag"].as_str().is_some_and(|tag| {
                tag.starts_with(KS_MEMBER_TAG_PREFIX) || tag.starts_with(KS_HOP_TAG_PREFIX)
            })
        })
        .count();
    assert_eq!(nodes, 272);
}

#[test]
fn a_provider_config_running_its_own_observatory_cannot_host_an_auto_group() {
    let node = link(
        "vless://u@n.example:443?type=tcp&security=tls&sni=n.example#N",
        "n",
    );
    let a = link("trojan://pw@a.example:443#A", "a");
    let provider = custom(
        "provider",
        CustomOrigin::Provider,
        &json!({
            "outbounds": [
                { "tag": "node", "protocol": "vless",
                  "settings": { "vnext": [{ "address": "n.example", "port": 443,
                    "users": [{ "id": UUID, "encryption": "none" }] }] },
                  "streamSettings": { "network": "tcp", "security": "tls",
                    "tlsSettings": { "serverName": "n.example" } } },
                { "tag": "direct", "protocol": "freedom" },
            ],
            "routing": {
                "balancers": [{ "tag": "bal", "selector": ["node"],
                    "strategy": { "type": "leastPing" }, "fallbackTag": "node" }],
                "rules": [{ "type": "field", "network": "tcp,udp", "balancerTag": "bal" }],
            },
            "observatory": {
                "subjectSelector": ["node"], "probeURL": "https://www.gstatic.com/generate_204",
                "probeInterval": "60s", "enableConcurrency": true,
            },
        }),
    );
    let profiles = vec![provider, node, a];
    let manual = group(
        "manual",
        CoreEngine::Xray,
        ProxyGroupMode::Manual,
        vec![member("a", Some("a"))],
    );
    let mut auto = manual.clone();
    auto.id = "auto".into();
    auto.mode = ProxyGroupMode::AutoLatency;
    let groups = vec![manual, auto];

    // A manual group needs no observatory of its own.
    let cfg = build_ok(
        ActiveTarget::profile("provider"),
        &profiles,
        &groups,
        &rule_to_group("manual"),
        &rules_mode(),
    );
    // The config keeps the provider's own observatory, probing its node only.
    assert_eq!(cfg.config["observatory"]["probeInterval"], "60s");
    assert_eq!(
        cfg.config["observatory"]["subjectSelector"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_ne!(
        cfg.config["observatory"]["subjectSelector"][0],
        tag_of(&cfg, "manual", "a")
    );
    assert_eq!(cfg.groups.len(), 1);

    // An auto-latency group would need a second observatory.
    let err = build(
        ActiveTarget::profile("provider"),
        &profiles,
        &groups,
        &rule_to_group("auto"),
        &rules_mode(),
    )
    .unwrap_err();
    assert!(
        err.contains("auto-latency proxy group needs the config's observatory"),
        "{err}"
    );
}

#[test]
fn a_users_own_config_ignores_rule_groups_as_it_ignores_the_rules() {
    let profiles = vec![custom(
        "mine",
        CustomOrigin::User,
        &json!({ "outbounds": [{ "tag": "proxy", "protocol": "freedom" }] }),
    )];
    let cfg = build_ok(
        ActiveTarget::profile("mine"),
        &profiles,
        &[],
        &rule_to_group("gone"),
        &rules_mode(),
    );
    assert_eq!(cfg.config["outbounds"][0]["protocol"], "freedom");
    assert!(cfg.groups.is_empty());
    assert!(cfg.config.get("routing").is_none());
}
