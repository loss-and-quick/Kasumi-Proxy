//! Validation and compilation tests for provider connection graphs.

use kasumi_core::custom_sanitize::{SanitizeError, sanitize_provider_xray};
use kasumi_core::custom_target::Target;
use kasumi_core::profile::Profile;
use kasumi_core::provider_graph::{
    MAX_GRAPH_DEPTH, MAX_GRAPH_NODES, ProviderFragment, compile_custom_profile,
};
use kasumi_core::state::{AdvancedSettings, RoutingMode};
use kasumi_core::xray_config::{BuildKind, build_xray_config};
use serde_json::{Value, json};

fn server(tag: &str) -> Value {
    json!({
        "tag": tag, "protocol": "vless",
        "settings": { "vnext": [{ "address": "node.example", "port": 443,
            "users": [{ "id": "11111111-1111-1111-1111-111111111111", "encryption": "none" }] }] },
        "streamSettings": { "network": "tcp", "security": "tls" }
    })
}

fn freedom(tag: &str) -> Value {
    json!({ "tag": tag, "protocol": "freedom" })
}

fn blackhole(tag: &str) -> Value {
    json!({ "tag": tag, "protocol": "blackhole" })
}

fn loopback(tag: Option<&str>, inbound_tag: &str) -> Value {
    let mut outbound = json!({ "protocol": "loopback", "settings": { "inboundTag": inbound_tag } });
    if let Some(t) = tag {
        outbound["tag"] = t.into();
    }
    outbound
}

fn virtual_config(rules: Value) -> Value {
    json!({
        "outbounds": [loopback(Some("entry"), "virtual"), server("exit")],
        "routing": { "rules": rules }
    })
}

fn custom_provider(raw: Value) -> Profile {
    serde_json::from_value(json!({
        "protocol": "custom",
        "meta": { "id": "p1", "remarks": "p1", "groupId": "g1" },
        "raw": raw.to_string(),
        "origin": "provider",
    }))
    .unwrap()
}

#[test]
fn implicit_fallback_becomes_explicit() {
    let cfg = json!({
        "outbounds": [server("default-exit"), server("other-exit")],
        "routing": {
            "balancers": [{
                "tag": "lb",
                "selector": ["other-"],
                "strategy": { "type": "leastLoad" }
            }],
            "rules": [{
                "type": "field",
                "network": "tcp,udp",
                "balancerTag": "lb"
            }]
        },
        "burstObservatory": {
            "pingConfig": {
                "destination": "https://example.org/generate_204",
                "interval": "10s",
                "timeout": "2s",
                "sampling": 1
            },
            "subjectSelector": ["default-exit", "other-exit"]
        }
    });
    let sanitized = sanitize_provider_xray(&cfg).expect("sanitization succeeds");
    assert_eq!(sanitized.fragment.balancers.len(), 1);
    let balancer = &sanitized.fragment.balancers[0];
    assert_eq!(balancer.tag, "lb");
    assert_eq!(balancer.fallback_tag.as_deref(), Some("default-exit"));

    let rendered = sanitized.fragment.render(&cfg.to_string()).unwrap();
    let emitted_b = &rendered.balancers[0];
    assert_eq!(
        emitted_b["fallbackTag"].as_str().unwrap(),
        rendered
            .outbounds
            .iter()
            .find(|o| o["settings"]["vnext"][0]["address"] == "node.example")
            .unwrap()["tag"]
            .as_str()
            .unwrap()
    );
}

/// A provider templates its failover balancer with a `proxy-` selector for a
/// multi-server variant, then ships a single-server variant whose only proxy
/// outbound is tagged `proxy`. Xray accepts that config and sends every pick
/// to the fallbackTag, so the balancer collapses onto the fallback instead of
/// refusing the whole subscription update.
#[test]
fn balancer_selector_matching_nothing_collapses_onto_explicit_fallback() {
    let cfg = json!({
        "outbounds": [server("proxy"), freedom("direct"), blackhole("block")],
        "routing": {
            "balancers": [{
                "tag": "proxy-failover",
                "selector": ["proxy-"],
                "fallbackTag": "proxy"
            }],
            "rules": [
                { "type": "field", "domain": ["geosite:category-ads"], "outboundTag": "block" },
                { "type": "field", "network": "tcp,udp", "balancerTag": "proxy-failover" }
            ]
        },
        "burstObservatory": {
            "pingConfig": {
                "destination": "https://example.org/generate_204",
                "interval": "1m",
                "timeout": "3s",
                "sampling": 1
            },
            "subjectSelector": ["proxy"]
        }
    });
    let sanitized = sanitize_provider_xray(&cfg).expect("single-server failover variant");
    let balancer = &sanitized.fragment.balancers[0];
    assert_eq!(balancer.members, vec!["proxy"]);
    assert_eq!(balancer.fallback_tag.as_deref(), Some("proxy"));

    // The emitted selector must stay non-empty: Xray rejects an empty list.
    let rendered = sanitized.fragment.render(&cfg.to_string()).unwrap();
    let emitted = &rendered.balancers[0];
    let selector: Vec<&str> = emitted["selector"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m.as_str().unwrap())
        .collect();
    assert_eq!(selector.len(), 1);
    assert_eq!(
        Some(selector[0]),
        emitted["fallbackTag"].as_str(),
        "the only candidate is the fallback the pick always landed on"
    );
}

#[test]
fn balancer_selector_matching_nothing_collapses_onto_first_outbound_for_least_ping() {
    let cfg = json!({
        "outbounds": [server("proxy"), server("other")],
        "routing": {
            "balancers": [{
                "tag": "lb",
                "selector": ["missing-"],
                "strategy": { "type": "leastPing" }
            }],
            "rules": [{ "type": "field", "network": "tcp,udp", "balancerTag": "lb" }]
        },
        "observatory": {
            "subjectSelector": ["proxy"],
            "probeURL": "https://example.org/generate_204",
            "probeInterval": "10s"
        }
    });
    let sanitized =
        sanitize_provider_xray(&cfg).expect("observation fallback is the first outbound");
    let balancer = &sanitized.fragment.balancers[0];
    assert_eq!(balancer.members, vec!["proxy"]);
    assert_eq!(balancer.fallback_tag.as_deref(), Some("proxy"));
}

#[test]
fn balancer_selector_matching_nothing_without_a_pick_rejected() {
    // No fallback to land on: a stateless balancer whose selector matches
    // nothing can never pick, and an empty selector list is invalid in Xray
    // itself even when a fallback is named.
    let unmatched = json!({
        "outbounds": [server("proxy"), freedom("direct")],
        "routing": {
            "balancers": [{ "tag": "lb", "selector": ["missing-"] }],
            "rules": [{ "type": "field", "network": "tcp,udp", "balancerTag": "lb" }]
        }
    });
    assert_eq!(
        sanitize_provider_xray(&unmatched).unwrap_err(),
        SanitizeError::Unrepresentable {
            path: "routing.balancers[0].selector".into(),
            reason: "balancer selector matches no outbounds",
        }
    );

    let empty = json!({
        "outbounds": [server("proxy"), freedom("direct")],
        "routing": {
            "balancers": [{ "tag": "lb", "selector": [], "fallbackTag": "proxy" }],
            "rules": [{ "type": "field", "network": "tcp,udp", "balancerTag": "lb" }]
        }
    });
    assert_eq!(
        sanitize_provider_xray(&empty).unwrap_err(),
        SanitizeError::Unrepresentable {
            path: "routing.balancers[0].selector".into(),
            reason: "balancer selector matches no outbounds",
        }
    );

    // Collapsing onto a service fallback would make the balancer a direct
    // route in disguise, like any other service member.
    let service_fallback = json!({
        "outbounds": [server("proxy"), freedom("direct")],
        "routing": {
            "balancers": [{
                "tag": "lb",
                "selector": ["missing-"],
                "fallbackTag": "direct"
            }],
            "rules": [{ "type": "field", "network": "tcp,udp", "balancerTag": "lb" }]
        },
        "burstObservatory": {
            "pingConfig": {
                "destination": "https://example.org/generate_204",
                "interval": "1m",
                "timeout": "3s",
                "sampling": 1
            },
            "subjectSelector": ["proxy"]
        }
    });
    assert_eq!(
        sanitize_provider_xray(&service_fallback).unwrap_err(),
        SanitizeError::Unrepresentable {
            path: "routing.balancers[0].selector".into(),
            reason: "balancer selector matches service outbound",
        }
    );
}

#[test]
fn observatory_selector_matching_nothing_is_inert_not_fatal() {
    // Xray loads an observatory whose subjectSelector matches no outbound; it
    // probes nothing and observation balancers fall back.
    let classic = json!({
        "outbounds": [server("node-1"), freedom("direct")],
        "routing": {
            "balancers": [{
                "tag": "lb",
                "selector": ["node-"],
                "strategy": { "type": "leastPing" },
                "fallbackTag": "direct"
            }],
            "rules": [{ "type": "field", "network": "tcp,udp", "balancerTag": "lb" }]
        },
        "observatory": {
            "subjectSelector": ["missing-"],
            "probeURL": "https://example.org/generate_204",
            "probeInterval": "10s"
        }
    });
    let sanitized = sanitize_provider_xray(&classic).expect("classic observatory");
    assert_eq!(
        sanitized
            .fragment
            .observatory
            .as_ref()
            .unwrap()
            .subjects
            .len(),
        0
    );
    let rendered = sanitized.fragment.render(&classic.to_string()).unwrap();
    assert_eq!(rendered.observatory.unwrap()["subjectSelector"], json!([]));

    let burst = json!({
        "outbounds": [server("node-1"), freedom("direct")],
        "routing": {
            "balancers": [{
                "tag": "lb",
                "selector": ["node-"],
                "strategy": { "type": "leastPing" },
                "fallbackTag": "direct"
            }],
            "rules": [{ "type": "field", "network": "tcp,udp", "balancerTag": "lb" }]
        },
        "burstObservatory": {
            "pingConfig": {
                "destination": "https://example.org/generate_204",
                "interval": "1m",
                "timeout": "3s",
                "sampling": 1
            },
            "subjectSelector": ["missing-"]
        }
    });
    let sanitized = sanitize_provider_xray(&burst).expect("burst observatory");
    assert_eq!(
        sanitized
            .fragment
            .observatory
            .as_ref()
            .unwrap()
            .subjects
            .len(),
        0
    );
    let rendered = sanitized.fragment.render(&burst.to_string()).unwrap();
    assert_eq!(
        rendered.burst_observatory.unwrap()["subjectSelector"],
        json!([])
    );
}

#[test]
fn stateless_balancers_keep_ignoring_health_without_a_fallback() {
    // Xray only filters random/roundRobin members by health once the balancer
    // has a fallbackTag, so adding one would change which members they pick.
    let cfg = json!({
        "outbounds": [server("default-exit"), server("other-exit")],
        "routing": {
            "balancers": [{
                "tag": "lb",
                "selector": ["other-"],
                "strategy": { "type": "roundRobin" }
            }],
            "rules": [{ "type": "field", "network": "tcp,udp", "balancerTag": "lb" }]
        },
        "burstObservatory": {
            "pingConfig": {
                "destination": "https://example.org/generate_204",
                "interval": "10s",
                "timeout": "2s",
                "sampling": 1
            },
            "subjectSelector": ["default-exit", "other-exit"]
        }
    });
    let sanitized = sanitize_provider_xray(&cfg).expect("sanitization succeeds");
    let rendered = sanitized.fragment.render(&cfg.to_string()).unwrap();
    assert!(rendered.balancers[0].get("fallbackTag").is_none());
}

#[test]
fn loopback_entry_resolving_to_a_service_is_rejected() {
    let cfg = json!({
        "outbounds": [loopback(Some("entry"), "inside"), freedom("direct"), server("node")],
        "routing": { "rules": [
            { "type": "field", "inboundTag": ["inside"], "network": "tcp,udp", "outboundTag": "direct" }
        ] }
    });
    let err = sanitize_provider_xray(&cfg).unwrap_err();
    assert_eq!(
        err,
        SanitizeError::NoProxyEntry,
        "expected rejection of a loopback entry that ends in a service, got: {err:?}"
    );
}

#[test]
fn cycle_through_implicit_default_rejected() {
    let cfg = json!({
        "outbounds": [
            loopback(Some("lb-loopback"), "ctx-loop"),
            server("node-1")
        ],
        "routing": {
            "balancers": [{
                "tag": "lb-1",
                "selector": ["node-"],
                "strategy": { "type": "leastLoad" }
            }],
            "rules": [{
                "type": "field",
                "inboundTag": ["ctx-loop"],
                "network": "tcp,udp",
                "balancerTag": "lb-1"
            }]
        },
        "burstObservatory": {
            "pingConfig": {
                "destination": "https://example.org/generate_204",
                "interval": "10s",
                "timeout": "2s",
                "sampling": 1
            },
            "subjectSelector": ["node-"]
        }
    });
    let err = sanitize_provider_xray(&cfg).unwrap_err();
    assert!(
        matches!(err, SanitizeError::Unrepresentable { reason, .. } if reason == "routing graph contains a cycle"),
        "expected cycle rejection through implicit default, got: {err:?}"
    );
}

#[test]
fn service_entry_rejected() {
    let freedom_first = json!({
        "outbounds": [freedom("direct"), server("proxy-node")]
    });
    let err = sanitize_provider_xray(&freedom_first).unwrap_err();
    assert_eq!(
        err,
        SanitizeError::NoProxyEntry,
        "expected rejection of service entry outbound, got: {err:?}"
    );

    let all_service_balancer = json!({
        "outbounds": [server("decoy"), freedom("f1"), blackhole("b1")],
        "routing": {
            "balancers": [{
                "tag": "svc-lb",
                "selector": ["f", "b"],
                "strategy": { "type": "roundRobin" }
            }],
            "rules": [{
                "type": "field",
                "network": "tcp,udp",
                "balancerTag": "svc-lb"
            }]
        }
    });
    let err = sanitize_provider_xray(&all_service_balancer).unwrap_err();
    assert!(
        matches!(err, SanitizeError::Unrepresentable { .. }),
        "expected rejection of service balancer, got: {err:?}"
    );
}

#[test]
fn udp_only_rule_provides_udp_target_while_tcp_uses_default_different_proxy_rejected() {
    let cfg = json!({
        "outbounds": [server("node-a"), server("node-b")],
        "routing": {
            "rules": [{
                "type": "field",
                "network": "udp",
                "outboundTag": "node-b"
            }]
        }
    });
    let err = sanitize_provider_xray(&cfg).unwrap_err();
    assert!(
        matches!(err, SanitizeError::Unrepresentable { reason, .. } if reason == "ambiguous TCP and UDP targets"),
        "expected ambiguous targets error, got: {err:?}"
    );
}

#[test]
fn udp_service_target_falls_back_to_tcp_proxy_target_with_warning() {
    let cfg = json!({
        "outbounds": [server("node-a"), freedom("direct")],
        "routing": {
            "rules": [
                {
                    "type": "field",
                    "network": "udp",
                    "outboundTag": "direct"
                },
                {
                    "type": "field",
                    "network": "tcp",
                    "outboundTag": "node-a"
                }
            ]
        }
    });
    let sanitized = sanitize_provider_xray(&cfg).expect("sanitization succeeds");
    assert_eq!(
        sanitized.fragment.entry,
        kasumi_core::provider_graph::TargetRef::Outbound("node-a".into())
    );
    assert!(
        sanitized.dropped.iter().any(|d| d.contains("udpPolicy")),
        "expected dropped warning for ignored UDP service policy"
    );
}

#[test]
fn external_conditional_rules_absent_from_routing_and_reported() {
    let cfg = json!({
        "outbounds": [server("node-a")],
        "routing": {
            "rules": [
                { "type": "field", "domain": ["domain:blocked.example"], "outboundTag": "node-a" },
                { "type": "field", "ip": ["10.0.0.0/8"], "outboundTag": "node-a" },
                { "type": "field", "port": "80,443", "outboundTag": "node-a" }
            ]
        }
    });
    let sanitized = sanitize_provider_xray(&cfg).expect("sanitization succeeds");
    assert_eq!(sanitized.fragment.outbounds.len(), 1);
    assert!(sanitized.dropped.contains(&"routing.rules[0]".to_string()));
    assert!(sanitized.dropped.contains(&"routing.rules[1]".to_string()));
    assert!(sanitized.dropped.contains(&"routing.rules[2]".to_string()));
}

#[test]
fn global_mode_routing_contains_no_provider_external_rule() {
    let cfg = json!({
        "outbounds": [server("node-a"), server("node-b")],
        "routing": {
            "rules": [
                { "type": "field", "domain": ["domain:google.com"], "outboundTag": "node-b" },
                { "type": "field", "network": "tcp,udp", "outboundTag": "node-a" }
            ]
        }
    });
    let profile = custom_provider(cfg);
    let settings = AdvancedSettings {
        routing_mode: RoutingMode::Global,
        ..AdvancedSettings::default()
    };
    let xray_cfg = build_xray_config(&profile, &settings, &[], &[]).expect("build succeeds");
    let rules = xray_cfg["routing"]["rules"]
        .as_array()
        .expect("rules array");
    for rule in rules {
        assert!(
            rule.get("domain").is_none(),
            "global mode routing must not contain provider domain rules"
        );
    }
}

#[test]
fn context_with_conditional_scoped_rule_rejected() {
    let cfg = json!({
        "outbounds": [loopback(Some("lb-entry"), "v-context"), server("exit")],
        "routing": {
            "rules": [{
                "type": "field",
                "inboundTag": ["v-context"],
                "domain": ["example.com"],
                "outboundTag": "exit"
            }]
        }
    });
    let err = sanitize_provider_xray(&cfg).unwrap_err();
    assert!(
        matches!(err, SanitizeError::Unrepresentable { reason, .. } if reason == "context-scoped conditional rules are not supported"),
        "expected rejection of context conditional rule, got: {err:?}"
    );
}

#[test]
fn every_xray_condition_key_makes_an_unscoped_rule_a_dropped_warning() {
    let conditions = [
        ("domain", json!(["domain:example.com"])),
        ("domains", json!(["domain:example.com"])),
        ("ip", json!(["10.0.0.0/8"])),
        ("port", json!("80,443")),
        ("sourceIP", json!(["10.0.0.0/8"])),
        ("source", json!(["10.0.0.0/8"])),
        ("sourcePort", json!("443")),
        ("user", json!(["user@example.com"])),
        ("vlessRoute", json!("1000-2000")),
        ("protocol", json!(["http"])),
        ("attrs", json!({ "x": "y" })),
        ("localIP", json!(["127.0.0.1"])),
        ("localPort", json!("1080")),
        ("process", json!(["curl"])),
    ];
    for (key, value) in conditions {
        let mut conditional_rule = serde_json::Map::new();
        conditional_rule.insert("type".into(), "field".into());
        conditional_rule.insert("outboundTag".into(), "node-a".into());
        conditional_rule.insert(key.into(), value.clone());
        let unconditional_rule = json!({ "type": "field", "outboundTag": "node-a" });
        let cfg = json!({
            "outbounds": [server("node-a")],
            "routing": { "rules": [unconditional_rule, Value::Object(conditional_rule)] }
        });
        let sanitized = sanitize_provider_xray(&cfg)
            .unwrap_or_else(|e| panic!("{key} rule must classify, got: {e:?}"));
        assert!(
            sanitized.dropped.contains(&"routing.rules[1]".to_string()),
            "unscoped {key} rule must be dropped with a warning"
        );
    }
}

#[test]
fn unscoped_source_condition_rules_are_dropped_with_a_warning() {
    let cfg = json!({
        "outbounds": [server("node-a")],
        "routing": {
            "rules": [
                { "type": "field", "sourcePort": "443", "outboundTag": "node-a" },
                { "type": "field", "source": ["10.0.0.0/8"], "outboundTag": "node-a" },
                { "type": "field", "process": ["curl"], "outboundTag": "node-a" }
            ]
        }
    });
    let sanitized = sanitize_provider_xray(&cfg).expect("sanitization succeeds");
    assert!(sanitized.dropped.contains(&"routing.rules[0]".to_string()));
    assert!(sanitized.dropped.contains(&"routing.rules[1]".to_string()));
    assert!(sanitized.dropped.contains(&"routing.rules[2]".to_string()));
    let rendered = sanitized
        .fragment
        .render(&cfg.to_string())
        .expect("render succeeds");
    let rule_text = serde_json::to_string(&rendered.rules).expect("serialize rendered rules");
    assert!(!rule_text.contains("sourcePort"));
    assert!(!rule_text.contains("process"));
}

#[test]
fn context_scoped_source_condition_rules_are_rejected() {
    for (key, value) in [
        ("sourcePort", json!("443")),
        ("source", json!(["10.0.0.0/8"])),
        ("process", json!(["curl"])),
        ("localPort", json!("1080")),
    ] {
        let mut rule = serde_json::Map::new();
        rule.insert("type".into(), "field".into());
        rule.insert("inboundTag".into(), json!(["v-context"]));
        rule.insert("outboundTag".into(), "exit".into());
        rule.insert(key.into(), value);
        let cfg = json!({
            "outbounds": [loopback(Some("lb-entry"), "v-context"), server("exit")],
            "routing": { "rules": [Value::Object(rule)] }
        });
        let err = sanitize_provider_xray(&cfg)
            .err()
            .unwrap_or_else(|| panic!("expected rejection of context-scoped {key} rule"));
        assert!(
            matches!(err, SanitizeError::Unrepresentable { reason, .. } if reason == "context-scoped conditional rules are not supported"),
            "expected rejection of context-scoped {key} rule, got: {err:?}"
        );
    }
}

#[test]
fn rule_tag_is_kept_as_rule_metadata() {
    let cfg = json!({
        "outbounds": [loopback(Some("lb-entry"), "v-context"), server("exit")],
        "routing": {
            "rules": [{
                "type": "field",
                "ruleTag": "ctx-route",
                "inboundTag": ["v-context"],
                "network": "tcp,udp",
                "outboundTag": "exit"
            }]
        }
    });
    let sanitized = sanitize_provider_xray(&cfg).expect("ruleTag is metadata, not a condition");
    assert!(sanitized.dropped.is_empty());
}

#[test]
fn unsupported_xray_rule_fields_and_non_canonical_aliases_are_rejected() {
    let webhook_cfg = json!({
        "outbounds": [server("node-a")],
        "routing": {
            "rules": [
                {
                    "type": "field",
                    "webhook": { "url": "https://example.org/hook" },
                    "outboundTag": "node-a"
                }
            ]
        }
    });
    let err = sanitize_provider_xray(&webhook_cfg).unwrap_err();
    assert_eq!(
        err,
        SanitizeError::Forbidden {
            path: "routing.rules[0].webhook".into(),
            reason: "unsupported rule field",
        }
    );

    for (bad_key, bad_val, expected_canon) in [
        ("Domain", json!(["example.com"]), "domain"),
        ("OutboundTag", json!("node-a"), "outboundTag"),
        ("RuleTag", json!("ctx"), "ruleTag"),
        ("\u{017f}ourceIP", json!(["10.0.0.0/8"]), "sourceIP"),
        ("networ\u{212a}", json!("tcp"), "network"),
        (
            "Webhook",
            json!({ "url": "https://example.org/hook" }),
            "webhook",
        ),
    ] {
        let mut rule = serde_json::Map::new();
        rule.insert("type".into(), "field".into());
        rule.insert(bad_key.into(), bad_val);
        if bad_key != "OutboundTag" {
            rule.insert("outboundTag".into(), "node-a".into());
        }
        let cfg = json!({
            "outbounds": [server("node-a")],
            "routing": { "rules": [Value::Object(rule)] }
        });
        let err = sanitize_provider_xray(&cfg).unwrap_err();
        assert_eq!(
            err,
            SanitizeError::Forbidden {
                path: format!("routing.rules[0].{expected_canon}"),
                reason: "non-canonical schema field alias",
            },
            "non-canonical rule key {bad_key} must be rejected"
        );
    }

    // Direct ProviderFragment::build still rejects unstripped unknown rule keys.
    let direct_err = ProviderFragment::build(
        vec![server("node-a")],
        Some(&json!({
            "rules": [{ "type": "field", "sourceTag": ["x"], "outboundTag": "node-a" }]
        })),
        None,
        None,
        &[],
    )
    .unwrap_err();
    // The unknown key is the provider's own text, so the diagnostic names
    // the rule's position instead of the key.
    assert_eq!(
        direct_err,
        SanitizeError::Forbidden {
            path: "routing.rules[0]".into(),
            reason: "unsupported rule field",
        }
    );
}

/// A trust-boundary violation anywhere in the config refuses it, even when an
/// earlier, merely unrepresentable problem would have stopped validation first.
#[test]
fn forbidden_wins_over_an_earlier_unrepresentable_error() {
    let cfg = json!({
        "outbounds": [
            { "tag": "odd", "protocol": "not-a-protocol" },
            {
                "tag": "node-a", "protocol": "vless",
                "settings": { "vnext": [{ "address": "a.example", "port": 443,
                    "users": [{ "id": "11111111-1111-1111-1111-111111111111", "encryption": "none" }] }] },
                "streamSettings": {
                    "security": "tls",
                    "tlsSettings": { "certificateFile": "/etc/ssl/cert.pem" }
                }
            }
        ]
    });
    assert_eq!(
        sanitize_provider_xray(&cfg).unwrap_err(),
        SanitizeError::Forbidden {
            path: "outbounds[1].streamSettings.certificateFile".into(),
            reason: "local certificate files are unsupported",
        }
    );

    // Same precedence across documents: a rule alias after a bad outbound.
    let cfg = json!({
        "outbounds": [{ "tag": "odd", "protocol": "not-a-protocol" }],
        "routing": { "rules": [{ "type": "field", "Webhook": {}, "outboundTag": "odd" }] }
    });
    assert_eq!(
        sanitize_provider_xray(&cfg).unwrap_err(),
        SanitizeError::Forbidden {
            path: "routing.rules[0].webhook".into(),
            reason: "non-canonical schema field alias",
        }
    );
}

/// Diagnostics name structural positions and Xray's own fields, never the
/// provider's key names or tags: a credential can hide in either.
#[test]
fn diagnostics_never_echo_provider_chosen_names() {
    let secret_key = "subscriptionToken_7e1f9c";
    let cfg = json!({
        "outbounds": [
            { "tag": "node-a", "protocol": "vless",
              "settings": { "vnext": [{ "address": "a.example", "port": 443 }] } }
        ],
        "routing": {
            "balancers": [{
                "tag": "lb", "selector": ["node-"],
                "strategy": { "type": "leastLoad", "settings": { "costs": [
                    { "match": "node", "value": 1, secret_key: 1 }
                ] } }
            }],
            "rules": [{ "network": "tcp,udp", "balancerTag": "lb" }]
        },
        "observatory": {
            "subjectSelector": ["node-"],
            "probeURL": "https://example.org/generate_204",
            "probeInterval": "10s"
        }
    });
    let err = sanitize_provider_xray(&cfg).unwrap_err().to_string();
    assert!(!err.contains(secret_key), "cost field name leaked: {err}");
    assert!(
        err.contains("routing.balancers[0].strategy.settings.costs[0]"),
        "{err}"
    );

    // Unknown rule keys are stripped before the fragment, so the rule path is
    // reached through a direct build.
    let err = ProviderFragment::build(
        vec![server("node-a")],
        Some(
            &json!({ "rules": [{ "type": "field", secret_key: ["x"], "outboundTag": "node-a" }] }),
        ),
        None,
        None,
        &[],
    )
    .unwrap_err()
    .to_string();
    assert!(!err.contains(secret_key), "rule key name leaked: {err}");
    assert!(err.starts_with("routing.rules[0]:"), "{err}");

    // A virtual context reaches an ambiguous target: reported by position.
    let cfg = json!({
        "outbounds": [
            { "tag": "entry", "protocol": "loopback", "settings": { "inboundTag": "v+a" } },
            { "tag": "p-tcp", "protocol": "vless",
              "settings": { "vnext": [{ "address": "a.example", "port": 443 }] } },
            { "tag": "p-udp", "protocol": "vless",
              "settings": { "vnext": [{ "address": "b.example", "port": 443 }] } }
        ],
        "routing": { "rules": [
            { "inboundTag": ["v+a"], "network": "tcp", "outboundTag": "p-tcp" },
            { "inboundTag": ["v+a"], "network": "udp", "outboundTag": "p-udp" }
        ] }
    });
    let err = sanitize_provider_xray(&cfg).unwrap_err().to_string();
    assert_eq!(err, "routing.context[0]: ambiguous TCP and UDP targets");
}

#[test]
fn inert_rule_metadata_keys_are_stripped_with_warning_and_idempotent() {
    let cfg = json!({
        "outbounds": [
            loopback(Some("lb-entry"), "v-context"),
            server("exit"),
            server("fallback")
        ],
        "routing": {
            "rules": [
                {
                    "type": "field",
                    "tag": "ctx-label",
                    "remarks": "context route",
                    "inboundTag": ["v-context"],
                    "network": "tcp,udp",
                    "outboundTag": "exit"
                },
                {
                    "type": "field",
                    "tag": "ads-block",
                    "comment": "external rule",
                    "domain": ["geosite:category-ads"],
                    "outboundTag": "fallback"
                },
                {
                    "tag": "default-entry",
                    "id": 42,
                    "enabled": true,
                    "network": "tcp,udp",
                    "outboundTag": "lb-entry"
                }
            ]
        }
    });

    let sanitized = sanitize_provider_xray(&cfg).expect("inert rule keys must be stripped");
    assert!(sanitized.dropped.contains(&"routing.rules[0]".to_string()));
    assert!(sanitized.dropped.contains(&"routing.rules[1]".to_string()));
    assert!(sanitized.dropped.contains(&"routing.rules[2]".to_string()));
    assert_eq!(
        sanitized.fragment.entry,
        kasumi_core::provider_graph::TargetRef::Outbound("lb-entry".into())
    );
    assert_eq!(sanitized.fragment.contexts.len(), 1);

    let persisted = sanitized.into_provider_json();
    let rules = persisted["routing"]["rules"].as_array().unwrap();
    assert!(rules[0].get("tag").is_none());
    assert!(rules[0].get("remarks").is_none());
    assert!(rules[1].get("tag").is_none());
    assert!(rules[1].get("comment").is_none());
    assert!(rules[2].get("tag").is_none());
    assert!(rules[2].get("id").is_none());
    assert!(rules[2].get("enabled").is_none());

    let resanitized = sanitize_provider_xray(&persisted).expect("re-sanitize succeeds");
    assert_eq!(resanitized.dropped, vec!["routing.rules[1]".to_string()]);
    assert_eq!(resanitized.clone().into_provider_json(), persisted);

    let rendered = resanitized
        .fragment
        .render(&persisted.to_string())
        .expect("render succeeds");
    assert_eq!(rendered.outbounds[0]["tag"], "proxy");
    assert!(matches!(
        rendered.target,
        Target::Outbound(ref t) if t.starts_with("ks-provider:") && t.ends_with(":o:00000000:")
    ));
    assert_eq!(rendered.rules.len(), 2);
}

#[test]
fn inert_observatory_and_burst_observatory_keys_are_stripped_and_aliases_rejected() {
    let cfg = json!({
        "outbounds": [server("node-a"), server("node-b")],
        "observatory": {
            "tag": "obs-label",
            "comment": "ignored by xray",
            "subjectSelector": ["node-"],
            "probeURL": "https://example.org/generate_204",
            "probeInterval": "10s"
        }
    });
    let sanitized = sanitize_provider_xray(&cfg).expect("inert observatory keys stripped");
    assert!(sanitized.dropped.contains(&"observatory".to_string()));
    let persisted = sanitized.into_provider_json();
    assert!(persisted["observatory"].get("tag").is_none());
    assert!(persisted["observatory"].get("comment").is_none());
    let again = sanitize_provider_xray(&persisted).expect("re-sanitize succeeds");
    assert!(again.dropped.is_empty());

    let burst_cfg = json!({
        "outbounds": [server("node-a")],
        "burstObservatory": {
            "comment": "outer label",
            "subjectSelector": ["node-"],
            "pingConfig": {
                "comment": "inner label",
                "destination": "https://example.org/generate_204",
                "interval": "10s",
                "timeout": "2s",
                "sampling": 1
            }
        }
    });
    let burst_sanitized =
        sanitize_provider_xray(&burst_cfg).expect("inert burstObservatory keys stripped");
    assert!(
        burst_sanitized
            .dropped
            .contains(&"burstObservatory".to_string())
    );
    assert!(
        burst_sanitized
            .dropped
            .contains(&"burstObservatory.pingConfig".to_string())
    );
    let burst_persisted = burst_sanitized.into_provider_json();
    assert!(burst_persisted["burstObservatory"].get("comment").is_none());
    assert!(
        burst_persisted["burstObservatory"]["pingConfig"]
            .get("comment")
            .is_none()
    );
    let burst_again = sanitize_provider_xray(&burst_persisted).expect("re-sanitize succeeds");
    assert!(burst_again.dropped.is_empty());

    // Non-canonical casing of real observatory / pingConfig keys is still rejected.
    let bad_obs = json!({
        "outbounds": [server("node-a")],
        "observatory": {
            "SubjectSelector": ["node-"],
            "probeURL": "https://example.org/generate_204"
        }
    });
    assert_eq!(
        sanitize_provider_xray(&bad_obs).unwrap_err(),
        SanitizeError::Forbidden {
            path: "observatory.subjectSelector".into(),
            reason: "non-canonical schema field alias",
        }
    );

    let bad_ping = json!({
        "outbounds": [server("node-a")],
        "burstObservatory": {
            "subjectSelector": ["node-"],
            "pingConfig": {
                "Destination": "https://example.org/generate_204",
                "interval": "10s",
                "timeout": "2s",
                "sampling": 1
            }
        }
    });
    assert_eq!(
        sanitize_provider_xray(&bad_ping).unwrap_err(),
        SanitizeError::Forbidden {
            path: "burstObservatory.pingConfig.destination".into(),
            reason: "non-canonical schema field alias",
        }
    );

    // Conflicting probeURL and probeUrl spellings cannot bypass probe URL validation.
    let conflicting_obs = json!({
        "outbounds": [server("node-a")],
        "observatory": {
            "subjectSelector": ["node-"],
            "probeURL": "https://example.org/generate_204",
            "probeUrl": "http://127.0.0.1/"
        }
    });
    assert_eq!(
        sanitize_provider_xray(&conflicting_obs).unwrap_err(),
        SanitizeError::Unrepresentable {
            path: "observatory.probeUrl".into(),
            reason: "conflicting probeURL and probeUrl fields",
        }
    );

    // Unicode simple-case-folding aliases (Go encoding/json) are rejected across
    // observatory, balancers, outbounds, and streamSettings, while unrelated
    // non-canonical inert metadata still strips cleanly.
    let unicode_obs = json!({
        "outbounds": [server("node-a")],
        "observatory": {
            "\u{017f}ubjectSelector": ["node-"],
            "probeURL": "https://example.org/generate_204"
        }
    });
    assert_eq!(
        sanitize_provider_xray(&unicode_obs).unwrap_err(),
        SanitizeError::Forbidden {
            path: "observatory.subjectSelector".into(),
            reason: "non-canonical schema field alias",
        }
    );

    let unicode_balancer = json!({
        "outbounds": [server("node-a")],
        "routing": {
            "balancers": [{
                "tag": "bal",
                "\u{017f}elector": ["node-"]
            }],
            "rules": [{ "type": "field", "network": "tcp,udp", "balancerTag": "bal" }]
        }
    });
    assert_eq!(
        sanitize_provider_xray(&unicode_balancer).unwrap_err(),
        SanitizeError::Forbidden {
            path: "routing.balancers[0].selector".into(),
            reason: "non-canonical schema field alias",
        }
    );

    let unicode_stream = json!({
        "outbounds": [{
            "tag": "node-a",
            "protocol": "vless",
            "settings": { "vnext": [{ "address": "example.com", "port": 443, "users": [{ "id": "11111111-1111-1111-1111-111111111111", "encryption": "none" }] }] },
            "streamSettings": {
                "\u{017f}ockopt": { "mark": 255 }
            }
        }]
    });
    assert_eq!(
        sanitize_provider_xray(&unicode_stream).unwrap_err(),
        SanitizeError::Forbidden {
            path: "outbounds[0].streamSettings.sockopt".into(),
            reason: "non-canonical schema field alias",
        }
    );

    let inert_unicode_meta = json!({
        "outbounds": [server("node-a")],
        "routing": {
            "rules": [{
                "type": "field",
                "\u{017f}omeInertNote": "ignored",
                "domain": ["example.com"],
                "outboundTag": "node-a"
            }]
        }
    });
    let inert_ok = sanitize_provider_xray(&inert_unicode_meta).expect("inert non-alias key strips");
    assert!(inert_ok.dropped.contains(&"routing.rules[0]".to_string()));
}

#[test]
fn plain_entry_gets_tag_proxy_without_loopback() {
    let cfg = json!({
        "outbounds": [server("single-node")]
    });
    let sanitized = sanitize_provider_xray(&cfg).expect("sanitization succeeds");
    assert!(sanitized.fragment.plain_entry);

    let profile = custom_provider(cfg);
    let Profile::Custom(c) = profile else {
        unreachable!()
    };
    let active = compile_custom_profile(&c, &[], BuildKind::Runtime).unwrap();
    assert_eq!(active.target, Target::Outbound("proxy".into()));
    assert_eq!(active.outbounds.len(), 1);
    assert_eq!(active.outbounds[0]["tag"], "proxy");
    assert_eq!(active.outbounds[0]["protocol"], "vless");
    assert!(
        !active
            .rules
            .iter()
            .any(|r| r["inboundTag"] == json!(["proxy-select"]))
    );
}

#[test]
fn socket_option_casing_cannot_preserve_platform_routing_controls() {
    for key in ["sockopt", "SOCKOPT", "Sockopt", "SockOpt"] {
        let mut outbound = server("exit");
        outbound["streamSettings"][key] = json!({ "mark": 255, "interface": "test-interface" });
        if let Ok(sanitized) = sanitize_provider_xray(&json!({ "outbounds": [outbound] })) {
            let encoded = sanitized.into_provider_json().to_string();
            assert!(!encoded.contains("test-interface"));
            assert!(!encoded.contains("255"));
        }
    }
}

#[test]
fn chain_field_aliases_cannot_silently_remove_required_hops() {
    for key in ["DialerProxy", "DIALERPROXY", "dialerproxy"] {
        let mut outbound = server("exit");
        outbound["streamSettings"]["sockopt"][key] = "entry".into();
        assert!(matches!(
            sanitize_provider_xray(&json!({ "outbounds": [outbound, server("entry")] })),
            Err(SanitizeError::Forbidden { .. })
        ));
    }
    for key in ["SockOpt", "SOCKOPT", "sockopt"] {
        let mut outbound = server("exit");
        outbound["streamSettings"][key]["dialerProxy"] = "entry".into();
        if key == "sockopt" {
            let sanitized = sanitize_provider_xray(&json!({
                "outbounds": [outbound, server("entry")]
            }))
            .expect("canonical sockopt.dialerProxy dials through the graph");
            assert!(
                sanitized
                    .fragment
                    .outbounds
                    .iter()
                    .any(|o| o.tag == "exit" && o.dialer_proxy.as_deref() == Some("entry"))
            );
        } else {
            assert!(matches!(
                sanitize_provider_xray(&json!({ "outbounds": [outbound, server("entry")] })),
                Err(SanitizeError::Forbidden { .. })
            ));
        }
    }
    for wrapper in ["ProxySettings", "PROXYSETTINGS"] {
        let mut outbound = server("exit");
        outbound[wrapper]["tag"] = "entry".into();
        assert!(matches!(
            sanitize_provider_xray(&json!({ "outbounds": [outbound, server("entry")] })),
            Err(SanitizeError::Forbidden { .. })
        ));
    }
    for key in ["Tag", "TAG"] {
        let mut outbound = server("exit");
        outbound["proxySettings"][key] = "entry".into();
        assert!(matches!(
            sanitize_provider_xray(&json!({ "outbounds": [outbound, server("entry")] })),
            Err(SanitizeError::Forbidden { .. })
        ));
    }
    // The alias is reported under the canonical field it folds to, not `tag`.
    let mut outbound = server("exit");
    outbound["proxySettings"]["TransportLayer"] = true.into();
    assert_eq!(
        sanitize_provider_xray(&json!({ "outbounds": [outbound, server("entry")] })).unwrap_err(),
        SanitizeError::Forbidden {
            path: "outbounds[0].proxySettings.transportLayer".into(),
            reason: "non-canonical schema field alias",
        }
    );
    let mut outbound = server("exit");
    outbound["proxySettings"]["tag"] = "entry".into();
    let sanitized = sanitize_provider_xray(&json!({ "outbounds": [outbound, server("entry")] }))
        .expect("canonical proxySettings.tag dials through the graph");
    assert!(
        sanitized
            .fragment
            .outbounds
            .iter()
            .any(|o| o.tag == "exit" && o.dialer_proxy.as_deref() == Some("entry"))
    );
}

#[test]
fn separate_tcp_and_udp_rules_fully_cover_a_virtual_context() {
    let config = virtual_config(json!([
        { "type": "field", "inboundTag": ["virtual"], "network": "tcp", "outboundTag": "exit" },
        { "type": "field", "inboundTag": ["virtual"], "network": "udp", "outboundTag": "exit" }
    ]));
    assert!(sanitize_provider_xray(&config).is_ok());
}

#[test]
fn full_port_ranges_fully_cover_a_virtual_context() {
    let config = virtual_config(json!([
        { "type": "field", "inboundTag": ["virtual"], "port": "32768-65535,1-32767", "outboundTag": "exit" }
    ]));
    assert!(sanitize_provider_xray(&config).is_ok());
}

#[test]
fn declared_terminals_count_toward_the_graph_node_budget() {
    let outbounds: Vec<_> = (0..=MAX_GRAPH_NODES)
        .map(|index| server(&format!("node-{index}")))
        .collect();
    assert!(matches!(
        sanitize_provider_xray(&json!({ "outbounds": outbounds })),
        Err(SanitizeError::Unrepresentable {
            reason: "routing graph exceeds node limit",
            ..
        })
    ));
}

#[test]
fn long_chains_exceed_the_depth_budget_independently_of_traversal_order() {
    let mut outbounds: Vec<_> = (0..=MAX_GRAPH_DEPTH)
        .map(|index| {
            let mut outbound = server(&format!("node-{index}"));
            if index < MAX_GRAPH_DEPTH {
                outbound["streamSettings"]["sockopt"]["dialerProxy"] =
                    format!("node-{}", index + 1).into();
            }
            outbound
        })
        .collect();
    for _ in 0..8 {
        let res = sanitize_provider_xray(&json!({ "outbounds": outbounds }));
        match res {
            Err(SanitizeError::Unrepresentable {
                ref path,
                ref reason,
            }) => {
                assert_eq!(
                    *reason, "routing graph exceeds depth limit",
                    "path={path}, reason={reason}"
                );
            }
            Err(e) => panic!("other error: {e:?}"),
            Ok(_) => panic!("expected Err, got Ok"),
        }
        outbounds.rotate_left(1);
    }
}

#[test]
fn an_unnamed_first_loopback_cannot_implicitly_route_back_to_itself() {
    assert!(matches!(
        sanitize_provider_xray(
            &json!({ "outbounds": [loopback(None, "virtual"), server("exit")] })
        ),
        Err(SanitizeError::Unrepresentable { .. })
    ));
}

#[test]
fn network_arrays_require_individual_protocol_names() {
    let config = virtual_config(json!([
        { "type": "field", "inboundTag": ["virtual"], "network": ["tcp,udp"], "outboundTag": "exit" }
    ]));
    assert!(matches!(
        sanitize_provider_xray(&config),
        Err(SanitizeError::Unrepresentable { .. })
    ));
}

#[test]
fn transport_headers_are_opaque_metadata_not_connection_references() {
    let mut outbound = server("exit");
    let headers = json!({
        "DialerProxy": "header-value",
        "CertificateFile": "literal-header-value",
        "MasterKeyLog": "another-header-value",
        "sockopt": "header-text"
    });
    outbound["streamSettings"]["network"] = "ws".into();
    outbound["streamSettings"]["wsSettings"]["headers"] = headers.clone();
    let sanitized = sanitize_provider_xray(&json!({ "outbounds": [outbound] })).unwrap();
    assert_eq!(
        sanitized.outbounds[0]["streamSettings"]["wsSettings"]["headers"],
        headers
    );
}

#[test]
fn omission_diagnostics_do_not_copy_unknown_metadata_keys() {
    let marker = "private-metadata-marker";
    let mut outbound = server("exit");
    outbound["streamSettings"][marker] = json!({ "masterKeyLog": "unused-output.log" });
    let cfg = json!({
        "outbounds": [outbound],
        "routing": {
            "rules": [{
                "type": "field",
                marker: "rule-secret",
                "network": "tcp,udp",
                "outboundTag": "exit"
            }]
        },
        "observatory": {
            marker: "obs-secret",
            "subjectSelector": ["exit"],
            "probeURL": "https://example.org/generate_204",
            "probeInterval": "10s"
        }
    });
    let sanitized = sanitize_provider_xray(&cfg).unwrap();
    assert!(sanitized.dropped.iter().all(|path| !path.contains(marker)));
}

#[test]
fn synthetic_cascade_profile_preserves_structure_and_adds_explicit_fallback() {
    let cfg = json!({
        "outbounds": [
            server("default-exit"),
            server("node-1"),
            server("node-2"),
            loopback(Some("lb-sticky-fb"), "v-sticky-in"),
            loopback(Some("lb-main-fb"), "v-main-in"),
            loopback(Some("lb-lte-fb"), "v-lte-in"),
        ],
        "routing": {
            "balancers": [
                {
                    "tag": "balancer-all",
                    "selector": ["node-2"],
                    "strategy": { "type": "leastLoad" }
                    // No fallbackTag: implicit fallback to default-exit
                },
                {
                    "tag": "balancer-lte",
                    "selector": ["node-2"],
                    "strategy": { "type": "leastLoad" },
                    "fallbackTag": "lb-lte-fb"
                },
                {
                    "tag": "balancer-main",
                    "selector": ["node-1"],
                    "strategy": { "type": "leastLoad" },
                    "fallbackTag": "lb-main-fb"
                },
                {
                    "tag": "balancer-sticky",
                    "selector": ["node-1"],
                    "strategy": { "type": "leastLoad" },
                    "fallbackTag": "lb-sticky-fb"
                }
            ],
            "rules": [
                { "type": "field", "inboundTag": ["v-lte-in"], "balancerTag": "balancer-all" },
                { "type": "field", "inboundTag": ["v-main-in"], "balancerTag": "balancer-lte" },
                { "type": "field", "inboundTag": ["v-sticky-in"], "balancerTag": "balancer-main" },
                { "type": "field", "network": "tcp,udp", "balancerTag": "balancer-sticky" }
            ]
        },
        "burstObservatory": {
            "pingConfig": {
                "destination": "https://example.org/generate_204",
                "interval": "3m",
                "timeout": "3s",
                "sampling": 5
            },
            "subjectSelector": ["node-1", "node-2"]
        }
    });

    let sanitized = sanitize_provider_xray(&cfg).expect("cascade must sanitize");
    assert_eq!(
        sanitized.fragment.entry,
        kasumi_core::provider_graph::TargetRef::Balancer("balancer-sticky".into())
    );
    assert_eq!(sanitized.fragment.balancers.len(), 4);
    let all_bal = sanitized
        .fragment
        .balancers
        .iter()
        .find(|b| b.tag == "balancer-all")
        .unwrap();
    assert_eq!(all_bal.fallback_tag.as_deref(), Some("default-exit"));

    let rendered = sanitized
        .fragment
        .render(&cfg.to_string())
        .expect("cascade must render");
    assert!(rendered.burst_observatory.is_some());
    assert_eq!(rendered.rules[0]["inboundTag"], json!(["proxy-select"]));
    assert!(
        rendered.rules[0]["balancerTag"]
            .as_str()
            .unwrap()
            .contains(":b:")
    );
    assert_eq!(rendered.rules.len(), 4);
}

#[test]
fn a_bare_string_balancer_strategy_is_rejected() {
    let cfg = json!({
        "outbounds": [server("node-a")],
        "routing": {
            "balancers": [{ "tag": "lb", "selector": ["node-"], "strategy": "random" }],
            "rules": [{ "type": "field", "network": "tcp,udp", "balancerTag": "lb" }]
        }
    });
    let err = sanitize_provider_xray(&cfg).unwrap_err();
    assert!(
        matches!(err, SanitizeError::Unrepresentable { ref path, .. } if path == "routing.balancers[0].strategy"),
        "expected rejection of a string strategy, got: {err:?}"
    );
}

#[test]
fn an_outbound_naming_two_dialer_hops_is_rejected() {
    let mut chained = server("node-a");
    chained["streamSettings"]["sockopt"] = json!({ "dialerProxy": "hop-1" });
    chained["proxySettings"] = json!({ "tag": "hop-2" });
    let cfg = json!({ "outbounds": [chained, server("hop-1"), server("hop-2")] });
    let err = sanitize_provider_xray(&cfg).unwrap_err();
    assert!(
        matches!(err, SanitizeError::Unrepresentable { reason, .. } if reason == "both dialerProxy and proxySettings.tag are set"),
        "expected rejection of two dialer hops, got: {err:?}"
    );
}

#[test]
fn a_null_or_empty_dialer_proxy_does_not_conflict_with_proxy_settings() {
    for unset in [Value::Null, json!("")] {
        let mut chained = server("node-a");
        chained["streamSettings"]["sockopt"] = json!({ "dialerProxy": unset });
        chained["proxySettings"] = json!({ "tag": "hop-1" });
        let cfg = json!({ "outbounds": [chained, server("hop-1")] });
        let sanitized = sanitize_provider_xray(&cfg)
            .unwrap_or_else(|e| panic!("dialerProxy {unset} should name no hop: {e:?}"));
        assert_eq!(
            sanitized.fragment.outbounds[0].dialer_proxy.as_deref(),
            Some("hop-1")
        );
    }
}

#[test]
fn proxy_settings_without_a_tag_is_rejected() {
    for missing in [json!({}), json!({ "tag": "" }), json!({ "tag": null })] {
        let mut chained = server("node-a");
        chained["proxySettings"] = missing.clone();
        let cfg = json!({ "outbounds": [chained, server("hop-1")] });
        let err = sanitize_provider_xray(&cfg).unwrap_err();
        assert!(
            matches!(err, SanitizeError::Unrepresentable { reason, .. } if reason == "proxySettings requires a tag"),
            "expected rejection of proxySettings {missing}, got: {err:?}"
        );
    }
}

#[test]
fn rules_without_a_type_are_accepted_like_xray_does() {
    // Xray parses every routing rule as a field rule, so providers often leave
    // `type` out; both the entry rule and a context rule must still count.
    let cfg = json!({
        "outbounds": [
            server("decoy"),
            server("node-a"),
            loopback(Some("fallback"), "inside"),
        ],
        "routing": {
            "balancers": [{
                "tag": "lb",
                "selector": ["node-"],
                "strategy": { "type": "leastLoad" },
                "fallbackTag": "fallback"
            }],
            "rules": [
                { "inboundTag": ["inside"], "network": "tcp,udp", "outboundTag": "decoy" },
                { "network": "tcp,udp", "balancerTag": "lb" }
            ]
        },
        "burstObservatory": {
            "pingConfig": {
                "destination": "https://example.org/generate_204",
                "interval": "10s",
                "timeout": "2s",
                "sampling": 1
            },
            "subjectSelector": ["node-"]
        }
    });
    let sanitized = sanitize_provider_xray(&cfg).expect("rules without type are valid Xray");
    assert_eq!(
        sanitized.fragment.entry,
        kasumi_core::provider_graph::TargetRef::Balancer("lb".into())
    );
    assert_eq!(sanitized.fragment.contexts.len(), 1);
}

#[test]
fn a_stateless_balancer_fallback_without_an_observatory_is_dropped_with_a_warning() {
    // Xray refuses to start a random/roundRobin balancer that names a fallback
    // when nothing observes its members; the members themselves still route.
    for strategy in [
        Value::Null,
        json!({ "type": "random" }),
        json!({ "type": "roundRobin" }),
    ] {
        let mut balancer = json!({ "tag": "lb", "selector": ["node-"], "fallbackTag": "direct" });
        if !strategy.is_null() {
            balancer["strategy"] = strategy.clone();
        }
        let cfg = json!({
            "outbounds": [server("node-a"), server("node-b"), freedom("direct")],
            "routing": {
                "balancers": [balancer],
                "rules": [{ "network": "tcp,udp", "balancerTag": "lb" }]
            }
        });
        let sanitized =
            sanitize_provider_xray(&cfg).unwrap_or_else(|e| panic!("strategy {strategy}: {e:?}"));
        assert!(
            sanitized
                .dropped
                .iter()
                .any(|d| d == "routing.balancers[0].fallbackTag"),
            "strategy {strategy}: {:?}",
            sanitized.dropped
        );
        let rendered = sanitized.fragment.render(&cfg.to_string()).unwrap();
        assert!(rendered.balancers[0].get("fallbackTag").is_none());
        assert_eq!(
            rendered.balancers[0]["selector"].as_array().unwrap().len(),
            2
        );
    }
}

#[test]
fn an_observation_balancer_without_an_observatory_is_still_rejected() {
    let cfg = json!({
        "outbounds": [server("node-a"), freedom("direct")],
        "routing": {
            "balancers": [{
                "tag": "lb", "selector": ["node-"],
                "strategy": { "type": "leastPing" }, "fallbackTag": "direct"
            }],
            "rules": [{ "network": "tcp,udp", "balancerTag": "lb" }]
        }
    });
    let err = sanitize_provider_xray(&cfg).unwrap_err();
    assert!(
        matches!(err, SanitizeError::Unrepresentable { reason, .. } if reason == "balancer members not covered by observatory"),
        "got: {err:?}"
    );
}

#[test]
fn observed_loopbacks_cannot_hide_service_only_probe_paths() {
    for (kind, observation) in [
        (
            "observatory",
            json!({
                "subjectSelector": ["watched"],
                "probeURL": "https://example.org/generate_204", "probeInterval": "10s"
            }),
        ),
        (
            "burstObservatory",
            json!({
                "subjectSelector": ["watched"],
                "pingConfig": {
                    "destination": "https://example.org/generate_204",
                    "interval": "10s", "timeout": "2s", "sampling": 1
                }
            }),
        ),
    ] {
        let mut cfg = json!({
            "outbounds": [server("node-main"), loopback(Some("watched"), "inside"), freedom("direct")],
            "routing": { "rules": [
                { "inboundTag": ["inside"], "network": "tcp,udp", "outboundTag": "direct" },
                { "network": "tcp,udp", "outboundTag": "node-main" }
            ] }
        });
        cfg[kind] = observation;
        let err = sanitize_provider_xray(&cfg).unwrap_err();
        assert!(
            matches!(err, SanitizeError::Unrepresentable { ref path, reason } if path == &format!("{kind}.subjectSelector") && reason == "observatory selector matches service outbound"),
            "{kind} must not probe through a service-only loopback: {err:?}"
        );
    }
}

#[test]
fn a_burst_ping_label_is_omitted_without_changing_probes() {
    let cfg = json!({
        "outbounds": [server("node-a")],
        "burstObservatory": {
            "subjectSelector": ["node-"],
            "pingConfig": {
                "tag": "diagnostic-label",
                "destination": "https://example.org/generate_204",
                "httpMethod": "HEAD", "interval": "10s", "timeout": "2s", "sampling": 1
            }
        }
    });
    let sanitized = sanitize_provider_xray(&cfg).expect("the ping label is not an Xray setting");
    assert!(
        sanitized
            .dropped
            .iter()
            .any(|path| path == "burstObservatory.pingConfig.tag")
    );
    let rendered = sanitized.fragment.render(&cfg.to_string()).unwrap();
    let ping = &rendered.burst_observatory.as_ref().unwrap()["pingConfig"];
    assert!(ping.get("tag").is_none());
    assert_eq!(ping["httpMethod"], "HEAD");
    assert_eq!(ping["destination"], "https://example.org/generate_204");
    let persisted = sanitized.into_provider_json();
    assert!(
        persisted["burstObservatory"]["pingConfig"]
            .get("tag")
            .is_none()
    );
    let again = sanitize_provider_xray(&persisted).unwrap();
    assert!(
        !again
            .dropped
            .iter()
            .any(|path| path == "burstObservatory.pingConfig.tag")
    );
}

#[test]
fn burst_observatory_connectivity_is_stripped_with_warning_and_stable_across_reingest() {
    let raw_burst_obs = json!({
        "pingConfig": {
            "destination": "https://example.org/generate_204",
            "connectivity": "https://example.org/connectivity_check",
            "interval": "10s",
            "timeout": "2s",
            "sampling": 1
        },
        "subjectSelector": ["node-"]
    });
    let cfg = json!({
        "outbounds": [server("node-1"), freedom("direct")],
        "routing": {
            "balancers": [{
                "tag": "lb", "selector": ["node-"],
                "strategy": { "type": "leastPing" }, "fallbackTag": "direct"
            }],
            "rules": [{ "network": "tcp,udp", "balancerTag": "lb" }]
        },
        "burstObservatory": raw_burst_obs
    });

    // 1. Sanitizer succeeds and records dropped warning for connectivity
    let sanitized = sanitize_provider_xray(&cfg).expect("sanitization should succeed");
    assert!(
        sanitized
            .dropped
            .contains(&"burstObservatory.pingConfig.connectivity".to_string())
    );

    // 2. Fragment and sanitized struct have connectivity stripped while retaining destination
    let bobs = sanitized.burst_observatory.as_ref().unwrap();
    let ping_cfg = bobs.get("pingConfig").unwrap();
    assert_eq!(
        ping_cfg.get("destination").and_then(Value::as_str),
        Some("https://example.org/generate_204")
    );
    assert!(ping_cfg.get("connectivity").is_none());

    // 3. Persisted provider JSON omits connectivity
    let persisted = sanitized.into_provider_json();
    let persisted_ping_cfg = &persisted["burstObservatory"]["pingConfig"];
    assert!(persisted_ping_cfg.get("connectivity").is_none());
    assert_eq!(
        persisted_ping_cfg
            .get("destination")
            .and_then(Value::as_str),
        Some("https://example.org/generate_204")
    );

    // 4. Re-sanitizing persisted JSON is stable and idempotent
    let resanitized = sanitize_provider_xray(&persisted).expect("resanitize should succeed");
    assert!(
        !resanitized
            .dropped
            .contains(&"burstObservatory.pingConfig.connectivity".to_string())
    );
    assert_eq!(resanitized.clone().into_provider_json(), persisted);

    // 5. Rendered active outbounds retains burstObservatory and destination, omits connectivity
    let raw_str = persisted.to_string();
    let active = resanitized
        .fragment
        .render(&raw_str)
        .expect("render should succeed");
    let active_burst_obs = active.burst_observatory.unwrap();
    assert_eq!(
        active_burst_obs["pingConfig"]["destination"],
        "https://example.org/generate_204"
    );
    assert!(active_burst_obs["pingConfig"].get("connectivity").is_none());

    // 6. Direct ProviderFragment::build API still rejects unstripped connectivity
    let direct_err = ProviderFragment::build(
        vec![server("node-1")],
        None,
        None,
        Some(&cfg["burstObservatory"]),
        &[],
    )
    .unwrap_err();
    assert_eq!(
        direct_err,
        SanitizeError::Unrepresentable {
            path: "burstObservatory.pingConfig.connectivity".into(),
            reason: "unsupported burst connectivity check",
        }
    );
}

fn balancer_leastload_config(costs: Value) -> Value {
    json!({
        "outbounds": [server("node-1"), freedom("direct")],
        "routing": {
            "balancers": [{
                "tag": "lb", "selector": ["node-"],
                "strategy": {
                    "type": "leastLoad",
                    "settings": {
                        "costs": costs
                    }
                },
                "fallbackTag": "direct"
            }],
            "rules": [{ "network": "tcp,udp", "balancerTag": "lb" }]
        },
        "observatory": {
            "subjectSelector": ["node-"],
            "probeURL": "https://example.org/generate_204",
            "probeInterval": "10s"
        }
    })
}

#[test]
fn costs_on_non_leastload_strategies_are_rejected() {
    for strat in ["random", "roundRobin", "leastPing"] {
        let cfg = json!({
            "outbounds": [server("node-1"), freedom("direct")],
            "routing": {
                "balancers": [{
                    "tag": "lb", "selector": ["node-"],
                    "strategy": {
                        "type": strat,
                        "settings": {
                            "costs": [{ "match": "node-1", "value": 2 }]
                        }
                    },
                    "fallbackTag": "direct"
                }],
                "rules": [{ "network": "tcp,udp", "balancerTag": "lb" }]
            },
            "observatory": {
                "subjectSelector": ["node-"],
                "probeURL": "https://example.org/generate_204",
                "probeInterval": "10s"
            }
        });
        let err = sanitize_provider_xray(&cfg).unwrap_err();
        assert_eq!(
            err,
            SanitizeError::Unrepresentable {
                path: "routing.balancers[0].strategy.settings.costs".into(),
                reason: "leastLoad costs is not supported",
            }
        );
    }
}

#[test]
fn object_and_non_array_costs_are_rejected_while_null_and_empty_are_accepted() {
    // Non-array types reject
    for invalid in [json!({"match": "node"}), json!("string"), json!(42)] {
        let cfg = balancer_leastload_config(invalid);
        let err = sanitize_provider_xray(&cfg).unwrap_err();
        assert_eq!(
            err,
            SanitizeError::Unrepresentable {
                path: "routing.balancers[0].strategy.settings.costs".into(),
                reason: "balancer costs must be an array",
            }
        );
    }

    // null and empty array are accepted
    for valid in [Value::Null, json!([])] {
        let cfg = balancer_leastload_config(valid);
        assert!(sanitize_provider_xray(&cfg).is_ok());
    }
}

#[test]
fn null_and_non_object_cost_entries_are_safely_rejected() {
    let cfg_null = balancer_leastload_config(json!([null]));
    assert_eq!(
        sanitize_provider_xray(&cfg_null).unwrap_err(),
        SanitizeError::Unrepresentable {
            path: "routing.balancers[0].strategy.settings.costs[0]".into(),
            reason: "cost entry cannot be null",
        }
    );

    let cfg_number = balancer_leastload_config(json!([123]));
    assert_eq!(
        sanitize_provider_xray(&cfg_number).unwrap_err(),
        SanitizeError::Unrepresentable {
            path: "routing.balancers[0].strategy.settings.costs[0]".into(),
            reason: "cost entry must be an object",
        }
    );
}

#[test]
fn unknown_cost_fields_and_invalid_field_types_are_rejected() {
    let cfg_unknown = balancer_leastload_config(json!([{"match": "a", "extra": true}]));
    assert_eq!(
        sanitize_provider_xray(&cfg_unknown).unwrap_err(),
        SanitizeError::Unrepresentable {
            path: "routing.balancers[0].strategy.settings.costs[0]".into(),
            reason: "unknown cost rule field",
        }
    );

    let cfg_bad_match = balancer_leastload_config(json!([{"match": 123}]));
    assert_eq!(
        sanitize_provider_xray(&cfg_bad_match).unwrap_err(),
        SanitizeError::Unrepresentable {
            path: "routing.balancers[0].strategy.settings.costs[0].match".into(),
            reason: "cost match must be a string",
        }
    );

    let cfg_bad_regexp = balancer_leastload_config(json!([{"regexp": "yes"}]));
    assert_eq!(
        sanitize_provider_xray(&cfg_bad_regexp).unwrap_err(),
        SanitizeError::Unrepresentable {
            path: "routing.balancers[0].strategy.settings.costs[0].regexp".into(),
            reason: "cost regexp must be a boolean",
        }
    );

    let cfg_bad_value = balancer_leastload_config(json!([{"value": "ten"}]));
    assert_eq!(
        sanitize_provider_xray(&cfg_bad_value).unwrap_err(),
        SanitizeError::Unrepresentable {
            path: "routing.balancers[0].strategy.settings.costs[0].value".into(),
            reason: "cost value must be a number",
        }
    );
}

#[test]
fn explicit_f32_overflow_is_rejected() {
    let cfg = balancer_leastload_config(json!([{"match": "node", "value": 1e40}]));
    assert_eq!(
        sanitize_provider_xray(&cfg).unwrap_err(),
        SanitizeError::Unrepresentable {
            path: "routing.balancers[0].strategy.settings.costs[0].value".into(),
            reason: "cost value exceeds float32 range",
        }
    );
}

#[test]
fn auto_cost_zero_and_non_exact_f32_are_rejected() {
    // Auto cost 0
    let cfg_zero = json!({
        "outbounds": [server("node-0"), freedom("direct")],
        "routing": {
            "balancers": [{
                "tag": "lb", "selector": ["node-"],
                "strategy": {
                    "type": "leastLoad",
                    "settings": {
                        "costs": [{ "match": "node-0", "value": 0 }]
                    }
                },
                "fallbackTag": "direct"
            }],
            "rules": [{ "network": "tcp,udp", "balancerTag": "lb" }]
        },
        "observatory": {
            "subjectSelector": ["node-"],
            "probeURL": "https://example.org/generate_204",
            "probeInterval": "10s"
        }
    });
    assert_eq!(
        sanitize_provider_xray(&cfg_zero).unwrap_err(),
        SanitizeError::Unrepresentable {
            path: "routing.balancers[0].strategy.settings.costs[0]".into(),
            reason: "auto cost value cannot be zero",
        }
    );

    // Auto cost 0.1 (not exact f32)
    let cfg_inexact = json!({
        "outbounds": [server("node-0.1"), freedom("direct")],
        "routing": {
            "balancers": [{
                "tag": "lb", "selector": ["node-"],
                "strategy": {
                    "type": "leastLoad",
                    "settings": {
                        "costs": [{ "match": "node-[0-9.]+", "regexp": true }]
                    }
                },
                "fallbackTag": "direct"
            }],
            "rules": [{ "network": "tcp,udp", "balancerTag": "lb" }]
        },
        "observatory": {
            "subjectSelector": ["node-"],
            "probeURL": "https://example.org/generate_204",
            "probeInterval": "10s"
        }
    });
    assert_eq!(
        sanitize_provider_xray(&cfg_inexact).unwrap_err(),
        SanitizeError::Unrepresentable {
            path: "routing.balancers[0].strategy.settings.costs[0]".into(),
            reason: "auto cost value requires exact float32 representation",
        }
    );
}

#[test]
fn unsupported_and_invalid_regex_syntax_are_rejected() {
    let cases = [
        ("node\\Qabc\\E", "unsupported regex syntax: literal quoting"),
        ("(?x)node", "unsupported regex flag"),
        ("(?u)node", "unsupported regex flag"),
        ("(?R)node", "unsupported regex flag"),
        ("[a-z&&[0-9]]", "unsupported regex character class operator"),
        ("[a-z--[d]]", "unsupported regex character class operator"),
        ("[a-z~~[d]]", "unsupported regex character class operator"),
        ("[a[b]]", "unsupported regex nested character class"),
        ("\\u0033", "unsupported regex escape sequence"),
        ("\\U00000033", "unsupported regex escape sequence"),
        ("\\<3", "unsupported regex escape sequence"),
        ("\\1", "unsupported regex escape sequence"),
        ("a**", "unsupported regex stacked quantifier"),
        ("a++", "unsupported regex stacked quantifier"),
        ("a{1001}", "regex repetition count exceeds limit"),
        ("(a{100}){11}", "regex repetition count exceeds limit"),
        ("a{01}", "unsupported regex quantifier spelling"),
        ("a{ 2 }", "unsupported regex quantifier spelling"),
        ("(?P<a.b>node)", "invalid regex capture group name"),
        ("[--9]", "unsupported regex character class syntax"),
        ("[---]", "unsupported regex character class syntax"),
        ("[a-z", "invalid regex pattern"),
    ];

    for (pat, expected_reason) in cases {
        let cfg = balancer_leastload_config(json!([{"match": pat, "regexp": true, "value": 2}]));
        let err = sanitize_provider_xray(&cfg).unwrap_err();
        assert_eq!(
            err,
            SanitizeError::Unrepresentable {
                path: "routing.balancers[0].strategy.settings.costs[0].match".into(),
                reason: expected_reason,
            },
            "pattern {pat} should fail with {expected_reason}"
        );
    }
}

#[test]
fn bounded_non_ascii_regex_rejected_but_unicode_literal_costs_accepted() {
    // Non-ASCII regex pattern rejected
    let cfg_non_ascii_pattern =
        balancer_leastload_config(json!([{"match": "node-東京", "regexp": true, "value": 2}]));
    assert_eq!(
        sanitize_provider_xray(&cfg_non_ascii_pattern).unwrap_err(),
        SanitizeError::Unrepresentable {
            path: "routing.balancers[0].strategy.settings.costs[0].match".into(),
            reason: "regexp costs require ASCII pattern",
        }
    );

    // Non-ASCII candidate tag with regex rule rejected
    let cfg_non_ascii_tag = json!({
        "outbounds": [server("node-東京"), freedom("direct")],
        "routing": {
            "balancers": [{
                "tag": "lb", "selector": ["node-"],
                "strategy": {
                    "type": "leastLoad",
                    "settings": {
                        "costs": [{ "match": "node", "regexp": true, "value": 2 }]
                    }
                },
                "fallbackTag": "direct"
            }],
            "rules": [{ "network": "tcp,udp", "balancerTag": "lb" }]
        },
        "observatory": {
            "subjectSelector": ["node-"],
            "probeURL": "https://example.org/generate_204",
            "probeInterval": "10s"
        }
    });
    assert_eq!(
        sanitize_provider_xray(&cfg_non_ascii_tag).unwrap_err(),
        SanitizeError::Unrepresentable {
            path: "routing.balancers[0].strategy.settings.costs".into(),
            reason: "regexp costs require ASCII tags",
        }
    );

    // Non-ASCII candidate tag with substring literal rule IS ACCEPTED!
    let cfg_unicode_literal = json!({
        "outbounds": [server("node-東京"), freedom("direct")],
        "routing": {
            "balancers": [{
                "tag": "lb", "selector": ["node-"],
                "strategy": {
                    "type": "leastLoad",
                    "settings": {
                        "costs": [{ "match": "東京", "regexp": false, "value": 3.0 }]
                    }
                },
                "fallbackTag": "direct"
            }],
            "rules": [{ "network": "tcp,udp", "balancerTag": "lb" }]
        },
        "observatory": {
            "subjectSelector": ["node-"],
            "probeURL": "https://example.org/generate_204",
            "probeInterval": "10s"
        }
    });
    let sanitized =
        sanitize_provider_xray(&cfg_unicode_literal).expect("unicode literal should be accepted");
    let active = sanitized
        .fragment
        .render(&cfg_unicode_literal.to_string())
        .expect("render succeeds");
    let b = &active.balancers[0];
    let rendered_costs = b["strategy"]["settings"]["costs"].as_array().unwrap();
    assert_eq!(rendered_costs.len(), 1);
    assert_eq!(rendered_costs[0]["value"], 3.0);
}

#[test]
fn cost_rule_count_limits_are_enforced() {
    let too_many_rules: Vec<Value> = (0..65)
        .map(|i| json!({ "match": format!("node-{i}"), "value": 1 }))
        .collect();
    let cfg = balancer_leastload_config(Value::Array(too_many_rules));
    assert_eq!(
        sanitize_provider_xray(&cfg).unwrap_err(),
        SanitizeError::Unrepresentable {
            path: "routing.balancers[0].strategy.settings.costs".into(),
            reason: "balancer costs exceeds maximum rule limit",
        }
    );
}

#[test]
fn valid_parent_leastload_with_loopback_members_to_child_random_pools() {
    let cfg = json!({
        "outbounds": [
            server("node-child-1"),
            server("node-child-2"),
            loopback(Some("loop-child"), "v-child"),
            freedom("direct")
        ],
        "routing": {
            "balancers": [
                {
                    "tag": "bal-child",
                    "selector": ["node-child-"],
                    "strategy": { "type": "random" }
                },
                {
                    "tag": "bal-parent",
                    "selector": ["loop-child"],
                    "strategy": { "type": "leastLoad" },
                    "fallbackTag": "direct"
                }
            ],
            "rules": [
                { "inboundTag": ["v-child"], "balancerTag": "bal-child" },
                { "network": "tcp,udp", "balancerTag": "bal-parent" }
            ]
        },
        "observatory": {
            "subjectSelector": ["loop-child"],
            "probeURL": "https://example.org/generate_204",
            "probeInterval": "10s"
        }
    });

    let sanitized =
        sanitize_provider_xray(&cfg).expect("parent with loopback member should be accepted");
    assert_eq!(sanitized.fragment.balancers.len(), 2);
    let parent_b = sanitized
        .fragment
        .balancers
        .iter()
        .find(|b| b.tag == "bal-parent")
        .unwrap();
    assert_eq!(parent_b.members, vec!["loop-child"]);
    assert_eq!(parent_b.fallback_tag.as_deref(), Some("direct"));
}

#[test]
fn loopback_service_primary_candidate_rejected() {
    let cfg = json!({
        "outbounds": [
            loopback(Some("loop-srv"), "v-srv"),
            freedom("direct")
        ],
        "routing": {
            "balancers": [
                {
                    "tag": "bal-all-service",
                    "selector": ["loop-srv"],
                    "strategy": { "type": "leastLoad" },
                    "fallbackTag": "direct"
                }
            ],
            "rules": [
                { "inboundTag": ["v-srv"], "outboundTag": "direct" },
                { "network": "tcp,udp", "balancerTag": "bal-all-service" }
            ]
        },
        "observatory": {
            "subjectSelector": ["loop-srv"],
            "probeURL": "https://example.org/generate_204",
            "probeInterval": "10s"
        }
    });

    let err = sanitize_provider_xray(&cfg).unwrap_err();
    assert_eq!(
        err,
        SanitizeError::Unrepresentable {
            path: "routing.balancers[0].selector".into(),
            reason: "balancer selector matches service outbound",
        }
    );
}

#[test]
fn direct_entry_with_invalid_balancer_member_fails_as_incompatible() {
    let cfg = json!({
        "outbounds": [
            server("proxy-node"),
            loopback(Some("loop-srv"), "v-srv"),
            freedom("direct")
        ],
        "routing": {
            "balancers": [
                {
                    "tag": "bal-srv",
                    "selector": ["loop-srv"],
                    "strategy": { "type": "leastLoad" },
                    "fallbackTag": "direct"
                }
            ],
            "rules": [
                { "inboundTag": ["v-srv"], "outboundTag": "direct" },
                { "type": "field", "network": "tcp,udp", "outboundTag": "direct" }
            ]
        },
        "observatory": {
            "subjectSelector": ["loop-srv"],
            "probeURL": "https://example.org/generate_204",
            "probeInterval": "10s"
        }
    });

    let err = sanitize_provider_xray(&cfg).unwrap_err();
    assert_eq!(
        err,
        SanitizeError::Unrepresentable {
            path: "routing.balancers[0].selector".into(),
            reason: "balancer selector matches service outbound",
        }
    );
}

#[test]
fn split_routing_client_config_with_direct_fallback_returns_no_proxy_entry() {
    let cfg = json!({
        "outbounds": [
            server("proxy-node"),
            freedom("direct"),
            blackhole("block")
        ],
        "routing": {
            "rules": [
                { "type": "field", "domain": ["geosite:youtube"], "outboundTag": "proxy-node" },
                { "type": "field", "port": "9339", "outboundTag": "proxy-node" },
                { "type": "field", "network": "tcp,udp", "outboundTag": "direct" }
            ]
        }
    });

    let err = sanitize_provider_xray(&cfg).unwrap_err();
    assert_eq!(err, SanitizeError::NoProxyEntry);
}

#[test]
fn named_and_noncapturing_groups_accepted_without_flag_misclassification() {
    let good_patterns = [
        "(?P<proxy>node)",
        "(?<proxy>node)",
        "(?:node)",
        "(?i)node",
        "[a-z[:digit:]]",
    ];

    for pat in good_patterns {
        let cfg = balancer_leastload_config(json!([{"match": pat, "regexp": true, "value": 2}]));
        assert!(
            sanitize_provider_xray(&cfg).is_ok(),
            "pattern '{pat}' should be accepted"
        );
    }
}

#[test]
fn burst_observatory_http_method_validation_and_preservation() {
    fn burst_cfg(method: Value) -> Value {
        json!({
            "outbounds": [server("node-1"), freedom("direct")],
            "routing": {
                "balancers": [{
                    "tag": "lb", "selector": ["node-"],
                    "strategy": { "type": "leastPing" }, "fallbackTag": "direct"
                }],
                "rules": [{ "network": "tcp,udp", "balancerTag": "lb" }]
            },
            "burstObservatory": {
                "pingConfig": {
                    "destination": "https://example.org/generate_204",
                    "interval": "10s",
                    "timeout": "2s",
                    "sampling": 1,
                    "httpMethod": method
                },
                "subjectSelector": ["node-"]
            }
        })
    }

    // 1. Valid methods: GET, HEAD, whitespace, empty, null
    for valid in [
        json!("GET"),
        json!("HEAD"),
        json!("  GET  "),
        json!(""),
        json!("   "),
        Value::Null,
    ] {
        let cfg = burst_cfg(valid.clone());
        let sanitized = sanitize_provider_xray(&cfg).expect("valid httpMethod should be accepted");
        let raw_str = sanitized.clone().into_provider_json().to_string();
        let rendered = sanitized.fragment.render(&raw_str).expect("render");
        let bobs = rendered.burst_observatory.unwrap();
        if let Some(s) = valid.as_str() {
            assert_eq!(bobs["pingConfig"]["httpMethod"], s);
        }
    }

    // 2. Non-idempotent / unsupported methods rejected
    for invalid_method in ["POST", "PUT", "DELETE", "PATCH", "CONNECT"] {
        let cfg = burst_cfg(json!(invalid_method));
        let err = sanitize_provider_xray(&cfg).unwrap_err();
        assert_eq!(
            err,
            SanitizeError::Unrepresentable {
                path: "burstObservatory.pingConfig.httpMethod".into(),
                reason: "unsupported probe HTTP method",
            }
        );
    }

    // 3. Non-string type rejected
    let cfg_num = burst_cfg(json!(123));
    assert_eq!(
        sanitize_provider_xray(&cfg_num).unwrap_err(),
        SanitizeError::Unrepresentable {
            path: "burstObservatory.pingConfig.httpMethod".into(),
            reason: "httpMethod must be a string",
        }
    );
}

#[test]
fn canonical_hyphen_character_classes_are_accepted() {
    let valid_hyphens = ["[-a]", "[^-a]", "[a-]", "[a\\-b]", "[\\--9]", "[0-9]"];

    for pat in valid_hyphens {
        let cfg = balancer_leastload_config(json!([{"match": pat, "regexp": true, "value": 2}]));
        assert!(
            sanitize_provider_xray(&cfg).is_ok(),
            "pattern '{pat}' should be accepted"
        );
    }
}

#[test]
fn mixed_loopback_service_candidate_in_balancer_rejected() {
    let cfg = json!({
        "outbounds": [
            server("node-proxy"),
            loopback(Some("loop-srv"), "v-srv"),
            freedom("direct")
        ],
        "routing": {
            "balancers": [
                {
                    "tag": "lb-mixed",
                    "selector": ["node-proxy", "loop-srv"],
                    "strategy": { "type": "leastLoad" },
                    "fallbackTag": "direct"
                }
            ],
            "rules": [
                { "inboundTag": ["v-srv"], "outboundTag": "direct" },
                { "network": "tcp,udp", "balancerTag": "lb-mixed" }
            ]
        },
        "observatory": {
            "subjectSelector": ["node-proxy", "loop-srv"],
            "probeURL": "https://example.org/generate_204",
            "probeInterval": "10s"
        }
    });

    let err = sanitize_provider_xray(&cfg).unwrap_err();
    assert_eq!(
        err,
        SanitizeError::Unrepresentable {
            path: "routing.balancers[0].selector".into(),
            reason: "balancer selector matches service outbound",
        }
    );
}

#[test]
fn profile_costs_matching_text_budget_exceeded_rejected() {
    // Reusing the same tag in different balancers still consumes the shared
    // matching budget, even though each individual candidate set is small.
    let large_tag = format!("node-{}", "a".repeat(70 * 1024));
    let rules: Vec<Value> = (0..64)
        .map(|i| json!({ "match": format!("rule-{i}"), "value": 1 }))
        .collect();
    let balancers: Vec<Value> = (0..16)
        .map(|i| {
            json!({
                "tag": format!("lb-{i}"), "selector": ["node-"],
                "strategy": { "type": "leastLoad", "settings": { "costs": rules } }
            })
        })
        .collect();
    let cfg = json!({
        "outbounds": [server(&large_tag)],
        "routing": {
            "balancers": balancers,
            "rules": [{ "network": "tcp,udp", "balancerTag": "lb-0" }]
        },
        "observatory": {
            "subjectSelector": ["node-"],
            "probeURL": "https://example.org/generate_204", "probeInterval": "10s"
        }
    });
    let err = sanitize_provider_xray(&cfg).unwrap_err();
    assert!(
        matches!(err, SanitizeError::Unrepresentable { reason, .. } if reason == "profile costs exceeds matching text budget"),
        "expected the profile-wide matching budget to reject repeated scanning: {err:?}"
    );
}

#[test]
fn balancer_strategy_type_is_matched_case_insensitively() {
    // Stateless strategies work in any ASCII casing without an observatory, and
    // drop an explicit fallback without one.
    for strategy_type in ["random", "RANDOM", "roundrobin", "ROUNDROBIN"] {
        let cfg = json!({
            "outbounds": [server("node-a"), server("node-b"), freedom("direct")],
            "routing": {
                "balancers": [{
                    "tag": "lb",
                    "selector": ["node-"],
                    "strategy": { "type": strategy_type },
                    "fallbackTag": "direct"
                }],
                "rules": [{ "network": "tcp,udp", "balancerTag": "lb" }]
            }
        });
        let sanitized = sanitize_provider_xray(&cfg)
            .unwrap_or_else(|e| panic!("strategy {strategy_type}: {e:?}"));
        assert!(
            sanitized
                .dropped
                .iter()
                .any(|d| d == "routing.balancers[0].fallbackTag"),
            "strategy {strategy_type} should drop fallbackTag without observatory"
        );
    }

    // Observation strategies require an observatory in any casing.
    for strategy_type in ["leastping", "LEASTPING", "leastload", "LEASTLOAD"] {
        let without_obs = json!({
            "outbounds": [server("node-a"), freedom("direct")],
            "routing": {
                "balancers": [{
                    "tag": "lb",
                    "selector": ["node-"],
                    "strategy": { "type": strategy_type }
                }],
                "rules": [{ "network": "tcp,udp", "balancerTag": "lb" }]
            }
        });
        assert_eq!(
            sanitize_provider_xray(&without_obs).unwrap_err(),
            SanitizeError::Unrepresentable {
                path: "routing.balancers[0].strategy".into(),
                reason: "balancer members not covered by observatory",
            },
            "strategy {strategy_type} must require an observatory"
        );

        let with_obs = json!({
            "outbounds": [server("node-a"), server("node-b")],
            "routing": {
                "balancers": [{
                    "tag": "lb",
                    "selector": ["node-"],
                    "strategy": { "type": strategy_type }
                }],
                "rules": [{ "network": "tcp,udp", "balancerTag": "lb" }]
            },
            "observatory": {
                "subjectSelector": ["node-"],
                "probeURL": "https://example.org/generate_204",
                "probeInterval": "10s"
            }
        });
        let sanitized = sanitize_provider_xray(&with_obs)
            .unwrap_or_else(|e| panic!("strategy {strategy_type} with observatory: {e:?}"));
        assert_eq!(
            sanitized.fragment.balancers[0].fallback_tag.as_deref(),
            Some("node-a"),
            "observation strategy {strategy_type} should record implicit default fallback"
        );
    }

    // Lowercase and uppercase leastLoad resolve `costs` into opaque member tags.
    for strategy_type in ["leastload", "LEASTLOAD"] {
        let cfg = json!({
            "outbounds": [server("proxys-at"), server("proxys-wl4"), freedom("direct")],
            "routing": {
                "balancers": [{
                    "tag": "lb",
                    "selector": ["proxys"],
                    "strategy": {
                        "type": strategy_type,
                        "settings": {
                            "costs": [
                                { "match": "^proxys-at", "value": 0.3, "regexp": true },
                                { "match": "^proxys-wl4", "value": 0.6, "regexp": true }
                            ],
                            "maxRTT": "3200ms",
                            "expected": 2,
                            "tolerance": 0.01
                        }
                    },
                    "fallbackTag": "direct"
                }],
                "rules": [{ "network": "tcp,udp", "balancerTag": "lb" }]
            },
            "burstObservatory": {
                "pingConfig": {
                    "destination": "http://www.gstatic.com/generate_204",
                    "interval": "1m",
                    "timeout": "5s",
                    "sampling": 2
                },
                "subjectSelector": ["proxys"]
            }
        });
        let sanitized = sanitize_provider_xray(&cfg)
            .unwrap_or_else(|e| panic!("strategy {strategy_type} with costs: {e:?}"));
        let rendered = sanitized
            .fragment
            .render(&cfg.to_string())
            .expect("render balancer");
        let costs = rendered.balancers[0]["strategy"]["settings"]["costs"]
            .as_array()
            .expect("rendered costs");
        assert_eq!(costs.len(), 2);
        assert!(costs.iter().all(|c| c["regexp"] == false));
    }
}

#[test]
fn empty_and_null_balancer_strategy_default_to_random_and_invalid_types_reject() {
    for strategy in [
        Value::Null,
        json!({}),
        json!({ "type": "" }),
        json!({ "type": null }),
    ] {
        let cfg = json!({
            "outbounds": [server("node-a")],
            "routing": {
                "balancers": [{
                    "tag": "lb",
                    "selector": ["node-"],
                    "strategy": strategy
                }],
                "rules": [{ "network": "tcp,udp", "balancerTag": "lb" }]
            }
        });
        let sanitized = sanitize_provider_xray(&cfg)
            .unwrap_or_else(|e| panic!("strategy {strategy} should default to random: {e:?}"));
        let rendered = sanitized
            .fragment
            .render(&cfg.to_string())
            .expect("render balancer");
        if strategy.is_null() {
            assert!(rendered.balancers[0].get("strategy").is_none());
        }
    }

    for invalid in [
        json!({ "type": 123 }),
        json!({ "type": true }),
        json!({ "type": "weighted" }),
    ] {
        let cfg = json!({
            "outbounds": [server("node-a")],
            "routing": {
                "balancers": [{
                    "tag": "lb",
                    "selector": ["node-"],
                    "strategy": invalid
                }],
                "rules": [{ "network": "tcp,udp", "balancerTag": "lb" }]
            }
        });
        assert_eq!(
            sanitize_provider_xray(&cfg).unwrap_err(),
            SanitizeError::Unrepresentable {
                path: "routing.balancers[0].strategy".into(),
                reason: "unknown balancer strategy",
            },
            "invalid strategy {invalid} must be rejected"
        );
    }
}

#[test]
fn costs_on_case_folded_non_leastload_strategies_are_rejected() {
    for strat in ["", "RANDOM", "roundrobin", "leastping"] {
        let cfg = json!({
            "outbounds": [server("node-1"), freedom("direct")],
            "routing": {
                "balancers": [{
                    "tag": "lb",
                    "selector": ["node-"],
                    "strategy": {
                        "type": strat,
                        "settings": {
                            "costs": [{ "match": "node-1", "value": 2 }]
                        }
                    },
                    "fallbackTag": "direct"
                }],
                "rules": [{ "network": "tcp,udp", "balancerTag": "lb" }]
            },
            "observatory": {
                "subjectSelector": ["node-"],
                "probeURL": "https://example.org/generate_204",
                "probeInterval": "10s"
            }
        });
        assert_eq!(
            sanitize_provider_xray(&cfg).unwrap_err(),
            SanitizeError::Unrepresentable {
                path: "routing.balancers[0].strategy.settings.costs".into(),
                reason: "leastLoad costs is not supported",
            },
            "costs on strategy {strat:?} must be rejected"
        );
    }
}

#[test]
fn external_conditional_rules_with_unknown_targets_are_dropped_and_idempotent() {
    let cfg = json!({
        "outbounds": [server("node-a"), freedom("direct")],
        "routing": {
            "rules": [
                { "type": "field", "domain": ["domain:example.com"], "outboundTag": "DIRECT" },
                { "type": "field", "inboundTag": ["socks-in"], "port": "53", "outboundTag": "dns-out" },
                { "type": "field", "ip": ["10.0.0.0/8"], "outboundTag": "api" },
                { "type": "field", "port": "443", "balancerTag": "missing-lb" },
                { "type": "field", "network": "tcp,udp", "outboundTag": "node-a" }
            ]
        }
    });

    let sanitized = sanitize_provider_xray(&cfg).expect("external conditional rules must drop");
    assert_eq!(
        sanitized.dropped,
        vec![
            "routing.rules[0]".to_string(),
            "routing.rules[1]".to_string(),
            "routing.rules[2]".to_string(),
            "routing.rules[3]".to_string(),
        ]
    );
    assert_eq!(
        sanitized.fragment.entry,
        kasumi_core::provider_graph::TargetRef::Outbound("node-a".into())
    );

    let rendered = sanitized
        .fragment
        .render(&cfg.to_string())
        .expect("render succeeds");
    assert_eq!(rendered.target, Target::Outbound("proxy".into()));
    assert!(rendered.rules.is_empty());

    let persisted = sanitized.into_provider_json();
    let resanitized = sanitize_provider_xray(&persisted).expect("re-sanitize succeeds");
    assert_eq!(
        resanitized.dropped,
        vec![
            "routing.rules[0]".to_string(),
            "routing.rules[1]".to_string(),
            "routing.rules[2]".to_string(),
            "routing.rules[3]".to_string(),
        ]
    );
    assert_eq!(resanitized.clone().into_provider_json(), persisted);

    let rerendered = resanitized
        .fragment
        .render(&persisted.to_string())
        .expect("re-render succeeds");
    assert!(rerendered.rules.is_empty());
}

#[test]
fn unconditional_rules_with_unknown_targets_are_rejected() {
    let entry_case_mismatch = json!({
        "outbounds": [server("node-a"), freedom("direct")],
        "routing": {
            "rules": [{ "type": "field", "network": "tcp,udp", "outboundTag": "DIRECT" }]
        }
    });
    assert_eq!(
        sanitize_provider_xray(&entry_case_mismatch).unwrap_err(),
        SanitizeError::Unrepresentable {
            path: "routing.rules[0].outboundTag".into(),
            reason: "unknown outbound tag",
        }
    );

    let entry_unknown_balancer = json!({
        "outbounds": [server("node-a")],
        "routing": {
            "rules": [{ "type": "field", "network": "tcp,udp", "balancerTag": "missing-lb" }]
        }
    });
    assert_eq!(
        sanitize_provider_xray(&entry_unknown_balancer).unwrap_err(),
        SanitizeError::Unrepresentable {
            path: "routing.rules[0].balancerTag".into(),
            reason: "unknown balancer tag",
        }
    );

    let context_case_mismatch = json!({
        "outbounds": [loopback(Some("lb-entry"), "v-ctx"), server("node-a"), freedom("direct")],
        "routing": {
            "rules": [{ "type": "field", "inboundTag": ["v-ctx"], "network": "tcp,udp", "outboundTag": "DIRECT" }]
        }
    });
    assert_eq!(
        sanitize_provider_xray(&context_case_mismatch).unwrap_err(),
        SanitizeError::Unrepresentable {
            path: "routing.rules[0].outboundTag".into(),
            reason: "unknown outbound tag",
        }
    );

    let context_unknown_balancer = json!({
        "outbounds": [loopback(Some("lb-entry"), "v-ctx"), server("node-a")],
        "routing": {
            "rules": [{ "type": "field", "inboundTag": ["v-ctx"], "network": "tcp,udp", "balancerTag": "missing-lb" }]
        }
    });
    assert_eq!(
        sanitize_provider_xray(&context_unknown_balancer).unwrap_err(),
        SanitizeError::Unrepresentable {
            path: "routing.rules[0].balancerTag".into(),
            reason: "unknown balancer tag",
        }
    );

    let listener_unknown_outbound = json!({
        "outbounds": [server("node-a")],
        "routing": {
            "rules": [{ "type": "field", "inboundTag": ["socks-in"], "outboundTag": "missing" }]
        }
    });
    assert_eq!(
        sanitize_provider_xray(&listener_unknown_outbound).unwrap_err(),
        SanitizeError::Unrepresentable {
            path: "routing.rules[0].outboundTag".into(),
            reason: "unknown outbound tag",
        }
    );
}

#[test]
fn context_scoped_conditional_rules_with_unknown_targets_are_rejected() {
    for rule in [
        json!({
            "type": "field",
            "inboundTag": ["v-context"],
            "domain": ["example.com"],
            "outboundTag": "unknown-out"
        }),
        json!({
            "type": "field",
            "inboundTag": ["v-context"],
            "ip": ["10.0.0.0/8"],
            "balancerTag": "unknown-bal"
        }),
    ] {
        let cfg = json!({
            "outbounds": [loopback(Some("lb-entry"), "v-context"), server("exit")],
            "routing": { "rules": [rule] }
        });
        assert_eq!(
            sanitize_provider_xray(&cfg).unwrap_err(),
            SanitizeError::Unrepresentable {
                path: "routing.rules[0]".into(),
                reason: "context-scoped conditional rules are not supported",
            }
        );
    }
}

#[test]
fn empty_rule_target_strings_are_treated_as_unset() {
    let empty_outbound_with_balancer = json!({
        "outbounds": [server("node-a")],
        "routing": {
            "balancers": [{ "tag": "lb", "selector": ["node-"] }],
            "rules": [{ "network": "tcp,udp", "outboundTag": "", "balancerTag": "lb" }]
        }
    });
    let sanitized_bal = sanitize_provider_xray(&empty_outbound_with_balancer)
        .expect("empty outboundTag with valid balancerTag must succeed");
    assert_eq!(
        sanitized_bal.fragment.entry,
        kasumi_core::provider_graph::TargetRef::Balancer("lb".into())
    );

    let empty_balancer_with_outbound = json!({
        "outbounds": [server("node-a")],
        "routing": {
            "rules": [{ "network": "tcp,udp", "outboundTag": "node-a", "balancerTag": "" }]
        }
    });
    let sanitized_ob = sanitize_provider_xray(&empty_balancer_with_outbound)
        .expect("empty balancerTag with valid outboundTag must succeed");
    assert_eq!(
        sanitized_ob.fragment.entry,
        kasumi_core::provider_graph::TargetRef::Outbound("node-a".into())
    );

    let conditional_empty_outbound = json!({
        "outbounds": [server("node-a")],
        "routing": {
            "rules": [{ "domain": ["example.com"], "outboundTag": "", "balancerTag": "missing-lb" }]
        }
    });
    let sanitized_cond = sanitize_provider_xray(&conditional_empty_outbound)
        .expect("external conditional rule with empty outboundTag must drop");
    assert_eq!(sanitized_cond.dropped, vec!["routing.rules[0]".to_string()]);

    for bad_rule in [
        json!({ "network": "tcp,udp", "outboundTag": "", "balancerTag": "" }),
        json!({ "network": "tcp,udp" }),
        json!({ "domain": ["example.com"], "outboundTag": "", "balancerTag": "" }),
        json!({ "network": "tcp,udp", "outboundTag": "node-a", "balancerTag": "lb" }),
    ] {
        let cfg = json!({
            "outbounds": [server("node-a")],
            "routing": {
                "balancers": [{ "tag": "lb", "selector": ["node-"] }],
                "rules": [bad_rule]
            }
        });
        assert_eq!(
            sanitize_provider_xray(&cfg).unwrap_err(),
            SanitizeError::Unrepresentable {
                path: "routing.rules[0]".into(),
                reason: "rule must specify either outboundTag or balancerTag",
            }
        );
    }
}

#[test]
fn dns_server_tags_to_direct_on_proxy_config_are_dropped_and_entry_stays_proxy() {
    let cfg = json!({
        "inbounds": [
            {"tag": "socks", "protocol": "socks", "listen": "127.0.0.1", "port": 1080},
            {"tag": "http", "protocol": "http", "listen": "127.0.0.1", "port": 1081}
        ],
        "dns": {
            "servers": [
                {"tag": "happ-dns-remote", "address": "1.1.1.1"},
                {"tag": "happ-dns-domestic", "address": "223.5.5.5"}
            ]
        },
        "outbounds": [server("proxy"), freedom("direct")],
        "routing": {
            "rules": [
                {"type": "field", "inboundTag": ["happ-dns-remote"], "outboundTag": "direct"},
                {"type": "field", "inboundTag": ["happ-dns-domestic"], "outboundTag": "direct"},
                {"type": "field", "inboundTag": ["socks", "http"], "outboundTag": "proxy"}
            ]
        }
    });

    let sanitized =
        sanitize_provider_xray(&cfg).expect("dns subsystem rules must not break import");
    assert_eq!(
        sanitized.fragment.entry,
        kasumi_core::provider_graph::TargetRef::Outbound("proxy".into())
    );
    assert!(
        sanitized.dropped.iter().any(|p| p == "dns"),
        "dns must be dropped: {:?}",
        sanitized.dropped
    );
    assert!(
        sanitized.dropped.contains(&"routing.rules[0]".to_string()),
        "dns rule 0 must be dropped: {:?}",
        sanitized.dropped
    );
    assert!(
        sanitized.dropped.contains(&"routing.rules[1]".to_string()),
        "dns rule 1 must be dropped: {:?}",
        sanitized.dropped
    );

    let persisted = sanitized.into_provider_json();
    let rules = persisted["routing"]["rules"].as_array().unwrap();
    assert_eq!(rules.len(), 1, "only listener rule remains: {persisted}");
    assert_eq!(rules[0]["outboundTag"], "proxy");

    let resanitized = sanitize_provider_xray(&persisted).expect("re-sanitize succeeds");
    assert!(
        !resanitized
            .dropped
            .iter()
            .any(|p| p.starts_with("routing.rules[")),
        "no rule-drop warnings after idempotent re-sanitize: {:?}",
        resanitized.dropped
    );
    assert_eq!(resanitized.clone().into_provider_json(), persisted);
}

#[test]
fn dns_server_tags_with_conflicting_targets_drop_dns_rules_and_reject_as_no_proxy_entry() {
    let cfg = json!({
        "inbounds": [
            {"tag": "socks", "protocol": "socks", "listen": "127.0.0.1", "port": 1080}
        ],
        "dns": {
            "servers": [
                {"tag": "happ-dns-remote", "address": "1.1.1.1"},
                {"tag": "happ-dns-domestic", "address": "223.5.5.5"}
            ]
        },
        "outbounds": [server("proxy"), freedom("direct")],
        "routing": {
            "rules": [
                {"type": "field", "inboundTag": ["happ-dns-remote"], "outboundTag": "proxy"},
                {"type": "field", "inboundTag": ["happ-dns-domestic"], "outboundTag": "direct"},
                {"type": "field", "network": "tcp,udp", "outboundTag": "direct"}
            ]
        }
    });

    let err = sanitize_provider_xray(&cfg).unwrap_err();
    assert_eq!(err, SanitizeError::NoProxyEntry);
}

#[test]
fn dns_subsystem_conflict_does_not_abort_sub_ingest_batch() {
    use happ_sub::MergeMode;
    use kasumi_core::sub_ingest::{IngestInput, SubWarning, ingest};

    let bad = json!({
        "inbounds": [{"tag": "socks", "protocol": "socks", "listen": "127.0.0.1", "port": 1080}],
        "dns": {
            "servers": [
                {"tag": "happ-dns-remote", "address": "1.1.1.1"},
                {"tag": "happ-dns-domestic", "address": "223.5.5.5"}
            ]
        },
        "outbounds": [server("proxy"), freedom("direct")],
        "routing": {
            "rules": [
                {"type": "field", "inboundTag": ["happ-dns-remote"], "outboundTag": "proxy"},
                {"type": "field", "inboundTag": ["happ-dns-domestic"], "outboundTag": "direct"},
                {"type": "field", "network": "tcp,udp", "outboundTag": "direct"}
            ]
        }
    });
    let good = json!({
        "inbounds": [{"tag": "socks", "protocol": "socks", "listen": "127.0.0.1", "port": 1080}],
        "dns": {
            "servers": [
                {"tag": "happ-dns-remote", "address": "1.1.1.1"},
                {"tag": "happ-dns-domestic", "address": "223.5.5.5"}
            ]
        },
        "outbounds": [server("proxy"), freedom("direct")],
        "routing": {
            "rules": [
                {"type": "field", "inboundTag": ["happ-dns-remote"], "outboundTag": "direct"},
                {"type": "field", "inboundTag": ["happ-dns-domestic"], "outboundTag": "direct"},
                {"type": "field", "network": "tcp,udp", "outboundTag": "proxy"}
            ]
        }
    });
    let body = serde_json::to_vec(&json!([bad, good])).unwrap();
    let ing = ingest(&IngestInput {
        url: "https://sub.example.org/s",
        headers: &[],
        body: &body,
        stored: None,
        merge: MergeMode::Full,
        allow_provider_configs: true,
        title: "Sub",
    })
    .expect("batch import should skip only the bad config");
    assert_eq!(ing.profiles.len(), 1);
    assert!(
        ing.warnings.iter().any(|w| matches!(
            w,
            SubWarning::RejectedConfigs { count: 1, details }
            if details.len() == 1
                && details[0].name == "Sub #1"
                && details[0].reason.contains("default route is not a proxy")
        )),
        "expected RejectedConfigs warning: {:?}",
        ing.warnings
    );
}

#[test]
fn dns_tag_and_default_dns_module_rules_are_dropped() {
    let explicit = json!({
        "dns": { "tag": "my-dns" },
        "outbounds": [server("proxy"), freedom("direct")],
        "routing": {
            "rules": [
                {"type": "field", "inboundTag": ["my-dns"], "outboundTag": "direct"},
                {"type": "field", "network": "tcp,udp", "outboundTag": "proxy"}
            ]
        }
    });
    let sanitized = sanitize_provider_xray(&explicit).expect("explicit dns.tag rule dropped");
    assert_eq!(
        sanitized.fragment.entry,
        kasumi_core::provider_graph::TargetRef::Outbound("proxy".into())
    );
    let persisted = sanitized.into_provider_json();
    assert_eq!(persisted["routing"]["rules"].as_array().unwrap().len(), 1);
    let resanitized = sanitize_provider_xray(&persisted).expect("re-sanitize");
    assert_eq!(resanitized.clone().into_provider_json(), persisted);

    let implicit = json!({
        "dns": { "servers": ["1.1.1.1"] },
        "outbounds": [server("proxy"), freedom("direct")],
        "routing": {
            "rules": [
                {"type": "field", "inboundTag": ["dns-module"], "outboundTag": "direct"},
                {"type": "field", "network": "tcp,udp", "outboundTag": "proxy"}
            ]
        }
    });
    let sanitized = sanitize_provider_xray(&implicit).expect("default dns-module rule dropped");
    assert_eq!(
        sanitized.fragment.entry,
        kasumi_core::provider_graph::TargetRef::Outbound("proxy".into())
    );
    let persisted = sanitized.into_provider_json();
    assert_eq!(persisted["routing"]["rules"].as_array().unwrap().len(), 1);
    assert_eq!(
        sanitize_provider_xray(&persisted)
            .unwrap()
            .into_provider_json(),
        persisted
    );
}

#[test]
fn api_reverse_metrics_non_listener_rules_are_dropped_with_and_without_inbounds() {
    let cfg_with_inbounds = json!({
        "inbounds": [{"tag": "socks", "protocol": "socks", "listen": "127.0.0.1", "port": 1080}],
        "api": {"tag": "api"},
        "reverse": {
            "portals": [{"tag": "portal-in", "domain": "p.example.com"}],
            "bridges": [{"tag": "bridge-in", "domain": "b.example.com"}]
        },
        "metrics": {"tag": "metrics-in"},
        "outbounds": [server("proxy"), freedom("direct")],
        "routing": {
            "rules": [
                {"type": "field", "inboundTag": ["api"], "outboundTag": "api"},
                {"type": "field", "inboundTag": ["portal-in"], "outboundTag": "direct"},
                {"type": "field", "inboundTag": ["bridge-in"], "outboundTag": "direct"},
                {"type": "field", "inboundTag": ["metrics-in"], "outboundTag": "direct"},
                {"type": "field", "inboundTag": ["socks"], "outboundTag": "proxy"}
            ]
        }
    });
    let sanitized = sanitize_provider_xray(&cfg_with_inbounds).expect("subsystem rules dropped");
    assert_eq!(
        sanitized.fragment.entry,
        kasumi_core::provider_graph::TargetRef::Outbound("proxy".into())
    );
    let persisted = sanitized.into_provider_json();
    let rules = persisted["routing"]["rules"].as_array().unwrap();
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0]["inboundTag"][0], "socks");
    let resanitized = sanitize_provider_xray(&persisted).expect("re-sanitize");
    assert_eq!(resanitized.clone().into_provider_json(), persisted);

    let cfg_without_inbounds = json!({
        "api": {"tag": "api"},
        "metrics": {"tag": "metrics-in"},
        "reverse": { "portals": [{"tag": "portal-in"}] },
        "outbounds": [server("proxy"), freedom("direct")],
        "routing": {
            "rules": [
                {"type": "field", "inboundTag": ["api"], "outboundTag": "api"},
                {"type": "field", "inboundTag": ["metrics-in"], "outboundTag": "direct"},
                {"type": "field", "inboundTag": ["portal-in"], "outboundTag": "direct"},
                {"type": "field", "network": "tcp,udp", "outboundTag": "proxy"}
            ]
        }
    });
    let sanitized = sanitize_provider_xray(&cfg_without_inbounds).expect("subsystem rules dropped");
    assert_eq!(
        sanitized.fragment.entry,
        kasumi_core::provider_graph::TargetRef::Outbound("proxy".into())
    );
    let persisted = sanitized.into_provider_json();
    assert_eq!(persisted["routing"]["rules"].as_array().unwrap().len(), 1);
    assert_eq!(
        sanitize_provider_xray(&persisted)
            .unwrap()
            .into_provider_json(),
        persisted
    );
}

#[test]
fn mixed_listener_and_dns_inbound_tag_still_applies_to_listener() {
    let cfg = json!({
        "inbounds": [{"tag": "socks", "protocol": "socks", "listen": "127.0.0.1", "port": 1080}],
        "dns": { "servers": [{"tag": "happ-dns-remote", "address": "1.1.1.1"}] },
        "outbounds": [server("node-a"), freedom("direct")],
        "routing": {
            "rules": [
                {"type": "field", "inboundTag": ["socks", "happ-dns-remote"], "outboundTag": "node-a"},
                {"type": "field", "network": "tcp,udp", "outboundTag": "direct"}
            ]
        }
    });
    let sanitized = sanitize_provider_xray(&cfg).expect("mixed rule still applies to socks");
    assert_eq!(
        sanitized.fragment.entry,
        kasumi_core::provider_graph::TargetRef::Outbound("node-a".into())
    );
    assert!(
        !sanitized.dropped.contains(&"routing.rules[0]".to_string()),
        "mixed rule must not be stripped: {:?}",
        sanitized.dropped
    );
    let persisted = sanitized.into_provider_json();
    assert_eq!(
        persisted["routing"]["rules"][0]["inboundTag"],
        json!(["socks"]),
        "subsystem tag must be stripped from persisted mixed rule: {persisted}"
    );
    let resanitized = sanitize_provider_xray(&persisted).expect("re-sanitize with inbounds");
    assert_eq!(resanitized.clone().into_provider_json(), persisted);
    assert_eq!(
        resanitized.fragment.entry,
        kasumi_core::provider_graph::TargetRef::Outbound("node-a".into())
    );

    let cfg_without_inbounds = json!({
        "dns": { "servers": [{"tag": "happ-dns-remote", "address": "1.1.1.1"}] },
        "outbounds": [server("node-a"), freedom("direct")],
        "routing": {
            "rules": [
                {"type": "field", "inboundTag": ["socks", "happ-dns-remote"], "outboundTag": "node-a"},
                {"type": "field", "network": "tcp,udp", "outboundTag": "direct"}
            ]
        }
    });
    let sanitized =
        sanitize_provider_xray(&cfg_without_inbounds).expect("mixed rule applies without inbounds");
    assert_eq!(
        sanitized.fragment.entry,
        kasumi_core::provider_graph::TargetRef::Outbound("node-a".into())
    );
    assert!(
        !sanitized.dropped.contains(&"routing.rules[0]".to_string()),
        "mixed rule must not be stripped without inbounds: {:?}",
        sanitized.dropped
    );
    let persisted = sanitized.into_provider_json();
    assert_eq!(
        persisted["routing"]["rules"][0]["inboundTag"],
        json!(["socks"]),
        "subsystem tag must be stripped from persisted mixed rule without inbounds: {persisted}"
    );
    let resanitized = sanitize_provider_xray(&persisted).expect("re-sanitize without inbounds");
    assert_eq!(resanitized.clone().into_provider_json(), persisted);
    assert_eq!(
        resanitized.fragment.entry,
        kasumi_core::provider_graph::TargetRef::Outbound("node-a".into())
    );
}

#[test]
fn real_listener_ambiguity_still_rejected() {
    let socks_http = json!({
        "inbounds": [
            {"tag": "socks", "protocol": "socks", "listen": "127.0.0.1", "port": 1080},
            {"tag": "http", "protocol": "http", "listen": "127.0.0.1", "port": 1081}
        ],
        "outbounds": [server("node-a"), server("node-b")],
        "routing": {
            "rules": [
                {"type": "field", "inboundTag": ["socks"], "outboundTag": "node-a"},
                {"type": "field", "inboundTag": ["http"], "outboundTag": "node-b"}
            ]
        }
    });
    let err = sanitize_provider_xray(&socks_http).unwrap_err();
    assert_eq!(
        err,
        SanitizeError::Unrepresentable {
            path: "routing.rules".into(),
            reason: "inbound rules have ambiguous targets",
        }
    );

    let socks_scoped_http_default = json!({
        "inbounds": [
            {"tag": "socks", "protocol": "socks", "listen": "127.0.0.1", "port": 1080},
            {"tag": "http", "protocol": "http", "listen": "127.0.0.1", "port": 1081}
        ],
        "outbounds": [server("node-a"), server("node-b")],
        "routing": {
            "rules": [
                {"type": "field", "inboundTag": ["socks"], "outboundTag": "node-a"},
                {"type": "field", "network": "tcp,udp", "outboundTag": "node-b"}
            ]
        }
    });
    let err = sanitize_provider_xray(&socks_scoped_http_default).unwrap_err();
    assert_eq!(
        err,
        SanitizeError::Unrepresentable {
            path: "routing.rules".into(),
            reason: "inbound rules have ambiguous targets",
        }
    );
}

#[test]
fn per_listener_tcp_udp_resolution_uses_udp_service_fallback() {
    let udp_direct = json!({
        "inbounds": [{"tag": "socks", "protocol": "socks", "listen": "127.0.0.1", "port": 1080}],
        "outbounds": [server("node-a"), freedom("direct")],
        "routing": {
            "rules": [
                {"type": "field", "inboundTag": ["socks"], "network": "tcp", "outboundTag": "node-a"},
                {"type": "field", "inboundTag": ["socks"], "network": "udp", "outboundTag": "direct"}
            ]
        }
    });
    let sanitized = sanitize_provider_xray(&udp_direct).expect("udp service fallback applies");
    assert_eq!(
        sanitized.fragment.entry,
        kasumi_core::provider_graph::TargetRef::Outbound("node-a".into())
    );
    assert!(
        sanitized.dropped.contains(&"routing.udpPolicy".to_string()),
        "udpPolicy warning must be recorded: {:?}",
        sanitized.dropped
    );

    let udp_proxy_conflict = json!({
        "inbounds": [{"tag": "socks", "protocol": "socks", "listen": "127.0.0.1", "port": 1080}],
        "outbounds": [server("node-a"), server("node-b")],
        "routing": {
            "rules": [
                {"type": "field", "inboundTag": ["socks"], "network": "tcp", "outboundTag": "node-a"},
                {"type": "field", "inboundTag": ["socks"], "network": "udp", "outboundTag": "node-b"}
            ]
        }
    });
    let err = sanitize_provider_xray(&udp_proxy_conflict).unwrap_err();
    assert_eq!(
        err,
        SanitizeError::Unrepresentable {
            path: "routing.rules".into(),
            reason: "ambiguous TCP and UDP targets",
        }
    );
}

#[test]
fn unknown_inbound_tag_without_declared_inbounds_stays_listener_scoped() {
    let cfg = json!({
        "outbounds": [server("node-a"), freedom("direct")],
        "routing": {
            "rules": [
                {"type": "field", "inboundTag": ["socks-in"], "outboundTag": "node-a"},
                {"type": "field", "network": "tcp,udp", "outboundTag": "direct"}
            ]
        }
    });
    let sanitized =
        sanitize_provider_xray(&cfg).expect("unknown listener tag without inbounds remains scoped");
    assert_eq!(
        sanitized.fragment.entry,
        kasumi_core::provider_graph::TargetRef::Outbound("node-a".into())
    );
    let persisted = sanitized.into_provider_json();
    assert_eq!(persisted["routing"]["rules"].as_array().unwrap().len(), 2);
}

#[test]
fn multi_listener_udp_service_fallback_warns_once() {
    let cfg = json!({
        "inbounds": [
            {"tag": "socks", "protocol": "socks", "listen": "127.0.0.1", "port": 1080},
            {"tag": "http", "protocol": "http", "listen": "127.0.0.1", "port": 1081}
        ],
        "outbounds": [server("node-a"), freedom("direct")],
        "routing": {
            "rules": [
                {"type": "field", "inboundTag": ["socks", "http"], "network": "tcp", "outboundTag": "node-a"},
                {"type": "field", "inboundTag": ["socks", "http"], "network": "udp", "outboundTag": "direct"}
            ]
        }
    });
    let sanitized = sanitize_provider_xray(&cfg).expect("multi-listener udp fallback applies");
    assert_eq!(
        sanitized.fragment.entry,
        kasumi_core::provider_graph::TargetRef::Outbound("node-a".into())
    );
    let udp_warnings = sanitized
        .fragment
        .dropped_warnings
        .iter()
        .filter(|w| w.as_str() == "routing.udpPolicy")
        .count();
    assert_eq!(
        udp_warnings, 1,
        "udpPolicy warning must be emitted once: {:?}",
        sanitized.fragment.dropped_warnings
    );
    let persisted = sanitized.into_provider_json();
    let resanitized = sanitize_provider_xray(&persisted).expect("re-sanitize");
    assert_eq!(resanitized.clone().into_provider_json(), persisted);
}

#[test]
fn conditional_rule_scoped_to_subsystem_tag_drops_cleanly_and_is_idempotent() {
    let cfg = json!({
        "dns": { "servers": [{"tag": "happ-dns-remote", "address": "1.1.1.1"}] },
        "outbounds": [server("proxy"), freedom("direct")],
        "routing": {
            "rules": [
                {"type": "field", "inboundTag": ["happ-dns-remote"], "domain": ["example.com"], "outboundTag": "direct"},
                {"type": "field", "network": "tcp,udp", "outboundTag": "proxy"}
            ]
        }
    });
    let sanitized = sanitize_provider_xray(&cfg).expect("conditional subsystem rule drops");
    assert_eq!(
        sanitized.fragment.entry,
        kasumi_core::provider_graph::TargetRef::Outbound("proxy".into())
    );
    assert!(
        sanitized.dropped.contains(&"routing.rules[0]".to_string()),
        "conditional subsystem rule must be warned: {:?}",
        sanitized.dropped
    );
    let persisted = sanitized.into_provider_json();
    let rules = persisted["routing"]["rules"].as_array().unwrap();
    assert_eq!(
        rules.len(),
        2,
        "conditional rule remains in routing: {persisted}"
    );
    assert_eq!(rules[0]["domain"][0], "example.com");
    let resanitized = sanitize_provider_xray(&persisted).expect("re-sanitize");
    assert_eq!(resanitized.clone().into_provider_json(), persisted);
}

#[test]
fn metrics_default_tag_is_dropped_when_metrics_tag_omitted() {
    let cfg = json!({
        "metrics": {"listen": "127.0.0.1:11111"},
        "outbounds": [server("proxy"), freedom("direct")],
        "routing": {
            "rules": [
                {"type": "field", "inboundTag": ["Metrics"], "outboundTag": "direct"},
                {"type": "field", "network": "tcp,udp", "outboundTag": "proxy"}
            ]
        }
    });
    let sanitized = sanitize_provider_xray(&cfg).expect("default Metrics tag rule dropped");
    assert_eq!(
        sanitized.fragment.entry,
        kasumi_core::provider_graph::TargetRef::Outbound("proxy".into())
    );
    assert!(
        sanitized.dropped.contains(&"routing.rules[0]".to_string()),
        "Metrics rule must be dropped: {:?}",
        sanitized.dropped
    );
    let persisted = sanitized.into_provider_json();
    assert_eq!(persisted["routing"]["rules"].as_array().unwrap().len(), 1);
    let resanitized = sanitize_provider_xray(&persisted).expect("re-sanitize");
    assert_eq!(resanitized.clone().into_provider_json(), persisted);
}

#[test]
fn mixed_rule_subsystem_tag_is_stripped_before_persistence_without_declared_inbounds() {
    let cfg = json!({
        "dns": { "tag": "dns-in" },
        "outbounds": [server("node-a"), server("node-b")],
        "routing": {
            "rules": [
                {"type": "field", "inboundTag": ["socks"], "outboundTag": "node-a"},
                {"type": "field", "inboundTag": ["socks", "dns-in"], "outboundTag": "node-b"},
                {"type": "field", "network": "tcp,udp", "outboundTag": "node-a"}
            ]
        }
    });

    let sanitized = sanitize_provider_xray(&cfg).expect("initial sanitize succeeds");
    assert_eq!(
        sanitized.fragment.entry,
        kasumi_core::provider_graph::TargetRef::Outbound("node-a".into())
    );
    let persisted = sanitized.into_provider_json();
    assert_eq!(
        persisted["routing"]["rules"][1]["inboundTag"],
        json!(["socks"]),
        "subsystem tag must be stripped from mixed rule: {persisted}"
    );
    let resanitized = sanitize_provider_xray(&persisted).expect("re-sanitize succeeds");
    assert_eq!(
        resanitized.fragment.entry,
        kasumi_core::provider_graph::TargetRef::Outbound("node-a".into())
    );
    assert_eq!(resanitized.clone().into_provider_json(), persisted);

    let profile = custom_provider(persisted.clone());
    let compiled = compile_custom_profile(
        match &profile {
            kasumi_core::profile::Profile::Custom(c) => c,
            _ => panic!("expected custom profile"),
        },
        &[],
        BuildKind::Runtime,
    )
    .expect("compile_custom_profile succeeds after sanitization");
    assert_eq!(compiled.target, Target::Outbound("proxy".into()));
}

#[test]
fn declaration_order_precedence_between_unscoped_and_scoped_rules() {
    let unscoped_first = json!({
        "inbounds": [
            {"tag": "socks", "protocol": "socks", "listen": "127.0.0.1", "port": 1080},
            {"tag": "http", "protocol": "http", "listen": "127.0.0.1", "port": 1081}
        ],
        "outbounds": [server("node-a"), server("node-b")],
        "routing": {
            "rules": [
                {"type": "field", "network": "tcp,udp", "outboundTag": "node-a"},
                {"type": "field", "inboundTag": ["http"], "outboundTag": "node-b"}
            ]
        }
    });
    let sanitized = sanitize_provider_xray(&unscoped_first).expect("unscoped-first resolves");
    assert_eq!(
        sanitized.fragment.entry,
        kasumi_core::provider_graph::TargetRef::Outbound("node-a".into())
    );

    let scoped_first = json!({
        "inbounds": [
            {"tag": "socks", "protocol": "socks", "listen": "127.0.0.1", "port": 1080},
            {"tag": "http", "protocol": "http", "listen": "127.0.0.1", "port": 1081}
        ],
        "outbounds": [server("node-a"), server("node-b")],
        "routing": {
            "rules": [
                {"type": "field", "inboundTag": ["http"], "outboundTag": "node-b"},
                {"type": "field", "network": "tcp,udp", "outboundTag": "node-a"}
            ]
        }
    });
    let err = sanitize_provider_xray(&scoped_first).unwrap_err();
    assert_eq!(
        err,
        SanitizeError::Unrepresentable {
            path: "routing.rules".into(),
            reason: "inbound rules have ambiguous targets",
        },
        "scoped rule before unscoped makes http resolve to node-b while socks resolves to node-a"
    );
}
