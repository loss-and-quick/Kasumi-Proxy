//! Build a complete Xray `config.json` from a Profile + AdvancedSettings.
//! Builds a `serde_json::Value` directly. The emitted config is validated against
//! the real core on PR by `core-compat.yml` (`tests/core_validation.rs`); targeted
//! invariants (e.g. inbound/routing shape) are covered by the unit tests below.

use std::collections::HashSet;

use serde_json::{Map, Value, json};

use crate::chain::chain_hops;
use crate::config_shared::{
    build_ws_path, normalize_cert_pin_hex, parse_pem_chain, split_delimited, split_list,
};
use crate::core::{core_conflict, rule_target_fallback, xray_builds, xray_tls_pin};
use crate::custom_sanitize::drop_pinned_allow_insecure;
use crate::custom_target::Target;
use crate::enums::CoreEngine;
use crate::enums::{Fingerprint, HeaderType, Security};
use crate::group_compile::{CompiledProxyGroup, CompiledProxyGroups, GroupBuildError};
use crate::mixins::{PinKind, Transport};
use crate::profile::{CustomOrigin, Profile, WG_DEFAULT_LOCAL_ADDRESS};
use crate::provider_graph::{ActiveOutbounds, compile_custom_profile};
use crate::proxy_group::{PROXY_GROUP_TAG_PREFIX, ProxyGroupMode};
use crate::state::{
    AdvancedSettings, DEFAULT_LOCAL_HTTP_PORT, DEFAULT_LOCAL_SOCKS_PORT, DEFAULT_REMOTE_DNS,
    FAKEIP_INET4_RANGE, RoutingRule, force_socks_port,
};

pub(crate) fn parse_json_safe(s: &str) -> Option<Value> {
    serde_json::from_str(s).ok()
}

/// The wire string of a serde enum (e.g. `Network::Ws` → `"ws"`).
fn wire<T: serde::Serialize>(v: &T) -> String {
    serde_json::to_value(v)
        .ok()
        .and_then(|x| x.as_str().map(str::to_string))
        .unwrap_or_default()
}

// ---------- outbound protocol builders ----------

fn build_outbound_base(p: &Profile) -> Option<Map<String, Value>> {
    let ep = p.endpoint();
    let map = match p {
        Profile::Vmess(v) => json!({
            "tag": "proxy", "protocol": "vmess",
            "settings": { "vnext": [{
                "address": v.endpoint.address, "port": v.endpoint.port,
                "users": [{ "id": v.uuid, "alterId": v.alter_id, "security": wire(&v.encryption) }],
            }]},
        }),
        Profile::Vless(v) => {
            let mut user = json!({
                "id": v.uuid,
                "encryption": if v.encryption.is_empty() { "none".to_string() } else { v.encryption.clone() },
            });
            if v.flow != crate::enums::Flow::Empty {
                user["flow"] = wire(&v.flow).into();
            }
            json!({
                "tag": "proxy", "protocol": "vless",
                "settings": { "vnext": [{ "address": v.endpoint.address, "port": v.endpoint.port, "users": [user] }]},
            })
        }
        Profile::Trojan(t) => {
            // Xray rejects any trojan `flow` ("Flow for Trojan" was removed), so a
            // link that carries one connects without it.
            let server = json!({ "address": t.endpoint.address, "port": t.endpoint.port, "password": t.password });
            json!({ "tag": "proxy", "protocol": "trojan", "settings": { "servers": [server] } })
        }
        Profile::Shadowsocks(ss) => json!({
            "tag": "proxy", "protocol": "shadowsocks",
            "settings": { "servers": [{ "address": ss.endpoint.address, "port": ss.endpoint.port, "method": wire(&ss.method), "password": ss.password }]},
        }),
        Profile::Socks(sk) => {
            let mut server = json!({ "address": sk.endpoint.address, "port": sk.endpoint.port });
            if !sk.username.is_empty() {
                server["users"] = json!([{ "user": sk.username, "pass": sk.password }]);
            }
            json!({ "tag": "proxy", "protocol": "socks", "settings": { "servers": [server] } })
        }
        Profile::Http(h) => {
            let mut server = json!({ "address": h.endpoint.address, "port": h.endpoint.port });
            if !h.username.is_empty() {
                server["users"] = json!([{ "user": h.username, "pass": h.password }]);
            }
            json!({ "tag": "proxy", "protocol": "http", "settings": { "servers": [server] } })
        }
        Profile::Wireguard(w) => return Some(build_wireguard_outbound(w)),
        Profile::Hysteria2(_) => return Some(build_hysteria2_outbound(p)),
        // tuic / anytls / naive / shadowtls / custom can't build on xray.
        _ => return None,
    };
    let _ = ep;
    map.as_object().cloned()
}

fn build_wireguard_outbound(w: &crate::profile::Wireguard) -> Map<String, Value> {
    let reserved: Vec<i64> = w.reserved.iter().map(|&b| b as i64).collect();
    let mut address = split_delimited(&w.local_address);
    if address.is_empty() {
        address.push(WG_DEFAULT_LOCAL_ADDRESS.to_string());
    }
    let mut settings = json!({
        "secretKey": w.secret_key,
        "address": address,
        "mtu": if w.mtu != 0 { w.mtu } else { 1420 },
    });
    if w.workers != 0 {
        settings["numWorkers"] = w.workers.into();
    }
    if !reserved.is_empty() {
        settings["reserved"] = reserved.into();
    }
    let mut peer = json!({
        "publicKey": w.peer_public_key,
        "endpoint": format!("{}:{}", crate::share::host_for_uri(&w.endpoint.address), w.endpoint.port),
        "allowedIPs": ["0.0.0.0/0", "::/0"],
    });
    if !w.pre_shared_key.is_empty() {
        peer["preSharedKey"] = w.pre_shared_key.clone().into();
    }
    if w.persistent_keepalive != 0 {
        peer["keepAlive"] = w.persistent_keepalive.into();
    }
    settings["peers"] = json!([peer]);
    json!({ "tag": "proxy", "protocol": "wireguard", "settings": settings })
        .as_object()
        .cloned()
        .unwrap()
}

fn build_hysteria2_outbound(p: &Profile) -> Map<String, Value> {
    let Profile::Hysteria2(h) = p else {
        unreachable!()
    };
    let mut quic = Map::new();
    if !h.ports.trim().is_empty() && h.ports.contains([':', '-', ',']) {
        let interval = h
            .hop_interval
            .parse::<f64>()
            .ok()
            .filter(|v| v.is_finite() && *v >= 5.0)
            .map(|v| {
                // Match JS Number→String (integers print without a decimal point).
                if v.fract() == 0.0 {
                    format!("{}", v as i64)
                } else {
                    format!("{v}")
                }
            })
            .unwrap_or_else(|| "30".to_string());
        quic.insert(
            "udpHop".into(),
            json!({ "ports": h.ports.replace(':', "-"), "interval": interval }),
        );
    }
    if h.up_mbps > 0 || h.down_mbps > 0 {
        quic.insert("congestion".into(), "brutal".into());
        if h.up_mbps > 0 {
            quic.insert("brutalUp".into(), format!("{}mbps", h.up_mbps).into());
        }
        if h.down_mbps > 0 {
            quic.insert("brutalDown".into(), format!("{}mbps", h.down_mbps).into());
        }
    } else {
        quic.insert("congestion".into(), "bbr".into());
    }
    let mut finalmask = json!({ "quicParams": quic });
    if h.obfs_type == crate::enums::Hysteria2Obfs::Salamander && !h.obfs_password.is_empty() {
        finalmask["udp"] =
            json!([{ "type": "salamander", "settings": { "password": h.obfs_password } }]);
    }
    // Xray 26.10 checks that the stream network is `hysteria`, not just that
    // `hysteriaSettings` is present.
    json!({
        "tag": "proxy", "protocol": "hysteria",
        "settings": { "version": 2, "address": h.endpoint.address, "port": h.endpoint.port },
        "streamSettings": {
            "network": "hysteria",
            "security": "tls",
            "sockopt": {},
            "tlsSettings": build_tls_security(p),
            "hysteriaSettings": { "version": 2, "auth": h.password },
            "finalmask": finalmask,
        },
    })
    .as_object()
    .cloned()
    .unwrap()
}

// ---------- stream settings builders ----------

pub fn xray_tls_server_name(p: &Profile) -> String {
    let Some(tls) = p.tls() else {
        return String::new();
    };
    let host = p
        .transport()
        .map(|t| t.host().to_string())
        .unwrap_or_default();
    let address = p.endpoint().map(|e| e.address.clone()).unwrap_or_default();
    let sni = tls.sni.trim();
    let host = host.trim();
    let address = address.trim();
    if !sni.is_empty() {
        sni.to_string()
    } else if !host.is_empty() {
        host.to_string()
    } else {
        address.to_string()
    }
}

fn build_tls_security(p: &Profile) -> Value {
    let tls = p.tls().unwrap();
    let server_name = xray_tls_server_name(p);
    let mut m = Map::new();
    m.insert("serverName".into(), server_name.into());
    if tls.fingerprint != Fingerprint::Empty {
        m.insert("fingerprint".into(), wire(&tls.fingerprint).into());
    }
    if !tls.alpn.is_empty() {
        m.insert("alpn".into(), tls.alpn.clone().into());
    }
    if !tls.tls_min_version.is_empty() {
        m.insert("minVersion".into(), tls.tls_min_version.clone().into());
    }
    if !tls.tls_max_version.is_empty() {
        m.insert("maxVersion".into(), tls.tls_max_version.clone().into());
    }
    if !tls.tls_cipher_suites.is_empty() {
        // xray takes the suites as a single delimited string.
        m.insert(
            "cipherSuites".into(),
            tls.tls_cipher_suites.join(",").into(),
        );
    }
    if !tls.tls_curve_preferences.is_empty() {
        m.insert(
            "curvePreferences".into(),
            tls.tls_curve_preferences.clone().into(),
        );
    }
    let certs: Vec<Value> = parse_pem_chain(&tls.cert)
        .map(|list| {
            list.iter()
                .map(|cert| {
                    let lines: Vec<String> = cert
                        .split('\n')
                        .map(|l| l.trim_end_matches('\r').to_string())
                        .filter(|l| !l.is_empty())
                        .collect();
                    json!({ "certificate": lines })
                })
                .collect()
        })
        .unwrap_or_default();
    let has_certs = !certs.is_empty();
    if has_certs {
        m.insert("certificates".into(), certs.into());
    }
    if tls.disable_system_root || has_certs {
        m.insert("disableSystemRoot".into(), true.into());
    }
    // Xray's `pinnedPeerCertSha256` matches the hash of a certificate in the chain,
    // never a public key, so an SPKI pin has no field here (see `core` selection).
    // It also takes hex, so a share link's base64 pin is rewritten; an unusable pin
    // never reaches here (`build_outbound` refuses the profile).
    if let Some((pin, PinKind::Cert)) = xray_tls_pin(p)
        && let Some(hex) = normalize_cert_pin_hex(pin)
    {
        m.insert("pinnedPeerCertSha256".into(), hex.into());
    }
    if !tls.ech.is_empty() {
        m.insert("echConfigList".into(), tls.ech.clone().into());
    }
    if !tls.vcn.is_empty() {
        m.insert("verifyPeerCertByName".into(), tls.vcn.clone().into());
    }
    if tls.reject_unknown_sni {
        m.insert("rejectUnknownSni".into(), true.into());
    }
    if tls.enable_session_resumption {
        m.insert("enableSessionResumption".into(), true.into());
    }
    Value::Object(m)
}

fn build_reality_security(p: &Profile) -> Value {
    let tls = p.tls().unwrap();
    let mut m = Map::new();
    m.insert("serverName".into(), tls.sni.trim().into());
    if tls.fingerprint != Fingerprint::Empty {
        m.insert("fingerprint".into(), wire(&tls.fingerprint).into());
    }
    m.insert("publicKey".into(), tls.public_key.clone().into());
    if !tls.short_id.is_empty() {
        m.insert("shortId".into(), tls.short_id.clone().into());
    }
    if !tls.spider_x.is_empty() {
        m.insert("spiderX".into(), tls.spider_x.clone().into());
    }
    if !tls.pqv.is_empty() {
        m.insert("mldsa65Verify".into(), tls.pqv.clone().into());
    }
    Value::Object(m)
}

/// `(transportKey, value)` for the profile's network, or `None`.
fn build_transport_setting(p: &Profile) -> Option<(&'static str, Value)> {
    let t = p.transport()?;
    let tls = p.tls();
    let sni = tls.map(|x| x.sni.clone()).unwrap_or_default();
    let host_or_sni = if t.host().is_empty() {
        sni.clone()
    } else {
        t.host().to_string()
    };
    match t {
        Transport::Ws(w) => {
            let path = build_ws_path(
                if w.path.is_empty() { "/" } else { &w.path },
                w.early_data,
                &w.early_data_header,
            );
            let mut v = json!({ "path": path, "host": host_or_sni });
            if w.heartbeat_period != 0 {
                v["heartbeatPeriod"] = w.heartbeat_period.into();
            }
            if w.accept_proxy_protocol {
                v["acceptProxyProtocol"] = true.into();
            }
            if !w.headers.is_empty() {
                v["header"] = json!(w.headers);
            }
            Some(("wsSettings", v))
        }
        Transport::Httpupgrade(h) => {
            let mut v = json!({ "path": if h.path.is_empty() { "/".into() } else { h.path.clone() }, "host": host_or_sni });
            if h.accept_proxy_protocol {
                v["acceptProxyProtocol"] = true.into();
            }
            if h.early_data != 0 {
                v["ed"] = h.early_data.into();
            }
            Some(("httpupgradeSettings", v))
        }
        Transport::Grpc(g) => {
            // The parser already folds the host/path fallbacks into authority and
            // service_name, so both are read straight here.
            let mut v = json!({
                "serviceName": g.service_name.clone(),
                "authority": g.authority.clone(),
            });
            if g.mode == "multi" {
                v["multiMode"] = true.into();
            }
            if g.idle_timeout != 0 {
                v["idle_timeout"] = g.idle_timeout.into();
            }
            if g.health_check_timeout != 0 {
                v["health_check_timeout"] = g.health_check_timeout.into();
            }
            if g.permit_without_stream {
                v["permit_without_stream"] = true.into();
            }
            if g.initial_window_size != 0 {
                // Xray's own config key carries the historical "windows" typo.
                v["initial_windows_size"] = g.initial_window_size.into();
            }
            if !g.user_agent.is_empty() {
                v["user_agent"] = g.user_agent.clone().into();
            }
            Some(("grpcSettings", v))
        }
        Transport::Xhttp(x) => {
            let mut v = json!({ "path": if x.path.is_empty() { "/".into() } else { x.path.clone() }, "host": host_or_sni });
            if !x.mode.is_empty() {
                v["mode"] = x.mode.clone().into();
            }
            if !x.extra.is_empty() {
                v["extra"] =
                    parse_json_safe(&x.extra).unwrap_or_else(|| Value::String(x.extra.clone()));
            }
            Some(("xhttpSettings", v))
        }
        Transport::Tcp(tc) => {
            if tc.header_type != HeaderType::Http {
                return None;
            }
            let headers = if tc.host.is_empty() {
                json!({})
            } else {
                json!({ "Host": split_delimited(&tc.host) })
            };
            Some((
                "tcpSettings",
                json!({ "header": { "type": "http", "request": { "path": [if tc.path.is_empty() { "/".into() } else { tc.path.clone() }], "headers": headers } } }),
            ))
        }
        Transport::Kcp(k) => {
            let mut v = Map::new();
            if k.mtu != 0 {
                v.insert("mtu".into(), k.mtu.into());
            }
            if k.tti != 0 {
                v.insert("tti".into(), k.tti.into());
            }
            if k.uplink != 0 {
                v.insert("uplinkCapacity".into(), k.uplink.into());
            }
            if k.downlink != 0 {
                v.insert("downlinkCapacity".into(), k.downlink.into());
            }
            if k.cwnd_multiplier != 0 {
                v.insert("cwndMultiplier".into(), k.cwnd_multiplier.into());
            }
            // Xray 26.10 rejects a maxSendingWindow below the MTU (it divides
            // down to a zero-packet window); leave those to the core default.
            let mtu = if k.mtu > 0 { k.mtu } else { 1350 };
            if k.max_sending_window >= mtu {
                v.insert("maxSendingWindow".into(), k.max_sending_window.into());
            }
            Some(("kcpSettings", Value::Object(v)))
        }
        Transport::H2(_) | Transport::Quic(_) => None,
    }
}

fn build_fragment_settings(s: &AdvancedSettings) -> Option<Value> {
    if !s.fragment {
        return None;
    }
    Some(json!({
        "packets": if s.fragment_packets.is_empty() { "tlshello".to_string() } else { s.fragment_packets.clone() },
        "length": s.fragment_length.clone().filter(|x| !x.is_empty()).unwrap_or_else(|| "50-100".into()),
        "delay": s.fragment_delay.clone().filter(|x| !x.is_empty()).unwrap_or_else(|| "10-20".into()),
    }))
}

fn build_mux_settings(p: &Profile, s: &AdvancedSettings) -> Option<Value> {
    if !p.mux_enabled() {
        return None;
    }
    let mut v = json!({
        "enabled": true,
        "concurrency": if s.mux_concurrency != 0 { s.mux_concurrency } else { 8 },
    });
    if let Some(xc) = s.mux_xudp_concurrency {
        v["xudpConcurrency"] = xc.into();
    }
    if let Some(x443) = s.mux_xudp443 {
        v["xudpProxyUDP443"] = wire(&x443).into();
    }
    Some(v)
}

fn empty_stream(p: &Profile) -> Map<String, Value> {
    let network = p
        .transport()
        .map(|t| wire(&t.network()))
        .unwrap_or_else(|| "tcp".into());
    let security = p
        .tls()
        .map(|x| wire(&x.security))
        .unwrap_or_else(|| "none".into());
    json!({ "network": network, "security": security, "sockopt": {} })
        .as_object()
        .cloned()
        .unwrap()
}

fn is_stream(p: &Profile) -> bool {
    p.transport().is_some()
}

/// Why xray can't build an outbound for `p`, for the error a refused build returns.
/// `core_conflict` speaks for a profile no core can run as configured; the rest are
/// profiles sing-box runs and xray doesn't.
fn xray_refusal(p: &Profile) -> String {
    if let Some(conflict) = core_conflict(p) {
        return conflict.to_string();
    }
    if let Some((_, PinKind::Spki)) = xray_tls_pin(p) {
        return "the pinned hash is a certificate public key, which only sing-box checks: \
                pin the certificate itself (SHA-256) instead, or run the profile on sing-box"
            .to_string();
    }
    if let Some((_, PinKind::LeafCert)) = xray_tls_pin(p) {
        return "the pinned hash is a leaf certificate pin, which only sing-box checks: \
                pin the certificate itself (SHA-256) instead, or run the profile on sing-box"
            .to_string();
    }
    format!("{:?} requires sing-box", p.protocol())
}

/// Build the outbound `proxy` object for a profile (None if it can't run on xray).
fn build_outbound(p: &Profile, s: &AdvancedSettings) -> Option<Value> {
    if !xray_builds(p) {
        return None;
    }
    let mut outbound = build_outbound_base(p)?;
    // hysteria2 already carries complete streamSettings.
    if matches!(p, Profile::Hysteria2(_)) {
        return Some(Value::Object(outbound));
    }

    // TLS / Reality apply to stream protocols and http.
    if let Some(tls) = p.tls() {
        if tls.security == Security::Tls {
            let mut stream = outbound
                .get("streamSettings")
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_else(|| empty_stream(p));
            stream.insert("tlsSettings".into(), build_tls_security(p));
            outbound.insert("streamSettings".into(), Value::Object(stream));
        } else if tls.security == Security::Reality {
            let mut stream = outbound
                .get("streamSettings")
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_else(|| empty_stream(p));
            stream.insert("realitySettings".into(), build_reality_security(p));
            outbound.insert("streamSettings".into(), Value::Object(stream));
        }
    }

    // Transport + fragment + mux apply to stream protocols only.
    if is_stream(p) {
        let mut stream = outbound
            .get("streamSettings")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_else(|| empty_stream(p));
        stream.insert(
            "network".into(),
            wire(&p.transport().unwrap().network()).into(),
        );
        if let Some((key, value)) = build_transport_setting(p) {
            stream.insert(key.into(), value);
        }
        if let Some(fragment) = build_fragment_settings(s) {
            let mut finalmask = stream
                .get("finalmask")
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_default();
            finalmask.insert(
                "tcp".into(),
                json!([{ "type": "fragment", "settings": fragment }]),
            );
            stream.insert("finalmask".into(), Value::Object(finalmask));
        }
        outbound.insert("streamSettings".into(), Value::Object(stream));

        if let Some(mux) = build_mux_settings(p, s) {
            outbound.insert("mux".into(), mux);
        }
    }

    Some(Value::Object(outbound))
}

// ---------- routing / dns / rules ----------

const SPECIAL_OUTBOUND_TAGS: [&str; 3] = ["proxy", "direct", "block"];
const DNS_OUT: &str = "dns-out";

/// The field-rule keys Xray matches on (`RawFieldRule` in Xray's
/// infra/conf/router.go; `domains` is a distinct key there that Xray folds
/// into the same domain list, not an alias). Xray refuses to start on a rule
/// with none of them set: "this rule has no effective fields".
pub const XRAY_RULE_CONDITIONS: [&str; 17] = [
    "domain",
    "domains",
    "ip",
    "port",
    "network",
    "sourceIP",
    "source",
    "sourcePort",
    "user",
    "vlessRoute",
    "inboundTag",
    "protocol",
    "attrs",
    "localIP",
    "localPort",
    "process",
    "localOS",
];

/// Whether an Xray field rule has a condition Xray accepts.
pub fn xray_rule_has_condition(rule: &Map<String, Value>) -> bool {
    let set = |v: &Value| match v {
        Value::Null => false,
        Value::String(s) => !s.trim().is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
        _ => true,
    };
    XRAY_RULE_CONDITIONS
        .iter()
        .any(|k| rule.get(*k).is_some_and(set))
}

/// `None` when the rule names domains or IPs but every entry is blank or a `#`
/// comment: left with its port or network alone it would match far more.
fn build_rule_object(
    rule: &RoutingRule,
    resolve: &dyn Fn(&str) -> String,
    resolve_balancer: &dyn Fn(&str) -> Option<String>,
) -> Option<Value> {
    let mut m = Map::new();
    m.insert("type".into(), "field".into());
    for (key, list) in [("domain", &rule.domain), ("ip", &rule.ip)] {
        let Some(list) = list.as_ref().filter(|l| !l.is_empty()) else {
            continue;
        };
        let kept: Vec<&str> = list
            .iter()
            .map(|e| e.trim())
            .filter(|e| !e.is_empty() && !e.starts_with('#'))
            .collect();
        if kept.is_empty() {
            return None;
        }
        m.insert(key.into(), json!(kept));
    }
    if let Some(port) = &rule.port
        && !port.is_empty()
    {
        m.insert("port".into(), port.clone().into());
    }
    if let Some(net) = &rule.network {
        m.insert("network".into(), wire(net).into());
    }
    if let Some(proto) = &rule.protocol
        && !proto.is_empty()
    {
        m.insert("protocol".into(), json!(proto));
    }
    if let Some(process) = &rule.process
        && !process.is_empty()
    {
        m.insert("process".into(), json!(process));
    }
    if let Some(source) = &rule.source_ip
        && !source.is_empty()
    {
        m.insert("sourceIP".into(), json!(source));
    }
    // A group target is a balancer, named by `balancerTag`; Xray rules carry
    // exactly one of the two tags. The effective typed target renders, not
    // the legacy string (a restored rule may carry only the typed form).
    let effective = rule.route_target().legacy_tag();
    if let Some(balancer) = resolve_balancer(&effective) {
        m.insert("balancerTag".into(), balancer.into());
    } else {
        m.insert("outboundTag".into(), resolve(&effective).into());
    }
    Some(Value::Object(m))
}

struct ProfileOutbounds {
    outbounds: Vec<Value>,
    resolved: std::collections::HashMap<String, String>,
    /// Emitted outbound tag → profile id it was built for (group member tags
    /// are namespaced, so chain attachment cannot look the profile up by tag).
    by_tag: std::collections::HashMap<String, String>,
}

fn build_profile_outbounds(
    active: Option<&Profile>,
    s: &AdvancedSettings,
    routing_rules: &[RoutingRule],
    profiles: &[Profile],
    proxy_groups: Option<&CompiledProxyGroups>,
) -> Result<ProfileOutbounds, String> {
    let mut resolved = std::collections::HashMap::new();
    let mut by_tag: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    let mut outbounds = Vec::new();
    if s.routing_mode == crate::state::RoutingMode::Rules {
        let mut referenced: Vec<String> = Vec::new();
        for r in routing_rules {
            // The effective typed target renders, not the legacy projection:
            // a restored rule can carry a typed group/profile target with an
            // empty or stale legacy string.
            let effective = r.route_target().legacy_tag();
            if r.enabled
                && !SPECIAL_OUTBOUND_TAGS.contains(&effective.as_str())
                && !referenced.contains(&effective)
            {
                referenced.push(effective);
            }
        }
        for id in referenced {
            if active.is_some_and(|p| p.meta().id == id) {
                resolved.insert(id, "proxy".to_string());
                continue;
            }
            // A compiled group's legacy tag is not a profile target: its
            // members build below and rules name the balancer instead. A
            // profile literally named `group:<id>` keeps profile meaning.
            let profile_exists = profiles.iter().any(|p| p.meta().id == id);
            if !profile_exists
                && let Some(plan) = proxy_groups
                && let Some(group_id) = id.strip_prefix(PROXY_GROUP_TAG_PREFIX)
                && plan.by_id(group_id).is_some()
            {
                continue;
            }
            // A compiled member builds below under its namespaced tag; a
            // direct rule target naming the same profile resolves to it.
            if let Some(plan) = proxy_groups
                && plan
                    .groups
                    .iter()
                    .flat_map(|g| g.members.iter())
                    .any(|m| m.profile_id == id)
            {
                continue;
            }
            match profiles.iter().find(|p| p.meta().id == id) {
                Some(profile)
                    if rule_target_fallback(profile, CoreEngine::Xray, profiles).is_none() =>
                {
                    match build_outbound(profile, s) {
                        Some(mut ob) => {
                            if let Some(obj) = ob.as_object_mut() {
                                obj.insert("tag".into(), id.clone().into());
                            }
                            outbounds.push(ob);
                            by_tag.insert(id.clone(), id.clone());
                            resolved.insert(id.clone(), id);
                        }
                        None => {
                            resolved.insert(id, "proxy".to_string());
                        }
                    }
                }
                _ => {
                    resolved.insert(id, "proxy".to_string());
                }
            }
        }
    }
    // Group members build under their namespaced member tag (the balancer
    // selector cannot use raw profile ids — Xray matches selectors by
    // prefix). Unlike a rule target (which keeps the legacy proxy
    // fallback), a compiled member that cannot build fails closed.
    if let Some(plan) = proxy_groups {
        for member in plan.groups.iter().flat_map(|g| g.members.iter()) {
            let pid = member.profile_id.as_str();
            if active.is_some_and(|p| p.meta().id == pid) || resolved.contains_key(pid) {
                continue;
            }
            let Some(profile) = profiles.iter().find(|p| p.meta().id == pid) else {
                continue;
            };
            let mut ob = build_outbound(profile, s).ok_or_else(|| {
                format!(
                    "proxy group member \"{}\": {}",
                    profile.meta().remarks,
                    xray_refusal(profile)
                )
            })?;
            if let Some(obj) = ob.as_object_mut() {
                obj.insert("tag".into(), member.tag.clone().into());
            }
            outbounds.push(ob);
            by_tag.insert(member.tag.clone(), pid.to_string());
            resolved.insert(pid.to_string(), member.tag.clone());
        }
    }
    Ok(ProfileOutbounds {
        outbounds,
        resolved,
        by_tag,
    })
}

/// Make `ob` dial its server through the outbound tagged `via`.
fn set_dialer_proxy(ob: &mut Value, via: &str) {
    let stream = ob
        .as_object_mut()
        .expect("outbound is an object")
        .entry("streamSettings")
        .or_insert_with(|| json!({}));
    let sockopt = stream
        .as_object_mut()
        .expect("streamSettings is an object")
        .entry("sockopt")
        .or_insert_with(|| json!({}));
    sockopt["dialerProxy"] = via.into();
}

/// Chain the outbound built for `p` to its hops ([`chain_hops`]): `ob` dials
/// through the first hop, each hop through the next, and every hop not yet in the
/// config is appended to `outbounds`, tagged by `tag_for` (the profile id,
/// except group members, whose outbound already exists under its namespaced
/// member tag — `emitted` holds the tags already present).
fn attach_chain(
    p: &Profile,
    ob: &mut Value,
    s: &AdvancedSettings,
    profiles: &[Profile],
    outbounds: &mut Vec<Value>,
    emitted: &mut HashSet<String>,
    tag_for: &dyn Fn(&str) -> String,
) -> Result<(), String> {
    let hops = chain_hops(p, profiles)?;
    let Some(first) = hops.first() else {
        return Ok(());
    };
    set_dialer_proxy(ob, &tag_for(&first.meta().id));
    for (i, hop) in hops.iter().enumerate() {
        let tag = tag_for(&hop.meta().id);
        if !emitted.insert(tag.clone()) {
            continue;
        }
        let mut hop_ob = build_outbound(hop, s).ok_or_else(|| {
            format!(
                "proxy chain hop \"{}\": {}",
                hop.meta().remarks,
                xray_refusal(hop)
            )
        })?;
        hop_ob["tag"] = tag.as_str().into();
        if let Some(next) = hops.get(i + 1) {
            set_dialer_proxy(&mut hop_ob, &tag_for(&next.meta().id));
        }
        outbounds.push(hop_ob);
    }
    Ok(())
}

fn parse_hosts(v: &str) -> Option<Value> {
    if v.trim().is_empty() {
        return None;
    }
    if let Some(Value::Object(o)) = parse_json_safe(v.trim()) {
        return Some(Value::Object(o));
    }
    let mut out = Map::new();
    for line in v.split('\n') {
        let mut parts = line.splitn(2, '=');
        let host = parts.next().unwrap_or("").trim();
        let ip = parts.next().unwrap_or("").trim();
        if !host.is_empty() && !ip.is_empty() {
            out.insert(host.to_string(), ip.to_string().into());
        }
    }
    if out.is_empty() {
        None
    } else {
        Some(Value::Object(out))
    }
}

fn build_dns(s: &AdvancedSettings) -> Value {
    let remote = split_list(s.remote_dns.as_deref().unwrap_or(""), &DEFAULT_REMOTE_DNS);
    let mut servers: Vec<Value> = remote.into_iter().map(Value::from).collect();
    if s.fake_dns {
        servers.insert(
            0,
            json!({ "address": "fakeip", "domains": ["regexp:.+"], "expectIPs": ["geoip:!private"] }),
        );
    }
    let query_strategy = if s.ipv6_enabled.unwrap_or(false) {
        "UseIP"
    } else {
        "UseIPv4"
    };
    let mut m = json!({ "servers": servers, "queryStrategy": query_strategy });
    if let Some(hosts) = parse_hosts(s.dns_hosts.as_deref().unwrap_or("")) {
        m["hosts"] = hosts;
    }
    m
}

/// One compiled group as an Xray routing balancer. Manual is a plain
/// round-robin over the full member set: the selected member is *not*
/// encoded by ordering or a pinned pick, because the runtime stage applies
/// and verifies it against the live balancer instead — the semantic config
/// must not change when only the selection does. Auto rides the shared
/// observatory's latency picks via `leastPing`.
/// Member outbound tags as a balancer or observatory must name them: always
/// the namespaced member tag. The active member additionally rides the
/// shared `proxy` outbound as the launch root, but naming `proxy` here would
/// prefix-match unrelated outbounds (`proxy-backup`, …) in Xray selectors —
/// the rooted builder emits the active member under its member tag too.
fn group_member_tags(group: &CompiledProxyGroup, _active_id: Option<&str>) -> Vec<String> {
    let mut seen_pids: HashSet<&str> = HashSet::new();
    let mut tags: Vec<String> = Vec::new();
    for member in &group.members {
        if !seen_pids.insert(member.profile_id.as_str()) {
            continue;
        }
        tags.push(member.tag.clone());
    }
    tags
}

fn group_balancer(group: &CompiledProxyGroup, active_id: Option<&str>) -> Value {
    let mut balancer = json!({
        "tag": group.tag,
        "selector": group_member_tags(group, active_id),
        "strategy": {
            "type": match group.mode {
                ProxyGroupMode::Manual => "roundRobin",
                ProxyGroupMode::AutoLatency => "leastPing",
            },
        },
    });
    // `leastPing` has no pick until the observatory sees an alive member.
    // Name the blackhole outbound explicitly: with nothing alive the
    // balancer fails closed into `block`, never into a silent direct or
    // proxy/member fallback. Manual round-robin always has a pick and
    // deliberately carries no fallback (one would make Xray health-filter
    // its members, which a manual selection must not do).
    if group.mode == ProxyGroupMode::AutoLatency {
        balancer["fallbackTag"] = "block".into();
    }
    balancer
}

/// `provider_rules` (internal context and loopback rules) precede user rules so
/// internal transitions stay inside the provider connection graph.
fn build_routing(
    s: &AdvancedSettings,
    dns_outbound_tag: &str,
    routing_rules: &[RoutingRule],
    resolve: &dyn Fn(&str) -> String,
    resolve_balancer: &dyn Fn(&str) -> Option<String>,
    provider_rules: &[Value],
) -> Value {
    let domain_strategy = wire(&s.domain_strategy);
    // Bypass-geo rule for the always-on `force-in` inbound — pushed first so traffic
    // arriving there reaches `proxy` ahead of the geo/user rules.
    let force_rule = json!({ "type": "field", "inboundTag": ["force-in"], "network": "tcp,udp", "outboundTag": "proxy" });
    let dns_rule = json!({ "type": "field", "inboundTag": ["socks-in", "http-in"], "port": 53, "outboundTag": dns_outbound_tag });
    let final_rule = json!({ "type": "field", "inboundTag": ["socks-in", "http-in"], "network": "tcp,udp", "outboundTag": "proxy" });

    let mut prefix_rules = vec![force_rule];
    prefix_rules.extend(provider_rules.iter().cloned());
    prefix_rules.push(dns_rule);

    if s.routing_mode == crate::state::RoutingMode::Rules && !routing_rules.is_empty() {
        let mut rules: Vec<Value> = prefix_rules;
        // xray can't tell which Android package opened a connection. Dropping just
        // the package condition would widen the rule to every app, so a rule that
        // names packages is left out on xray entirely.
        // A rule left with no condition matches nothing here and stops Xray.
        rules.extend(
            routing_rules
                .iter()
                .filter(|r| r.enabled && r.package_name.as_ref().is_none_or(Vec::is_empty))
                .filter_map(|r| build_rule_object(r, resolve, resolve_balancer))
                .filter(|r| r.as_object().is_some_and(xray_rule_has_condition)),
        );
        rules.push(final_rule);
        return json!({ "domainStrategy": domain_strategy, "rules": rules });
    }

    if s.routing_mode == crate::state::RoutingMode::Custom
        && let Some(cr) = s.custom_routing.as_deref().filter(|x| !x.trim().is_empty())
        && let Some(Value::Array(parsed)) = parse_json_safe(cr)
    {
        let mut rules: Vec<Value> = prefix_rules;
        rules.extend(
            parsed
                .into_iter()
                .filter(|r| r.as_object().is_none_or(xray_rule_has_condition)),
        );
        rules.push(final_rule);
        return json!({ "domainStrategy": domain_strategy, "rules": rules });
    }

    let mut rules: Vec<Value> = prefix_rules;
    if s.fake_dns {
        rules.push(json!({ "type": "field", "ip": [FAKEIP_INET4_RANGE], "outboundTag": "proxy" }));
    }
    rules.push(final_rule);
    json!({ "domainStrategy": domain_strategy, "rules": rules })
}

/// A probe's test-core config, and the `proxy` target it was built around.
pub struct ProbeConfig {
    pub config: Value,
    pub target: Target,
}

/// Whether a build is the config Kasumi launches or a probe's test core.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum BuildKind {
    Runtime,
    Probe,
}

/// What an Xray launch routes to by default: one profile, or a compiled
/// proxy group behind the loopback `proxy` alias.
pub enum XrayRoot<'a> {
    Profile(&'a Profile),
    Group(&'a CompiledProxyGroup),
}

/// Build the full Xray config object from a profile + settings.
pub fn build_xray_config(
    p: &Profile,
    s: &AdvancedSettings,
    routing_rules: &[RoutingRule],
    profiles: &[Profile],
) -> Result<Value, String> {
    build_xray_config_grouped(XrayRoot::Profile(p), s, routing_rules, profiles, None)
}

/// [`build_xray_config`] with a compiled proxy-group plan: a group root, and
/// balancers for the groups the routing rules target.
pub fn build_xray_config_grouped(
    root: XrayRoot,
    s: &AdvancedSettings,
    routing_rules: &[RoutingRule],
    profiles: &[Profile],
    proxy_groups: Option<&CompiledProxyGroups>,
) -> Result<Value, String> {
    // Structured rules are only consumed in Rules mode (see core_config.rs);
    // the user-Custom raw path returns its config without reading them.
    let user_custom = matches!(
        &root,
        XrayRoot::Profile(Profile::Custom(c)) if c.origin == CustomOrigin::User
    );
    if s.routing_mode == crate::state::RoutingMode::Rules && !user_custom {
        crate::group_compile::ensure_rules_compiled(routing_rules, proxy_groups, CoreEngine::Xray)
            .map_err(|e| e.to_string())?;
    }
    if let XrayRoot::Group(group) = &root
        && proxy_groups.is_none_or(|plan| plan.by_id(&group.id).is_none())
    {
        return Err(GroupBuildError::MissingGroup {
            id: group.id.clone(),
            context: "active target".into(),
        }
        .to_string());
    }
    build_config(
        root,
        s,
        routing_rules,
        profiles,
        BuildKind::Runtime,
        proxy_groups,
    )
    .map(|(config, _)| config)
}

/// Build the config a probe's test core runs: Kasumi's inbounds on the leased
/// ports and the profile's default path, without the user's routing and without a
/// provider's conditional rules. Identical to [`build_xray_config`] for a typed
/// profile; a custom one runs the sanitised view of itself, so the probe measures
/// the path Kasumi will really send traffic through.
pub fn build_xray_probe_config(
    p: &Profile,
    s: &AdvancedSettings,
    profiles: &[Profile],
) -> Result<ProbeConfig, String> {
    let (config, target) = build_config(
        XrayRoot::Profile(p),
        s,
        &[],
        profiles,
        BuildKind::Probe,
        None,
    )?;
    Ok(ProbeConfig { config, target })
}

fn build_config(
    root: XrayRoot,
    s: &AdvancedSettings,
    routing_rules: &[RoutingRule],
    profiles: &[Profile],
    kind: BuildKind,
    proxy_groups: Option<&CompiledProxyGroups>,
) -> Result<(Value, Target), String> {
    let profile_root = match &root {
        XrayRoot::Profile(p) => Some(*p),
        XrayRoot::Group(_) => None,
    };
    let active_id = profile_root.map(|p| p.meta().id.as_str());
    if let Some(Profile::Custom(_)) = profile_root
        && let Some(c) = core_conflict(profile_root.expect("checked above"))
    {
        return Err(c.to_string());
    }
    // A user's own config runs as written: nothing it says may be rewritten.
    if let Some(Profile::Custom(c)) = profile_root
        && kind == BuildKind::Runtime
        && c.origin == CustomOrigin::User
    {
        return match parse_json_safe(&c.raw) {
            Some(mut v @ Value::Object(_)) => {
                // Runs as written, but for the key xray refuses that a pin makes moot.
                drop_pinned_allow_insecure(&mut v, "", &mut Vec::new());
                Ok((v, Target::Outbound("proxy".into())))
            }
            _ => Err("custom profile contains invalid JSON".to_string()),
        };
    }
    if matches!(profile_root, Some(Profile::Custom(_)))
        && proxy_groups.is_some_and(|plan| !plan.is_empty())
    {
        return Err("proxy groups can't be combined with a custom profile launch".to_string());
    }
    let provider = match profile_root {
        // Sanitised on every build, not only at import: stored state can be edited.
        Some(Profile::Custom(c)) => compile_custom_profile(c, profiles, kind)?,
        Some(p) => ActiveOutbounds {
            outbounds: vec![build_outbound(p, s).ok_or_else(|| xray_refusal(p))?],
            rules: Vec::new(),
            balancers: Vec::new(),
            target: Target::Outbound("proxy".into()),
            observatory: None,
            burst_observatory: None,
        },
        None => {
            // The root group rides the provider-linker shape: a loopback
            // `proxy` alias re-enters routing at `proxy-select`, where one
            // rule hands off to the group's balancer. Every rule the builder
            // emits against `proxy` (final, force-in, fakeip) keeps working
            // unchanged, and a Manual switch later only retargets that one
            // balancer — the rule set is never rewritten.
            let group = match &root {
                XrayRoot::Group(g) => *g,
                XrayRoot::Profile(_) => unreachable!("profile root handled above"),
            };
            let mut head = vec![json!({
                "tag": "proxy",
                "protocol": "loopback",
                "settings": { "inboundTag": "proxy-select" },
            })];
            let mut seen_pids: HashSet<&str> = HashSet::new();
            for member in &group.members {
                if !seen_pids.insert(member.profile_id.as_str()) {
                    continue;
                }
                let mp = profiles
                    .iter()
                    .find(|x| x.meta().id == member.profile_id)
                    .ok_or_else(|| {
                        GroupBuildError::UnavailableMember {
                            id: group.id.clone(),
                            member_key: member.key.clone(),
                        }
                        .to_string()
                    })?;
                let mut ob = build_outbound(mp, s).ok_or_else(|| xray_refusal(mp))?;
                ob["tag"] = member.tag.clone().into();
                head.push(ob);
            }
            ActiveOutbounds {
                outbounds: head,
                rules: vec![json!({
                    "type": "field",
                    "inboundTag": ["proxy-select"],
                    "network": "tcp,udp",
                    "balancerTag": group.tag,
                })],
                balancers: vec![group_balancer(group, None)],
                target: Target::Balancer {
                    tag: group.tag.clone(),
                    members: group
                        .member_tags()
                        .into_iter()
                        .map(str::to_string)
                        .collect(),
                },
                observatory: None,
                burst_observatory: None,
            }
        }
    };
    let mut po = build_profile_outbounds(profile_root, s, routing_rules, profiles, proxy_groups)?;
    let resolve = |tag: &str| -> String {
        if SPECIAL_OUTBOUND_TAGS.contains(&tag) {
            tag.to_string()
        } else {
            po.resolved
                .get(tag)
                .cloned()
                .unwrap_or_else(|| "proxy".into())
        }
    };
    // A group legacy tag resolves to its balancer (a profile literally named
    // `group:<id>` keeps the profile meaning, as in the sing-box builder).
    let resolve_balancer = |tag: &str| -> Option<String> {
        let plan = proxy_groups?;
        if profiles.iter().any(|p| p.meta().id == tag) {
            return None;
        }
        let group_id = tag.strip_prefix(PROXY_GROUP_TAG_PREFIX)?;
        plan.tag_for(group_id).map(str::to_string)
    };

    let socks_port = s.local_socks_port.unwrap_or(DEFAULT_LOCAL_SOCKS_PORT);
    let http_port = s.local_http_port.unwrap_or(DEFAULT_LOCAL_HTTP_PORT);
    let force_port = force_socks_port(socks_port, http_port);
    let dns_outbound_tag = if s.dns_via_proxy { "proxy" } else { "direct" };
    let listen = if kind != BuildKind::Probe && s.allow_non_localhost {
        "0.0.0.0"
    } else {
        "127.0.0.1"
    };
    let log_level = s
        .log_level
        .map(|l| wire(&l))
        .unwrap_or_else(|| "warning".into());

    // Optional auth on the user-facing socks/http inbound (Settings →
    // socksUsername/socksPassword, both required). xray gates socks behind
    // `auth: "password"` + `accounts`; http just takes `accounts`.
    let socks_auth = if kind == BuildKind::Probe {
        None
    } else {
        s.socks_username
            .as_deref()
            .filter(|u| !u.is_empty())
            .zip(s.socks_password.as_deref().filter(|p| !p.is_empty()))
    };
    let socks_settings = match socks_auth {
        Some((u, p)) => {
            json!({ "auth": "password", "accounts": [{ "user": u, "pass": p }], "udp": true })
        }
        None => json!({ "auth": "noauth", "udp": true }),
    };
    let http_settings = match socks_auth {
        Some((u, p)) => {
            json!({ "allowTransparent": false, "accounts": [{ "user": u, "pass": p }] })
        }
        None => json!({ "allowTransparent": false }),
    };

    let mut inbounds = vec![
        json!({
            "tag": "socks-in", "port": socks_port, "listen": listen, "protocol": "socks",
            "settings": socks_settings,
            "sniffing": { "enabled": s.domain_sniffing, "destOverride": ["http", "tls", "quic"], "routeOnly": s.route_only },
        }),
        json!({
            "tag": "http-in", "port": http_port, "listen": listen, "protocol": "http",
            "settings": http_settings,
        }),
    ];
    // Always-on bypass-geo inbound: routes straight to `proxy` (see `force_rule`),
    // used by the app's own fetches and per-app force-proxy. Localhost-only and
    // noauth regardless of `allow_non_localhost` — it must never be reachable off-box.
    inbounds.push(json!({
        "tag": "force-in", "port": force_port, "listen": "127.0.0.1", "protocol": "socks",
        "settings": { "auth": "noauth", "udp": true },
    }));

    let ActiveOutbounds {
        outbounds: mut head,
        rules: provider_rules,
        mut balancers,
        target,
        observatory: provider_observatory,
        burst_observatory,
    } = provider;
    // Non-root compiled groups join the provider's own balancers; the root
    // group's balancer already rides in `provider` above.
    if let Some(plan) = proxy_groups {
        let root_id = match &root {
            XrayRoot::Group(g) => Some(g.id.as_str()),
            XrayRoot::Profile(_) => None,
        };
        for group in &plan.groups {
            if Some(group.id.as_str()) != root_id {
                balancers.push(group_balancer(group, active_id));
            }
        }
    }
    // One shared observatory probes every AutoLatency member; a provider
    // config's own observatory can't coexist with it (custom roots reject
    // groups above, so this only guards a hand-built plan).
    let observatory = match (
        provider_observatory,
        proxy_groups.and_then(|p| p.shared_probe_options()),
    ) {
        (None, Some((url, interval))) => {
            // Subjects name emitted outbounds: the active member rides the
            // shared `proxy` outbound, like in the balancer selector.
            let plan = proxy_groups.expect("shared probe options imply a plan");
            let mut seen: HashSet<String> = HashSet::new();
            let mut subjects: Vec<String> = Vec::new();
            for group in &plan.groups {
                if group.mode == ProxyGroupMode::AutoLatency {
                    for tag in group_member_tags(group, active_id) {
                        if seen.insert(tag.clone()) {
                            subjects.push(tag);
                        }
                    }
                }
            }
            Some(json!({
                "subjectSelector": subjects,
                "probeURL": url,
                "probeInterval": format!("{}s", interval.as_secs()),
            }))
        }
        (Some(_), Some(_)) => {
            return Err("proxy groups can't be combined with a provider observatory".to_string());
        }
        (obs, None) => obs,
    };
    let mut targets = po.outbounds.clone();
    // The active member also rides under its namespaced member tag (a clone
    // of the shared `proxy` outbound): balancer selectors and observatory
    // subjects name member tags only, since a bare `proxy` selector entry
    // prefix-matches unrelated outbounds like `proxy-backup`.
    if let (Some(plan), Some(active_pid)) = (proxy_groups, active_id) {
        let proxy_ob = targets
            .iter()
            .chain(head.iter())
            .find(|o| o["tag"] == "proxy")
            .cloned();
        if let Some(proxy_ob) = proxy_ob {
            for group in &plan.groups {
                for member in &group.members {
                    if member.profile_id == active_pid
                        && !targets
                            .iter()
                            .any(|o| o["tag"].as_str() == Some(member.tag.as_str()))
                    {
                        let mut dup = proxy_ob.clone();
                        if let Some(obj) = dup.as_object_mut() {
                            obj.insert("tag".into(), member.tag.clone().into());
                        }
                        // Register the clone so the chain pass below attaches
                        // the active profile's hop to it like any member tag.
                        po.by_tag.insert(member.tag.clone(), active_pid.to_string());
                        targets.push(dup);
                    }
                }
            }
        }
    }
    // Root-group members already ride in `head`; drop their duplicates from
    // the rule-target outbounds so each tag is emitted once.
    if matches!(root, XrayRoot::Group(_)) {
        let head_tags: HashSet<String> = head
            .iter()
            .filter_map(|o| o["tag"].as_str().map(str::to_string))
            .collect();
        targets.retain(|o| o["tag"].as_str().is_none_or(|tag| !head_tags.contains(tag)));
    }
    let mut hops: Vec<Value> = Vec::new();
    let mut emitted: HashSet<String> = targets
        .iter()
        .filter_map(|o| o["tag"].as_str().map(str::to_string))
        .collect();
    // Member outbounds already in `head` count as emitted: a member that is
    // another member's hop must not be built a second time under a new tag.
    if matches!(root, XrayRoot::Group(_)) {
        emitted.extend(
            head.iter()
                .filter_map(|o| o["tag"].as_str().map(str::to_string)),
        );
    }
    // Hops dial their profile's emitted outbound: the namespaced member tag
    // for group members, the profile id otherwise.
    let member_tag_map: std::collections::HashMap<String, String> = proxy_groups
        .map(|plan| {
            plan.groups
                .iter()
                .flat_map(|g| g.members.iter())
                .map(|m| (m.profile_id.clone(), m.tag.clone()))
                .collect()
        })
        .unwrap_or_default();
    let tag_for = |pid: &str| -> String {
        member_tag_map
            .get(pid)
            .cloned()
            .unwrap_or_else(|| pid.to_string())
    };
    match &root {
        XrayRoot::Profile(p) => {
            for entry in chain_entries(&head, &target)? {
                attach_chain(
                    p,
                    &mut head[entry],
                    s,
                    profiles,
                    &mut hops,
                    &mut emitted,
                    &tag_for,
                )?;
            }
        }
        XrayRoot::Group(group) => {
            // Each member's own `via` chain attaches to its own outbound;
            // hops shared between members are emitted once.
            let mut seen_pids: HashSet<&str> = HashSet::new();
            for member in &group.members {
                if !seen_pids.insert(member.profile_id.as_str()) {
                    continue;
                }
                let Some(at) = head
                    .iter()
                    .position(|o| o["tag"].as_str() == Some(member.tag.as_str()))
                else {
                    continue;
                };
                let Some(mp) = profiles.iter().find(|x| x.meta().id == member.profile_id) else {
                    continue;
                };
                attach_chain(
                    mp,
                    &mut head[at],
                    s,
                    profiles,
                    &mut hops,
                    &mut emitted,
                    &tag_for,
                )?;
            }
        }
    }
    for target in &mut targets {
        let tag = target["tag"].as_str().unwrap_or_default().to_string();
        let pid = po.by_tag.get(&tag).cloned().unwrap_or(tag);
        if let Some(tp) = profiles.iter().find(|x| x.meta().id == pid) {
            attach_chain(tp, target, s, profiles, &mut hops, &mut emitted, &tag_for)?;
        }
    }

    let mut outbounds = head;
    outbounds.extend(targets);
    outbounds.extend(hops);
    outbounds.push(json!({ "protocol": "freedom", "tag": "direct" }));
    outbounds.push(json!({ "protocol": "blackhole", "tag": "block" }));

    let mut routing = build_routing(
        s,
        dns_outbound_tag,
        routing_rules,
        &resolve,
        &resolve_balancer,
        &provider_rules,
    );
    if !balancers.is_empty() {
        routing["balancers"] = balancers.into();
    }
    let mut config = json!({
        "log": { "loglevel": log_level },
        "dns": build_dns(s),
        "inbounds": inbounds,
        "outbounds": outbounds,
        "routing": routing,
    });
    if let Some(obs) = observatory {
        config["observatory"] = obs;
    }
    if let Some(bobs) = burst_observatory {
        config["burstObservatory"] = bobs;
    }
    Ok((config, target))
}

/// Where a profile's own `via` chain attaches: the outbound(s) whose socket
/// reaches the provider's servers. A balancer has one entry per member, since the
/// alias itself dials nothing; [`attach_chain`] keeps the hops unique across them.
fn chain_entries(head: &[Value], target: &Target) -> Result<Vec<usize>, String> {
    match target {
        Target::Outbound(_) => {
            let at = head
                .iter()
                .position(|o| o["tag"].as_str() == Some("proxy"))
                .unwrap_or(0);
            Ok(vec![direct_dialer(head, at)?])
        }
        Target::Balancer { members, .. } => {
            let mut entries: Vec<usize> = Vec::new();
            for member in members {
                let Some(at) = head
                    .iter()
                    .position(|o| o["tag"].as_str() == Some(member.as_str()))
                else {
                    continue;
                };
                let dialer = direct_dialer(head, at)?;
                if !entries.contains(&dialer) {
                    entries.push(dialer);
                }
            }
            Ok(entries)
        }
    }
}

/// Index of the outbound in `head`, starting at `start`, that connects to its
/// server itself: `proxy`, or the last of the outbounds it dials through. A
/// profile's own `via` chain attaches there, in front of the provider's.
fn direct_dialer(head: &[Value], start: usize) -> Result<usize, String> {
    let mut at = start;
    let mut seen = HashSet::new();
    while let Some(next) = head[at]["streamSettings"]["sockopt"]["dialerProxy"].as_str() {
        if !seen.insert(at) {
            return Err(
                "provider config rejected: outbounds dial through each other in a loop".into(),
            );
        }
        match head.iter().position(|o| o["tag"] == next) {
            Some(i) => at = i,
            None => break,
        }
    }
    Ok(at)
}

/// Answer DNS that reaches the local inbounds with xray's own DNS module, instead of
/// forwarding the query to the address it was sent to. Used when a desktop tun
/// sends the system's DNS into the core: that address is often the LAN router,
/// which the proxy server cannot reach. The port-53 rule now goes to a `dns`
/// outbound (A/AAAA through `dns.servers`, fake DNS and `hosts`; other query types
/// are refused at once rather than left to time out), and the module's own
/// upstream queries take the outbound the rule used to name, so "DNS via proxy"
/// still decides how DNS leaves. Idempotent.
pub fn hijack_inbound_dns(cfg: &mut Value) {
    const DNS_MODULE: &str = "dns-module";
    let Some(rules) = cfg
        .get_mut("routing")
        .and_then(|r| r.get_mut("rules"))
        .and_then(Value::as_array_mut)
    else {
        return;
    };
    let Some(rule) = rules.iter_mut().find(|r| {
        r.get("port").is_some_and(|p| p == 53 || p == "53")
            && r.get("inboundTag")
                .and_then(Value::as_array)
                .is_some_and(|t| t.iter().any(|t| t == "socks-in"))
    }) else {
        return;
    };
    let Some(upstream) = rule
        .get("outboundTag")
        .and_then(Value::as_str)
        .map(str::to_string)
    else {
        return;
    };
    if upstream == DNS_OUT {
        return;
    }
    rule["outboundTag"] = DNS_OUT.into();
    rules.insert(
        0,
        json!({ "type": "field", "inboundTag": [DNS_MODULE], "outboundTag": upstream }),
    );
    if let Some(outbounds) = cfg.get_mut("outbounds").and_then(Value::as_array_mut) {
        outbounds.push(json!({
            "tag": DNS_OUT, "protocol": "dns", "settings": { "nonIPQuery": "reject" },
        }));
    }
    if let Some(dns) = cfg.get_mut("dns").and_then(Value::as_object_mut) {
        dns.insert("tag".into(), DNS_MODULE.into());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A real 64-hex certificate digest: xray rejects a pin that isn't one, so a
    /// short fixture would test a config the core would refuse to load.
    const DIG: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    #[test]
    fn hijacks_inbound_dns_into_the_dns_module() {
        let s = AdvancedSettings {
            dns_via_proxy: true,
            ..Default::default()
        };
        let p = crate::share::parse_share_link(
            "vless://b831381d-6324-4d53-ad4f-8cda48b30811@srv.example:443?security=tls#x",
            None,
        )
        .unwrap();
        let mut cfg = build_xray_config(&p, &s, &[], &[]).unwrap();
        hijack_inbound_dns(&mut cfg);
        let once = cfg.clone();
        hijack_inbound_dns(&mut cfg);
        assert_eq!(cfg, once, "idempotent");

        let rules = cfg["routing"]["rules"].as_array().unwrap();
        assert_eq!(rules[0]["inboundTag"], json!(["dns-module"]));
        assert_eq!(rules[0]["outboundTag"], "proxy");
        let port53 = rules.iter().find(|r| r["port"] == 53).unwrap();
        assert_eq!(port53["outboundTag"], "dns-out");
        assert_eq!(cfg["dns"]["tag"], "dns-module");
        let out = cfg["outbounds"].as_array().unwrap();
        assert_eq!(out.iter().filter(|o| o["protocol"] == "dns").count(), 1);
    }

    fn chained(uri: &str, id: &str, via: Option<&str>) -> Profile {
        let mut p = crate::share::parse_share_link(uri, None).unwrap();
        p.meta_mut().id = id.into();
        p.meta_mut().via = via.map(str::to_string);
        p
    }

    #[test]
    fn chain_dials_each_hop_through_the_next() {
        let all = vec![
            chained(
                "vless://u@exit.ex:443?type=ws&security=tls&sni=exit.ex",
                "exit",
                Some("mid"),
            ),
            chained(
                "trojan://pw@mid.ex:443?security=tls&sni=mid.ex",
                "mid",
                Some("entry"),
            ),
            chained("ss://YWVzLTEyOC1nY206cHc@entry.ex:8388", "entry", None),
        ];
        let cfg = build_xray_config(&all[0], &AdvancedSettings::default(), &[], &all).unwrap();
        let obs = cfg["outbounds"].as_array().unwrap();
        let by_tag = |t: &str| obs.iter().find(|o| o["tag"] == t).unwrap();
        assert_eq!(
            by_tag("proxy")["streamSettings"]["sockopt"]["dialerProxy"],
            "mid"
        );
        assert_eq!(
            by_tag("mid")["streamSettings"]["sockopt"]["dialerProxy"],
            "entry"
        );
        // The entry hop connects directly (no stream settings of its own to carry).
        assert!(
            by_tag("entry")["streamSettings"]["sockopt"]
                .get("dialerProxy")
                .is_none()
        );
        assert_eq!(obs.iter().filter(|o| o["tag"] == "mid").count(), 1);
    }

    #[test]
    fn chain_with_a_hop_xray_cannot_run_is_an_error() {
        let all = vec![
            chained(
                "vless://u@exit.ex:443?security=tls&sni=exit.ex",
                "exit",
                Some("t"),
            ),
            chained("tuic://u:pw@t.ex:443?sni=t.ex", "t", None),
        ];
        let err = build_xray_config(&all[0], &AdvancedSettings::default(), &[], &all).unwrap_err();
        assert!(err.contains("requires sing-box"), "{err}");
    }

    #[test]
    fn quic_transport_is_never_built_for_xray() {
        let s = AdvancedSettings::default();
        let ss_quic =
            "ss://Y2hhY2hhMjAtcG9seTEzMDU6cHc=@q.ex:8388?plugin=v2ray-plugin%3Bmode%3Dquic#q";
        let alone = chained(ss_quic, "q", None);
        let err = build_xray_config(&alone, &s, &[], std::slice::from_ref(&alone)).unwrap_err();
        assert!(err.contains("requires sing-box"), "{err}");

        let all = vec![
            chained(
                "vless://u@exit.ex:443?security=tls&sni=exit.ex",
                "exit",
                Some("q"),
            ),
            chained(ss_quic, "q", None),
        ];
        let err = build_xray_config(&all[0], &s, &[], &all).unwrap_err();
        assert!(err.contains("requires sing-box"), "{err}");
    }

    /// UDP over TCP is off, as on sing-box: xray applies `uot` only to the 2022
    /// ciphers, and their servers need not accept it.
    #[test]
    fn shadowsocks_2022_sends_udp_natively() {
        let p = crate::share::parse_share_link(
            "ss://MjAyMi1ibGFrZTMtYWVzLTEyOC1nY206TVRJek5EVTJOemc1TUdGaVkyUmxaZz09@ss.example:8388#x",
            None,
        )
        .unwrap();
        let cfg = build_xray_config(&p, &AdvancedSettings::default(), &[], &[]).unwrap();
        let server = &cfg["outbounds"][0]["settings"]["servers"][0];
        assert_eq!(server["method"], "2022-blake3-aes-128-gcm");
        assert!(server.get("uot").is_none(), "{server}");
    }

    #[test]
    fn allow_insecure_is_never_written() {
        let insecure = "vless://u@x.ex:443?type=xhttp&security=tls&sni=x.ex&allowInsecure=1";
        // With a pin, xray checks the certificate against it instead.
        let pinned = crate::share::parse_share_link(
            &format!(
                "{insecure}&pcs=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
            ),
            None,
        )
        .unwrap();
        let cfg = build_xray_config(&pinned, &AdvancedSettings::default(), &[], &[]).unwrap();
        let tls = &cfg["outbounds"][0]["streamSettings"]["tlsSettings"];
        assert_eq!(tls["pinnedPeerCertSha256"], DIG);
        assert!(tls.get("allowInsecure").is_none(), "{tls}");
        // Without one the build is refused rather than run with the check back on.
        let unpinned = crate::share::parse_share_link(insecure, None).unwrap();
        let err = build_xray_config(&unpinned, &AdvancedSettings::default(), &[], &[]).unwrap_err();
        assert_eq!(
            err,
            crate::contract::CoreConflict::UnpinnedInsecureTls.to_string()
        );
    }

    #[test]
    fn a_public_key_pinned_profile_is_refused() {
        // Xray matches `pinnedPeerCertSha256` against a certificate in the chain, so an
        // SPKI hash there would never match. It has no public-key field either, so the
        // only honest answer is to refuse: a config built without the pin would dial
        // on ordinary verification with the user's pin unenforced.
        let mut pinned = crate::share::parse_share_link(
            "vless://u@e.ex:443?type=ws&security=tls&sni=e.ex&pcs=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            None,
        )
        .unwrap();
        pinned.tls_mut().unwrap().pcs_kind = crate::mixins::PinKind::Spki;
        let err = build_xray_config(&pinned, &AdvancedSettings::default(), &[], &[]).unwrap_err();
        assert!(err.contains("public key"), "{err}");
    }

    #[test]
    fn a_leaf_cert_pinned_profile_is_refused() {
        let mut pinned = crate::share::parse_share_link(
            "vless://u@e.ex:443?type=ws&security=tls&sni=e.ex&pcs=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            None,
        )
        .unwrap();
        pinned.tls_mut().unwrap().pcs_kind = PinKind::LeafCert;
        let err = build_xray_config(&pinned, &AdvancedSettings::default(), &[], &[]).unwrap_err();
        assert!(err.contains("leaf certificate pin"), "{err}");
    }

    #[test]
    fn a_hysteria2_pin_reaches_xray_as_a_certificate_pin() {
        // Hysteria2 keeps its pin in `pinSHA256`, not the TLS mixin, so a builder that
        // reads only `tls.pcs` drops it — and xray would then accept any valid
        // certificate, or reject the self-signed one the pin exists for.
        let p = crate::share::parse_share_link(
            &format!("hysteria2://pw@hy.example:443?sni=hy.example&pinSHA256={DIG}"),
            None,
        )
        .unwrap();
        assert!(
            p.tls().unwrap().pcs.is_empty(),
            "the pin is not in the mixin"
        );
        let cfg = build_xray_config(&p, &AdvancedSettings::default(), &[], &[]).unwrap();
        let tls = &cfg["outbounds"][0]["streamSettings"]["tlsSettings"];
        assert_eq!(tls["pinnedPeerCertSha256"], DIG);
    }

    #[test]
    fn a_base64_pin_is_rewritten_as_hex_for_xray() {
        // Share links may carry the hash in base64; xray compares hex, so the same
        // digest has to be spelled the way xray reads it.
        use base64::Engine;
        let b64 = base64::engine::general_purpose::STANDARD.encode([
            0x01u8, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab,
            0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67,
            0x89, 0xab, 0xcd, 0xef,
        ]);
        let p = crate::share::parse_share_link(
            &format!("vless://u@p.ex:443?type=ws&security=tls&sni=p.ex&pcs={b64}"),
            None,
        )
        .unwrap();
        let cfg = build_xray_config(&p, &AdvancedSettings::default(), &[], &[]).unwrap();
        let tls = &cfg["outbounds"][0]["streamSettings"]["tlsSettings"];
        assert_eq!(tls["pinnedPeerCertSha256"], DIG);
    }

    #[test]
    fn an_unreadable_pin_stops_the_xray_build() {
        // Writing a pin xray can't parse does not enforce it: the core refuses the
        // config or, worse, a truncated hash never matches. Fail instead.
        let p = crate::share::parse_share_link(
            "vless://u@p.ex:443?type=ws&security=tls&sni=p.ex&pcs=aabb",
            None,
        )
        .unwrap();
        let err = build_xray_config(&p, &AdvancedSettings::default(), &[], &[]).unwrap_err();
        assert!(err.contains("not a SHA-256 digest"), "{err}");
    }

    #[test]
    fn a_public_key_pinned_hop_is_refused() {
        // A hop is built by the same `build_outbound`, so a pinned one must stop the
        // build rather than join the chain as an ordinary-verification outbound.
        let mut exit = crate::share::parse_share_link(
            "vless://u@e.ex:443?type=tcp&security=tls&sni=e.ex",
            None,
        )
        .unwrap();
        exit.meta_mut().via = Some("hop".into());
        let mut hop = crate::share::parse_share_link(
            "vless://u@h.ex:443?type=ws&security=tls&sni=h.ex&pcs=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef#hop",
            None,
        )
        .unwrap();
        hop.meta_mut().id = "hop".into();
        hop.tls_mut().unwrap().pcs_kind = crate::mixins::PinKind::Spki;
        let profiles = [exit.clone(), hop.clone()];
        let err =
            build_xray_config(&exit, &AdvancedSettings::default(), &[], &profiles).unwrap_err();
        assert!(err.contains("hop"), "{err}");
        assert!(err.contains("public key"), "{err}");
        // The same hop pinned by the certificate itself is fine.
        let mut cert_pinned = hop;
        cert_pinned.tls_mut().unwrap().pcs_kind = crate::mixins::PinKind::Cert;
        let profiles = [exit.clone(), cert_pinned];
        let cfg = build_xray_config(&exit, &AdvancedSettings::default(), &[], &profiles).unwrap();
        let hop_ob = cfg["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tag"] == "hop")
            .unwrap_or_else(|| panic!("no hop outbound in {cfg}"));
        assert_eq!(
            hop_ob["streamSettings"]["tlsSettings"]["pinnedPeerCertSha256"],
            DIG
        );
    }

    #[test]
    fn an_unpinned_insecure_hop_is_refused() {
        let mut exit = crate::share::parse_share_link(
            "vless://u@e.ex:443?type=tcp&security=tls&sni=e.ex",
            None,
        )
        .unwrap();
        exit.meta_mut().via = Some("hop".into());
        let mut hop = crate::share::parse_share_link(
            "vless://u@h.ex:443?type=xhttp&security=tls&sni=h.ex&allowInsecure=1#hop",
            None,
        )
        .unwrap();
        hop.meta_mut().id = "hop".into();
        let profiles = [exit.clone(), hop];
        let err =
            build_xray_config(&exit, &AdvancedSettings::default(), &[], &profiles).unwrap_err();
        assert_eq!(
            err,
            format!(
                "proxy chain hop \"hop\": {}",
                crate::contract::CoreConflict::UnpinnedInsecureTls
            )
        );
    }

    #[test]
    fn trojan_flow_is_left_out() {
        let p = crate::share::parse_share_link(
            "trojan://pw@t.ex:443?security=tls&sni=t.ex&flow=xtls-rprx-vision",
            None,
        )
        .unwrap();
        let cfg = build_xray_config(&p, &AdvancedSettings::default(), &[], &[]).unwrap();
        let server = &cfg["outbounds"][0]["settings"]["servers"][0];
        assert_eq!(server["password"], "pw");
        assert!(server.get("flow").is_none(), "{server}");
    }

    fn sample() -> Profile {
        crate::share::parse_share_link("vless://u@e.x:443?type=tcp&security=tls&sni=s", None)
            .unwrap()
    }

    fn source_rule(outbound: &str) -> RoutingRule {
        RoutingRule {
            id: "r".into(),
            remarks: "r".into(),
            enabled: true,
            outbound_tag: outbound.into(),
            target: None,
            domain: None,
            ip: None,
            port: None,
            network: None,
            protocol: None,
            process: None,
            package_name: None,
            source_ip: None,
        }
    }

    #[test]
    fn process_and_source_pass_through_and_package_rules_are_skipped() {
        let p = sample();
        let s = AdvancedSettings {
            routing_mode: crate::state::RoutingMode::Rules,
            ..Default::default()
        };
        let rules = vec![
            RoutingRule {
                process: Some(vec!["curl".into(), "/opt/games/".into()]),
                source_ip: Some(vec!["192.168.1.0/24".into()]),
                ..source_rule("direct")
            },
            RoutingRule {
                domain: Some(vec!["example.com".into()]),
                package_name: Some(vec!["com.example.app".into()]),
                ..source_rule("block")
            },
        ];
        let cfg = build_xray_config(&p, &s, &rules, std::slice::from_ref(&p)).unwrap();
        let emitted = cfg["routing"]["rules"].as_array().unwrap();
        let r = emitted.iter().find(|r| r.get("process").is_some()).unwrap();
        assert_eq!(r["process"], json!(["curl", "/opt/games/"]));
        assert_eq!(r["sourceIP"], json!(["192.168.1.0/24"]));
        // Emitting the package rule without its package would block example.com
        // for every app.
        assert!(emitted.iter().all(|r| r["outboundTag"] != "block"));
    }

    #[test]
    fn rules_without_a_condition_are_left_out() {
        let p = sample();
        let every_rule_matches_something = |cfg: &Value| {
            cfg["routing"]["rules"]
                .as_array()
                .unwrap()
                .iter()
                .all(|r| xray_rule_has_condition(r.as_object().unwrap()))
        };
        let s = AdvancedSettings {
            routing_mode: crate::state::RoutingMode::Rules,
            ..Default::default()
        };
        let rules = vec![
            source_rule("block"),
            RoutingRule {
                domain: Some(vec![]),
                ip: Some(vec![]),
                port: Some("  ".into()),
                ..source_rule("block")
            },
            // Commented-out domains leave the rule out, not widened to port 443.
            RoutingRule {
                domain: Some(vec!["# geosite:ru".into(), " ".into()]),
                port: Some("443".into()),
                ..source_rule("block")
            },
            RoutingRule {
                domain: Some(vec!["example.com".into()]),
                ..source_rule("direct")
            },
        ];
        let cfg = build_xray_config(&p, &s, &rules, std::slice::from_ref(&p)).unwrap();
        assert!(every_rule_matches_something(&cfg));
        let emitted = cfg["routing"]["rules"].as_array().unwrap();
        assert!(emitted.iter().all(|r| r["outboundTag"] != "block"));
        assert!(
            emitted
                .iter()
                .any(|r| r["domain"] == json!(["example.com"]))
        );

        let s = AdvancedSettings {
            routing_mode: crate::state::RoutingMode::Custom,
            custom_routing: Some(
                r#"[{"type":"field","outboundTag":"block"},
                    {"type":"field","domain":[],"outboundTag":"block"},
                    {"type":"field","inboundTag":["socks-in"],"port":"443","outboundTag":"direct"}]"#
                    .into(),
            ),
            ..Default::default()
        };
        let cfg = build_xray_config(&p, &s, &[], std::slice::from_ref(&p)).unwrap();
        assert!(every_rule_matches_something(&cfg));
        let emitted = cfg["routing"]["rules"].as_array().unwrap();
        assert!(emitted.iter().all(|r| r["outboundTag"] != "block"));
        assert!(emitted.iter().any(|r| r["port"] == "443"));
    }

    #[test]
    fn a_rule_target_xray_cannot_build_goes_through_the_proxy() {
        let s = AdvancedSettings {
            routing_mode: crate::state::RoutingMode::Rules,
            ..Default::default()
        };
        let p = sample();
        let mut targets: Vec<Profile> = [
            "tuic://u:pw@t.ex:443?sni=t.ex",
            "vless://u@e.x:443?type=h2&security=tls",
            "vless://u@e.x:443?type=ws&security=tls&sni=e.x&allowInsecure=1",
            "vless://u@e.x:443?type=xhttp&security=tls&sni=e.x&allowInsecure=1",
            "vless://u@e.x:443?type=xhttp&security=tls&sni=e.x",
            "hysteria2://pw@h.x:443?sni=h.x",
            "vless://u@e.x:443?type=ws&security=tls&pcs=aabb",
        ]
        .iter()
        .map(|uri| crate::share::parse_share_link(uri, None).unwrap())
        .collect();
        targets.push(custom("user", &json!({ "outbounds": [] })));
        for (i, t) in targets.iter_mut().enumerate() {
            t.meta_mut().id = format!("t{i}");
        }
        let mut all = targets.clone();
        all.push(p.clone());
        let mut fell_back = Vec::new();
        for t in &targets {
            let id = &t.meta().id;
            let rules = [RoutingRule {
                domain: Some(vec!["example.com".into()]),
                ..source_rule(id)
            }];
            let cfg = build_xray_config(&p, &s, &rules, &all).unwrap();
            let rule = cfg["routing"]["rules"]
                .as_array()
                .unwrap()
                .iter()
                .find(|r| r.get("domain").is_some())
                .unwrap();
            let falls_back = rule_target_fallback(t, CoreEngine::Xray, &all).is_some();
            let expected = if falls_back { "proxy" } else { id.as_str() };
            assert_eq!(rule["outboundTag"], expected, "{t:?}");
            fell_back.push(falls_back);
        }
        assert_eq!(
            fell_back,
            [true, true, true, true, false, false, true, true]
        );
    }

    #[test]
    fn a_public_key_pinned_rule_target_falls_back_to_the_proxy() {
        // The outbound xray would build from this target carries no pin, so routing
        // traffic to it would silently drop the user's pin. The rule goes through the
        // active proxy instead, and no bare outbound is left behind for anything else
        // to select.
        let settings = AdvancedSettings {
            routing_mode: crate::state::RoutingMode::Rules,
            ..Default::default()
        };
        let p = sample();
        let mut target = crate::share::parse_share_link(
            "vless://u@e.x:443?type=ws&security=tls&sni=e.x&pcs=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            None,
        )
        .unwrap();
        target.meta_mut().id = "pinned".into();
        target.tls_mut().unwrap().pcs_kind = crate::mixins::PinKind::Spki;
        let rules = [RoutingRule {
            domain: Some(vec!["example.com".into()]),
            ..source_rule("pinned")
        }];
        let all = [target.clone(), p.clone()];
        let cfg = build_xray_config(&p, &settings, &rules, &all).unwrap();
        let rule = cfg["routing"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r.get("domain").is_some())
            .unwrap_or_else(|| panic!("no domain rule in {cfg}"));
        assert_eq!(rule["outboundTag"], "proxy");
        assert!(
            cfg["outbounds"]
                .as_array()
                .unwrap()
                .iter()
                .all(|o| o["tag"] != "pinned"),
            "no outbound for the pinned target: {cfg}"
        );
    }

    #[test]
    fn xray_falls_back_only_when_a_rule_target_hop_cannot_be_built() {
        let settings = AdvancedSettings {
            routing_mode: crate::state::RoutingMode::Rules,
            ..Default::default()
        };
        let active = sample();
        let parse = |id: &str, query: &str| {
            let mut p = crate::share::parse_share_link(
                &format!("vless://u@{id}.example:443?type=ws&security=tls{query}"),
                None,
            )
            .unwrap();
            p.meta_mut().id = id.into();
            p
        };
        let mut target = parse("exit", "");
        target.meta_mut().via = Some("middle".into());
        let mut middle = parse("middle", "");
        middle.meta_mut().via = Some("entry".into());
        let hop = parse("entry", &format!("&pcs={DIG}"));
        let rules = [RoutingRule {
            domain: Some(vec!["example.com".into()]),
            ..source_rule("exit")
        }];
        let mut profiles = [target, middle, hop];
        for (kind, fallback, tag) in [
            (
                PinKind::Spki,
                Some(crate::contract::TargetFallback::SingBoxOnly),
                "proxy",
            ),
            (PinKind::Cert, None, "exit"),
        ] {
            profiles[2].tls_mut().unwrap().pcs_kind = kind;
            assert_eq!(
                rule_target_fallback(&profiles[0], CoreEngine::Xray, &profiles),
                fallback
            );
            let config = build_xray_config(&active, &settings, &rules, &profiles).unwrap();
            let rule = config["routing"]["rules"]
                .as_array()
                .unwrap()
                .iter()
                .find(|rule| rule["domain"] == json!(["example.com"]))
                .unwrap();
            assert_eq!(rule["outboundTag"], tag);
        }
    }

    #[test]
    fn force_in_inbound_is_always_present_and_localhost_only() {
        let p = sample();
        let cfg = build_xray_config(
            &p,
            &AdvancedSettings::default(),
            &[],
            std::slice::from_ref(&p),
        )
        .unwrap();
        let force = cfg["inbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["tag"] == "force-in")
            .expect("force-in inbound present");
        // Internal bypass-geo port: localhost-only and noauth, never off-box.
        assert_eq!(force["listen"], "127.0.0.1");
        assert_eq!(force["settings"]["auth"], "noauth");
        // Its rule routes straight to proxy and is the first routing rule.
        let rules = cfg["routing"]["rules"].as_array().unwrap();
        assert_eq!(rules[0]["inboundTag"][0], "force-in");
        assert_eq!(rules[0]["outboundTag"], "proxy");
    }

    #[test]
    fn force_in_rule_outranks_a_geoip_direct_rule() {
        // A user "geoip:ru → direct" rule must not capture force-in traffic.
        let p = sample();
        let s = AdvancedSettings {
            routing_mode: crate::state::RoutingMode::Rules,
            ..Default::default()
        };
        let geo = RoutingRule {
            id: "g".into(),
            remarks: "ru".into(),
            enabled: true,
            outbound_tag: "direct".into(),
            target: None,
            domain: None,
            ip: Some(vec!["geoip:ru".into()]),
            port: None,
            network: None,
            protocol: None,
            process: None,
            package_name: None,
            source_ip: None,
        };
        let cfg = build_xray_config(&p, &s, std::slice::from_ref(&geo), std::slice::from_ref(&p))
            .unwrap();
        let rules = cfg["routing"]["rules"].as_array().unwrap();
        let force_idx = rules
            .iter()
            .position(|r| r["inboundTag"][0] == "force-in")
            .unwrap();
        let geo_idx = rules.iter().position(|r| r["ip"][0] == "geoip:ru").unwrap();
        assert!(force_idx < geo_idx, "force-in rule must precede geoip:ru");
    }

    #[test]
    fn socks_auth_gates_the_local_inbounds() {
        let p =
            crate::share::parse_share_link("vless://u@e.x:443?type=tcp&security=tls&sni=s", None)
                .unwrap();
        let mut s = AdvancedSettings {
            socks_username: Some("alice".into()),
            socks_password: Some("s3cret".into()),
            ..Default::default()
        };
        let cfg = build_xray_config(&p, &s, &[], std::slice::from_ref(&p)).unwrap();
        let inbounds = cfg["inbounds"].as_array().unwrap();
        let socks = inbounds.iter().find(|i| i["tag"] == "socks-in").unwrap();
        assert_eq!(socks["settings"]["auth"], "password");
        assert_eq!(socks["settings"]["accounts"][0]["user"], "alice");
        assert_eq!(socks["settings"]["accounts"][0]["pass"], "s3cret");
        let http = inbounds.iter().find(|i| i["tag"] == "http-in").unwrap();
        assert_eq!(http["settings"]["accounts"][0]["user"], "alice");

        // A half-set credential leaves the inbound open (no accidental lockout).
        s.socks_password = Some(String::new());
        let cfg = build_xray_config(&p, &s, &[], std::slice::from_ref(&p)).unwrap();
        let socks = cfg["inbounds"].as_array().unwrap()[0].clone();
        assert_eq!(socks["settings"]["auth"], "noauth");
    }

    fn wireguard(local_address: &str) -> crate::profile::Wireguard {
        let p: Profile = serde_json::from_value(json!({
            "protocol": "wireguard",
            "meta": { "id": "w", "remarks": "r", "groupId": "g-main" },
            "endpoint": { "address": "e.x", "port": 51820 },
            "secretKey": "sk",
            "peerPublicKey": "pk",
            "localAddress": local_address,
        }))
        .unwrap();
        let Profile::Wireguard(w) = p else { panic!() };
        w
    }

    #[test]
    fn wireguard_peer_endpoint_brackets_ipv6() {
        let mut w = wireguard("");
        w.endpoint.address = "2001:db8::4".into();
        let out = build_wireguard_outbound(&w);
        assert_eq!(
            out["settings"]["peers"][0]["endpoint"],
            "[2001:db8::4]:51820"
        );
    }

    #[test]
    fn wireguard_address_splits_on_either_separator_and_is_never_empty() {
        let out = build_wireguard_outbound(&wireguard("10.0.0.2/32\n fd00::2/128 "));
        assert_eq!(
            out["settings"]["address"],
            json!(["10.0.0.2/32", "fd00::2/128"])
        );
        // A blank or separator-only value falls back to the default address:
        // xray rejects a wireguard outbound with an empty address list.
        for blank in ["", " , \n "] {
            let out = build_wireguard_outbound(&wireguard(blank));
            assert_eq!(
                out["settings"]["address"],
                json!([WG_DEFAULT_LOCAL_ADDRESS])
            );
        }
    }

    #[test]
    fn tcp_http_host_header_entries_are_split_and_trimmed() {
        let p: Profile = serde_json::from_value(json!({
            "protocol": "vless",
            "meta": { "id": "v", "remarks": "r", "groupId": "g-main" },
            "endpoint": { "address": "e.x", "port": 443 },
            "uuid": "u",
            "transport": {
                "kind": "tcp",
                "headerType": "http",
                "host": "a.example, b.example\nc.example",
            },
        }))
        .unwrap();
        let (key, v) = build_transport_setting(&p).unwrap();
        assert_eq!(key, "tcpSettings");
        assert_eq!(
            v["header"]["request"]["headers"]["Host"],
            json!(["a.example", "b.example", "c.example"])
        );
    }

    fn custom(origin: &str, raw: &Value) -> Profile {
        serde_json::from_value(json!({
            "protocol": "custom",
            "meta": { "id": "c", "remarks": "C", "groupId": "g-main" },
            "raw": raw.to_string(),
            "origin": origin,
        }))
        .unwrap()
    }

    fn provider_vless(tag: &str, host: &str) -> Value {
        json!({
            "tag": tag, "protocol": "vless",
            "settings": { "vnext": [{ "address": host, "port": 443,
                "users": [{ "id": "11111111-1111-1111-1111-111111111111", "encryption": "none" }] }] },
            "streamSettings": { "network": "tcp", "security": "tls", "sockopt": { "mark": 255 } },
        })
    }

    fn provider_raw() -> Value {
        json!({
            "log": { "loglevel": "debug", "error": "/data/adb/kasumi-proxy/x" },
            "inbounds": [{ "tag": "in", "protocol": "socks", "listen": "0.0.0.0", "port": 1080 }],
            "api": { "tag": "api", "services": ["HandlerService"] },
            "stats": {},
            "outbounds": [
                provider_vless("main", "main.example"),
                provider_vless("backup", "backup.example"),
                { "tag": "direct", "protocol": "freedom" },
            ],
            "routing": { "rules": [
                { "type": "field", "inboundTag": ["in"], "domain": ["geosite:ru"], "outboundTag": "direct" },
                { "type": "field", "domain": ["b.example"], "outboundTag": "backup" },
                { "type": "field", "domain": ["m.example"], "outboundTag": "main" },
            ]},
        })
    }

    fn tags(cfg: &Value) -> Vec<&str> {
        cfg["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .map(|o| o["tag"].as_str().unwrap())
            .collect()
    }

    #[test]
    fn provider_custom_built_into_kasumi_skeleton() {
        let p = custom("provider", &provider_raw());
        let typed = build_xray_config(&sample(), &AdvancedSettings::default(), &[], &[]).unwrap();
        let cfg = build_xray_config(&p, &AdvancedSettings::default(), &[], &[]).unwrap();

        assert_eq!(cfg["inbounds"], typed["inbounds"]);
        assert_eq!(cfg["log"], typed["log"]);
        assert_eq!(cfg["dns"], typed["dns"]);
        for key in ["api", "stats", "policy", "reverse"] {
            assert!(cfg.get(key).is_none(), "{key} survived");
        }
        let obs = cfg["outbounds"].as_array().unwrap();
        assert_eq!(obs[0]["tag"], "proxy");
        assert_eq!(obs[0]["settings"]["vnext"][0]["address"], "main.example");
        let text = cfg.to_string();
        assert!(
            !text.contains("/data/adb") && !text.contains("\"mark\""),
            "{text}"
        );
    }

    /// A provider config whose routing sends everything to a balancer, while its
    /// first outbound is a server nothing routes to (tagged `proxy`, so the tag
    /// Kasumi needs is taken).
    fn balancer_raw() -> Value {
        json!({
            "inbounds": [{ "tag": "in", "protocol": "socks" }],
            "outbounds": [
                provider_vless("proxy", "decoy.example"),
                provider_vless("main", "main.example"),
                provider_vless("main-2", "main2.example"),
                { "tag": "direct", "protocol": "freedom" },
            ],
            "routing": {
                "balancers": [
                    { "tag": "balancer-main", "selector": ["main"],
                      "strategy": { "type": "random" } },
                ],
                "rules": [
                    { "type": "field", "domain": ["geosite:ru"], "outboundTag": "direct" },
                    { "type": "field", "inboundTag": ["in"], "network": "tcp,udp", "balancerTag": "balancer-main" },
                ],
            },
        })
    }

    fn by_tag<'a>(cfg: &'a Value, tag: &str) -> &'a Value {
        cfg["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tag"] == tag)
            .unwrap_or_else(|| panic!("no outbound {tag} in {}", tags(cfg).join(",")))
    }

    #[test]
    fn proxy_aliases_the_balancer_the_provider_routes_to() {
        let p = custom("provider", &balancer_raw());
        let cfg = build_xray_config(&p, &AdvancedSettings::default(), &[], &[]).unwrap();

        // `proxy` is a loopback alias: Kasumi's traffic re-enters routing as if it
        // had arrived on `proxy-select`, where one rule sends it to the balancer.
        assert_eq!(
            cfg["outbounds"][0],
            json!({ "tag": "proxy", "protocol": "loopback",
                    "settings": { "inboundTag": "proxy-select" } })
        );
        let b = &cfg["routing"]["balancers"][0];
        let b_tag = b["tag"].as_str().unwrap();
        assert!(b_tag.starts_with("ks-provider:"));

        let rules = cfg["routing"]["rules"].as_array().unwrap();
        assert_eq!(rules[0]["inboundTag"][0], "force-in");
        assert_eq!(rules[0]["outboundTag"], "proxy");
        let second_pass = rules
            .iter()
            .position(|r| r["inboundTag"][0] == "proxy-select")
            .expect("the alias rule is there");
        assert_eq!(
            rules[second_pass],
            json!({ "type": "field", "inboundTag": ["proxy-select"],
                    "network": "tcp,udp", "balancerTag": b_tag })
        );
    }

    /// When a user has a routing rule targeting the active profile (or `proxy`),
    /// the re-entering `proxy-select` loopback connection must not match that
    /// user rule again, which would loop forever. The `proxy-select` rule must
    /// precede user rules.
    #[test]
    fn proxy_select_precedes_user_routing_rules() {
        let p = custom("provider", &balancer_raw());
        let s = AdvancedSettings {
            routing_mode: crate::state::RoutingMode::Rules,
            ..Default::default()
        };
        let user_rule = RoutingRule {
            domain: Some(vec!["example.com".into()]),
            outbound_tag: "proxy".into(),
            target: None,
            ..source_rule("proxy")
        };
        let cfg = build_xray_config(&p, &s, &[user_rule], &[]).unwrap();
        let rules = cfg["routing"]["rules"].as_array().unwrap();

        let proxy_select_pos = rules
            .iter()
            .position(|r| {
                r.get("inboundTag")
                    .and_then(Value::as_array)
                    .is_some_and(|a| a.iter().any(|t| t == "proxy-select"))
            })
            .expect("proxy-select rule present");
        let user_rule_pos = rules
            .iter()
            .position(|r| {
                r.get("domain")
                    .and_then(Value::as_array)
                    .is_some_and(|a| a.iter().any(|t| t == "example.com"))
            })
            .expect("user rule present");

        assert!(
            proxy_select_pos < user_rule_pos,
            "proxy-select ({proxy_select_pos}) must come before user rule ({user_rule_pos})"
        );
    }

    #[test]
    fn proxy_is_the_outbound_the_provider_routes_to() {
        let raw = json!({
            "outbounds": [
                provider_vless("decoy", "decoy.example"),
                provider_vless("main", "main.example"),
            ],
            "routing": { "rules": [
                { "type": "field", "domain": ["m.example"], "outboundTag": "decoy" },
                { "type": "field", "network": "tcp,udp", "outboundTag": "main" },
            ]},
        });
        let cfg = build_xray_config(
            &custom("provider", &raw),
            &AdvancedSettings::default(),
            &[],
            &[],
        )
        .unwrap();
        assert_eq!(
            by_tag(&cfg, "proxy")["settings"]["vnext"][0]["address"],
            "main.example"
        );
    }

    #[test]
    fn a_provider_config_without_rules_keeps_its_shape() {
        let raw = json!({ "outbounds": [
            provider_vless("one", "one.example"),
            provider_vless("two", "two.example"),
        ]});
        let cfg = build_xray_config(
            &custom("provider", &raw),
            &AdvancedSettings::default(),
            &[],
            &[],
        )
        .unwrap();
        let obs = cfg["outbounds"].as_array().unwrap();
        assert_eq!(obs[0]["tag"], "proxy");
        assert_eq!(obs[0]["settings"]["vnext"][0]["address"], "one.example");
        assert!(obs[1]["tag"].as_str().unwrap().starts_with("ks-provider:"));
    }

    #[test]
    fn a_provider_config_without_tags_still_gets_a_proxy() {
        let raw = json!({ "outbounds": [
            { "protocol": "vless", "settings": { "vnext": [{ "address": "only.example",
                "port": 443, "users": [
                    { "id": "11111111-1111-1111-1111-111111111111", "encryption": "none" }] }] } },
            { "protocol": "freedom" },
        ]});
        let cfg = build_xray_config(
            &custom("provider", &raw),
            &AdvancedSettings::default(),
            &[],
            &[],
        )
        .unwrap();
        let obs = cfg["outbounds"].as_array().unwrap();
        assert_eq!(obs[0]["tag"], "proxy");
        assert_eq!(obs[0]["settings"]["vnext"][0]["address"], "only.example");
    }

    #[test]
    fn via_chaining_on_expanded_graph_is_rejected() {
        let mut p = custom("provider", &balancer_raw());
        p.meta_mut().via = Some("entry".into());
        let all = vec![
            p.clone(),
            chained("ss://YWVzLTEyOC1nY206cHc@entry.ex:8388", "entry", None),
        ];
        let err = build_xray_config(&p, &AdvancedSettings::default(), &[], &all).unwrap_err();
        assert!(
            err.contains("chaining (.via) on expanded loopback/fallback graphs is not supported")
        );
    }

    #[test]
    fn probe_config_of_a_provider_keeps_the_balancer_and_drops_its_rules() {
        let p = custom("provider", &balancer_raw());
        let probe = build_xray_probe_config(&p, &AdvancedSettings::default(), &[]).unwrap();
        match probe.target {
            Target::Balancer {
                ref tag,
                ref members,
            } => {
                assert!(tag.starts_with("ks-provider:"));
                assert_eq!(members.len(), 2);
                assert!(members.iter().all(|m| m.starts_with("ks-provider:")));
            }
            _ => panic!("expected balancer target"),
        }
        let b = &probe.config["routing"]["balancers"][0];
        assert!(b["tag"].as_str().unwrap().starts_with("ks-provider:"));
        let rules = probe.config["routing"]["rules"].as_array().unwrap();
        assert_eq!(rules[0]["inboundTag"][0], "force-in");
        assert_eq!(rules[0]["outboundTag"], "proxy");
        assert_eq!(rules[1]["inboundTag"][0], "proxy-select");
        assert_eq!(rules[1]["balancerTag"], b["tag"]);
    }

    #[test]
    fn probe_config_of_a_user_custom_owns_the_inbounds() {
        let raw = json!({
            "inbounds": [{ "tag": "mine", "protocol": "socks", "listen": "0.0.0.0", "port": 10808 }],
            "outbounds": [provider_vless("proxy", "srv.example")],
        });
        let p = custom("user", &raw);
        let s = AdvancedSettings {
            local_socks_port: Some(19080),
            local_http_port: Some(19081),
            ..Default::default()
        };
        let cfg = build_xray_probe_config(&p, &s, &[]).unwrap();

        assert_eq!(cfg.target.describe(), "outbound proxy");
        let text = cfg.config.to_string();
        assert!(
            !text.contains("10808") && !text.contains("\"mine\""),
            "{text}"
        );
        assert_eq!(cfg.config["inbounds"][0]["tag"], "socks-in");
        assert_eq!(cfg.config["inbounds"][0]["port"], 19080);
        assert_eq!(cfg.config["inbounds"][1]["port"], 19081);
        assert_eq!(
            cfg.config["outbounds"][0]["settings"]["vnext"][0]["address"],
            "srv.example"
        );
        // The runtime config still runs it exactly as written.
        assert_eq!(
            build_xray_config(&p, &AdvancedSettings::default(), &[], &[]).unwrap(),
            raw
        );
    }

    /// A typed profile's probe config is the one it already ran: the probe only
    /// differs for a custom profile.
    #[test]
    fn probe_config_of_a_typed_profile_is_the_runtime_config() {
        let s = AdvancedSettings::default();
        let p = sample();
        assert_eq!(
            build_xray_probe_config(&p, &s, &[]).unwrap().config,
            build_xray_config(&p, &s, &[], &[]).unwrap()
        );

        let mut via = sample();
        via.meta_mut().via = Some("entry".into());
        let all = vec![
            via.clone(),
            chained("ss://YWVzLTEyOC1nY206cHc@entry.ex:8388", "entry", None),
        ];
        let probe = build_xray_probe_config(&via, &s, &all).unwrap();
        assert_eq!(probe.target.describe(), "outbound proxy");
        // Its chain hangs off the entry outbound, as it does at runtime.
        assert_eq!(
            probe.config,
            build_xray_config(&via, &s, &[], &all).unwrap()
        );
    }

    #[test]
    fn kasumi_rules_win_over_provider_rules() {
        let p = custom("provider", &provider_raw());
        let s = AdvancedSettings {
            routing_mode: crate::state::RoutingMode::Rules,
            ..Default::default()
        };
        let rule = RoutingRule {
            domain: Some(vec!["b.example".into()]),
            ..source_rule("block")
        };
        let cfg = build_xray_config(&p, &s, &[rule], &[]).unwrap();
        let rules = cfg["routing"]["rules"].as_array().unwrap();
        let ours = rules
            .iter()
            .position(|r| r["outboundTag"] == "block")
            .unwrap();
        assert_eq!(rules[ours]["domain"], json!(["b.example"]));
        assert!(
            !rules
                .iter()
                .any(|r| r.get("domain") == Some(&json!(["b.example"]))
                    && r["outboundTag"] != "block")
        );
    }

    #[test]
    fn provider_tags_never_shadow_kasumi_outbounds() {
        let mut main = provider_vless("main", "main.example");
        main["streamSettings"]["sockopt"] = json!({ "dialerProxy": "block" });
        let raw = json!({
            "outbounds": [
                main,
                provider_vless("block", "entry.example"),
                provider_vless("c", "other.example"),
            ],
            "routing": {
                "balancers": [{ "tag": "lb", "selector": ["m", "c"] }],
                "rules": [
                    { "type": "field", "ip": ["1.1.1.1"], "outboundTag": "block" },
                    { "type": "field", "ip": ["8.8.8.8"], "balancerTag": "lb" },
                ],
            },
        });
        let p = custom("provider", &raw);
        let cfg = build_xray_config(
            &p,
            &AdvancedSettings::default(),
            &[],
            std::slice::from_ref(&p),
        )
        .unwrap();
        let obs = cfg["outbounds"].as_array().unwrap();
        for o in &obs[1..4] {
            assert!(o["tag"].as_str().unwrap().starts_with("ks-provider:"));
        }
        assert_eq!(obs[obs.len() - 1]["tag"], "block");
        assert_eq!(obs[obs.len() - 1]["protocol"], "blackhole");
    }

    #[test]
    fn provider_chain_dials_through_the_profile_via() {
        let mut main = provider_vless("main", "main.example");
        main["streamSettings"]["sockopt"] = json!({ "dialerProxy": "relay" });
        let raw = json!({ "outbounds": [main, provider_vless("relay", "relay.example")] });
        let mut p = custom("provider", &raw);
        p.meta_mut().via = Some("entry".into());
        let all = vec![
            p.clone(),
            chained("ss://YWVzLTEyOC1nY206cHc@entry.ex:8388", "entry", None),
        ];
        let cfg = build_xray_config(&p, &AdvancedSettings::default(), &[], &all).unwrap();
        let obs = cfg["outbounds"].as_array().unwrap();
        let relay_ob = obs
            .iter()
            .find(|o| o["settings"]["vnext"][0]["address"] == "relay.example")
            .unwrap();
        assert_eq!(
            relay_ob["streamSettings"]["sockopt"]["dialerProxy"],
            "entry"
        );
    }

    #[test]
    fn provider_dial_loop_is_an_error() {
        let mut a = provider_vless("a", "a.example");
        a["streamSettings"]["sockopt"] = json!({ "dialerProxy": "b" });
        let mut b = provider_vless("b", "b.example");
        b["streamSettings"]["sockopt"] = json!({ "dialerProxy": "a" });
        let mut p = custom("provider", &json!({ "outbounds": [a, b] }));
        p.meta_mut().via = Some("entry".into());
        let all = vec![
            p.clone(),
            chained("ss://YWVzLTEyOC1nY206cHc@entry.ex:8388", "entry", None),
        ];
        let err = build_xray_config(&p, &AdvancedSettings::default(), &[], &all).unwrap_err();
        assert!(err.contains("cycle") || err.contains("loop"), "{err}");
    }

    #[test]
    fn user_custom_still_verbatim() {
        let raw = provider_raw();
        let cfg = build_xray_config(
            &custom("user", &raw),
            &AdvancedSettings::default(),
            &[],
            &[],
        )
        .unwrap();
        assert_eq!(cfg, raw);
    }

    /// `provider_raw` with `tls` as the `backup` outbound's tlsSettings.
    fn raw_with_tls(tls: Value) -> Value {
        let mut raw = provider_raw();
        raw["outbounds"][1]["streamSettings"]["tlsSettings"] = tls;
        raw
    }

    #[test]
    fn custom_unpinned_allow_insecure_is_refused() {
        use crate::contract::CoreConflict;
        let raw = raw_with_tls(json!({ "serverName": "b.example", "allowInsecure": true }));
        for origin in ["user", "provider"] {
            let p = custom(origin, &raw);
            assert_eq!(core_conflict(&p), Some(CoreConflict::CustomAllowInsecure));
            let err = build_xray_config(&p, &AdvancedSettings::default(), &[], &[]).unwrap_err();
            assert_eq!(
                err,
                CoreConflict::CustomAllowInsecure.to_string(),
                "{origin}"
            );
        }
        let checked = raw_with_tls(json!({ "serverName": "b.example", "allowInsecure": false }));
        assert_eq!(core_conflict(&custom("user", &checked)), None);
    }

    #[test]
    fn custom_pinned_allow_insecure_runs_on_the_pin() {
        let raw = raw_with_tls(json!({
            "serverName": "b.example", "allowInsecure": true, "pinnedPeerCertSha256": "aabb",
        }));
        for origin in ["user", "provider"] {
            let p = custom(origin, &raw);
            assert_eq!(core_conflict(&p), None, "{origin}");
            let cfg = build_xray_config(&p, &AdvancedSettings::default(), &[], &[]).unwrap();
            let backup = cfg["outbounds"]
                .as_array()
                .unwrap()
                .iter()
                .find(|o| o["settings"]["vnext"][0]["address"] == "backup.example")
                .unwrap();
            assert_eq!(
                backup["streamSettings"]["tlsSettings"],
                json!({ "serverName": "b.example", "pinnedPeerCertSha256": "aabb" }),
                "{origin}"
            );
        }
    }

    #[test]
    fn hand_edited_provider_raw_is_resanitised() {
        // A state file edited after import still never runs provider listeners.
        let mut raw = provider_raw();
        raw["inbounds"] = json!([{ "tag": "x", "protocol": "dokodemo-door", "port": 9 }]);
        raw["outbounds"][0]["streamSettings"]["sockopt"] = json!({ "interface": "wlan0" });
        let cfg = build_xray_config(
            &custom("provider", &raw),
            &AdvancedSettings::default(),
            &[],
            &[],
        )
        .unwrap();
        let text = cfg.to_string();
        assert!(
            !text.contains("dokodemo-door") && !text.contains("wlan0"),
            "{text}"
        );

        let bad = custom(
            "provider",
            &json!({ "outbounds": [{ "protocol": "freedom" }] }),
        );
        let err = build_xray_config(&bad, &AdvancedSettings::default(), &[], &[]).unwrap_err();
        assert!(
            err.contains("not a proxy") || err.contains("no proxy outbound"),
            "{err}"
        );
    }

    #[test]
    fn plain_shadowsocks_outbound_has_no_tls_stream() {
        let p =
            crate::share::parse_share_link("ss://YWVzLTI1Ni1nY206cHc=@ss.example:8388#plain", None)
                .unwrap();
        let out = build_outbound(&p, &AdvancedSettings::default()).unwrap();
        assert_eq!(out["protocol"], "shadowsocks");
        assert_eq!(out["streamSettings"]["security"], "none", "{out}");
        assert!(out["streamSettings"].get("tlsSettings").is_none(), "{out}");
    }

    #[test]
    fn hysteria2_outbound_names_the_hysteria_stream_network() {
        let p = crate::share::parse_share_link("hysteria2://pw@h.x:443?sni=h.x", None).unwrap();
        let out = build_outbound(&p, &AdvancedSettings::default()).unwrap();
        assert_eq!(out["protocol"], "hysteria");
        assert_eq!(out["streamSettings"]["network"], "hysteria", "{out}");
        assert_eq!(
            out["streamSettings"]["hysteriaSettings"]["version"], 2,
            "{out}"
        );
    }

    #[test]
    fn kcp_sending_window_below_the_mtu_is_left_to_the_core_default() {
        let mut p = crate::share::parse_share_link(
            "vless://11111111-1111-1111-1111-111111111111@v.example:4000?type=kcp&security=none",
            None,
        )
        .unwrap();
        {
            let Profile::Vless(v) = &mut p else {
                panic!("expected a VLESS profile");
            };
            let Transport::Kcp(k) = &mut v.transport else {
                panic!("expected a KCP transport");
            };
            k.mtu = 1350;
            k.max_sending_window = 128;
        }
        let out = build_outbound(&p, &AdvancedSettings::default()).unwrap();
        assert!(
            out["streamSettings"]["kcpSettings"]
                .get("maxSendingWindow")
                .is_none(),
            "{out}"
        );

        {
            let Profile::Vless(v) = &mut p else {
                unreachable!();
            };
            let Transport::Kcp(k) = &mut v.transport else {
                unreachable!();
            };
            k.max_sending_window = 2 * 1024 * 1024;
        }
        let out = build_outbound(&p, &AdvancedSettings::default()).unwrap();
        assert_eq!(
            out["streamSettings"]["kcpSettings"]["maxSendingWindow"],
            2 * 1024 * 1024,
            "{out}"
        );
    }

    #[test]
    fn xray_tls_server_name_trims_and_ignores_grpc_authority_fallback() {
        let mut p = crate::share::parse_share_link(
            "vless://11111111-1111-1111-1111-111111111111@server.example:443?type=grpc&serviceName=test&security=tls&sni=%20%20custom.example%20%20",
            None,
        )
        .unwrap();
        let tls = build_tls_security(&p);
        assert_eq!(tls["serverName"], "custom.example");

        p.tls_mut().unwrap().sni = "   ".into();
        {
            let Profile::Vless(v) = &mut p else {
                unreachable!()
            };
            let Transport::Grpc(g) = &mut v.transport else {
                unreachable!()
            };
            g.authority = "  grpc.example  ".into();
        }
        let tls = build_tls_security(&p);
        assert_eq!(tls["serverName"], "server.example");

        let mut ws = crate::share::parse_share_link(
            "vless://11111111-1111-1111-1111-111111111111@server.example:443?type=ws&path=%2F&host=%20%20ws.example%20%20&security=tls",
            None,
        )
        .unwrap();
        ws.tls_mut().unwrap().sni = "   ".into();
        let tls = build_tls_security(&ws);
        assert_eq!(tls["serverName"], "ws.example");
    }

    #[test]
    fn probe_config_forces_loopback_and_noauth_even_when_lan_and_creds_set() {
        let s = AdvancedSettings {
            allow_non_localhost: true,
            socks_username: Some("alice".into()),
            socks_password: Some("s3cret".into()),
            ..Default::default()
        };
        let typed = sample();
        let runtime = build_xray_config(&typed, &s, &[], &[]).unwrap();
        for tag in ["socks-in", "http-in"] {
            let inbound = runtime["inbounds"]
                .as_array()
                .unwrap()
                .iter()
                .find(|i| i["tag"] == tag)
                .unwrap();
            assert_eq!(inbound["listen"], "0.0.0.0", "{tag}");
            assert_eq!(inbound["settings"]["accounts"][0]["user"], "alice", "{tag}");
        }
        assert_eq!(runtime["inbounds"][0]["settings"]["auth"], "password");

        for profile in [typed, custom("user", &provider_raw())] {
            let probe = build_xray_probe_config(&profile, &s, &[]).unwrap();
            let inbounds = probe.config["inbounds"].as_array().unwrap();
            assert_eq!(inbounds.len(), 3);
            for inbound in inbounds {
                assert_eq!(inbound["listen"], "127.0.0.1", "{inbound}");
                assert!(inbound["settings"].get("accounts").is_none(), "{inbound}");
                if inbound["protocol"] == "socks" {
                    assert_eq!(inbound["settings"]["auth"], "noauth", "{inbound}");
                }
            }
        }
    }
}
