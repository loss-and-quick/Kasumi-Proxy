//! Build a complete sing-box config from a Profile + AdvancedSettings. Builds a
//! `serde_json::Value` directly. The emitted config is validated against the real
//! core on PR by `core-compat.yml` (`tests/core_validation.rs`); targeted invariants
//! (e.g. inbound/route shape) are covered by the unit tests below.

use serde_json::{Map, Value, json};

use crate::chain::chain_hops;
use crate::config_shared::{normalize_cert_pin_base64, parse_pem_chain, split_csv, split_list};
use crate::core::rule_target_fallback;
use crate::enums::{CoreEngine, Fingerprint, HeaderType, Security, SsMethod};
use crate::mixins::{PinKind, Transport};
use crate::outbound_bind::preserve_loopback_singbox_egress;
use crate::profile::Profile;
use crate::proxy_group::{ProxyGroupMode, RouteTarget};
use crate::routing_plan::{CompiledProxyGroup, CompiledRoutingPlan, GroupBuildError};
use crate::state::{
    AdvancedSettings, AppFilterMode, DEFAULT_LOCAL_HTTP_PORT, DEFAULT_LOCAL_SOCKS_PORT,
    DEFAULT_REMOTE_DNS, DomainStrategy, FAKEIP_INET4_RANGE, RoutingMode, RoutingRule,
    SingboxFragment, app_filter_uid, force_socks_port,
};

/// iproute2 table + rule-priority indices that native sing-box `auto_route`
/// installs on Linux. The main tun uses sing-tun's defaults (`DefaultIPRoute2TableIndex`
/// = 2022, `DefaultIPRoute2RuleIndex` = 9000); the force tun is shifted onto its own
/// table + rule so two `auto_route` tuns don't collide (see `build_singbox_tun_inbounds`).
/// Desktop teardown of orphaned routing keys off exactly these — keep them in sync.
pub const SINGBOX_MAIN_TABLE: u32 = 2022;
pub const SINGBOX_MAIN_RULE_PRIO: u32 = 9000;
pub const SINGBOX_FORCE_TABLE: u32 = 2023;
pub const SINGBOX_FORCE_RULE_PRIO: u32 = 9010;

/// fwmark the desktop native-tun core stamps on its own egress sockets
/// (`route.default_mark`), and the ip-rule priority that diverts marked traffic to
/// the system's main table ahead of every `auto_route` rule above — so the core's
/// uplink and geo-`direct` dials escape the tun while unmarked traffic (any uid,
/// root included) is captured. Distinct from sing-tun's own auto-redirect marks
/// (0x2023–0x2025); the rule priority sits below `SINGBOX_MAIN_RULE_PRIO` so it is
/// evaluated first. The escape rule is a `goto` to the main-table rule (32766);
/// the backstop priority right behind it carries an `unreachable` rule for the
/// same mark, catching hosts where 32766 was deleted (the kernel then skips the
/// unresolved `goto`) so marked traffic hard-fails instead of falling through
/// into the `auto_route` rules and looping.
pub const SINGBOX_ESCAPE_MARK: u32 = 0x4b53;
pub const SINGBOX_ESCAPE_RULE_PRIO: u32 = 8990;
pub const SINGBOX_ESCAPE_BACKSTOP_RULE_PRIO: u32 = 8991;

/// ip-rule priority of the desktop LAN rule: `not dport 53 lookup main
/// suppress_prefixlength 0`, ahead of the `auto_route` rules. sing-tun installs
/// the same rule itself, but behind its own `lookup <table>
/// suppress_prefixlength 0`. That ordering only works while its table holds a
/// single `/0`; any `route_exclude_address` (the desktop always excludes the
/// proxy server) splits it into the complement prefixes (`…, 192.0.0.0/4, …`),
/// which then capture the LAN. Repeating the rule first lets the main table's
/// specific routes (the LAN, docker bridges) win again, while DNS keeps going
/// to the tun for hijacking.
pub const SINGBOX_LAN_RULE_PRIO: u32 = 8992;

/// ip-rule priorities for off-link private LAN bypass (`tun_bypass_lan`):
/// - `8993`: `dport 53 goto 8995` skips `8994` so DNS queries to private IPs
///   (e.g. router DNS `192.168.2.1:53`) still enter the TUN for hijacking. Never
///   combine `not` with `to <cidr>` in one Linux `ip rule`, because `fib_rules`
///   inverts the entire selector (`!(dst && dport 53)`), matching all internet
///   traffic.
/// - `8994`: `to <cidr> lookup main` for each private LAN CIDR.
/// - `8995`: `nop` anchor installed before `8993` so `goto 8995` always resolves
///   even when `8996` is empty or sing-box has not installed `9000` yet.
pub const SINGBOX_LAN_DNS_SKIP_RULE_PRIO: u32 = 8993;
pub const SINGBOX_LAN_PRIVATE_RULE_PRIO: u32 = 8994;
pub const SINGBOX_LAN_DNS_ANCHOR_RULE_PRIO: u32 = 8995;

fn wire<T: serde::Serialize>(v: &T) -> String {
    serde_json::to_value(v)
        .ok()
        .and_then(|x| x.as_str().map(str::to_string))
        .unwrap_or_default()
}

/// Insertion-ordered tag set — sing-box `rule_set` order is significant, so
/// tags must keep first-seen order (a plain sorted/hashed set would reorder them).
type Tags = Vec<String>;
fn tag_insert(v: &mut Tags, s: String) {
    if !v.contains(&s) {
        v.push(s);
    }
}
fn tag_extend(v: &mut Tags, other: &Tags) {
    for t in other {
        tag_insert(v, t.clone());
    }
}

/// Format a JS `Number → String` the way `${n}s`/interval strings expect
/// (integers without a trailing `.0`).
fn num_str(v: f64) -> String {
    if v.fract() == 0.0 {
        format!("{}", v as i64)
    } else {
        format!("{v}")
    }
}

fn push_str(target: &mut Value, key: &str, value: String) {
    let arr = target
        .as_object_mut()
        .unwrap()
        .entry(key)
        .or_insert_with(|| Value::Array(Vec::new()));
    arr.as_array_mut().unwrap().push(Value::String(value));
}

fn push_num(target: &mut Value, key: &str, value: i64) {
    let arr = target
        .as_object_mut()
        .unwrap()
        .entry(key)
        .or_insert_with(|| Value::Array(Vec::new()));
    arr.as_array_mut().unwrap().push(Value::from(value));
}

fn has_match_fields(rule: &Value, keys: &[&str]) -> bool {
    let Some(o) = rule.as_object() else {
        return false;
    };
    keys.iter().any(|k| o.contains_key(*k))
}

// ---------- TLS ----------

/// Builds the sing-box `tls.ech` block from Kasumi's `tls.ech` field.
///
/// Share links, subscription generators, and core formats represent ECH in several ways:
/// 1. A boolean flag (`"1"`, `"true"`, `"yes"`): dynamic ECH querying the outbound's `server_name`.
/// 2. A domain or Xray dynamic ECH specifier (e.g. `"cloudflare-ech.com"` or
///    `"cloudflare-ech.com+https://cloudflare-dns.com/dns-query"`): sing-box requires this in
///    `query_server_name` rather than `config`.
/// 3. PEM armor: already static ECH configs PEM.
/// 4. Raw base64 `ECHConfigList`: wrapped in a `-----BEGIN ECH CONFIGS-----` PEM block.
fn build_singbox_ech(ech: &str) -> Option<Value> {
    let trimmed = ech.trim();
    if trimmed.is_empty() {
        return None;
    }

    if trimmed == "1" || trimmed.eq_ignore_ascii_case("true") || trimmed.eq_ignore_ascii_case("yes")
    {
        return Some(json!({ "enabled": true }));
    }

    if trimmed.contains("-----BEGIN ECH CONFIGS-----") {
        return Some(json!({
            "enabled": true,
            "config": ech_config_pem(trimmed),
        }));
    }

    // Dynamic ECH target domain. In Xray syntax this may be suffixed with `+<doh_url>`.
    // Valid domain names contain '.' and no '/', whereas raw base64 ECHConfigLists do not contain '.'.
    let candidate = trimmed.split('+').next().unwrap_or("").trim();
    if candidate.contains('.') && !candidate.contains('/') {
        return Some(json!({
            "enabled": true,
            "query_server_name": candidate,
        }));
    }

    Some(json!({
        "enabled": true,
        "config": ech_config_pem(trimmed),
    }))
}

/// Accepts either a raw base64 ECHConfigList (share-link form) or a value that
/// already carries the PEM armor.
fn ech_config_pem(ech: &str) -> Vec<String> {
    let trimmed = ech.trim();
    if trimmed.contains("-----BEGIN ECH CONFIGS-----") {
        return trimmed.lines().map(str::to_string).collect();
    }
    let base64: String = trimmed.split_whitespace().collect();
    let mut lines = vec!["-----BEGIN ECH CONFIGS-----".to_string()];
    lines.extend(
        base64
            .as_bytes()
            .chunks(64)
            .map(|c| String::from_utf8(c.to_vec()).unwrap_or_default()),
    );
    lines.push("-----END ECH CONFIGS-----".to_string());
    lines
}

pub fn singbox_tls_server_name(p: &Profile) -> String {
    let Some(tls) = p.tls() else {
        return String::new();
    };
    let host = p
        .transport()
        .map(|t| t.host().to_string())
        .unwrap_or_default();
    let authority = p
        .transport()
        .map(|t| t.authority().to_string())
        .unwrap_or_default();
    let address = p.endpoint().map(|e| e.address.clone()).unwrap_or_default();
    let sni = tls.sni.trim();
    let authority = authority.trim();
    let host = host.trim();
    let address = address.trim();
    if !sni.is_empty() {
        sni.to_string()
    } else if !authority.is_empty() {
        authority.to_string()
    } else if !host.is_empty() {
        host.to_string()
    } else {
        address.to_string()
    }
}

fn build_singbox_tls(p: &Profile, force: bool, s: &AdvancedSettings) -> Option<Value> {
    let tls = p.tls()?;
    let active = force || tls.security == Security::Tls || tls.security == Security::Reality;
    if !active {
        return None;
    }
    // One source decides both the hash and what it hashes: share-link pins
    // (`pinSHA256`, `pcs`) are always whole certificates, and only an imported
    // `certificate_public_key_sha256` is an SPKI pin. Reading the two from different
    // fields would pin a certificate hash as if it were a public key.
    let recorded = crate::core::singbox_tls_pin(p);
    let pin_base64 = recorded
        .as_ref()
        .and_then(|(pin, _)| normalize_cert_pin_base64(pin));
    // A pin the user configured but we cannot normalise must not become an unpinned
    // insecure dial — sing-box would then trust any certificate. Leaving verification
    // on fails closed at handshake time instead. Any non-empty pin counts as
    // configured, whitespace included: it can only be a typo, never "no pin".
    let pin_unusable = recorded.is_some() && pin_base64.is_none();
    let certs = parse_pem_chain(&tls.cert);
    let server_name = singbox_tls_server_name(p);

    let mut t = json!({
        "enabled": true,
        "server_name": server_name,
        "insecure": tls.allow_insecure && !pin_unusable,
    });
    if tls.disable_sni {
        t["disable_sni"] = true.into();
    }
    if !tls.tls_min_version.is_empty() {
        t["min_version"] = tls.tls_min_version.clone().into();
    }
    if !tls.tls_max_version.is_empty() {
        t["max_version"] = tls.tls_max_version.clone().into();
    }
    if !tls.tls_cipher_suites.is_empty() {
        t["cipher_suites"] = tls.tls_cipher_suites.clone().into();
    }
    if !tls.tls_curve_preferences.is_empty() {
        t["curve_preferences"] = tls.tls_curve_preferences.clone().into();
    }
    if let Some(certs) = &certs
        && !certs.is_empty()
    {
        t["certificate"] = json!(certs);
    }
    if s.fragment {
        if matches!(
            s.singbox_fragment,
            SingboxFragment::Record | SingboxFragment::Both
        ) {
            t["record_fragment"] = true.into();
        }
        if matches!(
            s.singbox_fragment,
            SingboxFragment::Segment | SingboxFragment::Both
        ) {
            t["fragment"] = true.into();
        }
    }
    if !tls.alpn.is_empty() {
        t["alpn"] = tls.alpn.clone().into();
    }
    // `pin_sha256` (from Hysteria2 `pinSHA256`) and `tls.pcs` (from VLESS/Trojan
    // `pcs`) are SHA-256 hashes of the full X.509 leaf certificate (DER) unless an
    // import marked them as SPKI. sing-box expects base64-encoded 32-byte hashes and
    // matches each field against what it names, so the kind picks the field.
    if let (Some(pin_b64), Some((_, kind))) = (pin_base64, recorded) {
        let field = match kind {
            PinKind::Cert | PinKind::LeafCert => "certificate_sha256",
            PinKind::Spki => "certificate_public_key_sha256",
        };
        t[field] = json!([pin_b64]);
    }
    if let Some(ech_val) = build_singbox_ech(&tls.ech) {
        t["ech"] = ech_val;
    }
    // Some outbounds reject a uTLS config: hysteria2/tuic drive their own QUIC TLS
    // stack (sing-box errors `unsupported usage for uTLS` on every dial), and the
    // naive outbound uses a chromium-style TLS (`uTLS is not supported on naive
    // outbound` at init). Skip uTLS for those.
    let no_utls = matches!(
        p,
        Profile::Hysteria2(_) | Profile::Tuic(_) | Profile::Naive(_)
    );
    if tls.fingerprint != Fingerprint::Empty && !no_utls {
        t["utls"] = json!({ "enabled": true, "fingerprint": wire(&tls.fingerprint) });
    }
    if tls.security == Security::Reality {
        t["reality"] =
            json!({ "enabled": true, "public_key": tls.public_key, "short_id": tls.short_id });
        t["insecure"] = false.into();
    }
    Some(t)
}

// ---------- transport ----------

fn build_singbox_transport(p: &Profile) -> Option<Value> {
    let t = p.transport()?;
    match t {
        Transport::Ws(w) => {
            let mut v = json!({ "type": "ws" });
            if !w.path.is_empty() {
                v["path"] = w.path.clone().into();
            }
            // The ws `Host` header: an explicit profile host wins, otherwise fall
            // back to the server domain *without* the port. Left unset, sing-box
            // sends the server address with its port (`domain:443`), which
            // host-routing gateways (edge platforms) reject with HTTP 400 — xray
            // sends the bare domain, which is why the same profile works there.
            let host = if !w.host.is_empty() {
                w.host.clone()
            } else {
                p.endpoint().map(|e| e.address.clone()).unwrap_or_default()
            };
            let mut headers = Map::new();
            if !host.is_empty() {
                headers.insert("Host".into(), host.into());
            }
            for (k, val) in &w.headers {
                headers.insert(k.clone(), val.clone().into());
            }
            if !headers.is_empty() {
                v["headers"] = Value::Object(headers);
            }
            if w.early_data > 0 {
                v["max_early_data"] = w.early_data.into();
                v["early_data_header_name"] = if w.early_data_header.is_empty() {
                    "Sec-WebSocket-Protocol".into()
                } else {
                    w.early_data_header.clone().into()
                };
            } else if !w.early_data_header.is_empty() {
                v["early_data_header_name"] = w.early_data_header.clone().into();
            }
            Some(v)
        }
        Transport::Grpc(g) => {
            let mut v = json!({ "type": "grpc", "service_name": g.service_name.clone() });
            if g.idle_timeout != 0 {
                v["idle_timeout"] = format!("{}s", g.idle_timeout).into();
            }
            if g.ping_timeout != 0 {
                v["ping_timeout"] = format!("{}s", g.ping_timeout).into();
            }
            if g.permit_without_stream {
                v["permit_without_stream"] = true.into();
            }
            Some(v)
        }
        Transport::H2(h) => {
            let mut v = json!({ "type": "http" });
            if let Some(hosts) = split_csv(&h.host) {
                v["host"] = hosts.into();
            }
            if !h.path.is_empty() {
                v["path"] = h.path.clone().into();
            }
            if h.idle_timeout != 0 {
                v["idle_timeout"] = format!("{}s", h.idle_timeout).into();
            }
            if h.ping_timeout != 0 {
                v["ping_timeout"] = format!("{}s", h.ping_timeout).into();
            }
            Some(v)
        }
        Transport::Httpupgrade(h) => {
            let mut v = json!({ "type": "httpupgrade" });
            if !h.path.is_empty() {
                v["path"] = h.path.clone().into();
            }
            if !h.host.is_empty() {
                v["host"] = h.host.clone().into();
            }
            Some(v)
        }
        Transport::Quic(_) => Some(json!({ "type": "quic" })),
        Transport::Tcp(tc) => {
            if tc.header_type != HeaderType::Http {
                return None;
            }
            let mut v = json!({ "type": "http" });
            if let Some(hosts) = split_csv(&tc.host) {
                v["host"] = hosts.into();
            }
            if !tc.path.is_empty() {
                v["path"] = tc.path.clone().into();
            }
            Some(v)
        }
        // xhttp/kcp aren't sing-box transports.
        Transport::Xhttp(_) | Transport::Kcp(_) => None,
    }
}

fn build_singbox_mux(p: &Profile, s: &AdvancedSettings) -> Option<Value> {
    if !p.mux_enabled() {
        return None;
    }
    Some(json!({ "enabled": true, "protocol": "h2mux", "max_connections": s.mux_concurrency }))
}

fn build_server_ports(ports: &str) -> Vec<String> {
    split_csv(ports)
        .unwrap_or_default()
        .into_iter()
        .map(|x| {
            let port = x.replace('-', ":");
            if port.contains(':') {
                port
            } else {
                format!("{port}:{port}")
            }
        })
        .collect()
}

// ---------- outbound per protocol ----------

/// sing-box's name for a Shadowsocks cipher. Xray's `plain`, `chacha20-poly1305`
/// and `xchacha20-poly1305` are aliases for ciphers sing-box accepts only under
/// the Shadowsocks spec names.
fn singbox_ss_method(m: SsMethod) -> String {
    match m {
        SsMethod::Plain => "none".into(),
        SsMethod::Chacha20Poly1305 => "chacha20-ietf-poly1305".into(),
        SsMethod::Xchacha20Poly1305 => "xchacha20-ietf-poly1305".into(),
        other => wire(&other),
    }
}

/// Build the sing-box outbound (or wireguard endpoint) object for a profile.
pub fn build_singbox_outbound(p: &Profile, s: &AdvancedSettings) -> Value {
    let mut base = json!({ "tag": "proxy", "type": wire_protocol(p) });
    if let Some(ep) = p.endpoint() {
        base["server"] = ep.address.clone().into();
        base["server_port"] = ep.port.into();
    }

    let apply_tls = |base: &mut Value, force: bool| {
        if let Some(tls) = build_singbox_tls(p, force, s) {
            base["tls"] = tls;
        }
    };
    let apply_transport = |base: &mut Value| {
        if let Some(tr) = build_singbox_transport(p) {
            base["transport"] = tr;
        }
    };
    let apply_mux = |base: &mut Value| {
        if let Some(mux) = build_singbox_mux(p, s) {
            base["multiplex"] = mux;
        }
    };

    match p {
        Profile::Vmess(v) => {
            base["uuid"] = v.uuid.clone().into();
            base["alter_id"] = v.alter_id.into();
            base["security"] = wire(&v.encryption).into();
            if v.packet_encoding != crate::enums::PacketEncoding::Empty {
                base["packet_encoding"] = wire(&v.packet_encoding).into();
            }
            if v.vmess_global_padding {
                base["global_padding"] = true.into();
            }
            if v.vmess_authenticated_length {
                base["authenticated_length"] = true.into();
            }
            apply_mux(&mut base);
            apply_transport(&mut base);
            apply_tls(&mut base, false);
        }
        Profile::Vless(v) => {
            base["uuid"] = v.uuid.clone().into();
            base["packet_encoding"] = if v.packet_encoding == crate::enums::PacketEncoding::Empty {
                "xudp".into()
            } else {
                wire(&v.packet_encoding).into()
            };
            if v.flow != crate::enums::Flow::Empty {
                base["flow"] = wire(&v.flow).into();
            } else {
                apply_mux(&mut base);
            }
            apply_transport(&mut base);
            apply_tls(&mut base, false);
        }
        Profile::Trojan(v) => {
            base["password"] = v.password.clone().into();
            apply_mux(&mut base);
            apply_transport(&mut base);
            apply_tls(&mut base, false);
        }
        Profile::Shadowsocks(v) => {
            base["method"] = singbox_ss_method(v.method).into();
            base["password"] = v.password.clone().into();
            match &v.transport {
                Transport::Tcp(tc) if tc.header_type == HeaderType::Http => {
                    base["plugin"] = "obfs-local".into();
                    base["plugin_opts"] = format!("obfs=http;obfs-host={};", tc.host).into();
                }
                other => {
                    let mut args = String::new();
                    match other {
                        Transport::Ws(w) => {
                            args.push_str("mode=websocket;");
                            args.push_str(&format!("host={};", w.host));
                            let path = w
                                .path
                                .replace('\\', "\\\\")
                                .replace('=', "\\=")
                                .replace(',', "\\,");
                            args.push_str(&format!("path={path};"));
                        }
                        Transport::Quic(_) => {
                            args.push_str("mode=quic;");
                            if !v.tls.sni.is_empty() {
                                args.push_str(&format!("host={};", v.tls.sni));
                            }
                        }
                        _ => {}
                    }
                    // QUIC always runs TLS: the v2ray-plugin server forces it and
                    // sing-box refuses QUIC mode without `tls`.
                    if v.tls.security == Security::Tls || matches!(v.transport, Transport::Quic(_))
                    {
                        args.push_str("tls;");
                    }
                    if !args.is_empty() {
                        base["plugin"] = "v2ray-plugin".into();
                        let opts = format!("{args}mux=0;");
                        base["plugin_opts"] = opts.trim_end_matches(';').to_string().into();
                    }
                }
            }
            apply_mux(&mut base);
        }
        Profile::Socks(v) => {
            base["version"] = "5".into();
            if !v.username.is_empty() && !v.password.is_empty() {
                base["username"] = v.username.clone().into();
                base["password"] = v.password.clone().into();
            }
        }
        Profile::Http(v) => {
            if !v.username.is_empty() && !v.password.is_empty() {
                base["username"] = v.username.clone().into();
                base["password"] = v.password.clone().into();
            }
            apply_tls(&mut base, false);
        }
        Profile::Wireguard(v) => {
            let reserved: Vec<i64> = v.reserved.iter().map(|&b| b as i64).collect();
            let mut peer = json!({
                "address": v.endpoint.address,
                "port": v.endpoint.port,
                "public_key": v.peer_public_key,
                "allowed_ips": ["0.0.0.0/0", "::/0"],
            });
            if !v.pre_shared_key.is_empty() {
                peer["pre_shared_key"] = v.pre_shared_key.clone().into();
            }
            if v.persistent_keepalive != 0 {
                peer["persistent_keepalive_interval"] = v.persistent_keepalive.into();
            }
            if !reserved.is_empty() {
                peer["reserved"] = reserved.into();
            }
            let mut wg = json!({
                "type": "wireguard",
                "tag": "proxy",
                "address": split_csv(&v.local_address).unwrap_or_else(|| vec![v.local_address.clone()]),
                "private_key": v.secret_key,
                "mtu": if v.mtu != 0 { v.mtu } else { 1408 },
                "peers": [peer],
            });
            if v.workers != 0 {
                wg["workers"] = v.workers.into();
            }
            return wg;
        }
        Profile::Hysteria2(v) => {
            base["password"] = v.password.clone().into();
            if v.obfs_type == crate::enums::Hysteria2Obfs::Salamander && !v.obfs_password.is_empty()
            {
                base["obfs"] = json!({ "type": "salamander", "password": v.obfs_password });
            }
            if v.up_mbps > 0 {
                base["up_mbps"] = v.up_mbps.into();
            }
            if v.down_mbps > 0 {
                base["down_mbps"] = v.down_mbps.into();
            }
            if !v.ports.trim().is_empty() && v.ports.contains([':', '-', ',']) {
                base.as_object_mut().unwrap().remove("server_port");
                base["server_ports"] = json!(build_server_ports(&v.ports));
                let hop = v.hop_interval.parse::<f64>().ok();
                base["hop_interval"] = match hop {
                    Some(h) if h.is_finite() && h >= 5.0 => format!("{}s", num_str(h)),
                    _ => "30s".to_string(),
                }
                .into();
            }
            apply_tls(&mut base, true);
        }
        Profile::Tuic(v) => {
            base["uuid"] = v.uuid.clone().into();
            base["password"] = v.password.clone().into();
            base["congestion_control"] = wire(&v.congestion_control).into();
            if !v.udp_relay_mode.is_empty() {
                base["udp_relay_mode"] = v.udp_relay_mode.clone().into();
            }
            if v.zero_rtt {
                base["zero_rtt_handshake"] = true.into();
            }
            if v.udp_over_stream {
                base["udp_over_stream"] = true.into();
            }
            if !v.heartbeat.is_empty() {
                base["heartbeat"] = v.heartbeat.clone().into();
            }
            apply_tls(&mut base, true);
        }
        Profile::Anytls(v) => {
            base["password"] = v.password.clone().into();
            if !v.idle_session_check_interval.is_empty() {
                base["idle_session_check_interval"] = v.idle_session_check_interval.clone().into();
            }
            if !v.idle_session_timeout.is_empty() {
                base["idle_session_timeout"] = v.idle_session_timeout.clone().into();
            }
            if v.min_idle_session != 0 {
                base["min_idle_session"] = v.min_idle_session.into();
            }
            apply_tls(&mut base, true);
        }
        Profile::Naive(v) => {
            if !v.username.is_empty() {
                base["username"] = v.username.clone().into();
            }
            base["password"] = v.password.clone().into();
            if v.insecure_concurrency > 0 {
                base["insecure_concurrency"] = v.insecure_concurrency.into();
            }
            if v.naive_quic {
                base["quic"] = true.into();
            }
            base["quic_congestion_control"] = wire(&v.congestion_control).into();
            apply_tls(&mut base, true);
        }
        Profile::Shadowtls(v) => {
            base["version"] = v.version.into();
            if !v.password.is_empty() {
                base["password"] = v.password.clone().into();
            }
            apply_tls(&mut base, true);
        }
        Profile::Custom(_) => {
            // Caller guards against this; return an empty marker instead of panicking.
            return Value::Null;
        }
    }
    base
}

fn wire_protocol(p: &Profile) -> String {
    wire(&p.protocol())
}

// ---------- DNS ----------

fn parse_hosts(v: &str) -> Option<Value> {
    if v.trim().is_empty() {
        return None;
    }
    if let Ok(Value::Object(o)) = serde_json::from_str::<Value>(v.trim()) {
        return Some(Value::Object(o));
    }
    let mut out = Map::new();
    for line in v.split('\n') {
        let mut parts = line.splitn(2, '=');
        let host = parts.next().unwrap_or("").trim();
        let ip = parts.next().unwrap_or("").trim();
        if host.is_empty() || ip.is_empty() {
            continue;
        }
        match out.get_mut(host) {
            Some(Value::Array(a)) => a.push(ip.to_string().into()),
            Some(slot) => {
                let prev = slot.clone();
                *slot = json!([prev, ip]);
            }
            None => {
                out.insert(host.to_string(), ip.to_string().into());
            }
        }
    }
    if out.is_empty() {
        None
    } else {
        Some(Value::Object(out))
    }
}

fn build_singbox_dns_rule_for_domains(
    domains: &[String],
    server: &str,
    rule_set_tags: &mut Tags,
) -> Option<Value> {
    let mut rule = json!({ "server": server });
    for d in domains {
        parse_singbox_domain(d, &mut rule, rule_set_tags);
    }
    if has_match_fields(
        &rule,
        &[
            "rule_set",
            "domain",
            "domain_suffix",
            "domain_keyword",
            "domain_regex",
        ],
    ) {
        Some(rule)
    } else {
        None
    }
}

/// Split `host`, `host:port`, or `[v6]:port` into the bare host and an optional port.
fn split_dns_host_port(s: &str) -> (String, Option<u16>) {
    let s = s.trim();
    if let Some(rest) = s.strip_prefix('[') {
        // IPv6 literal: `[addr]` or `[addr]:port`.
        if let Some((addr, after)) = rest.split_once(']') {
            let port = after.strip_prefix(':').and_then(|p| p.parse().ok());
            return (addr.to_string(), port);
        }
    }
    // A single colon means `host:port`; more than one is a bracketless IPv6 literal.
    if s.matches(':').count() == 1
        && let Some((h, p)) = s.split_once(':')
        && let Ok(port) = p.parse::<u16>()
    {
        return (h.to_string(), Some(port));
    }
    (s.to_string(), None)
}

/// Translate a DNS address into a sing-box DNS server object, honouring an optional
/// URL scheme so a single text field accepts every transport sing-box supports:
/// plain IPv4/UDP (`1.1.1.1`), DoT (`tls://…`), DoH (`https://1.1.1.1/dns-query`),
/// DoQ (`quic://…`), DoH3 (`h3://…`), `tcp://…`, and `local`/`localhost`. A bare
/// address stays plain UDP, so existing settings keep working. The `+local` xray
/// suffix collapses to the base transport. Conventions mirror v2rayN / xray-core.
fn build_singbox_dns_server(tag: &str, addr: &str, hosts: Option<&Value>) -> Value {
    let addr = addr.trim();
    if addr.eq_ignore_ascii_case("local") || addr.eq_ignore_ascii_case("localhost") {
        return json!({ "type": "local", "tag": tag });
    }

    let (scheme, rest) = match addr.split_once("://") {
        Some((s, r)) => (s.to_ascii_lowercase().replace("+local", ""), r),
        None => (String::new(), addr),
    };
    let dns_type = if scheme.is_empty() {
        "udp"
    } else {
        scheme.as_str()
    };

    // Only DoH/DoH3 carry a request path; for the rest the whole remainder is host[:port].
    let (hostport, path) = if matches!(dns_type, "https" | "h3") {
        match rest.split_once('/') {
            Some((hp, p)) => (hp, Some(format!("/{p}"))),
            None => (rest, None),
        }
    } else {
        (rest, None)
    };

    let (host, port) = split_dns_host_port(hostport);
    let mut server = json!({ "type": dns_type, "tag": tag, "server": host });
    if let Some(port) = port {
        server["server_port"] = port.into();
    }
    if let Some(path) = path.filter(|p| p != "/") {
        server["path"] = path.into();
    }
    // sing-box refuses a DNS server whose address is a domain unless it is told how
    // to resolve that domain. When the domain is explicitly mapped in static hosts,
    // bootstrap it through `hosts` without any network lookup. Otherwise fall back to
    // `local` (which is an IP in the default setup); the `local` server itself must
    // not point at itself.
    let is_domain = server["server"]
        .as_str()
        .is_some_and(|h| h.parse::<std::net::IpAddr>().is_err());
    if is_domain {
        let is_in_hosts = hosts
            .and_then(Value::as_object)
            .and_then(|m| {
                server["server"]
                    .as_str()
                    .map(|h| m.keys().any(|k| k.eq_ignore_ascii_case(h)))
            })
            .unwrap_or(false);
        if is_in_hosts {
            server["domain_resolver"] = json!({ "server": "hosts" });
        } else if tag != "local" {
            server["domain_resolver"] = json!({ "server": "local" });
        }
    }
    server
}

fn build_singbox_dns(
    s: &AdvancedSettings,
    routing_rules: &[RoutingRule],
    extra_rule_set_tags: &mut Tags,
    plan: Option<&CompiledRoutingPlan>,
    profiles: &[Profile],
) -> Value {
    let remotes = split_list(s.remote_dns.as_deref().unwrap_or(""), &DEFAULT_REMOTE_DNS);
    let domestic = split_list(s.domestic_dns.as_deref().unwrap_or(""), &["223.5.5.5"])[0].clone();
    let hosts = parse_hosts(s.dns_hosts.as_deref().unwrap_or(""));

    // The first remote server keeps the `remote` tag every rule and `final` point
    // at; the rest are `remote-2`, `remote-3`, … and only take part in the
    // fallback chain appended at the end of the rules.
    let remote_tags: Vec<String> = (0..remotes.len())
        .map(|i| {
            if i == 0 {
                "remote".to_string()
            } else {
                format!("remote-{}", i + 1)
            }
        })
        .collect();
    let mut servers: Vec<Value> = remotes
        .iter()
        .zip(&remote_tags)
        .map(|(addr, tag)| {
            let mut server = build_singbox_dns_server(tag, addr, hosts.as_ref());
            if s.dns_via_proxy {
                server["detour"] = "proxy".into();
            }
            server
        })
        .collect();
    servers.push(build_singbox_dns_server("local", &domestic, hosts.as_ref()));
    let mut rules: Vec<Value> = Vec::new();
    let mut dns_rule_set_tags = Tags::new();

    if let Some(hosts) = hosts {
        servers.push(json!({ "type": "hosts", "tag": "hosts", "predefined": &hosts }));
        // The hosts server answers its predefined names and nothing else, so an
        // answer carrying any address means the name is a host entry; anything
        // else leaves the response unmatched and falls through to the rules below.
        rules.push(json!({ "action": "evaluate", "server": "hosts" }));
        rules.push(json!({ "match_response": true, "ip_accept_any": true, "action": "respond" }));
    }
    if s.fake_dns {
        servers.push(json!({ "type": "fakeip", "tag": "fakeip", "inet4_range": FAKEIP_INET4_RANGE, "inet6_range": "fc00::/18" }));
        rules.push(json!({ "query_type": ["A", "AAAA"], "server": "fakeip" }));
    }
    let profile_ids: std::collections::HashSet<String> =
        profiles.iter().map(|p| p.meta().id.clone()).collect();
    if s.routing_mode == RoutingMode::Rules {
        for r in routing_rules {
            if !r.enabled {
                continue;
            }
            let Some(domain) = &r.domain else { continue };
            if domain.is_empty() {
                continue;
            }
            let target = plan
                .and_then(|p| p.destination_for(routing_rules, r))
                .map(|d| d.target.clone())
                .unwrap_or_else(|| r.route_target_in(&profile_ids));
            let server = match target {
                RouteTarget::Direct => "local",
                RouteTarget::Active => "remote",
                _ => continue,
            };
            if let Some(mut dr) =
                build_singbox_dns_rule_for_domains(domain, server, &mut dns_rule_set_tags)
            {
                // Scoped like the route rule, so a per-app rule doesn't move every
                // app's lookups of these domains to its resolver.
                push_source_matchers(r, &mut dr);
                rules.push(dr);
            }
        }
    }
    // Skipped in fake-DNS configs: the fakeip rule ahead of it takes every A/AAAA
    // query and other query types carry no addresses to match.
    if !s.fake_dns {
        rules.push(json!({ "action": "evaluate", "server": "local" }));
        rules.push(json!({ "match_response": true, "ip_is_private": true, "action": "respond" }));
    }
    // Several remote servers: query all of them at once and answer with the first
    // successful response in list order, so a dead or blocked primary falls through
    // to the next one instead of failing the lookup. A single server needs no chain;
    // `final` still catches the case where every server failed.
    if remote_tags.len() > 1 {
        for tag in &remote_tags {
            rules.push(json!({ "action": "evaluate", "server": tag, "tag": tag }));
        }
        for tag in &remote_tags {
            rules.push(
                json!({ "match_response": tag, "response_rcode": "NOERROR", "action": "respond" }),
            );
        }
    }

    let mut dns = json!({
        "servers": servers,
        "final": "remote",
        "strategy": if s.ipv6_enabled.unwrap_or(false) { "prefer_ipv4" } else { "ipv4_only" },
    });
    if !rules.is_empty() {
        dns.as_object_mut()
            .unwrap()
            .insert("rules".into(), Value::Array(rules));
    }
    tag_extend(extra_rule_set_tags, &dns_rule_set_tags);
    dns
}

// ---------- structured routing ----------

/// Match fields that narrow a rule to where the connection came from: the local
/// process or Android package, or the source address.
const SOURCE_MATCH_FIELDS: [&str; 5] = [
    "process_name",
    "process_path",
    "process_path_regex",
    "package_name",
    "source_ip_cidr",
];

/// Escape a literal for a Go (RE2) regular expression.
fn regex_literal(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if r"\.+*?()|[]{}^$".contains(c) {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// Add the rule's source matchers to a sing-box route or DNS rule. A process
/// entry is a bare name, an absolute path, or a directory ending in `/` (the same
/// forms xray's `process` takes), each mapped to the sing-box field for it.
fn push_source_matchers(rule: &RoutingRule, out: &mut Value) {
    for name in rule.process.iter().flatten().map(|x| x.trim()) {
        if name.is_empty() {
            continue;
        }
        if name.ends_with('/') || name.ends_with('\\') {
            push_str(
                out,
                "process_path_regex",
                format!("^{}", regex_literal(name)),
            );
        } else if name.contains(['/', '\\']) {
            push_str(out, "process_path", name.to_string());
        } else {
            push_str(out, "process_name", name.to_string());
        }
    }
    for pkg in rule.package_name.iter().flatten().map(|x| x.trim()) {
        if !pkg.is_empty() {
            push_str(out, "package_name", pkg.to_string());
        }
    }
    for cidr in rule.source_ip.iter().flatten().map(|x| x.trim()) {
        if !cidr.is_empty() {
            push_str(out, "source_ip_cidr", cidr.to_string());
        }
    }
}

fn build_base_singbox_rule(
    rule: &RoutingRule,
    resolve: &dyn Fn(&RoutingRule) -> Option<String>,
) -> Value {
    // The resolver owns the destination (plan destination when present): a
    // `None` verdict is the block/reject destination, rendered as an action
    // with no outbound. The legacy string is never consulted here.
    let mut out = match resolve(rule) {
        None => json!({ "action": "reject" }),
        Some(tag) => json!({ "outbound": tag }),
    };
    if let Some(port) = rule.port.as_deref().filter(|p| !p.trim().is_empty()) {
        for item in split_csv(port).unwrap_or_default() {
            if item.contains('-') {
                push_str(&mut out, "port_range", item.replace('-', ":"));
            } else if let Ok(n) = item.parse::<i64>() {
                push_num(&mut out, "port", n);
            }
        }
    }
    if let Some(net) = &rule.network {
        out["network"] = json!(split_csv(&wire(net)).unwrap_or_default());
    }
    if let Some(proto) = &rule.protocol
        && !proto.is_empty()
    {
        out["protocol"] = json!(proto);
    }
    push_source_matchers(rule, &mut out);
    out
}

fn parse_singbox_domain(value: &str, rule: &mut Value, rule_set_tags: &mut Tags) -> bool {
    let domain = value.trim();
    if domain.is_empty()
        || domain.starts_with('#')
        || domain.starts_with("ext:")
        || domain.starts_with("ext-domain:")
    {
        return false;
    }
    if let Some(rest) = domain.strip_prefix("geosite:") {
        let tag = format!("geosite-{}", rest.to_lowercase());
        push_str(rule, "rule_set", tag.clone());
        tag_insert(rule_set_tags, tag);
        return true;
    }
    if let Some(rest) = domain.strip_prefix("regexp:") {
        push_str(rule, "domain_regex", rest.replace("\\,", ","));
        return true;
    }
    if let Some(rest) = domain.strip_prefix("domain:") {
        push_str(rule, "domain_suffix", rest.to_string());
        return true;
    }
    if let Some(rest) = domain.strip_prefix("full:") {
        push_str(rule, "domain", rest.to_string());
        return true;
    }
    if let Some(rest) = domain.strip_prefix("keyword:") {
        push_str(rule, "domain_keyword", rest.to_string());
        return true;
    }
    if let Some(rest) = domain.strip_prefix("dotless:") {
        push_str(rule, "domain_keyword", rest.to_string());
        return true;
    }
    push_str(rule, "domain_keyword", domain.to_string());
    true
}

fn parse_singbox_ip(value: &str, rule: &mut Value, rule_set_tags: &mut Tags) -> bool {
    let ip = value.trim();
    if ip.is_empty() || ip.starts_with("ext:") || ip.starts_with("ext-ip:") {
        return false;
    }
    if ip == "geoip:private" {
        rule["ip_is_private"] = true.into();
        return true;
    }
    if ip == "geoip:!private" {
        rule["ip_is_private"] = false.into();
        return true;
    }
    if let Some(rest) = ip.strip_prefix("geoip:!") {
        let tag = format!("geoip-{}", rest.to_lowercase());
        push_str(rule, "rule_set", tag.clone());
        rule["invert"] = true.into();
        tag_insert(rule_set_tags, tag);
        return true;
    }
    if let Some(rest) = ip.strip_prefix("geoip:") {
        let tag = format!("geoip-{}", rest.to_lowercase());
        push_str(rule, "rule_set", tag.clone());
        tag_insert(rule_set_tags, tag);
        return true;
    }
    push_str(rule, "ip_cidr", ip.to_string());
    true
}

fn build_rule_set_objects(rule_set_tags: &Tags, srs_dir: &str) -> Option<Vec<Value>> {
    if rule_set_tags.is_empty() {
        return None;
    }
    Some(
        rule_set_tags
            .iter()
            .map(|tag| {
                json!({
                    "type": "local", "format": "binary", "tag": tag,
                    "path": if srs_dir.is_empty() { format!("{tag}.srs") } else { format!("{srs_dir}/{tag}.srs") },
                })
            })
            .collect(),
    )
}

struct StructuredRules {
    rules: Vec<Value>,
    ip_rules: Vec<Value>,
    rule_set_tags: Tags,
}

fn build_structured_singbox_rules(
    routing_rules: &[RoutingRule],
    resolve: &dyn Fn(&RoutingRule) -> Option<String>,
) -> StructuredRules {
    let mut rules = Vec::new();
    let mut ip_rules = Vec::new();
    let mut rule_set_tags = Tags::new();

    for item in routing_rules {
        if !item.enabled {
            continue;
        }
        let base = build_base_singbox_rule(item, resolve);
        let mut emitted = false;

        if let Some(domain) = &item.domain
            && !domain.is_empty()
        {
            let mut domain_rule = base.clone();
            for d in domain {
                parse_singbox_domain(d, &mut domain_rule, &mut rule_set_tags);
            }
            if has_match_fields(
                &domain_rule,
                &[
                    "rule_set",
                    "domain",
                    "domain_suffix",
                    "domain_keyword",
                    "domain_regex",
                ],
            ) {
                rules.push(domain_rule);
                emitted = true;
            }
        }
        if let Some(ip) = &item.ip
            && !ip.is_empty()
        {
            let mut ip_rule = base.clone();
            for addr in ip {
                parse_singbox_ip(addr, &mut ip_rule, &mut rule_set_tags);
            }
            if has_match_fields(&ip_rule, &["rule_set", "ip_cidr", "ip_is_private"]) {
                rules.push(ip_rule.clone());
                ip_rules.push(ip_rule);
                emitted = true;
            }
        }
        // A rule whose domains and IPs all parse to nothing is left out rather than
        // widened to its port or network alone.
        let names_destinations = item.domain.as_ref().is_some_and(|d| !d.is_empty())
            || item.ip.as_ref().is_some_and(|ip| !ip.is_empty());
        let other_fields = ["port", "port_range", "network", "protocol"];
        if !emitted
            && !names_destinations
            && (has_match_fields(&base, &other_fields)
                || has_match_fields(&base, &SOURCE_MATCH_FIELDS))
        {
            rules.push(base);
        }
    }

    StructuredRules {
        rules,
        ip_rules,
        rule_set_tags,
    }
}

/// Whether `rule` matches every connection once built, so sing-box never reaches
/// the rules after it (including the resolve step and the IP checks the builder
/// appends). That holds when the built rule keeps no condition but ports and
/// transports covering everything, as malformed ports can leave behind.
pub fn matches_every_connection(rule: &RoutingRule) -> bool {
    let built =
        build_structured_singbox_rules(std::slice::from_ref(rule), &|r: &RoutingRule| match r
            .route_target()
        {
            RouteTarget::Block => None,
            target => Some(target.legacy_tag()),
        });
    let [only] = built.rules.as_slice() else {
        return false;
    };
    let Some(fields) = only.as_object() else {
        return false;
    };
    let mut ranges: Vec<(u32, u32)> = Vec::new();
    for (key, value) in fields {
        match key.as_str() {
            "outbound" | "action" => {}
            "network" => {
                let has = |n: &str| value.as_array().is_some_and(|a| a.iter().any(|v| v == n));
                if !(has("tcp") && has("udp")) {
                    return false;
                }
            }
            "port" => {
                for p in value.as_array().into_iter().flatten() {
                    let Some(p) = p.as_u64().and_then(|p| u32::try_from(p).ok()) else {
                        return false;
                    };
                    ranges.push((p, p));
                }
            }
            "port_range" => {
                for r in value.as_array().into_iter().flatten() {
                    let bounds = r
                        .as_str()
                        .and_then(|r| r.split_once(':'))
                        .and_then(|(a, b)| {
                            Some((a.trim().parse::<u32>().ok()?, b.trim().parse::<u32>().ok()?))
                        });
                    let Some((a, b)) = bounds else {
                        return false;
                    };
                    ranges.push((a.min(b), a.max(b)));
                }
            }
            _ => return false,
        }
    }
    if !fields.contains_key("port") && !fields.contains_key("port_range") {
        return true;
    }
    ranges.sort_unstable();
    let mut reached = 0;
    for (from, to) in ranges {
        if from > reached + 1 {
            break;
        }
        reached = reached.max(to);
    }
    reached >= u32::from(u16::MAX)
}

fn build_singbox_resolve_rule(s: &AdvancedSettings) -> Value {
    json!({ "action": "resolve", "strategy": wire(&s.domain_strategy4_singbox) })
}

// ---------- tun inbounds ----------

/// The base sing-box `tun` inbound shared by the native tun ([`build_singbox_tun_inbounds`])
/// and the sidecar bridge ([`build_singbox_bridge_config`]): the common
/// `type`/`address`/`mtu` shape. `stack` is omitted so sing-box 1.15+ uses
/// sing-tun's built-in TCP/IP stack without deprecation warnings.
/// `interface_name` is pinned only when the caller names the device (the bridge;
/// the native auto_route tun lets sing-box name it). `auto_route` and any
/// per-uid / iproute2 fields are layered by the caller.
fn singbox_tun_inbound(tag: &str, iface: Option<&str>, address: Value, mtu: i64) -> Value {
    let mut ib = json!({
        "type": "tun", "tag": tag,
        "address": address, "mtu": mtu,
    });
    if let Some(name) = iface {
        ib["interface_name"] = json!(name);
    }
    ib
}

fn build_singbox_tun_inbounds(s: &AdvancedSettings, force_tun: bool) -> Vec<Value> {
    let force_uids: Vec<i64> = s
        .app_filter
        .iter()
        .filter(|(_, m)| **m == AppFilterMode::ForceProxy)
        .filter_map(|(k, _)| app_filter_uid(k).map(i64::from))
        .collect();
    let bypass_uids: Vec<i64> = s
        .app_filter
        .iter()
        .filter(|(_, m)| **m == AppFilterMode::Bypass)
        .filter_map(|(k, _)| app_filter_uid(k).map(i64::from))
        .collect();

    let v6 = s.ipv6_enabled.unwrap_or(false);
    let main_addr = if v6 {
        json!([crate::tun::TUN_IPV4_CIDR, crate::tun::TUN_IPV6_CIDR])
    } else {
        json!([crate::tun::TUN_IPV4_CIDR])
    };
    // Per-app bypass/force uids only (the Android app filter; empty elsewhere).
    // Whether uid 0 also skips the tun is a platform decision, not the builder's:
    // Android's root-binary model adds it in `tune_config` (the daemon and core run
    // as root and must not be captured), while desktop tunnels root like any other
    // uid and escapes the core's own traffic by fwmark (`SINGBOX_ESCAPE_MARK`).
    let mut exclude_uid = bypass_uids;
    exclude_uid.extend(force_uids.iter().copied());

    let mut main_tun = singbox_tun_inbound("tun-in", None, main_addr, s.tun_mtu);
    main_tun["auto_route"] = json!(true);
    main_tun["strict_route"] = json!(s.strict_route);
    if !exclude_uid.is_empty() {
        main_tun["exclude_uid"] = json!(exclude_uid);
    }
    // User-specified TUN exclusions (e.g. docker bridge networks): excluded at the
    // OS routing level via `route_exclude_address`, so they never enter the tun.
    // Sorted + de-duplicated here for deterministic output; the desktop layers the
    // proxy-server bypass in at runtime (`src-tauri/src/desktop/singbox.rs`), which
    // merges rather than overwrites this list.
    let exclude_cidrs: Vec<String> = s
        .tun_exclude_cidrs()
        .into_iter()
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect();
    if !exclude_cidrs.is_empty() {
        main_tun["route_exclude_address"] = json!(exclude_cidrs);
    }
    let mut inbounds = vec![main_tun];
    if force_tun && !force_uids.is_empty() {
        let force_addr = if v6 {
            json!([crate::tun::TUN2_IPV4_CIDR, crate::tun::TUN2_IPV6_CIDR])
        } else {
            json!([crate::tun::TUN2_IPV4_CIDR])
        };
        let mut force_inbound = singbox_tun_inbound("tun-force", None, force_addr, s.tun_mtu);
        force_inbound["auto_route"] = json!(true);
        // Both tuns auto_route, so the force tun MUST own a separate iproute2 table +
        // rule range — otherwise it tries to add the default route to tun-in's table
        // (2022) and sing-box FATALs with "add route 0: file exists". The kernel
        // filters packets into each tun by uid, then each tun's default route lives in
        // its own table.
        force_inbound["iproute2_table_index"] = json!(SINGBOX_FORCE_TABLE);
        force_inbound["iproute2_rule_index"] = json!(SINGBOX_FORCE_RULE_PRIO);
        force_inbound["strict_route"] = json!(s.strict_route);
        force_inbound["include_uid"] = json!(force_uids);
        // Same user exclusions apply to the force tun (Android force-proxy uids).
        if !exclude_cidrs.is_empty() {
            force_inbound["route_exclude_address"] = json!(exclude_cidrs);
        }
        inbounds.push(force_inbound);
    }
    inbounds
}

/// Build the config for a **sidecar sing-box** used as an external TUN engine in front
/// of a non-sing-box core (the `SingboxTun` engine on e.g. xray). It gives the user
/// sing-box's TUN stack without switching proxy cores: it terminates the tun and
/// forwards everything to the core's local SOCKS, exactly like tun2socks/hev but with
/// sing-box's implementation. Reuses [`singbox_tun_inbound`] so the tun shape is
/// single-sourced with the native path.
///
/// `auto_route` is **off**: this is a plain userspace-tun helper, so the OS routing
/// the desktop/daemon install around every external engine (split-default + server
/// bypass) drives traffic into the tun, and the core's own uplink-bound outbounds
/// escape it. `ipv6_cidr` is omitted on IPv4-only data-paths.
pub fn build_singbox_bridge_config(
    iface: &str,
    ipv4_cidr: &str,
    ipv6_cidr: Option<&str>,
    socks_port: u16,
    mtu: i64,
    log_level: &str,
) -> String {
    let mut address = vec![Value::String(ipv4_cidr.to_owned())];
    if let Some(v6) = ipv6_cidr {
        address.push(Value::String(v6.to_owned()));
    }
    let mut tun = singbox_tun_inbound("tun-in", Some(iface), Value::Array(address), mtu);
    tun["auto_route"] = json!(false);
    let cfg = json!({
        "log": { "level": log_level },
        "inbounds": [tun],
        // One outbound: the fronted core's local SOCKS. Everything captured goes there
        // and the core (xray) does the real geo/rule/direct routing — exactly like
        // tun2socks/hev. The sidecar makes no direct connections of its own (which the
        // split-default could recapture), and its upstream to the SOCKS is loopback,
        // never captured by the tun it terminates.
        "outbounds": [
            { "type": "socks", "tag": "proxy", "server": "127.0.0.1", "server_port": socks_port },
        ],
        "route": { "final": "proxy" },
    });
    // Infallible for this plain shape.
    serde_json::to_string(&cfg).expect("sidecar sing-box config serializes")
}

// ---------- route ----------

fn build_singbox_route(
    s: &AdvancedSettings,
    routing_rules: &[RoutingRule],
    extra_rule_set_tags: &Tags,
    resolve: &dyn Fn(&RoutingRule) -> Option<String>,
    srs_dir: &str,
    no_private_bypass: bool,
) -> Value {
    let mut rules: Vec<Value> = Vec::new();
    let mut rule_set_tags: Tags = Tags::new();
    let ds = s.domain_strategy;
    let private_rule =
        (!no_private_bypass).then(|| json!({ "ip_is_private": true, "outbound": "direct" }));
    let mut retry_ip_rules: Vec<Value> = private_rule.iter().cloned().collect();

    if s.routing_mode == RoutingMode::Rules {
        let structured = build_structured_singbox_rules(routing_rules, resolve);
        if ds == DomainStrategy::IpOnDemand {
            rules.push(build_singbox_resolve_rule(s));
        }
        if let Some(pr) = &private_rule {
            rules.push(pr.clone());
        }
        rules.extend(structured.rules.iter().cloned());
        retry_ip_rules.extend(structured.ip_rules.iter().cloned());
        tag_extend(&mut rule_set_tags, &structured.rule_set_tags);
    } else {
        if ds == DomainStrategy::IpOnDemand {
            rules.push(build_singbox_resolve_rule(s));
        }
        if let Some(pr) = private_rule {
            rules.push(pr);
        }
    }

    if ds == DomainStrategy::IpIfNonMatch {
        rules.push(build_singbox_resolve_rule(s));
        rules.extend(retry_ip_rules.iter().cloned());
    }

    // Always-on bypass-geo rule for the `force-in` inbound (app's own fetches); the
    // per-app force path adds the tun-force rule the same way when enabled. Both sit
    // ahead of the geo/user rules.
    rules.insert(0, json!({ "inbound": ["force-in"], "outbound": "proxy" }));
    // Only a uid entry gets a tun-force inbound (`build_singbox_tun_inbounds`); a
    // desktop program entry is routed by process (`app_process`).
    let has_force = s
        .app_filter
        .iter()
        .any(|(k, m)| *m == AppFilterMode::ForceProxy && app_filter_uid(k).is_some());
    if has_force {
        rules.insert(0, json!({ "inbound": ["tun-force"], "outbound": "proxy" }));
    }
    if s.domain_sniffing {
        rules.insert(0, json!({ "protocol": ["dns"], "action": "hijack-dns" }));
        rules.insert(0, json!({ "action": "sniff" }));
    }

    tag_extend(&mut rule_set_tags, extra_rule_set_tags);

    let mut route = json!({
        "rules": rules,
        "final": "proxy",
        // Bind every dial to the default uplink device (L3 escape from our own tun,
        // and the only escape on Windows). A loopback-dialing object is exempted per
        // object afterwards by `preserve_loopback_singbox_egress`.
        "auto_detect_interface": true,
        "default_domain_resolver": { "server": "local" },
    });
    if let Some(rs) = build_rule_set_objects(&rule_set_tags, srs_dir)
        && !rs.is_empty()
    {
        route["rule_set"] = json!(rs);
    }
    route
}

// ---------- full config ----------

struct ProfileTargets {
    outbounds: Vec<Value>,
    endpoints: Vec<Value>,
    resolved: std::collections::HashMap<String, String>,
}

fn build_singbox_profile_targets(
    active: Option<&Profile>,
    s: &AdvancedSettings,
    routing_rules: &[RoutingRule],
    profiles: &[Profile],
    plan: Option<&CompiledRoutingPlan>,
) -> Result<ProfileTargets, String> {
    let mut resolved = std::collections::HashMap::new();
    let mut outbounds = Vec::new();
    let mut endpoints = Vec::new();
    if s.routing_mode == RoutingMode::Rules {
        // Referenced profile destinations come from the plan when present
        // (its resolved targets and fallback decisions); the plan-less path
        // keeps the typed target as the reference, never a decoded string.
        let mut referenced: Vec<String> = Vec::new();
        if let Some(plan) = plan {
            for dest in &plan.destinations {
                if dest.enabled
                    && dest.renderable
                    && let RouteTarget::Profile { id } = &dest.target
                    && !referenced.contains(id)
                {
                    referenced.push(id.clone());
                }
            }
        } else {
            // Plan-less path: resolve with the stored-profile context so a
            // legacy-only tag naming a stored profile (`active`,
            // `group:<id>`) agrees with the compiled plan instead of the
            // context-free decode.
            let profile_ids: std::collections::HashSet<String> =
                profiles.iter().map(|p| p.meta().id.clone()).collect();
            for r in routing_rules {
                if r.enabled
                    && let RouteTarget::Profile { id } = r.route_target_in(&profile_ids)
                    && !referenced.contains(&id)
                {
                    referenced.push(id);
                }
            }
        }
        let dest_for = |id: &str| {
            plan.and_then(|p| {
                p.destinations
                    .iter()
                    .find(|d| d.target == RouteTarget::profile(id))
            })
        };
        for id in referenced {
            if active.is_some_and(|p| p.meta().id == id) {
                resolved.insert(id, "proxy".to_string());
                continue;
            }
            let falls_back = match dest_for(&id) {
                Some(dest) => dest.fallback.is_some(),
                None => profiles
                    .iter()
                    .find(|p| p.meta().id == id)
                    .is_none_or(|profile| {
                        rule_target_fallback(profile, CoreEngine::SingBox, profiles).is_some()
                    }),
            };
            match profiles.iter().find(|p| p.meta().id == id) {
                Some(profile) if !falls_back => {
                    // Only now, when the outbound will really be emitted, does
                    // a typed profile named `direct` collide with the built-in
                    // direct outbound: reject instead of duplicating its tag.
                    // Fallback-only references keep the proxy fallback, and
                    // legacy-only `direct` rules resolve to the special.
                    if id == "direct" {
                        return Err(
                            "a rule targets profile \"direct\", whose outbound tag collides \
                             with the built-in direct outbound"
                                .into(),
                        );
                    }
                    // Emit under the registry tag, not the raw id: a member
                    // rides its stable tag, and a raw id could squat another
                    // member's assigned tag (skipping that member entirely).
                    let emitted_tag = plan
                        .and_then(|p| p.emitted.tag_for_profile(&id))
                        .unwrap_or(&id)
                        .to_string();
                    let mut target = build_singbox_outbound(profile, s);
                    if let Some(o) = target.as_object_mut() {
                        o.insert("tag".into(), emitted_tag.clone().into());
                    }
                    if matches!(profile, Profile::Wireguard(_)) {
                        endpoints.push(target);
                    } else {
                        outbounds.push(target);
                    }
                    resolved.insert(id.clone(), emitted_tag);
                }
                _ => {
                    resolved.insert(id, "proxy".to_string());
                }
            }
        }
    }
    Ok(ProfileTargets {
        outbounds,
        endpoints,
        resolved,
    })
}

/// Point the active sing-box core at a persistent cache file. The core restarts on
/// every settings change, and without the cache each restart forgets the fake-IP
/// mappings apps are still connected to (their connections break) and starts DNS
/// cold. Only the long-running core gets it: the file is an exclusively locked
/// database, so the short-lived test cores started alongside must not share it.
pub fn apply_singbox_cache_file(config: &mut Value, path: &str, s: &AdvancedSettings) {
    let Some(cfg) = config.as_object_mut() else {
        return;
    };
    let experimental = cfg.entry("experimental").or_insert_with(|| json!({}));
    experimental["cache_file"] = json!({
        "enabled": true,
        "path": path,
        "store_fakeip": s.fake_dns,
        "store_dns": true,
    });
}

/// Chain the outbound (or wireguard endpoint) built for `p` to its hops
/// ([`chain_hops`]) with sing-box `detour`: `ob` dials through the first hop, each
/// hop through the next. Hops not yet in the config are appended — wireguard ones
/// to `endpoints`, the rest to `outbounds` — tagged by profile id like the routing
/// targets (`emitted` holds the tags already present).
#[allow(clippy::too_many_arguments)]
fn attach_chain(
    p: &Profile,
    ob: &mut Value,
    s: &AdvancedSettings,
    profiles: &[Profile],
    outbounds: &mut Vec<Value>,
    endpoints: &mut Vec<Value>,
    emitted: &mut std::collections::HashSet<String>,
    plan: Option<&crate::routing_plan::CompiledRoutingPlan>,
) -> Result<(), String> {
    // A hop that rides as a group member dials its stable member tag, never
    // its raw (churning) profile id; without a plan, ids are the tags.
    let tag_of = |id: &str| -> String {
        plan.and_then(|plan| plan.emitted.tag_for_profile(id))
            .unwrap_or(id)
            .to_string()
    };
    let hops = chain_hops(p, profiles)?;
    let Some(first) = hops.first() else {
        return Ok(());
    };
    if let Err(conflict) = crate::core::chain_forced_core(p, profiles) {
        return Err(conflict.to_string());
    }
    ob["detour"] = tag_of(first.meta().id.as_str()).as_str().into();
    for (i, hop) in hops.iter().enumerate() {
        let tag = &tag_of(hop.meta().id.as_str());
        if !emitted.insert(tag.clone()) {
            continue;
        }
        if let Some(conflict) = crate::core::singbox_admission_conflict(hop) {
            return Err(format!(
                "proxy chain hop \"{}\": {}",
                hop.meta().remarks,
                conflict
            ));
        }
        let mut hop_ob = build_singbox_outbound(hop, s);
        hop_ob["tag"] = tag.as_str().into();
        if let Some(next) = hops.get(i + 1) {
            hop_ob["detour"] = tag_of(next.meta().id.as_str()).as_str().into();
        }
        if matches!(hop, Profile::Wireguard(_)) {
            endpoints.push(hop_ob);
        } else {
            outbounds.push(hop_ob);
        }
    }
    Ok(())
}

/// Build-time inputs the neutral builder can't infer.
#[derive(Default, Clone, Copy)]
pub struct SingboxBuildOpts<'a> {
    pub no_tun: bool,
    /// Add the force-proxy apps' tun beside the native one.
    pub force_tun: bool,
    /// Bind local inbounds to 127.0.0.1 without auth (for diagnostic probes).
    pub loopback_only: bool,
    /// Omit the automatic `ip_is_private -> direct` rule (when `tun_bypass_lan`
    /// is off in TUN mode so private addresses can be proxied).
    pub no_private_bypass: bool,
    pub srs_dir: &'a str,
}

/// What a sing-box launch routes to by default: one profile's outbound, or a
/// compiled proxy group (tagged `proxy` by the routing plan).
pub enum SingboxRoot<'a> {
    Profile(&'a Profile),
    Group(&'a CompiledProxyGroup),
}

pub fn build_singbox_config(
    p: &Profile,
    s: &AdvancedSettings,
    routing_rules: &[RoutingRule],
    profiles: &[Profile],
    opts: SingboxBuildOpts,
) -> Result<Value, String> {
    build_singbox_config_rooted(
        SingboxRoot::Profile(p),
        s,
        routing_rules,
        profiles,
        opts,
        None,
    )
}

pub fn build_singbox_config_rooted(
    root: SingboxRoot,
    s: &AdvancedSettings,
    routing_rules: &[RoutingRule],
    profiles: &[Profile],
    opts: SingboxBuildOpts,
    plan: Option<&CompiledRoutingPlan>,
) -> Result<Value, String> {
    // Structured rules are only consumed in Rules mode (see core_config.rs);
    // a group target there fails closed without a compiled plan.
    if s.routing_mode == crate::state::RoutingMode::Rules {
        crate::routing_plan::ensure_rules_compiled(
            routing_rules,
            plan,
            CoreEngine::SingBox,
            profiles,
        )
        .map_err(|e| e.to_string())?;
    }
    if let SingboxRoot::Group(group) = &root
        && plan.is_none_or(|plan| plan.groups.by_id(&group.id).is_none())
    {
        return Err(GroupBuildError::MissingGroup {
            id: group.id.clone(),
            context: "active target".into(),
        }
        .to_string());
    }
    let profile_root = match &root {
        SingboxRoot::Profile(p) => Some(*p),
        SingboxRoot::Group(_) => None,
    };
    if let Some(p) = profile_root
        && matches!(p, Profile::Custom(_))
    {
        return Err("custom profiles run on Xray, not sing-box".to_string());
    }
    let socks_port = s.local_socks_port.unwrap_or(DEFAULT_LOCAL_SOCKS_PORT);
    if let Some(p) = profile_root {
        if let Some(conflict) = crate::core::singbox_admission_conflict(p) {
            return Err(conflict.to_string());
        }
        if let Err(conflict) = crate::core::chain_forced_core(p, profiles) {
            return Err(conflict.to_string());
        }
    }
    let mut proxy = profile_root.map(|p| build_singbox_outbound(p, s));
    let is_endpoint = profile_root.is_some_and(|p| matches!(p, Profile::Wireguard(_)));
    let mut targets =
        build_singbox_profile_targets(profile_root, s, routing_rules, profiles, plan)?;
    let mut hop_outbounds: Vec<Value> = Vec::new();
    let mut hop_endpoints: Vec<Value> = Vec::new();
    let mut emitted: std::collections::HashSet<String> = targets
        .outbounds
        .iter()
        .chain(&targets.endpoints)
        .filter_map(|o| o["tag"].as_str().map(str::to_string))
        .collect();
    if let Some(p) = profile_root {
        attach_chain(
            p,
            proxy.as_mut().expect("profile root builds its outbound"),
            s,
            profiles,
            &mut hop_outbounds,
            &mut hop_endpoints,
            &mut emitted,
            plan,
        )?;
    }
    for target in targets
        .outbounds
        .iter_mut()
        .chain(targets.endpoints.iter_mut())
    {
        let id = target["tag"].as_str().unwrap_or_default().to_string();
        // Targets carry registry tags now; resolve the profile back through
        // the registry. With a plan, only a registered mapping may match —
        // an unregistered profile whose raw id equals a generated tag must
        // never claim another profile's outbound (and its hops). Without a
        // plan, tags are raw ids.
        if let Some(tp) = profiles.iter().find(|x| match plan {
            Some(plan) => plan.emitted.tag_for_profile(&x.meta().id) == Some(id.as_str()),
            None => x.meta().id == id,
        }) {
            attach_chain(
                tp,
                target,
                s,
                profiles,
                &mut hop_outbounds,
                &mut hop_endpoints,
                &mut emitted,
                plan,
            )?;
        }
    }
    // Compiled group members build as ordinary profile outbounds under the
    // stable tags the plan's registry assigned; the
    // active profile's own outbound is the `proxy` one, so a member naming
    // it needs no second outbound. Chains attach like rule targets.
    let active_id = profile_root.map(|p| p.meta().id.as_str());
    let mut member_outbounds: Vec<Value> = Vec::new();
    let mut member_endpoints: Vec<Value> = Vec::new();
    let mut group_outbounds: Vec<Value> = Vec::new();
    if let Some(plan) = plan {
        for member in plan.groups.groups.iter().flat_map(|g| g.members.iter()) {
            let pid = member.profile_id.as_str();
            let tag = plan.emitted.tag_for_profile(pid).unwrap_or(pid);
            if Some(pid) == active_id || !emitted.insert(tag.to_string()) {
                continue;
            }
            let Some(mp) = profiles.iter().find(|x| x.meta().id == pid) else {
                continue;
            };
            if let Some(conflict) = crate::core::singbox_admission_conflict(mp) {
                return Err(format!(
                    "proxy group member \"{}\": {}",
                    mp.meta().remarks,
                    conflict
                ));
            }
            let mut ob = build_singbox_outbound(mp, s);
            ob["tag"] = tag.into();
            if matches!(mp, Profile::Wireguard(_)) {
                member_endpoints.push(ob);
            } else {
                member_outbounds.push(ob);
            }
        }
        for member in plan.groups.groups.iter().flat_map(|g| g.members.iter()) {
            let pid = member.profile_id.as_str();
            let tag = plan.emitted.tag_for_profile(pid).unwrap_or(pid);
            let Some(target) = member_outbounds
                .iter_mut()
                .chain(member_endpoints.iter_mut())
                .find(|o| o["tag"] == tag)
            else {
                continue;
            };
            if let Some(tp) = profiles.iter().find(|x| x.meta().id == pid) {
                attach_chain(
                    tp,
                    target,
                    s,
                    profiles,
                    &mut hop_outbounds,
                    &mut hop_endpoints,
                    &mut emitted,
                    Some(plan),
                )?;
            }
        }
        // The Manual selection is not encoded here (no `default`): the
        // semantic config is selection-independent; the runtime stage
        // applies it. Auto urltest carries its normalized probe options;
        // the idle timeout follows a long interval (with margin, clamped to
        // sing-box's duration bound) so cached results cannot expire
        // between probes.
        for group in &plan.groups.groups {
            let tags: Vec<Value> = group
                .member_profile_ids()
                .into_iter()
                .map(|pid| {
                    if Some(pid) == active_id {
                        Value::from("proxy")
                    } else {
                        Value::from(plan.emitted.tag_for_profile(pid).unwrap_or(pid))
                    }
                })
                .collect();
            let ob = match group.mode {
                ProxyGroupMode::Manual => {
                    json!({ "type": "selector", "tag": group.tag, "outbounds": tags })
                }
                ProxyGroupMode::AutoLatency => {
                    let (Some(url), Some(interval)) = (&group.probe_url, group.probe_interval)
                    else {
                        return Err(GroupBuildError::InvalidProbeOptions {
                            id: group.id.clone(),
                            reason: "auto-latency group was compiled without probe options".into(),
                        }
                        .to_string());
                    };
                    let idle_secs = interval
                        .as_secs()
                        .saturating_add(60)
                        .clamp(1800, 9_223_372_036);
                    json!({
                        "type": "urltest", "tag": group.tag, "outbounds": tags,
                        "url": url, "interval": format!("{}s", interval.as_secs()),
                        "idle_timeout": format!("{idle_secs}s"),
                    })
                }
            };
            group_outbounds.push(ob);
        }
    }
    let mut shared_rule_set_tags = Tags::new();
    let dns = build_singbox_dns(s, routing_rules, &mut shared_rule_set_tags, plan, profiles);

    // Destinations come from the plan (index-aligned via pointer identity
    // with the compiled slice); the plan-less path resolves with the
    // stored-profile context (the shared resolver), with a group target
    // failing closed above rather than falling back to `proxy`.
    let profile_ids: std::collections::HashSet<String> =
        profiles.iter().map(|p| p.meta().id.clone()).collect();
    let resolve = |rule: &RoutingRule| -> Option<String> {
        if let Some(dest) = plan.and_then(|p| p.destination_for(routing_rules, rule)) {
            return match dest.target {
                RouteTarget::Block => None,
                _ => Some(dest.outbound().to_string()),
            };
        }
        match rule.route_target_in(&profile_ids) {
            RouteTarget::Block => None,
            RouteTarget::Direct => Some("direct".into()),
            RouteTarget::Active => Some("proxy".into()),
            RouteTarget::ProxyGroup { id } => {
                plan.and_then(|p| p.groups.tag_for(&id)).map(str::to_string)
            }
            RouteTarget::Profile { id } => Some(
                targets
                    .resolved
                    .get(&id)
                    .cloned()
                    .unwrap_or_else(|| "proxy".into()),
            ),
        }
    };

    let listen = if !opts.loopback_only && s.allow_non_localhost {
        "0.0.0.0"
    } else {
        "127.0.0.1"
    };
    // Optional auth on the user-facing mixed inbound (Settings →
    // socksUsername/socksPassword, both required). sing-box takes a `users` list.
    let socks_auth = if opts.loopback_only {
        None
    } else {
        s.socks_username
            .as_deref()
            .filter(|u| !u.is_empty())
            .zip(s.socks_password.as_deref().filter(|p| !p.is_empty()))
    };
    let mut socks_in = json!({
        "type": "mixed", "tag": "socks-in", "listen": listen, "listen_port": socks_port,
    });
    if let Some((u, p)) = socks_auth {
        socks_in["users"] = json!([{ "username": u, "password": p }]);
    }
    // Always-on bypass-geo inbound (see route's `force-in` rule); localhost-only and
    // noauth regardless of `allow_non_localhost` — internal use for the app's fetches.
    // `http_port` is only passed so the force port matches `proxy_status` (which can't
    // know the active engine); sing-box itself has no separate http inbound.
    let http_port = s.local_http_port.unwrap_or(DEFAULT_LOCAL_HTTP_PORT);
    let force_in = json!({
        "type": "mixed", "tag": "force-in",
        "listen": "127.0.0.1", "listen_port": force_socks_port(socks_port, http_port),
    });
    let mut inbounds = vec![socks_in, force_in];
    if !opts.no_tun {
        inbounds.extend(build_singbox_tun_inbounds(s, opts.force_tun));
    }

    let direct = json!({ "type": "direct", "tag": "direct" });
    let mut outbounds: Vec<Value> = Vec::new();
    if !is_endpoint && let Some(proxy) = &proxy {
        outbounds.push(proxy.clone());
    }
    outbounds.extend(targets.outbounds.iter().cloned());
    outbounds.extend(member_outbounds);
    outbounds.extend(group_outbounds);
    outbounds.extend(hop_outbounds);
    outbounds.push(direct);

    let route = build_singbox_route(
        s,
        routing_rules,
        &shared_rule_set_tags,
        &resolve,
        opts.srs_dir,
        opts.no_private_bypass,
    );

    let log_level = s
        .log_level
        .map(|l| wire(&l))
        .unwrap_or_else(|| "warning".into());
    let mut cfg = json!({
        "log": { "level": log_level, "timestamp": true },
        "dns": dns,
        "inbounds": inbounds,
        "outbounds": outbounds,
        "route": route,
    });

    let mut endpoints: Vec<Value> = Vec::new();
    if is_endpoint {
        endpoints.push(proxy.expect("endpoint root builds its outbound"));
    }
    endpoints.extend(targets.endpoints);
    endpoints.extend(member_endpoints);
    endpoints.extend(hop_endpoints);
    if !endpoints.is_empty() {
        cfg.as_object_mut()
            .unwrap()
            .insert("endpoints".into(), Value::Array(endpoints));
    }
    // `auto_detect_interface` (see `build_singbox_route`) binds every dial to the
    // uplink device, which is unreachable for a profile whose peer is a local relay.
    preserve_loopback_singbox_egress(&mut cfg);
    Ok(cfg)
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn a_rule_left_with_only_full_ports_or_both_transports_matches_everything() {
        use crate::state::RuleNetwork;
        let rule = |edit: &dyn Fn(&mut RoutingRule)| {
            let mut r = source_rule("proxy");
            edit(&mut r);
            matches_every_connection(&r)
        };
        let port = |p: &'static str| move |r: &mut RoutingRule| r.port = Some(p.into());

        // Full port coverage, in one range or several.
        assert!(rule(&port("0-65535")));
        assert!(rule(&port("1-65535")));
        assert!(rule(&port("1-1000,1001-65535")));
        assert!(!rule(&port("1-1000,1002-65535")));
        assert!(!rule(&port("0-65534")));
        assert!(!rule(&port("443")));
        assert!(!rule(&port("0-abc")));

        // A real condition keeps it narrow.
        for edit in [
            |r: &mut RoutingRule| r.domain = Some(vec!["geosite:private".into()]),
            |r: &mut RoutingRule| r.ip = Some(vec!["geoip:ru".into()]),
            |r: &mut RoutingRule| r.protocol = Some(vec!["bittorrent".into()]),
            |r: &mut RoutingRule| r.process = Some(vec!["curl".into()]),
            |r: &mut RoutingRule| r.network = Some(RuleNetwork::Udp),
            |r: &mut RoutingRule| r.enabled = false,
        ] {
            assert!(!rule(&|r: &mut RoutingRule| {
                r.port = Some("0-65535".into());
                edit(r);
            }));
        }

        // A domain list that parses to nothing leaves the rule out, not widened.
        assert!(!rule(&|r: &mut RoutingRule| {
            r.port = Some("0-65535".into());
            r.domain = Some(vec!["# geosite:ru".into(), "ext:custom.dat:ads".into()]);
        }));
        // Both transports and nothing else is the route's own catch-all shape.
        assert!(rule(
            &|r: &mut RoutingRule| r.network = Some(RuleNetwork::TcpUdp)
        ));
        assert!(rule(&|r: &mut RoutingRule| {
            r.network = Some(RuleNetwork::TcpUdp);
            r.port = Some("0-65535".into());
        }));
        // No field at all: the builder drops the rule.
        assert!(!rule(&|_| {}));
        assert!(!rule(&port("  ")));
    }

    #[test]
    fn source_matchers_map_to_their_singbox_fields() {
        let rule = RoutingRule {
            process: Some(vec![
                "curl".into(),
                "/usr/bin/wget".into(),
                "C:\\Games\\".into(),
                "/opt/a.b/".into(),
            ]),
            package_name: Some(vec!["com.example.app".into()]),
            source_ip: Some(vec!["192.168.1.0/24".into()]),
            ..source_rule("direct")
        };
        let resolve = |r: &RoutingRule| Some(r.outbound_tag.clone());
        let out = build_structured_singbox_rules(std::slice::from_ref(&rule), &resolve);
        // Source matchers alone still make a rule.
        assert_eq!(out.rules.len(), 1);
        let r = &out.rules[0];
        assert_eq!(r["process_name"], json!(["curl"]));
        assert_eq!(r["process_path"], json!(["/usr/bin/wget"]));
        assert_eq!(
            r["process_path_regex"],
            json!(["^C:\\\\Games\\\\", "^/opt/a\\.b/"])
        );
        assert_eq!(r["package_name"], json!(["com.example.app"]));
        assert_eq!(r["source_ip_cidr"], json!(["192.168.1.0/24"]));
        assert_eq!(r["outbound"], "direct");
    }

    #[test]
    fn a_scoped_domain_rule_scopes_its_dns_rule_too() {
        let rule = RoutingRule {
            domain: Some(vec!["domain:example.com".into()]),
            package_name: Some(vec!["com.example.app".into()]),
            ..source_rule("direct")
        };
        let s = AdvancedSettings {
            routing_mode: RoutingMode::Rules,
            ..Default::default()
        };
        let dns = build_singbox_dns(&s, std::slice::from_ref(&rule), &mut Tags::new(), None, &[]);
        let dr = dns["rules"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["domain_suffix"] == json!(["example.com"]))
            .unwrap();
        assert_eq!(dr["server"], "local");
        assert_eq!(dr["package_name"], json!(["com.example.app"]));
    }

    #[test]
    fn a_custom_rule_target_goes_through_the_proxy() {
        let custom: Profile = serde_json::from_value(json!({
            "protocol": "custom",
            "meta": { "id": "custom", "remarks": "C", "groupId": "g-main" },
            "raw": "{}",
        }))
        .unwrap();
        let all = vec![
            chained("trojan://pw@a.ex:443?security=tls&sni=a.ex", "active", None),
            chained("tuic://u:pw@t.ex:443?sni=t.ex", "tuic", None),
            custom,
        ];
        let s = AdvancedSettings {
            routing_mode: RoutingMode::Rules,
            ..Default::default()
        };
        let rules: Vec<RoutingRule> = ["tuic", "custom"]
            .iter()
            .map(|id| RoutingRule {
                ip: Some(vec![format!("10.0.0.{}/32", id.len())]),
                ..source_rule(id)
            })
            .collect();
        let cfg =
            build_singbox_config(&all[0], &s, &rules, &all, SingboxBuildOpts::default()).unwrap();
        let outbound_for = |ip: &str| {
            cfg["route"]["rules"]
                .as_array()
                .unwrap()
                .iter()
                .find(|r| r["ip_cidr"] == json!([ip]))
                .unwrap()["outbound"]
                .clone()
        };
        assert_eq!(outbound_for("10.0.0.4/32"), "tuic");
        assert_eq!(outbound_for("10.0.0.6/32"), "proxy");
    }

    fn chained(uri: &str, id: &str, via: Option<&str>) -> Profile {
        let mut p = crate::share::parse_share_link(uri, None).unwrap();
        p.meta_mut().id = id.into();
        p.meta_mut().via = via.map(str::to_string);
        p
    }

    #[test]
    fn a_rule_target_with_an_invalid_pin_in_its_chain_falls_back() {
        let active = chained("trojan://pw@active.ex:443?security=tls", "active", None);
        let target = chained("trojan://pw@exit.ex:443?security=tls", "exit", Some("hop"));
        let hop = chained("trojan://pw@hop.ex:443?security=tls&pcs=aabb", "hop", None);
        let profiles = [active, target, hop];
        let settings = AdvancedSettings {
            routing_mode: RoutingMode::Rules,
            ..Default::default()
        };
        let rules = [RoutingRule {
            ip: Some(vec!["10.0.0.1/32".into()]),
            ..source_rule("exit")
        }];
        let config = build_singbox_config(
            &profiles[0],
            &settings,
            &rules,
            &profiles,
            SingboxBuildOpts::default(),
        )
        .unwrap();
        let rule = config["route"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .find(|rule| rule["ip_cidr"] == json!(["10.0.0.1/32"]))
            .unwrap();
        assert_eq!(rule["outbound"], "proxy");
        let error = build_singbox_config(
            &profiles[1],
            &settings,
            &[],
            &profiles,
            SingboxBuildOpts::default(),
        )
        .unwrap_err();
        assert!(error.contains("not a SHA-256 digest"));
    }

    #[test]
    fn chain_detours_each_hop_through_the_next() {
        let all = vec![
            chained("tuic://u:pw@exit.ex:443?sni=exit.ex", "exit", Some("mid")),
            chained(
                "wireguard://c2s@mid.ex:51820?publickey=cGs&address=10.0.0.2/32",
                "mid",
                Some("entry"),
            ),
            chained(
                "trojan://pw@entry.ex:443?security=tls&sni=entry.ex",
                "entry",
                None,
            ),
        ];
        let cfg = build_singbox_config(
            &all[0],
            &AdvancedSettings::default(),
            &[],
            &all,
            SingboxBuildOpts::default(),
        )
        .unwrap();
        let find = |key: &str, tag: &str| {
            cfg[key]
                .as_array()
                .unwrap()
                .iter()
                .find(|o| o["tag"] == tag)
                .cloned()
                .unwrap()
        };
        assert_eq!(find("outbounds", "proxy")["detour"], "mid");
        // A wireguard hop is an endpoint, and still detours onward.
        assert_eq!(find("endpoints", "mid")["detour"], "entry");
        assert!(find("outbounds", "entry").get("detour").is_none());
    }

    #[test]
    fn fragment_method_picks_the_tls_split() {
        let p = crate::share::parse_share_link("trojan://pw@t.ex:443?security=tls&sni=t.ex", None)
            .unwrap();
        let tls_of = |fragment: bool, method: SingboxFragment| {
            let s = AdvancedSettings {
                fragment,
                singbox_fragment: method,
                ..Default::default()
            };
            build_singbox_outbound(&p, &s)["tls"].clone()
        };
        let t = tls_of(true, SingboxFragment::Record);
        assert_eq!(t["record_fragment"], true);
        assert!(t.get("fragment").is_none());
        let t = tls_of(true, SingboxFragment::Segment);
        assert!(t.get("record_fragment").is_none());
        assert_eq!(t["fragment"], true);
        let t = tls_of(true, SingboxFragment::Both);
        assert_eq!(t["record_fragment"], true);
        assert_eq!(t["fragment"], true);
        // The method is inert while fragmenting is off.
        let t = tls_of(false, SingboxFragment::Both);
        assert!(t.get("record_fragment").is_none() && t.get("fragment").is_none());
    }

    #[test]
    fn sidecar_bridge_forwards_to_socks_with_named_off_route_tun() {
        let json = build_singbox_bridge_config(
            "kt0",
            crate::tun::TUN_IPV4_CIDR,
            None,
            10808,
            9000,
            "warn",
        );
        let v: Value = serde_json::from_str(&json).unwrap();
        let tun = &v["inbounds"][0];
        assert_eq!(tun["type"], "tun");
        assert_eq!(tun["interface_name"], "kt0");
        // External helper: we route, so the sidecar must not auto_route.
        assert_eq!(tun["auto_route"], false);
        assert!(tun.get("stack").is_none());
        assert_eq!(tun["mtu"], 9000);
        assert_eq!(tun["address"][0], crate::tun::TUN_IPV4_CIDR);
        assert!(tun["address"].get(1).is_none());
        // Forwards to the fronted core's local SOCKS.
        let proxy = &v["outbounds"][0];
        assert_eq!(proxy["type"], "socks");
        assert_eq!(proxy["server"], "127.0.0.1");
        assert_eq!(proxy["server_port"], 10808);
        assert_eq!(v["route"]["final"], "proxy");
    }

    #[test]
    fn sidecar_bridge_includes_ipv6_when_present() {
        let json = build_singbox_bridge_config(
            "kt0",
            crate::tun::TUN_IPV4_CIDR,
            Some(crate::tun::TUN_IPV6_CIDR),
            10808,
            9000,
            "warn",
        );
        let v: Value = serde_json::from_str(&json).unwrap();
        assert_eq!(v["inbounds"][0]["address"][1], crate::tun::TUN_IPV6_CIDR);
        assert!(v["inbounds"][0].get("stack").is_none());
    }

    #[test]
    fn native_tun_omits_stack() {
        let mut s = AdvancedSettings::default();
        s.app_filter.insert(
            "org.game:10200".into(),
            crate::state::AppFilterMode::ForceProxy,
        );
        let inbounds = build_singbox_tun_inbounds(&s, true);
        assert_eq!(inbounds.len(), 2);
        assert!(inbounds[0].get("stack").is_none());
        assert!(inbounds[1].get("stack").is_none());
    }

    #[test]
    fn force_in_inbound_is_always_present_and_localhost_only() {
        let p = crate::share::parse_share_link("tuic://u:pw@t.ex:443?sni=t.ex", None).unwrap();
        let cfg = build_singbox_config(
            &p,
            &AdvancedSettings::default(),
            &[],
            std::slice::from_ref(&p),
            SingboxBuildOpts::default(),
        )
        .unwrap();
        let force = cfg["inbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["tag"] == "force-in")
            .expect("force-in inbound present");
        // Internal bypass-geo port: localhost-only mixed inbound.
        assert_eq!(force["type"], "mixed");
        assert_eq!(force["listen"], "127.0.0.1");
        // Its route rule sends force-in straight to proxy, ahead of the first
        // direct rule (the always-present private-IP bypass / any geo rule).
        let rules = cfg["route"]["rules"].as_array().unwrap();
        let force_idx = rules
            .iter()
            .position(|r| r["inbound"][0] == "force-in" && r["outbound"] == "proxy")
            .expect("force-in → proxy route rule present");
        let direct_idx = rules
            .iter()
            .position(|r| r["outbound"] == "direct")
            .unwrap();
        assert!(
            force_idx < direct_idx,
            "force-in rule must precede direct rules"
        );
    }

    #[test]
    fn tun_uid_exclusion_is_app_filter_only() {
        let p = crate::share::parse_share_link("tuic://u:pw@t.ex:443?sni=t.ex", None).unwrap();
        // No app filter → no uid exclusion baked in; whether uid 0 skips the tun
        // is layered per-platform (Android's tune_config), not builder policy.
        let cfg = build_singbox_config(
            &p,
            &AdvancedSettings::default(),
            &[],
            std::slice::from_ref(&p),
            SingboxBuildOpts::default(),
        )
        .unwrap();
        let tun = cfg["inbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["tag"] == "tun-in")
            .expect("tun-in inbound present");
        assert!(tun.get("exclude_uid").is_none());

        // Bypass + force uids land in exclude_uid; force uids also get their own tun.
        let mut s = AdvancedSettings::default();
        s.app_filter
            .insert("com.a:10001".into(), AppFilterMode::Bypass);
        s.app_filter
            .insert("com.b:10002".into(), AppFilterMode::ForceProxy);
        let cfg = build_singbox_config(
            &p,
            &s,
            &[],
            std::slice::from_ref(&p),
            SingboxBuildOpts {
                force_tun: true,
                ..Default::default()
            },
        )
        .unwrap();
        let inbounds = cfg["inbounds"].as_array().unwrap();
        let tun = inbounds.iter().find(|i| i["tag"] == "tun-in").unwrap();
        let ex: Vec<i64> = tun["exclude_uid"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_i64().unwrap())
            .collect();
        assert!(ex.contains(&10001) && ex.contains(&10002));
        assert!(!ex.contains(&0));
        let force = inbounds.iter().find(|i| i["tag"] == "tun-force").unwrap();
        assert_eq!(force["include_uid"][0], 10002);
    }

    #[test]
    fn ech_raw_base64_is_wrapped_in_a_pem_block() {
        let cfg = ech_config_pem("AEX+DQBB...base64...");
        assert_eq!(cfg.first().unwrap(), "-----BEGIN ECH CONFIGS-----");
        assert_eq!(cfg.last().unwrap(), "-----END ECH CONFIGS-----");
        // Joined the way sing-box does (\n) it must round-trip through pem.Decode.
        let joined = cfg.join("\n");
        let body = joined
            .strip_prefix("-----BEGIN ECH CONFIGS-----\n")
            .and_then(|s| s.strip_suffix("\n-----END ECH CONFIGS-----"))
            .unwrap();
        assert_eq!(body.replace('\n', ""), "AEX+DQBB...base64...");
    }

    #[test]
    fn ech_dynamic_domain_sets_query_server_name() {
        let val = build_singbox_ech("cloudflare-ech.com").unwrap();
        assert_eq!(val["enabled"], true);
        assert_eq!(val["query_server_name"], "cloudflare-ech.com");
        assert!(val.get("config").is_none());
    }

    #[test]
    fn ech_dynamic_xray_syntax_sets_query_server_name() {
        let val =
            build_singbox_ech("cloudflare-ech.com+https://cloudflare-dns.com/dns-query").unwrap();
        assert_eq!(val["enabled"], true);
        assert_eq!(val["query_server_name"], "cloudflare-ech.com");
        assert!(val.get("config").is_none());
    }

    #[test]
    fn ech_dynamic_flag_enables_without_query_server_name() {
        let val = build_singbox_ech("1").unwrap();
        assert_eq!(val["enabled"], true);
        assert!(val.get("query_server_name").is_none());
        assert!(val.get("config").is_none());

        let val_true = build_singbox_ech("true").unwrap();
        assert_eq!(val_true["enabled"], true);
        assert!(val_true.get("query_server_name").is_none());
    }

    #[test]
    fn ech_empty_returns_none() {
        assert!(build_singbox_ech("").is_none());
        assert!(build_singbox_ech("   ").is_none());
    }

    #[test]
    fn ech_existing_pem_is_split_into_lines_unchanged() {
        let pem = "-----BEGIN ECH CONFIGS-----\nAAAA\nBBBB\n-----END ECH CONFIGS-----";
        let cfg = ech_config_pem(pem);
        assert_eq!(
            cfg,
            vec![
                "-----BEGIN ECH CONFIGS-----",
                "AAAA",
                "BBBB",
                "-----END ECH CONFIGS-----",
            ]
        );
    }

    #[test]
    fn socks_auth_adds_users_to_the_mixed_inbound() {
        let p = crate::share::parse_share_link("tuic://u:pw@t.ex:443?sni=t.ex", None).unwrap();
        let s = AdvancedSettings {
            socks_username: Some("alice".into()),
            socks_password: Some("s3cret".into()),
            ..Default::default()
        };
        let cfg = build_singbox_config(
            &p,
            &s,
            &[],
            std::slice::from_ref(&p),
            SingboxBuildOpts::default(),
        )
        .unwrap();
        let socks = cfg["inbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["tag"] == "socks-in")
            .unwrap();
        assert_eq!(socks["users"][0]["username"], "alice");
        assert_eq!(socks["users"][0]["password"], "s3cret");

        // No creds → no users list (open inbound).
        let cfg = build_singbox_config(
            &p,
            &AdvancedSettings::default(),
            &[],
            std::slice::from_ref(&p),
            SingboxBuildOpts::default(),
        )
        .unwrap();
        let socks = &cfg["inbounds"].as_array().unwrap()[0];
        assert!(socks.get("users").is_none());
    }

    #[test]
    fn naive_outbound_omits_utls() {
        let build = |uri: &str| {
            let p = crate::share::parse_share_link(uri, None).unwrap();
            build_singbox_config(
                &p,
                &AdvancedSettings::default(),
                &[],
                std::slice::from_ref(&p),
                SingboxBuildOpts::default(),
            )
            .unwrap()
        };
        let proxy = |cfg: &Value| {
            cfg["outbounds"]
                .as_array()
                .unwrap()
                .iter()
                .find(|o| o["tag"] == "proxy")
                .cloned()
                .unwrap()
        };

        // sing-box rejects uTLS on the naive outbound (`uTLS is not supported on
        // naive outbound`), so the builder must omit it even though the profile
        // carries a default fingerprint.
        let naive = proxy(&build("naive+https://user:pw@n.ex:443?sni=s.ex&fp=chrome"));
        assert_eq!(naive["type"], "naive");
        assert!(
            naive["tls"]["utls"].is_null(),
            "naive tls must not carry utls"
        );

        // A protocol that does accept uTLS still gets it (guard against an over-broad skip).
        let anytls = proxy(&build("anytls://pw@a.ex:443?sni=s.ex&fp=chrome"));
        assert_eq!(anytls["tls"]["utls"]["enabled"], true);
    }

    #[test]
    fn dns_address_scheme_is_detected() {
        // Bare address stays plain UDP (back-compat with stored settings).
        assert_eq!(
            build_singbox_dns_server("remote", "1.1.1.1", None),
            json!({ "type": "udp", "tag": "remote", "server": "1.1.1.1" })
        );
        // DoH: scheme + host + path, default port omitted.
        assert_eq!(
            build_singbox_dns_server("remote", "https://1.1.1.1/dns-query", None),
            json!({ "type": "https", "tag": "remote", "server": "1.1.1.1", "path": "/dns-query" })
        );
        // DoT with explicit port and a hostname: the domain address gets a bootstrap
        // resolver so sing-box can resolve it (it refuses a bare domain server).
        assert_eq!(
            build_singbox_dns_server("remote", "tls://dns.google:853", None),
            json!({
                "type": "tls", "tag": "remote", "server": "dns.google",
                "server_port": 853, "domain_resolver": { "server": "local" }
            })
        );
        // DoT with a hostname that is mapped in static hosts: uses hosts instead of local.
        let static_hosts = json!({ "dns.google": "8.8.8.8" });
        assert_eq!(
            build_singbox_dns_server("remote", "tls://dns.google:853", Some(&static_hosts)),
            json!({
                "type": "tls", "tag": "remote", "server": "dns.google",
                "server_port": 853, "domain_resolver": { "server": "hosts" }
            })
        );
        // Domestic DNS with a domain name mapped in static hosts bootstraps via hosts,
        // matching hostnames case-insensitively.
        assert_eq!(
            build_singbox_dns_server(
                "local",
                "https://dns.alidns.com/dns-query",
                Some(&json!({ "DNS.ALIDNS.COM": "223.5.5.5" }))
            ),
            json!({
                "type": "https", "tag": "local", "server": "dns.alidns.com",
                "path": "/dns-query", "domain_resolver": { "server": "hosts" }
            })
        );
        // DoQ / DoH3 schemes pass through; `+local` collapses to the base transport.
        assert_eq!(
            build_singbox_dns_server("remote", "quic://9.9.9.9", None)["type"],
            "quic"
        );
        assert_eq!(
            build_singbox_dns_server("remote", "h3://1.1.1.1/dns-query", None)["type"],
            "h3"
        );
        assert_eq!(
            build_singbox_dns_server("local", "https+local://77.88.8.8/dns-query", None)["type"],
            "https"
        );
        // local / localhost map to the system resolver with no server address.
        assert_eq!(
            build_singbox_dns_server("local", "local", None),
            json!({ "type": "local", "tag": "local" })
        );
        // IPv6 literal with brackets keeps the address and parses the port.
        assert_eq!(
            build_singbox_dns_server("local", "[2606:4700:4700::1111]:53", None),
            json!({ "type": "udp", "tag": "local", "server": "2606:4700:4700::1111", "server_port": 53 })
        );
    }

    #[test]
    fn cache_file_persists_fakeip_only_with_fake_dns() {
        for fake_dns in [false, true] {
            let s = AdvancedSettings {
                fake_dns,
                ..Default::default()
            };
            let mut cfg = json!({ "log": {} });
            apply_singbox_cache_file(&mut cfg, "/run/kp/singbox-cache.db", &s);
            let cache = &cfg["experimental"]["cache_file"];
            assert_eq!(cache["enabled"], true);
            assert_eq!(cache["path"], "/run/kp/singbox-cache.db");
            assert_eq!(cache["store_fakeip"], fake_dns);
            assert_eq!(cache["store_dns"], true);
            assert!(cfg.get("log").is_some(), "the rest of the config is kept");
        }
    }

    #[test]
    fn dns_via_proxy_detours_remote_server_with_scheme() {
        let s = AdvancedSettings {
            remote_dns: Some("https://1.1.1.1/dns-query".into()),
            dns_via_proxy: true,
            ..Default::default()
        };
        let dns = build_singbox_dns(&s, &[], &mut Tags::new(), None, &[]);
        let remote = dns["servers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|x| x["tag"] == "remote")
            .unwrap();
        assert_eq!(remote["type"], "https");
        assert_eq!(remote["detour"], "proxy");
    }

    #[test]
    fn every_remote_dns_server_is_used_in_list_order() {
        let s = AdvancedSettings {
            remote_dns: Some("https://1.1.1.1/dns-query, 8.8.8.8\ntls://9.9.9.9".into()),
            dns_via_proxy: true,
            ..Default::default()
        };
        let dns = build_singbox_dns(&s, &[], &mut Tags::new(), None, &[]);
        let servers = dns["servers"].as_array().unwrap();
        let tags: Vec<&str> = servers.iter().map(|x| x["tag"].as_str().unwrap()).collect();
        assert_eq!(tags, ["remote", "remote-2", "remote-3", "local"]);
        assert!(servers[..3].iter().all(|x| x["detour"] == "proxy"));
        assert_eq!(servers[2]["type"], "tls");
        assert_eq!(dns["final"], "remote");

        // All servers are queried up front, then answered in list order.
        let rules = dns["rules"].as_array().unwrap();
        let tail = &rules[rules.len() - 6..];
        for (i, tag) in ["remote", "remote-2", "remote-3"].iter().enumerate() {
            assert_eq!(
                tail[i],
                json!({ "action": "evaluate", "server": tag, "tag": tag })
            );
            assert_eq!(tail[i + 3]["match_response"], *tag);
            assert_eq!(tail[i + 3]["response_rcode"], "NOERROR");
            assert_eq!(tail[i + 3]["action"], "respond");
        }
    }

    #[test]
    fn a_single_remote_dns_server_adds_no_fallback_chain() {
        let s = AdvancedSettings {
            remote_dns: Some("1.1.1.1".into()),
            ..Default::default()
        };
        let dns = build_singbox_dns(&s, &[], &mut Tags::new(), None, &[]);
        let rules = dns["rules"].as_array().unwrap();
        assert!(rules.iter().all(|r| r.get("tag").is_none()));
        assert_eq!(dns["servers"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn hosts_entries_are_matched_on_the_response() {
        for fake_dns in [false, true] {
            let s = AdvancedSettings {
                fake_dns,
                dns_hosts: Some("example.com=1.2.3.4\nother.test=5.6.7.8".into()),
                ..Default::default()
            };
            let dns = build_singbox_dns(&s, &[], &mut Tags::new(), None, &[]);
            let rules = dns["rules"].as_array().unwrap();
            assert_eq!(rules[0], json!({ "action": "evaluate", "server": "hosts" }));
            assert_eq!(
                rules[1],
                json!({ "match_response": true, "ip_accept_any": true, "action": "respond" })
            );
            if fake_dns {
                assert_eq!(rules[2]["server"], "fakeip");
            }
        }

        // A hosts server with nothing predefined answers nothing, so the pair
        // simply never matches — no rule has to be dropped for it.
        let s = AdvancedSettings {
            dns_hosts: Some("{}".into()),
            ..Default::default()
        };
        let dns = build_singbox_dns(&s, &[], &mut Tags::new(), None, &[]);
        assert_eq!(dns["rules"][0]["server"], "hosts");
    }

    #[test]
    fn private_answers_re_resolve_only_without_fake_dns() {
        let s = AdvancedSettings {
            dns_hosts: Some("example.com=1.2.3.4".into()),
            remote_dns: Some("1.1.1.1".into()),
            ..Default::default()
        };
        let dns = build_singbox_dns(&s, &[], &mut Tags::new(), None, &[]);
        let rules = dns["rules"].as_array().unwrap();
        assert_eq!(
            rules[rules.len() - 2],
            json!({ "action": "evaluate", "server": "local" })
        );
        assert_eq!(
            rules[rules.len() - 1],
            json!({ "match_response": true, "ip_is_private": true, "action": "respond" })
        );

        // Behind fakeip the re-resolve can never match, so it is not emitted.
        let s = AdvancedSettings {
            fake_dns: true,
            remote_dns: Some("1.1.1.1".into()),
            ..Default::default()
        };
        let dns = build_singbox_dns(&s, &[], &mut Tags::new(), None, &[]);
        let rules = dns["rules"].as_array().unwrap();
        assert!(rules.iter().all(|r| r["action"] != "respond"), "{rules:?}");
    }

    #[test]
    fn no_dns_rule_uses_a_response_matched_field_bare() {
        // Response Match Fields without match_response are a startup error in
        // sing-box 1.14 once any rule leaves the legacy DNS mode, and the legacy
        // mode itself is gone in 1.16.
        for fake_dns in [false, true] {
            for routing_mode in [RoutingMode::Global, RoutingMode::Rules] {
                let s = AdvancedSettings {
                    fake_dns,
                    routing_mode,
                    dns_hosts: Some("example.com=1.2.3.4".into()),
                    ..Default::default()
                };
                let rule = RoutingRule {
                    id: "r".into(),
                    remarks: "direct".into(),
                    enabled: true,
                    outbound_tag: "direct".into(),
                    target: None,
                    domain: Some(vec!["blocked.test".into()]),
                    ip: None,
                    port: None,
                    network: None,
                    protocol: None,
                    process: None,
                    package_name: None,
                    source_ip: None,
                };
                let dns = build_singbox_dns(&s, &[rule], &mut Tags::new(), None, &[]);
                for r in dns["rules"].as_array().unwrap() {
                    if r["match_response"] == json!(true) {
                        continue;
                    }
                    for field in ["ip_cidr", "ip_is_private", "ip_accept_any"] {
                        assert!(r.get(field).is_none(), "bare {field} in {r}");
                    }
                }
            }
        }
    }

    #[test]
    fn ws_host_header_defaults_to_server_domain_without_port() {
        let proxy = |uri: &str| {
            let p = crate::share::parse_share_link(uri, None).unwrap();
            let cfg = build_singbox_config(
                &p,
                &AdvancedSettings::default(),
                &[],
                std::slice::from_ref(&p),
                SingboxBuildOpts::default(),
            )
            .unwrap();
            cfg["outbounds"]
                .as_array()
                .unwrap()
                .iter()
                .find(|o| o["tag"] == "proxy")
                .cloned()
                .unwrap()
        };

        // No ws host in the profile → the Host header must be the bare server domain,
        // never "<domain>:443" (which host-routing gateways 400 on; the bug this guards).
        let o = proxy(
            "vless://11111111-1111-1111-1111-111111111111@gw.example.com:443?type=ws&path=%2Fvmess&security=tls&sni=gw.example.com",
        );
        assert_eq!(o["transport"]["type"], "ws");
        assert_eq!(o["transport"]["headers"]["Host"], "gw.example.com");

        // An explicit ws host still wins.
        let o = proxy(
            "vless://11111111-1111-1111-1111-111111111111@gw.example.com:443?type=ws&path=%2Fvmess&host=front.example.com&security=tls&sni=gw.example.com",
        );
        assert_eq!(o["transport"]["headers"]["Host"], "front.example.com");
    }

    #[test]
    fn shadowsocks_outbound_carries_v2ray_plugin_tls_only_when_the_link_does() {
        let outbound = |uri: &str| {
            let p = crate::share::parse_share_link(uri, None).unwrap();
            build_singbox_outbound(&p, &AdvancedSettings::default())
        };

        let plain = outbound("ss://YWVzLTI1Ni1nY206cHc=@ss.example:8388#plain");
        assert_eq!(plain["type"], "shadowsocks");
        assert!(plain.get("plugin").is_none(), "{plain}");
        assert!(plain.get("plugin_opts").is_none(), "{plain}");

        let ws_tls = outbound(
            "ss://YWVzLTI1Ni1nY206cHc=@ss.example:8388?plugin=v2ray-plugin%3Bmode%3Dwebsocket%3Bhost%3Dcdn.example%3Bpath%3D%2Fws%3Btls#ws-tls",
        );
        assert_eq!(ws_tls["plugin"], "v2ray-plugin");
        let opts = ws_tls["plugin_opts"].as_str().unwrap();
        assert!(opts.split(';').any(|o| o == "tls"), "{opts}");

        let ws = outbound(
            "ss://YWVzLTI1Ni1nY206cHc=@ss.example:8388?plugin=v2ray-plugin%3Bmode%3Dwebsocket%3Bhost%3Dcdn.example%3Bpath%3D%2Fws#ws",
        );
        assert_eq!(ws["plugin"], "v2ray-plugin");
        let opts = ws["plugin_opts"].as_str().unwrap();
        assert!(!opts.split(';').any(|o| o == "tls"), "{opts}");
    }

    #[test]
    fn shadowsocks_quic_always_asks_the_plugin_for_tls() {
        let mut p = crate::share::parse_share_link(
            "ss://YWVzLTI1Ni1nY206cHc=@ss.example:8388?plugin=v2ray-plugin%3Bmode%3Dquic%3Bhost%3Dq.example#q",
            None,
        )
        .unwrap();
        // Also when the stored profile has TLS switched off.
        p.tls_mut().unwrap().security = Security::None;
        let o = build_singbox_outbound(&p, &AdvancedSettings::default());
        assert_eq!(o["plugin"], "v2ray-plugin");
        let opts: Vec<&str> = o["plugin_opts"].as_str().unwrap().split(';').collect();
        for want in ["mode=quic", "host=q.example", "tls"] {
            assert!(opts.contains(&want), "{opts:?}");
        }
    }

    #[test]
    fn shadowsocks_ciphers_use_singbox_names() {
        let method = |m: SsMethod| {
            let Some(Profile::Shadowsocks(mut ss)) =
                crate::share::parse_share_link("ss://YWVzLTI1Ni1nY206cHc=@ss.example:8388", None)
            else {
                panic!("not shadowsocks")
            };
            ss.method = m;
            build_singbox_outbound(&Profile::Shadowsocks(ss), &AdvancedSettings::default())
                ["method"]
                .clone()
        };
        assert_eq!(method(SsMethod::Plain), "none");
        assert_eq!(method(SsMethod::Chacha20Poly1305), "chacha20-ietf-poly1305");
        assert_eq!(
            method(SsMethod::Xchacha20Poly1305),
            "xchacha20-ietf-poly1305"
        );
        assert_eq!(method(SsMethod::Aes256Gcm), "aes-256-gcm");
    }

    #[test]
    fn hysteria2_with_hex_pin_emits_base64_certificate_sha256() {
        let p = crate::share::parse_share_link(
            "hysteria2://pw@hy.example:443?sni=hy.example&pinSHA256=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            None,
        )
        .unwrap();
        let out = build_singbox_outbound(&p, &AdvancedSettings::default());
        let tls = &out["tls"];
        assert_eq!(
            tls["certificate_sha256"],
            json!(["ASNFZ4mrze8BI0VniavN7wEjRWeJq83vASNFZ4mrze8="])
        );
        assert!(tls.get("certificate_public_key_sha256").is_none());
    }

    #[test]
    fn hysteria2_with_colon_separated_hex_pin_emits_base64_certificate_sha256() {
        let p = crate::share::parse_share_link(
            "hysteria2://pw@hy.example:443?sni=hy.example&pinSHA256=01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF",
            None,
        )
        .unwrap();
        let out = build_singbox_outbound(&p, &AdvancedSettings::default());
        let tls = &out["tls"];
        assert_eq!(
            tls["certificate_sha256"],
            json!(["ASNFZ4mrze8BI0VniavN7wEjRWeJq83vASNFZ4mrze8="])
        );
        assert!(tls.get("certificate_public_key_sha256").is_none());
    }

    #[test]
    fn vless_with_hex_pcs_emits_base64_certificate_sha256() {
        let mut p = crate::share::parse_share_link(
            "vless://11111111-1111-1111-1111-111111111111@vl.example:443?security=tls&sni=vl.example",
            None,
        )
        .unwrap();
        p.tls_mut().unwrap().pcs =
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".into();
        let out = build_singbox_outbound(&p, &AdvancedSettings::default());
        let tls = &out["tls"];
        assert_eq!(
            tls["certificate_sha256"],
            json!(["ASNFZ4mrze8BI0VniavN7wEjRWeJq83vASNFZ4mrze8="])
        );
        assert!(tls.get("certificate_public_key_sha256").is_none());
    }

    #[test]
    fn empty_pin_omits_certificate_sha256_and_public_key_fields() {
        let p =
            crate::share::parse_share_link("hysteria2://pw@hy.example:443?sni=hy.example", None)
                .unwrap();
        let out = build_singbox_outbound(&p, &AdvancedSettings::default());
        let tls = &out["tls"];
        assert!(tls.get("certificate_sha256").is_none());
        assert!(tls.get("certificate_public_key_sha256").is_none());
    }

    #[test]
    fn spki_pin_emits_certificate_public_key_sha256() {
        let mut p = crate::share::parse_share_link(
            "vless://11111111-1111-1111-1111-111111111111@vl.example:443?security=tls&sni=vl.example",
            None,
        )
        .unwrap();
        let tls = p.tls_mut().unwrap();
        tls.pcs = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".into();
        tls.pcs_kind = PinKind::Spki;
        let out = build_singbox_outbound(&p, &AdvancedSettings::default());
        let tls = &out["tls"];
        assert_eq!(
            tls["certificate_public_key_sha256"],
            json!(["ASNFZ4mrze8BI0VniavN7wEjRWeJq83vASNFZ4mrze8="])
        );
        assert!(tls.get("certificate_sha256").is_none());
    }

    #[test]
    fn the_share_link_pin_wins_over_a_stale_tls_pin() {
        // A hysteria2 profile can hold a link pin and a leftover TLS pin at once; the
        // hash and its kind must come from the same source, or a certificate hash is
        // written into the public-key field and never matches.
        let mut p = crate::share::parse_share_link(
            "hysteria2://pw@hy.example:443?sni=hy.example&pinSHA256=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            None,
        )
        .unwrap();
        if let crate::profile::Profile::Hysteria2(h) = &mut p {
            h.tls.pcs = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff".into();
            h.tls.pcs_kind = PinKind::Spki;
        }
        let out = build_singbox_outbound(&p, &AdvancedSettings::default());
        let tls = &out["tls"];
        assert_eq!(
            tls["certificate_sha256"],
            json!(["ASNFZ4mrze8BI0VniavN7wEjRWeJq83vASNFZ4mrze8="])
        );
        assert!(tls.get("certificate_public_key_sha256").is_none());
    }

    #[test]
    fn naive_with_pin_fails_config_generation() {
        let p = crate::share::parse_share_link(
            "naive+https://u:p@n.example:443?sni=n.example&pcs=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            None,
        )
        .unwrap();
        let error = build_singbox_config(
            &p,
            &AdvancedSettings::default(),
            &[],
            std::slice::from_ref(&p),
            SingboxBuildOpts::default(),
        )
        .unwrap_err();
        assert_eq!(
            error,
            crate::contract::CoreConflict::NaivePinUnsupported.to_string()
        );
    }

    #[test]
    fn naive_with_pin_in_chain_fails_config_generation() {
        let target = chained("trojan://pw@exit.ex:443?security=tls", "exit", Some("hop"));
        let mut hop = chained("naive+https://u:p@hop.ex:443?sni=hop.ex#hop", "hop", None);
        hop.tls_mut().unwrap().pcs =
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".into();
        let profiles = [target, hop];
        let error = build_singbox_config(
            &profiles[0],
            &AdvancedSettings::default(),
            &[],
            &profiles,
            SingboxBuildOpts::default(),
        )
        .unwrap_err();
        assert!(error.contains("proxy chain hop \"hop\":"));
        assert!(error.contains("Naive uses Cronet for TLS"));
    }

    #[test]
    fn shadowsocks_with_plugin_pin_fails_config_generation() {
        let pin = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        for (transport, query) in [
            (
                "websocket",
                format!(
                    "plugin=v2ray-plugin%3Bmode%3Dwebsocket%3Bhost%3Dcdn.example%3Bpath%3D%2Fws%3Btls&pcs={pin}"
                ),
            ),
            (
                "quic",
                format!("plugin=v2ray-plugin%3Bmode%3Dquic%3Bhost%3Dq.example&pcs={pin}"),
            ),
        ] {
            let mut p = crate::share::parse_share_link(
                &format!("ss://YWVzLTI1Ni1nY206cHc=@ss.example:8388?{query}#{transport}"),
                None,
            )
            .unwrap();
            for kind in [PinKind::Cert, PinKind::Spki, PinKind::LeafCert] {
                p.tls_mut().unwrap().pcs_kind = kind;
                let error = build_singbox_config(
                    &p,
                    &AdvancedSettings::default(),
                    &[],
                    std::slice::from_ref(&p),
                    SingboxBuildOpts::default(),
                )
                .unwrap_err();
                assert_eq!(
                    error,
                    crate::contract::CoreConflict::ShadowsocksPluginPinUnsupported.to_string()
                );
            }
        }
    }

    #[test]
    fn shadowsocks_with_plugin_pin_in_chain_fails_config_generation() {
        let target = chained("trojan://pw@exit.ex:443?security=tls", "exit", Some("hop"));
        let mut hop = chained(
            "ss://YWVzLTI1Ni1nY206cHc=@ss.example:8388?plugin=v2ray-plugin%3Bmode%3Dwebsocket%3Bhost%3Dcdn.example%3Bpath%3D%2Fws%3Btls#hop",
            "hop",
            None,
        );
        hop.tls_mut().unwrap().pcs =
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".into();
        let profiles = [target, hop];
        let error = build_singbox_config(
            &profiles[0],
            &AdvancedSettings::default(),
            &[],
            &profiles,
            SingboxBuildOpts::default(),
        )
        .unwrap_err();
        assert!(error.contains("proxy chain hop \"hop\":"));
        assert!(
            error.contains(
                "Shadowsocks plugin TLS does not support certificate or public-key pinning"
            )
        );
    }

    #[test]
    fn naive_outbound_does_not_pass_pin_to_cronet() {
        let mut p = crate::share::parse_share_link(
            "naive+https://u:p@n.example:443?sni=n.example&pcs=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            None,
        )
        .unwrap();
        for kind in [PinKind::Cert, PinKind::Spki] {
            p.tls_mut().unwrap().pcs_kind = kind;
            let out = build_singbox_outbound(&p, &AdvancedSettings::default());
            let tls = &out["tls"];
            assert!(tls.get("certificate_sha256").is_none());
            assert!(tls.get("certificate_public_key_sha256").is_none());
        }
    }

    #[test]
    fn unreadable_pin_prevents_config_generation() {
        let p = crate::share::parse_share_link(
            "hysteria2://pw@hy.example:443?sni=hy.example&insecure=1&pinSHA256=invalid-pin-not-32-bytes",
            None,
        )
        .unwrap();
        let error = build_singbox_config(
            &p,
            &AdvancedSettings::default(),
            &[],
            std::slice::from_ref(&p),
            SingboxBuildOpts::default(),
        )
        .unwrap_err();
        assert_eq!(
            error,
            crate::contract::CoreConflict::InvalidTlsPin.to_string()
        );
    }

    #[test]
    fn a_whitespace_pin_counts_as_configured_and_unreadable() {
        // `pinSHA256=%20` is nonempty, so it is a pin the user has, not the absence of
        // one: trimming it to nothing must not turn the dial insecure.
        let p = crate::share::parse_share_link(
            "hysteria2://pw@hy.example:443?sni=hy.example&insecure=1&pinSHA256=%20",
            None,
        )
        .unwrap();
        let out = build_singbox_outbound(&p, &AdvancedSettings::default());
        assert_eq!(out["tls"]["insecure"], json!(false));
        assert!(out["tls"].get("certificate_sha256").is_none());
    }

    #[test]
    fn reality_does_not_send_a_stored_tls_pin_to_singbox() {
        let mut p = crate::share::parse_share_link(
            "vless://u@e.x:443?security=tls&pcs=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            None,
        )
        .unwrap();
        p.tls_mut().unwrap().security = Security::Reality;
        for kind in [PinKind::Cert, PinKind::Spki] {
            p.tls_mut().unwrap().pcs_kind = kind;
            let out = build_singbox_outbound(&p, &AdvancedSettings::default());
            let tls = &out["tls"];
            assert_eq!(tls["reality"]["enabled"], true);
            assert!(tls.get("certificate_sha256").is_none());
            assert!(tls.get("certificate_public_key_sha256").is_none());
        }
    }

    #[test]
    fn insecure_without_a_pin_stays_insecure() {
        let p = crate::share::parse_share_link(
            "hysteria2://pw@hy.example:443?sni=hy.example&insecure=1",
            None,
        )
        .unwrap();
        let out = build_singbox_outbound(&p, &AdvancedSettings::default());
        assert_eq!(out["tls"]["insecure"], json!(true));
    }

    #[test]
    fn admitted_hop_with_unpinned_insecure_tls_and_xray_only_option_builds() {
        let target = chained("trojan://pw@exit.ex:443?security=tls", "exit", Some("hop"));
        let mut hop = chained(
            "vless://u@hop.ex:443?type=ws&security=tls&allowInsecure=1",
            "hop",
            None,
        );
        if let Profile::Vless(v) = &mut hop
            && let Transport::Ws(w) = &mut v.transport
        {
            w.heartbeat_period = 10;
        }
        let profiles = [target, hop];
        let cfg = build_singbox_config(
            &profiles[0],
            &AdvancedSettings::default(),
            &[],
            &profiles,
            SingboxBuildOpts::default(),
        )
        .unwrap();
        let outbounds = cfg["outbounds"].as_array().unwrap();
        assert!(outbounds.iter().any(|o| o["tag"] == "hop"));
    }

    #[test]
    fn conflicting_hop_or_chain_fails_config_generation() {
        let target = chained("trojan://pw@exit.ex:443?security=tls", "exit", Some("hop"));
        let mut hop = chained(
            "vless://u@hop.ex:443?type=xhttp&security=tls&pcs=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef#hop",
            "hop",
            None,
        );
        hop.tls_mut().unwrap().pcs_kind = PinKind::Spki;
        let profiles = [target, hop];
        let err = build_singbox_config(
            &profiles[0],
            &AdvancedSettings::default(),
            &[],
            &profiles,
            SingboxBuildOpts::default(),
        )
        .unwrap_err();
        assert!(err.contains("proxy chain hop \"hop\":"));
        assert!(err.contains("the pinned hash is a certificate public key"));

        let target_xray = chained(
            "vless://u@exit.ex:443?type=xhttp&security=tls",
            "exit",
            Some("hop"),
        );
        let hop_singbox = chained("tuic://u:pw@hop.ex:443?sni=hop.ex", "hop", None);
        let conflict_profiles = [target_xray, hop_singbox];
        let err2 = build_singbox_config(
            &conflict_profiles[0],
            &AdvancedSettings::default(),
            &[],
            &conflict_profiles,
            SingboxBuildOpts::default(),
        )
        .unwrap_err();
        assert!(err2.contains("proxy chain needs two cores"));
    }

    #[test]
    fn leaf_cert_pin_emits_certificate_sha256() {
        let mut p = crate::share::parse_share_link(
            "vless://u@vl.example:443?type=ws&security=tls&pcs=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            None,
        )
        .unwrap();
        p.tls_mut().unwrap().pcs_kind = PinKind::LeafCert;
        let out = build_singbox_outbound(&p, &AdvancedSettings::default());
        let tls = &out["tls"];
        assert_eq!(
            tls["certificate_sha256"],
            json!(["ASNFZ4mrze8BI0VniavN7wEjRWeJq83vASNFZ4mrze8="])
        );
        assert!(tls.get("certificate_public_key_sha256").is_none());
    }

    #[test]
    fn singbox_tls_server_name_trims_sni_and_grpc_authority() {
        let mut p = crate::share::parse_share_link(
            "vless://11111111-1111-1111-1111-111111111111@server.example:443?type=grpc&serviceName=test&security=tls&sni=%20%20custom.example%20%20",
            None,
        )
        .unwrap();
        let tls = build_singbox_tls(&p, false, &AdvancedSettings::default()).unwrap();
        assert_eq!(tls["server_name"], "custom.example");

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
        let tls = build_singbox_tls(&p, false, &AdvancedSettings::default()).unwrap();
        assert_eq!(tls["server_name"], "grpc.example");

        {
            let Profile::Vless(v) = &mut p else {
                unreachable!()
            };
            let Transport::Grpc(g) = &mut v.transport else {
                unreachable!()
            };
            g.authority = "   ".into();
        }
        let tls = build_singbox_tls(&p, false, &AdvancedSettings::default()).unwrap();
        assert_eq!(tls["server_name"], "server.example");
    }

    #[test]
    fn loopback_only_forces_loopback_and_omits_users_even_when_lan_and_creds_set() {
        let p = crate::share::parse_share_link("tuic://u:pw@t.ex:443?sni=t.ex", None).unwrap();
        let s = AdvancedSettings {
            allow_non_localhost: true,
            socks_username: Some("alice".into()),
            socks_password: Some("s3cret".into()),
            ..Default::default()
        };

        let runtime = build_singbox_config(
            &p,
            &s,
            &[],
            std::slice::from_ref(&p),
            SingboxBuildOpts::default(),
        )
        .unwrap();
        let runtime_socks = runtime["inbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["tag"] == "socks-in")
            .unwrap();
        assert_eq!(runtime_socks["listen"], "0.0.0.0");
        assert_eq!(runtime_socks["users"][0]["username"], "alice");
        assert_eq!(runtime_socks["users"][0]["password"], "s3cret");

        let probe = build_singbox_config(
            &p,
            &s,
            &[],
            std::slice::from_ref(&p),
            SingboxBuildOpts {
                no_tun: true,
                loopback_only: true,
                ..Default::default()
            },
        )
        .unwrap();
        let inbounds = probe["inbounds"].as_array().unwrap();
        assert_eq!(inbounds.len(), 2);
        for inbound in inbounds {
            assert_eq!(inbound["listen"], "127.0.0.1", "{inbound}");
            assert!(inbound.get("users").is_none(), "{inbound}");
        }
    }

    #[test]
    fn no_private_bypass_omits_automatic_ip_is_private_rule() {
        let p = crate::share::parse_share_link("tuic://u:pw@t.ex:443?sni=t.ex", None).unwrap();
        let has_private_direct =
            |cfg: &Value| {
                cfg["route"]["rules"].as_array().unwrap().iter().any(|r| {
                    r.get("ip_is_private") == Some(&json!(true)) && r["outbound"] == "direct"
                })
            };

        for mode in [RoutingMode::Global, RoutingMode::Rules] {
            let s = AdvancedSettings {
                routing_mode: mode,
                domain_strategy: DomainStrategy::IpIfNonMatch,
                ..Default::default()
            };
            let with_bypass = build_singbox_config(
                &p,
                &s,
                &[],
                std::slice::from_ref(&p),
                SingboxBuildOpts::default(),
            )
            .unwrap();
            assert!(has_private_direct(&with_bypass), "{mode:?}");

            let without_bypass = build_singbox_config(
                &p,
                &s,
                &[],
                std::slice::from_ref(&p),
                SingboxBuildOpts {
                    no_private_bypass: true,
                    ..Default::default()
                },
            )
            .unwrap();
            assert!(!has_private_direct(&without_bypass), "{mode:?}");
        }
    }
}
