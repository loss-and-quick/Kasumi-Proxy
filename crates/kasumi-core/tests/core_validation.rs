//! Validates that the configs our builders emit are actually accepted by the real
//! cores (`xray run -test` / `sing-box check`), catching schema drift — e.g. a field
//! our builder emits that a pinned core version rejects. This is the config-output
//! safety net: `core-compat.yml` runs it with staged cores on every PR touching
//! `crates/kasumi-core/**`.
//!
//! The case matrix is GENERATED from our own enums (`Protocol`, `Network`,
//! `Security`, `SsMethod`, `VmessEnc`, `Fingerprint`, `CongestionControl` via
//! `strum::IntoEnumIterator`), not hand-written, so a new protocol/transport/enum
//! variant is swept automatically. On top of the enum sweeps, explicit per-field
//! cases exercise the builder branches that defaults alone don't trigger (e.g.
//! Hysteria2 bandwidth → brutal congestion, SS+WS → v2ray-plugin plugin_opts,
//! TLS cipher suites, gRPC advanced sub-fields).
//!
//! The binaries are NOT committed; stage them with `scripts/fetch-binaries.sh desktop`
//! (pinned versions in `scripts/binary-versions.sh`). When they're absent — as in a
//! plain CI checkout — only the static checks run (sing-box legacy DNS fields, Xray
//! rules with no condition), so the normal `cargo test --workspace` path still
//! catches what needs no core. Point at custom binaries with `KASUMI_XRAY_BIN` /
//! `KASUMI_SINGBOX_BIN`.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use strum::IntoEnumIterator;

use happ_sub::MergeMode;
use kasumi_core::core::{core_conflict, forced_core};
use kasumi_core::core_config::build_core_config;
use kasumi_core::data_path_plan::{AppRouting, HostTraits};
use kasumi_core::enums::{
    CongestionControl, CoreEngine, Fingerprint, Flow, HeaderType, Hysteria2Obfs, Network,
    PacketEncoding, Security, SsMethod, VmessEnc,
};
use kasumi_core::mixins::Transport;
use kasumi_core::outbound_bind::{UplinkSource, bind_uplink_outbounds, mark_egress_outbounds};
use kasumi_core::profile::{Profile, Protocol};
use kasumi_core::share::parse_share_link;
use kasumi_core::singbox_config::{SINGBOX_ESCAPE_MARK, apply_singbox_cache_file};
use kasumi_core::state::{
    AdvancedSettings, DomainStrategy, LogLevel, MuxXudp443, ProxyMode, RoutingMode, RoutingRule,
    SingboxFragment, force_socks_port,
};
use kasumi_core::sub_ingest::{IngestInput, ingest};
use kasumi_core::xray_config::{
    build_xray_probe_config, hijack_inbound_dns, xray_rule_has_condition,
};

// ── valid credential / crypto material (cores validate these) ──
const UUID: &str = "11111111-1111-1111-1111-111111111111";
const PW: &str = "password123";
const WG_PRIV: &str = "sOs7Qk6VSmoowjvnQw37LUnV39bIG2rOjmmVItntGUw=";
const WG_PUB: &str = "xK8Tw4nv6TBWHl3WlVqoMLVrNsejQdC7/7jiTlR2rg8=";
// A valid base64 32-byte WireGuard pre-shared key (reuses a valid key shape).
const WG_PSK: &str = "YAnz7T2bQ4uR7Mm3y3Hzx2Ysj5PE2lqZqDY8Y8QpZHM=";
const REALITY_PBK: &str = "c7twR4u_IvJsLGDqYsx2yb1nr2Kg74vsRlA_ou8c4QQ";
const SS_KEY_16: &str = "MTIzNDU2Nzg5MGFiY2RlZg==";
const SS_KEY_32: &str = "MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTI=";
// A valid base64 ECHConfigList (`sing-box generate ech-keypair example.com`),
// the raw form share links carry in the `ech` parameter.
const ECH_CONFIG_LIST_B64: &str = "AEb+DQBCAAAgACAYjkLlzMEK3J2Dcv8wBSVwYDz4j8o9tRSTBPSr+m52FwAMAAEAAQABAAIAAQADAAtleGFtcGxlLmNvbQAA";
// A 64-char hex SHA-256 (xray `pinnedPeerCertSha256`) — cores syntax-check it.
const PCS_HEX: &str = "aabbccddaabbccddaabbccddaabbccddaabbccddaabbccddaabbccddaabbccdd";

/// The wire string of a serde enum (e.g. `Network::Ws` → `"ws"`).
fn wire<T: serde::Serialize>(v: &T) -> String {
    serde_json::to_value(v)
        .ok()
        .and_then(|x| x.as_str().map(str::to_string))
        .unwrap_or_default()
}

fn tls_carrying(p: Protocol) -> bool {
    matches!(
        p,
        Protocol::Vless
            | Protocol::Vmess
            | Protocol::Trojan
            | Protocol::Shadowsocks
            | Protocol::Http
            | Protocol::Hysteria2
            | Protocol::Tuic
            | Protocol::Anytls
            | Protocol::Naive
            | Protocol::Shadowtls
    )
}

/// Protocol-specific credentials a config needs to be buildable + core-valid.
fn creds(seed: &mut Value, proto: Protocol) {
    let put = |seed: &mut Value, k: &str, v: &str| seed[k] = json!(v);
    match proto {
        Protocol::Vless | Protocol::Vmess => put(seed, "uuid", UUID),
        Protocol::Tuic => {
            put(seed, "uuid", UUID);
            put(seed, "password", PW);
        }
        Protocol::Trojan | Protocol::Hysteria2 | Protocol::Anytls | Protocol::Shadowtls => {
            put(seed, "password", PW)
        }
        Protocol::Naive | Protocol::Socks | Protocol::Http => {
            put(seed, "username", "user");
            put(seed, "password", PW);
        }
        Protocol::Shadowsocks => {
            put(seed, "password", PW);
            put(seed, "method", "aes-256-gcm");
        }
        Protocol::Wireguard => {
            put(seed, "secretKey", WG_PRIV);
            put(seed, "peerPublicKey", WG_PUB);
        }
        Protocol::Custom => {}
    }
}

/// Build a profile seed for a protocol with an optional transport + TLS mode.
fn make(
    proto: Protocol,
    network: Option<Network>,
    security: Security,
    name: &str,
) -> Option<Profile> {
    if proto == Protocol::Custom {
        return None; // no buildable launch config
    }
    let mut seed = json!({
        "protocol": wire(&proto),
        "meta": { "id": "", "remarks": name, "groupId": "g-main" },
        "endpoint": { "address": "e.example", "port": 443 },
    });
    creds(&mut seed, proto);

    if let Some(net) = network {
        let mut t = json!({ "kind": wire(&net) });
        if net == Network::Grpc {
            t["serviceName"] = json!("GunService");
        }
        seed["transport"] = t;
    }

    if tls_carrying(proto) {
        let mut tls = json!({ "security": wire(&security), "sni": "s.example" });
        if security == Security::Reality {
            tls["publicKey"] = json!(REALITY_PBK);
            tls["shortId"] = json!("ab");
            tls["fingerprint"] = json!("chrome");
        }
        seed["tls"] = tls;
        if security == Security::Reality && proto == Protocol::Vless {
            seed["flow"] = json!("xtls-rprx-vision");
        }
    }

    serde_json::from_value(seed).ok()
}

/// The base64 key a shadowsocks method needs (2022 AEAD methods are length-checked).
fn ss_key(method: SsMethod) -> &'static str {
    match method {
        SsMethod::Blake3Aes128Gcm => SS_KEY_16,
        SsMethod::Blake3Aes256Gcm | SsMethod::Blake3Chacha20Poly1305 => SS_KEY_32,
        _ => PW,
    }
}

/// Every case to validate, generated by sweeping our enums.
fn generate() -> Vec<(String, Profile)> {
    let mut cases: Vec<(String, Profile)> = Vec::new();

    // 1. Every protocol once (default transport, TLS).
    for proto in Protocol::iter() {
        let name = format!("proto/{}", wire(&proto));
        if let Some(p) = make(proto, None, Security::Tls, &name) {
            cases.push((name, p));
        }
    }

    // 2. Transport-carrying protocols × every transport (TLS).
    for proto in [Protocol::Vless, Protocol::Vmess, Protocol::Trojan] {
        for net in Network::iter() {
            let name = format!("xport/{}-{}", wire(&proto), wire(&net));
            if let Some(p) = make(proto, Some(net), Security::Tls, &name) {
                cases.push((name, p));
            }
        }
    }

    // 3. Shadowsocks × every cipher (TCP), plain and with v2ray-plugin TLS.
    for method in SsMethod::iter() {
        for (kind, security) in [("ss", Security::None), ("ss-tls", Security::Tls)] {
            let name = format!("{kind}/{}", wire(&method));
            if let Some(Profile::Shadowsocks(mut s)) =
                make(Protocol::Shadowsocks, None, security, &name)
            {
                s.method = method;
                s.password = ss_key(method).to_string();
                cases.push((name, Profile::Shadowsocks(s)));
            }
        }
    }

    // 4. VLESS × every TLS security mode (TCP).
    for sec in Security::iter() {
        let name = format!("sec/vless-{}", wire(&sec));
        if let Some(p) = make(Protocol::Vless, Some(Network::Tcp), sec, &name) {
            cases.push((name, p));
        }
    }

    // 5. VLESS-WS carrying an ECH config. Share links ship the raw base64
    // ECHConfigList; sing-box wants it PEM-armored, so this exercises the
    // wrapping in `singbox_config` against the real `sing-box check`.
    {
        let name = "ech/vless-ws".to_string();
        if let Some(Profile::Vless(mut v)) =
            make(Protocol::Vless, Some(Network::Ws), Security::Tls, &name)
        {
            v.tls.ech = ECH_CONFIG_LIST_B64.to_string();
            cases.push((name, Profile::Vless(v)));
        }
    }
    {
        let name = "ech/vless-ws-dynamic-domain".to_string();
        if let Some(Profile::Vless(mut v)) =
            make(Protocol::Vless, Some(Network::Ws), Security::Tls, &name)
        {
            v.tls.ech = "cloudflare-ech.com".to_string();
            cases.push((name, Profile::Vless(v)));
        }
    }
    {
        let name = "ech/vless-ws-dynamic-xray".to_string();
        if let Some(Profile::Vless(mut v)) =
            make(Protocol::Vless, Some(Network::Ws), Security::Tls, &name)
        {
            v.tls.ech = "cloudflare-ech.com+https://cloudflare-dns.com/dns-query".to_string();
            cases.push((name, Profile::Vless(v)));
        }
    }
    {
        let name = "ech/vless-ws-dynamic-flag".to_string();
        if let Some(Profile::Vless(mut v)) =
            make(Protocol::Vless, Some(Network::Ws), Security::Tls, &name)
        {
            v.tls.ech = "1".to_string();
            cases.push((name, Profile::Vless(v)));
        }
    }

    // ── explicit per-field cases ──
    //
    // The enum sweeps above exercise every protocol/transport/security/cipher with
    // DEFAULT field values. The cases below set non-default values that trigger
    // distinct builder branches the sweeps don't reach — each branch produces a
    // different config shape that a schema-drift could break silently.

    // 6. VMess × every cipher variant (the enum sweep only hits the default).
    for enc in VmessEnc::iter() {
        let name = format!("vmess-cipher/{}", wire(&enc));
        if let Some(Profile::Vmess(mut v)) =
            make(Protocol::Vmess, Some(Network::Tcp), Security::Tls, &name)
        {
            v.encryption = enc;
            cases.push((name, Profile::Vmess(v)));
        }
    }

    // 7. VMess advanced fields: non-zero alter_id + global_padding +
    //    authenticated_length + packet_encoding. sing-box emits each; defaults
    //    leave them unset so the branches aren't exercised by the sweep.
    {
        let name = "vmess-advanced".to_string();
        if let Some(Profile::Vmess(mut v)) =
            make(Protocol::Vmess, Some(Network::Tcp), Security::Tls, &name)
        {
            v.alter_id = 64;
            v.vmess_global_padding = true;
            v.vmess_authenticated_length = true;
            v.packet_encoding = PacketEncoding::Xudp;
            cases.push((name, Profile::Vmess(v)));
        }
    }

    // 8. VLESS packet_encoding variants the builder branches on. `packetaddr`
    //    produces a different outbound field than the default xudp.
    {
        let name = "vless-packetaddr".to_string();
        if let Some(Profile::Vless(mut v)) =
            make(Protocol::Vless, Some(Network::Tcp), Security::Tls, &name)
        {
            v.packet_encoding = PacketEncoding::Packetaddr;
            cases.push((name, Profile::Vless(v)));
        }
    }

    // 9. VLESS flow = xtls-rprx-vision-udp443 (the sweep only covers vision).
    {
        let name = "vless-vision-udp443".to_string();
        if let Some(Profile::Vless(mut v)) = make(
            Protocol::Vless,
            Some(Network::Tcp),
            Security::Reality,
            &name,
        ) {
            v.flow = Flow::VisionUdp443;
            cases.push((name, Profile::Vless(v)));
        }
    }

    // 10. Shadowtls version 1 and 2 (the protocol sweep only hits default 3).
    for ver in [1i64, 2] {
        let name = format!("shadowtls-v{ver}");
        if let Some(Profile::Shadowtls(mut s)) =
            make(Protocol::Shadowtls, None, Security::Tls, &name)
        {
            s.version = ver;
            cases.push((name, Profile::Shadowtls(s)));
        }
    }

    // 11. Hysteria2 with up/down bandwidth — flips congestion to "brutal" and
    //     emits brutalUp/brutalDown (xray) or up_mbps/down_mbps (sing-box).
    {
        let name = "hysteria2-brutal".to_string();
        if let Some(Profile::Hysteria2(mut h)) =
            make(Protocol::Hysteria2, None, Security::Tls, &name)
        {
            h.up_mbps = 100;
            h.down_mbps = 100;
            cases.push((name, Profile::Hysteria2(h)));
        }
    }

    // 12. Hysteria2 with port hopping + salamander obfs — exercises the
    //     server_ports/hop_interval builder branch (sing-box) and the
    //     finalmask.udpHop/finalmask.udp.salamander branch (xray).
    {
        let name = "hysteria2-hop-obfs".to_string();
        if let Some(Profile::Hysteria2(mut h)) =
            make(Protocol::Hysteria2, None, Security::Tls, &name)
        {
            h.ports = "20000-30000".into();
            h.hop_interval = "30".into();
            h.obfs_type = Hysteria2Obfs::Salamander;
            h.obfs_password = "obfspass".into();
            cases.push((name, Profile::Hysteria2(h)));
        }
    }

    // 13. Naive with QUIC transport enabled — flips the `quic` bool sing-box
    //     validates (a separate config shape from the default TCP/HTTP/2).
    {
        let name = "naive-quic".to_string();
        if let Some(Profile::Naive(mut n)) = make(Protocol::Naive, None, Security::Tls, &name) {
            n.naive_quic = true;
            cases.push((name, Profile::Naive(n)));
        }
    }

    // 14. TUIC non-default congestion control + udp_relay_mode + zero_rtt +
    //     heartbeat. sing-box emits each as a distinct outbound field.
    for cc in [CongestionControl::Cubic, CongestionControl::NewReno] {
        let name = format!("tuic-cc/{}", wire(&cc));
        if let Some(Profile::Tuic(mut t)) = make(Protocol::Tuic, None, Security::Tls, &name) {
            t.congestion_control = cc;
            t.udp_relay_mode = "native".into();
            t.zero_rtt = true;
            t.heartbeat = "10s".into();
            cases.push((name, Profile::Tuic(t)));
        }
    }

    // 15. WireGuard with pre_shared_key + persistent_keepalive + reserved
    //     bytes. Both builders emit each conditionally; defaults skip them.
    {
        let name = "wireguard-full".to_string();
        if let Some(Profile::Wireguard(mut w)) =
            make(Protocol::Wireguard, None, Security::None, &name)
        {
            w.pre_shared_key = WG_PSK.into();
            w.persistent_keepalive = 25;
            w.reserved = vec![0, 0, 0];
            cases.push((name, Profile::Wireguard(w)));
        }
    }

    // 15b. A plain Shadowsocks link on both cores: a cipher both implement is
    //      selectable, so pin each engine explicitly.
    for engine in CoreEngine::iter() {
        let name = format!("ss-link/plain-{}", wire(&engine));
        if let Some(mut p) =
            kasumi_core::share::parse_share_link("ss://YWVzLTI1Ni1nY206cHc=@e.example:8388#x", None)
        {
            p.meta_mut().core_type = Some(engine);
            cases.push((name, p));
        }
    }

    // 15c. A v2ray-plugin QUIC link (no `tls`, as the plugin forces it) with
    //      every cipher, left to the core resolution.
    for method in SsMethod::iter() {
        let name = format!("ss-link/quic-{}", wire(&method));
        if let Some(Profile::Shadowsocks(mut s)) = kasumi_core::share::parse_share_link(
            "ss://YWVzLTI1Ni1nY206cHc=@e.example:8388?plugin=v2ray-plugin%3Bmode%3Dquic%3Bhost%3Dq.example#q",
            None,
        ) {
            s.method = method;
            s.password = ss_key(method).to_string();
            cases.push((name, Profile::Shadowsocks(s)));
        }
    }

    // 16. Shadowsocks plugin code paths. SS+WS triggers the v2ray-plugin
    //     websocket branch; SS+TCP+http-header triggers obfs-local. Neither
    //     is reached by the SS cipher sweep (plain TCP).
    {
        let name = "ss-plugin/ws".to_string();
        if let Some(Profile::Shadowsocks(mut s)) = make(
            Protocol::Shadowsocks,
            Some(Network::Ws),
            Security::Tls,
            &name,
        ) {
            if let Transport::Ws(ref mut w) = s.transport {
                w.host = "cdn.example".into();
                w.path = "/sw".into();
            }
            cases.push((name, Profile::Shadowsocks(s)));
        }
    }
    {
        let name = "ss-plugin/obfs-http".to_string();
        if let Some(Profile::Shadowsocks(mut s)) = make(
            Protocol::Shadowsocks,
            Some(Network::Tcp),
            Security::None,
            &name,
        ) {
            if let Transport::Tcp(ref mut tc) = s.transport {
                tc.header_type = HeaderType::Http;
                tc.host = "obfs.example".into();
                tc.path = "/".into();
            }
            cases.push((name, Profile::Shadowsocks(s)));
        }
    }

    // 17. TLS sub-fields on VLESS+TLS that the builder emits conditionally.
    //     Each is a distinct tlsSettings / tls object key a core must accept.
    {
        let name = "tls-fields/full".to_string();
        if let Some(Profile::Vless(mut v)) =
            make(Protocol::Vless, Some(Network::Tcp), Security::Tls, &name)
        {
            v.tls.fingerprint = Fingerprint::Firefox;
            v.tls.alpn = vec!["h2".into(), "http/1.1".into()];
            v.tls.tls_min_version = "1.2".into();
            v.tls.tls_max_version = "1.3".into();
            v.tls.tls_cipher_suites = vec!["TLS_AES_128_GCM_SHA256".into()];
            v.tls.tls_curve_preferences = vec!["X25519".into()];
            v.tls.pcs = PCS_HEX.into();
            v.tls.reject_unknown_sni = true;
            v.tls.enable_session_resumption = true;
            cases.push((name, Profile::Vless(v)));
        }
    }

    // 18. Reality sub-fields: spider_x (xray only) — emitted into realitySettings.
    {
        let name = "reality/spider-x".to_string();
        if let Some(Profile::Vless(mut v)) = make(
            Protocol::Vless,
            Some(Network::Tcp),
            Security::Reality,
            &name,
        ) {
            v.tls.spider_x = "/abc123".into();
            cases.push((name, Profile::Vless(v)));
        }
    }

    // 19. gRPC transport sub-fields (authority, multiMode, idle_timeout,
    //     permit_without_stream, initial_window_size, user_agent).
    {
        let name = "grpc-advanced".to_string();
        if let Some(Profile::Vless(mut v)) =
            make(Protocol::Vless, Some(Network::Grpc), Security::Tls, &name)
        {
            if let Transport::Grpc(ref mut g) = v.transport {
                g.authority = "grpc.example".into();
                g.mode = "multi".into();
                g.idle_timeout = 60;
                g.health_check_timeout = 30;
                g.ping_timeout = 20;
                g.permit_without_stream = true;
                g.initial_window_size = 65536;
                g.user_agent = "grpc-test".into();
            }
            cases.push((name, Profile::Vless(v)));
        }
    }

    // 20. WS transport sub-fields (early_data, early_data_header,
    //     heartbeat_period, accept_proxy_protocol, custom headers).
    {
        let name = "ws-advanced".to_string();
        if let Some(Profile::Vless(mut v)) =
            make(Protocol::Vless, Some(Network::Ws), Security::Tls, &name)
        {
            if let Transport::Ws(ref mut w) = v.transport {
                w.host = "cdn.example".into();
                w.path = "/sw".into();
                w.early_data = 2048;
                w.early_data_header = "Sec-WebSocket-Protocol".into();
                w.heartbeat_period = 30;
                w.accept_proxy_protocol = true;
                w.headers.insert("X-Custom".into(), "value".into());
            }
            cases.push((name, Profile::Vless(v)));
        }
    }

    // 21. mKCP transport sub-fields (mtu, tti, uplink, downlink, cwnd_multiplier,
    //     max_sending_window, seed).
    {
        let name = "kcp-advanced".to_string();
        if let Some(Profile::Vless(mut v)) =
            make(Protocol::Vless, Some(Network::Kcp), Security::Tls, &name)
        {
            if let Transport::Kcp(ref mut k) = v.transport {
                k.header_type = HeaderType::WechatVideo;
                k.seed = "kcpseed".into();
                k.mtu = 1350;
                k.tti = 50;
                k.uplink = 50;
                k.downlink = 100;
                k.cwnd_multiplier = 2;
                // Xray 26.10 rejects windows below the MTU; 2 MiB is the
                // core default and exercises the emission branch.
                k.max_sending_window = 2 * 1024 * 1024;
            }
            cases.push((name, Profile::Vless(v)));
        }
    }

    // 22. XHTTP transport sub-fields (mode + extra JSON blob).
    {
        let name = "xhttp-mode".to_string();
        if let Some(Profile::Vless(mut v)) =
            make(Protocol::Vless, Some(Network::Xhttp), Security::Tls, &name)
        {
            if let Transport::Xhttp(ref mut x) = v.transport {
                x.host = "xhttp.example".into();
                x.path = "/xh".into();
                x.mode = "packet-up".into();
                x.extra = r#"{"x":"y"}"#.into();
            }
            cases.push((name, Profile::Vless(v)));
        }
    }

    // 23. HTTPUpgrade early data + acceptProxyProtocol.
    {
        let name = "httpupgrade-ed".to_string();
        if let Some(Profile::Vless(mut v)) = make(
            Protocol::Vless,
            Some(Network::Httpupgrade),
            Security::Tls,
            &name,
        ) {
            if let Transport::Httpupgrade(ref mut h) = v.transport {
                h.host = "hu.example".into();
                h.path = "/hu".into();
                h.early_data = 2048;
                h.accept_proxy_protocol = true;
            }
            cases.push((name, Profile::Vless(v)));
        }
    }

    cases
}

// ── settings/routing matrix ──
//
// The protocol sweep above exercises every protocol/transport/security with
// DEFAULT settings and no rules. To also cover the config-builder branches the
// golden fixtures used to pin (routing modes, sniffing, fragment, mux, socks auth,
// fake-dns, LAN listen, domain strategy, DNS routing), sweep a representative
// profile through a settings matrix — once per engine (forced via
// `core_by_protocol`) so both builders are exercised. Variants are geo-independent
// except where noted (`needs_geo`): routing-rules mode is covered with plain
// domain/IP rules that need no geoip/geosite/srs data, so the matrix runs wherever
// the cores are staged; a geo-needing variant (e.g. xray fake-dns, whose DNS rule
// references `geoip:!private`) is skipped when `geoip.dat` isn't present.

/// A config to validate: profile + the settings/rules it's built with. `needs_geo`
/// marks a case whose emitted config references geoip/geosite data not staged by
/// `fetch-binaries.sh` — it's validated only when that data is available.
struct Case {
    name: String,
    profile: Profile,
    settings: AdvancedSettings,
    rules: Vec<RoutingRule>,
    needs_geo: bool,
    /// Other profiles in the state besides `profile` (proxy-chain hops).
    others: Vec<Profile>,
}

/// A couple of plain (non-geo) routing rules: a domain → direct and an IP →
/// direct. These exercise Rules-mode rule emission without needing geo data.
fn plain_rules() -> Vec<RoutingRule> {
    vec![
        RoutingRule {
            id: "d".into(),
            remarks: "direct-domain".into(),
            enabled: true,
            outbound_tag: "direct".into(),
            target: None,
            domain: Some(vec!["example.com".into()]),
            ip: None,
            port: None,
            network: None,
            protocol: None,
            process: None,
            package_name: None,
            source_ip: None,
        },
        RoutingRule {
            id: "i".into(),
            remarks: "direct-ip".into(),
            enabled: true,
            outbound_tag: "direct".into(),
            target: None,
            domain: None,
            ip: Some(vec!["10.0.0.0/8".into()]),
            port: None,
            network: None,
            protocol: None,
            process: None,
            package_name: None,
            source_ip: None,
        },
    ]
}

/// The flat list a profile gets from a route with one block and "everything
/// else → direct".
fn route_final_direct_rules() -> Vec<RoutingRule> {
    use kasumi_core::route::{RouteBlockRef, RuleBlock, default_route, resolve_route};
    let mut state = kasumi_core::state::default_app_state();
    state.rule_blocks = vec![RuleBlock {
        id: "b".into(),
        name: "B".into(),
        rules: plain_rules(),
        source_sub_id: None,
    }];
    state.routes = vec![kasumi_core::route::Route {
        blocks: vec![RouteBlockRef {
            block_id: "b".into(),
            enabled: true,
        }],
        final_outbound: "direct".into(),
        ..default_route()
    }];
    let profile = kasumi_core::share::parse_share_link("vless://u@e.x:443?type=tcp#P", None)
        .expect("a share link");
    resolve_route(&state, &profile)
}

/// Rules exercising the port / network / protocol match fields (both builders
/// emit these into routing rule objects).
fn match_field_rules() -> Vec<RoutingRule> {
    vec![RoutingRule {
        id: "pnp".into(),
        remarks: "port-network-protocol".into(),
        enabled: true,
        outbound_tag: "direct".into(),
        target: None,
        domain: Some(vec!["cdn.example".into()]),
        ip: None,
        port: Some("80,443,8080-8090".into()),
        network: Some(kasumi_core::state::RuleNetwork::Tcp),
        protocol: Some(vec!["http".into()]),
        process: None,
        package_name: None,
        source_ip: None,
    }]
}

/// Rules left with nothing to match on, next to one real rule: the builders must
/// leave them out rather than emit a rule Xray refuses or sing-box widens.
fn conditionless_rules() -> Vec<RoutingRule> {
    let rule = |id: &str| RoutingRule {
        id: id.into(),
        remarks: id.into(),
        enabled: true,
        outbound_tag: "block".into(),
        target: None,
        domain: None,
        ip: None,
        port: None,
        network: None,
        protocol: None,
        process: None,
        package_name: None,
        source_ip: None,
    };
    vec![
        rule("blank"),
        RoutingRule {
            domain: Some(vec![]),
            ip: Some(vec![]),
            port: Some("  ".into()),
            ..rule("empty-lists")
        },
        RoutingRule {
            domain: Some(vec!["# domain:ads.example".into()]),
            port: Some("443".into()),
            ..rule("commented-domains")
        },
        RoutingRule {
            domain: Some(vec!["domain:real.example".into()]),
            outbound_tag: "direct".into(),
            target: None,
            ..rule("real")
        },
    ]
}

/// Rules scoped by where the connection came from: every process form (name,
/// path, directory), an Android package, and a source CIDR, alone and next to a
/// domain (which sing-box also turns into a scoped DNS rule).
fn source_match_rules() -> Vec<RoutingRule> {
    let rule = |id: &str| RoutingRule {
        id: id.into(),
        remarks: id.into(),
        enabled: true,
        outbound_tag: "direct".into(),
        target: None,
        domain: None,
        ip: None,
        port: None,
        network: None,
        protocol: None,
        process: None,
        package_name: None,
        source_ip: None,
    };
    vec![
        RoutingRule {
            process: Some(vec![
                "curl".into(),
                "/usr/bin/wget".into(),
                "/opt/games/".into(),
            ]),
            ..rule("process")
        },
        RoutingRule {
            package_name: Some(vec!["com.example.app".into()]),
            ..rule("package")
        },
        RoutingRule {
            source_ip: Some(vec!["192.168.1.0/24".into()]),
            ..rule("source")
        },
        RoutingRule {
            domain: Some(vec!["example.com".into()]),
            process: Some(vec!["firefox".into()]),
            source_ip: Some(vec!["10.0.0.5".into()]),
            ..rule("domain-and-source")
        },
    ]
}

/// Named settings/rules variants, each exercising a distinct builder branch. The
/// trailing bool is `needs_geo` — true when the emitted config references geoip/
/// geosite data (xray fake-dns pulls `geoip:!private` into the DNS block).
fn settings_variants() -> Vec<(&'static str, AdvancedSettings, Vec<RoutingRule>, bool)> {
    // Each variant is a single (or couple of) field override(s) on the defaults —
    // written with struct-update syntax rather than `mut … = default()` so the
    // intent (which branch is exercised) reads off the field name.
    vec![
        (
            "global",
            AdvancedSettings {
                routing_mode: RoutingMode::Global,
                ..Default::default()
            },
            vec![],
            false,
        ),
        (
            "rules-empty",
            AdvancedSettings {
                routing_mode: RoutingMode::Rules,
                ..Default::default()
            },
            vec![],
            false,
        ),
        // Rules mode with plain (non-geo) rules + sniffing/routeOnly toggled.
        (
            "rules-sniff-routonly",
            AdvancedSettings {
                routing_mode: RoutingMode::Rules,
                domain_sniffing: true,
                route_only: true,
                ..Default::default()
            },
            plain_rules(),
            false,
        ),
        // Rules mode with port + network + protocol match fields.
        (
            "rules-match-fields",
            AdvancedSettings {
                routing_mode: RoutingMode::Rules,
                ..Default::default()
            },
            match_field_rules(),
            false,
        ),
        // Rules mode with process / package / source-address match fields.
        (
            "rules-source-fields",
            AdvancedSettings {
                routing_mode: RoutingMode::Rules,
                ..Default::default()
            },
            source_match_rules(),
            false,
        ),
        // Rules that end up with nothing to match on: blank, empty lists, a
        // whitespace port, domains that are all comments.
        (
            "rules-without-conditions",
            AdvancedSettings {
                routing_mode: RoutingMode::Rules,
                ..Default::default()
            },
            conditionless_rules(),
            false,
        ),
        // A custom routing JSON with a bare rule beside a real one.
        (
            "custom-routing-bare-rule",
            AdvancedSettings {
                routing_mode: RoutingMode::Custom,
                custom_routing: Some(
                    json!([
                        { "type": "field", "outboundTag": "block" },
                        { "type": "field", "domain": [], "outboundTag": "block" },
                        { "type": "field", "port": "443", "outboundTag": "direct" },
                    ])
                    .to_string(),
                ),
                ..Default::default()
            },
            vec![],
            false,
        ),
        // A route whose unmatched traffic goes direct: its blocks' rules, then
        // the catch-all `resolve_route` appends.
        (
            "rules-route-final-direct",
            AdvancedSettings {
                routing_mode: RoutingMode::Rules,
                ..Default::default()
            },
            route_final_direct_rules(),
            false,
        ),
        // Every domain strategy the builder branches on.
        (
            "ds-asis",
            AdvancedSettings {
                domain_strategy: DomainStrategy::AsIs,
                ..Default::default()
            },
            vec![],
            false,
        ),
        (
            "ds-ipondemand",
            AdvancedSettings {
                domain_strategy: DomainStrategy::IpOnDemand,
                ..Default::default()
            },
            vec![],
            false,
        ),
        // xray outbound features.
        (
            "fragment",
            AdvancedSettings {
                fragment: true,
                ..Default::default()
            },
            vec![],
            false,
        ),
        // xray fragment with explicit sub-settings (packets + length + delay).
        (
            "fragment-subs",
            AdvancedSettings {
                fragment: true,
                fragment_packets: "tlshello".into(),
                fragment_length: Some("50-100".into()),
                fragment_delay: Some("10-20".into()),
                ..Default::default()
            },
            vec![],
            false,
        ),
        (
            "mux",
            AdvancedSettings {
                mux: true,
                ..Default::default()
            },
            vec![],
            false,
        ),
        // xray mux with xudp sub-settings (xudpConcurrency + xudpProxyUDP443).
        (
            "mux-xudp",
            AdvancedSettings {
                mux: true,
                mux_xudp_concurrency: Some(8),
                mux_xudp443: Some(MuxXudp443::Reject),
                ..Default::default()
            },
            vec![],
            false,
        ),
        // Local-inbound auth (both fields required to engage).
        (
            "socks-auth",
            AdvancedSettings {
                socks_username: Some("u".into()),
                socks_password: Some("p".into()),
                ..Default::default()
            },
            vec![],
            false,
        ),
        // DNS branches. fake-dns emits `geoip:!private` on xray → needs geoip.dat.
        (
            "fake-dns",
            AdvancedSettings {
                fake_dns: true,
                ..Default::default()
            },
            vec![],
            true,
        ),
        (
            "dns-direct",
            AdvancedSettings {
                dns_via_proxy: false,
                ..Default::default()
            },
            vec![],
            false,
        ),
        // DoH/DoT via a URL scheme in the address field — both an IP endpoint and a
        // domain endpoint (the latter exercises the bootstrap `domain_resolver`).
        (
            "dns-doh-ip",
            AdvancedSettings {
                remote_dns: Some("https://1.1.1.1/dns-query".into()),
                ..Default::default()
            },
            vec![],
            false,
        ),
        (
            "dns-doh-domain",
            AdvancedSettings {
                remote_dns: Some("https://cloudflare-dns.com/dns-query".into()),
                ..Default::default()
            },
            vec![],
            false,
        ),
        // DoT via the tls:// scheme — a different DNS server type the builder emits.
        (
            "dns-dot",
            AdvancedSettings {
                remote_dns: Some("tls://1.1.1.1:853".into()),
                ..Default::default()
            },
            vec![],
            false,
        ),
        // DNS hosts (the `hosts` block both builders parse from the text field).
        (
            "dns-hosts",
            AdvancedSettings {
                dns_hosts: Some("example.com=1.2.3.4".into()),
                ..Default::default()
            },
            vec![],
            false,
        ),
        // Domestic DNS — sing-box emits it as the `local` server.
        (
            "domestic-dns",
            AdvancedSettings {
                domestic_dns: Some("223.5.5.5".into()),
                ..Default::default()
            },
            vec![],
            false,
        ),
        (
            "domestic-doh-with-hosts",
            AdvancedSettings {
                domestic_dns: Some("https://dns.alidns.com/dns-query".into()),
                dns_hosts: Some("dns.alidns.com=223.5.5.5".into()),
                ..Default::default()
            },
            vec![],
            false,
        ),
        // IPv6 enabled — changes DNS query strategy (UseIP vs UseIPv4) and the
        // tun address list (sing-box).
        (
            "ipv6",
            AdvancedSettings {
                ipv6_enabled: Some(true),
                ..Default::default()
            },
            vec![],
            false,
        ),
        // Log level override.
        (
            "log-debug",
            AdvancedSettings {
                log_level: Some(LogLevel::Debug),
                ..Default::default()
            },
            vec![],
            false,
        ),
        // sing-box strict_route.
        (
            "strict-route",
            AdvancedSettings {
                strict_route: true,
                ..Default::default()
            },
            vec![],
            false,
        ),
        // Custom local ports — exercises the port derivation logic.
        (
            "custom-ports",
            AdvancedSettings {
                local_socks_port: Some(10800),
                local_http_port: Some(10801),
                ..Default::default()
            },
            vec![],
            false,
        ),
        // LAN-facing listen address (0.0.0.0).
        (
            "allow-lan",
            AdvancedSettings {
                allow_non_localhost: true,
                ..Default::default()
            },
            vec![],
            false,
        ),
        // Every sing-box TLS fragment method (xray ignores the choice).
        (
            "fragment-record",
            AdvancedSettings {
                fragment: true,
                singbox_fragment: SingboxFragment::Record,
                ..Default::default()
            },
            vec![],
            false,
        ),
        (
            "fragment-segment",
            AdvancedSettings {
                fragment: true,
                singbox_fragment: SingboxFragment::Segment,
                ..Default::default()
            },
            vec![],
            false,
        ),
        (
            "fragment-both",
            AdvancedSettings {
                fragment: true,
                singbox_fragment: SingboxFragment::Both,
                ..Default::default()
            },
            vec![],
            false,
        ),
        // Several remote DNS servers of mixed transports — sing-box chains them
        // with tagged `evaluate` rules; xray takes the list as-is.
        (
            "dns-remote-list",
            AdvancedSettings {
                remote_dns: Some("https://1.1.1.1/dns-query, 8.8.8.8, tls://dns.google".into()),
                ..Default::default()
            },
            vec![],
            false,
        ),
        (
            "dns-remote-list-fakedns",
            AdvancedSettings {
                remote_dns: Some("1.1.1.1, 8.8.8.8".into()),
                fake_dns: true,
                ..Default::default()
            },
            vec![],
            true,
        ),
        // TUN exclude CIDRs and bare IPs (normalized to /32 and /128) — sing-box
        // emits `route_exclude_address` on the tun inbound; both cores must accept it.
        (
            "tun-exclude",
            AdvancedSettings {
                tun_exclude_addresses: Some(
                    "192.168.1.1, 2001:db8::1, 172.17.0.0/16, 172.18.0.0/16".into(),
                ),
                ..Default::default()
            },
            vec![],
            false,
        ),
    ]
}

/// Settings cases: a representative profile × every variant × both engines.
fn settings_cases() -> Vec<Case> {
    let vless = make(Protocol::Vless, Some(Network::Tcp), Security::Tls, "vless")
        .expect("representative vless builds");
    let mut cases = Vec::new();
    for (label, mut settings, rules, needs_geo) in settings_variants() {
        for engine in [CoreEngine::Xray, CoreEngine::SingBox] {
            settings.core_by_protocol.insert(Protocol::Vless, engine);
            cases.push(Case {
                name: format!("settings/{label}/{}", wire(&engine)),
                profile: vless.clone(),
                settings: settings.clone(),
                rules: rules.clone(),
                needs_geo,
                others: vec![],
            });
        }
    }
    cases
}

// ── core invocation ──

fn binaries_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../src-tauri/binaries")
        .canonicalize()
        .unwrap_or_else(|_| Path::new(env!("CARGO_MANIFEST_DIR")).join("../../src-tauri/binaries"))
}

#[cfg(unix)]
fn is_executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path)
        .map(|m| m.is_file() && (m.permissions().mode() & 0o111 != 0))
        .unwrap_or(false)
}

#[cfg(not(unix))]
fn is_executable(path: &Path) -> bool {
    path.is_file()
}

fn is_candidate_binary(path: &Path, prefix: &str) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    if !name.starts_with(prefix) {
        return false;
    }
    #[cfg(windows)]
    {
        if !name.ends_with(".exe") {
            return false;
        }
    }
    #[cfg(not(windows))]
    {
        if name.ends_with(".dll") || name.ends_with(".exe") {
            return false;
        }
    }
    is_executable(path)
}

fn find_matching_core(dir: &Path, prefix: &str) -> Option<PathBuf> {
    let entries = std::fs::read_dir(dir).ok()?;
    let mut candidates = Vec::new();
    for e in entries.flatten() {
        let path = e.path();
        if is_candidate_binary(&path, prefix) {
            candidates.push(path);
        }
    }
    let arch = std::env::consts::ARCH;
    if let Some(matching) = candidates.iter().find(|p| {
        p.file_name()
            .and_then(|n| n.to_str())
            .map(|n| n.contains(arch))
            .unwrap_or(false)
    }) {
        return Some(matching.clone());
    }
    candidates.into_iter().next()
}

fn find_core(env_var: &str, prefix: &str) -> Option<PathBuf> {
    if let Ok(p) = std::env::var(env_var) {
        let path = PathBuf::from(&p);
        if !is_executable(&path) {
            panic!("{env_var} is set to '{p}', but binary does not exist or is not executable");
        }
        return Some(path);
    }
    find_matching_core(&binaries_dir(), prefix)
}

fn find_asset_dir() -> PathBuf {
    if let Ok(p) = std::env::var("KASUMI_XRAY_ASSET_DIR") {
        let path = PathBuf::from(p);
        if path.is_dir() {
            return path;
        }
    }
    binaries_dir()
}

/// The configs are validated as a desktop builds them: every proxy mode honoured.
const HOST: HostTraits = HostTraits {
    proxy_modes: true,
    app_routing: AppRouting::PerProcess,
};

fn build_config(
    profile: &Profile,
    others: &[Profile],
    settings: &AdvancedSettings,
    rules: &[RoutingRule],
    srs_dir: &Path,
) -> Option<(Value, CoreEngine)> {
    let profiles: Vec<Profile> = std::iter::once(profile.clone())
        .chain(others.iter().cloned())
        .collect();
    let built = build_core_config(
        profile,
        settings,
        rules,
        &profiles,
        &srs_dir.to_string_lossy(),
        HOST,
    )
    .ok()?;
    let engine = built.engine();
    let mut config = built.config;
    // The backend adds the cache file to every sing-box config it launches.
    if engine == CoreEngine::SingBox {
        apply_singbox_cache_file(&mut config, "cache.db", settings);
    }
    Some((config, engine))
}

fn write_config(cfg: &Value) -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.json");
    std::fs::write(&path, serde_json::to_string_pretty(cfg).unwrap()).unwrap();
    (dir, path)
}

/// Whether a field matches the way sing-box reads it: bools by value, listables
/// by length, `ip_version` by being non-zero. `response_rcode` is a pointer
/// upstream, so any non-null value counts.
fn dns_field_is_set(rule: &Value, key: &str) -> bool {
    match rule.get(key) {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::Array(a)) => !a.is_empty(),
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Number(n)) => key == "response_rcode" || n.as_f64() != Some(0.0),
        Some(Value::Object(_)) => true,
    }
}

/// sing-box 1.14 `defaultRuleDisablesLegacyDNSMode` plus the action-side
/// disablers of `dnsRuleActionDisablesLegacyDNSMode`.
fn disables_legacy_dns_mode(rule: &Value) -> bool {
    const DISABLING: [&str; 7] = [
        "query_type",
        "ip_version",
        "match_response",
        "response_rcode",
        "response_answer",
        "response_ns",
        "response_extra",
    ];
    if DISABLING.iter().any(|k| dns_field_is_set(rule, k)) || dns_field_is_set(rule, "race") {
        return true;
    }
    let action = match rule["action"].as_str() {
        None | Some("") => "route",
        Some(a) => a,
    };
    if matches!(action, "evaluate" | "respond") {
        return true;
    }
    matches!(action, "route" | "evaluate" | "route-options")
        && ["speculative", "disable_optimistic_cache"]
            .iter()
            .any(|k| dns_field_is_set(rule, k))
}

/// sing-box 1.14 constraint on generated DNS rules: once any rule disables the
/// legacy DNS mode, every response matched field (`ip_cidr`, `ip_is_private`,
/// `ip_accept_any`, `response_*`) without `match_response` is a startup error.
/// `sing-box check` fails on the first offending rule only; this lists all of
/// them, and needs neither a staged core nor geo data. Rule-set purity and
/// logical-rule nesting are out of scope — our generator emits neither.
fn singbox_legacy_dns_violations(cfg: &Value) -> Vec<String> {
    const RESPONSE_MATCHED: [&str; 7] = [
        "ip_cidr",
        "ip_is_private",
        "ip_accept_any",
        "response_rcode",
        "response_answer",
        "response_ns",
        "response_extra",
    ];
    let Some(rules) = cfg["dns"]["rules"].as_array() else {
        return Vec::new();
    };
    if !rules.iter().any(disables_legacy_dns_mode) {
        return Vec::new();
    }
    rules
        .iter()
        .enumerate()
        .filter(|(_, r)| !dns_field_is_set(r, "match_response"))
        .filter_map(|(i, r)| {
            let used: Vec<&str> = RESPONSE_MATCHED
                .iter()
                .filter(|k| dns_field_is_set(r, k))
                .copied()
                .collect();
            (!used.is_empty()).then(|| {
                format!(
                    "dns rule[{i}] uses {} without match_response while the legacy DNS mode is disabled",
                    used.join(", ")
                )
            })
        })
        .collect()
}

fn validate(engine: CoreEngine, bin: &Path, cfg: &Path, asset_dir: &Path) -> (bool, String) {
    let mut cmd = Command::new(bin);
    match engine {
        CoreEngine::Xray => {
            cmd.args(["run", "-test", "-c"]).arg(cfg);
            cmd.env("XRAY_LOCATION_ASSET", asset_dir);
        }
        CoreEngine::SingBox => {
            cmd.args(["check", "-c"]).arg(cfg);
        }
    }
    let out = cmd.output().expect("spawn core");
    let mut combined = String::from_utf8_lossy(&out.stdout).into_owned();
    combined.push_str(&String::from_utf8_lossy(&out.stderr));
    (out.status.success(), combined)
}

/// Build every case, sweep the generated configs for constraints a core would
/// only surface one at a time, then run them past the staged cores. The sweep
/// is static, so it also runs where no core is staged (plain CI) and on cases
/// the missing geo data would otherwise skip.
fn validate_all(cases: Vec<Case>) {
    validate_all_with(cases, |_, _| {});
}

/// [`validate_all`], with `adjust` applied to each built config the way the
/// backend rewrites it before launch.
fn validate_all_with(cases: Vec<Case>, adjust: impl Fn(CoreEngine, &mut Value)) {
    let xray = find_core("KASUMI_XRAY_BIN", "xray");
    let singbox = find_core("KASUMI_SINGBOX_BIN", "sing-box");
    let cores_staged = xray.is_some() || singbox.is_some();
    if !cores_staged {
        eprintln!(
            "no staged binaries in {} (run scripts/fetch-binaries.sh desktop): static sweep only",
            binaries_dir().display()
        );
    }

    let asset_dir = find_asset_dir();
    let srs_dir = tempfile::tempdir().unwrap();
    // geoip.dat isn't staged by fetch-binaries.sh (the app downloads it to its
    // datadir at runtime), so a config that references geoip/geosite data can't be
    // validated where cores are staged without it. Skip those cases with a count
    // rather than failing them for missing data.
    let has_geo = asset_dir.join("geoip.dat").is_file();

    let mut lint_failures = Vec::new();
    let mut core_failures = Vec::new();
    let mut built = 0;
    let mut checked = 0;
    let mut skipped_geo = 0;
    let mut skipped_no_bin = 0;
    for Case {
        name,
        profile,
        settings,
        rules,
        needs_geo,
        others,
    } in cases
    {
        let Some((mut cfg_value, engine)) =
            build_config(&profile, &others, &settings, &rules, srs_dir.path())
        else {
            continue; // our builder declined this combo — not a core problem.
        };
        adjust(engine, &mut cfg_value);
        built += 1;
        if engine == CoreEngine::SingBox {
            for violation in singbox_legacy_dns_violations(&cfg_value) {
                lint_failures.push(format!("[{name}] {violation}"));
            }
        }
        // Xray refuses a rule with no condition at start; caught here without cores.
        if engine == CoreEngine::Xray {
            let rules = cfg_value["routing"]["rules"]
                .as_array()
                .into_iter()
                .flatten();
            for (i, rule) in rules.enumerate() {
                if !rule.as_object().is_some_and(xray_rule_has_condition) {
                    lint_failures.push(format!(
                        "[{name}] routing.rules[{i}] has no condition: {rule}"
                    ));
                }
            }
        }
        if !cores_staged {
            continue;
        }
        let bin = match engine {
            CoreEngine::Xray => xray.as_deref(),
            CoreEngine::SingBox => singbox.as_deref(),
        };
        let Some(bin) = bin else {
            skipped_no_bin += 1;
            continue;
        };
        if needs_geo && !has_geo {
            skipped_geo += 1;
            continue;
        }
        let (_keep, cfg) = write_config(&cfg_value);
        let (ok, output) = validate(engine, bin, &cfg, asset_dir.as_path());
        checked += 1;
        if !ok {
            core_failures.push(format!("[{name}] {engine:?} rejected:\n{}", output.trim()));
        }
    }

    eprintln!(
        "config sweep: {built} built, {} static violations; {}/{checked} accepted by their core{}",
        lint_failures.len(),
        checked - core_failures.len(),
        if skipped_geo > 0 {
            format!(
                ", {skipped_geo} geo-dependent skipped (no geoip.dat in {})",
                asset_dir.display()
            )
        } else {
            String::new()
        }
    );
    let failures: Vec<String> = lint_failures.into_iter().chain(core_failures).collect();
    assert!(
        failures.is_empty(),
        "{} problems across {built} generated configs ({checked} core-validated):\n\n{}",
        failures.len(),
        failures.join("\n---\n")
    );
    assert!(
        built > 0,
        "no cases built — generator declined every combo?"
    );
    assert!(
        !cores_staged || skipped_no_bin == 0,
        "{skipped_no_bin}/{built} cases target a core whose binary is not staged"
    );
    assert!(
        !cores_staged || checked + skipped_geo == built,
        "not every built case was validated: \
         {checked} checked + {skipped_geo} geo-skipped \u{2260} {built} built"
    );
}

#[test]
fn legacy_dns_lint_lists_every_offending_rule() {
    // The pre-fix fake-DNS shape: `sing-box check` rejected it naming only the
    // first offending rule; the lint must list both response matched rules.
    let pre_fix = json!({
        "dns": {
            "rules": [
                { "ip_accept_any": true, "server": "hosts" },
                { "query_type": ["A", "AAAA"], "server": "fakeip" },
                { "ip_is_private": true, "server": "local" },
            ]
        }
    });
    let violations = singbox_legacy_dns_violations(&pre_fix);
    assert_eq!(violations.len(), 2, "both rules listed: {violations:?}");
    assert!(
        violations[0].contains("dns rule[0]") && violations[0].contains("ip_accept_any"),
        "{violations:?}"
    );
    assert!(
        violations[1].contains("dns rule[2]") && violations[1].contains("ip_is_private"),
        "{violations:?}"
    );

    // With no legacy-disabling rule the same address filters stay legal.
    let legacy_only = json!({
        "dns": {
            "rules": [
                { "ip_accept_any": true, "server": "hosts" },
                { "ip_is_private": true, "server": "local" },
            ]
        }
    });
    assert!(singbox_legacy_dns_violations(&legacy_only).is_empty());
}

#[test]
fn legacy_dns_lint_reads_fields_like_singbox() {
    let violations =
        |rules: Value| singbox_legacy_dns_violations(&json!({ "dns": { "rules": rules } }));

    // Falsy fields don't match upstream either: `ip_version: 0` leaves the
    // legacy mode on, and `ip_is_private: false` filters nothing.
    assert!(
        violations(json!([
            { "ip_version": 0, "server": "local" },
            { "ip_is_private": false, "ip_cidr": [], "server": "local" },
        ]))
        .is_empty()
    );

    // A `match_response` tag is a string, and it exempts its own rule.
    assert!(
        violations(json!([
            { "query_type": ["A"], "action": "evaluate", "server": "remote" },
            { "match_response": "probe", "ip_is_private": true, "server": "local" },
        ]))
        .is_empty()
    );

    // Action-side disablers, not just matched fields, turn the mode off.
    for disabler in [
        json!({ "race": true, "server": "remote" }),
        json!({ "action": "route", "speculative": true, "server": "remote" }),
        json!({ "action": "route-options", "disable_optimistic_cache": true }),
        json!({ "action": "respond", "server": "remote" }),
    ] {
        let found = violations(json!([disabler, { "ip_accept_any": true, "server": "hosts" }]));
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(found[0].contains("dns rule[1]"), "{found:?}");
    }

    // The same keys under an action that ignores them stay inert.
    assert!(
        violations(json!([
            { "action": "reject", "speculative": true },
            { "ip_accept_any": true, "server": "hosts" },
        ]))
        .is_empty()
    );
}

#[test]
fn protocol_matrix_validates_against_real_cores() {
    let cases = generate()
        .into_iter()
        .map(|(name, profile)| Case {
            name,
            settings: AdvancedSettings::default(),
            rules: vec![],
            needs_geo: false,
            profile,
            others: vec![],
        })
        .collect();
    validate_all(cases);
}

/// Proxy chains: an exit profile dialing through a two-hop chain whose hops cover
/// a stream protocol and the non-stream ones that dial differently (wireguard is a
/// sing-box endpoint, hysteria2 is QUIC), on both cores. A chain a core can't
/// build (e.g. a sing-box-only hop on xray) is declined by the builder, not sent.
fn chain_cases() -> Vec<Case> {
    let with_id = |mut p: Profile, id: &str, via: Option<&str>| {
        p.meta_mut().id = id.into();
        p.meta_mut().via = via.map(str::to_string);
        p
    };
    let exit = make(Protocol::Vless, Some(Network::Ws), Security::Tls, "exit").unwrap();
    let hop_kinds = [
        (Protocol::Trojan, Some(Network::Tcp)),
        (Protocol::Wireguard, None),
        (Protocol::Hysteria2, None),
        (Protocol::Shadowsocks, None),
    ];
    let mut cases = Vec::new();
    for (proto, net) in hop_kinds {
        let mid = with_id(
            make(proto, net, Security::Tls, "mid").unwrap(),
            "mid",
            Some("entry"),
        );
        let entry = with_id(
            make(Protocol::Vmess, Some(Network::Grpc), Security::Tls, "entry").unwrap(),
            "entry",
            None,
        );
        for engine in [CoreEngine::Xray, CoreEngine::SingBox] {
            let mut exit = with_id(exit.clone(), "exit", Some("mid"));
            exit.meta_mut().core_type = Some(engine);
            cases.push(Case {
                name: format!("chain/{}/{}", wire(&proto), wire(&engine)),
                profile: exit,
                settings: AdvancedSettings::default(),
                rules: vec![],
                needs_geo: false,
                others: vec![mid.clone(), entry.clone()],
            });
        }
    }
    cases
}

#[test]
fn chain_matrix_validates_against_real_cores() {
    validate_all(chain_cases());
}

/// Real-world share links (`fixtures/share_links.txt`): each one must parse and
/// build for every core that can run it — the one it is forced onto, else both —
/// before the staged cores check the result. One that no core can run must be
/// refused with the reason.
#[test]
fn link_corpus_validates_against_real_cores() {
    const CORPUS: &str = include_str!("fixtures/share_links.txt");
    let srs_dir = tempfile::tempdir().unwrap();
    let mut failures = Vec::new();
    let mut cases = Vec::new();
    for link in CORPUS
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
    {
        let Some(profile) = parse_share_link(link, None) else {
            failures.push(format!("doesn't parse: {link}"));
            continue;
        };
        let name = profile.meta().remarks.clone();
        if let Some(conflict) = core_conflict(&profile) {
            let built = build_core_config(
                &profile,
                &AdvancedSettings::default(),
                &[],
                std::slice::from_ref(&profile),
                "",
                HOST,
            );
            if built.as_ref().err() != Some(&conflict.to_string()) {
                let built = built.map(|c| c.engine());
                failures.push(format!("[{name}] not refused as {conflict:?}: {built:?}"));
            }
            continue;
        }
        let engines = forced_core(&profile)
            .map(|e| vec![e])
            .unwrap_or_else(|| vec![CoreEngine::Xray, CoreEngine::SingBox]);
        for engine in engines {
            let mut p = profile.clone();
            p.meta_mut().core_type = Some(engine);
            let settings = AdvancedSettings::default();
            if build_config(&p, &[], &settings, &[], srs_dir.path()).is_none() {
                failures.push(format!("[{name}] {engine:?} build failed: {link}"));
                continue;
            }
            cases.push(Case {
                name: format!("link/{name}/{}", wire(&engine)),
                profile: p,
                settings,
                rules: vec![],
                needs_geo: false,
                others: vec![],
            });
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    validate_all(cases);
}

/// An exit the user pinned to xray, dialing through a sing-box-only middle hop:
/// the hop picks sing-box for the whole chain, whatever the exit's choice.
fn mixed_chain_cases() -> Vec<Case> {
    let with_id = |mut p: Profile, id: &str, via: Option<&str>| {
        p.meta_mut().id = id.into();
        p.meta_mut().via = via.map(str::to_string);
        p
    };
    let entry = with_id(
        make(Protocol::Vmess, Some(Network::Grpc), Security::Tls, "entry").unwrap(),
        "entry",
        None,
    );
    let mut cases = Vec::new();
    for proto in [Protocol::Tuic, Protocol::Anytls, Protocol::Shadowtls] {
        let mid = with_id(
            make(proto, None, Security::Tls, "mid").unwrap(),
            "mid",
            Some("entry"),
        );
        let mut exit = with_id(
            make(Protocol::Vless, Some(Network::Ws), Security::Tls, "exit").unwrap(),
            "exit",
            Some("mid"),
        );
        exit.meta_mut().core_type = Some(CoreEngine::Xray);
        cases.push(Case {
            name: format!("mixed-chain/{}", wire(&proto)),
            profile: exit,
            settings: AdvancedSettings::default(),
            rules: vec![],
            needs_geo: false,
            others: vec![mid, entry.clone()],
        });
    }
    cases
}

#[test]
fn chain_with_a_singbox_only_hop_runs_on_singbox() {
    let cases = mixed_chain_cases();
    let srs_dir = tempfile::tempdir().unwrap();
    for c in &cases {
        let (_, engine) =
            build_config(&c.profile, &c.others, &c.settings, &c.rules, srs_dir.path())
                .unwrap_or_else(|| panic!("[{}] chain didn't build", c.name));
        assert_eq!(engine, CoreEngine::SingBox, "[{}]", c.name);
    }
    validate_all(cases);
}

#[test]
fn chain_needing_both_cores_is_refused_by_name() {
    let mut exit = make(
        Protocol::Vless,
        Some(Network::Xhttp),
        Security::Tls,
        "xhttp-exit",
    )
    .unwrap();
    exit.meta_mut().via = Some("mid".into());
    let mut mid = make(Protocol::Tuic, None, Security::Tls, "tuic-mid").unwrap();
    mid.meta_mut().id = "mid".into();
    let profiles = vec![exit.clone(), mid];
    let err = build_core_config(
        &exit,
        &AdvancedSettings::default(),
        &[],
        &profiles,
        "",
        HOST,
    )
    .unwrap_err();
    assert!(
        err.contains("\"xhttp-exit\"") && err.contains("\"tuic-mid\""),
        "{err}"
    );
}
#[test]
fn settings_matrix_validates_against_real_cores() {
    validate_all(settings_cases());
}

/// A subscription-delivered Xray config, with the parts the sanitiser strips,
/// built into Kasumi's skeleton: its balancer, internal chain and rules must
/// still be a config xray accepts once retagged beside Kasumi's outbounds.
fn provider_custom_cases() -> Vec<Case> {
    let server = |tag: &str, host: &str| {
        json!({
            "tag": tag, "protocol": "vless",
            "settings": { "vnext": [{ "address": host, "port": 443,
                "users": [{ "id": UUID, "encryption": "none", "flow": "xtls-rprx-vision" }] }] },
            "streamSettings": {
                "network": "tcp", "security": "reality",
                "realitySettings": { "serverName": "s.example", "publicKey": REALITY_PBK,
                    "shortId": "ab", "fingerprint": "chrome" },
                "sockopt": { "mark": 255, "interface": "wlan0", "tcpFastOpen": true },
            },
        })
    };
    let mut relayed = server("de-2", "de2.example");
    relayed["streamSettings"]["sockopt"]["dialerProxy"] = json!("relay");
    let raw = json!({
        "remarks": "Provider",
        "log": { "loglevel": "debug", "access": "/data/adb/kasumi-proxy/a.log" },
        "inbounds": [{ "tag": "socks", "protocol": "socks", "listen": "0.0.0.0", "port": 10808 }],
        "api": { "tag": "api", "services": ["HandlerService", "StatsService"] },
        "stats": {},
        "policy": { "system": { "statsOutboundUplink": true } },
        "outbounds": [
            server("de-1", "de1.example"),
            relayed,
            server("relay", "relay.example"),
            // Tagged like Kasumi's blackhole while carrying traffic.
            server("block", "nl.example"),
            { "tag": "direct", "protocol": "freedom", "settings": { "domainStrategy": "UseIPv4" } },
            { "tag": "fragment", "protocol": "freedom",
              "settings": { "fragment": { "packets": "tlshello", "length": "100-200", "interval": "10-20" } } },
        ],
        "routing": {
            "domainStrategy": "IPIfNonMatch",
            "balancers": [{ "tag": "de", "selector": ["de-"], "strategy": { "type": "roundRobin" } }],
            "rules": [
                { "type": "field", "inboundTag": ["socks"], "domain": ["domain:lan.example"], "outboundTag": "direct" },
                { "type": "field", "domain": ["domain:nl.example"], "outboundTag": "block" },
                { "type": "field", "domain": ["domain:de.example"], "balancerTag": "de" },
                { "type": "field", "ip": ["10.0.0.0/8"], "outboundTag": "fragment" },
                { "type": "field", "inboundTag": ["socks"], "balancerTag": "de" },
            ],
        },
    });
    let profile: Profile = serde_json::from_value(json!({
        "protocol": "custom",
        "meta": { "id": "provider", "remarks": "provider", "groupId": "g-main" },
        "raw": raw.to_string(),
        "origin": "provider",
    }))
    .unwrap();
    let rules_mode = AdvancedSettings {
        routing_mode: RoutingMode::Rules,
        ..AdvancedSettings::default()
    };
    let mut cases: Vec<Case> = [
        ("global", AdvancedSettings::default(), vec![]),
        ("rules", rules_mode, plain_rules()),
    ]
    .into_iter()
    .map(|(label, settings, rules)| Case {
        name: format!("provider-custom/{label}"),
        profile: profile.clone(),
        settings,
        rules,
        needs_geo: false,
        others: vec![],
    })
    .collect();
    // A provider whose routing sends everything to a balancer while its first
    // outbound is a decoy, and whose balancer keeps a `fallbackTag`: `proxy`
    // becomes a loopback alias, so this is the shape that has to survive
    // validating through the router twice.
    for (label, settings) in [
        ("balancer", AdvancedSettings::default()),
        (
            "balancer-rules",
            AdvancedSettings {
                routing_mode: RoutingMode::Rules,
                ..AdvancedSettings::default()
            },
        ),
    ] {
        cases.push(Case {
            name: format!("provider-custom/{label}"),
            profile: balancer_provider(),
            settings,
            rules: plain_rules(),
            needs_geo: false,
            others: vec![],
        });
    }
    cases
}

/// A provider config that routes every connection through a balancer, keeping a
/// decoy as its first outbound and a `fallbackTag` on the balancer.
fn balancer_provider() -> Profile {
    let server = |tag: &str, host: &str| {
        json!({
            "tag": tag, "protocol": "vless",
            "settings": { "vnext": [{ "address": host, "port": 443,
                "users": [{ "id": UUID, "encryption": "none" }] }] },
            "streamSettings": {
                "network": "tcp", "security": "reality",
                "realitySettings": { "serverName": "s.example", "publicKey": REALITY_PBK,
                    "shortId": "ab", "fingerprint": "chrome" },
            },
        })
    };
    let raw = json!({
        "remarks": "Balancer",
        "outbounds": [
            server("decoy", "decoy.example"),
            server("main", "main.example"),
            server("main-2", "main2.example"),
            { "tag": "direct", "protocol": "freedom" },
        ],
        "routing": {
            "balancers": [{ "tag": "balancer-main", "selector": ["main"],
                "strategy": { "type": "random" }, "fallbackTag": "decoy" }],
            "rules": [
                { "type": "field", "network": "tcp,udp", "balancerTag": "balancer-main" },
            ],
        },
        "observatory": {
            "probeUrl": "https://example.com/check",
            "subjectSelector": ["main", "main-2"]
        },
    });
    serde_json::from_value(json!({
        "protocol": "custom",
        "meta": { "id": "balancer", "remarks": "balancer", "groupId": "g-main" },
        "raw": raw.to_string(),
        "origin": "provider",
    }))
    .unwrap()
}

#[test]
fn provider_custom_validates_against_real_xray() {
    validate_all(provider_custom_cases());
}

#[test]
fn provider_custom_with_dns_subsystem_rules_validates_against_real_xray() {
    let raw = json!({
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
        "outbounds": [
            { "tag": "proxy", "protocol": "vless",
              "settings": { "vnext": [{ "address": "srv.example", "port": 443,
                  "users": [{ "id": UUID, "encryption": "none" }] }] },
              "streamSettings": { "network": "tcp", "security": "tls",
                  "tlsSettings": { "serverName": "srv.example" } } },
            { "tag": "direct", "protocol": "freedom" }
        ],
        "routing": {
            "rules": [
                {"type": "field", "inboundTag": ["happ-dns-remote"], "outboundTag": "direct"},
                {"type": "field", "inboundTag": ["happ-dns-domestic"], "outboundTag": "direct"},
                {"type": "field", "inboundTag": ["socks", "http"], "outboundTag": "proxy"}
            ]
        }
    });
    let profile: Profile = serde_json::from_value(json!({
        "protocol": "custom",
        "meta": { "id": "dns-subsystem", "remarks": "dns-subsystem", "groupId": "g-main" },
        "raw": raw.to_string(),
        "origin": "provider",
    }))
    .unwrap();
    validate_all(vec![Case {
        name: "provider-custom/dns-subsystem-rules".to_string(),
        profile,
        settings: AdvancedSettings::default(),
        rules: plain_rules(),
        needs_geo: false,
        others: vec![],
    }]);
}

/// The configs a probe's test core runs: a provider profile whose default path is
/// a balancer, and a user's own config, which a probe runs through the sanitised
/// view of it so its own listeners stay out and Kasumi's inbounds are there.
fn probe_cases() -> Vec<(String, Profile)> {
    let user_raw = json!({
        "remarks": "Own",
        "inbounds": [{ "tag": "socks", "protocol": "socks", "listen": "0.0.0.0", "port": 10808 }],
        "outbounds": [
            { "tag": "proxy", "protocol": "vless",
              "settings": { "vnext": [{ "address": "srv.example", "port": 443,
                  "users": [{ "id": UUID, "encryption": "none" }] }] },
              "streamSettings": { "network": "ws", "security": "tls",
                  "tlsSettings": { "serverName": "srv.example" },
                  "wsSettings": { "path": "/ws" } } },
            { "tag": "direct", "protocol": "freedom" },
            { "tag": "block", "protocol": "blackhole" },
        ],
        "routing": { "rules": [
            { "type": "field", "ip": ["geoip:private"], "outboundTag": "direct" },
        ]},
    });
    let user: Profile = serde_json::from_value(json!({
        "protocol": "custom",
        "meta": { "id": "own", "remarks": "own", "groupId": "g-main" },
        "raw": user_raw.to_string(),
        "origin": "user",
    }))
    .unwrap();
    vec![
        ("probe/provider-balancer".to_string(), balancer_provider()),
        ("probe/user".to_string(), user),
    ]
}

#[test]
fn probe_configs_validate_against_real_xray() {
    let Some(xray) = find_core("KASUMI_XRAY_BIN", "xray") else {
        eprintln!(
            "no staged xray binary in {} (run scripts/fetch-binaries.sh desktop): \
             probe configs not validated",
            binaries_dir().display()
        );
        return;
    };
    let asset_dir = find_asset_dir();
    let mut failures = Vec::new();
    let mut checked = 0;
    for (name, profile) in probe_cases() {
        let probe = build_xray_probe_config(
            &profile,
            &AdvancedSettings::default(),
            std::slice::from_ref(&profile),
        )
        .unwrap_or_else(|e| panic!("[{name}] probe config did not build: {e}"));
        let (_keep, cfg) = write_config(&probe.config);
        let (ok, output) = validate(CoreEngine::Xray, &xray, &cfg, asset_dir.as_path());
        checked += 1;
        if !ok {
            failures.push(format!(
                "[{name}] xray ({}) rejected:\n{}",
                probe.target.describe(),
                output.trim()
            ));
        }
    }
    assert!(checked > 0, "no probe configs were validated");
    assert!(
        failures.is_empty(),
        "{} probe configs rejected:\n\n{}",
        failures.len(),
        failures.join("\n---\n")
    );
}

/// A JSON-array subscription body as Happ-style panels serve it, taken through
/// ingest: each element becomes a sanitised Custom profile that xray must accept.
fn xray_array_body_cases() -> Vec<Case> {
    let element = |remarks: &str, network: &str| {
        json!({
            "remarks": remarks,
            "log": { "loglevel": "warning" },
            "dns": { "servers": ["1.1.1.1"] },
            "inbounds": [{ "tag": "socks", "protocol": "socks", "listen": "127.0.0.1", "port": 10808,
                "settings": { "udp": true } }],
            "outbounds": [
                { "tag": "proxy", "protocol": "vless",
                  "settings": { "vnext": [{ "address": "srv.example", "port": 443,
                      "users": [{ "id": UUID, "encryption": "none" }] }] },
                  "streamSettings": { "network": network, "security": "tls",
                      "tlsSettings": { "serverName": "srv.example", "fingerprint": "chrome" },
                      "wsSettings": { "path": "/ws" } },
                  "mux": { "enabled": false } },
                { "tag": "direct", "protocol": "freedom" },
                { "tag": "block", "protocol": "blackhole" },
            ],
            "routing": { "domainStrategy": "IPIfNonMatch", "rules": [
                { "type": "field", "inboundTag": ["socks"], "port": "53", "outboundTag": "direct" },
                { "type": "field", "ip": ["geoip:private"], "outboundTag": "direct" },
            ]},
        })
    };
    let mut pinned = element("NL", "tcp");
    // xray refuses `allowInsecure` outright; beside a pin, ingest drops it.
    pinned["outbounds"][0]["streamSettings"]["tlsSettings"]["allowInsecure"] = json!(true);
    pinned["outbounds"][0]["streamSettings"]["tlsSettings"]["pinnedPeerCertSha256"] =
        json!(PCS_HEX);
    let body = json!([element("DE", "ws"), pinned]).to_string();
    let ing = ingest(&IngestInput {
        url: "https://sub.example.org/s",
        headers: &[],
        body: body.as_bytes(),
        stored: None,
        merge: MergeMode::Full,
        allow_provider_configs: true,
        title: "Sub",
    })
    .expect("array body imports");
    assert_eq!(ing.profiles.len(), 2);
    ing.profiles
        .into_iter()
        .map(|profile| Case {
            name: format!("xray-array/{}", profile.meta().remarks),
            profile,
            settings: AdvancedSettings::default(),
            rules: vec![],
            needs_geo: true,
            others: vec![],
        })
        .collect()
}

#[test]
fn xray_array_body_validates_against_real_xray() {
    validate_all(xray_array_body_cases());
}

/// The live sing-box subscription fixture, decomposed into typed profiles: a
/// REALITY vless node and a hysteria2 node, each built for sing-box (and the vless
/// one for xray too).
fn singbox_body_cases() -> Vec<Case> {
    let raw = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/happ/07-sing-box.http"
    ))
    .unwrap();
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let ing = ingest(&IngestInput {
        url: "https://sub.example.org/s",
        headers: &[],
        body: &raw[split + 4..],
        stored: None,
        merge: MergeMode::Full,
        allow_provider_configs: false,
        title: "Sub",
    })
    .expect("sing-box body decomposes");
    let first = |protocol: Protocol| {
        ing.profiles
            .iter()
            .find(|p| p.protocol() == protocol)
            .cloned()
            .unwrap()
    };
    let vless = first(Protocol::Vless);
    let mut cases = vec![(vless.clone(), CoreEngine::Xray)];
    cases.extend([vless, first(Protocol::Hysteria2)].map(|p| (p, CoreEngine::SingBox)));
    cases
        .into_iter()
        .map(|(mut profile, engine)| {
            profile.meta_mut().core_type = Some(engine);
            Case {
                name: format!(
                    "sing-box-body/{}/{}",
                    wire(&profile.protocol()),
                    wire(&engine)
                ),
                profile,
                settings: AdvancedSettings::default(),
                rules: vec![],
                needs_geo: false,
                others: vec![],
            }
        })
        .collect()
}

#[test]
fn singbox_body_profiles_validate_against_real_cores() {
    validate_all(singbox_body_cases());
}

/// Per-rule profile targets on both cores: a stream server, a wireguard target
/// (a sing-box endpoint), and one that dials through a chain of its own.
fn profile_target_cases() -> Vec<Case> {
    let with_id = |mut p: Profile, id: &str, via: Option<&str>| {
        p.meta_mut().id = id.into();
        p.meta_mut().via = via.map(str::to_string);
        p
    };
    let rule = |id: &str, outbound: &str| RoutingRule {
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
    };
    let active = make(Protocol::Vless, Some(Network::Ws), Security::Tls, "active").unwrap();
    let others = vec![
        with_id(
            make(Protocol::Trojan, Some(Network::Tcp), Security::Tls, "t").unwrap(),
            "t-trojan",
            None,
        ),
        with_id(
            make(Protocol::Wireguard, None, Security::Tls, "wg").unwrap(),
            "t-wg",
            None,
        ),
        with_id(
            make(Protocol::Vmess, Some(Network::Grpc), Security::Tls, "c").unwrap(),
            "t-chained",
            Some("t-entry"),
        ),
        with_id(
            make(Protocol::Shadowsocks, None, Security::None, "e").unwrap(),
            "t-entry",
            None,
        ),
    ];
    let settings = AdvancedSettings {
        routing_mode: RoutingMode::Rules,
        ..AdvancedSettings::default()
    };
    let rules = vec![
        rule("trojan", "t-trojan"),
        rule("wg", "t-wg"),
        rule("chained", "t-chained"),
    ];
    [CoreEngine::Xray, CoreEngine::SingBox]
        .into_iter()
        .map(|engine| {
            let mut profile = with_id(active.clone(), "active", None);
            profile.meta_mut().core_type = Some(engine);
            Case {
                name: format!("profile-targets/{}", wire(&engine)),
                profile,
                settings: settings.clone(),
                rules: rules.clone(),
                needs_geo: false,
                others: others.clone(),
            }
        })
        .collect()
}

/// Configs the desktop's bridged mode escapes the tun from: provider balancer
/// members, relays and `dns` outbounds, per-rule profile targets, chain hops and an
/// XHTTP download leg.
fn bridged_cases() -> Vec<Case> {
    let mut xhttp = make(
        Protocol::Vless,
        Some(Network::Xhttp),
        Security::Tls,
        "xhttp",
    )
    .unwrap();
    if let Profile::Vless(v) = &mut xhttp
        && let Transport::Xhttp(x) = &mut v.transport
    {
        x.extra = json!({ "downloadSettings": {
            "address": "down.example", "port": 443, "network": "xhttp",
            "security": "tls", "tlsSettings": { "serverName": "down.example" },
        }})
        .to_string();
    }
    let xhttp = Case {
        name: "xhttp-download-leg".into(),
        profile: xhttp,
        settings: AdvancedSettings::default(),
        rules: vec![],
        needs_geo: false,
        others: vec![],
    };
    // A provider `dns` outbound that forwards non-IP queries to its own server.
    let mut provider_dns = provider_custom_cases().remove(0);
    if let Profile::Custom(c) = &mut provider_dns.profile {
        let mut raw: Value = serde_json::from_str(&c.raw).unwrap();
        raw["outbounds"].as_array_mut().unwrap().push(json!({
            "tag": "dns-fwd", "protocol": "dns",
            "settings": { "address": "1.1.1.1", "port": 53, "nonIPQuery": "skip" },
        }));
        raw["routing"]["rules"]
            .as_array_mut()
            .unwrap()
            .push(json!({ "type": "field", "port": "53", "outboundTag": "dns-fwd" }));
        c.raw = raw.to_string();
    }
    provider_dns.name = "provider-custom/dns".into();
    provider_custom_cases()
        .into_iter()
        .chain([provider_dns])
        .chain(chain_cases())
        .chain(profile_target_cases())
        .chain([xhttp])
        .map(|c| Case {
            name: format!("bridged/{}", c.name),
            ..c
        })
        .collect()
}

/// Where the bridged mode binds every outbound that dials the network to the
/// uplink (Windows), after an xray core gets its DNS module and `dns` outbound for
/// DNS sent through the tun, the cores must accept those binds.
#[test]
fn bridged_uplink_bind_validates_against_real_cores() {
    validate_all_with(bridged_cases(), |engine, cfg| {
        if engine == CoreEngine::Xray {
            hijack_inbound_dns(cfg);
        }
        // Both families: sing-box pins each, xray keeps the IPv4 one only.
        let source = UplinkSource {
            v4: Some("192.0.2.10".into()),
            v6: Some("2001:db8::10".into()),
        };
        bind_uplink_outbounds(engine, cfg, "eth0", &source);
        if engine == CoreEngine::Xray {
            let dns = cfg["outbounds"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|o| o["protocol"] == "dns")
                .collect::<Vec<_>>();
            assert!(!dns.is_empty());
            for ob in dns {
                assert_eq!(ob["streamSettings"]["sockopt"]["interface"], "eth0", "{ob}");
            }
        }
    });
}

/// Where the bridged mode marks those outbounds instead (Linux), the cores must
/// accept the marks: xray per outbound, sing-box as its default mark.
#[test]
fn bridged_escape_mark_validates_against_real_cores() {
    validate_all_with(bridged_cases(), |engine, cfg| {
        if engine == CoreEngine::Xray {
            hijack_inbound_dns(cfg);
        }
        mark_egress_outbounds(engine, cfg, SINGBOX_ESCAPE_MARK);
        if engine == CoreEngine::Xray {
            let dns = cfg["outbounds"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|o| o["protocol"] == "dns")
                .collect::<Vec<_>>();
            assert!(!dns.is_empty());
            for ob in dns {
                assert_eq!(
                    ob["streamSettings"]["sockopt"]["mark"], SINGBOX_ESCAPE_MARK,
                    "{ob}"
                );
            }
        } else {
            assert_eq!(cfg["route"]["default_mark"], SINGBOX_ESCAPE_MARK);
        }
    });
}

/// Every Shadowsocks cipher on a plain TCP link, pinned to each core that can run
/// it: Xray dropped the plaintext ciphers (`none` / `plain`), sing-box runs them
/// all under its own names for Xray's aliases.
#[test]
fn every_shadowsocks_cipher_validates_on_a_core_that_runs_it() {
    let mut cases = Vec::new();
    for method in SsMethod::iter() {
        let engines: &[CoreEngine] = if matches!(method, SsMethod::None | SsMethod::Plain) {
            &[CoreEngine::SingBox]
        } else {
            &[CoreEngine::Xray, CoreEngine::SingBox]
        };
        for &engine in engines {
            let name = format!("ss-core/{}/{}", wire(&method), wire(&engine));
            let Some(Profile::Shadowsocks(mut s)) =
                make(Protocol::Shadowsocks, None, Security::None, &name)
            else {
                panic!("{name}: shadowsocks seed builds");
            };
            s.method = method;
            s.password = ss_key(method).to_string();
            s.meta.core_type = Some(engine);
            let profile = Profile::Shadowsocks(s);
            let settings = AdvancedSettings::default();
            assert_eq!(
                kasumi_core::core::resolve_core(&profile, &settings, &[]).unwrap(),
                engine,
                "{name} runs on the pinned core"
            );
            cases.push(Case {
                name,
                profile,
                settings,
                rules: vec![],
                needs_geo: false,
                others: vec![],
            });
        }
    }
    validate_all(cases);
}

struct ChildGuard(Option<Child>);

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self(Some(child))
    }

    fn child_mut(&mut self) -> &mut Child {
        self.0.as_mut().expect("child process exists")
    }

    fn check_alive(&mut self) -> Result<(), String> {
        let Some(child) = self.0.as_mut() else {
            return Ok(());
        };
        if let Some(status) = child.try_wait().map_err(|e| e.to_string())? {
            return Err(format!(
                "child process exited prematurely with status {status}"
            ));
        }
        Ok(())
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

struct EchoWorkerGuard {
    running: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl Drop for EchoWorkerGuard {
    fn drop(&mut self) {
        self.running.store(false, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn leaf_cert_sha256(cert_pem_path: &Path) -> (String, String) {
    let pem = std::fs::read_to_string(cert_pem_path).expect("read cert pem fixture");
    let der_b64: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
    use base64::Engine;
    let der = base64::engine::general_purpose::STANDARD
        .decode(&der_b64)
        .expect("decode cert der");
    use sha2::Digest;
    let digest = sha2::Sha256::digest(&der);
    let hex = digest
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    let b64 = base64::engine::general_purpose::STANDARD.encode(digest);
    (hex, b64)
}

fn socks5_connect_ipv4(
    socks_port: u16,
    target_ip: [u8; 4],
    target_port: u16,
) -> Result<TcpStream, String> {
    let mut stream = TcpStream::connect(format!("127.0.0.1:{socks_port}"))
        .map_err(|e| format!("connect to socks port failed: {e}"))?;
    let timeout = Some(Duration::from_secs(3));
    stream
        .set_read_timeout(timeout)
        .map_err(|e| e.to_string())?;
    stream
        .set_write_timeout(timeout)
        .map_err(|e| e.to_string())?;

    stream
        .write_all(&[0x05, 0x01, 0x00])
        .map_err(|e| format!("write socks5 greeting failed: {e}"))?;
    let mut greeting_resp = [0u8; 2];
    stream
        .read_exact(&mut greeting_resp)
        .map_err(|e| format!("read socks5 greeting failed: {e}"))?;
    if greeting_resp != [0x05, 0x00] {
        return Err(format!("socks5 greeting rejected: {:?}", greeting_resp));
    }

    let mut req = vec![0x05, 0x01, 0x00, 0x01];
    req.extend_from_slice(&target_ip);
    req.extend_from_slice(&target_port.to_be_bytes());
    stream
        .write_all(&req)
        .map_err(|e| format!("write socks5 connect req failed: {e}"))?;

    let mut connect_resp = [0u8; 4];
    stream
        .read_exact(&mut connect_resp)
        .map_err(|e| format!("read socks5 connect resp failed: {e}"))?;
    if connect_resp[0] != 0x05 || connect_resp[1] != 0x00 {
        return Err(format!(
            "socks5 connect rejected with status 0x{:02x}",
            connect_resp[1]
        ));
    }
    match connect_resp[3] {
        0x01 => {
            let mut addr = [0u8; 6];
            let _ = stream.read_exact(&mut addr);
        }
        0x03 => {
            let mut len = [0u8; 1];
            let _ = stream.read_exact(&mut len);
            let mut rem = vec![0u8; len[0] as usize + 2];
            let _ = stream.read_exact(&mut rem);
        }
        0x04 => {
            let mut addr = [0u8; 18];
            let _ = stream.read_exact(&mut addr);
        }
        _ => {}
    }
    Ok(stream)
}

fn wait_for_child_port(child: &mut Child, port: u16, timeout: Duration) -> Result<(), String> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Some(status) = child.try_wait().map_err(|e| e.to_string())? {
            return Err(format!(
                "child process exited prematurely with status {status} before port {port} opened"
            ));
        }
        if let Ok(stream) = TcpStream::connect(format!("127.0.0.1:{port}")) {
            drop(stream);
            return Ok(());
        }
        thread::sleep(Duration::from_millis(20));
    }
    if let Some(status) = child.try_wait().map_err(|e| e.to_string())? {
        return Err(format!(
            "child process exited with status {status} while waiting for port {port}"
        ));
    }
    Err(format!(
        "port {port} did not become available within {timeout:?}"
    ))
}

fn reserve_client_ports() -> Result<(u16, u16, u16), String> {
    for _ in 0..100 {
        let Ok(l_socks) = TcpListener::bind("127.0.0.1:0") else {
            continue;
        };
        let socks = l_socks.local_addr().map_err(|e| e.to_string())?.port();

        let Ok(l_http) = TcpListener::bind("127.0.0.1:0") else {
            continue;
        };
        let http = l_http.local_addr().map_err(|e| e.to_string())?.port();

        let force = force_socks_port(socks, http);
        if force == socks || force == http {
            continue;
        }

        let Ok(l_force) = TcpListener::bind(format!("127.0.0.1:{force}")) else {
            continue;
        };

        drop(l_force);
        drop(l_http);
        drop(l_socks);
        return Ok((socks, http, force));
    }
    Err("failed to reserve non-colliding client inbound ports (socks, http, force)".to_string())
}

fn read_http_response_body(stream: &mut TcpStream, timeout: Duration) -> Result<Vec<u8>, String> {
    let deadline = Instant::now() + timeout;
    let _ = stream.set_read_timeout(Some(Duration::from_millis(100)));
    let mut response_buf = Vec::new();
    let mut header_end = None;
    let mut content_length = None;

    while Instant::now() < deadline {
        let mut chunk = [0u8; 512];
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                response_buf.extend_from_slice(&chunk[..n]);
                if header_end.is_none()
                    && let Some(pos) = response_buf.windows(4).position(|w| w == b"\r\n\r\n")
                {
                    let header_bytes = &response_buf[..pos];
                    let header_str = String::from_utf8_lossy(header_bytes);
                    for line in header_str.lines() {
                        if let Some((k, v)) = line.split_once(':')
                            && k.trim().eq_ignore_ascii_case("content-length")
                            && let Ok(len) = v.trim().parse::<usize>()
                        {
                            content_length = Some(len);
                        }
                    }
                    header_end = Some(pos + 4);
                }
                if let (Some(body_start), Some(cl)) = (header_end, content_length)
                    && response_buf.len() >= body_start + cl
                {
                    return Ok(response_buf[body_start..body_start + cl].to_vec());
                }
            }
            Err(ref e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                continue;
            }
            Err(e) => return Err(format!("error reading HTTP response: {e}")),
        }
    }

    if let (Some(body_start), Some(cl)) = (header_end, content_length) {
        if response_buf.len() >= body_start + cl {
            return Ok(response_buf[body_start..body_start + cl].to_vec());
        }
        return Err(format!(
            "timed out reading complete HTTP body: expected {cl} bytes, got {}",
            response_buf.len().saturating_sub(body_start)
        ));
    }

    if let Some(body_start) = header_end
        && !response_buf[body_start..].is_empty()
    {
        return Ok(response_buf[body_start..].to_vec());
    }

    Err(format!(
        "timed out waiting for HTTP response headers within {timeout:?}"
    ))
}

struct SpawnedClient {
    guard: ChildGuard,
    force_port: u16,
    built_config: serde_json::Value,
    _temp_dir: tempfile::TempDir,
}

fn spawn_trojan_client(
    singbox_bin: &Path,
    server_port: u16,
    pin_hex: &str,
    label: &str,
) -> Result<SpawnedClient, String> {
    let mut profile = parse_share_link(
        &format!(
            "trojan://fixture-password@127.0.0.1:{server_port}?security=tls&sni=localhost&pcs={pin_hex}#{label}"
        ),
        None,
    )
    .ok_or_else(|| "parse share link failed".to_string())?;
    profile.meta_mut().core_type = Some(CoreEngine::SingBox);

    let (socks_port, http_port, force_port) = reserve_client_ports()?;

    let settings = AdvancedSettings {
        local_socks_port: Some(socks_port),
        local_http_port: Some(http_port),
        proxy_mode: ProxyMode::ProxyOnly,
        routing_mode: RoutingMode::Global,
        ..Default::default()
    };

    let built = build_core_config(
        &profile,
        &settings,
        &[],
        std::slice::from_ref(&profile),
        "",
        HOST,
    )
    .map_err(|e| format!("build client config: {e}"))?;

    let client_dir = tempfile::tempdir().map_err(|e| e.to_string())?;
    let client_cfg_path = client_dir.path().join("client.json");
    std::fs::write(
        &client_cfg_path,
        serde_json::to_string_pretty(&built.config).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;

    let client_log_path = client_dir.path().join("client.log");
    let client_log_file = std::fs::File::create(&client_log_path).map_err(|e| e.to_string())?;
    let client_log_file_err = client_log_file.try_clone().map_err(|e| e.to_string())?;

    let client_child = Command::new(singbox_bin)
        .current_dir(client_dir.path())
        .args(["run", "-c"])
        .arg(&client_cfg_path)
        .stdout(client_log_file)
        .stderr(client_log_file_err)
        .spawn()
        .map_err(|e| format!("spawn sing-box client: {e}"))?;

    let mut guard = ChildGuard::new(client_child);
    wait_for_child_port(guard.child_mut(), force_port, Duration::from_secs(3)).map_err(|e| {
        let log = std::fs::read_to_string(&client_log_path).unwrap_or_default();
        format!(
            "client ({label}) failed readiness check on port {force_port}: {e}\nclient log:\n{log}"
        )
    })?;

    Ok(SpawnedClient {
        guard,
        force_port,
        built_config: built.config,
        _temp_dir: client_dir,
    })
}

/// Proves with the pinned real sing-box core and a benign localhost TLS fixture that:
/// 1. The app-generated leaf certificate pin (`certificate_sha256`) accepts the correct
///    digest and successfully completes the TLS handshake to the local server fixture.
/// 2. The same local handshake rejects a different digest with an unrecognized peer certificate error.
#[test]
fn singbox_leaf_cert_pin_accepts_matching_digest_and_rejects_different() {
    let Some(singbox_bin) = find_core("KASUMI_SINGBOX_BIN", "sing-box") else {
        eprintln!("sing-box binary not found: skipping real-core TLS handshake pin test");
        return;
    };

    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut cert_path = manifest_dir.join("tests/fixtures/localhost-cert.pem");
    let mut key_path = manifest_dir.join("tests/fixtures/localhost-key.pem");
    if !cert_path.is_file() {
        cert_path = manifest_dir.join("../kasumi-backend/tests/fixtures/localhost-cert.pem");
        key_path = manifest_dir.join("../kasumi-backend/tests/fixtures/localhost-key.pem");
    }
    assert!(
        cert_path.is_file(),
        "localhost-cert.pem must exist at {}",
        cert_path.display()
    );
    assert!(
        key_path.is_file(),
        "localhost-key.pem must exist at {}",
        key_path.display()
    );

    let (correct_hex, correct_b64) = leaf_cert_sha256(&cert_path);
    let wrong_hex = "0000000000000000000000000000000000000000000000000000000000000000";

    // 1. Benign localhost echo server
    let echo_listener = TcpListener::bind("127.0.0.1:0").expect("bind echo listener");
    let echo_port = echo_listener.local_addr().unwrap().port();
    echo_listener
        .set_nonblocking(true)
        .expect("set nonblocking echo listener");
    let echo_running = Arc::new(AtomicBool::new(true));
    let r = echo_running.clone();
    let echo_thread = thread::spawn(move || {
        while r.load(Ordering::Relaxed) {
            match echo_listener.accept() {
                Ok((mut stream, _)) => {
                    let io_timeout = Some(Duration::from_secs(2));
                    let _ = stream.set_read_timeout(io_timeout);
                    let _ = stream.set_write_timeout(io_timeout);
                    let mut buf = [0u8; 512];
                    let _ = stream.read(&mut buf);
                    let _ = stream.write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 13\r\nConnection: close\r\n\r\nHELLO-FIXTURE",
                    );
                    let _ = stream.flush();
                    let _ = stream.shutdown(std::net::Shutdown::Both);
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });
    let _echo_guard = EchoWorkerGuard {
        running: echo_running,
        handle: Some(echo_thread),
    };

    // 2. Benign localhost TLS Trojan server using the localhost fixture
    let server_listener = TcpListener::bind("127.0.0.1:0").expect("bind server listener");
    let server_port = server_listener.local_addr().unwrap().port();
    drop(server_listener);

    let server_dir = tempfile::tempdir().unwrap();
    let server_cfg_path = server_dir.path().join("server.json");
    let server_config = json!({
        "log": { "level": "warn" },
        "inbounds": [
            {
                "type": "trojan",
                "tag": "trojan-in",
                "listen": "127.0.0.1",
                "listen_port": server_port,
                "users": [{ "password": "fixture-password" }],
                "tls": {
                    "enabled": true,
                    "server_name": "localhost",
                    "certificate_path": cert_path.to_str().unwrap(),
                    "key_path": key_path.to_str().unwrap()
                }
            }
        ],
        "outbounds": [{ "type": "direct", "tag": "direct" }],
        "route": {
            "rules": [
                {
                    "outbound": "direct",
                    "override_address": "127.0.0.1",
                    "override_port": echo_port
                }
            ]
        }
    });
    std::fs::write(
        &server_cfg_path,
        serde_json::to_string_pretty(&server_config).unwrap(),
    )
    .unwrap();

    let server_log_path = server_dir.path().join("server.log");
    let server_log_file = std::fs::File::create(&server_log_path).unwrap();
    let server_log_file_err = server_log_file.try_clone().unwrap();

    let server_child = Command::new(&singbox_bin)
        .current_dir(server_dir.path())
        .args(["run", "-c"])
        .arg(&server_cfg_path)
        .stdout(server_log_file)
        .stderr(server_log_file_err)
        .spawn()
        .expect("spawn sing-box server");
    let mut server_guard = ChildGuard::new(server_child);

    wait_for_child_port(
        server_guard.child_mut(),
        server_port,
        Duration::from_secs(3),
    )
    .unwrap_or_else(|e| {
        let log = std::fs::read_to_string(&server_log_path).unwrap_or_default();
        panic!("server failed readiness check on port {server_port}: {e}\nserver log:\n{log}");
    });

    // 3. Client with MATCHING leaf certificate pin
    let mut matching_client =
        spawn_trojan_client(&singbox_bin, server_port, &correct_hex, "matching-pin")
            .expect("spawn matching client");

    let outbound_tls = &matching_client.built_config["outbounds"][0]["tls"];
    assert_eq!(
        outbound_tls["certificate_sha256"],
        json!([correct_b64]),
        "app must emit leaf certificate pin under certificate_sha256"
    );
    assert!(
        outbound_tls.get("certificate_public_key_sha256").is_none(),
        "app must not emit leaf certificate pin under certificate_public_key_sha256"
    );

    matching_client
        .guard
        .check_alive()
        .expect("matching client child must remain alive");

    let mut stream = socks5_connect_ipv4(matching_client.force_port, [127, 0, 0, 1], echo_port)
        .expect("handshake with matching leaf certificate pin must succeed");
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .expect("write http request");

    let body = read_http_response_body(&mut stream, Duration::from_secs(3))
        .expect("read complete HTTP body under deadline");
    let body_str = String::from_utf8_lossy(&body);
    assert!(
        body_str.contains("HELLO-FIXTURE"),
        "must receive echo response through tunnel: {body_str}"
    );

    drop(matching_client);

    // 4. Client with DIFFERENT / MISMATCHING leaf certificate pin
    let mut wrong_client = spawn_trojan_client(&singbox_bin, server_port, wrong_hex, "wrong-pin")
        .expect("spawn wrong client");

    let wrong_b64 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    assert_eq!(
        wrong_client.built_config["outbounds"][0]["tls"]["certificate_sha256"],
        json!([wrong_b64]),
        "app must emit wrong leaf certificate pin under certificate_sha256"
    );

    wrong_client
        .guard
        .check_alive()
        .expect("wrong-pin client child must remain alive");

    let mut connect_result =
        socks5_connect_ipv4(wrong_client.force_port, [127, 0, 0, 1], echo_port);
    let mut data_received = false;
    if let Ok(ref mut s) = connect_result {
        let _ = s.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        if let Ok(body) = read_http_response_body(s, Duration::from_millis(500)) {
            data_received = !body.is_empty();
        } else {
            let _ = s.set_read_timeout(Some(Duration::from_millis(100)));
            let mut buf = [0u8; 128];
            if let Ok(n) = s.read(&mut buf) {
                data_received = n > 0;
            }
        }
    }

    drop(wrong_client);

    thread::sleep(Duration::from_millis(50));
    let server_log = std::fs::read_to_string(&server_log_path).unwrap_or_default();

    assert!(
        !data_received,
        "handshake with mismatching leaf certificate pin must not transfer data"
    );
    assert!(
        server_log.contains("tls: bad certificate"),
        "server must record TLS bad certificate rejection from client with wrong pin: {server_log}"
    );
}

#[test]
fn shadowsocks_plugin_tls_pins_are_prevented_from_emitting_unpinned_outbound() {
    use kasumi_core::contract::{CoreConflict, TargetFallback};
    use kasumi_core::core::{core_conflict, rule_target_fallback};
    use kasumi_core::enums::CoreEngine;
    use kasumi_core::mixins::PinKind;
    use kasumi_core::share::parse_share_link;

    let pin = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let unpinned_ws = parse_share_link(
        "ss://YWVzLTI1Ni1nY206cHc=@ss.example:8388?plugin=v2ray-plugin%3Bmode%3Dwebsocket%3Bhost%3Dcdn.example%3Bpath%3D%2Fws%3Btls#ws-tls",
        None,
    )
    .unwrap();
    assert_eq!(core_conflict(&unpinned_ws), None);
    assert_eq!(
        rule_target_fallback(&unpinned_ws, CoreEngine::SingBox, &[]),
        None
    );
    assert_eq!(
        rule_target_fallback(&unpinned_ws, CoreEngine::Xray, &[]),
        Some(TargetFallback::SingBoxOnly)
    );

    // Verify unpinned Shadowsocks WebSocket+TLS produces a config that passes real sing-box check
    if let Some(singbox_bin) = find_core("KASUMI_SINGBOX_BIN", "sing-box") {
        let unpinned_cfg = kasumi_core::singbox_config::build_singbox_config(
            &unpinned_ws,
            &kasumi_core::state::AdvancedSettings::default(),
            &[],
            std::slice::from_ref(&unpinned_ws),
            kasumi_core::singbox_config::SingboxBuildOpts::default(),
        )
        .expect("unpinned shadowsocks websocket tls config builds cleanly");

        let tmp = tempfile::tempdir().unwrap();
        let cfg_path = tmp.path().join("unpinned.json");
        std::fs::write(&cfg_path, serde_json::to_string(&unpinned_cfg).unwrap()).unwrap();

        let status = Command::new(&singbox_bin)
            .args(["check", "-c"])
            .arg(&cfg_path)
            .status()
            .expect("run sing-box check");
        assert!(
            status.success(),
            "sing-box check should accept unpinned shadowsocks v2ray-plugin config"
        );

        // Verify that sing-box would reject a naive outbound with a top-level tls field
        let mut invalid_cfg = unpinned_cfg.clone();
        invalid_cfg["outbounds"][0]["tls"] = json!({
            "enabled": true,
            "server_name": "cdn.example",
            "certificate_sha256": ["q83vASNFZ4mrze8BI0VniavN7wEjRWeJq83vASNFZ4k="]
        });
        let invalid_path = tmp.path().join("invalid.json");
        std::fs::write(&invalid_path, serde_json::to_string(&invalid_cfg).unwrap()).unwrap();

        let output = Command::new(&singbox_bin)
            .args(["check", "-c"])
            .arg(&invalid_path)
            .output()
            .expect("run sing-box check on invalid config");
        assert!(
            !output.status.success(),
            "sing-box must reject shadowsocks outbound with top-level tls field"
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("unknown field \"tls\""),
            "stderr should mention unknown field tls: {stderr}"
        );
    }

    // Pinned Shadowsocks WebSocket+TLS must be rejected across all pin kinds
    for kind in [PinKind::Cert, PinKind::Spki, PinKind::LeafCert] {
        let mut pinned_ws = parse_share_link(
            &format!(
                "ss://YWVzLTI1Ni1nY206cHc=@ss.example:8388?plugin=v2ray-plugin%3Bmode%3Dwebsocket%3Bhost%3Dcdn.example%3Bpath%3D%2Fws%3Btls&pcs={pin}#ws-tls"
            ),
            None,
        )
        .unwrap();
        pinned_ws.tls_mut().unwrap().pcs_kind = kind;

        assert_eq!(
            core_conflict(&pinned_ws),
            Some(CoreConflict::ShadowsocksPluginPinUnsupported)
        );

        for core in [CoreEngine::Xray, CoreEngine::SingBox] {
            assert_eq!(
                rule_target_fallback(&pinned_ws, core, &[]),
                Some(TargetFallback::CantStart {
                    conflict: CoreConflict::ShadowsocksPluginPinUnsupported,
                })
            );
        }

        let build_err = kasumi_core::singbox_config::build_singbox_config(
            &pinned_ws,
            &kasumi_core::state::AdvancedSettings::default(),
            &[],
            std::slice::from_ref(&pinned_ws),
            kasumi_core::singbox_config::SingboxBuildOpts::default(),
        )
        .unwrap_err();
        assert_eq!(
            build_err,
            CoreConflict::ShadowsocksPluginPinUnsupported.to_string()
        );

        // Chained hop
        let target = parse_share_link("vless://u@exit.ex:443?security=tls#exit", None).unwrap();
        let mut hop = pinned_ws.clone();
        hop.meta_mut().id = "hop-ss".into();
        hop.meta_mut().remarks = "hop-ss".into();
        let profiles = [target, hop];
        let hop_err = kasumi_core::singbox_config::build_singbox_config(
            &profiles[0],
            &kasumi_core::state::AdvancedSettings::default(),
            &[],
            &profiles,
            kasumi_core::singbox_config::SingboxBuildOpts::default(),
        );
        assert!(
            hop_err.is_ok(),
            "unattached hop does not block exit node build"
        );
        // If target doesn't dial via hop, it builds; when via points to hop, it fails
        let mut target_chained = profiles[0].clone();
        target_chained.meta_mut().via = Some("hop-ss".into());
        let chained_profiles = [target_chained, profiles[1].clone()];
        let chained_err = kasumi_core::singbox_config::build_singbox_config(
            &chained_profiles[0],
            &kasumi_core::state::AdvancedSettings::default(),
            &[],
            &chained_profiles,
            kasumi_core::singbox_config::SingboxBuildOpts::default(),
        )
        .unwrap_err();
        assert!(chained_err.contains("proxy chain hop \"hop-ss\":"));
        assert!(
            chained_err.contains(
                "Shadowsocks plugin TLS does not support certificate or public-key pinning"
            )
        );
    }
}

/// Compiled proxy-group launches (Manual/Auto on both engines, group as the
/// active root) must be accepted by the real cores: sing-box `selector`/
/// `urltest` outbounds, Xray balancers behind the loopback `proxy` alias,
/// and the shared observatory for `leastPing`.
#[test]
fn proxy_group_configs_validate_against_real_cores() {
    use kasumi_core::core_config::build_core_config_for_state;
    use kasumi_core::proxy_group::{
        ActiveTarget, ProfileIdentity, ProxyGroup, ProxyGroupMember, ProxyGroupMembership,
        ProxyGroupMode, ProxyGroupOrigin,
    };

    let member = |id: &str, addr: &str, engine: CoreEngine| {
        let mut p = make(Protocol::Vless, None, Security::Tls, id).unwrap();
        p.meta_mut().id = id.into();
        p.meta_mut().core_type = Some(engine);
        if let Some(ep) = p.endpoint_mut() {
            ep.address = addr.into();
        }
        p
    };
    let group = |engine: CoreEngine, mode: ProxyGroupMode, members: &[Profile]| ProxyGroup {
        id: "pg1".into(),
        name: "Group".into(),
        engine,
        origin: ProxyGroupOrigin::User,
        mode,
        membership: ProxyGroupMembership::Explicit,
        members: members
            .iter()
            .enumerate()
            .map(|(i, p)| ProxyGroupMember {
                key: format!("k{i}"),
                profile_id: Some(p.meta().id.clone()),
                identity: ProfileIdentity::from_profile(p),
                source_tag: None,
            })
            .collect(),
        selected_member_key: (mode == ProxyGroupMode::Manual).then(|| "k1".into()),
        probe_url: None,
        probe_interval_secs: None,
    };
    let xray_bin = find_core("KASUMI_XRAY_BIN", "xray");
    let singbox_bin = find_core("KASUMI_SINGBOX_BIN", "sing-box");
    let asset_dir = find_asset_dir();
    let srs_dir = tempfile::tempdir().unwrap();
    let mut failures = Vec::new();
    for engine in [CoreEngine::SingBox, CoreEngine::Xray] {
        for mode in [ProxyGroupMode::Manual, ProxyGroupMode::AutoLatency] {
            let a = member("m1", "a.example", engine);
            let b = member("m2", "b.example", engine);
            let mut state = kasumi_core::state::default_app_state();
            state.profiles = vec![a.clone(), b.clone()];
            state.proxy_groups = vec![group(engine, mode, &[a, b])];
            state.active_target = Some(ActiveTarget::proxy_group("pg1"));
            let name = format!("proxy-group/{}/{}", wire(&engine), wire(&mode));
            let built =
                build_core_config_for_state(&state, None, &srs_dir.path().to_string_lossy(), HOST);
            let mut built = match built {
                Ok(built) => built,
                Err(e) => {
                    failures.push(format!("[{name}] build failed: {e}"));
                    continue;
                }
            };
            if built.engine() != engine {
                failures.push(format!(
                    "[{name}] engine {:?} != {:?}",
                    built.engine(),
                    engine
                ));
                continue;
            }
            if engine == CoreEngine::SingBox {
                apply_singbox_cache_file(&mut built.config, "cache.db", &state.settings);
            }
            let bin = match engine {
                CoreEngine::SingBox => &singbox_bin,
                CoreEngine::Xray => &xray_bin,
            };
            if let Some(bin) = bin {
                let (_dir, path) = write_config(&built.config);
                let (ok, output) = validate(engine, bin, &path, &asset_dir);
                if !ok {
                    failures.push(format!("[{name}] core rejected the config:\n{output}"));
                }
            }
        }
    }
    // Root group whose first member dials via the second: the hop member's
    // outbound must be emitted once (Xray rejects duplicate tags).
    {
        let mut a = member("via-a", "a.example", CoreEngine::Xray);
        a.meta_mut().via = Some("via-b".into());
        let b = member("via-b", "b.example", CoreEngine::Xray);
        let mut state = kasumi_core::state::default_app_state();
        state.profiles = vec![a.clone(), b.clone()];
        state.proxy_groups = vec![group(CoreEngine::Xray, ProxyGroupMode::Manual, &[a, b])];
        state.active_target = Some(ActiveTarget::proxy_group("pg1"));
        let name = "proxy-group/xray/manual-via-member";
        match build_core_config_for_state(&state, None, &srs_dir.path().to_string_lossy(), HOST) {
            Ok(built) => {
                if let Some(bin) = &xray_bin {
                    let (_dir, path) = write_config(&built.config);
                    let (ok, output) = validate(CoreEngine::Xray, bin, &path, &asset_dir);
                    if !ok {
                        failures.push(format!("[{name}] core rejected the config:\n{output}"));
                    }
                }
            }
            Err(e) => failures.push(format!("[{name}] build failed: {e}")),
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// A non-root Xray group naming the active profile: the balancer (and the
/// observatory, for Auto) must select the shared `proxy` outbound, since no
/// second outbound is emitted for the active member. Single-member and mixed
/// groups alike must be accepted by the real Xray core.
#[test]
fn xray_group_naming_the_active_profile_validates_against_real_cores() {
    use kasumi_core::core_config::build_core_config_for_state;
    use kasumi_core::proxy_group::{
        ProfileIdentity, ProxyGroup, ProxyGroupMember, ProxyGroupMembership, ProxyGroupMode,
        ProxyGroupOrigin, RouteTarget,
    };
    use kasumi_core::route::{RouteBlockRef, RuleBlock};

    let member_profile = |id: &str, addr: &str| {
        let mut p = make(Protocol::Vless, None, Security::Tls, id).unwrap();
        p.meta_mut().id = id.into();
        p.meta_mut().core_type = Some(CoreEngine::Xray);
        if let Some(ep) = p.endpoint_mut() {
            ep.address = addr.into();
        }
        p
    };
    let xray_bin = find_core("KASUMI_XRAY_BIN", "xray");
    let asset_dir = find_asset_dir();
    let srs_dir = tempfile::tempdir().unwrap();
    let mut failures = Vec::new();
    for (mode, member_ids, selector) in [
        (
            ProxyGroupMode::Manual,
            vec!["active"],
            vec!["ksg:00000000:active"],
        ),
        (
            ProxyGroupMode::Manual,
            vec!["active", "b"],
            vec!["ksg:00000000:active", "ksg:00000001:b"],
        ),
        (
            ProxyGroupMode::AutoLatency,
            vec!["active", "b"],
            vec!["ksg:00000000:active", "ksg:00000001:b"],
        ),
    ] {
        let active = member_profile("active", "a.example");
        let b = member_profile("b", "b.example");
        let by_id = |id: &str| if id == "active" { &active } else { &b };
        let mut state = kasumi_core::state::default_app_state();
        state.profiles = vec![active.clone(), b.clone()];
        state.proxy_groups = vec![ProxyGroup {
            id: "pg1".into(),
            name: "Group".into(),
            engine: CoreEngine::Xray,
            origin: ProxyGroupOrigin::User,
            mode,
            membership: ProxyGroupMembership::Explicit,
            members: member_ids
                .iter()
                .enumerate()
                .map(|(i, id)| {
                    let p = by_id(id);
                    ProxyGroupMember {
                        key: format!("k{i}"),
                        profile_id: Some((*id).to_string()),
                        identity: ProfileIdentity::from_profile(p),
                        source_tag: None,
                    }
                })
                .collect(),
            selected_member_key: (mode == ProxyGroupMode::Manual).then(|| "k0".into()),
            probe_url: None,
            probe_interval_secs: None,
        }];
        state.active_id = Some("active".into());
        state.settings.routing_mode = RoutingMode::Rules;
        let mut rule = RoutingRule {
            id: "r1".into(),
            remarks: "to group".into(),
            enabled: true,
            outbound_tag: String::new(),
            target: None,
            domain: Some(vec!["x.example".into()]),
            ip: None,
            port: None,
            network: None,
            protocol: None,
            process: None,
            package_name: None,
            source_ip: None,
        };
        rule.set_route_target(RouteTarget::proxy_group("pg1"));
        state.rule_blocks = vec![RuleBlock {
            id: "b1".into(),
            name: "b1".into(),
            rules: vec![rule],
            source_sub_id: None,
        }];
        state.routes[0].blocks = vec![RouteBlockRef {
            block_id: "b1".into(),
            enabled: true,
        }];
        let name = format!("xray-group-active-member/{mode:?}/{}", member_ids.join("+"));
        let built =
            build_core_config_for_state(&state, None, &srs_dir.path().to_string_lossy(), HOST);
        let built = match built {
            Ok(built) => built,
            Err(e) => {
                failures.push(format!("[{name}] build failed: {e}"));
                continue;
            }
        };
        let balancers = built.config["routing"]["balancers"].as_array();
        match balancers {
            Some(b) if b.first().is_some_and(|b| b["selector"] == json!(selector)) => {}
            other => failures.push(format!("[{name}] selector mismatch: {other:?}")),
        }
        if mode == ProxyGroupMode::AutoLatency
            && built.config["observatory"]["subjectSelector"] != json!(selector)
        {
            failures.push(format!(
                "[{name}] observatory subjects: {}",
                built.config["observatory"]
            ));
        }
        if let Some(bin) = &xray_bin {
            let (_dir, path) = write_config(&built.config);
            let (ok, output) = validate(CoreEngine::Xray, bin, &path, &asset_dir);
            if !ok {
                failures.push(format!("[{name}] core rejected the config:\n{output}"));
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
