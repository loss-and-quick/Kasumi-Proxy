//! Parse and build share links across every supported scheme: the URL-based
//! protocols (vless / trojan / socks / http / wireguard), the base64 ones
//! (vmess / ss) and the QUIC family, plus the scheme dispatch.
//!
//! `parse_share_link` is pinned against committed reference fixtures
//! (`tests/fixtures/share_parse.json`) for byte-exact parity.

// Transport/Tls carry ~28/21 fields of which a parser sets only a handful, most
// gated on the chosen network — `Default::default()` then conditional assignment
// reads far clearer than struct-update syntax laced with `if` expressions.
#![allow(clippy::field_reassign_with_default)]

use std::borrow::Cow;
use std::collections::HashMap;
use std::net::Ipv6Addr;
use std::sync::LazyLock;

use base64::Engine;
use fancy_regex::Regex as FancyRegex;
use percent_encoding::percent_decode_str;
use url::{Host, Url};

use std::collections::BTreeMap;

use crate::config_shared::{parse_ws_early_data, split_csv};
use crate::enums::{
    CongestionControl, Fingerprint, Flow, HeaderType, Hysteria2Obfs, Network, PacketEncoding,
    Security, SsMethod, VmessEnc,
};
use crate::mixins::{
    Endpoint, GrpcTransport, H2Transport, HttpUpgradeTransport, KcpTransport, Meta, PinKind,
    QuicTransport, TcpTransport, Tls, Transport, WsTransport, XhttpTransport,
};
use crate::profile::{
    Anytls, Http, Hysteria2, Naive, Profile, Shadowsocks, Shadowtls, Socks, Trojan, Tuic, Vless,
    Vmess, WG_DEFAULT_LOCAL_ADDRESS, Wireguard,
};
use crate::uid::uid;

/// `decodeURIComponent` for a single component (username/password/fragment).
fn pct(s: &str) -> String {
    percent_decode_str(s).decode_utf8_lossy().into_owned()
}

/// Parse a `wsHeaders` JSON-object string into a header map (string values only).
fn parse_ws_headers(raw: &str) -> BTreeMap<String, String> {
    if raw.trim().is_empty() {
        return BTreeMap::new();
    }
    match serde_json::from_str::<serde_json::Value>(raw) {
        Ok(serde_json::Value::Object(o)) => o
            .into_iter()
            .filter_map(|(k, v)| v.as_str().map(|s| (k, s.to_string())))
            .collect(),
        _ => BTreeMap::new(),
    }
}

/// Serialize a header map back to the `wsHeaders` JSON string (`""` when empty).
fn build_ws_headers(h: &BTreeMap<String, String>) -> String {
    if h.is_empty() {
        String::new()
    } else {
        serde_json::to_string(h).unwrap_or_default()
    }
}

/// Unicode-safe, lenient base64 decode (URL-safe chars + missing padding).
fn b64decode(s: &str) -> Option<String> {
    let mut t = s.trim().replace('-', "+").replace('_', "/");
    while !t.len().is_multiple_of(4) {
        t.push('=');
    }
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(t.as_bytes())
        .ok()?;
    String::from_utf8(bytes).ok()
}

fn split_first(s: &str, sep: char) -> (String, String) {
    match s.find(sep) {
        Some(i) => (s[..i].to_string(), s[i + sep.len_utf8()..].to_string()),
        None => (s.to_string(), String::new()),
    }
}
fn split_last(s: &str, sep: char) -> (String, String) {
    match s.rfind(sep) {
        Some(i) => (s[..i].to_string(), s[i + sep.len_utf8()..].to_string()),
        None => (s.to_string(), String::new()),
    }
}
fn parse_host_port(hp: &str) -> (String, u16) {
    let (h, p) = match hp.strip_prefix('[').and_then(|r| r.split_once(']')) {
        Some((h, rest)) => (
            h.to_string(),
            rest.strip_prefix(':').unwrap_or("").to_string(),
        ),
        None => split_last(hp, ':'),
    };
    let port = p.parse().ok().filter(|n| *n != 0).unwrap_or(443);
    (h, port)
}

/// Bracket an IPv6 host that a link carries bare (`@2001:db8::4:8443`), which
/// providers emit and the URL parser would otherwise read as a bad port. A
/// trailing `:<u16>` after a valid address is taken as the port.
fn bracket_bare_ipv6(uri: &str) -> Cow<'_, str> {
    let Some(scheme_end) = uri.find("://") else {
        return Cow::Borrowed(uri);
    };
    let start = scheme_end + 3;
    let end = uri[start..]
        .find(['/', '?', '#'])
        .map_or(uri.len(), |i| start + i);
    let host_start = uri[start..end].rfind('@').map_or(start, |i| start + i + 1);
    let host = &uri[host_start..end];
    if host.contains('[') || host.matches(':').count() < 2 {
        return Cow::Borrowed(uri);
    }
    let bracketed = match host.rsplit_once(':') {
        Some((addr, port)) if addr.parse::<Ipv6Addr>().is_ok() && port.parse::<u16>().is_ok() => {
            format!("[{addr}]:{port}")
        }
        _ if host.parse::<Ipv6Addr>().is_ok() => format!("[{host}]"),
        _ => return Cow::Borrowed(uri),
    };
    Cow::Owned(format!("{}{bracketed}{}", &uri[..host_start], &uri[end..]))
}

/// The host as an endpoint address: IPv6 without the URL brackets, which the
/// core configs reject.
fn host_of(u: &Url) -> String {
    match u.host() {
        Some(Host::Ipv6(a)) => a.to_string(),
        Some(h) => h.to_string(),
        None => String::new(),
    }
}

/// An endpoint address as a URL authority host (IPv6 bracketed).
pub(crate) fn host_for_uri(addr: &str) -> Cow<'_, str> {
    if addr.contains(':') && !addr.starts_with('[') {
        Cow::Owned(format!("[{addr}]"))
    } else {
        Cow::Borrowed(addr)
    }
}

/// Happ appends `?serverDescription=…` to a link name; only the part before it is
/// the name.
fn strip_server_description(mut name: String) -> String {
    if let Some(i) = name.find("?serverDescription=") {
        name.truncate(i);
    }
    name
}

/// `?key=1|true` truthiness over several aliases.
fn query_truthy(q: &HashMap<String, String>, keys: &[&str]) -> bool {
    keys.iter()
        .any(|k| matches!(q.get(*k).map(String::as_str), Some("1") | Some("true")))
}

/// Collect query params, first value winning (matches `URLSearchParams.get`).
fn query_map(u: &Url) -> HashMap<String, String> {
    let mut q = HashMap::new();
    for (k, v) in u.query_pairs() {
        q.entry(k.into_owned()).or_insert_with(|| v.into_owned());
    }
    q
}

fn as_network(v: Option<&str>) -> Network {
    match v.unwrap_or("") {
        "ws" => Network::Ws,
        "grpc" => Network::Grpc,
        "httpupgrade" => Network::Httpupgrade,
        "xhttp" => Network::Xhttp,
        "h2" => Network::H2,
        "kcp" => Network::Kcp,
        "quic" => Network::Quic,
        _ => Network::Tcp,
    }
}

fn as_security(v: Option<&str>) -> Security {
    match v {
        Some("tls") => Security::Tls,
        Some("reality") => Security::Reality,
        _ => Security::None,
    }
}

pub(crate) fn as_fingerprint(v: Option<&str>) -> Fingerprint {
    match v.unwrap_or("") {
        "firefox" => Fingerprint::Firefox,
        "safari" => Fingerprint::Safari,
        "ios" => Fingerprint::Ios,
        "android" => Fingerprint::Android,
        "edge" => Fingerprint::Edge,
        "360" => Fingerprint::N360,
        "qq" => Fingerprint::Qq,
        "random" => Fingerprint::Random,
        "randomized" => Fingerprint::Randomized,
        // "chrome" and any unknown coerce to chrome (the default fingerprint).
        _ => Fingerprint::Chrome,
    }
}

pub(crate) fn as_flow(v: Option<&str>) -> Flow {
    match v {
        Some("xtls-rprx-vision") => Flow::Vision,
        Some("xtls-rprx-vision-udp443") => Flow::VisionUdp443,
        _ => Flow::Empty,
    }
}

/// A new profile's meta: a fresh id, in `group_id` or the base group.
pub(crate) fn meta(remarks: String, group_id: Option<&str>) -> Meta {
    Meta {
        id: uid(),
        remarks,
        group_id: group_id.unwrap_or("g-main").to_string(),
        sub_id: None,
        core_type: None,
        via: None,
    }
}

/// Fragment (`#...`) decoded, or the host as a fallback remark.
fn remarks_or_host(u: &Url) -> String {
    match u.fragment() {
        Some(f) => strip_server_description(pct(f)),
        None => u.host_str().unwrap_or("").to_string(),
    }
}

/// vless / trojan (`scheme://cred@host:port?query#frag`).
enum UrlProto {
    Vless,
    Trojan,
}

fn parse_url_based(uri: &str, proto: UrlProto, group_id: Option<&str>) -> Option<Profile> {
    let u = Url::parse(&bracket_bare_ipv6(uri)).ok()?;
    let q = query_map(&u);
    let get = |k: &str| q.get(k).cloned().unwrap_or_default();
    let cred = pct(u.username());
    let net = as_network(q.get("type").map(String::as_str));
    let header_type = if q.get("headerType").map(String::as_str) == Some("http") {
        HeaderType::Http
    } else {
        HeaderType::None
    };
    let accept_proxy = q.get("acceptProxyProtocol").map(String::as_str) == Some("1");

    let t = match net {
        Network::Tcp => Transport::Tcp(TcpTransport {
            header_type,
            host: get("host"),
            path: get("path"),
        }),
        Network::Ws => {
            let w = parse_ws_early_data(&get("path"));
            Transport::Ws(WsTransport {
                host: get("host"),
                path: w.path,
                early_data: w.ws_early_data,
                early_data_header: w.ws_early_data_header,
                heartbeat_period: 0,
                headers: parse_ws_headers(&get("wsHeaders")),
                accept_proxy_protocol: accept_proxy,
            })
        }
        Network::Grpc => Transport::Grpc(GrpcTransport {
            service_name: q
                .get("serviceName")
                .or_else(|| q.get("path"))
                .cloned()
                .unwrap_or_default(),
            authority: q
                .get("authority")
                .or_else(|| q.get("host"))
                .cloned()
                .unwrap_or_default(),
            mode: get("mode"),
            ..Default::default()
        }),
        Network::H2 => Transport::H2(H2Transport {
            host: get("host"),
            path: get("path"),
            ..Default::default()
        }),
        // The HTTPUpgrade `ed` query param has historically been ignored here.
        Network::Httpupgrade => Transport::Httpupgrade(HttpUpgradeTransport {
            host: get("host"),
            path: get("path"),
            early_data: 0,
            headers: parse_ws_headers(&get("wsHeaders")),
            accept_proxy_protocol: accept_proxy,
        }),
        Network::Xhttp => Transport::Xhttp(XhttpTransport {
            host: get("host"),
            path: get("path"),
            mode: get("mode"),
            extra: get("extra"),
        }),
        Network::Kcp => Transport::Kcp(KcpTransport {
            header_type,
            cwnd_multiplier: q
                .get("kcpCwndMultiplier")
                .and_then(|s| s.parse().ok())
                .unwrap_or(0),
            max_sending_window: q
                .get("kcpMaxSendingWindow")
                .and_then(|s| s.parse().ok())
                .unwrap_or(0),
            ..Default::default()
        }),
        Network::Quic => Transport::Quic(QuicTransport { header_type }),
    };

    let mut tls = Tls::default();
    tls.security = as_security(q.get("security").map(String::as_str));
    tls.sni = get("sni");
    tls.alpn = split_csv(&get("alpn")).unwrap_or_default();
    tls.fingerprint = as_fingerprint(q.get("fp").map(String::as_str));
    tls.allow_insecure = q.get("allowInsecure").map(String::as_str) == Some("1");
    tls.public_key = get("pbk");
    tls.short_id = get("sid");
    tls.spider_x = get("spx");
    tls.ech = get("ech");
    tls.vcn = get("vcn");
    tls.pcs = get("pcs");
    tls.pqv = get("pqv");

    let m = meta(remarks_or_host(&u), group_id);
    let endpoint = Endpoint {
        address: host_of(&u),
        port: u.port().unwrap_or(443),
    };

    match proto {
        UrlProto::Vless => Some(Profile::Vless(Vless {
            meta: m,
            endpoint,
            transport: t,
            tls,
            uuid: cred,
            flow: as_flow(q.get("flow").map(String::as_str)),
            encryption: q
                .get("encryption")
                .cloned()
                .unwrap_or_else(|| "none".into()),
            packet_encoding: PacketEncoding::Empty,
            mux_enabled: false,
        })),
        UrlProto::Trojan => Some(Profile::Trojan(Trojan {
            meta: m,
            endpoint,
            transport: t,
            tls,
            password: cred,
            flow: as_flow(q.get("flow").map(String::as_str)),
            mux_enabled: false,
        })),
    }
}

/// socks(5) / http(s) proxy links.
enum SockHttp {
    Socks,
    Http,
}

fn parse_socks_or_http(uri: &str, proto: SockHttp, group_id: Option<&str>) -> Option<Profile> {
    let u = Url::parse(&bracket_bare_ipv6(uri)).ok()?;
    let q = query_map(&u);
    let host = host_of(&u);
    let https = u.scheme() == "https";
    let default_port = if https {
        443
    } else if matches!(proto, SockHttp::Http) {
        80
    } else {
        1080
    };
    let username = pct(u.username());
    let password = pct(u.password().unwrap_or(""));
    let m = meta(remarks_or_host(&u), group_id);
    let endpoint = Endpoint {
        address: host,
        port: u.port().unwrap_or(default_port),
    };

    match proto {
        SockHttp::Socks => Some(Profile::Socks(Socks {
            meta: m,
            endpoint,
            username,
            password,
        })),
        SockHttp::Http => {
            let mut tls = Tls::default();
            tls.security = match q
                .get("security")
                .filter(|s| !s.is_empty())
                .map(String::as_str)
            {
                Some(s) => as_security(Some(s)),
                None => {
                    if https {
                        Security::Tls
                    } else {
                        Security::None
                    }
                }
            };
            tls.sni = q.get("sni").cloned().unwrap_or_default();
            Some(Profile::Http(Http {
                meta: m,
                endpoint,
                tls,
                username,
                password,
            }))
        }
    }
}

fn parse_wireguard(uri: &str, group_id: Option<&str>) -> Option<Profile> {
    let u = Url::parse(&bracket_bare_ipv6(uri)).ok()?;
    let q = query_map(&u);
    let secret_key = pct(u.username());
    if secret_key.is_empty() {
        return None;
    }
    let get = |k: &str, dflt: &str| q.get(k).cloned().unwrap_or_else(|| dflt.to_string());
    Some(Profile::Wireguard(Wireguard {
        meta: meta(remarks_or_host(&u), group_id),
        endpoint: Endpoint {
            address: host_of(&u),
            port: u.port().unwrap_or(51820),
        },
        secret_key,
        peer_public_key: get("publickey", ""),
        pre_shared_key: get("presharedkey", ""),
        reserved: split_csv(&get("reserved", ""))
            .unwrap_or_default()
            .iter()
            .filter_map(|s| s.trim().parse::<u8>().ok())
            .collect(),
        local_address: get("address", WG_DEFAULT_LOCAL_ADDRESS),
        mtu: q.get("mtu").and_then(|s| s.parse().ok()).unwrap_or(1420),
        workers: 0,
        persistent_keepalive: 0,
    }))
}

pub(crate) fn as_ss_method(v: &str) -> SsMethod {
    match v {
        "aes-128-gcm" => SsMethod::Aes128Gcm,
        "chacha20-poly1305" => SsMethod::Chacha20Poly1305,
        "chacha20-ietf-poly1305" => SsMethod::Chacha20IetfPoly1305,
        "xchacha20-poly1305" => SsMethod::Xchacha20Poly1305,
        "none" => SsMethod::None,
        "plain" => SsMethod::Plain,
        "2022-blake3-aes-128-gcm" => SsMethod::Blake3Aes128Gcm,
        "2022-blake3-aes-256-gcm" => SsMethod::Blake3Aes256Gcm,
        "2022-blake3-chacha20-poly1305" => SsMethod::Blake3Chacha20Poly1305,
        _ => SsMethod::Aes256Gcm,
    }
}

pub(crate) fn as_cc(v: Option<&str>) -> CongestionControl {
    match v {
        Some("cubic") => CongestionControl::Cubic,
        Some("new_reno") => CongestionControl::NewReno,
        _ => CongestionControl::Bbr,
    }
}

/// vmess — base64-wrapped JSON payload.
fn parse_vmess(uri: &str, group_id: Option<&str>) -> Option<Profile> {
    let json = b64decode(&uri["vmess://".len()..])?;
    let c: serde_json::Value = serde_json::from_str(&json).ok()?;
    // Helpers reading string-or-number JSON fields, coercing either to a string.
    let s = |k: &str| -> String {
        match c.get(k) {
            Some(serde_json::Value::String(v)) => v.clone(),
            Some(serde_json::Value::Number(n)) => n.to_string(),
            _ => String::new(),
        }
    };
    let num = |k: &str| -> i64 {
        match c.get(k) {
            Some(serde_json::Value::String(v)) => v.parse().unwrap_or(0),
            Some(serde_json::Value::Number(n)) => n.as_i64().unwrap_or(0),
            _ => 0,
        }
    };
    let truthy = |k: &str| -> bool {
        matches!(c.get(k), Some(serde_json::Value::Bool(true)))
            || matches!(c.get(k), Some(serde_json::Value::Number(n)) if n.as_i64() == Some(1))
            || matches!(c.get(k).and_then(|v| v.as_str()), Some("1") | Some("true"))
    };

    // String field as Option, treating "" as absent (for enum coercers).
    let opt = |k: &str| -> Option<String> {
        let v = s(k);
        if v.is_empty() { None } else { Some(v) }
    };
    let net = as_network(opt("net").as_deref());
    let raw_path = s("path");
    let vmess_header_type = if s("type") == "http" {
        HeaderType::Http
    } else {
        HeaderType::None
    };

    let remarks = {
        let ps = s("ps");
        if !ps.is_empty() {
            ps
        } else if !s("add").is_empty() {
            s("add")
        } else {
            "VMess".to_string()
        }
    };
    let scy = s("scy");
    let encryption = match scy.as_str() {
        "auto" => VmessEnc::Auto,
        "aes-128-gcm" => VmessEnc::Aes128Gcm,
        "chacha20-poly1305" => VmessEnc::Chacha20Poly1305,
        "none" => VmessEnc::None,
        "zero" => VmessEnc::Zero,
        _ => VmessEnc::Auto,
    };

    let t = match net {
        Network::Tcp => Transport::Tcp(TcpTransport {
            header_type: vmess_header_type,
            host: s("host"),
            path: raw_path.clone(),
        }),
        Network::Ws => {
            let w = parse_ws_early_data(&raw_path);
            Transport::Ws(WsTransport {
                host: s("host"),
                path: w.path,
                early_data: w.ws_early_data,
                early_data_header: w.ws_early_data_header,
                heartbeat_period: 0,
                headers: parse_ws_headers(&s("wsHeaders")),
                accept_proxy_protocol: truthy("acceptProxyProtocol"),
            })
        }
        Network::Grpc => Transport::Grpc(GrpcTransport {
            service_name: s("path"),
            authority: s("host"),
            mode: s("type"),
            ..Default::default()
        }),
        Network::H2 => Transport::H2(H2Transport {
            host: s("host"),
            path: raw_path.clone(),
            ..Default::default()
        }),
        Network::Httpupgrade => Transport::Httpupgrade(HttpUpgradeTransport {
            host: s("host"),
            path: raw_path.clone(),
            early_data: 0,
            headers: parse_ws_headers(&s("wsHeaders")),
            accept_proxy_protocol: truthy("acceptProxyProtocol"),
        }),
        Network::Xhttp => Transport::Xhttp(XhttpTransport {
            host: s("host"),
            path: raw_path.clone(),
            ..Default::default()
        }),
        Network::Kcp => Transport::Kcp(KcpTransport {
            header_type: vmess_header_type,
            cwnd_multiplier: num("kcpCwndMultiplier"),
            max_sending_window: num("kcpMaxSendingWindow"),
            ..Default::default()
        }),
        Network::Quic => Transport::Quic(QuicTransport {
            header_type: vmess_header_type,
        }),
    };

    let mut tls = Tls::default();
    tls.security = if s("tls").is_empty() {
        Security::None
    } else {
        as_security(Some(&s("tls")))
    };
    tls.sni = s("sni");
    tls.alpn = split_csv(&s("alpn")).unwrap_or_default();
    tls.fingerprint = as_fingerprint(opt("fp").as_deref());
    tls.allow_insecure = truthy("allowInsecure") || truthy("insecure");

    let port = u16::try_from(num("port"))
        .ok()
        .filter(|n| *n != 0)
        .unwrap_or(443);

    Some(Profile::Vmess(Vmess {
        meta: meta(remarks, group_id),
        endpoint: Endpoint {
            address: s("add"),
            port,
        },
        transport: t,
        tls,
        uuid: s("id"),
        alter_id: num("aid"),
        encryption,
        packet_encoding: PacketEncoding::Empty,
        vmess_global_padding: false,
        vmess_authenticated_length: false,
        mux_enabled: false,
    }))
}

/// shadowsocks — SIP002 (`ss://b64(method:pw)@host:port?plugin=...#tag`) and
/// the legacy fully-base64 form, plus obfs-local / v2ray-plugin handling.
fn parse_ss(uri: &str, group_id: Option<&str>) -> Option<Profile> {
    let mut body = uri["ss://".len()..].to_string();
    let mut tag = String::new();
    if let Some(h) = body.find('#') {
        tag = strip_server_description(pct(&body[h + 1..]));
        body = body[..h].to_string();
    }
    let mut plugin = String::new();
    let mut pcs = String::new();
    if let Some(qi) = body.find('?') {
        let qs = body[qi + 1..].to_string();
        for (k, v) in url::form_urlencoded::parse(qs.as_bytes()) {
            if k == "plugin" {
                plugin = v.into_owned();
            } else if k == "pcs" {
                pcs = v.into_owned();
            }
        }
        body = body[..qi].to_string();
    }

    let (method, password, host, port);
    if body.contains('@') {
        let (userinfo, hostport) = split_last(&body, '@');
        let mut creds = userinfo.clone();
        if let Some(dec) = b64decode(&userinfo)
            && dec.contains(':')
        {
            creds = dec;
        }
        let (m, p) = split_first(&creds, ':');
        method = m;
        password = p;
        let (h, pt) = parse_host_port(&hostport);
        host = h;
        port = pt;
    } else {
        let dec = b64decode(&body)?;
        if !dec.contains('@') {
            return None;
        }
        let (creds, hostport) = split_last(&dec, '@');
        let (m, p) = split_first(&creds, ':');
        method = m;
        password = p;
        let (h, pt) = parse_host_port(&hostport);
        host = h;
        port = pt;
    }
    if host.is_empty() {
        return None;
    }

    let mut p = Shadowsocks {
        meta: meta(if tag.is_empty() { host.clone() } else { tag }, group_id),
        endpoint: Endpoint {
            address: host,
            port,
        },
        transport: Transport::default(),
        tls: Tls::off(),
        password,
        method: as_ss_method(&method),
        mux_enabled: false,
    };

    apply_ss_plugin(&mut p, &plugin);
    if !pcs.is_empty() {
        p.tls.pcs = pcs;
    }
    Some(Profile::Shadowsocks(p))
}

/// A SIP003 `plugin` value (`name;opt;opt`) as the profile's transport: obfs-local's
/// HTTP obfuscation, or v2ray-plugin's websocket or QUIC with optional TLS.
pub(crate) fn apply_ss_plugin(p: &mut Shadowsocks, plugin: &str) {
    if !plugin.is_empty() {
        let parts: Vec<&str> = plugin.split(';').filter(|s| !s.is_empty()).collect();
        let mut name = parts.first().copied().unwrap_or("");
        if name == "simple-obfs" {
            name = "obfs-local";
        }
        let field = |prefix: &str| -> Option<String> {
            parts
                .iter()
                .find(|p| p.starts_with(prefix))
                .map(|p| p[prefix.len()..].to_string())
        };
        if name == "obfs-local" {
            if parts.contains(&"obfs=http") {
                p.transport = Transport::Tcp(TcpTransport {
                    header_type: HeaderType::Http,
                    host: field("obfs-host=").unwrap_or_default(),
                    path: field("path=").unwrap_or_default(),
                });
            }
        } else if name == "v2ray-plugin" {
            let mode = field("mode=").unwrap_or_else(|| "websocket".into());
            let host_part = field("host=").unwrap_or_default();
            let path_part = field("path=");
            // v2ray-plugin turns TLS on by itself in QUIC mode, so a quic link
            // needn't say `tls`.
            let tls = parts.contains(&"tls") || mode == "quic";
            // The plugin's host is also its TLS server name.
            let mut stored_host = String::new();
            if mode == "websocket" {
                stored_host = host_part.clone();
                p.transport = Transport::Ws(WsTransport {
                    host: host_part,
                    path: path_part
                        .unwrap_or_default()
                        .replace("\\=", "=")
                        .replace("\\,", ",")
                        .replace("\\\\", "\\"),
                    ..Default::default()
                });
            } else if mode == "quic" {
                stored_host = host_part;
                p.transport = Transport::Quic(QuicTransport::default());
            }
            if tls {
                p.tls.security = Security::Tls;
                if !stored_host.is_empty() && p.tls.sni.is_empty() {
                    p.tls.sni = stored_host;
                }
            }
            if let Some(pcs_opt) = field("pcs=") {
                p.tls.pcs = pcs_opt;
            }
        }
    }
}

fn parse_hysteria2(uri: &str, group_id: Option<&str>) -> Option<Profile> {
    // Normalise the hy2:// alias so the URL parser keeps a stable scheme.
    let normalised = if let Some(rest) = uri.strip_prefix("hy2://") {
        format!("hysteria2://{rest}")
    } else {
        uri.to_string()
    };
    let u = Url::parse(&bracket_bare_ipv6(&normalised)).ok()?;
    let q = query_map(&u);
    let mut tls = Tls::default();
    tls.security = Security::Tls;
    tls.sni = q.get("sni").cloned().unwrap_or_default();
    tls.alpn = split_csv(&q.get("alpn").cloned().unwrap_or_default()).unwrap_or_default();
    tls.allow_insecure = q.get("insecure").map(String::as_str) == Some("1");
    Some(Profile::Hysteria2(Hysteria2 {
        meta: meta(remarks_or_host(&u), group_id),
        endpoint: Endpoint {
            address: host_of(&u),
            port: u.port().unwrap_or(443),
        },
        tls,
        password: pct(u.username()),
        obfs_type: if q.get("obfs").map(String::as_str) == Some("salamander") {
            Hysteria2Obfs::Salamander
        } else {
            Hysteria2Obfs::Empty
        },
        obfs_password: q.get("obfs-password").cloned().unwrap_or_default(),
        ports: q.get("mport").cloned().unwrap_or_default(),
        hop_interval: String::new(),
        up_mbps: 0,
        down_mbps: 0,
        pin_sha256: q.get("pinSHA256").cloned().unwrap_or_default(),
    }))
}

fn parse_tuic(uri: &str, group_id: Option<&str>) -> Option<Profile> {
    let u = Url::parse(&bracket_bare_ipv6(uri)).ok()?;
    let q = query_map(&u);
    let mut tls = Tls::default();
    tls.security = Security::Tls;
    tls.sni = q.get("sni").cloned().unwrap_or_default();
    tls.alpn = split_csv(&q.get("alpn").cloned().unwrap_or_default()).unwrap_or_default();
    tls.allow_insecure = query_truthy(&q, &["allow_insecure", "allowInsecure", "insecure"]);
    Some(Profile::Tuic(Tuic {
        meta: meta(remarks_or_host(&u), group_id),
        endpoint: Endpoint {
            address: host_of(&u),
            port: u.port().unwrap_or(443),
        },
        tls,
        uuid: pct(u.username()),
        password: pct(u.password().unwrap_or("")),
        congestion_control: as_cc(q.get("congestion_control").map(String::as_str)),
        udp_relay_mode: q.get("udp_relay_mode").cloned().unwrap_or_default(),
        zero_rtt: query_truthy(&q, &["zero_rtt_handshake"]),
        udp_over_stream: false,
        heartbeat: String::new(),
    }))
}

fn parse_anytls(uri: &str, group_id: Option<&str>) -> Option<Profile> {
    let u = Url::parse(&bracket_bare_ipv6(uri)).ok()?;
    let q = query_map(&u);
    let cred = {
        let un = pct(u.username());
        if un.is_empty() {
            pct(u.password().unwrap_or(""))
        } else {
            un
        }
    };
    let mut tls = Tls::default();
    tls.security = Security::Tls;
    tls.sni = q.get("sni").cloned().unwrap_or_default();
    tls.alpn = split_csv(&q.get("alpn").cloned().unwrap_or_default()).unwrap_or_default();
    tls.fingerprint = as_fingerprint(q.get("fp").map(String::as_str));
    tls.allow_insecure = query_truthy(&q, &["allowInsecure", "allow_insecure", "insecure"]);
    tls.ech = q.get("ech").cloned().unwrap_or_default();
    tls.pcs = q.get("pcs").cloned().unwrap_or_default();
    Some(Profile::Anytls(Anytls {
        meta: meta(remarks_or_host(&u), group_id),
        endpoint: Endpoint {
            address: host_of(&u),
            port: u.port().unwrap_or(443),
        },
        tls,
        password: cred,
        idle_session_check_interval: String::new(),
        idle_session_timeout: String::new(),
        min_idle_session: 0,
    }))
}

fn parse_naive(uri: &str, group_id: Option<&str>) -> Option<Profile> {
    let u = Url::parse(&bracket_bare_ipv6(uri)).ok()?;
    let q = query_map(&u);
    let mut tls = Tls::default();
    tls.security = Security::Tls;
    tls.sni = q.get("sni").cloned().unwrap_or_default();
    tls.alpn = split_csv(&q.get("alpn").cloned().unwrap_or_default()).unwrap_or_default();
    tls.fingerprint = as_fingerprint(q.get("fp").map(String::as_str));
    tls.allow_insecure = query_truthy(&q, &["allowInsecure", "allow_insecure", "insecure"]);
    tls.ech = q.get("ech").cloned().unwrap_or_default();
    tls.pcs = q.get("pcs").cloned().unwrap_or_default();
    Some(Profile::Naive(Naive {
        meta: meta(remarks_or_host(&u), group_id),
        endpoint: Endpoint {
            address: host_of(&u),
            port: u.port().unwrap_or(443),
        },
        tls,
        username: pct(u.username()),
        password: pct(u.password().unwrap_or("")),
        naive_quic: u.scheme().starts_with("naive+quic"),
        congestion_control: as_cc(q.get("congestion_control").map(String::as_str)),
        insecure_concurrency: q
            .get("insecure-concurrency")
            .and_then(|s| s.parse().ok())
            .unwrap_or(0),
    }))
}

fn parse_shadowtls(uri: &str, group_id: Option<&str>) -> Option<Profile> {
    let u = Url::parse(&bracket_bare_ipv6(uri)).ok()?;
    let q = query_map(&u);
    let ver = q
        .get("version")
        .and_then(|s| s.parse::<i64>().ok())
        .filter(|n| *n != 0)
        .unwrap_or(3)
        .clamp(1, 3);
    let mut tls = Tls::default();
    tls.security = Security::Tls;
    tls.sni = q.get("sni").cloned().unwrap_or_default();
    tls.fingerprint = as_fingerprint(q.get("fp").map(String::as_str));
    let cred = {
        let un = pct(u.username());
        if un.is_empty() {
            pct(u.password().unwrap_or(""))
        } else {
            un
        }
    };
    Some(Profile::Shadowtls(Shadowtls {
        meta: meta(remarks_or_host(&u), group_id),
        endpoint: Endpoint {
            address: host_of(&u),
            port: u.port().unwrap_or(443),
        },
        tls,
        version: ver,
        password: cred,
    }))
}

/// Parse a single share link into a [`Profile`], or `None` if unsupported.
pub fn parse_share_link(uri: &str, group_id: Option<&str>) -> Option<Profile> {
    let s = uri.trim();
    if s.starts_with("vmess://") {
        return parse_vmess(s, group_id);
    }
    if s.starts_with("vless://") {
        return parse_url_based(s, UrlProto::Vless, group_id);
    }
    if s.starts_with("trojan://") {
        return parse_url_based(s, UrlProto::Trojan, group_id);
    }
    if s.starts_with("ss://") {
        return parse_ss(s, group_id);
    }
    if s.starts_with("hysteria2://") || s.starts_with("hy2://") {
        return parse_hysteria2(s, group_id);
    }
    if s.starts_with("tuic://") {
        return parse_tuic(s, group_id);
    }
    if s.starts_with("anytls://") {
        return parse_anytls(s, group_id);
    }
    if s.starts_with("naive+https://") || s.starts_with("naive+quic://") {
        return parse_naive(s, group_id);
    }
    if s.starts_with("shadowtls://") {
        return parse_shadowtls(s, group_id);
    }
    if s.starts_with("wireguard://") {
        return parse_wireguard(s, group_id);
    }
    if s.starts_with("socks://") || s.starts_with("socks5://") {
        return parse_socks_or_http(s, SockHttp::Socks, group_id);
    }
    if s.starts_with("http://") || s.starts_with("https://") {
        return parse_socks_or_http(s, SockHttp::Http, group_id);
    }
    None
}

// ======================= build =======================

/// `encodeURIComponent`: percent-encode everything but the JS "unreserved" set.
const COMPONENT: &percent_encoding::AsciiSet = &percent_encoding::NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'!')
    .remove(b'~')
    .remove(b'*')
    .remove(b'\'')
    .remove(b'(')
    .remove(b')');

fn enc(s: &str) -> String {
    percent_encoding::utf8_percent_encode(s, COMPONENT).to_string()
}

/// The wire string of a serde enum (e.g. `Network::Ws` → `"ws"`).
fn wire<T: serde::Serialize>(v: &T) -> String {
    serde_json::to_value(v)
        .ok()
        .and_then(|x| x.as_str().map(str::to_string))
        .unwrap_or_default()
}

fn b64encode(s: &str) -> String {
    base64::engine::general_purpose::STANDARD.encode(s.as_bytes())
}

/// Minimal ordered query string (URLSearchParams-compatible form encoding).
#[derive(Default)]
struct Query(Vec<(String, String)>);
impl Query {
    fn set(&mut self, k: &str, v: impl Into<String>) {
        self.0.push((k.to_string(), v.into()));
    }
    fn finish(&self) -> String {
        url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(self.0.iter().map(|(k, v)| (k.as_str(), v.as_str())))
            .finish()
    }
}

fn frag(remarks: &str) -> String {
    if remarks.is_empty() {
        String::new()
    } else {
        format!("#{}", enc(remarks))
    }
}

fn userinfo(username: &str, password: &str) -> String {
    if username.is_empty() {
        enc(password)
    } else {
        format!("{}:{}", enc(username), enc(password))
    }
}

/// Whether a link may say "skip the certificate check". Only alongside a pin the
/// link can carry: a public-key pin has no share-link field, and a link that skips
/// verification without a pin hands the importer an unauthenticated dial. A pin the
/// link cannot spell is dropped, so it does not license the skip either.
fn export_insecure(tls: &Tls) -> bool {
    if !tls.allow_insecure {
        return false;
    }
    // No pin at all: the profile itself checks nothing, and the link says so.
    if tls.pcs.is_empty() {
        return true;
    }
    // A pin the link cannot carry, or one the importer cannot read, must not license
    // the skip: the profile it came from fails closed, so the link has to as well.
    link_pin(tls).is_some()
}

/// The certificate pin a share link can carry for `tls`: one the fields spell, and
/// one that decodes to a SHA-256 digest.
fn link_pin(tls: &Tls) -> Option<&str> {
    let usable = crate::config_shared::decode_cert_pin_32(&tls.pcs).is_some();
    (tls.pcs_kind == PinKind::Cert && usable).then_some(tls.pcs.as_str())
}

/// The pin a Hysteria2 profile records: its own `pinSHA256` (always a certificate
/// hash) or, for a profile that only has the TLS mixin's field, that one.
fn hysteria2_pin(h: &Hysteria2) -> Option<(&str, PinKind)> {
    let (pin, kind): (&str, PinKind) = if !h.pin_sha256.is_empty() {
        (&h.pin_sha256, PinKind::Cert)
    } else {
        (&h.tls.pcs, h.tls.pcs_kind)
    };
    // Same rule as [`link_pin`]: an unreadable or public-key pin is not written.
    let usable = crate::config_shared::decode_cert_pin_32(pin).is_some();
    (kind == PinKind::Cert && usable).then_some((pin, kind))
}

fn build_vmess(p: &Vmess) -> String {
    let t = &p.transport;
    let mut c = serde_json::Map::new();
    let mut put = |k: &str, v: serde_json::Value| {
        c.insert(k.to_string(), v);
    };
    put("v", "2".into());
    put("ps", p.meta.remarks.clone().into());
    put("add", p.endpoint.address.clone().into());
    put("port", p.endpoint.port.to_string().into());
    put("id", p.uuid.clone().into());
    put("aid", p.alter_id.to_string().into());
    let scy = wire(&p.encryption);
    put(
        "scy",
        if scy.is_empty() {
            "auto".into()
        } else {
            scy.into()
        },
    );
    put("net", wire(&t.network()).into());
    put(
        "type",
        match t {
            Transport::Grpc(g) => {
                if g.mode.is_empty() {
                    "gun".into()
                } else {
                    g.mode.clone().into()
                }
            }
            _ => wire(&t.header_type()).into(),
        },
    );
    put(
        "host",
        match t {
            Transport::Grpc(g) => g.authority.clone().into(),
            _ => t.host().to_string().into(),
        },
    );
    put(
        "path",
        match t {
            Transport::Grpc(g) => g.service_name.clone(),
            Transport::Ws(w) => {
                crate::config_shared::build_ws_path(&w.path, w.early_data, &w.early_data_header)
            }
            other => other.path().to_string(),
        }
        .into(),
    );
    put(
        "tls",
        if p.tls.security == Security::None {
            "".into()
        } else {
            wire(&p.tls.security).into()
        },
    );
    put("sni", p.tls.sni.clone().into());
    put("alpn", p.tls.alpn.join(",").into());
    put("fp", wire(&p.tls.fingerprint).into());
    let ws_headers = match t {
        Transport::Ws(w) => build_ws_headers(&w.headers),
        Transport::Httpupgrade(h) => build_ws_headers(&h.headers),
        _ => String::new(),
    };
    put("wsHeaders", ws_headers.into());
    let accept_proxy = match t {
        Transport::Ws(w) => w.accept_proxy_protocol,
        Transport::Httpupgrade(h) => h.accept_proxy_protocol,
        _ => false,
    };
    if accept_proxy {
        put("acceptProxyProtocol", true.into());
    }
    if let Transport::Httpupgrade(h) = t
        && h.early_data != 0
    {
        put("ed", h.early_data.into());
    }
    if p.vmess_global_padding {
        put("vmessGlobalPadding", true.into());
    }
    if p.vmess_authenticated_length {
        put("vmessAuthenticatedLength", true.into());
    }
    if let Transport::Kcp(k) = t {
        if k.cwnd_multiplier != 0 {
            put("kcpCwndMultiplier", k.cwnd_multiplier.into());
        }
        if k.max_sending_window != 0 {
            put("kcpMaxSendingWindow", k.max_sending_window.into());
        }
    }
    format!(
        "vmess://{}",
        b64encode(&serde_json::Value::Object(c).to_string())
    )
}

/// vless / trojan share URLs.
fn build_url_based(p: &Profile) -> String {
    let (proto, t, tls, cred, flow, encryption) = match p {
        Profile::Vless(v) => (
            "vless",
            &v.transport,
            &v.tls,
            v.uuid.as_str(),
            wire(&v.flow),
            Some(v.encryption.clone()),
        ),
        Profile::Trojan(tr) => (
            "trojan",
            &tr.transport,
            &tr.tls,
            tr.password.as_str(),
            wire(&tr.flow),
            None,
        ),
        _ => unreachable!("build_url_based on non vless/trojan"),
    };
    let mut q = Query::default();
    q.set("type", wire(&t.network()));
    q.set("security", wire(&tls.security));
    match t {
        Transport::Grpc(g) => {
            if !g.mode.is_empty() {
                q.set("mode", g.mode.clone());
            }
            if !g.authority.is_empty() {
                q.set("authority", g.authority.clone());
            }
            if !g.service_name.is_empty() {
                q.set("serviceName", g.service_name.clone());
            }
        }
        Transport::Xhttp(x) => {
            if !x.host.is_empty() {
                q.set("host", x.host.clone());
            }
            if !x.path.is_empty() {
                q.set("path", x.path.clone());
            }
            if !x.mode.is_empty() {
                q.set("mode", x.mode.clone());
            }
            if !x.extra.is_empty() {
                q.set("extra", x.extra.clone());
            }
        }
        other => {
            if !other.host().is_empty() {
                q.set("host", other.host().to_string());
            }
            let path = match other {
                Transport::Ws(w) => {
                    crate::config_shared::build_ws_path(&w.path, w.early_data, &w.early_data_header)
                }
                _ => other.path().to_string(),
            };
            if !path.is_empty() {
                q.set("path", path);
            }
            match other {
                Transport::Ws(w) => {
                    let headers = build_ws_headers(&w.headers);
                    if !headers.is_empty() {
                        q.set("wsHeaders", headers);
                    }
                    if w.accept_proxy_protocol {
                        q.set("acceptProxyProtocol", "1");
                    }
                }
                Transport::Httpupgrade(h) => {
                    let headers = build_ws_headers(&h.headers);
                    if !headers.is_empty() {
                        q.set("wsHeaders", headers);
                    }
                    if h.accept_proxy_protocol {
                        q.set("acceptProxyProtocol", "1");
                    }
                    if h.early_data > 0 {
                        q.set("ed", h.early_data.to_string());
                    }
                }
                Transport::Kcp(k) => {
                    if k.cwnd_multiplier != 0 {
                        q.set("kcpCwndMultiplier", k.cwnd_multiplier.to_string());
                    }
                    if k.max_sending_window != 0 {
                        q.set("kcpMaxSendingWindow", k.max_sending_window.to_string());
                    }
                }
                _ => {}
            }
        }
    }
    if !tls.sni.is_empty() {
        q.set("sni", tls.sni.clone());
    }
    if !tls.alpn.is_empty() {
        q.set("alpn", tls.alpn.join(","));
    }
    if tls.fingerprint != Fingerprint::Empty {
        q.set("fp", wire(&tls.fingerprint));
    }
    if export_insecure(tls) {
        q.set("allowInsecure", "1");
    }
    if tls.security == Security::Reality {
        if !tls.public_key.is_empty() {
            q.set("pbk", tls.public_key.clone());
        }
        if !tls.short_id.is_empty() {
            q.set("sid", tls.short_id.clone());
        }
        if !tls.spider_x.is_empty() {
            q.set("spx", tls.spider_x.clone());
        }
    }
    if !tls.ech.is_empty() {
        q.set("ech", tls.ech.clone());
    }
    if !tls.vcn.is_empty() {
        q.set("vcn", tls.vcn.clone());
    }
    if let Some(pin) = link_pin(tls) {
        q.set("pcs", pin.to_string());
    }
    if !tls.pqv.is_empty() {
        q.set("pqv", tls.pqv.clone());
    }
    if !flow.is_empty() {
        q.set("flow", flow);
    }
    if let Some(enc_v) = encryption {
        q.set(
            "encryption",
            if enc_v.is_empty() {
                "none".into()
            } else {
                enc_v
            },
        );
    }
    let m = p.meta();
    let ep = match p {
        Profile::Vless(v) => &v.endpoint,
        Profile::Trojan(tr) => &tr.endpoint,
        _ => unreachable!(),
    };
    format!(
        "{proto}://{}@{}:{}?{}{}",
        enc(cred),
        host_for_uri(&ep.address),
        ep.port,
        q.finish(),
        frag(&m.remarks)
    )
}

fn build_ss(p: &Shadowsocks) -> String {
    let info = b64encode(&format!("{}:{}", wire(&p.method), p.password));
    let mut q = Query::default();
    match &p.transport {
        Transport::Tcp(tc) if tc.header_type == HeaderType::Http => {
            let mut parts = vec!["obfs-local".to_string(), "obfs=http".to_string()];
            if !tc.host.is_empty() {
                parts.push(format!("obfs-host={}", tc.host));
            }
            if !tc.path.is_empty() {
                parts.push(format!("path={}", tc.path));
            }
            q.set("plugin", parts.join(";"));
        }
        other => {
            let is_ws = matches!(other, Transport::Ws(_));
            let is_quic = matches!(other, Transport::Quic(_));
            if is_ws || is_quic || p.tls.security == Security::Tls {
                let mut parts = vec!["v2ray-plugin".to_string()];
                if let Transport::Ws(w) = other {
                    parts.push("mode=websocket".into());
                    if !w.host.is_empty() {
                        parts.push(format!("host={}", w.host));
                    }
                    if !w.path.is_empty() {
                        let path = w
                            .path
                            .replace('\\', "\\\\")
                            .replace('=', "\\=")
                            .replace(',', "\\,");
                        parts.push(format!("path={path}"));
                    }
                } else if is_quic {
                    parts.push("mode=quic".into());
                    if !p.tls.sni.is_empty() {
                        parts.push(format!("host={}", p.tls.sni));
                    }
                }
                if p.tls.security == Security::Tls {
                    parts.push("tls".into());
                }
                parts.push("mux=0".into());
                q.set("plugin", parts.join(";"));
            }
        }
    }
    let qs = q.finish();
    let qs = if qs.is_empty() {
        String::new()
    } else {
        format!("?{qs}")
    };
    format!(
        "ss://{info}@{}:{}{qs}{}",
        host_for_uri(&p.endpoint.address),
        p.endpoint.port,
        frag(&p.meta.remarks)
    )
}

fn build_hysteria2(p: &Hysteria2) -> String {
    let mut q = Query::default();
    if !p.tls.sni.is_empty() {
        q.set("sni", p.tls.sni.clone());
    }
    if !p.tls.alpn.is_empty() {
        q.set("alpn", p.tls.alpn.join(","));
    }
    // The link may skip the check only with a pin it also carries, or with no pin at
    // all (the profile checks nothing either).
    if p.tls.allow_insecure
        && (hysteria2_pin(p).is_some() || p.pin_sha256.is_empty() && p.tls.pcs.is_empty())
    {
        q.set("insecure", "1");
    }
    if p.obfs_type == Hysteria2Obfs::Salamander && !p.obfs_password.is_empty() {
        q.set("obfs", "salamander");
        q.set("obfs-password", p.obfs_password.clone());
    }
    if !p.ports.is_empty() {
        q.set("mport", p.ports.replace(':', "-"));
    }
    // `pinSHA256` is a certificate hash. A public-key pin has no field here, and
    // writing it there would make Hysteria compare a key hash with a certificate.
    if let Some((pin, PinKind::Cert)) = hysteria2_pin(p) {
        q.set("pinSHA256", pin.to_string());
    }
    let qs = q.finish();
    let qs = if qs.is_empty() {
        String::new()
    } else {
        format!("?{qs}")
    };
    format!(
        "hysteria2://{}@{}:{}{qs}{}",
        enc(&p.password),
        host_for_uri(&p.endpoint.address),
        p.endpoint.port,
        frag(&p.meta.remarks)
    )
}

fn build_tuic(p: &Tuic) -> String {
    let mut q = Query::default();
    q.set("congestion_control", wire(&p.congestion_control));
    if !p.udp_relay_mode.is_empty() {
        q.set("udp_relay_mode", p.udp_relay_mode.clone());
    }
    if p.zero_rtt {
        q.set("zero_rtt_handshake", "1");
    }
    if !p.tls.sni.is_empty() {
        q.set("sni", p.tls.sni.clone());
    }
    if !p.tls.alpn.is_empty() {
        q.set("alpn", p.tls.alpn.join(","));
    }
    // TUIC share links cannot carry a pin. If an active pin is present, it is
    // lost on export, so allow_insecure must not be preserved.
    if p.tls.allow_insecure && p.tls.pcs.is_empty() {
        q.set("allow_insecure", "1");
    }
    format!(
        "tuic://{}:{}@{}:{}?{}{}",
        enc(&p.uuid),
        enc(&p.password),
        host_for_uri(&p.endpoint.address),
        p.endpoint.port,
        q.finish(),
        frag(&p.meta.remarks)
    )
}

fn build_anytls(p: &Anytls) -> String {
    let mut q = Query::default();
    if !p.tls.sni.is_empty() {
        q.set("sni", p.tls.sni.clone());
    }
    if !p.tls.alpn.is_empty() {
        q.set("alpn", p.tls.alpn.join(","));
    }
    if p.tls.fingerprint != Fingerprint::Empty {
        q.set("fp", wire(&p.tls.fingerprint));
    }
    if export_insecure(&p.tls) {
        q.set("allowInsecure", "1");
    }
    if !p.tls.ech.is_empty() {
        q.set("ech", p.tls.ech.clone());
    }
    if let Some(pin) = link_pin(&p.tls) {
        q.set("pcs", pin.to_string());
    }
    let qs = q.finish();
    let qs = if qs.is_empty() {
        String::new()
    } else {
        format!("?{qs}")
    };
    format!(
        "anytls://{}@{}:{}{qs}{}",
        enc(&p.password),
        host_for_uri(&p.endpoint.address),
        p.endpoint.port,
        frag(&p.meta.remarks)
    )
}

fn build_naive(p: &Naive) -> String {
    let mut q = Query::default();
    q.set("congestion_control", wire(&p.congestion_control));
    if p.insecure_concurrency != 0 {
        q.set("insecure-concurrency", p.insecure_concurrency.to_string());
    }
    if !p.tls.sni.is_empty() {
        q.set("sni", p.tls.sni.clone());
    }
    if !p.tls.alpn.is_empty() {
        q.set("alpn", p.tls.alpn.join(","));
    }
    if p.tls.fingerprint != Fingerprint::Empty {
        q.set("fp", wire(&p.tls.fingerprint));
    }
    // Naive cannot enforce certificate or public-key pins. If an active pin is
    // present, it is lost on export, so allow_insecure must not be preserved.
    if p.tls.allow_insecure && p.tls.pcs.is_empty() {
        q.set("allowInsecure", "1");
    }
    if !p.tls.ech.is_empty() {
        q.set("ech", p.tls.ech.clone());
    }
    let qs = q.finish();
    let qs = if qs.is_empty() {
        String::new()
    } else {
        format!("?{qs}")
    };
    let scheme = if p.naive_quic {
        "naive+quic"
    } else {
        "naive+https"
    };
    format!(
        "{scheme}://{}@{}:{}{qs}{}",
        userinfo(&p.username, &p.password),
        host_for_uri(&p.endpoint.address),
        p.endpoint.port,
        frag(&p.meta.remarks)
    )
}

fn build_shadowtls(p: &Shadowtls) -> String {
    let mut q = Query::default();
    q.set("version", p.version.to_string());
    if !p.tls.sni.is_empty() {
        q.set("sni", p.tls.sni.clone());
    }
    if p.tls.fingerprint != Fingerprint::Empty {
        q.set("fp", wire(&p.tls.fingerprint));
    }
    format!(
        "shadowtls://{}@{}:{}?{}{}",
        enc(&p.password),
        host_for_uri(&p.endpoint.address),
        p.endpoint.port,
        q.finish(),
        frag(&p.meta.remarks)
    )
}

fn build_wireguard(p: &Wireguard) -> String {
    let mut q = Query::default();
    if !p.peer_public_key.is_empty() {
        q.set("publickey", p.peer_public_key.clone());
    }
    if !p.pre_shared_key.is_empty() {
        q.set("presharedkey", p.pre_shared_key.clone());
    }
    if !p.reserved.is_empty() {
        let csv = p
            .reserved
            .iter()
            .map(u8::to_string)
            .collect::<Vec<_>>()
            .join(",");
        q.set("reserved", csv);
    }
    if !p.local_address.is_empty() && p.local_address != WG_DEFAULT_LOCAL_ADDRESS {
        q.set("address", p.local_address.clone());
    }
    if p.mtu != 0 && p.mtu != 1420 {
        q.set("mtu", p.mtu.to_string());
    }
    let qs = q.finish();
    let qs = if qs.is_empty() {
        String::new()
    } else {
        format!("?{qs}")
    };
    format!(
        "wireguard://{}@{}:{}{qs}{}",
        enc(&p.secret_key),
        host_for_uri(&p.endpoint.address),
        p.endpoint.port,
        frag(&p.meta.remarks)
    )
}

fn build_socks(p: &Socks) -> String {
    format!(
        "socks5://{}@{}:{}{}",
        userinfo(&p.username, &p.password),
        host_for_uri(&p.endpoint.address),
        p.endpoint.port,
        frag(&p.meta.remarks)
    )
}

fn build_http(p: &Http) -> String {
    let mut q = Query::default();
    if p.tls.security == Security::Tls && !p.tls.sni.is_empty() {
        q.set("sni", p.tls.sni.clone());
    }
    let scheme = if p.tls.security == Security::Tls {
        "https"
    } else {
        "http"
    };
    let qs = q.finish();
    let qs = if qs.is_empty() {
        String::new()
    } else {
        format!("?{qs}")
    };
    format!(
        "{scheme}://{}@{}:{}{qs}{}",
        userinfo(&p.username, &p.password),
        host_for_uri(&p.endpoint.address),
        p.endpoint.port,
        frag(&p.meta.remarks)
    )
}

// ======================= extract =======================

/// Schemes of the proxy share links Kasumi reads. `http` and `https` count too,
/// but only with userinfo (`user:pass@host`); without it they are subscription URLs.
pub const SHARE_LINK_SCHEMES: &[&str] = &[
    "vless",
    "vmess",
    "trojan",
    "ss",
    "hysteria2",
    "hy2",
    "tuic",
    "anytls",
    "naive+https",
    "naive+quic",
    "shadowtls",
    "wireguard",
    "socks5",
    "socks",
];

// SH adds http/https to the share-link schemes. FRAG lazily captures a remarks
// fragment up to the next whitespace-separated scheme, a newline, or end
// (lookahead).
static URI_RE: LazyLock<FancyRegex> = LazyLock::new(|| {
    let schemes = SHARE_LINK_SCHEMES
        .iter()
        .map(|s| regex::escape(s))
        .collect::<Vec<_>>()
        .join("|");
    let sh = format!("{schemes}|https?");
    let frag = format!(r"(?:#[^\r\n]*?(?=\s+(?:{sh})://|[\r\n]|$))?");
    let pat = format!(r"(?:{sh})://[^\s@]*@[^\s#]*{frag}|(?:{schemes})://[^\s#]*{frag}");
    FancyRegex::new(&pat).unwrap()
});

fn is_b64_candidate(s: &str) -> bool {
    s.len() > 8
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=' | '_' | '-'))
}

/// Extract every share URI from arbitrary text, recursively decoding base64
/// subscription blobs (depth-capped). Order-preserving dedup.
pub fn extract_uris(text: &str) -> Vec<String> {
    fn go(text: &str, depth: u32, out: &mut Vec<String>) {
        for m in URI_RE.find_iter(text).flatten() {
            out.push(m.as_str().to_string());
        }
        if depth < 3 {
            let mut candidates: Vec<&str> = vec![text.trim()];
            candidates.extend(text.split('\n').map(str::trim));
            for cand in candidates {
                if cand.is_empty() || !is_b64_candidate(cand) {
                    continue;
                }
                if let Some(dec) = b64decode(cand)
                    && URI_RE.is_match(&dec).unwrap_or(false)
                {
                    go(&dec, depth + 1, out);
                }
            }
        }
    }
    let mut raw = Vec::new();
    go(text, 0, &mut raw);
    // Order-preserving dedup: keep the first occurrence of each URI.
    let mut seen = std::collections::HashSet::new();
    raw.into_iter().filter(|u| seen.insert(u.clone())).collect()
}

/// Parse all share links found in arbitrary text into profiles.
pub fn parse_share_links(text: &str, group_id: Option<&str>) -> Vec<Profile> {
    extract_uris(text)
        .iter()
        .filter_map(|u| parse_share_link(u, group_id))
        .collect()
}

/// Parse share links and drop profiles whose protocol is unavailable on the target.
pub fn parse_share_links_available(
    text: &str,
    group_id: Option<&str>,
    unavailable: &[crate::profile::Protocol],
) -> Vec<Profile> {
    let mut profiles = parse_share_links(text, group_id);
    if !unavailable.is_empty() {
        profiles.retain(|p| !unavailable.contains(&p.protocol()));
    }
    profiles
}

// ======================= build =======================

/// Why a profile cannot be exported as a share link.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShareExportError {
    InvalidPin { protocol: String },
    UnsupportedPinProtocol(String),
    UnsupportedPinKind { protocol: String, kind: PinKind },
}

impl std::fmt::Display for ShareExportError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ShareExportError::InvalidPin { protocol } => {
                write!(f, "{protocol} share link has an unreadable TLS pin")
            }
            ShareExportError::UnsupportedPinProtocol(proto) => {
                write!(f, "{proto} share links do not support TLS pinning")
            }
            ShareExportError::UnsupportedPinKind { protocol, kind } => {
                let kind_str = match kind {
                    PinKind::Spki => "public key (SPKI)",
                    PinKind::LeafCert => "leaf-only certificate",
                    PinKind::Cert => "unsupported",
                };
                write!(
                    f,
                    "{protocol} share links do not support {kind_str} pinning"
                )
            }
        }
    }
}

impl std::error::Error for ShareExportError {}

fn profile_has_active_pin(p: &Profile) -> Option<(&str, PinKind)> {
    let (pin, kind) = crate::core::recorded_pin(p)?;
    let is_tls = matches!(
        p,
        Profile::Hysteria2(_)
            | Profile::Tuic(_)
            | Profile::Naive(_)
            | Profile::Anytls(_)
            | Profile::Shadowtls(_)
            | Profile::Shadowsocks(Shadowsocks {
                transport: Transport::Quic(_),
                ..
            })
    ) || p.tls().is_some_and(|t| t.security == Security::Tls);
    if is_tls && !pin.is_empty() {
        Some((pin, kind))
    } else {
        None
    }
}

/// Checked share link export. Returns an error if the profile carries an active
/// authentication policy (such as a TLS pin) that the share link wire format
/// cannot express.
pub fn export_share_link(p: &Profile) -> Result<String, ShareExportError> {
    if let Some((pin, kind)) = profile_has_active_pin(p) {
        if !matches!(
            p,
            Profile::Vless(_) | Profile::Trojan(_) | Profile::Anytls(_) | Profile::Hysteria2(_)
        ) {
            return Err(ShareExportError::UnsupportedPinProtocol(wire(
                &p.protocol(),
            )));
        }
        if kind != PinKind::Cert {
            return Err(ShareExportError::UnsupportedPinKind {
                protocol: wire(&p.protocol()),
                kind,
            });
        }
        if crate::config_shared::decode_cert_pin_32(pin).is_none() {
            return Err(ShareExportError::InvalidPin {
                protocol: wire(&p.protocol()),
            });
        }
    }

    Ok(match p {
        Profile::Vmess(v) => build_vmess(v),
        Profile::Vless(_) | Profile::Trojan(_) => build_url_based(p),
        Profile::Shadowsocks(s) => build_ss(s),
        Profile::Hysteria2(h) => build_hysteria2(h),
        Profile::Tuic(t) => build_tuic(t),
        Profile::Anytls(a) => build_anytls(a),
        Profile::Naive(n) => build_naive(n),
        Profile::Shadowtls(s) => build_shadowtls(s),
        Profile::Wireguard(w) => build_wireguard(w),
        Profile::Socks(s) => build_socks(s),
        Profile::Http(h) => build_http(h),
        Profile::Custom(_) => String::new(),
    })
}

/// Build a share link from a [`Profile`] (`""` for `custom` or if the export is refused).
pub fn build_share_link(p: &Profile) -> String {
    export_share_link(p).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    const FIXTURES: &str = include_str!("../tests/fixtures/share_parse.json");
    const REFERENCE_FLAT: &str = include_str!("../tests/fixtures/share_reference.json");

    #[test]
    fn every_listed_scheme_is_extracted() {
        for scheme in SHARE_LINK_SCHEMES {
            let uri = format!("{scheme}://user@example.com:443#n");
            assert_eq!(extract_uris(&format!("x {uri}\n")), vec![uri], "{scheme}");
        }
        assert!(extract_uris("https://sub.example.com/s").is_empty());
        assert_eq!(
            extract_uris("https://u:p@proxy.example.com:8080"),
            ["https://u:p@proxy.example.com:8080"]
        );
    }

    /// Branch-coverage parity: an independent flat parse of each URI, fed through
    /// the proven `migrate_profile` upgrade, must equal `parse_share_link` for
    /// every case. The flat reference is independent of the Rust model, so this
    /// pins the parser across every protocol × network × option branch without
    /// circularity.
    #[test]
    fn migrated_flat_reference_equals_parse_for_every_branch() {
        use serde_json::Value;
        let cases: Vec<Value> = serde_json::from_str(REFERENCE_FLAT).unwrap();
        for c in &cases {
            let uri = c["uri"].as_str().unwrap();
            let flat = &c["flat"];
            let got = parse_share_link(uri, None);

            if flat.is_null() {
                assert!(got.is_none(), "expected None for {uri}, got {got:?}");
                continue;
            }
            let mut migrated = flat.clone();
            crate::migrate::migrate_profile(&mut migrated);
            let expected: Profile = serde_json::from_value(migrated)
                .unwrap_or_else(|e| panic!("deserialize migrated flat for {uri}: {e}"));
            let mut want = serde_json::to_value(&expected).unwrap();
            let mut have =
                serde_json::to_value(got.unwrap_or_else(|| panic!("parse None for {uri}")))
                    .unwrap();
            want["meta"]["id"] = Value::String(String::new());
            have["meta"]["id"] = Value::String(String::new());
            assert_eq!(have, want, "parse vs migrated-reference mismatch for {uri}");
        }
        assert_eq!(cases.len(), 54);
    }

    #[test]
    fn parse_matches_reference_for_every_case() {
        let cases: Vec<Value> = serde_json::from_str(FIXTURES).unwrap();
        for c in &cases {
            let uri = c["uri"].as_str().unwrap();
            let expected = &c["profile"];
            let got = parse_share_link(uri, None);

            if expected.is_null() {
                assert!(got.is_none(), "expected None for {uri}, got {got:?}");
                continue;
            }
            let got = got.unwrap_or_else(|| panic!("parser returned None for {uri}"));
            let mut got_v = serde_json::to_value(&got).unwrap();
            got_v["meta"]["id"] = Value::String(String::new()); // normalise the random uid()
            assert_eq!(&got_v, expected, "mismatch for {uri}");
        }
        assert_eq!(cases.len(), 25);
    }

    #[test]
    fn build_then_parse_reaches_a_fixpoint() {
        // build∘parse is idempotent once any lossy fields settle (e.g. the vmess
        // builder intentionally omits allowInsecure, so the FIRST parse may carry
        // a field the builder drops). So assert the fixpoint from the SECOND parse
        // onward: parse→build→parse twice must agree. This pins the builders
        // against the reference-verified parser, and that the re-built URI is
        // stable, without needing build-output fixtures.
        let cases: Vec<Value> = serde_json::from_str(FIXTURES).unwrap();
        let norm = |p: &Profile| {
            let mut v = serde_json::to_value(p).unwrap();
            v["meta"]["id"] = Value::String(String::new());
            v
        };
        let mut checked = 0;
        let mut malformed_pins = 0;
        for c in &cases {
            let uri = c["uri"].as_str().unwrap();
            let Some(first) = parse_share_link(uri, None) else {
                continue;
            };
            let s1 = match export_share_link(&first) {
                Ok(link) => link,
                Err(ShareExportError::InvalidPin { .. }) => {
                    assert!(
                        ["pcs=abc123sha256", "pinSHA256=AA%3DBB", "pcs=pin"]
                            .iter()
                            .any(|marker| uri.contains(marker)),
                        "unexpected unreadable pin for {uri}"
                    );
                    malformed_pins += 1;
                    continue;
                }
                Err(err) => panic!("unexpected export error for {uri}: {err}"),
            };
            assert!(!s1.is_empty(), "empty build for {uri}");
            let second = parse_share_link(&s1, None)
                .unwrap_or_else(|| panic!("re-parse failed for {uri} → {s1}"));
            let s2 = export_share_link(&second)
                .unwrap_or_else(|err| panic!("re-export failed for {uri}: {err}"));
            let third = parse_share_link(&s2, None).unwrap();
            assert_eq!(s1, s2, "build not idempotent for {uri}");
            assert_eq!(norm(&second), norm(&third), "round-trip drift for {uri}");
            checked += 1;
        }
        assert!(
            checked >= 20,
            "expected most cases parseable, got {checked}"
        );
        assert_eq!(malformed_pins, 3);
    }

    #[test]
    fn a_link_never_skips_verification_without_the_pin_it_carries() {
        // The link can't carry a public-key pin, so exporting `allowInsecure` alone
        // would hand the importer a dial with no certificate check at all.
        let mut profile = parse_share_link(
            "vless://11111111-1111-1111-1111-111111111111@e.x:443?security=tls&sni=e.x&pcs=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef&allowInsecure=1",
            None,
        )
        .unwrap();
        profile.tls_mut().unwrap().pcs_kind = crate::mixins::PinKind::Spki;
        assert!(matches!(
            export_share_link(&profile),
            Err(ShareExportError::UnsupportedPinKind { ref protocol, kind: PinKind::Spki }) if protocol == "vless"
        ));
        assert_eq!(build_share_link(&profile), "");
        // A certificate pin still travels with the flag.
        profile.tls_mut().unwrap().pcs_kind = crate::mixins::PinKind::Cert;
        let link = export_share_link(&profile).unwrap();
        assert!(link.contains("allowInsecure=1"), "{link}");
        assert!(
            link.contains("pcs=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"),
            "{link}"
        );
        // An unreadable active pin cannot be dropped to produce a weaker link.
        profile.tls_mut().unwrap().pcs = "not-a-digest".into();
        assert!(matches!(
            export_share_link(&profile),
            Err(ShareExportError::InvalidPin { ref protocol }) if protocol == "vless"
        ));
        assert_eq!(build_share_link(&profile), "");
    }

    #[test]
    fn a_hysteria2_link_never_skips_verification_without_its_pin() {
        let p = parse_share_link(
            "hysteria2://pw@hy.example:443?sni=hy.example&insecure=1&pinSHA256=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            None,
        )
        .unwrap();
        let link = export_share_link(&p).unwrap();
        assert!(link.contains("pinSHA256="), "{link}");
        assert!(link.contains("insecure=1"), "{link}");

        let mut spki = p.clone();
        if let crate::profile::Profile::Hysteria2(h) = &mut spki {
            h.pin_sha256.clear();
            h.tls.pcs = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".into();
            h.tls.pcs_kind = crate::mixins::PinKind::Spki;
        }
        assert!(matches!(
            export_share_link(&spki),
            Err(ShareExportError::UnsupportedPinKind { ref protocol, kind: PinKind::Spki }) if protocol == "hysteria2"
        ));
        assert_eq!(build_share_link(&spki), "");
    }

    #[test]
    fn a_hysteria2_link_carries_a_certificate_pin_from_the_tls_mixin() {
        let mut p = parse_share_link("hysteria2://pw@hy.example:443?sni=hy.example", None).unwrap();
        if let crate::profile::Profile::Hysteria2(h) = &mut p {
            h.tls.pcs = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".into();
        }
        let link = export_share_link(&p).unwrap();
        assert!(
            link.contains(
                "pinSHA256=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
            ),
            "{link}"
        );

        {
            let Profile::Hysteria2(h) = &mut p else {
                unreachable!()
            };
            h.pin_sha256 =
                "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff".into();
            h.tls.pcs_kind = PinKind::LeafCert;
        }
        let link = export_share_link(&p).unwrap();
        assert!(
            link.contains(&format!("pinSHA256={}", "f".repeat(64))),
            "{link}"
        );

        {
            let Profile::Hysteria2(h) = &mut p else {
                unreachable!()
            };
            h.pin_sha256 = "not-a-digest".into();
            h.tls.pcs_kind = PinKind::Cert;
        }
        assert!(matches!(
            export_share_link(&p),
            Err(ShareExportError::InvalidPin { ref protocol }) if protocol == "hysteria2"
        ));
    }

    #[test]
    fn shadowtls_export_refuses_an_active_pin() {
        let mut p = parse_share_link("shadowtls://pw@st.ex:443?version=3", None).unwrap();
        p.tls_mut().unwrap().security = Security::None;
        p.tls_mut().unwrap().pcs =
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".into();
        assert!(matches!(
            export_share_link(&p),
            Err(ShareExportError::UnsupportedPinProtocol(ref protocol)) if protocol == "shadowtls"
        ));
    }

    #[test]
    fn tuic_export_refuses_pinned_profiles_and_preserves_unpinned() {
        let pin = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let mut pinned = parse_share_link(
            "tuic://11111111-1111-1111-1111-111111111111:pw@t.ex:443?sni=t.ex&allow_insecure=1",
            None,
        )
        .unwrap();
        pinned.tls_mut().unwrap().pcs = pin.into();

        for kind in [PinKind::Cert, PinKind::Spki] {
            pinned.tls_mut().unwrap().pcs_kind = kind;
            assert!(matches!(
                export_share_link(&pinned),
                Err(ShareExportError::UnsupportedPinProtocol(ref proto)) if proto == "tuic"
            ));
            assert_eq!(build_share_link(&pinned), "");
        }

        // Without a pin, allow_insecure is preserved.
        let mut unpinned = pinned.clone();
        unpinned.tls_mut().unwrap().pcs.clear();
        let link = export_share_link(&unpinned).unwrap();
        assert!(link.contains("allow_insecure=1"), "{link}");
        let reimported = parse_share_link(&link, None).unwrap();
        assert!(reimported.tls().unwrap().allow_insecure);
    }

    #[test]
    fn naive_export_refuses_pinned_profiles_and_preserves_unpinned() {
        let pin = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let mut pinned =
            parse_share_link("naive+https://u:p@n.ex:443?sni=n.ex&allowInsecure=1", None).unwrap();
        pinned.tls_mut().unwrap().pcs = pin.into();

        for kind in [PinKind::Cert, PinKind::Spki] {
            pinned.tls_mut().unwrap().pcs_kind = kind;
            assert!(matches!(
                export_share_link(&pinned),
                Err(ShareExportError::UnsupportedPinProtocol(ref proto)) if proto == "naive"
            ));
            assert_eq!(build_share_link(&pinned), "");
        }

        // Without a pin, allowInsecure is preserved.
        let mut unpinned = pinned.clone();
        unpinned.tls_mut().unwrap().pcs.clear();
        let link = export_share_link(&unpinned).unwrap();
        assert!(link.contains("allowInsecure=1"), "{link}");
        let reimported = parse_share_link(&link, None).unwrap();
        assert!(reimported.tls().unwrap().allow_insecure);
    }

    #[test]
    fn share_export_accepts_only_whole_certificate_pins() {
        let mut profile = parse_share_link(
            "vless://11111111-1111-1111-1111-111111111111@e.x:443?security=tls&sni=e.x&pcs=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            None,
        )
        .unwrap();
        profile.tls_mut().unwrap().pcs_kind = crate::mixins::PinKind::Spki;
        assert!(matches!(
            export_share_link(&profile),
            Err(ShareExportError::UnsupportedPinKind { ref protocol, kind: PinKind::Spki }) if protocol == "vless"
        ));
        assert_eq!(build_share_link(&profile), "");

        profile.tls_mut().unwrap().pcs_kind = crate::mixins::PinKind::LeafCert;
        assert!(matches!(
            export_share_link(&profile),
            Err(ShareExportError::UnsupportedPinKind { ref protocol, kind: PinKind::LeafCert }) if protocol == "vless"
        ));

        profile.tls_mut().unwrap().pcs_kind = crate::mixins::PinKind::Cert;
        let link = export_share_link(&profile).unwrap();
        assert!(
            link.contains("pcs=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
        );
    }

    #[test]
    fn trojan_and_anytls_refuse_spki_pins() {
        let mut trojan =
            parse_share_link("trojan://pw@tr.ex:443?security=tls&sni=tr.ex", None).unwrap();
        trojan.tls_mut().unwrap().pcs =
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".into();
        trojan.tls_mut().unwrap().pcs_kind = PinKind::Spki;
        assert!(matches!(
            export_share_link(&trojan),
            Err(ShareExportError::UnsupportedPinKind { ref protocol, kind: PinKind::Spki }) if protocol == "trojan"
        ));

        let mut anytls = parse_share_link("anytls://pw@at.ex:443?sni=at.ex", None).unwrap();
        anytls.tls_mut().unwrap().pcs =
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".into();
        anytls.tls_mut().unwrap().pcs_kind = PinKind::Spki;
        assert!(matches!(
            export_share_link(&anytls),
            Err(ShareExportError::UnsupportedPinKind { ref protocol, kind: PinKind::Spki }) if protocol == "anytls"
        ));
    }

    #[test]
    fn protocols_without_pin_wire_support_refuse_export_when_pinned() {
        let pin = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        for uri in [
            "ss://YWVzLTI1Ni1nY206cHc=@s.ex:8388#S",
            "ss://YWVzLTI1Ni1nY206cHc=@s.ex:8388?plugin=v2ray-plugin%3Bmode%3Dwebsocket%3Bhost%3Dcdn.example%3Bpath%3D%2Fws%3Btls#ws",
            "ss://YWVzLTI1Ni1nY206cHc=@s.ex:8388?plugin=v2ray-plugin%3Bmode%3Dquic%3Bhost%3Dq.example#q",
        ] {
            let mut ss = parse_share_link(uri, None).unwrap();
            ss.tls_mut().unwrap().security = Security::Tls;
            ss.tls_mut().unwrap().pcs = pin.into();
            for kind in [PinKind::Cert, PinKind::Spki, PinKind::LeafCert] {
                ss.tls_mut().unwrap().pcs_kind = kind;
                assert_eq!(
                    export_share_link(&ss),
                    Err(ShareExportError::UnsupportedPinProtocol(
                        "shadowsocks".into()
                    )),
                    "failed for {uri} with {kind:?}"
                );
                assert_eq!(build_share_link(&ss), "");
            }
        }

        let unpinned = parse_share_link(
            "ss://YWVzLTI1Ni1nY206cHc=@s.example:8388?plugin=v2ray-plugin%3Bmode%3Dwebsocket%3Bhost%3Dcdn.example%3Bpath%3D%2Fws%3Btls#ws",
            None,
        )
        .unwrap();
        let exported = export_share_link(&unpinned).unwrap();
        assert!(exported.contains("plugin=v2ray-plugin"), "{exported}");
        assert!(exported.contains("mode%3Dwebsocket"), "{exported}");
        assert!(exported.contains("%3Btls"), "{exported}");
        assert!(!exported.contains("pcs="), "{exported}");

        let mut vmess = parse_share_link(
            "vmess://eyJhZGQiOiJleC5jb20iLCJwb3J0IjoiNDQzIiwiaWQiOiIxMTExMTExMS0xMTExLTExMTEtMTExMS0xMTExMTExMTExMTEiLCJuZXQiOiJ0Y3AiLCJzY3kiOiJhdXRvIiwidGxzIjoidGxzIiwidm1lc3NHbG9iYWxQYWRkaW5nIjpmYWxzZSwidm1lc3NBdXRoZW50aWNhdGVkTGVuZ3RoIjpmYWxzZX0=",
            None,
        )
        .unwrap();
        vmess.tls_mut().unwrap().pcs =
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".into();
        assert!(matches!(
            export_share_link(&vmess),
            Err(ShareExportError::UnsupportedPinProtocol(ref proto)) if proto == "vmess"
        ));
    }

    #[test]
    fn extract_multiple_and_b64_wrapped() {
        let text = "vless://a@h:1?type=tcp#x\ntrojan://p@h:2#y\nnoise";
        assert_eq!(extract_uris(text).len(), 2);

        let inner = "vless://a@h:1?type=tcp#x\ntrojan://p@h:2#y";
        let wrapped = b64encode(inner);
        assert_eq!(parse_share_links(&wrapped, None).len(), 2);
    }

    #[test]
    fn fragment_with_spaces_does_not_bleed() {
        let text = "vless://u@a.com:443#🇩🇪 first name\ntrojan://p@b.com:443#🇷🇺 second name";
        let uris = extract_uris(text);
        assert_eq!(uris.len(), 2);
        assert!(uris[0].contains("first name"));
        assert!(uris[1].contains("second name"));
    }

    #[test]
    fn bare_ipv6_vless_host_and_port() {
        let p = parse_share_link(
            "vless://u@2001:db8::4:8443?type=tcp&security=reality&pbk=k#V6",
            None,
        )
        .expect("bare IPv6 host parses");
        let ep = p.endpoint().unwrap();
        assert_eq!(ep.address, "2001:db8::4");
        assert_eq!(ep.port, 8443);
        assert_eq!(p.meta().remarks, "V6");

        let p = parse_share_link("socks5://2001:db8::5#S", None).unwrap();
        assert_eq!(p.endpoint().unwrap().address, "2001:db8::5");
        assert_eq!(p.endpoint().unwrap().port, 1080);
    }

    #[test]
    fn bracketed_ipv6_has_no_brackets_in_address() {
        for uri in [
            "vless://u@[2001:db8::4]:443?type=tcp#a",
            "trojan://p@[2001:db8::4]:443#a",
            "hysteria2://p@[2001:db8::4]:443#a",
            "tuic://u:p@[2001:db8::4]:443#a",
            "anytls://p@[2001:db8::4]:443#a",
            "naive+https://u:p@[2001:db8::4]:443#a",
            "shadowtls://p@[2001:db8::4]:443#a",
            "wireguard://k@[2001:db8::4]:443#a",
            "socks5://[2001:db8::4]:443#a",
            "http://[2001:db8::4]:443#a",
            "ss://YWVzLTI1Ni1nY206cHc@[2001:db8::4]:443#a",
        ] {
            let p = parse_share_link(uri, None).unwrap_or_else(|| panic!("{uri}"));
            let ep = p.endpoint().unwrap();
            assert_eq!(ep.address, "2001:db8::4", "{uri}");
            assert_eq!(ep.port, 443, "{uri}");
        }
    }

    #[test]
    fn ipv6_round_trips_through_build_share_link() {
        for uri in [
            "vless://u@2001:db8::4:8443?type=tcp#a",
            "hysteria2://p@[2001:db8::4]:8443#a",
            "ss://YWVzLTI1Ni1nY206cHc@2001:db8::4:8443#a",
            "wireguard://k@[2001:db8::4]:8443?publickey=x#a",
            "socks5://u:p@[2001:db8::4]:8443#a",
        ] {
            let first = parse_share_link(uri, None).unwrap_or_else(|| panic!("{uri}"));
            let built = build_share_link(&first);
            assert!(built.contains("@[2001:db8::4]:8443"), "{built}");
            let again = parse_share_link(&built, None).unwrap_or_else(|| panic!("{built}"));
            assert_eq!(again.endpoint(), first.endpoint(), "{uri}");
        }
    }

    #[test]
    fn server_description_is_not_part_of_remarks() {
        for uri in [
            "vless://u@h.example:443?type=tcp#Frankfurt%3FserverDescription%3DFast%20node",
            "vless://u@h.example:443?type=tcp#Frankfurt?serverDescription=Fast",
            "ss://YWVzLTI1Ni1nY206cHc@h.example:443#Frankfurt?serverDescription=Fast",
        ] {
            let p = parse_share_link(uri, None).unwrap_or_else(|| panic!("{uri}"));
            assert_eq!(p.meta().remarks, "Frankfurt", "{uri}");
        }
        let p = parse_share_link("vless://u@h.example:443#What?", None).unwrap();
        assert_eq!(p.meta().remarks, "What?");
    }

    #[test]
    fn extract_picks_proxy_schemes_not_plain_urls() {
        let text =
            "http://user:pass@1.2.3.4:8080#proxy vless://u@v.ex:443#V https://example.com/page";
        let uris = extract_uris(text);
        assert!(uris.iter().any(|u| u.starts_with("http://user:")));
        assert!(!uris.iter().any(|u| u == "https://example.com/page"));
        assert!(uris.iter().any(|u| u.starts_with("vless://")));
    }

    fn parse_ss_link(uri: &str) -> Shadowsocks {
        match parse_share_link(uri, None) {
            Some(Profile::Shadowsocks(s)) => s,
            other => panic!("not shadowsocks for {uri}: {other:?}"),
        }
    }

    #[test]
    fn plain_shadowsocks_link_has_no_tls_and_exports_plain() {
        for uri in [
            "ss://YWVzLTI1Ni1nY206cHc=@ss.example:8388#plain",
            "ss://aes-256-gcm:pw@ss.example:8388#plain",
            "ss://YWVzLTI1Ni1nY206cHdAc3MuZXhhbXBsZTo4Mzg4#legacy",
        ] {
            let ss = parse_ss_link(uri);
            assert_eq!(ss.tls.security, Security::None, "{uri}");
            assert_eq!(ss.transport, Transport::default(), "{uri}");

            let link = build_share_link(&Profile::Shadowsocks(ss.clone()));
            assert!(!link.contains("plugin"), "{uri} exported as {link}");
            let again = parse_ss_link(&link);
            assert_eq!(again.tls.security, Security::None, "{link}");
        }
    }

    #[test]
    fn v2ray_plugin_tls_option_alone_turns_on_tls() {
        let with_tls = parse_ss_link(
            "ss://YWVzLTI1Ni1nY206cHc=@ss.example:8388?plugin=v2ray-plugin%3Bmode%3Dwebsocket%3Bhost%3Dcdn.example%3Bpath%3D%2Fws%3Btls#ws-tls",
        );
        assert_eq!(with_tls.tls.security, Security::Tls);
        assert_eq!(with_tls.tls.sni, "cdn.example");
        assert!(matches!(&with_tls.transport, Transport::Ws(w) if w.path == "/ws"));
        let link = build_share_link(&Profile::Shadowsocks(with_tls));
        let plugin = Url::parse(&link)
            .unwrap()
            .query_pairs()
            .find(|(k, _)| k == "plugin")
            .map(|(_, v)| v.into_owned())
            .unwrap_or_else(|| panic!("no plugin in {link}"));
        assert!(plugin.starts_with("v2ray-plugin;"), "{plugin}");
        assert!(plugin.split(';').any(|o| o == "tls"), "{plugin}");

        let without_tls = parse_ss_link(
            "ss://YWVzLTI1Ni1nY206cHc=@ss.example:8388?plugin=v2ray-plugin%3Bmode%3Dwebsocket%3Bhost%3Dcdn.example%3Bpath%3D%2Fws#ws",
        );
        assert_eq!(without_tls.tls.security, Security::None);
        assert!(matches!(&without_tls.transport, Transport::Ws(_)));
        let link = build_share_link(&Profile::Shadowsocks(without_tls));
        let again = parse_ss_link(&link);
        assert_eq!(again.tls.security, Security::None, "{link}");
        assert!(matches!(&again.transport, Transport::Ws(_)), "{link}");

        let obfs = parse_ss_link(
            "ss://YWVzLTI1Ni1nY206cHc=@ss.example:8388?plugin=obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Dcdn.example#obfs",
        );
        assert_eq!(obfs.tls.security, Security::None);
    }

    #[test]
    fn v2ray_plugin_quic_mode_runs_tls_with_the_host_as_sni() {
        let quic = parse_ss_link(
            "ss://YWVzLTI1Ni1nY206cHc=@ss.example:8388?plugin=v2ray-plugin%3Bmode%3Dquic%3Bhost%3Dq.example#quic",
        );
        assert!(matches!(quic.transport, Transport::Quic(_)));
        assert_eq!(quic.tls.security, Security::Tls);
        assert_eq!(quic.tls.sni, "q.example");

        let link = build_share_link(&Profile::Shadowsocks(quic.clone()));
        let again = parse_ss_link(&link);
        assert_eq!(again.transport, quic.transport, "{link}");
        assert_eq!(again.tls.sni, "q.example", "{link}");
    }

    #[test]
    fn absent_security_param_means_no_tls() {
        for uri in [
            "vless://11111111-1111-1111-1111-111111111111@e.example:443?type=tcp#v",
            "trojan://pw@e.example:443?type=tcp#t",
            "http://user:pw@e.example:8080#h",
        ] {
            let p = parse_share_link(uri, None).unwrap();
            assert_eq!(p.tls().unwrap().security, Security::None, "{uri}");
        }
        // vmess:// carries its TLS mode in the JSON `tls` key.
        let vmess = format!(
            "vmess://{}",
            b64encode(
                r#"{"v":"2","ps":"m","add":"e.example","port":"443","id":"11111111-1111-1111-1111-111111111111","aid":"0","net":"tcp"}"#
            )
        );
        let p = parse_share_link(&vmess, None).unwrap();
        assert_eq!(p.tls().unwrap().security, Security::None);
    }

    #[test]
    fn parse_share_links_available_filters_unavailable_protocols() {
        let text = "vless://11111111-1111-1111-1111-111111111111@example.com:443?type=tcp#ok\n\
                    trojan://pw@example.com:443#trojan";
        let all = parse_share_links(text, None);
        assert_eq!(all.len(), 2);

        let filtered = parse_share_links_available(text, None, &[crate::profile::Protocol::Trojan]);
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].protocol(), crate::profile::Protocol::Vless);
    }
}
