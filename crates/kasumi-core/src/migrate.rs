//! Versioned upgrade of the persisted [`AppState`] document.
//!
//! Persistence stays JSON, but the schema evolves: the document carries a
//! `schemaVersion`, and [`MIGRATIONS`] is an ordered list of steps, each lifting
//! the value from version `i` to `i + 1`. On read, every step from the stored
//! version up to [`SCHEMA_VERSION`] runs in sequence (the Room-style ladder), then
//! the version stamp is refreshed. A document already at the current version
//! passes through untouched, so the upgrade is idempotent. Adding a field is
//! usually just a serde default; a step is only needed when the change can't be
//! expressed as a default (renames, regrouping, value reshaping).
//!
//! The very first step (v0 → v1) lifts the original flat profile layout — every
//! meta/endpoint/transport/tls field at the top level, transport keyed by a plain
//! `network` string, compound values stored as CSV/JSON strings — into the nested
//! model with the transport tagged on `kind`.

use serde_json::{Map, Value, json};

use crate::config_shared::split_delimited;

/// A single upgrade step, mutating the whole `AppState` value from one version to
/// the next.
type MigrationStep = fn(&mut Value);

/// The ordered migration ladder. Index `i` lifts version `i` to `i + 1`; append a
/// new step (never reorder or delete) whenever the on-disk schema changes.
const MIGRATIONS: &[MigrationStep] = &[
    migrate_v0_to_v1,
    migrate_v1_to_v2,
    migrate_v2_to_v3,
    migrate_v3_to_v4,
    migrate_v4_to_v5,
    migrate_v5_to_v6,
    migrate_v6_to_v7,
];

/// The schema version the current code writes (the length of the ladder).
pub const SCHEMA_VERSION: u32 = MIGRATIONS.len() as u32;

/// Run every migration step from the document's [stored version](stored_version)
/// up to [`SCHEMA_VERSION`], then stamp the current version. No-op once current.
pub fn migrate_app_state(v: &mut Value) {
    let mut version = stored_version(v).min(MIGRATIONS.len() as u64) as usize;
    while version < MIGRATIONS.len() {
        MIGRATIONS[version](v);
        version += 1;
    }
    if let Some(obj) = v.as_object_mut() {
        obj.insert("schemaVersion".into(), Value::from(SCHEMA_VERSION));
    }
}

/// Upgrade an imported backup the way stored state is upgraded. A backup from a
/// newer schema is refused rather than clamped: the user can update the app
/// first, while reading it here would drop whatever this build doesn't know.
pub fn migrate_backup(v: &mut Value) -> Result<(), String> {
    let version = stored_version(v);
    if version > u64::from(SCHEMA_VERSION) {
        return Err(format!(
            "the backup is from a newer app version (schema {version}, this one reads up \
             to {SCHEMA_VERSION}); update the app to restore it"
        ));
    }
    migrate_app_state(v);
    Ok(())
}

/// The schema a document was written at. Backups never carried `schemaVersion`
/// and a wholesale state replace stored 0, so an unstamped document is dated by
/// the newest field it holds: each marker is a field the step into that version
/// introduced. Pre-versioning data holds none of them.
fn stored_version(v: &Value) -> u64 {
    match v.get("schemaVersion").and_then(Value::as_u64) {
        Some(version) if version > 0 => version,
        _ if v.pointer("/settings/requestIdentity").is_some() => 3,
        _ if v
            .get("subscriptions")
            .and_then(Value::as_array)
            .is_some_and(|subs| subs.iter().any(|s| s.get("manualTitle").is_some())) =>
        {
            2
        }
        _ => 0,
    }
}

/// v0 → v1: nest each profile's field groups and tag its transport on `kind`, and
/// convert subscription intervals from hours to minutes.
fn migrate_v0_to_v1(v: &mut Value) {
    if let Some(arr) = v.get_mut("profiles").and_then(Value::as_array_mut) {
        for p in arr {
            migrate_profile(p);
        }
    }
    // A document carrying the module `version` stamp was written after the UI had
    // already converted it, so multiplying again would turn 6 h into 21600 min.
    let converted = v
        .get("version")
        .and_then(Value::as_str)
        .is_some_and(|version| !version.is_empty());
    if converted {
        return;
    }
    let Some(subs) = v.get_mut("subscriptions").and_then(Value::as_array_mut) else {
        return;
    };
    for sub in subs {
        let Some(interval) = sub.get_mut("interval") else {
            continue;
        };
        if let Some(minutes) = interval.as_i64().and_then(|hours| hours.checked_mul(60)) {
            *interval = Value::from(minutes);
        }
    }
}

/// v1 → v2: a provider title may now rename a subscription, so mark the names the
/// user typed. The UI's default name is the URL's host, which stays replaceable.
fn migrate_v1_to_v2(v: &mut Value) {
    let Some(subs) = v.get_mut("subscriptions").and_then(Value::as_array_mut) else {
        return;
    };
    for sub in subs {
        let Some(obj) = sub.as_object_mut() else {
            continue;
        };
        let remarks = obj
            .get("remarks")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        let url = obj.get("url").and_then(Value::as_str).unwrap_or("");
        let manual = !remarks.is_empty() && remarks != default_sub_name(url);
        obj.insert("manualTitle".into(), Value::Bool(manual));
    }
}

/// v2 → v3: fetches now send Happ's device headers by default. A subscription with
/// a User-Agent the user typed keeps sending what it sent before, so it opts out.
fn migrate_v2_to_v3(v: &mut Value) {
    let Some(subs) = v.get_mut("subscriptions").and_then(Value::as_array_mut) else {
        return;
    };
    for sub in subs {
        let Some(obj) = sub.as_object_mut() else {
            continue;
        };
        let custom_ua = obj
            .get("userAgent")
            .and_then(Value::as_str)
            .is_some_and(|ua| !ua.trim().is_empty());
        if !custom_ua {
            continue;
        }
        let request = obj.entry("request").or_insert_with(|| json!({}));
        if let Some(request) = request.as_object_mut() {
            request.entry("sendHwid").or_insert(Value::Bool(false));
        }
    }
}

/// v3 → v4: Shadowsocks TLS is v2ray-plugin's `tls` option, which rides on the
/// plugin's websocket or QUIC transport. Profiles used to start with TLS on, so a
/// plain or obfs-local profile (TCP transport) carries a TLS that its link never
/// asked for; switch it off.
fn migrate_v3_to_v4(v: &mut Value) {
    let Some(profiles) = v.get_mut("profiles").and_then(Value::as_array_mut) else {
        return;
    };
    for p in profiles {
        if p.get("protocol").and_then(Value::as_str) != Some("shadowsocks") {
            continue;
        }
        let tcp = p
            .get("transport")
            .and_then(|t| t.get("kind"))
            .and_then(Value::as_str)
            .is_none_or(|kind| kind == "tcp");
        if let Some(tls) = p.get_mut("tls").and_then(Value::as_object_mut)
            && tcp
            && tls.get("security").and_then(Value::as_str).unwrap_or("tls") == "tls"
        {
            tls.insert("security".into(), Value::from("none"));
        }
    }
}

/// v4 → v5: sing-box 1.15 drops gVisor from official builds and deprecates
/// `tun.stack` in favour of sing-tun's built-in TCP/IP stack. Drop the
/// obsolete `singboxStack` setting so persisted state matches the schema.
fn migrate_v4_to_v5(v: &mut Value) {
    if let Some(settings) = v.get_mut("settings").and_then(Value::as_object_mut) {
        settings.remove("singboxStack");
    }
}

/// v5 → v6: typed proxy-group targets. `activeId` gains its typed
/// `activeTarget` form. Rules and routes gain `target`/`finalTarget` when
/// their legacy outbound string encodes a proxy group (`group:<id>`); other
/// destinations stay represented by their legacy strings, from which the
/// typed accessor derives them, so configurations without proxy groups keep
/// their previous persisted shape. `proxyGroups` starts empty (the typed
/// deserializer defaults it).
fn migrate_v5_to_v6(v: &mut Value) {
    let Some(obj) = v.as_object_mut() else { return };
    // Destinations that already name a stored profile keep that meaning even
    // when the profile id collides with the reserved encodings (`group:<id>`
    // or the special `active`): v5 builders looked the tag up as a profile
    // first. Collect ids before mutating (flat legacy entries carry a
    // top-level `id`, typed ones `meta.id`).
    let profile_ids: std::collections::HashSet<String> = obj
        .get("profiles")
        .and_then(Value::as_array)
        .map(|profiles| {
            profiles
                .iter()
                .filter_map(|p| {
                    p.get("id")
                        .or_else(|| p.get("meta").and_then(|m| m.get("id")))
                        .and_then(Value::as_str)
                        .map(str::to_owned)
                })
                .collect()
        })
        .unwrap_or_default();
    // The typed target JSON for a legacy tag, or `None` to leave the legacy
    // string authoritative. A v5 document predates proxy groups, so a
    // `group:`-prefixed tag could only ever have named a profile literally;
    // the prefix alone is not a group reference here. Materialize it (and an
    // `active` naming a stored profile) as the typed Profile it always was.
    let typed_for_tag = |tag: &str| -> Option<Value> {
        if (tag == "active" && profile_ids.contains(tag))
            || tag
                .strip_prefix(crate::proxy_group::PROXY_GROUP_TAG_PREFIX)
                .is_some_and(|id| !id.is_empty())
        {
            Some(json!({ "kind": "profile", "id": tag }))
        } else {
            None
        }
    };
    if obj.get("activeTarget").is_none()
        && let Some(id) = obj.get("activeId").and_then(Value::as_str)
        && !id.is_empty()
    {
        obj.insert(
            "activeTarget".into(),
            json!({ "kind": "profile", "id": id }),
        );
    }
    let rule_target = |rule: &mut Value| {
        let Some(rule_obj) = rule.as_object_mut() else {
            return;
        };
        if rule_obj.get("target").is_some() {
            return;
        }
        let tag = rule_obj
            .get("outboundTag")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        if let Some(target) = typed_for_tag(&tag) {
            rule_obj.insert("target".into(), target);
        }
    };
    if let Some(rules) = obj.get_mut("routingRules").and_then(Value::as_array_mut) {
        for rule in rules {
            rule_target(rule);
        }
    }
    if let Some(blocks) = obj.get_mut("ruleBlocks").and_then(Value::as_array_mut) {
        for block in blocks.iter_mut().filter_map(Value::as_object_mut) {
            if let Some(rules) = block.get_mut("rules").and_then(Value::as_array_mut) {
                for rule in rules {
                    rule_target(rule);
                }
            }
        }
    }
    if let Some(routes) = obj.get_mut("routes").and_then(Value::as_array_mut) {
        for route in routes.iter_mut().filter_map(Value::as_object_mut) {
            if route.get("finalTarget").is_some() {
                continue;
            }
            let tag = route
                .get("finalOutbound")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            if let Some(target) = typed_for_tag(&tag) {
                route.insert("finalTarget".into(), target);
            }
        }
    }
}

/// Fold one legacy single source id into its list form, dropping empties and
/// repeats while keeping order.
fn fold_source_ids(membership: &mut Map<String, Value>, single: &str, list: &str) {
    let plural: Vec<Value> = membership
        .remove(list)
        .and_then(|value| value.as_array().cloned())
        .unwrap_or_default();
    // The declared legacy singular source is authoritative: a hand-edited or
    // partially migrated document may carry both, and the old build only read
    // the singular one.
    let mut ids = match membership.remove(single) {
        Some(Value::String(id)) => vec![Value::String(id)],
        Some(Value::Array(more)) => more,
        _ => plural,
    };
    let mut seen = std::collections::HashSet::new();
    ids.retain(|id| {
        id.as_str()
            .is_some_and(|id| !id.is_empty() && seen.insert(id.to_string()))
    });
    if !ids.is_empty() {
        membership.insert(list.into(), Value::Array(ids));
    }
}

/// v6 → v7: a proxy group's membership can read several folders and/or
/// subscriptions under one shared filter. A single-source group keeps its
/// kind and its source as the one element of the new list; its members and
/// Manual selection are not touched, so an old state or backup restores
/// intact.
fn migrate_v6_to_v7(v: &mut Value) {
    let Some(groups) = v.get_mut("proxyGroups").and_then(Value::as_array_mut) else {
        return;
    };
    for membership in groups
        .iter_mut()
        .filter_map(|group| group.get_mut("membership"))
        .filter_map(Value::as_object_mut)
    {
        match membership.get("kind").and_then(Value::as_str).unwrap_or("") {
            "folder" => fold_source_ids(membership, "folderId", "folderIds"),
            "subscription" => fold_source_ids(membership, "subId", "subIds"),
            _ => {}
        }
    }
}

/// The name the UI gives a subscription the user left unnamed (`hostOf`).
fn default_sub_name(url: &str) -> String {
    let url = url.trim();
    url::Url::parse(url)
        .ok()
        .and_then(|u| u.host_str().filter(|h| !h.is_empty()).map(str::to_owned))
        .unwrap_or_else(|| url.to_owned())
}

const META_KEYS: &[&str] = &["id", "remarks", "groupId", "subId", "coreType"];
const ENDPOINT_KEYS: &[&str] = &["address", "port"];
const TRANSPORT_KEYS: &[&str] = &[
    "network",
    "headerType",
    "host",
    "path",
    "wsEarlyData",
    "wsEarlyDataHeader",
    "wsHeartbeatPeriod",
    "wsHeaders",
    "acceptProxyProtocol",
    "serviceName",
    "authority",
    "grpcMode",
    "grpcIdleTimeout",
    "grpcHealthCheckTimeout",
    "grpcPingTimeout",
    "grpcPermitWithoutStream",
    "grpcInitialWindowsSize",
    "userAgent",
    "xhttpMode",
    "xhttpExtra",
    "kcpSeed",
    "kcpMtu",
    "kcpTti",
    "kcpUplink",
    "kcpDownlink",
    "kcpCwndMultiplier",
    "kcpMaxSendingWindow",
];
const TLS_KEYS: &[&str] = &[
    "security",
    "sni",
    "disableSni",
    "fingerprint",
    "alpn",
    "allowInsecure",
    "tlsMinVersion",
    "tlsMaxVersion",
    "tlsCipherSuites",
    "tlsCurvePreferences",
    "cert",
    "disableSystemRoot",
    "rejectUnknownSni",
    "enableSessionResumption",
    "publicKey",
    "shortId",
    "spiderX",
    "ech",
    "vcn",
    "pcs",
    "pqv",
];

fn has_transport(protocol: &str) -> bool {
    matches!(protocol, "vless" | "vmess" | "trojan" | "shadowsocks")
}

fn has_tls(protocol: &str) -> bool {
    matches!(
        protocol,
        "vless"
            | "vmess"
            | "trojan"
            | "shadowsocks"
            | "http"
            | "hysteria2"
            | "tuic"
            | "anytls"
            | "naive"
            | "shadowtls"
    )
}

/// Upgrade a single persisted profile in place (the v0 → v1 per-profile worker).
pub fn migrate_profile(v: &mut Value) {
    let Some(protocol) = v
        .get("protocol")
        .and_then(Value::as_str)
        .map(str::to_string)
    else {
        return;
    };
    let is_flat = v.get("meta").is_none() && v.get("id").is_some();
    if is_flat {
        flatten_to_nested(v, &protocol);
        return;
    }
    // Already nested, but an intermediate build may have left the transport keyed
    // on `network` rather than tagged on `kind`; tag it if so.
    if let Some(t) = v.get("transport")
        && t.is_object()
        && t.get("kind").is_none()
        && t.get("network").is_some()
        && let Some(Value::Object(map)) = v.get_mut("transport").map(Value::take)
    {
        v["transport"] = nest_transport(&map);
    }
}

fn flatten_to_nested(v: &mut Value, protocol: &str) {
    let Some(obj) = v.as_object_mut() else { return };

    let mut meta = take_group(obj, META_KEYS);
    fix_meta(&mut meta);
    obj.insert("meta".into(), Value::Object(meta));

    if protocol != "custom" {
        let endpoint = take_group(obj, ENDPOINT_KEYS);
        obj.insert("endpoint".into(), Value::Object(endpoint));
    }

    if has_transport(protocol) {
        // `muxEnabled` is now a protocol field, so it stays on the profile.
        let flat_t = take_group(obj, TRANSPORT_KEYS);
        obj.insert("transport".into(), nest_transport(&flat_t));
        obj.entry("muxEnabled").or_insert(Value::Bool(false));
    }

    if has_tls(protocol) {
        let mut tls = take_group(obj, TLS_KEYS);
        fix_tls(&mut tls);
        obj.insert("tls".into(), Value::Object(tls));
    }

    if protocol == "wireguard"
        && let Some(r) = obj.get_mut("reserved")
    {
        *r = reserved_to_bytes(r);
    }
}

/// Pull the listed keys out of `obj` into a fresh map (absent keys are skipped,
/// leaving the deserializer to fill their defaults).
fn take_group(obj: &mut Map<String, Value>, keys: &[&str]) -> Map<String, Value> {
    let mut out = Map::new();
    for k in keys {
        if let Some(val) = obj.remove(*k) {
            out.insert((*k).to_string(), val);
        }
    }
    out
}

fn fix_meta(meta: &mut Map<String, Value>) {
    // `coreType` was a string with a `"global"` sentinel; it is now nullable.
    match meta.get("coreType").and_then(Value::as_str) {
        Some("xray") | Some("sing-box") => {}
        _ => {
            meta.insert("coreType".into(), Value::Null);
        }
    }
}

fn fix_tls(tls: &mut Map<String, Value>) {
    for k in ["alpn", "tlsCipherSuites", "tlsCurvePreferences"] {
        if let Some(v) = tls.get(k) {
            let arr = csv_to_array(v);
            tls.insert(k.into(), arr);
        }
    }
}

/// CSV/newline string → array of trimmed non-empty parts. An existing array is
/// kept. Accepts both comma and newline separators (one value per line too).
fn csv_to_array(v: &Value) -> Value {
    match v {
        Value::String(s) => {
            Value::Array(split_delimited(s).into_iter().map(Value::String).collect())
        }
        other => other.clone(),
    }
}

/// `"0,0,0"` (or one per line) → `[0, 0, 0]`. An existing array is kept.
fn reserved_to_bytes(v: &Value) -> Value {
    match v {
        Value::String(s) => Value::Array(
            split_delimited(s)
                .iter()
                .filter_map(|x| x.parse::<u8>().ok())
                .map(Value::from)
                .collect(),
        ),
        other => other.clone(),
    }
}

/// Build a header map from the old `wsHeaders` JSON-string (string values only).
fn ws_headers(flat: &Map<String, Value>) -> Value {
    let raw = flat.get("wsHeaders").and_then(Value::as_str).unwrap_or("");
    if raw.trim().is_empty() {
        return json!({});
    }
    match serde_json::from_str::<Value>(raw) {
        Ok(Value::Object(o)) => {
            Value::Object(o.into_iter().filter(|(_, v)| v.is_string()).collect())
        }
        _ => json!({}),
    }
}

/// The first key whose value is a non-empty string, as an owned `Value`.
fn first_nonempty(flat: &Map<String, Value>, keys: &[&str]) -> Option<Value> {
    keys.iter()
        .filter_map(|k| flat.get(*k))
        .find(|v| v.as_str().is_some_and(|s| !s.is_empty()))
        .cloned()
}

/// Turn a flat transport map (keyed on `network`) into the tagged-union shape.
fn nest_transport(flat: &Map<String, Value>) -> Value {
    let net = flat.get("network").and_then(Value::as_str).unwrap_or("tcp");
    let mut o = Map::new();
    let put = |o: &mut Map<String, Value>, k: &str, src: &str| {
        if let Some(v) = flat.get(src) {
            o.insert(k.to_string(), v.clone());
        }
    };
    match net {
        "ws" => {
            o.insert("kind".into(), "ws".into());
            put(&mut o, "host", "host");
            put(&mut o, "path", "path");
            put(&mut o, "earlyData", "wsEarlyData");
            put(&mut o, "earlyDataHeader", "wsEarlyDataHeader");
            put(&mut o, "heartbeatPeriod", "wsHeartbeatPeriod");
            o.insert("headers".into(), ws_headers(flat));
            put(&mut o, "acceptProxyProtocol", "acceptProxyProtocol");
        }
        "grpc" => {
            o.insert("kind".into(), "grpc".into());
            // The host/path fallbacks become the canonical serviceName/authority.
            if let Some(v) = first_nonempty(flat, &["serviceName", "path"]) {
                o.insert("serviceName".into(), v);
            }
            if let Some(v) = first_nonempty(flat, &["authority", "host"]) {
                o.insert("authority".into(), v);
            }
            put(&mut o, "mode", "grpcMode");
            put(&mut o, "idleTimeout", "grpcIdleTimeout");
            put(&mut o, "healthCheckTimeout", "grpcHealthCheckTimeout");
            put(&mut o, "pingTimeout", "grpcPingTimeout");
            put(&mut o, "permitWithoutStream", "grpcPermitWithoutStream");
            put(&mut o, "initialWindowSize", "grpcInitialWindowsSize");
            put(&mut o, "userAgent", "userAgent");
        }
        "h2" => {
            o.insert("kind".into(), "h2".into());
            put(&mut o, "host", "host");
            put(&mut o, "path", "path");
            put(&mut o, "idleTimeout", "grpcIdleTimeout");
            put(&mut o, "pingTimeout", "grpcPingTimeout");
        }
        "httpupgrade" => {
            o.insert("kind".into(), "httpupgrade".into());
            put(&mut o, "host", "host");
            put(&mut o, "path", "path");
            put(&mut o, "earlyData", "wsEarlyData");
            o.insert("headers".into(), ws_headers(flat));
            put(&mut o, "acceptProxyProtocol", "acceptProxyProtocol");
        }
        "xhttp" => {
            o.insert("kind".into(), "xhttp".into());
            put(&mut o, "host", "host");
            put(&mut o, "path", "path");
            put(&mut o, "mode", "xhttpMode");
            put(&mut o, "extra", "xhttpExtra");
        }
        "kcp" => {
            o.insert("kind".into(), "kcp".into());
            put(&mut o, "headerType", "headerType");
            put(&mut o, "seed", "kcpSeed");
            put(&mut o, "mtu", "kcpMtu");
            put(&mut o, "tti", "kcpTti");
            put(&mut o, "uplink", "kcpUplink");
            put(&mut o, "downlink", "kcpDownlink");
            put(&mut o, "cwndMultiplier", "kcpCwndMultiplier");
            put(&mut o, "maxSendingWindow", "kcpMaxSendingWindow");
        }
        "quic" => {
            o.insert("kind".into(), "quic".into());
            put(&mut o, "headerType", "headerType");
        }
        _ => {
            o.insert("kind".into(), "tcp".into());
            put(&mut o, "headerType", "headerType");
            put(&mut o, "host", "host");
            put(&mut o, "path", "path");
        }
    }
    Value::Object(o)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::Profile;
    use crate::share::parse_share_link;

    /// A migrated profile must equal the same profile parsed straight from its
    /// share link (ids normalised) — proving the upgrade lands on the live shape.
    fn assert_migrates_like(flat: Value, uri: &str) {
        let mut v = flat;
        migrate_profile(&mut v);
        let migrated: Profile =
            serde_json::from_value(v).unwrap_or_else(|e| panic!("deserialize after migrate: {e}"));
        let parsed = parse_share_link(uri, None).unwrap();
        let mut a = serde_json::to_value(&migrated).unwrap();
        let mut b = serde_json::to_value(&parsed).unwrap();
        a["meta"]["id"] = Value::String(String::new());
        b["meta"]["id"] = Value::String(String::new());
        assert_eq!(a, b);
    }

    #[test]
    fn flat_vless_ws_upgrades_to_nested_tagged_transport() {
        let flat = json!({
            "protocol": "vless",
            "id": "x", "remarks": "Home", "groupId": "g-main", "subId": null,
            "coreType": "global",
            "address": "ex.com", "port": 443,
            "network": "ws", "headerType": "none", "host": "cdn.ex.com", "path": "/ws",
            "wsEarlyData": 2048, "wsEarlyDataHeader": "Sec-WebSocket-Protocol",
            "wsHeartbeatPeriod": 0, "wsHeaders": "", "acceptProxyProtocol": false,
            "serviceName": "", "authority": "", "grpcMode": "", "grpcIdleTimeout": 0,
            "grpcHealthCheckTimeout": 0, "grpcPingTimeout": 0, "grpcPermitWithoutStream": false,
            "grpcInitialWindowsSize": 0, "userAgent": "", "xhttpMode": "", "xhttpExtra": "",
            "kcpSeed": "", "kcpMtu": 0, "kcpTti": 0, "kcpUplink": 0, "kcpDownlink": 0,
            "kcpCwndMultiplier": 0, "kcpMaxSendingWindow": 0, "muxEnabled": false,
            "security": "reality", "sni": "ex.com", "fingerprint": "chrome",
            "alpn": "h2,http/1.1", "publicKey": "PK", "shortId": "ab",
            "uuid": "11111111-1111-1111-1111-111111111111", "flow": "", "encryption": "none",
            "packetEncoding": ""
        });
        let mut v = flat;
        migrate_profile(&mut v);
        // Coarse structural checks.
        assert!(v["meta"].is_object());
        assert!(v["meta"]["coreType"].is_null(), "global → null");
        assert!(v["meta"].get("ping").is_none(), "ping dropped");
        assert_eq!(v["transport"]["kind"], "ws");
        assert_eq!(v["transport"]["earlyData"], 2048);
        assert!(v["transport"].get("network").is_none());
        assert_eq!(v["tls"]["alpn"], json!(["h2", "http/1.1"]));
        assert!(v.get("network").is_none(), "flat keys consumed");
        // And it deserializes into a Profile.
        let p: Profile = serde_json::from_value(v).unwrap();
        assert_eq!(p.protocol(), crate::profile::Protocol::Vless);
        assert!(!p.mux_enabled());
    }

    #[test]
    fn flat_grpc_folds_fallbacks() {
        // serviceName/authority empty but path/host set → folded canonical fields.
        let flat = json!({
            "protocol": "trojan",
            "id": "x", "remarks": "G", "groupId": "g-main",
            "address": "ex.com", "port": 443,
            "network": "grpc", "host": "auth.ex", "path": "svc",
            "serviceName": "", "authority": "", "grpcMode": "multi",
            "security": "tls", "password": "pw"
        });
        let mut v = flat;
        migrate_profile(&mut v);
        assert_eq!(v["transport"]["kind"], "grpc");
        assert_eq!(v["transport"]["serviceName"], "svc");
        assert_eq!(v["transport"]["authority"], "auth.ex");
        assert_eq!(v["transport"]["mode"], "multi");
        let _: Profile = serde_json::from_value(v).unwrap();
    }

    #[test]
    fn flat_wireguard_reserved_csv_to_bytes() {
        let flat = json!({
            "protocol": "wireguard",
            "id": "w", "remarks": "W", "groupId": "g-main",
            "address": "ex.com", "port": 51820,
            "secretKey": "sk", "peerPublicKey": "pk", "reserved": "1,2,3",
            "localAddress": "172.16.0.2/32", "mtu": 1420
        });
        let mut v = flat;
        migrate_profile(&mut v);
        assert_eq!(v["reserved"], json!([1, 2, 3]));
        assert!(v["meta"].is_object());
        let p: Profile = serde_json::from_value(v).unwrap();
        let Profile::Wireguard(w) = p else { panic!() };
        assert_eq!(w.reserved, vec![1, 2, 3]);
    }

    #[test]
    fn migrating_current_shape_is_a_noop() {
        // A profile already in the live shape survives migration unchanged.
        let parsed =
            parse_share_link("vless://u@ex.com:443?type=ws&host=h&path=%2Fw", None).unwrap();
        let nested = serde_json::to_value(&parsed).unwrap();
        let mut v = nested.clone();
        migrate_profile(&mut v);
        assert_eq!(v, nested);
    }

    #[test]
    fn app_state_ladder_runs_and_stamps_version() {
        // A versionless (v0) document gets its profiles nested and is stamped.
        let mut doc = json!({
            "activeId": null,
            "profiles": [{
                "protocol": "vless",
                "id": "x", "remarks": "H", "groupId": "g-main",
                "address": "ex.com", "port": 443,
                "network": "ws", "host": "h", "path": "/w",
                "security": "tls", "uuid": "u"
            }]
        });
        migrate_app_state(&mut doc);
        assert_eq!(SCHEMA_VERSION, 7);
        assert_eq!(doc["schemaVersion"], json!(SCHEMA_VERSION));
        assert_eq!(doc["profiles"][0]["transport"]["kind"], "ws");
        assert!(doc["profiles"][0]["meta"].is_object());

        // Re-running is a no-op (already current).
        let again = doc.clone();
        migrate_app_state(&mut doc);
        assert_eq!(doc, again);
    }

    fn v1_doc(subs: Value) -> Value {
        json!({ "schemaVersion": 1, "profiles": [], "subscriptions": subs })
    }

    #[test]
    fn v1_to_v2_marks_user_titles_manual() {
        let mut doc = v1_doc(json!([
            { "id": "a", "remarks": "My VPN", "url": "https://sub.example.org/s/1" },
            { "id": "b", "remarks": " sub.example.org ", "url": "https://sub.example.org/s/2" },
            { "id": "c", "remarks": "", "url": "https://sub.example.org/s/3" },
        ]));
        migrate_app_state(&mut doc);
        assert_eq!(doc["schemaVersion"], json!(SCHEMA_VERSION));
        let manual: Vec<&Value> = doc["subscriptions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| &s["manualTitle"])
            .collect();
        assert_eq!(manual, [&json!(true), &json!(false), &json!(false)]);
    }

    #[test]
    fn v1_to_v2_host_default_title_is_not_manual() {
        // The UI names an unnamed subscription after its host, or the raw text when
        // the URL does not parse.
        let mut doc = v1_doc(json!([
            { "id": "a", "remarks": "[2001:db8::1]", "url": "http://[2001:db8::1]:8080/s" },
            { "id": "b", "remarks": "not a url", "url": " not a url " },
        ]));
        migrate_app_state(&mut doc);
        assert_eq!(doc["subscriptions"][0]["manualTitle"], json!(false));
        assert_eq!(doc["subscriptions"][1]["manualTitle"], json!(false));
    }

    #[test]
    fn v2_to_v3_custom_user_agent_keeps_device_headers_off() {
        let mut doc = json!({ "schemaVersion": 2, "profiles": [], "subscriptions": [
            { "id": "a", "userAgent": "" },
            { "id": "b", "userAgent": "v2rayNG/1.10.16" },
            { "id": "c" },
        ] });
        migrate_app_state(&mut doc);
        let subs = &doc["subscriptions"];
        assert!(subs[0].get("request").is_none());
        assert_eq!(subs[1]["request"], json!({ "sendHwid": false }));
        assert!(subs[2].get("request").is_none());
        let sub: crate::state::Subscription = serde_json::from_value(json!({
            "id": "b", "remarks": "", "url": "", "enabled": true, "autoUpdate": false,
            "interval": 60, "allowInsecure": false, "userAgent": "x", "filter": "",
            "lastUpdated": "", "count": 0, "request": subs[1]["request"].clone(),
        }))
        .unwrap();
        assert_eq!(sub.request.send_hwid, Some(false));
    }

    /// A provider-renamed subscription with a custom User-Agent that inherits the
    /// device headers: every v1 → v3 step would change it.
    fn current_sub() -> Value {
        json!({ "id": "a", "remarks": "Provider Title", "url": "https://sub.example.org/s/1",
                "userAgent": "v2rayNG/1.10.16", "manualTitle": false })
    }

    #[test]
    fn unstamped_current_document_is_not_migrated_again() {
        let settings = serde_json::to_value(crate::state::AdvancedSettings::default()).unwrap();
        for stamp in [None, Some(json!(0))] {
            let mut doc = json!({ "profiles": [], "subscriptions": [current_sub()],
                                  "settings": settings.clone() });
            if let Some(stamp) = &stamp {
                doc["schemaVersion"] = stamp.clone();
            }
            migrate_app_state(&mut doc);
            assert_eq!(doc["schemaVersion"], json!(SCHEMA_VERSION), "{stamp:?}");
            assert_eq!(doc["subscriptions"][0], current_sub(), "{stamp:?}");
        }
    }

    #[test]
    fn unstamped_v2_document_runs_only_the_later_steps() {
        let mut doc = json!({ "profiles": [], "subscriptions": [current_sub()], "settings": {} });
        migrate_app_state(&mut doc);
        let sub = &doc["subscriptions"][0];
        assert_eq!(sub["manualTitle"], json!(false));
        assert_eq!(sub["request"], json!({ "sendHwid": false }));
    }

    fn intervals(doc: &Value) -> Vec<Value> {
        doc["subscriptions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s["interval"].clone())
            .collect()
    }

    #[test]
    fn v0_to_v1_converts_hour_intervals_to_minutes() {
        let mut doc = json!({ "profiles": [], "subscriptions": [
            { "id": "a", "interval": 6 },
            { "id": "b", "interval": 0 },
            { "id": "c" },
            { "id": "d", "interval": "6" },
        ] });
        migrate_app_state(&mut doc);
        assert_eq!(
            intervals(&doc),
            [json!(360), json!(0), Value::Null, json!("6")]
        );

        // Already stamped: the ladder starts past v0, so a second pass is a no-op.
        let again = doc.clone();
        migrate_app_state(&mut doc);
        assert_eq!(doc, again);
    }

    #[test]
    fn versioned_document_keeps_its_minute_intervals() {
        // The UI converted and stamped `version` before schemaVersion existed.
        let mut doc = json!({ "version": "v0.3.2", "profiles": [],
                              "subscriptions": [{ "id": "a", "interval": 360 }] });
        migrate_app_state(&mut doc);
        assert_eq!(intervals(&doc), [json!(360)]);
        // An empty stamp is as good as none.
        let mut doc = json!({ "version": "", "profiles": [],
                              "subscriptions": [{ "id": "a", "interval": 6 }] });
        migrate_app_state(&mut doc);
        assert_eq!(intervals(&doc), [json!(360)]);
    }

    #[test]
    fn stamped_document_without_a_module_version_keeps_its_intervals() {
        let mut doc = json!({ "schemaVersion": 1, "profiles": [],
                              "subscriptions": [{ "id": "a", "interval": 360 }] });
        migrate_app_state(&mut doc);
        assert_eq!(intervals(&doc), [json!(360)]);
    }

    #[test]
    fn v3_to_v4_drops_tls_from_shadowsocks_without_a_plugin_transport() {
        let ss = |id: &str, transport: Value, security: &str| {
            json!({
                "protocol": "shadowsocks",
                "meta": { "id": id, "remarks": id, "groupId": "g-main" },
                "endpoint": { "address": "ss.example", "port": 8388 },
                "transport": transport,
                "tls": { "security": security, "sni": "cdn.example" },
                "password": "pw", "method": "aes-256-gcm"
            })
        };
        let mut doc = json!({ "schemaVersion": 3, "subscriptions": [], "profiles": [
            ss("plain", json!({ "kind": "tcp", "headerType": "none" }), "tls"),
            ss("obfs", json!({ "kind": "tcp", "headerType": "http", "host": "o.example" }), "tls"),
            ss("ws-tls", json!({ "kind": "ws", "host": "cdn.example", "path": "/ws" }), "tls"),
            ss("quic-tls", json!({ "kind": "quic" }), "tls"),
            ss("ws", json!({ "kind": "ws", "path": "/ws" }), "none"),
            {
                "protocol": "trojan",
                "meta": { "id": "trojan", "remarks": "t", "groupId": "g-main" },
                "endpoint": { "address": "t.example", "port": 443 },
                "transport": { "kind": "tcp" },
                "tls": { "security": "tls" },
                "password": "pw"
            },
        ] });
        migrate_app_state(&mut doc);
        let security: Vec<&str> = doc["profiles"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p["tls"]["security"].as_str().unwrap())
            .collect();
        assert_eq!(security, ["none", "none", "tls", "tls", "none", "tls"]);
        assert_eq!(doc["profiles"][0]["tls"]["sni"], "cdn.example");

        let profiles: Vec<Profile> = serde_json::from_value(doc["profiles"].clone()).unwrap();
        let Profile::Shadowsocks(plain) = &profiles[0] else {
            panic!("not shadowsocks")
        };
        assert!(!crate::share::build_share_link(&profiles[0]).contains("plugin"));
        assert_eq!(plain.tls.security, crate::enums::Security::None);
    }

    #[test]
    fn nested_but_network_keyed_transport_gets_tagged() {
        // An intermediate build can leave a profile nested (has `meta`) yet with
        // its transport keyed on `network` instead of tagged on `kind`. The
        // per-profile worker must re-tag it without touching the rest.
        let mut v = json!({
            "protocol": "vless",
            "meta": { "id": "x", "remarks": "H", "groupId": "g-main" },
            "endpoint": { "address": "ex.com", "port": 443 },
            "transport": { "network": "ws", "host": "h", "path": "/w" },
            "tls": { "security": "tls" },
            "uuid": "u"
        });
        migrate_profile(&mut v);
        assert_eq!(v["transport"]["kind"], "ws");
        assert_eq!(v["transport"]["host"], "h");
        assert!(v["transport"].get("network").is_none(), "network re-tagged");
        let p: Profile = serde_json::from_value(v).unwrap();
        assert_eq!(p.transport().unwrap().network(), crate::enums::Network::Ws);
    }

    #[test]
    fn future_schema_version_clamps_and_skips_steps() {
        // A document claiming a version beyond the ladder is clamped: no step runs
        // (so a flat profile stays flat), but the stamp is normalised back down.
        let mut doc = json!({
            "schemaVersion": 99,
            "profiles": [{
                "protocol": "vless",
                "id": "x", "remarks": "H", "groupId": "g-main",
                "address": "ex.com", "port": 443,
                "network": "ws", "host": "h", "path": "/w",
                "security": "tls", "uuid": "u"
            }]
        });
        migrate_app_state(&mut doc);
        assert_eq!(doc["schemaVersion"], json!(SCHEMA_VERSION));
        assert!(
            doc["profiles"][0].get("meta").is_none(),
            "no migration step should have run"
        );
        assert_eq!(doc["profiles"][0]["network"], "ws");
    }

    #[test]
    fn v4_to_v5_drops_obsolete_singbox_stack() {
        for legacy in ["gvisor", "mixed", "system", "auto"] {
            let mut doc = json!({
                "schemaVersion": 4,
                "settings": { "singboxStack": legacy, "tunMtu": 9000 },
            });
            migrate_app_state(&mut doc);
            assert_eq!(doc["schemaVersion"], json!(SCHEMA_VERSION));
            assert!(doc["settings"].get("singboxStack").is_none(), "{legacy}");
            assert_eq!(doc["settings"]["tunMtu"], json!(9000));
        }
    }

    #[test]
    fn v5_to_v6_migrates_active_and_group_targets() {
        let mut doc = serde_json::to_value(crate::state::default_app_state()).unwrap();
        doc["schemaVersion"] = json!(5);
        doc["activeId"] = json!("p1");
        doc["routingRules"] = json!([
            { "id": "r1", "remarks": "", "enabled": true, "outboundTag": "group:pg1" },
            { "id": "r2", "remarks": "", "enabled": true, "outboundTag": "p1" },
            { "id": "r3", "remarks": "", "enabled": true, "outboundTag": "direct" },
        ]);
        doc["routes"] = json!([
            { "id": "route-default", "name": "Default", "finalOutbound": "group:pg2" },
            { "id": "work", "name": "Work", "finalOutbound": "direct" },
        ]);
        migrate_app_state(&mut doc);
        assert_eq!(doc["schemaVersion"], json!(SCHEMA_VERSION));
        assert_eq!(
            doc["activeTarget"],
            json!({ "kind": "profile", "id": "p1" })
        );
        // v5 had no proxy groups: a `group:` tag named a profile literally.
        assert_eq!(
            doc["routingRules"][0]["target"],
            json!({ "kind": "profile", "id": "group:pg1" })
        );
        assert!(doc["routingRules"][1].get("target").is_none());
        assert_eq!(
            doc["routes"][0]["finalTarget"],
            json!({ "kind": "profile", "id": "group:pg2" })
        );
        assert!(doc["routes"][1].get("finalTarget").is_none());

        let state: crate::state::AppState = serde_json::from_value(doc).unwrap();
        assert_eq!(
            state.active_target,
            Some(crate::proxy_group::ActiveTarget::profile("p1"))
        );
        assert_eq!(
            state.routing_rules[0].route_target(),
            crate::proxy_group::RouteTarget::profile("group:pg1")
        );
        assert_eq!(
            state.routing_rules[1].route_target(),
            crate::proxy_group::RouteTarget::profile("p1")
        );
        assert_eq!(state.proxy_groups.len(), 0);
    }

    #[test]
    fn v6_to_v7_folds_single_source_membership_into_the_multi_source_model() {
        let mut doc = serde_json::to_value(crate::state::default_app_state()).unwrap();
        doc["schemaVersion"] = json!(6);
        doc["proxyGroups"] = json!([
            {
                "id": "pg-f", "name": "F", "engine": "xray", "mode": "manual",
                "membership": { "kind": "folder", "folderId": "g-main", "filter": "NL" },
                "members": [], "selectedMemberKey": "k1"
            },
            {
                "id": "pg-s", "name": "S", "engine": "sing-box", "mode": "manual",
                "membership": { "kind": "subscription", "subId": "s1" },
                "members": [], "selectedMemberKey": null
            },
            {
                "id": "pg-e", "name": "E", "engine": "xray", "mode": "manual",
                "membership": { "kind": "explicit" },
                "members": [], "selectedMemberKey": null
            }
        ]);
        migrate_app_state(&mut doc);
        assert_eq!(
            doc["proxyGroups"][0]["membership"],
            json!({
                "kind": "folder", "folderIds": ["g-main"], "filter": "NL"
            })
        );
        assert_eq!(
            doc["proxyGroups"][1]["membership"],
            json!({
                "kind": "subscription", "subIds": ["s1"]
            })
        );
        assert_eq!(
            doc["proxyGroups"][2]["membership"],
            json!({ "kind": "explicit" })
        );
        let state: crate::state::AppState = serde_json::from_value(doc).unwrap();
        // Members and the Manual selection are untouched by the reshape.
        assert_eq!(
            state.proxy_groups[0].selected_member_key.as_deref(),
            Some("k1")
        );
    }

    #[test]
    fn v6_to_v7_prefers_the_legacy_singular_source_over_a_plural_list() {
        let mut doc = serde_json::to_value(crate::state::default_app_state()).unwrap();
        doc["schemaVersion"] = json!(6);
        doc["proxyGroups"] = json!([
            {
                "id": "pg-f", "name": "F", "engine": "xray", "mode": "manual",
                "membership": {
                    "kind": "folder", "folderId": "g-main",
                    "folderIds": ["g-extra", "g-main"]
                },
                "members": [], "selectedMemberKey": null
            },
            {
                "id": "pg-s", "name": "S", "engine": "xray", "mode": "manual",
                "membership": {
                    "kind": "subscription", "subId": "s1", "subIds": ["s2"]
                },
                "members": [], "selectedMemberKey": null
            }
        ]);
        migrate_app_state(&mut doc);
        assert_eq!(
            doc["proxyGroups"][0]["membership"],
            json!({ "kind": "folder", "folderIds": ["g-main"] })
        );
        assert_eq!(
            doc["proxyGroups"][1]["membership"],
            json!({ "kind": "subscription", "subIds": ["s1"] })
        );
    }

    #[test]
    fn flat_matches_share_parsed_equivalent() {
        // Trojan over tcp with http obfs header.
        assert_migrates_like(
            json!({
                "protocol": "trojan",
                "id": "x", "remarks": "ex.com", "groupId": "g-main",
                "address": "ex.com", "port": 8443,
                "network": "tcp", "headerType": "none",
                "security": "tls", "sni": "ex.com", "password": "secret",
                "flow": "xtls-rprx-vision"
            }),
            "trojan://secret@ex.com:8443?type=tcp&security=tls&sni=ex.com&flow=xtls-rprx-vision#ex.com",
        );
    }
}
