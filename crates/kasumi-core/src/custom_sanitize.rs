//! Reduce a subscription provider's Xray JSON to the part Kasumi lets a provider
//! decide: its outbounds and the routing between them. The core runs as root on
//! Android, so whatever reaches the host is dropped, not trusted: log file paths
//! (root file writes), inbounds (listeners), `api`/`stats`/`policy` (a gRPC
//! control plane), `reverse` (tunnels in), TLS key-log and certificate paths, and
//! socket marks or interface binds that escape Kasumi's fwmark/uid routing.

use std::fmt;

use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::provider_graph::{
    ALLOWED_BURST_OBSERVATORY_KEYS, ALLOWED_OBSERVATORY_KEYS, ALLOWED_PING_CONFIG_KEYS,
    BALANCER_KEYS, ProviderFragment, RULE_METADATA_KEYS, UNSUPPORTED_XRAY_RULE_KEYS,
    validate_stream_security,
};
use crate::sub_ingest::limits;
use crate::xray_config::XRAY_RULE_CONDITIONS;

/// Outbound protocols a provider config may use.
const PROTOCOLS: [&str; 12] = [
    "vless",
    "vmess",
    "trojan",
    "shadowsocks",
    "socks",
    "http",
    "wireguard",
    "hysteria",
    "freedom",
    "blackhole",
    "dns",
    "loopback",
];
/// Protocols that never reach a proxy server.
pub(crate) const SERVICE_PROTOCOLS: [&str; 3] = ["freedom", "blackhole", "dns"];
const OUTBOUND_KEYS: [&str; 6] = [
    "tag",
    "protocol",
    "settings",
    "streamSettings",
    "mux",
    "proxySettings",
];
const SOCKOPT_KEYS: [&str; 8] = [
    "tcpFastOpen",
    "tcpKeepAliveInterval",
    "tcpKeepAliveIdle",
    "tcpNoDelay",
    "tcpcongestion",
    "domainStrategy",
    "happyEyeballs",
    "dialerProxy",
];
/// `streamSettings` keys that name host files.
const FILE_KEYS: [&str; 1] = ["masterKeyLog"];
/// `redirect` is left out: it could point the user's traffic at local services.
const FREEDOM_SETTINGS_KEYS: [&str; 3] = ["domainStrategy", "fragment", "noises"];

/// The parts of a provider's Xray config that survive sanitising.
#[derive(Debug, Clone, PartialEq)]
pub struct SanitizedXray {
    pub outbounds: Vec<Value>,
    pub routing: Option<Value>,
    pub remarks: Option<String>,
    pub observatory: Option<Value>,
    pub burst_observatory: Option<Value>,
    pub ingress_tags: Vec<String>,
    /// Paths of what was removed, for logs and tests.
    pub dropped: Vec<String>,
    pub fragment: ProviderFragment,
}

impl SanitizedXray {
    /// Emit the safe provider JSON representation for storage or wire encoding.
    /// Emits outbounds, routing, remarks, observatory / burstObservatory,
    /// and tag-only placeholder objects for inbounds (`[{"tag": ...}]`).
    pub fn into_provider_json(self) -> Value {
        let mut map = Map::new();
        map.insert("outbounds".into(), Value::Array(self.outbounds));
        if let Some(routing) = self.routing {
            map.insert("routing".into(), routing);
        }
        if let Some(remarks) = self.remarks {
            map.insert("remarks".into(), Value::String(remarks));
        }
        if let Some(obs) = self.observatory {
            map.insert("observatory".into(), obs);
        }
        if let Some(bobs) = self.burst_observatory {
            map.insert("burstObservatory".into(), bobs);
        }
        if !self.ingress_tags.is_empty() {
            let inbounds: Vec<Value> = self
                .ingress_tags
                .into_iter()
                .map(|tag| json!({ "tag": tag }))
                .collect();
            map.insert("inbounds".into(), Value::Array(inbounds));
        }
        Value::Object(map)
    }
}

/// Why a provider config can't be used at all.
///
/// The variant decides the blast radius at ingest: a `Forbidden` config
/// refuses the whole subscription update, because it reaches for the host or
/// the core's trust boundary (local certificate/key files, field aliases that
/// would hide a graph edge from this validator while Xray reads them
/// case-insensitively, a `webhook` rule field). Every other refusal says only
/// that this one config cannot be represented as a Kasumi exit fragment, so
/// ingest skips it by name and keeps the rest of the batch fresh.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SanitizeError {
    NotObject,
    NoOutbounds,
    NoProxyOutbound,
    NoProxyEntry,
    TooLarge,
    Forbidden { path: String, reason: &'static str },
    Unrepresentable { path: String, reason: &'static str },
}

impl fmt::Display for SanitizeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SanitizeError::NotObject => f.write_str("not a JSON object"),
            SanitizeError::NoOutbounds => f.write_str("no outbounds"),
            SanitizeError::NoProxyOutbound => f.write_str("no proxy outbound"),
            SanitizeError::NoProxyEntry => {
                f.write_str("the profile's default route is not a proxy")
            }
            SanitizeError::TooLarge => f.write_str("too large"),
            SanitizeError::Forbidden { path, reason }
            | SanitizeError::Unrepresentable { path, reason } => write!(f, "{path}: {reason}"),
        }
    }
}

impl std::error::Error for SanitizeError {}

/// Case-insensitive top-level/key lookup: provider JSON may use non-canonical
/// field casing, and we still need to recognize dropped subsystem blocks.
fn get_ci<'a>(obj: &'a Map<String, Value>, key: &str) -> Option<&'a Value> {
    obj.get(key).or_else(|| {
        obj.iter()
            .find(|(k, _)| eq_ignore_simple_case(k, key))
            .map(|(_, v)| v)
    })
}

fn push_tag(tags: &mut Vec<String>, seen: &mut std::collections::HashSet<String>, raw: &str) {
    let t = raw.trim();
    if t.is_empty() {
        return;
    }
    let owned = t.to_string();
    if seen.insert(owned.clone()) {
        tags.push(owned);
    }
}

/// Collect inbound tags owned by Xray internal subsystems that Kasumi drops from
/// provider configs (dns/api/reverse/metrics). Routing rules scoped only to these
/// tags are subsystem plumbing, not client-listener entry routes; knowing the tags
/// lets the graph builder drop those rules instead of misclassifying them as
/// ambiguous/default-route listeners.
fn collect_dropped_inbound_tags(top: &Map<String, Value>) -> Vec<String> {
    let mut tags = Vec::new();
    let mut seen = std::collections::HashSet::new();

    if let Some(dns) = get_ci(top, "dns").and_then(Value::as_object) {
        // Xray generates `xray.system.<uuid>` when dns.tag is empty, but many real
        // provider configs use the conventional `dns-module`; record it as a
        // best-effort default so those rules are dropped cleanly.
        if let Some(tag) = get_ci(dns, "tag").and_then(Value::as_str) {
            if tag.trim().is_empty() {
                push_tag(&mut tags, &mut seen, "dns-module");
            } else {
                push_tag(&mut tags, &mut seen, tag);
            }
        } else {
            push_tag(&mut tags, &mut seen, "dns-module");
        }
        if let Some(servers) = get_ci(dns, "servers").and_then(Value::as_array) {
            for server in servers {
                if let Some(tag) = server
                    .as_object()
                    .and_then(|o| get_ci(o, "tag"))
                    .and_then(Value::as_str)
                {
                    push_tag(&mut tags, &mut seen, tag);
                }
            }
        }
    }

    if let Some(api) = get_ci(top, "api").and_then(Value::as_object)
        && let Some(tag) = get_ci(api, "tag").and_then(Value::as_str)
    {
        push_tag(&mut tags, &mut seen, tag);
    }

    if let Some(reverse) = get_ci(top, "reverse").and_then(Value::as_object) {
        for section in ["portals", "bridges"] {
            if let Some(items) = get_ci(reverse, section).and_then(Value::as_array) {
                for item in items {
                    if let Some(tag) = item
                        .as_object()
                        .and_then(|o| get_ci(o, "tag"))
                        .and_then(Value::as_str)
                    {
                        push_tag(&mut tags, &mut seen, tag);
                    }
                }
            }
        }
    }

    if let Some(metrics) = get_ci(top, "metrics").and_then(Value::as_object) {
        // Xray defaults metrics.tag to "Metrics" when omitted (infra/conf/metrics.go).
        if let Some(tag) = get_ci(metrics, "tag").and_then(Value::as_str) {
            if tag.trim().is_empty() {
                push_tag(&mut tags, &mut seen, "Metrics");
            } else {
                push_tag(&mut tags, &mut seen, tag);
            }
        } else {
            push_tag(&mut tags, &mut seen, "Metrics");
        }
    }

    tags
}

/// The trust-boundary checks alone, over the whole document.
///
/// A `Forbidden` config refuses the subscription update, so it must win over
/// any merely unrepresentable problem wherever it sits: validating in place
/// would report the first error of the first outbound and let a later
/// certificate path, field alias or `webhook` rule slip by as a skipped config.
/// The detailed passes still repeat these checks for direct callers.
fn scan_forbidden(top: &Map<String, Value>) -> Result<(), SanitizeError> {
    if let Some(outbounds) = top.get("outbounds").and_then(Value::as_array) {
        for (i, ob) in outbounds.iter().enumerate() {
            let Some(obj) = ob.as_object() else {
                continue;
            };
            let path = format!("outbounds[{i}]");
            for k in obj.keys() {
                if let Some(&canon) = OUTBOUND_KEYS.iter().find(|c| eq_ignore_simple_case(c, k))
                    && k != canon
                {
                    return Err(SanitizeError::Forbidden {
                        path: format!("{path}.{canon}"),
                        reason: "non-canonical schema field alias",
                    });
                }
            }
            if let Some(keys) = obj.get("proxySettings").and_then(Value::as_object) {
                for key in keys.keys() {
                    let known = ["tag", "transportLayer"];
                    if known.iter().any(|c| eq_ignore_simple_case(c, key))
                        && !known.contains(&key.as_str())
                    {
                        return Err(SanitizeError::Forbidden {
                            path: format!("{path}.proxySettings.tag"),
                            reason: "non-canonical schema field alias",
                        });
                    }
                }
            }
            if let Some(stream) = obj.get("streamSettings") {
                validate_stream_security(stream, &format!("{path}.streamSettings"))?;
            }
        }
    }
    if let Some(routing) = top.get("routing").and_then(Value::as_object) {
        reject_non_canonical_keys(routing, &["rules", "balancers"], "routing")?;
        if let Some(balancers) = routing.get("balancers").and_then(Value::as_array) {
            for (i, b) in balancers.iter().enumerate() {
                let Some(b_obj) = b.as_object() else {
                    continue;
                };
                let b_path = format!("routing.balancers[{i}]");
                reject_non_canonical_keys(b_obj, &BALANCER_KEYS, &b_path)?;
                if let Some(strategy) = b_obj.get("strategy").and_then(Value::as_object) {
                    reject_non_canonical_keys(
                        strategy,
                        &["type", "settings"],
                        &format!("{b_path}.strategy"),
                    )?;
                    if let Some(settings) = strategy.get("settings").and_then(Value::as_object) {
                        reject_non_canonical_keys(
                            settings,
                            &["costs"],
                            &format!("{b_path}.strategy.settings"),
                        )?;
                    }
                }
            }
        }
        if let Some(rules) = routing.get("rules").and_then(Value::as_array) {
            for (i, rule) in rules.iter().enumerate() {
                let Some(rule_obj) = rule.as_object() else {
                    continue;
                };
                let rule_path = format!("routing.rules[{i}]");
                for k in rule_obj.keys() {
                    let is_exact = RULE_METADATA_KEYS.contains(&k.as_str())
                        || XRAY_RULE_CONDITIONS.contains(&k.as_str())
                        || UNSUPPORTED_XRAY_RULE_KEYS.contains(&k.as_str());
                    if !is_exact
                        && let Some(&canon) = RULE_METADATA_KEYS
                            .iter()
                            .chain(XRAY_RULE_CONDITIONS.iter())
                            .chain(UNSUPPORTED_XRAY_RULE_KEYS.iter())
                            .find(|c| eq_ignore_simple_case(c, k))
                    {
                        return Err(SanitizeError::Forbidden {
                            path: format!("{rule_path}.{canon}"),
                            reason: "non-canonical schema field alias",
                        });
                    }
                    if UNSUPPORTED_XRAY_RULE_KEYS.contains(&k.as_str()) {
                        return Err(SanitizeError::Forbidden {
                            path: format!("{rule_path}.{k}"),
                            reason: "unsupported rule field",
                        });
                    }
                }
            }
        }
    }
    if let Some(obj) = top.get("observatory").and_then(Value::as_object) {
        reject_non_canonical_keys(obj, &ALLOWED_OBSERVATORY_KEYS, "observatory")?;
    }
    if let Some(obj) = top.get("burstObservatory").and_then(Value::as_object) {
        reject_non_canonical_keys(obj, &ALLOWED_BURST_OBSERVATORY_KEYS, "burstObservatory")?;
        if let Some(pc) = obj.get("pingConfig").and_then(Value::as_object) {
            reject_non_canonical_keys(
                pc,
                &ALLOWED_PING_CONFIG_KEYS,
                "burstObservatory.pingConfig",
            )?;
        }
    }
    Ok(())
}

/// Keep only the allowlisted parts of a provider's Xray config.
pub fn sanitize_provider_xray(v: &Value) -> Result<SanitizedXray, SanitizeError> {
    if exceeds(v, limits().max_body_bytes) {
        return Err(SanitizeError::TooLarge);
    }
    let top = v.as_object().ok_or(SanitizeError::NotObject)?;
    scan_forbidden(top)?;
    let mut dropped: Vec<String> = top
        .keys()
        .filter(|k| {
            ![
                "outbounds",
                "routing",
                "remarks",
                "observatory",
                "burstObservatory",
                "inbounds",
            ]
            .contains(&k.as_str())
        })
        .cloned()
        .collect();

    let mut ingress_tags = Vec::new();
    let has_inbounds = top.get("inbounds").and_then(Value::as_array).is_some();
    if let Some(inbounds) = top.get("inbounds").and_then(Value::as_array) {
        if !dropped.contains(&"inbounds".to_string()) {
            dropped.push("inbounds".to_string());
        }
        for inbound in inbounds {
            if let Some(tag) = inbound.get("tag").and_then(Value::as_str)
                && !tag.trim().is_empty()
                && !ingress_tags.contains(&tag.to_string())
            {
                ingress_tags.push(tag.to_string());
            }
        }
    }

    let dropped_inbound_tags = collect_dropped_inbound_tags(top);

    let raw = top
        .get("outbounds")
        .and_then(Value::as_array)
        .filter(|a| !a.is_empty())
        .ok_or(SanitizeError::NoOutbounds)?;

    let mut outbounds = Vec::new();
    for (i, ob) in raw.iter().enumerate() {
        if let Some(ob) = sanitize_outbound(ob, i, &mut dropped)? {
            outbounds.push(ob);
        }
    }

    if outbounds.is_empty() {
        return Err(SanitizeError::NoOutbounds);
    }
    if outbounds.iter().all(is_service_outbound) {
        return Err(SanitizeError::NoProxyOutbound);
    }

    let mut routing = sanitize_routing(top.get("routing"), &mut dropped)?;
    let remarks = top
        .get("remarks")
        .and_then(Value::as_str)
        .map(str::to_string);
    let observatory = sanitize_observatory(top.get("observatory"), &mut dropped)?;
    let burst_observatory = sanitize_burst_observatory(top.get("burstObservatory"), &mut dropped)?;

    let fragment = ProviderFragment::build_with_scope(
        outbounds,
        routing.as_ref(),
        observatory.as_ref(),
        burst_observatory.as_ref(),
        &ingress_tags,
        has_inbounds,
        &dropped_inbound_tags,
    )?;

    if let Some(routing_val) = routing.as_mut()
        && let Some(rules) = routing_val.get_mut("rules").and_then(Value::as_array_mut)
    {
        let stripped: std::collections::HashSet<usize> =
            fragment.stripped_rule_indices.iter().copied().collect();
        let virtual_tags: std::collections::HashSet<&str> = fragment
            .contexts
            .iter()
            .map(|c| c.virtual_tag.as_str())
            .collect();
        let ingress_tag_set: std::collections::HashSet<&str> =
            ingress_tags.iter().map(String::as_str).collect();
        let dropped_inbound_tag_set: std::collections::HashSet<&str> =
            dropped_inbound_tags.iter().map(String::as_str).collect();

        for (i, rule) in rules.iter_mut().enumerate() {
            if stripped.contains(&i) {
                continue;
            }
            let Some(rule_obj) = rule.as_object_mut() else {
                continue;
            };
            let Some(inbound_tag) = rule_obj.get_mut("inboundTag") else {
                continue;
            };
            let Value::Array(tags_arr) = inbound_tag else {
                continue;
            };
            let has_virtual = tags_arr
                .iter()
                .any(|v| v.as_str().is_some_and(|t| virtual_tags.contains(t)));
            if has_virtual {
                continue;
            }
            let mut kept = Vec::with_capacity(tags_arr.len());
            let mut stripped_any = false;
            for v in tags_arr.iter() {
                let Some(t) = v.as_str() else {
                    kept.push(v.clone());
                    continue;
                };
                let in_ingress = ingress_tag_set.contains(t);
                let in_dropped = dropped_inbound_tag_set.contains(t);
                let is_non_listener = (has_inbounds || in_dropped) && !in_ingress;
                if is_non_listener {
                    stripped_any = true;
                } else {
                    kept.push(v.clone());
                }
            }
            if stripped_any && !kept.is_empty() && kept.len() != tags_arr.len() {
                *tags_arr = kept;
                push_dropped(&mut dropped, format!("routing.rules[{i}].inboundTag"));
            }
        }

        if !stripped.is_empty() {
            let mut to_remove: Vec<usize> = stripped.into_iter().collect();
            to_remove.sort_unstable();
            for idx in to_remove.into_iter().rev() {
                if idx < rules.len() {
                    rules.remove(idx);
                }
            }
        }
    }

    for warning in &fragment.dropped_warnings {
        if !dropped.contains(warning) {
            dropped.push(warning.clone());
        }
    }

    let sanitized_outbounds: Vec<Value> = fragment
        .outbounds
        .iter()
        .map(|o| {
            let mut raw = o.raw.clone();
            if o.orig_tag.is_empty()
                && let Value::Object(m) = &mut raw
            {
                m.remove("tag");
            }
            raw
        })
        .collect();

    Ok(SanitizedXray {
        outbounds: sanitized_outbounds,
        routing,
        remarks,
        observatory,
        burst_observatory,
        ingress_tags,
        dropped,
        fragment,
    })
}

fn push_dropped(dropped: &mut Vec<String>, path: impl Into<String>) {
    let path = path.into();
    if !dropped.contains(&path) {
        dropped.push(path);
    }
}

fn fold_simple_ascii(c: char) -> char {
    match c {
        '\u{017F}' => 's',
        '\u{212A}' => 'k',
        _ => c.to_ascii_lowercase(),
    }
}

/// Match Go `encoding/json`'s `unicode.SimpleFold` against ASCII schema keys:
/// `ſ` (U+017F) folds to `s` and `K` (U+212A) folds to `k`, the only non-ASCII
/// code points in Unicode simple case folding that map to ASCII letters.
pub(crate) fn eq_ignore_simple_case(a: &str, b: &str) -> bool {
    let mut ac = a.chars();
    let mut bc = b.chars();
    loop {
        match (ac.next(), bc.next()) {
            (None, None) => return true,
            (Some(x), Some(y)) => {
                if x != y && fold_simple_ascii(x) != fold_simple_ascii(y) {
                    return false;
                }
            }
            _ => return false,
        }
    }
}

fn ends_with_simple_case(haystack: &str, suffix: &str) -> bool {
    let suffix_len = suffix.chars().count();
    let hay_len = haystack.chars().count();
    let Some(skip) = hay_len.checked_sub(suffix_len) else {
        return false;
    };
    let tail: String = haystack.chars().skip(skip).collect();
    eq_ignore_simple_case(&tail, suffix)
}

fn reject_non_canonical_keys(
    obj: &Map<String, Value>,
    canonical_keys: &[&str],
    base_path: &str,
) -> Result<(), SanitizeError> {
    for k in obj.keys() {
        if !canonical_keys.contains(&k.as_str())
            && let Some(&canon) = canonical_keys.iter().find(|c| eq_ignore_simple_case(c, k))
        {
            return Err(SanitizeError::Forbidden {
                path: format!("{base_path}.{canon}"),
                reason: "non-canonical schema field alias",
            });
        }
    }
    Ok(())
}

fn sanitize_routing(
    routing: Option<&Value>,
    dropped: &mut Vec<String>,
) -> Result<Option<Value>, SanitizeError> {
    let Some(raw) = routing else {
        return Ok(None);
    };
    let mut cloned = raw.clone();
    let Some(r_obj) = cloned.as_object_mut() else {
        return Ok(Some(cloned));
    };

    reject_non_canonical_keys(r_obj, &["rules", "balancers"], "routing")?;

    if let Some(Value::Array(balancers)) = r_obj.get_mut("balancers") {
        for (i, b) in balancers.iter_mut().enumerate() {
            let Some(b_obj) = b.as_object_mut() else {
                continue;
            };
            let b_path = format!("routing.balancers[{i}]");
            reject_non_canonical_keys(b_obj, &BALANCER_KEYS, &b_path)?;
            if let Some(Value::Object(strat)) = b_obj.get_mut("strategy") {
                reject_non_canonical_keys(
                    strat,
                    &["type", "settings"],
                    &format!("{b_path}.strategy"),
                )?;
                if let Some(Value::Object(settings)) = strat.get_mut("settings") {
                    reject_non_canonical_keys(
                        settings,
                        &["costs"],
                        &format!("{b_path}.strategy.settings"),
                    )?;
                }
            }
        }
    }

    if let Some(Value::Array(rules)) = r_obj.get_mut("rules") {
        for (i, rule) in rules.iter_mut().enumerate() {
            let Some(rule_obj) = rule.as_object_mut() else {
                continue;
            };
            let rule_path = format!("routing.rules[{i}]");
            for k in rule_obj.keys() {
                let is_exact = RULE_METADATA_KEYS.contains(&k.as_str())
                    || XRAY_RULE_CONDITIONS.contains(&k.as_str())
                    || UNSUPPORTED_XRAY_RULE_KEYS.contains(&k.as_str());
                if !is_exact
                    && let Some(&canon) = RULE_METADATA_KEYS
                        .iter()
                        .chain(XRAY_RULE_CONDITIONS.iter())
                        .chain(UNSUPPORTED_XRAY_RULE_KEYS.iter())
                        .find(|c| eq_ignore_simple_case(c, k))
                {
                    return Err(SanitizeError::Forbidden {
                        path: format!("{rule_path}.{canon}"),
                        reason: "non-canonical schema field alias",
                    });
                }
            }
            let before = rule_obj.len();
            rule_obj.retain(|k, _| {
                RULE_METADATA_KEYS.contains(&k.as_str())
                    || XRAY_RULE_CONDITIONS.contains(&k.as_str())
                    || UNSUPPORTED_XRAY_RULE_KEYS.contains(&k.as_str())
            });
            if rule_obj.len() != before {
                push_dropped(dropped, rule_path);
            }
        }
    }

    Ok(Some(cloned))
}

fn sanitize_observatory(
    observatory: Option<&Value>,
    dropped: &mut Vec<String>,
) -> Result<Option<Value>, SanitizeError> {
    let Some(raw) = observatory else {
        return Ok(None);
    };
    let mut cloned = raw.clone();
    let Some(obj) = cloned.as_object_mut() else {
        return Ok(Some(cloned));
    };
    reject_non_canonical_keys(obj, &ALLOWED_OBSERVATORY_KEYS, "observatory")?;
    let before = obj.len();
    obj.retain(|k, _| ALLOWED_OBSERVATORY_KEYS.contains(&k.as_str()));
    if obj.len() != before {
        push_dropped(dropped, "observatory");
    }
    Ok(Some(cloned))
}

fn sanitize_burst_observatory(
    burst_observatory: Option<&Value>,
    dropped: &mut Vec<String>,
) -> Result<Option<Value>, SanitizeError> {
    let Some(raw) = burst_observatory else {
        return Ok(None);
    };
    let mut cloned = raw.clone();
    let Some(bo) = cloned.as_object_mut() else {
        return Ok(Some(cloned));
    };
    reject_non_canonical_keys(bo, &ALLOWED_BURST_OBSERVATORY_KEYS, "burstObservatory")?;
    let before = bo.len();
    bo.retain(|k, _| ALLOWED_BURST_OBSERVATORY_KEYS.contains(&k.as_str()));
    if bo.len() != before {
        push_dropped(dropped, "burstObservatory");
    }

    if let Some(Value::Object(pc)) = bo.get_mut("pingConfig") {
        reject_non_canonical_keys(pc, &ALLOWED_PING_CONFIG_KEYS, "burstObservatory.pingConfig")?;
        // Direct reachability diagnostics belong to Kasumi. `tag` is an inert
        // provider label: Xray's HealthPingConfig has no such field.
        for field in ["connectivity", "tag"] {
            if pc.remove(field).is_some() {
                push_dropped(dropped, format!("burstObservatory.pingConfig.{field}"));
            }
        }
        let before_pc = pc.len();
        pc.retain(|k, _| ALLOWED_PING_CONFIG_KEYS.contains(&k.as_str()));
        if pc.len() != before_pc {
            push_dropped(dropped, "burstObservatory.pingConfig");
        }
    }

    Ok(Some(cloned))
}

/// True for an outbound that carries no traffic to a proxy server.
pub(crate) fn is_service_outbound(ob: &Value) -> bool {
    ob.get("protocol")
        .and_then(Value::as_str)
        .is_some_and(|p| SERVICE_PROTOCOLS.contains(&p))
}

/// SHA-256 of a stored provider config's outbounds with their tags and REALITY
/// picks removed: a refresh that only renames tags, or draws another
/// `serverName`/`shortId` from the provider's pool, is still the same server.
pub fn provider_outbounds_identity(raw: &str) -> Option<String> {
    let v: Value = serde_json::from_str(raw).ok()?;
    let mut outbounds = v.get("outbounds")?.as_array()?.clone();
    for ob in &mut outbounds {
        if let Some(o) = ob.as_object_mut() {
            o.remove("tag");
        }
        forget_reality_pick(ob);
    }
    let digest = Sha256::digest(Value::Array(outbounds).to_string().as_bytes());
    Some(digest.iter().map(|b| format!("{b:02x}")).collect())
}

/// True when two stored provider configs differ at most in their outbounds'
/// REALITY `serverName`/`shortId`.
pub fn differs_only_in_reality_pick(a: &str, b: &str) -> bool {
    let without_pick = |raw: &str| -> Option<Value> {
        let mut v: Value = serde_json::from_str(raw).ok()?;
        forget_reality_pick(v.get_mut("outbounds")?);
        Some(v)
    };
    matches!((without_pick(a), without_pick(b)), (Some(x), Some(y)) if x == y)
}

/// Every `realitySettings` counts, an xhttp download leg's included.
fn forget_reality_pick(v: &mut Value) {
    match v {
        Value::Object(m) => {
            if let Some(Value::Object(r)) = m.get_mut("realitySettings") {
                r.remove("serverName");
                r.remove("shortId");
            }
            m.values_mut().for_each(forget_reality_pick);
        }
        Value::Array(a) => a.iter_mut().for_each(forget_reality_pick),
        _ => {}
    }
}

/// Serialised size above `max`, counted without building the string.
fn exceeds(v: &Value, max: usize) -> bool {
    struct Budget(usize);
    impl std::io::Write for Budget {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0 = self
                .0
                .checked_sub(buf.len())
                .ok_or_else(|| std::io::Error::other("over budget"))?;
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    serde_json::to_writer(Budget(max), v).is_err()
}

fn sanitize_outbound(
    ob: &Value,
    i: usize,
    dropped: &mut Vec<String>,
) -> Result<Option<Value>, SanitizeError> {
    let path = format!("outbounds[{i}]");
    let Some(obj) = ob.as_object() else {
        dropped.push(path);
        return Ok(None);
    };
    let protocol = obj.get("protocol").and_then(Value::as_str).unwrap_or("");
    if !PROTOCOLS.contains(&protocol) {
        return Err(SanitizeError::Unrepresentable {
            path: format!("{path}.protocol"),
            reason: "unsupported outbound protocol",
        });
    }

    if let Some(stream) = obj.get("streamSettings") {
        validate_stream_security(stream, &format!("{path}.streamSettings"))?;
    }

    // Go's JSON decoder binds field names case-insensitively, so a `Tag` inside
    // `proxySettings` dials like `tag` while staying invisible to graph
    // extraction. Keep every alias out of the graph.
    if let Some(keys) = obj.get("proxySettings").and_then(Value::as_object) {
        for key in keys.keys() {
            let known = ["tag", "transportLayer"];
            if known.iter().any(|c| eq_ignore_simple_case(c, key)) && !known.contains(&key.as_str())
            {
                return Err(SanitizeError::Forbidden {
                    path: format!("{path}.proxySettings.{key}"),
                    reason: "non-canonical schema field alias",
                });
            }
        }
    }

    let mut out = Map::new();
    for (k, val) in obj {
        let canonical = OUTBOUND_KEYS.iter().find(|c| eq_ignore_simple_case(c, k));
        if let Some(&canon) = canonical {
            if k != canon {
                return Err(SanitizeError::Forbidden {
                    path: format!("{path}.{canon}"),
                    reason: "non-canonical schema field alias",
                });
            }
            out.insert(k.clone(), val.clone());
        } else if !dropped.contains(&path) {
            dropped.push(path.clone());
        }
    }

    if protocol == "freedom"
        && let Some(settings) = out.get_mut("settings").and_then(Value::as_object_mut)
    {
        settings.retain(|k, _| {
            let keep = FREEDOM_SETTINGS_KEYS.contains(&k.as_str());
            if !keep {
                let p = format!("{path}.settings.freedom");
                if !dropped.contains(&p) {
                    dropped.push(p);
                }
            }
            keep
        });
    }

    if let Some(stream) = out.get_mut("streamSettings") {
        strip_host_files(stream, &format!("{path}.streamSettings"), dropped);
        drop_pinned_allow_insecure(stream, &format!("{path}.streamSettings"), dropped);
    }

    Ok(Some(Value::Object(out)))
}

/// Whether some `tlsSettings` in `v` sets `allowInsecure` without a
/// `pinnedPeerCertSha256`. Xray refuses the key, and dropping it would turn the
/// certificate check back on, so no core can run such a config as written.
pub(crate) fn has_unpinned_allow_insecure(v: &Value) -> bool {
    match v {
        Value::Object(m) => m.iter().any(|(k, child)| {
            (k == "tlsSettings" && allows_insecure(child) && !is_pinned(child))
                || has_unpinned_allow_insecure(child)
        }),
        Value::Array(a) => a.iter().any(has_unpinned_allow_insecure),
        _ => false,
    }
}

/// Drop `allowInsecure` from every `tlsSettings` in `v` that pins the peer
/// certificate. Xray refuses the key, and with a pin it already skips the CA
/// chain and accepts only the pinned certificate, so the key adds nothing.
pub(crate) fn drop_pinned_allow_insecure(v: &mut Value, path: &str, dropped: &mut Vec<String>) {
    match v {
        Value::Object(m) => {
            for (k, child) in m.iter_mut() {
                if eq_ignore_simple_case(k, "headers") {
                    continue;
                }
                let child_path = if k == "tlsSettings" {
                    format!("{path}.tlsSettings")
                } else {
                    path.to_owned()
                };
                if k == "tlsSettings"
                    && allows_insecure(child)
                    && is_pinned(child)
                    && let Some(tls) = child.as_object_mut()
                {
                    tls.remove("allowInsecure");
                    dropped.push(format!("{child_path}.allowInsecure"));
                }
                drop_pinned_allow_insecure(child, &child_path, dropped);
            }
        }
        Value::Array(a) => {
            for (i, child) in a.iter_mut().enumerate() {
                drop_pinned_allow_insecure(child, &format!("{path}[{i}]"), dropped);
            }
        }
        _ => {}
    }
}

fn allows_insecure(tls: &Value) -> bool {
    tls.get("allowInsecure") == Some(&Value::Bool(true))
}

fn is_pinned(tls: &Value) -> bool {
    tls.get("pinnedPeerCertSha256")
        .and_then(Value::as_str)
        .is_some_and(|pcs| !pcs.trim().is_empty())
}

fn strip_host_files(v: &mut Value, path: &str, dropped: &mut Vec<String>) {
    match v {
        Value::Object(m) => {
            m.retain(|k, _| {
                if eq_ignore_simple_case(k, "headers") {
                    return true;
                }
                let keep = !FILE_KEYS.contains(&k.as_str());
                if !keep {
                    let p = format!("{path}.masterKeyLog");
                    if !dropped.contains(&p) {
                        dropped.push(p);
                    }
                }
                keep
            });
            for (k, child) in m.iter_mut() {
                if eq_ignore_simple_case(k, "headers") {
                    continue;
                }
                let child_path = if is_sockopt_key(k) {
                    format!("{path}.sockopt")
                } else if k == "tlsSettings" {
                    format!("{path}.tlsSettings")
                } else {
                    path.to_owned()
                };
                if is_sockopt_key(k) {
                    match child.as_object_mut() {
                        Some(so) => so.retain(|sk, _| {
                            let keep = SOCKOPT_KEYS.contains(&sk.as_str());
                            if !keep {
                                let p = child_path.clone();
                                if !dropped.contains(&p) {
                                    dropped.push(p);
                                }
                            }
                            keep
                        }),
                        None => {
                            *child = Value::Object(Map::new());
                            if !dropped.contains(&child_path) {
                                dropped.push(child_path);
                            }
                        }
                    }
                } else {
                    strip_host_files(child, &child_path, dropped);
                }
            }
        }
        Value::Array(a) => {
            for (i, child) in a.iter_mut().enumerate() {
                strip_host_files(child, &format!("{path}[{i}]"), dropped);
            }
        }
        _ => {}
    }
}

fn is_sockopt_key(k: &str) -> bool {
    ends_with_simple_case(k, "sockopt")
}
