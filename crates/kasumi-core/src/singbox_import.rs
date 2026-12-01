//! A provider's sing-box config decomposed into typed profiles and proxy groups.
//! The config never runs as sent: each server outbound becomes the profile its
//! share link would give, with the share parser's defaults; selector and urltest
//! outbounds are imported as proxy groups, and everything else (inbounds, route,
//! dns, log, experimental) is left out.

// Transport/Tls carry many fields of which an outbound sets a handful.
#![allow(clippy::field_reassign_with_default)]

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};

use happ_sub::meta::{normalize_untrusted_text, single_line};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::config_shared::{normalize_cert_pin_hex, parse_ws_early_data};
use crate::enums::{Flow, HeaderType, Hysteria2Obfs, PacketEncoding, Security, VmessEnc};
use crate::mixins::{
    Endpoint, GrpcTransport, H2Transport, HttpUpgradeTransport, Meta, PinKind, QuicTransport,
    TcpTransport, Tls, Transport, WsTransport,
};
use crate::profile::{
    Anytls, Hysteria2, Naive, Profile, Shadowsocks, Shadowtls, Trojan, Tuic, Vless, Vmess,
    WG_DEFAULT_LOCAL_ADDRESS, Wireguard,
};
use crate::proxy_group::{ProfileIdentity, ProxyGroupMode, SingboxGroupOptions};
use crate::share::{apply_ss_plugin, as_cc, as_fingerprint, as_flow, as_ss_method, meta};

/// What a sing-box config yields.
#[derive(Debug, Default)]
pub struct SingboxImport {
    pub profiles: Vec<Profile>,
    pub groups: Vec<ImportedGroup>,
    /// Entries Kasumi can't import: unknown or unsupported types and unreadable
    /// servers. Service outbounds such as `direct` or `dns` and group outbounds
    /// are not counted.
    pub skipped: u32,
    pub unsupported_members: u32,
    pub nested_groups: u32,
    pub duplicate_members: u32,
    pub duplicate_group_tags: u32,
    pub invalid_members: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub struct ImportedGroup {
    pub source_tag: String,
    pub name: String,
    pub mode: ProxyGroupMode,
    pub members: Vec<ImportedGroupMember>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selector_default: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub options: Option<SingboxGroupOptions>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub struct ImportedGroupMember {
    pub source_tag: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<ProfileIdentity>,
    pub status: ImportedMemberStatus,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, specta::Type, Default)]
#[serde(rename_all = "camelCase")]
pub enum ImportedMemberStatus {
    #[default]
    Available,
    ServiceOutbound,
    NestedGroup,
    UnknownTag,
}

/// Outbounds that route traffic internally rather than reaching a server.
const SERVICE_TYPES: [&str; 3] = ["direct", "block", "dns"];

/// Outbounds that group servers (imported as proxy groups).
const GROUP_TYPES: [&str; 2] = ["selector", "urltest"];

/// Map the server outbounds and WireGuard endpoints of a sing-box config to profiles and proxy groups.
pub fn import_singbox(config: &Value) -> SingboxImport {
    let mut service_tags = HashMap::new();
    let mut declared_tags = HashSet::new();
    for key in ["outbounds", "endpoints"] {
        for entry in config
            .get(key)
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let tag = text(entry, "tag");
            let typ = text(entry, "type");
            if !tag.is_empty() {
                declared_tags.insert(tag.clone());
                if SERVICE_TYPES.contains(&typ.as_str()) {
                    service_tags.entry(tag).or_insert(typ);
                }
            }
        }
    }
    let entries = ["outbounds", "endpoints"]
        .into_iter()
        .filter_map(|k| config.get(k).and_then(Value::as_array))
        .flatten();
    let mut out = SingboxImport::default();
    let mut pending = Vec::new();
    let mut rejected = Vec::new();
    let mut pending_groups = Vec::new();
    let mut group_tags = HashSet::new();

    for entry in entries {
        let tag = text(entry, "tag");
        let typ = text(entry, "type");
        if GROUP_TYPES.contains(&typ.as_str()) {
            if !tag.is_empty() {
                group_tags.insert(tag);
            }
            pending_groups.push(entry);
            continue;
        }
        let Some(profile) = server(entry) else {
            if !SERVICE_TYPES.contains(&typ.as_str()) {
                out.skipped += 1;
                if !tag.is_empty() {
                    rejected.push(tag);
                }
            }
            continue;
        };
        let detour = text(entry, "detour");
        let is_direct_detour = service_tags.get(&detour).is_some_and(|t| t == "direct")
            || (!declared_tags.contains(&detour) && detour == "direct");
        let detour = if is_direct_detour {
            String::new()
        } else {
            detour
        };
        pending.push((profile, tag, detour));
    }

    let mut remaining_by_tag = HashMap::new();
    let mut dependents = HashMap::<String, Vec<usize>>::new();
    for (index, (_, tag, detour)) in pending.iter().enumerate() {
        if !tag.is_empty() {
            *remaining_by_tag.entry(tag.clone()).or_insert(0usize) += 1;
        }
        if !detour.is_empty() {
            dependents.entry(detour.clone()).or_default().push(index);
        }
    }
    let mut removed = vec![false; pending.len()];
    let mut rejected_tags = HashSet::new();
    let mut queue = VecDeque::new();

    for (index, (_, tag, detour)) in pending.iter().enumerate() {
        if !tag.is_empty() && detour == tag {
            removed[index] = true;
            out.skipped += 1;
            let remaining = remaining_by_tag.get_mut(tag).unwrap();
            *remaining -= 1;
            if *remaining == 0 && rejected_tags.insert(tag.clone()) {
                queue.push_back(tag.clone());
            }
        }
    }

    for tag in rejected {
        if remaining_by_tag.get(&tag).copied().unwrap_or(0) == 0
            && rejected_tags.insert(tag.clone())
        {
            queue.push_back(tag);
        }
    }
    for detour in dependents.keys() {
        if remaining_by_tag.get(detour).copied().unwrap_or(0) == 0
            && rejected_tags.insert(detour.clone())
        {
            queue.push_back(detour.clone());
        }
    }

    // Propagate rejection through detours without rescanning the whole config. A tag
    // stays available while any importable outbound with that tag remains.
    while let Some(tag) = queue.pop_front() {
        for index in dependents.get(&tag).into_iter().flatten().copied() {
            if removed[index] {
                continue;
            }
            removed[index] = true;
            out.skipped += 1;
            let own_tag = &pending[index].1;
            if own_tag.is_empty() {
                continue;
            }
            let remaining = remaining_by_tag.get_mut(own_tag).unwrap();
            *remaining -= 1;
            if *remaining == 0 && rejected_tags.insert(own_tag.clone()) {
                queue.push_back(own_tag.clone());
            }
        }
    }

    out.skipped += skip_cyclic_detours(&pending, &mut removed);

    let mut by_tag = HashMap::new();
    for (index, (profile, tag, _)) in pending.iter().enumerate() {
        if !removed[index] && !tag.is_empty() {
            by_tag
                .entry(tag.clone())
                .or_insert_with(|| profile.meta().id.clone());
        }
    }

    let mut surviving_by_tag = HashMap::new();
    let mut surviving_by_tag_identity = HashMap::new();
    // `detour` dials through another outbound: Kasumi's chain, when that one is a
    // server here too.
    for (index, (mut p, tag, detour)) in pending.into_iter().enumerate() {
        if removed[index] {
            continue;
        }
        let via = if detour.is_empty() {
            None
        } else {
            let Some(via) = by_tag.get(&detour).filter(|id| **id != p.meta().id) else {
                out.skipped += 1;
                continue;
            };
            Some(via.clone())
        };
        p.meta_mut().via = via;
        if !tag.is_empty() {
            surviving_by_tag
                .entry(tag.clone())
                .or_insert_with(|| p.meta().id.clone());
            if let Some(snap) = ProfileIdentity::from_profile(&p) {
                surviving_by_tag_identity.entry(tag).or_insert(snap);
            }
        }
        out.profiles.push(p);
    }

    let mut seen_group_tags = HashSet::new();
    for entry in pending_groups {
        let source_tag = text(entry, "tag");
        if source_tag.is_empty() {
            continue;
        }
        if !seen_group_tags.insert(source_tag.clone()) {
            out.duplicate_group_tags += 1;
            continue;
        }
        let name = single_line(&normalize_untrusted_text(&source_tag));
        let typ = text(entry, "type");
        let mode = match typ.as_str() {
            "urltest" => ProxyGroupMode::AutoLatency,
            _ => ProxyGroupMode::Manual,
        };
        let selector_default = if mode == ProxyGroupMode::Manual {
            entry
                .get("default")
                .and_then(Value::as_str)
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        } else {
            None
        };
        let options = {
            let url = (mode == ProxyGroupMode::AutoLatency)
                .then(|| {
                    entry
                        .get("url")
                        .and_then(Value::as_str)
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                })
                .flatten();
            let interval = (mode == ProxyGroupMode::AutoLatency)
                .then(|| {
                    entry
                        .get("interval")
                        .and_then(Value::as_str)
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                })
                .flatten();
            let tolerance = (mode == ProxyGroupMode::AutoLatency)
                .then(|| entry.get("tolerance"))
                .flatten()
                .and_then(|v| {
                    if let Some(n) = v.as_u64() {
                        u16::try_from(n).ok()
                    } else if let Some(n) = v.as_i64() {
                        u16::try_from(n).ok()
                    } else if let Some(s) = v.as_str() {
                        s.trim().parse::<u16>().ok()
                    } else {
                        None
                    }
                });
            let idle_timeout = (mode == ProxyGroupMode::AutoLatency)
                .then(|| {
                    entry
                        .get("idle_timeout")
                        .and_then(Value::as_str)
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                })
                .flatten();
            let interrupt_exist_connections = entry
                .get("interrupt_exist_connections")
                .and_then(Value::as_bool);
            Some(SingboxGroupOptions {
                url,
                interval,
                tolerance,
                idle_timeout,
                interrupt_exist_connections,
            })
        };

        let mut members = Vec::new();
        let mut seen_in_group = HashSet::new();
        if let Some(outbound_list) = entry.get("outbounds").and_then(Value::as_array) {
            for m in outbound_list {
                let Some(mtag) = m.as_str().map(str::trim).filter(|s| !s.is_empty()) else {
                    out.invalid_members += 1;
                    out.unsupported_members += 1;
                    continue;
                };
                if !seen_in_group.insert(mtag.to_string()) {
                    out.duplicate_members += 1;
                    continue;
                }
                if let Some(pid) = surviving_by_tag.get(mtag) {
                    members.push(ImportedGroupMember {
                        source_tag: mtag.to_string(),
                        profile_id: Some(pid.clone()),
                        identity: surviving_by_tag_identity.get(mtag).cloned(),
                        status: ImportedMemberStatus::Available,
                    });
                } else if group_tags.contains(mtag) {
                    out.nested_groups += 1;
                    members.push(ImportedGroupMember {
                        source_tag: mtag.to_string(),
                        profile_id: None,
                        identity: None,
                        status: ImportedMemberStatus::NestedGroup,
                    });
                } else if service_tags.contains_key(mtag)
                    || (!declared_tags.contains(mtag) && SERVICE_TYPES.contains(&mtag))
                {
                    out.unsupported_members += 1;
                    members.push(ImportedGroupMember {
                        source_tag: mtag.to_string(),
                        profile_id: None,
                        identity: None,
                        status: ImportedMemberStatus::ServiceOutbound,
                    });
                } else {
                    out.unsupported_members += 1;
                    members.push(ImportedGroupMember {
                        source_tag: mtag.to_string(),
                        profile_id: None,
                        identity: None,
                        status: ImportedMemberStatus::UnknownTag,
                    });
                }
            }
        }

        out.groups.push(ImportedGroup {
            source_tag,
            name,
            mode,
            members,
            selector_default,
            options,
        });
    }

    out
}

/// Skip outbounds whose detour chain loops: the members of a cycle and everything
/// dialing into one. Each outbound follows at most one target — the first surviving
/// outbound of its detour tag, exactly what `via` resolution picks — so the chains
/// form a functional graph and one walk settles every node in linear time. Removing
/// every cycle-reaching outbound at once is final: an outbound whose target was
/// removed reaches the cycle itself and goes with it, so no surviving chain retargets.
fn skip_cyclic_detours(pending: &[(Profile, String, String)], removed: &mut [bool]) -> u32 {
    let mut canonical = HashMap::new();
    for (index, (_, tag, _)) in pending.iter().enumerate() {
        if !removed[index] && !tag.is_empty() {
            canonical.entry(tag.as_str()).or_insert(index);
        }
    }
    let target: Vec<Option<usize>> = pending
        .iter()
        .enumerate()
        .map(|(index, (_, _, detour))| {
            if removed[index] || detour.is_empty() {
                None
            } else {
                canonical.get(detour.as_str()).copied()
            }
        })
        .collect();

    #[derive(Clone, Copy, PartialEq)]
    enum Reach {
        Unseen,
        OnPath,
        Safe,
        Cyclic,
    }
    let mut state = vec![Reach::Unseen; pending.len()];
    let mut path = Vec::new();
    let mut skipped = 0;
    for start in 0..pending.len() {
        if state[start] != Reach::Unseen {
            continue;
        }
        path.clear();
        let mut node = start;
        let outcome = loop {
            match state[node] {
                Reach::OnPath => break Reach::Cyclic,
                Reach::Safe => break Reach::Safe,
                Reach::Cyclic => break Reach::Cyclic,
                Reach::Unseen => {
                    state[node] = Reach::OnPath;
                    path.push(node);
                    match target[node] {
                        Some(next) => node = next,
                        None => break Reach::Safe,
                    }
                }
            }
        };
        for &n in &path {
            state[n] = outcome;
            if outcome == Reach::Cyclic {
                removed[n] = true;
                skipped += 1;
            }
        }
    }
    skipped
}

fn server(o: &Value) -> Option<Profile> {
    let address = text(o, "server");
    let tag = single_line(&normalize_untrusted_text(&text(o, "tag")));
    let remarks = if tag.is_empty() { address.clone() } else { tag };
    let m = meta(remarks, None);
    let mux_enabled = o.get("multiplex").is_some_and(|mx| flag(mx, "enabled"));
    let port = || port_of(o, "server_port");
    let profile = match text(o, "type").as_str() {
        "vless" => {
            let tls = tls(o, false)?;
            Profile::Vless(Vless {
                meta: m,
                endpoint: endpoint(address, port()?)?,
                transport: transport(o, tls.security != Security::None)?,
                tls,
                uuid: required(o, "uuid")?,
                flow: as_flow(Some(&text(o, "flow"))),
                encryption: "none".into(),
                // Kasumi sends xudp unless told otherwise.
                packet_encoding: match text(o, "packet_encoding").as_str() {
                    "packetaddr" => PacketEncoding::Packetaddr,
                    _ => PacketEncoding::Empty,
                },
                mux_enabled,
            })
        }
        "vmess" => {
            let tls = tls(o, false)?;
            Profile::Vmess(Vmess {
                meta: m,
                endpoint: endpoint(address, port()?)?,
                transport: transport(o, tls.security != Security::None)?,
                tls,
                uuid: required(o, "uuid")?,
                alter_id: number(o, "alter_id"),
                encryption: match text(o, "security").as_str() {
                    "aes-128-gcm" => VmessEnc::Aes128Gcm,
                    "chacha20-poly1305" => VmessEnc::Chacha20Poly1305,
                    "none" => VmessEnc::None,
                    "zero" => VmessEnc::Zero,
                    _ => VmessEnc::Auto,
                },
                packet_encoding: match text(o, "packet_encoding").as_str() {
                    "xudp" => PacketEncoding::Xudp,
                    "packetaddr" => PacketEncoding::Packetaddr,
                    _ => PacketEncoding::Empty,
                },
                vmess_global_padding: flag(o, "global_padding"),
                vmess_authenticated_length: flag(o, "authenticated_length"),
                mux_enabled,
            })
        }
        "trojan" => {
            let tls = tls(o, false)?;
            Profile::Trojan(Trojan {
                meta: m,
                endpoint: endpoint(address, port()?)?,
                transport: transport(o, tls.security != Security::None)?,
                tls,
                password: required(o, "password")?,
                flow: Flow::Empty,
                mux_enabled,
            })
        }
        "shadowsocks" => {
            let mut p = Shadowsocks {
                meta: m,
                endpoint: endpoint(address, port()?)?,
                transport: Transport::default(),
                tls: Tls::off(),
                password: text(o, "password"),
                method: as_ss_method(&text(o, "method")),
                mux_enabled,
            };
            let plugin = text(o, "plugin");
            if !plugin.is_empty() {
                apply_ss_plugin(&mut p, &format!("{plugin};{}", text(o, "plugin_opts")));
            }
            Profile::Shadowsocks(p)
        }
        "hysteria2" => {
            let ranges = strings(o, "server_ports");
            let first_port = ranges
                .first()
                .and_then(|r| r.split([':', '-']).next())
                .and_then(|p| p.trim().parse().ok());
            let obfs = o.get("obfs");
            let salamander = obfs.is_some_and(|x| text(x, "type") == "salamander");
            let tls = tls(o, true)?;
            // Hysteria2's share-link `pinSHA256` is a whole-certificate hash without
            // leaf-only provenance. Keep imported leaf-only and SPKI pins in the TLS
            // block so their kind reaches core selection and the sing-box builder.
            let (pin_sha256, tls) = if tls.pcs_kind == PinKind::Cert && !tls.pcs.is_empty() {
                let pin = tls.pcs.clone();
                (
                    pin,
                    Tls {
                        pcs: String::new(),
                        ..tls
                    },
                )
            } else {
                (String::new(), tls)
            };
            Profile::Hysteria2(Hysteria2 {
                meta: m,
                endpoint: endpoint(address, port().or(first_port)?)?,
                password: text(o, "password"),
                obfs_type: if salamander {
                    Hysteria2Obfs::Salamander
                } else {
                    Hysteria2Obfs::Empty
                },
                obfs_password: obfs.map(|x| text(x, "password")).unwrap_or_default(),
                ports: ranges.join(",").replace(':', "-"),
                hop_interval: seconds(&text(o, "hop_interval")),
                up_mbps: number(o, "up_mbps"),
                down_mbps: number(o, "down_mbps"),
                pin_sha256,
                tls,
            })
        }
        "tuic" => Profile::Tuic(Tuic {
            meta: m,
            endpoint: endpoint(address, port()?)?,
            tls: tls(o, true)?,
            uuid: required(o, "uuid")?,
            password: text(o, "password"),
            congestion_control: as_cc(Some(&text(o, "congestion_control"))),
            udp_relay_mode: text(o, "udp_relay_mode"),
            zero_rtt: flag(o, "zero_rtt_handshake"),
            udp_over_stream: flag(o, "udp_over_stream"),
            heartbeat: text(o, "heartbeat"),
        }),
        "anytls" => Profile::Anytls(Anytls {
            meta: m,
            endpoint: endpoint(address, port()?)?,
            tls: tls(o, true)?,
            password: required(o, "password")?,
            idle_session_check_interval: text(o, "idle_session_check_interval"),
            idle_session_timeout: text(o, "idle_session_timeout"),
            min_idle_session: number(o, "min_idle_session"),
        }),
        "naive" => Profile::Naive(Naive {
            meta: m,
            endpoint: endpoint(address, port()?)?,
            tls: tls(o, true)?,
            username: text(o, "username"),
            password: text(o, "password"),
            naive_quic: flag(o, "quic"),
            congestion_control: as_cc(Some(&text(o, "quic_congestion_control"))),
            insecure_concurrency: number(o, "insecure_concurrency"),
        }),
        "shadowtls" => Profile::Shadowtls(Shadowtls {
            meta: m,
            endpoint: endpoint(address, port()?)?,
            tls: tls(o, true)?,
            version: Some(number(o, "version"))
                .filter(|v| *v != 0)
                .unwrap_or(3)
                .clamp(1, 3),
            password: text(o, "password"),
        }),
        "wireguard" => wireguard(o, m)?,
        _ => return None,
    };
    Some(profile)
}

/// The endpoint form (`endpoints[]`, a peer list) and the older outbound form.
fn wireguard(o: &Value, m: Meta) -> Option<Profile> {
    let peers = o.get("peers").and_then(Value::as_array);
    if peers.is_some_and(|p| p.len() > 1) {
        return None;
    }
    let peer = peers.and_then(|p| p.first());
    let (peer, address, port, public_key) = match peer {
        Some(p) => (p, text(p, "address"), port_of(p, "port")?, "public_key"),
        None => (
            o,
            text(o, "server"),
            port_of(o, "server_port")?,
            "peer_public_key",
        ),
    };
    let local = match strings(o, "address") {
        a if !a.is_empty() => a,
        _ => strings(o, "local_address"),
    };
    let reserved = peer
        .get("reserved")
        .and_then(Value::as_array)
        .map(|r| {
            r.iter()
                .filter_map(|b| b.as_u64()?.try_into().ok())
                .collect()
        })
        .unwrap_or_default();
    Some(Profile::Wireguard(Wireguard {
        meta: Meta {
            remarks: if m.remarks.is_empty() {
                address.clone()
            } else {
                m.remarks
            },
            ..m
        },
        endpoint: endpoint(address, port)?,
        secret_key: required(o, "private_key")?,
        peer_public_key: required(peer, public_key)?,
        pre_shared_key: text(peer, "pre_shared_key"),
        reserved,
        local_address: if local.is_empty() {
            WG_DEFAULT_LOCAL_ADDRESS.into()
        } else {
            local.join(",")
        },
        mtu: Some(number(o, "mtu")).filter(|m| *m != 0).unwrap_or(1420),
        workers: number(o, "workers"),
        persistent_keepalive: number(peer, "persistent_keepalive_interval"),
    }))
}

/// `always` for the protocols whose share links are TLS-only.
fn tls(o: &Value, always: bool) -> Option<Tls> {
    let mut tls = Tls::default();
    let t = o.get("tls").filter(|t| flag(t, "enabled"));
    let reality = t
        .and_then(|t| t.get("reality"))
        .filter(|r| flag(r, "enabled"));
    tls.security = match (t, reality) {
        (_, Some(_)) => Security::Reality,
        (Some(_), None) => Security::Tls,
        (None, None) if always => Security::Tls,
        (None, None) => Security::None,
    };
    let Some(t) = t else {
        return Some(tls);
    };
    tls.sni = text(t, "server_name");
    tls.disable_sni = flag(t, "disable_sni");
    tls.allow_insecure = flag(t, "insecure");
    tls.alpn = strings(t, "alpn");
    tls.tls_min_version = text(t, "min_version");
    tls.tls_max_version = text(t, "max_version");
    tls.tls_cipher_suites = strings(t, "cipher_suites");
    tls.tls_curve_preferences = strings(t, "curve_preferences");
    tls.cert = strings(t, "certificate").join("\n");
    let pins = |key| -> Option<BTreeSet<String>> {
        match t.get(key) {
            None | Some(Value::Null) => Some(BTreeSet::new()),
            Some(Value::String(pin)) => Some(BTreeSet::from([normalize_cert_pin_hex(pin)?])),
            Some(Value::Array(pins)) => pins
                .iter()
                .map(|pin| normalize_cert_pin_hex(pin.as_str()?))
                .collect(),
            _ => None,
        }
    };
    let mut cert_dedup = pins("certificate_sha256")?;
    let mut spki_dedup = pins("certificate_public_key_sha256")?;

    // If both pin kinds are present, or if either list has multiple distinct pins,
    // the single-pin schema cannot represent the accepted set without loss.
    // Reject unrepresentable pin configurations explicitly rather than silently
    // changing the accepted set.
    if (!cert_dedup.is_empty() && !spki_dedup.is_empty())
        || cert_dedup.len() > 1
        || spki_dedup.len() > 1
    {
        return None;
    }

    if let Some(pin) = cert_dedup.pop_first() {
        tls.pcs = pin;
        tls.pcs_kind = PinKind::LeafCert;
    } else if let Some(pin) = spki_dedup.pop_first() {
        tls.pcs = pin;
        tls.pcs_kind = PinKind::Spki;
    } else {
        tls.pcs = String::new();
        tls.pcs_kind = PinKind::Cert;
    }
    if let Some(u) = t.get("utls").filter(|u| flag(u, "enabled")) {
        tls.fingerprint = as_fingerprint(Some(&text(u, "fingerprint")));
    }
    if let Some(r) = reality {
        tls.public_key = text(r, "public_key");
        tls.short_id = text(r, "short_id");
    }
    // Share links carry the bare base64 ECHConfigList; sing-box wraps it in PEM,
    // or specifies `query_server_name` for dynamic ECH.
    if let Some(e) = t.get("ech").filter(|e| flag(e, "enabled")) {
        let qsn = text(e, "query_server_name");
        if !qsn.is_empty() {
            tls.ech = qsn;
        } else {
            let config_b64: String = strings(e, "config")
                .iter()
                .flat_map(|l| l.lines())
                .map(str::trim)
                .filter(|l| !l.starts_with("-----"))
                .collect();
            if !config_b64.is_empty() {
                tls.ech = config_b64;
            } else {
                tls.ech = "1".to_string();
            }
        }
    }
    Some(tls)
}

/// `None` for a transport Kasumi has no profile field for.
fn transport(o: &Value, tls_on: bool) -> Option<Transport> {
    let Some(t) = o.get("transport") else {
        return Some(Transport::default());
    };
    let path = text(t, "path");
    Some(match text(t, "type").as_str() {
        "ws" => {
            let (host, headers) = host_and_headers(t);
            let early = parse_ws_early_data(&path);
            let max_early = number(t, "max_early_data");
            let header = text(t, "early_data_header_name");
            let (early_data, early_data_header) = if max_early > 0 {
                let header = if header.is_empty() {
                    "Sec-WebSocket-Protocol".into()
                } else {
                    header
                };
                (max_early, header)
            } else if !header.is_empty() {
                (early.ws_early_data, header)
            } else {
                (early.ws_early_data, early.ws_early_data_header)
            };
            Transport::Ws(WsTransport {
                host,
                path: early.path,
                early_data,
                early_data_header,
                heartbeat_period: 0,
                headers,
                accept_proxy_protocol: false,
            })
        }
        "grpc" => Transport::Grpc(GrpcTransport {
            service_name: text(t, "service_name"),
            ..Default::default()
        }),
        // sing-box speaks HTTP/2 over TLS and plain HTTP/1.1 otherwise, which is
        // what Kasumi's TCP HTTP header becomes in a sing-box config.
        "http" if tls_on => Transport::H2(H2Transport {
            host: strings(t, "host").join(","),
            path,
            ..Default::default()
        }),
        "http" => Transport::Tcp(TcpTransport {
            header_type: HeaderType::Http,
            host: strings(t, "host").join(","),
            path,
        }),
        "httpupgrade" => {
            let (header_host, headers) = host_and_headers(t);
            let host = text(t, "host");
            Transport::Httpupgrade(HttpUpgradeTransport {
                host: if host.is_empty() { header_host } else { host },
                path,
                early_data: 0,
                headers,
                accept_proxy_protocol: false,
            })
        }
        "quic" => Transport::Quic(QuicTransport::default()),
        _ => return None,
    })
}

/// The `Host` header apart from the others; sing-box allows a list per header.
fn host_and_headers(t: &Value) -> (String, BTreeMap<String, String>) {
    let mut host = String::new();
    let mut headers = BTreeMap::new();
    for (k, v) in t
        .get("headers")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
    {
        let value = match v {
            Value::Array(a) => a.first().and_then(Value::as_str).unwrap_or_default(),
            v => v.as_str().unwrap_or_default(),
        };
        if k.eq_ignore_ascii_case("host") {
            host = value.to_owned();
        } else {
            headers.insert(k.clone(), value.to_owned());
        }
    }
    (host, headers)
}

fn endpoint(address: String, port: u16) -> Option<Endpoint> {
    (!address.is_empty()).then_some(Endpoint { address, port })
}

fn port_of(o: &Value, key: &str) -> Option<u16> {
    o.get(key)?.as_u64()?.try_into().ok().filter(|p| *p != 0)
}

fn required(o: &Value, key: &str) -> Option<String> {
    Some(text(o, key)).filter(|s| !s.is_empty())
}

fn text(o: &Value, key: &str) -> String {
    match o.get(key) {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        _ => String::new(),
    }
}

fn number(o: &Value, key: &str) -> i64 {
    match o.get(key) {
        Some(Value::Number(n)) => n.as_i64().unwrap_or(0),
        Some(Value::String(s)) => s.trim().parse().unwrap_or(0),
        _ => 0,
    }
}

fn flag(o: &Value, key: &str) -> bool {
    o.get(key).and_then(Value::as_bool).unwrap_or(false)
}

/// A field sing-box accepts as one string or a list of them.
fn strings(o: &Value, key: &str) -> Vec<String> {
    match o.get(key) {
        Some(Value::String(s)) if !s.is_empty() => vec![s.clone()],
        Some(Value::Array(a)) => a
            .iter()
            .filter_map(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect(),
        _ => Vec::new(),
    }
}

/// A sing-box duration (`30s`, `1m`) as the whole seconds Kasumi stores.
fn seconds(d: &str) -> String {
    let d = d.trim();
    let (num, unit) = d.split_at(d.find(|c: char| c.is_ascii_alphabetic()).unwrap_or(d.len()));
    let Ok(n) = num.parse::<f64>() else {
        return String::new();
    };
    let secs = match unit {
        "" | "s" => n,
        "m" => n * 60.0,
        "h" => n * 3600.0,
        _ => return String::new(),
    };
    (secs.round() as i64).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::share::parse_share_link;
    use crate::sub_ingest::tests::http_fixture;
    use serde_json::json;

    fn fixture_json(name: &str) -> Value {
        let (_, body) = http_fixture(name);
        serde_json::from_slice(&body).unwrap()
    }

    /// `link`'s profile with `p`'s generated id.
    fn link_profile(link: &str, p: &Profile) -> Profile {
        let mut l = parse_share_link(link, None).unwrap_or_else(|| panic!("{link}"));
        l.meta_mut().id.clone_from(&p.meta().id);
        l
    }

    #[test]
    fn singbox_matches_share_links_for_same_nodes() {
        let decomposed = import_singbox(&fixture_json("07-sing-box")).profiles;
        let (headers, body) = http_fixture("01-happ-full");
        let links = crate::sub_ingest::ingest(&crate::sub_ingest::IngestInput {
            url: "https://sub.example.org/s",
            headers: &headers,
            body: &body,
            stored: None,
            merge: happ_sub::MergeMode::Full,
            allow_provider_configs: false,
            title: "",
        })
        .unwrap()
        .profiles;
        let mut matched = 0;
        for p in &decomposed {
            let same_node =
                |l: &&Profile| l.meta().remarks == p.meta().remarks && l.endpoint() == p.endpoint();
            let Some(l) = links.iter().find(same_node) else {
                panic!("no link for {}", p.meta().remarks);
            };
            let mut l = l.clone();
            l.meta_mut().id.clone_from(&p.meta().id);
            // The provider draws a REALITY sni and sid from a pool on every request.
            if let (Some(lt), Some(pt)) = (l.tls_mut(), p.tls())
                && lt.security == Security::Reality
            {
                lt.sni.clone_from(&pt.sni);
                lt.short_id.clone_from(&pt.short_id);
            }
            assert_eq!(&l, p);
            matched += 1;
        }
        assert_eq!(matched, 29);
    }

    const UUID: &str = "11111111-1111-1111-1111-111111111111";

    fn vmess_link(fields: Value) -> String {
        use base64::Engine;
        let b64 = base64::engine::general_purpose::STANDARD.encode(fields.to_string());
        format!("vmess://{b64}")
    }

    #[test]
    fn each_type_equals_its_share_link() {
        let cases = [
            (
                json!({ "type": "vmess", "tag": "VM", "server": "vm.example", "server_port": 443,
                    "uuid": UUID, "security": "auto", "alter_id": 0,
                    "transport": { "type": "ws", "path": "/ws", "headers": { "Host": "cdn.example" },
                        "max_early_data": 2048, "early_data_header_name": "Sec-WebSocket-Protocol" },
                    "tls": { "enabled": true, "server_name": "cdn.example",
                        "utls": { "enabled": true, "fingerprint": "chrome" } } }),
                vmess_link(json!({ "v": "2", "ps": "VM", "add": "vm.example", "port": "443",
                    "id": UUID, "aid": "0", "scy": "auto", "net": "ws", "type": "none",
                    "host": "cdn.example", "path": "/ws?ed=2048", "tls": "tls",
                    "sni": "cdn.example", "fp": "chrome" })),
            ),
            (
                json!({ "type": "trojan", "tag": "TR", "server": "tr.example", "server_port": 443,
                    "password": "pw", "transport": { "type": "grpc", "service_name": "svc" },
                    "tls": { "enabled": true, "server_name": "tr.example", "alpn": "h2",
                        "utls": { "enabled": true, "fingerprint": "firefox" } } }),
                "trojan://pw@tr.example:443?security=tls&sni=tr.example&alpn=h2&type=grpc&serviceName=svc&fp=firefox#TR".into(),
            ),
            (
                json!({ "type": "vless", "tag": "VL", "server": "vl.example", "server_port": 8443,
                    "uuid": UUID, "transport": { "type": "httpupgrade", "host": "up.example", "path": "/up" } }),
                format!("vless://{UUID}@vl.example:8443?type=httpupgrade&host=up.example&path=%2Fup#VL"),
            ),
            (
                json!({ "type": "shadowsocks", "tag": "SS", "server": "ss.example", "server_port": 8388,
                    "method": "aes-256-gcm", "password": "pw",
                    "plugin": "obfs-local", "plugin_opts": "obfs=http;obfs-host=cdn.example" }),
                "ss://YWVzLTI1Ni1nY206cHc=@ss.example:8388?plugin=obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Dcdn.example#SS".into(),
            ),
            (
                json!({ "type": "hysteria2", "tag": "HY", "server": "hy.example", "server_port": 443,
                    "server_ports": ["20000:30000"], "password": "pw",
                    "obfs": { "type": "salamander", "password": "op" },
                    "tls": { "enabled": true, "server_name": "hy.example", "alpn": ["h3"] } }),
                "hysteria2://pw@hy.example:443?sni=hy.example&alpn=h3&obfs=salamander&obfs-password=op&mport=20000-30000#HY".into(),
            ),
            (
                json!({ "type": "tuic", "tag": "TU", "server": "tu.example", "server_port": 443,
                    "uuid": UUID, "password": "pw", "congestion_control": "cubic",
                    "udp_relay_mode": "native", "zero_rtt_handshake": true,
                    "tls": { "enabled": true, "server_name": "tu.example", "alpn": ["h3"] } }),
                format!("tuic://{UUID}:pw@tu.example:443?sni=tu.example&alpn=h3&congestion_control=cubic&udp_relay_mode=native&zero_rtt_handshake=1#TU"),
            ),
            (
                json!({ "type": "anytls", "tag": "AT", "server": "at.example", "server_port": 443,
                    "password": "pw", "tls": { "enabled": true, "server_name": "at.example",
                        "utls": { "enabled": true, "fingerprint": "chrome" } } }),
                "anytls://pw@at.example:443?sni=at.example&fp=chrome#AT".into(),
            ),
            (
                json!({ "type": "naive", "tag": "NV", "server": "nv.example", "server_port": 443,
                    "username": "user", "password": "pw", "quic": true,
                    "tls": { "enabled": true, "server_name": "nv.example" } }),
                "naive+quic://user:pw@nv.example:443?sni=nv.example#NV".into(),
            ),
            (
                json!({ "type": "shadowtls", "tag": "ST", "server": "st.example", "server_port": 443,
                    "version": 3, "password": "pw", "tls": { "enabled": true,
                        "server_name": "st.example", "utls": { "enabled": true, "fingerprint": "chrome" } } }),
                "shadowtls://pw@st.example:443?sni=st.example&version=3&fp=chrome#ST".into(),
            ),
            (
                json!({ "type": "wireguard", "tag": "WG", "mtu": 1280,
                    "address": ["172.16.0.2/32", "fd00::2/128"], "private_key": "privkey",
                    "peers": [{ "address": "wg.example", "port": 51820, "public_key": "pubkey",
                        "allowed_ips": ["0.0.0.0/0"], "reserved": [1, 2, 3] }] }),
                "wireguard://privkey@wg.example:51820?publickey=pubkey&address=172.16.0.2%2F32%2Cfd00%3A%3A2%2F128&reserved=1,2,3&mtu=1280#WG".into(),
            ),
        ];
        for (outbound, link) in cases {
            let key = if outbound["type"] == "wireguard" {
                "endpoints"
            } else {
                "outbounds"
            };
            let imported = import_singbox(&json!({ key: [outbound] }));
            assert_eq!(imported.skipped, 0, "{link}");
            let p = &imported.profiles[0];
            assert_eq!(*p, link_profile(&link, p), "{link}");
        }
    }

    #[test]
    fn multiplex_and_detour_become_mux_and_a_chain() {
        let imported = import_singbox(&json!({ "outbounds": [
            { "type": "vless", "tag": "exit", "server": "exit.example", "server_port": 443,
              "uuid": UUID, "detour": "entry", "multiplex": { "enabled": true, "protocol": "h2mux" } },
            { "type": "trojan", "tag": "entry", "server": "entry.example", "server_port": 443,
              "password": "pw", "tls": { "enabled": true }, "detour": "direct" },
            { "type": "direct", "tag": "direct" },
        ]}));
        let [exit, entry] = &imported.profiles[..] else {
            panic!("{:?}", imported.profiles);
        };
        assert!(matches!(exit, Profile::Vless(v) if v.mux_enabled));
        assert_eq!(exit.meta().via.as_deref(), Some(entry.meta().id.as_str()));
        assert_eq!(entry.meta().via, None);
    }

    #[test]
    fn rejected_detour_skips_direct_and_transitive_dependents() {
        let imported = import_singbox(&json!({ "outbounds": [
            { "type": "trojan", "tag": "outer", "server": "outer.example", "server_port": 443,
              "password": "pw", "detour": "exit" },
            { "type": "vless", "tag": "exit", "server": "exit.example", "server_port": 443,
              "uuid": UUID, "detour": "entry" },
            { "type": "trojan", "tag": "entry", "server": "entry.example", "server_port": 443,
              "password": "pw", "tls": { "enabled": true, "certificate_sha256": "not-a-hash" } },
        ]}));
        assert!(imported.profiles.is_empty());
        assert_eq!(imported.skipped, 3);
    }

    #[test]
    fn rejected_duplicate_tag_does_not_hide_an_importable_detour() {
        let imported = import_singbox(&json!({ "outbounds": [
            { "type": "trojan", "tag": "shared", "server": "bad.example", "server_port": 443,
              "password": "pw", "tls": { "enabled": true, "certificate_sha256": "not-a-hash" } },
            { "type": "trojan", "tag": "shared", "server": "good.example", "server_port": 443,
              "password": "pw" },
            { "type": "vless", "tag": "exit", "server": "exit.example", "server_port": 443,
              "uuid": UUID, "detour": "shared" },
        ]}));
        assert_eq!(imported.skipped, 1);
        assert_eq!(imported.profiles.len(), 2);
        let entry = imported
            .profiles
            .iter()
            .find(|p| matches!(p, Profile::Trojan(_)))
            .unwrap();
        let exit = imported
            .profiles
            .iter()
            .find(|p| matches!(p, Profile::Vless(_)))
            .unwrap();
        assert_eq!(exit.meta().via.as_deref(), Some(entry.meta().id.as_str()));

        let imported = import_singbox(&json!({ "outbounds": [
            { "type": "trojan", "tag": "bad", "server": "bad.example", "server_port": 443,
              "password": "pw", "tls": { "enabled": true, "certificate_sha256": "not-a-hash" } },
            { "type": "trojan", "tag": "shared", "server": "first.example", "server_port": 443,
              "password": "pw", "detour": "bad" },
            { "type": "trojan", "tag": "shared", "server": "second.example", "server_port": 443,
              "password": "pw" },
            { "type": "vless", "tag": "exit", "server": "exit.example", "server_port": 443,
              "uuid": UUID, "detour": "shared" },
        ]}));
        assert_eq!(imported.skipped, 2);
        assert_eq!(imported.profiles.len(), 2);
        let entry = imported
            .profiles
            .iter()
            .find(|p| matches!(p, Profile::Trojan(_)))
            .unwrap();
        let exit = imported
            .profiles
            .iter()
            .find(|p| matches!(p, Profile::Vless(_)))
            .unwrap();
        assert_eq!(exit.meta().via.as_deref(), Some(entry.meta().id.as_str()));
    }

    #[test]
    fn selector_and_urltest_detours_are_skipped_without_becoming_direct() {
        let imported = import_singbox(&json!({ "outbounds": [
            { "type": "selector", "tag": "proxy-select", "outbounds": ["ok"] },
            { "type": "urltest", "tag": "proxy-auto", "outbounds": ["ok"] },
            { "type": "vless", "tag": "from-selector", "server": "s.example", "server_port": 443,
              "uuid": UUID, "detour": "proxy-select" },
            { "type": "trojan", "tag": "from-urltest", "server": "u.example", "server_port": 443,
              "password": "pw", "detour": "proxy-auto" },
        ]}));
        assert!(imported.profiles.is_empty());
        assert_eq!(imported.skipped, 2);
    }

    #[test]
    fn unknown_or_missing_detour_tag_is_skipped_without_becoming_direct() {
        let imported = import_singbox(&json!({ "outbounds": [
            { "type": "vless", "tag": "orphan", "server": "orphan.example", "server_port": 443,
              "uuid": UUID, "detour": "does-not-exist" },
        ]}));
        assert!(imported.profiles.is_empty());
        assert_eq!(imported.skipped, 1);
    }

    #[test]
    fn self_detour_is_skipped_without_becoming_direct() {
        let imported = import_singbox(&json!({ "outbounds": [
            { "type": "trojan", "tag": "loop", "server": "loop.example", "server_port": 443,
              "password": "pw", "detour": "loop" },
        ]}));
        assert!(imported.profiles.is_empty());
        assert_eq!(imported.skipped, 1);
    }

    #[test]
    fn non_server_routing_detour_targets_are_skipped() {
        let imported = import_singbox(&json!({ "outbounds": [
            { "type": "block", "tag": "block-out" },
            { "type": "dns", "tag": "dns-out" },
            { "type": "vless", "tag": "blocked", "server": "b.example", "server_port": 443,
              "uuid": UUID, "detour": "block-out" },
            { "type": "vless", "tag": "dnsed", "server": "d.example", "server_port": 443,
              "uuid": UUID, "detour": "dns-out" },
        ]}));
        assert!(imported.profiles.is_empty());
        assert_eq!(imported.skipped, 2);
    }

    #[test]
    fn explicit_direct_detour_imports_without_via() {
        let imported = import_singbox(&json!({ "outbounds": [
            { "type": "direct", "tag": "direct" },
            { "type": "vless", "tag": "direct-node", "server": "node.example", "server_port": 443,
              "uuid": UUID, "detour": "direct" },
        ]}));
        assert_eq!(imported.profiles.len(), 1);
        assert_eq!(imported.skipped, 0);
        let profile = &imported.profiles[0];
        assert_eq!(profile.meta().remarks, "direct-node");
        assert_eq!(profile.meta().via, None);
    }

    #[test]
    fn valid_multi_hop_detour_chain_preserves_via_links() {
        let imported = import_singbox(&json!({ "outbounds": [
            { "type": "vless", "tag": "exit", "server": "exit.example", "server_port": 443,
              "uuid": UUID, "detour": "middle" },
            { "type": "shadowsocks", "tag": "middle", "server": "mid.example", "server_port": 8388,
              "method": "aes-256-gcm", "password": "pw", "detour": "entry" },
            { "type": "trojan", "tag": "entry", "server": "entry.example", "server_port": 443,
              "password": "pw", "detour": "direct" },
        ]}));
        assert_eq!(imported.skipped, 0);
        assert_eq!(imported.profiles.len(), 3);
        let exit = imported
            .profiles
            .iter()
            .find(|p| p.meta().remarks == "exit")
            .unwrap();
        let mid = imported
            .profiles
            .iter()
            .find(|p| p.meta().remarks == "middle")
            .unwrap();
        let entry = imported
            .profiles
            .iter()
            .find(|p| p.meta().remarks == "entry")
            .unwrap();
        assert_eq!(exit.meta().via.as_deref(), Some(mid.meta().id.as_str()));
        assert_eq!(mid.meta().via.as_deref(), Some(entry.meta().id.as_str()));
        assert_eq!(entry.meta().via, None);
    }

    #[test]
    fn two_server_detour_cycle_is_skipped() {
        let imported = import_singbox(&json!({ "outbounds": [
            { "type": "vless", "tag": "a", "server": "a.example", "server_port": 443,
              "uuid": UUID, "detour": "b" },
            { "type": "trojan", "tag": "b", "server": "b.example", "server_port": 443,
              "password": "pw", "detour": "a" },
        ]}));
        assert!(imported.profiles.is_empty());
        assert_eq!(imported.skipped, 2);
    }

    #[test]
    fn multi_hop_detour_cycle_is_skipped() {
        let imported = import_singbox(&json!({ "outbounds": [
            { "type": "vless", "tag": "a", "server": "a.example", "server_port": 443,
              "uuid": UUID, "detour": "b" },
            { "type": "shadowsocks", "tag": "b", "server": "b.example", "server_port": 8388,
              "method": "aes-256-gcm", "password": "pw", "detour": "c" },
            { "type": "trojan", "tag": "c", "server": "c.example", "server_port": 443,
              "password": "pw", "detour": "a" },
        ]}));
        assert!(imported.profiles.is_empty());
        assert_eq!(imported.skipped, 3);
    }

    #[test]
    fn dependent_dialing_into_a_cycle_is_skipped() {
        let imported = import_singbox(&json!({ "outbounds": [
            { "type": "trojan", "tag": "x", "server": "x.example", "server_port": 443,
              "password": "pw", "detour": "a" },
            { "type": "vless", "tag": "a", "server": "a.example", "server_port": 443,
              "uuid": UUID, "detour": "b" },
            { "type": "trojan", "tag": "b", "server": "b.example", "server_port": 443,
              "password": "pw", "detour": "a" },
        ]}));
        assert!(imported.profiles.is_empty());
        assert_eq!(imported.skipped, 3);
    }

    #[test]
    fn cyclic_group_is_skipped_without_touching_an_independent_chain() {
        let imported = import_singbox(&json!({ "outbounds": [
            { "type": "vless", "tag": "a", "server": "a.example", "server_port": 443,
              "uuid": UUID, "detour": "b" },
            { "type": "trojan", "tag": "b", "server": "b.example", "server_port": 443,
              "password": "pw", "detour": "a" },
            { "type": "trojan", "tag": "x", "server": "x.example", "server_port": 443,
              "password": "pw", "detour": "a" },
            { "type": "vless", "tag": "exit", "server": "exit.example", "server_port": 443,
              "uuid": UUID, "detour": "entry" },
            { "type": "trojan", "tag": "entry", "server": "entry.example", "server_port": 443,
              "password": "pw", "detour": "direct" },
            { "type": "direct", "tag": "direct" },
        ]}));
        assert_eq!(imported.skipped, 3);
        assert_eq!(imported.profiles.len(), 2);
        let exit = imported
            .profiles
            .iter()
            .find(|p| p.meta().remarks == "exit")
            .unwrap();
        let entry = imported
            .profiles
            .iter()
            .find(|p| p.meta().remarks == "entry")
            .unwrap();
        assert_eq!(exit.meta().via.as_deref(), Some(entry.meta().id.as_str()));
        assert_eq!(entry.meta().via, None);
    }

    #[test]
    fn unresolved_detour_transitively_skips_dependents_with_exact_count() {
        let imported = import_singbox(&json!({ "outbounds": [
            { "type": "selector", "tag": "group", "outbounds": ["entry"] },
            { "type": "trojan", "tag": "entry", "server": "entry.example", "server_port": 443,
              "password": "pw", "detour": "group" },
            { "type": "shadowsocks", "tag": "mid", "server": "mid.example", "server_port": 8388,
              "method": "aes-256-gcm", "password": "pw", "detour": "entry" },
            { "type": "vless", "tag": "exit", "server": "exit.example", "server_port": 443,
              "uuid": UUID, "detour": "mid" },
        ]}));
        assert!(imported.profiles.is_empty());
        assert_eq!(imported.skipped, 3);

        let imported_self = import_singbox(&json!({ "outbounds": [
            { "type": "trojan", "tag": "entry", "server": "entry.example", "server_port": 443,
              "password": "pw", "detour": "entry" },
            { "type": "shadowsocks", "tag": "mid", "server": "mid.example", "server_port": 8388,
              "method": "aes-256-gcm", "password": "pw", "detour": "entry" },
            { "type": "vless", "tag": "exit", "server": "exit.example", "server_port": 443,
              "uuid": UUID, "detour": "mid" },
        ]}));
        assert!(imported_self.profiles.is_empty());
        assert_eq!(imported_self.skipped, 3);
    }

    #[test]
    fn duplicate_tag_with_self_detour_allows_surviving_server_resolution() {
        let imported = import_singbox(&json!({ "outbounds": [
            { "type": "trojan", "tag": "shared", "server": "self.example", "server_port": 443,
              "password": "pw", "detour": "shared" },
            { "type": "trojan", "tag": "shared", "server": "good.example", "server_port": 443,
              "password": "pw", "detour": "direct" },
            { "type": "vless", "tag": "exit", "server": "exit.example", "server_port": 443,
              "uuid": UUID, "detour": "shared" },
        ]}));
        assert_eq!(imported.skipped, 1);
        assert_eq!(imported.profiles.len(), 2);
        let good = imported
            .profiles
            .iter()
            .find(|p| p.endpoint().map(|e| e.address.as_str()) == Some("good.example"))
            .unwrap();
        let exit = imported
            .profiles
            .iter()
            .find(|p| p.meta().remarks == "exit")
            .unwrap();
        assert_eq!(exit.meta().via.as_deref(), Some(good.meta().id.as_str()));
        assert_eq!(good.meta().via, None);
    }

    #[test]
    fn detour_resolution_and_rejection_are_independent_of_declaration_order() {
        let forward = import_singbox(&json!({ "outbounds": [
            { "type": "vless", "tag": "exit", "server": "exit.example", "server_port": 443,
              "uuid": UUID, "detour": "entry" },
            { "type": "trojan", "tag": "entry", "server": "entry.example", "server_port": 443,
              "password": "pw", "detour": "direct" },
        ]}));
        assert_eq!(forward.skipped, 0);
        assert_eq!(forward.profiles.len(), 2);
        let exit = forward
            .profiles
            .iter()
            .find(|p| p.meta().remarks == "exit")
            .unwrap();
        let entry = forward
            .profiles
            .iter()
            .find(|p| p.meta().remarks == "entry")
            .unwrap();
        assert_eq!(exit.meta().via.as_deref(), Some(entry.meta().id.as_str()));

        let reverse = import_singbox(&json!({ "outbounds": [
            { "type": "trojan", "tag": "entry", "server": "entry.example", "server_port": 443,
              "password": "pw", "detour": "direct" },
            { "type": "vless", "tag": "exit", "server": "exit.example", "server_port": 443,
              "uuid": UUID, "detour": "entry" },
        ]}));
        assert_eq!(reverse.skipped, 0);
        assert_eq!(reverse.profiles.len(), 2);
        let exit_rev = reverse
            .profiles
            .iter()
            .find(|p| p.meta().remarks == "exit")
            .unwrap();
        let entry_rev = reverse
            .profiles
            .iter()
            .find(|p| p.meta().remarks == "entry")
            .unwrap();
        assert_eq!(
            exit_rev.meta().via.as_deref(),
            Some(entry_rev.meta().id.as_str())
        );

        let backward_rejection = import_singbox(&json!({ "outbounds": [
            { "type": "vless", "tag": "exit", "server": "exit.example", "server_port": 443,
              "uuid": UUID, "detour": "mid" },
            { "type": "shadowsocks", "tag": "mid", "server": "mid.example", "server_port": 8388,
              "method": "aes-256-gcm", "password": "pw", "detour": "entry" },
            { "type": "selector", "tag": "entry", "outbounds": ["nowhere"] },
        ]}));
        assert!(backward_rejection.profiles.is_empty());
        assert_eq!(backward_rejection.skipped, 2);
    }

    #[test]
    fn a_tailscale_endpoint_counts_as_a_server_kasumi_cannot_import() {
        // It joins a tailnet rather than naming a `server`, but it is still a way
        // out the provider offers that Kasumi leaves out, so the user hears of it.
        let imported = import_singbox(&json!({
            "endpoints": [{ "type": "tailscale", "tag": "ts", "auth_key": "tskey-x" }],
            "outbounds": [{ "type": "direct", "tag": "direct" }],
        }));
        assert!(imported.profiles.is_empty());
        assert_eq!(imported.skipped, 1);
    }

    #[test]
    fn ech_dynamic_query_server_name_is_imported() {
        let imported = import_singbox(&json!({
            "outbounds": [{
                "type": "vless",
                "tag": "ech-dyn",
                "server": "example.com",
                "server_port": 443,
                "uuid": UUID,
                "tls": {
                    "enabled": true,
                    "server_name": "example.com",
                    "ech": {
                        "enabled": true,
                        "query_server_name": "cloudflare-ech.com"
                    }
                }
            }]
        }));
        assert_eq!(imported.profiles.len(), 1);
        let tls = imported.profiles[0].tls().unwrap();
        assert_eq!(tls.ech, "cloudflare-ech.com");
    }

    #[test]
    fn ech_dynamic_flag_is_imported_as_1() {
        let imported = import_singbox(&json!({
            "outbounds": [{
                "type": "vless",
                "tag": "ech-flag",
                "server": "example.com",
                "server_port": 443,
                "uuid": UUID,
                "tls": {
                    "enabled": true,
                    "server_name": "example.com",
                    "ech": {
                        "enabled": true
                    }
                }
            }]
        }));
        assert_eq!(imported.profiles.len(), 1);
        let tls = imported.profiles[0].tls().unwrap();
        assert_eq!(tls.ech, "1");
    }

    #[test]
    fn only_servers_kasumi_cannot_import_are_counted() {
        let imported = import_singbox(&json!({
            "inbounds": [{ "type": "mixed", "listen": "0.0.0.0", "listen_port": 1080 }],
            "route": { "final": "direct" },
            "dns": { "servers": [] },
            "log": { "output": "/data/adb/kasumi-proxy/x.log" },
            "experimental": { "clash_api": { "external_controller": "0.0.0.0:9090" } },
            "outbounds": [
                { "type": "selector", "tag": "select", "outbounds": ["ok"] },
                { "type": "urltest", "tag": "auto", "outbounds": ["ok"] },
                { "type": "direct", "tag": "direct" },
                { "type": "block", "tag": "block" },
                { "type": "dns", "tag": "dns" },
                { "type": "ssh", "tag": "ssh", "server": "ssh.example", "server_port": 22 },
                // A server with a transport Kasumi has no field for, and one without its id.
                { "type": "vless", "tag": "odd", "server": "o.example", "server_port": 443,
                  "uuid": UUID, "transport": { "type": "xhttp" } },
                { "type": "vless", "tag": "no-id", "server": "n.example", "server_port": 443 },
                { "type": "vless", "tag": "ok", "server": "ok.example", "server_port": 443, "uuid": UUID },
            ],
            "endpoints": [{ "type": "tailscale", "tag": "ts" }],
        }));
        assert_eq!(imported.profiles.len(), 1);
        assert_eq!(imported.profiles[0].meta().remarks, "ok");
        // ssh, the xhttp server, the one without its id, and tailscale.
        assert_eq!(imported.skipped, 4);
    }

    #[test]
    fn durations_become_seconds() {
        assert_eq!(seconds("30s"), "30");
        assert_eq!(seconds("1m"), "60");
        assert_eq!(seconds(""), "");
        assert_eq!(seconds("10ms"), "");
    }

    #[test]
    fn shadowsocks_outbound_gets_tls_only_from_v2ray_plugin_opts() {
        let import = |outbound: Value| {
            let imported = import_singbox(&json!({ "outbounds": [outbound] }));
            match &imported.profiles[..] {
                [Profile::Shadowsocks(ss)] => ss.clone(),
                other => panic!("{other:?}"),
            }
        };
        let plain = import(
            json!({ "type": "shadowsocks", "tag": "SS", "server": "ss.example",
            "server_port": 8388, "method": "aes-256-gcm", "password": "pw" }),
        );
        assert_eq!(plain.tls.security, Security::None);
        let link = Profile::Shadowsocks(plain.clone());
        assert_eq!(
            link,
            link_profile("ss://YWVzLTI1Ni1nY206cHc=@ss.example:8388#SS", &link)
        );

        let ws_tls = import(
            json!({ "type": "shadowsocks", "tag": "SS", "server": "ss.example",
            "server_port": 8388, "method": "aes-256-gcm", "password": "pw",
            "plugin": "v2ray-plugin", "plugin_opts": "mode=websocket;host=cdn.example;path=/ws;tls" }),
        );
        assert_eq!(ws_tls.tls.security, Security::Tls);
        assert_eq!(ws_tls.tls.sni, "cdn.example");

        let ws = import(
            json!({ "type": "shadowsocks", "tag": "SS", "server": "ss.example",
            "server_port": 8388, "method": "aes-256-gcm", "password": "pw",
            "plugin": "v2ray-plugin", "plugin_opts": "mode=websocket;host=cdn.example;path=/ws" }),
        );
        assert_eq!(ws.tls.security, Security::None);
    }

    #[test]
    fn import_singbox_outbound_with_certificate_sha256_base64_normalizes_to_hex() {
        let imported = import_singbox(&json!({
            "outbounds": [{
                "type": "vless",
                "tag": "vl-pin",
                "server": "vl.example",
                "server_port": 443,
                "uuid": UUID,
                "tls": {
                    "enabled": true,
                    "server_name": "vl.example",
                    "certificate_sha256": ["ASNFZ4mrze8BI0VniavN7wEjRWeJq83vASNFZ4mrze8="]
                }
            }]
        }));
        assert_eq!(imported.profiles.len(), 1);
        let tls = imported.profiles[0].tls().unwrap();
        assert_eq!(
            tls.pcs,
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        );
    }

    #[test]
    fn import_singbox_hysteria2_with_certificate_sha256_base64_normalizes_to_hex() {
        let imported = import_singbox(&json!({
            "outbounds": [{
                "type": "hysteria2",
                "tag": "hy-pin",
                "server": "hy.example",
                "server_port": 443,
                "password": "pw",
                "tls": {
                    "enabled": true,
                    "server_name": "hy.example",
                    "certificate_sha256": "ASNFZ4mrze8BI0VniavN7wEjRWeJq83vASNFZ4mrze8="
                }
            }]
        }));
        assert_eq!(imported.profiles.len(), 1);
        let Profile::Hysteria2(h) = &imported.profiles[0] else {
            panic!("expected Hysteria2 profile");
        };
        assert!(h.pin_sha256.is_empty());
        assert_eq!(
            h.tls.pcs,
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        );
        assert_eq!(h.tls.pcs_kind, PinKind::LeafCert);
        let out = crate::singbox_config::build_singbox_outbound(
            &imported.profiles[0],
            &crate::state::AdvancedSettings::default(),
        );
        assert_eq!(
            out["tls"]["certificate_sha256"],
            json!(["ASNFZ4mrze8BI0VniavN7wEjRWeJq83vASNFZ4mrze8="])
        );
    }

    #[test]
    fn import_singbox_outbound_falls_back_to_certificate_public_key_sha256() {
        let imported = import_singbox(&json!({
            "outbounds": [{
                "type": "vless",
                "tag": "vl-spki",
                "server": "vl.example",
                "server_port": 443,
                "uuid": UUID,
                "tls": {
                    "enabled": true,
                    "server_name": "vl.example",
                    "certificate_public_key_sha256": ["ASNFZ4mrze8BI0VniavN7wEjRWeJq83vASNFZ4mrze8="]
                }
            }]
        }));
        assert_eq!(imported.profiles.len(), 1);
        let tls = imported.profiles[0].tls().unwrap();
        assert_eq!(
            tls.pcs,
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        );
    }

    #[test]
    fn import_singbox_outbound_with_both_pin_kinds_is_rejected() {
        let imported = import_singbox(&json!({
            "outbounds": [{
                "type": "vless",
                "tag": "vl-both",
                "server": "vl.example",
                "server_port": 443,
                "uuid": UUID,
                "tls": {
                    "enabled": true,
                    "server_name": "vl.example",
                    "certificate_sha256": ["ASNFZ4mrze8BI0VniavN7wEjRWeJq83vASNFZ4mrze8="],
                    "certificate_public_key_sha256": ["//////////////////////////////////////////8="]
                }
            }]
        }));
        assert_eq!(imported.profiles.len(), 0);
        assert_eq!(imported.skipped, 1);
    }

    #[test]
    fn unusable_pin_is_not_imported_as_insecure_tls() {
        for key in ["certificate_sha256", "certificate_public_key_sha256"] {
            for pin in [
                json!([""]),
                json!(["  "]),
                json!([null]),
                json!("not-a-hash"),
            ] {
                let outbound = json!({"tls": {"enabled": true, "insecure": true, (key): pin}});
                assert!(tls(&outbound, false).is_none());
            }
        }
    }

    #[test]
    fn import_singbox_outbound_with_multiple_distinct_cert_pins_is_rejected() {
        let imported = import_singbox(&json!({
            "outbounds": [{
                "type": "vless",
                "tag": "vl-multi-cert",
                "server": "vl.example",
                "server_port": 443,
                "uuid": UUID,
                "tls": {
                    "enabled": true,
                    "server_name": "vl.example",
                    "certificate_sha256": [
                        "ASNFZ4mrze8BI0VniavN7wEjRWeJq83vASNFZ4mrze8=",
                        "//////////////////////////////////////////8="
                    ]
                }
            }]
        }));
        assert_eq!(imported.profiles.len(), 0);
        assert_eq!(imported.skipped, 1);
    }

    #[test]
    fn import_singbox_outbound_with_multiple_distinct_spki_pins_is_rejected() {
        let imported = import_singbox(&json!({
            "outbounds": [{
                "type": "vless",
                "tag": "vl-multi-spki",
                "server": "vl.example",
                "server_port": 443,
                "uuid": UUID,
                "tls": {
                    "enabled": true,
                    "server_name": "vl.example",
                    "certificate_public_key_sha256": [
                        "ASNFZ4mrze8BI0VniavN7wEjRWeJq83vASNFZ4mrze8=",
                        "//////////////////////////////////////////8="
                    ]
                }
            }]
        }));
        assert_eq!(imported.profiles.len(), 0);
        assert_eq!(imported.skipped, 1);
    }

    #[test]
    fn import_singbox_outbound_deduplicates_identical_cert_pins() {
        let imported = import_singbox(&json!({
            "outbounds": [{
                "type": "vless",
                "tag": "vl-dedup-cert",
                "server": "vl.example",
                "server_port": 443,
                "uuid": UUID,
                "tls": {
                    "enabled": true,
                    "server_name": "vl.example",
                    "certificate_sha256": [
                        "ASNFZ4mrze8BI0VniavN7wEjRWeJq83vASNFZ4mrze8=",
                        "01:23:45:67:89:ab:cd:ef:01:23:45:67:89:ab:cd:ef:01:23:45:67:89:ab:cd:ef:01:23:45:67:89:ab:cd:ef",
                        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                    ]
                }
            }]
        }));
        assert_eq!(imported.profiles.len(), 1);
        let tls = imported.profiles[0].tls().unwrap();
        assert_eq!(
            tls.pcs,
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        );
        assert_eq!(tls.pcs_kind, PinKind::LeafCert);
    }

    #[test]
    fn import_singbox_outbound_deduplicates_identical_spki_pins() {
        let imported = import_singbox(&json!({
            "outbounds": [{
                "type": "vless",
                "tag": "vl-dedup-spki",
                "server": "vl.example",
                "server_port": 443,
                "uuid": UUID,
                "tls": {
                    "enabled": true,
                    "server_name": "vl.example",
                    "certificate_public_key_sha256": [
                        "ASNFZ4mrze8BI0VniavN7wEjRWeJq83vASNFZ4mrze8=",
                        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                    ]
                }
            }]
        }));
        assert_eq!(imported.profiles.len(), 1);
        let tls = imported.profiles[0].tls().unwrap();
        assert_eq!(
            tls.pcs,
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        );
        assert_eq!(tls.pcs_kind, PinKind::Spki);
    }

    #[test]
    fn import_singbox_spki_pin_keeps_its_kind_for_export() {
        let imported = import_singbox(&json!({
            "outbounds": [{
                "type": "vless",
                "tag": "vl-spki",
                "server": "vl.example",
                "server_port": 443,
                "uuid": UUID,
                "tls": {
                    "enabled": true,
                    "server_name": "vl.example",
                    "certificate_public_key_sha256": ["ASNFZ4mrze8BI0VniavN7wEjRWeJq83vASNFZ4mrze8="]
                }
            }]
        }));
        assert_eq!(imported.profiles.len(), 1);
        let profile = &imported.profiles[0];
        let tls = profile.tls().unwrap();
        assert_eq!(tls.pcs_kind, PinKind::Spki);
        // Rebuilding must pin the same thing sing-box was told to match, or the
        // node dies at handshake time with an unrecognised certificate.
        let out = crate::singbox_config::build_singbox_outbound(
            profile,
            &crate::state::AdvancedSettings::default(),
        );
        assert_eq!(
            out["tls"]["certificate_public_key_sha256"],
            json!(["ASNFZ4mrze8BI0VniavN7wEjRWeJq83vASNFZ4mrze8="])
        );
        assert!(out["tls"].get("certificate_sha256").is_none());
    }

    #[test]
    fn import_singbox_hysteria2_spki_pin_stays_out_of_the_share_link_pin() {
        let imported = import_singbox(&json!({
            "outbounds": [{
                "type": "hysteria2",
                "tag": "hy-spki",
                "server": "hy.example",
                "server_port": 443,
                "password": "pw",
                "tls": {
                    "enabled": true,
                    "server_name": "hy.example",
                    "certificate_public_key_sha256": "ASNFZ4mrze8BI0VniavN7wEjRWeJq83vASNFZ4mrze8="
                }
            }]
        }));
        assert_eq!(imported.profiles.len(), 1);
        let Profile::Hysteria2(h) = &imported.profiles[0] else {
            panic!("expected Hysteria2 profile");
        };
        // `pinSHA256` in a share link means a certificate hash, so an SPKI pin can't
        // live there; it stays in the TLS block with its kind.
        assert!(h.pin_sha256.is_empty());
        assert_eq!(h.tls.pcs_kind, PinKind::Spki);
        assert_eq!(
            h.tls.pcs,
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        );
    }

    #[test]
    fn import_singbox_certificate_pin_keeps_the_cert_kind() {
        let imported = import_singbox(&json!({
            "outbounds": [{
                "type": "vless",
                "tag": "vl-cert",
                "server": "vl.example",
                "server_port": 443,
                "uuid": UUID,
                "tls": {
                    "enabled": true,
                    "server_name": "vl.example",
                    "certificate_sha256": ["ASNFZ4mrze8BI0VniavN7wEjRWeJq83vASNFZ4mrze8="]
                }
            }]
        }));
        assert_eq!(
            imported.profiles[0].tls().unwrap().pcs_kind,
            PinKind::LeafCert
        );
    }

    #[test]
    fn import_singbox_outbound_with_colon_separated_hex_pin_normalizes_to_hex() {
        let imported = import_singbox(&json!({
            "outbounds": [{
                "type": "vless",
                "tag": "vl-colon",
                "server": "vl.example",
                "server_port": 443,
                "uuid": UUID,
                "tls": {
                    "enabled": true,
                    "server_name": "vl.example",
                    "certificate_sha256": ["01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF"]
                }
            }]
        }));
        assert_eq!(imported.profiles.len(), 1);
        let tls = imported.profiles[0].tls().unwrap();
        assert_eq!(
            tls.pcs,
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        );
    }

    #[test]
    fn import_singbox_selector_and_urltest_groups() {
        let imported = import_singbox(&json!({
            "outbounds": [
                {
                    "type": "vless",
                    "tag": "node-1",
                    "server": "node1.example",
                    "server_port": 443,
                    "uuid": UUID,
                    "tls": { "enabled": true, "server_name": "node1.example" }
                },
                {
                    "type": "vless",
                    "tag": "node-2",
                    "server": "node2.example",
                    "server_port": 443,
                    "uuid": UUID,
                    "tls": { "enabled": true, "server_name": "node2.example" }
                },
                {
                    "type": "selector",
                    "tag": "manual-group",
                    "outbounds": ["node-1", "node-2"],
                    "default": "node-2"
                },
                {
                    "type": "urltest",
                    "tag": "auto-group",
                    "outbounds": ["node-1", "node-2"],
                    "url": "https://cp.cloudflare.com/generate_204",
                    "interval": "3m",
                    "tolerance": 50,
                    "idle_timeout": "30m",
                    "interrupt_exist_connections": true
                }
            ]
        }));

        assert_eq!(imported.profiles.len(), 2);
        assert_eq!(imported.groups.len(), 2);

        let selector = &imported.groups[0];
        assert_eq!(selector.source_tag, "manual-group");
        assert_eq!(selector.mode, ProxyGroupMode::Manual);
        assert_eq!(selector.selector_default.as_deref(), Some("node-2"));
        assert_eq!(selector.members.len(), 2);
        assert_eq!(selector.members[0].source_tag, "node-1");
        assert_eq!(
            selector.members[0].profile_id,
            Some(imported.profiles[0].meta().id.clone())
        );
        assert_eq!(selector.members[0].status, ImportedMemberStatus::Available);
        assert_eq!(selector.members[1].source_tag, "node-2");
        assert_eq!(
            selector.members[1].profile_id,
            Some(imported.profiles[1].meta().id.clone())
        );
        assert_eq!(selector.members[1].status, ImportedMemberStatus::Available);

        let urltest = &imported.groups[1];
        assert_eq!(urltest.source_tag, "auto-group");
        assert_eq!(urltest.mode, ProxyGroupMode::AutoLatency);
        assert!(urltest.selector_default.is_none());
        let opts = urltest.options.as_ref().unwrap();
        assert_eq!(
            opts.url.as_deref(),
            Some("https://cp.cloudflare.com/generate_204")
        );
        assert_eq!(opts.interval.as_deref(), Some("3m"));
        assert_eq!(opts.tolerance, Some(50));
        assert_eq!(opts.idle_timeout.as_deref(), Some("30m"));
        assert_eq!(opts.interrupt_exist_connections, Some(true));
    }

    #[test]
    fn import_singbox_group_duplicate_tags_deduplicated_with_warning_count() {
        let imported = import_singbox(&json!({
            "outbounds": [
                {
                    "type": "vless",
                    "tag": "node-1",
                    "server": "node1.example",
                    "server_port": 443,
                    "uuid": UUID,
                    "tls": { "enabled": true, "server_name": "node1.example" }
                },
                {
                    "type": "selector",
                    "tag": "dedup-group",
                    "outbounds": ["node-1", "node-1", "node-1"]
                }
            ]
        }));

        assert_eq!(imported.groups.len(), 1);
        assert_eq!(imported.groups[0].members.len(), 1);
        assert_eq!(imported.groups[0].members[0].source_tag, "node-1");
        assert_eq!(imported.duplicate_members, 2);
    }

    #[test]
    fn import_singbox_group_unsupported_and_nested_members_preserved() {
        let imported = import_singbox(&json!({
            "outbounds": [
                {
                    "type": "vless",
                    "tag": "node-1",
                    "server": "node1.example",
                    "server_port": 443,
                    "uuid": UUID,
                    "tls": { "enabled": true, "server_name": "node1.example" }
                },
                {
                    "type": "urltest",
                    "tag": "nested-auto",
                    "outbounds": ["node-1"]
                },
                {
                    "type": "selector",
                    "tag": "mixed-group",
                    "outbounds": ["node-1", "direct", "nested-auto", "unknown-srv"]
                }
            ]
        }));

        assert_eq!(imported.groups.len(), 2);
        let mixed = &imported.groups[1];
        assert_eq!(mixed.source_tag, "mixed-group");
        assert_eq!(mixed.members.len(), 4);

        assert_eq!(mixed.members[0].source_tag, "node-1");
        assert_eq!(mixed.members[0].status, ImportedMemberStatus::Available);
        assert!(mixed.members[0].profile_id.is_some());

        assert_eq!(mixed.members[1].source_tag, "direct");
        assert_eq!(
            mixed.members[1].status,
            ImportedMemberStatus::ServiceOutbound
        );
        assert!(mixed.members[1].profile_id.is_none());

        assert_eq!(mixed.members[2].source_tag, "nested-auto");
        assert_eq!(mixed.members[2].status, ImportedMemberStatus::NestedGroup);
        assert!(mixed.members[2].profile_id.is_none());

        assert_eq!(mixed.members[3].source_tag, "unknown-srv");
        assert_eq!(mixed.members[3].status, ImportedMemberStatus::UnknownTag);
        assert!(mixed.members[3].profile_id.is_none());

        assert_eq!(imported.nested_groups, 1);
        assert_eq!(imported.unsupported_members, 2); // direct + unknown-srv
    }

    #[test]
    fn selector_interrupt_exist_connections_survives_import_and_build() {
        let imported = import_singbox(&json!({
            "outbounds": [
                {
                    "type": "vless",
                    "tag": "node-1",
                    "server": "node1.example",
                    "server_port": 443,
                    "uuid": UUID,
                    "tls": { "enabled": true, "server_name": "node1.example" }
                },
                {
                    "type": "selector",
                    "tag": "selector",
                    "outbounds": ["node-1"],
                    "default": "node-1",
                    "interrupt_exist_connections": true,
                    "url": "https://ignored.example"
                }
            ]
        }));
        let options = imported.groups[0].options.as_ref().unwrap();
        assert_eq!(options.interrupt_exist_connections, Some(true));
        assert_eq!(options.url, None);

        let stamped = crate::proxy_group::stamp_imported_groups(
            &imported.groups,
            &imported.profiles,
            "sub-1",
        );
        let built = crate::core_config::build_target_config(crate::core_config::CoreBuildInput {
            target: crate::proxy_group::ActiveTarget::proxy_group(&stamped[0].id),
            profiles: &imported.profiles,
            proxy_groups: &stamped,
            rules: &[],
            settings: &crate::state::AdvancedSettings::default(),
            srs_dir: "",
            host: crate::data_path_plan::HostTraits {
                proxy_modes: true,
                app_routing: crate::data_path_plan::AppRouting::PerProcess,
                pinned_singbox_stack: None,
            },
        })
        .unwrap();
        let selector = built.config["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|outbound| outbound["type"] == "selector")
            .unwrap();
        assert_eq!(selector["interrupt_exist_connections"], true);
        assert!(selector.get("url").is_none());
    }

    #[test]
    fn import_singbox_urltest_numeric_tolerance_builds_and_emits_number() {
        let imported = import_singbox(&json!({
            "outbounds": [
                {
                    "type": "vless",
                    "tag": "node-1",
                    "server": "node1.example",
                    "server_port": 443,
                    "uuid": UUID,
                    "tls": { "enabled": true, "server_name": "node1.example" }
                },
                {
                    "type": "urltest",
                    "tag": "auto-group",
                    "outbounds": ["node-1"],
                    "url": "https://cp.cloudflare.com/generate_204",
                    "interval": "3m",
                    "tolerance": 50,
                    "idle_timeout": "30m"
                }
            ]
        }));
        assert_eq!(imported.groups.len(), 1);
        let opts = imported.groups[0].options.as_ref().unwrap();
        assert_eq!(opts.tolerance, Some(50));

        let stamped = crate::proxy_group::stamp_imported_groups(
            &imported.groups,
            &imported.profiles,
            "sub-1",
        );
        let target = crate::proxy_group::ActiveTarget::proxy_group(&stamped[0].id);
        let settings = crate::state::AdvancedSettings::default();

        let built = crate::core_config::build_target_config(crate::core_config::CoreBuildInput {
            target,
            profiles: &imported.profiles,
            proxy_groups: &stamped,
            rules: &[],
            settings: &settings,
            srs_dir: "",
            host: crate::data_path_plan::HostTraits {
                proxy_modes: true,
                app_routing: crate::data_path_plan::AppRouting::PerProcess,
                pinned_singbox_stack: None,
            },
        })
        .unwrap();

        let outbounds = built.config["outbounds"].as_array().unwrap();
        let auto_ob = outbounds.iter().find(|o| o["type"] == "urltest").unwrap();
        assert_eq!(auto_ob["tolerance"], 50);
        assert_eq!(auto_ob["interval"], "3m");

        // Non-numeric tolerance is rejected (None), numeric string is accepted, overflow is rejected
        let invalid = import_singbox(&json!({
            "outbounds": [{
                "type": "urltest", "tag": "g", "outbounds": ["node-1"],
                "tolerance": "invalid"
            }]
        }));
        assert_eq!(invalid.groups[0].options.as_ref().unwrap().tolerance, None);

        let overflow = import_singbox(&json!({
            "outbounds": [{
                "type": "urltest", "tag": "g", "outbounds": ["node-1"],
                "tolerance": 70000
            }]
        }));
        assert_eq!(overflow.groups[0].options.as_ref().unwrap().tolerance, None);

        let str_num = import_singbox(&json!({
            "outbounds": [{
                "type": "urltest", "tag": "g", "outbounds": ["node-1"],
                "tolerance": "50"
            }]
        }));
        assert_eq!(
            str_num.groups[0].options.as_ref().unwrap().tolerance,
            Some(50)
        );
    }

    #[test]
    fn multi_peer_wireguard_endpoint_is_rejected_with_skipped_count() {
        let imported = import_singbox(&json!({
            "endpoints": [
                {
                    "type": "wireguard",
                    "tag": "wg-multi",
                    "private_key": "priv",
                    "address": ["10.0.0.2/32"],
                    "peers": [
                        { "address": "1.1.1.1", "port": 51820, "public_key": "pub1" },
                        { "address": "2.2.2.2", "port": 51820, "public_key": "pub2" }
                    ]
                }
            ],
            "outbounds": [
                {
                    "type": "vless",
                    "tag": "via-wg",
                    "server": "exit.example",
                    "server_port": 443,
                    "uuid": UUID,
                    "detour": "wg-multi"
                }
            ]
        }));
        assert!(imported.profiles.is_empty());
        assert_eq!(imported.skipped, 2);
    }

    #[test]
    fn duplicate_group_tags_and_non_string_members_are_counted() {
        let imported = import_singbox(&json!({
            "outbounds": [
                {
                    "type": "vless",
                    "tag": "node-1",
                    "server": "node1.example",
                    "server_port": 443,
                    "uuid": UUID
                },
                {
                    "type": "selector",
                    "tag": "dup-group",
                    "outbounds": ["node-1", 42, null, "", { "tag": "obj" }]
                },
                {
                    "type": "urltest",
                    "tag": "dup-group",
                    "outbounds": ["node-1"]
                }
            ]
        }));
        assert_eq!(imported.groups.len(), 1);
        assert_eq!(imported.duplicate_group_tags, 1);
        assert_eq!(imported.invalid_members, 4);
        assert_eq!(imported.unsupported_members, 4);
    }

    #[test]
    fn service_outbounds_follow_actual_tag_type_mapping() {
        let imported = import_singbox(&json!({
            "outbounds": [
                { "type": "direct", "tag": "custom-direct" },
                { "type": "block", "tag": "direct" },
                {
                    "type": "vless",
                    "tag": "ok-custom-direct",
                    "server": "ok.example",
                    "server_port": 443,
                    "uuid": UUID,
                    "detour": "custom-direct"
                },
                {
                    "type": "vless",
                    "tag": "bad-literal-direct",
                    "server": "bad.example",
                    "server_port": 443,
                    "uuid": UUID,
                    "detour": "direct"
                },
                {
                    "type": "selector",
                    "tag": "sel",
                    "outbounds": ["ok-custom-direct", "custom-direct", "direct"]
                }
            ]
        }));
        assert_eq!(imported.profiles.len(), 1);
        assert_eq!(imported.profiles[0].meta().remarks, "ok-custom-direct");
        assert_eq!(imported.profiles[0].meta().via, None);
        assert_eq!(imported.skipped, 1);
        let members = &imported.groups[0].members;
        assert_eq!(members[0].status, ImportedMemberStatus::Available);
        assert_eq!(members[1].status, ImportedMemberStatus::ServiceOutbound);
        assert_eq!(members[2].status, ImportedMemberStatus::ServiceOutbound);
    }
}
