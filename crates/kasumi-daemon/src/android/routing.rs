//! Packet routing for the xray data-path: iptables marking + ip rules/tables +
//! fwmark. sing-box manages its own tun via auto_route, so these run for xray only,
//! except the listener-return rules ([`apply_listener_return`]), which every tun
//! needs.

use std::collections::BTreeMap;
use std::net::IpAddr;

use kasumi_backend::lifecycle::orphaned_tun_rules;
use kasumi_core::state::{AppCaptureMode, AppFilterMode, app_filter_uid};
use kasumi_core::tun::{
    PRIVATE_LAN_IPV4_CIDRS, PRIVATE_LAN_IPV6_CIDRS, TUN_IPV4_CIDR, TUN_IPV6_CIDR, TUN2_IPV4_CIDR,
    TUN2_IPV6_CIDR,
};

use kasumi_log::ks_warn;

use crate::targets::PLATFORM as AREA;

use super::paths::{IP, IP6TABLES, IPTABLES};
use super::tethering::clear_tethering;
use super::{run_out, silent};

const LEGACY_MARK_RULE_PRIORITY: &str = "1000";
const MARK_CHAIN: &str = "KASUMI_PROXY_MARK";

// Our own route-table numbers (v4 and v6 share them).
pub(super) const TUN_TABLE: &str = "1100";
const TUN_TABLE_FORCE: &str = "1101";
const PRIO_TUN: &str = "1010";
const PRIO_TUN_FORCE: &str = "1011";

// Priority of the `iif <uplink> lookup <uplink>` rule older versions installed
// under sing-box strict_route. Only removed now (see `clear_legacy_strict_carveouts`).
const STRICT_CARVEOUT_PREF: &str = "8500";

/// Keeps the replies of a tun stack's own kernel listener in the tun. sing-box's
/// "system" stack hands each TCP flow to a listener on the tun address through
/// a NAT inside the tun (`198.18.0.2 -> 198.18.0.1`). The listener answers as
/// root, and nothing takes root into the tun: the external path marks app uids
/// only, and a native tun's uid-0 exemption (9000) skips its own table. Without
/// this rule the SYN-ACK leaves through the uplink and the flow never connects:
/// every app's TCP on the external path, tethered clients' TCP on the native one
/// (local apps there reach a loopback listener through `auto_redirect` instead).
/// Only the phone's own packets from a tun address into that tun's subnet match,
/// so the rule is harmless for the built-in Go stack and the userspace helpers.
const PRIO_LISTENER: &str = "1017";

/// The per-app capture configuration the routing rules are built from.
#[derive(Default)]
pub struct AppFilter {
    pub capture_mode: AppCaptureMode,
    /// `"pkg:uid"` → mode.
    pub entries: BTreeMap<String, AppFilterMode>,
    /// Kill-switch: mark every uid but root, not just system + apps.
    pub strict: bool,
}

pub struct RoutingState {
    pub tun_iface: Option<String>,
    pub tun2_iface: Option<String>,
    pub filter: AppFilter,
    pub socks_port: u16,
    pub http_port: u16,
    pub bypass_lan: bool,
}

fn uid_of(key: &str) -> Option<String> {
    app_filter_uid(key).map(|u| u.to_string())
}

/// Delete the sing-box tun rules a helper that died uncleanly left behind, in both
/// families (see [`orphaned_tun_rules`]).
pub async fn clear_orphaned_tun_rules() {
    for v6 in [false, true] {
        let family = if v6 { "-6" } else { "-4" };
        let (_, listing) = run_out(&[IP, family, "rule", "show"]).await;
        for del in orphaned_tun_rules(&listing) {
            let args: Vec<&str> = del.iter().map(String::as_str).collect();
            ip_rule(v6, &args).await;
        }
    }
}

/// `ip [-6] <args>`.
pub(super) async fn ip_rule(v6: bool, args: &[&str]) -> i32 {
    let mut a: Vec<&str> = vec![IP];
    if v6 {
        a.push("-6");
    }
    a.extend_from_slice(args);
    silent(&a).await
}

async fn mark_uid(ipt: &str, range: &str) {
    silent(&[
        ipt,
        "-t",
        "mangle",
        "-A",
        MARK_CHAIN,
        "-m",
        "owner",
        "--uid-owner",
        range,
        "-j",
        "MARK",
        "--set-xmark",
        "1",
    ])
    .await;
}

/// Append the catch-all uid capture: strict marks every uid but root (1-max);
/// otherwise capture "all" marks system (1000) + apps (9999+). Per-uid bypass /
/// force-proxy rules and the local/REPLY exclusions are added before this, so they
/// take precedence. capture "none" adds nothing.
async fn capture_mark_rules(ipt: &str, filter: &AppFilter) {
    if filter.strict {
        mark_uid(ipt, "1-2147483647").await;
    } else if filter.capture_mode == AppCaptureMode::All {
        mark_uid(ipt, "1000").await;
        mark_uid(ipt, "9999-2147483647").await;
    }
}

/// Older versions pinned packets arriving on the uplink back to the uplink table
/// under sing-box strict_route. That rule also caught the de-NATed replies for
/// hotspot/USB-tethering clients and sent them back out the uplink, so tethered
/// devices lost internet. It is no longer needed: `tune_config` excludes uid 0 from
/// the tun, and the kernel routes forwarded packets (and their rp_filter checks) as
/// uid 0, so they already skip sing-box's strict rule. Removed on teardown only, to
/// clean up after an upgrade.
async fn clear_legacy_strict_carveouts() {
    for v6 in [false, true] {
        for _ in 0..4 {
            if ip_rule(v6, &["rule", "del", "pref", STRICT_CARVEOUT_PREF]).await != 0 {
                break;
            }
        }
    }
}

/// Older versions pinned an `fwmark 255` rule to the uplink table, carried over
/// from the shell module, where Xray marked its sockets 255. No config marks the
/// cores' sockets now (they leave as uid 0), and the tun helpers' marked sockets
/// only reach the local SOCKS port. Removed on teardown only, to clean up after an
/// upgrade.
async fn clear_legacy_mark_rule() {
    for v6 in [false, true] {
        ip_rule(
            v6,
            &[
                "rule",
                "del",
                "fwmark",
                "255",
                "priority",
                LEGACY_MARK_RULE_PRIORITY,
            ],
        )
        .await;
    }
}

async fn app_uid_rules(ipt: &str, filter: &AppFilter) {
    for (key, mode) in &filter.entries {
        let Some(uid) = uid_of(key) else {
            continue;
        };
        match mode {
            AppFilterMode::Bypass => {
                silent(&[
                    ipt,
                    "-t",
                    "mangle",
                    "-A",
                    MARK_CHAIN,
                    "-m",
                    "owner",
                    "--uid-owner",
                    &uid,
                    "-j",
                    "RETURN",
                ])
                .await;
            }
            AppFilterMode::ForceProxy => {
                silent(&[
                    ipt,
                    "-t",
                    "mangle",
                    "-A",
                    MARK_CHAIN,
                    "-m",
                    "owner",
                    "--uid-owner",
                    &uid,
                    "-j",
                    "MARK",
                    "--set-xmark",
                    "2",
                ])
                .await;
                silent(&[
                    ipt,
                    "-t",
                    "mangle",
                    "-A",
                    MARK_CHAIN,
                    "-m",
                    "owner",
                    "--uid-owner",
                    &uid,
                    "-j",
                    "RETURN",
                ])
                .await;
            }
        }
    }
}

fn ipv4_exclusion_cidrs(bypass_lan: bool) -> Vec<&'static str> {
    let mut cidrs = vec![
        "127.0.0.0/8",
        "169.254.0.0/16",
        "224.0.0.0/4",
        "255.255.255.255/32",
    ];
    if bypass_lan {
        for cidr in PRIVATE_LAN_IPV4_CIDRS {
            if !cidrs.contains(&cidr) {
                cidrs.push(cidr);
            }
        }
    }
    cidrs
}

fn ipv6_exclusion_cidrs(bypass_lan: bool) -> Vec<&'static str> {
    let mut cidrs = vec!["::1/128", "fe80::/10", "ff00::/8"];
    if bypass_lan {
        for cidr in PRIVATE_LAN_IPV6_CIDRS {
            if !cidrs.contains(&cidr) {
                cidrs.push(cidr);
            }
        }
    }
    cidrs
}

async fn local_ipv4_exclusions(bypass_lan: bool) {
    for cidr in ipv4_exclusion_cidrs(bypass_lan) {
        silent(&[
            IPTABLES, "-t", "mangle", "-A", MARK_CHAIN, "-d", cidr, "-j", "RETURN",
        ])
        .await;
    }
}

async fn local_ipv6_exclusions(bypass_lan: bool) {
    for cidr in ipv6_exclusion_cidrs(bypass_lan) {
        silent(&[
            IP6TABLES, "-t", "mangle", "-A", MARK_CHAIN, "-d", cidr, "-j", "RETURN",
        ])
        .await;
    }
}

/// Filter-table chain holding the per-app guards (see [`guard_rules`]), hooked
/// from `OUTPUT` and rebuilt whole whenever the data path starts or the app filter
/// changes, so a removed app never keeps a stale rule.
const GUARD_CHAIN: &str = "KASUMI_PROXY_GUARD";

/// The guards an app outside the proxy must not get around, for one iptables
/// family. Each entry is the argument list of one `-A GUARD_CHAIN` rule.
///
/// - A bypass-mode app is refused on the local proxy ports (socks, http and the
///   always-noauth force-in), so it can't learn the proxy's exit address by
///   dialing the core itself.
/// - An app the filter keeps off the tun can still ask for it by name or index
///   (`SO_BINDTODEVICE`, unprivileged since Linux 5.7): routing never runs for
///   such a socket, so its packets would reach the core all the same. Packets
///   leaving through a tun are dropped for those uids — the bypass list in
///   capture-all mode; in capture-none mode everything but the force-proxy apps
///   and root (the daemon). `--socket-exists` keeps packets with no owning socket
///   (a kernel reply for a closed connection) out of that catch-all.
fn guard_rules(filter: &AppFilter, ports: &[u16], tuns: &[&str]) -> Vec<Vec<String>> {
    let uids = |want: AppFilterMode| -> Vec<String> {
        filter
            .entries
            .iter()
            .filter(|(_, m)| **m == want)
            .filter_map(|(k, _)| uid_of(k))
            .collect()
    };
    let bypass = uids(AppFilterMode::Bypass);
    let rule = |parts: &[&str]| parts.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    let mut rules = Vec::new();
    for uid in &bypass {
        for port in ports {
            let port = port.to_string();
            rules.push(rule(&[
                "-o",
                "lo",
                "-p",
                "tcp",
                "--dport",
                &port,
                "-m",
                "owner",
                "--uid-owner",
                uid,
                "-j",
                "REJECT",
                "--reject-with",
                "tcp-reset",
            ]));
        }
    }
    for tun in tuns {
        match filter.capture_mode {
            AppCaptureMode::All => {
                for uid in &bypass {
                    rules.push(rule(&[
                        "-o",
                        tun,
                        "-m",
                        "owner",
                        "--uid-owner",
                        uid,
                        "-j",
                        "DROP",
                    ]));
                }
            }
            AppCaptureMode::None => {
                let force = uids(AppFilterMode::ForceProxy);
                let allowed = std::iter::once("0").chain(force.iter().map(String::as_str));
                for uid in allowed {
                    rules.push(rule(&[
                        "-o",
                        tun,
                        "-m",
                        "owner",
                        "--uid-owner",
                        uid,
                        "-j",
                        "ACCEPT",
                    ]));
                }
                rules.push(rule(&[
                    "-o",
                    tun,
                    "-m",
                    "owner",
                    "--socket-exists",
                    "-j",
                    "DROP",
                ]));
            }
        }
    }
    rules
}

/// Install (or refresh) the per-app guards for both families. The tun names are
/// the running data path's; `ports` are its local proxy ports.
pub async fn apply_guards(filter: &AppFilter, ports: &[u16], tuns: &[&str]) {
    for ipt in [IPTABLES, IP6TABLES] {
        silent(&[ipt, "-N", GUARD_CHAIN]).await;
        silent(&[ipt, "-F", GUARD_CHAIN]).await;
        while silent(&[ipt, "-D", "OUTPUT", "-j", GUARD_CHAIN]).await == 0 {}
        silent(&[ipt, "-I", "OUTPUT", "-j", GUARD_CHAIN]).await;
        for r in guard_rules(filter, ports, tuns) {
            let mut args = vec![ipt, "-A", GUARD_CHAIN];
            args.extend(r.iter().map(String::as_str));
            silent(&args).await;
        }
    }
}

async fn clear_guards() {
    for ipt in [IPTABLES, IP6TABLES] {
        while silent(&[ipt, "-D", "OUTPUT", "-j", GUARD_CHAIN]).await == 0 {}
        silent(&[ipt, "-F", GUARD_CHAIN]).await;
        silent(&[ipt, "-X", GUARD_CHAIN]).await;
    }
}

/// Older versions added bypass-app port rejects straight to `OUTPUT`, one rule per
/// uid and port. Removed on teardown only, to clean up after an upgrade. The uids
/// come from the live OUTPUT listing itself so an unreadable app-state cannot leave
/// rules behind. Only the exact legacy spec matches — every token whitelisted, a
/// single uid, tcp-reset — so another firewall's REJECT on the same port is never
/// touched.
fn legacy_port_rules(listing: &str, ports: &[u16]) -> Vec<Vec<String>> {
    listing
        .lines()
        .filter_map(|line| {
            let words: Vec<&str> = line.split_whitespace().collect();
            if words.first().copied() != Some("-A") || words.get(1).copied() != Some("OUTPUT") {
                return None;
            }
            // Whitelist the full token set: the delete reuses the line verbatim,
            // so any option the legacy rules never had (`--sport`, `-d`, a `!`
            // negation) means the rule is not ours and must stay untouched.
            let (mut lo, mut tcp, mut owner, mut reject, mut tcp_reset) =
                (false, false, false, false, false);
            let mut dport: Option<u16> = None;
            let mut single_uid = false;
            let mut i = 2;
            while i < words.len() {
                let val = words.get(i + 1).copied().unwrap_or("");
                match (words[i], val) {
                    ("-o", "lo") => lo = true,
                    ("-p", "tcp") => tcp = true,
                    ("-m", "tcp") => {}
                    ("-m", "owner") => owner = true,
                    ("-j", "REJECT") => reject = true,
                    ("--reject-with", "tcp-reset") => tcp_reset = true,
                    ("--dport", v) => dport = v.parse::<u16>().ok(),
                    // One uid, never a range — though some iptables versions print
                    // a single uid as `10123-10123`.
                    ("--uid-owner", v) => {
                        single_uid = v.split_once('-').map_or_else(
                            || v.parse::<u32>().is_ok(),
                            |(a, b)| a == b && a.parse::<u32>().is_ok(),
                        );
                    }
                    _ => return None,
                }
                i += 2;
            }
            if !(lo
                && tcp
                && owner
                && reject
                && tcp_reset
                && single_uid
                && dport.is_some_and(|p| ports.contains(&p)))
            {
                return None;
            }
            let mut del: Vec<String> = words.into_iter().map(str::to_owned).collect();
            del[0] = "-D".to_owned();
            Some(del)
        })
        .collect()
}

async fn clear_legacy_port_rules(socks_port: u16, http_port: u16) {
    let ports = [socks_port, http_port];
    for ipt in [IPTABLES, IP6TABLES] {
        let (code, listing) = run_out(&[ipt, "-S", "OUTPUT"]).await;
        if code != 0 {
            // Without the listing the legacy rules cannot be enumerated; say so
            // instead of letting the teardown report a clean stop.
            ks_warn!(
                AREA,
                "legacy port-rule cleanup skipped: {ipt} -S OUTPUT failed ({code})"
            );
            continue;
        }
        for del in legacy_port_rules(&listing, &ports) {
            let mut args = vec![ipt];
            args.extend(del.iter().map(String::as_str));
            silent(&args).await;
        }
    }
}

/// `addr/prefix` as the network `net/prefix`, or `None` when it is not a CIDR.
fn cidr_network(cidr: &str) -> Option<(IpAddr, String)> {
    let (addr, prefix) = cidr.split_once('/')?;
    let addr: IpAddr = addr.parse().ok()?;
    let prefix: u32 = prefix.parse().ok()?;
    let net = match addr {
        IpAddr::V4(a) if prefix <= 32 => {
            let mask = u32::MAX.checked_shl(32 - prefix).unwrap_or(0);
            IpAddr::from(std::net::Ipv4Addr::from(u32::from(a) & mask))
        }
        IpAddr::V6(a) if prefix <= 128 => {
            let mask = u128::MAX.checked_shl(128 - prefix).unwrap_or(0);
            IpAddr::from(std::net::Ipv6Addr::from(u128::from(a) & mask))
        }
        _ => return None,
    };
    Some((addr, format!("{net}/{prefix}")))
}

/// The `ip rule add` argument lists, with whether each is IPv6, that send the
/// phone's packets from each tun address in `cidrs` into its own subnet to
/// `table` (see [`PRIO_LISTENER`]).
fn listener_return_rules(table: &str, cidrs: &[&str]) -> Vec<(bool, Vec<String>)> {
    cidrs
        .iter()
        .filter_map(|c| cidr_network(c))
        .map(|(addr, net)| {
            let rule = [
                "rule",
                "add",
                "from",
                &addr.to_string(),
                "to",
                &net,
                "iif",
                "lo",
                "lookup",
                table,
                "pref",
                PRIO_LISTENER,
            ]
            .map(String::from)
            .to_vec();
            (addr.is_ipv6(), rule)
        })
        .collect()
}

/// Install the listener-return rules for a tun with the addresses `cidrs` whose
/// default route lives in `table`. Idempotent; [`clear_routing_rules`] removes them.
pub(super) async fn apply_listener_return(table: &str, cidrs: &[&str]) {
    for (v6, rule) in listener_return_rules(table, cidrs) {
        let mut args: Vec<&str> = rule.iter().map(String::as_str).collect();
        args[1] = "del";
        for _ in 0..4 {
            if ip_rule(v6, &args).await != 0 {
                break;
            }
        }
        args[1] = "add";
        ip_rule(v6, &args).await;
    }
}

/// Remove every listener-return rule, whichever tun it was for.
async fn clear_listener_return() {
    for v6 in [false, true] {
        for _ in 0..8 {
            if ip_rule(v6, &["rule", "del", "pref", PRIO_LISTENER]).await != 0 {
                break;
            }
        }
    }
}

/// Tear down every rule/table/device the xray data-path installed.
pub async fn clear_routing_rules(st: &RoutingState) {
    clear_listener_return().await;
    clear_legacy_mark_rule().await;
    clear_legacy_strict_carveouts().await;
    clear_guards().await;
    // Whatever the tethering option installed, whether or not it is on right now:
    // the setting may have been flipped while the data path ran.
    clear_tethering().await;
    clear_legacy_port_rules(st.socks_port, st.http_port).await;

    // IPv4 mark chain
    silent(&[IPTABLES, "-t", "mangle", "-D", "OUTPUT", "-j", MARK_CHAIN]).await;
    silent(&[IPTABLES, "-t", "mangle", "-F", MARK_CHAIN]).await;
    silent(&[IPTABLES, "-t", "mangle", "-X", MARK_CHAIN]).await;
    ip_rule(
        false,
        &[
            "rule", "del", "fwmark", "1", "table", TUN_TABLE, "priority", PRIO_TUN,
        ],
    )
    .await;
    ip_rule(
        false,
        &[
            "rule",
            "del",
            "fwmark",
            "2",
            "table",
            TUN_TABLE_FORCE,
            "priority",
            PRIO_TUN_FORCE,
        ],
    )
    .await;
    ip_rule(
        true,
        &[
            "rule",
            "del",
            "fwmark",
            "2",
            "table",
            TUN_TABLE_FORCE,
            "priority",
            PRIO_TUN_FORCE,
        ],
    )
    .await;

    // Older versions sent every RFC1918 source to the tun table (5030-5050, the
    // shell module's hotspot capture, now done per tethering interface) and local
    // ones to the uplink's table (5020-5022). Named after the uplink of the moment,
    // the latter sent Wi-Fi-sourced traffic out the mobile link after a switch, so
    // Android could no longer validate Wi-Fi. Removed on teardown only, to clean
    // up after an upgrade; the band is ours (the OS lives at pref 10000+) and the
    // loop clears any stacked duplicate.
    for pref in ["5020", "5021", "5022", "5030", "5040", "5050"] {
        for _ in 0..4 {
            if ip_rule(false, &["rule", "del", "pref", pref]).await != 0 {
                break;
            }
        }
    }
    for table in [TUN_TABLE, TUN_TABLE_FORCE] {
        ip_rule(false, &["route", "flush", "table", table]).await;
        ip_rule(true, &["route", "flush", "table", table]).await;
    }
    if let Some(tun) = &st.tun_iface {
        // Older versions accepted every forward to and from the tun, for the shell
        // module's hotspot capture; the tethering plan accepts per interface.
        silent(&[IPTABLES, "-D", "FORWARD", "-o", tun, "-j", "ACCEPT"]).await;
        silent(&[IPTABLES, "-D", "FORWARD", "-i", tun, "-j", "ACCEPT"]).await;
        silent(&[
            IPTABLES,
            "-t",
            "mangle",
            "-D",
            "FORWARD",
            "-o",
            tun,
            "-p",
            "tcp",
            "--tcp-flags",
            "SYN,RST",
            "SYN",
            "-j",
            "TCPMSS",
            "--set-mss",
            "1350",
        ])
        .await;
    }
    if let Some(tun2) = &st.tun2_iface {
        silent(&[IPTABLES, "-D", "FORWARD", "-o", tun2, "-j", "ACCEPT"]).await;
        silent(&[IPTABLES, "-D", "FORWARD", "-i", tun2, "-j", "ACCEPT"]).await;
        silent(&[IP, "link", "delete", "dev", tun2]).await;
    }

    // IPv6 mark chain
    silent(&[IP6TABLES, "-t", "mangle", "-D", "OUTPUT", "-j", MARK_CHAIN]).await;
    silent(&[IP6TABLES, "-t", "mangle", "-F", MARK_CHAIN]).await;
    silent(&[IP6TABLES, "-t", "mangle", "-X", MARK_CHAIN]).await;
    ip_rule(
        true,
        &[
            "rule", "del", "fwmark", "1", "table", TUN_TABLE, "priority", PRIO_TUN,
        ],
    )
    .await;
    silent(&[
        IP6TABLES,
        "-D",
        "FORWARD",
        "-j",
        "REJECT",
        "--reject-with",
        "icmp6-no-route",
    ])
    .await;

    if let Some(tun) = &st.tun_iface {
        silent(&[IP, "link", "delete", "dev", tun]).await;
    }
}

/// Bring up tun device addresses/routes/rules and the xray marking chain.
pub async fn apply_external_tun_routing(st: &RoutingState) {
    let Some(tun) = st.tun_iface.as_deref() else {
        return;
    };
    let tun2 = st.tun2_iface.as_deref();

    silent(&[IP, "addr", "add", TUN_IPV4_CIDR, "dev", tun]).await;
    silent(&[IP, "link", "set", "dev", tun, "up"]).await;
    silent(&[
        IP, "route", "replace", "default", "dev", tun, "table", TUN_TABLE,
    ])
    .await;
    ip_rule(
        false,
        &[
            "rule", "del", "fwmark", "1", "table", TUN_TABLE, "priority", PRIO_TUN,
        ],
    )
    .await;
    ip_rule(
        false,
        &[
            "rule", "add", "fwmark", "1", "table", TUN_TABLE, "priority", PRIO_TUN,
        ],
    )
    .await;
    if let Some(tun2) = tun2 {
        silent(&[IP, "addr", "add", TUN2_IPV4_CIDR, "dev", tun2]).await;
        silent(&[IP, "link", "set", "dev", tun2, "up"]).await;
        silent(&[
            IP,
            "route",
            "replace",
            "default",
            "dev",
            tun2,
            "table",
            TUN_TABLE_FORCE,
        ])
        .await;
        ip_rule(
            false,
            &[
                "rule",
                "del",
                "fwmark",
                "2",
                "table",
                TUN_TABLE_FORCE,
                "priority",
                PRIO_TUN_FORCE,
            ],
        )
        .await;
        ip_rule(
            false,
            &[
                "rule",
                "add",
                "fwmark",
                "2",
                "table",
                TUN_TABLE_FORCE,
                "priority",
                PRIO_TUN_FORCE,
            ],
        )
        .await;
    }

    // IPv4 marking chain
    silent(&[IPTABLES, "-t", "mangle", "-F", MARK_CHAIN]).await;
    silent(&[IPTABLES, "-t", "mangle", "-D", "OUTPUT", "-j", MARK_CHAIN]).await;
    silent(&[IPTABLES, "-t", "mangle", "-X", MARK_CHAIN]).await;
    silent(&[IPTABLES, "-t", "mangle", "-N", MARK_CHAIN]).await;
    silent(&[
        IPTABLES,
        "-t",
        "mangle",
        "-A",
        MARK_CHAIN,
        "-m",
        "conntrack",
        "--ctdir",
        "REPLY",
        "-j",
        "RETURN",
    ])
    .await;
    local_ipv4_exclusions(st.bypass_lan).await;
    app_uid_rules(IPTABLES, &st.filter).await;
    capture_mark_rules(IPTABLES, &st.filter).await;
    silent(&[IPTABLES, "-t", "mangle", "-A", "OUTPUT", "-j", MARK_CHAIN]).await;
    silent(&[
        IPTABLES,
        "-t",
        "mangle",
        "-I",
        "FORWARD",
        "-o",
        tun,
        "-p",
        "tcp",
        "--tcp-flags",
        "SYN,RST",
        "SYN",
        "-j",
        "TCPMSS",
        "--set-mss",
        "1350",
    ])
    .await;

    apply_listener_return(TUN_TABLE, &[TUN_IPV4_CIDR, TUN_IPV6_CIDR]).await;
    if tun2.is_some() {
        apply_listener_return(TUN_TABLE_FORCE, &[TUN2_IPV4_CIDR, TUN2_IPV6_CIDR]).await;
    }

    // IPv6 addresses/routes + marking chain
    silent(&[IP, "-6", "addr", "add", TUN_IPV6_CIDR, "dev", tun]).await;
    silent(&[IP, "-6", "link", "set", "dev", tun, "up"]).await;
    silent(&[
        IP, "-6", "route", "replace", "default", "dev", tun, "table", TUN_TABLE,
    ])
    .await;
    ip_rule(
        true,
        &[
            "rule", "del", "fwmark", "1", "table", TUN_TABLE, "priority", PRIO_TUN,
        ],
    )
    .await;
    ip_rule(
        true,
        &[
            "rule", "add", "fwmark", "1", "table", TUN_TABLE, "priority", PRIO_TUN,
        ],
    )
    .await;
    if let Some(tun2) = tun2 {
        silent(&[IP, "-6", "addr", "add", TUN2_IPV6_CIDR, "dev", tun2]).await;
        silent(&[IP, "-6", "link", "set", "dev", tun2, "up"]).await;
        silent(&[
            IP,
            "-6",
            "route",
            "replace",
            "default",
            "dev",
            tun2,
            "table",
            TUN_TABLE_FORCE,
        ])
        .await;
        ip_rule(
            true,
            &[
                "rule",
                "del",
                "fwmark",
                "2",
                "table",
                TUN_TABLE_FORCE,
                "priority",
                PRIO_TUN_FORCE,
            ],
        )
        .await;
        ip_rule(
            true,
            &[
                "rule",
                "add",
                "fwmark",
                "2",
                "table",
                TUN_TABLE_FORCE,
                "priority",
                PRIO_TUN_FORCE,
            ],
        )
        .await;
    }
    silent(&[IP6TABLES, "-t", "mangle", "-F", MARK_CHAIN]).await;
    silent(&[IP6TABLES, "-t", "mangle", "-D", "OUTPUT", "-j", MARK_CHAIN]).await;
    silent(&[IP6TABLES, "-t", "mangle", "-X", MARK_CHAIN]).await;
    silent(&[IP6TABLES, "-t", "mangle", "-N", MARK_CHAIN]).await;
    silent(&[
        IP6TABLES,
        "-t",
        "mangle",
        "-A",
        MARK_CHAIN,
        "-m",
        "conntrack",
        "--ctdir",
        "REPLY",
        "-j",
        "RETURN",
    ])
    .await;
    local_ipv6_exclusions(st.bypass_lan).await;
    app_uid_rules(IP6TABLES, &st.filter).await;
    capture_mark_rules(IP6TABLES, &st.filter).await;
    silent(&[IP6TABLES, "-t", "mangle", "-A", "OUTPUT", "-j", MARK_CHAIN]).await;
    silent(&[
        IP6TABLES,
        "-I",
        "FORWARD",
        "-j",
        "REJECT",
        "--reject-with",
        "icmp6-no-route",
    ])
    .await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uid_of_extracts_numeric_suffix() {
        assert_eq!(uid_of("com.app:10123").as_deref(), Some("10123"));
        assert_eq!(uid_of("exe:/usr/bin/curl"), None);
        assert_eq!(uid_of("com.app:abc"), None);
        assert_eq!(uid_of("com.app:"), None);
    }

    fn filter(mode: AppCaptureMode, entries: &[(&str, AppFilterMode)]) -> AppFilter {
        AppFilter {
            capture_mode: mode,
            entries: entries.iter().map(|(k, m)| (k.to_string(), *m)).collect(),
            strict: false,
        }
    }

    fn joined(rules: &[Vec<String>]) -> Vec<String> {
        rules.iter().map(|r| r.join(" ")).collect()
    }

    #[test]
    fn guards_bypass_apps_in_capture_all() {
        let f = filter(
            AppCaptureMode::All,
            &[
                ("bank:10123", AppFilterMode::Bypass),
                ("game:10200", AppFilterMode::ForceProxy),
            ],
        );
        let rules = joined(&guard_rules(&f, &[10808, 10809, 10810], &["t0", "t1"]));
        assert_eq!(
            rules,
            [
                "-o lo -p tcp --dport 10808 -m owner --uid-owner 10123 -j REJECT --reject-with tcp-reset",
                "-o lo -p tcp --dport 10809 -m owner --uid-owner 10123 -j REJECT --reject-with tcp-reset",
                "-o lo -p tcp --dport 10810 -m owner --uid-owner 10123 -j REJECT --reject-with tcp-reset",
                "-o t0 -m owner --uid-owner 10123 -j DROP",
                "-o t1 -m owner --uid-owner 10123 -j DROP",
            ]
        );
    }

    #[test]
    fn capture_none_lets_only_root_and_force_apps_onto_the_tun() {
        let f = filter(
            AppCaptureMode::None,
            &[("game:10200", AppFilterMode::ForceProxy)],
        );
        let rules = joined(&guard_rules(&f, &[10808], &["t0"]));
        assert_eq!(
            rules,
            [
                "-o t0 -m owner --uid-owner 0 -j ACCEPT",
                "-o t0 -m owner --uid-owner 10200 -j ACCEPT",
                "-o t0 -m owner --socket-exists -j DROP",
            ]
        );
        // No tun (not up yet): nothing to guard there.
        assert!(guard_rules(&f, &[10808], &[]).is_empty());
    }

    fn joined_rules(rules: &[(bool, Vec<String>)]) -> Vec<(bool, String)> {
        rules.iter().map(|(v6, r)| (*v6, r.join(" "))).collect()
    }

    #[test]
    fn listener_replies_from_each_tun_address_go_back_into_its_table() {
        let main = listener_return_rules(TUN_TABLE, &[TUN_IPV4_CIDR, TUN_IPV6_CIDR]);
        assert_eq!(
            joined_rules(&main),
            [
                (
                    false,
                    "rule add from 198.18.0.1 to 198.18.0.0/15 iif lo lookup 1100 pref 1017"
                        .to_string()
                ),
                (
                    true,
                    "rule add from fdfe:dcba:9876::1 to fdfe:dcba:9876::/64 iif lo lookup 1100 \
                     pref 1017"
                        .to_string()
                ),
            ]
        );
        let force = listener_return_rules("2023", &[TUN2_IPV4_CIDR]);
        assert_eq!(
            joined_rules(&force),
            [(
                false,
                "rule add from 198.19.0.1 to 198.19.0.0/16 iif lo lookup 2023 pref 1017"
                    .to_string()
            )]
        );
    }

    #[test]
    fn listener_rule_sits_ahead_of_the_native_root_exemption() {
        // sing-box's `uidrange 0-0 goto` starts at its main rule index; the rule must
        // come first or root's replies skip the tun table again.
        let pref: u32 = PRIO_LISTENER.parse().unwrap();
        assert!(pref < kasumi_core::singbox_config::SINGBOX_MAIN_RULE_PRIO);
        assert!(pref < kasumi_core::singbox_config::SINGBOX_FORCE_RULE_PRIO);
        // Its own pref: teardown deletes by pref, so it must not share one with the
        // app-mark or tethering rules.
        for other in [
            LEGACY_MARK_RULE_PRIORITY,
            PRIO_TUN,
            PRIO_TUN_FORCE,
            "1015",
            "1016",
        ] {
            assert_ne!(PRIO_LISTENER, other);
        }
    }

    #[test]
    fn a_malformed_tun_address_yields_no_rule() {
        assert!(
            listener_return_rules(TUN_TABLE, &["198.18.0.1", "x/15", "10.0.0.1/40"]).is_empty()
        );
    }

    #[test]
    fn local_exclusions_gate_private_lan_while_keeping_link_local_and_multicast() {
        use std::collections::BTreeSet;
        use std::net::Ipv6Addr;

        let v4_on = ipv4_exclusion_cidrs(true);
        let v4_off = ipv4_exclusion_cidrs(false);
        for always in [
            "127.0.0.0/8",
            "169.254.0.0/16",
            "224.0.0.0/4",
            "255.255.255.255/32",
        ] {
            assert!(v4_on.contains(&always), "{always}");
            assert!(v4_off.contains(&always), "{always}");
        }
        for lan in ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"] {
            assert!(v4_on.contains(&lan), "{lan}");
            assert!(!v4_off.contains(&lan), "{lan}");
        }
        assert_eq!(
            v4_on.iter().copied().collect::<BTreeSet<_>>().len(),
            v4_on.len(),
            "duplicate IPv4 exclusion CIDRs: {v4_on:?}"
        );

        let v6_on = ipv6_exclusion_cidrs(true);
        let v6_off = ipv6_exclusion_cidrs(false);
        for always in ["::1/128", "fe80::/10", "ff00::/8"] {
            assert!(v6_on.contains(&always), "{always}");
            assert!(v6_off.contains(&always), "{always}");
        }
        assert!(v6_on.contains(&"fd00::/8"));
        assert!(!v6_off.contains(&"fd00::/8"));
        assert!(!v6_on.contains(&"fc00::/7"));
        assert!(!v6_off.contains(&"fc00::/7"));
        assert_eq!(
            v6_on.iter().copied().collect::<BTreeSet<_>>().len(),
            v6_on.len(),
            "duplicate IPv6 exclusion CIDRs: {v6_on:?}"
        );

        let v6_cidr_contains = |cidr: &str, ip: Ipv6Addr| -> bool {
            let (net_str, len_str) = cidr.split_once('/').unwrap();
            let net: Ipv6Addr = net_str.parse().unwrap();
            let prefix: u32 = len_str.parse().unwrap();
            let mask = u128::MAX.checked_shl(128 - prefix).unwrap_or(0);
            (u128::from(net) & mask) == (u128::from(ip) & mask)
        };
        for fakeip in ["fc00::1", "fc00:3fff::1"] {
            let ip: Ipv6Addr = fakeip.parse().unwrap();
            assert!(
                !v6_on.iter().any(|c| v6_cidr_contains(c, ip)),
                "IPv6 FakeIP {fakeip} must not be excluded by {v6_on:?}"
            );
        }
        let ula: Ipv6Addr = "fd00::1".parse().unwrap();
        assert!(v6_on.iter().any(|c| v6_cidr_contains(c, ula)));
        assert!(!v6_off.iter().any(|c| v6_cidr_contains(c, ula)));
    }

    fn words(s: &str) -> Vec<String> {
        s.split_whitespace().map(str::to_owned).collect()
    }

    #[test]
    fn legacy_port_rules_yields_exact_delete_for_matching_line() {
        let listing = "-A OUTPUT -o lo -p tcp -m tcp --dport 10808 -m owner --uid-owner 10123 -j REJECT --reject-with tcp-reset\n";
        assert_eq!(
            legacy_port_rules(listing, &[10808, 10809]),
            vec![words(
                "-D OUTPUT -o lo -p tcp -m tcp --dport 10808 -m owner --uid-owner 10123 -j REJECT --reject-with tcp-reset"
            )]
        );
    }

    #[test]
    fn legacy_port_rules_ignores_non_matching_lines() {
        let listing = "\
-P OUTPUT ACCEPT
-A OUTPUT -o lo -p tcp -m tcp --dport 9999 -m owner --uid-owner 10123 -j REJECT --reject-with tcp-reset
-A OUTPUT -o lo -p tcp -m tcp --dport 10808 -j REJECT --reject-with tcp-reset
-A OUTPUT -o lo -p tcp -m tcp --dport 10808 -m owner --uid-owner 10123 -j ACCEPT
-A INPUT -o lo -p tcp -m tcp --dport 10808 -m owner --uid-owner 10123 -j REJECT --reject-with tcp-reset
-A OUTPUT -o wlan0 -p tcp -m tcp --dport 10808 -m owner --uid-owner 10123 -j REJECT --reject-with tcp-reset
";
        assert!(legacy_port_rules(listing, &[10808, 10809]).is_empty());
    }

    #[test]
    fn legacy_port_rules_collects_multiple_uids() {
        let listing = "\
-A OUTPUT -o lo -p tcp -m tcp --dport 10808 -m owner --uid-owner 10123 -j REJECT --reject-with tcp-reset
-A OUTPUT -o lo -p tcp -m tcp --dport 10809 -m owner --uid-owner 10200 -j REJECT --reject-with tcp-reset
";
        assert_eq!(
            legacy_port_rules(listing, &[10808, 10809]),
            vec![
                words(
                    "-D OUTPUT -o lo -p tcp -m tcp --dport 10808 -m owner --uid-owner 10123 -j REJECT --reject-with tcp-reset"
                ),
                words(
                    "-D OUTPUT -o lo -p tcp -m tcp --dport 10809 -m owner --uid-owner 10200 -j REJECT --reject-with tcp-reset"
                ),
            ]
        );
    }

    #[test]
    fn legacy_port_rules_parses_ipv6_listing_the_same_way() {
        // ip6tables -S OUTPUT uses the same shape; only the family differs at the call site.
        let listing = "-A OUTPUT -o lo -p tcp -m tcp --dport 10808 -m owner --uid-owner 10123 -j REJECT --reject-with tcp-reset\n";
        assert_eq!(
            legacy_port_rules(listing, &[10808]),
            vec![words(
                "-D OUTPUT -o lo -p tcp -m tcp --dport 10808 -m owner --uid-owner 10123 -j REJECT --reject-with tcp-reset"
            )]
        );
    }

    #[test]
    fn legacy_port_rules_never_matches_a_negated_rule() {
        // `! --dport 10808` is every port BUT ours; deleting it would remove a rule
        // that does not even match the legacy traffic. Same for `! -o lo`.
        let listing = "\
-A OUTPUT -o lo -p tcp -m tcp ! --dport 10808 -m owner --uid-owner 10123 -j REJECT --reject-with tcp-reset
-A OUTPUT ! -o lo -p tcp -m tcp --dport 10808 -m owner --uid-owner 10123 -j REJECT --reject-with tcp-reset
";
        assert!(legacy_port_rules(listing, &[10808, 10809]).is_empty());
    }

    #[test]
    fn legacy_port_rules_requires_the_exact_reject_and_a_single_uid() {
        let listing = "\
-A OUTPUT -o lo -p tcp -m tcp --dport 10808 -m owner --uid-owner 10123 -j REJECT --reject-with icmp-port-unreachable
-A OUTPUT -o lo -p tcp -m tcp --dport 10808 -m owner --uid-owner 10000-19999 -j REJECT --reject-with tcp-reset
";
        assert!(legacy_port_rules(listing, &[10808, 10809]).is_empty());
        assert!(legacy_port_rules("", &[10808]).is_empty());
    }

    #[test]
    fn legacy_port_rules_accepts_the_doubled_single_uid_print_form() {
        // Some iptables versions print a single uid as `10123-10123`.
        let listing = "-A OUTPUT -o lo -p tcp -m tcp --dport 10808 -m owner --uid-owner 10123-10123 -j REJECT --reject-with tcp-reset\n";
        assert_eq!(
            legacy_port_rules(listing, &[10808]),
            vec![words(
                "-D OUTPUT -o lo -p tcp -m tcp --dport 10808 -m owner --uid-owner 10123-10123 -j REJECT --reject-with tcp-reset"
            )]
        );
    }

    #[test]
    fn legacy_port_rules_rejects_rules_with_extra_match_options() {
        // A third party's REJECT that carries any option the legacy rules never
        // had is not ours: the verbatim delete would remove it.
        let listing = "\
-A OUTPUT -o lo -p tcp -m tcp --dport 10808 --sport 40000 -m owner --uid-owner 10123 -j REJECT --reject-with tcp-reset
-A OUTPUT -d 127.0.0.2/32 -o lo -p tcp -m tcp --dport 10808 -m owner --uid-owner 10123 -j REJECT --reject-with tcp-reset
";
        assert!(legacy_port_rules(listing, &[10808, 10809]).is_empty());
    }

    #[test]
    fn legacy_port_rules_yields_one_delete_per_duplicate_line() {
        let line = "-A OUTPUT -o lo -p tcp -m tcp --dport 10808 -m owner --uid-owner 10123 -j REJECT --reject-with tcp-reset";
        let listing = format!("{line}\n{line}\n");
        assert_eq!(legacy_port_rules(&listing, &[10808]).len(), 2);
    }
}
