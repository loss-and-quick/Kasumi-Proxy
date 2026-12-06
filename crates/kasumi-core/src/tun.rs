//! Runtime tuning for an external TUN engine, resolved from [`AdvancedSettings`].
//!
//! This is the small, transport-shaped subset of the settings an external engine
//! (hev, tun2socks) needs to spawn. It is resolved once where the data-path is started
//! and travels with the start request — on desktop that means across the privilege
//! boundary inside the data-path plan — so neither the root helper nor the Android
//! daemon has to re-read the settings schema to build the engine config.

use serde::{Deserialize, Serialize};

use crate::state::{AdvancedSettings, LogLevel};

// ── Split-tun addresses ──────────────────────────────────────────────────────
// The addresses the desktop and Android data-paths give their userspace tun(s).
// Three independent writers must agree on them: a self-addressing engine (hev)
// assigns them from its YAML, the `ip addr add` routing assigns them for tun2socks,
// and the sing-box native tun bakes them into its inbound. They live here once so a
// renumber can't update some copies and black-hole the rest. The `_CIDR` forms carry
// the interface prefix; `tun_cidrs_match_hosts` guards each host/CIDR pair.

/// Primary tun IPv4 host address.
pub const TUN_IPV4: &str = "198.18.0.1";
/// Primary tun IPv4 address with its interface prefix.
pub const TUN_IPV4_CIDR: &str = "198.18.0.1/15";
/// Primary tun IPv6 host address.
pub const TUN_IPV6: &str = "fdfe:dcba:9876::1";
/// Primary tun IPv6 address with its interface prefix.
pub const TUN_IPV6_CIDR: &str = "fdfe:dcba:9876::1/64";
/// The resolver a Windows desktop tun hands to the OS. It lies inside the primary
/// tun's on-link prefix, so queries to it enter the tun, where the core answers
/// port 53 itself; nothing listens on the address.
pub const TUN_DNS_IPV4: &str = "198.18.0.2";
/// Force-proxy second tun IPv4 host (Android-only; desktop has a single tun).
pub const TUN2_IPV4: &str = "198.19.0.1";
/// Force-proxy second tun IPv4 with its interface prefix.
pub const TUN2_IPV4_CIDR: &str = "198.19.0.1/16";
/// Force-proxy second tun IPv6 host.
pub const TUN2_IPV6: &str = "fdfe:dcba:9877::1";
/// Force-proxy second tun IPv6 with its interface prefix.
pub const TUN2_IPV6_CIDR: &str = "fdfe:dcba:9877::1/64";

/// Private and link-local IPv4 subnets kept off the TUN when `tun_bypass_lan` is
/// enabled, so off-link LAN destinations reached via the default gateway stay direct.
/// Excludes `198.18.0.0/15` (`FAKEIP_INET4_RANGE` / `TUN_IPV4_CIDR`).
pub const PRIVATE_LAN_IPV4_CIDRS: [&str; 4] = [
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
];

/// Private (ULA `fd00::/8`) and link-local (`fe80::/10`) IPv6 subnets kept off the
/// TUN when `tun_bypass_lan` is enabled. Uses `fd00::/8` rather than `fc00::/7`
/// because sing-box allocates IPv6 FakeIPs from `fc00::/18`.
pub const PRIVATE_LAN_IPV6_CIDRS: [&str; 2] = ["fd00::/8", "fe80::/10"];

/// Resolved external-TUN tuning. Numbers are widened to `u32`/`u16` here so the
/// config builders never re-validate the persisted `i64`s.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunOptions {
    pub mtu: u32,
    pub connect_timeout_ms: u32,
    pub tcp_rw_timeout_ms: u32,
    pub udp_rw_timeout_ms: u32,
    pub tcp_buffer_size: u32,
    pub udp_recv_buffer_size: u32,
    /// Log level in the engine's own vocabulary (`debug|info|warn|error`), mapped
    /// from the app log level.
    pub log_level: String,
}

/// Clamp a persisted `i64` knob to `u32`, falling back to `default` when it is
/// non-positive (a corrupt/old value should never disable the engine).
fn knob(value: i64, default: u32) -> u32 {
    if value > 0 {
        value.min(i64::from(u32::MAX)) as u32
    } else {
        default
    }
}

/// Map the app log level to the engine vocabulary hev and tun2socks share. hev has
/// no "none"; the quietest both offer is `error`. An unset app level uses `warn`,
/// hev's own default.
fn hev_log_level(level: Option<LogLevel>) -> &'static str {
    match level {
        Some(LogLevel::Debug) => "debug",
        Some(LogLevel::Info) => "info",
        Some(LogLevel::Warning) => "warn",
        Some(LogLevel::Error) | Some(LogLevel::None) => "error",
        None => "warn",
    }
}

/// Normalize a single IP or CIDR token into a CIDR string (`a.b.c.d/32` or
/// `addr/128` for bare IPs; valid `addr/prefix` kept as-is). Returns `None` for
/// tokens that are neither a valid IP nor a valid CIDR so malformed user input
/// cannot break sing-box config decoding (`netip.ParsePrefix` requires `/`) or
/// OS route installation.
pub fn normalize_cidr(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if let Some((addr_str, len_str)) = s.split_once('/') {
        let addr: std::net::IpAddr = addr_str.trim().parse().ok()?;
        let max_len = if addr.is_ipv4() { 32 } else { 128 };
        let len: u8 = len_str.trim().parse().ok()?;
        if len > max_len {
            return None;
        }
        Some(format!("{addr}/{len}"))
    } else {
        let addr: std::net::IpAddr = s.parse().ok()?;
        let len = if addr.is_ipv4() { 32 } else { 128 };
        Some(format!("{addr}/{len}"))
    }
}

impl AdvancedSettings {
    /// Resolve the external-TUN tuning from the global settings.
    pub fn tun_options(&self) -> TunOptions {
        TunOptions {
            mtu: knob(self.tun_mtu, 9000),
            connect_timeout_ms: knob(self.tun_connect_timeout_ms, 10_000),
            tcp_rw_timeout_ms: knob(self.tun_tcp_rw_timeout_ms, 300_000),
            udp_rw_timeout_ms: knob(self.tun_udp_rw_timeout_ms, 60_000),
            tcp_buffer_size: knob(self.tun_tcp_buffer_size, 65_536),
            udp_recv_buffer_size: knob(self.tun_udp_recv_buffer_size, 524_288),
            log_level: hev_log_level(self.log_level).to_owned(),
        }
    }

    /// The user's TUN-exclude CIDRs, parsed from the raw
    /// `tun_exclude_addresses` string. Comma- or newline/whitespace-separated; bare
    /// IPs are normalized to `/32` or `/128` and invalid tokens dropped. De-dup/sort
    /// is the caller's job (the bypass sets collect into a `HashSet`), so this
    /// returns nothing extra when the setting is unset — the proxy-server bypass
    /// still applies on its own.
    pub fn tun_exclude_cidrs(&self) -> Vec<String> {
        self.tun_exclude_addresses
            .as_deref()
            .map(|raw| {
                raw.split(|c: char| c == ',' || c.is_whitespace())
                    .filter_map(normalize_cidr)
                    .collect()
            })
            .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tun_cidrs_match_hosts() {
        // A `_CIDR` const must be its host address plus a prefix, so the two forms
        // can't drift when someone renumbers the tun.
        for (host, cidr) in [
            (TUN_IPV4, TUN_IPV4_CIDR),
            (TUN_IPV6, TUN_IPV6_CIDR),
            (TUN2_IPV4, TUN2_IPV4_CIDR),
            (TUN2_IPV6, TUN2_IPV6_CIDR),
        ] {
            assert!(
                cidr.starts_with(&format!("{host}/")),
                "{cidr} is not {host} + a prefix"
            );
        }
    }

    #[test]
    fn tun_dns_is_on_link_but_not_the_tun_itself() {
        use std::net::Ipv4Addr;
        let addr = |s: &str| u32::from(s.parse::<Ipv4Addr>().unwrap());
        let net = |cidr: &str| {
            let (host, len) = cidr.split_once('/').unwrap();
            let mask = u32::MAX << (32 - len.parse::<u32>().unwrap());
            (addr(host) & mask, mask)
        };
        let dns = addr(TUN_DNS_IPV4);
        let (tun_net, tun_mask) = net(TUN_IPV4_CIDR);
        let (tun2_net, tun2_mask) = net(TUN2_IPV4_CIDR);
        assert_eq!(dns & tun_mask, tun_net);
        assert_ne!(dns & tun2_mask, tun2_net);
        assert_ne!(TUN_DNS_IPV4, TUN_IPV4);
    }

    #[test]
    fn options_from_defaults() {
        let o = AdvancedSettings::default().tun_options();
        assert_eq!(o.mtu, 9000);
        assert_eq!(o.connect_timeout_ms, 10_000);
        assert_eq!(o.log_level, "warn");
    }

    #[test]
    fn knob_falls_back_on_garbage() {
        assert_eq!(knob(-1, 9000), 9000);
        assert_eq!(knob(0, 9000), 9000);
        assert_eq!(knob(1400, 9000), 1400);
    }

    #[test]
    fn log_level_maps_to_hev_vocab() {
        let warn = AdvancedSettings {
            log_level: Some(LogLevel::Warning),
            ..Default::default()
        };
        assert_eq!(warn.tun_options().log_level, "warn");
        let none = AdvancedSettings {
            log_level: Some(LogLevel::None),
            ..Default::default()
        };
        assert_eq!(none.tun_options().log_level, "error");
    }

    #[test]
    fn exclude_cidrs_empty_when_unset() {
        assert!(AdvancedSettings::default().tun_exclude_cidrs().is_empty());
    }

    #[test]
    fn exclude_cidrs_split_on_commas_and_newlines() {
        let s = AdvancedSettings {
            tun_exclude_addresses: Some("172.17.0.0/16,\n172.18.0.0/12 , 10.8.0.0/24".into()),
            ..Default::default()
        };
        assert_eq!(
            s.tun_exclude_cidrs(),
            vec!["172.17.0.0/16", "172.18.0.0/12", "10.8.0.0/24"]
        );
    }

    #[test]
    fn exclude_cidrs_normalize_bare_ips_and_drop_invalid() {
        let s = AdvancedSettings {
            tun_exclude_addresses: Some(
                "192.168.1.1\n192.168.2.1, 2001:db8::1, 172.17.0.0/16, not-an-ip, 1.2.3.4/33"
                    .into(),
            ),
            ..Default::default()
        };
        assert_eq!(
            s.tun_exclude_cidrs(),
            vec![
                "192.168.1.1/32",
                "192.168.2.1/32",
                "2001:db8::1/128",
                "172.17.0.0/16",
            ]
        );
    }

    #[test]
    fn private_lan_cidrs_cover_lan_and_exclude_fakeip_and_tun_ranges() {
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

        let cidr_contains = |cidr: &str, ip: IpAddr| -> bool {
            let (net_str, len_str) = cidr.split_once('/').unwrap();
            let prefix: u32 = len_str.parse().unwrap();
            match (net_str.parse::<IpAddr>().unwrap(), ip) {
                (IpAddr::V4(net), IpAddr::V4(addr)) => {
                    let mask = u32::MAX.checked_shl(32 - prefix).unwrap_or(0);
                    (u32::from(net) & mask) == (u32::from(addr) & mask)
                }
                (IpAddr::V6(net), IpAddr::V6(addr)) => {
                    let mask = u128::MAX.checked_shl(128 - prefix).unwrap_or(0);
                    (u128::from(net) & mask) == (u128::from(addr) & mask)
                }
                _ => false,
            }
        };
        let v4_covered = |s: &str| {
            let ip = IpAddr::V4(s.parse::<Ipv4Addr>().unwrap());
            PRIVATE_LAN_IPV4_CIDRS.iter().any(|c| cidr_contains(c, ip))
        };
        let v6_covered = |s: &str| {
            let ip = IpAddr::V6(s.parse::<Ipv6Addr>().unwrap());
            PRIVATE_LAN_IPV6_CIDRS.iter().any(|c| cidr_contains(c, ip))
        };

        // FakeIP / TUN ranges must never be bypassed as private LAN.
        assert!(!v4_covered("198.18.0.1"));
        assert!(!v4_covered("198.19.0.1"));
        assert!(!v6_covered("fc00::1"));
        assert!(!v6_covered("fc00::1234"));

        // Public addresses are not covered.
        assert!(!v4_covered("8.8.8.8"));
        assert!(!v4_covered("172.15.255.254"));
        assert!(!v4_covered("172.32.0.1"));
        assert!(!v6_covered("2001:4860:4860::8888"));

        // Private and link-local LAN addresses are covered.
        for ip in [
            "10.0.0.1",
            "172.16.0.1",
            "172.31.255.254",
            "192.168.1.4",
            "169.254.1.1",
        ] {
            assert!(v4_covered(ip), "{ip} should be covered");
        }
        for ip in ["fd00::1", "fd12:3456::1", "fe80::1"] {
            assert!(v6_covered(ip), "{ip} should be covered");
        }
    }
}
