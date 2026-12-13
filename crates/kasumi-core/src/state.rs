//! Groups, subscriptions, routing rules, asset files, the global advanced
//! settings and the top-level app state. Field names/defaults are fixed by the
//! persisted `app-state.json` shape so old data round-trips on read.

use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::contract::FetchMode;
use crate::enums::{CoreEngine, TunEngine};
use crate::profile::{Profile, Protocol};

/// Machine-readable codes for persisted-state read failures. Serialized as their
/// camelCase name so a client can branch on the code; never carry stored credentials or
/// raw decoder detail into the wire format. The backend maps these onto
/// [`CommandErrorCode`]. No caller classifies an error by substring — it matches the
/// code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub enum StateReadErrorCode {
    /// A state file could not be read (IO error, permission, etc.).
    Unreadable,
    /// A state file is not valid JSON.
    NotJson,
    /// A state file is not the expected app-state shape.
    WrongShape,
    /// The `schemaVersion` stamp is present but not a usable integer.
    SchemaMalformed,
    /// The `schemaVersion` stamp is newer than this build reads.
    SchemaTooNew,
    /// A required companion state file is missing (legacy migration only).
    MissingCompanion,
}

/// A fail-closed persisted-state read failure. Carry the code; the Display contains
/// only the file/category, never the stored values.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub struct StateReadError {
    pub code: StateReadErrorCode,
    pub message: String,
}

impl StateReadError {
    pub fn unreadable<P: AsRef<Path>>(path: P, source: impl Into<String>) -> Self {
        let source = source.into();
        let path = path.as_ref();
        Self {
            code: StateReadErrorCode::Unreadable,
            message: format!("cannot read {}: {}", path.display(), source),
        }
    }
    pub fn not_json<P: AsRef<Path>>(path: P, source: impl Into<String>) -> Self {
        let source = source.into();
        let path = path.as_ref();
        Self {
            code: StateReadErrorCode::NotJson,
            message: format!("{}: is not valid JSON: {}", path.display(), source),
        }
    }
    pub fn wrong_shape<P: AsRef<Path>>(path: P, source: impl Into<String>) -> Self {
        let source = source.into();
        let path = path.as_ref();
        Self {
            code: StateReadErrorCode::WrongShape,
            message: format!(
                "{}: is not the expected app-state shape: {}",
                path.display(),
                source
            ),
        }
    }
    pub fn schema_too_new<P: AsRef<Path>>(path: P, source: impl Into<String>) -> Self {
        let source = source.into();
        let path = path.as_ref();
        Self {
            code: StateReadErrorCode::SchemaTooNew,
            message: format!(
                "{}: has a too-new schema version: {}",
                path.display(),
                source
            ),
        }
    }
    pub fn schema_malformed<P: AsRef<Path>>(path: P, source: impl Into<String>) -> Self {
        let source = source.into();
        let path = path.as_ref();
        Self {
            code: StateReadErrorCode::SchemaMalformed,
            message: format!(
                "{}: has a malformed schema version: {}",
                path.display(),
                source
            ),
        }
    }
    pub fn missing_companion<P: AsRef<Path>>(
        primary: P,
        companion: P,
        source: impl Into<String>,
    ) -> Self {
        let source = source.into();
        let primary = primary.as_ref();
        let companion = companion.as_ref();
        Self {
            code: StateReadErrorCode::MissingCompanion,
            message: format!(
                "{}: is missing while {} exists: {}",
                primary.display(),
                companion.display(),
                source
            ),
        }
    }
}

impl std::fmt::Display for StateReadErrorCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let name = match self {
            StateReadErrorCode::Unreadable => "unreadable",
            StateReadErrorCode::NotJson => "not-json",
            StateReadErrorCode::WrongShape => "wrong-shape",
            StateReadErrorCode::SchemaMalformed => "schema-malformed",
            StateReadErrorCode::SchemaTooNew => "schema-too-new",
            StateReadErrorCode::MissingCompanion => "missing-companion",
        };
        f.write_str(name)
    }
}

impl std::fmt::Display for StateReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} ({})", self.message, self.code)
    }
}

impl std::error::Error for StateReadError {}

pub use crate::request_identity::{RequestClient, RequestIdentityDefaults, SubRequestOverrides};
use crate::route::{Route, RuleBlock};
pub use crate::sub_meta_types::{
    AuditEntry, AuditOutcome, ChangeAction, ChangeDecision, ContentHint, MetaRisk, NoticeColor,
    PayloadKind, PendingChange, ProviderInfo, ProviderNotice, RoutingImport, SubErrorKind,
    SubWarning, TrafficInfo, TunnelSetting,
};

// Default local inbound ports used when settings leave them unset.
pub const DEFAULT_LOCAL_SOCKS_PORT: u16 = 10808;
pub const DEFAULT_LOCAL_HTTP_PORT: u16 = 10809;
pub const DEFAULT_LOCAL_PAC_PORT: u16 = 10811;

/// Port of the `force-in` socks inbound, derived from the user-facing ports. This
/// inbound routes straight to the `proxy` outbound, bypassing the geo rules — used
/// for the app's own fetches (subscriptions/assets) when the proxy is wanted
/// regardless of routing.
///
/// Sits at `socks + 2` (the default layout is socks, http = socks + 1, force =
/// socks + 2). A custom `http_port` could land on `socks + 2`, so step past it when
/// it does — `force-in` and `http-in` must never claim the same port or the core
/// won't bind. Near the top of the port range, step through port 1 instead of
/// saturating. Deterministic in `(socks, http)`, so the config builders and the
/// platform `proxy_status` compute the identical port without coordinating.
pub const fn force_socks_port(socks: u16, http: u16) -> u16 {
    let candidate = if socks > u16::MAX - 2 {
        socks - (u16::MAX - 2)
    } else {
        socks + 2
    };
    if candidate == http {
        if socks > u16::MAX - 3 {
            socks - (u16::MAX - 3)
        } else {
            socks + 3
        }
    } else {
        candidate
    }
}

/// A local listener the settings give a port to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, specta::Type)]
#[serde(rename_all = "lowercase")]
pub enum LocalPort {
    Socks,
    Http,
    /// The desktop PAC server (`pac` proxy mode).
    Pac,
    /// The core's `force-in` inbound ([`force_socks_port`]).
    Force,
}

/// Two local listeners set to one port: only one of them could bind it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub struct PortCollision {
    pub port: u16,
    pub first: LocalPort,
    pub second: LocalPort,
}

impl std::fmt::Display for PortCollision {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let name = |p: LocalPort| match p {
            LocalPort::Socks => "SOCKS",
            LocalPort::Http => "HTTP",
            LocalPort::Pac => "PAC",
            LocalPort::Force => "force-proxy SOCKS",
        };
        write!(
            f,
            "the {} and {} ports are both {}",
            name(self.first),
            name(self.second),
            self.port
        )
    }
}

impl AdvancedSettings {
    /// Every pair of local listeners these settings put on one port. `pac`
    /// says whether the platform runs the PAC server at all (desktop only).
    pub fn port_collisions(&self, pac: bool) -> Vec<PortCollision> {
        self.port_collisions_for(pac, false)
    }

    /// [`Self::port_collisions`] for a resolved launch: `mixed_socks_http`
    /// says this engine binds SOCKS+HTTP as one mixed listener when they
    /// share a port (sing-box), so that pair is not a collision.
    pub fn port_collisions_for(&self, pac: bool, mixed_socks_http: bool) -> Vec<PortCollision> {
        let socks = self.local_socks_port.unwrap_or(DEFAULT_LOCAL_SOCKS_PORT);
        let http = self.local_http_port.unwrap_or(DEFAULT_LOCAL_HTTP_PORT);
        let mut ports = vec![
            (LocalPort::Socks, socks),
            (LocalPort::Http, http),
            (LocalPort::Force, force_socks_port(socks, http)),
        ];
        if mixed_socks_http {
            // The saved HTTP port is not a listener on this launch at all
            // (only an input to deriving the force port): exclude it, while
            // PAC (when present) is still checked against the mixed port.
            ports.remove(1);
        }
        if pac {
            ports.push((
                LocalPort::Pac,
                self.local_pac_port.unwrap_or(DEFAULT_LOCAL_PAC_PORT),
            ));
        }
        let mut collisions = Vec::new();
        for (i, &(first, port)) in ports.iter().enumerate() {
            for &(second, other) in &ports[i + 1..] {
                if other == port {
                    collisions.push(PortCollision {
                        port,
                        first,
                        second,
                    });
                }
            }
        }
        collisions
    }

    /// The first pair of local listeners these settings put on one port. `pac`
    /// says whether the platform runs the PAC server at all (desktop only).
    pub fn port_collision(&self, pac: bool) -> Option<PortCollision> {
        self.port_collisions(pac).into_iter().next()
    }

    /// [`Self::port_collision`] for a resolved launch (see
    /// [`Self::port_collisions_for`]).
    pub fn port_collision_for(&self, pac: bool, mixed_socks_http: bool) -> Option<PortCollision> {
        self.port_collisions_for(pac, mixed_socks_http)
            .into_iter()
            .next()
    }

    /// The first port collision in `self` that was not already present in `prev`.
    pub fn new_port_collision(&self, prev: &Self, pac: bool) -> Option<PortCollision> {
        let prev_collisions = prev.port_collisions(pac);
        self.port_collisions(pac)
            .into_iter()
            .find(|c| !prev_collisions.contains(c))
    }

    /// The timeout for a connectivity/latency check — the per-profile ping/latency
    /// test and the background "Check connection" probe — clamped to
    /// [`MIN_CONNECTIVITY_CHECK_TIMEOUT_MS`]..[`MAX_CONNECTIVITY_CHECK_TIMEOUT_MS`]
    /// so a hand-edited state file can't give 0 or a runaway value.
    pub fn connectivity_check_timeout(&self) -> Duration {
        Duration::from_millis(self.connectivity_check_timeout_ms.clamp(
            MIN_CONNECTIVITY_CHECK_TIMEOUT_MS,
            MAX_CONNECTIVITY_CHECK_TIMEOUT_MS,
        ) as u64)
    }

    /// The timeout for a speed test, clamped to
    /// [`MIN_SPEED_TEST_TIMEOUT_MS`]..[`MAX_SPEED_TEST_TIMEOUT_MS`].
    pub fn speed_test_timeout(&self) -> Duration {
        Duration::from_millis(
            self.speed_test_timeout_ms
                .clamp(MIN_SPEED_TEST_TIMEOUT_MS, MAX_SPEED_TEST_TIMEOUT_MS) as u64,
        )
    }
}

// Default probe URLs used when delayTestUrl/speedTestUrl are unset.
pub const DEFAULT_DELAY_TEST_URL: &str = "https://www.gstatic.com/generate_204";
pub const DEFAULT_SPEED_TEST_URL: &str = "http://speed.cloudflare.com/__down?bytes=10000000";

// Default upstream resolvers when remoteDns is unset (sing-box uses the first, xray the list).
pub const DEFAULT_REMOTE_DNS: [&str; 2] = ["1.1.1.1", "8.8.8.8"];
// fake-IP v4 range for the fakeDns feature, shared by both engines.
pub const FAKEIP_INET4_RANGE: &str = "198.18.0.0/15";
// Default log-rotation cap (KB).
pub const DEFAULT_LOG_ROTATE_KB: i64 = 512;
// Default interval (minutes) for the headless geosite/geoip auto-update (24h). One
// global cadence covers every asset file; the UI offers a few coarse presets.
pub const DEFAULT_ASSET_UPDATE_INTERVAL: i64 = 1440;
// Floor (minutes) for that interval, matching the smallest preset the UI offers.
// Geo data changes slowly and each fetch is multi-megabyte, so the updater clamps
// to this rather than honouring a smaller value from a hand-edited state file.
pub const MIN_ASSET_UPDATE_INTERVAL: i64 = 360;

// Default (ms) and clamp bounds for the connectivity/latency-check timeout (the
// per-profile ping/latency test and the background "Check connection" probe) and
// the speed-test timeout. The accessors clamp to these so a hand-edited state
// file can't give 0 or a runaway value.
pub const DEFAULT_CONNECTIVITY_CHECK_TIMEOUT_MS: i64 = 8_000;
pub const MIN_CONNECTIVITY_CHECK_TIMEOUT_MS: i64 = 1_000;
pub const MAX_CONNECTIVITY_CHECK_TIMEOUT_MS: i64 = 60_000;
pub const DEFAULT_SPEED_TEST_TIMEOUT_MS: i64 = 15_000;
pub const MIN_SPEED_TEST_TIMEOUT_MS: i64 = 5_000;
pub const MAX_SPEED_TEST_TIMEOUT_MS: i64 = 120_000;

/// The base group that must always exist (default `groupId`, can't be deleted).
pub const BASE_GROUP_ID: &str = "g-main";
pub const BASE_GROUP_NAME: &str = "Main";

/// A profile group (`GroupSchema`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub struct Group {
    pub id: String,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub sub_id: Option<String>,
}

/// Whether a new subscription refreshes on a schedule before the user turns it on.
pub const NEW_SUB_AUTO_UPDATE: bool = false;
/// The refresh interval (minutes) a new subscription starts with: every 6 hours.
pub const NEW_SUB_INTERVAL: i64 = 360;

/// A subscription source (`SubscriptionSchema`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub struct Subscription {
    pub id: String,
    pub remarks: String,
    pub url: String,
    pub enabled: bool,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub group_id: Option<String>,
    pub auto_update: bool,
    pub interval: i64,
    pub allow_insecure: bool,
    pub user_agent: String,
    pub filter: String,
    #[serde(default)]
    pub update_mode: FetchMode,
    pub last_updated: String,
    pub count: i64,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub last_error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub prev_profile: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub next_profile: Option<String>,
    /// What the provider says about this subscription (auto-applied Display keys).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<ProviderInfo>,
    /// The user typed `remarks`; a provider title no longer renames it.
    #[serde(default)]
    pub manual_title: bool,
    /// `profile-update-interval`, already clamped by happ-sub to 1..=730 hours.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_interval_hours: Option<u32>,
    /// The user's own `interval` (minutes) wins over the provider's.
    #[serde(default)]
    pub interval_override: bool,
    /// `subscription-request-timeout`, clamped to 5..=15 s.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_timeout_secs: Option<u32>,
    #[serde(default)]
    pub body_encrypted: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<SubWarning>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error_kind: Option<SubErrorKind>,
    /// Where this subscription's request identity departs from the Settings one.
    #[serde(default, skip_serializing_if = "SubRequestOverrides::is_empty")]
    pub request: SubRequestOverrides,
    /// The client the fetch presents itself as.
    #[serde(default, skip_serializing_if = "RequestClient::is_happ")]
    pub client: RequestClient,
    /// Provider keys that wait for the user's answer.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pending_changes: Vec<PendingChange>,
    /// The user's answers, so an answered value is not asked about again.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub decisions: Vec<ChangeDecision>,
    /// Newest first, at most [`crate::sub_policy::AUDIT_MAX`] entries.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub audit: Vec<AuditEntry>,
    /// The accepted `fallback-url`, fetched when the subscription URL fails.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback_url: Option<String>,
    /// `allow_insecure` came from an accepted provider `insecure`, not from the URL.
    #[serde(default)]
    pub insecure_by_provider: bool,
    /// The user agreed to import the full Xray configs this provider sends.
    #[serde(default)]
    pub allow_provider_configs: bool,
}

/// Transport scope of a routing rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, specta::Type)]
#[serde(rename_all = "lowercase")]
pub enum RuleNetwork {
    Tcp,
    Udp,
    #[serde(rename = "tcp,udp")]
    TcpUdp,
}

/// A custom routing rule (`RoutingRuleSchema`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub struct RoutingRule {
    pub id: String,
    pub remarks: String,
    pub enabled: bool,
    pub outbound_tag: String,
    /// Typed form of `outbound_tag`. Rust domain logic reads this (see
    /// [`RoutingRule::route_target`]); the string is its legacy projection,
    /// kept in sync by the core fixups.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<crate::proxy_group::RouteTarget>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub domain: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub ip: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub port: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub network: Option<RuleNetwork>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub protocol: Option<Vec<String>>,
    /// Local processes that opened the connection: a bare name (`curl`), an
    /// absolute path (`/usr/bin/curl`), or a directory ending in `/`. Only
    /// connections made on this machine carry a process, and only a core that
    /// sees the app's own socket can tell (sing-box's tun, or any core addressed
    /// directly through its local proxy port).
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub process: Option<Vec<String>>,
    /// Android package names of the app that opened the connection (sing-box only).
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub package_name: Option<Vec<String>>,
    /// Source addresses/CIDRs, e.g. LAN clients using the shared proxy port.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub source_ip: Option<Vec<String>>,
}

impl RoutingRule {
    /// The typed destination: the stored typed target when present, otherwise
    /// decoded from the legacy `outbound_tag` projection.
    pub fn route_target(&self) -> crate::proxy_group::RouteTarget {
        self.target
            .clone()
            .unwrap_or_else(|| crate::proxy_group::RouteTarget::from_legacy_tag(&self.outbound_tag))
    }

    /// The destination under the shared typed-vs-legacy precedence with
    /// stored-profile context (`profile_ids`): a legacy-only tag naming a
    /// stored profile (`active`, `group:<id>`) keeps its profile
    /// meaning instead of decoding context-free into a special/group target.
    /// Builder and export paths without a compiled plan resolve through
    /// this so they agree with the plan; [`Self::route_target`] remains for
    /// context-free callers (analysis) that have no profile set.
    pub fn route_target_in(
        &self,
        profile_ids: &std::collections::HashSet<String>,
    ) -> crate::proxy_group::RouteTarget {
        crate::proxy_group::resolve_route_target(
            self.target.as_ref(),
            &self.outbound_tag,
            profile_ids,
        )
    }

    /// Set the typed destination and its legacy string projection together.
    pub fn set_route_target(&mut self, target: crate::proxy_group::RouteTarget) {
        self.outbound_tag = target.legacy_tag();
        self.target = Some(target);
    }
}

/// A downloadable asset (geoip/geosite) the daemon keeps current (`AssetFileSchema`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub struct AssetFile {
    pub id: String,
    pub remarks: String,
    pub url: String,
    /// Epoch-ms of last refresh, or `null` if never fetched (required + nullable).
    pub last_updated: Option<i64>,
    pub locked: bool,
}

// ---- AdvancedSettings enums ----

/// How traffic is routed. `bypass-lan` is a legacy alias mapped to `global`.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
    Default,
    strum::EnumIter,
    specta::Type,
)]
#[serde(rename_all = "lowercase")]
pub enum RoutingMode {
    #[default]
    #[serde(alias = "bypass-lan")]
    Global,
    Custom,
    Rules,
}

/// How the data path captures traffic. `tun` (default) brings up a system-wide
/// tun device and rewrites OS routing — it needs the privileged data-path. The
/// other modes run the core with only its local socks/http inbound: `proxy-only`
/// leaves the OS untouched (the user points apps at the port), `system` sets the
/// OS proxy to that inbound, `pac` serves a PAC the OS is pointed at. These are
/// mutually exclusive — there is no "tun + system proxy" combination, since the
/// tun already captures everything.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default, specta::Type)]
#[serde(rename_all = "kebab-case")]
pub enum ProxyMode {
    #[default]
    Tun,
    ProxyOnly,
    System,
    Pac,
}

/// Xray domain resolution strategy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default, specta::Type)]
pub enum DomainStrategy {
    #[serde(rename = "AsIs")]
    AsIs,
    #[default]
    #[serde(rename = "IPIfNonMatch")]
    IpIfNonMatch,
    #[serde(rename = "IPOnDemand")]
    IpOnDemand,
}

/// sing-box domain resolution strategy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default, specta::Type)]
#[serde(rename_all = "snake_case")]
pub enum SingboxDomainStrategy {
    #[default]
    PreferIpv4,
    PreferIpv6,
    Ipv4Only,
    Ipv6Only,
}

/// How sing-box fragments the TLS handshake when `fragment` is on (xray splits
/// by `fragment_packets`/`length`/`delay` instead). `record` splits the
/// ClientHello into several TLS records; `segment` sends it as several TCP
/// segments, waiting for each to be acknowledged — slower, upstream advises trying
/// records first; `both` does both.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
    Default,
    strum::EnumIter,
    specta::Type,
)]
#[serde(rename_all = "lowercase")]
pub enum SingboxFragment {
    #[default]
    Record,
    Segment,
    Both,
}

/// Mux xudp-over-443 handling.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, specta::Type)]
#[serde(rename_all = "lowercase")]
pub enum MuxXudp443 {
    Reject,
    Proxy,
}

/// Core log verbosity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, specta::Type)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    Debug,
    Info,
    Warning,
    Error,
    None,
}

/// Which apps the tun captures by default (per-app filtering base).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default, specta::Type)]
#[serde(rename_all = "lowercase")]
pub enum AppCaptureMode {
    #[default]
    All,
    None,
}

/// Per-app override against the capture mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, specta::Type)]
#[serde(rename_all = "kebab-case")]
pub enum AppFilterMode {
    ForceProxy,
    Bypass,
}

/// The Android uid an `appFilter` key (`pkg:uid`) names; `None` for a key that names
/// no uid, like a desktop `exe:` program.
pub fn app_filter_uid(key: &str) -> Option<u32> {
    let (_, uid) = key.rsplit_once(':')?;
    let digits = !uid.is_empty() && uid.bytes().all(|b| b.is_ascii_digit());
    digits.then(|| uid.parse().ok()).flatten()
}

/// Global advanced settings (`AdvancedSettingsSchema`). Optional fields omit when
/// unset; the rest always serialize with their Zod defaults (see [`Default`]).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, specta::Type)]
#[serde(rename_all = "camelCase", default)]
pub struct AdvancedSettings {
    pub routing_mode: RoutingMode,
    /// How the data path captures traffic (tun vs proxy-only/system/pac). Desktop
    /// only; platforms without proxy-mode support (Android) always run tun.
    pub proxy_mode: ProxyMode,
    pub domain_sniffing: bool,
    pub route_only: bool,
    pub domain_strategy: DomainStrategy,
    pub domain_strategy4_singbox: SingboxDomainStrategy,
    pub strict_route: bool,
    /// Keep private LAN subnets off the TUN so local and cross-subnet LAN traffic
    /// stays direct. Turn off only if a private address must go through the proxy.
    pub tun_bypass_lan: bool,
    /// Android only: also route the traffic of devices tethered to the phone (Wi-Fi
    /// hotspot, USB, Bluetooth) through the proxy. Off, tethered clients go out
    /// directly as they always did. Takes effect live, without a restart.
    pub proxy_tethering: bool,
    pub dns_via_proxy: bool,
    pub fake_dns: bool,
    pub prefer_ipv6: bool,
    pub mux: bool,
    pub mux_concurrency: i64,
    pub ping_concurrency: i64,
    pub speed_concurrency: i64,
    pub auto_start: bool,
    /// Periodically fetch `delay_test_url` through the running core to tell
    /// Connected from NoInternet and keep the active profile's ping fresh. Off, the
    /// status trusts the process state alone and nothing is sent in the background.
    pub connectivity_check: bool,
    /// Timeout (ms) for a connectivity/latency check — the per-profile ping/latency
    /// test and the background "Check connection" probe. See
    /// [`connectivity_check_timeout`](Self::connectivity_check_timeout).
    pub connectivity_check_timeout_ms: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mux_xudp_concurrency: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mux_xudp443: Option<MuxXudp443>,
    pub fragment: bool,
    pub fragment_packets: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fragment_length: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fragment_delay: Option<String>,
    pub singbox_fragment: SingboxFragment,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub log_level: Option<LogLevel>,
    /// Verbosity of the app's own log — the daemon, the GUI and the privileged
    /// helper — which is a separate stream from the cores' `log_level` above: those
    /// land in xray.log / singbox.log, these in daemon.log. `None` leaves the
    /// facade's own default in place (our areas at debug, dependencies at info).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app_log_level: Option<LogLevel>,
    pub log_rotate_max_kb: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local_socks_port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local_http_port: Option<u16>,
    /// The loopback port the desktop PAC server binds in `pac` mode.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local_pac_port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remote_dns: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub domestic_dns: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dns_hosts: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ipv6_enabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub socks_username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub socks_password: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delay_test_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub speed_test_url: Option<String>,
    /// Timeout (ms) for a speed test. See [`speed_test_timeout`](Self::speed_test_timeout).
    pub speed_test_timeout_ms: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub custom_routing: Option<String>,
    pub core_by_protocol: BTreeMap<Protocol, CoreEngine>,
    pub app_capture_mode: AppCaptureMode,
    pub app_filter: BTreeMap<String, AppFilterMode>,
    pub dedup_on_update: bool,
    pub allow_non_localhost: bool,
    // ---- Geo asset auto-update ----
    /// Headless geosite/geoip auto-update: refresh the asset files on an interval.
    pub asset_auto_update: bool,
    /// Asset auto-update interval in minutes (shared by all asset files), floored
    /// at [`MIN_ASSET_UPDATE_INTERVAL`] by the updater.
    pub asset_update_interval: i64,
    /// Fetch mode for both manual and headless asset downloads.
    pub asset_update_mode: FetchMode,
    // ---- TUN engine (per-core selection) ----
    /// Which TUN engine each core uses; missing entries fall back to
    /// [`crate::core::default_tun_for`] (sing-box→SingboxTun, xray→Tun2socks).
    pub tun_by_core: BTreeMap<CoreEngine, TunEngine>,
    /// MTU of the TUN interface (sing-box native tun; external engines too).
    pub tun_mtu: i64,
    /// Connect timeout (ms) for external TUN engines (hev `misc.connect-timeout`).
    pub tun_connect_timeout_ms: i64,
    /// TCP read/write timeout (ms) (hev `misc.tcp-read-write-timeout`).
    pub tun_tcp_rw_timeout_ms: i64,
    /// UDP read/write timeout (ms) (hev `misc.udp-read-write-timeout`, tun2socks
    /// `udp-timeout`).
    pub tun_udp_rw_timeout_ms: i64,
    /// Per-session TCP buffer size in bytes (hev `misc.tcp-buffer-size`, tun2socks
    /// `tcp-send/receive-buffer-size`).
    pub tun_tcp_buffer_size: i64,
    /// UDP receive buffer (SO_RCVBUF) size in bytes (hev `misc.udp-recv-buffer-size`).
    pub tun_udp_recv_buffer_size: i64,
    /// Comma- or newline-separated CIDRs the tun must not capture (e.g. docker
    /// bridge networks like `172.17.0.0/16`). Empty/`None` = nothing extra excluded.
    /// Parsed into a `Vec<String>` and merged with the proxy-server bypass wherever
    /// that set is computed — sing-box `route_exclude_address` and the external-tun
    /// host-routes — so the same setting works on every engine.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tun_exclude_addresses: Option<String>,
    // ---- Subscription requests ----
    pub request_identity: RequestIdentityDefaults,
    /// The notice about the Happ-style request identity was dismissed.
    pub identity_notice_dismissed: bool,
}

impl Default for AdvancedSettings {
    fn default() -> Self {
        Self {
            routing_mode: RoutingMode::Global,
            proxy_mode: ProxyMode::Tun,
            domain_sniffing: true,
            route_only: false,
            domain_strategy: DomainStrategy::IpIfNonMatch,
            domain_strategy4_singbox: SingboxDomainStrategy::PreferIpv4,
            strict_route: false,
            tun_bypass_lan: true,
            proxy_tethering: false,
            dns_via_proxy: true,
            fake_dns: false,
            prefer_ipv6: false,
            mux: false,
            mux_concurrency: 8,
            ping_concurrency: 3,
            speed_concurrency: 1,
            auto_start: true,
            connectivity_check: true,
            connectivity_check_timeout_ms: DEFAULT_CONNECTIVITY_CHECK_TIMEOUT_MS,
            mux_xudp_concurrency: None,
            mux_xudp443: None,
            fragment: false,
            fragment_packets: "tlshello".into(),
            fragment_length: None,
            fragment_delay: None,
            singbox_fragment: SingboxFragment::Record,
            log_level: None,
            app_log_level: None,
            log_rotate_max_kb: DEFAULT_LOG_ROTATE_KB,
            local_socks_port: None,
            local_http_port: None,
            local_pac_port: None,
            remote_dns: None,
            domestic_dns: None,
            dns_hosts: None,
            ipv6_enabled: None,
            socks_username: None,
            socks_password: None,
            delay_test_url: None,
            speed_test_url: None,
            speed_test_timeout_ms: DEFAULT_SPEED_TEST_TIMEOUT_MS,
            custom_routing: None,
            core_by_protocol: BTreeMap::new(),
            app_capture_mode: AppCaptureMode::All,
            app_filter: BTreeMap::new(),
            dedup_on_update: false,
            allow_non_localhost: false,
            asset_auto_update: false,
            asset_update_interval: DEFAULT_ASSET_UPDATE_INTERVAL,
            asset_update_mode: FetchMode::default(),
            tun_by_core: BTreeMap::new(),
            tun_mtu: 9000,
            // hev upstream defaults (mirror its built-in values, so an unedited
            // config behaves exactly like stock hev).
            tun_connect_timeout_ms: 10_000,
            tun_tcp_rw_timeout_ms: 300_000,
            tun_udp_rw_timeout_ms: 60_000,
            tun_tcp_buffer_size: 65_536,
            tun_udp_recv_buffer_size: 524_288,
            tun_exclude_addresses: None,
            request_identity: RequestIdentityDefaults::default(),
            identity_notice_dismissed: false,
        }
    }
}

/// The persisted top-level state (`AppStateSchema`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub struct AppState {
    #[serde(default)]
    pub profiles: Vec<Profile>,
    pub groups: Vec<Group>,
    pub subscriptions: Vec<Subscription>,
    /// The flat rule list of versions before routes. Only read: normalization
    /// folds it into a block of the default route, so it is never written back.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub routing_rules: Vec<RoutingRule>,
    /// Named rule lists that routes line up; see [`crate::route`].
    #[serde(default)]
    pub rule_blocks: Vec<RuleBlock>,
    /// Which blocks each profile runs with; the default route comes first.
    #[serde(default)]
    pub routes: Vec<Route>,
    #[serde(default)]
    pub asset_files: Vec<AssetFile>,
    pub settings: AdvancedSettings,
    /// Active profile id, or `null` (required + nullable). Legacy projection
    /// of `active_target`: the profile id when the active target is a
    /// profile, `null` when it is a proxy group or nothing is active. Kept in
    /// sync by the core fixups; domain logic reads `active_target`.
    pub active_id: Option<String>,
    /// Typed active target (profile or proxy group). Absent on pre-v6 state
    /// until the first fixup derives it from `active_id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_target: Option<crate::proxy_group::ActiveTarget>,
    /// Native proxy groups, distinct from the organizational `groups` above.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub proxy_groups: Vec<crate::proxy_group::ProxyGroup>,
    /// Module version that last wrote this state; absent on legacy state.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub version: Option<String>,
    /// On-disk schema version; absent (→ 0) on pre-versioning data. The read path
    /// runs [`crate::migrate`] up to the current version before deserializing.
    #[serde(default)]
    pub schema_version: u32,
}

/// The canonical fresh state: empty everything but the mandatory base group
/// `g-main`, default settings, nothing active. Fixes the first-run "{}" →
/// ZodError / "import into nowhere" bugs (findings #12/#12b).
pub fn default_app_state() -> AppState {
    AppState {
        profiles: Vec::new(),
        groups: vec![Group {
            id: BASE_GROUP_ID.into(),
            name: BASE_GROUP_NAME.into(),
            sub_id: None,
        }],
        subscriptions: Vec::new(),
        routing_rules: Vec::new(),
        rule_blocks: Vec::new(),
        routes: vec![crate::route::default_route()],
        asset_files: Vec::new(),
        settings: AdvancedSettings::default(),
        active_id: None,
        active_target: None,
        proxy_groups: Vec::new(),
        version: None,
        schema_version: crate::migrate::SCHEMA_VERSION,
    }
}

/// Null a dangling `active_id`: a required invariant for [`crate::core_config`],
/// which looks the active profile up by id and fails when it's missing. After any
/// edit that may have removed the active profile (a removal, a group/sub deletion,
/// a backup restore), clear `active_id` when it no longer points at a live profile.
/// Pure; idempotent.
pub fn fixup_active_id(state: &mut AppState) {
    crate::proxy_group::sync_typed_targets(state);
    match &state.active_target {
        Some(crate::proxy_group::ActiveTarget::Profile { id })
            if !state.profiles.iter().any(|p| p.meta().id == *id) =>
        {
            state.active_target = None;
            state.active_id = None;
        }
        // A proxy-group target stays even when its group is gone: it is a
        // visible unresolved reference, never a silent fallback.
        _ => {}
    }
}

/// Point everything that names a missing group back at the base group: profiles
/// in it would be listed nowhere, and a subscription fetching into it would make
/// its profiles vanish. Also forget an owning subscription that no longer
/// exists. Pure; idempotent; assumes the base group exists.
pub fn fixup_dangling_groups(state: &mut AppState) {
    // Everything missing a group is pointed at the base group, so it has to exist
    // even in a state that arrived without one (an otherwise empty backup).
    if !state.groups.iter().any(|g| g.id == BASE_GROUP_ID) {
        state.groups.insert(
            0,
            Group {
                id: BASE_GROUP_ID.into(),
                name: "Main".into(),
                sub_id: None,
            },
        );
    }
    let known: std::collections::HashSet<String> =
        state.groups.iter().map(|g| g.id.clone()).collect();
    for p in &mut state.profiles {
        if !known.contains(&p.meta().group_id) {
            p.meta_mut().group_id = BASE_GROUP_ID.into();
        }
    }
    for sub in &mut state.subscriptions {
        if sub.group_id.as_ref().is_some_and(|g| !known.contains(g)) {
            sub.group_id = Some(BASE_GROUP_ID.into());
        }
    }
    let subs: std::collections::HashSet<&str> =
        state.subscriptions.iter().map(|s| s.id.as_str()).collect();
    for g in &mut state.groups {
        if g.sub_id.as_deref().is_some_and(|id| !subs.contains(id)) {
            g.sub_id = None;
        }
    }
}

/// Run every write-side state invariant in dependency order:
/// dangling groups -> dangling active_id -> dangling via -> proxy groups ->
/// route normalization. Proxy-group membership resolves after chains are
/// repaired, so stored members reflect the repaired profiles.
pub fn apply_write_fixups(state: &mut AppState) {
    fixup_dangling_groups(state);
    fixup_active_id(state);
    crate::chain::fixup_dangling_via(state);
    crate::proxy_group::fixup_proxy_groups(state);
    crate::route::normalize_routes(state);
    crate::proxy_group::sync_typed_targets(state);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixup_creates_the_base_group_a_dangling_reference_is_pointed_at() {
        let mut state = default_app_state();
        state.groups.clear();
        state
            .profiles
            .push(crate::share::parse_share_link("trojan://pw@a.example:443#A", None).unwrap());
        state.profiles[0].meta_mut().group_id = "gone".into();
        fixup_dangling_groups(&mut state);
        assert_eq!(state.groups.len(), 1);
        assert_eq!(state.groups[0].id, BASE_GROUP_ID);
        assert_eq!(state.groups[0].name, "Main");
        assert_eq!(state.profiles[0].meta().group_id, BASE_GROUP_ID);

        // An existing base group keeps its name and stays where it is.
        let mut renamed = state.clone();
        renamed.groups[0].name = "Home".into();
        fixup_dangling_groups(&mut renamed);
        assert_eq!(renamed.groups.len(), 1);
        assert_eq!(renamed.groups[0].name, "Home");
    }

    #[test]
    fn group_omits_optional_sub_id() {
        let g: Group = serde_json::from_str(r#"{"id":"g-main","name":"Main"}"#).unwrap();
        assert_eq!(g.sub_id, None);
        assert!(serde_json::to_value(&g).unwrap().get("subId").is_none());
    }

    #[test]
    fn force_socks_port_steps_past_a_colliding_http_port() {
        // Default layout: socks, http = socks + 1 → force = socks + 2, no collision.
        assert_eq!(force_socks_port(10808, 10809), 10810);
        // A custom http_port on socks + 2 would clash with force-in → step to socks + 3.
        assert_eq!(force_socks_port(10808, 10810), 10811);
        // socks + 3 itself never collides (only reached when http == socks + 2).
        assert_eq!(force_socks_port(10808, 10811), 10810);
    }

    #[test]
    fn force_socks_port_stays_distinct_at_the_port_range_boundary() {
        assert_eq!(force_socks_port(65535, 10), 2);
        assert_eq!(force_socks_port(65535, 2), 3);
        assert_eq!(force_socks_port(65534, 65535), 1);
        assert_eq!(force_socks_port(65534, 1), 2);
        assert_eq!(force_socks_port(65533, 65535), 1);

        for socks in [0, 1, 65532, 65533, 65534, 65535] {
            for http in [0, 1, 2, 3, 65533, 65534, 65535, socks] {
                let force = force_socks_port(socks, http);
                assert_ne!(force, 0);
                assert_ne!(force, socks);
                assert_ne!(force, http);
            }
        }
    }

    #[test]
    fn port_collision_names_the_clashing_listeners() {
        let ports = |socks, http, pac| AdvancedSettings {
            local_socks_port: socks,
            local_http_port: http,
            local_pac_port: pac,
            ..Default::default()
        };
        let clash = |port, first, second| {
            Some(PortCollision {
                port,
                first,
                second,
            })
        };
        assert_eq!(ports(None, None, None).port_collision(true), None);
        assert_eq!(
            ports(Some(10809), None, None).port_collision(false),
            clash(10809, LocalPort::Socks, LocalPort::Http)
        );
        assert_eq!(
            ports(None, None, Some(10808)).port_collision(true),
            clash(10808, LocalPort::Socks, LocalPort::Pac)
        );
        // http on socks + 2 moves force-in onto socks + 3, the default PAC port.
        let shifted = ports(None, Some(10810), None);
        assert_eq!(
            shifted.port_collision(true),
            clash(10811, LocalPort::Force, LocalPort::Pac)
        );
        // Without a PAC server the same layout is fine.
        assert_eq!(shifted.port_collision(false), None);

        // An existing SOCKS/HTTP collision must not mask a newly introduced PAC collision.
        let existing = ports(Some(10808), Some(10808), Some(10811));
        let added_pac = ports(Some(10808), Some(10808), Some(10808));
        assert_eq!(
            added_pac.port_collisions(true),
            vec![
                PortCollision {
                    port: 10808,
                    first: LocalPort::Socks,
                    second: LocalPort::Http,
                },
                PortCollision {
                    port: 10808,
                    first: LocalPort::Socks,
                    second: LocalPort::Pac,
                },
                PortCollision {
                    port: 10808,
                    first: LocalPort::Http,
                    second: LocalPort::Pac,
                },
            ]
        );
        assert_eq!(
            added_pac.new_port_collision(&existing, true),
            clash(10808, LocalPort::Socks, LocalPort::Pac)
        );
        assert_eq!(added_pac.new_port_collision(&existing, false), None);

        // Moving an existing SOCKS/HTTP collision to a new port is still a new collision
        // even when PAC is disabled.
        let moved_pair = ports(Some(10809), Some(10809), Some(10811));
        assert_eq!(
            moved_pair.new_port_collision(&existing, false),
            clash(10809, LocalPort::Socks, LocalPort::Http)
        );
        assert_eq!(
            moved_pair.new_port_collision(&existing, true),
            clash(10809, LocalPort::Socks, LocalPort::Http)
        );

        // Unrelated edits keep the existing collision without introducing a new one.
        let mut unrelated = existing.clone();
        unrelated.fragment = true;
        assert_eq!(unrelated.new_port_collision(&existing, true), None);
        assert_eq!(unrelated.new_port_collision(&existing, false), None);
    }

    #[test]
    fn subscription_update_mode_default_and_camel() {
        let s: Subscription = serde_json::from_str(
            r#"{"id":"s","remarks":"r","url":"u","enabled":true,"autoUpdate":false,
                "interval":60,"allowInsecure":false,"userAgent":"","filter":"",
                "lastUpdated":"","count":0}"#,
        )
        .unwrap();
        assert_eq!(s.update_mode, FetchMode::Auto);
        assert_eq!(s.last_error, None);
        let v = serde_json::to_value(&s).unwrap();
        assert_eq!(v["updateMode"], "auto");
        assert!(v.get("lastError").is_none());
    }

    #[test]
    fn rule_network_and_asset_null() {
        assert_eq!(
            serde_json::to_string(&RuleNetwork::TcpUdp).unwrap(),
            "\"tcp,udp\""
        );
        let a: AssetFile = serde_json::from_str(
            r#"{"id":"geoip","remarks":"GeoIP","url":"u","lastUpdated":null,"locked":true}"#,
        )
        .unwrap();
        assert!(serde_json::to_value(&a).unwrap()["lastUpdated"].is_null());
    }

    #[test]
    fn check_timeouts_default_and_clamp_to_their_bounds() {
        // An old state file has neither field: both fall back to the defaults.
        let s: AdvancedSettings = serde_json::from_str("{}").unwrap();
        assert_eq!(
            s.connectivity_check_timeout(),
            Duration::from_millis(DEFAULT_CONNECTIVITY_CHECK_TIMEOUT_MS as u64)
        );
        assert_eq!(
            s.speed_test_timeout(),
            Duration::from_millis(DEFAULT_SPEED_TEST_TIMEOUT_MS as u64)
        );
        // A hand-edited 0, negative or huge value can't disable or stall a check.
        for (raw, connectivity, speed) in [
            (
                0,
                MIN_CONNECTIVITY_CHECK_TIMEOUT_MS,
                MIN_SPEED_TEST_TIMEOUT_MS,
            ),
            (
                -5,
                MIN_CONNECTIVITY_CHECK_TIMEOUT_MS,
                MIN_SPEED_TEST_TIMEOUT_MS,
            ),
            (
                i64::MAX,
                MAX_CONNECTIVITY_CHECK_TIMEOUT_MS,
                MAX_SPEED_TEST_TIMEOUT_MS,
            ),
        ] {
            let s = AdvancedSettings {
                connectivity_check_timeout_ms: raw,
                speed_test_timeout_ms: raw,
                ..Default::default()
            };
            assert_eq!(
                s.connectivity_check_timeout(),
                Duration::from_millis(connectivity as u64)
            );
            assert_eq!(s.speed_test_timeout(), Duration::from_millis(speed as u64));
        }
    }

    #[test]
    fn advanced_settings_defaults_from_empty() {
        let s: AdvancedSettings = serde_json::from_str("{}").unwrap();
        assert_eq!(s, AdvancedSettings::default());
        let v = serde_json::to_value(&s).unwrap();
        assert_eq!(v["routingMode"], "global");
        assert_eq!(v["domainSniffing"], true);
        assert_eq!(v["domainStrategy"], "IPIfNonMatch");
        assert_eq!(v["domainStrategy4Singbox"], "prefer_ipv4");
        assert!(v.get("singboxStack").is_none());
        assert_eq!(v["muxConcurrency"], 8);
        assert_eq!(v["fragmentPackets"], "tlshello");
        assert_eq!(v["logRotateMaxKb"], 512);
        assert_eq!(v["appCaptureMode"], "all");
        assert!(v["coreByProtocol"].as_object().unwrap().is_empty());
        // TUN engine settings: per-core map empty by default, MTU present.
        assert!(v["tunByCore"].as_object().unwrap().is_empty());
        assert_eq!(v["tunMtu"], 9000);
        assert_eq!(v["tunBypassLan"], true);
        assert!(s.tun_bypass_lan);
        // Optional fields omitted, not null.
        assert!(v.get("localSocksPort").is_none());
        assert!(v.get("localPacPort").is_none());
        assert!(v.get("logLevel").is_none());
        assert!(v.get("remoteDns").is_none());
    }

    #[test]
    fn local_ports_fall_back_to_defaults_when_unset() {
        let s: AdvancedSettings = serde_json::from_str("{}").unwrap();
        assert_eq!(
            s.local_socks_port.unwrap_or(DEFAULT_LOCAL_SOCKS_PORT),
            DEFAULT_LOCAL_SOCKS_PORT
        );
        assert_eq!(
            s.local_http_port.unwrap_or(DEFAULT_LOCAL_HTTP_PORT),
            DEFAULT_LOCAL_HTTP_PORT
        );
        assert_eq!(
            s.local_pac_port.unwrap_or(DEFAULT_LOCAL_PAC_PORT),
            DEFAULT_LOCAL_PAC_PORT
        );
    }

    #[test]
    fn routing_mode_legacy_alias() {
        // Legacy "bypass-lan" deserializes to Global and re-serializes as "global".
        let m: RoutingMode = serde_json::from_str("\"bypass-lan\"").unwrap();
        assert_eq!(m, RoutingMode::Global);
        assert_eq!(serde_json::to_string(&m).unwrap(), "\"global\"");
    }

    #[test]
    fn legacy_singbox_stack_field_is_ignored_on_deserialize() {
        for legacy in ["gvisor", "mixed", "system", "auto"] {
            let raw = format!(r#"{{"singboxStack":"{legacy}"}}"#);
            let s: AdvancedSettings = serde_json::from_str(&raw).unwrap();
            assert_eq!(s, AdvancedSettings::default(), "{legacy}");
        }
    }

    #[test]
    fn core_by_protocol_and_app_filter_maps() {
        let s: AdvancedSettings = serde_json::from_str(
            r#"{"coreByProtocol":{"vless":"xray","hysteria2":"sing-box"},
                "appFilter":{"com.x":"force-proxy"}}"#,
        )
        .unwrap();
        assert_eq!(s.core_by_protocol[&Protocol::Vless], CoreEngine::Xray);
        assert_eq!(
            s.core_by_protocol[&Protocol::Hysteria2],
            CoreEngine::SingBox
        );
        assert_eq!(s.app_filter["com.x"], AppFilterMode::ForceProxy);
        let v = serde_json::to_value(&s).unwrap();
        assert_eq!(v["appFilter"]["com.x"], "force-proxy");
    }

    #[test]
    fn tun_by_core_map_round_trips() {
        let s: AdvancedSettings = serde_json::from_str(
            r#"{"tunByCore":{"xray":"tun2socks","sing-box":"singbox-tun"},"tunMtu":1500}"#,
        )
        .unwrap();
        assert_eq!(s.tun_by_core[&CoreEngine::Xray], TunEngine::Tun2socks);
        assert_eq!(s.tun_by_core[&CoreEngine::SingBox], TunEngine::SingboxTun);
        assert_eq!(s.tun_mtu, 1500);
        // Unspecified tun tunables fall back to the stock-hev defaults.
        assert_eq!(s.tun_connect_timeout_ms, 10_000);
        let v = serde_json::to_value(&s).unwrap();
        assert_eq!(v["tunByCore"]["xray"], "tun2socks");
    }

    #[test]
    fn default_state_has_base_group() {
        let st = default_app_state();
        assert_eq!(st.groups.len(), 1);
        assert_eq!(st.groups[0].id, "g-main");
        assert_eq!(st.groups[0].name, "Main");
        assert_eq!(st.active_id, None);
        // active_id is required+nullable → serializes as null; version omitted.
        let v = serde_json::to_value(&st).unwrap();
        assert!(v["activeId"].is_null());
        assert!(v.get("version").is_none());
        assert!(v["profiles"].as_array().unwrap().is_empty());
    }
}
