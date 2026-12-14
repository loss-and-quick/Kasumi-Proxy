//! Wire contract between the backend daemon and the UI bridge — the types and
//! constants both sides agree on but that aren't persisted app state. Field
//! names and string values are fixed by the WS/JSON protocol the UI speaks.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::enums::CoreEngine;
use crate::profile::Protocol;
use crate::proxy_group::{ActiveTarget, ProxyGroupMode};
use crate::state::{AppState, Group, PortCollision, StateReadError};
pub use crate::tls_descriptor::{TlsProbeDescriptor, resolve_tls_probe_descriptor};

/// Canonical log-file identifiers (backend log paths ↔ UI log picker).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, strum::EnumIter, specta::Type,
)]
#[serde(rename_all = "lowercase")]
pub enum LogTarget {
    Daemon,
    Xray,
    Singbox,
    #[serde(rename = "tun-engine")]
    TunEngine,
}

/// One profile's core resolution (the `resolveCores` reply): the engine the
/// backend will actually run it on, and the engine a capability pins it to
/// (`None` when the profile is freely selectable). The UI renders these instead
/// of re-implementing the resolution matrix (`core::resolve_core`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub struct CoreResolution {
    pub resolved: CoreEngine,
    pub forced: Option<CoreEngine>,
    /// Remarks of the chain hop that pins `forced`, when a hop rather than the
    /// profile itself needs that core.
    #[serde(default)]
    pub forced_by_hop: Option<String>,
    /// Set when no core can run the profile as configured; it can't start.
    #[serde(default)]
    pub conflict: Option<CoreConflict>,
    /// Whether that core can tell which program opened a connection in the current
    /// proxy mode — what the desktop per-app filter needs
    /// (`app_process::sees_processes`).
    #[serde(default)]
    pub sees_processes: bool,
    /// The cores that can't build this profile as the target of another
    /// profile's routing rule, and why (`core::rule_target_fallback`). On such a
    /// core the rule's traffic goes through the active proxy instead.
    #[serde(default)]
    pub rule_target_fallback: BTreeMap<CoreEngine, TargetFallback>,
    /// Settings of this profile that only xray can build and that stop it
    /// connecting when sing-box builds it (`core::xray_only_settings`): sing-box
    /// leaves them out of its config without saying so.
    #[serde(default)]
    pub xray_only_settings: Vec<XrayOnlySetting>,
    /// TLS probe handshake descriptor for certificate pinning.
    #[serde(default)]
    pub tls_descriptor: Option<TlsProbeDescriptor>,
}

/// A setting sing-box can't carry, left out of the config it builds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub enum XrayOnlySetting {
    VlessEncryption,
    /// The `xtls-rprx-vision-udp443` flow, which sing-box has no name for.
    VisionUdp443Flow,
    /// The mKCP transport.
    Kcp,
    /// The XHTTP transport.
    Xhttp,
    /// A gRPC service name starting with `/`, which xray reads as the whole path.
    GrpcServicePath,
    /// The name the server certificate is verified against, when it differs from the SNI.
    VerifyPeerCertName,
}

/// Why a core can't build a profile as a routing-rule target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, specta::Type)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum TargetFallback {
    /// A custom config is a whole core config of its own, not one outbound that
    /// fits into another profile's.
    CustomConfig,
    /// Its protocol, transport or TLS settings run only on sing-box.
    SingBoxOnly,
    /// No core can run the profile at all.
    CantStart { conflict: CoreConflict },
}

/// Why no core can run a profile (`core::core_conflict`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, specta::Type)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum CoreConflict {
    /// TLS without a certificate check or a pinned certificate, on a profile only
    /// xray runs: xray has dropped `allowInsecure`, so only a pin gets past its check.
    UnpinnedInsecureTls,
    /// The same for a custom Xray config: some `tlsSettings` of it sets
    /// `allowInsecure` without a `pinnedPeerCertSha256`.
    CustomAllowInsecure,
    /// A pin over the certificate's public key, on a profile whose protocol or
    /// transport xray alone can run: only sing-box checks an SPKI pin.
    SpkiPinNeedsSingBox,
    InvalidTlsPin,
    /// A certificate or public-key pin on a Naive profile: Naive runs on Cronet,
    /// which does not support TLS certificate pinning.
    NaivePinUnsupported,
    /// A certificate or public-key pin on a Shadowsocks profile with plugin TLS:
    /// Shadowsocks plugin TLS does not support certificate or public-key pinning.
    ShadowsocksPluginPinUnsupported,
    /// A leaf certificate pin from sing-box, on a profile whose protocol or
    /// transport xray alone can run: xray matches certificates across the whole chain,
    /// not the leaf alone.
    LeafCertPinNeedsSingBox,
    /// A proxy chain that no single core can build: every hop is an outbound of the
    /// one config, and these two profiles of it each run on a different core only.
    ChainCoreConflict {
        /// Remarks of the profile that runs only on xray.
        xray: String,
        /// Remarks of the profile that runs only on sing-box.
        #[serde(rename = "singBox")]
        sing_box: String,
    },
}

/// A chain hop that can't be dialled through because its core requirement
/// conflicts with the profile's chain (`core::chain_conflicts`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub struct HopConflict {
    pub id: String,
    pub conflict: CoreConflict,
}

impl std::fmt::Display for CoreConflict {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnpinnedInsecureTls => f.write_str(
                "this profile runs only on xray, which no longer skips certificate checks: \
                 pin the server certificate (SHA-256) or turn off \"Allow insecure\"",
            ),
            Self::CustomAllowInsecure => f.write_str(
                "this config sets \"allowInsecure\", which xray no longer accepts: \
                 add \"pinnedPeerCertSha256\" beside it or remove it",
            ),
            Self::SpkiPinNeedsSingBox => f.write_str(
                "the pinned hash is a certificate public key, which only sing-box checks, \
                 and this profile's protocol or transport needs xray: pin the certificate \
                 itself (SHA-256) instead",
            ),
            Self::InvalidTlsPin => f.write_str(
                "the pinned TLS hash is not a SHA-256 digest: fix the pin in the editor",
            ),
            Self::NaivePinUnsupported => f.write_str(
                "Naive uses Cronet for TLS, which does not support certificate or public-key pinning: remove the pin in the editor",
            ),
            Self::ShadowsocksPluginPinUnsupported => f.write_str(
                "Shadowsocks plugin TLS does not support certificate or public-key pinning: remove the pin in the editor",
            ),
            Self::LeafCertPinNeedsSingBox => f.write_str(
                "the pinned hash is a leaf certificate pin, which only sing-box checks, \
                 and this profile's protocol or transport needs xray: pin the certificate \
                 itself (SHA-256) instead",
            ),
            Self::ChainCoreConflict { xray, sing_box } => write!(
                f,
                "proxy chain needs two cores: \"{xray}\" runs only on xray, \"{sing_box}\" only on sing-box",
            ),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub enum TestKind {
    TcpPing,
    RealPing,
    Speed,
}

/// How a network job (subscription fetch, asset download) reaches the net.
/// Reused as a subscription's `updateMode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default, specta::Type)]
#[serde(rename_all = "lowercase")]
pub enum FetchMode {
    #[default]
    Auto,
    Proxy,
    Direct,
}

/// Data-path run states. The truthful distinction the UI needs is `Connected`
/// (the core is up AND a probe through it actually reached the internet) vs
/// `NoInternet` (the core+tun are up but the probe fails — dead upstream / handshake
/// failure). `Connecting` covers both the lifecycle bring-up and the window after
/// the core is up but before the first connectivity probe lands. `Failed`/`NoInternet`
/// carry their reason in [`ServiceState::error`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub enum RunState {
    Stopped,
    Connecting,
    Connected,
    NoInternet,
    Failed,
}

/// Runtime facts about the data-path (`status` RPC / `Platform::service_state`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub struct ServiceState {
    pub state: RunState,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub error: Option<String>,
    pub upload_bytes: u64,
    pub download_bytes: u64,
    pub uptime_sec: u64,
    /// Engine actually running (PID truth), or `null` when nothing is up.
    pub engine: Option<CoreEngine>,
    /// Android: hardware offload still forwards a tethering session that was
    /// running before "proxy tethering" turned it off, so some tethered traffic
    /// bypasses the proxy until tethering is restarted. Always `false` elsewhere.
    #[serde(default)]
    pub tether_offload_bypass: bool,
}

/// Full status frame pushed to clients: runtime facts + active profile + core label.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub struct ServiceStatus {
    #[serde(flatten)]
    pub service: ServiceState,
    /// The profile the user picked. A saved switch is written before the restart
    /// that runs it, so this can name a profile the core is not dialing yet.
    pub active_id: Option<String>,
    /// The profile the running core was started with — what is actually dialing. A
    /// core that outlived the process which started it is named from the data-path
    /// record, which older records do not carry.
    ///
    /// `null` means **nothing runs or the running profile is unknown** — never treat it
    /// as "the core is stopped". A client acting on the running core (stopping it,
    /// say) must read this rather than `active_id`, and decide the unknown case from
    /// `service.engine` plus what its own edit removed.
    #[serde(default)]
    pub running_id: Option<String>,
    /// The typed root the running core was started with (a profile or a proxy
    /// group), or `null` when nothing runs or the root is unknown (a core
    /// that outlived its process with an older record). Unlike `running_id`,
    /// a group root is visible here instead of collapsing to `null`, so a
    /// client acting on the running core never has to guess whether "no
    /// profile" means "a group runs" or "unknown".
    #[serde(default)]
    pub running_target: Option<ActiveTarget>,
    /// e.g. `"Xray 25.5.16"`.
    pub core: String,
    /// The running data path was started from settings that have since changed;
    /// one restart applies them all. Always `false` while nothing is running.
    #[serde(default)]
    pub pending_restart: bool,
    /// Round trip of the latest successful connectivity probe through the running
    /// core of `active_id`, in ms; `null` until one lands, while the check is off,
    /// or while a saved switch to `active_id` is not running yet.
    #[serde(default)]
    pub latency_ms: Option<u64>,
    /// When the stored verdict was measured, as epoch ms; absent while there is no
    /// verdict or for an older daemon.
    #[serde(default)]
    pub latency_checked_at_ms: Option<u64>,
    /// Why the saved state could not be read, when it could not be. Status is answered
    /// from process truth, so it survives a corrupt document; this field is how a client
    /// tells "the user picked nothing" from "the pick is unreadable" instead of showing
    /// both as `activeId: null`.
    #[serde(default)]
    pub state_error: Option<StateReadError>,
    /// The proxy groups the running core materialized (as its root or
    /// through a routing rule) and their desired/effective members. Empty
    /// while nothing runs or the run materialized no group. An Auto group
    /// has no desired member; its effective member is the core's own
    /// choice, reported from the core's health surface.
    #[serde(default)]
    pub proxy_groups: Vec<ProxyGroupRuntimeStatus>,
}

/// One materialized Manual group's runtime selection state, as proven
/// against the running core. `desired_member_key` is the committed
/// (persisted) Manual selection resolved against the running build;
/// `effective_member_key` is the member the core was last verified to
/// apply. A failed live switch keeps the previous effective member and
/// carries the reason in `error`, leaving desired != effective visible
/// instead of pretending the switch landed.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub struct ProxyGroupRuntimeStatus {
    pub group_id: String,
    pub mode: ProxyGroupMode,
    /// The committed Manual selection (the group's first member when the
    /// persisted selection is unset), as a stable member key.
    pub desired_member_key: Option<String>,
    /// The member last verified live in the running core, as a stable
    /// member key; `null` while no verified readback names one.
    pub effective_member_key: Option<String>,
    /// Whether `effective_member_key` is proven knowledge (startup proof
    /// or a verified live readback) rather than the absence of knowledge:
    /// after an ambiguous switch whose rollback could not be verified the
    /// core's member is unknown, and this is false with a null key.
    pub effective_known: bool,
    /// Why the last live switch did not land (desired != effective), when
    /// it did not. Carried beside the preserved effective member so the
    /// divergence is never silent.
    #[serde(default)]
    pub error: Option<String>,
    /// Per-member core-reported health (delay history / observatory), in
    /// launch member order. Observation only: these verdicts describe the
    /// running core's members, never a saved profile tested on its own.
    #[serde(default)]
    pub members: Vec<ProxyGroupMemberHealthStatus>,
    /// Why the latest health collection failed, when it did. Apart from
    /// `error`: a failed collection switches nothing and restarts nothing,
    /// it only makes the member verdicts below stale.
    #[serde(default)]
    pub health_error: Option<String>,
    /// Whether the health verdicts are stale: no successful collection
    /// landed recently, so `members` may no longer describe the core.
    /// Stale is reported, never acted on with a fallback member.
    #[serde(default)]
    pub stale: bool,
}

/// One member's health verdict as the running core last reported it.
/// `alive`/`delay_ms` are `None` while the core has reported no probe
/// result for the member yet; `last_error` carries the core's own failure
/// reason for a member it could not reach.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub struct ProxyGroupMemberHealthStatus {
    pub member_key: String,
    #[serde(default)]
    pub alive: Option<bool>,
    #[serde(default)]
    pub delay_ms: Option<u64>,
    #[serde(default)]
    pub last_error: Option<String>,
    /// Whether this verdict is stale (no fresh collection behind it).
    #[serde(default)]
    pub stale: bool,
}

/// Reply to the on-demand connectivity probe. It names the profile whose core
/// answered, which can differ from the active one while a saved switch has not
/// been restarted into yet.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionProbe {
    pub profile_id: Option<String>,
    /// Round trip in ms; `null` when unreachable or nothing is running.
    pub latency_ms: Option<u64>,
}

/// Reply to the `capabilities` RPC.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub struct Capabilities {
    /// UI runtime: `"ksu-js"` | `"web"` | `"mock"` (and, on desktop, `"tauri"`).
    pub bridge: String,
    /// Installed Xray version, empty when not installed.
    pub xray_version: String,
    /// Installed sing-box version, empty when not installed.
    pub singbox_version: String,
    /// Whether the host can route through a TUN device.
    pub tun: bool,
    /// Protocols this host's cores can't run (Android: naive, which the bundled
    /// sing-box is compiled without). Absent from an older daemon: none.
    #[serde(default)]
    pub unavailable_protocols: Vec<Protocol>,
}

/// Daemon push: it fetched & applied a subscription headlessly.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, specta::Type)]
pub struct SubAppliedEvent {
    #[serde(rename = "subId")]
    pub sub_id: String,
    pub remarks: String,
    pub count: u32,
}

/// Daemon push: it refreshed geo assets headlessly. `restart_pending` says the
/// running core still has the old data and picks the new up on its next start.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub struct AssetsUpdatedEvent {
    pub remarks: Vec<String>,
    pub restart_pending: bool,
}

/// One WS RPC call (client → daemon).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RpcRequest {
    pub id: i64,
    pub method: String,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub args: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub payload: Option<String>,
}

/// Reply to one [`RpcRequest`] (daemon → client), correlated by `id`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RpcResponse {
    pub id: i64,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub value: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub error: Option<String>,
}

/// Server-initiated frames (no `id`): live status and headless sub-apply.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, specta::Type)]
#[serde(tag = "event")]
pub enum PushFrame {
    #[serde(rename = "status")]
    Status { value: ServiceStatus },
    #[serde(rename = "subApplied")]
    SubApplied { value: SubAppliedEvent },
    #[serde(rename = "assetsUpdated")]
    AssetsUpdated { value: AssetsUpdatedEvent },
}

/// How often the daemon sends `{"event":"heartbeat"}` on each WebUI socket. A
/// client takes a socket that stays silent for a few of these as dead.
pub const WS_HEARTBEAT_MS: u64 = 10_000;

/// WS bootstrap the daemon writes (and serves via the `wsInfo` command).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, specta::Type)]
pub struct WsInfo {
    pub port: u16,
    pub token: String,
}

/// First local port probed for on-demand test cores. One shared pool for every
/// diagnostic (real-ping and speed alike): the lease registry hands each concurrent
/// test a non-overlapping block, so a profile being speed-tested and another being
/// pinged never collide regardless of test type.
pub const TEST_PORT_BASE: u16 = 19000;
/// Consecutive free ports each test core reserves, so concurrent runs hand out
/// non-colliding blocks.
pub const TEST_PORT_SPAN: u16 = 3;

/// Ownership details for a subscription: whether deleting it would leave its
/// owned group empty, and how many provider-imported custom configs it owns.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub struct SubOwnershipInfo {
    pub empty_owned_group: Option<Group>,
    pub provider_config_count: u32,
}

/// A restored backup: the new state and how many of its profiles were left out.
#[derive(Debug, Clone, Serialize, Deserialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub struct BackupRestored {
    pub state: AppState,
    pub skipped_profiles: u32,
}

/// One canonical persisted-state generation on the wire: the state exactly as
/// committed, plus the StateStore revision it was committed at. The revision
/// is monotonic per store (it survives restarts and backup restores), so a
/// client can drop a snapshot that completes after a newer one instead of
/// letting an older generation overwrite the newest.
#[derive(Debug, Clone, Serialize, Deserialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub struct StateReply {
    pub revision: u64,
    pub state: AppState,
    /// The running core's materialized Manual groups, sampled from the
    /// tracked runtime state when this reply is built. Sampled
    /// independently of `state`: `revision` pairs with `state` only, so a
    /// selection committed after this reply's snapshot may already appear
    /// as desired here, and a selection inside `state` may not appear
    /// until its reconciliation publishes it. Desired is the tracked
    /// committed desire; effective is verified core knowledge.
    #[serde(default)]
    pub proxy_groups: Vec<ProxyGroupRuntimeStatus>,
}

/// A condition preventing or impeding proxy startup.
#[derive(Debug, Clone, Serialize, Deserialize, specta::Type, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum ReadinessIssue {
    NoActiveProfile,
    CoreConflict { conflict: CoreConflict },
    PortCollision(PortCollision),
    MissingGeoAssets { assets: Vec<String> },
    ConfigError { message: String },
}

/// Unified startup readiness report for a profile under current settings and routes.
#[derive(Debug, Clone, Default, Serialize, Deserialize, specta::Type, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ReadinessReport {
    pub profile_id: Option<String>,
    pub engine: Option<CoreEngine>,
    pub ok: bool,
    pub issues: Vec<ReadinessIssue>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::StateReadErrorCode;

    #[test]
    fn service_status_json_shape() {
        let status = ServiceStatus {
            service: ServiceState {
                state: RunState::Connected,
                error: None,
                upload_bytes: 10,
                download_bytes: 20,
                uptime_sec: 5,
                engine: Some(CoreEngine::Xray),
                tether_offload_bypass: false,
            },
            active_id: Some("p1".into()),
            running_id: Some("p0".into()),
            running_target: Some(ActiveTarget::profile("p0")),
            core: "Xray 25.5.16".into(),
            pending_restart: true,
            latency_ms: Some(42),
            latency_checked_at_ms: Some(1_700_000_000_000),
            state_error: None,
            proxy_groups: vec![ProxyGroupRuntimeStatus {
                group_id: "pg1".into(),
                mode: ProxyGroupMode::Manual,
                desired_member_key: Some("kb".into()),
                effective_member_key: Some("ka".into()),
                effective_known: true,
                error: Some("switch failed".into()),
                members: vec![ProxyGroupMemberHealthStatus {
                    member_key: "ka".into(),
                    alive: Some(true),
                    delay_ms: Some(42),
                    last_error: None,
                    stale: false,
                }],
                health_error: None,
                stale: false,
            }],
        };
        let v: serde_json::Value = serde_json::to_value(&status).unwrap();
        // Flattened ServiceState fields + camelCase keys, error omitted when None.
        assert_eq!(v["state"], "connected");
        assert_eq!(v["uploadBytes"], 10);
        assert_eq!(v["downloadBytes"], 20);
        assert_eq!(v["latencyMs"], 42);
        assert_eq!(v["latencyCheckedAtMs"], 1_700_000_000_000_u64);
        assert_eq!(v["uptimeSec"], 5);
        assert_eq!(v["engine"], "xray");
        assert_eq!(v["activeId"], "p1");
        assert_eq!(v["runningId"], "p0");
        assert_eq!(v["core"], "Xray 25.5.16");
        assert_eq!(v["pendingRestart"], true);
        assert_eq!(v["latencyMs"], 42);
        assert!(v.get("error").is_none());
        assert!(v["stateError"].is_null());
        // Round-trips.
        assert_eq!(serde_json::from_value::<ServiceStatus>(v).unwrap(), status);
    }

    #[test]
    fn an_unreadable_saved_state_is_reported_beside_a_null_active_id() {
        // A client must be able to tell "nothing selected" from "the selection could
        // not be read"; the code is what it branches on, never the text.
        let v = serde_json::json!({
            "state": "connected",
            "uploadBytes": 0,
            "downloadBytes": 0,
            "uptimeSec": 0,
            "engine": "xray",
            "activeId": null,
            "core": "Xray 25.5.16",
            "stateError": {
                "code": "schemaTooNew",
                "message": "/data/adb/kasumi-proxy/app-state.json: has a too-new schema version: 9",
            },
        });
        let status = serde_json::from_value::<ServiceStatus>(v).unwrap();
        assert!(status.active_id.is_none());
        let error = status.state_error.expect("the failure is carried");
        assert_eq!(error.code, StateReadErrorCode::SchemaTooNew);
    }

    #[test]
    fn pending_restart_defaults_false_when_absent() {
        // Frames from senders that predate the field must still parse.
        let v = serde_json::json!({
            "state": "connected",
            "uploadBytes": 0,
            "downloadBytes": 0,
            "uptimeSec": 0,
            "engine": "xray",
            "activeId": null,
            "core": "",
        });
        let status = serde_json::from_value::<ServiceStatus>(v).unwrap();
        assert!(!status.pending_restart);
        assert!(status.latency_ms.is_none());
        assert!(status.running_id.is_none());
        assert!(status.state_error.is_none());
        // Frames from senders predating health fields parse with empty,
        // stale-free defaults rather than failing.
        assert!(status.proxy_groups.is_empty());
    }

    #[test]
    fn group_status_without_health_fields_defaults_empty_and_stale_free() {
        let v = serde_json::json!({
            "state": "connected",
            "uploadBytes": 0,
            "downloadBytes": 0,
            "uptimeSec": 0,
            "engine": "xray",
            "activeId": null,
            "core": "",
            "proxyGroups": [{
                "groupId": "pg1",
                "mode": "autoLatency",
                "desiredMemberKey": null,
                "effectiveMemberKey": "kb",
                "effectiveKnown": true,
                "error": null,
            }],
        });
        let status = serde_json::from_value::<ServiceStatus>(v).unwrap();
        let group = &status.proxy_groups[0];
        assert_eq!(group.mode, ProxyGroupMode::AutoLatency);
        assert!(group.desired_member_key.is_none());
        assert!(group.members.is_empty());
        assert!(group.health_error.is_none());
        assert!(!group.stale);
    }

    #[test]
    fn engine_null_when_stopped() {
        let s = ServiceState {
            state: RunState::Stopped,
            error: None,
            upload_bytes: 0,
            download_bytes: 0,
            uptime_sec: 0,
            engine: None,
            tether_offload_bypass: false,
        };
        let v = serde_json::to_value(&s).unwrap();
        assert!(v["engine"].is_null());
    }

    #[test]
    fn push_frame_tagged_on_event() {
        let f = PushFrame::SubApplied {
            value: SubAppliedEvent {
                sub_id: "s1".into(),
                remarks: "Home".into(),
                count: 3,
            },
        };
        let v = serde_json::to_value(&f).unwrap();
        assert_eq!(v["event"], "subApplied");
        assert_eq!(v["value"]["subId"], "s1");
        assert_eq!(v["value"]["count"], 3);
    }

    #[test]
    fn log_target_values() {
        assert_eq!(
            serde_json::to_string(&LogTarget::Singbox).unwrap(),
            "\"singbox\""
        );
        assert_eq!(
            serde_json::to_string(&LogTarget::TunEngine).unwrap(),
            "\"tun-engine\""
        );
    }

    #[test]
    fn test_kind_values() {
        assert_eq!(
            serde_json::to_string(&TestKind::TcpPing).unwrap(),
            "\"tcpPing\""
        );
        assert_eq!(
            serde_json::to_string(&TestKind::RealPing).unwrap(),
            "\"realPing\""
        );
        assert_eq!(
            serde_json::to_string(&TestKind::Speed).unwrap(),
            "\"speed\""
        );
    }
}
