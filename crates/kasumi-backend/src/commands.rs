//! The tyed command surface both transports share. A [`Command`] carries its
//! inputs as typed fields (no stringly `args`/`payload`); [`dispatch`] runs one
//! against a [`Platform`] and returns a typed [`Response`]. The desktop Tauri layer
//! and the Android daemon's WS both serialize this exact pair, so there is a single
//! command set and no duplication between them.
//!
//! Stateless commands resolve here directly. Lifecycle (`start`/`stop`/`restart`/
//! `reloadAppFilter`) and the on-demand diagnostics (`ping`/`speedTest`) are owned
//! by higher layers (the `Service` and the jobs module) and join this enum in their
//! own slices; nothing here proxies them over a socket.

use std::fmt;
use std::path::Path;

use serde::{Deserialize, Serialize};

use kasumi_core::asset::{AssetDraftInput, AssetDraftIssue, validate_asset_draft};
use kasumi_core::chain::chain_candidates;
use kasumi_core::contract::{
    Capabilities, ConnectionProbe, CoreResolution, FetchMode, HopConflict, LogTarget,
    ServiceStatus, TestKind, WsInfo,
};
use kasumi_core::core::chain_conflicts;
use kasumi_core::core_config::{CoreConfig, build_core_config, resolve_core_resolutions};
use kasumi_core::data_path_plan::AppRouting;
use kasumi_core::enums::{CoreEngine, wire_value};
use kasumi_core::import_input::{
    ResolvedImport, is_encrypted_url, resolve_import_text, subscription_fetch_url,
    withhold_unavailable,
};
use kasumi_core::mutate::{Backup, ImportMode, MutationIntent, apply_mutation};
use kasumi_core::profile::{
    Profile, ProfileFieldIssue, Protocol, switch_protocol, validate_profile,
};
use kasumi_core::request_identity::{IdentityInput, ResolvedIdentity};
use kasumi_core::route::{
    BlockCatchAllReport, Route, RouteAssignment, RoutePackage, RouteSharePayload, RuleBlock,
    analyze_rule_block, build_route_share, parse_route_package, parse_routing_rules_json,
    resolve_route_assignments,
};
use kasumi_core::share::{export_share_link, parse_share_links};
use kasumi_core::singbox_config::{apply_singbox_cache_file, matches_every_connection};
use kasumi_core::state::{
    AdvancedSettings, AppState, DEFAULT_LOG_ROTATE_KB, PortCollision, RoutingRule,
    default_app_state,
};
use kasumi_core::sub_changes::consented_keys;
use kasumi_core::sub_ingest::stored_for_url;

pub use crate::tls_probe::TlsCertInfo;
use kasumi_core::sub_policy::safe_provider_link;
use kasumi_log::{Area, ks_warn};

use crate::fs::{read_text, write_text};
use crate::fsjson::read_json;
use crate::net::{FetchUrlOptions, fetch_url, used_ports};
use crate::platform::{AppInfo, Platform};

/// First port `freePorts` probes when the caller doesn't pin a start.
const FREE_PORTS_BASE: u16 = kasumi_core::contract::TEST_PORT_BASE;
/// Default tail length for `log`.
const LOG_TAIL_LINES: usize = 200;

/// The variant name of a command — `Mutate`, `Status`, `Log` — without its payload.
/// A command carries the whole intent or profile it was asked about, which is far
/// too much for a log line, while "which command failed" is usually the question.
pub fn command_name(command: &Command) -> String {
    let rendered = format!("{command:?}");
    match rendered.find(['{', '(']) {
        Some(end) => rendered[..end].to_string(),
        None => rendered,
    }
}

/// Bad input or a failed operation; transports map it to their error form.
#[derive(Debug, Clone)]
pub struct CommandError(pub String);

impl fmt::Display for CommandError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for CommandError {}

fn err(msg: impl Into<String>) -> CommandError {
    CommandError(msg.into())
}

/// One client request. The tag `cmd` selects the variant; fields are its inputs.
#[derive(Debug, Clone, Serialize, Deserialize, specta::Type)]
#[serde(tag = "cmd", rename_all = "camelCase")]
pub enum Command {
    ReadState,
    /// The single write path: apply one domain intent to the persisted state. The
    /// handler reads the current state, applies the intent (pure
    /// `kasumi_core::mutate`), runs the write-side middleware chain, persists, and
    /// returns the new canonical `AppState`. Routed through the `Service` so it runs
    /// under the state-write lock; the stateless `dispatch` rejects it.
    ///
    /// `request_id` names the request that asked for the edit: a retry repeats its
    /// id and finds its own record, while another client's identical intent is a new
    /// edit of its own.
    #[serde(rename_all = "camelCase")]
    Mutate {
        intent: Box<MutationIntent>,
        request_id: String,
    },
    /// Restore a backup of any past schema: read as a [`Backup`] (migrated, with
    /// the profiles that still don't fit left out and counted), then applied as an
    /// `ImportBackup` intent. Routed through the `Service` like `Mutate`, and carrying
    /// a request id for the same reason: a restore is a write whose retry must not
    /// apply twice.
    #[serde(rename_all = "camelCase")]
    ImportBackup {
        #[specta(type = Box<AppState>)]
        backup: Box<Backup>,
        mode: ImportMode,
        request_id: String,
    },
    #[serde(rename_all = "camelCase")]
    FetchSubscription {
        url: String,
        #[serde(default)]
        mode: FetchMode,
        #[serde(default)]
        user_agent: Option<String>,
        #[serde(default)]
        allow_insecure: bool,
    },
    DownloadAsset {
        filename: String,
        url: String,
        #[serde(default)]
        mode: FetchMode,
    },
    FreePorts {
        #[serde(default)]
        start: Option<u16>,
        #[serde(default)]
        count: Option<u32>,
        #[serde(default)]
        span: Option<u16>,
    },
    ListAssets,
    Capabilities,
    ListApps,
    Log {
        #[serde(default)]
        target: Option<LogTarget>,
        #[serde(default)]
        lines: Option<u32>,
    },
    ClearLogs,
    RotateLogs {
        #[serde(default, rename = "maxKb")]
        max_kb: Option<u32>,
    },
    Status,
    WsInfo,
    #[serde(rename_all = "camelCase")]
    DumpConfig {
        profile_id: String,
    },
    #[serde(rename_all = "camelCase")]
    TestLog {
        profile_id: String,
        kind: TestKind,
    },
    /// Sort pasted or scanned text into subscriptions, `happ://` links and share
    /// links (`import_input`), so the UI never re-implements the grammar.
    ResolveImportInput {
        text: String,
    },
    /// The URL an encrypted `happ://crypt` link leads to, for an explicit reveal.
    RevealSubscriptionUrl {
        url: String,
    },
    #[serde(rename_all = "camelCase")]
    ParseShareLinks {
        text: String,
        #[serde(default)]
        group_id: Option<String>,
    },
    BuildShareLink {
        profile: Box<Profile>,
    },
    ValidateProfile {
        profile: Box<Profile>,
    },
    SwitchProfileProtocol {
        profile: Box<Profile>,
        protocol: Protocol,
    },
    #[serde(rename_all = "camelCase")]
    BuildRouteShare {
        route: Box<Route>,
        blocks: Vec<RuleBlock>,
    },
    #[serde(rename_all = "camelCase")]
    ParseRoutePackage {
        text: String,
    },
    #[serde(rename_all = "camelCase")]
    ValidateAssetDraft {
        draft: AssetDraftInput,
        taken_names: Vec<String>,
    },
    #[serde(rename_all = "camelCase")]
    AnalyzeRuleBlocks {
        blocks: Vec<RuleBlock>,
    },
    #[serde(rename_all = "camelCase")]
    ParseRoutingRules {
        text: String,
    },
    #[serde(rename_all = "camelCase")]
    ValidateFilterRegex {
        pattern: String,
    },
    #[serde(rename_all = "camelCase")]
    CheckSubscriptionUrlSecurity {
        url: String,
    },
    /// Resolve which core each profile runs on (`core::resolve_core` under the
    /// persisted settings) plus its capability force, so the UI never re-implements
    /// the resolution matrix. Batch: one call covers a whole profile list.
    ResolveCores {
        profiles: Vec<Profile>,
    },
    /// Which stored profiles the given (possibly unsaved) profile can dial through,
    /// by `chain::chain_candidates` — the same check the config builders make, so
    /// the UI never re-implements chain validity.
    ChainCandidates {
        profile: Box<Profile>,
    },
    /// Of those candidates, the ones whose core requirement conflicts with the
    /// (possibly unsaved) profile's chain, by `core::chain_conflicts`.
    ChainConflicts {
        profile: Box<Profile>,
    },
    /// The local-port clash these (possibly unsaved) settings would have on this
    /// platform, by `AdvancedSettings::port_collision` — the check a settings
    /// write is refused by.
    CheckLocalPorts {
        settings: Box<AdvancedSettings>,
    },
    /// Which of these rules match every connection once built
    /// (`singbox_config::matches_every_connection`), so the UI can mark the
    /// rules they shadow without re-implementing the rule parser.
    CatchAllRules {
        rules: Vec<RoutingRule>,
    },
    /// Resolve the active route and assignment reason for every stored profile.
    ResolveRoutes,
    /// Ownership details for a subscription (empty owned group and provider config count).
    #[serde(rename_all = "camelCase")]
    SubOwnership {
        sub_id: String,
    },
    #[serde(rename_all = "camelCase")]
    Ping {
        profile_id: String,
    },
    // No port: the daemon leases its own per test and bounds concurrency itself, so
    // a caller just fires one of these per profile (solo or batch — batch is simply
    // many of them) and can keep adding more while others run.
    #[serde(rename_all = "camelCase")]
    RealPing {
        profile_id: String,
    },
    #[serde(rename_all = "camelCase")]
    SpeedTest {
        profile_id: String,
    },
    /// One connectivity check through the running core, on demand; replies with
    /// its round trip and the profile it measured (`Probe`). Stateful: it updates
    /// the Service's verdict.
    ProbeConnection,
    #[serde(rename_all = "camelCase")]
    CheckReadiness {
        #[serde(default)]
        profile_id: Option<String>,
    },
    // Lifecycle: stateful, owned by the Service's serialized chain. The stateless
    // `dispatch` rejects them; `Service::dispatch` intercepts and runs them.
    #[serde(rename_all = "camelCase")]
    Start {
        #[serde(default)]
        profile_id: Option<String>,
    },
    Stop,
    #[serde(rename_all = "camelCase")]
    Restart {
        #[serde(default)]
        profile_id: Option<String>,
    },
    ReloadAppFilter,
    // Fetch one subscription and apply it server-side (the same path the headless
    // updater uses), persisting and restarting the active data-path when affected.
    // Needs the Service's serializer + lifecycle, so the stateless `dispatch` rejects
    // it and `Service::dispatch` runs it. Returns the new merged `AppState`.
    #[serde(rename_all = "camelCase")]
    ApplySubscription {
        sub_id: String,
    },
    /// Open a provider link (support, web page, renewal) in the system browser.
    OpenUrl {
        url: String,
    },
    /// The request identity a subscription fetch sends. `input` previews unsaved
    /// settings; without it the stored ones are used. No `subId` = Settings alone.
    #[serde(rename_all = "camelCase")]
    ResolveRequestIdentity {
        #[serde(default)]
        sub_id: Option<String>,
        #[serde(default)]
        input: Option<Box<IdentityInput>>,
    },
    /// Probe a remote TLS endpoint and retrieve its certificate fingerprint and info.
    #[serde(rename_all = "camelCase")]
    ProbeTlsCert {
        host: String,
        port: u16,
        #[serde(default)]
        sni: Option<String>,
        #[serde(default)]
        alpn: Vec<String>,
        #[serde(default)]
        insecure: bool,
        #[serde(default, rename = "disableSni")]
        disable_sni: bool,
    },
}

/// One reply. The tag `kind` selects the payload shape under `value`.
#[derive(Debug, Clone, Serialize, Deserialize, specta::Type)]
#[serde(tag = "kind", content = "value", rename_all = "camelCase")]
pub enum Response {
    State(Box<AppState>),
    Profiles(Vec<Profile>),
    Text(String),
    Ports(Vec<u16>),
    Assets(Vec<String>),
    Capabilities(Capabilities),
    Apps(Vec<AppInfo>),
    /// The same full frame a status push carries, so a client never has to stitch the
    /// running profile, the selection and the core label out of two sources.
    Status(Box<ServiceStatus>),
    WsInfo(Option<WsInfo>),
    /// Per-profile core resolutions, in the request's profile order.
    CoreResolutions(Vec<CoreResolution>),
    /// Profile ids, in stored order.
    ProfileIds(Vec<String>),
    /// Chain hops ruled out by a core conflict.
    HopConflicts(Vec<HopConflict>),
    /// Two local listeners on one port, or `null` when the ports are fine.
    PortCollision(Option<PortCollision>),
    /// One answer per item of the request, in its order.
    Flags(Vec<bool>),
    /// Latency in ms (tcp-ping and real-ping); `null` when there is no result.
    Ping(Option<i64>),
    Probe(ConnectionProbe),
    /// Throughput in bytes/sec; `null` when there is no result.
    Speed(Option<i64>),
    /// A bare acknowledgement (`{ok: true}` / no body in the old protocol).
    Ok,
    ProfileIssues(Vec<ProfileFieldIssue>),
    Profile(Box<Profile>),
    RequestIdentity(Box<ResolvedIdentity>),
    ImportInput(Box<ResolvedImport>),
    BackupRestored(Box<BackupRestored>),
    Readiness(Box<ReadinessReport>),
    RouteShare(Box<RouteSharePayload>),
    RoutePackage(Option<Box<RoutePackage>>),
    AssetDraftIssues(Vec<AssetDraftIssue>),
    BlockCatchAllReports(Vec<BlockCatchAllReport>),
    RoutingRules(Vec<RoutingRule>),
    FilterRegexValid(bool),
    SubscriptionUrlSecurity(kasumi_core::sub_policy::SubscriptionUrlSecurity),
    TlsCert(Box<TlsCertInfo>),
    RouteAssignments(std::collections::HashMap<String, RouteAssignment>),
    SubOwnership(SubOwnershipInfo),
}

pub use kasumi_core::contract::{
    BackupRestored, ReadinessIssue, ReadinessReport, SubOwnershipInfo,
};

/// Re-export path traversal / quoting tricks rejection in asset filenames.
pub(crate) use kasumi_core::asset::safe_filename;

/// Names of files in `dir` ending in `suffix`, alphabetically. Missing dir → empty.
async fn list_dir(dir: &Path, suffix: &str) -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(mut rd) = tokio::fs::read_dir(dir).await {
        while let Ok(Some(entry)) = rd.next_entry().await {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.ends_with(suffix) {
                out.push(name);
            }
        }
    }
    out.sort();
    out
}

/// Resolve a profile by id from an already-loaded canonical [`AppState`] and build
/// its launch config, then let the platform apply any OS-specific tweaks.
pub(crate) fn build_profile_config_from_state(
    platform: &dyn Platform,
    state: &AppState,
    id: &str,
) -> Result<CoreConfig, CommandError> {
    let paths = platform.paths();
    let profiles = &state.profiles;
    let profile = profiles
        .iter()
        .find(|p| p.meta().id == id)
        .ok_or_else(|| err(format!("profile not found: {id}")))?;
    refuse_unavailable(platform, profile, profiles)?;
    let rules = kasumi_core::route::resolve_route(state, profile);
    let srs_dir = paths.srs_dir.to_str().unwrap_or("");
    let settings = &state.settings;
    let host = platform.host_traits();
    // The plan normalizes the proxy mode for the host, so a non-tun mode restored
    // from a desktop backup still builds the tun an Android data path needs.
    let mut built =
        build_core_config(profile, settings, &rules, profiles, srs_dir, host).map_err(err)?;
    if built.engine() == CoreEngine::SingBox {
        apply_singbox_cache_file(
            &mut built.config,
            &paths.singbox_cache().to_string_lossy(),
            settings,
        );
    }
    if host.app_routing == AppRouting::PerProcess {
        // Desktop: the per-app filter matches programs by executable (Android
        // routes its uid entries in the platform instead).
        kasumi_core::app_process::apply_process_filter(built.engine(), settings, &mut built.config);
    }
    platform.tune_config(built.engine(), &mut built.config);
    Ok(built)
}

/// Resolve a profile by id and build its launch config, then let the platform apply
/// any OS-specific tweaks. The server-side replacement for the UI building config.
pub(crate) async fn build_profile_config(
    platform: &dyn Platform,
    id: &str,
) -> Result<CoreConfig, CommandError> {
    // The full read path (migration + normalization), so state written by an
    // older version builds with the same routes the UI shows.
    let state = crate::state::try_read_app_state(platform)
        .await
        .map_err(err)?
        .ok_or_else(|| err("app-state not found"))?;
    build_profile_config_from_state(platform, &state, id)
}

/// A profile, or a hop of its chain, whose protocol this platform's cores can't
/// run fails here with the reason rather than as a core that dies on startup.
fn refuse_unavailable(
    platform: &dyn Platform,
    profile: &Profile,
    profiles: &[Profile],
) -> Result<(), CommandError> {
    let unavailable = platform.unavailable_protocols();
    if unavailable.is_empty() {
        return Ok(());
    }
    let hops = kasumi_core::chain::chain_hops(profile, profiles).unwrap_or_default();
    match std::iter::once(profile)
        .chain(hops)
        .find(|p| unavailable.contains(&p.protocol()))
    {
        Some(p) => Err(err(unavailable_reason(p))),
        None => Ok(()),
    }
}

fn unavailable_reason(p: &Profile) -> String {
    let name = &p.meta().remarks;
    match p.protocol() {
        Protocol::Naive => format!(
            "\"{name}\" is a Naive profile, which can't run on this device: \
             Naive isn't available on Android, where the bundled sing-box is built without it"
        ),
        other => format!(
            "\"{name}\" uses {}, which this device's cores can't run",
            wire_value(&other)
        ),
    }
}

/// Unified startup readiness check for a profile under current settings and routes.
pub(crate) async fn check_readiness(
    platform: &dyn Platform,
    profile_id: Option<&str>,
) -> Result<ReadinessReport, CommandError> {
    let state = crate::state::try_read_app_state(platform)
        .await
        .map_err(err)?
        .unwrap_or_else(default_app_state);

    let id = profile_id
        .filter(|s| !s.is_empty())
        .or(state.active_id.as_deref());
    let Some(id) = id else {
        return Ok(ReadinessReport {
            profile_id: None,
            engine: None,
            ok: false,
            issues: vec![ReadinessIssue::NoActiveProfile],
        });
    };
    let Some(profile) = state.profiles.iter().find(|p| p.meta().id == id) else {
        return Ok(ReadinessReport {
            profile_id: Some(id.to_string()),
            engine: None,
            ok: false,
            issues: vec![ReadinessIssue::NoActiveProfile],
        });
    };

    let mut issues = Vec::new();

    if let Some(c) = state
        .settings
        .port_collision(platform.supports_proxy_modes())
    {
        issues.push(ReadinessIssue::PortCollision(c));
    }

    let engine = match kasumi_core::core::resolve_core(profile, &state.settings, &state.profiles) {
        Ok(engine) => Some(engine),
        Err(conflict) => {
            issues.push(ReadinessIssue::CoreConflict { conflict });
            None
        }
    };

    if let Some(engine) = engine {
        match build_profile_config_from_state(platform, &state, id) {
            Ok(built) => {
                let cfg_text = serde_json::to_string_pretty(&built.config)
                    .map_err(|e| CommandError(e.to_string()))?;
                let missing = crate::lifecycle::missing_geo_assets(platform, engine, &cfg_text);
                if !missing.is_empty() {
                    issues.push(ReadinessIssue::MissingGeoAssets { assets: missing });
                }
            }
            Err(e) => {
                issues.push(ReadinessIssue::ConfigError { message: e.0 });
            }
        }
    }

    let ok = issues.is_empty();
    Ok(ReadinessReport {
        profile_id: Some(id.to_string()),
        engine,
        ok,
        issues,
    })
}

/// Run one command against `platform`, returning its typed reply.
pub async fn dispatch(platform: &dyn Platform, cmd: Command) -> Result<Response, CommandError> {
    let paths = platform.paths();
    match cmd {
        Command::ReadState => {
            // The single read path: the full canonical state — profiles merged in,
            // schema-migrated and normalized — so the UI renders it as-is (no
            // client-side merge/normalize, mirroring the single Mutate write path).
            // A read leaves `app-state.receipt` alone: it is the retry record of the
            // client that made the mutation, and any client reading state must not
            // consume it.
            let state = crate::state::try_read_app_state(platform)
                .await
                .map_err(err)?
                .unwrap_or_else(default_app_state);
            Ok(Response::State(Box::new(state)))
        }
        Command::FetchSubscription {
            url,
            mode,
            user_agent,
            allow_insecure,
        } => {
            let url = url.trim();
            if url.is_empty() {
                return Err(err("empty subscription URL"));
            }
            let proxy = platform
                .proxy_status()
                .await
                .map_err(|e| err(e.to_string()))?;
            let body = fetch_url(
                url,
                FetchUrlOptions {
                    mode,
                    proxy: Some(proxy),
                    user_agent,
                    allow_insecure,
                    ..Default::default()
                },
            )
            .await
            .map_err(|e| err(e.to_string()))?;
            Ok(Response::Text(String::from_utf8_lossy(&body).into_owned()))
        }

        Command::DownloadAsset {
            filename,
            url,
            mode,
        } => {
            crate::asset_update::download_asset(platform, &filename, &url, mode)
                .await
                .map_err(err)?;
            Ok(Response::Ok)
        }

        Command::FreePorts { start, count, span } => {
            let start = start.unwrap_or(FREE_PORTS_BASE) as u32;
            let count = count.unwrap_or(1);
            let span = span.unwrap_or(1) as u32;
            let used = used_ports().await;
            let mut ports = Vec::new();
            let mut port = start;
            while (ports.len() as u32) < count && port <= 65000 {
                if (0..span).all(|i| !used.contains(&((port + i) as u16))) {
                    ports.push(port as u16);
                    port += span;
                } else {
                    port += 1;
                }
            }
            Ok(Response::Ports(ports))
        }

        Command::ListAssets => Ok(Response::Assets(list_dir(&paths.dat_dir, ".dat").await)),

        Command::Capabilities => {
            let c = platform
                .capabilities()
                .await
                .map_err(|e| err(e.to_string()))?;
            Ok(Response::Capabilities(Capabilities {
                bridge: c.bridge,
                xray_version: c.cores.xray.unwrap_or_default(),
                singbox_version: c.cores.singbox.unwrap_or_default(),
                tun: c.tun,
                unavailable_protocols: platform.unavailable_protocols().to_vec(),
            }))
        }

        Command::ListApps => {
            let apps = match platform.app_filter() {
                Some(f) => f.list_apps().await.map_err(|e| err(e.to_string()))?,
                None => Vec::new(),
            };
            Ok(Response::Apps(apps))
        }

        Command::Log { target, lines } => {
            let target = target.unwrap_or(LogTarget::Daemon);
            let lines = lines.map(|n| n as usize).unwrap_or(LOG_TAIL_LINES);
            let path = paths.log(target);
            let Some(txt) = read_text(&path).await else {
                return Ok(Response::Text(unwritten_log(
                    target,
                    &path,
                    lines,
                    &kasumi_log::recent(lines),
                )));
            };
            if txt.is_empty() {
                return Ok(Response::Text(unwritten_log(
                    target,
                    &path,
                    lines,
                    &kasumi_log::recent(lines),
                )));
            }
            let body = txt.strip_suffix('\n').unwrap_or(&txt);
            let all: Vec<&str> = body.split('\n').collect();
            let from = all.len().saturating_sub(lines);
            Ok(Response::Text(all[from..].join("\n")))
        }

        Command::ClearLogs => {
            for target in LOG_TARGETS {
                let _ = write_text(paths.log(target), "").await;
            }
            // The in-memory tail is part of what the viewer shows, so clearing the
            // files has to clear it too — or the user clears and still sees records.
            kasumi_log::buffer::clear();
            Ok(Response::Ok)
        }

        Command::RotateLogs { max_kb } => {
            // An explicit cap is the caller's and always applies. The stored one is the
            // user's setting: a pair that cannot be read must not silently trim history
            // under the built-in default, so the trim is skipped entirely until a read
            // succeeds again.
            let kb = match max_kb.map(i64::from).filter(|&v| v > 0) {
                Some(explicit) => explicit,
                None => match crate::state::try_read_settings(platform, paths).await {
                    Ok(Some(settings)) => settings.log_rotate_max_kb,
                    Ok(None) => DEFAULT_LOG_ROTATE_KB,
                    Err(_) => {
                        ks_warn!(
                            Area::Sys,
                            "skipping the log trim while the state is unreadable"
                        );
                        return Ok(Response::Ok);
                    }
                },
            };
            let limit = kb.max(0) as usize * 1024;
            for target in LOG_TARGETS {
                let path = paths.log(target);
                // The shared trimmer, not a second implementation: it is the one the
                // boot path and the periodic tick use, so "how a log shrinks" is a
                // single answer. It cuts on a record boundary, which the old
                // char-boundary cut was free to break mid-record.
                match kasumi_log::rotate::trim_in_place(&path, limit as u64) {
                    Ok(()) => {}
                    Err(e) => {
                        ks_warn!(Area::Sys, "could not trim {}: {e}", path.display());
                    }
                }
            }
            Ok(Response::Ok)
        }

        Command::Status => {
            let service = platform
                .service_state()
                .await
                .map_err(|e| err(e.to_string()))?;
            let state = crate::state::read_state_shell(platform, paths).await;
            let running_id = if service.engine.is_some() {
                platform.running_profile_id().await
            } else {
                None
            };
            // No `Service` here (the one-shot CLI path): the core label, the pending
            // flag and the probe verdict live in the daemon, which answered the `status`
            // itself whenever it is up.
            Ok(Response::Status(Box::new(ServiceStatus {
                service,
                active_id: state.and_then(|s| s.active_id),
                running_id,
                core: String::new(),
                pending_restart: false,
                latency_ms: None,
                latency_checked_at_ms: None,
            })))
        }

        Command::WsInfo => Ok(Response::WsInfo(read_json(&paths.ws_info).await)),

        Command::DumpConfig { profile_id } => {
            let built = build_profile_config(platform, &profile_id).await?;
            let text =
                serde_json::to_string_pretty(&built.config).map_err(|e| err(e.to_string()))?;
            Ok(Response::Text(text))
        }

        Command::TestLog { profile_id, kind } => Ok(Response::Text(
            platform.read_test_log(&profile_id, kind).await,
        )),

        Command::ParseShareLinks { text, group_id } => {
            let unavailable = platform.unavailable_protocols();
            let mut profiles = parse_share_links(&text, group_id.as_deref());
            profiles.retain(|p| !unavailable.contains(&p.protocol()));
            Ok(Response::Profiles(profiles))
        }

        Command::ResolveImportInput { text } => {
            let mut resolved = resolve_import_text(&text);
            withhold_unavailable(&mut resolved, platform.unavailable_protocols());
            Ok(Response::ImportInput(Box::new(resolved)))
        }

        Command::RevealSubscriptionUrl { url } => {
            if !is_encrypted_url(&url) {
                return Err(err("not an encrypted link"));
            }
            let plain = subscription_fetch_url(&url).map_err(|e| err(e.to_string()))?;
            Ok(Response::Text(plain.into_owned()))
        }

        Command::BuildShareLink { profile } => {
            let link = export_share_link(&profile).map_err(|e| err(e.to_string()))?;
            Ok(Response::Text(link))
        }

        Command::ValidateProfile { profile } => {
            let issues = validate_profile(&profile);
            Ok(Response::ProfileIssues(issues))
        }

        Command::SwitchProfileProtocol { profile, protocol } => {
            let next = switch_protocol(&profile, protocol);
            Ok(Response::Profile(Box::new(next)))
        }

        Command::BuildRouteShare { route, blocks } => {
            let share = build_route_share(&route, &blocks);
            Ok(Response::RouteShare(Box::new(share)))
        }

        Command::ParseRoutePackage { text } => {
            let pkg = parse_route_package(&text);
            Ok(Response::RoutePackage(pkg.map(Box::new)))
        }

        Command::ValidateAssetDraft { draft, taken_names } => {
            let issues = validate_asset_draft(&draft, &taken_names);
            Ok(Response::AssetDraftIssues(issues))
        }

        Command::AnalyzeRuleBlocks { blocks } => {
            let reports = blocks
                .iter()
                .map(|b| analyze_rule_block(&b.id, &b.rules))
                .collect();
            Ok(Response::BlockCatchAllReports(reports))
        }

        Command::ParseRoutingRules { text } => {
            let rules = parse_routing_rules_json(&text);
            Ok(Response::RoutingRules(rules))
        }

        Command::ValidateFilterRegex { pattern } => {
            let valid = kasumi_core::sub_apply::validate_filter_regex(&pattern);
            Ok(Response::FilterRegexValid(valid))
        }

        Command::CheckSubscriptionUrlSecurity { url } => {
            let sec = kasumi_core::sub_policy::check_subscription_url_security(&url);
            Ok(Response::SubscriptionUrlSecurity(sec))
        }

        Command::OpenUrl { url } => {
            // The link came from a provider: only public http(s) reaches the OS.
            let url = safe_provider_link(&url).ok_or_else(|| err("refusing to open this link"))?;
            platform
                .open_url(&url)
                .await
                .map_err(|e| err(e.to_string()))?;
            Ok(Response::Ok)
        }

        Command::ResolveRequestIdentity { sub_id, input } => {
            // A supplied input with no subscription uses neither the saved settings nor a
            // subscription's metadata, so a damaged profile list must not block a preview
            // of the header a fetch would send.
            let state = match (&input, &sub_id) {
                (Some(_), None) => default_app_state(),
                _ => crate::state::try_read_app_state(platform)
                    .await
                    .map_err(err)?
                    .unwrap_or_else(default_app_state),
            };
            let sub = sub_id
                .as_deref()
                .and_then(|id| state.subscriptions.iter().find(|s| s.id == id));
            let input = input
                .map(|i| *i)
                .unwrap_or_else(|| IdentityInput::stored(&state.settings.request_identity, sub));
            // The keys the next fetch of this subscription would be built with.
            let stored = match sub {
                Some(s) => crate::sub_meta::read_all(platform).await.remove(&s.id),
                None => None,
            };
            let meta = sub
                .and_then(|s| stored_for_url(stored.as_ref(), &s.url))
                .map(|s| &s.meta);
            let consented = sub.map_or_else(Vec::new, |s| consented_keys(s, meta));
            let resolved =
                crate::identity::resolve_request(platform, &input, meta, &consented).await;
            Ok(Response::RequestIdentity(Box::new(resolved.view)))
        }

        Command::ChainCandidates { profile } => {
            let profiles = crate::state::try_read_profiles(platform, paths)
                .await
                .map_err(err)?;
            Ok(Response::ProfileIds(chain_candidates(&profile, &profiles)))
        }

        Command::ChainConflicts { profile } => {
            let profiles = crate::state::try_read_profiles(platform, paths)
                .await
                .map_err(err)?;
            Ok(Response::HopConflicts(chain_conflicts(&profile, &profiles)))
        }

        Command::CheckLocalPorts { settings } => Ok(Response::PortCollision(
            settings.port_collision(platform.supports_proxy_modes()),
        )),

        Command::CatchAllRules { rules } => Ok(Response::Flags(
            rules.iter().map(matches_every_connection).collect(),
        )),

        Command::ResolveRoutes => {
            let state = crate::state::try_read_app_state(platform)
                .await
                .map_err(err)?
                .unwrap_or_else(default_app_state);
            Ok(Response::RouteAssignments(resolve_route_assignments(
                &state,
            )))
        }

        Command::SubOwnership { sub_id } => {
            let state = crate::state::try_read_app_state(platform)
                .await
                .map_err(err)?
                .unwrap_or_else(default_app_state);
            Ok(Response::SubOwnership(SubOwnershipInfo {
                empty_owned_group: kasumi_core::mutate::owned_group_left_empty(&state, &sub_id),
                provider_config_count: kasumi_core::mutate::provider_configs_count(&state, &sub_id),
            }))
        }

        Command::ResolveCores { profiles } => {
            // Settings and profiles are resolved together, so both have to come from
            // one generation: the pair read as a whole is a single snapshot, and an
            // unreadable pair fails closed instead of resolving against defaults it
            // invented.
            let state = crate::state::try_read_app_state(platform)
                .await
                .map_err(err)?
                .unwrap_or_else(default_app_state);
            let settings = state.settings.clone();
            // The given profiles may be unsaved drafts: they stand in for their
            // stored copies while the chains are walked.
            let stored = state.profiles;
            Ok(Response::CoreResolutions(resolve_core_resolutions(
                &profiles, &stored, &settings,
            )))
        }

        Command::Ping { profile_id } => crate::jobs::try_run_ping(platform, &profile_id)
            .await
            .map(Response::Ping)
            .map_err(err),
        // A test-core start failure surfaces as a WS error (ok:false); `Ok(None)`
        // still means "core ran, server unreachable" — a normal no-result.
        Command::RealPing { profile_id } => crate::jobs::run_real_ping(platform, &profile_id)
            .await
            .map(Response::Ping)
            .map_err(err),
        Command::SpeedTest { profile_id } => crate::jobs::run_speed_test(platform, &profile_id)
            .await
            .map(Response::Speed)
            .map_err(err),
        Command::CheckReadiness { profile_id } => {
            let report = check_readiness(platform, profile_id.as_deref()).await?;
            Ok(Response::Readiness(Box::new(report)))
        }
        Command::ProbeTlsCert {
            host,
            port,
            sni,
            alpn,
            insecure,
            disable_sni,
        } => {
            let cert_info = platform
                .probe_tls_cert(&host, port, sni.as_deref(), &alpn, insecure, disable_sni)
                .await?;
            Ok(Response::TlsCert(Box::new(cert_info)))
        }

        Command::Mutate { .. }
        | Command::ImportBackup { .. }
        | Command::Start { .. }
        | Command::Stop
        | Command::Restart { .. }
        | Command::ReloadAppFilter
        | Command::ApplySubscription { .. }
        | Command::ProbeConnection => Err(err(
            "stateful commands must be dispatched through the Service",
        )),
    }
}

fn prepare_mutation(
    platform: &dyn Platform,
    prev: &AppState,
    intent: &MutationIntent,
) -> Result<AppState, CommandError> {
    kasumi_core::mutate::validate_mutation(prev, intent).map_err(err)?;
    let mut next = prev.clone();
    apply_mutation(&mut next, intent);
    // A write may not introduce a port clash: the core (or the PAC server) would
    // fail to bind only at the next start. A clash already on disk doesn't block
    // unrelated edits.
    let pac = platform.supports_proxy_modes();
    if let Some(clash) = next.settings.new_port_collision(&prev.settings, pac) {
        return Err(err(clash.to_string()));
    }
    Ok(next)
}

/// Apply one [`MutationIntent`] to the persisted state and return the new canonical
/// `AppState`. Read current → apply intent (pure) → run the write-side middleware
/// chain (invariants) → persist. The caller (`Service`) holds the state-write lock so
/// concurrent mutations don't lose each other's update.
///
/// Strictly fail-closed: if the persisted state cannot be read, parsed, or migrated,
/// nothing on disk is touched and the read error is returned. Recovery from corrupt
/// state lives in [`run_backup_import`] for `ImportMode::Replace` only.
///
/// If an interrupted commit recorded this very request, or a persisted commit receipt
/// does, the recovered state is returned directly without replaying the edit a second
/// time. `request_id` is what makes that check per-client: a retry repeats its id,
/// another client's identical intent is a new edit.
pub(crate) async fn run_mutation(
    platform: &dyn Platform,
    intent: &MutationIntent,
    request_id: &str,
) -> Result<AppState, CommandError> {
    let digest = match intent {
        // The frontend may fill omitted assetFiles/routes/ruleBlocks from live state
        // on every submission; the receipt must identify the original backup and mode,
        // not those live defaults, or a retry after a live-default change is applied
        // as a new edit. The request id already names that stable identity.
        MutationIntent::ImportBackup { mode, .. } => {
            crate::state::sha256(format!("import-backup\0{mode:?}\0{request_id}").as_bytes())
        }
        _ => crate::state::sha256(&serde_json::to_vec(intent).map_err(|e| err(e.to_string()))?),
    };
    let commit = crate::state::CommitIntent::new(digest, request_id);
    let recovery = crate::state::finish_interrupted_commit(platform).await;
    let recorded = match crate::state::matches_commit_receipt(platform, &commit).await {
        crate::state::ReceiptMatch::Applied => true,
        crate::state::ReceiptMatch::NotApplied => false,
        // The retry window closed: the record no longer proves the outcome, so replaying
        // the write could overwrite newer state. A fresh, explicit action gets a new id.
        crate::state::ReceiptMatch::Expired => {
            return Err(err(
                "the previous attempt's outcome can no longer be verified; confirm the action again and retry"
                    .to_string(),
            ));
        }
        // A record nobody can read must not be guessed at, and a retry that cannot read
        // it must not run the edit again either.
        crate::state::ReceiptMatch::Malformed => {
            return Err(err(
                "app-state.receipt is malformed; restore a replacement backup".to_string(),
            ));
        }
        crate::state::ReceiptMatch::Unreadable(message) => {
            return Err(err(message));
        }
    };
    let already_committed = recovery.completed(&commit) || recorded;
    if already_committed {
        // The state this request already produced, returned as it is. Its record stays
        // on file for the retry window, so a reply lost on the way does not make the
        // next attempt apply the edit again.
        let recovered = crate::state::try_read_app_state(platform)
            .await
            .map_err(err)?
            .ok_or_else(|| err("app-state not found after commit recovery"))?;
        crate::state::apply_app_log_level(platform).await;
        crate::jobs::sweep_orphan_test_logs(platform, &recovered).await;
        return Ok(recovered);
    }
    let prev = crate::state::try_read_app_state(platform)
        .await
        .map_err(err)?
        .unwrap_or_else(default_app_state);
    let mut next = prepare_mutation(platform, &prev, intent)?;
    persist_with_chain_with_intent(platform, &prev, &mut next, Some(&commit), false)
        .await
        .map_err(|e| err(e.to_string()))?;
    Ok(next)
}

/// Restore a backup into persisted state.
///
/// `ImportMode::Merge` stays strictly fail-closed via [`run_mutation`].
/// `ImportMode::Replace` first tries [`crate::state::try_read_app_state_for_write`];
/// when the existing state is corrupt or otherwise unreadable, it validates the
/// replacement against [`default_app_state`], preserves any readable
/// state/commit/staged files as `.corrupt` siblings (failing closed with the
/// original read error if an existing file cannot be read to preserve its bytes),
/// persists through the write-side middleware chain, and sweeps orphaned test logs.
pub(crate) async fn run_backup_import(
    platform: &dyn Platform,
    incoming: Box<AppState>,
    mode: ImportMode,
    request_id: &str,
) -> Result<AppState, CommandError> {
    let intent = MutationIntent::ImportBackup { incoming, mode };
    if matches!(mode, ImportMode::Merge) {
        return run_mutation(platform, &intent, request_id).await;
    }
    // The frontend may fill omitted assetFiles/routes/ruleBlocks from live state
    // on every submission; the receipt must identify the original backup and mode,
    // not those live defaults, or a retry after a live-default change is applied as
    // a new edit. The request id already names that stable identity.
    let commit = crate::state::CommitIntent::new(
        crate::state::sha256(format!("import-backup\0{mode:?}\0{request_id}").as_bytes()),
        request_id,
    );
    // A restore that already landed leaves its record behind when its last flush failed.
    // Checking it first is what keeps a retry from restoring the backup over whatever
    // the user changed in between: the saved state is the answer, not a second import.
    //
    // A record nobody can read does not block the restore: this is the explicit
    // recovery path, and it preserves the corrupt files as `.corrupt` siblings before
    // writing, so nothing the unknown record named is lost silently.
    let recovery = crate::state::finish_interrupted_commit(platform).await;
    let mut recorded_restore = crate::state::matches_commit_receipt(platform, &commit).await;
    // A read that merely failed says nothing about the files, so it must not be what a
    // restore repairs over: an edit could have landed in between, and restoring from
    // defaults would wipe it. Ask again — the answer may be that the pair is fine, and
    // then only the record is left to check. Damage (bad JSON, a wrong shape, a schema
    // this build cannot read) is different: repairing that is what Replace is for.
    //
    // The read finishes a commit itself, and that recovery is the answer the receipt
    // lookup above may have missed (a marker that could not be read a moment earlier is
    // gone now, and its record written): a restore this read already landed must not be
    // written a second time.
    let (read, landed_here): (Result<Option<AppState>, String>, bool) = {
        let mut attempts = 0;
        loop {
            attempts += 1;
            match crate::state::try_read_app_state_for_write_with_recovery(platform).await {
                Ok((state, read_recovery)) => {
                    if read_recovery.recovered {
                        recorded_restore =
                            crate::state::matches_commit_receipt(platform, &commit).await;
                    }
                    break (Ok(state), read_recovery.completed(&commit));
                }
                Err(message)
                    if attempts == 1 && crate::state::read_error_is_retryable(&message) =>
                {
                    continue;
                }
                // Still unconfirmed after the retry: nothing may be repaired over what
                // is saved, so the reason the read failed is the answer.
                Err(message) if crate::state::read_error_is_retryable(&message) => {
                    return Err(err(message));
                }
                // Confirmed damage is what an explicit restore repairs over.
                Err(message) => break (Err(message), false),
            }
        }
    };
    if landed_here
        || recovery.completed(&commit)
        || matches!(recorded_restore, crate::state::ReceiptMatch::Applied)
    {
        let restored = crate::state::try_read_app_state(platform)
            .await
            .map_err(err)?
            .ok_or_else(|| err("app-state not found after commit recovery"))?;
        crate::state::apply_app_log_level(platform).await;
        crate::jobs::sweep_orphan_test_logs(platform, &restored).await;
        return Ok(restored);
    }
    if matches!(recorded_restore, crate::state::ReceiptMatch::Expired) {
        return Err(err(
            "the previous backup import's outcome can no longer be verified; confirm the import again",
        ));
    }
    match read {
        Ok(prev) => {
            // A recovery inside the read loop may have finished this restore and written
            // its receipt, then failed the strict read after it: the loop retried without
            // the marker, so the answer on disk is the only truth left. Recheck before
            // writing; a matching request returns the saved state, a new id restores.
            recorded_restore = crate::state::matches_commit_receipt(platform, &commit).await;
            if matches!(recorded_restore, crate::state::ReceiptMatch::Applied) {
                let restored = crate::state::try_read_app_state(platform)
                    .await
                    .map_err(err)?
                    .ok_or_else(|| err("app-state not found after commit recovery"))?;
                crate::state::apply_app_log_level(platform).await;
                crate::jobs::sweep_orphan_test_logs(platform, &restored).await;
                return Ok(restored);
            }
            if matches!(recorded_restore, crate::state::ReceiptMatch::Expired) {
                return Err(err(
                    "the previous backup import's outcome can no longer be verified; confirm the import again",
                ));
            }
            // The pair is readable, so the record is all that stands in the way:
            // - a readable record this build cannot interpret is what an explicit
            //   restore is for; its bytes are kept beside it and the history it named is
            //   reset with this commit, or the next ordinary edit would keep failing;
            // - a record that cannot be read at all leaves the question open, and
            //   restoring again over an applied restore is the worse answer.
            let prev = prev.unwrap_or_else(default_app_state);
            // The backup is validated before anything is written, so repeating an invalid
            // import cannot pile up snapshots of a record it never replaces.
            let mut next = prepare_mutation(platform, &prev, &intent)?;
            let reset_history = match recorded_restore {
                crate::state::ReceiptMatch::Malformed => {
                    crate::state::preserve_commit_receipt(platform)
                        .await
                        .map_err(|e| err(e.to_string()))?;
                    true
                }
                crate::state::ReceiptMatch::Unreadable(message) => return Err(err(message)),
                _ => false,
            };
            persist_with_chain_with_intent(
                platform,
                &prev,
                &mut next,
                Some(&commit),
                reset_history,
            )
            .await
            .map_err(|e| err(e.to_string()))?;
            Ok(next)
        }
        Err(read_err) => {
            // Neither question was answered: the pair cannot be read and the record could
            // not be read either. Repairing here would write defaults over whatever is
            // saved — including an edit that landed since, and the record standing for
            // this very restore. Retry instead; an explicit repair needs both answers.
            if let crate::state::ReceiptMatch::Unreadable(message) = recorded_restore {
                return Err(err(message));
            }
            if matches!(recorded_restore, crate::state::ReceiptMatch::Expired) {
                return Err(err(
                    "the previous backup import's outcome can no longer be verified; confirm the import again",
                ));
            }
            let prev = default_app_state();
            let mut next = prepare_mutation(platform, &prev, &intent)?;
            crate::state_mw::default_chain().run(&prev, &mut next);
            // The recovery path records its own request too, or a restore interrupted
            // there would be applied again by its retry.
            if let Err(e) =
                crate::state::preserve_corrupt_and_write_app_state(platform, &next, Some(&commit))
                    .await
            {
                return Err(match e {
                    crate::state::CorruptRecoveryError::Unreadable => err(read_err),
                    crate::state::CorruptRecoveryError::Write(io) => {
                        // The replacement may have landed before the final flush failed:
                        // apply the saved log level only when a strict read confirms it.
                        if let Ok(Some(bytes)) =
                            platform.read_file(&platform.paths().app_state).await
                            && let Ok(saved) =
                                serde_json::from_slice::<kasumi_core::state::AppState>(&bytes)
                            && saved.settings.log_level == next.settings.log_level
                        {
                            crate::state::apply_app_log_level(platform).await;
                        }
                        err(io.to_string())
                    }
                });
            }
            finish_persisted_state(platform, &prev, &next).await;
            crate::jobs::sweep_orphan_test_logs(platform, &next).await;
            Ok(next)
        }
    }
}

/// Run the write-side middleware chain over `prev` → `next`, then persist `next`.
/// The single tail every persisted state change shares — the intent path
/// ([`run_mutation`]) and the headless fetch paths ([`crate::sub_update`],
/// [`crate::asset_update`]) — so the chain is the one place invariants are
/// enforced, on every write.
pub(crate) async fn persist_with_chain(
    platform: &dyn Platform,
    prev: &AppState,
    next: &mut AppState,
) -> std::io::Result<()> {
    persist_with_chain_with_intent(platform, prev, next, None, false).await
}

async fn persist_with_chain_with_intent(
    platform: &dyn Platform,
    prev: &AppState,
    next: &mut AppState,
    intent: Option<&crate::state::CommitIntent>,
    reset_history: bool,
) -> std::io::Result<()> {
    crate::state_mw::default_chain().run(prev, next);
    if let Err(e) =
        crate::state::write_app_state_with_intent_committing(platform, next, intent, reset_history)
            .await
    {
        // A final sync can fail after the pair is installed. The saved log level must
        // reach the running logger before the error is returned, but never for an
        // uncommitted write.
        if let Ok(Some(bytes)) = platform.read_file(&platform.paths().app_state).await
            && let Ok(saved) = serde_json::from_slice::<AppState>(&bytes)
            && saved.settings.log_level == next.settings.log_level
        {
            crate::state::apply_app_log_level(platform).await;
        }
        return Err(e);
    }
    finish_persisted_state(platform, prev, next).await;
    Ok(())
}

async fn finish_persisted_state(platform: &dyn Platform, prev: &AppState, next: &AppState) {
    // Every write carries the settings, so this is where a changed log level
    // reaches the running process — the UI's setting must not need a restart.
    crate::state::apply_app_log_level(platform).await;
    // Whichever path dropped a profile (UI delete, provider refresh, backup
    // replace), its retained test logs go with it.
    crate::jobs::remove_dropped_test_logs(platform, prev, next).await;
}

/// Every log file the app keeps, in the order the viewer lists them.
pub const LOG_TARGETS: [LogTarget; 4] = [
    LogTarget::Daemon,
    LogTarget::Xray,
    LogTarget::Singbox,
    LogTarget::TunEngine,
];

/// What the viewer shows for a log file that has nothing in it. The app's own log
/// has a fallback: the facade keeps the last records in memory, which is the only
/// place a crash during boot is visible — the file is written by the very first
/// thing that failed. The core logs have no such window, so they say so plainly.
/// `buffered` is passed in rather than read here, so the decision can be tested
/// without the process-wide buffer other tests are writing to.
fn unwritten_log(target: LogTarget, path: &Path, lines: usize, buffered: &[String]) -> String {
    let reason = if path.exists() {
        format!("(empty log: {})", path.display())
    } else {
        format!("(no log: {})", path.display())
    };
    if target != LogTarget::Daemon || buffered.is_empty() {
        return reason;
    }
    let shown = &buffered[buffered.len().saturating_sub(lines)..];
    format!(
        "{reason}\n--- {} record(s) this session, not yet on disk ---\n{}",
        shown.len(),
        shown.join("\n")
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsjson::write_json_atomic;
    use crate::testutil::{
        Seeded, TestPlatform, sample_vless as vless, seed_state, unreadable_state_files,
    };
    use kasumi_core::contract::RunState;
    use kasumi_core::state::DEFAULT_LOCAL_SOCKS_PORT;
    use kasumi_core::state::Group;

    /// The request id this suite's client sends. A retry of the same edit repeats it.
    const REQ: &str = "req-1";

    /// Apply `intent` as that client.
    async fn mutate(p: &TestPlatform, intent: &MutationIntent) -> Result<AppState, CommandError> {
        run_mutation(p, intent, REQ).await
    }

    /// Apply `intent` as a named client: two clients' identical intents are two edits.
    async fn mutate_as(
        p: &TestPlatform,
        intent: &MutationIntent,
        request: &str,
    ) -> Result<AppState, CommandError> {
        run_mutation(p, intent, request).await
    }

    #[tokio::test]
    async fn read_state_defaults_when_missing() {
        let (p, _d) = TestPlatform::new();
        let r = dispatch(&p, Command::ReadState).await.unwrap();
        let Response::State(state) = r else {
            panic!("expected state")
        };
        assert!(state.active_id.is_none());
        assert!(state.groups.iter().any(|g| g.id == "g-main"));
    }

    #[tokio::test]
    async fn mutate_applies_intent_persists_and_returns_canonical() {
        let (p, _d) = TestPlatform::new();
        // Seed a profile via an AddProfiles intent...
        let prof = vless();
        let id = prof.meta().id.clone();
        let next = mutate(
            &p,
            &MutationIntent::AddProfiles {
                profiles: vec![prof],
            },
        )
        .await
        .unwrap();
        assert_eq!(next.profiles.len(), 1);

        // ...set it active, then remove it: the chain must null the now-dangling
        // active_id, and the persisted state must reflect both writes (no split).
        mutate(
            &p,
            &MutationIntent::SetActive {
                id: Some(id.clone()),
            },
        )
        .await
        .unwrap();
        let after = mutate(&p, &MutationIntent::RemoveProfiles { ids: vec![id] })
            .await
            .unwrap();
        assert!(after.profiles.is_empty());
        assert_eq!(after.active_id, None);

        // One Mutate writes both files; ReadState merges them back into one canonical
        // state with profiles included.
        let Response::State(state) = dispatch(&p, Command::ReadState).await.unwrap() else {
            panic!()
        };
        assert_eq!(state.active_id, None);
        assert!(state.profiles.is_empty());
    }

    #[tokio::test]
    async fn a_wholesale_replace_is_stored_at_the_current_schema() {
        let (p, _d) = TestPlatform::new();
        // The UI's hydrate sends its state without `schemaVersion`.
        let mut sent = serde_json::to_value(default_app_state()).unwrap();
        sent.as_object_mut().unwrap().remove("schemaVersion");
        let intent: MutationIntent =
            serde_json::from_value(serde_json::json!({ "kind": "replaceState", "state": sent }))
                .unwrap();
        mutate(&p, &intent).await.unwrap();
        let doc: serde_json::Value = crate::fsjson::read_json(&p.paths().app_state)
            .await
            .unwrap();
        assert_eq!(doc["schemaVersion"], kasumi_core::migrate::SCHEMA_VERSION);
    }

    #[tokio::test]
    async fn open_url_rejects_non_http() {
        let (p, _d) = TestPlatform::new();
        let open = |url: &str| {
            dispatch(
                &p,
                Command::OpenUrl {
                    url: url.to_owned(),
                },
            )
        };
        for url in [
            "javascript:alert(1)",
            "file:///etc/passwd",
            "intent://x#Intent;end",
            "http://192.168.1.1/",
            "https://localhost/",
        ] {
            let e = open(url).await.unwrap_err();
            assert!(e.0.contains("refusing"), "{url}: {e}");
        }
        // A public link passes the check and reaches the platform, which has no
        // browser in tests.
        let e = open("https://example.org/renew").await.unwrap_err();
        assert!(e.0.contains("not supported"), "{e}");
    }

    #[tokio::test]
    async fn resolve_request_identity_previews_with_the_provider_keys() {
        use kasumi_core::request_identity::{HwidSource, IdentityInput};
        use kasumi_core::state::Subscription;
        use kasumi_core::sub_ingest::StoredSubMeta;

        let (p, _d) = TestPlatform::new();
        let mut state = default_app_state();
        state.subscriptions = vec![Subscription {
            id: "s1".into(),
            url: "https://sub.example.org/s".into(),
            ..Default::default()
        }];
        crate::state::write_app_state(&p, &state).await.unwrap();
        let mut meta = happ_sub::MetaMap::new();
        meta.insert("subscription-send-hwid-enabled", "false");
        let stored = StoredSubMeta {
            source_url: "https://sub.example.org/s".into(),
            meta,
            ..Default::default()
        };
        crate::sub_meta::write_entry(&p, "s1", Some(stored), &["s1"])
            .await
            .unwrap();
        let resolve = |sub_id: Option<&str>, input: Option<Box<IdentityInput>>| {
            dispatch(
                &p,
                Command::ResolveRequestIdentity {
                    sub_id: sub_id.map(str::to_owned),
                    input,
                },
            )
        };
        let view = |r: Response| match r {
            Response::RequestIdentity(v) => *v,
            other => panic!("{other:?}"),
        };
        let names = |v: &ResolvedIdentity| -> Vec<String> {
            v.headers.iter().map(|h| h.name.clone()).collect()
        };

        let v = view(resolve(Some("s1"), None).await.unwrap());
        assert!(v.provider_hides_device);
        assert_eq!(names(&v), ["Connection", "User-agent", "X-Device-Locale"]);
        assert_eq!(v.hwid_source, HwidSource::HappDeviceId);

        let mut input = IdentityInput::stored(&state.settings.request_identity, None);
        input.request.send_hwid = Some(true);
        input.request.hwid = Some("typed-hwid".into());
        let v = view(resolve(Some("s1"), Some(Box::new(input))).await.unwrap());
        assert!(names(&v).contains(&"X-HWID".to_owned()));
        assert_eq!(
            (v.hwid.as_str(), v.hwid_source),
            ("typed-hwid", HwidSource::Subscription)
        );

        let v = view(resolve(None, None).await.unwrap());
        assert!(!v.provider_hides_device);
        assert_eq!(v.headers.len(), 7);
    }

    #[tokio::test]
    async fn settings_write_with_clashing_ports_is_refused() {
        let (p, _d) = TestPlatform::new();
        let set = |settings: AdvancedSettings| MutationIntent::SetSettings {
            settings: Box::new(settings),
        };
        let clashing = AdvancedSettings {
            local_http_port: Some(DEFAULT_LOCAL_SOCKS_PORT),
            ..Default::default()
        };
        let e = mutate(&p, &set(clashing.clone())).await.unwrap_err();
        assert_eq!(e.0, "the SOCKS and HTTP ports are both 10808");
        // Nothing was written.
        let Response::State(state) = dispatch(&p, Command::ReadState).await.unwrap() else {
            panic!()
        };
        assert_eq!(state.settings.local_http_port, None);

        let Response::PortCollision(check) = dispatch(
            &p,
            Command::CheckLocalPorts {
                settings: Box::new(clashing),
            },
        )
        .await
        .unwrap() else {
            panic!()
        };
        assert_eq!(check.map(|c| c.port), Some(DEFAULT_LOCAL_SOCKS_PORT));

        // A PAC port means nothing where no PAC server runs.
        let pac_on_socks = AdvancedSettings {
            local_pac_port: Some(DEFAULT_LOCAL_SOCKS_PORT),
            ..Default::default()
        };
        assert!(!p.supports_proxy_modes());
        mutate(&p, &set(pac_on_socks)).await.unwrap();
    }

    #[tokio::test]
    async fn catch_all_rules_answers_per_rule() {
        let (p, _d) = TestPlatform::new();
        let rule = |domain: &str| RoutingRule {
            id: domain.into(),
            remarks: String::new(),
            enabled: true,
            outbound_tag: "direct".into(),
            domain: Some(vec![domain.into()]).filter(|_| !domain.is_empty()),
            ip: None,
            port: Some("0-65535".into()),
            network: None,
            protocol: None,
            process: None,
            package_name: None,
            source_ip: None,
        };
        // A commented-out domain leaves the rule out instead of widening it.
        let rules = vec![rule("example.com"), rule("# example.com"), rule("")];
        let Response::Flags(flags) = dispatch(&p, Command::CatchAllRules { rules })
            .await
            .unwrap()
        else {
            panic!()
        };
        assert_eq!(flags, [false, false, true]);
    }

    #[tokio::test]
    async fn mutate_is_rejected_on_stateless_path() {
        let (p, _d) = TestPlatform::new();
        let e = dispatch(
            &p,
            Command::Mutate {
                intent: Box::new(MutationIntent::SetActive { id: None }),
                request_id: REQ.into(),
            },
        )
        .await
        .unwrap_err();
        assert!(e.0.contains("must be dispatched through the Service"));
    }

    #[tokio::test]
    async fn free_ports_returns_count_ascending_and_skips_used() {
        let (p, _d) = TestPlatform::new();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let taken = listener.local_addr().unwrap().port();
        let r = dispatch(
            &p,
            Command::FreePorts {
                start: Some(taken),
                count: Some(2),
                span: Some(1),
            },
        )
        .await
        .unwrap();
        let Response::Ports(ports) = r else { panic!() };
        assert_eq!(ports.len(), 2);
        assert!(!ports.contains(&taken));
        assert!(ports[0] < ports[1]);
    }

    #[tokio::test]
    async fn list_assets_sorted() {
        let (p, _d) = TestPlatform::new();
        std::fs::write(p.paths().dat_dir.join("geosite.dat"), b"x").unwrap();
        std::fs::write(p.paths().dat_dir.join("geoip.dat"), b"y").unwrap();
        std::fs::write(p.paths().dat_dir.join("notes.txt"), b"z").unwrap();
        let Response::Assets(a) = dispatch(&p, Command::ListAssets).await.unwrap() else {
            panic!()
        };
        assert_eq!(a, vec!["geoip.dat", "geosite.dat"]);
    }

    #[tokio::test]
    async fn capabilities_shaped_from_platform() {
        let (p, _d) = TestPlatform::new();
        let Response::Capabilities(c) = dispatch(&p, Command::Capabilities).await.unwrap() else {
            panic!()
        };
        assert_eq!(c.xray_version, "Xray 25.5.16");
        assert_eq!(c.singbox_version, "1.10.0");
        assert_eq!(c.bridge, "test");
        assert!(c.tun);
    }

    #[tokio::test]
    async fn log_missing_then_tail() {
        let (p, _d) = TestPlatform::new();
        let Response::Text(t) = dispatch(
            &p,
            Command::Log {
                target: Some(LogTarget::Xray),
                lines: None,
            },
        )
        .await
        .unwrap() else {
            panic!()
        };
        assert!(t.starts_with("(no log:"));

        write_text(p.paths().log(LogTarget::Xray), "a\nb\nc\nd\n")
            .await
            .unwrap();
        let Response::Text(t) = dispatch(
            &p,
            Command::Log {
                target: Some(LogTarget::Xray),
                lines: Some(2),
            },
        )
        .await
        .unwrap() else {
            panic!()
        };
        assert_eq!(t, "c\nd");
    }

    #[test]
    fn an_empty_app_log_falls_back_to_what_is_still_in_memory() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("daemon.log");
        std::fs::write(&path, "").unwrap();
        let buffered = [
            "2026-02-11T09:14:02.131+00:00 +0.001s INFO  kasumi::sys daemon starting".to_string(),
            "2026-02-11T09:14:02.140+00:00 +0.002s WARN  kasumi::platform boot init failed"
                .to_string(),
        ];

        let text = unwritten_log(LogTarget::Daemon, &path, 10, &buffered);
        assert!(
            text.starts_with(&format!("(empty log: {})", path.display())),
            "{text}"
        );
        assert!(
            text.contains("--- 2 record(s) this session, not yet on disk ---"),
            "{text}"
        );
        assert!(text.contains("daemon starting"), "{text}");

        // The tail the viewer asked for, and only the app's own log falls back.
        let text = unwritten_log(LogTarget::Daemon, &path, 1, &buffered);
        assert!(text.contains("boot init failed"), "{text}");
        assert!(!text.contains("daemon starting"), "{text}");
        let text = unwritten_log(LogTarget::Xray, &path, 10, &buffered);
        assert_eq!(text, format!("(empty log: {})", path.display()));

        // A core log that was never written, and an app log with nothing buffered. A
        // daemon.log that does not exist yet falls back all the same — that is the
        // boot crash this exists for.
        let missing = dir.path().join("xray.log");
        let text = unwritten_log(LogTarget::Daemon, &missing, 10, &buffered);
        assert!(text.starts_with("(no log:"), "{text}");
        assert!(text.contains("daemon starting"), "{text}");
        assert_eq!(
            unwritten_log(LogTarget::Daemon, &path, 10, &[]),
            format!("(empty log: {})", path.display())
        );
    }

    #[tokio::test]
    async fn clear_and_rotate_logs_ack() {
        let _log_guard = crate::testutil::LOG_BUFFER_LOCK.lock().await;
        let (p, _d) = TestPlatform::new();
        write_text(p.paths().log(LogTarget::Daemon), "noise")
            .await
            .unwrap();
        assert!(matches!(
            dispatch(&p, Command::ClearLogs).await.unwrap(),
            Response::Ok
        ));
        assert_eq!(
            read_text(p.paths().log(LogTarget::Daemon)).await.as_deref(),
            Some("")
        );
        assert!(matches!(
            dispatch(&p, Command::RotateLogs { max_kb: Some(1) })
                .await
                .unwrap(),
            Response::Ok
        ));
    }

    #[tokio::test]
    async fn status_reports_platform_state() {
        let (p, _d) = TestPlatform::new();
        let Response::Status(s) = dispatch(&p, Command::Status).await.unwrap() else {
            panic!()
        };
        assert_eq!(s.service.state, RunState::Connecting);
        assert_eq!(s.service.upload_bytes, 1);
    }

    #[tokio::test]
    async fn ws_info_none_when_missing() {
        let (p, _d) = TestPlatform::new();
        let Response::WsInfo(info) = dispatch(&p, Command::WsInfo).await.unwrap() else {
            panic!()
        };
        assert!(info.is_none());
    }

    #[tokio::test]
    async fn dump_config_builds_for_profile() {
        let (p, _d) = TestPlatform::new();
        let prof = vless();
        let id = prof.meta().id.clone();
        write_json_atomic(&p.paths().app_state, &default_app_state())
            .await
            .unwrap();
        write_json_atomic(&p.paths().profiles, &vec![prof])
            .await
            .unwrap();
        let Response::Text(cfg) = dispatch(&p, Command::DumpConfig { profile_id: id })
            .await
            .unwrap()
        else {
            panic!()
        };
        let v: serde_json::Value = serde_json::from_str(&cfg).unwrap();
        assert!(v["outbounds"].is_array());
    }

    #[tokio::test]
    async fn dump_config_unknown_profile_errors() {
        let (p, _d) = TestPlatform::new();
        write_json_atomic(&p.paths().app_state, &default_app_state())
            .await
            .unwrap();
        let e = dispatch(
            &p,
            Command::DumpConfig {
                profile_id: "nope".into(),
            },
        )
        .await
        .unwrap_err();
        assert!(e.0.contains("profile not found"));
    }

    const NAIVE_LINK: &str = "naive+https://u:p@n.example:443#Naive";

    #[tokio::test]
    async fn capabilities_list_the_protocols_the_cores_cannot_run() {
        let (p, _d) = TestPlatform::new();
        p.set_unavailable(&[Protocol::Naive]);
        let Response::Capabilities(c) = dispatch(&p, Command::Capabilities).await.unwrap() else {
            panic!()
        };
        assert_eq!(c.unavailable_protocols, [Protocol::Naive]);
    }

    #[tokio::test]
    async fn imports_set_aside_links_the_device_cannot_run() {
        let (p, _d) = TestPlatform::new();
        p.set_unavailable(&[Protocol::Naive]);
        let vless = "vless://11111111-1111-1111-1111-111111111111@e.example:443?type=tcp&security=tls&sni=s#Home";
        let text = format!("{vless}\n{NAIVE_LINK}");
        let Response::ImportInput(r) =
            dispatch(&p, Command::ResolveImportInput { text: text.clone() })
                .await
                .unwrap()
        else {
            panic!()
        };
        assert_eq!(r.share_text, vless);
        assert_eq!(r.unsupported.len(), 1);
        assert_eq!(
            r.unsupported[0].kind,
            kasumi_core::import_input::UnsupportedInput::UnavailableProtocol
        );

        // The parser never hands back a profile that couldn't start either.
        let Response::Profiles(profiles) = dispatch(
            &p,
            Command::ParseShareLinks {
                text,
                group_id: None,
            },
        )
        .await
        .unwrap() else {
            panic!()
        };
        assert_eq!(profiles.len(), 1);
        assert_eq!(profiles[0].protocol(), Protocol::Vless);
    }

    // A naive profile already in the state (a backup, an older build) is refused
    // with the reason instead of a core that dies on startup, also as a hop.
    #[tokio::test]
    async fn starting_an_unavailable_protocol_says_why() {
        let (p, _d) = TestPlatform::new();
        p.set_unavailable(&[Protocol::Naive]);
        let naive = kasumi_core::share::parse_share_link(NAIVE_LINK, None).unwrap();
        let mut exit = vless();
        exit.meta_mut().via = Some(naive.meta().id.clone());
        write_json_atomic(&p.paths().app_state, &default_app_state())
            .await
            .unwrap();
        write_json_atomic(&p.paths().profiles, &vec![naive.clone(), exit.clone()])
            .await
            .unwrap();
        for id in [naive.meta().id.clone(), exit.meta().id.clone()] {
            let e = build_profile_config(&p, &id).await.unwrap_err();
            assert!(e.0.contains("Naive isn't available on Android"), "{}", e.0);
        }
    }

    #[tokio::test]
    async fn resolve_import_input_and_reveal_an_encrypted_link() {
        let (p, _d) = TestPlatform::new();
        let link = crate::testutil::crypt1_link("https://sub.example.com/s?t=1");
        let text = format!("{link}\nhapp://add/https://a.example/s\nhapp://toggle\nvless://x");
        let Response::ImportInput(r) = dispatch(&p, Command::ResolveImportInput { text })
            .await
            .unwrap()
        else {
            panic!()
        };
        let subs: Vec<(&str, bool)> = r
            .subscriptions
            .iter()
            .map(|s| (s.url.as_str(), s.encrypted))
            .collect();
        assert_eq!(
            subs,
            [(link.as_str(), true), ("https://a.example/s", false)]
        );
        assert_eq!(r.unsupported.len(), 1);
        assert_eq!(r.share_text, "vless://x");

        let Response::Text(url) = dispatch(&p, Command::RevealSubscriptionUrl { url: link })
            .await
            .unwrap()
        else {
            panic!()
        };
        assert_eq!(url, "https://sub.example.com/s?t=1");
        let incy = crate::testutil::incy_link("https://sub.example.com/i", None);
        let Response::Text(url) = dispatch(&p, Command::RevealSubscriptionUrl { url: incy })
            .await
            .unwrap()
        else {
            panic!()
        };
        assert_eq!(url, "https://sub.example.com/i");
        let plain = "https://sub.example.com/s".to_owned();
        assert!(
            dispatch(&p, Command::RevealSubscriptionUrl { url: plain })
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn parse_and_build_share_link_roundtrip() {
        let (p, _d) = TestPlatform::new();
        let Response::Profiles(profs) = dispatch(
            &p,
            Command::ParseShareLinks {
                text: "vless://11111111-1111-1111-1111-111111111111@e.example:443?type=tcp&security=tls&sni=s#Home".into(),
                group_id: None,
            },
        )
        .await
        .unwrap() else {
            panic!()
        };
        assert_eq!(profs.len(), 1);
        let Response::Text(link) = dispatch(
            &p,
            Command::BuildShareLink {
                profile: Box::new(profs[0].clone()),
            },
        )
        .await
        .unwrap() else {
            panic!()
        };
        assert!(link.starts_with("vless://"));
    }

    #[tokio::test]
    async fn build_share_link_refuses_unsupported_pins_and_preserves_unpinned() {
        use kasumi_core::mixins::PinKind;
        use kasumi_core::share::parse_share_link;

        let (p, _d) = TestPlatform::new();
        let pin = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

        let mut pinned_tuic = parse_share_link("tuic://u:pw@t.ex:443?sni=t.ex", None).unwrap();
        pinned_tuic.tls_mut().unwrap().pcs = pin.into();
        let err = dispatch(
            &p,
            Command::BuildShareLink {
                profile: Box::new(pinned_tuic),
            },
        )
        .await
        .unwrap_err();
        assert!(
            err.0
                .contains("tuic share links do not support TLS pinning"),
            "{err:?}"
        );

        let mut pinned_naive =
            parse_share_link("naive+https://u:pw@n.ex:443?sni=n.ex", None).unwrap();
        pinned_naive.tls_mut().unwrap().pcs = pin.into();
        let err = dispatch(
            &p,
            Command::BuildShareLink {
                profile: Box::new(pinned_naive),
            },
        )
        .await
        .unwrap_err();
        assert!(
            err.0
                .contains("naive share links do not support TLS pinning"),
            "{err:?}"
        );

        let mut spki_vless =
            parse_share_link("vless://u@e.x:443?security=tls&sni=e.x", None).unwrap();
        spki_vless.tls_mut().unwrap().pcs = pin.into();
        spki_vless.tls_mut().unwrap().pcs_kind = PinKind::Spki;
        let err = dispatch(
            &p,
            Command::BuildShareLink {
                profile: Box::new(spki_vless),
            },
        )
        .await
        .unwrap_err();
        assert!(
            err.0
                .contains("vless share links do not support public key (SPKI) pinning"),
            "{err:?}"
        );

        let unpinned_tuic = parse_share_link("tuic://u:pw@t.ex:443?sni=t.ex", None).unwrap();
        let Response::Text(link) = dispatch(
            &p,
            Command::BuildShareLink {
                profile: Box::new(unpinned_tuic),
            },
        )
        .await
        .unwrap() else {
            panic!()
        };
        assert!(link.starts_with("tuic://"));

        let unpinned_naive =
            parse_share_link("naive+https://u:pw@n.ex:443?sni=n.ex", None).unwrap();
        let Response::Text(link) = dispatch(
            &p,
            Command::BuildShareLink {
                profile: Box::new(unpinned_naive),
            },
        )
        .await
        .unwrap() else {
            panic!()
        };
        assert!(link.starts_with("naive+https://"));

        let mut cert_vless =
            parse_share_link("vless://u@e.x:443?security=tls&sni=e.x", None).unwrap();
        cert_vless.tls_mut().unwrap().pcs = pin.into();
        cert_vless.tls_mut().unwrap().pcs_kind = PinKind::Cert;
        let Response::Text(link) = dispatch(
            &p,
            Command::BuildShareLink {
                profile: Box::new(cert_vless),
            },
        )
        .await
        .unwrap() else {
            panic!()
        };
        assert!(link.contains("pcs="));
    }

    #[tokio::test]
    async fn chain_candidates_checks_the_draft_against_stored_profiles() {
        use kasumi_core::share::parse_share_link;

        let (p, _d) = TestPlatform::new();
        let mut a = parse_share_link("trojan://pw@a.ex:443#A", None).unwrap();
        a.meta_mut().id = "a".into();
        let mut b = parse_share_link("trojan://pw@b.ex:443#B", None).unwrap();
        b.meta_mut().id = "b".into();
        b.meta_mut().via = Some("a".into());
        write_json_atomic(&p.paths().profiles, &vec![a.clone(), b])
            .await
            .unwrap();

        // b already dials through a, so a has nothing left to dial through.
        let Response::ProfileIds(ids) = dispatch(
            &p,
            Command::ChainCandidates {
                profile: Box::new(a),
            },
        )
        .await
        .unwrap() else {
            panic!()
        };
        assert!(ids.is_empty(), "{ids:?}");

        // A new draft may dial through either.
        let draft = parse_share_link("trojan://pw@n.ex:443#N", None).unwrap();
        let Response::ProfileIds(ids) = dispatch(
            &p,
            Command::ChainCandidates {
                profile: Box::new(draft),
            },
        )
        .await
        .unwrap() else {
            panic!()
        };
        assert_eq!(ids, ["a", "b"]);
    }

    #[tokio::test]
    async fn chain_conflicts_lists_stored_hops_on_the_other_core() {
        use kasumi_core::share::parse_share_link;

        let (p, _d) = TestPlatform::new();
        let mut tuic = parse_share_link("tuic://u:pw@t.ex:443?sni=t.ex#T", None).unwrap();
        tuic.meta_mut().id = "tuic".into();
        let mut plain = parse_share_link("trojan://pw@p.ex:443#P", None).unwrap();
        plain.meta_mut().id = "plain".into();
        write_json_atomic(&p.paths().profiles, &vec![tuic, plain])
            .await
            .unwrap();
        let mut draft =
            parse_share_link("vless://u@e.x:443?type=xhttp&security=tls#E", None).unwrap();
        draft.meta_mut().id = "draft".into();

        let Response::HopConflicts(found) = dispatch(
            &p,
            Command::ChainConflicts {
                profile: Box::new(draft),
            },
        )
        .await
        .unwrap() else {
            panic!()
        };
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].id, "tuic");
    }

    #[tokio::test]
    async fn resolve_cores_returns_resolution_per_profile() {
        use kasumi_core::enums::CoreEngine;
        use kasumi_core::share::parse_share_link;

        let (p, _d) = TestPlatform::new();
        // No app-state on disk: default settings apply.
        let profiles = vec![
            // tuic is sing-box-only → forced.
            parse_share_link("tuic://u:pw@t.ex:443?sni=t.ex", None).unwrap(),
            // plain vless tcp+tls is selectable → default table (xray), no force.
            parse_share_link("vless://u@e.x:443?type=tcp&security=tls", None).unwrap(),
            // reality+pqv is an xray-only capability → forced.
            parse_share_link(
                "vless://u@e.x:443?type=tcp&security=reality&pbk=PK&sni=s&pqv=Q",
                None,
            )
            .unwrap(),
            // xhttp is xray-only, and xray can't skip the certificate check → conflict.
            parse_share_link(
                "vless://u@e.x:443?type=xhttp&security=tls&sni=e.x&allowInsecure=1",
                None,
            )
            .unwrap(),
        ];
        let Response::CoreResolutions(rs) = dispatch(&p, Command::ResolveCores { profiles })
            .await
            .unwrap()
        else {
            panic!()
        };
        assert_eq!(rs.len(), 4);
        assert!(rs[..3].iter().all(|r| r.conflict.is_none()), "{rs:?}");
        assert_eq!(
            rs[3].conflict,
            Some(kasumi_core::contract::CoreConflict::UnpinnedInsecureTls)
        );
        assert_eq!(rs[0].resolved, CoreEngine::SingBox);
        assert_eq!(rs[0].forced, Some(CoreEngine::SingBox));
        assert_eq!(rs[1].resolved, CoreEngine::Xray);
        assert_eq!(rs[1].forced, None);
        assert_eq!(rs[2].resolved, CoreEngine::Xray);
        assert_eq!(rs[2].forced, Some(CoreEngine::Xray));

        use kasumi_core::contract::TargetFallback;
        let fallbacks: Vec<_> = rs.iter().map(|r| &r.rule_target_fallback).collect();
        assert_eq!(
            fallbacks[0].get(&CoreEngine::Xray),
            Some(&TargetFallback::SingBoxOnly)
        );
        assert!(fallbacks[1].is_empty() && fallbacks[2].is_empty());
        assert_eq!(
            fallbacks[3].get(&CoreEngine::Xray),
            Some(&TargetFallback::CantStart {
                conflict: kasumi_core::contract::CoreConflict::UnpinnedInsecureTls
            })
        );
    }

    #[tokio::test]
    async fn resolve_cores_reports_conflict_for_shadowsocks_with_plugin_pin() {
        use kasumi_core::contract::{CoreConflict, TargetFallback};
        use kasumi_core::enums::CoreEngine;
        use kasumi_core::mixins::PinKind;
        use kasumi_core::share::parse_share_link;

        let (p, _d) = TestPlatform::new();
        let pin = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let mut pinned_ss = parse_share_link(
            &format!(
                "ss://YWVzLTI1Ni1nY206cHc=@ss.example:8388?plugin=v2ray-plugin%3Bmode%3Dwebsocket%3Bhost%3Dcdn.example%3Bpath%3D%2Fws%3Btls&pcs={pin}#ss-ws-tls"
            ),
            None,
        )
        .unwrap();
        pinned_ss.tls_mut().unwrap().pcs_kind = PinKind::Cert;

        let Response::CoreResolutions(rs) = dispatch(
            &p,
            Command::ResolveCores {
                profiles: vec![pinned_ss],
            },
        )
        .await
        .unwrap() else {
            panic!()
        };

        assert_eq!(rs.len(), 1);
        assert_eq!(
            rs[0].conflict,
            Some(CoreConflict::ShadowsocksPluginPinUnsupported)
        );
        assert_eq!(rs[0].resolved, CoreEngine::SingBox);
        assert_eq!(rs[0].forced, Some(CoreEngine::SingBox));
        assert_eq!(
            rs[0].rule_target_fallback.get(&CoreEngine::Xray),
            Some(&TargetFallback::CantStart {
                conflict: CoreConflict::ShadowsocksPluginPinUnsupported,
            })
        );
        assert_eq!(
            rs[0].rule_target_fallback.get(&CoreEngine::SingBox),
            Some(&TargetFallback::CantStart {
                conflict: CoreConflict::ShadowsocksPluginPinUnsupported,
            })
        );
    }

    #[tokio::test]
    async fn resolve_cores_follows_the_proxy_chain() {
        use kasumi_core::contract::CoreConflict;
        use kasumi_core::enums::CoreEngine;
        use kasumi_core::share::parse_share_link;

        let named = |uri: &str, id: &str, via: Option<&str>| {
            let mut p = parse_share_link(uri, None).unwrap();
            p.meta_mut().id = id.into();
            p.meta_mut().remarks = id.into();
            p.meta_mut().via = via.map(str::to_owned);
            p
        };
        let (p, _d) = TestPlatform::new();
        let stored = vec![named("tuic://u:pw@t.ex:443?sni=t.ex", "hop", None)];
        let mut saved = default_app_state();
        saved.profiles = stored;
        crate::state::write_app_state(&p, &saved).await.unwrap();

        // An unsaved draft dialing through the stored sing-box-only hop.
        let drafts = vec![
            named(
                "vless://u@e.x:443?type=tcp&security=tls",
                "draft",
                Some("hop"),
            ),
            named(
                "vless://u@e.x:443?type=xhttp&security=tls",
                "xhttp",
                Some("hop"),
            ),
        ];
        let Response::CoreResolutions(rs) =
            dispatch(&p, Command::ResolveCores { profiles: drafts })
                .await
                .unwrap()
        else {
            panic!()
        };
        assert_eq!(rs[0].resolved, CoreEngine::SingBox);
        assert_eq!(rs[0].forced, Some(CoreEngine::SingBox));
        assert_eq!(rs[0].forced_by_hop.as_deref(), Some("hop"));
        assert_eq!(rs[0].conflict, None);

        assert_eq!(rs[1].resolved, CoreEngine::Xray);
        assert_eq!(
            rs[1].conflict,
            Some(CoreConflict::ChainCoreConflict {
                xray: "xhttp".into(),
                sing_box: "hop".into(),
            })
        );
    }

    #[tokio::test]
    async fn resolve_cores_honours_persisted_core_table() {
        use kasumi_core::enums::CoreEngine;
        use kasumi_core::profile::Protocol;
        use kasumi_core::share::parse_share_link;

        let (p, _d) = TestPlatform::new();
        let mut state = default_app_state();
        state
            .settings
            .core_by_protocol
            .insert(Protocol::Vless, CoreEngine::SingBox);
        write_json_atomic(&p.paths().app_state, &state)
            .await
            .unwrap();
        let profiles =
            vec![parse_share_link("vless://u@e.x:443?type=tcp&security=tls", None).unwrap()];
        let Response::CoreResolutions(rs) = dispatch(&p, Command::ResolveCores { profiles })
            .await
            .unwrap()
        else {
            panic!()
        };
        // Selectable profile follows the persisted coreByProtocol table.
        assert_eq!(rs[0].resolved, CoreEngine::SingBox);
        assert_eq!(rs[0].forced, None);
    }

    #[tokio::test]
    async fn download_asset_rejects_unsafe_filename() {
        let (p, _d) = TestPlatform::new();
        let e = dispatch(
            &p,
            Command::DownloadAsset {
                filename: "../escape".into(),
                url: "http://example".into(),
                mode: FetchMode::Direct,
            },
        )
        .await
        .unwrap_err();
        assert_eq!(e.0, "invalid filename");
    }

    #[test]
    fn command_and_response_wire_shapes() {
        // Command is internally tagged on `cmd`; fields are camelCase.
        let c: Command = serde_json::from_value(serde_json::json!({
            "cmd": "fetchSubscription",
            "url": "https://x",
            "allowInsecure": true
        }))
        .unwrap();
        assert!(matches!(
            c,
            Command::FetchSubscription {
                allow_insecure: true,
                mode: FetchMode::Auto,
                ..
            }
        ));
        // Response is adjacently tagged kind/value.
        let v = serde_json::to_value(Response::Ports(vec![1, 2])).unwrap();
        assert_eq!(v, serde_json::json!({ "kind": "ports", "value": [1, 2] }));
        assert_eq!(
            serde_json::to_value(Response::Ok).unwrap(),
            serde_json::json!({ "kind": "ok" })
        );
    }

    #[tokio::test]
    async fn check_readiness_no_active_profile() {
        let (p, _d) = TestPlatform::new();
        write_json_atomic(&p.paths().app_state, &default_app_state())
            .await
            .unwrap();
        let res = dispatch(&p, Command::CheckReadiness { profile_id: None })
            .await
            .unwrap();
        let Response::Readiness(report) = res else {
            panic!("expected Readiness response");
        };
        assert!(!report.ok);
        assert_eq!(report.profile_id, None);
        assert_eq!(report.engine, None);
        assert_eq!(report.issues, vec![ReadinessIssue::NoActiveProfile]);

        let res = dispatch(
            &p,
            Command::CheckReadiness {
                profile_id: Some("nonexistent".into()),
            },
        )
        .await
        .unwrap();
        let Response::Readiness(report) = res else {
            panic!("expected Readiness response");
        };
        assert!(!report.ok);
        assert_eq!(report.profile_id, Some("nonexistent".into()));
        assert_eq!(report.engine, None);
        assert_eq!(report.issues, vec![ReadinessIssue::NoActiveProfile]);
    }

    #[tokio::test]
    async fn check_readiness_port_collision() {
        let (p, _d) = TestPlatform::new();
        let prof = vless();
        let id = prof.meta().id.clone();
        let mut state = default_app_state();
        state.active_id = Some(id);
        state.settings.local_http_port = Some(DEFAULT_LOCAL_SOCKS_PORT);
        write_json_atomic(&p.paths().app_state, &state)
            .await
            .unwrap();
        write_json_atomic(&p.paths().profiles, &vec![prof])
            .await
            .unwrap();

        let res = dispatch(&p, Command::CheckReadiness { profile_id: None })
            .await
            .unwrap();
        let Response::Readiness(report) = res else {
            panic!("expected Readiness response");
        };
        assert!(!report.ok);
        assert!(
            report
                .issues
                .iter()
                .any(|i| matches!(i, ReadinessIssue::PortCollision(_)))
        );
    }

    #[tokio::test]
    async fn check_readiness_missing_geo_assets() {
        use kasumi_core::route::{RouteBlockRef, RuleBlock};
        use kasumi_core::state::RoutingMode;

        let (p, _d) = TestPlatform::new();
        let prof = vless();
        let id = prof.meta().id.clone();
        let mut state = default_app_state();
        state.active_id = Some(id.clone());
        state.settings.routing_mode = RoutingMode::Rules;
        let rule = RoutingRule {
            id: "r1".into(),
            remarks: "geo rule".into(),
            enabled: true,
            outbound_tag: "direct".into(),
            domain: Some(vec!["geosite:ru".into()]),
            ip: None,
            port: None,
            network: None,
            protocol: None,
            process: None,
            package_name: None,
            source_ip: None,
        };
        state.rule_blocks = vec![RuleBlock {
            id: "b1".into(),
            name: "block1".into(),
            rules: vec![rule],
            source_sub_id: None,
        }];
        state.routes[0].blocks = vec![RouteBlockRef {
            block_id: "b1".into(),
            enabled: true,
        }];
        write_json_atomic(&p.paths().app_state, &state)
            .await
            .unwrap();
        write_json_atomic(&p.paths().profiles, &vec![prof])
            .await
            .unwrap();

        let res = dispatch(&p, Command::CheckReadiness { profile_id: None })
            .await
            .unwrap();
        let Response::Readiness(report) = res else {
            panic!("expected Readiness response");
        };
        assert!(!report.ok);
        assert_eq!(
            report.issues,
            vec![ReadinessIssue::MissingGeoAssets {
                assets: vec!["geosite.dat".into()]
            }]
        );
    }

    #[tokio::test]
    async fn check_readiness_clean_ok() {
        let (p, _d) = TestPlatform::new();
        let prof = vless();
        let id = prof.meta().id.clone();
        let mut state = default_app_state();
        state.active_id = Some(id.clone());
        write_json_atomic(&p.paths().app_state, &state)
            .await
            .unwrap();
        write_json_atomic(&p.paths().profiles, &vec![prof])
            .await
            .unwrap();

        let res = dispatch(&p, Command::CheckReadiness { profile_id: None })
            .await
            .unwrap();
        let Response::Readiness(report) = res else {
            panic!("expected Readiness response");
        };
        assert!(report.ok);
        assert!(report.issues.is_empty());
        assert!(report.engine.is_some());
    }

    #[tokio::test]
    async fn validate_profile_command_dispatches() {
        use kasumi_core::profile::{ProfileValidationIssue, empty_profile};

        let (p, _d) = TestPlatform::new();
        let mut prof = empty_profile(Protocol::Vless, "g-main");
        prof.meta_mut().remarks = "".into();

        let res = dispatch(
            &p,
            Command::ValidateProfile {
                profile: Box::new(prof),
            },
        )
        .await
        .unwrap();
        let Response::ProfileIssues(issues) = res else {
            panic!("expected ProfileIssues response");
        };
        assert!(
            issues
                .iter()
                .any(|i| i.field == "remarks" && i.issue == ProfileValidationIssue::RemarksRequired)
        );
    }

    #[tokio::test]
    async fn switch_profile_protocol_command_dispatches() {
        use kasumi_core::profile::empty_profile;

        let (p, _d) = TestPlatform::new();
        let mut prof = empty_profile(Protocol::Vless, "g-main");
        prof.meta_mut().remarks = "Custom Name".into();

        let res = dispatch(
            &p,
            Command::SwitchProfileProtocol {
                profile: Box::new(prof),
                protocol: Protocol::Trojan,
            },
        )
        .await
        .unwrap();
        let Response::Profile(switched) = res else {
            panic!("expected Profile response");
        };
        assert_eq!(switched.protocol(), Protocol::Trojan);
        assert_eq!(switched.meta().remarks, "Custom Name");
    }

    #[tokio::test]
    async fn route_share_and_parse_commands_dispatch() {
        use kasumi_core::route::default_route;

        let (p, _d) = TestPlatform::new();
        let r = default_route();

        let res = dispatch(
            &p,
            Command::BuildRouteShare {
                route: Box::new(r),
                blocks: Vec::new(),
            },
        )
        .await
        .unwrap();
        let Response::RouteShare(payload) = res else {
            panic!("expected RouteShare response");
        };
        assert!(!payload.names_profiles);
        assert!(!payload.export_json.is_empty());

        let res2 = dispatch(
            &p,
            Command::ParseRoutePackage {
                text: payload.export_json,
            },
        )
        .await
        .unwrap();
        let Response::RoutePackage(pkg) = res2 else {
            panic!("expected RoutePackage response");
        };
        let pkg = pkg.expect("valid parsed package");
        assert_eq!(pkg.name, "Default");
    }

    #[tokio::test]
    async fn asset_draft_validation_command_dispatches() {
        let (p, _d) = TestPlatform::new();
        let draft = AssetDraftInput {
            remarks: "geoip.dat".into(),
            url: "https://example.com/geoip.dat".into(),
        };
        let res = dispatch(
            &p,
            Command::ValidateAssetDraft {
                draft,
                taken_names: vec!["geoip.dat".into()],
            },
        )
        .await
        .unwrap();
        let Response::AssetDraftIssues(issues) = res else {
            panic!("expected AssetDraftIssues response");
        };
        assert_eq!(issues.len(), 1);
        assert_eq!(
            issues[0].issue,
            kasumi_core::asset::AssetDraftIssueKind::FilenameTaken
        );
    }

    #[tokio::test]
    async fn analyze_rule_blocks_and_parse_rules_commands_dispatch() {
        let (p, _d) = TestPlatform::new();
        let b = RuleBlock {
            id: "b1".into(),
            name: "block1".into(),
            rules: vec![RoutingRule {
                id: "r1".into(),
                remarks: "".into(),
                enabled: true,
                outbound_tag: "proxy".into(),
                domain: None,
                ip: None,
                port: Some("0-65535".into()),
                network: None,
                protocol: None,
                process: None,
                package_name: None,
                source_ip: None,
            }],
            source_sub_id: None,
        };
        let res = dispatch(&p, Command::AnalyzeRuleBlocks { blocks: vec![b] })
            .await
            .unwrap();
        let Response::BlockCatchAllReports(reports) = res else {
            panic!("expected BlockCatchAllReports response");
        };
        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0].block_id, "b1");
        assert_eq!(reports[0].catch_all_rule_ids, vec!["r1"]);
        assert!(reports[0].redundant);

        let res2 = dispatch(
            &p,
            Command::ParseRoutingRules {
                text: r#"[{"outboundTag": "direct", "ip": ["geoip:cn"]}]"#.into(),
            },
        )
        .await
        .unwrap();
        let Response::RoutingRules(rules) = res2 else {
            panic!("expected RoutingRules response");
        };
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].outbound_tag, "direct");
        assert!(!rules[0].id.is_empty());

        let res_regex = dispatch(
            &p,
            Command::ValidateFilterRegex {
                pattern: "(?i)germany".into(),
            },
        )
        .await
        .unwrap();
        let Response::FilterRegexValid(valid) = res_regex else {
            panic!("expected FilterRegexValid response");
        };
        assert!(valid);

        let res_regex_bad = dispatch(
            &p,
            Command::ValidateFilterRegex {
                pattern: "[a-z".into(),
            },
        )
        .await
        .unwrap();
        let Response::FilterRegexValid(valid) = res_regex_bad else {
            panic!("expected FilterRegexValid response");
        };
        assert!(!valid);

        let res_sec = dispatch(
            &p,
            Command::CheckSubscriptionUrlSecurity {
                url: "http://192.168.1.1/sub".into(),
            },
        )
        .await
        .unwrap();
        let Response::SubscriptionUrlSecurity(sec) = res_sec else {
            panic!("expected SubscriptionUrlSecurity response");
        };
        assert!(sec.is_insecure_http);
        assert!(sec.is_local_or_private);
        assert!(sec.suggest_allow_insecure);

        let (url, _) = crate::testutil::serve_tls(b"test").await;
        let u = reqwest::Url::parse(&url).unwrap();
        let res_tls = dispatch(
            &p,
            Command::ProbeTlsCert {
                host: u.host_str().unwrap().to_string(),
                port: u.port().unwrap(),
                sni: Some("localhost".into()),
                alpn: vec![],
                insecure: true,
                disable_sni: false,
            },
        )
        .await
        .unwrap();
        let Response::TlsCert(info) = res_tls else {
            panic!("expected TlsCert response");
        };
        assert_eq!(info.sha256_hex.len(), 64);
        assert_eq!(info.sha256_base64.len(), 44);
        assert!(info.subject.contains("localhost"));
    }

    #[tokio::test]
    async fn resolve_routes_and_sub_ownership_commands_dispatch() {
        use kasumi_core::route::{DEFAULT_ROUTE_ID, RouteReason};
        use kasumi_core::state::{Group, Subscription};

        let (p, _d) = TestPlatform::new();
        let mut state = default_app_state();
        state.groups.push(Group {
            id: "gs".into(),
            name: "Sub".into(),
            sub_id: Some("s1".into()),
        });
        state.subscriptions.push(Subscription {
            id: "s1".into(),
            remarks: "Sub".into(),
            group_id: Some("gs".into()),
            ..Default::default()
        });
        let mut prof = vless();
        prof.meta_mut().id = "p1".into();
        prof.meta_mut().group_id = "gs".into();
        prof.meta_mut().sub_id = Some("s1".into());
        let custom: Profile = serde_json::from_value(serde_json::json!({
            "protocol": "custom",
            "meta": { "id": "c1", "remarks": "C1", "groupId": "gs", "subId": "s1" },
            "raw": "{}",
            "origin": "provider",
        }))
        .unwrap();
        state.routes.push(Route {
            id: "r-sub".into(),
            name: "Sub Route".into(),
            groups: vec!["gs".into()],
            ..kasumi_core::route::default_route()
        });
        write_json_atomic(&p.paths().app_state, &state)
            .await
            .unwrap();
        write_json_atomic(&p.paths().profiles, &vec![prof, custom])
            .await
            .unwrap();

        let Response::RouteAssignments(assignments) =
            dispatch(&p, Command::ResolveRoutes).await.unwrap()
        else {
            panic!("expected RouteAssignments response");
        };
        assert_eq!(assignments["p1"].route_id, "r-sub");
        assert_eq!(assignments["p1"].reason, RouteReason::Group);
        assert_ne!(assignments["c1"].route_id, DEFAULT_ROUTE_ID);

        let Response::SubOwnership(info) = dispatch(
            &p,
            Command::SubOwnership {
                sub_id: "s1".into(),
            },
        )
        .await
        .unwrap() else {
            panic!("expected SubOwnership response");
        };
        assert_eq!(info.empty_owned_group.map(|g| g.id), Some("gs".into()));
        assert_eq!(info.provider_config_count, 1);
    }

    #[tokio::test]
    async fn resolve_routes_and_sub_ownership_propagate_state_read_errors() {
        let (p, _d) = TestPlatform::new();

        // Verified empty state (no files on disk) succeeds with empty assignments.
        let Response::RouteAssignments(empty) = dispatch(&p, Command::ResolveRoutes).await.unwrap()
        else {
            panic!("expected RouteAssignments response");
        };
        assert!(empty.is_empty());

        // Corrupt app-state.json fails both ResolveRoutes and SubOwnership.
        crate::fs::write_text(&p.paths().app_state, "{ not json")
            .await
            .unwrap();
        assert!(dispatch(&p, Command::ResolveRoutes).await.is_err());
        assert!(
            dispatch(
                &p,
                Command::SubOwnership {
                    sub_id: "s1".into(),
                },
            )
            .await
            .is_err()
        );

        // Valid app-state.json with corrupt profiles.json also fails both commands.
        write_json_atomic(&p.paths().app_state, &default_app_state())
            .await
            .unwrap();
        crate::fs::write_text(&p.paths().profiles, "{ not json")
            .await
            .unwrap();
        assert!(dispatch(&p, Command::ResolveRoutes).await.is_err());
        assert!(
            dispatch(
                &p,
                Command::SubOwnership {
                    sub_id: "s1".into(),
                },
            )
            .await
            .is_err()
        );

        // Valid empty profiles.json succeeds with empty assignments.
        write_json_atomic(&p.paths().profiles, &Vec::<Profile>::new())
            .await
            .unwrap();
        let Response::RouteAssignments(verified_empty) =
            dispatch(&p, Command::ResolveRoutes).await.unwrap()
        else {
            panic!("expected RouteAssignments response");
        };
        assert!(verified_empty.is_empty());
    }

    #[tokio::test]
    async fn run_mutation_rejects_duplicate_profile_ids() {
        let (p, _d) = TestPlatform::new();
        let mut first = vless();
        first.meta_mut().id = "dup-id".into();
        first.meta_mut().group_id = "g-main".into();
        mutate(
            &p,
            &MutationIntent::AddProfiles {
                profiles: vec![first],
            },
        )
        .await
        .unwrap();

        let mut second = vless();
        second.meta_mut().id = "dup-id".into();
        second.meta_mut().group_id = "g-other".into();
        let err = mutate(
            &p,
            &MutationIntent::AddProfiles {
                profiles: vec![second],
            },
        )
        .await
        .unwrap_err();
        assert!(err.0.contains("dup-id"), "{err}");

        let mut replacement = default_app_state();
        let mut r1 = vless();
        r1.meta_mut().id = "r-dup".into();
        let mut r2 = vless();
        r2.meta_mut().id = "r-dup".into();
        replacement.profiles = vec![r1, r2];
        let err = mutate(
            &p,
            &MutationIntent::ReplaceState {
                state: Box::new(replacement),
            },
        )
        .await
        .unwrap_err();
        assert!(err.0.contains("r-dup"), "{err}");

        let err = mutate(
            &p,
            &MutationIntent::CloneProfile {
                id: "dup-id".into(),
                new_id: "dup-id".into(),
                remarks: "Copy".into(),
            },
        )
        .await
        .unwrap_err();
        assert!(err.0.contains("dup-id"), "{err}");

        let mut backup = default_app_state();
        let mut b1 = vless();
        b1.meta_mut().id = "b-dup".into();
        b1.meta_mut().remarks = "Backup 1".into();
        let mut b2 = vless();
        b2.meta_mut().id = "b-dup".into();
        b2.meta_mut().remarks = "Backup 2".into();
        backup.profiles = vec![b1, b2];
        let err = mutate(
            &p,
            &MutationIntent::ImportBackup {
                incoming: Box::new(backup),
                mode: kasumi_core::mutate::ImportMode::Merge,
            },
        )
        .await
        .unwrap_err();
        assert!(err.0.contains("b-dup"), "{err}");

        let stored = crate::state::read_app_state(&p).await.unwrap();
        assert_eq!(stored.profiles.len(), 1);
        assert_eq!(stored.profiles[0].meta().group_id, "g-main");
    }

    #[tokio::test]
    async fn run_mutation_fails_closed_and_preserves_files_on_corrupt_or_unreadable_state() {
        let valid_state = serde_json::to_vec(&default_app_state()).unwrap();
        let valid_profiles = serde_json::to_vec(&vec![vless()]).unwrap();
        let intents = [
            MutationIntent::AddProfiles {
                profiles: vec![vless()],
            },
            MutationIntent::ReplaceState {
                state: Box::new(default_app_state()),
            },
            MutationIntent::ImportBackup {
                incoming: Box::new(default_app_state()),
                mode: ImportMode::Merge,
            },
            MutationIntent::ImportBackup {
                incoming: Box::new(default_app_state()),
                mode: ImportMode::Replace,
            },
        ];

        for (app_state, profiles, message) in unreadable_state_files(&valid_state, &valid_profiles)
        {
            let (p, _d) = TestPlatform::new();
            seed_state(&p, app_state, profiles).await;
            let before = snapshot(&p).await;
            for intent in &intents {
                assert_eq!(mutate(&p, intent).await.unwrap_err().0, message);
            }
            assert_eq!(snapshot(&p).await, before, "{message}");
        }

        // A document from a newer app is refused, never clamped and rewritten.
        let too_new = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": kasumi_core::migrate::SCHEMA_VERSION + 1
        }))
        .unwrap();
        let (p, _d) = TestPlatform::new();
        seed_state(&p, Seeded::Bytes(&too_new), Seeded::Bytes(&valid_profiles)).await;
        let before = snapshot(&p).await;
        for intent in &intents {
            let err = mutate(&p, intent).await.unwrap_err();
            assert!(err.0.contains("newer app version"), "{err}");
        }
        assert_eq!(snapshot(&p).await, before);
    }

    #[tokio::test]
    async fn a_mutation_finishes_a_write_that_was_interrupted_between_its_two_files() {
        let (p, _d) = TestPlatform::new();
        let mut prof = vless();
        prof.meta_mut().id = "kept".into();
        let add = MutationIntent::AddProfiles {
            profiles: vec![prof],
        };
        let stored = mutate(&p, &add).await.unwrap();

        // A write a crash left between its two renames: both payloads staged and
        // marked, the visible pair still the previous one. Without finishing it the
        // next mutation would read a profile list whose app-state never landed and
        // have to refuse it for good.
        let mut switched = stored.clone();
        switched.active_id = Some("kept".into());
        crate::state::stage(&p, &switched).await.unwrap();

        let next = mutate(
            &p,
            &MutationIntent::SetSettings {
                settings: Box::new(switched.settings.clone()),
            },
        )
        .await
        .unwrap();
        assert_eq!(
            next.profiles.len(),
            1,
            "the interrupted commit's profile list is the one the mutation built on"
        );
        assert_eq!(next.active_id.as_deref(), Some("kept"));

        let after = crate::state::read_app_state(&p).await.unwrap();
        assert_eq!(after.profiles[0].meta().id, "kept");
        assert_eq!(after.active_id.as_deref(), Some("kept"));
        assert!(!p.paths().app_state.with_extension("commit").exists());
        assert!(!p.paths().app_state.with_extension("staged").exists());
        assert!(!p.paths().profiles.with_extension("staged").exists());
    }

    #[tokio::test]
    async fn upsert_sub_withdrawal_interrupted_mid_rename_recovers_on_retry() {
        use kasumi_core::mixins::Meta;
        use kasumi_core::profile::{Custom, CustomOrigin};
        use kasumi_core::state::Subscription;

        let provider_custom = || {
            Profile::Custom(Custom {
                meta: Meta {
                    id: "c1".into(),
                    remarks: "Prov".into(),
                    group_id: "gs".into(),
                    sub_id: Some("s1".into()),
                    core_type: None,
                    via: None,
                },
                raw: "{}".into(),
                origin: CustomOrigin::Provider,
            })
        };
        let sub_enabled = || Subscription {
            id: "s1".into(),
            remarks: "Provider".into(),
            url: "https://sub.example/1".into(),
            group_id: Some("gs".into()),
            allow_provider_configs: true,
            ..Default::default()
        };

        // (a) Regular profile v1 alongside active provider custom c1: withdrawal drops c1
        // and clears active_id to None.
        let (p, _d) = TestPlatform::new();
        let sub = sub_enabled();
        let mut v1 = vless();
        v1.meta_mut().id = "v1".into();
        v1.meta_mut().group_id = "gs".into();
        v1.meta_mut().sub_id = Some("s1".into());

        let mut initial = default_app_state();
        initial.groups.push(Group {
            id: "gs".into(),
            name: "Sub".into(),
            sub_id: Some("s1".into()),
        });
        initial.subscriptions = vec![sub.clone()];
        initial.profiles = vec![provider_custom(), v1];
        initial.active_id = Some("c1".into());
        crate::state::write_app_state(&p, &initial).await.unwrap();

        let mut edited = sub.clone();
        edited.allow_provider_configs = false;
        let retry_intent = MutationIntent::UpsertSub {
            subscription: Box::new(edited),
            original: Some(Box::new(sub)),
            create_group: None,
        };

        let mut withdrawn = initial.clone();
        apply_mutation(&mut withdrawn, &retry_intent);
        crate::state_mw::default_chain().run(&initial, &mut withdrawn);
        assert!(!withdrawn.subscriptions[0].allow_provider_configs);
        assert_eq!(withdrawn.active_id, None);
        assert_eq!(
            withdrawn
                .profiles
                .iter()
                .map(|p| p.meta().id.as_str())
                .collect::<Vec<_>>(),
            vec!["v1"]
        );

        // Simulate crash between the two renames: profiles.json already has the
        // withdrawn list while app-state.json still has allow_provider_configs=true
        // and active_id=Some("c1"), with app-state.staged and app-state.commit on disk.
        crate::state::stage(&p, &withdrawn).await.unwrap();
        tokio::fs::rename(
            p.paths().profiles.with_extension("staged"),
            &p.paths().profiles,
        )
        .await
        .unwrap();

        let old_shell: AppState = read_json(&p.paths().app_state).await.unwrap();
        assert!(old_shell.subscriptions[0].allow_provider_configs);
        assert_eq!(old_shell.active_id.as_deref(), Some("c1"));
        assert!(p.paths().app_state.with_extension("staged").exists());
        assert!(p.paths().app_state.with_extension("commit").exists());

        let err = crate::state::try_read_app_state(&p).await.unwrap_err();
        assert_eq!(
            err,
            "app-state.json write was interrupted; retry a state-changing operation"
        );

        let retried = mutate(&p, &retry_intent).await.unwrap();
        assert!(!retried.subscriptions[0].allow_provider_configs);
        assert_eq!(retried.active_id, None);
        assert_eq!(
            retried
                .profiles
                .iter()
                .map(|p| p.meta().id.as_str())
                .collect::<Vec<_>>(),
            vec!["v1"]
        );

        let persisted = crate::state::try_read_app_state(&p).await.unwrap().unwrap();
        assert!(!persisted.subscriptions[0].allow_provider_configs);
        assert_eq!(persisted.active_id, None);
        assert_eq!(
            persisted
                .profiles
                .iter()
                .map(|p| p.meta().id.as_str())
                .collect::<Vec<_>>(),
            vec!["v1"]
        );
        assert!(!p.paths().app_state.with_extension("commit").exists());
        assert!(!p.paths().app_state.with_extension("staged").exists());
        assert!(!p.paths().profiles.with_extension("staged").exists());

        // (b) Matching replacement profile v1 (same protocol and remarks): withdrawal
        // moves active_id from c1 to v1, and retrying after the mid-rename crash
        // preserves that replacement.
        let (p, _d) = TestPlatform::new();
        let sub = sub_enabled();
        let replacement = Profile::Custom(Custom {
            meta: Meta {
                id: "v1".into(),
                remarks: "Prov".into(),
                group_id: "gs".into(),
                sub_id: Some("s1".into()),
                core_type: None,
                via: None,
            },
            raw: "{\"outbounds\":[]}".into(),
            origin: CustomOrigin::User,
        });

        let mut initial = default_app_state();
        initial.groups.push(Group {
            id: "gs".into(),
            name: "Sub".into(),
            sub_id: Some("s1".into()),
        });
        initial.subscriptions = vec![sub.clone()];
        initial.profiles = vec![provider_custom(), replacement];
        initial.active_id = Some("c1".into());
        crate::state::write_app_state(&p, &initial).await.unwrap();

        let mut edited = sub.clone();
        edited.allow_provider_configs = false;
        let retry_intent = MutationIntent::UpsertSub {
            subscription: Box::new(edited),
            original: Some(Box::new(sub)),
            create_group: None,
        };

        let mut withdrawn = initial.clone();
        apply_mutation(&mut withdrawn, &retry_intent);
        crate::state_mw::default_chain().run(&initial, &mut withdrawn);
        assert_eq!(withdrawn.active_id.as_deref(), Some("v1"));

        crate::state::stage(&p, &withdrawn).await.unwrap();
        tokio::fs::rename(
            p.paths().profiles.with_extension("staged"),
            &p.paths().profiles,
        )
        .await
        .unwrap();

        let old_shell: AppState = read_json(&p.paths().app_state).await.unwrap();
        assert!(old_shell.subscriptions[0].allow_provider_configs);
        assert_eq!(old_shell.active_id.as_deref(), Some("c1"));

        let err = crate::state::try_read_app_state(&p).await.unwrap_err();
        assert_eq!(
            err,
            "app-state.json write was interrupted; retry a state-changing operation"
        );

        let retried = mutate(&p, &retry_intent).await.unwrap();
        assert!(!retried.subscriptions[0].allow_provider_configs);
        assert_eq!(retried.active_id.as_deref(), Some("v1"));
        assert_eq!(
            retried
                .profiles
                .iter()
                .map(|p| p.meta().id.as_str())
                .collect::<Vec<_>>(),
            vec!["v1"]
        );

        let persisted = crate::state::try_read_app_state(&p).await.unwrap().unwrap();
        assert!(!persisted.subscriptions[0].allow_provider_configs);
        assert_eq!(persisted.active_id.as_deref(), Some("v1"));
        assert!(!p.paths().app_state.with_extension("commit").exists());
        assert!(!p.paths().app_state.with_extension("staged").exists());
        assert!(!p.paths().profiles.with_extension("staged").exists());
    }

    #[tokio::test]
    async fn read_state_fails_closed_on_corrupt_non_array_or_unreadable_state() {
        let valid_state = serde_json::to_vec(&default_app_state()).unwrap();
        let valid_profiles = serde_json::to_vec(&vec![vless()]).unwrap();

        for (app_state, profiles, message) in unreadable_state_files(&valid_state, &valid_profiles)
        {
            let (p, _d) = TestPlatform::new();
            seed_state(&p, app_state, profiles).await;
            let before = snapshot(&p).await;
            let err = dispatch(&p, Command::ReadState).await.unwrap_err();
            assert_eq!(err.0, message);
            assert_eq!(snapshot(&p).await, before, "{message}");
        }

        // Neither file on disk is a fresh install, not a failure — and reading it
        // writes nothing.
        let (p, _d) = TestPlatform::new();
        let Response::State(state) = dispatch(&p, Command::ReadState).await.unwrap() else {
            panic!("expected state")
        };
        assert!(state.profiles.is_empty());
        assert_eq!(
            snapshot(&p).await,
            (PathSnapshot::Missing, PathSnapshot::Missing)
        );
    }

    #[tokio::test]
    async fn audited_commands_propagate_state_read_errors() {
        let prof = vless();
        let id = prof.meta().id.clone();
        let valid_state = serde_json::to_vec(&default_app_state()).unwrap();
        let valid_profiles = serde_json::to_vec(&vec![prof.clone()]).unwrap();

        for (app_state, profiles, message) in unreadable_state_files(&valid_state, &valid_profiles)
        {
            let (p, _d) = TestPlatform::new();
            seed_state(&p, app_state, profiles).await;
            let before = snapshot(&p).await;
            assert_eq!(build_profile_config(&p, &id).await.unwrap_err().0, message);

            let mut failing = vec![
                Command::DumpConfig {
                    profile_id: id.clone(),
                },
                Command::CheckReadiness { profile_id: None },
                Command::ResolveRequestIdentity {
                    sub_id: None,
                    input: None,
                },
                Command::ResolveCores {
                    profiles: vec![prof.clone()],
                },
                Command::Ping {
                    profile_id: id.clone(),
                },
                Command::ResolveRoutes,
                Command::SubOwnership {
                    sub_id: "s1".into(),
                },
            ];
            // The chain lookups answer from profiles.json alone, so they fail exactly
            // when that file is the broken one.
            if message.starts_with("profiles.json") {
                failing.push(Command::ChainCandidates {
                    profile: Box::new(prof.clone()),
                });
                failing.push(Command::ChainConflicts {
                    profile: Box::new(prof.clone()),
                });
            }
            for cmd in failing {
                let name = command_name(&cmd);
                assert_eq!(dispatch(&p, cmd).await.unwrap_err().0, message, "{name}");
            }

            // Log rotation is bounded maintenance: it falls back to the default cap
            // rather than failing the user's click.
            assert!(
                dispatch(&p, Command::RotateLogs { max_kb: None })
                    .await
                    .is_ok()
            );
            assert_eq!(snapshot(&p).await, before, "{message}");
        }
    }

    #[tokio::test]
    async fn run_mutation_upsert_sub_create_group_preserves_ownership_across_fixup() {
        use kasumi_core::mutate::NewGroup;
        use kasumi_core::state::Subscription;

        let (p, _d) = TestPlatform::new();
        let created = mutate(
            &p,
            &MutationIntent::UpsertSub {
                subscription: Box::new(Subscription {
                    id: "s1".into(),
                    remarks: "Provider".into(),
                    url: "https://sub.example/1".into(),
                    ..Default::default()
                }),
                original: None,
                create_group: Some(NewGroup {
                    id: "g-prov".into(),
                    name: "  Provider  ".into(),
                }),
            },
        )
        .await
        .unwrap();

        let g = created.groups.iter().find(|g| g.id == "g-prov").unwrap();
        assert_eq!(g.name, "Provider");
        assert_eq!(g.sub_id.as_deref(), Some("s1"));
        assert_eq!(created.subscriptions[0].group_id.as_deref(), Some("g-prov"));

        let persisted = crate::state::read_app_state(&p).await.unwrap();
        let persisted_g = persisted.groups.iter().find(|g| g.id == "g-prov").unwrap();
        assert_eq!(persisted_g.sub_id.as_deref(), Some("s1"));

        // Reusing an existing group case-insensitively preserves its existing sub_id.
        let reused = mutate(
            &p,
            &MutationIntent::UpsertSub {
                subscription: Box::new(Subscription {
                    id: "s2".into(),
                    remarks: "Other".into(),
                    url: "https://sub.example/2".into(),
                    ..Default::default()
                }),
                original: None,
                create_group: Some(NewGroup {
                    id: "g-unused".into(),
                    name: "provider".into(),
                }),
            },
        )
        .await
        .unwrap();

        assert!(!reused.groups.iter().any(|g| g.id == "g-unused"));
        assert_eq!(
            reused
                .groups
                .iter()
                .find(|g| g.id == "g-prov")
                .unwrap()
                .sub_id
                .as_deref(),
            Some("s1")
        );
        assert_eq!(
            reused
                .subscriptions
                .iter()
                .find(|s| s.id == "s2")
                .unwrap()
                .group_id
                .as_deref(),
            Some("g-prov")
        );
    }

    #[tokio::test]
    async fn run_mutation_matches_kasumi_wasm_for_upsert_sub_and_ensure_group() {
        use kasumi_core::mutate::NewGroup;
        use kasumi_core::state::Subscription;
        use kasumi_wasm::{WasmRequest, dispatch_request};

        let (p, _d) = TestPlatform::new();
        let mut wasm_state = default_app_state();

        let intents = vec![
            MutationIntent::UpsertSub {
                subscription: Box::new(Subscription {
                    id: "s1".into(),
                    remarks: "Provider".into(),
                    url: "https://sub.example/1".into(),
                    ..Default::default()
                }),
                original: None,
                create_group: Some(NewGroup {
                    id: "g-prov".into(),
                    name: "  Provider  ".into(),
                }),
            },
            MutationIntent::EnsureGroup {
                id: "g-standalone".into(),
                name: "  Standalone  ".into(),
                sub_id: Some("missing-sub".into()),
            },
            MutationIntent::EnsureGroup {
                id: "g-dup".into(),
                name: "provider".into(),
                sub_id: Some("s2".into()),
            },
        ];

        for intent in intents {
            let native = run_mutation(&p, &intent, REQ).await.unwrap();
            let wasm_val = dispatch_request(WasmRequest::ApplyMutation {
                state: Box::new(wasm_state),
                intent: Box::new(intent),
                supports_proxy_modes: Some(p.supports_proxy_modes()),
            })
            .unwrap();
            wasm_state = serde_json::from_value(wasm_val).unwrap();
            assert_eq!(native, wasm_state);
        }
    }

    /// A subscription save is two writes: the group it lands in is asked for first,
    /// while no subscription owns it yet, and the subscription row follows. The core
    /// parity corpus proves one intent at a time against a state it built in memory, so
    /// it cannot see that ordering — nor the write chain the real save runs. This plays
    /// both steps through the persisted entrypoint ([`run_mutation`]) and checks every
    /// intermediate state against the harness's own chain (reducer plus fixups): a
    /// middleware rule on one side only makes the comparison fail instead of letting
    /// the two save paths drift apart.
    #[tokio::test]
    async fn native_save_path_matches_the_harness_across_both_subscription_save_steps() {
        use kasumi_core::mutate::{NewGroup, apply_mutation, validate_mutation};
        use kasumi_core::state::{Subscription, apply_write_fixups, default_app_state};

        let sub = |group_id: Option<&str>| Subscription {
            id: "s1".into(),
            remarks: "Provider".into(),
            url: "https://sub.example/1".into(),
            group_id: group_id.map(str::to_owned),
            ..Default::default()
        };
        // Shared by both paths, so a step can only pass if the two agree on it.
        let steps = [
            // Step one: the group, asked for by name before any subscription owns it.
            MutationIntent::EnsureGroup {
                id: "g-prov".into(),
                name: "  Provider  ".into(),
                sub_id: Some("s1".into()),
            },
            // Step two: the subscription, reusing that group by name.
            MutationIntent::UpsertSub {
                subscription: Box::new(sub(None)),
                original: None,
                create_group: Some(NewGroup {
                    id: "g-prov-new".into(),
                    name: "Provider".into(),
                }),
            },
        ];

        let (p, _d) = TestPlatform::new();
        let mut harness = default_app_state();
        for (step, intent) in steps.iter().enumerate() {
            validate_mutation(&harness, intent).unwrap();
            apply_mutation(&mut harness, intent);
            apply_write_fixups(&mut harness);

            let native = run_mutation(&p, intent, REQ).await.unwrap();
            assert_eq!(
                native, harness,
                "step {step} diverges from the harness: {intent:?}"
            );
            // The next step reads what was persisted, not the reply.
            assert_eq!(
                crate::state::read_app_state(&p).await.unwrap(),
                harness,
                "step {step} persisted a state the harness does not produce"
            );
        }

        // The chain clears the group's `sub_id` at step one, because no subscription
        // owns it yet, and reuse by name does not claim it back: the saved subscription
        // points at a group that does not name it. Both paths agree on that, so the
        // assertions above hold either way.
        let after = crate::state::read_app_state(&p).await.unwrap();
        let group = after.groups.iter().find(|g| g.id == "g-prov").unwrap();
        assert_eq!(group.sub_id, None, "the clear must survive the second save");
        assert_eq!(
            after.subscriptions[0].group_id.as_deref(),
            Some("g-prov"),
            "the subscription keeps the group it was saved into"
        );

        // The atomic save — the one the UI sends — creates the group and the
        // subscription in one mutation, so the chain sees the owner and the group keeps
        // it. Without `create_group` in `apply_mutation` this loses the ownership.
        let (p, _d) = TestPlatform::new();
        harness = default_app_state();
        let atomic = MutationIntent::UpsertSub {
            subscription: Box::new(sub(None)),
            original: None,
            create_group: Some(NewGroup {
                id: "g-prov".into(),
                name: "  Provider  ".into(),
            }),
        };
        validate_mutation(&harness, &atomic).unwrap();
        apply_mutation(&mut harness, &atomic);
        apply_write_fixups(&mut harness);
        let native = run_mutation(&p, &atomic, REQ).await.unwrap();
        assert_eq!(native, harness, "the atomic save diverges from the harness");
        let owned = native.groups.iter().find(|g| g.id == "g-prov").unwrap();
        assert_eq!(owned.sub_id.as_deref(), Some("s1"));
        assert_eq!(owned.name, "Provider");
        assert_eq!(
            native
                .subscriptions
                .iter()
                .find(|s| s.id == "s1")
                .unwrap()
                .group_id
                .as_deref(),
            Some("g-prov")
        );
    }

    #[tokio::test]
    async fn resolve_cores_answers_from_one_generation_and_never_from_a_staged_mix() {
        use kasumi_core::share::parse_share_link;

        let (p, _d) = TestPlatform::new();
        let mut hop_v1 = parse_share_link(
            "vless://11111111-1111-1111-1111-111111111111@e.x:443?type=xhttp&security=tls&sni=e.x#hop-xray",
            None,
        )
        .unwrap();
        hop_v1.meta_mut().id = "hop".into();
        hop_v1.meta_mut().remarks = "hop-xray".into();

        let mut leaf = vless();
        leaf.meta_mut().id = "leaf".into();
        leaf.meta_mut().via = Some("hop".into());

        let mut stored = default_app_state();
        stored.profiles = vec![hop_v1, leaf.clone()];
        stored
            .settings
            .core_by_protocol
            .insert(Protocol::Vless, CoreEngine::Xray);
        crate::state::write_app_state(&p, &stored).await.unwrap();

        let Response::CoreResolutions(before) = dispatch(
            &p,
            Command::ResolveCores {
                profiles: vec![leaf.clone()],
            },
        )
        .await
        .unwrap() else {
            panic!("expected CoreResolutions response")
        };
        assert_eq!(before[0].resolved, CoreEngine::Xray);
        assert_eq!(before[0].forced, Some(CoreEngine::Xray));
        assert_eq!(before[0].forced_by_hop.as_deref(), Some("hop-xray"));

        // Generation 2 changes both settings (Vless -> SingBox) and the stored hop
        // (plain TCP VLESS, no forced core). Mixing Gen 1 settings with Gen 2 profiles
        // would yield (Xray, None, None); mixing Gen 2 settings with Gen 1 profiles
        // would yield (Xray, Some(Xray), Some("hop-xray")).
        let mut hop_v2 = vless();
        hop_v2.meta_mut().id = "hop".into();
        hop_v2.meta_mut().remarks = "hop-plain".into();
        let mut next = stored.clone();
        next.profiles = vec![hop_v2, leaf.clone()];
        next.settings
            .core_by_protocol
            .insert(Protocol::Vless, CoreEngine::SingBox);
        crate::state::stage(&p, &next).await.unwrap();

        let err = dispatch(
            &p,
            Command::ResolveCores {
                profiles: vec![leaf.clone()],
            },
        )
        .await
        .unwrap_err();
        assert_eq!(
            err.0,
            "app-state.json write was interrupted; retry a state-changing operation"
        );

        // With the save finished, settings and profiles come from generation 2 together.
        crate::state::try_read_app_state_for_write(&p)
            .await
            .unwrap()
            .unwrap();
        let Response::CoreResolutions(after) = dispatch(
            &p,
            Command::ResolveCores {
                profiles: vec![leaf],
            },
        )
        .await
        .unwrap() else {
            panic!("expected CoreResolutions response")
        };
        assert_eq!(after[0].resolved, CoreEngine::SingBox);
        assert_eq!(after[0].forced, None);
        assert_eq!(after[0].forced_by_hop, None);
    }

    #[tokio::test]
    async fn backup_import_replace_recovers_corrupt_state_and_preserves_prior_snapshots() {
        let (p, _d) = TestPlatform::new();
        let corrupt_app = b"{ corrupt app state";
        let corrupt_profiles = b"{ corrupt profiles";
        let foreign_commit = br#"{"version":2}"#;
        let staged_app = b"staged app bytes";
        let staged_profiles = b"staged profiles bytes";

        tokio::fs::write(&p.paths().app_state, corrupt_app)
            .await
            .unwrap();
        tokio::fs::write(&p.paths().profiles, corrupt_profiles)
            .await
            .unwrap();
        tokio::fs::write(p.paths().app_state.with_extension("commit"), foreign_commit)
            .await
            .unwrap();
        tokio::fs::write(p.paths().app_state.with_extension("staged"), staged_app)
            .await
            .unwrap();
        tokio::fs::write(p.paths().profiles.with_extension("staged"), staged_profiles)
            .await
            .unwrap();

        let kept_log = p.paths().retained_test_log("kept-1", TestKind::RealPing);
        let dropped_log = p.paths().retained_test_log("dropped-1", TestKind::RealPing);
        tokio::fs::write(&kept_log, b"kept\n").await.unwrap();
        tokio::fs::write(&dropped_log, b"dropped\n").await.unwrap();

        let mut prof = vless();
        prof.meta_mut().id = "kept-1".into();
        let mut incoming = default_app_state();
        incoming.profiles = vec![prof];
        incoming.active_id = Some("kept-1".into());
        incoming.settings.local_socks_port = Some(10918);

        let restored = run_backup_import(&p, Box::new(incoming), ImportMode::Replace, REQ)
            .await
            .unwrap();
        assert_eq!(restored.active_id.as_deref(), Some("kept-1"));
        assert_eq!(restored.settings.local_socks_port, Some(10918));

        let on_disk = crate::state::try_read_app_state(&p).await.unwrap().unwrap();
        assert_eq!(on_disk.active_id.as_deref(), Some("kept-1"));
        assert_eq!(on_disk.settings.local_socks_port, Some(10918));
        assert_eq!(on_disk.profiles.len(), 1);

        assert!(!p.paths().app_state.with_extension("commit").exists());
        assert!(!p.paths().app_state.with_extension("staged").exists());
        assert!(!p.paths().profiles.with_extension("staged").exists());
        assert!(kept_log.exists());
        assert!(!dropped_log.exists());

        let d = &p.paths().data_dir;
        assert_eq!(
            tokio::fs::read(d.join("app-state.json.corrupt"))
                .await
                .unwrap(),
            corrupt_app
        );
        assert_eq!(
            tokio::fs::read(d.join("profiles.json.corrupt"))
                .await
                .unwrap(),
            corrupt_profiles
        );
        assert_eq!(
            tokio::fs::read(d.join("app-state.commit.corrupt"))
                .await
                .unwrap(),
            foreign_commit
        );
        assert_eq!(
            tokio::fs::read(d.join("app-state.staged.corrupt"))
                .await
                .unwrap(),
            staged_app
        );
        assert_eq!(
            tokio::fs::read(d.join("profiles.staged.corrupt"))
                .await
                .unwrap(),
            staged_profiles
        );

        // A second corruption and replace must never overwrite the first .corrupt snapshots.
        let second_corrupt = b"{ second corrupt";
        let second_profiles = tokio::fs::read(&p.paths().profiles).await.unwrap();
        tokio::fs::write(&p.paths().app_state, second_corrupt)
            .await
            .unwrap();
        let mut second_incoming = default_app_state();
        second_incoming.settings.local_socks_port = Some(10928);
        let second_restored =
            run_backup_import(&p, Box::new(second_incoming), ImportMode::Replace, REQ)
                .await
                .unwrap();
        assert_eq!(second_restored.settings.local_socks_port, Some(10928));
        assert_eq!(
            tokio::fs::read(d.join("app-state.json.corrupt"))
                .await
                .unwrap(),
            corrupt_app
        );
        assert_eq!(
            tokio::fs::read(d.join("app-state.json.corrupt.2"))
                .await
                .unwrap(),
            second_corrupt
        );
        assert_eq!(
            tokio::fs::read(d.join("profiles.json.corrupt"))
                .await
                .unwrap(),
            corrupt_profiles
        );
        assert_eq!(
            tokio::fs::read(d.join("profiles.json.corrupt.2"))
                .await
                .unwrap(),
            second_profiles
        );
    }

    #[tokio::test]
    async fn backup_import_replace_fails_closed_when_unreadable_or_backup_invalid() {
        // Readable corrupt app-state.json + unreadable profiles.json: nothing is created or deleted.
        let (p, _d) = TestPlatform::new();
        tokio::fs::write(&p.paths().app_state, b"{ not json")
            .await
            .unwrap();
        tokio::fs::create_dir_all(&p.paths().profiles)
            .await
            .unwrap();
        let err = run_backup_import(&p, Box::new(default_app_state()), ImportMode::Replace, REQ)
            .await
            .unwrap_err();
        assert_eq!(err.0, "app-state.json is not valid JSON");
        assert_eq!(
            tokio::fs::read(&p.paths().app_state).await.unwrap(),
            b"{ not json"
        );
        assert!(p.paths().profiles.is_dir());
        assert!(!p.paths().data_dir.join("app-state.json.corrupt").exists());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            let (p, _d) = TestPlatform::new();
            tokio::fs::write(&p.paths().app_state, b"{ not json")
                .await
                .unwrap();
            tokio::fs::write(&p.paths().profiles, b"[]").await.unwrap();
            std::fs::set_permissions(&p.paths().profiles, std::fs::Permissions::from_mode(0o000))
                .unwrap();
            if tokio::fs::read(&p.paths().profiles).await.is_err() {
                let err =
                    run_backup_import(&p, Box::new(default_app_state()), ImportMode::Replace, REQ)
                        .await
                        .unwrap_err();
                assert_eq!(err.0, "app-state.json is not valid JSON");
                assert_eq!(
                    tokio::fs::read(&p.paths().app_state).await.unwrap(),
                    b"{ not json"
                );
                assert!(!p.paths().data_dir.join("app-state.json.corrupt").exists());
                assert!(!p.paths().data_dir.join("profiles.json.corrupt").exists());
            }
            std::fs::set_permissions(&p.paths().profiles, std::fs::Permissions::from_mode(0o600))
                .unwrap();
            assert_eq!(tokio::fs::read(&p.paths().profiles).await.unwrap(), b"[]");
        }

        // Invalid incoming backup (duplicate profile ids) fails before touching corrupt files.
        let (p, _d) = TestPlatform::new();
        tokio::fs::write(&p.paths().app_state, b"{ not json")
            .await
            .unwrap();
        let mut dup1 = vless();
        dup1.meta_mut().id = "dup".into();
        let mut dup2 = vless();
        dup2.meta_mut().id = "dup".into();
        let mut bad_backup = default_app_state();
        bad_backup.profiles = vec![dup1, dup2];
        let err = run_backup_import(&p, Box::new(bad_backup), ImportMode::Replace, REQ)
            .await
            .unwrap_err();
        assert!(err.0.contains("dup"), "{err}");
        assert_eq!(
            tokio::fs::read(&p.paths().app_state).await.unwrap(),
            b"{ not json"
        );
        assert!(!p.paths().data_dir.join("app-state.json.corrupt").exists());

        // Readable state takes the normal ImportMode::Replace path without creating .corrupt files.
        let (p, _d) = TestPlatform::new();
        let mut existing = vless();
        existing.meta_mut().id = "existing".into();
        let mut stored = default_app_state();
        stored.profiles = vec![existing];
        crate::state::write_app_state(&p, &stored).await.unwrap();
        let mut incoming_prof = vless();
        incoming_prof.meta_mut().id = "from-backup".into();
        let mut incoming = default_app_state();
        incoming.profiles = vec![incoming_prof];
        let merged = run_backup_import(&p, Box::new(incoming), ImportMode::Replace, REQ)
            .await
            .unwrap();
        assert_eq!(merged.profiles.len(), 2);
        assert!(!p.paths().data_dir.join("app-state.json.corrupt").exists());
        assert!(!p.paths().data_dir.join("profiles.json.corrupt").exists());
    }

    #[tokio::test]
    async fn retrying_an_interrupted_non_idempotent_mutation_does_not_replay_it() {
        let (p, _d) = TestPlatform::new();
        mutate(
            &p,
            &MutationIntent::AddGroup {
                id: "g-a".into(),
                name: "A".into(),
                sub_id: None,
            },
        )
        .await
        .unwrap();
        let initial = mutate(
            &p,
            &MutationIntent::AddGroup {
                id: "g-b".into(),
                name: "B".into(),
                sub_id: None,
            },
        )
        .await
        .unwrap();
        assert_eq!(
            initial
                .groups
                .iter()
                .map(|g| g.id.as_str())
                .collect::<Vec<_>>(),
            vec!["g-main", "g-a", "g-b"]
        );

        // Stage ReorderGroups { from: 1, to: 2 } with its intent digest and simulate
        // a crash mid-rename (profiles.json renamed, app-state.json still old).
        let reorder = MutationIntent::ReorderGroups { from: 1, to: 2 };
        let reorder_sha = crate::state::sha256(&serde_json::to_vec(&reorder).unwrap());
        let mut reordered = initial.clone();
        apply_mutation(&mut reordered, &reorder);
        crate::state_mw::default_chain().run(&initial, &mut reordered);
        crate::state::stage_with_intent(
            &p,
            &reordered,
            Some(&crate::state::CommitIntent::new(reorder_sha.clone(), REQ)),
            false,
        )
        .await
        .unwrap();
        tokio::fs::rename(
            p.paths().profiles.with_extension("staged"),
            &p.paths().profiles,
        )
        .await
        .unwrap();

        // Retrying the same ReorderGroups completes the interrupted commit and returns
        // [g-main, B, A] without replaying the swap back to [g-main, A, B].
        let retried = mutate(&p, &reorder).await.unwrap();
        assert_eq!(
            retried
                .groups
                .iter()
                .map(|g| g.id.as_str())
                .collect::<Vec<_>>(),
            vec!["g-main", "g-b", "g-a"]
        );
        assert!(!p.paths().app_state.with_extension("commit").exists());
        // The retry left its record in place for the retry window.
        assert!(matches_commit_receipt_of(&p, &reorder, REQ).await);

        // Once the marker is gone, a deliberate ReorderGroups { from: 1, to: 2 } (a new
        // request) applies normally and swaps [g-main, B, A] back to [g-main, A, B].
        let second = mutate_as(&p, &reorder, "req-2").await.unwrap();
        assert_eq!(
            second
                .groups
                .iter()
                .map(|g| g.id.as_str())
                .collect::<Vec<_>>(),
            vec!["g-main", "g-a", "g-b"]
        );

        // A different mutation after an interrupted ReorderGroups builds on the
        // recovered [g-main, B, A] state.
        let mut reordered_again = second.clone();
        apply_mutation(&mut reordered_again, &reorder);
        crate::state_mw::default_chain().run(&second, &mut reordered_again);
        crate::state::stage_with_intent(
            &p,
            &reordered_again,
            Some(&crate::state::CommitIntent::new(reorder_sha.clone(), REQ)),
            false,
        )
        .await
        .unwrap();
        let renamed = mutate(
            &p,
            &MutationIntent::RenameGroup {
                id: "g-b".into(),
                name: "B2".into(),
            },
        )
        .await
        .unwrap();
        assert_eq!(
            renamed
                .groups
                .iter()
                .map(|g| (g.id.as_str(), g.name.as_str()))
                .collect::<Vec<_>>(),
            vec![("g-main", "Main"), ("g-b", "B2"), ("g-a", "A")]
        );

        // CloneProfile interrupted mid-rename: retrying does not create a second clone or fail.
        let mut prof = vless();
        prof.meta_mut().id = "src-1".into();
        let with_prof = mutate(
            &p,
            &MutationIntent::AddProfiles {
                profiles: vec![prof],
            },
        )
        .await
        .unwrap();
        let clone_intent = MutationIntent::CloneProfile {
            id: "src-1".into(),
            new_id: "clone-1".into(),
            remarks: "Copy".into(),
        };
        let clone_sha = crate::state::sha256(&serde_json::to_vec(&clone_intent).unwrap());
        let mut cloned = with_prof.clone();
        apply_mutation(&mut cloned, &clone_intent);
        crate::state_mw::default_chain().run(&with_prof, &mut cloned);
        crate::state::stage_with_intent(
            &p,
            &cloned,
            Some(&crate::state::CommitIntent::new(clone_sha.clone(), REQ)),
            false,
        )
        .await
        .unwrap();
        tokio::fs::rename(
            p.paths().profiles.with_extension("staged"),
            &p.paths().profiles,
        )
        .await
        .unwrap();

        let retried_clone = mutate(&p, &clone_intent).await.unwrap();
        assert_eq!(
            retried_clone
                .profiles
                .iter()
                .map(|p| p.meta().id.as_str())
                .collect::<Vec<_>>(),
            vec!["src-1", "clone-1"]
        );
    }

    #[tokio::test]
    async fn retrying_mutation_after_drop_marker_sync_failure_does_not_replay_it() {
        let (p, _d) = TestPlatform::new();
        mutate(
            &p,
            &MutationIntent::AddGroup {
                id: "g-a".into(),
                name: "A".into(),
                sub_id: None,
            },
        )
        .await
        .unwrap();
        mutate(
            &p,
            &MutationIntent::AddGroup {
                id: "g-b".into(),
                name: "B".into(),
                sub_id: None,
            },
        )
        .await
        .unwrap();

        let reorder = MutationIntent::ReorderGroups { from: 1, to: 2 };
        // Fail the final sync_parent_dir inside drop_marker (7th sync_dir call in
        // write_app_state_with_intent: 3 stage + 2 payload renames + 1 receipt + 1 drop_marker).
        p.fail_next_sync_dir(6);
        assert!(mutate(&p, &reorder).await.is_err());
        assert!(!p.paths().app_state.with_extension("commit").exists());
        assert!(p.paths().app_state.with_extension("receipt").exists());

        // Retrying the same ReorderGroups matches the receipt and returns [g-main, B, A]
        // without replaying the swap.
        let retried = mutate(&p, &reorder).await.unwrap();
        assert_eq!(
            retried
                .groups
                .iter()
                .map(|g| g.id.as_str())
                .collect::<Vec<_>>(),
            vec!["g-main", "g-b", "g-a"]
        );
        // The record outlives the reply: this very retry's answer could be lost too, and
        // it still must not swap the groups a second time.
        assert!(matches_commit_receipt_of(&p, &reorder, REQ).await);

        // A deliberate repeat is a new request, and applies.
        let second = mutate_as(&p, &reorder, "req-2").await.unwrap();
        assert_eq!(
            second
                .groups
                .iter()
                .map(|g| g.id.as_str())
                .collect::<Vec<_>>(),
            vec!["g-main", "g-a", "g-b"]
        );
    }

    #[tokio::test]
    async fn a_save_without_an_intent_keeps_the_retry_record_of_a_recovered_mutation() {
        use kasumi_core::state::Subscription;

        let (p, _d) = TestPlatform::new();
        for (id, name) in [("g-a", "A"), ("g-b", "B")] {
            mutate(
                &p,
                &MutationIntent::AddGroup {
                    id: id.into(),
                    name: name.into(),
                    sub_id: None,
                },
            )
            .await
            .unwrap();
        }
        mutate(
            &p,
            &MutationIntent::UpsertSub {
                subscription: Box::new(Subscription {
                    id: "s1".into(),
                    remarks: "Sub".into(),
                    url: "https://sub.example/1".into(),
                    ..Default::default()
                }),
                original: None,
                create_group: None,
            },
        )
        .await
        .unwrap();

        // The save lands but its marker cannot be flushed away, so the receipt is the
        // only record that this ReorderGroups already ran.
        let reorder = MutationIntent::ReorderGroups { from: 1, to: 2 };
        p.fail_next_sync_dir(6);
        assert!(mutate(&p, &reorder).await.is_err());
        assert!(p.paths().app_state.with_extension("receipt").exists());

        // A save with no intent of its own — a fetch error for a subscription — keeps
        // that record and only re-binds it to the pair it installed.
        let stored = crate::state::try_read_app_state(&p).await.unwrap().unwrap();
        let mut with_error = stored.clone();
        with_error.subscriptions[0].last_error = Some("fetch failed".into());
        crate::state::write_app_state(&p, &with_error)
            .await
            .unwrap();
        assert!(p.paths().app_state.with_extension("receipt").exists());

        // So the retry still returns the recovered order instead of swapping again.
        let retried = mutate(&p, &reorder).await.unwrap();
        assert_eq!(
            retried
                .groups
                .iter()
                .map(|g| g.id.as_str())
                .collect::<Vec<_>>(),
            vec!["g-main", "g-b", "g-a"]
        );
        assert_eq!(
            retried.subscriptions[0].last_error.as_deref(),
            Some("fetch failed")
        );
        // Still answering for its request, now on the pair the intent-less save wrote.
        assert!(matches_commit_receipt_of(&p, &reorder, REQ).await);
    }

    #[tokio::test]
    async fn another_intents_commit_does_not_erase_a_pending_retry_record() {
        let (p, _d) = TestPlatform::new();
        for (id, name) in [("g-a", "A"), ("g-b", "B")] {
            mutate(
                &p,
                &MutationIntent::AddGroup {
                    id: id.into(),
                    name: name.into(),
                    sub_id: None,
                },
            )
            .await
            .unwrap();
        }

        // Client A's reorder lands, but its marker flush fails, so its record is the
        // only thing standing between a retry and a second swap.
        let reorder = MutationIntent::ReorderGroups { from: 1, to: 2 };
        p.fail_next_sync_dir(6);
        assert!(mutate_as(&p, &reorder, "client-a").await.is_err());
        assert!(matches_commit_receipt_of(&p, &reorder, "client-a").await);

        // Client B commits an edit of its own; A's unspent record has to survive it.
        let renamed = mutate_as(
            &p,
            &MutationIntent::RenameGroup {
                id: "g-a".into(),
                name: "Renamed".into(),
            },
            "client-b",
        )
        .await
        .unwrap();
        assert!(renamed.groups.iter().any(|g| g.name == "Renamed"));
        assert!(p.paths().app_state.with_extension("receipt").exists());

        // A's retry returns the state both commits produced, without a second swap.
        let retried = mutate_as(&p, &reorder, "client-a").await.unwrap();
        assert_eq!(
            retried
                .groups
                .iter()
                .map(|g| g.id.as_str())
                .collect::<Vec<_>>(),
            vec!["g-main", "g-b", "g-a"]
        );
        assert!(retried.groups.iter().any(|g| g.name == "Renamed"));
    }

    #[tokio::test]
    async fn a_record_survives_a_commit_that_changes_both_files() {
        let (p, _d) = TestPlatform::new();
        for (id, name) in [("g-a", "A"), ("g-b", "B")] {
            mutate(
                &p,
                &MutationIntent::AddGroup {
                    id: id.into(),
                    name: name.into(),
                    sub_id: None,
                },
            )
            .await
            .unwrap();
        }
        // A third group with a profile of its own, so removing it rewrites both files.
        mutate(
            &p,
            &MutationIntent::AddGroup {
                id: "g-c".into(),
                name: "C".into(),
                sub_id: None,
            },
        )
        .await
        .unwrap();
        let mut grouped = vless();
        grouped.meta_mut().id = "p-c".into();
        grouped.meta_mut().group_id = "g-c".into();
        let seeded = mutate(
            &p,
            &MutationIntent::AddProfiles {
                profiles: vec![grouped],
            },
        )
        .await
        .unwrap();
        assert!(
            seeded
                .profiles
                .iter()
                .any(|p| p.meta().id == "p-c" && p.meta().group_id == "g-c")
        );

        // A's reorder lands but its final flush fails, so its record is the only thing
        // that stops a retry from swapping the groups a second time.
        let reorder = MutationIntent::ReorderGroups { from: 1, to: 2 };
        p.fail_next_sync_dir(6);
        assert!(mutate_as(&p, &reorder, "client-a").await.is_err());
        assert!(matches_commit_receipt_of(&p, &reorder, "client-a").await);
        let pair_before = (
            tokio::fs::read(&p.paths().app_state).await.unwrap(),
            tokio::fs::read(&p.paths().profiles).await.unwrap(),
        );

        // B removes the third group, which prunes its profile: both files change.
        let removed = mutate_as(
            &p,
            &MutationIntent::RemoveGroup { id: "g-c".into() },
            "client-b",
        )
        .await
        .unwrap();
        assert!(!removed.groups.iter().any(|g| g.id == "g-c"));
        assert!(!removed.profiles.iter().any(|p| p.meta().id == "p-c"));
        let pair_after = (
            tokio::fs::read(&p.paths().app_state).await.unwrap(),
            tokio::fs::read(&p.paths().profiles).await.unwrap(),
        );
        assert_ne!(
            pair_before.0, pair_after.0,
            "the intermediate commit has to rewrite app-state.json"
        );
        assert_ne!(
            pair_before.1, pair_after.1,
            "the intermediate commit has to rewrite profiles.json"
        );

        // A's record is still there, re-bound to the pair B installed.
        let receipt: serde_json::Value = serde_json::from_slice(
            &tokio::fs::read(p.paths().app_state.with_extension("receipt"))
                .await
                .unwrap(),
        )
        .unwrap();
        let entries = receipt["entries"].as_array().unwrap();
        let record = entries
            .iter()
            .find(|entry| {
                entry["intent"].as_str()
                    == Some(&crate::state::sha256(
                        &serde_json::to_vec(&reorder).expect("the intent serializes"),
                    ))
            })
            .expect("A's record has to survive B's commit");
        assert_eq!(
            record["appState"].as_str().unwrap(),
            crate::state::sha256(&pair_after.0)
        );
        assert_eq!(
            record["profiles"].as_str().unwrap(),
            crate::state::sha256(&pair_after.1)
        );

        // A's retry returns the state both commits produced, in the order A left it.
        let retried = mutate_as(&p, &reorder, "client-a").await.unwrap();
        assert_eq!(
            retried
                .groups
                .iter()
                .map(|g| g.id.as_str())
                .collect::<Vec<_>>(),
            vec!["g-main", "g-b", "g-a"]
        );
        let stored = crate::state::try_read_app_state(&p).await.unwrap().unwrap();
        assert_eq!(
            stored
                .groups
                .iter()
                .map(|g| g.id.as_str())
                .collect::<Vec<_>>(),
            vec!["g-main", "g-b", "g-a"],
            "the retry must not swap the groups again"
        );
    }

    #[tokio::test]
    async fn a_matched_retry_keeps_its_record_when_the_state_cannot_be_read() {
        let (p, _d) = TestPlatform::new();
        for (id, name) in [("g-a", "A"), ("g-b", "B")] {
            mutate(
                &p,
                &MutationIntent::AddGroup {
                    id: id.into(),
                    name: name.into(),
                    sub_id: None,
                },
            )
            .await
            .unwrap();
        }
        let reorder = MutationIntent::ReorderGroups { from: 1, to: 2 };
        p.fail_next_sync_dir(6);
        assert!(mutate_as(&p, &reorder, "client-a").await.is_err());
        assert!(matches_commit_receipt_of(&p, &reorder, "client-a").await);

        // A marker nobody can read blocks the read the retry needs; the record has to
        // survive that, or the next attempt would swap the groups a second time.
        let marker = p.paths().app_state.with_extension("commit");
        tokio::fs::create_dir_all(&marker).await.unwrap();
        assert!(mutate_as(&p, &reorder, "client-a").await.is_err());
        assert!(
            p.paths().app_state.with_extension("receipt").exists(),
            "a failed retry must not spend the record"
        );
        tokio::fs::remove_dir_all(&marker).await.unwrap();

        // With the read working again the retry returns the applied state, once.
        let retried = mutate_as(&p, &reorder, "client-a").await.unwrap();
        assert_eq!(
            retried
                .groups
                .iter()
                .map(|g| g.id.as_str())
                .collect::<Vec<_>>(),
            vec!["g-main", "g-b", "g-a"]
        );
        // Answered, but not spent: the reply may still be on its way.
        assert!(matches_commit_receipt_of(&p, &reorder, "client-a").await);
    }

    #[tokio::test]
    async fn a_corrupt_receipt_stops_a_retry_instead_of_applying_it_again() {
        let (p, _d) = TestPlatform::new();
        for (id, name) in [("g-a", "A"), ("g-b", "B")] {
            mutate(
                &p,
                &MutationIntent::AddGroup {
                    id: id.into(),
                    name: name.into(),
                    sub_id: None,
                },
            )
            .await
            .unwrap();
        }
        let before = crate::state::try_read_app_state(&p).await.unwrap().unwrap();
        let receipt = p.paths().app_state.with_extension("receipt");

        for corrupt in [
            b"{ not a receipt".to_vec(),
            serde_json::json!({ "version": 999, "entries": [{ "intent": "x" }] })
                .to_string()
                .into_bytes(),
            // Valid JSON of this build's version, but not a shape it ever writes: its
            // silence must not be read as "nothing recorded".
            serde_json::json!({ "version": 1 }).to_string().into_bytes(),
            serde_json::json!({ "version": 1, "entries": [] })
                .to_string()
                .into_bytes(),
        ] {
            tokio::fs::write(&receipt, &corrupt).await.unwrap();

            // The record cannot be interpreted, so the edit is not applied on a guess.
            let err = mutate(&p, &MutationIntent::ReorderGroups { from: 1, to: 2 })
                .await
                .unwrap_err();
            assert!(!err.0.is_empty());
            let after = crate::state::try_read_app_state(&p).await.unwrap().unwrap();
            assert_eq!(
                after
                    .groups
                    .iter()
                    .map(|g| g.id.as_str())
                    .collect::<Vec<_>>(),
                before
                    .groups
                    .iter()
                    .map(|g| g.id.as_str())
                    .collect::<Vec<_>>(),
                "a corrupt record must not lead to a write"
            );
        }

        // Nulled out, the same edit goes through normally.
        tokio::fs::remove_file(&receipt).await.unwrap();
        let applied = mutate(&p, &MutationIntent::ReorderGroups { from: 1, to: 2 })
            .await
            .unwrap();
        assert_eq!(
            applied
                .groups
                .iter()
                .map(|g| g.id.as_str())
                .collect::<Vec<_>>(),
            vec!["g-main", "g-b", "g-a"]
        );
    }

    #[tokio::test]
    async fn a_full_retry_list_refuses_the_new_edit_before_changing_state() {
        let (p, _d) = TestPlatform::new();
        mutate(
            &p,
            &MutationIntent::AddGroup {
                id: "g-a".into(),
                name: "A".into(),
                sub_id: None,
            },
        )
        .await
        .unwrap();

        // Fill the receipt list with live records. The AddGroup above took one slot;
        // 15 more distinct renames fill the remaining 15 (MAX_RECEIPT_ENTRIES = 16).
        for i in 0..15 {
            mutate_as(
                &p,
                &MutationIntent::RenameGroup {
                    id: "g-a".into(),
                    name: format!("A{i}"),
                },
                &format!("client-{i}"),
            )
            .await
            .unwrap();
        }

        let app_state_path = p.paths().app_state.clone();
        let profiles_path = p.paths().profiles.clone();
        let state_before = tokio::fs::read(&app_state_path).await.unwrap();
        let profiles_before = tokio::fs::read(&profiles_path).await.unwrap();

        let refused = MutationIntent::RenameGroup {
            id: "g-a".into(),
            name: "A-refused".into(),
        };
        let err = mutate_as(&p, &refused, "client-refused").await.unwrap_err();
        assert!(
            err.0.contains("too many recent edits"),
            "unexpected error: {}",
            err.0
        );
        assert_eq!(
            tokio::fs::read(&app_state_path).await.unwrap(),
            state_before,
            "a refused edit must not change app-state.json"
        );
        assert_eq!(
            tokio::fs::read(&profiles_path).await.unwrap(),
            profiles_before,
            "a refused edit must not change profiles.json"
        );

        // The oldest recorded request still retries without replaying the edit.
        let first = MutationIntent::RenameGroup {
            id: "g-a".into(),
            name: "A0".into(),
        };
        assert!(matches_commit_receipt_of(&p, &first, "client-0").await);
        let retried = mutate_as(&p, &first, "client-0").await.unwrap();
        assert_eq!(
            retried
                .groups
                .iter()
                .find(|g| g.id == "g-a")
                .map(|g| g.name.as_str()),
            Some("A14"),
            "a retry answers from the saved state, it does not replay A0"
        );

        // Once one record expires, the same new edit has room and succeeds.
        let receipt_path = p.paths().app_state.with_extension("receipt");
        let mut doc: serde_json::Value =
            serde_json::from_slice(&tokio::fs::read(&receipt_path).await.unwrap()).unwrap();
        let entries = doc
            .get_mut("entries")
            .and_then(|e| e.as_array_mut())
            .unwrap();
        // Expire one record that is not client-0 so the oldest-request check above
        // stays meaningful on the live receipt we still hold.
        let expired = entries
            .iter_mut()
            .find(|e| {
                e.get("requests")
                    .and_then(|r| r.as_array())
                    .is_some_and(|r| r.iter().any(|v| v.as_str() == Some("client-14")))
            })
            .expect("client-14 record present");
        expired["at"] = serde_json::json!(1u64);
        tokio::fs::write(&receipt_path, serde_json::to_vec(&doc).unwrap())
            .await
            .unwrap();

        let applied = mutate_as(&p, &refused, "client-refused").await.unwrap();
        assert_eq!(
            applied
                .groups
                .iter()
                .find(|g| g.id == "g-a")
                .map(|g| g.name.as_str()),
            Some("A-refused")
        );
    }

    #[tokio::test]
    async fn a_completed_request_answers_until_the_retry_window_closes() {
        let (p, _d) = TestPlatform::new();
        for (id, name) in [("g-a", "A"), ("g-b", "B")] {
            mutate(
                &p,
                &MutationIntent::AddGroup {
                    id: id.into(),
                    name: name.into(),
                    sub_id: None,
                },
            )
            .await
            .unwrap();
        }
        let reorder = MutationIntent::ReorderGroups { from: 1, to: 2 };
        let applied = mutate_as(&p, &reorder, "client-1").await.unwrap();
        assert_eq!(
            applied
                .groups
                .iter()
                .map(|g| g.id.as_str())
                .collect::<Vec<_>>(),
            vec!["g-main", "g-b", "g-a"]
        );

        // The commit landed but its reply can be lost on the way to the client: the
        // request it carries stays recognizable, so the retry is answered with the saved
        // state instead of swapping the groups back.
        let retried = mutate_as(&p, &reorder, "client-1").await.unwrap();
        assert_eq!(
            retried
                .groups
                .iter()
                .map(|g| g.id.as_str())
                .collect::<Vec<_>>(),
            vec!["g-main", "g-b", "g-a"]
        );
        assert_eq!(
            crate::state::try_read_app_state(&p)
                .await
                .unwrap()
                .unwrap()
                .groups
                .iter()
                .map(|g| g.id.as_str())
                .collect::<Vec<_>>(),
            vec!["g-main", "g-b", "g-a"],
            "a retry must not have written the swap back"
        );

        // Past the window the outcome is unverifiable: replaying would risk overwriting
        // newer state, so the retry is refused rather than applied as a new edit.
        expire_retry_records(&p).await;
        let late = mutate_as(&p, &reorder, "client-1").await.unwrap_err();
        assert!(
            late.0.contains("outcome can no longer be verified"),
            "{}",
            late.0
        );
        assert_eq!(
            crate::state::try_read_app_state(&p)
                .await
                .unwrap()
                .unwrap()
                .groups
                .iter()
                .map(|g| g.id.as_str())
                .collect::<Vec<_>>(),
            vec!["g-main", "g-b", "g-a"],
            "an expired retry must not replay the mutation"
        );
    }

    #[tokio::test]
    async fn another_client_with_the_same_intent_applies_while_a_retry_does_not() {
        let (p, _d) = TestPlatform::new();
        for (id, name) in [("g-a", "A"), ("g-b", "B")] {
            mutate(
                &p,
                &MutationIntent::AddGroup {
                    id: id.into(),
                    name: name.into(),
                    sub_id: None,
                },
            )
            .await
            .unwrap();
        }

        // This client's reorder lands, but its marker cannot be flushed away, so the
        // receipt is the only record that the edit already ran.
        let reorder = MutationIntent::ReorderGroups { from: 1, to: 2 };
        p.fail_next_sync_dir(6);
        assert!(mutate_as(&p, &reorder, "client-a").await.is_err());
        assert!(p.paths().app_state.with_extension("receipt").exists());

        // Another client asking for the same thing is a new edit, not this one's
        // record: it applies, and its own request joins the receipt.
        let second = mutate_as(&p, &reorder, "client-b").await.unwrap();
        assert_eq!(
            second
                .groups
                .iter()
                .map(|g| g.id.as_str())
                .collect::<Vec<_>>(),
            vec!["g-main", "g-a", "g-b"]
        );

        // The original client's retry still finds its record: the state it applied is
        // returned as it is, without a third swap.
        let retried = mutate_as(&p, &reorder, "client-a").await.unwrap();
        assert_eq!(
            retried
                .groups
                .iter()
                .map(|g| g.id.as_str())
                .collect::<Vec<_>>(),
            vec!["g-main", "g-a", "g-b"]
        );
        // Repeating that very request is a lost reply, not a new edit: still answered
        // with the saved state.
        let again = mutate_as(&p, &reorder, "client-a").await.unwrap();
        assert_eq!(
            again
                .groups
                .iter()
                .map(|g| g.id.as_str())
                .collect::<Vec<_>>(),
            vec!["g-main", "g-a", "g-b"]
        );
        // Past the retry window the outcome is unverifiable, so the same request id must
        // not replay the edit.
        expire_retry_records(&p).await;
        assert!(!matches_commit_receipt_of(&p, &reorder, "client-a").await);
        let third = mutate_as(&p, &reorder, "client-a").await.unwrap_err();
        assert!(
            third.0.contains("outcome can no longer be verified"),
            "{}",
            third.0
        );
        assert_eq!(
            crate::state::try_read_app_state(&p)
                .await
                .unwrap()
                .unwrap()
                .groups
                .iter()
                .map(|g| g.id.as_str())
                .collect::<Vec<_>>(),
            vec!["g-main", "g-a", "g-b"],
            "an expired retry must not replay the mutation"
        );
    }

    #[tokio::test]
    async fn a_replace_restore_recovers_over_an_unreadable_record() {
        let (p, _d) = TestPlatform::new();
        // A corrupt pair with a record this build cannot interpret: the explicit
        // restore is the way back, and must not be blocked by the record.
        tokio::fs::write(&p.paths().app_state, b"{ not json")
            .await
            .unwrap();
        tokio::fs::write(
            p.paths().app_state.with_extension("receipt"),
            b"{\"version\":1}",
        )
        .await
        .unwrap();

        let mut incoming = default_app_state();
        incoming.settings.local_socks_port = Some(10921);
        let restored = run_backup_import(&p, Box::new(incoming), ImportMode::Replace, "r-unknown")
            .await
            .unwrap();
        assert_eq!(restored.settings.local_socks_port, Some(10921));
        // The corrupt bytes are kept beside the pair, not dropped.
        assert_eq!(
            tokio::fs::read(p.paths().app_state.with_extension("json.corrupt"))
                .await
                .unwrap(),
            b"{ not json"
        );
    }

    #[tokio::test]
    async fn a_replace_over_an_unreadable_record_is_refused_rather_than_replayed() {
        let (p, _d) = TestPlatform::new();
        let mut prof = vless();
        prof.meta_mut().id = "kept".into();
        let mut stored = default_app_state();
        stored.profiles = vec![prof];
        stored.active_id = Some("kept".into());
        crate::state::write_app_state(&p, &stored).await.unwrap();

        // A record that cannot be read leaves the question open: the pair is fine, so
        // the restore is not repeated on the chance the record did not name it.
        let receipt = p.paths().app_state.with_extension("receipt");
        tokio::fs::create_dir_all(&receipt).await.unwrap();
        let err = run_backup_import(
            &p,
            Box::new(default_app_state()),
            ImportMode::Replace,
            "r-u",
        )
        .await
        .unwrap_err();
        assert!(!err.0.is_empty());
        let unchanged = crate::state::try_read_app_state(&p).await.unwrap().unwrap();
        assert_eq!(unchanged.active_id.as_deref(), Some("kept"));

        // Readable again, the same request restores as usual.
        tokio::fs::remove_dir_all(&receipt).await.unwrap();
        let restored = run_backup_import(
            &p,
            Box::new(default_app_state()),
            ImportMode::Replace,
            "r-u",
        )
        .await
        .unwrap();
        assert_eq!(restored.active_id, None);
    }

    #[tokio::test]
    async fn a_replace_repairs_a_malformed_record_even_over_a_valid_pair() {
        let (p, _d) = TestPlatform::new();
        let mut prof = vless();
        prof.meta_mut().id = "kept".into();
        let mut stored = default_app_state();
        stored.profiles = vec![prof];
        stored.active_id = Some("kept".into());
        stored.settings.local_socks_port = Some(10808);
        crate::state::write_app_state(&p, &stored).await.unwrap();
        let receipt = p.paths().app_state.with_extension("receipt");
        tokio::fs::write(&receipt, b"{\"version\":1}")
            .await
            .unwrap();

        // The explicit restore is the way back from a record this build cannot read:
        // its bytes are kept aside and the history it named is reset with the commit.
        let mut incoming = default_app_state();
        incoming.settings.local_socks_port = Some(10931);
        let restored = run_backup_import(&p, Box::new(incoming), ImportMode::Replace, "r-m")
            .await
            .unwrap();
        assert_eq!(restored.settings.local_socks_port, Some(10931));
        assert_eq!(
            tokio::fs::read(p.paths().app_state.with_extension("receipt.corrupt"))
                .await
                .unwrap(),
            b"{\"version\":1}"
        );
        // What is left on file is this restore's own record, not the unknown one, so a
        // retry of it is answered instead of restoring again.
        let repaired: serde_json::Value =
            serde_json::from_slice(&tokio::fs::read(&receipt).await.unwrap()).unwrap();
        let entries = repaired["entries"].as_array().unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0]["requests"], serde_json::json!(["r-m"]));

        // And an ordinary edit works again: nothing is left failing at the record.
        let after = mutate(
            &p,
            &MutationIntent::SetActive {
                id: Some("kept".into()),
            },
        )
        .await
        .unwrap();
        assert_eq!(after.active_id.as_deref(), Some("kept"));
    }

    #[tokio::test]
    async fn a_replace_restore_that_already_landed_is_not_applied_twice() {
        let (p, _d) = TestPlatform::new();
        let mut prof = vless();
        prof.meta_mut().id = "kept".into();
        let mut stored = default_app_state();
        stored.profiles = vec![prof];
        stored.active_id = Some("kept".into());
        stored.settings.local_socks_port = Some(10808);
        crate::state::write_app_state(&p, &stored).await.unwrap();

        let mut incoming = default_app_state();
        incoming.settings.local_socks_port = Some(10918);
        // The restore lands (both files installed, active cleared) but its marker
        // cannot be flushed away, so its record is the only trace a retry can find.
        p.fail_next_sync_dir(6);
        assert!(
            run_backup_import(&p, Box::new(incoming.clone()), ImportMode::Replace, "r1")
                .await
                .is_err()
        );
        let receipt = p.paths().app_state.with_extension("receipt");
        assert!(receipt.exists());
        let installed = crate::state::try_read_app_state(&p).await.unwrap().unwrap();
        assert_eq!(installed.settings.local_socks_port, Some(10918));
        assert_eq!(installed.active_id, None);

        // Another request then switches back to the profile the restore deselected.
        let changed = mutate(
            &p,
            &MutationIntent::SetActive {
                id: Some("kept".into()),
            },
        )
        .await
        .unwrap();
        assert_eq!(changed.active_id.as_deref(), Some("kept"));

        // The retry answers with what is saved; it does not restore the backup over the
        // change that came after it.
        let retried = run_backup_import(&p, Box::new(incoming.clone()), ImportMode::Replace, "r1")
            .await
            .unwrap();
        assert_eq!(retried.active_id.as_deref(), Some("kept"));
        // The record still stands for its request until the window closes.
        assert!(receipt.exists());

        // A new request id is a deliberate second restore and does apply.
        let again = run_backup_import(&p, Box::new(incoming), ImportMode::Replace, "r2")
            .await
            .unwrap();
        assert_eq!(again.settings.local_socks_port, Some(10918));
        assert_eq!(again.active_id, None);
    }

    #[tokio::test]
    async fn a_replace_is_not_blocked_by_stale_receipts_that_only_match_the_new_pair() {
        let (p, _d) = TestPlatform::new();
        // Q: the pair this restore will write again.
        let mut q = default_app_state();
        q.settings.local_socks_port = Some(10918);
        crate::state::write_app_state(&p, &q).await.unwrap();
        let q_app = tokio::fs::read(&p.paths().app_state).await.unwrap();
        let q_profiles = tokio::fs::read(&p.paths().profiles).await.unwrap();
        let q_app_hash = crate::state::sha256(&q_app);
        let q_profiles_hash = crate::state::sha256(&q_profiles);

        // P: a different pair restored to disk without updating the receipt.
        let mut p_state = default_app_state();
        p_state.settings.local_socks_port = Some(10920);
        crate::state::write_app_state(&p, &p_state).await.unwrap();
        // Overwrite the receipt with 16 live entries that all name Q, not P.
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        let entries: Vec<serde_json::Value> = (0..16)
            .map(|i| {
                serde_json::json!({
                    "intent": format!("intent-{i}"),
                    "at": now,
                    "requests": [format!("req-{i}")],
                    "appState": q_app_hash,
                    "profiles": q_profiles_hash,
                })
            })
            .collect();
        let receipt = serde_json::json!({ "version": 1, "entries": entries });
        tokio::fs::write(
            p.paths().app_state.with_extension("receipt"),
            serde_json::to_vec(&receipt).unwrap(),
        )
        .await
        .unwrap();

        // Writing Q again must not be blocked by stale receipts that only match the new
        // pair: they belong to a different history and must not occupy room or survive.
        let restored = run_backup_import(&p, Box::new(q.clone()), ImportMode::Replace, "fresh-q")
            .await
            .unwrap();
        assert_eq!(restored.settings.local_socks_port, Some(10918));
    }

    #[tokio::test]
    async fn an_expired_replace_retry_does_not_overwrite_newer_settings() {
        let (p, _d) = TestPlatform::new();
        let mut stored = default_app_state();
        stored.settings.local_socks_port = Some(10808);
        crate::state::write_app_state(&p, &stored).await.unwrap();

        let mut incoming = default_app_state();
        incoming.settings.local_socks_port = Some(10918);
        let restored =
            run_backup_import(&p, Box::new(incoming.clone()), ImportMode::Replace, "r-exp")
                .await
                .unwrap();
        assert_eq!(restored.settings.local_socks_port, Some(10918));

        let mut newer = crate::state::read_app_state(&p).await.unwrap();
        newer.settings.local_socks_port = Some(10920);
        crate::state::write_app_state(&p, &newer).await.unwrap();

        let receipt_path = p.paths().app_state.with_extension("receipt");
        let mut receipt: serde_json::Value =
            serde_json::from_slice(&tokio::fs::read(&receipt_path).await.unwrap()).unwrap();
        for entry in receipt["entries"].as_array_mut().unwrap() {
            entry["at"] = serde_json::json!(1u64);
        }
        tokio::fs::write(&receipt_path, serde_json::to_vec(&receipt).unwrap())
            .await
            .unwrap();

        let err = run_backup_import(&p, Box::new(incoming), ImportMode::Replace, "r-exp")
            .await
            .unwrap_err();
        assert!(
            err.0.contains("outcome can no longer be verified"),
            "unexpected error: {}",
            err.0
        );
        let after = crate::state::read_app_state(&p).await.unwrap();
        assert_eq!(after.settings.local_socks_port, Some(10920));
    }

    #[tokio::test]
    async fn an_expired_merge_retry_does_not_replay_the_merge() {
        let (p, _d) = TestPlatform::new();
        let mut base = default_app_state();
        base.settings.local_socks_port = Some(10808);
        crate::state::write_app_state(&p, &base).await.unwrap();

        let mut incoming = default_app_state();
        incoming.settings.local_socks_port = Some(10918);
        run_backup_import(&p, Box::new(incoming.clone()), ImportMode::Merge, "m-exp")
            .await
            .unwrap();

        let mut newer = crate::state::read_app_state(&p).await.unwrap();
        newer.settings.local_socks_port = Some(10920);
        crate::state::write_app_state(&p, &newer).await.unwrap();

        let receipt_path = p.paths().app_state.with_extension("receipt");
        let mut receipt: serde_json::Value =
            serde_json::from_slice(&tokio::fs::read(&receipt_path).await.unwrap()).unwrap();
        for entry in receipt["entries"].as_array_mut().unwrap() {
            entry["at"] = serde_json::json!(1u64);
        }
        tokio::fs::write(&receipt_path, serde_json::to_vec(&receipt).unwrap())
            .await
            .unwrap();

        let err = run_backup_import(&p, Box::new(incoming), ImportMode::Merge, "m-exp")
            .await
            .unwrap_err();
        assert!(
            err.0.contains("outcome can no longer be verified"),
            "unexpected error: {}",
            err.0
        );
        let after = crate::state::read_app_state(&p).await.unwrap();
        assert_eq!(after.settings.local_socks_port, Some(10920));
    }

    #[tokio::test]
    async fn replace_restore_retry_ignores_live_asset_file_defaults() {
        let (p, _d) = TestPlatform::new();
        mutate(
            &p,
            &MutationIntent::AddGroup {
                id: "g-a".into(),
                name: "A".into(),
                sub_id: None,
            },
        )
        .await
        .unwrap();

        let mut incoming = default_app_state();
        incoming.settings.local_socks_port = Some(10918);
        let restored = run_backup_import(
            &p,
            Box::new(incoming.clone()),
            ImportMode::Replace,
            "r-assets",
        )
        .await
        .unwrap();
        assert_eq!(restored.settings.local_socks_port, Some(10918));

        let mut live = crate::state::read_app_state(&p).await.unwrap();
        live.asset_files.push(kasumi_core::state::AssetFile {
            id: "asset-live".into(),
            remarks: "live".into(),
            url: "https://example.test/live.dat".into(),
            last_updated: None,
            locked: false,
        });
        crate::state::write_app_state(&p, &live).await.unwrap();

        let mut retry_incoming = incoming.clone();
        retry_incoming
            .asset_files
            .push(kasumi_core::state::AssetFile {
                id: "asset-filled".into(),
                remarks: "filled".into(),
                url: "https://example.test/filled.dat".into(),
                last_updated: None,
                locked: false,
            });
        let retried = run_backup_import(
            &p,
            Box::new(retry_incoming),
            ImportMode::Replace,
            "r-assets",
        )
        .await
        .unwrap();

        assert_eq!(retried.settings.local_socks_port, Some(10918));
        assert_eq!(
            retried.asset_files.len(),
            1,
            "a retry must not overwrite live assetFiles with frontend-filled defaults"
        );
        assert_eq!(retried.asset_files[0].id, "asset-live");
    }

    #[tokio::test]
    async fn merge_restore_retry_ignores_live_defaults_changed_after_commit() {
        let (p, _d) = TestPlatform::new();
        mutate(
            &p,
            &MutationIntent::AddGroup {
                id: "g-a".into(),
                name: "A".into(),
                sub_id: None,
            },
        )
        .await
        .unwrap();

        let mut incoming = default_app_state();
        incoming.settings.local_socks_port = Some(10918);
        let restored =
            run_backup_import(&p, Box::new(incoming.clone()), ImportMode::Merge, "r-merge")
                .await
                .unwrap();
        assert_eq!(restored.settings.local_socks_port, Some(10918));

        // User edits after the reply was lost: port and an asset change.
        let mut settings = crate::state::read_app_state(&p).await.unwrap().settings;
        settings.local_socks_port = Some(10920);
        mutate(
            &p,
            &MutationIntent::SetSettings {
                settings: Box::new(settings),
            },
        )
        .await
        .unwrap();
        mutate(
            &p,
            &MutationIntent::UpsertAssetFile {
                asset: Box::new(kasumi_core::state::AssetFile {
                    id: "asset-edited".into(),
                    remarks: "edited".into(),
                    url: "https://example.test/edited.dat".into(),
                    last_updated: None,
                    locked: false,
                }),
            },
        )
        .await
        .unwrap();

        // The frontend retries with the same request id but fills omitted fields from
        // live state on every submission, so the filled asset list now differs.
        let mut retry_incoming = incoming.clone();
        retry_incoming.asset_files = crate::state::read_app_state(&p).await.unwrap().asset_files;
        let retried = run_backup_import(&p, Box::new(retry_incoming), ImportMode::Merge, "r-merge")
            .await
            .unwrap();

        assert_eq!(
            retried.settings.local_socks_port,
            Some(10920),
            "a retry must not re-apply the backup over later edits"
        );
        assert!(
            retried.asset_files.iter().any(|a| a.id == "asset-edited"),
            "a retry must not overwrite live assetFiles with frontend-filled defaults"
        );
    }

    #[tokio::test]
    async fn replace_restore_retry_ignores_live_routes_changed_after_commit() {
        let (p, _d) = TestPlatform::new();
        mutate(
            &p,
            &MutationIntent::AddGroup {
                id: "g-a".into(),
                name: "A".into(),
                sub_id: None,
            },
        )
        .await
        .unwrap();

        let mut incoming = default_app_state();
        incoming.settings.local_socks_port = Some(10918);
        incoming.routes = Vec::new();
        incoming.rule_blocks = Vec::new();
        let restored = run_backup_import(
            &p,
            Box::new(incoming.clone()),
            ImportMode::Replace,
            "r-routes",
        )
        .await
        .unwrap();
        assert_eq!(restored.settings.local_socks_port, Some(10918));

        // User edits routes after the reply was lost.
        let mut edited = crate::state::read_app_state(&p).await.unwrap();
        edited.settings.local_socks_port = Some(10920);
        let mut extra_route = kasumi_core::route::default_route();
        extra_route.id = "r-extra".into();
        extra_route.name = "extra".into();
        edited.routes.push(extra_route);
        crate::state::write_app_state(&p, &edited).await.unwrap();

        // The frontend retries with the same request id but fills omitted routes/ruleBlocks
        // from live state on every submission.
        let mut retry_incoming = incoming.clone();
        let live = crate::state::read_app_state(&p).await.unwrap();
        retry_incoming.routes = live.routes.clone();
        retry_incoming.rule_blocks = live.rule_blocks.clone();
        retry_incoming.asset_files = live.asset_files.clone();
        let retried = run_backup_import(
            &p,
            Box::new(retry_incoming),
            ImportMode::Replace,
            "r-routes",
        )
        .await
        .unwrap();

        assert_eq!(
            retried.settings.local_socks_port,
            Some(10920),
            "a retry must not re-apply the backup over later edits"
        );
        assert_eq!(retried.routes.len(), live.routes.len());
    }

    #[tokio::test]
    async fn a_mutation_reports_a_malformed_receipt_as_receipt_specific() {
        let (p, _d) = TestPlatform::new();
        mutate(
            &p,
            &MutationIntent::AddGroup {
                id: "g-a".into(),
                name: "A".into(),
                sub_id: None,
            },
        )
        .await
        .unwrap();
        tokio::fs::write(
            p.paths().app_state.with_extension("receipt"),
            b"{\"version\":1}",
        )
        .await
        .unwrap();

        let err = mutate(
            &p,
            &MutationIntent::RenameGroup {
                id: "g-a".into(),
                name: "B".into(),
            },
        )
        .await
        .unwrap_err();

        assert!(
            err.0.contains("app-state.receipt"),
            "unexpected error: {}",
            err.0
        );
        assert!(err.0.contains("malformed"), "unexpected error: {}", err.0);
        assert!(
            !err.0.contains("app-state.json cannot be read"),
            "receipt error must not blame app-state.json: {}",
            err.0
        );
    }

    fn run_log_level_test_in_child(test_name: &str) {
        let exe = std::env::current_exe().expect("test executable");
        let marker = std::env::temp_dir().join(format!(
            "kasumi-log-level-test-{}-{test_name}",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&marker);
        let output = std::process::Command::new(exe)
            .env("KASUMI_LOG_LEVEL_TEST_CHILD", "1")
            .env("KASUMI_LOG_LEVEL_TEST_MARKER", &marker)
            // Make the default filter explicit so the test fails unless the backend
            // applies the saved app log level, not because the environment default
            // happened to allow it.
            .env("RUST_LOG", "error")
            .args([
                "--exact",
                &format!("commands::tests::{test_name}"),
                "--nocapture",
            ])
            .output()
            .expect("spawn child test process");
        assert!(
            output.status.success(),
            "child test process failed ({}):\nstdout:\n{}\nstderr:\n{}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
        assert!(
            marker.exists(),
            "child test process exited successfully but the test body did not run:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
        let _ = std::fs::remove_file(&marker);
    }

    fn mark_log_level_test_body_ran() {
        if let Ok(marker) = std::env::var("KASUMI_LOG_LEVEL_TEST_MARKER") {
            std::fs::write(marker, b"ok").unwrap();
        }
    }

    #[tokio::test]
    async fn a_failed_final_sync_still_applies_the_committed_log_level() {
        // The log level is applied through the process-wide filter, and every
        // persisted state change can move that filter via apply_app_log_level(), so a
        // same-process test can race the live-filter observation. Run this test in
        // its own process to keep the global logger state isolated.
        if std::env::var_os("KASUMI_LOG_LEVEL_TEST_CHILD").is_none() {
            run_log_level_test_in_child(
                "a_failed_final_sync_still_applies_the_committed_log_level",
            );
            return;
        }
        let (p, _d) = TestPlatform::new();
        kasumi_log::init(&kasumi_log::LogConfig::default());
        mutate(
            &p,
            &MutationIntent::SetSettings {
                settings: Box::new(AdvancedSettings {
                    app_log_level: Some(kasumi_core::state::LogLevel::Error),
                    ..Default::default()
                }),
            },
        )
        .await
        .unwrap();
        kasumi_log::set_level(log::LevelFilter::Error);

        p.fail_next_sync_dir(6);
        let err = mutate(
            &p,
            &MutationIntent::SetSettings {
                settings: Box::new(AdvancedSettings {
                    app_log_level: Some(kasumi_core::state::LogLevel::Debug),
                    ..Default::default()
                }),
            },
        )
        .await
        .unwrap_err();

        let saved = crate::state::read_app_state(&p).await.unwrap();
        assert_eq!(
            saved.settings.app_log_level,
            Some(kasumi_core::state::LogLevel::Debug)
        );
        assert!(
            log::log_enabled!(target: "kasumi::lifecycle", log::Level::Debug),
            "the committed log level must reach the running logger"
        );
        assert!(!err.0.is_empty(), "the write error must still be returned");
        kasumi_log::reset_level();
        mark_log_level_test_body_ran();
    }

    #[tokio::test]
    async fn a_corrupt_restore_write_error_still_applies_committed_log_level_when_landed() {
        // The log level is applied through the process-wide filter, and every
        // persisted state change can move that filter via apply_app_log_level(), so a
        // same-process test can race the live-filter observation. Run this test in
        // its own process to keep the global logger state isolated.
        if std::env::var_os("KASUMI_LOG_LEVEL_TEST_CHILD").is_none() {
            run_log_level_test_in_child(
                "a_corrupt_restore_write_error_still_applies_committed_log_level_when_landed",
            );
            return;
        }
        let (p, _d) = TestPlatform::new();
        kasumi_log::init(&kasumi_log::LogConfig::default());
        mutate(
            &p,
            &MutationIntent::SetSettings {
                settings: Box::new(AdvancedSettings {
                    app_log_level: Some(kasumi_core::state::LogLevel::Error),
                    ..Default::default()
                }),
            },
        )
        .await
        .unwrap();
        kasumi_log::set_level(log::LevelFilter::Error);

        // Corrupt the pair so the replace takes the corrupt-recovery path.
        tokio::fs::write(&p.paths().app_state, b"{ corrupt")
            .await
            .unwrap();

        let mut incoming = default_app_state();
        incoming.settings.app_log_level = Some(kasumi_core::state::LogLevel::Debug);
        // 3 corrupt snapshots (app, profiles, receipt) + 3 stage syncs + 2 rename syncs +
        // 1 receipt write + 1 final drop_marker sync = 10; fail the last one.
        p.fail_next_sync_dir(9);
        let err = run_backup_import(&p, Box::new(incoming), ImportMode::Replace, "r-log")
            .await
            .unwrap_err();

        let saved = crate::state::try_read_app_state(&p)
            .await
            .expect("state should be readable")
            .expect("state should exist");
        assert_eq!(
            saved.settings.app_log_level,
            Some(kasumi_core::state::LogLevel::Debug)
        );
        assert!(
            log::log_enabled!(target: "kasumi::lifecycle", log::Level::Debug),
            "the committed log level must reach the running logger"
        );
        assert!(!err.0.is_empty(), "the write error must still be returned");
        kasumi_log::reset_level();
        mark_log_level_test_body_ran();
    }

    #[tokio::test]
    async fn a_standalone_identity_preview_needs_no_saved_state() {
        let (p, _d) = TestPlatform::new();
        let mut state = default_app_state();
        state.profiles = vec![vless()];
        crate::state::write_app_state(&p, &state).await.unwrap();
        tokio::fs::write(&p.paths().profiles, b"{ not json")
            .await
            .unwrap();
        let input = IdentityInput::default();
        let expected = crate::identity::resolve_request(&p, &input, None, &[])
            .await
            .view;

        // A supplied input with no subscription uses neither the saved settings nor a
        // subscription's metadata, so a damaged profile list must not block the preview.
        let Response::RequestIdentity(preview) = dispatch(
            &p,
            Command::ResolveRequestIdentity {
                sub_id: None,
                input: Some(Box::new(IdentityInput::default())),
            },
        )
        .await
        .unwrap() else {
            panic!("expected an identity preview")
        };
        assert_eq!(preview.headers.len(), expected.headers.len());

        // The stored settings still need a readable pair: that is a different question.
        assert!(
            dispatch(
                &p,
                Command::ResolveRequestIdentity {
                    sub_id: None,
                    input: None,
                }
            )
            .await
            .is_err()
        );
    }

    #[tokio::test]
    async fn an_invalid_backup_does_not_snapshot_the_record_it_never_replaces() {
        let (p, _d) = TestPlatform::new();
        crate::state::write_app_state(&p, &default_app_state())
            .await
            .unwrap();
        // A record this build cannot read: Replace would snapshot it before committing.
        tokio::fs::write(p.paths().app_state.with_extension("receipt"), b"{ not json")
            .await
            .unwrap();

        // A backup that does not validate — two profiles claiming one id — never lands.
        let mut incoming = default_app_state();
        let prof = vless();
        incoming.profiles = vec![prof.clone(), prof];
        incoming.active_id = Some(incoming.profiles[0].meta().id.clone());
        for _ in 0..2 {
            assert!(
                run_backup_import(&p, Box::new(incoming.clone()), ImportMode::Replace, "r1")
                    .await
                    .is_err()
            );
        }
        let snapshots: Vec<String> = std::fs::read_dir(&p.paths().data_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.contains("corrupt"))
            .collect();
        assert!(
            snapshots.is_empty(),
            "an invalid backup must not pile up snapshots: {snapshots:?}"
        );
    }

    #[tokio::test]
    async fn a_marker_that_cannot_be_read_does_not_make_a_restore_write_twice() {
        let (p, _d) = TestPlatform::new();
        let mut prof = vless();
        prof.meta_mut().id = "kept".into();
        let mut stored = default_app_state();
        stored.profiles = vec![prof];
        stored.active_id = Some("kept".into());
        stored.settings.local_socks_port = Some(10808);
        crate::state::write_app_state(&p, &stored).await.unwrap();

        // A previous attempt staged this restore and its marker is the only trace of it.
        let mut incoming = default_app_state();
        incoming.settings.local_socks_port = Some(10918);
        let commit = crate::state::CommitIntent::new(
            crate::state::sha256(b"import-backup\0Replace\0r1"),
            "r1",
        );
        crate::state::stage_with_intent(&p, &stored, Some(&commit), false)
            .await
            .unwrap();

        // One marker read fails: that first recovery cannot happen, and the record is not
        // written yet. The read that follows retries, finishes the commit and persists the
        // record — so this restore already landed and must not be written a second time
        // (over what the recovery just installed).
        p.fail_state_file_read("app-state.commit");
        let retried = run_backup_import(&p, Box::new(incoming), ImportMode::Replace, "r1")
            .await
            .unwrap();
        assert_eq!(retried.active_id.as_deref(), Some("kept"));
        assert_eq!(retried.settings.local_socks_port, Some(10808));
        let corrupt: Vec<String> = std::fs::read_dir(&p.paths().data_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.contains("corrupt"))
            .collect();
        assert!(
            corrupt.is_empty(),
            "a retryable marker read must not make the restore repair over the pair: {corrupt:?}"
        );
    }

    #[tokio::test]
    async fn a_transient_read_failure_cannot_make_a_restore_overwrite_an_edit() {
        let (p, _d) = TestPlatform::new();
        let mut prof = vless();
        prof.meta_mut().id = "kept".into();
        let mut stored = default_app_state();
        stored.profiles = vec![prof];
        stored.active_id = Some("kept".into());
        stored.settings.local_socks_port = Some(10808);
        crate::state::write_app_state(&p, &stored).await.unwrap();

        let mut incoming = default_app_state();
        incoming.settings.local_socks_port = Some(10918);
        run_backup_import(&p, Box::new(incoming.clone()), ImportMode::Replace, "r1")
            .await
            .unwrap();
        // A later edit switches back to the profile the restore deselected.
        mutate(
            &p,
            &MutationIntent::SetActive {
                id: Some("kept".into()),
            },
        )
        .await
        .unwrap();
        let before = crate::state::try_read_app_state(&p).await.unwrap().unwrap();

        // Two reads fail without saying anything about the files: the record check is
        // inconclusive and the pair read fails. Repairing over that would restore from
        // defaults and wipe the switch that landed in between.
        p.fail_state_file_read("profiles.json");
        p.fail_state_file_read("profiles.json");
        match run_backup_import(&p, Box::new(incoming), ImportMode::Replace, "r1").await {
            // The next read answered: the record decides, and it says this restore is
            // already on disk, so the retry gets that state.
            Ok(retried) => assert_eq!(retried, before, "the retry answers with what is saved"),
            // Still unconfirmed: a retryable refusal, never a repair over the pair.
            Err(e) => assert!(e.0.contains("cannot be read"), "{e:?}"),
        }
        let after = crate::state::try_read_app_state(&p).await.unwrap().unwrap();
        assert_eq!(
            after, before,
            "the saved pair must be left exactly as it was"
        );
    }

    #[tokio::test]
    async fn a_corrupt_state_replace_restore_records_its_request() {
        let (p, _d) = TestPlatform::new();
        // Nothing readable to restore over: the replace goes through corrupt recovery.
        tokio::fs::write(&p.paths().app_state, b"{ not json")
            .await
            .unwrap();

        let mut incoming = default_app_state();
        incoming.settings.local_socks_port = Some(10919);
        // The restore installs both files but cannot drop its marker, so its record is
        // the only thing standing between a retry and a second import.
        p.fail_state_file_removal("app-state.commit");
        assert!(
            run_backup_import(&p, Box::new(incoming.clone()), ImportMode::Replace, "r-c")
                .await
                .is_err()
        );
        let commit = crate::state::CommitIntent::new(
            crate::state::sha256(b"import-backup\0Replace\0r-c"),
            "r-c",
        );
        assert!(
            matches!(
                crate::state::matches_commit_receipt(&p, &commit).await,
                crate::state::ReceiptMatch::Applied
            ),
            "the corrupt-state replace has to record the request it was asked for"
        );

        // A later edit is what the retry has to preserve.
        let changed = mutate(
            &p,
            &MutationIntent::SetSettings {
                settings: Box::new(AdvancedSettings {
                    local_socks_port: Some(10920),
                    ..Default::default()
                }),
            },
        )
        .await
        .unwrap();
        assert_eq!(changed.settings.local_socks_port, Some(10920));

        let retried = run_backup_import(&p, Box::new(incoming), ImportMode::Replace, "r-c")
            .await
            .unwrap();
        assert_eq!(retried.settings.local_socks_port, Some(10920));
        assert!(!p.paths().app_state.with_extension("commit").exists());
    }

    #[tokio::test]
    async fn replace_restore_is_not_written_twice_when_recovery_lands_during_a_retryable_read() {
        let (p, _d) = TestPlatform::new();
        mutate(
            &p,
            &MutationIntent::AddGroup {
                id: "g-a".into(),
                name: "A".into(),
                sub_id: None,
            },
        )
        .await
        .unwrap();

        let incoming = Box::new(default_app_state());
        let intent = MutationIntent::ImportBackup {
            incoming: incoming.clone(),
            mode: ImportMode::Replace,
        };
        let commit = crate::state::CommitIntent::new(
            crate::state::sha256(b"import-backup\0Replace\0req-restore"),
            "req-restore",
        );
        let prev = crate::state::try_read_app_state(&p).await.unwrap().unwrap();
        let mut next = prepare_mutation(&p, &prev, &intent).unwrap();
        crate::state_mw::default_chain().run(&prev, &mut next);
        crate::state::stage_with_intent(&p, &next, Some(&commit), false)
            .await
            .unwrap();

        // The first recovery cannot read the marker, so line 1105 records nothing. The
        // read loop's first attempt completes the staged restore and writes its receipt,
        // but the strict read after it fails; the second succeeds with no recovery
        // metadata. The receipt on disk must stop the second write.
        p.fail_state_file_read("app-state.commit");
        p.fail_state_file_read_after("app-state.json", 2);
        p.fail_file_flush_after(1);

        let restored = run_backup_import(&p, incoming, ImportMode::Replace, "req-restore")
            .await
            .unwrap();
        assert!(!p.paths().app_state.with_extension("commit").exists());
        assert!(matches_commit_receipt_of(&p, &intent, "req-restore").await);
        assert!(
            !restored.groups.iter().any(|g| g.id == "g-a"),
            "the restore returned the backup, not the pre-restore state"
        );
    }

    /// Whether `intent`, sent by `request`, is recorded as already applied.
    async fn matches_commit_receipt_of(
        p: &TestPlatform,
        intent: &MutationIntent,
        request: &str,
    ) -> bool {
        let sha = match intent {
            MutationIntent::ImportBackup { mode, .. } => {
                crate::state::sha256(format!("import-backup\0{mode:?}\0{request}").as_bytes())
            }
            _ => crate::state::sha256(&serde_json::to_vec(intent).unwrap()),
        };
        matches!(
            crate::state::matches_commit_receipt(p, &crate::state::CommitIntent::new(sha, request))
                .await,
            crate::state::ReceiptMatch::Applied
        )
    }

    /// Put every retry record past the window, as if the time it covers had passed
    /// without a client coming back for it.
    async fn expire_retry_records(p: &TestPlatform) {
        let path = p.paths().app_state.with_extension("receipt");
        let mut doc: serde_json::Value =
            serde_json::from_slice(&tokio::fs::read(&path).await.unwrap()).unwrap();
        match doc.get_mut("entries").and_then(|e| e.as_array_mut()) {
            Some(entries) => {
                for entry in entries {
                    entry["at"] = serde_json::json!(1);
                }
            }
            None => {
                doc["at"] = serde_json::json!(1);
            }
        }
        tokio::fs::write(&path, serde_json::to_vec(&doc).unwrap())
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn the_stored_log_cap_applies_without_the_profile_list() {
        let (p, _d) = TestPlatform::new();
        let mut state = default_app_state();
        state.settings.log_rotate_max_kb = 1024;
        crate::state::write_app_state(&p, &state).await.unwrap();
        tokio::fs::write(&p.paths().profiles, b"{ not json")
            .await
            .unwrap();

        // Bigger than the built-in default, inside the cap the settings asked for.
        let log = p.paths().log(LogTarget::Daemon);
        let body = "x".repeat(700 * 1024);
        tokio::fs::write(&log, &body).await.unwrap();

        dispatch(&p, Command::RotateLogs { max_kb: None })
            .await
            .unwrap();
        assert_eq!(
            tokio::fs::read(&log).await.unwrap().len(),
            body.len(),
            "the stored cap is the user's: it applies while the log fits under it"
        );

        // A log bigger than the stored cap is cut to it, even though the profile list —
        // which this command has no use for — is damaged.
        let big = "y".repeat(2 * 1024 * 1024);
        tokio::fs::write(&log, &big).await.unwrap();
        dispatch(&p, Command::RotateLogs { max_kb: None })
            .await
            .unwrap();
        let trimmed = tokio::fs::read(&log).await.unwrap().len();
        assert!(
            trimmed <= 1024 * 1024,
            "the stored cap must trim without reading the profile list: {trimmed}"
        );

        // An explicit cap is the caller's and still applies.
        let before_override = tokio::fs::read(&log).await.unwrap().len();
        assert!(
            before_override > 64 * 1024,
            "the 1024 KiB trim must leave a file larger than the 64 KiB override: {before_override}"
        );
        dispatch(&p, Command::RotateLogs { max_kb: Some(64) })
            .await
            .unwrap();
        let after_override = tokio::fs::read(&log).await.unwrap().len();
        assert!(
            after_override <= 64 * 1024,
            "an explicit cap must trim to that cap, not the stored one: {after_override}"
        );
    }

    #[derive(Debug, PartialEq, Eq)]
    enum PathSnapshot {
        Missing,
        File(Vec<u8>),
        Dir,
        Unreadable,
    }

    async fn snapshot_path(path: &Path) -> PathSnapshot {
        match tokio::fs::symlink_metadata(path).await {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => PathSnapshot::Missing,
            Err(_) => PathSnapshot::Unreadable,
            Ok(meta) if meta.is_dir() => PathSnapshot::Dir,
            Ok(_) => match tokio::fs::read(path).await {
                Ok(bytes) => PathSnapshot::File(bytes),
                Err(_) => PathSnapshot::Unreadable,
            },
        }
    }

    /// Both state files as they are on disk, distinguishing missing from directories
    /// and unreadable files.
    async fn snapshot(p: &TestPlatform) -> (PathSnapshot, PathSnapshot) {
        (
            snapshot_path(&p.paths().app_state).await,
            snapshot_path(&p.paths().profiles).await,
        )
    }
}
