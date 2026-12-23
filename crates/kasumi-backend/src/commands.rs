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
use kasumi_core::core_config::{
    CoreConfig, build_core_config_for_group, build_core_config_for_state, resolve_core_resolutions,
};
use kasumi_core::data_path_plan::AppRouting;
use kasumi_core::enums::CoreEngine;
use kasumi_core::import_input::{ResolvedImport, resolve_import_text, withhold_unavailable};
use kasumi_core::mutate::{Backup, ImportMode, MutationIntent};
use kasumi_core::profile::{
    Profile, ProfileFieldIssue, Protocol, switch_protocol, validate_profile,
};
use kasumi_core::proxy_group::ActiveTarget;
use kasumi_core::request_identity::{IdentityInput, ResolvedIdentity};
use kasumi_core::route::{
    BlockCatchAllReport, Route, RouteAssignment, RoutePackage, RouteSharePayload, RuleBlock,
    analyze_rule_block, build_route_share, parse_route_package, parse_routing_rules_json,
    resolve_route_assignments,
};
use kasumi_core::share::export_share_link;
use kasumi_core::singbox_config::{apply_singbox_cache_file, matches_every_connection};
use kasumi_core::state::{
    AdvancedSettings, AppState, DEFAULT_LOG_ROTATE_KB, PortCollision, RoutingRule, StateReadError,
    StateReadErrorCode, default_app_state,
};

pub use crate::tls_probe::TlsCertInfo;
use kasumi_core::sub_policy::safe_provider_link;
use kasumi_log::{ks_debug, ks_warn};

use crate::targets::{STATE as STATE_AREA, SUB as SUB_AREA, SYS as AREA};

use crate::fs::{list_names, read_text, write_text};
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

/// Bad input or a failed operation; transports send it as `{ code, message }` so the
/// caller can branch on the code and show the message.
#[derive(Debug, Clone, Serialize, Deserialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub struct CommandError {
    pub code: CommandErrorCode,
    pub message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub enum CommandErrorCode {
    StateUnreadable,
    StateSchemaTooNew,
    RevisionConflict,
    /// The subscription was repointed while its update was in flight: the fetched
    /// batch (or its error) belongs to the old source, so nothing was applied.
    /// Callers must not record it against the replacement subscription.
    Superseded,
    /// The fetch failed and its error could not be saved either. Distinct from
    /// Superseded: the caller shows the fetch failure but must not record it
    /// against the subscription by id.
    ErrorSaveFailed,
    OutcomeUnknown,
    /// The write was definitively rejected before anything committed
    /// (validation or a pre-commit failure on a conditional write):
    /// nothing was applied, and the message says why.
    Rejected,
}

impl fmt::Display for CommandErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            CommandErrorCode::StateUnreadable => "state-unreadable",
            CommandErrorCode::StateSchemaTooNew => "state-schema-too-new",
            CommandErrorCode::RevisionConflict => "revision-conflict",
            CommandErrorCode::Superseded => "superseded",
            CommandErrorCode::ErrorSaveFailed => "error-save-failed",
            CommandErrorCode::OutcomeUnknown => "outcome-unknown",
            CommandErrorCode::Rejected => "rejected",
        };
        write!(f, "{name}")
    }
}

impl fmt::Display for CommandError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({})", self.message, self.code)
    }
}

impl std::error::Error for CommandError {}

/// A generic failure with no more specific code: the operation's own error, not a
/// state or conflict classification.
pub fn err(msg: impl Into<String>) -> CommandError {
    CommandError {
        code: CommandErrorCode::OutcomeUnknown,
        message: msg.into(),
    }
}

impl CommandError {
    /// The stored state is from a build that writes a schema this one does not read.
    pub fn state_schema_too_new(message: impl Into<String>) -> Self {
        Self {
            code: CommandErrorCode::StateSchemaTooNew,
            message: message.into(),
        }
    }

    /// The caller's named snapshot no longer describes the persisted state:
    /// nothing was executed, and the caller must re-read before retrying.
    pub fn revision_conflict(expected: u64, actual: u64) -> Self {
        Self {
            code: CommandErrorCode::RevisionConflict,
            message: format!(
                "state changed concurrently (expected revision {expected}, found {actual})"
            ),
        }
    }

    /// A definitive pre-commit rejection: validation failed or the commit
    /// never started, so nothing was applied and the message is the reason.
    pub fn rejected(message: impl Into<String>) -> Self {
        Self {
            code: CommandErrorCode::Rejected,
            message: message.into(),
        }
    }

    /// The named snapshot no longer contains this member: the group, its
    /// membership or the profile changed after the caller resolved it.
    pub fn diagnostic_scope_stale(group_id: &str, profile_id: &str, revision: u64) -> Self {
        Self {
            code: CommandErrorCode::RevisionConflict,
            message: format!(
                "profile {profile_id} is no longer a member of proxy group {group_id} at revision {revision}"
            ),
        }
    }
}

/// Map a persisted-state read failure onto the command error code that reaches the
/// transport. A too-new schema keeps its own code so the UI can tell the user to
/// update the app; every other read failure is the generic state failure.
pub(crate) fn state_error(e: StateReadError) -> CommandError {
    let code = match e.code {
        StateReadErrorCode::SchemaTooNew => CommandErrorCode::StateSchemaTooNew,
        _ => CommandErrorCode::StateUnreadable,
    };
    CommandError {
        code,
        message: e.message,
    }
}

/// The stored profiles, read from the persisted state document (envelope or
/// legacy pair). Empty when nothing is stored yet.
async fn stored_profiles(platform: &dyn Platform) -> Result<Vec<Profile>, CommandError> {
    Ok(crate::state::try_read_app_state(platform)
        .await
        .map_err(state_error)?
        .map(|s| s.profiles)
        .unwrap_or_default())
}

/// The profile id a stored group member may be probed under, if any: a
/// withdrawn or preserved anchor and a profile the group engine excludes are
/// not eligible for group-scoped diagnostics.
fn diagnostic_profile_id<'a>(
    resolved: &'a kasumi_core::proxy_group::ResolvedProxyGroupMembers,
    member: &'a kasumi_core::proxy_group::ProxyGroupMember,
) -> Option<&'a str> {
    if member.withdrawn || member.preserved {
        return None;
    }
    let id = member.profile_id.as_deref()?;
    (!resolved.excluded.iter().any(|e| e.profile_id == id)).then_some(id)
}

/// The authoritative scope check, over one exact state snapshot: the revision
/// must match and `profile_id` must still resolve as an available member of the
/// named group. Shared by the early command check and by every probe, which
/// runs it against the same `Loaded` snapshot it builds its test core from.
pub(crate) fn check_diagnostic_scope(
    scope: &DiagnosticScopeInput,
    revision: u64,
    state: &AppState,
    profile_id: &str,
) -> Result<(), CommandError> {
    if revision != scope.expected_revision {
        return Err(CommandError::revision_conflict(
            scope.expected_revision,
            revision,
        ));
    }
    let group = state
        .proxy_groups
        .iter()
        .find(|g| g.id == scope.group_id)
        .ok_or_else(|| {
            CommandError::diagnostic_scope_stale(&scope.group_id, profile_id, revision)
        })?;
    let resolved =
        kasumi_core::proxy_group::resolve_proxy_group_members(state, group).map_err(err)?;
    let is_member = resolved
        .members
        .iter()
        .any(|m| diagnostic_profile_id(&resolved, m) == Some(profile_id));
    if !is_member {
        return Err(CommandError::diagnostic_scope_stale(
            &scope.group_id,
            profile_id,
            revision,
        ));
    }
    Ok(())
}

/// Read the current persisted snapshot and check a named diagnostic scope against
/// it. Used at the command boundary, after each probe, and by the mock's parity path:
/// a stale revision or a removed member is a typed conflict.
pub(crate) async fn validate_diagnostic_scope(
    platform: &dyn Platform,
    scope: &DiagnosticScopeInput,
    profile_id: &str,
) -> Result<(), CommandError> {
    let snapshot = crate::state::try_read_state_snapshot(platform)
        .await
        .map_err(state_error)?
        .ok_or_else(|| err("no saved state"))?;
    check_diagnostic_scope(scope, snapshot.revision, &snapshot.state, profile_id)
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
    Mutate {
        intent: Box<MutationIntent>,
    },
    /// Like `Mutate`, but only against the snapshot at `expected_revision`: the
    /// read and the commit are both checked against it, so a concurrent writer
    /// (in this process or another) makes the command fail with
    /// `RevisionConflict` instead of the intent being re-derived on newer state.
    /// The caller re-reads and decides; nothing is replayed.
    #[serde(rename_all = "camelCase")]
    MutateAtRevision {
        expected_revision: u64,
        intent: Box<MutationIntent>,
    },
    /// Restore a backup of any past schema: read as a [`Backup`] (migrated, with
    /// the profiles that still don't fit left out and counted), then applied as an
    /// `ImportBackup` intent. Routed through the `Service` like `Mutate`.
    ImportBackup {
        #[specta(type = Box<AppState>)]
        backup: Box<Backup>,
        mode: ImportMode,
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
        /// Stored profile ids of the exporting state: export destinations
        /// resolve with the same stored-profile precedence as runtime
        /// routing, so a legacy-only destination naming one of these
        /// profiles exports as that profile, not as the special/group it
        /// resembles.
        profile_ids: Vec<String>,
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
    /// Resolve one proxy group's membership against the state the caller
    /// supplies (which may carry an unsaved draft group): the same pure
    /// domain resolution the WASM/mock path runs.
    #[serde(rename_all = "camelCase")]
    ResolveProxyGroupMembers {
        state: Box<AppState>,
        group_id: String,
    },
    /// Every unresolved/invalid proxy-group reference in the supplied state.
    #[serde(rename_all = "camelCase")]
    ValidateProxyGroups {
        state: Box<AppState>,
    },
    /// Freeze the members a proxy-group diagnostic may test, checked against
    /// the persisted state at `expected_revision`. A stale revision is a typed
    /// `revisionConflict` and nothing is probed; the reply is the only member
    /// list the subsequent per-profile tests may use.
    #[serde(rename_all = "camelCase")]
    DiagnosticScope {
        group_id: String,
        expected_revision: u64,
    },
    #[serde(rename_all = "camelCase")]
    Ping {
        profile_id: String,
        /// The named snapshot this probe belongs to, when it came from a group
        /// diagnostic. Re-checked immediately before the test core starts.
        #[serde(default)]
        scope: Option<DiagnosticScopeInput>,
    },
    // No port: the daemon leases its own per test and bounds concurrency itself, so
    // a caller just fires one of these per profile (solo or batch — batch is simply
    // many of them) and can keep adding more while others run.
    #[serde(rename_all = "camelCase")]
    RealPing {
        profile_id: String,
        #[serde(default)]
        scope: Option<DiagnosticScopeInput>,
    },
    #[serde(rename_all = "camelCase")]
    SpeedTest {
        profile_id: String,
        #[serde(default)]
        scope: Option<DiagnosticScopeInput>,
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
    State(Box<StateReply>),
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
    BackupRestored(Box<BackupRestoredReply>),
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
    /// One proxy group's resolved membership (members, exclusions, truncation).
    ProxyGroupMembers(Box<kasumi_core::proxy_group::ResolvedProxyGroupMembers>),
    /// A validated diagnostic snapshot for one proxy group.
    DiagnosticScope(Box<DiagnosticScopeReply>),
    /// Unresolved/invalid proxy-group references, in the domain's wording.
    ProxyGroupErrors(Vec<String>),
}

pub use kasumi_core::contract::{
    BackupRestored, ReadinessIssue, ReadinessReport, StateReply, SubOwnershipInfo,
};

/// A backup restore as the backend reports it: the pure restore result
/// (`BackupRestored`) beside the StateStore revision it was committed at.
/// The revision is backend persistence metadata added once at this boundary
/// — the pure core/wasm result carries none.
#[derive(Debug, Clone, Serialize, Deserialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub struct BackupRestoredReply {
    pub state: AppState,
    pub skipped_profiles: u32,
    pub revision: u64,
}

/// A named diagnostic snapshot: the revision it was validated at and the exact
/// member profile ids a proxy-group test may probe. `unavailable_members`
/// counts resolved members without a testable profile, so the UI can say why
/// they are skipped instead of silently testing fewer targets.
#[derive(Debug, Clone, Serialize, Deserialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub struct DiagnosticScopeReply {
    pub group_id: String,
    pub revision: u64,
    pub member_profile_ids: Vec<String>,
    pub unavailable_members: u32,
}

/// The named snapshot a group diagnostic belongs to, carried into every probe
/// it dispatches: the proxy group and the state revision its member list was
/// validated at. A probe re-checks both before starting a test core.
#[derive(Debug, Clone, Serialize, Deserialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub struct DiagnosticScopeInput {
    pub group_id: String,
    pub expected_revision: u64,
}

/// Re-export path traversal / quoting tricks rejection in asset filenames.
pub(crate) use kasumi_core::asset::safe_filename;

/// Names of files in `dir` ending in `suffix`, alphabetically. Missing dir → empty.
async fn list_dir(platform: &dyn Platform, dir: &Path, suffix: &str) -> Vec<String> {
    let mut out: Vec<String> = list_names(platform, dir)
        .await
        .into_iter()
        .filter(|name| name.ends_with(suffix))
        .collect();
    out.sort();
    out
}

/// Build the launch config for a typed root from a state snapshot, then let
/// the platform apply any OS-specific tweaks. The server-side replacement for
/// the UI building config. Every root goes through the state-aware core
/// builder, so the reachable proxy groups compile exactly as a start would
/// compile them — a profile root whose rules target a group included — while
/// a state without groups builds identically to the profile-only path. The
/// returned plan names its root (typed `activeTarget` projection, plus the
/// legacy profile id for a profile root).
pub(crate) fn build_root_config(
    platform: &dyn Platform,
    state: &AppState,
    root: &ActiveTarget,
) -> Result<CoreConfig, CommandError> {
    let paths = platform.paths();
    let profiles = &state.profiles;
    let unavailable = platform.unavailable_protocols();
    match root {
        ActiveTarget::Profile { id } => {
            let profile = profiles
                .iter()
                .find(|p| p.meta().id == id.as_str())
                .ok_or_else(|| err(format!("profile not found: {id}")))?;
            kasumi_core::readiness::refuse_unavailable(profile, profiles, unavailable)
                .map_err(err)?;
        }
        ActiveTarget::ProxyGroup { .. } => {}
    }
    // Both roots dial through every reachable group member — a group root's
    // own members, or the groups a profile root's rules target: refuse an
    // unavailable member protocol (and its chain hops) at build time rather
    // than as a core that dies on startup. Unreachable groups are not
    // compiled, so their members are never consulted.
    if !unavailable.is_empty() {
        let (profile_override, forced_group) = match root {
            ActiveTarget::Profile { id } => (Some(id.as_str()), None),
            ActiveTarget::ProxyGroup { id } => (None, Some(id.as_str())),
        };
        let members = kasumi_core::core_config::reachable_group_member_profiles(
            state,
            profile_override,
            forced_group,
        )
        .map_err(err)?;
        for member in &members {
            kasumi_core::readiness::refuse_unavailable(member, profiles, unavailable)
                .map_err(err)?;
        }
    }
    let srs_dir = paths.srs_dir.to_str().unwrap_or("");
    let host = platform.host_traits();
    // The plan normalizes the proxy mode for the host, so a non-tun mode restored
    // from a desktop backup still builds the tun an Android data path needs.
    let mut built = match root {
        ActiveTarget::Profile { id } => {
            build_core_config_for_state(state, Some(id.as_str()), srs_dir, host)
        }
        ActiveTarget::ProxyGroup { id } => build_core_config_for_group(state, id, srs_dir, host),
    }
    .map_err(err)?;
    tune_built_config(platform, &state.settings, built.engine(), &mut built.config);
    built.plan = built.plan.for_root(root.clone());
    Ok(built)
}

/// [`build_root_config`] for a named profile root (config dump, diagnostics).
pub(crate) fn build_profile_config(
    platform: &dyn Platform,
    state: &AppState,
    id: &str,
) -> Result<CoreConfig, CommandError> {
    build_root_config(platform, state, &ActiveTarget::profile(id))
}

fn tune_built_config(
    platform: &dyn Platform,
    settings: &AdvancedSettings,
    engine: CoreEngine,
    config: &mut serde_json::Value,
) {
    if engine == CoreEngine::SingBox {
        apply_singbox_cache_file(
            config,
            &platform.paths().singbox_cache().to_string_lossy(),
            settings,
        );
    }
    if platform.host_traits().app_routing == AppRouting::PerProcess {
        // Desktop: the per-app filter matches programs by executable (Android
        // routes its uid entries in the platform instead).
        kasumi_core::app_process::apply_process_filter(engine, settings, config);
    }
    platform.tune_config(engine, config);
}

/// Unified startup readiness check for a profile under current settings and routes.
pub(crate) async fn check_readiness(
    platform: &dyn Platform,
    profile_id: Option<&str>,
) -> Result<ReadinessReport, CommandError> {
    let state = crate::state::try_read_app_state(platform)
        .await
        .map_err(state_error)?
        .unwrap_or_else(default_app_state);
    let srs_dir = platform.paths().srs_dir.to_str().unwrap_or("");
    let mut has_asset = |f| platform.has_asset(f);
    kasumi_core::readiness::check_readiness_with_async(
        &state,
        profile_id,
        platform.host_traits(),
        platform.unavailable_protocols(),
        srs_dir,
        |engine, config| tune_built_config(platform, &state.settings, engine, config),
        Some(&mut has_asset),
    )
    .await
    .map_err(err)
}

/// Run one command against `platform`, returning its typed reply.
pub async fn dispatch(
    platform: &dyn Platform,
    state_write: &crate::state::StateWriteLock,
    cmd: Command,
) -> Result<Response, CommandError> {
    let paths = platform.paths();
    match cmd {
        Command::ReadState => {
            // The single read path: the full canonical state — profiles merged in,
            // schema-migrated and normalized — so the UI renders it as-is (no
            // client-side merge/normalize, mirroring the single Mutate write path).
            let snapshot = crate::state::try_read_state_snapshot(platform)
                .await
                .map_err(state_error)?;
            let reply = match snapshot {
                Some(s) => StateReply {
                    revision: s.revision,
                    proxy_groups: Vec::new(),
                    state: s.state,
                },
                None => StateReply {
                    revision: 0,
                    proxy_groups: Vec::new(),
                    state: default_app_state(),
                },
            };
            Ok(Response::State(Box::new(reply)))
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

        Command::ListAssets => Ok(Response::Assets(
            list_dir(platform, &paths.dat_dir, ".dat").await,
        )),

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
            let Some(txt) = read_text(platform, &path).await else {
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
                let _ = write_text(platform, paths.log(target), "").await;
            }
            // The in-memory tail is part of what the viewer shows, so clearing the
            // files has to clear it too — or the user clears and still sees records.
            kasumi_log::buffer::clear();
            Ok(Response::Ok)
        }

        Command::RotateLogs { max_kb } => {
            // Settings-only reader with a declared fallback: an unreadable document
            // rotates by the default cap rather than not at all — a log that only grows
            // is the worse failure, and nothing here is a security or routing policy.
            let default_kb = match crate::state::try_read_state_shell_on(platform).await {
                Ok(state) => state.map(|s| s.settings.log_rotate_max_kb),
                Err(e) => {
                    ks_debug!(STATE_AREA, "rotating by the default cap: {e}");
                    None
                }
            }
            .unwrap_or(DEFAULT_LOG_ROTATE_KB);
            let kb = max_kb
                .map(i64::from)
                .filter(|&v| v > 0)
                .unwrap_or(default_kb);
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
                        ks_warn!(AREA, "could not trim {}: {e}", path.display());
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
            let state = match crate::state::try_read_state_shell_on(platform).await {
                Ok(state) => (state, None),
                Err(e) => {
                    ks_warn!(STATE_AREA, "status without the saved state: {e}");
                    (None, Some(e))
                }
            };
            let running_id = if service.engine.is_some() {
                platform.running_profile_id().await
            } else {
                None
            };
            let running_target = if service.engine.is_some() {
                platform.running_root().await
            } else {
                None
            };
            // No `Service` here (the one-shot CLI path): the core label, the pending
            // flag and the probe verdict live in the daemon, which answered the `status`
            // itself whenever it is up.
            Ok(Response::Status(Box::new(ServiceStatus {
                service,
                active_id: state.0.and_then(|s| s.active_id),
                running_id,
                running_target,
                core: String::new(),
                pending_restart: false,
                latency_ms: None,
                latency_checked_at_ms: None,
                state_error: state.1,
                proxy_groups: Vec::new(),
            })))
        }

        Command::WsInfo => Ok(Response::WsInfo(read_json(platform, &paths.ws_info).await)),

        Command::DumpConfig { profile_id } => {
            let state = crate::state::try_read_app_state(platform)
                .await
                .map_err(state_error)?
                .ok_or_else(|| err("app-state not found"))?;
            let built = build_profile_config(platform, &state, &profile_id)?;
            let text =
                serde_json::to_string_pretty(&built.config).map_err(|e| err(e.to_string()))?;
            Ok(Response::Text(text))
        }

        Command::TestLog { profile_id, kind } => Ok(Response::Text(
            platform.read_test_log(&profile_id, kind).await,
        )),

        Command::ParseShareLinks { text, group_id } => {
            let profiles = kasumi_core::share::parse_share_links_available(
                &text,
                group_id.as_deref(),
                platform.unavailable_protocols(),
            );
            Ok(Response::Profiles(profiles))
        }

        Command::ResolveImportInput { text } => {
            let mut resolved = resolve_import_text(&text);
            withhold_unavailable(&mut resolved, platform.unavailable_protocols());
            Ok(Response::ImportInput(Box::new(resolved)))
        }

        Command::RevealSubscriptionUrl { url } => {
            let plain = kasumi_core::import_input::reveal_subscription_url(&url).map_err(err)?;
            Ok(Response::Text(plain))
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

        Command::BuildRouteShare {
            route,
            blocks,
            profile_ids,
        } => {
            let profile_ids: std::collections::HashSet<String> = profile_ids.into_iter().collect();
            let share = build_route_share(&route, &blocks, &profile_ids);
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
            let state = crate::state::try_read_app_state(platform)
                .await
                .map_err(state_error)?
                .unwrap_or_else(default_app_state);
            let sub = sub_id
                .as_deref()
                .and_then(|id| state.subscriptions.iter().find(|s| s.id == id));
            let stored = match sub {
                Some(s) => match crate::sub_meta::read_all(platform).await {
                    Ok(mut all) => all.remove(&s.id),
                    Err(e) => {
                        ks_warn!(SUB_AREA, "request identity: cannot read sub-meta.json: {e}");
                        None
                    }
                },
                None => None,
            };
            let plan = kasumi_core::request_identity::plan_request_identity(
                &state,
                sub_id.as_deref(),
                input.map(|i| *i),
                stored.as_ref().map(|s| &s.meta),
                stored.as_ref().map(|s| s.source_url.as_str()),
            );
            let resolved =
                crate::identity::resolve_request(platform, &plan.input, plan.meta, &plan.consented)
                    .await;
            Ok(Response::RequestIdentity(Box::new(resolved.view)))
        }

        Command::ChainCandidates { profile } => {
            let profiles = stored_profiles(platform).await?;
            Ok(Response::ProfileIds(chain_candidates(&profile, &profiles)))
        }

        Command::ChainConflicts { profile } => {
            let profiles = stored_profiles(platform).await?;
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
                .map_err(state_error)?
                .unwrap_or_else(default_app_state);
            Ok(Response::RouteAssignments(resolve_route_assignments(
                &state,
            )))
        }

        Command::SubOwnership { sub_id } => {
            let state = crate::state::try_read_app_state(platform)
                .await
                .map_err(state_error)?
                .unwrap_or_else(default_app_state);
            Ok(Response::SubOwnership(
                kasumi_core::mutate::sub_ownership_info(&state, &sub_id),
            ))
        }

        Command::ResolveProxyGroupMembers { state, group_id } => {
            let group = state
                .proxy_groups
                .iter()
                .find(|g| g.id == group_id)
                .ok_or_else(|| err(format!("proxy group not found: {group_id}")))?
                .clone();
            Ok(Response::ProxyGroupMembers(Box::new(
                kasumi_core::proxy_group::resolve_proxy_group_members(&state, &group)
                    .map_err(err)?,
            )))
        }

        Command::ValidateProxyGroups { state } => Ok(Response::ProxyGroupErrors(
            kasumi_core::proxy_group::proxy_group_target_errors(&state),
        )),

        // The caller resolved members at `expected_revision`; freeze that
        // answer against the persisted state before any probe runs. A stale
        // revision or a changed membership is answered here, never by probing
        // profiles the current state no longer offers.
        Command::DiagnosticScope {
            group_id,
            expected_revision,
        } => {
            let snapshot = crate::state::try_read_state_snapshot(platform)
                .await
                .map_err(state_error)?
                .ok_or_else(|| err("no saved state"))?;
            if snapshot.revision != expected_revision {
                return Err(CommandError::revision_conflict(
                    expected_revision,
                    snapshot.revision,
                ));
            }
            let state = snapshot.state;
            let group = state
                .proxy_groups
                .iter()
                .find(|g| g.id == group_id)
                .ok_or_else(|| err(format!("proxy group not found: {group_id}")))?;
            let resolved = kasumi_core::proxy_group::resolve_proxy_group_members(&state, group)
                .map_err(err)?;
            let mut member_profile_ids: Vec<String> = Vec::new();
            let mut unavailable_members = 0u32;
            for member in &resolved.members {
                let Some(profile_id) = diagnostic_profile_id(&resolved, member) else {
                    unavailable_members += 1;
                    continue;
                };
                if !member_profile_ids.contains(&profile_id.to_string()) {
                    member_profile_ids.push(profile_id.to_string());
                }
            }
            Ok(Response::DiagnosticScope(Box::new(DiagnosticScopeReply {
                group_id,
                revision: snapshot.revision,
                member_profile_ids,
                unavailable_members,
            })))
        }

        Command::ResolveCores { profiles } => {
            // The shell supplies settings. Stored profiles are walked only
            // when a draft actually has a `via` chain to resolve; a draft
            // without one resolves on its own, so no full read runs for it.
            // The given profiles may be unsaved drafts: they stand in for
            // their stored copies while the chains are walked.
            let settings = crate::state::try_read_state_shell_on(platform)
                .await
                .map_err(state_error)?
                .map(|s| s.settings)
                .unwrap_or_default();
            let stored = if profiles.iter().any(|p| p.meta().via.is_some()) {
                stored_profiles(platform).await?
            } else {
                Vec::new()
            };
            Ok(Response::CoreResolutions(resolve_core_resolutions(
                &profiles, &stored, &settings,
            )))
        }

        Command::Ping { profile_id, scope } => {
            if let Some(scope) = scope.as_ref() {
                validate_diagnostic_scope(platform, scope, &profile_id).await?;
            }
            crate::jobs::run_ping_scoped(platform, state_write, &profile_id, scope.as_ref())
                .await
                .map(Response::Ping)
        }
        // A test-core start failure surfaces as a WS error (ok:false); `Ok(None)`
        // still means "core ran, server unreachable" — a normal no-result.
        Command::RealPing { profile_id, scope } => {
            if let Some(scope) = scope.as_ref() {
                validate_diagnostic_scope(platform, scope, &profile_id).await?;
            }
            crate::jobs::run_real_ping_scoped(platform, state_write, &profile_id, scope.as_ref())
                .await
                .map(Response::Ping)
        }
        Command::SpeedTest { profile_id, scope } => {
            if let Some(scope) = scope.as_ref() {
                validate_diagnostic_scope(platform, scope, &profile_id).await?;
            }
            crate::jobs::run_speed_test_scoped(platform, state_write, &profile_id, scope.as_ref())
                .await
                .map(Response::Speed)
        }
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
        | Command::MutateAtRevision { .. }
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

/// Apply one [`MutationIntent`] to the persisted state and return the new canonical
/// `AppState`. Read current → run the pure mutation pipeline → persist the result.
/// The caller holds [`crate::state::StateWriteLock`] so concurrent mutations don't
/// lose each other's update.
#[cfg(test)]
pub(crate) async fn run_mutation(
    platform: &dyn Platform,
    intent: &MutationIntent,
    write: &crate::state::StateWriteGuard<'_>,
) -> Result<AppState, CommandError> {
    Ok(run_mutation_committed(
        platform,
        intent,
        write,
        crate::state::CommitOrigin::UiMutation,
    )
    .await?
    .state)
}

/// Like [`run_mutation`], keeping the commit outcome so the caller can hand the
/// committed generation to the one post-commit reconciliation path instead of
/// re-deriving a state to reconcile from a reread.
pub(crate) async fn run_mutation_committed(
    platform: &dyn Platform,
    intent: &MutationIntent,
    write: &crate::state::StateWriteGuard<'_>,
    origin: crate::state::CommitOrigin,
) -> Result<crate::state::CommittedState, CommandError> {
    // A writer in another process may commit between our read and our write
    // (the in-process guard cannot serialize across processes). The commit is
    // checked against the revision we read; on a mismatch the pure mutation
    // is re-derived from the newer state rather than overwriting it.
    for _ in 0..16 {
        let snapshot = crate::state::try_read_state_snapshot(platform)
            .await
            .map_err(state_error)?;
        let (prev, expected_revision) = match &snapshot {
            Some(s) => (s.state.clone(), s.revision),
            None => (default_app_state(), 0),
        };
        let mut next = kasumi_core::mutate::run_mutation_in_memory(
            &prev,
            intent,
            platform.supports_proxy_modes(),
        )
        .map_err(err)?;
        match persist_with_chain(platform, &prev, &mut next, write, expected_revision).await {
            Ok(outcome) => {
                return Ok(crate::state::CommittedState::from_outcome(
                    &outcome, next, origin,
                ));
            }
            Err(crate::state::StateCommitError::StaleRevision { .. }) => continue,
            Err(crate::state::StateCommitError::PreCommit(e)) => return Err(err(e.to_string())),
        }
    }
    Err(CommandError {
        code: CommandErrorCode::RevisionConflict,
        message: "state changed concurrently too many times; please retry".into(),
    })
}

/// Fail-closed sibling of [`run_mutation_committed`]: the intent is applied only
/// to the snapshot at `expected_revision`, and the commit is checked against
/// that same revision. A concurrent writer between the read and the commit
/// yields a typed [`CommandErrorCode::RevisionConflict`] and no re-derivation on
/// newer state, no retry and no post-commit reconciliation side effects.
pub(crate) async fn run_mutation_at_revision(
    platform: &dyn Platform,
    intent: &MutationIntent,
    write: &crate::state::StateWriteGuard<'_>,
    expected_revision: u64,
    origin: crate::state::CommitOrigin,
) -> Result<crate::state::CommittedState, CommandError> {
    let snapshot = crate::state::try_read_state_snapshot(platform)
        .await
        .map_err(state_error)?;
    let (prev, actual_revision) = match &snapshot {
        Some(s) => (s.state.clone(), s.revision),
        None => (default_app_state(), 0),
    };
    if actual_revision != expected_revision {
        return Err(CommandError::revision_conflict(
            expected_revision,
            actual_revision,
        ));
    }
    // Validation and pre-commit failures on this path are definitive
    // rejections (nothing committed), not ambiguous outcomes: report them
    // as such instead of the generic mapping the legacy retry path uses.
    let mut next =
        kasumi_core::mutate::run_mutation_in_memory(&prev, intent, platform.supports_proxy_modes())
            .map_err(CommandError::rejected)?;
    match persist_with_chain(platform, &prev, &mut next, write, expected_revision).await {
        Ok(outcome) => Ok(crate::state::CommittedState::from_outcome(
            &outcome, next, origin,
        )),
        // A writer committed after our read: the state on disk is a newer
        // generation, and this intent belongs to the old one.
        Err(crate::state::StateCommitError::StaleRevision { actual, .. }) => {
            Err(CommandError::revision_conflict(expected_revision, actual))
        }
        Err(crate::state::StateCommitError::PreCommit(e)) => {
            Err(CommandError::rejected(e.to_string()))
        }
    }
}

/// Run the write-side middleware chain over `prev` -> `next`, then persist
/// `next` at the revision `prev` was read at. The single tail every persisted
/// state change shares — the intent path ([`run_mutation`]) and the headless
/// fetch paths ([`crate::sub_update`], [`crate::asset_update`]) — so the chain
/// is the one place invariants are enforced, on every write, and no writer
/// can overwrite a generation another process committed since its read. A
/// stale outcome means the caller re-reads and re-derives its local change
/// from the newer state.
pub(crate) async fn persist_with_chain(
    platform: &dyn Platform,
    prev: &AppState,
    next: &mut AppState,
    write: &crate::state::StateWriteGuard<'_>,
    expected_revision: u64,
) -> Result<crate::state::CommitOutcome, crate::state::StateCommitError> {
    crate::state_mw::default_chain().run(prev, next);
    let outcome =
        crate::state::StateStore::commit_if_revision(platform, next, write, expected_revision)
            .await?;
    // Every write carries the settings, so this is where a changed log level
    // reaches the running process — from the committed state itself, no reread.
    crate::state::apply_log_level(next.settings.app_log_level);
    // Whichever path dropped a profile (UI delete, provider refresh, backup
    // replace), its retained test logs go with it.
    crate::jobs::remove_dropped_test_logs(platform, prev, next).await;
    Ok(outcome)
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
    use crate::testutil::{TestPlatform, sample_vless as vless};
    use kasumi_core::contract::RunState;
    use kasumi_core::state::DEFAULT_LOCAL_SOCKS_PORT;

    #[tokio::test]
    async fn read_state_defaults_when_missing() {
        let (p, _d) = TestPlatform::new();
        let r = dispatch(&p, &crate::state::StateWriteLock::new(), Command::ReadState)
            .await
            .unwrap();
        let Response::State(reply) = r else {
            panic!("expected state")
        };
        let state = reply.state;
        assert!(state.active_id.is_none());
        assert!(state.groups.iter().any(|g| g.id == "g-main"));
    }

    #[tokio::test]
    async fn read_state_surfaces_corrupt_state_instead_of_defaulting() {
        let (p, _d) = TestPlatform::new();
        crate::fs::write_text(&p, &p.paths().app_state, "{ not valid json")
            .await
            .unwrap();
        let err = dispatch(&p, &crate::state::StateWriteLock::new(), Command::ReadState)
            .await
            .unwrap_err();
        assert!(err.message.contains("not valid JSON"), "{err}");

        let (p, _d) = TestPlatform::new();
        crate::fs::write_text(&p, &p.paths().app_state, "{}")
            .await
            .unwrap();
        crate::fs::write_text(&p, &p.paths().profiles, "{ not valid json")
            .await
            .unwrap();
        let err = dispatch(&p, &crate::state::StateWriteLock::new(), Command::ReadState)
            .await
            .unwrap_err();
        assert!(err.message.contains("not valid JSON"), "{err}");
    }

    #[tokio::test]
    async fn read_state_carries_the_schema_code_the_ui_branches_on() {
        let (p, _d) = TestPlatform::new();
        let mut doc = serde_json::to_value(default_app_state()).unwrap();
        doc["schemaVersion"] = serde_json::json!(kasumi_core::migrate::SCHEMA_VERSION + 1);
        crate::fsjson::write_json_atomic(&p, &p.paths().app_state, &doc)
            .await
            .unwrap();

        let err = dispatch(&p, &crate::state::StateWriteLock::new(), Command::ReadState)
            .await
            .unwrap_err();
        // The UI has to tell "update the app" apart from "the file is broken"; the
        // message alone would force it to match text.
        assert_eq!(err.code, CommandErrorCode::StateSchemaTooNew);

        // And the wire form keeps both fields, so no transport has to re-derive them.
        let wire = serde_json::to_value(&err).unwrap();
        assert_eq!(wire["code"], "stateSchemaTooNew");
        assert!(wire["message"].as_str().unwrap().contains("newer"));
    }

    #[tokio::test]
    async fn status_still_answers_while_the_state_is_unreadable() {
        let (p, _d) = TestPlatform::new();
        crate::fs::write_text(&p, &p.paths().app_state, "{ not valid json")
            .await
            .unwrap();

        // Status drives the whole UI shell and the Stop button. It reads the settings
        // projection best-effort: an unreadable file costs the active id, not the view.
        let Response::Status(status) =
            dispatch(&p, &crate::state::StateWriteLock::new(), Command::Status)
                .await
                .unwrap()
        else {
            panic!("status must answer with unreadable state")
        };
        assert!(status.active_id.is_none());
    }

    #[tokio::test]
    async fn check_readiness_and_dump_config_surface_corrupt_state() {
        let (p, _d) = TestPlatform::new();
        let mut state = default_app_state();
        let mut prof = vless();
        prof.meta_mut().id = "p1".into();
        state.profiles = vec![prof];
        let lock = crate::state::StateWriteLock::new();
        let write = lock.lock().await;
        crate::state::write_app_state(&p, &state, &write)
            .await
            .unwrap();
        drop(write);
        crate::fs::write_text(&p, &p.paths().app_state, "{ not valid json")
            .await
            .unwrap();

        let err = dispatch(
            &p,
            &crate::state::StateWriteLock::new(),
            Command::CheckReadiness {
                profile_id: Some("p1".into()),
            },
        )
        .await
        .unwrap_err();
        assert!(err.message.contains("not valid JSON"), "{err}");
        assert!(!err.message.contains("app-state not found"), "{err}");

        let err = dispatch(
            &p,
            &crate::state::StateWriteLock::new(),
            Command::DumpConfig {
                profile_id: "p1".into(),
            },
        )
        .await
        .unwrap_err();
        assert!(err.message.contains("not valid JSON"), "{err}");
        assert!(!err.message.contains("app-state not found"), "{err}");
    }

    #[tokio::test]
    async fn mutate_applies_intent_persists_and_returns_canonical() {
        let (p, _d) = TestPlatform::new();
        let lock = crate::state::StateWriteLock::new();
        let write = lock.lock().await;
        // Seed a profile via an AddProfiles intent...
        let prof = vless();
        let id = prof.meta().id.clone();
        let next = run_mutation(
            &p,
            &MutationIntent::AddProfiles {
                profiles: vec![prof],
            },
            &write,
        )
        .await
        .unwrap();
        assert_eq!(next.profiles.len(), 1);

        // ...set it active, then remove it: the chain must null the now-dangling
        // active_id, and the persisted state must reflect both writes (no split).
        run_mutation(
            &p,
            &MutationIntent::SetActive {
                id: Some(id.clone()),
            },
            &write,
        )
        .await
        .unwrap();
        let after = run_mutation(
            &p,
            &MutationIntent::RemoveProfiles { ids: vec![id] },
            &write,
        )
        .await
        .unwrap();
        assert!(after.profiles.is_empty());
        assert_eq!(after.active_id, None);

        // One Mutate writes both files; ReadState merges them back into one canonical
        // state with profiles included.
        let Response::State(reply) =
            dispatch(&p, &crate::state::StateWriteLock::new(), Command::ReadState)
                .await
                .unwrap()
        else {
            panic!()
        };
        let state = reply.state;
        assert_eq!(state.active_id, None);
        assert!(state.profiles.is_empty());
    }

    #[tokio::test]
    async fn a_wholesale_replace_is_stored_at_the_current_schema() {
        let (p, _d) = TestPlatform::new();
        let lock = crate::state::StateWriteLock::new();
        let write = lock.lock().await;
        // The UI's hydrate sends its state without `schemaVersion`.
        let mut sent = serde_json::to_value(default_app_state()).unwrap();
        sent.as_object_mut().unwrap().remove("schemaVersion");
        let intent: MutationIntent =
            serde_json::from_value(serde_json::json!({ "kind": "replaceState", "state": sent }))
                .unwrap();
        run_mutation(&p, &intent, &write).await.unwrap();
        let doc: serde_json::Value = crate::fsjson::read_json(&p, &p.paths().app_state)
            .await
            .unwrap();
        assert_eq!(
            doc["state"]["schemaVersion"],
            kasumi_core::migrate::SCHEMA_VERSION
        );
    }

    #[tokio::test]
    async fn open_url_rejects_non_http() {
        let (p, _d) = TestPlatform::new();
        let lock = crate::state::StateWriteLock::new();
        let open = |url: &str| {
            dispatch(
                &p,
                &lock,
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
            assert!(e.message.contains("refusing"), "{url}: {e}");
        }
        // A public link passes the check and reaches the platform, which has no
        // browser in tests.
        let e = open("https://example.org/renew").await.unwrap_err();
        assert!(e.message.contains("not supported"), "{e}");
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
        crate::state::seed_app_state(&p, &state).await.unwrap();
        let mut meta = happ_sub::MetaMap::new();
        meta.insert("subscription-send-hwid-enabled", "false");
        let stored = StoredSubMeta {
            source_url: "https://sub.example.org/s".into(),
            meta,
            ..Default::default()
        };
        crate::sub_meta::seed_entry(&p, "s1", Some(stored), &["s1"])
            .await
            .unwrap();
        let lock = crate::state::StateWriteLock::new();
        let resolve = |sub_id: Option<&str>, input: Option<Box<IdentityInput>>| {
            dispatch(
                &p,
                &lock,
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
    async fn resolve_request_identity_ignores_corrupt_sub_meta() {
        use kasumi_core::state::Subscription;

        let (p, _d) = TestPlatform::new();
        let mut state = default_app_state();
        state.subscriptions = vec![Subscription {
            id: "s1".into(),
            url: "https://sub.example.org/s".into(),
            ..Default::default()
        }];
        crate::state::seed_app_state(&p, &state).await.unwrap();
        tokio::fs::write(p.paths().sub_meta(), b"{not json")
            .await
            .unwrap();

        let lock = crate::state::StateWriteLock::new();
        let response = dispatch(
            &p,
            &lock,
            Command::ResolveRequestIdentity {
                sub_id: Some("s1".into()),
                input: None,
            },
        )
        .await
        .expect("corrupt stored metadata must not block identity preview");
        assert!(matches!(response, Response::RequestIdentity(_)));
    }

    #[tokio::test]
    async fn settings_write_with_clashing_ports_is_refused() {
        let (p, _d) = TestPlatform::new();
        let lock = crate::state::StateWriteLock::new();
        let write = lock.lock().await;
        let set = |settings: AdvancedSettings| MutationIntent::SetSettings {
            settings: Box::new(settings),
        };
        let clashing = AdvancedSettings {
            local_http_port: Some(DEFAULT_LOCAL_SOCKS_PORT),
            ..Default::default()
        };
        let e = run_mutation(&p, &set(clashing.clone()), &write)
            .await
            .unwrap_err();
        assert_eq!(e.message, "the SOCKS and HTTP ports are both 10808");
        // Nothing was written.
        let Response::State(reply) =
            dispatch(&p, &crate::state::StateWriteLock::new(), Command::ReadState)
                .await
                .unwrap()
        else {
            panic!()
        };
        let state = reply.state;
        assert_eq!(state.settings.local_http_port, None);

        let Response::PortCollision(check) = dispatch(
            &p,
            &crate::state::StateWriteLock::new(),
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
        run_mutation(&p, &set(pac_on_socks), &write).await.unwrap();
    }

    #[tokio::test]
    async fn catch_all_rules_answers_per_rule() {
        let (p, _d) = TestPlatform::new();
        let rule = |domain: &str| RoutingRule {
            id: domain.into(),
            remarks: String::new(),
            enabled: true,
            outbound_tag: "direct".into(),
            target: None,
            domain: (!domain.is_empty()).then_some(vec![domain.into()]),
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
        let Response::Flags(flags) = dispatch(
            &p,
            &crate::state::StateWriteLock::new(),
            Command::CatchAllRules { rules },
        )
        .await
        .unwrap() else {
            panic!()
        };
        assert_eq!(flags, [false, false, true]);
    }

    #[tokio::test]
    async fn mutate_is_rejected_on_stateless_path() {
        let (p, _d) = TestPlatform::new();
        let e = dispatch(
            &p,
            &crate::state::StateWriteLock::new(),
            Command::Mutate {
                intent: Box::new(MutationIntent::SetActive { id: None }),
            },
        )
        .await
        .unwrap_err();
        assert!(e.message.contains("must be dispatched through the Service"));
    }

    #[tokio::test]
    async fn free_ports_returns_count_ascending_and_skips_used() {
        let (p, _d) = TestPlatform::new();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let taken = listener.local_addr().unwrap().port();
        let r = dispatch(
            &p,
            &crate::state::StateWriteLock::new(),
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
        let Response::Assets(a) = dispatch(
            &p,
            &crate::state::StateWriteLock::new(),
            Command::ListAssets,
        )
        .await
        .unwrap() else {
            panic!()
        };
        assert_eq!(a, vec!["geoip.dat", "geosite.dat"]);
    }

    #[tokio::test]
    async fn capabilities_shaped_from_platform() {
        let (p, _d) = TestPlatform::new();
        let Response::Capabilities(c) = dispatch(
            &p,
            &crate::state::StateWriteLock::new(),
            Command::Capabilities,
        )
        .await
        .unwrap() else {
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
            &crate::state::StateWriteLock::new(),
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

        write_text(&p, p.paths().log(LogTarget::Xray), "a\nb\nc\nd\n")
            .await
            .unwrap();
        let Response::Text(t) = dispatch(
            &p,
            &crate::state::StateWriteLock::new(),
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
        let (p, _d) = TestPlatform::new();
        write_text(&p, p.paths().log(LogTarget::Daemon), "noise")
            .await
            .unwrap();
        assert!(matches!(
            dispatch(&p, &crate::state::StateWriteLock::new(), Command::ClearLogs)
                .await
                .unwrap(),
            Response::Ok
        ));
        assert_eq!(
            read_text(&p, p.paths().log(LogTarget::Daemon))
                .await
                .as_deref(),
            Some("")
        );
        assert!(matches!(
            dispatch(
                &p,
                &crate::state::StateWriteLock::new(),
                Command::RotateLogs { max_kb: Some(1) }
            )
            .await
            .unwrap(),
            Response::Ok
        ));
    }

    #[tokio::test]
    async fn status_reports_platform_state() {
        let (p, _d) = TestPlatform::new();
        let Response::Status(s) =
            dispatch(&p, &crate::state::StateWriteLock::new(), Command::Status)
                .await
                .unwrap()
        else {
            panic!()
        };
        assert_eq!(s.service.state, RunState::Connecting);
        assert_eq!(s.service.upload_bytes, 1);
    }

    #[tokio::test]
    async fn ws_info_none_when_missing() {
        let (p, _d) = TestPlatform::new();
        let Response::WsInfo(info) =
            dispatch(&p, &crate::state::StateWriteLock::new(), Command::WsInfo)
                .await
                .unwrap()
        else {
            panic!()
        };
        assert!(info.is_none());
    }

    #[tokio::test]
    async fn dump_config_builds_for_profile() {
        let (p, _d) = TestPlatform::new();
        let prof = vless();
        let id = prof.meta().id.clone();
        write_json_atomic(&p, &p.paths().app_state, &default_app_state())
            .await
            .unwrap();
        write_json_atomic(&p, &p.paths().profiles, &vec![prof])
            .await
            .unwrap();
        let Response::Text(cfg) = dispatch(
            &p,
            &crate::state::StateWriteLock::new(),
            Command::DumpConfig { profile_id: id },
        )
        .await
        .unwrap() else {
            panic!()
        };
        let v: serde_json::Value = serde_json::from_str(&cfg).unwrap();
        assert!(v["outbounds"].is_array());
    }

    #[tokio::test]
    async fn dump_config_unknown_profile_errors() {
        let (p, _d) = TestPlatform::new();
        write_json_atomic(&p, &p.paths().app_state, &default_app_state())
            .await
            .unwrap();
        let e = dispatch(
            &p,
            &crate::state::StateWriteLock::new(),
            Command::DumpConfig {
                profile_id: "nope".into(),
            },
        )
        .await
        .unwrap_err();
        assert!(e.message.contains("profile not found"));
    }

    /// A Manual Xray group over one member profile.
    fn manual_group_member() -> (
        kasumi_core::profile::Profile,
        kasumi_core::proxy_group::ProxyGroup,
    ) {
        use kasumi_core::proxy_group::{
            ProfileIdentity, ProxyGroup, ProxyGroupMember, ProxyGroupMembership, ProxyGroupMode,
            ProxyGroupOrigin,
        };
        let mut member_profile = crate::testutil::vless_at(443);
        member_profile.meta_mut().id = "m1".into();
        let group = ProxyGroup {
            id: "pg1".into(),
            name: "Group".into(),
            engine: CoreEngine::Xray,
            origin: ProxyGroupOrigin::User,
            mode: ProxyGroupMode::Manual,
            membership: ProxyGroupMembership::Explicit,
            members: vec![ProxyGroupMember {
                key: "k1".into(),
                profile_id: Some("m1".into()),
                identity: ProfileIdentity::from_profile(&member_profile),
                source_tag: None,
                withdrawn: false,
                source_sub_id: None,
                preserved: false,
            }],
            selected_member_key: Some("k1".into()),
            probe_url: None,
            probe_interval_secs: None,
        };
        (member_profile, group)
    }

    #[tokio::test]
    async fn diagnostic_scope_freezes_members_at_the_expected_revision() {
        let (p, _d) = TestPlatform::new();
        let (member_profile, mut group) = manual_group_member();
        let mut unavailable = group.members[0].clone();
        unavailable.key = "k2".into();
        unavailable.profile_id = None;
        unavailable.identity.address = "gone.example".into();
        unavailable.identity.remarks = "Gone".into();
        group.members.push(unavailable);
        // A preserved anchor keeps its live id but must not be admitted.
        let mut preserved_profile = crate::testutil::vless_at(444);
        preserved_profile.meta_mut().id = "m2".into();
        let mut preserved = group.members[0].clone();
        preserved.key = "k3".into();
        preserved.profile_id = Some("m2".into());
        preserved.identity =
            kasumi_core::proxy_group::ProfileIdentity::from_profile(&preserved_profile);
        preserved.preserved = true;
        group.members.push(preserved);
        // A selected anchor whose profile is incompatible with the group engine.
        let mut incompatible_profile = kasumi_core::share::parse_share_link(
            "hysteria2://pw@h.example:443?hysteria2port=443#H",
            None,
        )
        .unwrap();
        incompatible_profile.meta_mut().id = "m3".into();
        let mut incompatible = group.members[0].clone();
        incompatible.key = "k4".into();
        incompatible.profile_id = Some("m3".into());
        incompatible.identity =
            kasumi_core::proxy_group::ProfileIdentity::from_profile(&incompatible_profile);
        group.members.push(incompatible);
        group.selected_member_key = Some("k4".into());
        let mut state = default_app_state();
        state.profiles = vec![member_profile, preserved_profile, incompatible_profile];
        state.proxy_groups = vec![group];

        let lock = crate::state::StateWriteLock::new();
        let write = lock.lock().await;
        let revision = crate::state::write_app_state(&p, &state, &write)
            .await
            .unwrap()
            .revision();
        drop(write);

        let stale = dispatch(
            &p,
            &crate::state::StateWriteLock::new(),
            Command::DiagnosticScope {
                group_id: "pg1".into(),
                expected_revision: revision - 1,
            },
        )
        .await
        .unwrap_err();
        assert_eq!(stale.code, CommandErrorCode::RevisionConflict, "{stale}");

        let Response::DiagnosticScope(reply) = dispatch(
            &p,
            &crate::state::StateWriteLock::new(),
            Command::DiagnosticScope {
                group_id: "pg1".into(),
                expected_revision: revision,
            },
        )
        .await
        .unwrap() else {
            panic!("expected diagnostic scope")
        };
        assert_eq!(reply.revision, revision);
        assert_eq!(
            reply.member_profile_ids,
            vec!["m1".to_string(), "m2".to_string()]
        );
        assert_eq!(reply.unavailable_members, 2);

        // Every probe re-checks the same named snapshot: a stale revision or a
        // profile that is no longer a member is refused before any test core.
        let current = DiagnosticScopeInput {
            group_id: "pg1".into(),
            expected_revision: revision,
        };
        validate_diagnostic_scope(&p, &current, "m1").await.unwrap();
        // Explicit materialization clears the dynamic-only preserved flag.
        validate_diagnostic_scope(&p, &current, "m2").await.unwrap();
        let incompatible = validate_diagnostic_scope(&p, &current, "m3")
            .await
            .unwrap_err();
        assert_eq!(
            incompatible.code,
            CommandErrorCode::RevisionConflict,
            "{incompatible}"
        );
        let stale = validate_diagnostic_scope(
            &p,
            &DiagnosticScopeInput {
                group_id: "pg1".into(),
                expected_revision: revision - 1,
            },
            "m1",
        )
        .await
        .unwrap_err();
        assert_eq!(stale.code, CommandErrorCode::RevisionConflict, "{stale}");
        let removed = validate_diagnostic_scope(&p, &current, "not-a-member")
            .await
            .unwrap_err();
        assert_eq!(
            removed.code,
            CommandErrorCode::RevisionConflict,
            "{removed}"
        );
    }

    #[test]
    fn build_root_config_names_the_typed_root_it_runs() {
        let (p, _d) = TestPlatform::new();
        let (member_profile, group) = manual_group_member();
        let root_profile = vless();
        let root_id = root_profile.meta().id.clone();
        let mut state = default_app_state();
        state.profiles = vec![root_profile, member_profile];
        state.proxy_groups = vec![group];

        let group_root = ActiveTarget::proxy_group("pg1");
        let built = build_root_config(&p, &state, &group_root).unwrap();
        assert_eq!(built.plan.active_target, Some(group_root.clone()));
        assert_eq!(built.plan.profile_id, None);
        let text = serde_json::to_string_pretty(&built.config).unwrap();
        assert!(
            text.contains("group:pg1"),
            "group root compiles its balancer"
        );

        let profile_root = ActiveTarget::profile(root_id.clone());
        let built = build_root_config(&p, &state, &profile_root).unwrap();
        assert_eq!(built.plan.active_target, Some(profile_root));
        assert_eq!(built.plan.profile_id.as_deref(), Some(root_id.as_str()));
    }

    #[tokio::test]
    async fn dump_config_compiles_a_group_targeting_rule_for_the_profile() {
        let (p, _d) = TestPlatform::new();
        use kasumi_core::route::{RouteBlockRef, RuleBlock};
        use kasumi_core::state::RoutingMode;
        let (member_profile, group) = manual_group_member();
        let root_profile = vless();
        let root_id = root_profile.meta().id.clone();
        let mut state = default_app_state();
        state.profiles = vec![root_profile.clone(), member_profile.clone()];
        state.proxy_groups = vec![group];
        state.settings.routing_mode = RoutingMode::Rules;
        let mut rule = kasumi_core::state::RoutingRule {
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
        rule.set_route_target(kasumi_core::proxy_group::RouteTarget::proxy_group("pg1"));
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
        write_json_atomic(&p, &p.paths().app_state, &state)
            .await
            .unwrap();
        write_json_atomic(&p, &p.paths().profiles, &state.profiles)
            .await
            .unwrap();

        // The dumped profile is not the group root: its rule targets the
        // group, and the dump compiles that reachable group instead of
        // refusing the profile as a missing group target.
        let Response::Text(cfg) = dispatch(
            &p,
            &crate::state::StateWriteLock::new(),
            Command::DumpConfig {
                profile_id: root_id,
            },
        )
        .await
        .unwrap() else {
            panic!()
        };
        assert!(cfg.contains("group:pg1"), "{cfg}");
    }

    #[test]
    fn a_profile_root_refuses_an_unavailable_member_of_its_rule_group() {
        use kasumi_core::enums::CoreEngine;
        use kasumi_core::proxy_group::{
            ProfileIdentity, ProxyGroup, ProxyGroupMember, ProxyGroupMembership, ProxyGroupMode,
            ProxyGroupOrigin,
        };
        use kasumi_core::route::{RouteBlockRef, RuleBlock};
        use kasumi_core::state::RoutingMode;
        let (p, _d) = TestPlatform::new();
        p.set_unavailable(&[Protocol::Naive]);
        let mut root_profile = kasumi_core::share::parse_share_link(
            "tuic://u:pw@t.example:443?sni=t.example#Root",
            None,
        )
        .unwrap();
        root_profile.meta_mut().id = "root".into();
        let root_id = root_profile.meta().id.clone();
        let mut naive = kasumi_core::share::parse_share_link(NAIVE_LINK, None).unwrap();
        naive.meta_mut().id = "naive-member".into();
        let group = ProxyGroup {
            id: "pg1".into(),
            name: "Group".into(),
            engine: CoreEngine::SingBox,
            origin: ProxyGroupOrigin::User,
            mode: ProxyGroupMode::Manual,
            membership: ProxyGroupMembership::Explicit,
            members: vec![ProxyGroupMember {
                key: "k1".into(),
                profile_id: Some("naive-member".into()),
                identity: ProfileIdentity::from_profile(&naive),
                source_tag: None,
                withdrawn: false,
                source_sub_id: None,
                preserved: false,
            }],
            selected_member_key: Some("k1".into()),
            probe_url: None,
            probe_interval_secs: None,
        };
        let mut state = default_app_state();
        state.profiles = vec![root_profile, naive];
        state.proxy_groups = vec![group];
        state.settings.routing_mode = RoutingMode::Rules;
        let mut rule = kasumi_core::state::RoutingRule {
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
        rule.set_route_target(kasumi_core::proxy_group::RouteTarget::proxy_group("pg1"));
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

        // The profile root itself runs an available protocol, but its rule
        // reaches a group whose member this platform cannot run: the build
        // (and with it the judged candidate a refresh would install) refuses
        // with the member's reason, before any core is torn down.
        let root = ActiveTarget::profile(root_id);
        let err = build_root_config(&p, &state, &root).unwrap_err();
        assert!(
            err.message.contains("Naive isn't available on Android"),
            "{err}"
        );
        let err =
            crate::lifecycle::build_judged_candidate(&p, &state, root.clone(), 1).unwrap_err();
        assert!(
            err.message.contains("Naive isn't available on Android"),
            "{err}"
        );

        // The same group stays inert while no rule reaches it: unreachable
        // groups are never compiled, so their unavailable members refuse
        // nothing.
        let mut unrelated = state.clone();
        unrelated.rule_blocks.clear();
        unrelated.routes[0].blocks.clear();
        unrelated.settings.routing_mode = RoutingMode::Global;
        assert!(build_root_config(&p, &unrelated, &root).is_ok());
    }

    const NAIVE_LINK: &str = "naive+https://u:p@n.example:443#Naive";

    #[tokio::test]
    async fn capabilities_list_the_protocols_the_cores_cannot_run() {
        let (p, _d) = TestPlatform::new();
        p.set_unavailable(&[Protocol::Naive]);
        let Response::Capabilities(c) = dispatch(
            &p,
            &crate::state::StateWriteLock::new(),
            Command::Capabilities,
        )
        .await
        .unwrap() else {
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
        let Response::ImportInput(r) = dispatch(
            &p,
            &crate::state::StateWriteLock::new(),
            Command::ResolveImportInput { text: text.clone() },
        )
        .await
        .unwrap() else {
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
            &crate::state::StateWriteLock::new(),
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
        let mut state = default_app_state();
        state.profiles = vec![naive.clone(), exit.clone()];
        for id in [naive.meta().id.clone(), exit.meta().id.clone()] {
            let e = build_profile_config(&p, &state, &id).unwrap_err();
            assert!(
                e.message.contains("Naive isn't available on Android"),
                "{}",
                e.message
            );
        }
    }

    /// The build must come from the state the caller passes in, not from whatever
    /// happens to be on disk — the bug this fixes read the disk twice.
    #[tokio::test]
    async fn build_profile_config_uses_the_passed_snapshot_not_disk() {
        let (p, _d) = TestPlatform::new();
        let disk_profile = vless();
        let disk_id = disk_profile.meta().id.clone();
        let mut disk_state = default_app_state();
        disk_state.active_id = Some(disk_id.clone());
        disk_state.profiles = vec![disk_profile];
        write_json_atomic(&p, &p.paths().app_state, &disk_state)
            .await
            .unwrap();
        write_json_atomic(&p, &p.paths().profiles, &disk_state.profiles)
            .await
            .unwrap();

        // A different in-memory snapshot: different profile, different id.
        let mem_profile = crate::testutil::vless_at(12345);
        let mem_id = mem_profile.meta().id.clone();
        assert_ne!(disk_id, mem_id);
        let mut mem_state = default_app_state();
        mem_state.active_id = Some(mem_id.clone());
        mem_state.profiles = vec![mem_profile];

        // Resolves the id that exists only in the snapshot.
        let built = build_profile_config(&p, &mem_state, &mem_id).unwrap();
        let cfg = serde_json::to_string(&built.config).unwrap();
        assert!(
            cfg.contains("12345"),
            "built config should dial the in-memory profile's port: {cfg}"
        );

        // The id that exists only on disk is unknown to the snapshot.
        let err = build_profile_config(&p, &mem_state, &disk_id).unwrap_err();
        assert!(err.message.contains("profile not found"), "{}", err.message);
    }

    #[tokio::test]
    async fn resolve_import_input_and_reveal_an_encrypted_link() {
        let (p, _d) = TestPlatform::new();
        let link = crate::testutil::crypt1_link("https://sub.example.com/s?t=1");
        let text = format!("{link}\nhapp://add/https://a.example/s\nhapp://toggle\nvless://x");
        let Response::ImportInput(r) = dispatch(
            &p,
            &crate::state::StateWriteLock::new(),
            Command::ResolveImportInput { text },
        )
        .await
        .unwrap() else {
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

        let Response::Text(url) = dispatch(
            &p,
            &crate::state::StateWriteLock::new(),
            Command::RevealSubscriptionUrl { url: link },
        )
        .await
        .unwrap() else {
            panic!()
        };
        assert_eq!(url, "https://sub.example.com/s?t=1");
        let incy = crate::testutil::incy_link("https://sub.example.com/i", None);
        let Response::Text(url) = dispatch(
            &p,
            &crate::state::StateWriteLock::new(),
            Command::RevealSubscriptionUrl { url: incy },
        )
        .await
        .unwrap() else {
            panic!()
        };
        assert_eq!(url, "https://sub.example.com/i");
        let plain = "https://sub.example.com/s".to_owned();
        assert!(
            dispatch(
                &p,
                &crate::state::StateWriteLock::new(),
                Command::RevealSubscriptionUrl { url: plain }
            )
            .await
            .is_err()
        );
    }

    #[tokio::test]
    async fn parse_and_build_share_link_roundtrip() {
        let (p, _d) = TestPlatform::new();
        let Response::Profiles(profs) = dispatch(
            &p,
            &crate::state::StateWriteLock::new(),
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
            &crate::state::StateWriteLock::new(),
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
            &crate::state::StateWriteLock::new(),
            Command::BuildShareLink {
                profile: Box::new(pinned_tuic),
            },
        )
        .await
        .unwrap_err();
        assert!(
            err.message
                .contains("tuic share links do not support TLS pinning"),
            "{err:?}"
        );

        let mut pinned_naive =
            parse_share_link("naive+https://u:pw@n.ex:443?sni=n.ex", None).unwrap();
        pinned_naive.tls_mut().unwrap().pcs = pin.into();
        let err = dispatch(
            &p,
            &crate::state::StateWriteLock::new(),
            Command::BuildShareLink {
                profile: Box::new(pinned_naive),
            },
        )
        .await
        .unwrap_err();
        assert!(
            err.message
                .contains("naive share links do not support TLS pinning"),
            "{err:?}"
        );

        let mut spki_vless =
            parse_share_link("vless://u@e.x:443?security=tls&sni=e.x", None).unwrap();
        spki_vless.tls_mut().unwrap().pcs = pin.into();
        spki_vless.tls_mut().unwrap().pcs_kind = PinKind::Spki;
        let err = dispatch(
            &p,
            &crate::state::StateWriteLock::new(),
            Command::BuildShareLink {
                profile: Box::new(spki_vless),
            },
        )
        .await
        .unwrap_err();
        assert!(
            err.message
                .contains("vless share links do not support public key (SPKI) pinning"),
            "{err:?}"
        );

        let unpinned_tuic = parse_share_link("tuic://u:pw@t.ex:443?sni=t.ex", None).unwrap();
        let Response::Text(link) = dispatch(
            &p,
            &crate::state::StateWriteLock::new(),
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
            &crate::state::StateWriteLock::new(),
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
            &crate::state::StateWriteLock::new(),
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
        let mut state = default_app_state();
        state.profiles = vec![a.clone(), b];
        crate::state::seed_app_state(&p, &state).await.unwrap();

        // b already dials through a, so a has nothing left to dial through.
        let Response::ProfileIds(ids) = dispatch(
            &p,
            &crate::state::StateWriteLock::new(),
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
            &crate::state::StateWriteLock::new(),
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
        let mut state = default_app_state();
        state.profiles = vec![tuic, plain];
        crate::state::seed_app_state(&p, &state).await.unwrap();
        let mut draft =
            parse_share_link("vless://u@e.x:443?type=xhttp&security=tls#E", None).unwrap();
        draft.meta_mut().id = "draft".into();

        let Response::HopConflicts(found) = dispatch(
            &p,
            &crate::state::StateWriteLock::new(),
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
    async fn chain_commands_surface_corrupt_profiles() {
        use kasumi_core::share::parse_share_link;
        let (p, _d) = TestPlatform::new();
        let lock = crate::state::StateWriteLock::new();
        tokio::fs::write(&p.paths().profiles, b"{not json")
            .await
            .unwrap();
        let draft = parse_share_link("trojan://pw@e.x:443#N", None).unwrap();
        let err = dispatch(
            &p,
            &lock,
            Command::ChainCandidates {
                profile: Box::new(draft.clone()),
            },
        )
        .await
        .unwrap_err();
        assert!(err.message.contains("profiles.json"), "{err}");
        let err = dispatch(
            &p,
            &lock,
            Command::ChainConflicts {
                profile: Box::new(draft),
            },
        )
        .await
        .unwrap_err();
        assert!(err.message.contains("profiles.json"), "{err}");
    }

    #[tokio::test]
    async fn resolve_cores_surfaces_corrupt_state_files() {
        // A legacy profiles.json beside no app-state is an orphaned pair, but no
        // draft has a chain to walk, so the stored profiles are never read and
        // the (absent) settings simply default — the corrupt sidecar is not
        // consulted at all.
        let (p, _d) = TestPlatform::new();
        let lock = crate::state::StateWriteLock::new();
        tokio::fs::write(&p.paths().profiles, b"{not json")
            .await
            .unwrap();
        let ok = dispatch(&p, &lock, Command::ResolveCores { profiles: vec![] }).await;
        assert!(matches!(ok, Ok(Response::CoreResolutions(_))), "{ok:?}");

        // A corrupt app-state.json is the settings source: unreadable settings
        // fail the command with the coded state error.
        let (p, _d) = TestPlatform::new();
        let lock = crate::state::StateWriteLock::new();
        tokio::fs::write(&p.paths().app_state, b"{not json")
            .await
            .unwrap();
        let err = dispatch(&p, &lock, Command::ResolveCores { profiles: vec![] })
            .await
            .unwrap_err();
        assert!(err.message.contains("app-state.json"), "{err}");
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
        let Response::CoreResolutions(rs) = dispatch(
            &p,
            &crate::state::StateWriteLock::new(),
            Command::ResolveCores { profiles },
        )
        .await
        .unwrap() else {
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
            &crate::state::StateWriteLock::new(),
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
        let mut state = default_app_state();
        state.profiles = vec![named("tuic://u:pw@t.ex:443?sni=t.ex", "hop", None)];
        crate::state::seed_app_state(&p, &state).await.unwrap();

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
        let Response::CoreResolutions(rs) = dispatch(
            &p,
            &crate::state::StateWriteLock::new(),
            Command::ResolveCores { profiles: drafts },
        )
        .await
        .unwrap() else {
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
        write_json_atomic(&p, &p.paths().app_state, &state)
            .await
            .unwrap();
        let profiles =
            vec![parse_share_link("vless://u@e.x:443?type=tcp&security=tls", None).unwrap()];
        let Response::CoreResolutions(rs) = dispatch(
            &p,
            &crate::state::StateWriteLock::new(),
            Command::ResolveCores { profiles },
        )
        .await
        .unwrap() else {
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
            &crate::state::StateWriteLock::new(),
            Command::DownloadAsset {
                filename: "../escape".into(),
                url: "http://example".into(),
                mode: FetchMode::Direct,
            },
        )
        .await
        .unwrap_err();
        assert_eq!(e.message, "invalid filename");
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
        write_json_atomic(&p, &p.paths().app_state, &default_app_state())
            .await
            .unwrap();
        let res = dispatch(
            &p,
            &crate::state::StateWriteLock::new(),
            Command::CheckReadiness { profile_id: None },
        )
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
            &crate::state::StateWriteLock::new(),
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
        write_json_atomic(&p, &p.paths().app_state, &state)
            .await
            .unwrap();
        write_json_atomic(&p, &p.paths().profiles, &vec![prof])
            .await
            .unwrap();

        let res = dispatch(
            &p,
            &crate::state::StateWriteLock::new(),
            Command::CheckReadiness { profile_id: None },
        )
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
            target: None,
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
        write_json_atomic(&p, &p.paths().app_state, &state)
            .await
            .unwrap();
        write_json_atomic(&p, &p.paths().profiles, &vec![prof])
            .await
            .unwrap();

        let res = dispatch(
            &p,
            &crate::state::StateWriteLock::new(),
            Command::CheckReadiness { profile_id: None },
        )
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
        write_json_atomic(&p, &p.paths().app_state, &state)
            .await
            .unwrap();
        write_json_atomic(&p, &p.paths().profiles, &vec![prof])
            .await
            .unwrap();

        let res = dispatch(
            &p,
            &crate::state::StateWriteLock::new(),
            Command::CheckReadiness { profile_id: None },
        )
        .await
        .unwrap();
        let Response::Readiness(report) = res else {
            panic!("expected Readiness response");
        };
        assert!(report.ok);
        assert!(report.issues.is_empty());
        assert!(report.engine.is_some());
        assert_eq!(p.tuned(), vec![CoreEngine::Xray]);
    }

    #[tokio::test]
    async fn check_readiness_unavailable_protocol() {
        let (p, _d) = TestPlatform::new();
        p.set_unavailable(&[Protocol::Naive]);
        let naive = kasumi_core::share::parse_share_link(NAIVE_LINK, None).unwrap();
        let mut exit = vless();
        exit.meta_mut().via = Some(naive.meta().id.clone());

        let mut state = default_app_state();
        state.active_id = Some(naive.meta().id.clone());
        write_json_atomic(&p, &p.paths().app_state, &state)
            .await
            .unwrap();
        write_json_atomic(&p, &p.paths().profiles, &vec![naive.clone(), exit.clone()])
            .await
            .unwrap();

        for profile_id in [None, Some(exit.meta().id.clone())] {
            let res = dispatch(
                &p,
                &crate::state::StateWriteLock::new(),
                Command::CheckReadiness { profile_id },
            )
            .await
            .unwrap();
            let Response::Readiness(report) = res else {
                panic!("expected Readiness response");
            };
            assert!(!report.ok);
            assert!(matches!(
                report.issues.as_slice(),
                [ReadinessIssue::ConfigError { message }]
                    if message.contains("Naive isn't available on Android")
            ));
        }
        assert!(p.tuned().is_empty());
    }

    #[tokio::test]
    async fn validate_profile_command_dispatches() {
        use kasumi_core::profile::{ProfileValidationIssue, empty_profile};

        let (p, _d) = TestPlatform::new();
        let mut prof = empty_profile(Protocol::Vless, "g-main");
        prof.meta_mut().remarks = "".into();

        let res = dispatch(
            &p,
            &crate::state::StateWriteLock::new(),
            Command::ValidateProfile {
                profile: Box::new(prof),
            },
        )
        .await
        .unwrap();
        let Response::ProfileIssues(issues) = res else {
            panic!("expected ProfileIssues response");
        };
        assert!(issues
            .iter()
            .any(|i| i.field == "remarks" && i.issue == ProfileValidationIssue::RemarksRequired));
    }

    #[tokio::test]
    async fn switch_profile_protocol_command_dispatches() {
        use kasumi_core::profile::empty_profile;

        let (p, _d) = TestPlatform::new();
        let mut prof = empty_profile(Protocol::Vless, "g-main");
        prof.meta_mut().remarks = "Custom Name".into();

        let res = dispatch(
            &p,
            &crate::state::StateWriteLock::new(),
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
            &crate::state::StateWriteLock::new(),
            Command::BuildRouteShare {
                route: Box::new(r),
                blocks: Vec::new(),
                profile_ids: Vec::new(),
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
            &crate::state::StateWriteLock::new(),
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

        // A legacy-only final naming a stored profile (`active`) resolves
        // with that context: sharing warns a profile reference is lost
        // instead of reading the final as the active proxy.
        let mut legacy = default_route();
        legacy.final_outbound = "active".into();
        let res = dispatch(
            &p,
            &crate::state::StateWriteLock::new(),
            Command::BuildRouteShare {
                route: Box::new(legacy),
                blocks: Vec::new(),
                profile_ids: vec!["active".into()],
            },
        )
        .await
        .unwrap();
        let Response::RouteShare(payload) = res else {
            panic!("expected RouteShare response");
        };
        assert!(payload.names_profiles);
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
            &crate::state::StateWriteLock::new(),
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
                target: None,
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
        let res = dispatch(
            &p,
            &crate::state::StateWriteLock::new(),
            Command::AnalyzeRuleBlocks { blocks: vec![b] },
        )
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
            &crate::state::StateWriteLock::new(),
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
            &crate::state::StateWriteLock::new(),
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
            &crate::state::StateWriteLock::new(),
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
            &crate::state::StateWriteLock::new(),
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
            &crate::state::StateWriteLock::new(),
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
        write_json_atomic(&p, &p.paths().app_state, &state)
            .await
            .unwrap();
        write_json_atomic(&p, &p.paths().profiles, &vec![prof, custom])
            .await
            .unwrap();

        let Response::RouteAssignments(assignments) = dispatch(
            &p,
            &crate::state::StateWriteLock::new(),
            Command::ResolveRoutes,
        )
        .await
        .unwrap() else {
            panic!("expected RouteAssignments response");
        };
        assert_eq!(assignments["p1"].route_id, "r-sub");
        assert_eq!(assignments["p1"].reason, RouteReason::Group);
        assert_ne!(assignments["c1"].route_id, DEFAULT_ROUTE_ID);

        let Response::SubOwnership(info) = dispatch(
            &p,
            &crate::state::StateWriteLock::new(),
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
        let Response::RouteAssignments(empty) = dispatch(
            &p,
            &crate::state::StateWriteLock::new(),
            Command::ResolveRoutes,
        )
        .await
        .unwrap() else {
            panic!("expected RouteAssignments response");
        };
        assert!(empty.is_empty());

        // Corrupt app-state.json fails both ResolveRoutes and SubOwnership.
        crate::fs::write_text(&p, &p.paths().app_state, "{ not json")
            .await
            .unwrap();
        assert!(
            dispatch(
                &p,
                &crate::state::StateWriteLock::new(),
                Command::ResolveRoutes
            )
            .await
            .is_err()
        );
        assert!(
            dispatch(
                &p,
                &crate::state::StateWriteLock::new(),
                Command::SubOwnership {
                    sub_id: "s1".into(),
                },
            )
            .await
            .is_err()
        );

        // Valid app-state.json with corrupt profiles.json also fails both commands.
        write_json_atomic(&p, &p.paths().app_state, &default_app_state())
            .await
            .unwrap();
        crate::fs::write_text(&p, &p.paths().profiles, "{ not json")
            .await
            .unwrap();
        assert!(
            dispatch(
                &p,
                &crate::state::StateWriteLock::new(),
                Command::ResolveRoutes
            )
            .await
            .is_err()
        );
        assert!(
            dispatch(
                &p,
                &crate::state::StateWriteLock::new(),
                Command::SubOwnership {
                    sub_id: "s1".into(),
                },
            )
            .await
            .is_err()
        );

        // Valid empty profiles.json succeeds with empty assignments.
        write_json_atomic(&p, &p.paths().profiles, &Vec::<Profile>::new())
            .await
            .unwrap();
        let Response::RouteAssignments(verified_empty) = dispatch(
            &p,
            &crate::state::StateWriteLock::new(),
            Command::ResolveRoutes,
        )
        .await
        .unwrap() else {
            panic!("expected RouteAssignments response");
        };
        assert!(verified_empty.is_empty());
    }

    #[tokio::test]
    async fn run_mutation_rejects_duplicate_profile_ids() {
        let (p, _d) = TestPlatform::new();
        let lock = crate::state::StateWriteLock::new();
        let write = lock.lock().await;
        let mut first = vless();
        first.meta_mut().id = "dup-id".into();
        first.meta_mut().group_id = "g-main".into();
        run_mutation(
            &p,
            &MutationIntent::AddProfiles {
                profiles: vec![first],
            },
            &write,
        )
        .await
        .unwrap();

        let mut second = vless();
        second.meta_mut().id = "dup-id".into();
        second.meta_mut().group_id = "g-other".into();
        let err = run_mutation(
            &p,
            &MutationIntent::AddProfiles {
                profiles: vec![second],
            },
            &write,
        )
        .await
        .unwrap_err();
        assert!(err.message.contains("dup-id"), "{err}");

        let mut replacement = default_app_state();
        let mut r1 = vless();
        r1.meta_mut().id = "r-dup".into();
        let mut r2 = vless();
        r2.meta_mut().id = "r-dup".into();
        replacement.profiles = vec![r1, r2];
        let err = run_mutation(
            &p,
            &MutationIntent::ReplaceState {
                state: Box::new(replacement),
            },
            &write,
        )
        .await
        .unwrap_err();
        assert!(err.message.contains("r-dup"), "{err}");

        let err = run_mutation(
            &p,
            &MutationIntent::CloneProfile {
                id: "dup-id".into(),
                new_id: "dup-id".into(),
                remarks: "Copy".into(),
            },
            &write,
        )
        .await
        .unwrap_err();
        assert!(err.message.contains("dup-id"), "{err}");

        let mut backup = default_app_state();
        let mut b1 = vless();
        b1.meta_mut().id = "b-dup".into();
        b1.meta_mut().remarks = "Backup 1".into();
        let mut b2 = vless();
        b2.meta_mut().id = "b-dup".into();
        b2.meta_mut().remarks = "Backup 2".into();
        backup.profiles = vec![b1, b2];
        let err = run_mutation(
            &p,
            &MutationIntent::ImportBackup {
                incoming: Box::new(backup),
                mode: kasumi_core::mutate::ImportMode::Merge,
            },
            &write,
        )
        .await
        .unwrap_err();
        assert!(err.message.contains("b-dup"), "{err}");

        let stored = crate::state::read_app_state_or_skip(&p).await.unwrap();
        assert_eq!(stored.profiles.len(), 1);
        assert_eq!(stored.profiles[0].meta().group_id, "g-main");
    }

    #[tokio::test]
    async fn run_mutation_fails_closed_and_preserves_the_file_when_state_is_corrupt() {
        let (p, _d) = TestPlatform::new();
        let lock = crate::state::StateWriteLock::new();
        let write = lock.lock().await;
        let mut initial = default_app_state();
        let mut prof = vless();
        prof.meta_mut().id = "keep-me".into();
        initial.profiles = vec![prof];
        crate::state::write_app_state(&p, &initial, &write)
            .await
            .unwrap();

        // Corrupt the single document: run_mutation must fail and leave its
        // bytes untouched — never pave it over with defaults.
        let corrupt = "{ not valid json";
        crate::fs::write_text(&p, &p.paths().app_state, corrupt)
            .await
            .unwrap();

        let intent = MutationIntent::SetActive {
            id: Some("keep-me".into()),
        };
        let err = run_mutation(&p, &intent, &write).await.unwrap_err();
        assert!(err.message.contains("not valid JSON"), "{err}");
        assert_eq!(
            crate::fs::read_text(&p, &p.paths().app_state)
                .await
                .unwrap(),
            corrupt
        );

        // Valid JSON of the wrong shape fails the same way, bytes preserved.
        crate::fs::write_text(&p, &p.paths().app_state, "[]")
            .await
            .unwrap();
        let err = run_mutation(&p, &intent, &write).await.unwrap_err();
        assert!(err.message.contains("app-state.json"), "{err}");
        assert_eq!(
            crate::fs::read_text(&p, &p.paths().app_state)
                .await
                .unwrap(),
            "[]"
        );
    }

    #[tokio::test]
    async fn run_mutation_upsert_sub_create_group_preserves_ownership_across_fixup() {
        use kasumi_core::mutate::NewGroup;
        use kasumi_core::state::Subscription;

        let (p, _d) = TestPlatform::new();
        let lock = crate::state::StateWriteLock::new();
        let write = lock.lock().await;
        let created = run_mutation(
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
            &write,
        )
        .await
        .unwrap();

        let g = created.groups.iter().find(|g| g.id == "g-prov").unwrap();
        assert_eq!(g.name, "Provider");
        assert_eq!(g.sub_id.as_deref(), Some("s1"));
        assert_eq!(created.subscriptions[0].group_id.as_deref(), Some("g-prov"));

        let persisted = crate::state::read_app_state_or_skip(&p).await.unwrap();
        let persisted_g = persisted.groups.iter().find(|g| g.id == "g-prov").unwrap();
        assert_eq!(persisted_g.sub_id.as_deref(), Some("s1"));

        // Reusing an existing group case-insensitively preserves its existing sub_id.
        let reused = run_mutation(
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
            &write,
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
        let lock = crate::state::StateWriteLock::new();
        let write = lock.lock().await;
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
            let native = run_mutation(&p, &intent, &write).await.unwrap();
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
        let lock = crate::state::StateWriteLock::new();
        let write = lock.lock().await;
        let mut harness = default_app_state();
        for (step, intent) in steps.iter().enumerate() {
            validate_mutation(&harness, intent).unwrap();
            apply_mutation(&mut harness, intent);
            apply_write_fixups(&mut harness);

            let native = run_mutation(&p, intent, &write).await.unwrap();
            assert_eq!(
                native, harness,
                "step {step} diverges from the harness: {intent:?}"
            );
            // The next step reads what was persisted, not the reply.
            assert_eq!(
                crate::state::read_app_state_or_skip(&p).await.unwrap(),
                harness,
                "step {step} persisted a state the harness does not produce"
            );
        }

        // The chain clears the group's `sub_id` at step one, because no subscription
        // owns it yet, and reuse by name does not claim it back: the saved subscription
        // points at a group that does not name it. Both paths agree on that, so the
        // assertions above hold either way.
        let after = crate::state::read_app_state_or_skip(&p).await.unwrap();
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
        let native = run_mutation(&p, &atomic, &write).await.unwrap();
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
    async fn mutation_parity_corpus_runs_through_backend() {
        use kasumi_core::mutate::MutationIntent;
        use kasumi_core::route::{RouteAssignment, resolve_route_assignments};
        use kasumi_core::state::Group;
        use serde::Deserialize;
        use std::collections::HashMap;

        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct ExpectedSubOwnership {
            empty_owned_group: Option<Group>,
            provider_config_count: u32,
        }
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct SubOwnershipCheck {
            sub_id: String,
            expected: ExpectedSubOwnership,
        }
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct ParityCase {
            name: String,
            state: serde_json::Value,
            intent: MutationIntent,
            #[serde(default)]
            supports_proxy_modes: bool,
            #[serde(default)]
            expected: Option<serde_json::Value>,
            #[serde(default)]
            expected_error: Option<String>,
            #[serde(default)]
            expected_sub_ownership: Option<SubOwnershipCheck>,
            #[serde(default)]
            expected_route_assignments: Option<HashMap<String, RouteAssignment>>,
        }
        #[derive(Deserialize)]
        struct ParityCorpus {
            cases: Vec<ParityCase>,
        }

        fn build_state(patch: &serde_json::Value) -> AppState {
            let mut base =
                serde_json::to_value(default_app_state()).expect("default state serializes");
            if let (Some(base_obj), Some(patch_obj)) = (base.as_object_mut(), patch.as_object()) {
                for (k, v) in patch_obj {
                    if k == "settings" {
                        if let (Some(s_base), Some(s_patch)) = (
                            base_obj.get_mut("settings").and_then(|x| x.as_object_mut()),
                            v.as_object(),
                        ) {
                            for (sk, sv) in s_patch {
                                s_base.insert(sk.clone(), sv.clone());
                            }
                        }
                    } else {
                        base_obj.insert(k.clone(), v.clone());
                    }
                }
            }
            serde_json::from_value(base).expect("valid AppState fixture")
        }

        let corpus_path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../kasumi-core/tests/fixtures/mutation_parity.json");
        let corpus: ParityCorpus =
            serde_json::from_str(&std::fs::read_to_string(&corpus_path).expect("read corpus"))
                .expect("valid parity corpus JSON");

        for case in corpus.cases {
            if case.supports_proxy_modes {
                // TestPlatform has supports_proxy_modes=false; cases requiring true
                // are not representable without a configurable platform.
                continue;
            }
            let initial = build_state(&case.state);
            let (p, _d) = TestPlatform::new();
            crate::state::seed_app_state(&p, &initial).await.unwrap();

            if let Some(check) = &case.expected_sub_ownership {
                let actual = crate::state::read_app_state_or_skip(&p).await.unwrap();
                assert_eq!(
                    kasumi_core::mutate::owned_group_left_empty(&actual, &check.sub_id),
                    check.expected.empty_owned_group,
                    "pre-mutation emptyOwnedGroup mismatch in case: {}",
                    case.name
                );
                assert_eq!(
                    kasumi_core::mutate::provider_configs_count(&actual, &check.sub_id),
                    check.expected.provider_config_count,
                    "pre-mutation providerConfigCount mismatch in case: {}",
                    case.name
                );
            }

            let lock = crate::state::StateWriteLock::new();
            let write = lock.lock().await;
            let result = run_mutation(&p, &case.intent, &write).await;
            if let Some(expected_err) = &case.expected_error {
                let err = result
                    .err()
                    .unwrap_or_else(|| panic!("expected error in case: {}", case.name));
                assert!(
                    err.message.contains(expected_err),
                    "error mismatch in case {}: got {:?}, expected substring {:?}",
                    case.name,
                    err.message,
                    expected_err
                );
                continue;
            }
            let actual = result.unwrap_or_else(|e| {
                panic!("unexpected error in case {}: {}", case.name, e.message)
            });
            let expected = build_state(
                case.expected
                    .as_ref()
                    .unwrap_or_else(|| panic!("missing expected state in case: {}", case.name)),
            );
            assert_eq!(actual, expected, "state mismatch in case: {}", case.name);

            if let Some(expected_routes) = &case.expected_route_assignments {
                assert_eq!(
                    &resolve_route_assignments(&actual),
                    expected_routes,
                    "routeAssignments mismatch in case: {}",
                    case.name
                );
            }
        }
    }
}
