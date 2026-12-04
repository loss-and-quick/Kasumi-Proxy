//! App-state persistence over the split file layout: `app-state.json` (everything
//! but profiles) + `profiles.json`. The two are merged into one in-memory
//! [`AppState`] so the daemon and the UI see the same shape.

use std::path::{Path, PathBuf};

use kasumi_core::profile::Profile;
use kasumi_core::state::{AppState, LogLevel};
use kasumi_log::{Area, ks_warn};
use log::LevelFilter;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::sync::Mutex;

use crate::fsjson::{JsonReadError, try_read_json_with};
use crate::platform::{BackendPaths, Platform};

/// Which persisted document a failed read is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StateFile {
    AppState,
    Profiles,
    /// The commit marker beside them, which is not a state document itself.
    Commit,
}

impl StateFile {
    fn name(self) -> &'static str {
        match self {
            Self::AppState => "app-state.json",
            Self::Profiles => "profiles.json",
            Self::Commit => "app-state.commit",
        }
    }
}

/// How a persisted document failed to read. Each kind maps to one fixed message
/// naming the file and the kind, never a stored value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StateReadErrorKind {
    Unreadable,
    NotJson,
    NotAppState,
    NotProfileList,
    AppStateMissing,
    SchemaMalformed,
    SchemaTooNew {
        found: u64,
    },
    /// A commit of this backend's own is unfinished; a write finishes it.
    Interrupted,
    /// A commit of this backend's own is unfinished, and at least one payload
    /// it names is missing or mismatched so a write cannot finish it.
    UnrecoverableCommit,
    /// A commit marker that cannot be read, or that is not one of ours.
    UnknownCommit,
    /// The commit marker itself could not be read (an I/O failure): what it says is
    /// unknown, and a retry may well read it, so this is not the repair advice.
    MarkerUnreadable,
}

impl StateReadErrorKind {
    fn from_json(file: StateFile, e: JsonReadError) -> Self {
        match (file, e) {
            (_, JsonReadError::Unreadable) => Self::Unreadable,
            (_, JsonReadError::NotJson) => Self::NotJson,
            (StateFile::AppState, JsonReadError::WrongShape) => Self::NotAppState,
            (StateFile::Profiles, JsonReadError::WrongShape) => Self::NotProfileList,
            // The marker is read on its own path, never as a typed document.
            (StateFile::Commit, JsonReadError::WrongShape) => Self::UnknownCommit,
        }
    }

    fn message(self, file: StateFile) -> String {
        let name = file.name();
        match self {
            Self::Unreadable => format!("{name} cannot be read"),
            Self::NotJson => format!("{name} is not valid JSON"),
            Self::NotAppState => format!("{name} is not a valid app state"),
            Self::NotProfileList => format!("{name} is not a valid profile list"),
            Self::AppStateMissing => {
                format!("{name} is missing while profiles.json exists")
            }
            Self::Interrupted => {
                format!("{name} write was interrupted; retry a state-changing operation")
            }
            Self::UnrecoverableCommit => {
                format!(
                    "{name} write was interrupted and cannot be recovered; restore a replacement \
                     backup"
                )
            }
            Self::UnknownCommit => {
                format!(
                    "{name} is not a commit this build can read; use a compatible app version or \
                     restore a replacement backup"
                )
            }
            Self::MarkerUnreadable => format!("{name} cannot be read; retry the operation"),
            Self::SchemaMalformed => format!("{name} has a malformed schemaVersion"),
            Self::SchemaTooNew { found } => format!(
                "{name} is from a newer app version (schema {found}, this one reads up to {}); \
                 update the app",
                kasumi_core::migrate::SCHEMA_VERSION
            ),
        }
    }
}

/// The one place a state read failure becomes text: it logs the file and the kind
/// and returns the fixed message for that pair. Never the decoder's own text —
/// serde quotes the offending input, and a stored field is a subscription URL or a
/// profile password.
/// Whether a read failure may still answer differently on the next attempt: a read
/// that merely failed (the files say nothing about themselves), or an unfinished commit
/// another writer is completing right now. Everything else — bad JSON, a wrong shape, a
/// newer schema, a commit that cannot be finished — is damage, and only damage is what
/// an explicit restore repairs over.
pub fn read_error_is_retryable(message: &str) -> bool {
    [StateFile::AppState, StateFile::Profiles]
        .into_iter()
        .any(|file| {
            message == StateReadErrorKind::Unreadable.message(file)
                || message == StateReadErrorKind::Interrupted.message(file)
        })
        || message == StateReadErrorKind::MarkerUnreadable.message(StateFile::Commit)
}

pub fn state_read_error(file: StateFile, kind: StateReadErrorKind) -> String {
    ks_warn!(Area::State, "{}: {kind:?}", file.name());
    kind.message(file)
}

fn json_read_error(file: StateFile, e: JsonReadError) -> String {
    state_read_error(file, StateReadErrorKind::from_json(file, e))
}

/// Refuse an explicit schema stamp this build cannot read, before the ladder would
/// silently clamp it and rewrite the document.
fn check_stamp(doc: &Value) -> Result<(), String> {
    kasumi_core::migrate::check_schema_version(doc).map_err(|e| {
        let kind = match e {
            kasumi_core::migrate::SchemaStampError::Malformed => {
                StateReadErrorKind::SchemaMalformed
            }
            kasumi_core::migrate::SchemaStampError::TooNew { found } => {
                StateReadErrorKind::SchemaTooNew { found }
            }
        };
        state_read_error(StateFile::AppState, kind)
    })
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SchemaStampProbe {
    #[serde(default)]
    #[allow(dead_code)]
    schema_version: Option<Value>,
}

/// `app-state.json`'s bytes as a document, stamp-checked: the one place a reader turns
/// them into one. A duplicated `schemaVersion` is refused here, before the typed decode
/// could keep only the last one — a document `ReadState` rejects must not be readable by a
/// settings-only caller either.
fn app_state_document(bytes: &[u8]) -> Result<Value, String> {
    if let Err(e) = serde_json::from_slice::<SchemaStampProbe>(bytes) {
        if e.is_syntax() || e.is_eof() {
            return Err(state_read_error(
                StateFile::AppState,
                StateReadErrorKind::NotJson,
            ));
        }
        let doc: Value = serde_json::from_slice(bytes)
            .map_err(|_| state_read_error(StateFile::AppState, StateReadErrorKind::NotJson))?;
        if !doc.is_object() {
            return Err(state_read_error(
                StateFile::AppState,
                StateReadErrorKind::NotAppState,
            ));
        }
        return Err(state_read_error(
            StateFile::AppState,
            StateReadErrorKind::SchemaMalformed,
        ));
    }
    let doc: Value = serde_json::from_slice(bytes)
        .map_err(|_| state_read_error(StateFile::AppState, StateReadErrorKind::NotJson))?;
    check_stamp(&doc)?;
    Ok(doc)
}

async fn read_migrated_state(
    platform: &dyn Platform,
    paths: &BackendPaths,
) -> Result<Option<AppState>, String> {
    // One snapshot: a commit holds this from its staging to its installation, so the
    // pair read here is either wholly the previous one or wholly the new one. Readers
    // never finish a commit, only wait for one.
    let _commit = COMMIT.lock().await;
    refuse_interrupted_commit(platform, paths).await?;
    let app_bytes = platform
        .read_file(&paths.app_state)
        .await
        .map_err(|_| state_read_error(StateFile::AppState, StateReadErrorKind::Unreadable))?;
    let doc = match app_bytes {
        Some(bytes) => Some(app_state_document(&bytes)?),
        None => None,
    };
    let profiles = try_read_json_with::<Value>(platform, &paths.profiles)
        .await
        .map_err(|e| json_read_error(StateFile::Profiles, e))?;
    let Some(mut doc) = doc else {
        if profiles.is_some() {
            return Err(state_read_error(
                StateFile::AppState,
                StateReadErrorKind::AppStateMissing,
            ));
        }
        return Ok(None);
    };
    // Profiles live in their own file; fold them into the one document the
    // migration ladder operates on. The legacy layout kept them inline in
    // app-state.json, so only override when profiles.json actually has some.
    if let Some(profiles) = profiles {
        let Some(arr) = profiles.as_array() else {
            return Err(state_read_error(
                StateFile::Profiles,
                StateReadErrorKind::NotProfileList,
            ));
        };
        let has_profiles = !arr.is_empty();
        if has_profiles && let Some(obj) = doc.as_object_mut() {
            obj.insert("profiles".into(), profiles);
        }
        kasumi_core::migrate::migrate_app_state(&mut doc);
        if has_profiles && let Some(migrated_profiles) = doc.get("profiles") {
            Vec::<Profile>::deserialize(migrated_profiles).map_err(|_| {
                state_read_error(StateFile::Profiles, StateReadErrorKind::NotProfileList)
            })?;
        }
    } else {
        kasumi_core::migrate::migrate_app_state(&mut doc);
    }
    serde_json::from_value(doc)
        .map(Some)
        .map_err(|_| state_read_error(StateFile::AppState, StateReadErrorKind::NotAppState))
}

/// Read the split app-state + profiles pair as one [`AppState`], returning
/// `Ok(None)` only when neither file exists on disk, and `Err` when either file
/// cannot be read, is invalid JSON, or fails schema migration/deserialization.
pub async fn try_read_app_state(platform: &dyn Platform) -> Result<Option<AppState>, String> {
    let Some(mut state) = read_migrated_state(platform, platform.paths()).await? else {
        return Ok(None);
    };
    // Typed read-side normalization (g-main, legacy assets, dangling active_id) — the
    // load-time counterpart to the write-side chain, so callers get canonical state.
    kasumi_core::normalize::normalize_app_state(&mut state);
    Ok(Some(state))
}

/// Read the split app-state + profiles pair as one [`AppState`], or `None` when no
/// app-state file exists or cannot be read (the reason is logged once by
/// [`try_read_app_state`]). Old on-disk data is upgraded by
/// [`kasumi_core::migrate`] before it is deserialized.
pub async fn read_app_state(platform: &dyn Platform) -> Option<AppState> {
    try_read_app_state(platform).await.ok().flatten()
}

/// Read the pair for a state-changing operation: the only caller allowed to finish an
/// interrupted commit. Whatever serializes that caller's writes must be held, so no
/// other writer can be staging its own payloads while this runs.
pub async fn try_read_app_state_for_write_with_recovery(
    platform: &dyn Platform,
) -> Result<(Option<AppState>, CommitRecovery), String> {
    let (state, recovery) = try_read_app_state_for_write_recovering(platform).await;
    Ok((state?, recovery))
}

/// [`try_read_app_state_for_write_with_recovery`], keeping the recovery even when the
/// read that follows it fails: the commit it finished is on disk either way, so a caller
/// that has to reconcile the running data path needs to know it happened.
pub async fn try_read_app_state_for_write_recovering(
    platform: &dyn Platform,
) -> (Result<Option<AppState>, String>, CommitRecovery) {
    let recovery = finish_interrupted_commit(platform).await;
    let state = try_read_app_state(platform).await;
    (state, recovery)
}

/// Read the pair for a state-changing operation, discarding the recovery metadata.
pub async fn try_read_app_state_for_write(
    platform: &dyn Platform,
) -> Result<Option<AppState>, String> {
    try_read_app_state_for_write_with_recovery(platform)
        .await
        .map(|(state, _)| state)
}

/// Refuse to read a pair a write left mid-commit: completing it belongs to the write
/// path, which holds [`COMMIT`] and so can prove no commit is in flight. A reader that
/// did it could consume a staged payload the writer still needs.
///
/// A marker file that cannot be read, or that is not a commit of this build, is
/// refused too: ignoring it would accept a pair another writer may have left half
/// replaced, so the file has to be looked at, not assumed away.
/// Set right before [`refuse_interrupted_commit`] reads the marker, so a test can
/// tell a read that is waiting for [`COMMIT`] from one that is merely waiting for a
/// file operation to be scheduled.
#[cfg(test)]
pub(crate) static MARKER_READ_SEEN: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

async fn refuse_interrupted_commit(
    platform: &dyn Platform,
    paths: &BackendPaths,
) -> Result<(), String> {
    #[cfg(test)]
    MARKER_READ_SEEN.store(true, std::sync::atomic::Ordering::SeqCst);
    match platform.read_file(&commit_marker(paths)).await {
        // No marker at all: nothing was interrupted.
        Ok(None) => Ok(()),
        Ok(Some(bytes)) => match recorded_commit(&bytes) {
            Some(recorded) => {
                let kind = interrupted_commit_kind(platform, paths, &recorded).await;
                Err(state_read_error(StateFile::AppState, kind))
            }
            None => Err(state_read_error(
                StateFile::Commit,
                StateReadErrorKind::UnknownCommit,
            )),
        },
        // Present but unreadable: nothing is known about what it names, and the read may
        // simply be retried — unlike bytes that were read and cannot be decoded.
        Err(_) => Err(state_read_error(
            StateFile::Commit,
            StateReadErrorKind::MarkerUnreadable,
        )),
    }
}

/// How a reader should describe the commit marker it found. A payload that is
/// confirmed missing, or holds other bytes than the marker names, cannot be finished
/// by a write, so it needs a replacement backup — that wins over a read error, which
/// a retry may still get past. When no payload is confirmed gone, an unreadable one
/// keeps the retry advice instead of sending the user after a backup.
async fn interrupted_commit_kind(
    platform: &dyn Platform,
    paths: &BackendPaths,
    recorded: &RecordedCommit,
) -> StateReadErrorKind {
    let (profiles, _) =
        resolve_payload(platform, &paths.profiles, &recorded.profiles, recorded.slot).await;
    let (app_state, _) = resolve_payload(
        platform,
        &paths.app_state,
        &recorded.app_state,
        recorded.slot,
    )
    .await;
    if matches!(profiles, PayloadLookup::Missing) || matches!(app_state, PayloadLookup::Missing) {
        return StateReadErrorKind::UnrecoverableCommit;
    }
    StateReadErrorKind::Interrupted
}

/// The stored `profiles.json` alone, for readers that don't need the rest of the
/// state. An absent file is an empty list; a file that cannot be read or sits under
/// an interrupted/unknown commit marker is an error, never an empty list — the UI
/// would otherwise silently lose every profile or read a half-installed pair.
pub async fn try_read_profiles(
    platform: &dyn Platform,
    paths: &BackendPaths,
) -> Result<Vec<Profile>, String> {
    let _commit = COMMIT.lock().await;
    refuse_interrupted_commit(platform, paths).await?;
    Ok(
        try_read_json_with::<Vec<Profile>>(platform, &paths.profiles)
            .await
            .map_err(|e| json_read_error(StateFile::Profiles, e))?
            .unwrap_or_default(),
    )
}

/// `app-state.json` + `profiles.json` upgraded the same way as [`try_read_app_state`],
/// distinguishing a missing file (`Ok(None)`) from read, JSON parse, schema, or shape
/// errors (`Err`). Not normalized: callers that only inspect settings or `active_id`
/// don't need read-side normalization.
pub async fn try_read_state_shell(
    platform: &dyn Platform,
    paths: &BackendPaths,
) -> Result<Option<AppState>, String> {
    read_migrated_state(platform, paths).await
}

/// A cheap fingerprint of the persisted pair and its commit marker: whether each file
/// exists, its size and its modification time. It changes whenever either file is
/// rewritten, which is all a status frame needs to know that its last read is current.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct StateStamp {
    app_state: Option<crate::platform::StateFileStamp>,
    profiles: Option<crate::platform::StateFileStamp>,
    commit: bool,
}

pub async fn state_stamp(platform: &dyn Platform) -> StateStamp {
    let paths = platform.paths();
    StateStamp {
        app_state: platform.state_file_stamp(&paths.app_state).await,
        profiles: platform.state_file_stamp(&paths.profiles).await,
        commit: platform
            .read_file(&commit_marker(paths))
            .await
            .ok()
            .flatten()
            .is_some(),
    }
}

fn file_stamp_is_reliable(stamp: &crate::platform::StateFileStamp) -> bool {
    stamp.identity.is_some() || stamp.change_ns.is_some()
}

fn stamp_is_reliable(stamp: &StateStamp) -> bool {
    stamp.app_state.as_ref().is_none_or(file_stamp_is_reliable)
        && stamp.profiles.as_ref().is_none_or(file_stamp_is_reliable)
}

/// The fields a status frame takes from the saved pair.
#[derive(Debug, Clone)]
pub struct StatusView {
    pub connectivity_check: bool,
    pub active_id: Option<String>,
}

/// [`StatusView`] with the [`StateStamp`] it was read at.
#[derive(Debug, Clone)]
pub struct StatusProjection {
    pub stamp: StateStamp,
    /// The view, or the same failing read the strict path reports.
    pub view: Result<StatusView, String>,
}

/// What the status frame needs from the saved pair, reusing `cached` while the files it
/// was read from are unchanged. The frame is built every second, and the pair is only
/// worth decoding when a save changed it — a large profile list must not be validated
/// once per tick, nor make a concurrent save wait behind that.
pub async fn status_view(
    platform: &dyn Platform,
    cached: Option<&StatusProjection>,
) -> StatusProjection {
    let stamp = state_stamp(platform).await;
    if let Some(cached) = cached
        && cached.stamp == stamp
        && stamp_is_reliable(&stamp)
        && !stamp.commit
    {
        return cached.clone();
    }
    let view = match try_read_state_shell(platform, platform.paths()).await {
        Ok(Some(state)) => Ok(StatusView {
            connectivity_check: state.settings.connectivity_check,
            active_id: state.active_id,
        }),
        Ok(None) => Ok(StatusView {
            connectivity_check: true,
            active_id: None,
        }),
        // A corrupt effective profile list still fails the frame, as every other read.
        Err(e) => Err(e),
    };
    StatusProjection { stamp, view }
}

/// `app-state.json` alone, upgraded the same way, for readers that want the
/// settings or the active id without loading every profile. `None` when the file
/// is missing or unreadable (the reason is logged once by
/// [`try_read_state_shell`]). Not normalized: that needs the profiles (a dangling
/// `active_id` is judged against them).
/// The saved settings alone, validated: `app-state.json` under the commit marker, with
/// no dependence on `profiles.json`. A command that needs only settings — the log cap a
/// trim uses — must keep honouring the user's choice when the profile list is damaged,
/// while a pair under an unfinished commit is still refused and a document that is not
/// an app state is still an error.
pub async fn try_read_settings(
    platform: &dyn Platform,
    paths: &BackendPaths,
) -> Result<Option<kasumi_core::state::AdvancedSettings>, String> {
    let _commit = COMMIT.lock().await;
    refuse_interrupted_commit(platform, paths).await?;
    let Some(app_bytes) = platform
        .read_file(&paths.app_state)
        .await
        .map_err(|_| state_read_error(StateFile::AppState, StateReadErrorKind::Unreadable))?
    else {
        return Ok(None);
    };
    let mut doc = app_state_document(&app_bytes)?;
    kasumi_core::migrate::migrate_app_state(&mut doc);
    // The document is validated the way every other reader validates it: a shell that is
    // not an app state at all (`{}`, a stray field) yields no settings, so a caller never
    // acts on defaults standing in for a corrupt file.
    serde_json::from_value::<AppState>(doc)
        .map(|state| Some(state.settings))
        .map_err(|_| state_read_error(StateFile::AppState, StateReadErrorKind::NotAppState))
}

pub async fn read_state_shell(platform: &dyn Platform, paths: &BackendPaths) -> Option<AppState> {
    try_read_state_shell(platform, paths).await.ok().flatten()
}

/// Read the app-state + profiles pair just far enough to find the log level, so a
/// process can adopt the user's verbosity before it has said anything. `None` when
/// the state is unreadable or the user never chose one — the facade's own default
/// then stands.
pub async fn read_app_log_level(platform: &dyn Platform) -> Option<LevelFilter> {
    // The settings alone: a valid shell still carries the user's level when the profile
    // list is damaged, and resetting the process level over that would lose their choice.
    match try_read_settings(platform, platform.paths()).await {
        Ok(Some(settings)) => level_filter(settings.app_log_level),
        _ => None,
    }
}

/// The one place the stored level is translated, so the settings enum and the
/// facade's scale cannot drift apart.
pub fn level_filter(level: Option<LogLevel>) -> Option<LevelFilter> {
    Some(match level? {
        LogLevel::Debug => LevelFilter::Debug,
        LogLevel::Info => LevelFilter::Info,
        LogLevel::Warning => LevelFilter::Warn,
        LogLevel::Error => LevelFilter::Error,
        LogLevel::None => LevelFilter::Off,
    })
}

/// Apply the stored log level to the running process. Called once at startup by
/// every process and again on every persisted state change, so changing the setting
/// takes effect without a restart — the filter is consulted per record, which is the
/// only reason the level can move at all.
pub async fn apply_app_log_level(platform: &dyn Platform) {
    if let Some(level) = read_app_log_level(platform).await {
        kasumi_log::set_level(level);
    } else {
        kasumi_log::reset_level();
    }
}

/// Serialize a state and write both files as one commit.
pub async fn write_app_state(platform: &dyn Platform, state: &AppState) -> std::io::Result<()> {
    write_app_state_with_intent(platform, state, None).await
}

/// The mutation a commit carries: the SHA-256 digest of the
/// [`kasumi_core::mutate::MutationIntent`] and the id of the request that asked for
/// it. The digest says what was applied, the id says who may retry it: two clients
/// with the same intent are two edits, so only the request that made the commit
/// finds its record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CommitIntent {
    pub sha: String,
    pub request: String,
}

impl CommitIntent {
    pub(crate) fn new(sha: impl Into<String>, request: impl Into<String>) -> Self {
        Self {
            sha: sha.into(),
            request: request.into(),
        }
    }
}

/// Whether a recorded request accounts for this one. Only the same request does: a
/// record without an id belongs to nobody in particular, and letting it stand in for a
/// request would silently swallow that edit. Applying the edit twice for a legacy
/// record is the cheaper mistake.
pub(crate) fn request_matches(recorded: Option<&str>, request: &str) -> bool {
    recorded == Some(request)
}

/// Serialize a state and write both files as one commit, optionally recording the
/// intent that produced it so retrying an interrupted mutation does not replay an
/// already-committed edit.
pub(crate) async fn write_app_state_with_intent(
    platform: &dyn Platform,
    state: &AppState,
    intent: Option<&CommitIntent>,
) -> std::io::Result<()> {
    write_app_state_with_intent_committing(platform, state, intent, false).await
}

/// The same write, saying whether this commit replaces the state wholesale (a restore
/// over corrupt files, or an explicit repair of an unreadable retry record) so the
/// records of the history it replaces go with it.
pub(crate) async fn write_app_state_with_intent_committing(
    platform: &dyn Platform,
    state: &AppState,
    intent: Option<&CommitIntent>,
    reset_history: bool,
) -> std::io::Result<()> {
    let _g = COMMIT.lock().await;
    stage_with_intent(platform, state, intent, reset_history).await?;
    install(platform).await
}

/// Why recovering from unreadable state by preserving `.corrupt` snapshots and
/// writing a replacement failed.
#[derive(Debug)]
pub(crate) enum CorruptRecoveryError {
    /// An existing state, commit, or staged file could not be read to preserve
    /// its bytes (e.g. `PermissionDenied` or a directory in its place).
    Unreadable,
    /// Writing a `.corrupt` snapshot or committing the replacement failed.
    Write(std::io::Error),
}

fn corrupt_backup_path(path: &Path, n: u32) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    if n <= 1 {
        os.push(".corrupt");
    } else {
        os.push(format!(".corrupt.{n}"));
    }
    PathBuf::from(os)
}

async fn write_corrupt_snapshot(
    platform: &dyn Platform,
    path: &Path,
    bytes: &[u8],
) -> std::io::Result<PathBuf> {
    for n in 1..=10_000u32 {
        let candidate = corrupt_backup_path(path, n);
        match platform
            .write_file(&candidate, bytes, crate::platform::WriteMode::CreateNew)
            .await
        {
            Ok(()) => return Ok(candidate),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "too many corrupt state backups",
    ))
}

/// Preserve any existing state, commit, or staged files as `.corrupt` siblings
/// (`.corrupt`, `.corrupt.2`, …) and commit `next` under [`COMMIT`].
///
/// Every existing file is read before anything on disk changes: if reading any
/// file fails with an error other than `NotFound` (such as `PermissionDenied` or
/// a directory in its place), nothing is created, removed, or overwritten and
/// `Err(CorruptRecoveryError::Unreadable)` is returned so the caller can surface
/// the original read error.
///
/// Holding [`COMMIT`] across both preservation and `stage` + `install` prevents
/// concurrent readers or background updaters from observing an intermediate state,
/// and letting `stage` + `install` replace and drop `app-state.commit` / `.staged`
/// ensures a failed `stage` never drops an `UnknownCommit` marker prematurely.
pub(crate) async fn preserve_corrupt_and_write_app_state(
    platform: &dyn Platform,
    next: &AppState,
    intent: Option<&CommitIntent>,
) -> Result<(), CorruptRecoveryError> {
    let _g = COMMIT.lock().await;
    let paths = platform.paths();
    let commit = commit_marker(paths);
    let receipt = commit_receipt(paths);
    let staged_app = staged(&paths.app_state);
    let staged_profiles = staged(&paths.profiles);
    let staged_app_alt = staged_alt(&paths.app_state);
    let staged_profiles_alt = staged_alt(&paths.profiles);
    let candidates = [
        &paths.app_state,
        &paths.profiles,
        &commit,
        &receipt,
        &staged_app,
        &staged_profiles,
        &staged_app_alt,
        &staged_profiles_alt,
    ];

    let mut snapshots: Vec<(&Path, Vec<u8>)> = Vec::new();
    for path in candidates {
        match platform.read_file(path).await {
            Ok(Some(bytes)) => snapshots.push((path.as_path(), bytes)),
            Ok(None) => {}
            Err(_) => return Err(CorruptRecoveryError::Unreadable),
        }
    }

    let mut created: Vec<PathBuf> = Vec::new();
    for (path, bytes) in &snapshots {
        match write_corrupt_snapshot(platform, path, bytes).await {
            Ok(dest) => created.push(dest),
            Err(e) => {
                for p in created {
                    let _ = platform.remove_file(&p).await;
                }
                return Err(CorruptRecoveryError::Write(e));
            }
        }
    }

    if !snapshots.is_empty() {
        ks_warn!(
            Area::State,
            "preserved {} unreadable state file(s) before backup replace",
            snapshots.len()
        );
    }

    // The reset is part of the commit itself (see `stage_with_intent`), so its
    // durability is tied to the replacement: a failure before the marker goes leaves
    // the old pair and the old record together, which is what a retry needs.
    stage_with_intent(platform, next, intent, true)
        .await
        .map_err(CorruptRecoveryError::Write)?;
    install(platform).await.map_err(CorruptRecoveryError::Write)
}

/// The marker that names a pair of staged payloads as one commit of this backend's
/// own. Its presence after a crash is what makes an interrupted write recoverable
/// while an orphaned `profiles.json` nobody vouches for stays an error.
const COMMIT_VERSION: u64 = 1;

/// Held for a whole commit — staging and installation — and by every strict read for
/// its snapshot, so no commit can interleave with a read or with another commit.
/// Readers only ever wait for it: finishing an interrupted commit is the write path's
/// job, never a reader's.
static COMMIT: Mutex<()> = Mutex::const_new(());

fn commit_marker(paths: &BackendPaths) -> PathBuf {
    paths.app_state.with_extension("commit")
}

fn commit_receipt(paths: &BackendPaths) -> PathBuf {
    paths.app_state.with_extension("receipt")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum CommitSlot {
    #[default]
    Primary,
    Alt,
}

impl CommitSlot {
    fn other(self) -> Self {
        match self {
            Self::Primary => Self::Alt,
            Self::Alt => Self::Primary,
        }
    }

    fn staged_path(self, path: &Path) -> PathBuf {
        match self {
            Self::Primary => staged(path),
            Self::Alt => staged_alt(path),
        }
    }
}

fn staged(path: &Path) -> PathBuf {
    path.with_extension("staged")
}

fn staged_alt(path: &Path) -> PathBuf {
    path.with_extension("staged.alt")
}

async fn remove_staged_files(platform: &dyn Platform, paths: &BackendPaths) {
    for path in [
        staged(&paths.profiles),
        staged_alt(&paths.profiles),
        staged(&paths.app_state),
        staged_alt(&paths.app_state),
    ] {
        let _ = platform.remove_file(&path).await;
    }
}

/// How long a completed request stays recognizable, so a client whose reply was lost
/// (a dropped WebSocket, a reloaded page) retries into its own record instead of
/// applying the edit a second time. Chosen without a protocol change: longer than any
/// reply timeout and than a user's immediate retry, and short enough that a handful of
/// records turn over — an identical edit made deliberately after the window is a new
/// edit, which is what a fresh request id gives anyway.
const RETRY_WINDOW_MS: u64 = 120_000;

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Whether a record still answers for its request.
fn record_is_live(entry: &ReceiptEntry) -> bool {
    entry.at == 0 || now_ms().saturating_sub(entry.at) < RETRY_WINDOW_MS
}

/// How many retry records the receipt keeps. Every edit of the retry window has a
/// record, so the bound has to cover far more than one edit in flight: a handful of
/// editors cannot fill it inside the window, and it keeps the file from growing without
/// bound. A commit that would exceed it is refused before any state file changes, because
/// dropping a record would let its retry apply the edit twice.
const MAX_RECEIPT_ENTRIES: usize = 16;

/// One applied edit, waiting to be claimed by the retry of the request that made it.
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ReceiptEntry {
    /// SHA-256 digest of the mutation the edit applied.
    intent: String,
    /// When the edit was recorded (epoch ms), so a record that outlived the retry
    /// window stops answering for its request. `0` is a record from before this field
    /// existed and keeps answering until it is replaced.
    #[serde(default)]
    at: u64,
    /// The requests that made this edit. Empty for a record written before request
    /// ids existed — such a record belongs to no request in particular.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    requests: Vec<String>,
    /// The pair installed when the record was last written.
    app_state: String,
    profiles: String,
}

/// The records of edits this backend has applied but not yet reported to a retrying
/// client. Kept per intent: another client's commit must not erase somebody else's
/// retry, and a retry must not apply its edit twice.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CommitReceipt {
    version: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    entries: Vec<ReceiptEntry>,
    /// A single-intent receipt written before this list existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    intent: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    requests: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    request_id: Option<String>,
    /// When the single-intent receipt was written, for receipts from before the list
    /// shape carried timestamps themselves.
    #[serde(default)]
    at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    app_state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    profiles: Option<String>,
}

impl CommitReceipt {
    /// The entries, a single-intent receipt from before this list read as one.
    fn entries(&self) -> Vec<ReceiptEntry> {
        if !self.entries.is_empty() {
            return self.entries.clone();
        }
        match (&self.intent, &self.app_state, &self.profiles) {
            (Some(intent), Some(app_state), Some(profiles)) => {
                let mut requests = self.requests.clone();
                if let Some(legacy) = &self.request_id
                    && !requests.contains(legacy)
                {
                    requests.push(legacy.clone());
                }
                vec![ReceiptEntry {
                    intent: intent.clone(),
                    at: self.at,
                    requests,
                    app_state: app_state.clone(),
                    profiles: profiles.clone(),
                }]
            }
            _ => Vec::new(),
        }
    }

    fn from_entries(entries: Vec<ReceiptEntry>) -> Self {
        Self {
            version: COMMIT_VERSION,
            entries,
            intent: None,
            requests: Vec::new(),
            request_id: None,
            at: 0,
            app_state: None,
            profiles: None,
        }
    }
}

/// What reading the receipt file says.
enum ReceiptRead {
    Found(CommitReceipt),
    /// No receipt file at all: nothing to match.
    Absent,
    /// The file exists and was read, but is not a receipt this build writes (or is a
    /// version it cannot interpret). Answering "no match" would let a retry apply an
    /// edit that may already be applied; rewriting it needs an explicit replace.
    Malformed,
    /// The file exists but could not be read at all: the question was not answered.
    Unreadable,
}

/// Whether the parsed document carries every key one of this build's receipt shapes
/// always writes, either the list shape (`version` + a non-empty `entries`) or the
/// single-intent one a receipt had before the list (`version`, `intent`, and the pair
/// hashes). Presence only: this is about recognising the file, not about trusting the
/// values in it. A document missing any of them is not a receipt this build wrote, and
/// treating its silence as "nothing recorded" would replay whatever it stands for.
fn receipt_shape_is_complete(doc: &Value) -> bool {
    let Some(obj) = doc.as_object() else {
        return false;
    };
    if !obj.contains_key("version") {
        return false;
    }
    if let Some(entries) = obj.get("entries") {
        return entries
            .as_array()
            .is_some_and(|entries| !entries.is_empty());
    }
    ["intent", "appState", "profiles"]
        .iter()
        .all(|key| obj.contains_key(*key))
}

async fn read_commit_receipt_state(platform: &dyn Platform, paths: &BackendPaths) -> ReceiptRead {
    let bytes = match platform.read_file(&commit_receipt(paths)).await {
        Ok(Some(bytes)) => bytes,
        Ok(None) => return ReceiptRead::Absent,
        Err(_) => return ReceiptRead::Unreadable,
    };
    let Ok(doc) = serde_json::from_slice::<Value>(&bytes) else {
        return ReceiptRead::Malformed;
    };
    if !receipt_shape_is_complete(&doc) {
        return ReceiptRead::Malformed;
    }
    match serde_json::from_slice::<CommitReceipt>(&bytes) {
        Ok(receipt) if receipt.version == COMMIT_VERSION => ReceiptRead::Found(receipt),
        // Corrupt, or a version this build does not know: what it records is unknown,
        // and guessing "nothing" would replay whatever it is standing for.
        _ => ReceiptRead::Malformed,
    }
}

/// A receipt's content, when there is a readable one of this build's.
#[cfg(test)]
async fn read_commit_receipt(
    platform: &dyn Platform,
    paths: &BackendPaths,
) -> Option<CommitReceipt> {
    match read_commit_receipt_state(platform, paths).await {
        ReceiptRead::Found(receipt) => Some(receipt),
        _ => None,
    }
}

/// Remove the receipt file. Returns an error when the removal cannot be made
/// durable — the record may come back after a power loss, so the caller must not
/// believe it is gone — putting the bytes back as it reports that.
async fn clear_commit_receipt_unlocked(
    platform: &dyn Platform,
    paths: &BackendPaths,
) -> std::io::Result<()> {
    let receipt = commit_receipt(paths);
    let bytes = match platform.read_file(&receipt).await {
        Ok(Some(bytes)) => bytes,
        // Nothing on file is nothing to remove, and a record that cannot be read is
        // not ours to delete.
        _ => return Ok(()),
    };
    match platform.remove_file(&receipt).await {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            ks_warn!(Area::State, "cannot remove commit receipt: {e}");
            return Err(e);
        }
    }
    if let Err(e) = sync_parent_dir(platform, &receipt).await {
        // The removal is not durable. Put the record back, so what a retry finds on
        // disk is what this process knows, and report the failure: a removal nobody
        // can vouch for is not a removal.
        ks_warn!(Area::State, "cannot remove commit receipt: {e}");
        if let Err(put_back) = write_synced(platform, &receipt, &bytes).await {
            ks_warn!(Area::State, "cannot restore commit receipt: {put_back}");
            return Err(put_back);
        }
        return Err(e);
    }
    Ok(())
}

/// Remove any persisted commit receipt. Takes [`COMMIT`], so a receipt a concurrent
/// write is installing cannot be lost.
#[cfg(test)]
pub(crate) async fn clear_commit_receipt(platform: &dyn Platform) -> std::io::Result<()> {
    let _g = COMMIT.lock().await;
    clear_commit_receipt_unlocked(platform, platform.paths()).await
}

/// Drop `intent`'s request from the receipt. Production never spends a record — it
/// answers for its request until the retry window closes — so this exists for the
/// tests that check the window and the per-request scoping directly.
#[cfg(test)]
pub(crate) async fn consume_commit_receipt(
    platform: &dyn Platform,
    intent: &CommitIntent,
) -> std::io::Result<()> {
    let _g = COMMIT.lock().await;
    consume_commit_receipt_unlocked(platform, platform.paths(), intent).await
}

#[cfg(test)]
async fn consume_commit_receipt_unlocked(
    platform: &dyn Platform,
    paths: &BackendPaths,
    intent: &CommitIntent,
) -> std::io::Result<()> {
    let Some(receipt) = read_commit_receipt(platform, paths).await else {
        return Ok(());
    };
    let mut entries = receipt.entries();
    let mut changed = false;
    for entry in entries.iter_mut() {
        if entry.intent != intent.sha {
            continue;
        }
        let before = entry.requests.len();
        entry.requests.retain(|r| *r != intent.request);
        changed |= entry.requests.len() != before;
    }
    if !changed {
        return Ok(());
    }
    entries.retain(|entry| !entry.requests.is_empty());
    write_receipt_entries(platform, paths, entries).await
}

/// Persist `entries`, or remove the receipt when nothing is left to remember.
///
/// A write that cannot be made durable reports the error and puts the previous record
/// back: the new bytes are already live by the time the directory flush can fail, and a
/// retry that no longer finds its record would apply its edit a second time.
async fn write_receipt_entries(
    platform: &dyn Platform,
    paths: &BackendPaths,
    entries: Vec<ReceiptEntry>,
) -> std::io::Result<()> {
    if entries.is_empty() {
        return clear_commit_receipt_unlocked(platform, paths).await;
    }
    let receipt_path = commit_receipt(paths);
    let previous = platform.read_file(&receipt_path).await.ok().flatten();
    let receipt = CommitReceipt::from_entries(entries);
    let bytes = to_json(&receipt)?;
    if let Err(e) = write_synced(platform, &receipt_path, &bytes).await {
        if let Some(previous) = previous
            && let Err(put_back) = write_synced(platform, &receipt_path, &previous).await
        {
            ks_warn!(Area::State, "cannot restore commit receipt: {put_back}");
            return Err(put_back);
        }
        return Err(e);
    }
    Ok(())
}

/// A commit that cannot retain its own retry record is refused before either state
/// file changes: an evicted record would let a lost reply retry the edit over a
/// history that no longer names it.
fn entry_matches_pair(entry: &ReceiptEntry, pair: &ReplacedPair) -> bool {
    match (pair.app_state(), pair.profiles()) {
        (Some(app), Some(profiles)) => entry.app_state == app && entry.profiles == profiles,
        _ => false,
    }
}

async fn ensure_receipt_room(
    platform: &dyn Platform,
    paths: &BackendPaths,
    intent: &CommitIntent,
    current: &ReplacedPair,
) -> std::io::Result<()> {
    if intent.request.is_empty() {
        return Ok(());
    }
    let mut entries = match read_commit_receipt_state(platform, paths).await {
        ReceiptRead::Found(receipt) => receipt.entries(),
        ReceiptRead::Absent => return Ok(()),
        // Unknown: write_commit_receipt leaves it as-is; it does not make room,
        // but refusing here would change that contract. An explicit repair resets it.
        ReceiptRead::Malformed | ReceiptRead::Unreadable => return Ok(()),
    };
    entries.retain(record_is_live);
    let recorded_here = entries.iter().any(|e| e.intent == intent.sha);
    if recorded_here {
        return Ok(());
    }
    // Only receipts that still belong to the current pair occupy room in the receipt
    // this commit will write. Entries from a different state history are dropped by
    // write_commit_receipt, so counting them would block a valid restore.
    let live_for_current = entries
        .iter()
        .filter(|e| entry_matches_pair(e, current))
        .count();
    if live_for_current < MAX_RECEIPT_ENTRIES {
        return Ok(());
    }
    Err(std::io::Error::other(
        "too many recent edits are still waiting for confirmation; wait a moment and try again",
    ))
}

/// Persist the records a commit leaves for its retry. No record is ever dropped for
/// being out of date: a later commit re-binds every record's hashes to the pair it
/// installs, because the edit each one names is part of that pair's history whatever
/// else changed around it. A commit of another intent therefore does not erase a
/// record somebody is still going to retry, and a full live list is refused before
/// any state file changes rather than evicting a record whose retry could replay.
async fn write_commit_receipt(
    platform: &dyn Platform,
    paths: &BackendPaths,
    recorded: &RecordedCommit,
    inherit: bool,
    replaced_app_state: Option<&str>,
    replaced_profiles: Option<&str>,
) -> std::io::Result<()> {
    let mut entries = match read_commit_receipt_state(platform, paths).await {
        // A replacement keeps no history, so nothing already on file survives it.
        _ if !inherit => Vec::new(),
        ReceiptRead::Found(receipt) => receipt.entries(),
        ReceiptRead::Absent => Vec::new(),
        // What this record says is unknown, so nothing here may decide it said nothing:
        // the bytes stay exactly as they are for a retry to be told so.
        ReceiptRead::Malformed | ReceiptRead::Unreadable => {
            ks_warn!(
                Area::State,
                "commit receipt is unreadable; leaving it as it is"
            );
            return Ok(());
        }
    };
    // A record past the retry window stops standing for its request. The rest are
    // rebound to the pair this commit installs only when they matched the pair being
    // replaced: a record that never named that pair must not be made to name the new
    // one, or a later retry would report Applied for an edit the restored history never
    // contained. Matching the output hashes alone is not enough — a stale history can
    // name the same bytes — so only the current intent's own record is kept by identity.
    entries.retain(record_is_live);
    let current_intent = recorded.intent.as_deref();
    let replaced = ReplacedPair::from_hashes(
        replaced_app_state.map(str::to_owned),
        replaced_profiles.map(str::to_owned),
    );
    entries.retain(|entry| {
        if Some(entry.intent.as_str()) == current_intent {
            return true;
        }
        entry_matches_pair(entry, &replaced)
    });
    if let Some(sha) = &recorded.intent {
        let mut recorded_here = false;
        if let Some(entry) = entries.iter_mut().find(|entry| entry.intent == *sha) {
            recorded_here = true;
            entry.at = now_ms();
            if let Some(request) = &recorded.request
                && !request.is_empty()
                && !entry.requests.contains(request)
            {
                entry.requests.push(request.clone());
            }
        }
        if !recorded_here {
            // Full of live records that still belong to this history: dropping one would
            // let its lost reply replay. stage_with_intent refuses before staging, so
            // reaching this means the list changed between the check and the write.
            if entries.len() >= MAX_RECEIPT_ENTRIES {
                return Err(std::io::Error::other(
                    "too many recent edits are still waiting for confirmation; wait a moment and try again",
                ));
            }
            entries.push(ReceiptEntry {
                intent: sha.clone(),
                at: now_ms(),
                requests: recorded
                    .request
                    .clone()
                    .filter(|r| !r.is_empty())
                    .into_iter()
                    .collect(),
                app_state: String::new(),
                profiles: String::new(),
            });
        }
    }
    if entries.is_empty() {
        return clear_commit_receipt_unlocked(platform, paths).await;
    }
    for entry in entries.iter_mut() {
        entry.app_state.clone_from(&recorded.app_state);
        entry.profiles.clone_from(&recorded.profiles);
    }
    write_receipt_entries(platform, paths, entries).await
}

/// Whether `app-state.receipt` records `intent` as applied to the exact files
/// installed on disk. A record without request ids belongs to no request in
/// particular, so it never stands in for one: the edit applies and its own commit
/// replaces the record.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ReceiptMatch {
    /// The record names this request on the pair that is installed.
    Applied,
    /// The record verifiably does not name this request, or describes a pair that is
    /// not the one on disk.
    NotApplied,
    /// A readable record named this request, but its retry window closed: the outcome
    /// is no longer verifiable, so replaying the write would risk overwriting newer
    /// state.
    Expired,
    /// A readable record this build cannot interpret (corrupt, or a later shape).
    Malformed,
    /// The record or a hash could not be read: the question was not answered.
    Unreadable(String),
}

pub(crate) async fn matches_commit_receipt(
    platform: &dyn Platform,
    intent: &CommitIntent,
) -> ReceiptMatch {
    let _g = COMMIT.lock().await;
    let paths = platform.paths();
    let receipt = match read_commit_receipt_state(platform, paths).await {
        ReceiptRead::Found(receipt) => receipt,
        ReceiptRead::Absent => return ReceiptMatch::NotApplied,
        // Unknown records: applying the edit again could apply it twice, and rewriting
        // them would throw away whatever they say, so the caller is told which it is.
        ReceiptRead::Malformed => return ReceiptMatch::Malformed,
        ReceiptRead::Unreadable => {
            return ReceiptMatch::Unreadable(state_read_error(
                StateFile::AppState,
                StateReadErrorKind::Unreadable,
            ));
        }
    };
    if intent.request.is_empty() {
        return ReceiptMatch::NotApplied;
    }
    let mut expired_match = false;
    let mut matched = None;
    for entry in receipt.entries() {
        if entry.intent == intent.sha && entry.requests.contains(&intent.request) {
            if record_is_live(&entry) {
                matched = Some(entry);
                break;
            }
            expired_match = true;
        }
    }
    let Some(entry) = matched else {
        return if expired_match {
            ReceiptMatch::Expired
        } else {
            ReceiptMatch::NotApplied
        };
    };
    match (
        file_hash_state(platform, &paths.app_state, &entry.app_state)
            .await
            .0,
        file_hash_state(platform, &paths.profiles, &entry.profiles)
            .await
            .0,
    ) {
        (FileHash::Match, FileHash::Match) => ReceiptMatch::Applied,
        // The pair is verifiably not the one the record names: the record is stale.
        (FileHash::Mismatch | FileHash::Missing, _)
        | (_, FileHash::Mismatch | FileHash::Missing) => ReceiptMatch::NotApplied,
        // A hash could not be read, so whether the pair is the recorded one is unknown.
        _ => ReceiptMatch::Unreadable(state_read_error(
            StateFile::AppState,
            StateReadErrorKind::Unreadable,
        )),
    }
}

/// Copy a malformed receipt aside (`app-state.receipt.corrupt`) before a replacement
/// resets the history it records, so nothing it named is lost silently.
pub(crate) async fn preserve_commit_receipt(platform: &dyn Platform) -> std::io::Result<()> {
    let _g = COMMIT.lock().await;
    let paths = platform.paths();
    let receipt = commit_receipt(paths);
    let Some(bytes) = platform.read_file(&receipt).await? else {
        return Ok(());
    };
    write_corrupt_snapshot(platform, &receipt, &bytes)
        .await
        .map(|_| ())
}

fn to_json(value: &impl Serialize) -> std::io::Result<Vec<u8>> {
    serde_json::to_vec(value).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
}

pub(crate) fn sha256(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Hash of a file's current bytes, distinguishing verified absence (`Ok(None)`) from
/// a read that could not be answered (`Err`). A caller that treats the two the same
/// can drop a retry receipt for a pair it could not actually read.
async fn current_file_hash(
    platform: &dyn Platform,
    path: &Path,
) -> std::io::Result<Option<String>> {
    match platform.read_file(path).await {
        Ok(Some(bytes)) => Ok(Some(sha256(&bytes))),
        Ok(None) => Ok(None),
        Err(e) => Err(e),
    }
}

async fn current_pair_identity(
    platform: &dyn Platform,
    paths: &BackendPaths,
) -> std::io::Result<ReplacedPair> {
    let app_state = current_file_hash(platform, &paths.app_state)
        .await
        .map_err(|_| {
            std::io::Error::other(state_read_error(
                StateFile::AppState,
                StateReadErrorKind::Unreadable,
            ))
        })?;
    let profiles = current_file_hash(platform, &paths.profiles)
        .await
        .map_err(|_| {
            std::io::Error::other(state_read_error(
                StateFile::Profiles,
                StateReadErrorKind::Unreadable,
            ))
        })?;
    Ok(ReplacedPair::from_hashes(app_state, profiles))
}

async fn sync_parent_dir(platform: &dyn Platform, path: &Path) -> std::io::Result<()> {
    platform
        .sync_dir(
            path.parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new(".")),
        )
        .await
}

/// Write `bytes` to `path` so the content is durable before it is visible: the
/// platform owns the file primitives ([`crate::platform::WriteMode`]), this only says
/// that a commit's files are always replaced wholesale.
async fn write_synced(platform: &dyn Platform, path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    platform
        .write_file(path, bytes, crate::platform::WriteMode::Replace)
        .await
}

/// The first half of a commit: both payloads and the marker naming their hashes,
/// durable, with neither visible file touched. A failure here leaves the pair on disk
/// exactly as it was, so a full disk surfaces before anything changes and the retry
/// works once there is room.
#[cfg(test)]
pub(crate) async fn stage(platform: &dyn Platform, state: &AppState) -> std::io::Result<()> {
    stage_with_intent(platform, state, None, false).await
}

/// Stage the pair, and say whether this commit replaces the state wholesale (a backup
/// restore over corrupt files) so the retry records of the old history go with it.
pub(crate) async fn stage_with_intent(
    platform: &dyn Platform,
    state: &AppState,
    intent: Option<&CommitIntent>,
    reset_history: bool,
) -> std::io::Result<()> {
    let paths = platform.paths();
    // An ordinary commit needs the pair it replaces before the marker is published:
    // receipt room is validated against it, and the marker records it so a later rebind
    // never guesses an unreadable file as absent. A reset discards history, so its
    // replaced identity is never consulted.
    let replaced = if reset_history {
        None
    } else {
        Some(current_pair_identity(platform, paths).await?)
    };
    // A commit that cannot keep its own retry record is refused before any state
    // file changes: dropping an older record would let its lost reply replay.
    if !reset_history && let (Some(intent), Some(current)) = (intent, replaced.as_ref()) {
        ensure_receipt_room(platform, paths, intent, current).await?;
    }
    // Which slot is free depends on the marker: a marker that cannot be read might
    // name either one, and writing over the payload it names would leave the next
    // recovery with a marker nothing matches. The read error is the answer instead.
    let slot = match platform.read_file(&commit_marker(paths)).await {
        Ok(None) => CommitSlot::Primary,
        Ok(Some(bytes)) => match recorded_commit(&bytes) {
            Some(existing) => existing.slot.other(),
            None => CommitSlot::Alt,
        },
        Err(e) => return Err(e),
    };
    let mut shell = state.clone();
    shell.profiles = Vec::new();
    // A typed state has the current shape whatever version it was handed over
    // with (the UI's wholesale replace carries none), and a lower stamp would
    // run the migrations over it again on the next read.
    shell.schema_version = kasumi_core::migrate::SCHEMA_VERSION;
    let profiles = to_json(&state.profiles)?;
    let app_state = to_json(&shell)?;
    write_synced(platform, &slot.staged_path(&paths.profiles), &profiles).await?;
    write_synced(platform, &slot.staged_path(&paths.app_state), &app_state).await?;
    let mut marker = serde_json::json!({
        "version": COMMIT_VERSION,
        "appState": sha256(&app_state),
        "profiles": sha256(&profiles),
    });
    if slot == CommitSlot::Alt {
        marker["slot"] = Value::String("alt".into());
    }
    if reset_history {
        marker["reset"] = Value::Bool(true);
    }
    if let Some(replaced) = replaced {
        marker["replaced"] = serde_json::json!({
            "appState": replaced.app_state,
            "profiles": replaced.profiles,
        });
    }
    if let Some(intent) = intent {
        marker["intent"] = Value::String(intent.sha.clone());
        if !intent.request.is_empty() {
            marker["request"] = Value::String(intent.request.clone());
        }
    }
    write_synced(
        platform,
        &commit_marker(paths),
        &serde_json::to_vec(&marker).map_err(invalid_data)?,
    )
    .await
}

/// The second half: the staged payloads land and the marker goes, so a commit that
/// ran to the end leaves nothing of its own behind. A crash between the two renames
/// leaves the marker in place for [`finish_interrupted_commit`] to finish.
async fn install(platform: &dyn Platform) -> std::io::Result<()> {
    let paths = platform.paths();
    let marker_bytes = platform
        .read_file(&commit_marker(paths))
        .await?
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "no commit marker"))?;
    let recorded = recorded_commit(&marker_bytes).ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid commit marker")
    })?;
    // A marker written by this build carries the previous pair's identity; an older
    // marker does not, so read it now — but never guess. If either file cannot be read,
    // stop before touching a live file: a receipt rebound against a guessed-absent pair
    // would drop the record of an edit that already landed. A reset discards history, so
    // its replaced identity is never consulted.
    let replaced = if recorded.reset {
        ReplacedPair::default()
    } else {
        match &recorded.replaced {
            Some(replaced) => replaced.clone(),
            None => current_pair_identity(platform, paths).await?,
        }
    };
    platform
        .rename_file(&recorded.slot.staged_path(&paths.profiles), &paths.profiles)
        .await?;
    sync_parent_dir(platform, &paths.profiles).await?;
    platform
        .rename_file(
            &recorded.slot.staged_path(&paths.app_state),
            &paths.app_state,
        )
        .await?;
    sync_parent_dir(platform, &paths.app_state).await?;
    remove_staged_files(platform, paths).await;
    // A wholesale replacement discards the history the retry records describe, so it
    // writes its own record alone — and does so, durably, before the marker goes: a
    // flush that fails here leaves the marker, so the same commit is finished again.
    write_commit_receipt(
        platform,
        paths,
        &recorded,
        !recorded.reset,
        replaced.app_state(),
        replaced.profiles(),
    )
    .await?;
    match drop_marker(platform, paths).await {
        MarkerDrop::Done => {}
        MarkerDrop::Unflushed(e) | MarkerDrop::Failed(e) => return Err(e),
    }
    // The record stays: this commit landed, but its caller has not been told yet, and a
    // reply lost on the way (a dropped WebSocket, a reloaded page) would otherwise make
    // the retry apply the edit a second time. It answers for the request until the retry
    // window closes (see `RETRY_WINDOW_MS`), and a new request id still applies.
    Ok(())
}

/// How removing the commit marker went. The difference matters: a marker that is
/// still there keeps the commit unfinished, while one that was removed and only failed
/// to reach its directory entry is finished — the removal itself is on disk.
enum MarkerDrop {
    Done,
    /// Removed, but the directory flush failed.
    Unflushed(std::io::Error),
    /// Not removed.
    Failed(std::io::Error),
}

async fn drop_marker(platform: &dyn Platform, paths: &BackendPaths) -> MarkerDrop {
    let marker = commit_marker(paths);
    match platform.remove_file(&marker).await {
        Ok(()) => {}
        // A marker another process already dropped is not this commit's failure.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return MarkerDrop::Failed(e),
    }
    match sync_parent_dir(platform, &paths.app_state).await {
        Ok(()) => MarkerDrop::Done,
        Err(e) => MarkerDrop::Unflushed(e),
    }
}

fn invalid_data(e: serde_json::Error) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, e)
}

/// Outcome of [`finish_interrupted_commit`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CommitRecovery {
    /// `true` only when an interrupted commit was completed and its marker dropped.
    pub recovered: bool,
    /// Optional SHA-256 digest of the mutation intent recorded in the recovered marker.
    pub intent_sha: Option<String>,
    /// The request that asked for the recovered mutation, when the marker recorded one.
    pub request: Option<String>,
    /// The marker is still present and the failure looks transient, so another attempt
    /// may finish it. `false` when there is nothing to recover, when recovery landed,
    /// or when the commit is invalid and needs user action.
    pub retryable: bool,
}

impl CommitRecovery {
    /// Whether this recovery already applied `intent`, so replaying it would apply
    /// the edit twice.
    pub(crate) fn completed(&self, intent: &CommitIntent) -> bool {
        self.recovered
            && self.intent_sha.as_deref() == Some(intent.sha.as_str())
            && request_matches(self.request.as_deref(), &intent.request)
    }
}

enum PayloadSource {
    Installed,
    Staged(PathBuf),
}

enum PayloadLookup {
    Found(PayloadSource),
    Missing,
    /// The copy exists but could not be read, so it may still hold the payload.
    Unreadable,
}

fn live_identity(live: FileHash, live_hash: Option<String>) -> Option<Option<String>> {
    match live {
        FileHash::Match | FileHash::Mismatch => Some(live_hash),
        FileHash::Missing => Some(None),
        FileHash::Unreadable => None,
    }
}

async fn resolve_payload(
    platform: &dyn Platform,
    path: &Path,
    recorded: &str,
    slot: CommitSlot,
) -> (PayloadLookup, Option<Option<String>>) {
    let (live, live_hash) = file_hash_state(platform, path, recorded).await;
    let identity = live_identity(live, live_hash.clone());
    if matches!(live, FileHash::Match) {
        return (PayloadLookup::Found(PayloadSource::Installed), identity);
    }
    // The staged copy is checked even when the live file cannot be read: a rename of a
    // payload the marker vouches for is what finishing the commit is for.
    let staged_path = slot.staged_path(path);
    match file_hash_state(platform, &staged_path, recorded).await.0 {
        FileHash::Match => (
            PayloadLookup::Found(PayloadSource::Staged(staged_path)),
            identity,
        ),
        FileHash::Unreadable => (PayloadLookup::Unreadable, identity),
        // Neither copy is the recorded payload. With the live bytes unknown, the write
        // may still be finishable, so that is a read error and not a dead end.
        FileHash::Mismatch | FileHash::Missing => match live {
            FileHash::Unreadable => (PayloadLookup::Unreadable, identity),
            _ => (PayloadLookup::Missing, identity),
        },
    }
}

/// Finish a commit a crash left unfinished. Both payloads must be accounted for
/// (either already installed with the recorded hash, or staged with that hash)
/// before either live file is renamed; if either cannot be accounted for, the
/// marker stays and neither live file is touched, because a half-installed pair
/// must never be adopted. Takes [`COMMIT`], so it can only ever run between commits.
pub async fn finish_interrupted_commit(platform: &dyn Platform) -> CommitRecovery {
    let _g = COMMIT.lock().await;
    let paths = platform.paths();
    let marker = commit_marker(paths);
    let bytes = match platform.read_file(&marker).await {
        Ok(Some(bytes)) => bytes,
        Ok(None) => return CommitRecovery::default(),
        Err(e) => {
            ks_warn!(Area::State, "cannot finish an interrupted state write: {e}");
            return CommitRecovery {
                retryable: true,
                ..Default::default()
            };
        }
    };
    let Some(recorded) = recorded_commit(&bytes) else {
        ks_warn!(
            Area::State,
            "cannot finish an interrupted state write: invalid commit marker"
        );
        return CommitRecovery::default();
    };
    let (profiles_src, profiles_live_identity) =
        match resolve_payload(platform, &paths.profiles, &recorded.profiles, recorded.slot).await {
            (PayloadLookup::Found(src), identity) => (src, identity),
            (PayloadLookup::Unreadable, _) => {
                ks_warn!(
                    Area::State,
                    "cannot finish an interrupted state write: payload unreadable"
                );
                return CommitRecovery {
                    retryable: true,
                    ..Default::default()
                };
            }
            (PayloadLookup::Missing, _) => {
                ks_warn!(
                    Area::State,
                    "cannot finish an interrupted state write: payload missing"
                );
                return CommitRecovery::default();
            }
        };
    let (app_state_src, app_state_live_identity) = match resolve_payload(
        platform,
        &paths.app_state,
        &recorded.app_state,
        recorded.slot,
    )
    .await
    {
        (PayloadLookup::Found(src), identity) => (src, identity),
        (PayloadLookup::Unreadable, _) => {
            ks_warn!(
                Area::State,
                "cannot finish an interrupted state write: payload unreadable"
            );
            return CommitRecovery {
                retryable: true,
                ..Default::default()
            };
        }
        (PayloadLookup::Missing, _) => {
            ks_warn!(
                Area::State,
                "cannot finish an interrupted state write: payload missing"
            );
            return CommitRecovery::default();
        }
    };

    // The marker has to survive a power loss before any live payload is renamed. Its own
    // write may have named it without the directory entry being durable, and losing that
    // entry after one live file changed would leave a mixed pair with no marker to finish
    // it — the one state this function must never create.
    if let Err(e) = sync_parent_dir(platform, &marker).await {
        ks_warn!(Area::State, "cannot finish an interrupted state write: {e}");
        return CommitRecovery {
            retryable: true,
            ..Default::default()
        };
    }
    let replaced = if recorded.reset {
        ReplacedPair::default()
    } else if let Some(replaced) = &recorded.replaced {
        replaced.clone()
    } else {
        let derive = |src: &PayloadSource, live: &Option<Option<String>>| match src {
            // An already-installed side does not reveal what it replaced.
            PayloadSource::Installed => Some(None),
            // A staged side is replacing the live bytes the marker left behind.
            PayloadSource::Staged(_) => live.clone(),
        };
        let app_state = derive(&app_state_src, &app_state_live_identity);
        let profiles = derive(&profiles_src, &profiles_live_identity);
        match (app_state, profiles) {
            (Some(app_state), Some(profiles)) => ReplacedPair::from_hashes(app_state, profiles),
            _ => {
                ks_warn!(
                    Area::State,
                    "cannot finish an interrupted state write: previous pair identity is unreadable"
                );
                return CommitRecovery {
                    retryable: true,
                    ..Default::default()
                };
            }
        }
    };
    for (path, src) in [
        (&paths.profiles, &profiles_src),
        (&paths.app_state, &app_state_src),
    ] {
        if let PayloadSource::Staged(staged_path) = src
            && let Err(e) = platform.rename_file(staged_path, path).await
        {
            ks_warn!(Area::State, "cannot finish an interrupted state write: {e}");
            return CommitRecovery {
                retryable: true,
                ..Default::default()
            };
        }
        if let Err(e) = sync_parent_dir(platform, path).await {
            ks_warn!(Area::State, "cannot finish an interrupted state write: {e}");
            return CommitRecovery {
                retryable: true,
                ..Default::default()
            };
        }
    }
    // Both sides are accounted for, so nothing of the commit may outlive it: a staged
    // payload the installed copy superseded goes too.
    remove_staged_files(platform, paths).await;
    if let Err(e) = write_commit_receipt(
        platform,
        paths,
        &recorded,
        !recorded.reset,
        replaced.app_state(),
        replaced.profiles(),
    )
    .await
    {
        ks_warn!(Area::State, "cannot finish an interrupted state write: {e}");
        return CommitRecovery {
            retryable: true,
            ..Default::default()
        };
    }
    match drop_marker(platform, paths).await {
        MarkerDrop::Done => {}
        MarkerDrop::Failed(e) => {
            ks_warn!(Area::State, "cannot finish an interrupted state write: {e}");
            return CommitRecovery {
                retryable: true,
                ..Default::default()
            };
        }
        MarkerDrop::Unflushed(e) => {
            // The marker is gone and only its directory flush failed: the pair and its
            // receipt are installed, so the commit did land and the caller has to
            // reconcile the running data path with it.
            ks_warn!(Area::State, "cannot flush the state directory: {e}");
        }
    }
    CommitRecovery {
        recovered: true,
        intent_sha: recorded.intent,
        request: recorded.request,
        retryable: false,
    }
}

/// What reading `path` says about the bytes the marker recorded.
#[derive(Clone, Copy)]
enum FileHash {
    Match,
    Mismatch,
    Missing,
    Unreadable,
}

async fn file_hash_state(
    platform: &dyn Platform,
    path: &Path,
    recorded: &str,
) -> (FileHash, Option<String>) {
    match platform.read_file(path).await {
        Ok(Some(bytes)) => {
            let hash = sha256(&bytes);
            if hash == recorded {
                (FileHash::Match, Some(hash))
            } else {
                (FileHash::Mismatch, Some(hash))
            }
        }
        Ok(None) => (FileHash::Missing, None),
        Err(_) => (FileHash::Unreadable, None),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct ReplacedPair {
    app_state: Option<String>,
    profiles: Option<String>,
}

impl ReplacedPair {
    fn from_hashes(app_state: Option<String>, profiles: Option<String>) -> Self {
        Self {
            app_state,
            profiles,
        }
    }

    fn app_state(&self) -> Option<&str> {
        self.app_state.as_deref()
    }

    fn profiles(&self) -> Option<&str> {
        self.profiles.as_deref()
    }
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct RawReplacedPair {
    #[serde(default)]
    app_state: Option<String>,
    #[serde(default)]
    profiles: Option<String>,
}

struct RecordedCommit {
    app_state: String,
    profiles: String,
    intent: Option<String>,
    request: Option<String>,
    slot: CommitSlot,
    /// This commit replaces the state wholesale, so it also discards the retry records.
    reset: bool,
    /// The pair the commit replaced, recorded before the marker was published. `None`
    /// means an old marker that predates this field.
    replaced: Option<ReplacedPair>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawCommitMarker {
    version: u64,
    app_state: String,
    profiles: String,
    #[serde(default)]
    intent: Option<String>,
    #[serde(default)]
    request: Option<String>,
    #[serde(default)]
    slot: Option<String>,
    #[serde(default)]
    reset: bool,
    #[serde(default)]
    replaced: Option<RawReplacedPair>,
}

/// The `(appState, profiles, intent, slot, replaced)` hashes a commit marker of this
/// backend's records.
fn recorded_commit(bytes: &[u8]) -> Option<RecordedCommit> {
    // A marker is a JSON object: the derived decoder alone would also accept an
    // array, which is not a commit anything here writes.
    if !serde_json::from_slice::<Value>(bytes).ok()?.is_object() {
        return None;
    }
    // Parsed again as the typed marker, so a repeated field is refused rather than
    // silently resolved to whichever copy the value tree kept.
    let raw: RawCommitMarker = serde_json::from_slice(bytes).ok()?;
    if raw.version != COMMIT_VERSION {
        return None;
    }
    let slot = match raw.slot.as_deref() {
        None => CommitSlot::Primary,
        Some("alt") => CommitSlot::Alt,
        Some(_) => return None,
    };
    let replaced = raw.replaced.map(|r| ReplacedPair {
        app_state: r.app_state,
        profiles: r.profiles,
    });
    Some(RecordedCommit {
        app_state: raw.app_state,
        profiles: raw.profiles,
        intent: raw.intent,
        request: raw.request,
        slot,
        reset: raw.reset,
        replaced,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsjson::{read_json, write_json_atomic};
    use crate::testutil::{TestPlatform, sample_vless};
    use kasumi_core::profile::Profile;
    use kasumi_core::state::default_app_state;
    use std::time::Duration;

    #[tokio::test]
    async fn none_without_app_state_file() {
        let (p, _d) = TestPlatform::new();
        assert!(read_app_state(&p).await.is_none());
    }

    #[tokio::test]
    async fn write_splits_and_read_merges() {
        let (p, _d) = TestPlatform::new();
        let mut state = default_app_state();
        state.profiles = vec![sample_vless()];
        state.active_id = Some(state.profiles[0].meta().id.clone());
        write_app_state(&p, &state).await.unwrap();

        // app-state.json holds no profiles; profiles.json holds them.
        let shell: AppState = read_json(&p.paths().app_state).await.unwrap();
        assert!(shell.profiles.is_empty());
        let profs: Vec<Profile> = read_json(&p.paths().profiles).await.unwrap();
        assert_eq!(profs.len(), 1);

        // Reading merges them back.
        let merged = read_app_state(&p).await.unwrap();
        assert_eq!(merged.profiles.len(), 1);
        assert_eq!(merged.active_id, state.active_id);
    }

    #[tokio::test]
    async fn write_stamps_the_current_schema_version() {
        let (p, _d) = TestPlatform::new();
        let mut state = default_app_state();
        state.schema_version = 0;
        write_app_state(&p, &state).await.unwrap();
        let doc: Value = read_json(&p.paths().app_state).await.unwrap();
        assert_eq!(
            doc["schemaVersion"],
            kasumi_core::migrate::SCHEMA_VERSION,
            "{doc}"
        );
    }

    #[tokio::test]
    async fn shell_read_migrates_a_legacy_document() {
        let (p, _d) = TestPlatform::new();
        // Before the split layout and the nested profiles: one flat profile inline,
        // and settings from before the request identity.
        let mut doc = serde_json::to_value(default_app_state()).unwrap();
        let obj = doc.as_object_mut().unwrap();
        obj.remove("schemaVersion");
        obj["settings"]
            .as_object_mut()
            .unwrap()
            .remove("requestIdentity");
        obj.insert(
            "profiles".into(),
            serde_json::json!([{
                "protocol": "trojan", "id": "t1", "remarks": "Home", "groupId": "g-main",
                "address": "ex.com", "port": 443, "network": "tcp", "security": "tls",
                "sni": "ex.com", "password": "pw"
            }]),
        );
        obj.insert("activeId".into(), "t1".into());
        write_json_atomic(&p.paths().app_state, &doc).await.unwrap();

        // Typed as it is on disk, the flat profile fails the whole document.
        assert!(read_json::<AppState>(&p.paths().app_state).await.is_none());
        let state = read_state_shell(&p, p.paths()).await.unwrap();
        assert_eq!(state.active_id.as_deref(), Some("t1"));
        assert_eq!(state.profiles.len(), 1);
        assert_eq!(state.schema_version, kasumi_core::migrate::SCHEMA_VERSION);
    }

    #[tokio::test]
    async fn read_adopts_legacy_inline_profiles() {
        let (p, _d) = TestPlatform::new();
        let mut state = default_app_state();
        state.profiles = vec![sample_vless()];
        // Write app-state.json WITH inline profiles and no profiles.json.
        write_json_atomic(&p.paths().app_state, &state)
            .await
            .unwrap();
        let merged = read_app_state(&p).await.unwrap();
        assert_eq!(merged.profiles.len(), 1);
    }

    #[tokio::test]
    async fn try_read_state_shell_distinguishes_missing_from_corrupt_and_unreadable() {
        let (p, _d) = TestPlatform::new();
        assert!(try_read_state_shell(&p, p.paths()).await.unwrap().is_none());

        tokio::fs::write(&p.paths().app_state, "{ not json")
            .await
            .unwrap();
        let err = try_read_state_shell(&p, p.paths()).await.unwrap_err();
        assert_eq!(err, "app-state.json is not valid JSON");

        tokio::fs::write(&p.paths().app_state, "{}").await.unwrap();
        let err = try_read_state_shell(&p, p.paths()).await.unwrap_err();
        assert_eq!(err, "app-state.json is not a valid app state");

        tokio::fs::remove_file(&p.paths().app_state).await.unwrap();
        tokio::fs::create_dir_all(&p.paths().app_state)
            .await
            .unwrap();
        let err = try_read_state_shell(&p, p.paths()).await.unwrap_err();
        assert_eq!(err, "app-state.json cannot be read");
    }

    #[tokio::test]
    async fn the_status_stamp_reads_its_metadata_through_the_platform() {
        // The cache has to look at the same files the reader reads: a platform whose state
        // is not this process's filesystem must see its own metadata here.
        let (p, _d) = TestPlatform::new();
        seeded(&p, None).await;
        let reported = crate::platform::StateFileStamp {
            len: 42,
            modified: None,
            mode: None,
            identity: None,
            change_ns: None,
        };
        p.report_stamp(reported);
        let stamp = state_stamp(&p).await;
        assert_eq!(stamp.app_state, Some(reported));
        assert_eq!(stamp.profiles, Some(reported));
        assert_eq!(p.stamp_reads(), 2, "both files are fingerprinted");
    }

    #[tokio::test]
    async fn status_view_invalidates_when_app_state_is_replaced() {
        let (p, _d) = TestPlatform::new();
        let mut state = seeded(&p, None).await;
        state.active_id = Some("node-a".into());
        write_app_state(&p, &state).await.unwrap();

        let first = status_view(&p, None).await;
        assert_eq!(
            first.view.as_ref().unwrap().active_id.as_deref(),
            Some("node-a")
        );

        let mut replaced = state.clone();
        replaced.active_id = Some("node-b".into());
        write_app_state(&p, &replaced).await.unwrap();

        let second = status_view(&p, Some(&first)).await;
        assert_eq!(
            second.view.unwrap().active_id.as_deref(),
            Some("node-b"),
            "a replaced app-state.json must not be served from the cached projection"
        );
    }

    #[tokio::test]
    async fn a_completed_save_changes_the_status_stamp() {
        let (p, _d) = TestPlatform::new();
        let mut state = seeded(&p, None).await;
        let before = state_stamp(&p).await;
        state.active_id = Some("changed".into());
        write_app_state(&p, &state).await.unwrap();
        let after = state_stamp(&p).await;
        assert_ne!(
            before, after,
            "a completed save must invalidate cached status projections"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn taking_away_read_access_changes_the_status_stamp() {
        use std::os::unix::fs::PermissionsExt;

        let (p, _d) = TestPlatform::new();
        seeded(&p, None).await;
        let before = state_stamp(&p).await;
        let meta = tokio::fs::metadata(&p.paths().profiles).await.unwrap();
        assert!(meta.permissions().mode() & 0o444 != 0);

        // Size and mtime are untouched, so only the permission bits can tell the cache that
        // the file it remembers reading can no longer be read.
        tokio::fs::set_permissions(&p.paths().profiles, std::fs::Permissions::from_mode(0o000))
            .await
            .unwrap();
        let after = state_stamp(&p).await;
        tokio::fs::set_permissions(&p.paths().profiles, meta.permissions())
            .await
            .unwrap();
        assert_ne!(
            before, after,
            "a file that became unreadable is a new stamp"
        );
    }

    #[tokio::test]
    async fn a_settings_read_rejects_what_the_pair_reader_rejects() {
        let (p, _d) = TestPlatform::new();
        seeded(&p, None).await;

        // A duplicated stamp: the typed decode would keep only the last one, so the
        // document has to be refused before that — exactly as the pair reader refuses it.
        let stamp = kasumi_core::migrate::SCHEMA_VERSION;
        tokio::fs::write(
            &p.paths().app_state,
            format!("{{\"schemaVersion\":999,\"schemaVersion\":{stamp}}}"),
        )
        .await
        .unwrap();
        let err = try_read_settings(&p, p.paths()).await.unwrap_err();
        assert!(
            err.contains("schemaVersion") || err.contains("newer app version"),
            "{err}"
        );

        // A document that is not an app state at all is not "default settings" either: a
        // trim must not act on defaults standing in for a corrupt file.
        tokio::fs::write(&p.paths().app_state, "{}").await.unwrap();
        assert_eq!(
            try_read_settings(&p, p.paths()).await.unwrap_err(),
            "app-state.json is not a valid app state"
        );
    }

    #[tokio::test]
    async fn the_saved_log_level_survives_a_damaged_profile_list() {
        let (p, _d) = TestPlatform::new();
        let mut state = default_app_state();
        state.settings.app_log_level = Some(kasumi_core::state::LogLevel::Debug);
        write_app_state(&p, &state).await.unwrap();
        tokio::fs::write(&p.paths().profiles, b"{ not json")
            .await
            .unwrap();

        // The pair cannot be read, the shell can: the user's level is still theirs.
        assert!(try_read_app_state(&p).await.is_err());
        assert_eq!(
            read_app_log_level(&p).await,
            level_filter(Some(kasumi_core::state::LogLevel::Debug))
        );
    }

    #[tokio::test]
    async fn an_unreadable_commit_marker_is_retryable_not_a_marker_to_repair() {
        let (p, _d) = TestPlatform::new();
        seeded(&p, None).await;
        let marker = p.paths().app_state.with_extension("commit");
        tokio::fs::write(&marker, b"{}").await.unwrap();

        // The marker's bytes could not be read at all: what it says is unknown, and a
        // retry may well read it — so this is not the "fix the marker" advice, and a
        // restore may not repair over a commit it could have finished.
        p.fail_state_file_read("app-state.commit");
        let err = try_read_app_state(&p).await.unwrap_err();
        assert_eq!(err, "app-state.commit cannot be read; retry the operation");
        assert!(read_error_is_retryable(&err));

        // Bytes that were read and cannot be decoded are a different answer.
        tokio::fs::write(&marker, b"{ not json").await.unwrap();
        let err = try_read_app_state(&p).await.unwrap_err();
        assert!(
            err.contains("is not a commit this build can read"),
            "a marker this build cannot decode still asks for it to be fixed: {err}"
        );
        assert!(!read_error_is_retryable(&err));
    }

    #[tokio::test]
    async fn state_read_errors_never_quote_a_stored_value() {
        // A subscription URL is a credential: the decoder quotes it, the message must not.
        const SECRET: &str = "https://sub.example.org/s/kasumi-secret-token";
        let (p, _d) = TestPlatform::new();
        write_json_atomic(&p.paths().app_state, &default_app_state())
            .await
            .unwrap();
        tokio::fs::write(
            &p.paths().profiles,
            serde_json::json!({ "url": SECRET }).to_string(),
        )
        .await
        .unwrap();
        let err = try_read_app_state(&p).await.unwrap_err();
        assert_eq!(err, "profiles.json is not a valid profile list");

        // A profile field the document can't type is quoted by serde the same way.
        tokio::fs::write(
            &p.paths().profiles,
            serde_json::json!([{ "protocol": SECRET }]).to_string(),
        )
        .await
        .unwrap();
        let err = try_read_app_state(&p).await.unwrap_err();
        assert_eq!(err, "profiles.json is not a valid profile list");
        assert!(!err.contains("sub.example.org"), "{err}");

        // Same for the app-state document itself.
        tokio::fs::remove_file(&p.paths().profiles).await.unwrap();
        tokio::fs::write(
            &p.paths().app_state,
            serde_json::json!({ "settings": SECRET }).to_string(),
        )
        .await
        .unwrap();
        let err = try_read_app_state(&p).await.unwrap_err();
        assert_eq!(err, "app-state.json is not a valid app state");
        assert!(!err.contains("sub.example.org"), "{err}");
    }

    #[tokio::test]
    async fn schema_stamp_is_validated_before_the_ladder_rewrites_it() {
        let current = kasumi_core::migrate::SCHEMA_VERSION;
        let (p, _d) = TestPlatform::new();
        let seeded = |stamp: Option<Value>| {
            let mut doc = serde_json::to_value(default_app_state()).unwrap();
            let obj = doc.as_object_mut().unwrap();
            match stamp {
                Some(stamp) => {
                    obj.insert("schemaVersion".into(), stamp);
                }
                None => {
                    obj.remove("schemaVersion");
                }
            }
            doc
        };

        for stamp in [
            Some(Value::from("bad")),
            Some(Value::from(-1)),
            Some(Value::Null),
        ] {
            write_json_atomic(&p.paths().app_state, &seeded(stamp.clone()))
                .await
                .unwrap();
            let err = try_read_state_shell(&p, p.paths()).await.unwrap_err();
            assert_eq!(
                err, "app-state.json has a malformed schemaVersion",
                "{stamp:?}"
            );
        }

        // A document from a newer app is refused rather than clamped and rewritten.
        let too_new = current + 2;
        write_json_atomic(&p.paths().app_state, &seeded(Some(Value::from(too_new))))
            .await
            .unwrap();
        let before = tokio::fs::read(&p.paths().app_state).await.unwrap();
        let err = try_read_app_state(&p).await.unwrap_err();
        assert_eq!(
            err,
            format!(
                "app-state.json is from a newer app version (schema {too_new}, this one reads \
                 up to {current}); update the app"
            )
        );
        assert_eq!(
            tokio::fs::read(&p.paths().app_state).await.unwrap(),
            before,
            "a refused read must not rewrite the file"
        );

        // An absent stamp and the legacy `0` still migrate like before.
        for stamp in [None, Some(Value::from(0)), Some(Value::from(current))] {
            write_json_atomic(&p.paths().app_state, &seeded(stamp.clone()))
                .await
                .unwrap();
            let state = try_read_state_shell(&p, p.paths()).await.unwrap().unwrap();
            assert_eq!(state.schema_version, current, "{stamp:?}");
        }
    }

    /// The message a strict read owes an interrupted write.
    const INTERRUPTED: &str =
        "app-state.json write was interrupted; retry a state-changing operation";
    const UNRECOVERABLE: &str = "app-state.json write was interrupted and cannot be recovered; restore a replacement backup";

    /// A pair `kept` names, written over whatever is on disk.
    async fn seeded(p: &TestPlatform, active: Option<&str>) -> AppState {
        let mut state = default_app_state();
        let mut prof = sample_vless();
        prof.meta_mut().id = "kept".into();
        state.profiles = vec![prof];
        state.active_id = active.map(str::to_owned);
        write_app_state(p, &state).await.unwrap();
        state
    }

    /// A commit a crash left between its renames: both payloads durable and marked,
    /// the visible pair still the previous one.
    #[tokio::test]
    async fn a_staged_commit_is_finished_by_the_write_path_not_by_a_reader() {
        let (p, _d) = TestPlatform::new();
        let stored = seeded(&p, None).await;
        let mut next = stored.clone();
        next.active_id = Some("kept".into());
        stage(&p, &next).await.unwrap();
        assert!(commit_marker(p.paths()).exists());

        // A reader neither completes the commit nor reads the pair it half replaced.
        let err = try_read_app_state(&p).await.unwrap_err();
        assert_eq!(err, INTERRUPTED);
        let visible: AppState = read_json(&p.paths().app_state).await.unwrap();
        assert_eq!(visible.active_id, None, "the reader moved the staged files");

        // The write path does, and leaves nothing of the commit behind.
        let recovered = try_read_app_state_for_write(&p).await.unwrap().unwrap();
        assert_eq!(recovered.active_id.as_deref(), Some("kept"));
        let installed: AppState = read_json(&p.paths().app_state).await.unwrap();
        assert_eq!(installed.active_id.as_deref(), Some("kept"));
        assert!(!commit_marker(p.paths()).exists());
        assert!(!staged(&p.paths().app_state).exists());
        assert!(!staged(&p.paths().profiles).exists());
    }

    /// A reader must not observe a pair a writer is in the middle of replacing: a
    /// commit holds [`COMMIT`] from its staging to its installation, so a read started
    /// while the profile list is already installed still sees the whole new pair.
    #[tokio::test]
    async fn staging_refuses_a_marker_it_cannot_read_instead_of_guessing_a_slot() {
        let (p, _d) = TestPlatform::new();
        let stored = seeded(&p, None).await;
        let mut first = stored.clone();
        first.active_id = Some("kept".into());
        stage_with_intent(
            &p,
            &first,
            Some(&CommitIntent::new("intent-a", "client-a")),
            false,
        )
        .await
        .unwrap();
        // The marker now names Primary; the next commit would take Alt.
        let alt_app = staged_alt(&p.paths().app_state);
        let alt_profiles = staged_alt(&p.paths().profiles);
        assert!(!alt_app.exists() && !alt_profiles.exists());

        // With the marker unreadable, neither slot can be chosen: guessing Alt would let
        // the shell write fail after the profile list had already replaced a payload the
        // marker names.
        p.fail_state_file_read("app-state.commit");
        let mut second = stored.clone();
        second.active_id = Some("kept-2".into());
        assert!(
            stage_with_intent(
                &p,
                &second,
                Some(&CommitIntent::new("intent-b", "client-b")),
                false
            )
            .await
            .is_err()
        );
        assert!(!alt_app.exists(), "no staged shell may be written");
        assert!(
            !alt_profiles.exists(),
            "no staged profile list may be written"
        );
        // The commit staged first is untouched: its marker and payloads are still
        // exactly what a recovery (or its own writer) expects.
        assert!(commit_marker(p.paths()).exists());
    }

    #[tokio::test]
    async fn a_reader_never_observes_a_half_installed_pair() {
        use std::future::Future;
        use std::task::{Context, Waker};

        let (p, _d) = TestPlatform::new();
        let stored = seeded(&p, None).await;
        let mut next = stored.clone();
        let mut next_prof = sample_vless();
        next_prof.meta_mut().id = "next-prof".into();
        next.profiles = vec![next_prof];
        next.active_id = Some("next-prof".into());
        stage(&p, &next).await.unwrap();
        let p = std::sync::Arc::new(p);

        // Stand in for a writer inside the commit: it holds the lock and has installed
        // the profile list, leaving the visible pair mixed until its second rename.
        let held = COMMIT.lock().await;
        // Nothing else can reach the marker read while we hold the lock, so this is a
        // clean slate for the hook below.
        MARKER_READ_SEEN.store(false, std::sync::atomic::Ordering::SeqCst);
        tokio::fs::rename(staged(&p.paths().profiles), &p.paths().profiles)
            .await
            .unwrap();
        let reader = try_read_app_state(&*p);
        tokio::pin!(reader);
        let mut cx = Context::from_waker(Waker::noop());

        // The reader is blocked on the lock, not on file I/O: it never reaches the read
        // it sets [`MARKER_READ_SEEN`] for. Each wait gives the runtime a turn to run
        // any pending file work, so a scheduling delay cannot explain the flag.
        for _ in 0..8 {
            assert!(
                reader.as_mut().poll(&mut cx).is_pending(),
                "a reader must not read a pair a writer is replacing"
            );
            assert!(
                !MARKER_READ_SEEN.load(std::sync::atomic::Ordering::SeqCst),
                "the reader reached the marker read while the writer holds the lock"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }

        // The writer finishes its commit and lets go; the read then sees both halves.
        tokio::fs::rename(staged(&p.paths().app_state), &p.paths().app_state)
            .await
            .unwrap();
        let dropped = drop_marker(&*p, p.paths()).await;
        assert!(matches!(dropped, MarkerDrop::Done));
        drop(held);
        let read = reader.await.unwrap().unwrap();
        assert!(
            MARKER_READ_SEEN.load(std::sync::atomic::Ordering::SeqCst),
            "the released reader has to reach the marker read"
        );
        assert_eq!(read.active_id.as_deref(), Some("next-prof"));
        assert_eq!(read.profiles.len(), 1);
        assert_eq!(read.profiles[0].meta().id, "next-prof");
    }

    /// Only a commit whose every payload can be accounted for is finished and had its
    /// marker cleared; anything else stays rejected instead of being half adopted.
    #[tokio::test]
    async fn a_commit_one_payload_cannot_account_for_is_never_adopted() {
        // (a) A staged payload is gone and the installed one is something else.
        let (p, _d) = TestPlatform::new();
        let stored = seeded(&p, None).await;
        let profiles_before = tokio::fs::read(&p.paths().profiles).await.unwrap();
        let mut next = stored.clone();
        next.active_id = Some("kept".into());
        next.profiles.clear();
        stage(&p, &next).await.unwrap();
        tokio::fs::remove_file(staged(&p.paths().app_state))
            .await
            .unwrap();
        assert_eq!(try_read_app_state(&p).await.unwrap_err(), UNRECOVERABLE);
        assert_eq!(
            try_read_app_state_for_write(&p).await.unwrap_err(),
            UNRECOVERABLE
        );
        assert!(commit_marker(p.paths()).exists(), "the marker was dropped");
        assert_eq!(
            tokio::fs::read(&p.paths().profiles).await.unwrap(),
            profiles_before,
            "live profiles.json must not be overwritten when app-state cannot be accounted for"
        );
        let visible: AppState = read_json(&p.paths().app_state).await.unwrap();
        assert_eq!(visible.active_id, None);

        // (b) A staged payload is not the one the marker names.
        let (p, _d) = TestPlatform::new();
        seeded(&p, None).await;
        let profiles_before = tokio::fs::read(&p.paths().profiles).await.unwrap();
        let mut next = default_app_state();
        next.active_id = Some("kept".into());
        stage(&p, &next).await.unwrap();
        tokio::fs::write(staged(&p.paths().app_state), b"{\"foreign\": true}")
            .await
            .unwrap();
        assert_eq!(
            try_read_state_shell(&p, p.paths()).await.unwrap_err(),
            UNRECOVERABLE
        );
        assert_eq!(
            try_read_profiles(&p, p.paths()).await.unwrap_err(),
            UNRECOVERABLE
        );
        assert_eq!(
            try_read_app_state_for_write(&p).await.unwrap_err(),
            UNRECOVERABLE
        );
        assert!(commit_marker(p.paths()).exists(), "the marker was dropped");
        assert_eq!(
            tokio::fs::read(&p.paths().profiles).await.unwrap(),
            profiles_before,
            "live profiles.json must not be overwritten when app-state is foreign"
        );
        assert_eq!(
            tokio::fs::read(staged(&p.paths().app_state)).await.unwrap(),
            b"{\"foreign\": true}",
            "a foreign staged file must not be installed"
        );

        // (c) Every payload is already installed: the marker is the only leftover.
        let (p, _d) = TestPlatform::new();
        seeded(&p, None).await;
        let mut next = default_app_state();
        let mut prof = sample_vless();
        prof.meta_mut().id = "kept".into();
        next.profiles = vec![prof];
        next.active_id = Some("kept".into());
        stage(&p, &next).await.unwrap();
        for path in [&p.paths().profiles, &p.paths().app_state] {
            tokio::fs::rename(staged(path), path).await.unwrap();
        }
        let recovered = try_read_app_state_for_write(&p).await.unwrap().unwrap();
        assert_eq!(recovered.active_id.as_deref(), Some("kept"));
        assert!(!commit_marker(p.paths()).exists());
    }

    /// A staged copy the marker does not vouch for is never installed: only a commit
    /// this backend recorded is finished.
    #[tokio::test]
    async fn a_staged_pair_without_a_matching_marker_is_ignored() {
        let (p, _d) = TestPlatform::new();
        let stored = seeded(&p, None).await;
        let mut next = stored.clone();
        next.active_id = Some("kept".into());
        stage(&p, &next).await.unwrap();
        tokio::fs::remove_file(commit_marker(p.paths()))
            .await
            .unwrap();

        let recovered = try_read_app_state_for_write(&p).await.unwrap().unwrap();
        assert_eq!(
            recovered.active_id, None,
            "an unmarked staging is not a commit"
        );
        assert!(staged(&p.paths().app_state).exists());
    }

    #[tokio::test]
    async fn an_orphaned_profile_list_no_commit_vouches_for_is_still_an_error() {
        let (p, _d) = TestPlatform::new();
        write_json_atomic(&p.paths().profiles, &vec![sample_vless()])
            .await
            .unwrap();
        let err = try_read_app_state(&p).await.unwrap_err();
        assert_eq!(err, "app-state.json is missing while profiles.json exists");
    }

    /// A marker that is not a commit of this build is refused rather than assumed
    /// away: ignoring it would accept whatever pair another writer left behind.
    #[tokio::test]
    async fn a_commit_marker_of_unknown_provenance_is_refused() {
        const FOREIGN: &str = "app-state.commit is not a commit this build can read; use a compatible app version or restore a replacement backup";

        // Written by something else.
        let (p, _d) = TestPlatform::new();
        seeded(&p, None).await;
        let before = (
            tokio::fs::read(&p.paths().app_state).await.unwrap(),
            tokio::fs::read(&p.paths().profiles).await.unwrap(),
        );
        tokio::fs::write(commit_marker(p.paths()), "{\"version\":2}")
            .await
            .unwrap();
        assert_eq!(try_read_app_state(&p).await.unwrap_err(), FOREIGN);
        assert_eq!(try_read_app_state_for_write(&p).await.unwrap_err(), FOREIGN);
        assert!(
            commit_marker(p.paths()).exists(),
            "it is not ours to remove"
        );
        assert_eq!(
            (
                tokio::fs::read(&p.paths().app_state).await.unwrap(),
                tokio::fs::read(&p.paths().profiles).await.unwrap(),
            ),
            before,
            "a refused pair is left exactly as it was"
        );

        // Present but not readable at all: nothing is known about what it names, so the
        // answer is a retry rather than the "fix the marker" advice above.
        let (p, _d) = TestPlatform::new();
        seeded(&p, None).await;
        tokio::fs::create_dir_all(commit_marker(p.paths()))
            .await
            .unwrap();
        const UNREADABLE_MARKER: &str = "app-state.commit cannot be read; retry the operation";
        assert_eq!(try_read_app_state(&p).await.unwrap_err(), UNREADABLE_MARKER);
        assert_eq!(
            try_read_state_shell(&p, p.paths()).await.unwrap_err(),
            UNREADABLE_MARKER
        );
        assert!(read_error_is_retryable(UNREADABLE_MARKER));
    }

    #[tokio::test]
    async fn preserve_corrupt_and_write_app_state_numbers_snapshots_and_rolls_back_on_unreadable() {
        let (p, _d) = TestPlatform::new();
        tokio::fs::write(&p.paths().app_state, b"first")
            .await
            .unwrap();
        preserve_corrupt_and_write_app_state(&p, &default_app_state(), None)
            .await
            .unwrap();
        tokio::fs::write(&p.paths().app_state, b"second")
            .await
            .unwrap();
        preserve_corrupt_and_write_app_state(&p, &default_app_state(), None)
            .await
            .unwrap();
        tokio::fs::write(&p.paths().app_state, b"third")
            .await
            .unwrap();
        preserve_corrupt_and_write_app_state(&p, &default_app_state(), None)
            .await
            .unwrap();

        let d = &p.paths().data_dir;
        assert_eq!(
            tokio::fs::read(d.join("app-state.json.corrupt"))
                .await
                .unwrap(),
            b"first"
        );
        assert_eq!(
            tokio::fs::read(d.join("app-state.json.corrupt.2"))
                .await
                .unwrap(),
            b"second"
        );
        assert_eq!(
            tokio::fs::read(d.join("app-state.json.corrupt.3"))
                .await
                .unwrap(),
            b"third"
        );

        // If a later candidate cannot be read, earlier readable files are not copied either.
        let (p, _d) = TestPlatform::new();
        tokio::fs::write(&p.paths().app_state, b"readable")
            .await
            .unwrap();
        tokio::fs::create_dir_all(staged(&p.paths().profiles))
            .await
            .unwrap();
        let err = preserve_corrupt_and_write_app_state(&p, &default_app_state(), None)
            .await
            .unwrap_err();
        assert!(matches!(err, CorruptRecoveryError::Unreadable));
        assert!(!p.paths().data_dir.join("app-state.json.corrupt").exists());
        assert_eq!(
            tokio::fs::read(&p.paths().app_state).await.unwrap(),
            b"readable"
        );
    }

    #[tokio::test]
    async fn try_read_app_state_migrates_legacy_split_profiles_and_attributes_failures() {
        let (p, _d) = TestPlatform::new();
        let mut doc = serde_json::to_value(default_app_state()).unwrap();
        let obj = doc.as_object_mut().unwrap();
        obj.remove("schemaVersion");
        obj["settings"]
            .as_object_mut()
            .unwrap()
            .remove("requestIdentity");
        write_json_atomic(&p.paths().app_state, &doc).await.unwrap();
        write_json_atomic(
            &p.paths().profiles,
            &serde_json::json!([{
                "protocol": "trojan", "id": "t1", "remarks": "Home", "groupId": "g-main",
                "address": "ex.com", "port": 443, "network": "tcp", "security": "tls",
                "sni": "ex.com", "password": "pw"
            }]),
        )
        .await
        .unwrap();

        let state = try_read_app_state(&p).await.unwrap().unwrap();
        assert_eq!(state.schema_version, kasumi_core::migrate::SCHEMA_VERSION);
        assert_eq!(state.profiles.len(), 1);
        assert_eq!(state.profiles[0].meta().id, "t1");

        // An invalid profile inside the split list still reports against profiles.json.
        write_json_atomic(
            &p.paths().profiles,
            &serde_json::json!([{ "protocol": "https://secret.example/token" }]),
        )
        .await
        .unwrap();
        let err = try_read_app_state(&p).await.unwrap_err();
        assert_eq!(err, "profiles.json is not a valid profile list");
    }

    #[tokio::test]
    async fn profile_reads_go_through_the_platform_and_keep_their_diagnostics() {
        // A directory in the profile list's place: unreadable, as it always was.
        let (p, _d) = TestPlatform::new();
        write_app_state(&p, &default_app_state()).await.unwrap();
        tokio::fs::remove_file(&p.paths().profiles).await.unwrap();
        tokio::fs::create_dir_all(&p.paths().profiles)
            .await
            .unwrap();
        assert_eq!(
            try_read_app_state(&p).await.unwrap_err(),
            "profiles.json cannot be read"
        );
        assert_eq!(
            try_read_profiles(&p, p.paths()).await.unwrap_err(),
            "profiles.json cannot be read"
        );

        // The read goes through the platform: a failure it reports is the same
        // unreadable profile list, never "no profiles" or a missing file.
        let (p, _d) = TestPlatform::new();
        write_app_state(&p, &default_app_state()).await.unwrap();
        p.fail_state_file_read("profiles.json");
        assert_eq!(
            try_read_app_state(&p).await.unwrap_err(),
            "profiles.json cannot be read"
        );
        // Invalid content keeps its own message, unchanged.
        tokio::fs::write(&p.paths().profiles, b"{ not json")
            .await
            .unwrap();
        assert_eq!(
            try_read_app_state(&p).await.unwrap_err(),
            "profiles.json is not valid JSON"
        );
    }

    #[tokio::test]
    async fn try_read_profiles_checks_commit_marker_and_allows_standalone_profiles() {
        let (p, _d) = TestPlatform::new();
        let prof = sample_vless();
        write_json_atomic(&p.paths().profiles, &vec![prof.clone()])
            .await
            .unwrap();

        // Standalone profiles.json without a commit marker is accepted.
        let read = try_read_profiles(&p, p.paths()).await.unwrap();
        assert_eq!(read.len(), 1);
        assert_eq!(read[0].meta().id, prof.meta().id);

        // Interrupted commit marker is refused.
        let mut next = default_app_state();
        next.profiles = vec![prof];
        stage(&p, &next).await.unwrap();
        assert_eq!(
            try_read_profiles(&p, p.paths()).await.unwrap_err(),
            INTERRUPTED
        );

        // Unknown commit marker is refused.
        tokio::fs::write(commit_marker(p.paths()), "{\"version\":2}")
            .await
            .unwrap();
        assert_eq!(
            try_read_profiles(&p, p.paths()).await.unwrap_err(),
            "app-state.commit is not a commit this build can read; use a compatible app version or restore a replacement backup"
        );
    }

    #[tokio::test]
    async fn commit_marker_with_duplicate_fields_is_rejected_as_unknown_commit() {
        const FOREIGN: &str = "app-state.commit is not a commit this build can read; use a compatible app version or restore a replacement backup";

        let (p, _d) = TestPlatform::new();
        let stored = seeded(&p, None).await;
        let mut next = stored.clone();
        next.active_id = Some("kept".into());
        stage(&p, &next).await.unwrap();

        let marker_bytes = tokio::fs::read(commit_marker(p.paths())).await.unwrap();
        let marker_str = String::from_utf8(marker_bytes).unwrap();
        let dup = marker_str.replacen("\"version\":1", "\"version\":2,\"version\":1", 1);
        tokio::fs::write(commit_marker(p.paths()), dup)
            .await
            .unwrap();

        assert_eq!(try_read_app_state(&p).await.unwrap_err(), FOREIGN);
        assert_eq!(try_read_app_state_for_write(&p).await.unwrap_err(), FOREIGN);
        assert!(commit_marker(p.paths()).exists());
    }

    #[tokio::test]
    async fn finish_interrupted_commit_syncs_already_installed_payload_before_dropping_marker() {
        let (p, _d) = TestPlatform::new();
        let stored = seeded(&p, None).await;
        let mut next = stored.clone();
        next.active_id = Some("kept".into());
        next.profiles[0].meta_mut().remarks = "changed".into();
        stage(&p, &next).await.unwrap();

        // Simulate app-state.json already renamed (Installed) while profiles.json is still Staged.
        tokio::fs::rename(staged(&p.paths().app_state), &p.paths().app_state)
            .await
            .unwrap();

        // Profiles must still be installed, so recovery syncs marker, renames+syncs
        // profiles, then syncs the already-installed app-state. Fail that third sync.
        p.fail_next_sync_dir(2);
        let first = finish_interrupted_commit(&p).await;
        assert!(!first.recovered);
        assert!(
            commit_marker(p.paths()).exists(),
            "marker must stay when syncing an already-installed payload fails"
        );

        // Once sync_dir succeeds, recovery completes and drops the marker.
        let second = finish_interrupted_commit(&p).await;
        assert!(second.recovered);
        assert!(!commit_marker(p.paths()).exists());
        let recovered = try_read_app_state(&p).await.unwrap().unwrap();
        assert_eq!(recovered.active_id.as_deref(), Some("kept"));
        assert_eq!(recovered.profiles[0].meta().remarks, "changed");
    }

    #[tokio::test]
    async fn try_read_state_shell_aligns_with_split_profiles_and_rejects_duplicate_schema_version()
    {
        let (p, _d) = TestPlatform::new();
        let mut doc = serde_json::to_value(default_app_state()).unwrap();
        doc.as_object_mut()
            .unwrap()
            .insert("profiles".into(), Value::String("malformed-inline".into()));
        write_json_atomic(&p.paths().app_state, &doc).await.unwrap();
        write_json_atomic(&p.paths().profiles, &vec![sample_vless()])
            .await
            .unwrap();

        let shell = try_read_state_shell(&p, p.paths()).await.unwrap().unwrap();
        assert_eq!(shell.profiles.len(), 1);

        // Corrupt profiles.json is rejected by try_read_state_shell too.
        tokio::fs::write(&p.paths().profiles, b"{ not json")
            .await
            .unwrap();
        assert_eq!(
            try_read_state_shell(&p, p.paths()).await.unwrap_err(),
            "profiles.json is not valid JSON"
        );

        // Repeated schemaVersion keys are rejected before Value collapses them.
        tokio::fs::remove_file(&p.paths().profiles).await.unwrap();
        let mut base = serde_json::to_value(default_app_state()).unwrap();
        base.as_object_mut().unwrap().remove("schemaVersion");
        let raw = serde_json::to_string(&base).unwrap();
        let dup = format!(
            "{{\"schemaVersion\":999,\"schemaVersion\":1,{}",
            raw.strip_prefix('{').unwrap()
        );
        tokio::fs::write(&p.paths().app_state, dup).await.unwrap();
        assert_eq!(
            try_read_app_state(&p).await.unwrap_err(),
            "app-state.json has a malformed schemaVersion"
        );
        assert_eq!(
            try_read_state_shell(&p, p.paths()).await.unwrap_err(),
            "app-state.json has a malformed schemaVersion"
        );
    }

    #[tokio::test]
    async fn staging_over_existing_commit_uses_alternate_slot_and_preserves_prior_commit_on_failure()
     {
        let (p, _d) = TestPlatform::new();
        let stored = seeded(&p, None).await;
        let mut first = stored.clone();
        first.active_id = Some("kept".into());
        stage(&p, &first).await.unwrap();
        let marker_before = tokio::fs::read(commit_marker(p.paths())).await.unwrap();
        let staged_app_before = tokio::fs::read(staged(&p.paths().app_state)).await.unwrap();
        let staged_profiles_before = tokio::fs::read(staged(&p.paths().profiles)).await.unwrap();

        // Fail while staging the second payload (2nd sync_dir call in stage_with_intent:
        // profiles.staged.alt succeeds, app-state.staged.alt fails before app-state.commit
        // is replaced).
        let mut second = stored.clone();
        second.settings.local_socks_port = Some(10999);
        p.fail_next_sync_dir(1);
        assert!(stage(&p, &second).await.is_err());

        // The earlier commit marker and its primary staged payloads remain intact.
        assert_eq!(
            tokio::fs::read(commit_marker(p.paths())).await.unwrap(),
            marker_before
        );
        assert_eq!(
            tokio::fs::read(staged(&p.paths().app_state)).await.unwrap(),
            staged_app_before
        );
        assert_eq!(
            tokio::fs::read(staged(&p.paths().profiles)).await.unwrap(),
            staged_profiles_before
        );

        // Staging a replacement commit over the existing marker uses the alternate slot,
        // and recovery installs it and cleans up both primary and alternate staged files.
        stage(&p, &second).await.unwrap();
        let alt_marker: Value =
            serde_json::from_slice(&tokio::fs::read(commit_marker(p.paths())).await.unwrap())
                .unwrap();
        assert_eq!(alt_marker["slot"], "alt");
        let recovered = try_read_app_state_for_write(&p).await.unwrap().unwrap();
        assert_eq!(recovered.settings.local_socks_port, Some(10999));
        assert!(!staged(&p.paths().app_state).exists());
        assert!(!staged(&p.paths().profiles).exists());
        assert!(!staged_alt(&p.paths().app_state).exists());
        assert!(!staged_alt(&p.paths().profiles).exists());
    }

    #[tokio::test]
    async fn drop_marker_sync_failure_preserves_commit_receipt_for_retry() {
        let (p, _d) = TestPlatform::new();
        let stored = seeded(&p, None).await;
        let mut next = stored.clone();
        next.active_id = Some("kept".into());

        // Fail the 7th sync_dir call (index 6): 3 in stage_with_intent + 2 payload renames +
        // 1 receipt write + 1 final sync_parent_dir inside drop_marker.
        p.fail_next_sync_dir(6);
        assert!(
            write_app_state_with_intent(&p, &next, Some(&CommitIntent::new("intent-abc", "req")))
                .await
                .is_err()
        );
        assert!(!commit_marker(p.paths()).exists());
        assert!(commit_receipt(p.paths()).exists());
        assert!(matches!(
            matches_commit_receipt(&p, &CommitIntent::new("intent-abc", "req")).await,
            ReceiptMatch::Applied
        ));
        assert!(!matches!(
            matches_commit_receipt(&p, &CommitIntent::new("other-intent", "req")).await,
            ReceiptMatch::Applied
        ));

        clear_commit_receipt(&p).await.unwrap();
        assert!(!commit_receipt(p.paths()).exists());
        assert!(!matches!(
            matches_commit_receipt(&p, &CommitIntent::new("intent-abc", "req")).await,
            ReceiptMatch::Applied
        ));
    }

    #[tokio::test]
    async fn recovery_makes_the_marker_durable_before_renaming_a_payload() {
        let (p, _d) = TestPlatform::new();
        let stored = seeded(&p, None).await;
        let mut next = stored.clone();
        next.active_id = Some("kept".into());
        next.profiles[0].meta_mut().remarks = "changed".into();
        crate::state::stage_with_intent(&p, &next, None, false)
            .await
            .unwrap();
        // Nothing installed yet: both payloads are still staged, the marker is the only
        // thing that says the commit exists and the pair is still the old one.
        let before = (
            tokio::fs::read(&p.paths().app_state).await.unwrap(),
            tokio::fs::read(&p.paths().profiles).await.unwrap(),
        );

        // The marker's directory flush fails. If recovery renamed a payload anyway, a power
        // loss right there could drop the marker while one live file already holds the new
        // bytes — a mixed pair with nothing left to finish it. Both payloads differ, so a
        // recovery that renames either before syncing the marker is caught here.
        p.fail_next_sync_dir(0);
        let recovery = finish_interrupted_commit(&p).await;
        assert!(
            !recovery.recovered,
            "an unsynced marker is not a commit to finish"
        );
        assert_eq!(
            (
                tokio::fs::read(&p.paths().app_state).await.unwrap(),
                tokio::fs::read(&p.paths().profiles).await.unwrap(),
            ),
            before,
            "no live payload may change before the marker is durable"
        );
        assert!(commit_marker(p.paths()).exists());

        // With the flush working the same commit finishes normally, so the guard does not
        // stop recovery — it only orders it.
        let recovery = finish_interrupted_commit(&p).await;
        assert!(recovery.recovered);
        let read = try_read_app_state(&p).await.unwrap().unwrap();
        assert_eq!(read.active_id.as_deref(), Some("kept"));
    }

    #[tokio::test]
    async fn finish_reports_recovery_when_only_the_final_directory_flush_fails() {
        let (p, _d) = TestPlatform::new();
        let stored = seeded(&p, None).await;
        let mut next = stored.clone();
        next.active_id = Some("kept".into());
        stage_with_intent(
            &p,
            &next,
            Some(&CommitIntent::new("intent-flush", "req")),
            false,
        )
        .await
        .unwrap();
        for path in [&p.paths().profiles, &p.paths().app_state] {
            tokio::fs::rename(staged(path), path).await.unwrap();
        }

        // Recovery first flushes the marker's directory (1 call), syncs the two installed
        // payloads (2), writes the receipt (1) and then removes the marker: the 5th call
        // is the marker's directory flush, which fails after the marker is already gone.
        p.fail_next_sync_dir(4);
        let recovery = finish_interrupted_commit(&p).await;
        assert!(recovery.recovered);
        assert_eq!(recovery.intent_sha.as_deref(), Some("intent-flush"));
        assert!(!commit_marker(p.paths()).exists());
        assert!(matches!(
            matches_commit_receipt(&p, &CommitIntent::new("intent-flush", "req")).await,
            ReceiptMatch::Applied
        ));
        let read = try_read_app_state(&p).await.unwrap().unwrap();
        assert_eq!(read.active_id.as_deref(), Some("kept"));
    }

    /// A marker that cannot be removed keeps the commit unfinished, so nothing claims
    /// it landed. The flush-failure case above is the control: there the removal did
    /// happen and only its directory entry was lost.
    #[tokio::test]
    async fn a_marker_that_cannot_be_removed_is_not_reported_as_recovered() {
        let (p, _d) = TestPlatform::new();
        seeded(&p, None).await;
        let mut next = default_app_state();
        next.active_id = Some("kept".into());
        stage_with_intent(
            &p,
            &next,
            Some(&CommitIntent::new("intent-marker", "req")),
            false,
        )
        .await
        .unwrap();
        for path in [&p.paths().profiles, &p.paths().app_state] {
            tokio::fs::rename(staged(path), path).await.unwrap();
        }

        // The marker is readable; only its removal fails.
        p.fail_state_file_removal("app-state.commit");
        let not_recovered = finish_interrupted_commit(&p).await;
        assert!(!not_recovered.recovered);
        assert_eq!(not_recovered.intent_sha, None);
        assert!(
            commit_marker(p.paths()).exists(),
            "the marker has to stay for its owner"
        );

        // With the removal working again, the same commit is finished.
        let recovered = finish_interrupted_commit(&p).await;
        assert!(recovered.recovered);
        assert_eq!(recovered.intent_sha.as_deref(), Some("intent-marker"));
        assert!(!commit_marker(p.paths()).exists());
    }

    #[tokio::test]
    async fn a_replacement_drops_the_old_records_even_when_its_flush_fails() {
        // A pending record of an earlier edit, and a wholesale replacement on top.
        let (p, _d) = TestPlatform::new();
        let stored = seeded(&p, None).await;
        let earlier = CommitIntent::new("intent-reorder", "client-a");
        let mut reordered = stored.clone();
        reordered.settings.local_socks_port = Some(10930);
        stage_with_intent(&p, &reordered, Some(&earlier), false)
            .await
            .unwrap();
        assert!(finish_interrupted_commit(&p).await.recovered);
        assert!(matches!(
            matches_commit_receipt(&p, &earlier).await,
            ReceiptMatch::Applied
        ));

        // Three `.corrupt` snapshots, the stage's three flushes and the replacement's
        // two renames plus the record's own removal are flushed first; the failure then
        // lands on the marker's directory flush.
        p.fail_next_sync_dir(9);
        let outcome = preserve_corrupt_and_write_app_state(&p, &default_app_state(), None).await;
        assert!(outcome.is_err());

        // The old record must be gone with the history it described: a retry of that
        // edit has to apply, not answer with the replacement's files.
        assert!(
            !matches!(
                matches_commit_receipt(&p, &earlier).await,
                ReceiptMatch::Applied
            ),
            "the replacement has to discard the records of the history it replaced"
        );
    }

    #[tokio::test]
    async fn a_failed_replace_stage_keeps_the_pair_and_its_record_together() {
        let (p, _d) = TestPlatform::new();
        let stored = seeded(&p, None).await;
        let mut next = stored.clone();
        next.settings.local_socks_port = Some(10917);
        let intent = CommitIntent::new("intent-restore", "client-r");
        stage_with_intent(&p, &next, Some(&intent), false)
            .await
            .unwrap();
        assert!(finish_interrupted_commit(&p).await.recovered);
        assert!(matches!(
            matches_commit_receipt(&p, &intent).await,
            ReceiptMatch::Applied
        ));

        // The replacement's own staging fails: the live pair still holds that edit, so
        // its record has to survive with it.
        let mut replacement = default_app_state();
        replacement.settings.local_socks_port = Some(10918);
        // The three `.corrupt` snapshots (both payloads and the receipt) are written
        // and flushed first; the failure then lands in the replacement's own staging.
        p.fail_next_sync_dir(3);
        assert!(
            preserve_corrupt_and_write_app_state(&p, &replacement, None)
                .await
                .is_err()
        );
        assert!(commit_receipt(p.paths()).exists());
        assert!(matches!(
            matches_commit_receipt(&p, &intent).await,
            ReceiptMatch::Applied
        ));
    }

    #[tokio::test]
    async fn a_consumption_that_cannot_be_flushed_keeps_the_record_recognisable() {
        let (p, _d) = TestPlatform::new();
        let stored = seeded(&p, None).await;
        // Two unspent records, so spending one rewrites the list instead of removing
        // the file.
        let first = CommitIntent::new("intent-spend", "client-a");
        let second = CommitIntent::new("intent-other", "client-b");
        for (i, intent) in [&first, &second].iter().enumerate() {
            let mut next = stored.clone();
            next.active_id = Some(format!("kept-{i}"));
            p.fail_next_sync_dir(6);
            assert!(
                write_app_state_with_intent(&p, &next, Some(intent))
                    .await
                    .is_err()
            );
            assert!(matches!(
                matches_commit_receipt(&p, intent).await,
                ReceiptMatch::Applied
            ));
        }

        // The spend rewrites the record but cannot flush the directory. Reporting the
        // failure has to leave the spent request recognisable, or the retry applies the
        // edit again.
        p.fail_next_sync_dir(0);
        assert!(consume_commit_receipt(&p, &first).await.is_err());
        assert!(
            matches!(
                matches_commit_receipt(&p, &first).await,
                ReceiptMatch::Applied
            ),
            "the record has to stay recognisable after a failed spend"
        );
        assert!(matches!(
            matches_commit_receipt(&p, &second).await,
            ReceiptMatch::Applied
        ));

        // Once the flush works the spend sticks, and only that request is gone.
        consume_commit_receipt(&p, &first).await.unwrap();
        assert!(!matches!(
            matches_commit_receipt(&p, &first).await,
            ReceiptMatch::Applied
        ));
        assert!(matches!(
            matches_commit_receipt(&p, &second).await,
            ReceiptMatch::Applied
        ));
    }

    #[tokio::test]
    async fn an_ordinary_save_keeps_an_unreadable_record_as_it_is() {
        let (p, _d) = TestPlatform::new();
        let stored = seeded(&p, None).await;
        // A record this build cannot interpret: what it says is unknown, not nothing.
        let unknown = serde_json::json!({ "version": 1 }).to_string();
        tokio::fs::write(commit_receipt(p.paths()), &unknown)
            .await
            .unwrap();

        let mut next = stored.clone();
        next.active_id = Some("kept".into());
        write_app_state(&p, &next).await.unwrap();
        assert_eq!(
            tokio::fs::read_to_string(commit_receipt(p.paths()))
                .await
                .unwrap(),
            unknown,
            "a save must not decide an unknown record said nothing"
        );

        // A commit with its own intent leaves it alone too.
        write_app_state_with_intent(
            &p,
            &next,
            Some(&CommitIntent::new("intent-new", "client-a")),
        )
        .await
        .unwrap();
        assert_eq!(
            tokio::fs::read_to_string(commit_receipt(p.paths()))
                .await
                .unwrap(),
            unknown
        );
    }

    #[tokio::test]
    async fn a_marker_with_a_missing_payload_needs_a_backup_but_a_read_error_only_a_retry() {
        let (p, _d) = TestPlatform::new();
        seeded(&p, None).await;
        let mut next = default_app_state();
        next.active_id = Some("kept".into());
        stage(&p, &next).await.unwrap();

        // Both payloads are staged with the recorded hashes.
        assert_eq!(try_read_app_state(&p).await.unwrap_err(), INTERRUPTED);

        // A staged copy that cannot be read at all may still be finishable.
        let staged_app = staged(&p.paths().app_state);
        tokio::fs::remove_file(&staged_app).await.unwrap();
        tokio::fs::create_dir_all(&staged_app).await.unwrap();
        assert_eq!(try_read_app_state(&p).await.unwrap_err(), INTERRUPTED);

        // A copy that is verifiably gone is not: only a replacement backup helps.
        tokio::fs::remove_dir_all(&staged_app).await.unwrap();
        assert_eq!(try_read_app_state(&p).await.unwrap_err(), UNRECOVERABLE);
        assert!(commit_marker(p.paths()).exists());

        // A confirmed absence wins over a read error: retrying cannot bring the copy
        // back, so the advice stays "restore a backup" without touching the marker. The
        // unreadable shell is put back first, so this read really does see one payload
        // missing and the other unreadable — giving the read error priority here would
        // return the retry advice instead.
        tokio::fs::create_dir_all(&staged_app).await.unwrap();
        tokio::fs::remove_file(staged(&p.paths().profiles))
            .await
            .unwrap();
        assert_eq!(try_read_app_state(&p).await.unwrap_err(), UNRECOVERABLE);
        assert!(commit_marker(p.paths()).exists());
    }

    #[tokio::test]
    async fn a_commit_marker_that_is_not_an_object_is_unknown() {
        const FOREIGN: &str = "app-state.commit is not a commit this build can read; use a compatible app version or restore a replacement backup";

        let (p, _d) = TestPlatform::new();
        let stored = seeded(&p, None).await;
        let mut next = stored.clone();
        next.active_id = Some("kept".into());
        stage(&p, &next).await.unwrap();

        let marker_str =
            String::from_utf8(tokio::fs::read(commit_marker(p.paths())).await.unwrap()).unwrap();
        let marker: Value = serde_json::from_str(&marker_str).unwrap();
        let array = serde_json::json!([
            1,
            marker["appState"],
            marker["profiles"],
            Value::Null,
            Value::Null
        ]);
        tokio::fs::write(commit_marker(p.paths()), array.to_string())
            .await
            .unwrap();
        assert_eq!(try_read_app_state(&p).await.unwrap_err(), FOREIGN);
        assert!(commit_marker(p.paths()).exists());

        // An object with no slot, and one naming the alternate slot, are still ours.
        tokio::fs::write(
            commit_marker(p.paths()),
            serde_json::json!({ "version": 1, "appState": "a", "profiles": "b" }).to_string(),
        )
        .await
        .unwrap();
        assert_eq!(try_read_app_state(&p).await.unwrap_err(), UNRECOVERABLE);
        tokio::fs::write(
            commit_marker(p.paths()),
            serde_json::json!({ "version": 1, "appState": "a", "profiles": "b", "slot": "alt" })
                .to_string(),
        )
        .await
        .unwrap();
        assert_eq!(try_read_app_state(&p).await.unwrap_err(), UNRECOVERABLE);
    }

    #[tokio::test]
    async fn a_receipt_removal_that_cannot_be_made_durable_is_not_reported_as_done() {
        let (p, _d) = TestPlatform::new();
        let stored = seeded(&p, None).await;
        let mut next = stored.clone();
        next.active_id = Some("kept".into());
        stage_with_intent(
            &p,
            &next,
            Some(&CommitIntent::new("intent-x", "client-a")),
            false,
        )
        .await
        .unwrap();
        assert!(finish_interrupted_commit(&p).await.recovered);

        // The directory flush after the removal fails: the record may come back, so the
        // removal is reported as failed and the bytes are put back.
        p.fail_next_sync_dir(0);
        assert!(clear_commit_receipt(&p).await.is_err());
        assert!(commit_receipt(p.paths()).exists());
        assert!(matches!(
            matches_commit_receipt(&p, &CommitIntent::new("intent-x", "client-a")).await,
            ReceiptMatch::Applied
        ));

        // Once the flush works the record is really gone.
        clear_commit_receipt(&p).await.unwrap();
        assert!(!commit_receipt(p.paths()).exists());
    }

    #[tokio::test]
    async fn an_unreadable_receipt_answers_with_an_error_not_with_no_match() {
        let (p, _d) = TestPlatform::new();
        let stored = seeded(&p, None).await;
        let mut next = stored.clone();
        next.active_id = Some("kept".into());
        stage_with_intent(
            &p,
            &next,
            Some(&CommitIntent::new("intent-x", "client-a")),
            false,
        )
        .await
        .unwrap();
        assert!(finish_interrupted_commit(&p).await.recovered);
        assert!(matches!(
            matches_commit_receipt(&p, &CommitIntent::new("intent-x", "client-a")).await,
            ReceiptMatch::Applied
        ));

        // A record that cannot be read says nothing about the request: answering "no
        // match" would apply the edit a second time.
        tokio::fs::remove_file(commit_receipt(p.paths()))
            .await
            .unwrap();
        tokio::fs::create_dir_all(commit_receipt(p.paths()))
            .await
            .unwrap();
        assert!(matches!(
            matches_commit_receipt(&p, &CommitIntent::new("intent-x", "client-a")).await,
            ReceiptMatch::Unreadable(_)
        ));

        // A readable record this build cannot interpret is a different answer: it can
        // only be replaced explicitly, never guessed at.
        tokio::fs::remove_dir_all(commit_receipt(p.paths()))
            .await
            .unwrap();
        tokio::fs::write(commit_receipt(p.paths()), b"{\"version\":1}")
            .await
            .unwrap();
        assert!(matches!(
            matches_commit_receipt(&p, &CommitIntent::new("intent-x", "client-a")).await,
            ReceiptMatch::Malformed
        ));

        // A record whose pair is verifiably a different one is a plain "no match".
        write_json_atomic(
            &commit_receipt(p.paths()),
            &serde_json::json!({
                "version": COMMIT_VERSION,
                "entries": [{
                    "intent": "intent-x",
                    "requests": ["client-a"],
                    "appState": sha256(b"other"),
                    "profiles": sha256(b"other"),
                }],
            }),
        )
        .await
        .unwrap();
        assert!(!matches!(
            matches_commit_receipt(&p, &CommitIntent::new("intent-x", "client-a")).await,
            ReceiptMatch::Applied
        ));
    }

    #[tokio::test]
    async fn a_record_without_request_ids_never_stands_in_for_a_request() {
        let (p, _d) = TestPlatform::new();
        let stored = seeded(&p, None).await;
        let mut next = stored.clone();
        next.active_id = Some("kept".into());
        // A receipt from before request ids: its intent digest names the edit, but no
        // request owns it.
        write_json_atomic(
            &commit_receipt(p.paths()),
            &serde_json::json!({
                "version": COMMIT_VERSION,
                "intent": "intent-legacy",
                "appState": sha256(
                    &tokio::fs::read(&p.paths().app_state).await.unwrap()
                ),
                "profiles": sha256(
                    &tokio::fs::read(&p.paths().profiles).await.unwrap()
                ),
            }),
        )
        .await
        .unwrap();
        assert!(commit_receipt(p.paths()).exists());

        // It cannot be spent by a stranger's request, so the edit applies — twice for
        // two requests, since neither owns the record.
        assert!(!matches!(
            matches_commit_receipt(&p, &CommitIntent::new("intent-legacy", "client-a")).await,
            ReceiptMatch::Applied
        ));
        assert!(!matches!(
            matches_commit_receipt(&p, &CommitIntent::new("intent-legacy", "client-b")).await,
            ReceiptMatch::Applied
        ));

        // The same rule holds for a marker a crash left behind without a request: the
        // recovered commit is never taken as "already applied" for a real request.
        let (p, _d) = TestPlatform::new();
        seeded(&p, None).await;
        let mut next = default_app_state();
        next.active_id = Some("kept".into());
        stage_with_intent(
            &p,
            &next,
            Some(&CommitIntent::new("intent-legacy", "")),
            false,
        )
        .await
        .unwrap();
        let recovery = finish_interrupted_commit(&p).await;
        assert!(recovery.recovered);
        assert_eq!(recovery.intent_sha.as_deref(), Some("intent-legacy"));
        assert_eq!(recovery.request, None);
        assert!(!recovery.completed(&CommitIntent::new("intent-legacy", "client-a")));
    }

    #[tokio::test]
    async fn an_ordinary_save_drops_a_receipt_that_did_not_match_the_replaced_pair() {
        let (p, _d) = TestPlatform::new();
        let stored = seeded(&p, None).await;
        // A record bound to a pair that is not on disk: a later save must not rebind it
        // to the new pair, or a retry would report Applied for an edit the restored
        // history never contained.
        let stale = CommitIntent::new("intent-stale", "client-stale");
        write_json_atomic(
            &commit_receipt(p.paths()),
            &serde_json::json!({
                "version": COMMIT_VERSION,
                "entries": [{
                    "intent": "intent-stale",
                    "requests": ["client-stale"],
                    "appState": sha256(b"other-app"),
                    "profiles": sha256(b"other-profiles"),
                }],
            }),
        )
        .await
        .unwrap();

        let mut next = stored.clone();
        next.active_id = Some("kept".into());
        write_app_state(&p, &next).await.unwrap();

        assert!(matches!(
            matches_commit_receipt(&p, &stale).await,
            ReceiptMatch::NotApplied
        ));
    }

    #[tokio::test]
    async fn an_unreadable_previous_pair_stops_the_commit_before_touching_live_files() {
        let (p, _d) = TestPlatform::new();
        let stored = seeded(&p, None).await;

        // A live receipt for the pair currently on disk: the next ordinary commit must
        // carry it forward, not drop it because it could not read the replaced pair.
        let live = CommitIntent::new("intent-live", "client-live");
        let mut first = stored.clone();
        first.active_id = Some("kept".into());
        write_app_state_with_intent(&p, &first, Some(&live))
            .await
            .unwrap();
        assert!(matches!(
            matches_commit_receipt(&p, &live).await,
            ReceiptMatch::Applied
        ));

        // Make the current app-state unreadable. A read error is not absence: guessing
        // absence would let write_commit_receipt drop the live receipt and let a retry
        // replay the edit that produced it.
        let app_state_path = p.paths().app_state.clone();
        let before = tokio::fs::read(&app_state_path).await.unwrap();
        p.fail_state_file_read("app-state.json");

        let mut second = first.clone();
        second.profiles.first_mut().unwrap().meta_mut().remarks = "changed".into();
        let err = write_app_state_with_intent(
            &p,
            &second,
            Some(&CommitIntent::new("intent-next", "client-next")),
        )
        .await
        .unwrap_err();

        assert!(
            read_error_is_retryable(&err.to_string()),
            "an unreadable previous pair must be retryable: {err}"
        );
        assert_eq!(
            tokio::fs::read(&app_state_path).await.unwrap(),
            before,
            "the live app-state must not change when its previous identity cannot be read"
        );
        assert!(
            !commit_marker(p.paths()).exists(),
            "a commit refused before publication must leave no marker"
        );
        assert!(matches!(
            matches_commit_receipt(&p, &live).await,
            ReceiptMatch::Applied
        ));
    }

    #[tokio::test]
    async fn stale_history_receipts_do_not_block_a_new_edit_on_a_different_pair() {
        let (p, _d) = TestPlatform::new();
        let stored = seeded(&p, None).await;

        let mut restored = stored.clone();
        restored.active_id = Some("restored".into());
        write_app_state(&p, &restored).await.unwrap();

        let current_app = tokio::fs::read(p.paths().app_state.clone()).await.unwrap();
        let current_profiles = tokio::fs::read(p.paths().profiles.clone()).await.unwrap();
        let current_app_hash = sha256(&current_app);
        let current_profiles_hash = sha256(&current_profiles);

        let entries: Vec<serde_json::Value> = (0..MAX_RECEIPT_ENTRIES)
            .map(|i| {
                serde_json::json!({
                    "intent": format!("intent-old-{i}"),
                    "requests": [format!("client-old-{i}")],
                    "appState": format!("stale-app-{i}"),
                    "profiles": format!("stale-profiles-{i}"),
                })
            })
            .collect();
        // Sanity: these receipts are not for the current pair.
        for e in &entries {
            assert_ne!(e["appState"].as_str().unwrap(), current_app_hash);
            assert_ne!(e["profiles"].as_str().unwrap(), current_profiles_hash);
        }
        write_json_atomic(
            &commit_receipt(p.paths()),
            &serde_json::json!({ "version": COMMIT_VERSION, "entries": entries }),
        )
        .await
        .unwrap();

        let mut next = restored.clone();
        next.profiles.first_mut().unwrap().meta_mut().remarks = "new edit".into();
        write_app_state_with_intent(
            &p,
            &next,
            Some(&CommitIntent::new("intent-new", "client-new")),
        )
        .await
        .unwrap();

        let saved = try_read_app_state(&p).await.unwrap().unwrap();
        assert_eq!(saved.profiles[0].meta().remarks, "new edit");
        assert!(matches!(
            matches_commit_receipt(&p, &CommitIntent::new("intent-new", "client-new")).await,
            ReceiptMatch::Applied
        ));
    }

    #[tokio::test]
    async fn a_receipt_accounts_for_its_own_request_only() {
        let (p, _d) = TestPlatform::new();
        let stored = seeded(&p, None).await;
        let mut next = stored.clone();
        next.active_id = Some("kept".into());
        let intent = CommitIntent::new("intent-x", "client-a");
        stage_with_intent(&p, &next, Some(&intent), false)
            .await
            .unwrap();
        assert!(finish_interrupted_commit(&p).await.recovered);

        // The request that asked for it finds its record; another client's identical
        // intent does not, and neither does a different digest.
        assert!(matches!(
            matches_commit_receipt(&p, &CommitIntent::new("intent-x", "client-a")).await,
            ReceiptMatch::Applied
        ));
        assert!(!matches!(
            matches_commit_receipt(&p, &CommitIntent::new("intent-x", "client-b")).await,
            ReceiptMatch::Applied
        ));
        assert!(!matches!(
            matches_commit_receipt(&p, &CommitIntent::new("intent-y", "client-a")).await,
            ReceiptMatch::Applied
        ));

        // A second client's commit of the same edit joins the record: it has not been
        // told about its write either, so both requests keep answering for it, on the
        // pair the later commit installed.
        write_app_state_with_intent(&p, &next, Some(&CommitIntent::new("intent-x", "client-b")))
            .await
            .unwrap();
        assert!(matches!(
            matches_commit_receipt(&p, &CommitIntent::new("intent-x", "client-b")).await,
            ReceiptMatch::Applied
        ));
        assert!(matches!(
            matches_commit_receipt(&p, &CommitIntent::new("intent-x", "client-a")).await,
            ReceiptMatch::Applied
        ));

        // Spending every request of the record leaves nothing behind.
        for request in ["client-a", "client-b"] {
            consume_commit_receipt(&p, &CommitIntent::new("intent-x", request))
                .await
                .unwrap();
            assert!(!matches!(
                matches_commit_receipt(&p, &CommitIntent::new("intent-x", request)).await,
                ReceiptMatch::Applied
            ));
        }
        assert!(!commit_receipt(p.paths()).exists());
    }

    #[tokio::test]
    async fn a_save_without_an_intent_keeps_the_recovered_intent_and_rebinds_the_hashes() {
        let (p, _d) = TestPlatform::new();
        let stored = seeded(&p, None).await;
        let mut next = stored.clone();
        next.active_id = Some("kept".into());
        stage_with_intent(
            &p,
            &next,
            Some(&CommitIntent::new("intent-recovered", "req")),
            false,
        )
        .await
        .unwrap();
        let recovery = finish_interrupted_commit(&p).await;
        assert!(recovery.recovered);
        assert!(matches!(
            matches_commit_receipt(&p, &CommitIntent::new("intent-recovered", "req")).await,
            ReceiptMatch::Applied
        ));

        // A later save that carries no intent (a fetch error, a provider refresh) keeps
        // the intent on file and re-binds the hashes to the pair it installed.
        let mut after = next.clone();
        after.subscriptions.clear();
        write_app_state(&p, &after).await.unwrap();
        assert!(commit_receipt(p.paths()).exists());
        assert!(matches!(
            matches_commit_receipt(&p, &CommitIntent::new("intent-recovered", "req")).await,
            ReceiptMatch::Applied
        ));

        // A save over a different pair is no longer the recovered one.
        tokio::fs::write(&p.paths().app_state, b"{ not json")
            .await
            .unwrap();
        assert!(!matches!(
            matches_commit_receipt(&p, &CommitIntent::new("intent-recovered", "req")).await,
            ReceiptMatch::Applied
        ));
    }

    #[tokio::test]
    async fn status_view_does_not_cache_a_dangling_profiles_symlink_as_absence() {
        let (p, _d) = TestPlatform::new();
        let state = default_app_state();
        tokio::fs::write(&p.paths().app_state, serde_json::to_vec(&state).unwrap())
            .await
            .unwrap();
        // No profiles.json: a valid legacy shell.
        let first = status_view(&p, None).await;
        assert!(first.view.is_ok());

        // Replace the verified absence with an unreadable dangling link.
        #[cfg(unix)]
        std::os::unix::fs::symlink("missing-target", &p.paths().profiles).unwrap();
        #[cfg(not(unix))]
        std::fs::write(&p.paths().profiles, b"not-a-symlink-test").unwrap();

        let second = status_view(&p, Some(&first)).await;
        #[cfg(unix)]
        assert!(
            second.view.is_err(),
            "a dangling profiles symlink must not reuse the cached absence"
        );
    }
}
