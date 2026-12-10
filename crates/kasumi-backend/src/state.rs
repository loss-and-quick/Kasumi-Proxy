//! App-state persistence as one self-contained document: `app-state.json` holds
//! a backend-private storage envelope (storage version + revision + the full
//! [`AppState`], profiles included), atomically replaced on every commit so a
//! reader only ever observes one complete generation. The historical split
//! layout (`app-state.json` shell + `profiles.json` sidecar) is read strictly
//! for migration: the first commit replaces the shell at `app-state.json` with
//! the envelope, preserving the original shell bytes in
//! `app-state.legacy-backup.json` (sidecar bytes in `profiles.legacy-backup.json`);
//! `profiles.json` itself stays on disk untouched and unread as current state.

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use kasumi_core::state::{AppState, DEFAULT_LOCAL_HTTP_PORT, LogLevel, StateReadError};
use kasumi_log::{ks_debug, ks_warn};

use crate::targets::STATE as AREA;
use log::LevelFilter;
use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::platform::Platform;

/// Serializes every persisted-state writer (and locked reader) so concurrent
/// read-modify-write cycles cannot overwrite each other.
pub struct StateWriteLock(tokio::sync::Mutex<()>);

/// Proof that the caller holds [`StateWriteLock`] across its read-modify-write.
pub struct StateWriteGuard<'a>(#[allow(dead_code)] tokio::sync::MutexGuard<'a, ()>);

impl Default for StateWriteLock {
    fn default() -> Self {
        Self::new()
    }
}

impl StateWriteLock {
    pub fn new() -> Self {
        Self(tokio::sync::Mutex::new(()))
    }

    pub async fn lock(&self) -> StateWriteGuard<'_> {
        StateWriteGuard(self.0.lock().await)
    }

    /// Whether a guard is currently held, for tests asserting a caller runs
    /// under the lock.
    #[cfg(test)]
    pub(crate) fn is_locked(&self) -> bool {
        self.0.try_lock().is_err()
    }
}

async fn read_raw(
    platform: &dyn Platform,
    path: &std::path::Path,
) -> Result<Option<Vec<u8>>, StateReadError> {
    platform
        .read_file(path)
        .await
        .map_err(|e| StateReadError::unreadable(path, e.to_string()))
}

/// Type stored bytes, keeping "this is not JSON at all" apart from "this is JSON of
/// the wrong shape": the first means a damaged file, the second a document written by
/// something that disagrees with this build's schema.
fn parse_json<T: DeserializeOwned>(path: &Path, bytes: &[u8]) -> Result<T, StateReadError> {
    serde_json::from_slice(bytes).map_err(|e| {
        if e.is_syntax() || e.is_eof() {
            // Syntax errors report a position, not a value; the redactor is a no-op here
            // and keeps that true if serde ever starts quoting what it choked on.
            StateReadError::not_json(path, crate::fsjson::describe_serde_error(&e))
        } else {
            StateReadError::wrong_shape(path, crate::fsjson::describe_serde_error(&e))
        }
    })
}

/// Refuse a stamp this build cannot read *before* the migration ladder runs: a newer
/// writer's document must not be rewritten into a shape this build understands, and a
/// stamp that is not an integer is a damaged file, not a legacy one. A document with no
/// stamp at all predates the field and is migrated normally.
fn validate_schema_stamp(path: &Path, doc: &Value) -> Result<(), StateReadError> {
    let Some(stamp) = doc.get("schemaVersion") else {
        return Ok(());
    };
    let current = u64::from(kasumi_core::migrate::SCHEMA_VERSION);
    match stamp.as_u64() {
        Some(stamp) if stamp > current => Err(StateReadError::schema_too_new(
            path,
            format!("{stamp} is newer than this build's {current}"),
        )),
        Some(_) => Ok(()),
        None => Err(StateReadError::schema_malformed(
            path,
            "schemaVersion is not a non-negative integer",
        )),
    }
}

/// The storage-envelope version written by this build. Independent of the domain
/// `schemaVersion` inside the state: the envelope is persistence metadata, while
/// the domain stamp drives the pure migration ladder.
const STORAGE_VERSION: u32 = 1;

/// The on-disk document: a backend-private envelope around the full state. The
/// revision is local persistence metadata — it grows by one on every committed
/// write, survives restarts and backup restores, and is never imported from a
/// backup (backups carry a bare [`AppState`], no revision).
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct PersistedEnvelope {
    storage_version: u32,
    revision: u64,
    state: AppState,
}

/// One complete persisted generation: the state plus the revision it was
/// committed at. The revision identifies the generation for cache invalidation
/// and optimistic-concurrency checks, replacing filesystem-metadata stamps.
/// A legacy (pre-envelope) document reads at revision 0.
#[derive(Debug, Clone, PartialEq)]
pub struct StateSnapshot {
    pub revision: u64,
    pub state: AppState,
}

/// How a commit ended. The replacement is the commit point: once it lands the
/// mutation is logically committed, so a later directory-sync failure is a
/// durable-warning outcome, never an uncommitted error a caller could replay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommitOutcome {
    Committed { revision: u64 },
    CommittedWithDurabilityWarning { revision: u64, warning: String },
}

/// Which persisted-state writer produced a commit. The origin is diagnostic:
/// reconciliation itself is origin-independent, so a writer cannot leave a
/// different runtime decision behind by taking a different path here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommitOrigin {
    UiMutation,
    BackupImport,
    SubscriptionApply,
    SubscriptionError,
    AssetUpdate,
}

/// The value one post-commit coordination path consumes: the state exactly as
/// committed, its revision, the writer that produced it, and the safe
/// durability diagnostic when the rename landed but a later sync did not.
/// Built from the actual [`CommitOutcome`], so a durability warning still
/// carries committed state and never invites replaying the mutation.
#[derive(Debug, Clone, PartialEq)]
pub struct CommittedState {
    pub revision: u64,
    pub state: AppState,
    pub origin: CommitOrigin,
    pub durability_warning: Option<String>,
}

impl CommittedState {
    pub fn from_outcome(outcome: &CommitOutcome, state: AppState, origin: CommitOrigin) -> Self {
        Self {
            revision: outcome.revision(),
            state,
            origin,
            durability_warning: outcome.durability_warning().map(str::to_owned),
        }
    }
}

impl CommitOutcome {
    pub fn revision(&self) -> u64 {
        match self {
            Self::Committed { revision }
            | Self::CommittedWithDurabilityWarning { revision, .. } => *revision,
        }
    }

    pub fn durability_warning(&self) -> Option<&str> {
        match self {
            Self::Committed { .. } => None,
            Self::CommittedWithDurabilityWarning { warning, .. } => Some(warning),
        }
    }
}

/// Why a commit did not land. Both variants are pre-commit: the visible
/// document still holds the previous generation at its previous revision.
#[derive(Debug)]
pub enum StateCommitError {
    /// The document moved past the revision the caller based its write on;
    /// the caller re-reads and re-derives its change from the newer state.
    StaleRevision {
        expected: u64,
        actual: u64,
    },
    PreCommit(std::io::Error),
}

impl std::fmt::Display for StateCommitError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::StaleRevision { expected, actual } => {
                write!(
                    f,
                    "state changed concurrently (expected revision {expected}, found {actual})"
                )
            }
            Self::PreCommit(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for StateCommitError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::StaleRevision { .. } => None,
            Self::PreCommit(e) => Some(e),
        }
    }
}

impl From<std::io::Error> for StateCommitError {
    fn from(e: std::io::Error) -> Self {
        Self::PreCommit(e)
    }
}

fn read_error_to_io(e: &StateReadError) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string())
}

/// Parse and validate a persisted domain document: stamp first, then the
/// migration ladder, then the typed shape. No normalization — that needs the
/// profiles and belongs to the full read alone.
/// Parse a whole persisted document — storage envelope or legacy bare state —
/// strictly: envelope shape and revision, then the inner schema stamp and the
/// full state. Shared with callers (the desktop startup reader) that must reach
/// the same verdict as a backend read instead of approximating one.
pub fn parse_persisted_document(path: &Path, doc: &Value) -> Result<AppState, StateReadError> {
    match envelope_revision(path, doc)? {
        Some(_) => {
            let inner = doc.get("state").cloned().unwrap_or(Value::Null);
            parse_state_doc(path, inner)
        }
        None => parse_state_doc(path, doc.clone()),
    }
}

fn parse_state_doc(path: &Path, mut doc: Value) -> Result<AppState, StateReadError> {
    validate_schema_stamp(path, &doc)?;
    kasumi_core::migrate::migrate_app_state(&mut doc);
    serde_json::from_value(doc)
        .map_err(|e| StateReadError::wrong_shape(path, crate::fsjson::describe_serde_error(&e)))
}

/// The envelope revision when `doc` is a storage envelope, `Ok(None)` when it
/// is a legacy bare state document. A malformed envelope is a damaged document,
/// never a legacy one to fall back on.
fn envelope_revision(path: &Path, doc: &Value) -> Result<Option<u64>, StateReadError> {
    let Some(version) = doc.get("storageVersion") else {
        return Ok(None);
    };
    let Some(version) = version.as_u64() else {
        return Err(StateReadError::wrong_shape(
            path,
            "storageVersion must be a non-negative integer",
        ));
    };
    if version != u64::from(STORAGE_VERSION) {
        return Err(StateReadError::wrong_shape(
            path,
            format!("unsupported storage version {version}"),
        ));
    }
    let Some(revision) = doc
        .get("revision")
        .and_then(Value::as_u64)
        .filter(|r| *r > 0)
    else {
        return Err(StateReadError::wrong_shape(
            path,
            "revision must be a positive integer",
        ));
    };
    if !doc.get("state").is_some_and(Value::is_object) {
        return Err(StateReadError::wrong_shape(
            path,
            "the storage envelope must hold the state as an object",
        ));
    }
    // The envelope carries the whole state, profiles included: one without
    // them is half a document, never an empty profile list.
    if !doc
        .get("state")
        .and_then(|s| s.get("profiles"))
        .is_some_and(Value::is_array)
    {
        return Err(StateReadError::wrong_shape(
            path,
            "the storage envelope must hold state.profiles as an array",
        ));
    }
    Ok(Some(revision))
}

/// Fold a legacy `profiles.json` into a bare legacy shell document. The split
/// layout kept profiles in their own file; the older inline layout kept them in
/// the shell, so a non-empty sidecar overrides and an empty one does not.
fn fold_legacy_profiles(
    profiles_path: &Path,
    doc: &mut Value,
    profiles_bytes: Option<&[u8]>,
) -> Result<(), StateReadError> {
    let Some(bytes) = profiles_bytes else {
        return Ok(());
    };
    let profiles: Value = parse_json(profiles_path, bytes)?;
    let Some(arr) = profiles.as_array() else {
        return Err(StateReadError::wrong_shape(
            profiles_path,
            "profiles.json must hold a JSON array",
        ));
    };
    if !arr.is_empty()
        && let Some(obj) = doc.as_object_mut()
    {
        obj.insert("profiles".into(), profiles);
    }
    Ok(())
}

/// Where the preserved copies of the legacy files live, next to the document
/// they came from. Written once, before migration replaces the document; the
/// legacy files themselves are never deleted.
fn legacy_backup_paths(platform: &dyn Platform) -> (std::path::PathBuf, std::path::PathBuf) {
    let paths = platform.paths();
    let dir = paths
        .app_state
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .unwrap_or_else(|| paths.data_dir.clone());
    (
        dir.join("app-state.legacy-backup.json"),
        dir.join("profiles.legacy-backup.json"),
    )
}

/// What a commit must know about the document it is about to replace: the
/// current revision, and — for a legacy split/inline pair — the raw bytes to
/// preserve before the single document takes over.
struct CurrentDocument {
    revision: u64,
    legacy: Option<(Vec<u8>, Option<Vec<u8>>)>,
}

fn io_read_error(path: &Path, e: &std::io::Error) -> std::io::Error {
    std::io::Error::new(e.kind(), format!("cannot read {}: {e}", path.display()))
}

/// Inspect the visible document under the writer lock: resolve its revision,
/// and strictly validate a legacy pair before its commit may replace it. A
/// corrupt or torn legacy document fails here, with its bytes untouched, so a
/// commit can never pave over the only copy with defaults.
async fn inspect_current(platform: &dyn Platform) -> Result<CurrentDocument, StateCommitError> {
    let paths = platform.paths();
    let Some(app_bytes) = platform
        .read_file(&paths.app_state)
        .await
        .map_err(|e| StateCommitError::PreCommit(io_read_error(&paths.app_state, &e)))?
    else {
        // No shell document: an orphan profiles file is half of a legacy pair
        // whose settings are gone. It is not a state to migrate over.
        if platform
            .read_file(&paths.profiles)
            .await
            .map_err(|e| StateCommitError::PreCommit(io_read_error(&paths.profiles, &e)))?
            .is_some()
        {
            let err = StateReadError::missing_companion(
                &paths.app_state,
                &paths.profiles,
                "profiles.json exists without app-state.json",
            );
            return Err(StateCommitError::PreCommit(read_error_to_io(&err)));
        }
        return Ok(CurrentDocument {
            revision: 0,
            legacy: None,
        });
    };
    let doc: Value = parse_json(&paths.app_state, &app_bytes)
        .map_err(|e| StateCommitError::PreCommit(read_error_to_io(&e)))?;
    if let Some(revision) = envelope_revision(&paths.app_state, &doc)
        .map_err(|e| StateCommitError::PreCommit(read_error_to_io(&e)))?
    {
        // The revision is only trusted once the inner state parses strictly
        // (stamp included): a future-schema or corrupt envelope must never be
        // paved over by a commit that merely read its revision number.
        let inner = doc.get("state").cloned().unwrap_or(Value::Null);
        parse_state_doc(&paths.app_state, inner)
            .map_err(|e| StateCommitError::PreCommit(read_error_to_io(&e)))?;
        return Ok(CurrentDocument {
            revision,
            legacy: None,
        });
    }
    // Legacy bare document (inline profiles, or the split pair): the shell
    // stamp is judged before the sidecar is read, then validate the whole
    // pair exactly as a strict read would and preserve its bytes.
    validate_schema_stamp(&paths.app_state, &doc)
        .map_err(|e| StateCommitError::PreCommit(read_error_to_io(&e)))?;
    let profiles_bytes = platform
        .read_file(&paths.profiles)
        .await
        .map_err(|e| StateCommitError::PreCommit(io_read_error(&paths.profiles, &e)))?;
    let mut doc = doc;
    fold_legacy_profiles(&paths.profiles, &mut doc, profiles_bytes.as_deref())
        .map_err(|e| StateCommitError::PreCommit(read_error_to_io(&e)))?;
    parse_state_doc(&paths.app_state, doc)
        .map_err(|e| StateCommitError::PreCommit(read_error_to_io(&e)))?;
    Ok(CurrentDocument {
        revision: 0,
        legacy: Some((app_bytes, profiles_bytes)),
    })
}

/// Read back a just-committed document and check it carries the revision and
/// state that were committed. Only a migration needs this proof: it is what
/// marks the switch from the legacy pair as successful.
async fn verify_read_back(
    platform: &dyn Platform,
    revision: u64,
    expected: &AppState,
) -> Result<(), String> {
    let path = &platform.paths().app_state;
    let bytes = platform
        .read_file(path)
        .await
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?
        .ok_or_else(|| format!("{} is missing after migration", path.display()))?;
    let doc: Value = parse_json(path, &bytes).map_err(|e| e.to_string())?;
    let found = envelope_revision(path, &doc)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| {
            format!(
                "{} is not a storage document after migration",
                path.display()
            )
        })?;
    if found != revision {
        return Err(format!(
            "{} is at revision {found} after migration, expected {revision}",
            path.display()
        ));
    }
    let state = parse_state_doc(path, doc.get("state").cloned().unwrap_or(Value::Null))
        .map_err(|e| e.to_string())?;
    if state != *expected {
        return Err(format!(
            "{} does not hold the migrated state",
            path.display()
        ));
    }
    Ok(())
}

/// The backend-owned persistence boundary: snapshots read one complete
/// generation, commits atomically replace the single document. Readers never
/// write or recover anything; writers serialize through the in-process
/// [`StateWriteGuard`] and the cross-process lock held across each commit.
pub struct StateStore;

impl StateStore {
    /// Read the current complete generation, or `None` when nothing is stored.
    /// A legacy pair/inline document reads as revision 0 and is normalized in
    /// memory only — migrating it on disk is the next commit's job, because a
    /// reader mutates nothing.
    pub async fn snapshot(
        platform: &dyn Platform,
    ) -> Result<Option<StateSnapshot>, StateReadError> {
        let paths = platform.paths();
        // `Ok(None)` is the legitimate no-lock-file-yet case. A failed
        // acquisition is a damaged read, never a licence to read unlocked:
        // a writer may hold the lock on a file we could not open.
        let _flock = platform.lock_state_shared().await.map_err(|e| {
            StateReadError::unreadable(paths.state_lock(), format!("cannot lock for reading: {e}"))
        })?;
        let app_bytes = read_raw(platform, &paths.app_state).await?;
        let Some(app_bytes) = app_bytes else {
            if read_raw(platform, &paths.profiles).await?.is_some() {
                return Err(StateReadError::missing_companion(
                    &paths.app_state,
                    &paths.profiles,
                    "profiles.json exists without app-state.json",
                ));
            }
            return Ok(None);
        };
        let mut doc: Value = parse_json(&paths.app_state, &app_bytes)?;
        if let Some(revision) = envelope_revision(&paths.app_state, &doc)? {
            // The single document is authoritative: a preserved legacy
            // `profiles.json` sitting beside it is not consulted.
            let inner = doc.get("state").cloned().unwrap_or(Value::Null);
            let mut state = parse_state_doc(&paths.app_state, inner)?;
            kasumi_core::normalize::normalize_app_state(&mut state);
            return Ok(Some(StateSnapshot { revision, state }));
        }
        // The shell's stamp is judged before the sidecar is even read: a
        // too-new or malformed shell outranks any sidecar failure.
        validate_schema_stamp(&paths.app_state, &doc)?;
        let profiles_bytes = read_raw(platform, &paths.profiles).await?;
        fold_legacy_profiles(&paths.profiles, &mut doc, profiles_bytes.as_deref())?;
        let mut state = parse_state_doc(&paths.app_state, doc)?;
        // Typed read-side normalization (g-main, legacy assets, dangling active_id) — the
        // load-time counterpart to the write-side chain, so callers get canonical state.
        kasumi_core::normalize::normalize_app_state(&mut state);
        Ok(Some(StateSnapshot { revision: 0, state }))
    }

    /// Commit `state` only if the visible document is still at
    /// `expected_revision`. A concurrent writer in another process may have
    /// committed since the caller read its snapshot; the stale check runs
    /// under the exclusive lock, so the losing writer re-derives its change
    /// from the newer state instead of overwriting it.
    pub async fn commit_if_revision(
        platform: &dyn Platform,
        state: &AppState,
        write: &StateWriteGuard<'_>,
        expected_revision: u64,
    ) -> Result<CommitOutcome, StateCommitError> {
        // The revision check is only as strong as this lock: without a handle,
        // two writers could both inspect the same revision and both rename.
        let _flock = match platform.lock_state_exclusive().await {
            Ok(Some(lock)) => lock,
            Ok(None) => {
                return Err(StateCommitError::PreCommit(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    format!(
                        "cannot lock {} for writing: parent directory missing",
                        platform.paths().state_lock().display()
                    ),
                )));
            }
            Err(e) => {
                return Err(StateCommitError::PreCommit(std::io::Error::new(
                    e.kind(),
                    format!(
                        "cannot lock {} for writing: {e}",
                        platform.paths().state_lock().display()
                    ),
                )));
            }
        };
        Self::commit_inner(platform, state, write, expected_revision).await
    }

    async fn commit_inner(
        platform: &dyn Platform,
        state: &AppState,
        _write: &StateWriteGuard<'_>,
        expected_revision: u64,
    ) -> Result<CommitOutcome, StateCommitError> {
        let paths = platform.paths();
        let current = inspect_current(platform).await?;
        if expected_revision != current.revision {
            return Err(StateCommitError::StaleRevision {
                expected: expected_revision,
                actual: current.revision,
            });
        }

        // Switching formats: preserve readable copies of the legacy files
        // before the single document replaces them. The originals stay on
        // disk untouched either way.
        let migrating = current.legacy.is_some();
        if let Some((shell_bytes, profiles_bytes)) = &current.legacy {
            let (shell_backup, profiles_backup) = legacy_backup_paths(platform);
            platform
                .write_file_atomic(&shell_backup, shell_bytes)
                .await?;
            if let Some(bytes) = profiles_bytes {
                platform.write_file_atomic(&profiles_backup, bytes).await?;
            }
        }

        let revision = current.revision.checked_add(1).ok_or_else(|| {
            StateCommitError::PreCommit(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "state revision overflow",
            ))
        })?;
        // A typed state has the current shape whatever version it was handed over
        // with (the UI's wholesale replace carries none), and a lower stamp would
        // run the migrations over it again on the next read.
        let mut to_store = state.clone();
        to_store.schema_version = kasumi_core::migrate::SCHEMA_VERSION;
        let envelope = PersistedEnvelope {
            storage_version: STORAGE_VERSION,
            revision,
            state: to_store.clone(),
        };
        let bytes = serde_json::to_vec(&envelope).map_err(|e| {
            StateCommitError::PreCommit(std::io::Error::new(std::io::ErrorKind::InvalidData, e))
        })?;

        // Stage, flush and sync the temp sibling, then one atomic rename: a
        // failure before it leaves the old generation visible and untouched.
        let tmp = platform.stage_file_atomic(&paths.app_state, &bytes).await?;
        if let Err(e) = platform.commit_staged_file(&tmp, &paths.app_state).await {
            let _ = platform.remove_file(&tmp).await;
            return Err(StateCommitError::PreCommit(e));
        }

        // The rename is the commit point. Everything after it can only qualify
        // durability, never uncommit the mutation. The directory sync and the
        // migration read-back are independent post-commit checks: a sync
        // warning never suppresses the read-back, and both diagnostics are
        // reported together when both fail.
        let mut warnings: Vec<String> = Vec::new();
        if let Some(parent) = paths
            .app_state
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            && let Err(e) = platform.sync_dir(parent).await
        {
            warnings.push(format!("directory sync failed: {e}"));
        }
        if migrating && let Err(detail) = verify_read_back(platform, revision, &to_store).await {
            warnings.push(format!("post-migration read-back failed: {detail}"));
        }

        Ok(if warnings.is_empty() {
            CommitOutcome::Committed { revision }
        } else {
            let warning = warnings.join("; ");
            ks_warn!(
                AREA,
                "app-state committed at revision {revision} but {warning}"
            );
            CommitOutcome::CommittedWithDurabilityWarning { revision, warning }
        })
    }
}

/// The current complete generation as a bare state, discarding its revision.
/// Callers that need the revision for a conditional write or a cache key use
/// [`try_read_state_snapshot`] / [`StateStore::snapshot`] instead.
pub async fn try_read_app_state(
    platform: &dyn Platform,
) -> Result<Option<AppState>, StateReadError> {
    Ok(StateStore::snapshot(platform).await?.map(|s| s.state))
}

/// Like [`try_read_app_state`], keeping the revision the state was read at.
pub async fn try_read_state_snapshot(
    platform: &dyn Platform,
) -> Result<Option<StateSnapshot>, StateReadError> {
    StateStore::snapshot(platform).await
}

/// Read the persisted state as one [`AppState`], or `None` when no state file
/// exists or cannot be read. This is the skip-the-action projection: a
/// read failure skips whatever the caller was about to do and its schedule tries again
/// later, exactly as absence of state does. It is named for that policy on purpose —
/// there is no plain `read_app_state()` a new caller could reach for by accident. Never
/// substitute an empty security/routing policy from a `None` here; use
/// [`try_read_app_state`] when the failure has to be reported.
pub async fn read_app_state_or_skip(platform: &dyn Platform) -> Option<AppState> {
    match try_read_app_state(platform).await {
        Ok(state) => {
            READ_FAILURE_REPORTED.clear();
            state
        }
        Err(e) => {
            // One warning per outage: background ticks call this every few seconds,
            // and a corrupt document would otherwise repeat the same line for as long
            // as it stays broken. A successful read re-arms it.
            if READ_FAILURE_REPORTED.report() {
                ks_warn!(AREA, "{e}");
            }
            None
        }
    }
}

/// Whether a repeated failure still has to be reported: true for the first one of an
/// outage, false while it continues. [`Self::clear`] re-arms it after a success.
#[derive(Default)]
pub(crate) struct OutageWarn(AtomicBool);

impl OutageWarn {
    pub(crate) const fn new() -> Self {
        Self(AtomicBool::new(false))
    }

    /// True when this is the first report since the last [`Self::clear`].
    pub(crate) fn report(&self) -> bool {
        !self.0.swap(true, Ordering::Relaxed)
    }

    pub(crate) fn clear(&self) {
        self.0.store(false, Ordering::Relaxed);
    }
}

static READ_FAILURE_REPORTED: OutageWarn = OutageWarn::new();

/// Like [`try_read_app_state`], but serialized in-process with state writers.
pub(crate) async fn try_read_app_state_locked(
    platform: &dyn Platform,
    state_write: &StateWriteLock,
) -> Result<Option<AppState>, StateReadError> {
    let _guard = state_write.lock().await;
    try_read_app_state(platform).await
}

/// Like [`read_app_state_or_skip`], but serialized in-process with state writers.
pub(crate) async fn read_app_state_locked_or_skip(
    platform: &dyn Platform,
    state_write: &StateWriteLock,
) -> Option<AppState> {
    let _guard = state_write.lock().await;
    read_app_state_or_skip(platform).await
}

pub async fn try_read_state_shell_on(
    platform: &dyn Platform,
) -> Result<Option<AppState>, StateReadError> {
    let path = &platform.paths().app_state;
    let Some(bytes) = platform
        .read_file(path)
        .await
        .map_err(|e| StateReadError::unreadable(path, e.to_string()))?
    else {
        return Ok(None);
    };
    parse_shell_bytes(path, &bytes)
}

/// Parse the shell projection from raw document bytes: the envelope's inner
/// state for the current format, the bare document for a legacy one. Not
/// normalized: that needs the profiles (a dangling `active_id` is judged
/// against them) — and for the legacy split layout the sidecar is not read
/// here at all, so a corrupt `profiles.json` cannot disable settings reads.
pub(crate) fn parse_shell_bytes(
    path: &Path,
    bytes: &[u8],
) -> Result<Option<AppState>, StateReadError> {
    let doc: Value = parse_json(path, bytes)?;
    if envelope_revision(path, &doc)?.is_some() {
        let inner = doc.get("state").cloned().unwrap_or(Value::Null);
        return Ok(Some(parse_state_doc(path, inner)?));
    }
    Ok(Some(parse_state_doc(path, doc)?))
}

pub async fn try_read_state_shell(app_state: &Path) -> Result<Option<AppState>, StateReadError> {
    let Some(bytes) = crate::fs::os::read_file(app_state)
        .await
        .map_err(|e| StateReadError::unreadable(app_state, e.to_string()))?
    else {
        return Ok(None);
    };
    parse_shell_bytes(app_state, &bytes)
}

/// The local HTTP proxy port `settings` asks for, falling back to the default.
pub fn http_port_or_default(settings: Option<&kasumi_core::state::AdvancedSettings>) -> u16 {
    settings
        .and_then(|s| s.local_http_port)
        .unwrap_or(DEFAULT_LOCAL_HTTP_PORT)
}

/// The local HTTP proxy port the current app-state asks for, falling back to the
/// default when the state is missing or has no explicit port. Settings-only: a corrupt
/// profiles document does not disable logging behavior.
pub async fn read_http_port(platform: &dyn Platform) -> u16 {
    let shell = match try_read_state_shell_on(platform).await {
        Ok(state) => state,
        Err(e) => {
            ks_debug!(AREA, "app-state unavailable ({e}); using default HTTP port");
            None
        }
    };
    http_port_or_default(shell.as_ref().map(|s| &s.settings))
}

/// Read the app-state + profiles pair just far enough to find the log level, so a
/// process can adopt the user's verbosity before it has said anything. `None` when
/// the state is unreadable or the user never chose one — the facade's own default
/// then stands. Settings-only: a corrupt profiles document does not disable logging.
pub async fn read_app_log_level(platform: &dyn Platform) -> Option<LevelFilter> {
    let state = match try_read_state_shell_on(platform).await {
        Ok(state) => state,
        Err(e) => {
            ks_warn!(AREA, "{e}");
            None
        }
    };
    state.and_then(|state| level_filter(state.settings.app_log_level))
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
    let stored = try_read_state_shell_on(platform).await.ok().flatten();
    apply_log_level(stored.and_then(|s| s.settings.app_log_level));
}

/// Apply a log level taken from an already-committed state, so the write tail
/// needs no reread to learn what it just committed.
pub(crate) fn apply_log_level(level: Option<LogLevel>) {
    match level_filter(level) {
        Some(level) => kasumi_log::set_level(level),
        None => kasumi_log::reset_level(),
    }
}

/// Persist an [`AppState`] as the next generation of the single document,
/// test seeding only: production writers commit against the revision they
/// read (see [`StateStore::commit_if_revision`]). Pre-commit failures are
/// `Err` with the old generation untouched; a failure after the atomic
/// replacement comes back as a committed outcome carrying a durability
/// warning, never as an error.
#[cfg(test)]
pub(crate) async fn write_app_state(
    platform: &dyn Platform,
    state: &AppState,
    write: &StateWriteGuard<'_>,
) -> Result<CommitOutcome, std::io::Error> {
    for _ in 0..16 {
        let expected = StateStore::snapshot(platform)
            .await
            .map_err(|e| read_error_to_io(&e))?
            .map(|s| s.revision)
            .unwrap_or(0);
        match StateStore::commit_if_revision(platform, state, write, expected).await {
            Ok(outcome) => return Ok(outcome),
            Err(StateCommitError::StaleRevision { .. }) => continue,
            Err(StateCommitError::PreCommit(io)) => return Err(io),
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::WouldBlock,
        "state changed concurrently; please retry",
    ))
}

/// Seeds persisted app state for tests.
#[cfg(test)]
pub(crate) async fn seed_app_state(
    platform: &dyn Platform,
    state: &AppState,
) -> std::io::Result<()> {
    let lock = StateWriteLock::new();
    let write = lock.lock().await;
    write_app_state(platform, state, &write).await.map(|_| ())
}

#[cfg(test)]
mod tests {
    use std::io::ErrorKind;

    use super::*;
    use crate::fsjson::{read_json, write_json_atomic};
    use crate::testutil::{TestPlatform, sample_vless};
    use kasumi_core::state::{StateReadErrorCode, default_app_state};

    #[tokio::test]
    async fn none_without_app_state_file() {
        let (p, _d) = TestPlatform::new();
        assert!(read_app_state_or_skip(&p).await.is_none());
    }

    #[tokio::test]
    async fn write_stores_one_self_contained_document() {
        let (p, _d) = TestPlatform::new();
        let mut state = default_app_state();
        state.profiles = vec![sample_vless()];
        state.active_id = Some(state.profiles[0].meta().id.clone());
        seed_app_state(&p, &state).await.unwrap();

        // One envelope document carries the settings and the profiles together;
        // no mutable profiles sidecar is written.
        let doc: Value = read_json(&p, &p.paths().app_state).await.unwrap();
        assert_eq!(doc["storageVersion"], STORAGE_VERSION, "{doc}");
        assert_eq!(doc["revision"], 1, "{doc}");
        assert_eq!(doc["state"]["profiles"].as_array().unwrap().len(), 1);
        assert_eq!(
            doc["state"]["activeId"],
            state.active_id.as_deref().unwrap()
        );
        assert!(!p.paths().profiles.exists());

        let snapshot = try_read_state_snapshot(&p).await.unwrap().unwrap();
        assert_eq!(snapshot.revision, 1);
        assert_eq!(snapshot.state.profiles.len(), 1);
        assert_eq!(snapshot.state.active_id, state.active_id);
    }

    #[tokio::test]
    async fn write_stamps_the_current_schema_version() {
        let (p, _d) = TestPlatform::new();
        let mut state = default_app_state();
        state.schema_version = 0;
        seed_app_state(&p, &state).await.unwrap();
        let doc: Value = read_json(&p, &p.paths().app_state).await.unwrap();
        assert_eq!(
            doc["state"]["schemaVersion"],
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
        write_json_atomic(&p, &p.paths().app_state, &doc)
            .await
            .unwrap();

        // Typed as it is on disk, the flat profile fails the whole document.
        assert!(
            read_json::<AppState>(&p, &p.paths().app_state)
                .await
                .is_none()
        );
        let state = try_read_state_shell_on(&p).await.unwrap().unwrap();
        assert_eq!(state.active_id.as_deref(), Some("t1"));
        assert_eq!(state.profiles.len(), 1);
        assert_eq!(state.schema_version, kasumi_core::migrate::SCHEMA_VERSION);
        assert_eq!(
            try_read_state_shell(&p.paths().app_state)
                .await
                .unwrap()
                .unwrap()
                .active_id
                .as_deref(),
            Some("t1")
        );
    }

    #[tokio::test]
    async fn try_read_app_state_rejects_a_schema_from_the_future() {
        let (p, _d) = TestPlatform::new();
        let mut doc = serde_json::to_value(default_app_state()).unwrap();
        doc["schemaVersion"] = serde_json::json!(kasumi_core::migrate::SCHEMA_VERSION + 1);
        write_json_atomic(&p, &p.paths().app_state, &doc)
            .await
            .unwrap();

        // Rejected before the migration ladder, which would otherwise clamp the stamp
        // and hand back a document this build only half understands.
        let err = try_read_app_state(&p).await.unwrap_err();
        assert_eq!(err.code, StateReadErrorCode::SchemaTooNew);
        assert!(err.message.contains("app-state.json"), "{err}");

        // The skip-the-action projection collapses it to "nothing usable" instead.
        assert!(read_app_state_or_skip(&p).await.is_none());
    }

    #[tokio::test]
    async fn try_read_app_state_rejects_a_malformed_schema_stamp() {
        let (p, _d) = TestPlatform::new();
        for stamp in [
            serde_json::json!("5"),
            serde_json::json!(null),
            serde_json::json!(-1.5),
        ] {
            let mut doc = serde_json::to_value(default_app_state()).unwrap();
            doc["schemaVersion"] = stamp.clone();
            write_json_atomic(&p, &p.paths().app_state, &doc)
                .await
                .unwrap();
            let err = try_read_app_state(&p).await.unwrap_err();
            assert_eq!(
                err.code,
                StateReadErrorCode::SchemaMalformed,
                "stamp {stamp}"
            );
        }
    }

    #[tokio::test]
    async fn try_read_app_state_migrates_an_absent_schema_stamp() {
        let (p, _d) = TestPlatform::new();
        let mut doc = serde_json::to_value(default_app_state()).unwrap();
        doc.as_object_mut().unwrap().remove("schemaVersion");
        write_json_atomic(&p, &p.paths().app_state, &doc)
            .await
            .unwrap();
        let state = try_read_app_state(&p).await.unwrap().unwrap();
        assert_eq!(state.schema_version, kasumi_core::migrate::SCHEMA_VERSION);
    }

    #[tokio::test]
    async fn try_read_app_state_separates_bad_json_from_a_wrong_shape() {
        let (p, _d) = TestPlatform::new();
        crate::fs::write_text(&p, &p.paths().app_state, "{ not valid json")
            .await
            .unwrap();
        assert_eq!(
            try_read_app_state(&p).await.unwrap_err().code,
            StateReadErrorCode::NotJson
        );

        // Valid JSON of the wrong shape is a different failure: the caller can retry a
        // truncated write but nothing will make an array into an app-state document.
        crate::fs::write_text(&p, &p.paths().app_state, "[]")
            .await
            .unwrap();
        assert_eq!(
            try_read_app_state(&p).await.unwrap_err().code,
            StateReadErrorCode::WrongShape
        );
    }

    #[tokio::test]
    async fn try_read_app_state_reports_profiles_without_an_app_state() {
        let (p, _d) = TestPlatform::new();
        write_json_atomic(&p, &p.paths().profiles, &vec![sample_vless()])
            .await
            .unwrap();
        // Half of the pair: the settings and the policy are gone, so the profiles alone
        // are not a state. Silently starting fresh would drop them.
        assert_eq!(
            try_read_app_state(&p).await.unwrap_err().code,
            StateReadErrorCode::MissingCompanion
        );
    }

    #[tokio::test]
    async fn try_read_app_state_requires_profiles_to_be_an_array() {
        let (p, _d) = TestPlatform::new();
        write_json_atomic(&p, &p.paths().app_state, &default_app_state())
            .await
            .unwrap();
        crate::fs::write_text(&p, &p.paths().profiles, "{}")
            .await
            .unwrap();
        assert_eq!(
            try_read_app_state(&p).await.unwrap_err().code,
            StateReadErrorCode::WrongShape
        );
    }

    #[tokio::test]
    async fn a_corrupt_profiles_file_does_not_disable_settings_only_reads() {
        let (p, _d) = TestPlatform::new();
        // A legacy split pair: the shell carries the settings, the sidecar is
        // corrupt. The full read must fail on the sidecar...
        let mut state = default_app_state();
        state.settings.app_log_level = Some(kasumi_core::state::LogLevel::Debug);
        write_json_atomic(&p, &p.paths().app_state, &state)
            .await
            .unwrap();
        crate::fs::write_text(&p, &p.paths().profiles, "{ not valid json")
            .await
            .unwrap();

        // Loading every profile fails...
        assert_eq!(
            try_read_app_state(&p).await.unwrap_err().code,
            StateReadErrorCode::NotJson
        );
        // ...but the settings-only projection still answers, so logging keeps its level.
        let shell = try_read_state_shell_on(&p).await.unwrap().unwrap();
        assert_eq!(
            shell.settings.app_log_level,
            Some(kasumi_core::state::LogLevel::Debug)
        );
    }

    #[tokio::test]
    async fn state_read_errors_never_echo_stored_credentials() {
        let (p, _d) = TestPlatform::new();
        let mut state = default_app_state();
        state.settings.socks_username = Some("alice".into());
        state.settings.socks_password = Some("s3cret-pw".into());
        state.subscriptions = vec![kasumi_core::state::Subscription {
            url: "https://sub.example/secret-token".into(),
            ..Default::default()
        }];
        // Legacy bare shell document holding the secrets; the corrupt sidecar
        // is what the read fails on, so the error must not echo the shell.
        write_json_atomic(&p, &p.paths().app_state, &state)
            .await
            .unwrap();
        crate::fs::write_text(&p, &p.paths().profiles, "{ not valid json")
            .await
            .unwrap();

        let err = try_read_app_state(&p).await.unwrap_err();
        let shown = err.to_string();
        for secret in ["s3cret-pw", "alice", "secret-token", "sub.example"] {
            assert!(!shown.contains(secret), "leaked {secret:?} in {shown}");
        }
        // The diagnostic still names the file and the failure, so it is actionable.
        assert!(shown.contains("profiles.json"), "{shown}");
        assert!(shown.contains("not valid JSON"), "{shown}");
    }

    #[tokio::test]
    async fn a_wrongly_typed_field_does_not_echo_its_value() {
        let (p, _d) = TestPlatform::new();
        // Valid JSON of the right document shape except one field: serde quotes the
        // offending value in its own message, and that value is stored data.
        let mut doc = serde_json::to_value(default_app_state()).unwrap();
        doc["settings"]["localSocksPort"] = serde_json::json!("s3cret-pw");
        write_json_atomic(&p, &p.paths().app_state, &doc)
            .await
            .unwrap();

        let err = try_read_app_state(&p).await.unwrap_err();
        assert_eq!(err.code, StateReadErrorCode::WrongShape);
        let shown = err.to_string();
        assert!(!shown.contains("s3cret-pw"), "leaked the value in {shown}");
        // What survives is the diagnosis: which file, what was expected.
        assert!(shown.contains("app-state.json"), "{shown}");
        assert!(shown.contains("expected u16"), "{shown}");

        // The same redaction on the settings-only projection, which logs the error.
        let shown = try_read_state_shell_on(&p).await.unwrap_err().to_string();
        assert!(!shown.contains("s3cret-pw"), "leaked the value in {shown}");
    }

    #[tokio::test]
    async fn read_adopts_legacy_inline_profiles() {
        let (p, _d) = TestPlatform::new();
        let mut state = default_app_state();
        state.profiles = vec![sample_vless()];
        // Write app-state.json WITH inline profiles and no profiles.json.
        write_json_atomic(&p, &p.paths().app_state, &state)
            .await
            .unwrap();
        let merged = read_app_state_or_skip(&p).await.unwrap();
        assert_eq!(merged.profiles.len(), 1);
    }

    #[tokio::test]
    async fn try_read_app_state_propagates_eacces_on_app_state_and_profiles() {
        let (p, _d) = TestPlatform::new();
        let mut state = default_app_state();
        state.profiles = vec![sample_vless()];
        state.active_id = Some(state.profiles[0].meta().id.clone());
        seed_app_state(&p, &state).await.unwrap();

        p.fail_read_on("app-state.json", ErrorKind::PermissionDenied);
        let err = try_read_app_state(&p).await.unwrap_err();
        assert_eq!(err.code, kasumi_core::state::StateReadErrorCode::Unreadable);
        assert!(err.message.contains("cannot read"), "{err}");
        assert!(read_app_state_or_skip(&p).await.is_none());

        // A legacy pair reads its sidecar too, so its permission failure
        // surfaces by name instead of collapsing to an empty state.
        let (p, _d) = TestPlatform::new();
        write_json_atomic(&p, &p.paths().app_state, &default_app_state())
            .await
            .unwrap();
        write_json_atomic(&p, &p.paths().profiles, &vec![sample_vless()])
            .await
            .unwrap();
        p.fail_read_on("profiles.json", ErrorKind::PermissionDenied);
        let err = try_read_app_state(&p).await.unwrap_err();
        assert!(err.message.contains("cannot read"), "{err}");
        assert!(err.message.contains("profiles.json"), "{err}");
    }

    #[tokio::test]
    async fn write_app_state_preserves_live_state_and_leaves_no_temp_files_on_failures() {
        let (p, _d) = TestPlatform::new();
        let mut initial = default_app_state();
        let mut p1 = sample_vless();
        p1.meta_mut().id = "p1".into();
        initial.profiles = vec![p1];
        initial.active_id = Some("p1".into());
        let lock = StateWriteLock::new();
        write_app_state(&p, &initial, &lock.lock().await)
            .await
            .unwrap();

        let mut next = initial.clone();
        let mut p2 = sample_vless();
        p2.meta_mut().id = "p2".into();
        next.profiles.push(p2);
        next.active_id = Some("p2".into());

        // ENOSPC while staging the temp sibling leaves the old document and
        // its revision untouched.
        p.fail_write(Some(ErrorKind::StorageFull));
        let err = write_app_state(&p, &next, &lock.lock().await)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::StorageFull);
        p.fail_write(None);
        let snapshot = try_read_state_snapshot(&p).await.unwrap().unwrap();
        assert_eq!(snapshot.revision, 1);
        assert_eq!(snapshot.state.active_id.as_deref(), Some("p1"));
        assert_eq!(snapshot.state.profiles.len(), 1);

        p.fail_write_on("app-state.json", ErrorKind::StorageFull);
        let err = write_app_state(&p, &next, &lock.lock().await)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::StorageFull);
        p.fail_write(None);
        let snapshot = try_read_state_snapshot(&p).await.unwrap().unwrap();
        assert_eq!(snapshot.revision, 1);
        assert_eq!(snapshot.state.active_id.as_deref(), Some("p1"));
        assert_eq!(snapshot.state.profiles.len(), 1);

        // A directory-sync failure happens after the atomic replacement: the
        // commit stands (durability is uncertain, the state is not), reported
        // as committed-with-warning at the next revision — never as an
        // uncommitted error a caller could replay.
        p.fail_sync_dir(Some(ErrorKind::Other));
        let outcome = write_app_state(&p, &next, &lock.lock().await)
            .await
            .unwrap();
        p.fail_sync_dir(None);
        assert_eq!(outcome.revision(), 2);
        assert!(outcome.durability_warning().is_some(), "{outcome:?}");
        let snapshot = try_read_state_snapshot(&p).await.unwrap().unwrap();
        assert_eq!(snapshot.revision, 2);
        assert_eq!(snapshot.state.active_id.as_deref(), Some("p2"));
        assert_eq!(snapshot.state.profiles.len(), 2);

        let leftovers: Vec<_> = std::fs::read_dir(&p.paths().data_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains("tmp"))
            .collect();
        assert!(leftovers.is_empty(), "leftover temp files: {leftovers:?}");
    }

    #[tokio::test]
    async fn write_app_state_rename_failure_leaves_the_old_document() {
        // One rename commits the whole generation, so a rename failure leaves
        // the complete old document (settings and profiles together) visible
        // at its old revision — there is no second file to drift ahead.
        let (p, _d) = TestPlatform::new();
        let mut initial = default_app_state();
        let mut p1 = sample_vless();
        p1.meta_mut().id = "p1".into();
        initial.profiles = vec![p1];
        initial.active_id = Some("p1".into());
        let lock = StateWriteLock::new();
        write_app_state(&p, &initial, &lock.lock().await)
            .await
            .unwrap();

        let mut next = initial.clone();
        let mut p2 = sample_vless();
        p2.meta_mut().id = "p2".into();
        next.profiles.push(p2);
        next.active_id = Some("p2".into());

        p.fail_rename_on("app-state.json", ErrorKind::Other);
        let err = write_app_state(&p, &next, &lock.lock().await)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Other);

        // The old generation is still whole: one profile, old active id,
        // revision unchanged, and no profiles sidecar appeared.
        let snapshot = try_read_state_snapshot(&p).await.unwrap().unwrap();
        assert_eq!(snapshot.revision, 1);
        assert_eq!(snapshot.state.profiles.len(), 1);
        assert_eq!(snapshot.state.active_id.as_deref(), Some("p1"));
        assert!(!p.paths().profiles.exists());

        let leftovers: Vec<_> = std::fs::read_dir(&p.paths().data_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains("tmp"))
            .collect();
        assert!(leftovers.is_empty(), "leftover temp files: {leftovers:?}");
    }

    #[tokio::test]
    async fn legacy_split_pair_migrates_on_first_commit_and_is_preserved() {
        let (p, _d) = TestPlatform::new();
        // The historical split layout: shell without profiles, sidecar with them.
        let mut shell = default_app_state();
        shell.profiles = Vec::new();
        let mut prof = sample_vless();
        prof.meta_mut().id = "p1".into();
        shell.active_id = Some("p1".into());
        write_json_atomic(&p, &p.paths().app_state, &shell)
            .await
            .unwrap();
        write_json_atomic(&p, &p.paths().profiles, &vec![prof])
            .await
            .unwrap();
        let legacy_shell = std::fs::read(p.paths().app_state.clone()).unwrap();
        let legacy_profiles = std::fs::read(p.paths().profiles.clone()).unwrap();

        // A read sees the merged legacy state at revision 0 and writes nothing.
        let before = try_read_state_snapshot(&p).await.unwrap().unwrap();
        assert_eq!(before.revision, 0);
        assert_eq!(before.state.profiles.len(), 1);
        assert_eq!(
            std::fs::read(p.paths().app_state.clone()).unwrap(),
            legacy_shell
        );

        let mut next = before.state.clone();
        next.settings.app_log_level = Some(kasumi_core::state::LogLevel::Debug);
        let lock = StateWriteLock::new();
        let outcome = write_app_state(&p, &next, &lock.lock().await)
            .await
            .unwrap();
        assert_eq!(outcome, CommitOutcome::Committed { revision: 1 });

        // The legacy sidecar is left on disk untouched, and readable backup
        // copies of both legacy files were taken before the switch.
        assert_eq!(
            std::fs::read(p.paths().profiles.clone()).unwrap(),
            legacy_profiles
        );
        let (shell_backup, profiles_backup) = legacy_backup_paths(&p);
        assert_eq!(std::fs::read(&shell_backup).unwrap(), legacy_shell);
        assert_eq!(std::fs::read(&profiles_backup).unwrap(), legacy_profiles);

        // The single document now carries everything, read back at revision 1:
        // the shell on disk is the envelope, not the legacy bytes.
        let doc: Value = read_json(&p, &p.paths().app_state).await.unwrap();
        assert_eq!(doc["storageVersion"], STORAGE_VERSION);
        assert_eq!(doc["revision"], 1);
        let after = try_read_state_snapshot(&p).await.unwrap().unwrap();
        assert_eq!(after.revision, 1);
        assert_eq!(after.state.profiles.len(), 1);
        assert_eq!(after.state.active_id.as_deref(), Some("p1"));
        assert_eq!(
            after.state.settings.app_log_level,
            Some(kasumi_core::state::LogLevel::Debug)
        );
    }

    #[tokio::test]
    async fn corrupt_legacy_pair_is_preserved_and_never_replaced_by_a_commit() {
        let (p, _d) = TestPlatform::new();
        write_json_atomic(&p, &p.paths().app_state, &default_app_state())
            .await
            .unwrap();
        crate::fs::write_text(&p, &p.paths().profiles, "{ not valid json")
            .await
            .unwrap();
        let shell_before = std::fs::read(p.paths().app_state.clone()).unwrap();
        let profiles_before = std::fs::read(p.paths().profiles.clone()).unwrap();

        // Directly at the commit: only commit-time legacy validation stands
        // between a corrupt sidecar and being paved over.
        let lock = StateWriteLock::new();
        let write = lock.lock().await;
        let err = StateStore::commit_if_revision(&p, &default_app_state(), &write, 0)
            .await
            .unwrap_err();
        match err {
            StateCommitError::PreCommit(e) => {
                assert_eq!(e.kind(), ErrorKind::InvalidData, "{e}");
            }
            other => panic!("expected a pre-commit failure, got {other:?}"),
        }
        // Nothing was paved over with defaults: both files keep their bytes.
        assert_eq!(
            std::fs::read(p.paths().app_state.clone()).unwrap(),
            shell_before
        );
        assert_eq!(
            std::fs::read(p.paths().profiles.clone()).unwrap(),
            profiles_before
        );
    }

    #[tokio::test]
    async fn revision_is_monotonic_and_survives_a_wholesale_replace() {
        let (p, _d) = TestPlatform::new();
        let lock = StateWriteLock::new();
        let write = lock.lock().await;
        let mut state = default_app_state();
        state.profiles = vec![sample_vless()];
        crate::commands::run_mutation(
            &p,
            &kasumi_core::mutate::MutationIntent::ReplaceState {
                state: Box::new(state.clone()),
            },
            &write,
        )
        .await
        .unwrap();
        assert_eq!(
            try_read_state_snapshot(&p).await.unwrap().unwrap().revision,
            1
        );

        // A replace (what a backup restore sends) changes the domain state but
        // only ever moves the local revision forward.
        state.settings.app_log_level = Some(kasumi_core::state::LogLevel::Info);
        crate::commands::run_mutation(
            &p,
            &kasumi_core::mutate::MutationIntent::ReplaceState {
                state: Box::new(state),
            },
            &write,
        )
        .await
        .unwrap();
        let snapshot = try_read_state_snapshot(&p).await.unwrap().unwrap();
        assert_eq!(snapshot.revision, 2);
        assert_eq!(
            snapshot.state.settings.app_log_level,
            Some(kasumi_core::state::LogLevel::Info)
        );
    }

    #[tokio::test]
    async fn commit_if_revision_refuses_a_stale_snapshot() {
        let (p, _d) = TestPlatform::new();
        let lock = StateWriteLock::new();
        seed_app_state(&p, &default_app_state()).await.unwrap();

        let write = lock.lock().await;
        let err = StateStore::commit_if_revision(&p, &default_app_state(), &write, 0)
            .await
            .unwrap_err();
        assert!(
            matches!(
                err,
                StateCommitError::StaleRevision {
                    expected: 0,
                    actual: 1
                }
            ),
            "{err:?}"
        );
        assert_eq!(
            try_read_state_snapshot(&p).await.unwrap().unwrap().revision,
            1
        );
    }

    #[tokio::test]
    async fn concurrent_writers_from_two_platforms_lose_no_updates() {
        use std::sync::Arc;

        let (p1, _d) = TestPlatform::new();
        let p2 = p1.sibling();
        let mut initial = default_app_state();
        let mut seed = sample_vless();
        seed.meta_mut().id = "seed".into();
        initial.profiles = vec![seed];
        initial.active_id = Some("seed".into());
        seed_app_state(&p1, &initial).await.unwrap();

        // Two writers with separate in-process locks: only the cross-process
        // lock and the revision check serialize them. Each appends its own
        // profiles one at a time, re-deriving from a fresh snapshot whenever
        // its commit reports a stale revision.
        async fn append_worker(platform: Arc<TestPlatform>, prefix: &'static str, count: usize) {
            let lock = StateWriteLock::new();
            let write = lock.lock().await;
            for i in 0..count {
                let mut attempts = 0;
                loop {
                    attempts += 1;
                    assert!(attempts <= 200, "writer {prefix} starved");
                    let snapshot = try_read_state_snapshot(platform.as_ref())
                        .await
                        .unwrap()
                        .unwrap();
                    let mut next = snapshot.state.clone();
                    let mut prof = sample_vless();
                    prof.meta_mut().id = format!("{prefix}-{i}");
                    next.profiles.push(prof);
                    match StateStore::commit_if_revision(
                        platform.as_ref(),
                        &next,
                        &write,
                        snapshot.revision,
                    )
                    .await
                    {
                        Ok(_) => break,
                        Err(StateCommitError::StaleRevision { .. }) => continue,
                        Err(e) => panic!("commit failed: {e}"),
                    }
                }
            }
        }

        let p1 = Arc::new(p1);
        let p2 = Arc::new(p2);
        let writer1 = tokio::spawn(append_worker(p1.clone(), "a", 10));
        let writer2 = tokio::spawn(append_worker(p2.clone(), "b", 10));

        // Readers observe one complete generation at a time: revisions never
        // go backwards, and the active id always names a stored profile.
        let mut last_revision = 0;
        let mut done = false;
        while !done {
            let snapshot = try_read_state_snapshot(p1.as_ref()).await.unwrap().unwrap();
            assert!(
                snapshot.revision >= last_revision,
                "revision went backwards"
            );
            last_revision = snapshot.revision;
            if let Some(active) = &snapshot.state.active_id {
                assert!(
                    snapshot
                        .state
                        .profiles
                        .iter()
                        .any(|pr| pr.meta().id == *active),
                    "active id {active} not in the same generation"
                );
            }
            done = writer1.is_finished() && writer2.is_finished();
        }
        writer1.await.unwrap();
        writer2.await.unwrap();

        let final_state = try_read_state_snapshot(p1.as_ref()).await.unwrap().unwrap();
        assert_eq!(final_state.state.profiles.len(), 21);
        for prefix in ["a", "b"] {
            for i in 0..10 {
                let id = format!("{prefix}-{i}");
                assert!(
                    final_state
                        .state
                        .profiles
                        .iter()
                        .any(|pr| pr.meta().id == id),
                    "lost update {id}"
                );
            }
        }
        // One revision per committed write, seed included.
        assert_eq!(final_state.revision, 21);
    }

    #[tokio::test]
    async fn malformed_envelopes_are_damaged_documents_not_legacy_ones() {
        for doc in [
            serde_json::json!({"storageVersion": 1, "revision": 1}),
            serde_json::json!({"storageVersion": 1, "revision": 0, "state": {"profiles": []}}),
            serde_json::json!({"storageVersion": 1, "revision": 1, "state": {"settings": {}}}),
            serde_json::json!({"storageVersion": 1, "revision": 1, "state": {"profiles": "none"}}),
            serde_json::json!({"storageVersion": 1, "state": {}}),
            serde_json::json!({"storageVersion": "1", "revision": 1, "state": {}}),
            serde_json::json!({"storageVersion": 99, "revision": 1, "state": {}}),
        ] {
            let (p, _d) = TestPlatform::new();
            write_json_atomic(&p, &p.paths().app_state, &doc)
                .await
                .unwrap();
            assert_eq!(
                try_read_app_state(&p).await.unwrap_err().code,
                StateReadErrorCode::WrongShape,
                "{doc}"
            );
        }
    }

    #[tokio::test]
    async fn an_unopenable_lock_fails_reads_and_writes_instead_of_continuing_unlocked() {
        let (p1, _d) = TestPlatform::new();
        let p2 = p1.sibling();
        seed_app_state(&p1, &default_app_state()).await.unwrap();
        let snapshot = try_read_state_snapshot(&p1).await.unwrap().unwrap();
        assert_eq!(snapshot.revision, 1);
        let doc_before = std::fs::read(p1.paths().app_state.clone()).unwrap();

        // The lock path becomes a directory: it can no longer be opened.
        std::fs::remove_file(p1.paths().state_lock()).unwrap();
        std::fs::create_dir(p1.paths().state_lock()).unwrap();

        // Two writers (separate in-process locks, as in two processes) both
        // fail pre-commit: neither lands an unlocked overwrite.
        for platform in [&p1, &p2] {
            let lock = StateWriteLock::new();
            let write = lock.lock().await;
            let err = StateStore::commit_if_revision(platform, &default_app_state(), &write, 1)
                .await
                .unwrap_err();
            assert!(
                matches!(err, StateCommitError::PreCommit(_)),
                "writer must fail pre-commit, got {err:?}"
            );
        }
        assert_eq!(
            std::fs::read(p1.paths().app_state.clone()).unwrap(),
            doc_before
        );
    }

    #[tokio::test]
    async fn a_commit_without_a_lock_handle_is_rejected_before_inspecting_the_document() {
        struct NoLockHandlePlatform {
            inner: TestPlatform,
        }

        #[async_trait::async_trait]
        impl Platform for NoLockHandlePlatform {
            fn paths(&self) -> &crate::platform::BackendPaths {
                self.inner.paths()
            }
            fn host_traits(&self) -> kasumi_core::data_path_plan::HostTraits {
                self.inner.host_traits()
            }
            async fn start_data_path(
                &self,
                plan: &kasumi_core::data_path_plan::DataPathPlan,
            ) -> anyhow::Result<()> {
                self.inner.start_data_path(plan).await
            }
            async fn stop_data_path(
                &self,
                opts: crate::platform::StopDataPath,
            ) -> anyhow::Result<()> {
                self.inner.stop_data_path(opts).await
            }
            async fn service_state(&self) -> anyhow::Result<kasumi_core::contract::ServiceState> {
                self.inner.service_state().await
            }
            async fn capabilities(&self) -> anyhow::Result<crate::platform::PlatformCapabilities> {
                self.inner.capabilities().await
            }
            fn core_path(&self, engine: crate::platform::Engine) -> std::path::PathBuf {
                self.inner.core_path(engine)
            }
            async fn proxy_status(&self) -> anyhow::Result<crate::net::ProxyStatus> {
                self.inner.proxy_status().await
            }
            async fn lock_state_exclusive(
                &self,
            ) -> std::io::Result<Option<crate::platform::StateFileLock>> {
                Ok(None)
            }
        }

        let (inner, _d) = TestPlatform::new();
        seed_app_state(&inner, &default_app_state()).await.unwrap();
        let doc_before = std::fs::read(inner.paths().app_state.clone()).unwrap();
        let platform = NoLockHandlePlatform { inner };

        // Without the lock handle the revision check proves nothing, so the
        // commit is refused pre-commit and the document stays untouched.
        let lock = StateWriteLock::new();
        let write = lock.lock().await;
        let err = StateStore::commit_if_revision(&platform, &default_app_state(), &write, 1)
            .await
            .unwrap_err();
        assert!(
            matches!(err, StateCommitError::PreCommit(_)),
            "writer must fail pre-commit, got {err:?}"
        );
        assert_eq!(
            std::fs::read(platform.inner.paths().app_state.clone()).unwrap(),
            doc_before
        );
    }

    #[tokio::test]
    async fn a_failed_shared_lock_acquisition_fails_the_read() {
        struct SharedLockFailPlatform {
            inner: TestPlatform,
        }

        #[async_trait::async_trait]
        impl Platform for SharedLockFailPlatform {
            fn paths(&self) -> &crate::platform::BackendPaths {
                self.inner.paths()
            }
            fn host_traits(&self) -> kasumi_core::data_path_plan::HostTraits {
                self.inner.host_traits()
            }
            async fn start_data_path(
                &self,
                plan: &kasumi_core::data_path_plan::DataPathPlan,
            ) -> anyhow::Result<()> {
                self.inner.start_data_path(plan).await
            }
            async fn stop_data_path(
                &self,
                opts: crate::platform::StopDataPath,
            ) -> anyhow::Result<()> {
                self.inner.stop_data_path(opts).await
            }
            async fn service_state(&self) -> anyhow::Result<kasumi_core::contract::ServiceState> {
                self.inner.service_state().await
            }
            async fn capabilities(&self) -> anyhow::Result<crate::platform::PlatformCapabilities> {
                self.inner.capabilities().await
            }
            fn core_path(&self, engine: crate::platform::Engine) -> std::path::PathBuf {
                self.inner.core_path(engine)
            }
            async fn proxy_status(&self) -> anyhow::Result<crate::net::ProxyStatus> {
                self.inner.proxy_status().await
            }
            async fn lock_state_shared(
                &self,
            ) -> std::io::Result<Option<crate::platform::StateFileLock>> {
                Err(std::io::Error::new(
                    ErrorKind::PermissionDenied,
                    "injected shared-lock failure",
                ))
            }
        }

        let (inner, _d) = TestPlatform::new();
        seed_app_state(&inner, &default_app_state()).await.unwrap();
        let platform = SharedLockFailPlatform { inner };
        let err = try_read_app_state(&platform).await.unwrap_err();
        assert_eq!(err.code, StateReadErrorCode::Unreadable);
        assert!(err.message.contains("app-state.lock"), "{err}");
    }

    #[tokio::test]
    async fn commit_refuses_to_pave_over_a_future_or_corrupt_envelope() {
        // Inner state from a newer domain schema: the envelope revision alone
        // must not authorize replacing it.
        let (p, _d) = TestPlatform::new();
        let mut inner = serde_json::to_value(default_app_state()).unwrap();
        inner["schemaVersion"] = serde_json::json!(kasumi_core::migrate::SCHEMA_VERSION + 1);
        let doc = serde_json::json!({"storageVersion": 1, "revision": 7, "state": inner});
        write_json_atomic(&p, &p.paths().app_state, &doc)
            .await
            .unwrap();
        let before = std::fs::read(p.paths().app_state.clone()).unwrap();

        let lock = StateWriteLock::new();
        let write = lock.lock().await;
        let err = StateStore::commit_if_revision(&p, &default_app_state(), &write, 7)
            .await
            .unwrap_err();
        assert!(
            matches!(&err, StateCommitError::PreCommit(e) if e.kind() == ErrorKind::InvalidData),
            "{err:?}"
        );
        assert!(err.to_string().contains("too-new"), "{err}");
        assert_eq!(std::fs::read(p.paths().app_state.clone()).unwrap(), before);

        // Inner state of the wrong shape fails the same way.
        let (p, _d) = TestPlatform::new();
        let mut inner = serde_json::to_value(default_app_state()).unwrap();
        inner["settings"]["localSocksPort"] = serde_json::json!("not-a-port");
        let doc = serde_json::json!({"storageVersion": 1, "revision": 3, "state": inner});
        write_json_atomic(&p, &p.paths().app_state, &doc)
            .await
            .unwrap();
        let before = std::fs::read(p.paths().app_state.clone()).unwrap();

        let err = StateStore::commit_if_revision(&p, &default_app_state(), &write, 3)
            .await
            .unwrap_err();
        assert!(
            matches!(&err, StateCommitError::PreCommit(e) if e.kind() == ErrorKind::InvalidData),
            "{err:?}"
        );
        assert_eq!(std::fs::read(p.paths().app_state.clone()).unwrap(), before);
    }

    #[tokio::test]
    async fn a_too_new_legacy_shell_stamp_outranks_a_corrupt_profiles_sidecar() {
        let (p, _d) = TestPlatform::new();
        let mut doc = serde_json::to_value(default_app_state()).unwrap();
        doc["schemaVersion"] = serde_json::json!(kasumi_core::migrate::SCHEMA_VERSION + 1);
        write_json_atomic(&p, &p.paths().app_state, &doc)
            .await
            .unwrap();
        crate::fs::write_text(&p, &p.paths().profiles, "{ not valid json")
            .await
            .unwrap();

        assert_eq!(
            try_read_app_state(&p).await.unwrap_err().code,
            StateReadErrorCode::SchemaTooNew
        );
    }

    /// A platform whose reads of the document start failing once a commit has
    /// renamed the new generation into place — the read-back window.
    struct ReadBackFailPlatform {
        inner: TestPlatform,
        committed: std::sync::Arc<std::sync::atomic::AtomicBool>,
        fail_sync_dir: bool,
    }

    #[async_trait::async_trait]
    impl crate::platform::Platform for ReadBackFailPlatform {
        fn paths(&self) -> &crate::platform::BackendPaths {
            self.inner.paths()
        }
        fn host_traits(&self) -> kasumi_core::data_path_plan::HostTraits {
            self.inner.host_traits()
        }
        async fn start_data_path(
            &self,
            plan: &kasumi_core::data_path_plan::DataPathPlan,
        ) -> anyhow::Result<()> {
            self.inner.start_data_path(plan).await
        }
        async fn stop_data_path(&self, opts: crate::platform::StopDataPath) -> anyhow::Result<()> {
            self.inner.stop_data_path(opts).await
        }
        async fn service_state(&self) -> anyhow::Result<kasumi_core::contract::ServiceState> {
            self.inner.service_state().await
        }
        async fn capabilities(&self) -> anyhow::Result<crate::platform::PlatformCapabilities> {
            self.inner.capabilities().await
        }
        fn core_path(&self, engine: crate::platform::Engine) -> std::path::PathBuf {
            self.inner.core_path(engine)
        }
        async fn proxy_status(&self) -> anyhow::Result<crate::net::ProxyStatus> {
            self.inner.proxy_status().await
        }
        async fn read_file(&self, path: &std::path::Path) -> std::io::Result<Option<Vec<u8>>> {
            if self.committed.load(Ordering::SeqCst) && path == self.inner.paths().app_state {
                return Err(std::io::Error::new(
                    ErrorKind::PermissionDenied,
                    "injected read-back failure",
                ));
            }
            self.inner.read_file(path).await
        }
        async fn commit_staged_file(
            &self,
            tmp: &std::path::Path,
            path: &std::path::Path,
        ) -> std::io::Result<()> {
            let result = self.inner.commit_staged_file(tmp, path).await;
            if result.is_ok() {
                self.committed.store(true, Ordering::SeqCst);
            }
            result
        }
        async fn sync_dir(&self, dir: &std::path::Path) -> std::io::Result<()> {
            if self.fail_sync_dir {
                return Err(std::io::Error::other("injected sync_dir failure"));
            }
            self.inner.sync_dir(dir).await
        }
        async fn write_file_atomic(
            &self,
            path: &std::path::Path,
            bytes: &[u8],
        ) -> std::io::Result<()> {
            self.inner.write_file_atomic(path, bytes).await
        }
        async fn stage_file_atomic(
            &self,
            path: &std::path::Path,
            bytes: &[u8],
        ) -> std::io::Result<std::path::PathBuf> {
            self.inner.stage_file_atomic(path, bytes).await
        }
    }

    async fn legacy_pair(platform: &dyn Platform) -> (Vec<u8>, Vec<u8>) {
        let mut shell = default_app_state();
        shell.profiles = Vec::new();
        let mut prof = sample_vless();
        prof.meta_mut().id = "p1".into();
        shell.active_id = Some("p1".into());
        let shell_bytes = serde_json::to_vec(&shell).unwrap();
        let profiles_bytes = serde_json::to_vec(&vec![prof]).unwrap();
        platform
            .write_file(&platform.paths().app_state, &shell_bytes)
            .await
            .unwrap();
        platform
            .write_file(&platform.paths().profiles, &profiles_bytes)
            .await
            .unwrap();
        (shell_bytes, profiles_bytes)
    }

    #[tokio::test]
    async fn post_migration_read_back_failure_is_a_committed_warning() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        let (inner, _d) = TestPlatform::new();
        legacy_pair(&inner).await;
        let committed = Arc::new(AtomicBool::new(false));
        let platform = ReadBackFailPlatform {
            inner,
            committed: committed.clone(),
            fail_sync_dir: false,
        };

        let lock = StateWriteLock::new();
        let write = lock.lock().await;
        let outcome = StateStore::commit_if_revision(&platform, &default_app_state(), &write, 0)
            .await
            .unwrap();
        // The rename committed the migration; the failed read-back is a
        // durability-style warning on a committed outcome, not an error.
        assert_eq!(outcome.revision(), 1);
        let warning = outcome.durability_warning().unwrap_or_default();
        assert!(warning.contains("read-back"), "{warning}");

        committed.store(false, Ordering::SeqCst);
        let snapshot = try_read_state_snapshot(&platform).await.unwrap().unwrap();
        assert_eq!(snapshot.revision, 1);
    }

    #[tokio::test]
    async fn dir_sync_and_read_back_warnings_are_reported_together() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        let (inner, _d) = TestPlatform::new();
        legacy_pair(&inner).await;
        let committed = Arc::new(AtomicBool::new(false));
        let platform = ReadBackFailPlatform {
            inner,
            committed: committed.clone(),
            fail_sync_dir: true,
        };

        let lock = StateWriteLock::new();
        let write = lock.lock().await;
        let outcome = StateStore::commit_if_revision(&platform, &default_app_state(), &write, 0)
            .await
            .unwrap();
        assert_eq!(outcome.revision(), 1);
        let warning = outcome.durability_warning().unwrap_or_default();
        assert!(warning.contains("directory sync failed"), "{warning}");
        assert!(
            warning.contains("read-back"),
            "read-back must run despite the sync warning: {warning}"
        );

        committed.store(false, Ordering::SeqCst);
        let snapshot = try_read_state_snapshot(&platform).await.unwrap().unwrap();
        assert_eq!(snapshot.revision, 1);
    }
}
