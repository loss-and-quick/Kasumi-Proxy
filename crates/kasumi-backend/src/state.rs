//! App-state persistence over the split file layout: `app-state.json` (everything
//! but profiles) + `profiles.json`. The two are merged into one in-memory
//! [`AppState`] so the daemon and the UI see the same shape.

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use kasumi_core::state::{AppState, DEFAULT_LOCAL_HTTP_PORT, LogLevel, StateReadError};
use kasumi_log::{ks_debug, ks_warn};

use crate::targets::STATE as AREA;
use log::LevelFilter;
use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::platform::Platform;

/// Serializes every persisted-state writer (and split-file reader) so concurrent
/// read-modify-write cycles cannot overwrite each other or observe torn files.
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

/// A state read that can fail for a known reason. The code is the contract; callers
/// match on it, never on message text. `Ok(None)` means nothing is stored yet; every
/// other outcome that is not a usable state is an `Err`.
pub async fn try_read_app_state(
    platform: &dyn Platform,
) -> Result<Option<AppState>, StateReadError> {
    let _flock = match platform.lock_state_shared().await {
        Ok(lock) => lock,
        Err(e) => {
            ks_debug!(AREA, "app-state lock: {e}");
            None
        }
    };
    let paths = platform.paths();
    // The pair is written by two renames, so a read can catch one file updated and the
    // other not. Re-read both and retry while either changed underneath us.
    let mut attempt = 0usize;
    let (app_state_bytes, profiles_bytes) = loop {
        let app_state_before = read_raw(platform, &paths.app_state).await?;
        let profiles_before = read_raw(platform, &paths.profiles).await?;
        let app_state_after = read_raw(platform, &paths.app_state).await?;
        let profiles_after = read_raw(platform, &paths.profiles).await?;
        if app_state_before == app_state_after && profiles_before == profiles_after {
            break (app_state_after, profiles_after);
        }
        if attempt >= 5 {
            return Err(StateReadError::unreadable(
                &paths.app_state,
                "changed during read; please retry",
            ));
        }
        attempt += 1;
        ks_debug!(AREA, "app-state changed during read; retrying");
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    };

    let Some(app_state_bytes) = app_state_bytes else {
        if profiles_bytes.is_some() {
            return Err(StateReadError::missing_companion(
                &paths.app_state,
                &paths.profiles,
                "profiles.json exists without app-state.json",
            ));
        }
        return Ok(None);
    };
    let mut doc: Value = parse_json(&paths.app_state, &app_state_bytes)?;
    validate_schema_stamp(&paths.app_state, &doc)?;
    if let Some(bytes) = &profiles_bytes {
        let profiles: Value = parse_json(&paths.profiles, bytes)?;
        let Some(arr) = profiles.as_array() else {
            return Err(StateReadError::wrong_shape(
                &paths.profiles,
                "profiles.json must hold a JSON array",
            ));
        };
        // Profiles live in their own file; fold them into the one document the
        // migration ladder operates on. The legacy layout kept them inline in
        // app-state.json, so only override when profiles.json actually has some.
        if !arr.is_empty()
            && let Some(obj) = doc.as_object_mut()
        {
            obj.insert("profiles".into(), profiles);
        }
    }
    kasumi_core::migrate::migrate_app_state(&mut doc);
    let mut state: AppState = serde_json::from_value(doc).map_err(|e| {
        StateReadError::wrong_shape(&paths.app_state, crate::fsjson::describe_serde_error(&e))
    })?;
    // Typed read-side normalization (g-main, legacy assets, dangling active_id) — the
    // load-time counterpart to the write-side chain, so callers get canonical state.
    kasumi_core::normalize::normalize_app_state(&mut state);
    Ok(Some(state))
}

/// Read the split app-state + profiles pair as one [`AppState`], or `None` when no
/// app-state file exists or cannot be read. This is the skip-the-action projection: a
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

/// `app-state.json` alone, upgraded the same way, for readers that want the
/// settings or the active id without loading every profile. Not normalized: that
/// needs the profiles (a dangling `active_id` is judged against them).
///
/// Strict like the full read: absence is `Ok(None)`, damage is `Err`. A caller that can
/// live without the answer matches on it and states its own fallback — a default port or
/// delay URL, an unknown profile, a skipped tick — because that fallback is the policy,
/// and this module does not pick one for it.
pub async fn try_read_state_shell_on(
    platform: &dyn Platform,
) -> Result<Option<AppState>, StateReadError> {
    let path = &platform.paths().app_state;
    let Some(mut doc) = crate::fsjson::try_read_json::<Value>(platform, path).await? else {
        return Ok(None);
    };
    validate_schema_stamp(path, &doc)?;
    kasumi_core::migrate::migrate_app_state(&mut doc);
    let state: AppState = serde_json::from_value(doc)
        .map_err(|e| StateReadError::wrong_shape(path, crate::fsjson::describe_serde_error(&e)))?;
    Ok(Some(state))
}

/// [`try_read_state_shell_on`] over a raw path, for callers without a [`Platform`].
/// Same contract: absence is `Ok(None)`, a damaged or too-new document is a coded error.
pub async fn try_read_state_shell(app_state: &Path) -> Result<Option<AppState>, StateReadError> {
    let Some(bytes) = crate::fs::os::read_file(app_state)
        .await
        .map_err(|e| StateReadError::unreadable(app_state, e.to_string()))?
    else {
        return Ok(None);
    };
    let mut doc: Value = parse_json(app_state, &bytes)?;
    validate_schema_stamp(app_state, &doc)?;
    kasumi_core::migrate::migrate_app_state(&mut doc);
    let state: AppState = serde_json::from_value(doc).map_err(|e| {
        StateReadError::wrong_shape(app_state, crate::fsjson::describe_serde_error(&e))
    })?;
    Ok(Some(state))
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
    if let Some(level) = read_app_log_level(platform).await {
        kasumi_log::set_level(level);
    } else {
        kasumi_log::reset_level();
    }
}

/// Persist an [`AppState`] back to the split files (both writes atomic).
pub(crate) async fn write_app_state(
    platform: &dyn Platform,
    state: &AppState,
    _write: &StateWriteGuard<'_>,
) -> std::io::Result<()> {
    let _flock = match platform.lock_state_exclusive().await {
        Ok(lock) => lock,
        Err(e) => {
            ks_debug!(AREA, "app-state lock: {e}");
            None
        }
    };
    let paths = platform.paths();
    let mut shell = state.clone();
    shell.profiles = Vec::new();
    // A typed state has the current shape whatever version it was handed over
    // with (the UI's wholesale replace carries none), and a lower stamp would
    // run the migrations over it again on the next read.
    shell.schema_version = kasumi_core::migrate::SCHEMA_VERSION;

    let profiles_json = serde_json::to_vec(&state.profiles)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    let shell_json = serde_json::to_vec(&shell)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;

    // Stage both files before committing either rename, so a failure preparing
    // the second file cannot leave profiles.json already switched to the new
    // save while app-state.json stays old.
    let profiles_tmp = platform
        .stage_file_atomic(&paths.profiles, &profiles_json)
        .await?;
    let shell_tmp = match platform
        .stage_file_atomic(&paths.app_state, &shell_json)
        .await
    {
        Ok(p) => p,
        Err(e) => {
            let _ = platform.remove_file(&profiles_tmp).await;
            return Err(e);
        }
    };

    if let Err(e) = platform
        .commit_staged_file(&profiles_tmp, &paths.profiles)
        .await
    {
        let _ = platform.remove_file(&shell_tmp).await;
        return Err(e);
    }
    // Profiles.json was already renamed. If this second rename fails, the temp
    // shell is removed (its data never landed) — the window is limited to the
    // rename pair itself.
    if let Err(e) = platform
        .commit_staged_file(&shell_tmp, &paths.app_state)
        .await
    {
        let _ = platform.remove_file(&shell_tmp).await;
        return Err(e);
    }
    // Both renames landed; a directory-sync failure now means durability is
    // uncertain, not that the save failed — report it, but keep the mutation's
    // in-memory follow-through (pending restart, log level) consistent with the
    // persisted state.
    if let Some(parent) = paths
        .profiles
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        && let Err(e) = platform.sync_dir(parent).await
    {
        ks_warn!(AREA, "app-state saved but dir sync failed: {e}");
    }
    Ok(())
}

/// Seeds persisted app state for tests.
#[cfg(test)]
pub(crate) async fn seed_app_state(
    platform: &dyn Platform,
    state: &AppState,
) -> std::io::Result<()> {
    let lock = StateWriteLock::new();
    let write = lock.lock().await;
    write_app_state(platform, state, &write).await
}

#[cfg(test)]
mod tests {
    use std::io::ErrorKind;

    use super::*;
    use crate::fsjson::{read_json, write_json_atomic};
    use crate::testutil::{TestPlatform, sample_vless};
    use kasumi_core::profile::Profile;
    use kasumi_core::state::{StateReadErrorCode, default_app_state};

    #[tokio::test]
    async fn none_without_app_state_file() {
        let (p, _d) = TestPlatform::new();
        assert!(read_app_state_or_skip(&p).await.is_none());
    }

    #[tokio::test]
    async fn write_splits_and_read_merges() {
        let (p, _d) = TestPlatform::new();
        let mut state = default_app_state();
        state.profiles = vec![sample_vless()];
        state.active_id = Some(state.profiles[0].meta().id.clone());
        seed_app_state(&p, &state).await.unwrap();

        // app-state.json holds no profiles; profiles.json holds them.
        let shell: AppState = read_json(&p, &p.paths().app_state).await.unwrap();
        assert!(shell.profiles.is_empty());
        let profs: Vec<Profile> = read_json(&p, &p.paths().profiles).await.unwrap();
        assert_eq!(profs.len(), 1);

        // Reading merges them back.
        let merged = read_app_state_or_skip(&p).await.unwrap();
        assert_eq!(merged.profiles.len(), 1);
        assert_eq!(merged.active_id, state.active_id);
    }

    #[tokio::test]
    async fn write_stamps_the_current_schema_version() {
        let (p, _d) = TestPlatform::new();
        let mut state = default_app_state();
        state.schema_version = 0;
        seed_app_state(&p, &state).await.unwrap();
        let doc: Value = read_json(&p, &p.paths().app_state).await.unwrap();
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
        let mut state = default_app_state();
        state.profiles = vec![sample_vless()];
        state.settings.app_log_level = Some(kasumi_core::state::LogLevel::Debug);
        seed_app_state(&p, &state).await.unwrap();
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
        seed_app_state(&p, &state).await.unwrap();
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

        p.fail_read_on("profiles.json", ErrorKind::PermissionDenied);
        let err = try_read_app_state(&p).await.unwrap_err();
        assert!(err.message.contains("cannot read"), "{err}");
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

        // ENOSPC while staging profiles.json leaves both files intact.
        p.fail_write(Some(ErrorKind::StorageFull));
        let err = write_app_state(&p, &next, &lock.lock().await)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::StorageFull);
        p.fail_write(None);
        let loaded = try_read_app_state(&p).await.unwrap().unwrap();
        assert_eq!(loaded.active_id.as_deref(), Some("p1"));
        assert_eq!(loaded.profiles.len(), 1);

        // ENOSPC while staging app-state.json leaves both files intact (profiles.json
        // must not be committed before the second stage succeeds).
        p.fail_write_on("app-state.json", ErrorKind::StorageFull);
        let err = write_app_state(&p, &next, &lock.lock().await)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::StorageFull);
        p.fail_write(None);
        let loaded = try_read_app_state(&p).await.unwrap().unwrap();
        assert_eq!(loaded.active_id.as_deref(), Some("p1"));
        assert_eq!(loaded.profiles.len(), 1);

        // A directory-sync failure happens after both renames: the save succeeds
        // (durability is uncertain, the state is not), so the on-disk pair stays
        // consistent and reflects the new state.
        p.fail_sync_dir(Some(ErrorKind::Other));
        write_app_state(&p, &next, &lock.lock().await)
            .await
            .unwrap();
        p.fail_sync_dir(None);
        let loaded = try_read_app_state(&p).await.unwrap().unwrap();
        assert_eq!(loaded.active_id.as_deref(), Some("p2"));
        assert_eq!(loaded.profiles.len(), 2);

        let leftovers: Vec<_> = std::fs::read_dir(&p.paths().data_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains("tmp"))
            .collect();
        assert!(leftovers.is_empty(), "leftover temp files: {leftovers:?}");
    }

    #[tokio::test]
    async fn write_app_state_shell_rename_failure_leaves_profiles_committed() {
        // The residual window: profiles.json can be renamed before app-state.json's
        // rename fails. The pair then stays mixed (new profiles, old shell) until the
        // next successful save — the documented trade-off of the two-rename commit.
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

        // Profiles are committed; the shell is not.
        let profs: Vec<Profile> = read_json(&p, &p.paths().profiles).await.unwrap();
        assert_eq!(profs.len(), 2);
        let shell = try_read_state_shell_on(&p).await.unwrap().unwrap();
        assert_eq!(shell.active_id.as_deref(), Some("p1"));

        let leftovers: Vec<_> = std::fs::read_dir(&p.paths().data_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains("tmp"))
            .collect();
        assert!(leftovers.is_empty(), "leftover temp files: {leftovers:?}");
    }

    #[tokio::test]
    async fn try_read_app_state_retries_when_app_state_changes_mid_read() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        use async_trait::async_trait;
        use kasumi_core::contract::ServiceState;
        use kasumi_core::data_path_plan::{DataPathPlan, HostTraits};

        use crate::net::ProxyStatus;
        use crate::platform::{BackendPaths, Engine, PlatformCapabilities, StopDataPath};

        struct TornReadPlatform {
            inner: Arc<TestPlatform>,
            swapped: AtomicBool,
            next_app_state: Vec<u8>,
            next_profiles: Vec<u8>,
        }

        #[async_trait]
        impl Platform for TornReadPlatform {
            fn paths(&self) -> &BackendPaths {
                self.inner.paths()
            }
            fn host_traits(&self) -> HostTraits {
                self.inner.host_traits()
            }
            async fn start_data_path(&self, plan: &DataPathPlan) -> anyhow::Result<()> {
                self.inner.start_data_path(plan).await
            }
            async fn stop_data_path(&self, opts: StopDataPath) -> anyhow::Result<()> {
                self.inner.stop_data_path(opts).await
            }
            async fn service_state(&self) -> anyhow::Result<ServiceState> {
                self.inner.service_state().await
            }
            async fn capabilities(&self) -> anyhow::Result<PlatformCapabilities> {
                self.inner.capabilities().await
            }
            fn core_path(&self, engine: Engine) -> std::path::PathBuf {
                self.inner.core_path(engine)
            }
            async fn proxy_status(&self) -> anyhow::Result<ProxyStatus> {
                self.inner.proxy_status().await
            }
            async fn read_file(&self, path: &std::path::Path) -> std::io::Result<Option<Vec<u8>>> {
                let name = path.file_name().and_then(|n| n.to_str());
                if name == Some("profiles.json") && !self.swapped.swap(true, Ordering::SeqCst) {
                    let old_profiles = crate::fs::os::read_file(path).await?;
                    tokio::fs::write(self.inner.paths().app_state.clone(), &self.next_app_state)
                        .await?;
                    tokio::fs::write(self.inner.paths().profiles.clone(), &self.next_profiles)
                        .await?;
                    return Ok(old_profiles);
                }
                crate::fs::os::read_file(path).await
            }
        }

        let (inner, _d) = TestPlatform::new();
        let inner = Arc::new(inner);

        let mut state_v1 = default_app_state();
        let mut p1 = sample_vless();
        p1.meta_mut().id = "p1".into();
        state_v1.profiles = vec![p1];
        state_v1.active_id = Some("p1".into());
        seed_app_state(inner.as_ref(), &state_v1).await.unwrap();

        let mut state_v2 = state_v1.clone();
        let mut p2 = sample_vless();
        p2.meta_mut().id = "p2".into();
        state_v2.profiles.push(p2);
        state_v2.active_id = Some("p2".into());
        let mut shell_v2 = state_v2.clone();
        shell_v2.profiles = Vec::new();
        shell_v2.schema_version = kasumi_core::migrate::SCHEMA_VERSION;

        let platform = TornReadPlatform {
            inner: inner.clone(),
            swapped: AtomicBool::new(false),
            next_app_state: serde_json::to_vec(&shell_v2).unwrap(),
            next_profiles: serde_json::to_vec(&state_v2.profiles).unwrap(),
        };

        let loaded = try_read_app_state(&platform).await.unwrap().unwrap();
        assert!(platform.swapped.load(Ordering::SeqCst));
        assert_eq!(loaded.active_id.as_deref(), Some("p2"));
        assert!(loaded.profiles.iter().any(|p| p.meta().id == "p1"));
        assert!(loaded.profiles.iter().any(|p| p.meta().id == "p2"));
    }
}
