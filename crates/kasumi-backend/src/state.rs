//! App-state persistence over the split file layout: `app-state.json` (everything
//! but profiles) + `profiles.json`. The two are merged into one in-memory
//! [`AppState`] so the daemon and the UI see the same shape.

use std::path::Path;

use kasumi_core::state::{AppState, DEFAULT_LOCAL_HTTP_PORT, LogLevel};
use kasumi_log::ks_warn;

use crate::targets::STATE as AREA;
use log::LevelFilter;
use serde_json::Value;

use crate::fsjson::{read_json, try_read_json, write_json_atomic};
use crate::platform::Platform;

/// Serializes every persisted-state writer (and split-file reader) so concurrent
/// read-modify-write cycles cannot overwrite each other or observe torn files.
pub(crate) struct StateWriteLock(tokio::sync::Mutex<()>);

/// Proof that the caller holds [`StateWriteLock`] across its read-modify-write.
pub(crate) struct StateWriteGuard<'a>(#[allow(dead_code)] tokio::sync::MutexGuard<'a, ()>);

impl StateWriteLock {
    pub(crate) fn new() -> Self {
        Self(tokio::sync::Mutex::new(()))
    }

    pub(crate) async fn lock(&self) -> StateWriteGuard<'_> {
        StateWriteGuard(self.0.lock().await)
    }

    /// Whether a guard is currently held, for tests asserting a caller runs
    /// under the lock.
    #[cfg(test)]
    pub(crate) fn is_locked(&self) -> bool {
        self.0.try_lock().is_err()
    }
}

/// Read the split app-state + profiles pair as one [`AppState`], returning
/// `Ok(None)` only when neither file exists on disk, and `Err` when either file
/// cannot be read, is invalid JSON, or fails schema migration/deserialization.
pub async fn try_read_app_state(platform: &dyn Platform) -> Result<Option<AppState>, String> {
    let paths = platform.paths();
    let doc = try_read_json::<Value>(platform, &paths.app_state).await?;
    let profiles = try_read_json::<Value>(platform, &paths.profiles).await?;
    let Some(mut doc) = doc else {
        if profiles.is_some() {
            return Err(format!(
                "{} is missing while {} exists",
                paths.app_state.display(),
                paths.profiles.display()
            ));
        }
        return Ok(None);
    };
    // Profiles live in their own file; fold them into the one document the
    // migration ladder operates on. The legacy layout kept them inline in
    // app-state.json, so only override when profiles.json actually has some.
    if let Some(profiles) = profiles {
        let Some(arr) = profiles.as_array() else {
            return Err(format!("{} must be a JSON array", paths.profiles.display()));
        };
        if !arr.is_empty()
            && let Some(obj) = doc.as_object_mut()
        {
            obj.insert("profiles".into(), profiles);
        }
    }
    kasumi_core::migrate::migrate_app_state(&mut doc);
    let mut state: AppState =
        serde_json::from_value(doc).map_err(|e| format!("invalid app-state: {e}"))?;
    // Typed read-side normalization (g-main, legacy assets, dangling active_id) — the
    // load-time counterpart to the write-side chain, so callers get canonical state.
    kasumi_core::normalize::normalize_app_state(&mut state);
    Ok(Some(state))
}

/// Read the split app-state + profiles pair as one [`AppState`], or `None` when no
/// app-state file exists or cannot be read. Old on-disk data is upgraded by
/// [`kasumi_core::migrate`] before it is deserialized.
pub async fn read_app_state(platform: &dyn Platform) -> Option<AppState> {
    match try_read_app_state(platform).await {
        Ok(state) => state,
        Err(e) => {
            ks_warn!(AREA, "{e}");
            None
        }
    }
}

/// `app-state.json` alone, upgraded the same way, for readers that want the
/// settings or the active id without loading every profile. Not normalized: that
/// needs the profiles (a dangling `active_id` is judged against them).
pub async fn read_state_shell_on(platform: &dyn Platform) -> Option<AppState> {
    migrated(read_json(platform, &platform.paths().app_state).await?)
}

/// [`read_state_shell_on`] over a raw path for callers without a [`Platform`].
pub async fn read_state_shell(app_state: &Path) -> Option<AppState> {
    migrated(crate::fsjson::os::read_json(app_state).await?)
}

/// The local HTTP proxy port `settings` asks for, falling back to the default.
pub fn http_port_or_default(settings: Option<&kasumi_core::state::AdvancedSettings>) -> u16 {
    settings
        .and_then(|s| s.local_http_port)
        .unwrap_or(DEFAULT_LOCAL_HTTP_PORT)
}

/// The local HTTP proxy port the current app-state asks for, falling back to the
/// default when the state is missing or has no explicit port.
pub async fn read_http_port(platform: &dyn Platform) -> u16 {
    let shell = read_state_shell_on(platform).await;
    http_port_or_default(shell.as_ref().map(|s| &s.settings))
}

/// Run the migration ladder over a stored document, then type it.
fn migrated(mut doc: Value) -> Option<AppState> {
    kasumi_core::migrate::migrate_app_state(&mut doc);
    serde_json::from_value(doc).ok()
}

/// Read the app-state + profiles pair just far enough to find the log level, so a
/// process can adopt the user's verbosity before it has said anything. `None` when
/// the state is unreadable or the user never chose one — the facade's own default
/// then stands.
pub async fn read_app_log_level(platform: &dyn Platform) -> Option<LevelFilter> {
    read_state_shell_on(platform)
        .await
        .and_then(|state| level_filter(state.settings.app_log_level))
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
    let paths = platform.paths();
    write_json_atomic(platform, &paths.profiles, &state.profiles).await?;
    let mut shell = state.clone();
    shell.profiles = Vec::new();
    // A typed state has the current shape whatever version it was handed over
    // with (the UI's wholesale replace carries none), and a lower stamp would
    // run the migrations over it again on the next read.
    shell.schema_version = kasumi_core::migrate::SCHEMA_VERSION;
    write_json_atomic(platform, &paths.app_state, &shell).await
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
    use crate::testutil::{TestPlatform, sample_vless};
    use kasumi_core::profile::Profile;
    use kasumi_core::state::default_app_state;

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
        seed_app_state(&p, &state).await.unwrap();

        // app-state.json holds no profiles; profiles.json holds them.
        let shell: AppState = read_json(&p, &p.paths().app_state).await.unwrap();
        assert!(shell.profiles.is_empty());
        let profs: Vec<Profile> = read_json(&p, &p.paths().profiles).await.unwrap();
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
        let state = read_state_shell_on(&p).await.unwrap();
        assert_eq!(state.active_id.as_deref(), Some("t1"));
        assert_eq!(state.profiles.len(), 1);
        assert_eq!(state.schema_version, kasumi_core::migrate::SCHEMA_VERSION);
        assert_eq!(
            read_state_shell(&p.paths().app_state)
                .await
                .unwrap()
                .active_id
                .as_deref(),
            Some("t1")
        );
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
        let merged = read_app_state(&p).await.unwrap();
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
        assert!(err.contains("cannot read"), "{err}");
        assert!(read_app_state(&p).await.is_none());

        p.fail_read_on("profiles.json", ErrorKind::PermissionDenied);
        let err = try_read_app_state(&p).await.unwrap_err();
        assert!(err.contains("cannot read"), "{err}");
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

        // ENOSPC on the first write (profiles.json) leaves both files intact.
        p.fail_write(Some(ErrorKind::StorageFull));
        let err = write_app_state(&p, &next, &lock.lock().await)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::StorageFull);
        p.fail_write(None);
        let loaded = try_read_app_state(&p).await.unwrap().unwrap();
        assert_eq!(loaded.active_id.as_deref(), Some("p1"));
        assert_eq!(loaded.profiles.len(), 1);

        // ENOSPC on the second write (app-state.json) leaves app-state.json intact.
        p.fail_write_on("app-state.json", ErrorKind::StorageFull);
        let err = write_app_state(&p, &next, &lock.lock().await)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::StorageFull);
        p.fail_write(None);
        let shell = read_state_shell_on(&p).await.unwrap();
        assert_eq!(shell.active_id.as_deref(), Some("p1"));

        // sync_dir failure on the first file (profiles.json) installs the new profiles
        // list before app-state.json is touched.
        p.fail_sync_dir(Some(ErrorKind::Other));
        let err = write_app_state(&p, &next, &lock.lock().await)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Other);
        p.fail_sync_dir(None);
        let after_profiles = try_read_app_state(&p).await.unwrap().unwrap();
        assert_eq!(after_profiles.profiles.len(), 2);

        // sync_dir failure after the first write (profiles.json) leaves app-state.json at "p1".
        write_app_state(&p, &initial, &lock.lock().await)
            .await
            .unwrap();
        p.fail_sync_dir(Some(ErrorKind::Other));
        let err = write_app_state(&p, &next, &lock.lock().await)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Other);
        p.fail_sync_dir(None);
        let shell = read_state_shell_on(&p).await.unwrap();
        assert_eq!(shell.active_id.as_deref(), Some("p1"));
        let profs: Vec<Profile> = read_json(&p, &p.paths().profiles).await.unwrap();
        assert_eq!(profs.len(), 2);

        let leftovers: Vec<_> = std::fs::read_dir(&p.paths().data_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains("tmp"))
            .collect();
        assert!(leftovers.is_empty(), "leftover temp files: {leftovers:?}");
    }
}
