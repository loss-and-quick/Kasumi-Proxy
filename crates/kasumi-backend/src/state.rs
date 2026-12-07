//! App-state persistence over the split file layout: `app-state.json` (everything
//! but profiles) + `profiles.json`. The two are merged into one in-memory
//! [`AppState`] so the daemon and the UI see the same shape.

use std::path::Path;

use kasumi_core::state::{AppState, DEFAULT_LOCAL_HTTP_PORT, LogLevel};
use kasumi_log::{Area, ks_debug, ks_warn};
use log::LevelFilter;
use serde_json::Value;

use crate::fsjson::read_json;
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
) -> Result<Option<Vec<u8>>, String> {
    platform
        .read_file(path)
        .await
        .map_err(|e| format!("cannot read {}: {e}", path.display()))
}

/// Read the split app-state + profiles pair as one [`AppState`], returning
/// `Ok(None)` only when neither file exists on disk, and `Err` when either file
/// cannot be read, is invalid JSON, or fails schema migration/deserialization.
pub async fn try_read_app_state(platform: &dyn Platform) -> Result<Option<AppState>, String> {
    let _flock = match platform.lock_state_shared().await {
        Ok(lock) => lock,
        Err(e) => {
            ks_debug!(Area::State, "app-state lock: {e}");
            None
        }
    };
    let paths = platform.paths();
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
            return Err("app-state changed during read; please retry".to_owned());
        }
        attempt += 1;
        ks_debug!(Area::State, "app-state changed during read; retrying");
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    };

    let profiles = match profiles_bytes {
        Some(bytes) => Some(
            serde_json::from_slice::<Value>(&bytes)
                .map_err(|e| format!("{} is not valid JSON: {e}", paths.profiles.display()))?,
        ),
        None => None,
    };

    let Some(app_state_bytes) = app_state_bytes else {
        if profiles.is_some() {
            return Err(format!(
                "{} is missing while {} exists",
                paths.app_state.display(),
                paths.profiles.display()
            ));
        }
        return Ok(None);
    };
    let mut doc: Value = serde_json::from_slice(&app_state_bytes)
        .map_err(|e| format!("{} is not valid JSON: {e}", paths.app_state.display()))?;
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
            ks_warn!(Area::State, "{e}");
            None
        }
    }
}

/// Like [`try_read_app_state`], but serialized in-process with state writers.
pub(crate) async fn try_read_app_state_locked(
    platform: &dyn Platform,
    state_write: &StateWriteLock,
) -> Result<Option<AppState>, String> {
    let _guard = state_write.lock().await;
    try_read_app_state(platform).await
}

/// Like [`read_app_state`], but serialized in-process with state writers.
pub(crate) async fn read_app_state_locked(
    platform: &dyn Platform,
    state_write: &StateWriteLock,
) -> Option<AppState> {
    let _guard = state_write.lock().await;
    read_app_state(platform).await
}

/// `app-state.json` alone, upgraded the same way, for readers that want the
/// settings or the active id without loading every profile. Not normalized: that
/// needs the profiles (a dangling `active_id` is judged against them).
pub async fn read_state_shell_on(platform: &dyn Platform) -> Option<AppState> {
    migrated(read_json(platform, &platform.paths().app_state).await?)
}

/// Like [`read_state_shell_on`], but surfaces corrupt/unreadable files as `Err`
/// instead of collapsing them to `None`.
pub async fn try_read_state_shell_on(platform: &dyn Platform) -> Result<Option<AppState>, String> {
    let Some(mut doc) =
        crate::fsjson::try_read_json::<Value>(platform, &platform.paths().app_state).await?
    else {
        return Ok(None);
    };
    kasumi_core::migrate::migrate_app_state(&mut doc);
    let state: AppState =
        serde_json::from_value(doc).map_err(|e| format!("invalid app-state: {e}"))?;
    Ok(Some(state))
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
    let _flock = match platform.lock_state_exclusive().await {
        Ok(lock) => lock,
        Err(e) => {
            ks_debug!(Area::State, "app-state lock: {e}");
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
        ks_warn!(Area::State, "app-state saved but dir sync failed: {e}");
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
    use crate::fsjson::write_json_atomic;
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
        let shell = read_state_shell_on(&p).await.unwrap();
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
