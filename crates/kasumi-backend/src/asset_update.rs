//! Headless geosite/geoip auto-update. On its own interval the daemon re-fetches
//! every asset file, writes it to the dat dir and rebuilds the matching `.srs`.
//! Because both cores load geo data at startup (xray reads the `.dat`, sing-box
//! loads local rule-sets) and cache it in memory, fresh data only takes effect on
//! a restart. A restart drops every connection and leaves traffic unproxied while
//! the data path is down, so a running core is not restarted: when a download
//! actually changed the file content, the restart is marked pending instead.

use std::collections::HashMap;
use std::path::Path;

use tokio::sync::Mutex;

use kasumi_core::contract::{AssetsUpdatedEvent, FetchMode};
use kasumi_core::state::{AssetFile, MIN_ASSET_UPDATE_INTERVAL};

use crate::commands::safe_filename;
use crate::fsjson::write_bytes_atomic;
use crate::net::{FetchUrlOptions, fetch_url};
use crate::platform::Platform;
use crate::state::read_app_state;
use crate::updater::{self, LifecycleControl, now_ms};
use kasumi_log::{Area, ks_info, ks_warn};

/// Download one asset into the dat dir and convert it, returning whether the file
/// content actually changed. For callers with no core lifecycle to coordinate with;
/// the others fetch first and [`apply_asset`] under the lifecycle lock.
pub async fn download_asset(
    platform: &dyn Platform,
    filename: &str,
    url: &str,
    mode: FetchMode,
) -> Result<bool, String> {
    let body = fetch_asset(platform, filename, url, mode).await?;
    apply_asset(platform, filename, &body).await
}

/// Fetch one asset's bytes, without touching the dat dir.
pub async fn fetch_asset(
    platform: &dyn Platform,
    filename: &str,
    url: &str,
    mode: FetchMode,
) -> Result<Vec<u8>, String> {
    if !safe_filename(filename) {
        return Err("invalid filename".into());
    }
    let url = url.trim();
    if url.is_empty() {
        return Err("empty asset URL".into());
    }
    let proxy = platform.proxy_status().await.map_err(|e| e.to_string())?;
    let body = fetch_url(
        url,
        FetchUrlOptions {
            mode,
            proxy: Some(proxy),
            ..Default::default()
        },
    )
    .await
    .map_err(|e| e.to_string())?;
    if body.is_empty() {
        return Err("download failed".into());
    }
    Ok(body)
}

/// Put fetched bytes in the dat dir and convert them, returning whether the file
/// content actually changed (so a caller can decide whether a core restart is
/// warranted). Run under the lifecycle lock where a core may start: a core that
/// starts between the write and that decision would make it wrong.
///
/// The `.dat` and its `.srs` move together: a conversion failure rolls the `.dat`
/// back to the bytes that were there before. Leaving the new `.dat` behind a failed
/// conversion would make the *next* attempt compare equal and report "unchanged",
/// so no restart would ever be marked and the core would stay on the old rule-sets
/// indefinitely.
pub async fn apply_asset(
    platform: &dyn Platform,
    filename: &str,
    body: &[u8],
) -> Result<bool, String> {
    if !safe_filename(filename) {
        return Err("invalid filename".into());
    }
    let path = platform.paths().dat_dir.join(filename);
    // The previous bytes earn their memory twice: they decide whether the content
    // actually changed, and they are the rollback below.
    let previous = tokio::fs::read(&path).await.ok();
    let changed = previous.as_deref() != Some(body);

    write_bytes_atomic(&path, body)
        .await
        .map_err(|e| e.to_string())?;
    if let Err(e) = platform.convert_asset(filename).await {
        restore(&path, previous.as_deref()).await;
        return Err(e.to_string());
    }
    Ok(changed)
}

/// Put the asset back the way it was before a failed conversion: the previous
/// bytes, or no file at all when the download was the first one.
async fn restore(path: &Path, previous: Option<&[u8]>) {
    let _ = match previous {
        Some(bytes) => write_bytes_atomic(path, bytes).await,
        None => tokio::fs::remove_file(path).await,
    };
}

fn is_due(asset: &AssetFile, last_attempt: Option<i64>, now: i64, interval_ms: i64) -> bool {
    updater::is_due(
        asset.last_updated.unwrap_or(0),
        last_attempt,
        now,
        interval_ms,
    )
}

/// One pass: re-fetch every due asset on the global interval. `last_attempt` is the
/// caller's persistent backoff map; `serialize` is the lifecycle lock shared with the
/// command path so a write never interleaves with a start/stop. When any download
/// changed the on-disk data and a core is running, its restart is marked pending.
/// `on_updated` fires once per pass that refreshed anything, so an open UI reloads
/// the `lastUpdated` stamps this writes.
pub async fn tick(
    platform: &dyn Platform,
    lifecycle: &dyn LifecycleControl,
    serialize: &Mutex<()>,
    state_write: &Mutex<()>,
    last_attempt: &mut HashMap<String, i64>,
    on_updated: &(dyn Fn(AssetsUpdatedEvent) + Send + Sync),
) {
    let Some(state) = read_app_state(platform).await else {
        return;
    };
    if !state.settings.asset_auto_update {
        return;
    }
    // Geo data changes slowly and each fetch is multi-megabyte, so a hand-edited or
    // older state file can't dial the cadence below what the UI itself offers.
    let interval_ms = state
        .settings
        .asset_update_interval
        .max(MIN_ASSET_UPDATE_INTERVAL)
        .saturating_mul(60_000);
    let mode = state.settings.asset_update_mode;
    let now = now_ms();
    let due: Vec<AssetFile> = state
        .asset_files
        .iter()
        .filter(|a| !a.url.trim().is_empty())
        .filter(|a| is_due(a, last_attempt.get(&a.id).copied(), now, interval_ms))
        .cloned()
        .collect();
    if due.is_empty() {
        return;
    }

    let mut restart_pending = false;
    let mut refreshed: Vec<String> = Vec::new();
    for asset in &due {
        last_attempt.insert(asset.id.clone(), now);
        ks_info!(Area::Asset, "asset-update {}: fetching", asset.remarks);
        // The frontend names the on-disk file after the asset's remarks.
        let body = match fetch_asset(platform, &asset.remarks, &asset.url, mode).await {
            Ok(body) => body,
            Err(message) => {
                ks_warn!(
                    Area::Asset,
                    "asset-update {}: failed: {message}",
                    asset.remarks
                );
                continue;
            }
        };
        // The write and the pending decision share the lifecycle lock, so a start
        // can't come between them and leave the flag wrong either way. The state
        // lock is held through install and stamp: a concurrent edit that changes
        // this asset's definition must not let us stamp bytes fetched for the old
        // one, or the new definition would be skipped for a whole interval.
        let _g = serialize.lock().await;
        let (install_result, recovered, blind_recovery) = {
            let _state = state_write.lock().await;
            let (read, recovery) =
                crate::state::try_read_app_state_for_write_recovering(platform).await;
            match read {
                Ok(Some(prev)) => {
                    let current = prev
                        .asset_files
                        .iter()
                        .find(|a| a.id == asset.id)
                        .filter(|a| a.url == asset.url && a.remarks == asset.remarks);
                    if current.is_none() {
                        ks_info!(
                            Area::Asset,
                            "asset-update {}: definition changed while downloading, discarding",
                            asset.remarks
                        );
                        // The edited definition must not inherit the old URL's backoff, or
                        // its first fetch would be delayed by up to RETRY_MS.
                        last_attempt.remove(&asset.id);
                        (Ok(None), recovery.recovered.then_some(prev), false)
                    } else {
                        match apply_asset(platform, &asset.remarks, &body).await {
                            Ok(changed) => {
                                stamp_asset_updated(platform, &prev, &asset.id, now).await;
                                (Ok(Some(changed)), recovery.recovered.then_some(prev), false)
                            }
                            Err(e) => (Err(e), recovery.recovered.then_some(prev), false),
                        }
                    }
                }
                Err(_) => (Ok(None), None, recovery.recovered),
                Ok(None) => (Ok(None), None, false),
            }
        };
        if let Some(state) = recovered {
            lifecycle.note_state_saved(&state).await;
        } else if blind_recovery {
            lifecycle.reconcile_saved_state().await;
        }
        match install_result {
            Ok(Some(changed)) => {
                refreshed.push(asset.remarks.clone());
                if changed && core_running(platform).await {
                    ks_info!(
                        Area::Asset,
                        "asset-update {}: changed, applies on the next core start",
                        asset.remarks
                    );
                    lifecycle.note_assets_changed().await;
                    restart_pending = true;
                }
            }
            Ok(None) => {}
            Err(message) => ks_warn!(
                Area::Asset,
                "asset-update {}: failed: {message}",
                asset.remarks
            ),
        }
    }
    if refreshed.is_empty() {
        return;
    }
    on_updated(AssetsUpdatedEvent {
        remarks: refreshed,
        restart_pending,
    });
}

/// Whether a core is running on the data loaded at its start.
pub async fn core_running(platform: &dyn Platform) -> bool {
    platform
        .service_state()
        .await
        .is_ok_and(|s| s.engine.is_some())
}

/// Stamp an asset's `last_updated` in the already-locked state and persist it.
///
/// The caller holds `state_write`: this does the write-side chain + persist only, so it
/// can run under a lock that also covers the install decision. Notifications are the
/// caller's responsibility after the lock is released.
async fn stamp_asset_updated(
    platform: &dyn Platform,
    prev: &kasumi_core::state::AppState,
    asset_id: &str,
    now: i64,
) {
    let mut next = prev.clone();
    for a in next.asset_files.iter_mut() {
        if a.id == asset_id {
            a.last_updated = Some(now);
        }
    }
    if let Err(e) = crate::commands::persist_with_chain(platform, prev, &mut next).await {
        ks_warn!(
            Area::Asset,
            "could not record the update of {asset_id}: {e}"
        );
    }
}

/// Test-only lock-taking wrapper: finishes an interrupted commit under `state_write`,
/// stamps the asset, and emits the same recovery notifications as a real update.
#[cfg(test)]
pub(crate) async fn mark_updated(
    platform: &dyn Platform,
    lifecycle: &dyn LifecycleControl,
    state_write: &Mutex<()>,
    asset_id: &str,
    now: i64,
) {
    let mut blind_recovery = false;
    let recovered = {
        let _state = state_write.lock().await;
        let (read, recovery) =
            crate::state::try_read_app_state_for_write_recovering(platform).await;
        match read {
            Ok(Some(prev)) => {
                if prev.asset_files.iter().any(|a| a.id == asset_id) {
                    stamp_asset_updated(platform, &prev, asset_id, now).await;
                }
                recovery.recovered.then_some(prev)
            }
            Err(_) => {
                blind_recovery = recovery.recovered;
                None
            }
            Ok(None) => None,
        }
    };
    if let Some(state) = recovered {
        lifecycle.note_state_saved(&state).await;
    } else if blind_recovery {
        lifecycle.reconcile_saved_state().await;
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex as StdMutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use kasumi_core::state::{AssetFile, default_app_state};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;
    use crate::state::write_app_state;
    use crate::testutil::{TestPlatform, sample_vless};

    fn asset(id: &str, url: &str, last_updated: Option<i64>) -> AssetFile {
        AssetFile {
            id: id.into(),
            remarks: format!("{id}.dat"),
            url: url.into(),
            last_updated,
            locked: false,
        }
    }

    struct RecordingLifecycle {
        calls: StdMutex<Vec<String>>,
    }

    impl RecordingLifecycle {
        fn new() -> Self {
            Self {
                calls: StdMutex::new(vec![]),
            }
        }
        fn calls(&self) -> Vec<String> {
            self.calls.lock().unwrap().clone()
        }
    }

    #[async_trait::async_trait]
    impl LifecycleControl for RecordingLifecycle {
        async fn start(&self, id: Option<String>) -> Result<(), String> {
            self.calls.lock().unwrap().push(format!("start:{id:?}"));
            Ok(())
        }
        async fn stop(&self) -> Result<(), String> {
            self.calls.lock().unwrap().push("stop".into());
            Ok(())
        }
        async fn restart(&self, id: Option<String>) -> Result<(), String> {
            self.calls.lock().unwrap().push(format!("restart:{id:?}"));
            Ok(())
        }
        async fn reload_app_filter(&self) -> Result<(), String> {
            self.calls.lock().unwrap().push("reload".into());
            Ok(())
        }
        async fn note_assets_changed(&self) {
            self.calls.lock().unwrap().push("assets-changed".into());
        }
        async fn note_state_saved(&self, state: &kasumi_core::state::AppState) {
            self.calls
                .lock()
                .unwrap()
                .push(format!("state-saved:{:?}", state.active_id));
        }
        async fn reconcile_saved_state(&self) {
            self.calls
                .lock()
                .unwrap()
                .push("reconcile-saved-state".into());
        }
    }

    /// A minimal HTTP server serving a fixed body, so a tick's download is a real
    /// fetch (and a real byte comparison) rather than a stub.
    struct Server {
        url: String,
        hits: std::sync::Arc<AtomicUsize>,
    }

    impl Server {
        async fn start(body: &[u8]) -> Self {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let payload = body.to_vec();
            let hits = std::sync::Arc::new(AtomicUsize::new(0));
            let h = std::sync::Arc::clone(&hits);
            tokio::spawn(async move {
                while let Ok((mut sock, _)) = listener.accept().await {
                    h.fetch_add(1, Ordering::SeqCst);
                    let mut scratch = [0u8; 1024];
                    let _ = sock.read(&mut scratch).await;
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        payload.len()
                    );
                    let _ = sock.write_all(head.as_bytes()).await;
                    let _ = sock.write_all(&payload).await;
                    let _ = sock.flush().await;
                    let _ = sock.shutdown().await;
                }
            });
            Self {
                url: format!("http://127.0.0.1:{port}/geo.dat"),
                hits,
            }
        }

        fn hits(&self) -> usize {
            self.hits.load(Ordering::SeqCst)
        }
    }

    /// State with one auto-updating asset pointed at `url`, and a real active
    /// profile — the write-side chain nulls a dangling `active_id`, and without one
    /// no core would count as running.
    async fn state_with(p: &TestPlatform, url: &str) -> String {
        let profile = sample_vless();
        let active = profile.meta().id.clone();
        let mut state = default_app_state();
        state.profiles = vec![profile];
        state.asset_files = vec![asset("geoip", url, None)];
        state.active_id = Some(active.clone());
        state.settings.asset_auto_update = true;
        state.settings.asset_update_interval = MIN_ASSET_UPDATE_INTERVAL;
        write_app_state(p, &state).await.unwrap();
        active
    }

    #[test]
    fn due_only_after_interval_and_backoff() {
        let interval = 60 * 60_000; // 60 minutes
        let now = 100 * 60_000;
        let mut a = asset("geoip", "u", None);
        // Never updated, never attempted → due.
        assert!(is_due(&a, None, now, interval));
        // Just updated → not due.
        a.last_updated = Some(now);
        assert!(!is_due(&a, None, now, interval));
        // Old update but attempted just now → backoff holds it.
        a.last_updated = Some(0);
        assert!(!is_due(&a, Some(now), now, interval));
    }

    #[tokio::test]
    async fn a_stamp_that_finishes_a_commit_tells_the_lifecycle() {
        let (platform, _d) = TestPlatform::new();
        let first = sample_vless();
        let mut second = sample_vless();
        second.meta_mut().id = "p2".into();
        let mut state = default_app_state();
        state.profiles = vec![first.clone(), second];
        state.active_id = Some(first.meta().id.clone());
        state.asset_files = vec![asset("core", "http://example.org/core.dat", None)];
        write_app_state(&platform, &state).await.unwrap();

        // A crash left a switch to the other profile staged: the stamp's read finishes
        // it, so the running core no longer matches the saved state even though the
        // asset bytes themselves are unchanged.
        let mut switched = state.clone();
        switched.active_id = Some("p2".into());
        crate::state::stage(&platform, &switched).await.unwrap();

        let lock = tokio::sync::Mutex::new(());
        let lc = RecordingLifecycle::new();
        mark_updated(&platform, &lc, &lock, "core", 1).await;
        assert_eq!(lc.calls(), vec!["state-saved:Some(\"p2\")".to_string()]);

        // A stamp that recovers nothing says nothing: the same download is not a change.
        let lc = RecordingLifecycle::new();
        mark_updated(&platform, &lc, &lock, "core", 2).await;
        assert!(lc.calls().is_empty(), "{:?}", lc.calls());
    }

    #[tokio::test]
    async fn blind_recovery_without_a_running_core_reconciles_without_marking_assets_stale() {
        let (platform, _d) = TestPlatform::new();
        let first = sample_vless();
        let mut second = sample_vless();
        second.meta_mut().id = "p2".into();
        let mut state = default_app_state();
        state.profiles = vec![first.clone(), second];
        state.active_id = Some(first.meta().id.clone());
        state.asset_files = vec![asset("core", "http://example.org/core.dat", None)];
        write_app_state(&platform, &state).await.unwrap();

        let mut switched = state.clone();
        switched.active_id = Some("p2".into());
        crate::state::stage(&platform, &switched).await.unwrap();
        // Recovery finishes the staged commit, but the post-recovery read of the
        // live profile list fails: reconcile the saved state, and never mark assets
        // stale on a read failure.
        platform.fail_state_file_read_after("profiles.json", 1);
        platform.set_service_engine(None);

        let lock = tokio::sync::Mutex::new(());
        let lc = RecordingLifecycle::new();
        mark_updated(&platform, &lc, &lock, "core", 1).await;
        assert!(
            !lc.calls().iter().any(|c| c == "assets-changed"),
            "no running core must not be marked stale: {:?}",
            lc.calls()
        );
        assert_eq!(lc.calls(), vec!["reconcile-saved-state".to_string()]);
    }

    #[tokio::test]
    async fn disabled_setting_is_a_noop() {
        let (p, _d) = TestPlatform::new();
        let mut state = default_app_state();
        state.asset_files = vec![asset("geoip", "http://127.0.0.1:1/", None)];
        state.settings.asset_auto_update = false;
        write_app_state(&p, &state).await.unwrap();

        let lc = RecordingLifecycle::new();
        let mut last = HashMap::new();
        tick(
            &p,
            &lc,
            &Mutex::new(()),
            &Mutex::new(()),
            &mut last,
            &|_| {},
        )
        .await;
        assert!(lc.calls().is_empty());
        assert!(last.is_empty());
    }

    #[tokio::test]
    async fn fetch_failure_does_not_restart_or_stamp() {
        let (p, _d) = TestPlatform::new();
        // Port 1 refuses instantly → fetch fails.
        state_with(&p, "http://127.0.0.1:1/").await;

        let lc = RecordingLifecycle::new();
        let mut last = HashMap::new();
        tick(
            &p,
            &lc,
            &Mutex::new(()),
            &Mutex::new(()),
            &mut last,
            &|_| {},
        )
        .await;

        let after = read_app_state(&p).await.unwrap();
        assert!(after.asset_files[0].last_updated.is_none());
        assert!(lc.calls().is_empty());
        // The attempt is still recorded for backoff.
        assert!(last.contains_key("geoip"));
    }

    #[tokio::test]
    async fn changed_content_stamps_marks_the_restart_pending_and_notifies() {
        let (p, _d) = TestPlatform::new();
        let server = Server::start(b"geo-v1").await;
        state_with(&p, &server.url).await;

        let lc = RecordingLifecycle::new();
        let mut last = HashMap::new();
        let seen = StdMutex::new(Vec::new());
        tick(&p, &lc, &Mutex::new(()), &Mutex::new(()), &mut last, &|e| {
            seen.lock().unwrap().push(e)
        })
        .await;

        // The file landed and was converted.
        let on_disk = tokio::fs::read(p.paths().dat_dir.join("geoip.dat"))
            .await
            .unwrap();
        assert_eq!(on_disk, b"geo-v1");
        assert_eq!(p.converted(), vec!["geoip.dat".to_string()]);
        // First download of a file that wasn't there is a change; the running core
        // keeps its connections and picks the data up on its next start.
        assert_eq!(lc.calls(), vec!["assets-changed".to_string()]);
        let after = read_app_state(&p).await.unwrap();
        assert!(after.asset_files[0].last_updated.is_some());
        let events = seen.lock().unwrap().clone();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].remarks, vec!["geoip.dat".to_string()]);
        assert!(events[0].restart_pending);
    }

    #[tokio::test]
    async fn unchanged_content_stamps_but_does_not_restart() {
        let (p, _d) = TestPlatform::new();
        let server = Server::start(b"geo-v1").await;
        state_with(&p, &server.url).await;
        // Pre-seed the dat dir with exactly what the server will serve.
        tokio::fs::write(p.paths().dat_dir.join("geoip.dat"), b"geo-v1")
            .await
            .unwrap();

        let lc = RecordingLifecycle::new();
        let mut last = HashMap::new();
        let seen = StdMutex::new(Vec::new());
        tick(&p, &lc, &Mutex::new(()), &Mutex::new(()), &mut last, &|e| {
            seen.lock().unwrap().push(e)
        })
        .await;

        // Re-fetching identical data must not churn the user's connection.
        assert!(lc.calls().is_empty());
        let after = read_app_state(&p).await.unwrap();
        assert!(after.asset_files[0].last_updated.is_some());
        let events = seen.lock().unwrap().clone();
        assert_eq!(events.len(), 1);
        assert!(!events[0].restart_pending);
    }

    #[tokio::test]
    async fn a_failed_conversion_rolls_back_so_the_retry_still_marks_the_restart() {
        let (p, _d) = TestPlatform::new();
        let server = Server::start(b"geo-v1").await;
        state_with(&p, &server.url).await;
        tokio::fs::write(p.paths().dat_dir.join("geoip.dat"), b"geo-v0")
            .await
            .unwrap();

        // First pass: the download succeeds but the conversion fails.
        p.fail_conversions(true);
        let lc = RecordingLifecycle::new();
        let mut last = HashMap::new();
        tick(
            &p,
            &lc,
            &Mutex::new(()),
            &Mutex::new(()),
            &mut last,
            &|_| {},
        )
        .await;

        assert_eq!(server.hits(), 1);
        // Nothing was applied: the dat is back to the old bytes, no stamp, nothing pending.
        let on_disk = tokio::fs::read(p.paths().dat_dir.join("geoip.dat"))
            .await
            .unwrap();
        assert_eq!(
            on_disk, b"geo-v0",
            "a failed conversion must roll the dat back"
        );
        assert!(
            read_app_state(&p).await.unwrap().asset_files[0]
                .last_updated
                .is_none()
        );
        assert!(lc.calls().is_empty());

        // Second pass, conversion healthy: the content still reads as changed, so the
        // restart is marked rather than the core left on the stale rule-sets for good.
        p.fail_conversions(false);
        last.clear();
        tick(
            &p,
            &lc,
            &Mutex::new(()),
            &Mutex::new(()),
            &mut last,
            &|_| {},
        )
        .await;

        let on_disk = tokio::fs::read(p.paths().dat_dir.join("geoip.dat"))
            .await
            .unwrap();
        assert_eq!(on_disk, b"geo-v1");
        assert_eq!(lc.calls(), vec!["assets-changed".to_string()]);
        assert!(
            read_app_state(&p).await.unwrap().asset_files[0]
                .last_updated
                .is_some()
        );
    }

    #[tokio::test]
    async fn an_interval_below_the_floor_is_clamped() {
        let (p, _d) = TestPlatform::new();
        let server = Server::start(b"geo-v1").await;
        let mut state = default_app_state();
        // Stamped just now, with a nonsense 1-minute interval from a hand-edited file.
        state.asset_files = vec![asset("geoip", &server.url, Some(now_ms()))];
        state.settings.asset_auto_update = true;
        state.settings.asset_update_interval = 1;
        write_app_state(&p, &state).await.unwrap();

        let lc = RecordingLifecycle::new();
        let mut last = HashMap::new();
        tick(
            &p,
            &lc,
            &Mutex::new(()),
            &Mutex::new(()),
            &mut last,
            &|_| {},
        )
        .await;

        // The floor keeps a freshly-stamped asset out of this pass entirely.
        assert_eq!(server.hits(), 0);
        assert!(last.is_empty());
    }

    #[tokio::test]
    async fn stale_download_is_discarded_when_definition_changes() {
        let (p, _d) = TestPlatform::new();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let url = format!("http://127.0.0.1:{port}/geoip.dat");
        let request_seen = std::sync::Arc::new(tokio::sync::Notify::new());
        let release = std::sync::Arc::new(tokio::sync::Notify::new());
        let request_seen2 = request_seen.clone();
        let release2 = release.clone();
        let server_task = tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut scratch = [0u8; 1024];
                let _ = sock.read(&mut scratch).await;
                request_seen2.notify_one();
                release2.notified().await;
                let body = b"old-bytes";
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = sock.write_all(head.as_bytes()).await;
                let _ = sock.write_all(body).await;
            }
        });

        let mut state = default_app_state();
        state.asset_files = vec![asset("geoip", &url, None)];
        state.settings.asset_auto_update = true;
        write_app_state(&p, &state).await.unwrap();

        let p = std::sync::Arc::new(p);
        let lc = std::sync::Arc::new(RecordingLifecycle::new());
        let mut last = HashMap::new();
        let seen = std::sync::Arc::new(StdMutex::new(Vec::<AssetsUpdatedEvent>::new()));
        let mut tick_task = tokio::spawn({
            let p = p.clone();
            let lc = lc.clone();
            let seen = seen.clone();
            async move {
                tick(
                    &*p,
                    &*lc,
                    &Mutex::new(()),
                    &Mutex::new(()),
                    &mut last,
                    &|e| {
                        seen.lock().unwrap().push(e);
                    },
                )
                .await;
                last
            }
        });

        tokio::select! {
            _ = request_seen.notified() => {}
            res = &mut tick_task => {
                server_task.abort();
                panic!("tick returned before the stale download request was observed: {res:?}");
            }
            _ = tokio::time::sleep(std::time::Duration::from_secs(10)) => {
                tick_task.abort();
                server_task.abort();
                panic!("timed out waiting for the stale download request");
            }
        }

        // The definition changes while the old-URL download is in flight.
        let mut changed = read_app_state(&*p).await.unwrap();
        changed.asset_files[0].url = format!("http://127.0.0.1:{port}/other.dat");
        write_app_state(&*p, &changed).await.unwrap();

        release.notify_one();
        let last = tokio::time::timeout(std::time::Duration::from_secs(10), tick_task)
            .await
            .expect("tick did not finish after the stale download was released")
            .unwrap();

        let after = read_app_state(&*p).await.unwrap();
        assert_eq!(
            after.asset_files[0].url,
            format!("http://127.0.0.1:{port}/other.dat")
        );
        assert!(
            after.asset_files[0].last_updated.is_none(),
            "stale bytes must not stamp the edited definition"
        );
        assert!(
            !p.paths().dat_dir.join("geoip.dat").exists(),
            "stale bytes must not be installed"
        );
        assert!(lc.calls().is_empty(), "{:?}", lc.calls());
        assert!(seen.lock().unwrap().is_empty());
        // The edited definition must not inherit the old URL's backoff.
        assert!(
            !last.contains_key("geoip"),
            "definition mismatch should clear the attempt: {last:?}"
        );
    }

    #[tokio::test]
    #[should_panic(expected = "tick returned before the stale download request was observed")]
    async fn stale_download_rendezvous_fails_fast_when_tick_exits_early() {
        let (p, _d) = TestPlatform::new();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let url = format!("http://127.0.0.1:{port}/geoip.dat");
        let request_seen = std::sync::Arc::new(tokio::sync::Notify::new());
        let request_seen2 = request_seen.clone();
        let _server_task = tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut scratch = [0u8; 1024];
                let _ = sock.read(&mut scratch).await;
                request_seen2.notify_one();
            }
        });

        let mut state = default_app_state();
        state.asset_files = vec![asset("geoip", &url, None)];
        // A regression that makes tick return before fetching must fail the
        // rendezvous fast instead of hanging the test forever.
        state.settings.asset_auto_update = false;
        write_app_state(&p, &state).await.unwrap();

        let p = std::sync::Arc::new(p);
        let lc = std::sync::Arc::new(RecordingLifecycle::new());
        let mut last = HashMap::new();
        let mut tick_task = tokio::spawn({
            let p = p.clone();
            let lc = lc.clone();
            async move {
                tick(
                    &*p,
                    &*lc,
                    &Mutex::new(()),
                    &Mutex::new(()),
                    &mut last,
                    &|_| {},
                )
                .await;
                last
            }
        });

        tokio::select! {
            _ = request_seen.notified() => {}
            res = &mut tick_task => {
                panic!("tick returned before the stale download request was observed: {res:?}");
            }
            _ = tokio::time::sleep(std::time::Duration::from_secs(10)) => {
                tick_task.abort();
                panic!("timed out waiting for the stale download request");
            }
        }
    }

    #[tokio::test]
    async fn a_definition_changed_during_download_does_not_delay_the_new_url() {
        let (p, _d) = TestPlatform::new();
        let p = std::sync::Arc::new(p);
        // Server A holds the response until the state has been edited to point at B.
        let listener_a = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port_a = listener_a.local_addr().unwrap().port();
        let url_a = format!("http://127.0.0.1:{port_a}/a.dat");
        let request_seen = std::sync::Arc::new(tokio::sync::Notify::new());
        let release = std::sync::Arc::new(tokio::sync::Notify::new());
        let request_seen2 = request_seen.clone();
        let release2 = release.clone();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener_a.accept().await {
                let mut scratch = [0u8; 1024];
                let _ = sock.read(&mut scratch).await;
                request_seen2.notify_one();
                release2.notified().await;
                let body = b"old-bytes";
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = sock.write_all(head.as_bytes()).await;
                let _ = sock.write_all(body).await;
                let _ = sock.flush().await;
                let _ = sock.shutdown().await;
            }
        });

        let server_b = Server::start(b"new-bytes").await;
        let mut state = default_app_state();
        let mut a = asset("geoip", &url_a, None);
        a.remarks = "geoip.dat".into();
        state.asset_files = vec![a];
        state.settings.asset_auto_update = true;
        state.settings.asset_update_interval = MIN_ASSET_UPDATE_INTERVAL;
        write_app_state(&*p, &state).await.unwrap();

        let lc = std::sync::Arc::new(RecordingLifecycle::new());
        let mut last = HashMap::new();
        let tick_task = tokio::spawn({
            let p = p.clone();
            let lc = lc.clone();
            async move {
                tick(
                    &*p,
                    &*lc,
                    &Mutex::new(()),
                    &Mutex::new(()),
                    &mut last,
                    &|_| {},
                )
                .await;
                last
            }
        });

        tokio::time::timeout(std::time::Duration::from_secs(10), request_seen.notified())
            .await
            .expect("tick should fetch the old url");

        // Edit the asset while A's response is in flight: same id, different URL.
        let mut edited = read_app_state(&*p).await.unwrap();
        edited.asset_files[0].url = server_b.url.clone();
        write_app_state(&*p, &edited).await.unwrap();
        release.notify_one();

        let last = tokio::time::timeout(std::time::Duration::from_secs(10), tick_task)
            .await
            .expect("tick should finish")
            .unwrap();

        // A's stale bytes must be discarded, not installed or stamped.
        let after = read_app_state(&*p).await.unwrap();
        assert!(after.asset_files[0].last_updated.is_none());
        assert!(
            !p.paths().dat_dir.join("geoip.dat").exists(),
            "stale bytes must not be installed"
        );
        // The old URL's attempt must not delay the edited URL's first fetch.
        assert!(
            !last.contains_key("geoip"),
            "definition mismatch should clear the attempt: {last:?}"
        );

        // The edited URL is due immediately on the next tick.
        let lc2 = std::sync::Arc::new(RecordingLifecycle::new());
        let mut last2 = last;
        tick(
            &*p,
            &*lc2,
            &Mutex::new(()),
            &Mutex::new(()),
            &mut last2,
            &|_| {},
        )
        .await;
        assert_eq!(server_b.hits(), 1, "edited url should be fetched");
        let after = read_app_state(&*p).await.unwrap();
        assert!(after.asset_files[0].last_updated.is_some());
    }

    async fn run_tick_with_blind_recovery(
        p: &std::sync::Arc<TestPlatform>,
        running: bool,
    ) -> Vec<String> {
        if !running {
            p.set_service_engine(None);
        }
        // Hold the HTTP response so the staged commit and read failure are in place
        // after tick's initial read_app_state but before its locked recovery read.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let url = format!("http://127.0.0.1:{port}/geoip.dat");
        let request_seen = std::sync::Arc::new(tokio::sync::Notify::new());
        let release = std::sync::Arc::new(tokio::sync::Notify::new());
        let request_seen2 = request_seen.clone();
        let release2 = release.clone();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut scratch = [0u8; 1024];
                let _ = sock.read(&mut scratch).await;
                request_seen2.notify_one();
                release2.notified().await;
                let body = b"new-bytes";
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = sock.write_all(head.as_bytes()).await;
                let _ = sock.write_all(body).await;
                let _ = sock.flush().await;
                let _ = sock.shutdown().await;
            }
        });

        let _active = state_with(p.as_ref(), &url).await;

        let lc = std::sync::Arc::new(RecordingLifecycle::new());
        let mut last = HashMap::new();
        let tick_task = tokio::spawn({
            let p = p.clone();
            let lc = lc.clone();
            async move {
                tick(
                    &*p,
                    &*lc,
                    &Mutex::new(()),
                    &Mutex::new(()),
                    &mut last,
                    &|_| {},
                )
                .await;
            }
        });

        tokio::time::timeout(std::time::Duration::from_secs(10), request_seen.notified())
            .await
            .expect("tick should fetch the asset");
        // A staged commit recovered under the lock, but the strict read after it fails.
        let mut staged = read_app_state(p.as_ref()).await.unwrap();
        staged.settings.local_socks_port = Some(10999);
        crate::state::stage(p.as_ref(), &staged).await.unwrap();
        p.fail_state_file_read_after("profiles.json", 1);
        release.notify_one();
        tokio::time::timeout(std::time::Duration::from_secs(10), tick_task)
            .await
            .expect("tick should finish")
            .unwrap();
        lc.calls()
    }

    #[tokio::test]
    async fn a_failed_post_recovery_state_read_reconciles_instead_of_marking_assets_stale() {
        let (p, _d) = TestPlatform::new();
        let p = std::sync::Arc::new(p);
        let calls = run_tick_with_blind_recovery(&p, true).await;
        assert!(
            !calls.iter().any(|c| c == "assets-changed"),
            "a failed post-recovery read must not mark assets stale: {calls:?}"
        );
        assert!(
            calls.iter().any(|c| c == "reconcile-saved-state"),
            "a failed post-recovery read must reconcile: {calls:?}"
        );
    }

    #[tokio::test]
    async fn a_failed_post_recovery_state_read_reconciles_even_when_stopped() {
        let (p, _d) = TestPlatform::new();
        let p = std::sync::Arc::new(p);
        let calls = run_tick_with_blind_recovery(&p, false).await;
        assert!(
            !calls.iter().any(|c| c == "assets-changed"),
            "a failed post-recovery read must not mark assets stale: {calls:?}"
        );
        assert!(
            calls.iter().any(|c| c == "reconcile-saved-state"),
            "a failed post-recovery read must reconcile when stopped: {calls:?}"
        );
    }
}
