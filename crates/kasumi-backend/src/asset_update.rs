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
use crate::fs::{read_bytes, try_remove_file};
use crate::fsjson::write_bytes_atomic;
use crate::net::{FetchUrlOptions, fetch_url};
use crate::platform::Platform;
use crate::state::StateWriteLock;
use crate::updater::{self, LifecycleControl, now_ms};
use kasumi_log::{ks_info, ks_warn};

use crate::targets::ASSET as AREA;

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
    let previous = read_bytes(platform, &path).await;
    let changed = previous.as_deref() != Some(body);

    if let Err(e) = write_bytes_atomic(platform, &path, body).await {
        let on_disk = read_bytes(platform, &path).await;
        if on_disk.as_deref() == Some(body) {
            // The rename installed the new bytes but the post-rename directory sync
            // failed; continue so conversion runs and rollback on conversion failure
            // restores `previous` rather than leaving a converted `.srs` beside an
            // unconverted or rolled-back `.dat`.
        } else {
            return Err(e.to_string());
        }
    }
    if let Err(e) = platform.convert_asset(filename).await {
        restore(platform, &path, previous.as_deref()).await;
        return Err(e.to_string());
    }
    Ok(changed)
}

/// Put the asset back the way it was before a failed conversion: the previous
/// bytes, or no file at all when the download was the first one.
async fn restore(platform: &dyn Platform, path: &Path, previous: Option<&[u8]>) {
    let _ = match previous {
        Some(bytes) => write_bytes_atomic(platform, path, bytes).await,
        None => try_remove_file(platform, path).await,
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
/// command path so a write never interleaves with a start/stop; `state_write`
/// serializes the `last_updated` stamp against concurrent state writers. When any
/// download changed the on-disk data and a core is running, its restart is marked
/// pending. `on_updated` fires once per pass that refreshed anything, so an open UI
/// reloads the `lastUpdated` stamps this writes.
pub(crate) async fn tick(
    platform: &dyn Platform,
    lifecycle: &dyn LifecycleControl,
    serialize: &Mutex<()>,
    state_write: &StateWriteLock,
    last_attempt: &mut HashMap<String, i64>,
    on_updated: &(dyn Fn(AssetsUpdatedEvent) + Send + Sync),
) {
    let Some(state) = crate::state::read_app_state_locked_or_skip(platform, state_write).await
    else {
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
        ks_info!(AREA, "asset-update {}: fetching", asset.remarks);
        // The frontend names the on-disk file after the asset's remarks.
        let body = match fetch_asset(platform, &asset.remarks, &asset.url, mode).await {
            Ok(body) => body,
            Err(message) => {
                ks_warn!(AREA, "asset-update {}: failed: {message}", asset.remarks);
                continue;
            }
        };
        // The write and the pending decision share the lifecycle lock, so a start
        // can't come between them and leave the flag wrong either way.
        let _g = serialize.lock().await;
        match apply_asset(platform, &asset.remarks, &body).await {
            Ok(changed) => {
                refreshed.push(asset.remarks.clone());
                if let Some(committed) = mark_updated(
                    platform,
                    state_write,
                    &asset.id,
                    &asset.url,
                    &asset.remarks,
                    now,
                )
                .await
                {
                    lifecycle.reconcile_committed(&committed).await;
                }
                if changed && core_running(platform).await {
                    ks_info!(
                        AREA,
                        "asset-update {}: changed, applies on the next core start",
                        asset.remarks
                    );
                    lifecycle.note_assets_changed().await;
                    restart_pending = true;
                }
            }
            Err(message) => ks_warn!(AREA, "asset-update {}: failed: {message}", asset.remarks),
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

/// Test seam: hold `mark_updated` right after it read the state, so a test can
/// observe that a concurrent edit waits for the state-write lock instead of landing
/// inside the read-modify-write window. Armed only for one asset id; unarmed elsewhere.
#[cfg(test)]
pub(crate) struct MarkUpdatedPause {
    pub asset_id: String,
    pub reached: tokio::sync::oneshot::Sender<()>,
    pub release: tokio::sync::oneshot::Receiver<()>,
}

#[cfg(test)]
pub(crate) static MARK_UPDATED_PAUSE: std::sync::Mutex<Option<MarkUpdatedPause>> =
    std::sync::Mutex::new(None);

/// Serializes the tests that arm [`MARK_UPDATED_PAUSE`]: two armers at once would
/// replace each other's channels, and one would wait for a signal the other holds.
#[cfg(test)]
pub(crate) static MARK_UPDATED_PAUSE_TESTS: tokio::sync::Mutex<()> =
    tokio::sync::Mutex::const_new(());

#[cfg(test)]
async fn pause_after_state_read(asset_id: &str) {
    let pause = {
        let mut armed = MARK_UPDATED_PAUSE.lock().unwrap();
        match armed.as_ref() {
            Some(p) if p.asset_id == asset_id => armed.take(),
            _ => None,
        }
    };
    let Some(pause) = pause else {
        return;
    };
    let _ = pause.reached.send(());
    let _ = pause.release.await;
}

/// Whether an unreadable-state outage still has to be warned about from
/// [`mark_updated`]: one warning per outage, re-armed by a successful read.
static MARK_UPDATED_READ_WARN: crate::state::OutageWarn = crate::state::OutageWarn::new();

pub(crate) async fn mark_updated(
    platform: &dyn Platform,
    state_write: &StateWriteLock,
    asset_id: &str,
    url: &str,
    filename: &str,
    now: i64,
) -> Option<crate::state::CommittedState> {
    let write = state_write.lock().await;
    // The stamp lands at the revision read here; on a stale revision it is
    // re-applied to the newer state (the download already happened).
    for _ in 0..16 {
        let snapshot = match crate::state::try_read_state_snapshot(platform).await {
            Ok(Some(snapshot)) => {
                MARK_UPDATED_READ_WARN.clear();
                snapshot
            }
            Ok(None) => return None,
            Err(e) => {
                // Skip the stamp (never commit over an unreadable document),
                // warned once per outage: this runs again next tick.
                if MARK_UPDATED_READ_WARN.report() {
                    ks_warn!(
                        AREA,
                        "asset-update: could not read state to stamp {asset_id}: {e}"
                    );
                }
                return None;
            }
        };
        #[cfg(test)]
        pause_after_state_read(asset_id).await;
        let crate::state::StateSnapshot {
            revision,
            state: prev,
        } = snapshot;
        // The stamp belongs to the download from `url` into `filename`: match
        // id, URL and filename together (ids need not be unique in a saved
        // state), and stamp only that entry. If the asset was since repointed,
        // stamping would delay the new source's due fetch; unrelated concurrent
        // edits still retry above.
        let _ = prev
            .asset_files
            .iter()
            .find(|a| a.id == asset_id && a.url == url && a.remarks == filename)?;
        let mut next = prev.clone();
        for a in next.asset_files.iter_mut() {
            if a.id == asset_id && a.url == url && a.remarks == filename {
                a.last_updated = Some(now);
            }
        }
        // Same write tail as the intent path: run the write-side chain (invariants)
        // then persist, so the chain stays the one enforcement point across every write.
        match crate::commands::persist_with_chain(platform, &prev, &mut next, &write, revision)
            .await
        {
            Ok(outcome) => {
                return Some(crate::state::CommittedState::from_outcome(
                    &outcome,
                    next,
                    crate::state::CommitOrigin::AssetUpdate,
                ));
            }
            Err(crate::state::StateCommitError::StaleRevision { .. }) => continue,
            Err(crate::state::StateCommitError::PreCommit(e)) => {
                // Without the stamp the asset is fetched again next tick; nothing else says
                // why the conversion is being redone.
                ks_warn!(AREA, "could not record the update of {asset_id}: {e}");
                return None;
            }
        }
    }
    ks_warn!(
        AREA,
        "could not record the update of {asset_id}: state changed concurrently"
    );
    None
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex as StdMutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use kasumi_core::state::{AssetFile, default_app_state};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;
    use crate::state::{read_app_state_or_skip, seed_app_state};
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
        async fn teardown(&self) -> Result<(), String> {
            self.calls.lock().unwrap().push("teardown".into());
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
        async fn reconcile_committed(&self, committed: &crate::state::CommittedState) {
            self.calls
                .lock()
                .unwrap()
                .push(format!("reconciled:{:?}", committed.origin));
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
        seed_app_state(p, &state).await.unwrap();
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
    async fn disabled_setting_is_a_noop() {
        let (p, _d) = TestPlatform::new();
        let mut state = default_app_state();
        state.asset_files = vec![asset("geoip", "http://127.0.0.1:1/", None)];
        state.settings.asset_auto_update = false;
        seed_app_state(&p, &state).await.unwrap();

        let lc = RecordingLifecycle::new();
        let mut last = HashMap::new();
        tick(
            &p,
            &lc,
            &Mutex::new(()),
            &StateWriteLock::new(),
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
            &StateWriteLock::new(),
            &mut last,
            &|_| {},
        )
        .await;

        let after = read_app_state_or_skip(&p).await.unwrap();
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
        tick(
            &p,
            &lc,
            &Mutex::new(()),
            &StateWriteLock::new(),
            &mut last,
            &|e| seen.lock().unwrap().push(e),
        )
        .await;

        // The file landed and was converted.
        let on_disk = tokio::fs::read(p.paths().dat_dir.join("geoip.dat"))
            .await
            .unwrap();
        assert_eq!(on_disk, b"geo-v1");
        assert_eq!(p.converted(), vec!["geoip.dat".to_string()]);
        // First download of a file that wasn't there is a change; the running core
        // keeps its connections and picks the data up on its next start.
        assert_eq!(
            lc.calls(),
            vec![
                "reconciled:AssetUpdate".to_string(),
                "assets-changed".to_string()
            ]
        );
        let after = read_app_state_or_skip(&p).await.unwrap();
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
        tick(
            &p,
            &lc,
            &Mutex::new(()),
            &StateWriteLock::new(),
            &mut last,
            &|e| seen.lock().unwrap().push(e),
        )
        .await;

        // Re-fetching identical data must not churn the user's connection: the stamp
        // reconciles, but no asset restart is marked pending.
        assert_eq!(lc.calls(), vec!["reconciled:AssetUpdate".to_string()]);
        let after = read_app_state_or_skip(&p).await.unwrap();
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
        let state_write = StateWriteLock::new();
        tick(&p, &lc, &Mutex::new(()), &state_write, &mut last, &|_| {}).await;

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
            read_app_state_or_skip(&p).await.unwrap().asset_files[0]
                .last_updated
                .is_none()
        );
        assert!(lc.calls().is_empty());

        // Second pass, conversion healthy: the content still reads as changed, so the
        // restart is marked rather than the core left on the stale rule-sets for good.
        p.fail_conversions(false);
        last.clear();
        tick(&p, &lc, &Mutex::new(()), &state_write, &mut last, &|_| {}).await;

        let on_disk = tokio::fs::read(p.paths().dat_dir.join("geoip.dat"))
            .await
            .unwrap();
        assert_eq!(on_disk, b"geo-v1");
        assert_eq!(
            lc.calls(),
            vec![
                "reconciled:AssetUpdate".to_string(),
                "assets-changed".to_string()
            ]
        );
        assert!(
            read_app_state_or_skip(&p).await.unwrap().asset_files[0]
                .last_updated
                .is_some()
        );
    }

    #[tokio::test]
    async fn mark_updated_reapplies_the_stamp_onto_a_newer_generation() {
        let _seam = MARK_UPDATED_PAUSE_TESTS.lock().await;
        let (p, _d) = TestPlatform::new();
        let p = std::sync::Arc::new(p);
        let mut state = default_app_state();
        state.asset_files = vec![asset("pause-geoip", "", None)];
        seed_app_state(&*p, &state).await.unwrap();

        let (reached, reached_rx) = tokio::sync::oneshot::channel();
        let (release, release_rx) = tokio::sync::oneshot::channel();
        *MARK_UPDATED_PAUSE.lock().unwrap() = Some(MarkUpdatedPause {
            asset_id: "pause-geoip".into(),
            reached,
            release: release_rx,
        });

        let stamping = {
            let p = p.clone();
            tokio::spawn(async move {
                mark_updated(
                    &*p,
                    &StateWriteLock::new(),
                    "pause-geoip",
                    "",
                    "pause-geoip.dat",
                    4242,
                )
                .await
            })
        };
        tokio::time::timeout(std::time::Duration::from_secs(5), reached_rx)
            .await
            .expect("mark_updated reaches the seam")
            .unwrap();

        // Another process commits a disjoint edit in the read-write window:
        // the stamp must re-apply onto the newer generation, not overwrite it.
        {
            let sibling = p.sibling();
            let lock = StateWriteLock::new();
            let write = lock.lock().await;
            let snapshot = crate::state::try_read_state_snapshot(&sibling)
                .await
                .unwrap()
                .unwrap();
            let mut edited = snapshot.state.clone();
            edited.settings.app_log_level = Some(kasumi_core::state::LogLevel::Debug);
            crate::state::StateStore::commit_if_revision(
                &sibling,
                &edited,
                &write,
                snapshot.revision,
            )
            .await
            .unwrap();
        }
        drop(release);
        stamping.await.unwrap();

        let after = read_app_state_or_skip(&*p).await.unwrap();
        assert_eq!(after.asset_files[0].last_updated, Some(4242));
        assert_eq!(
            after.settings.app_log_level,
            Some(kasumi_core::state::LogLevel::Debug),
            "the concurrent edit survives the stamp"
        );
    }

    #[tokio::test]
    async fn mark_updated_skips_an_unreadable_state_without_writing() {
        let (p, _d) = TestPlatform::new();
        let mut state = default_app_state();
        state.asset_files = vec![asset("unreadable-stamp-asset", "", None)];
        seed_app_state(&p, &state).await.unwrap();
        crate::fs::write_text(&p, &p.paths().app_state, "{ not json")
            .await
            .unwrap();
        let corrupt = std::fs::read(p.paths().app_state.clone()).unwrap();

        // The skip policy: no stamp, and the damaged bytes stay untouched —
        // a later tick re-reads and warns once per outage instead of paving.
        mark_updated(
            &p,
            &StateWriteLock::new(),
            "unreadable-stamp-asset",
            "",
            "unreadable-stamp-asset.dat",
            4242,
        )
        .await;
        mark_updated(
            &p,
            &StateWriteLock::new(),
            "unreadable-stamp-asset",
            "",
            "unreadable-stamp-asset.dat",
            4243,
        )
        .await;
        assert_eq!(std::fs::read(p.paths().app_state.clone()).unwrap(), corrupt);

        // Readable again: the next stamp lands normally.
        std::fs::remove_file(p.paths().app_state.clone()).unwrap();
        seed_app_state(&p, &state).await.unwrap();
        mark_updated(
            &p,
            &StateWriteLock::new(),
            "unreadable-stamp-asset",
            "",
            "unreadable-stamp-asset.dat",
            4244,
        )
        .await;
        let after = read_app_state_or_skip(&p).await.unwrap();
        assert_eq!(after.asset_files[0].last_updated, Some(4244));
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
        seed_app_state(&p, &state).await.unwrap();

        let lc = RecordingLifecycle::new();
        let mut last = HashMap::new();
        tick(
            &p,
            &lc,
            &Mutex::new(()),
            &StateWriteLock::new(),
            &mut last,
            &|_| {},
        )
        .await;

        // The floor keeps a freshly-stamped asset out of this pass entirely.
        assert_eq!(server.hits(), 0);
        assert!(last.is_empty());
    }

    #[tokio::test]
    async fn apply_asset_preserves_existing_dat_and_leaves_no_temp_on_write_or_sync_dir_failure() {
        use std::io::ErrorKind;

        let (p, _d) = TestPlatform::new();
        let dat_path = p.paths().dat_dir.join("geoip.dat");
        tokio::fs::write(&dat_path, b"geo-v0").await.unwrap();

        p.fail_write(Some(ErrorKind::StorageFull));
        let err = apply_asset(&p, "geoip.dat", b"geo-v1").await.unwrap_err();
        assert!(!err.is_empty());
        p.fail_write(None);
        assert_eq!(tokio::fs::read(&dat_path).await.unwrap(), b"geo-v0");
        assert!(p.converted().is_empty());

        // Injected sync_dir failure after rename: the new bytes are installed and
        // conversion runs, so a same-body retry reports unchanged and the caller
        // marks the running core stale.
        p.fail_sync_dir(Some(ErrorKind::PermissionDenied));
        let changed = apply_asset(&p, "geoip.dat", b"geo-v1").await.unwrap();
        assert!(changed);
        p.fail_sync_dir(None);
        assert_eq!(tokio::fs::read(&dat_path).await.unwrap(), b"geo-v1");
        assert_eq!(p.converted(), vec!["geoip.dat"]);

        // If conversion fails after an installed rename, rollback restores the previous bytes.
        tokio::fs::write(&dat_path, b"geo-v0").await.unwrap();
        p.fail_sync_dir(Some(ErrorKind::PermissionDenied));
        p.fail_conversions(true);
        let err = apply_asset(&p, "geoip.dat", b"geo-v2").await.unwrap_err();
        assert!(!err.is_empty());
        p.fail_sync_dir(None);
        p.fail_conversions(false);
        assert_eq!(tokio::fs::read(&dat_path).await.unwrap(), b"geo-v0");

        let leftovers: Vec<_> = std::fs::read_dir(&p.paths().dat_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains("tmp"))
            .collect();
        assert!(leftovers.is_empty(), "leftover temp files: {leftovers:?}");
    }

    #[tokio::test]
    async fn apply_asset_rollback_handles_remove_failure_without_panicking() {
        use std::io::ErrorKind;

        let (p, _d) = TestPlatform::new();
        p.fail_conversions(true);
        p.fail_remove(Some(ErrorKind::PermissionDenied));
        let err = apply_asset(&p, "geoip.dat", b"geo-v1").await.unwrap_err();
        assert!(err.contains("convert_asset failed"), "{err}");
    }
}
