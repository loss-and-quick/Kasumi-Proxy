//! `sub-meta.json`: the provider meta each subscription carries between fetches,
//! keyed by subscription id. Kept out of `AppState` and backups; a lost entry only
//! makes the next fetch an import.

use std::collections::BTreeMap;

use kasumi_core::sub_ingest::StoredSubMeta;

use crate::fsjson::{try_read_json, write_json_atomic};
use crate::platform::Platform;

/// Every stored entry. A missing file reads as empty; a corrupt/unreadable file is
/// reported so callers do not overwrite it and drop the stored provider metadata.
pub async fn read_all(platform: &dyn Platform) -> Result<BTreeMap<String, StoredSubMeta>, String> {
    try_read_json(platform, platform.paths().sub_meta())
        .await
        .map(|v| v.unwrap_or_default())
        .map_err(|e| e.to_string())
}

/// Write one entry (`None` = remove) and drop entries whose sub id is no longer live.
pub(crate) async fn write_entry(
    platform: &dyn Platform,
    sub_id: &str,
    entry: Option<StoredSubMeta>,
    live_ids: &[&str],
    _write: &crate::state::StateWriteGuard<'_>,
) -> std::io::Result<()> {
    let mut all = read_all(platform)
        .await
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    match entry {
        Some(e) => all.insert(sub_id.to_owned(), e),
        None => all.remove(sub_id),
    };
    all.retain(|id, _| live_ids.contains(&id.as_str()));
    write_json_atomic(platform, platform.paths().sub_meta(), &all).await
}

/// Seeds a sub-meta entry for tests.
#[cfg(test)]
pub(crate) async fn seed_entry(
    platform: &dyn Platform,
    sub_id: &str,
    entry: Option<StoredSubMeta>,
    live_ids: &[&str],
) -> std::io::Result<()> {
    let lock = crate::state::StateWriteLock::new();
    let write = lock.lock().await;
    write_entry(platform, sub_id, entry, live_ids, &write).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TestPlatform;

    #[tokio::test]
    async fn corrupt_sub_meta_is_not_overwritten() {
        let (p, _d) = TestPlatform::new();
        tokio::fs::write(p.paths().sub_meta(), b"{not json")
            .await
            .unwrap();

        let err = read_all(&p).await.unwrap_err();
        assert!(err.contains("sub-meta.json"), "{err}");

        let lock = crate::state::StateWriteLock::new();
        let write = lock.lock().await;
        let e = write_entry(&p, "s1", Some(StoredSubMeta::default()), &["s1"], &write)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::InvalidData);

        let raw = tokio::fs::read_to_string(p.paths().sub_meta())
            .await
            .unwrap();
        assert_eq!(raw, "{not json");
    }
}
