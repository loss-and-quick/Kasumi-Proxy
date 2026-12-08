//! Atomic JSON read/write routed through [`Platform`]: write to a temp sibling,
//! flush + `sync_all`, rename over the target, and `sync_dir` on the parent so a
//! crash mid-write never leaves a half-written `app-state.json`/`profiles.json`.
//!
//! Raw OS implementations live in [`os`] for [`Platform`]'s default methods and
//! OS-level shell helpers.

use std::path::Path;

use kasumi_core::data_path_state::DataPathState;
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::platform::Platform;

use crate::targets::STATE as AREA;

/// Raw OS atomic JSON/byte helpers backing [`Platform::write_file_atomic`] and
/// OS-level helpers outside the backend orchestration seam.
pub mod os {
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    use kasumi_core::data_path_state::DataPathState;
    use serde::Serialize;
    use serde::de::DeserializeOwned;
    use tokio::io::AsyncWriteExt;

    use super::AREA;

    static NEXT_TMP_ID: AtomicU64 = AtomicU64::new(0);

    fn temp_sibling(path: &Path) -> PathBuf {
        let seq = NEXT_TMP_ID.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy())
            .unwrap_or_default();
        let tmp_name = format!(".{name}.tmp.{pid}.{seq}");
        match path.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent.join(tmp_name),
            _ => PathBuf::from(tmp_name),
        }
    }

    /// Write `data` into a temp sibling and flush + `sync_all`, returning the temp
    /// path without renaming it into place. The caller commits it with
    /// [`commit_staged_file`] or removes it on failure.
    pub(crate) async fn stage_bytes_atomic(path: &Path, data: &[u8]) -> std::io::Result<PathBuf> {
        stage_bytes_atomic_with(path, data, || Ok(())).await
    }

    pub(crate) async fn stage_bytes_atomic_with<F>(
        path: &Path,
        data: &[u8],
        inject_write_err: F,
    ) -> std::io::Result<PathBuf>
    where
        F: FnOnce() -> std::io::Result<()>,
    {
        if path.file_name().is_none() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("invalid atomic write target: {}", path.display()),
            ));
        }
        let tmp = temp_sibling(path);
        let write_res: std::io::Result<()> = async {
            let mut file = match tokio::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp)
                .await
            {
                Ok(f) => f,
                Err(e) => {
                    inject_write_err()?;
                    return Err(e);
                }
            };
            inject_write_err()?;
            file.write_all(data).await?;
            file.flush().await?;
            file.sync_all().await?;
            Ok(())
        }
        .await;
        if let Err(e) = write_res {
            let _ = tokio::fs::remove_file(&tmp).await;
            return Err(e);
        }
        Ok(tmp)
    }

    /// Rename a staged temp file into place, removing the temp on failure.
    pub(crate) async fn commit_staged_file(tmp: &Path, path: &Path) -> std::io::Result<()> {
        if let Err(e) = tokio::fs::rename(tmp, path).await {
            let _ = tokio::fs::remove_file(tmp).await;
            return Err(e);
        }
        Ok(())
    }

    /// Stage `data` into a temp sibling, flush + `sync_all`, and rename over `path`,
    /// cleaning up the temp file on any failure. `inject_write_err` lets tests
    /// simulate mid-write failures after the temp file is created.
    pub(crate) async fn write_bytes_atomic_stage_with<F>(
        path: &Path,
        data: &[u8],
        inject_write_err: F,
    ) -> std::io::Result<()>
    where
        F: FnOnce() -> std::io::Result<()>,
    {
        let tmp = stage_bytes_atomic_with(path, data, inject_write_err).await?;
        commit_staged_file(&tmp, path).await
    }

    pub(crate) async fn write_bytes_atomic_stage(path: &Path, data: &[u8]) -> std::io::Result<()> {
        write_bytes_atomic_stage_with(path, data, || Ok(())).await
    }

    /// Atomic write of raw bytes (temp sibling, flush + `sync_all`, rename, `sync_dir`).
    pub async fn write_bytes_atomic(path: impl AsRef<Path>, data: &[u8]) -> std::io::Result<()> {
        let path = path.as_ref();
        write_bytes_atomic_stage(path, data).await?;
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            crate::fs::os::sync_dir(parent).await?;
        }
        Ok(())
    }

    /// Write `data` atomically.
    pub async fn write_text_atomic(path: impl AsRef<Path>, data: &str) -> std::io::Result<()> {
        write_bytes_atomic(path, data.as_bytes()).await
    }

    /// Serialize `value` and write it atomically.
    pub async fn write_json_atomic(
        path: impl AsRef<Path>,
        value: &impl Serialize,
    ) -> std::io::Result<()> {
        let data = serde_json::to_string(value)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        write_text_atomic(path, &data).await
    }

    /// Parse `path` into `T`, or `None` if it's missing or not valid JSON for `T`.
    pub async fn read_json<T: DeserializeOwned>(path: impl AsRef<Path>) -> Option<T> {
        let path = path.as_ref();
        let bytes = match crate::fs::os::read_file(path).await {
            Ok(Some(bytes)) => bytes,
            Ok(None) => return None,
            Err(e) => {
                kasumi_log::ks_debug!(AREA, "cannot read {}: {e}", path.display());
                return None;
            }
        };
        match serde_json::from_slice(&bytes) {
            Ok(value) => Some(value),
            Err(e) => {
                kasumi_log::ks_warn!(AREA, "{} is not valid JSON: {e}", path.display());
                None
            }
        }
    }

    /// Read the persisted [`DataPathState`], or `None` when missing, corrupt or unknown.
    pub async fn read_data_path_state(path: impl AsRef<Path>) -> Option<DataPathState> {
        let path = path.as_ref();
        let bytes = match crate::fs::os::read_file(path).await {
            Ok(Some(bytes)) => bytes,
            Ok(None) => return None,
            Err(e) => {
                kasumi_log::ks_debug!(AREA, "cannot read {}: {e}", path.display());
                return None;
            }
        };
        match DataPathState::from_json(&bytes) {
            Some(state) => Some(state),
            None => {
                kasumi_log::ks_warn!(
                    AREA,
                    "{} is not a data-path state this build recognises",
                    path.display()
                );
                None
            }
        }
    }

    /// Write the [`DataPathState`] atomically.
    pub async fn write_data_path_state(
        path: impl AsRef<Path>,
        state: &DataPathState,
    ) -> std::io::Result<()> {
        write_text_atomic(path, &state.to_json()).await
    }

    /// Write the [`DataPathState`] atomically, logging instead of discarding a
    /// failure. Used where a failed write must not abort the surrounding
    /// operation (teardown, post-spawn bookkeeping, failure marking).
    pub async fn write_data_path_state_logged(path: impl AsRef<Path>, state: &DataPathState) {
        let path = path.as_ref();
        if let Err(e) = write_data_path_state(path, state).await {
            kasumi_log::ks_warn!(
                AREA,
                "failed to write data-path state {}: {e}",
                path.display()
            );
        }
    }

    /// Mark the recorded data path failed, preserving the engine/tun selection so
    /// teardown can still reap the helper. A write failure is logged because the
    /// failure marker is best-effort bookkeeping, not a reason to abort teardown.
    pub async fn mark_data_path_failed(path: impl AsRef<Path>, reason: &str) {
        let path = path.as_ref();
        let mut state = read_data_path_state(path).await.unwrap_or_default();
        state.mark_failed(reason);
        write_data_path_state_logged(path, &state).await;
    }

    /// Mark the data path failed and return the reason as an error.
    pub async fn fail_data_path(path: impl AsRef<Path>, reason: &str) -> anyhow::Result<()> {
        let path = path.as_ref();
        mark_data_path_failed(path, reason).await;
        anyhow::bail!("{reason}")
    }
}

/// Read the persisted [`DataPathState`], or `None` when it is missing, corrupt or of
/// another version — all of which mean "no data-path known". A file that exists and
/// is none of those is recorded: "no data path known" is what makes the service
/// start a second one.
pub async fn read_data_path_state(
    platform: &dyn Platform,
    path: impl AsRef<Path>,
) -> Option<DataPathState> {
    let path = path.as_ref();
    let bytes = match platform.read_file(path).await {
        Ok(Some(bytes)) => bytes,
        Ok(None) => return None,
        Err(e) => {
            kasumi_log::ks_debug!(AREA, "cannot read {}: {e}", path.display());
            return None;
        }
    };
    match DataPathState::from_json(&bytes) {
        Some(state) => Some(state),
        None => {
            kasumi_log::ks_warn!(
                AREA,
                "{} is not a data-path state this build recognises",
                path.display()
            );
            None
        }
    }
}

/// Write the [`DataPathState`] atomically. The document lives in the run dir and is
/// written by the privileged owner, so a rename-based write is fine (the ownership
/// sweep re-chowns it after every start/stop request).
pub async fn write_data_path_state(
    platform: &dyn Platform,
    path: impl AsRef<Path>,
    state: &DataPathState,
) -> std::io::Result<()> {
    write_text_atomic(platform, path, &state.to_json()).await
}

/// Write the [`DataPathState`] atomically, logging instead of discarding a
/// failure. Used where a failed write must not abort the surrounding
/// operation (teardown, post-spawn bookkeeping, failure marking).
pub async fn write_data_path_state_logged(
    platform: &dyn Platform,
    path: impl AsRef<Path>,
    state: &DataPathState,
) {
    let path = path.as_ref();
    if let Err(e) = write_data_path_state(platform, path, state).await {
        kasumi_log::ks_warn!(
            AREA,
            "failed to write data-path state {}: {e}",
            path.display()
        );
    }
}

/// Mark the recorded data path failed, preserving the engine/tun selection so
/// teardown can still reap the helper. A write failure is logged because the
/// failure marker is best-effort bookkeeping, not a reason to abort teardown.
pub async fn mark_data_path_failed(platform: &dyn Platform, path: impl AsRef<Path>, reason: &str) {
    let path = path.as_ref();
    let mut state = read_data_path_state(platform, path)
        .await
        .unwrap_or_default();
    state.mark_failed(reason);
    write_data_path_state_logged(platform, path, &state).await;
}

/// Mark the data path failed and return the reason as an error.
pub async fn fail_data_path(
    platform: &dyn Platform,
    path: impl AsRef<Path>,
    reason: &str,
) -> anyhow::Result<()> {
    let path = path.as_ref();
    mark_data_path_failed(platform, path, reason).await;
    anyhow::bail!("{reason}")
}

/// Parse `path` into `T`, distinguishing a missing file (`Ok(None)`) from an I/O
/// or JSON parse failure (`Err`).
pub async fn try_read_json<T: DeserializeOwned>(
    platform: &dyn Platform,
    path: impl AsRef<Path>,
) -> Result<Option<T>, String> {
    let path = path.as_ref();
    let Some(bytes) = platform
        .read_file(path)
        .await
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?
    else {
        return Ok(None);
    };
    serde_json::from_slice(&bytes)
        .map(Some)
        .map_err(|e| format!("{} is not valid JSON: {e}", path.display()))
}

/// Parse `path` into `T`, or `None` if it's missing or not valid JSON for `T`. A
/// corrupt document is reported: every caller reads `None` as "nothing stored yet",
/// which for app-state means the app behaves like a fresh install.
pub async fn read_json<T: DeserializeOwned>(
    platform: &dyn Platform,
    path: impl AsRef<Path>,
) -> Option<T> {
    let path = path.as_ref();
    let bytes = match platform.read_file(path).await {
        Ok(Some(bytes)) => bytes,
        Ok(None) => return None,
        Err(e) => {
            kasumi_log::ks_debug!(AREA, "cannot read {}: {e}", path.display());
            return None;
        }
    };
    match serde_json::from_slice(&bytes) {
        Ok(value) => Some(value),
        Err(e) => {
            kasumi_log::ks_warn!(AREA, "{} is not valid JSON: {e}", path.display());
            None
        }
    }
}

/// Serialize `value` and write it atomically.
pub async fn write_json_atomic(
    platform: &dyn Platform,
    path: impl AsRef<Path>,
    value: &impl Serialize,
) -> std::io::Result<()> {
    let data = serde_json::to_string(value)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    write_text_atomic(platform, path, &data).await
}

/// Write `data` atomically (temp file + rename).
pub async fn write_text_atomic(
    platform: &dyn Platform,
    path: impl AsRef<Path>,
    data: &str,
) -> std::io::Result<()> {
    write_bytes_atomic(platform, path, data.as_bytes()).await
}

/// Atomic write of raw bytes (downloaded assets aren't text).
pub async fn write_bytes_atomic(
    platform: &dyn Platform,
    path: impl AsRef<Path>,
    data: &[u8],
) -> std::io::Result<()> {
    platform.write_file_atomic(path.as_ref(), data).await
}

#[cfg(test)]
mod tests {
    use std::io::ErrorKind;

    use super::*;
    use crate::testutil::TestPlatform;

    #[tokio::test]
    async fn read_missing_or_garbage_is_none() {
        let (platform, dir) = TestPlatform::new();
        assert!(
            read_json::<serde_json::Value>(&platform, "/no/such/json")
                .await
                .is_none()
        );
        let p = dir.path().join("bad.json");
        write_text_atomic(&platform, &p, "{ not json")
            .await
            .unwrap();
        assert!(
            read_json::<serde_json::Value>(&platform, &p)
                .await
                .is_none()
        );
    }

    #[tokio::test]
    async fn write_json_then_read_roundtrips() {
        let (platform, dir) = TestPlatform::new();
        let p = dir.path().join("state.json");
        let value = serde_json::json!({ "a": 1, "b": ["x", "y"] });
        write_json_atomic(&platform, &p, &value).await.unwrap();
        let back: serde_json::Value = read_json(&platform, &p).await.unwrap();
        assert_eq!(back, value);
        // No temp file is left behind after a successful rename.
        let leftovers: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains("tmp"))
            .collect();
        assert!(leftovers.is_empty());
    }

    #[tokio::test]
    async fn try_read_json_propagates_permission_denied_instead_of_none() {
        let (platform, dir) = TestPlatform::new();
        let p = dir.path().join("state.json");
        write_json_atomic(&platform, &p, &serde_json::json!({ "ok": true }))
            .await
            .unwrap();

        platform.fail_read(Some(ErrorKind::PermissionDenied));
        let err = try_read_json::<serde_json::Value>(&platform, &p)
            .await
            .unwrap_err();
        assert!(err.contains("cannot read"), "{err}");
    }

    #[tokio::test]
    async fn write_bytes_atomic_cleans_temp_and_preserves_target_on_failures() {
        let (platform, dir) = TestPlatform::new();
        let p = dir.path().join("asset.bin");
        write_bytes_atomic(&platform, &p, b"live-v1").await.unwrap();

        // Injected write failure (ENOSPC) leaves live file intact and cleans temp sibling.
        platform.fail_write(Some(ErrorKind::StorageFull));
        let err = write_bytes_atomic(&platform, &p, b"partial-v2")
            .await
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::StorageFull);
        platform.fail_write(None);
        assert_eq!(std::fs::read(&p).unwrap(), b"live-v1");
        let leftovers: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains("tmp"))
            .collect();
        assert!(leftovers.is_empty(), "leftover temp files: {leftovers:?}");

        // Injected sync_dir failure after rename propagates cleanly, installs the new
        // bytes, and leaves no temp sibling.
        platform.fail_sync_dir(Some(ErrorKind::Other));
        let err = write_bytes_atomic(&platform, &p, b"live-v2")
            .await
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Other);
        assert_eq!(std::fs::read(&p).unwrap(), b"live-v2");
        let leftovers: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains("tmp"))
            .collect();
        assert!(leftovers.is_empty(), "leftover temp files: {leftovers:?}");
    }
}
