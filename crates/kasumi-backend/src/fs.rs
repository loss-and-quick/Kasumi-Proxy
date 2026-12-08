//! Filesystem helpers routed through [`Platform`]. JSON-specific atomic helpers
//! live in [`crate::fsjson`].
//!
//! Raw `tokio::fs` implementations live in [`os`] for [`Platform`]'s default
//! methods, [`crate::proc`] (pidfiles), [`crate::net`] (`/proc/net/tcp`), and
//! OS-level shell helpers.
//!
//! Reads (`read_bytes`, `read_text`) return `None` rather than erroring on a
//! missing/unreadable file because the backend treats absent state, pidfiles,
//! assets and logs as the empty case.

use std::io::ErrorKind;
use std::path::Path;

use kasumi_log::ks_debug;

use crate::platform::{FileMeta, Platform};

use crate::targets::STATE as AREA;

/// Raw OS filesystem primitives backing [`Platform`]'s default methods and
/// OS-level helpers outside the backend orchestration seam.
pub mod os {
    use std::io::ErrorKind;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    use kasumi_log::ks_debug;

    use super::AREA;
    use tokio::fs;
    use tokio::io::AsyncWriteExt;

    use crate::platform::FileMeta;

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

    /// Read `path` as raw bytes, returning `Ok(None)` on `NotFound` and `Err` on
    /// other I/O errors.
    pub async fn read_file(path: impl AsRef<Path>) -> std::io::Result<Option<Vec<u8>>> {
        match fs::read(path).await {
            Ok(bytes) => Ok(Some(bytes)),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Overwrite `path` with `bytes`.
    pub async fn write_file(path: impl AsRef<Path>, bytes: &[u8]) -> std::io::Result<()> {
        fs::write(path, bytes).await
    }

    /// Rename or move `from` to `to`.
    pub async fn rename_file(from: impl AsRef<Path>, to: impl AsRef<Path>) -> std::io::Result<()> {
        fs::rename(from, to).await
    }

    /// Remove `path`, propagating errors including `NotFound`.
    pub async fn remove_file(path: impl AsRef<Path>) -> std::io::Result<()> {
        fs::remove_file(path).await
    }

    /// Flush directory entries for `dir` on Unix.
    #[cfg(unix)]
    pub async fn sync_dir(dir: impl AsRef<Path>) -> std::io::Result<()> {
        let dir = dir.as_ref().to_path_buf();
        tokio::task::spawn_blocking(move || {
            let f = std::fs::File::open(&dir)?;
            f.sync_all()
        })
        .await
        .map_err(std::io::Error::other)?
    }

    /// Directory sync is a no-op on Windows (opening a directory handle for
    /// `FlushFileBuffers` requires backup semantics/privileges).
    #[cfg(not(unix))]
    pub async fn sync_dir(_dir: impl AsRef<Path>) -> std::io::Result<()> {
        Ok(())
    }

    /// List entry names directly under `dir`.
    pub async fn list_dir(dir: impl AsRef<Path>) -> std::io::Result<Vec<String>> {
        let mut rd = fs::read_dir(dir).await?;
        let mut names = Vec::new();
        while let Some(e) = rd.next_entry().await? {
            names.push(e.file_name().to_string_lossy().into_owned());
        }
        Ok(names)
    }

    /// Recursively create `dir` and any missing parent directories.
    pub async fn create_dir_all(dir: impl AsRef<Path>) -> std::io::Result<()> {
        fs::create_dir_all(dir).await
    }

    /// Recursively remove `dir` and all of its contents.
    pub async fn remove_dir_all(dir: impl AsRef<Path>) -> std::io::Result<()> {
        fs::remove_dir_all(dir).await
    }

    /// Query metadata for `path`, returning `Ok(None)` on `NotFound`.
    pub async fn file_metadata(path: impl AsRef<Path>) -> std::io::Result<Option<FileMeta>> {
        match fs::metadata(path).await {
            Ok(m) => {
                let modified_secs = m
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                Ok(Some(FileMeta {
                    len: m.len(),
                    modified_secs,
                }))
            }
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// File contents as text, or `None` if it can't be read (missing, no permission).
    pub async fn read_text(path: impl AsRef<Path>) -> Option<String> {
        let path = path.as_ref();
        match read_file(path).await {
            Ok(Some(bytes)) => Some(String::from_utf8_lossy(&bytes).into_owned()),
            Ok(None) => None,
            Err(e) => {
                ks_debug!(AREA, "cannot read {}: {e}", path.display());
                None
            }
        }
    }

    /// Overwrite `path` with `data`.
    pub async fn write_text(path: impl AsRef<Path>, data: &str) -> std::io::Result<()> {
        write_file(path, data.as_bytes()).await
    }

    /// Whether anything exists at `path`.
    pub async fn exists(path: impl AsRef<Path>) -> bool {
        matches!(file_metadata(path).await, Ok(Some(_)))
    }

    /// Remove `path`, treating a missing file as `Ok(())` and propagating other errors.
    pub async fn try_remove_file(path: impl AsRef<Path>) -> std::io::Result<()> {
        match remove_file(path).await {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// Create `path` with `bytes` only if it does not already exist.
    ///
    /// Returns `Ok(true)` when this call created the file, `Ok(false)` when another
    /// writer won the race. The write is staged in a temp sibling, flushed and
    /// synced before it is linked into place so a reader never observes a partial file.
    pub async fn write_file_if_absent(path: &Path, bytes: &[u8]) -> std::io::Result<bool> {
        if path.file_name().is_none() {
            return Err(std::io::Error::new(
                ErrorKind::InvalidInput,
                format!("invalid create-if-absent target: {}", path.display()),
            ));
        }
        let tmp = temp_sibling(path);
        let mut file = tokio::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .await?;
        let write_res: std::io::Result<()> = async {
            file.write_all(bytes).await?;
            file.flush().await?;
            file.sync_all().await?;
            Ok(())
        }
        .await;
        if let Err(e) = write_res {
            let _ = tokio::fs::remove_file(&tmp).await;
            return Err(e);
        }

        match tokio::fs::hard_link(&tmp, path).await {
            Ok(()) => {
                let _ = tokio::fs::remove_file(&tmp).await;
                if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
                    sync_dir(parent).await?;
                }
                Ok(true)
            }
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                let _ = tokio::fs::remove_file(&tmp).await;
                Ok(false)
            }
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::Unsupported | ErrorKind::PermissionDenied
                ) =>
            {
                let _ = tokio::fs::remove_file(&tmp).await;
                // Cross-process publication lock: rename() replaces an existing
                // destination on POSIX, so without coordination two processes can
                // both publish and each return Ok(true) with different content.
                let lock_path = path.with_extension("publish-lock");
                let _lock = lock_file_exclusive(&lock_path).await?.ok_or_else(|| {
                    std::io::Error::new(
                        ErrorKind::NotFound,
                        "parent directory missing for publish lock",
                    )
                })?;
                if path.exists() {
                    return Ok(false);
                }
                let unique = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_nanos();
                let tmp2 = path.with_extension(format!("tmp.{unique}"));
                let mut file = tokio::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&tmp2)
                    .await?;
                let write_res: std::io::Result<()> = async {
                    file.write_all(bytes).await?;
                    file.flush().await?;
                    file.sync_all().await?;
                    Ok(())
                }
                .await;
                if let Err(err) = write_res {
                    let _ = tokio::fs::remove_file(&tmp2).await;
                    return Err(err);
                }
                if path.exists() {
                    let _ = tokio::fs::remove_file(&tmp2).await;
                    return Ok(false);
                }
                match tokio::fs::rename(&tmp2, path).await {
                    Ok(()) => {
                        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
                            sync_dir(parent).await?;
                        }
                        Ok(true)
                    }
                    Err(err) => {
                        let _ = tokio::fs::remove_file(&tmp2).await;
                        if path.exists() {
                            return Ok(false);
                        }
                        Err(err)
                    }
                }
            }
            Err(e) => {
                let _ = tokio::fs::remove_file(&tmp).await;
                Err(e)
            }
        }
    }

    /// Lock `path` for shared (read) cross-process access.
    ///
    /// Returns `Ok(None)` when the lock file does not exist, so reads never create
    /// files or directories.
    pub async fn lock_file_shared(
        path: &Path,
    ) -> std::io::Result<Option<crate::platform::StateFileLock>> {
        let path = path.to_path_buf();
        tokio::task::spawn_blocking(move || {
            let file = match std::fs::OpenOptions::new().read(true).open(&path) {
                Ok(f) => f,
                Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
                Err(e) => return Err(e),
            };
            file.lock_shared()?;
            Ok(Some(crate::platform::StateFileLock(file)))
        })
        .await
        .map_err(std::io::Error::other)?
    }

    /// Lock `path` for exclusive (write) cross-process access.
    ///
    /// Returns `Ok(None)` when the parent directory does not exist, so callers can
    /// proceed and let the real write surface the missing-directory error.
    pub async fn lock_file_exclusive(
        path: &Path,
    ) -> std::io::Result<Option<crate::platform::StateFileLock>> {
        let path = path.to_path_buf();
        tokio::task::spawn_blocking(move || {
            let file = match std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(&path)
            {
                Ok(f) => f,
                Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
                Err(e) => return Err(e),
            };
            file.lock()?;
            Ok(Some(crate::platform::StateFileLock(file)))
        })
        .await
        .map_err(std::io::Error::other)?
    }
}

/// File contents as raw bytes, or `None` if it can't be read (missing, no permission).
/// A file that exists and cannot be read is not the empty case, so it is recorded:
/// everything downstream treats `None` as "nothing stored here".
pub async fn read_bytes(platform: &dyn Platform, path: impl AsRef<Path>) -> Option<Vec<u8>> {
    let path = path.as_ref();
    match platform.read_file(path).await {
        Ok(bytes) => bytes,
        Err(e) => {
            ks_debug!(AREA, "cannot read {}: {e}", path.display());
            None
        }
    }
}

/// File contents as text, or `None` if it can't be read (missing, no permission).
/// A file that exists and cannot be read is not the empty case, so it is recorded:
/// everything downstream treats `None` as "nothing stored here".
pub async fn read_text(platform: &dyn Platform, path: impl AsRef<Path>) -> Option<String> {
    read_bytes(platform, path)
        .await
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
}

/// Overwrite `path` with `data`.
pub async fn write_text(
    platform: &dyn Platform,
    path: impl AsRef<Path>,
    data: &str,
) -> std::io::Result<()> {
    platform.write_file(path.as_ref(), data.as_bytes()).await
}

/// Query filesystem metadata for `path`, returning `Ok(None)` when missing.
pub async fn metadata(
    platform: &dyn Platform,
    path: impl AsRef<Path>,
) -> std::io::Result<Option<FileMeta>> {
    platform.file_metadata(path.as_ref()).await
}

/// Whether anything exists at `path`.
pub async fn exists(platform: &dyn Platform, path: impl AsRef<Path>) -> bool {
    let path = path.as_ref();
    match platform.file_metadata(path).await {
        Ok(Some(_)) => true,
        Ok(None) => false,
        Err(e) => {
            ks_debug!(AREA, "cannot stat {}: {e}", path.display());
            false
        }
    }
}

/// Recursively create `path` and all of its missing parent components.
pub async fn create_dir_all(
    platform: &dyn Platform,
    path: impl AsRef<Path>,
) -> std::io::Result<()> {
    platform.create_dir_all(path.as_ref()).await
}

/// Remove `path`, ignoring errors (including a missing file).
pub async fn remove_file(platform: &dyn Platform, path: impl AsRef<Path>) {
    let _ = platform.remove_file(path.as_ref()).await;
}

/// Remove `path`, treating a missing file as `Ok(())` and propagating other errors.
pub async fn try_remove_file(
    platform: &dyn Platform,
    path: impl AsRef<Path>,
) -> std::io::Result<()> {
    match platform.remove_file(path.as_ref()).await {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// Remove a directory at `path` and all of its contents.
pub async fn remove_dir_all(
    platform: &dyn Platform,
    path: impl AsRef<Path>,
) -> std::io::Result<()> {
    platform.remove_dir_all(path.as_ref()).await
}

/// Rename or move `from` to `to`.
pub async fn rename_file(
    platform: &dyn Platform,
    from: impl AsRef<Path>,
    to: impl AsRef<Path>,
) -> std::io::Result<()> {
    platform.rename_file(from.as_ref(), to.as_ref()).await
}

/// Names of the entries directly under `dir`; empty if it can't be read.
pub async fn list_names(platform: &dyn Platform, dir: impl AsRef<Path>) -> Vec<String> {
    let dir = dir.as_ref();
    match platform.list_dir(dir).await {
        Ok(names) => names,
        Err(e) if e.kind() == ErrorKind::NotFound => Vec::new(),
        Err(e) => {
            ks_debug!(AREA, "cannot list {}: {e}", dir.display());
            Vec::new()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TestPlatform;

    #[tokio::test]
    async fn read_missing_is_none() {
        let (platform, _d) = TestPlatform::new();
        assert!(read_text(&platform, "/no/such/path/here").await.is_none());
    }

    #[tokio::test]
    async fn write_then_read_roundtrips() {
        let (platform, dir) = TestPlatform::new();
        let p = dir.path().join("f.txt");
        write_text(&platform, &p, "héllo").await.unwrap();
        assert!(exists(&platform, &p).await);
        assert_eq!(read_text(&platform, &p).await.as_deref(), Some("héllo"));
        remove_file(&platform, &p).await;
        assert!(!exists(&platform, &p).await);
        // Removing a gone file is a no-op.
        remove_file(&platform, &p).await;
        try_remove_file(&platform, &p).await.unwrap();

        // Removing a directory fails instead of silently succeeding.
        let sub = dir.path().join("subdir");
        create_dir_all(&platform, &sub).await.unwrap();
        assert!(try_remove_file(&platform, &sub).await.is_err());
    }

    #[tokio::test]
    async fn read_bytes_and_metadata_roundtrip() {
        let (platform, dir) = TestPlatform::new();
        assert!(read_bytes(&platform, "/no/such/path/here").await.is_none());
        assert_eq!(
            metadata(&platform, "/no/such/path/here").await.unwrap(),
            None
        );

        let p = dir.path().join("raw.bin");
        let raw = [0xff, 0x00, 0xfe, 0x42];
        platform.write_file(&p, &raw).await.unwrap();

        assert_eq!(
            read_bytes(&platform, &p).await.as_deref(),
            Some(raw.as_slice())
        );
        assert_eq!(
            metadata(&platform, &p).await.unwrap().unwrap().len,
            raw.len() as u64
        );
    }

    #[tokio::test]
    async fn dir_helpers_create_list_rename_and_remove() {
        let (platform, dir) = TestPlatform::new();
        let nested = dir.path().join("a/b");
        create_dir_all(&platform, &nested).await.unwrap();

        let src = nested.join("one.txt");
        let dst = dir.path().join("two.txt");
        write_text(&platform, &src, "payload").await.unwrap();
        assert_eq!(
            list_names(&platform, &nested).await,
            vec!["one.txt".to_string()]
        );

        rename_file(&platform, &src, &dst).await.unwrap();
        assert!(!exists(&platform, &src).await);
        assert_eq!(read_text(&platform, &dst).await.as_deref(), Some("payload"));

        remove_dir_all(&platform, dir.path().join("a"))
            .await
            .unwrap();
        assert!(!exists(&platform, &nested).await);
    }

    #[tokio::test]
    async fn write_file_if_absent_creates_once() {
        let (platform, dir) = TestPlatform::new();
        let p = dir.path().join("id.txt");
        assert!(platform.write_file_if_absent(&p, b"first").await.unwrap());
        assert_eq!(read_text(&platform, &p).await.as_deref(), Some("first"));

        assert!(!platform.write_file_if_absent(&p, b"second").await.unwrap());
        assert_eq!(read_text(&platform, &p).await.as_deref(), Some("first"));
    }

    #[tokio::test]
    async fn state_lock_shared_is_absent_until_created() {
        let dir = tempfile::tempdir().unwrap();
        let lock_path = dir.path().join("app-state.lock");
        assert!(
            super::os::lock_file_shared(&lock_path)
                .await
                .unwrap()
                .is_none()
        );

        let exclusive = super::os::lock_file_exclusive(&lock_path).await.unwrap();
        assert!(exclusive.is_some());
        assert!(lock_path.exists());
        drop(exclusive);

        let shared = super::os::lock_file_shared(&lock_path).await.unwrap();
        assert!(shared.is_some());
    }

    #[tokio::test]
    async fn state_lock_exclusive_returns_none_without_parent_dir() {
        let dir = tempfile::tempdir().unwrap();
        let lock_path = dir.path().join("missing").join("app-state.lock");
        assert!(
            super::os::lock_file_exclusive(&lock_path)
                .await
                .unwrap()
                .is_none()
        );
    }
}
