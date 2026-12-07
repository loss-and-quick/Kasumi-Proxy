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

use crate::platform::{FileMeta, Platform};

const AREA: kasumi_log::Area = crate::targets::STATE;

/// Raw OS filesystem primitives backing [`Platform`]'s default methods and
/// OS-level helpers outside the backend orchestration seam.
pub mod os {
    use std::io::ErrorKind;
    use std::path::Path;

    use tokio::fs;

    use crate::platform::FileMeta;

    use super::AREA;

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
                kasumi_log::ks_debug!(AREA, "cannot read {}: {e}", path.display());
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
}

/// File contents as raw bytes, or `None` if it can't be read (missing, no permission).
/// A file that exists and cannot be read is not the empty case, so it is recorded:
/// everything downstream treats `None` as "nothing stored here".
pub async fn read_bytes(platform: &dyn Platform, path: impl AsRef<Path>) -> Option<Vec<u8>> {
    let path = path.as_ref();
    match platform.read_file(path).await {
        Ok(bytes) => bytes,
        Err(e) => {
            kasumi_log::ks_debug!(AREA, "cannot read {}: {e}", path.display());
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
            kasumi_log::ks_debug!(AREA, "cannot stat {}: {e}", path.display());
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
            kasumi_log::ks_debug!(AREA, "cannot list {}: {e}", dir.display());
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
}
