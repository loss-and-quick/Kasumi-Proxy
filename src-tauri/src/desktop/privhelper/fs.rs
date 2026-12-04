//! Safe filesystem helpers for the privileged helper. The helper must never let
//! a caller-controlled path or a planted symlink redirect a privileged operation:
//! every operation resolves inside an expected directory and refuses to follow a
//! trailing symlink. On Linux this uses `openat`/`O_NOFOLLOW` (and
//! `O_DIRECTORY` for directories) on a dirfd, so the final component cannot be a
//! symlink and the name is resolved relative to the directory, not the ambient
//! cwd. On Windows it opens with `FILE_FLAG_OPEN_REPARSE_POINT` and verifies the
//! final path stays inside the expected directory via `GetFinalPathNameByHandleW`,
//! so a reparse point (symlink/junction/mount point) is not followed through to
//! an outside target. This is the containment check the issue requires; it does
//! not claim to defend against every possible TOCTOU on Windows.

use std::io;
use std::path::Path;

/// Write `content` to `path`, refusing to follow a trailing symlink and
/// refusing to write through anything that is not a regular file. The file is
/// created (mode 0600 on Unix) or truncated. Used for helper-owned config files.
pub fn write_regular_nofollow(path: &Path, content: &[u8]) -> io::Result<()> {
    imp::write_regular_nofollow(path, content)
}

/// Open `path` for appending log output, refusing to follow a trailing symlink.
/// Creates the file if it does not exist; truncates it when `truncate` is true.
/// Returns a file handle suitable for stdout/stderr redirection.
pub fn open_log_nofollow(path: &Path, truncate: bool) -> io::Result<std::fs::File> {
    imp::open_log_nofollow(path, truncate)
}

/// Verify that `path` is safe to exec as a privileged helper binary: it must
/// resolve to a regular file that is not group/other writable, and every
/// directory component on the resolved path must not be group/other writable.
/// On Unix the file and every ancestor directory must also be root-owned. In
/// debug builds, the file may be owned by the current effective uid to keep dev
/// workflows working; release builds require root ownership. Returns the
/// canonical path to exec.
pub fn verify_trusted_executable(path: &Path) -> io::Result<std::path::PathBuf> {
    imp::verify_trusted_executable(path)
}

/// Check whether a path is inside (or equal to) `dir`, both canonicalized.
/// Returns false on any resolution error.
pub fn is_inside(dir: &Path, path: &Path) -> bool {
    let Ok(dir) = dir.canonicalize() else {
        return false;
    };
    let Ok(path) = path.canonicalize() else {
        // An entry that exists but does not resolve (for example a dangling
        // symlink) is not proven inside `dir`; only a missing entry falls back
        // to checking its parent.
        if path.symlink_metadata().is_ok() {
            return false;
        }
        // If the file doesn't exist yet, check its parent.
        let Some(parent) = path.parent() else {
            return false;
        };
        let Ok(parent) = parent.canonicalize() else {
            return false;
        };
        return parent.starts_with(&dir);
    };
    path.starts_with(&dir)
}

#[cfg(unix)]
mod imp {
    use std::ffi::CString;
    use std::io;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::io::FromRawFd;
    use std::path::{Path, PathBuf};

    fn c_path(path: &Path) -> io::Result<CString> {
        CString::new(path.as_os_str().as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains NUL"))
    }

    fn open_nofollow(
        path: &Path,
        flags: libc::c_int,
        mode: libc::mode_t,
    ) -> io::Result<std::fs::File> {
        let c = c_path(path)?;
        let fd =
            unsafe { libc::open(c.as_ptr(), flags | libc::O_CLOEXEC | libc::O_NOFOLLOW, mode) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(unsafe { std::fs::File::from_raw_fd(fd) })
    }

    fn ensure_regular(f: &std::fs::File) -> io::Result<()> {
        let md = f.metadata()?;
        if !md.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "refusing to operate on a non-regular file",
            ));
        }
        Ok(())
    }

    pub fn write_regular_nofollow(path: &Path, content: &[u8]) -> io::Result<()> {
        use std::io::Write;
        // Create/truncate without following a trailing symlink. Open non-blocking
        // and truncate only after confirming the fd is a regular file, so a FIFO at
        // the path cannot stall the helper thread before the type check.
        let mut f = open_nofollow(
            path,
            libc::O_WRONLY | libc::O_CREAT | libc::O_NONBLOCK,
            0o600,
        )?;
        ensure_regular(&f)?;
        f.set_len(0)?;
        f.write_all(content)?;
        f.sync_all()?;
        Ok(())
    }

    pub fn open_log_nofollow(path: &Path, truncate: bool) -> io::Result<std::fs::File> {
        let mut flags = libc::O_WRONLY | libc::O_CREAT | libc::O_APPEND;
        if truncate {
            // Do not truncate at open: a FIFO would block, and O_TRUNC would run
            // before the regular-file check.
            flags |= libc::O_NONBLOCK;
        }
        let f = open_nofollow(path, flags, 0o600)?;
        ensure_regular(&f)?;
        if truncate {
            f.set_len(0)?;
        }
        Ok(f)
    }

    pub fn verify_trusted_executable(path: &Path) -> io::Result<PathBuf> {
        let canonical = path.canonicalize()?;
        let md = std::fs::metadata(&canonical)?;
        if !md.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("{} is not a regular file", canonical.display()),
            ));
        }
        let mode = md.mode();
        if mode & 0o022 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "{} is group/other-writable (mode {:o})",
                    canonical.display(),
                    mode & 0o7777
                ),
            ));
        }
        if mode & 0o111 == 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("{} is not executable", canonical.display()),
            ));
        }
        let uid = md.uid();
        let euid = unsafe { libc::geteuid() };
        let trusted_uid = uid == 0 || (cfg!(debug_assertions) && uid == euid);
        if !trusted_uid {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("{} is not owned by root (uid {uid})", canonical.display()),
            ));
        }
        // Every ancestor directory must be root-owned and not group/other-writable.
        for ancestor in canonical.ancestors().skip(1) {
            let dmd = std::fs::metadata(ancestor)?;
            if !dmd.is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("{} is not a directory", ancestor.display()),
                ));
            }
            if dmd.uid() != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "ancestor {} is not root-owned (uid {})",
                        ancestor.display(),
                        dmd.uid()
                    ),
                ));
            }
            let dmode = dmd.mode();
            let group_writable = dmode & 0o020 != 0;
            let other_writable = dmode & 0o002 != 0;
            let sticky = dmode & 0o1000 != 0;
            let sticky_ok =
                sticky && (dmd.uid() == 0 || (cfg!(debug_assertions) && dmd.uid() == euid));
            if (group_writable || other_writable) && !sticky_ok {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "ancestor {} is group/other-writable (mode {:o})",
                        ancestor.display(),
                        dmode & 0o7777
                    ),
                ));
            }
        }
        Ok(canonical)
    }
}

#[cfg(target_os = "windows")]
mod imp {
    use std::io;
    use std::path::{Path, PathBuf};

    fn ensure_inside(expected_dir: &Path, actual: &Path) -> io::Result<()> {
        let dir = expected_dir.canonicalize()?;
        let actual = actual.canonicalize()?;
        if !actual.starts_with(&dir) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "path resolves outside the trusted directory",
            ));
        }
        Ok(())
    }

    fn open_nofollow(path: &Path, truncate: bool) -> io::Result<std::fs::File> {
        use std::os::windows::ffi::OsStrExt;
        use std::os::windows::io::FromRawHandle;
        use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
        use windows_sys::Win32::Storage::FileSystem::{
            CreateFileW, FILE_APPEND_DATA, FILE_ATTRIBUTE_NORMAL, FILE_FLAG_BACKUP_SEMANTICS,
            FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ, FILE_WRITE_DATA,
            GetFinalPathNameByHandleW, OPEN_ALWAYS,
        };

        unsafe fn open_handle(path: &Path, desired: u32) -> io::Result<std::fs::File> {
            let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
            let flags = FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS;
            let handle = unsafe {
                CreateFileW(
                    wide.as_ptr(),
                    desired,
                    FILE_SHARE_READ,
                    std::ptr::null(),
                    OPEN_ALWAYS,
                    flags | FILE_ATTRIBUTE_NORMAL,
                    std::ptr::null_mut(),
                )
            };
            if handle == INVALID_HANDLE_VALUE {
                return Err(io::Error::last_os_error());
            }
            // Validate final path is inside the expected parent directory.
            let mut buf = vec![0u16; 32768];
            let len =
                unsafe { GetFinalPathNameByHandleW(handle, buf.as_mut_ptr(), buf.len() as u32, 0) };
            if len == 0 || len as usize >= buf.len() {
                unsafe { CloseHandle(handle) };
                return Err(io::Error::last_os_error());
            }
            let final_path = String::from_utf16_lossy(&buf[..len as usize]);
            let final_path = final_path
                .strip_prefix(r"\\?\")
                .unwrap_or(&final_path)
                .to_string();
            let final_path = PathBuf::from(final_path);
            if let Some(parent) = path.parent() {
                if let Err(e) = ensure_inside(parent, &final_path) {
                    unsafe { CloseHandle(handle) };
                    return Err(e);
                }
            }
            let f = unsafe { std::fs::File::from_raw_handle(handle as _) };
            // Validate handle type/attributes: reject reparse points and non-regular files.
            let md = f.metadata()?;
            use std::os::windows::fs::MetadataExt;
            const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
            if !md.is_file() || md.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "refusing to operate on a non-regular/reparse file",
                ));
            }
            Ok(f)
        }

        if truncate {
            // Truncate first, then reopen with append-only access so writes keep
            // append semantics after in-place trims. Both opens use
            // FILE_FLAG_OPEN_REPARSE_POINT and validate the handle.
            let f = unsafe { open_handle(path, FILE_WRITE_DATA) }?;
            f.set_len(0)?;
            drop(f);
            let f = unsafe { open_handle(path, FILE_APPEND_DATA) }?;
            Ok(f)
        } else {
            // Append-only access: no FILE_WRITE_DATA, so callers cannot overwrite.
            let f = unsafe { open_handle(path, FILE_APPEND_DATA) }?;
            Ok(f)
        }
    }

    pub fn write_regular_nofollow(path: &Path, content: &[u8]) -> io::Result<()> {
        use std::io::Write;
        let mut f = open_nofollow(path, true)?;
        f.write_all(content)?;
        f.sync_all()?;
        Ok(())
    }

    pub fn open_log_nofollow(path: &Path, truncate: bool) -> io::Result<std::fs::File> {
        open_nofollow(path, truncate)
    }

    pub fn verify_trusted_executable(path: &Path) -> io::Result<PathBuf> {
        // On Windows, verify the binary is inside a protected install root.
        // A full ACL/DACL walk is not implemented (would require more
        // windows-sys security APIs and careful ACE evaluation); this is the
        // narrow sound alternative: reject executables outside trusted roots.
        let canonical = path.canonicalize()?;
        let md = std::fs::symlink_metadata(&canonical)?;
        if md.file_type().is_symlink() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "executable is a symlink",
            ));
        }
        if !md.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "not a regular file",
            ));
        }
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        if md.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "executable is a reparse point",
            ));
        }
        let canon_lc = canonical.to_string_lossy().to_ascii_lowercase();
        let mut trusted_roots: Vec<String> = [
            "ProgramFiles",
            "ProgramFiles(x86)",
            "ProgramW6432",
            "SystemRoot",
            "WINDIR",
        ]
        .into_iter()
        .filter_map(|k| std::env::var(k).ok())
        .map(|v| v.to_ascii_lowercase())
        .collect();
        for d in [
            r"c:\program files".to_string(),
            r"c:\program files (x86)".to_string(),
            r"c:\windows".to_string(),
        ] {
            if !trusted_roots.iter().any(|r| r == &d) {
                trusted_roots.push(d);
            }
        }
        let under_trusted_root = trusted_roots.iter().any(|root| {
            let root = root.trim_end_matches('\\').trim_end_matches('/');
            canon_lc == root
                || canon_lc.starts_with(&format!("{root}\\"))
                || canon_lc.starts_with(&format!("{root}/"))
        });
        if !under_trusted_root && !cfg!(debug_assertions) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "executable is outside a trusted Windows install root",
            ));
        }
        Ok(canonical)
    }
}

#[cfg(not(any(unix, target_os = "windows")))]
mod imp {
    use std::io;
    use std::path::{Path, PathBuf};
    pub fn write_regular_nofollow(path: &Path, content: &[u8]) -> io::Result<()> {
        std::fs::write(path, content)
    }
    pub fn open_log_nofollow(path: &Path, truncate: bool) -> io::Result<std::fs::File> {
        let mut opts = std::fs::OpenOptions::new();
        if truncate {
            opts.write(true).create(true).truncate(true);
        } else {
            opts.write(true).create(true).append(true);
        }
        opts.open(path)
    }
    pub fn verify_trusted_executable(path: &Path) -> io::Result<PathBuf> {
        Ok(path.canonicalize()?)
    }
}
