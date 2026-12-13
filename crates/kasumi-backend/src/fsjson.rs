//! Atomic JSON read/write routed through [`Platform`]: write to a temp sibling,
//! flush + `sync_all`, rename over the target, and `sync_dir` on the parent so a
//! crash mid-write never leaves a half-written document behind.
//!
//! Raw OS implementations live in [`os`] for [`Platform`]'s default methods and
//! OS-level shell helpers.

use std::path::Path;

use kasumi_core::data_path_state::DataPathState;
use kasumi_core::state::StateReadError;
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
        stage_bytes_atomic_mode(path, data, inject_write_err, false).await
    }

    /// [`stage_bytes_atomic_with`] with the temp file created owner-only
    /// (mode 0600 where the platform supports it): the bytes are secret
    /// from the first write, not just after a later chmod.
    pub(crate) async fn stage_bytes_atomic_with_owner_only<F>(
        path: &Path,
        data: &[u8],
        inject_write_err: F,
    ) -> std::io::Result<PathBuf>
    where
        F: FnOnce() -> std::io::Result<()>,
    {
        stage_bytes_atomic_mode(path, data, inject_write_err, true).await
    }

    /// The current process token's user SID as a string (`S-1-5-...`).
    /// Fails closed: an owner-only file whose owner cannot be named is
    /// not created at all, rather than created under a group alias.
    #[cfg(windows)]
    pub(crate) fn current_user_sid_string() -> std::io::Result<String> {
        use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
        use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
        use windows_sys::Win32::Security::{TOKEN_QUERY, TOKEN_USER, TokenUser};
        use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
        use windows_sys::core::PWSTR;

        unsafe {
            let mut token: HANDLE = std::ptr::null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
                return Err(std::io::Error::last_os_error());
            }
            let mut needed: u32 = 0;
            // Sizing call: fails with ERROR_INSUFFICIENT_BUFFER by design.
            let _ = windows_sys::Win32::Security::GetTokenInformation(
                token,
                TokenUser,
                std::ptr::null_mut(),
                0,
                &mut needed,
            );
            if needed == 0 {
                CloseHandle(token);
                return Err(std::io::Error::last_os_error());
            }
            let mut buffer = vec![0u8; needed as usize];
            let ok = windows_sys::Win32::Security::GetTokenInformation(
                token,
                TokenUser,
                buffer.as_mut_ptr() as *mut std::ffi::c_void,
                needed,
                &mut needed,
            );
            CloseHandle(token);
            if ok == 0 {
                return Err(std::io::Error::last_os_error());
            }
            let user = &*(buffer.as_ptr() as *const TOKEN_USER);
            let mut sid_string: PWSTR = std::ptr::null_mut();
            if ConvertSidToStringSidW(user.User.Sid, &mut sid_string) == 0 {
                return Err(std::io::Error::last_os_error());
            }
            let mut len = 0usize;
            while *sid_string.add(len) != 0 {
                len += 1;
            }
            let slice = std::slice::from_raw_parts(sid_string, len);
            let text = String::from_utf16_lossy(slice);
            windows_sys::Win32::Foundation::LocalFree(sid_string as *mut std::ffi::c_void);
            Ok(text)
        }
    }

    /// A protected-DACL security descriptor for owner-only file creation:
    /// SYSTEM and Administrators full, the creating user (by SID) full,
    /// and nothing inherited from a shared or portable parent directory.
    /// Holds the `LocalAlloc`'d descriptor for its lifetime.
    #[cfg(windows)]
    struct FileSecurity {
        descriptor: *mut std::ffi::c_void,
        attrs: windows_sys::Win32::Security::SECURITY_ATTRIBUTES,
    }

    #[cfg(windows)]
    impl FileSecurity {
        fn new() -> std::io::Result<Self> {
            use windows_sys::Win32::Security::Authorization::{
                ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
            };
            use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;

            // The creating user's own SID, never a well-known group alias:
            // `IU` would admit every interactive logon on the machine, and
            // SY/BA alone would shut the standard-user GUI out of its own
            // launch config. SYSTEM (the privileged helper's identity)
            // keeps full access either way.
            let sid = current_user_sid_string()?;
            let sddl_text = format!("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;{sid})");
            let mut sddl: Vec<u16> = sddl_text.encode_utf16().collect();
            sddl.push(0);
            let mut descriptor: *mut std::ffi::c_void = std::ptr::null_mut();
            let ok = unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    sddl.as_ptr(),
                    SDDL_REVISION_1,
                    &mut descriptor,
                    std::ptr::null_mut(),
                )
            };
            if ok == 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(Self {
                descriptor,
                attrs: SECURITY_ATTRIBUTES {
                    nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                    lpSecurityDescriptor: descriptor,
                    bInheritHandle: 0,
                },
            })
        }

        fn attrs_ptr(&self) -> *const windows_sys::Win32::Security::SECURITY_ATTRIBUTES {
            &self.attrs
        }
    }

    #[cfg(windows)]
    impl Drop for FileSecurity {
        fn drop(&mut self) {
            unsafe { windows_sys::Win32::Foundation::LocalFree(self.descriptor) };
        }
    }

    /// Create the staging temp file. Owner-only creation is enforced at
    /// open time on every platform: Unix mode 0600, a protected Windows
    /// DACL in the create call itself — never a post-hoc chmod.
    async fn create_staged_file(tmp: &Path, owner_only: bool) -> std::io::Result<tokio::fs::File> {
        #[cfg(windows)]
        {
            // std's OpenOptions cannot carry security attributes, so the
            // create goes through CreateFileW directly (the same shape the
            // desktop privhelper's file opens use): the protected DACL is
            // on the file from the first byte.
            use std::os::windows::ffi::OsStrExt;
            use std::os::windows::io::FromRawHandle;
            use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
            use windows_sys::Win32::Storage::FileSystem::{
                CREATE_NEW, CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_GENERIC_WRITE, FILE_SHARE_READ,
            };
            let security = if owner_only {
                Some(FileSecurity::new()?)
            } else {
                None
            };
            let wide: Vec<u16> = tmp.as_os_str().encode_wide().chain(Some(0)).collect();
            let handle = unsafe {
                CreateFileW(
                    wide.as_ptr(),
                    FILE_GENERIC_WRITE,
                    FILE_SHARE_READ,
                    security
                        .as_ref()
                        .map_or(std::ptr::null(), |security| security.attrs_ptr()),
                    CREATE_NEW,
                    FILE_ATTRIBUTE_NORMAL,
                    std::ptr::null_mut(),
                )
            };
            if handle == INVALID_HANDLE_VALUE {
                return Err(std::io::Error::last_os_error());
            }
            // SAFETY: a valid, owned handle from a successful create.
            let std_file = unsafe { std::fs::File::from_raw_handle(handle as _) };
            Ok(tokio::fs::File::from_std(std_file))
        }
        #[cfg(unix)]
        {
            let mut options = tokio::fs::OpenOptions::new();
            options.write(true).create_new(true);
            if owner_only {
                options.mode(0o600);
            }
            return options.open(tmp).await;
        }
        #[cfg(not(any(windows, unix)))]
        {
            let _ = owner_only;
            let mut options = tokio::fs::OpenOptions::new();
            options.write(true).create_new(true);
            return options.open(tmp).await;
        }
    }

    async fn stage_bytes_atomic_mode<F>(
        path: &Path,
        data: &[u8],
        inject_write_err: F,
        owner_only: bool,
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
            let mut file = match create_staged_file(&tmp, owner_only).await {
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

    /// [`write_bytes_atomic_stage`] with the temp file created owner-only:
    /// secret bytes never sit in a umask-default temp file.
    pub(crate) async fn write_bytes_atomic_stage_owner_only(
        path: &Path,
        data: &[u8],
    ) -> std::io::Result<()> {
        write_bytes_atomic_stage_with_owner_only(path, data, || Ok(())).await
    }

    pub(crate) async fn write_bytes_atomic_stage_with_owner_only<F>(
        path: &Path,
        data: &[u8],
        inject_write_err: F,
    ) -> std::io::Result<()>
    where
        F: FnOnce() -> std::io::Result<()>,
    {
        let tmp = stage_bytes_atomic_with_owner_only(path, data, inject_write_err).await?;
        commit_staged_file(&tmp, path).await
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
                kasumi_log::ks_warn!(
                    AREA,
                    "{} is not valid JSON: {}",
                    path.display(),
                    super::describe_serde_error(&e)
                );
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

/// A serde failure with untrusted values taken out. serde renders a type error as
/// `invalid type: string "the-value", expected u16`, and that value comes straight
/// out of the document, where a field can hold a password, a UUID or a subscription
/// URL. An `unknown variant` is the same problem from the other direction: it is a tag
/// this build does not know, sent by a client that may have put anything there, so it
/// cannot be told apart from a token that happens to be alphanumeric. What survives is
/// the diagnosis — the file, the expected type and the list of accepted variants, the
/// position — plus a field *name*, which is schema, not stored data.
pub fn describe_serde_error(e: &serde_json::Error) -> String {
    let raw = e.to_string();
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw.as_str();
    let mut value_taken = false;
    while let Some(at) = rest.find(['"', '`']) {
        let (head, tail) = rest.split_at(at);
        out.push_str(head);
        let quote = tail.as_bytes()[0];
        let after = &tail[1..];
        // serde quotes the offending value after `invalid type:`/`invalid value:` — with
        // its type in between (`integer `7``, `string "abc"`) — the unrecognised tag
        // after `unknown variant`, and the schema name after `missing field`/`unknown
        // field`/`duplicate field` or in the `expected …` list. Only the first quoted
        // span of a value clause is the value; everything else is schema.
        let redact = !value_taken
            && (out.contains("invalid type: ")
                || out.contains("invalid value: ")
                || out.contains("unknown variant "));
        if redact {
            value_taken = true;
            // serde ends the value and opens the accepted-variant list with this
            // separator. The value itself can contain the quote character (a mode or
            // tag string with a backtick), so a bare closing quote is not a boundary:
            // for `unknown variant` the last separator is the real one, since the
            // expected list follows it.
            let sep: &str = if quote == b'`' {
                "`, expected "
            } else {
                "\", expected "
            };
            let boundary = if out.contains("unknown variant ") {
                // serde prints the tag raw, without escaping it, so a backslash in it
                // is data: only the final separator is the real boundary.
                after.rfind(sep)
            } else {
                unescaped_separator(after, sep)
            };
            let Some(at) = boundary else {
                // No trustworthy boundary: keep the category and drop the rest rather
                // than guess where the value ends.
                out.push(quote as char);
                out.push('\u{2026}');
                return out;
            };
            out.push(quote as char);
            out.push('\u{2026}');
            out.push_str(&after[at..at + sep.len()]);
            rest = &after[at + sep.len()..];
            continue;
        }
        let Some(end) = closing_quote(after, quote) else {
            // A span this message never closes is the value itself, cut short.
            out.push(quote as char);
            out.push('\u{2026}');
            return out;
        };
        out.push_str(&tail[..end + 2]);
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    out
}

/// Where `sep` starts in `body`, ignoring an occurrence whose leading quote is
/// escaped by a backslash: serde prints a value with its escapes intact, so a value
/// containing `\", expected ` must not be cut there and leak its tail. `last` picks
/// the final occurrence, which is the real boundary when the value may contain the
/// separator itself.
/// Where `sep` starts in `body`, ignoring an occurrence whose leading quote is
/// escaped by a backslash: serde prints a string value with its escapes intact, so a
/// value containing `\", expected ` must not be cut there and leak its tail.
fn unescaped_separator(body: &str, sep: &str) -> Option<usize> {
    let bytes = body.as_bytes();
    let mut from = 0;
    while let Some(i) = body[from..].find(sep) {
        let at = from + i;
        let backslashes = bytes[..at]
            .iter()
            .rev()
            .take_while(|b| **b == b'\\')
            .count();
        if backslashes % 2 == 0 {
            return Some(at);
        }
        from = at + 1;
    }
    None
}

/// Where the quoted span opened at `body` closes. serde prints a value with its escapes
/// intact (`string "s\"ecret"`), so a backslash skips the byte after it: a quote inside
/// the value must not end the span early and leave the rest of the value outside it.
fn closing_quote(body: &str, quote: u8) -> Option<usize> {
    let bytes = body.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => i += 2,
            b if b == quote => return Some(i),
            _ => i += 1,
        }
    }
    None
}

/// Parse `path` into `T`, distinguishing a missing file (`Ok(None)`) from an I/O
/// failure, a document that is not JSON, and one that is JSON of the wrong shape.
/// The codes let a caller fail closed without reading message text.
pub async fn try_read_json<T: DeserializeOwned>(
    platform: &dyn Platform,
    path: impl AsRef<Path>,
) -> Result<Option<T>, StateReadError> {
    let path = path.as_ref();
    let Some(bytes) = platform
        .read_file(path)
        .await
        .map_err(|e| StateReadError::unreadable(path, e.to_string()))?
    else {
        return Ok(None);
    };
    serde_json::from_slice(&bytes).map(Some).map_err(|e| {
        if e.is_syntax() || e.is_eof() {
            // Syntax errors report a position, not a value; the redactor is a no-op here
            // and keeps that true if serde ever starts quoting what it choked on.
            StateReadError::not_json(path, describe_serde_error(&e))
        } else {
            StateReadError::wrong_shape(path, describe_serde_error(&e))
        }
    })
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
            kasumi_log::ks_warn!(
                AREA,
                "{} is not valid JSON: {}",
                path.display(),
                describe_serde_error(&e)
            );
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

    /// On Windows the owner-only temp file is created under a protected
    /// DACL (SYSTEM + Administrators + interactive user, nothing inherited
    /// from a shared parent): the creating process can read it back, and
    /// the published descriptor string admits no Everyone/Authenticated
    /// Users ACE that a shared or portable directory could widen it with.
    #[cfg(windows)]
    #[tokio::test]
    async fn owner_only_file_has_a_protected_windows_dacl() {
        use windows_sys::Win32::Foundation::LocalFree;
        use windows_sys::Win32::Security::Authorization::{
            ConvertSecurityDescriptorToStringSecurityDescriptorW, GetNamedSecurityInfoW,
            SDDL_REVISION_1, SE_FILE_OBJECT,
        };
        use windows_sys::Win32::Security::DACL_SECURITY_INFORMATION;
        use windows_sys::core::PWSTR;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("launch.json");
        os::write_bytes_atomic_stage_owner_only(&path, b"secret-bytes")
            .await
            .unwrap();
        assert_eq!(
            std::fs::read(&path).unwrap(),
            b"secret-bytes",
            "the creating identity can read its owner-only file back"
        );

        let mut wide: Vec<u16> = path.to_string_lossy().encode_utf16().collect();
        wide.push(0);
        let mut descriptor: *mut std::ffi::c_void = std::ptr::null_mut();
        let rc = unsafe {
            GetNamedSecurityInfoW(
                wide.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut descriptor,
            )
        };
        assert_eq!(rc, 0, "GetNamedSecurityInfoW failed: {rc}");
        let mut sddl: PWSTR = std::ptr::null_mut();
        let ok = unsafe {
            ConvertSecurityDescriptorToStringSecurityDescriptorW(
                descriptor,
                SDDL_REVISION_1,
                DACL_SECURITY_INFORMATION,
                &mut sddl,
                std::ptr::null_mut(),
            )
        };
        assert_ne!(
            ok, 0,
            "ConvertSecurityDescriptorToStringSecurityDescriptorW failed"
        );
        let mut len = 0;
        while unsafe { *sddl.add(len) } != 0 {
            len += 1;
        }
        let slice = unsafe { std::slice::from_raw_parts(sddl, len) };
        let text = String::from_utf16_lossy(slice);

        // The creator ACE is verified on the parsed ACE trustee SIDs, in
        // numeric form — never on the SDDL rendering, whose aliases do not
        // mean what they look like (`LA` is the built-in local
        // Administrator, not this logon user, so a text fallback to it
        // would accept a descriptor with no creator ACE at all).
        use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
        use windows_sys::Win32::Security::{
            ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, GetAce, GetSecurityDescriptorDacl,
        };
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let mut present: i32 = 0;
        let ok = unsafe {
            GetSecurityDescriptorDacl(descriptor, &mut present, &mut dacl, std::ptr::null_mut())
        };
        assert_ne!(ok, 0, "GetSecurityDescriptorDacl failed");
        assert_ne!(present, 0, "the descriptor carries a DACL");
        assert!(!dacl.is_null(), "the DACL pointer is present");
        let ace_count = unsafe { (*dacl).AceCount };
        let mut ace_sids: Vec<String> = Vec::new();
        for index in 0..u32::from(ace_count) {
            let mut ace: *mut std::ffi::c_void = std::ptr::null_mut();
            assert_ne!(
                unsafe { GetAce(dacl, index, &mut ace) },
                0,
                "GetAce {index} failed"
            );
            // Only ACCESS_ALLOWED ACEs (type 0) carry a trustee SID at the
            // ACCESS_ALLOWED_ACE offset; anything else is not an admission.
            let header = unsafe { &*(ace as *const ACE_HEADER) };
            if header.AceType != 0 {
                continue;
            }
            let sid_ptr = unsafe {
                (ace as *const u8).add(std::mem::offset_of!(ACCESS_ALLOWED_ACE, SidStart))
                    as *const std::ffi::c_void
            };
            let mut sid_string: windows_sys::core::PWSTR = std::ptr::null_mut();
            assert_ne!(
                unsafe {
                    ConvertSidToStringSidW(sid_ptr as *mut std::ffi::c_void, &mut sid_string)
                },
                0,
                "ConvertSidToStringSidW failed"
            );
            let mut len = 0usize;
            while unsafe { *sid_string.add(len) } != 0 {
                len += 1;
            }
            let slice = unsafe { std::slice::from_raw_parts(sid_string, len) };
            ace_sids.push(String::from_utf16_lossy(slice));
            unsafe { LocalFree(sid_string as *mut std::ffi::c_void) };
        }
        // The descriptor stays alive until the ACE walk above is done.
        unsafe { LocalFree(descriptor) };
        unsafe { LocalFree(sddl as *mut std::ffi::c_void) };

        assert!(text.contains(";;;SY"), "SYSTEM admitted: {text}");
        assert!(text.contains(";;;BA"), "Administrators admitted: {text}");
        // The read-back above already proved the creator can open the file;
        // here the parsed trustee SIDs must name it exactly.
        let sid = os::current_user_sid_string().unwrap();
        assert!(
            ace_sids.iter().any(|ace_sid| ace_sid == &sid),
            "the creating user's own SID ({sid}) has an ACE: {ace_sids:?} (rendered: {text})"
        );
        assert!(
            !text.contains(";;;IU"),
            "no interactive-user group ACE (that is every logon): {text}"
        );
        assert!(
            !text.contains(";;;WD"),
            "no Everyone ACE on a shared/portable dir: {text}"
        );
        assert!(
            !text.contains(";;;AU"),
            "no Authenticated Users ACE: {text}"
        );
        assert!(
            text.contains("P") || !text.contains("AI"),
            "the DACL is protected (no inherited ACEs): {text}"
        );
    }

    #[test]
    fn a_serde_value_is_redacted_and_a_field_name_is_not() {
        // The shapes serde actually renders, each built from a real parse so the test
        // fails if serde's wording changes under us.
        let value = serde_json::from_str::<std::collections::BTreeMap<String, u16>>(
            r#"{"localSocksPort":"s3cret-pw"}"#,
        )
        .unwrap_err();
        let shown = describe_serde_error(&value);
        assert!(!shown.contains("s3cret-pw"), "{shown}");
        assert!(shown.contains("invalid type: string"), "{shown}");
        assert!(shown.contains("expected u16"), "{shown}");

        let value =
            serde_json::from_str::<std::collections::BTreeMap<String, u8>>(r#"{"port":300}"#)
                .unwrap_err();
        let shown = describe_serde_error(&value);
        assert!(!shown.contains("300"), "{shown}");

        // A value containing a quote is printed with its escape intact; the span must
        // not end at that inner quote and leave the rest of the value outside it.
        let value = serde_json::from_str::<std::collections::BTreeMap<String, u16>>(
            r#"{"localSocksPort":"x\", expected SECRET-TAIL"}"#,
        )
        .unwrap_err();
        let shown = describe_serde_error(&value);
        assert!(!shown.contains("SECRET-TAIL"), "leaked the tail in {shown}");
        assert!(shown.contains("expected u16"), "{shown}");
        let value = serde_json::from_str::<std::collections::BTreeMap<String, u16>>(
            r#"{"localSocksPort":"s\"ecret-tail"}"#,
        )
        .unwrap_err();
        let shown = describe_serde_error(&value);
        for leaked in ["ecret-tail", "ecret"] {
            assert!(!shown.contains(leaked), "leaked {leaked:?} in {shown}");
        }
        assert!(shown.contains("expected u16"), "{shown}");

        #[derive(Debug, serde::Deserialize)]
        struct Named {
            #[allow(dead_code)]
            remarks: String,
        }
        let missing = serde_json::from_str::<Named>("{}").unwrap_err();
        let shown = describe_serde_error(&missing);
        // A field name is schema, not stored data: it is what makes the error useful.
        assert!(shown.contains("remarks"), "{shown}");

        // An unknown tag is untrusted input and cannot be told apart from a token, so
        // it never comes back; the accepted list is what makes the error diagnosable.
        #[derive(Debug, serde::Deserialize)]
        #[serde(rename_all = "camelCase")]
        enum Tag {
            #[allow(dead_code)]
            Status,
        }
        for value in [
            "noSuchCommand",
            "s3cretpw",
            "https://sub.example/secret-token",
            "1b4e28ba-2fa1-11d2-883f-0016d3cca427",
            "s3cret pw",
            // The value may contain the delimiter serde uses around it: the span must
            // not end at the inner backtick and leave its tail outside the redaction.
            "sm`art",
            "sm`art`-tail",
        ] {
            let unknown =
                serde_json::from_str::<Tag>(&serde_json::to_string(value).unwrap()).unwrap_err();
            let shown = describe_serde_error(&unknown);
            assert!(!shown.contains(value), "leaked {value:?} in {shown}");
            assert!(shown.contains("unknown variant"), "{shown}");
            assert!(shown.contains("expected `status`"), "{shown}");
        }

        // A raw tag is printed unescaped, so a trailing backslash is data, not an
        // escape: it must not hide the real boundary and leak the part before it.
        let unknown = serde_json::from_str::<Tag>(r#""x`, expected SECRET-TAIL\\""#).unwrap_err();
        let shown = describe_serde_error(&unknown);
        assert!(!shown.contains("SECRET-TAIL"), "leaked the tail in {shown}");
        assert!(shown.contains("expected `status`"), "{shown}");
    }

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
        assert!(err.message.contains("cannot read"), "{err}");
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
