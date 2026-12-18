//! Spawning external binaries (the cores, `ip`/`route`/`iptables`) and OS process
//! identity. `run`/`silent`/`spawn_logged`/`read_pidfile` are portable; the
//! pid-identity and kill primitives are OS-specific and live in the [`imp`] module
//! — POSIX reads `/proc` and `kill(2)`, Windows queries the process image path and
//! `TerminateProcess`. Both back the same liveness/teardown contract every
//! [`Platform`](crate::Platform) relies on.

use std::collections::HashMap;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::{Child, Command};
use tokio::time::timeout;

use crate::fs::os::{read_text, try_remove_file, write_text};

#[derive(Debug, Clone)]
pub struct RunResult {
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
}

#[derive(Debug, Clone)]
pub struct RunOpts {
    pub env: Option<HashMap<String, String>>,
    pub cwd: Option<String>,
    pub stdin: Option<String>,
    pub timeout: Option<Duration>,
}

impl Default for RunOpts {
    fn default() -> Self {
        Self {
            env: None,
            cwd: None,
            stdin: None,
            timeout: Some(Duration::from_secs(30)),
        }
    }
}

/// Keep a spawned child from popping a console window. On Windows a GUI process
/// spawning a console subsystem child (our `ip`/`route`/`netsh`/`powershell` calls
/// and the cores) flashes a black console for each one unless `CREATE_NO_WINDOW` is
/// set — see tauri-apps/tauri#13230. A no-op everywhere else.
fn hide_console(cmd: &mut Command) {
    #[cfg(windows)]
    {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let _ = cmd;
}

/// Set the child's env. POSIX starts from a clean slate (the Android/Linux
/// data-path wants no inherited surprises). Windows KEEPS the inherited
/// environment and only overlays `env` — clearing it drops `SystemRoot`/`windir`,
/// without which `ws2_32` can't load its Winsock provider catalog and the cores
/// fail to open any socket ("The requested service provider could not be loaded or
/// initialized").
fn set_env(cmd: &mut Command, env: &HashMap<String, String>) {
    #[cfg(unix)]
    cmd.env_clear();
    cmd.envs(env);
}

/// Run an external command to completion, capturing stdout/stderr as text.
pub async fn run(argv: &[String], opts: RunOpts) -> std::io::Result<RunResult> {
    let mut cmd = Command::new(&argv[0]);
    cmd.args(&argv[1..]);
    hide_console(&mut cmd);
    if let Some(env) = &opts.env {
        set_env(&mut cmd, env);
    }
    if let Some(cwd) = &opts.cwd {
        cmd.current_dir(cwd);
    }
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    cmd.stdin(if opts.stdin.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    });

    // A cancelled `run` future (a bounded status request, say) must not leave
    // the child running past its deadline.
    cmd.kill_on_drop(true);
    let mut child = cmd.spawn()?;
    let mut stdin_pipe = child.stdin.take();
    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();
    let mut stdout_buf = Vec::new();
    let mut stderr_buf = Vec::new();
    let stdin_data = opts.stdin.as_deref();

    let io_and_wait = async {
        let (in_res, out_res, err_res, st) = tokio::join!(
            async {
                if let (Some(input), Some(mut stdin)) = (stdin_data, stdin_pipe.take()) {
                    // Ignore BrokenPipe if the child exits before reading all of stdin,
                    // matching wait_with_output's tolerance when the child closes early.
                    if let Err(e) = stdin.write_all(input.as_bytes()).await
                        && e.kind() != std::io::ErrorKind::BrokenPipe
                    {
                        return Err(e);
                    }
                    if let Err(e) = stdin.shutdown().await
                        && e.kind() != std::io::ErrorKind::BrokenPipe
                    {
                        return Err(e);
                    }
                }
                Ok(())
            },
            async {
                if let Some(s) = stdout_pipe.as_mut() {
                    s.read_to_end(&mut stdout_buf).await
                } else {
                    Ok(0)
                }
            },
            async {
                if let Some(s) = stderr_pipe.as_mut() {
                    s.read_to_end(&mut stderr_buf).await
                } else {
                    Ok(0)
                }
            },
            child.wait(),
        );
        in_res?;
        out_res?;
        err_res?;
        st
    };

    let status = match opts.timeout {
        Some(dur) => match timeout(dur, io_and_wait).await {
            Ok(res) => res?,
            Err(_elapsed) => {
                // Timed out: kill the child and reap it to avoid zombies.
                let _ = child.kill().await;
                let _ = child.wait().await;
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "command timed out",
                ));
            }
        },
        None => io_and_wait.await?,
    };

    Ok(RunResult {
        code: status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&stdout_buf).into_owned(),
        stderr: String::from_utf8_lossy(&stderr_buf).into_owned(),
    })
}

/// Run an external command, discarding output and returning only its exit code.
pub async fn silent(argv: &[String]) -> i32 {
    run(argv, RunOpts::default())
        .await
        .map(|r| r.code)
        .unwrap_or(-1)
}

/// A persisted process identity: the OS PID plus an optional launch-time
/// identifier (`starttime` from `/proc/<pid>/stat` on Unix, `GetProcessTimes`
/// creation `FILETIME` packed as `u64` on Windows). Legacy PID-only files parse
/// with `launch_id: None`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PidRecord {
    pub pid: i32,
    pub launch_id: Option<u64>,
}

/// Parse a pidfile body (`"<pid>:<launch_id>"` or legacy `"<pid>"`).
pub fn parse_pid_record(raw: &str) -> Option<PidRecord> {
    let raw = raw.trim();
    if raw.is_empty() {
        return None;
    }
    match raw.split_once(':') {
        Some((pid_str, launch_str)) => {
            if pid_str.is_empty()
                || !pid_str.bytes().all(|b| b.is_ascii_digit())
                || launch_str.is_empty()
                || !launch_str.bytes().all(|b| b.is_ascii_digit())
            {
                return None;
            }
            let pid = pid_str.parse::<i32>().ok().filter(|&p| p > 0)?;
            let launch_id = launch_str.parse::<u64>().ok()?;
            Some(PidRecord {
                pid,
                launch_id: Some(launch_id),
            })
        }
        None => {
            if !raw.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let pid = raw.parse::<i32>().ok().filter(|&p| p > 0)?;
            Some(PidRecord {
                pid,
                launch_id: None,
            })
        }
    }
}

/// True if `pid` is alive and its executable is `bin`.
pub async fn pid_matches_bin(pid: i32, bin: impl AsRef<Path>) -> bool {
    if pid <= 0 {
        return false;
    }
    imp::pid_matches_bin(pid, bin.as_ref()).await
}

/// True if `pid` is alive and its executable is one of `bins`.
pub async fn pid_matches_any(pid: i32, bins: &[String]) -> bool {
    for bin in bins {
        if pid_matches_bin(pid, bin).await {
            return true;
        }
    }
    false
}

/// True if `record` refers to a live process whose executable is `bin` and whose
/// launch-time identity matches `record.launch_id`. Legacy PID-only records
/// (`launch_id: None`) return `false`.
pub async fn pid_record_matches_bin(record: PidRecord, bin: impl AsRef<Path>) -> bool {
    let Some(launch_id) = record.launch_id else {
        return false;
    };
    if record.pid <= 0 {
        return false;
    }
    imp::pid_matches_bin_with_launch_id(record.pid, launch_id, bin.as_ref()).await
}

/// True if `record` refers to a live process whose executable is one of `bins`
/// and whose launch-time identity matches `record.launch_id`.
pub async fn pid_record_matches_any(record: PidRecord, bins: &[String]) -> bool {
    for bin in bins {
        if pid_record_matches_bin(record, bin).await {
            return true;
        }
    }
    false
}

/// Read a pidfile record, returning `None` for a missing or malformed file.
pub async fn read_pid_record(path: impl AsRef<Path>) -> Option<PidRecord> {
    read_text(path).await.and_then(|raw| parse_pid_record(&raw))
}

/// Read a pidfile, returning 0 for a missing/garbage file.
pub async fn read_pidfile(path: impl AsRef<Path>) -> i32 {
    read_pid_record(path).await.map_or(0, |r| r.pid)
}

/// Capture `pid`'s launch-time identity and persist `"<pid>:<launch_id>"`.
/// Fails if `pid <= 0` or if the process's launch-time identity cannot be captured.
pub async fn write_pidfile(path: impl AsRef<Path>, pid: i32) -> std::io::Result<()> {
    if pid <= 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("invalid pid {pid}"),
        ));
    }
    let launch_id = imp::capture_launch_id(pid).await.ok_or_else(|| {
        std::io::Error::other(format!("failed to capture launch identity for pid {pid}"))
    })?;
    write_text(path, &format!("{pid}:{launch_id}")).await
}

async fn remove_pidfile(pidfile: &Path) -> anyhow::Result<()> {
    try_remove_file(pidfile).await.map_err(|e| {
        anyhow::Error::new(e).context(format!("failed to remove pidfile {}", pidfile.display()))
    })
}

/// Kill the process recorded in `pidfile` if it is still running one of `bins`
/// with the recorded launch-time identity, wait for confirmed exit, and remove
/// `pidfile`. Never signals unconditionally: verifies executable identity and
/// launch-time identity to guard against PID reuse. Legacy PID-only records
/// (`launch_id: None`) never signal: if the PID is confirmed gone or mismatched,
/// `pidfile` is removed and `Ok(())` is returned; if it matches a live process
/// (or zombie leader on Unix), `pidfile` is preserved and an error is returned.
///
/// With `graceful`, give a tun-managing core (sing-box auto_route) a window to
/// tear down its own routing + tun device before a hard kill — on POSIX that's
/// SIGTERM-then-SIGKILL; on Windows there is no SIGTERM, so it's a
/// `TerminateProcess` and the wintun driver reclaims the adapter on exit.
///
/// Returns `Ok(())` and removes `pidfile` only when the process is confirmed gone
/// (absent, mismatched executable / reused PID, legacy PID-only record, or exited
/// after signal). Propagates inspection, permission, wait-timeout, or pidfile
/// removal errors and preserves `pidfile`.
pub async fn kill_if_running(
    pidfile: impl AsRef<Path>,
    bins: &[String],
    graceful: bool,
) -> anyhow::Result<()> {
    let pidfile = pidfile.as_ref();
    if bins.is_empty() {
        anyhow::bail!(
            "no expected binaries provided for pidfile {}",
            pidfile.display()
        );
    }
    let raw = match tokio::fs::read_to_string(pidfile).await {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(anyhow::Error::new(e)
                .context(format!("failed to read pidfile {}", pidfile.display())));
        }
    };
    let Some(record) = parse_pid_record(&raw) else {
        remove_pidfile(pidfile).await?;
        return Ok(());
    };
    kill_record_if_running(record, bins, pidfile, graceful).await
}

/// Kill `record` if it is still running one of `bins` with matching launch-time
/// identity, wait for confirmed exit, and remove `pidfile`. Legacy PID-only
/// records (`launch_id: None`) never signal: they remove `pidfile` only when the
/// PID is confirmed gone or mismatched, and return an error while preserving
/// `pidfile` if it matches a live process (or zombie leader on Unix).
pub async fn kill_record_if_running(
    record: PidRecord,
    bins: &[String],
    pidfile: impl AsRef<Path>,
    graceful: bool,
) -> anyhow::Result<()> {
    let pidfile = pidfile.as_ref();
    if bins.is_empty() {
        anyhow::bail!("no expected binaries provided for pid {}", record.pid);
    }
    if record.pid <= 0 {
        remove_pidfile(pidfile).await?;
        return Ok(());
    }
    let Some(launch_id) = record.launch_id else {
        return imp::handle_legacy_pid_only(record.pid, bins, pidfile).await;
    };
    imp::kill_if_running(record.pid, launch_id, bins, pidfile, graceful).await
}

/// Tie a spawned data-path process (the core / tun2socks) to the helper that is its
/// parent: `PR_SET_PDEATHSIG(SIGTERM)` makes the kernel SIGTERM the child the instant
/// the helper dies — including an *unclean* exit (crash / SIGKILL) where no teardown
/// code can run. SIGTERM (not KILL) lets sing-box remove its own tun + auto_route on
/// the way out, so an orphaned core can't strand a tun / routes and leave
/// `service-state` reporting "stopped" while traffic is still captured. The
/// `getppid() == 1` guard closes the fork→prctl race: if the helper already died
/// (child reparented to init), PDEATHSIG would never fire, so exit rather than exec
/// an unsupervised core.
///
/// # Async-signal-safety
///
/// Only `prctl` / `getppid` / `_exit` — no allocation, locks, or stdio — per the
/// `pre_exec` contract (it runs between `fork` and `exec`).
#[cfg(unix)]
fn die_with_parent() -> std::io::Result<()> {
    // SAFETY: async-signal-safe syscalls only, per the contract above.
    let rc = unsafe {
        libc::prctl(
            libc::PR_SET_PDEATHSIG,
            libc::SIGTERM as libc::c_ulong,
            0,
            0,
            0,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: getppid is async-signal-safe and never fails.
    if unsafe { libc::getppid() } == 1 {
        // SAFETY: _exit is async-signal-safe; the helper is already gone, so don't
        // bring up an unsupervised core that nothing would ever reap.
        unsafe { libc::_exit(0) };
    }
    Ok(())
}

/// Verify an executable is trusted before a privileged helper launches it: must
/// be a regular file, not group/other writable, executable, and root-owned (in
/// release builds) or owned by root/euid (in debug builds). All ancestor
/// directories must be root-owned and not group/other writable in release builds;
/// in debug builds the euid is also accepted for dev workflows.
fn resolve_executable(path: &Path) -> std::io::Result<std::path::PathBuf> {
    if path.components().count() == 1
        && !path.is_absolute()
        && let Some(paths) = std::env::var_os("PATH")
    {
        #[cfg(windows)]
        let pathext: Vec<String> = std::env::var("PATHEXT")
            .unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD".to_owned())
            .split(';')
            .filter(|s| !s.is_empty())
            .map(|s| s.to_ascii_lowercase())
            .collect();
        for dir in std::env::split_paths(&paths) {
            let candidate = dir.join(path);
            if let Ok(c) = candidate.canonicalize()
                && c.is_file()
            {
                return Ok(c);
            }
            #[cfg(windows)]
            {
                let has_ext = path.extension().is_some_and(|e| !e.is_empty());
                if !has_ext {
                    for ext in &pathext {
                        let mut name = path.as_os_str().to_os_string();
                        name.push(ext);
                        let cand = dir.join(std::path::PathBuf::from(name));
                        if let Ok(c) = cand.canonicalize()
                            && c.is_file()
                        {
                            return Ok(c);
                        }
                    }
                }
            }
        }
    }
    path.canonicalize()
}

/// The deepest ancestor that still has to be verified on this platform.
///
/// Android's module data lives under `/data/adb`, but `/data` belongs to the
/// `system` user (uid 1000), so a walk up to `/` can never pass the
/// root-ownership check there. Paths under `/data/adb` are therefore trusted
/// from that directory down: `/data/adb` itself must still be root-owned and
/// not group/other-writable, and every directory below it is checked as usual.
/// Other platforms (and paths outside `/data/adb`) keep the full walk.
#[cfg(all(unix, target_os = "android"))]
fn trust_root() -> Option<&'static Path> {
    Some(Path::new("/data/adb"))
}
#[cfg(all(unix, not(target_os = "android")))]
fn trust_root() -> Option<&'static Path> {
    None
}

/// Where the ancestor walk stops (inclusive), for `canonical` under
/// `trust_root`. `None` keeps the walk up to `/`. `Path::starts_with` compares
/// whole components, so `/data/adbfoo` is not under `/data/adb`.
#[cfg(unix)]
fn ancestor_walk_boundary(
    canonical: &Path,
    trust_root: Option<&Path>,
) -> Option<std::path::PathBuf> {
    let root = trust_root?;
    canonical.starts_with(root).then(|| root.to_path_buf())
}

#[cfg(unix)]
#[derive(Debug, Clone, Copy)]
struct AncestorMetadata {
    is_dir: bool,
    uid: u32,
    mode: u32,
}

#[cfg(unix)]
fn inspect_ancestor(ancestor: &Path) -> std::io::Result<AncestorMetadata> {
    use std::os::unix::fs::MetadataExt;

    let md = std::fs::metadata(ancestor)?;
    Ok(AncestorMetadata {
        is_dir: md.is_dir(),
        uid: md.uid(),
        mode: md.mode(),
    })
}

/// The ownership/writability policy for one ancestor directory. `is_boundary`
/// marks the trust root that ends the walk: it replaces everything above it, so
/// it gets no sticky-bit exception and must itself be root-owned and not
/// group/other-writable.
#[cfg(unix)]
fn check_ancestor(
    meta: AncestorMetadata,
    strict_root: bool,
    is_boundary: bool,
) -> std::io::Result<()> {
    if !meta.is_dir {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "path ancestor is not a directory",
        ));
    }
    let euid = unsafe { libc::geteuid() };
    let trusted_dir_uid =
        meta.uid == 0 || (!strict_root && cfg!(debug_assertions) && meta.uid == euid);
    if !trusted_dir_uid {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "path ancestor is not owned by a trusted user",
        ));
    }
    let group_writable = meta.mode & 0o020 != 0;
    let other_writable = meta.mode & 0o002 != 0;
    if is_boundary {
        if meta.uid != 0 || group_writable || other_writable {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "path ancestor trust root is not root-owned or is group/other-writable",
            ));
        }
        return Ok(());
    }
    let sticky = meta.mode & 0o1000 != 0;
    let sticky_owner_ok =
        meta.uid == 0 || (!strict_root && cfg!(debug_assertions) && meta.uid == euid);
    let sticky_ok = sticky && sticky_owner_ok;
    if (group_writable || other_writable) && !sticky_ok {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "path ancestor is group/other-writable",
        ));
    }
    Ok(())
}

/// Walk `canonical`'s ancestors, checking each one, and stop after the trust
/// boundary. `inspect` supplies the metadata so the boundary policy is testable
/// without the real `/data/adb`.
#[cfg(unix)]
fn verify_ancestor_walk(
    canonical: &Path,
    strict_root: bool,
    boundary: Option<&Path>,
    mut inspect: impl FnMut(&Path) -> std::io::Result<AncestorMetadata>,
) -> std::io::Result<()> {
    // The path itself is the trust root: the caller already checked it, so no
    // ancestor above it may be inspected.
    if boundary == Some(canonical) {
        return Ok(());
    }
    for ancestor in canonical.ancestors().skip(1) {
        let is_boundary = boundary == Some(ancestor);
        let meta = inspect(ancestor)?;
        check_ancestor(meta, strict_root, is_boundary)?;
        if is_boundary {
            break;
        }
    }
    Ok(())
}

#[cfg(unix)]
fn verify_unix_ancestor_dirs(canonical: &Path, strict_root: bool) -> std::io::Result<()> {
    let boundary = ancestor_walk_boundary(canonical, trust_root());
    verify_ancestor_walk(
        canonical,
        strict_root,
        boundary.as_deref(),
        inspect_ancestor,
    )
}

#[cfg(target_os = "windows")]
fn normalize_windows_path_for_compare(path: &str) -> String {
    let mut p = path.replace('/', "\\");
    if let Some(rest) = p.strip_prefix(r"\\?\UNC\") {
        p = format!(r"\\{rest}");
    } else if let Some(rest) = p.strip_prefix(r"\\?\") {
        p = rest.to_owned();
    }
    if p.len() > 1 && p.ends_with('\\') {
        p.pop();
    }
    p.to_ascii_lowercase()
}

#[cfg(target_os = "windows")]
fn is_under_trusted_windows_install_root(canonical: &Path) -> bool {
    let canon_lc = normalize_windows_path_for_compare(&canonical.to_string_lossy());
    let mut trusted_roots: Vec<String> = [
        "ProgramFiles",
        "ProgramFiles(x86)",
        "ProgramW6432",
        "SystemRoot",
        "WINDIR",
    ]
    .into_iter()
    .filter_map(|k| std::env::var(k).ok())
    .map(|v| normalize_windows_path_for_compare(&v))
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
    trusted_roots
        .iter()
        .any(|root| &canon_lc == root || canon_lc.starts_with(&format!("{root}\\")))
}

#[cfg(unix)]
pub fn verify_trusted_dir(path: &Path) -> std::io::Result<std::path::PathBuf> {
    let canonical = path.canonicalize()?;
    let md = std::fs::metadata(&canonical)?;
    if !md.is_dir() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "path is not a directory",
        ));
    }
    {
        use std::os::unix::fs::MetadataExt;
        let mode = md.mode();
        if mode & 0o022 != 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "directory is group/other-writable (mode {:o})",
                    mode & 0o7777
                ),
            ));
        }
        let uid = md.uid();
        if uid != 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "directory is not owned by root",
            ));
        }
        verify_unix_ancestor_dirs(&canonical, true)?;
    }
    Ok(canonical)
}

fn verify_trusted_executable(path: &Path, trust: ExecTrust) -> std::io::Result<std::path::PathBuf> {
    let canonical = resolve_executable(path)?;
    let md = std::fs::metadata(&canonical)?;
    if !md.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "executable is not a regular file",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let mode = md.mode();
        if mode & 0o022 != 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "executable is group/other-writable (mode {:o})",
                    mode & 0o7777
                ),
            ));
        }
        if mode & 0o111 == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "executable is not executable",
            ));
        }
        let uid = md.uid();
        match trust {
            ExecTrust::Privileged => {
                let euid = unsafe { libc::geteuid() };
                let trusted_uid = uid == 0 || (cfg!(debug_assertions) && uid == euid);
                if !trusted_uid {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "executable is not owned by a trusted user",
                    ));
                }
                verify_unix_ancestor_dirs(&canonical, false)?;
            }
            ExecTrust::UserOwned => {
                // Unprivileged GUI launch: the user owns the core. Do not require
                // root-owned dirs/files, but keep the basic file sanity checks above.
                let _ = uid;
            }
        }
    }
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        if md.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "executable is a reparse point",
            ));
        }
        if matches!(trust, ExecTrust::Privileged)
            && !is_under_trusted_windows_install_root(&canonical)
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "executable is outside a trusted Windows install root",
            ));
        }
    }
    Ok(canonical)
}

/// Trust policy for executable resolution/verification. Privileged helper
/// launches must reject user-replaceable binaries; unprivileged user launches
/// must still allow a user-owned core.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecTrust {
    /// Enforce trusted ownership and non-writable executable/location.
    Privileged,
    /// Allow a user-owned executable (unprivileged GUI path).
    UserOwned,
}

/// Build the `tokio::process::Command` for a long-running core/tun2socks child:
/// argv + env, stdin null, stdout+stderr redirected (truncating) to `log_path`, and
/// the `kill_on_drop` flag. On Unix it stamps `PR_SET_PDEATHSIG` (see
/// [`die_with_parent`]) into the forked child, so every data-path child is reaped
/// when its parent helper dies — no per-call-site pre_exec plumbing. The log file
/// is opened with `O_NOFOLLOW` so a planted symlink cannot redirect a privileged
/// truncation/write.
fn build_logged_command(
    argv: &[String],
    env: &HashMap<String, String>,
    log_path: impl AsRef<Path>,
    kill_on_drop: bool,
    trust: ExecTrust,
) -> std::io::Result<Command> {
    if argv.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "empty argv",
        ));
    }
    let exe = verify_trusted_executable(Path::new(&argv[0]), trust)?;
    let log_path = log_path.as_ref();
    let log = open_log_file_nofollow(log_path, true)?;
    let err = log.try_clone()?;
    let mut cmd = Command::new(&exe);
    cmd.args(&argv[1..]);
    set_env(&mut cmd, env);
    cmd.stdin(Stdio::null());
    cmd.stdout(Stdio::from(log));
    cmd.stderr(Stdio::from(err));
    cmd.kill_on_drop(kill_on_drop);
    hide_console(&mut cmd);
    // SAFETY: die_with_parent is async-signal-safe per the pre_exec contract.
    #[cfg(unix)]
    unsafe {
        cmd.pre_exec(die_with_parent);
    }
    Ok(cmd)
}

/// Reject if any existing component of `path` is a symlink/reparse point. This
/// covers directory symlinks (the leaf is separately protected by O_NOFOLLOW on
/// Unix / reparse-point attribute check on Windows). The walk is best-effort:
/// missing components are ignored (they will be created). There is a TOCTOU
/// window between this check and the actual open; the leaf-side no-follow open
/// is the hard guarantee.
/// Rejects if any existing component of `path` is a symlink. Missing
/// components are ignored (they will be created). Used to keep privileged
/// runtime-dir writes from following a symlinked ancestor.
pub fn reject_symlink_components(path: &Path) -> std::io::Result<()> {
    let mut cur = std::path::PathBuf::new();
    for comp in path.components() {
        cur.push(comp);
        match std::fs::symlink_metadata(&cur) {
            Ok(md) if md.file_type().is_symlink() => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!("refusing symlinked path component: {}", cur.display()),
                ));
            }
            Ok(_) | Err(_) => {}
        }
    }
    Ok(())
}

/// Open a log file for write+append, refusing to follow a trailing symlink.
/// When `truncate` is true the file is truncated (fresh spawn); otherwise it is
/// opened/created preserving content. The handle is always append-mode so
/// in-place trims keep writes at EOF. On Unix, `O_NOFOLLOW` rejects a symlink
/// final component (ELOOP) and the opened fd is verified to be a regular file.
/// On Windows, a reparse point is rejected before writing.
fn open_log_file_nofollow(path: &Path, truncate: bool) -> std::io::Result<std::fs::File> {
    if let Some(parent) = path.parent() {
        // Validate existing ancestors before and after creation so a symlinked
        // ancestor cannot redirect create_dir_all into an attacker location.
        reject_symlink_components(parent)?;
        std::fs::create_dir_all(parent)?;
        reject_symlink_components(parent)?;
    }
    reject_symlink_components(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut opts = std::fs::OpenOptions::new();
        opts.create(true).write(true).append(true);
        // O_TRUNC via custom_flags: std rejects append+truncate as an OpenOptions
        // combination, but Linux allows O_APPEND|O_TRUNC (truncate on open, append
        // on writes) which is exactly what we want.
        let mut flags = libc::O_NOFOLLOW | libc::O_CLOEXEC;
        if truncate {
            flags |= libc::O_TRUNC;
        }
        opts.custom_flags(flags);
        opts.mode(0o600);
        let f = opts.open(path)?;
        let md = f.metadata()?;
        if !md.is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "refusing to write log through a non-regular file",
            ));
        }
        Ok(f)
    }
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
        // Open the final component as a reparse point so a symlink/junction is
        // never followed (the pre-open metadata check alone is TOCTOU-prone).
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;

        let validate = |f: &std::fs::File| -> std::io::Result<()> {
            let md = f.metadata()?;
            if !md.is_file() || md.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "refusing to write log through a non-regular/reparse file",
                ));
            }
            Ok(())
        };

        if truncate {
            // Truncate first, then reopen with append-only access so the child's
            // inherited handle keeps writing at EOF after an in-place trim. Both
            // opens use FILE_FLAG_OPEN_REPARSE_POINT and validate the handle.
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true)
                .create(true)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
            let f = opts.open(path)?;
            validate(&f)?;
            f.set_len(0)?;
            drop(f);

            let mut opts = std::fs::OpenOptions::new();
            opts.append(true)
                .create(true)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
            let f = opts.open(path)?;
            validate(&f)?;
            Ok(f)
        } else {
            let mut opts = std::fs::OpenOptions::new();
            opts.append(true)
                .create(true)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
            let f = opts.open(path)?;
            validate(&f)?;
            Ok(f)
        }
    }
    #[cfg(not(any(unix, target_os = "windows")))]
    {
        let mut opts = std::fs::OpenOptions::new();
        if truncate {
            opts.write(true).create(true).truncate(true);
        } else {
            opts.write(true).create(true).append(true);
        }
        opts.open(path)
    }
}

/// Spawn a long-running process (core/tun2socks) with `env`, its stdout+stderr
/// redirected (truncating) to `log_path`. The child dies with its parent: on Unix
/// via `PR_SET_PDEATHSIG` (see [`die_with_parent`]), on Windows via the parent's
/// kill-on-close job (see [`job`]). Returns the live [`Child`] so the caller can
/// record its pid and supervise it.
/// `kill_on_drop` ties the OS process lifetime to the returned [`Child`] handle:
/// for ephemeral diagnostic cores (ping/speed) the handle may be dropped by a
/// cancelled future — e.g. the client's WS frame is dropped mid-test — and
/// without this the `sing-box` would leak and pile up. Long-running supervised
/// processes (the active core, tun2socks) pass `false`: their pid is persisted
/// and they must outlive the spawning scope.
pub async fn spawn_logged(
    argv: &[String],
    env: &HashMap<String, String>,
    log_path: impl AsRef<Path>,
    kill_on_drop: bool,
    trust: ExecTrust,
) -> std::io::Result<Child> {
    let mut cmd = build_logged_command(argv, env, log_path, kill_on_drop, trust)?;
    #[cfg(windows)]
    {
        job::spawn_in_job(&mut cmd)
    }
    #[cfg(not(windows))]
    {
        cmd.spawn()
    }
}

/// The Windows counterpart of [`die_with_parent`]. Windows never kills children
/// with their parent, so every `spawn_logged` child joins one job object flagged
/// `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, and this process holds the only handle to
/// it. When the process ends for any reason, a crash or `TerminateProcess`
/// included, the kernel closes that handle and terminates every process in the
/// job, grandchildren too. No graceful window is needed: the wintun driver
/// reclaims a dead core's adapter.
/// <https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-jobobject_basic_limit_information>
#[cfg(windows)]
mod job {
    use std::sync::OnceLock;

    use kasumi_log::ks_warn;

    use crate::targets::PROC as AREA;

    use tokio::process::{Child, Command};
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, TH32CS_SNAPTHREAD, THREADENTRY32, Thread32First, Thread32Next,
    };
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
        SetInformationJobObject,
    };
    use windows_sys::Win32::System::Threading::{
        CREATE_NO_WINDOW, CREATE_SUSPENDED, OpenThread, ResumeThread, THREAD_SUSPEND_RESUME,
    };

    struct Job(HANDLE);
    // SAFETY: a job handle names a kernel object and is usable from any thread.
    unsafe impl Send for Job {}
    unsafe impl Sync for Job {}

    /// Never closed: the handle has to live exactly as long as this process.
    static PARENT_JOB: OnceLock<Option<Job>> = OnceLock::new();

    pub(super) fn parent_job() -> Option<HANDLE> {
        PARENT_JOB
            .get_or_init(|| match kill_on_close_job() {
                Ok(h) => Some(Job(h)),
                Err(e) => {
                    ks_warn!(AREA, "no job object, children can outlive a crash: {e}");
                    None
                }
            })
            .as_ref()
            .map(|j| j.0)
    }

    /// A new unnamed job whose processes die when its last handle closes. Null
    /// security attributes make the handle non-inheritable, so no child can keep
    /// the job open after this process is gone.
    pub(super) fn kill_on_close_job() -> std::io::Result<HANDLE> {
        // SAFETY: Win32 calls on a handle we own; `info` outlives the call.
        unsafe {
            let job = CreateJobObjectW(std::ptr::null(), std::ptr::null());
            if job.is_null() {
                return Err(std::io::Error::last_os_error());
            }
            let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            let ok = SetInformationJobObject(
                job,
                JobObjectExtendedLimitInformation,
                (&raw const info).cast(),
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            );
            if ok == 0 {
                let e = std::io::Error::last_os_error();
                CloseHandle(job);
                return Err(e);
            }
            Ok(job)
        }
    }

    /// Spawn `cmd` suspended, put it in the job, then let it run, so it can't
    /// start a process of its own before it is in the job (children of a job
    /// member join the job, <https://learn.microsoft.com/en-us/windows/win32/procthread/job-objects>).
    /// A process that already belongs to a job, e.g. because this one was started
    /// inside a job, can join a second one since Windows 8
    /// (<https://learn.microsoft.com/en-us/windows/win32/procthread/nested-jobs>).
    /// A failed assignment only loses the crash guarantee, so the child still runs.
    pub(super) fn spawn_in_job(cmd: &mut Command) -> std::io::Result<Child> {
        cmd.creation_flags(CREATE_NO_WINDOW | CREATE_SUSPENDED);
        let mut child = cmd.spawn()?;
        let (Some(process), Some(pid)) = (child.raw_handle(), child.id()) else {
            return Ok(child);
        };
        if let Some(job) = parent_job() {
            // SAFETY: both handles are open; `child` owns `process`.
            if unsafe { AssignProcessToJobObject(job, process as HANDLE) } == 0 {
                ks_warn!(
                    AREA,
                    "pid {pid} is not in the parent job: {}",
                    std::io::Error::last_os_error()
                );
            }
        }
        if let Err(e) = resume_threads(pid) {
            let _ = child.start_kill();
            return Err(e);
        }
        Ok(child)
    }

    /// Resume a process created with `CREATE_SUSPENDED`. Only threads can be
    /// resumed, and `std` closes the main thread's handle right after
    /// `CreateProcessW`, so the thread is looked up again by owner pid.
    fn resume_threads(pid: u32) -> std::io::Result<()> {
        // SAFETY: the snapshot and every thread handle are closed on all paths.
        unsafe {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
            if snap == INVALID_HANDLE_VALUE {
                return Err(std::io::Error::last_os_error());
            }
            let mut entry: THREADENTRY32 = std::mem::zeroed();
            entry.dwSize = size_of::<THREADENTRY32>() as u32;
            let mut resumed = 0;
            let mut more = Thread32First(snap, &mut entry) != 0;
            while more {
                if entry.th32OwnerProcessID == pid {
                    let thread = OpenThread(THREAD_SUSPEND_RESUME, 0, entry.th32ThreadID);
                    if !thread.is_null() {
                        if ResumeThread(thread) != u32::MAX {
                            resumed += 1;
                        }
                        CloseHandle(thread);
                    }
                }
                more = Thread32Next(snap, &mut entry) != 0;
            }
            CloseHandle(snap);
            if resumed == 0 {
                return Err(std::io::Error::other(format!(
                    "could not resume suspended pid {pid}"
                )));
            }
            Ok(())
        }
    }
}

/// POSIX process identity: a pid's executable is matched by `(dev, ino)` of
/// `/proc/<pid>/exe` and `/proc/<pid>/stat` start time, pinned via `pidfd_open`
/// (falling back to `kill(2)` only on `ENOSYS`). Termination is `SIGTERM` (when
/// `graceful`) then `SIGKILL`, waiting for confirmed exit before removing the pidfile.
#[cfg(unix)]
mod imp {
    use crate::targets::PROC as AREA;

    use std::io::ErrorKind;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::os::unix::fs::MetadataExt;
    use std::path::Path;
    use std::time::Duration;

    use tokio::io::Interest;
    use tokio::io::unix::AsyncFd;

    use super::remove_pidfile;

    const GRACE_WAIT: Duration = Duration::from_secs(2);
    const KILL_WAIT: Duration = Duration::from_secs(2);
    const POLL_STEP: Duration = Duration::from_millis(25);

    pub(super) struct KillOpts {
        pub grace_timeout: Duration,
        pub kill_timeout: Duration,
        #[cfg(test)]
        pub force_signal_errno: Option<i32>,
        #[cfg(test)]
        pub suppress_signal: bool,
        #[cfg(test)]
        pub force_pidfd_enosys: bool,
        #[cfg(test)]
        pub force_pidfd_not_ready: bool,
        #[cfg(test)]
        pub force_exe_gone: bool,
        #[cfg(test)]
        pub force_zombie_on_recheck: bool,
    }

    impl Default for KillOpts {
        fn default() -> Self {
            Self {
                grace_timeout: GRACE_WAIT,
                kill_timeout: KILL_WAIT,
                #[cfg(test)]
                force_signal_errno: None,
                #[cfg(test)]
                suppress_signal: false,
                #[cfg(test)]
                force_pidfd_enosys: false,
                #[cfg(test)]
                force_pidfd_not_ready: false,
                #[cfg(test)]
                force_exe_gone: false,
                #[cfg(test)]
                force_zombie_on_recheck: false,
            }
        }
    }

    fn is_gone_err(e: &std::io::Error) -> bool {
        e.kind() == ErrorKind::NotFound || e.raw_os_error() == Some(libc::ESRCH)
    }

    /// `(dev, ino)` of a path (following symlinks), returning `Ok(None)` when
    /// missing and propagating other inspection errors.
    async fn dev_ino(path: impl AsRef<Path>) -> std::io::Result<Option<(u64, u64)>> {
        match tokio::fs::metadata(path).await {
            Ok(m) => Ok(Some((m.dev(), m.ino()))),
            Err(e) if is_gone_err(&e) => Ok(None),
            Err(e) => Err(e),
        }
    }

    pub async fn pid_matches_bin(pid: i32, bin: &Path) -> bool {
        let Ok(Some(exe)) = dev_ino(format!("/proc/{pid}/exe")).await else {
            return false;
        };
        matches!(dev_ino(bin).await, Ok(Some(b)) if b == exe)
    }

    pub async fn pid_matches_bin_with_launch_id(
        pid: i32,
        expected_launch_id: u64,
        bin: &Path,
    ) -> bool {
        match read_proc_stat(pid).await {
            Ok(ProcStat::Alive { starttime }) if starttime == expected_launch_id => {}
            _ => return false,
        }
        pid_matches_bin(pid, bin).await
    }

    pub async fn capture_launch_id(pid: i32) -> Option<u64> {
        match read_proc_stat(pid).await {
            Ok(ProcStat::Alive { starttime } | ProcStat::ZombieLeader { starttime }) => {
                Some(starttime)
            }
            _ => None,
        }
    }

    /// Parse `(state, starttime)` from raw `/proc/<pid>/stat` bytes.
    /// Field 2 (`comm`) is enclosed in `(...)` and may contain arbitrary non-UTF-8
    /// bytes, spaces, or `)`, so we locate the final `b')'` byte and parse only
    /// the ASCII fields that follow it: index 0 is field 3 (`state`), index 19 is
    /// field 22 (`starttime`).
    pub(super) fn parse_proc_stat(stat: &[u8]) -> Option<(u8, u64)> {
        let rparen = stat.iter().rposition(|&b| b == b')')?;
        let rest = stat.get(rparen + 1..)?;
        let rest_str = std::str::from_utf8(rest).ok()?;
        let fields: Vec<&str> = rest_str.split_whitespace().collect();
        let state_str = *fields.first()?;
        if state_str.len() != 1 {
            return None;
        }
        let state = state_str.as_bytes()[0];
        let starttime = fields.get(19)?.parse::<u64>().ok()?;
        Some((state, starttime))
    }

    enum ProcStat {
        Alive { starttime: u64 },
        ZombieLeader { starttime: u64 },
        Gone,
    }

    async fn read_proc_stat(pid: i32) -> anyhow::Result<ProcStat> {
        let stat_path = format!("/proc/{pid}/stat");
        let raw = match tokio::fs::read(&stat_path).await {
            Ok(bytes) => bytes,
            Err(e) if is_gone_err(&e) => return Ok(ProcStat::Gone),
            Err(e) => {
                return Err(anyhow::Error::new(e).context(format!("failed to read {stat_path}")));
            }
        };
        let (state, starttime) =
            parse_proc_stat(&raw).ok_or_else(|| anyhow::anyhow!("failed to parse {stat_path}"))?;
        match state {
            b'X' | b'x' => Ok(ProcStat::Gone),
            b'Z' => Ok(ProcStat::ZombieLeader { starttime }),
            _ => Ok(ProcStat::Alive { starttime }),
        }
    }

    enum ExeCheck {
        Matches,
        Mismatch,
        Gone,
    }

    async fn check_proc_exe(pid: i32, bins: &[String]) -> anyhow::Result<ExeCheck> {
        let exe_path = format!("/proc/{pid}/exe");
        let Some(exe_id) = dev_ino(&exe_path)
            .await
            .map_err(|e| anyhow::Error::new(e).context(format!("failed to inspect {exe_path}")))?
        else {
            return Ok(ExeCheck::Gone);
        };
        let mut first_err: Option<anyhow::Error> = None;
        for bin in bins {
            match dev_ino(bin).await {
                Ok(Some(bin_id)) if bin_id == exe_id => return Ok(ExeCheck::Matches),
                Ok(_) => {}
                Err(e) => {
                    if first_err.is_none() {
                        first_err = Some(
                            anyhow::Error::new(e)
                                .context(format!("failed to inspect candidate binary {bin}")),
                        );
                    }
                }
            }
        }
        if let Some(err) = first_err {
            return Err(err);
        }
        Ok(ExeCheck::Mismatch)
    }

    pub(super) enum VerifyResult {
        Same,
        GoneOrMismatch,
    }

    /// [`check_proc_exe`], with the executable-inspection result overridden when a
    /// test asks for it (a live pid's exe link is only unreachable in a race).
    async fn exe_check(pid: i32, bins: &[String], opts: &KillOpts) -> anyhow::Result<ExeCheck> {
        #[cfg(test)]
        if opts.force_exe_gone {
            return Ok(ExeCheck::Gone);
        }
        #[cfg(not(test))]
        let _ = opts;
        check_proc_exe(pid, bins).await
    }

    /// [`read_proc_stat`] as the post-inspection re-check, with a test-only override
    /// that reports a zombie leader for a process that still answers as alive — the
    /// alive-to-zombie transition that races the executable inspection.
    async fn recheck_proc_stat(pid: i32, opts: &KillOpts) -> anyhow::Result<ProcStat> {
        #[cfg(not(test))]
        let _ = opts;
        match read_proc_stat(pid).await? {
            #[cfg(test)]
            ProcStat::Alive { starttime } if opts.force_zombie_on_recheck => {
                Ok(ProcStat::ZombieLeader { starttime })
            }
            stat => Ok(stat),
        }
    }

    pub(super) async fn verify_after_pidfd_open(
        pid: i32,
        pidfd: RawFd,
        bins: &[String],
        expected_start: u64,
        opts: &KillOpts,
    ) -> anyhow::Result<VerifyResult> {
        match read_proc_stat(pid).await? {
            ProcStat::Gone => return Ok(VerifyResult::GoneOrMismatch),
            ProcStat::Alive { starttime } | ProcStat::ZombieLeader { starttime }
                if starttime != expected_start =>
            {
                return Ok(VerifyResult::GoneOrMismatch);
            }
            ProcStat::ZombieLeader { .. } => {
                // A zombie leader has already dropped its mm, so its executable can
                // no longer be read; only pidfd readiness can confirm that the whole
                // process (worker threads included) is gone.
                return if pidfd_ready(pidfd, opts)? {
                    Ok(VerifyResult::GoneOrMismatch)
                } else {
                    anyhow::bail!(
                        "process {pid} leader is a zombie and its executable cannot be verified; exit cannot be confirmed"
                    );
                };
            }
            ProcStat::Alive { .. } => {}
        }
        match exe_check(pid, bins, opts).await? {
            ExeCheck::Matches => Ok(VerifyResult::Same),
            ExeCheck::Mismatch => Ok(VerifyResult::GoneOrMismatch),
            ExeCheck::Gone => {
                if pidfd_ready(pidfd, opts)? {
                    return Ok(VerifyResult::GoneOrMismatch);
                }
                // Without an inspected executable only a ready pidfd confirms the
                // exit: a process still there — a live one or a zombie leader — is
                // unconfirmed, so never report it as verified.
                match recheck_proc_stat(pid, opts).await? {
                    ProcStat::Alive { starttime } | ProcStat::ZombieLeader { starttime }
                        if starttime == expected_start =>
                    {
                        anyhow::bail!(
                            "process {pid} is alive but its executable cannot be verified; exit cannot be confirmed"
                        );
                    }
                    _ => Ok(VerifyResult::GoneOrMismatch),
                }
            }
        }
    }

    pub(super) enum NoPidfdVerify {
        Same,
        GoneOrMismatch,
        ZombieLeader,
    }

    pub(super) async fn verify_same_process_no_pidfd(
        pid: i32,
        bins: &[String],
        expected_start: u64,
        opts: &KillOpts,
    ) -> anyhow::Result<NoPidfdVerify> {
        match read_proc_stat(pid).await? {
            ProcStat::Gone => return Ok(NoPidfdVerify::GoneOrMismatch),
            ProcStat::Alive { starttime } | ProcStat::ZombieLeader { starttime }
                if starttime != expected_start =>
            {
                return Ok(NoPidfdVerify::GoneOrMismatch);
            }
            ProcStat::ZombieLeader { .. } => return Ok(NoPidfdVerify::ZombieLeader),
            ProcStat::Alive { .. } => {}
        }
        match exe_check(pid, bins, opts).await? {
            ExeCheck::Matches => Ok(NoPidfdVerify::Same),
            ExeCheck::Mismatch => Ok(NoPidfdVerify::GoneOrMismatch),
            // Nothing can confirm the exit without a pidfd, so keep the pidfile and
            // make the caller report it rather than signal an unverified process.
            ExeCheck::Gone => match recheck_proc_stat(pid, opts).await? {
                ProcStat::Alive { starttime } | ProcStat::ZombieLeader { starttime }
                    if starttime == expected_start =>
                {
                    Ok(NoPidfdVerify::ZombieLeader)
                }
                _ => Ok(NoPidfdVerify::GoneOrMismatch),
            },
        }
    }

    enum PreKillCheck {
        Proceed,
        ExitedOrMismatch,
    }

    async fn verify_before_sigkill(
        pid: i32,
        pidfd: RawFd,
        bins: &[String],
        expected_start: u64,
        opts: &KillOpts,
    ) -> anyhow::Result<PreKillCheck> {
        if pidfd_ready(pidfd, opts)? {
            return Ok(PreKillCheck::ExitedOrMismatch);
        }
        match verify_after_pidfd_open(pid, pidfd, bins, expected_start, opts).await? {
            VerifyResult::Same => Ok(PreKillCheck::Proceed),
            VerifyResult::GoneOrMismatch => Ok(PreKillCheck::ExitedOrMismatch),
        }
    }

    pub(super) enum PidfdOpen {
        Opened(OwnedFd),
        Gone,
        Unsupported,
    }

    pub(super) fn open_pidfd(pid: i32, opts: &KillOpts) -> anyhow::Result<PidfdOpen> {
        #[cfg(test)]
        if opts.force_pidfd_enosys {
            return Ok(PidfdOpen::Unsupported);
        }
        #[cfg(not(test))]
        let _ = opts;

        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            // SAFETY: pidfd_open(pid, 0) returns a new fd or -1 with errno.
            let fd = unsafe {
                libc::syscall(libc::SYS_pidfd_open, pid as libc::c_int, 0 as libc::c_uint)
            };
            if fd >= 0 {
                // SAFETY: pidfd_open returned a valid owned file descriptor.
                return Ok(PidfdOpen::Opened(unsafe {
                    OwnedFd::from_raw_fd(fd as RawFd)
                }));
            }
            let err = std::io::Error::last_os_error();
            match err.raw_os_error() {
                Some(libc::ESRCH) => Ok(PidfdOpen::Gone),
                Some(libc::ENOSYS) => Ok(PidfdOpen::Unsupported),
                _ => {
                    Err(anyhow::Error::new(err).context(format!("pidfd_open failed for pid {pid}")))
                }
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            let _ = pid;
            Ok(PidfdOpen::Unsupported)
        }
    }

    enum SignalOutcome {
        Sent,
        AlreadyExited,
        Unsupported,
    }

    fn send_pidfd_signal(pidfd: RawFd, sig: i32, opts: &KillOpts) -> anyhow::Result<SignalOutcome> {
        #[cfg(test)]
        {
            if let Some(errno) = opts.force_signal_errno {
                let err = std::io::Error::from_raw_os_error(errno);
                if errno == libc::ESRCH {
                    return Ok(SignalOutcome::AlreadyExited);
                }
                return Err(anyhow::Error::new(err).context(format!("signal {sig} failed")));
            }
            if opts.suppress_signal {
                return Ok(SignalOutcome::Sent);
            }
        }
        #[cfg(not(test))]
        let _ = opts;

        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            // SAFETY: pidfd_send_signal(pidfd, sig, NULL, 0).
            let rc = unsafe {
                libc::syscall(
                    libc::SYS_pidfd_send_signal,
                    pidfd,
                    sig as libc::c_int,
                    std::ptr::null::<libc::siginfo_t>(),
                    0 as libc::c_uint,
                )
            };
            if rc == 0 {
                return Ok(SignalOutcome::Sent);
            }
            let err = std::io::Error::last_os_error();
            match err.raw_os_error() {
                Some(libc::ESRCH) => Ok(SignalOutcome::AlreadyExited),
                Some(libc::ENOSYS) => Ok(SignalOutcome::Unsupported),
                _ => {
                    Err(anyhow::Error::new(err).context(format!("pidfd_send_signal({sig}) failed")))
                }
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            let _ = (pidfd, sig);
            Ok(SignalOutcome::Unsupported)
        }
    }

    fn send_kill_signal(pid: i32, sig: i32, opts: &KillOpts) -> anyhow::Result<SignalOutcome> {
        #[cfg(test)]
        {
            if let Some(errno) = opts.force_signal_errno {
                let err = std::io::Error::from_raw_os_error(errno);
                if errno == libc::ESRCH {
                    return Ok(SignalOutcome::AlreadyExited);
                }
                return Err(anyhow::Error::new(err).context(format!("kill({pid}, {sig}) failed")));
            }
            if opts.suppress_signal {
                return Ok(SignalOutcome::Sent);
            }
        }
        #[cfg(not(test))]
        let _ = opts;

        // SAFETY: pid > 0 was verified by the caller.
        let rc = unsafe { libc::kill(pid as libc::c_int, sig as libc::c_int) };
        if rc == 0 {
            return Ok(SignalOutcome::Sent);
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ESRCH) {
            return Ok(SignalOutcome::AlreadyExited);
        }
        Err(anyhow::Error::new(err).context(format!("kill({pid}, {sig}) failed")))
    }

    /// [`pidfd_exited`], with the answer overridden when a test asks for it: a
    /// zombie leader whose workers still run reports its pidfd as not ready, which
    /// needs a real multithreaded process to reproduce otherwise.
    fn pidfd_ready(pidfd: RawFd, opts: &KillOpts) -> std::io::Result<bool> {
        #[cfg(test)]
        if opts.force_pidfd_not_ready {
            return Ok(false);
        }
        #[cfg(not(test))]
        let _ = opts;
        pidfd_exited(pidfd)
    }

    fn pidfd_exited(pidfd: RawFd) -> std::io::Result<bool> {
        let mut pfd = libc::pollfd {
            fd: pidfd,
            events: libc::POLLIN,
            revents: 0,
        };
        loop {
            // SAFETY: pfd points to a valid pollfd struct for 1 fd.
            let rc = unsafe { libc::poll(&mut pfd, 1, 0) };
            if rc == 0 {
                return Ok(false);
            }
            if rc > 0 {
                if (pfd.revents & libc::POLLNVAL) != 0 {
                    return Err(std::io::Error::from_raw_os_error(libc::EBADF));
                }
                return Ok((pfd.revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0);
            }
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::EINTR) {
                return Err(err);
            }
        }
    }

    async fn wait_pidfd_async(
        async_fd: &AsyncFd<OwnedFd>,
        timeout: Duration,
    ) -> anyhow::Result<bool> {
        let fd = async_fd.get_ref().as_raw_fd();
        if pidfd_exited(fd)? {
            return Ok(true);
        }
        let fut = async {
            loop {
                let mut guard = async_fd.readable().await?;
                if pidfd_exited(fd)? {
                    return Ok::<bool, std::io::Error>(true);
                }
                guard.clear_ready();
            }
        };
        match tokio::time::timeout(timeout, fut).await {
            Ok(res) => Ok(res?),
            Err(_) => pidfd_exited(fd).map_err(Into::into),
        }
    }

    async fn wait_pidfd_poll(fd: RawFd, timeout: Duration) -> anyhow::Result<bool> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            if pidfd_exited(fd)? {
                return Ok(true);
            }
            let now = tokio::time::Instant::now();
            if now >= deadline {
                return Ok(false);
            }
            tokio::time::sleep((deadline - now).min(POLL_STEP)).await;
        }
    }

    enum PidfdWaiter {
        Async(AsyncFd<OwnedFd>),
        Poll(OwnedFd),
    }

    impl PidfdWaiter {
        fn new(fd: OwnedFd) -> Self {
            match AsyncFd::try_with_interest(fd, Interest::READABLE) {
                Ok(afd) => Self::Async(afd),
                Err(e) => Self::Poll(e.into_parts().0),
            }
        }

        fn raw_fd(&self) -> RawFd {
            match self {
                Self::Async(afd) => afd.get_ref().as_raw_fd(),
                Self::Poll(fd) => fd.as_raw_fd(),
            }
        }

        async fn wait_exit(&self, timeout: Duration) -> anyhow::Result<bool> {
            match self {
                Self::Async(afd) => wait_pidfd_async(afd, timeout).await,
                Self::Poll(fd) => wait_pidfd_poll(fd.as_raw_fd(), timeout).await,
            }
        }
    }

    enum WaitOutcome {
        Exited,
        TimedOutAlive,
        UnconfirmedZombie,
    }

    async fn wait_proc_exit(
        pid: i32,
        expected_start: u64,
        timeout: Duration,
    ) -> anyhow::Result<WaitOutcome> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let saw_zombie = match read_proc_stat(pid).await? {
                ProcStat::Gone => return Ok(WaitOutcome::Exited),
                ProcStat::Alive { starttime } | ProcStat::ZombieLeader { starttime }
                    if starttime != expected_start =>
                {
                    return Ok(WaitOutcome::Exited);
                }
                ProcStat::ZombieLeader { .. } => true,
                ProcStat::Alive { .. } => false,
            };
            let now = tokio::time::Instant::now();
            if now >= deadline {
                return Ok(if saw_zombie {
                    WaitOutcome::UnconfirmedZombie
                } else {
                    WaitOutcome::TimedOutAlive
                });
            }
            tokio::time::sleep((deadline - now).min(POLL_STEP)).await;
        }
    }

    async fn kill_via_pidfd(
        pid: i32,
        fd: OwnedFd,
        bins: &[String],
        expected_start: u64,
        graceful: bool,
        opts: &KillOpts,
    ) -> anyhow::Result<()> {
        let waiter = PidfdWaiter::new(fd);
        let raw_fd = waiter.raw_fd();

        if graceful {
            match send_pidfd_signal(raw_fd, libc::SIGTERM, opts)? {
                SignalOutcome::Sent => {
                    if waiter.wait_exit(opts.grace_timeout).await? {
                        return Ok(());
                    }
                }
                SignalOutcome::AlreadyExited => return Ok(()),
                SignalOutcome::Unsupported => {
                    drop(waiter);
                    return kill_via_libc(pid, bins, expected_start, graceful, opts).await;
                }
            }

            // A pidfd pins the process instance, not its executable image (an execve
            // during the SIGTERM grace window replaces the image in place). Revalidate
            // before escalating to SIGKILL; note this is still not an atomic
            // check-and-signal guarantee.
            match verify_before_sigkill(pid, raw_fd, bins, expected_start, opts).await? {
                PreKillCheck::Proceed => {}
                PreKillCheck::ExitedOrMismatch => return Ok(()),
            }
        }

        match send_pidfd_signal(raw_fd, libc::SIGKILL, opts)? {
            SignalOutcome::Sent => {
                if waiter.wait_exit(opts.kill_timeout).await? {
                    return Ok(());
                }
                anyhow::bail!("process {pid} did not exit after SIGKILL");
            }
            SignalOutcome::AlreadyExited => Ok(()),
            SignalOutcome::Unsupported => {
                drop(waiter);
                kill_via_libc(pid, bins, expected_start, false, opts).await
            }
        }
    }

    async fn kill_via_libc(
        pid: i32,
        bins: &[String],
        expected_start: u64,
        graceful: bool,
        opts: &KillOpts,
    ) -> anyhow::Result<()> {
        if graceful {
            match verify_same_process_no_pidfd(pid, bins, expected_start, opts).await? {
                NoPidfdVerify::Same => {}
                NoPidfdVerify::GoneOrMismatch => return Ok(()),
                NoPidfdVerify::ZombieLeader => {
                    anyhow::bail!(
                        "process {pid} leader is a zombie and exit cannot be confirmed without pidfd"
                    );
                }
            }
            match send_kill_signal(pid, libc::SIGTERM, opts)? {
                SignalOutcome::Sent => {
                    if matches!(
                        wait_proc_exit(pid, expected_start, opts.grace_timeout).await?,
                        WaitOutcome::Exited
                    ) {
                        return Ok(());
                    }
                }
                SignalOutcome::AlreadyExited => return Ok(()),
                SignalOutcome::Unsupported => unreachable!(),
            }
        }

        match verify_same_process_no_pidfd(pid, bins, expected_start, opts).await? {
            NoPidfdVerify::Same => {}
            NoPidfdVerify::GoneOrMismatch => return Ok(()),
            NoPidfdVerify::ZombieLeader => {
                anyhow::bail!(
                    "process {pid} leader is a zombie and exit cannot be confirmed without pidfd"
                );
            }
        }
        match send_kill_signal(pid, libc::SIGKILL, opts)? {
            SignalOutcome::Sent => {
                match wait_proc_exit(pid, expected_start, opts.kill_timeout).await? {
                    WaitOutcome::Exited => Ok(()),
                    WaitOutcome::TimedOutAlive => {
                        anyhow::bail!("process {pid} did not exit after SIGKILL")
                    }
                    WaitOutcome::UnconfirmedZombie => {
                        anyhow::bail!(
                            "process {pid} leader is a zombie and exit cannot be confirmed without pidfd"
                        )
                    }
                }
            }
            SignalOutcome::AlreadyExited => Ok(()),
            SignalOutcome::Unsupported => unreachable!(),
        }
    }

    pub(super) async fn kill_with_opts(
        pid: i32,
        expected_launch_id: u64,
        bins: &[String],
        pidfile: &Path,
        graceful: bool,
        opts: &KillOpts,
    ) -> anyhow::Result<()> {
        if bins.is_empty() {
            anyhow::bail!("no expected binaries provided for pid {pid}");
        }
        if pid <= 0 {
            remove_pidfile(pidfile).await?;
            return Ok(());
        }

        let zombie_leader = match read_proc_stat(pid).await? {
            ProcStat::Gone => {
                remove_pidfile(pidfile).await?;
                return Ok(());
            }
            ProcStat::Alive { starttime } => {
                if starttime != expected_launch_id {
                    remove_pidfile(pidfile).await?;
                    return Ok(());
                }
                false
            }
            ProcStat::ZombieLeader { starttime } => {
                if starttime != expected_launch_id {
                    remove_pidfile(pidfile).await?;
                    return Ok(());
                }
                true
            }
        };

        if !zombie_leader {
            match exe_check(pid, bins, opts).await? {
                ExeCheck::Matches => {}
                ExeCheck::Mismatch => {
                    remove_pidfile(pidfile).await?;
                    return Ok(());
                }
                ExeCheck::Gone => match recheck_proc_stat(pid, opts).await? {
                    // A zombie leader's executable cannot be checked either; only the
                    // pidfd below decides whether the whole process is gone.
                    ProcStat::ZombieLeader { starttime } if starttime == expected_launch_id => {}
                    // The exe link can vanish before the leader turns into a zombie;
                    // that does not confirm exit, so keep the pidfile and report it.
                    ProcStat::Alive { starttime } if starttime == expected_launch_id => {
                        anyhow::bail!(
                            "process {pid} is alive but its executable cannot be verified; exit cannot be confirmed"
                        );
                    }
                    _ => {
                        remove_pidfile(pidfile).await?;
                        return Ok(());
                    }
                },
            }
        }

        let pidfd = match open_pidfd(pid, opts)? {
            PidfdOpen::Opened(fd) => Some(fd),
            PidfdOpen::Gone => {
                remove_pidfile(pidfile).await?;
                return Ok(());
            }
            PidfdOpen::Unsupported => None,
        };

        if let Some(fd) = pidfd {
            if pidfd_ready(fd.as_raw_fd(), opts)? {
                remove_pidfile(pidfile).await?;
                return Ok(());
            }
            match verify_after_pidfd_open(pid, fd.as_raw_fd(), bins, expected_launch_id, opts)
                .await?
            {
                VerifyResult::Same => {}
                VerifyResult::GoneOrMismatch => {
                    drop(fd);
                    remove_pidfile(pidfile).await?;
                    return Ok(());
                }
            }
            kill_via_pidfd(pid, fd, bins, expected_launch_id, graceful, opts).await?;
        } else {
            match verify_same_process_no_pidfd(pid, bins, expected_launch_id, opts).await? {
                NoPidfdVerify::Same => {}
                NoPidfdVerify::GoneOrMismatch => {
                    remove_pidfile(pidfile).await?;
                    return Ok(());
                }
                NoPidfdVerify::ZombieLeader => {
                    anyhow::bail!(
                        "process {pid} leader is a zombie and exit cannot be confirmed without pidfd"
                    );
                }
            }
            kill_via_libc(pid, bins, expected_launch_id, graceful, opts).await?;
        }

        remove_pidfile(pidfile).await?;
        Ok(())
    }

    pub(super) async fn handle_legacy_pid_only_with_opts(
        pid: i32,
        bins: &[String],
        pidfile: &Path,
        opts: &KillOpts,
    ) -> anyhow::Result<()> {
        match read_proc_stat(pid).await? {
            ProcStat::Gone => {
                remove_pidfile(pidfile).await?;
                return Ok(());
            }
            ProcStat::ZombieLeader { .. } => {
                kasumi_log::ks_warn!(
                    AREA,
                    "legacy PID-only record for pid {pid} at {} refers to a zombie leader without launch identity; refusing to signal or remove pidfile",
                    pidfile.display()
                );
                anyhow::bail!(
                    "legacy PID-only record for pid {pid} at {} refers to a zombie leader without launch identity; termination cannot be safely signaled or confirmed",
                    pidfile.display()
                );
            }
            ProcStat::Alive { .. } => {}
        }
        match exe_check(pid, bins, opts).await? {
            ExeCheck::Matches => {
                kasumi_log::ks_warn!(
                    AREA,
                    "legacy PID-only record for pid {pid} at {} matches a live process without launch identity; refusing to signal",
                    pidfile.display()
                );
                anyhow::bail!(
                    "legacy PID-only record for pid {pid} at {} matches a live process without launch identity; termination cannot be safely signaled or confirmed",
                    pidfile.display()
                );
            }
            ExeCheck::Mismatch => {
                remove_pidfile(pidfile).await?;
                Ok(())
            }
            ExeCheck::Gone => match recheck_proc_stat(pid, opts).await? {
                ProcStat::Gone => {
                    remove_pidfile(pidfile).await?;
                    Ok(())
                }
                ProcStat::ZombieLeader { .. } => {
                    kasumi_log::ks_warn!(
                        AREA,
                        "legacy PID-only record for pid {pid} at {} refers to a zombie leader without launch identity; refusing to signal or remove pidfile",
                        pidfile.display()
                    );
                    anyhow::bail!(
                        "legacy PID-only record for pid {pid} at {} refers to a zombie leader without launch identity; termination cannot be safely signaled or confirmed",
                        pidfile.display()
                    );
                }
                ProcStat::Alive { .. } => {
                    kasumi_log::ks_warn!(
                        AREA,
                        "legacy PID-only record for pid {pid} at {} refers to a live process whose executable cannot be verified; refusing to signal or remove pidfile",
                        pidfile.display()
                    );
                    anyhow::bail!(
                        "legacy PID-only record for pid {pid} at {} refers to a live process whose executable cannot be verified; termination cannot be safely signaled or confirmed",
                        pidfile.display()
                    );
                }
            },
        }
    }

    pub async fn handle_legacy_pid_only(
        pid: i32,
        bins: &[String],
        pidfile: &Path,
    ) -> anyhow::Result<()> {
        handle_legacy_pid_only_with_opts(pid, bins, pidfile, &KillOpts::default()).await
    }

    pub async fn kill_if_running(
        pid: i32,
        expected_launch_id: u64,
        bins: &[String],
        pidfile: &Path,
        graceful: bool,
    ) -> anyhow::Result<()> {
        kill_with_opts(
            pid,
            expected_launch_id,
            bins,
            pidfile,
            graceful,
            &KillOpts::default(),
        )
        .await
    }
}

/// Windows process identity: there is no `/proc` inode, so a pid's executable is
/// matched by its full image path (`QueryFullProcessImageNameW`) and creation time
/// (`GetProcessTimes`), and termination is `TerminateProcess` + `WaitForSingleObject`
/// (no SIGTERM — the wintun driver reclaims a core's adapter when the process exits,
/// so the hard kill is still clean).
#[cfg(windows)]
mod imp {
    use crate::targets::PROC as AREA;

    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    use std::path::{Path, PathBuf};

    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_INVALID_PARAMETER, FILETIME, HANDLE, WAIT_FAILED, WAIT_OBJECT_0,
        WAIT_TIMEOUT,
    };
    use windows_sys::Win32::System::Threading::{
        GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
        PROCESS_TERMINATE, QueryFullProcessImageNameW, TerminateProcess, WaitForSingleObject,
    };

    use super::remove_pidfile;

    struct OwnedHandle(HANDLE);

    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            // SAFETY: `self.0` is a valid non-null handle owned by this wrapper.
            unsafe {
                CloseHandle(self.0);
            }
        }
    }

    fn image_path_from_handle(handle: HANDLE) -> std::io::Result<PathBuf> {
        let mut buf = vec![0u16; 32_768];
        let mut size = buf.len() as u32;
        // SAFETY: `handle` is open with PROCESS_QUERY_LIMITED_INFORMATION and `buf`
        // has `size` elements.
        let ok = unsafe { QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut size) };
        if ok == 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(PathBuf::from(OsString::from_wide(&buf[..size as usize])))
    }

    fn creation_time(handle: HANDLE) -> std::io::Result<u64> {
        let mut creation = FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        };
        let mut exit = FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        };
        let mut kernel = FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        };
        let mut user = FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        };
        // SAFETY: `handle` is open with PROCESS_QUERY_LIMITED_INFORMATION and all
        // four FILETIME pointers are valid stack locals.
        let ok =
            unsafe { GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user) };
        if ok == 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok((u64::from(creation.dwHighDateTime) << 32) | u64::from(creation.dwLowDateTime))
    }

    /// Full on-disk path of a running pid's executable image, or `None` if the
    /// process is gone / inaccessible.
    fn image_path(pid: u32) -> Option<PathBuf> {
        // SAFETY: OpenProcess returns NULL on failure; OwnedHandle closes on drop.
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if handle.is_null() {
            return None;
        }
        let handle = OwnedHandle(handle);
        image_path_from_handle(handle.0).ok()
    }

    /// Compare two image paths. Canonicalize both (resolves 8.3 / case / symlinks);
    /// fall back to a case-insensitive compare when the file is no longer openable.
    fn same_image(a: &Path, b: &Path) -> bool {
        match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
            (Ok(x), Ok(y)) => x == y,
            _ => a
                .to_string_lossy()
                .eq_ignore_ascii_case(&b.to_string_lossy()),
        }
    }

    fn matches_any_bin(image: &Path, bins: &[String]) -> bool {
        bins.iter().any(|b| same_image(image, Path::new(b)))
    }

    pub async fn pid_matches_bin(pid: i32, bin: &Path) -> bool {
        match image_path(pid as u32) {
            Some(image) => same_image(&image, bin),
            None => false,
        }
    }

    fn pid_matches_bin_with_launch_id_sync(pid: u32, expected_launch_id: u64, bin: &Path) -> bool {
        // SAFETY: OpenProcess returns NULL on failure; OwnedHandle closes on drop.
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if handle.is_null() {
            return false;
        }
        let handle = OwnedHandle(handle);
        let Ok(created) = creation_time(handle.0) else {
            return false;
        };
        if created != expected_launch_id {
            return false;
        }
        let Ok(image) = image_path_from_handle(handle.0) else {
            return false;
        };
        same_image(&image, bin)
    }

    pub async fn pid_matches_bin_with_launch_id(
        pid: i32,
        expected_launch_id: u64,
        bin: &Path,
    ) -> bool {
        pid_matches_bin_with_launch_id_sync(pid as u32, expected_launch_id, bin)
    }

    fn capture_launch_id_sync(pid: u32) -> Option<u64> {
        // SAFETY: OpenProcess returns NULL on failure; OwnedHandle closes on drop.
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if handle.is_null() {
            return None;
        }
        let handle = OwnedHandle(handle);
        creation_time(handle.0).ok()
    }

    pub async fn capture_launch_id(pid: i32) -> Option<u64> {
        if pid <= 0 {
            return None;
        }
        capture_launch_id_sync(pid as u32)
    }

    fn kill_verified_sync(
        pid: u32,
        expected_launch_id: u64,
        bins: &[String],
    ) -> anyhow::Result<()> {
        // SAFETY: OpenProcess returns NULL on failure; OwnedHandle closes on drop.
        let query_handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if query_handle.is_null() {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(ERROR_INVALID_PARAMETER as i32) {
                return Ok(());
            }
            return Err(
                anyhow::Error::new(err).context(format!("OpenProcess(query) failed for pid {pid}"))
            );
        }
        let query_handle = OwnedHandle(query_handle);

        let created1 = creation_time(query_handle.0).map_err(|e| {
            anyhow::Error::new(e).context(format!("GetProcessTimes failed for pid {pid}"))
        })?;
        if created1 != expected_launch_id {
            return Ok(());
        }
        let image1 = image_path_from_handle(query_handle.0).map_err(|e| {
            anyhow::Error::new(e)
                .context(format!("QueryFullProcessImageNameW failed for pid {pid}"))
        })?;
        if !matches_any_bin(&image1, bins) {
            return Ok(());
        }

        // SAFETY: OpenProcess returns NULL on failure; OwnedHandle closes on drop.
        let term_handle = unsafe {
            OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE | PROCESS_SYNCHRONIZE,
                0,
                pid,
            )
        };
        if term_handle.is_null() {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(ERROR_INVALID_PARAMETER as i32) {
                return Ok(());
            }
            // SAFETY: OpenProcess returns NULL on failure; OwnedHandle closes on drop.
            let sync_handle = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, pid) };
            if !sync_handle.is_null() {
                let sync_handle = OwnedHandle(sync_handle);
                // SAFETY: `sync_handle` has PROCESS_SYNCHRONIZE.
                if unsafe { WaitForSingleObject(sync_handle.0, 0) } == WAIT_OBJECT_0 {
                    return Ok(());
                }
            }
            return Err(anyhow::Error::new(err)
                .context(format!("OpenProcess(terminate) failed for pid {pid}")));
        }
        let term_handle = OwnedHandle(term_handle);

        let image2 = image_path_from_handle(term_handle.0).map_err(|e| {
            anyhow::Error::new(e)
                .context(format!("QueryFullProcessImageNameW failed for pid {pid}"))
        })?;
        let created2 = creation_time(term_handle.0).map_err(|e| {
            anyhow::Error::new(e).context(format!("GetProcessTimes failed for pid {pid}"))
        })?;
        if created2 != expected_launch_id || !matches_any_bin(&image2, bins) {
            return Ok(());
        }

        // SAFETY: `term_handle` is open with PROCESS_TERMINATE | PROCESS_SYNCHRONIZE.
        let term_ok = unsafe { TerminateProcess(term_handle.0, 1) };
        if term_ok == 0 {
            let err = std::io::Error::last_os_error();
            // SAFETY: `term_handle` has PROCESS_SYNCHRONIZE.
            if unsafe { WaitForSingleObject(term_handle.0, 0) } == WAIT_OBJECT_0 {
                return Ok(());
            }
            return Err(
                anyhow::Error::new(err).context(format!("TerminateProcess failed for pid {pid}"))
            );
        }

        // SAFETY: `term_handle` has PROCESS_SYNCHRONIZE.
        match unsafe { WaitForSingleObject(term_handle.0, 2000) } {
            WAIT_OBJECT_0 => Ok(()),
            WAIT_TIMEOUT => {
                anyhow::bail!("process {pid} did not exit within 2000ms after TerminateProcess")
            }
            WAIT_FAILED => Err(anyhow::Error::new(std::io::Error::last_os_error())
                .context(format!("WaitForSingleObject failed for pid {pid}"))),
            other => {
                anyhow::bail!(
                    "WaitForSingleObject returned unexpected status {other} for pid {pid}"
                )
            }
        }
    }

    fn check_legacy_pid_only_sync(pid: u32, bins: &[String]) -> anyhow::Result<bool> {
        // SAFETY: OpenProcess returns NULL on failure; OwnedHandle closes on drop.
        let handle = unsafe {
            OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
                0,
                pid,
            )
        };
        if handle.is_null() {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(ERROR_INVALID_PARAMETER as i32) {
                return Ok(false);
            }
            return Err(
                anyhow::Error::new(err).context(format!("OpenProcess(query) failed for pid {pid}"))
            );
        }
        let handle = OwnedHandle(handle);

        // SAFETY: `handle` has PROCESS_SYNCHRONIZE.
        match unsafe { WaitForSingleObject(handle.0, 0) } {
            WAIT_OBJECT_0 => return Ok(false),
            WAIT_TIMEOUT => {}
            WAIT_FAILED => {
                return Err(anyhow::Error::new(std::io::Error::last_os_error())
                    .context(format!("WaitForSingleObject failed for pid {pid}")));
            }
            other => {
                anyhow::bail!(
                    "WaitForSingleObject returned unexpected status {other} for pid {pid}"
                );
            }
        }

        let image = match image_path_from_handle(handle.0) {
            Ok(path) => path,
            Err(err) => {
                // SAFETY: `handle` has PROCESS_SYNCHRONIZE.
                if unsafe { WaitForSingleObject(handle.0, 0) } == WAIT_OBJECT_0 {
                    return Ok(false);
                }
                return Err(anyhow::Error::new(err)
                    .context(format!("QueryFullProcessImageNameW failed for pid {pid}")));
            }
        };
        Ok(matches_any_bin(&image, bins))
    }

    pub async fn handle_legacy_pid_only(
        pid: i32,
        bins: &[String],
        pidfile: &Path,
    ) -> anyhow::Result<()> {
        let bins_owned = bins.to_vec();
        let live_match = tokio::task::spawn_blocking(move || {
            check_legacy_pid_only_sync(pid as u32, &bins_owned)
        })
        .await
        .map_err(|e| anyhow::anyhow!("legacy pid inspection task failed: {e}"))??;
        if live_match {
            kasumi_log::ks_warn!(
                AREA,
                "legacy PID-only record for pid {pid} at {} matches a live process without launch identity; refusing to signal",
                pidfile.display()
            );
            anyhow::bail!(
                "legacy PID-only record for pid {pid} at {} matches a live process without launch identity; termination cannot be safely signaled or confirmed",
                pidfile.display()
            );
        }
        remove_pidfile(pidfile).await?;
        Ok(())
    }

    pub async fn kill_if_running(
        pid: i32,
        expected_launch_id: u64,
        bins: &[String],
        pidfile: &Path,
        _graceful: bool,
    ) -> anyhow::Result<()> {
        if bins.is_empty() {
            anyhow::bail!("no expected binaries provided for pid {pid}");
        }
        if pid <= 0 {
            remove_pidfile(pidfile).await?;
            return Ok(());
        }
        let bins = bins.to_vec();
        tokio::task::spawn_blocking(move || {
            kill_verified_sync(pid as u32, expected_launch_id, &bins)
        })
        .await
        .map_err(|e| anyhow::anyhow!("process termination task failed: {e}"))??;
        remove_pidfile(pidfile).await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[tokio::test]
    async fn run_captures_output_and_code() {
        let r = run(
            &[
                "sh".into(),
                "-c".into(),
                "printf out; printf err 1>&2; exit 3".into(),
            ],
            RunOpts::default(),
        )
        .await
        .unwrap();
        assert_eq!(r.code, 3);
        assert_eq!(r.stdout, "out");
        assert_eq!(r.stderr, "err");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn run_feeds_stdin() {
        let r = run(
            &["cat".into()],
            RunOpts {
                stdin: Some("piped".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(r.stdout, "piped");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn silent_returns_exit_code() {
        assert_eq!(silent(&["true".into()]).await, 0);
        assert_eq!(silent(&["false".into()]).await, 1);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn run_times_out_and_kills_child() {
        let dir = tempfile::tempdir().unwrap();
        let pid_path = dir.path().join("child.pid");
        // The shell records its own pid then replaces itself with sleep, so the
        // spawned child PID is the long-running process we expect run() to kill.
        let script = "echo $$ > \"$1\" && exec sleep 60";
        let started = std::time::Instant::now();
        let err = run(
            &[
                "sh".into(),
                "-c".into(),
                script.into(),
                "sh".into(),
                pid_path.display().to_string(),
            ],
            RunOpts {
                timeout: Some(Duration::from_millis(200)),
                ..RunOpts::default()
            },
        )
        .await
        .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "run() should return promptly after timeout"
        );

        let pid: i32 = std::fs::read_to_string(&pid_path)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        // run() must have killed and reaped the child before returning.
        let rc = unsafe { libc::kill(pid, 0) };
        assert!(rc != 0, "timed out child should be dead, pid={pid}");
        let err = std::io::Error::last_os_error();
        assert_eq!(err.raw_os_error(), Some(libc::ESRCH));
    }

    #[tokio::test]
    async fn read_pidfile_and_record_handle_missing_legacy_and_garbage() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(read_pidfile(dir.path().join("none")).await, 0);
        assert_eq!(read_pid_record(dir.path().join("none")).await, None);

        let p = dir.path().join("pid");
        crate::fs::os::write_text(&p, "  4321\n").await.unwrap();
        assert_eq!(read_pidfile(&p).await, 4321);
        assert_eq!(
            read_pid_record(&p).await,
            Some(PidRecord {
                pid: 4321,
                launch_id: None
            })
        );

        crate::fs::os::write_text(&p, "4321:987654\n")
            .await
            .unwrap();
        assert_eq!(read_pidfile(&p).await, 4321);
        assert_eq!(
            read_pid_record(&p).await,
            Some(PidRecord {
                pid: 4321,
                launch_id: Some(987_654)
            })
        );

        for bad in ["notapid", "0", "-1", "4321:", "4321:abc", "4321:1:2", "0:1"] {
            crate::fs::os::write_text(&p, bad).await.unwrap();
            assert_eq!(read_pidfile(&p).await, 0, "{bad}");
            assert_eq!(read_pid_record(&p).await, None, "{bad}");
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn pid_matches_bin_against_self() {
        let me = std::process::id() as i32;
        // /proc/self/exe and our own pid's exe share an inode.
        let exe = std::fs::read_link(format!("/proc/{me}/exe")).unwrap();
        assert!(pid_matches_bin(me, &exe).await);
        assert!(!pid_matches_bin(me, "/bin/sh").await);
        assert!(!pid_matches_bin(-1, &exe).await);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn pid_matches_any_scans_the_candidate_list() {
        let me = std::process::id() as i32;
        let exe = std::fs::read_link(format!("/proc/{me}/exe"))
            .unwrap()
            .to_string_lossy()
            .into_owned();
        // Matches as long as one candidate is our real exe.
        assert!(pid_matches_any(me, &["/bin/sh".into(), exe.clone()]).await);
        // None match → false; an empty list → false.
        assert!(!pid_matches_any(me, &["/bin/sh".into(), "/no/such/bin".into()]).await);
        assert!(!pid_matches_any(me, &[]).await);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn write_pidfile_captures_launch_id_and_verifies_record_match() {
        let dir = tempfile::tempdir().unwrap();
        let pidfile = dir.path().join("live.pid");
        let mut child = Command::new("sleep")
            .arg("30")
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let pid = child.id().unwrap() as i32;
        let exe = std::fs::read_link(format!("/proc/{pid}/exe"))
            .unwrap()
            .to_string_lossy()
            .into_owned();

        write_pidfile(&pidfile, pid).await.unwrap();
        let record = read_pid_record(&pidfile).await.unwrap();
        assert_eq!(record.pid, pid);
        let launch_id = record.launch_id.expect("live process has launch_id");

        assert!(pid_record_matches_bin(record, &exe).await);
        assert!(pid_record_matches_any(record, std::slice::from_ref(&exe)).await);
        assert!(
            !pid_record_matches_bin(
                PidRecord {
                    pid,
                    launch_id: Some(launch_id + 1)
                },
                &exe
            )
            .await
        );
        assert!(
            !pid_record_matches_bin(
                PidRecord {
                    pid,
                    launch_id: None
                },
                &exe
            )
            .await
        );

        let _ = child.kill().await;
        let _ = child.wait().await;
    }

    #[tokio::test]
    async fn write_pidfile_fails_for_invalid_or_exited_pid() {
        let dir = tempfile::tempdir().unwrap();
        for bad_pid in [0, -1] {
            let pidfile = dir.path().join(format!("bad_{bad_pid}.pid"));
            assert!(write_pidfile(&pidfile, bad_pid).await.is_err());
            assert!(!crate::fs::os::exists(&pidfile).await);
        }

        #[cfg(unix)]
        {
            let mut exited = Command::new("true").spawn().unwrap();
            let exited_pid = exited.id().unwrap() as i32;
            exited.wait().await.unwrap();
            let pidfile = dir.path().join("exited_write.pid");
            assert!(write_pidfile(&pidfile, exited_pid).await.is_err());
            assert!(!crate::fs::os::exists(&pidfile).await);
        }
    }

    #[tokio::test]
    async fn kill_if_running_rejects_empty_bins_and_preserves_pidfile() {
        let dir = tempfile::tempdir().unwrap();
        let zero_pidfile = dir.path().join("empty_0.pid");
        crate::fs::os::write_text(&zero_pidfile, "0").await.unwrap();
        assert!(kill_if_running(&zero_pidfile, &[], false).await.is_err());
        assert!(crate::fs::os::exists(&zero_pidfile).await);

        #[cfg(unix)]
        {
            let mut exited = Command::new("true").spawn().unwrap();
            let exited_pid = exited.id().unwrap() as i32;
            exited.wait().await.unwrap();
            let exited_pidfile = dir.path().join("empty_exited.pid");
            crate::fs::os::write_text(&exited_pidfile, &format!("{exited_pid}:1"))
                .await
                .unwrap();
            assert!(kill_if_running(&exited_pidfile, &[], false).await.is_err());
            assert!(crate::fs::os::exists(&exited_pidfile).await);

            let pidfile = dir.path().join("empty_live.pid");
            let mut child = Command::new("sleep")
                .arg("30")
                .kill_on_drop(true)
                .spawn()
                .unwrap();
            let pid = child.id().unwrap() as i32;
            write_pidfile(&pidfile, pid).await.unwrap();

            assert!(kill_if_running(&pidfile, &[], false).await.is_err());
            assert!(crate::fs::os::exists(&pidfile).await);
            assert!(child.try_wait().unwrap().is_none());

            let _ = child.kill().await;
            let _ = child.wait().await;
        }
    }

    #[tokio::test]
    async fn kill_if_running_handles_already_gone_and_nonpositive_pids() {
        let dir = tempfile::tempdir().unwrap();
        for pid in [0, -1] {
            let pidfile = dir.path().join(format!("p_{pid}.pid"));
            crate::fs::os::write_text(&pidfile, &pid.to_string())
                .await
                .unwrap();
            kill_if_running(&pidfile, &["/no/such/binary".into()], false)
                .await
                .unwrap();
            assert!(!crate::fs::os::exists(&pidfile).await);
        }

        #[cfg(unix)]
        {
            let mut child = Command::new("true").spawn().unwrap();
            let pid = child.id().unwrap() as i32;
            child.wait().await.unwrap();
            let pidfile = dir.path().join("exited.pid");
            crate::fs::os::write_text(&pidfile, &format!("{pid}:1"))
                .await
                .unwrap();
            kill_if_running(&pidfile, &["/no/such/binary".into()], false)
                .await
                .unwrap();
            assert!(!crate::fs::os::exists(&pidfile).await);
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn kill_if_running_never_signals_legacy_pid_only_record() {
        let dir = tempfile::tempdir().unwrap();

        // (a) Live matching process: refuse to signal, preserve pidfile, return Err.
        let live_pidfile = dir.path().join("legacy_live.pid");
        let mut child = Command::new("sleep")
            .arg("30")
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let pid = child.id().unwrap() as i32;
        let exe = std::fs::read_link(format!("/proc/{pid}/exe"))
            .unwrap()
            .to_string_lossy()
            .into_owned();
        crate::fs::os::write_text(&live_pidfile, &pid.to_string())
            .await
            .unwrap();

        assert!(kill_if_running(&live_pidfile, &[exe], false).await.is_err());
        assert!(
            crate::fs::os::exists(&live_pidfile).await,
            "legacy PID-only pidfile for a live matching process must be preserved"
        );
        assert!(
            child.try_wait().unwrap().is_none(),
            "legacy PID-only record must never signal a live process"
        );

        // (b1) Live mismatched process: remove stale pidfile and return Ok without signaling.
        let mismatch_pidfile = dir.path().join("legacy_mismatch.pid");
        crate::fs::os::write_text(&mismatch_pidfile, &pid.to_string())
            .await
            .unwrap();
        kill_if_running(&mismatch_pidfile, &["/no/such/binary".into()], false)
            .await
            .unwrap();
        assert!(!crate::fs::os::exists(&mismatch_pidfile).await);
        assert!(child.try_wait().unwrap().is_none());

        let _ = child.kill().await;
        let _ = child.wait().await;

        // (b2) Exited process: remove stale pidfile and return Ok.
        let mut exited = Command::new("true").spawn().unwrap();
        let exited_pid = exited.id().unwrap() as i32;
        exited.wait().await.unwrap();
        let exited_pidfile = dir.path().join("legacy_exited.pid");
        crate::fs::os::write_text(&exited_pidfile, &exited_pid.to_string())
            .await
            .unwrap();
        kill_if_running(&exited_pidfile, &["/no/such/binary".into()], false)
            .await
            .unwrap();
        assert!(!crate::fs::os::exists(&exited_pidfile).await);

        // (c) Zombie leader: preserve pidfile and return Err.
        let mut zombie = Command::new("true").spawn().unwrap();
        let zombie_pid = zombie.id().unwrap() as i32;
        for _ in 0..100 {
            let raw = std::fs::read(format!("/proc/{zombie_pid}/stat")).unwrap();
            if matches!(imp::parse_proc_stat(&raw), Some((b'Z', _))) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let zombie_pidfile = dir.path().join("legacy_zombie.pid");
        crate::fs::os::write_text(&zombie_pidfile, &zombie_pid.to_string())
            .await
            .unwrap();
        assert!(
            kill_if_running(&zombie_pidfile, &["/no/such/binary".into()], false)
                .await
                .is_err()
        );
        assert!(crate::fs::os::exists(&zombie_pidfile).await);
        zombie.wait().await.unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn legacy_pid_only_preserves_pidfile_when_live_process_has_no_exe_link() {
        let dir = tempfile::tempdir().unwrap();
        let mut child = Command::new("sleep")
            .arg("30")
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let pid = child.id().unwrap() as i32;
        let exe = std::fs::read_link(format!("/proc/{pid}/exe"))
            .unwrap()
            .to_string_lossy()
            .into_owned();

        for force_zombie_on_recheck in [false, true] {
            let pidfile = dir
                .path()
                .join(format!("legacy_no_exe_{force_zombie_on_recheck}.pid"));
            crate::fs::os::write_text(&pidfile, &pid.to_string())
                .await
                .unwrap();
            let opts = imp::KillOpts {
                force_exe_gone: true,
                force_zombie_on_recheck,
                ..Default::default()
            };
            let res = imp::handle_legacy_pid_only_with_opts(
                pid,
                std::slice::from_ref(&exe),
                &pidfile,
                &opts,
            )
            .await;
            assert!(
                res.is_err(),
                "legacy PID-only record with missing exe link must not confirm exit"
            );
            assert!(
                crate::fs::os::exists(&pidfile).await,
                "pidfile must be preserved when process exit is unconfirmed"
            );
            assert!(
                child.try_wait().unwrap().is_none(),
                "legacy PID-only record must never signal a live process"
            );
        }

        let _ = child.kill().await;
        let _ = child.wait().await;
    }

    #[cfg(unix)]
    #[test]
    fn parse_proc_stat_reads_self_and_handles_tricky_and_non_utf8_comm() {
        let raw = std::fs::read("/proc/self/stat").unwrap();
        let (state, starttime) = imp::parse_proc_stat(&raw).unwrap();
        assert!(starttime > 0);
        assert!(matches!(state, b'R' | b'S' | b'D'));

        let rparen = raw.iter().rposition(|&b| b == b')').unwrap();
        let expected: u64 = std::str::from_utf8(&raw[rparen + 1..])
            .unwrap()
            .split_whitespace()
            .nth(19)
            .unwrap()
            .parse()
            .unwrap();
        assert_eq!(starttime, expected);

        let tricky = b"1234 (my ) weird (proc)) S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 987654321 100 200";
        assert_eq!(imp::parse_proc_stat(tricky), Some((b'S', 987_654_321)));

        let non_utf8 = b"1234 (\xff\xfe) bad ) name) Z 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 987654321 100 200";
        assert_eq!(imp::parse_proc_stat(non_utf8), Some((b'Z', 987_654_321)));

        assert_eq!(imp::parse_proc_stat(b""), None);
        assert_eq!(imp::parse_proc_stat(b"123 (unclosed"), None);
        assert_eq!(imp::parse_proc_stat(b"123 (short) S 1 2"), None);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn kill_if_running_never_signals_mismatched_exe() {
        let dir = tempfile::tempdir().unwrap();
        let pidfile = dir.path().join("mismatch.pid");
        let mut child = Command::new("sleep")
            .arg("30")
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let pid = child.id().unwrap() as i32;
        write_pidfile(&pidfile, pid).await.unwrap();

        kill_if_running(&pidfile, &["/no/such/binary".into()], false)
            .await
            .unwrap();
        assert!(!crate::fs::os::exists(&pidfile).await);
        assert!(
            child.try_wait().unwrap().is_none(),
            "mismatched process must never be signalled"
        );

        let _ = child.kill().await;
        let _ = child.wait().await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn kill_if_running_never_signals_reused_pid_with_changed_starttime() {
        let dir = tempfile::tempdir().unwrap();
        let mut child = Command::new("sleep")
            .arg("30")
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let pid = child.id().unwrap() as i32;
        let exe = std::fs::read_link(format!("/proc/{pid}/exe"))
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let stat = std::fs::read(format!("/proc/{pid}/stat")).unwrap();
        let (_, starttime) = imp::parse_proc_stat(&stat).unwrap();

        for force_pidfd_enosys in [false, true] {
            let pidfile = dir.path().join(format!("reused_{force_pidfd_enosys}.pid"));
            crate::fs::os::write_text(&pidfile, &format!("{pid}:{}", starttime + 1))
                .await
                .unwrap();
            let opts = imp::KillOpts {
                force_pidfd_enosys,
                ..Default::default()
            };
            imp::kill_with_opts(
                pid,
                starttime + 1,
                std::slice::from_ref(&exe),
                &pidfile,
                false,
                &opts,
            )
            .await
            .unwrap();
            assert!(!crate::fs::os::exists(&pidfile).await);
            assert!(
                child.try_wait().unwrap().is_none(),
                "reused PID with changed start time must never be signalled"
            );
        }

        let _ = child.kill().await;
        let _ = child.wait().await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn kill_if_running_preserves_pidfile_on_candidate_inspection_error_and_allows_other_match()
     {
        let dir = tempfile::tempdir().unwrap();
        let pidfile = dir.path().join("inspect_err.pid");
        let not_a_dir = dir.path().join("regular_file");
        crate::fs::os::write_text(&not_a_dir, "x").await.unwrap();
        let bad_candidate = not_a_dir.join("bin").to_string_lossy().into_owned();

        let mut child = Command::new("sleep")
            .arg("30")
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let pid = child.id().unwrap() as i32;
        let exe = std::fs::read_link(format!("/proc/{pid}/exe"))
            .unwrap()
            .to_string_lossy()
            .into_owned();
        write_pidfile(&pidfile, pid).await.unwrap();

        // No candidate matches and one candidate fails inspection (ENOTDIR): error and keep pidfile.
        assert!(
            kill_if_running(&pidfile, std::slice::from_ref(&bad_candidate), false)
                .await
                .is_err()
        );
        assert!(crate::fs::os::exists(&pidfile).await);
        assert!(child.try_wait().unwrap().is_none());

        // Another candidate matches despite the failing candidate: proceed to kill and remove pidfile.
        // Reap from another task: without pidfd the exit check polls /proc, where an
        // unreaped zombie reads as an unconfirmed exit and the stop would error.
        let reaped = tokio::spawn(async move { child.wait().await.unwrap() });
        kill_if_running(&pidfile, &[bad_candidate, exe], false)
            .await
            .unwrap();
        assert!(!crate::fs::os::exists(&pidfile).await);
        let status = reaped.await.unwrap();
        assert!(!status.success());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn kill_if_running_preserves_pidfile_on_permission_error() {
        let dir = tempfile::tempdir().unwrap();
        let pidfile = dir.path().join("eperm.pid");
        let mut child = Command::new("sleep")
            .arg("30")
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let pid = child.id().unwrap() as i32;
        let exe = std::fs::read_link(format!("/proc/{pid}/exe"))
            .unwrap()
            .to_string_lossy()
            .into_owned();
        write_pidfile(&pidfile, pid).await.unwrap();
        let launch_id = read_pid_record(&pidfile).await.unwrap().launch_id.unwrap();

        let opts = imp::KillOpts {
            force_signal_errno: Some(libc::EPERM),
            ..Default::default()
        };
        let res = imp::kill_with_opts(pid, launch_id, &[exe], &pidfile, false, &opts).await;
        assert!(res.is_err());
        assert!(
            crate::fs::os::exists(&pidfile).await,
            "pidfile must be preserved when signalling fails"
        );
        assert!(child.try_wait().unwrap().is_none());

        let _ = child.kill().await;
        let _ = child.wait().await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn kill_if_running_preserves_pidfile_on_wait_timeout() {
        let dir = tempfile::tempdir().unwrap();
        let pidfile = dir.path().join("timeout.pid");
        let mut child = Command::new("sleep")
            .arg("30")
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let pid = child.id().unwrap() as i32;
        let exe = std::fs::read_link(format!("/proc/{pid}/exe"))
            .unwrap()
            .to_string_lossy()
            .into_owned();
        write_pidfile(&pidfile, pid).await.unwrap();
        let launch_id = read_pid_record(&pidfile).await.unwrap().launch_id.unwrap();

        let opts = imp::KillOpts {
            grace_timeout: std::time::Duration::from_millis(30),
            kill_timeout: std::time::Duration::from_millis(30),
            suppress_signal: true,
            ..Default::default()
        };
        let res = imp::kill_with_opts(pid, launch_id, &[exe], &pidfile, true, &opts).await;
        assert!(res.is_err());
        assert!(
            crate::fs::os::exists(&pidfile).await,
            "pidfile must be preserved when process stays alive past wait"
        );
        assert!(child.try_wait().unwrap().is_none());

        let _ = child.kill().await;
        let _ = child.wait().await;
    }

    #[tokio::test]
    async fn kill_if_running_preserves_pidfile_on_removal_error() {
        let dir = tempfile::tempdir().unwrap();
        let subdir = dir.path().join("not_a_file");
        tokio::fs::create_dir(&subdir).await.unwrap();
        let res = kill_record_if_running(
            PidRecord {
                pid: 0,
                launch_id: None,
            },
            &["/no/such/binary".into()],
            &subdir,
            false,
        )
        .await;
        assert!(res.is_err());
        assert!(crate::fs::os::exists(&subdir).await);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn kill_if_running_handles_zombie_leader_with_pidfd_and_errors_without_pidfd() {
        let dir = tempfile::tempdir().unwrap();
        let mut child = Command::new("true").spawn().unwrap();
        let pid = child.id().unwrap() as i32;

        // Wait until the child enters zombie state without reaping it.
        for _ in 0..100 {
            let raw = std::fs::read(format!("/proc/{pid}/stat")).unwrap();
            if matches!(imp::parse_proc_stat(&raw), Some((b'Z', _))) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }

        let pidfile = dir.path().join("zombie.pid");
        write_pidfile(&pidfile, pid).await.unwrap();
        let launch_id = read_pid_record(&pidfile).await.unwrap().launch_id.unwrap();

        // Without pidfd (ENOSYS), a zombie leader cannot confirm whole-process exit.
        let opts = imp::KillOpts {
            force_pidfd_enosys: true,
            ..Default::default()
        };
        let res = imp::kill_with_opts(
            pid,
            launch_id,
            &["/no/such/binary".into()],
            &pidfile,
            false,
            &opts,
        )
        .await;
        assert!(res.is_err());
        assert!(crate::fs::os::exists(&pidfile).await);

        // With pidfd, readiness confirms the whole process exited and removes pidfile.
        // Without pidfd support that state cannot be confirmed, so only assert it there.
        if matches!(
            imp::open_pidfd(pid, &imp::KillOpts::default()),
            Ok(imp::PidfdOpen::Opened(_))
        ) {
            kill_if_running(&pidfile, &["/no/such/binary".into()], false)
                .await
                .unwrap();
            assert!(!crate::fs::os::exists(&pidfile).await);
        }

        child.wait().await.unwrap();
    }

    /// A zombie leader whose workers still run cannot have its executable checked
    /// and its pidfd is not ready, so exit is unconfirmed: the stop must report that
    /// and keep the pidfile instead of signalling it. Real such processes need a
    /// multithreaded leader, so the not-ready answer is forced here.
    #[cfg(unix)]
    #[tokio::test]
    async fn kill_if_running_errors_when_zombie_leader_exit_is_unconfirmed() {
        let dir = tempfile::tempdir().unwrap();
        let mut child = Command::new("true").spawn().unwrap();
        let pid = child.id().unwrap() as i32;
        for _ in 0..100 {
            let raw = std::fs::read(format!("/proc/{pid}/stat")).unwrap();
            if matches!(imp::parse_proc_stat(&raw), Some((b'Z', _))) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }

        let pidfile = dir.path().join("zombie_leader.pid");
        write_pidfile(&pidfile, pid).await.unwrap();
        let launch_id = read_pid_record(&pidfile).await.unwrap().launch_id.unwrap();

        let opts = imp::KillOpts {
            force_pidfd_not_ready: true,
            ..Default::default()
        };
        let res = imp::kill_with_opts(
            pid,
            launch_id,
            &["/no/such/binary".into()],
            &pidfile,
            false,
            &opts,
        )
        .await;
        assert!(
            res.is_err(),
            "an unconfirmed zombie-leader exit must be an error"
        );
        assert!(
            crate::fs::os::exists(&pidfile).await,
            "pidfile must be preserved"
        );

        child.wait().await.unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn kill_if_running_keeps_pidfile_when_a_live_process_has_no_exe_link() {
        let dir = tempfile::tempdir().unwrap();
        let pidfile = dir.path().join("no_exe.pid");
        let mut child = Command::new("sleep")
            .arg("30")
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let pid = child.id().unwrap() as i32;
        let exe = std::fs::read_link(format!("/proc/{pid}/exe"))
            .unwrap()
            .to_string_lossy()
            .into_owned();
        write_pidfile(&pidfile, pid).await.unwrap();
        let launch_id = read_pid_record(&pidfile).await.unwrap().launch_id.unwrap();

        let opts = imp::KillOpts {
            force_exe_gone: true,
            ..Default::default()
        };
        let res = imp::kill_with_opts(
            pid,
            launch_id,
            std::slice::from_ref(&exe),
            &pidfile,
            false,
            &opts,
        )
        .await;
        assert!(
            res.is_err(),
            "a live process whose exe link is gone has not exited"
        );
        assert!(
            crate::fs::os::exists(&pidfile).await,
            "pidfile must be preserved"
        );
        assert!(
            child.try_wait().unwrap().is_none(),
            "an unverified process must never be signalled"
        );

        let _ = child.kill().await;
        let _ = child.wait().await;
    }

    /// A process that answers as alive, then fails the executable inspection and
    /// turns into a zombie leader before the re-check, is never a confirmed exit.
    #[cfg(unix)]
    #[tokio::test]
    async fn verifying_a_process_that_turns_into_a_zombie_is_unconfirmed() {
        let mut child = Command::new("sleep")
            .arg("30")
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let pid = child.id().unwrap() as i32;
        let exe = std::fs::read_link(format!("/proc/{pid}/exe"))
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let stat = std::fs::read(format!("/proc/{pid}/stat")).unwrap();
        let (_, starttime) = imp::parse_proc_stat(&stat).unwrap();

        // An empty pipe read end stands in for a pidfd that is not ready.
        let mut fds = [0i32; 2];
        // SAFETY: pipe(2) fills both descriptors on success.
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);

        let opts = imp::KillOpts {
            force_exe_gone: true,
            force_zombie_on_recheck: true,
            ..Default::default()
        };
        let res =
            imp::verify_after_pidfd_open(pid, fds[0], std::slice::from_ref(&exe), starttime, &opts)
                .await;
        assert!(
            res.is_err(),
            "a process that became a zombie is not a confirmed exit"
        );

        let no_pidfd =
            imp::verify_same_process_no_pidfd(pid, std::slice::from_ref(&exe), starttime, &opts)
                .await;
        assert!(
            matches!(no_pidfd, Ok(imp::NoPidfdVerify::ZombieLeader)),
            "the pidfd-less check must not accept the process as verified"
        );

        // SAFETY: closing the two descriptors opened above.
        unsafe {
            libc::close(fds[0]);
            libc::close(fds[1]);
        }
        let _ = child.kill().await;
        let _ = child.wait().await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn kill_if_running_kills_matching_process_and_removes_pidfile() {
        use std::os::unix::process::ExitStatusExt;
        use tokio::io::AsyncBufReadExt;

        let dir = tempfile::tempdir().unwrap();

        // Reap each child from another task: without pidfd the exit check polls
        // /proc, where an unreaped zombie looks like an unconfirmed exit.
        for graceful in [false, true] {
            let pidfile = dir.path().join(format!("kill_{graceful}.pid"));
            let mut child = Command::new("sleep")
                .arg("30")
                .kill_on_drop(true)
                .spawn()
                .unwrap();
            let pid = child.id().unwrap() as i32;
            let exe = std::fs::read_link(format!("/proc/{pid}/exe"))
                .unwrap()
                .to_string_lossy()
                .into_owned();
            write_pidfile(&pidfile, pid).await.unwrap();

            let reaped = tokio::spawn(async move { child.wait().await.unwrap() });
            kill_if_running(&pidfile, &[exe], graceful).await.unwrap();
            assert!(!crate::fs::os::exists(&pidfile).await);
            assert!(!reaped.await.unwrap().success());
        }

        // Graceful kill falls back to SIGKILL when SIGTERM is ignored.
        let pidfile = dir.path().join("sigterm_ignored.pid");
        let mut child = Command::new("sh")
            .args(["-c", "trap '' TERM; echo ready; read line"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let mut lines = tokio::io::BufReader::new(child.stdout.take().unwrap()).lines();
        assert_eq!(lines.next_line().await.unwrap().as_deref(), Some("ready"));
        // Hold the stdin pipe open, or the reaping task below closes it and the
        // shell exits on EOF instead of ignoring SIGTERM.
        let _stdin = child.stdin.take().unwrap();
        let pid = child.id().unwrap() as i32;
        let exe = std::fs::read_link(format!("/proc/{pid}/exe"))
            .unwrap()
            .to_string_lossy()
            .into_owned();
        write_pidfile(&pidfile, pid).await.unwrap();
        let launch_id = read_pid_record(&pidfile).await.unwrap().launch_id.unwrap();
        let opts = imp::KillOpts {
            grace_timeout: std::time::Duration::from_millis(50),
            ..Default::default()
        };
        let reaped = tokio::spawn(async move { child.wait().await.unwrap() });
        imp::kill_with_opts(pid, launch_id, &[exe], &pidfile, true, &opts)
            .await
            .unwrap();
        assert!(!crate::fs::os::exists(&pidfile).await);
        assert_eq!(reaped.await.unwrap().signal(), Some(libc::SIGKILL));

        // ENOSYS fallback kills via kill(2), and a concurrent reap is what lets the
        // /proc poll observe the exit.
        let pidfile = dir.path().join("enosys.pid");
        let mut child = Command::new("sleep")
            .arg("30")
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let pid = child.id().unwrap() as i32;
        let exe = std::fs::read_link(format!("/proc/{pid}/exe"))
            .unwrap()
            .to_string_lossy()
            .into_owned();
        write_pidfile(&pidfile, pid).await.unwrap();
        let launch_id = read_pid_record(&pidfile).await.unwrap().launch_id.unwrap();
        let reaped = tokio::spawn(async move { child.wait().await.unwrap() });
        let opts = imp::KillOpts {
            force_pidfd_enosys: true,
            ..Default::default()
        };
        imp::kill_with_opts(pid, launch_id, &[exe], &pidfile, false, &opts)
            .await
            .unwrap();
        assert!(!crate::fs::os::exists(&pidfile).await);
        assert_eq!(reaped.await.unwrap().signal(), Some(libc::SIGKILL));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn kill_if_running_skips_sigkill_when_exe_changes_during_grace_period() {
        use tokio::io::AsyncBufReadExt;

        let dir = tempfile::tempdir().unwrap();
        let pidfile = dir.path().join("exec_swap.pid");
        let mut child = Command::new("sh")
            .args(["-c", "trap 'exec sleep 30' TERM; echo ready; read line"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let mut lines = tokio::io::BufReader::new(child.stdout.take().unwrap()).lines();
        assert_eq!(lines.next_line().await.unwrap().as_deref(), Some("ready"));

        let pid = child.id().unwrap() as i32;
        let sh_exe = std::fs::read_link(format!("/proc/{pid}/exe"))
            .unwrap()
            .to_string_lossy()
            .into_owned();
        write_pidfile(&pidfile, pid).await.unwrap();
        let launch_id = read_pid_record(&pidfile).await.unwrap().launch_id.unwrap();

        let opts = imp::KillOpts {
            grace_timeout: std::time::Duration::from_millis(200),
            ..Default::default()
        };
        imp::kill_with_opts(
            pid,
            launch_id,
            std::slice::from_ref(&sh_exe),
            &pidfile,
            true,
            &opts,
        )
        .await
        .unwrap();
        assert!(!crate::fs::os::exists(&pidfile).await);
        assert!(
            child.try_wait().unwrap().is_none(),
            "process that exec'd a different binary during grace period must not receive SIGKILL"
        );
        assert_ne!(
            std::fs::read_link(format!("/proc/{pid}/exe")).unwrap(),
            std::path::PathBuf::from(&sh_exe),
            "child should have exec'd into sleep before SIGKILL check"
        );

        let _ = child.kill().await;
        let _ = child.wait().await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn spawn_logged_writes_to_file() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("c.log");
        let mut child = spawn_logged(
            &[
                "sh".into(),
                "-c".into(),
                "printf hello; printf oops 1>&2".into(),
            ],
            &HashMap::new(),
            &log,
            false,
            ExecTrust::Privileged,
        )
        .await
        .unwrap();
        child.wait().await.unwrap();
        let body = crate::fs::os::read_text(&log).await.unwrap();
        assert!(body.contains("hello"));
        assert!(body.contains("oops"));
    }

    // Every spawn_logged child is tied to its parent via PR_SET_PDEATHSIG (see
    // die_with_parent). Exercising the wiring end-to-end: a `sh -c 'printf ran'`
    // child still runs and writes to the log, proving the pre_exec hook didn't
    // abort the exec. (The SIGTERM-on-parent-death contract itself is verified at
    // runtime, not by a unit test.)
    #[cfg(unix)]
    #[tokio::test]
    async fn spawn_logged_stamps_pdeathsig_and_runs() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("c.log");
        let mut child = spawn_logged(
            &["sh".into(), "-c".into(), "printf ran".into()],
            &HashMap::new(),
            &log,
            false,
            ExecTrust::Privileged,
        )
        .await
        .unwrap();
        child.wait().await.unwrap();
        let body = crate::fs::os::read_text(&log).await.unwrap();
        assert!(body.contains("ran"));
    }

    #[cfg(windows)]
    fn in_job(child: &Child, job: windows_sys::Win32::Foundation::HANDLE) -> bool {
        use windows_sys::Win32::System::JobObjects::IsProcessInJob;
        let mut result = 0;
        let process = child.raw_handle().unwrap();
        // SAFETY: both handles are open for the duration of the call.
        let ok = unsafe { IsProcessInJob(process as _, job, &mut result) };
        assert_ne!(ok, 0, "{}", std::io::Error::last_os_error());
        result != 0
    }

    #[cfg(windows)]
    fn cmd(script: &str) -> Vec<String> {
        vec!["cmd".into(), "/C".into(), script.into()]
    }

    // A child spawned suspended must still run to completion once it is resumed.
    #[cfg(windows)]
    #[tokio::test]
    async fn spawn_logged_resumes_the_suspended_child() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("c.log");
        let mut child = spawn_logged(
            &cmd("echo ran"),
            &HashMap::new(),
            &log,
            false,
            ExecTrust::UserOwned,
        )
        .await
        .unwrap();
        let status = tokio::time::timeout(std::time::Duration::from_secs(10), child.wait())
            .await
            .expect("child still suspended")
            .unwrap();
        assert!(status.success());
        let body = crate::fs::os::read_text(&log).await.unwrap();
        assert!(body.contains("ran"));
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn spawn_logged_puts_the_child_in_the_parent_job() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("c.log");
        let mut child = spawn_logged(
            &cmd("ping -n 30 127.0.0.1"),
            &HashMap::new(),
            &log,
            true,
            ExecTrust::UserOwned,
        )
        .await
        .unwrap();
        assert!(in_job(&child, job::parent_job().unwrap()));
        child.kill().await.unwrap();
    }

    // The crash guarantee itself: closing the last job handle, which is what the
    // kernel does when the parent dies, terminates the job's processes.
    #[cfg(windows)]
    #[tokio::test]
    async fn closing_the_job_kills_its_processes() {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::JobObjects::AssignProcessToJobObject;

        let job = job::kill_on_close_job().unwrap();
        // Blocks reading the stdin pipe, which stays open for the whole test.
        let mut child = Command::new("cmd")
            .args(["/C", "set /p line="])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let process = child.raw_handle().unwrap();
        // SAFETY: both handles are open.
        unsafe {
            assert_ne!(AssignProcessToJobObject(job, process as _), 0);
            assert!(in_job(&child, job));
        }
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        assert!(
            child.try_wait().unwrap().is_none(),
            "child exited on its own"
        );
        // SAFETY: the job handle is open and closed exactly once.
        unsafe { CloseHandle(job) };
        tokio::time::timeout(std::time::Duration::from_secs(10), child.wait())
            .await
            .expect("job close did not kill the child")
            .unwrap();
    }

    #[cfg(windows)]
    const JOB_ROLE: &str = "KASUMI_TEST_JOB_ROLE";

    /// Re-runs this test binary as the parent or the grandchild of
    /// `children_die_with_a_killed_parent`; returns at once in a normal run.
    #[cfg(windows)]
    #[tokio::test]
    async fn job_role() {
        let exe = std::env::current_exe()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        match std::env::var(JOB_ROLE).as_deref() {
            Ok("parent") => {
                let dir = tempfile::tempdir().unwrap();
                let argv = [exe, "--exact".into(), "proc::tests::job_role".into()];
                let env = HashMap::from([(JOB_ROLE.to_owned(), "child".to_owned())]);
                let child = spawn_logged(
                    &argv,
                    &env,
                    dir.path().join("c.log"),
                    false,
                    ExecTrust::UserOwned,
                )
                .await
                .unwrap();
                println!("child-pid={}", child.id().unwrap());
                tokio::time::sleep(std::time::Duration::from_secs(120)).await;
            }
            Ok("child") => tokio::time::sleep(std::time::Duration::from_secs(120)).await,
            _ => {}
        }
    }

    // The helper crash case: TerminateProcess on the parent runs none of its
    // code, yet the core it spawned has to go with it.
    #[cfg(windows)]
    #[tokio::test]
    async fn children_die_with_a_killed_parent() {
        use tokio::io::AsyncBufReadExt;

        let exe = std::env::current_exe().unwrap();
        let mut parent = Command::new(&exe)
            .args(["--exact", "proc::tests::job_role", "--nocapture"])
            .env(JOB_ROLE, "parent")
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut lines = tokio::io::BufReader::new(parent.stdout.take().unwrap()).lines();
        let pid = tokio::time::timeout(std::time::Duration::from_secs(30), async {
            while let Some(line) = lines.next_line().await.unwrap() {
                if let Some(pid) = line.strip_prefix("child-pid=") {
                    return pid.trim().parse::<i32>().unwrap();
                }
            }
            panic!("parent exited without spawning");
        })
        .await
        .unwrap();
        assert!(pid_matches_bin(pid, &exe).await);

        parent.kill().await.unwrap();
        for _ in 0..50 {
            if !pid_matches_bin(pid, &exe).await {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        }
        let cleanup_dir = tempfile::tempdir().unwrap();
        let cleanup_pidfile = cleanup_dir.path().join("cleanup.pid");
        if write_pidfile(&cleanup_pidfile, pid).await.is_ok() {
            let _ = kill_if_running(
                &cleanup_pidfile,
                &[exe.to_string_lossy().into_owned()],
                false,
            )
            .await;
        }
        panic!("child {pid} outlived its killed parent");
    }

    #[cfg(unix)]
    fn test_true_bin() -> String {
        for p in [
            "/run/current-system/sw/bin/true",
            "/usr/bin/true",
            "/bin/true",
        ] {
            if std::path::Path::new(p).exists() {
                return p.to_string();
            }
        }
        "true".to_string()
    }

    /// Acceptance #2 (symlink redirection): a symlink planted at a runtime log
    /// path must not redirect a privileged truncation/write. Today
    /// `build_logged_command` does `File::create` which follows symlinks, so this
    /// fails before the fix.
    #[cfg(unix)]
    #[tokio::test]
    async fn spawn_logged_does_not_follow_symlink_log_path() {
        let dir = tempfile::tempdir().unwrap();
        let victim = dir.path().join("victim.txt");
        std::fs::write(&victim, "sensitive").unwrap();
        let log_path = dir.path().join("core.log");
        std::os::unix::fs::symlink(&victim, &log_path).unwrap();

        let argv = vec![test_true_bin()];
        let env = HashMap::new();
        let result = spawn_logged(&argv, &env, &log_path, false, ExecTrust::UserOwned).await;

        let victim_after = std::fs::read_to_string(&victim).unwrap();
        assert_eq!(
            victim_after, "sensitive",
            "victim file was truncated/followed through symlink (spawn result: {result:?})"
        );
        // A secure implementation rejects the symlink rather than silently
        // following it.
        assert!(
            result.is_err(),
            "spawn_logged must reject a symlinked log path, got: {result:?}"
        );
    }

    /// Acceptance #3: a user-writable replacement executable must not be
    /// launched by the privileged helper. Today spawn_logged launches whatever
    /// path it is given, so this fails before the fix.
    #[cfg(unix)]
    #[tokio::test]
    async fn spawn_logged_refuses_user_writable_executable() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("evil-core");
        std::fs::copy(test_true_bin(), &bin).unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o777)).unwrap();
        let log_path = dir.path().join("core.log");

        let argv = vec![bin.to_string_lossy().into_owned()];
        let env = HashMap::new();
        let result = spawn_logged(&argv, &env, &log_path, false, ExecTrust::Privileged).await;

        assert!(
            result.is_err(),
            "a user-writable executable must be refused, got: {result:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn verify_trusted_dir_rejects_nonexistent_path() {
        let err = verify_trusted_dir(Path::new("/no/such/kasumi-test-dir")).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::NotFound);
    }

    #[cfg(unix)]
    #[test]
    fn verify_trusted_dir_rejects_regular_file() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("not-a-dir");
        std::fs::write(&file, "x").unwrap();
        let result = verify_trusted_dir(&file);
        assert!(result.is_err(), "regular file must be rejected: {result:?}");
    }

    #[cfg(unix)]
    #[test]
    fn verify_trusted_dir_rejects_writable_or_untrusted_dir() {
        let dir = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
        }
        let result = verify_trusted_dir(dir.path());
        assert!(
            result.is_err(),
            "writable/untrusted directory must be rejected: {result:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn verify_trusted_dir_accepts_root_owned_system_dir() {
        use std::os::unix::fs::MetadataExt;

        for candidate in ["/usr/bin", "/bin"] {
            let path = Path::new(candidate);
            if !path.exists() {
                continue;
            }
            let Ok(md) = std::fs::metadata(path) else {
                continue;
            };
            if !md.is_dir() || md.uid() != 0 || (md.mode() & 0o022) != 0 {
                continue;
            }
            let result = verify_trusted_dir(path);
            assert!(
                result.is_ok(),
                "trusted root-owned system dir {candidate} should be accepted: {result:?}"
            );
            return;
        }
    }

    #[cfg(all(unix, target_os = "linux"))]
    #[test]
    fn verify_trusted_dir_accepts_nix_store_bin_when_present() {
        use std::os::unix::fs::MetadataExt;

        let Ok(entries) = std::fs::read_dir("/nix/store") else {
            return;
        };
        let mut store_dirs = entries.flatten().map(|e| e.path()).filter(|p| p.is_dir());
        let Some(store_bin) = (0..512).find_map(|_| {
            store_dirs.next().filter(|p| {
                std::fs::metadata(p).is_ok_and(|md| md.uid() == 0 && (md.mode() & 0o022) == 0)
            })
        }) else {
            return;
        };
        let result = verify_trusted_dir(&store_bin);
        assert!(
            result.is_ok(),
            "root-owned Nix store dir {} must be accepted through its sticky ancestor: {result:?}",
            store_bin.display()
        );
    }

    #[cfg(unix)]
    fn ancestor_meta(uid: u32, mode: u32) -> AncestorMetadata {
        AncestorMetadata {
            is_dir: true,
            uid,
            mode,
        }
    }

    /// Run the ancestor walk against synthetic metadata, returning the paths it
    /// inspected. No real directory is needed, so the Android layout can be
    /// exercised on any host.
    #[cfg(unix)]
    fn walk_ancestors(
        canonical: &str,
        boundary: Option<&Path>,
        strict_root: bool,
        entries: &[(&str, AncestorMetadata)],
    ) -> (std::io::Result<()>, Vec<String>) {
        let seen = std::cell::RefCell::new(Vec::new());
        let result = verify_ancestor_walk(Path::new(canonical), strict_root, boundary, |p| {
            seen.borrow_mut().push(p.display().to_string());
            let key = p.to_string_lossy();
            entries
                .iter()
                .find(|(path, _)| *path == key.as_ref())
                .map(|(_, meta)| *meta)
                .ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::NotFound,
                        format!("unexpected ancestor {key}"),
                    )
                })
        });
        (result, seen.into_inner())
    }

    /// Regression for #567: on Android `/data` is owned by `system` (uid 1000)
    /// while the module lives under root-owned `/data/adb`. The walk must stop at
    /// `/data/adb` (inclusive) and never inspect `/data` or `/`.
    #[cfg(unix)]
    #[test]
    fn ancestor_walk_stops_at_trust_root_under_system_owned_ancestor() {
        let entries = [
            ("/", ancestor_meta(0, 0o755)),
            ("/data", ancestor_meta(1000, 0o771)),
            ("/data/adb", ancestor_meta(0, 0o700)),
            ("/data/adb/kasumi-proxy", ancestor_meta(0, 0o755)),
            ("/data/adb/kasumi-proxy/bin", ancestor_meta(0, 0o755)),
        ];
        for strict_root in [false, true] {
            let (result, seen) = walk_ancestors(
                "/data/adb/kasumi-proxy/bin/xray",
                Some(Path::new("/data/adb")),
                strict_root,
                &entries,
            );
            assert!(
                result.is_ok(),
                "trusted chain must be accepted (strict_root={strict_root}): {result:?}"
            );
            assert_eq!(
                seen,
                [
                    "/data/adb/kasumi-proxy/bin",
                    "/data/adb/kasumi-proxy",
                    "/data/adb",
                ]
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn ancestor_walk_rejects_writable_component_below_trust_root() {
        let entries = [
            ("/data", ancestor_meta(1000, 0o771)),
            ("/data/adb", ancestor_meta(0, 0o700)),
            ("/data/adb/kasumi-proxy", ancestor_meta(0, 0o777)),
        ];
        let (result, seen) = walk_ancestors(
            "/data/adb/kasumi-proxy/xray",
            Some(Path::new("/data/adb")),
            true,
            &entries,
        );
        assert!(
            result.is_err(),
            "a group/other-writable component below the trust root must be rejected"
        );
        assert!(!seen.iter().any(|p| p == "/data"));
    }

    #[cfg(unix)]
    #[test]
    fn ancestor_walk_rejects_foreign_component_below_trust_root() {
        let entries = [
            ("/data", ancestor_meta(1000, 0o771)),
            ("/data/adb", ancestor_meta(0, 0o700)),
            ("/data/adb/kasumi-proxy", ancestor_meta(1234, 0o755)),
        ];
        let (result, _) = walk_ancestors(
            "/data/adb/kasumi-proxy/xray",
            Some(Path::new("/data/adb")),
            true,
            &entries,
        );
        assert!(
            result.is_err(),
            "a non-root-owned component below the trust root must be rejected"
        );
    }

    #[cfg(unix)]
    #[test]
    fn ancestor_walk_requires_root_owned_non_writable_trust_root() {
        for trust_root in [
            ancestor_meta(1000, 0o700),
            ancestor_meta(0, 0o775),
            ancestor_meta(0, 0o757),
        ] {
            let entries = [
                ("/data/adb", trust_root),
                ("/data/adb/kasumi-proxy", ancestor_meta(0, 0o755)),
            ];
            let (result, seen) = walk_ancestors(
                "/data/adb/kasumi-proxy/xray",
                Some(Path::new("/data/adb")),
                true,
                &entries,
            );
            assert!(
                result.is_err(),
                "trust root {:?} must be rejected",
                trust_root
            );
            assert_eq!(seen.last().map(String::as_str), Some("/data/adb"));
            assert!(!seen.iter().any(|p| p == "/data"));
        }
    }

    #[cfg(unix)]
    #[test]
    fn ancestor_walk_boundary_applies_only_under_trust_root() {
        let root = Path::new("/data/adb");
        assert_eq!(
            ancestor_walk_boundary(
                Path::new("/data/adb/modules/kasumi-proxy/bin/xray"),
                Some(root)
            ),
            Some(std::path::PathBuf::from("/data/adb"))
        );
        assert_eq!(
            ancestor_walk_boundary(Path::new("/data/adb"), Some(root)),
            Some(std::path::PathBuf::from("/data/adb"))
        );
        assert_eq!(
            ancestor_walk_boundary(Path::new("/data/adbfoo/bin/xray"), Some(root)),
            None
        );
        assert_eq!(
            ancestor_walk_boundary(Path::new("/usr/bin/xray"), Some(root)),
            None
        );
        assert_eq!(
            ancestor_walk_boundary(Path::new("/data/adb/xray"), None),
            None
        );
    }

    /// Outside the trust root the strict walk is unchanged: a foreign ancestor
    /// is still rejected.
    #[cfg(unix)]
    #[test]
    fn ancestor_walk_outside_trust_root_keeps_strict_policy() {
        let entries = [
            ("/", ancestor_meta(0, 0o755)),
            ("/usr", ancestor_meta(1234, 0o755)),
            ("/usr/bin", ancestor_meta(0, 0o755)),
        ];
        let (result, seen) = walk_ancestors("/usr/bin/xray", None, false, &entries);
        assert!(result.is_err(), "foreign ancestor must be rejected");
        assert!(seen.iter().any(|p| p == "/usr"));
    }

    /// When the path itself is the trust root the caller has already checked it,
    /// so the walk inspects nothing above it.
    #[cfg(unix)]
    #[test]
    fn ancestor_walk_accepts_path_equal_to_trust_root() {
        let (result, seen) = walk_ancestors("/data/adb", Some(Path::new("/data/adb")), true, &[]);
        assert!(result.is_ok(), "{result:?}");
        assert!(seen.is_empty(), "inspected {seen:?}");
    }

    #[cfg(all(unix, target_os = "android"))]
    #[test]
    fn android_trust_root_covers_module_paths() {
        assert_eq!(trust_root(), Some(Path::new("/data/adb")));
        assert_eq!(
            ancestor_walk_boundary(
                Path::new("/data/adb/modules/kasumi-proxy/bin/xray"),
                trust_root()
            ),
            Some(std::path::PathBuf::from("/data/adb"))
        );
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn trusted_windows_root_comparison_handles_verbatim_paths() {
        assert_eq!(
            normalize_windows_path_for_compare(r"\\?\C:\Program Files\Kasumi\bin"),
            r"c:\program files\kasumi\bin"
        );
        assert_eq!(
            normalize_windows_path_for_compare(r"C:\Windows\System32\"),
            r"c:\windows\system32"
        );
        assert_eq!(
            normalize_windows_path_for_compare(r"\\?\UNC\server\share\dir"),
            r"\\server\share\dir"
        );
        let path = std::path::PathBuf::from(r"\\?\C:\Program Files\Kasumi\bin");
        assert!(
            is_under_trusted_windows_install_root(&path),
            "canonicalized verbatim install path must be accepted"
        );
        let outside = std::path::PathBuf::from(r"\\?\D:\Kasumi\bin");
        assert!(
            !is_under_trusted_windows_install_root(&outside),
            "a user-chosen portable path outside protected roots must not be trusted"
        );
    }
}
