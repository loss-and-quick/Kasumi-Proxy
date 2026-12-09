//! Desktop `Platform`: OS-neutral helpers plus the per-OS implementation. The
//! native tun + routing live in [`linux`] / [`windows`]; the shared command
//! helpers below and the DNS/address utilities ([`net`]) are reused by both.
//! Neutral lifecycle steps (config build, geo sync, core/tun2socks spawn, liveness
//! verify) come from `kasumi-backend`.

pub mod install;
pub mod net;
pub mod pac;
pub mod singbox;
pub mod sysproxy;

// Linux capability handling for the least-privilege data-path helper (drop the
// bounding set to the caps the data-path needs; raise an ambient CAP_NET_ADMIN so
// exec'd children inherit it; grant test cores an ambient CAP_NET_RAW). cfg(linux) —
// `caps` is Linux-only and the helper is Linux-only.
#[cfg(target_os = "linux")]
pub mod capabilities;

#[cfg(any(target_os = "linux", target_os = "windows"))]
pub mod paths;
#[cfg(any(target_os = "linux", target_os = "windows"))]
pub mod platform;
#[cfg(any(target_os = "linux", target_os = "windows"))]
pub mod tun_engine;
#[cfg(any(target_os = "linux", target_os = "windows"))]
pub use platform::DesktopPlatform;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub(crate) use linux::{LinuxOs as OsSeam, apps, autostart, network, resume, routing};

// Privilege separation: the GUI stays unprivileged, a privileged process owns the
// data-path — a root helper on Linux, a LocalSystem service on Windows.
#[cfg(any(target_os = "linux", target_os = "windows"))]
pub mod privhelper;

#[cfg(target_os = "windows")]
mod windows;
#[cfg(target_os = "windows")]
pub(crate) use windows::{WindowsOs as OsSeam, apps, network, resume, routing};

use std::time::Duration;

use kasumi_backend::proc::{RunOpts, run};
use kasumi_core::state::ProxyMode;
use kasumi_log::{Area, ks_debug, ks_error};

use crate::targets::PLATFORM as PLATFORM_AREA;

const PROC_AREA: Area = Area::new("kasumi::proc");

/// Short bound for OS helper commands (gsettings/ip/route/netsh/reg/...).
/// These should complete quickly; a hang here must not wedge the service.
const OS_CMD_TIMEOUT: Duration = Duration::from_secs(10);

/// Longer bound for Windows Start-Menu app enumeration (`apps.rs`), which walks
/// shortcuts and extracts icons via COM and runs outside any service lock.
#[cfg(target_os = "windows")]
pub(crate) const APP_ENUM_TIMEOUT: Duration = Duration::from_secs(60);

/// Align the OS-level proxy with the active `mode`: `system` points the OS proxy at
/// the core's local inbound, `pac` starts the PAC server and points the OS at it;
/// every other mode clears any previously-set one, so a mode switch can't leave a
/// stale OS proxy behind. Runs in the GUI process (the logged-in user's session —
/// see [`sysproxy`]), never in the privileged helper.
///
/// The first apply snapshots the pre-existing OS proxy into an ownership record so a
/// later clear restores it rather than blanking a proxy the user set by hand.
pub async fn apply_os_proxy(
    mode: ProxyMode,
    socks_port: u16,
    http_port: u16,
    pac_port: u16,
) -> Result<(), String> {
    match mode {
        ProxyMode::System => {
            pac::stop().await;
            sysproxy::set_system_proxy(socks_port, http_port).await
        }
        ProxyMode::Pac => {
            if let Some(url) = pac::start(pac_port, http_port, socks_port).await {
                sysproxy::set_pac(&url).await
            } else {
                // The PAC port is taken — keep the previous OS proxy state so a
                // failed live switch does not strand the running core behind a
                // cleared OS proxy.
                ks_error!(
                    PLATFORM_AREA,
                    "pac server failed to bind; OS proxy left unchanged"
                );
                Err("pac server failed to bind".to_string())
            }
        }
        ProxyMode::Tun | ProxyMode::ProxyOnly => clear_os_proxy().await,
    }
}

/// The persisted proxy mode, read as a bare field from `<datadir>/app-state.json`,
/// defaulting to [`ProxyMode::Tun`] on any failure (unresolvable paths, missing file,
/// parse error, absent key). The document goes through the migration ladder like every
/// other read, but only the one field is typed, not the full [`AppState`], so a legacy
/// or foreign document still answers sanely. The safe default matches the
/// always-privileged behaviour, so a bad read never silently drops the helper for a
/// tun user.
#[cfg(any(target_os = "linux", target_os = "windows"))]
pub fn saved_proxy_mode() -> ProxyMode {
    let Ok(paths) = paths::DesktopPaths::resolve() else {
        return ProxyMode::Tun;
    };
    let Ok(text) = std::fs::read_to_string(&paths.backend.app_state) else {
        return ProxyMode::Tun;
    };
    proxy_mode_from_state(&text)
}

/// Pull `settings.proxyMode` out of a raw `app-state.json` document, falling back to
/// [`ProxyMode::Tun`] when the JSON is unparseable, the key is absent, or the value
/// isn't one of the four modes.
#[cfg(any(target_os = "linux", target_os = "windows"))]
fn proxy_mode_from_state(text: &str) -> ProxyMode {
    let extract = || -> Option<ProxyMode> {
        let mut doc: serde_json::Value = serde_json::from_str(text).ok()?;
        // The single document wraps the state in a storage envelope; a legacy
        // bare document is the state itself. Only a supported envelope (this
        // build's storage version, a valid revision, an object state) is
        // unwrapped — anything else keeps the safe Tun fallback rather than
        // trusting half a document this build does not understand.
        if doc.get("storageVersion").is_some() {
            if doc
                .get("storageVersion")
                .and_then(serde_json::Value::as_u64)
                != Some(1)
                || doc
                    .get("revision")
                    .and_then(serde_json::Value::as_u64)
                    .is_none()
                || !doc.get("state").is_some_and(serde_json::Value::is_object)
            {
                return None;
            }
            doc = doc.get("state")?.clone();
        }
        // The stamp is judged before the ladder runs, exactly like a backend
        // read: a future (or malformed) stamp must not be clamped into a
        // supported-looking document that then selects the PAC platform.
        if let Some(stamp) = doc.get("schemaVersion") {
            let current = u64::from(kasumi_core::migrate::SCHEMA_VERSION);
            if stamp.as_u64().is_none_or(|s| s > current) {
                return None;
            }
        }
        kasumi_core::migrate::migrate_app_state(&mut doc);
        let field = doc.get("settings")?.get("proxyMode")?.clone();
        serde_json::from_value::<ProxyMode>(field).ok()
    };
    extract().unwrap_or(ProxyMode::Tun)
}

/// Undo [`apply_os_proxy`]: stop the PAC server, then restore the OS proxy from the
/// ownership record and drop it. With no record the current OS proxy isn't ours and
/// is left untouched. Idempotent — safe whatever mode was (or wasn't) active.
pub async fn clear_os_proxy() -> Result<(), String> {
    pac::stop().await;
    if sysproxy::clear_system_proxy().await {
        Ok(())
    } else {
        Err("OS proxy clear/restore failed".to_string())
    }
}

/// Run a command, discarding output and returning its exit code. The desktop path
/// shells out to the OS routing tools (`ip` on Linux, `route`/`netsh` on Windows),
/// so a `&str`-slice wrapper over the process layer keeps the call sites readable.
///
/// The mutating `ip` calls need `CAP_NET_ADMIN`; under the caps-only launcher the
/// exec'd `ip` inherits it from the helper's ambient set (raised once at startup in
/// `capabilities::raise_net_admin_ambient`), so no per-call cap handling here.
pub(crate) async fn silent(args: &[&str]) -> i32 {
    let argv: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    let code = match run(
        &argv,
        RunOpts {
            timeout: Some(OS_CMD_TIMEOUT),
            ..RunOpts::default()
        },
    )
    .await
    {
        Ok(r) => r.code,
        Err(e) => {
            ks_debug!(PROC_AREA, "command failed to run ({e}): {}", argv.join(" "));
            -1
        }
    };
    if code != 0 {
        ks_debug!(PROC_AREA, "command exited {code}: {}", argv.join(" "));
    }
    code
}

/// Run a command, returning `(exit_code, stdout)`.
pub(crate) async fn run_out(args: &[&str]) -> (i32, String) {
    run_out_with_timeout(args, OS_CMD_TIMEOUT).await
}

/// Run a command with an explicit timeout, returning `(exit_code, stdout)`.
pub(crate) async fn run_out_with_timeout(args: &[&str], limit: Duration) -> (i32, String) {
    let argv: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    match run(
        &argv,
        RunOpts {
            timeout: Some(limit),
            ..RunOpts::default()
        },
    )
    .await
    {
        Ok(r) => (r.code, r.stdout),
        Err(e) => {
            ks_debug!(PROC_AREA, "command failed to run ({e}): {}", argv.join(" "));
            (-1, String::new())
        }
    }
}

#[cfg(all(test, any(target_os = "linux", target_os = "windows")))]
mod tests {
    use super::*;

    #[test]
    fn proxy_mode_reads_each_value() {
        for (wire, expected) in [
            ("tun", ProxyMode::Tun),
            ("proxy-only", ProxyMode::ProxyOnly),
            ("system", ProxyMode::System),
            ("pac", ProxyMode::Pac),
        ] {
            let doc = format!(r#"{{"settings":{{"proxyMode":"{wire}"}}}}"#);
            assert_eq!(proxy_mode_from_state(&doc), expected, "for {wire}");
        }
    }

    #[test]
    fn proxy_mode_reads_through_the_storage_envelope() {
        let doc = r#"{"storageVersion":1,"revision":4,"state":{"settings":{"proxyMode":"pac"}}}"#;
        assert_eq!(proxy_mode_from_state(doc), ProxyMode::Pac);
        // A supported stamp keeps the PAC document on the non-Tun path.
        let doc = format!(
            r#"{{"storageVersion":1,"revision":4,"state":{{"schemaVersion":{},"settings":{{"proxyMode":"pac"}}}}}}"#,
            kasumi_core::migrate::SCHEMA_VERSION
        );
        assert_eq!(proxy_mode_from_state(&doc), ProxyMode::Pac);
    }

    #[test]
    fn proxy_mode_falls_back_to_tun_for_an_unsupported_envelope() {
        for doc in [
            // A storage version this build does not understand.
            r#"{"storageVersion":99,"revision":4,"state":{"settings":{"proxyMode":"pac"}}}"#,
            // Missing or malformed revision.
            r#"{"storageVersion":1,"state":{"settings":{"proxyMode":"pac"}}}"#,
            r#"{"storageVersion":1,"revision":"4","state":{"settings":{"proxyMode":"pac"}}}"#,
            // State is not an object.
            r#"{"storageVersion":1,"revision":4,"state":"pac"}"#,
            // A future inner schema stamp: rejected before platform selection.
            r#"{"storageVersion":1,"revision":4,"state":{"schemaVersion":9999,"settings":{"proxyMode":"pac"}}}"#,
            // A malformed inner schema stamp.
            r#"{"storageVersion":1,"revision":4,"state":{"schemaVersion":"x","settings":{"proxyMode":"pac"}}}"#,
            // storageVersion itself malformed.
            r#"{"storageVersion":"1","revision":4,"state":{"settings":{"proxyMode":"pac"}}}"#,
        ] {
            assert_eq!(proxy_mode_from_state(doc), ProxyMode::Tun, "{doc}");
        }
    }

    #[test]
    fn proxy_mode_defaults_to_tun_on_bad_input() {
        // Corrupt JSON, absent key, wrong-typed value and an unknown mode all fall
        // back to the safe always-privileged default.
        assert_eq!(proxy_mode_from_state("{ not json"), ProxyMode::Tun);
        assert_eq!(proxy_mode_from_state("{}"), ProxyMode::Tun);
        assert_eq!(proxy_mode_from_state(r#"{"settings":{}}"#), ProxyMode::Tun);
        assert_eq!(
            proxy_mode_from_state(r#"{"settings":{"proxyMode":42}}"#),
            ProxyMode::Tun
        );
        assert_eq!(
            proxy_mode_from_state(r#"{"settings":{"proxyMode":"bogus"}}"#),
            ProxyMode::Tun
        );
    }
}
