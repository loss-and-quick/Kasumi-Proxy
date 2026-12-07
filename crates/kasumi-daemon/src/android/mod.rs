//! Android (Magisk/KernelSU/APatch) `Platform`: the OS-specific half of the
//! data-path. Neutral lifecycle steps (config build, geo sync, sing-box iface
//! injection, core/tun2socks spawn, liveness verify) come from `kasumi-backend`;
//! this owns routing ([`routing`]), sysctl locks ([`sysctl`]), `/dev/net/tun`, and
//! the per-uid app filter ([`platform`]).

pub mod network;
pub mod paths;
pub mod platform;
pub mod routing;
pub mod ssaid;
pub mod sysctl;
pub mod tether_offload;
pub mod tethering;

pub use platform::AndroidPlatform;

use std::time::Duration;

use kasumi_backend::proc::{RunOpts, run};
use kasumi_log::{ks_debug, ks_warn};

use crate::targets::PLATFORM as AREA;

/// Short bound for OS helper commands (ip/iptables/pm/...). A hung command must
/// not wedge the service.
const OS_CMD_TIMEOUT: Duration = Duration::from_secs(10);

/// Run a shell command, discarding output and returning its exit code. The Android
/// platform shells out to `ip`/`iptables`/`pm`/etc., so a tiny `&str`-slice wrapper
/// over the backend's process layer keeps the call sites readable.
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
            ks_warn!(
                AREA,
                "{} could not run: {e}",
                kasumi_log::redact::in_text(&args.join(" "))
            );
            -1
        }
    };
    if code != 0 {
        // Not a warning: deleting a rule that is already gone is a normal 1 here,
        // and the routing layer leans on that. But a rule that should have been
        // added and wasn't looks exactly like one that was, so a failed invocation
        // gets a record — visible whenever debugging is on.
        ks_debug!(
            AREA,
            "{} exited {code}",
            kasumi_log::redact::in_text(&args.join(" "))
        );
    }
    code
}

/// Run a shell command, returning `(exit_code, stdout)`.
pub(crate) async fn run_out(args: &[&str]) -> (i32, String) {
    let argv: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    match run(
        &argv,
        RunOpts {
            timeout: Some(OS_CMD_TIMEOUT),
            ..RunOpts::default()
        },
    )
    .await
    {
        Ok(r) => (r.code, r.stdout),
        // -1 is read as "no output", which is how a missing binary hides.
        Err(e) => {
            ks_warn!(
                AREA,
                "{} could not run: {e}",
                kasumi_log::redact::in_text(&args.join(" "))
            );
            (-1, String::new())
        }
    }
}

/// The interface owning the default route to `1.1.1.1` (`ip route get … dev <if>`).
pub(crate) async fn default_uplink() -> Option<String> {
    let (_, out) = run_out(&[paths::IP, "route", "get", "1.1.1.1"]).await;
    parse_dev(&out)
}

/// Pull the `dev <iface>` token out of an `ip route` line.
fn parse_dev(out: &str) -> Option<String> {
    let toks: Vec<&str> = out.split_whitespace().collect();
    toks.windows(2)
        .find(|w| w[0] == "dev")
        .map(|w| w[1].to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_dev_token() {
        assert_eq!(
            parse_dev("1.1.1.1 via 192.168.1.1 dev wlan0 src 192.168.1.5 uid 0"),
            Some("wlan0".to_string())
        );
        assert_eq!(parse_dev("unreachable"), None);
    }
}
