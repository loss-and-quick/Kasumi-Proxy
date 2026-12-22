//! On-demand diagnostics (tcp-ping / real-ping / speed-test). Each builds a
//! SOCKS-only test config via the core builders, spawns a throwaway core on a free
//! port, probes through it with a SOCKS5 fetch, then tears it down. Proxying the
//! probe through fetch means no `curl` and no Start/Status polling: one async call
//! returns the result.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use tokio::sync::Semaphore;

use kasumi_core::chain::chain_hops;

use crate::commands::{CommandError, err, state_error};

use kasumi_core::contract::{FetchMode, TEST_PORT_BASE, TEST_PORT_SPAN, TestKind};
use kasumi_core::core::resolve_core;
use kasumi_core::enums::CoreEngine;
use kasumi_core::profile::Profile;
use kasumi_core::singbox_config::{SingboxBuildOpts, build_singbox_config};
use kasumi_core::state::{AppState, DEFAULT_DELAY_TEST_URL, DEFAULT_SPEED_TEST_URL, RoutingMode};
use kasumi_core::xray_config::build_xray_probe_config;

use crate::net::{
    BodyMode, FetchUrlOptions, PROBE_BODY_CAP, ProxyStatus, SPEED_TEST_BODY_CAP, fetch, fetch_url,
    lease_ports, tcp_ping,
};
use crate::platform::{Engine, Platform};
use kasumi_log::{Area, ks_debug, ks_info, ks_warn};

const AREA: Area = Area::new("kasumi::jobs");

struct Loaded {
    profile: Profile,
    state: AppState,
    profiles: Vec<Profile>,
}

/// The daemon — not the caller — owns how many probe cores run at once. A caller
/// just fires one `RealPing`/`SpeedTest` per profile (solo or batch) and can keep
/// adding more; these limiters serialise them so the cores never overrun the
/// device. The permit count tracks the user's setting: change it and the next
/// acquisition adjusts the existing semaphore so held permits do not briefly
/// double the concurrency bound.
fn limiter(cell: &OnceLock<Mutex<(usize, Arc<Semaphore>)>>, limit: usize) -> Arc<Semaphore> {
    let limit = limit.max(1);
    let m = cell.get_or_init(|| Mutex::new((limit, Arc::new(Semaphore::new(limit)))));
    let mut g = m.lock().unwrap();
    if limit > g.0 {
        g.1.add_permits(limit - g.0);
        g.0 = limit;
    } else if limit < g.0 {
        let diff = g.0 - limit;
        let forgotten = g.1.forget_permits(diff);
        let held_above = diff.saturating_sub(forgotten);
        g.0 = limit;
        if held_above > 0 {
            let sem = g.1.clone();
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(async move {
                    if let Ok(p) = sem.acquire_many(held_above as u32).await {
                        p.forget();
                    }
                });
            }
        }
    }
    g.1.clone()
}

fn ping_limiter(limit: usize) -> Arc<Semaphore> {
    static C: OnceLock<Mutex<(usize, Arc<Semaphore>)>> = OnceLock::new();
    limiter(&C, limit)
}

fn speed_limiter(limit: usize) -> Arc<Semaphore> {
    static C: OnceLock<Mutex<(usize, Arc<Semaphore>)>> = OnceLock::new();
    limiter(&C, limit)
}

/// Run a probe only once a concurrency permit is held. The closure reloads and
/// revalidates its snapshot inside, so a probe queued behind others cannot act
/// on a scope that went stale while it waited.
async fn with_probe_permit<T, F, Fut>(permits: Arc<Semaphore>, probe: F) -> Result<T, CommandError>
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = Result<T, CommandError>>,
{
    let _permit = permits.acquire_owned().await.ok();
    probe().await
}

async fn load_profile(
    platform: &dyn Platform,
    state_write: &crate::state::StateWriteLock,
    profile_id: &str,
    scope: Option<&crate::commands::DiagnosticScopeInput>,
) -> Result<Loaded, CommandError> {
    let snapshot = {
        let _guard = state_write.lock().await;
        crate::state::try_read_state_snapshot(platform)
            .await
            .map_err(state_error)?
            .ok_or_else(|| err("app-state not found"))?
    };
    let state = snapshot.state;
    if let Some(scope) = scope {
        // Scope rejection takes precedence over profile lookup: deleting a
        // captured member is a stale revision, not a terminal probe failure.
        crate::commands::check_diagnostic_scope(scope, snapshot.revision, &state, profile_id)?;
    }
    let profiles = state.profiles.clone();
    let profile = profiles
        .iter()
        .find(|p| p.meta().id == profile_id)
        .cloned()
        .ok_or_else(|| err("profile not found"))?;
    Ok(Loaded {
        profile,
        state,
        profiles,
    })
}

/// Load one attempt's snapshot for a core-backed probe. A stale scope is
/// side-effect-free; an ordinary load failure is this attempt's retained
/// failure, exactly as before the scope existed.
async fn load_for_attempt(
    platform: &dyn Platform,
    state_write: &crate::state::StateWriteLock,
    profile_id: &str,
    scope: Option<&crate::commands::DiagnosticScopeInput>,
    kind: TestKind,
) -> Result<Loaded, CommandError> {
    match load_profile(platform, state_write, profile_id, scope).await {
        Ok(loaded) => Ok(loaded),
        Err(e) => {
            if e.code != crate::commands::CommandErrorCode::RevisionConflict {
                platform.remove_test_log(profile_id, kind).await;
                platform
                    .note_test_failure(profile_id, kind, &e.message)
                    .await;
            }
            Err(e)
        }
    }
}

/// Record a core-backed probe's failure in its retained log, except a stale
/// scope: that run was rejected before any probe and must stay side-effect-free.
async fn note_failure_unless_stale(
    platform: &dyn Platform,
    profile_id: &str,
    kind: TestKind,
    result: &Result<Option<i64>, CommandError>,
) {
    if let Err(e) = result
        && e.code != crate::commands::CommandErrorCode::RevisionConflict
    {
        platform
            .note_test_failure(profile_id, kind, &e.message)
            .await;
    }
}

/// TCP-connect latency to the server the device dials for this profile (no core
/// needed): its own endpoint, or for a proxy chain the last hop, the only one
/// reached directly. `None` if that endpoint is unknown, unreachable, or the
/// chain is broken.
pub async fn run_ping(
    platform: &dyn Platform,
    state_write: &crate::state::StateWriteLock,
    profile_id: &str,
) -> Result<Option<i64>, CommandError> {
    run_ping_scoped(platform, state_write, profile_id, None).await
}

/// [`run_ping`] bound to a named diagnostic snapshot: the scope is checked
/// against the exact state revision this probe loads, before it dials.
pub async fn run_ping_scoped(
    platform: &dyn Platform,
    state_write: &crate::state::StateWriteLock,
    profile_id: &str,
    scope: Option<&crate::commands::DiagnosticScopeInput>,
) -> Result<Option<i64>, CommandError> {
    let loaded = load_profile(platform, state_write, profile_id, scope).await?;
    let Ok(hops) = chain_hops(&loaded.profile, &loaded.profiles) else {
        return Ok(None);
    };
    let target = hops.last().copied().unwrap_or(&loaded.profile);
    let addr = target.address();
    let Some(port) = target.port() else {
        return Ok(None);
    };
    if addr.is_empty() {
        return Ok(None);
    }
    let result = platform
        .tcp_ping(addr, port, Duration::from_secs(3))
        .await
        .map(|ms| ms as i64);
    // The probe measured a configuration that may have changed meanwhile: a
    // stale result is refused rather than attributed to the edited profile.
    if let Some(scope) = scope {
        crate::commands::validate_diagnostic_scope(platform, scope, profile_id).await?;
    }
    Ok(result)
}

/// How long to wait for a freshly-spawned test core to start listening. Generous
/// because several cores can start at once (batch test): under CPU contention a
/// core that's perfectly healthy can take a few seconds to bind, and a too-tight
/// deadline would report it as failed even though the profile works (the exact
/// "single retest passes, batch fails" symptom).
const CORE_START_TIMEOUT: Duration = Duration::from_secs(10);

/// Wait until a local port accepts connections, or give up after `timeout`. Poll
/// at a fixed interval — a not-yet-bound port refuses instantly, and a tight spin
/// would fire thousands of connects/s and storm the runtime under test concurrency.
async fn wait_port_up(port: u16, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if tcp_ping("127.0.0.1", port, Duration::from_millis(500))
            .await
            .is_some()
        {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    false
}

pub use crate::platform::{safe_id, test_kind_slug};

/// The retained test-core log for a profile's last failed real-ping/speed-test, or
/// empty if none (it passed, was never run, or the `err` came from a coreless
/// tcp-ping which has no log).
pub async fn read_test_log(platform: &dyn Platform, profile_id: &str, kind: TestKind) -> String {
    platform.read_test_log(profile_id, kind).await
}

/// The lock that owns one retained-log slot. A test drops the previous log when it
/// starts and writes its own when it fails, so two overlapping attempts for the same
/// row would otherwise erase each other's reason; whoever holds this owns the slot from
/// the drop to the write. Entries are pruned once nobody holds or waits for them.
fn attempt_lock(retained: &Path) -> Arc<tokio::sync::Mutex<()>> {
    static LOCKS: OnceLock<Mutex<HashMap<PathBuf, Arc<tokio::sync::Mutex<()>>>>> = OnceLock::new();
    let mut locks = LOCKS
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    locks.retain(|_, slot| Arc::strong_count(slot) > 1);
    locks.entry(retained.to_path_buf()).or_default().clone()
}

/// Drop every retained test-core log for a profile — called when it's deleted so a
/// reused id can't surface a stale predecessor's log. (tcp-ping never writes one,
/// but sweep its slot too for completeness.)
pub async fn remove_test_logs(platform: &dyn Platform, profile_id: &str) {
    // Best-effort removal ignores errors; retry once so a transient failure does
    // not leave a stale log behind (the old mutation path did this as a second
    // pass).
    platform.remove_test_logs(profile_id).await;
    platform.remove_test_logs(profile_id).await;
}

/// Drop the retained test logs of every profile present in `prev` but gone from
/// `next`.
pub(crate) async fn remove_dropped_test_logs(
    platform: &dyn Platform,
    prev: &AppState,
    next: &AppState,
) {
    let kept: HashSet<&str> = next.profiles.iter().map(|p| p.meta().id.as_str()).collect();
    for p in &prev.profiles {
        if !kept.contains(p.meta().id.as_str()) {
            remove_test_logs(platform, &p.meta().id).await;
        }
    }
}

/// Delete every retained test log whose profile isn't in `state`. Providers
/// re-issue profile ids on each refresh, and logs written for ids dropped before
/// the cleanup existed (or by an unclean exit mid-test) would otherwise pile up.
pub async fn sweep_orphan_test_logs(platform: &dyn Platform, state: &AppState) {
    let live: HashSet<String> = state
        .profiles
        .iter()
        .map(|p| safe_id(&p.meta().id))
        .collect();
    platform.sweep_orphan_test_logs(&live).await;
}

/// Last `n` non-blank lines of a test core's log — the actual core error (bad
/// config, bind failure, …) to surface when it won't start.
async fn log_tail(platform: &dyn Platform, port: u16, n: usize) -> String {
    let text = platform.read_temp_test_log(port).await.unwrap_or_default();
    let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
    lines[lines.len().saturating_sub(n)..].join(" | ")
}

/// Spawn a test core for `engine` on `cfg` (which binds SOCKS on `port`), wait for
/// it, run `measure` through `socks5://127.0.0.1:port`, then kill + clean up.
/// `Err` means the test core itself never came up (binary missing, config write
/// failed, spawn failed, or it never started listening) — a real failure the UI
/// should surface, distinct from `Ok(None)` which is "core ran but the probe got
/// no answer" (server unreachable). `measure` is bounded by `cap` so a hung probe
/// can't leak the core — killing it is what ultimately unblocks the probe.
async fn with_test_core<F, Fut>(
    platform: &dyn Platform,
    engine: Engine,
    cfg: &TestConfig,
    port: u16,
    measure: F,
    cap: Duration,
    retained: Option<(&str, TestKind)>,
) -> Result<Option<i64>, String>
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = Option<i64>>,
{
    if !platform.core_exists(engine).await {
        ks_warn!(
            AREA,
            "test core binary missing: {}",
            platform.core_path(engine).display()
        );
        return Err("test core binary missing".into());
    }
    // The platform writes the config and log under its own runtime dir (the
    // privileged helper owns them) so no caller-chosen path crosses the privilege
    // boundary. The GUI can still read/clean them up afterwards.
    ks_debug!(AREA, "test core {engine:?} starting on port {port}");
    let mut core = match platform.spawn_test_core(engine, port, &cfg.text).await {
        Ok(c) => c,
        Err(e) => {
            ks_warn!(AREA, "test core spawn failed on port {port}: {e}");
            platform.cleanup_test_core(port).await;
            let reason = format!("failed to start test core: {e}");
            // Nothing ran, so there is no core log to keep — the reason itself is
            // what the row's log sheet has to show, behind what was being measured.
            if let Some((profile_id, kind)) = retained {
                let reason = format!("{}\n{reason}", cfg.measured);
                platform.note_test_failure(profile_id, kind, &reason).await;
            }
            return Err(reason);
        }
    };

    // Poll the SOCKS port for readiness. We no longer hold the core's `Child` to race
    // its exit (it may live behind the privileged helper), so a core that dies on a
    // bad config simply never binds the port and the wait times out — caught below.
    let listening = wait_port_up(port, CORE_START_TIMEOUT).await;
    let result = if listening {
        // The core's outbound already escapes the active tun (bound to the uplink at
        // build time), so just probe — bounded by `cap` so a hung request can't
        // wedge the test; killing the core is what unblocks it.
        let measured = tokio::time::timeout(cap, measure())
            .await
            .unwrap_or_default();
        // The core bound its SOCKS port but the probe got no answer: log the core's
        // own tail so a transport that connects-but-won't-pass-data (gRPC/XHTTP cold
        // start, TLS error, dead upstream) is diagnosable, not a silent None.
        if measured.is_none() {
            ks_info!(
                AREA,
                "test core on port {port}: no probe result; core log: {}",
                log_tail(platform, port, 6).await
            );
        }
        Ok(measured)
    } else {
        // The core exited or never bound its SOCKS port — surface its own log so the
        // user sees the real reason (bad config, port in use, TLS error, …).
        let tail = log_tail(platform, port, 5).await;
        ks_warn!(
            AREA,
            "test core on port {port} did not start; core log: {tail}"
        );
        Err(if tail.is_empty() {
            "test core did not start".into()
        } else {
            format!("test core did not start: {tail}")
        })
    };

    // Persist or clear the retained per-(profile,kind) log so the UI can open the
    // reason behind an `err`. Kept on failure, dropped on success — done before the
    // temp log is removed below.
    if let Some((profile_id, kind)) = retained {
        if matches!(result, Ok(Some(_))) {
            platform.remove_test_log(profile_id, kind).await;
        } else if let Some(text) = platform.read_temp_test_log(port).await {
            let body = match &result {
                Err(e) if text.trim().is_empty() => e.clone(),
                _ => text,
            };
            platform
                .write_test_log(profile_id, kind, &format!("{}\n{body}", cfg.measured))
                .await;
        }
    }

    core.kill().await;
    platform.cleanup_test_core(port).await;
    result
}

/// The config a test core runs, and the line naming what it measures.
#[derive(Debug)]
struct TestConfig {
    text: String,
    /// `measured path: …` — what `proxy` in the config stands for, so a `None` or a
    /// slow number on a provider row says which path it went through.
    measured: String,
}

/// The SOCKS-only config a test core runs, tuned for this platform like the main
/// core's (on Android, for one, a socket mark leaves the core unreachable).
async fn build_test_config(
    platform: &dyn Platform,
    engine: Engine,
    loaded: &Loaded,
    port: u16,
    srs_dir: &str,
) -> Result<TestConfig, String> {
    let mut settings = loaded.state.settings.clone();
    settings.local_socks_port = Some(port);
    settings.local_http_port = Some(port + 1);
    settings.allow_non_localhost = false;
    settings.socks_username = None;
    settings.socks_password = None;
    // A probe answers "can this profile's default path carry traffic", where that
    // path is chosen by the profile itself and never by the user's routing or a
    // provider's conditional rules, so its core runs none of them: Global mode (with
    // the empty rule list below) leaves both builders nothing but "everything from the
    // local inbounds goes to `proxy`" — no rule blocks, no raw custom routing — while
    // keeping their own LAN bypass and the scope rules that only narrow a probe nobody
    // else matches. That also keeps the probe off the user's geo rule-sets: `rule_set`
    // entries are only ever emitted for route rules, and the `.srs` files behind them
    // exist only once a service start generated them, which is precisely what the device
    // that never started has not done. Without this, every test before the first start
    // dies on `parse rule-set[0]: open …/geosite-cn.srs: no such file or directory`.
    settings.routing_mode = RoutingMode::Global;
    let (mut value, measured) = match engine {
        CoreEngine::SingBox => {
            let value = build_singbox_config(
                &loaded.profile,
                &settings,
                &[],
                &loaded.profiles,
                SingboxBuildOpts {
                    no_tun: true,
                    force_tun: false,
                    loopback_only: true,
                    no_private_bypass: false,
                    srs_dir,
                },
            )?;
            (value, "outbound proxy".to_string())
        }
        CoreEngine::Xray => {
            let probe = build_xray_probe_config(&loaded.profile, &settings, &loaded.profiles)?;
            let measured = probe.target.describe();
            (probe.config, measured)
        }
    };
    platform.tune_config(engine, &mut value);
    let text = serde_json::to_string(&value).map_err(|e| e.to_string())?;
    // A config that still names geo data — xray's fake-DNS server pins
    // `geoip:!private` — would die the same silent way on a file that is not there.
    // Say what is absent while we can.
    let missing = crate::lifecycle::missing_geo_assets(platform, engine, &text).await;
    if !missing.is_empty() {
        return Err(format!(
            "the test core needs geo data that is not downloaded: {} (add it in Resource files)",
            missing.join(", ")
        ));
    }
    Ok(TestConfig {
        text,
        measured: format!("measured path: {measured}"),
    })
}

fn test_proxy(port: u16) -> ProxyStatus {
    ProxyStatus {
        running: true,
        socks_port: port,
        http_port: port + 1,
        force_port: kasumi_core::state::force_socks_port(port, port + 1),
    }
}

/// Real latency: time a `generate_204`-style fetch through the profile. `Err` if
/// the profile is unknown or its test core can't start; `Ok(None)` if the core ran
/// but the probe got no answer (server unreachable). The daemon leases its own
/// fresh port per test ([`lease_ports`]) and bounds concurrency itself
/// ([`ping_limiter`]), so the caller just names a profile.
pub async fn run_real_ping(
    platform: &dyn Platform,
    state_write: &crate::state::StateWriteLock,
    profile_id: &str,
) -> Result<Option<i64>, CommandError> {
    run_real_ping_scoped(platform, state_write, profile_id, None).await
}

/// [`run_real_ping`] bound to a named diagnostic snapshot: a stale scope is
/// refused before a test core is built or started.
pub async fn run_real_ping_scoped(
    platform: &dyn Platform,
    state_write: &crate::state::StateWriteLock,
    profile_id: &str,
    scope: Option<&crate::commands::DiagnosticScopeInput>,
) -> Result<Option<i64>, CommandError> {
    let slot = attempt_lock(
        &platform
            .paths()
            .retained_test_log(profile_id, TestKind::RealPing),
    );
    let _slot = slot.lock().await;
    // First read also yields the concurrency setting; the authoritative scope
    // check runs again after the permit is granted.
    let first =
        load_for_attempt(platform, state_write, profile_id, scope, TestKind::RealPing).await?;
    let permits = ping_limiter(first.state.settings.ping_concurrency as usize);
    run_real_ping_with_permits(platform, state_write, profile_id, scope, first, permits).await
}

/// The probe half of [`run_real_ping_scoped`], with the limiter passed in so a
/// test can hold its permit and observe the post-wait validation.
async fn run_real_ping_with_permits(
    platform: &dyn Platform,
    state_write: &crate::state::StateWriteLock,
    profile_id: &str,
    scope: Option<&crate::commands::DiagnosticScopeInput>,
    first: Loaded,
    permits: Arc<Semaphore>,
) -> Result<Option<i64>, CommandError> {
    let result = with_probe_permit(permits, || async {
        // A queued probe may have waited past its scope: reload the exact
        // state+revision and revalidate before touching the log or starting a core.
        let loaded = if scope.is_some() {
            load_for_attempt(platform, state_write, profile_id, scope, TestKind::RealPing).await?
        } else {
            first
        };
        // A log left by an earlier failure describes that run, not this one: drop it up front
        // so whichever branch below fails writes the truth for this attempt —
        // [`Platform::note_test_failure`] then only fills in when the attempt produced no
        // core log of its own.
        platform
            .remove_test_log(profile_id, TestKind::RealPing)
            .await;
        let result = real_ping(platform, loaded, profile_id).await;
        // Publication check: the measured configuration must still be the
        // named one. This refuses the result, not the probe's side effects.
        if let Some(scope) = scope {
            crate::commands::validate_diagnostic_scope(platform, scope, profile_id).await?;
        }
        result
    })
    .await;
    note_failure_unless_stale(platform, profile_id, TestKind::RealPing, &result).await;
    result
}

async fn real_ping(
    platform: &dyn Platform,
    loaded: Loaded,
    profile_id: &str,
) -> Result<Option<i64>, CommandError> {
    let engine = resolve_core(&loaded.profile, &loaded.state.settings, &loaded.profiles)
        .map_err(|e| err(e.to_string()))?;
    let Some(lease) = lease_ports(TEST_PORT_BASE, TEST_PORT_SPAN).await else {
        return Err(err("no free test port range is available for the probe"));
    };
    let test_port = lease.base();
    let srs_dir = platform.paths().srs_dir.to_string_lossy().into_owned();
    let cfg = build_test_config(platform, engine, &loaded, test_port, &srs_dir)
        .await
        .map_err(err)?;
    let url = loaded
        .state
        .settings
        .delay_test_url
        .clone()
        .filter(|u| !u.is_empty())
        .unwrap_or_else(|| DEFAULT_DELAY_TEST_URL.to_owned());
    // The user's connectivity-check timeout bounds the fetch; the cap sits just
    // above it so a hung probe is killed by the fetch's own timeout first and the
    // cap is only a backstop. A freshly-spawned core's first request pays the full
    // cold-start (asset load + the outbound handshake), which is why the default is
    // generous rather than tight.
    let timeout = loaded.state.settings.connectivity_check_timeout();
    let cap = timeout + Duration::from_secs(2);
    with_test_core(
        platform,
        engine,
        &cfg,
        test_port,
        || async move {
            let t0 = Instant::now();
            match fetch_url(
                &url,
                FetchUrlOptions {
                    mode: FetchMode::Proxy,
                    proxy: Some(test_proxy(test_port)),
                    // Only the round trip matters, not a custom URL's body.
                    max_body_bytes: Some(PROBE_BODY_CAP),
                    body_mode: BodyMode::Count,
                    ..Default::default()
                }
                .with_timeout_budget(timeout),
            )
            .await
            {
                Ok(_) => Some((t0.elapsed().as_millis() as i64).max(0)),
                Err(_) => None,
            }
        },
        cap,
        Some((profile_id, TestKind::RealPing)),
    )
    .await
    .map_err(err)
    .inspect(|r| {
        ks_info!(
            AREA,
            "real-ping {} port {test_port}: {r:?} ({})",
            loaded.profile.meta().remarks,
            cfg.measured
        )
    })
}

/// Download throughput through the profile, in bytes/sec. `Err` if the profile is
/// unknown or its test core can't start; `Ok(None)` if the download produced no
/// bytes (server unreachable). The daemon owns the port and concurrency — see
/// [`run_real_ping`].
pub async fn run_speed_test(
    platform: &dyn Platform,
    state_write: &crate::state::StateWriteLock,
    profile_id: &str,
) -> Result<Option<i64>, CommandError> {
    run_speed_test_scoped(platform, state_write, profile_id, None).await
}

/// [`run_speed_test`] bound to a named diagnostic snapshot: a stale scope is
/// refused before a test core is built or started.
pub async fn run_speed_test_scoped(
    platform: &dyn Platform,
    state_write: &crate::state::StateWriteLock,
    profile_id: &str,
    scope: Option<&crate::commands::DiagnosticScopeInput>,
) -> Result<Option<i64>, CommandError> {
    let slot = attempt_lock(
        &platform
            .paths()
            .retained_test_log(profile_id, TestKind::Speed),
    );
    let _slot = slot.lock().await;
    let first = load_for_attempt(platform, state_write, profile_id, scope, TestKind::Speed).await?;
    let permits = speed_limiter(first.state.settings.speed_concurrency as usize);
    run_speed_test_with_permits(platform, state_write, profile_id, scope, first, permits).await
}

/// The probe half of [`run_speed_test_scoped`], with the limiter passed in for
/// the same post-wait regression test as [`run_real_ping_with_permits`].
async fn run_speed_test_with_permits(
    platform: &dyn Platform,
    state_write: &crate::state::StateWriteLock,
    profile_id: &str,
    scope: Option<&crate::commands::DiagnosticScopeInput>,
    first: Loaded,
    permits: Arc<Semaphore>,
) -> Result<Option<i64>, CommandError> {
    let result = with_probe_permit(permits, || async {
        // See [`run_real_ping_scoped`]: a queued speed test revalidates the exact
        // snapshot once it holds the permit.
        let loaded = if scope.is_some() {
            load_for_attempt(platform, state_write, profile_id, scope, TestKind::Speed).await?
        } else {
            first
        };
        // See [`run_real_ping`]: a stale log from a previous failure must not outlive a
        // failure that raised before a core could write its own.
        platform.remove_test_log(profile_id, TestKind::Speed).await;
        let result = speed_test(platform, loaded, profile_id).await;
        if let Some(scope) = scope {
            crate::commands::validate_diagnostic_scope(platform, scope, profile_id).await?;
        }
        result
    })
    .await;
    note_failure_unless_stale(platform, profile_id, TestKind::Speed, &result).await;
    result
}

async fn speed_test(
    platform: &dyn Platform,
    loaded: Loaded,
    profile_id: &str,
) -> Result<Option<i64>, CommandError> {
    let engine = resolve_core(&loaded.profile, &loaded.state.settings, &loaded.profiles)
        .map_err(|e| err(e.to_string()))?;
    let Some(lease) = lease_ports(TEST_PORT_BASE, TEST_PORT_SPAN).await else {
        return Err(err("no free test port range is available for the probe"));
    };
    let test_port = lease.base();
    let srs_dir = platform.paths().srs_dir.to_string_lossy().into_owned();
    let cfg = build_test_config(platform, engine, &loaded, test_port, &srs_dir)
        .await
        .map_err(err)?;
    let url = loaded
        .state
        .settings
        .speed_test_url
        .clone()
        .filter(|u| !u.is_empty())
        .unwrap_or_else(|| DEFAULT_SPEED_TEST_URL.to_owned());
    // The user's speed-test timeout bounds the fetch; the cap sits just above it
    // so a hung download is killed by the fetch's own timeout first and the cap is
    // only a backstop.
    let timeout = loaded.state.settings.speed_test_timeout();
    let cap = timeout + Duration::from_secs(3);
    with_test_core(
        platform,
        engine,
        &cfg,
        test_port,
        || async move {
            let t0 = Instant::now();
            match fetch(
                &url,
                FetchUrlOptions {
                    mode: FetchMode::Proxy,
                    proxy: Some(test_proxy(test_port)),
                    // Count the bytes rather than hold them, so a custom URL can't
                    // decide how much memory the test takes; the cap ends the read
                    // once the rate is known.
                    max_body_bytes: Some(SPEED_TEST_BODY_CAP),
                    body_mode: BodyMode::Count,
                    ..Default::default()
                }
                .with_timeout_budget(timeout),
            )
            .await
            {
                Ok(res) => {
                    let sec = t0.elapsed().as_secs_f64();
                    if res.body_len == 0 || sec <= 0.0 {
                        None
                    } else {
                        Some((res.body_len as f64 / sec).round() as i64)
                    }
                }
                Err(_) => None,
            }
        },
        cap,
        Some((profile_id, TestKind::Speed)),
    )
    .await
    .map_err(err)
    .inspect(|r| {
        ks_info!(
            AREA,
            "speed-test {} port {test_port}: {r:?} ({})",
            loaded.profile.meta().remarks,
            cfg.measured
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsjson::write_json_atomic;
    use crate::testutil::{TestPlatform, sample_vless, vless_at};
    use kasumi_core::route::{RouteBlockRef, RuleBlock};
    use kasumi_core::state::{RoutingMode, RoutingRule, default_app_state};

    #[tokio::test]
    async fn ping_errors_when_profile_absent() {
        let (p, _d) = TestPlatform::new();
        write_json_atomic(&p, &p.paths().app_state, &default_app_state())
            .await
            .unwrap();
        write_json_atomic(&p, &p.paths().profiles, &Vec::<Profile>::new())
            .await
            .unwrap();
        let err = run_ping(&p, &crate::state::StateWriteLock::new(), "missing")
            .await
            .unwrap_err();
        assert!(err.message.contains("profile not found"), "{err}");
    }

    #[tokio::test]
    async fn ping_reaches_live_endpoint() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (p, _d) = TestPlatform::new();
        let prof = vless_at(port);
        let id = prof.meta().id.clone();
        write_json_atomic(&p, &p.paths().app_state, &default_app_state())
            .await
            .unwrap();
        write_json_atomic(&p, &p.paths().profiles, &vec![prof])
            .await
            .unwrap();
        assert!(
            run_ping(&p, &crate::state::StateWriteLock::new(), &id)
                .await
                .unwrap()
                .is_some_and(|ms| ms >= 0)
        );
    }

    #[tokio::test]
    async fn ping_of_a_chain_measures_the_hop_dialed_directly() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let live = listener.local_addr().unwrap().port();
        let at = |port: u16, id: &str, via: Option<&str>| {
            let mut p = vless_at(port);
            p.meta_mut().id = id.into();
            p.meta_mut().via = via.map(str::to_owned);
            p
        };
        // Only the entry hop listens; the exit and the middle hop refuse (port 1
        // on loopback), as servers reached only through the chain would.
        let profiles = vec![
            at(1, "exit", Some("mid")),
            at(1, "mid", Some("entry")),
            at(live, "entry", None),
            at(1, "broken", Some("broken")),
        ];
        let (p, _d) = TestPlatform::new();
        write_json_atomic(&p, &p.paths().app_state, &default_app_state())
            .await
            .unwrap();
        write_json_atomic(&p, &p.paths().profiles, &profiles)
            .await
            .unwrap();
        assert!(
            run_ping(&p, &crate::state::StateWriteLock::new(), "exit")
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            run_ping(&p, &crate::state::StateWriteLock::new(), "mid")
                .await
                .unwrap()
                .is_some()
        );
        // A looped chain can't connect at all.
        assert_eq!(
            run_ping(&p, &crate::state::StateWriteLock::new(), "broken")
                .await
                .unwrap(),
            None
        );
    }

    #[tokio::test]
    async fn real_ping_and_speed_fail_without_core_binary() {
        let (p, _d) = TestPlatform::new();
        let prof = vless_at(443);
        let id = prof.meta().id.clone();
        write_json_atomic(&p, &p.paths().app_state, &default_app_state())
            .await
            .unwrap();
        write_json_atomic(&p, &p.paths().profiles, &vec![prof])
            .await
            .unwrap();
        // TestPlatform's core_path points at a nonexistent binary → core can't
        // start → a surfaced error, not a silent no-result.
        assert!(
            run_real_ping(&p, &crate::state::StateWriteLock::new(), &id)
                .await
                .is_err()
        );
        assert!(
            run_speed_test(&p, &crate::state::StateWriteLock::new(), &id)
                .await
                .is_err()
        );
        // Each test config got the platform's tuning, as the main core's does.
        assert_eq!(p.tuned(), [CoreEngine::Xray, CoreEngine::Xray]);
        // Unknown profile is also an error.
        assert!(
            run_real_ping(&p, &crate::state::StateWriteLock::new(), "nope")
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn real_ping_surfaces_corrupt_profiles_state() {
        let (p, _d) = TestPlatform::new();
        write_json_atomic(&p, &p.paths().app_state, &default_app_state())
            .await
            .unwrap();
        crate::fs::write_text(&p, &p.paths().profiles, "{ not valid json")
            .await
            .unwrap();

        let err = run_real_ping(&p, &crate::state::StateWriteLock::new(), "any")
            .await
            .unwrap_err();
        assert!(err.message.contains("not valid JSON"), "{err}");
        assert!(!err.message.contains("profile not found"), "{err}");
    }

    /// A state whose routing rules reference geosite/geoip, the way a fresh user
    /// sets it up in the rule editor before any service start.
    fn state_with_geo_rules() -> AppState {
        let mut state = default_app_state();
        state.settings.routing_mode = RoutingMode::Rules;
        state.rule_blocks = vec![RuleBlock {
            id: "b1".into(),
            name: "direct cn".into(),
            rules: vec![RoutingRule {
                id: "r1".into(),
                remarks: "cn sites".into(),
                enabled: true,
                outbound_tag: "direct".into(),
                target: None,
                domain: Some(vec!["geosite:cn".into()]),
                ip: Some(vec!["geoip:cn".into()]),
                port: None,
                network: None,
                protocol: None,
                process: None,
                package_name: None,
                source_ip: None,
            }],
            source_sub_id: None,
        }];
        state.routes[0].blocks = vec![RouteBlockRef {
            block_id: "b1".into(),
            enabled: true,
        }];
        state
    }

    fn loaded_with(profile: &Profile, state: AppState) -> Loaded {
        Loaded {
            profile: profile.clone(),
            state,
            profiles: vec![profile.clone()],
        }
    }

    /// One Manual Xray group whose single member is `profile`.
    fn group_naming(profile: &Profile) -> kasumi_core::proxy_group::ProxyGroup {
        use kasumi_core::proxy_group::{
            ProfileIdentity, ProxyGroup, ProxyGroupMember, ProxyGroupMembership, ProxyGroupMode,
            ProxyGroupOrigin,
        };
        ProxyGroup {
            id: "pg1".into(),
            name: "Group".into(),
            engine: CoreEngine::Xray,
            origin: ProxyGroupOrigin::User,
            mode: ProxyGroupMode::Manual,
            membership: ProxyGroupMembership::Explicit,
            members: vec![ProxyGroupMember {
                key: "k1".into(),
                profile_id: Some(profile.meta().id.clone()),
                identity: ProfileIdentity::from_profile(profile),
                source_tag: None,
                withdrawn: false,
                source_sub_id: None,
                preserved: false,
            }],
            selected_member_key: Some("k1".into()),
            probe_url: None,
            probe_interval_secs: None,
        }
    }

    /// A result measured before a same-id edit must not be published: the
    /// post-probe validation re-reads the current snapshot and refuses it.
    #[tokio::test]
    async fn a_post_probe_edit_of_the_same_profile_is_a_stale_scope() {
        let (p, _d) = TestPlatform::new();
        let prof = vless_at(443);
        let id = prof.meta().id.clone();
        let mut state = default_app_state();
        state.profiles = vec![prof.clone()];
        state.proxy_groups = vec![group_naming(&prof)];
        let lock = crate::state::StateWriteLock::new();
        {
            let write = lock.lock().await;
            crate::state::write_app_state(&p, &state, &write)
                .await
                .unwrap();
        }
        let revision = crate::state::try_read_state_snapshot(&p)
            .await
            .unwrap()
            .unwrap()
            .revision;
        let scope = crate::commands::DiagnosticScopeInput {
            group_id: "pg1".into(),
            expected_revision: revision,
        };
        // Valid before the edit.
        crate::commands::validate_diagnostic_scope(&p, &scope, &id)
            .await
            .unwrap();

        // A same-id edit commits while the probe runs.
        state.profiles[0].meta_mut().remarks = "edited".into();
        {
            let write = lock.lock().await;
            crate::state::write_app_state(&p, &state, &write)
                .await
                .unwrap();
        }

        let err = crate::commands::validate_diagnostic_scope(&p, &scope, &id)
            .await
            .unwrap_err();
        assert_eq!(
            err.code,
            crate::commands::CommandErrorCode::RevisionConflict,
            "{err}"
        );
        // A refused publication writes no failure note over an earlier log.
        for kind in [TestKind::RealPing, TestKind::Speed] {
            p.write_test_log(&id, kind, "previous failure\n").await;
            note_failure_unless_stale(&p, &id, kind, &Err(err.clone())).await;
            assert_eq!(read_test_log(&p, &id, kind).await, "previous failure\n");
        }
    }

    /// Entry-point regression: the TCP probe pauses after its preflight, a
    /// same-ID edit commits, and the finished probe refuses its own result.
    #[tokio::test]
    async fn a_post_probe_revision_change_refuses_the_tcp_result() {
        let (p, _d) = TestPlatform::new();
        let prof = vless_at(443);
        let id = prof.meta().id.clone();
        let mut state = default_app_state();
        state.profiles = vec![prof.clone()];
        state.proxy_groups = vec![group_naming(&prof)];
        let lock = crate::state::StateWriteLock::new();
        {
            let write = lock.lock().await;
            crate::state::write_app_state(&p, &state, &write)
                .await
                .unwrap();
        }
        let revision = crate::state::try_read_state_snapshot(&p)
            .await
            .unwrap()
            .unwrap()
            .revision;
        let scope = crate::commands::DiagnosticScopeInput {
            group_id: "pg1".into(),
            expected_revision: revision,
        };

        p.block_tcp_ping();
        let run = run_ping_scoped(&p, &lock, &id, Some(&scope));
        tokio::pin!(run);
        tokio::time::timeout(Duration::from_secs(2), async {
            tokio::select! {
                _ = p.tcp_ping_entered() => {}
                r = &mut run => panic!("finished before the probe: {r:?}"),
            }
        })
        .await
        .unwrap();
        // The probe is measuring the old configuration; edit the same profile.
        {
            let write = lock.lock().await;
            state.profiles[0].meta_mut().remarks = "edited".into();
            crate::state::write_app_state(&p, &state, &write)
                .await
                .unwrap();
        }
        p.release_tcp_ping();

        let err = run.await.unwrap_err();
        assert_eq!(
            err.code,
            crate::commands::CommandErrorCode::RevisionConflict,
            "{err}"
        );
    }

    /// A probe queued behind other probes starts only after it holds a permit,
    /// and the closure it runs is where the snapshot is reloaded and checked.
    #[tokio::test]
    async fn a_probe_waits_for_its_permit_before_running() {
        let permits = Arc::new(Semaphore::new(1));
        let held = permits.clone().acquire_owned().await.unwrap();
        let ran = std::sync::atomic::AtomicBool::new(false);
        let run = with_probe_permit(permits.clone(), || async {
            ran.store(true, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        });
        tokio::pin!(run);

        assert!(
            tokio::time::timeout(Duration::from_millis(20), &mut run)
                .await
                .is_err()
        );
        assert!(!ran.load(std::sync::atomic::Ordering::SeqCst));

        drop(held);
        run.await.unwrap();
        assert!(ran.load(std::sync::atomic::Ordering::SeqCst));
    }

    /// A probe that is queued on its permit revalidates afterwards: a conflict
    /// there is a rejected run and must leave the previous retained log alone.
    #[tokio::test]
    async fn a_post_permit_scope_conflict_keeps_the_previous_real_ping_log() {
        use kasumi_core::proxy_group::{
            ProfileIdentity, ProxyGroup, ProxyGroupMember, ProxyGroupMembership, ProxyGroupMode,
            ProxyGroupOrigin,
        };
        let (p, _d) = TestPlatform::new();
        let prof = vless_at(443);
        let id = prof.meta().id.clone();
        let mut state = default_app_state();
        state.profiles = vec![prof.clone()];
        state.proxy_groups = vec![ProxyGroup {
            id: "pg1".into(),
            name: "Group".into(),
            engine: CoreEngine::Xray,
            origin: ProxyGroupOrigin::User,
            mode: ProxyGroupMode::Manual,
            membership: ProxyGroupMembership::Explicit,
            members: vec![ProxyGroupMember {
                key: "k1".into(),
                profile_id: Some(id.clone()),
                identity: ProfileIdentity::from_profile(&prof),
                source_tag: None,
                withdrawn: false,
                source_sub_id: None,
                preserved: false,
            }],
            selected_member_key: Some("k1".into()),
            probe_url: None,
            probe_interval_secs: None,
        }];
        let lock = crate::state::StateWriteLock::new();
        let write = lock.lock().await;
        crate::state::write_app_state(&p, &state, &write)
            .await
            .unwrap();
        drop(write);
        let revision = crate::state::try_read_state_snapshot(&p)
            .await
            .unwrap()
            .unwrap()
            .revision;
        let scope = crate::commands::DiagnosticScopeInput {
            group_id: "pg1".into(),
            expected_revision: revision,
        };
        // First validation passes, then the probe queues on its permit.
        let first = load_for_attempt(&p, &lock, &id, Some(&scope), TestKind::RealPing)
            .await
            .unwrap();
        let permits = Arc::new(Semaphore::new(1));
        let held = permits.clone().acquire_owned().await.unwrap();
        let write = lock.lock().await;
        state.proxy_groups[0].members.clear();
        crate::state::write_app_state(&p, &state, &write)
            .await
            .unwrap();
        drop(write);
        p.write_test_log(&id, TestKind::RealPing, "previous failure\n")
            .await;

        let run = run_real_ping_with_permits(&p, &lock, &id, Some(&scope), first, permits);
        tokio::pin!(run);
        assert!(
            tokio::time::timeout(Duration::from_millis(20), &mut run)
                .await
                .is_err()
        );
        drop(held);
        let err = run.await.unwrap_err();

        assert_eq!(
            err.code,
            crate::commands::CommandErrorCode::RevisionConflict,
            "{err}"
        );
        assert_eq!(
            read_test_log(&p, &id, TestKind::RealPing).await,
            "previous failure\n"
        );
    }

    /// A conflict leaves the retained log alone for both core-backed kinds; an
    /// ordinary probe failure still records its reason.
    #[tokio::test]
    async fn a_stale_scope_never_writes_a_failure_note() {
        let (p, _d) = TestPlatform::new();
        p.write_test_log("p1", TestKind::Speed, "previous failure\n")
            .await;
        let stale: Result<Option<i64>, CommandError> = Err(CommandError::revision_conflict(1, 2));
        note_failure_unless_stale(&p, "p1", TestKind::Speed, &stale).await;
        assert_eq!(
            read_test_log(&p, "p1", TestKind::Speed).await,
            "previous failure\n"
        );

        let failed: Result<Option<i64>, CommandError> = Err(err("boom"));
        p.remove_test_log("p1", TestKind::Speed).await;
        note_failure_unless_stale(&p, "p1", TestKind::Speed, &failed).await;
        assert!(
            read_test_log(&p, "p1", TestKind::Speed)
                .await
                .contains("boom")
        );
    }

    /// A test core must never depend on the geo rule-sets only a service start
    /// generates: with a geo-heavy route configured and no `.dat` on disk at all,
    /// the probe config names no rule-set and still sends everything to the node.
    #[tokio::test]
    async fn test_config_ignores_route_rules_so_it_needs_no_rule_sets() {
        let (p, _d) = TestPlatform::new();
        let prof = sample_vless();
        let loaded = loaded_with(&prof, state_with_geo_rules());
        let srs_dir = p.paths().srs_dir.to_string_lossy().into_owned();

        let cfg = build_test_config(&p, CoreEngine::SingBox, &loaded, TEST_PORT_BASE, &srs_dir)
            .await
            .expect("a probe needs no geo data");

        let value: serde_json::Value = serde_json::from_str(&cfg.text).unwrap();
        assert!(value.pointer("/route/rule_set").is_none(), "{}", cfg.text);
        assert_eq!(value["route"]["final"], "proxy");
        assert!(
            crate::lifecycle::referenced_srs(&cfg.text).is_empty(),
            "{}",
            cfg.text
        );
    }

    /// Whatever a probe config still names (xray's fake-DNS server pins
    /// `geoip:!private` regardless of rules) is reported up front instead of
    /// surfacing later as a core that "did not start".
    #[tokio::test]
    async fn test_config_reports_geo_data_it_still_needs() {
        let (p, _d) = TestPlatform::new();
        let prof = sample_vless();
        let mut state = default_app_state();
        state.settings.fake_dns = true;
        let loaded = loaded_with(&prof, state);
        let srs_dir = p.paths().srs_dir.to_string_lossy().into_owned();

        let err = build_test_config(&p, CoreEngine::Xray, &loaded, TEST_PORT_BASE, &srs_dir)
            .await
            .unwrap_err();
        assert!(err.contains("geoip.dat"), "{err}");

        tokio::fs::write(p.paths().dat_dir.join("geoip.dat"), b"geo")
            .await
            .unwrap();
        assert!(
            build_test_config(&p, CoreEngine::Xray, &loaded, TEST_PORT_BASE, &srs_dir)
                .await
                .is_ok()
        );
    }

    /// Custom mode's raw routing JSON is the user's own rules: a probe left them in and
    /// a `direct` rule could make it measure the LAN instead of the node.
    #[tokio::test]
    async fn test_config_ignores_custom_routing_too() {
        let (p, _d) = TestPlatform::new();
        let prof = sample_vless();
        let mut state = default_app_state();
        state.settings.routing_mode = RoutingMode::Custom;
        state.settings.custom_routing =
            Some(r#"[{"type":"field","domain":["geosite:cn"],"outboundTag":"direct"}]"#.into());
        let loaded = loaded_with(&prof, state);
        let srs_dir = p.paths().srs_dir.to_string_lossy().into_owned();

        let cfg = build_test_config(&p, CoreEngine::Xray, &loaded, TEST_PORT_BASE, &srs_dir)
            .await
            .expect("custom routing needs no geo data in a probe");

        assert!(!cfg.text.contains("geosite"), "{}", cfg.text);
        // Everything the probe dials still leaves for the node.
        let value: serde_json::Value = serde_json::from_str(&cfg.text).unwrap();
        let rules = value["routing"]["rules"].as_array().unwrap();
        assert_eq!(rules.last().unwrap()["outboundTag"], "proxy");
    }

    fn custom_profile(origin: &str, raw: serde_json::Value) -> Profile {
        serde_json::from_value(serde_json::json!({
            "protocol": "custom",
            "meta": { "id": "c", "remarks": "C", "groupId": "g-main" },
            "raw": raw.to_string(),
            "origin": origin,
        }))
        .unwrap()
    }

    fn provider_server(tag: &str, host: &str) -> serde_json::Value {
        serde_json::json!({
            "tag": tag, "protocol": "vless",
            "settings": { "vnext": [{ "address": host, "port": 443,
                "users": [{ "id": "11111111-1111-1111-1111-111111111111", "encryption": "none" }] }] },
            "streamSettings": { "network": "tcp", "security": "tls" },
        })
    }

    /// A provider config whose first outbound is a decoy nothing routes to: its
    /// routing sends every connection to a balancer. The rules it keeps also name
    /// geo data, which a probe must never need.
    fn provider_balancer_raw() -> serde_json::Value {
        serde_json::json!({
            "inbounds": [{ "tag": "in" }],
            "outbounds": [
                provider_server("proxy", "decoy.example"),
                provider_server("main", "main.example"),
                provider_server("main-2", "main2.example"),
                { "tag": "direct", "protocol": "freedom" },
            ],
            "routing": {
                "balancers": [{ "tag": "balancer-main", "selector": ["main"] }],
                "rules": [
                    { "type": "field", "domain": ["geosite:ru"], "outboundTag": "direct" },
                    { "type": "field", "inboundTag": ["in"], "network": "tcp,udp", "balancerTag": "balancer-main" },
                ],
            },
        })
    }

    /// A provider profile's rows measure the path its own routing takes, not its
    /// first outbound: a decoy there would report `None` forever.
    #[tokio::test]
    async fn test_config_of_a_provider_measures_its_routed_balancer() {
        let (p, _d) = TestPlatform::new();
        let prof = custom_profile("provider", provider_balancer_raw());
        let loaded = loaded_with(&prof, default_app_state());
        let srs_dir = p.paths().srs_dir.to_string_lossy().into_owned();

        let cfg = build_test_config(&p, CoreEngine::Xray, &loaded, TEST_PORT_BASE, &srs_dir)
            .await
            .expect("a provider probe builds");
        let value: serde_json::Value = serde_json::from_str(&cfg.text).unwrap();
        let balancer = &value["routing"]["balancers"][0];
        let members: Vec<&str> = balancer["selector"]
            .as_array()
            .unwrap()
            .iter()
            .map(|member| member.as_str().unwrap())
            .collect();
        assert_eq!(members.len(), 2);
        assert_eq!(
            cfg.measured,
            format!(
                "measured path: balancer {} ({})",
                balancer["tag"].as_str().unwrap(),
                members.join(", ")
            )
        );
        for member in members {
            let outbound = value["outbounds"]
                .as_array()
                .unwrap()
                .iter()
                .find(|outbound| outbound["tag"].as_str() == Some(member))
                .unwrap();
            assert!(matches!(
                outbound["settings"]["vnext"][0]["address"].as_str(),
                Some("main.example" | "main2.example")
            ));
        }
        // The public alias belongs to Kasumi; every provider outbound remains isolated.
        assert_eq!(
            value["outbounds"][0],
            serde_json::json!({
                "tag": "proxy", "protocol": "loopback",
                "settings": { "inboundTag": "proxy-select" },
            })
        );
        assert!(cfg.text.contains("decoy.example"));
        let rules = value["routing"]["rules"].as_array().unwrap();
        assert_eq!(rules[0]["inboundTag"][0], "force-in");
        assert_eq!(rules[0]["outboundTag"], "proxy");
    }

    /// A probe core must not need geo data a device has not downloaded, whatever
    /// rules a provider config carries: they never run in a probe.
    #[tokio::test]
    async fn test_config_of_a_provider_needs_no_geo_data() {
        let (p, _d) = TestPlatform::new();
        let prof = custom_profile("provider", provider_balancer_raw());
        let loaded = loaded_with(&prof, default_app_state());
        let srs_dir = p.paths().srs_dir.to_string_lossy().into_owned();

        let cfg = build_test_config(&p, CoreEngine::Xray, &loaded, TEST_PORT_BASE, &srs_dir)
            .await
            .expect("a provider probe needs no geo data");
        assert!(!cfg.text.contains("geosite"), "{}", cfg.text);
    }

    /// A user's own config has no Kasumi inbounds to probe through, so a probe
    /// runs the sanitised view of it: its own listeners stay out, and the port it
    /// answers on is Kasumi's leased one.
    #[tokio::test]
    async fn test_config_of_a_user_custom_binds_the_leased_port() {
        let (p, _d) = TestPlatform::new();
        let raw = serde_json::json!({
            "inbounds": [{ "tag": "in", "protocol": "socks", "listen": "0.0.0.0", "port": 10808 }],
            "outbounds": [
                provider_server("proxy", "srv.example"),
                { "tag": "direct", "protocol": "freedom" },
            ],
        });
        let prof = custom_profile("user", raw);
        let loaded = loaded_with(&prof, default_app_state());
        let srs_dir = p.paths().srs_dir.to_string_lossy().into_owned();

        let cfg = build_test_config(&p, CoreEngine::Xray, &loaded, TEST_PORT_BASE, &srs_dir)
            .await
            .expect("a user config is probed through its sanitised view");
        let value: serde_json::Value = serde_json::from_str(&cfg.text).unwrap();
        let inbound = |tag: &str| {
            value["inbounds"]
                .as_array()
                .unwrap()
                .iter()
                .find(|i| i["tag"] == tag)
                .unwrap()
                .clone()
        };
        assert_eq!(inbound("socks-in")["port"], TEST_PORT_BASE);
        assert_eq!(inbound("http-in")["port"], TEST_PORT_BASE + 1);
        assert_eq!(
            inbound("force-in")["port"],
            kasumi_core::state::force_socks_port(TEST_PORT_BASE, TEST_PORT_BASE + 1)
        );
        assert!(!cfg.text.contains("10808"), "{}", cfg.text);
        assert_eq!(cfg.measured, "measured path: outbound proxy");
    }

    /// The scope check at the command boundary is only an optimization: the
    /// probe re-checks the exact snapshot it loads. A writer that removes the
    /// member between the two must stop it before a test core is built.
    #[tokio::test]
    async fn a_scope_removed_after_the_command_check_never_starts_a_test_core() {
        use kasumi_core::proxy_group::{
            ProfileIdentity, ProxyGroup, ProxyGroupMember, ProxyGroupMembership, ProxyGroupMode,
            ProxyGroupOrigin,
        };
        let (p, _d) = TestPlatform::new();
        let prof = vless_at(443);
        let id = prof.meta().id.clone();
        let mut state = default_app_state();
        state.profiles = vec![prof.clone()];
        state.proxy_groups = vec![ProxyGroup {
            id: "pg1".into(),
            name: "Group".into(),
            engine: CoreEngine::Xray,
            origin: ProxyGroupOrigin::User,
            mode: ProxyGroupMode::Manual,
            membership: ProxyGroupMembership::Explicit,
            members: vec![ProxyGroupMember {
                key: "k1".into(),
                profile_id: Some(id.clone()),
                identity: ProfileIdentity::from_profile(&prof),
                source_tag: None,
                withdrawn: false,
                source_sub_id: None,
                preserved: false,
            }],
            selected_member_key: Some("k1".into()),
            probe_url: None,
            probe_interval_secs: None,
        }];

        let lock = crate::state::StateWriteLock::new();
        let write = lock.lock().await;
        crate::state::write_app_state(&p, &state, &write)
            .await
            .unwrap();
        let revision = crate::state::try_read_state_snapshot(&p)
            .await
            .unwrap()
            .unwrap()
            .revision;
        // The writer removes the member while the profile itself stays.
        state.proxy_groups[0].members.clear();
        crate::state::write_app_state(&p, &state, &write)
            .await
            .unwrap();
        drop(write);

        let scope = crate::commands::DiagnosticScopeInput {
            group_id: "pg1".into(),
            expected_revision: revision,
        };
        p.write_test_log(&id, TestKind::RealPing, "previous failure\n")
            .await;
        let err = run_real_ping_scoped(&p, &crate::state::StateWriteLock::new(), &id, Some(&scope))
            .await
            .unwrap_err();

        assert_eq!(
            err.code,
            crate::commands::CommandErrorCode::RevisionConflict,
            "{err}"
        );
        assert!(p.tuned().is_empty(), "no test core may be built");
        // A rejected run is side-effect-free: the earlier log stays untouched.
        assert_eq!(
            read_test_log(&p, &id, TestKind::RealPing).await,
            "previous failure\n"
        );
    }

    /// A member profile deleted from state after the scope was captured is a
    /// stale snapshot (typed conflict), not a terminal probe failure, for every
    /// probe kind.
    #[tokio::test]
    async fn a_deleted_member_is_a_stale_scope_for_every_probe_kind() {
        use kasumi_core::proxy_group::{
            ProfileIdentity, ProxyGroup, ProxyGroupMember, ProxyGroupMembership, ProxyGroupMode,
            ProxyGroupOrigin,
        };
        let (p, _d) = TestPlatform::new();
        let prof = vless_at(443);
        let id = prof.meta().id.clone();
        let group = ProxyGroup {
            id: "pg1".into(),
            name: "Group".into(),
            engine: CoreEngine::Xray,
            origin: ProxyGroupOrigin::User,
            mode: ProxyGroupMode::Manual,
            membership: ProxyGroupMembership::Explicit,
            members: vec![ProxyGroupMember {
                key: "k1".into(),
                profile_id: Some(id.clone()),
                identity: ProfileIdentity::from_profile(&prof),
                source_tag: None,
                withdrawn: false,
                source_sub_id: None,
                preserved: false,
            }],
            selected_member_key: Some("k1".into()),
            probe_url: None,
            probe_interval_secs: None,
        };
        let mut state = default_app_state();
        state.profiles = vec![prof];
        state.proxy_groups = vec![group];
        let lock = crate::state::StateWriteLock::new();
        let write = lock.lock().await;
        crate::state::write_app_state(&p, &state, &write)
            .await
            .unwrap();
        // The profile is gone, the member entry stays.
        state.profiles.clear();
        crate::state::write_app_state(&p, &state, &write)
            .await
            .unwrap();
        let revision = crate::state::try_read_state_snapshot(&p)
            .await
            .unwrap()
            .unwrap()
            .revision;
        drop(write);

        let scope = crate::commands::DiagnosticScopeInput {
            group_id: "pg1".into(),
            expected_revision: revision,
        };
        let state_write = crate::state::StateWriteLock::new();
        let ping = run_ping_scoped(&p, &state_write, &id, Some(&scope))
            .await
            .unwrap_err();
        let real = run_real_ping_scoped(&p, &state_write, &id, Some(&scope))
            .await
            .unwrap_err();
        let speed = run_speed_test_scoped(&p, &state_write, &id, Some(&scope))
            .await
            .unwrap_err();
        for (name, err) in [("ping", ping), ("real", real), ("speed", speed)] {
            assert_eq!(
                err.code,
                crate::commands::CommandErrorCode::RevisionConflict,
                "{name}: {err}"
            );
        }
    }

    /// Without a scope, an ordinary load failure keeps the old contract: the
    /// attempt's retained log says why it failed.
    #[tokio::test]
    async fn an_ordinary_missing_profile_still_records_its_failure_log() {
        let (p, _d) = TestPlatform::new();
        write_json_atomic(&p, &p.paths().app_state, &default_app_state())
            .await
            .unwrap();
        write_json_atomic(&p, &p.paths().profiles, &Vec::<Profile>::new())
            .await
            .unwrap();
        let state_write = crate::state::StateWriteLock::new();

        let err = run_real_ping(&p, &state_write, "missing")
            .await
            .unwrap_err();
        assert!(err.message.contains("profile not found"), "{err}");
        let log = read_test_log(&p, "missing", TestKind::RealPing).await;
        assert!(log.contains("profile not found"), "{log}");

        let err = run_speed_test(&p, &state_write, "missing")
            .await
            .unwrap_err();
        assert!(err.message.contains("profile not found"), "{err}");
        let log = read_test_log(&p, "missing", TestKind::Speed).await;
        assert!(log.contains("profile not found"), "{log}");
    }

    /// A config the sanitiser refuses cannot be probed, and says so instead of
    /// leaving the row on a silent `None`.
    #[tokio::test]
    async fn a_user_custom_that_cannot_be_sanitised_says_why() {
        let (p, _d) = TestPlatform::new();
        let prof = custom_profile(
            "user",
            serde_json::json!({ "outbounds": [{ "tag": "direct", "protocol": "freedom" }] }),
        );
        let loaded = loaded_with(&prof, default_app_state());
        let srs_dir = p.paths().srs_dir.to_string_lossy().into_owned();

        let err = build_test_config(&p, CoreEngine::Xray, &loaded, TEST_PORT_BASE, &srs_dir)
            .await
            .unwrap_err();
        assert_eq!(err, "cannot be tested: no proxy outbound");
    }

    /// The row's `-1` opens the retained test log, so a failure raised before any
    /// core ran has to leave its reason there instead of an empty sheet.
    #[tokio::test]
    async fn a_test_that_fails_before_its_core_starts_records_why() {
        let (p, _d) = TestPlatform::new();
        let prof = vless_at(443);
        let id = prof.meta().id.clone();
        write_json_atomic(&p, &p.paths().app_state, &default_app_state())
            .await
            .unwrap();
        write_json_atomic(&p, &p.paths().profiles, &vec![prof])
            .await
            .unwrap();

        assert!(
            run_real_ping(&p, &crate::state::StateWriteLock::new(), &id)
                .await
                .is_err()
        );
        let log = read_test_log(&p, &id, TestKind::RealPing).await;
        assert!(log.contains("test core binary missing"), "{log}");

        // A log from an earlier failure must not outlive this one's reason.
        p.write_test_log(&id, TestKind::RealPing, "boom: an older failure\n")
            .await;
        assert!(
            run_real_ping(&p, &crate::state::StateWriteLock::new(), &id)
                .await
                .is_err()
        );
        let log = read_test_log(&p, &id, TestKind::RealPing).await;
        assert!(log.contains("test core binary missing"), "{log}");
        assert!(!log.contains("older failure"), "{log}");
    }

    /// One slot per row: overlapping attempts for the same profile and kind queue up
    /// instead of dropping the log the other one is about to write.
    #[tokio::test]
    async fn attempts_sharing_a_row_take_turns_in_its_log_slot() {
        let first = attempt_lock(Path::new("/data/test-last-realping-a.log"));
        let same = attempt_lock(Path::new("/data/test-last-realping-a.log"));
        let other = attempt_lock(Path::new("/data/test-last-speed-a.log"));
        assert!(Arc::ptr_eq(&first, &same));
        assert!(!Arc::ptr_eq(&first, &other));

        let held = first.lock().await;
        assert!(same.try_lock().is_err(), "the second attempt has to wait");
        drop(held);
        assert!(same.try_lock().is_ok());
        assert!(other.try_lock().is_ok(), "another row is a different slot");
    }

    #[test]
    fn safe_id_folds_unsafe_chars() {
        assert_eq!(safe_id("ab-12_3.x"), "ab-12_3.x");
        assert_eq!(safe_id("a/b c:d"), "a_b_c_d");
    }

    #[tokio::test]
    async fn orphan_sweep_removes_stale_logs_and_keeps_live_ones() {
        let (p, _d) = TestPlatform::new();
        let mut live = crate::testutil::sample_vless();
        live.meta_mut().id = "live/1".into();
        let mut state = kasumi_core::state::default_app_state();
        state.profiles = vec![live];
        let dir = p.paths().data_dir.clone();
        let kept = [
            "test-last-realping-live_1.log",
            "test-last-speed-live_1.log",
            "app.log",
            "test-last-notakind-gone.log",
        ];
        let gone = ["test-last-realping-gone.log", "test-last-speed-x-y.log"];
        for n in kept.iter().chain(&gone) {
            std::fs::write(dir.join(n), "x").unwrap();
        }
        sweep_orphan_test_logs(&p, &state).await;
        for n in kept {
            assert!(dir.join(n).exists(), "{n}");
        }
        for n in gone {
            assert!(!dir.join(n).exists(), "{n}");
        }
    }

    #[tokio::test]
    async fn read_test_log_roundtrips_and_is_per_kind() {
        let (p, _d) = TestPlatform::new();
        // Absent → empty.
        assert_eq!(read_test_log(&p, "p1", TestKind::RealPing).await, "");
        assert_eq!(p.read_test_log("p1", TestKind::RealPing).await, "");
        // A retained real-ping log reads back; the speed slot stays independent.
        p.write_test_log("p1", TestKind::RealPing, "boom: bad config\n")
            .await;
        assert_eq!(
            read_test_log(&p, "p1", TestKind::RealPing).await,
            "boom: bad config\n"
        );
        assert_eq!(
            p.read_test_log("p1", TestKind::RealPing).await,
            "boom: bad config\n"
        );
        assert_eq!(read_test_log(&p, "p1", TestKind::Speed).await, "");
    }

    #[tokio::test]
    async fn note_test_failure_fills_empty_log_but_preserves_content() {
        let (p, _d) = TestPlatform::new();
        p.write_test_log("silent", TestKind::RealPing, "  \n").await;
        p.note_test_failure("silent", TestKind::RealPing, "test core did not start")
            .await;
        assert_eq!(
            p.read_test_log("silent", TestKind::RealPing).await,
            "test core did not start\n"
        );

        p.write_test_log(
            "fatal",
            TestKind::RealPing,
            "FATAL create service: no such file\n",
        )
        .await;
        p.note_test_failure("fatal", TestKind::RealPing, "test core did not start")
            .await;
        assert_eq!(
            p.read_test_log("fatal", TestKind::RealPing).await,
            "FATAL create service: no such file\n"
        );
    }

    #[tokio::test]
    async fn test_config_forces_loopback_and_noauth_for_both_engines() {
        let (p, _d) = TestPlatform::new();
        let mut state = default_app_state();
        state.settings.allow_non_localhost = true;
        state.settings.socks_username = Some("alice".into());
        state.settings.socks_password = Some("s3cret".into());
        let srs_dir = p.paths().srs_dir.to_string_lossy().into_owned();

        let xray_prof = sample_vless();
        let xray_loaded = loaded_with(&xray_prof, state.clone());
        let xray_cfg =
            build_test_config(&p, CoreEngine::Xray, &xray_loaded, TEST_PORT_BASE, &srs_dir)
                .await
                .unwrap();
        let xray_val: serde_json::Value = serde_json::from_str(&xray_cfg.text).unwrap();
        let xray_inbounds = xray_val["inbounds"].as_array().unwrap();
        assert_eq!(xray_inbounds.len(), 3);
        for inbound in xray_inbounds {
            assert_eq!(inbound["listen"], "127.0.0.1", "{inbound}");
            assert!(inbound["settings"].get("accounts").is_none(), "{inbound}");
            if inbound["protocol"] == "socks" {
                assert_eq!(inbound["settings"]["auth"], "noauth", "{inbound}");
            }
        }

        let sb_prof =
            kasumi_core::share::parse_share_link("tuic://u:pw@t.ex:443?sni=t.ex", None).unwrap();
        let sb_loaded = loaded_with(&sb_prof, state);
        let sb_cfg = build_test_config(
            &p,
            CoreEngine::SingBox,
            &sb_loaded,
            TEST_PORT_BASE,
            &srs_dir,
        )
        .await
        .unwrap();
        let sb_val: serde_json::Value = serde_json::from_str(&sb_cfg.text).unwrap();
        let sb_inbounds = sb_val["inbounds"].as_array().unwrap();
        assert_eq!(sb_inbounds.len(), 2);
        for inbound in sb_inbounds {
            assert_eq!(inbound["listen"], "127.0.0.1", "{inbound}");
            assert!(inbound.get("users").is_none(), "{inbound}");
        }
    }

    #[tokio::test]
    async fn test_config_carries_no_proxy_group_control_surface() {
        let (p, _d) = TestPlatform::new();
        let state = default_app_state();
        let srs_dir = p.paths().srs_dir.to_string_lossy().into_owned();

        let xray_prof = sample_vless();
        let xray_cfg = build_test_config(
            &p,
            CoreEngine::Xray,
            &loaded_with(&xray_prof, state.clone()),
            TEST_PORT_BASE,
            &srs_dir,
        )
        .await
        .unwrap();
        let xray_val: serde_json::Value = serde_json::from_str(&xray_cfg.text).unwrap();
        assert!(xray_val.get("api").is_none(), "diagnostic xray config");
        assert!(
            !xray_cfg.text.contains("\"dokodemo-door\""),
            "no api inbound rides a diagnostic core"
        );

        let sb_prof =
            kasumi_core::share::parse_share_link("tuic://u:pw@t.ex:443?sni=t.ex", None).unwrap();
        let sb_cfg = build_test_config(
            &p,
            CoreEngine::SingBox,
            &loaded_with(&sb_prof, state),
            TEST_PORT_BASE,
            &srs_dir,
        )
        .await
        .unwrap();
        let sb_val: serde_json::Value = serde_json::from_str(&sb_cfg.text).unwrap();
        assert!(
            sb_val
                .get("experimental")
                .and_then(|e| e.get("clash_api"))
                .is_none(),
            "diagnostic sing-box config"
        );
    }

    #[cfg(unix)]
    fn is_nonempty_executable(path: &Path) -> bool {
        let Ok(meta) = std::fs::metadata(path) else {
            return false;
        };
        if !meta.is_file() || meta.len() == 0 {
            return false;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            meta.permissions().mode() & 0o111 != 0
        }
        #[cfg(not(unix))]
        {
            true
        }
    }

    #[cfg(unix)]
    fn find_staged_core(engine: CoreEngine) -> Option<PathBuf> {
        let (env_key, prefix) = match engine {
            CoreEngine::Xray => ("KASUMI_XRAY_BIN", "xray-"),
            CoreEngine::SingBox => ("KASUMI_SINGBOX_BIN", "sing-box-"),
        };
        if let Ok(p) = std::env::var(env_key)
            && !p.is_empty()
        {
            let path = PathBuf::from(&p);
            assert!(
                is_nonempty_executable(&path),
                "{env_key} is set to '{p}', but binary is missing or not executable"
            );
            return Some(path);
        }
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../src-tauri/binaries");
        let entries = std::fs::read_dir(dir).ok()?;
        let mut candidates: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|path| {
                let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                    return false;
                };
                if !name.starts_with(prefix) {
                    return false;
                }
                #[cfg(windows)]
                if !name.ends_with(".exe") {
                    return false;
                }
                #[cfg(not(windows))]
                if name.ends_with(".dll") || name.ends_with(".exe") {
                    return false;
                }
                is_nonempty_executable(path)
            })
            .collect();
        candidates.sort();
        let arch = std::env::consts::ARCH;
        candidates
            .iter()
            .find(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.contains(arch))
            })
            .cloned()
            .or_else(|| candidates.into_iter().next())
    }

    #[cfg(unix)]
    fn stage_core_binary(src: &Path, dst: &Path) {
        if let Some(parent) = dst.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        let _ = std::fs::remove_file(dst);
        #[cfg(unix)]
        std::os::unix::fs::symlink(src, dst).unwrap();
        #[cfg(not(unix))]
        std::fs::copy(src, dst).unwrap();
    }

    #[cfg(unix)]
    async fn spawn_socks5_upstream(target: std::net::SocketAddr) -> u16 {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut client, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut head = [0u8; 2];
                    if client.read_exact(&mut head).await.is_err() || head[0] != 0x05 {
                        return;
                    }
                    let mut methods = vec![0u8; head[1] as usize];
                    if client.read_exact(&mut methods).await.is_err() {
                        return;
                    }
                    if client.write_all(&[0x05, 0x00]).await.is_err() {
                        return;
                    }
                    let mut req = [0u8; 4];
                    if client.read_exact(&mut req).await.is_err()
                        || req[0] != 0x05
                        || req[1] != 0x01
                    {
                        return;
                    }
                    match req[3] {
                        0x01 => {
                            let mut addr = [0u8; 4];
                            if client.read_exact(&mut addr).await.is_err() {
                                return;
                            }
                        }
                        0x03 => {
                            let mut len = [0u8; 1];
                            if client.read_exact(&mut len).await.is_err() {
                                return;
                            }
                            let mut domain = vec![0u8; len[0] as usize];
                            if client.read_exact(&mut domain).await.is_err() {
                                return;
                            }
                        }
                        0x04 => {
                            let mut addr = [0u8; 16];
                            if client.read_exact(&mut addr).await.is_err() {
                                return;
                            }
                        }
                        _ => return,
                    }
                    let mut port_buf = [0u8; 2];
                    if client.read_exact(&mut port_buf).await.is_err() {
                        return;
                    }
                    let Ok(mut upstream) = tokio::net::TcpStream::connect(target).await else {
                        return;
                    };
                    if client
                        .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                        .await
                        .is_err()
                    {
                        return;
                    }
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                });
            }
        });
        port
    }

    #[cfg(target_os = "linux")]
    async fn assert_listening_loopback_only(port: u16) {
        let txt = tokio::fs::read_to_string("/proc/net/tcp").await.unwrap();
        let mut found = false;
        for line in txt.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() < 4 || cols[3] != "0A" {
                continue;
            }
            let Some((ip_hex, port_hex)) = cols[1].split_once(':') else {
                continue;
            };
            let Ok(bound_port) = u16::from_str_radix(port_hex, 16) else {
                continue;
            };
            if bound_port != port {
                continue;
            }
            let raw_ip = u32::from_str_radix(ip_hex, 16).unwrap();
            let ip = std::net::Ipv4Addr::from(raw_ip.to_ne_bytes());
            assert_eq!(
                ip,
                std::net::Ipv4Addr::LOCALHOST,
                "diagnostic listener on port {port} bound to {ip}"
            );
            found = true;
        }
        assert!(found, "expected listening socket on port {port}");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn real_core_diagnostic_completes_through_loopback_when_lan_enabled() {
        let (http_base, requests) =
            crate::testutil::serve(vec![crate::testutil::http_response(200, &[], b"ok")]).await;
        let http_port: u16 = http_base.rsplit(':').next().unwrap().parse().unwrap();
        let upstream_port =
            spawn_socks5_upstream(std::net::SocketAddr::from(([127, 0, 0, 1], http_port))).await;

        for engine in [CoreEngine::Xray, CoreEngine::SingBox] {
            let Some(bin) = find_staged_core(engine) else {
                eprintln!("skipping real-core diagnostic test for {engine:?}: binary not staged");
                continue;
            };
            let (p, _d) = TestPlatform::new();
            stage_core_binary(&bin, &p.core_path(engine));

            let mut prof = kasumi_core::share::parse_share_link(
                &format!("socks://127.0.0.1:{upstream_port}#LocalSocks"),
                None,
            )
            .unwrap();
            prof.meta_mut().core_type = Some(engine);
            let id = prof.meta().id.clone();

            let mut state = default_app_state();
            state.settings.allow_non_localhost = true;
            state.settings.socks_username = Some("alice".into());
            state.settings.socks_password = Some("s3cret".into());
            state.settings.delay_test_url = Some(format!("{http_base}/generate_204"));
            state.settings.speed_test_url = Some(format!("{http_base}/speed"));
            state.profiles = vec![prof.clone()];
            write_json_atomic(&p, &p.paths().app_state, &state)
                .await
                .unwrap();
            write_json_atomic(&p, &p.paths().profiles, &state.profiles)
                .await
                .unwrap();

            let before = requests.lock().unwrap().len();
            let ping = run_real_ping(&p, &crate::state::StateWriteLock::new(), &id).await;
            assert!(
                matches!(ping, Ok(Some(_))),
                "{engine:?} run_real_ping failed: {ping:?}"
            );
            assert_eq!(requests.lock().unwrap().len(), before + 1, "{engine:?}");

            let speed = run_speed_test(&p, &crate::state::StateWriteLock::new(), &id).await;
            assert!(
                matches!(speed, Ok(Some(bps)) if bps > 0),
                "{engine:?} run_speed_test failed: {speed:?}"
            );
            assert_eq!(requests.lock().unwrap().len(), before + 2, "{engine:?}");

            let lease = lease_ports(TEST_PORT_BASE, TEST_PORT_SPAN)
                .await
                .expect("a free test port range");
            let test_port = lease.base();
            let srs_dir = p.paths().srs_dir.to_string_lossy().into_owned();
            let loaded = loaded_with(&prof, state);
            let cfg = build_test_config(&p, engine, &loaded, test_port, &srs_dir)
                .await
                .unwrap();
            let socks_res = with_test_core(
                &p,
                engine,
                &cfg,
                test_port,
                || async {
                    #[cfg(target_os = "linux")]
                    {
                        assert_listening_loopback_only(test_port).await;
                        assert_listening_loopback_only(kasumi_core::state::force_socks_port(
                            test_port,
                            test_port + 1,
                        ))
                        .await;
                        if engine == CoreEngine::Xray {
                            assert_listening_loopback_only(test_port + 1).await;
                        }
                    }
                    fetch_url(
                        &format!("http://198.51.100.1:{http_port}/generate_204"),
                        FetchUrlOptions {
                            mode: FetchMode::Proxy,
                            proxy: Some(ProxyStatus {
                                running: true,
                                socks_port: test_port,
                                http_port: test_port + 1,
                                force_port: test_port,
                            }),
                            ..Default::default()
                        },
                    )
                    .await
                    .ok()
                    .map(|_| 1)
                },
                Duration::from_secs(10),
                None,
            )
            .await;
            assert_eq!(
                socks_res,
                Ok(Some(1)),
                "{engine:?} loopback socks-in probe failed"
            );
            assert_eq!(requests.lock().unwrap().len(), before + 3, "{engine:?}");
        }
    }
}
