//! Platform-neutral data-path lifecycle: build and write the active config, spawn
//! the core and tun2socks, keep sing-box's geo `.srs` rule-sets in step with their
//! `.dat` sources, inject random tun interface names, and verify the core stayed
//! up. A `Platform`'s `start_data_path` orchestrates these and wraps its own
//! OS-specific routing/tun/sysctl around them.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

use regex::Regex;
use serde::{Deserialize, Serialize};
use tokio::process::Child;

use kasumi_core::core_config::CoreConfig;
use kasumi_core::data_path_state::TunSlot;
use kasumi_core::enums::{CoreEngine, TunEngine};
use kasumi_core::hev_config::build_hev_config;
use kasumi_core::provider_graph::parse_duration_string;
use kasumi_core::proxy_group::{ActiveTarget, ProxyGroupMode};
use kasumi_core::singbox_config::{
    apply_singbox_manual_launch_selection, build_singbox_bridge_config,
};
use kasumi_core::tun::TunOptions;
use kasumi_core::tun2socks_config::build_tun2socks_config;

use crate::commands::{CommandError, build_config_for_target};
use crate::fs::{exists, read_text, remove_file, write_text};
use crate::fsjson::{ensure_private_dir, read_json, write_json_atomic, write_text_atomic};
use crate::group_control::{ControlSession, DEFAULT_HEALTH_MAX_AGE};
use crate::platform::{BackendPaths, Platform};
use crate::proc::{RunOpts, pid_matches_bin, run, spawn_logged};

use kasumi_log::{Area, ks_debug, ks_info, ks_warn};

/// Map a hex digit to a consonant so the interface name starts with a letter
/// (kernel rejects names beginning with a digit).
fn lead_letter(c: char) -> char {
    match c {
        '0' => 'q',
        '1' => 'w',
        '2' => 'e',
        '3' => 'r',
        '4' => 't',
        '5' => 'y',
        '6' => 'u',
        '7' => 'i',
        '8' => 'o',
        '9' => 'p',
        'a' => 's',
        'b' => 'd',
        'c' => 'f',
        'd' => 'g',
        'e' => 'h',
        _ => 'j',
    }
}

/// A random tun interface name: a leading letter + 8 hex chars.
pub fn random_tun_iface() -> String {
    let hex = uuid::Uuid::new_v4().simple().to_string();
    let lead = lead_letter(hex.chars().next().unwrap_or('f'));
    format!("{lead}{}", &hex[1..9])
}

/// Whether `name` has the shape [`random_tun_iface`] gives our tuns.
pub fn is_our_tun_iface(name: &str) -> bool {
    let mut chars = name.chars();
    let lead = chars.next();
    name.len() == 9
        && lead.is_some_and(|c| "0123456789abcdef".chars().any(|h| lead_letter(h) == c))
        && chars.all(|c| matches!(c, '0'..='9' | 'a'..='f'))
}

/// The `rule del …` arguments (after `ip [-6]`) for each rule in an `ip rule show`
/// listing that routes out of one of our tuns into a sing-box table. sing-box adds
/// such a rule for a tun's IPv6 address and removes it only on a clean exit, so a
/// killed one leaves it behind on a detached device. Rules on any other device or
/// table — the OS's own, another VPN's — are never matched.
pub fn orphaned_tun_rules(listing: &str) -> Vec<Vec<String>> {
    use kasumi_core::singbox_config::{SINGBOX_FORCE_TABLE, SINGBOX_MAIN_TABLE};
    listing
        .lines()
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            let pref = words.next()?.strip_suffix(':')?;
            pref.parse::<u32>().ok()?;
            let words: Vec<&str> = words.collect();
            let after = |key: &str| {
                let at = words.iter().position(|w| *w == key)?;
                words.get(at + 1).copied()
            };
            let oif = after("oif").filter(|d| is_our_tun_iface(d))?;
            let table = after("lookup")?;
            let ours = [SINGBOX_MAIN_TABLE, SINGBOX_FORCE_TABLE]
                .iter()
                .any(|t| t.to_string() == table);
            ours.then(|| {
                ["rule", "del", "pref", pref, "oif", oif, "lookup", table]
                    .map(str::to_owned)
                    .to_vec()
            })
        })
        .collect()
}

/// Non-secret metadata describing the currently launched data path so a
/// restarted daemon can identify the surviving core's target and group presence
/// without rebuilding an unrelated saved target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct LaunchMeta {
    pub target: ActiveTarget,
    pub engine: CoreEngine,
    pub has_groups: bool,
}

pub(crate) fn launch_meta_path(paths: &BackendPaths) -> PathBuf {
    paths.data_dir.join("launch-meta.json")
}

pub(crate) async fn write_launch_meta(paths: &BackendPaths, meta: &LaunchMeta) {
    if let Err(e) = write_json_atomic(&launch_meta_path(paths), meta).await {
        ks_warn!(Area::Lifecycle, "could not write launch metadata: {e}");
    }
}

pub(crate) async fn read_launch_meta(paths: &BackendPaths) -> Option<LaunchMeta> {
    read_json(&launch_meta_path(paths)).await
}

pub(crate) fn remove_launch_meta_sync(paths: &BackendPaths) {
    let _ = std::fs::remove_file(launch_meta_path(paths));
}

/// Inspect the on-disk launch config for `engine` to determine whether the
/// surviving core was launched with materialized proxy groups / control API.
/// Returns `None` when no launch document exists or cannot be parsed.
pub(crate) async fn launch_doc_has_groups(
    paths: &BackendPaths,
    engine: CoreEngine,
) -> Option<bool> {
    let cfg_path = match engine {
        CoreEngine::SingBox => &paths.singbox_config,
        CoreEngine::Xray => &paths.xray_config,
    };
    // Honor an explicit launch record: a daemon-launched core that recorded
    // `has_groups == false` is never group-bearing, even if its on-disk config
    // happens to contain an `api` object or Clash API/selector (user custom
    // configs).
    if let Some(meta) = read_launch_meta(paths).await
        && meta.engine == engine
    {
        return Some(meta.has_groups);
    }
    let doc: serde_json::Value = read_json(cfg_path).await?;
    let has_groups = match engine {
        CoreEngine::Xray => {
            doc.get("routing")
                .and_then(|r| r.get("balancers"))
                .and_then(|b| b.as_array())
                .is_some_and(|arr| {
                    arr.iter().any(|b| {
                        b.get("tag")
                            .and_then(|t| t.as_str())
                            .is_some_and(|t| t.starts_with("ks-group:"))
                    })
                })
                || doc
                    .get("api")
                    .and_then(|a| a.get("services"))
                    .and_then(|s| s.as_array())
                    .is_some_and(|arr| arr.iter().any(|v| v.as_str() == Some("HandlerService")))
                    && doc
                        .get("api")
                        .and_then(|a| a.get("tag"))
                        .and_then(|t| t.as_str())
                        == Some("api")
        }
        CoreEngine::SingBox => doc
            .get("outbounds")
            .and_then(|o| o.as_array())
            .is_some_and(|arr| {
                arr.iter().any(|ob| {
                    matches!(
                        ob.get("type").and_then(|t| t.as_str()),
                        Some("selector" | "urltest")
                    ) && ob
                        .get("tag")
                        .and_then(|t| t.as_str())
                        .is_some_and(|t| t.starts_with("ks-group:"))
                })
            }),
    };
    Some(has_groups)
}

/// Loopback control port reservation held until core launch.
#[derive(Debug)]
pub struct PortReservation {
    listener: Option<std::net::TcpListener>,
    pub port: u16,
}

impl PortReservation {
    pub fn allocate() -> std::io::Result<Self> {
        let mut held = Vec::new();
        for _ in 0..16 {
            let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
            let port = listener.local_addr()?.port();
            if !crate::net::is_port_leased(port) {
                return Ok(Self {
                    listener: Some(listener),
                    port,
                });
            }
            held.push(listener);
        }
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        let port = listener.local_addr()?.port();
        Ok(Self {
            listener: Some(listener),
            port,
        })
    }

    pub fn release(&mut self) {
        self.listener.take();
    }
}

/// Materialize the launch config from the deterministic semantic CoreConfig.
/// Adds loopback control API listeners (sing-box Clash API or Xray top-level api)
/// and narrows Xray manual balancer selectors to the initial member.
pub fn materialize_launch_config(
    semantic: &CoreConfig,
    port: u16,
    secret: Option<&str>,
) -> serde_json::Value {
    let mut launch = semantic.config.clone();
    match semantic.engine() {
        CoreEngine::SingBox => {
            let mut clash_api = serde_json::Map::new();
            clash_api.insert(
                "external_controller".to_string(),
                serde_json::json!(format!("127.0.0.1:{port}")),
            );
            if let Some(sec) = secret {
                clash_api.insert("secret".to_string(), serde_json::json!(sec));
            }
            let mut exp = launch
                .get("experimental")
                .and_then(|v| v.as_object())
                .cloned()
                .unwrap_or_default();
            exp.insert(
                "clash_api".to_string(),
                serde_json::Value::Object(clash_api),
            );
            launch["experimental"] = serde_json::Value::Object(exp);
            apply_singbox_manual_launch_selection(&mut launch, &semantic.groups);
        }
        CoreEngine::Xray => {
            let mut services = vec!["RoutingService".to_string()];
            if semantic
                .groups
                .values()
                .any(|g| g.mode == ProxyGroupMode::AutoLatency)
            {
                services.push("ObservatoryService".to_string());
            }
            launch["api"] = serde_json::json!({
                "tag": "ks-api",
                "listen": format!("127.0.0.1:{port}"),
                "services": services,
            });

            // Narrow each manual balancer's selector in the launch config to [initial_member tag]
            if let Some(balancers) = launch
                .get_mut("routing")
                .and_then(|r| r.get_mut("balancers"))
                .and_then(|b| b.as_array_mut())
            {
                for balancer in balancers {
                    if let Some(tag) = balancer.get("tag").and_then(|t| t.as_str())
                        && let Some(grp) = semantic.groups.values().find(|g| g.tag == tag)
                        && grp.mode == ProxyGroupMode::Manual
                        && let Some(init) = grp.initial_member()
                    {
                        balancer["selector"] = serde_json::json!(vec![init.tag.clone()]);
                    }
                }
            }
        }
    }
    launch
}

/// The result of resolving and writing a launch config.
#[derive(Debug)]
pub struct ResolvedLaunch {
    pub semantic: CoreConfig,
    pub target: ActiveTarget,
    pub control_session: Option<ControlSession>,
    pub port_reservation: Option<PortReservation>,
}

impl ResolvedLaunch {
    pub fn profile_id(&self) -> String {
        self.target.profile_id().unwrap_or_default().to_string()
    }
}

/// Build the semantic config for `target` (else the active profile or proxy group),
/// allocate and materialize the launch config if proxy groups are present, write
/// the launch config to disk, and return `ResolvedLaunch`.
pub async fn resolve_and_write_config(
    platform: &dyn Platform,
    target: Option<&ActiveTarget>,
) -> Result<ResolvedLaunch, CommandError> {
    let paths = platform.paths();
    ensure_private_dir(&paths.data_dir)
        .await
        .map_err(|e| CommandError(e.to_string()))?;
    let state = crate::state::read_state_shell(&paths.app_state).await;
    let resolved_target = match target {
        Some(t) => t.clone(),
        None => state
            .as_ref()
            .and_then(|s| s.active_target.clone())
            .ok_or_else(|| CommandError("no active profile or proxy group to start".into()))?,
    };

    let built = build_config_for_target(platform, &resolved_target).await?;
    let engine = built.engine();
    let cfg_path = match engine {
        CoreEngine::SingBox => &paths.singbox_config,
        CoreEngine::Xray => &paths.xray_config,
    };

    let semantic_text =
        serde_json::to_string_pretty(&built.config).map_err(|e| CommandError(e.to_string()))?;
    validate_geo_assets(platform, engine, &semantic_text)?;

    // Control enabled ONLY when >= 1 materialized group exists; allocate the
    // loopback port as late as possible right before writing the launch config.
    let (launch_value, session, reservation) = if !built.groups.is_empty() {
        let mut max_probe_interval = state
            .as_ref()
            .map(|s| s.settings.group_probe_interval())
            .unwrap_or_else(|| Duration::from_secs(180));
        if let Some(st) = &state {
            for gid in built.groups.keys() {
                if let Some(pg) = st.proxy_groups.iter().find(|g| &g.id == gid)
                    && let Some(interval) = pg
                        .singbox_options
                        .as_ref()
                        .and_then(|o| o.interval.as_deref())
                        .and_then(parse_duration_string)
                {
                    max_probe_interval = max_probe_interval.max(interval);
                }
            }
        }
        let health_max_age = max_probe_interval
            .saturating_mul(3)
            .max(DEFAULT_HEALTH_MAX_AGE);

        let reservation = PortReservation::allocate()
            .map_err(|e| CommandError(format!("could not allocate loopback control port: {e}")))?;
        let port = reservation.port;
        let secret = if engine == CoreEngine::SingBox {
            Some(uuid::Uuid::new_v4().simple().to_string())
        } else {
            None
        };
        let launch = materialize_launch_config(&built, port, secret.as_deref());
        let session = ControlSession::with_health_max_age(
            port,
            secret,
            engine,
            built.groups.clone(),
            health_max_age,
        );
        (launch, Some(session), Some(reservation))
    } else {
        (built.config.clone(), None, None)
    };

    let cfg_text =
        serde_json::to_string_pretty(&launch_value).map_err(|e| CommandError(e.to_string()))?;
    write_text_atomic(cfg_path, &cfg_text)
        .await
        .map_err(|e| CommandError(e.to_string()))?;
    Ok(ResolvedLaunch {
        semantic: built,
        target: resolved_target,
        control_session: session,
        port_reservation: reservation,
    })
}

// ---------- geo assets (geodat2srs) ----------

/// The geo asset `.dat` basenames a built core config requires to run.
pub fn required_geo_assets(engine: CoreEngine, cfg_text: &str) -> HashSet<&'static str> {
    let mut needed = HashSet::new();
    match engine {
        CoreEngine::SingBox => {
            let srs = referenced_srs(cfg_text);
            for name in srs {
                if name.starts_with("geosite-") {
                    needed.insert("geosite.dat");
                } else if name.starts_with("geoip-") {
                    needed.insert("geoip.dat");
                }
            }
        }
        CoreEngine::Xray => {
            if cfg_text.contains("\"geosite:")
                || cfg_text.contains("\"ext:geosite.dat:")
                || cfg_text.contains("\"geosite.dat\"")
            {
                needed.insert("geosite.dat");
            }
            if cfg_text.contains("\"geoip:")
                || cfg_text.contains("\"!geoip:")
                || cfg_text.contains("\"ext:geoip.dat:")
                || cfg_text.contains("\"geoip.dat\"")
            {
                needed.insert("geoip.dat");
            }
        }
    }
    needed
}

/// Find which geo asset files required by the config are missing on the platform.
pub fn missing_geo_assets(
    platform: &dyn Platform,
    engine: CoreEngine,
    cfg_text: &str,
) -> Vec<String> {
    let needed = required_geo_assets(engine, cfg_text);
    if needed.is_empty() {
        return Vec::new();
    }
    let mut missing: Vec<String> = needed
        .into_iter()
        .filter(|filename| !platform.has_asset(filename))
        .map(str::to_owned)
        .collect();
    missing.sort();
    missing
}

/// Verify that every geo asset file required by the config is present on the platform.
pub fn validate_geo_assets(
    platform: &dyn Platform,
    engine: CoreEngine,
    cfg_text: &str,
) -> Result<(), CommandError> {
    let missing = missing_geo_assets(platform, engine, cfg_text);
    if missing.is_empty() {
        return Ok(());
    }
    Err(CommandError(format!(
        "missing required geo asset(s): {}",
        missing.join(", ")
    )))
}

/// Matches a `"path": "…/foo.srs"` value in a config.
fn srs_path_re() -> Regex {
    Regex::new(r#""path":\s*"([^"]*\.srs)""#).unwrap()
}

/// The `.srs` basenames a sing-box config references (e.g. `geosite-ru.srs`).
pub fn referenced_srs(cfg_text: &str) -> HashSet<String> {
    let re = srs_path_re();
    re.captures_iter(cfg_text)
        .filter_map(|c| c.get(1))
        .filter_map(|m| m.as_str().rsplit(['/', '\\']).next())
        .map(str::to_owned)
        .collect()
}

async fn list_srs(dir: &Path, prefix: &str) -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(mut rd) = tokio::fs::read_dir(dir).await {
        while let Ok(Some(e)) = rd.next_entry().await {
            let name = e.file_name().to_string_lossy().into_owned();
            if name.starts_with(prefix) && name.ends_with(".srs") {
                out.push(name);
            }
        }
    }
    out
}

/// `size-mtime` of `path`, or empty when it can't be stat'd.
async fn dat_fingerprint(path: &Path) -> String {
    let Ok(m) = tokio::fs::metadata(path).await else {
        return String::new();
    };
    let mtime = m
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!("{}-{}", m.len(), mtime)
}

/// Keep one geo kind's `.srs` in lock-step with its `.dat`, keeping only the
/// categories the active config references (geodat2srs emits 2000+; sing-box uses
/// a handful). Regenerate when the `.dat` changed or a needed `.srs` is missing;
/// purge when the `.dat` is gone. No-op without the bin.
pub async fn sync_geo_asset(
    kind: &str,
    dat_dir: &Path,
    srs_dir: &Path,
    geodat2srs_bin: &Path,
    needed: &HashSet<String>,
) {
    let dat = dat_dir.join(format!("{kind}.dat"));
    let prefix = format!("{kind}-");
    let stamp = srs_dir.join(format!(".{kind}.srs.stamp"));
    remove_file(srs_dir.join(format!(".{kind}.converted"))).await;

    let present = list_srs(srs_dir, &prefix).await;
    let mut want_with: Vec<&String> = needed.iter().filter(|n| n.starts_with(&prefix)).collect();
    want_with.sort();

    if !exists(&dat).await {
        if !present.is_empty() || exists(&stamp).await {
            for f in &present {
                remove_file(srs_dir.join(f)).await;
            }
            remove_file(&stamp).await;
        }
        return;
    }
    if !exists(geodat2srs_bin).await {
        return;
    }

    // Skip regen only when nothing changed AND every needed .srs is already here.
    let present_set: HashSet<&String> = present.iter().collect();
    let have_all = want_with.iter().all(|n| present_set.contains(*n));
    let fp = dat_fingerprint(&dat).await;
    let joined = want_with
        .iter()
        .map(|s| s.as_str())
        .collect::<Vec<_>>()
        .join(",");
    let stamp_want = format!("{fp}|{joined}");
    let have = read_text(&stamp)
        .await
        .map(|s| s.trim().to_owned())
        .unwrap_or_default();
    if !fp.is_empty() && stamp_want == have && have_all {
        return;
    }

    let tmp = srs_dir.join(format!(".{kind}.srs.tmp"));
    let _ = tokio::fs::remove_dir_all(&tmp).await;
    if let Err(e) = tokio::fs::create_dir_all(&tmp).await {
        ks_warn!(
            Area::Asset,
            "geo {kind}: could not stage the conversion in {}: {e}",
            tmp.display()
        );
        return;
    }
    let argv = vec![
        geodat2srs_bin.to_string_lossy().into_owned(),
        kind.to_owned(),
        "-i".into(),
        dat.to_string_lossy().into_owned(),
        "-o".into(),
        tmp.to_string_lossy().into_owned(),
        "--prefix".into(),
        prefix.clone(),
    ];
    // geodat2srs reports every failure on stderr and exits non-zero; without that
    // text a broken conversion is indistinguishable from one that never ran.
    let converted = match run(&argv, RunOpts::default()).await {
        Ok(r) if r.code == 0 => true,
        Ok(r) => {
            ks_warn!(
                Area::Asset,
                "geo {kind}: geodat2srs exited {}{}",
                r.code,
                tail_of(&r.stderr)
                    .map(|t| format!(": {t}"))
                    .unwrap_or_default()
            );
            false
        }
        Err(e) => {
            ks_warn!(Area::Asset, "geo {kind}: geodat2srs could not run: {e}");
            false
        }
    };
    if converted {
        // Replace this prefix's set with exactly the needed files.
        for f in &present {
            remove_file(srs_dir.join(f)).await;
        }
        if let Ok(mut rd) = tokio::fs::read_dir(&tmp).await {
            while let Ok(Some(e)) = rd.next_entry().await {
                let name = e.file_name().to_string_lossy().into_owned();
                if name.ends_with(".srs") && needed.contains(&name) {
                    let _ = tokio::fs::rename(tmp.join(&name), srs_dir.join(&name)).await;
                }
            }
        }
        let _ = tokio::fs::remove_dir_all(&tmp).await;
        if let Err(e) = write_text(&stamp, &stamp_want).await {
            // Without the stamp the next boot reconverts; the log says why.
            ks_warn!(
                Area::Asset,
                "geo {kind}: could not stamp the conversion: {e}"
            );
        }
    } else {
        let _ = tokio::fs::remove_dir_all(&tmp).await;
        remove_file(&stamp).await;
    }
}

/// The last lines of a command's stderr, flattened for a single-line record.
fn tail_of(stderr: &str) -> Option<String> {
    let lines: Vec<&str> = stderr.lines().rev().take(3).collect();
    if lines.is_empty() {
        return None;
    }
    Some(lines.into_iter().rev().collect::<Vec<&str>>().join(" | "))
}

/// Local rule_set `.srs` files a sing-box config references but that are missing.
pub async fn missing_rule_sets(cfg_text: &str) -> Vec<String> {
    if !cfg_text.contains("\"rule_set\"") {
        return Vec::new();
    }
    let re = srs_path_re();
    let mut missing = Vec::new();
    for cap in re.captures_iter(cfg_text) {
        if let Some(p) = cap.get(1) {
            let path = p.as_str();
            if !exists(path).await {
                missing.push(path.to_owned());
            }
        }
    }
    missing
}

// ---------- sing-box tun iface injection ----------

/// Inject random `interface_name`s into the sing-box tun inbounds (stripping any a
/// prior start added, so re-runs don't stack duplicates) and persist them. The
/// second name is `None` when the plan runs no force-proxy tun.
pub async fn inject_singbox_ifaces(
    cfg_path: &Path,
    tun_iface_file: &Path,
    tun2_iface_file: &Path,
    force_tun: bool,
) -> std::io::Result<(String, Option<String>)> {
    let raw = read_text(cfg_path).await.unwrap_or_default();
    let strip = Regex::new(r#", "interface_name": "[^"]*""#).unwrap();
    let mut text = strip.replace_all(&raw, "").into_owned();

    let tun = read_text(tun_iface_file)
        .await
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(random_tun_iface);
    write_text(tun_iface_file, &tun).await?;
    text = text.replacen(
        r#""tag": "tun-in""#,
        &format!(r#""tag": "tun-in", "interface_name": "{tun}""#),
        1,
    );

    let tun2 = if force_tun {
        let t2 = read_text(tun2_iface_file)
            .await
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(random_tun_iface);
        write_text(tun2_iface_file, &t2).await?;
        text = text.replacen(
            r#""tag": "tun-force""#,
            &format!(r#""tag": "tun-force", "interface_name": "{t2}""#),
            1,
        );
        Some(t2)
    } else {
        remove_file(tun2_iface_file).await;
        None
    };
    write_text(cfg_path, &text).await?;
    Ok((tun, tun2))
}

// ---------- core + tun2socks spawn ----------

/// The core's argv (`<bin> run -c <cfg>`) and the env it needs (xray reads its geo
/// `.dat` assets from `XRAY_LOCATION_ASSET`). Split out so a caller that supervises
/// the spawn itself (e.g. the desktop helper's `PR_SET_PDEATHSIG` path) can reuse the
/// exact same command without duplicating it.
pub fn core_argv(bin: &str, cfg: &str) -> Vec<String> {
    vec![bin.to_owned(), "run".into(), "-c".into(), cfg.to_owned()]
}

pub fn core_env(dat_dir: &str) -> HashMap<String, String> {
    HashMap::from([("XRAY_LOCATION_ASSET".to_owned(), dat_dir.to_owned())])
}

/// Spawn the selected core (`<bin> run -c <cfg>`), logging to `log_path`. The
/// caller persists the returned pid to its pidfile. The child dies with its parent
/// (see [`proc::spawn_logged`]); capability grants across exec live process-wide
/// in the helper's ambient set, so no per-spawn `pre_exec` is needed here.
pub async fn spawn_core(
    bin: &str,
    cfg: &str,
    log_path: &Path,
    dat_dir: &str,
    kill_on_drop: bool,
) -> std::io::Result<Child> {
    // Every spawn truncates its log (proc::build_logged_command), which erases the
    // previous run's output — worth a record, or a core that keeps dying looks
    // like one that says nothing.
    ks_info!(
        Area::Proc,
        "starting {bin} (log truncated at {})",
        log_path.display()
    );
    spawn_logged(
        &core_argv(bin, cfg),
        &core_env(dat_dir),
        log_path,
        kill_on_drop,
    )
    .await
}

/// Spawn tun2socks bridging the tun to the local SOCKS port: render its YAML
/// config (device/proxy/tuning — see `build_tun2socks_config`), write it next to
/// the runtime state, then run `<bin> --config <cfg>`.
async fn spawn_tun2socks(s: &TunSpawn<'_>) -> std::io::Result<Child> {
    let yaml = build_tun2socks_config(s.iface, s.socks_port, s.opts);
    write_text(s.cfg_path, &yaml).await?;
    let argv = [
        s.bin.to_owned(),
        "--config".into(),
        s.cfg_path.to_string_lossy().into_owned(),
    ];
    spawn_logged(&argv, &std::collections::HashMap::new(), s.log_path, false).await
}

/// Everything needed to bring up one external TUN engine, gathered so adding an
/// engine is a single match arm. `bin` is the engine binary (resolved per-platform);
/// `cfg_path` is where the engine's rendered config is written; `slot` names the
/// addresses a self-addressing engine gives the tun it creates, IPv6 too when
/// `ipv6`; `stack` is the sing-box tun stack (only the sidecar sing-box reads
/// it); `opts` carries the resolved tuning.
pub struct TunSpawn<'a> {
    pub bin: &'a str,
    pub iface: &'a str,
    pub slot: TunSlot,
    pub ipv6: bool,
    pub socks_port: u16,
    pub log_path: &'a Path,
    pub cfg_path: &'a Path,
    pub stack: &'a str,
    pub opts: &'a TunOptions,
}

/// The single place that knows how to launch an external TUN engine. Every shell
/// (desktop, root daemon) routes its bring-up through here, so adding a new engine
/// is one more arm — nothing else in the orchestration learns engine specifics.
/// `SingboxTun` here is a *sidecar* sing-box fronting a non-sing-box core (the
/// sing-box core owning its own tun is the native path and never reaches this).
pub async fn spawn_tun_engine(tun: TunEngine, s: &TunSpawn<'_>) -> std::io::Result<Child> {
    match tun {
        TunEngine::Tun2socks => spawn_tun2socks(s).await,
        TunEngine::Hev => spawn_hev(s).await,
        TunEngine::SingboxTun => spawn_singbox_bridge(s).await,
    }
}

/// hev creates and addresses its own tun from a YAML config: render it, write it
/// next to the runtime state, then run `<hev_bin> <cfg>`.
async fn spawn_hev(s: &TunSpawn<'_>) -> std::io::Result<Child> {
    let ipv6 = s.ipv6.then(|| s.slot.ipv6());
    let yaml = build_hev_config(s.iface, s.slot.ipv4(), ipv6, s.socks_port, s.opts);
    write_text(s.cfg_path, &yaml).await?;
    let argv = [s.bin.to_owned(), s.cfg_path.to_string_lossy().into_owned()];
    spawn_logged(&argv, &std::collections::HashMap::new(), s.log_path, false).await
}

/// A sidecar sing-box in tun→socks bridge mode (`SingboxTun` on a non-sing-box core):
/// render its config, write it, then run `<singbox_bin> run -c <cfg>`. Like tun2socks,
/// it terminates a userspace tun and forwards to the core's SOCKS; the OS routing the
/// shell installs drives traffic in. Uses sing-box's TUN stack, hence the `stack`.
async fn spawn_singbox_bridge(s: &TunSpawn<'_>) -> std::io::Result<Child> {
    let cfg = build_singbox_bridge_config(
        s.iface,
        s.slot.ipv4_cidr(),
        s.ipv6.then(|| s.slot.ipv6_cidr()),
        s.socks_port,
        i64::from(s.opts.mtu),
        s.stack,
        &s.opts.log_level,
    );
    write_text(s.cfg_path, &cfg).await?;
    // `sing-box run -c <cfg>`; the bridge config references no geo assets, so no env.
    let argv = core_argv(s.bin, &s.cfg_path.to_string_lossy());
    spawn_logged(&argv, &HashMap::new(), s.log_path, false).await
}

/// Confirm the core stayed up: a bad config makes it exit within ~1s.
pub async fn verify_core_alive(pid: i32, bin: &str, attempts: u32, delay: Duration) -> bool {
    for attempt in 0..attempts {
        if !pid_matches_bin(pid, bin).await {
            ks_warn!(
                Area::Proc,
                "{bin} (pid {pid}) exited within {} ms of the start",
                delay.as_millis() * u128::from(attempt + 1)
            );
            return false;
        }
        tokio::time::sleep(delay).await;
    }
    ks_debug!(Area::Proc, "{bin} (pid {pid}) is up");
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsjson::write_json_atomic;
    use crate::testutil::{TestPlatform, sample_vless};
    use kasumi_core::route::{RouteBlockRef, RuleBlock};
    use kasumi_core::state::{ProxyMode, RoutingMode, RoutingRule, default_app_state};

    #[test]
    fn random_iface_is_letter_then_hex() {
        let name = random_tun_iface();
        assert_eq!(name.len(), 9);
        let mut chars = name.chars();
        assert!(chars.next().unwrap().is_ascii_alphabetic());
        assert!(chars.all(|c| c.is_ascii_hexdigit()));
        assert!(is_our_tun_iface(&name));
    }

    #[test]
    fn our_tun_names_only() {
        for _ in 0..64 {
            assert!(is_our_tun_iface(&random_tun_iface()));
        }
        for other in [
            "tun0",
            "wlan0",
            "rmnet_data0",
            "a3952438b",
            "i3952438B",
            "i3952438",
        ] {
            assert!(!is_our_tun_iface(other), "{other}");
        }
    }

    #[test]
    fn orphaned_tun_rules_match_only_our_sing_box_rules() {
        // `ip -6 rule show` from a phone after sidecar sing-box tuns were killed.
        let listing = "\
0:\tfrom all lookup local \n\
997:\tfrom all oif i3952438b [detached] lookup 2022 \n\
998:\tfrom all oif q39f3c88f lookup 2023 \n\
1010:\tfrom all fwmark 0x1 lookup kasumi-proxy \n\
9002:\tnot from all iif lo lookup 2022 \n\
11000:\tfrom all iif lo oif wlan0 uidrange 0-0 lookup wlan0 \n\
12000:\tfrom all oif tun0 lookup 2022 \n\
13000:\tfrom all oif q4a2f5119 lookup 1100 \n\
32000:\tfrom all unreachable\n";
        let dels = orphaned_tun_rules(listing);
        assert_eq!(
            dels,
            [
                [
                    "rule",
                    "del",
                    "pref",
                    "997",
                    "oif",
                    "i3952438b",
                    "lookup",
                    "2022"
                ],
                [
                    "rule",
                    "del",
                    "pref",
                    "998",
                    "oif",
                    "q39f3c88f",
                    "lookup",
                    "2023"
                ],
            ]
        );
        assert!(orphaned_tun_rules("").is_empty());
    }

    #[test]
    fn referenced_srs_takes_basenames() {
        let cfg = r#"{"rule_set":[{"path":"/srs/geosite-ru.srs"},{"path":"geoip-ru.srs"}]}"#;
        let got = referenced_srs(cfg);
        assert!(got.contains("geosite-ru.srs"));
        assert!(got.contains("geoip-ru.srs"));
    }

    #[tokio::test]
    async fn missing_rule_sets_reports_absent_paths() {
        let dir = tempfile::tempdir().unwrap();
        let here = dir.path().join("present.srs");
        std::fs::write(&here, b"x").unwrap();
        let cfg = format!(
            r#"{{"rule_set":[{{"path":"{}"}},{{"path":"/no/where/gone.srs"}}]}}"#,
            here.display()
        );
        let missing = missing_rule_sets(&cfg).await;
        assert_eq!(missing, vec!["/no/where/gone.srs".to_string()]);
        // No rule_set key → nothing missing.
        assert!(missing_rule_sets("{}").await.is_empty());
    }

    #[tokio::test]
    async fn resolve_and_write_config_writes_engine_and_config() {
        let (p, _d) = TestPlatform::new();
        let prof = sample_vless();
        let id = prof.meta().id.clone();
        let mut state = default_app_state();
        state.set_active_profile(Some(id.clone()));
        state.settings.local_socks_port = Some(11080);
        write_json_atomic(&p.paths().app_state, &state)
            .await
            .unwrap();
        write_json_atomic(&p.paths().profiles, &vec![prof])
            .await
            .unwrap();

        // No explicit target → uses active_target.
        let resolved = resolve_and_write_config(&p, None).await.unwrap();
        let built = &resolved.semantic;
        let built_id = resolved.profile_id();
        assert_eq!(built_id, id);
        let plan = &built.plan;
        assert_eq!(plan.engine, CoreEngine::Xray);
        assert_eq!(
            plan.external().map(|e| e.engine),
            Some(TunEngine::Tun2socks)
        );
        assert_eq!(plan.ports.socks, 11080);
        // TestPlatform doesn't support proxy modes → always normalized to tun.
        assert_eq!(plan.mode, ProxyMode::Tun);
        // The returned build mirrors what was written.
        assert_eq!(built.engine(), CoreEngine::Xray);
        assert!(built.config["outbounds"].is_array());
        let cfg = read_text(&p.paths().xray_config).await.unwrap();
        assert!(cfg.contains("outbounds"));
    }

    #[tokio::test]
    async fn inject_ifaces_adds_and_persists() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = dir.path().join("sb.json");
        let f1 = dir.path().join("tun1");
        let f2 = dir.path().join("tun2");
        // The written config is pretty-printed, so tags carry a space after the colon.
        std::fs::write(
            &cfg,
            r#"{ "inbounds": [{ "type": "tun", "tag": "tun-in" }, { "type": "tun", "tag": "tun-force" }] }"#,
        )
        .unwrap();
        let (tun, tun2) = inject_singbox_ifaces(&cfg, &f1, &f2, true).await.unwrap();
        assert!(tun2.is_some());
        let text = read_text(&cfg).await.unwrap();
        assert!(text.contains(&format!(r#""interface_name": "{tun}""#)));
        assert!(text.contains(&format!(r#""interface_name": "{}""#, tun2.unwrap())));
        assert_eq!(read_text(&f1).await.as_deref(), Some(tun.as_str()));

        // Re-running reuses the persisted names and doesn't stack duplicates.
        let (tun_again, _) = inject_singbox_ifaces(&cfg, &f1, &f2, true).await.unwrap();
        assert_eq!(tun_again, tun);
        let text2 = read_text(&cfg).await.unwrap();
        assert_eq!(text2.matches(r#""interface_name""#).count(), 2);
    }

    #[tokio::test]
    async fn inject_ifaces_without_force_clears_tun2() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = dir.path().join("sb.json");
        let f1 = dir.path().join("tun1");
        let f2 = dir.path().join("tun2");
        // A stale tun2 name from a prior force-proxy run must be cleared when the
        // plan no longer runs a force-proxy tun.
        std::fs::write(&f2, b"stale").unwrap();
        std::fs::write(
            &cfg,
            r#"{ "inbounds": [{ "type": "tun", "tag": "tun-in" }] }"#,
        )
        .unwrap();
        let (tun, tun2) = inject_singbox_ifaces(&cfg, &f1, &f2, false).await.unwrap();
        assert!(tun2.is_none());
        assert!(!exists(&f2).await);
        let text = read_text(&cfg).await.unwrap();
        assert_eq!(text.matches(r#""interface_name""#).count(), 1);
        assert!(text.contains(&format!(r#""interface_name": "{tun}""#)));
    }

    #[tokio::test]
    async fn verify_core_alive_against_self_and_wrong_bin() {
        let me = std::process::id() as i32;
        let exe = std::fs::read_link(format!("/proc/{me}/exe")).unwrap();
        let exe = exe.to_string_lossy().into_owned();
        assert!(verify_core_alive(me, &exe, 1, Duration::from_millis(1)).await);
        assert!(!verify_core_alive(me, "/bin/sh", 1, Duration::from_millis(1)).await);
    }

    #[test]
    fn required_geo_assets_detects_singbox_and_xray() {
        let sb_cfg = r#"{"route":{"rule_set":[{"path":"/srs/geosite-ru.srs"},{"path":"/srs/geoip-ru.srs"}]}}"#;
        let got_sb = required_geo_assets(CoreEngine::SingBox, sb_cfg);
        assert!(got_sb.contains("geosite.dat"));
        assert!(got_sb.contains("geoip.dat"));

        let sb_plain = r#"{"route":{"rule_set":[]}}"#;
        assert!(required_geo_assets(CoreEngine::SingBox, sb_plain).is_empty());

        let xray_geo = r#"{"routing":{"rules":[{"domain":["geosite:ru"]},{"ip":["geoip:ru"]}]}}"#;
        let got_xray = required_geo_assets(CoreEngine::Xray, xray_geo);
        assert!(got_xray.contains("geosite.dat"));
        assert!(got_xray.contains("geoip.dat"));

        // Negated selector
        let xray_negated = r#"{"routing":{"rules":[{"ip":["!geoip:cn"]}]}}"#;
        assert_eq!(
            required_geo_assets(CoreEngine::Xray, xray_negated),
            std::collections::HashSet::from(["geoip.dat"])
        );

        // Ext selector
        let xray_ext = r#"{"routing":{"rules":[{"domain":["ext:geosite.dat:cn"]}]}}"#;
        assert_eq!(
            required_geo_assets(CoreEngine::Xray, xray_ext),
            std::collections::HashSet::from(["geosite.dat"])
        );

        let xray_fakeip =
            r#"{"dns":{"servers":[{"address":"fakeip","expectIPs":["geoip:!private"]}]}}"#;
        let got_fakeip = required_geo_assets(CoreEngine::Xray, xray_fakeip);
        assert_eq!(got_fakeip, std::collections::HashSet::from(["geoip.dat"]));

        let xray_plain = r#"{"routing":{"rules":[{"domain":["example.com"]},{"ip":["1.1.1.1"]}]}}"#;
        assert!(required_geo_assets(CoreEngine::Xray, xray_plain).is_empty());

        // Domain with substring match must NOT be treated as geo asset
        let xray_domain_db =
            r#"{"routing":{"rules":[{"domain":["full:geosite.database.example.com"]}]}}"#;
        assert!(required_geo_assets(CoreEngine::Xray, xray_domain_db).is_empty());
    }

    #[test]
    fn validate_geo_assets_rejects_missing() {
        let (p, _d) = TestPlatform::new();
        let cfg = r#"{"routing":{"rules":[{"domain":["geosite:ru"]}]}}"#;
        let err = validate_geo_assets(&p, CoreEngine::Xray, cfg).unwrap_err();
        assert!(err.0.contains("geosite.dat"));

        // When present, succeeds.
        std::fs::write(p.paths().dat_dir.join("geosite.dat"), b"geo").unwrap();
        assert!(validate_geo_assets(&p, CoreEngine::Xray, cfg).is_ok());
    }

    #[tokio::test]
    async fn resolve_and_write_config_blocks_when_geo_missing() {
        let (p, _d) = TestPlatform::new();
        let prof = sample_vless();
        let id = prof.meta().id.clone();
        let mut state = default_app_state();
        state.set_active_profile(Some(id.clone()));
        state.settings.routing_mode = RoutingMode::Rules;
        let rule = RoutingRule {
            id: "r1".into(),
            remarks: "geo rule".into(),
            enabled: true,
            target: kasumi_core::proxy_group::RouteTarget::Direct,
            domain: Some(vec!["geosite:ru".into()]),
            ip: None,
            port: None,
            network: None,
            protocol: None,
            process: None,
            package_name: None,
            source_ip: None,
        };
        state.rule_blocks = vec![RuleBlock {
            id: "b1".into(),
            name: "block1".into(),
            rules: vec![rule],
            source_sub_id: None,
        }];
        state.routes[0].blocks = vec![RouteBlockRef {
            block_id: "b1".into(),
            enabled: true,
        }];
        write_json_atomic(&p.paths().app_state, &state)
            .await
            .unwrap();
        write_json_atomic(&p.paths().profiles, &vec![prof])
            .await
            .unwrap();

        let err = resolve_and_write_config(&p, None).await.unwrap_err();
        assert!(err.0.contains("geosite.dat"));

        // If the geo file exists, it succeeds.
        tokio::fs::write(p.paths().dat_dir.join("geosite.dat"), b"geo")
            .await
            .unwrap();
        assert!(resolve_and_write_config(&p, None).await.is_ok());
    }
}
