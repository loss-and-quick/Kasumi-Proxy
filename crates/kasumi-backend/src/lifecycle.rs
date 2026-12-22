//! Platform-neutral data-path lifecycle: build and write the active config, spawn
//! the core and tun2socks, keep sing-box's geo `.srs` rule-sets in step with their
//! `.dat` sources, inject random tun interface names, and verify the core stayed
//! up. A `Platform`'s `start_data_path` orchestrates these and wraps its own
//! OS-specific routing/tun/sysctl around them.

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::time::Duration;

use regex::Regex;
use tokio::process::Child;

use kasumi_core::core_config::CoreConfig;
use kasumi_core::data_path_state::TunSlot;
use kasumi_core::enums::{CoreEngine, TunEngine};
use kasumi_core::hev_config::build_hev_config;
use kasumi_core::singbox_config::build_singbox_bridge_config;
use kasumi_core::tun::TunOptions;
use kasumi_core::tun2socks_config::build_tun2socks_config;

use crate::commands::{CommandError, err, state_error};
use crate::fs::{
    create_dir_all, exists, list_names, read_text, remove_dir_all, remove_file, rename_file,
    write_text,
};
use crate::fsjson::write_text_atomic;
use crate::platform::Platform;
use crate::proc::{RunOpts, pid_matches_bin, run, spawn_logged};

use kasumi_log::{ks_debug, ks_info, ks_warn};

use crate::targets::{ASSET as ASSET_AREA, PROC as PROC_AREA};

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

/// Build the config for `profile_id` (else the active profile) from one state
/// snapshot, write it, and return the exact [`CoreConfig`] that was written, whose
/// plan the platform starts — the in-memory baseline a running data path is later
/// diffed against (the on-disk file may be tuned further after start) — and the id
/// of the profile it was built from. The active id and the built config come from
/// the same snapshot so a concurrent mutation cannot invalidate the selection
/// between them.
pub async fn resolve_and_write_config(
    platform: &dyn Platform,
    profile_id: Option<&str>,
    state_write: Option<&crate::state::StateWriteLock>,
) -> Result<(CoreConfig, kasumi_core::proxy_group::ActiveTarget), CommandError> {
    let paths = platform.paths();
    let (built, root) = build_config_snapshot(platform, profile_id, state_write).await?;
    let engine = built.engine();
    let cfg_path = match engine {
        CoreEngine::SingBox => &paths.singbox_config,
        CoreEngine::Xray => &paths.xray_config,
    };
    let cfg_text = serde_json::to_string_pretty(&built.config).map_err(|e| err(e.to_string()))?;
    write_text_atomic(platform, cfg_path, &cfg_text)
        .await
        .map_err(|e| err(e.to_string()))?;
    Ok((built, root))
}

/// Build and geo-preflight the config for `profile_id` (else the active
/// profile) from one state snapshot, without writing it anywhere. The caller
/// decides when the canonical file may change (only once the old data path is
/// stopped), so a failed teardown never leaves a new config beside a running
/// old core.
pub async fn build_config_snapshot(
    platform: &dyn Platform,
    profile_id: Option<&str>,
    state_write: Option<&crate::state::StateWriteLock>,
) -> Result<(CoreConfig, kasumi_core::proxy_group::ActiveTarget), CommandError> {
    let (built, root, ..) = build_launch_snapshot(platform, profile_id, state_write).await?;
    Ok((built, root))
}

/// [`build_config_snapshot`] plus the launch-only Manual control
/// projection: the groups a start must select and verify against the live
/// core, derived from the same compiled plan the config was built from.
pub async fn build_launch_snapshot(
    platform: &dyn Platform,
    profile_id: Option<&str>,
    state_write: Option<&crate::state::StateWriteLock>,
) -> Result<
    (
        CoreConfig,
        kasumi_core::proxy_group::ActiveTarget,
        Vec<crate::group_control::ManualGroupControl>,
        Vec<crate::group_control::GroupHealthControl>,
    ),
    CommandError,
> {
    let state = match state_write {
        Some(lock) => crate::state::try_read_app_state_locked(platform, lock).await,
        None => crate::state::try_read_app_state(platform).await,
    }
    .map_err(state_error)?
    .ok_or_else(|| err("app-state not found"))?;
    // An explicit id builds that profile; otherwise the state's typed active
    // target decides, a proxy group included. The legacy `active_id` is the
    // fallback for a state whose typed field was never materialized. The
    // plan names the root it runs (see `build_root_config`), so the shell
    // records it with the data path and a later process can tell what the
    // core dials.
    let root = match profile_id.filter(|s| !s.is_empty()) {
        Some(id) => kasumi_core::proxy_group::ActiveTarget::profile(id),
        None => state
            .active_target
            .clone()
            .or_else(|| {
                state
                    .active_id
                    .clone()
                    .map(kasumi_core::proxy_group::ActiveTarget::profile)
            })
            .ok_or_else(|| err("no active profile or proxy group"))?,
    };
    let built = crate::commands::build_root_config(platform, &state, &root)?;
    let cfg_text = serde_json::to_string_pretty(&built.config).map_err(|e| err(e.to_string()))?;
    validate_geo_assets(platform, built.engine(), &cfg_text).await?;
    let plan =
        kasumi_core::core_config::compiled_routing_plan_for_root(&state, &root).map_err(err)?;
    let control_groups =
        crate::group_control::manual_control_groups(built.engine(), &built.config, plan.as_ref())?;
    let health_groups =
        crate::group_control::health_control_groups(built.engine(), &built.config, plan.as_ref())?;
    Ok((built, root, control_groups, health_groups))
}

/// One exact build a restart verdict was judged against: the tuned
/// [`CoreConfig`] itself, the typed root it runs, and the committed state
/// revision it was built from. Installing it never re-reads saved state and
/// never re-selects a target — a later edit is a new verdict's business, so
/// an edit landing between verdict and execution cannot be started unjudged.
#[derive(Clone)]
pub struct JudgedArtifact {
    pub config: CoreConfig,
    pub root: kasumi_core::proxy_group::ActiveTarget,
    /// The stable identity of the root profile (protocol/address/port/name),
    /// which survives the profile id being re-created by a subscription
    /// refresh. Retry matching binds on it alongside the runtime root and
    /// the semantic hash; a boot install still demands the exact recorded
    /// revision and hash.
    pub stable_identity: Option<kasumi_core::proxy_group::ProfileIdentity>,
    pub revision: u64,
    /// The launch-only Manual control projection of this build (see
    /// [`crate::group_control::ManualGroupControl`]): derived from the same
    /// compiled plan as the config, persisted beside the judged record, and
    /// never part of the semantic hash — a selection change alone must not
    /// judge a different artifact. Ports and secrets are materialized from
    /// it at install time and are never stored here.
    pub control_groups: Vec<crate::group_control::ManualGroupControl>,
    /// Every materialized group's health projection (see
    /// [`crate::group_control::GroupHealthControl`]), persisted beside the
    /// Manual projection so an install re-materializes the health surface
    /// for Auto groups too. Never part of the semantic hash.
    pub health_groups: Vec<crate::group_control::GroupHealthControl>,
}

/// The artifact's config is a full core document (credentials included);
/// show its identity fields, never the document. `CoreConfig`'s own Debug
/// already redacts it; this keeps the artifact redacted even if a future
/// field joins the struct.
impl std::fmt::Debug for JudgedArtifact {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JudgedArtifact")
            .field("config", &self.config)
            .field("root", &self.root)
            .field("stable_identity", &self.stable_identity)
            .field("revision", &self.revision)
            .field("control_groups", &self.control_groups)
            .finish()
    }
}

impl JudgedArtifact {
    /// The semantic identity of the exact build (see
    /// [`CoreConfig::semantic_hash`]).
    pub fn config_hash(&self) -> Result<String, CommandError> {
        self.config.semantic_hash().map_err(err)
    }

    /// The exact config document text a start writes for this artifact.
    pub fn config_text(&self) -> Result<String, CommandError> {
        serde_json::to_string_pretty(&self.config.config).map_err(|e| err(e.to_string()))
    }

    pub fn profile_id(&self) -> Option<&str> {
        self.root.profile_id()
    }
}

/// What is actually running, as a lifecycle caller needs it for a verdict:
/// the exact build the core was started with and the typed root it dials.
#[derive(Debug, Clone)]
pub struct RunningBaseline {
    pub config: CoreConfig,
    pub root: kasumi_core::proxy_group::ActiveTarget,
}

/// Build the candidate artifact for `root` from one committed state snapshot
/// (tuned, plan naming its root) without the geo-asset preflight. A verdict
/// compares candidates first and preflights only a restart it will actually
/// perform, so an unchanged running build never fails on a geo asset that
/// disappeared since it started. A profile root carries its stable identity
/// for retry matching across id churn; a group root never borrows one — its
/// stable group id is the identity, bound by root equality and hash.
pub fn build_judged_candidate(
    platform: &dyn Platform,
    state: &kasumi_core::state::AppState,
    root: kasumi_core::proxy_group::ActiveTarget,
    revision: u64,
) -> Result<JudgedArtifact, CommandError> {
    use kasumi_core::proxy_group::ActiveTarget;
    let stable_identity = match &root {
        ActiveTarget::Profile { id } => {
            let profile = state
                .profiles
                .iter()
                .find(|p| p.meta().id == id.as_str())
                .ok_or_else(|| err(format!("profile not found: {id}")))?;
            Some(kasumi_core::proxy_group::ProfileIdentity::from_profile(
                profile,
            ))
        }
        ActiveTarget::ProxyGroup { id } => {
            if !state.proxy_groups.iter().any(|g| g.id == *id) {
                return Err(err(format!("proxy group not found: {id}")));
            }
            None
        }
    };
    let built = crate::commands::build_root_config(platform, state, &root)?;
    let plan =
        kasumi_core::core_config::compiled_routing_plan_for_root(state, &root).map_err(err)?;
    let control_groups =
        crate::group_control::manual_control_groups(built.engine(), &built.config, plan.as_ref())?;
    let health_groups =
        crate::group_control::health_control_groups(built.engine(), &built.config, plan.as_ref())?;
    Ok(JudgedArtifact {
        config: built,
        root,
        stable_identity,
        revision,
        control_groups,
        health_groups,
    })
}

/// Preflight a candidate: the geo assets its config references must be
/// present. Runs before any teardown, so an invalid replacement leaves a
/// working core and its OS proxy untouched.
pub async fn preflight_judged_artifact(
    platform: &dyn Platform,
    artifact: &JudgedArtifact,
) -> Result<(), CommandError> {
    validate_geo_assets(platform, artifact.config.engine(), &artifact.config_text()?).await
}

/// Build and preflight the artifact for `root` from one committed state
/// snapshot (candidate + geo preflight).
pub async fn build_judged_artifact(
    platform: &dyn Platform,
    state: &kasumi_core::state::AppState,
    root: kasumi_core::proxy_group::ActiveTarget,
    revision: u64,
) -> Result<JudgedArtifact, CommandError> {
    let artifact = build_judged_candidate(platform, state, root, revision)?;
    preflight_judged_artifact(platform, &artifact).await?;
    Ok(artifact)
}

/// The durable half of a judged artifact whose install has not landed: which
/// committed revision and semantic hash it binds, under which typed root,
/// with which plan. The config document itself lives in the staged file the
/// record is written after (see [`BackendPaths::judged_refresh_staged`]), so
/// the record alone never carries profile material beyond what the live
/// config file already holds.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JudgedRecord {
    pub revision: u64,
    pub config_hash: String,
    pub root: kasumi_core::proxy_group::ActiveTarget,
    /// The stable identity of the root profile, when the artifact named one.
    /// Binds retry matching across profile-id churn (see
    /// [`JudgedArtifact::stable_identity`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stable_profile: Option<kasumi_core::proxy_group::ProfileIdentity>,
    pub plan: kasumi_core::data_path_plan::DataPathPlan,
    pub tun: TunEngine,
    /// A deliberate Stop failed to remove this record: automatic recovery
    /// must stay suppressed (durably, across restarts) until a later
    /// explicit start supersedes it — distinct from an interrupted staging
    /// write, which is exactly what reconstruction exists for.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub invalidated: bool,
    /// The candidate carries a still-unstarted local-ports edit: a refresh
    /// recorded it but must not install it. Only an explicit Start/Restart/
    /// Stop (or a resume re-pin, which restarts from saved state) may ever
    /// run this config; automatic retry and boot recovery stay deferred.
    /// Independent of `invalidated` (a failed Stop invalidation), which
    /// suppresses recovery for the opposite reason.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub deferred_ports: bool,
    /// The artifact's launch-only Manual control projection (tags and the
    /// persisted selection only — never ports or secrets). Records written
    /// before the control plane existed carry none; recovery rebuilds the
    /// projection from the state at the record's revision and binds it to
    /// the recorded hash before installs may rely on it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub control_groups: Vec<crate::group_control::ManualGroupControl>,
    /// Every materialized group's health projection, beside the Manual
    /// one. Records written before health collection carry none; recovery
    /// rebuilds it from the state at the record's revision like the
    /// selection projection.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub health_groups: Vec<crate::group_control::GroupHealthControl>,
}

impl JudgedRecord {
    pub fn of(artifact: &JudgedArtifact) -> Result<Self, CommandError> {
        Ok(Self {
            revision: artifact.revision,
            config_hash: artifact.config_hash()?,
            root: artifact.root.clone(),
            stable_profile: artifact.stable_identity.clone(),
            plan: artifact.config.plan.clone(),
            tun: artifact.config.tun,
            invalidated: false,
            deferred_ports: false,
            control_groups: artifact.control_groups.clone(),
            health_groups: artifact.health_groups.clone(),
        })
    }

    pub fn matches(&self, artifact: &JudgedArtifact) -> Result<bool, CommandError> {
        Ok(self.revision == artifact.revision && self.config_hash == artifact.config_hash()?)
    }

    /// Whether this record owes a retry for `artifact`: same semantic hash,
    /// a revision not superseded by the candidate's, and the same root — by
    /// runtime id, or by stable profile identity when a refresh re-created
    /// the profile under a fresh id. Hash and revision are never weakened:
    /// an in-process re-judge builds a *new* artifact at the current revision
    /// and installs that, while a boot install still demands the exact
    /// recorded revision (see `load_judged_artifact`).
    pub fn retries(&self, artifact: &JudgedArtifact, hash: &str) -> bool {
        if self.config_hash != hash || self.revision > artifact.revision {
            return false;
        }
        if self.root == artifact.root {
            return true;
        }
        match (&self.stable_profile, &artifact.stable_identity) {
            (Some(recorded), Some(candidate)) => recorded == candidate,
            _ => false,
        }
    }

    /// The record's root must agree with its plan. A profile root names that
    /// profile in the plan's legacy `profileId` (and in its typed projection
    /// when the plan carries one — records written before the projection
    /// existed have none and bind on `profileId` alone). A proxy-group root
    /// names no profile and must agree with the plan's typed projection
    /// exactly: the projection is what makes a swapped group root visible,
    /// since internal consistency alone (a group root with `profileId: None`
    /// and no projection) must never load. A record edited on disk to point
    /// at another root fails closed here.
    pub fn check_root_binding(&self) -> Result<(), CommandError> {
        use kasumi_core::proxy_group::ActiveTarget;
        let bound = match &self.root {
            ActiveTarget::Profile { id } => {
                self.plan.profile_id.as_deref() == Some(id.as_str())
                    && self
                        .plan
                        .active_target
                        .as_ref()
                        .is_none_or(|target| target == &self.root)
            }
            ActiveTarget::ProxyGroup { .. } => {
                self.plan.profile_id.is_none()
                    && self.plan.active_target.as_ref() == Some(&self.root)
            }
        };
        if bound {
            Ok(())
        } else {
            Err(err(format!(
                "judged refresh record root {:?} does not match its plan (profileId: {:?}, activeTarget: {:?}); refusing to install it",
                self.root, self.plan.profile_id, self.plan.active_target
            )))
        }
    }
}

/// Persist `artifact` durably before any visible side effect: the staged
/// config first, then the record naming it. A crash after this point recovers
/// exactly this artifact; a failure here leaves the running core untouched.
pub async fn write_judged_record(
    platform: &dyn Platform,
    artifact: &JudgedArtifact,
) -> Result<(), CommandError> {
    let paths = platform.paths();
    platform
        .write_file_atomic(
            &paths.judged_refresh_staged(),
            artifact.config_text()?.as_bytes(),
        )
        .await
        .map_err(|e| err(format!("staging the judged config failed: {e}")))?;
    let record = JudgedRecord::of(artifact)?;
    let bytes = serde_json::to_vec(&record).map_err(|e| err(e.to_string()))?;
    platform
        .write_file_atomic(&paths.judged_refresh_record(), &bytes)
        .await
        .map_err(|e| err(format!("recording the judged artifact failed: {e}")))?;
    Ok(())
}

/// Read the durable judged record, if one is owed. A file that does not
/// parse is an error, never an invitation to install whatever is saved now.
pub async fn read_judged_record(
    platform: &dyn Platform,
) -> Result<Option<JudgedRecord>, CommandError> {
    let path = platform.paths().judged_refresh_record();
    let Some(bytes) = platform
        .read_file(&path)
        .await
        .map_err(|e| err(format!("cannot read {}: {e}", path.display())))?
    else {
        return Ok(None);
    };
    serde_json::from_slice(&bytes)
        .map(Some)
        .map_err(|e| err(format!("judged refresh record is unreadable: {e}")))
}

/// Persist a judged candidate *before* geo preflight: the record first
/// (it is the retry signal — a later identical verdict re-judges the same
/// artifact by root/stable identity + hash + revision), then the staged
/// config. A preflight or staging failure after this point leaves the
/// candidate durable, so the next verdict retries preflight and install of
/// exactly this artifact instead of silently keeping the old endpoint.
pub async fn persist_judged_candidate(
    platform: &dyn Platform,
    artifact: &JudgedArtifact,
    deferred_ports: bool,
) -> Result<(), CommandError> {
    let paths = platform.paths();
    let mut record = JudgedRecord::of(artifact)?;
    record.deferred_ports = deferred_ports;
    let bytes = serde_json::to_vec(&record).map_err(|e| err(e.to_string()))?;
    platform
        .write_file_atomic(&paths.judged_refresh_record(), &bytes)
        .await
        .map_err(|e| err(format!("recording the judged artifact failed: {e}")))?;
    platform
        .write_file_atomic(
            &paths.judged_refresh_staged(),
            artifact.config_text()?.as_bytes(),
        )
        .await
        .map_err(|e| err(format!("staging the judged config failed: {e}")))?;
    Ok(())
}

/// Drop the durable judged record and its staged config. Missing files are
/// not an error: clearing an already-clear record is the outcome wanted.
/// Any other removal failure is aggregated and returned — a surviving
/// record can resurrect a stopped core at recovery, so callers must not
/// treat a failed clear as done.
pub async fn clear_judged_record(platform: &dyn Platform) -> Result<(), CommandError> {
    let paths = platform.paths();
    let mut failures: Vec<String> = Vec::new();
    let mut removed_parents: Vec<std::path::PathBuf> = Vec::new();
    for path in [paths.judged_refresh_record(), paths.judged_refresh_staged()] {
        match platform.remove_file(&path).await {
            Ok(()) => {}
            // Already absent — still collect the parent: a previous clear
            // may have removed the file without its unlink being durable.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                failures.push(format!("{}: {e}", path.display()));
                continue;
            }
        }
        if let Some(parent) = path.parent() {
            removed_parents.push(parent.to_path_buf());
        }
    }
    // Persist the unlinks (distinct parents only): a crash must not resurrect
    // a cleared record while the saved state still matches its revision.
    removed_parents.sort();
    removed_parents.dedup();
    for dir in removed_parents {
        if dir.as_os_str().is_empty() {
            continue;
        }
        match platform.sync_dir(&dir).await {
            Ok(()) => {}
            // A missing directory holds no record to persist.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => failures.push(format!("sync {}: {e}", dir.display())),
        }
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(err(format!(
            "removing the judged refresh record failed: {}",
            failures.join("; ")
        )))
    }
}

/// Rebuild the artifact a record names from its staged config, verifying the
/// staged document still hashes to the recorded semantic hash. Any mismatch
/// fails closed — the caller must not fall back to the newest saved build.
pub async fn load_judged_artifact(
    platform: &dyn Platform,
    record: &JudgedRecord,
) -> Result<JudgedArtifact, CommandError> {
    record.check_root_binding()?;
    let path = platform.paths().judged_refresh_staged();
    let bytes = platform
        .read_file(&path)
        .await
        .map_err(|e| err(format!("cannot read {}: {e}", path.display())))?
        .ok_or_else(|| err("the staged judged config is missing"))?;
    let config: serde_json::Value = serde_json::from_slice(&bytes)
        .map_err(|e| err(format!("staged judged config is not valid JSON: {e}")))?;
    let artifact = JudgedArtifact {
        config: CoreConfig {
            plan: record.plan.clone(),
            tun: record.tun,
            config,
        },
        root: record.root.clone(),
        stable_identity: record.stable_profile.clone(),
        revision: record.revision,
        control_groups: record.control_groups.clone(),
        health_groups: record.health_groups.clone(),
    };
    if artifact.config_hash()? != record.config_hash {
        return Err(err(
            "staged judged config does not match its recorded hash; refusing to install it",
        ));
    }
    crate::group_control::validate_control_groups(
        artifact.config.engine(),
        &artifact.config.config,
        &artifact.control_groups,
    )?;
    crate::group_control::validate_health_groups(
        artifact.config.engine(),
        &artifact.config.config,
        &artifact.health_groups,
    )?;
    validate_geo_assets(platform, artifact.config.engine(), &artifact.config_text()?).await?;
    Ok(artifact)
}

/// Load the recorded artifact, reconstructing its staged config from the
/// saved state when the staged file is missing or no longer matches. The
/// reconstruction is offline and exact: the caller passes the state snapshot
/// at the record's own revision, and the rebuilt candidate must match the
/// record on root, stable identity and semantic hash — any mismatch fails
/// closed and nothing is installed or re-staged. On a match the stage and
/// record are rewritten for the rebuilt artifact and preflighted, so the
/// caller installs precisely what the record names.
pub async fn load_or_reconstruct_judged_artifact(
    platform: &dyn Platform,
    state: &kasumi_core::state::AppState,
    record: &JudgedRecord,
) -> Result<JudgedArtifact, CommandError> {
    record.check_root_binding()?;
    // Defense in depth: a deferred record must never reach loading or
    // reconstruction, let alone install — only an explicit user lifecycle
    // action may authorize its config.
    if record.deferred_ports {
        return Err(err(
            "judged refresh record is deferred (it carries a pending ports edit); refusing to load or reconstruct it",
        ));
    }
    match load_judged_artifact(platform, record).await {
        Ok(mut artifact) => {
            // A record written before the control plane existed names no
            // Manual groups even when its config carries them. Rebuild the
            // projection from the state at the record's revision — bound to
            // the recorded hash, never to a newest-saved read — and persist
            // it beside the record it was derived for. A rebuild that
            // cannot reproduce the hash fails closed: installing without
            // the selection proof would leave a core-chosen member live.
            // The rebuild is owed only when the config carries a Manual
            // shape: an Auto-only pre-control record legitimately has an
            // empty projection, and its staged hash was already verified
            // above, so it installs exactly as loaded.
            // A record from before the live-switch stage carries the
            // selection projection without its member key/tag mapping;
            // live switching cannot translate keys through it, so it is
            // rebuilt the same hash-bound way. The same applies to the
            // health projection: a record from before health collection
            // carries none even when its config materializes groups, and
            // installing it as loaded would leave an Auto group with no
            // endpoint to poll.
            let manual_needs = (artifact.control_groups.is_empty()
                && crate::group_control::config_needs_manual_projection(
                    artifact.config.engine(),
                    &artifact.config.config,
                ))
                || artifact
                    .control_groups
                    .iter()
                    .any(|group| group.members.is_empty());
            if manual_needs {
                let candidate = build_judged_candidate(
                    platform,
                    state,
                    record.root.clone(),
                    record.revision,
                )
                .map_err(|e| {
                    err(format!(
                        "judged artifact carries proxy groups but its pre-control-plane record has no selection projection and the saved state at the recorded revision cannot rebuild it ({e}); refusing to install it"
                    ))
                })?;
                if !candidate.control_groups.is_empty() {
                    let hash_matches = candidate
                        .config_hash()
                        .is_ok_and(|hash| hash == record.config_hash);
                    if !hash_matches {
                        return Err(err(
                            "judged artifact carries proxy groups but the saved state at the recorded revision rebuilds to a different hash; refusing to install it without its selection projection",
                        ));
                    }
                    artifact.control_groups = candidate.control_groups;
                    if artifact.health_groups.is_empty() && !candidate.health_groups.is_empty() {
                        artifact.health_groups = candidate.health_groups;
                    }
                    write_judged_record(platform, &artifact).await?;
                }
            }
            // Health is optional where the Manual projection is not: a
            // pre-health Auto-only record was installable with no endpoint
            // at all, and a best-effort rebuild must never make it less
            // installable. Adopt the rebuilt health projection only when
            // the rebuild reproduces the recorded hash; otherwise leave
            // the artifact exactly as loaded (health unknown, not fatal).
            if artifact.health_groups.is_empty()
                && crate::group_control::config_has_groups(
                    artifact.config.engine(),
                    &artifact.config.config,
                )
            {
                match build_judged_candidate(platform, state, record.root.clone(), record.revision)
                {
                    Ok(candidate)
                        if candidate
                            .config_hash()
                            .is_ok_and(|hash| hash == record.config_hash)
                            && !candidate.health_groups.is_empty() =>
                    {
                        artifact.health_groups = candidate.health_groups;
                        if let Err(e) = write_judged_record(platform, &artifact).await {
                            ks_warn!(
                                ASSET_AREA,
                                "adopting the rebuilt health projection could not be persisted beside its record: {e}"
                            );
                        }
                    }
                    Ok(_) => {
                        ks_debug!(
                            ASSET_AREA,
                            "judged artifact rebuild does not reproduce the recorded hash; installing without its health projection as a pre-health record would have"
                        );
                    }
                    Err(e) => {
                        ks_debug!(
                            ASSET_AREA,
                            "judged artifact health projection could not be rebuilt ({e}); installing without it as a pre-health record would have"
                        );
                    }
                }
            }
            Ok(artifact)
        }
        Err(load_err) => {
            let candidate = build_judged_candidate(
                platform,
                state,
                record.root.clone(),
                record.revision,
            )
            .map_err(|e| {
                err(format!(
                    "judged artifact cannot be loaded ({load_err}) or reconstructed offline ({e}); refusing to install it"
                ))
            })?;
            if record.stable_profile.is_some() && candidate.stable_identity != record.stable_profile
            {
                return Err(err(format!(
                    "judged artifact cannot be loaded ({load_err}) and the rebuilt \
                     candidate's stable identity conflicts with the recorded one; \
                     refusing to install it"
                )));
            }
            let hash_matches = candidate
                .config_hash()
                .is_ok_and(|hash| hash == record.config_hash && record.retries(&candidate, &hash));
            if !hash_matches {
                return Err(err(format!(
                    "judged artifact cannot be loaded ({load_err}) and the saved state at the recorded revision does not rebuild to the recorded hash; refusing to install it"
                )));
            }
            if !record.control_groups.is_empty()
                && candidate.control_groups != record.control_groups
            {
                return Err(err(format!(
                    "judged artifact cannot be loaded ({load_err}) and the rebuilt candidate's selection projection conflicts with the recorded one; refusing to install it"
                )));
            }
            if !record.health_groups.is_empty() && candidate.health_groups != record.health_groups {
                return Err(err(format!(
                    "judged artifact cannot be loaded ({load_err}) and the rebuilt candidate's health projection conflicts with the recorded one; refusing to install it"
                )));
            }
            write_judged_record(platform, &candidate).await?;
            preflight_judged_artifact(platform, &candidate).await?;
            Ok(candidate)
        }
    }
}

// ---------- geo assets (geodat2srs) ----------

pub use kasumi_core::readiness::{referenced_srs, required_geo_assets};

/// Matches a `"path": "…/foo.srs"` value in a config.
fn srs_path_re() -> Regex {
    Regex::new(r#""path":\s*"([^"]*\.srs)""#).unwrap()
}

/// Find which geo asset files required by the config are missing on the platform.
pub async fn missing_geo_assets(
    platform: &dyn Platform,
    engine: CoreEngine,
    cfg_text: &str,
) -> Vec<String> {
    let mut missing = Vec::new();
    for name in kasumi_core::readiness::required_geo_assets(engine, cfg_text) {
        if !platform.has_asset(name).await {
            missing.push(name.to_owned());
        }
    }
    missing.sort();
    missing
}

/// Verify that every geo asset file required by the config is present on the platform.
pub async fn validate_geo_assets(
    platform: &dyn Platform,
    engine: CoreEngine,
    cfg_text: &str,
) -> Result<(), CommandError> {
    let missing = missing_geo_assets(platform, engine, cfg_text).await;
    if missing.is_empty() {
        return Ok(());
    }
    Err(err(format!(
        "missing required geo asset(s): {}",
        missing.join(", ")
    )))
}

async fn list_srs(platform: &dyn Platform, dir: &Path, prefix: &str) -> Vec<String> {
    list_names(platform, dir)
        .await
        .into_iter()
        .filter(|name| name.starts_with(prefix) && name.ends_with(".srs"))
        .collect()
}

/// `size-mtime` of `path`, or empty when it can't be stat'd.
async fn dat_fingerprint(platform: &dyn Platform, path: &Path) -> String {
    match crate::fs::metadata(platform, path).await {
        Ok(Some(m)) => format!("{}-{}", m.len, m.modified_secs),
        Ok(None) => String::new(),
        Err(e) => {
            ks_debug!(ASSET_AREA, "cannot stat {}: {e}", path.display());
            String::new()
        }
    }
}

/// Keep one geo kind's `.srs` in lock-step with its `.dat`, keeping only the
/// categories the active config references (geodat2srs emits 2000+; sing-box uses
/// a handful). Regenerate when the `.dat` changed or a needed `.srs` is missing;
/// purge when the `.dat` is gone. No-op without the bin.
pub async fn sync_geo_asset(
    platform: &dyn Platform,
    kind: &str,
    dat_dir: &Path,
    srs_dir: &Path,
    geodat2srs_bin: &Path,
    needed: &HashSet<String>,
) {
    let dat = dat_dir.join(format!("{kind}.dat"));
    let prefix = format!("{kind}-");
    let stamp = srs_dir.join(format!(".{kind}.srs.stamp"));
    remove_file(platform, srs_dir.join(format!(".{kind}.converted"))).await;

    let present = list_srs(platform, srs_dir, &prefix).await;
    let mut want_with: Vec<&String> = needed.iter().filter(|n| n.starts_with(&prefix)).collect();
    want_with.sort();

    if !exists(platform, &dat).await {
        if !present.is_empty() || exists(platform, &stamp).await {
            for f in &present {
                remove_file(platform, srs_dir.join(f)).await;
            }
            remove_file(platform, &stamp).await;
        }
        return;
    }
    if !exists(platform, geodat2srs_bin).await {
        return;
    }

    // Skip regen only when nothing changed AND every needed .srs is already here.
    let present_set: HashSet<&String> = present.iter().collect();
    let have_all = want_with.iter().all(|n| present_set.contains(*n));
    let fp = dat_fingerprint(platform, &dat).await;
    let joined = want_with
        .iter()
        .map(|s| s.as_str())
        .collect::<Vec<_>>()
        .join(",");
    let stamp_want = format!("{fp}|{joined}");
    let have = read_text(platform, &stamp)
        .await
        .map(|s| s.trim().to_owned())
        .unwrap_or_default();
    if !fp.is_empty() && stamp_want == have && have_all {
        return;
    }

    let tmp = srs_dir.join(format!(".{kind}.srs.tmp"));
    let _ = remove_dir_all(platform, &tmp).await;
    if let Err(e) = create_dir_all(platform, &tmp).await {
        ks_warn!(
            ASSET_AREA,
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
    let converted = match run(
        &argv,
        RunOpts {
            timeout: Some(Duration::from_secs(120)),
            ..RunOpts::default()
        },
    )
    .await
    {
        Ok(r) if r.code == 0 => true,
        Ok(r) => {
            ks_warn!(
                ASSET_AREA,
                "geo {kind}: geodat2srs exited {}{}",
                r.code,
                tail_of(&r.stderr)
                    .map(|t| format!(": {t}"))
                    .unwrap_or_default()
            );
            false
        }
        Err(e) => {
            ks_warn!(ASSET_AREA, "geo {kind}: geodat2srs could not run: {e}");
            false
        }
    };
    if converted {
        // Replace this prefix's set with exactly the needed files.
        for f in &present {
            remove_file(platform, srs_dir.join(f)).await;
        }
        for name in list_names(platform, &tmp).await {
            if name.ends_with(".srs") && needed.contains(&name) {
                let _ = rename_file(platform, tmp.join(&name), srs_dir.join(&name)).await;
            }
        }
        let _ = remove_dir_all(platform, &tmp).await;
        if let Err(e) = write_text(platform, &stamp, &stamp_want).await {
            // Without the stamp the next boot reconverts; the log says why.
            ks_warn!(
                ASSET_AREA,
                "geo {kind}: could not stamp the conversion: {e}"
            );
        }
    } else {
        let _ = remove_dir_all(platform, &tmp).await;
        remove_file(platform, &stamp).await;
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
pub async fn missing_rule_sets(platform: &dyn Platform, cfg_text: &str) -> Vec<String> {
    if !cfg_text.contains("\"rule_set\"") {
        return Vec::new();
    }
    let re = srs_path_re();
    let mut missing = Vec::new();
    for cap in re.captures_iter(cfg_text) {
        if let Some(p) = cap.get(1) {
            let path = p.as_str();
            if !exists(platform, path).await {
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
    platform: &dyn Platform,
    cfg_path: &Path,
    tun_iface_file: &Path,
    tun2_iface_file: &Path,
    force_tun: bool,
) -> std::io::Result<(String, Option<String>)> {
    let raw = read_text(platform, cfg_path).await.unwrap_or_default();
    let strip = Regex::new(r#", "interface_name": "[^"]*""#).unwrap();
    let mut text = strip.replace_all(&raw, "").into_owned();

    let tun = read_text(platform, tun_iface_file)
        .await
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(random_tun_iface);
    write_text(platform, tun_iface_file, &tun).await?;
    text = text.replacen(
        r#""tag": "tun-in""#,
        &format!(r#""tag": "tun-in", "interface_name": "{tun}""#),
        1,
    );

    let tun2 = if force_tun {
        let t2 = read_text(platform, tun2_iface_file)
            .await
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(random_tun_iface);
        write_text(platform, tun2_iface_file, &t2).await?;
        text = text.replacen(
            r#""tag": "tun-force""#,
            &format!(r#""tag": "tun-force", "interface_name": "{t2}""#),
            1,
        );
        Some(t2)
    } else {
        remove_file(platform, tun2_iface_file).await;
        None
    };
    write_text(platform, cfg_path, &text).await?;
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
    trust: crate::proc::ExecTrust,
) -> std::io::Result<Child> {
    // Every spawn truncates its log (proc::build_logged_command), which erases the
    // previous run's output — worth a record, or a core that keeps dying looks
    // like one that says nothing.
    ks_info!(
        PROC_AREA,
        "starting {bin} (log truncated at {})",
        log_path.display()
    );
    spawn_logged(
        &core_argv(bin, cfg),
        &core_env(dat_dir),
        log_path,
        kill_on_drop,
        trust,
    )
    .await
}

/// Spawn tun2socks bridging the tun to the local SOCKS port: render its YAML
/// config (device/proxy/tuning — see `build_tun2socks_config`), write it next to
/// the runtime state, then run `<bin> --config <cfg>`.
async fn spawn_tun2socks(platform: &dyn Platform, s: &TunSpawn<'_>) -> std::io::Result<Child> {
    let yaml = build_tun2socks_config(s.iface, s.socks_port, s.opts);
    write_text(platform, s.cfg_path, &yaml).await?;
    let argv = [
        s.bin.to_owned(),
        "--config".into(),
        s.cfg_path.to_string_lossy().into_owned(),
    ];
    spawn_logged(
        &argv,
        &std::collections::HashMap::new(),
        s.log_path,
        false,
        s.trust,
    )
    .await
}

/// Everything needed to bring up one external TUN engine, gathered so adding an
/// engine is a single match arm. `bin` is the engine binary (resolved per-platform);
/// `cfg_path` is where the engine's rendered config is written; `slot` names the
/// addresses a self-addressing engine gives the tun it creates, IPv6 too when
/// `ipv6`; `opts` carries the resolved tuning.
pub struct TunSpawn<'a> {
    pub bin: &'a str,
    pub iface: &'a str,
    pub slot: TunSlot,
    pub ipv6: bool,
    pub socks_port: u16,
    pub log_path: &'a Path,
    pub cfg_path: &'a Path,
    pub opts: &'a TunOptions,
    pub trust: crate::proc::ExecTrust,
}

/// The single place that knows how to launch an external TUN engine. Every shell
/// (desktop, root daemon) routes its bring-up through here, so adding a new engine
/// is one more arm — nothing else in the orchestration learns engine specifics.
/// `SingboxTun` here is a *sidecar* sing-box fronting a non-sing-box core (the
/// sing-box core owning its own tun is the native path and never reaches this).
pub async fn spawn_tun_engine(
    platform: &dyn Platform,
    tun: TunEngine,
    s: &TunSpawn<'_>,
) -> std::io::Result<Child> {
    match tun {
        TunEngine::Tun2socks => spawn_tun2socks(platform, s).await,
        TunEngine::Hev => spawn_hev(platform, s).await,
        TunEngine::SingboxTun => spawn_singbox_bridge(platform, s).await,
    }
}

/// hev creates and addresses its own tun from a YAML config: render it, write it
/// next to the runtime state, then run `<hev_bin> <cfg>`.
async fn spawn_hev(platform: &dyn Platform, s: &TunSpawn<'_>) -> std::io::Result<Child> {
    let ipv6 = s.ipv6.then(|| s.slot.ipv6());
    let yaml = build_hev_config(s.iface, s.slot.ipv4(), ipv6, s.socks_port, s.opts);
    write_text(platform, s.cfg_path, &yaml).await?;
    let argv = [s.bin.to_owned(), s.cfg_path.to_string_lossy().into_owned()];
    spawn_logged(
        &argv,
        &std::collections::HashMap::new(),
        s.log_path,
        false,
        s.trust,
    )
    .await
}

/// A sidecar sing-box in tun→socks bridge mode (`SingboxTun` on a non-sing-box core):
/// render its config, write it, then run `<singbox_bin> run -c <cfg>`. Like tun2socks,
/// it terminates a userspace tun and forwards to the core's SOCKS; the OS routing the
/// shell installs drives traffic in.
async fn spawn_singbox_bridge(platform: &dyn Platform, s: &TunSpawn<'_>) -> std::io::Result<Child> {
    let cfg = build_singbox_bridge_config(
        s.iface,
        s.slot.ipv4_cidr(),
        s.ipv6.then(|| s.slot.ipv6_cidr()),
        s.socks_port,
        i64::from(s.opts.mtu),
        &s.opts.log_level,
    );
    write_text(platform, s.cfg_path, &cfg).await?;
    // `sing-box run -c <cfg>`; the bridge config references no geo assets, so no env.
    let argv = core_argv(s.bin, &s.cfg_path.to_string_lossy());
    spawn_logged(&argv, &HashMap::new(), s.log_path, false, s.trust).await
}

/// Confirm the core stayed up: a bad config makes it exit within ~1s.
pub async fn verify_core_alive(pid: i32, bin: &str, attempts: u32, delay: Duration) -> bool {
    for attempt in 0..attempts {
        if !pid_matches_bin(pid, bin).await {
            ks_warn!(
                PROC_AREA,
                "{bin} (pid {pid}) exited within {} ms of the start",
                delay.as_millis() * u128::from(attempt + 1)
            );
            return false;
        }
        tokio::time::sleep(delay).await;
    }
    ks_debug!(PROC_AREA, "{bin} (pid {pid}) is up");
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

    #[tokio::test]
    async fn resolve_and_write_config_surfaces_corrupt_app_state() {
        let (p, _d) = TestPlatform::new();
        crate::fs::write_text(&p, &p.paths().app_state, "{ not valid json")
            .await
            .unwrap();

        let err = resolve_and_write_config(&p, None, None).await.unwrap_err();
        assert!(err.message.contains("not valid JSON"), "{err}");
        assert!(!err.message.contains("app-state not found"), "{err}");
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
        let (p, dir) = TestPlatform::new();
        let here = dir.path().join("present.srs");
        std::fs::write(&here, b"x").unwrap();
        let cfg = format!(
            r#"{{"rule_set":[{{"path":"{}"}},{{"path":"/no/where/gone.srs"}}]}}"#,
            here.display()
        );
        let missing = missing_rule_sets(&p, &cfg).await;
        assert_eq!(missing, vec!["/no/where/gone.srs".to_string()]);
        // No rule_set key → nothing missing.
        assert!(missing_rule_sets(&p, "{}").await.is_empty());
    }

    #[tokio::test]
    async fn resolve_and_write_config_writes_engine_and_config() {
        let (p, _d) = TestPlatform::new();
        let prof = sample_vless();
        let id = prof.meta().id.clone();
        let mut state = default_app_state();
        state.active_id = Some(id.clone());
        state.settings.local_socks_port = Some(11080);
        write_json_atomic(&p, &p.paths().app_state, &state)
            .await
            .unwrap();
        write_json_atomic(&p, &p.paths().profiles, &vec![prof])
            .await
            .unwrap();

        // No explicit id → uses active_id.
        let (built, built_root) = resolve_and_write_config(&p, None, None).await.unwrap();
        assert_eq!(
            built_root,
            kasumi_core::proxy_group::ActiveTarget::profile(id)
        );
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
        let cfg = read_text(&p, &p.paths().xray_config).await.unwrap();
        assert!(cfg.contains("outbounds"));
    }

    #[tokio::test]
    async fn inject_ifaces_adds_and_persists() {
        let (p, dir) = TestPlatform::new();
        let cfg = dir.path().join("sb.json");
        let f1 = dir.path().join("tun1");
        let f2 = dir.path().join("tun2");
        // The written config is pretty-printed, so tags carry a space after the colon.
        std::fs::write(
            &cfg,
            r#"{ "inbounds": [{ "type": "tun", "tag": "tun-in" }, { "type": "tun", "tag": "tun-force" }] }"#,
        )
        .unwrap();
        let (tun, tun2) = inject_singbox_ifaces(&p, &cfg, &f1, &f2, true)
            .await
            .unwrap();
        assert!(tun2.is_some());
        let text = read_text(&p, &cfg).await.unwrap();
        assert!(text.contains(&format!(r#""interface_name": "{tun}""#)));
        assert!(text.contains(&format!(r#""interface_name": "{}""#, tun2.unwrap())));
        assert_eq!(read_text(&p, &f1).await.as_deref(), Some(tun.as_str()));

        // Re-running reuses the persisted names and doesn't stack duplicates.
        let (tun_again, _) = inject_singbox_ifaces(&p, &cfg, &f1, &f2, true)
            .await
            .unwrap();
        assert_eq!(tun_again, tun);
        let text2 = read_text(&p, &cfg).await.unwrap();
        assert_eq!(text2.matches(r#""interface_name""#).count(), 2);
    }

    #[tokio::test]
    async fn inject_ifaces_without_force_clears_tun2() {
        let (p, dir) = TestPlatform::new();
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
        let (tun, tun2) = inject_singbox_ifaces(&p, &cfg, &f1, &f2, false)
            .await
            .unwrap();
        assert!(tun2.is_none());
        assert!(!exists(&p, &f2).await);
        let text = read_text(&p, &cfg).await.unwrap();
        assert_eq!(text.matches(r#""interface_name""#).count(), 1);
        assert!(text.contains(&format!(r#""interface_name": "{tun}""#)));
    }

    #[cfg(unix)]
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

    #[tokio::test]
    async fn validate_geo_assets_rejects_missing() {
        let (p, _d) = TestPlatform::new();
        let cfg = r#"{"routing":{"rules":[{"domain":["geosite:ru"]}]}}"#;
        let err = validate_geo_assets(&p, CoreEngine::Xray, cfg)
            .await
            .unwrap_err();
        assert!(err.message.contains("geosite.dat"));

        // When present, succeeds.
        std::fs::write(p.paths().dat_dir.join("geosite.dat"), b"geo").unwrap();
        assert!(validate_geo_assets(&p, CoreEngine::Xray, cfg).await.is_ok());
    }

    #[tokio::test]
    async fn resolve_and_write_config_blocks_when_geo_missing() {
        let (p, _d) = TestPlatform::new();
        let prof = sample_vless();
        let id = prof.meta().id.clone();
        let mut state = default_app_state();
        state.active_id = Some(id.clone());
        state.settings.routing_mode = RoutingMode::Rules;
        let rule = RoutingRule {
            id: "r1".into(),
            remarks: "geo rule".into(),
            enabled: true,
            outbound_tag: "direct".into(),
            target: None,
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
        write_json_atomic(&p, &p.paths().app_state, &state)
            .await
            .unwrap();
        write_json_atomic(&p, &p.paths().profiles, &vec![prof])
            .await
            .unwrap();

        let err = resolve_and_write_config(&p, None, None).await.unwrap_err();
        assert!(err.message.contains("geosite.dat"));

        // If the geo file exists, it succeeds.
        tokio::fs::write(p.paths().dat_dir.join("geosite.dat"), b"geo")
            .await
            .unwrap();
        assert!(resolve_and_write_config(&p, None, None).await.is_ok());
    }

    #[tokio::test]
    async fn judged_record_roundtrips_and_a_tampered_stage_fails_closed() {
        let (p, _d) = TestPlatform::new();
        let prof = sample_vless();
        let id = prof.meta().id.clone();
        let mut state = default_app_state();
        state.active_id = Some(id.clone());
        state.profiles = vec![prof];
        let root = kasumi_core::proxy_group::ActiveTarget::profile(id);
        let artifact = build_judged_artifact(&p, &state, root.clone(), 7)
            .await
            .unwrap();
        write_judged_record(&p, &artifact).await.unwrap();

        let record = read_judged_record(&p).await.unwrap().unwrap();
        assert!(record.matches(&artifact).unwrap());
        assert_eq!(record.root, root);
        let loaded = load_judged_artifact(&p, &record).await.unwrap();
        assert_eq!(
            loaded.config_hash().unwrap(),
            artifact.config_hash().unwrap()
        );
        assert_eq!(loaded.revision, 7);

        // A staged document that no longer hashes to the record is refused,
        // never silently replaced by whatever is saved now.
        crate::fs::write_text(&p, &p.paths().judged_refresh_staged(), "{}")
            .await
            .unwrap();
        let err = load_judged_artifact(&p, &record).await.unwrap_err();
        assert!(err.message.contains("hash"), "{err}");

        clear_judged_record(&p).await.unwrap();
        assert!(read_judged_record(&p).await.unwrap().is_none());
    }

    /// A Manual Xray group over two member profiles, selected as the active
    /// target. Returns the state and the group root.
    fn manual_group_state() -> (
        kasumi_core::state::AppState,
        kasumi_core::proxy_group::ActiveTarget,
    ) {
        use kasumi_core::enums::CoreEngine;
        use kasumi_core::proxy_group::{
            ActiveTarget, ProfileIdentity, ProxyGroup, ProxyGroupMember, ProxyGroupMembership,
            ProxyGroupMode, ProxyGroupOrigin,
        };
        let mut m1 = crate::testutil::vless_at(443);
        m1.meta_mut().id = "m1".into();
        let mut m2 = crate::testutil::vless_at(8443);
        m2.meta_mut().id = "m2".into();
        let member = |key: &str, prof: &kasumi_core::profile::Profile| ProxyGroupMember {
            key: key.into(),
            profile_id: Some(prof.meta().id.clone()),
            identity: ProfileIdentity::from_profile(prof),
            source_tag: None,
            withdrawn: false,
            source_sub_id: None,
            preserved: false,
        };
        let mut state = default_app_state();
        state.profiles = vec![m1.clone(), m2.clone()];
        state.proxy_groups = vec![ProxyGroup {
            id: "pg1".into(),
            name: "Group".into(),
            engine: CoreEngine::Xray,
            origin: ProxyGroupOrigin::User,
            mode: ProxyGroupMode::Manual,
            membership: ProxyGroupMembership::Explicit,
            members: vec![member("k1", &m1), member("k2", &m2)],
            selected_member_key: Some("k1".into()),
            probe_url: None,
            probe_interval_secs: None,
        }];
        let root = ActiveTarget::proxy_group("pg1");
        state.active_target = Some(root.clone());
        (state, root)
    }

    #[tokio::test]
    async fn a_group_root_builds_a_judged_artifact_that_roundtrips() {
        let (p, _d) = TestPlatform::new();
        let (state, root) = manual_group_state();
        let artifact = build_judged_artifact(&p, &state, root.clone(), 7)
            .await
            .unwrap();
        // A group root borrows no profile identity and names no profile in
        // its plan; the typed projection carries the stable group id.
        assert_eq!(artifact.stable_identity, None);
        assert_eq!(artifact.config.plan.profile_id, None);
        assert_eq!(artifact.config.plan.active_target, Some(root.clone()));
        assert!(
            artifact.config_text().unwrap().contains("group:pg1"),
            "the compiled group balancer tag is in the config"
        );
        write_judged_record(&p, &artifact).await.unwrap();

        let record = read_judged_record(&p).await.unwrap().unwrap();
        assert!(record.matches(&artifact).unwrap());
        assert_eq!(record.root, root);
        let loaded = load_judged_artifact(&p, &record).await.unwrap();
        assert_eq!(loaded.root, root);
        assert_eq!(
            loaded.config_hash().unwrap(),
            artifact.config_hash().unwrap()
        );
        assert_eq!(loaded.revision, 7);
    }

    #[tokio::test]
    async fn a_missing_group_root_fails_the_candidate_build() {
        let (p, _d) = TestPlatform::new();
        let state = default_app_state();
        let err = build_judged_artifact(
            &p,
            &state,
            kasumi_core::proxy_group::ActiveTarget::proxy_group("pg1"),
            1,
        )
        .await
        .unwrap_err();
        assert!(err.message.contains("proxy group not found"), "{err}");
    }

    #[tokio::test]
    async fn a_group_artifact_reconstructs_exactly_when_the_stage_is_lost() {
        let (p, _d) = TestPlatform::new();
        let (state, root) = manual_group_state();
        let artifact = build_judged_artifact(&p, &state, root.clone(), 4)
            .await
            .unwrap();
        write_judged_record(&p, &artifact).await.unwrap();
        let record = read_judged_record(&p).await.unwrap().unwrap();

        // The staged config is lost (the record stays): reconstruction from
        // the state at the recorded revision rebuilds the exact artifact.
        std::fs::remove_file(p.paths().judged_refresh_staged()).unwrap();
        let loaded = load_or_reconstruct_judged_artifact(&p, &state, &record)
            .await
            .unwrap();
        assert_eq!(loaded.root, root);
        assert_eq!(
            loaded.config_hash().unwrap(),
            artifact.config_hash().unwrap()
        );

        // A state whose member endpoint moved no longer rebuilds to the
        // recorded hash: reconstruction fails closed instead of installing
        // a different build under the recorded root.
        std::fs::remove_file(p.paths().judged_refresh_staged()).unwrap();
        let mut moved = state.clone();
        moved.profiles[0] = crate::testutil::vless_at(9443);
        moved.profiles[0].meta_mut().id = "m1".into();
        let err = load_or_reconstruct_judged_artifact(&p, &moved, &record)
            .await
            .unwrap_err();
        assert!(err.message.contains("does not rebuild"), "{err}");
    }
    #[tokio::test]
    async fn a_record_whose_root_disagrees_with_its_plan_fails_closed() {
        let (p, _d) = TestPlatform::new();
        let prof = sample_vless();
        let id = prof.meta().id.clone();
        let mut state = default_app_state();
        state.active_id = Some(id.clone());
        state.profiles = vec![prof];
        let artifact = build_judged_artifact(
            &p,
            &state,
            kasumi_core::proxy_group::ActiveTarget::profile(id.clone()),
            3,
        )
        .await
        .unwrap();
        write_judged_record(&p, &artifact).await.unwrap();

        // Root-only corruption: point the record at another profile id while
        // hash, plan and staged config stay untouched.
        let mut record = read_judged_record(&p).await.unwrap().unwrap();
        record.root = kasumi_core::proxy_group::ActiveTarget::profile("someone-else");
        let err = load_judged_artifact(&p, &record).await.unwrap_err();
        assert!(err.message.contains("does not match its plan"), "{err}");
    }

    #[tokio::test]
    async fn clear_judged_record_aggregates_removal_failures() {
        let (p, _d) = TestPlatform::new();
        // Missing files are fine (already clear)…
        clear_judged_record(&p).await.unwrap();
        // …but an obstructed removal is an explicit aggregated error.
        let record_path = p.paths().judged_refresh_record();
        std::fs::create_dir(&record_path).unwrap();
        std::fs::write(record_path.join("blocker"), b"x").unwrap();
        let err = clear_judged_record(&p).await.unwrap_err();
        assert!(
            err.message
                .contains("removing the judged refresh record failed"),
            "{err}"
        );
        assert!(err.message.contains("judged-refresh.json"), "{err}");
    }
    #[tokio::test]
    async fn a_group_root_record_swapped_to_another_group_fails_closed() {
        let (p, _d) = TestPlatform::new();
        let (state, root) = manual_group_state();
        let artifact = build_judged_artifact(&p, &state, root, 3).await.unwrap();
        write_judged_record(&p, &artifact).await.unwrap();

        // Root-only tamper: the record now names another group while its
        // plan projection still names the judged one.
        let mut record = read_judged_record(&p).await.unwrap().unwrap();
        record.root = kasumi_core::proxy_group::ActiveTarget::proxy_group("pg2");
        let err = load_judged_artifact(&p, &record).await.unwrap_err();
        assert!(err.message.contains("does not match its plan"), "{err}");

        // Root + plan projection tampered together: the group projection is
        // part of the semantic hash, so the staged config no longer matches
        // the recorded hash either.
        record.plan.active_target =
            Some(kasumi_core::proxy_group::ActiveTarget::proxy_group("pg2"));
        let err = load_judged_artifact(&p, &record).await.unwrap_err();
        assert!(err.message.contains("hash"), "{err}");
    }
    #[tokio::test]
    async fn a_group_root_record_without_root_projection_fails_closed() {
        let (p, _d) = TestPlatform::new();
        let prof = sample_vless();
        let id = prof.meta().id.clone();
        let mut state = default_app_state();
        state.active_id = Some(id.clone());
        state.profiles = vec![prof];
        let artifact = build_judged_artifact(
            &p,
            &state,
            kasumi_core::proxy_group::ActiveTarget::profile(id),
            3,
        )
        .await
        .unwrap();
        write_judged_record(&p, &artifact).await.unwrap();

        // Hash-invisible tamper: root becomes a group and the plan names no
        // profile and carries no typed projection — the shape a group
        // projection-less record would take. It must never load.
        let mut record = read_judged_record(&p).await.unwrap().unwrap();
        record.root = kasumi_core::proxy_group::ActiveTarget::proxy_group("pg1");
        record.plan.profile_id = None;
        record.plan.active_target = None;
        let err = load_judged_artifact(&p, &record).await.unwrap_err();
        assert!(err.message.contains("does not match its plan"), "{err}");
    }
    #[tokio::test]
    async fn a_record_without_deferred_ports_deserializes_as_authorized() {
        let (p, _d) = TestPlatform::new();
        let prof = sample_vless();
        let id = prof.meta().id.clone();
        let mut state = default_app_state();
        state.active_id = Some(id.clone());
        state.profiles = vec![prof];
        let artifact = build_judged_artifact(
            &p,
            &state,
            kasumi_core::proxy_group::ActiveTarget::profile(id),
            5,
        )
        .await
        .unwrap();
        write_judged_record(&p, &artifact).await.unwrap();
        // Strip the field as an older build's record would look.
        let bytes = std::fs::read(p.paths().judged_refresh_record()).unwrap();
        let mut doc: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        doc.as_object_mut().unwrap().remove("deferredPorts");
        let record: JudgedRecord = serde_json::from_value(doc).unwrap();
        assert!(!record.deferred_ports, "absent field means authorized");
        assert!(!record.invalidated, "invalidated axis untouched");
    }

    #[tokio::test]
    async fn load_or_reconstruct_refuses_a_deferred_record() {
        let (p, _d) = TestPlatform::new();
        let prof = sample_vless();
        let id = prof.meta().id.clone();
        let mut state = default_app_state();
        state.active_id = Some(id.clone());
        state.profiles = vec![prof];
        let artifact = build_judged_artifact(
            &p,
            &state,
            kasumi_core::proxy_group::ActiveTarget::profile(id),
            5,
        )
        .await
        .unwrap();
        persist_judged_candidate(&p, &artifact, true).await.unwrap();
        let record = read_judged_record(&p).await.unwrap().unwrap();
        assert!(record.deferred_ports);
        let err = load_or_reconstruct_judged_artifact(&p, &state, &record)
            .await
            .unwrap_err();
        assert!(err.message.contains("deferred"), "{err}");
    }
}
