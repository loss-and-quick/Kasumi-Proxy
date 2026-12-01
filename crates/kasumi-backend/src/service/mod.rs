//! The `Service`: one owner of the data-path lifecycle, shared by both shells.
//!
//! It serializes lifecycle jobs through a single lock so a restart can't interleave
//! with a concurrent start/stop, drives the headless sub- and asset-updaters, auto-starts on
//! boot, re-pins on uplink changes, and watchdogs a dead data-path. There is no
//! control socket — lifecycle commands are in-process calls. It also owns the
//! status/`subApplied` event stream both
//! transports subscribe to (desktop re-emits via Tauri, Android over WS).

mod lifecycle;
mod status;
mod watchers;

#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64};
use std::sync::{Arc, Mutex as StdMutex, Weak};

use tokio::sync::{Mutex, broadcast};

use kasumi_core::contract::{GroupRuntime, PushFrame};
use kasumi_core::mutate::{Backup, MutationIntent};
use kasumi_core::proxy_group::{ActiveTarget, ProxyGroupMode};

use crate::commands::{self, BackupRestored, Command, CommandError, Response};
use crate::platform::Platform;
use crate::sub_cookies::SubCookies;
use crate::updater::LifecycleControl;
use crate::{asset_update, sub_update};

use self::lifecycle::{LifecycleCmd, RunningPath};
use self::status::ProbeVerdict;

const EVENT_CHANNEL_CAP: usize = 64;

fn unmaterialized_member_error(group_id: &str, member_key: &str) -> String {
    format!(
        "member {member_key} in group {group_id} is not materialized in the running data path; restart to apply the saved selection"
    )
}

pub struct Service {
    self_ref: Weak<Service>,
    platform: Arc<dyn Platform>,
    /// The single in-flight lifecycle chain; held across a start/stop/restart.
    serialize: Arc<Mutex<()>>,
    /// Serializes `Mutate` writes so two concurrent edits (both transports dispatch
    /// each command on its own task) can't read-modify-write over each other.
    state_write: Mutex<()>,
    events: broadcast::Sender<PushFrame>,
    /// Installed core version labels, probed once at construction.
    cores: crate::platform::InstalledCores,
    /// Per-subscription last fetch attempt (ms), for the updater's backoff.
    sub_attempts: Mutex<HashMap<String, i64>>,
    /// Per-asset last fetch attempt (ms), for the asset updater's backoff.
    asset_attempts: Mutex<HashMap<String, i64>>,
    auto_started: AtomicBool,
    /// Bounded counter of consecutive lost-session recovery restarts.
    lost_session_recoveries: AtomicU32,
    /// Latest connectivity-probe result; the watchdog refreshes it, `current_status`
    /// overlays it onto a process-up state to tell Connected from NoInternet.
    connectivity: StdMutex<ProbeVerdict>,
    /// Bumped each time the data path stops or is replaced, so a probe that was in
    /// flight across the change drops its (now stale) verdict.
    data_path_generation: AtomicU64,
    /// The data path whose watchdog probe is running, as `data_path_generation + 1`;
    /// 0 when none is. The probe runs on its own task so the watchdog never waits on
    /// it; this keeps the next tick from starting a second one for the same data path,
    /// while a replaced data path gets its own probe without waiting for the old one.
    probe_slot: AtomicU64,
    /// Numbers each probe as it starts, and the number of the newest one whose verdict
    /// was stored. An explicit `ProbeConnection` can run alongside the watchdog's, and
    /// with a long timeout the one that started first can finish last: its answer is
    /// older, so it must not replace a verdict a later-started probe already gave.
    probe_seq: AtomicU64,
    stored_probe_seq: AtomicU64,
    /// The exact post-tune build, proxy mode and profile the running data path was
    /// started with — the baseline settings mutations are diffed against. `None` while
    /// stopped. Deliberately in-memory (not the on-disk config): the start path
    /// may tune the written file further, so a disk diff would never settle.
    running_config: StdMutex<Option<RunningPath>>,
    /// Whether the running data path no longer matches the saved settings (one
    /// restart applies them). Recomputed on mutations and lifecycle edges only;
    /// `current_status` just reports it.
    pending_restart: AtomicBool,
    /// Geo data the running core loaded at start changed on disk since; reported
    /// as a pending restart until the next start or stop.
    assets_stale: AtomicBool,
    /// Cookies providers set, shared by every subscription fetch and nothing else.
    sub_cookies: Arc<SubCookies>,
}

impl Service {
    /// Build a service over `platform`, probing core versions once for status labels.
    pub async fn new(platform: Arc<dyn Platform>) -> Arc<Self> {
        let _ = crate::fsjson::ensure_private_dir(&platform.paths().data_dir).await;
        let cores = platform
            .capabilities()
            .await
            .map(|c| c.cores)
            .unwrap_or_default();
        let (events, _) = broadcast::channel(EVENT_CHANNEL_CAP);
        Arc::new_cyclic(|weak| Self {
            self_ref: weak.clone(),
            platform,
            serialize: Arc::new(Mutex::new(())),
            state_write: Mutex::new(()),
            events,
            cores,
            sub_attempts: Mutex::new(HashMap::new()),
            asset_attempts: Mutex::new(HashMap::new()),
            auto_started: AtomicBool::new(false),
            lost_session_recoveries: AtomicU32::new(0),
            connectivity: StdMutex::new(ProbeVerdict::default()),
            data_path_generation: AtomicU64::new(0),
            probe_slot: AtomicU64::new(0),
            probe_seq: AtomicU64::new(0),
            stored_probe_seq: AtomicU64::new(0),
            running_config: StdMutex::new(None),
            pending_restart: AtomicBool::new(false),
            assets_stale: AtomicBool::new(false),
            sub_cookies: Arc::default(),
        })
    }

    pub fn platform(&self) -> &dyn Platform {
        &*self.platform
    }

    /// Run one command. Lifecycle commands go through the serialized chain; every
    /// other command is the stateless dispatch.
    pub async fn dispatch(&self, cmd: Command) -> Result<Response, CommandError> {
        match cmd {
            Command::Start { profile_id, target } => {
                let t = target.or_else(|| profile_id.map(ActiveTarget::profile));
                self.serialized(LifecycleCmd::Start(t)).await
            }
            Command::Stop => self.serialized(LifecycleCmd::Stop).await,
            Command::Restart { profile_id, target } => {
                let t = target.or_else(|| profile_id.map(ActiveTarget::profile));
                self.serialized(LifecycleCmd::Restart(t)).await
            }
            Command::ReloadAppFilter => self.serialized(LifecycleCmd::ReloadAppFilter).await,
            Command::SelectProxyGroupMember {
                group_id,
                member_key,
            } => {
                // Serialized with lifecycle operations and shielded from caller
                // cancellation once the lock is acquired so persistence and
                // runtime/native reconciliation complete atomically.
                let ser = Arc::clone(&self.serialize).lock_owned().await;
                let this = self
                    .self_ref
                    .upgrade()
                    .ok_or_else(|| CommandError("service unavailable".into()))?;
                tokio::spawn(async move {
                    let _ser = ser;
                    this.select_proxy_group_member_tx(group_id, member_key)
                        .await
                })
                .await
                .map_err(|_| CommandError("selection task failed".into()))?
            }
            Command::Mutate { intent } => {
                // Hold the state-write lock across the whole read-modify-write so
                // concurrent edits serialize into one consistent result.
                let _g = self.state_write.lock().await;
                let state = commands::run_mutation(&*self.platform, &intent).await?;
                // A mutation never restarts the data path; instead compare what
                // runs against what the new state would start (still under the
                // lock so a concurrent edit can't interleave its own recompute).
                self.refresh_pending_restart(&state).await;
                Ok(Response::State(Box::new(state)))
            }
            Command::ImportBackup { backup, mode } => {
                let _g = self.state_write.lock().await;
                let Backup {
                    state: incoming,
                    skipped_profiles,
                } = *backup;
                let intent = MutationIntent::ImportBackup {
                    incoming: Box::new(incoming),
                    mode,
                };
                let state = commands::run_mutation(&*self.platform, &intent).await?;
                self.refresh_pending_restart(&state).await;
                Ok(Response::BackupRestored(Box::new(BackupRestored {
                    state,
                    skipped_profiles,
                })))
            }
            Command::ApplySubscription { sub_id } => {
                let state = sub_update::update_subscription(
                    &*self.platform,
                    self,
                    &self.serialize,
                    &self.state_write,
                    &self.sub_cookies,
                    &sub_id,
                )
                .await
                .map_err(CommandError)?;
                self.emit_status().await;
                Ok(Response::State(Box::new(state)))
            }
            Command::DownloadAsset {
                filename,
                url,
                mode,
            } => {
                let body = asset_update::fetch_asset(&*self.platform, &filename, &url, mode)
                    .await
                    .map_err(CommandError)?;
                // As on the background update: the running core keeps the old data
                // until its next start, decided under the lifecycle lock with the write.
                let _g = self.serialize.lock().await;
                let changed = asset_update::apply_asset(&*self.platform, &filename, &body)
                    .await
                    .map_err(CommandError)?;
                if changed && asset_update::core_running(&*self.platform).await {
                    self.note_assets_changed().await;
                }
                Ok(Response::Ok)
            }
            Command::Status => Ok(Response::Status(
                self.current_status()
                    .await
                    .ok_or_else(|| CommandError("service state unavailable".into()))?
                    .service,
            )),
            Command::ProbeConnection => {
                // An explicit check through the running core — also when the
                // background check is off.
                let (verdict, changed) = self.probe_and_store().await;
                if changed {
                    self.emit_status().await;
                }
                Ok(Response::Probe(verdict.into()))
            }
            other => commands::dispatch(&*self.platform, other).await,
        }
    }

    /// Spawn the daemon loops: auto-start, network re-pin, watchdog, the sub- and
    /// asset-updaters and the 1 Hz status push. Both shells call this after construction.
    pub fn spawn_background(self: &Arc<Self>) {
        let this = Arc::clone(self);
        tokio::spawn(async move {
            if let Some(state) = crate::state::read_app_state(&*this.platform).await {
                crate::jobs::sweep_orphan_test_logs(&*this.platform, &state).await;
            }
        });

        let this = Arc::clone(self);
        tokio::spawn(async move {
            {
                let _g = this.serialize.lock().await;
                this.maybe_auto_start().await;
            }
            this.emit_status().await;
        });

        self.spawn_network_watch();
        self.spawn_resume_watch();
        self.spawn_watchdog();
        self.spawn_group_watcher();
        self.spawn_sub_updater();
        self.spawn_asset_updater();
        self.spawn_status_push();
        self.spawn_log_trim();
    }

    async fn select_proxy_group_member_tx(
        &self,
        group_id: String,
        member_key: Option<String>,
    ) -> Result<Response, CommandError> {
        // 1. Lock order: serialize -> state_write. Validate & persist desired preference.
        {
            let _sw = self.state_write.lock().await;
            let state = crate::state::read_app_state(&*self.platform)
                .await
                .ok_or_else(|| CommandError("app-state not found".into()))?;

            let group = state
                .proxy_groups
                .iter()
                .find(|g| g.id == group_id)
                .ok_or_else(|| CommandError(format!("group not found: {group_id}")))?;

            if group.mode != ProxyGroupMode::Manual {
                return Err(CommandError(format!(
                    "cannot select member on non-manual group {group_id}"
                )));
            }

            if let Some(ref key) = member_key {
                let member = group
                    .members
                    .iter()
                    .find(|member| &member.key == key)
                    .ok_or_else(|| {
                        CommandError(format!(
                            "member {key} is unavailable or was deleted from group {group_id}"
                        ))
                    })?;
                if let Some(reason) = kasumi_core::group_compile::unavailable_member(
                    member,
                    &state.profiles,
                    group.engine,
                ) {
                    return Err(CommandError(format!(
                        "member {key} is unavailable in group {group_id}: {reason}"
                    )));
                }
            }

            commands::run_mutation(
                &*self.platform,
                &MutationIntent::SelectProxyGroupMember {
                    id: group_id.clone(),
                    member_key: member_key.clone(),
                },
            )
            .await?;
        }

        // 2. Distinguish an unrelated secondary group (not materialized in the
        // running session -> save-only succeeds) from a running group whose
        // member is not materialized or whose control session is unavailable.
        enum RunningGroupTarget {
            NotRunning,
            SessionLost {
                generation: u64,
                materialized: kasumi_core::group_compile::MaterializedGroup,
            },
            Live {
                generation: u64,
                client: crate::group_control::CoreGroupClient,
                materialized: kasumi_core::group_compile::MaterializedGroup,
            },
        }

        let target = {
            let r_lock = self.running_config.lock().unwrap();
            match r_lock.as_ref() {
                None => RunningGroupTarget::NotRunning,
                Some(running) => match running.config.groups.get(&group_id) {
                    None => RunningGroupTarget::NotRunning,
                    Some(mat_grp) => match running.control_session.as_ref() {
                        Some(session) => RunningGroupTarget::Live {
                            generation: running.generation,
                            client: session.client(),
                            materialized: session
                                .groups
                                .get(&group_id)
                                .cloned()
                                .unwrap_or_else(|| mat_grp.clone()),
                        },
                        None => RunningGroupTarget::SessionLost {
                            generation: running.generation,
                            materialized: mat_grp.clone(),
                        },
                    },
                },
            }
        };

        match target {
            RunningGroupTarget::NotRunning => {
                self.emit_status().await;
                Ok(Response::Ok)
            }
            RunningGroupTarget::SessionLost {
                generation,
                materialized,
            } => {
                let reason = match member_key.as_deref() {
                    Some(key) if !materialized.members.iter().any(|m| m.key == key) => {
                        unmaterialized_member_error(&group_id, key)
                    }
                    _ => format!(
                        "control session for group {group_id} is unavailable; restart to apply"
                    ),
                };
                {
                    let mut running = self.running_config.lock().unwrap();
                    if let Some(path) = running.as_mut().filter(|r| r.generation == generation) {
                        path.selection_revision += 1;
                        let entry =
                            path.group_runtimes
                                .entry(group_id.clone())
                                .or_insert_with(|| GroupRuntime {
                                    group_id: group_id.clone(),
                                    desired_member_key: None,
                                    effective_member_key: None,
                                    members: Vec::new(),
                                    error: None,
                                    stale: false,
                                });
                        entry.desired_member_key = member_key;
                        entry.error = Some(reason.clone());
                        entry.stale = true;
                    }
                }
                self.emit_status().await;
                Err(CommandError(reason))
            }
            RunningGroupTarget::Live {
                generation,
                client,
                materialized,
            } => {
                if let Some(key) = member_key.as_deref()
                    && !materialized.members.iter().any(|m| m.key == key)
                {
                    let reason = unmaterialized_member_error(&group_id, key);
                    {
                        let mut running = self.running_config.lock().unwrap();
                        if let Some(path) = running.as_mut().filter(|r| r.generation == generation)
                        {
                            path.selection_revision += 1;
                            let entry =
                                path.group_runtimes
                                    .entry(group_id.clone())
                                    .or_insert_with(|| GroupRuntime {
                                        group_id: group_id.clone(),
                                        desired_member_key: None,
                                        effective_member_key: None,
                                        members: Vec::new(),
                                        error: None,
                                        stale: false,
                                    });
                            entry.desired_member_key = Some(key.to_string());
                            entry.error = Some(reason.clone());
                        }
                    }
                    self.emit_status().await;
                    return Err(CommandError(reason));
                }

                let target_member = match member_key.as_deref() {
                    Some(key) => materialized
                        .members
                        .iter()
                        .find(|m| m.key == key)
                        .ok_or_else(|| CommandError(unmaterialized_member_error(&group_id, key)))?,
                    None => materialized.members.first().ok_or_else(|| {
                        CommandError(format!("no selectable member in group {group_id}"))
                    })?,
                };

                let result = client
                    .apply_and_verify_manual(&materialized, target_member)
                    .await;

                let mut invalidate_root = false;
                {
                    let mut running = self.running_config.lock().unwrap();
                    if let Some(path) = running.as_mut().filter(|r| r.generation == generation) {
                        path.selection_revision += 1;
                        let entry =
                            path.group_runtimes
                                .entry(group_id.clone())
                                .or_insert_with(|| GroupRuntime {
                                    group_id: group_id.clone(),
                                    desired_member_key: None,
                                    effective_member_key: None,
                                    members: Vec::new(),
                                    error: None,
                                    stale: false,
                                });
                        entry.desired_member_key =
                            member_key.or_else(|| Some(target_member.key.clone()));
                        let root_changed = match &result {
                            Ok(verified_key) => {
                                let changed = entry.stale
                                    || entry.effective_member_key.as_ref() != Some(verified_key);
                                entry.effective_member_key = Some(verified_key.clone());
                                entry.error = None;
                                entry.stale = false;
                                changed
                            }
                            Err(e) => {
                                entry.error = Some(e.to_string());
                                entry.stale = true;
                                true
                            }
                        };
                        invalidate_root = materialized.is_root && root_changed;
                    }
                }
                if invalidate_root {
                    self.invalidate_root_connectivity();
                }
                self.emit_status().await;
                if let Err(e) = result {
                    return Err(CommandError(format!(
                        "failed to switch member for group {group_id}: {e}"
                    )));
                }
                Ok(Response::Ok)
            }
        }
    }
}
