//! The native proxy-group control plane: materializing launch-only control
//! endpoints into the config copy a core actually runs, and applying and
//! verifying a Manual group's persisted selection against the live core.
//!
//! The semantic config is never touched here: materialization clones it,
//! adds a loopback-only, OS-assigned control endpoint (a per-run bearer
//! secret on sing-box, the documented loopback gRPC boundary on Xray), and
//! the judged artifact, its revision and its hash keep describing the
//! unmaterialized build. Ports and secrets exist only in the running
//! process — never in saved state, records, logs or status.
//!
//! ## Residual control-endpoint identity
//!
//! The startup proof can show that an endpoint knows this launch's group
//! tags; it cannot show that the process answering is the one this launch
//! started. On sing-box the per-run bearer secret is
//! rewritten into the launch's runtime config, so a stale process holding an
//! older secret cannot answer it. Xray's loopback gRPC has no launch
//! authentication, and its group tags come from the compiled config: a stale
//! Xray process running the same config could answer both calls. Distinguishing
//! them needs the launched PID, which the backend is not given (the pidfile is
//! platform-internal), and an unprivileged desktop client cannot inspect the
//! socket owners of a core running under the privileged helper. That residue is
//! accepted: the port stays leased until the proof, the previous runtime config
//! is removed before the new launch, and both processes would run the same
//! config, so a wrong answer misattributes health verdicts to this run and can
//! route live member selections to the wrong process, rather than exposing
//! anything new on a loopback endpoint. The OS bind remains the final arbiter.

use std::time::Duration;

use kasumi_core::enums::CoreEngine;
use kasumi_core::proxy_group::ProxyGroupMode;
use kasumi_core::routing_plan::CompiledRoutingPlan;

use crate::commands::{CommandError, err};

/// One Manual group's launch-time control obligation: the tag routing names
/// in the built config (a sing-box selector or an Xray balancer), the member
/// tags that config lists for it, and the persisted selection resolved to
/// the tag the config actually lists. Resolution against the built config
/// matters on sing-box, where the root profile rides as the shared `proxy`
/// outbound instead of its namespaced member tag. This projection carries
/// no ports or secrets and is safe to persist beside a judged record.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ManualGroupControl {
    pub group_id: String,
    /// The group's display name at launch: part of the structural shape a
    /// live switch may not cross (a rename keeps restart semantics).
    #[serde(default)]
    pub name: String,
    pub config_tag: String,
    pub desired_member_tag: String,
    pub member_tags: Vec<String>,
    /// The persisted selection as a stable member key (the first member
    /// when unset). Records written before the live-switch stage lack it;
    /// the key is then derivable from `desired_member_tag` through
    /// `members` once those are present, and absent entirely on the oldest
    /// records, whose rebuild restores both.
    #[serde(default)]
    pub desired_member_key: Option<String>,
    /// Every member as a stable key beside the config tag the built config
    /// lists for it — the key/tag pair live switching and runtime status
    /// translate through, since the core speaks tags and saved state
    /// speaks keys.
    #[serde(default)]
    pub members: Vec<ManualGroupMemberControl>,
}

/// One member of a [`ManualGroupControl`]: its stable key and the tag the
/// built config lists for it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ManualGroupMemberControl {
    pub key: String,
    pub tag: String,
    /// The profile this member resolved to at launch. The key->profile
    /// mapping is structural: live switching may not cross a change to it.
    #[serde(default)]
    pub profile_id: String,
}

/// The control clients of one running core, by engine. A live selection is
/// a plain HTTP call to a loopback endpoint the core itself serves; the
/// secret (sing-box) never leaves this value.
pub enum RunningControl {
    SingBox(SingBoxClashControl),
    Xray(XrayRoutingControl),
}

impl std::fmt::Debug for RunningControl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RunningControl::SingBox(c) => f
                .debug_tuple("SingBoxClashControl")
                .field(&c.base_url)
                .finish(),
            RunningControl::Xray(c) => f
                .debug_tuple("XrayRoutingControl")
                .field(&c.endpoint)
                .finish(),
        }
    }
}

impl RunningControl {
    /// The loopback `host:port` of this run's control endpoint. Used only
    /// to tell a dead endpoint from a slow one (a TCP connect), never to
    /// talk to an endpoint this run did not materialize.
    pub fn endpoint_addr(&self) -> String {
        match self {
            RunningControl::SingBox(c) => c
                .base_url
                .strip_prefix("http://")
                .unwrap_or(&c.base_url)
                .to_string(),
            RunningControl::Xray(c) => c.addr.clone(),
        }
    }

    /// The per-run launch config file this control plane was materialized
    /// into. The file carries the endpoint (and, on sing-box, its secret),
    /// so its lifecycle is the run's: written owner-only at launch and
    /// removed on stop, failure and replacement.
    pub fn runtime_path(&self) -> &std::path::Path {
        match self {
            RunningControl::SingBox(c) => &c.runtime_path,
            RunningControl::Xray(c) => &c.runtime_path,
        }
    }
}

#[async_trait::async_trait]
impl ProxyGroupControl for RunningControl {
    async fn select(&self, group_tag: &str, member_tag: &str) -> Result<(), String> {
        match self {
            RunningControl::SingBox(c) => c.select(group_tag, member_tag).await,
            RunningControl::Xray(c) => c.select(group_tag, member_tag).await,
        }
    }

    async fn selected(&self, group_tag: &str) -> Result<Option<String>, String> {
        match self {
            RunningControl::SingBox(c) => c.selected(group_tag).await,
            RunningControl::Xray(c) => c.selected(group_tag).await,
        }
    }

    async fn health(&self) -> Result<ControlHealth, String> {
        match self {
            RunningControl::SingBox(c) => c.health().await,
            RunningControl::Xray(c) => c.health().await,
        }
    }
}

/// Set or read back the selected member of one materialized group. Tags are
/// config tags (a selector/balancer tag and one of its member tags), never
/// profile ids: the core is the authority on its own names.
/// One group's launch-time health obligation: its mode beside the member
/// key/tag mapping health polling translates core verdicts through. The
/// Manual subset additionally carries a selection obligation
/// ([`ManualGroupControl`]); an Auto group carries only this, because the
/// core's own choice is its effective member. No ports or secrets: safe to
/// persist beside a judged record.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GroupHealthControl {
    pub group_id: String,
    #[serde(default)]
    pub name: String,
    pub config_tag: String,
    pub mode: ProxyGroupMode,
    #[serde(default)]
    pub members: Vec<ManualGroupMemberControl>,
}

/// One member tag's health as the core reported it: an alive verdict with
/// its delay when the core has probed the member, else the core's own
/// failure reason. `alive: None` means the core has reported no probe
/// result for the tag yet — unknown, not dead.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberHealthObs {
    pub alive: Option<bool>,
    pub delay_ms: Option<u64>,
    pub last_error: Option<String>,
}

/// One health collection from a running core: per-tag member verdicts and
/// the member each group tag currently applies, where the core reports
/// one (a sing-box selector/urltest `now`). Xray's leastPing balancer
/// reports no current member; its effective member is derived by the
/// caller from these same verdicts, never measured locally.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ControlHealth {
    /// Per-tag verdicts in the order the core reported them. Order is
    /// load-bearing: Xray's leastPing tie-breaks equal delays by its own
    /// internal ordering, which the response order mirrors — a HashMap
    /// would silently re-pick winners.
    pub members: Vec<(String, MemberHealthObs)>,
    pub current: std::collections::HashMap<String, String>,
}

#[async_trait::async_trait]
pub trait ProxyGroupControl: Send + Sync {
    async fn select(&self, group_tag: &str, member_tag: &str) -> Result<(), String>;
    /// The member the core currently applies for `group_tag`, when it has
    /// pinned one (Xray reports none until an override is set).
    async fn selected(&self, group_tag: &str) -> Result<Option<String>, String>;
    /// Collect the core's own health verdicts for every member tag it
    /// probes. Read-only: collecting health never selects a member and
    /// never restarts anything.
    async fn health(&self) -> Result<ControlHealth, String> {
        let _ = self;
        Err("this control endpoint reports no health surface".into())
    }
}

/// A launched config plus the control client its endpoints were built for.
/// The config is the launch copy: the semantic artifact it was cloned from
/// is unchanged, so its hash and recorded form never move.
pub struct MaterializedLaunch {
    pub config: serde_json::Value,
    pub control: RunningControl,
    /// The Manual obligations this launch must prove against the live core
    /// before its start may be reported successful.
    pub groups: Vec<ManualGroupControl>,
    /// Every materialized group's health obligation (Manual and Auto), so
    /// an Auto-only launch still gets a control endpoint to poll.
    pub health_groups: Vec<GroupHealthControl>,
    /// The control port reservation: held from materialization through the
    /// startup proof (or teardown of a failed start), so no other in-process
    /// allocation can hand the core's control port to a sibling launch.
    pub port_lease: crate::net::PortLease,
}

impl std::fmt::Debug for MaterializedLaunch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MaterializedLaunch")
            .field("control", &self.control)
            .finish_non_exhaustive()
    }
}

pub fn manual_control_groups(
    engine: CoreEngine,
    config: &serde_json::Value,
    plan: Option<&CompiledRoutingPlan>,
) -> Result<Vec<ManualGroupControl>, CommandError> {
    let Some(plan) = plan else {
        return Ok(Vec::new());
    };
    let mut groups = Vec::new();
    for group in &plan.groups.groups {
        if group.mode != ProxyGroupMode::Manual {
            continue;
        }
        let (member_tags, members) = resolved_group_members(engine, config, group)?;
        let initial = group.initial_member().ok_or_else(|| {
            err(format!(
                "proxy group \"{}\" has no resolved initial member to select",
                group.id
            ))
        })?;
        let desired_member = members
            .iter()
            .find(|member| member.key == initial.key)
            .ok_or_else(|| {
                err(format!(
                    "proxy group \"{}\" selected member is not among its members",
                    group.id
                ))
            })?;
        groups.push(ManualGroupControl {
            group_id: group.id.clone(),
            name: group.name.clone(),
            config_tag: group.tag.clone(),
            desired_member_tag: desired_member.tag.clone(),
            member_tags,
            desired_member_key: Some(initial.key.clone()),
            members,
        });
    }
    Ok(groups)
}

/// Resolve every member of one compiled group to the tag the built config
/// lists for it, beside the config's own member list. On sing-box the
/// group lists members by profile in resolution order, so a root-profile
/// member maps to the shared `proxy` tag the config actually lists; on
/// Xray the compiled member tag is the balancer's own name. A group the
/// config does not list is a build contradiction and fails closed.
fn resolved_group_members(
    engine: CoreEngine,
    config: &serde_json::Value,
    group: &kasumi_core::routing_plan::CompiledProxyGroup,
) -> Result<(Vec<String>, Vec<ManualGroupMemberControl>), CommandError> {
    let member_tags = config_member_tags(engine, config, &group.tag).ok_or_else(|| {
        err(format!(
            "proxy group \"{}\" ({}) is compiled but absent from the built config; refusing to launch without its control surface",
            group.id, group.tag
        ))
    })?;
    let members: Vec<ManualGroupMemberControl> = group
        .members
        .iter()
        .map(|member| {
            let tag = match engine {
                CoreEngine::SingBox => {
                    let profiles = group.member_profile_ids();
                    let index = profiles
                        .iter()
                        .position(|pid| *pid == member.profile_id)
                        .ok_or_else(|| {
                            err(format!(
                                "proxy group \"{}\" member \"{}\" is not among its profiles",
                                group.id, member.key
                            ))
                        })?;
                    member_tags.get(index).cloned().ok_or_else(|| {
                        err(format!(
                            "proxy group \"{}\" selector in the built config does not list member {}",
                            group.id,
                            index + 1
                        ))
                    })?
                }
                CoreEngine::Xray => {
                    if !member_tags.iter().any(|tag| tag == &member.tag) {
                        return Err(err(format!(
                            "proxy group \"{}\" balancer in the built config does not list member \"{}\"",
                            group.id, member.key
                        )));
                    }
                    member.tag.clone()
                }
            };
            Ok(ManualGroupMemberControl {
                key: member.key.clone(),
                tag,
                profile_id: member.profile_id.clone(),
            })
        })
        .collect::<Result<Vec<_>, CommandError>>()?;
    Ok((member_tags, members))
}

/// Derive the health obligations of a compiled launch: every materialized
/// group's member key/tag mapping, Manual and Auto alike. Health polling
/// reads the core's own probe verdicts for these tags; the projection
/// carries no ports or secrets and is safe to persist beside a judged
/// record. A group the config does not list fails closed like the Manual
/// selection projection.
pub fn health_control_groups(
    engine: CoreEngine,
    config: &serde_json::Value,
    plan: Option<&CompiledRoutingPlan>,
) -> Result<Vec<GroupHealthControl>, CommandError> {
    let Some(plan) = plan else {
        return Ok(Vec::new());
    };
    let mut groups = Vec::new();
    for group in &plan.groups.groups {
        let (_, members) = resolved_group_members(engine, config, group)?;
        groups.push(GroupHealthControl {
            group_id: group.id.clone(),
            name: group.name.clone(),
            config_tag: group.tag.clone(),
            mode: group.mode,
            members,
        });
    }
    Ok(groups)
}

/// The member tags a built config lists for `config_tag`: a sing-box
/// selector's or urltest's `outbounds`, an Xray balancer's `selector`.
fn config_member_tags(
    engine: CoreEngine,
    config: &serde_json::Value,
    config_tag: &str,
) -> Option<Vec<String>> {
    let list = match engine {
        CoreEngine::SingBox => config
            .get("outbounds")?
            .as_array()?
            .iter()
            .find(|ob| {
                matches!(
                    ob.get("type").and_then(|t| t.as_str()),
                    Some("selector") | Some("urltest")
                ) && ob.get("tag").and_then(|t| t.as_str()) == Some(config_tag)
            })?
            .get("outbounds")?,
        CoreEngine::Xray => config
            .get("routing")?
            .get("balancers")?
            .as_array()?
            .iter()
            .find(|b| b.get("tag").and_then(|t| t.as_str()) == Some(config_tag))?
            .get("selector")?,
    };
    let mut tags = Vec::new();
    for entry in list.as_array()? {
        tags.push(entry.as_str()?.to_string());
    }
    Some(tags)
}

/// A persisted projection must still name members the config it rides
/// beside actually lists — a record whose config was swapped under it must
/// not steer a selection the running core cannot make.
pub fn validate_control_groups(
    engine: CoreEngine,
    config: &serde_json::Value,
    groups: &[ManualGroupControl],
) -> Result<(), CommandError> {
    for group in groups {
        let listed = config_member_tags(engine, config, &group.config_tag).ok_or_else(|| {
            err(format!(
                "recorded control group \"{}\" ({}) is absent from the built config",
                group.group_id, group.config_tag
            ))
        })?;
        if !listed.iter().any(|tag| tag == &group.desired_member_tag)
            || !group
                .member_tags
                .iter()
                .all(|tag| listed.iter().any(|listed| listed == tag))
            || !group
                .members
                .iter()
                .all(|member| listed.iter().any(|listed| listed == &member.tag))
        {
            return Err(err(format!(
                "recorded control group \"{}\" names members its built config does not list",
                group.group_id
            )));
        }
    }
    Ok(())
}

/// Whether a built config carries any materialized group shape at all —
/// used to detect a pre-control-plane judged record that still needs its
/// selection projection rebuilt from the state at its own revision.
/// Whether a built config carries a shape only a Manual group produces —
/// a sing-box `selector`, or an Xray balancer on the round-robin strategy
/// (the strategy Xray itself defaults to when absent). Auto-only configs
/// (`urltest` / `leastPing`) need no selection proof, so a pre-control-plane
/// record carrying one must not be rejected for lacking a projection.
pub fn config_needs_manual_projection(engine: CoreEngine, config: &serde_json::Value) -> bool {
    match engine {
        CoreEngine::SingBox => config
            .get("outbounds")
            .and_then(|o| o.as_array())
            .is_some_and(|outbounds| {
                outbounds
                    .iter()
                    .any(|ob| ob.get("type").and_then(|t| t.as_str()) == Some("selector"))
            }),
        CoreEngine::Xray => config
            .get("routing")
            .and_then(|r| r.get("balancers"))
            .and_then(|b| b.as_array())
            .is_some_and(|balancers| {
                balancers.iter().any(|balancer| {
                    balancer
                        .get("strategy")
                        .and_then(|s| s.get("type"))
                        .and_then(|t| t.as_str())
                        .is_none_or(|kind| kind == "roundRobin")
                })
            }),
    }
}

pub fn config_has_groups(engine: CoreEngine, config: &serde_json::Value) -> bool {
    match engine {
        CoreEngine::SingBox => config
            .get("outbounds")
            .and_then(|o| o.as_array())
            .is_some_and(|outbounds| {
                outbounds.iter().any(|ob| {
                    matches!(
                        ob.get("type").and_then(|t| t.as_str()),
                        Some("selector") | Some("urltest")
                    )
                })
            }),
        CoreEngine::Xray => config
            .get("routing")
            .and_then(|r| r.get("balancers"))
            .and_then(|b| b.as_array())
            .is_some_and(|balancers| !balancers.is_empty()),
    }
}

/// An OS-assigned loopback port for the launch control endpoint, leased in
/// the process-wide registry: the port stays reserved while the core starts and
/// is proven reachable, and is released when the lease drops on success, a
/// failed start or teardown. A foreign process can still take the port between
/// our probe and the core's bind; that surfaces as a failed start, never as a
/// silently shared endpoint.
async fn loopback_ephemeral_port(
    reserved: &[u16],
) -> Result<(u16, crate::net::PortLease), CommandError> {
    let lease = crate::net::lease_ephemeral_port(reserved)
        .await
        .map_err(|e| err(format!("cannot reserve a loopback control port: {e}")))?;
    Ok((lease.base(), lease))
}

/// The inbound listen ports a semantic config itself will bind: sing-box
/// `listen_port`, Xray `port`. The control port must dodge these too —
/// they are free at probe time and taken the moment the core starts.
fn config_listener_ports(config: &serde_json::Value) -> Vec<u16> {
    let mut ports = Vec::new();
    if let Some(inbounds) = config.get("inbounds").and_then(|i| i.as_array()) {
        for inbound in inbounds {
            for key in ["listen_port", "port"] {
                if let Some(port) = inbound.get(key).and_then(|p| p.as_u64()) {
                    ports.push(port as u16);
                }
            }
        }
    }
    ports
}

/// A per-run bearer secret: 32 bytes of OS randomness, hex-encoded. The
/// UUID v4 generator draws from the OS CSPRNG on every platform we build.
fn random_secret() -> String {
    format!(
        "{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    )
}

fn control_client() -> Result<reqwest::Client, CommandError> {
    reqwest::Client::builder()
        .no_proxy()
        .connect_timeout(Duration::from_secs(2))
        .timeout(Duration::from_secs(5))
        .build()
        .map_err(|e| err(format!("cannot build the proxy-group control client: {e}")))
}

/// A persisted health projection must still name members the config it
/// rides beside actually lists, like [`validate_control_groups`].
pub fn validate_health_groups(
    engine: CoreEngine,
    config: &serde_json::Value,
    groups: &[GroupHealthControl],
) -> Result<(), CommandError> {
    for group in groups {
        let listed = config_member_tags(engine, config, &group.config_tag).ok_or_else(|| {
            err(format!(
                "recorded health group \"{}\" ({}) is absent from the built config",
                group.group_id, group.config_tag
            ))
        })?;
        if !group
            .members
            .iter()
            .all(|member| listed.iter().any(|listed| listed == &member.tag))
        {
            return Err(err(format!(
                "recorded health group \"{}\" names members its built config does not list",
                group.group_id
            )));
        }
    }
    Ok(())
}

/// Materialize the launch copy of a semantic config: when at least one
/// group needs its endpoint (a Manual selection to apply, or any group's
/// health to collect), add that engine's loopback control endpoint on an
/// OS-assigned port and return the client for it. Without a materialized
/// group the endpoint would be dead surface, so the launch stays
/// byte-identical to the semantic config (`Ok(None)`). A config that
/// already declares its own API surface fails closed — two owners of one
/// endpoint would make the selection proof meaningless.
pub async fn materialize_launch(
    engine: CoreEngine,
    semantic: &serde_json::Value,
    groups: &[ManualGroupControl],
    health_groups: &[GroupHealthControl],
    runtime_path: &std::path::Path,
    reserved_ports: &[u16],
) -> Result<Option<MaterializedLaunch>, CommandError> {
    if groups.is_empty() && health_groups.is_empty() {
        return Ok(None);
    }
    validate_control_groups(engine, semantic, groups)?;
    validate_health_groups(engine, semantic, health_groups)?;
    let mut reserved: Vec<u16> = reserved_ports.to_vec();
    reserved.extend(config_listener_ports(semantic));
    let (port, port_lease) = loopback_ephemeral_port(&reserved).await?;
    let mut config = semantic.clone();
    let control = match engine {
        CoreEngine::SingBox => {
            let clash_api = config
                .get("experimental")
                .and_then(|e| e.get("clash_api"))
                .filter(|api| !api.as_object().is_some_and(|o| o.is_empty()));
            if clash_api.is_some_and(|api| !api.is_null()) {
                return Err(err(
                    "the sing-box config already declares a clash_api surface; refusing to add a launch control endpoint beside it",
                ));
            }
            let secret = random_secret();
            let origin = format!("http://127.0.0.1:{port}");
            let experimental = config
                .as_object_mut()
                .ok_or_else(|| err("the sing-box config is not an object"))?
                .entry("experimental")
                .or_insert_with(|| serde_json::json!({}));
            let experimental = experimental
                .as_object_mut()
                .ok_or_else(|| err("the sing-box config experimental block is not an object"))?;
            experimental.insert(
                "clash_api".into(),
                serde_json::json!({
                    "external_controller": format!("127.0.0.1:{port}"),
                    "secret": secret,
                    "access_control_allow_origin": [origin],
                    "access_control_allow_private_network": false,
                }),
            );
            RunningControl::SingBox(SingBoxClashControl {
                base_url: format!("http://127.0.0.1:{port}"),
                secret,
                client: control_client()?,
                runtime_path: runtime_path.to_path_buf(),
            })
        }
        CoreEngine::Xray => {
            if config.get("api").is_some_and(|api| !api.is_null()) {
                return Err(err(
                    "the xray config already declares an api surface; refusing to add a launch control endpoint beside it",
                ));
            }
            let tags_api = |list: &serde_json::Value| {
                list.as_array().is_some_and(|entries| {
                    entries
                        .iter()
                        .any(|e| e.get("tag").and_then(|t| t.as_str()) == Some("api"))
                })
            };
            let rules_claim_api = config
                .get("routing")
                .and_then(|r| r.get("rules"))
                .and_then(|rules| rules.as_array())
                .is_some_and(|rules| {
                    rules.iter().any(|rule| {
                        rule.get("inboundTag")
                            .and_then(|tags| tags.as_array())
                            .is_some_and(|tags| tags.iter().any(|tag| tag.as_str() == Some("api")))
                    })
                });
            if config.get("inbounds").is_some_and(tags_api)
                || config.get("outbounds").is_some_and(tags_api)
                || rules_claim_api
            {
                return Err(err(
                    "the xray config already uses the `api` tag; refusing to add a launch control endpoint beside it",
                ));
            }
            // The observatory service exists only beside an observatory
            // app. An Auto group's semantic config carries one probing its
            // own members; a Manual-only launch has none, so the launch
            // copy gains one probing exactly the materialized groups'
            // members, and a mixed launch unions its Manual members into
            // the existing selector — launch-only materialization like the
            // endpoint itself, never part of the semantic config or its
            // hash. The service is registered only when an observatory app
            // is present (semantic or just injected/unioned) and health
            // will be collected; asking for it without the app would make
            // the core refuse the launch.
            let mut services = vec!["RoutingService"];
            if !health_groups.is_empty() {
                let mut subjects: Vec<String> = Vec::new();
                for group in health_groups {
                    for member in &group.members {
                        if !subjects.contains(&member.tag) {
                            subjects.push(member.tag.clone());
                        }
                    }
                }
                if !subjects.is_empty() {
                    // The bare tag also matches by prefix in Xray's
                    // subject matching, and a member tag is its own prefix.
                    let root = config
                        .as_object_mut()
                        .ok_or_else(|| err("the xray config is not an object"))?;
                    let observatory_key = ["observatory", "burstObservatory"]
                        .into_iter()
                        .find(|key| root.get(*key).is_some_and(|v| !v.is_null()));
                    match observatory_key {
                        // A semantic observatory already probes the Auto
                        // members; a Manual group in the same launch must
                        // join it, not be left unobserved beside it. Union
                        // the health subjects into the existing selector
                        // (distinct, existing order first), in the launch
                        // copy only.
                        Some(key) => {
                            let block = root.get_mut(key).and_then(|v| v.as_object_mut());
                            if let Some(block) = block {
                                let selector = block
                                    .entry("subjectSelector".to_string())
                                    .or_insert_with(|| serde_json::json!([]));
                                if let Some(list) = selector.as_array_mut() {
                                    for tag in &subjects {
                                        if !list.iter().any(|t| t.as_str() == Some(tag.as_str())) {
                                            list.push(serde_json::Value::String(tag.clone()));
                                        }
                                    }
                                }
                            }
                        }
                        None => {
                            root.insert(
                                "observatory".into(),
                                serde_json::json!({
                                    "subjectSelector": subjects,
                                    "probeURL": kasumi_core::state::DEFAULT_DELAY_TEST_URL,
                                    "probeInterval": "60s",
                                    "enableConcurrency": true,
                                }),
                            );
                        }
                    }
                }
            }
            let has_observatory = ["observatory", "burstObservatory"]
                .iter()
                .any(|key| config.get(*key).is_some_and(|v| !v.is_null()));
            if has_observatory && !health_groups.is_empty() {
                services.push("ObservatoryService");
            }
            let root = config
                .as_object_mut()
                .ok_or_else(|| err("the xray config is not an object"))?;
            root.insert(
                "api".into(),
                serde_json::json!({
                    "tag": "api",
                    "services": services,
                }),
            );
            let inbounds = root
                .entry("inbounds")
                .or_insert_with(|| serde_json::json!([]));
            let inbounds = inbounds
                .as_array_mut()
                .ok_or_else(|| err("the xray config inbounds are not an array"))?;
            inbounds.push(serde_json::json!({
                "tag": "api",
                "listen": "127.0.0.1",
                "port": port,
                "protocol": "dokodemo-door",
                "settings": { "address": "127.0.0.1" },
            }));
            let routing = root
                .entry("routing")
                .or_insert_with(|| serde_json::json!({ "domainStrategy": "AsIs", "rules": [] }));
            let routing = routing
                .as_object_mut()
                .ok_or_else(|| err("the xray config routing block is not an object"))?;
            let rules = routing
                .entry("rules")
                .or_insert_with(|| serde_json::json!([]))
                .as_array_mut()
                .ok_or_else(|| err("the xray config routing rules are not an array"))?;
            // The API rule must win over any catch-all the launch carries.
            rules.insert(
                0,
                serde_json::json!({
                    "type": "field",
                    "inboundTag": ["api"],
                    "outboundTag": "api",
                }),
            );
            RunningControl::Xray(XrayRoutingControl {
                endpoint: format!("http://127.0.0.1:{port}"),
                addr: format!("127.0.0.1:{port}"),
                runtime_path: runtime_path.to_path_buf(),
            })
        }
    };
    Ok(Some(MaterializedLaunch {
        config,
        control,
        groups: groups.to_vec(),
        health_groups: health_groups.to_vec(),
        port_lease,
    }))
}

/// Prove that `control` is this launch's own control session, retrying until
/// `timeout`. This is the readiness proof for a launch that materialized only
/// health obligations: with no Manual group there is nothing to apply or read
/// back, so the control API itself must answer before the port lease may drop
/// and the run may be published.
///
/// A TCP connect alone would not prove ownership -- any binder that won the
/// port accepts one -- so the proof requires the control surface to recognize
/// every group tag this launch materialized. A foreign endpoint fails that
/// even while it accepts TCP. Health collection is not part of the proof: a
/// failing health read is degraded health later, not evidence that the
/// endpoint belongs to someone else.
///
/// Failing to prove identity by the deadline is deliberately fail-closed: the
/// caller tears the started core down. Publishing instead would adopt an
/// endpoint nobody can attribute, which is exactly the lost-session blind spot
/// this gate exists to prevent -- a wrong listener can keep accepting while
/// health RPCs fail without ever refusing a connection. A start that cannot
/// prove its own session is lost in preference to a run whose management
/// channel may belong to another process. The platform's service state is only
/// an observation: a failed status request, a failed PID read or a failed
/// identity check all report no engine, so none of them is a confirmed exit
/// and none may veto a launch whose control session answers. A truly dead core
/// still fails the control proof. Every await, status request included, draws
/// from the one deadline.
pub async fn wait_until_control_ready<C: ProxyGroupControl + ?Sized>(
    control: &C,
    expected_groups: &[GroupHealthControl],
    timeout: Duration,
    platform: &dyn crate::platform::Platform,
) -> Result<(), String> {
    let deadline = tokio::time::Instant::now() + timeout;
    let mut last_error: Option<String> = None;
    // The last status report named no engine. That is not proof of exit (a
    // failed PID read or identity observation looks the same), so it only
    // shapes the final error; the control proof decides whether the launch
    // survives.
    let mut engine_unobserved = false;
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            let detail = last_error.as_deref().unwrap_or("no control answer arrived");
            if engine_unobserved {
                return Err(format!(
                    "no running engine is observable and the control session could not be verified within {timeout:?}: {detail}"
                ));
            }
            return Err(format!(
                "control session could not be verified within {timeout:?}: {detail}"
            ));
        }
        // The status request is only an observation: cap it to a slice of
        // the remaining budget so a stalled helper cannot consume the whole
        // proof window and starve the control attempt that decides the
        // launch. The absolute deadline still bounds both.
        let status_budget = (remaining / 4)
            .clamp(Duration::from_millis(20), Duration::from_millis(500))
            .min(remaining);
        match tokio::time::timeout(status_budget, platform.service_state()).await {
            Ok(Ok(state)) => engine_unobserved = state.engine.is_none(),
            Ok(Err(_)) => {}
            Err(_) => {
                last_error = Some("the platform status request did not answer in time".into());
            }
        }
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            continue;
        }
        // Identity is the launch's own group tags: only the core running this
        // config knows them. Health collection is deliberately not part of the
        // gate -- a failing health read is degraded health later, not proof
        // that the endpoint is foreign.
        let attempt = async {
            for group in expected_groups {
                control.selected(&group.config_tag).await.map_err(|e| {
                    format!(
                        "the control endpoint does not serve this launch (group {}): {e}",
                        group.group_id
                    )
                })?;
            }
            Ok::<(), String>(())
        };
        match tokio::time::timeout(remaining, attempt).await {
            Ok(Ok(())) => return Ok(()),
            Ok(Err(e)) => last_error = Some(e),
            Err(_) => last_error = Some("the control request timed out".into()),
        }
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            continue;
        }
        tokio::time::sleep(Duration::from_millis(50).min(remaining)).await;
    }
}

/// Apply every Manual selection and read each one back, retrying until
/// `timeout` passes: a just-started core may not be listening yet, and a
/// readback that disagrees is the same kind of not-yet proof. Only a core
/// that ends on the persisted member returns `Ok` — callers tear the start
/// down on `Err`, so a failed verification never leaves an unintended
/// core-chosen member effective.
pub async fn apply_and_verify_startup(
    control: &dyn ProxyGroupControl,
    groups: &[ManualGroupControl],
    timeout: Duration,
) -> Result<(), String> {
    // One absolute deadline for the whole proof: every RPC and every retry
    // sleep draws from it, so a slow-but-eventually-successful call that
    // lands after the deadline is a failure, not a pass. A just-started
    // core may not be listening yet, hence the retries inside it.
    let deadline = tokio::time::Instant::now() + timeout;
    // The first failing attempt records why; later attempts may still
    // legitimately succeed while the deadline allows them.
    let mut last_error: Option<String> = None;
    loop {
        // `attempt` carries this round's outcome; time running out mid-round
        // is a failure, never the `Ok` it was initialized with, and a round
        // only passes when every group was actually verified in it.
        let mut attempt: Result<(), String> = Ok(());
        let mut completed = 0usize;
        for group in groups {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                attempt = Err("startup selection timed out".into());
                break;
            }
            let step = async {
                control
                    .select(&group.config_tag, &group.desired_member_tag)
                    .await?;
                let readback = control.selected(&group.config_tag).await?;
                match readback.as_deref() {
                    Some(tag) if tag == group.desired_member_tag.as_str() => Ok(()),
                    other => Err(format!(
                        "proxy group \"{}\" readback is {other:?}, expected {:?}",
                        group.group_id, group.desired_member_tag
                    )),
                }
            };
            match tokio::time::timeout(remaining, step).await {
                Ok(Ok(())) => completed += 1,
                Ok(Err(e)) => {
                    attempt = Err(e);
                    break;
                }
                // In-flight call outlived the deadline; a recorded
                // failure from this round says more than the bare timeout.
                Err(_) => {
                    attempt = Err("startup selection timed out".into());
                    break;
                }
            }
        }
        if attempt.is_ok() && completed == groups.len() {
            return Ok(());
        }
        if attempt.is_ok() {
            attempt = Err("startup selection timed out".into());
        }
        match attempt {
            Ok(()) => return Ok(()),
            Err(e) => {
                // A concrete RPC/readback failure is the reason; the bare
                // timeout only replaces it when nothing better is known.
                let keep_previous = e.contains("timed out")
                    && last_error
                        .as_deref()
                        .is_some_and(|prev| !prev.contains("timed out"));
                if !keep_previous {
                    last_error = Some(e);
                }
            }
        }
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            let last_error = last_error
                .as_deref()
                .unwrap_or("the proof ran out of time before an attempt completed");
            return Err(format!(
                "startup selection could not be verified within {}s: {last_error}",
                timeout.as_secs()
            ));
        }
        tokio::time::sleep(remaining.min(Duration::from_millis(200))).await;
    }
}

/// The verified outcome of one live Manual member switch, in the core's
/// own member tags. `effective_known` is false only when no successful
/// readback could name the member the core now applies — an ambiguous
/// result the caller must surface as unknown, never as the previous
/// member it merely hopes survived.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberSwitchOutcome {
    pub effective_member_tag: Option<String>,
    pub effective_known: bool,
    pub error: Option<String>,
    /// The core may have sat on a temporary member during this attempt
    /// (a rollback was needed): probes from that window describe the
    /// temporary path, not the final one.
    pub transient: bool,
}

/// Switch one materialized Manual group to `desired_tag` on the live core
/// and read the result back, without any restart. `previous_tag` is the
/// member last verified effective, when one is known.
///
/// A refused selection whose readback still names the previous member is
/// a clean failure: the previous member stays effective and the refusal
/// is the error. The dangerous case is a selection (or its readback)
/// failing ambiguously — the remote may already apply the new member —
/// so the switch rolls back to the previous member and verifies that
/// readback before claiming it. Only a verified rollback readback may
/// report the previous member effective; anything less reports the
/// effective member unknown with the original failure kept beside the
/// rollback failure. A successful readback at any point is knowledge:
/// whatever member it names is reported effective (known), with the
/// switch failure as the error when it is not the desired one.
pub async fn switch_member(
    control: &dyn ProxyGroupControl,
    config_tag: &str,
    desired_tag: &str,
    previous_tag: Option<&str>,
) -> MemberSwitchOutcome {
    let rollback = |failure: String| {
        let previous = previous_tag.map(str::to_string);
        async move {
            let Some(previous_tag) = previous else {
                return MemberSwitchOutcome {
                    transient: true,
                    effective_member_tag: None,
                    effective_known: false,
                    error: Some(failure),
                };
            };
            if let Err(e) = control.select(config_tag, &previous_tag).await {
                // Even a failed rollback selection may have landed before
                // its error; only the readback below can say where the
                // core stands now.
                let failure = format!("{failure}; rollback selection failed: {e}");
                return match control.selected(config_tag).await {
                    Ok(Some(tag)) => MemberSwitchOutcome {
                        transient: true,
                        effective_member_tag: Some(tag),
                        effective_known: true,
                        error: Some(failure),
                    },
                    _ => MemberSwitchOutcome {
                        transient: true,
                        effective_member_tag: None,
                        effective_known: false,
                        error: Some(failure),
                    },
                };
            }
            match control.selected(config_tag).await {
                Ok(Some(tag)) if tag == previous_tag => MemberSwitchOutcome {
                    transient: true,
                    effective_member_tag: Some(tag),
                    effective_known: true,
                    error: Some(format!("{failure}; rolled back to the previous member")),
                },
                Ok(Some(tag)) => MemberSwitchOutcome {
                    transient: true,
                    effective_member_tag: Some(tag),
                    effective_known: true,
                    error: Some(format!("{failure}; rollback readback names another member")),
                },
                _ => MemberSwitchOutcome {
                    transient: true,
                    effective_member_tag: None,
                    effective_known: false,
                    error: Some(format!(
                        "{failure}; rollback to the previous member could not be verified"
                    )),
                },
            }
        }
    };

    let select_failure = match control.select(config_tag, desired_tag).await {
        Ok(()) => None,
        Err(e) => Some(format!(
            "selecting member \"{desired_tag}\" for \"{config_tag}\" failed: {e}"
        )),
    };
    // One readback decides what the selection actually did, whether the
    // select call itself reported success or not: a transport error after
    // the remote applied is indistinguishable from a refusal without it.
    let (readback, readback_failure) = match control.selected(config_tag).await {
        Ok(Some(tag)) => (Some(tag), None),
        Ok(None) => (
            None,
            Some(format!(
                "readback for \"{config_tag}\" named no selected member"
            )),
        ),
        Err(e) => (
            None,
            Some(format!("readback for \"{config_tag}\" failed: {e}")),
        ),
    };
    if let Some(tag) = &readback {
        if tag == desired_tag {
            return MemberSwitchOutcome {
                transient: false,
                effective_member_tag: Some(tag.clone()),
                effective_known: true,
                error: None,
            };
        }
        if Some(tag.as_str()) == previous_tag {
            let failure = select_failure.unwrap_or_else(|| {
                readback_failure.clone().unwrap_or_else(|| {
                    format!(
                        "readback for \"{config_tag}\" is \"{tag}\", expected \"{desired_tag}\""
                    )
                })
            });
            return MemberSwitchOutcome {
                transient: false,
                effective_member_tag: Some(tag.clone()),
                effective_known: true,
                error: Some(failure),
            };
        }
        // The core verifiably applies some other member: that readback is
        // knowledge, but the switch failed, so roll back to the previous
        // member when one is known and let its verification decide.
        let failure = select_failure.unwrap_or_else(|| {
            format!("readback for \"{config_tag}\" is \"{tag}\", expected \"{desired_tag}\"")
        });
        return if previous_tag.is_some() {
            rollback(failure).await
        } else {
            MemberSwitchOutcome {
                transient: true,
                effective_member_tag: Some(tag.clone()),
                effective_known: true,
                error: Some(failure),
            }
        };
    }
    // No readback named a member: the selection may or may not have
    // landed, so the previous member may only be claimed through a
    // verified rollback, never assumed.
    let failure = select_failure.unwrap_or_else(|| {
        readback_failure.unwrap_or_else(|| {
            format!("switching \"{config_tag}\" to \"{desired_tag}\" could not be verified")
        })
    });
    rollback(failure).await
}

/// Percent-encode one URL path segment (Clash API proxy names are tags,
/// which may carry `:`, `/` or other reserved characters).
fn quote_segment(segment: &str) -> String {
    let mut out = String::with_capacity(segment.len());
    for byte in segment.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(byte as char)
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

/// The sing-box Clash API client: bearer-authenticated selector control on
/// the loopback endpoint materialization added to this run's config.
pub struct SingBoxClashControl {
    base_url: String,
    secret: String,
    client: reqwest::Client,
    runtime_path: std::path::PathBuf,
}

impl std::fmt::Debug for SingBoxClashControl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SingBoxClashControl")
            .field("base_url", &self.base_url)
            .finish_non_exhaustive()
    }
}

impl SingBoxClashControl {
    pub fn new(
        base_url: String,
        secret: String,
        runtime_path: std::path::PathBuf,
    ) -> Result<Self, String> {
        Ok(Self {
            base_url,
            secret,
            client: control_client().map_err(|e| e.message)?,
            runtime_path,
        })
    }

    fn proxy_url(&self, group_tag: &str) -> String {
        format!("{}/proxies/{}", self.base_url, quote_segment(group_tag))
    }
}

#[async_trait::async_trait]
impl ProxyGroupControl for SingBoxClashControl {
    async fn select(&self, group_tag: &str, member_tag: &str) -> Result<(), String> {
        let response = self
            .client
            .put(self.proxy_url(group_tag))
            .bearer_auth(&self.secret)
            .header("content-type", "application/json")
            .body(serde_json::json!({ "name": member_tag }).to_string())
            .send()
            .await
            .map_err(|e| format!("sing-box clash api select request failed: {e}"))?;
        if response.status().is_success() {
            Ok(())
        } else {
            Err(format!(
                "sing-box clash api rejected the selection for \"{group_tag}\" (HTTP {})",
                response.status()
            ))
        }
    }

    async fn selected(&self, group_tag: &str) -> Result<Option<String>, String> {
        let response = self
            .client
            .get(self.proxy_url(group_tag))
            .bearer_auth(&self.secret)
            .send()
            .await
            .map_err(|e| format!("sing-box clash api readback request failed: {e}"))?;
        if !response.status().is_success() {
            return Err(format!(
                "sing-box clash api rejected the readback for \"{group_tag}\" (HTTP {})",
                response.status()
            ));
        }
        let text = response
            .text()
            .await
            .map_err(|e| format!("sing-box clash api readback failed: {e}"))?;
        let body: serde_json::Value = serde_json::from_str(&text)
            .map_err(|e| format!("sing-box clash api readback is not JSON: {e}"))?;
        Ok(body
            .get("now")
            .and_then(|now| now.as_str())
            .map(str::to_string))
    }

    async fn health(&self) -> Result<ControlHealth, String> {
        // One list call covers every group and member: the Clash API
        // reports each proxy's delay history and each group's current
        // member in the same document, so a poll stays a bounded single
        // request however many groups are materialized.
        let response = self
            .client
            .get(format!("{}/proxies", self.base_url))
            .bearer_auth(&self.secret)
            .send()
            .await
            .map_err(|e| format!("sing-box clash api health request failed: {e}"))?;
        if !response.status().is_success() {
            return Err(format!(
                "sing-box clash api rejected the health read (HTTP {})",
                response.status()
            ));
        }
        let text = response
            .text()
            .await
            .map_err(|e| format!("sing-box clash api health read failed: {e}"))?;
        let body: serde_json::Value = serde_json::from_str(&text)
            .map_err(|e| format!("sing-box clash api health read is not JSON: {e}"))?;
        let mut health = ControlHealth::default();
        let Some(proxies) = body.get("proxies").and_then(|p| p.as_object()) else {
            return Err("sing-box clash api health read has no proxies".into());
        };
        for (tag, proxy) in proxies {
            // The newest history entry is the core's last probe verdict:
            // a positive delay is alive, zero is a failed or never-run
            // probe, and no history at all is unknown rather than dead.
            let obs = match proxy
                .get("history")
                .and_then(|h| h.as_array())
                .and_then(|h| h.last())
            {
                Some(entry) => {
                    let delay = entry.get("delay").and_then(|d| d.as_u64()).unwrap_or(0);
                    MemberHealthObs {
                        alive: Some(delay > 0),
                        delay_ms: (delay > 0).then_some(delay),
                        // The history carries no failure reason; the dead
                        // verdict itself is the explicit signal.
                        last_error: None,
                    }
                }
                None => MemberHealthObs {
                    alive: None,
                    delay_ms: None,
                    last_error: None,
                },
            };
            health.members.push((tag.clone(), obs));
            if let Some(now) = proxy.get("now").and_then(|n| n.as_str()) {
                health.current.insert(tag.clone(), now.to_string());
            }
        }
        Ok(health)
    }
}

/// The minimal protobuf wire codec the Xray RoutingService calls need.
/// Field numbers come from the vendored proto (see
/// `protos/xray/app/router/command/command.proto`); encoding is
/// length-delimited strings only, decoding walks fields generically.
pub(crate) mod xray_wire {
    pub fn encode_string_field(field: u32, value: &str) -> Vec<u8> {
        let mut out = Vec::new();
        encode_varint(&mut out, ((field << 3) | 2) as u64);
        encode_varint(&mut out, value.len() as u64);
        out.extend_from_slice(value.as_bytes());
        out
    }

    #[cfg(test)]
    #[cfg(test)]
    pub fn encode_message_field(field: u32, message: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        encode_varint(&mut out, ((field << 3) | 2) as u64);
        encode_varint(&mut out, message.len() as u64);
        out.extend_from_slice(message);
        out
    }

    #[cfg(test)]
    pub fn encode_varint_field(field: u32, value: u64) -> Vec<u8> {
        let mut out = Vec::new();
        encode_varint(&mut out, (field << 3) as u64);
        encode_varint(&mut out, value);
        out
    }

    fn encode_varint(out: &mut Vec<u8>, mut value: u64) {
        loop {
            let byte = (value & 0x7f) as u8;
            value >>= 7;
            if value == 0 {
                out.push(byte);
                return;
            }
            out.push(byte | 0x80);
        }
    }

    fn read_varint(bytes: &[u8], pos: &mut usize) -> Option<u64> {
        let mut value: u64 = 0;
        let mut shift = 0;
        loop {
            let byte = *bytes.get(*pos)?;
            *pos += 1;
            value |= ((byte & 0x7f) as u64) << shift;
            if byte & 0x80 == 0 {
                return Some(value);
            }
            shift += 7;
            if shift >= 64 {
                return None;
            }
        }
    }

    /// The first length-delimited field `field` in a message, as raw bytes.
    pub fn message_field(bytes: &[u8], field: u64) -> Option<&[u8]> {
        walk(bytes, field).next().map(|(_, value)| value)
    }

    /// Every length-delimited occurrence of `field`, in order.
    pub fn repeated_message_fields(bytes: &[u8], field: u64) -> Vec<&[u8]> {
        walk(bytes, field).map(|(_, value)| value).collect()
    }

    /// The first varint occurrence of `field` (`bool`/`int64` scalars).
    pub fn varint_field(bytes: &[u8], field: u64) -> Option<u64> {
        varint_walk(bytes, field).next()
    }

    fn varint_walk<'a>(bytes: &'a [u8], wanted: u64) -> impl Iterator<Item = u64> + 'a {
        let mut pos = 0usize;
        std::iter::from_fn(move || {
            loop {
                let tag = read_varint(bytes, &mut pos)?;
                let number = tag >> 3;
                match tag & 7 {
                    0 => {
                        let value = read_varint(bytes, &mut pos)?;
                        if number == wanted {
                            return Some(value);
                        }
                    }
                    2 => {
                        let len = usize::try_from(read_varint(bytes, &mut pos)?).ok()?;
                        pos = pos.checked_add(len)?;
                        if pos > bytes.len() {
                            return None;
                        }
                    }
                    1 => pos = pos.checked_add(8)?,
                    5 => pos = pos.checked_add(4)?,
                    _ => return None,
                }
            }
        })
    }

    /// Every length-delimited occurrence of `field`, in order.
    #[cfg(test)]
    pub fn string_fields(bytes: &[u8], field: u64) -> Vec<String> {
        walk(bytes, field)
            .filter_map(|(_, value)| String::from_utf8(value.to_vec()).ok())
            .collect()
    }

    fn walk<'a>(bytes: &'a [u8], wanted: u64) -> impl Iterator<Item = (u64, &'a [u8])> + 'a {
        let mut pos = 0usize;
        std::iter::from_fn(move || {
            while pos < bytes.len() {
                let tag = read_varint(bytes, &mut pos)?;
                let number = tag >> 3;
                match tag & 7 {
                    2 => {
                        let len = usize::try_from(read_varint(bytes, &mut pos)?).ok()?;
                        let end = pos.checked_add(len)?;
                        let value = bytes.get(pos..end)?;
                        pos = end;
                        if number == wanted {
                            return Some((number, value));
                        }
                    }
                    0 => {
                        read_varint(bytes, &mut pos)?;
                    }
                    1 => pos = pos.checked_add(8)?,
                    5 => pos = pos.checked_add(4)?,
                    _ => return None,
                }
            }
            None
        })
    }

    /// One gRPC frame: compression flag 0 + big-endian length + payload.
    pub fn grpc_frame(payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(payload.len() + 5);
        out.push(0);
        out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    /// The payloads of every uncompressed frame in a gRPC response body.
    pub fn grpc_unframe(body: &[u8]) -> Result<Vec<Vec<u8>>, String> {
        let mut payloads = Vec::new();
        let mut pos = 0usize;
        while pos < body.len() {
            // Frame byte 0 is the compression flag: only uncompressed
            // frames are understood, and a compressed one must fail
            // closed rather than be misparsed as payload.
            if body[pos] != 0 {
                return Err(format!(
                    "unsupported gRPC frame compression flag {}",
                    body[pos]
                ));
            }
            let len = usize::try_from(u32::from_be_bytes(
                body.get(pos + 1..pos + 5)
                    .ok_or("truncated gRPC frame")?
                    .try_into()
                    .map_err(|_| "truncated gRPC frame")?,
            ))
            .map_err(|_| "oversized gRPC frame")?;
            let end = pos
                .checked_add(5)
                .and_then(|start| start.checked_add(len))
                .ok_or("oversized gRPC frame")?;
            payloads.push(
                body.get(pos + 5..end)
                    .ok_or("truncated gRPC frame")?
                    .to_vec(),
            );
            pos = end;
        }
        Ok(payloads)
    }

    /// The balancer override target of a GetBalancerInfo response payload:
    /// `BalancerMsg` (field 1), its `override` (field 5), that message's
    /// `target` (field 2). Empty means no override is pinned.
    pub fn override_target(response_payload: &[u8]) -> Option<String> {
        let balancer = message_field(response_payload, 1)?;
        let over = message_field(balancer, 5)?;
        let target = message_field(over, 2)?;
        String::from_utf8(target.to_vec()).ok()
    }
}

/// The Xray router control client: balancer override and readback over the
/// loopback gRPC endpoint materialization added to this run's config. The
/// endpoint has no credential — loopback bind is the whole boundary, as
/// documented for the Xray API.
pub struct XrayRoutingControl {
    runtime_path: std::path::PathBuf,
    endpoint: String,
    /// The `host:port` authority behind `endpoint`, for the raw HTTP/2
    /// connection: gRPC trailers carry the status, and the HTTP client we
    /// already carry does not surface trailers.
    addr: String,
}

impl std::fmt::Debug for XrayRoutingControl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("XrayRoutingControl")
            .field("endpoint", &self.endpoint)
            .finish_non_exhaustive()
    }
}

impl XrayRoutingControl {
    pub fn new(endpoint: String, runtime_path: std::path::PathBuf) -> Result<Self, String> {
        let addr = endpoint
            .strip_prefix("http://")
            .ok_or_else(|| {
                format!("xray routing endpoint is not an http loopback url: {endpoint}")
            })?
            .to_string();
        Ok(Self {
            endpoint,
            addr,
            runtime_path,
        })
    }

    async fn call(&self, method: &str, payload: Vec<u8>) -> Result<Vec<u8>, String> {
        self.call_service("xray.app.router.command.RoutingService", method, payload)
            .await
    }

    async fn call_service(
        &self,
        service: &str,
        method: &str,
        payload: Vec<u8>,
    ) -> Result<Vec<u8>, String> {
        let exchange = self.exchange(service, method, payload);
        let (http_status, body, trailers) = tokio::time::timeout(Duration::from_secs(5), exchange)
            .await
            .map_err(|_| format!("xray routing api {method} timed out"))??;
        // Trailers carry the gRPC status; headers alone would miss it.
        let grpc_status = trailers
            .get("grpc-status")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let grpc_message = trailers
            .get("grpc-message")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        if grpc_status.as_deref() != Some("0") {
            let shown = grpc_status.as_deref().unwrap_or("missing");
            let detail = grpc_message.unwrap_or_default();
            return Err(if detail.is_empty() {
                format!("xray routing api {method} failed (gRPC status {shown})")
            } else {
                format!("xray routing api {method} failed (gRPC status {shown}): {detail}")
            });
        }
        if !http_status.is_success() {
            return Err(format!(
                "xray routing api {method} failed (HTTP {http_status})"
            ));
        }
        let payloads = xray_wire::grpc_unframe(&body)
            .map_err(|e| format!("xray routing api {method} returned an unusable frame: {e}"))?;
        Ok(payloads.into_iter().next().unwrap_or_default())
    }

    /// One request over a fresh HTTP/2 connection: control calls are rare
    /// (startup proof today, a user switch later), so holding a session
    /// open would buy nothing and would outlive the run it belongs to.
    async fn exchange(
        &self,
        service: &str,
        method: &str,
        payload: Vec<u8>,
    ) -> Result<(http::StatusCode, Vec<u8>, http::HeaderMap), String> {
        let stream = tokio::net::TcpStream::connect(&self.addr)
            .await
            .map_err(|e| format!("xray routing api {method} request failed: {e}"))?;
        let (mut client, connection) = h2::client::handshake(stream)
            .await
            .map_err(|e| format!("xray routing api {method} handshake failed: {e}"))?;
        tokio::spawn(async move {
            let _ = connection.await;
        });
        let request = http::Request::builder()
            .method(http::Method::POST)
            .uri(format!("{}/{service}/{method}", self.endpoint))
            .header("content-type", "application/grpc")
            .header("te", "trailers")
            .body(())
            .map_err(|e| format!("xray routing api {method} request is invalid: {e}"))?;
        let (response_future, mut send_stream) = client
            .send_request(request, false)
            .map_err(|e| format!("xray routing api {method} request failed: {e}"))?;
        send_stream
            .send_data(bytes::Bytes::from(xray_wire::grpc_frame(&payload)), true)
            .map_err(|e| format!("xray routing api {method} request failed: {e}"))?;
        let response = response_future
            .await
            .map_err(|e| format!("xray routing api {method} response failed: {e}"))?;
        let status = response.status();
        let mut headers = response.headers().clone();
        let mut recv_stream = response.into_body();
        let mut body = Vec::new();
        loop {
            match recv_stream.data().await {
                Some(Ok(chunk)) => {
                    // Hand the consumed capacity straight back: the peer's
                    // send window (64KiB by default) only refills as the
                    // receiver releases it, so a larger health response
                    // would otherwise stall mid-stream.
                    let consumed = chunk.len();
                    recv_stream
                        .flow_control()
                        .release_capacity(consumed)
                        .map_err(|e| format!("xray routing api {method} response failed: {e}"))?;
                    body.extend_from_slice(&chunk);
                }
                None => break,
                Some(Err(e)) => {
                    return Err(format!("xray routing api {method} response failed: {e}"));
                }
            }
        }
        let trailers = recv_stream
            .trailers()
            .await
            .map_err(|e| format!("xray routing api {method} response failed: {e}"))?
            .unwrap_or_default();
        // A trailers-only response carries the gRPC status in the initial
        // headers instead; accept either home for it.
        for (name, value) in trailers.iter() {
            headers.insert(name.clone(), value.clone());
        }
        Ok((status, body, headers))
    }
}

#[async_trait::async_trait]
impl ProxyGroupControl for XrayRoutingControl {
    async fn select(&self, group_tag: &str, member_tag: &str) -> Result<(), String> {
        let mut payload = xray_wire::encode_string_field(1, group_tag);
        payload.extend(xray_wire::encode_string_field(2, member_tag));
        self.call("OverrideBalancerTarget", payload).await?;
        Ok(())
    }

    async fn selected(&self, group_tag: &str) -> Result<Option<String>, String> {
        let payload = xray_wire::encode_string_field(1, group_tag);
        let response = self.call("GetBalancerInfo", payload).await?;
        Ok(xray_wire::override_target(&response).filter(|target| !target.is_empty()))
    }

    async fn health(&self) -> Result<ControlHealth, String> {
        // One observatory read covers every observed outbound. Field
        // numbers are the vendored observatory proto's (OutboundStatus:
        // alive=1, delay=2, last_error_reason=3, outbound_tag=4).
        let response = self
            .call_service(
                "xray.core.app.observatory.command.ObservatoryService",
                "GetOutboundStatus",
                Vec::new(),
            )
            .await?;
        let result = xray_wire::message_field(&response, 1).ok_or_else(|| {
            "xray observatory api health read has no observation result".to_string()
        })?;
        let mut health = ControlHealth::default();
        for status in xray_wire::repeated_message_fields(result, 1) {
            let Some(tag) = xray_wire::message_field(status, 4)
                .and_then(|tag| String::from_utf8(tag.to_vec()).ok())
                .filter(|tag| !tag.is_empty())
            else {
                continue;
            };
            let alive = xray_wire::varint_field(status, 1).unwrap_or(0) != 0;
            let delay = xray_wire::varint_field(status, 2).unwrap_or(0);
            let last_error = xray_wire::message_field(status, 3)
                .and_then(|reason| String::from_utf8(reason.to_vec()).ok())
                .filter(|reason| !reason.is_empty());
            health.members.push((
                tag,
                MemberHealthObs {
                    alive: Some(alive),
                    delay_ms: alive.then_some(delay),
                    last_error,
                },
            ));
        }
        Ok(health)
    }
}

/// Fake control endpoints for tests: a Clash API HTTP server and an Xray
/// RoutingService gRPC server with the same observable contract as the
/// cores (selector readback, balancer override), plus failure modes the
/// startup proof must survive by refusing. Shared by the module tests and
/// the recording platform in the service tests, whose fake core serves
/// these on the materialized launch port.
#[cfg(test)]
pub(crate) mod fake {
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex as StdMutex};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::xray_wire;

    #[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
    pub enum Mode {
        #[default]
        Normal,
        /// Selections are accepted but never take effect: readback keeps
        /// reporting the pre-selection state.
        WrongReadback,
        /// Selections are refused outright.
        RejectSelect,
    }

    #[derive(Debug, Default)]
    pub struct ClashState {
        /// Selector tag -> member tags it lists.
        pub selectors: HashMap<String, Vec<String>>,
        /// Selector tag -> currently selected member (starts at the first).
        pub current: HashMap<String, String>,
        pub secret: String,
        pub mode: Mode,
        /// `METHOD path authorization` per request, for assertions.
        pub seen: Vec<String>,
        /// The next N readbacks fail with a server error even though
        /// selections keep applying — the ambiguous live-switch case.
        pub fail_next_readbacks: usize,
        /// Delay before a selection applies, for race/serialization tests.
        pub select_delay: std::time::Duration,
        pub in_flight_selects: usize,
        pub max_in_flight_selects: usize,
        /// Delay before a health list answers, for cancellation tests.
        pub health_delay: std::time::Duration,
        /// Per-tag delay history (ms, newest last) the health read reports.
        pub histories: HashMap<String, Vec<u64>>,
    }

    pub struct ClashFake {
        pub state: Arc<StdMutex<ClashState>>,
        pub handle: tokio::task::JoinHandle<()>,
        pub port: u16,
    }

    fn percent_decode(segment: &str) -> String {
        let bytes = segment.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'%' && i + 2 < bytes.len() {
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("");
                if let Ok(value) = u8::from_str_radix(hex, 16) {
                    out.push(value);
                    i += 3;
                    continue;
                }
            }
            out.push(bytes[i]);
            i += 1;
        }
        String::from_utf8_lossy(&out).into_owned()
    }

    pub async fn spawn_clash(
        port: u16,
        secret: String,
        selectors: HashMap<String, Vec<String>>,
        mode: Mode,
    ) -> ClashFake {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", port))
            .await
            .unwrap();
        let actual_port = listener.local_addr().unwrap().port();
        let mut current = HashMap::new();
        for (tag, members) in &selectors {
            if let Some(first) = members.first() {
                current.insert(tag.clone(), first.clone());
            }
        }
        let state = Arc::new(StdMutex::new(ClashState {
            selectors,
            current,
            secret,
            mode,
            seen: Vec::new(),
            ..Default::default()
        }));
        let serve_state = state.clone();
        let handle = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let state = serve_state.clone();
                tokio::spawn(async move {
                    // Read one request: headers, then Content-Length body.
                    let mut buf: Vec<u8> = Vec::new();
                    let mut chunk = [0u8; 4096];
                    let header_end = loop {
                        if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break end + 4;
                        }
                        match stream.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => buf.extend_from_slice(&chunk[..n]),
                        }
                    };
                    let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
                    let mut lines = head.lines();
                    let request_line = lines.next().unwrap_or_default().to_string();
                    let mut content_length = 0usize;
                    let mut authorization = String::new();
                    for line in lines {
                        if let Some((name, value)) = line.split_once(':') {
                            let value = value.trim();
                            if name.eq_ignore_ascii_case("content-length") {
                                content_length = value.parse().unwrap_or(0);
                            } else if name.eq_ignore_ascii_case("authorization") {
                                authorization = value.to_string();
                            }
                        }
                    }
                    while buf.len() < header_end + content_length {
                        match stream.read(&mut chunk).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => buf.extend_from_slice(&chunk[..n]),
                        }
                    }
                    let body = String::from_utf8_lossy(
                        &buf[header_end..(header_end + content_length).min(buf.len())],
                    )
                    .into_owned();
                    let mut parts = request_line.split_whitespace();
                    let method = parts.next().unwrap_or_default().to_string();
                    let path = parts.next().unwrap_or_default().to_string();
                    let is_put = method == "PUT";
                    let delay = {
                        let mut st = state.lock().unwrap();
                        if is_put {
                            st.in_flight_selects += 1;
                            st.max_in_flight_selects =
                                st.max_in_flight_selects.max(st.in_flight_selects);
                        }
                        st.select_delay
                    };
                    if is_put && !delay.is_zero() {
                        tokio::time::sleep(delay).await;
                    }
                    let health_delay = state.lock().unwrap().health_delay;
                    if method == "GET" && path == "/proxies" && !health_delay.is_zero() {
                        tokio::time::sleep(health_delay).await;
                    }
                    let (status, payload) = {
                        let mut st = state.lock().unwrap();
                        st.seen.push(format!("{method} {path} {authorization}"));
                        if !st.secret.is_empty() && authorization != format!("Bearer {}", st.secret)
                        {
                            (401, "{}".into())
                        } else {
                            handle_clash(&mut st, &method, &path, &body)
                        }
                    };
                    if is_put {
                        state.lock().unwrap().in_flight_selects -= 1;
                    }
                    let reason = match status {
                        200 => "OK",
                        204 => "No Content",
                        401 => "Unauthorized",
                        404 => "Not Found",
                        _ => "Internal Server Error",
                    };
                    let response = format!(
                        "HTTP/1.1 {status} {reason}\r\ncontent-length: {}\r\ncontent-type: application/json\r\nconnection: close\r\n\r\n{payload}",
                        payload.len()
                    );
                    let _ = stream.write_all(response.as_bytes()).await;
                    let _ = stream.shutdown().await;
                });
            }
        });
        ClashFake {
            state,
            handle,
            port: actual_port,
        }
    }

    fn handle_clash(st: &mut ClashState, method: &str, path: &str, body: &str) -> (u16, String) {
        if path == "/proxies" && method == "GET" {
            let history = |st: &ClashState, tag: &str| {
                st.histories
                    .get(tag)
                    .map(|delays| {
                        delays
                            .iter()
                            .map(|delay| {
                                serde_json::json!({
                                    "time": "2026-01-01T00:00:00Z",
                                    "delay": delay,
                                })
                            })
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default()
            };
            let mut proxies = serde_json::Map::new();
            let mut member_tags: Vec<String> = Vec::new();
            for (tag, members) in &st.selectors {
                proxies.insert(
                    tag.clone(),
                    serde_json::json!({
                        "name": tag,
                        "type": "Selector",
                        "now": st.current.get(tag).cloned().unwrap_or_default(),
                        "all": members,
                        "history": history(st, tag),
                    }),
                );
                for member in members {
                    if !member_tags.contains(member) {
                        member_tags.push(member.clone());
                    }
                }
            }
            for tag in &member_tags {
                proxies.insert(
                    tag.clone(),
                    serde_json::json!({
                        "name": tag,
                        "type": "Shadowsocks",
                        "history": history(st, tag),
                    }),
                );
            }
            for tag in st.histories.keys() {
                if !proxies.contains_key(tag) {
                    proxies.insert(
                        tag.clone(),
                        serde_json::json!({
                            "name": tag,
                            "type": "Shadowsocks",
                            "history": history(st, tag),
                        }),
                    );
                }
            }
            return (200, serde_json::json!({ "proxies": proxies }).to_string());
        }
        let Some(tag) = path.strip_prefix("/proxies/").map(percent_decode) else {
            return (404, "{}".into());
        };
        match method {
            "PUT" => {
                if st.mode == Mode::RejectSelect {
                    return (500, "{}".into());
                }
                let name = serde_json::from_str::<serde_json::Value>(body)
                    .ok()
                    .and_then(|v| v.get("name").and_then(|n| n.as_str()).map(str::to_string));
                let Some(name) = name else {
                    return (400, "{}".into());
                };
                let Some(members) = st.selectors.get(&tag) else {
                    return (404, "{}".into());
                };
                if !members.iter().any(|m| m == &name) {
                    return (400, "{}".into());
                }
                if st.mode == Mode::Normal {
                    st.current.insert(tag, name);
                }
                (204, String::new())
            }
            "GET" => {
                if st.fail_next_readbacks > 0 {
                    st.fail_next_readbacks -= 1;
                    return (500, "{}".into());
                }
                let Some(members) = st.selectors.get(&tag) else {
                    return (404, "{}".into());
                };
                let now = if st.mode == Mode::WrongReadback {
                    members.first().cloned().unwrap_or_default()
                } else {
                    st.current.get(&tag).cloned().unwrap_or_default()
                };
                (
                    200,
                    serde_json::json!({
                        "name": tag,
                        "type": "Selector",
                        "now": now,
                        "all": members,
                    })
                    .to_string(),
                )
            }
            _ => (405, "{}".into()),
        }
    }

    #[derive(Debug, Default)]
    pub struct XrayState {
        /// Balancer tag -> member tags it lists.
        pub balancers: HashMap<String, Vec<String>>,
        pub overrides: HashMap<String, String>,
        /// Outbound tag -> (alive, delay ms, last error) the observatory
        /// read reports, in report order (order is observable behavior:
        /// leastPing tie-breaks follow it).
        pub observations: Vec<(String, (bool, u64, String))>,
        pub mode: Mode,
        /// `METHOD path` per call, for assertions.
        pub seen: Vec<String>,
        /// The next N readbacks fail even though selections keep applying.
        pub fail_next_readbacks: usize,
        /// Delay before a selection applies, for race/serialization tests.
        pub select_delay: std::time::Duration,
        pub in_flight_selects: usize,
        pub max_in_flight_selects: usize,
    }

    impl XrayState {
        /// Set one tag's observatory verdict, preserving report order for
        /// new tags and replacing in place for known ones.
        pub fn set_observation(&mut self, tag: &str, obs: (bool, u64, String)) {
            if let Some((_, existing)) = self.observations.iter_mut().find(|(t, _)| t == tag) {
                *existing = obs;
            } else {
                self.observations.push((tag.to_string(), obs));
            }
        }
    }

    pub struct XrayFake {
        pub state: Arc<StdMutex<XrayState>>,
        pub handle: tokio::task::JoinHandle<()>,
        pub port: u16,
    }

    pub async fn spawn_xray(
        port: u16,
        balancers: HashMap<String, Vec<String>>,
        mode: Mode,
    ) -> XrayFake {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", port))
            .await
            .unwrap();
        let actual_port = listener.local_addr().unwrap().port();
        let state = Arc::new(StdMutex::new(XrayState {
            balancers,
            overrides: HashMap::new(),
            mode,
            seen: Vec::new(),
            ..Default::default()
        }));
        let serve_state = state.clone();
        let handle = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let state = serve_state.clone();
                tokio::spawn(async move {
                    let Ok(mut conn) = h2::server::handshake(stream).await else {
                        return;
                    };
                    while let Some(Ok((request, mut respond))) = conn.accept().await {
                        let state = state.clone();
                        tokio::spawn(async move {
                            let (parts, mut body_stream) = request.into_parts();
                            let path = parts.uri.path().to_string();
                            let mut body = Vec::new();
                            while let Some(Ok(chunk)) = body_stream.data().await {
                                body.extend_from_slice(&chunk);
                            }
                            let is_select = path.ends_with("OverrideBalancerTarget");
                            let delay = {
                                let mut st = state.lock().unwrap();
                                if is_select {
                                    st.in_flight_selects += 1;
                                    st.max_in_flight_selects =
                                        st.max_in_flight_selects.max(st.in_flight_selects);
                                }
                                st.select_delay
                            };
                            if is_select && !delay.is_zero() {
                                tokio::time::sleep(delay).await;
                            }
                            let (status, payload) = handle_xray(&state, &path, &body);
                            if is_select {
                                state.lock().unwrap().in_flight_selects -= 1;
                            }
                            let head = http::Response::builder()
                                .status(200)
                                .header("content-type", "application/grpc")
                                .header("grpc-status", status.to_string())
                                .body(())
                                .unwrap();
                            let Ok(mut send) = respond.send_response(head, false) else {
                                return;
                            };
                            let _ = send.send_data(
                                bytes::Bytes::from(xray_wire::grpc_frame(&payload)),
                                true,
                            );
                        });
                    }
                });
            }
        });
        XrayFake {
            state,
            handle,
            port: actual_port,
        }
    }

    fn handle_xray(state: &Arc<StdMutex<XrayState>>, path: &str, body: &[u8]) -> (u8, Vec<u8>) {
        let frames = match xray_wire::grpc_unframe(body) {
            Ok(frames) => frames,
            Err(_) => return (2, Vec::new()),
        };
        let payload: &[u8] = frames.first().map(|f| f.as_slice()).unwrap_or(&[]);
        let mut st = state.lock().unwrap();
        let method = path.rsplit('/').next().unwrap_or_default();
        st.seen.push(format!("POST {path}"));
        match method {
            "OverrideBalancerTarget" => {
                if st.mode == Mode::RejectSelect {
                    return (2, Vec::new());
                }
                let balancer = xray_wire::string_fields(payload, 1)
                    .into_iter()
                    .next()
                    .unwrap_or_default();
                let target = xray_wire::string_fields(payload, 2)
                    .into_iter()
                    .next()
                    .unwrap_or_default();
                if !st.balancers.contains_key(&balancer) {
                    return (5, Vec::new());
                }
                if st.mode == Mode::Normal {
                    st.overrides.insert(balancer, target);
                }
                (0, Vec::new())
            }
            "GetBalancerInfo" => {
                if st.fail_next_readbacks > 0 {
                    st.fail_next_readbacks -= 1;
                    return (2, Vec::new());
                }
                let balancer = xray_wire::string_fields(payload, 1)
                    .into_iter()
                    .next()
                    .unwrap_or_default();
                let Some(members) = st.balancers.get(&balancer).cloned() else {
                    return (5, Vec::new());
                };
                let target = if st.mode == Mode::WrongReadback {
                    String::new()
                } else {
                    st.overrides.get(&balancer).cloned().unwrap_or_default()
                };
                let override_msg = xray_wire::encode_string_field(2, &target);
                let mut principle = Vec::new();
                for member in &members {
                    principle.extend(xray_wire::encode_string_field(1, member));
                }
                let mut balancer_msg = xray_wire::encode_message_field(5, &override_msg);
                balancer_msg.extend(xray_wire::encode_message_field(6, &principle));
                let response = xray_wire::encode_message_field(1, &balancer_msg);
                (0, response)
            }
            "GetOutboundStatus" => {
                let mut result = Vec::new();
                for (tag, (alive, delay, last_error)) in &st.observations {
                    let mut status = xray_wire::encode_varint_field(1, u64::from(*alive));
                    status.extend(xray_wire::encode_varint_field(2, *delay));
                    if !last_error.is_empty() {
                        status.extend(xray_wire::encode_string_field(3, last_error));
                    }
                    status.extend(xray_wire::encode_string_field(4, tag));
                    result.extend(xray_wire::encode_message_field(1, &status));
                }
                let response = xray_wire::encode_message_field(1, &result);
                (0, response)
            }
            _ => (12, Vec::new()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::fake::{Mode, spawn_clash, spawn_xray};
    use super::*;
    use kasumi_core::core_config::{
        build_core_config_for_group, build_core_config_for_state, compiled_routing_plan_for_root,
    };
    use kasumi_core::data_path_plan::{AppRouting, HostTraits};
    use kasumi_core::proxy_group::{
        ActiveTarget, ProfileIdentity, ProxyGroup, ProxyGroupMember, ProxyGroupMembership,
        ProxyGroupMode, ProxyGroupOrigin, RouteTarget,
    };
    use kasumi_core::state::{AppState, ProxyMode, RoutingMode, RoutingRule, default_app_state};

    const HOST: HostTraits = HostTraits {
        proxy_modes: true,
        app_routing: AppRouting::PerProcess,
    };

    fn member(key: &str, profile: &kasumi_core::profile::Profile) -> ProxyGroupMember {
        ProxyGroupMember {
            key: key.into(),
            profile_id: Some(profile.meta().id.clone()),
            identity: ProfileIdentity::from_profile(profile),
            source_tag: None,
            withdrawn: false,
            source_sub_id: None,
            preserved: false,
        }
    }

    /// Two vless members `a`/`b` in group `pg1`; Manual selection as given,
    /// or an Auto group with the usual probe options.
    fn group_state(engine: CoreEngine, mode: ProxyGroupMode, selected: Option<&str>) -> AppState {
        let mut a = crate::testutil::vless_at(443);
        a.meta_mut().id = "a".into();
        let mut b = crate::testutil::vless_at(8443);
        b.meta_mut().id = "b".into();
        let auto = mode == ProxyGroupMode::AutoLatency;
        let mut state = default_app_state();
        state.profiles = vec![a.clone(), b.clone()];
        state.proxy_groups = vec![ProxyGroup {
            id: "pg1".into(),
            name: "Group".into(),
            engine,
            origin: ProxyGroupOrigin::User,
            mode,
            membership: ProxyGroupMembership::Explicit,
            members: vec![member("ka", &a), member("kb", &b)],
            selected_member_key: selected.map(str::to_string),
            probe_url: auto.then(|| "https://www.gstatic.com/generate_204".into()),
            probe_interval_secs: auto.then_some(120),
        }];
        state.active_target = Some(ActiveTarget::proxy_group("pg1"));
        state
    }

    fn control_groups_for(
        state: &AppState,
        root: &ActiveTarget,
    ) -> (
        kasumi_core::core_config::CoreConfig,
        Vec<ManualGroupControl>,
    ) {
        // The pure core builder, not the platform-tuned one: a fresh test
        // platform would stamp a different cache-file path into each build
        // and move the hash for reasons unrelated to selection.
        let built = match root {
            ActiveTarget::Profile { .. } => {
                build_core_config_for_state(state, None, "", HOST).unwrap()
            }
            ActiveTarget::ProxyGroup { id } => {
                build_core_config_for_group(state, id, "", HOST).unwrap()
            }
        };
        let plan = compiled_routing_plan_for_root(state, root).unwrap();
        let groups = manual_control_groups(built.engine(), &built.config, plan.as_ref()).unwrap();
        (built, groups)
    }

    #[test]
    fn derivation_resolves_the_singbox_root_group_and_second_member() {
        let state = group_state(CoreEngine::SingBox, ProxyGroupMode::Manual, Some("kb"));
        let (built, groups) = control_groups_for(&state, &ActiveTarget::proxy_group("pg1"));
        assert_eq!(groups.len(), 1);
        let group = &groups[0];
        // The sing-box root group rides the shared `proxy` tag.
        assert_eq!(group.config_tag, "proxy");
        assert_eq!(group.member_tags.len(), 2);
        assert_eq!(group.desired_member_tag, group.member_tags[1]);
        assert!(built.config.get("experimental").is_none());
    }

    #[test]
    fn derivation_resolves_the_xray_balancer_and_second_member() {
        let state = group_state(CoreEngine::Xray, ProxyGroupMode::Manual, Some("kb"));
        let (_, groups) = control_groups_for(&state, &ActiveTarget::proxy_group("pg1"));
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].config_tag, "group:pg1");
        assert_eq!(groups[0].desired_member_tag, groups[0].member_tags[1]);
    }

    #[test]
    fn derivation_resolves_a_root_profile_member_to_the_shared_proxy_tag() {
        // Profile `a` is the root and a member of the group its rule
        // targets; sing-box lists that member as `proxy`, so selecting it
        // must name `proxy`, not the namespaced member tag.
        let mut state = group_state(CoreEngine::SingBox, ProxyGroupMode::Manual, Some("ka"));
        // The root profile must resolve to sing-box or the group would be a
        // cross-engine launch; a TUIC profile only runs there.
        let mut tuic =
            kasumi_core::share::parse_share_link("tuic://u:pw@t.example:443?sni=t.example#A", None)
                .unwrap();
        tuic.meta_mut().id = "a".into();
        state.profiles[0] = tuic;
        state.active_target = None;
        state.active_id = Some("a".into());
        state.settings.routing_mode = RoutingMode::Rules;
        let mut rule = RoutingRule {
            id: "r1".into(),
            remarks: "to group".into(),
            enabled: true,
            outbound_tag: String::new(),
            target: None,
            domain: Some(vec!["x.example".into()]),
            ip: None,
            port: None,
            network: None,
            protocol: None,
            process: None,
            package_name: None,
            source_ip: None,
        };
        rule.set_route_target(RouteTarget::proxy_group("pg1"));
        state.rule_blocks = vec![kasumi_core::route::RuleBlock {
            id: "b1".into(),
            name: "block1".into(),
            rules: vec![rule],
            source_sub_id: None,
        }];
        state.routes[0].blocks = vec![kasumi_core::route::RouteBlockRef {
            block_id: "b1".into(),
            enabled: true,
        }];
        let (_, groups) = control_groups_for(&state, &ActiveTarget::profile("a"));
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].config_tag, "group:pg1");
        assert_eq!(groups[0].desired_member_tag, "proxy");
    }

    #[test]
    fn selection_alone_never_changes_the_semantic_hash() {
        for engine in [CoreEngine::SingBox, CoreEngine::Xray] {
            let first = group_state(engine, ProxyGroupMode::Manual, Some("ka"));
            let second = group_state(engine, ProxyGroupMode::Manual, Some("kb"));
            let root = ActiveTarget::proxy_group("pg1");
            let (a, groups_a) = control_groups_for(&first, &root);
            let (b, groups_b) = control_groups_for(&second, &root);
            assert_eq!(
                a.semantic_hash().unwrap(),
                b.semantic_hash().unwrap(),
                "{engine:?}: changing only the selection judged the same artifact"
            );
            assert_ne!(
                groups_a[0].desired_member_tag, groups_b[0].desired_member_tag,
                "{engine:?}: the selections themselves do differ"
            );
        }
    }

    #[tokio::test]
    async fn singbox_materialization_is_loopback_secret_and_launch_only() {
        let state = group_state(CoreEngine::SingBox, ProxyGroupMode::Manual, Some("kb"));
        let (built, groups) = control_groups_for(&state, &ActiveTarget::proxy_group("pg1"));
        let before = built.config.clone();
        let launch = materialize_launch(
            CoreEngine::SingBox,
            &built.config,
            &groups,
            &[],
            std::path::Path::new("runtime.json"),
            &[],
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(built.config, before, "the semantic config is untouched");
        let clash_api = &launch.config["experimental"]["clash_api"];
        let controller = clash_api["external_controller"].as_str().unwrap();
        assert!(controller.starts_with("127.0.0.1:"), "{controller}");
        assert_ne!(&controller["127.0.0.1:".len()..], "0");
        let secret = clash_api["secret"].as_str().unwrap();
        assert_eq!(secret.len(), 64);
        assert!(secret.chars().all(|c| c.is_ascii_hexdigit()));
        assert_eq!(clash_api["access_control_allow_private_network"], false);
        let again = materialize_launch(
            CoreEngine::SingBox,
            &built.config,
            &groups,
            &[],
            std::path::Path::new("runtime.json"),
            &[],
        )
        .await
        .unwrap()
        .unwrap();
        let secret2 = again.config["experimental"]["clash_api"]["secret"]
            .as_str()
            .unwrap();
        assert_ne!(secret, secret2, "each run draws its own secret");
        // The secret appears in the launch config only — never in debug
        // views of the runtime handles.
        assert!(!format!("{:?}", launch.control).contains(secret));
        assert!(!format!("{launch:?}").contains(secret));
    }

    #[tokio::test]
    async fn xray_materialization_adds_a_loopback_api_inbound_first() {
        let state = group_state(CoreEngine::Xray, ProxyGroupMode::Manual, Some("kb"));
        let (built, groups) = control_groups_for(&state, &ActiveTarget::proxy_group("pg1"));
        let before = built.config.clone();
        let launch = materialize_launch(
            CoreEngine::Xray,
            &built.config,
            &groups,
            &[],
            std::path::Path::new("runtime.json"),
            &[],
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(built.config, before);
        assert_eq!(launch.config["api"]["services"][0], "RoutingService");
        let inbound = launch.config["inbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|ib| ib["tag"] == "api")
            .unwrap();
        assert_eq!(inbound["listen"], "127.0.0.1");
        assert!(inbound["port"].as_u64().unwrap() > 0);
        assert_eq!(inbound["protocol"], "dokodemo-door");
        let first_rule = &launch.config["routing"]["rules"][0];
        assert_eq!(first_rule["inboundTag"][0], "api");
        assert_eq!(first_rule["outboundTag"], "api");
    }

    #[tokio::test]
    async fn no_group_projection_means_no_endpoint_and_no_launch_copy() {
        for (engine, mode) in [
            (CoreEngine::SingBox, ProxyGroupMode::AutoLatency),
            (CoreEngine::Xray, ProxyGroupMode::AutoLatency),
        ] {
            let state = group_state(engine, mode, None);
            let (built, groups) = control_groups_for(&state, &ActiveTarget::proxy_group("pg1"));
            assert!(groups.is_empty());
            let launch = materialize_launch(
                engine,
                &built.config,
                &groups,
                &[],
                std::path::Path::new("runtime.json"),
                &[],
            )
            .await
            .unwrap();
            assert!(
                launch.is_none(),
                "{engine:?} with no projection at all is untouched (health projections materialize above)"
            );
        }
        // No groups at all (the plain profile launch every diagnostic and
        // no-group start shares).
        let state = group_state(CoreEngine::SingBox, ProxyGroupMode::Manual, Some("ka"));
        let profile = &state.profiles[0];
        let built = build_core_config_for_state(&state, None, "", HOST).unwrap();
        let _ = profile;
        assert!(
            materialize_launch(
                CoreEngine::SingBox,
                &built.config,
                &[],
                &[],
                std::path::Path::new("runtime.json"),
                &[],
            )
            .await
            .unwrap()
            .is_none()
        );
    }

    #[tokio::test]
    async fn materialization_refuses_a_config_that_already_owns_the_surface() {
        let state = group_state(CoreEngine::SingBox, ProxyGroupMode::Manual, Some("kb"));
        let (built, groups) = control_groups_for(&state, &ActiveTarget::proxy_group("pg1"));
        let mut owned = built.config.clone();
        owned["experimental"]["clash_api"]["external_controller"] =
            serde_json::json!("127.0.0.1:9999");
        let err = materialize_launch(
            CoreEngine::SingBox,
            &owned,
            &groups,
            &[],
            std::path::Path::new("runtime.json"),
            &[],
        )
        .await
        .unwrap_err();
        assert!(err.message.contains("clash_api"), "{err:?}");

        let state = group_state(CoreEngine::Xray, ProxyGroupMode::Manual, Some("kb"));
        let (built, groups) = control_groups_for(&state, &ActiveTarget::proxy_group("pg1"));
        let mut owned = built.config.clone();
        owned["api"] = serde_json::json!({ "tag": "api", "services": ["HandlerService"] });
        let err = materialize_launch(
            CoreEngine::Xray,
            &owned,
            &groups,
            &[],
            std::path::Path::new("runtime.json"),
            &[],
        )
        .await
        .unwrap_err();
        assert!(err.message.contains("api surface"), "{err:?}");
    }

    #[test]
    fn xray_wire_codec_matches_the_vendored_field_numbers() {
        // OverrideBalancerTargetRequest{balancerTag: "group:pg1",
        // target: "ksg:00000001"} — field 1 string, field 2 string.
        let mut payload = xray_wire::encode_string_field(1, "group:pg1");
        payload.extend(xray_wire::encode_string_field(2, "ksg:00000001"));
        let mut expected = vec![0x0a, 0x09];
        expected.extend_from_slice(b"group:pg1");
        expected.extend_from_slice(&[0x12, 0x0c]);
        expected.extend_from_slice(b"ksg:00000001");
        assert_eq!(payload, expected);

        // GetBalancerInfoResponse{balancer{override{target}}} by hand:
        // outer field 1 (0x0a), balancer field 5 (0x2a), target field 2 (0x12).
        let target = b"ksg:00000001";
        let mut override_msg = vec![0x12, target.len() as u8];
        override_msg.extend_from_slice(target);
        let mut balancer_msg = vec![0x2a, override_msg.len() as u8];
        balancer_msg.extend_from_slice(&override_msg);
        let mut response = vec![0x0a, balancer_msg.len() as u8];
        response.extend_from_slice(&balancer_msg);
        assert_eq!(
            xray_wire::override_target(&response).as_deref(),
            Some("ksg:00000001")
        );

        // A compressed frame (flag byte 1) is rejected by name, never
        // misparsed as payload.
        let compressed = [1u8, 0, 0, 0, 0];
        let err = xray_wire::grpc_unframe(&compressed).unwrap_err();
        assert!(err.contains("compression"), "{err}");
        // And an uncompressed frame round-trips.
        let framed = xray_wire::grpc_frame(b"hello");
        assert_eq!(
            xray_wire::grpc_unframe(&framed).unwrap(),
            vec![b"hello".to_vec()]
        );
    }

    fn one_group(tag: &str, desired: &str, members: &[&str]) -> Vec<ManualGroupControl> {
        vec![ManualGroupControl {
            group_id: "pg1".into(),
            name: "pg1".into(),
            config_tag: tag.into(),
            desired_member_tag: desired.into(),
            member_tags: members.iter().map(|m| m.to_string()).collect(),
            desired_member_key: None,
            members: members
                .iter()
                .enumerate()
                .map(|(index, tag)| ManualGroupMemberControl {
                    key: format!("k{index}"),
                    tag: (*tag).to_string(),
                    profile_id: (*tag).to_string(),
                })
                .collect(),
        }]
    }

    #[tokio::test]
    async fn fake_clash_selects_reads_back_and_demands_the_secret() {
        let selectors = std::collections::HashMap::from([(
            "proxy".to_string(),
            vec!["ksg:00000000".to_string(), "ksg:00000001".to_string()],
        )]);
        let fake = spawn_clash(0, "s3cret".into(), selectors, Mode::Normal).await;
        let port = fake.port;
        let control = SingBoxClashControl::new(
            format!("http://127.0.0.1:{port}"),
            "s3cret".into(),
            std::path::PathBuf::new(),
        )
        .unwrap();
        let groups = one_group("proxy", "ksg:00000001", &["ksg:00000000", "ksg:00000001"]);
        apply_and_verify_startup(&control, &groups, Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(
            control.selected("proxy").await.unwrap().as_deref(),
            Some("ksg:00000001")
        );
        assert!(
            fake.state
                .lock()
                .unwrap()
                .seen
                .iter()
                .any(|line| line.contains("Bearer s3cret")),
            "the bearer secret rode every request: {:?}",
            fake.state.lock().unwrap().seen
        );
        let impostor = SingBoxClashControl::new(
            format!("http://127.0.0.1:{port}"),
            "wrong".into(),
            std::path::PathBuf::new(),
        )
        .unwrap();
        assert!(impostor.select("proxy", "ksg:00000000").await.is_err());
        fake.handle.abort();
    }

    #[tokio::test]
    async fn fake_clash_wrong_readback_and_rejected_select_fail_the_proof() {
        let selectors = std::collections::HashMap::from([(
            "proxy".to_string(),
            vec!["ksg:00000000".to_string(), "ksg:00000001".to_string()],
        )]);
        let groups = one_group("proxy", "ksg:00000001", &["ksg:00000000", "ksg:00000001"]);

        let fake = spawn_clash(0, "s3cret".into(), selectors.clone(), Mode::WrongReadback).await;
        let control = SingBoxClashControl::new(
            format!("http://127.0.0.1:{}/", fake.port)
                .trim_end_matches('/')
                .to_string(),
            "s3cret".into(),
            std::path::PathBuf::new(),
        )
        .unwrap();
        let err = apply_and_verify_startup(&control, &groups, Duration::from_millis(1200))
            .await
            .unwrap_err();
        assert!(err.contains("readback"), "{err}");
        fake.handle.abort();

        let fake = spawn_clash(0, "s3cret".into(), selectors, Mode::RejectSelect).await;
        let control = SingBoxClashControl::new(
            format!("http://127.0.0.1:{}", fake.port),
            "s3cret".into(),
            std::path::PathBuf::new(),
        )
        .unwrap();
        let err = apply_and_verify_startup(&control, &groups, Duration::from_millis(1200))
            .await
            .unwrap_err();
        assert!(err.contains("HTTP 500"), "{err}");
        fake.handle.abort();
    }

    #[tokio::test]
    async fn fake_xray_override_reads_back_and_failures_fail_the_proof() {
        let balancers = std::collections::HashMap::from([(
            "group:pg1".to_string(),
            vec!["ksg:00000000".to_string(), "ksg:00000001".to_string()],
        )]);
        let groups = one_group(
            "group:pg1",
            "ksg:00000001",
            &["ksg:00000000", "ksg:00000001"],
        );

        let fake = spawn_xray(0, balancers.clone(), Mode::Normal).await;
        let control = XrayRoutingControl::new(
            format!("http://127.0.0.1:{}", fake.port),
            std::path::PathBuf::new(),
        )
        .unwrap();
        apply_and_verify_startup(&control, &groups, Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(
            control.selected("group:pg1").await.unwrap().as_deref(),
            Some("ksg:00000001")
        );
        fake.handle.abort();

        let fake = spawn_xray(0, balancers.clone(), Mode::WrongReadback).await;
        let control = XrayRoutingControl::new(
            format!("http://127.0.0.1:{}", fake.port),
            std::path::PathBuf::new(),
        )
        .unwrap();
        let err = apply_and_verify_startup(&control, &groups, Duration::from_millis(1200))
            .await
            .unwrap_err();
        assert!(err.contains("readback"), "{err}");
        fake.handle.abort();

        let fake = spawn_xray(0, balancers, Mode::RejectSelect).await;
        let control = XrayRoutingControl::new(
            format!("http://127.0.0.1:{}", fake.port),
            std::path::PathBuf::new(),
        )
        .unwrap();
        let err = apply_and_verify_startup(&control, &groups, Duration::from_millis(1200))
            .await
            .unwrap_err();
        assert!(err.contains("gRPC status 2"), "{err}");
        fake.handle.abort();
    }

    #[tokio::test]
    async fn fake_clash_health_reports_delay_history_and_current_member() {
        let selectors = std::collections::HashMap::from([(
            "proxy".to_string(),
            vec!["m1".to_string(), "m2".to_string()],
        )]);
        let fake = spawn_clash(0, "s3cret".into(), selectors, Mode::Normal).await;
        {
            let mut st = fake.state.lock().unwrap();
            st.histories.insert("m1".into(), vec![0]);
            st.histories.insert("m2".into(), vec![42]);
            st.current.insert("proxy".into(), "m2".into());
        }
        let control = SingBoxClashControl::new(
            format!("http://127.0.0.1:{}", fake.port),
            "s3cret".into(),
            std::path::PathBuf::new(),
        )
        .unwrap();
        let health = control.health().await.unwrap();
        assert_eq!(health.current.get("proxy").map(String::as_str), Some("m2"));
        let obs = |tag: &str| {
            health
                .members
                .iter()
                .find(|(t, _)| t == tag)
                .map(|(_, o)| o)
                .expect("verdict present")
        };
        let m1 = obs("m1");
        assert_eq!(m1.alive, Some(false), "a zero delay is a failed probe");
        assert_eq!(m1.delay_ms, None);
        let m2 = obs("m2");
        assert_eq!(m2.alive, Some(true));
        assert_eq!(m2.delay_ms, Some(42));
        let impostor = SingBoxClashControl::new(
            format!("http://127.0.0.1:{}", fake.port),
            "wrong".into(),
            std::path::PathBuf::new(),
        )
        .unwrap();
        assert!(
            impostor.health().await.is_err(),
            "the secret still gates health"
        );
        fake.handle.abort();
    }

    #[tokio::test]
    async fn fake_xray_health_reports_observatory_verdicts() {
        let balancers = std::collections::HashMap::from([(
            "group:pg1".to_string(),
            vec!["t1".to_string(), "t2".to_string()],
        )]);
        let fake = spawn_xray(0, balancers, Mode::Normal).await;
        {
            let mut st = fake.state.lock().unwrap();
            st.set_observation("t2", (false, 0, "dial failed".into()));
            st.set_observation("t1", (true, 33, String::new()));
        }
        let control = XrayRoutingControl::new(
            format!("http://127.0.0.1:{}", fake.port),
            std::path::PathBuf::new(),
        )
        .unwrap();
        let health = control.health().await.unwrap();
        let obs = |tag: &str| {
            health
                .members
                .iter()
                .find(|(t, _)| t == tag)
                .map(|(_, o)| o)
                .expect("verdict present")
        };
        let t1 = obs("t1");
        assert_eq!(
            health.members.first().map(|(tag, _)| tag.as_str()),
            Some("t2"),
            "verdicts keep the core's response order (leastPing ties follow it)"
        );
        assert_eq!(t1.alive, Some(true));
        assert_eq!(t1.delay_ms, Some(33));
        assert_eq!(t1.last_error, None);
        let t2 = obs("t2");
        assert_eq!(t2.alive, Some(false));
        assert_eq!(t2.delay_ms, None);
        assert_eq!(t2.last_error.as_deref(), Some("dial failed"));
        assert!(
            fake.state
                .lock()
                .unwrap()
                .seen
                .iter()
                .any(|line| line.contains("ObservatoryService/GetOutboundStatus")),
            "the collection rode the observatory service: {:?}",
            fake.state.lock().unwrap().seen
        );
        fake.handle.abort();
    }

    #[tokio::test]
    async fn fake_xray_health_reads_past_the_default_flow_window() {
        // The observatory answer for a few thousand members far exceeds
        // the 64KiB default HTTP/2 flow-control window: without releasing
        // consumed capacity per chunk the read stalls mid-stream.
        let balancers =
            std::collections::HashMap::from([("group:pg1".to_string(), vec!["t1".to_string()])]);
        let fake = spawn_xray(0, balancers, Mode::Normal).await;
        {
            let mut st = fake.state.lock().unwrap();
            for i in 0..4000 {
                st.set_observation(&format!("bulk-member-{i:05}"), (true, 33, String::new()));
            }
        }
        let control = XrayRoutingControl::new(
            format!("http://127.0.0.1:{}", fake.port),
            std::path::PathBuf::new(),
        )
        .unwrap();
        let health = control.health().await.unwrap();
        assert_eq!(health.members.len(), 4000);
        assert!(
            health
                .members
                .iter()
                .all(|(_, obs)| obs.alive == Some(true) && obs.delay_ms == Some(33))
        );
        fake.handle.abort();
    }

    #[tokio::test]
    async fn auto_only_launch_materializes_a_health_endpoint() {
        // sing-box Auto: no selection to prove, but the urltest's delay
        // history is only readable over the Clash API, so the endpoint
        // must exist with the health projection alone.
        let state = group_state(CoreEngine::SingBox, ProxyGroupMode::AutoLatency, None);
        let (built, groups) = control_groups_for(&state, &ActiveTarget::proxy_group("pg1"));
        assert!(groups.is_empty());
        let health_groups = {
            let plan =
                compiled_routing_plan_for_root(&state, &ActiveTarget::proxy_group("pg1")).unwrap();
            health_control_groups(built.engine(), &built.config, plan.as_ref()).unwrap()
        };
        assert_eq!(health_groups.len(), 1);
        assert_eq!(health_groups[0].mode, ProxyGroupMode::AutoLatency);
        assert_eq!(health_groups[0].members.len(), 2);
        let launch = materialize_launch(
            CoreEngine::SingBox,
            &built.config,
            &groups,
            &health_groups,
            std::path::Path::new("runtime.json"),
            &[],
        )
        .await
        .unwrap()
        .expect("an Auto group materializes its health endpoint");
        assert!(
            launch.config["experimental"]["clash_api"]["external_controller"]
                .as_str()
                .is_some_and(|c| c.starts_with("127.0.0.1:")),
            "loopback only: {launch:?}"
        );
        assert_eq!(launch.health_groups, health_groups);

        // Xray Auto: the observatory app rides the semantic config, so
        // the launch registers the observatory service beside routing.
        let state = group_state(CoreEngine::Xray, ProxyGroupMode::AutoLatency, None);
        let (built, groups) = control_groups_for(&state, &ActiveTarget::proxy_group("pg1"));
        let health_groups = {
            let plan =
                compiled_routing_plan_for_root(&state, &ActiveTarget::proxy_group("pg1")).unwrap();
            health_control_groups(built.engine(), &built.config, plan.as_ref()).unwrap()
        };
        let launch = materialize_launch(
            CoreEngine::Xray,
            &built.config,
            &groups,
            &health_groups,
            std::path::Path::new("runtime.json"),
            &[],
        )
        .await
        .unwrap()
        .expect("an Auto group materializes its health endpoint");
        let services: Vec<&str> = launch.config["api"]["services"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|s| s.as_str())
            .collect();
        assert_eq!(services, vec!["RoutingService", "ObservatoryService"]);

        // Xray Manual without a semantic observatory app: the launch copy
        // gains one probing the group's members, so Manual members report
        // health too — while the semantic config stays observatory-free.
        let state = group_state(CoreEngine::Xray, ProxyGroupMode::Manual, Some("ka"));
        let (built, groups) = control_groups_for(&state, &ActiveTarget::proxy_group("pg1"));
        let health_groups = {
            let plan =
                compiled_routing_plan_for_root(&state, &ActiveTarget::proxy_group("pg1")).unwrap();
            health_control_groups(built.engine(), &built.config, plan.as_ref()).unwrap()
        };
        let launch = materialize_launch(
            CoreEngine::Xray,
            &built.config,
            &groups,
            &health_groups,
            std::path::Path::new("runtime.json"),
            &[],
        )
        .await
        .unwrap()
        .expect("a Manual group materializes its control endpoint");
        let services: Vec<&str> = launch.config["api"]["services"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|s| s.as_str())
            .collect();
        assert_eq!(services, vec!["RoutingService", "ObservatoryService"]);
        assert!(
            built.config.get("observatory").is_none(),
            "the semantic config stays observatory-free"
        );
        let subjects: Vec<&str> = launch.config["observatory"]["subjectSelector"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|s| s.as_str())
            .collect();
        assert_eq!(
            subjects.len(),
            2,
            "both Manual members are observed: {subjects:?}"
        );
    }

    /// The staged-core file suffix this platform's `fetch-binaries.sh`
    /// stages: exactly one name per core, so a directory holding another
    /// platform's binary (or a stray prefix match) is never selected.
    fn staged_core_suffix() -> String {
        let triple = match (std::env::consts::ARCH, std::env::consts::OS) {
            ("x86_64", "linux") => "x86_64-unknown-linux-gnu",
            ("aarch64", "linux") => "aarch64-unknown-linux-gnu",
            ("x86_64", "windows") => "x86_64-pc-windows-msvc",
            ("aarch64", "windows") => "aarch64-pc-windows-msvc",
            ("x86_64", "macos") => "x86_64-apple-darwin",
            ("aarch64", "macos") => "aarch64-apple-darwin",
            (arch, os) => return format!("{arch}-{os}"),
        };
        let exe = if std::env::consts::OS == "windows" {
            ".exe"
        } else {
            ""
        };
        format!("{triple}{exe}")
    }

    fn find_staged_core(engine: CoreEngine) -> Option<std::path::PathBuf> {
        let (env_key, prefix) = match engine {
            CoreEngine::Xray => ("KASUMI_XRAY_BIN", "xray-"),
            CoreEngine::SingBox => ("KASUMI_SINGBOX_BIN", "sing-box-"),
        };
        if let Ok(p) = std::env::var(env_key)
            && !p.is_empty()
        {
            // Canonicalize before any use as a working directory: the
            // returned path's parent anchors the core's geo-data lookup,
            // and a relative or symlinked spelling must resolve once.
            let path = std::path::PathBuf::from(&p);
            let canonical = std::fs::canonicalize(&path).unwrap_or_else(|e| {
                panic!("{env_key} is set to '{p}', but it cannot be resolved: {e}")
            });
            assert!(
                canonical.is_file(),
                "{env_key} is set to '{p}', but it is not a file"
            );
            return Some(canonical);
        }
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../src-tauri/binaries");
        let candidate = dir.join(format!("{prefix}{}", staged_core_suffix()));
        let staged = std::fs::metadata(&candidate).ok().and_then(|meta| {
            let executable = {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    meta.permissions().mode() & 0o111 != 0
                }
                #[cfg(not(unix))]
                {
                    true
                }
            };
            (meta.is_file() && meta.len() > 0 && executable)
                .then(|| std::fs::canonicalize(&candidate).ok())
                .flatten()
        });
        if staged.is_none() && std::env::var("KASUMI_REQUIRE_REAL_CORES").is_ok_and(|v| v == "1") {
            panic!(
                "KASUMI_REQUIRE_REAL_CORES=1 but no staged {} core at {}",
                engine_name(engine),
                candidate.display()
            );
        }
        staged
    }

    /// Launch one real core on a materialized Manual-group config built
    /// from `state` for `root`, returning the child, its launch and the
    /// control projection. The tempdir rides along so the config path
    /// outlives the run.
    async fn spawn_real_core(
        engine: CoreEngine,
        state: &AppState,
        root: &ActiveTarget,
    ) -> Option<(
        tokio::process::Child,
        MaterializedLaunch,
        Vec<ManualGroupControl>,
        tempfile::TempDir,
    )> {
        let Some(bin) = find_staged_core(engine) else {
            eprintln!(
                "no staged {} core: skipping real-core group proof",
                engine_name(engine)
            );
            return None;
        };
        let (built, groups) = control_groups_for(state, root);
        let plan = compiled_routing_plan_for_root(state, root).unwrap();
        let health_groups = health_control_groups(engine, &built.config, plan.as_ref()).unwrap();
        let launch = materialize_launch(
            engine,
            &built.config,
            &groups,
            &health_groups,
            std::path::Path::new("runtime.json"),
            &[built.plan.ports.socks, built.plan.ports.http],
        )
        .await
        .unwrap()
        .expect("a Manual group materializes a control endpoint");
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.json");
        std::fs::write(
            &cfg_path,
            serde_json::to_string_pretty(&launch.config).unwrap(),
        )
        .unwrap();
        let mut command = tokio::process::Command::new(&bin);
        match engine {
            CoreEngine::SingBox => {
                command.args(["run", "-c"]).arg(&cfg_path);
            }
            CoreEngine::Xray => {
                command.args(["run", "-c"]).arg(&cfg_path);
                // Geo data (if the launch references it) lives beside the
                // staged cores in the compatibility harness.
                if let Some(parent) = bin.parent() {
                    command.current_dir(parent);
                }
            }
        }
        command
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .kill_on_drop(true);
        let child = command.spawn().unwrap();
        Some((child, launch, groups, dir))
    }

    /// Give a state an OS-assigned local port set and lease it until the
    /// returned guard drops. The probe listeners stay bound while the lease is
    /// recorded and are dropped only afterwards: the child must bind the ports
    /// itself, so holding the sockets would refuse it, while the registry keeps
    /// a parallel allocator from handing the same ports out in between. The
    /// caller keeps the lease through the core's readiness proof or teardown.
    fn with_ephemeral_port(state: &mut AppState) -> crate::net::PortLease {
        state.settings.proxy_mode = ProxyMode::ProxyOnly;
        loop {
            let socks = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let http = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let socks_port = socks.local_addr().unwrap().port();
            let http_port = http.local_addr().unwrap().port();
            // Only listeners this ProxyOnly launch actually binds: the
            // derived force port. (PAC binds only in Pac mode; probing its
            // fixed default port here could retry forever on a busy port.)
            let force_port = kasumi_core::state::force_socks_port(socks_port, http_port);
            if force_port == socks_port || force_port == http_port {
                continue;
            }
            let Ok(force) = std::net::TcpListener::bind(("127.0.0.1", force_port)) else {
                continue;
            };
            let Some(lease) = crate::net::claim_ports(&[socks_port, http_port, force_port]) else {
                continue;
            };
            state.settings.local_socks_port = Some(socks_port);
            state.settings.local_http_port = Some(http_port);
            drop((socks, http, force));
            return lease;
        }
    }

    /// Run one real core on a materialized Manual-group launch config and
    /// prove the persisted (non-first) selection lands and reads back —
    /// then switch the live group to its other member on the same process
    /// and read that back too.
    async fn real_core_manual_startup(engine: CoreEngine) {
        let mut state = group_state(engine, ProxyGroupMode::Manual, Some("kb"));
        let _ports = with_ephemeral_port(&mut state);
        let root = ActiveTarget::proxy_group("pg1");
        let Some((mut child, launch, groups, _dir)) = spawn_real_core(engine, &state, &root).await
        else {
            return;
        };
        let proof =
            apply_and_verify_startup(&launch.control, &launch.groups, Duration::from_secs(15))
                .await;
        let readback = match &proof {
            Ok(()) => launch
                .control
                .selected(&groups[0].config_tag)
                .await
                .ok()
                .flatten(),
            Err(_) => None,
        };
        proof.unwrap();
        assert_eq!(
            readback.as_deref(),
            Some(groups[0].desired_member_tag.as_str()),
            "{}: the real core ends on the persisted member",
            engine_name(engine)
        );
        // Live-switch the running group to its other member: same core
        // process, no relaunch, verified by readback.
        let group = &groups[0];
        let other = group
            .members
            .iter()
            .find(|member| member.key == "ka")
            .expect("the other member");
        let outcome = switch_member(
            &launch.control,
            &group.config_tag,
            &other.tag,
            Some(&group.desired_member_tag),
        )
        .await;
        let switched = launch
            .control
            .selected(&group.config_tag)
            .await
            .ok()
            .flatten();
        // Health collection against the same real core: sing-box reports
        // the selector's current member; Xray's launch-only observatory
        // probes the members, which are unreachable loopback endpoints, so
        // verdicts land as dead once its first round completes.
        match engine {
            CoreEngine::SingBox => {
                let health = launch.control.health().await.unwrap();
                assert_eq!(
                    health.current.get(&group.config_tag).map(String::as_str),
                    Some(other.tag.as_str()),
                    "sing-box selector reports the switched member as current"
                );
            }
            CoreEngine::Xray => {
                let deadline = tokio::time::Instant::now() + Duration::from_secs(25);
                let mut seen_dead = false;
                while tokio::time::Instant::now() < deadline && !seen_dead {
                    let health = launch.control.health().await.unwrap();
                    seen_dead = group.members.iter().all(|member| {
                        health
                            .members
                            .iter()
                            .find(|(tag, _)| tag == &member.tag)
                            .is_some_and(|(_, obs)| obs.alive == Some(false))
                    });
                    if !seen_dead {
                        tokio::time::sleep(Duration::from_millis(500)).await;
                    }
                }
                assert!(
                    seen_dead,
                    "xray's launch-only observatory reports both unreachable members dead"
                );
            }
        }
        let _ = child.kill().await;
        let _ = child.wait().await;
        assert_eq!(
            outcome.effective_member_tag.as_deref(),
            Some(other.tag.as_str()),
            "{}: the live switch reports the new member",
            engine_name(engine)
        );
        assert!(
            outcome.effective_known && outcome.error.is_none(),
            "{outcome:?}"
        );
        assert_eq!(
            switched.as_deref(),
            Some(other.tag.as_str()),
            "{}: the real core now applies the switched member",
            engine_name(engine)
        );
    }

    /// The same live switch, but the Manual group reaches the launch only
    /// through a routing rule (the root is a plain profile): startup
    /// verifies its persisted member, then a live switch moves it.
    async fn real_core_rule_group_live_switch(engine: CoreEngine) {
        let mut state = group_state(engine, ProxyGroupMode::Manual, Some("kb"));
        let _ports = with_ephemeral_port(&mut state);
        if engine == CoreEngine::SingBox {
            // The launch engine follows the root profile; the group must
            // resolve to the same engine or the launch is cross-engine.
            for profile in &mut state.profiles {
                profile.meta_mut().core_type = Some(CoreEngine::SingBox);
            }
        }
        state.active_target = Some(ActiveTarget::profile("a"));
        state.settings.routing_mode = RoutingMode::Rules;
        let mut rule = RoutingRule {
            id: "r1".into(),
            remarks: "to group".into(),
            enabled: true,
            outbound_tag: String::new(),
            target: None,
            domain: Some(vec!["x.example".into()]),
            ip: None,
            port: None,
            network: None,
            protocol: None,
            process: None,
            package_name: None,
            source_ip: None,
        };
        rule.set_route_target(RouteTarget::proxy_group("pg1"));
        state.rule_blocks = vec![kasumi_core::route::RuleBlock {
            id: "b1".into(),
            name: "block1".into(),
            rules: vec![rule],
            source_sub_id: None,
        }];
        state.routes[0].blocks = vec![kasumi_core::route::RouteBlockRef {
            block_id: "b1".into(),
            enabled: true,
        }];
        let root = ActiveTarget::profile("a");
        let Some((mut child, launch, groups, _dir)) = spawn_real_core(engine, &state, &root).await
        else {
            return;
        };
        assert_eq!(groups.len(), 1, "the rule group materialized alone");
        let proof =
            apply_and_verify_startup(&launch.control, &launch.groups, Duration::from_secs(15))
                .await;
        let readback = match &proof {
            Ok(()) => launch
                .control
                .selected(&groups[0].config_tag)
                .await
                .ok()
                .flatten(),
            Err(_) => None,
        };
        proof.unwrap();
        assert_eq!(
            readback.as_deref(),
            Some(groups[0].desired_member_tag.as_str()),
            "{}: the rule group starts on its persisted member",
            engine_name(engine)
        );
        let group = &groups[0];
        let other = group
            .members
            .iter()
            .find(|member| member.key == "ka")
            .expect("the other member");
        let outcome = switch_member(
            &launch.control,
            &group.config_tag,
            &other.tag,
            Some(&group.desired_member_tag),
        )
        .await;
        let switched = launch
            .control
            .selected(&group.config_tag)
            .await
            .ok()
            .flatten();
        let _ = child.kill().await;
        let _ = child.wait().await;
        assert!(
            outcome.effective_known && outcome.error.is_none(),
            "{}: {outcome:?}",
            engine_name(engine)
        );
        assert_eq!(
            switched.as_deref(),
            Some(other.tag.as_str()),
            "{}: the rule group switched live",
            engine_name(engine)
        );
    }

    fn engine_name(engine: CoreEngine) -> &'static str {
        match engine {
            CoreEngine::Xray => "xray",
            CoreEngine::SingBox => "sing-box",
        }
    }

    #[tokio::test]
    async fn judged_record_carries_the_projection_and_recovers_it() {
        use crate::lifecycle::{
            JudgedRecord, build_judged_candidate, load_judged_artifact,
            load_or_reconstruct_judged_artifact, write_judged_record,
        };
        use crate::platform::Platform;
        let (platform, _dir) = crate::testutil::TestPlatform::new();
        let state = group_state(CoreEngine::Xray, ProxyGroupMode::Manual, Some("kb"));
        let artifact =
            build_judged_candidate(&platform, &state, ActiveTarget::proxy_group("pg1"), 7).unwrap();
        assert_eq!(artifact.control_groups.len(), 1);
        let record = JudgedRecord::of(&artifact).unwrap();
        assert_eq!(record.control_groups, artifact.control_groups);
        write_judged_record(&platform, &artifact).await.unwrap();

        let loaded = load_judged_artifact(&platform, &record).await.unwrap();
        assert_eq!(loaded.control_groups, artifact.control_groups);
        assert_eq!(loaded.config_hash().unwrap(), record.config_hash);

        // A record written before the projection existed: recovery rebuilds
        // it from the state at the record's revision and binds the hash.
        let record_path = platform.paths().judged_refresh_record();
        let text = crate::fs::read_text(&platform, &record_path).await.unwrap();
        let mut doc: serde_json::Value = serde_json::from_str(&text).unwrap();
        doc.as_object_mut().unwrap().remove("controlGroups");
        let old_record: JudgedRecord = serde_json::from_value(doc).unwrap();
        assert!(old_record.control_groups.is_empty());
        let adopted = load_or_reconstruct_judged_artifact(&platform, &state, &old_record)
            .await
            .unwrap();
        assert_eq!(adopted.control_groups, artifact.control_groups);
        assert_eq!(adopted.config_hash().unwrap(), record.config_hash);
    }

    #[test]
    fn listener_port_scan_and_ephemeral_exclusion() {
        let config = serde_json::json!({
            "inbounds": [
                { "tag": "socks-in", "listen_port": 10808 },
                { "tag": "api", "port": 10085 },
                { "tag": "tun-in", "type": "tun" },
            ]
        });
        assert_eq!(config_listener_ports(&config), vec![10808, 10085]);
    }

    #[tokio::test]
    async fn ephemeral_port_never_lands_on_a_reserved_one() {
        let (first, first_lease) = loopback_ephemeral_port(&[]).await.unwrap();
        for _ in 0..20 {
            assert_ne!(
                loopback_ephemeral_port(&[first]).await.unwrap().0,
                first,
                "the reserved port is excluded on every draw"
            );
        }
        drop(first_lease);
    }

    #[tokio::test]
    async fn materialized_control_port_stays_leased_until_the_launch_drops() {
        let state = group_state(CoreEngine::Xray, ProxyGroupMode::Manual, Some("kb"));
        let (built, groups) = control_groups_for(&state, &ActiveTarget::proxy_group("pg1"));
        let launch = materialize_launch(
            CoreEngine::Xray,
            &built.config,
            &groups,
            &[],
            std::path::Path::new("runtime.json"),
            &[],
        )
        .await
        .unwrap()
        .unwrap();
        let port = launch.port_lease.base();
        assert!(
            crate::net::claim_ports(&[port]).is_none(),
            "the materialized launch keeps its control port reserved"
        );
        drop(launch);
        let released = crate::net::claim_ports(&[port])
            .expect("dropping the launch releases its control port");
        drop(released);
    }

    fn health_group(group_id: &str, member_tags: &[&str]) -> GroupHealthControl {
        GroupHealthControl {
            group_id: group_id.into(),
            name: String::new(),
            config_tag: format!("{group_id}-tag"),
            mode: ProxyGroupMode::AutoLatency,
            members: member_tags
                .iter()
                .map(|tag| ManualGroupMemberControl {
                    key: (*tag).into(),
                    tag: (*tag).into(),
                    profile_id: String::new(),
                })
                .collect(),
        }
    }

    /// A control whose group readback fails for the first `fail_until`
    /// attempts, each taking `delay`, then recognizes the launch's tag.
    struct LaunchControl {
        attempts: std::sync::atomic::AtomicUsize,
        fail_until: usize,
        delay: Duration,
        serves_groups: bool,
        group_tag: String,
    }

    impl LaunchControl {
        fn new(fail_until: usize, delay: Duration) -> Self {
            Self {
                attempts: std::sync::atomic::AtomicUsize::new(0),
                fail_until,
                delay,
                serves_groups: true,
                group_tag: "pg1-tag".into(),
            }
        }
    }

    #[async_trait::async_trait]
    impl ProxyGroupControl for LaunchControl {
        async fn select(&self, _group_tag: &str, _member_tag: &str) -> Result<(), String> {
            Ok(())
        }

        async fn selected(&self, group_tag: &str) -> Result<Option<String>, String> {
            use std::sync::atomic::Ordering;
            assert_eq!(
                group_tag, self.group_tag,
                "the proof asks for the materialized config tag, not the group id"
            );
            let attempt = self.attempts.fetch_add(1, Ordering::SeqCst) + 1;
            if !self.delay.is_zero() {
                tokio::time::sleep(self.delay).await;
            }
            if attempt <= self.fail_until {
                return Err("the control api is not ready yet".into());
            }
            if self.serves_groups {
                Ok(None)
            } else {
                Err(format!("unknown group {group_tag}"))
            }
        }
    }

    #[tokio::test]
    async fn a_health_only_proof_waits_for_a_slow_control_answer() {
        let (platform, _dir) = crate::testutil::TestPlatform::new();
        let control = LaunchControl::new(2, Duration::from_millis(100));
        let started = std::time::Instant::now();
        wait_until_control_ready(
            &control,
            &[health_group("pg1", &["member"])],
            Duration::from_secs(2),
            &platform,
        )
        .await
        .unwrap();
        assert!(
            started.elapsed() >= Duration::from_millis(200),
            "the proof retried until the control api answered"
        );
    }

    #[tokio::test]
    async fn a_health_only_proof_fails_when_the_control_never_answers() {
        let (platform, _dir) = crate::testutil::TestPlatform::new();
        let control = LaunchControl::new(usize::MAX, Duration::ZERO);
        let started = std::time::Instant::now();
        let err = wait_until_control_ready(
            &control,
            &[health_group("pg1", &["member"])],
            Duration::from_millis(200),
            &platform,
        )
        .await
        .unwrap_err();
        assert!(err.contains("could not be verified"), "{err}");
        assert!(started.elapsed() >= Duration::from_millis(200));
    }

    #[tokio::test]
    async fn a_health_only_proof_rejects_an_endpoint_that_is_not_this_launch() {
        // A foreign binder can accept the TCP connection, but it cannot serve
        // this launch's members: readiness must fail closed, not publish it.
        let (platform, _dir) = crate::testutil::TestPlatform::new();
        let mut control = LaunchControl::new(0, Duration::ZERO);
        control.serves_groups = false;
        let err = wait_until_control_ready(
            &control,
            &[health_group("pg1", &["member"])],
            Duration::from_millis(200),
            &platform,
        )
        .await
        .unwrap_err();
        assert!(err.contains("does not serve this launch"), "{err}");
    }

    #[tokio::test]
    async fn an_unavailable_status_observation_does_not_condemn_the_launch() {
        // The helper may be unreachable or reconnecting while the newly started
        // core and its control session are healthy: keep the launch.
        let (platform, _dir) = crate::testutil::TestPlatform::new();
        platform.set_service_state(crate::testutil::ServiceStateBehavior::Unavailable);
        let control = LaunchControl::new(0, Duration::ZERO);
        wait_until_control_ready(
            &control,
            &[health_group("pg1", &["member"])],
            Duration::from_secs(1),
            &platform,
        )
        .await
        .expect("an unavailable status request is not proof of exit");
    }

    #[tokio::test]
    async fn a_missing_engine_observation_does_not_veto_a_healthy_control() {
        // A failed PID read or identity observation reports no engine too, so
        // it must not condemn a launch whose control session answers.
        let (platform, _dir) = crate::testutil::TestPlatform::new();
        platform.set_service_state(crate::testutil::ServiceStateBehavior::EngineGone);
        let control = LaunchControl::new(0, Duration::ZERO);
        wait_until_control_ready(
            &control,
            &[health_group("pg1", &["member"])],
            Duration::from_secs(1),
            &platform,
        )
        .await
        .expect("an unobservable engine is not a confirmed exit");
    }

    #[tokio::test]
    async fn no_engine_and_no_control_answer_fails_the_proof() {
        let (platform, _dir) = crate::testutil::TestPlatform::new();
        platform.set_service_state(crate::testutil::ServiceStateBehavior::EngineGone);
        let control = LaunchControl::new(usize::MAX, Duration::ZERO);
        let err = wait_until_control_ready(
            &control,
            &[health_group("pg1", &["member"])],
            Duration::from_millis(200),
            &platform,
        )
        .await
        .unwrap_err();
        assert!(err.contains("no running engine is observable"), "{err}");
    }

    #[tokio::test]
    async fn a_stalled_status_request_leaves_room_for_the_control_proof() {
        // The status request is only an observation: it is capped to a slice
        // of the budget, so a stalled helper cannot starve the proof.
        let (platform, _dir) = crate::testutil::TestPlatform::new();
        platform.set_service_state(crate::testutil::ServiceStateBehavior::Stalled(
            Duration::from_secs(5),
        ));
        let control = LaunchControl::new(0, Duration::ZERO);
        let started = std::time::Instant::now();
        wait_until_control_ready(
            &control,
            &[health_group("pg1", &["member"])],
            Duration::from_millis(200),
            &platform,
        )
        .await
        .expect("the control proof still runs while the status request stalls");
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "the stalled status request stayed inside the readiness deadline"
        );
    }

    #[tokio::test]
    async fn a_stalled_status_request_with_no_control_answer_times_out() {
        let (platform, _dir) = crate::testutil::TestPlatform::new();
        platform.set_service_state(crate::testutil::ServiceStateBehavior::Stalled(
            Duration::from_secs(5),
        ));
        let control = LaunchControl::new(usize::MAX, Duration::ZERO);
        let started = std::time::Instant::now();
        let err = wait_until_control_ready(
            &control,
            &[health_group("pg1", &["member"])],
            Duration::from_millis(200),
            &platform,
        )
        .await
        .unwrap_err();
        assert!(err.contains("could not be verified"), "{err}");
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "both the status request and the proof stayed inside the deadline"
        );
    }

    /// A control whose select always lands just past any deadline: the
    /// proof must fail on time, not eventually succeed.
    struct SlowControl;

    #[async_trait::async_trait]
    impl ProxyGroupControl for SlowControl {
        async fn select(&self, _group_tag: &str, _member_tag: &str) -> Result<(), String> {
            tokio::time::sleep(Duration::from_secs(2)).await;
            Ok(())
        }

        async fn selected(&self, _group_tag: &str) -> Result<Option<String>, String> {
            Ok(Some("ksg:00000001".into()))
        }
    }

    #[tokio::test]
    async fn delayed_success_past_the_deadline_is_a_failure() {
        let groups = one_group("proxy", "ksg:00000001", &["ksg:00000000", "ksg:00000001"]);
        let started = std::time::Instant::now();
        let err = apply_and_verify_startup(&SlowControl, &groups, Duration::from_millis(300))
            .await
            .unwrap_err();
        assert!(err.contains("timed out"), "{err}");
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "the proof gave up at the deadline, not when the slow call returned"
        );
    }

    /// A control playing back a fixed script of select/readback results
    /// and recording every call, for switch-sequence unit tests.
    struct ScriptedControl {
        selects: std::sync::Mutex<std::collections::VecDeque<Result<(), String>>>,
        readbacks: std::sync::Mutex<std::collections::VecDeque<Result<Option<String>, String>>>,
        calls: std::sync::Mutex<Vec<String>>,
    }

    impl ScriptedControl {
        fn new(
            selects: Vec<Result<(), String>>,
            readbacks: Vec<Result<Option<String>, String>>,
        ) -> Self {
            Self {
                selects: std::sync::Mutex::new(selects.into()),
                readbacks: std::sync::Mutex::new(readbacks.into()),
                calls: std::sync::Mutex::new(Vec::new()),
            }
        }
    }

    #[async_trait::async_trait]
    impl ProxyGroupControl for ScriptedControl {
        async fn select(&self, group_tag: &str, member_tag: &str) -> Result<(), String> {
            self.calls
                .lock()
                .unwrap()
                .push(format!("select {group_tag} {member_tag}"));
            self.selects.lock().unwrap().pop_front().unwrap_or(Ok(()))
        }

        async fn selected(&self, group_tag: &str) -> Result<Option<String>, String> {
            self.calls
                .lock()
                .unwrap()
                .push(format!("readback {group_tag}"));
            self.readbacks
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or(Ok(None))
        }
    }

    fn scripted(
        selects: Vec<Result<(), String>>,
        readbacks: Vec<Result<Option<String>, String>>,
    ) -> ScriptedControl {
        ScriptedControl::new(selects, readbacks)
    }

    #[tokio::test]
    async fn switch_member_verifies_the_desired_member() {
        let control = scripted(vec![Ok(())], vec![Ok(Some("new".into()))]);
        let outcome = switch_member(&control, "grp", "new", Some("old")).await;
        assert_eq!(outcome.effective_member_tag.as_deref(), Some("new"));
        assert!(outcome.effective_known && outcome.error.is_none());
        assert_eq!(
            control.calls.lock().unwrap().as_slice(),
            ["select grp new", "readback grp"]
        );

        // A select whose error landed after the remote applied still
        // converges: the readback is the truth.
        let control = scripted(vec![Err("boom".into())], vec![Ok(Some("new".into()))]);
        let outcome = switch_member(&control, "grp", "new", Some("old")).await;
        assert_eq!(outcome.effective_member_tag.as_deref(), Some("new"));
        assert!(outcome.effective_known && outcome.error.is_none());
    }

    #[tokio::test]
    async fn switch_member_refusal_keeps_the_verified_previous_member() {
        let control = scripted(vec![Err("refused".into())], vec![Ok(Some("old".into()))]);
        let outcome = switch_member(&control, "grp", "new", Some("old")).await;
        assert_eq!(outcome.effective_member_tag.as_deref(), Some("old"));
        assert!(outcome.effective_known);
        let error = outcome.error.expect("the refusal is the error");
        assert!(error.contains("refused"), "{error}");
        // No rollback was needed: the readback already proves `old`.
        assert_eq!(control.calls.lock().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn switch_member_rolls_back_an_ambiguous_selection() {
        // The readback fails after the select: the remote may already
        // apply `new`, so only a verified rollback may claim `old`.
        let control = scripted(
            vec![Ok(()), Ok(())],
            vec![Err("down".into()), Ok(Some("old".into()))],
        );
        let outcome = switch_member(&control, "grp", "new", Some("old")).await;
        assert_eq!(outcome.effective_member_tag.as_deref(), Some("old"));
        assert!(outcome.effective_known);
        let error = outcome.error.expect("the failure stays visible");
        assert!(
            error.contains("down") && error.contains("rolled back"),
            "{error}"
        );
        assert_eq!(
            control.calls.lock().unwrap().as_slice(),
            [
                "select grp new",
                "readback grp",
                "select grp old",
                "readback grp"
            ]
        );
    }

    #[tokio::test]
    async fn switch_member_reports_unknown_when_rollback_cannot_be_verified() {
        let control = scripted(
            vec![Ok(()), Ok(())],
            vec![Err("down".into()), Err("still down".into())],
        );
        let outcome = switch_member(&control, "grp", "new", Some("old")).await;
        assert_eq!(outcome.effective_member_tag, None);
        assert!(!outcome.effective_known);
        let error = outcome.error.expect("the ambiguity is explicit");
        assert!(error.contains("down"), "{error}");
        assert!(error.contains("rollback"), "{error}");
    }

    #[tokio::test]
    async fn switch_member_never_assumes_a_previous_member_it_cannot_roll_back_to() {
        // No verified previous member: a failed readback is unknown, and
        // no rollback select is attempted blind.
        let control = scripted(vec![Ok(())], vec![Err("down".into())]);
        let outcome = switch_member(&control, "grp", "new", None).await;
        assert_eq!(outcome.effective_member_tag, None);
        assert!(!outcome.effective_known);
        assert_eq!(control.calls.lock().unwrap().len(), 2);

        // But a readback naming some member is knowledge even with no
        // previous member to roll back to.
        let control = scripted(vec![Ok(())], vec![Ok(Some("other".into()))]);
        let outcome = switch_member(&control, "grp", "new", None).await;
        assert_eq!(outcome.effective_member_tag.as_deref(), Some("other"));
        assert!(outcome.effective_known && outcome.error.is_some());
    }

    #[tokio::test]
    async fn auto_only_pre_control_record_loads_without_a_projection() {
        use crate::lifecycle::{
            JudgedRecord, build_judged_candidate, load_or_reconstruct_judged_artifact,
            write_judged_record,
        };
        use crate::platform::Platform;
        let (platform, _dir) = crate::testutil::TestPlatform::new();
        let state = group_state(CoreEngine::SingBox, ProxyGroupMode::AutoLatency, None);
        let artifact =
            build_judged_candidate(&platform, &state, ActiveTarget::proxy_group("pg1"), 5).unwrap();
        assert!(artifact.control_groups.is_empty());
        write_judged_record(&platform, &artifact).await.unwrap();
        let record_path = platform.paths().judged_refresh_record();
        let text = crate::fs::read_text(&platform, &record_path).await.unwrap();
        let record: JudgedRecord = serde_json::from_str(&text).unwrap();
        assert!(record.control_groups.is_empty());

        // The saved state no longer rebuilds the artifact at all (its
        // members are gone): an Auto-only record needs no projection
        // rebuild, so the staged-hash-verified artifact still loads.
        let mut broken = state.clone();
        broken.profiles.clear();
        let loaded = load_or_reconstruct_judged_artifact(&platform, &broken, &record)
            .await
            .unwrap();
        assert!(loaded.control_groups.is_empty());
        assert_eq!(loaded.config_hash().unwrap(), record.config_hash);
        assert!(
            !crate::group_control::config_needs_manual_projection(
                CoreEngine::SingBox,
                &loaded.config.config
            ),
            "the urltest shape is Auto, not Manual"
        );
    }

    #[tokio::test]
    async fn real_core_manual_startup_selects_persisted_member() {
        real_core_manual_startup(CoreEngine::Xray).await;
        real_core_manual_startup(CoreEngine::SingBox).await;
    }

    #[tokio::test]
    async fn real_core_rule_group_member_switches_live() {
        real_core_rule_group_live_switch(CoreEngine::Xray).await;
        real_core_rule_group_live_switch(CoreEngine::SingBox).await;
    }

    /// Run one real core on an Auto-group launch and collect its health
    /// surface: the endpoint must answer on both engines. The members
    /// dial nothing reachable (loopback TLS probes against closed ports),
    /// so verdicts may legitimately be dead or not-yet-reported — what
    /// must hold is that the collection itself succeeds against the real
    /// core's API shape, for Xray through the observatory service.
    async fn real_core_auto_health(engine: CoreEngine) {
        let Some(bin) = find_staged_core(engine) else {
            return;
        };
        let mut state = group_state(engine, ProxyGroupMode::AutoLatency, None);
        let _ports = with_ephemeral_port(&mut state);
        let root = ActiveTarget::proxy_group("pg1");
        let (built, manual) = control_groups_for(&state, &root);
        assert!(manual.is_empty());
        let plan = compiled_routing_plan_for_root(&state, &root).unwrap();
        let health_groups = health_control_groups(engine, &built.config, plan.as_ref()).unwrap();
        assert_eq!(health_groups.len(), 1);
        let launch = materialize_launch(
            engine,
            &built.config,
            &manual,
            &health_groups,
            std::path::Path::new("runtime.json"),
            &[built.plan.ports.socks, built.plan.ports.http],
        )
        .await
        .unwrap()
        .expect("an Auto group materializes a health endpoint");
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.json");
        std::fs::write(
            &cfg_path,
            serde_json::to_string_pretty(&launch.config).unwrap(),
        )
        .unwrap();
        let mut command = tokio::process::Command::new(&bin);
        match engine {
            CoreEngine::SingBox => {
                command.args(["run", "-c"]).arg(&cfg_path);
            }
            CoreEngine::Xray => {
                command.args(["run", "-c"]).arg(&cfg_path);
                if let Some(parent) = bin.parent() {
                    command.current_dir(parent);
                }
            }
        }
        command
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .kill_on_drop(true);
        let mut child = command.spawn().unwrap();
        // The core may need a moment to bring its listener up; retry the
        // collection inside a bounded window. For Xray the first answered
        // collection may still be probe-empty, so keep polling until the
        // observatory reports verdicts for every member.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(25);
        let mut health = None;
        while tokio::time::Instant::now() < deadline {
            match launch.control.health().await {
                Ok(collected) => {
                    let complete = engine == CoreEngine::SingBox
                        || health_groups[0].members.iter().all(|member| {
                            collected.members.iter().any(|(tag, _)| tag == &member.tag)
                        });
                    health = Some(collected);
                    if complete {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(500)).await;
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(500)).await,
            }
        }
        let health = health.unwrap_or_else(|| {
            panic!(
                "{}: the real core's health surface never answered",
                engine_name(engine)
            )
        });
        match engine {
            CoreEngine::SingBox => {
                let tag = &health_groups[0].config_tag;
                assert!(
                    health.current.get(tag).is_some_and(|now| !now.is_empty()),
                    "sing-box urltest reports its current member: {health:?}"
                );
                for member in &health_groups[0].members {
                    assert!(
                        health.members.iter().any(|(tag, _)| tag == &member.tag),
                        "sing-box reports a verdict slot for member {}",
                        member.key
                    );
                }
            }
            CoreEngine::Xray => {
                // Required, not conditional: the observatory must report
                // verdicts for every Auto member by now.
                assert!(
                    !health.members.is_empty(),
                    "xray observatory reported no members at all"
                );
                for member in &health_groups[0].members {
                    let obs = health
                        .members
                        .iter()
                        .find(|(tag, _)| tag == &member.tag)
                        .map(|(_, obs)| obs)
                        .unwrap_or_else(|| {
                            panic!("xray observatory never reported member {}", member.key)
                        });
                    assert_eq!(
                        obs.alive,
                        Some(false),
                        "an unreachable loopback member reads dead, never alive"
                    );
                }
            }
        }
        // Reap the child explicitly (and await it) before the port guard
        // drops at function end: a merely-dropped child could still hold
        // its probed ports into the next serialized real-core test.
        let _ = child.kill().await;
        let _ = child.wait().await;
    }

    /// An Auto root group over a/b plus a Manual rule group over the
    /// distinct profiles c/d: the mixed launch whose semantic observatory
    /// covers only the Auto members.
    fn mixed_auto_manual_state() -> AppState {
        let mut state = group_state(CoreEngine::Xray, ProxyGroupMode::AutoLatency, None);
        let mut c = crate::testutil::vless_at(9443);
        c.meta_mut().id = "c".into();
        let mut d = crate::testutil::vless_at(8444);
        d.meta_mut().id = "d".into();
        state.profiles.push(c.clone());
        state.profiles.push(d.clone());
        state.proxy_groups.push(ProxyGroup {
            id: "pg2".into(),
            name: "RuleGroup".into(),
            engine: CoreEngine::Xray,
            origin: ProxyGroupOrigin::User,
            mode: ProxyGroupMode::Manual,
            membership: ProxyGroupMembership::Explicit,
            members: vec![member("kc", &c), member("kd", &d)],
            selected_member_key: Some("kc".into()),
            probe_url: None,
            probe_interval_secs: None,
        });
        state.settings.routing_mode = RoutingMode::Rules;
        let mut rule = RoutingRule {
            id: "r1".into(),
            remarks: "to pg2".into(),
            enabled: true,
            outbound_tag: String::new(),
            target: None,
            domain: Some(vec!["x.example".into()]),
            ip: None,
            port: None,
            network: None,
            protocol: None,
            process: None,
            package_name: None,
            source_ip: None,
        };
        rule.set_route_target(RouteTarget::proxy_group("pg2"));
        state.rule_blocks = vec![kasumi_core::route::RuleBlock {
            id: "b1".into(),
            name: "block1".into(),
            rules: vec![rule],
            source_sub_id: None,
        }];
        state.routes[0].blocks = vec![kasumi_core::route::RouteBlockRef {
            block_id: "b1".into(),
            enabled: true,
        }];
        state
    }

    #[tokio::test]
    async fn mixed_auto_manual_launch_unions_observatory_subjects() {
        let state = mixed_auto_manual_state();
        let root = ActiveTarget::proxy_group("pg1");
        let (built, manual) = control_groups_for(&state, &root);
        assert_eq!(manual.len(), 1, "only the rule Manual group needs a proof");
        assert_eq!(manual[0].group_id, "pg2");
        let plan = compiled_routing_plan_for_root(&state, &root).unwrap();
        let health_groups =
            health_control_groups(CoreEngine::Xray, &built.config, plan.as_ref()).unwrap();
        assert_eq!(health_groups.len(), 2);
        let semantic_subjects: Vec<String> = built.config["observatory"]["subjectSelector"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|s| s.as_str().map(str::to_string))
            .collect();
        let launch = materialize_launch(
            CoreEngine::Xray,
            &built.config,
            &manual,
            &health_groups,
            std::path::Path::new("runtime.json"),
            &[],
        )
        .await
        .unwrap()
        .expect("the mixed launch materializes its endpoint");
        let launch_subjects: Vec<String> = launch.config["observatory"]["subjectSelector"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|s| s.as_str().map(str::to_string))
            .collect();
        // The semantic subjects cover only the Auto root's members; the
        // launch copy unions in the Manual rule group's distinct members,
        // without duplicates, and the semantic config is untouched.
        for group in &health_groups {
            for member in &group.members {
                assert!(
                    launch_subjects.contains(&member.tag),
                    "member {} of {} is observed in the launch copy",
                    member.key,
                    group.group_id
                );
            }
        }
        let mut deduped = launch_subjects.clone();
        deduped.sort();
        deduped.dedup();
        assert_eq!(
            deduped.len(),
            launch_subjects.len(),
            "no duplicate subjects"
        );
        assert!(
            health_groups[1]
                .members
                .iter()
                .any(|m| !semantic_subjects.contains(&m.tag)),
            "the Manual members were not in the semantic selector to begin with"
        );
        assert_eq!(
            built.config["observatory"]["subjectSelector"]
                .as_array()
                .unwrap()
                .len(),
            semantic_subjects.len(),
            "the semantic config still lists only its own subjects"
        );
    }
    #[tokio::test]
    async fn real_core_auto_group_health_collection() {
        real_core_auto_health(CoreEngine::Xray).await;
        real_core_auto_health(CoreEngine::SingBox).await;
    }

    /// Mixed launch against the real Xray core: the semantic observatory
    /// covers only the Auto root's members, so the Manual rule group's
    /// members must arrive through the launch-copy union — and its
    /// startup proof must still land on the same core.
    #[tokio::test]
    async fn real_core_mixed_auto_manual_health() {
        let engine = CoreEngine::Xray;
        let Some(bin) = find_staged_core(engine) else {
            return;
        };
        let mut state = mixed_auto_manual_state();
        let _ports = with_ephemeral_port(&mut state);
        let root = ActiveTarget::proxy_group("pg1");
        let (built, manual) = control_groups_for(&state, &root);
        assert_eq!(manual.len(), 1);
        let plan = compiled_routing_plan_for_root(&state, &root).unwrap();
        let health_groups = health_control_groups(engine, &built.config, plan.as_ref()).unwrap();
        assert_eq!(health_groups.len(), 2);
        let launch = materialize_launch(
            engine,
            &built.config,
            &manual,
            &health_groups,
            std::path::Path::new("runtime.json"),
            &[built.plan.ports.socks, built.plan.ports.http],
        )
        .await
        .unwrap()
        .expect("the mixed launch materializes its endpoint");
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.json");
        std::fs::write(
            &cfg_path,
            serde_json::to_string_pretty(&launch.config).unwrap(),
        )
        .unwrap();
        let mut command = tokio::process::Command::new(&bin);
        command.args(["run", "-c"]).arg(&cfg_path);
        if let Some(parent) = bin.parent() {
            command.current_dir(parent);
        }
        command
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .kill_on_drop(true);
        let mut child = command.spawn().unwrap();
        // The Manual rule group's persisted selection proves against the
        // same core the Auto root runs on.
        apply_and_verify_startup(&launch.control, &launch.groups, Duration::from_secs(15))
            .await
            .unwrap();
        // Every member of both groups must be observed (all dial
        // unreachable loopback endpoints, so all read dead).
        let deadline = tokio::time::Instant::now() + Duration::from_secs(25);
        let mut complete = false;
        while tokio::time::Instant::now() < deadline && !complete {
            let health = launch.control.health().await.unwrap();
            complete = health_groups.iter().all(|group| {
                group.members.iter().all(|member| {
                    health
                        .members
                        .iter()
                        .find(|(tag, _)| tag == &member.tag)
                        .is_some_and(|(_, obs)| obs.alive == Some(false))
                })
            });
            if !complete {
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
        }
        let _ = child.kill().await;
        let _ = child.wait().await;
        assert!(
            complete,
            "both the Auto root's and the Manual rule group's members are observed dead"
        );
    }
}
