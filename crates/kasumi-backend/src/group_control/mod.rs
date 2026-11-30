pub mod client;
pub mod singbox;
pub mod xray;
pub mod xray_api;

#[cfg(test)]
pub mod fake_server;
#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::time::Duration;

use async_trait::async_trait;
use kasumi_core::contract::GroupMemberHealth;
use kasumi_core::enums::CoreEngine;
use kasumi_core::group_compile::{MaterializedGroup, MaterializedMember};

pub use client::{GroupControl, GroupControlError, NativeGroupState, NativeMemberHealth};
pub use singbox::SingboxClient;
pub use xray::XrayClient;

pub const DEFAULT_HEALTH_MAX_AGE: Duration = Duration::from_secs(600);

/// Volatile control session for a running core with materialized proxy groups.
#[derive(Clone)]
pub struct ControlSession {
    pub port: u16,
    pub secret: Option<String>,
    pub engine: CoreEngine,
    pub groups: BTreeMap<String, MaterializedGroup>,
    pub health_max_age: Duration,
}

impl fmt::Debug for ControlSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ControlSession")
            .field("engine", &self.engine)
            .field("group_ids", &self.groups.keys())
            .finish_non_exhaustive()
    }
}

impl ControlSession {
    pub fn new(
        port: u16,
        secret: Option<String>,
        engine: CoreEngine,
        groups: BTreeMap<String, MaterializedGroup>,
    ) -> Self {
        Self::with_health_max_age(port, secret, engine, groups, DEFAULT_HEALTH_MAX_AGE)
    }

    pub fn with_health_max_age(
        port: u16,
        secret: Option<String>,
        engine: CoreEngine,
        groups: BTreeMap<String, MaterializedGroup>,
        health_max_age: Duration,
    ) -> Self {
        Self {
            port,
            secret,
            engine,
            groups,
            health_max_age,
        }
    }

    pub fn client(&self) -> CoreGroupClient {
        match self.engine {
            CoreEngine::SingBox => CoreGroupClient::Singbox(SingboxClient::with_health_max_age(
                self.port,
                self.secret.clone().unwrap_or_default(),
                self.health_max_age,
            )),
            CoreEngine::Xray => CoreGroupClient::Xray(XrayClient::with_health_max_age(
                self.port,
                self.health_max_age,
            )),
        }
    }
}

pub(crate) fn reported_member_health(
    group: &MaterializedGroup,
    health: Option<&HashMap<String, NativeMemberHealth>>,
) -> Vec<GroupMemberHealth> {
    group
        .members
        .iter()
        .map(|member| {
            let health = health.and_then(|health| health.get(&member.tag));
            GroupMemberHealth {
                member_key: member.key.clone(),
                alive: health.and_then(|h| h.alive),
                delay_ms: health.and_then(|h| h.delay_ms),
                last_error: health.and_then(|h| h.last_error.clone()),
            }
        })
        .collect()
}

pub enum CoreGroupClient {
    Singbox(SingboxClient),
    Xray(XrayClient),
}

#[async_trait]
impl GroupControl for CoreGroupClient {
    async fn wait_ready(&self, timeout: Duration) -> Result<(), GroupControlError> {
        match self {
            Self::Singbox(c) => c.wait_ready(timeout).await,
            Self::Xray(c) => c.wait_ready(timeout).await,
        }
    }

    async fn select_member(
        &self,
        group_tag: &str,
        member_tag: &str,
    ) -> Result<(), GroupControlError> {
        match self {
            Self::Singbox(c) => c.select_member(group_tag, member_tag).await,
            Self::Xray(c) => c.select_member(group_tag, member_tag).await,
        }
    }

    async fn read_group_state(
        &self,
        group_tag: &str,
    ) -> Result<NativeGroupState, GroupControlError> {
        match self {
            Self::Singbox(c) => c.read_group_state(group_tag).await,
            Self::Xray(c) => c.read_group_state(group_tag).await,
        }
    }

    async fn read_health(&self) -> Result<HashMap<String, NativeMemberHealth>, GroupControlError> {
        match self {
            Self::Singbox(c) => c.read_health().await,
            Self::Xray(c) => c.read_health().await,
        }
    }
}

impl CoreGroupClient {
    /// Apply and verify a Manual group member selection against the running core.
    /// Returns the verified effective member key on success.
    pub async fn apply_and_verify_manual(
        &self,
        group: &MaterializedGroup,
        target: &MaterializedMember,
    ) -> Result<String, GroupControlError> {
        self.select_member(&group.tag, &target.tag).await?;
        let state = self.read_group_state(&group.tag).await?;
        if state.effective_member_tag.as_deref() == Some(&target.tag) {
            Ok(target.key.clone())
        } else {
            Err(GroupControlError::InvalidResponse(format!(
                "group {} member {} selection verification failed: unexpected effective member",
                group.id, target.key
            )))
        }
    }

    pub(crate) async fn observe_effective_member(
        &self,
        group: &MaterializedGroup,
        _health: &Result<HashMap<String, NativeMemberHealth>, GroupControlError>,
    ) -> Result<String, GroupControlError> {
        self.read_effective_member_key(group, None)
            .await?
            .ok_or_else(|| GroupControlError::InvalidResponse("effective member is unknown".into()))
    }

    pub async fn read_effective_member_key(
        &self,
        group: &MaterializedGroup,
        _health_map: Option<&HashMap<String, NativeMemberHealth>>,
    ) -> Result<Option<String>, GroupControlError> {
        let state = self.read_group_state(&group.tag).await?;
        let Some(tag) = state.effective_member_tag else {
            return Ok(None);
        };
        Ok(group
            .members
            .iter()
            .find(|member| member.tag == tag)
            .map(|member| member.key.clone()))
    }
}
