use std::collections::HashMap;
use std::time::Duration;

use async_trait::async_trait;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GroupControlError {
    ConnectionFailed(String),
    Timeout(String),
    Http(u16, String),
    Grpc(String),
    NotFound(String),
    InvalidResponse(String),
}

impl GroupControlError {
    pub fn is_unreachable(&self) -> bool {
        matches!(
            self,
            Self::ConnectionFailed(_) | Self::Timeout(_) | Self::Http(401 | 403, _)
        )
    }
}

impl std::fmt::Display for GroupControlError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ConnectionFailed(msg) => write!(f, "group control connection failed: {msg}"),
            Self::Timeout(msg) => write!(f, "group control timed out: {msg}"),
            Self::Http(code, msg) => write!(f, "group control HTTP {code}: {msg}"),
            Self::Grpc(msg) => write!(f, "group control gRPC error: {msg}"),
            Self::NotFound(msg) => write!(f, "group control target not found: {msg}"),
            Self::InvalidResponse(msg) => write!(f, "group control invalid response: {msg}"),
        }
    }
}

impl std::error::Error for GroupControlError {}

/// Native group state read from the running core.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NativeGroupState {
    pub effective_member_tag: Option<String>,
}

/// Native member health reported by the running core.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NativeMemberHealth {
    pub alive: Option<bool>,
    pub delay_ms: Option<u64>,
    pub last_error: Option<String>,
}

/// Engine-neutral facade for runtime proxy group control and observation.
#[async_trait]
pub trait GroupControl: Send + Sync {
    /// Wait for the native control plane listener to accept queries.
    async fn wait_ready(&self, timeout: Duration) -> Result<(), GroupControlError>;

    /// Select a member by its native outbound tag in a group.
    async fn select_member(
        &self,
        group_tag: &str,
        member_tag: &str,
    ) -> Result<(), GroupControlError>;

    /// Read the current effective state of a group.
    async fn read_group_state(
        &self,
        group_tag: &str,
    ) -> Result<NativeGroupState, GroupControlError>;

    /// Read native health/latency across all monitored outbounds.
    async fn read_health(&self) -> Result<HashMap<String, NativeMemberHealth>, GroupControlError>;
}
