//! Kasumi backend — the transport-neutral orchestration layer.
//!
//! Above [`kasumi_core`]'s pure domain logic, this crate owns everything that
//! touches the host: the [`Platform`] trait (OS operations each shell supplies),
//! process/filesystem/network primitives, and — landing in later Phase 2 slices —
//! the typed command dispatch, the data-path lifecycle and the `Service` that owns
//! it. Desktop wraps these as Tauri commands; the Android module's daemon exposes
//! them over a token-gated WS. Both call the same code; there is no control socket.

pub mod asset_update;
pub mod commands;
pub mod fs;
pub mod fsjson;
pub mod group_control;
pub mod identity;
pub mod jobs;
pub mod lifecycle;
pub mod net;
pub mod platform;
pub mod proc;
pub mod service;
pub mod state;
pub mod state_mw;
pub mod sub_cookies;
pub mod sub_meta;
pub mod sub_update;
pub(crate) mod targets;
pub mod tls_probe;
pub mod updater;

#[cfg(test)]
mod testutil;

pub use commands::{Command, CommandError, Response, dispatch};
pub use platform::{AppInfo, BackendPaths, Engine, FileMeta, Platform, PlatformCapabilities};
pub use service::Service;
pub use updater::LifecycleControl;
