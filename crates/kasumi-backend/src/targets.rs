//! Log targets shared by more than one module in this crate.
//!
//! A target that only one module logs through stays as a local `const` in that
//! module. Shared targets live here so the same stable string is not duplicated.

use kasumi_log::Area;

pub(crate) const STATE: Area = Area::new("kasumi::state");
pub(crate) const ASSET: Area = Area::new("kasumi::asset");
pub(crate) const PROC: Area = Area::new("kasumi::proc");
pub(crate) const LIFECYCLE: Area = Area::new("kasumi::lifecycle");
pub(crate) const SYS: Area = Area::new("kasumi::sys");
