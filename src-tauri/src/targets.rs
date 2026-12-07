//! Log targets shared by more than one module in this crate.

use kasumi_log::Area;

pub(crate) const PLATFORM: Area = Area::new("kasumi::platform");
pub(crate) const HELPER: Area = Area::new("kasumi::helper");
