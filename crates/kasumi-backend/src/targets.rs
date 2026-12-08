//! Log targets shared by more than one module in this crate.
//!
//! A target that only one module logs through stays as a local `const` in that
//! module. Shared targets live here so the same stable string is not duplicated.

use kasumi_log::Area;

pub(crate) const STATE: Area = Area::new("kasumi::state");
pub(crate) const ASSET: Area = Area::new("kasumi::asset");
pub(crate) const PROC: Area = Area::new("kasumi::proc");
pub(crate) const LIFECYCLE: Area = Area::new("kasumi::lifecycle");
pub(crate) const SERVICE: Area = Area::new("kasumi::service");
pub(crate) const SUB: Area = Area::new("kasumi::sub");
pub(crate) const SYS: Area = Area::new("kasumi::sys");

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn target_strings_are_stable() {
        assert_eq!(STATE.target(), "kasumi::state");
        assert_eq!(ASSET.target(), "kasumi::asset");
        assert_eq!(PROC.target(), "kasumi::proc");
        assert_eq!(LIFECYCLE.target(), "kasumi::lifecycle");
        assert_eq!(SERVICE.target(), "kasumi::service");
        assert_eq!(SUB.target(), "kasumi::sub");
        assert_eq!(SYS.target(), "kasumi::sys");
    }
}
