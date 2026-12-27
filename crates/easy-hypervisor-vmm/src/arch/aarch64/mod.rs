//! AArch64 architecture module.
//!
//! The neutral register types live in [`crate::arch::arm_types`] and are re-exported here. The
//! KVM AArch64 ioctl layer is implemented by `arch::aarch64::kvm` (compiled when targeting aarch64).

pub mod boot;
pub mod regs;

#[cfg(all(target_arch = "aarch64", unix))]
pub mod kvm;
