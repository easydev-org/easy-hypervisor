//! AArch64 architecture module.
//!
//! The neutral register types live in [`crate::arch::arm_types`] and are re-exported here. The
//! KVM AArch64 ioctl layer is implemented by `arch::aarch64::kvm` (compiled when targeting aarch64).

pub mod boot;
pub mod pl011;
pub mod regs;
#[cfg(target_arch = "aarch64")]
pub mod virtio;
#[cfg(all(target_arch = "aarch64", unix))]
pub mod machine;
#[cfg(target_arch = "aarch64")]
pub mod snapshot;

#[cfg(all(target_arch = "aarch64", target_os = "linux"))]
pub mod kvm;
pub mod tcg;
