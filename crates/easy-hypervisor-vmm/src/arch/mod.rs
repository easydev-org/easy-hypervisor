//! Architecture-specific code, split by guest ISA.
//!
//! Each arch module owns everything that depends on the *guest* instruction set architecture:
//!   * `regs`     — architectural vCPU register/state POD types (and their KVM ABI conversions);
//!   * `machine`  — boot protocol + machine construction helpers (kernel load, initial vCPU state,
//!                  interrupt-controller and platform-device models);
//!   * `kvm`      — the KVM ioctl layer for that ISA (register access, irqchip creation, exits).
//!
//! The architecture-neutral seam lives in [`crate::hv`] (`Hypervisor`/`Vm`/`Vcpu` + `Exit`), the
//! device models in `virtio_*`/`devices.rs`, and the vCPU run loop in `vp.rs`. On a given build only
//! the module matching `target_arch` is compiled, so the x86_64 backend never sees AArch64 types and
//! vice versa.

pub mod arm_types;

/// The architecture's snapshot vCPU-state type (`arch/x86_64/snapshot.rs` or
/// `arch/aarch64/snapshot.rs`), named uniformly by the shared snapshot layer.
#[cfg(target_arch = "x86_64")]
pub mod current_snapshot {
    pub(crate) use super::x86_64::snapshot::VcpuStateSnap;
}
#[cfg(target_arch = "aarch64")]
pub mod current_snapshot {
    pub(crate) use super::aarch64::snapshot::VcpuStateSnap;
}

pub mod x86_64;
#[cfg(target_arch = "aarch64")]
pub mod aarch64;

/// The guest architecture this build targets (matches the host arch: KVM requires same-ISA).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Arch {
    X86_64,
    Aarch64,
}

/// Compile-time arch of this build.
#[cfg(target_arch = "x86_64")]
pub const CURRENT: Arch = Arch::X86_64;
#[cfg(target_arch = "aarch64")]
pub const CURRENT: Arch = Arch::Aarch64;

/// Compile-time arch kind used by [`crate::hv::ARCH`] (defined here to avoid a dependency cycle).
#[cfg(target_arch = "x86_64")]
pub const CURRENT_KIND: crate::hv::ArchKind = crate::hv::ArchKind::X86_64;
#[cfg(target_arch = "aarch64")]
pub const CURRENT_KIND: crate::hv::ArchKind = crate::hv::ArchKind::Aarch64;

/// Backwards-compatible re-export of the x86_64 register PODs under the old `hv_regs` name.
#[cfg(target_arch = "x86_64")]
pub mod x86_64_regs {
    pub use super::x86_64::regs::*;
}
