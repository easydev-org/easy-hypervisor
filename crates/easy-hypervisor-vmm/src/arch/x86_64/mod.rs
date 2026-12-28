//! x86_64 architecture module.

// The register PODs are named by the arch-neutral `X86VcpuState` trait, so they compile on every
// target; everything else is the real x86_64 machine and is omitted from AArch64 builds.
pub mod regs;
/// x86-64 MMIO instruction decoding (shared by backends that report the faulting GPA only).
pub mod mmio_decode;
#[cfg(target_arch = "x86_64")]
pub mod snapshot;

#[cfg(target_arch = "x86_64")]
pub mod boot;
#[cfg(target_arch = "x86_64")]
pub mod machine;
pub mod platform;
pub mod platform_devices;
