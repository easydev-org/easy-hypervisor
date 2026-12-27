//! AArch64 architectural guest state (backend-neutral POD types).
//!
//! The definitions live in [`crate::arch::arm_types`] so the architecture-neutral `hv` seam can name
//! them on every build; this module is the AArch64-side re-export (plus the KVM one-reg id helpers
//! that only the AArch64 backend uses).
pub use crate::arch::arm_types::*;
