//! easyos-vmm — the easy-hypervisor VMM as an easyos ring-3 server.
//!
//! This crate is the easyos-side thin VMM service (the analogue of
//! `easy-hypervisor-cli` on the KVM side; previously prototyped as
//! `easyos-server`). It drives the seL4 VCPU ABI that the easyos microkernel
//! exposes — `VCPU_WriteVMCS` / `VCPU_ReadVMCS` / `VCPU_WriteRegisters` /
//! `VCPU_SetTCB` / `VCPU_WriteMSR` / `VCPU_ReadMSR` invocations, the
//! `SYS_VM_ENTER` (-32) syscall and seL4 EPT objects (`X86_EPT_PML4` +
//! `X86_Page_Map_EPT` / `X86EPTPDPT/PD/PT_Map`) — instead of the removed
//! `SYS_VCPU_*` (104..119) private syscalls that the old `hv_easyos` used.
//!
//! Layers:
//!   * [`vmcs`] / [`exit`]: the seL4 VMCS field encodings and the decoded
//!     `SYS_VM_ENTER` exit (msgInfo FAULT, MR0 guest RIP, MR3 reason, MR4
//!     qualification, MR5 instruction length, MR6 fault GPA, MR7 RFLAGS,
//!     MR8 interrupt state, MR9 CR3, MR10..24 the 15 guest GPRs).
//!   * [`backend`]: the `SeL4Vcpu` trait plus a host-testable `MockBackend`.
//!   * [`guest`]: the minimal 64-bit guest image (code `hlt` + a 4-level
//!     page-table hierarchy) and the VMCS setup sequence, shared by the
//!     service and the tests.
//!   * [`real`] (feature `easyos`): the real backend over `easyrt`.
//!   * [`service`]: the request loop skeleton (`easyos-vmm` protocol ops:
//!     `OP_PING` / `OP_VM_CREATE` / `OP_VCPU_RUN` / `OP_VCPU_STATE`).

#![cfg_attr(feature = "easyos", no_std)]
#![allow(dead_code)]

extern crate alloc;

pub mod backend;
pub mod exit;
pub mod guest;
pub mod service;
pub mod vmcs;
#[cfg(feature = "easyos")]
pub mod real;

/// Service protocol (easyos-vmm, manifest service name `vmm`).
pub mod proto {
    /// Interface kind for the VMM control endpoint (matches coreland's
    /// service-interface numbering convention; 24 is the next free kind).
    pub const IF_VMM: u16 = 24;
    pub const OP_PING: u32 = 1;
    /// Create a VM: word0 = guest RAM bytes -> value = vm id.
    pub const OP_VM_CREATE: u32 = 2;
    /// Run one guest entry/exit on a VCPU: word0 = vcpu slot, word1 = entry RIP
    /// -> value = raw VM-exit reason (MR3), or error on VM-entry failure.
    pub const OP_VCPU_RUN: u32 = 3;
    /// Read the last exit info: word0 = which (0 rip, 1 reason, 2 qual,
    /// 3 instruction length, 4 fault GPA, 5..19 the 15 guest GPRs).
    pub const OP_VCPU_EXITINFO: u32 = 4;
    pub const PING_MAGIC: u64 = 0x564d_4d31; // "VMM1"
}
