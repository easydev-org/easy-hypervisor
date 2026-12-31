//! Backend-neutral seam for the easyos VCPU backend (seL4 VCPU ABI).
//!
//! The easyos microkernel does not expose the old `SYS_VCPU_*` (104..119) syscall
//! family any more: a VCPU is a seL4 object driven through invocations
//! (`VCPU_WriteVMCS`/`VCPU_ReadVMCS`/`VCPU_WriteRegisters`/`VCPU_SetTCB`) plus the
//! `SYS_VM_ENTER` (-32) syscall, with EPT page tables built from seL4 EPT objects
//! (`X86_EPT_PML4` + `X86_Page_Map_EPT` / `X86EPTPDPT/PD/PT_Map`). This module is
//! the trait seam between the backend-neutral VMM and that ABI: `hv_easyos` is
//! written against it (host tests use a mock; the ring-3 `easyos-vmm` server and
//! the `easyrt` feature implement it over the kernel's seL4 ABI).
//!
//! Everything here is `no_std`-friendly (core + alloc only).

use crate::hv::HvError;

/// Exit information decoded from a `SYS_VM_ENTER` return (seL4 vmenter ABI:
/// msgInfo label FAULT(1), MR0 guest RIP, MR3 exit reason, MR4 exit
/// qualification, MR5 instruction length, MR6 fault GPA, MR7 RFLAGS,
/// MR8 interrupt state, MR9 CR3, MR10..24 the 15 guest GPRs in seL4 order).
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct VmExitInfo {
    pub rip: u64,
    pub reason: u64,
    pub qual: u64,
    pub instruction_len: u64,
    pub fault_gpa: u64,
    pub rflags: u64,
    pub int_state: u64,
    pub cr3: u64,
    /// Guest GPRs in seL4 `VCPUContext` order: RAX, RBX, RCX, RDX, RSI, RDI, RBP, R8..R15.
    pub gprs: [u64; 15],
    /// True when the entry failed (`VMFAIL` / `u64::MAX` reason).
    pub vmfail: bool,
}

/// The seL4 VCPU ABI an easyos VMM needs. All methods are synchronous and take
/// plain integers/capability slots so the trait stays object-safe and `Send`.
pub trait SeL4Vcpu {
    /// Retype a fresh `VCPU` object into our CNode; returns its cap slot.
    fn vcpu_create(&mut self) -> Result<u64, HvError>;
    /// `VCPU_SetTCB(vcpu, tcb)` — bind the VCPU to the calling thread's TCB.
    fn vcpu_set_tcb(&mut self, vcpu: u64, tcb: u64) -> Result<(), HvError>;
    /// `VCPU_WriteVMCS(vcpu, field, value)`.
    fn vcpu_write_vmcs(&mut self, vcpu: u64, field: u32, value: u64) -> Result<(), HvError>;
    /// `VCPU_ReadVMCS(vcpu, field)`.
    fn vcpu_read_vmcs(&mut self, vcpu: u64, field: u32) -> Result<u64, HvError>;
    /// `VCPU_WriteRegisters(vcpu, gprs)` — 15 guest GPRs in seL4 order.
    fn vcpu_write_registers(&mut self, vcpu: u64, gprs: &[u64; 15]) -> Result<(), HvError>;
    /// `VCPU_WriteMSR(vcpu, msr, value)` (seL4 x86_64 VTX 64-bit guests).
    fn vcpu_write_msr(&mut self, vcpu: u64, msr: u32, value: u64) -> Result<(), HvError>;
    /// `VCPU_ReadMSR(vcpu, msr)`.
    fn vcpu_read_msr(&mut self, vcpu: u64, msr: u32) -> Result<u64, HvError>;
    /// `VCPU_EnableIOPort(vcpu, low, high, ioport)` / `DisableIOPort`.
    fn vcpu_enable_ioport(&mut self, vcpu: u64, low: u64, high: u64, ioport: u64) -> Result<(), HvError>;
    /// `SYS_VM_ENTER(eip, ppc, int_info)` — run the guest bound to `vcpu` until a
    /// VM exit and return the decoded exit info.
    fn vm_enter(&mut self, vcpu: u64, eip: u64, ppc: u64, int_info: u64) -> Result<VmExitInfo, HvError>;
    /// Allocate a fresh `EPT PML4` object (cap slot) for the guest address space.
    fn ept_pml4_create(&mut self) -> Result<u64, HvError>;
    /// Map a 4 KiB frame into the EPT at `gpa` (seL4 `X86_Page_Map_EPT`).
    fn ept_map_frame(&mut self, ept: u64, frame: u64, gpa: u64, writable: bool) -> Result<(), HvError>;
    /// `TCB_SetEPTRoot(tcb, ept)` — install the EPT root on the running TCB.
    fn tcb_set_ept_root(&mut self, tcb: u64, ept: u64) -> Result<(), HvError>;
    /// Allocate a 4 KiB frame object (cap slot) and return its physical address.
    fn frame_create(&mut self) -> Result<(u64, u64), HvError>;
    /// Map a 4 KiB frame into our own VSpace at `va` so the VMM can write it.
    fn frame_map_self(&mut self, frame: u64, va: u64) -> Result<(), HvError>;
    /// Unmap a frame from our own VSpace (seL4: a Frame cap maps into one place
    /// at a time, so unmap before mapping it into the EPT).
    fn frame_unmap_self(&mut self, frame: u64) -> Result<(), HvError>;
}

/// Exit-reason constants (Intel SDM 25.2), shared by the backend and the VMM.
pub mod exit_reason {
    pub const EXCEPTION_OR_NMI: u64 = 0;
    pub const EXTERNAL_INT: u64 = 1;
    pub const CPUID: u64 = 10;
    pub const HLT: u64 = 12;
    pub const IO: u64 = 30;
    pub const RDMSR: u64 = 31;
    pub const WRMSR: u64 = 32;
    pub const EPT_VIOLATION: u64 = 48;
    pub const VMENTRY_FAIL: u64 = 0xFFFF;
}

/// seL4 VMCS field encodings used by the VMM (subset; same values as
/// `easy-os-kernel`'s `src/arch/x86_64/vmm.rs`).
pub mod vmcs {
    pub const GUEST_CS_SELECTOR: u32 = 0x0802;
    pub const GUEST_CS_BASE: u32 = 0x6808;
    pub const GUEST_CS_LIMIT: u32 = 0x4802;
    pub const GUEST_CS_ACCESS_RIGHTS: u32 = 0x4816;
    pub const GUEST_RIP: u32 = 0x681e;
    pub const GUEST_RSP: u32 = 0x681c;
    pub const GUEST_RFLAGS: u32 = 0x6820;
    pub const GUEST_CR0: u32 = 0x6800;
    pub const GUEST_CR3: u32 = 0x6802;
    pub const GUEST_CR4: u32 = 0x6804;
    pub const GUEST_EFER: u32 = 0x2806;
    pub const GUEST_PAT: u32 = 0x2804;
    pub const CTL_PIN: u32 = 0x4000;
    pub const CTL_PRIMARY: u32 = 0x4002;
    pub const CTL_SECONDARY: u32 = 0x401e;
    pub const CTL_EXIT: u32 = 0x400c;
    pub const CTL_ENTRY: u32 = 0x4012;
    pub const CTL_ENTRY_INT_INFO: u32 = 0x4016;
    pub const CTL_EXCEPTION_BITMAP: u32 = 0x4004;
    pub const CTL_EPT_PTR: u32 = 0x201a;
    pub const GUEST_LINK_POINTER: u32 = 0x2800;
    pub const DATA_INSTRUCTION_ERROR: u32 = 0x4400;
    pub const EXIT_REASON: u32 = 0x4402;
    pub const EXIT_QUALIFICATION: u32 = 0x6400;
}

/// Decode a seL4 `SYS_VM_ENTER` result (msgInfo + 25 MRs as delivered by the
/// kernel: MR0..3 in registers, MR4..24 in the IPC buffer) into a
/// [`VmExitInfo`]. `mr` is indexed 0..25.
pub fn decode_vm_exit(mr: &[u64; 25]) -> VmExitInfo {
    let reason = mr[3];
    let vmfail = reason == u64::MAX;
    let mut gprs = [0u64; 15];
    gprs.copy_from_slice(&mr[10..25]);
    VmExitInfo {
        rip: mr[0],
        reason: if vmfail { exit_reason::VMENTRY_FAIL } else { reason & 0xffff },
        qual: mr[4],
        instruction_len: mr[5],
        fault_gpa: mr[6],
        rflags: mr[7],
        int_state: mr[8],
        cr3: mr[9],
        gprs,
        vmfail,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_hlt_exit() {
        let mut mr = [0u64; 25];
        mr[0] = 0x1000; // rip
        mr[3] = 12;     // HLT
        mr[4] = 0x1122; // qual
        mr[10] = 0xaa;  // RAX
        mr[24] = 0xbb;  // R15
        let e = decode_vm_exit(&mr);
        assert!(!e.vmfail);
        assert_eq!(e.reason, exit_reason::HLT);
        assert_eq!(e.rip, 0x1000);
        assert_eq!(e.qual, 0x1122);
        assert_eq!(e.gprs[0], 0xaa);
        assert_eq!(e.gprs[14], 0xbb);
    }

    #[test]
    fn decode_vmfail() {
        let mut mr = [0u64; 25];
        mr[3] = u64::MAX;
        mr[4] = u64::MAX;
        let e = decode_vm_exit(&mr);
        assert!(e.vmfail);
        assert_eq!(e.reason, exit_reason::VMENTRY_FAIL);
    }
}
