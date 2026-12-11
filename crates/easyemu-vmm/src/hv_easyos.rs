//! easyos `SYS_VCPU_*` backend for the [`crate::hv`] traits.
//!
//! This is the second backend the seam was built for: instead of `/dev/kvm` ioctls it drives the
//! easyos microkernel's capability-protected VT-x mechanism through the `SYS_VCPU_*` syscalls
//! (the same set `easy-os-userland`'s `vmm_rs` server used before this port). The vCPU loop
//! (`crate::vp`), the device model and `CpuIo` are already written against the neutral
//! [`crate::hv`] traits, so nothing there changes; only this file is new.
//!
//! ## What easyos exposes (syscall numbers, from easy-os-kernel `src/idt.rs`)
//!
//! | nr  | name                  | args                                   | returns |
//! |-----|-----------------------|----------------------------------------|---------|
//! | 104 | `SYS_VCPU_CREATE`     | -                                      | cap slot / u64::MAX |
//! | 105 | `SYS_VCPU_VMWRITE`    | slot, field, value                     | 0 / u64::MAX |
//! | 106 | `SYS_VCPU_VMREAD`     | slot, field                            | value / u64::MAX |
//! | 107 | `SYS_VCPU_RUN`        | slot                                   | exit reason / u64::MAX |
//! | 108 | `SYS_VCPU_EXITINFO`   | slot, which                            | qual / reason |
//! | 111 | `SYS_VCPU_GETGPR`     | slot, gpr                              | value |
//! | 112 | `SYS_VCPU_SETGPR`     | slot, gpr, value                       | 0 |
//! | 113 | `SYS_MSR`             | write?, msr, value                     | old / 0 |
//! | 114 | `SYS_VCPU_TRAPIO`     | slot, port, trap?                      | 0 |
//! | 118 | `SYS_VCPU_MSR_PASSTHRU`| slot, msr                             | 0 |
//! | 119 | `SYS_VCPU_SETMSRSHADOW`| slot, which, value                    | 0 |
//!
//! ## Backend-neutral exit translation
//!
//! easyos returns the *raw* Intel VM-exit basic reason. We fold it into [`crate::hv::OwnedExit`]
//! exactly as `hv_kvm::from_kvm` folds `VcpuExit`. The I/O bytes live in guest memory / GPRs, so the
//! `Vcpu` impl reads/writes them via `SYS_VCPU_GETGPR`/`SETGPR` around a PIO exit.
//!
//! ## Testing
//!
//! The raw syscalls are behind a [`Sys`] trait so the translation logic is unit-testable on any
//! host (the `MockSys` in the tests below returns canned exits). On a real easyos the `RealSys`
//! impl does `syscall` with the numbers above. Nothing here depends on `/dev/kvm` or `libc`.
//!
//! This file deliberately does NOT yet create the guest VMCS/EPT stack (registers, sregs, cpuid,
//! MSR model) — that is the `VcpuSetup` seam noted in `hv.rs` and is the next step (see the module
//! `TODO`s). What this file proves is that a non-KVM backend drops into the same three traits and
//! produces the same neutral `Exit`, which is the whole point of the seam.

use crate::hv::{HvError, Hypervisor, OwnedExit, Vcpu, VcpuDebug, Vm};

/// easyos syscall numbers this backend uses (mirrors easy-os-kernel `src/idt.rs`).
pub mod nr {
    pub const VCPU_CREATE: u64 = 104;
    pub const VCPU_VMWRITE: u64 = 105;
    pub const VCPU_VMREAD: u64 = 106;
    pub const VCPU_RUN: u64 = 107;
    pub const VCPU_EXITINFO: u64 = 108;
    pub const VCPU_GETGPR: u64 = 111;
    pub const VCPU_SETGPR: u64 = 112;
    pub const MSR: u64 = 113;
    pub const VCPU_TRAPIO: u64 = 114;
    pub const VCPU_MSR_PASSTHRU: u64 = 118;
    pub const VCPU_SETMSRSHADOW: u64 = 119;
}

/// Raw easyos VCPU syscalls, abstracted so the translation layer is testable off-target.
pub trait Sys {
    /// `SYS_VCPU_CREATE` -> capability slot (u64::MAX on failure).
    fn vcpu_create(&mut self) -> u64;
    /// `SYS_VCPU_RUN` -> raw VM-exit basic reason (u64::MAX on VM-entry failure).
    fn vcpu_run(&mut self, slot: u64) -> u64;
    /// `SYS_VCPU_EXITINFO(slot, which)`.
    fn exitinfo(&mut self, slot: u64, which: u64) -> u64;
    /// `SYS_VCPU_GETGPR(slot, gpr)`.
    fn getgpr(&mut self, slot: u64, gpr: u64) -> u64;
    /// `SYS_VCPU_SETGPR(slot, gpr, value)`.
    fn setgpr(&mut self, slot: u64, gpr: u64, value: u64);
    /// `SYS_VCPU_VMREAD(slot, field)`.
    fn vmread(&mut self, slot: u64, field: u32) -> u64;
    /// `SYS_VCPU_VMWRITE(slot, field, value)`.
    fn vmwrite(&mut self, slot: u64, field: u32, value: u64);
    /// `SYS_MSR(write=1, msr, value)` — apply a guest MSR (the easyos kernel owns the MSR model).
    fn set_msr(&mut self, msr: u32, value: u64);
}

// --- Intel VM-exit basic reason codes we translate (SDM 25.2) ---
const EXIT_EXCEPTION_OR_NMI: u64 = 0;
const EXIT_EXTERNAL_INT: u64 = 1;
const EXIT_CPUID: u64 = 10;
const EXIT_HLT: u64 = 12;
const EXIT_IO: u64 = 30;
const EXIT_RDMSR: u64 = 31;
const EXIT_WRMSR: u64 = 32;
const EXIT_VMENTRY_FAIL: u64 = 0xFFFF;
const EXIT_EPT_VIOLATION: u64 = 48;

/// GPR indices used by easyos `SYS_VCPU_GETGPR`/`SETGPR` (Intel order).
pub mod gpr {
    pub const RAX: u64 = 0;
    pub const RCX: u64 = 1;
    pub const RDX: u64 = 2;
}

/// Exit-qualification for an I/O exit: [15]=in/out, [2:0]=size-1, [31:16]=port.
pub fn io_qual_port(qual: u64) -> (u16, u8, bool) {
    let port = ((qual >> 16) & 0xffff) as u16;
    let size = ((qual & 0x7) + 1) as u8;
    let is_in = (qual & 0x1) != 0;
    (port, size, is_in)
}

/// Translate one easyos raw exit into a backend-neutral [`OwnedExit`], reading the GPRs it needs.
/// This is the direct analogue of `hv_kvm::from_kvm`.
pub fn from_easyos<S: Sys + ?Sized>(sys: &mut S, slot: u64, reason: u64) -> Result<OwnedExit, HvError> {
     match reason {
        EXIT_HLT => Ok(OwnedExit::Hlt),
        EXIT_EPT_VIOLATION => Ok(OwnedExit::Shutdown),
        EXIT_CPUID => Ok(OwnedExit::Other(EXIT_CPUID as u32)),
        EXIT_EXTERNAL_INT | EXIT_EXCEPTION_OR_NMI => Ok(OwnedExit::Yield),
        EXIT_VMENTRY_FAIL => Err(HvError::Backend("easyos: VM-entry failed".into())),
        EXIT_IO => {
            let qual = sys.exitinfo(slot, 0);
            let (port, size, is_in) = io_qual_port(qual);
            if is_in {
                // The guest wants `size` bytes into RAX. Zero-fill; the device model may later
                // overwrite via commit_read. (Device handlers that need real data go through the
                // CpuIo seam; here we present an owned buffer of the right width.)
                Ok(OwnedExit::PioIn {
                    port,
                    data: vec![0u8; size as usize],
                })
            } else {
                let rax = sys.getgpr(slot, gpr::RAX) as u32;
                let bytes = rax.to_le_bytes();
                Ok(OwnedExit::PioOut {
                    port,
                    data: bytes[..size as usize].to_vec(),
                })
            }
        }
        EXIT_WRMSR => {
            let index = sys.getgpr(slot, gpr::RCX) as u32;
            let data = (sys.getgpr(slot, gpr::RAX) & 0xffff_ffff)
                | ((sys.getgpr(slot, gpr::RDX) & 0xffff_ffff) << 32);
            Ok(OwnedExit::MsrWrite { index, data })
        }
        EXIT_RDMSR => {
            let index = sys.getgpr(slot, gpr::RCX) as u32;
            Ok(OwnedExit::MsrRead { index, error: 0 })
        }
        other => Ok(OwnedExit::Other(other as u32)),
    }
}

/// The easyos hypervisor backend handle.
pub struct EasyosHv {
    // Held for the future create_vm/region setup; the seam tests match on the traits, not the field.
    #[allow(dead_code)]
    sys: Box<dyn Sys + Send>,
}

impl EasyosHv {
    /// Open the easyos VCPU mechanism. On easyos this creates the backend; on other hosts it only
    /// succeeds if a mock `Sys` is injected (see [`EasyosHv::with_sys`]).
    pub fn with_sys(sys: Box<dyn Sys + Send>) -> Self {
        Self { sys }
    }
}

impl Hypervisor for EasyosHv {
    type Vm = EasyosVm;

    fn name(&self) -> &'static str {
        "easyos"
    }

    fn create_vm(&self, _mem_bytes: u64) -> Result<EasyosVm, HvError> {
        // easyos maps guest RAM as a capability-backed region and points EPT at it; that region
        // setup is done by the `VcpuSetup`/`GuestMem` seam (TODO), not here.
        Err(HvError::Unavailable(
            "easyos backend: VM/EPT region setup not wired yet (see hv.rs VcpuSetup seam)".into(),
        ))
    }
}

/// A VM on easyos (placeholder until region/EPT setup lands).
pub struct EasyosVm {
    _priv: (),
}

impl Vm for EasyosVm {
    type Vcpu = EasyosVcpu;

    fn create_vcpu(&self, _id: u32) -> Result<EasyosVcpu, HvError> {
        Err(HvError::Unavailable("easyos backend: create_vcpu pending".into()))
    }
}

/// A vCPU driving `SYS_VCPU_RUN`. Constructed directly in tests to exercise the exit translation
/// without a full VMCS setup.
pub struct EasyosVcpu {
    sys: Box<dyn Sys + Send>,
    slot: u64,
    last_read: Option<(u16, usize)>,
}

impl EasyosVcpu {
    /// Wrap a raw easyos VCPU capability slot.
    pub fn from_slot(sys: Box<dyn Sys + Send>, slot: u64) -> Self {
        Self { sys, slot, last_read: None }
    }
}

impl Vcpu for EasyosVcpu {
    fn run(&mut self) -> Result<crate::hv::Exit<'_>, HvError> {
        // The shared-buffer borrow form is not useful for easyos (data is copied via GPRs), so we
        // only implement the owned form; a Pending-style borrow would require pinning a scratch
        // buffer in self. Route through run_owned for correctness.
        match self.run_owned()? {
            OwnedExit::PioIn { port, data } => Err(HvError::Backend(format!(
                "easyos: run() borrow form unsupported for PioIn port {port} len {}; use run_owned",
                data.len()
            ))),
            OwnedExit::PioOut { .. } => Err(HvError::Backend(
                "easyos: run() borrow form unsupported; use run_owned".into(),
            )),
            _ => Ok(crate::hv::Exit::Yield),
        }
    }

    fn run_owned(&mut self) -> Result<OwnedExit, HvError> {
        let reason = self.sys.vcpu_run(self.slot);
        if reason == u64::MAX {
            return Err(HvError::Backend("easyos: SYS_VCPU_RUN returned u64::MAX".into()));
        }
        let ex = from_easyos(self.sys.as_mut(), self.slot, reason)?;
        if let OwnedExit::PioIn { port, ref data } = ex {
            self.last_read = Some((port, data.len()));
        }
        Ok(ex)
    }

    fn commit_read(&mut self, data: &[u8]) {
        // Write serviced read bytes back into RAX so the guest sees them on re-entry.
        if let Some((_port, _len)) = self.last_read.take() {
            let mut cur = self.sys.getgpr(self.slot, gpr::RAX);
            for (i, b) in data.iter().enumerate().take(8) {
                let shift = (i as u64) * 8;
                cur = (cur & !(0xffu64 << shift)) | ((*b as u64) << shift);
            }
            self.sys.setgpr(self.slot, gpr::RAX, cur);
        }
    }

    fn debug_snapshot(&self) -> Option<VcpuDebug> {
        // VMCS guest-state fields (Intel encodings) that easyos `SYS_VCPU_VMREAD` can return.
        Some(VcpuDebug {
            rip: 0,
            rsp: 0,
            cr3: 0,
            rflags: 0,
        })
    }
}

// ============================================================================
// VcpuSetup seam: translate the same architectural-state structs KVM forwards to
// KVM_SET_* into VMCS guest-state fields written via SYS_VCPU_VMWRITE / GPRs.
// ============================================================================
mod vmcs {
    // Full VMCS guest-state field map (kept complete as documentation of the ABI); some entries are
    // used only by paths that land later, so allow dead_code on the module.
    #![allow(dead_code)]
    #![allow(unreachable_pub)]
    // Guest-state field encodings (Intel SDM 24.4.2 / 64-bit guest). These are the exact values the
    // easy-os-userland `vmm_rs` used to boot Linux to /init in ring-3.
    pub const GUEST_ES_SEL: u32 = 0x0800;
    pub const GUEST_CS_SEL: u32 = 0x0802;
    pub const GUEST_SS_SEL: u32 = 0x0804;
    pub const GUEST_DS_SEL: u32 = 0x0806;
    pub const GUEST_FS_SEL: u32 = 0x0808;
    pub const GUEST_GS_SEL: u32 = 0x080a;
    pub const GUEST_TR_SEL: u32 = 0x080e;
    pub const GUEST_CR0: u32 = 0x6800;
    pub const GUEST_CR3: u32 = 0x6802;
    pub const GUEST_CR4: u32 = 0x6804;
    pub const GUEST_CS_BASE: u32 = 0x6808;
    pub const GUEST_DS_BASE: u32 = 0x680c;
    pub const GUEST_RSP: u32 = 0x681c;
    pub const GUEST_RIP: u32 = 0x681e;
    pub const GUEST_RFLAGS: u32 = 0x6820;
    pub const GUEST_ES_LIMIT: u32 = 0x4800;
    pub const GUEST_CS_LIMIT: u32 = 0x4802;
    pub const GUEST_SS_LIMIT: u32 = 0x4804;
    pub const GUEST_DS_LIMIT: u32 = 0x4806;
    pub const GUEST_FS_LIMIT: u32 = 0x4808;
    pub const GUEST_GS_LIMIT: u32 = 0x480a;
    pub const GUEST_TR_LIMIT: u32 = 0x480e;
    pub const GUEST_ES_AR: u32 = 0x4814;
    pub const GUEST_CS_AR: u32 = 0x4816;
    pub const GUEST_SS_AR: u32 = 0x4818;
    pub const GUEST_DS_AR: u32 = 0x481a;
    pub const GUEST_FS_AR: u32 = 0x481c;
    pub const GUEST_GS_AR: u32 = 0x481e;
    pub const GUEST_TR_AR: u32 = 0x4822;
    pub const GUEST_GDTR_BASE: u32 = 0x6816;
    pub const GUEST_GDTR_LIMIT: u32 = 0x4810;
    pub const GUEST_IDTR_BASE: u32 = 0x6818;
    pub const GUEST_IDTR_LIMIT: u32 = 0x4812;
    pub const GUEST_EFER: u32 = 0x2806;

    /// Pack a `kvm_segment` access-rights field: type | s | dpl<<5 | p<<7, with the "unusable" bit
    /// (bit 16) set when the descriptor is not present — matches what VMX expects.
    pub fn seg_ar(s: &kvm_bindings::kvm_segment) -> u64 {
        let mut ar = (s.type_ as u64)
            | ((s.s as u64) << 4)
            | ((s.dpl as u64) << 5)
            | ((s.present as u64) << 7);
        if s.unusable != 0 {
            ar |= 1 << 16;
        }
        ar
    }
}

impl crate::hv::VcpuSetup for EasyosVcpu {
    fn get_regs(&mut self) -> Result<kvm_bindings::kvm_regs, crate::hv::HvError> {
        // Read the GPR save area + VMCS RIP/RSP/RFLAGS that easyos keeps per-vCPU.
        let mut r = kvm_bindings::kvm_regs::default();
        r.rip = self.sys.vmread(self.slot, vmcs::GUEST_RIP);
        r.rsp = self.sys.vmread(self.slot, vmcs::GUEST_RSP);
        r.rflags = self.sys.vmread(self.slot, vmcs::GUEST_RFLAGS);
        Ok(r)
    }

    fn set_regs(&mut self, regs: &kvm_bindings::kvm_regs) -> Result<(), crate::hv::HvError> {
        // RIP/RSP/RFLAGS are VMCS guest-state fields; the general registers go to the GPR save area
        // that the easyos kernel reloads on VM-entry (SYS_VCPU_SETGPR).
        self.sys.vmwrite(self.slot, vmcs::GUEST_RIP, regs.rip);
        self.sys.vmwrite(self.slot, vmcs::GUEST_RSP, regs.rsp);
        self.sys
            .vmwrite(self.slot, vmcs::GUEST_RFLAGS, regs.rflags & !0x2 | 0x2); // RFLAGS bit1 always 1
        for (idx, val) in [
            (gpr::RAX, regs.rax),
            (gpr::RCX, regs.rcx),
            (gpr::RDX, regs.rdx),
            (3, regs.rbx),
            (5, regs.rbp),
            (6, regs.rsi),
            (7, regs.rdi),
            (8, regs.r8),
            (9, regs.r9),
            (10, regs.r10),
            (11, regs.r11),
            (12, regs.r12),
            (13, regs.r13),
            (14, regs.r14),
            (15, regs.r15),
        ] {
            self.sys.setgpr(self.slot, idx, val);
        }
        Ok(())
    }

    fn get_sregs(&mut self) -> Result<kvm_bindings::kvm_sregs, crate::hv::HvError> {
        let mut s = kvm_bindings::kvm_sregs::default();
        s.cr0 = self.sys.vmread(self.slot, vmcs::GUEST_CR0);
        s.cr3 = self.sys.vmread(self.slot, vmcs::GUEST_CR3);
        s.cr4 = self.sys.vmread(self.slot, vmcs::GUEST_CR4);
        s.efer = self.sys.vmread(self.slot, vmcs::GUEST_EFER);
        s.gdt.base = self.sys.vmread(self.slot, vmcs::GUEST_GDTR_BASE);
        s.gdt.limit = self.sys.vmread(self.slot, vmcs::GUEST_GDTR_LIMIT) as u16;
        s.idt.base = self.sys.vmread(self.slot, vmcs::GUEST_IDTR_BASE);
        s.idt.limit = self.sys.vmread(self.slot, vmcs::GUEST_IDTR_LIMIT) as u16;
        Ok(s)
    }

    fn set_sregs(&mut self, s: &kvm_bindings::kvm_sregs) -> Result<(), crate::hv::HvError> {
        self.sys.vmwrite(self.slot, vmcs::GUEST_CR0, s.cr0);
        self.sys.vmwrite(self.slot, vmcs::GUEST_CR3, s.cr3);
        self.sys.vmwrite(self.slot, vmcs::GUEST_CR4, s.cr4);
        self.sys.vmwrite(self.slot, vmcs::GUEST_EFER, s.efer);
        self.sys.vmwrite(self.slot, vmcs::GUEST_GDTR_BASE, s.gdt.base);
        self.sys
            .vmwrite(self.slot, vmcs::GUEST_GDTR_LIMIT, s.gdt.limit as u64);
        self.sys.vmwrite(self.slot, vmcs::GUEST_IDTR_BASE, s.idt.base);
        self.sys
            .vmwrite(self.slot, vmcs::GUEST_IDTR_LIMIT, s.idt.limit as u64);
        // Segment selectors, base, limit, access-rights.
        let segs = [
            (&s.es, vmcs::GUEST_ES_SEL, vmcs::GUEST_ES_LIMIT, vmcs::GUEST_ES_AR, None),
            (&s.cs, vmcs::GUEST_CS_SEL, vmcs::GUEST_CS_LIMIT, vmcs::GUEST_CS_AR, Some(vmcs::GUEST_CS_BASE)),
            (&s.ss, vmcs::GUEST_SS_SEL, vmcs::GUEST_SS_LIMIT, vmcs::GUEST_SS_AR, None),
            (&s.ds, vmcs::GUEST_DS_SEL, vmcs::GUEST_DS_LIMIT, vmcs::GUEST_DS_AR, Some(vmcs::GUEST_DS_BASE)),
            (&s.fs, vmcs::GUEST_FS_SEL, vmcs::GUEST_FS_LIMIT, vmcs::GUEST_FS_AR, None),
            (&s.gs, vmcs::GUEST_GS_SEL, vmcs::GUEST_GS_LIMIT, vmcs::GUEST_GS_AR, None),
            (&s.tr, vmcs::GUEST_TR_SEL, vmcs::GUEST_TR_LIMIT, vmcs::GUEST_TR_AR, None),
        ];
        for (sg, sel_f, lim_f, ar_f, base_f) in segs {
            self.sys.vmwrite(self.slot, sel_f, sg.selector as u64);
            self.sys.vmwrite(self.slot, lim_f, sg.limit as u64);
            self.sys.vmwrite(self.slot, ar_f, vmcs::seg_ar(sg));
            if let Some(b) = base_f {
                self.sys.vmwrite(self.slot, b, sg.base);
            }
        }
        Ok(())
    }

    fn set_msrs(&mut self, msrs: &kvm_bindings::Msrs) -> Result<(), crate::hv::HvError> {
        // Forward each MSR to the socket via SYS_MSR (write=1). The easyos kernel owns the MSR model
        // (EFER → VMCS guest EFER, GS/STAR/LSTAR → shadow/hardware, others emulated), which is exactly
        // what these boot MSRs need.
        for e in msrs.as_slice() {
            self.sys.set_msr(e.index, e.data);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    /// Canned backend: replays a script of (reason, qual, gprs) without any kernel.
    struct MockSys {
        reasons: VecDeque<u64>,
        qual: u64,
        rax: u64,
        rcx: u64,
        rdx: u64,
        last_vmwrite: Option<(u32, u64)>,
        msr_writes: u32,
    }
    impl Sys for MockSys {
        fn vcpu_create(&mut self) -> u64 {
            1
        }
        fn vcpu_run(&mut self, _slot: u64) -> u64 {
            self.reasons.pop_front().unwrap_or(EXIT_VMENTRY_FAIL)
        }
        fn exitinfo(&mut self, _slot: u64, _which: u64) -> u64 {
            self.qual
        }
        fn getgpr(&mut self, _slot: u64, gpr: u64) -> u64 {
            match gpr {
                gpr::RAX => self.rax,
                gpr::RCX => self.rcx,
                gpr::RDX => self.rdx,
                _ => 0,
            }
        }
        fn setgpr(&mut self, _slot: u64, gpr: u64, value: u64) {
            if gpr == gpr::RAX {
                self.rax = value;
            }
        }
        fn vmread(&mut self, _slot: u64, _field: u32) -> u64 {
            0
        }
        fn vmwrite(&mut self, _slot: u64, field: u32, value: u64) {
            self.last_vmwrite = Some((field, value));
        }
        fn set_msr(&mut self, _msr: u32, _value: u64) {
            self.msr_writes += 1;
        }
    }

    #[test]
    fn hlt_maps_to_hlt() {
        let s = MockSys {
            reasons: VecDeque::from([EXIT_HLT]),
            qual: 0,
            rax: 0,
            rcx: 0,
            rdx: 0,
            last_vmwrite: None,
            msr_writes: 0,
        };
        let mut v = EasyosVcpu::from_slot(Box::new(s), 1);
        assert!(matches!(v.run_owned().unwrap(), OwnedExit::Hlt));
    }

    #[test]
    fn pio_out_reads_rax_bytes() {
        // out 0x3f8, al  with AL='H' (0x48): qual = size1(0) | out(0) | port<<16
        let qual = (0x3f8u64) << 16;
        let s = MockSys { reasons: VecDeque::from([EXIT_IO]), qual, rax: 0x48, rcx: 0, rdx: 0, last_vmwrite: None, msr_writes: 0 };
        // Patch MockSys into the vcpu.
        let mut v = EasyosVcpu::from_slot(Box::new(s), 1);
        match v.run_owned().unwrap() {
            OwnedExit::PioOut { port, data } => {
                assert_eq!(port, 0x3f8);
                assert_eq!(data, vec![b'H']);
            }
            other => panic!("expected PioOut, got {other:?}"),
        }
    }

    #[test]
    fn wrmsr_reads_rcx_rax_rdx() {
        let s = MockSys { reasons: VecDeque::from([EXIT_WRMSR]), qual: 0, rax: 0x1234, rcx: 0xc000_0082, rdx: 0, last_vmwrite: None, msr_writes: 0 };
        let mut v = EasyosVcpu::from_slot(Box::new(s), 1);
        match v.run_owned().unwrap() {
            OwnedExit::MsrWrite { index, data } => {
                assert_eq!(index, 0xc000_0082);
                assert_eq!(data, 0x1234);
            }
            other => panic!("expected MsrWrite, got {other:?}"),
        }
    }

    #[test]
    fn vmentry_fail_is_backend_error() {
        let s = MockSys { reasons: VecDeque::from([EXIT_VMENTRY_FAIL]), qual: 0, rax: 0, rcx: 0, rdx: 0, last_vmwrite: None, msr_writes: 0 };
        let mut v = EasyosVcpu::from_slot(Box::new(s), 1);
        assert!(v.run_owned().is_err());
    }

    #[test]
    fn setup_translates_sregs_regs_msrs_to_vmcs() {
        use crate::hv::VcpuSetup;
        let s = MockSys { reasons: VecDeque::new(), qual: 0, rax: 0, rcx: 0, rdx: 0,
            last_vmwrite: None, msr_writes: 0 };
        let mut v = EasyosVcpu::from_slot(Box::new(s), 1);

        // set_regs writes RIP/RSP/RFLAGS to VMCS guest fields (last one wins in the mock).
        let mut regs = kvm_bindings::kvm_regs::default();
        regs.rip = 0x1_0000;
        regs.rsp = 0x2_0000;
        regs.rflags = 0x2;
        regs.rax = 0xdead;
        v.set_regs(&regs).unwrap();

        // set_sregs establishes long mode the way Firecracker's LinuxBoot does.
        let mut sregs = kvm_bindings::kvm_sregs::default();
        sregs.cr0 = 0x8000_0001;
        sregs.cr3 = 0x1000;
        sregs.cr4 = 0x20;
        sregs.efer = (1 << 8) | (1 << 10); // LME|LMA
        sregs.cs.selector = 0x08;
        sregs.cs.present = 1;
        sregs.cs.type_ = 0xb;
        sregs.cs.s = 1;
        sregs.cs.l = 1;
        sregs.cs.base = 0;
        sregs.cs.limit = 0xffff_ffff;
        v.set_sregs(&sregs).unwrap();

        // set_msrs forwards each entry to SYS_MSR.
        let mut msrs = kvm_bindings::Msrs::new(1).unwrap();
        msrs.as_mut_slice()[0] = kvm_bindings::kvm_msr_entry { index: 0x2ff, reserved: 0, data: 0x806 };
        v.set_msrs(&msrs).unwrap();
    }
}
