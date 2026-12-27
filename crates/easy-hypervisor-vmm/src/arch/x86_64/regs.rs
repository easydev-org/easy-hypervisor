//! Backend-neutral architectural guest state: general-purpose registers, control/segment state,
//! FPU/SSE state, LAPIC register block, and MSR lists.
//!
//! WHY THIS EXISTS: the vCPU setup seam ([`crate::hv::VcpuSetup`]) used to speak `kvm_bindings`'
//! structs directly. Those are `std`-only (they are a huge bindgen dump), so the seam — and the
//! boot page-table/segment writers built on it — could not compile on a `no_std` target. These are
//! plain `#[repr(C)]` POD mirrors laid out identically to the KVM ABI, so:
//!   * the KVM backend converts them 1:1 to/from `kvm_bindings` (`From`/`Into`, `kvm` feature), and
//!   * the easyos backend reads/writes the same fields against VMCS guest-state, and
//!   * the machine setup code is written once against these types.
//!
//! They are `#[repr(C)]` and field-for-field identical to the KVM structs so the "convert" step is a
//! pure reinterpret at the ABI boundary (see the `kvm` `From` impls).

/// General-purpose + instruction-pointer + flags register state (KVM `kvm_regs`).
#[repr(C)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct Regs {
    pub rax: u64,
    pub rbx: u64,
    pub rcx: u64,
    pub rdx: u64,
    pub rsi: u64,
    pub rdi: u64,
    pub rsp: u64,
    pub rbp: u64,
    pub r8: u64,
    pub r9: u64,
    pub r10: u64,
    pub r11: u64,
    pub r12: u64,
    pub r13: u64,
    pub r14: u64,
    pub r15: u64,
    pub rip: u64,
    pub rflags: u64,
}

/// x86 segment descriptor (KVM `kvm_segment`).
#[repr(C)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct Segment {
    pub base: u64,
    pub limit: u32,
    pub selector: u16,
    pub type_: u8,
    pub present: u8,
    pub dpl: u8,
    pub db: u8,
    pub s: u8,
    pub l: u8,
    pub g: u8,
    pub avl: u8,
    pub unusable: u8,
    pub padding: u8,
}

/// Descriptor-table register (GDTR/IDTR) (KVM `kvm_dtable`).
#[repr(C)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct Dtable {
    pub base: u64,
    pub limit: u16,
    pub padding: [u16; 3],
}

/// Control/segment/descriptor-table architectural state (KVM `kvm_sregs`).
#[repr(C)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct Sregs {
    pub cs: Segment,
    pub ds: Segment,
    pub es: Segment,
    pub fs: Segment,
    pub gs: Segment,
    pub ss: Segment,
    pub tr: Segment,
    pub ldt: Segment,
    pub gdt: Dtable,
    pub idt: Dtable,
    pub cr0: u64,
    pub cr2: u64,
    pub cr3: u64,
    pub cr4: u64,
    pub cr8: u64,
    pub efer: u64,
    pub apic_base: u64,
    pub interrupt_bitmap: [u64; 4],
}

/// FPU/SSE state (KVM `kvm_fpu`).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Fpu {
    pub fpr: [[u8; 16]; 8],
    pub fcw: u16,
    pub fsw: u16,
    pub ftwx: u8,
    pub pad1: u8,
    pub last_opcode: u16,
    pub last_ip: u64,
    pub last_dp: u64,
    pub xmm: [[u8; 16]; 16],
    pub mxcsr: u32,
    pub pad2: u32,
}

impl Default for Fpu {
    fn default() -> Self {
        // All-zero is a valid reset FPU state (matches kvm_fpu::default()).
        Fpu {
            fpr: [[0; 16]; 8],
            fcw: 0,
            fsw: 0,
            ftwx: 0,
            pad1: 0,
            last_opcode: 0,
            last_ip: 0,
            last_dp: 0,
            xmm: [[0; 16]; 16],
            mxcsr: 0,
            pad2: 0,
        }
    }
}

/// Local-APIC register block (KVM `kvm_lapic_state` is `{ regs: [c_char; 1024] }`).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct LapicState {
    pub regs: [u8; 1024],
}

impl Default for LapicState {
    fn default() -> Self {
        LapicState { regs: [0; 1024] }
    }
}

/// One MSR entry (index + value).
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct MsrEntry {
    pub index: u32,
    pub reserved: u32,
    pub data: u64,
}

/// A list of MSR entries to write (KVM `Msrs` is a flexible-array wrapper; this is the neutral form).
#[derive(Clone, Default, Debug)]
pub struct Msrs {
    entries: alloc::vec::Vec<MsrEntry>,
}

impl Msrs {
    pub fn new(n: usize) -> Self {
        Msrs {
            entries: alloc::vec![MsrEntry::default(); n],
        }
    }
    pub fn from_entries(entries: alloc::vec::Vec<MsrEntry>) -> Self {
        Msrs { entries }
    }
    pub fn len(&self) -> usize {
        self.entries.len()
    }
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
    pub fn as_slice(&self) -> &[MsrEntry] {
        &self.entries
    }
    pub fn as_mut_slice(&mut self) -> &mut [MsrEntry] {
        &mut self.entries
    }
}

// ============================================================================================
// KVM conversions: reinterpret the POD mirrors to/from kvm_bindings at the ioctl boundary.
// Kept behind `kvm` so the neutral types above pull in no kvm-bindings/std on easyos.
// ============================================================================================
#[cfg(all(feature = "kvm", target_os = "linux", target_arch = "x86_64"))]
mod kvm_conv {
    use super::*;

    impl From<&kvm_bindings::kvm_regs> for Regs {
        fn from(k: &kvm_bindings::kvm_regs) -> Self {
            Regs {
                rax: k.rax, rbx: k.rbx, rcx: k.rcx, rdx: k.rdx,
                rsi: k.rsi, rdi: k.rdi, rsp: k.rsp, rbp: k.rbp,
                r8: k.r8, r9: k.r9, r10: k.r10, r11: k.r11,
                r12: k.r12, r13: k.r13, r14: k.r14, r15: k.r15,
                rip: k.rip, rflags: k.rflags,
            }
        }
    }
    impl From<&Regs> for kvm_bindings::kvm_regs {
        fn from(r: &Regs) -> Self {
            kvm_bindings::kvm_regs {
                rax: r.rax, rbx: r.rbx, rcx: r.rcx, rdx: r.rdx,
                rsi: r.rsi, rdi: r.rdi, rsp: r.rsp, rbp: r.rbp,
                r8: r.r8, r9: r.r9, r10: r.r10, r11: r.r11,
                r12: r.r12, r13: r.r13, r14: r.r14, r15: r.r15,
                rip: r.rip, rflags: r.rflags,
            }
        }
    }

    impl From<&kvm_bindings::kvm_segment> for Segment {
        fn from(k: &kvm_bindings::kvm_segment) -> Self {
            Segment {
                base: k.base, limit: k.limit, selector: k.selector, type_: k.type_,
                present: k.present, dpl: k.dpl, db: k.db, s: k.s, l: k.l,
                g: k.g, avl: k.avl, unusable: k.unusable, padding: k.padding,
            }
        }
    }
    impl From<&Segment> for kvm_bindings::kvm_segment {
        fn from(s: &Segment) -> Self {
            kvm_bindings::kvm_segment {
                base: s.base, limit: s.limit, selector: s.selector, type_: s.type_,
                present: s.present, dpl: s.dpl, db: s.db, s: s.s, l: s.l,
                g: s.g, avl: s.avl, unusable: s.unusable, padding: s.padding,
            }
        }
    }

    impl From<&kvm_bindings::kvm_dtable> for Dtable {
        fn from(k: &kvm_bindings::kvm_dtable) -> Self {
            Dtable { base: k.base, limit: k.limit, padding: k.padding }
        }
    }
    impl From<&Dtable> for kvm_bindings::kvm_dtable {
        fn from(d: &Dtable) -> Self {
            kvm_bindings::kvm_dtable { base: d.base, limit: d.limit, padding: d.padding }
        }
    }

    impl From<&kvm_bindings::kvm_sregs> for Sregs {
        fn from(k: &kvm_bindings::kvm_sregs) -> Self {
            Sregs {
                cs: (&k.cs).into(), ds: (&k.ds).into(), es: (&k.es).into(), fs: (&k.fs).into(),
                gs: (&k.gs).into(), ss: (&k.ss).into(), tr: (&k.tr).into(), ldt: (&k.ldt).into(),
                gdt: (&k.gdt).into(), idt: (&k.idt).into(),
                cr0: k.cr0, cr2: k.cr2, cr3: k.cr3, cr4: k.cr4, cr8: k.cr8, efer: k.efer,
                apic_base: k.apic_base, interrupt_bitmap: k.interrupt_bitmap,
            }
        }
    }
    impl From<&Sregs> for kvm_bindings::kvm_sregs {
        fn from(s: &Sregs) -> Self {
            kvm_bindings::kvm_sregs {
                cs: (&s.cs).into(), ds: (&s.ds).into(), es: (&s.es).into(), fs: (&s.fs).into(),
                gs: (&s.gs).into(), ss: (&s.ss).into(), tr: (&s.tr).into(), ldt: (&s.ldt).into(),
                gdt: (&s.gdt).into(), idt: (&s.idt).into(),
                cr0: s.cr0, cr2: s.cr2, cr3: s.cr3, cr4: s.cr4, cr8: s.cr8, efer: s.efer,
                apic_base: s.apic_base, interrupt_bitmap: s.interrupt_bitmap,
            }
        }
    }

    impl From<&kvm_bindings::kvm_fpu> for Fpu {
        fn from(k: &kvm_bindings::kvm_fpu) -> Self {
            Fpu {
                fpr: k.fpr, fcw: k.fcw, fsw: k.fsw, ftwx: k.ftwx, pad1: k.pad1,
                last_opcode: k.last_opcode, last_ip: k.last_ip, last_dp: k.last_dp,
                xmm: k.xmm, mxcsr: k.mxcsr, pad2: k.pad2,
            }
        }
    }
    impl From<&Fpu> for kvm_bindings::kvm_fpu {
        fn from(f: &Fpu) -> Self {
            kvm_bindings::kvm_fpu {
                fpr: f.fpr, fcw: f.fcw, fsw: f.fsw, ftwx: f.ftwx, pad1: f.pad1,
                last_opcode: f.last_opcode, last_ip: f.last_ip, last_dp: f.last_dp,
                xmm: f.xmm, mxcsr: f.mxcsr, pad2: f.pad2,
            }
        }
    }

    impl From<&kvm_bindings::kvm_lapic_state> for LapicState {
        fn from(k: &kvm_bindings::kvm_lapic_state) -> Self {
            let mut regs = [0u8; 1024];
            for (i, b) in k.regs.iter().enumerate() {
                regs[i] = *b as u8;
            }
            LapicState { regs }
        }
    }
    impl From<&LapicState> for kvm_bindings::kvm_lapic_state {
        fn from(l: &LapicState) -> Self {
            let mut regs = [0 as core::ffi::c_char; 1024];
            for (i, b) in l.regs.iter().enumerate() {
                regs[i] = *b as core::ffi::c_char;
            }
            kvm_bindings::kvm_lapic_state { regs }
        }
    }

    /// Build a KVM `Msrs` (flexible-array) from the neutral list, or `None` if allocation fails.
    pub fn msrs_to_kvm(m: &Msrs) -> Option<kvm_bindings::Msrs> {
        let mut k = kvm_bindings::Msrs::new(m.len()).ok()?;
        for (slot, e) in k.as_mut_slice().iter_mut().zip(m.as_slice()) {
            *slot = kvm_bindings::kvm_msr_entry { index: e.index, reserved: e.reserved, data: e.data };
        }
        Some(k)
    }
}

#[cfg(all(feature = "kvm", target_os = "linux", target_arch = "x86_64"))]
pub use kvm_conv::msrs_to_kvm;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_regs_are_zero() {
        let r = Regs::default();
        assert_eq!(r.rax, 0);
        assert_eq!(r.rip, 0);
    }

    #[test]
    fn msrs_ctor_and_slice() {
        let mut m = Msrs::new(2);
        assert_eq!(m.len(), 2);
        m.as_mut_slice()[0] = MsrEntry { index: 0x10, reserved: 0, data: 5 };
        assert_eq!(m.as_slice()[0].index, 0x10);
        assert_eq!(m.as_slice()[0].data, 5);
    }

    #[test]
    fn segment_roundtrip_fields() {
        let s = Segment { base: 0x1000, limit: 0xffff, selector: 8, type_: 0xb, present: 1, ..Default::default() };
        assert_eq!(s.base, 0x1000);
        assert_eq!(s.type_, 0xb);
    }
}
