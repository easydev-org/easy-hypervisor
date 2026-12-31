//! Minimal 64-bit guest image + the VMCS setup sequence for a seL4 VCPU.
//!
//! The guest is a single 4 KiB code page (filled with `hlt`, 0xF4) plus a
//! 4-level page-table hierarchy (PML4 -> PDPT -> PD -> PT) that identity-maps
//! the first 2 MiB so linear 0 reaches the code page. The same layout is
//! exercised by `easy-os-kernel`'s ktest `vmxguest` test.

use crate::backend::{BackendError, SeL4Vcpu};
use crate::exit::VmExitInfo;
use crate::vmcs;

/// The guest page-table hierarchy, as host physical addresses.
#[derive(Clone, Copy, Debug, Default)]
pub struct GuestLayout {
    /// Code page HPA (mapped at GPA 0 in the EPT).
    pub code_pa: u64,
    /// PML4 HPA (guest CR3).
    pub pml4_pa: u64,
    /// PDPT HPA.
    pub pdpt_pa: u64,
    /// PD HPA.
    pub pd_pa: u64,
    /// PT HPA.
    pub pt_pa: u64,
}

/// One 4 KiB guest page mapped into our own VSpace so it can be written.
pub struct MappedPage {
    pub frame: u64,
    pub pa: u64,
    pub va: u64,
}

/// Allocate + map `n` guest pages at `scratch_va + i*0x1000`, write them via
/// `fill(i, va)`, then unmap (seL4: a Frame cap maps into one place at a time,
/// so it must be unmapped before it is mapped into the EPT).
pub fn build_guest_pages<B: SeL4Vcpu>(
    b: &mut B,
    scratch_va: u64,
    fill: &mut dyn FnMut(usize, u64),
) -> Result<[MappedPage; 5], BackendError> {
    let mut out = [MappedPage { frame: 0, pa: 0, va: 0 }, MappedPage { frame: 0, pa: 0, va: 0 },
                   MappedPage { frame: 0, pa: 0, va: 0 }, MappedPage { frame: 0, pa: 0, va: 0 },
                   MappedPage { frame: 0, pa: 0, va: 0 }];
    for i in 0..5 {
        let (frame, pa) = b.frame_create()?;
        let va = scratch_va + (i as u64) * 0x1000;
        b.frame_map_self(frame, va)?;
        fill(i, va);
        b.frame_unmap_self(frame)?;
        out[i] = MappedPage { frame, pa, va };
    }
    Ok(out)
}

/// Build the guest page tables with the default layout and map them into the
/// EPT: code page at GPA 0, page tables identity at their own PAs.
pub fn setup_guest<B: SeL4Vcpu>(b: &mut B, ept: u64, scratch_va: u64) -> Result<GuestLayout, BackendError> {
    // First pass: allocate + map all pages so the fill can reference their PAs.
    let mut pages = [MappedPage { frame: 0, pa: 0, va: 0 }, MappedPage { frame: 0, pa: 0, va: 0 },
                     MappedPage { frame: 0, pa: 0, va: 0 }, MappedPage { frame: 0, pa: 0, va: 0 },
                     MappedPage { frame: 0, pa: 0, va: 0 }];
    for i in 0..5 {
        let (frame, pa) = b.frame_create()?;
        let va = scratch_va + (i as u64) * 0x1000;
        b.frame_map_self(frame, va)?;
        pages[i] = MappedPage { frame, pa, va };
    }
    // Second pass: fill each page while mapped, then unmap it.
    for i in 0..5 {
        let va = pages[i].va;
        if i == 0 {
            // Code page: every byte `hlt` (0xF4).
            for k in 0..4096u64 { b.page_write_u8(va, k, 0xF4); }
        } else {
            let target = match i {
                1 => pages[2].pa | 0x3, // PML4[0] -> PDPT
                2 => pages[3].pa | 0x3, // PDPT[0] -> PD
                3 => pages[4].pa | 0x3, // PD[0]   -> PT
                _ => 0x3,               // PT[0]   -> GPA 0 (EPT maps GPA 0 -> code)
            };
            b.page_write_u64(va, 0, target);
        }
        b.frame_unmap_self(pages[i].frame)?;
    }
    // Map into the EPT: code page at GPA 0, page tables identity at their PAs.
    b.ept_map_frame(ept, pages[0].frame, 0, true)?;
    for i in 1..5 {
        b.ept_map_frame(ept, pages[i].frame, pages[i].pa, true)?;
    }
    Ok(GuestLayout {
        code_pa: pages[0].pa,
        pml4_pa: pages[1].pa,
        pdpt_pa: pages[2].pa,
        pd_pa: pages[3].pa,
        pt_pa: pages[4].pa,
    })
}

/// Program a seL4 VCPU's VMCS for a 64-bit long-mode guest at `entry_rip`
/// (flat segments, CR0/CR4/EFER, HLT-exiting + EPT + IA-32e entry controls).
pub fn setup_vmcs64<B: SeL4Vcpu>(
    b: &mut B,
    vcpu: u64,
    layout: &GuestLayout,
    entry_rip: u64,
) -> Result<(), BackendError> {
    let w = |b: &mut B, f: u32, v: u64| b.vcpu_write_vmcs(vcpu, f, v);
    // 64-bit flat segments.
    w(b, vmcs::GUEST_CS_SELECTOR, 0x8)?;
    for f in [vmcs::GUEST_ES_SELECTOR, vmcs::GUEST_SS_SELECTOR, vmcs::GUEST_DS_SELECTOR,
              vmcs::GUEST_FS_SELECTOR, vmcs::GUEST_GS_SELECTOR] { w(b, f, 0x10)?; }
    for f in [vmcs::GUEST_ES_LIMIT, vmcs::GUEST_CS_LIMIT, vmcs::GUEST_SS_LIMIT,
              vmcs::GUEST_DS_LIMIT, vmcs::GUEST_FS_LIMIT, vmcs::GUEST_GS_LIMIT] { w(b, f, 0xFFFF_FFFF)?; }
    w(b, vmcs::GUEST_CS_ACCESS_RIGHTS, vmcs::AR_CODE64)?;
    for f in [vmcs::GUEST_ES_ACCESS_RIGHTS, vmcs::GUEST_SS_ACCESS_RIGHTS, vmcs::GUEST_DS_ACCESS_RIGHTS,
              vmcs::GUEST_FS_ACCESS_RIGHTS, vmcs::GUEST_GS_ACCESS_RIGHTS] { w(b, f, vmcs::AR_DATA64)?; }
    w(b, vmcs::GUEST_LDTR_ACCESS_RIGHTS, vmcs::AR_LDTR_UNUSABLE)?;
    // TR: 32-bit busy TSS (seL4 VMMs set selector 0x18, limit 0x67, AR 0x8B).
    w(b, vmcs::GUEST_TR_SELECTOR, 0x18)?;
    w(b, vmcs::GUEST_TR_LIMIT, 0x67)?;
    w(b, vmcs::GUEST_TR_ACCESS_RIGHTS, vmcs::AR_TSS_BUSY)?;
    w(b, vmcs::GUEST_VMCS_LINK_POINTER, u64::MAX)?;
    w(b, vmcs::GUEST_GDTR_LIMIT, 0xFFFF)?;
    w(b, vmcs::GUEST_GDTR_BASE, 0)?;
    w(b, vmcs::GUEST_IDTR_LIMIT, 0xFFFF)?;
    w(b, vmcs::GUEST_IDTR_BASE, 0)?;
    w(b, vmcs::GUEST_DEBUGCTL, 0)?;
    w(b, vmcs::GUEST_PENDING_DEBUG, 0)?;
    w(b, vmcs::GUEST_DR7, vmcs::DR7_RESET)?;
    w(b, vmcs::GUEST_ACTIVITY, 0)?;
    w(b, vmcs::GUEST_INTERRUPTIBILITY, 0)?;
    w(b, vmcs::GUEST_SMBASE, 0)?;
    w(b, vmcs::GUEST_SYSENTER_CS, 0)?;
    w(b, vmcs::GUEST_SYSENTER_ESP, 0)?;
    w(b, vmcs::GUEST_SYSENTER_EIP, 0)?;
    // 64-bit long mode: CR0 = PG|PE|ET|NE, CR4 = PAE, EFER = LME|LMA, CR3 = PML4.
    w(b, vmcs::GUEST_CR0, 0x8000_0031)?;
    w(b, vmcs::GUEST_CR4, 0x20)?;
    w(b, vmcs::GUEST_EFER, (1 << 8) | (1 << 10))?;
    w(b, vmcs::GUEST_CR3, layout.pml4_pa)?;
    w(b, vmcs::GUEST_RFLAGS, 0x2)?;
    w(b, vmcs::GUEST_RSP, 0)?;
    w(b, vmcs::GUEST_RIP, entry_rip)?;
    w(b, vmcs::GUEST_PAT, vmcs::PAT_DEFAULT)?;
    // Controls.
    w(b, vmcs::CTL_PIN, 0)?;
    w(b, vmcs::CTL_PRIMARY, vmcs::PRIMARY_HLT_EXITING | vmcs::PRIMARY_ACTIVATE_SECONDARY)?;
    w(b, vmcs::CTL_SECONDARY, vmcs::SECONDARY_ENABLE_EPT)?;
    w(b, vmcs::CTL_EXIT, 0)?;
    w(b, vmcs::CTL_ENTRY, vmcs::ENTRY_IA32E_MODE_GUEST)?;
    w(b, vmcs::CTL_EXCEPTION_BITMAP, 0)?;
    Ok(())
}

/// Run the guest once. Returns the decoded exit info.
pub fn enter<B: SeL4Vcpu>(b: &mut B, vcpu: u64, eip: u64, ppc: u64, int_info: u64) -> Result<VmExitInfo, BackendError> {
    b.vm_enter(vcpu, eip, ppc, int_info)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::MockBackend;
    use crate::exit::{reason, VmExitInfo};

    #[test]
    fn setup_guest_maps_code_at_gpa0_and_tables_identity() {
        let mut b = MockBackend::new();
        let ept = b.ept_pml4_create().unwrap();
        let layout = setup_guest(&mut b, ept, 0x7000_0000).unwrap();
        // PA allocation is sequential from 0x1000_0000.
        assert_eq!(layout.code_pa, 0x1000_0000);
        assert_eq!(layout.pml4_pa, 0x1000_1000);
        assert_eq!(layout.pdpt_pa, 0x1000_2000);
        assert_eq!(layout.pd_pa, 0x1000_3000);
        assert_eq!(layout.pt_pa, 0x1000_4000);
        // Code page filled with HLT, page tables chained, PT[0] -> GPA 0.
        assert_eq!(b.page_bytes.len(), 4096);
        assert!(b.page_bytes.iter().all(|(_, _, v)| *v == 0xF4));
        let words: alloc::vec::Vec<(u64, u64)> = b.page_words.iter().map(|(va, _, v)| (*va, *v)).collect();
        assert_eq!(words, alloc::vec![
            (0x7000_1000, 0x1000_2000 | 0x3),
            (0x7000_2000, 0x1000_3000 | 0x3),
            (0x7000_3000, 0x1000_4000 | 0x3),
            (0x7000_4000, 0x3),
        ]);
    }

    #[test]
    fn setup_vmcs64_programs_long_mode_state() {
        let mut b = MockBackend::new();
        let vcpu = b.vcpu_create().unwrap();
        let layout = GuestLayout {
            code_pa: 0x1000_0000, pml4_pa: 0x1000_1000, pdpt_pa: 0x1000_2000,
            pd_pa: 0x1000_3000, pt_pa: 0x1000_4000,
        };
        setup_vmcs64(&mut b, vcpu, &layout, 0).unwrap();
        assert_eq!(b.vcpu_read_vmcs(vcpu, vmcs::GUEST_CR0).unwrap(), 0x8000_0031);
        assert_eq!(b.vcpu_read_vmcs(vcpu, vmcs::GUEST_CR4).unwrap(), 0x20);
        assert_eq!(b.vcpu_read_vmcs(vcpu, vmcs::GUEST_CR3).unwrap(), 0x1000_1000);
        assert_eq!(b.vcpu_read_vmcs(vcpu, vmcs::GUEST_CS_ACCESS_RIGHTS).unwrap(), vmcs::AR_CODE64);
        assert_eq!(b.vcpu_read_vmcs(vcpu, vmcs::CTL_PRIMARY).unwrap(),
                   vmcs::PRIMARY_HLT_EXITING | vmcs::PRIMARY_ACTIVATE_SECONDARY);
        assert_eq!(b.vcpu_read_vmcs(vcpu, vmcs::CTL_SECONDARY).unwrap(), vmcs::SECONDARY_ENABLE_EPT);
        assert_eq!(b.vcpu_read_vmcs(vcpu, vmcs::CTL_ENTRY).unwrap(), vmcs::ENTRY_IA32E_MODE_GUEST);
        assert_eq!(b.vcpu_read_vmcs(vcpu, vmcs::GUEST_VMCS_LINK_POINTER).unwrap(), u64::MAX);
    }

    #[test]
    fn enter_decodes_hlt_exit() {
        let mut e = VmExitInfo::default();
        e.rip = 0x10;
        e.reason = reason::HLT;
        let mut b = MockBackend::with_exits(&[e]);
        let vcpu = b.vcpu_create().unwrap();
        let got = enter(&mut b, vcpu, 0x10, 0, 0).unwrap();
        assert_eq!(got.reason, reason::HLT);
        assert!(!got.vmfail);
    }
}
