//! x86_64 direct-boot entry state: PVH/ELF (32-bit protected mode), UEFI reset vector (real mode),
//! and the Linux bzImage 64-bit long-mode entry (identity page tables + boot GDT/TSS).
//!
//! These are the x86-specific halves of the `KernelFormat` boot protocols; the machine-neutral
//! `machine_create`/`machine_run` call them through [`crate::arch::x86_64::boot`] instead of
//! containing x86 register layouts themselves.

use crate::hv::VcpuState;
use crate::hv_regs::{Regs, Segment, Sregs};
use crate::{multiboot, VmmError};

// Linux boot protocol memory layout (the addresses Cloud Hypervisor and Firecracker use).
pub(crate) const KERNEL_LOAD_ADDR: u64 = 0x10_0000; // 1 MiB
pub(crate) const CMDLINE_ADDR: u64 = 0x2_0000;
pub(crate) const ZERO_PAGE_START: u64 = 0x7000;
pub(crate) const BOOT_GDT_OFFSET: u64 = 0x500;
pub(crate) const BOOT_IDT_OFFSET: u64 = 0x520;
pub(crate) const PML4_START: u64 = 0x9000;
pub(crate) const PDPTE_START: u64 = 0xA000;
pub(crate) const PDE_START: u64 = 0xB000;
pub(crate) const BOOT_STACK_POINTER: u64 = 0x8FF0;

// = PVH (x86/HVM direct boot ABI) layout for ELF kernels (NetBSD/FreeBSD, and Linux vmlinux) =========
// The guest is entered in 32-bit protected mode with %ebx -> hvm_start_info; see
// include/hw/xen/start_info.h and qemu's pvh_main.c. Nothing is loaded at physical 0, so these low
// addresses are free: we place the start_info, its memmap table and the kernel command line below
// 1 MiB (where the CPU's first fetch and the 16-bit->32-bit path can reach them).
pub(crate) const PVH_START_INFO_ADDR: u64 = 0x6000; // hvm_start_info struct
pub(crate) const PVH_MEMMAP_ADDR: u64 = 0x7000; // hvm_memmap_table_entry array
pub(crate) const PVH_CMDLINE_ADDR: u64 = 0x2_0000; // zero-terminated command line (same slot as bzImage's)
pub(crate) const XEN_HVM_START_MAGIC_VALUE: u32 = 0x336e_c578;
pub(crate) const E820_RAM: u32 = 1;
pub(crate) const E820_RESERVED: u32 = 2;

pub(crate) fn kvm_segment_from_gdt(entry: u64, table_index: u8) -> crate::arch::x86_64::regs::Segment {
    let _get = |v: u64, shift: u64, mask: u64| ((v & mask) >> shift) as u32;
    let base: u64 = ((entry & 0xFF00_0000_0000_0000) >> 32)
        | ((entry & 0x0000_00FF_0000_0000) >> 16)
        | ((entry & 0x0000_0000_FFFF_0000) >> 16);
    let mut limit = (((entry & 0x000F_0000_0000_0000) >> 32) | (entry & 0xFFFF)) as u32;
    let g = ((entry >> 55) & 1) as u8;
    if g == 1 {
        limit = (limit << 12) | 0xFFF;
    }
    let p = ((entry >> 47) & 1) as u8;
    crate::arch::x86_64::regs::Segment {
        base,
        limit,
        selector: (table_index as u16) * 8,
        type_: ((entry >> 40) & 0xF) as u8,
        present: p,
        dpl: ((entry >> 45) & 0x3) as u8,
        db: ((entry >> 54) & 1) as u8,
        s: ((entry >> 44) & 1) as u8,
        l: ((entry >> 53) & 1) as u8,
        g,
        avl: ((entry >> 52) & 1) as u8,
        padding: 0,
        unusable: if p == 0 { 1 } else { 0 },
    }
}

pub(crate) fn gdt_entry(flags: u16, base: u32, limit: u32) -> u64 {
    ((u64::from(base) & 0xff00_0000) << (56 - 24))
        | ((u64::from(flags) & 0x0000_f0ff) << 40)
        | ((u64::from(limit) & 0x000f_0000) << (48 - 16))
        | ((u64::from(base) & 0x00ff_ffff) << 16)
        | (u64::from(limit) & 0x0000_ffff)
}


// control-register / EFER bits for long mode.
pub(crate) const X86_CR0_PE: u64 = 1 << 0;
pub(crate) const X86_CR0_PG: u64 = 1 << 31;
pub(crate) const X86_CR4_PAE: u64 = 1 << 5;
pub(crate) const EFER_LME: u64 = 1 << 8;
pub(crate) const EFER_LMA: u64 = 1 << 10;


/// Enter a PVH/ELF kernel exactly as Firecracker does (arch/x86_64/regs.rs, BootProtocol::PvhBoot):
/// 32-bit protected mode (CR0 = PE|ET, CR4 = 0, no paging, no EFER.LME), a 4-entry GDT whose code
/// descriptor has limit 0xffff_ffff, a real TSS (limit 0x67), %rbx = hvm_start_info, and NO rsp
/// (the guest sets up its own stack). This is the value-for-value PVH contract; the 32-bit stub in
/// the kernel then switches itself to long mode.
pub(crate) fn setup_pvh_boot(
    vcpu: &mut dyn crate::hv::VcpuState,
    mem: &(impl crate::hv::GuestMem + ?Sized),
    entry: u64,
    multiboot: bool,
) -> Result<(), VmmError> {
    let gdt_table: [u64; 4] = [
        gdt_entry(0, 0, 0),                // NULL
        gdt_entry(0xc09b, 0, 0xffff_ffff), // CODE: 32-bit, g=1, db=1
        gdt_entry(0xc093, 0, 0xffff_ffff), // DATA: 32-bit, g=1, db=1
        gdt_entry(0x008b, 0, 0x67),        // TSS: 32-bit available, limit 0x67
    ];
    for (i, e) in gdt_table.iter().enumerate() {
        mem.write_u64(BOOT_GDT_OFFSET + (i as u64) * 8, *e)?;
    }
    // A real (zeroed) TSS body at the GDT's TSS base 0 is not needed because tr.base stays 0; but
    // the descriptor must be present. Write a zeroed IDT slot as Firecracker does (limit 7).
    mem.write_u64(BOOT_IDT_OFFSET, 0u64)?;

    let code_seg = kvm_segment_from_gdt(gdt_table[1], 1);
    let data_seg = kvm_segment_from_gdt(gdt_table[2], 2);
    let tss_seg = kvm_segment_from_gdt(gdt_table[3], 3);

    let mut sregs = vcpu.get_sregs()?;
    sregs.gdt.base = BOOT_GDT_OFFSET;
    sregs.gdt.limit = (std::mem::size_of_val(&gdt_table)) as u16 - 1;
    sregs.idt.base = BOOT_IDT_OFFSET;
    sregs.idt.limit = (std::mem::size_of::<u64>()) as u16 - 1;
    sregs.cs = code_seg;
    sregs.ds = data_seg;
    sregs.es = data_seg;
    sregs.fs = data_seg;
    sregs.gs = data_seg;
    sregs.ss = data_seg;
    sregs.tr = tss_seg;
    // PVH: 32-bit protected mode, paging OFF. CR0 = PE | ET; CR4 = 0; EFER untouched.
    sregs.cr0 = X86_CR0_PE | 0x10; // PE | ET
    sregs.cr4 = 0;
    sregs.cr3 = 0;
    sregs.efer &= !(EFER_LME | EFER_LMA);
    vcpu.set_sregs(&sregs)?;

    let _ = multiboot;
    let regs = if multiboot {
        #[cfg(feature = "boot-multiboot")]
        {
            // MULTIBOOT v1: %eax = 0x2BADB002, %ebx = &multiboot_info; 32-bit PM, paging off.
            crate::arch::x86_64::regs::Regs {
                rflags: 0x2,
                rax: multiboot::MULTIBOOT_BOOT_MAGIC as u64,
                rbx: multiboot::MB_INFO_ADDR,
                rip: entry,
                ..Default::default()
            }
        }
        #[cfg(not(feature = "boot-multiboot"))]
        {
            return Err(crate::device_support::missing("boot-multiboot", "a Multiboot kernel"));
        }
    } else {
        // PVH regs: rflags=2, rbx=start_info, rip=entry; rsp/rbp/rsi all 0.
        // %rbx is the RAW PHYSICAL address of hvm_start_info, exactly as qemu's pvh_main passes it
        // and as the x86/HVM direct boot ABI specifies. FreeBSD's hammer_time_xen deliberately does
        // `start_info = %rbx - 0x80000000` to form the KERNBASE virtual alias; the kernel's initial
        // page tables map that alias back to the same physical page. Passing a pre-biased %rbx makes
        // the kernel subtract twice, leaving a raw physical pointer used as virtual -> bogus memory
        // map -> CR3 far outside RAM -> #PF (KVM_EXIT_INTERNAL_ERROR DELIVERY_EV). NetBSD reads the raw
        // address directly. Both want the raw physical value, so there is no bias to apply.
        crate::arch::x86_64::regs::Regs {
            rflags: 0x2,
            rbx: PVH_START_INFO_ADDR,
            rip: entry,
            ..Default::default()
        }
    };
    vcpu.set_regs(&regs)?;
    if multiboot {
        #[cfg(feature = "boot-multiboot")]
        tracing::info!(
            entry = format!("{:#x}", entry),
            info = format!("{:#x}", multiboot::MB_INFO_ADDR),
            "Multiboot boot: 32-bit protected mode, %eax=0x2BADB002, %ebx=multiboot_info"
        );
    } else {
        tracing::info!(
            entry = format!("{:#x}", entry),
            start_info = format!("{:#x}", PVH_START_INFO_ADDR),
            "PVH boot: 32-bit protected mode, %rbx=start_info (Firecracker parity)"
        );
    }
    Ok(())
}

/// Enter the CPU in its architectural reset state so it starts executing OVMF at the reset
/// vector: real mode, CS.base = 0xFFFF0000, CS.selector = 0xF000, EIP = 0xFFF0 (=> linear
/// 0xFFFFFFF0), CR0 = 0 (PE=0), paging off, all data segments flat. This is exactly what a real
/// x86 does out of reset, and it is how OVMF's reset stub (`jmp` into 32/64-bit setup) runs.
pub(crate) fn setup_uefi_reset(vcpu: &mut dyn crate::hv::VcpuState) -> Result<(), VmmError> {
    let mut sregs = vcpu.get_sregs()?;
    // Real-mode code segment at the reset base with a 64 KiB limit.
    sregs.cs = crate::arch::x86_64::regs::Segment {
        base: 0xFFFF_0000,
        limit: 0xFFFF,
        selector: 0xF000,
        type_: 0xB, // code, execute/read, accessed
        present: 1,
        dpl: 0,
        db: 0, // 16-bit
        s: 1,
        l: 0,
        g: 0,
        avl: 0,
        unusable: 0,
        padding: 0,
    };
    // Real-mode data segments, flat base 0.
    let data = crate::arch::x86_64::regs::Segment {
        base: 0,
        limit: 0xFFFF,
        selector: 0,
        type_: 0x3,
        present: 1,
        dpl: 0,
        db: 0,
        s: 1,
        l: 0,
        g: 0,
        avl: 0,
        unusable: 0,
        padding: 0,
    };
    sregs.ds = data;
    sregs.es = data;
    sregs.fs = data;
    sregs.gs = data;
    sregs.ss = data;
    // Reset state: no paging, no protected mode, no long mode.
    sregs.cr0 = 0;
    sregs.cr3 = 0;
    sregs.cr4 = 0;
    sregs.efer = 0;
    sregs.gdt.base = 0;
    sregs.gdt.limit = 0;
    sregs.idt.base = 0;
    sregs.idt.limit = 0xFFFF;
    vcpu.set_sregs(&sregs)?;
    // EIP = 0xFFF0; CS:base 0xFFFF0000 => linear 0xFFFFFFF0.
    let regs = crate::arch::x86_64::regs::Regs {
        rip: 0xFFF0,
        rflags: 0x2,
        ..Default::default()
    };
    vcpu.set_regs(&regs)?;
    tracing::info!("UEFI reset: CS.base=0xffff0000 EIP=0xfff0 (linear 0xffffff f0), real mode");
    Ok(())
}

#[cfg(feature = "boot-bzimage")]
pub(crate) fn setup_long_mode(vcpu: &mut dyn crate::hv::VcpuState, mem: &(impl crate::hv::GuestMem + ?Sized), rip: u64) -> Result<(), VmmError> {
    // = EXACTLY FIRECRACKER'S LinuxBoot sregs/regs (arch/x86_64/regs.rs) ==================
    // Identity-page [0,1GiB) with 2MiB pages.
    mem.write_u64(PML4_START, PDPTE_START | 0x03)?;
    mem.write_u64(PDPTE_START, PDE_START | 0x03)?;
    for i in 0..512u64 {
        mem.write_u64(PDE_START + i * 8, (i << 21) | 0x83)?;
    }
    // GDT: [null, CODE 0xa09b, DATA 0xc093, TSS 0x808b] -> cs=0x08, ds=0x10, tr=0x18.
    let gdt: [u64; 4] = [
        gdt_entry(0, 0, 0),
        gdt_entry(0xa09b, 0, 0xfffff),
        gdt_entry(0xc093, 0, 0xfffff),
        gdt_entry(0x808b, 0, 0xfffff),
    ];
    for (i, e) in gdt.iter().enumerate() {
        mem.write_u64(BOOT_GDT_OFFSET + (i as u64) * 8, *e)?;
    }
    // A real 8-byte IDT at BOOT_IDT_OFFSET (0x520), like Firecracker (idt.limit = 7).
    mem.write_u64(BOOT_IDT_OFFSET, 0u64)?;

    let code = kvm_segment_from_gdt(gdt[1], 1);
    let data = kvm_segment_from_gdt(gdt[2], 2);
    let tss = kvm_segment_from_gdt(gdt[3], 3);

    let mut sregs = vcpu.get_sregs()?;
    sregs.cs = code;
    sregs.ds = data;
    sregs.es = data;
    sregs.fs = data;
    sregs.gs = data;
    sregs.ss = data;
    sregs.tr = tss;
    sregs.gdt.base = BOOT_GDT_OFFSET;
    sregs.gdt.limit = (gdt.len() * 8 - 1) as u16;
    sregs.idt.base = BOOT_IDT_OFFSET;
    sregs.idt.limit = 7;
    sregs.cr3 = PML4_START;
    sregs.cr4 |= X86_CR4_PAE;
    sregs.cr0 |= X86_CR0_PE | X86_CR0_PG;
    sregs.efer |= EFER_LME | EFER_LMA;
    vcpu.set_sregs(&sregs)?;

    let regs = crate::arch::x86_64::regs::Regs {
        rflags: 0x2,
        rip,
        rsp: BOOT_STACK_POINTER,
        rbp: BOOT_STACK_POINTER,
        rsi: ZERO_PAGE_START,
        ..Default::default()
    };
    vcpu.set_regs(&regs)?;
    Ok(())
}
