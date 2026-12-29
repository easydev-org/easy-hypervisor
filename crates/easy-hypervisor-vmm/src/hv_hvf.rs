//! Apple Hypervisor.framework (HVF) backend for x86_64 macOS (Intel) hosts.
//!
//! This is the macOS sibling of `hv_whpx.rs`: the same [`Hypervisor`] / [`Vm`] / [`Vcpu`] /
//! [`VcpuState`] traits, driven by Hypervisor.framework (`libHypervisor`), so the vCPU loop, the
//! device model, the machine types and the snapshot/control plane run unchanged. Only this file
//! knows about `hv_*` / `hv_vmx_*`.
//!
//! ## Mapping to KVM
//!
//! | KVM                                  | HVF                                                    |
//! |--------------------------------------|--------------------------------------------------------|
//! | `/dev/kvm` + `KVM_CREATE_VM`         | `hv_vm_create(HV_VM_DEFAULT)`                           |
//! | `KVM_SET_USER_MEMORY_REGION`         | `hv_vm_map` / `hv_vm_unmap`                             |
//! | `KVM_CREATE_VCPU` + `KVM_RUN`        | `hv_vcpu_create` + `hv_vcpu_run_until(deadline)` (5 ms slices) |
//! | `KVM_GET/SET_REGS`                   | `hv_vcpu_read/write_register` (`HV_X86_RIP/RAX/...`)    |
//! | `KVM_GET/SET_SREGS`                  | VMCS guest fields (`hv_vmx_vcpu_read/write_vmcs`)       |
//! | `KVM_GET/SET_MSRS`                   | `hv_vcpu_read/write_msr` / native MSRs via the VMCS     |
//! | `KVM_GET/SET_FPU` / `XSAVE`          | `hv_vcpu_read/write_fpstate`                            |
//! | `KVM_GET/SET_CPUID2`                 | intercept `EXIT_REASON_CPUID` and answer from our table |
//! | in-kernel LAPIC / IOAPIC / PIC / PIT | userspace models (`lapic.rs` + the machine's split-irqchip models) |
//! | `KVM_SIGNAL_MSI` / `KVM_IRQ_LINE`    | userspace LAPIC IRR + VMCS VM-entry interrupt injection |
//! | `KVM_INTERRUPT` / irqfd wake         | VM-entry interrupt info + `hv_vcpu_interrupt` kick      |
//!
//! Hypervisor.framework does not expose an in-kernel LAPIC (the macOS 12+ `HV_VM_ACCEL_APIC`
//! interface is not used here: its IOAPIC/ATPIC APIs are documented as buggy for level-triggered
//! interrupts). Instead this backend emulates the local APIC in userspace (`platform::lapic`) and
//! keeps the machine's existing userspace PIC/IOAPIC/PIT, exactly like the WHPX backend. The guest
//! runs in xAPIC mode (CPUID x2APIC bit cleared by `Hypervisor::wants_xapic`), so every LAPIC
//! access traps as an MMIO exit on the APIC page.
//!
//! ## Differences that are inherent to the platform
//!
//! * **MMIO is not auto-emulated**: an EPT violation reports `VMCS_GUEST_PHYSICAL_ADDRESS` and the
//!   exit qualification, and the faulting instruction must be decoded and emulated in userspace
//!   (`arch::x86_64::mmio_decode`).
//! * **No irqfd/ioeventfd**: completions inject an interrupt into the LAPIC IRR and kick the vCPU
//!   with `hv_vcpu_interrupt`.
//! * **No hardware LAPIC timer**: the APIC timer is part of the userspace LAPIC model and is
//!   advanced from the run loop and a host timer thread, waking a HLT-parked vCPU through
//!   `hv_vcpu_interrupt`.
//! * **SMP**: the APs start parked (waiting for INIT/SIPI from the BSP's LAPIC ICR writes); INIT
//!   and SIPI are delivered by the LAPIC model to the target vCPU, which then runs at the SIPI
//!   vector.

#![cfg(all(target_os = "macos", target_arch = "x86_64"))]
#![allow(non_upper_case_globals)]
#![allow(dead_code)]

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use crate::arch::x86_64::mmio_decode::{self, AluDst, AluOp, AluRhs, MmioKind};
use crate::arch::x86_64::platform::lapic::{BootState, Ipi, Lapic, APIC_DEFAULT_BASE};
use crate::arch::x86_64::regs::{Dtable, Fpu, LapicState, Msrs, Regs, Segment, Sregs};
use crate::hv::{
    CpuidEntry, Exit, HvError, Hypervisor, IoAccess, IrqchipConfig, IrqchipState, MemorySlot,
    OwnedExit, Vcpu, VcpuDebug, VcpuState, Vm, X86VcpuState,
};

// ============================================================================================
// Hypervisor.framework FFI
// ============================================================================================

type HvReturn = i32;
type HvVcpu = u32;

const HV_SUCCESS: HvReturn = 0;
const HV_VM_DEFAULT: u64 = 0;
const HV_VCPU_DEFAULT: u64 = 0;
const HV_DEADLINE_FOREVER: u64 = u64::MAX;

const HV_MEMORY_READ: u64 = 1 << 0;
const HV_MEMORY_WRITE: u64 = 1 << 1;
const HV_MEMORY_EXEC: u64 = 1 << 2;

// hv_x86_reg_t (hv_arch_x86.h)
const HV_X86_RIP: u32 = 0;
const HV_X86_RFLAGS: u32 = 1;
const HV_X86_RAX: u32 = 2;
const HV_X86_RCX: u32 = 3;
const HV_X86_RDX: u32 = 4;
const HV_X86_RBX: u32 = 5;
const HV_X86_RSI: u32 = 6;
const HV_X86_RDI: u32 = 7;
const HV_X86_RSP: u32 = 8;
const HV_X86_RBP: u32 = 9;
const HV_X86_R8: u32 = 10;
const HV_X86_R9: u32 = 11;
const HV_X86_R10: u32 = 12;
const HV_X86_R11: u32 = 13;
const HV_X86_R12: u32 = 14;
const HV_X86_R13: u32 = 15;
const HV_X86_R14: u32 = 16;
const HV_X86_R15: u32 = 17;
const HV_X86_DR0: u32 = 41;
const HV_X86_DR1: u32 = 42;
const HV_X86_DR2: u32 = 43;
const HV_X86_DR3: u32 = 44;
const HV_X86_DR6: u32 = 47;
const HV_X86_DR7: u32 = 48;
const HV_X86_XCR0: u32 = 50;

// VMCS field encodings (hv_arch_vmx.h / Intel SDM)
const VMCS_CTRL_TSC_OFFSET: u32 = 0x0000_2010;
const VMCS_GUEST_PHYSICAL_ADDRESS: u32 = 0x0000_2400;
const VMCS_GUEST_IA32_EFER: u32 = 0x0000_2806;
const VMCS_GUEST_PDPTE0: u32 = 0x0000_280a;
const VMCS_CTRL_PIN_BASED: u32 = 0x0000_4000;
const VMCS_CTRL_CPU_BASED: u32 = 0x0000_4002;
const VMCS_CTRL_EXC_BITMAP: u32 = 0x0000_4004;
const VMCS_CTRL_VMEXIT_CONTROLS: u32 = 0x0000_400c;
const VMCS_CTRL_VMENTRY_CONTROLS: u32 = 0x0000_4012;
const VMCS_CTRL_VMENTRY_INTR_INFO: u32 = 0x0000_4016;
const VMCS_CTRL_TPR_THRESHOLD: u32 = 0x0000_401c;
const VMCS_CTRL_CPU_BASED2: u32 = 0x0000_401e;
const VMCS_RO_EXIT_REASON: u32 = 0x0000_4402;
const VMCS_RO_VMEXIT_INSTR_LEN: u32 = 0x0000_440c;
const VMCS_GUEST_ES_LIMIT: u32 = 0x0000_4800;
const VMCS_GUEST_CS_LIMIT: u32 = 0x0000_4802;
const VMCS_GUEST_SS_LIMIT: u32 = 0x0000_4804;
const VMCS_GUEST_DS_LIMIT: u32 = 0x0000_4806;
const VMCS_GUEST_FS_LIMIT: u32 = 0x0000_4808;
const VMCS_GUEST_GS_LIMIT: u32 = 0x0000_480a;
const VMCS_GUEST_LDTR_LIMIT: u32 = 0x0000_480c;
const VMCS_GUEST_TR_LIMIT: u32 = 0x0000_480e;
const VMCS_GUEST_GDTR_LIMIT: u32 = 0x0000_4810;
const VMCS_GUEST_IDTR_LIMIT: u32 = 0x0000_4812;
const VMCS_GUEST_ES_AR: u32 = 0x0000_4814;
const VMCS_GUEST_CS_AR: u32 = 0x0000_4816;
const VMCS_GUEST_SS_AR: u32 = 0x0000_4818;
const VMCS_GUEST_DS_AR: u32 = 0x0000_481a;
const VMCS_GUEST_FS_AR: u32 = 0x0000_481c;
const VMCS_GUEST_GS_AR: u32 = 0x0000_481e;
const VMCS_GUEST_LDTR_AR: u32 = 0x0000_4820;
const VMCS_GUEST_TR_AR: u32 = 0x0000_4822;
const VMCS_GUEST_INTERRUPTIBILITY: u32 = 0x0000_4824;
const VMCS_CTRL_CR0_MASK: u32 = 0x0000_6000;
const VMCS_CTRL_CR4_MASK: u32 = 0x0000_6002;
const VMCS_CTRL_CR0_SHADOW: u32 = 0x0000_6004;
const VMCS_CTRL_CR4_SHADOW: u32 = 0x0000_6006;
const VMCS_RO_EXIT_QUALIFICATION: u32 = 0x0000_6400;
const VMCS_GUEST_CR0: u32 = 0x0000_6800;
const VMCS_GUEST_CR3: u32 = 0x0000_6802;
const VMCS_GUEST_CR4: u32 = 0x0000_6804;
const VMCS_GUEST_ES_BASE: u32 = 0x0000_6806;
const VMCS_GUEST_CS_BASE: u32 = 0x0000_6808;
const VMCS_GUEST_SS_BASE: u32 = 0x0000_680a;
const VMCS_GUEST_DS_BASE: u32 = 0x0000_680c;
const VMCS_GUEST_FS_BASE: u32 = 0x0000_680e;
const VMCS_GUEST_GS_BASE: u32 = 0x0000_6810;
const VMCS_GUEST_LDTR_BASE: u32 = 0x0000_6812;
const VMCS_GUEST_TR_BASE: u32 = 0x0000_6814;
const VMCS_GUEST_GDTR_BASE: u32 = 0x0000_6816;
const VMCS_GUEST_IDTR_BASE: u32 = 0x0000_6818;
const VMCS_GUEST_DR7: u32 = 0x0000_681a;
const VMCS_GUEST_ES_SEL: u32 = 0x0000_0800;
const VMCS_GUEST_CS_SEL: u32 = 0x0000_0802;
const VMCS_GUEST_SS_SEL: u32 = 0x0000_0804;
const VMCS_GUEST_DS_SEL: u32 = 0x0000_0806;
const VMCS_GUEST_FS_SEL: u32 = 0x0000_0808;
const VMCS_GUEST_GS_SEL: u32 = 0x0000_080a;
const VMCS_GUEST_LDTR_SEL: u32 = 0x0000_080c;
const VMCS_GUEST_TR_SEL: u32 = 0x0000_080e;

// VMX capability IDs (hv_vmx.h)
const HV_VMX_CAP_PINBASED: u32 = 0;
const HV_VMX_CAP_PROCBASED: u32 = 1;
const HV_VMX_CAP_ENTRY: u32 = 3;
const HV_VMX_CAP_EXIT: u32 = 4;
const HV_VMX_CAP_PROCBASED2: u32 = 2;

// PIN_BASED
const PIN_BASED_EXTINT: u64 = 1 << 0;
// Required for hv_vcpu_run_until's deadline: Apple's Hypervisor.framework uses the VMX
// preemption timer to wake the vCPU at the requested deadline. QEMU's hvf backend sets it too.
// Without it hv_vcpu_run_until(finite) is rejected; the old code then returned Exit::Yield every
// iteration, and the run loop re-entered immediately -> an uninterruptible 100% CPU spin that
// never reached the smoke marker (the CI job ran 50+ minutes and the runner lost communication).
const PIN_BASED_VMX_PREEMPTION_TIMER: u64 = 1 << 6;
// CPU_BASED
const CPU_BASED_IRQ_WND: u64 = 1 << 2;
const CPU_BASED_HLT: u64 = 1 << 7;
const CPU_BASED_CR8_LOAD: u64 = 1 << 19;
const CPU_BASED_CR8_STORE: u64 = 1 << 20;
const CPU_BASED_UNCOND_IO: u64 = 1 << 24;
const CPU_BASED_MWAIT: u64 = 1 << 10;
const CPU_BASED_TSC_OFFSET: u64 = 1 << 3;
const CPU_BASED_SECONDARY: u64 = 1 << 31;
// CPU_BASED2
// VMENTRY
const VMENTRY_IA32E: u64 = 1 << 9;
// VMEXIT
const VMEXIT_HOST_IA32E: u64 = 1 << 9;

// Exit reasons (VMCS_RO_EXIT_REASON & 0xffff)
const EXIT_EXT_INTR: u32 = 1;
const EXIT_TRIPLE_FAULT: u32 = 2;
const EXIT_EXCEPTION_NMI: u32 = 0;
const EXIT_INIT: u32 = 3;
const EXIT_SIPI: u32 = 4;
const EXIT_INTR_WINDOW: u32 = 7;
const EXIT_NMI_WINDOW: u32 = 8;
const EXIT_CPUID: u32 = 10;
const EXIT_HLT: u32 = 12;
const EXIT_INVLPG: u32 = 14;
const EXIT_RDPMC: u32 = 15;
const EXIT_RDTSC: u32 = 16;
const EXIT_VMCALL: u32 = 18;
const EXIT_CR_ACCESS: u32 = 28;
const EXIT_IO_INSTRUCTION: u32 = 30;
const EXIT_RDMSR: u32 = 31;
const EXIT_WRMSR: u32 = 32;
const EXIT_MWAIT: u32 = 36;
const EXIT_MONITOR: u32 = 39;
const EXIT_PAUSE: u32 = 40;
const EXIT_APIC_ACCESS: u32 = 44;
const EXIT_EPT_VIOLATION: u32 = 48;
const EXIT_EPT_MISCONFIG: u32 = 49;
const EXIT_XSETBV: u32 = 55;
const EXIT_WBINVD: u32 = 54;
const EXIT_VMX_PREEMPT: u32 = 52;

// VM-entry interruption info
const VMCS_INTR_VALID: u32 = 1 << 31;
const VMCS_INTR_T_HWINTR: u32 = 0 << 8;
const VMCS_INTR_T_NMI: u32 = 2 << 8;

// IDT-vectoring info

// EPT exit qualification bits
const EPT_READ: u64 = 1 << 0;
const EPT_WRITE: u64 = 1 << 1;
const EPT_INST_FETCH: u64 = 1 << 2;

// CR bits
const CR0_ET: u64 = 1 << 4;
const CR0_NE: u64 = 1 << 5;
const CR0_PG: u64 = 1 << 31;
const CR4_PAE: u64 = 1 << 5;
const EFER_LME: u64 = 1 << 8;
const EFER_LMA: u64 = 1 << 10;
const EFER_NXE: u64 = 1 << 11;

// GPR order in x86 encoding (RAX..R15).
const GPRS: [u32; 16] = [
    HV_X86_RAX,
    HV_X86_RCX,
    HV_X86_RDX,
    HV_X86_RBX,
    HV_X86_RSP,
    HV_X86_RBP,
    HV_X86_RSI,
    HV_X86_RDI,
    HV_X86_R8,
    HV_X86_R9,
    HV_X86_R10,
    HV_X86_R11,
    HV_X86_R12,
    HV_X86_R13,
    HV_X86_R14,
    HV_X86_R15,
];

#[link(name = "Hypervisor", kind = "framework")]
extern "C" {
    fn hv_vm_create(flags: u64) -> HvReturn;
    fn hv_vm_destroy() -> HvReturn;
    fn hv_vm_map(uva: *const core::ffi::c_void, gpa: u64, size: usize, flags: u64) -> HvReturn;
    fn hv_vm_unmap(gpa: u64, size: usize) -> HvReturn;
    fn hv_vcpu_create(vcpu: *mut HvVcpu, flags: u64) -> HvReturn;
    fn hv_vcpu_destroy(vcpu: HvVcpu) -> HvReturn;
    fn hv_vcpu_read_register(vcpu: HvVcpu, reg: u32, value: *mut u64) -> HvReturn;
    fn hv_vcpu_write_register(vcpu: HvVcpu, reg: u32, value: u64) -> HvReturn;
    fn hv_vcpu_read_fpstate(vcpu: HvVcpu, buffer: *mut u8, size: usize) -> HvReturn;
    fn hv_vcpu_write_fpstate(vcpu: HvVcpu, buffer: *const u8, size: usize) -> HvReturn;
    fn hv_vcpu_read_msr(vcpu: HvVcpu, msr: u32, value: *mut u64) -> HvReturn;
    fn hv_vcpu_write_msr(vcpu: HvVcpu, msr: u32, value: u64) -> HvReturn;
    fn hv_vcpu_enable_native_msr(vcpu: HvVcpu, msr: u32, enable: bool) -> HvReturn;
    fn hv_vcpu_run_until(vcpu: HvVcpu, deadline: u64) -> HvReturn;
    fn hv_vcpu_run(vcpu: HvVcpu) -> HvReturn;
    fn hv_vcpu_interrupt(vcpus: *mut HvVcpu, count: u32) -> HvReturn;
    fn hv_vcpu_invalidate_tlb(vcpu: HvVcpu) -> HvReturn;
    fn hv_vmx_vcpu_read_vmcs(vcpu: HvVcpu, field: u32, value: *mut u64) -> HvReturn;
    fn hv_vmx_vcpu_write_vmcs(vcpu: HvVcpu, field: u32, value: u64) -> HvReturn;
    fn hv_vmx_vcpu_set_apic_address(vcpu: HvVcpu, gpa: u64) -> HvReturn;
    fn hv_vmx_read_capability(field: u32, value: *mut u64) -> HvReturn;
}

fn hv_err(what: &str, ret: HvReturn) -> HvError {
    HvError::Backend(format!("{what}: hv_return=0x{:08x}", ret as u32))
}

fn ok(what: &str, ret: HvReturn) -> Result<(), HvError> {
    if ret == HV_SUCCESS {
        Ok(())
    } else {
        Err(hv_err(what, ret))
    }
}

fn rreg(vcpu: HvVcpu, reg: u32) -> Result<u64, HvError> {
    let mut v = 0u64;
    ok("hv_vcpu_read_register", unsafe { hv_vcpu_read_register(vcpu, reg, &mut v) })?;
    Ok(v)
}

fn wreg(vcpu: HvVcpu, reg: u32, val: u64) -> Result<(), HvError> {
    ok("hv_vcpu_write_register", unsafe { hv_vcpu_write_register(vcpu, reg, val) })
}

fn rvmcs(vcpu: HvVcpu, field: u32) -> Result<u64, HvError> {
    let mut v = 0u64;
    ok("hv_vmx_vcpu_read_vmcs", unsafe { hv_vmx_vcpu_read_vmcs(vcpu, field, &mut v) })?;
    Ok(v)
}

fn wvmcs(vcpu: HvVcpu, field: u32, val: u64) -> Result<(), HvError> {
    ok("hv_vmx_vcpu_write_vmcs", unsafe { hv_vmx_vcpu_write_vmcs(vcpu, field, val) })
}

fn cap2ctrl(cap: u64, ctrl: u64) -> u64 {
    (ctrl | (cap & 0xffff_ffff)) & (cap >> 32)
}

/// Host TSC via `rdtsc` (the guest TSC runs natively on this host; used as the VM's software clock
/// and as the pvclock timestamp source). Hypervisor.framework's `hv_tsc_clock` is not exported on
/// all macOS versions, so we read the host counter directly.
fn host_rdtsc() -> u64 {
    let lo: u32;
    let hi: u32;
    unsafe {
        core::arch::asm!("rdtsc", out("eax") lo, out("edx") hi, options(nostack, nomem));
    }
    ((hi as u64) << 32) | lo as u64
}

#[repr(C)]
struct MachTimebaseInfo {
    numer: u32,
    denom: u32,
}

#[link(name = "System")]
extern "C" {
    fn mach_absolute_time() -> u64;
    fn mach_timebase_info(info: *mut MachTimebaseInfo) -> i32;
}

/// Deadline `ns` nanoseconds from now in mach absolute-time units, or `HV_DEADLINE_FOREVER` if the
/// conversion fails. `hv_vcpu_run_until` uses the VMX preemption timer for finite deadlines, so the
/// vCPU returns to userspace regularly and can observe stop requests / service devices.
fn host_deadline_after_ns(ns: u64) -> u64 {
    let mut tb = MachTimebaseInfo { numer: 0, denom: 0 };
    let rc = unsafe { mach_timebase_info(&mut tb) };
    if rc != 0 || tb.denom == 0 || tb.numer == 0 {
        return HV_DEADLINE_FOREVER;
    }
    let ticks = (ns as u128 * tb.denom as u128 / tb.numer as u128) as u64;
    let now = unsafe { mach_absolute_time() };
    now.saturating_add(ticks.max(1))
}

/// `sysctlbyname` for the TSC frequency (Hz) on macOS.
fn host_tsc_khz() -> u32 {
    let mut freq: u64 = 0;
    let mut len = std::mem::size_of::<u64>();
    let name = b"machdep.tsc.frequency\0";
    let rc = unsafe {
        libc::sysctlbyname(
            name.as_ptr() as *const libc::c_char,
            &mut freq as *mut u64 as *mut libc::c_void,
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc == 0 && freq > 0 {
        (freq / 1000) as u32
    } else {
        2_400_000
    }
}

/// Host CPUID leaves, captured via the `cpuid` instruction (HVF has no host-CPUID API for the
/// x86 backend; the closed CPU model builder consults this table for capability masks).
fn host_cpuid(leaf: u32, subleaf: u32) -> [u32; 4] {
    let mut eax = leaf;
    let mut ecx = subleaf;
    let mut edx = 0u32;
    let mut ebx: u32;
    // SAFETY: `cpuid` is a pure architectural instruction. LLVM reserves rbx, so save it around
    // the instruction and move the result out explicitly.
    unsafe {
        core::arch::asm!(
            "push rbx",
            "cpuid",
            "mov {ebx_out:e}, ebx",
            "pop rbx",
            ebx_out = lateout(reg) ebx,
            inout("eax") eax,
            inout("ecx") ecx,
            out("edx") edx,
            options(nostack),
        );
    }
    [eax, ebx, ecx, edx]
}

fn host_cpuid_table() -> Vec<CpuidEntry> {
    let mut out = Vec::new();
    let mut push = |f: u32, i: u32| {
        let r = host_cpuid(f, i);
        let mut e = CpuidEntry::default();
        e.function = f;
        e.index = i;
        if matches!(f, 4 | 7 | 0xb | 0xd | 0x1f) {
            e.flags = 1;
        }
        e.eax = r[0];
        e.ebx = r[1];
        e.ecx = r[2];
        e.edx = r[3];
        out.push(e);
    };
    push(0, 0);
    push(1, 0);
    push(2, 0);
    for i in 0..8 {
        push(4, i);
    }
    push(6, 0);
    push(7, 0);
    push(0xa, 0);
    for i in 0..64 {
        push(0xd, i);
    }
    push(0x15, 0);
    push(0x16, 0);
    for f in [
        0x8000_0000,
        0x8000_0001,
        0x8000_0002,
        0x8000_0003,
        0x8000_0004,
        0x8000_0005,
        0x8000_0006,
        0x8000_0007,
        0x8000_0008,
        0x8000_001d,
        0x8000_001e,
    ] {
        push(f, 0);
    }
    // KVM-style paravirtual clock leaves: this backend services the kvm-clock MSRs itself
    // (pvclock pages published into guest RAM) so Linux gets an exact TSC rate without PIT
    // calibration. Advertise only the clocksource bits we implement.
    let mut e = CpuidEntry::default();
    e.function = 0x4000_0000;
    e.eax = 0x4000_0001;
    e.ebx = 0x4b4d_564b; // "KVMK"
    e.ecx = 0x564b_4d56; // "VMKV"
    e.edx = 0x0000_004d; // "M"
    out.push(e);
    let mut e = CpuidEntry::default();
    e.function = 0x4000_0001;
    e.eax = 0x0100_0009; // CLOCKSOURCE | CLOCKSOURCE2 | CLOCKSOURCE_STABLE_BIT
    out.push(e);
    out
}

// ============================================================================================
// Hypervisor
// ============================================================================================

pub struct HvfHv;

impl HvfHv {
    /// Probe Hypervisor.framework: create and immediately destroy a VM (the probe the
    /// hv-host-smoke workflow runs). Fails with `Unavailable` on hosts without VMX (e.g.
    /// `macos-15-intel` returns HV_DENIED = 0xfae94007).
    pub fn open() -> Result<Self, HvError> {
        let r = unsafe { hv_vm_create(HV_VM_DEFAULT) };
        if r != HV_SUCCESS {
            return Err(HvError::Unavailable(format!(
                "Hypervisor.framework is not available (hv_vm_create=0x{:08x}); \
                 enable VT-x / allow the hypervisor entitlement",
                r as u32
            )));
        }
        unsafe {
            hv_vm_destroy();
        }
        Ok(HvfHv)
    }
}

impl Hypervisor for HvfHv {
    fn name(&self) -> &'static str {
        "hvf"
    }

    fn create_vm(&self, _mem_bytes: u64) -> Result<Box<dyn Vm>, HvError> {
        let r = unsafe { hv_vm_create(HV_VM_DEFAULT) };
        if r != HV_SUCCESS {
            return Err(hv_err("hv_vm_create", r));
        }
        Ok(Box::new(HvfVm::new()))
    }

    fn max_vcpus(&self) -> i32 {
        64
    }

    fn max_vcpu_id(&self) -> i32 {
        63
    }

    fn supported_cpuid(&self) -> Result<Vec<CpuidEntry>, HvError> {
        Ok(host_cpuid_table())
    }

    fn wants_xapic(&self) -> bool {
        true
    }
}

/// One mapped guest-memory range (from a `MemorySlot`).
#[derive(Clone, Copy)]
struct MappedRange {
    gpa: u64,
    len: u64,
    hva: u64,
}

/// Shared per-VM state visible to every vCPU: mapped slots, the userspace LAPIC bank, and the
/// vCPU list used for kicks and IPI delivery.
struct SharedVm {
    mapped: Mutex<std::collections::HashMap<u32, MappedRange>>,
    /// One LAPIC per created vCPU, indexed by vCPU id.
    lapics: Mutex<Vec<Arc<Mutex<Lapic>>>>,
    /// Raw HVF vCPU handles for kicks (`hv_vcpu_interrupt`) and INIT/SIPI delivery.
    vcpus: Mutex<Vec<(u32, HvVcpu, Arc<AtomicBool>)>>,
    /// Pending INIT/SIPI deliveries: target vCPU id -> boot state change to apply on next entry.
    boot_events: Mutex<Vec<(u32, BootEvent)>>,
    tsc_khz: u32,
    /// Host base and size of the main RAM slot (GPA 0), shared by all vCPUs.
    ram_region: Mutex<Option<(u64, u64)>>,
    /// Cleared when the VM is dropped; the LAPIC timer thread exits.
    alive: AtomicBool,
}

#[derive(Clone, Copy, Debug)]
enum BootEvent {
    Init,
    Sipi(u64),
}

pub struct HvfVm {
    shared: Arc<SharedVm>,
    created: Mutex<Vec<HvVcpu>>,
}

unsafe impl Send for HvfVm {}
unsafe impl Sync for HvfVm {}

impl HvfVm {
    fn new() -> Self {
        HvfVm {
            shared: Arc::new(SharedVm {
                mapped: Mutex::new(std::collections::HashMap::new()),
                lapics: Mutex::new(Vec::new()),
                vcpus: Mutex::new(Vec::new()),
                boot_events: Mutex::new(Vec::new()),
                tsc_khz: host_tsc_khz(),
                ram_region: Mutex::new(None),
                alive: AtomicBool::new(true),
            }),
            created: Mutex::new(Vec::new()),
        }
    }

    fn unmap_slot(&self, slot: u32) {
        let r = self.shared.mapped.lock().unwrap_or_else(|e| e.into_inner()).remove(&slot);
        if let Some(r) = r {
            unsafe {
                hv_vm_unmap(r.gpa, r.len as usize);
            }
        }
    }

    fn unmap_all(&self) {
        let all: Vec<MappedRange> = self
            .shared
            .mapped
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain()
            .map(|(_, r)| r)
            .collect();
        for r in all {
            unsafe {
                hv_vm_unmap(r.gpa, r.len as usize);
            }
        }
    }
}

impl Drop for HvfVm {
    fn drop(&mut self) {
        self.shared.alive.store(false, Ordering::SeqCst);
        self.unmap_all();
        let list: Vec<HvVcpu> = self.created.lock().unwrap_or_else(|e| e.into_inner()).drain(..).collect();
        for _ in list {
            // vCPU handles are thread-owned; the owning vCPU thread destroys its handle on exit.
        }
        unsafe {
            hv_vm_destroy();
        }
    }
}

impl Vm for HvfVm {
    fn create_vcpu(&self, id: u32) -> Result<Box<dyn Vcpu>, HvError> {
        // The vCPU is created on the calling thread and handed to the vCPU thread via the Box.
        // Hypervisor.framework requires hv_vcpu_* calls on the owning thread; the BSP is created on
        // the run-loop thread (which then runs it), and APs are created on the main thread before
        // being moved to their threads. To satisfy the owning-thread rule the actual
        // hv_vcpu_create happens lazily on the first run() of each vCPU thread (see `ensure_created`).
        let _ = id;
        let lapic = Arc::new(Mutex::new(Lapic::new(id as u8, id == 0)));
        {
            let mut l = self.shared.lapics.lock().unwrap_or_else(|e| e.into_inner());
            while l.len() <= id as usize {
                let n = l.len();
                l.push(Arc::new(Mutex::new(Lapic::new(n as u8, n == 0))));
            }
            l[id as usize] = lapic.clone();
        }
        Ok(Box::new(HvfVcpu::new(id, self.shared.clone(), lapic)))
    }

    fn set_memory_slot(&self, slot: MemorySlot) -> Result<(), HvError> {
        if slot.memory_size == 0 {
            self.unmap_slot(slot.slot);
            return Ok(());
        }
        let new_start = slot.guest_phys_addr;
        let new_end = new_start.saturating_add(slot.memory_size);
        let conflicts: Vec<(u32, MappedRange)> = {
            let m = self.shared.mapped.lock().unwrap_or_else(|e| e.into_inner());
            m.iter()
                .filter(|(s, r)| {
                    **s != slot.slot && r.gpa < new_end && new_start < r.gpa.saturating_add(r.len)
                })
                .map(|(s, r)| (*s, *r))
                .collect()
        };
        for (sid, r) in conflicts {
            unsafe {
                hv_vm_unmap(r.gpa, r.len as usize);
            }
            self.shared.mapped.lock().unwrap_or_else(|e| e.into_inner()).remove(&sid);
        }
        self.unmap_slot(slot.slot);
        let flags = HV_MEMORY_READ | HV_MEMORY_WRITE | HV_MEMORY_EXEC;
        let r = unsafe {
            hv_vm_map(
                slot.userspace_addr as *const core::ffi::c_void,
                slot.guest_phys_addr,
                slot.memory_size as usize,
                flags,
            )
        };
        ok("hv_vm_map", r)?;
        self.shared.mapped.lock().unwrap_or_else(|e| e.into_inner()).insert(
            slot.slot,
            MappedRange {
                gpa: slot.guest_phys_addr,
                len: slot.memory_size,
                hva: slot.userspace_addr,
            },
        );
        // Cache the main RAM slot (slot 0 at GPA 0) for paging walks and pvclock writes.
        if slot.slot == 0 && slot.guest_phys_addr == 0 {
            *self.shared.ram_region.lock().unwrap_or_else(|e| e.into_inner()) =
                Some((slot.userspace_addr, slot.memory_size));
        }
        Ok(())
    }

    fn set_irq_line(&self, gsi: u32, _level: bool) -> Result<(), HvError> {
        Err(HvError::Unavailable(format!(
            "set_irq_line(gsi={gsi}): HVF has no in-kernel PIC/IOAPIC; use the userspace irqchip path"
        )))
    }

    fn signal_msi(&self, addr: u64, data: u32) -> Result<(), HvError> {
        let vector = (data & 0xff) as u8;
        if vector < 16 {
            return Ok(());
        }
        let dest = ((addr >> 12) & 0xff) as u8;
        let trigger = (data >> 15) & 1 != 0;
        let shorthand = ((addr >> 18) & 3) as u8;
        let mut any = false;
        {
            let lv = self.shared.lapics.lock().unwrap_or_else(|e| e.into_inner());
            for l in lv.iter() {
                let mut g = l.lock().unwrap_or_else(|e| e.into_inner());
                let hit = match shorthand {
                    0 => g.id == dest,
                    2 => true,
                    3 => g.id != dest,
                    _ => g.id == dest,
                };
                if hit {
                    g.set_irr(vector, trigger);
                    any = true;
                }
            }
        }
        if any {
            // The LAPIC is userspace: nothing in the kernel wakes a vCPU parked in
            // hv_vcpu_run_until (or HLT) when an interrupt is queued, so kick every vCPU out.
            let list = self.shared.vcpus.lock().unwrap_or_else(|e| e.into_inner()).clone();
            let mut arr: Vec<HvVcpu> = list.iter().map(|(_, raw, _)| *raw).collect();
            if !arr.is_empty() {
                unsafe {
                    hv_vcpu_interrupt(arr.as_mut_ptr(), arr.len() as u32);
                }
            }
        }
        Ok(())
    }

    fn set_msi_route(&self, _gsi: u32, _addr: u64, _data: u32) -> Result<(), HvError> {
        Ok(())
    }

    fn remove_msi_route(&self, _gsi: u32) -> Result<(), HvError> {
        Ok(())
    }

    fn get_irqchip_state(&self, _kind: u32) -> Result<IrqchipState, HvError> {
        Ok(Vec::new())
    }

    fn set_irqchip_state(&self, _kind: u32, _state: &[u8]) -> Result<(), HvError> {
        Ok(())
    }

    fn init_irqchip(&self, cfg: &IrqchipConfig) -> Result<(), HvError> {
        tracing::info!(
            split = cfg.split,
            "HVF: userspace LAPIC/PIC/IOAPIC/PIT (no in-kernel irqchip)"
        );
        // Userspace LAPIC timer thread: the guest's LVT timer counts down in the LAPIC model, but a
        // vCPU running inside hv_vcpu_run_until (or HLT-parked) produces no exits until something
        // wakes it. This thread advances each LAPIC's timer and kicks the owning vCPU when an
        // interrupt becomes deliverable. Idle cost: one short sleep per tick while a timer is armed.
        let shared = self.shared.clone();
        std::thread::Builder::new()
            .name("ehyp-hvf-apic-timer".into())
            .spawn(move || loop {
                if !shared.alive.load(Ordering::SeqCst) {
                    break;
                }
                let vcpus = shared.vcpus.lock().unwrap_or_else(|e| e.into_inner()).clone();
                if vcpus.is_empty() {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                    continue;
                }
                let khz = shared.tsc_khz.max(1) as u64;
                let now = host_rdtsc().saturating_mul(1_000_000) / khz;
                let mut fired = Vec::new();
                {
                    let lapics = shared.lapics.lock().unwrap_or_else(|e| e.into_inner());
                    for (id, l) in lapics.iter().enumerate() {
                        let mut g = l.lock().unwrap_or_else(|e| e.into_inner());
                        if g.advance_timer(now) {
                            fired.push(id as u32);
                        }
                    }
                }
                if !fired.is_empty() {
                    let mut arr: Vec<HvVcpu> = Vec::new();
                    for (id, raw, _) in &vcpus {
                        if fired.contains(id) {
                            arr.push(*raw);
                        }
                    }
                    if !arr.is_empty() {
                        unsafe {
                            hv_vcpu_interrupt(arr.as_mut_ptr(), arr.len() as u32);
                        }
                    }
                }
                // Sleep until the nearest timer deadline (bounded to 1 ms so short one-shot timers
                // and newly-armed timers are picked up promptly).
                let mut wait_ns = 1_000_000u64;
                {
                    let lapics = shared.lapics.lock().unwrap_or_else(|e| e.into_inner());
                    for l in lapics.iter() {
                        let g = l.lock().unwrap_or_else(|e| e.into_inner());
                        if let Some(d) = g.next_timer_deadline_ns(now) {
                            wait_ns = wait_ns.min(d.saturating_sub(now).max(50_000));
                        }
                    }
                }
                std::thread::sleep(std::time::Duration::from_nanos(wait_ns));
            })
            .ok();
        Ok(())
    }

    fn tsc_deadline_timer(&self) -> bool {
        // The userspace LAPIC model implements the LVT timer, not TSC-deadline mode.
        false
    }

    fn requires_userspace_irqchip(&self) -> bool {
        true
    }

    fn guest_clock_ns(&self) -> Option<u64> {
        // hv_tsc_clock ticks at the host TSC rate with an arbitrary offset; convert to ns.
        let khz = self.shared.tsc_khz.max(1) as u64;
        let tsc = host_rdtsc();
        Some(tsc.saturating_mul(1_000_000) / khz)
    }

    fn get_clock_state(&self) -> Result<Vec<u8>, HvError> {
        Ok(host_rdtsc().to_le_bytes().to_vec())
    }

    fn set_clock_state(&self, state: &[u8]) -> Result<(), HvError> {
        if state.len() != 8 {
            return Err(HvError::Backend("hvf: bad clock state length".into()));
        }
        let want = u64::from_le_bytes(state.try_into().unwrap_or([0; 8]));
        let now = host_rdtsc();
        let offset = want.wrapping_sub(now);
        let vcpus = self.shared.vcpus.lock().unwrap_or_else(|e| e.into_inner()).clone();
        for (_, v, _) in vcpus {
            let _ = wvmcs(v, VMCS_CTRL_TSC_OFFSET, offset);
        }
        Ok(())
    }
}

// ============================================================================================
// vCPU
// ============================================================================================

enum PendingRead {
    None,
    Gpr {
        reg: u8,
        size: u8,
        data: Vec<u8>,
        src: u8,
        zx: bool,
        sx: bool,
        dst_size: u8,
    },
    Alu {
        op: AluOp,
        size: u8,
        lhs_mem: bool,
        lhs_reg: Option<u8>,
        rhs: AluRhs,
        dst: AluDst,
        is_test: bool,
    },
}


pub struct HvfVcpu {
    id: u32,
    shared: Arc<SharedVm>,
    lapic: Arc<Mutex<Lapic>>,
    /// Created lazily on the owning thread's first state access / run (Hypervisor.framework
    /// requires hv_vcpu_* on the owning thread, and APs are created on the main thread then moved
    /// to their vCPU thread).
    vcpu: Mutex<Option<HvVcpu>>,
    /// Software guest state that has no VMCS field (or is easier to keep here).
    apic_base: u64,
    cr2: u64,
    xcr0: u64,
    /// Software-emulated MSRs (MTRRs, misc enable, etc.).
    msr_misc_enable: u64,
    mtrr_deftype: u64,
    mtrr_var: [[u64; 2]; 8],
    mtrr_fixed: [u64; 11],
    /// Cached CPUID table (set_cpuid).
    cpuid: Vec<CpuidEntry>,
    /// TSC frequency in kHz.
    tsc_khz: u32,
    /// Pending RIP update after an emulated instruction.
    pending_rip: Option<u64>,
    pending_read: PendingRead,
    /// Scratch buffers for the borrowed exit.
    io_buf: [u8; 8],
    mmio_buf: Vec<u8>,
    /// Last MMIO address (for ALU read-modify-write write-back).
    last_mmio_addr: u64,
    pending_rmw: Option<(u64, [u8; 8], usize)>,
    /// Pending register updates applied before the next entry.
    pending_regs: Vec<(u32, u64)>,
    /// The last MMIO instruction's RIP-relative displacement handling for instruction fetch.
    last_rip: u64,
    last_rflags: u64,
    last_cr3: u64,
    /// HLT parked state: true when the vCPU is waiting for an interrupt.
    halted: bool,
    /// True while the vCPU is parked waiting for INIT/SIPI (AP before boot).
    wait_for_sipi: bool,
    /// True for the BSP.
    is_bsp: bool,
    /// False for state handles that alias another vCPU's HVF handle (Drop must not destroy it).
    owns_handle: bool,
    /// OS thread that created the HVF vCPU handle. Hypervisor.framework requires every hv_vcpu_*
    /// call for a vCPU on its owning thread; accessors called from another thread (e.g. an AP state
    /// handle captured by the BSP thread for a snapshot) return `HvError::Unavailable`.
    owner_thread: u64,
    /// Control context (warm reset, kick callback).
    ctl: Option<Arc<crate::control::VmContext>>,
    reset_gen_seen: u64,
    /// Pending read data from the last exit (borrowed path) and whether it is a read.
    last_exit_is_io_read: bool,
    /// REP MOVS: destination GPA where the MMIO-read data must be stored on the next entry.
    pending_movs_dst: Option<u64>,
    /// REP INS: destination GPA for the next PIO-read value.
    pending_string_dst: Option<u64>,
    /// True while a REP INS result is waiting to be stored.
    pending_string_in: bool,
    pending_string_len: usize,
    pending_movs_len: usize,
}

unsafe impl Send for HvfVcpu {}

impl HvfVcpu {
    fn new(id: u32, shared: Arc<SharedVm>, lapic: Arc<Mutex<Lapic>>) -> Self {
        let is_bsp = id == 0;
        HvfVcpu {
            id,
            shared,
            lapic,
            vcpu: Mutex::new(None),
            apic_base: APIC_DEFAULT_BASE | 0x800 | if is_bsp { 0x100 } else { 0 },
            cr2: 0,
            xcr0: 1,
            msr_misc_enable: 0,
            mtrr_deftype: 0,
            mtrr_var: [[0; 2]; 8],
            mtrr_fixed: [0; 11],
            cpuid: Vec::new(),
            tsc_khz: host_tsc_khz(),
            pending_rip: None,
            pending_read: PendingRead::None,
            io_buf: [0; 8],
            mmio_buf: vec![0; 8],
            last_mmio_addr: 0,
            pending_rmw: None,
            pending_regs: Vec::new(),
            last_rip: 0,
            last_rflags: 0,
            last_cr3: 0,
            halted: false,
            wait_for_sipi: !is_bsp,
            is_bsp,
            owns_handle: true,
            owner_thread: 0,
            ctl: None,
            reset_gen_seen: 0,
            last_exit_is_io_read: false,
            pending_movs_dst: None,
            pending_string_dst: None,
            pending_string_in: false,
            pending_string_len: 0,
            pending_movs_len: 0,
        }
    }

    fn hvf(&self) -> Result<HvVcpu, HvError> {
        let v = self
            .vcpu
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .ok_or_else(|| HvError::Backend("hvf: vCPU not created".into()))?;
        if self.owner_thread != 0 && self.owner_thread != crate::sys::current_thread_id() {
            return Err(HvError::Unavailable(
                "hvf: vCPU state is only accessible from the thread that owns the vCPU".into(),
            ));
        }
        Ok(v)
    }

    /// Ensure the HVF vCPU exists (created on the owning thread) and return its handle. Used by
    /// state accessors that may run on the vCPU thread before the first `run()` (boot setup).
    fn ensure(&mut self) -> Result<HvVcpu, HvError> {
        self.ensure_created()?;
        self.hvf()
    }

    /// Create the HVF vCPU on the owning thread (first call on the vCPU thread).
    fn ensure_created(&mut self) -> Result<(), HvError> {
        if self.vcpu.lock().unwrap_or_else(|e| e.into_inner()).is_some() {
            if self.owner_thread != 0 && self.owner_thread != crate::sys::current_thread_id() {
                return Err(HvError::Unavailable(
                    "hvf: vCPU state is only accessible from the thread that owns the vCPU".into(),
                ));
            }
            return Ok(());
        }
        let mut v: HvVcpu = 0;
        let r = unsafe { hv_vcpu_create(&mut v, HV_VCPU_DEFAULT) };
        ok("hv_vcpu_create", r)?;
        *self.vcpu.lock().unwrap_or_else(|e| e.into_inner()) = Some(v);
        self.owner_thread = crate::sys::current_thread_id();
        // Configure VMCS controls (qemu's hvf_arch_init_vcpu).
        let mut cap_pin = 0u64;
        let mut cap_proc = 0u64;
        let mut cap_proc2 = 0u64;
        let mut cap_entry = 0u64;
        let mut cap_exit = 0u64;
        unsafe {
            hv_vmx_read_capability(HV_VMX_CAP_PINBASED, &mut cap_pin);
            hv_vmx_read_capability(HV_VMX_CAP_PROCBASED, &mut cap_proc);
            hv_vmx_read_capability(HV_VMX_CAP_PROCBASED2, &mut cap_proc2);
            hv_vmx_read_capability(HV_VMX_CAP_ENTRY, &mut cap_entry);
            hv_vmx_read_capability(HV_VMX_CAP_EXIT, &mut cap_exit);
        }
        wvmcs(
            v,
            VMCS_CTRL_PIN_BASED,
            cap2ctrl(cap_pin, PIN_BASED_EXTINT | PIN_BASED_VMX_PREEMPTION_TIMER),
        )?;
        // HLT, MWAIT, TSC_OFFSET and secondary controls; CR8 accesses trap so the userspace LAPIC
        // TPR stays in sync (no TPR_SHADOW: the LAPIC is emulated in userspace, not by the VMCS
        // virtual-APIC page).
        let mut proc = CPU_BASED_HLT
            | CPU_BASED_MWAIT
            | CPU_BASED_TSC_OFFSET
            | CPU_BASED_CR8_LOAD
            | CPU_BASED_CR8_STORE
            | CPU_BASED_UNCOND_IO
            | CPU_BASED_SECONDARY;
        proc &= cap2ctrl(cap_proc, proc);
        wvmcs(v, VMCS_CTRL_CPU_BASED, proc)?;
        // Secondary controls: we do NOT enable APIC_ACCESS (the APIC page is serviced as an EPT
        // violation so we get the faulting instruction bytes to decode) and do not enable x2APIC
        // (the guest stays in xAPIC mode).
        let proc2 = cap2ctrl(cap_proc2, 0);
        wvmcs(v, VMCS_CTRL_CPU_BASED2, proc2)?;
        // VM-entry controls: IA32E guest is enabled dynamically in set_sregs/set_cr0 when EFER.LME
        // is set.
        wvmcs(v, VMCS_CTRL_VMENTRY_CONTROLS, cap2ctrl(cap_entry, 0))?;
        // Host address-space size for VM exit; Hypervisor.framework may preset this, so treat a
        // rejection as non-fatal.
        let _ = wvmcs(v, VMCS_CTRL_VMEXIT_CONTROLS, cap2ctrl(cap_exit, VMEXIT_HOST_IA32E));
        let _ = wvmcs(v, VMCS_CTRL_EXC_BITMAP, 0);
        let _ = wvmcs(v, VMCS_CTRL_TPR_THRESHOLD, 0);
        // Enable native MSRs the guest uses frequently (qemu's list) so they do not exit.
        for msr in [
            0xc000_0081u32, // STAR
            0xc000_0082,    // LSTAR
            0xc000_0083,    // CSTAR
            0xc000_0084,    // FMASK
            0xc000_0100,    // FS_BASE
            0xc000_0101,    // GS_BASE
            0xc000_0102,    // KERNEL_GS_BASE
            0xc000_0103,    // TSC_AUX
            0x0000_0010,    // TSC
            0x0000_0174,    // SYSENTER_CS
            0x0000_0175,    // SYSENTER_ESP
            0x0000_0176,    // SYSENTER_EIP
        ] {
            unsafe {
                hv_vcpu_enable_native_msr(v, msr, true);
            }
        }
        // Tell Hypervisor.framework where the guest's APIC page is so its own APIC emulation
        // stays consistent with the userspace LAPIC's base.
        let apic_base = self.apic_base & !0xFFF;
        unsafe {
            hv_vmx_vcpu_set_apic_address(v, if apic_base == 0 { APIC_DEFAULT_BASE } else { apic_base });
        }
        // Register in the shared vCPU list for kicks and IPIs.
        self.shared
            .vcpus
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push((self.id, v, Arc::new(AtomicBool::new(false))));
        Ok(())
    }

    fn now_ns(&self) -> u64 {
        let khz = self.shared.tsc_khz.max(1) as u64;
        let tsc = host_rdtsc();
        tsc.saturating_mul(1_000_000) / khz
    }

    /// Guest-physical address -> host pointer for the mapped slot 0.
    fn gpa_to_hva(&self, gpa: u64, len: usize) -> Option<*mut u8> {
        let (base, rlen) = (*self.shared.ram_region.lock().unwrap_or_else(|e| e.into_inner()))?;
        if gpa.saturating_add(len as u64) > rlen {
            return None;
        }
        Some(unsafe { (base as *mut u8).add(gpa as usize) })
    }

    /// Translate a guest virtual address to guest-physical via the guest's x86-64 page tables.
    fn gva_to_gpa(&self, gva: u64) -> Option<u64> {
        let cr0 = rvmcs(self.hvf().ok()?, VMCS_GUEST_CR0).ok()?;
        if cr0 & CR0_PG == 0 {
            return Some(gva);
        }
        let cr4 = rvmcs(self.hvf().ok()?, VMCS_GUEST_CR4).ok()?;
        let efer = rvmcs(self.hvf().ok()?, VMCS_GUEST_IA32_EFER).ok()?;
        let cr3 = rvmcs(self.hvf().ok()?, VMCS_GUEST_CR3).ok()?;
        let read8 = |gpa: u64| -> Option<u64> {
            let p = self.gpa_to_hva(gpa, 8)?;
            let mut b = [0u8; 8];
            unsafe { std::ptr::copy_nonoverlapping(p, b.as_mut_ptr(), 8) };
            Some(u64::from_le_bytes(b))
        };
        if efer & EFER_LMA != 0 && cr4 & CR4_PAE != 0 {
            let base = cr3 & 0x000f_ffff_ffff_f000;
            let pml4e = read8(base + (((gva >> 39) & 0x1ff) * 8))?;
            if pml4e & 1 == 0 {
                return None;
            }
            let pdpt = pml4e & 0x000f_ffff_ffff_f000;
            let pdpte = read8(pdpt + (((gva >> 30) & 0x1ff) * 8))?;
            if pdpte & 1 == 0 {
                return None;
            }
            if pdpte & 0x80 != 0 {
                return Some((pdpte & 0x000f_ffff_c000_0000) | (gva & 0x3fff_ffff));
            }
            let pd = pdpte & 0x000f_ffff_ffff_f000;
            let pde = read8(pd + (((gva >> 21) & 0x1ff) * 8))?;
            if pde & 1 == 0 {
                return None;
            }
            if pde & 0x80 != 0 {
                return Some((pde & 0x000f_ffff_ffe0_0000) | (gva & 0x1f_ffff));
            }
            let pt = pde & 0x000f_ffff_ffff_f000;
            let pte = read8(pt + (((gva >> 12) & 0x1ff) * 8))?;
            if pte & 1 == 0 {
                return None;
            }
            Some((pte & 0x000f_ffff_ffff_f000) | (gva & 0xfff))
        } else {
            // 32-bit paging (PAE or non-PAE)
            let base = cr3 & 0xffff_f000;
            if cr4 & CR4_PAE != 0 {
                let idx = ((gva >> 30) & 3) * 8;
                let pdpte = read8((cr3 & 0xffff_ffe0) + idx)?;
                if pdpte & 1 == 0 {
                    return None;
                }
                if pdpte & 0x80 != 0 {
                    return Some((pdpte & 0x000f_ffff_c000_0000) | (gva & 0x3fff_ffff));
                }
                let pd = pdpte & 0x000f_ffff_ffff_f000;
                let pde = read8(pd + (((gva >> 21) & 0x1ff) * 8))?;
                if pde & 1 == 0 {
                    return None;
                }
                if pde & 0x80 != 0 {
                    return Some((pde & 0x000f_ffff_ffe0_0000) | (gva & 0x1f_ffff));
                }
                let pt = pde & 0x000f_ffff_ffff_f000;
                let pte = read8(pt + (((gva >> 12) & 0x1ff) * 8))?;
                if pte & 1 == 0 {
                    return None;
                }
                Some((pte & 0x000f_ffff_ffff_f000) | (gva & 0xfff))
            } else {
                let pde = read8(base + (((gva >> 22) & 0x3ff) * 4))? & 0xffff_ffff;
                if pde & 1 == 0 {
                    return None;
                }
                if pde & 0x80 != 0 {
                    return Some((pde & 0xffc0_0000) | (gva & 0x003f_ffff));
                }
                let pt = pde & 0xffff_f000;
                let pte = read8(pt + (((gva >> 12) & 0x3ff) * 4))? & 0xffff_ffff;
                if pte & 1 == 0 {
                    return None;
                }
                Some((pte & 0xffff_f000) | (gva & 0xfff))
            }
        }
    }

    fn read_guest_u8(&self, gpa: u64) -> Option<u8> {
        let p = self.gpa_to_hva(gpa, 1)?;
        Some(unsafe { std::ptr::read_volatile(p) })
    }

    /// Read up to `buf.len()` instruction bytes at the guest's current RIP (linear address).
    fn fetch_instruction_bytes(&self, rip: u64, buf: &mut [u8]) -> usize {
        // Fetch bytes up to a page boundary; cross-page instructions are rare in the device paths.
        let mut n = 0;
        let mut gpa = match self.gva_to_gpa(rip) {
            Some(g) => g,
            None => return 0,
        };
        while n < buf.len() {
            if let Some(b) = self.read_guest_u8(gpa) {
                buf[n] = b;
                n += 1;
                gpa += 1;
                if gpa & 0xfff == 0 {
                    match self.gva_to_gpa(rip + n as u64) {
                        Some(g) => gpa = g,
                        None => break,
                    }
                }
            } else {
                break;
            }
        }
        n
    }

    /// Publish a pvclock_vcpu_time_info page (32 bytes) for MSR_KVM_SYSTEM_TIME(_NEW).
    fn write_pvclock_system(&mut self, val: u64) -> Result<(), HvError> {
        if val & 1 == 0 {
            return Ok(());
        }
        let gpa = val & !0x3f;
        let Some(hva) = self.gpa_to_hva(gpa, 32) else {
            tracing::warn!(gpa = format!("{:#x}", gpa), "HVF kvm-clock: system_time page unmapped");
            return Ok(());
        };
        let tsc = host_rdtsc();
        let khz = self.tsc_khz.max(1);
        let (mul, shift) = pvclock_mul_shift(khz);
        let mut buf = [0u8; 32];
        buf[0..4].copy_from_slice(&1u32.to_le_bytes()); // version (odd = update in progress)
        buf[8..16].copy_from_slice(&tsc.to_le_bytes());
        buf[16..24].copy_from_slice(&0u64.to_le_bytes());
        buf[24..28].copy_from_slice(&mul.to_le_bytes());
        buf[28] = shift as u8;
        buf[29] = 1; // PVCLOCK_TSC_STABLE_BIT
        unsafe {
            std::ptr::write_volatile(hva as *mut [u8; 32], buf);
            let v2 = 2u32.to_le_bytes();
            for (i, b) in v2.iter().enumerate() {
                std::ptr::write_volatile(hva.add(i), *b);
            }
        }
        Ok(())
    }

    fn write_pvclock_wall(&mut self, val: u64) -> Result<(), HvError> {
        let gpa = val & !0x3f;
        let Some(hva) = self.gpa_to_hva(gpa, 12) else {
            tracing::warn!(gpa = format!("{:#x}", gpa), "HVF kvm-clock: wall_clock page unmapped");
            return Ok(());
        };
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default();
        let mut buf = [0u8; 12];
        buf[0..4].copy_from_slice(&1u32.to_le_bytes());
        buf[4..8].copy_from_slice(&(now.as_secs() as u32).to_le_bytes());
        buf[8..12].copy_from_slice(&(now.subsec_nanos()).to_le_bytes());
        unsafe {
            std::ptr::write_volatile(hva as *mut [u8; 12], buf);
            let v2 = 2u32.to_le_bytes();
            for (i, b) in v2.iter().enumerate() {
                std::ptr::write_volatile(hva.add(i), *b);
            }
        }
        Ok(())
    }

    /// Apply pending RIP / register updates and read data to the guest before re-entering.
    fn apply_pending(&mut self) -> Result<(), HvError> {
        let v = self.hvf()?;
        if let Some(rip) = self.pending_rip.take() {
            wreg(v, HV_X86_RIP, rip)?;
            // Clear STI/MOVSS interrupt shadow after an emulated instruction (qemu macvm_set_rip).
            if let Ok(cur) = rvmcs(v, VMCS_GUEST_INTERRUPTIBILITY) {
                if cur & 3 != 0 {
                    let _ = wvmcs(v, VMCS_GUEST_INTERRUPTIBILITY, cur & !3);
                }
            }
        }
        let pending = std::mem::replace(&mut self.pending_read, PendingRead::None);
        match pending {
            PendingRead::None => {}
            PendingRead::Alu {
                op,
                size,
                lhs_mem,
                lhs_reg,
                rhs,
                dst,
                is_test,
            } => {
                let n = (size as usize).min(self.mmio_buf.len());
                let mut mem: u64 = 0;
                for k in 0..n {
                    mem |= (self.mmio_buf[k] as u64) << (8 * k);
                }
                let mask: u64 = if size >= 8 {
                    u64::MAX
                } else {
                    (1u64 << (8 * size as u32)) - 1
                };
                let lhs = if lhs_mem {
                    mem & mask
                } else {
                    let r = lhs_reg.unwrap_or(0);
                    rreg(v, GPRS[r as usize & 15])? & mask
                };
                let rhs_v = match rhs {
                    AluRhs::Imm(x) => x & mask,
                    AluRhs::Reg(r) => rreg(v, GPRS[r as usize & 15])? & mask,
                    AluRhs::Mem => mem & mask,
                };
                let (res, cf, of) = mmio_decode::alu_result(op, lhs, rhs_v, size, is_test);
                if !matches!(op, AluOp::Not | AluOp::Neg | AluOp::Inc | AluOp::Dec) {
                    let zf = res == 0;
                    let sf = (res >> (size as u32 * 8 - 1)) & 1 != 0;
                    let pf = (res as u8).count_ones() % 2 == 0;
                    let mut rflags = rreg(v, HV_X86_RFLAGS)?;
                    rflags &= !((1 << 0) | (1 << 2) | (1 << 4) | (1 << 6) | (1 << 7) | (1 << 11));
                    if cf {
                        rflags |= 1 << 0;
                    }
                    if pf {
                        rflags |= 1 << 2;
                    }
                    if zf {
                        rflags |= 1 << 6;
                    }
                    if sf {
                        rflags |= 1 << 7;
                    }
                    if of {
                        rflags |= 1 << 11;
                    }
                    wreg(v, HV_X86_RFLAGS, rflags)?;
                } else {
                    let zf = res == 0;
                    let sf = (res >> (size as u32 * 8 - 1)) & 1 != 0;
                    let pf = (res as u8).count_ones() % 2 == 0;
                    let mut rflags = rreg(v, HV_X86_RFLAGS)?;
                    rflags &= !((1 << 2) | (1 << 6) | (1 << 7) | (1 << 11));
                    if pf {
                        rflags |= 1 << 2;
                    }
                    if zf {
                        rflags |= 1 << 6;
                    }
                    if sf {
                        rflags |= 1 << 7;
                    }
                    if of {
                        rflags |= 1 << 11;
                    }
                    wreg(v, HV_X86_RFLAGS, rflags)?;
                }
                match dst {
                    AluDst::Flags => {}
                    AluDst::Reg(r) => {
                        let rn = GPRS[r as usize & 15];
                        let cur = rreg(v, rn)?;
                        let merged =
                            mmio_decode::merge_partial(cur, &res.to_le_bytes()[..size as usize], size, size == 4);
                        wreg(v, rn, merged)?;
                    }
                    AluDst::Mem => {
                        let mut bytes = [0u8; 8];
                        bytes[..n].copy_from_slice(&res.to_le_bytes()[..n]);
                        self.pending_rmw = Some((self.last_mmio_addr, bytes, n));
                    }
                }
            }
            PendingRead::Gpr {
                reg,
                size,
                data,
                src,
                zx,
                sx,
                dst_size,
            } => {
                let n = size as usize;
                let data: Vec<u8> = if !data.is_empty() {
                    data
                } else if src == 1 && n <= self.io_buf.len() {
                    self.io_buf[..n].to_vec()
                } else if src == 2 && n <= self.mmio_buf.len() {
                    self.mmio_buf[..n].to_vec()
                } else {
                    Vec::new()
                };
                if !data.is_empty() && size > 0 {
                    let rn = GPRS[(reg as usize) & 15];
                    let cur = rreg(v, rn)?;
                    let merged = if sx {
                        let raw = match size {
                            1 => data[0] as i8 as i64 as u64,
                            2 => i16::from_le_bytes([data[0], data[1]]) as i64 as u64,
                            4 => i32::from_le_bytes([data[0], data[1], data[2], data[3]]) as i64 as u64,
                            _ => u64::from_le_bytes(data[..8].try_into().unwrap_or([0; 8])),
                        };
                        if dst_size == 4 {
                            raw & 0xffff_ffff
                        } else {
                            raw
                        }
                    } else {
                        mmio_decode::merge_partial(cur, &data, size, zx)
                    };
                    wreg(v, rn, merged)?;
                }
            }
        }
        if self.pending_string_in {
            if let Some(dst) = self.pending_string_dst.take() {
                let n = self.pending_string_len.min(self.io_buf.len());
                if let Some(p) = self.gpa_to_hva(dst, n) {
                    unsafe {
                        std::ptr::copy_nonoverlapping(self.io_buf.as_ptr(), p, n);
                    }
                }
            }
            self.pending_string_in = false;
        }
        if let Some(dst) = self.pending_movs_dst.take() {
            let n = self.pending_movs_len.min(self.mmio_buf.len());
            if let Some(p) = self.gpa_to_hva(dst, n) {
                unsafe {
                    std::ptr::copy_nonoverlapping(self.mmio_buf.as_ptr(), p, n);
                }
            }
        }
        for (reg, val) in self.pending_regs.drain(..) {
            wreg(v, reg, val)?;
        }
        Ok(())
    }

    /// Write a GPR with partial-register semantics (x86-64: 32-bit writes clear the upper half).
    fn write_gpr_partial(&mut self, reg: u8, data: &[u8], size: u8, zx: bool) -> Result<(), HvError> {
        let v = self.hvf()?;
        let rn = GPRS[(reg as usize) & 15];
        let cur = rreg(v, rn)?;
        let merged = mmio_decode::merge_partial(cur, data, size, zx);
        wreg(v, rn, merged)
    }

    fn handle_cpuid(&mut self) -> Result<(), HvError> {
        let v = self.hvf()?;
        let leaf = rreg(v, HV_X86_RAX)? as u32;
        let sub = rreg(v, HV_X86_RCX)? as u32;
        let kvm_clock_only = (0x4000_0000..=0x4fff_ffff).contains(&leaf);
        let found = self
            .cpuid
            .iter()
            .find(|e| e.function == leaf && e.index == sub)
            .or_else(|| self.cpuid.iter().find(|e| e.function == leaf && (e.flags & 1) == 0));
        let (eax, ebx, mut ecx, edx) = match found {
            Some(e) if kvm_clock_only && leaf == 0x4000_0001 => (e.eax & 0x0100_0009, 0, 0, 0),
            Some(e) => (e.eax, e.ebx, e.ecx, e.edx),
            None => (0, 0, 0, 0),
        };
        if leaf == 1 {
            // OSXSAVE mirrors CR4.OSXSAVE.
            if ecx & (1 << 26) != 0 {
                let cr4 = rvmcs(v, VMCS_GUEST_CR4)?;
                if cr4 & (1 << 18) != 0 {
                    ecx |= 1 << 27;
                } else {
                    ecx &= !(1 << 27);
                }
            }
            // APIC bit mirrors APICBASE.EN.
            if self.apic_base & (1 << 11) != 0 {
                ecx |= 0; // APIC is EDX bit 9
            }
        }
        let mut edx = edx;
        if leaf == 1 {
            if self.apic_base & (1 << 11) != 0 {
                edx |= 1 << 9;
            } else {
                edx &= !(1 << 9);
            }
            // Hide x2APIC (bit 21): the LAPIC is userspace xAPIC-only.
            ecx &= !(1 << 21);
        }
        let rip = rreg(v, HV_X86_RIP)?;
        let len = rvmcs(v, VMCS_RO_VMEXIT_INSTR_LEN).unwrap_or(0);
        wreg(v, HV_X86_RIP, rip.wrapping_add(len))?;
        wreg(v, HV_X86_RAX, eax as u64)?;
        wreg(v, HV_X86_RBX, ebx as u64)?;
        wreg(v, HV_X86_RCX, ecx as u64)?;
        wreg(v, HV_X86_RDX, edx as u64)?;
        Ok(())
    }

    fn handle_msr(&mut self) -> Result<(), HvError> {
        let v = self.hvf()?;
        let reason = rvmcs(v, VMCS_RO_EXIT_REASON)? as u32 & 0xffff;
        let is_write = reason == EXIT_WRMSR;
        let index = rreg(v, HV_X86_RCX)? as u32;
        let val = ((rreg(v, HV_X86_RDX)? & 0xffff_ffff) << 32) | (rreg(v, HV_X86_RAX)? & 0xffff_ffff);
        let mut out_val: u64 = 0;
        match index {
            // kvm-clock MSRs
            0x11 | 0x4b56_4d00 => {
                if is_write {
                    self.write_pvclock_wall(val)?;
                }
            }
            0x12 | 0x4b56_4d01 => {
                if is_write {
                    self.write_pvclock_system(val)?;
                }
            }
            0x0000_0010 => {
                // IA32_TSC
                if is_write {
                    // guest TSC is native (hv_tsc_clock); ignore writes
                } else {
                    out_val = host_rdtsc();
                }
            }
            0x0000_001b => {
                // IA32_APIC_BASE
                if is_write {
                    self.apic_base = (val & !(1 << 8)) | (self.apic_base & (1 << 8));
                    let base = self.apic_base & !0xFFF;
                    unsafe {
                        hv_vmx_vcpu_set_apic_address(v, base);
                    }
                } else {
                    out_val = self.apic_base;
                }
            }
            0xc000_0080 => {
                // EFER
                if is_write {
                    wvmcs(v, VMCS_GUEST_IA32_EFER, val)?;
                    if val & EFER_NXE != 0 {
                        unsafe {
                            hv_vcpu_invalidate_tlb(v);
                        }
                    }
                } else {
                    out_val = rvmcs(v, VMCS_GUEST_IA32_EFER)?;
                }
            }
            0x0000_0277 => {
                // PAT
                if !is_write {
                    out_val = 0x0007_0406_0007_0406;
                }
            }
            0x0000_01a0 => {
                // IA32_MISC_ENABLE
                if is_write {
                    self.msr_misc_enable = val;
                } else {
                    out_val = self.msr_misc_enable;
                }
            }
            0x0000_02ff => {
                // MTRRdefType
                if is_write {
                    self.mtrr_deftype = val;
                } else {
                    out_val = self.mtrr_deftype;
                }
            }
            0x0000_00fe => {
                out_val = 0x508; // MTRRcap
            }
            0x0000_0200..=0x0000_020f => {
                let idx = ((index - 0x200) / 2) as usize;
                let which = (index & 1) as usize;
                if is_write {
                    self.mtrr_var[idx][which] = val;
                } else {
                    out_val = self.mtrr_var[idx][which];
                }
            }
            0x0000_0250..=0x0000_0258 => {
                let idx = (index - 0x250) as usize;
                if is_write {
                    self.mtrr_fixed[idx] = val;
                } else {
                    out_val = self.mtrr_fixed[idx];
                }
            }
            0x0000_0174 => {
                // SYSENTER_CS: native MSR (not intercepted normally).
                out_val = 0;
            }
            0xc000_0100 => {
                // FS_BASE
                if is_write {
                    wvmcs(v, VMCS_GUEST_FS_BASE, val)?;
                } else {
                    out_val = rvmcs(v, VMCS_GUEST_FS_BASE)?;
                }
            }
            0xc000_0101 => {
                // GS_BASE
                if is_write {
                    wvmcs(v, VMCS_GUEST_GS_BASE, val)?;
                } else {
                    out_val = rvmcs(v, VMCS_GUEST_GS_BASE)?;
                }
            }
            // MSRs we normally run native; fall back to hv_vcpu_read/write_msr if the host refused
            // to enable them natively.
            0xc000_0081 | 0xc000_0082 | 0xc000_0083 | 0xc000_0084 | 0xc000_0102 | 0xc000_0103
            | 0x0000_0174 | 0x0000_0175 | 0x0000_0176 => {
                if is_write {
                    let _ = unsafe { hv_vcpu_write_msr(v, index, val) };
                } else {
                    let mut tmp = 0u64;
                    if unsafe { hv_vcpu_read_msr(v, index, &mut tmp) } == HV_SUCCESS {
                        out_val = tmp;
                    }
                }
            }
            _ => {
                // Unknown MSR: reads return 0; writes are ignored.
            }
        }
        if !is_write {
            wreg(v, HV_X86_RAX, (out_val as u32) as u64)?;
            wreg(v, HV_X86_RDX, ((out_val >> 32) as u32) as u64)?;
        }
        let rip = rreg(v, HV_X86_RIP)?;
        let len = rvmcs(v, VMCS_RO_VMEXIT_INSTR_LEN).unwrap_or(0);
        wreg(v, HV_X86_RIP, rip.wrapping_add(len))?;
        Ok(())
    }

    /// Decode an EPT-violation MMIO access into a neutral read/write.
    fn handle_mmio(&mut self, gpa: u64, qual: u64) -> Result<Option<Exit<'_>>, HvError> {
        // APIC page: service from the userspace LAPIC model.
        let apic_base = self.apic_base & !0xFFF;
        if gpa >= apic_base && gpa < apic_base + 0x1000 {
            return self.handle_apic_mmio(gpa);
        }
        let v = self.hvf()?;
        let rip = rreg(v, HV_X86_RIP)?;
        let mut insn = [0u8; 16];
        let n = self.fetch_instruction_bytes(rip, &mut insn);
        let Some(dec) = mmio_decode::decode(&insn[..n]) else {
            tracing::warn!(
                gpa = format!("{:#x}", gpa),
                rip = format!("{:#x}", rip),
                bytes = format!("{:02x?}", &insn[..n]),
                "HVF: unsupported MMIO instruction"
            );
            return Ok(None);
        };
        let is_write = qual & EPT_WRITE != 0;
        // For a write fault the instruction must be a store form; for a read fault a load form.
        let _ = is_write;
        let addr = gpa;
        match dec.kind {
            MmioKind::Read { reg, size } => {
                self.pending_rip = Some(rip.wrapping_add(dec.len as u64));
                let n = (size as usize).min(8);
                self.mmio_buf.clear();
                self.mmio_buf.resize(n, 0);
                self.pending_read = PendingRead::Gpr {
                    reg,
                    size,
                    data: Vec::new(),
                    src: 2,
                    zx: size == 4 || size == 8,
                    sx: false,
                    dst_size: size,
                };
                Ok(Some(Exit::Io(IoAccess::MmioRead {
                    addr,
                    data: &mut self.mmio_buf[..n],
                })))
            }
            MmioKind::ReadZx { reg, size, dst } => {
                self.pending_rip = Some(rip.wrapping_add(dec.len as u64));
                let n = (size as usize).min(8);
                self.mmio_buf.clear();
                self.mmio_buf.resize(n, 0);
                self.pending_read = PendingRead::Gpr {
                    reg,
                    size,
                    data: Vec::new(),
                    src: 2,
                    zx: true,
                    sx: false,
                    dst_size: dst,
                };
                Ok(Some(Exit::Io(IoAccess::MmioRead {
                    addr,
                    data: &mut self.mmio_buf[..n],
                })))
            }
            MmioKind::ReadSx { reg, size, dst } => {
                self.pending_rip = Some(rip.wrapping_add(dec.len as u64));
                let n = (size as usize).min(8);
                self.mmio_buf.clear();
                self.mmio_buf.resize(n, 0);
                self.pending_read = PendingRead::Gpr {
                    reg,
                    size,
                    data: Vec::new(),
                    src: 2,
                    zx: false,
                    sx: true,
                    dst_size: dst,
                };
                Ok(Some(Exit::Io(IoAccess::MmioRead {
                    addr,
                    data: &mut self.mmio_buf[..n],
                })))
            }
            MmioKind::Write { reg, size, imm } => {
                self.pending_rip = Some(rip.wrapping_add(dec.len as u64));
                let n = (size as usize).min(8);
                let mut bytes = [0u8; 8];
                match imm {
                    Some(val) => {
                        for k in 0..n {
                            bytes[k] = ((val as u64) >> (8 * k)) as u8;
                        }
                    }
                    None => {
                        let regval = rreg(v, GPRS[reg as usize & 15])?;
                        bytes.copy_from_slice(&regval.to_le_bytes());
                    }
                }
                self.io_buf[..n].copy_from_slice(&bytes[..n]);
                Ok(Some(Exit::Io(IoAccess::MmioWrite {
                    addr,
                    data: &self.io_buf[..n],
                })))
            }
            MmioKind::Movs { size } => {
                // REP MOVS: one element per exit.
                let n = (size as usize).min(8);
                let rsi = rreg(v, HV_X86_RSI)?;
                let rdi = rreg(v, HV_X86_RDI)?;
                let rcx = rreg(v, HV_X86_RCX)?;
                let ds = rvmcs(v, VMCS_GUEST_DS_BASE)?;
                let es = rvmcs(v, VMCS_GUEST_ES_BASE)?;
                let src_gpa = self.gva_to_gpa(ds.wrapping_add(rsi));
                let dst_gpa = self.gva_to_gpa(es.wrapping_add(rdi));
                let src_is_mmio = src_gpa == Some(gpa) || (qual & EPT_WRITE == 0);
                if src_is_mmio {
                    // read from MMIO at gpa, then store to ES:RDI (dst_gpa) on commit
                    self.pending_rip = Some(rip); // keep RIP; advance when RCX reaches 0
                    let mut regs = vec![(HV_X86_RSI, rsi.wrapping_add(size as u64)), (HV_X86_RDI, rdi.wrapping_add(size as u64)), (HV_X86_RCX, rcx.wrapping_sub(1))];
                    if rcx == 1 {
                        regs.push((HV_X86_RIP, rip.wrapping_add(dec.len as u64)));
                    }
                    // Store target must be guest RAM; do the store immediately after the read by
                    // reusing the pending_read path is complex, so record it as an MMIO-like write?
                    // Simpler: if destination is RAM, remember and store after commit.
                    let n = (size as usize).min(8);
                    self.pending_movs_dst = dst_gpa;
                    self.pending_movs_len = n;
                    self.pending_regs.extend(regs);
                    self.mmio_buf.clear();
                    self.mmio_buf.resize(n, 0);
                    self.pending_read = PendingRead::None;
                    Ok(Some(Exit::Io(IoAccess::MmioRead {
                        addr,
                        data: &mut self.mmio_buf[..n],
                    })))
                } else {
                    // write from RAM source to MMIO at gpa
                    let mut data = [0u8; 8];
                    if let Some(sp) = src_gpa.and_then(|g| self.gpa_to_hva(g, n)) {
                        unsafe {
                            std::ptr::copy_nonoverlapping(sp, data.as_mut_ptr(), n);
                        }
                    }
                    self.io_buf[..n].copy_from_slice(&data[..n]);
                    self.pending_rip = Some(rip);
                    self.pending_regs.push((HV_X86_RSI, rsi.wrapping_add(size as u64)));
                    self.pending_regs.push((HV_X86_RDI, rdi.wrapping_add(size as u64)));
                    self.pending_regs.push((HV_X86_RCX, rcx.wrapping_sub(1)));
                    if rcx == 1 {
                        self.pending_regs.push((HV_X86_RIP, rip.wrapping_add(dec.len as u64)));
                    }
                    Ok(Some(Exit::Io(IoAccess::MmioWrite {
                        addr,
                        data: &self.io_buf[..n],
                    })))
                }
            }
            MmioKind::Alu {
                op,
                size,
                lhs_mem,
                lhs_reg,
                rhs,
                dst,
                is_test,
            } => {
                self.pending_rip = Some(rip.wrapping_add(dec.len as u64));
                let n = (size as usize).min(8);
                self.last_mmio_addr = addr;
                self.mmio_buf.clear();
                self.mmio_buf.resize(n, 0);
                self.pending_read = PendingRead::Alu {
                    op,
                    size,
                    lhs_mem,
                    lhs_reg,
                    rhs,
                    dst,
                    is_test,
                };
                Ok(Some(Exit::Io(IoAccess::MmioRead {
                    addr,
                    data: &mut self.mmio_buf[..n],
                })))
            }
        }
    }

    fn handle_apic_mmio(&mut self, gpa: u64) -> Result<Option<Exit<'_>>, HvError> {
        let v = self.hvf()?;
        let rip = rreg(v, HV_X86_RIP)?;
        let mut insn = [0u8; 16];
        let n = self.fetch_instruction_bytes(rip, &mut insn);
        let Some(dec) = mmio_decode::decode(&insn[..n]) else {
            return Ok(None);
        };
        let off = (gpa - (self.apic_base & !0xFFF)) as u32;
        let now = self.now_ns();
        match dec.kind {
            MmioKind::Read { reg, size } | MmioKind::ReadZx { reg, size, .. } => {
                let val = self.lapic.lock().unwrap_or_else(|e| e.into_inner()).read(off, now);
                self.pending_rip = Some(rip.wrapping_add(dec.len as u64));
                let n = size as usize;
                let bytes = val.to_le_bytes();
                self.mmio_buf.clear();
                self.mmio_buf.extend_from_slice(&bytes[..n.min(4)]);
                self.pending_read = PendingRead::Gpr {
                    reg,
                    size,
                    data: Vec::new(),
                    src: 2,
                    zx: true,
                    sx: false,
                    dst_size: size,
                };
                Ok(Some(Exit::Io(IoAccess::MmioRead {
                    addr: gpa,
                    data: &mut self.mmio_buf[..n.min(4)],
                })))
            }
            MmioKind::Write { reg, size, imm } => {
                let val: u32 = match imm {
                    Some(x) => x as u32,
                    None => rreg(v, GPRS[reg as usize & 15])? as u32,
                };
                let ipi = self.lapic.lock().unwrap_or_else(|e| e.into_inner()).write(off, val, now);
                self.pending_rip = Some(rip.wrapping_add(dec.len as u64));
                if let Some(ipi) = ipi {
                    self.deliver_ipi(ipi);
                }
                let _ = size;
                // Return a harmless write exit (devices ignore the APIC range; the model already
                // applied it). Yield so the loop can check for pending interrupts.
                Ok(Some(Exit::Yield))
            }
            MmioKind::Alu { .. } => {
                // Read-modify-write on the APIC page (rare; e.g. `orl $.., APIC_REG`).
                let val = self.lapic.lock().unwrap_or_else(|e| e.into_inner()).read(off, now);
                let n = match dec.kind {
                    MmioKind::Alu { size, .. } => (size as usize).min(4),
                    _ => 4,
                };
                let bytes = val.to_le_bytes();
                self.mmio_buf.clear();
                self.mmio_buf.extend_from_slice(&bytes[..n]);
                // For simplicity treat as read into mmio_buf and leave the write-back to the ALU
                // pending path (pending_rmw triggers an MmioWrite exit to the APIC address).
                if let MmioKind::Alu { op, size, lhs_mem, lhs_reg, rhs, dst, is_test } = dec.kind {
                    self.last_mmio_addr = gpa;
                    self.pending_read = PendingRead::Alu { op, size, lhs_mem, lhs_reg, rhs, dst, is_test };
                    self.pending_rip = Some(rip.wrapping_add(dec.len as u64));
                }
                Ok(Some(Exit::Io(IoAccess::MmioRead {
                    addr: gpa,
                    data: &mut self.mmio_buf[..n],
                })))
            }
            _ => Ok(None),
        }
    }

    fn deliver_ipi(&mut self, ipi: Ipi) {
        let lv = self.shared.lapics.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let vcpus = self.shared.vcpus.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let targets: Vec<u32> = lv
            .iter()
            .enumerate()
            .filter_map(|(id, l)| {
                let g = l.lock().unwrap_or_else(|e| e.into_inner());
                let hit = match ipi.shorthand {
                    1 => g.id == self.id as u8,
                    2 => true,
                    3 => g.id != self.id as u8,
                    _ => g.id == ipi.dest,
                };
                if hit {
                    Some(id as u32)
                } else {
                    None
                }
            })
            .collect();
        match ipi.delivery {
            0 | 1 => {
                // Fixed / lowest priority: inject into the target LAPIC IRR.
                for t in &targets {
                    if let Some(l) = lv.get(*t as usize) {
                        let mut g = l.lock().unwrap_or_else(|e| e.into_inner());
                        g.set_irr(ipi.vector, false);
                    }
                    self.kick_vcpu(*t);
                }
            }
            4 => {
                // NMI
                for t in &targets {
                    if let Some(l) = lv.get(*t as usize) {
                        l.lock().unwrap_or_else(|e| e.into_inner()).nmi_pending = true;
                    }
                    self.kick_vcpu(*t);
                }
            }
            5 => {
                // INIT (level asserted only; deassert ignored)
                if ipi.level {
                    for t in &targets {
                        if let Some(l) = lv.get(*t as usize) {
                            let mut g = l.lock().unwrap_or_else(|e| e.into_inner());
                            g.boot_state = BootState::WaitForSipi;
                            g.start_eip = 0;
                        }
                        self.shared
                            .boot_events
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .push((*t, BootEvent::Init));
                        self.kick_vcpu(*t);
                    }
                }
            }
            6 => {
                // STARTUP IPI: vector << 12
                let eip = (ipi.vector as u64) << 12;
                for t in &targets {
                    if let Some(l) = lv.get(*t as usize) {
                        let mut g = l.lock().unwrap_or_else(|e| e.into_inner());
                        g.boot_state = BootState::Running;
                        g.start_eip = eip;
                    }
                    self.shared
                        .boot_events
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .push((*t, BootEvent::Sipi(eip)));
                    self.kick_vcpu(*t);
                }
            }
            _ => {}
        }
        let _ = vcpus;
    }

    fn kick_vcpu(&self, id: u32) {
        let list = self.shared.vcpus.lock().unwrap_or_else(|e| e.into_inner()).clone();
        for (vid, raw, _) in list {
            if vid == id {
                let mut arr = [raw; 1];
                unsafe {
                    hv_vcpu_interrupt(arr.as_mut_ptr(), 1);
                }
            }
        }
    }

    /// Check for and deliver a pending interrupt to the guest via VM-entry interruption info.
    fn inject_pending(&mut self) -> Result<bool, HvError> {
        let v = self.hvf()?;
        // NMI first.
        {
            let mut lapic = self.lapic.lock().unwrap_or_else(|e| e.into_inner());
            if lapic.nmi_pending {
                lapic.nmi_pending = false;
                drop(lapic);
                let info = VMCS_INTR_VALID | VMCS_INTR_T_NMI | 2;
                wvmcs(v, VMCS_CTRL_VMENTRY_INTR_INFO, info as u64)?;
                return Ok(true);
            }
        }
        let mut lapic = self.lapic.lock().unwrap_or_else(|e| e.into_inner());
        let now = self.now_ns();
        lapic.advance_timer(now);
        // The VMCS entry-interruption-info field is cleared by VM exit, so writing it here injects
        // once. Skip while a STI/MOVSS interrupt shadow is active (the event would otherwise be
        // lost/undelivered). Only inject when the guest has interrupts enabled (RFLAGS.IF); with
        // IF=0 enable interrupt-window exiting so the exit fires as soon as the guest does STI.
        let interruptibility = rvmcs(v, VMCS_GUEST_INTERRUPTIBILITY).unwrap_or(0);
        if interruptibility & 3 != 0 {
            return Ok(false);
        }
        // Do not inject over a pending exception already staged in the entry info field.
        if rvmcs(v, VMCS_CTRL_VMENTRY_INTR_INFO).unwrap_or(0) & VMCS_INTR_VALID as u64 != 0 {
            return Ok(false);
        }
        let pending = lapic.pending_vector();
        let rflags = rreg(v, HV_X86_RFLAGS)?;
        let if_set = rflags & (1 << 9) != 0;
        let proc = rvmcs(v, VMCS_CTRL_CPU_BASED)?;
        if pending.is_some() && !if_set {
            if proc & CPU_BASED_IRQ_WND == 0 {
                wvmcs(v, VMCS_CTRL_CPU_BASED, proc | CPU_BASED_IRQ_WND)?;
            }
            return Ok(false);
        }
        if proc & CPU_BASED_IRQ_WND != 0 {
            wvmcs(v, VMCS_CTRL_CPU_BASED, proc & !CPU_BASED_IRQ_WND)?;
        }
        if let Some(vec) = pending {
            lapic.accept_interrupt(vec);
            drop(lapic);
            let info = (VMCS_INTR_VALID | VMCS_INTR_T_HWINTR | vec as u32) as u64;
            wvmcs(v, VMCS_CTRL_VMENTRY_INTR_INFO, info)?;
            return Ok(true);
        }
        Ok(false)
    }

    fn handle_ept_violation(&mut self, gpa: u64, qual: u64) -> Result<Option<Exit<'_>>, HvError> {
        if qual & EPT_INST_FETCH != 0 && (qual & (EPT_READ | EPT_WRITE)) == 0 {
            return Ok(None);
        }
        self.handle_mmio(gpa, qual)
    }

    fn handle_io(&mut self) -> Result<Exit<'_>, HvError> {
        let v = self.hvf()?;
        let qual = rvmcs(v, VMCS_RO_EXIT_QUALIFICATION)?;
        let is_in = qual & 8 != 0;
        let size = ((qual & 7) + 1) as usize;
        let string = qual & 16 != 0;
        let port = (qual >> 16) as u16;
        let rip = rreg(v, HV_X86_RIP)?;
        let len = rvmcs(v, VMCS_RO_VMEXIT_INSTR_LEN).unwrap_or(1);
        if string {
            // REP INS/OUTS: emulate one element per exit.
            let rsi = rreg(v, HV_X86_RSI)?;
            let rdi = rreg(v, HV_X86_RDI)?;
            let rcx = rreg(v, HV_X86_RCX)?;
            if rcx == 0 {
                wreg(v, HV_X86_RIP, rip.wrapping_add(len))?;
                return Ok(Exit::Yield);
            }
            if is_in {
                let es = rvmcs(v, VMCS_GUEST_ES_BASE)?;
                let dst = self.gva_to_gpa(es.wrapping_add(rdi));
                self.pending_rip = Some(rip);
                self.pending_regs.push((HV_X86_RDI, rdi.wrapping_add(size as u64)));
                self.pending_regs.push((HV_X86_RCX, rcx.wrapping_sub(1)));
                if rcx == 1 {
                    self.pending_regs.push((HV_X86_RIP, rip.wrapping_add(len)));
                }
                self.pending_string_dst = dst;
                self.pending_string_in = true;
                let n = size.min(self.io_buf.len());
                self.io_buf[..n].fill(0);
                self.pending_read = PendingRead::None;
                self.pending_string_len = n;
                self.last_exit_is_io_read = true;
                Ok(Exit::Io(IoAccess::PioIn { port, data: &mut self.io_buf[..n] }))
            } else {
                let ds = rvmcs(v, VMCS_GUEST_DS_BASE)?;
                let src = self.gva_to_gpa(ds.wrapping_add(rsi));
                let mut data = [0u8; 8];
                if let Some(p) = src.and_then(|g| self.gpa_to_hva(g, size)) {
                    unsafe {
                        std::ptr::copy_nonoverlapping(p, data.as_mut_ptr(), size);
                    }
                }
                self.io_buf[..size].copy_from_slice(&data[..size]);
                self.pending_rip = Some(rip);
                self.pending_regs.push((HV_X86_RSI, rsi.wrapping_add(size as u64)));
                self.pending_regs.push((HV_X86_RDI, rdi.wrapping_add(size as u64)));
                self.pending_regs.push((HV_X86_RCX, rcx.wrapping_sub(1)));
                if rcx == 1 {
                    self.pending_regs.push((HV_X86_RIP, rip.wrapping_add(len)));
                }
                Ok(Exit::Io(IoAccess::PioOut { port, data: &self.io_buf[..size] }))
            }
        } else {
            self.pending_rip = Some(rip.wrapping_add(len));
            if is_in {
                let n = size.min(self.io_buf.len());
                self.io_buf[..n].fill(0);
                self.pending_read = PendingRead::Gpr {
                    reg: 0,
                    size: size as u8,
                    data: Vec::new(),
                    src: 1,
                    zx: size == 4,
                    sx: false,
                    dst_size: size as u8,
                };
                self.last_exit_is_io_read = true;
                Ok(Exit::Io(IoAccess::PioIn { port, data: &mut self.io_buf[..n] }))
            } else {
                let rax = rreg(v, HV_X86_RAX)?;
                let bytes = rax.to_le_bytes();
                self.io_buf[..size].copy_from_slice(&bytes[..size]);
                Ok(Exit::Io(IoAccess::PioOut { port, data: &self.io_buf[..size] }))
            }
        }
    }

    fn handle_cr_access(&mut self) -> Result<(), HvError> {
        let v = self.hvf()?;
        let qual = rvmcs(v, VMCS_RO_EXIT_QUALIFICATION)?;
        let cr = (qual & 15) as u32;
        let reg = ((qual >> 8) & 15) as u8;
        let access_type = qual & 3;
        let is_write = access_type == 0; // 0 = MOV to CR, 1 = MOV from CR, 2 = CLTS, 3 = LMSW
        let is_cr8 = (qual & (1 << 4)) != 0;
        let cr = if is_cr8 { 8 } else { cr };
        let rip = rreg(v, HV_X86_RIP)?;
        let len = rvmcs(v, VMCS_RO_VMEXIT_INSTR_LEN).unwrap_or(0);
        match cr {
            2 => {
                if is_write {
                    self.cr2 = rreg(v, GPRS[reg as usize & 15])?;
                } else {
                    wreg(v, GPRS[reg as usize & 15], self.cr2)?;
                }
            }
            0 => {
                if access_type == 2 {
                    // CLTS: clear CR0.TS (bit 3)
                    let cur = rvmcs(v, VMCS_CTRL_CR0_SHADOW).unwrap_or(rvmcs(v, VMCS_GUEST_CR0)?);
                    self.set_cr0(cur & !(1 << 3))?;
                } else if is_write {
                    let val = rreg(v, GPRS[reg as usize & 15])?;
                    self.set_cr0(val)?;
                } else {
                    let val = rvmcs(v, VMCS_CTRL_CR0_SHADOW).unwrap_or(rvmcs(v, VMCS_GUEST_CR0)?);
                    wreg(v, GPRS[reg as usize & 15], val)?;
                }
            }
            3 => {
                if is_write {
                    let val = rreg(v, GPRS[reg as usize & 15])?;
                    wvmcs(v, VMCS_GUEST_CR3, val)?;
                    unsafe {
                        hv_vcpu_invalidate_tlb(v);
                    }
                } else {
                    let val = rvmcs(v, VMCS_GUEST_CR3)?;
                    wreg(v, GPRS[reg as usize & 15], val)?;
                }
            }
            4 => {
                if is_write {
                    let val = rreg(v, GPRS[reg as usize & 15])?;
                    self.set_cr4(val)?;
                } else {
                    let val = rvmcs(v, VMCS_CTRL_CR4_SHADOW).unwrap_or(rvmcs(v, VMCS_GUEST_CR4)?);
                    wreg(v, GPRS[reg as usize & 15], val)?;
                }
            }
            8 => {
                // CR8: TPR in bits 3:0
                if is_write {
                    let val = rreg(v, GPRS[reg as usize & 15])?;
                    self.lapic
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .write(0x80, ((val & 0xf) << 4) as u32, self.now_ns());
                } else {
                    let tpr = self.lapic.lock().unwrap_or_else(|e| e.into_inner()).read(0x80, self.now_ns());
                    wreg(v, GPRS[reg as usize & 15], (tpr >> 4) as u64)?;
                }
            }
            _ => {}
        }
        wreg(v, HV_X86_RIP, rip.wrapping_add(len))?;
        Ok(())
    }

    fn set_cr0(&mut self, cr0: u64) -> Result<(), HvError> {
        let v = self.hvf()?;
        let old_cr0 = rvmcs(v, VMCS_GUEST_CR0)?;
        let efer = rvmcs(v, VMCS_GUEST_IA32_EFER)?;
        let cr4 = rvmcs(v, VMCS_GUEST_CR4)?;
        let mask = CR0_PG | (1 << 30) | (1 << 29) | CR0_NE | CR0_ET;
        // PDPTEs for PAE without long mode
        if (cr0 & CR0_PG) != 0 && (cr4 & CR4_PAE) != 0 && (efer & EFER_LME) == 0 {
            let cr3 = rvmcs(v, VMCS_GUEST_CR3)? & !0x1f;
            for i in 0..4u64 {
                let mut b = [0u8; 8];
                if let Some(p) = self.gpa_to_hva(cr3 + i * 8, 8) {
                    unsafe {
                        std::ptr::copy_nonoverlapping(p, b.as_mut_ptr(), 8);
                    }
                }
                wvmcs(v, VMCS_GUEST_PDPTE0 + (i as u32) * 2, u64::from_le_bytes(b))?;
            }
        }
        wvmcs(v, VMCS_CTRL_CR0_MASK, mask)?;
        wvmcs(v, VMCS_CTRL_CR0_SHADOW, cr0)?;
        let mut entry = rvmcs(v, VMCS_CTRL_VMENTRY_CONTROLS)?;
        if efer & EFER_LME != 0 {
            if (old_cr0 ^ cr0) & CR0_PG != 0 {
                if cr0 & CR0_PG != 0 {
                    // enter long mode
                    wvmcs(v, VMCS_GUEST_IA32_EFER, efer | EFER_LMA)?;
                    entry |= VMENTRY_IA32E;
                    wvmcs(v, VMCS_CTRL_VMENTRY_CONTROLS, entry)?;
                    let tr_ar = rvmcs(v, VMCS_GUEST_TR_AR)?;
                    if tr_ar & 0xf != 0xb {
                        wvmcs(v, VMCS_GUEST_TR_AR, (tr_ar & !0xf) | 0xb)?;
                    }
                } else {
                    // exit long mode
                    entry &= !VMENTRY_IA32E;
                    wvmcs(v, VMCS_CTRL_VMENTRY_CONTROLS, entry)?;
                    wvmcs(v, VMCS_GUEST_IA32_EFER, efer & !EFER_LMA)?;
                }
            }
        } else {
            entry &= !VMENTRY_IA32E;
            wvmcs(v, VMCS_CTRL_VMENTRY_CONTROLS, entry)?;
        }
        let filtered = cr0 & !(mask & !CR0_PG);
        wvmcs(v, VMCS_GUEST_CR0, filtered | CR0_NE | CR0_ET)?;
        unsafe {
            hv_vcpu_invalidate_tlb(v);
        }
        Ok(())
    }

    fn set_cr4(&mut self, cr4: u64) -> Result<(), HvError> {
        let v = self.hvf()?;
        // Keep VMXE set in the guest CR4 (we are running under VMX); mask it out of the shadow.
        let guest_cr4 = cr4 | (1 << 13);
        wvmcs(v, VMCS_GUEST_CR4, guest_cr4)?;
        wvmcs(v, VMCS_CTRL_CR4_SHADOW, cr4)?;
        wvmcs(v, VMCS_CTRL_CR4_MASK, 1 << 13)?;
        unsafe {
            hv_vcpu_invalidate_tlb(v);
        }
        Ok(())
    }

    fn reset_to_vector_inner(&mut self) -> Result<(), HvError> {
        if self.vcpu.lock().unwrap_or_else(|e| e.into_inner()).is_none() {
            return Ok(());
        }
        let seg0 = Segment {
            type_: 0x3,
            present: 1,
            s: 1,
            ..Segment::default()
        };
        let cs = Segment {
            base: 0xFFFF_0000,
            limit: 0xFFFF,
            selector: 0xF000,
            type_: 0xb,
            present: 1,
            s: 1,
            ..Segment::default()
        };
        let mut s = Sregs::default();
        s.cs = cs;
        s.ds = seg0;
        s.es = seg0;
        s.fs = seg0;
        s.gs = seg0;
        s.ss = seg0;
        s.tr = Segment {
            type_: 0xb,
            present: 1,
            s: 1,
            ..Segment::default()
        };
        s.ldt = seg0;
        s.idt.limit = 0xFFFF;
        self.set_sregs(&s)?;
        let mut r = self.get_regs().unwrap_or_default();
        r.rip = 0xFFF0;
        r.rflags = 0x2;
        self.set_regs(&r)?;
        self.apic_base = APIC_DEFAULT_BASE | 0x800 | if self.is_bsp { 0x100 } else { 0 };
        self.halted = false;
        self.wait_for_sipi = !self.is_bsp;
        Ok(())
    }

    fn maybe_warm_reset(&mut self) {
        let Some(ctl) = self.ctl.clone() else { return };
        if self.is_bsp {
            if !ctl.take_reset() {
                return;
            }
            match self.reset_to_vector_inner() {
                Ok(()) => tracing::info!("system reset: HVF vCPU -> firmware reset vector (0xFFFFFFF0)"),
                Err(e) => tracing::warn!(err = %e, "HVF warm reset failed"),
            }
            ctl.device_reset_pending.store(true, Ordering::SeqCst);
            self.reset_gen_seen = ctl.reset_gen.load(Ordering::SeqCst);
            return;
        }
        let gen = ctl.reset_gen.load(Ordering::SeqCst);
        if gen != self.reset_gen_seen {
            self.reset_gen_seen = gen;
            let _ = self.reset_to_vector_inner();
        }
    }

    fn apply_boot_events(&mut self) -> Result<(), HvError> {
        let events: Vec<BootEvent> = {
            let mut q = self.shared.boot_events.lock().unwrap_or_else(|e| e.into_inner());
            let mut mine = Vec::new();
            q.retain(|(id, ev)| {
                if *id == self.id {
                    mine.push(*ev);
                    false
                } else {
                    true
                }
            });
            mine
        };
        for ev in events {
            match ev {
                BootEvent::Init => {
                    self.reset_to_vector_inner()?;
                    self.wait_for_sipi = true;
                }
                BootEvent::Sipi(eip) => {
                    // SIPI starts the AP in real mode at CS:IP = (vector<<8):0000, i.e. linear
                    // vector<<12. The AP's reset state has CS.base = 0xFFFF0000, so update CS too.
                    self.wait_for_sipi = false;
                    let v = self.ensure()?;
                    let vector = (eip >> 12) as u16 & 0xff;
                    wvmcs(v, VMCS_GUEST_CS_BASE, eip)?;
                    wvmcs(v, VMCS_GUEST_CS_SEL, (vector << 8) as u64)?;
                    wvmcs(v, VMCS_GUEST_CS_LIMIT, 0xffff)?;
                    let ar = 0x9b; // present, 16-bit code, accessed
                    wvmcs(v, VMCS_GUEST_CS_AR, ar)?;
                    let mut r = self.get_regs().unwrap_or_default();
                    r.rip = 0;
                    r.rflags = 0x2;
                    self.set_regs(&r)?;
                    // Reset CR0/EFER to real mode (INIT already did; be explicit).
                    self.set_cr4(0)?;
                    self.set_cr0(0x6000_0010)?;
                    wvmcs(v, VMCS_GUEST_IA32_EFER, 0)?;
                }
            }
        }
        Ok(())
    }

    fn stop_requested(&self) -> bool {
        match &self.ctl {
            Some(c) => {
                c.shutdown.load(Ordering::SeqCst) || c.vm_stop.load(Ordering::SeqCst)
            }
            None => false,
        }
    }

    fn step(&mut self) -> Result<Option<Exit<'_>>, HvError> {
        let v = self.hvf()?;
        self.apply_pending()?;
        self.apply_boot_events()?;
        self.last_exit_is_io_read = false;
        if let Some((addr, bytes, n)) = self.pending_rmw.take() {
            let apic_base = self.apic_base & !0xFFF;
            if addr >= apic_base && addr < apic_base + 0x1000 {
                // APIC read-modify-write write-back: apply to the userspace LAPIC directly.
                let mut val: u32 = 0;
                for k in 0..n.min(4) {
                    val |= (bytes[k] as u32) << (8 * k);
                }
                let off = (addr - apic_base) as u32;
                let ipi = self
                    .lapic
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .write(off, val, self.now_ns());
                if let Some(ipi) = ipi {
                    self.deliver_ipi(ipi);
                }
                return Ok(None);
            }
            self.io_buf[..n].copy_from_slice(&bytes[..n]);
            return Ok(Some(Exit::Io(IoAccess::MmioWrite {
                addr,
                data: &self.io_buf[..n],
            })));
        }
        loop {
            // Park while halted or waiting for SIPI: poll for interrupts/boot events with a short
            // sleep so the host timer thread's APIC timer and IPIs wake us.
            if self.stop_requested() {
                return Ok(Some(Exit::Shutdown));
            }
            if self.wait_for_sipi {
                let has = self
                    .shared
                    .boot_events
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .iter()
                    .any(|(id, _)| *id == self.id);
                if !has {
                    std::thread::sleep(std::time::Duration::from_millis(1));
                    continue;
                }
                self.apply_boot_events()?;
            }
            if self.halted {
                // Un-halt when a deliverable interrupt is pending AND the guest has interrupts
                // enabled (RFLAGS.IF) — HLT with IF=0 keeps the CPU halted until an NMI. An interrupt
                // arriving while IF=0 stays pending in the IRR.
                let if_set = rreg(v, HV_X86_RFLAGS)? & (1 << 9) != 0;
                let pending = {
                    let mut l = self.lapic.lock().unwrap_or_else(|e| e.into_inner());
                    let now = self.now_ns();
                    l.advance_timer(now);
                    l.pending_vector().is_some() || l.nmi_pending
                };
                let boot = self
                    .shared
                    .boot_events
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .iter()
                    .any(|(id, _)| *id == self.id);
                if boot || (pending && if_set) {
                    self.halted = false;
                } else {
                    std::thread::sleep(std::time::Duration::from_millis(1));
                    continue;
                }
            }
            // Stage a pending interrupt into the VM-entry interruption-info field (or NMI).
            let _ = self.inject_pending()?;
            // Bound each VM-entry slice to ~5 ms so the vCPU thread returns to userspace regularly
            // (checking stop requests, device events, and avoiding a kernel-wedged thread on exit).
            let deadline = host_deadline_after_ns(5_000_000);
            // If the mach-timebase conversion failed we cannot compute a deadline at all: run
            // blocking (hv_vcpu_run) instead of hv_vcpu_run_until(HV_DEADLINE_FOREVER) so the
            // preemption-timer VMCS setup is not required and kicks still wake the vCPU.
            let mut r = if deadline == HV_DEADLINE_FOREVER {
                unsafe { hv_vcpu_run(v) }
            } else {
                unsafe { hv_vcpu_run_until(v, deadline) }
            };
            if r != HV_SUCCESS && deadline != HV_DEADLINE_FOREVER {
                // A finite deadline was still rejected even though PIN_BASED_VMX_PREEMPTION_TIMER
                // is now enabled (e.g. a host where the preemption timer is unavailable). Fall
                // back to the plain blocking hv_vcpu_run (qemu's hvf backend does the same when
                // the deadline is unsupported). Returning Exit::Yield here would re-enter
                // immediately and spin at 100% CPU forever without ever exiting; the vCPU can
                // still be kicked out by hv_vcpu_interrupt (device MSI / timer thread) and stop
                // requests are checked on every exit. Log once so the CI log is not flooded.
                static WARNED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
                if !WARNED.swap(true, Ordering::Relaxed) {
                    tracing::warn!(
                        ret = format!("{:#x}", r as u32),
                        "hv_vcpu_run_until(finite deadline) rejected; falling back to hv_vcpu_run"
                    );
                }
                r = unsafe { hv_vcpu_run(v) };
            }
            if r != HV_SUCCESS {
                let status = {
                    let mut st: u32 = 0;
                    // hv_vcpu_vmx_status is optional; ignore if unavailable.
                    let _ = st;
                    0u32
                };
                let _ = status;
                tracing::warn!(
                    ret = format!("{:#x}", r as u32),
                    rip = format!("{:#x}", rreg(v, HV_X86_RIP).unwrap_or(0)),
                    "hv_vcpu_run_until failed"
                );
                return Err(hv_err("hv_vcpu_run_until", r));
            }
            let reason_raw = rvmcs(v, VMCS_RO_EXIT_REASON)?;
            let reason = (reason_raw & 0xffff) as u32;
            self.last_rip = rreg(v, HV_X86_RIP)?;
            self.last_rflags = rreg(v, HV_X86_RFLAGS)?;
            self.last_cr3 = rvmcs(v, VMCS_GUEST_CR3)?;
            if crate::envcfg::flag("EHYP_HVF_TRACE") {
                use std::sync::atomic::AtomicU32;
                static N: AtomicU32 = AtomicU32::new(0);
                let n = N.fetch_add(1, Ordering::Relaxed);
                if n < 4000 {
                    eprintln!(
                        "[hvf-exit] n={n} vcpu={} reason={reason} rip={:#x} rflags={:#x} cr3={:#x}",
                        self.id, self.last_rip, self.last_rflags, self.last_cr3
                    );
                }
            }
            match reason {
                EXIT_CPUID => {
                    if crate::envcfg::flag("EHYP_HVF_TRACE") {
                        eprintln!("[hvf-cpuid] vcpu={} leaf={:#x} sub={:#x} rip={:#x}", self.id, rreg(v, HV_X86_RAX)?, rreg(v, HV_X86_RCX)?, self.last_rip);
                    }
                    self.handle_cpuid()?;
                    continue;
                }
                EXIT_RDMSR | EXIT_WRMSR => {
                    if crate::envcfg::flag("EHYP_HVF_TRACE") {
                        eprintln!("[hvf-msr] vcpu={} wr={} idx={:#x} val={:#x} rip={:#x}", self.id, reason == EXIT_WRMSR, rreg(v, HV_X86_RCX)?, ((rreg(v, HV_X86_RDX)? & 0xffff_ffff) << 32) | (rreg(v, HV_X86_RAX)? & 0xffff_ffff), self.last_rip);
                    }
                    self.handle_msr()?;
                    continue;
                }
                EXIT_HLT => {
                    if crate::envcfg::flag("EHYP_HVF_TRACE") {
                        eprintln!("[hvf-hlt] vcpu={} rip={:#x} rflags={:#x}", self.id, self.last_rip, self.last_rflags);
                    }
                    let len = rvmcs(v, VMCS_RO_VMEXIT_INSTR_LEN).unwrap_or(1);
                    wreg(v, HV_X86_RIP, self.last_rip.wrapping_add(len))?;
                    // If an interrupt is already deliverable, do not park: re-enter immediately so
                    // the staged interrupt is delivered.
                    let if_set = rreg(v, HV_X86_RFLAGS)? & (1 << 9) != 0;
                    let deliverable = {
                        let mut l = self.lapic.lock().unwrap_or_else(|e| e.into_inner());
                        let now = self.now_ns();
                        l.advance_timer(now);
                        (l.pending_vector().is_some() && if_set) || l.nmi_pending
                    };
                    if deliverable {
                        continue;
                    }
                    // If an interrupt is pending but IF=0, arm interrupt-window exiting so we
                    // re-enter as soon as the guest does STI.
                    let pending_now = self.lapic.lock().unwrap_or_else(|e| e.into_inner()).pending_vector().is_some();
                    if pending_now {
                        let proc = rvmcs(v, VMCS_CTRL_CPU_BASED)?;
                        if proc & CPU_BASED_IRQ_WND == 0 {
                            wvmcs(v, VMCS_CTRL_CPU_BASED, proc | CPU_BASED_IRQ_WND)?;
                        }
                    }
                    self.halted = true;
                    continue;
                }
                EXIT_EPT_VIOLATION => {
                    let gpa = rvmcs(v, VMCS_GUEST_PHYSICAL_ADDRESS)?;
                    let qual = rvmcs(v, VMCS_RO_EXIT_QUALIFICATION)?;
                    if crate::envcfg::flag("EHYP_HVF_TRACE") {
                        use std::sync::atomic::AtomicU32;
                        static N: AtomicU32 = AtomicU32::new(0);
                        if N.fetch_add(1, Ordering::Relaxed) < 400 {
                            eprintln!("[hvf-ept] vcpu={} gpa={:#x} qual={:#x} rip={:#x}", self.id, gpa, qual, self.last_rip);
                        }
                    }
                    // Decide whether this is a decoded MMIO access or an unassigned address first, so
                    // the borrowed exit into self's scratch buffers is the last self borrow.
                    let mut insn = [0u8; 16];
                    let rip = rreg(v, HV_X86_RIP)?;
                    let ab = self.apic_base & !0xFFF;
                    let in_apic = gpa >= ab && gpa < ab + 0x1000;
                    let n = if in_apic { 0 } else { self.fetch_instruction_bytes(rip, &mut insn) };
                    let decoded = if in_apic {
                        true
                    } else {
                        mmio_decode::decode(&insn[..n]).is_some()
                    };
                    if decoded {
                        return self.handle_ept_violation(gpa, qual);
                    }
                    // Unassigned MMIO: return all-ones on reads / ignore writes so the guest keeps
                    // going (qemu's unassigned-MMIO behaviour).
                    if let Some(dec) = mmio_decode::decode(&insn[..n]) {
                        match dec.kind {
                            MmioKind::Read { reg, size }
                            | MmioKind::ReadZx { reg, size, .. }
                            | MmioKind::ReadSx { reg, size, .. } => {
                                self.pending_rip = Some(rip.wrapping_add(dec.len as u64));
                                let n = (size as usize).min(8);
                                let data = vec![0xffu8; n];
                                self.write_gpr_partial(reg, &data, size, size == 4 || size == 8)?;
                                continue;
                            }
                            _ => {
                                self.pending_rip = Some(rip.wrapping_add(dec.len as u64));
                                continue;
                            }
                        }
                    }
                    tracing::warn!(gpa = format!("{:#x}", gpa), "HVF: unhandled EPT violation");
                    return Ok(Some(Exit::InternalError("hvf: unhandled EPT violation")));
                }
                EXIT_IO_INSTRUCTION => {
                    if crate::envcfg::flag("EHYP_HVF_TRACE") {
                        let qual = rvmcs(v, VMCS_RO_EXIT_QUALIFICATION)?;
                        eprintln!("[hvf-io] vcpu={} port={:#x} qual={:#x} rip={:#x}", self.id, (qual >> 16) & 0xffff, qual, self.last_rip);
                    }
                    let ex = self.handle_io()?;
                    return Ok(Some(ex));
                }
                EXIT_CR_ACCESS => {
                    if crate::envcfg::flag("EHYP_HVF_TRACE") {
                        let qual = rvmcs(v, VMCS_RO_EXIT_QUALIFICATION)?;
                        eprintln!("[hvf-cr] vcpu={} qual={:#x} rip={:#x}", self.id, qual, self.last_rip);
                    }
                    self.handle_cr_access()?;
                    continue;
                }
                EXIT_INTR_WINDOW => {
                    let proc = rvmcs(v, VMCS_CTRL_CPU_BASED)?;
                    if proc & CPU_BASED_IRQ_WND != 0 {
                        wvmcs(v, VMCS_CTRL_CPU_BASED, proc & !CPU_BASED_IRQ_WND)?;
                    }
                    continue;
                }
                EXIT_NMI_WINDOW | EXIT_EXT_INTR | EXIT_VMX_PREEMPT => {
                    return Ok(Some(Exit::Yield));
                }
                EXIT_RDPMC => {
                    wreg(v, HV_X86_RAX, 0)?;
                    wreg(v, HV_X86_RDX, 0)?;
                    let len = rvmcs(v, VMCS_RO_VMEXIT_INSTR_LEN).unwrap_or(0);
                    wreg(v, HV_X86_RIP, self.last_rip.wrapping_add(len))?;
                    continue;
                }
                EXIT_RDTSC => {
                    let tsc = host_rdtsc();
                    wreg(v, HV_X86_RAX, (tsc as u32) as u64)?;
                    wreg(v, HV_X86_RDX, ((tsc >> 32) as u32) as u64)?;
                    let len = rvmcs(v, VMCS_RO_VMEXIT_INSTR_LEN).unwrap_or(0);
                    wreg(v, HV_X86_RIP, self.last_rip.wrapping_add(len))?;
                    continue;
                }
                EXIT_XSETBV => {
                    let eax = rreg(v, HV_X86_RAX)? as u32;
                    let ecx = rreg(v, HV_X86_RCX)? as u32;
                    let edx = rreg(v, HV_X86_RDX)? as u32;
                    if ecx == 0 {
                        self.xcr0 = ((edx as u64) << 32) | eax as u64;
                        wreg(v, HV_X86_XCR0, self.xcr0 | 1)?;
                    }
                    let len = rvmcs(v, VMCS_RO_VMEXIT_INSTR_LEN).unwrap_or(0);
                    wreg(v, HV_X86_RIP, self.last_rip.wrapping_add(len))?;
                    continue;
                }
                EXIT_VMCALL => {
                    // No hypercalls: return -KVM_ENOSYS (1000) in RAX.
                    let len = rvmcs(v, VMCS_RO_VMEXIT_INSTR_LEN).unwrap_or(0);
                    wreg(v, HV_X86_RIP, self.last_rip.wrapping_add(len))?;
                    wreg(v, HV_X86_RAX, (-1000i64) as u64)?;
                    continue;
                }
                EXIT_MWAIT => {
                    // MWAIT (0F 01 C9) has no VM-exit instruction length; advance past it and park
                    // like HLT until an interrupt is pending.
                    wreg(v, HV_X86_RIP, self.last_rip.wrapping_add(3))?;
                    self.halted = true;
                    continue;
                }
                EXIT_MONITOR => {
                    // MONITOR (0F 01 C8): NOP in this VMM.
                    wreg(v, HV_X86_RIP, self.last_rip.wrapping_add(3))?;
                    continue;
                }
                EXIT_INVLPG | EXIT_WBINVD | EXIT_PAUSE => {
                    let len = rvmcs(v, VMCS_RO_VMEXIT_INSTR_LEN).unwrap_or(0);
                    wreg(v, HV_X86_RIP, self.last_rip.wrapping_add(len))?;
                    continue;
                }
                EXIT_APIC_ACCESS => {
                    let qual = rvmcs(v, VMCS_RO_EXIT_QUALIFICATION)?;
                    let off = (qual & 0xfff) as u32;
                    let _ = off;
                    let len = rvmcs(v, VMCS_RO_VMEXIT_INSTR_LEN).unwrap_or(0);
                    wreg(v, HV_X86_RIP, self.last_rip.wrapping_add(len))?;
                    continue;
                }
                EXIT_TRIPLE_FAULT | EXIT_EPT_MISCONFIG | EXIT_EXCEPTION_NMI => {
                    return Ok(Some(Exit::Shutdown));
                }
                EXIT_INIT | EXIT_SIPI => {
                    // INIT/SIPI delivered by hardware (should not happen with our LAPIC); ignore.
                    continue;
                }
                _ => {
                    tracing::debug!(reason, rip = format!("{:#x}", self.last_rip), "HVF: unhandled exit");
                    return Ok(Some(Exit::Other(reason)));
                }
            }
        }
    }
}

fn pvclock_mul_shift(tsc_khz: u32) -> (u32, i8) {
    let khz = tsc_khz.max(1) as u128;
    let mut shift: i8 = 0;
    loop {
        let exp = 32i32 - shift as i32;
        if exp < 0 || exp > 63 {
            return (u32::MAX, 0);
        }
        let mul = (1_000_000u128 << (exp as u32)) / khz;
        if mul <= u32::MAX as u128 {
            return (mul as u32, shift);
        }
        if shift <= -32 {
            return (u32::MAX, 0);
        }
        shift -= 1;
    }
}

impl Drop for HvfVcpu {
    fn drop(&mut self) {
        if let Some(v) = self.vcpu.lock().unwrap_or_else(|e| e.into_inner()).take() {
            if !self.owns_handle {
                return;
            }
            {
                let mut list = self.shared.vcpus.lock().unwrap_or_else(|e| e.into_inner());
                list.retain(|(id, raw, _)| !(*id == self.id && *raw == v));
            }
            // SAFETY: the vCPU handle is owned by this thread (created lazily in run/ensure_created).
            unsafe {
                hv_vcpu_destroy(v);
            }
        }
    }
}

impl Vcpu for HvfVcpu {
    fn run(&mut self) -> Result<Exit<'_>, HvError> {
        self.ensure_created()?;
        self.maybe_warm_reset();
        match self.step()? {
            Some(ex) => Ok(ex),
            None => Ok(Exit::Yield),
        }
    }

    fn run_owned(&mut self) -> Result<OwnedExit, HvError> {
        self.ensure_created()?;
        self.maybe_warm_reset();
        let ex = self.step()?;
        Ok(match ex {
            Some(ex) => OwnedExit::from_exit(&ex),
            None => OwnedExit::Yield,
        })
    }

    fn commit_read(&mut self, data: &[u8]) {
        // The borrowed path writes directly into io_buf/mmio_buf; for the owned path copy into the
        // scratch buffer (apply_pending stores it into the guest on the next entry).
        if !self.last_exit_is_io_read {
            return;
        }
        if self.pending_read_is_mmio() || self.pending_movs_dst.is_some() {
            let n = data.len().min(self.mmio_buf.len());
            self.mmio_buf[..n].copy_from_slice(&data[..n]);
        } else {
            let n = data.len().min(self.io_buf.len());
            self.io_buf[..n].copy_from_slice(&data[..n]);
        }
    }

    fn debug_snapshot(&self) -> Option<VcpuDebug> {
        let v = (*self.vcpu.lock().unwrap_or_else(|e| e.into_inner()))?;
        Some(VcpuDebug {
            rip: self.last_rip,
            rsp: rreg(v, HV_X86_RSP).unwrap_or(0),
            cr3: self.last_cr3,
            rflags: self.last_rflags,
            cr2: self.cr2,
        })
    }

    fn inject_interrupt(&mut self, vector: u8) {
        self.lapic
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .set_irr(vector, false);
    }

    fn state_handle(&self) -> Option<Box<dyn VcpuState + Send>> {
        // A second handle to the SAME HVF vCPU for snapshots / the gdb stub. Hypervisor.framework
        // requires hv_vcpu_* on the owning thread; the snapshot/gdb code calls this handle from the
        // vCPU's own thread while it is parked outside run, which satisfies that rule. The clone
        // does not own the handle (Drop must not destroy it).
        let raw = (*self.vcpu.lock().unwrap_or_else(|e| e.into_inner()))?;
        let mut h = HvfVcpu::new(self.id, self.shared.clone(), self.lapic.clone());
        *h.vcpu.lock().unwrap_or_else(|e| e.into_inner()) = Some(raw);
        h.owns_handle = false;
        h.owner_thread = self.owner_thread;
        h.apic_base = self.apic_base;
        h.cpuid = self.cpuid.clone();
        h.tsc_khz = self.tsc_khz;
        h.is_bsp = self.is_bsp;
        h.halted = self.halted;
        h.wait_for_sipi = self.wait_for_sipi;
        Some(Box::new(h))
    }

    fn reset_to_vector(&mut self) -> Result<(), HvError> {
        self.reset_to_vector_inner()
    }

    fn set_control(&mut self, ctl: &Arc<crate::control::VmContext>) {
        self.ctl = Some(ctl.clone());
        self.reset_gen_seen = ctl.reset_gen.load(Ordering::SeqCst);
        let shared = self.shared.clone();
        let _ = ctl.kick_cb.set(Arc::new(move || {
            let list = shared.vcpus.lock().unwrap_or_else(|e| e.into_inner()).clone();
            let mut arr: Vec<HvVcpu> = list.iter().map(|(_, raw, _)| *raw).collect();
            if !arr.is_empty() {
                unsafe {
                    hv_vcpu_interrupt(arr.as_mut_ptr(), arr.len() as u32);
                }
            }
        }));
    }
}

impl VcpuState for HvfVcpu {
    fn as_x86(&mut self) -> Option<&mut dyn crate::hv::X86VcpuState> {
        Some(self)
    }
}

impl HvfVcpu {
    fn pending_read_is_mmio(&self) -> bool {
        matches!(self.pending_read, PendingRead::Gpr { src: 2, .. } | PendingRead::Alu { .. })
    }
}

impl X86VcpuState for HvfVcpu {
    fn get_regs(&mut self) -> Result<Regs, HvError> {
        let v = self.ensure()?;
        Ok(Regs {
            rax: rreg(v, HV_X86_RAX)?,
            rbx: rreg(v, HV_X86_RBX)?,
            rcx: rreg(v, HV_X86_RCX)?,
            rdx: rreg(v, HV_X86_RDX)?,
            rsi: rreg(v, HV_X86_RSI)?,
            rdi: rreg(v, HV_X86_RDI)?,
            rsp: rreg(v, HV_X86_RSP)?,
            rbp: rreg(v, HV_X86_RBP)?,
            r8: rreg(v, HV_X86_R8)?,
            r9: rreg(v, HV_X86_R9)?,
            r10: rreg(v, HV_X86_R10)?,
            r11: rreg(v, HV_X86_R11)?,
            r12: rreg(v, HV_X86_R12)?,
            r13: rreg(v, HV_X86_R13)?,
            r14: rreg(v, HV_X86_R14)?,
            r15: rreg(v, HV_X86_R15)?,
            rip: rreg(v, HV_X86_RIP)?,
            rflags: rreg(v, HV_X86_RFLAGS)?,
        })
    }

    fn set_regs(&mut self, r: &Regs) -> Result<(), HvError> {
        let v = self.ensure()?;
        for (reg, val) in [
            (HV_X86_RAX, r.rax),
            (HV_X86_RBX, r.rbx),
            (HV_X86_RCX, r.rcx),
            (HV_X86_RDX, r.rdx),
            (HV_X86_RSI, r.rsi),
            (HV_X86_RDI, r.rdi),
            (HV_X86_RSP, r.rsp),
            (HV_X86_RBP, r.rbp),
            (HV_X86_R8, r.r8),
            (HV_X86_R9, r.r9),
            (HV_X86_R10, r.r10),
            (HV_X86_R11, r.r11),
            (HV_X86_R12, r.r12),
            (HV_X86_R13, r.r13),
            (HV_X86_R14, r.r14),
            (HV_X86_R15, r.r15),
            (HV_X86_RIP, r.rip),
            (HV_X86_RFLAGS, r.rflags),
        ] {
            wreg(v, reg, val)?;
        }
        Ok(())
    }

    fn get_sregs(&mut self) -> Result<Sregs, HvError> {
        let v = self.ensure()?;
        let seg = |base_f: u32, limit_f: u32, ar_f: u32, sel_f: u32| -> Result<Segment, HvError> {
            let ar = rvmcs(v, ar_f)?;
            let base = rvmcs(v, base_f)?;
            let limit = rvmcs(v, limit_f)? as u32;
            let selector = rvmcs(v, sel_f)? as u16;
            Ok(Segment {
                base,
                limit,
                selector,
                type_: (ar & 0xf) as u8,
                s: ((ar >> 4) & 1) as u8,
                dpl: ((ar >> 5) & 3) as u8,
                present: ((ar >> 7) & 1) as u8,
                avl: ((ar >> 12) & 1) as u8,
                l: ((ar >> 13) & 1) as u8,
                db: ((ar >> 14) & 1) as u8,
                g: ((ar >> 15) & 1) as u8,
                unusable: if ar & (1 << 16) != 0 { 1 } else { 0 },
                padding: 0,
            })
        };
        let tab = |base_f: u32, limit_f: u32| -> Result<Dtable, HvError> {
            Ok(Dtable {
                base: rvmcs(v, base_f)?,
                limit: rvmcs(v, limit_f)? as u16,
                padding: [0; 3],
            })
        };
        Ok(Sregs {
            cs: seg(VMCS_GUEST_CS_BASE, VMCS_GUEST_CS_LIMIT, VMCS_GUEST_CS_AR, VMCS_GUEST_CS_SEL)?,
            ds: seg(VMCS_GUEST_DS_BASE, VMCS_GUEST_DS_LIMIT, VMCS_GUEST_DS_AR, VMCS_GUEST_DS_SEL)?,
            es: seg(VMCS_GUEST_ES_BASE, VMCS_GUEST_ES_LIMIT, VMCS_GUEST_ES_AR, VMCS_GUEST_ES_SEL)?,
            fs: seg(VMCS_GUEST_FS_BASE, VMCS_GUEST_FS_LIMIT, VMCS_GUEST_FS_AR, VMCS_GUEST_FS_SEL)?,
            gs: seg(VMCS_GUEST_GS_BASE, VMCS_GUEST_GS_LIMIT, VMCS_GUEST_GS_AR, VMCS_GUEST_GS_SEL)?,
            ss: seg(VMCS_GUEST_SS_BASE, VMCS_GUEST_SS_LIMIT, VMCS_GUEST_SS_AR, VMCS_GUEST_SS_SEL)?,
            tr: seg(VMCS_GUEST_TR_BASE, VMCS_GUEST_TR_LIMIT, VMCS_GUEST_TR_AR, VMCS_GUEST_TR_SEL)?,
            ldt: seg(VMCS_GUEST_LDTR_BASE, VMCS_GUEST_LDTR_LIMIT, VMCS_GUEST_LDTR_AR, VMCS_GUEST_LDTR_SEL)?,
            gdt: tab(VMCS_GUEST_GDTR_BASE, VMCS_GUEST_GDTR_LIMIT)?,
            idt: tab(VMCS_GUEST_IDTR_BASE, VMCS_GUEST_IDTR_LIMIT)?,
            cr0: rvmcs(v, VMCS_CTRL_CR0_SHADOW).unwrap_or(rvmcs(v, VMCS_GUEST_CR0)?),
            cr2: self.cr2,
            cr3: rvmcs(v, VMCS_GUEST_CR3)?,
            cr4: rvmcs(v, VMCS_CTRL_CR4_SHADOW).unwrap_or(rvmcs(v, VMCS_GUEST_CR4)?),
            cr8: 0,
            efer: rvmcs(v, VMCS_GUEST_IA32_EFER)?,
            apic_base: self.apic_base,
            interrupt_bitmap: [0; 4],
        })
    }

    fn set_sregs(&mut self, s: &Sregs) -> Result<(), HvError> {
        let v = self.ensure()?;
        let wr_seg = |base_f: u32, limit_f: u32, ar_f: u32, sel_f: u32, seg: &Segment| -> Result<(), HvError> {
            let mut ar: u64 = 0;
            if seg.unusable != 0 && seg.present == 0 {
                ar = 1 << 16; // unusable
            } else {
                ar |= (seg.type_ as u64) & 0xf;
                ar |= ((seg.s as u64) & 1) << 4;
                ar |= ((seg.dpl as u64) & 3) << 5;
                ar |= ((seg.present as u64) & 1) << 7;
                ar |= ((seg.avl as u64) & 1) << 12;
                ar |= ((seg.l as u64) & 1) << 13;
                ar |= ((seg.db as u64) & 1) << 14;
                ar |= ((seg.g as u64) & 1) << 15;
            }
            wvmcs(v, base_f, seg.base)?;
            wvmcs(v, limit_f, seg.limit as u64)?;
            wvmcs(v, ar_f, ar)?;
            wvmcs(v, sel_f, seg.selector as u64)?;
            Ok(())
        };
        wr_seg(VMCS_GUEST_CS_BASE, VMCS_GUEST_CS_LIMIT, VMCS_GUEST_CS_AR, VMCS_GUEST_CS_SEL, &s.cs)?;
        wr_seg(VMCS_GUEST_DS_BASE, VMCS_GUEST_DS_LIMIT, VMCS_GUEST_DS_AR, VMCS_GUEST_DS_SEL, &s.ds)?;
        wr_seg(VMCS_GUEST_ES_BASE, VMCS_GUEST_ES_LIMIT, VMCS_GUEST_ES_AR, VMCS_GUEST_ES_SEL, &s.es)?;
        wr_seg(VMCS_GUEST_FS_BASE, VMCS_GUEST_FS_LIMIT, VMCS_GUEST_FS_AR, VMCS_GUEST_FS_SEL, &s.fs)?;
        wr_seg(VMCS_GUEST_GS_BASE, VMCS_GUEST_GS_LIMIT, VMCS_GUEST_GS_AR, VMCS_GUEST_GS_SEL, &s.gs)?;
        wr_seg(VMCS_GUEST_SS_BASE, VMCS_GUEST_SS_LIMIT, VMCS_GUEST_SS_AR, VMCS_GUEST_SS_SEL, &s.ss)?;
        wr_seg(VMCS_GUEST_TR_BASE, VMCS_GUEST_TR_LIMIT, VMCS_GUEST_TR_AR, VMCS_GUEST_TR_SEL, &s.tr)?;
        wr_seg(VMCS_GUEST_LDTR_BASE, VMCS_GUEST_LDTR_LIMIT, VMCS_GUEST_LDTR_AR, VMCS_GUEST_LDTR_SEL, &s.ldt)?;
        wvmcs(v, VMCS_GUEST_GDTR_BASE, s.gdt.base)?;
        wvmcs(v, VMCS_GUEST_GDTR_LIMIT, s.gdt.limit as u64)?;
        wvmcs(v, VMCS_GUEST_IDTR_BASE, s.idt.base)?;
        wvmcs(v, VMCS_GUEST_IDTR_LIMIT, s.idt.limit as u64)?;
        wvmcs(v, VMCS_GUEST_CR3, s.cr3)?;
        wvmcs(v, VMCS_GUEST_IA32_EFER, s.efer)?;
        // Entry controls: IA32E when EFER.LME (and LMA) is set.
        let mut entry = rvmcs(v, VMCS_CTRL_VMENTRY_CONTROLS)?;
        if s.efer & EFER_LMA != 0 {
            entry |= VMENTRY_IA32E;
        } else {
            entry &= !VMENTRY_IA32E;
        }
        wvmcs(v, VMCS_CTRL_VMENTRY_CONTROLS, entry)?;
        // CR0/CR4 with the VMX-required bits filtered (qemu's macvm_set_cr0/cr4).
        self.set_cr4(s.cr4)?;
        let mut cr0 = s.cr0;
        // Write shadow/mask and guest CR0 directly (set_cr0 would re-enter long mode logic that is
        // already encoded in s.efer/entry controls).
        let mask = CR0_PG | (1 << 30) | (1 << 29) | CR0_NE | CR0_ET;
        wvmcs(v, VMCS_CTRL_CR0_MASK, mask)?;
        wvmcs(v, VMCS_CTRL_CR0_SHADOW, cr0)?;
        cr0 &= !(mask & !CR0_PG);
        wvmcs(v, VMCS_GUEST_CR0, cr0 | CR0_NE | CR0_ET)?;
        // PDPTEs when PAE paging without long mode.
        if (s.cr0 & CR0_PG) != 0 && (s.cr4 & CR4_PAE) != 0 && (s.efer & EFER_LME) == 0 {
            let cr3 = s.cr3 & !0x1f;
            for i in 0..4u64 {
                let mut b = [0u8; 8];
                if let Some(p) = self.gpa_to_hva(cr3 + i * 8, 8) {
                    unsafe {
                        std::ptr::copy_nonoverlapping(p, b.as_mut_ptr(), 8);
                    }
                }
                wvmcs(v, VMCS_GUEST_PDPTE0 + (i as u32) * 2, u64::from_le_bytes(b))?;
            }
        }
        if s.apic_base != 0 {
            self.apic_base = (s.apic_base & !(1 << 8)) | (self.apic_base & (1 << 8));
            let base = self.apic_base & !0xFFF;
            unsafe {
                hv_vmx_vcpu_set_apic_address(v, base);
            }
        }
        unsafe {
            hv_vcpu_invalidate_tlb(v);
        }
        Ok(())
    }

    fn get_fpu(&mut self) -> Result<Fpu, HvError> {
        let v = self.ensure()?;
        let mut buf = [0u8; 4096];
        ok("hv_vcpu_read_fpstate", unsafe {
            hv_vcpu_read_fpstate(v, buf.as_mut_ptr(), buf.len())
        })?;
        let mut f = Fpu::default();
        // Legacy FXSAVE layout in the first 512 bytes: FCW at 0, FSW at 2, FTW at 4, FOP at 6,
        // FIP at 8, FDP at 16, MXCSR at 24, ST0..7 at 32..160, XMM0..15 at 160..416.
        f.fcw = u16::from_le_bytes([buf[0], buf[1]]);
        f.fsw = u16::from_le_bytes([buf[2], buf[3]]);
        f.ftwx = buf[4];
        f.last_opcode = u16::from_le_bytes([buf[6], buf[7]]);
        f.last_ip = u64::from_le_bytes(buf[8..16].try_into().unwrap());
        f.last_dp = u64::from_le_bytes(buf[16..24].try_into().unwrap());
        f.mxcsr = u32::from_le_bytes(buf[24..28].try_into().unwrap());
        for i in 0..8 {
            f.fpr[i][..10].copy_from_slice(&buf[32 + i * 16..32 + i * 16 + 10]);
        }
        for i in 0..16 {
            f.xmm[i].copy_from_slice(&buf[160 + i * 16..160 + i * 16 + 16]);
        }
        Ok(f)
    }

    fn set_fpu(&mut self, f: &Fpu) -> Result<(), HvError> {
        let v = self.ensure()?;
        let mut buf = [0u8; 4096];
        // Read the current state first so the XSAVE header / reserved fields stay valid.
        unsafe {
            hv_vcpu_read_fpstate(v, buf.as_mut_ptr(), buf.len());
        }
        buf[0..2].copy_from_slice(&f.fcw.to_le_bytes());
        buf[2..4].copy_from_slice(&f.fsw.to_le_bytes());
        buf[4] = f.ftwx;
        buf[6..8].copy_from_slice(&f.last_opcode.to_le_bytes());
        buf[8..16].copy_from_slice(&f.last_ip.to_le_bytes());
        buf[16..24].copy_from_slice(&f.last_dp.to_le_bytes());
        buf[24..28].copy_from_slice(&f.mxcsr.to_le_bytes());
        for i in 0..8 {
            buf[32 + i * 16..32 + i * 16 + 10].copy_from_slice(&f.fpr[i][..10]);
        }
        for i in 0..16 {
            buf[160 + i * 16..160 + i * 16 + 16].copy_from_slice(&f.xmm[i]);
        }
        ok("hv_vcpu_write_fpstate", unsafe {
            hv_vcpu_write_fpstate(v, buf.as_ptr(), buf.len())
        })
    }

    fn get_lapic(&mut self) -> Result<LapicState, HvError> {
        Ok(self.lapic.lock().unwrap_or_else(|e| e.into_inner()).to_state())
    }

    fn set_lapic(&mut self, lapic: &LapicState) -> Result<(), HvError> {
        let mut l = Lapic::from_state(lapic, self.is_bsp, self.now_ns());
        l.apic_base = self.apic_base;
        *self.lapic.lock().unwrap_or_else(|e| e.into_inner()) = l;
        Ok(())
    }

    fn get_msrs(&mut self, msrs: &mut Msrs) -> Result<usize, HvError> {
        let mut n = 0usize;
        let v = self.hvf();
        for e in msrs.as_mut_slice().iter_mut() {
            let idx = e.index;
            let val = match idx {
                0x0000_001b => Some(self.apic_base),
                0x0000_0010 => Some(host_rdtsc()),
                0x0000_01a0 => Some(self.msr_misc_enable),
                0x0000_02ff => Some(self.mtrr_deftype),
                0x0000_00fe => Some(0x508),
                0x0000_0277 => Some(0x0007_0406_0007_0406),
                0xc000_0080 => v.as_ref().ok().and_then(|v| rvmcs(*v, VMCS_GUEST_IA32_EFER).ok()),
                0x0000_0174 | 0x0000_0175 | 0x0000_0176 | 0xc000_0081 | 0xc000_0082 | 0xc000_0083
                | 0xc000_0084 | 0xc000_0100 | 0xc000_0101 | 0xc000_0102 | 0xc000_0103 => {
                    let mut out = 0u64;
                    match v.as_ref() {
                        Ok(vv) => {
                            let r = unsafe { hv_vcpu_read_msr(*vv, idx, &mut out) };
                            if r == HV_SUCCESS {
                                Some(out)
                            } else if idx == 0xc000_0100 {
                                rvmcs(*vv, VMCS_GUEST_FS_BASE).ok()
                            } else if idx == 0xc000_0101 {
                                rvmcs(*vv, VMCS_GUEST_GS_BASE).ok()
                            } else {
                                None
                            }
                        }
                        Err(_) => None,
                    }
                }
                _ => None,
            };
            if let Some(val) = val {
                e.data = val;
                n += 1;
            } else {
                e.data = 0;
            }
        }
        Ok(n)
    }

    fn set_msrs(&mut self, msrs: &Msrs) -> Result<(), HvError> {
        let v = self.ensure()?;
        for e in msrs.as_slice() {
            let idx = e.index;
            match idx {
                0x0000_001b => {
                    self.apic_base = (e.data & !(1 << 8)) | (self.apic_base & (1 << 8));
                    let base = self.apic_base & !0xFFF;
                    unsafe {
                        hv_vmx_vcpu_set_apic_address(v, base);
                    }
                }
                0x0000_0010 => {
                    // TSC: program the VMCS TSC offset so the guest sees `e.data` now.
                    let now = host_rdtsc();
                    let _ = wvmcs(v, VMCS_CTRL_TSC_OFFSET, e.data.wrapping_sub(now));
                }
                0x0000_01a0 => self.msr_misc_enable = e.data,
                0x0000_02ff => self.mtrr_deftype = e.data,
                0x0000_0277 => {}
                0xc000_0080 => {
                    wvmcs(v, VMCS_GUEST_IA32_EFER, e.data)?;
                }
                0x0000_0174 | 0x0000_0175 | 0x0000_0176 | 0xc000_0081 | 0xc000_0082 | 0xc000_0083
                | 0xc000_0084 | 0xc000_0100 | 0xc000_0101 | 0xc000_0102 | 0xc000_0103 => {
                    let _ = unsafe { hv_vcpu_write_msr(v, idx, e.data) };
                    if idx == 0xc000_0100 {
                        let _ = wvmcs(v, VMCS_GUEST_FS_BASE, e.data);
                    } else if idx == 0xc000_0101 {
                        let _ = wvmcs(v, VMCS_GUEST_GS_BASE, e.data);
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn get_xsave(&mut self) -> Result<Vec<u8>, HvError> {
        let v = self.ensure()?;
        let mut buf = vec![0u8; 4096];
        ok("hv_vcpu_read_fpstate", unsafe {
            hv_vcpu_read_fpstate(v, buf.as_mut_ptr(), buf.len())
        })?;
        Ok(buf)
    }

    fn set_xsave(&mut self, xsave: &[u8]) -> Result<(), HvError> {
        if xsave.is_empty() {
            return Ok(());
        }
        let v = self.ensure()?;
        let mut buf = xsave.to_vec();
        buf.resize(buf.len().max(4096), 0);
        ok("hv_vcpu_write_fpstate", unsafe {
            hv_vcpu_write_fpstate(v, buf.as_ptr(), buf.len())
        })
    }

    fn get_xcr0(&mut self) -> Result<u64, HvError> {
        let v = self.ensure()?;
        rreg(v, HV_X86_XCR0)
    }

    fn set_xcr0(&mut self, value: u64) -> Result<(), HvError> {
        let v = self.ensure()?;
        self.xcr0 = value;
        wreg(v, HV_X86_XCR0, value)
    }

    fn get_mp_state(&mut self) -> Result<u32, HvError> {
        if self.wait_for_sipi {
            Ok(crate::hv::MP_STATE_UNINITIALIZED)
        } else if self.halted {
            Ok(crate::hv::MP_STATE_HALTED)
        } else {
            Ok(crate::hv::MP_STATE_RUNNABLE)
        }
    }

    fn set_mp_state(&mut self, state: u32) -> Result<(), HvError> {
        match state {
            crate::hv::MP_STATE_HALTED => {
                self.halted = true;
                self.wait_for_sipi = false;
            }
            crate::hv::MP_STATE_UNINITIALIZED => {
                self.wait_for_sipi = true;
                self.halted = false;
            }
            _ => {
                self.halted = false;
                self.wait_for_sipi = false;
            }
        }
        Ok(())
    }

    fn set_cpuid(&mut self, entries: &[CpuidEntry]) -> Result<(), HvError> {
        self.cpuid = entries.to_vec();
        Ok(())
    }

    fn get_tsc_khz(&mut self) -> Result<u32, HvError> {
        Ok(self.tsc_khz)
    }

    fn set_tsc_khz(&mut self, khz: u32) -> Result<(), HvError> {
        if khz > 0 {
            self.tsc_khz = khz;
        }
        Ok(())
    }

    fn reset_debug_regs(&mut self) -> Result<(), HvError> {
        let v = self.ensure()?;
        for reg in [
            HV_X86_DR0,
            HV_X86_DR1,
            HV_X86_DR2,
            HV_X86_DR3,
            HV_X86_DR6,
            HV_X86_DR7,
        ] {
            let _ = wreg(v, reg, 0);
        }
        let _ = wvmcs(v, VMCS_GUEST_DR7, 0);
        Ok(())
    }

    fn reset_vcpu_events(&mut self) -> Result<(), HvError> {
        if let Ok(v) = self.hvf() {
            let _ = wvmcs(v, VMCS_GUEST_INTERRUPTIBILITY, 0);
            let _ = wvmcs(v, VMCS_CTRL_VMENTRY_INTR_INFO, 0);
        }
        Ok(())
    }

}
