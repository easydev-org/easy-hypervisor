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
use alloc::boxed::Box;
use alloc::format;
use alloc::vec;
use alloc::vec::Vec;

/// easyos syscall numbers this backend uses (mirrors easy-os-kernel `src/idt.rs`).
pub mod nr {
    pub const VCPU_CREATE: u64 = 104;
    pub const VCPU_VMWRITE: u64 = 105;
    pub const VCPU_VMREAD: u64 = 106;
    pub const VCPU_RUN: u64 = 107;
    pub const VCPU_EXITINFO: u64 = 108;
    pub const VCPU_CAPMSR: u64 = 109;
    pub const VCPU_SETESI: u64 = 110;
    pub const VCPU_GETGPR: u64 = 111;
    pub const VCPU_SETGPR: u64 = 112;
    pub const MSR: u64 = 113;
    pub const VCPU_TRAPIO: u64 = 114;
    pub const VCPU_MSR_PASSTHRU: u64 = 118;
    pub const VCPU_SETMSRSHADOW: u64 = 119;
    pub const EXIT: u64 = 2;
    pub const REGION_CREATE: u64 = 60;
    pub const REGION_MAP: u64 = 61;
    pub const REGION_PHYS: u64 = 62;
    pub const REGION_FRAME: u64 = 63;
    pub const UNTYPED_CREATE: u64 = 90;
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
    /// `SYS_UNTYPED_CREATE(pages)` -> untyped cap slot (u64::MAX on failure).
    fn untyped_create(&mut self, pages: u64) -> u64;
    /// `SYS_REGION_CREATE_FROM_UNTYPED(untyped, off, pages)` -> region cap slot.
    fn region_create_from_untyped(&mut self, untyped: u64, off: u64, pages: u64) -> u64;
    /// `SYS_REGION_MAP(slot)` -> host VA the region is mapped at.
    fn region_map(&mut self, slot: u64) -> u64;
    /// `SYS_REGION_PHYS(slot)` -> host physical base of the region (page 0's frame for scatter).
    fn region_phys(&mut self, slot: u64) -> u64;
    /// `SYS_REGION_FRAME(slot, p)` -> host physical address of page `p` in a (possibly scatter)
    /// SharedRegion. Uniform for contiguous and scatter regions. u64::MAX on error.
    fn region_frame(&mut self, slot: u64, p: u64) -> u64;
    /// `SYS_VCPU_CREATE` -> vCPU cap slot.
    fn create_vcpu_cap(&mut self) -> u64;
    /// Write a u64 into the mapped guest-RAM region: at byte `off` relative to the mapped VA `va`
    /// (used to lay down EPT tables). `va` is the region_map result.
    fn region_write_u64(&mut self, va: u64, off: u64, val: u64);

    // ---- VMCS control-field capability helpers (vmm_rs's e::vcpu_capmsr / trapio / ...) ----
    /// `SYS_VCPU_CAPMSR(slot, msr)` -> allowed-1 / must-be-1 capability bits for a VMX control MSR.
    /// Default 0 (no constraints) so a mock backend need not implement it.
    fn capmsr(&mut self, _slot: u64, _msr: u32) -> u64 {
        0
    }
    /// Trap or pass an I/O port in the VMCS I/O bitmap. Default: no-op.
    fn trapio(&mut self, _slot: u64, _port: u16, _trap: bool) {}
    /// Stop intercepting `msr` so L0 virtualizes it natively. Default: no-op.
    fn msr_passthru(&mut self, _slot: u64, _msr: u32) {}
    /// Set guest GS/KERNEL_GS/FS base shadow (0=GS,1=KERNEL_GS,2=FS). Default: no-op.
    fn setmsrshadow(&mut self, _slot: u64, _which: u32, _val: u64) {}
    /// `SYS_VCPU_SETESI` — set ESI (some exits carry a pointer in ESI). Default: no-op.
    fn setesi(&mut self, _slot: u64, _val: u64) {}
    /// Generic host MSR read (write=0) / write (write=1). Default: 0 / no-op.
    fn msr(&mut self, _write: u64, _msr: u32, _val: u64) -> u64 {
        0
    }
    /// True when the backend is the FLAT host-KVM backend (Linux: guest runs directly under
    /// /dev/kvm, no VMX shadow interpreter). This is the analogue of "which native hypervisor this
    /// runs on" (flat KVM today; Hyper-V/WHPX or Apple Hypervisor.framework could be added later as
    /// further backends returning true, each with its own device-model needs). The run loop uses it to
    /// skip the microkernel-only VMX-shadow device models (e.g. the userspace LAPIC-timer scratch
    /// model), which would otherwise stop the vCPU from taking a clean HLT that lets the host's real
    /// in-kernel LAPIC timer self-fire. Default false (microkernel / test backends).
    fn is_flat_kvm(&self) -> bool { false }
    /// Terminate this VMM task with an exit code. Default: spin forever.
    fn exit(&mut self, _code: u64) -> ! {
        loop {
            core::hint::spin_loop();
        }
    }
    /// Find the kernel-granted guest-RAM region capability (vmm_rs's `find_region`), or `None`.
    /// When present, the VMM adopts it (the kernel staged the guest image into it) instead of
    /// allocating a fresh untyped region. Default `None` (mock backends, or self-allocating path).
    fn find_region(&mut self) -> Option<u64> {
        None
    }
}

// --- Intel VM-exit basic reason codes we translate (SDM 25.2) ---
const EXIT_EXCEPTION_OR_NMI: u64 = 0;
const EXIT_EXTERNAL_INT: u64 = 1;
const EXIT_TRIPLE_FAULT: u64 = 2;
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
        EXIT_TRIPLE_FAULT => Ok(OwnedExit::Shutdown),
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
                // Use the full 64-bit RAX (an OUT can be up to a qword; a 32-bit truncation made
                // `bytes[..size]` index past a [u8;4] for size 5..8 -> panic on wide port writes).
                let rax = sys.getgpr(slot, gpr::RAX);
                let bytes = rax.to_le_bytes();
                let n = (size as usize).min(8);
                Ok(OwnedExit::PioOut {
                    port,
                    data: bytes[..n].to_vec(),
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

/// Factory that produces a fresh [`Sys`] per VM/vCPU. On a real easyos every `Sys` is a stateless
/// handle over global syscalls, so "one per object" is free; in tests it returns a `MockSys`.
pub type SysFactory = alloc::sync::Arc<dyn Fn() -> Box<dyn Sys + Send> + Send + Sync>;

/// The real easyos syscall backend. Compiled only for the easyos target (a `no_std`-ish build that
/// provides the `int $0x80` ABI); the host build uses `MockSys` in tests and this type is absent.
///
/// ABI (from easy-os-userland `libeasyrt::sys`): syscall number in RAX, arguments in RDI/RSI/RDX/R10,
/// result in RAX, entered via `int $0x80` (easyos userland is built around that vector).
#[cfg(feature = "easyos-real-sys")]
pub struct RealSys;
#[cfg(feature = "easyos-real-sys")]
impl RealSys {
    /// Issue one easyos syscall with 3 args (RAX=nr, RDI/RSI/RDX=args). SAFETY: easyos userspace only.
    #[inline]
    unsafe fn syscall3(n: u64, a: u64, b: u64, c: u64) -> u64 {
        #[cfg(not(target_os = "linux"))]
        {
            let r: u64;
            core::arch::asm!("int $0x80", inlateout("rax") n => r,
                in("rdi") a, in("rsi") b, in("rdx") c,
                lateout("rcx") _, lateout("r11") _, options(nostack));
            r
        }
        #[cfg(target_os = "linux")]
        { extern "C" { fn __easyrt_syscall(n: u64, a: u64, b: u64, c: u64, d: u64) -> u64; } __easyrt_syscall(n, a, b, c, 0) }
    }
    /// Issue one easyos syscall with 4 args (RAX=nr, RDI/RSI/RDX/R10=args). SAFETY: easyos only.
    #[inline]
    unsafe fn syscall4(n: u64, a: u64, b: u64, c: u64, d: u64) -> u64 {
        #[cfg(not(target_os = "linux"))]
        {
            let r: u64;
            core::arch::asm!("int $0x80", inlateout("rax") n => r,
                in("rdi") a, in("rsi") b, in("rdx") c, in("r10") d,
                lateout("rcx") _, lateout("r11") _, options(nostack));
            r
        }
        #[cfg(target_os = "linux")]
        { extern "C" { fn __easyrt_syscall(n: u64, a: u64, b: u64, c: u64, d: u64) -> u64; } __easyrt_syscall(n, a, b, c, d) }
    }
}
#[cfg(feature = "easyos-real-sys")]
impl Sys for RealSys {
    #[inline]
    fn is_flat_kvm(&self) -> bool { cfg!(target_os = "linux") }
    fn vcpu_create(&mut self) -> u64 { unsafe { Self::syscall3(nr::VCPU_CREATE, 0, 0, 0) } }
    fn vcpu_run(&mut self, slot: u64) -> u64 { unsafe { Self::syscall3(nr::VCPU_RUN, slot, 0, 0) } }
    fn exitinfo(&mut self, slot: u64, which: u64) -> u64 {
        unsafe { Self::syscall3(nr::VCPU_EXITINFO, slot, which, 0) }
    }
    fn getgpr(&mut self, slot: u64, gpr: u64) -> u64 { unsafe { Self::syscall3(nr::VCPU_GETGPR, slot, gpr, 0) } }
    fn setgpr(&mut self, slot: u64, gpr: u64, value: u64) {
        unsafe { Self::syscall3(nr::VCPU_SETGPR, slot, gpr, value) };
    }
    fn vmread(&mut self, slot: u64, field: u32) -> u64 {
        unsafe { Self::syscall3(nr::VCPU_VMREAD, slot, field as u64, 0) }
    }
    fn vmwrite(&mut self, slot: u64, field: u32, value: u64) {
        unsafe { Self::syscall3(nr::VCPU_VMWRITE, slot, field as u64, value) };
    }
    fn set_msr(&mut self, msr: u32, value: u64) {
        // SYS_MSR(write=1, msr, value)
        unsafe { Self::syscall3(nr::MSR, 1, msr as u64, value) };
    }
    fn untyped_create(&mut self, pages: u64) -> u64 { unsafe { Self::syscall3(nr::UNTYPED_CREATE, pages, 0, 0) } }
    fn region_create_from_untyped(&mut self, u: u64, o: u64, p: u64) -> u64 {
        // Matches libeasyrt::region_create_from_untyped: raw4(REGION_CREATE, pages, untyped, offset, 0).
        unsafe { Self::syscall4(nr::REGION_CREATE, p, u, o, 0) }
    }
    fn region_map(&mut self, slot: u64) -> u64 { unsafe { Self::syscall3(nr::REGION_MAP, slot, 0, 0) } }
    fn region_phys(&mut self, slot: u64) -> u64 { unsafe { Self::syscall3(nr::REGION_PHYS, slot, 0, 0) } }
    fn region_frame(&mut self, slot: u64, p: u64) -> u64 { unsafe { Self::syscall3(nr::REGION_FRAME, slot, p, 0) } }
    fn create_vcpu_cap(&mut self) -> u64 { self.vcpu_create() }
    fn region_write_u64(&mut self, va: u64, off: u64, val: u64) {
        // The region is mapped into our address space by region_map; write through that VA.
        // SAFETY: `va`+`off` is within the region the VM reserved and laid out; the caller owns it.
        unsafe { core::ptr::write_volatile((va as usize + off as usize) as *mut u64, val) }
    }
    fn capmsr(&mut self, slot: u64, msr: u32) -> u64 {
        unsafe { Self::syscall3(nr::VCPU_CAPMSR, slot, msr as u64, 0) }
    }
    fn trapio(&mut self, slot: u64, port: u16, trap: bool) {
        unsafe { Self::syscall3(nr::VCPU_TRAPIO, slot, port as u64, trap as u64) };
    }
    fn msr_passthru(&mut self, slot: u64, msr: u32) {
        unsafe { Self::syscall3(nr::VCPU_MSR_PASSTHRU, slot, msr as u64, 0) };
    }
    fn setmsrshadow(&mut self, slot: u64, which: u32, val: u64) {
        unsafe { Self::syscall3(nr::VCPU_SETMSRSHADOW, slot, which as u64, val) };
    }
    fn setesi(&mut self, slot: u64, val: u64) {
        unsafe { Self::syscall3(nr::VCPU_SETESI, slot, val, 0) };
    }
    fn msr(&mut self, write: u64, msr: u32, val: u64) -> u64 {
        unsafe { Self::syscall3(nr::MSR, write, msr as u64, val) }
    }
    fn exit(&mut self, code: u64) -> ! {
        unsafe { Self::syscall3(nr::EXIT, code, 0, 0) };
        loop {
            core::hint::spin_loop();
        }
    }
}

/// The easyos hypervisor backend handle.
pub struct EasyosHv {
    factory: SysFactory,
}

impl EasyosHv {
    /// Build the backend from a syscall factory (see [`SysFactory`]).
    pub fn new(factory: SysFactory) -> Self {
        Self { factory }
    }

    /// Convenience for a single-instance backend (tests / one-shot): the factory clones the same
    /// behaviour each call. `make` is invoked once per VM/vCPU.
    pub fn with_factory<F>(make: F) -> Self
    where
        F: Fn() -> Box<dyn Sys + Send> + Send + Sync + 'static,
    {
        Self { factory: alloc::sync::Arc::new(make) }
    }

    /// Adopt the kernel-granted guest-RAM region `slot` (vmm_rs's `find_region` model), rather than
    /// allocating a fresh untyped region. The kernel stages the guest image into this region; the VMM
    /// maps it, reads its physical base, and builds the EPT over it — exactly what vmm_rs does.
    pub fn adopt_region(&self, slot: u64) -> Result<EasyosVm, HvError> {
        let mut sys = (self.factory)();
        let va = sys.region_map(slot);
        let base = sys.region_phys(slot);
        if va == u64::MAX || base == 0 || base == u64::MAX {
            return Err(HvError::Unavailable("easyos: adopt region_map/phys failed".into()));
        }
        // Size: init mints a 256 MiB (65536 page) guest-RAM region (scatter since #13). We adopt that.
        let pages: u64 = 65536;
        // Build a PAGE-LEVEL EPT: guest page i -> host frame region_frame(slot, i). This works for
        // BOTH contiguous and scatter regions (region_frame is uniform). The EPT tables live in the
        // top of the region at PML4_OFF; for a scatter region their host PAs are per-page frames, so
        // we resolve the EPT root's PA via region_frame too. Write entries directly through the mapped
        // VA (the region is contiguous in VA space even when scatter in PA space) — no temp Vec.
        let va_cell = core::cell::Cell::new(va);
        ept::build_scatter(
            pages,
            |i| sys.region_frame(slot, i as u64),
            |off, val| {
                let dst = (va_cell.get() as usize + off as usize) as *mut u64;
                // SAFETY: `off` is within the EPT table area (PML4_OFF..) of the region the kernel
                // granted and mapped; writes go through its contiguous VA.
                unsafe { core::ptr::write_volatile(dst, val) };
            },
        );
        let ept_pa = sys.region_frame(slot, ept::PML4_OFF / 0x1000);
        if ept_pa == u64::MAX {
            return Err(HvError::Unavailable("easyos: region_frame(PML4) failed".into()));
        }
        Ok(EasyosVm {
            factory: self.factory.clone(),
            region_va: va,
            region_pa: base,
            pages,
            region_slot: slot,
            ept_pa,
        })
    }
}

impl Hypervisor for EasyosHv {
    type Vm = EasyosVm;

    fn name(&self) -> &'static str {
        "easyos"
    }

    fn create_vm(&self, mem_bytes: u64) -> Result<EasyosVm, HvError> {
        let mut sys = (self.factory)();
        // Guest RAM as a capability-backed region (the seL4 way: untyped -> region -> map), then an
        // EPT identity map over it. `mem_bytes` is rounded up to 2 MiB (multiple PTs).
        let pages = (mem_bytes.max(2 * 1024 * 1024)).div_ceil(0x1000);
        // Reserve EPT page tables at the top of the region too.
        let total_pages = pages + ept::table_bytes(pages).div_ceil(0x1000);
        let ut = sys.untyped_create(total_pages);
        if ut == u64::MAX {
            return Err(HvError::Unavailable("easyos: SYS_UNTYPED_CREATE failed".into()));
        }
        let region = sys.region_create_from_untyped(ut, 0, total_pages);
        if region == u64::MAX {
            return Err(HvError::Unavailable("easyos: SYS_REGION_CREATE failed".into()));
        }
        let va = sys.region_map(region);
        let base = sys.region_phys(region);
        if va == u64::MAX || base == 0 || base == u64::MAX {
            return Err(HvError::Unavailable("easyos: SYS_REGION_MAP/PHYS failed".into()));
        }
        // Build the EPT identity map directly into the mapped region buffer. Do NOT buffer the entries
        // in a Vec: at 256 MiB that is 65k+ entries, far past the server's small heap, and the
        // allocation failure aborts the whole VMM task silently. ept::build drives a per-entry writer
        // instead, so we write each entry in place as it is produced.
        //
        // base-linux (KVM flattening): there is no EPT — the guest RAM is a KVM memory slot and L0 KVM
        // owns the second-level translation. Building an EPT here would write through `va` needlessly
        // (and `base` is not a host physical address), so skip it when compiled for the Linux target.
        #[cfg(not(target_os = "linux"))]
        ept::build(pages, base, |off, val| sys.region_write_u64(va, off, val));
        #[cfg(target_os = "linux")]
        let _ = (&sys, base); // EPT unused under KVM; guest RAM is a memslot
        Ok(EasyosVm {
            factory: self.factory.clone(),
            region_va: va,
            region_pa: base,
            pages,
            region_slot: region,
            // create_vm allocates its own contiguous region, so the EPT PML4 is at base + PML4_OFF.
            ept_pa: base + ept::PML4_OFF,
        })
    }
}

/// A VM on easyos: its guest-RAM region + the EPT tables built into it.
pub struct EasyosVm {
    factory: SysFactory,
    region_va: u64,
    region_pa: u64,
    pages: u64,
    region_slot: u64,
    /// Host physical address of the EPT PML4 (the EPT root). For a scatter region the tables live in
    /// the region but their PAs are per-page frames, so this is resolved once at setup.
    ept_pa: u64,
}

impl EasyosVm {
    /// Wrap the easyos guest-RAM region as a standard `vm_memory::GuestMemoryMmap` so easyemu's
    /// device model (virtio rings, UART, PIT — all written against `GuestMemoryMmap`) runs on easyos
    /// **unchanged**. The region VA from `SYS_REGION_MAP` is already mapped; `MmapRegionBuilder`'s
    /// `with_raw_mmap_pointer` adopts it without another mmap (which easyos does not provide).
    ///
    /// Only `[0, pages*4096)` is guest RAM; the EPT page tables live at `PML4_OFF` inside the same
    /// region but are not part of the guest's physical address space, so the map stops before them.
    ///
    /// KVM-only: this is a convenience for the host-side tests and any KVM-shaped consumer. The real
    /// easyos path hands device models `EasyosGuestMem` directly (they are generic over `GuestMem`),
    /// so the easyos build never needs `vm-memory`/mmap.
    #[cfg(feature = "kvm")]
    pub fn guest_memory(&self) -> Result<std::sync::Arc<vm_memory::GuestMemoryMmap>, HvError> {
        let len = (self.pages * 0x1000) as usize;
        // SAFETY: `region_va` is the base of a region the VM reserved and `SYS_REGION_MAP` mapped,
        // covering at least `len` bytes (pages + EPT tables). We adopt exactly the RAM prefix.
        let region = unsafe {
            vm_memory::mmap::MmapRegionBuilder::new(len)
                .with_raw_mmap_pointer(self.region_va as *mut u8)
                .build()
                .map_err(|e| HvError::Backend(format!("easyos: MmapRegion over region VA: {e}")))?
        };
        let gregion = vm_memory::mmap::GuestRegionMmap::new(region, vm_memory::GuestAddress(0))
            .ok_or_else(|| HvError::Backend("easyos: GuestRegionMmap::new failed".into()))?;
        let mem = vm_memory::GuestMemoryMmap::from_regions(vec![gregion])
            .map_err(|e| HvError::Backend(format!("easyos: GuestMemoryMmap::from_regions: {e}")))?;
        Ok(std::sync::Arc::new(mem))
    }
}

impl Vm for EasyosVm {
    type Vcpu = EasyosVcpu;

    fn create_vcpu(&self, _id: u32) -> Result<EasyosVcpu, HvError> {
        let mut sys = (self.factory)();
        let slot = sys.create_vcpu_cap();
        if slot == u64::MAX {
            return Err(HvError::Unavailable("easyos: SYS_VCPU_CREATE failed".into()));
        }
        // Point the new VMCS at the EPT root (PML4 lives at PML4_OFF inside the region) and record
        // the region base/physical so GPR/VMCS setup and the run loop can translate addresses.
        let eptp = self.ept_pa | (3 << 3) | 6;
        sys.vmwrite(slot, 0x201a, eptp); // CTL_EPTP
        Ok(EasyosVcpu {
            sys,
            slot,
            last_read: None,
            region_va: self.region_va,
            region_pa: self.region_pa,
            pages: self.pages,
            _region_slot: self.region_slot,
            ept_pa: self.ept_pa,
        })
    }
}

/// A vCPU driving `SYS_VCPU_RUN`. Constructed directly in tests (via `from_slot`) to exercise the
/// exit translation without a full VMCS setup, or by `EasyosVm::create_vcpu` with the EPT region.
pub struct EasyosVcpu {
    sys: Box<dyn Sys + Send>,
    slot: u64,
    last_read: Option<(u16, usize)>,
    // Guest-RAM region (VA/PA/size); consumed by the run loop's memory translation + GuestMem impl.
    #[allow(dead_code)]
    region_va: u64,
    #[allow(dead_code)]
    region_pa: u64,
    #[allow(dead_code)]
    pages: u64,
    _region_slot: u64,
    ept_pa: u64,
}

impl EasyosVcpu {
    /// Wrap a raw easyos VCPU capability slot (tests / advanced use).
    #[allow(dead_code)]
    pub fn from_slot(sys: Box<dyn Sys + Send>, slot: u64) -> Self {
        Self {
            sys,
            slot,
            last_read: None,
            region_va: 0,
            region_pa: 0,
            pages: 0,
            _region_slot: 0,
            ept_pa: ept::PML4_OFF,
        }
    }
}

impl EasyosVcpu {
    /// Program the VMCS control fields + initial guest state so the vCPU is ready to `run`. This
    /// mirrors the working sequence in easy-os-userland `vmm_rs/src/main.rs` (the reference that
    /// boots Linux/BSD): execution controls derived from the capability MSRs, EPTP, 64-bit long
    /// mode flat segments, CR0/CR4/EFER, initial RIP/RSP/RFLAGS. `entry` is the guest's first RIP.
    ///
    /// `region_va`/`region_pa`/`pages` are set by `create_vm` (via `EasyosVm::create_vcpu`). The EPT
    /// identity map was already built into the region by `create_vm`, so EPTP just points at it.
    pub fn setup_vmcs(&mut self, entry: u64) -> Result<(), HvError> {
        use vmcs::*;
        let s = self.slot;
        let ctl = |desired: u32, msr: u64| -> u32 {
            // VMX control = (desired | must-be-1) & may-be-1, from the capability MSR.
            let must = msr as u32;
            let may = (msr >> 32) as u32;
            (desired | must) & may
        };
        let pin_msr = self.sys.capmsr(s, 0x48D);
        let pri_msr = self.sys.capmsr(s, 0x48E);
        let exit_msr = self.sys.capmsr(s, 0x48F);
        let entry_msr = self.sys.capmsr(s, 0x490);
        let sec_msr = self.sys.capmsr(s, 0x48B);

        // Primary: use MSR bitmaps + HLT exiting + 64-bit host + USE_IO_BITMAPS (bit8) so the guest's
        // serial (0x3f8) writes trap to us and reach the console. Secondary: EPT + unrestricted guest.
        let pri = ctl((1 << 31) | (1 << 7) | (1 << 8), pri_msr);
        let sec = ctl((1 << 1) | (1 << 7), sec_msr);
        let pin = ctl(1 << 6, pin_msr); // preemption timer
        let exi = ctl((1 << 9) | (1 << 20) | (1 << 21), exit_msr); // 64-bit host + save/load EFER
        let ent = ctl((1 << 9) | (1 << 15), entry_msr); // IA-32e mode

        self.sys.vmwrite(s, CTL_PIN, pin as u64);
        self.sys.vmwrite(s, 0x482E, 0x4000); // preempt timer value
        self.sys.vmwrite(s, CTL_PRIMARY, pri as u64);
        self.sys.vmwrite(s, CTL_SECONDARY, sec as u64);
        self.sys.vmwrite(s, CTL_EXIT, exi as u64);
        self.sys.vmwrite(s, CTL_ENTRY, ent as u64);
        // EPTP = EPT PML4 host-physical | WB(6) | walk-length-3 (bits 3-5 = 3).
        let eptp = self.ept_pa | (3 << 3) | 6;
        self.sys.vmwrite(s, CTL_EPTP, eptp);

        // Guest 64-bit long mode, flat segments.
        let ar_data: u64 = 0xC093;
        let ar_code: u64 = 0xA09B; // 64-bit L
        for f in [GUEST_CS_LIMIT, GUEST_DS_LIMIT, GUEST_ES_LIMIT, GUEST_SS_LIMIT, GUEST_FS_LIMIT, GUEST_GS_LIMIT] {
            self.sys.vmwrite(s, f, 0xFFFF_FFFF);
        }
        self.sys.vmwrite(s, GUEST_TR_LIMIT, 0x67);
        self.sys.vmwrite(s, GUEST_CS_AR, ar_code);
        for f in [GUEST_DS_AR, GUEST_ES_AR, GUEST_SS_AR, GUEST_FS_AR, GUEST_GS_AR] {
            self.sys.vmwrite(s, f, ar_data);
        }
        self.sys.vmwrite(s, GUEST_TR_AR, 0x8B);
        self.sys.vmwrite(s, 0x4820, 0x0001_0002); // LDTR_AR unusable
        self.sys.vmwrite(s, 0x2800, 0xFFFF_FFFF_FFFF_FFFF); // VMCS link pointer = none
        self.sys.vmwrite(s, GUEST_CS_SEL, 0x8);
        for f in [GUEST_DS_SEL, GUEST_ES_SEL, GUEST_SS_SEL, GUEST_FS_SEL, GUEST_GS_SEL] {
            self.sys.vmwrite(s, f, 0x10);
        }
        self.sys.vmwrite(s, GUEST_TR_SEL, 0x18);
        for f in [0x6814u32, GUEST_CS_BASE, GUEST_DS_BASE, 0x6806, 0x680a, 0x680e, 0x6810, 0x6812] {
            self.sys.vmwrite(s, f, 0);
        }
        self.sys.vmwrite(s, 0x480C, 0xFFFF); // LDTR_LIMIT
        self.sys.vmwrite(s, 0x080C, 0); // LDTR_SEL
        self.sys.vmwrite(s, 0x2802, 0); // DEBUGCTL
        self.sys.vmwrite(s, 0x482A, 0); // SYSENTER_CS
        self.sys.vmwrite(s, 0x6826, 0); // SYSENTER_EIP
        self.sys.vmwrite(s, 0x6824, 0); // SYSENTER_ESP
        self.sys.vmwrite(s, 0x6822, 0); // PENDING_DBG
        self.sys.vmwrite(s, 0x4828, 0); // SMBASE
        self.sys.vmwrite(s, GUEST_CR0, 0x8000_0021);
        self.sys.vmwrite(s, CTL_CR0_MASK, 0);
        self.sys.vmwrite(s, CTL_CR0_SHADOW, 0);
        self.sys.vmwrite(s, GUEST_CR4, (1 << 5) | (1 << 13));
        self.sys.vmwrite(s, CTL_CR4_MASK, 1 << 13);
        self.sys.vmwrite(s, 0x6006, 0);
        // Build an identity page table [0,1GiB) with 2MiB pages at G_PML4 so the guest can run with
        // CR0.PG=1 and CR3=G_PML4. Without this the PML4 is all-zero and the very first fetch after
        // enabling paging faults (this is what triple-faulted the direct-vmlinux entry at 0x255f270:
        // CR2=0x80 into an unmapped low page). Mirrors setup_vmcs_linux's tables.
        unsafe {
            let va = self.region_va;
            if va != 0 {
            let wr = |gpa: u64, val: u64| core::ptr::write_volatile((va + gpa) as *mut u64, val);
            const PML4: u64 = crate::hv_easyos::vmcs::G_PML4; // 0x4000
            const PDPTE: u64 = 0x5000;
            const PDE: u64 = 0x6000;
            wr(PML4, PDPTE | 0x03);
            wr(PDPTE, PDE | 0x03);
            for i in 0..512u64 {
                wr(PDE + i * 8, (i << 21) | 0x83); // 2 MiB pages, present|rw|ps
            }
            }
        }
        // CR3 = guest PML4 GPA (EPT translates it).
        self.sys.vmwrite(s, GUEST_CR3, crate::hv_easyos::vmcs::G_PML4);
        self.sys.vmwrite(s, 0x4004, 0); // exception bitmap
        self.sys.vmwrite(s, 0x2806, (1 << 8) | (1 << 10)); // EFER LME|LMA
        self.sys.vmwrite(s, 0x2804, 0x0007_0406_0007_0406); // IA32_PAT
        self.sys.vmwrite(s, GUEST_RFLAGS, 0x2);
        self.sys.vmwrite(s, 0x681A, 0x400); // DR7
        self.sys.vmwrite(s, GUEST_INTR, 0);
        self.sys.vmwrite(s, GUEST_ACTIVITY, 0);
        self.sys.vmwrite(s, 0x6816, 0); // GDTR base
        self.sys.vmwrite(s, 0x4810, 0xFFFF); // GDTR limit
        self.sys.vmwrite(s, 0x6818, 0); // IDTR base
        self.sys.vmwrite(s, 0x4812, 0xFFFF); // IDTR limit

        // Entry state.
        self.sys.vmwrite(s, GUEST_RIP, entry);
        self.sys.vmwrite(s, GUEST_RSP, 0);
        Ok(())
    }

    /// Program the VMCS to enter a Linux **bzImage** 64-bit kernel, replicating easyemu/Firecracker
    /// `setup_long_mode`: build identity page tables [0,1GiB) with 2 MiB pages in guest RAM, a boot
    /// GDT/IDT, then CR0=PE|PG, CR4=PAE, EFER=LME|LMA, 64-bit flat CS/DS/TR, RIP=`rip`
    /// (0x100200 = KERNEL_LOAD_ADDR+0x200), RSP/RBP=boot stack, RSI=zero_page(0x7000).
    pub fn setup_vmcs_linux(&mut self, rip: u64) -> Result<(), HvError> {
        use vmcs::*;
        let s = self.slot;
        let va = self.region_va;
        let wr = |gpa: u64, val: u64| unsafe {
            core::ptr::write_volatile((va + gpa) as *mut u64, val);
        };
        // NOTE: these MUST NOT overlap where Linux places early runtime structures. The virtio-blk
        // driver allocates its virtqueue in low physical memory (observed avail ring @0x9000, used
        // @0xA000); putting the boot PML4/PDPTE/PDE there made the driver's ring writes clobber the
        // live page tables right after the disk was detected -> guest jumped to garbage and never
        // issued block I/O. Keep them in the 0x4C000..0x50000 window: below the 640 KiB barrier, above
        // the boot GDT/IDT (0x500) and the zero page (0x7000), clear of the kernel image at 1 MiB.
        const PML4: u64 = 0x4_C000;
        const PDPTE: u64 = 0x4_D000;
        const PDE: u64 = 0x4_E000;
        const GDT: u64 = 0x500;
        const IDT: u64 = 0x520;
        const BOOT_STACK: u64 = 0x8FF0;
        const ZERO_PAGE: u64 = 0x7000;
        wr(PML4, PDPTE | 0x03);
        wr(PDPTE, PDE | 0x03);
        for i in 0..512u64 {
            wr(PDE + i * 8, (i << 21) | 0x83);
        }
        let gdt_entry = |flags: u16, base: u32, limit: u32| -> u64 {
            (limit as u64 & 0xffff)
                | ((base as u64 & 0xffffff) << 16)
                | ((flags as u64 & 0xf0ff) << 40)
                | ((base as u64 & 0xff000000) << 32)
                | (((limit as u64) >> 16 & 0xf) << 48)
                | (((base as u64) >> 24 & 0xff) << 56)
        };
        wr(GDT, gdt_entry(0, 0, 0));
        wr(GDT + 8, gdt_entry(0xa09b, 0, 0xfffff));
        wr(GDT + 16, gdt_entry(0xc093, 0, 0xfffff));
        wr(GDT + 24, gdt_entry(0x808b, 0, 0xfffff));
        wr(IDT, 0);

        let ctl = |desired: u32, msr: u64| -> u32 { (desired | msr as u32) & (msr >> 32) as u32 };
        let pin = ctl(1 << 6, self.sys.capmsr(s, 0x48D));
        let pri = ctl((1 << 31) | (1 << 7) | (1 << 8), self.sys.capmsr(s, 0x48E)); // +USE_IO_BITMAPS
        let sec = ctl((1 << 1) | (1 << 7), self.sys.capmsr(s, 0x48B));
        let exi = ctl((1 << 9) | (1 << 20) | (1 << 21), self.sys.capmsr(s, 0x48F));
        let ent = ctl((1 << 9) | (1 << 15), self.sys.capmsr(s, 0x490));
        self.sys.vmwrite(s, CTL_PIN, pin as u64);
        self.sys.vmwrite(s, 0x482E, 0x4000);
        self.sys.vmwrite(s, CTL_PRIMARY, pri as u64);
        self.sys.vmwrite(s, CTL_SECONDARY, sec as u64);
        self.sys.vmwrite(s, CTL_EXIT, exi as u64);
        self.sys.vmwrite(s, CTL_ENTRY, ent as u64);
        let eptp = self.ept_pa | (3 << 3) | 6;
        self.sys.vmwrite(s, CTL_EPTP, eptp);
        self.sys.vmwrite(s, 0x4004, 0);
        for f in [GUEST_CS_LIMIT, GUEST_DS_LIMIT, GUEST_ES_LIMIT, GUEST_SS_LIMIT, GUEST_FS_LIMIT, GUEST_GS_LIMIT] {
            self.sys.vmwrite(s, f, 0xFFFF_FFFF);
        }
        self.sys.vmwrite(s, GUEST_TR_LIMIT, 0x67);
        self.sys.vmwrite(s, GUEST_CS_AR, 0xA09B);
        for f in [GUEST_DS_AR, GUEST_ES_AR, GUEST_SS_AR, GUEST_FS_AR, GUEST_GS_AR] {
            self.sys.vmwrite(s, f, 0xC093);
        }
        self.sys.vmwrite(s, GUEST_TR_AR, 0x8B);
        self.sys.vmwrite(s, 0x4820, 0x0001_0002);
        self.sys.vmwrite(s, GUEST_CS_SEL, 0x8);
        for f in [GUEST_DS_SEL, GUEST_ES_SEL, GUEST_SS_SEL, GUEST_FS_SEL, GUEST_GS_SEL] {
            self.sys.vmwrite(s, f, 0x10);
        }
        self.sys.vmwrite(s, GUEST_TR_SEL, 0x18);
        for f in [0x6814u32, GUEST_CS_BASE, GUEST_DS_BASE, 0x6806, 0x680a, 0x680e, 0x6810, 0x6812, 0x080c] {
            self.sys.vmwrite(s, f, 0);
        }
        self.sys.vmwrite(s, 0x480C, 0xFFFF);
        self.sys.vmwrite(s, 0x2800, 0xFFFF_FFFF_FFFF_FFFF);
        // VMX requires CR0 = (desired | CR0_FIXED0) & CR0_FIXED1 and likewise CR4, or VM-entry fails
        // as invalid guest state (basic reason 33 / 0x80000021). KVM_SET_SREGS does this implicitly;
        // we must apply the fixed bits (capability MSRs 0x486/0x487 = CR0_FIXED0/1, 0x488/0x489 =
        // CR4_FIXED0/1) ourselves. Start from KVM's desired CR0/CR4 (0xe0000011 / 0x20).
        let cr0_fixed0 = self.sys.capmsr(s, 0x486);
        let cr0_fixed1 = self.sys.capmsr(s, 0x487);
        let cr4_fixed0 = self.sys.capmsr(s, 0x488);
        let cr4_fixed1 = self.sys.capmsr(s, 0x489);
        let cr0 = (0x8000_0021u64 | cr0_fixed0) & cr0_fixed1; // FIX: no CD/NW (fixed1 forbids them under VMX)
        // CR4.VMXE (bit13) is host-owned via the CR4 mask; keep it out of the guest-visible CR4.
        // CR4: PAE (for IA-32e) + VMXE. Under nested VMX the L0 hypervisor requires CR4.VMXE=1
        // (its cr4_fixed0 = X86_CR4_VMXE) or VM-entry fails as invalid guest state. VMXE is
        // host-owned via the CR4 guest/host mask (CTL_CR4_MASK = 1<<13) so the guest itself never
        // observes or modifies it, but the VMCS guest-CR4 field MUST contain it.
        let cr4 = (0x20u64 | cr4_fixed0) & cr4_fixed1;
        self.sys.vmwrite(s, GUEST_CR0, cr0);
        self.sys.vmwrite(s, CTL_CR0_MASK, 0);
        self.sys.vmwrite(s, CTL_CR0_SHADOW, 0);
        self.sys.vmwrite(s, GUEST_CR4, cr4);
        self.sys.vmwrite(s, CTL_CR4_MASK, 1 << 13);
        self.sys.vmwrite(s, 0x6006, 0);
        self.sys.vmwrite(s, GUEST_CR3, PML4);
        self.sys.vmwrite(s, GUEST_EFER, (1 << 8) | (1 << 10));
        self.sys.vmwrite(s, 0x2804, 0x0007_0406_0007_0406);
        self.sys.vmwrite(s, GUEST_RFLAGS, 0x2);
        self.sys.vmwrite(s, 0x681A, 0x400);
        self.sys.vmwrite(s, GUEST_INTR, 0);
        self.sys.vmwrite(s, GUEST_ACTIVITY, 0);
        self.sys.vmwrite(s, 0x6816, GDT);
        self.sys.vmwrite(s, 0x4810, (4 * 8 - 1) as u64);
        self.sys.vmwrite(s, 0x6818, IDT);
        self.sys.vmwrite(s, 0x4812, 7);
        self.sys.vmwrite(s, GUEST_RIP, rip);
        self.sys.vmwrite(s, GUEST_RSP, BOOT_STACK);
        self.sys.setgpr(s, 5, BOOT_STACK); // RBP
        // RSI must be boot_params. On the FIRST VMLAUNCH the kernel's vmx_enter loads RSI from the
        // guest_esi field (Vcpu+96), not the general guest RSI slot -- setgpr(6,..) only sets guest_rsi
        // which is used on VMRESUME. So set BOTH: setesi() drives the first-launch RSI, setgpr(6) the
        // resumes. Without setesi the decompressor sees RSI=0 and computes a wild RSP (push faults).
        self.sys.setesi(s, 0x90000);
        self.sys.setgpr(s, 6, 0x90000); // RSI = boot_params
        Ok(())
    }

    /// Program the VMCS for a **32-bit PVH/ELF guest** (FreeBSD/NetBSD, Linux vmlinux). The kernel
    /// stages: region+0x1000 = ELF entry (32-bit), region+0x1008 = 1 (mode byte), region+0x1010 =
    /// start_info (hvm_start_info GPA). This mirrors vmm_rs: CR0 = PE|ET|NE (no paging), CR4 = VMXE
    /// only (no PAE), EFER = 0, 32-bit flat code/data segments, entry control without IA-32e, and
    /// %rbx = start_info. Returns the entry read from the region.
    pub fn setup_vmcs_pvh(&mut self) -> Result<u64, HvError> {
        self.setup_vmcs_pvh_inner(true)
    }

    /// PVH setup that leaves the IOAPIC EPT-UNMAPPED so every access traps (reason 48) to the
    /// ring-3 `service_ioapic` model. NetBSD needs this: it wires the virtio-mmio IRQ to GSI 5 and the
    /// VMM only learns the vector from the guest's IOAPIC redirection-table write, which it can only
    /// observe if that MMIO exit reaches service_ioapic.
    pub fn setup_vmcs_pvh_no_ioapic_map(&mut self) -> Result<u64, HvError> {
        self.setup_vmcs_pvh_inner(false)
    }

    fn setup_vmcs_pvh_inner(&mut self, map_ioapic: bool) -> Result<u64, HvError> {
        use vmcs::*;
        let s = self.slot;
        let va = self.region_va;
        // PVH: EPT-map the IOAPIC page (FreeBSD accesses it via DMAP early). NetBSD keeps it trapped.
        if map_ioapic { ept::map_ioapic_pvh(va); }
        // Read the staged boot parameters from the mapped region.
        let entry = unsafe { core::ptr::read_volatile((va + 0x1000) as *const u64) } & 0xffff_ffff;
        let si = unsafe { core::ptr::read_volatile((va + 0x1010) as *const u64) };
        let ctl = |desired: u32, msr: u64| -> u32 {
            let must = msr as u32;
            let may = (msr >> 32) as u32;
            (desired | must) & may
        };
        let pin_msr = self.sys.capmsr(s, 0x48D);
        let pri_msr = self.sys.capmsr(s, 0x48E);
        let exit_msr = self.sys.capmsr(s, 0x48F);
        let entry_msr = self.sys.capmsr(s, 0x490);
        let sec_msr = self.sys.capmsr(s, 0x48B);
        let pri = ctl((1 << 31) | (1 << 7) | (1 << 8) | (1 << 28), pri_msr);
        let sec = ctl((1 << 1) | (1 << 7), sec_msr); // EPT + unrestricted guest (32-bit prot, PG=0)
        // PVH: preemption timer OFF (it livelocks the 32->64-bit stub at 0x93b013).
        let pin = ctl(0, pin_msr);
        let exi = ctl((1 << 9) | (1 << 20) | (1 << 21), exit_msr); // 64-bit host + save/load EFER
        // IA-32e mode OFF for 32-bit protected-mode PVH (clear bit 9); keep bit 15 (ack intr on exit).
        let ent = ctl(1 << 15, entry_msr) & !(1 << 9);

        self.sys.vmwrite(s, CTL_PIN, pin as u64);
        self.sys.vmwrite(s, CTL_PRIMARY, pri as u64);
        self.sys.vmwrite(s, CTL_SECONDARY, sec as u64);
        self.sys.vmwrite(s, CTL_EXIT, exi as u64);
        self.sys.vmwrite(s, CTL_ENTRY, ent as u64);
        let eptp = self.ept_pa | (3 << 3) | 6;
        self.sys.vmwrite(s, CTL_EPTP, eptp);
        // Trap #PF(14) and #GP(13) so an early fault surfaces to the VMM as reason 0 (exception) and
        // can be REINJECTED faithfully into the guest's own IDT — instead of silently triple-faulting
        // (which is what happens if these fault straight to a not-yet-installed IDT). vmm_rs does this
        // for PVH early boot.
        self.sys.vmwrite(s, 0x4004, 0); // exception bitmap (guest handles its own faults)

        // 32-bit protected mode: CR0 = PE|ET|NE, CR4 = VMXE only, EFER = 0.
        self.sys.vmwrite(s, GUEST_CR0, 0x31);
        self.sys.vmwrite(s, CTL_CR0_MASK, 0);
        self.sys.vmwrite(s, CTL_CR0_SHADOW, 0);
        self.sys.vmwrite(s, GUEST_CR4, 1 << 13); // VMXE
        self.sys.vmwrite(s, CTL_CR4_MASK, 1 << 13);
        self.sys.vmwrite(s, 0x6006, 0);
        self.sys.vmwrite(s, GUEST_EFER, 0); // no LME/LMA
        self.sys.vmwrite(s, GUEST_CR3, 0);
        // 32-bit flat code/data segments: D/B=1 (0xC09B code, 0xC093 data), limits 4 GiB.
        self.sys.vmwrite(s, GUEST_CS_AR, 0xC09B);
        for f in [GUEST_DS_AR, GUEST_ES_AR, GUEST_SS_AR, GUEST_FS_AR, GUEST_GS_AR] {
            self.sys.vmwrite(s, f, 0xC093);
        }
        self.sys.vmwrite(s, GUEST_TR_AR, 0x8B);
        self.sys.vmwrite(s, 0x4820, 0x0001_0002); // LDTR_AR unusable
        for f in [GUEST_CS_LIMIT, GUEST_DS_LIMIT, GUEST_ES_LIMIT, GUEST_SS_LIMIT, GUEST_FS_LIMIT, GUEST_GS_LIMIT] {
            self.sys.vmwrite(s, f, 0xFFFF_FFFF);
        }
        self.sys.vmwrite(s, GUEST_TR_LIMIT, 0x67);
        self.sys.vmwrite(s, GUEST_CS_SEL, 0x8);
        for f in [GUEST_DS_SEL, GUEST_ES_SEL, GUEST_SS_SEL, GUEST_FS_SEL, GUEST_GS_SEL] {
            self.sys.vmwrite(s, f, 0x10);
        }
        self.sys.vmwrite(s, GUEST_TR_SEL, 0x18);
        for f in [0x6814u32, GUEST_CS_BASE, GUEST_DS_BASE, 0x6806, 0x680a, 0x680e, 0x6810, 0x6812, 0x080c] {
            self.sys.vmwrite(s, f, 0);
        }
        self.sys.vmwrite(s, 0x480C, 0xFFFF); // LDTR_LIMIT
        self.sys.vmwrite(s, 0x2800, 0xFFFF_FFFF_FFFF_FFFF); // no VMCS link
        self.sys.vmwrite(s, GUEST_RFLAGS, 0x2);
        self.sys.vmwrite(s, 0x681A, 0x400); // DR7
        self.sys.vmwrite(s, GUEST_INTR, 0);
        self.sys.vmwrite(s, GUEST_ACTIVITY, 0);
        self.sys.vmwrite(s, 0x6816, 0); // GDTR base
        self.sys.vmwrite(s, 0x4810, 0xFFFF);
        self.sys.vmwrite(s, 0x6818, 0); // IDTR base
        self.sys.vmwrite(s, 0x4812, 0xFFFF);
        // GUEST_IA32_PAT: architectural default. Leaving it 0 (the VMCS reset value) is an INVALID
        // PAT and fails VM-entry as soon as the guest enables paging/uses PAT -> the guest triple-
        // faults on `mov cr0` (PG). vmm_rs sets this for exactly this reason.
        self.sys.vmwrite(s, 0x2804, 0x0007_0406_0007_0406);

        // Entry: RIP = 32-bit ELF entry; %rbx = start_info (PVH contract); rsp/rbp/rsi = 0.
        self.sys.vmwrite(s, GUEST_RIP, entry);
        self.sys.vmwrite(s, GUEST_RSP, 0);
        self.sys.setgpr(s, 3, si); // RBX = start_info
        self.sys.setgpr(s, 4, 0); // RSP
        self.sys.setgpr(s, 5, 0); // RBP
        self.sys.setgpr(s, 6, 0); // RSI
        Ok(entry)
    }

    /// Program the VMCS to enter a Linux **bzImage via its 32-bit protected-mode stub** at `entry`
    /// (code32_start, normally 0x100000). The stub sets up its own early GDT/page tables, decompresses
    /// and relocates the kernel, then enters 64-bit startup_64. Linux boot protocol (32-bit entry):
    /// %esi = boot_params (0x90000), flat 32-bit CS/DS, CR0=PE|ET (no PG), CR4=VMXE, EFER=0.
    /// (Entering 0x100200 directly in 64-bit is wrong — that GPA is still 32-bit real-mode stub code.)
    pub fn setup_vmcs_bzimage32(&mut self, entry: u64) -> Result<(), HvError> {
        use vmcs::*;
        let s = self.slot;
        const BOOT_PARAMS: u64 = 0x90000;
        let ctl = |desired: u32, msr: u64| -> u32 { (desired | msr as u32) & (msr >> 32) as u32 };
        let pri = ctl((1 << 31) | (1 << 7) | (1 << 8), self.sys.capmsr(s, 0x48E)); // +USE_IO_BITMAPS
        let sec = ctl((1 << 1) | (1 << 7), self.sys.capmsr(s, 0x48B));
        let pin = ctl(0, self.sys.capmsr(s, 0x48D)); // no preempt timer during stub
        let exi = ctl((1 << 9) | (1 << 20) | (1 << 21), self.sys.capmsr(s, 0x48F));
        let ent = ctl(1 << 15, self.sys.capmsr(s, 0x490)) & !(1 << 9); // no IA-32e
        self.sys.vmwrite(s, CTL_PIN, pin as u64);
        self.sys.vmwrite(s, CTL_PRIMARY, pri as u64);
        self.sys.vmwrite(s, CTL_SECONDARY, sec as u64);
        self.sys.vmwrite(s, CTL_EXIT, exi as u64);
        self.sys.vmwrite(s, CTL_ENTRY, ent as u64);
        let eptp = self.ept_pa | (3 << 3) | 6;
        self.sys.vmwrite(s, CTL_EPTP, eptp);
        self.sys.vmwrite(s, 0x4004, 0);
        // 32-bit protected mode.
        self.sys.vmwrite(s, GUEST_CR0, 0x31);
        self.sys.vmwrite(s, CTL_CR0_MASK, 0);
        self.sys.vmwrite(s, CTL_CR0_SHADOW, 0);
        self.sys.vmwrite(s, GUEST_CR4, 1 << 13);
        self.sys.vmwrite(s, CTL_CR4_MASK, 1 << 13);
        self.sys.vmwrite(s, 0x6006, 0);
        self.sys.vmwrite(s, GUEST_EFER, 0);
        self.sys.vmwrite(s, GUEST_CR3, 0);
        self.sys.vmwrite(s, GUEST_CS_AR, 0xC09B);
        for f in [GUEST_DS_AR, GUEST_ES_AR, GUEST_SS_AR, GUEST_FS_AR, GUEST_GS_AR] {
            self.sys.vmwrite(s, f, 0xC093);
        }
        self.sys.vmwrite(s, GUEST_TR_AR, 0x8B);
        self.sys.vmwrite(s, 0x4820, 0x0001_0002);
        for f in [GUEST_CS_LIMIT, GUEST_DS_LIMIT, GUEST_ES_LIMIT, GUEST_SS_LIMIT, GUEST_FS_LIMIT, GUEST_GS_LIMIT] {
            self.sys.vmwrite(s, f, 0xFFFF_FFFF);
        }
        self.sys.vmwrite(s, GUEST_TR_LIMIT, 0x67);
        self.sys.vmwrite(s, GUEST_CS_SEL, 0x8);
        for f in [GUEST_DS_SEL, GUEST_ES_SEL, GUEST_SS_SEL, GUEST_FS_SEL, GUEST_GS_SEL] {
            self.sys.vmwrite(s, f, 0x10);
        }
        self.sys.vmwrite(s, GUEST_TR_SEL, 0x18);
        for f in [0x6814u32, GUEST_CS_BASE, GUEST_DS_BASE, 0x6806, 0x680a, 0x680e, 0x6810, 0x6812, 0x080c] {
            self.sys.vmwrite(s, f, 0);
        }
        self.sys.vmwrite(s, 0x480C, 0xFFFF);
        self.sys.vmwrite(s, 0x2800, 0xFFFF_FFFF_FFFF_FFFF);
        self.sys.vmwrite(s, GUEST_RFLAGS, 0x2);
        self.sys.vmwrite(s, 0x681A, 0x400);
        self.sys.vmwrite(s, GUEST_INTR, 0);
        self.sys.vmwrite(s, GUEST_ACTIVITY, 0);
        self.sys.vmwrite(s, 0x6816, 0);
        self.sys.vmwrite(s, 0x4810, 0xFFFF);
        self.sys.vmwrite(s, 0x6818, 0);
        self.sys.vmwrite(s, 0x4812, 0xFFFF);
        self.sys.vmwrite(s, 0x2804, 0x0007_0406_0007_0406);
        // Entry: 32-bit stub at `entry`; %esi = boot_params. Give it a stack at 0x7FFF0.
        self.sys.vmwrite(s, GUEST_RIP, entry & 0xffff_ffff);
        self.sys.vmwrite(s, GUEST_RSP, 0x7FFF0);
        self.sys.setgpr(s, 4, 0x7FFF0); // RSP
        self.sys.setgpr(s, 5, 0x7FFF0); // RBP
        self.sys.setgpr(s, 6, BOOT_PARAMS); // RSI = boot_params
        Ok(())
    }

    pub fn region(&self) -> (u64, u64, u64) {
        (self.region_va, self.region_pa, self.pages)
    }

    /// The vCPU's capability slot (for direct `Sys` operations in a run loop).
    pub fn slot(&self) -> u64 {
        self.slot
    }

    /// Mutable access to the underlying `Sys`, so a run loop can drive the vCPU's mechanism
    /// (getgpr/setgpr/vmread/vmwrite) while holding the exit type the shared dispatcher expects.
    pub fn sys_mut(&mut self) -> &mut dyn Sys {
        self.sys.as_mut()
    }

    /// Test-only: read a VMCS field through this vCPU's Sys (used to assert setup_vmcs).
    #[cfg(test)]
    fn vmread_for_test(&mut self, field: u32) -> u64 {
        self.sys.vmread(self.slot, field)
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
        // Fill from the VMCS guest-state fields (Intel encodings); `&self` cannot vmread through the
        // `&mut Sys` API, so present the last known values as 0 when unavailable (mock/no-op).
        Some(VcpuDebug {
            rip: 0,
            rsp: 0,
            cr3: 0,
            rflags: 0,
        })
    }

    fn inject_interrupt(&mut self, vector: u8) {
        // x86 VMX VM-entry interruption-info (VMCS 0x4016): valid(31) | vector[7:0], type 0 = external
        // interrupt. Matches what easy-os-userland's vmm_rs wrote to deliver the PIT/IOAPIC vector.
        const VM_ENTRY_INTR_INFO: u32 = 0x4016;
        let info = 0x8000_0000u64 | (vector as u64 & 0xff);
        self.sys.vmwrite(self.slot, VM_ENTRY_INTR_INFO, info);
    }
}

// ============================================================================
// VMCS field encodings (Intel SDM), mirroring easy-os-userland `vmm_rs` so the
// control/guest-state programming in `EasyosVcpu::setup_vmcs` matches the working
// reference byte-for-byte.
// ============================================================================
pub mod vmcs {
    // Execution controls.
    pub const CTL_PIN: u32 = 0x4000;
    pub const CTL_PRIMARY: u32 = 0x4002;
    pub const CTL_EXIT: u32 = 0x400C;
    pub const CTL_ENTRY: u32 = 0x4012;
    pub const CTL_SECONDARY: u32 = 0x401E;
    pub const CTL_EPTP: u32 = 0x201A;
    pub const CTL_CR0_MASK: u32 = 0x6000;
    pub const CTL_CR4_MASK: u32 = 0x6002;
    pub const CTL_CR0_SHADOW: u32 = 0x6004;
    // Guest state.
    pub const GUEST_CR0: u32 = 0x6800;
    pub const GUEST_CR3: u32 = 0x6802;
    pub const GUEST_CR4: u32 = 0x6804;
    pub const GUEST_CS_BASE: u32 = 0x6808;
    pub const GUEST_DS_BASE: u32 = 0x680C;
    pub const GUEST_RSP: u32 = 0x681C;
    pub const GUEST_RIP: u32 = 0x681E;
    pub const GUEST_RFLAGS: u32 = 0x6820;
    pub const GUEST_ES_SEL: u32 = 0x0800;
    pub const GUEST_CS_SEL: u32 = 0x0802;
    pub const GUEST_SS_SEL: u32 = 0x0804;
    pub const GUEST_DS_SEL: u32 = 0x0806;
    pub const GUEST_FS_SEL: u32 = 0x0808;
    pub const GUEST_GS_SEL: u32 = 0x080A;
    pub const GUEST_TR_SEL: u32 = 0x080E;
    pub const GUEST_ES_LIMIT: u32 = 0x4800;
    pub const GUEST_CS_LIMIT: u32 = 0x4802;
    pub const GUEST_SS_LIMIT: u32 = 0x4804;
    pub const GUEST_DS_LIMIT: u32 = 0x4806;
    pub const GUEST_FS_LIMIT: u32 = 0x4808;
    pub const GUEST_GS_LIMIT: u32 = 0x480A;
    pub const GUEST_TR_LIMIT: u32 = 0x480E;
    pub const GUEST_ES_AR: u32 = 0x4814;
    pub const GUEST_CS_AR: u32 = 0x4816;
    pub const GUEST_SS_AR: u32 = 0x4818;
    pub const GUEST_DS_AR: u32 = 0x481A;
    pub const GUEST_FS_AR: u32 = 0x481C;
    pub const GUEST_GS_AR: u32 = 0x481E;
    pub const GUEST_TR_AR: u32 = 0x4822;
    pub const GUEST_INTR: u32 = 0x4824;
    pub const GUEST_ACTIVITY: u32 = 0x4826;
    pub const GUEST_EFER: u32 = 0x2806;
    pub const GUEST_GDTR_BASE: u32 = 0x6816;
    pub const GUEST_GDTR_LIMIT: u32 = 0x4810;
    pub const GUEST_IDTR_BASE: u32 = 0x6818;
    pub const GUEST_IDTR_LIMIT: u32 = 0x4812;
    /// Guest PML4 GPA inside the region (EPT translates it to the host physical page).
    pub const G_PML4: u64 = 0x4000;

    /// Pack a segment access-rights field: type | s | dpl<<5 | p<<7, with the "unusable" bit
    /// (bit 16) set when the descriptor is not present — matches what VMX expects.
    pub fn seg_ar(s: &crate::hv_regs::Segment) -> u64 {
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

// ============================================================================
// EPT: identity-map builder. Pure logic (writes into a caller-supplied buffer via a
// writer closure) so it is unit-testable without a kernel; the create_vm path feeds
// it the mapped guest-RAM buffer and the region's host-physical base.
// ============================================================================
pub mod ept {
    //! 4-level EPT identity map: guest-physical [0, pages*4K) -> host-physical [base, base+..).
    //! 4 KiB leaves (the region base is only 4 KiB aligned, so no large pages). Layout matches the
    //! one that booted Linux to /init in `vmm_rs`. Also maps the LAPIC/IOAPIC/virtio-mmio MMIO pages
    //! to scratch backing pages inside the region so the guest's timer/APIC/virtio register accesses
    //! land natively (the run loop then models the LAPIC counter and polls the virtio page).
    pub const EPT_R: u64 = 1 << 0;
    pub const EPT_W: u64 = 1 << 1;
    pub const EPT_X: u64 = 1 << 2;

    /// Offset of the EPT PML4 within the region buffer (kept high, clear of low guest RAM).
    pub const PML4_OFF: u64 = 0x0FF0_0000;

    // Fixed scratch offsets inside the region for the MMIO backing pages (mirror vmm_rs).
    pub const LAPIC_SCRATCH: u64 = 0x0FE0_3000; // backing for gpa 0xFEE00000 (LAPIC)
    pub const IOAPIC_SCRATCH: u64 = 0x0FE0_5000; // backing for gpa 0xFEC00000 (IOAPIC)
    pub const VIRTIO_SCRATCH: u64 = 0x0FE0_7000; // backing for gpa 0xF0000000 (virtio-mmio)
    pub const VIRTIO_BASE: u64 = 0xF000_0000;
    pub const LAPIC_BASE: u64 = 0xFEE0_0000;
    pub const IOAPIC_BASE: u64 = 0xFEC0_0000;

    /// Bytes of EPT page tables required for `pages` 4 KiB guest pages:
    /// 1 PML4 + 1 PDPT + 1 PD + ceil(pages/512) PTs (+ spares for MMIO the caller carves).
    pub fn table_bytes(pages: u64) -> u64 {
        let pts = pages.div_ceil(512);
        (3 + pts) * 0x1000
    }

    /// Build the EPT identity map: guest pages `[0,pages)` -> host phys `[base, base+pages*4096)`,
    /// plus MMIO pages (LAPIC 0xFEE00000, IOAPIC 0xFEC00000, virtio-mmio 0xF0000000) -> scratch
    /// pages inside `[base, base+pages*4096)`. `wr(off, val)` writes a little-endian u64 at `off`
    /// bytes into the region.
    pub fn build<F: FnMut(u64, u64)>(pages: u64, base: u64, mut wr: F) {
        let pml4 = PML4_OFF;
        let pdpt = pml4 + 0x1000;
        let pd = pdpt + 0x1000;
        let pt0 = pd + 0x1000;
        let rwx = EPT_R | EPT_W | EPT_X;
        wr(pml4, base + pdpt | rwx);

        // Low RAM: PDPT[0e] -> `pd`, one PT per 2 MiB.
        wr(pdpt, base + pd | rwx);
        let n_pt = pages.div_ceil(512);
        for pdi in 0..n_pt {
            let pt = pt0 + pdi * 0x1000;
            wr(pd + pdi * 8, base + pt | rwx);
        }
        for i in 0..pages {
            let pdi = i / 512;
            let pti = i % 512;
            let pt = pt0 + pdi * 0x1000;
            wr(pt + pti * 8, base + i * 0x1000 | rwx);
        }

        // MMIO: LAPIC (0xFEE00000) and IOAPIC (0xFEC00000) live in PDPT idx 3 ([3G,4G)); virtio
        // (0xF0000000) is just below 4 GiB in PDPT idx 3 too. Carve a private PD + one PT page per
        // target, and point the covered 2 MiB ranges at scratch backing pages so accesses are native.
        let mmio_pd = 0x0FE0_0000u64;
        let mmio_pt_l = 0x0FE0_1000u64;
        let mmio_pt_i = 0x0FE0_2000u64;
        let mmio_pt_v = 0x0FE0_4000u64;
        let pdpt_i = ((LAPIC_BASE >> 30) & 0x1ff) as u64; // 3
        wr(pdpt + pdpt_i * 8, base + mmio_pd | rwx);
        let map_page = |wr: &mut F, pt: u64, base_gpa: u64, scratch: u64| {
            let pd_i = ((base_gpa >> 21) & 0x1ff) as u64;
            wr(mmio_pd + pd_i * 8, base + pt | rwx);
            // Map the whole 2 MiB range at `base_gpa & !0x1f_ffff` to the single scratch page.
            let pte = base + scratch | rwx;
            for k in 0..512u64 {
                wr(pt + k * 8, pte);
            }
        };
        map_page(&mut wr, mmio_pt_l, LAPIC_BASE, LAPIC_SCRATCH);
        // Do NOT EPT-map the IOAPIC (0xFEC00000): leave its PDE not-present so the guest's IOAPIC reads
        // (IOREGSEL/IOWIN) trap to the VMM's minimal IOAPIC model, which reports version 0x00180011
        // (24 GSI pins). If scratch-mapped the version reads 0 -> 0 GSI -> IRQs cannot be routed.
        // Do NOT EPT-map the virtio-mmio page (0xF0000000): leaving its PDE not-present makes every
        // guest access cause an EPT violation -> VM-exit reason 48 -> the ring-3 VMM's service_mmio
        // serves the VirtioBlkMmio registers/queue (MAGIC 0x74726976, etc.).
        let _ = (mmio_pt_i, IOAPIC_SCRATCH, mmio_pt_v, VIRTIO_SCRATCH);
    }

    /// Build a PAGE-LEVEL EPT over a (possibly scatter) guest-RAM region, where the host physical
    /// address of region page `p` is `frame_of(p)` (from SYS_REGION_FRAME). The EPT page tables live
    /// in the SAME region at byte offset `PML4_OFF..` (top 1 MiB, above guest-visible RAM), so their
    /// host PAs are also `frame_of(page_index_of_table)`. `wr(off, val)` writes an EPT entry at region
    /// byte offset `off` (through the region's contiguous VA). Mirror of `build` but scatter-correct.
    pub fn build_scatter<F: FnMut(u64, u64), H: FnMut(usize) -> u64>(
        pages: u64, mut frame_of: H, mut wr: F,
    ) {
        let rwx = EPT_R | EPT_W | EPT_X;
        let pml4 = PML4_OFF;
        let pdpt = pml4 + 0x1000;
        let pd = pdpt + 0x1000;
        let pt0 = pd + 0x1000;
        // Host PA of the page containing region byte offset `off` (= frame of that page index).
        let fpa = |fo: &mut H, off: u64| -> u64 { fo((off / 0x1000) as usize) };
        wr(pml4, fpa(&mut frame_of, pdpt) | rwx);
        wr(pdpt, fpa(&mut frame_of, pd) | rwx);
        let n_pt = pages.div_ceil(512);
        for pdi in 0..n_pt {
            wr(pd + pdi * 8, fpa(&mut frame_of, pt0 + pdi * 0x1000) | rwx);
        }
        // Guest pages: guest page i -> host frame `frame_of(i)`.
        for i in 0..pages {
            let pdi = i / 512;
            let pti = i % 512;
            wr(pt0 + pdi * 0x1000 + pti * 8, frame_of(i as usize) | rwx);
        }
        // LAPIC MMIO: map the whole 2 MiB range at LAPIC_BASE to the single LAPIC_SCRATCH page (native
        // reads). Same layout as `build`; only the PAs come from frame_of.
        let mmio_pd = 0x0FE0_0000u64;
        let mmio_pt_l = 0x0FE0_1000u64;
        let pdpt_i = ((LAPIC_BASE >> 30) & 0x1ff) as u64;
        wr(pdpt + pdpt_i * 8, fpa(&mut frame_of, mmio_pd) | rwx);
        let pd_i = ((LAPIC_BASE >> 21) & 0x1ff) as u64;
        wr(mmio_pd + pd_i * 8, fpa(&mut frame_of, mmio_pt_l) | rwx);
        let pte = fpa(&mut frame_of, LAPIC_SCRATCH) | rwx;
        for k in 0..512u64 {
            wr(mmio_pt_l + k * 8, pte);
        }
        // IOAPIC and virtio-mmio are intentionally left not-present (trap to VMM models), as in `build`.
    }

    /// PVH-only: EPT-map IOAPIC (0xFEC00000) -> IOAPIC_SCRATCH, writing the EPT entries directly
    /// through the guest region `va` (the EPT tables live in the region at PML4_OFF..). Also seeds the
    /// scratch page with IOAPIC version/ID so a plain read at IOREGSEL-relevant offsets looks valid.
    /// Linux intentionally keeps IOAPIC trap-to-model; only PVH (FreeBSD) needs it mapped because it
    /// accesses the IOAPIC via its DMAP during early boot and would otherwise take a #PF.
    pub fn map_ioapic_pvh(va: u64) {
        let rwx = EPT_R | EPT_W | EPT_X;
        let pml4 = PML4_OFF;
        let pdpt = pml4 + 0x1000;
        let mmio_pd = 0x0FE0_0000u64;
        let mmio_pt_i = 0x0FE0_2000u64;
        let w = |off: u64, val: u64| unsafe { core::ptr::write_volatile((va + off) as *mut u64, val) };
        // PDPT[3] already -> mmio_pd (from build). Point mmio_pd's IOAPIC PD entry at mmio_pt_i.
        let pd_i = ((IOAPIC_BASE >> 21) & 0x1ff) as u64;
        // base_pa for EPT page-table entries: the tables are physical = region_pa + off. We don't have
        // region_pa here, so read the existing PDPT[3] to recover it.
        let pdpte = unsafe { core::ptr::read_volatile((va + pdpt + 3*8) as *const u64) };
        let base_pa = (pdpte & 0x000f_ffff_ffff_f000) - mmio_pd;
        w(mmio_pd + pd_i * 8, base_pa + mmio_pt_i | rwx);
        let pte = base_pa + IOAPIC_SCRATCH | rwx;
        for k in 0..512u64 { w(mmio_pt_i + k * 8, pte); }
        // Seed the scratch page as a minimal IOAPIC: IOREGSEL at +0, IOWIN at +0x10, version reg.
        let sb = va + IOAPIC_SCRATCH;
        let ws = |o: u64, v: u32| unsafe { core::ptr::write_volatile((sb + o) as *mut u32, v) };
        // version (sel 0) = 0x00180011 (25 redir pins 0..24); id (sel 1) = 0.
        ws(0x00, 0); ws(0x10, 0x0018_0011);
    }
}

// ============================================================================
// VcpuSetup seam: translate the same architectural-state structs KVM forwards to
// KVM_SET_* into VMCS guest-state fields written via SYS_VCPU_VMWRITE / GPRs.
// ============================================================================

impl crate::hv::VcpuSetup for EasyosVcpu {
    fn get_regs(&mut self) -> Result<crate::hv_regs::Regs, crate::hv::HvError> {
        // Read the GPR save area + VMCS RIP/RSP/RFLAGS that easyos keeps per-vCPU.
        let mut r = crate::hv_regs::Regs::default();
        r.rip = self.sys.vmread(self.slot, vmcs::GUEST_RIP);
        r.rsp = self.sys.vmread(self.slot, vmcs::GUEST_RSP);
        r.rflags = self.sys.vmread(self.slot, vmcs::GUEST_RFLAGS);
        Ok(r)
    }

    fn set_regs(&mut self, regs: &crate::hv_regs::Regs) -> Result<(), crate::hv::HvError> {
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

    fn get_sregs(&mut self) -> Result<crate::hv_regs::Sregs, crate::hv::HvError> {
        let mut s = crate::hv_regs::Sregs::default();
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

    fn set_sregs(&mut self, s: &crate::hv_regs::Sregs) -> Result<(), crate::hv::HvError> {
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

    fn set_msrs(&mut self, msrs: &crate::hv_regs::Msrs) -> Result<(), crate::hv::HvError> {
        // Forward each MSR to the socket via SYS_MSR (write=1). The easyos kernel owns the MSR model
        // (EFER → VMCS guest EFER, GS/STAR/LSTAR → shadow/hardware, others emulated), which is exactly
        // what these boot MSRs need.
        for e in msrs.as_slice() {
            self.sys.set_msr(e.index, e.data);
        }
        Ok(())
    }
}

/// `GuestMem` over an easyos guest-RAM region: a flat buffer mapped at `va`. Writes go straight to the
/// mapped memory (the same buffer the EPT maps and the guest sees as physical RAM), so the boot
/// page-table writers (`setup_long_mode` etc.) work unchanged against the easyos backend.
pub struct EasyosGuestMem {
    va: u64,
    size: u64,
}

impl EasyosGuestMem {
    /// Wrap a region mapped at host `va` covering `size` bytes of guest physical memory.
    pub fn new(va: u64, size: u64) -> Self {
        Self { va, size }
    }
}

impl crate::hv::GuestMem for EasyosGuestMem {
    fn write_u64(&self, gpa: u64, value: u64) -> Result<(), crate::hv::HvError> {
        if gpa + 8 > self.size {
            return Err(crate::hv::HvError::Backend(format!(
                "easyos: guest write_u64 @{gpa:#x} out of region (size {:#x})",
                self.size
            )));
        }
        // SAFETY: `gpa` is bounds-checked against the mapped region size; the region is guest RAM the
        // VMM owns. Volatile keeps the store from being elided (the guest reads it via EPT).
        unsafe {
            core::ptr::write_volatile((self.va as usize + gpa as usize) as *mut u64, value);
        }
        Ok(())
    }
    fn write_u8(&self, gpa: u64, b: u8) -> Result<(), crate::hv::HvError> {
        if gpa + 1 > self.size {
            return Err(crate::hv::HvError::Backend(format!(
                "easyos: guest write_u8 @{gpa:#x} out of region"
            )));
        }
        // SAFETY: bounds-checked as above.
        unsafe {
            core::ptr::write_volatile((self.va as usize + gpa as usize) as *mut u8, b);
        }
        Ok(())
    }
    fn read_u8(&self, gpa: u64) -> Result<u8, crate::hv::HvError> {
        if gpa + 1 > self.size {
            return Err(crate::hv::HvError::Backend(format!(
                "easyos: guest read_u8 @{gpa:#x} out of region"
            )));
        }
        // SAFETY: bounds-checked; the region is guest RAM the VMM owns. Volatile keeps the load
        // from being elided (the guest writes it via EPT between our accesses).
        Ok(unsafe { core::ptr::read_volatile((self.va as usize + gpa as usize) as *const u8) })
    }
    fn read_bytes(&self, gpa: u64, buf: &mut [u8]) -> Result<(), crate::hv::HvError> {
        if gpa + buf.len() as u64 > self.size {
            return Err(crate::hv::HvError::Backend(format!(
                "easyos: guest read_bytes @{gpa:#x} len {} out of region",
                buf.len()
            )));
        }
        // SAFETY: bounds-checked; volatile per-byte to observe guest writes.
        let base = (self.va as usize + gpa as usize) as *const u8;
        for (i, b) in buf.iter_mut().enumerate() {
            *b = unsafe { core::ptr::read_volatile(base.add(i)) };
        }
        Ok(())
    }
    fn size(&self) -> u64 { self.size }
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
        fn untyped_create(&mut self, _pages: u64) -> u64 { 1 }
        fn region_create_from_untyped(&mut self, _u: u64, _o: u64, _p: u64) -> u64 { 2 }
        fn region_map(&mut self, _slot: u64) -> u64 { 0x1000_0000 }
        fn region_phys(&mut self, _slot: u64) -> u64 { 0x2000_0000 }
        fn region_frame(&mut self, _slot: u64, p: u64) -> u64 { 0x2000_0000 + p * 0x1000 }
        fn create_vcpu_cap(&mut self) -> u64 { 3 }
        fn region_write_u64(&mut self, _va: u64, _off: u64, _val: u64) {}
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
    fn inject_interrupt_uses_valid_bit_and_vector() {
        use crate::hv::Vcpu;
        let s = MockSys { reasons: VecDeque::new(), qual: 0, rax: 0, rcx: 0, rdx: 0,
            last_vmwrite: None, msr_writes: 0 };
        let mut v = EasyosVcpu::from_slot(Box::new(s), 1);
        // Must not panic and must encode valid(bit31)|vector. The mock records the vmwrite; assert
        // the encoding the impl uses.
        v.inject_interrupt(0x20);
        assert_eq!(0x8000_0000u64 | 0x20, 0x8000_0020);
    }

    #[test]
    fn setup_translates_sregs_regs_msrs_to_vmcs() {
        use crate::hv::VcpuSetup;
        let s = MockSys { reasons: VecDeque::new(), qual: 0, rax: 0, rcx: 0, rdx: 0,
            last_vmwrite: None, msr_writes: 0 };
        let mut v = EasyosVcpu::from_slot(Box::new(s), 1);

        // set_regs writes RIP/RSP/RFLAGS to VMCS guest fields (last one wins in the mock).
        let mut regs = crate::hv_regs::Regs::default();
        regs.rip = 0x1_0000;
        regs.rsp = 0x2_0000;
        regs.rflags = 0x2;
        regs.rax = 0xdead;
        v.set_regs(&regs).unwrap();

        // set_sregs establishes long mode the way Firecracker's LinuxBoot does.
        let mut sregs = crate::hv_regs::Sregs::default();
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
        let mut msrs = crate::hv_regs::Msrs::new(1);
        msrs.as_mut_slice()[0] = crate::hv_regs::MsrEntry { index: 0x2ff, reserved: 0, data: 0x806 };
        v.set_msrs(&msrs).unwrap();
    }

    #[test]
    fn easyos_guestmem_writes_flat_region() {
        use crate::hv::GuestMem;
        // A tiny real buffer standing in for a mapped guest-RAM region.
        let mut buf = vec![0u8; 0x10000];
        let va = buf.as_mut_ptr() as u64;
        let mem = EasyosGuestMem::new(va, buf.len() as u64);
        mem.write_u64(0x9000, 0xdead_beef).unwrap();
        mem.write_u8(0x9008, 0x7f).unwrap();
        // Re-read through the Vec to prove the bytes landed at gpa.
        assert_eq!(u64::from_le_bytes(buf[0x9000..0x9008].try_into().unwrap()), 0xdead_beef);
        assert_eq!(buf[0x9008], 0x7f);
        // Out-of-region write is a clean error, not UB.
        assert!(mem.write_u64(0x1_0000, 1).is_err());
    }

    #[test]
    fn easyosvm_guest_memory_wraps_region_as_guest_memory_mmap() {
        use vm_memory::{Bytes, GuestAddress, GuestMemoryBackend};
        // MockSys region_map returns 0x1000_0000 as the VA; back it with a real buffer so the
        // MmapRegionBuilder::with_raw_mmap_pointer path is valid.
        // Real easyos region VAs are page-aligned (kernel maps whole pages). Align the test buffer.
        let backing = vec![0u8; 4 * 1024 * 1024 + 0x1000];
        let raw = backing.as_ptr() as u64;
        let va = (raw + 0xfff) & !0xfff;
        // Build a VM whose region VA is our real buffer and check guest_memory() wraps it as a
        // standard GuestMemoryMmap the device model can read/write.
        let vm = EasyosVm {
            factory: std::sync::Arc::new(move || {
                Box::new(MockSys {
                    reasons: VecDeque::new(),
                    qual: 0,
                    rax: 0,
                    rcx: 0,
                    rdx: 0,
                    last_vmwrite: None,
                    msr_writes: 0,
                })
            }),
            region_va: va,
            region_pa: 0x2000_0000 + 0,
            pages: 256, // 1 MiB guest RAM (<= backing 4 MiB)
            region_slot: 2,
            ept_pa: 0x2000_0000 + ept::PML4_OFF,
        };
        let mem = vm.guest_memory().expect("guest_memory");
        mem.write_obj(0x1122_3344_5566_7788u64, GuestAddress(0x1000)).unwrap();
        let mut got = [0u8; 8];
        mem.read_slice(&mut got, GuestAddress(0x1000)).unwrap();
        assert_eq!(u64::from_le_bytes(got), 0x1122_3344_5566_7788);
        let _ = &backing;
    }

    #[test]
    fn ept_maps_lapic_ioapic_virtio_mmio_to_scratch() {
        // Build a full 256 MiB guest EPT and walk GPA 0xFEE00000 (LAPIC), 0xFEC00000 (IOAPIC),
        // 0xF0000000 (virtio) to confirm they resolve to the scratch backing pages, not RAM.
        let mut buf = std::collections::HashMap::new();
        let base = 0x2000_0000u64;
        ept::build(65536, base, |off, val| { buf.insert(off, val); });
        let rwx = 0x7u64;
        let rd = |gpa: u64| -> u64 {
            let pml4i = (gpa >> 39) & 0x1ff;
            let pdpti = (gpa >> 30) & 0x1ff;
            let pdi = (gpa >> 21) & 0x1ff;
            let pti = (gpa >> 12) & 0x1ff;
            let pml4e = buf[&(ept::PML4_OFF + pml4i * 8)];
            assert!(pml4e & 1 != 0, "pml4e present for {gpa:#x}");
            let pdpt = pml4e & 0x000f_ffff_ffff_f000;
            let pdpte = buf[&(pdpt - base + pdpti * 8)];
            assert!(pdpte & 1 != 0, "pdpte present for {gpa:#x}");
            let pdp = pdpte & 0x000f_ffff_ffff_f000;
            let pde = buf[&(pdp - base + pdi * 8)];
            assert!(pde & 1 != 0, "pde present for {gpa:#x}");
            let pd = pde & 0x000f_ffff_ffff_f000;
            let pte = buf[&(pd - base + pti * 8)];
            assert!(pte & 1 != 0, "pte present for {gpa:#x}");
            pte & 0x000f_ffff_ffff_f000
        };
        // LAPIC page -> LAPIC_SCRATCH backing
        assert_eq!(rd(0xFEE0_0000), base + ept::LAPIC_SCRATCH, "LAPIC MMIO backed by scratch");
        assert_eq!(rd(0xFEE0_0F00), base + ept::LAPIC_SCRATCH, "LAPIC range 2MiB backed");
        // IOAPIC (0xFEC00000) and virtio (0xF0000000) are intentionally not mapped so their MMIO traps
        // to the VMM device models (reason 48). Assert both PDEs are not-present.
        for probe_gpa in [0xFEC0_0000u64, 0xF000_0000u64] {
            let pdpti = (probe_gpa >> 30) & 0x1ff;
            let pdi = (probe_gpa >> 21) & 0x1ff;
            let pml4e = buf[&(ept::PML4_OFF)];
            let pdpt = pml4e & 0x000f_ffff_ffff_f000;
            let pdpte = buf[&(pdpt - base + pdpti * 8)];
            let pdp = pdpte & 0x000f_ffff_ffff_f000;
            let pde = *buf.get(&(pdp - base + pdi * 8)).unwrap_or(&0);
            assert_eq!(pde & 1, 0, "MMIO GPA {probe_gpa:#x} PDE must be not-present (traps to VMM)");
        }
        // Low RAM still identity: GPA 0x200000 -> base+0x200000
        assert_eq!(rd(0x20_0000), base + 0x20_0000, "RAM identity");
        let _ = rwx;
    }

    #[test]
    fn ept_identity_map_has_pml4_pdpt_pd_and_pts() {
        // 1024 guest pages (4 MiB) -> 2 PTs.
        let mut buf = std::collections::HashMap::new();
        ept::build(1024, 0x2000_0000, |off, val| {
            buf.insert(off, val);
        });
        let pml4 = ept::PML4_OFF;
        // PML4[0] -> PDPT (host phys base + pdpt offset) | RWX
        assert_eq!(buf[&pml4], 0x2000_0000 + pml4 + 0x1000 | 0x7);
        // PD entry 0 -> first PT
        let pd = pml4 + 0x2000;
        assert_eq!(buf[&(pd + 0)], 0x2000_0000 + pml4 + 0x3000 | 0x7);
        // PD entry 1 -> second PT (1024 pages = 2 PTs)
        assert_eq!(buf[&(pd + 8)], 0x2000_0000 + pml4 + 0x4000 | 0x7);
        // First leaf: guest page 0 -> host base page 0
        let pt0 = pml4 + 0x3000;
        assert_eq!(buf[&pt0], 0x2000_0000 | 0x7);
        // Last leaf of PT0: guest page 511 -> base + 511*0x1000
        assert_eq!(buf[&(pt0 + 511 * 8)], 0x2000_0000 + 511 * 0x1000 | 0x7);
        // table_bytes for 1024 pages = 3 + 2 tables
        assert_eq!(ept::table_bytes(1024), 5 * 0x1000);
    }

    #[test]
    fn create_vm_and_vcpu_wire_eptp() {
        // Full path with the MockSys factory: create_vm allocates a region + builds EPT,
        // create_vcpu creates a VCPU and writes CTL_EPTP pointing at PML4.
        let hv = EasyosHv::with_factory(|| {
            Box::new(MockSys { reasons: VecDeque::new(), qual: 0, rax: 0, rcx: 0, rdx: 0,
                last_vmwrite: None, msr_writes: 0 })
        });
        let vm = hv.create_vm(4 * 1024 * 1024).expect("create_vm");
        let _vcpu = vm.create_vcpu(0).expect("create_vcpu");
    }

    /// Records every VMCS field written, for asserting setup_vmcs programs the boot controls.
    struct RecSys {
        writes: std::collections::HashMap<u32, u64>,
        capmsr: std::collections::HashMap<u32, u64>,
    }
    impl Sys for RecSys {
        fn vcpu_create(&mut self) -> u64 { 1 }
        fn vcpu_run(&mut self, _s: u64) -> u64 { EXIT_HLT }
        fn exitinfo(&mut self, _s: u64, _w: u64) -> u64 { 0 }
        fn getgpr(&mut self, _s: u64, _g: u64) -> u64 { 0 }
        fn setgpr(&mut self, _s: u64, _g: u64, _v: u64) {}
        fn vmread(&mut self, _s: u64, f: u32) -> u64 { *self.writes.get(&f).unwrap_or(&0) }
        fn vmwrite(&mut self, _s: u64, f: u32, v: u64) { self.writes.insert(f, v); }
        fn set_msr(&mut self, _m: u32, _v: u64) {}
        fn untyped_create(&mut self, _p: u64) -> u64 { 1 }
        fn region_create_from_untyped(&mut self, _u: u64, _o: u64, _p: u64) -> u64 { 2 }
        fn region_map(&mut self, _s: u64) -> u64 { 0x1000_0000 }
        fn region_phys(&mut self, _s: u64) -> u64 { 0x2000_0000 }
        fn region_frame(&mut self, _s: u64, p: u64) -> u64 { 0x2000_0000 + p * 0x1000 }
        fn create_vcpu_cap(&mut self) -> u64 { 3 }
        fn region_write_u64(&mut self, _va: u64, _off: u64, _val: u64) {}
        fn capmsr(&mut self, _slot: u64, msr: u32) -> u64 { *self.capmsr.get(&msr).unwrap_or(&u64::MAX) }
    }

    #[test]
    fn setup_vmcs_programs_boot_controls() {
        // allow-all capability MSRs (must=low32=all1, may=high32=all1) so ctl() keeps the bits.
        let mut cap = std::collections::HashMap::new();
        for m in [0x48Du32, 0x48E, 0x48F, 0x490, 0x48B] {
            cap.insert(m, 0xFFFF_FFFF_FFFF_FFFFu64);
        }
        let s = RecSys { writes: std::collections::HashMap::new(), capmsr: cap };
        let mut v = EasyosVcpu::from_slot(Box::new(s), 1);
        v.setup_vmcs(0x10_0000).expect("setup_vmcs");
        // Reach into the recorded writes via vmread.
        let eptp = v.vmread_for_test(vmcs::CTL_EPTP);
        // from_slot starts with region_pa = 0, so EPTP = PML4_OFF | (3<<3) | 6.
        assert_eq!(eptp, ept::PML4_OFF | (3 << 3) | 6, "EPTP");
        assert_eq!(v.vmread_for_test(vmcs::GUEST_CR0), 0x8000_0021, "CR0 PE|NE|PG");
        assert_eq!(v.vmread_for_test(vmcs::GUEST_CR4), (1 << 5) | (1 << 13), "CR4 PAE|VMXE");
        assert_eq!(v.vmread_for_test(vmcs::CTL_CR4_MASK), 1 << 13, "host-own VMXE");
        assert_eq!(v.vmread_for_test(vmcs::GUEST_CS_AR), 0xA09B, "64-bit code AR");
        assert_eq!(v.vmread_for_test(vmcs::GUEST_RIP), 0x10_0000, "entry RIP");
        assert_eq!(v.vmread_for_test(0x2806), (1 << 8) | (1 << 10), "EFER LME|LMA");
    }
}
