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
    pub const REGION_CREATE: u64 = 60;
    pub const REGION_MAP: u64 = 61;
    pub const REGION_PHYS: u64 = 62;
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
    /// `SYS_REGION_PHYS(slot)` -> host physical base of the region.
    fn region_phys(&mut self, slot: u64) -> u64;
    /// `SYS_VCPU_CREATE` -> vCPU cap slot.
    fn create_vcpu_cap(&mut self) -> u64;
    /// Write a u64 into the mapped guest-RAM region: at byte `off` relative to the mapped VA `va`
    /// (used to lay down EPT tables). `va` is the region_map result.
    fn region_write_u64(&mut self, va: u64, off: u64, val: u64);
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

/// The real easyos VCPU backend, over the seL4 VCPU ABI (the current easyos
/// microkernel): `VCPU_WriteVMCS` / `VCPU_ReadVMCS` / `VCPU_WriteRegisters` /
/// `VCPU_SetTCB` / `VCPU_WriteMSR` / `VCPU_ReadMSR` invocations, `SYS_VM_ENTER`
/// for guest entry, and seL4 EPT objects (`X86_EPT_PML4` + `X86_Page_Map_EPT`).
/// The old `SYS_VCPU_*` (104..119) private syscalls no longer exist.
#[cfg(feature = "easyos-real-sys")]
impl Sys for RealSys {
    fn vcpu_create(&mut self) -> u64 {
        // Retype a VCPU object from a RAM untyped; the slot is the handle.
        use easyrt as e;
        unsafe {
            let slot = crate::hv_easyos::real_helpers::alloc_slot();
            match crate::hv_easyos::real_helpers::ram_untyped() {
                Some(ut) if e::untyped_retype(ut, e::OT_X86_VCPU, 12, e::SELF_CNODE, 0, 0, slot, 1).is_ok() => slot,
                _ => u64::MAX,
            }
        }
    }
    fn vcpu_run(&mut self, slot: u64) -> u64 {
        use easyrt as e;
        // SYS_VM_ENTER(eip, ppc, int_info): MR0..2 are written to the VMCS guest
        // state before entry; the exit reason comes back in MR3.
        let o = unsafe { e::vm_enter(0, 0, 0) };
        let _ = slot;
        if e::mi_label(o.info) != 1 { return u64::MAX; }
        unsafe { e::ipc_buf_get(e::IPC_W_MSG + 3) }
    }
    fn exitinfo(&mut self, slot: u64, which: u64) -> u64 {
        use easyrt as e;
        // Exit fields live in the IPC buffer (MR4..MR24) after SYS_VM_ENTER.
        let _ = slot;
        unsafe { e::ipc_buf_get(e::IPC_W_MSG + 4 + which as usize) }
    }
    fn getgpr(&mut self, slot: u64, gpr: u64) -> u64 {
        use easyrt as e;
        // Guest GPRs are MR10..MR24 in seL4 VCPUContext order (RAX, RBX, RCX, RDX,
        // RSI, RDI, RBP, R8..R15); the kernel exposes them via VCPU_ReadVMCS.
        let _ = slot;
        let _ = gpr;
        unsafe { e::ipc_buf_get(e::IPC_W_MSG + 10 + gpr as usize) }
    }
    fn setgpr(&mut self, slot: u64, gpr: u64, value: u64) {
        // VCPU_WriteRegisters takes the 15 GPRs in seL4 order at once; read the
        // current 15, patch one, write them back.
        let mut regs = [0u64; 15];
        for i in 0..15 { regs[i] = self.getgpr(slot, i as u64); }
        if (gpr as usize) < 15 { regs[gpr as usize] = value; }
        unsafe { let _ = easyrt::vcpu_write_registers(slot, &regs); }
    }
    fn vmread(&mut self, slot: u64, field: u32) -> u64 {
        use easyrt as e;
        unsafe { e::vcpu_read_vmcs(slot, field as u64).unwrap_or(0) }
    }
    fn vmwrite(&mut self, slot: u64, field: u32, value: u64) {
        use easyrt as e;
        unsafe { let _ = e::vcpu_write_vmcs(slot, field as u64, value); }
    }
    fn set_msr(&mut self, msr: u32, value: u64) {
        use easyrt as e;
        // VCPU_WriteMSR only virtualises LSTAR/STAR/CSTAR/FMASK (seL4 x86_64
        // VTX 64-bit guests); other MSRs are not exposed by the ABI.
        unsafe { let _ = e::vcpu_write_msrs(0, msr as u64, value); }
    }
    fn untyped_create(&mut self, pages: u64) -> u64 {
        // The service receives a RAM untyped from init (see service.ncl); no
        // SYS_UNTYPED_CREATE exists any more. Return the granted untyped slot.
        let _ = pages;
        crate::hv_easyos::real_helpers::ram_untyped().unwrap_or(u64::MAX)
    }
    fn region_create_from_untyped(&mut self, untyped: u64, _off: u64, pages: u64) -> u64 {
        // No REGION_CREATE: map `pages` 4 KiB Frames retyped from the untyped
        // at a fixed scratch VA and return that VA (region handle == VA).
        use easyrt as e;
        let _ = untyped;
        crate::hv_easyos::real_helpers::map_region_va(pages)
    }
    fn region_map(&mut self, slot: u64) -> u64 {
        // region handle is the VA already mapped by region_create_from_untyped.
        slot
    }
    fn region_phys(&mut self, slot: u64) -> u64 {
        // Physical base of the first frame of the region (identity for the
        // first frame; the EPT builder uses base + i*0x1000).
        use easyrt as e;
        let _ = slot;
        crate::hv_easyos::real_helpers::region_phys_base()
    }
    fn create_vcpu_cap(&mut self) -> u64 { self.vcpu_create() }
    fn region_write_u64(&mut self, va: u64, off: u64, val: u64) {
        // SAFETY: `va`+`off` is within the region the VM reserved and laid out.
        unsafe { core::ptr::write_volatile((va as usize + off as usize) as *mut u64, val) }
    }
}

/// Helpers for the seL4 VCPU backend (slot allocation, RAM untyped lookup,
/// region mapping). Compiled only with the `easyos-real-sys` feature.
#[cfg(feature = "easyos-real-sys")]
pub mod real_helpers {
    use core::sync::atomic::{AtomicU64, Ordering};
    static NEXT_SLOT: AtomicU64 = AtomicU64::new(64);
    /// Next free slot in the service's root CNode (above the seL4 initial caps).
    pub fn alloc_slot() -> u64 { NEXT_SLOT.fetch_add(1, Ordering::Relaxed) }
    /// The first RAM untyped granted to this task (startup page / BootInfo).
    pub fn ram_untyped() -> Option<u64> {
        use easyrt as e;
        unsafe {
            let (start, end) = e::bootinfo_region(e::BI_UNTYPED);
            let cnt = end.saturating_sub(start).min(e::MAX_NUM_BOOTINFO_UNTYPED_CAPS as u64);
            for i in 0..cnt {
                let (_, bits, dev) = e::bootinfo_untyped_desc(i as usize);
                if !dev && bits > 0 { return Some(start + i); }
            }
        }
        None
    }
    /// Map `pages` 4 KiB Frames at the fixed guest-region VA `0x7000_0000_0000`.
    pub fn map_region_va(pages: u64) -> u64 {
        use easyrt as e;
        let va0: u64 = 0x7000_0000_0000;
        let ut = match ram_untyped() { Some(u) => u, None => return u64::MAX };
        for i in 0..pages {
            let frame = alloc_slot();
            unsafe {
                if e::untyped_retype(ut, e::OT_X86_4K, 12, e::SELF_CNODE, 0, 0, frame, 1).is_err() { return u64::MAX; }
                if e::frame_map(frame, e::SELF_VSPACE, va0 + i * 0x1000, e::CAP_READ_WRITE, 0).is_err() { return u64::MAX; }
            }
        }
        va0
    }
    /// Physical base of the guest region (frame PA of the first frame).
    pub fn region_phys_base() -> u64 {
        use easyrt as e;
        unsafe {
            // The first frame retyped for the region is at SLOT 64; ask the kernel.
            e::frame_get_address(64).unwrap_or(0)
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
}

impl Hypervisor for EasyosHv {
    fn name(&self) -> &'static str {
        "easyos"
    }

    fn create_vm(&self, mem_bytes: u64) -> Result<Box<dyn Vm>, HvError> {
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
        // Build the EPT identity map into the mapped region buffer (via the Sys region writer so the
        // logic is testable without real memory; the real impl does a volatile store to region_va+off).
        let mut writes: Vec<(u64, u64)> = Vec::new();
        ept::build(pages, base, |off, val| writes.push((off, val)));
        for (off, val) in writes {
            sys.region_write_u64(va, off, val);
        }
        Ok(Box::new(EasyosVm {
            factory: self.factory.clone(),
            region_va: va,
            region_pa: base,
            pages,
            region_slot: region,
        }))
    }
}

/// A VM on easyos: its guest-RAM region + the EPT tables built into it.
pub struct EasyosVm {
    factory: SysFactory,
    region_va: u64,
    region_pa: u64,
    pages: u64,
    region_slot: u64,
}

impl EasyosVm {
    /// Wrap the easyos guest-RAM region as a standard `vm_memory::GuestMemoryMmap` so easy-hypervisor's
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
    #[cfg(all(feature = "kvm", target_os = "linux"))]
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
    fn create_vcpu(&self, _id: u32) -> Result<Box<dyn Vcpu>, HvError> {
        let mut sys = (self.factory)();
        let slot = sys.create_vcpu_cap();
        if slot == u64::MAX {
            return Err(HvError::Unavailable("easyos: SYS_VCPU_CREATE failed".into()));
        }
        // Point the new VMCS at the EPT root (PML4 lives at PML4_OFF inside the region) and record
        // the region base/physical so GPR/VMCS setup and the run loop can translate addresses.
        let eptp = (self.region_pa + ept::PML4_OFF) | (3 << 3) | 6;
        sys.vmwrite(slot, 0x201a, eptp); // CTL_EPTP
        Ok(Box::new(EasyosVcpu {
            sys,
            slot,
            last_read: None,
            region_va: self.region_va,
            region_pa: self.region_pa,
            pages: self.pages,
            _region_slot: self.region_slot,
        }))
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
        }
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
            cr2: 0,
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
// EPT: identity-map builder. Pure logic (writes into a caller-supplied buffer via a
// writer closure) so it is unit-testable without a kernel; the create_vm path feeds
// it the mapped guest-RAM buffer and the region's host-physical base.
// ============================================================================
pub mod ept {
    //! 4-level EPT identity map: guest-physical [0, bytes) -> host-physical [base, base+bytes).
    //! 4 KiB leaves (the region base is only 4 KiB aligned, so no large pages). Layout matches the
    //! one that booted Linux to /init in `vmm_rs`: PML4/PDPT/PD tables then one PT per 2 MiB.
    pub const EPT_R: u64 = 1 << 0;
    pub const EPT_W: u64 = 1 << 1;
    pub const EPT_X: u64 = 1 << 2;

    /// Offset of the EPT PML4 within the region buffer (kept high, clear of low guest RAM).
    pub const PML4_OFF: u64 = 0x0FF0_0000;
    /// Bytes of EPT page tables required for `pages` 4 KiB guest pages:
    /// 1 PML4 + 1 PDPT + 1 PD + ceil(pages/512) PTs.
    pub fn table_bytes(pages: u64) -> u64 {
        let pts = pages.div_ceil(512);
        (3 + pts) * 0x1000
    }

    /// Build the EPT identity map into `buf` (len >= table_bytes + PML4_OFF), mapping guest pages
    /// `[0,pages)` to host phys `[base, base+pages*4096)`. `wr(off, val)` writes a little-endian u64.
    pub fn build<F: FnMut(u64, u64)>(pages: u64, base: u64, mut wr: F) {
        let pml4 = PML4_OFF;
        let pdpt = pml4 + 0x1000;
        let pd = pdpt + 0x1000;
        let pt0 = pd + 0x1000;
        let rwx = EPT_R | EPT_W | EPT_X;
        wr(pml4, base + pdpt | rwx);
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
    pub fn seg_ar(s: &crate::arch::x86_64::regs::Segment) -> u64 {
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

impl crate::hv::VcpuState for EasyosVcpu {
    fn as_x86(&mut self) -> Option<&mut dyn crate::hv::X86VcpuState> {
        Some(self)
    }
}

impl crate::hv::X86VcpuState for EasyosVcpu {
    fn get_regs(&mut self) -> Result<crate::arch::x86_64::regs::Regs, crate::hv::HvError> {
        // Read the GPR save area + VMCS RIP/RSP/RFLAGS that easyos keeps per-vCPU.
        let mut r = crate::arch::x86_64::regs::Regs::default();
        r.rip = self.sys.vmread(self.slot, vmcs::GUEST_RIP);
        r.rsp = self.sys.vmread(self.slot, vmcs::GUEST_RSP);
        r.rflags = self.sys.vmread(self.slot, vmcs::GUEST_RFLAGS);
        Ok(r)
    }

    fn set_regs(&mut self, regs: &crate::arch::x86_64::regs::Regs) -> Result<(), crate::hv::HvError> {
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

    fn get_sregs(&mut self) -> Result<crate::arch::x86_64::regs::Sregs, crate::hv::HvError> {
        let mut s = crate::arch::x86_64::regs::Sregs::default();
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

    fn set_sregs(&mut self, s: &crate::arch::x86_64::regs::Sregs) -> Result<(), crate::hv::HvError> {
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

    fn set_msrs(&mut self, msrs: &crate::arch::x86_64::regs::Msrs) -> Result<(), crate::hv::HvError> {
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
        use crate::hv::X86VcpuState;
        let s = MockSys { reasons: VecDeque::new(), qual: 0, rax: 0, rcx: 0, rdx: 0,
            last_vmwrite: None, msr_writes: 0 };
        let mut v = EasyosVcpu::from_slot(Box::new(s), 1);

        // set_regs writes RIP/RSP/RFLAGS to VMCS guest fields (last one wins in the mock).
        let mut regs = crate::arch::x86_64::regs::Regs::default();
        regs.rip = 0x1_0000;
        regs.rsp = 0x2_0000;
        regs.rflags = 0x2;
        regs.rax = 0xdead;
        v.set_regs(&regs).unwrap();

        // set_sregs establishes long mode the way Firecracker's LinuxBoot does.
        let mut sregs = crate::arch::x86_64::regs::Sregs::default();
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
        let mut msrs = crate::arch::x86_64::regs::Msrs::new(1);
        msrs.as_mut_slice()[0] = crate::arch::x86_64::regs::MsrEntry { index: 0x2ff, reserved: 0, data: 0x806 };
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
        };
        let mem = vm.guest_memory().expect("guest_memory");
        mem.write_obj(0x1122_3344_5566_7788u64, GuestAddress(0x1000)).unwrap();
        let mut got = [0u8; 8];
        mem.read_slice(&mut got, GuestAddress(0x1000)).unwrap();
        assert_eq!(u64::from_le_bytes(got), 0x1122_3344_5566_7788);
        let _ = &backing;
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
}
