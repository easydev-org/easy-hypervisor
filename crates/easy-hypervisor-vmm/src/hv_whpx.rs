//! Windows Hypervisor Platform (WHPX) backend for the [`crate::hv`] traits.
//!
//! This is the Windows sibling of `hv_kvm.rs`: the same [`Hypervisor`] / [`Vm`] / [`Vcpu`] /
//! [`VcpuState`] traits, driven by the WHPX API (`winhvplatform.dll`), so the vCPU loop, the device
//! model, the machine types and the snapshot/control plane run unchanged. Only this file knows
//! about `WHv*`.
//!
//! ## Mapping to KVM
//!
//! | KVM                                  | WHPX                                                    |
//! |--------------------------------------|---------------------------------------------------------|
//! | `/dev/kvm` + `KVM_CREATE_VM`         | `WHvCreatePartition` + `WHvSetupPartition`              |
//! | `KVM_SET_USER_MEMORY_REGION`         | `WHvMapGpaRange` / `WHvUnmapGpaRange`                   |
//! | `KVM_CREATE_VCPU` + `KVM_RUN`        | `WHvCreateVirtualProcessor` + `WHvRunVirtualProcessor`  |
//! | `KVM_GET/SET_REGS`                   | `WHvGet/SetVirtualProcessorRegisters` (GPR names)       |
//! | `KVM_GET/SET_SREGS`                  | same (segment/table/CR/EFER names)                      |
//! | `KVM_GET/SET_MSRS`                   | same (named MSR registers: EFER/PAT/STAR/LSTAR/MTRR…)   |
//! | `KVM_GET/SET_CPUID2`                 | intercept CPUID via `CpuidExitList`; answer on exit     |
//! | `KVM_SIGNAL_MSI`                     | `WHvRequestInterrupt` (decode MSI addr/data)            |
//! | in-kernel LAPIC                      | `WHvX64LocalApicEmulationModeX2Apic` (WHP LAPIC)        |
//! | userspace IOAPIC/PIC/PIT (split)     | same userspace models (WHP has no in-kernel IOAPIC/PIC) |
//! | `KVM_IRQFD` / `KVM_IOEVENTFD`        | no kernel bypass: the vCPU exit path services them      |
//! | `KVM_INTERRUPT` / irqfd wake         | `WHvRequestInterrupt` + `WHvCancelRunVirtualProcessor`  |
//! | `KVM_GET_CLOCK` / `KVM_SET_CLOCK`    | virtual TSC registers (`WHvX64RegisterTsc` / adjust)    |
//!
//! There is no in-kernel PIC/IOAPIC/PIT in WHPX, so this backend always runs the userspace
//! interrupt-controller models (the same `pit_pic` / `ioapic` code KVM uses under split-irqchip).
//! `init_irqchip` therefore enables the WHP LAPIC in x2APIC mode and reports success; the machine
//! treats it as split-irqchip.
//!
//! ## Differences that are inherent to the platform
//!
//! * **No irqfd/ioeventfd**: completing I/O or injecting an interrupt always goes through the
//!   backend API (`WHvRequestInterrupt`) and cancels a parked vCPU with
//!   `WHvCancelRunVirtualProcessor`. Functionally equivalent, fewer kernel-bypass optimizations.
//! * **MMIO is not auto-emulated**: `WHvRunVirtualProcessor` reports a `MemoryAccess` exit with the
//!   instruction bytes and GPA but does not advance RIP; this file decodes the (small) set of
//!   x86 memory-operand instructions the device model uses (MOV / MOVZX / MOVSX / MOV-imm) into
//!   the neutral [`hv::Exit`] and commits read results on the next entry. Port I/O is decoded from
//!   the `IoPortAccess` context.
//! * **Exception exits are off**, except the debug exception needed by the GDB stub; guest faults
//!   are handled by the Windows hypervisor.
//! * **Snapshots**: vCPU register/segment/MSR/FPU state is available; the WHP LAPIC state is read
//!   via `WHvGetVirtualProcessorInterruptControllerState2` (the KVM-compatible 1024-byte block
//!   layout, one 16-byte slot per APIC register). Dirty-page tracking is not used: snapshots copy
//!   guest RAM directly.

#![cfg(windows)]
#![allow(non_upper_case_globals)]

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use windows_sys::core::HRESULT;
use windows_sys::Win32::System::Hypervisor::*;

use crate::hv::{
    CpuidEntry, Exit, HvError, Hypervisor, IoAccess, IrqchipConfig, IrqchipState, MemorySlot,
    OwnedExit, Vcpu, VcpuDebug, VcpuState, Vm, X86VcpuState,
};
use crate::arch::x86_64::regs::{Dtable, Fpu, LapicState, Msrs, Regs, Segment, Sregs};

fn hr_err(what: &str, hr: HRESULT) -> HvError {
    HvError::Backend(format!("{what}: hr=0x{:08x}", hr as u32))
}

fn trace_enabled() -> bool {
    crate::envcfg::flag("EHYP_WHPX_TRACE")
}

/// Ring buffer of the last exits (EHYP_WHPX_RING): when a guest faults without an exit trace
/// budget, the exception handler can still see the last few exits that preceded it.
fn ring_enabled() -> bool {
    crate::envcfg::flag("EHYP_WHPX_RING")
}

static EXIT_RING: std::sync::Mutex<Option<std::collections::VecDeque<String>>> =
    std::sync::Mutex::new(None);

fn ring_record(desc: String) {
    if let Ok(mut g) = EXIT_RING.lock() {
        let q = g.get_or_insert_with(|| std::collections::VecDeque::with_capacity(64));
        if q.len() >= 64 {
            q.pop_front();
        }
        q.push_back(desc);
    }
}

/// Dump the exit ring (called from the CLI crash handler / on demand).
pub fn dump_exit_ring() -> Vec<String> {
    if let Ok(g) = EXIT_RING.lock() {
        if let Some(q) = g.as_ref() {
            return q.iter().cloned().collect();
        }
    }
    Vec::new()
}

/// Last WHPX API call in flight (only filled when EHYP_WHPX_TRACE is set). The CLI's Windows
/// crash handler prints it so an access violation inside WinHvPlatform can be tied to the call.
static LAST_CALL: std::sync::Mutex<String> = std::sync::Mutex::new(String::new());

pub fn last_call() -> String {
    LAST_CALL
        .try_lock()
        .map(|g| g.clone())
        .unwrap_or_else(|_| "?".to_string())
}

fn note_call(what: &str, detail: impl FnOnce() -> String) {
    if trace_enabled() {
        if let Ok(mut g) = LAST_CALL.lock() {
            *g = format!("{what} {}", detail());
        }
    }
}

fn ok(what: &str, hr: HRESULT) -> Result<(), HvError> {
    if hr >= 0 {
        Ok(())
    } else {
        tracing::warn!(what, hr = format!("{:#x}", hr as u32), "WHPX call failed");
        Err(hr_err(what, hr))
    }
}

/// 16-byte-aligned storage for `WHV_REGISTER_VALUE` arrays.
///
/// `WHV_REGISTER_VALUE` in windows-sys is a `#[repr(C)]` union whose largest member is
/// `WHV_UINT128` (two u64s), so its Rust alignment is only 8. WinHvPlatform (notably on Windows
/// Server 2025 / Windows 10) requires the register-value array passed to
/// WHvGet/SetVirtualProcessorRegisters to be 16-byte aligned: a misaligned array makes the call
/// fault inside winhvplatform.dll with 0xC0000005 (see the libkrun/smolvm report and the
/// MEASURED crash at WHvSetVirtualProcessorRegisters names=["0x2005"] during snapshot restore).
/// These helpers always hand WHP 16-byte-aligned heap storage.
#[repr(C, align(16))]
#[derive(Clone, Copy)]
struct RegVal([u8; 16]);

impl Default for RegVal {
    fn default() -> Self {
        RegVal([0u8; 16])
    }
}

impl RegVal {
    fn as_whv(&self) -> &WHV_REGISTER_VALUE {
        // SAFETY: WHV_REGISTER_VALUE is a 16-byte POD union; RegVal has the same size and is
        // 16-byte aligned.
        unsafe { &*(self.0.as_ptr() as *const WHV_REGISTER_VALUE) }
    }
    fn from_whv(v: &WHV_REGISTER_VALUE) -> Self {
        let mut r = RegVal::default();
        // SAFETY: both are 16-byte POD values.
        unsafe { std::ptr::copy_nonoverlapping(v as *const WHV_REGISTER_VALUE as *const u8, r.0.as_mut_ptr(), 16) };
        r
    }
}

fn aligned_vals(n: usize) -> Vec<RegVal> {
    vec![RegVal::default(); n.max(1)]
}

/// A heap buffer aligned to `align` bytes (for WHP state APIs that require page alignment).
struct AlignedBuf {
    ptr: *mut u8,
    len: usize,
    layout: std::alloc::Layout,
}

impl AlignedBuf {
    fn new(len: usize, align: usize) -> Self {
        let align = align.max(1);
        let len = len.max(1);
        let layout = std::alloc::Layout::from_size_align(len, align)
            .unwrap_or_else(|_| std::alloc::Layout::from_size_align(1, 1).unwrap());
        let ptr = unsafe { std::alloc::alloc_zeroed(layout) };
        AlignedBuf { ptr, len: layout.size(), layout }
    }
    fn as_mut_ptr(&mut self) -> *mut u8 {
        self.ptr
    }
    fn len(&self) -> usize {
        self.len
    }
    fn as_slice(&self) -> &[u8] {
        unsafe { std::slice::from_raw_parts(self.ptr, self.len) }
    }
    fn as_mut_slice(&mut self) -> &mut [u8] {
        unsafe { std::slice::from_raw_parts_mut(self.ptr, self.len) }
    }
}

impl Drop for AlignedBuf {
    fn drop(&mut self) {
        unsafe {
            std::alloc::dealloc(self.ptr, self.layout);
        }
    }
}

// ============================================================================================
// Hypervisor
// ============================================================================================

pub struct WhpxHv;

impl WhpxHv {
    /// Open the backend: verify the Windows Hypervisor Platform is present and usable.
    pub fn open() -> Result<Self, HvError> {
        let mut cap = WHV_CAPABILITY::default();
        let mut written: u32 = 0;
        let hr = unsafe {
            WHvGetCapability(
                WHvCapabilityCodeHypervisorPresent,
                &mut cap as *mut _ as *mut core::ffi::c_void,
                std::mem::size_of::<WHV_CAPABILITY>() as u32,
                &mut written,
            )
        };
        let present: i32 = if hr >= 0 { unsafe { cap.HypervisorPresent } } else { 0 };
        if hr < 0 {
            return Err(HvError::Unavailable(format!(
                "WHPX is not available (WHvGetCapability hr=0x{:08x}); enable the \
                 'Windows Hypervisor Platform' optional feature",
                hr as u32
            )));
        }
        if present == 0 {
            return Err(HvError::Unavailable(
                "WHPX hypervisor not present (HypervisorPlatform feature disabled?)".into(),
            ));
        }
        Ok(WhpxHv)
    }

    fn clock_khz() -> u32 {
        let mut freq: u64 = 0;
        let mut written: u32 = 0;
        let hr = unsafe {
            WHvGetCapability(
                WHvCapabilityCodeProcessorClockFrequency,
                &mut freq as *mut u64 as *mut core::ffi::c_void,
                std::mem::size_of::<u64>() as u32,
                &mut written,
            )
        };
        if hr >= 0 && freq > 0 {
            (freq / 1000) as u32
        } else {
            0
        }
    }
}

/// Enumerate the host-capability CPUID table through one temporary WHP partition (created with
/// one VP, queried for the leaves the closed CPU model builder consults, then torn down).
fn host_cpuid_table() -> Vec<CpuidEntry> {
    let mut entries = Vec::new();
    let mut part: WHV_PARTITION_HANDLE = 0;
    let hr = unsafe { WHvCreatePartition(&mut part) };
    if hr < 0 {
        tracing::warn!(hr = format!("{:#x}", hr as u32), "WHPX: host CPUID query partition create failed");
        return entries;
    }
    let count: u32 = 1;
    unsafe {
        WHvSetPartitionProperty(
            part,
            WHvPartitionPropertyCodeProcessorCount,
            &count as *const u32 as *const core::ffi::c_void,
            std::mem::size_of::<u32>() as u32,
        );
    }
    let hr = unsafe { WHvSetupPartition(part) };
    if hr < 0 {
        tracing::warn!(hr = format!("{:#x}", hr as u32), "WHPX: host CPUID query partition setup failed");
        unsafe { WHvDeletePartition(part) };
        return entries;
    }
    let vc = unsafe { WHvCreateVirtualProcessor(part, 0, 0) };
    if vc < 0 {
        tracing::warn!(hr = format!("{:#x}", vc as u32), "WHPX: host CPUID query VP create failed");
        unsafe { WHvDeletePartition(part) };
        return entries;
    }
    let mut push = |f: u32, i: u32| {
        let mut out = WHV_CPUID_OUTPUT::default();
        let hr = unsafe { WHvGetVirtualProcessorCpuidOutput(part, 0, f, i, &mut out) };
        if hr < 0 && f == 0 {
            tracing::warn!(hr = format!("{:#x}", hr as u32), "WHPX: host CPUID leaf 0 query failed");
        }
        if hr >= 0 {
            let mut e = CpuidEntry::default();
            e.function = f;
            e.index = i;
            // KVM_CPUID_FLAG_SIGNIFCANT_INDEX for leaves whose subleaves are distinct (cache 4,
            // topology 0xB, XSAVE 0xD). The shared model builder finds the XSAVE table by
            // function only, and the WHPX handle_cpuid matches exact (leaf, subleaf); without
            // the flag a guest CPUID(0xD, n) returned subleaf 0 for every n -> Linux reported
            // "AVX registers: struct is 256 bytes, cpu state 7 bytes" and refused to exec init.
            if matches!(f, 4 | 7 | 0xB | 0xD | 0x1F) {
                e.flags = 1;
            }
            e.eax = out.Eax;
            e.ebx = out.Ebx;
            e.ecx = out.Ecx;
            e.edx = out.Edx;
            entries.push(e);
        }
    };
    // Basic leaves the closed models read: 0, 1, 2, 4 (caches), 6, 7/0, 0xA, 0xD/0,1, 0x15, 0x16.
    push(0, 0);
    push(1, 0);
    push(2, 0);
    for i in 0..8 {
        push(4, i);
    }
    push(6, 0);
    push(7, 0);
    push(0xA, 0);
    for i in 0..64 {
        push(0xD, i);
    }
    push(0x15, 0);
    push(0x16, 0);
    // Extended leaves.
    push(0x8000_0000, 0);
    push(0x8000_0001, 0);
    push(0x8000_0002, 0);
    push(0x8000_0003, 0);
    push(0x8000_0004, 0);
    push(0x8000_0005, 0);
    push(0x8000_0006, 0);
    push(0x8000_0007, 0);
    push(0x8000_0008, 0);
    push(0x8000_001D, 0);
    push(0x8000_001E, 0);
    // KVM hypervisor leaves: WHPX has no native KVM leaves, but this backend services the
    // kvm-clock MSRs (MSR_KVM_SYSTEM_TIME/WALL_CLOCK, see write_pvclock_*) itself. Feed the
    // classic KVM signature + only the clocksource feature bits we implement (CLOCKSOURCE bit0,
    // CLOCKSOURCE2 bit3, CLOCKSOURCE_STABLE_BIT bit24) so the shared CPU model passes them to
    // the guest and Linux's kvmclock driver gives us an exact TSC rate (the host CPUID 0x15/0x16
    // path is Intel-only, and PIT calibration is unreliable when PIT reads are VM exits).
    drop(push);
    let mut e = CpuidEntry::default();
    e.function = 0x4000_0000;
    e.eax = 0x4000_0001;
    e.ebx = 0x4b4d_564b; // "KVMK"
    e.ecx = 0x564b_4d56; // "VMKV"
    e.edx = 0x0000_004d; // "M\0\0\0"
    entries.push(e);
    let mut e = CpuidEntry::default();
    e.function = 0x4000_0001;
    e.eax = 0x0100_0009;
    entries.push(e);
    unsafe {
        WHvDeleteVirtualProcessor(part, 0);
        WHvDeletePartition(part);
    }
    entries
}

impl Hypervisor for WhpxHv {
    fn name(&self) -> &'static str {
        "whpx"
    }

    fn create_vm(&self, _mem_bytes: u64) -> Result<Box<dyn Vm>, HvError> {
        let mut partition: WHV_PARTITION_HANDLE = 0;
        let hr = unsafe { WHvCreatePartition(&mut partition) };
        if hr < 0 {
            return Err(hr_err("WHvCreatePartition", hr));
        }
        let vm = WhpxVm::new(partition);
        if let Err(e) = vm.configure_partition() {
            unsafe { WHvDeletePartition(partition) };
            return Err(e);
        }
        Ok(Box::new(vm))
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
}

/// One mapped guest-memory range (from a `MemorySlot`).
#[derive(Clone, Copy)]
struct MappedRange {
    gpa: u64,
    len: u64,
    #[allow(dead_code)]
    hva: u64,
}

pub struct WhpxVm {
    partition: WHV_PARTITION_HANDLE,
    /// Created VP indices, for cancellation (kick) and partition teardown.
    vps: Mutex<Vec<u32>>,
    /// Mapped ranges keyed by KVM-style slot number, so replacing or deleting a slot unmaps the
    /// right GPA range (virtio-mem plugs/unplugs blocks via separate slots). Shared with the
    /// vCPUs so the kvm-clock MSR handler can write the per-vCPU pvclock page into guest RAM.
    mapped: Arc<Mutex<std::collections::HashMap<u32, MappedRange>>>,
    /// Per-VM MSI route table (gsi -> addr/data), consulted by `signal_msi` only for diagnostics;
    /// the device model hands us the final MSI address/data directly.
    routes: Mutex<std::collections::HashMap<u32, (u64, u32)>>,
    tsc_khz: u32,
    lapic_in_kernel: AtomicBool,
    /// Number of vCPUs created so far (kick cancels 0..count).
    vp_count: Arc<std::sync::atomic::AtomicU32>,
}

// The partition handle is an opaque pointer owned by this VM; WHP allows calls on it from any
// thread (serialized internally).
unsafe impl Send for WhpxVm {}
unsafe impl Sync for WhpxVm {}

impl WhpxVm {
    fn new(partition: WHV_PARTITION_HANDLE) -> Self {
        WhpxVm {
            partition,
            vps: Mutex::new(Vec::new()),
            mapped: Arc::new(Mutex::new(std::collections::HashMap::new())),
            routes: Mutex::new(std::collections::HashMap::new()),
            tsc_khz: WhpxHv::clock_khz(),
            lapic_in_kernel: AtomicBool::new(false),
            vp_count: Arc::new(std::sync::atomic::AtomicU32::new(1)),
        }
    }

    fn configure_partition(&self) -> Result<(), HvError> {
        let prop_size = std::mem::size_of::<WHV_PARTITION_PROPERTY>() as u32;

        // Processor count: vCPUs are created on demand, so ask for the largest count the host
        // accepts (the machine's vcpu count is not known at partition-creation time). Window's
        // WHvSetPartitionProperty expects the whole WHV_PARTITION_PROPERTY union buffer.
        let mut accepted = false;
        let mut last_hr = 0;
        for count in [64u32, 32, 16, 8, 4, 2, 1] {
            let mut prop = WHV_PARTITION_PROPERTY::default();
            prop.ProcessorCount = count;
            let hr = unsafe {
                WHvSetPartitionProperty(
                    self.partition,
                    WHvPartitionPropertyCodeProcessorCount,
                    &prop as *const _ as *const core::ffi::c_void,
                    prop_size,
                )
            };
            if hr >= 0 {
                accepted = true;
                break;
            }
            last_hr = hr;
        }
        if !accepted {
            return Err(hr_err("ProcessorCount", last_hr));
        }

        // Query features: LocalApicEmulation bit 1 of WHV_CAPABILITY_FEATURES.
        let mut feats = WHV_CAPABILITY_FEATURES::default();
        let mut written = 0u32;
        let hr = unsafe {
            WHvGetCapability(
                WHvCapabilityCodeFeatures,
                &mut feats as *mut _ as *mut core::ffi::c_void,
                std::mem::size_of::<WHV_CAPABILITY_FEATURES>() as u32,
                &mut written,
            )
        };
        let feats_raw = if hr >= 0 { unsafe { feats.AsUINT64 } } else { 0 };
        let local_apic = (feats_raw & (1 << 1)) != 0;

        // Enable the WHP in-kernel LAPIC in x2APIC mode when available; the IOAPIC/PIC/PIT stay in
        // userspace (the existing split-irqchip models).
        if local_apic {
            let mut prop = WHV_PARTITION_PROPERTY::default();
            prop.LocalApicEmulationMode = WHvX64LocalApicEmulationModeX2Apic;
            let hr = unsafe {
                WHvSetPartitionProperty(
                    self.partition,
                    WHvPartitionPropertyCodeLocalApicEmulationMode,
                    &prop as *const _ as *const core::ffi::c_void,
                    prop_size,
                )
            };
            if hr >= 0 {
                self.lapic_in_kernel.store(true, Ordering::Relaxed);
            } else {
                tracing::warn!(hr = format!("{:#x}", hr as u32), "WHPX: x2APIC mode unavailable; trying xAPIC");
                let mut prop = WHV_PARTITION_PROPERTY::default();
                prop.LocalApicEmulationMode = WHvX64LocalApicEmulationModeXApic;
                let hr = unsafe {
                    WHvSetPartitionProperty(
                        self.partition,
                        WHvPartitionPropertyCodeLocalApicEmulationMode,
                        &prop as *const _ as *const core::ffi::c_void,
                        prop_size,
                    )
                };
                if hr >= 0 {
                    self.lapic_in_kernel.store(true, Ordering::Relaxed);
                }
            }
        }

        // Extended VM exits: CPUID and MSR accesses must come to us (so the guest sees the CLOSED
        // CPU model and our MSR model, never the host's raw feature set).
        let mut prop = WHV_PARTITION_PROPERTY::default();
        prop.ExtendedVmExits = WHV_EXTENDED_VM_EXITS::default();
        // X64CpuidExit bit0, X64MsrExit bit1, HypercallExit bit5 (see WHV_EXTENDED_VM_EXITS).
        // Hypercall exits are needed because advertising KVM's paravirt leaf makes Linux's
        // ptp_kvm issue KVM_HC_CLOCK_PAIRING via vmcall; without the exit a vmcall is #UD in the
        // guest and kvm_arch_ptp_init() dies with a missing-opcode panic. We answer every
        // hypercall with -KVM_ENOSYS so the kernel treats KVM paravirt as unavailable.
        prop.ExtendedVmExits.AsUINT64 = 0b10_0011;
        ok(
            "ExtendedVmExits",
            unsafe {
                WHvSetPartitionProperty(
                    self.partition,
                    WHvPartitionPropertyCodeExtendedVmExits,
                    &prop as *const _ as *const core::ffi::c_void,
                    prop_size,
                )
            },
        )?;

        // CPUID exit list: every leaf the CPU model can define plus the extended/hypervisor ranges.
        let cpuid_leaves: [u32; 40] = [
            0x0, 0x1, 0x2, 0x4, 0x5, 0x6, 0x7, 0xa, 0xb, 0xd, 0x15, 0x16, 0x1f, 0x24, 0x29,
            0x4000_0000, 0x4000_0001, 0x4000_0010, 0x8000_0000, 0x8000_0001, 0x8000_0002,
            0x8000_0003, 0x8000_0004, 0x8000_0005, 0x8000_0006, 0x8000_0007, 0x8000_0008,
            0x8000_000a, 0x8000_001d, 0x8000_001e, 0x8000_0021, 0x8000_0022, 0xc000_0000,
            0xc000_0001, 0xc000_0002, 0xc000_0003, 0xc000_0004, 0x8000_001f, 0x8000_0020,
            0x12,
        ];
        ok(
            "CpuidExitList",
            unsafe {
                WHvSetPartitionProperty(
                    self.partition,
                    WHvPartitionPropertyCodeCpuidExitList,
                    cpuid_leaves.as_ptr() as *const core::ffi::c_void,
                    (cpuid_leaves.len() * std::mem::size_of::<u32>()) as u32,
                )
            },
        )?;

        // MSR exit bitmap: unhandled MSRs plus APICBASE/TSC writes come to us.
        let mut prop = WHV_PARTITION_PROPERTY::default();
        prop.X64MsrExitBitmap = WHV_X64_MSR_EXIT_BITMAP::default();
        prop.X64MsrExitBitmap.AsUINT64 = 0b1011; // UnhandledMsrs | TscMsrWrite | ApicBaseMsrWrite
        let hr = unsafe {
            WHvSetPartitionProperty(
                self.partition,
                WHvPartitionPropertyCodeX64MsrExitBitmap,
                &prop as *const _ as *const core::ffi::c_void,
                prop_size,
            )
        };
        if hr < 0 {
            tracing::warn!(hr = format!("{:#x}", hr as u32), "WHPX: X64MsrExitBitmap unsupported; MSR exits may be missing");
        }

        // No exception exits (guest faults are handled by the hypervisor).
        let mut prop = WHV_PARTITION_PROPERTY::default();
        prop.ExceptionExitBitmap = 0;
        let _ = unsafe {
            WHvSetPartitionProperty(
                self.partition,
                WHvPartitionPropertyCodeExceptionExitBitmap,
                &prop as *const _ as *const core::ffi::c_void,
                prop_size,
            )
        };

        // Processor features: take the host's supported bank set unchanged (the CLOSED CPU model is
        // enforced in CPUID/MSR handling, not by stripping hypervisor execution features).
        let mut pf = WHV_PROCESSOR_FEATURES_BANKS::default();
        pf.BanksCount = 2;
        let hr = unsafe {
            WHvGetCapability(
                WHvCapabilityCodeProcessorFeaturesBanks,
                &mut pf as *mut _ as *mut core::ffi::c_void,
                std::mem::size_of::<WHV_PROCESSOR_FEATURES_BANKS>() as u32,
                &mut written,
            )
        };
        if hr >= 0 {
            let mut prop = WHV_PARTITION_PROPERTY::default();
            prop.ProcessorFeaturesBanks = pf;
            let _ = unsafe {
                WHvSetPartitionProperty(
                    self.partition,
                    WHvPartitionPropertyCodeProcessorFeaturesBanks,
                    &prop as *const _ as *const core::ffi::c_void,
                    prop_size,
                )
            };
        }

        ok("WHvSetupPartition", unsafe { WHvSetupPartition(self.partition) })?;
        tracing::info!(
            lapic_in_kernel = self.lapic_in_kernel.load(Ordering::Relaxed),
            tsc_khz = self.tsc_khz,
            "WHPX partition ready"
        );
        Ok(())
    }

    fn unmap_slot(&self, slot: u32) {
        let prev = self.mapped.lock().unwrap_or_else(|e| e.into_inner()).remove(&slot);
        if let Some(r) = prev {
            // SAFETY: partition is valid and r describes a range this VM mapped; unmapping it is
            // the documented teardown operation.
            let _ = unsafe { WHvUnmapGpaRange(self.partition, r.gpa, r.len) };
        }
    }
    fn unmap_all(&self) {
        let all: Vec<MappedRange> =
            self.mapped.lock().unwrap_or_else(|e| e.into_inner()).drain().map(|(_, r)| r).collect();
        for r in all {
            // SAFETY: same as unmap_slot.
            let _ = unsafe { WHvUnmapGpaRange(self.partition, r.gpa, r.len) };
        }
    }
}

impl Drop for WhpxVm {
    fn drop(&mut self) {
        let vps: Vec<u32> = self.vps.lock().unwrap_or_else(|e| e.into_inner()).drain(..).collect();
        for id in vps {
            unsafe { WHvDeleteVirtualProcessor(self.partition, id) };
        }
        self.unmap_all();
        unsafe { WHvDeletePartition(self.partition) };
    }
}

impl Vm for WhpxVm {
    fn create_vcpu(&self, id: u32) -> Result<Box<dyn Vcpu>, HvError> {
        ok(
            "WHvCreateVirtualProcessor",
            unsafe { WHvCreateVirtualProcessor(self.partition, id, 0) },
        )?;
        let ids = self.vps.lock().unwrap_or_else(|e| e.into_inner());
        if !ids.contains(&id) {
            // Keep the list lock while pushing; drop after.
            drop(ids);
            self.vps.lock().unwrap_or_else(|e| e.into_inner()).push(id);
        }
        if id + 1 > self.vp_count.load(Ordering::Relaxed) {
            self.vp_count.store(id + 1, Ordering::Relaxed);
        }
        // Initial APIC id: the flat VP index in x2APIC mode; in xAPIC fallback the guest reads the
        // shifted value from the LAPIC id register, so seed it here (qemu does the same when the
        // in-kernel LAPIC is off).
        let _ = set_reg64(self.partition, id, WHvX64RegisterInitialApicId, id as u64);
        Ok(Box::new(WhpxVcpu::new(
            self.partition,
            id,
            self.tsc_khz,
            self.vp_count.clone(),
            self.mapped.clone(),
        )))
    }

    fn set_memory_slot(&self, slot: MemorySlot) -> Result<(), HvError> {
        // A zero-length slot deletes the previously mapped range for that slot; otherwise map the
        // range at the host address (replacing any previous mapping of the same slot).
        if slot.memory_size == 0 {
            self.unmap_slot(slot.slot);
            return Ok(());
        }
        // If the new range differs from the existing one for this slot: unmap any overlap with
        // OTHER slots first (WHP allows partial unmap; fall back to the whole previous range when
        // the host rejects a partial unmap), then map.
        let new_start = slot.guest_phys_addr;
        let new_end = new_start.saturating_add(slot.memory_size);
        let conflicts: Vec<(u32, MappedRange)> = {
            let m = self.mapped.lock().unwrap_or_else(|e| e.into_inner());
            m.iter()
                .filter(|(s, r)| {
                    **s != slot.slot && r.gpa < new_end && new_start < r.gpa.saturating_add(r.len)
                })
                .map(|(s, r)| (*s, *r))
                .collect()
        };
        for (sid, r) in conflicts {
            // SAFETY: r is a range this VM mapped.
            let hr = unsafe { WHvUnmapGpaRange(self.partition, r.gpa, r.len) };
            if hr < 0 {
                tracing::warn!(slot = sid, gpa = format!("{:#x}", r.gpa), "WHPX: unmap on slot replace failed");
            }
            self.mapped.lock().unwrap_or_else(|e| e.into_inner()).remove(&sid);
        }
        self.unmap_slot(slot.slot);
        let flags = WHvMapGpaRangeFlagRead | WHvMapGpaRangeFlagWrite | WHvMapGpaRangeFlagExecute;
        ok(
            "WHvMapGpaRange",
            unsafe {
                WHvMapGpaRange(
                    self.partition,
                    slot.userspace_addr as *const core::ffi::c_void,
                    slot.guest_phys_addr,
                    slot.memory_size,
                    flags,
                )
            },
        )?;
        self.mapped.lock().unwrap_or_else(|e| e.into_inner()).insert(
            slot.slot,
            MappedRange {
                gpa: slot.guest_phys_addr,
                len: slot.memory_size,
                hva: slot.userspace_addr,
            },
        );
        Ok(())
    }

    fn set_irq_line(&self, gsi: u32, _level: bool) -> Result<(), HvError> {
        // WHP has no in-kernel PIC/IOAPIC; with the userspace models the machine routes every
        // line through the userspace IOAPIC/PIC and calls `signal_msi` instead. A raw level assert
        // has no target here (inventing a vector would race the guest's own PIC/IOAPIC programming).
        Err(HvError::Unavailable(format!(
            "set_irq_line(gsi={gsi}): WHPX has no in-kernel PIC/IOAPIC; use the userspace irqchip path"
        )))
    }

    fn signal_msi(&self, addr: u64, data: u32) -> Result<(), HvError> {
        // Decode an x86 MSI message (address/data) into a WHV_INTERRUPT_CONTROL.
        let vector = data & 0xff;
        if vector == 0 {
            return Ok(());
        }
        let dest = ((addr >> 12) & 0xff) as u32;
        let dest_mode = ((addr >> 2) & 1) as i32;
        let trigger = ((data >> 15) & 1) as i32;
        let delivery = ((data >> 8) & 0x7) as i32;
        // _bitfield layout: Type:8, DestinationMode:4, TriggerMode:4, TargetVtl:8, Reserved:40.
        let bf: u64 = (delivery as u64 & 0xff)
            | ((dest_mode as u64 & 0xf) << 8)
            | ((trigger as u64 & 0xf) << 12)
            | (0u64 << 16);
        let ctl = WHV_INTERRUPT_CONTROL {
            _bitfield: bf,
            Destination: dest,
            Vector: vector,
        };
        ok(
            "WHvRequestInterrupt",
            unsafe {
                WHvRequestInterrupt(
                    self.partition,
                    &ctl as *const _,
                    std::mem::size_of::<WHV_INTERRUPT_CONTROL>() as u32,
                )
            },
        )?;
        // A vCPU parked in HLT (HaltSuspend) is not necessarily woken by WHvRequestInterrupt
        // alone (qemu's WHPX backend clears HaltSuspend manually for the same reason). Clear the
        // HaltSuspend bit on the destination VP (or every VP for a broadcast) so the interrupt is
        // delivered.
        let targets: Vec<u32> = {
            let vps = self.vps.lock().unwrap_or_else(|e| e.into_inner()).clone();
            if dest == 0xff || dest == 0xffff_ffff {
                vps
            } else {
                vps.into_iter().filter(|vp| *vp == dest).collect()
            }
        };
        for vp in targets {
            if let Ok(cur) = get_reg64(self.partition, vp, WHvRegisterInternalActivityState) {
                if cur & 2 != 0 {
                    let _ = set_reg64(
                        self.partition,
                        vp,
                        WHvRegisterInternalActivityState,
                        cur & !2,
                    );
                }
            }
        }
        Ok(())
    }

    fn set_msi_route(&self, gsi: u32, addr: u64, data: u32) -> Result<(), HvError> {
        self.routes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(gsi, (addr, data));
        Ok(())
    }

    fn remove_msi_route(&self, gsi: u32) -> Result<(), HvError> {
        self.routes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&gsi);
        Ok(())
    }

    fn get_irqchip_state(&self, kind: u32) -> Result<IrqchipState, HvError> {
        // PIC and IOAPIC are userspace models; only the LAPIC is in WHP, exposed per-vCPU via the
        // vCPU state surface. Return empty for the others (snapshot records nothing for them here;
        // the userspace Devices snapshot saves them).
        let _ = kind;
        Ok(Vec::new())
    }

    fn set_irqchip_state(&self, _kind: u32, _state: &[u8]) -> Result<(), HvError> {
        Ok(())
    }

    fn get_clock_state(&self) -> Result<Vec<u8>, HvError> {
        // Opaque clock blob: the virtual TSC of VP 0 (8 bytes LE), restored before vCPUs resume.
        let tsc = get_reg64(self.partition, 0, WHvX64RegisterTsc)?;
        Ok(tsc.to_le_bytes().to_vec())
    }

    fn set_clock_state(&self, state: &[u8]) -> Result<(), HvError> {
        if state.len() != 8 {
            return Err(HvError::Backend("whpx: bad clock state length".into()));
        }
        let tsc = u64::from_le_bytes(state.try_into().unwrap_or([0; 8]));
        // Setting WHvX64RegisterTsc requires the partition clock to be suspended first (qemu's
        // whpx_set_tsc does exactly this): without WHvSuspendPartitionTime the write crashes
        // WinHvPlatform on Windows Server 2025. The partition resumes automatically when the
        // first vCPU runs after the restore.
        note_call("WHvSuspendPartitionTime", || format!("tsc={:#x}", tsc));
        let hr = unsafe { WHvSuspendPartitionTime(self.partition) };
        if hr < 0 {
            tracing::warn!(hr = format!("{:#x}", hr as u32), "WHvSuspendPartitionTime failed before TSC restore");
        }
        set_reg64(self.partition, 0, WHvX64RegisterTsc, tsc)
    }

    fn guest_clock_ns(&self) -> Option<u64> {
        // Query the current virtual TSC of VP 0 and convert with the host clock frequency.
        let tsc = get_reg64(self.partition, 0, WHvX64RegisterTsc).ok()?;
        let khz = self.tsc_khz as u64;
        if khz == 0 {
            return Some(tsc);
        }
        Some(tsc * 1_000_000 / khz)
    }

    fn init_irqchip(&self, cfg: &IrqchipConfig) -> Result<(), HvError> {
        // WHP has no in-kernel PIC/IOAPIC/PIT. The machine's split-irqchip models cover them; this
        // call exists so `setup_irqchip` succeeds and TSC-deadline availability is reported.
        tracing::info!(
            split = cfg.split,
            pit_userspace = !self.lapic_in_kernel.load(Ordering::Relaxed),
            "WHPX: userspace IOAPIC/PIC/PIT + WHP LAPIC"
        );
        Ok(())
    }

    fn tsc_deadline_timer(&self) -> bool {
        // Do NOT advertise CPUID leaf 1 ECX bit24: WHP's emulated LAPIC does not accept the
        // runtime IA32_TSC_DEADLINE MSR write (WHvX64RegisterTscDeadline fails with
        // WHV_E_INVALID_REGISTER_VALUE on this Windows build, and a reset-time 0 write crashed
        // WinHvPlatform). With the bit clear Linux uses the LAPIC timer (LVT timer), which WHP
        // emulates in-kernel; KVM's TSC-deadline is a KVM-specific optimisation that degrades
        // semantically to the APIC timer here.
        false
    }

    fn requires_userspace_irqchip(&self) -> bool {
        // WHPX has no in-kernel PIC/IOAPIC/PIT; the machine must run the userspace models.
        true
    }

    fn raw_id(&self) -> i64 {
        self.partition as isize as i64
    }
}

// Bitfield helpers for the WHV structures whose fields windows-sys represents as `_bitfield`.
// Layout follows the Windows ABI (low bits first, as declared in WinHvPlatformDefs.h).

fn seg_attrs(s: &Segment) -> u16 {
    let mut v: u16 = 0;
    v |= (s.type_ as u16) & 0xf;
    v |= ((s.s as u16) & 1) << 4;
    v |= ((s.dpl as u16) & 3) << 5;
    v |= ((s.present as u16) & 1) << 7;
    v |= ((s.avl as u16) & 1) << 12;
    v |= ((s.l as u16) & 1) << 13;
    v |= ((s.db as u16) & 1) << 14;
    v |= ((s.g as u16) & 1) << 15;
    v
}

fn to_whv_seg(s: &Segment) -> WHV_X64_SEGMENT_REGISTER {
    let mut out = WHV_X64_SEGMENT_REGISTER::default();
    out.Base = s.base;
    out.Limit = s.limit;
    out.Selector = s.selector;
    out.Anonymous.Attributes = seg_attrs(s);
    out
}

fn from_whv_seg(w: &WHV_X64_SEGMENT_REGISTER) -> Segment {
    let a = unsafe { w.Anonymous.Attributes };
    Segment {
        base: w.Base,
        limit: w.Limit,
        selector: w.Selector,
        type_: (a & 0xf) as u8,
        s: ((a >> 4) & 1) as u8,
        dpl: ((a >> 5) & 3) as u8,
        present: ((a >> 7) & 1) as u8,
        avl: ((a >> 12) & 1) as u8,
        l: ((a >> 13) & 1) as u8,
        db: ((a >> 14) & 1) as u8,
        g: ((a >> 15) & 1) as u8,
        unusable: if ((a >> 7) & 1) == 0 { 1 } else { 0 },
        padding: 0,
    }
}

/// Register names for the 18 GPR/instruction registers in `Regs` field order.
const GPR_NAMES: [WHV_REGISTER_NAME; 18] = [
    WHvX64RegisterRax,
    WHvX64RegisterRbx,
    WHvX64RegisterRcx,
    WHvX64RegisterRdx,
    WHvX64RegisterRsi,
    WHvX64RegisterRdi,
    WHvX64RegisterRsp,
    WHvX64RegisterRbp,
    WHvX64RegisterR8,
    WHvX64RegisterR9,
    WHvX64RegisterR10,
    WHvX64RegisterR11,
    WHvX64RegisterR12,
    WHvX64RegisterR13,
    WHvX64RegisterR14,
    WHvX64RegisterR15,
    WHvX64RegisterRip,
    WHvX64RegisterRflags,
];

fn get_regs_impl(part: WHV_PARTITION_HANDLE, vp: u32, names: &[WHV_REGISTER_NAME]) -> Result<Vec<WHV_REGISTER_VALUE>, HvError> {
    note_call("WHvGetVirtualProcessorRegisters", || {
        format!(
            "vp={vp} names={:?}",
            names.iter().map(|n| format!("{:#x}", n)).collect::<Vec<_>>()
        )
    });
    // 16-byte-aligned storage: WinHvPlatform faults on a misaligned value array.
    let mut vals = aligned_vals(names.len());
    let hr = unsafe {
        WHvGetVirtualProcessorRegisters(
            part,
            vp,
            names.as_ptr(),
            names.len() as u32,
            vals.as_mut_ptr() as *mut WHV_REGISTER_VALUE,
        )
    };
    ok("WHvGetVirtualProcessorRegisters", hr)?;
    Ok(vals.iter().map(|r| *r.as_whv()).collect())
}

fn set_regs_impl(part: WHV_PARTITION_HANDLE, vp: u32, names: &[WHV_REGISTER_NAME], vals: &[WHV_REGISTER_VALUE]) -> Result<(), HvError> {
    note_call("WHvSetVirtualProcessorRegisters", || {
        format!(
            "vp={vp} names={:?} vals={:?}",
            names.iter().map(|n| format!("{:#x}", n)).collect::<Vec<_>>(),
            vals.iter().map(|v| format!("{:#x}", unsafe { v.Reg64 })).collect::<Vec<_>>()
        )
    });
    // Copy into a 16-byte-aligned array: the caller's Vec/slice is only 8-byte aligned.
    let aligned: Vec<RegVal> = vals.iter().map(RegVal::from_whv).collect();
    let hr = unsafe {
        WHvSetVirtualProcessorRegisters(
            part,
            vp,
            names.as_ptr(),
            names.len() as u32,
            aligned.as_ptr() as *const WHV_REGISTER_VALUE,
        )
    };
    ok("WHvSetVirtualProcessorRegisters", hr)
}

fn get_reg64(part: WHV_PARTITION_HANDLE, vp: u32, name: WHV_REGISTER_NAME) -> Result<u64, HvError> {
    let v = get_regs_impl(part, vp, &[name])?;
    Ok(unsafe { v[0].Reg64 })
}

fn set_reg64(part: WHV_PARTITION_HANDLE, vp: u32, name: WHV_REGISTER_NAME, val: u64) -> Result<(), HvError> {
    let mut v = WHV_REGISTER_VALUE::default();
    v.Reg64 = val;
    set_regs_impl(part, vp, &[name], &[v])
}

// ============================================================================================
// vCPU
// ============================================================================================

/// Result of one REP INS/OUTS iteration.
enum StringIo {
    Yield,
    Out { port: u16, data: Vec<u8> },
    In { port: u16, size: usize },
}

/// One decoded MMIO/port read result waiting to be committed on the next guest entry.
enum PendingRead {
    None,
    /// Write `data` into GPR `reg` (index 0..16 in x86 order: rax..r15), `size` bytes. `src`: 0 =
    /// use `data`, 1 = read back from `io_buf`, 2 = read back from `mmio_buf`. `zx`: true when
    /// the instruction zero-extends the result to the full 64-bit register (MOVZX/MOVSX/MOV to a
    /// 32-bit register, and 32-bit operands which always clear the upper half); false keeps the
    /// upper bits (8/16-bit MOV).
    Gpr { reg: u8, size: u8, data: Vec<u8>, src: u8, zx: bool },
    /// An MMIO ALU operation (ADD/OR/ADC/SBB/AND/SUB/XOR/CMP/TEST/NOT/NEG/INC/DEC): the device
    /// read the memory operand; `apply_pending` computes the result + flags and writes it to
    /// the destination register, memory (`pending_rmw`), or only RFLAGS.
    Alu {
        op: AluOp,
        size: u8,
        /// Memory operand is the lhs (r/m, r forms); else the lhs comes from `lhs_reg` (r, r/m).
        lhs_mem: bool,
        lhs_reg: Option<u8>,
        rhs: AluRhs,
        dst: AluDst,
        is_test: bool,
    },
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AluOp { Add, Or, Adc, Sbb, And, Sub, Xor, Cmp, Not, Neg, Inc, Dec }

#[derive(Clone, Copy)]
enum AluRhs { Imm(u64), Reg(u8), Mem }

#[derive(Clone, Copy, PartialEq, Eq)]
enum AluDst { Flags, Reg(u8), Mem }

/// One pending REP MOVS iteration. When the source is the MMIO exit (`src_mmio`), the device
/// read fills `io_buf` and `apply_pending` stores it at `other_gpa` (ES:RDI). When the
/// destination is the MMIO exit, `apply_pending` only advances RSI/RDI/RCX/RIP; the write data
/// was already read from `other_gpa` (DS:RSI) by the caller.
#[derive(Clone, Copy)]
struct MovsState {
    other_gpa: u64,
    src_mmio: bool,
    size: usize,
    next_rsi: u64,
    next_rdi: u64,
    next_rcx: u64,
    next_rip: u64,
}

/// One pending REP INS guest-memory store.
#[derive(Clone, Copy)]
struct StringIn {
    gpa: u64,
    size: usize,
    next_rdi: u64,
    next_rcx: u64,
    next_rip: u64,
}

/// The WHV register indices for the general registers in x86 encoding order.
const GPR_REG_ORDER: [WHV_REGISTER_NAME; 16] = [
    WHvX64RegisterRax,
    WHvX64RegisterRcx,
    WHvX64RegisterRdx,
    WHvX64RegisterRbx,
    WHvX64RegisterRsp,
    WHvX64RegisterRbp,
    WHvX64RegisterRsi,
    WHvX64RegisterRdi,
    WHvX64RegisterR8,
    WHvX64RegisterR9,
    WHvX64RegisterR10,
    WHvX64RegisterR11,
    WHvX64RegisterR12,
    WHvX64RegisterR13,
    WHvX64RegisterR14,
    WHvX64RegisterR15,
];

pub struct WhpxVcpu {
    partition: WHV_PARTITION_HANDLE,
    vp_index: u32,
    tsc_khz: u32,
    /// Shared count of created vCPUs (bounded kick loop).
    vp_count: Arc<std::sync::atomic::AtomicU32>,
    /// Guest-memory mappings (GPA -> host VA) shared with the VM, used by the kvm-clock MSR
    /// emulation to publish the pvclock pages.
    mapped: Arc<Mutex<std::collections::HashMap<u32, MappedRange>>>,
    cpuid: Vec<CpuidEntry>,
    /// Pending RIP value to apply before the next entry (after an I/O or MMIO exit).
    pending_rip: Option<u64>,
    /// Pending read result to apply before the next entry (PIO/MMIO read servicing).
    pending_read: PendingRead,
    /// The exit context returned by the last `run()`; kept for `commit_read` / diagnostics.
    exit_ctx: Box<WHV_RUN_VP_EXIT_CONTEXT>,
    /// Scratch data buffer backing the borrowed `Exit` returned from `run()`.
    io_buf: [u8; 8],
    mmio_buf: Vec<u8>,
    /// Whether `run()` has a live borrowed exit (so `commit_read` applies to it).
    last_exit_is_io_read: bool,
    ctl: Option<Arc<crate::control::VmContext>>,
    reset_gen_seen: u64,
    is_bsp: bool,
    /// Optional GDB stub hook: when set, exception exits are requested and reported as Yield.
    #[allow(dead_code)]
    debug_armed: bool,
    /// Last observed guest RIP/RSP/RFLAGS for `debug_snapshot` without an extra register call.
    last_rip: u64,
    last_rflags: u64,
    /// Diagnostic exit trace budget (EHYP_WHPX_TRACE).
    trace_remaining: u32,
    /// True while the vCPU is parked in WHP HaltSuspend (spin-guard for repeated HLT exits).
    halt_pending: bool,
    /// Pending register updates (RSI/RDI/RCX/RIP for a REP string port I/O iteration) applied
    /// together with the pending read at the top of the next `run`.
    pending_regs: Vec<(WHV_REGISTER_NAME, u64)>,
    /// A pending guest-memory store from a REP INS iteration: the device wrote the port value into
    /// `io_buf`; `apply_pending` writes it to `gpa` and updates RDI/RCX/RIP.
    pending_string_in: Option<StringIn>,
    /// Guest-physical address of the last MMIO exit (for ALU read-modify-write write-back).
    last_mmio_addr: u64,
    /// A pending REP MOVS iteration: after the MMIO read at DS:RSI is serviced into `io_buf`,
    /// `apply_pending` writes it to ES:RDI, advances RSI/RDI/RCX and (when RCX hits 0) RIP.
    pending_movs: Option<MovsState>,
    /// A pending MMIO write-back from a read-modify-write ALU instruction (e.g. `ADD [mem], reg`):
    /// `apply_pending` computed the value; `run`/`run_owned` emit the write exit before entering
    /// the guest again.
    pending_rmw: Option<(u64, [u8; 8], usize)>,
    /// Software-emulated IA32_APIC_BASE. WHvX64RegisterApicBase reads/writes crash
    /// WinHvPlatform on Windows Server 2025 (measured: read -> 0xC0000005 reading -1; same
    /// class as Tsc/MtrrDefType), so we keep the value ourselves and answer reads/writes
    /// without touching WHP. The WHP in-kernel LAPIC is always enabled independent of this
    /// value (it is configured via LocalApicEmulationMode at partition setup), and the BSP bit
    /// is fixed per vCPU.
    apic_base: u64,
}

unsafe impl Send for WhpxVcpu {}

impl WhpxVcpu {
    fn new(
        partition: WHV_PARTITION_HANDLE,
        vp_index: u32,
        tsc_khz: u32,
        vp_count: Arc<std::sync::atomic::AtomicU32>,
        mapped: Arc<Mutex<std::collections::HashMap<u32, MappedRange>>>,
    ) -> Self {
        WhpxVcpu {
            partition,
            vp_index,
            tsc_khz,
            vp_count,
            mapped,
            cpuid: Vec::new(),
            pending_rip: None,
            pending_read: PendingRead::None,
            exit_ctx: Box::new(unsafe { std::mem::zeroed() }),
            io_buf: [0u8; 8],
            mmio_buf: vec![0u8; 8],
            last_exit_is_io_read: false,
            ctl: None,
            reset_gen_seen: 0,
            is_bsp: vp_index == 0,
            debug_armed: false,
            last_rip: 0,
            last_rflags: 0,
            trace_remaining: if trace_enabled() {
                crate::envcfg::get("EHYP_WHPX_TRACE_N")
                    .and_then(|v| v.parse::<u32>().ok())
                    .unwrap_or(400)
            } else {
                0
            },
            halt_pending: false,
            pending_regs: Vec::new(),
            pending_string_in: None,
            pending_movs: None,
            last_mmio_addr: 0,
            pending_rmw: None,
            apic_base: if vp_index == 0 { 0x0000_0900 } else { 0x0000_0800 },
        }
    }

    /// Suspend the vCPU in HLT (WHP `HaltSuspend`): WHvRunVirtualProcessor then blocks until a
    /// WHvRequestInterrupt (LAPIC interrupt from a device/timer) wakes it or a cancellation
    /// (`kick_cb`, returning WHvRunVpExitReasonCanceled) interrupts it. Returns true when the
    /// register write succeeded. Returns false if WHP did not accept the write (then the caller
    /// falls back to briefly parking the thread instead of spinning).
    fn suspend_in_hlt(&self) -> bool {
        let Ok(cur) = get_reg64(self.partition, self.vp_index, WHvRegisterInternalActivityState)
        else {
            return false;
        };
        // WHV_INTERNAL_ACTIVITY_REGISTER: bit0 StartupSuspend, bit1 HaltSuspend, bit2 IdleSuspend.
        let want = (cur & !0b111) | (1 << 1);
        set_reg64(self.partition, self.vp_index, WHvRegisterInternalActivityState, want).is_ok()
    }

    /// Apply pending RIP update and pending read data to the guest before re-entering.
    fn apply_pending(&mut self) -> Result<(), HvError> {
        let mut names: Vec<WHV_REGISTER_NAME> = Vec::new();
        let mut vals: Vec<WHV_REGISTER_VALUE> = Vec::new();
        if let Some(rip) = self.pending_rip.take() {
            let mut v = WHV_REGISTER_VALUE::default();
            v.Reg64 = rip;
            names.push(WHvX64RegisterRip);
            vals.push(v);
        }
        let pending = std::mem::replace(&mut self.pending_read, PendingRead::None);
        if let PendingRead::Alu { op, size, lhs_mem, lhs_reg, rhs, dst, is_test } = pending {
            let n = (size as usize).min(self.mmio_buf.len());
            let mut mem: u64 = 0;
            for k in 0..n {
                mem |= (self.mmio_buf[k] as u64) << (8 * k);
            }
            let mask: u64 = if size >= 8 { u64::MAX } else { (1u64 << (8 * size as u32)) - 1 };
            let lhs = if lhs_mem {
                mem & mask
            } else {
                let r = lhs_reg.unwrap_or(0);
                get_reg64(self.partition, self.vp_index, GPR_REG_ORDER[r as usize & 15])? & mask
            };
            let rhs_v = match rhs {
                AluRhs::Imm(v) => v & mask,
                AluRhs::Reg(r) => get_reg64(self.partition, self.vp_index, GPR_REG_ORDER[r as usize & 15])? & mask,
                AluRhs::Mem => mem & mask,
            };
            let (res, cf, of) = alu_result(op, lhs, rhs_v, size, is_test);
            if !matches!(op, AluOp::Not | AluOp::Neg | AluOp::Inc | AluOp::Dec) {
                // Logical/arithmetic ops set CF/PF/AF/ZF/SF/OF; NOT/INC/DEC preserve CF.
                let zf = res == 0;
                let sf = (res >> (size as u32 * 8 - 1)) & 1 != 0;
                let pf = (res as u8).count_ones() % 2 == 0;
                let mut rflags = get_reg64(self.partition, self.vp_index, WHvX64RegisterRflags)?;
                rflags &= !((1 << 0) | (1 << 2) | (1 << 4) | (1 << 6) | (1 << 7) | (1 << 11));
                if cf { rflags |= 1 << 0; }
                if pf { rflags |= 1 << 2; }
                if zf { rflags |= 1 << 6; }
                if sf { rflags |= 1 << 7; }
                if of { rflags |= 1 << 11; }
                let mut fv = WHV_REGISTER_VALUE::default();
                fv.Reg64 = rflags;
                names.push(WHvX64RegisterRflags);
                vals.push(fv);
            } else {
                let zf = res == 0;
                let sf = (res >> (size as u32 * 8 - 1)) & 1 != 0;
                let pf = (res as u8).count_ones() % 2 == 0;
                let mut rflags = get_reg64(self.partition, self.vp_index, WHvX64RegisterRflags)?;
                rflags &= !((1 << 2) | (1 << 6) | (1 << 7) | (1 << 11));
                if pf { rflags |= 1 << 2; }
                if zf { rflags |= 1 << 6; }
                if sf { rflags |= 1 << 7; }
                if of { rflags |= 1 << 11; }
                let mut fv = WHV_REGISTER_VALUE::default();
                fv.Reg64 = rflags;
                names.push(WHvX64RegisterRflags);
                vals.push(fv);
            }
            match dst {
                AluDst::Flags => {}
                AluDst::Reg(r) => {
                    let rn = GPR_REG_ORDER[r as usize & 15];
                    let cur = get_reg64(self.partition, self.vp_index, rn)?;
                    let mut v = WHV_REGISTER_VALUE::default();
                    v.Reg64 = merge_partial(cur, &res.to_le_bytes()[..size as usize], size, size == 4);
                    names.push(rn);
                    vals.push(v);
                }
                AluDst::Mem => {
                    let mut bytes = [0u8; 8];
                    bytes[..n].copy_from_slice(&res.to_le_bytes()[..n]);
                    self.pending_rmw = Some((self.last_mmio_addr, bytes, n));
                }
            }
        } else if let PendingRead::Gpr { reg, size, data, src, zx } = pending {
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
                let rn = GPR_REG_ORDER[(reg as usize) & 15];
                let cur = get_reg64(self.partition, self.vp_index, rn)?;
                let mut v = WHV_REGISTER_VALUE::default();
                v.Reg64 = merge_partial(cur, &data, size, zx);
                names.push(rn);
                vals.push(v);
            }
        }
        for (n, v) in self.pending_regs.drain(..) {
            let mut val = WHV_REGISTER_VALUE::default();
            val.Reg64 = v;
            names.push(n);
            vals.push(val);
        }
        if let Some(si) = self.pending_string_in.take() {
            // The device wrote the port value into `io_buf` during dispatch (owned or borrowed
            // path). Store it at ES:RDI, then advance RDI/RCX (and RIP when the count reaches 0).
            let n = si.size.min(self.io_buf.len());
            if let Some(hva) = self.gpa_to_hva(si.gpa, n) {
                // SAFETY: hva points at n bytes of mapped guest RAM.
                unsafe { std::ptr::copy_nonoverlapping(self.io_buf.as_ptr(), hva, n) };
            } else {
                tracing::warn!(gpa = format!("{:#x}", si.gpa), "WHPX REP INS: target GPA unmapped");
            }
            let mut rdi = WHV_REGISTER_VALUE::default();
            rdi.Reg64 = si.next_rdi;
            names.push(WHvX64RegisterRdi);
            vals.push(rdi);
            let mut rcx = WHV_REGISTER_VALUE::default();
            rcx.Reg64 = si.next_rcx;
            names.push(WHvX64RegisterRcx);
            vals.push(rcx);
            if si.next_rcx == 0 {
                let mut rip = WHV_REGISTER_VALUE::default();
                rip.Reg64 = si.next_rip;
                names.push(WHvX64RegisterRip);
                vals.push(rip);
            }
        }
        if let Some(mv) = self.pending_movs.take() {
            if mv.src_mmio {
                // The device read the source into `io_buf`; store it at ES:RDI and advance.
                let n = mv.size.min(self.io_buf.len());
                if let Some(hva) = self.gpa_to_hva(mv.other_gpa, n) {
                    // SAFETY: hva points at n bytes of mapped guest RAM.
                    unsafe { std::ptr::copy_nonoverlapping(self.io_buf.as_ptr(), hva, n) };
                } else {
                    tracing::warn!(gpa = format!("{:#x}", mv.other_gpa), "WHPX MOVS: destination GPA unmapped");
                }
            }
            for (reg, val) in [
                (WHvX64RegisterRsi, mv.next_rsi),
                (WHvX64RegisterRdi, mv.next_rdi),
                (WHvX64RegisterRcx, mv.next_rcx),
            ] {
                let mut v = WHV_REGISTER_VALUE::default();
                v.Reg64 = val;
                names.push(reg);
                vals.push(v);
            }
            if mv.next_rcx == 0 {
                let mut rip = WHV_REGISTER_VALUE::default();
                rip.Reg64 = mv.next_rip;
                names.push(WHvX64RegisterRip);
                vals.push(rip);
            }
        }
        if !names.is_empty() {
            set_regs_impl(self.partition, self.vp_index, &names, &vals)?;
        }
        Ok(())
    }

    /// One iteration of a REP INS/OUTS (string port I/O) exit.
    ///
    /// WHP reports the string-port exit with `AccessInfo.StringOp = 1` and the architectural
    /// RSI/RDI/RCX/Rax snapshot. WinHvPlatform does not emulate the instruction itself (qemu runs
    /// its x86 emulator for the same exit), so we do one element per exit: emit a normal PIO
    /// exit for the element, advance RSI (OUTS) or RDI (INS) by `size`, decrement RCX, and
    /// advance RIP past the instruction when RCX reaches 0. OVMF uses REP OUTS to write the
    /// fw_cfg data port (0x511) and the ACPI table-loader script, so this is required for any
    /// UEFI boot under WHPX.
    fn string_portio(&mut self, ctx: &WHV_X64_IO_PORT_ACCESS_CONTEXT) -> Result<StringIo, HvError> {
        let access = unsafe { ctx.AccessInfo.AsUINT32 };
        let is_write = access & 1 != 0;
        let size = (((access >> 1) & 7) as usize).clamp(1, 8);
        let port = ctx.PortNumber;
        let len = {
            let l = self.instr_len() as u64;
            if l != 0 {
                l
            } else {
                let mut tmp = WHV_MEMORY_ACCESS_CONTEXT::default();
                tmp.InstructionByteCount = ctx.InstructionByteCount;
                tmp.InstructionBytes = ctx.InstructionBytes;
                self.decode_mmio_access(&tmp).map(|d| d.len as u64).unwrap_or(1)
            }
        };
        let rip = self.exit_ctx.VpContext.Rip;
        let rcx = ctx.Rcx;
        if rcx == 0 {
            // REP with a zero count is a no-op (the CPU normally would not exit at all).
            self.pending_rip = Some(rip + len);
            return Ok(StringIo::Yield);
        }
        let df = self.exit_ctx.VpContext.Rflags & (1 << 10) != 0;
        let delta: u64 = if df { (size as u64).wrapping_neg() } else { size as u64 };
        let next_rcx = rcx - 1;
        let next_rip = rip + len;
        if is_write {
            let gva = ctx.Ds.Base.wrapping_add(ctx.Rsi);
            let gpa = self.translate_gva(gva, WHvTranslateGvaFlagValidateRead)?;
            let mut bytes = [0u8; 8];
            if let Some(hva) = self.gpa_to_hva(gpa, size) {
                // SAFETY: hva points at `size` bytes of mapped guest RAM.
                unsafe { std::ptr::copy_nonoverlapping(hva, bytes.as_mut_ptr(), size) };
            } else {
                tracing::warn!(gpa = format!("{:#x}", gpa), "WHPX REP OUTS: source GPA unmapped");
                return Err(HvError::Backend("WHPX REP OUTS: source GPA unmapped".into()));
            }
            self.pending_regs.push((WHvX64RegisterRsi, ctx.Rsi.wrapping_add(delta)));
            self.pending_regs.push((WHvX64RegisterRcx, next_rcx));
            if next_rcx == 0 {
                self.pending_regs.push((WHvX64RegisterRip, next_rip));
            }
            Ok(StringIo::Out { port, data: bytes[..size].to_vec() })
        } else {
            let gva = ctx.Es.Base.wrapping_add(ctx.Rdi);
            let gpa = self.translate_gva(gva, WHvTranslateGvaFlagValidateWrite)?;
            self.pending_string_in = Some(StringIn {
                gpa,
                size,
                next_rdi: ctx.Rdi.wrapping_add(delta),
                next_rcx,
                next_rip,
            });
            Ok(StringIo::In { port, size })
        }
    }

    /// Prepare one REP MOVS iteration: the source is the MMIO exit's GPA (DS:RSI), the
    /// destination is ES:RDI translated through WHV. Advance RSI/RDI by the element size in the
    /// direction of DF and decrement RCX; RIP advances when RCX reaches zero.
    /// Returns `Some(bytes)` when the destination is the MMIO exit (caller emits an MMIO write);
    /// returns `None` when the source is the MMIO exit (caller emits an MMIO read).
    fn prepare_movs(
        &mut self,
        ctx: &WHV_MEMORY_ACCESS_CONTEXT,
        size: u8,
    ) -> Result<Option<Vec<u8>>, HvError> {
        let n = size as usize;
        let rip = self.exit_ctx.VpContext.Rip;
        let len = {
            let l = self.instr_len() as u64;
            if l != 0 {
                l
            } else {
                self.decode_mmio_access(ctx).map(|d| d.len as u64).unwrap_or(1)
            }
        };
        let rsi = get_reg64(self.partition, self.vp_index, WHvX64RegisterRsi)?;
        let rdi = get_reg64(self.partition, self.vp_index, WHvX64RegisterRdi)?;
        let rcx = get_reg64(self.partition, self.vp_index, WHvX64RegisterRcx)?;
        if rcx == 0 {
            self.pending_rip = Some(rip + len);
            return Ok(None);
        }
        let es_base = {
            let vals = get_regs_impl(self.partition, self.vp_index, &[WHvX64RegisterEs])?;
            unsafe { vals[0].Segment.Base }
        };
        let ds_base = {
            let vals = get_regs_impl(self.partition, self.vp_index, &[WHvX64RegisterDs])?;
            unsafe { vals[0].Segment.Base }
        };
        let df = self.exit_ctx.VpContext.Rflags & (1 << 10) != 0;
        let delta: u64 = if df { (n as u64).wrapping_neg() } else { n as u64 };
        let mut next = MovsState {
            other_gpa: 0,
            src_mmio: true,
            size: n,
            next_rsi: rsi.wrapping_add(delta),
            next_rdi: rdi.wrapping_add(delta),
            next_rcx: rcx - 1,
            next_rip: rip + len,
        };
        let dst_gpa = self.translate_gva(es_base.wrapping_add(rdi), WHvTranslateGvaFlagValidateWrite)?;
        let src_gpa = self.translate_gva(ds_base.wrapping_add(rsi), WHvTranslateGvaFlagValidateRead)?;
        // The exit GPA is the faulting (MMIO) side: either the destination (ES:RDI) or the
        // source (DS:RSI). The other side is plain guest RAM.
        if dst_gpa == ctx.Gpa {
            next.src_mmio = false;
            let Some(hva) = self.gpa_to_hva(src_gpa, n) else {
                return Err(HvError::Backend(format!(
                    "WHPX MOVS: source GPA {src_gpa:#x} unmapped"
                )));
            };
            let mut data = vec![0u8; n];
            // SAFETY: hva points at n bytes of mapped guest RAM.
            unsafe { std::ptr::copy_nonoverlapping(hva, data.as_mut_ptr(), n) };
            self.pending_movs = Some(next);
            Ok(Some(data))
        } else {
            next.src_mmio = true;
            next.other_gpa = dst_gpa;
            self.pending_movs = Some(next);
            Ok(None)
        }
    }

    /// Translate a guest virtual address with WHV (used by REP string I/O).
    fn translate_gva(&self, gva: u64, flags: WHV_TRANSLATE_GVA_FLAGS) -> Result<u64, HvError> {
        let mut res = WHV_TRANSLATE_GVA_RESULT::default();
        let mut gpa: u64 = 0;
        let hr = unsafe {
            WHvTranslateGva(
                self.partition,
                self.vp_index,
                gva,
                flags,
                &mut res,
                &mut gpa,
            )
        };
        ok("WHvTranslateGva", hr)?;
        if res.ResultCode != WHvTranslateGvaResultSuccess {
            return Err(HvError::Backend(format!(
                "WHvTranslateGva gva={gva:#x}: result code {}",
                res.ResultCode
            )));
        }
        Ok(gpa)
    }

    /// Guest-physical address -> host virtual address using the VM's mapped slots, or None when
    /// the range is not mapped (guest bug / not yet mapped).
    fn gpa_to_hva(&self, gpa: u64, len: usize) -> Option<*mut u8> {
        let m = self.mapped.lock().unwrap_or_else(|e| e.into_inner());
        for r in m.values() {
            if gpa >= r.gpa && gpa.saturating_add(len as u64) <= r.gpa.saturating_add(r.len) {
                // SAFETY: HVA arithmetic within a mapped guest-memory range.
                return Some(unsafe {
                    (r.hva as *mut u8).add((gpa - r.gpa) as usize)
                });
            }
        }
        None
    }

    /// Publish a pvclock_vcpu_time_info page (32 bytes) for MSR_KVM_SYSTEM_TIME(_NEW):
    /// `val` is `gpa | enable`. version is written odd before the fields and even after so the
    /// guest's seqlock read never sees a torn update.
    fn write_pvclock_system(&mut self, val: u64) -> Result<(), HvError> {
        let enable = val & 1 != 0;
        if !enable {
            return Ok(());
        }
        let gpa = val & !0x3f; // 64-byte aligned per the KVM ABI
        let Some(hva) = self.gpa_to_hva(gpa, 32) else {
            tracing::warn!(gpa = format!("{:#x}", gpa), "WHPX kvm-clock: system_time page unmapped");
            return Ok(());
        };
        let tsc = get_reg64(self.partition, self.vp_index, WHvX64RegisterTsc).unwrap_or(0);
        let khz = self.tsc_khz.max(1);
        let (mul, shift) = pvclock_mul_shift(khz);
        // fields: version, pad0, tsc_timestamp, system_time, tsc_to_system_mul, tsc_shift,
        //         flags, pad[2]
        let mut buf = [0u8; 32];
        buf[0..4].copy_from_slice(&1u32.to_le_bytes()); // version (odd = update in progress)
        buf[8..16].copy_from_slice(&tsc.to_le_bytes());
        buf[16..24].copy_from_slice(&0u64.to_le_bytes()); // system_time base
        buf[24..28].copy_from_slice(&mul.to_le_bytes());
        buf[28] = shift as u8;
        buf[29] = 1; // PVCLOCK_TSC_STABLE_BIT
        // SAFETY: hva points at the 32-byte pvclock page in guest RAM; the guest may read
        // concurrently, and the odd version makes a torn read retry.
        unsafe { std::ptr::write_volatile(hva as *mut [u8; 32], buf) };
        // Publish: even version (1 -> 2).
        let v2 = 2u32.to_le_bytes();
        unsafe {
            for (i, b) in v2.iter().enumerate() {
                std::ptr::write_volatile(hva.add(i), *b);
            }
        }
        Ok(())
    }

    /// Publish a pvclock_wall_clock page (12 bytes) for MSR_KVM_WALL_CLOCK(_NEW): `val` is the
    /// guest-physical address. The guest adds its (monotonic) system_time to this boot time.
    fn write_pvclock_wall(&mut self, val: u64) -> Result<(), HvError> {
        let gpa = val & !0x3f;
        let Some(hva) = self.gpa_to_hva(gpa, 12) else {
            tracing::warn!(gpa = format!("{:#x}", gpa), "WHPX kvm-clock: wall_clock page unmapped");
            return Ok(());
        };
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default();
        let mut buf = [0u8; 12];
        buf[0..4].copy_from_slice(&1u32.to_le_bytes());
        buf[4..8].copy_from_slice(&(now.as_secs() as u32).to_le_bytes());
        buf[8..12].copy_from_slice(&(now.subsec_nanos()).to_le_bytes());
        // SAFETY: hva points at the 12-byte wall-clock page in guest RAM; odd->even version is
        // the guest's seqlock protocol.
        unsafe {
            std::ptr::write_volatile(hva as *mut [u8; 12], buf);
            let v2 = 2u32.to_le_bytes();
            for (i, b) in v2.iter().enumerate() {
                std::ptr::write_volatile(hva.add(i), *b);
            }
        }
        Ok(())
    }

    /// Answer a CPUID exit from the configured model table (or WHP's default result when the table
    /// has no entry for the leaf/subleaf).
    fn handle_cpuid(&mut self, ctx: &WHV_X64_CPUID_ACCESS_CONTEXT) -> Result<(), HvError> {
        let leaf = ctx.Rax as u32;
        let sub = ctx.Rcx as u32;
        // Hypervisor-paravirt leaves: the closed CPU model carries KVM's leaves (0x40000000
        // KVMKVMKVM + 0x40000001 feature word). On WHPX we service the kvm-clock MSRs ourselves
        // (see handle_msr: MSR_KVM_SYSTEM_TIME(_NEW) / MSR_KVM_WALL_CLOCK(_NEW) publish the
        // pvclock pages), so only advertise the clocksource bits we actually implement and drop
        // the rest (NOP_IO_DELAY/ASYNC_PF/STEAL_TIME/PV_EOI are KVM-specific).
        //   bit 0  KVM_FEATURE_CLOCKSOURCE
        //   bit 3  KVM_FEATURE_CLOCKSOURCE2
        //   bit 24 KVM_FEATURE_CLOCKSOURCE_STABLE_BIT
        let kvm_clock_only = (0x4000_0000..=0x4fff_ffff).contains(&leaf);
        let found = self
            .cpuid
            .iter()
            .find(|e| e.function == leaf && e.index == sub)
            .or_else(|| {
                self.cpuid
                    .iter()
                    .find(|e| e.function == leaf && (e.flags & 1) == 0)
            });
        let (eax, ebx, ecx, edx) = match found {
            Some(e) if kvm_clock_only && leaf == 0x4000_0001 => {
                // Feature word: keep only the pvclock bits we service.
                (e.eax & 0x0100_0009, 0, 0, 0)
            }
            Some(e) => (e.eax, e.ebx, e.ecx, e.edx),
            None => {
                // WHP's own default result for leaves we did not intercept (bounded, not the host
                // feature table: the CLOSED CPU model answers every leaf the model defines).
                (
                    ctx.DefaultResultRax as u32,
                    ctx.DefaultResultRbx as u32,
                    ctx.DefaultResultRcx as u32,
                    ctx.DefaultResultRdx as u32,
                )
            }
        };
        // Dynamic bits the WHP LAPIC/cpu manages (qemu whpx does the same):
        let mut ebx = ebx;
        let mut ecx = ecx;
        let mut edx = edx;
        if leaf == 0xD && (sub == 0 || sub == 1) {
            // CPUID[0xD,{0,1}].EBX is the XSAVE area size for the guest's CURRENT XCR0 (and
            // XCR0|IA32_XSS). WHP computes it from the live XCR0 in the exit context's default
            // result; the static host table was captured at reset (XCR0=1) and would report
            // 0x240 while the subleaf offsets describe AVX at 0x240 + 0x100 = 0x340, which made
            // Linux warn "XSAVE consistency problem: size 832 != kernel_size 576" and disable
            // XSAVE. qemu takes DefaultResultRbx here for the same reason.
            ebx = ctx.DefaultResultRbx as u32;
        }
        if leaf == 1 {
            // CPUID[1].ECX.OSXSAVE mirrors CR4.OSXSAVE when the model offers XSAVE.
            if ecx & (1 << 26) != 0 {
                let cr4 = get_reg64(self.partition, self.vp_index, WHvX64RegisterCr4)?;
                if cr4 & (1 << 18) != 0 {
                    ecx |= 1 << 27;
                } else {
                    ecx &= !(1 << 27);
                }
            }
            // CPUID[1].EDX.APIC mirrors whether the LAPIC is enabled (APICBASE.EN, bit 11).
            let apicbase = self.apic_base;
            if apicbase & (1 << 11) != 0 {
                edx |= 1 << 9;
            } else {
                edx &= !(1 << 9);
            }
        }
        let mut names = [
            WHvX64RegisterRip,
            WHvX64RegisterRax,
            WHvX64RegisterRbx,
            WHvX64RegisterRcx,
            WHvX64RegisterRdx,
        ];
        let mut vals = [WHV_REGISTER_VALUE::default(); 5];
        vals[0].Reg64 = self.exit_ctx.VpContext.Rip + self.instr_len() as u64;
        vals[1].Reg64 = eax as u64;
        vals[2].Reg64 = ebx as u64;
        vals[3].Reg64 = ecx as u64;
        vals[4].Reg64 = edx as u64;
        set_regs_impl(self.partition, self.vp_index, &mut names, &mut vals)
    }

    fn instr_len(&self) -> u8 {
        // VpContext._bitfield: InstructionLength:4 (bits 0..4), Cr8:4 (bits 4..8).
        (self.exit_ctx.VpContext._bitfield & 0x0f) as u8
    }

    fn handle_msr(&mut self, ctx: &WHV_X64_MSR_ACCESS_CONTEXT) -> Result<(), HvError> {
        let is_write = (unsafe { ctx.AccessInfo.AsUINT32 } & 1) != 0;
        let index = ctx.MsrNumber;
        let val = ((ctx.Rdx & 0xffff_ffff) << 32) | (ctx.Rax & 0xffff_ffff);
        let mut out_val: u64 = 0;

        // kvm-clock MSRs (KVM_FEATURE_CLOCKSOURCE / CLOCKSOURCE2). Linux's kvmclock driver
        // writes MSR_KVM_SYSTEM_TIME(_NEW) with the guest-physical address of its
        // pvclock_vcpu_time_info page (bit0 = enable) and reads the TSC+system_time pair from it;
        // MSR_KVM_WALL_CLOCK(_NEW) points at its pvclock_wall_clock page. We publish both pages
        // in guest RAM so kvm_get_tsc_khz() reports our real tsc_khz and guest time tracks the
        // host TSC. (Without this Linux falls back to PIT calibration, which is unreliable when
        // every PIT access is a slow VM exit on WHPX.)
        match index {
            0x11 | 0x4b56_4d00 => {
                if is_write {
                    self.write_pvclock_wall(val)?;
                }
                out_val = 0;
            }
            0x12 | 0x4b56_4d01 => {
                if is_write {
                    self.write_pvclock_system(val)?;
                }
                out_val = 0;
            }
            _ => {}
        }
        if matches!(index, 0x11 | 0x4b56_4d00 | 0x12 | 0x4b56_4d01) {
            // MSR writes/reads of the clock MSRs only advance RIP.
            let mut names = [WHvX64RegisterRip];
            let mut vals = [WHV_REGISTER_VALUE::default()];
            vals[0].Reg64 = self.exit_ctx.VpContext.Rip + self.instr_len() as u64;
            return set_regs_impl(self.partition, self.vp_index, &mut names, &mut vals);
        }

        // Correct architectural MSR table (see Intel SDM vol. 4):
        let reg = match index {
            0xC000_0080 => Some(WHvX64RegisterEfer),
            0xC000_0081 => Some(WHvX64RegisterStar),
            0xC000_0082 => Some(WHvX64RegisterLstar),
            0xC000_0083 => Some(WHvX64RegisterCstar),
            0xC000_0084 => Some(WHvX64RegisterSfmask),
            0xC000_0102 => Some(WHvX64RegisterKernelGsBase),
            0x0000_0010 => Some(WHvX64RegisterTsc),
            0x0000_001B => None,
            0x0000_0174 => Some(WHvX64RegisterSysenterCs),
            0x0000_0175 => Some(WHvX64RegisterSysenterEsp),
            0x0000_0176 => Some(WHvX64RegisterSysenterEip),
            0x0000_0277 => Some(WHvX64RegisterPat),
            _ => None,
        };
        if index == 0x0000_001B {
            // IA32_APIC_BASE: emulate in software (WHvX64RegisterApicBase crashes WinHvPlatform;
            // see the apic_base field comment). Keep the BSP bit fixed and update the rest.
            if is_write {
                self.apic_base = (val & !(1 << 8)) | (self.apic_base & (1 << 8));
            } else {
                out_val = self.apic_base;
            }
        } else if let Some(name) = reg {
            if index == 0x10 && is_write {
                // IA32_TSC: writing WHvX64RegisterTsc crashes WinHvPlatform on Windows Server 2025
                // unless the partition clock is suspended (qemu calls WHvSuspendPartitionTime first
                // and only writes it at reset). The guest TSC starts at the host TSC; leave it.
            } else if is_write {
                // APICBASE: keep the BSP bit and enable bit semantics; write through.
                set_reg64(self.partition, self.vp_index, name, val)?;
            } else {
                out_val = get_reg64(self.partition, self.vp_index, name)?;
            }
        } else if index == 0x0000_06E0 {
            // IA32_TSC_DEADLINE: not advertised to the guest (tsc_deadline_timer() is false on
            // WHPX). WinHvPlatform rejects WHvX64RegisterTscDeadline at runtime with
            // WHV_E_INVALID_REGISTER_VALUE (0xc0350005) and crashed on a reset-time write of 0 on
            // Windows Server 2025. The WHP LAPIC's standard timer (LVT timer / APIC timer, which
            // WHP emulates in-kernel) is what the guest uses instead. Ignore writes, read 0.
            out_val = 0;
        } else if index == 0x02FF {
            // IA32_MTRR_DEF_TYPE: WHP's dedicated MtrrDefType register crashes WinHvPlatform on
            // write (measured 0xC0000005 inside WinHvPlatform.dll), so keep the architectural
            // default (MTRRs enabled, write-back) and ignore writes. qemu's WHPX backend likewise
            // never programs MTRR registers.
            out_val = if is_write { 0 } else { (1 << 11) | 0x6 };
        } else if index == 0x00FE {
            out_val = if is_write { 0 } else { 0x508 };
        } else if !is_write {
            // Unknown MSR read: return 0 (qemu WHPX's ignore-unknown-msr behavior; guests probe
            // MSRs they may not have and treat 0 as "unsupported").
            out_val = 0;
        }

        let mut names = [WHvX64RegisterRip, WHvX64RegisterRax, WHvX64RegisterRdx];
        let mut vals = [WHV_REGISTER_VALUE::default(); 3];
        vals[0].Reg64 = self.exit_ctx.VpContext.Rip + self.instr_len() as u64;
        if !is_write {
            vals[1].Reg64 = (out_val as u32) as u64;
            vals[2].Reg64 = ((out_val >> 32) as u32) as u64;
            set_regs_impl(self.partition, self.vp_index, &mut names, &mut vals)
        } else {
            set_regs_impl(self.partition, self.vp_index, &names[..1], &vals[..1])
        }
    }

    /// Decode the MMIO instruction at the exit into a neutral read/write for the device model.
    ///
    /// WHP's MemoryAccess exit does NOT fill `VpContext.InstructionLength` (qemu's WHPX backend
    /// runs a full x86 emulator for the same reason), so the instruction length is computed here
    /// from the instruction bytes: legacy/REX prefixes + opcode + ModRM (+ SIB + displacement +
    /// immediate where the opcode has one). Only the forms the device model uses (MOV, MOVZX,
    /// MOVSX, MOV-imm) are accepted; anything else is rejected so the caller can report it.
    fn decode_mmio_access(&self, ctx: &WHV_MEMORY_ACCESS_CONTEXT) -> Option<MmioDecode> {
        let n = (ctx.InstructionByteCount as usize).min(ctx.InstructionBytes.len());
        let bytes = &ctx.InstructionBytes[..n];
        let mut i = 0usize;
        let mut rex: u8 = 0;
        let mut p66 = false;
        while i < bytes.len() {
            match bytes[i] {
                0x66 => { p66 = true; i += 1; }
                0x67 | 0xf0 | 0xf2 | 0xf3 | 0x2e | 0x36 | 0x3e | 0x26 | 0x64 | 0x65 => { i += 1; }
                0x40..=0x4f => { rex = bytes[i]; i += 1; }
                _ => break,
            }
        }
        if i >= bytes.len() {
            return None;
        }
        let op = bytes[i];
        i += 1;
        let rex_w = rex & 0x08 != 0;
        let op_size = |default: u8| -> u8 {
            if rex_w { 8 } else if p66 { 2 } else { default }
        };
        if op == 0xa4 || op == 0xa5 {
            // MOVS: byte (A4) or word/dword/qword (A5, sized by REX.W / 0x66).
            let size = if op == 0xa4 { 1u8 } else { op_size(4) };
            return Some(MmioDecode { kind: MmioKind::Movs { size }, len: i as u8 });
        }
        // Opcodes that carry an immediate rather than a ModRM (MOV r/m, imm): handled separately.
        if op == 0xc6 || op == 0xc7 {
            if i >= bytes.len() {
                return None;
            }
            let modrm = bytes[i];
            if ((modrm >> 3) & 7) != 0 {
                return None;
            }
            i += 1;
            // Consume the ModRM address bytes (SIB + displacement) before the immediate.
            i += modrm_tail_len(modrm, bytes.get(i).copied().unwrap_or(0))?;
            let sz = if op == 0xc6 {
                1usize
            } else if rex_w {
                8
            } else if p66 {
                2
            } else {
                4
            };
            if i + sz > bytes.len() {
                return None;
            }
            let mut v: u64 = 0;
            for (k, b) in bytes[i..i + sz].iter().enumerate() {
                v |= (*b as u64) << (8 * k);
            }
            i += sz;
            return Some(MmioDecode {
                kind: MmioKind::Write { reg: 0, size: sz as u8, imm: Some(v as i64) },
                len: i as u8,
            });
        }
        // ALU ops with a memory operand: 0x00..0x3D (r/m,r and r,r/m forms), 0x80/81/83
        // (r/m,imm), 0x84/85 (TEST r/m,r), 0xF6/F7 (TEST/NOT/NEG), 0xFE/FF (INC/DEC).
        // OVMF's pflash probing uses `CMP byte [mem], imm8` (0x80 /7), `ADD r16,[mem]` (0x66 0x03)
        // and similar, and WHP leaves the whole instruction to us.
        let alu_of = |n: u8| -> Option<AluOp> {
            Some(match n {
                0 => AluOp::Add,
                1 => AluOp::Or,
                2 => AluOp::Adc,
                3 => AluOp::Sbb,
                4 => AluOp::And,
                5 => AluOp::Sub,
                6 => AluOp::Xor,
                7 => AluOp::Cmp,
                _ => return None,
            })
        };
        if op <= 0x3d && (op & 0x07) <= 3 {
            let opn = (op >> 3) & 7;
            let form = op & 0x03;
            let aop = alu_of(opn)?;
            if i >= bytes.len() {
                return None;
            }
            let modrm = bytes[i];
            i += 1;
            i += modrm_tail_len(modrm, if (modrm & 7) == 4 { bytes.get(i).copied().unwrap_or(0) } else { 0 })?;
            if i > bytes.len() {
                return None;
            }
            let reg = (((modrm >> 3) & 7) | if rex & 0x04 != 0 { 8 } else { 0 }) & 15;
            let size = if form == 0 || form == 2 { 1u8 } else { op_size(4) };
            let (lhs_mem, rhs, dst, is_test) = match form {
                0 => (true, AluRhs::Reg(reg), if opn == 7 { AluDst::Flags } else { AluDst::Mem }, false),
                1 => (true, AluRhs::Reg(reg), if opn == 7 { AluDst::Flags } else { AluDst::Mem }, false),
                2 => (false, AluRhs::Mem, AluDst::Reg(reg), false),
                _ => (false, AluRhs::Mem, AluDst::Reg(reg), false),
            };
            return Some(MmioDecode {
                kind: MmioKind::Alu { op: aop, size, lhs_mem, lhs_reg: Some(reg), rhs, dst, is_test },
                len: i as u8,
            });
        }
        if matches!(op, 0x80 | 0x81 | 0x83 | 0xf6 | 0xf7 | 0xfe | 0xff | 0x84 | 0x85) {
            if i >= bytes.len() {
                return None;
            }
            let modrm = bytes[i];
            i += 1;
            let sub = (modrm >> 3) & 7;
            let reg = (((modrm >> 3) & 7) | if rex & 0x04 != 0 { 8 } else { 0 }) & 15;
            i += modrm_tail_len(modrm, if (modrm & 7) == 4 { bytes.get(i).copied().unwrap_or(0) } else { 0 })?;
            if i > bytes.len() {
                return None;
            }
            let sz_for = |b1: bool| -> u8 {
                if b1 { 1 } else if rex_w { 8 } else if p66 { 2 } else { 4 }
            };
            let (aop, size, rhs, dst, is_test) = match op {
                0x80 | 0x81 | 0x83 => {
                    let aop = alu_of(sub)?;
                    let size = if op == 0x80 { 1 } else { sz_for(false) };
                    let imm_len = if op == 0x83 { 1 } else { size as usize };
                    if i + imm_len > bytes.len() {
                        return None;
                    }
                    let mut v: u64 = 0;
                    for (k, b) in bytes[i..i + imm_len].iter().enumerate() {
                        v |= (*b as u64) << (8 * k);
                    }
                    i += imm_len;
                    if op == 0x83 {
                        v = (v as u8 as i8) as i64 as u64;
                    }
                    let dst = if aop == AluOp::Cmp { AluDst::Flags } else { AluDst::Mem };
                    (aop, size, AluRhs::Imm(v), dst, false)
                }
                0x84 | 0x85 => {
                    let size = if op == 0x84 { 1 } else { sz_for(false) };
                    (AluOp::And, size, AluRhs::Reg(reg), AluDst::Flags, true)
                }
                0xf6 | 0xf7 => {
                    let size = sz_for(op == 0xf6);
                    match sub {
                        0 | 1 => {
                            let imm_len = size as usize;
                            if i + imm_len > bytes.len() {
                                return None;
                            }
                            let mut v: u64 = 0;
                            for (k, b) in bytes[i..i + imm_len].iter().enumerate() {
                                v |= (*b as u64) << (8 * k);
                            }
                            i += imm_len;
                            (AluOp::And, size, AluRhs::Imm(v), AluDst::Flags, true)
                        }
                        2 => (AluOp::Not, size, AluRhs::Imm(0), AluDst::Mem, false),
                        3 => (AluOp::Neg, size, AluRhs::Imm(0), AluDst::Mem, false),
                        _ => return None,
                    }
                }
                0xfe | 0xff => {
                    let size = if op == 0xfe { 1 } else { sz_for(false) };
                    match sub {
                        0 => (AluOp::Inc, size, AluRhs::Imm(1), AluDst::Mem, false),
                        1 => (AluOp::Dec, size, AluRhs::Imm(1), AluDst::Mem, false),
                        _ => return None,
                    }
                }
                _ => return None,
            };
            return Some(MmioDecode {
                kind: MmioKind::Alu { op: aop, size, lhs_mem: true, lhs_reg: None, rhs, dst, is_test },
                len: i as u8,
            });
        }
        // Two-byte opcode 0F xx (MOVZX/MOVSX)
        let (op2, one_byte) = if op == 0x0f {
            if i >= bytes.len() {
                return None;
            }
            let b = bytes[i];
            i += 1;
            (Some(b), false)
        } else {
            (None, true)
        };
        if i >= bytes.len() {
            return None;
        }
        let modrm = bytes[i];
        i += 1;
        // ModRM addressing: SIB + displacement.
        let tail = modrm_tail_len(modrm, if (modrm & 7) == 4 { bytes.get(i).copied().unwrap_or(0) } else { 0 })?;
        i += tail;
        if i > bytes.len() {
            return None;
        }
        let mod_bits = (modrm >> 6) & 3;
        let reg_bits = ((modrm >> 3) & 7) | if rex & 0x04 != 0 { 8 } else { 0 };
        let reg = reg_bits & 15;
        let kind = if let Some(op2) = op2 {
            match op2 {
                0xb6 => MmioKind::ReadZx { reg, size: 1, dst: op_size(4) },
                0xb7 => MmioKind::ReadZx { reg, size: 2, dst: if rex_w { 8 } else { 4 } },
                0xbe => MmioKind::ReadSx { reg, size: 1, dst: op_size(4) },
                0xbf => MmioKind::ReadSx { reg, size: 2, dst: op_size(4) },
                _ => return None,
            }
        } else if one_byte {
            match op {
                0x8a => MmioKind::Read { reg, size: 1 },
                0x8b => MmioKind::Read { reg, size: op_size(4) },
                0x88 => MmioKind::Write { reg, size: 1, imm: None },
                0x89 => MmioKind::Write { reg, size: op_size(4), imm: None },
                _ => return None,
            }
        } else {
            return None;
        };
        let _ = mod_bits;
        Some(MmioDecode { kind, len: i as u8 })
    }
}

/// Compute `(result, CF, OF)` for one ALU operation at `size` bytes (result masked to size).
fn alu_result(op: AluOp, lhs: u64, rhs: u64, size: u8, is_test: bool) -> (u64, bool, bool) {
    let bits = size as u32 * 8;
    let mask: u64 = if bits >= 64 { u64::MAX } else { (1u64 << bits) - 1 };
    let sign = 1u64 << (bits - 1);
    let add_of = |a: u64, b: u64, r: u64| -> bool { ((a ^ r) & (b ^ r) & sign) != 0 };
    let sub_of = |a: u64, b: u64, r: u64| -> bool { ((a ^ b) & (a ^ r) & sign) != 0 };
    match op {
        AluOp::Add => {
            let r = lhs.wrapping_add(rhs) & mask;
            (r, r < lhs, add_of(lhs, rhs, r))
        }
        AluOp::Or => {
            let r = (lhs | rhs) & mask;
            (r, false, false)
        }
        AluOp::And => {
            let r = (lhs & rhs) & mask;
            (r, false, false)
        }
        AluOp::Sub | AluOp::Cmp => {
            let r = lhs.wrapping_sub(rhs) & mask;
            (r, lhs < rhs, sub_of(lhs, rhs, r))
        }
        AluOp::Xor => {
            let r = (lhs ^ rhs) & mask;
            (r, false, false)
        }
        AluOp::Adc | AluOp::Sbb => {
            // ADC/SBB without the incoming CF flag are approximated as ADD/SUB; OVMF does not
            // depend on the carry chain for MMIO accesses.
            let r = if matches!(op, AluOp::Adc) { lhs.wrapping_add(rhs) & mask } else { lhs.wrapping_sub(rhs) & mask };
            (r, if matches!(op, AluOp::Adc) { r < lhs } else { lhs < rhs }, false)
        }
        AluOp::Not => (!lhs & mask, false, false),
        AluOp::Neg => {
            let r = (0u64.wrapping_sub(lhs)) & mask;
            (r, lhs != 0, lhs == sign)
        }
        AluOp::Inc => {
            let r = lhs.wrapping_add(1) & mask;
            (r, false, lhs == sign - 1)
        }
        AluOp::Dec => {
            let r = lhs.wrapping_sub(1) & mask;
            (r, false, lhs == sign)
        }
    }
    .into_tuple_or_test(is_test)
}

trait AluTuple {
    fn into_tuple_or_test(self, is_test: bool) -> (u64, bool, bool);
}
impl AluTuple for (u64, bool, bool) {
    fn into_tuple_or_test(self, is_test: bool) -> (u64, bool, bool) {
        if is_test { (self.0, false, false) } else { self }
    }
}

/// Extra bytes after the ModRM byte: SIB (if rm==4), displacement (mod==1 => 1 byte, mod==2 =>
/// 4 bytes, mod==0 with rm==5 => 4 bytes; mod==0 with SIB and base==5 => 4 bytes). `sib` is the SIB
/// byte when rm==4 (ignored otherwise). Returns `None` if the instruction is too short.
fn modrm_tail_len(modrm: u8, sib: u8) -> Option<usize> {
    let mod_bits = (modrm >> 6) & 3;
    let rm = modrm & 7;
    if mod_bits == 3 {
        return Some(0);
    }
    let mut n = 0usize;
    let mut base = rm;
    if rm == 4 {
        n += 1;
        base = sib & 7;
    }
    match mod_bits {
        0 => {
            if base == 5 {
                n += 4;
            }
        }
        1 => n += 1,
        2 => n += 4,
        _ => return None,
    }
    Some(n)
}

enum MmioKind {
    Read { reg: u8, size: u8 },
    ReadZx { reg: u8, size: u8, dst: u8 },
    ReadSx { reg: u8, size: u8, dst: u8 },
    Write { reg: u8, size: u8, imm: Option<i64> },
    /// REP MOVS (F3 A4/A5): the memory operand at ctx.Gpa is the source (DS:RSI); the destination
    /// is ES:RDI. WHP exits once per element with the source GPA.
    Movs { size: u8 },
    /// ALU operation with a memory operand (ADD/OR/ADC/SBB/AND/SUB/XOR/CMP/TEST/NOT/NEG/INC/DEC).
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

struct MmioDecode {
    kind: MmioKind,
    len: u8,
}

/// Compute the pvclock `tsc_to_system_mul` / `tsc_shift` pair for a TSC frequency in kHz.
/// The guest computes: ns = ((tsc_delta << shift) * mul) >> 32, so we need
/// mul * 2^shift / 2^32 == 1_000_000 / tsc_khz. shift is <= 0 (right shift) so mul fits in u32.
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

fn merge_partial(cur: u64, data: &[u8], size: u8, zx: bool) -> u64 {
    let v = match size {
        1 => data[0] as u64,
        2 => u16::from_le_bytes([data[0], data[1]]) as u64,
        4 => u32::from_le_bytes([data[0], data[1], data[2], data[3]]) as u64,
        8 => u64::from_le_bytes([
            data[0], data[1], data[2], data[3], data[4], data[5], data[6], data[7],
        ]),
        _ => return cur,
    };
    // x86-64: a 32-bit write always clears the upper 32 bits; MOVZX/MOVSX also zero-extend the
    // full destination. MEASURED: `movzwl 0x30(%rdi),%eax` on the OVMF FV header kept the old
    // RAX high half (0x7eb0024) and turned the 72-byte header checksum loop into millions of
    // iterations, hanging the UEFI Shell.
    if zx || size == 4 {
        v
    } else {
        let mask: u64 = if size == 1 { !0xff } else { !0xffff };
        (cur & mask) | v
    }
}

impl WhpxVcpu {
    fn maybe_warm_reset(&mut self) {
        let Some(ctl) = self.ctl.clone() else { return };
        if self.is_bsp {
            if !ctl.take_reset() {
                return;
            }
            match self.reset_to_vector_inner() {
                Ok(()) => tracing::info!("system reset: WHPX vCPU -> firmware reset vector (0xFFFFFFF0)"),
                Err(e) => tracing::warn!(err = %e, "WHPX warm reset failed"),
            }
            ctl.device_reset_pending.store(true, Ordering::SeqCst);
            self.reset_gen_seen = ctl.reset_gen.load(Ordering::SeqCst);
            return;
        }
        let gen = ctl.reset_gen.load(Ordering::SeqCst);
        if gen != self.reset_gen_seen {
            self.reset_gen_seen = gen;
            let _ = self.reset_to_vector_inner();
            // AP: park in StartupSuspend (wait for INIT/SIPI) like KVM's UNINITIALIZED MP state.
            // InternalActivityState: bit0 = StartupSuspend, bit1 = HaltSuspend, bit2 = IdleSuspend.
            let _ = set_reg64(self.partition, self.vp_index, WHvRegisterInternalActivityState, 1 << 0);
            tracing::info!("AP warm reset: parked in WHP StartupSuspend (awaiting INIT/SIPI)");
        }
    }

    fn reset_to_vector_inner(&mut self) -> Result<(), HvError> {
        // Architectural reset state: real-mode CS base 0xFFFF0000 / selector 0xF000, RIP 0xFFF0,
        // CR0/CR3/CR4/EFER cleared, limit 0xFFFF gates. Mirrors KvmVcpu::reset_to_vector_inner.
        let mut seg0 = Segment::default();
        seg0.type_ = 0x3;
        seg0.present = 1;
        seg0.s = 1;
        let cs = Segment { base: 0xFFFF_0000, limit: 0xFFFF, selector: 0xF000, type_: 0xb, present: 1, s: 1, ..Segment::default() };
        let mut s = Sregs::default();
        s.cs = cs.clone();
        s.ds = seg0;
        s.es = seg0;
        s.fs = seg0;
        s.gs = seg0;
        s.ss = seg0;
        s.tr = Segment { type_: 0xb, present: 1, s: 1, ..Segment::default() };
        s.ldt = seg0;
        s.gdt.base = 0;
        s.gdt.limit = 0;
        s.idt.base = 0;
        s.idt.limit = 0xFFFF;
        self.set_sregs(&s)?;
        let mut r = self.get_regs().unwrap_or_default();
        r.rip = 0xFFF0;
        r.rflags = 0x2;
        self.set_regs(&r)?;
        if self.is_bsp {
            // RUNNABLE: clear both suspend bits.
            let _ = set_reg64(self.partition, self.vp_index, WHvRegisterInternalActivityState, 0);
        }
        Ok(())
    }
}

impl VcpuState for WhpxVcpu {
    fn as_x86(&mut self) -> Option<&mut dyn crate::hv::X86VcpuState> {
        Some(self)
    }
}

impl X86VcpuState for WhpxVcpu {
    fn get_regs(&mut self) -> Result<Regs, HvError> {
        let vals = get_regs_impl(self.partition, self.vp_index, &GPR_NAMES)?;
        let g = |i: usize| unsafe { vals[i].Reg64 };
        Ok(Regs {
            rax: g(0),
            rbx: g(1),
            rcx: g(2),
            rdx: g(3),
            rsi: g(4),
            rdi: g(5),
            rsp: g(6),
            rbp: g(7),
            r8: g(8),
            r9: g(9),
            r10: g(10),
            r11: g(11),
            r12: g(12),
            r13: g(13),
            r14: g(14),
            r15: g(15),
            rip: g(16),
            rflags: g(17),
        })
    }

    fn set_regs(&mut self, regs: &Regs) -> Result<(), HvError> {
        let v64 = |x: u64| -> WHV_REGISTER_VALUE {
            let mut v = WHV_REGISTER_VALUE::default();
            v.Reg64 = x;
            v
        };
        let vals = [
            v64(regs.rax), v64(regs.rbx), v64(regs.rcx), v64(regs.rdx),
            v64(regs.rsi), v64(regs.rdi), v64(regs.rsp), v64(regs.rbp),
            v64(regs.r8), v64(regs.r9), v64(regs.r10), v64(regs.r11),
            v64(regs.r12), v64(regs.r13), v64(regs.r14), v64(regs.r15),
            v64(regs.rip), v64(regs.rflags),
        ];
        set_regs_impl(self.partition, self.vp_index, &GPR_NAMES, &vals)
    }

    fn get_sregs(&mut self) -> Result<Sregs, HvError> {
        let names = [
            WHvX64RegisterCs, WHvX64RegisterDs, WHvX64RegisterEs, WHvX64RegisterFs,
            WHvX64RegisterGs, WHvX64RegisterSs, WHvX64RegisterTr, WHvX64RegisterLdtr,
            WHvX64RegisterGdtr, WHvX64RegisterIdtr, WHvX64RegisterCr0, WHvX64RegisterCr2,
            WHvX64RegisterCr3, WHvX64RegisterCr4, WHvX64RegisterCr8, WHvX64RegisterEfer,
        ];
        let vals = get_regs_impl(self.partition, self.vp_index, &names)?;
        let seg = |i: usize| from_whv_seg(unsafe { &vals[i].Segment });
        let tab = |i: usize| Dtable {
            base: unsafe { vals[i].Table.Base },
            limit: unsafe { vals[i].Table.Limit },
            padding: [0; 3],
        };
        let r64 = |i: usize| unsafe { vals[i].Reg64 };
        Ok(Sregs {
            cs: seg(0),
            ds: seg(1),
            es: seg(2),
            fs: seg(3),
            gs: seg(4),
            ss: seg(5),
            tr: seg(6),
            ldt: seg(7),
            gdt: tab(8),
            idt: tab(9),
            cr0: r64(10),
            cr2: r64(11),
            cr3: r64(12),
            cr4: r64(13),
            cr8: r64(14),
            efer: r64(15),
            apic_base: self.apic_base,
            interrupt_bitmap: [0; 4],
        })
    }

    fn set_sregs(&mut self, s: &Sregs) -> Result<(), HvError> {
        let mut names: Vec<WHV_REGISTER_NAME> = Vec::with_capacity(17);
        let mut vals: Vec<WHV_REGISTER_VALUE> = Vec::with_capacity(17);
        let mut push_seg = |n: WHV_REGISTER_NAME, seg: &Segment| {
            let mut v = WHV_REGISTER_VALUE::default();
            v.Segment = to_whv_seg(seg);
            names.push(n);
            vals.push(v);
        };
        push_seg(WHvX64RegisterCs, &s.cs);
        push_seg(WHvX64RegisterDs, &s.ds);
        push_seg(WHvX64RegisterEs, &s.es);
        push_seg(WHvX64RegisterFs, &s.fs);
        push_seg(WHvX64RegisterGs, &s.gs);
        push_seg(WHvX64RegisterSs, &s.ss);
        push_seg(WHvX64RegisterTr, &s.tr);
        push_seg(WHvX64RegisterLdtr, &s.ldt);
        let mut push_tab = |n: WHV_REGISTER_NAME, t: &Dtable| {
            let mut v = WHV_REGISTER_VALUE::default();
            v.Table = WHV_X64_TABLE_REGISTER {
                Pad: [0; 3],
                Limit: t.limit,
                Base: t.base,
            };
            names.push(n);
            vals.push(v);
        };
        push_tab(WHvX64RegisterGdtr, &s.gdt);
        push_tab(WHvX64RegisterIdtr, &s.idt);
        for (n, x) in [
            (WHvX64RegisterCr0, s.cr0),
            (WHvX64RegisterCr2, s.cr2),
            (WHvX64RegisterCr3, s.cr3),
            (WHvX64RegisterCr4, s.cr4),
            (WHvX64RegisterCr8, s.cr8),
            (WHvX64RegisterEfer, s.efer),
        ] {
            let mut v = WHV_REGISTER_VALUE::default();
            v.Reg64 = x;
            names.push(n);
            vals.push(v);
        }
        self.apic_base = (s.apic_base & !(1 << 8)) | (self.apic_base & (1 << 8));
        set_regs_impl(self.partition, self.vp_index, &names, &vals)
    }

    fn get_fpu(&mut self) -> Result<Fpu, HvError> {
        // XMM0..15, FpMmx0..7, FpControlStatus, XmmControlStatus.
        let mut names: Vec<WHV_REGISTER_NAME> = Vec::with_capacity(26);
        for i in 0..16 {
            names.push(WHvX64RegisterXmm0 + i as i32);
        }
        for i in 0..8 {
            names.push(WHvX64RegisterFpMmx0 + i as i32);
        }
        names.push(WHvX64RegisterFpControlStatus);
        names.push(WHvX64RegisterXmmControlStatus);
        let vals = get_regs_impl(self.partition, self.vp_index, &names)?;
        let mut f = Fpu::default();
        for i in 0..16 {
            let lo = unsafe { vals[i].Reg128.Anonymous.Low64 }.to_le_bytes();
            let hi = unsafe { vals[i].Reg128.Anonymous.High64 }.to_le_bytes();
            f.xmm[i][..8].copy_from_slice(&lo);
            f.xmm[i][8..].copy_from_slice(&hi);
        }
        for i in 0..8 {
            let lo = unsafe { vals[16 + i].Reg128.Anonymous.Low64 }.to_le_bytes();
            let hi = unsafe { vals[16 + i].Reg128.Anonymous.High64 }.to_le_bytes();
            f.fpr[i][..8].copy_from_slice(&lo);
            f.fpr[i][8..].copy_from_slice(&hi);
        }
        unsafe {
            let fc = &vals[24].FpControlStatus.Anonymous;
            f.fcw = fc.FpControl;
            f.fsw = fc.FpStatus;
            f.ftwx = fc.FpTag;
            f.last_opcode = fc.LastFpOp;
            let lr = fc.Anonymous.LastFpRip;
            f.last_ip = lr;
            let xc = &vals[25].XmmControlStatus.Anonymous;
            f.mxcsr = xc.XmmStatusControl;
            f.last_dp = xc.Anonymous.LastFpRdp;
        }
        Ok(f)
    }

    fn set_fpu(&mut self, f: &Fpu) -> Result<(), HvError> {
        let mut names: Vec<WHV_REGISTER_NAME> = Vec::with_capacity(26);
        let mut vals: Vec<WHV_REGISTER_VALUE> = Vec::with_capacity(26);
        for i in 0..16 {
            let mut v = WHV_REGISTER_VALUE::default();
            let lo = u64::from_le_bytes(f.xmm[i][..8].try_into().unwrap());
            let hi = u64::from_le_bytes(f.xmm[i][8..].try_into().unwrap());
            v.Reg128 = WHV_UINT128 {
                Anonymous: WHV_UINT128_0 { Low64: lo, High64: hi },
            };
            names.push(WHvX64RegisterXmm0 + i as i32);
            vals.push(v);
        }
        for i in 0..8 {
            let mut v = WHV_REGISTER_VALUE::default();
            let lo = u64::from_le_bytes(f.fpr[i][..8].try_into().unwrap());
            let hi = u64::from_le_bytes(f.fpr[i][8..].try_into().unwrap());
            v.Reg128 = WHV_UINT128 {
                Anonymous: WHV_UINT128_0 { Low64: lo, High64: hi },
            };
            names.push(WHvX64RegisterFpMmx0 + i as i32);
            vals.push(v);
        }
        let mut fc = WHV_REGISTER_VALUE::default();
        fc.FpControlStatus.Anonymous.FpControl = f.fcw;
        fc.FpControlStatus.Anonymous.FpStatus = f.fsw;
        fc.FpControlStatus.Anonymous.FpTag = f.ftwx;
        fc.FpControlStatus.Anonymous.LastFpOp = f.last_opcode;
        fc.FpControlStatus.Anonymous.Anonymous.LastFpRip = f.last_ip;
        names.push(WHvX64RegisterFpControlStatus);
        vals.push(fc);
        let mut xc = WHV_REGISTER_VALUE::default();
        xc.XmmControlStatus.Anonymous.XmmStatusControl = f.mxcsr;
        xc.XmmControlStatus.Anonymous.XmmStatusControlMask = 0xffff;
        xc.XmmControlStatus.Anonymous.Anonymous.LastFpRdp = f.last_dp;
        names.push(WHvX64RegisterXmmControlStatus);
        vals.push(xc);
        set_regs_impl(self.partition, self.vp_index, &names, &vals)
    }

    fn get_lapic(&mut self) -> Result<LapicState, HvError> {
        // WHvGetVirtualProcessorState(InterruptControllerState2) returns WHP's x64 interrupt
        // controller state: a compact HV_X64_INTERRUPT_CONTROLLER_STATE (44 x u32 = 176 bytes)
        // in the first bytes of a 4 KiB buffer (WHP reports 4096 written). The neutral
        // LapicState (KVM's kvm_lapic_state) is the xAPIC register page: register at APIC offset
        // `o` lives at byte offset `o` (16-byte stride, 1024 bytes). Translate field by field.
        // The buffer must be page-aligned (WHP uses wide loads/stores on it).
        let mut buf = AlignedBuf::new(4096, 4096);
        let mut written = 0u32;
        note_call("WHvGetVirtualProcessorState(Lapic)", || format!("vp={}", self.vp_index));
        let hr = unsafe {
            WHvGetVirtualProcessorState(
                self.partition,
                self.vp_index,
                WHvVirtualProcessorStateTypeInterruptControllerState2,
                buf.as_mut_ptr() as *mut core::ffi::c_void,
                buf.len() as u32,
                &mut written,
            )
        };
        ok("WHvGetVirtualProcessorState(Lapic)", hr)?;
        let full: &[u8] = buf.as_slice();
        let f = |i: usize| -> u32 {
            let o = i * 4;
            u32::from_le_bytes([full[o], full[o + 1], full[o + 2], full[o + 3]])
        };
        let mut regs = [0u8; 1024];
        let put = |regs: &mut [u8; 1024], apic_off: usize, v: u32| {
            regs[apic_off..apic_off + 4].copy_from_slice(&v.to_le_bytes());
        };
        // ID: WHP reports the flat APIC id in x2APIC mode; the neutral state uses xAPIC's
        // id<<24 convention.
        let id = f(0);
        put(&mut regs, 0x20, if self.apic_base & (1 << 10) != 0 { id << 24 } else { id });
        put(&mut regs, 0x30, f(1)); // ApicVersion
        put(&mut regs, 0xd0, f(2)); // ApicLdr
        put(&mut regs, 0xe0, f(3)); // ApicDfr
        put(&mut regs, 0xf0, f(4)); // ApicSpurious
        for i in 0..8 {
            put(&mut regs, 0x100 + i * 0x10, f(5 + i));  // ApicIsr
            put(&mut regs, 0x180 + i * 0x10, f(13 + i)); // ApicTmr
            put(&mut regs, 0x200 + i * 0x10, f(21 + i)); // ApicIrr
        }
        put(&mut regs, 0x280, f(29)); // ApicEsr
        put(&mut regs, 0x310, f(30)); // ApicIcrHigh
        put(&mut regs, 0x300, f(31)); // ApicIcrLow
        put(&mut regs, 0x320, f(32)); // ApicLvtTimer
        put(&mut regs, 0x330, f(33)); // ApicLvtThermal
        put(&mut regs, 0x340, f(34)); // ApicLvtPerfmon
        put(&mut regs, 0x350, f(35)); // ApicLvtLint0
        put(&mut regs, 0x360, f(36)); // ApicLvtLint1
        put(&mut regs, 0x370, f(37)); // ApicLvtError
        put(&mut regs, 0x2f0, f(38)); // ApicLvtCmci
        put(&mut regs, 0x380, f(40)); // ApicInitialCount
        put(&mut regs, 0x390, f(41)); // ApicCounterValue
        put(&mut regs, 0x3e0, f(42)); // ApicDivideConfiguration
        put(&mut regs, 0x2c0, f(43)); // ApicRemoteRead
        if trace_enabled() {
            let mut d = String::new();
            for i in 0..64 {
                let o = i * 16;
                let v = u32::from_le_bytes([regs[o], regs[o + 1], regs[o + 2], regs[o + 3]]);
                if v != 0 || i < 4 {
                    d.push_str(&format!("{:02x}:{:08x} ", o, v));
                }
            }
            eprintln!("WHPX get_lapic written={} {}", written, d);
        }
        Ok(LapicState { regs })
    }

    fn set_lapic(&mut self, lapic: &LapicState) -> Result<(), HvError> {
        // Inverse of get_lapic: build the compact HV_X64_INTERRUPT_CONTROLLER_STATE from the
        // neutral xAPIC register page and pass it to WHvSetVirtualProcessorState.
        let src = &lapic.regs;
        let g = |apic_off: usize| -> u32 {
            u32::from_le_bytes([
                src[apic_off],
                src[apic_off + 1],
                src[apic_off + 2],
                src[apic_off + 3],
            ])
        };
        let mut vals = [0u32; 44];
        let id = g(0x20);
        if self.apic_base & (1 << 10) != 0 {
            let flat = id >> 24;
            vals[0] = if id == 0 { self.vp_index } else { flat };
        } else {
            vals[0] = id;
        }
        vals[1] = g(0x30); // ApicVersion
        vals[2] = g(0xd0); // ApicLdr
        vals[3] = g(0xe0); // ApicDfr
        vals[4] = g(0xf0); // ApicSpurious
        for i in 0..8 {
            vals[5 + i] = g(0x100 + i * 0x10);  // ApicIsr
            vals[13 + i] = g(0x180 + i * 0x10); // ApicTmr
            vals[21 + i] = g(0x200 + i * 0x10); // ApicIrr
        }
        vals[29] = g(0x280); // ApicEsr
        vals[30] = g(0x310); // ApicIcrHigh
        vals[31] = g(0x300); // ApicIcrLow
        vals[32] = g(0x320); // ApicLvtTimer
        vals[33] = g(0x330); // ApicLvtThermal
        vals[34] = g(0x340); // ApicLvtPerfmon
        vals[35] = g(0x350); // ApicLvtLint0
        vals[36] = g(0x360); // ApicLvtLint1
        vals[37] = g(0x370); // ApicLvtError
        vals[38] = g(0x2f0); // ApicLvtCmci
        vals[39] = g(0x280); // ApicErrorStatus (same APIC offset as ESR read; see get_lapic)
        vals[40] = g(0x380); // ApicInitialCount
        vals[41] = g(0x390); // ApicCounterValue
        vals[42] = g(0x3e0); // ApicDivideConfiguration
        vals[43] = g(0x2c0); // ApicRemoteRead
        let mut buf = AlignedBuf::new(4096, 4096);
        let out: &mut [u8] = buf.as_mut_slice();
        for (i, v) in vals.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&v.to_le_bytes());
        }
        let detail: String = vals
            .iter()
            .enumerate()
            .filter(|(i, v)| **v != 0 || *i < 5)
            .map(|(i, v)| format!("{i}:{v:08x}"))
            .collect::<Vec<_>>()
            .join(",");
        if trace_enabled() {
            eprintln!("WHPX set_lapic apic_base={:#x} {}", self.apic_base, detail);
        }
        note_call("WHvSetVirtualProcessorState(Lapic)", || format!("vp={} {}", self.vp_index, detail));
        let hr = unsafe {
            WHvSetVirtualProcessorState(
                self.partition,
                self.vp_index,
                WHvVirtualProcessorStateTypeInterruptControllerState2,
                buf.as_mut_ptr() as *const core::ffi::c_void,
                buf.len() as u32,
            )
        };
        ok("WHvSetVirtualProcessorState(Lapic)", hr)
    }

    fn get_msrs(&mut self, msrs: &mut Msrs) -> Result<usize, HvError> {
        let mut n = 0usize;
        for e in msrs.as_mut_slice().iter_mut() {
            if matches!(e.index, 0x02FF | 0x00FE | 0x06E0) {
                // Software-emulated / unsupported WHP registers (see handle_msr).
                e.data = match e.index {
                    0x02FF => (1 << 11) | 0x6,
                    0x00FE => 0x508,
                    _ => 0,
                };
                n += 1;
                continue;
            }
            if e.index == 0x001B {
                e.data = self.apic_base;
                n += 1;
                continue;
            }
            if e.index == 0x02FF {
                e.data = (1 << 11) | 0x6;
                n += 1;
                continue;
            }
            if e.index == 0x00FE {
                e.data = 0x508;
                n += 1;
                continue;
            }
            if let Some(name) = msr_name(e.index) {
                if let Ok(v) = get_reg64(self.partition, self.vp_index, name) {
                    e.data = v;
                    n += 1;
                    continue;
                }
            }
            e.data = 0;
        }
        Ok(n)
    }

    fn set_msrs(&mut self, msrs: &Msrs) -> Result<(), HvError> {
        // Apply known MSRs individually so one unsupported index does not abort the rest.
        for e in msrs.as_slice() {
            if e.index == 0x001B {
                self.apic_base = (e.data & !(1 << 8)) | (self.apic_base & (1 << 8));
                continue;
            }
            if matches!(e.index, 0x02FF | 0x00FE | 0x0010 | 0x06E0) {
                // MTRRdefType/MTRRcap/TSC/TSC_DEADLINE: see handle_msr (WHP register writes crash
                // WinHvPlatform on this Windows build during early setup).
                continue;
            }
            if let Some(name) = msr_name(e.index) {
                let _ = set_reg64(self.partition, self.vp_index, name, e.data);
            }
        }
        Ok(())
    }

    fn get_xsave(&mut self) -> Result<Vec<u8>, HvError> {
        // qemu only touches the XSAVE state once the guest has enabled XSAVE (CR4.OSXSAVE):
        // WHP rejects (and on some builds crashes on) XsaveState before that. The buffer must be
        // page-aligned (qemu uses qemu_memalign(page_size, xsave_len)).
        let cr4 = get_reg64(self.partition, self.vp_index, WHvX64RegisterCr4)?;
        if cr4 & (1 << 18) == 0 {
            return Err(HvError::Unavailable("xsave state: CR4.OSXSAVE not set".into()));
        }
        let len = self.xsave_len();
        let mut buf = AlignedBuf::new(len, 4096);
        let mut written = 0u32;
        note_call("WHvGetVirtualProcessorState(Xsave)", || format!("vp={} len={}", self.vp_index, len));
        let hr = unsafe {
            WHvGetVirtualProcessorState(
                self.partition,
                self.vp_index,
                WHvVirtualProcessorStateTypeXsaveState,
                buf.as_mut_ptr() as *mut core::ffi::c_void,
                buf.len() as u32,
                &mut written,
            )
        };
        ok("WHvGetVirtualProcessorState(Xsave)", hr)?;
        Ok(buf.as_slice()[..(written as usize).min(buf.len())].to_vec())
    }

    fn set_xsave(&mut self, xsave: &[u8]) -> Result<(), HvError> {
        if xsave.is_empty() {
            return Ok(());
        }
        let cr4 = get_reg64(self.partition, self.vp_index, WHvX64RegisterCr4)?;
        if cr4 & (1 << 18) == 0 {
            return Err(HvError::Unavailable("xsave state: CR4.OSXSAVE not set".into()));
        }
        let mut buf = AlignedBuf::new(xsave.len(), 4096);
        buf.as_mut_slice().copy_from_slice(xsave);
        note_call("WHvSetVirtualProcessorState(Xsave)", || format!("vp={} len={}", self.vp_index, xsave.len()));
        let hr = unsafe {
            WHvSetVirtualProcessorState(
                self.partition,
                self.vp_index,
                WHvVirtualProcessorStateTypeXsaveState,
                buf.as_mut_ptr() as *const core::ffi::c_void,
                buf.len() as u32,
            )
        };
        ok("WHvSetVirtualProcessorState(Xsave)", hr)
    }

    fn get_xcr0(&mut self) -> Result<u64, HvError> {
        get_reg64(self.partition, self.vp_index, WHvX64RegisterXCr0)
    }

    fn set_xcr0(&mut self, value: u64) -> Result<(), HvError> {
        set_reg64(self.partition, self.vp_index, WHvX64RegisterXCr0, value)
    }

    fn get_mp_state(&mut self) -> Result<u32, HvError> {
        let v = get_reg64(self.partition, self.vp_index, WHvRegisterInternalActivityState)?;
        // WHV_INTERNAL_ACTIVITY_REGISTER: bit0 StartupSuspend, bit1 HaltSuspend, bit2 IdleSuspend.
        if v & 2 != 0 {
            Ok(crate::hv::MP_STATE_HALTED)
        } else if v & 1 != 0 {
            Ok(crate::hv::MP_STATE_UNINITIALIZED)
        } else {
            Ok(crate::hv::MP_STATE_RUNNABLE)
        }
    }

    fn set_mp_state(&mut self, state: u32) -> Result<(), HvError> {
        let v = match state {
            crate::hv::MP_STATE_HALTED => 2u64,
            crate::hv::MP_STATE_UNINITIALIZED => 1u64,
            _ => 0u64,
        };
        set_reg64(self.partition, self.vp_index, WHvRegisterInternalActivityState, v)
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
        for name in [WHvX64RegisterDr0, WHvX64RegisterDr1, WHvX64RegisterDr2, WHvX64RegisterDr3, WHvX64RegisterDr6, WHvX64RegisterDr7] {
            let _ = set_reg64(self.partition, self.vp_index, name, 0);
        }
        Ok(())
    }

    fn reset_vcpu_events(&mut self) -> Result<(), HvError> {
        // Clear pending interruption / interrupt shadow.
        let _ = set_reg64(self.partition, self.vp_index, WHvRegisterPendingInterruption, 0);
        let _ = set_reg64(self.partition, self.vp_index, WHvRegisterInterruptState, 0);
        Ok(())
    }
}

impl WhpxVcpu {
    fn xsave_len(&self) -> usize {
        // Leaf 0xD subleaf 0 ECX is the XSAVE area size; fall back to 4096.
        let e = self.cpuid.iter().find(|e| e.function == 0xd && e.index == 0);
        match e {
            Some(e) if e.ecx as usize >= 4096 => (e.ecx as usize).min(16384),
            _ => 4096,
        }
    }
}

fn msr_name(index: u32) -> Option<WHV_REGISTER_NAME> {
    Some(match index {
        0xC000_0080 => WHvX64RegisterEfer,
        0xC000_0081 => WHvX64RegisterStar,
        0xC000_0082 => WHvX64RegisterLstar,
        0xC000_0083 => WHvX64RegisterCstar,
        0xC000_0084 => WHvX64RegisterSfmask,
        0xC000_0102 => WHvX64RegisterKernelGsBase,
        0x0000_0010 => WHvX64RegisterTsc,
        0x0000_0174 => WHvX64RegisterSysenterCs,
        0x0000_0175 => WHvX64RegisterSysenterEsp,
        0x0000_0176 => WHvX64RegisterSysenterEip,
        0x0000_0277 => WHvX64RegisterPat,
        0x0000_06E0 => WHvX64RegisterTscDeadline,
        _ => return None,
    })
}

impl Vcpu for WhpxVcpu {
    fn run(&mut self) -> Result<Exit<'_>, HvError> {
        self.maybe_warm_reset();
        self.apply_pending()?;
        self.last_exit_is_io_read = false;
        self.halt_pending = false;
        if let Some((addr, bytes, n)) = self.pending_rmw.take() {
            self.io_buf[..n].copy_from_slice(&bytes[..n]);
            return Ok(Exit::Io(IoAccess::MmioWrite { addr, data: &self.io_buf[..n] }));
        }
        // Loop over internal exits (CPUID/MSR/APIC EOI) until something the device model or loop
        // needs to see. The borrowed exit references `self.io_buf`/`self.mmio_buf`, so data is
        // copied into those stable buffers before returning.
        loop {
            note_call("WHvRunVirtualProcessor", || format!("vp={}", self.vp_index));
            let hr = unsafe {
                WHvRunVirtualProcessor(
                    self.partition,
                    self.vp_index,
                    self.exit_ctx.as_mut() as *mut _ as *mut core::ffi::c_void,
                    std::mem::size_of::<WHV_RUN_VP_EXIT_CONTEXT>() as u32,
                )
            };
            if hr < 0 {
                // A cancelled/aborted run can surface as an error HRESULT; treat the documented
                // cancellation as an interrupt so the loop re-enters.
                return Err(hr_err("WHvRunVirtualProcessor", hr));
            }
            let reason = self.exit_ctx.ExitReason;
            self.last_rip = self.exit_ctx.VpContext.Rip;
            self.last_rflags = self.exit_ctx.VpContext.Rflags;
            if ring_enabled() {
                let detail = match reason {
                    WHvRunVpExitReasonX64IoPortAccess => {
                        let c = unsafe { self.exit_ctx.Anonymous.IoPortAccess };
                        format!("port={:#x} info={:#x}", c.PortNumber, unsafe { c.AccessInfo.AsUINT32 })
                    }
                    WHvRunVpExitReasonMemoryAccess => {
                        let c = unsafe { self.exit_ctx.Anonymous.MemoryAccess };
                        format!(
                            "gpa={:#x} info={:#x} insn={:02x?}",
                            c.Gpa,
                            unsafe { c.AccessInfo.AsUINT32 },
                            &c.InstructionBytes[..(c.InstructionByteCount as usize).min(8)]
                        )
                    }
                    WHvRunVpExitReasonX64Cpuid => {
                        let c = unsafe { self.exit_ctx.Anonymous.CpuidAccess };
                        format!("leaf={:#x} sub={:#x}", c.Rax, c.Rcx)
                    }
                    WHvRunVpExitReasonX64MsrAccess => {
                        let c = unsafe { self.exit_ctx.Anonymous.MsrAccess };
                        format!("msr={:#x} info={:#x}", c.MsrNumber, unsafe { c.AccessInfo.AsUINT32 })
                    }
                    _ => String::new(),
                };
                ring_record(format!(
                    "reason={reason} rip={:#x} rflags={:#x} {}",
                    self.last_rip, self.last_rflags, detail
                ));
            }
            if self.trace_remaining > 0 {
                self.trace_remaining -= 1;
                let detail = match reason {
                    WHvRunVpExitReasonX64IoPortAccess => {
                        let c = unsafe { self.exit_ctx.Anonymous.IoPortAccess };
                        format!("port={:#x} info={:#x}", c.PortNumber, unsafe { c.AccessInfo.AsUINT32 })
                    }
                    WHvRunVpExitReasonMemoryAccess => {
                        let c = unsafe { self.exit_ctx.Anonymous.MemoryAccess };
                        format!(
                            "gpa={:#x} info={:#x} insn={:02x?}",
                            c.Gpa,
                            unsafe { c.AccessInfo.AsUINT32 },
                            &c.InstructionBytes[..(c.InstructionByteCount as usize).min(8)]
                        )
                    }
                    WHvRunVpExitReasonX64Cpuid => {
                        let c = unsafe { self.exit_ctx.Anonymous.CpuidAccess };
                        format!("leaf={:#x} sub={:#x}", c.Rax, c.Rcx)
                    }
                    WHvRunVpExitReasonX64MsrAccess => {
                        let c = unsafe { self.exit_ctx.Anonymous.MsrAccess };
                        format!("msr={:#x} info={:#x}", c.MsrNumber, unsafe { c.AccessInfo.AsUINT32 })
                    }
                    _ => String::new(),
                };
                tracing::info!(
                    vp = self.vp_index,
                    reason,
                    rip = format!("{:#x}", self.last_rip),
                    detail = %detail,
                    "WHPX exit"
                );
            }
            match reason {
                WHvRunVpExitReasonX64Cpuid => {
                    let ctx = unsafe { self.exit_ctx.Anonymous.CpuidAccess };
                    self.handle_cpuid(&ctx)?;
                    continue;
                }
                WHvRunVpExitReasonX64MsrAccess => {
                    let ctx = unsafe { self.exit_ctx.Anonymous.MsrAccess };
                    self.handle_msr(&ctx)?;
                    continue;
                }
                WHvRunVpExitReasonHypercall => {
                    // WHP delivers VMCALL here. We implement no KVM hypercalls (kvm-clock is done
                    // through MSRs), so return -KVM_ENOSYS (1000) in RAX after advancing RIP.
                    let mut names = [
                        WHvX64RegisterRip,
                        WHvX64RegisterRax,
                        WHvX64RegisterRbx,
                        WHvX64RegisterRcx,
                        WHvX64RegisterRdx,
                        WHvX64RegisterRsi,
                        WHvX64RegisterRdi,
                        WHvX64RegisterR8,
                    ];
                    let mut vals = [WHV_REGISTER_VALUE::default(); 8];
                    vals[0].Reg64 = self.exit_ctx.VpContext.Rip + self.instr_len() as u64;
                    vals[1].Reg64 = (-1000i64) as u64; // -KVM_ENOSYS
                    set_regs_impl(self.partition, self.vp_index, &mut names, &mut vals)?;
                    continue;
                }
                WHvRunVpExitReasonX64ApicEoi => {
                    // In userspace-IOAPIC mode the EOI exits tell us a level vector was
                    // acknowledged; the userspace IOAPIC models track their own lines, so this is
                    // informational. Continue without bothering the run loop.
                    continue;
                }
                WHvRunVpExitReasonX64InterruptWindow => {
                    return Ok(Exit::Yield);
                }
                WHvRunVpExitReasonCanceled => {
                    return Err(HvError::Interrupted);
                }
                WHvRunVpExitReasonX64Halt => {
                    // Real HLT suspension: set WHP's HaltSuspend bit and re-enter
                    // WHvRunVirtualProcessor, which then blocks the vCPU until an interrupt
                    // (WHvRequestInterrupt from the LAPIC/PIT/RTC/device path) is delivered or
                    // the kick callback cancels the run (WHvRunVpExitReasonCanceled ->
                    // HvError::Interrupted). This replaces the old 1 ms sleep-poll, so an idle
                    // guest consumes no host CPU.
                    //
                    // Guard: if WHP returns the HLT exit again immediately (HaltSuspend did not
                    // take effect, e.g. an interrupt is pending with IF=0, or the write was
                    // rejected), park the thread for 1 ms before re-entering so we can never
                    // spin at 100% CPU.
                    if self.halt_pending {
                        std::thread::sleep(std::time::Duration::from_millis(1));
                    }
                    self.halt_pending = true;
                    if !self.suspend_in_hlt() {
                        std::thread::sleep(std::time::Duration::from_millis(1));
                    }
                    continue;
                }
                WHvRunVpExitReasonX64IoPortAccess => {
                    let ctx = unsafe { self.exit_ctx.Anonymous.IoPortAccess };
                    return self.finish_portio(&ctx);
                }
                WHvRunVpExitReasonMemoryAccess => {
                    let ctx = unsafe { self.exit_ctx.Anonymous.MemoryAccess };
                    if let Some(ex) = self.finish_mmio(&ctx)? {
                        return Ok(ex);
                    }
                    // Unsupported instruction shape: inject the error via a shutdown-like
                    // diagnostic exit so the loop does not spin silently.
                    tracing::warn!(
                        gpa = format!("{:#x}", ctx.Gpa),
                        bytes = format!("{:02x?}", &ctx.InstructionBytes[..(ctx.InstructionByteCount as usize).min(16)]),
                        "WHPX: unsupported MMIO instruction"
                    );
                    return Ok(Exit::InternalError("whpx: unsupported MMIO instruction"));
                }
                WHvRunVpExitReasonUnrecoverableException
                | WHvRunVpExitReasonNone
                | WHvRunVpExitReasonInvalidVpRegisterValue => {
                    return Ok(Exit::Shutdown);
                }
                WHvRunVpExitReasonUnsupportedFeature => {
                    return Ok(Exit::Other(reason as u32));
                }
                WHvRunVpExitReasonException => {
                    return Ok(Exit::Yield);
                }
                other => {
                    tracing::debug!(reason = other, "WHPX: unhandled exit reason");
                    return Ok(Exit::Other(other as u32));
                }
            }
        }
    }

    fn run_owned(&mut self) -> Result<OwnedExit, HvError> {
        // The borrowed path is what the vCPU loop uses; build an owned exit from the same decode
        // without holding a borrow across the return.
        self.maybe_warm_reset();
        self.apply_pending()?;
        self.last_exit_is_io_read = false;
        self.halt_pending = false;
        if let Some((addr, bytes, n)) = self.pending_rmw.take() {
            return Ok(OwnedExit::MmioWrite { addr, data: bytes[..n].to_vec() });
        }
        loop {
            note_call("WHvRunVirtualProcessor", || format!("vp={}", self.vp_index));
            let hr = unsafe {
                WHvRunVirtualProcessor(
                    self.partition,
                    self.vp_index,
                    self.exit_ctx.as_mut() as *mut _ as *mut core::ffi::c_void,
                    std::mem::size_of::<WHV_RUN_VP_EXIT_CONTEXT>() as u32,
                )
            };
            if hr < 0 {
                return Err(hr_err("WHvRunVirtualProcessor", hr));
            }
            let reason = self.exit_ctx.ExitReason;
            self.last_rip = self.exit_ctx.VpContext.Rip;
            self.last_rflags = self.exit_ctx.VpContext.Rflags;
            if ring_enabled() {
                let detail = match reason {
                    WHvRunVpExitReasonX64IoPortAccess => {
                        let c = unsafe { self.exit_ctx.Anonymous.IoPortAccess };
                        format!("port={:#x} info={:#x}", c.PortNumber, unsafe { c.AccessInfo.AsUINT32 })
                    }
                    WHvRunVpExitReasonMemoryAccess => {
                        let c = unsafe { self.exit_ctx.Anonymous.MemoryAccess };
                        format!(
                            "gpa={:#x} info={:#x} insn={:02x?}",
                            c.Gpa,
                            unsafe { c.AccessInfo.AsUINT32 },
                            &c.InstructionBytes[..(c.InstructionByteCount as usize).min(8)]
                        )
                    }
                    WHvRunVpExitReasonX64Cpuid => {
                        let c = unsafe { self.exit_ctx.Anonymous.CpuidAccess };
                        format!("leaf={:#x} sub={:#x}", c.Rax, c.Rcx)
                    }
                    WHvRunVpExitReasonX64MsrAccess => {
                        let c = unsafe { self.exit_ctx.Anonymous.MsrAccess };
                        format!("msr={:#x} info={:#x}", c.MsrNumber, unsafe { c.AccessInfo.AsUINT32 })
                    }
                    _ => String::new(),
                };
                ring_record(format!(
                    "reason={reason} rip={:#x} rflags={:#x} {}",
                    self.last_rip, self.last_rflags, detail
                ));
            }
            if self.trace_remaining > 0 {
                self.trace_remaining -= 1;
                tracing::info!(vp = self.vp_index, reason, rip = format!("{:#x}", self.last_rip), "WHPX exit");
            }
            match reason {
                WHvRunVpExitReasonX64Cpuid => {
                    let ctx = unsafe { self.exit_ctx.Anonymous.CpuidAccess };
                    self.handle_cpuid(&ctx)?;
                    continue;
                }
                WHvRunVpExitReasonX64MsrAccess => {
                    let ctx = unsafe { self.exit_ctx.Anonymous.MsrAccess };
                    self.handle_msr(&ctx)?;
                    continue;
                }
                WHvRunVpExitReasonHypercall => {
                    let mut names = [WHvX64RegisterRip, WHvX64RegisterRax];
                    let mut vals = [WHV_REGISTER_VALUE::default(); 2];
                    vals[0].Reg64 = self.exit_ctx.VpContext.Rip + self.instr_len() as u64;
                    vals[1].Reg64 = (-1000i64) as u64; // -KVM_ENOSYS
                    set_regs_impl(self.partition, self.vp_index, &mut names, &mut vals)?;
                    continue;
                }
                WHvRunVpExitReasonX64ApicEoi => continue,
                WHvRunVpExitReasonX64InterruptWindow => return Ok(OwnedExit::Yield),
                WHvRunVpExitReasonCanceled => return Err(HvError::Interrupted),
                WHvRunVpExitReasonX64Halt => {
                    if self.halt_pending {
                        std::thread::sleep(std::time::Duration::from_millis(1));
                    }
                    self.halt_pending = true;
                    if !self.suspend_in_hlt() {
                        std::thread::sleep(std::time::Duration::from_millis(1));
                    }
                    continue;
                }
                WHvRunVpExitReasonUnrecoverableException
                | WHvRunVpExitReasonNone
                | WHvRunVpExitReasonInvalidVpRegisterValue => return Ok(OwnedExit::Shutdown),
                WHvRunVpExitReasonX64IoPortAccess => {
                    let ctx = unsafe { self.exit_ctx.Anonymous.IoPortAccess };
                    let access = unsafe { ctx.AccessInfo.AsUINT32 };
                    let is_write = access & 1 != 0;
                    // AccessSize is the port width in BYTES (1, 2, 4, or 8); clamp defensively.
                    let size = (((access >> 1) & 7) as usize).clamp(1, 8);
                    if (access >> 4) & 1 != 0 {
                        match self.string_portio(&ctx)? {
                            StringIo::Yield => continue,
                            StringIo::Out { port, data } => {
                                return Ok(OwnedExit::PioOut { port, data });
                            }
                            StringIo::In { port, size } => {
                                let n = size.min(self.io_buf.len());
                                for b in &mut self.io_buf[..n] {
                                    *b = 0;
                                }
                                self.last_exit_is_io_read = true;
                                return Ok(OwnedExit::PioIn { port, data: vec![0u8; n] });
                            }
                        }
                    }
                    let port = ctx.PortNumber;
                    if is_write {
                        let mut data = ctx.Rax.to_le_bytes()[..size.min(8)].to_vec();
                        data.resize(size.min(8), 0);
                        self.pending_rip = Some(self.exit_ctx.VpContext.Rip + self.instr_len() as u64);
                        return Ok(OwnedExit::PioOut { port, data });
                    } else {
                        self.pending_rip = Some(self.exit_ctx.VpContext.Rip + self.instr_len() as u64);
                        self.last_exit_is_io_read = true;
                        self.pending_read = PendingRead::Gpr { reg: 0, size: size.min(8) as u8, data: Vec::new(), src: 0, zx: size == 4 || size == 8 };
                        return Ok(OwnedExit::PioIn { port, data: vec![0u8; size.min(8)] });
                    }
                }
                WHvRunVpExitReasonMemoryAccess => {
                    let ctx = unsafe { self.exit_ctx.Anonymous.MemoryAccess };
                    if let Some(dec) = self.decode_mmio_access(&ctx) {
                        let access_type = (unsafe { ctx.AccessInfo.AsUINT32 }) & 3;
                        // AccessType: 0=read, 1=write, 2=execute.
                        let is_write = access_type == 1 || matches!(dec.kind, MmioKind::Write { .. });
                        // WHP does not fill VpContext.InstructionLength for MemoryAccess exits; use
                        // the length computed by our decoder. REP MOVS advances RIP only when RCX
                        // reaches zero (prepare_movs / apply_pending), so leave it alone here.
                        if !matches!(dec.kind, MmioKind::Movs { .. }) {
                            self.pending_rip = Some(self.exit_ctx.VpContext.Rip + dec.len as u64);
                        }
                        match dec.kind {
                            MmioKind::Read { reg, size } => {
                                self.pending_read = PendingRead::Gpr { reg, size, data: Vec::new(), src: 0, zx: size == 4 || size == 8 };
                                self.last_exit_is_io_read = true;
                                return Ok(OwnedExit::MmioRead { addr: ctx.Gpa, data: vec![0u8; size as usize] });
                            }
                            MmioKind::ReadZx { reg, size, dst } | MmioKind::ReadSx { reg, size, dst } => {
                                let _ = dst;
                                self.pending_read = PendingRead::Gpr { reg, size, data: Vec::new(), src: 0, zx: true };
                                self.last_exit_is_io_read = true;
                                return Ok(OwnedExit::MmioRead { addr: ctx.Gpa, data: vec![0u8; size as usize] });
                            }
                            MmioKind::Movs { size } => {
                                match self.prepare_movs(&ctx, size)? {
                                    Some(data) => {
                                        return Ok(OwnedExit::MmioWrite { addr: ctx.Gpa, data });
                                    }
                                    None => {
                                        self.last_exit_is_io_read = true;
                                        return Ok(OwnedExit::MmioRead { addr: ctx.Gpa, data: vec![0u8; size as usize] });
                                    }
                                }
                            }
                            MmioKind::Alu { op, size, lhs_mem, lhs_reg, rhs, dst, is_test } => {
                                self.last_mmio_addr = ctx.Gpa;
                                self.pending_read = PendingRead::Alu { op, size, lhs_mem, lhs_reg, rhs, dst, is_test };
                                self.last_exit_is_io_read = true;
                                return Ok(OwnedExit::MmioRead { addr: ctx.Gpa, data: vec![0u8; size as usize] });
                            }
                            MmioKind::Write { reg, size, imm } => {
                                let mut data = vec![0u8; size as usize];
                                match imm {
                                    Some(v) => {
                                        for k in 0..size as usize {
                                            data[k] = ((v as u64) >> (8 * k)) as u8;
                                        }
                                    }
                                    None => {
                                        if let Ok(regval) = get_reg64(self.partition, self.vp_index, GPR_REG_ORDER[reg as usize & 15]) {
                                            let b = regval.to_le_bytes();
                                            data.copy_from_slice(&b[..size as usize]);
                                        }
                                    }
                                }
                                let _ = is_write;
                                return Ok(OwnedExit::MmioWrite { addr: ctx.Gpa, data });
                            }
                        }
                    }
                    return Ok(OwnedExit::InternalError);
                }
                WHvRunVpExitReasonUnsupportedFeature => return Ok(OwnedExit::Other(reason as u32)),
                WHvRunVpExitReasonException => return Ok(OwnedExit::Yield),
                other => return Ok(OwnedExit::Other(other as u32)),
            }
        }
    }

    fn commit_read(&mut self, data: &[u8]) {
        // The borrowed loop writes into the data slice handed out by run_owned/run directly; the
        // owned path goes through commit_read. Both funnel into `pending_read`.
        if !self.last_exit_is_io_read {
            return;
        }
        if self.pending_string_in.is_some() || self.pending_movs.is_some() {
            // REP INS / REP MOVS: apply_pending stores io_buf at ES:RDI.
            let n = data.len().min(self.io_buf.len());
            self.io_buf[..n].copy_from_slice(&data[..n]);
            return;
        }
        if let PendingRead::Gpr { data: pd, src, .. } = &mut self.pending_read {
            pd.clear();
            pd.extend_from_slice(data);
            *src = 0;
        }
    }

    fn debug_snapshot(&self) -> Option<VcpuDebug> {
        // Read the LIVE RIP/RFLAGS from WHP: `last_rip`/`last_rflags` are only from the previous
        // exit, which is stale when the vCPU is interrupted while spinning without exits.
        let names = [
            WHvX64RegisterRsp,
            WHvX64RegisterCr3,
            WHvX64RegisterCr2,
            WHvX64RegisterRax,
            WHvX64RegisterRcx,
            WHvX64RegisterRdx,
            WHvX64RegisterRdi,
            WHvX64RegisterRsi,
            WHvX64RegisterR8,
            WHvX64RegisterR9,
            WHvX64RegisterRip,
            WHvX64RegisterRflags,
        ];
        let vals = get_regs_impl(self.partition, self.vp_index, &names).ok()?;
        if crate::envcfg::flag("EHYP_RIP_REGS") {
            let g = |i: usize| unsafe { vals[i].Reg64 };
            eprintln!(
                "RIP_REGS rax={:#x} rcx={:#x} rdx={:#x} rdi={:#x} rsi={:#x} r8={:#x} r9={:#x}",
                g(3), g(4), g(5), g(6), g(7), g(8), g(9)
            );
        }
        let rip = unsafe { vals[10].Reg64 };
        if crate::envcfg::flag("EHYP_DUMP_RIP_BYTES") {
            // Translate the live RIP through WHV (the page walk in machine_run cannot resolve it on
            // this OVMF mapping) and dump the bytes around it, so a spin loop can be disassembled.
            let mut res = WHV_TRANSLATE_GVA_RESULT::default();
            let mut gpa: u64 = 0;
            let hr = unsafe {
                WHvTranslateGva(
                    self.partition,
                    self.vp_index,
                    rip,
                    WHvTranslateGvaFlagValidateExecute,
                    &mut res,
                    &mut gpa,
                )
            };
            let mut line = format!(
                "RIP_BYTES rip={:#x} hr={:#x} code={} gpa={:#x}",
                rip, hr as u32, res.ResultCode, gpa
            );
            if hr >= 0 && res.ResultCode == WHvTranslateGvaResultSuccess {
                let start = gpa.saturating_sub(0x20);
                if let Some(hva) = self.gpa_to_hva(start, 0x60) {
                    // SAFETY: hva points at 0x60 bytes of mapped guest RAM.
                    let bytes = unsafe { std::slice::from_raw_parts(hva, 0x60) };
                    line.push_str(&format!(" bytes@{start:#x}="));
                    for b in bytes {
                        line.push_str(&format!("{b:02x}"));
                    }
                }
            }
            eprintln!("{line}");
        }
        Some(VcpuDebug {
            rip,
            rsp: unsafe { vals[0].Reg64 },
            cr3: unsafe { vals[1].Reg64 },
            rflags: unsafe { vals[11].Reg64 },
            cr2: unsafe { vals[2].Reg64 },
        })
    }

    fn inject_interrupt(&mut self, vector: u8) {
        // Inject a fixed interrupt to this vCPU's LAPIC (APIC id = vp_index in x2APIC mode).
        let bf: u64 = (WHvX64InterruptTypeFixed as u64 & 0xff)
            | ((WHvX64InterruptDestinationModePhysical as u64 & 0xf) << 8)
            | ((WHvX64InterruptTriggerModeEdge as u64 & 0xf) << 12);
        let ctl = WHV_INTERRUPT_CONTROL {
            _bitfield: bf,
            Destination: self.vp_index,
            Vector: vector as u32,
        };
        let _ = unsafe {
            WHvRequestInterrupt(
                self.partition,
                &ctl,
                std::mem::size_of::<WHV_INTERRUPT_CONTROL>() as u32,
            )
        };
    }

    fn state_handle(&self) -> Option<Box<dyn VcpuState + Send>> {
        // A second handle to the SAME WHP VP: register access is thread-safe and only valid while the
        // owning thread is parked outside WHvRunVirtualProcessor (snapshot / gdb stub do exactly
        // that). It must never be used to run the vCPU, and dropping it must not delete the VP.
        let mut h = WhpxVcpu::new(
            self.partition,
            self.vp_index,
            self.tsc_khz,
            self.vp_count.clone(),
            self.mapped.clone(),
        );
        h.cpuid = self.cpuid.clone();
        h.is_bsp = self.is_bsp;
        // Carry the software IA32_APIC_BASE across: the snapshot/gdb handle must read and restore
        // the same xAPIC/x2APIC mode as the running vCPU.
        h.apic_base = self.apic_base;
        Some(Box::new(h))
    }

    fn reset_to_vector(&mut self) -> Result<(), HvError> {
        self.reset_to_vector_inner()
    }

    fn set_control(&mut self, ctl: &Arc<crate::control::VmContext>) {
        self.ctl = Some(ctl.clone());
        self.reset_gen_seen = ctl.reset_gen.load(Ordering::SeqCst);
        // Install the backend kick: WHPX cancels a blocked WHvRunVirtualProcessor. The cancellation
        // applies to this VM's partition; we cancel the requested vCPU's current id space.
        let part = self.partition;
        let vp_count = self.vp_count.clone();
        let _ = ctl.kick_cb.set(Arc::new(move || {
            // Cancel every created VP: the BSP is parked inside WHvRunVirtualProcessor (HLT) and
            // only returns through WHvRunVpExitReasonCanceled (reported as Interrupted). A kick is
            // rare (producer wake / pause / stop), so cancelling each VP in turn is cheap.
            let n = vp_count.load(Ordering::Relaxed).max(1);
            for vp in 0..n {
                // SAFETY: partition is a live partition handle owned by the VM; cancelling a VP
                // that is not currently running is a documented no-op error.
                unsafe {
                    WHvCancelRunVirtualProcessor(part, vp, 0);
                }
            }
        }));
    }
}

// The borrowed `finish_portio`/`finish_mmio` helpers live in an impl block to keep `run` readable.
impl WhpxVcpu {
    fn finish_portio<'a>(&'a mut self, ctx: &WHV_X64_IO_PORT_ACCESS_CONTEXT) -> Result<Exit<'a>, HvError> {
        let access = unsafe { ctx.AccessInfo.AsUINT32 };
        let is_write = access & 1 != 0;
        // AccessSize is the port width in BYTES (1, 2, 4, or 8); clamp defensively.
        let size = (((access >> 1) & 7) as usize).clamp(1, 8);
        let port = ctx.PortNumber;
        let string_op = (access >> 4) & 1 != 0;
        if string_op {
            match self.string_portio(ctx)? {
                StringIo::Yield => return Ok(Exit::Yield),
                StringIo::Out { port, data } => {
                    let n = data.len().min(self.io_buf.len());
                    self.io_buf[..n].copy_from_slice(&data[..n]);
                    return Ok(Exit::Io(IoAccess::PioOut { port, data: &self.io_buf[..n] }));
                }
                StringIo::In { port, size } => {
                    let n = size.min(self.io_buf.len());
                    for b in &mut self.io_buf[..n] {
                        *b = 0;
                    }
                    self.last_exit_is_io_read = true;
                    return Ok(Exit::Io(IoAccess::PioIn { port, data: &mut self.io_buf[..n] }));
                }
            }
        }
        let mut len = self.instr_len() as u64;
        if len == 0 {
            // WHP normally fills InstructionLength for port I/O; if it is 0, compute from the
            // captured instruction bytes (same decode path as MMIO).
            let mut tmp = WHV_MEMORY_ACCESS_CONTEXT::default();
            tmp.InstructionByteCount = ctx.InstructionByteCount;
            tmp.InstructionBytes = ctx.InstructionBytes;
            if let Some(dec) = self.decode_mmio_access(&tmp) {
                len = dec.len as u64;
            } else if len == 0 {
                len = 1;
            }
        }
        self.pending_rip = Some(self.exit_ctx.VpContext.Rip + len);
        if is_write {
            let bytes = ctx.Rax.to_le_bytes();
            self.io_buf[..size].copy_from_slice(&bytes[..size]);
            Ok(Exit::Io(IoAccess::PioOut { port, data: &self.io_buf[..size] }))
        } else {
            // The device handler writes the read value into `data`; apply_pending copies it into
            // RAX before the next entry.
            for b in &mut self.io_buf[..size] {
                *b = 0;
            }
            self.pending_read = PendingRead::Gpr {
                reg: 0, // RAX
                size: size as u8,
                data: Vec::new(),
                src: 1,
                zx: size == 4,
            };
            // The borrowed slice points at io_buf; the generic loop's handler writes into it, and
            // apply_pending reads it back on the next run() (copying io_buf into pending_read).
            Ok(Exit::Io(IoAccess::PioIn { port, data: &mut self.io_buf[..size] }))
        }
    }

    fn finish_mmio<'a>(&'a mut self, ctx: &WHV_MEMORY_ACCESS_CONTEXT) -> Result<Option<Exit<'a>>, HvError> {
        let Some(dec) = self.decode_mmio_access(ctx) else {
            return Ok(None);
        };
        if !matches!(dec.kind, MmioKind::Movs { .. }) {
            self.pending_rip = Some(self.exit_ctx.VpContext.Rip + dec.len as u64);
        }
        let addr = ctx.Gpa;
        match dec.kind {
            MmioKind::Read { reg, size } => {
                let n = (size as usize).min(8);
                self.mmio_buf.clear();
                self.mmio_buf.resize(n, 0);
                self.pending_read = PendingRead::Gpr { reg, size, data: Vec::new(), src: 2, zx: size == 4 || size == 8 };
                Ok(Some(Exit::Io(IoAccess::MmioRead { addr, data: &mut self.mmio_buf[..n] })))
            }
            MmioKind::ReadZx { reg, size, dst } => {
                let n = (size as usize).min(8);
                self.mmio_buf.clear();
                self.mmio_buf.resize(n, 0);
                self.pending_read = PendingRead::Gpr { reg, size, data: Vec::new(), src: 2, zx: true };
                let _ = dst;
                Ok(Some(Exit::Io(IoAccess::MmioRead { addr, data: &mut self.mmio_buf[..n] })))
            }
            MmioKind::ReadSx { reg, size, dst } => {
                let n = (size as usize).min(8);
                self.mmio_buf.clear();
                self.mmio_buf.resize(n, 0);
                self.pending_read = PendingRead::Gpr { reg, size, data: Vec::new(), src: 2, zx: true };
                let _ = dst;
                Ok(Some(Exit::Io(IoAccess::MmioRead { addr, data: &mut self.mmio_buf[..n] })))
            }
            MmioKind::Movs { size } => {
                let n = (size as usize).min(8);
                match self.prepare_movs(ctx, size)? {
                    Some(data) => {
                        self.io_buf[..n].copy_from_slice(&data[..n]);
                        Ok(Some(Exit::Io(IoAccess::MmioWrite { addr, data: &self.io_buf[..n] })))
                    }
                    None => {
                        // The device read must land in `io_buf`: apply_pending stores io_buf at
                        // ES:RDI (and commit_read copies into io_buf on the owned path).
                        for b in &mut self.io_buf[..n] {
                            *b = 0;
                        }
                        self.last_exit_is_io_read = true;
                        Ok(Some(Exit::Io(IoAccess::MmioRead { addr, data: &mut self.io_buf[..n] })))
                    }
                }
            }
            MmioKind::Alu { op, size, lhs_mem, lhs_reg, rhs, dst, is_test } => {
                let n = (size as usize).min(8);
                self.last_mmio_addr = addr;
                self.mmio_buf.clear();
                self.mmio_buf.resize(n, 0);
                self.pending_read = PendingRead::Alu { op, size, lhs_mem, lhs_reg, rhs, dst, is_test };
                Ok(Some(Exit::Io(IoAccess::MmioRead { addr, data: &mut self.mmio_buf[..n] })))
            }
            MmioKind::Write { reg, size, imm } => {
                let n = (size as usize).min(8);
                let mut bytes = [0u8; 8];
                match imm {
                    Some(v) => {
                        for k in 0..n {
                            bytes[k] = ((v as u64) >> (8 * k)) as u8;
                        }
                    }
                    None => {
                        let regval = get_reg64(self.partition, self.vp_index, GPR_REG_ORDER[reg as usize & 15])?;
                        bytes.copy_from_slice(&regval.to_le_bytes());
                    }
                }
                self.io_buf[..n].copy_from_slice(&bytes[..n]);
                Ok(Some(Exit::Io(IoAccess::MmioWrite { addr, data: &self.io_buf[..n] })))
            }
        }
    }
}
