//! Hypervisor abstraction (the OpenVMM `virt` crate shape).
//!
//! easy-hypervisor today runs on KVM only, but the architecture must not *require* KVM: the goal is that a
//! different VMX backend — Microsoft Hypervisor (mshv), WHPX, a bare-metal VMX driver, or an
//! easyos-style `SYS_VCPU_*` capability backend — can be dropped in later **without touching the
//! vCPU loop, the device model, or `CpuIo`**.
//!
//! This module is the seam. It defines:
//!   * [`Exit`] — a hypervisor-neutral description of why the guest returned to the host (an I/O or
//!     MMIO access, HLT, shutdown, an MSR access, an internal error, ...). Devices and the run loop
//!     are written against *this*, not against `kvm_ioctls::VcpuExit`.
//!   * [`Hypervisor`] — opens the backend (`/dev/kvm` today; an MSR/ioctl handle or a capability
//!     endpoint tomorrow) and creates a [`Vm`].
//!   * [`Vm`] — memory slots ([`Vm::set_memory_slot`]), interrupt delivery ([`Vm::set_irq_line`],
//!     [`Vm::signal_msi`], [`Vm::register_irqfd`], [`Vm::register_ioevent`]), irqchip/clock state
//!     ([`Vm::get_irqchip_state`], ...) and vCPU creation. Every method is object-safe and has a
//!     default "unavailable" body so a backend only implements what it supports.
//!   * [`Vcpu`] — run, the architectural register/state surface ([`Vcpu::get_regs`],
//!     [`Vcpu::set_sregs`], MSRs, LAPIC, XSAVE, ...), `cpuid`/`tsc_khz`/debug hooks, and
//!     `inject_interrupt`.
//!
//! The KVM implementation lives in `hv_kvm.rs` behind these traits; the rest of the VMM depends only
//! on this file. A second backend is a new file implementing the same traits — nothing else changes.
//!
//! Deliberately small: this is a *seam*, not a full port. The concrete device model still calls the
//! existing KVM-specific code through an adapter until the neutral traits are gradually adopted; the
//! point is that the boundary (`Exit`, the traits) exists and is tested, so "swap the backend" is a
//! future file, not a future rewrite.

use std::future::Future;
use crate::RawFd;

/// One MMIO or PIO access the guest asked the host to service.
#[derive(Debug)]
pub enum IoAccess<'a> {
    /// `KVM_EXIT_IO` in/out: `port` is the x86 I/O port, `data` the bytes transferred.
    PioIn { port: u16, data: &'a mut [u8] },
    PioOut { port: u16, data: &'a [u8] },
    /// `KVM_EXIT_MMIO` read/write: `addr` is the guest-physical address.
    MmioRead { addr: u64, data: &'a mut [u8] },
    MmioWrite { addr: u64, data: &'a [u8] },
}

/// A hypervisor-neutral vCPU exit. Deliberately a small, closed set covering what the device model and
/// run loop must react to; backend-specific oddities are folded into [`Exit::Other`].
#[derive(Debug)]
pub enum Exit<'a> {
    /// A port or memory-mapped I/O access to service (the common case on x86).
    Io(IoAccess<'a>),
    /// The guest executed HLT.
    Hlt,
    /// The guest requested shutdown (triple fault / poweroff).
    Shutdown,
    /// The guest wrote/read an MSR the backend forwarded to userspace.
    MsrWrite { index: u32, data: u64 },
    MsrRead { index: u32, error: u32 },
    /// The guest is halted / an interrupt window opened / a spurious wake — no device action.
    Yield,
    /// A backend-internal error with a printable reason.
    InternalError(&'a str),
    /// Anything else (backend-specific); carries the raw reason code for diagnostics.
    Other(u32),
}

impl Exit<'_> {
    /// True if this exit carries an I/O access (so the loop should route it to `CpuIo`).
    pub fn is_io(&self) -> bool {
        matches!(self, Exit::Io(_))
    }
}

/// Errors a hypervisor backend can return. Backend-neutral.
#[derive(Debug)]
pub enum HvError {
    /// The backend is not available on this machine (e.g. `/dev/kvm` missing, VT-x absent).
    Unavailable(String),
    /// The vCPU is not yet runnable (e.g. an x86 AP before INIT/SIPI). The loop should back off and
    /// retry rather than treating this as fatal.
    NotReady,
    /// `run` was interrupted by a signal; the loop should simply re-enter.
    Interrupted,
    /// An operation failed; the string is the backend's message.
    Backend(String),
}

impl std::fmt::Display for HvError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HvError::Unavailable(s) => write!(f, "hypervisor unavailable: {s}"),
            HvError::NotReady => write!(f, "vCPU not ready"),
            HvError::Interrupted => write!(f, "vCPU run interrupted"),
            HvError::Backend(s) => write!(f, "hypervisor error: {s}"),
        }
    }
}

impl std::error::Error for HvError {}

/// Memory-slot flag: let the hypervisor track writes to this slot in a dirty-page bitmap
/// (`KVM_MEM_LOG_DIRTY_PAGES` on KVM). Used by live migration's pre-copy phase.
pub const MEM_LOG_DIRTY_PAGES: u32 = 1;

/// One guest-memory slot (`KVM_SET_USER_MEMORY_REGION`). A zero `memory_size` deletes the slot.
#[derive(Debug, Clone, Copy)]
pub struct MemorySlot {
    pub slot: u32,
    pub guest_phys_addr: u64,
    pub memory_size: u64,
    pub userspace_addr: u64,
    pub flags: u32,
}

/// Address space a KVM ioeventfd matches on: a PIO port or an MMIO address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IoEventAddr {
    Pio(u64),
    Mmio(u64),
}

/// An x86 CPUID leaf (the neutral form of `kvm_cpuid_entry2`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[repr(C)]
pub struct CpuidEntry {
    pub function: u32,
    pub index: u32,
    pub flags: u32,
    pub eax: u32,
    pub ebx: u32,
    pub ecx: u32,
    pub edx: u32,
    pub padding: [u32; 3],
}

/// An opaque, backend-owned snapshot of the interrupt-controller state. `KVM_GET_IRQCHIP` has three
/// chips (PIC master/slave + IOAPIC) each 512 bytes; a backend without an in-kernel irqchip (or with
/// a different topology) returns `None`/empty and the snapshot simply omits hardware irqchip state.
pub type IrqchipState = Vec<u8>;

/// The in-kernel irqchip sub-devices a snapshot captures.
pub const IRQCHIP_KIND_PIC_MASTER: u32 = 0;
pub const IRQCHIP_KIND_PIC_SLAVE: u32 = 1;
pub const IRQCHIP_KIND_IOAPIC: u32 = 2;

/// KVM `kvm_mp_state` values, re-exported neutrally so callers don't need `kvm_bindings`.
pub const MP_STATE_RUNNABLE: u32 = 0;
pub const MP_STATE_UNINITIALIZED: u32 = 1;
pub const MP_STATE_HALTED: u32 = 3;

/// The guest ISA this build targets. The `VcpuState` methods below are the x86_64 register surface;
/// AArch64 backends implement the `ArmVcpuState` side in [`crate::arch::aarch64::regs`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArchKind {
    X86_64,
    Aarch64,
}

/// Compile-time guest architecture of this build.
pub const ARCH: ArchKind = crate::arch::CURRENT_KIND;

/// AArch64 MP-state values (KVM `KVM_ARM_VCPU_POWER_OFF` etc.), re-exported neutrally.
pub const ARM_MP_STATE_RUNNABLE: u32 = 0;
pub const ARM_MP_STATE_POWER_OFF: u32 = 1;

/// AArch64 GIC interrupt types for `Vm::set_arm_irq_line`.
pub const ARM_IRQ_TYPE_SGI: u32 = 0;
pub const ARM_IRQ_TYPE_PPI: u32 = 1;
pub const ARM_IRQ_TYPE_SPI: u32 = 2;

/// Snapshot kind for the AArch64 GICv3 distributor/redistributor state.
pub const IRQCHIP_KIND_GIC_V3: u32 = 0x100;

/// A named hypervisor backend (KVM, mshv, whpx, native-vmx, ...). Opening one yields a [`Vm`].
/// Object-safe: the VMM holds an `Arc<dyn Hypervisor>`.
pub trait Hypervisor: Send + Sync {
    /// Human-readable backend name (for logs / choosing a backend).
    fn name(&self) -> &'static str;

    /// Create a VM with `mem_bytes` of guest RAM.
    fn create_vm(&self, mem_bytes: u64) -> Result<Box<dyn Vm>, HvError>;

    /// Max vCPU ids the host supports (diagnostic; 0 = unknown).
    fn max_vcpus(&self) -> i32 { 0 }
    fn max_vcpu_id(&self) -> i32 { 0 }
    /// Host-supported CPUID leaf table (used to build the model-filtered guest table).
    fn supported_cpuid(&self) -> Result<Vec<CpuidEntry>, HvError> {
        Err(HvError::Unavailable("supported_cpuid".into()))
    }
    /// The list of MSR indices the host backend supports (x86; for the AP MSR round-trip).
    fn msr_index_list(&self) -> Vec<u32> { Vec::new() }
    /// Whether the guest CPU must be restricted to xAPIC mode (CPUID leaf 1 ECX bit 21 clear) and
    /// use the legacy LAPIC MMIO page. Backends that emulate the local APIC in userspace (HVF)
    /// return true; KVM and WHPX use x2APIC and return false.
    fn wants_xapic(&self) -> bool { false }
}

/// A virtual machine on some backend.
///
/// Everything here is object-safe and defaults to `HvError::Unavailable`, so a minimal backend (tests,
/// easyos) only overrides what it can actually do. The VMM holds this as `Arc<dyn Vm>`.
pub trait Vm: Send + Sync {
    /// Create vCPU number `id` (0 = BSP).
    fn create_vcpu(&self, id: u32) -> Result<Box<dyn Vcpu>, HvError>;

    /// Create/modify a guest-memory slot. A zero `memory_size` deletes it.
    fn set_memory_slot(&self, _slot: MemorySlot) -> Result<(), HvError> {
        Err(HvError::Unavailable("set_memory_slot".into()))
    }
    /// Read and clear the dirty-page bitmap for a memory slot that was registered with
    /// [`MEM_LOG_DIRTY_PAGES`]. One bit per host page (bit i = page i of the slot is dirty).
    /// Default: unsupported.
    fn get_dirty_log(&self, _slot: u32, _memory_size: usize) -> Result<Vec<u64>, HvError> {
        Err(HvError::Unavailable("get_dirty_log".into()))
    }
    /// Drive a level-triggered GSI line (KVM_IRQ_LINE).
    fn set_irq_line(&self, _gsi: u32, _level: bool) -> Result<(), HvError> {
        Err(HvError::Unavailable("set_irq_line".into()))
    }
    /// Inject an MSI message.
    fn signal_msi(&self, _addr: u64, _data: u32) -> Result<(), HvError> {
        Err(HvError::Unavailable("signal_msi".into()))
    }
    /// MSI from a PCI device identified by its requester id (bus<<8 | dev<<3 | fn). GICv3 ITS
    /// translates (device id, event id) to an LPI; the plain `signal_msi` address form is used by
    /// x86 APIC / GICv2m where the address itself carries the routing.
    fn signal_msi_dev(&self, _devid: u32, addr: u64, data: u32) -> Result<(), HvError> {
        self.signal_msi(addr, data)
    }
    /// Register an eventfd as an irqfd for `gsi` (writing the eventfd raises the GSI and wakes a
    /// parked vCPU). Takes ownership of `fd`.
    fn register_irqfd(&self, _fd: RawFd, _gsi: u32) -> Result<(), HvError> {
        Err(HvError::Unavailable("register_irqfd".into()))
    }
    fn unregister_irqfd(&self, _fd: RawFd, _gsi: u32) -> Result<(), HvError> {
        Err(HvError::Unavailable("unregister_irqfd".into()))
    }
    /// Register an eventfd as an ioeventfd: a guest write to `addr` of `len` bytes (2 or 4)
    /// whose value equals `datamatch` signals it. `len` must match the guest's access width:
    /// virtio-mmio QUEUE_NOTIFY is a 4-byte write, virtio-pci modern Queue Notify is a 2-byte
    /// write (an ioeventfd with the wrong width never matches and the guest hangs).
    /// Takes ownership of `fd`.
    fn register_ioevent(&self, _fd: RawFd, _addr: IoEventAddr, _datamatch: u32, _len: u8) -> Result<(), HvError> {
        Err(HvError::Unavailable("register_ioevent".into()))
    }
    fn unregister_ioevent(&self, _fd: RawFd, _addr: IoEventAddr, _datamatch: u32, _len: u8) -> Result<(), HvError> {
        Err(HvError::Unavailable("unregister_ioevent".into()))
    }
    /// Add/replace an MSI route for `gsi` (`addr`/`data`). The VM keeps the full dynamic route table
    /// (base + these) and pushes it to the backend. Default: no-op (no in-kernel routing table).
    fn set_msi_route(&self, _gsi: u32, _addr: u64, _data: u32) -> Result<(), HvError> { Ok(()) }
    fn remove_msi_route(&self, _gsi: u32) -> Result<(), HvError> { Ok(()) }
    /// Remember the base irqchip route table installed at creation (so dynamic routes are not lost).
    fn set_base_routes(&self, _routes: Vec<IrqchipRoute>) {}
    /// Snapshot the in-kernel irqchip state (PIC master/slave + IOAPIC). Empty when not applicable.
    fn get_irqchip_state(&self, _kind: u32) -> Result<IrqchipState, HvError> {
        Err(HvError::Unavailable("get_irqchip_state".into()))
    }
    fn set_irqchip_state(&self, _kind: u32, _state: &[u8]) -> Result<(), HvError> {
        Err(HvError::Unavailable("set_irqchip_state".into()))
    }
    /// Snapshot/restore the in-kernel PIT (kernel-irqchip mode).
    fn get_pit_state(&self) -> Result<Vec<u8>, HvError> {
        Err(HvError::Unavailable("get_pit_state".into()))
    }
    fn set_pit_state(&self, _state: &[u8]) -> Result<(), HvError> {
        Err(HvError::Unavailable("set_pit_state".into()))
    }
    /// Snapshot/restore the guest virtual clock (`KVM_GET_CLOCK`/`KVM_SET_CLOCK`; the neutral layout
    /// is opaque to callers).
    fn get_clock_state(&self) -> Result<Vec<u8>, HvError> {
        Err(HvError::Unavailable("get_clock_state".into()))
    }
    fn set_clock_state(&self, _state: &[u8]) -> Result<(), HvError> {
        Err(HvError::Unavailable("set_clock_state".into()))
    }
    /// The current guest clock in nanoseconds (0 if unavailable). Used by the PM timer.
    fn guest_clock_ns(&self) -> Option<u64> { None }
    /// Create a vCPU handle for an already-existing vCPU fd (used to read/write AP vCPU state
    /// while parked; never run it). Default: unavailable.
    fn vcpu_from_raw_fd(&self, _fd: RawFd) -> Result<Box<dyn Vcpu>, HvError> {
        Err(HvError::Unavailable("vcpu_from_raw_fd".into()))
    }
    /// A raw identifier of the underlying VM (e.g. a VM fd for diagnostics). 0 = none.
    fn raw_id(&self) -> i64 { 0 }
    /// Create the backend's interrupt controller (in-kernel irqchip / split-IQCHIP) and install the
    /// base GSI routing table. `cfg` is the neutral description; KVM implements the ioctls.
    fn init_irqchip(&self, _cfg: &IrqchipConfig) -> Result<(), HvError> {
        Err(HvError::Unavailable("init_irqchip".into()))
    }
    /// AArch64: drive a GIC interrupt line (`irq_type` = SGI/PPI/SPI, `num` the GIC number,
    /// `vcpu` the target for SGIs/PPIs, 0 for SPIs). Default: unsupported.
    fn set_arm_irq_line(&self, _vcpu: u32, _irq_type: u32, _num: u32, _level: bool) -> Result<(), HvError> {
        Err(HvError::Unavailable("set_arm_irq_line".into()))
    }
    /// AArch64: create the in-kernel GICv3 (and optional ITS) for this VM. Default: unsupported.
    fn init_gic(&self, _its: bool) -> Result<(), HvError> {
        Err(HvError::Unavailable("init_gic".into()))
    }
    /// Map a CFI pflash region at guest-physical `base` (ARM virt firmware: two 64 MiB pflash
    /// devices, CODE at 0 and VARS at 0x400_0000). Default: unsupported (backend has no pflash).
    fn map_arm_pflash(&self, _base: u64, _storage: Vec<u8>) -> Result<(), HvError> {
        Err(HvError::Unavailable("map_arm_pflash".into()))
    }
    /// ARM virt: configure the fw_cfg MMIO device (RAM size in bytes, CPU count).
    fn arm_fwcfg(&self, _ram_size: u64, _cpus: u32) -> Result<(), HvError> {
        Err(HvError::Unavailable("arm_fwcfg".into()))
    }
    /// ARM virt: add named fw_cfg files (e.g. `etc/acpi/tables`, `etc/table-loader`,
    /// `etc/acpi/rsdp`) that UEFI firmware reads through the file directory.
    fn arm_fwcfg_files(&self, _files: Vec<(String, Vec<u8>)>) -> Result<(), HvError> {
        Err(HvError::Unavailable("arm_fwcfg_files".into()))
    }
    /// ARM virt: mark named fw_cfg files as guest-writable (e.g. `etc/ramfb`).
    fn arm_fwcfg_writable_files(&self, _names: Vec<String>) -> Result<(), HvError> {
        Ok(())
    }
    /// ARM virt: take the most recent guest write to a writable fw_cfg file (name, item bytes).
    fn arm_fwcfg_take_write(&self) -> Option<(String, Vec<u8>)> {
        None
    }
    /// Whether the backend can deliver an x86 TSC-deadline timer (CPUID leaf 1 ECX bit 24).
    fn tsc_deadline_timer(&self) -> bool { false }
    /// Whether the machine must run the userspace PIC/IOAPIC/PIT models (backends without an
    /// in-kernel irqchip, e.g. WHPX) regardless of the configured `irqchip` mode.
    fn requires_userspace_irqchip(&self) -> bool { false }
}

/// Neutral description of the irqchip topology the machine wants.
#[derive(Debug, Clone, Copy)]
pub struct IrqchipConfig {
    /// Split irqchip: userspace PIC/IOAPIC/PIT + in-kernel LAPIC.
    pub split: bool,
    /// Create the in-kernel PIT (only valid without split).
    pub pit: bool,
    /// Enable x2APIC API with 32-bit IDs.
    pub x2apic: bool,
    /// Host max vCPU id (diagnostic / cap plumbing).
    pub max_vcpu_id: u64,
}

/// One static irqchip route (base routing entry) a backend keeps across dynamic updates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IrqchipRoute {
    /// GSI -> (irqchip, pin). `irqchip`: 0 = PIC master, 1 = PIC slave, 2 = IOAPIC.
    Irqchip { gsi: u32, chip: u32, pin: u32 },
    /// GSI -> MSI (reservation or dynamic route).
    Msi { gsi: u32, addr: u64, data: u32 },
}

/// Architecture-neutral vCPU state surface (execution + lifecycle). The register/state accessors
/// are architecture-specific: x86_64 backends additionally implement [`X86VcpuState`] and AArch64
/// backends implement the `*_arm_*` methods below (or a dedicated trait in `arch/aarch64`).
///
/// Every method defaults to `HvError::Unavailable`/no-op so a minimal backend (tests, easyos) only
/// overrides what it can actually do.
pub trait VcpuState: Send {
    /// Configure guest-debug (hw breakpoint / single step). `kind`: 0 = off, 1 = hw bp at `addr`,
    /// 2 = single-step `block_irqs`; default no-op.
    fn set_debug(&mut self, _kind: u8, _addr: u64, _block_irqs: bool) -> Result<(), HvError> { Ok(()) }

    /// x86_64 register/state view of this state handle, when the backend implements
    /// [`X86VcpuState`]. AArch64 state handles return `None`.
    fn as_x86(&mut self) -> Option<&mut dyn X86VcpuState> { None }

    // ---- AArch64 architectural state (default: unsupported; x86_64 never calls these) ----------
    /// AArch64 general registers (x0..x30, SP, PC, PSTATE).
    fn get_arm_regs(&mut self) -> Result<crate::arch::arm_types::ArmRegs, HvError> {
        Err(HvError::Unavailable("get_arm_regs".into()))
    }
    fn set_arm_regs(&mut self, _regs: &crate::arch::arm_types::ArmRegs) -> Result<(), HvError> {
        Err(HvError::Unavailable("set_arm_regs".into()))
    }
    /// AArch64: read/write a single `KVM_REG_ARM64` one-reg id (sysregs, core regs, timer).
    fn get_one_reg(&mut self, _id: u64) -> Result<u64, HvError> {
        Err(HvError::Unavailable("get_one_reg".into()))
    }
    fn set_one_reg(&mut self, _id: u64, _value: u64) -> Result<(), HvError> {
        Err(HvError::Unavailable("set_one_reg".into()))
    }
    /// AArch64: per-vCPU init (`KVM_ARM_VCPU_INIT`) with the requested feature bits.
    fn vcpu_init(&mut self, _features: &[u32]) -> Result<(), HvError> {
        Err(HvError::Unavailable("vcpu_init".into()))
    }
    /// AArch64: park/unpark the vCPU (`KVM_ARM_VCPU_POWER_OFF`).
    fn get_arm_mp_state(&mut self) -> Result<u32, HvError> { Err(HvError::Unavailable("get_arm_mp_state".into())) }
    fn set_arm_mp_state(&mut self, _state: u32) -> Result<(), HvError> { Err(HvError::Unavailable("set_arm_mp_state".into())) }
}

/// x86_64 architectural vCPU state surface (registers, segments, LAPIC, MSRs, XSAVE, CPUID, TSC).
/// Implemented by the x86_64 backends (KVM/WHPX/easyos); compiled on every target so the shared
/// seam stays one trait object, but its payload types live in `arch/x86_64/regs.rs`.
pub trait X86VcpuState: VcpuState {
    fn get_regs(&mut self) -> Result<crate::arch::x86_64::regs::Regs, HvError> {
        Err(HvError::Unavailable("get_regs".into()))
    }
    fn set_regs(&mut self, _regs: &crate::arch::x86_64::regs::Regs) -> Result<(), HvError> {
        Err(HvError::Unavailable("set_regs".into()))
    }
    fn get_sregs(&mut self) -> Result<crate::arch::x86_64::regs::Sregs, HvError> {
        Err(HvError::Unavailable("get_sregs".into()))
    }
    fn set_sregs(&mut self, _sregs: &crate::arch::x86_64::regs::Sregs) -> Result<(), HvError> {
        Err(HvError::Unavailable("set_sregs".into()))
    }
    fn get_fpu(&mut self) -> Result<crate::arch::x86_64::regs::Fpu, HvError> {
        Err(HvError::Unavailable("get_fpu".into()))
    }
    fn set_fpu(&mut self, _fpu: &crate::arch::x86_64::regs::Fpu) -> Result<(), HvError> {
        Err(HvError::Unavailable("set_fpu".into()))
    }
    fn get_lapic(&mut self) -> Result<crate::arch::x86_64::regs::LapicState, HvError> {
        Err(HvError::Unavailable("get_lapic".into()))
    }
    fn set_lapic(&mut self, _lapic: &crate::arch::x86_64::regs::LapicState) -> Result<(), HvError> {
        Err(HvError::Unavailable("set_lapic".into()))
    }
    fn get_msrs(&mut self, _msrs: &mut crate::arch::x86_64::regs::Msrs) -> Result<usize, HvError> {
        Err(HvError::Unavailable("get_msrs".into()))
    }
    fn set_msrs(&mut self, _msrs: &crate::arch::x86_64::regs::Msrs) -> Result<(), HvError> {
        Err(HvError::Unavailable("set_msrs".into()))
    }
    /// XSAVE area (opaque bytes, 4096 on x86 with AVX).
    fn get_xsave(&mut self) -> Result<Vec<u8>, HvError> {
        Err(HvError::Unavailable("get_xsave".into()))
    }
    fn set_xsave(&mut self, _xsave: &[u8]) -> Result<(), HvError> {
        Err(HvError::Unavailable("set_xsave".into()))
    }
    /// XCR0 value (x87|SSE|AVX).
    fn get_xcr0(&mut self) -> Result<u64, HvError> { Err(HvError::Unavailable("get_xcr0".into())) }
    fn set_xcr0(&mut self, _value: u64) -> Result<(), HvError> { Err(HvError::Unavailable("set_xcr0".into())) }
    /// MP state (RUNNABLE / UNINITIALIZED / HALTED).
    fn get_mp_state(&mut self) -> Result<u32, HvError> { Err(HvError::Unavailable("get_mp_state".into())) }
    fn set_mp_state(&mut self, _state: u32) -> Result<(), HvError> { Err(HvError::Unavailable("set_mp_state".into())) }
    /// CPUID table for this vCPU.
    fn set_cpuid(&mut self, _entries: &[CpuidEntry]) -> Result<(), HvError> {
        Err(HvError::Unavailable("set_cpuid".into()))
    }
    /// TSC frequency in kHz.
    fn get_tsc_khz(&mut self) -> Result<u32, HvError> { Err(HvError::Unavailable("get_tsc_khz".into())) }
    fn set_tsc_khz(&mut self, _khz: u32) -> Result<(), HvError> { Err(HvError::Unavailable("set_tsc_khz".into())) }
    /// Clear the vCPU's pending-interrupt/exception shadow state (KVM_SET_VCPU_EVENTS reset).
    fn reset_vcpu_events(&mut self) -> Result<(), HvError> { Ok(()) }
    /// Reset debug registers (DR6/DR7) to architectural reset.
    fn reset_debug_regs(&mut self) -> Result<(), HvError> { Ok(()) }
    /// KVM_GET_VAPIC / KVM_SET_VAPIC (default no-op).
    fn set_vapic_addr(&mut self, _gpa: u64) -> Result<(), HvError> { Ok(()) }
}

/// A virtual CPU on some backend.
pub trait Vcpu: VcpuState + Send {
    /// Run until the next exit; return the neutral [`Exit`]. The returned borrow points into the
    /// backend's shared run page and is valid until the next `run`. Return [`HvError::NotReady`] /
    /// [`HvError::Interrupted`] for the retry/re-enter conditions so the generic loop handles them.
    fn run(&mut self) -> Result<Exit<'_>, HvError>;

    /// Run and return an **owned** exit (no borrow of `self`), with the I/O bytes copied out. After the
    /// caller services a read (PioIn/MmioRead) it must call [`Vcpu::commit_read`] with the same data so
    /// the backend writes it back to the guest. This is the form a generic loop uses when it needs to
    /// pass `&mut self` to callbacks while the exit is live (which `run`'s borrow forbids).
    ///
    /// Default impl: bridges `run()` by copying the exit — backends that can produce an owned exit
    /// directly (KVM) should override for zero-copy + correct read write-back.
    fn run_owned(&mut self) -> Result<OwnedExit, HvError> {
        let ex = self.run()?;
        Ok(OwnedExit::from_exit(&ex))
    }

    /// Write serviced read data back to the guest for the most recent [`Vcpu::run_owned`] exit. Only
    /// meaningful for PioIn/MmioRead. Default: no-op (backends that copy out must override).
    fn commit_read(&mut self, _data: &[u8]) {}

    /// A short diagnostic snapshot (RIP/CR3/RSP/etc.) for the stall/stack watchdog. Returns `None`
    /// when the backend has no such registers (default). Backends that can fill it should.
    fn debug_snapshot(&self) -> Option<VcpuDebug> {
        None
    }

    /// Queue a virtual interrupt (x86 vector) for delivery on the next guest entry. This is the
    /// backend-neutral inject path that replaces KVM's irqfd/KVM_INTERRUPT: the device model (PIT,
    /// IOAPIC, virtio) calls this with a vector, and the backend arranges delivery. Default: no-op
    /// (backends that don't model interrupts yet). Easyos maps it to the VMCS VM-entry interrupt-info
    /// field (0x4016); KVM maps it to KVM_INTERRUPT / an irqfd.
    fn inject_interrupt(&mut self, _vector: u8) {}

    /// An additional state handle to this vCPU that can be used while the vCPU is parked (outside
    /// `run`), for snapshots / the gdb stub. Default: `None` (the state methods on `self` are used).
    fn state_handle(&self) -> Option<Box<dyn VcpuState + Send>> {
        None
    }

    /// Reset this vCPU to the x86 power-on/reset state and jump to the firmware reset vector
    /// (CS:base 0xFFFF0000, EIP 0xFFF0). Called for a guest-requested warm reset (0xCF9).
    fn reset_to_vector(&mut self) -> Result<(), HvError> { Ok(()) }

    /// Attach the per-VM control context (warm-reset coordination). Called by the run loop after
    /// the vCPU is created.
    fn set_control(&mut self, _ctl: &alloc::sync::Arc<crate::control::VmContext>) {}
}

/// Borrow the x86_64 state view of a vCPU, or `HvError::Unavailable` when the backend has none
/// (e.g. an AArch64 build). Used by the shared machine code instead of calling x86-only methods on
/// `dyn VcpuState` directly.
pub fn x86_state<'a>(v: &'a mut dyn VcpuState) -> Result<&'a mut dyn X86VcpuState, HvError> {
    v.as_x86().ok_or_else(|| HvError::Unavailable("x86_64 vCPU state".into()))
}

/// Borrow the x86_64 state view of a vCPU if the backend has one.
pub fn x86_state_opt<'a>(v: &'a mut dyn VcpuState) -> Option<&'a mut dyn X86VcpuState> {
    v.as_x86()
}

/// An owned, backend-neutral vCPU exit (I/O bytes copied out), used by [`Vcpu::run_owned`].
#[derive(Debug)]
pub enum OwnedExit {
    PioIn { port: u16, data: Vec<u8> },
    PioOut { port: u16, data: Vec<u8> },
    MmioRead { addr: u64, data: Vec<u8> },
    MmioWrite { addr: u64, data: Vec<u8> },
    Hlt,
    Shutdown,
    MsrWrite { index: u32, data: u64 },
    MsrRead { index: u32, error: u32 },
    Yield,
    InternalError,
    Other(u32),
}

impl OwnedExit {
    /// Copy a borrowed [`Exit`] into an owned form (default `run_owned` path).
    pub fn from_exit(ex: &Exit<'_>) -> Self {
        match ex {
            Exit::Io(IoAccess::PioIn { port, data }) => OwnedExit::PioIn {
                port: *port,
                data: data.to_vec(),
            },
            Exit::Io(IoAccess::PioOut { port, data }) => OwnedExit::PioOut {
                port: *port,
                data: data.to_vec(),
            },
            Exit::Io(IoAccess::MmioRead { addr, data }) => OwnedExit::MmioRead {
                addr: *addr,
                data: data.to_vec(),
            },
            Exit::Io(IoAccess::MmioWrite { addr, data }) => OwnedExit::MmioWrite {
                addr: *addr,
                data: data.to_vec(),
            },
            Exit::Hlt => OwnedExit::Hlt,
            Exit::Shutdown => OwnedExit::Shutdown,
            Exit::MsrWrite { index, data } => OwnedExit::MsrWrite {
                index: *index,
                data: *data,
            },
            Exit::MsrRead { index, error } => OwnedExit::MsrRead {
                index: *index,
                error: *error,
            },
            Exit::Yield => OwnedExit::Yield,
            Exit::InternalError(_) => OwnedExit::InternalError,
            Exit::Other(c) => OwnedExit::Other(*c),
        }
    }

    /// True if this is an I/O exit with mutable read data that must be committed back.
    pub fn is_read(&self) -> bool {
        matches!(self, OwnedExit::PioIn { .. } | OwnedExit::MmioRead { .. })
    }

    /// The read bytes (empty for non-read exits).
    pub fn read_data(&self) -> &[u8] {
        match self {
            OwnedExit::PioIn { data, .. } | OwnedExit::MmioRead { data, .. } => data,
            _ => &[],
        }
    }
}

/// Backend-neutral debug snapshot for the stall watchdog (all optional).
#[derive(Debug, Default, Clone, Copy)]
pub struct VcpuDebug {
    pub rip: u64,
    pub rsp: u64,
    pub cr3: u64,
    pub rflags: u64,
    /// CR2: linear address of the last page fault (0 if not a PF). Useful at a triple fault.
    pub cr2: u64,
}

/// A boxed future, so trait methods that are async can stay object-safe if needed later.
pub type BoxFuture<'a, T> = std::pin::Pin<Box<dyn Future<Output = T> + 'a>>;

/// Guest **memory** seam: byte access to guest physical memory, backend-neutral. KVM's guest RAM is a
/// `GuestMemoryMmap`; easyos's is a capability-backed region mapped at a known VA. The boot page-table
/// writers (`setup_long_mode`/`setup_pvh_boot`/`setup_uefi_reset`) need only "write this value at this
/// GPA", so that is the whole trait.
pub trait GuestMem {
    /// Write `value` as a little-endian u64 at guest physical address `gpa`.
    fn write_u64(&self, gpa: u64, value: u64) -> Result<(), HvError>;
    /// Write `bytes` at guest physical address `gpa`.
    fn write_bytes(&self, gpa: u64, bytes: &[u8]) -> Result<(), HvError> {
        for (i, b) in bytes.iter().enumerate() {
            self.write_u8(gpa + i as u64, *b)?;
        }
        Ok(())
    }
    /// Write a single byte at `gpa`. Default: unsupported (backends override write_u64/write_bytes).
    fn write_u8(&self, _gpa: u64, _b: u8) -> Result<(), HvError> {
        Err(HvError::Unavailable("write_u8".into()))
    }
    /// Read a little-endian u64 at `gpa`.
    fn read_u64(&self, gpa: u64) -> Result<u64, HvError> {
        let mut b = [0u8; 8];
        self.read_bytes(gpa, &mut b)?;
        Ok(u64::from_le_bytes(b))
    }
    /// Read exactly `buf.len()` bytes from `gpa`.
    fn read_bytes(&self, gpa: u64, buf: &mut [u8]) -> Result<(), HvError> {
        for (i, b) in buf.iter_mut().enumerate() {
            *b = self.read_u8(gpa + i as u64)?;
        }
        Ok(())
    }
    /// Read a single byte at `gpa`. Default: unsupported (backends override read_bytes).
    fn read_u8(&self, _gpa: u64) -> Result<u8, HvError> {
        Err(HvError::Unavailable("read_u8".into()))
    }
    /// Read a `T` (a POD `Copy` type, e.g. `u32`, `u64`, a repr(C) header) from `gpa`, little-endian
    /// byte order as stored. Mirrors `vm_memory::Bytes::read_obj` so device code is backend-neutral.
    fn read_obj<T: Copy>(&self, gpa: u64) -> Result<T, HvError> {
        let mut buf = [0u8; 16];
        let n = core::mem::size_of::<T>();
        // T is used by devices only for scalar/header types; guard against an outsized T.
        if n > buf.len() {
            return Err(HvError::Unavailable("read_obj: object too large".into()));
        }
        self.read_bytes(gpa, &mut buf[..n])?;
        // SAFETY: `buf[..n]` was fully initialized by read_bytes and n == size_of::<T>(); T is Copy
        // POD, so reading it out of the byte buffer is a plain copy with no drop obligation.
        Ok(unsafe { core::ptr::read_unaligned(buf.as_ptr() as *const T) })
    }
    /// Write `value` (a POD `Copy` type) at `gpa`. Mirrors `vm_memory::Bytes::write_obj`.
    fn write_obj<T: Copy>(&self, value: T, gpa: u64) -> Result<(), HvError> {
        let n = core::mem::size_of::<T>();
        let mut buf = [0u8; 16];
        if n > buf.len() {
            return Err(HvError::Unavailable("write_obj: object too large".into()));
        }
        // SAFETY: source is a valid T; we copy exactly size_of::<T>() bytes into the byte buffer.
        unsafe { core::ptr::copy_nonoverlapping(&value as *const T as *const u8, buf.as_mut_ptr(), n) };
        self.write_bytes(gpa, &buf[..n])
    }
    /// Total guest RAM size in bytes (for bounds checks / device config).
    fn size(&self) -> u64;

    /// A contiguous host view of the guest bytes at `gpa` (`len` bytes), for zero-copy paths such as
    /// io_uring / O_DIRECT that need a raw pointer into guest RAM. Returns `None` when the range is
    /// not (or not known to be) contiguous, or the backend cannot expose a stable host pointer
    /// (e.g. easyos, where the region is mapped but a device may prefer the copy path). Callers MUST
    /// treat `None` as "fall back to read_bytes/write_bytes" — never as an error. The returned slice
    /// is valid only while the `GuestMem` (and its backing mapping) is alive.
    fn host_slice(&self, _gpa: u64, _len: usize) -> Option<&[u8]> {
        None
    }
    /// Mutable variant of [`GuestMem::host_slice`] for device-writable (guest-read) buffers.
    fn host_slice_mut(&self, _gpa: u64, _len: usize) -> Option<&mut [u8]> {
        None
    }
}

/// Forward the whole `GuestMem` surface through a shared reference, so generic device code can
/// pass `&M` (e.g. an [`crate::virtio_iommu::IommuMem`] wrapper around `&M`).
impl<T: GuestMem + ?Sized> GuestMem for &T {
    fn write_u64(&self, gpa: u64, value: u64) -> Result<(), HvError> {
        (**self).write_u64(gpa, value)
    }
    fn write_bytes(&self, gpa: u64, bytes: &[u8]) -> Result<(), HvError> {
        (**self).write_bytes(gpa, bytes)
    }
    fn write_u8(&self, gpa: u64, b: u8) -> Result<(), HvError> {
        (**self).write_u8(gpa, b)
    }
    fn read_u64(&self, gpa: u64) -> Result<u64, HvError> {
        (**self).read_u64(gpa)
    }
    fn read_bytes(&self, gpa: u64, buf: &mut [u8]) -> Result<(), HvError> {
        (**self).read_bytes(gpa, buf)
    }
    fn read_u8(&self, gpa: u64) -> Result<u8, HvError> {
        (**self).read_u8(gpa)
    }
    fn read_obj<T2: Copy>(&self, gpa: u64) -> Result<T2, HvError> {
        (**self).read_obj(gpa)
    }
    fn write_obj<T2: Copy>(&self, value: T2, gpa: u64) -> Result<(), HvError> {
        (**self).write_obj(value, gpa)
    }
    fn size(&self) -> u64 {
        (**self).size()
    }
    fn host_slice(&self, gpa: u64, len: usize) -> Option<&[u8]> {
        (**self).host_slice(gpa, len)
    }
    fn host_slice_mut(&self, gpa: u64, len: usize) -> Option<&mut [u8]> {
        (**self).host_slice_mut(gpa, len)
    }
}

/// Devices are often handed a shared `Arc` of the backend's guest memory (e.g. `&ctx.memory` is
/// `&Arc<GuestMemoryMmap>`). Forward the whole `GuestMem` surface through the `Arc` so a generic
/// `M: GuestMem` bound accepts it unchanged on both backends.
impl<T: GuestMem + ?Sized> GuestMem for alloc::sync::Arc<T> {
    fn write_u64(&self, gpa: u64, value: u64) -> Result<(), HvError> {
        (**self).write_u64(gpa, value)
    }
    fn write_bytes(&self, gpa: u64, bytes: &[u8]) -> Result<(), HvError> {
        (**self).write_bytes(gpa, bytes)
    }
    fn write_u8(&self, gpa: u64, b: u8) -> Result<(), HvError> {
        (**self).write_u8(gpa, b)
    }
    fn read_u64(&self, gpa: u64) -> Result<u64, HvError> {
        (**self).read_u64(gpa)
    }
    fn read_bytes(&self, gpa: u64, buf: &mut [u8]) -> Result<(), HvError> {
        (**self).read_bytes(gpa, buf)
    }
    fn read_u8(&self, gpa: u64) -> Result<u8, HvError> {
        (**self).read_u8(gpa)
    }
    fn read_obj<T2: Copy>(&self, gpa: u64) -> Result<T2, HvError> {
        (**self).read_obj(gpa)
    }
    fn write_obj<T2: Copy>(&self, value: T2, gpa: u64) -> Result<(), HvError> {
        (**self).write_obj(value, gpa)
    }
    fn size(&self) -> u64 {
        (**self).size()
    }
    fn host_slice(&self, gpa: u64, len: usize) -> Option<&[u8]> {
        (**self).host_slice(gpa, len)
    }
    fn host_slice_mut(&self, gpa: u64, len: usize) -> Option<&mut [u8]> {
        (**self).host_slice_mut(gpa, len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A do-nothing backend proving the traits are implementable without KVM — i.e. the seam is real.
    struct NullVm;
    struct NullVcpu;
    struct NullHv;
    impl VcpuState for NullVcpu {}

    impl Hypervisor for NullHv {
        fn name(&self) -> &'static str {
            "null"
        }
        fn create_vm(&self, _mem: u64) -> Result<Box<dyn Vm>, HvError> {
            Ok(Box::new(NullVm))
        }
    }
    impl Vm for NullVm {
        fn create_vcpu(&self, _id: u32) -> Result<Box<dyn Vcpu>, HvError> {
            Ok(Box::new(NullVcpu))
        }
    }
    impl Vcpu for NullVcpu {
        fn run(&mut self) -> Result<Exit<'_>, HvError> {
            Ok(Exit::Hlt)
        }
    }

    #[test]
    fn traits_are_backend_agnostic() {
        // A non-KVM backend implements the same traits and drives the same neutral Exit.
        let hv: Box<dyn Hypervisor> = Box::new(NullHv);
        assert_eq!(hv.name(), "null");
        let vm = hv.create_vm(0x1000).unwrap();
        let mut vcpu = vm.create_vcpu(0).unwrap();
        assert!(matches!(vcpu.run().unwrap(), Exit::Hlt));
        // Object-safe `Vm` works through a trait object too, and unsupported operations degrade to
        // Unavailable rather than panicking.
        let dynvm: Box<dyn Vm> = Box::new(NullVm);
        assert!(matches!(
            dynvm.set_memory_slot(MemorySlot {
                slot: 0,
                guest_phys_addr: 0,
                memory_size: 0x1000,
                userspace_addr: 0,
                flags: 0,
            }),
            Err(HvError::Unavailable(_))
        ));
        assert!(dynvm.set_irq_line(4, true).is_err());
        assert_eq!(dynvm.guest_clock_ns(), None);
        assert!(dynvm.vcpu_from_raw_fd(-1).is_err());
    }

    #[test]
    fn io_classification_is_neutral() {
        let mut buf = [0u8; 4];
        let e = Exit::Io(IoAccess::PioIn { port: 0x3f8, data: &mut buf });
        assert!(e.is_io());
        assert!(!Exit::Hlt.is_io());
    }
}
