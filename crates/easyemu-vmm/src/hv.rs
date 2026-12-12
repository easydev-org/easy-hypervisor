//! Hypervisor abstraction (the OpenVMM `virt` crate shape).
//!
//! easyemu today runs on KVM only, but the architecture must not *require* KVM: the goal is that a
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
//!   * [`Vm`] / [`Vcpu`] — the minimal mechanism a driver needs: create a vCPU, run it, and read back
//!     the `Exit`.
//!
//! The KVM implementation lives in `hv_kvm.rs` behind these traits; the rest of the VMM depends only
//! on this file. A second backend is a new file implementing the same traits — nothing else changes.
//!
//! Deliberately small: this is a *seam*, not a full port. The concrete device model still calls the
//! existing KVM-specific code through an adapter until the neutral traits are gradually adopted; the
//! point is that the boundary (`Exit`, the traits) exists and is tested, so "swap the backend" is a
//! future file, not a future rewrite.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::future::Future;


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

impl core::fmt::Display for HvError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            HvError::Unavailable(s) => write!(f, "hypervisor unavailable: {s}"),
            HvError::NotReady => write!(f, "vCPU not ready"),
            HvError::Interrupted => write!(f, "vCPU run interrupted"),
            HvError::Backend(s) => write!(f, "hypervisor error: {s}"),
        }
    }
}

#[cfg(feature = "kvm")]
impl std::error::Error for HvError {}

/// A named hypervisor backend (KVM, mshv, whpx, native-vmx, ...). Opening one yields a [`Vm`].
pub trait Hypervisor {
    /// The VM type this backend creates.
    type Vm: Vm;

    /// Human-readable backend name (for logs / choosing a backend).
    fn name(&self) -> &'static str;

    /// Create a VM with `mem_bytes` of guest RAM.
    fn create_vm(&self, mem_bytes: u64) -> Result<Self::Vm, HvError>;
}

/// A virtual machine on some backend.
pub trait Vm {
    /// The vCPU type.
    type Vcpu: Vcpu;

    /// Create vCPU number `id` (0 = BSP).
    fn create_vcpu(&self, id: u32) -> Result<Self::Vcpu, HvError>;
}

/// A virtual CPU on some backend.
pub trait Vcpu {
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
}

/// Outcome of a [`run_vp_neutral`] dispatch decision.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum LoopControl {
    Continue,
    Stop,
}

/// Result of [`run_vp_neutral`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum VpResult {
    Shutdown,
    Failed,
}

/// The single per-vCPU execution loop, expressed only against [`Vcpu`] and `core` — no std, no
/// tokio, no `tracing`. It drives *any* backend vCPU (KVM or easyos) identically: `run_owned` →
/// classify the neutral [`OwnedExit`] → hand it to the caller's `dispatch` → stop on shutdown.
///
/// This is the "same loop, swapped backend" seam: the same `run_vp_neutral` that drives an easyos
/// `EasyosVcpu` drives a KVM vCPU. (`crate::vp` is the richer std/tokio loop used by the KVM driver;
/// this is the minimal neutral core an easyos `no_std` build uses.)
///
/// `dispatch` services one exit; returning `LoopControl::Stop` (or the exit being `Shutdown`) ends
/// the loop. `on_exit` observes each exit without consuming it (diagnostics).
pub fn run_vp_neutral<V, F, D>(vcpu: &mut V, mut on_exit: F, mut dispatch: D) -> VpResult
where
    V: Vcpu,
    F: FnMut(&OwnedExit),
    D: FnMut(OwnedExit) -> LoopControl,
{
    loop {
        let ex = match vcpu.run_owned() {
            Ok(ex) => ex,
            Err(HvError::NotReady) | Err(HvError::Interrupted) => continue,
            Err(HvError::Unavailable(_)) | Err(HvError::Backend(_)) => return VpResult::Failed,
        };
        on_exit(&ex);
        let is_shutdown = matches!(ex, OwnedExit::Shutdown);
        match dispatch(ex) {
            LoopControl::Stop => return VpResult::Shutdown,
            LoopControl::Continue => {}
        }
        if is_shutdown {
            return VpResult::Shutdown;
        }
    }
}

/// A boxed future, so trait methods that are async can stay object-safe if needed later.
pub type BoxFuture<'a, T> = core::pin::Pin<Box<dyn Future<Output = T> + 'a>>;

/// vCPU **setup** seam: everything `machine_create.rs`/`machine_run.rs` needs to bring a vCPU from
/// reset to "ready to run the guest's first instruction", expressed without ioctls.
///
/// The `kvm_bindings` structs (`kvm_regs`, `kvm_sregs`, `Msrs`, `kvm_fpu`, `kvm_lapic_state`, ...) are
/// plain data, not syscalls — they are the *guest architectural state* (registers, segment descriptors,
/// MSR values, LAPIC registers). Both a KVM backend (which forwards them 1:1 to `KVM_SET_*`) and an
/// easyos backend (which translates them into VMCS guest-state fields via `SYS_VCPU_VMWRITE` /
/// `SYS_VCPU_SETGPR`) can consume the same structs, so the machine setup code is written once against
/// this trait and only the backend differs.
///
/// Default methods return `HvError::Unavailable` so a backend only implements what it supports; the
/// planner in `machine_create` should prefer the concrete path available for the selected backend.
///
/// Gated behind the `kvm` feature: its register vocabulary is `kvm_bindings`, which is std-only. The
/// backend-neutral core (`GuestMem`, `Exit`, device models) does not need it.
// (The seam now speaks the neutral `crate::hv_regs` types, so it builds without `kvm_bindings`; it
//  is kept available on every build that includes a vCPU setup backend.)
pub trait VcpuSetup {
    /// Read the architectural general-purpose register state.
    fn get_regs(&mut self) -> Result<crate::hv_regs::Regs, HvError> {
        Err(HvError::Unavailable("get_regs".into()))
    }
    /// Write general-purpose registers (RIP/RSP/RFLAGS/RSI/...). Maps to VMCS guest RIP/RSP/RFLAGS
    /// and the GPR save area.
    fn set_regs(&mut self, _regs: &crate::hv_regs::Regs) -> Result<(), HvError> {
        Err(HvError::Unavailable("set_regs".into()))
    }
    /// Read the architectural control/segment state (CR0/3/4, EFER, CS/DS/…, GDT/IDT base/limit).
    fn get_sregs(&mut self) -> Result<crate::hv_regs::Sregs, HvError> {
        Err(HvError::Unavailable("get_sregs".into()))
    }
    /// Write control/segment state. Maps to the VMCS guest CR/segment/descriptor-table fields.
    fn set_sregs(&mut self, _sregs: &crate::hv_regs::Sregs) -> Result<(), HvError> {
        Err(HvError::Unavailable("set_sregs".into()))
    }
    /// Write one or more MSRs. Maps to `SYS_MSR` / `SYS_VCPU_SETMSRSHADOW` / VMCS entry+exit MSR lists.
    fn set_msrs(&mut self, _msrs: &crate::hv_regs::Msrs) -> Result<(), HvError> {
        Err(HvError::Unavailable("set_msrs".into()))
    }
    /// Write the FPU/SSE state.
    fn set_fpu(&mut self, _fpu: &crate::hv_regs::Fpu) -> Result<(), HvError> {
        Err(HvError::Unavailable("set_fpu".into()))
    }
    /// Write the local-APIC register block.
    fn set_lapic(&mut self, _lapic: &crate::hv_regs::LapicState) -> Result<(), HvError> {
        Err(HvError::Unavailable("set_lapic".into()))
    }
}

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

    impl Hypervisor for NullHv {
        type Vm = NullVm;
        fn name(&self) -> &'static str {
            "null"
        }
        fn create_vm(&self, _mem: u64) -> Result<NullVm, HvError> {
            Ok(NullVm)
        }
    }
    impl Vm for NullVm {
        type Vcpu = NullVcpu;
        fn create_vcpu(&self, _id: u32) -> Result<NullVcpu, HvError> {
            Ok(NullVcpu)
        }
    }
    impl Vcpu for NullVcpu {
        fn run(&mut self) -> Result<Exit<'_>, HvError> {
            Ok(Exit::Hlt)
        }
    }

    #[test]
    fn traits_are_backend_agnostic() {
        // A non-KVM backend implements the same three traits and drives the same neutral Exit.
        let hv: Box<dyn Hypervisor<Vm = NullVm>> = Box::new(NullHv);
        assert_eq!(hv.name(), "null");
        let vm = hv.create_vm(0x1000).unwrap();
        let mut vcpu = vm.create_vcpu(0).unwrap();
        assert!(matches!(vcpu.run().unwrap(), Exit::Hlt));
    }

    #[test]
    fn io_classification_is_neutral() {
        let mut buf = [0u8; 4];
        let e = Exit::Io(IoAccess::PioIn { port: 0x3f8, data: &mut buf });
        assert!(e.is_io());
        assert!(!Exit::Hlt.is_io());
    }

    /// A backend whose vCPU yields a scripted sequence of owned exits, to exercise run_vp_neutral.
    struct ScriptVcpu {
        seq: alloc::vec::Vec<OwnedExit>,
        i: usize,
    }
    impl Vcpu for ScriptVcpu {
        fn run(&mut self) -> Result<Exit<'_>, HvError> {
            Ok(Exit::Yield)
        }
        fn run_owned(&mut self) -> Result<OwnedExit, HvError> {
            if self.i < self.seq.len() {
                // Move out a clone-able equivalent (OwnedExit isn't Clone; rebuild per variant).
                let e = match &self.seq[self.i] {
                    OwnedExit::PioOut { port, data } => OwnedExit::PioOut { port: *port, data: data.clone() },
                    OwnedExit::Hlt => OwnedExit::Hlt,
                    OwnedExit::Shutdown => OwnedExit::Shutdown,
                    _ => OwnedExit::Yield,
                };
                self.i += 1;
                Ok(e)
            } else {
                Ok(OwnedExit::Shutdown)
            }
        }
    }

    #[test]
    fn run_vp_neutral_drives_any_backend() {
        // Same loop drives a non-KVM vCPU: dispatch sees the PIO then stops on HLT.
        let mut v = ScriptVcpu {
            seq: alloc::vec![
                OwnedExit::PioOut { port: 0x3f8, data: alloc::vec![b'M'] },
                OwnedExit::Hlt,
            ],
            i: 0,
        };
        let mut got = alloc::vec::Vec::new();
        let r = run_vp_neutral(
            &mut v,
            |_e| {},
            |ex| match ex {
                OwnedExit::PioOut { data, .. } => { got.push(data[0]); LoopControl::Continue }
                OwnedExit::Hlt => LoopControl::Stop,
                _ => LoopControl::Continue,
            },
        );
        assert_eq!(r, VpResult::Shutdown);
        assert_eq!(got, alloc::vec![b'M']);
    }
}
