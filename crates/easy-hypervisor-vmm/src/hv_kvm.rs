//! KVM backend for the [`crate::hv`] traits.
//!
//! This file is the ONLY place that maps `kvm_ioctls` / `kvm_bindings` into the neutral
//! [`crate::hv`] surface. The run loop, the device model and `CpuIo` never see `kvm_ioctls` directly.
//!
//! [`KvmHv`] implements [`Hypervisor`], [`KvmVm`] implements [`Vm`] (memory slots, IRQ lines, MSI,
//! irqfd/ioeventfd, irqchip/PIT/clock state, dynamic MSI routing), and [`KvmVcpu`] implements
//! [`Vcpu`] + [`VcpuState`]. A second backend (easyos / mshv / whpx / TCG) is a sibling file that
//! implements the same traits.

use std::os::unix::io::{AsRawFd, RawFd};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};

use kvm_ioctls::VcpuExit;

use crate::hv::{
    CpuidEntry, Exit, HvError, Hypervisor, IoAccess, IoEventAddr, IrqchipRoute, IrqchipState,
    MemorySlot, OwnedExit, Vcpu, VcpuDebug, VcpuState, Vm,
};
use crate::hv_regs::{LapicState, Msrs, Regs, Sregs};

/// Map a raw KVM exit to the neutral [`Exit`]. Borrowed slices in the KVM exit are re-borrowed with the
/// same lifetime, so the neutral Exit is valid exactly as long as the KVM one is.
pub fn from_kvm<'a>(ex: VcpuExit<'a>) -> Exit<'a> {
    match ex {
        VcpuExit::IoIn(port, data) => Exit::Io(IoAccess::PioIn { port, data }),
        VcpuExit::IoOut(port, data) => Exit::Io(IoAccess::PioOut { port, data }),
        VcpuExit::MmioRead(addr, data) => Exit::Io(IoAccess::MmioRead { addr, data }),
        VcpuExit::MmioWrite(addr, data) => Exit::Io(IoAccess::MmioWrite { addr, data }),
        VcpuExit::Hlt => Exit::Hlt,
        VcpuExit::Shutdown => Exit::Shutdown,
        VcpuExit::X86Wrmsr(w) => Exit::MsrWrite { index: w.index, data: w.data },
        VcpuExit::X86Rdmsr(r) => Exit::MsrRead { index: r.index, error: *r.error as u32 },
        VcpuExit::IrqWindowOpen | VcpuExit::Intr | VcpuExit::Debug(_) => Exit::Yield,
        VcpuExit::InternalError => Exit::InternalError("kvm internal error"),
        VcpuExit::FailEntry(reason, cpu) => {
            tracing::warn!(reason, cpu, "KVM_EXIT_FAIL_ENTRY (KVM refused to enter the guest)");
            Exit::Other(kvm_exit_code(&VcpuExit::FailEntry(reason, cpu)))
        }
        VcpuExit::Exception => {
            tracing::warn!("KVM_EXIT_EXCEPTION");
            Exit::Other(kvm_exit_code(&VcpuExit::Exception))
        }
        other => Exit::Other(kvm_exit_code(&other)),
    }
}

/// A stable numeric code for a KVM exit the neutral enum does not model, for diagnostics only.
fn kvm_exit_code(ex: &VcpuExit<'_>) -> u32 {
    match ex {
        VcpuExit::Unknown => 0,
        VcpuExit::Exception => 1,
        VcpuExit::Hypercall(_) => 2,
        VcpuExit::Debug(_) => 3,
        VcpuExit::Hlt => 4,
        VcpuExit::IoIn(..) => 5,
        VcpuExit::IoOut(..) => 6,
        VcpuExit::InternalError => 7,
        VcpuExit::Intr => 8,
        VcpuExit::IrqWindowOpen => 9,
        VcpuExit::Shutdown => 10,
        VcpuExit::FailEntry(..) => 11,
        VcpuExit::MmioRead(..) => 12,
        VcpuExit::MmioWrite(..) => 13,
        VcpuExit::SetTpr => 14,
        VcpuExit::TprAccess => 15,
        VcpuExit::X86Rdmsr(..) => 16,
        VcpuExit::X86Wrmsr(..) => 17,
        VcpuExit::Nmi => 18,
        VcpuExit::SystemEvent(..) => 19,
        _ => 255,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn map_hlt_and_shutdown() {
        assert!(matches!(from_kvm(VcpuExit::Hlt), Exit::Hlt));
        assert!(matches!(from_kvm(VcpuExit::Shutdown), Exit::Shutdown));
    }

    #[test]
    fn map_internal_error_and_irq_window() {
        assert!(matches!(from_kvm(VcpuExit::InternalError), Exit::InternalError(_)));
        assert!(matches!(from_kvm(VcpuExit::IrqWindowOpen), Exit::Yield));
    }
}

fn hv(e: kvm_ioctls::Error) -> HvError {
    HvError::Backend(e.to_string())
}

/// Convert neutral CPUID entries into a KVM `CpuId` table.
fn cpuid_to_kvm(entries: &[CpuidEntry]) -> Result<kvm_bindings::CpuId, HvError> {
    let mut c = kvm_bindings::CpuId::new(entries.len()).map_err(|_| HvError::Backend("cpuid alloc".into()))?;
    for (slot, e) in c.as_mut_slice().iter_mut().zip(entries.iter()) {
        *slot = kvm_bindings::kvm_cpuid_entry2 {
            function: e.function,
            index: e.index,
            flags: e.flags,
            eax: e.eax,
            ebx: e.ebx,
            ecx: e.ecx,
            edx: e.edx,
            padding: e.padding,
        };
    }
    Ok(c)
}

fn cpuid_from_kvm(entries: &[kvm_bindings::kvm_cpuid_entry2]) -> Vec<CpuidEntry> {
    entries
        .iter()
        .map(|e| CpuidEntry {
            function: e.function,
            index: e.index,
            flags: e.flags,
            eax: e.eax,
            ebx: e.ebx,
            ecx: e.ecx,
            edx: e.edx,
            padding: e.padding,
        })
        .collect()
}

// ============================================================================================
// KVM hypervisor + VM
// ============================================================================================

/// A KVM backend conforming to the neutral [`Hypervisor`] trait.
pub struct KvmHv {
    kvm: kvm_ioctls::Kvm,
    mperf_fix: bool,
    /// Number of vCPUs this VM will run. Answered through the intercepted
    /// MSR_CORE_THREAD_COUNT (0x35) so XNU's topology matches the MADT (see `msr_core_thread_count`).
    vcpus: u32,
}

impl KvmHv {
    /// Open `/dev/kvm`.
    pub fn open() -> Result<Self, HvError> {
        kvm_ioctls::Kvm::new()
            .map(|kvm| KvmHv { kvm, mperf_fix: false, vcpus: 1 })
            .map_err(|e| match e.errno() {
                libc::ENOENT | libc::ENODEV => {
                    HvError::Unavailable(format!("/dev/kvm unavailable: {e}"))
                }
                _ => HvError::Backend(format!("open /dev/kvm: {e}")),
            })
    }
    /// Open `/dev/kvm` and enable the IA32_MPERF/APERF RDMSR fix-up (macOS) on every vCPU.
    pub fn open_with_mperf(mperf_fix: bool) -> Result<Self, HvError> {
        let mut h = Self::open()?;
        h.mperf_fix = mperf_fix;
        Ok(h)
    }
    /// Open `/dev/kvm` with both macOS fixes: the IA32_MPERF/APERF RDMSR fix-up and the
    /// MSR_CORE_THREAD_COUNT answer for `vcpus` (XNU derives its CPU topology from it).
    pub fn open_with_mperf_vcpus(mperf_fix: bool, vcpus: u32) -> Result<Self, HvError> {
        let mut h = Self::open_with_mperf(mperf_fix)?;
        h.vcpus = vcpus.max(1);
        Ok(h)
    }
}

impl Hypervisor for KvmHv {
    fn name(&self) -> &'static str {
        "kvm"
    }

    fn create_vm(&self, _mem_bytes: u64) -> Result<Box<dyn Vm>, HvError> {
        let vm = self
            .kvm
            .create_vm()
            .map_err(|e| HvError::Backend(format!("KVM_CREATE_VM: {e}")))?;
        // Let the guest read MSR_CORE_THREAD_COUNT (0x35) exit to userspace. KVM does not
        // emulate it (returns 0 for unknown MSRs on hosts with ignore_msrs), so XNU sees
        // core_count=thread_count=1 while the MADT registers `vcpus` CPUs and panics in
        // x86_validate_topology() ("1 threads but N registered from MADT"). qemu installs the
        // same filter (KVM_X86_SET_MSR_FILTER) and answers with threads | cores << 16.
        //
        // Only needed for SMP (vcpus=1 passes either way), and only when the filter can actually
        // exit to userspace: KVM_CAP_X86_USER_SPACE_MSR with KVM_MSR_EXIT_REASON_FILTER must be
        // enabled first, otherwise a filtered access injects #GP into the guest instead of
        // exiting (XNU then hangs on its first RDMSR 0x35 before printing anything).
        if self.vcpus > 1
            && self.kvm.check_extension_int(kvm_ioctls::Cap::X86MsrFilter) > 0
            && self.kvm.check_extension_int(kvm_ioctls::Cap::X86UserSpaceMsr) > 0
        {
            let mut cap: kvm_bindings::kvm_enable_cap = Default::default();
            cap.cap = kvm_bindings::KVM_CAP_X86_USER_SPACE_MSR;
            cap.args[0] = kvm_bindings::KVM_MSR_EXIT_REASON_FILTER as u64;
            match vm.enable_cap(&cap) {
                Ok(()) => tracing::info!("KVM_CAP_X86_USER_SPACE_MSR enabled (FILTER)"),
                Err(e) => tracing::warn!(err = %e, "KVM_CAP_X86_USER_SPACE_MSR enable failed"),
            }
            // KVM copies BITS_TO_LONGS(nmsrs) * sizeof(long) = 8 bytes from `bitmap`
            // (kvm_add_msr_filter), so the backing storage must be a full u64: a 1-byte array
            // made KVM read stack garbage past it and intermittently allowed the access
            // in-kernel (MSR 0x35 read as 0 again -> the topology panic came back).
            let bitmap = [0u8; 8];
            let range = kvm_ioctls::MsrFilterRange {
                flags: kvm_ioctls::MsrFilterRangeFlags::READ,
                base: 0x35,
                msr_count: 1,
                bitmap: &bitmap,
            };
            match vm.set_msr_filter(kvm_ioctls::MsrFilterDefaultAction::ALLOW, &[range]) {
                Ok(()) => tracing::info!(vcpus = self.vcpus, "MSR_CORE_THREAD_COUNT filter installed"),
                Err(e) => tracing::warn!(err = %e, "set_msr_filter(0x35) failed; XNU topology may panic"),
            }
        } else if self.vcpus > 1 {
            tracing::warn!("KVM_CAP_X86_MSR_FILTER unsupported; MSR_CORE_THREAD_COUNT not intercepted");
        }
        Ok(Box::new(KvmVm {
            inner: Arc::new(KvmVmInner {
                vm,
                mperf_fix: self.mperf_fix,
                vcpus: self.vcpus,
                routing: Mutex::new(IrqRouting::default()),
            }),
        }))
    }

    fn max_vcpus(&self) -> i32 {
        self.kvm.check_extension_int(kvm_ioctls::Cap::MaxVcpus)
    }
    fn max_vcpu_id(&self) -> i32 {
        self.kvm.check_extension_int(kvm_ioctls::Cap::MaxVcpuId)
    }
    fn supported_cpuid(&self) -> Result<Vec<CpuidEntry>, HvError> {
        let c = self
            .kvm
            .get_supported_cpuid(256usize)
            .map_err(|e| HvError::Backend(format!("get_supported_cpuid: {e}")))?;
        Ok(cpuid_from_kvm(c.as_slice()))
    }
    fn msr_index_list(&self) -> Vec<u32> {
        self.kvm
            .get_msr_index_list()
            .map(|l| l.as_slice().to_vec())
            .unwrap_or_default()
    }
}

/// The base + dynamic GSI routing table. Kept per VM (previously on the process-global control
/// context) so two VMs in one process never share routing state.
#[derive(Default)]
struct IrqRouting {
    base: Vec<kvm_bindings::kvm_irq_routing_entry>,
    dyn_routes: std::collections::BTreeMap<u32, kvm_bindings::kvm_irq_routing_entry>,
}

impl IrqRouting {
    fn install(&self, vm: &kvm_ioctls::VmFd) -> Result<(), HvError> {
        let mut all = self.base.clone();
        for e in self.dyn_routes.values() {
            if let Some(slot) = all.iter_mut().find(|x| x.gsi == e.gsi) {
                *slot = *e;
            } else {
                all.push(*e);
            }
        }
        if all.is_empty() {
            return Ok(());
        }
        let mut routing = kvm_bindings::KvmIrqRouting::new(all.len())
            .map_err(|_| HvError::Backend("irq routing alloc".into()))?;
        for (slot, ent) in routing.as_mut_slice().iter_mut().zip(all.iter()) {
            *slot = *ent;
        }
        vm.set_gsi_routing(&routing).map_err(hv)
    }
}

struct KvmVmInner {
    vm: kvm_ioctls::VmFd,
    mperf_fix: bool,
    vcpus: u32,
    routing: Mutex<IrqRouting>,
}

/// A KVM VM conforming to [`Vm`].
pub struct KvmVm {
    inner: Arc<KvmVmInner>,
}

impl KvmVm {
    /// Borrow the underlying KVM VM fd (KVM-specific callers only: diagnostics).
    pub fn vm_fd(&self) -> &kvm_ioctls::VmFd {
        &self.inner.vm
    }
    /// The raw VM fd (diagnostics).
    pub fn raw_vm_fd(&self) -> RawFd {
        self.inner.vm.as_raw_fd()
    }
}

fn evfd_from_fd(fd: RawFd) -> Result<vmm_sys_util::eventfd::EventFd, HvError> {
    // SAFETY: fd is a live eventfd owned by the caller for the duration of the call; dup gives us
    // an independently-owned descriptor that EventFd closes on drop (the kernel holds its own
    // reference to the registered file, so the registration survives).
    let d = unsafe { libc::dup(fd) };
    if d < 0 {
        return Err(HvError::Backend("eventfd dup failed".into()));
    }
    // SAFETY: d was just dup'd and is >= 0; EventFd takes ownership.
    Ok(unsafe { <vmm_sys_util::eventfd::EventFd as std::os::unix::io::FromRawFd>::from_raw_fd(d) })
}

impl Vm for KvmVm {
    fn create_vcpu(&self, id: u32) -> Result<Box<dyn Vcpu>, HvError> {
        let vcpu = self
            .inner
            .vm
            .create_vcpu(id as u64)
            .map_err(|e| HvError::Backend(format!("KVM_CREATE_VCPU: {e}")))?;
        Ok(Box::new(KvmVcpu {
            vcpu,
            vm: self.inner.clone(),
            is_bsp: id == 0,
            reset_gen_seen: 0,
            ctl: None,
            mperf_fix: self.inner.mperf_fix,
            vcpus: self.inner.vcpus,
            vcpu_id: id,
        }))
    }

    fn set_memory_slot(&self, slot: MemorySlot) -> Result<(), HvError> {
        let region = kvm_bindings::kvm_userspace_memory_region {
            slot: slot.slot,
            guest_phys_addr: slot.guest_phys_addr,
            memory_size: slot.memory_size,
            userspace_addr: slot.userspace_addr,
            flags: slot.flags,
        };
        // SAFETY: `region` describes guest memory owned by the VM for its lifetime; KVM reads the
        // descriptor during the call only.
        unsafe { self.inner.vm.set_user_memory_region(region) }.map_err(hv)
    }

    fn get_dirty_log(&self, slot: u32, memory_size: usize) -> Result<Vec<u64>, HvError> {
        self.inner.vm.get_dirty_log(slot, memory_size).map_err(hv)
    }

    fn set_irq_line(&self, gsi: u32, level: bool) -> Result<(), HvError> {
        self.inner.vm.set_irq_line(gsi, level).map_err(hv)
    }

    fn signal_msi(&self, addr: u64, data: u32) -> Result<(), HvError> {
        let msi = kvm_bindings::kvm_msi {
            address_lo: (addr & 0xffff_ffff) as u32,
            address_hi: (addr >> 32) as u32,
            data,
            flags: 0,
            devid: 0,
            pad: [0; 12],
        };
        self.inner.vm.signal_msi(msi).map(|_| ()).map_err(hv)
    }

    fn register_irqfd(&self, fd: RawFd, gsi: u32) -> Result<(), HvError> {
        let efd = evfd_from_fd(fd)?;
        self.inner.vm.register_irqfd(&efd, gsi).map_err(hv)
    }
    fn unregister_irqfd(&self, fd: RawFd, gsi: u32) -> Result<(), HvError> {
        let efd = evfd_from_fd(fd)?;
        self.inner.vm.unregister_irqfd(&efd, gsi).map_err(hv)
    }
    fn register_ioevent(&self, fd: RawFd, addr: IoEventAddr, datamatch: u32, len: u8) -> Result<(), HvError> {
        let efd = evfd_from_fd(fd)?;
        let a = match addr {
            IoEventAddr::Pio(p) => kvm_ioctls::IoEventAddress::Pio(p),
            IoEventAddr::Mmio(m) => kvm_ioctls::IoEventAddress::Mmio(m),
        };
        // kvm-ioctls derives the match length from the datamatch type, so pick the Rust type whose
        // width equals the guest access width (2 = virtio-pci Queue Notify, 4 = virtio-mmio).
        match len {
            2 => self.inner.vm.register_ioevent(&efd, &a, datamatch as u16).map_err(hv),
            4 => self.inner.vm.register_ioevent(&efd, &a, datamatch).map_err(hv),
            other => Err(HvError::Backend(format!("ioeventfd: unsupported match length {other}"))),
        }
    }
    fn unregister_ioevent(&self, fd: RawFd, addr: IoEventAddr, datamatch: u32, len: u8) -> Result<(), HvError> {
        let efd = evfd_from_fd(fd)?;
        let a = match addr {
            IoEventAddr::Pio(p) => kvm_ioctls::IoEventAddress::Pio(p),
            IoEventAddr::Mmio(m) => kvm_ioctls::IoEventAddress::Mmio(m),
        };
        match len {
            2 => self.inner.vm.unregister_ioevent(&efd, &a, datamatch as u16).map_err(hv),
            4 => self.inner.vm.unregister_ioevent(&efd, &a, datamatch).map_err(hv),
            other => Err(HvError::Backend(format!("ioeventfd: unsupported match length {other}"))),
        }
    }

    fn set_msi_route(&self, gsi: u32, addr: u64, data: u32) -> Result<(), HvError> {
        let mut entry: kvm_bindings::kvm_irq_routing_entry = Default::default();
        entry.gsi = gsi;
        entry.type_ = kvm_bindings::KVM_IRQ_ROUTING_MSI;
        entry.u.msi = kvm_bindings::kvm_irq_routing_msi {
            address_lo: (addr & 0xffff_ffff) as u32,
            address_hi: (addr >> 32) as u32,
            data,
            ..Default::default()
        };
        let r = self.inner.routing.lock().unwrap_or_else(|e| e.into_inner());
        let mut guard = r;
        guard.dyn_routes.insert(gsi, entry);
        guard.install(&self.inner.vm)
    }
    fn remove_msi_route(&self, gsi: u32) -> Result<(), HvError> {
        let mut r = self.inner.routing.lock().unwrap_or_else(|e| e.into_inner());
        r.dyn_routes.remove(&gsi);
        r.install(&self.inner.vm)
    }
    fn set_base_routes(&self, routes: Vec<IrqchipRoute>) {
        let mut entries: Vec<kvm_bindings::kvm_irq_routing_entry> = Vec::with_capacity(routes.len());
        for r in routes {
            let mut e: kvm_bindings::kvm_irq_routing_entry = Default::default();
            match r {
                IrqchipRoute::Irqchip { gsi, chip, pin } => {
                    e.gsi = gsi;
                    e.type_ = kvm_bindings::KVM_IRQ_ROUTING_IRQCHIP;
                    e.u = kvm_bindings::kvm_irq_routing_entry__bindgen_ty_1 {
                        irqchip: kvm_bindings::kvm_irq_routing_irqchip { irqchip: chip, pin },
                    };
                }
                IrqchipRoute::Msi { gsi, addr, data } => {
                    e.gsi = gsi;
                    e.type_ = kvm_bindings::KVM_IRQ_ROUTING_MSI;
                    e.u.msi = kvm_bindings::kvm_irq_routing_msi {
                        address_lo: (addr & 0xffff_ffff) as u32,
                        address_hi: (addr >> 32) as u32,
                        data,
                        ..Default::default()
                    };
                }
            }
            entries.push(e);
        }
        // Install the full table now (so KVM has the routing before the first vCPU runs) and keep
        // it as the base for later dynamic updates.
        let mut r = self.inner.routing.lock().unwrap_or_else(|e| e.into_inner());
        r.base = entries.clone();
        if let Err(e) = r.install(&self.inner.vm) {
            tracing::warn!(err = %e, "set_gsi_routing failed");
        }
    }

    fn get_irqchip_state(&self, kind: u32) -> Result<IrqchipState, HvError> {
        let mut c: kvm_bindings::kvm_irqchip = Default::default();
        c.chip_id = match kind {
            crate::hv::IRQCHIP_KIND_PIC_MASTER => kvm_bindings::KVM_IRQCHIP_PIC_MASTER,
            crate::hv::IRQCHIP_KIND_PIC_SLAVE => kvm_bindings::KVM_IRQCHIP_PIC_SLAVE,
            crate::hv::IRQCHIP_KIND_IOAPIC => kvm_bindings::KVM_IRQCHIP_IOAPIC,
            _ => return Err(HvError::Backend("unknown irqchip kind".into())),
        };
        self.inner.vm.get_irqchip(&mut c).map_err(hv)?;
        // SAFETY: kvm_irqchip is a plain-old-data struct; serialize its raw bytes.
        let n = std::mem::size_of::<kvm_bindings::kvm_irqchip>();
        Ok(unsafe { std::slice::from_raw_parts(&c as *const _ as *const u8, n) }.to_vec())
    }
    fn set_irqchip_state(&self, _kind: u32, state: &[u8]) -> Result<(), HvError> {
        let n = std::mem::size_of::<kvm_bindings::kvm_irqchip>();
        if state.len() != n {
            return Err(HvError::Backend("bad irqchip state size".into()));
        }
        // SAFETY: state is n bytes copied from a KVM_GET_IRQCHIP result; KVM_SET_IRQCHIP only reads it.
        let c: kvm_bindings::kvm_irqchip = unsafe { std::ptr::read_unaligned(state.as_ptr() as *const _) };
        self.inner.vm.set_irqchip(&c).map_err(hv)
    }
    fn get_pit_state(&self) -> Result<Vec<u8>, HvError> {
        let p = self.inner.vm.get_pit2().map_err(hv)?;
        // SAFETY: kvm_pit_state2 is POD; serialize its raw bytes.
        let n = std::mem::size_of::<kvm_bindings::kvm_pit_state2>();
        Ok(unsafe { std::slice::from_raw_parts(&p as *const _ as *const u8, n) }.to_vec())
    }
    fn set_pit_state(&self, state: &[u8]) -> Result<(), HvError> {
        let n = std::mem::size_of::<kvm_bindings::kvm_pit_state2>();
        if state.len() != n {
            return Err(HvError::Backend("bad pit state size".into()));
        }
        // SAFETY: state was produced by KVM_GET_PIT2; KVM_SET_PIT2 only reads it.
        let p: kvm_bindings::kvm_pit_state2 = unsafe { std::ptr::read_unaligned(state.as_ptr() as *const _) };
        self.inner.vm.set_pit2(&p).map_err(hv)
    }
    fn get_clock_state(&self) -> Result<Vec<u8>, HvError> {
        let c = self.inner.vm.get_clock().map_err(hv)?;
        // SAFETY: kvm_clock_data is POD; serialize its raw bytes.
        let n = std::mem::size_of::<kvm_bindings::kvm_clock_data>();
        Ok(unsafe { std::slice::from_raw_parts(&c as *const _ as *const u8, n) }.to_vec())
    }
    fn set_clock_state(&self, state: &[u8]) -> Result<(), HvError> {
        let n = std::mem::size_of::<kvm_bindings::kvm_clock_data>();
        if state.len() != n {
            return Err(HvError::Backend("bad clock state size".into()));
        }
        // SAFETY: state was produced by KVM_GET_CLOCK; KVM_SET_CLOCK only reads it.
        let c: kvm_bindings::kvm_clock_data = unsafe { std::ptr::read_unaligned(state.as_ptr() as *const _) };
        self.inner.vm.set_clock(&c).map_err(hv)
    }
    fn guest_clock_ns(&self) -> Option<u64> {
        self.inner.vm.get_clock().ok().map(|c| c.clock)
    }
    fn vcpu_from_raw_fd(&self, fd: RawFd) -> Result<Box<dyn Vcpu>, HvError> {
        // SAFETY: fd is a dup of a live vCPU fd owned by the caller; create_vcpu_from_rawfd takes
        // ownership and mmaps its kvm_run page via the VM fd.
        let vcpu = unsafe { self.inner.vm.create_vcpu_from_rawfd(fd) }
            .map_err(|e| HvError::Backend(format!("create_vcpu_from_rawfd: {e}")))?;
        Ok(Box::new(KvmVcpu {
            vcpu,
            vm: self.inner.clone(),
            is_bsp: false,
            reset_gen_seen: 0,
            ctl: None,
            mperf_fix: self.inner.mperf_fix,
            vcpus: self.inner.vcpus,
            vcpu_id: 0,
        }))
    }
    fn raw_id(&self) -> i64 {
        self.inner.vm.as_raw_fd() as i64
    }
    fn tsc_deadline_timer(&self) -> bool {
        self.inner
            .vm
            .check_extension_int(kvm_ioctls::Cap::TscDeadlineTimer)
            > 0
    }

    fn reset_irqchip(&self) -> Result<(), HvError> {
        let vm = &self.inner.vm;
        // 1) IOAPIC -> power-on: id 0, ioregsel 0, irr 0, every redirection entry masked
        //    (bit 16 = mask), base address kept as KVM reported it.
        let mut c: kvm_bindings::kvm_irqchip = Default::default();
        c.chip_id = kvm_bindings::KVM_IRQCHIP_IOAPIC;
        if let Err(e) = vm.get_irqchip(&mut c) {
            tracing::debug!(err = %e, "reset_irqchip: GET_IRQCHIP(IOAPIC) failed");
            return Ok(());
        }
        // SAFETY: chip_id is IOAPIC, so the union holds a kvm_ioapic_state.
        unsafe {
            let io = &mut c.chip.ioapic;
            io.id = 0;
            io.ioregsel = 0;
            io.irr = 0;
            for i in 0..24usize {
                io.redirtbl[i].bits = 1u64 << 16;
            }
        }
        if let Err(e) = vm.set_irqchip(&c) {
            tracing::warn!(err = %e, "reset_irqchip: SET_IRQCHIP(IOAPIC) failed");
        }
        // 2) PIC master/slave -> zeroed (imr=0, irr=0, isr=0, init_state=0, elcr 0), qemu
        //    pic_reset_common.
        for chip_id in [kvm_bindings::KVM_IRQCHIP_PIC_MASTER, kvm_bindings::KVM_IRQCHIP_PIC_SLAVE] {
            let mut p: kvm_bindings::kvm_irqchip = Default::default();
            p.chip_id = chip_id;
            // SAFETY: chip_id is PIC_*, so the union holds a kvm_pic_state.
            unsafe {
                p.chip.pic = kvm_bindings::kvm_pic_state::default();
                p.chip.pic.elcr_mask = 0xff;
            }
            if let Err(e) = vm.set_irqchip(&p) {
                tracing::debug!(err = %e, chip = chip_id, "reset_irqchip: SET_IRQCHIP(PIC) failed");
            }
        }
        // 3) in-kernel PIT -> power-on (qemu pit_reset_common): mode 3 square wave, count 0x10000,
        //    gate open on channels 0/1 and closed on channel 2. Keep the flags (speaker).
        let mut pit = vm.get_pit2().unwrap_or_default();
        for (i, ch) in pit.channels.iter_mut().enumerate() {
            *ch = kvm_bindings::kvm_pit_channel_state::default();
            ch.count = 0x10000;
            ch.mode = 3;
            ch.gate = if i != 2 { 1 } else { 0 };
        }
        if let Err(e) = vm.set_pit2(&pit) {
            tracing::warn!(err = %e, "reset_irqchip: SET_PIT2 failed");
        }
        Ok(())
    }

    fn init_irqchip(&self, cfg: &crate::hv::IrqchipConfig) -> Result<(), HvError> {
        let vm = &self.inner.vm;
        // Order: identity map + real-mode TSS BEFORE split-irqchip (qemu/CH order).
        if cfg.split {
            let _ = vm.set_identity_map_address(0xfffb_c000);
            let _ = vm.set_tss_address(0xfffb_d000);
            let mut caps: kvm_bindings::kvm_enable_cap = Default::default();
            caps.cap = kvm_bindings::KVM_CAP_SPLIT_IRQCHIP;
            caps.args[0] = 24;
            vm.enable_cap(&caps)
                .map_err(|e| HvError::Backend(format!("SPLIT_IRQCHIP: {e}")))?;
            tracing::info!("KVM_CAP_SPLIT_IRQCHIP enabled (userspace IOAPIC, 24 lines)");
        } else {
            vm.create_irq_chip().map_err(hv)?;
        }
        // x2APIC API (32-bit ids) + max vcpu id cap.
        {
            let mut cap: kvm_bindings::kvm_enable_cap = Default::default();
            cap.cap = kvm_bindings::KVM_CAP_X2APIC_API;
            cap.args[0] = 0b11;
            match vm.enable_cap(&cap) {
                Ok(()) => tracing::info!("KVM_CAP_X2APIC_API enabled"),
                Err(e) => tracing::warn!("KVM_CAP_X2APIC_API NOT enabled: {e}"),
            }
            let mut cap2: kvm_bindings::kvm_enable_cap = Default::default();
            cap2.cap = kvm_bindings::KVM_CAP_MAX_VCPU_ID;
            cap2.args[0] = cfg.max_vcpu_id.max(1);
            match vm.enable_cap(&cap2) {
                Ok(()) => tracing::info!(max_vcpu_id = cap2.args[0], "KVM_CAP_MAX_VCPU_ID enabled"),
                Err(e) => tracing::warn!(max_vcpu_id = cap2.args[0], err = %e, "KVM_CAP_MAX_VCPU_ID enable failed"),
            }
        }
        // Create IRQ chip PIT only on the in-kernel-irqchip path.
        if cfg.pit && !cfg.split {
            let mut pit = kvm_bindings::kvm_pit_config::default();
            pit.flags = kvm_bindings::KVM_PIT_SPEAKER_DUMMY;
            vm.create_pit2(pit).map_err(hv)?;
        }
        // Base GSI routes.
        let mut routes: Vec<IrqchipRoute> = Vec::new();
        if !cfg.split {
            // GSI 0 -> IOAPIC pin 2; GSI 2 unrouted; every other GSI i -> pin i. Plus the PIC
            // legacy routes (master 0..7, slave 8..15, skip 2).
            for i in 0..24u32 {
                if i == 2 {
                    continue;
                }
                let pin = if i == 0 { 2 } else { i };
                routes.push(IrqchipRoute::Irqchip { gsi: i, chip: 2, pin });
            }
            for i in 0..16u32 {
                if i == 2 {
                    continue;
                }
                let (chip, pin) = if i < 8 { (0, i) } else { (1, i - 8) };
                routes.push(IrqchipRoute::Irqchip { gsi: i, chip, pin });
            }
        } else {
            // Split: reserve one MSI route per GSI 0..23 (address/data 0; per-call KVM_SIGNAL_MSI).
            for gsi in 0..24u32 {
                routes.push(IrqchipRoute::Msi { gsi, addr: 0, data: 0 });
            }
        }
        // Install the base table and keep it for later dynamic routes.
        {
            let mut r = self.inner.routing.lock().unwrap_or_else(|e| e.into_inner());
            let mut entries: Vec<kvm_bindings::kvm_irq_routing_entry> = Vec::with_capacity(routes.len());
            for rt in &routes {
                let mut e: kvm_bindings::kvm_irq_routing_entry = Default::default();
                match *rt {
                    IrqchipRoute::Irqchip { gsi, chip, pin } => {
                        e.gsi = gsi;
                        e.type_ = kvm_bindings::KVM_IRQ_ROUTING_IRQCHIP;
                        e.u = kvm_bindings::kvm_irq_routing_entry__bindgen_ty_1 {
                            irqchip: kvm_bindings::kvm_irq_routing_irqchip { irqchip: chip, pin },
                        };
                    }
                    IrqchipRoute::Msi { gsi, addr, data } => {
                        e.gsi = gsi;
                        e.type_ = kvm_bindings::KVM_IRQ_ROUTING_MSI;
                        e.u.msi = kvm_bindings::kvm_irq_routing_msi {
                            address_lo: (addr & 0xffff_ffff) as u32,
                            address_hi: (addr >> 32) as u32,
                            data,
                            ..Default::default()
                        };
                    }
                }
                entries.push(e);
            }
            r.base = entries;
            r.install(vm)?;
        }
        // qemu reads the KVM clock after creating the irqchip (initialises the clock subsystem).
        let _ = vm.get_clock();
        let _ = cfg.x2apic;
        Ok(())
    }
}

// ============================================================================================
// KVM vCPU state + execution
// ============================================================================================

/// KVM vCPU state views. Free functions over `&VcpuFd` so both the running `KvmVcpu` and the
/// parked state handle (`KvmVcpuHandle`) share one implementation.
fn state_get_regs(vcpu: &kvm_ioctls::VcpuFd) -> Result<Regs, HvError> {
    let k = vcpu.get_regs().map_err(hv)?;
    Ok((&k).into())
}
fn state_set_regs(vcpu: &kvm_ioctls::VcpuFd, regs: &Regs) -> Result<(), HvError> {
    let k: kvm_bindings::kvm_regs = regs.into();
    vcpu.set_regs(&k).map_err(hv)
}
fn state_get_sregs(vcpu: &kvm_ioctls::VcpuFd) -> Result<Sregs, HvError> {
    let k = vcpu.get_sregs().map_err(hv)?;
    Ok((&k).into())
}
fn state_set_sregs(vcpu: &kvm_ioctls::VcpuFd, sregs: &Sregs) -> Result<(), HvError> {
    let k: kvm_bindings::kvm_sregs = sregs.into();
    vcpu.set_sregs(&k).map_err(hv)
}
fn state_get_fpu(vcpu: &kvm_ioctls::VcpuFd) -> Result<crate::hv_regs::Fpu, HvError> {
    let k = vcpu.get_fpu().map_err(hv)?;
    Ok((&k).into())
}
fn state_set_fpu(vcpu: &kvm_ioctls::VcpuFd, fpu: &crate::hv_regs::Fpu) -> Result<(), HvError> {
    let k: kvm_bindings::kvm_fpu = fpu.into();
    vcpu.set_fpu(&k).map_err(hv)
}
fn state_get_lapic(vcpu: &kvm_ioctls::VcpuFd) -> Result<LapicState, HvError> {
    let k = vcpu.get_lapic().map_err(hv)?;
    Ok((&k).into())
}
fn state_set_lapic(vcpu: &kvm_ioctls::VcpuFd, lapic: &LapicState) -> Result<(), HvError> {
    let k: kvm_bindings::kvm_lapic_state = lapic.into();
    vcpu.set_lapic(&k).map_err(hv)
}
fn state_get_msrs(vcpu: &kvm_ioctls::VcpuFd, msrs: &mut Msrs) -> Result<usize, HvError> {
    let mut k = crate::hv_regs::msrs_to_kvm(msrs)
        .ok_or_else(|| HvError::Backend("msrs alloc".into()))?;
    let n = vcpu.get_msrs(&mut k).map_err(hv)?;
    for (dst, src) in msrs.as_mut_slice().iter_mut().zip(k.as_slice()) {
        dst.data = src.data;
    }
    Ok(n)
}
fn state_set_msrs(vcpu: &kvm_ioctls::VcpuFd, msrs: &Msrs) -> Result<(), HvError> {
    let k = crate::hv_regs::msrs_to_kvm(msrs)
        .ok_or_else(|| HvError::Backend("msrs alloc".into()))?;
    vcpu.set_msrs(&k).map(|_| ()).map_err(hv)
}

/// A parked-vCPU state handle (an independent KVM vCPU fd used only outside `run`).
pub struct KvmVcpuHandle {
    vcpu: kvm_ioctls::VcpuFd,
}

impl VcpuState for KvmVcpuHandle {
    fn get_regs(&mut self) -> Result<Regs, HvError> { state_get_regs(&self.vcpu) }
    fn set_regs(&mut self, regs: &Regs) -> Result<(), HvError> { state_set_regs(&self.vcpu, regs) }
    fn get_sregs(&mut self) -> Result<Sregs, HvError> { state_get_sregs(&self.vcpu) }
    fn set_sregs(&mut self, sregs: &Sregs) -> Result<(), HvError> { state_set_sregs(&self.vcpu, sregs) }
    fn get_fpu(&mut self) -> Result<crate::hv_regs::Fpu, HvError> { state_get_fpu(&self.vcpu) }
    fn set_fpu(&mut self, fpu: &crate::hv_regs::Fpu) -> Result<(), HvError> { state_set_fpu(&self.vcpu, fpu) }
    fn get_lapic(&mut self) -> Result<LapicState, HvError> { state_get_lapic(&self.vcpu) }
    fn set_lapic(&mut self, lapic: &LapicState) -> Result<(), HvError> { state_set_lapic(&self.vcpu, lapic) }
    fn get_msrs(&mut self, msrs: &mut Msrs) -> Result<usize, HvError> { state_get_msrs(&self.vcpu, msrs) }
    fn set_msrs(&mut self, msrs: &Msrs) -> Result<(), HvError> { state_set_msrs(&self.vcpu, msrs) }
    fn get_xsave(&mut self) -> Result<Vec<u8>, HvError> {
        let x = self.vcpu.get_xsave().map_err(hv)?;
        // SAFETY: kvm_xsave is POD; copy its bytes.
        let n = std::mem::size_of::<kvm_bindings::kvm_xsave>();
        Ok(unsafe { std::slice::from_raw_parts(&x as *const _ as *const u8, n) }.to_vec())
    }
    fn set_xsave(&mut self, xsave: &[u8]) -> Result<(), HvError> {
        let n = std::mem::size_of::<kvm_bindings::kvm_xsave>();
        if xsave.len() != n {
            return Err(HvError::Backend("bad xsave size".into()));
        }
        // SAFETY: xsave is n bytes captured from KVM_GET_XSAVE; KVM_SET_XSAVE only reads it.
        let xs: kvm_bindings::kvm_xsave = unsafe { std::ptr::read_unaligned(xsave.as_ptr() as *const _) };
        // SAFETY: xs is a valid kvm_xsave.
        unsafe { self.vcpu.set_xsave(&xs) }.map_err(hv)
    }
    fn get_xcr0(&mut self) -> Result<u64, HvError> {
        let xcrs = self.vcpu.get_xcrs().map_err(hv)?;
        Ok(xcrs
            .xcrs
            .iter()
            .take(xcrs.nr_xcrs as usize)
            .find(|x| x.xcr == 0)
            .map(|x| x.value)
            .unwrap_or(0))
    }
    fn set_xcr0(&mut self, value: u64) -> Result<(), HvError> {
        let mut xcrs = self.vcpu.get_xcrs().map_err(hv)?;
        if let Some(x) = xcrs.xcrs.iter_mut().find(|x| x.xcr == 0) {
            x.value = value;
        }
        self.vcpu.set_xcrs(&xcrs).map_err(hv)
    }
    fn get_mp_state(&mut self) -> Result<u32, HvError> {
        Ok(self.vcpu.get_mp_state().map_err(hv)?.mp_state)
    }
    fn set_mp_state(&mut self, state: u32) -> Result<(), HvError> {
        self.vcpu
            .set_mp_state(kvm_bindings::kvm_mp_state { mp_state: state })
            .map_err(hv)
    }
    fn set_cpuid(&mut self, entries: &[CpuidEntry]) -> Result<(), HvError> {
        let c = cpuid_to_kvm(entries)?;
        self.vcpu.set_cpuid2(&c).map_err(hv)
    }
    fn get_tsc_khz(&mut self) -> Result<u32, HvError> {
        self.vcpu.get_tsc_khz().map_err(hv)
    }
    fn set_tsc_khz(&mut self, khz: u32) -> Result<(), HvError> {
        self.vcpu.set_tsc_khz(khz).map_err(hv)
    }
    fn reset_vcpu_events(&mut self) -> Result<(), HvError> {
        self.vcpu
            .set_vcpu_events(&kvm_bindings::kvm_vcpu_events::default())
            .map_err(hv)
    }
    fn reset_debug_regs(&mut self) -> Result<(), HvError> {
        self.vcpu
            .set_debug_regs(&kvm_bindings::kvm_debugregs::default())
            .map_err(hv)
    }
    fn set_vapic_addr(&mut self, gpa: u64) -> Result<(), HvError> {
        const KVM_SET_VAPIC_ADDR: libc::c_ulong = 0xae93;
        // SAFETY: vcpu fd is valid; arg points to a u64 that lives for the ioctl.
        let rc = unsafe {
            libc::ioctl(self.vcpu.as_raw_fd(), KVM_SET_VAPIC_ADDR as _, &gpa as *const u64)
        };
        if rc == 0 { Ok(()) } else { Err(HvError::Backend("KVM_SET_VAPIC_ADDR failed".into())) }
    }
    fn set_debug(&mut self, kind: u8, addr: u64, block_irqs: bool) -> Result<(), HvError> {
        let dbg = match kind {
            0 => kvm_bindings::kvm_guest_debug {
                control: 0,
                pad: 0,
                arch: kvm_bindings::kvm_guest_debug_arch { debugreg: [0; 8] },
            },
            1 => kvm_bindings::kvm_guest_debug {
                control: kvm_bindings::KVM_GUESTDBG_ENABLE
                    | kvm_bindings::KVM_GUESTDBG_USE_HW_BP,
                pad: 0,
                arch: kvm_bindings::kvm_guest_debug_arch {
                    debugreg: [addr, 0, 0, 0, 0, 0, 0, 0x1],
                },
            },
            _ => kvm_bindings::kvm_guest_debug {
                control: kvm_bindings::KVM_GUESTDBG_ENABLE
                    | kvm_bindings::KVM_GUESTDBG_SINGLESTEP
                    | if block_irqs { kvm_bindings::KVM_GUESTDBG_BLOCKIRQ } else { 0 },
                pad: 0,
                arch: kvm_bindings::kvm_guest_debug_arch { debugreg: [0; 8] },
            },
        };
        self.vcpu.set_guest_debug(&dbg).map_err(hv)
    }
}

/// A KVM vCPU conforming to [`Vcpu`].
pub struct KvmVcpu {
    vcpu: kvm_ioctls::VcpuFd,
    vm: Arc<KvmVmInner>,
    /// True for the boot CPU (vCPU 0). Only the BSP jumps to the firmware reset vector on a
    /// guest-requested warm reset (0xCF9); APs are parked in KVM_MP_STATE_UNINITIALIZED instead and
    /// wait for the BSP's INIT/SIPI, exactly as qemu's machine reset does.
    is_bsp: bool,
    /// Last RESET_GEN this vCPU has acted on (AP warm-reset bookkeeping).
    reset_gen_seen: u64,
    /// Per-VM control context (reset generation / device-reset flag), installed by the run loop.
    ctl: Option<Arc<crate::control::VmContext>>,
    /// Answer forwarded IA32_MPERF/APERF (0xE7/0xE8) RDMSR with a monotonic value (macOS XNU
    /// derives the CPU/TSC frequency from them), and accept/ignore the matching WRMSR.
    mperf_fix: bool,
    /// vCPU count reported through MSR_CORE_THREAD_COUNT (0x35).
    vcpus: u32,
    /// This vCPU's architectural id (0 = BSP). Used to target the right LAPIC in diagnostics and
    /// to preserve the per-CPU APIC id when the LAPIC is reset on a warm reset.
    vcpu_id: u32,
}

/// Value returned for MSR_CORE_THREAD_COUNT (0x35): bits 15:0 = logical processors per package,
/// bits 31:16 = cores per package. One thread per core, `vcpus` cores in one package (qemu's
/// `-smp N,cores=N,threads=1` shape, which is what the guest's CPUID leaf 1/4/0xB describe).
fn msr_core_thread_count(vcpus: u32) -> u64 {
    let n = vcpus.max(1) as u64;
    n | (n << 16)
}

impl KvmVcpu {

    /// Reset this vCPU to the x86 power-on/reset state and jump to the firmware reset vector
    /// (CS:base 0xFFFF0000, EIP 0xFFF0 => linear 0xFFFFFFF0). Operates on an already-running vCPU
    /// for a warm reboot (guest wrote 0xCF9). Mirrors the firmware reset setup.
    fn reset_to_vector_inner(&mut self) -> Result<(), kvm_ioctls::Error> {
        let mut s = self.vcpu.get_sregs()?;
        s.cs.base = 0xFFFF_0000;
        s.cs.limit = 0xFFFF;
        s.cs.selector = 0xF000;
        s.cs.type_ = 0xB;
        s.cs.present = 1;
        s.cs.dpl = 0;
        s.cs.db = 0;
        s.cs.s = 1;
        s.cs.l = 0;
        s.cs.g = 0;
        s.cs.avl = 0;
        s.cs.unusable = 0;
        for seg in [&mut s.ds, &mut s.es, &mut s.fs, &mut s.gs, &mut s.ss] {
            seg.base = 0;
            seg.limit = 0xFFFF;
            seg.selector = 0;
            seg.type_ = 0x3;
            seg.present = 1;
            seg.dpl = 0;
            seg.db = 0;
            seg.s = 1;
            seg.l = 0;
            seg.g = 0;
            seg.avl = 0;
            seg.unusable = 0;
        }
        s.cr0 = 0;
        s.cr3 = 0;
        s.cr4 = 0;
        s.cr8 = 0;
        s.efer = 0;
        // Architectural APICBASE reset value (MSR 0x1B): default phys base 0xFEE00000 + enabled
        // (bit 11) + BSP bit (bit 8) only on vCPU 0. The old base/target state must not survive a
        // warm reset: Windows re-initialises from CPUID/MADT and a stale x2APIC-enable bit or
        // LDR/DFR makes its inter-processor interrupts vanish.
        s.apic_base = 0xFEE0_0800u64 | if self.vcpu_id == 0 { 0x100 } else { 0 };
        s.interrupt_bitmap = [0; 4];
        s.gdt.base = 0;
        s.gdt.limit = 0;
        s.idt.base = 0;
        s.idt.limit = 0xFFFF;
        self.vcpu.set_sregs(&s)?;
        let mut r = self.vcpu.get_regs()?;
        r.rip = 0xFFF0;
        r.rflags = 0x2;
        self.vcpu.set_regs(&r)?;
        // Reset the LAPIC to its architectural power-on state (mirrors qemu's kvm_lapic_reset):
        // TPR/ISR/IRR/PPR/timer/ICR/LVT all cleared, spurious vector 0xFF, LVTs masked, and the
        // per-CPU APIC id preserved. On the adm64 KVM host the in-kernel LAPIC otherwise keeps the
        // pre-reset state (a pending TSC-deadline timer vector, an in-service IRQ, a non-zero TPR
        // or an x2APIC-mode LDR) across the 0xCF9 reset, so the re-booted firmware/Windows can run
        // with interrupts that never arrive and a CPU that spins with IF=0.
        self.reset_lapic_warm();
        let _ = self.vcpu.set_vcpu_events(&kvm_bindings::kvm_vcpu_events::default());
        let _ = self.vcpu.set_debug_regs(&kvm_bindings::kvm_debugregs::default());
        if self.is_bsp {
            let mp = kvm_bindings::kvm_mp_state {
                mp_state: kvm_bindings::KVM_MP_STATE_RUNNABLE,
            };
            let _ = self.vcpu.set_mp_state(mp);
        }
        Ok(())
    }

    /// Restore the in-kernel LAPIC to its reset register values (xAPIC mode, APIC id = vcpu id).
    fn reset_lapic_warm(&mut self) {
        const LVT_MASKED: u32 = 1 << 16;
        let mut l = LapicState::default();
        let put = |l: &mut LapicState, off: usize, v: u32| {
            l.regs[off..off + 4].copy_from_slice(&v.to_le_bytes());
        };
        // LAPIC ID lives in bits 24-31 of the 0x20 register.
        put(&mut l, 0x20, self.vcpu_id << 24);
        put(&mut l, 0xD0, 0); // LDR
        put(&mut l, 0xE0, 0xFFFF_FFFF); // DFR: flat model
        put(&mut l, 0xF0, 0xFF); // SVR: software disabled, spurious vector 0xFF
        put(&mut l, 0x280, 0); // ESR
        put(&mut l, 0x300, 0); // ICR low
        put(&mut l, 0x310, 0); // ICR high
        put(&mut l, 0x320, LVT_MASKED); // LVT timer
        put(&mut l, 0x330, LVT_MASKED); // LVT thermal
        put(&mut l, 0x340, LVT_MASKED); // LVT perf
        put(&mut l, 0x350, 0x700); // LVT LINT0: ExtINT
        put(&mut l, 0x360, 0x400); // LVT LINT1: NMI
        put(&mut l, 0x370, LVT_MASKED); // LVT error
        put(&mut l, 0x380, 0); // timer initial count
        put(&mut l, 0x390, 0); // timer current count
        put(&mut l, 0x3E0, 0); // timer divide config
        if let Err(e) = state_set_lapic(&self.vcpu, &l) {
            tracing::warn!(err = %e, vcpu = self.vcpu_id, "warm reset: KVM_SET_LAPIC failed");
        }
    }

    /// Perform a guest-requested warm reset (0xCF9) if one is pending. Called at the top of run()
    /// so we hold `&mut self.vcpu` with no borrow conflict.
    fn maybe_warm_reset(&mut self) {
        let Some(ctl) = self.ctl.clone() else { return };
        if self.is_bsp {
            if !ctl.take_reset() {
                return;
            }
            match self.reset_to_vector_inner() {
                Ok(()) => tracing::info!("system reset: vCPU -> firmware reset vector (0xFFFFFFF0)"),
                Err(e) => tracing::warn!(err = %e, "warm reset failed"),
            }
            ctl.device_reset_pending
                .store(true, Ordering::SeqCst);
            self.reset_gen_seen = ctl.reset_gen.load(Ordering::SeqCst);
            return;
        }
        // AP: on a new warm-reset generation, drop out of the old kernel and enter the KVM
        // "uninitialized" MP state. KVM_RUN then blocks until the BSP's INIT/SIPI brings this AP
        // back up; without this the AP kept executing the pre-reset kernel concurrently with the
        // re-booted firmware (the AMD CI failure: stale kernel activity interleaved with OVMF).
        let gen = ctl.reset_gen.load(Ordering::SeqCst);
        if gen != self.reset_gen_seen {
            self.reset_gen_seen = gen;
            let _ = self.reset_to_vector_inner();
            let mp = kvm_bindings::kvm_mp_state {
                mp_state: kvm_bindings::KVM_MP_STATE_UNINITIALIZED,
            };
            if let Err(e) = self.vcpu.set_mp_state(mp) {
                tracing::warn!(err = %e, "AP warm reset: set_mp_state(UNINITIALIZED) failed");
            } else {
                tracing::info!("AP warm reset: parked in KVM_MP_STATE_UNINITIALIZED (awaiting INIT/SIPI)");
            }
        }
    }
}

/// Monotonic MPERF/APERF counter for the macOS RDMSR fix-up.
fn mperf_value() -> u64 {
    static T: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    T.fetch_add(1000, std::sync::atomic::Ordering::Relaxed)
}

impl VcpuState for KvmVcpu {
    fn get_regs(&mut self) -> Result<Regs, HvError> { state_get_regs(&self.vcpu) }
    fn set_regs(&mut self, regs: &Regs) -> Result<(), HvError> { state_set_regs(&self.vcpu, regs) }
    fn get_sregs(&mut self) -> Result<Sregs, HvError> { state_get_sregs(&self.vcpu) }
    fn set_sregs(&mut self, sregs: &Sregs) -> Result<(), HvError> { state_set_sregs(&self.vcpu, sregs) }
    fn get_fpu(&mut self) -> Result<crate::hv_regs::Fpu, HvError> { state_get_fpu(&self.vcpu) }
    fn set_fpu(&mut self, fpu: &crate::hv_regs::Fpu) -> Result<(), HvError> { state_set_fpu(&self.vcpu, fpu) }
    fn get_lapic(&mut self) -> Result<LapicState, HvError> { state_get_lapic(&self.vcpu) }
    fn set_lapic(&mut self, lapic: &LapicState) -> Result<(), HvError> { state_set_lapic(&self.vcpu, lapic) }
    fn get_msrs(&mut self, msrs: &mut Msrs) -> Result<usize, HvError> { state_get_msrs(&self.vcpu, msrs) }
    fn set_msrs(&mut self, msrs: &Msrs) -> Result<(), HvError> { state_set_msrs(&self.vcpu, msrs) }
    fn get_xsave(&mut self) -> Result<Vec<u8>, HvError> {
        let x = self.vcpu.get_xsave().map_err(hv)?;
        let n = std::mem::size_of::<kvm_bindings::kvm_xsave>();
        Ok(unsafe { std::slice::from_raw_parts(&x as *const _ as *const u8, n) }.to_vec())
    }
    fn set_xsave(&mut self, xsave: &[u8]) -> Result<(), HvError> {
        let n = std::mem::size_of::<kvm_bindings::kvm_xsave>();
        if xsave.len() != n {
            return Err(HvError::Backend("bad xsave size".into()));
        }
        let xs: kvm_bindings::kvm_xsave = unsafe { std::ptr::read_unaligned(xsave.as_ptr() as *const _) };
        unsafe { self.vcpu.set_xsave(&xs) }.map_err(hv)
    }
    fn get_xcr0(&mut self) -> Result<u64, HvError> {
        let xcrs = self.vcpu.get_xcrs().map_err(hv)?;
        Ok(xcrs
            .xcrs
            .iter()
            .take(xcrs.nr_xcrs as usize)
            .find(|x| x.xcr == 0)
            .map(|x| x.value)
            .unwrap_or(0))
    }
    fn set_xcr0(&mut self, value: u64) -> Result<(), HvError> {
        let mut xcrs = self.vcpu.get_xcrs().map_err(hv)?;
        if let Some(x) = xcrs.xcrs.iter_mut().find(|x| x.xcr == 0) {
            x.value = value;
        }
        self.vcpu.set_xcrs(&xcrs).map_err(hv)
    }
    fn get_mp_state(&mut self) -> Result<u32, HvError> {
        Ok(self.vcpu.get_mp_state().map_err(hv)?.mp_state)
    }
    fn set_mp_state(&mut self, state: u32) -> Result<(), HvError> {
        self.vcpu
            .set_mp_state(kvm_bindings::kvm_mp_state { mp_state: state })
            .map_err(hv)
    }
    fn set_cpuid(&mut self, entries: &[CpuidEntry]) -> Result<(), HvError> {
        let c = cpuid_to_kvm(entries)?;
        self.vcpu.set_cpuid2(&c).map_err(hv)
    }
    fn get_tsc_khz(&mut self) -> Result<u32, HvError> {
        self.vcpu.get_tsc_khz().map_err(hv)
    }
    fn set_tsc_khz(&mut self, khz: u32) -> Result<(), HvError> {
        self.vcpu.set_tsc_khz(khz).map_err(hv)
    }
    fn reset_vcpu_events(&mut self) -> Result<(), HvError> {
        self.vcpu
            .set_vcpu_events(&kvm_bindings::kvm_vcpu_events::default())
            .map_err(hv)
    }
    fn reset_debug_regs(&mut self) -> Result<(), HvError> {
        self.vcpu
            .set_debug_regs(&kvm_bindings::kvm_debugregs::default())
            .map_err(hv)
    }
    fn set_vapic_addr(&mut self, gpa: u64) -> Result<(), HvError> {
        const KVM_SET_VAPIC_ADDR: libc::c_ulong = 0xae93;
        // SAFETY: vcpu fd is valid; arg points to a u64 that lives for the ioctl.
        let rc = unsafe {
            libc::ioctl(self.vcpu.as_raw_fd(), KVM_SET_VAPIC_ADDR as _, &gpa as *const u64)
        };
        if rc == 0 { Ok(()) } else { Err(HvError::Backend("KVM_SET_VAPIC_ADDR failed".into())) }
    }
    fn set_debug(&mut self, kind: u8, addr: u64, block_irqs: bool) -> Result<(), HvError> {
        let dbg = match kind {
            0 => kvm_bindings::kvm_guest_debug {
                control: 0,
                pad: 0,
                arch: kvm_bindings::kvm_guest_debug_arch { debugreg: [0; 8] },
            },
            1 => kvm_bindings::kvm_guest_debug {
                control: kvm_bindings::KVM_GUESTDBG_ENABLE
                    | kvm_bindings::KVM_GUESTDBG_USE_HW_BP,
                pad: 0,
                arch: kvm_bindings::kvm_guest_debug_arch {
                    debugreg: [addr, 0, 0, 0, 0, 0, 0, 0x1],
                },
            },
            _ => kvm_bindings::kvm_guest_debug {
                control: kvm_bindings::KVM_GUESTDBG_ENABLE
                    | kvm_bindings::KVM_GUESTDBG_SINGLESTEP
                    | if block_irqs { kvm_bindings::KVM_GUESTDBG_BLOCKIRQ } else { 0 },
                pad: 0,
                arch: kvm_bindings::kvm_guest_debug_arch { debugreg: [0; 8] },
            },
        };
        self.vcpu.set_guest_debug(&dbg).map_err(hv)
    }
}

impl Vcpu for KvmVcpu {
    fn run(&mut self) -> Result<Exit<'_>, HvError> {
        self.maybe_warm_reset();
        // KVM's RDMSR exit carries a writable `data` pointer into the kvm_run page, so the macOS
        // MPERF/APERF fix-up can be answered in place without re-entering the loop.
        match self.vcpu.run() {
            Ok(kvm_ioctls::VcpuExit::X86Rdmsr(e)) if self.mperf_fix => {
                let val: u64 = match e.index {
                    0xe7 | 0xe8 => mperf_value(),
                    0x35 => msr_core_thread_count(self.vcpus),
                    _ => 0,
                };
                // kvm-ioctls exposes the kvm_run data slot as a plain writable pointer for the
                // lifetime of this exit; it is valid until the next KVM_RUN.
                *e.data = val;
                // Re-enter the guest transparently: a Yield tells the loop to retry immediately.
                Ok(Exit::Yield)
            }
            Ok(kvm_ioctls::VcpuExit::X86Wrmsr(_)) if self.mperf_fix => Ok(Exit::Yield),
            Ok(kvm_ioctls::VcpuExit::X86Rdmsr(e)) if e.index == 0x35 => {
                *e.data = msr_core_thread_count(self.vcpus);
                Ok(Exit::Yield)
            }
            Ok(kvm_ioctls::VcpuExit::X86Wrmsr(w)) if w.index == 0x35 => Ok(Exit::Yield),
            Ok(ex) => Ok(from_kvm(ex)),
            Err(e) if e.errno() == libc::EINTR => Err(HvError::Interrupted),
            Err(e) if e.errno() == libc::EAGAIN => Err(HvError::NotReady),
            Err(e) => Err(HvError::Backend(format!("KVM_RUN: {e}"))),
        }
    }

    fn run_owned(&mut self) -> Result<OwnedExit, HvError> {
        self.maybe_warm_reset();
        loop {
            match self.vcpu.run() {
                Ok(kvm_ioctls::VcpuExit::X86Rdmsr(e)) if self.mperf_fix => {
                    let val: u64 = match e.index {
                        0xe7 | 0xe8 => mperf_value(),
                        0x35 => msr_core_thread_count(self.vcpus),
                        _ => 0,
                    };
                    // kvm-ioctls exposes the kvm_run data slot as a plain writable pointer for the
                    // lifetime of this exit; it is valid until the next KVM_RUN.
                    *e.data = val;
                    continue;
                }
                Ok(kvm_ioctls::VcpuExit::X86Wrmsr(_)) if self.mperf_fix => continue,
                Ok(kvm_ioctls::VcpuExit::X86Rdmsr(e)) if e.index == 0x35 => {
                    *e.data = msr_core_thread_count(self.vcpus);
                    continue;
                }
                Ok(kvm_ioctls::VcpuExit::X86Wrmsr(w)) if w.index == 0x35 => continue,
                Ok(kvm_ioctls::VcpuExit::IoIn(port, data)) => {
                    return Ok(OwnedExit::PioIn { port, data: data.to_vec() })
                }
                Ok(kvm_ioctls::VcpuExit::IoOut(port, data)) => {
                    return Ok(OwnedExit::PioOut { port, data: data.to_vec() })
                }
                Ok(kvm_ioctls::VcpuExit::MmioRead(addr, data)) => {
                    return Ok(OwnedExit::MmioRead { addr, data: data.to_vec() })
                }
                Ok(kvm_ioctls::VcpuExit::MmioWrite(addr, data)) => {
                    return Ok(OwnedExit::MmioWrite { addr, data: data.to_vec() })
                }
                Ok(kvm_ioctls::VcpuExit::Hlt) => return Ok(OwnedExit::Hlt),
                Ok(kvm_ioctls::VcpuExit::Shutdown) => return Ok(OwnedExit::Shutdown),
                Ok(kvm_ioctls::VcpuExit::X86Wrmsr(w)) => {
                    return Ok(OwnedExit::MsrWrite { index: w.index, data: w.data })
                }
                Ok(kvm_ioctls::VcpuExit::X86Rdmsr(r)) => {
                    return Ok(OwnedExit::MsrRead { index: r.index, error: *r.error as u32 })
                }
                Ok(kvm_ioctls::VcpuExit::IrqWindowOpen)
                | Ok(kvm_ioctls::VcpuExit::Intr)
                | Ok(kvm_ioctls::VcpuExit::Debug(_)) => return Ok(OwnedExit::Yield),
                Ok(kvm_ioctls::VcpuExit::InternalError) => return Ok(OwnedExit::InternalError),
                Ok(_) => return Ok(OwnedExit::Other(255)),
                Err(e) if e.errno() == libc::EINTR => return Err(HvError::Interrupted),
                Err(e) if e.errno() == libc::EAGAIN => return Err(HvError::NotReady),
                Err(e) => return Err(HvError::Backend(format!("KVM_RUN: {e}"))),
            }
        }
    }

    fn commit_read(&mut self, data: &[u8]) {
        // Write serviced read bytes back into the kvm_run MMIO/IO data buffer so the guest sees them on
        // VM re-entry. The buffer lives in the kvm_run anonymous union (`.io` / `.mmio`).
        let kr = self.vcpu.get_kvm_run();
        // SAFETY: reading the exit-specific union; the `run()` that produced the read set this variant.
        unsafe {
            match kr.exit_reason {
                kvm_bindings::KVM_EXIT_IO => {
                    let io = &kr.__bindgen_anon_1.io;
                    let size = io.count as usize * io.size as usize;
                    let n = size.min(data.len());
                    let base = (&raw const kr.__bindgen_anon_1.io as *const u8)
                        .add(io.data_offset as usize) as *mut u8;
                    std::ptr::copy_nonoverlapping(data.as_ptr(), base, n);
                }
                kvm_bindings::KVM_EXIT_MMIO => {
                    let mmio = &mut kr.__bindgen_anon_1.mmio;
                    let n = (mmio.len as usize).min(data.len()).min(mmio.data.len());
                    mmio.data[..n].copy_from_slice(&data[..n]);
                }
                _ => {}
            }
        }
    }

    fn debug_snapshot(&self) -> Option<VcpuDebug> {
        let r = self.vcpu.get_regs().ok()?;
        let sr = self.vcpu.get_sregs().ok()?;
        Some(VcpuDebug {
            rip: r.rip,
            rsp: r.rsp,
            cr3: sr.cr3,
            rflags: r.rflags,
            cr2: sr.cr2,
        })
    }

    fn vcpu_id(&self) -> u32 {
        self.vcpu_id
    }

    fn state_handle(&self) -> Option<Box<dyn VcpuState + Send>> {
        // An independent KVM vCPU fd for the same vCPU: snapshot save/restore and the gdb stub use it
        // while the owning thread is parked outside KVM_RUN (never call run() on it).
        // SAFETY: dup of a live vcpu fd.
        let d = unsafe { libc::dup(self.vcpu.as_raw_fd()) };
        if d < 0 {
            return None;
        }
        // SAFETY: d is a dup of a live vcpu fd; create_vcpu_from_rawfd takes ownership on Ok.
        match unsafe { self.vm.vm.create_vcpu_from_rawfd(d) } {
            Ok(vcpu) => Some(Box::new(KvmVcpuHandle { vcpu })),
            Err(_) => {
                // Ownership was not taken on Err.
                unsafe { libc::close(d) };
                None
            }
        }
    }

    fn reset_to_vector(&mut self) -> Result<(), HvError> {
        self.reset_to_vector_inner().map_err(hv)
    }

    fn set_control(&mut self, ctl: &Arc<crate::control::VmContext>) {
        self.ctl = Some(ctl.clone());
        self.reset_gen_seen = ctl.reset_gen.load(Ordering::SeqCst);
    }
}

/// Diagnostic helper for callers that still hold a raw KVM VM fd (none in the core path).
pub fn vm_fd_signal_msi(vm: &kvm_ioctls::VmFd, addr: u64, data: u32) -> Result<(), kvm_ioctls::Error> {
    let msi = kvm_bindings::kvm_msi {
        address_lo: (addr & 0xffff_ffff) as u32,
        address_hi: (addr >> 32) as u32,
        data,
        flags: 0,
        devid: 0,
        pad: [0; 12],
    };
    vm.signal_msi(msi).map(|_| ())
}
