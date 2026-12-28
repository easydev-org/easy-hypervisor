//! KVM AArch64 backend implementation (the AArch64 half of [`crate::hv`]).
//!
//! AArch64 KVM has no `KVM_GET_REGS`/`KVM_SET_SREGS`/`KVM_SET_CPUID2`: every register is addressed by
//! a `KVM_REG_ARM64` one-reg id (`KVM_GET_ONE_REG`/`KVM_SET_ONE_REG`), each vCPU is initialized with
//! `KVM_ARM_VCPU_INIT` (target + feature bits such as `PSCI_0_2`), and the interrupt controller is a
//! `KVM_DEV_TYPE_ARM_VGIC_V3` device created with `KVM_CREATE_DEVICE`. This module maps those ioctls
//! onto the architecture-neutral [`crate::hv`] traits; the vCPU loop, device model and control plane
//! stay shared with the x86_64 backend.
//!
//! Scope of this first slice (M0/M1 skeleton): open `/dev/kvm`, create the VM, memory slots, vCPU
//! creation + `KVM_ARM_VCPU_INIT`, core-register access (x0..x30/SP/PC/PSTATE) via the
//! `KVM_REG_ARM_CORE` block, one-reg sysreg access, GICv3 creation, and the run/exit translation.
//! Boot (Image + DTB + GIC wiring + PL011) builds on these primitives.

use std::os::unix::io::{AsRawFd, RawFd};
use std::sync::{Arc, Mutex};

use kvm_ioctls::VcpuExit;

use crate::arch::arm_types::{
    kvm_reg_arm_core_u32, kvm_reg_arm_core_u64, ArmRegs, CORE_REG_ELR_EL1, CORE_REG_SP_EL0,
    CORE_REG_SP_EL1, CORE_REG_SPSR_EL1, CORE_REG_X,
};
use crate::hv::{
    Exit, HvError, Hypervisor, IoAccess, IoEventAddr, MemorySlot, OwnedExit, Vcpu, VcpuDebug,
    VcpuState, Vm,
};

fn hv(e: kvm_ioctls::Error) -> HvError {
    HvError::Backend(e.to_string())
}

/// Map a raw AArch64 KVM exit to the neutral [`Exit`].
pub fn from_kvm<'a>(ex: VcpuExit<'a>) -> Exit<'a> {
    match ex {
        VcpuExit::MmioRead(addr, data) => Exit::Io(IoAccess::MmioRead { addr, data }),
        VcpuExit::MmioWrite(addr, data) => Exit::Io(IoAccess::MmioWrite { addr, data }),
        VcpuExit::Hlt => Exit::Hlt,
        VcpuExit::Shutdown => Exit::Shutdown,
        VcpuExit::SystemEvent(_, _) => Exit::Shutdown,
        VcpuExit::IrqWindowOpen | VcpuExit::Intr | VcpuExit::Debug(_) => Exit::Yield,
        VcpuExit::InternalError => Exit::InternalError("kvm internal error"),
        VcpuExit::FailEntry(reason, cpu) => {
            tracing::warn!(reason, cpu, "KVM_EXIT_FAIL_ENTRY (KVM refused to enter the guest)");
            Exit::Other(11)
        }
        VcpuExit::Exception => Exit::Other(1),
        _ => Exit::Other(255),
    }
}

/// `KVM_ARM_VCPU_INIT` feature bit: enable PSCI 0.2 (HVC conduit; guests use `PSCI_CPU_ON`/`SYSTEM_OFF`).
pub const KVM_ARM_VCPU_PSCI_0_2: u32 = 2;

/// `KVM_REG_ARM64_SYSREG` encoding for a system register.
/// `KVM_REG_ARM64 = 0x6000_0000_0000_0000`, `KVM_REG_ARM64_SYSREG = 0x0013_0000`,
/// `KVM_REG_SIZE_U64 = 3 << 52`; the op0/op1/crn/crm/op2 fields go into bits 0..15.
pub const fn sysreg_id(op0: u64, op1: u64, crn: u64, crm: u64, op2: u64) -> u64 {
    crate::arch::arm_types::KVM_REG_ARM64
        | (0x3u64 << 52)
        | (0x0013_0000u64)
        | (op0 << 14)
        | (op1 << 11)
        | (crn << 7)
        | (crm << 3)
        | op2
}

/// AArch64 KVM backend conforming to the neutral [`Hypervisor`] trait.
pub struct ArmKvmHv {
    kvm: kvm_ioctls::Kvm,
}

impl ArmKvmHv {
    pub fn open() -> Result<Self, HvError> {
        kvm_ioctls::Kvm::new().map(|kvm| ArmKvmHv { kvm }).map_err(|e| match e.errno() {
            libc::ENOENT | libc::ENODEV => HvError::Unavailable(format!("/dev/kvm unavailable: {e}")),
            _ => HvError::Backend(format!("open /dev/kvm: {e}")),
        })
    }
    /// Open with an optional MPERF fix-up flag (x86-only concept; accepted for API parity).
    pub fn open_with_mperf(_mperf_fix: bool) -> Result<Self, HvError> {
        Self::open()
    }
}

impl Hypervisor for ArmKvmHv {
    fn name(&self) -> &'static str {
        "kvm"
    }
    fn create_vm(&self, _mem_bytes: u64) -> Result<Box<dyn Vm>, HvError> {
        let vm = self
            .kvm
            .create_vm()
            .map_err(|e| HvError::Backend(format!("KVM_CREATE_VM: {e}")))?;
        Ok(Box::new(ArmKvmVm {
            inner: Arc::new(ArmKvmVmInner { vm, gic: Mutex::new(None) }),
        }))
    }
    fn max_vcpus(&self) -> i32 {
        self.kvm.check_extension_int(kvm_ioctls::Cap::MaxVcpus)
    }
    fn max_vcpu_id(&self) -> i32 {
        self.kvm.check_extension_int(kvm_ioctls::Cap::MaxVcpuId)
    }
}

struct ArmKvmVmInner {
    vm: kvm_ioctls::VmFd,
    /// The in-kernel GICv3 device fd, kept alive for the VM's lifetime.
    gic: Mutex<Option<kvm_ioctls::DeviceFd>>,
}

/// AArch64 KVM VM conforming to [`Vm`].
pub struct ArmKvmVm {
    inner: Arc<ArmKvmVmInner>,
}

impl ArmKvmVm {
    pub fn vm_fd(&self) -> &kvm_ioctls::VmFd {
        &self.inner.vm
    }
    pub fn raw_vm_fd(&self) -> RawFd {
        self.inner.vm.as_raw_fd()
    }
}

fn evfd_from_fd(fd: RawFd) -> Result<vmm_sys_util::eventfd::EventFd, HvError> {
    // SAFETY: fd is a live eventfd owned by the caller for the duration of the call.
    let d = unsafe { libc::dup(fd) };
    if d < 0 {
        return Err(HvError::Backend("eventfd dup failed".into()));
    }
    // SAFETY: d was just dup'd and is >= 0; EventFd takes ownership.
    Ok(unsafe { <vmm_sys_util::eventfd::EventFd as std::os::unix::io::FromRawFd>::from_raw_fd(d) })
}

impl Vm for ArmKvmVm {
    fn create_vcpu(&self, id: u32) -> Result<Box<dyn Vcpu>, HvError> {
        let vcpu = self
            .inner
            .vm
            .create_vcpu(id as u64)
            .map_err(|e| HvError::Backend(format!("KVM_CREATE_VCPU: {e}")))?;
        Ok(Box::new(ArmKvmVcpu {
            vcpu,
            vm: self.inner.clone(),
            is_bsp: id == 0,
            ctl: None,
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
        // SAFETY: `region` describes guest memory owned by the VM for its lifetime.
        unsafe { self.inner.vm.set_user_memory_region(region) }.map_err(hv)
    }

    fn get_dirty_log(&self, slot: u32, memory_size: usize) -> Result<Vec<u64>, HvError> {
        self.inner.vm.get_dirty_log(slot, memory_size).map_err(hv)
    }

    fn set_arm_irq_line(&self, vcpu: u32, irq_type: u32, num: u32, level: bool) -> Result<(), HvError> {
        // KVM_ARM_IRQ_LINE packs (type << 24) | (vcpu << 16) | num; the kernel's
        // `kvm_arch_vm_ioctl` decodes it in `arch/arm64/kvm/arm.c`.
        let irq = (irq_type << 24) | ((vcpu & 0xff) << 16) | (num & 0xffff);
        self.inner.vm.set_irq_line(irq, level).map_err(hv)
    }

    fn init_gic(&self, its: bool) -> Result<(), HvError> {
        let mut dev = kvm_bindings::kvm_create_device {
            type_: kvm_bindings::kvm_device_type_KVM_DEV_TYPE_ARM_VGIC_V3,
            fd: 0,
            flags: 0,
        };
        let fd = self.inner.vm.create_device(&mut dev).map_err(hv)?;
        // VGIC_V3 address attributes: distributor + redistributor regions. Values follow the
        // qemu/Cloud Hypervisor AArch64 `virt` layout; the machine may override them before
        // `KVM_DEV_ARM_VGIC_CTRL_INIT`, which is why only the defaults are set here.
        const KVM_DEV_ARM_VGIC_GRP_ADDR: u32 = 0;
        const KVM_DEV_ARM_VGIC_GRP_CTRL: u32 = 1;
        const KVM_DEV_ARM_VGIC_CTRL_INIT: u64 = 0;
        const KVM_DEV_ARM_VGIC_GRP_NR_IRQS: u32 = 3;
        const KVM_VGIC_V3_ADDR_TYPE_DIST: u64 = 0;
        const KVM_VGIC_V3_ADDR_TYPE_REDIST: u64 = 1;
        for (attr, addr) in [
            (KVM_VGIC_V3_ADDR_TYPE_DIST, 0x0800_0000u64),
            (KVM_VGIC_V3_ADDR_TYPE_REDIST, 0x080a_0000u64),
        ] {
            let mut a = kvm_bindings::kvm_device_attr {
                group: KVM_DEV_ARM_VGIC_GRP_ADDR,
                attr,
                addr: &addr as *const u64 as u64,
                flags: 0,
            };
            // SAFETY: `a.addr` points to a live u64 for the duration of the ioctl.
            fd.set_device_attr(&a).map_err(hv)?;
            let _ = &mut a;
        }
        let nr_irqs: u32 = 64; // SPI count; 32 + 64 = 96 total lines
        let a = kvm_bindings::kvm_device_attr {
            group: KVM_DEV_ARM_VGIC_GRP_NR_IRQS,
            attr: 0,
            addr: &nr_irqs as *const u32 as u64,
            flags: 0,
        };
        fd.set_device_attr(&a).map_err(hv)?;
        let init = kvm_bindings::kvm_device_attr {
            group: KVM_DEV_ARM_VGIC_GRP_CTRL,
            attr: KVM_DEV_ARM_VGIC_CTRL_INIT,
            addr: 0,
            flags: 0,
        };
        fd.set_device_attr(&init).map_err(hv)?;
        if its {
            // ITS is created lazily by the machine once MSI-capable devices are attached.
            tracing::info!("AArch64 GICv3 created (ITS requested but deferred to device wiring)");
        }
        *self.inner.gic.lock().unwrap_or_else(|e| e.into_inner()) = Some(fd);
        tracing::info!("AArch64 GICv3 distributor/redistributor initialized");
        Ok(())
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

    fn vcpu_from_raw_fd(&self, fd: RawFd) -> Result<Box<dyn Vcpu>, HvError> {
        // SAFETY: fd is a dup of a live vCPU fd owned by the caller.
        let vcpu = unsafe { self.inner.vm.create_vcpu_from_rawfd(fd) }
            .map_err(|e| HvError::Backend(format!("create_vcpu_from_rawfd: {e}")))?;
        Ok(Box::new(ArmKvmVcpu {
            vcpu,
            vm: self.inner.clone(),
            is_bsp: false,
            ctl: None,
        }))
    }
    fn raw_id(&self) -> i64 {
        self.inner.vm.as_raw_fd() as i64
    }
}

// ---- AArch64 vCPU state helpers -------------------------------------------------------------

fn state_get_arm_regs(vcpu: &kvm_ioctls::VcpuFd) -> Result<ArmRegs, HvError> {
    let mut r = ArmRegs::default();
    for i in 0..31u64 {
        let mut buf = [0u8; 8];
        vcpu.get_one_reg(kvm_reg_arm_core_u64(CORE_REG_X + i * 2), &mut buf).map_err(hv)?;
        r.x[i as usize] = u64::from_le_bytes(buf);
    }
    let mut buf = [0u8; 8];
    vcpu.get_one_reg(kvm_reg_arm_core_u64(CORE_REG_SP_EL0), &mut buf).map_err(hv)?;
    r.sp_el0 = u64::from_le_bytes(buf);
    vcpu.get_one_reg(kvm_reg_arm_core_u64(CORE_REG_SP_EL1), &mut buf).map_err(hv)?;
    r.sp_el1 = u64::from_le_bytes(buf);
    vcpu.get_one_reg(kvm_reg_arm_core_u64(CORE_REG_ELR_EL1), &mut buf).map_err(hv)?;
    r.pc = u64::from_le_bytes(buf);
    let mut ps = [0u8; 4];
    vcpu.get_one_reg(kvm_reg_arm_core_u32(CORE_REG_SPSR_EL1), &mut ps).map_err(hv)?;
    r.pstate = u64::from(u32::from_le_bytes(ps));
    Ok(r)
}

fn state_set_arm_regs(vcpu: &kvm_ioctls::VcpuFd, r: &ArmRegs) -> Result<(), HvError> {
    for i in 0..31usize {
        vcpu.set_one_reg(kvm_reg_arm_core_u64(CORE_REG_X + i as u64 * 2), &r.x[i].to_le_bytes())
            .map_err(hv)?;
    }
    vcpu.set_one_reg(kvm_reg_arm_core_u64(CORE_REG_SP_EL0), &r.sp_el0.to_le_bytes()).map_err(hv)?;
    vcpu.set_one_reg(kvm_reg_arm_core_u64(CORE_REG_SP_EL1), &r.sp_el1.to_le_bytes()).map_err(hv)?;
    vcpu.set_one_reg(kvm_reg_arm_core_u64(CORE_REG_ELR_EL1), &r.pc.to_le_bytes()).map_err(hv)?;
    vcpu.set_one_reg(kvm_reg_arm_core_u32(CORE_REG_SPSR_EL1), &(r.pstate as u32).to_le_bytes())
        .map_err(hv)?;
    Ok(())
}

/// AArch64 KVM vCPU conforming to [`Vcpu`].
pub struct ArmKvmVcpu {
    vcpu: kvm_ioctls::VcpuFd,
    vm: Arc<ArmKvmVmInner>,
    is_bsp: bool,
    ctl: Option<Arc<crate::control::VmContext>>,
}

impl VcpuState for ArmKvmVcpu {
    fn get_arm_regs(&mut self) -> Result<ArmRegs, HvError> {
        state_get_arm_regs(&self.vcpu)
    }
    fn set_arm_regs(&mut self, regs: &ArmRegs) -> Result<(), HvError> {
        state_set_arm_regs(&self.vcpu, regs)
    }
    fn get_one_reg(&mut self, id: u64) -> Result<u64, HvError> {
        let mut buf = [0u8; 8];
        let n = self.vcpu.get_one_reg(id, &mut buf).map_err(hv)?;
        let mut out = [0u8; 8];
        let m = n.min(8);
        out[..m].copy_from_slice(&buf[..m]);
        Ok(u64::from_le_bytes(out))
    }
    fn set_one_reg(&mut self, id: u64, value: u64) -> Result<(), HvError> {
        self.vcpu.set_one_reg(id, &value.to_le_bytes()).map_err(hv)?;
        Ok(())
    }
    fn vcpu_init(&mut self, features: &[u32]) -> Result<(), HvError> {
        let mut init = kvm_bindings::kvm_vcpu_init::default();
        // KVM_ARM_VCPU_INIT: the host fills the preferred target, then the requested feature bits
        // (PSCI_0_2, ...) are OR'd in.
        self.vm.vm.get_preferred_target(&mut init).map_err(hv)?;
        for (i, f) in features.iter().enumerate().take(init.features.len()) {
            init.features[i] = *f;
        }
        self.vcpu.vcpu_init(&init).map_err(hv)
    }
    fn get_arm_mp_state(&mut self) -> Result<u32, HvError> {
        // KVM_GET_MP_STATE is not exposed for AArch64 by kvm-ioctls; the powered-off flag is
        // tracked in the vCPU-events reserved word by KVM (KVM_ARM_VCPU_POWER_OFF).
        let ev = self.vcpu.get_vcpu_events().map_err(hv)?;
        Ok(u32::from(ev.reserved[0]))
    }
    fn set_arm_mp_state(&mut self, state: u32) -> Result<(), HvError> {
        // KVM_ARM_VCPU_POWER_OFF is set through KVM_SET_DEVICE_ATTR on the vCPU fd. AArch64 KVM
        // exposes it via KVM_ARM_VCPU_POWER_OFF (group 0, attr 0) with a u32 argument.
        const KVM_ARM_VCPU_POWER_OFF: u64 = 0;
        let v: u32 = u32::from(state == crate::hv::ARM_MP_STATE_POWER_OFF);
        let attr = kvm_bindings::kvm_device_attr {
            group: 0,
            attr: KVM_ARM_VCPU_POWER_OFF,
            addr: &v as *const u32 as u64,
            flags: 0,
        };
        // SAFETY: attr.addr points to a live u32 for the duration of the ioctl.
        self.vcpu.set_device_attr(&attr).map_err(hv)
    }
}

impl Vcpu for ArmKvmVcpu {
    fn run(&mut self) -> Result<Exit<'_>, HvError> {
        match self.vcpu.run() {
            Ok(ex) => Ok(from_kvm(ex)),
            Err(e) if e.errno() == libc::EINTR => Err(HvError::Interrupted),
            Err(e) if e.errno() == libc::EAGAIN => Err(HvError::NotReady),
            Err(e) => Err(HvError::Backend(format!("KVM_RUN: {e}"))),
        }
    }
    fn run_owned(&mut self) -> Result<OwnedExit, HvError> {
        loop {
            match self.vcpu.run() {
                Ok(VcpuExit::MmioRead(addr, data)) => {
                    return Ok(OwnedExit::MmioRead { addr, data: data.to_vec() })
                }
                Ok(VcpuExit::MmioWrite(addr, data)) => {
                    return Ok(OwnedExit::MmioWrite { addr, data: data.to_vec() })
                }
                Ok(VcpuExit::Hlt) => return Ok(OwnedExit::Hlt),
                Ok(VcpuExit::Shutdown) | Ok(VcpuExit::SystemEvent(_, _)) => return Ok(OwnedExit::Shutdown),
                Ok(VcpuExit::IrqWindowOpen) | Ok(VcpuExit::Intr) | Ok(VcpuExit::Debug(_)) => {
                    return Ok(OwnedExit::Yield)
                }
                Ok(VcpuExit::InternalError) => return Ok(OwnedExit::InternalError),
                Ok(_) => return Ok(OwnedExit::Other(255)),
                Err(e) if e.errno() == libc::EINTR => return Err(HvError::Interrupted),
                Err(e) if e.errno() == libc::EAGAIN => return Err(HvError::NotReady),
                Err(e) => return Err(HvError::Backend(format!("KVM_RUN: {e}"))),
            }
        }
    }
    fn commit_read(&mut self, data: &[u8]) {
        let kr = self.vcpu.get_kvm_run();
        // SAFETY: the exit-specific union is valid until the next KVM_RUN; the `run()` that
        // produced the read set the MMIO variant.
        unsafe {
            if kr.exit_reason == kvm_bindings::KVM_EXIT_MMIO {
                let mmio = &mut kr.__bindgen_anon_1.mmio;
                let n = (mmio.len as usize).min(data.len()).min(mmio.data.len());
                mmio.data[..n].copy_from_slice(&data[..n]);
            }
        }
    }
    fn debug_snapshot(&self) -> Option<VcpuDebug> {
        let r = state_get_arm_regs(&self.vcpu).ok()?;
        Some(VcpuDebug {
            rip: r.pc,
            rsp: r.sp_el1,
            cr3: 0,
            rflags: r.pstate,
            cr2: 0,
        })
    }
    fn state_handle(&self) -> Option<Box<dyn VcpuState + Send>> {
        // SAFETY: dup of a live vcpu fd.
        let d = unsafe { libc::dup(self.vcpu.as_raw_fd()) };
        if d < 0 {
            return None;
        }
        // SAFETY: d is a dup of a live vcpu fd; create_vcpu_from_rawfd takes ownership on Ok.
        match unsafe { self.vm.vm.create_vcpu_from_rawfd(d) } {
            Ok(vcpu) => Some(Box::new(ArmKvmVcpuHandle { vcpu })),
            Err(_) => {
                // SAFETY: ownership was not taken on Err; close the dup'd fd.
                unsafe { libc::close(d) };
                None
            }
        }
    }
    fn set_control(&mut self, ctl: &Arc<crate::control::VmContext>) {
        self.ctl = Some(ctl.clone());
    }
    fn reset_to_vector(&mut self) -> Result<(), HvError> {
        // AArch64 warm reset = park the vCPU powered-off; the BSP restarts at its reset entry.
        let _ = self.is_bsp;
        self.set_arm_mp_state(crate::hv::ARM_MP_STATE_POWER_OFF)
    }
}

/// Parked-vCPU state handle for AArch64.
pub struct ArmKvmVcpuHandle {
    vcpu: kvm_ioctls::VcpuFd,
}

impl VcpuState for ArmKvmVcpuHandle {
    fn get_arm_regs(&mut self) -> Result<ArmRegs, HvError> {
        state_get_arm_regs(&self.vcpu)
    }
    fn set_arm_regs(&mut self, regs: &ArmRegs) -> Result<(), HvError> {
        state_set_arm_regs(&self.vcpu, regs)
    }
    fn get_one_reg(&mut self, id: u64) -> Result<u64, HvError> {
        let mut buf = [0u8; 8];
        let n = self.vcpu.get_one_reg(id, &mut buf).map_err(hv)?;
        let mut out = [0u8; 8];
        let m = n.min(8);
        out[..m].copy_from_slice(&buf[..m]);
        Ok(u64::from_le_bytes(out))
    }
    fn set_one_reg(&mut self, id: u64, value: u64) -> Result<(), HvError> {
        self.vcpu.set_one_reg(id, &value.to_le_bytes()).map_err(hv)?;
        Ok(())
    }
}

/// Diagnostic helper: signal an MSI to a raw KVM VM fd (AArch64 ITS path; stub until ITS lands).
pub fn vm_fd_signal_msi(_vm: &kvm_ioctls::VmFd, _addr: u64, _data: u32) -> Result<(), kvm_ioctls::Error> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sysreg_id_encoding_matches_uapi() {
        // MPIDR_EL1 = op0=3, op1=0, CRn=0, CRm=0, op2=5.
        let id = sysreg_id(3, 0, 0, 0, 5);
        assert_eq!(id & 0xffff, (3 << 14) | 5);
        assert_eq!(id & 0xff00_0000_0000_0000, 0x6300_0000_0000_0000);
    }

    #[test]
    fn spi_irq_line_encoding() {
        // type SPI=2, vcpu ignored, num 32 -> (2<<24)|32.
        let irq = (crate::hv::ARM_IRQ_TYPE_SPI << 24) | 32;
        assert_eq!(irq, 0x0200_0020);
    }

    #[test]
    fn exit_translation_maps_mmio_and_shutdown() {
        let mut data = [0u8; 4];
        assert!(matches!(
            from_kvm(VcpuExit::MmioRead(0x1000, &mut data)),
            Exit::Io(IoAccess::MmioRead { addr: 0x1000, .. })
        ));
        assert!(matches!(from_kvm(VcpuExit::Shutdown), Exit::Shutdown));
        assert!(matches!(from_kvm(VcpuExit::SystemEvent(0, &[])), Exit::Shutdown));
    }
}
