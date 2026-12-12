//! KVM implementation of the [`crate::hv`] traits.
//!
//! This file is the ONLY place that maps `kvm_ioctls` types into the hypervisor-neutral [`Exit`]. A
//! future backend (mshv / whpx / bare VMX / an easyos `SYS_VCPU_*` capability backend) adds a sibling
//! file that produces the same [`Exit`] values; the run loop, `CpuIo`, and the device model never see
//! `kvm_ioctls` directly through this seam.

use kvm_ioctls::VcpuExit;

use crate::hv::{Exit, IoAccess};

/// Map a raw KVM exit to the neutral [`Exit`]. Borrowed slices in the KVM exit are re-borrowed with the
/// same lifetime, so the neutral Exit is valid exactly as long as the KVM one.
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

// ============================================================================================
// KVM as one concrete backend of the hv traits
// ============================================================================================
//
// This is what "KVM is just one backend" means in code: `KvmHv`/`KvmVm`/`KvmVcpu` implement the
// neutral `crate::hv::{Hypervisor, Vm, Vcpu}` traits. A second VMX backend (mshv/whpx/bare-VMX/easyos)
// implements the SAME traits in a sibling file; the run loop and device model are already written
// against the traits, so nothing else changes. This wrapper is intentionally thin: it owns a
// `kvm_ioctls::VmFd` (the existing device setup continues to hold the rich KVM objects), and exists to
// *prove the seam* and to be the drop-in point when the neutral traits are adopted incrementally.

use crate::hv::{HvError, Hypervisor, Vcpu, Vm};
use kvm_ioctls::{VmFd, VcpuFd};

/// A KVM backend conforming to the neutral [`Hypervisor`] trait.
pub struct KvmHv {
    kvm: kvm_ioctls::Kvm,
}

impl KvmHv {
    /// Open `/dev/kvm`.
    pub fn open() -> Result<Self, HvError> {
        kvm_ioctls::Kvm::new()
            .map(|kvm| KvmHv { kvm })
            .map_err(|e| match e.errno() {
                libc::ENOENT | libc::ENODEV => {
                    HvError::Unavailable(format!("/dev/kvm unavailable: {e}"))
                }
                _ => HvError::Backend(format!("open /dev/kvm: {e}")),
            })
    }
}

impl Hypervisor for KvmHv {
    type Vm = KvmVm;

    fn name(&self) -> &'static str {
        "kvm"
    }

    fn create_vm(&self, _mem_bytes: u64) -> Result<KvmVm, HvError> {
        self.kvm
            .create_vm()
            .map(|vm| KvmVm { vm })
            .map_err(|e| HvError::Backend(format!("KVM_CREATE_VM: {e}")))
    }
}

/// A KVM VM conforming to [`Vm`].
pub struct KvmVm {
    vm: VmFd,
}

impl KvmVm {
    /// Borrow the underlying KVM VM fd (for the existing device-setup path that needs it).
    pub fn vm_fd(&self) -> &VmFd {
        &self.vm
    }
}

impl Vm for KvmVm {
    type Vcpu = KvmVcpu;

    fn create_vcpu(&self, id: u32) -> Result<KvmVcpu, HvError> {
        self.vm
            .create_vcpu(id as u64)
            .map(|vcpu| KvmVcpu { vcpu })
            .map_err(|e| HvError::Backend(format!("KVM_CREATE_VCPU: {e}")))
    }
}

/// A KVM vCPU conforming to [`Vcpu`].
pub struct KvmVcpu {
    vcpu: VcpuFd,
}

impl KvmVcpu {
    /// Wrap an existing KVM vCPU fd (used to run an already-configured AP through the generic loop).
    pub fn from_vcpu_fd(vcpu: VcpuFd) -> Self {
        KvmVcpu { vcpu }
    }
    /// Borrow the underlying KVM vCPU fd.
    pub fn vcpu_fd(&self) -> &VcpuFd {
        &self.vcpu
    }
    /// Mutable borrow, for setup (regs/sregs/cpuid) by the existing path.
    pub fn vcpu_fd_mut(&mut self) -> &mut VcpuFd {
        &mut self.vcpu
    }
}

impl Vcpu for KvmVcpu {
    fn run(&mut self) -> Result<crate::hv::Exit<'_>, HvError> {
        match self.vcpu.run() {
            Ok(ex) => Ok(from_kvm(ex)),
            Err(e) if e.errno() == libc::EINTR => Err(HvError::Interrupted),
            Err(e) if e.errno() == libc::EAGAIN => Err(HvError::NotReady),
            Err(e) => Err(HvError::Backend(format!("KVM_RUN: {e}"))),
        }
    }

    fn run_owned(&mut self) -> Result<crate::hv::OwnedExit, HvError> {
        use crate::hv::OwnedExit;
        // Run, copy the exit out (data borrowed from kvm_run's mmap), release the borrow, return owned.
        let owned = match self.vcpu.run() {
            Ok(kvm_ioctls::VcpuExit::IoIn(port, data)) => {
                OwnedExit::PioIn { port, data: data.to_vec() }
            }
            Ok(kvm_ioctls::VcpuExit::IoOut(port, data)) => {
                OwnedExit::PioOut { port, data: data.to_vec() }
            }
            Ok(kvm_ioctls::VcpuExit::MmioRead(addr, data)) => {
                OwnedExit::MmioRead { addr, data: data.to_vec() }
            }
            Ok(kvm_ioctls::VcpuExit::MmioWrite(addr, data)) => {
                OwnedExit::MmioWrite { addr, data: data.to_vec() }
            }
            Ok(kvm_ioctls::VcpuExit::Hlt) => OwnedExit::Hlt,
            Ok(kvm_ioctls::VcpuExit::Shutdown) => OwnedExit::Shutdown,
            Ok(kvm_ioctls::VcpuExit::X86Wrmsr(w)) => {
                OwnedExit::MsrWrite { index: w.index, data: w.data }
            }
            Ok(kvm_ioctls::VcpuExit::X86Rdmsr(r)) => {
                OwnedExit::MsrRead { index: r.index, error: *r.error as u32 }
            }
            Ok(kvm_ioctls::VcpuExit::IrqWindowOpen)
            | Ok(kvm_ioctls::VcpuExit::Intr)
            | Ok(kvm_ioctls::VcpuExit::Debug(_)) => OwnedExit::Yield,
            Ok(kvm_ioctls::VcpuExit::InternalError) => OwnedExit::InternalError,
            Ok(_) => OwnedExit::Other(255),
            Err(e) if e.errno() == libc::EINTR => return Err(HvError::Interrupted),
            Err(e) if e.errno() == libc::EAGAIN => return Err(HvError::NotReady),
            Err(e) => return Err(HvError::Backend(format!("KVM_RUN: {e}"))),
        };
        Ok(owned)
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

    fn debug_snapshot(&self) -> Option<crate::hv::VcpuDebug> {
        let r = self.vcpu.get_regs().ok()?;
        let sr = self.vcpu.get_sregs().ok()?;
        Some(crate::hv::VcpuDebug {
            rip: r.rip,
            rsp: r.rsp,
            cr3: sr.cr3,
            rflags: r.rflags,
        })
    }
}

/// KVM implements the vCPU setup seam by forwarding the architectural-state structs 1:1 to the
/// corresponding `KVM_SET_*` ioctls — no translation needed, which is why KVM stays the reference.
impl crate::hv::VcpuSetup for VcpuFd {
    fn get_regs(&mut self) -> Result<crate::hv_regs::Regs, crate::hv::HvError> {
        let k = VcpuFd::get_regs(self)
            .map_err(|e| crate::hv::HvError::Backend(format!("get_regs: {e}")))?;
        Ok((&k).into())
    }
    fn set_regs(&mut self, regs: &crate::hv_regs::Regs) -> Result<(), crate::hv::HvError> {
        let k: kvm_bindings::kvm_regs = regs.into();
        VcpuFd::set_regs(self, &k).map_err(|e| crate::hv::HvError::Backend(format!("set_regs: {e}")))
    }
    fn get_sregs(&mut self) -> Result<crate::hv_regs::Sregs, crate::hv::HvError> {
        let k = VcpuFd::get_sregs(self)
            .map_err(|e| crate::hv::HvError::Backend(format!("get_sregs: {e}")))?;
        Ok((&k).into())
    }
    fn set_sregs(&mut self, sregs: &crate::hv_regs::Sregs) -> Result<(), crate::hv::HvError> {
        let k: kvm_bindings::kvm_sregs = sregs.into();
        VcpuFd::set_sregs(self, &k)
            .map_err(|e| crate::hv::HvError::Backend(format!("set_sregs: {e}")))
    }
    fn set_msrs(&mut self, msrs: &crate::hv_regs::Msrs) -> Result<(), crate::hv::HvError> {
        let k = crate::hv_regs::msrs_to_kvm(msrs)
            .ok_or_else(|| crate::hv::HvError::Backend("set_msrs: alloc".into()))?;
        VcpuFd::set_msrs(self, &k)
            .map(|_| ())
            .map_err(|e| crate::hv::HvError::Backend(format!("set_msrs: {e}")))
    }
    fn set_fpu(&mut self, fpu: &crate::hv_regs::Fpu) -> Result<(), crate::hv::HvError> {
        let k: kvm_bindings::kvm_fpu = fpu.into();
        VcpuFd::set_fpu(self, &k).map_err(|e| crate::hv::HvError::Backend(format!("set_fpu: {e}")))
    }
    fn set_lapic(&mut self, lapic: &crate::hv_regs::LapicState) -> Result<(), crate::hv::HvError> {
        let k: kvm_bindings::kvm_lapic_state = lapic.into();
        VcpuFd::set_lapic(self, &k)
            .map_err(|e| crate::hv::HvError::Backend(format!("set_lapic: {e}")))
    }
}
