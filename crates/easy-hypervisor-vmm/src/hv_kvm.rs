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
            .map(|vcpu| KvmVcpu {
                vcpu,
                is_bsp: id == 0,
                reset_gen_seen: crate::control::active().reset_gen.load(std::sync::atomic::Ordering::SeqCst),
                ctl: crate::control::active(),
                mperf_fix: crate::control::MPERF_FIX.load(std::sync::atomic::Ordering::Relaxed),
            })
            .map_err(|e| HvError::Backend(format!("KVM_CREATE_VCPU: {e}")))
    }
}

/// A KVM vCPU conforming to [`Vcpu`].
pub struct KvmVcpu {
    vcpu: VcpuFd,
    /// True for the boot CPU (vCPU 0). Only the BSP jumps to the firmware reset vector on a
    /// guest-requested warm reset (0xCF9); APs are parked in KVM_MP_STATE_UNINITIALIZED instead and
    /// wait for the BSP's INIT/SIPI, exactly as qemu's machine reset does.
    is_bsp: bool,
    /// Last RESET_GEN this vCPU has acted on (AP warm-reset bookkeeping).
    reset_gen_seen: u64,
    /// Per-VM control context (reset generation / device-reset flag).
    ctl: std::sync::Arc<crate::control::VmContext>,
    /// Answer forwarded IA32_MPERF/APERF (0xE7/0xE8) RDMSR with a monotonic value (macOS XNU
    /// derives the CPU/TSC frequency from them), and accept/ignore the matching WRMSR.
    mperf_fix: bool,
}

impl KvmVcpu {
    /// Wrap an existing KVM vCPU fd (used to run an already-configured AP through the generic loop).
    pub fn from_vcpu_fd(vcpu: VcpuFd, ctl: std::sync::Arc<crate::control::VmContext>) -> Self {
        let reset_gen_seen = ctl.reset_gen.load(std::sync::atomic::Ordering::SeqCst);
        KvmVcpu {
            vcpu,
            is_bsp: true,
            reset_gen_seen,
            ctl,
            mperf_fix: crate::control::MPERF_FIX.load(std::sync::atomic::Ordering::Relaxed),
        }
    }
    /// Wrap an AP vCPU fd (not the BSP: never jumps to the reset vector; parks on warm reset).
    pub fn from_ap_vcpu_fd(vcpu: VcpuFd, ctl: std::sync::Arc<crate::control::VmContext>) -> Self {
        let reset_gen_seen = ctl.reset_gen.load(std::sync::atomic::Ordering::SeqCst);
        KvmVcpu {
            vcpu,
            is_bsp: false,
            reset_gen_seen,
            ctl,
            mperf_fix: crate::control::MPERF_FIX.load(std::sync::atomic::Ordering::Relaxed),
        }
    }
    /// Enable the IA32_MPERF/APERF RDMSR fix-up (macOS). Disabled by default.
    pub fn set_mperf_fix(&mut self, on: bool) {
        self.mperf_fix = on;
    }
    /// Borrow the underlying KVM vCPU fd.
    pub fn vcpu_fd(&self) -> &VcpuFd {
        &self.vcpu
    }
    /// Mutable borrow, for setup (regs/sregs/cpuid) by the existing path.
    pub fn vcpu_fd_mut(&mut self) -> &mut VcpuFd {
        &mut self.vcpu
    }

    /// Reset this vCPU to the x86 power-on/reset state and jump to the firmware reset vector
    /// (CS:base 0xFFFF0000, EIP 0xFFF0 => linear 0xFFFFFFF0). Operates on an already-running vCPU
    /// for a warm reboot (guest wrote 0xCF9). Mirrors the firmware reset setup.
    fn reset_to_vector(&mut self) -> Result<(), kvm_ioctls::Error> {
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
        s.gdt.base = 0;
        s.gdt.limit = 0;
        s.idt.base = 0;
        s.idt.limit = 0xFFFF;
        self.vcpu.set_sregs(&s)?;
        let mut r = self.vcpu.get_regs()?;
        r.rip = 0xFFF0;
        r.rflags = 0x2;
        self.vcpu.set_regs(&r)?;
        // (device-model reset happens on the guest's 0xCF9 write itself, see device_io.rs)
        if self.is_bsp {
            let mp = kvm_bindings::kvm_mp_state {
                mp_state: kvm_bindings::KVM_MP_STATE_RUNNABLE,
            };
            let _ = self.vcpu.set_mp_state(mp);
        }
        Ok(())
    }

    /// Perform a guest-requested warm reset (0xCF9) if one is pending. Called at the top of run()
    /// so we hold `&mut self.vcpu` with no borrow conflict.
    fn maybe_warm_reset(&mut self) {
        if self.is_bsp {
            if !self.ctl.take_reset() {
                return;
            }
            match self.reset_to_vector() {
                Ok(()) => tracing::info!("system reset: vCPU -> firmware reset vector (0xFFFFFFF0)"),
                Err(e) => tracing::warn!(err = %e, "warm reset failed"),
            }
            // Signal the BSP loop that a guest reset occurred, so it resets the device model too.
            self.ctl.device_reset_pending
                .store(true, std::sync::atomic::Ordering::SeqCst);
            self.reset_gen_seen = self.ctl.reset_gen.load(std::sync::atomic::Ordering::SeqCst);
            return;
        }
        // AP: on a new warm-reset generation, drop out of the old kernel and enter the KVM
        // "uninitialized" MP state. KVM_RUN then blocks until the BSP's INIT/SIPI brings this AP
        // back up; without this the AP kept executing the pre-reset kernel concurrently with the
        // re-booted firmware (the AMD CI failure: stale kernel activity interleaved with OVMF).
        let gen = self.ctl.reset_gen.load(std::sync::atomic::Ordering::SeqCst);
        if gen != self.reset_gen_seen {
            self.reset_gen_seen = gen;
            // Also reset architectural state so nothing stale leaks into the new boot before the
            // BSP's INIT arrives.
            let _ = self.reset_to_vector();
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

impl Vcpu for KvmVcpu {
    fn run(&mut self) -> Result<crate::hv::Exit<'_>, HvError> {
        self.maybe_warm_reset();
        match self.vcpu.run() {
            Ok(ex) => Ok(from_kvm(ex)),
            Err(e) if e.errno() == libc::EINTR => Err(HvError::Interrupted),
            Err(e) if e.errno() == libc::EAGAIN => Err(HvError::NotReady),
            Err(e) => Err(HvError::Backend(format!("KVM_RUN: {e}"))),
        }
    }

    fn run_owned(&mut self) -> Result<crate::hv::OwnedExit, HvError> {
        use crate::hv::OwnedExit;
        self.maybe_warm_reset();
        loop {
            match self.vcpu.run() {
                Ok(kvm_ioctls::VcpuExit::X86Rdmsr(e)) if self.mperf_fix => {
                    let val: u64 = match e.index { 0xe7 | 0xe8 => mperf_value(), _ => 0 };
                    let kr = self.vcpu.get_kvm_run();
                    // SAFETY: exit_reason is KVM_EXIT_X86_RDMSR; write only .msr.data.
                    unsafe { kr.__bindgen_anon_1.msr.data = val; }
                    continue;
                }
                Ok(kvm_ioctls::VcpuExit::X86Wrmsr(_)) if self.mperf_fix => continue,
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

    fn debug_snapshot(&self) -> Option<crate::hv::VcpuDebug> {
        let r = self.vcpu.get_regs().ok()?;
        let sr = self.vcpu.get_sregs().ok()?;
        Some(crate::hv::VcpuDebug {
            rip: r.rip,
            rsp: r.rsp,
            cr3: sr.cr3,
            rflags: r.rflags,
            cr2: sr.cr2,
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
