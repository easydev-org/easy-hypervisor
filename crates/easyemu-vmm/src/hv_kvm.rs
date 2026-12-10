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
