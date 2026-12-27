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

use crate::hv::{Exit, HvError, Hypervisor, IoAccess, IoEventAddr, MemorySlot, OwnedExit, Vcpu, Vm};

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

#[cfg(all(target_arch = "x86_64", unix))]
#[path = "hv_kvm/x86.rs"]
mod x86;

#[cfg(all(target_arch = "x86_64", unix))]
pub use x86::{KvmHv, KvmVm, KvmVcpu, KvmVcpuHandle, vm_fd_signal_msi};

#[cfg(all(target_arch = "aarch64", unix))]
pub use crate::arch::aarch64::kvm::{
    ArmKvmHv as KvmHv, ArmKvmVm as KvmVm, ArmKvmVcpu as KvmVcpu,
    ArmKvmVcpuHandle as KvmVcpuHandle, vm_fd_signal_msi,
};
