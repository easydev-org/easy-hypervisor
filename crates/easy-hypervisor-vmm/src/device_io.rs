//! The `Devices::handle_exit` MMIO/PIO dispatcher, split out of lib.rs.

#![allow(unused_imports)]
use crate::*;
#[cfg(target_arch = "x86_64")]
use crate::mmio_device::MmioDevice;

impl Devices {
    /// Service one vCPU exit against the devices. Called with `&mut self` (the shared machine) from
    /// the vCPU thread that took the exit — the Firecracker/Cloud Hypervisor model: every vCPU thread
    /// services its OWN MMIO/PIO exits against the same devices, no forwarding to another thread.
    pub(crate) fn handle_exit(&mut self, ex: crate::hv::Exit<'_>, ctx: &DevCtx) -> ExitAction {
        use crate::hv::{Exit as HvExit, IoAccess};
        match ex {
            HvExit::Io(IoAccess::PioOut { port: addr, data }) => {
                #[cfg(target_arch = "x86_64")]
                {
                    return self.handle_x86_pio_out(addr, data, ctx);
                }
                #[cfg(not(target_arch = "x86_64"))]
                {
                    let _ = (addr, data, ctx);
                    return ExitAction::Continue;
                }
            }
            HvExit::Io(IoAccess::PioIn { port: addr, data }) => {
                #[cfg(target_arch = "x86_64")]
                {
                    return self.handle_x86_pio_in(addr, data, ctx);
                }
                #[cfg(not(target_arch = "x86_64"))]
                {
                    let _ = (addr, ctx);
                    for b in data.iter_mut() { *b = 0xff; }
                    return ExitAction::Continue;
                }
            }
            HvExit::Io(IoAccess::MmioRead { addr, data }) => {
                // AArch64 PL011 UART at 0x0900_0000 (virt machine); runtime-checked so an
                // x86_64 host can also run an arm64 guest with TCG.
                if let Some(u) = self.arm_uart.as_mut() {
                    if u.owns(addr) {
                        u.read(addr, data);
                        return ExitAction::Continue;
                    }
                }
                // virtio-mmio transports (arch-neutral: bases are registered per machine).
                if let Some((off, d)) = crate::virtio_dev::resolve(&mut self.virtio, addr) {
                    d.read(off, data);
                    return ExitAction::Continue;
                }
                // AArch64 virt PCIe host bridge (ECAM + device BARs), runtime-checked so an
                // x86_64 host running an arm64 guest dispatches the same path.
                if let Some(a) = self.handle_arm_pcie_read(addr, data, ctx) {
                    return a;
                }
                // x86_64 PC firmware/PCI/fixed-MMIO devices (pflash, ECAM, ROM, BARs, HPET/IOAPIC/
                // GED/TPM). AArch64 has none of these; its MMIO is virtio-mmio + PL011/GIC.
                #[cfg(target_arch = "x86_64")]
                if self.x86.is_some() {
                    if let Some(a) = self.handle_x86_mmio_read(addr, data, ctx) {
                        return a;
                    }
                }
                #[cfg(not(target_arch = "x86_64"))]
                let _ = ctx;
                for b in data.iter_mut() { *b = 0xff; }
            }
            HvExit::Io(IoAccess::MmioWrite { addr, data }) => {
                if let Some(u) = self.arm_uart.as_mut() {
                    if u.owns(addr) {
                        u.write(addr, data);
                        return ExitAction::Continue;
                    }
                }
                // virtio-mmio transports (arch-neutral: bases are registered per machine).
                if let Some((off, d)) = crate::virtio_dev::resolve(&mut self.virtio, addr) {
                    d.write(off, data, &ctx.memory);
                    return ExitAction::Continue;
                }
                if let Some(a) = self.handle_arm_pcie_write(addr, data, ctx) {
                    return a;
                }
                #[cfg(target_arch = "x86_64")]
                if self.x86.is_some() {
                    if let Some(a) = self.handle_x86_mmio_write(addr, data, ctx) {
                        return a;
                    }
                }
                #[cfg(not(target_arch = "x86_64"))]
                let _ = ctx;
            }
            HvExit::Shutdown => {
                // Report the last sampled vCPU state at the triple fault. The sampler in
                // machine_run's before_run hook refreshes SAMPLE_RIP/SAMPLE_CR3 every iteration, so
                // this is the closest state to the fault that is reachable from here (the device
                // dispatch has no vCPU handle, and KVM has already reset RIP by the time this
                // exit is delivered).
                let rip = ctx.ctl.sample_rip.load(std::sync::atomic::Ordering::Relaxed);
                let cr3 = ctx.ctl.sample_cr3.load(std::sync::atomic::Ordering::Relaxed);
                tracing::warn!(last_sample_rip = format!("{:#x}", rip), last_sample_cr3 = format!("{:#x}", cr3), "guest shutdown (triple fault)");
                return ExitAction::Stop;
            }
            HvExit::Hlt => {
                // KVM normally blocks a HLT-ed vCPU in-kernel (kvm_vcpu_block) and wakes it on the next
                // interrupt; a userspace HLT exit is the rare case where it returned instead. Cloud
                // Hypervisor treats this as "KVM should handle it" and does NOT stop the guest. We must
                // NOT stop either: re-enter KVM_RUN so the interrupt (timer/IPI) that is due can be
                // delivered and the guest resumes. Stopping here froze any guest that HLT-ed at "clk:".
                tracing::debug!("guest HLT exit; re-entering KVM_RUN");
            }
            HvExit::Yield => {
                // Halted / interrupt-window / spurious wake: nothing to do, re-enter.
                tracing::debug!("neutral yield exit");
            }
            // MSR accesses and backend-internal errors are handled by the backend-specific run loop,
            // not the device model, so they never reach here in the KVM path; treat defensively.
            HvExit::MsrWrite { .. } | HvExit::MsrRead { .. }
            | HvExit::InternalError(_) | HvExit::Other(_) => {
                tracing::debug!("neutral non-I/O exit; nothing for devices to do");
            }
        }
        ExitAction::Continue
    }
}
