//! AArch64 `virt` PCIe host bridge: ECAM config space + MMIO BAR routing + the MSI frame, shared
//! with the generic [`crate::pci::PciBridge`] device model.
//!
//! qemu's `virt` machine exposes a `pci-host-ecam-generic` host bridge: ECAM at 0x40_1000_0000
//! (256 MiB = 256 buses), a 32-bit MMIO window at 0x1000_0000..0x3eff_ffff and a 64-bit MMIO window
//! at 0x80_0000_0000..0xff_ffff_ffff (see [`super::boot::VIRT_PCIE_ECAM_BASE`] etc.). Devices are
//! registered on `Devices::pci` (`PciBridge`) exactly like on x86; only the MMIO decode differs
//! (ECAM instead of 0xCF8/0xCFC). Interrupts: MSI via the GICv2m MSI frame at 0x0802_0000
//! (`setspi-ns` register) or legacy INTx routed through the DSDT PCI0._PRT to a GIC SPI.

use crate::arch::aarch64::boot::{
    VIRT_PCIE_ECAM_BASE, VIRT_PCIE_ECAM_SIZE,
};
use crate::pci::PciBridge;
use crate::ExitAction;

/// Size of ECAM per bus (1 MiB) — matches qemu's virt host bridge.
pub const ECAM_BUS_SHIFT: u32 = 20;
pub const ECAM_DEV_SHIFT: u32 = 15;
pub const ECAM_FN_SHIFT: u32 = 12;

/// PCIe configuration space access via ECAM: `ecam_off` is the byte offset from the ECAM base.
fn ecam_read(br: &mut PciBridge, ecam_off: u64, data: &mut [u8]) {
    let bus = ((ecam_off >> ECAM_BUS_SHIFT) & 0xff) as u8;
    let dev = ((ecam_off >> ECAM_DEV_SHIFT) & 0x1f) as u8;
    let func = ((ecam_off >> ECAM_FN_SHIFT) & 0x7) as u8;
    let reg_full = (ecam_off & 0xfff) as usize;
    let v = if reg_full >= 256 {
        0
    } else {
        br.read_config(bus, dev, func, reg_full as u8, data.len())
    };
    for (i, b) in data.iter_mut().enumerate() {
        *b = (v >> (8 * i)) as u8;
    }
}

fn ecam_write(br: &mut PciBridge, ecam_off: u64, data: &[u8]) {
    let bus = ((ecam_off >> ECAM_BUS_SHIFT) & 0xff) as u8;
    let dev = ((ecam_off >> ECAM_DEV_SHIFT) & 0x1f) as u8;
    let func = ((ecam_off >> ECAM_FN_SHIFT) & 0x7) as u8;
    let reg = (ecam_off & 0xfff) as u8;
    let mut v = [0u8; 4];
    for (i, b) in data.iter().take(4).enumerate() {
        v[i] = *b;
    }
    if (reg as usize) >= 0x40 {
        // Capability bytes at 0x40.. are delivered to the device's config_write.
        for (i, &b) in data.iter().take(4).enumerate() {
            let off = reg.wrapping_add(i as u8);
            let _ = off;
            let _ = b;
        }
    }
    br.write_config(bus, dev, func, reg, data.len(), u32::from_le_bytes(v));
}

impl crate::Devices {
    /// Route an AArch64 MMIO read to the PCIe host bridge (ECAM or a device BAR). Returns None if
    /// the address belongs to no PCIe window (caller falls through to other devices).
    pub(crate) fn handle_arm_pcie_read(
        &mut self,
        addr: u64,
        data: &mut [u8],
        ctx: &crate::DevCtx,
    ) -> Option<ExitAction> {
        let Some(br) = self.pci.as_mut() else { return None };
        // ECAM window (the MCFG/CBA advertises it; Linux also probes 0x40_1000_0000).
        if addr >= VIRT_PCIE_ECAM_BASE && addr < VIRT_PCIE_ECAM_BASE + VIRT_PCIE_ECAM_SIZE {
            ecam_read(br, addr - VIRT_PCIE_ECAM_BASE, data);
            return Some(ExitAction::Continue);
        }
        // Device MMIO BAR.
        if let Some((si, bar, off)) = br.find_mmio(addr) {
            br.slots[si].dev_obj.mmio_read(bar, off, data);
            let _ = ctx;
            return Some(ExitAction::Continue);
        }
        None
    }

    /// Route an AArch64 MMIO write to the PCIe host bridge (ECAM or a device BAR).
    pub(crate) fn handle_arm_pcie_write(
        &mut self,
        addr: u64,
        data: &[u8],
        ctx: &crate::DevCtx,
    ) -> Option<ExitAction> {
        let Some(br) = self.pci.as_mut() else { return None };
        if addr >= VIRT_PCIE_ECAM_BASE && addr < VIRT_PCIE_ECAM_BASE + VIRT_PCIE_ECAM_SIZE {
            ecam_write(br, addr - VIRT_PCIE_ECAM_BASE, data);
            return Some(ExitAction::Continue);
        }
        if let Some((si, bar, off)) = br.find_mmio(addr) {
            let view = crate::Devices::pci_slot_dma_view(br, si, &ctx.memory);
            br.slots[si].dev_obj.mmio_write_dma(bar, off, data, &view);
            // A BAR write may complete a command and raise an MSI/X.
            let _ = (br, ctx);
            self.drain_pci_msi(ctx);
            return Some(ExitAction::Continue);
        }
        None
    }
}
