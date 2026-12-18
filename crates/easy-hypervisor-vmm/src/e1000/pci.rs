//! `PciDevice` implementation for the E1000 / e1000e NIC (PCI identity, BARs, interrupt delivery,
//! capability space). Split out of `mod.rs` to keep each file under the 1000-line budget.
//!
//! Two shapes share the register/ring/DHCP core:
//!  * e1000  (82540EM): classic PCI, level INTx, MSI optional. id 0x100e / rev 0x03, subsystem 1af4:1100.
//!  * e1000e (82574L):  PCIe endpoint, MSI-X (5 vectors). id 0x10d3 / rev 0x00. Used for Solaris, whose
//!    e1000g binds 10d3 and drives MSI-X; this is the "MSI-X-only" path (no INTx pin asserted).

use super::*;
use crate::e1000::e1000_e as e;

impl PciDeviceInfo for E1000 {
    fn set_irq_policy(&mut self, policy: crate::pci::IrqPolicy) {
        self.irq = policy;
        if !self.irq.allow_msi {
            self.msi_enable = false;
            self.msi_addr = 0;
            self.pending_msi = None;
        }
        if !self.irq.allow_intx {
            self.intx_asserted = false;
        }
    }
    fn vendor_id(&self) -> u16 {
        0x8086
    }
    fn device_id(&self) -> u16 {
        if self.e1000e {
            0x10D3 // 82574L
        } else {
            0x100E // 82540EM
        }
    }
    fn revision(&self) -> u8 {
        // e1000: 82540EM rev 0x03 (qemu + real hw; e1000g keys off it). e1000e: 82574L rev 0.
        if self.e1000e {
            0x00
        } else {
            0x03
        }
    }
    fn subsystem_id(&self) -> u16 {
        // qemu's e1000 uses subsystem 1af4:1100; the bridge synthesizes subsystem vendor = vendor, so we
        // set the subsystem device id the driver matches. e1000e (82574L) uses 8086:0000 like qemu.
        if self.e1000e {
            0x0000
        } else {
            0x1100
        }
    }
    fn class(&self) -> (u8, u8, u8) {
        (0x02, 0x00, 0x00) // network, ethernet
    }
    fn bars(&self) -> Vec<Bar> {
        if self.e1000e {
            // BAR0 MMIO, BAR1 flash, BAR2 IO, BAR3 MSI-X table+PBA (qemu e1000e layout).
            return e::bars();
        }
        // e1000: BAR0 = 32-bit memory register window (128 KiB), BAR1 = small I/O-port window.
        vec![Bar::mem(0x20000), Bar::io(0x40)]
    }
    fn interrupt_pin(&self) -> u8 {
        // e1000e delivers everything via MSI-X: NO INTx pin. e1000 uses INTA only when opted in.
        if self.e1000e || !self.irq.allow_intx {
            0
        } else {
            1
        }
    }
    fn gsi(&self) -> Option<u32> {
        // e1000e is MSI-X-only -> no legacy GSI line. e1000 keeps an INTx GSI fallback only when
        // the INTx fallback is explicitly enabled.
        if self.e1000e || !self.irq.allow_intx {
            None
        } else {
            Some(self.gsi)
        }
    }
    fn irq_actions(&mut self) -> (bool, bool) {
        if self.e1000e || !self.irq.allow_intx {
            return (false, false);
        }
        // e1000: MSI if enabled, else level INTx with an assert/deassert edge.
        if self.msi_enable {
            if self.intx_asserted {
                self.intx_asserted = false;
                return (false, true);
            }
            return (false, false);
        }
        let want = self.icr & self.ims != 0;
        if want && !self.intx_asserted {
            self.intx_asserted = true;
            return (true, false);
        }
        if !want && self.intx_asserted {
            self.intx_asserted = false;
            return (false, true);
        }
        (false, false)
    }
    fn take_pending_msi(&mut self) -> Option<(u64, u32)> {
        if self.e1000e {
            // MSI-X messages queued by raise()/process_rx/process_tx.
            if self.pending_msix.is_empty() {
                None
            } else {
                Some(self.pending_msix.remove(0))
            }
        } else if self.irq.allow_msi {
            self.pending_msi.take()
        } else {
            self.pending_msi = None;
            None
        }
    }
    fn mmio_read(&mut self, bar: u8, offset: u64, data: &mut [u8]) {
        if self.e1000e && bar == e::MSIX_BAR_INDEX {
            // MSI-X table (0..0x2000 = 5*16 bytes) then PBA (0x2000..); serve from the live table.
            if offset < e::MSIX_PBA_OFF {
                let tbl = unsafe {
                    core::slice::from_raw_parts(
                        self.msix_table.as_ptr() as *const u8,
                        e::MSIX_VEC_NUM as usize * 16,
                    )
                };
                let o = offset as usize;
                for (k, b) in data.iter_mut().enumerate() {
                    *b = tbl.get(o + k).copied().unwrap_or(0);
                }
            } else {
                for b in data.iter_mut() {
                    *b = 0; // PBA: edge vectors, no pending bits.
                }
            }
            return;
        }
        self.read_mmio(offset, data);
    }
    fn config_caps(&self) -> Option<Vec<u8>> {
        if self.e1000e {
            // PM + PCIe + MSI-X chain.
            return Some(e::caps(self.msix_enable, self.msix_fn_mask));
        }
        // e1000: PM + MSI capability (MSI only when the MSI fallback is explicitly enabled).
        let mut caps = Vec::new();
        let pm_at = 0x40u8;
        let mut pm = vec![0u8; 8];
        pm[0] = 0x01;
        pm[1] = if self.irq.allow_msi { pm_at + 8 } else { 0x00 };
        pm[2..4].copy_from_slice(&0x0003u16.to_le_bytes());
        pm[4..6].copy_from_slice(&0x0000u16.to_le_bytes());
        caps.extend_from_slice(&pm);
        if self.irq.allow_msi {
            let mut msi = vec![0u8; 10];
            msi[0] = 0x05;
            msi[1] = 0x00;
            msi[2..4].copy_from_slice(&0x0080u16.to_le_bytes());
            caps.extend_from_slice(&msi);
        }
        Some(caps)
    }
    fn config_read(&self, off: u8) -> Option<u8> {
        if self.e1000e {
            // Live MSI-X Message Control (enable bit15 / function-mask bit14); rest is static.
            let caps = e::caps(self.msix_enable, self.msix_fn_mask);
            let base = e::PM_AT as usize;
            if (off as usize) >= base && (off as usize) < base + caps.len() {
                return Some(caps[off as usize - base]);
            }
            return None;
        }
        let pm_at = 0x40u8;
        if off >= pm_at && off < pm_at + 8 {
            let mut pm = [0u8; 8];
            pm[0] = 0x01;
            pm[1] = pm_at + 8;
            pm[2..4].copy_from_slice(&0x0003u16.to_le_bytes());
            return Some(pm[(off - pm_at) as usize]);
        }
        if self.irq.allow_msi && off >= pm_at + 8 && off < pm_at + 18 {
            let mut msi = [0u8; 10];
            msi[0] = 0x05;
            msi[1] = 0x00;
            let mut mc: u16 = 0x0080;
            if self.msi_enable {
                mc |= 1 << 0;
            }
            msi[2..4].copy_from_slice(&mc.to_le_bytes());
            msi[4..8].copy_from_slice(&self.msi_addr.to_le_bytes());
            msi[8..10].copy_from_slice(&self.msi_data.to_le_bytes());
            return Some(msi[(off - (pm_at + 8)) as usize]);
        }
        None
    }
    fn config_write(&mut self, off: u8, val: u8) {
        if self.e1000e {
            // MSI-X Message Control lives at MSIX_CAP_AT+2 (low) / +3 (high). bit15 enable, bit14 mask.
            let mc_at = e::MSIX_CAP_AT;
            if off == mc_at + 2 {
                // low byte: table-size bits RO; ignore for now.
            } else if off == mc_at + 3 {
                self.msix_enable = val & 0x80 != 0;
                self.msix_fn_mask = val & 0x40 != 0;
            }
            return;
        }
        let msi_at = 0x40u8 + 8;
        if !self.irq.allow_msi {
            return;
        }
        if off == msi_at + 2 {
            self.msi_enable = val & 0x01 != 0;
        } else if (msi_at + 4..msi_at + 8).contains(&off) {
            let shift = ((off - (msi_at + 4)) as u32) * 8;
            self.msi_addr = (self.msi_addr & !(0xFF << shift)) | ((val as u32) << shift);
        } else if (msi_at + 8..msi_at + 10).contains(&off) {
            let shift = ((off - (msi_at + 8)) as u32) * 8;
            self.msi_data = (self.msi_data & !(0xFF << shift)) | (val as u16) << shift;
        }
    }
    fn poll_net(&mut self, mem: &crate::GuestMem) -> bool {
        if let Some(f) = self.forwarder.as_mut() {
            for fr in f.pump() {
                self.queue_rx(fr);
            }
        }
        let had = !self.rx_pending.is_empty();
        self.process_rx(mem);
        had
    }
}

impl PciDevice for E1000 {
    fn mmio_write(&mut self, bar: u8, offset: u64, data: &[u8], mem: &GuestMem) {
        if self.e1000e && bar == e::MSIX_BAR_INDEX {
            if offset < e::MSIX_PBA_OFF {
                let tbl = unsafe {
                    core::slice::from_raw_parts_mut(
                        self.msix_table.as_mut_ptr() as *mut u8,
                        e::MSIX_VEC_NUM as usize * 16,
                    )
                };
                let o = offset as usize;
                for (k, b) in data.iter().enumerate() {
                    if let Some(slot) = tbl.get_mut(o + k) {
                        *slot = *b;
                    }
                }
            }
            return;
        }
        self.write_mmio(offset, data, mem);
    }
}

