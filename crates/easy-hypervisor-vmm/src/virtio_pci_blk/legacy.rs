//! Legacy virtio-0.9.5 I/O-window transport for virtio-blk (the transitional device's BAR0).
//!
//! Kept in its own module so the device file stays under the 1000-line budget. These are the exact
//! register semantics a legacy-only driver (e.g. DragonFly's virtio_pci) needs: feature toggles,
//! guest-page-frame queues, queue-select/notify, status, ISR, and the legacy MSI-X vector registers
//! at 0x14/0x16 that follow the config region when MSI-X is enabled.

use super::{Queue, VirtioPciBlk, QUEUE_MAX};
use crate::hv::GuestMem;
use crate::virtio_pci_common as pc;

impl VirtioPciBlk {
pub(crate) fn legacy_read_impl(&mut self, offset: u64, data: &mut [u8]) {
    let mut img = [0u8; 0x64]; // legacy register + blk config image (config from 0x14)
    match offset {
        0x00..=0x03 => {
            // Device features (low 32 bits). virtio-blk's entire feature set (SEG_MAX, GEOMETRY,
            // BLK_SIZE, FLUSH, TOPOLOGY, DISCARD, CONFIG_WCE, and mirrored INDIRECT_DESC) lives in the
            // low 32 bits, so we return them unconditionally rather than toggling low/high per read:
            // a driver that reads 0x00 more than once (e.g. NetBSD's generic probe) would otherwise
            // take the second read as the HIGH half (always 0) and negotiate no features at all.
            let v = (self.legacy_device_features() & 0xffff_ffff) as u32;
            img[0..4].copy_from_slice(&v.to_le_bytes());
        }
        0x04..=0x07 => {
            // Guest features readback (low/high).
            let v = if self.legacy_guestfeat_write == 0 {
                (self.legacy_guest_features & 0xffff_ffff) as u32
            } else {
                (self.legacy_guest_features >> 32) as u32
            };
            img[4..8].copy_from_slice(&v.to_le_bytes());
        }
        0x08..=0x0b => img[8..12].copy_from_slice(&self.legacy_pfn.to_le_bytes()),
        0x0c..=0x0d => img[12..14].copy_from_slice(&QUEUE_MAX.to_le_bytes()),
        0x0e..=0x0f => img[14..16].copy_from_slice(&self.legacy_queue_select.to_le_bytes()),
        0x10..=0x11 => { /* notify: read 0 */ }
        0x12 => img[0x12] = self.device_status,
        0x13 => {
            img[0x13] = self.legacy_isr;
            self.legacy_isr = 0; // read clears ISR
            self.legacy_irq = false; // reading ISR deasserts the level INTx line
        }
        0x14..=0x63 => {
            // Config starts at 0x14 (no MSI-X) or 0x18 (MSI-X, after the two vector-select regs).
            let cfg_off: u64 = if self.msix.enable { 0x18 } else { 0x14 };
            if self.msix.enable {
                if offset == 0x14 {
                    img[0x14..0x16].copy_from_slice(&self.legacy_cfg_vector.to_le_bytes());
                } else if offset == 0x16 {
                    img[0x16..0x18]
                        .copy_from_slice(&self.legacy_queue_vector.to_le_bytes());
                }
            }
            if offset >= cfg_off {
                let cfg = self.device_config_bytes();
                let i = (offset - cfg_off) as usize;
                for k in 0..data.len() {
                    if let Some(dst) = img.get_mut(offset as usize + k) {
                        *dst = cfg.get(i + k).copied().unwrap_or(0);
                    }
                }
            }
        }
        _ => {}
    }
    let o = offset as usize;
    for (k, b) in data.iter_mut().enumerate() {
        *b = img.get(o + k).copied().unwrap_or(0);
    }
}

pub(crate) fn legacy_write_impl<M: GuestMem>(&mut self, offset: u64, data: &[u8], mem: &M) {
    let v32 = || pc::u32_at(data);
    match offset {
        0x04..=0x07 => {
            if self.legacy_guestfeat_write == 0 {
                self.legacy_guest_features =
                    (self.legacy_guest_features & !0xffff_ffff) | v32() as u64;
            } else {
                self.legacy_guest_features =
                    (self.legacy_guest_features & 0xffff_ffff) | ((v32() as u64) << 32);
            }
            self.legacy_guestfeat_write ^= 1;
        }
        0x08..=0x0b => {
            self.legacy_pfn = v32();
            // 0.9.5 layout: desc at pfn<<12; used ring page-aligned after the avail ring.
            let qsz = QUEUE_MAX as u64;
            let desc = (self.legacy_pfn as u64) << 12;
            let avail = desc + 16 * qsz;
            let used = (avail + 4 + 2 * qsz + 4095) & !4095u64;
            let q = &mut self.queues[0];
            q.num = QUEUE_MAX;
            q.desc = desc;
            q.avail = avail;
            q.used = used;
        }
        0x0e..=0x0f => self.legacy_queue_select = pc::u16_at(data),
        0x10..=0x11 => {
            // Queue notify: service the legacy queue (only queue 0 exists).
            self.queues[0].ready = true;
            self.process(mem);
            if self.legacy_mode {
                // Legacy INTx: a completed request sets the ISR used bit and asserts INTA. The
                // run loop's irq_actions()/drive_irq_lines delivers it; reading ISR deasserts it.
                self.legacy_isr |= 1;
                self.legacy_irq = true;
            } else {
                self.raise_queue_msix();
            }
        }
        0x14..=0x15 if self.msix.enable => {
            self.legacy_cfg_vector = pc::u16_at(data); // legacy MSI-X config-change vector
        }
        0x16..=0x17 if self.msix.enable => {
            // Legacy MSI-X queue vector selector -> the vector the queue raises on completion.
            self.legacy_queue_vector = pc::u16_at(data);
            if let Some(slot) = self.msix.queue_vectors.get_mut(0) { *slot = self.legacy_queue_vector; }
        }
        0x12 => {
            if !data.is_empty() {
                self.device_status = data[0];
                if self.device_status == 0 {
                    self.legacy_pfn = 0;
                    self.queues[0] = Queue {
                        notify_off: 0,
                        ..Default::default()
                    };
                }
            }
        }
        _ => {}
    }
}

}
