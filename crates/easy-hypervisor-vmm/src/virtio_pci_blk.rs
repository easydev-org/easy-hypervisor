//! A modern virtio-pci block device (virtio 1.2 chapter 4.1), reusing the block request logic.
//!
//! This is the PCI transport for the same virtio-blk the microvm exposes over mmio. Layout matches
//! qemu's virtio-pci modern device: a BAR0 memory window holding the CAP_COMMON_CFG, CAP_NOTIFY_CFG,
//! CAP_ISR_CFG and CAP_DEVICE_CFG structures, with four PCI vendor capabilities (type 1/2/3/4) in
//! config space (starting at 0x40) pointing at those offsets. The Linux `virtio_pci` driver reads the
//! caps, programs the common-cfg queue registers, and drives the queue - so this is a real PCI virtio
//! device, not a stub.

#![allow(clippy::absurd_extreme_comparisons)] // virtio-pci caps range starts at COMMON_OFF=0
use std::fs::File;
use std::os::unix::fs::FileExt;

use vm_memory::{Bytes, GuestAddress};

use crate::pci::{Bar, PciDevice};
use crate::virtio_ring;
use crate::GuestMem;

const SECTOR: u64 = 512;

// virtio-blk feature bits (same set as the mmio transport).
const BLK_F_SEG_MAX: u32 = 2;
const BLK_F_GEOMETRY: u32 = 4;
const BLK_F_BLK_SIZE: u32 = 6;
const BLK_F_FLUSH: u32 = 9;
const BLK_F_TOPOLOGY: u32 = 10;
const BLK_F_DISCARD: u32 = 13;
const BLK_F_CONFIG_WCE: u32 = 11;
const VIRTIO_F_INDIRECT_DESC: u32 = 28;

const VIRTIO_BLK_T_IN: u32 = 0;
const VIRTIO_BLK_T_OUT: u32 = 1;
const VIRTIO_BLK_T_FLUSH: u32 = 4;
const VIRTIO_BLK_T_DISCARD: u32 = 11;
const VIRTIO_BLK_T_GET_ID: u32 = 8;

const VIRTQ_DESC_F_NEXT: u16 = 1;
const VIRTQ_DESC_F_WRITE: u16 = 2;
const VIRTQ_DESC_F_INDIRECT: u16 = 4;

// BAR0 layout: TRANSITIONAL device — serves BOTH the legacy virtio-0.9.5 window (0x00..) that
// OVMF's VirtioPciDeviceDxe and illumos require (they reject modern-only ids 0x1040+), AND the
// modern virtio-1.x windows (via the config capabilities) that Linux/FreeBSD/NetBSD use.
//
//   Legacy window (virtio 0.9.5, 2.1) at BAR0 0x00:
//     0x00 Device Features (u32)   0x04 Guest Features (u32)
//     0x08 Guest Page Frame (u32)  0x0C Queue Size (u16, RO)
//     0x0E Queue Select (u16)      0x10 Queue Notify (u16)
//     0x12 Device Status (u8)      0x13 ISR (u8)
//     0x14.. legacy device-specific config (struct virtio_blk_config)
//   Modern windows (via caps): COMMON 0x1000, NOTIFY 0x2000, ISR 0x3000, DEVICE_CFG 0x4000.
// BAR0 is a legacy virtio-0.9.5 I/O BAR (OVMF's VirtioPciDevice reaches it via PciIo->Io, i.e. port
// I/O). qemu's transitional virtio does exactly this. BAR1 is a MEMORY BAR holding the modern windows;
// BAR2 is a MEMORY BAR holding the MSI-X table+PBA.
const MODERN_BAR: usize = 0; // memory (modern 1.x windows)
const COMMON_OFF: u64 = 0x0000; // struct virtio_pci_common_cfg (within MODERN_BAR)
const NOTIFY_OFF: u64 = 0x1000; // queue notify (u16 per queue)
const ISR_OFF: u64 = 0x2000; // interrupt status (u8)
const DEVICE_CFG_OFF: u64 = 0x3000; // virtio-blk config space
const MODERN_BAR_SIZE: u64 = 0x4000;

// MSI-X lives in its OWN BAR (BAR index 1), NOT embedded in the config BAR. This matches qemu's
// virtio-pci layout and Cloud Hypervisor's fix for FreeBSD, which reads the MSI-X capability's BIR
// and maps that BAR: embedding the table inside BAR0 at an arbitrary offset made older/simple
// drivers (notably FreeBSD's virtio_pci and some UEFI paths) fail to map the table. Linux/NetBSD
// follow the BIR, so a dedicated BAR is transparent to them. Table at offset 0, PBA at 0x1000 (both
// 8-byte aligned as the MSI-X cap requires).
const MSIX_TABLE_BAR_INDEX: usize = 1;
const MSIX_TABLE_BAR_OFFSET: u64 = 0x0000;
const MSIX_PBA_BAR_OFFSET: u64 = 0x1000;
const MSIX_ENTRIES: usize = 2; // vector 0 = config, vector 1 = the (single) virtqueue
const MSIX_TABLE_SIZE: u64 = 0x1000;
const MSIX_PBA_SIZE: u64 = 0x1000;
const MSIX_BAR_SIZE: u64 = MSIX_PBA_BAR_OFFSET + MSIX_PBA_SIZE;

const QUEUE_MAX: u16 = 128;

#[derive(Clone, Copy, Default)]
struct Desc {
    addr: u64,
    len: u32,
    flags: u16,
    next: u16,
}

#[derive(Clone, Copy, Default, PartialEq, Debug)]
struct MsixEntry {
    msg_addr_lo: u32,
    msg_addr_hi: u32,
    msg_data: u32,
    vector_ctl: u32,
}
impl MsixEntry {
    fn masked(&self) -> bool {
        self.vector_ctl & 1 == 1
    }
}

#[derive(Default, Clone, Copy)]
struct Queue {
    num: u16,
    ready: bool,
    desc: u64,
    avail: u64,
    used: u64,
    last_avail: u16,
    notify_off: u16,
}

pub struct VirtioPciBlk {
    disk: Box<dyn crate::disk::Disk>,
    capacity_sectors: u64,
    // common cfg state
    device_feature_select: u32,
    guest_feature_select: u32,
    driver_features: u64,
    device_status: u8,
    config_generation: u8,
    queue: Queue,
    // interrupt (MSI-X only; legacy INTx GSI is intentionally not stored/used)
    wce: bool,
    // MSI-X state (function mask lives in the capability's Message Control; per-entry mask in the
    // table's vector_ctl). This device is MSI-X ONLY: no INTx pin/line is exposed. A modern OS driver
    // picks MSI-X; the legacy INTx path is intentionally omitted.
    msix_enable: bool,
    msix_function_mask: bool,
    msix_table: [MsixEntry; MSIX_ENTRIES],
    /// Vector the guest selected for the virtqueue (queue_msix_vector). 0xffff = none.
    queue_msix_vector: u16,
    /// Pending MSI (address, data) to deliver via KVM_SIGNAL_MSI; drained by the run loop.
    pending_msi: Option<(u64, u32)>,
    // Legacy virtio-0.9.5 transport state (OVMF/illumos).
    /// Legacy Device Features read toggles: 0 => return low 32 features, 1 => high 32.
    legacy_devfeat_read: u8,
    /// Legacy Guest Features write toggles the same way.
    legacy_guestfeat_write: u8,
    legacy_guest_features: u64,
    /// Legacy queue-select register (which virtqueue the legacy window addresses).
    legacy_queue_select: u16,
    /// Legacy guest page frame number (queue physical address = pfn << 12).
    legacy_pfn: u32,
    /// Legacy ISR status byte.
    legacy_isr: u8,
    /// Legacy MSI-X config-change vector (port 0x14 when MSI-X is enabled).
    legacy_cfg_vector: u16,
    /// Legacy MSI-X queue vector (port 0x16 when MSI-X is enabled).
    legacy_queue_vector: u16,
    /// PURE LEGACY/TRANSITIONAL mode (EASYEMU_BLK_LEGACY=1): expose a legacy 0.9.5 I/O-port BAR0
    /// (device id 0x1001, revision 0, INTx) instead of the modern-only memory transport. This is what
    /// qemu presents by default and what a legacy-only driver (DragonFly's virtio_pci, which binds
    /// device ids 0x1000..0x103F with revision 0) requires. Default off so the modern path (used by
    /// FreeBSD/Linux/NetBSD/OpenBSD) is byte-for-byte unchanged.
    legacy_mode: bool,
    /// GSI the legacy INTx line asserts on (mapped via the ACPI _PRT for dev 2 pin INTA).
    gsi: u32,
    /// Legacy INTx assert pending (set when a request completes, cleared when the guest reads ISR).
    legacy_irq: bool,
    /// Whether the level INTx line is currently asserted (so we can emit a deassert edge on ack).
    legacy_irq_asserted: bool,
}

/// Legacy virtio-0.9.5 I/O-port BAR size: the register window (0x00..) plus the device config
/// (struct virtio_blk_config from 0x14). 0x80 is the next power of two above 0x64.
const LEGACY_IO_BAR_SIZE: u64 = 0x80;

impl VirtioPciBlk {
    pub fn new(disk: Box<dyn crate::disk::Disk>, gsi: u32) -> std::io::Result<Self> {
        // Capacity MUST be the guest-visible virtual size (qcow2 virtual_size), not the host file
        // length: for a qcow2 the file is the compressed container, and OVMF/the guest address the
        // virtual disk. The Disk trait hides which format backs it.
        let len = disk.len();
        let legacy_mode = std::env::var_os("EASYEMU_BLK_LEGACY").is_some();
        Ok(VirtioPciBlk {
            disk,
            capacity_sectors: len / SECTOR,
            device_feature_select: 0,
            guest_feature_select: 0,
            driver_features: 0,
            device_status: 0,
            config_generation: 0,
            queue: Queue {
                notify_off: 0,
                ..Default::default()
            },
            wce: true,
            msix_enable: false,
            msix_function_mask: false,
            msix_table: [MsixEntry::default(); MSIX_ENTRIES],
            queue_msix_vector: 0xffff,
            pending_msi: None,
            legacy_devfeat_read: 0,
            legacy_guestfeat_write: 0,
            legacy_guest_features: 0,
            legacy_queue_select: 0,
            legacy_pfn: 0,
            legacy_isr: 0,
            legacy_cfg_vector: 0xffff,
            legacy_queue_vector: 0xffff,
            legacy_mode,
            gsi,
            legacy_irq: false,
            legacy_irq_asserted: false,
        })
    }

    fn device_features(&self) -> u32 {
        match self.device_feature_select {
            0 => {
                (1u32 << BLK_F_SEG_MAX)
                    | (1u32 << BLK_F_GEOMETRY)
                    | (1u32 << BLK_F_BLK_SIZE)
                    | (1u32 << BLK_F_FLUSH)
                    | (1u32 << BLK_F_TOPOLOGY)
                    | (1u32 << VIRTIO_F_INDIRECT_DESC)
                    | (1u32 << BLK_F_DISCARD)
                    | (1u32 << BLK_F_CONFIG_WCE)
            }
            1 => 1, // VIRTIO_F_VERSION_1
            _ => 0,
        }
    }

    fn device_config_bytes(&self) -> Vec<u8> {
        // Same struct virtio_blk_config layout as the mmio transport.
        let mut c = vec![0u8; 48];
        c[0..8].copy_from_slice(&self.capacity_sectors.to_le_bytes());
        c[12..16].copy_from_slice(&126u32.to_le_bytes()); // seg_max
        c[20..24].copy_from_slice(&512u32.to_le_bytes()); // blk_size
        c[32] = if self.wce { 1 } else { 0 };
        c[36..40].copy_from_slice(&32768u32.to_le_bytes()); // max_discard_sectors
        c[40..44].copy_from_slice(&1u32.to_le_bytes()); // max_discard_seg
        c[44..48].copy_from_slice(&1u32.to_le_bytes()); // discard_sector_alignment
        c
    }
}

impl PciDevice for VirtioPciBlk {
    fn vendor_id(&self) -> u16 {
        0x1AF4
    } // Red Hat / virtio
    fn device_id(&self) -> u16 {
        if self.legacy_mode {
            return 0x1001; // virtio-blk TRANSITIONAL/legacy id (0x1000 + type 2)
        }
        0x1042
    } // virtio-blk MODERN (0x1040 + type 2), revision 1 below. Cloud Hypervisor uses modern-only
      // virtio-pci; OVMF's Virtio10Dxe (id 0x1040..0x107F, rev>=1) and FreeBSD's modern driver bind it.
    fn revision(&self) -> u8 {
        if self.legacy_mode {
            return 0; // legacy/transitional devices MUST report revision 0 (DragonFly checks this)
        }
        1 // modern-only virtio-pci (the virtio spec mandates revision 1 for modern devices)
    }
    fn class(&self) -> (u8, u8, u8) {
        (0x01, 0x00, 0x00)
    } // mass storage, SCSI, prog-if 0
    fn subsystem_id(&self) -> u16 {
        if self.legacy_mode {
            // Transitional devices use the virtio subsystem device id = the block virtio id (2).
            return 2;
        }
        // For modern virtio-pci, Cloud Hypervisor sets the subsystem id to the device id (0x1042).
        // OVMF's Virtio10Dxe additionally requires SubsystemID >= 0x40 to bind (Virtio10.c), so the
        // old legacy value of 2 blocked the modern driver. The legacy VirtioBlkDxe path is gone.
        0x1042
    }
    fn bars(&self) -> Vec<Bar> {
        if self.legacy_mode {
            // Pure legacy virtio-0.9.5: ONE I/O-port BAR0 holding the 0.9.5 register window + the
            // device config (struct virtio_blk_config). No memory windows, no MSI-X. This is the
            // shape qemu presents as a transitional device and the only one a legacy-only driver
            // (DragonFly's virtio_pci: device id 0x1000..0x103F, revision 0, BAR0 as I/O space) binds.
            return vec![Bar::io(LEGACY_IO_BAR_SIZE)];
        }
        // Pure modern virtio-pci (device id 0x1042, revision 1), like Cloud Hypervisor:
        // BAR0 = modern windows (common/notify/isr/device), BAR1 = dedicated MSI-X table+PBA.
        vec![Bar::mem(MODERN_BAR_SIZE), Bar::mem(MSIX_BAR_SIZE)]
    }

    fn mmio_read(&mut self, bar: u8, offset: u64, data: &mut [u8]) {
        // LEGACY mode: the only BAR is an I/O-port window; serve the 0.9.5 register image.
        if self.legacy_mode {
            self.legacy_read(offset, data);
            return;
        }
        // BAR1 is the MSI-X table (offset 0..0x1000) + PBA (0x1000..0x2000).
        if bar as usize == MSIX_TABLE_BAR_INDEX {
            if offset < MSIX_TABLE_SIZE {
                let bytes = unsafe {
                    // SAFETY: MsixEntry is #[repr-free POD of 4 u32]; we read it as bytes only.
                    core::slice::from_raw_parts(
                        self.msix_table.as_ptr() as *const u8,
                        MSIX_ENTRIES * 16,
                    )
                };
                let o = offset as usize;
                for (k, b) in data.iter_mut().enumerate() {
                    *b = bytes.get(o + k).copied().unwrap_or(0);
                }
            } else {
                // PBA: all vectors are edge, no pending bit ever set.
                for b in data.iter_mut() {
                    *b = 0;
                }
            }
            return;
        }
        match offset {
            o if o >= COMMON_OFF && o < COMMON_OFF + 0x100 => {
                self.read_common(o - COMMON_OFF, data);
                return;
            }
            o if o >= NOTIFY_OFF && o < NOTIFY_OFF + 0x100 => {
                for b in data.iter_mut() {
                    *b = 0;
                }
                return;
            }
            o if o >= ISR_OFF && o < ISR_OFF + 0x100 => {
                // MSI-X is enabled: the ISR status byte is unused (virtio 1.2 4.1.5.1.2). Return 0.
                for b in data.iter_mut() {
                    *b = 0;
                }
                return;
            }
            o if o >= DEVICE_CFG_OFF && o < DEVICE_CFG_OFF + 0x100 => {
                let cfg = self.device_config_bytes();
                let i = (o - DEVICE_CFG_OFF) as usize;
                for (k, b) in data.iter_mut().enumerate() {
                    *b = cfg.get(i + k).copied().unwrap_or(0);
                }
                return;
            }
            _ => {}
        }
        for b in data.iter_mut() {
            *b = 0;
        }
    }

    fn mmio_write(&mut self, bar: u8, offset: u64, data: &[u8], mem: &GuestMem) {
        // LEGACY mode: the only BAR is an I/O-port window; serve the 0.9.5 register image.
        if self.legacy_mode {
            self.legacy_write(offset, data, mem);
            return;
        }
        if bar as usize == MSIX_TABLE_BAR_INDEX {
            if offset < MSIX_TABLE_SIZE {
                let bytes = unsafe {
                    // SAFETY: MsixEntry is POD of 4 u32; writing bytes into our own table only.
                    core::slice::from_raw_parts_mut(
                        self.msix_table.as_mut_ptr() as *mut u8,
                        MSIX_ENTRIES * 16,
                    )
                };
                let o = offset as usize;
                for (k, b) in data.iter().enumerate() {
                    if let Some(slot) = bytes.get_mut(o + k) {
                        *slot = *b;
                    }
                }
            }
            return;
        }
        match offset {
            o if o >= COMMON_OFF && o < COMMON_OFF + 0x100 => {
                self.write_common(o - COMMON_OFF, data);
            }
            o if o >= NOTIFY_OFF && o < NOTIFY_OFF + 0x100 => {
                // Queue notify: value is the queue index (we have one queue, index 0). After
                // servicing, raise the queue's MSI-X vector if the guest armed one.
                self.process(mem);
                self.raise_queue_msix();
            }
            _ => {}
        }
    }

    fn config_caps(&self) -> Option<Vec<u8>> {
        // Legacy/transitional devices expose NO virtio vendor capabilities (the driver uses the
        // legacy BAR0 register window) and NO MSI-X.
        if self.legacy_mode {
            return None;
        }
        //   COMMON(0x40,16) -> NOTIFY(0x50,20) -> ISR(0x64,16) -> DEVICE(0x74,16) -> MSI-X(0x84,12)
        // The virtio vendor capabilities come FIRST, exactly like our working virtio-net device.
        // FreeBSD's modern virtio_pci driver walks PCIY_VENDOR caps; putting the MSI-X cap at the
        // head of the chain (as an earlier revision did) made its modern probe fail so it fell back
        // to the legacy transport for this device (while net bound modern and worked). Vendor-first
        // matches qemu's transitional layout and lets FreeBSD pick the modern transport for blk too.
        let common_at = 0x40u8;
        let notify_at = common_at + 16; // 0x50
        let isr_at = notify_at + 20; // 0x64
        let device_at = isr_at + 16; // 0x74
        let msix_at = device_at + 16; // 0x84

        let cap = |cfg_type: u8, off: u32, len: u32, next: u8| {
            let mut c = vec![0u8; 16];
            c[0] = 0x09; // PCI_CAP_ID_VNDR
            c[1] = next;
            c[2] = 16; // cap_len
            c[3] = cfg_type;
            c[4] = MODERN_BAR as u8; // modern windows live in the MODERN_BAR memory BAR
            c[8..12].copy_from_slice(&off.to_le_bytes());
            c[12..16].copy_from_slice(&len.to_le_bytes());
            c
        };
        let mut caps: Vec<u8> = Vec::new();
        caps.extend_from_slice(&cap(1, COMMON_OFF as u32, 0x40, notify_at));
        {
            let mut c = cap(2, NOTIFY_OFF as u32, 0x100, isr_at);
            c[2] = 20; // cap_len (notify_cap = cap + u32 multiplier)
            c.extend_from_slice(&1u32.to_le_bytes()); // notify_off_multiplier
            caps.extend_from_slice(&c);
        }
        caps.extend_from_slice(&cap(3, ISR_OFF as u32, 0x100, device_at));
        caps.extend_from_slice(&cap(4, DEVICE_CFG_OFF as u32, 0x100, msix_at));

        // MSI-X capability (PCI 3.0 6.8.2), LAST in the chain. Table at MSI-X BAR offset 0, PBA at
        // 0x1000 (both 8-byte aligned as the cap requires).
        {
            let mut c = vec![0u8; 12];
            c[0] = 0x11; // PCI_CAP_ID_MSIX
            c[1] = 0x00; // next: end of chain
            let mut mc: u16 = (MSIX_ENTRIES as u16) - 1; // Table Size = N-1
            if self.msix_function_mask {
                mc |= 1 << 14;
            }
            if self.msix_enable {
                mc |= 1 << 15;
            }
            c[2..4].copy_from_slice(&mc.to_le_bytes());
            let tbl: u32 = (MSIX_TABLE_BAR_INDEX as u32)
                | (((MSIX_TABLE_BAR_OFFSET as u32) >> 3) << 3);
            c[4..8].copy_from_slice(&tbl.to_le_bytes());
            let pba: u32 = (MSIX_TABLE_BAR_INDEX as u32)
                | (((MSIX_PBA_BAR_OFFSET as u32) >> 3) << 3);
            c[8..12].copy_from_slice(&pba.to_le_bytes());
            caps.extend_from_slice(&c);
        }
        Some(caps)
    }

    fn gsi(&self) -> Option<u32> {
        if self.legacy_mode {
            return Some(self.gsi); // legacy INTx line, routed via ACPI _PRT (dev 2, pin INTA)
        }
        None // MSI-X only: no legacy INTx line.
    }
    fn interrupt_pin(&self) -> u8 {
        if self.legacy_mode {
            return 1; // INTA
        }
        0
    }
    fn irq_actions(&mut self) -> (bool, bool) {
        if self.legacy_mode {
            // Level INTx with a proper assert/deassert edge (see virtio_pci_net for rationale): assert
            // once when a completion is pending, deassert once the guest acks via the ISR read.
            if self.legacy_irq && !self.legacy_irq_asserted {
                self.legacy_irq_asserted = true;
                return (true, false);
            }
            if !self.legacy_irq && self.legacy_irq_asserted {
                self.legacy_irq_asserted = false;
                return (false, true);
            }
            return (false, false);
        }
        (false, false)
    }
    fn take_pending_msi(&mut self) -> Option<(u64, u32)> {
        self.pending_msi.take()
    }

    /// Serve the live MSI-X capability bytes (esp. the Message Control enable/function-mask bits the
    /// OS writes) and accept writes to them. The rest of the capability chain is static (config_caps).
    fn config_read(&self, off: u8) -> Option<u8> {
        if self.legacy_mode {
            return None; // no MSI-X cap in legacy mode
        }
        let msix_at: u8 = 0x84;
        if off >= msix_at && off < msix_at + 12 {
            let mut c = [0u8; 12];
            c[0] = 0x11; // PCI_CAP_ID_MSIX
            c[1] = 0x00; // next: end of chain
            let mut mc: u16 = (MSIX_ENTRIES as u16) - 1;
            if self.msix_function_mask {
                mc |= 1 << 14;
            }
            if self.msix_enable {
                mc |= 1 << 15;
            }
            c[2..4].copy_from_slice(&mc.to_le_bytes());
            let tbl: u32 = (MSIX_TABLE_BAR_INDEX as u32)
                | (((MSIX_TABLE_BAR_OFFSET as u32) >> 3) << 3);
            c[4..8].copy_from_slice(&tbl.to_le_bytes());
            let pba: u32 = (MSIX_TABLE_BAR_INDEX as u32)
                | (((MSIX_PBA_BAR_OFFSET as u32) >> 3) << 3);
            c[8..12].copy_from_slice(&pba.to_le_bytes());
            return Some(c[(off - msix_at) as usize]);
        }
        None
    }

    fn config_write(&mut self, off: u8, val: u8) {
        let msix_at: u8 = 0x84;
        // Message Control lives at msix_at+2 .. +4.
        if off == msix_at + 2 {
            // low byte: table-size bits are read-only; ignore. (enable bit is in high byte)
        } else if off == msix_at + 3 {
            self.msix_enable = val & 0x80 != 0;
            self.msix_function_mask = val & 0x40 != 0;
        }
    }
}

impl VirtioPciBlk {
    fn u16_at(data: &[u8]) -> u16 {
        u16::from_le_bytes([data[0], *data.get(1).unwrap_or(&0)])
    }
    fn u32_at(data: &[u8]) -> u32 {
        u32::from_le_bytes([
            data[0],
            *data.get(1).unwrap_or(&0),
            *data.get(2).unwrap_or(&0),
            *data.get(3).unwrap_or(&0),
        ])
    }

    fn read_common(&self, off: u64, data: &mut [u8]) {
        // struct virtio_pci_common_cfg, REAL byte offsets (linux/virtio_pci.h): msix_config@0x10(u16),
        // num_queues@0x12(u16), device_status@0x14(u8), config_generation@0x15(u8),
        // queue_select@0x16(u16), queue_size@0x18(u16), queue_msix_vector@0x1a, queue_enable@0x1c,
        // queue_notify_off@0x1e, queue_desc@0x20(u64), queue_driver@0x28(u64), queue_device@0x30(u64).
        // Build a full image so every field lands at its true offset (the old 4-byte-per-register
        // assumption put num_queues at 0x10, so a driver reading 0x12 saw 0 queues and could not set up
        // virtqueues).
        let mut img = [0u8; 0x40];
        img[0x00..0x04].copy_from_slice(&self.device_feature_select.to_le_bytes());
        img[0x04..0x08].copy_from_slice(&self.device_features().to_le_bytes());
        img[0x08..0x0c].copy_from_slice(&self.guest_feature_select.to_le_bytes());
        let df = if self.guest_feature_select == 0 {
            (self.driver_features & 0xffff_ffff) as u32
        } else {
            (self.driver_features >> 32) as u32
        };
        img[0x0c..0x10].copy_from_slice(&df.to_le_bytes());
        // msix_config@0x10 = 0 (config vector = 0).
        // num_queues@0x12 = 1.
        img[0x12..0x14].copy_from_slice(&1u16.to_le_bytes());
        img[0x14] = self.device_status;
        img[0x15] = self.config_generation as u8;
        // queue_select@0x16 = 0 (single queue)
        // queue_size@0x18: before the driver programs it (num == 0) report the device's max queue size,
        // exactly like the gpu transport. MEASURED: returning 0 here made virtio_blk's find_vqs read a
        // zero-size queue and fail probe with -ENOENT ("probe of virtio2 failed with error -2").
        let qsize = if self.queue.num == 0 {
            QUEUE_MAX
        } else {
            self.queue.num as u16
        };
        img[0x18..0x1a].copy_from_slice(&qsize.to_le_bytes());
        // queue_msix_vector@0x1a: echo the vector the driver mapped (0xffff = none).
        img[0x1a..0x1c].copy_from_slice(&self.queue_msix_vector.to_le_bytes());
        img[0x1c..0x1e].copy_from_slice(&(self.queue.ready as u16).to_le_bytes());
        img[0x1e..0x20].copy_from_slice(&self.queue.notify_off.to_le_bytes());
        img[0x20..0x28].copy_from_slice(&self.queue.desc.to_le_bytes());
        img[0x28..0x30].copy_from_slice(&self.queue.avail.to_le_bytes());
        img[0x30..0x38].copy_from_slice(&self.queue.used.to_le_bytes());
        let o = off as usize;
        for (k, b) in data.iter_mut().enumerate() {
            *b = img.get(o + k).copied().unwrap_or(0);
        }
    }

    fn write_common(&mut self, off: u64, data: &[u8]) {
        match off as usize {
            0x00 => self.device_feature_select = Self::u32_at(data),
            0x08 => self.guest_feature_select = Self::u32_at(data),
            0x0c => {
                if self.guest_feature_select == 0 {
                    self.driver_features =
                        (self.driver_features & !0xffff_ffff) | Self::u32_at(data) as u64;
                } else {
                    self.driver_features =
                        (self.driver_features & 0xffff_ffff) | ((Self::u32_at(data) as u64) << 32);
                }
            }
            0x14 => {
                if !data.is_empty() {
                    self.device_status = data[0];
                    if self.device_status == 0 {
                        self.queue = Queue {
                            notify_off: 0,
                            ..Default::default()
                        };
                        // Device reset clears all event->vector mappings (virtio 1.2 4.1.5.1.2.1).
                        self.queue_msix_vector = 0xffff;
                    }
                }
            }
            0x10 => { /* config_msix_vector: we always use vector 0 for config; ignore */ }
            0x1a => {
                let v = Self::u16_at(data);
                // Accept vector 0 (config) or 1 (queue); NO_VECTOR unmap otherwise.
                self.queue_msix_vector = if v < MSIX_ENTRIES as u16 { v } else { 0xffff };
            }
            0x16 => { /* queue_select: only queue 0 exists */ }
            0x18 => self.queue.num = Self::u16_at(data).min(QUEUE_MAX),
            0x1c => {
                let en = Self::u16_at(data) != 0;
                if en {
                    // Some drivers (OVMF's Virtio10Dxe) read queue_size to learn the max and then
                    // only write queue_enable, never writing queue_size back. Per virtio 1.2 the
                    // driver SHOULD write queue_size, but a compliant device must tolerate it being
                    // left at the maximum, so default to QUEUE_MAX when the guest did not choose one.
                    if self.queue.num == 0 {
                        self.queue.num = QUEUE_MAX;
                    }
                    self.queue.ready = true;
                } else {
                    self.queue = Queue {
                        notify_off: 0,
                        ..Default::default()
                    };
                }
            }
            0x20 => self.queue.desc = (self.queue.desc & !0xFFFFFFFF) | Self::u32_at(data) as u64,
            0x24 => {
                self.queue.desc =
                    (self.queue.desc & 0xFFFFFFFF) | ((Self::u32_at(data) as u64) << 32)
            }
            0x28 => self.queue.avail = (self.queue.avail & !0xFFFFFFFF) | Self::u32_at(data) as u64,
            0x2c => {
                self.queue.avail =
                    (self.queue.avail & 0xFFFFFFFF) | ((Self::u32_at(data) as u64) << 32)
            }
            0x30 => self.queue.used = (self.queue.used & !0xFFFFFFFF) | Self::u32_at(data) as u64,
            0x34 => {
                self.queue.used =
                    (self.queue.used & 0xFFFFFFFF) | ((Self::u32_at(data) as u64) << 32)
            }
            _ => {}
        }
    }

    /// Legacy virtio-0.9.5 device-features low 32 bits: the blk feature bitmask without the
    /// modern-only VIRTIO_F_VERSION_1 (which lives at bit 32 and is not advertised in legacy mode).
    fn legacy_device_features(&self) -> u64 {
        // Legacy low-32 feature set = the modern blk feature bits (VERSION_1 is bit 32, not legacy).
        (1u64 << BLK_F_SEG_MAX)
            | (1u64 << BLK_F_GEOMETRY)
            | (1u64 << BLK_F_BLK_SIZE)
            | (1u64 << BLK_F_FLUSH)
            | (1u64 << BLK_F_TOPOLOGY)
            | (1u64 << BLK_F_DISCARD)
            | (1u64 << BLK_F_CONFIG_WCE)
    }

    fn legacy_read(&mut self, offset: u64, data: &mut [u8]) {
        // Build a legacy register image; device-specific config (blk) begins at 0x14.
        let mut img = [0u8; 0x64];
        match offset {
            0x00..=0x03 => {
                let v = if self.legacy_devfeat_read == 0 {
                    (self.legacy_device_features() & 0xffff_ffff) as u32
                } else {
                    (self.legacy_device_features() >> 32) as u32
                };
                self.legacy_devfeat_read ^= 1;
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
                // With legacy MSI-X enabled, ports 0x14 (config vector) and 0x16 (queue vector)
                // are the per-vector selector registers and the device-specific config shifts to
                // 0x18 (VIRTIO_PCI_CONFIG_OFF: 24 with MSI-X, else 20). Without MSI-X, device config
                // starts at 0x14. Serve those two 16-bit vector registers plus the config window.
                let cfg_off: u64 = if self.msix_enable { 0x18 } else { 0x14 };
                if self.msix_enable {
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

    fn legacy_write(&mut self, offset: u64, data: &[u8], mem: &GuestMem) {
        let v32 = || Self::u32_at(data);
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
                // Legacy queue layout: desc at pfn<<12, avail = desc + 16*size, used = avail + 6 + 2*size.
                let qsz = QUEUE_MAX as u64;
                let desc = (self.legacy_pfn as u64) << 12;
                let avail = desc + 16 * qsz;
                // Legacy virtio (0.9.5) 2.3.2: the used ring begins at the next 4096-byte boundary
                // after the avail ring (which is flags 2 + idx 2 + ring 2*size bytes). Without the
                // page alignment the guest polls the wrong address and never sees completions.
                let used = (avail + 4 + 2 * qsz + 4095) & !4095u64;
                self.queue.num = QUEUE_MAX;
                self.queue.desc = desc;
                self.queue.avail = avail;
                self.queue.used = used;
            }
            0x0e..=0x0f => self.legacy_queue_select = Self::u16_at(data),
            0x10..=0x11 => {
                // Queue notify: service the legacy queue (only queue 0 exists).
                self.queue.ready = true;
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
            0x14..=0x15 if self.msix_enable => {
                // Legacy MSI-X config-change vector selector.
                self.legacy_cfg_vector = Self::u16_at(data);
            }
            0x16..=0x17 if self.msix_enable => {
                // Legacy MSI-X queue vector selector. This vector is what the queue raises on
                // completion; map it onto queue_msix_vector so raise_queue_msix() delivers it.
                self.legacy_queue_vector = Self::u16_at(data);
                self.queue_msix_vector = self.legacy_queue_vector;
            }
            0x12 => {
                if !data.is_empty() {
                    self.device_status = data[0];
                    if self.device_status == 0 {
                        self.legacy_pfn = 0;
                        self.queue = Queue {
                            notify_off: 0,
                            ..Default::default()
                        };
                    }
                }
            }
            _ => {}
        }
    }

    fn read_desc(&self, mem: &GuestMem, idx: u16) -> Desc {
        let base = self.queue.desc + (idx as u64) * 16;
        let mut b = [0u8; 16];
        mem.read_slice(&mut b, GuestAddress(base)).ok();
        Desc {
            addr: virtio_ring::le_u64(&b, 0).unwrap_or(0),
            len: virtio_ring::le_u32(&b, 8).unwrap_or(0),
            flags: virtio_ring::le_u16(&b, 12).unwrap_or(0),
            next: virtio_ring::le_u16(&b, 14).unwrap_or(0),
        }
    }

    fn collect_chain(&self, mem: &GuestMem, head: u16) -> Vec<Desc> {
        let mut chain = Vec::new();
        let mut idx = head;
        let mut guard = 0;
        loop {
            guard += 1;
            if guard > 512 {
                break;
            }
            let d = self.read_desc(mem, idx);
            if d.flags & VIRTQ_DESC_F_INDIRECT != 0 {
                // The indirect descriptor points at an array of count = len/16 descriptors. The
                // USED entries form a chain starting at index 0 and are linked by NEXT; the
                // remaining array slots are unused garbage. Walk the chain (do NOT push all
                // count slots -- that fed unused entries to the block I/O path as bogus data
                // descriptors and corrupted large transfers such as savecore's core dump).
                let count = (d.len / 16) as u16;
                let mut j: u16 = 0;
                let mut inner_guard = 0;
                loop {
                    inner_guard += 1;
                    if inner_guard > count || chain.len() >= 512 {
                        break;
                    }
                    let mut b = [0u8; 16];
                    if mem
                        .read_slice(&mut b, GuestAddress(d.addr + (j as u64) * 16))
                        .is_err()
                    {
                        break;
                    }
                    let e = Desc {
                        addr: virtio_ring::le_u64(&b, 0).unwrap_or(0),
                        len: virtio_ring::le_u32(&b, 8).unwrap_or(0),
                        flags: virtio_ring::le_u16(&b, 12).unwrap_or(0),
                        next: virtio_ring::le_u16(&b, 14).unwrap_or(0),
                    };
                    chain.push(e);
                    if e.flags & VIRTQ_DESC_F_NEXT == 0 {
                        break;
                    }
                    j = e.next;
                    if j >= count {
                        break;
                    }
                }
                break;
            }
            chain.push(d);
            if d.flags & VIRTQ_DESC_F_NEXT == 0 {
                break;
            }
            idx = d.next;
        }
        chain
    }

    fn process(&mut self, mem: &GuestMem) {
        let q = self.queue;
        if !q.ready || q.num == 0 {
            return;
        }
        let mut idx_b = [0u8; 2];
        mem.read_slice(&mut idx_b, GuestAddress(q.avail + 2)).ok();
        let avail_idx = u16::from_le_bytes(idx_b);
        while self.queue.last_avail != avail_idx {
            let slot = (self.queue.last_avail % q.num) as u64;
            let mut hb = [0u8; 2];
            mem.read_slice(&mut hb, GuestAddress(q.avail + 4 + slot * 2))
                .ok();
            let head = u16::from_le_bytes(hb);
            let written = self.handle_chain(mem, head);
            let mut uidx_b = [0u8; 2];
            mem.read_slice(&mut uidx_b, GuestAddress(q.used + 2)).ok();
            let used_idx = u16::from_le_bytes(uidx_b);
            let entry = q.used + 4 + (used_idx as u64 % q.num as u64) * 8;
            let _ = mem.write_obj(head as u32, GuestAddress(entry));
            let _ = mem.write_obj(written, GuestAddress(entry + 4));
            let _ = mem.write_obj(used_idx.wrapping_add(1), GuestAddress(q.used + 2));
            self.queue.last_avail = self.queue.last_avail.wrapping_add(1);
        }
        // MSI-X only: the queue-completion interrupt is delivered by raising the queue's MSI-X vector
        // (see raise_queue_msix, called right after process()). No ISR/INTx bookkeeping.
    }

    /// Deliver the virtqueue-completion MSI-X, if the guest enabled MSI-X and mapped a vector to the
    /// queue (queue_msix_vector != NO_VECTOR). Reads the table entry and arms pending_msi for the run
    /// loop to inject via KVM_SIGNAL_MSI.
    fn raise_queue_msix(&mut self) {
        if self.legacy_mode {
            return; // legacy INTx path handled in legacy_write (ISR + legacy_irq)
        }
        if !self.msix_enable || self.msix_function_mask {
            return;
        }
        let v = self.queue_msix_vector as usize;
        if v >= MSIX_ENTRIES {
            return; // NO_VECTOR
        }
        let e = self.msix_table[v];
        if e.masked() {
            return;
        }
        let addr = ((e.msg_addr_hi as u64) << 32) | e.msg_addr_lo as u64;
        let data = e.msg_data;
        if addr != 0 {
            self.pending_msi = Some((addr, data));
        }
    }

    fn handle_chain(&mut self, mem: &GuestMem, head: u16) -> u32 {
        let chain = self.collect_chain(mem, head);
        if chain.len() < 2 {
            return 0;
        }
        let mut hdr = [0u8; 16];
        mem.read_slice(&mut hdr, GuestAddress(chain[0].addr)).ok();
        let Some(req_type) = virtio_ring::le_u32(&hdr, 0) else {
            return 0;
        };
        let Some(sector) = virtio_ring::le_u64(&hdr, 8) else {
            return 0;
        };
        let Some(status_desc) = chain.last().copied() else {
            return 0;
        };
        let data_descs = &chain[1..chain.len() - 1];
        let mut status: u8 = 0;
        match req_type {
            VIRTIO_BLK_T_IN => {
                let mut off = sector * SECTOR;
                for d in data_descs {
                    let mut buf = vec![0u8; d.len as usize];
                    if self.disk.read_at(&mut buf, off).is_err() {
                        status = 1;
                        break;
                    }
                    let _ = mem.write_slice(&buf, GuestAddress(d.addr));
                    off += d.len as u64;
                }
            }
            VIRTIO_BLK_T_OUT => {
                let t0=std::time::Instant::now();
                let mut off = sector * SECTOR;
                for d in data_descs {
                    let mut buf = vec![0u8; d.len as usize];
                    let _ = mem.read_slice(&mut buf, GuestAddress(d.addr));
                    if self.disk.write_at(&buf, off).is_err() {
                        status = 1;
                        break;
                    }
                    off += d.len as u64;
                }
            }
            VIRTIO_BLK_T_FLUSH => {
                let _ = self.disk.sync();
            }
            VIRTIO_BLK_T_DISCARD => {
                use std::os::unix::io::AsRawFd;
                for d in data_descs {
                    let n = (d.len / 16) as usize;
                    for i in 0..n {
                        let mut rec = [0u8; 16];
                        if mem
                            .read_slice(&mut rec, GuestAddress(d.addr + (i as u64) * 16))
                            .is_err()
                        {
                            break;
                        }
                        let Some(sec) = virtio_ring::le_u64(&rec, 0) else {
                            break;
                        };
                        let Some(num) = virtio_ring::le_u32(&rec, 8) else {
                            break;
                        };
                        // Best-effort discard; the Disk backend holes-punches or ignores. qcow2 keeps
                        // its allocation map consistent; raw fallocates PUNCH_HOLE.
                        let _ = self.disk.discard(sec * SECTOR, num as u64 * SECTOR);
                    }
                }
            }
            VIRTIO_BLK_T_GET_ID => {
                // Return a 20-byte device serial (virtio-blk spec: max 20 bytes, no NUL required).
                // FreeBSD's vtblk calls this during attach; returning UNSUPP makes it log
                // "error getting device identifier" and (in some paths) retry. Give it a stable id.
                if let Some(d) = data_descs.first() {
                    let id = b"easyemu-vblk0";
                    let mut buf = vec![0u8; d.len as usize];
                    let n = id.len().min(buf.len());
                    buf[..n].copy_from_slice(&id[..n]);
                    let _ = mem.write_slice(&buf, GuestAddress(d.addr));
                }
            }
            _ => status = 2,
        }
        if status_desc.flags & VIRTQ_DESC_F_WRITE != 0 {
            let _ = mem.write_obj(status, GuestAddress(status_desc.addr));
        }
        if req_type == VIRTIO_BLK_T_IN {
            data_descs.iter().map(|d| d.len).sum::<u32>() + 1
        } else {
            1
        }
    }
}

#[cfg(test)]
mod virtio_pci_blk_tests { include!("virtio_pci_blk_tests.rs"); }