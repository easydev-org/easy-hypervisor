//! Legacy/transitional virtio-pci block device (virtio 0.9.5 I/O BAR + modern BAR + MSI-X).
//!
//! This is the qemu-default `virtio-blk-pci` shape (id 0x1001, rev 0): a legacy 0.9.5 I/O-port
//! BAR0 (OvmfPkg/VirtioPciDeviceDxe and legacy-only drivers bind it), modern virtio-1.x windows on
//! BAR1, and MSI-X on BAR2. Selected by the machine constructor as `virtio-blk-legacy`; the
//! modern-only device (0x1042) lives in `virtio_pci_blk.rs`.
//!
//! This is the PCI transport for the same virtio-blk the microvm exposes over mmio. Layout matches
//! qemu's virtio-pci modern device: a BAR0 memory window holding the CAP_COMMON_CFG, CAP_NOTIFY_CFG,
//! CAP_ISR_CFG and CAP_DEVICE_CFG structures, with four PCI vendor capabilities (type 1/2/3/4) in
//! config space (starting at 0x40) pointing at those offsets. The Linux `virtio_pci` driver reads the
//! caps, programs the common-cfg queue registers, and drives the queue - so this is a real PCI virtio
//! device, not a stub.



use crate::pci::{Bar, PciDevice, PciDeviceInfo};
use crate::virtio_pci_common::{
    self as pc, CommonCfg, CommonWrite, MsixEntry, QueueSnap,
};
use crate::virtio_ring;
use crate::hv::GuestMem;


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
const MODERN_BAR_SIZE: u64 = 0x4000;

// MSI-X lives in its OWN BAR (BAR index 1), NOT embedded in the config BAR. This matches qemu's
// virtio-pci layout and Cloud Hypervisor's fix for FreeBSD, which reads the MSI-X capability's BIR
// and maps that BAR: embedding the table inside BAR0 at an arbitrary offset made older/simple
// drivers (notably FreeBSD's virtio_pci and some UEFI paths) fail to map the table. Linux/NetBSD
// follow the BIR, so a dedicated BAR is transparent to them. Table at offset 0, PBA at 0x1000 (both
// 8-byte aligned as the MSI-X cap requires).
const MSIX_PBA_BAR_OFFSET: u64 = 0x1000;
const MSIX_ENTRIES: usize = 3; // qemu transitional virtio-blk-pci: table size 2 (3 vectors)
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

pub struct VirtioPciBlkLegacy {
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
    /// Legacy/transitional mode (EASY_HYPERVISOR_BLK_LEGACY=1): a 0.9.5 I/O-port BAR0 (devid 0x1001, rev 0,
    /// INTx) instead of the modern-only memory transport, for legacy-only drivers (DragonFly)
    /// that bind ids 0x1000..0x103F/rev 0. Off by default so the modern path is unchanged.
    legacy_mode: bool,
    /// GSI the legacy INTx line asserts on (ACPI _PRT dev 2 pin INTA).
    gsi: u32,
    /// Legacy INTx pending (set on completion; cleared when the guest reads ISR).
    legacy_irq: bool,
    /// Whether the level INTx line is currently asserted (emit a deassert edge on ack).
    legacy_irq_asserted: bool,
    /// Interrupt fallback policy (`[irq]`): INTx is exposed/driven only when allow_intx is set.
    irq: crate::pci::IrqPolicy,
}

/// Legacy virtio-0.9.5 I/O-port BAR size (register window + device config from 0x14).
const LEGACY_IO_BAR_SIZE: u64 = 0x80;

impl VirtioPciBlkLegacy {
    /// A TRUE transitional virtio-blk-pci (qemu's default shape): device id 0x1001, revision 0, with
    /// BOTH a legacy 0.9.5 I/O BAR0 *and* the modern memory windows + MSI-X. A legacy-only driver (e.g.
    /// DragonFly's virtio_pci, which binds ids 0x1000..0x103F at revision 0 and maps BAR0 as I/O) takes
    /// the legacy window; modern drivers (Linux/NetBSD/FreeBSD/OpenBSD/illumos/OVMF's Virtio10Dxe) take
    /// the modern windows via the vendor capabilities. One device, no per-OS configuration.
    fn is_transitional(&self) -> bool {
        // The universal shape is always transitional (qemu's virtio-blk-pci): legacy I/O BAR0 +
        // modern windows + MSI-X. Each guest's own driver picks its transport; no per-OS knob.
        !self.legacy_mode
    }
    /// Memory BAR index of the modern windows. The transitional shape mirrors qemu's
    /// virtio-blk-pci: BAR0 = legacy I/O, BAR1 = MSI-X table/PBA, BAR4/5 = 64-bit modern windows.
    fn modern_bar_index(&self) -> u8 {
        if self.is_transitional() { 4 } else { pc::modern_bar_index(false) }
    }
    /// BAR index of the MSI-X table+PBA (BAR1 in the qemu transitional shape).
    fn msix_bar_index(&self) -> u8 {
        if self.is_transitional() { 1 } else { pc::msix_bar_index(false) }
    }

    pub fn new(disk: Box<dyn crate::disk::Disk>, gsi: u32) -> std::io::Result<Self> {
        // Capacity MUST be the guest-visible virtual size (qcow2 virtual_size), not the host file
        // length: for a qcow2 the file is the compressed container, and OVMF/the guest address the
        // virtual disk. The Disk trait hides which format backs it.
        let len = disk.len();
        let legacy_mode = false; // always transitional (qemu virtio-blk-pci); config selects the device
        Ok(VirtioPciBlkLegacy {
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
            irq: crate::pci::IrqPolicy::default(),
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

impl PciDeviceInfo for VirtioPciBlkLegacy {
    fn set_irq_policy(&mut self, policy: crate::pci::IrqPolicy) {
        self.irq = policy;
        if !self.irq.allow_intx {
            self.legacy_irq = false;
            self.legacy_irq_asserted = false;
        }
    }
    fn vendor_id(&self) -> u16 {
        0x1AF4
    } // Red Hat / virtio
    fn device_id(&self) -> u16 {
        if self.legacy_mode || self.is_transitional() {
            return 0x1001; // virtio-blk transitional id (0x1000 + type 2)
        }
        0x1042
    } // virtio-blk MODERN (0x1040 + type 2), revision 1 below. Cloud Hypervisor uses modern-only
      // virtio-pci; OVMF's Virtio10Dxe (id 0x1040..0x107F, rev>=1) and FreeBSD's modern driver bind it.
    fn revision(&self) -> u8 {
        if self.legacy_mode || self.is_transitional() {
            return 0; // transitional devices MUST report revision 0 (DragonFly checks this)
        }
        1 // modern-only virtio-pci (the virtio spec mandates revision 1 for modern devices)
    }
    fn class(&self) -> (u8, u8, u8) {
        (0x01, 0x00, 0x00)
    } // mass storage, SCSI, prog-if 0
    fn subsystem_id(&self) -> u16 {
        if self.legacy_mode || self.is_transitional() {
            // A transitional (or pure-legacy) device uses the virtio subsystem id = the block virtio
            // type id (2). OVMF's legacy VirtioPciDeviceDxe binds ids 0x1000..0x103F at revision 0 and
            // looks up the child driver by THIS subsystem id, so it must be 2 (not 0x1042) or the
            // firmware won't attach the block driver and falls through to PXE.
            return 2;
        }
        // qemu's modern virtio-blk-pci subsystem id (Windows viostor matches SUBSYS_11001AF4).
        0x1100
    }
    fn bars(&self) -> Vec<Bar> {
        if self.legacy_mode {
            // Pure legacy virtio-0.9.5: ONE I/O-port BAR0 holding the 0.9.5 register window + the
            // device config (struct virtio_blk_config). No memory windows, no MSI-X. This is the
            // shape qemu presents as a transitional device and the only one a legacy-only driver
            // (DragonFly's virtio_pci: device id 0x1000..0x103F, revision 0, BAR0 as I/O space) binds.
            return vec![Bar::io(LEGACY_IO_BAR_SIZE)];
        }
        if self.is_transitional() {
            // qemu transitional virtio-blk-pci shape: BAR0 legacy I/O, BAR1 MSI-X table+PBA,
            // BAR2/3 unused, BAR4/5 64-bit modern windows (common/notify/isr/device).
            return vec![
                Bar::io(LEGACY_IO_BAR_SIZE),
                Bar::mem(0x1000),
                Bar::mem(0),
                Bar::mem(0),
                Bar::mem64(MODERN_BAR_SIZE),
            ];
        }
        // Pure modern virtio-pci (device id 0x1042, revision 1), like Cloud Hypervisor:
        // BAR0 = modern windows (common/notify/isr/device), BAR1 = dedicated MSI-X table+PBA.
        vec![Bar::mem(MODERN_BAR_SIZE), Bar::mem(MSIX_BAR_SIZE)]
    }

    fn mmio_read(&mut self, bar: u8, offset: u64, data: &mut [u8]) {
        if crate::envcfg::flag("EHYP_TRACE_LEGACY_BLK") && bar != 0 {
            eprintln!("VBLK_MMIO_RD bar={} off={:#x} len={}", bar, offset, data.len());
        }
        // LEGACY mode: the only BAR is an I/O-port window; serve the 0.9.5 register image.
        if self.legacy_mode {
            self.legacy_read(offset, data);
            return;
        }
        // Transitional: BAR0 is the legacy 0.9.5 I/O window (a legacy guest drives it here).
        if self.is_transitional() && bar == 0 {
            self.legacy_read(offset, data);
            return;
        }
        // The MSI-X table (offset 0..0x1000) + PBA (0x1000..0x2000) live on their own BAR.
        if bar as usize == self.msix_bar_index() as usize {
            pc::msix_bar_read(&self.msix_table, offset, data);
            return;
        }
        match pc::classify(offset) {
            pc::Window::Common(o) => self.read_common(o, data),
            pc::Window::DeviceCfg(i) => {
                let cfg = self.device_config_bytes();
                pc::serve_bytes(&cfg, i as usize, data);
            }
            // NOTIFY reads as zero; the ISR window (ISR_OFF) must return the legacy ISR byte and,
            // like the legacy 0x13 register, clear it + deassert the level INTx line so the driver's
            // interrupt handler acks the completion (otherwise the INTA level stays asserted).
            pc::Window::Isr(_) => {
                for b in data.iter_mut() {
                    *b = 0;
                }
                if let Some(b) = data.first_mut() {
                    *b = self.legacy_isr;
                }
                self.legacy_isr = 0;
                self.legacy_irq = false;
            }
            _ => {
                for b in data.iter_mut() {
                    *b = 0;
                }
            }
        }
    }

    fn config_caps(&self) -> Option<Vec<u8>> {
        // Pure legacy mode exposes NO vendor caps / MSI-X (driver uses the legacy BAR0 window). A
        // transitional device exposes the modern vendor caps + MSI-X so modern drivers bind.
        if self.legacy_mode {
            return None;
        }
        if !self.is_transitional() {
            return Some(pc::build_caps(
                self.modern_bar_index(),
                self.msix_bar_index(),
                MSIX_ENTRIES as u16,
                self.msix_enable,
                self.msix_function_mask,
                true,
            ));
        }
        // qemu-compatible transitional chain. qemu walks it from the head at 0x34 = 0x98:
        //   0x98 MSI-X -> 0x84 PCI_CFG (type 5) -> 0x70 notify -> 0x60 device -> 0x50 ISR -> 0x40 common.
        // Modern windows live in BAR4 (64-bit, 0x4000): common@0, notify@0x1000, isr@0x2000,
        // device@0x3000 (matching our mmio dispatch offsets). MSI-X table/PBA live in BAR1.
        let bar = self.modern_bar_index();
        let mut caps = vec![0u8; 0x64]; // 0x40..0xA4
        let mut put = |at: usize, cfg_type: u8, next: u8, len: u8, off: u32, wlen: u32, mult: Option<u32>| {
            let c = &mut caps[at..at + 16];
            c[0] = 0x09;
            c[1] = next;
            c[2] = len;
            c[3] = cfg_type;
            c[4] = bar;
            c[8..12].copy_from_slice(&off.to_le_bytes());
            c[12..16].copy_from_slice(&wlen.to_le_bytes());
            if let Some(m) = mult {
                caps[at + 16..at + 20].copy_from_slice(&m.to_le_bytes());
            }
        };
        put(0x00, 1, 0x00, 16, 0x0000, 0x1000, None);       // common @0x40, next 0
        put(0x10, 3, 0x40, 16, 0x2000, 0x1000, None);       // ISR @0x50, next 0x40
        put(0x20, 4, 0x50, 16, 0x3000, 0x1000, None);       // device @0x60, next 0x50
        put(0x30, 2, 0x60, 20, 0x1000, 0x1000, Some(1));    // notify @0x70, next 0x60
        // PCI_CFG cap @0x84 (type 5, 20 bytes): qemu leaves bar/offset/len as 0 (disabled), next 0x70.
        put(0x44, 5, 0x70, 20, 0, 0, None);
        // MSI-X cap at 0x98 (offset 0x58 in this blob), next = 0x84.
        let m = &mut caps[0x58..0x64];
        m[0] = 0x11;
        m[1] = 0x84;
        let mut mc: u16 = (MSIX_ENTRIES as u16).saturating_sub(1);
        if self.msix_function_mask { mc |= 1 << 14; }
        if self.msix_enable { mc |= 1 << 15; }
        m[2..4].copy_from_slice(&mc.to_le_bytes());
        // table: BAR1 offset 0; PBA: BAR1 offset 0x800 (qemu layout).
        m[4..8].copy_from_slice(&(self.msix_bar_index() as u32).to_le_bytes());
        m[8..12].copy_from_slice(&((self.msix_bar_index() as u32) | 0x800).to_le_bytes());
        Some(caps)
    }

    fn gsi(&self) -> Option<u32> {
        // Legacy and transitional keep an INTx line only when the INTx fallback is explicitly
        // enabled; otherwise the device is MSI-X only.
        if !self.irq.allow_intx {
            return None;
        }
        if self.legacy_mode || self.is_transitional() {
            return Some(self.gsi); // INTx line, routed via ACPI _PRT (dev 2, pin INTA)
        }
        None // MSI-X only: no legacy INTx line.
    }
    fn interrupt_pin(&self) -> u8 {
        if self.irq.allow_intx && (self.legacy_mode || self.is_transitional()) {
            return 1; // INTA
        }
        0
    }
    fn irq_actions(&mut self) -> (bool, bool) {
        if !self.irq.allow_intx {
            return (false, false);
        }
        if self.legacy_mode || (self.is_transitional() && !self.msix_enable) {
            return (self.legacy_irq, !self.legacy_irq);
        }
        (false, false)
    }
    fn intx_level(&self) -> bool {
        self.irq.allow_intx
            && (self.legacy_mode || (self.is_transitional() && !self.msix_enable))
            && self.legacy_irq
    }
    fn take_pending_msi(&mut self) -> Option<(u64, u32)> {
        self.pending_msi.take()
    }
    fn reset(&mut self) {
        self.reset_device();
    }

    /// Serve the live MSI-X capability bytes (esp. the Message Control enable/function-mask bits the
    /// OS writes) and accept writes to them. The rest of the capability chain is static (config_caps).
    fn config_read(&self, off: u8) -> Option<u8> {
        if self.legacy_mode {
            return None; // no MSI-X cap in legacy mode
        }
        let msix_at: u8 = if self.is_transitional() { 0x98 } else { 0x84 };
        if self.is_transitional() && off == 0x34 {
            return Some(0x98); // first capability in the qemu-ordered chain
        }
        if off >= msix_at && off < msix_at + 12 {
            let mut c = pc::msix_cap(
                self.msix_bar_index(),
                MSIX_ENTRIES as u16,
                self.msix_enable,
                self.msix_function_mask,
            );
            if self.is_transitional() {
                // Match qemu's MSI-X cap byte-for-byte (and config_caps()): the cap is the head
                // of the chain (next=0x84), and the PBA lives at BAR1 offset 0x800 (the BAR is
                // 0x1000 bytes, so offset 0x1000 would be past its end and Windows rejects the
                // MSI-X layout). MEASURED: qemu @0xa0 -> 0x801, ehyp returned 0x1001.
                c[1] = 0x84;
                c[8..12].copy_from_slice(&((self.msix_bar_index() as u32) | 0x800).to_le_bytes());
            }
            return Some(c[(off - msix_at) as usize]);
        }
        None
    }

    fn config_write(&mut self, off: u8, val: u8) {
        let msix_at: u8 = if self.is_transitional() { 0x98 } else { 0x84 };
        if crate::envcfg::flag("EHYP_TRACE_LEGACY_BLK") && (msix_at..msix_at + 12).contains(&off) {
            eprintln!("VBLK_PCI_WR off={:#x} val={:#x}", off, val);
        }
        // Message Control lives at msix_at+2 .. +4.
        if off == msix_at + 2 {
            // low byte: table-size bits are read-only; ignore. (enable bit is in high byte)
        } else if off == msix_at + 3 {
            self.msix_enable = val & 0x80 != 0;
            self.msix_function_mask = val & 0x40 != 0;
        }
    }

    fn snapshot_state(&self) -> Option<Vec<u8>> {
        let mut w = crate::snapshot::W::new();
        w.u32(self.device_feature_select);
        w.u32(self.guest_feature_select);
        w.u64(self.driver_features);
        w.u8(self.device_status);
        w.u8(self.config_generation);
        pc::write_legacy_queue(&mut w, self.queue.num, self.queue.ready, self.queue.desc,
            self.queue.avail, self.queue.used, self.queue.last_avail, self.queue.notify_off);
        w.bool(self.wce);
        w.bool(self.msix_enable);
        w.bool(self.msix_function_mask);
        pc::write_msix(&mut w, &self.msix_table);
        w.u16(self.queue_msix_vector);
        match self.pending_msi {
            Some((a, d)) => { w.u8(1); w.u64(a); w.u32(d); }
            None => w.u8(0),
        }
        w.u8(self.legacy_devfeat_read);
        w.u8(self.legacy_guestfeat_write);
        w.u64(self.legacy_guest_features);
        w.u16(self.legacy_queue_select);
        w.u32(self.legacy_pfn);
        w.u8(self.legacy_isr);
        w.u16(self.legacy_cfg_vector);
        w.u16(self.legacy_queue_vector);
        w.bool(self.legacy_mode);
        w.u32(self.gsi);
        w.bool(self.legacy_irq);
        w.bool(self.legacy_irq_asserted);
        Some(w.finished())
    }
    fn restore_state(&mut self, b: &[u8]) -> bool {
        let mut r = crate::snapshot::R::new(b);
        let (Some(dfs), Some(gfs), Some(df)) = (r.u32(), r.u32(), r.u64()) else { return false; };
        let (Some(ds), Some(cg)) = (r.u8(), r.u8()) else { return false; };
        let Some((num, ready, desc, avail, used, last_avail, notify_off)) = pc::read_legacy_queue(&mut r) else { return false; };
        let (Some(wce), Some(me), Some(mfm)) = (r.bool(), r.bool(), r.bool()) else { return false; };
        let mut table = self.msix_table;
        if !pc::read_msix(&mut r, &mut table) { return false; }
        let Some(qmv) = r.u16() else { return false; };
        let Some(ph) = r.u8() else { return false; };
        let pending_msi = if ph != 0 {
            let (Some(a), Some(d)) = (r.u64(), r.u32()) else { return false; };
            Some((a, d))
        } else { None };
        let (Some(ldr), Some(lgw), Some(lgf)) = (r.u8(), r.u8(), r.u64()) else { return false; };
        let (Some(lqs), Some(lpfn), Some(lisr)) = (r.u16(), r.u32(), r.u8()) else { return false; };
        let (Some(lcv), Some(lqv)) = (r.u16(), r.u16()) else { return false; };
        let (Some(lm), Some(gsi), Some(lirq), Some(lia)) = (r.bool(), r.u32(), r.bool(), r.bool()) else { return false; };
        self.device_feature_select = dfs;
        self.guest_feature_select = gfs;
        self.driver_features = df;
        self.device_status = ds;
        self.config_generation = cg;
        self.queue = Queue { num, ready, desc, avail, used, last_avail, notify_off };
        self.wce = wce;
        self.msix_enable = me;
        self.msix_function_mask = mfm;
        self.msix_table = table;
        self.queue_msix_vector = qmv;
        self.pending_msi = pending_msi;
        self.legacy_devfeat_read = ldr;
        self.legacy_guestfeat_write = lgw;
        self.legacy_guest_features = lgf;
        self.legacy_queue_select = lqs;
        self.legacy_pfn = lpfn;
        self.legacy_isr = lisr;
        self.legacy_cfg_vector = lcv;
        self.legacy_queue_vector = lqv;
        self.legacy_mode = lm;
        self.gsi = gsi;
        self.legacy_irq = lirq;
        self.legacy_irq_asserted = lia;
        true
    }

}

impl<M: GuestMem> PciDevice<M> for VirtioPciBlkLegacy {
    fn mmio_write(&mut self, bar: u8, offset: u64, data: &[u8], mem: &M) {
        if crate::envcfg::flag("EHYP_TRACE_LEGACY_BLK") && bar != 0 {
            eprintln!("VBLK_MMIO_WR bar={} off={:#x} len={} data={:02x?}", bar, offset, data.len(), &data[..data.len().min(8)]);
        }
        // LEGACY mode: the only BAR is an I/O-port window; serve the 0.9.5 register image.
        if self.legacy_mode {
            self.legacy_write(offset, data, mem);
            return;
        }
        if self.is_transitional() && bar == 0 {
            self.legacy_write(offset, data, mem);
            return;
        }
        if bar as usize == self.msix_bar_index() as usize {
            pc::msix_bar_write(&mut self.msix_table, offset, data);
            return;
        }
        match pc::classify(offset) {
            pc::Window::Common(o) => self.write_common(o, data),
            pc::Window::Notify(_) => {
                // Queue notify: value is the queue index (we have one queue, index 0). After
                // servicing, deliver a completion interrupt: MSI-X when enabled, else assert the
                // legacy INTA line (a transitional/modern-without-MSI-X guest must still see it).
                self.process(mem);
                if self.msix_enable {
                    self.raise_queue_msix();
                } else {
                    self.legacy_isr |= 1;
                    self.legacy_irq = true;
                }
            }
            _ => {}
        }
    }
}

impl VirtioPciBlkLegacy {

    fn read_common(&self, off: u64, data: &mut [u8]) {
        let st = CommonCfg {
            device_feature_select: self.device_feature_select,
            driver_feature_select: self.guest_feature_select,
            driver_features: self.driver_features,
            msix_config: 0, // config vector = 0
            device_status: self.device_status,
            config_generation: self.config_generation as u8,
            queue_select: 0, // single queue
        };
        let snap = QueueSnap {
            // virtio-blk's own queue limit is QUEUE_MAX (128), not the shared default (256):
            // reporting 256 here made a modern driver allocate a 256-entry ring while SetQueueSize
            // clamped the queue to 128, corrupting the ring (illumos panicked in kobj_text_alloc).
            size: if self.queue.num == 0 { QUEUE_MAX as u32 } else { self.queue.num as u32 },
            ready: self.queue.ready,
            msix_vector: self.queue_msix_vector,
            notify_off: self.queue.notify_off,
            desc: self.queue.desc,
            avail: self.queue.avail,
            used: self.queue.used,
        };
        pc::read_common(&st, self.device_features(), 1, snap, off, data);
    }

    fn write_common(&mut self, off: u64, data: &[u8]) {
        match pc::write_common(off, data) {
            CommonWrite::SetDeviceFeatureSelect(v) => self.device_feature_select = v,
            CommonWrite::SetDriverFeatureSelect(v) => self.guest_feature_select = v,
            CommonWrite::SetDriverFeatures { word, .. } => {
                if self.guest_feature_select == 0 {
                    self.driver_features = (self.driver_features & !0xffff_ffff) | word as u64;
                } else {
                    self.driver_features = (self.driver_features & 0xffff_ffff) | ((word as u64) << 32);
                }
            }
            CommonWrite::SetDeviceStatus(v) => {
                self.device_status = v;
                if v == 0 {
                    self.queue = Queue { notify_off: 0, ..Default::default() };
                    self.queue_msix_vector = 0xffff;
                }
            }
            CommonWrite::SetQueueSelect(_) => {} // single queue; ignore
            CommonWrite::SetQueueSize(n) => self.queue.num = n.min(QUEUE_MAX),
            CommonWrite::SetQueueReady(en) => {
                if en {
                    if self.queue.num == 0 { self.queue.num = QUEUE_MAX; }
                    self.queue.ready = true;
                } else {
                    self.queue = Queue { notify_off: 0, ..Default::default() };
                }
            }
            CommonWrite::SetQueueMsixVector(v) => {
                self.queue_msix_vector = if v < MSIX_ENTRIES as u16 { v } else { 0xffff };
            }
            CommonWrite::SetQueueAddr { which, high, word } => {
                let (mut d, mut a, mut u) = (self.queue.desc, self.queue.avail, self.queue.used);
                pc::apply_queue_addr(&mut d, &mut a, &mut u, which, high, word);
                self.queue.desc = d; self.queue.avail = a; self.queue.used = u;
            }
            CommonWrite::None => {}
        }
    }

    /// Legacy 0.9.5 device features (blk bitmask, no modern-only VERSION_1 bit 32).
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
        self.legacy_read_impl(offset, data);
        if crate::envcfg::flag("EHYP_TRACE_LEGACY_BLK") {
            eprintln!("VBLK_RD off={:#x} len={} data={:02x?}", offset, data.len(), &data[..data.len().min(8)]);
        }
    }

    fn legacy_write<M: GuestMem>(&mut self, offset: u64, data: &[u8], mem: &M) {
        if crate::envcfg::flag("EHYP_TRACE_LEGACY_BLK") {
            eprintln!("VBLK_WR off={:#x} len={} data={:02x?}", offset, data.len(), &data[..data.len().min(8)]);
        }
        self.legacy_write_impl(offset, data, mem)
    }


    fn read_desc<M: GuestMem>(&self, mem: &M, idx: u16) -> Desc {
        let base = self.queue.desc + (idx as u64) * 16;
        let mut b = [0u8; 16];
        mem.read_bytes(base, &mut b).ok();
        Desc {
            addr: virtio_ring::le_u64(&b, 0).unwrap_or(0),
            len: virtio_ring::le_u32(&b, 8).unwrap_or(0),
            flags: virtio_ring::le_u16(&b, 12).unwrap_or(0),
            next: virtio_ring::le_u16(&b, 14).unwrap_or(0),
        }
    }

    fn collect_chain<M: GuestMem>(&self, mem: &M, head: u16) -> Vec<Desc> {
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
                        .read_bytes(d.addr + (j as u64) * 16, &mut b)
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

    fn process<M: GuestMem>(&mut self, mem: &M) {
        let q = self.queue;
        if crate::envcfg::flag("EHYP_TRACE_LEGACY_BLK") {
            eprintln!("VBLK_PROCESS ready={} num={} desc={:#x} avail={:#x} used={:#x}", q.ready, q.num, q.desc, q.avail, q.used);
        }
        if !q.ready || q.num == 0 {
            return;
        }
        let mut idx_b = [0u8; 2];
        mem.read_bytes(q.avail + 2, &mut idx_b).ok();
        let avail_idx = u16::from_le_bytes(idx_b);
        while self.queue.last_avail != avail_idx {
            let slot = (self.queue.last_avail % q.num) as u64;
            let mut hb = [0u8; 2];
            mem.read_bytes(q.avail + 4 + slot * 2, &mut hb)
                .ok();
            let head = u16::from_le_bytes(hb);
            let written = self.handle_chain(mem, head);
            let mut uidx_b = [0u8; 2];
            mem.read_bytes(q.used + 2, &mut uidx_b).ok();
            let used_idx = u16::from_le_bytes(uidx_b);
            let entry = q.used + 4 + (used_idx as u64 % q.num as u64) * 8;
            let _ = mem.write_obj(head as u32, entry);
            let _ = mem.write_obj(written, entry + 4);
            let _ = mem.write_obj(used_idx.wrapping_add(1), q.used + 2);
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
        let vectors = [self.queue_msix_vector];
        if let Some(msg) = pc::msi_for(
            &self.msix_table,
            &vectors,
            0,
            self.msix_enable,
            self.msix_function_mask,
        ) {
            self.pending_msi = Some(msg);
        }
    }

    /// Device-level reset to power-on state on a guest-requested system reset (0xCF9): the OS
    /// re-runs the driver init and re-programs the queue, so all queue/ISR/MSI/legacy state clears.
    pub fn reset_device(&mut self) {
        self.device_feature_select = 0;
        self.guest_feature_select = 0;
        self.driver_features = 0;
        self.device_status = 0;
        self.config_generation = 0;
        self.queue = Queue { notify_off: 0, ..Default::default() };
        self.wce = true;
        self.msix_enable = false;
        self.msix_function_mask = false;
        self.msix_table = [MsixEntry::default(); MSIX_ENTRIES];
        self.queue_msix_vector = 0xffff;
        self.pending_msi = None;
        self.legacy_devfeat_read = 0;
        self.legacy_guestfeat_write = 0;
        self.legacy_guest_features = 0;
        self.legacy_queue_select = 0;
        self.legacy_pfn = 0;
        self.legacy_isr = 0;
        self.legacy_cfg_vector = 0xffff;
        self.legacy_queue_vector = 0xffff;
        self.legacy_irq = false;
        self.legacy_irq_asserted = false;
        let _ = self.disk.sync();
    }

    fn handle_chain<M: GuestMem>(&mut self, mem: &M, head: u16) -> u32 {
        let chain = self.collect_chain(mem, head);
        if chain.len() < 2 {
            return 0;
        }
        let mut hdr = [0u8; 16];
        mem.read_bytes(chain[0].addr, &mut hdr).ok();
        let Some(req_type) = virtio_ring::le_u32(&hdr, 0) else {
            return 0;
        };
        let Some(sector) = virtio_ring::le_u64(&hdr, 8) else {
            return 0;
        };
        let Some(status_desc) = chain.last().copied() else {
            return 0;
        };
        if crate::envcfg::flag("EHYP_TRACE_LEGACY_BLK") {
            eprintln!("VBLK_REQ type={} sector={} chain={} status_desc_addr={:#x} len={}", req_type, sector, chain.len(), status_desc.addr, status_desc.len);
            for (di, d) in chain.iter().enumerate() {
                eprintln!("VBLK_DESC[{}] addr={:#x} len={} flags={:#x} next={}", di, d.addr, d.len, d.flags, d.next);
            }
        }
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
                    let _ = mem.write_bytes(d.addr, &buf);
                    off += d.len as u64;
                }
            }
            VIRTIO_BLK_T_OUT => {
                let mut off = sector * SECTOR;
                for d in data_descs {
                    let mut buf = vec![0u8; d.len as usize];
                    let _ = mem.read_bytes(d.addr, &mut buf);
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
                
                for d in data_descs {
                    let n = (d.len / 16) as usize;
                    for i in 0..n {
                        let mut rec = [0u8; 16];
                        if mem
                            .read_bytes(d.addr + (i as u64) * 16, &mut rec)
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
                    let id = b"easy-hypervisor-vblk0";
                    let mut buf = vec![0u8; d.len as usize];
                    let n = id.len().min(buf.len());
                    buf[..n].copy_from_slice(&id[..n]);
                    let _ = mem.write_bytes(d.addr, &buf);
                }
            }
            _ => status = 2,
        }
        if status_desc.flags & VIRTQ_DESC_F_WRITE != 0 {
            let _ = mem.write_obj(status, status_desc.addr);
        }
        // The used-ring "len" is the number of bytes written INTO the guest's writable descriptors:
        // the data-in bytes for VIRTIO_BLK_T_IN plus the 1 status byte. For a data-out request
        // (T_OUT) the driver wrote its own data, so only the status byte is reported back. The old
        // code returned 1 for T_OUT and T_IN-with-1-descriptor-equally fine, but returned 0 for
        // any zero-length T_IN; matching qemu keeps Windows' viostor used-ring accounting correct.
        let data_in: u32 = if req_type == VIRTIO_BLK_T_IN {
            data_descs.iter().map(|d| d.len).sum::<u32>()
        } else {
            0
        };
        data_in + 1
    }
}


impl VirtioPciBlkLegacy {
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
            self.queue.num = QUEUE_MAX;
            self.queue.desc = desc;
            self.queue.avail = avail;
            self.queue.used = used;
        }
        0x0e..=0x0f => self.legacy_queue_select = pc::u16_at(data),
        0x10..=0x11 => {
            // Queue notify: service the legacy queue (only queue 0 exists).
            self.queue.ready = true;
            self.process(mem);
            if crate::envcfg::flag("EHYP_TRACE_LEGACY_BLK") {
                eprintln!(
                    "VBLK_NOTIFY msix_enable={} msix_fn_mask={} queue_msix_vector={:#x} legacy_queue_vector={:#x}",
                    self.msix_enable, self.msix_function_mask, self.queue_msix_vector, self.legacy_queue_vector
                );
            }
            if self.legacy_mode || !self.msix_enable {
                // Legacy/transitional INTx: set the ISR used bit and assert INTA. Also required in
                // transitional mode when the guest does not enable MSI-X: otherwise a completion
                // delivers NEITHER an MSI NOR an INTx and the driver spins waiting.
                self.legacy_isr |= 1;
                self.legacy_irq = true;
            } else {
                self.raise_queue_msix();
            }
        }
        0x14..=0x15 if self.msix_enable => {
            self.legacy_cfg_vector = pc::u16_at(data); // legacy MSI-X config-change vector
        }
        0x16..=0x17 if self.msix_enable => {
            // Legacy MSI-X queue vector selector -> the vector the queue raises on completion.
            self.legacy_queue_vector = pc::u16_at(data);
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

}

#[cfg(test)]
mod virtio_pci_blk_legacy_tests {
    use super::*;
    #[test]
    fn legacy_identity_is_transitional() {
        let mut p = std::env::temp_dir();
        p.push(format!("ehyp-vpblk-legacy-{}", std::process::id()));
        let f = std::fs::OpenOptions::new().create(true).read(true).write(true).truncate(true).open(&p).unwrap();
        f.set_len(1 << 20).unwrap();
        let _ = std::fs::remove_file(&p);
        let dev = VirtioPciBlkLegacy::new(Box::new(crate::disk::RawDisk::new(f).unwrap()), 15).unwrap();
        assert_eq!(dev.device_id(), 0x1001);
        assert_eq!(dev.revision(), 0);
        // qemu transitional shape: BAR0 legacy I/O, BAR1 MSI-X, BAR4/5 64-bit modern windows.
        assert_eq!(dev.bars().len(), 5);
        assert!(dev.bars()[0].is_io);
        assert!(dev.bars()[4].is_64 && !dev.bars()[4].is_io);
    }

    #[test]
    fn transitional_caps_match_qemu_layout() {
        let mut p = std::env::temp_dir();
        p.push(format!("ehyp-vpblk-caps-{}", std::process::id()));
        let f = std::fs::OpenOptions::new().create(true).read(true).write(true).truncate(true).open(&p).unwrap();
        f.set_len(1 << 20).unwrap();
        let _ = std::fs::remove_file(&p);
        let dev = VirtioPciBlkLegacy::new(Box::new(crate::disk::RawDisk::new(f).unwrap()), 15).unwrap();
        // Head of the capability chain at 0x34 is 0x98 (MSI-X), like qemu's virtio-blk-pci.
        assert_eq!(dev.config_read(0x34), Some(0x98));
        let c = dev.config_caps().unwrap();
        // MSI-X cap at 0x98 (blob offset 0x58): id 0x11, next 0x84, table size 2 (3 vectors),
        // table BAR1 offset 0, PBA BAR1 offset 0x800.
        assert_eq!(c[0x58], 0x11);
        assert_eq!(c[0x59], 0x84);
        assert_eq!(u16::from_le_bytes([c[0x5a], c[0x5b]]) & 0x07ff, 2);
        assert_eq!(u32::from_le_bytes([c[0x5c], c[0x5d], c[0x5e], c[0x5f]]), 1);
        assert_eq!(u32::from_le_bytes([c[0x60], c[0x61], c[0x62], c[0x63]]), 1 | 0x800);
        // Common/ISR/device/notify/cfg chain walks 0x98 -> 0x84 -> 0x70 -> 0x60 -> 0x50 -> 0x40.
        assert_eq!(c[0x00], 0x09); // common @0x40
        assert_eq!(c[0x01], 0x00); // chain ends at common
        assert_eq!(c[0x10], 0x09); // ISR @0x50
        assert_eq!(c[0x11], 0x40);
        assert_eq!(c[0x20], 0x09); // device @0x60
        assert_eq!(c[0x21], 0x50);
        assert_eq!(c[0x30], 0x09); // notify @0x70
        assert_eq!(c[0x31], 0x60);
        assert_eq!(c[0x44], 0x09); // PCI_CFG @0x84
        assert_eq!(c[0x45], 0x70);
        // Every virtio cap points at BAR4 (the 64-bit modern BAR).
        for at in [0x00usize, 0x10, 0x20, 0x30, 0x44] {
            assert_eq!(c[at + 4], 4);
        }
    }
}
