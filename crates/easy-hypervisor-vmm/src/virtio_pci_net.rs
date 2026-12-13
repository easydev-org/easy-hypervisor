//! A modern virtio-pci transport for virtio-net, wrapping the shared [`VirtioNetMmio`] core.
//!
//! WHY: the pc machine lacks any NIC, so a stock Ubuntu image blocks in
//! `systemd-networkd-wait-online` (it waits forever for a link that never exists). qemu's q35 reference
//! always presents a virtio-net NIC, so adding one here makes the pc machine's device set match the
//! reference and lets the guest bring the interface up normally. Layout matches `virtio_pci_blk`:
//! BAR0 holds CAP_COMMON_CFG / CAP_NOTIFY_CFG / CAP_ISR_CFG / CAP_DEVICE_CFG windows with four PCI
//! vendor capabilities in config space at 0x40, plus a **MSI-X** capability (BAR1 table+PBA) so
//! drivers that require MSI-X (e.g. illumos's `vioif`, which refuses our INTx-only net with
//! `DL_ATTACH_REQ errno 22`) can attach. INTx remains as the fallback for drivers that don't enable
//! MSI-X (NetBSD/FreeBSD/Linux bind and work through it). virtio-net has TWO virtqueues (0 = receiveq,
//! 1 = transmitq), so num_queues = 2.

#![allow(clippy::absurd_extreme_comparisons)] // virtio-pci caps range starts at COMMON_OFF=0
use crate::pci::{Bar, PciDevice, PciDeviceInfo};
use crate::virtio_net::{Queue, VirtioNetMmio, QUEUE_MAX};
use crate::hv::GuestMem;

// BAR0 layout (same silicon as the gpu/blk transports).
const COMMON_OFF: u64 = 0x0000; // struct virtio_pci_common_cfg
const NOTIFY_OFF: u64 = 0x1000; // queue notify (u16 per queue)
const ISR_OFF: u64 = 0x2000; // interrupt status (u8)
const DEVICE_CFG_OFF: u64 = 0x3000; // virtio-net config space
const BAR0_SIZE: u64 = 0x4000;

// BAR1: MSI-X table (offset 0) + PBA (0x1000). Offer extra vectors (config + rx + tx + spare) so a
// driver that wants a dedicated config vector plus one per queue (illumos vioif, OpenBSD vio) has
// enough; queue_msix_vector only indexes 0/1 so unused entries are harmless.
const MSIX_TABLE_BAR_INDEX: usize = 1;
const MSIX_TABLE_BAR_OFFSET: u64 = 0x0000;
const MSIX_PBA_BAR_OFFSET: u64 = 0x1000;
const MSIX_ENTRIES: usize = 4;
const MSIX_TABLE_SIZE: u64 = 0x1000;
const MSIX_PBA_SIZE: u64 = 0x1000;
const MSIX_BAR_SIZE: u64 = MSIX_PBA_BAR_OFFSET + MSIX_PBA_SIZE;
// Where the MSI-X capability lives in config space (last in the vendor cap chain).
const MSIX_CAP_AT: u8 = 0x84;

const NUM_QUEUES: u16 = 3; // rx, tx, control (control only advertised when EASY_HYPERVISOR_NET_CTRL_VQ)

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

pub struct VirtioPciNet {
    core: VirtioNetMmio,
    queue_select: u16,
    /// MSI-X vector the driver assigned to the CONFIG (device config change) source (0xffff=none).
    msix_config: u16,
    // MSI-X state. This device offers MSI-X and keeps INTx as a fallback; the guest driver chooses.
    msix_enable: bool,
    msix_function_mask: bool,
    msix_table: [MsixEntry; MSIX_ENTRIES],
    /// Per-queue MSI-X vector the driver mapped (0xffff = none).
    queue_msix_vector: [u16; NUM_QUEUES as usize],
    /// Pending MSIs (address, data) to deliver via KVM_SIGNAL_MSI; drained by the run loop. A QUEUE,
    /// not a single slot: one notify can raise the RX and TX vectors in the same pass (the slirp path
    /// answers on the RX queue while the guest notified TX), and a single Option dropped whichever
    /// fired first (the RX/DHCP-OFFER interrupt), starving the guest.
    pending_msi: Vec<(u64, u32)>,
    /// LEGACY/TRANSITIONAL mode (EASY_HYPERVISOR_NET_LEGACY=1): expose a legacy 0.9.5 I/O-port BAR0 (device id
    /// 0x1000, revision 0, INTx) so a legacy-only driver (DragonFly's virtio_pci, which binds ids
    /// 0x1000..0x103F with revision 0) can drive the NIC. The same `VirtioNetMmio` core is reused; the
    /// legacy PFN writes are translated into the core's desc/avail/used ring addresses.
    legacy_mode: bool,
    /// Legacy INTx assert pending (a completed TX/RX sets ISR bit 0; reading ISR clears it).
    legacy_irq: bool,
    /// Whether we currently have the level INTx line asserted (so we can emit a deassert edge once the
    /// guest acks via the ISR read; without this the level line stays high and storms the guest).
    legacy_irq_asserted: bool,
    /// Legacy ISR status byte.
    legacy_isr: u8,
    /// Legacy Device Features read toggle (0 => low 32, 1 => high 32).
    legacy_devfeat_read: u8,
    /// Legacy Guest Features write toggle.
    legacy_guestfeat_write: u8,
    /// Legacy guest features (negotiated).
    legacy_guest_features: u64,
    /// Legacy queue-select register.
    legacy_queue_select: u16,
    /// MODERN-with-INTx mode (EASY_HYPERVISOR_NET_NO_MSIX=1): a modern (0x1041, rev 1) single-memory-BAR
    /// device with NO MSI-X capability, delivering completion via the level INTx line. This is the
    /// shape illumos's vioif accepted earlier (it attaches but its mac_register fails when MSI-X is
    /// offered); the modern virtio vendor caps + config are unchanged, only the MSI-X cap/BAR is dropped.
    no_msix: bool,
}

/// Legacy virtio-0.9.5 I/O-port BAR size: register window (0x00..) + virtio_net_config from 0x14.
const LEGACY_IO_BAR_SIZE: u64 = 0x100;

impl VirtioPciNet {
    pub fn new(gsi: u32) -> Self {
        VirtioPciNet {
            core: VirtioNetMmio::new(gsi),
            queue_select: 0,
            msix_config: 0xffff,
            msix_enable: false,
            msix_function_mask: false,
            msix_table: [MsixEntry::default(); MSIX_ENTRIES],
            queue_msix_vector: [0xffff; NUM_QUEUES as usize],
            pending_msi: Vec::new(),
            legacy_mode: std::env::var_os("EASY_HYPERVISOR_NET_LEGACY").is_some(),
            legacy_irq: false,
            legacy_irq_asserted: false,
            legacy_isr: 0,
            legacy_devfeat_read: 0,
            legacy_guestfeat_write: 0,
            legacy_guest_features: 0,
            legacy_queue_select: 0,
            no_msix: std::env::var_os("EASY_HYPERVISOR_NET_NO_MSIX").is_some(),
        }
    }

    /// Enable the in-process slirp-style TCP forwarder so the guest can reach a host-local TCP service
    /// at `10.0.2.2:<host_port>` (used for the reverse agent on 47590). No real tap needed.
    pub fn enable_forwarder(&mut self, host_port: u16) {
        let mac = self.core.mac_for_forwarder();
        self.core.forwarder = Some(crate::net_forward::TcpForwarder::new(host_port, mac));
    }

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
        // struct virtio_pci_common_cfg real offsets (linux/virtio_pci.h): msix_config@0x10 (u16),
        // num_queues@0x12 (u16), device_status@0x14 (u8), config_generation@0x15 (u8),
        // queue_select@0x16 (u16), queue_size@0x18 (u16), queue_msix_vector@0x1a, queue_enable@0x1c,
        // queue_notify_off@0x1e, queue_desc@0x20 (u64), queue_driver@0x28 (u64), queue_device@0x30 (u64).
        let qi = (self.queue_select as usize).min(NUM_QUEUES as usize - 1);
        let q = &self.core.queues[qi];
        let mut img = [0u8; 0x40];
        img[0x00..0x04].copy_from_slice(&self.core.tp.device_features_sel.to_le_bytes());
        img[0x04..0x08].copy_from_slice(&self.core.device_features().to_le_bytes());
        img[0x08..0x0c].copy_from_slice(&self.core.tp.driver_features_sel.to_le_bytes());
        let df = if self.core.tp.driver_features_sel == 0 {
            (self.core.tp.driver_features & 0xffff_ffff) as u32
        } else {
            (self.core.tp.driver_features >> 32) as u32
        };
        img[0x0c..0x10].copy_from_slice(&df.to_le_bytes());
        img[0x10..0x12].copy_from_slice(&self.msix_config.to_le_bytes()); // msix_config
        let num_q: u16 = if std::env::var_os("EASY_HYPERVISOR_NET_NO_CTRL_VQ").is_none() { 3 } else { 2 };
        img[0x12..0x14].copy_from_slice(&num_q.to_le_bytes()); // num_queues
        img[0x14] = self.core.tp.status as u8;
        img[0x15] = self.core.tp.config_generation as u8;
        img[0x16..0x18].copy_from_slice(&self.queue_select.to_le_bytes());
        let qsize = if q.num == 0 {
            QUEUE_MAX as u16
        } else {
            q.num as u16
        };
        img[0x18..0x1a].copy_from_slice(&qsize.to_le_bytes());
        img[0x1a..0x1c].copy_from_slice(&self.queue_msix_vector[qi].to_le_bytes());
        img[0x1c..0x1e].copy_from_slice(&(q.ready as u16).to_le_bytes());
        img[0x1e..0x20].copy_from_slice(&(qi as u16).to_le_bytes()); // queue_notify_off
        img[0x20..0x28].copy_from_slice(&q.desc.to_le_bytes());
        img[0x28..0x30].copy_from_slice(&q.avail.to_le_bytes());
        img[0x30..0x38].copy_from_slice(&q.used.to_le_bytes());
        let o = off as usize;
        for (k, b) in data.iter_mut().enumerate() {
            *b = img.get(o + k).copied().unwrap_or(0);
        }
    }

    fn write_common(&mut self, off: u64, data: &[u8]) {
        let qi = (self.queue_select as usize).min(NUM_QUEUES as usize - 1);
        let off = off as usize;
        match off {
            0x00 => self.core.tp.device_features_sel = Self::u32_at(data),
            0x08 => self.core.tp.driver_features_sel = Self::u32_at(data),
            0x0c => {
                if self.core.tp.driver_features_sel == 0 {
                    self.core.tp.driver_features =
                        (self.core.tp.driver_features & !0xffff_ffff) | Self::u32_at(data) as u64;
                } else {
                    self.core.tp.driver_features = (self.core.tp.driver_features & 0xffff_ffff)
                        | ((Self::u32_at(data) as u64) << 32);
                }
            }
            0x14 => {
                if !data.is_empty() {
                    self.core.tp.status = data[0] as u32;
                    if self.core.tp.status == 0 {
                        self.core.queues = [Queue::new(), Queue::new(), Queue::new()];
                        // Device reset clears event->vector mappings (virtio 1.2 4.1.5.1.2.1).
                        self.queue_msix_vector = [0xffff; NUM_QUEUES as usize];
                        self.msix_config = 0xffff;
                    }
                }
            }
            0x10 => {
                // A guest may write the 16-bit vector as one u16 or two byte stores. Handle both:
                // low byte at 0x10, high byte at 0x11, preserving the other half.
                if data.len() >= 2 {
                    let v = Self::u16_at(data);
                    self.msix_config = if v < MSIX_ENTRIES as u16 { v } else { 0xffff };
                } else if let Some(b) = data.first() {
                    self.msix_config = (self.msix_config & 0xff00) | *b as u16;
                }
            }
            0x11 => {
                if let Some(b) = data.first() {
                    self.msix_config = (self.msix_config & 0x00ff) | ((*b as u16) << 8);
                }
            }
            0x16 => self.queue_select = Self::u16_at(data).min(NUM_QUEUES - 1),
            0x18 => {
                let n = Self::u16_at(data);
                self.core.queues[qi].set_num((n as u32).min(QUEUE_MAX));
            }
            0x1a => {
                let v = Self::u16_at(data);
                self.queue_msix_vector[qi] = if v < MSIX_ENTRIES as u16 { v } else { 0xffff };
            }
            0x1c => {
                let en = Self::u16_at(data) != 0;
                self.core.queues[qi].set_ready(en);
            }
            0x20 => {
                let q = &mut self.core.queues[qi];
                q.desc = (q.desc & !0xFFFFFFFF) | Self::u32_at(data) as u64;
            }
            0x24 => {
                let q = &mut self.core.queues[qi];
                q.desc = (q.desc & 0xFFFFFFFF) | ((Self::u32_at(data) as u64) << 32);
            }
            0x28 => {
                let q = &mut self.core.queues[qi];
                q.avail = (q.avail & !0xFFFFFFFF) | Self::u32_at(data) as u64;
            }
            0x2c => {
                let q = &mut self.core.queues[qi];
                q.avail = (q.avail & 0xFFFFFFFF) | ((Self::u32_at(data) as u64) << 32);
            }
            0x30 => {
                let q = &mut self.core.queues[qi];
                q.used = (q.used & !0xFFFFFFFF) | Self::u32_at(data) as u64;
            }
            0x34 => {
                let q = &mut self.core.queues[qi];
                q.used = (q.used & 0xFFFFFFFF) | ((Self::u32_at(data) as u64) << 32);
            }
            _ => {}
        }
    }

    /// Deliver the completion MSI-X for `queue`, if the guest enabled MSI-X and mapped a vector to it.
    /// Reads the table entry and arms `pending_msi` for the run loop to inject via KVM_SIGNAL_MSI.
    fn raise_queue_msix(&mut self, queue: usize) {
        if !self.msix_enable || self.msix_function_mask {
            return;
        }
        let v = match self.queue_msix_vector.get(queue) {
            Some(&v) => v as usize,
            None => return,
        };
        if v >= MSIX_ENTRIES {
            return; // NO_VECTOR
        }
        let e = self.msix_table[v];
        if e.masked() {
            return;
        }
        let addr = ((e.msg_addr_hi as u64) << 32) | e.msg_addr_lo as u64;
        if addr != 0 {
            self.pending_msi.push((addr, e.msg_data));
        }
    }

    /// Legacy virtio-0.9.5 device-features low 32 bits: the net feature set without the modern-only
    /// A TRUE transitional virtio-net-pci (qemu's default shape): device id 0x1000, revision 0, with
    /// BOTH a legacy 0.9.5 I/O BAR0 *and* the modern memory windows + MSI-X. Each guest's virtio driver
    /// picks its preferred transport from the same device without any per-OS configuration: FreeBSD's
    /// vtnet / DragonFly take the legacy I/O BAR, while Linux / NetBSD / OpenBSD / illumos take the
    /// modern windows via the PCI vendor capabilities. This is exactly what qemu's `virtio-net-pci`
    /// advertises, so it is the single universal shape.
    fn is_transitional(&self) -> bool {
        // The universal shape is always transitional (qemu's virtio-net-pci): legacy I/O BAR0 +
        // modern windows + MSI-X. Each guest's own driver picks its transport; there is no per-OS knob.
        !self.legacy_mode && !self.no_msix
    }
    /// BAR index that holds the modern virtio windows (common/notify/isr/device). In the transitional
    /// shape BAR0 is the legacy I/O window, so the modern windows live at BAR1; a modern-only device
    /// keeps them at BAR0.
    fn modern_bar_index(&self) -> u8 {
        if self.is_transitional() { 1 } else { 0 }
    }
    /// BAR index that holds the MSI-X table+PBA. Transitional: BAR2 (after legacy BAR0 + modern BAR1).
    fn msix_bar_index(&self) -> u8 {
        if self.is_transitional() { MSIX_TABLE_BAR_INDEX as u8 + 1 } else { MSIX_TABLE_BAR_INDEX as u8 }
    }

    /// VIRTIO_F_VERSION_1 (bit 32). Matches the modern base (MAC + STATUS) so the same slirp path runs.
    fn legacy_device_features(&self) -> u64 {
        // Legacy (0.9.5) drivers see the SAME low-32 feature set as modern ones. In particular Solaris
        // 11.4's `vtionet` takes the legacy path on our transitional id (pci1af4,1000) and REFUSES to
        // attach unless INDIRECT_DESC (bit 28) is offered ("vtio_pcil_init: indirect descriptors are
        // not available (negotiated features: 0) -> vtionet_attach: failed to setup virtio device").
        // It also wants the control-vq MAC set. Reuse the modern low-32 set so legacy vtionet binds
        // exactly like illumos's vioif does. (VERSION_1/bit 32 is modern-only, so it's excluded here.)
        // NET_F_MAC=5, NET_F_STATUS=16, VIRTIO_F_RING_INDIRECT_DESC=28.
        // Legacy 0.9.5 transport: MAC | STATUS | INDIRECT_DESC. Deliberately NOT CTRL_VQ: FreeBSD's
        // vtnet, NetBSD and DragonFly, when they take the legacy transport, mis-handle the extra
        // control virtqueue and fail DHCP ("No DHCPOFFERS received"). Devices that need the control
        // virtqueue (illumos vioif, Solaris vtionet) use the MODERN windows and read device_features()
        // instead, which still advertises CTRL_VQ.
        let low = (1u32 << 5) | (1u32 << 16) | (1u32 << 28);
        low as u64
    }

    /// Serve the legacy 0.9.5 I/O-window register image. Device config (struct virtio_net_config)
    /// begins at 0x14 (no MSI-X vector registers in legacy mode).
    fn legacy_read(&mut self, offset: u64, data: &mut [u8]) {
        let mut img = [0u8; 0x100];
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
                let v = if self.legacy_guestfeat_write == 0 {
                    (self.legacy_guest_features & 0xffff_ffff) as u32
                } else {
                    (self.legacy_guest_features >> 32) as u32
                };
                img[4..8].copy_from_slice(&v.to_le_bytes());
            }
            // 0x08 Guest Page Frame (per-queue, set via Queue Select; read 0)
            0x0c..=0x0d => img[12..14].copy_from_slice(&(QUEUE_MAX as u16).to_le_bytes()),
            0x0e..=0x0f => img[14..16].copy_from_slice(&self.legacy_queue_select.to_le_bytes()),
            0x12 => img[0x12] = self.core.tp.status as u8,
            0x13 => {
                img[0x13] = self.legacy_isr;
                self.legacy_isr = 0; // read clears ISR
                self.legacy_irq = false; // ...and deasserts the level INTx line
            }
            0x14..=0x15 if self.msix_enable => {
                // Transitional legacy layout with MSI-X enabled (virtio 0.9.5 A): 0x14 = config
                // vector, 0x16 = queue vector, device config starts at 0x18. NetBSD's legacy
                // virtio_pci writes/reads these here and aborts attach if they don't round-trip.
                img[0x14..0x16].copy_from_slice(&self.msix_config.to_le_bytes());
            }
            0x16..=0x17 if self.msix_enable => {
                let qi = (self.legacy_queue_select as usize).min(NUM_QUEUES as usize - 1);
                img[0x16..0x18].copy_from_slice(&self.queue_msix_vector[qi].to_le_bytes());
            }
            _ if self.msix_enable && offset >= 0x18 => {
                let cfg = self.core.config_bytes();
                let i = (offset - 0x18) as usize;
                for (k, b) in data.iter_mut().enumerate() {
                    *b = cfg.get(i + k).copied().unwrap_or(0);
                }
                return;
            }
            0x14..=0xff => {
                // Legacy device-specific config (no MSI-X): struct virtio_net_config begins at 0x14.
                let cfg = self.core.config_bytes();
                let i = (offset - 0x14) as usize;
                for (k, b) in data.iter_mut().enumerate() {
                    *b = cfg.get(i + k).copied().unwrap_or(0);
                }
                return;
            }
            _ => {}
        }
        let o = offset as usize;
        for (k, b) in data.iter_mut().enumerate() {
            *b = img.get(o + k).copied().unwrap_or(0);
        }
    }

    /// Apply a legacy 0.9.5 I/O-window write: guest features, per-queue PFN (translates to the core
    /// ring addresses), queue-select, queue-notify (drives TX/RX), status, and ISR-ack.
    fn legacy_write<M: GuestMem>(&mut self, offset: u64, data: &[u8], mem: &M) {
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
                // Mirror into the core so device_features()/driver_features agree.
                self.core.tp.driver_features = self.legacy_guest_features;
            }
            0x08..=0x0b => {
                // Guest Page Frame Number for the currently-selected queue.
                let pfn = v32();
                let qi = (self.legacy_queue_select as usize).min(NUM_QUEUES as usize - 1);
                self.core.queues[qi].set_legacy_pfn(pfn, QUEUE_MAX as u16);
            }
            0x0e..=0x0f => self.legacy_queue_select = Self::u16_at(data),
            0x10..=0x11 => {
                // Queue notify: 0 = receiveq, 1 = transmitq, 2 = control queue. Solaris's vtionet and
                // illumos's vioif issue VIRTIO_NET_CTRL_MAC_ADDR_SET on queue 2 during bring-up; a legacy
                // guest must have that notify serviced (process_ctrl) or the MAC set never completes and
                // the interface stays unconfigured.
                match self.legacy_queue_select {
                    1 => self.core.process_tx(mem),
                    2 => self.core.process_ctrl(mem),
                    _ => self.core.process_rx(mem),
                }
                if self.msix_enable {
                    // MSI-X enabled from the legacy I/O BAR (transitional + NetBSD): raise the
                    // per-queue vectors instead of the level INTx line.
                    self.raise_queue_msix(0);
                    self.raise_queue_msix(1);
                    if self.msix_config < MSIX_ENTRIES as u16 {
                        let e = self.msix_table[self.msix_config as usize];
                        if !e.masked() {
                            let addr = ((e.msg_addr_hi as u64) << 32) | e.msg_addr_lo as u64;
                            if addr != 0 {
                                self.pending_msi.push((addr, e.msg_data));
                            }
                        }
                    }
                } else {
                    // A TX may have produced an in-process reply (DHCP/ARP/forwarder) on RX; a
                    // completed request sets the used bit and asserts INTA.
                    self.legacy_isr |= 1;
                    self.legacy_irq = true;
                }
            }
            0x14..=0x15 if self.msix_enable => {
                let v = Self::u16_at(data);
                self.msix_config = if v < MSIX_ENTRIES as u16 { v } else { 0xffff };
            }
            0x16..=0x17 if self.msix_enable => {
                let v = Self::u16_at(data);
                let qi = (self.legacy_queue_select as usize).min(NUM_QUEUES as usize - 1);
                self.queue_msix_vector[qi] = if v < MSIX_ENTRIES as u16 { v } else { 0xffff };
            }
            0x12 => {
                if !data.is_empty() {
                    self.core.tp.status = data[0] as u32;
                    if self.core.tp.status == 0 {
                        self.core.queues = [crate::virtio_net::Queue::new(), crate::virtio_net::Queue::new(), crate::virtio_net::Queue::new()];
                        self.legacy_queue_select = 0;
                    }
                }
            }
            _ => {}
        }
    }
}

impl PciDeviceInfo for VirtioPciNet {

    fn vendor_id(&self) -> u16 {
        0x1AF4
    }
    fn device_id(&self) -> u16 {
        // qemu presents virtio-net-pci as the TRANSITIONAL id 0x1000, revision 0 (with I/O BAR0 +
        // modern BAR1). Solaris-family drivers (illumos vioif) bind pci1af4,1000. Match that when
        // EASY_HYPERVISOR_NET_TRADITIONAL is set, keeping the modern memory transport/caps.
        if self.legacy_mode || self.is_transitional() {
            return 0x1000;
        }
        0x1041
    }
    fn revision(&self) -> u8 {
        if self.legacy_mode || self.is_transitional() {
            return 0;
        }
        1
    }
    fn subsystem_id(&self) -> u16 {
        if self.legacy_mode || self.is_transitional() {
            return 1;
        }
        0x1041
    }
    fn class(&self) -> (u8, u8, u8) {
        (0x02, 0x00, 0x00)
    } // network, ethernet
    fn bars(&self) -> Vec<Bar> {
        if self.legacy_mode {
            // One legacy 0.9.5 I/O-port BAR0 (register window + virtio_net_config). No MSI-X.
            return vec![Bar::io(LEGACY_IO_BAR_SIZE)];
        }
        if self.no_msix {
            // Modern single-memory-BAR device, INTx only (no MSI-X table BAR).
            return vec![Bar::mem(BAR0_SIZE)];
        }
        if self.is_transitional() {
            // TRUE transitional (qemu virtio-net-pci): legacy I/O BAR0 + modern memory BAR1 + MSI-X BAR2.
            return vec![
                Bar::io(LEGACY_IO_BAR_SIZE),
                Bar::mem(BAR0_SIZE),
                Bar::mem(MSIX_BAR_SIZE),
            ];
        }
        vec![Bar::mem(BAR0_SIZE), Bar::mem(MSIX_BAR_SIZE)]
    }

    fn mmio_read(&mut self, bar: u8, offset: u64, data: &mut [u8]) {
        if self.legacy_mode {
            self.legacy_read(offset, data);
            return;
        }
        // Transitional: BAR0 is the legacy 0.9.5 I/O window (a legacy guest drives it here).
        if self.is_transitional() && bar == 0 {
            self.legacy_read(offset, data);
            return;
        }
        // The MSI-X table (0..0x1000) + PBA (0x1000..0x2000) live on their own BAR.
        if bar as usize == self.msix_bar_index() as usize {
            if offset < MSIX_TABLE_SIZE {
                let bytes = unsafe {
                    core::slice::from_raw_parts(self.msix_table.as_ptr() as *const u8, MSIX_ENTRIES * 16)
                };
                let o = offset as usize;
                for (k, b) in data.iter_mut().enumerate() {
                    *b = bytes.get(o + k).copied().unwrap_or(0);
                }
            } else {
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
                if !data.is_empty() {
                    if self.msix_enable {
                        // MSI-X in use: the ISR byte is unused (virtio 1.2 4.1.5.1.2).
                        data[0] = 0;
                    } else {
                        // Reading ISR acks and deasserts the level INTx (see virtio_pci_gpu for the storm).
                        let v = self.core.tp.interrupt_status;
                        self.core.tp.interrupt_status = 0;
                        self.core.irq_pending = false;
                        self.core.deassert = true;
                        data[0] = v as u8;
                    }
                    for b in data.iter_mut().skip(1) {
                        *b = 0;
                    }
                }
                return;
            }
            o if o >= DEVICE_CFG_OFF && o < DEVICE_CFG_OFF + 0x100 => {
                let cfg = self.core.config_bytes();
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

    fn config_caps(&self) -> Option<Vec<u8>> {
        if self.legacy_mode {
            return None; // legacy: no virtio vendor caps, no MSI-X
        }
        let vbar = self.modern_bar_index();
        let mbar = self.msix_bar_index();
        let cap = |cfg_type: u8, off: u32, len: u32, next: u8| {
            let mut c = vec![0u8; 16];
            c[0] = 0x09; // PCI_CAP_ID_VNDR
            c[1] = next;
            c[2] = 16;
            c[3] = cfg_type;
            c[4] = vbar; // BAR that holds the modern windows
            c[8..12].copy_from_slice(&off.to_le_bytes());
            c[12..16].copy_from_slice(&len.to_le_bytes());
            c
        };
        let mut caps = Vec::new();
        caps.extend_from_slice(&cap(1, COMMON_OFF as u32, 0x40, 0x50));
        {
            let mut c = cap(2, NOTIFY_OFF as u32, 0x100, 0x60);
            c[2] = 20;
            c.extend_from_slice(&1u32.to_le_bytes()); // notify_off_multiplier
            caps.extend_from_slice(&c);
        }
        let isr_at = 0x50 + 20; // 0x64
        let dev_at = isr_at + 16; // 0x74
        let notify_next_pos = 0x50 - 0x40 + 1;
        caps[notify_next_pos] = isr_at as u8;
        caps.extend_from_slice(&cap(3, ISR_OFF as u32, 0x100, dev_at as u8));
        if self.no_msix {
            // Terminate the chain at the device cap (next = 0): no MSI-X capability at all.
            caps.extend_from_slice(&cap(4, DEVICE_CFG_OFF as u32, 0x100, 0x00));
            return Some(caps);
        }
        caps.extend_from_slice(&cap(4, DEVICE_CFG_OFF as u32, 0x100, MSIX_CAP_AT));
        // MSI-X capability (PCI 3.0 6.8.2), LAST in the chain.
        {
            let mut c = vec![0u8; 12];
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
            let tbl: u32 = (mbar as u32) | (((MSIX_TABLE_BAR_OFFSET as u32) >> 3) << 3);
            c[4..8].copy_from_slice(&tbl.to_le_bytes());
            let pba: u32 = (mbar as u32) | (((MSIX_PBA_BAR_OFFSET as u32) >> 3) << 3);
            c[8..12].copy_from_slice(&pba.to_le_bytes());
            caps.extend_from_slice(&c);
        }
        Some(caps)
    }

    fn config_read(&self, off: u8) -> Option<u8> {
        if self.legacy_mode || self.no_msix {
            return None; // no MSI-X cap in these modes
        }
        let mbar = self.msix_bar_index();
        if off >= MSIX_CAP_AT && off < MSIX_CAP_AT + 12 {
            let mut c = [0u8; 12];
            c[0] = 0x11;
            c[1] = 0x00;
            let mut mc: u16 = (MSIX_ENTRIES as u16) - 1;
            if self.msix_function_mask {
                mc |= 1 << 14;
            }
            if self.msix_enable {
                mc |= 1 << 15;
            }
            c[2..4].copy_from_slice(&mc.to_le_bytes());
            let tbl: u32 = (mbar as u32) | (((MSIX_TABLE_BAR_OFFSET as u32) >> 3) << 3);
            c[4..8].copy_from_slice(&tbl.to_le_bytes());
            let pba: u32 = (mbar as u32) | (((MSIX_PBA_BAR_OFFSET as u32) >> 3) << 3);
            c[8..12].copy_from_slice(&pba.to_le_bytes());
            return Some(c[(off - MSIX_CAP_AT) as usize]);
        }
        None
    }

    fn config_write(&mut self, off: u8, val: u8) {
        // Message Control lives at MSIX_CAP_AT+2 .. +4 (table-size bits RO; enable/mask in high byte).
        if off == MSIX_CAP_AT + 3 {
            self.msix_enable = val & 0x80 != 0;
            self.msix_function_mask = val & 0x40 != 0;
        }
    }

    fn gsi(&self) -> Option<u32> {
        if self.legacy_mode {
            return Some(self.core.gsi); // legacy INTx line (ACPI _PRT dev 5 pin INTA)
        }
        // Keep an INTx GSI as a fallback; when the guest enables MSI-X it is unused.
        Some(self.core.gsi)
    }
    fn interrupt_pin(&self) -> u8 {
        1
    } // INTA
    fn irq_actions(&mut self) -> (bool, bool) {
        // In the transitional shape a guest that took the LEGACY I/O BAR (e.g. FreeBSD's vtnet when it
        // sees revision 0) expects level INTx from the legacy ISR path, exactly like pure legacy mode.
        if self.legacy_mode || (self.is_transitional() && !self.msix_enable) {
            // Level INTx with a proper assert/deassert edge: assert once when a completion is pending,
            // then deassert once the guest acks (reads ISR -> legacy_irq cleared). Without the deassert
            // edge the level line stays high and livelocks the guest's interrupt handler.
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
        if self.msix_enable {
            return (false, false); // MSI-X in use; INTx line stays quiet.
        }
        let assert = self.core.irq_pending && !self.core.deassert;
        let deassert = std::mem::take(&mut self.core.deassert);
        if deassert {
            self.core.irq_pending = false;
        }
        (assert, deassert)
    }

    fn take_pending_msi(&mut self) -> Option<(u64, u32)> {
        if self.pending_msi.is_empty() {
            None
        } else {
            Some(self.pending_msi.remove(0))
        }
    }

    fn poll_net(&mut self, mem: &crate::GuestMem) -> bool {
        let mut delivered = self.core.pump_forwarder(mem);
        // Flush any frames stranded in rx_pending (e.g. a DHCP OFFER produced during TX while the
        // guest's RX ring was momentarily empty). Without this they wait for the guest's NEXT
        // transmit, which starves DHCP: the guest is waiting for exactly this reply.
        if self.core.flush_rx(mem) {
            delivered = true;
        }
        if delivered {
            if self.legacy_mode {
                // Legacy INTx: a delivered RX frame must raise the used bit + assert INTA.
                self.legacy_isr |= 1;
                self.legacy_irq = true;
            } else {
                // Asynchronous host->guest delivery (allocated without a guest TX notify): raise the
                // receiveq completion ourselves when MSI-X is in use.
                self.raise_queue_msix(0);
            }
        }
        delivered
    }
}

impl<M: GuestMem> PciDevice<M> for VirtioPciNet {
    fn mmio_write(&mut self, bar: u8, offset: u64, data: &[u8], mem: &M) {
        if self.legacy_mode {
            self.legacy_write(offset, data, mem);
            return;
        }
        if self.is_transitional() && bar == 0 {
            self.legacy_write(offset, data, mem);
            return;
        }
        if bar as usize == self.msix_bar_index() as usize {
            if offset < MSIX_TABLE_SIZE {
                let bytes = unsafe {
                    core::slice::from_raw_parts_mut(self.msix_table.as_mut_ptr() as *mut u8, MSIX_ENTRIES * 16)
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
                self.write_common(o - COMMON_OFF, data)
            }
            o if o >= NOTIFY_OFF && o < NOTIFY_OFF + 0x100 => {
                // Queue notify: the written u16 value is the virtqueue index (0=rx, 1=tx). After
                // servicing, raise that queue's MSI-X vector if the guest enabled MSI-X + mapped one
                // (otherwise the INTx path in irq_actions delivers it).
                let idx = Self::u16_at(data) as u32;
                self.core.tp.queue_sel = idx;
                let _ = self.core.write(0x050, &idx.to_le_bytes(), mem);
                // The loopback/slirp path answers DHCP/ARP during TX processing by enqueueing
                // replies on the RECEIVE queue (0). Under MSI-X the guest only gets woken by the
                // vector of a queue whose used ring advanced, so raising only the notified (TX)
                // queue's vector left RX completions un-interrupted and the guest rarely polled
                // them (OpenBSD re-DISCOVERed forever, Linux/BSD merely slow). Raise BOTH queues'
                // vectors after a notify: harmless if one didn't advance, correct when it did.
                self.raise_queue_msix(0);
                self.raise_queue_msix(1);
            }
            _ => {}
        }
    }

}


#[cfg(test)]
mod tests {
    use super::*;
    use crate::pci::PciBridge;

    #[test]
    fn ids_and_caps() {
        // Default is qemu's virtio-net-pci shape: transitional id 0x1000, rev 0.
        let mut br: PciBridge = PciBridge::new();
        br.add(0, 5, 0, Box::new(VirtioPciNet::new(18)));
        let id = br.read_config(0, 5, 0, 0x00, 4);
        assert_eq!(id & 0xffff, 0x1AF4);
        assert_eq!((id >> 16) & 0xffff, 0x1000, "virtio-net transitional (qemu default)");
        let cls = br.read_config(0, 5, 0, 0x0a, 2);
        assert_eq!(cls & 0xff, 0x00, "subclass ethernet");
        assert_eq!((cls >> 8) & 0xff, 0x02, "class network");
        assert_eq!(br.read_config(0, 5, 0, 0x34, 1) & 0xff, 0x40);
        // MSI-X capability present at 0x84.
        assert_eq!(br.read_config(0, 5, 0, 0x84, 1) & 0xff, 0x11, "MSI-X cap id");
    }
}
