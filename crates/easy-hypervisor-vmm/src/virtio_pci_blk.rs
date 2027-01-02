//! A modern virtio-pci block device (virtio 1.2 chapter 4.1), reusing the block request logic.
//!
//! This is the PCI transport for the same virtio-blk the microvm exposes over mmio. Layout matches
//! qemu's virtio-pci modern device: a BAR0 memory window holding the CAP_COMMON_CFG, CAP_NOTIFY_CFG,
//! CAP_ISR_CFG and CAP_DEVICE_CFG structures, with four PCI vendor capabilities (type 1/2/3/4) in
//! config space (starting at 0x40) pointing at those offsets. The Linux `virtio_pci` driver reads the
//! caps, programs the common-cfg queue registers, and drives the queue - so this is a real PCI virtio
//! device, not a stub.



use crate::pci::{Bar, PciDevice, PciDeviceInfo};
use crate::virtio_pci_common::{
    self as pc, CommonCfg, CommonWrite, MsixEntry, MsixState, QueueSnap,
};
use crate::virtio_ring;
use crate::hv::GuestMem;

mod legacy;

use crate::virtio_pci_blk_proto::{self as proto, Desc, SECTOR};
#[cfg(test)]
use crate::virtio_pci_blk_proto::{VIRTIO_BLK_T_IN, VIRTQ_DESC_F_NEXT, VIRTQ_DESC_F_WRITE};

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
const MSIX_ENTRIES: usize = 2; // vector 0 = config, vector 1 = the (single) virtqueue
const MSIX_PBA_SIZE: u64 = 0x1000;
const MSIX_BAR_SIZE: u64 = MSIX_PBA_BAR_OFFSET + MSIX_PBA_SIZE;

const QUEUE_MAX: u16 = 128;

#[derive(Default, Clone)]
struct Queue {
    num: u16,
    ready: bool,
    desc: u64,
    avail: u64,
    used: u64,
    last_avail: u16,
    notify_off: u16,
    /// VIRTIO_F_RING_PACKED negotiated: this queue uses the packed ring layout.
    packed: bool,
    /// Packed ring cursors (avail slot/wrap, used slot/wrap) - unused in split mode.
    avail_idx: u16,
    avail_wrap: bool,
    used_idx: u16,
    used_wrap: bool,
}

impl Queue {
    /// Build the shared `Ring` view over this queue for packed walker calls.
    fn ring_view(&self) -> virtio_ring::Ring {
        let mut r = virtio_ring::Ring::new();
        r.set_num(self.num as u32);
        r.desc = self.desc;
        r.avail = self.avail;
        r.used = self.used;
        r.set_packed();
        r.set_ready(self.ready);
        r.set_packed_cursors(self.avail_idx, self.avail_wrap, self.used_idx, self.used_wrap);
        r
    }
    /// Copy the cursors back from a `Ring` after walking packing chains.
    fn sync_from_ring(&mut self, r: &virtio_ring::Ring) {
        let (a, aw, u, uw) = r.packed_cursors();
        self.avail_idx = a;
        self.avail_wrap = aw;
        self.used_idx = u;
        self.used_wrap = uw;
    }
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
    /// Virtqueues (1..=8). MQ is offered when >1.
    queues: Vec<Queue>,
    num_queues: u16,
    queue_select: u16,
    // interrupt (MSI-X only; legacy INTx GSI is intentionally not stored/used)
    wce: bool,
    /// Shared MSI-X state (table on the MSI-X BAR, cap at 0x84, 1 config + num_queues vectors).
    msix: MsixState,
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
    /// Dedicated io_uring block worker (raw disks): when installed, QUEUE_NOTIFY is forwarded to the
    /// worker via a KVM ioeventfd and the vCPU never blocks on disk I/O. Mirrors VirtioBlkMmio.
    #[cfg(feature = "dev-virtio-blk")]
    /// One io_uring worker per virtqueue (Cloud Hypervisor model: each queue has its own thread).
    /// `workers[q]` serves queue `q`; installed at VM startup in queue order.
    workers: Vec<Option<crate::virtio_blk_worker::BlkWorker>>,
    /// P5 device process isolation: backend child process instead of the thread worker.
    #[cfg(unix)]
    blk_proc: Option<crate::virtio_blk_worker::BackendProc>,
    /// Pending MSI to deliver when the worker completes a batch (taken by the run loop's
    /// drain_pci_msi). Separate from `pending_msi` so a worker completion never clobbers a BAR-write MSI.
    worker_msi: Option<(u64, u32)>,
    /// Per-queue last worker used_seq for which an MSI was armed (avoids re-signalling every exit).
    worker_armed_seq: Vec<u32>,
    /// MSI-X configuration generation (bumped on enable / table / vector writes) so the run loop's
    /// direct-irqfd sync refreshes the KVM route + IRQFD when the guest reprograms MSI-X.
    irq_gen: u64,
    /// Restored from a snapshot: the source's async backend had an unacknowledged completion
    /// (used_seq != acked_seq), so resume must re-raise the queue interrupt even though this
    /// process's fresh backend starts at seq 0/0.
    restored_unacked: bool,
    /// Per-queue direct-irqfd eventfd (created by `set_direct_irq(q, true)`, fd handed to the
    /// worker for queue q through `worker.shared.direct_irq_fd`; KVM injects that queue's MSI-X
    /// directly). One eventfd per queue: with virtio-blk MQ each queue has its own MSI-X vector and
    /// its own worker, so a shared single eventfd would signal only the first queue's irqfd (the
    /// other queue's completions were then never delivered via direct irqfd, and an MSI-X route can
    /// only be registered for one GSI per irqfd — MQ with 2 vCPUs stalled at ~1-20k IOPS
    /// intermittently). Kept alive for the device lifetime so a worker write racing a route
    /// teardown never hits a reused fd.
    direct_irq_efds: Vec<Option<crate::sys::EventFd>>,
    /// Per-queue direct-irqfd active flags (the worker for q signals `direct_irq_efds[q]`).
    direct_irq_on: Vec<bool>,
    /// GSI the legacy INTx line asserts on (ACPI _PRT dev 2 pin INTA).
    gsi: u32,
    /// Legacy INTx pending (set on completion; cleared when the guest reads ISR).
    legacy_irq: bool,
    /// Whether the level INTx line is currently asserted (emit a deassert edge on ack).
    legacy_irq_asserted: bool,
    /// Last time the INTx line was re-asserted (level re-assert throttle, like AHCI).
    /// Interrupt fallback policy (`[irq]`): INTx is exposed/driven only when allow_intx is set.
    irq: crate::pci::IrqPolicy,
    /// virtio-iommu translation for this device: (PCI BDF endpoint, shared state). When set the
    /// device advertises VIRTIO_F_ACCESS_PLATFORM and translates every DMA access via IommuMem.
    iommu: Option<(u32, std::sync::Arc<std::sync::Mutex<crate::virtio_iommu::IommuState>>)>,
    /// evio-blk multi-volume table (Phase G): volume id -> backend disk. Volume 0 is `disk`.
    volumes: std::collections::BTreeMap<u32, Box<dyn crate::disk::Disk>>,
    /// Volume ids mounted read-only.
    readonly_vols: std::collections::BTreeSet<u32>,
}

/// Legacy virtio-0.9.5 I/O-port BAR size (register window + device config from 0x14).
const LEGACY_IO_BAR_SIZE: u64 = 0x80;

impl VirtioPciBlk {
    /// A TRUE transitional virtio-blk-pci (qemu's default shape): device id 0x1001, revision 0, with
    /// BOTH a legacy 0.9.5 I/O BAR0 *and* the modern memory windows + MSI-X. A legacy-only driver (e.g.
    /// DragonFly's virtio_pci, which binds ids 0x1000..0x103F at revision 0 and maps BAR0 as I/O) takes
    /// the legacy window; modern drivers (Linux/NetBSD/FreeBSD/OpenBSD/illumos/OVMF's Virtio10Dxe) take
    /// the modern windows via the vendor capabilities. One device, no per-OS configuration.
    fn is_transitional(&self) -> bool {
        // Modern-only device (0x1042, rev 1): no legacy 0.9.5 I/O BAR, no INTx. The transitional
        // qemu-default shape is a separate device, `virtio-blk-legacy` (virtio_pci_blk_legacy.rs).
        false
    }
    /// Memory BAR index of the modern windows (shared layout rule; see virtio_pci_common).
    fn modern_bar_index(&self) -> u8 {
        pc::modern_bar_index(self.is_transitional())
    }
    /// BAR index of the MSI-X table+PBA (shared layout rule; see virtio_pci_common).
    fn msix_bar_index(&self) -> u8 {
        pc::msix_bar_index(self.is_transitional())
    }

    /// Multi-queue constructor: `queues` virtqueues (1..=8); >1 offers VIRTIO_BLK_F_MQ and
    /// reports num_queues in config space. Each queue has its own ring/cursor and MSI-X vector.
    pub fn new_mq(disk: Box<dyn crate::disk::Disk>, gsi: u32, queues: u16) -> std::io::Result<Self> {
        let nq = queues.clamp(1, 8);
        let mut d = Self::new(disk, gsi)?;
        d.num_queues = nq;
        d.queues = (0..nq as usize).map(|qi| Queue { notify_off: qi as u16, ..Default::default() }).collect();
        // One config vector (0) + one per queue.
        let entries = 1 + nq as usize;
        d.msix.table = vec![MsixEntry::default(); entries];
        d.msix.queue_vectors = vec![0xffff; entries];
        Ok(d)
    }

    pub fn new(disk: Box<dyn crate::disk::Disk>, gsi: u32) -> std::io::Result<Self> {
        // Capacity MUST be the guest-visible virtual size (qcow2 virtual_size), not the host file
        // length: for a qcow2 the file is the compressed container, and OVMF/the guest address the
        // virtual disk. The Disk trait hides which format backs it.
        let len = disk.len();
        let legacy_mode = false; // modern-only device; see virtio_pci_blk_legacy.rs
        Ok(VirtioPciBlk {
            disk,
            capacity_sectors: len / SECTOR,
            device_feature_select: 0,
            guest_feature_select: 0,
            driver_features: 0,
            device_status: 0,
            config_generation: 0,
            queues: vec![Queue { notify_off: 0, ..Default::default() }],
            num_queues: 1,
            queue_select: 0,
            wce: true,
            msix: MsixState::new(pc::msix_bar_index(false), 0x84, MSIX_ENTRIES, MSIX_ENTRIES),
            legacy_devfeat_read: 0,
            legacy_guestfeat_write: 0,
            legacy_guest_features: 0,
            legacy_queue_select: 0,
            legacy_pfn: 0,
            legacy_isr: 0,
            legacy_cfg_vector: 0xffff,
            legacy_queue_vector: 0xffff,
            workers: Vec::new(),
            #[cfg(unix)]
            blk_proc: None,
            worker_msi: None,
            worker_armed_seq: Vec::new(),
            irq_gen: 0,
            restored_unacked: false,
            direct_irq_efds: Vec::new(),
            direct_irq_on: Vec::new(),
            legacy_mode,
            gsi,
            legacy_irq: false,
            legacy_irq_asserted: false,
            irq: crate::pci::IrqPolicy::default(),
            iommu: None,
            volumes: std::collections::BTreeMap::new(),
            readonly_vols: std::collections::BTreeSet::new(),
        })
    }

    fn device_features(&self) -> u32 {
        let f = proto::device_features(
            self.device_feature_select,
            self.num_queues,
            self.iommu.is_some(),
            crate::virtio_core::packed_offer(),
        );
        f
    }

    /// Currently selected queue index (clamped to the configured queue count).
    fn qidx(&self) -> usize {
        (self.queue_select as usize).min(self.queues.len().saturating_sub(1))
    }

    fn device_config_bytes(&self) -> Vec<u8> {
        proto::device_config_bytes(self.capacity_sectors, self.wce, self.num_queues)
    }
}

impl PciDeviceInfo for VirtioPciBlk {
    fn add_volume(&mut self, id: u32, disk: Box<dyn crate::disk::Disk>, read_only: bool) -> bool {
        VirtioPciBlk::add_volume(self, id, disk, read_only)
    }
    fn remove_volume(&mut self, id: u32) -> bool {
        VirtioPciBlk::remove_volume(self, id)
    }
    fn volume_ids(&self) -> Vec<u32> {
        VirtioPciBlk::volume_ids(self)
    }
    fn set_iommu(
        &mut self,
        endpoint: u32,
        state: std::sync::Arc<std::sync::Mutex<crate::virtio_iommu::IommuState>>,
    ) {
        self.iommu = Some((endpoint, state));
    }
    fn iommu_binding(
        &self,
    ) -> Option<(u32, std::sync::Arc<std::sync::Mutex<crate::virtio_iommu::IommuState>>)> {
        self.iommu.clone()
    }
    fn iommu_kind(&self) -> Option<&'static str> {
        Some("virtio-blk")
    }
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
        // qemu's modern virtio-blk-pci (1af4:1042, rev 1) carries SUBSYS 1af4:1100 (the virtio
        // subsystem id for block: type 2 << 8 | 0x1000? in practice 0x1100). Windows' viostor.inf
        // matches PCI\VEN_1AF4&DEV_1042&SUBSYS_11001AF4&REV_01; reporting 0x1042 here meant Setup
        // never bound viostor and showed "Install driver to show hardware". OVMF's Virtio10Dxe
        // only requires SubsystemID >= 0x40, which 0x1100 satisfies.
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
            // TRUE transitional (qemu virtio-blk-pci): legacy I/O BAR0 + modern memory BAR1 + MSI-X BAR2.
            return vec![
                Bar::io(LEGACY_IO_BAR_SIZE),
                Bar::mem(MODERN_BAR_SIZE),
                Bar::mem(MSIX_BAR_SIZE),
            ];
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
        // Transitional: BAR0 is the legacy 0.9.5 I/O window (a legacy guest drives it here).
        if self.is_transitional() && bar == 0 {
            self.legacy_read(offset, data);
            return;
        }
        // The MSI-X table (offset 0..0x1000) + PBA (0x1000..0x2000) live on their own BAR.
        if bar as usize == self.msix_bar_index() as usize {
            self.msix.bar_read(offset, data);
            return;
        }
        match pc::classify(offset) {
            pc::Window::Common(o) => self.read_common(o, data),
            pc::Window::DeviceCfg(i) => {
                let cfg = self.device_config_bytes();
                pc::serve_bytes(&cfg, i as usize, data);
            }
            pc::Window::Isr(_) => {
                if !data.is_empty() {
                    if self.msix.enable {
                        data[0] = 0; // MSI-X in use: ISR unused (virtio 1.2 4.1.5.1.2)
                    } else {
                        // INTx fallback: reading ISR acknowledges and deasserts the line.
                        data[0] = self.legacy_isr;
                        self.legacy_isr = 0;
                        self.legacy_irq = false;
                    }
                    // Acknowledge the async worker's completion batch. The guest reads ISR (or, in
                    // MSI-X mode, the driver still reads it as part of the modern ISR handshake)
                    // once per completion; without this `poll_pci_dma` re-armed the MSI on EVERY
                    // vCPU exit after the first worker completion (per-exit signal_msi + kick_bsp).
                    self.ack_backend();
                }
            }
            // NOTIFY reads as zero; anything else 0.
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
        Some(pc::build_caps(
            self.modern_bar_index(),
            self.msix_bar_index(),
            self.msix.table.len() as u16,
            self.msix.enable,
            self.msix.function_mask,
            true,
        ))
    }

    fn gsi(&self) -> Option<u32> {
        // INTx is exposed only when the `[irq]` policy explicitly enables the INTx fallback.
        if !self.irq.allow_intx {
            return None;
        }
        if self.legacy_mode || self.is_transitional() || !self.msix.enable {
            return Some(self.gsi); // INTx line, routed via ACPI _PRT (dev 2, pin INTA)
        }
        None
    }
    fn interrupt_pin(&self) -> u8 {
        if self.irq.allow_intx { 1 } else { 0 } // INTA
    }
    fn irq_actions(&mut self) -> (bool, bool) {
        if !self.irq.allow_intx {
            return (false, false);
        }
        if !self.msix.enable {
            // Level INTx: the legacy IRQ line mirrors legacy_irq; inject_irq is idempotent.
            return (self.legacy_irq, !self.legacy_irq);
        }
        (false, false)
    }
    fn intx_level(&self) -> bool {
        self.irq.allow_intx && !self.msix.enable && self.legacy_irq
    }
    fn take_pending_msi(&mut self) -> Option<(u64, u32)> {
        self.msix.take_pending().or_else(|| self.worker_msi.take())
    }
    fn wants_pci_poll(&self) -> bool {
        true
    }
    fn poll_pci_dma(&mut self, _mem: &crate::virtio_iommu::DmaView<'_>) -> bool {
        // The dedicated io_uring worker posts its own used-ring entries and sets its `pending_msi`
        // (arming a used_seq counter); the run loop's drive_irq_lines calls us each pass to turn
        // an unacknowledged completion into an MSI-X message. With a worker installed, the notify
        // vmexit is bypassed by the KVM ioeventfd, so this is the only place the MSI is raised.
        if self.worker_armed_seq.len() < self.workers.len() {
            self.worker_armed_seq.resize(self.workers.len(), 0);
        }
        let mut pending_q: Option<usize> = None;
        for (qi, w) in self.workers.iter().enumerate() {
            let Some(w) = w.as_ref() else { continue };
            if self.irq_offloaded(qi) {
                // The worker already signalled the direct irqfd for this queue; do NOT also
                // raise a software MSI (double interrupt per completion).
                continue;
            }
            let seq = w.shared.used_seq.load(std::sync::atomic::Ordering::SeqCst);
            let acked = w.shared.acked_seq.load(std::sync::atomic::Ordering::SeqCst);
            if seq != acked && seq != self.worker_armed_seq[qi] {
                // Arm at most once per completion batch PER QUEUE (MQ: each queue has its own
                // MSI-X vector; a shared armed counter starved the second queue's completions).
                self.worker_armed_seq[qi] = seq;
                pending_q = Some(qi);
                break;
            }
        }
        let Some(qi) = pending_q else { return false; };
        if self.msix.enable && !self.msix.function_mask {
            if let Some(msg) = self.msix.msi_for_queue(qi) {
                self.worker_msi = Some(msg);
                return true;
            }
        }
        if self.irq.allow_intx {
            self.legacy_isr |= 1;
            self.legacy_irq = true;
            return true;
        }
        false
    }
    fn blk_worker_fds(&self) -> Option<(crate::RawFd, Option<crate::RawFd>)> {
        self.worker_fds()
    }
    fn completion_signal(&self) -> Option<crate::defer::EventSignal> {
        self.workers.iter().flatten().next().map(|w| w.completion_signal()).or_else(|| {
            #[cfg(unix)]
            { self.blk_proc.as_ref().map(|p| p.completion_signal()) }
            #[cfg(not(unix))]
            { None }
        })
    }
    fn install_blk_worker(&mut self, q: usize, w: crate::virtio_blk_worker::BlkWorker) {
        self.install_worker(q, w);
    }
    fn blk_queue_count(&self) -> usize {
        self.queues.len()
    }
    #[cfg(unix)]
    fn install_blk_proc(&mut self, p: crate::virtio_blk_worker::BackendProc) {
        self.install_proc(p);
    }
    #[cfg(unix)]
    fn blk_backend_notify_fd(&self) -> Option<crate::RawFd> {
        self.blk_proc.as_ref().map(|p| p.notify_fd())
    }
    fn ioevent_specs(&self) -> Vec<(u8, u64, u32, crate::RawFd)> {
        // One KVM ioeventfd per queue: the guest writes the queue index (u16) at
        // NOTIFY_OFF + queue * 4 (notify_off_multiplier = 4), so datamatch = queue index.
        if !self.has_backend() || self.legacy_mode {
            return Vec::new();
        }
        let bar = self.modern_bar_index();
        let mut out = Vec::new();
        for (qi, w) in self.workers.iter().enumerate() {
            if let Some(fd) = w.as_ref().and_then(|w| w.kick_fd()) {
                out.push((bar, pc::notify_off_for_queue(qi as u32), qi as u32, fd));
            }
        }
        #[cfg(unix)]
        if out.is_empty() {
            if let Some(p) = self.blk_proc.as_ref() {
                if let Some(fd) = p.kick_fd() {
                    out.push((bar, pc::notify_off_for_queue(0), 0u32, fd));
                }
            }
        }
        out
    }
    fn supports_direct_irq(&self) -> bool {
        // Direct irqfd: the io_uring worker writes the queue's MSI-X eventfd itself and KVM injects
        // the guest's vector (no run-loop software MSI + kick_bsp per completion). Earlier this
        // was slower only because poll_pci_dma ALSO armed a software MSI for the same completion
        // (double interrupt); with the poll path skipping offloaded queues it is a clear win at
        // high completion rates.
        self.has_backend() && !self.legacy_mode
    }
    fn direct_irq_generation(&self) -> u64 {
        self.irq_gen
    }
    fn direct_irq_targets(&self) -> Vec<Option<(u64, u32)>> {
        if !self.has_backend() {
            return Vec::new();
        }
        // One target per queue: with MQ each queue has its own MSI-X vector and its own worker.
        self.workers
            .iter()
            .enumerate()
            .map(|(q, _)| self.msix.msi_for_queue(q))
            .collect()
    }
    fn set_direct_irq(&mut self, q: usize, on: bool) -> Option<crate::RawFd> {
        if q >= self.workers.len() || !self.has_backend() {
            return None;
        }
        if self.direct_irq_efds.len() <= q {
            self.direct_irq_efds.resize_with(q + 1, || None);
            self.direct_irq_on.resize(q + 1, false);
        }
        if on {
            if self.direct_irq_efds[q].is_none() {
                self.direct_irq_efds[q] = crate::sys::EventFd::new(crate::sys::EFD_NONBLOCK).ok();
            }
            let fd = self.direct_irq_efds[q].as_ref()?.as_raw_fd();
            // Queue 0 is the one served by the P5 child process (blk_proc is single-queue).
            if q == 0 {
                #[cfg(unix)]
                if let Some(p) = self.blk_proc.as_ref() { p.set_direct_irq_fd(fd); }
            }
            if let Some(w) = self.workers.get(q).and_then(|w| w.as_ref()) {
                w.shared.direct_irq_fd.store(fd as i32, std::sync::atomic::Ordering::Release);
            }
            self.direct_irq_on[q] = true;
            Some(fd)
        } else {
            if q == 0 {
                #[cfg(unix)]
                if let Some(p) = self.blk_proc.as_ref() { p.set_direct_irq_fd(-1); }
            }
            if let Some(w) = self.workers.get(q).and_then(|w| w.as_ref()) {
                w.shared.direct_irq_fd.store(-1, std::sync::atomic::Ordering::Release);
            }
            self.direct_irq_on[q] = false;
            None
        }
    }
    fn irq_offloaded(&self, q: usize) -> bool {
        self.direct_irq_on.get(q).copied().unwrap_or(false)
    }
    fn set_irq_offloaded(&mut self, _q: usize, _active: bool) {}
    fn reset(&mut self) {
        self.reset_device();
    }

    /// Serve the live MSI-X capability bytes (esp. the Message Control enable/function-mask bits the
    /// OS writes) and accept writes to them. The rest of the capability chain is static (config_caps).
    fn config_read(&self, off: u8) -> Option<u8> {
        if self.legacy_mode {
            return None; // no MSI-X cap in legacy mode
        }
        self.msix.read_cap(off)
    }

    fn config_write(&mut self, off: u8, val: u8) {
        if self.msix.write_cap(off, val) {
            self.irq_gen = self.irq_gen.wrapping_add(1);
        }
    }

    fn prepare_snapshot(&mut self) {
        self.prepare_snapshot_impl();
    }
    fn resume_after_snapshot(&mut self) {
        self.resume_after_snapshot_impl();
    }

    fn snapshot_state(&self) -> Option<Vec<u8>> {
        let mut w = crate::snapshot::W::new();
        w.u32(self.device_feature_select);
        w.u32(self.guest_feature_select);
        w.u64(self.driver_features);
        w.u8(self.device_status);
        w.u8(self.config_generation);
        w.bool(self.wce);
        // Shared MSI-X snapshot state (virtio_pci_common::write_msix_state): config vector,
        // enable, function mask, table, queue vectors, pending MSIs — same helper as the generic
        // VirtioPci / virtio-net / virtio-gpu shells. A 0xA5 marker distinguishes this layout from
        // the legacy blk layout (which wrote enable/mask/table/vectors/pending inline) so old
        // EESNAP blobs still restore.
        w.u8(0xA5);
        pc::write_msix_state(&mut w, &self.msix);
        w.u16(self.num_queues);
        w.u16(self.queue_select);
        w.u32(self.queues.len() as u32);
        for q in &self.queues {
            pc::write_legacy_queue(&mut w, q.num, q.ready, q.desc, q.avail, q.used, q.last_avail, q.notify_off);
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
        // Trailing packed-queue extension (older snapshots end before this marker).
        w.u32(self.queues.len() as u32);
        for q in &self.queues {
            w.bool(q.packed);
            let (a, aw, u, uw) = (q.avail_idx, q.avail_wrap, q.used_idx, q.used_wrap);
            w.u16(a); w.bool(aw); w.u16(u); w.bool(uw);
        }
        // Trailing async-backend completion flag: true when the quiesced backend posted a used
        // entry the guest had not acknowledged yet, so a restored process must re-raise the
        // completion interrupt (the worker's used_seq/acked_seq are process-local).
        let unacked = {
            #[cfg(unix)]
            { self.backend_seq().map(|(s, a)| s != a).unwrap_or(false) }
            #[cfg(not(unix))]
            { self.workers.iter().flatten().any(|w| w.shared.used_seq.load(std::sync::atomic::Ordering::SeqCst) != w.shared.acked_seq.load(std::sync::atomic::Ordering::SeqCst)) }
        };
        w.bool(unacked);
        Some(w.finished())
    }
    fn restore_state(&mut self, b: &[u8]) -> bool {
        let mut r = crate::snapshot::R::new(b);
        let (Some(dfs), Some(gfs), Some(df)) = (r.u32(), r.u32(), r.u64()) else { return false; };
        let (Some(ds), Some(cg)) = (r.u8(), r.u8()) else { return false; };
        let Some(wce) = r.bool() else { return false; };
        // Two layouts: current (0xA5 marker + shared MSI-X state via read_msix_state) and legacy
        // (enable, mask, table, queue_vectors, queues, pending inline).
        let msix_pos = r.1;
        let shared = if r.u8() == Some(0xA5) {
            pc::read_msix_state(&mut r, self.msix.table.len())
        } else {
            r = crate::snapshot::R::new(&b[msix_pos..]);
            None
        };
        let (mc, me, mfm, table, qvecs, nq, qs, qv, pending_msi, ldr, lgw, lgf, lqs, lpfn, lisr, lcv, lqv, lm, gsi, lirq, lia) =
            if let Some((mc, me, mfm, table, qvecs, pmsi)) = shared {
                let (Some(nq), Some(qs)) = (r.u16(), r.u16()) else { return false; };
                let Some(nlen) = r.u32() else { return false; };
                let mut qv = Vec::with_capacity(nlen as usize);
                for _ in 0..nlen {
                    let Some((num, ready, desc, avail, used, last_avail, notify_off)) = pc::read_legacy_queue(&mut r) else { return false; };
                    qv.push(Queue { num, ready, desc, avail, used, last_avail, notify_off, ..Default::default() });
                }
                if qv.is_empty() { qv.push(Queue::default()); }
                let (Some(ldr), Some(lgw), Some(lgf)) = (r.u8(), r.u8(), r.u64()) else { return false; };
                let (Some(lqs), Some(lpfn), Some(lisr)) = (r.u16(), r.u32(), r.u8()) else { return false; };
                let (Some(lcv), Some(lqv)) = (r.u16(), r.u16()) else { return false; };
                let (Some(lm), Some(gsi), Some(lirq), Some(lia)) = (r.bool(), r.u32(), r.bool(), r.bool()) else { return false; };
                (mc, me, mfm, table, qvecs, nq, qs, qv, pmsi, ldr, lgw, lgf, lqs, lpfn, lisr, lcv, lqv, lm, gsi, lirq, lia)
            } else {
                let (Some(me), Some(mfm)) = (r.bool(), r.bool()) else { return false; };
                let mut table = self.msix.table.clone();
                if !pc::read_msix(&mut r, &mut table) { return false; }
                let Some(nvec) = r.u32() else { return false; };
                let mut qvecs = Vec::with_capacity(nvec as usize);
                for _ in 0..nvec { let Some(v) = r.u16() else { return false; }; qvecs.push(v); }
                let (Some(nq), Some(qs)) = (r.u16(), r.u16()) else { return false; };
                let Some(nlen) = r.u32() else { return false; };
                let mut qv = Vec::with_capacity(nlen as usize);
                for _ in 0..nlen {
                    let Some((num, ready, desc, avail, used, last_avail, notify_off)) = pc::read_legacy_queue(&mut r) else { return false; };
                    qv.push(Queue { num, ready, desc, avail, used, last_avail, notify_off, ..Default::default() });
                }
                if qv.is_empty() { qv.push(Queue::default()); }
                let Some(ph) = r.u8() else { return false; };
                let pending_msi = if ph != 0 {
                    let (Some(a), Some(d)) = (r.u64(), r.u32()) else { return false; };
                    vec![(a, d)]
                } else { Vec::new() };
                let (Some(ldr), Some(lgw), Some(lgf)) = (r.u8(), r.u8(), r.u64()) else { return false; };
                let (Some(lqs), Some(lpfn), Some(lisr)) = (r.u16(), r.u32(), r.u8()) else { return false; };
                let (Some(lcv), Some(lqv)) = (r.u16(), r.u16()) else { return false; };
                let (Some(lm), Some(gsi), Some(lirq), Some(lia)) = (r.bool(), r.u32(), r.bool(), r.bool()) else { return false; };
                (0xffff, me, mfm, table, qvecs, nq, qs, qv, pending_msi, ldr, lgw, lgf, lqs, lpfn, lisr, lcv, lqv, lm, gsi, lirq, lia)
            };
        self.device_feature_select = dfs;
        self.guest_feature_select = gfs;
        self.driver_features = df;
        self.device_status = ds;
        self.config_generation = cg;
        self.wce = wce;
        self.msix.config_vector = mc;
        self.msix.enable = me;
        self.msix.function_mask = mfm;
        self.msix.table = table;
        self.msix.queue_vectors = qvecs;
        self.num_queues = nq;
        self.queue_select = qs;
        self.queues = qv;
        self.msix.pending = pending_msi;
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
        // Optional trailing packed-queue extension.
        let mut restored_unacked = false;
        if r.1 < b.len() {
            let Some(n) = r.u32() else { return false; };
            if n as usize != self.queues.len() { return false; }
            for q in self.queues.iter_mut() {
                let (Some(p), Some(a), Some(aw), Some(u), Some(uw)) =
                    (r.bool(), r.u16(), r.bool(), r.u16(), r.bool()) else { return false; };
                q.packed = p;
                q.avail_idx = a; q.avail_wrap = aw;
                q.used_idx = u; q.used_wrap = uw;
            }
            if r.1 < b.len() {
                restored_unacked = r.bool().unwrap_or(false);
            }
        }
        self.restored_unacked = restored_unacked;
        // Push the restored queue geometry to the async backend (thread worker or P5 child
        // process): the worker was installed at VM startup with an empty queue (num=0), so without
        // this it never sees the restored ring and guest disk I/O hangs after snapshot restore /
        // live migration. Also clear the worker's unacked completion flag so the restored guest
        // is not immediately interrupted for a pre-snapshot completion.
        for (qi, w) in self.workers.iter().enumerate() {
            let Some(w) = w.as_ref() else { continue };
            let Some(q) = self.queues.get(qi) else { continue };
            if q.packed {
                w.set_packed_cursors(q.avail_idx, q.avail_wrap, q.used_idx, q.used_wrap);
            }
            self.set_geometry_to(w, qi);
            let cur = w.shared.used_seq.load(std::sync::atomic::Ordering::SeqCst);
            w.shared.acked_seq.store(cur, std::sync::atomic::Ordering::SeqCst);
        }
        #[cfg(unix)]
        {
            self.publish_geom_proc();
            if let Some(p) = self.blk_proc.as_ref() {
                let q = &self.queues[0];
                if q.packed {
                    p.set_packed_cursors(q.avail_idx, q.avail_wrap, q.used_idx, q.used_wrap);
                }
                self.set_geometry_to_proc(p);
            }
        }
        self.worker_armed_seq.clear();
        true
    }

}

impl<M: GuestMem> PciDevice<M> for VirtioPciBlk {
    fn mmio_write(&mut self, bar: u8, offset: u64, data: &[u8], mem: &M) {
        self.mmio_write_impl(bar, offset, data, mem);
    }
    fn mmio_write_dma(
        &mut self,
        bar: u8,
        offset: u64,
        data: &[u8],
        mem: &crate::virtio_iommu::DmaView<'_, M>,
    ) {
        self.mmio_write_impl(bar, offset, data, mem);
    }
}

impl VirtioPciBlk {
    fn mmio_write_impl<M: GuestMem>(&mut self, bar: u8, offset: u64, data: &[u8], mem: &M) {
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
            self.msix.bar_write(offset, data);
            self.irq_gen = self.irq_gen.wrapping_add(1);
            return;
        }
        match pc::classify(offset) {
            pc::Window::Common(o) => self.write_common(o, data),
            pc::Window::Notify(o) => {
                // Queue notify: the notify offset is the queue index (or the value written, for
                // modern drivers that use the value form). Service that queue and raise its vector.
                let val = pc::u16_at(data) as usize;
                let qi = if val < self.queues.len() { val } else if (o as usize) < self.queues.len() { o as usize } else { self.qidx() };
                // With a dedicated io_uring worker (raw disks), the guest notify normally arrives via
                // the KVM ioeventfd and never reaches this vmexit path. If it does (worker installed
                // but ioeventfd not registered yet / non-raw disk fallback), let the WORKER service
                // the queue: just hand it the geometry and return, do not block the vCPU in disk I/O.
                if qi < self.queues.len() && self.has_backend() && !self.workers.is_empty() {
                    self.sync_queue_geom(qi);
                    #[cfg(unix)]
                    self.publish_geom_proc();
                    return;
                }
                self.process_q(qi, mem);
                if self.msix.enable {
                    self.raise_queue_msix();
                } else if self.irq.allow_intx {
                    // INTx fallback (MSI-X not enabled by the guest): set ISR bit0 and assert the
                    // level line until the guest reads the ISR.
                    self.legacy_isr |= 1;
                    self.legacy_irq = true;
                }
            }
            _ => {}
        }
    }
}

impl VirtioPciBlk {

    fn read_common(&self, off: u64, data: &mut [u8]) {
        let st = CommonCfg {
            device_feature_select: self.device_feature_select,
            driver_feature_select: self.guest_feature_select,
            driver_features: self.driver_features,
            msix_config: 0, // config vector = 0
            device_status: self.device_status,
            config_generation: self.config_generation as u8,
            queue_select: self.queue_select,
        };
        let snap = QueueSnap {
            // virtio-blk's own queue limit is QUEUE_MAX (128), not the shared default (256):
            // reporting 256 here made a modern driver allocate a 256-entry ring while SetQueueSize
            // clamped the queue to 128, corrupting the ring (illumos panicked in kobj_text_alloc).
            size: if self.queues[self.qidx()].num == 0 { QUEUE_MAX as u32 } else { self.queues[self.qidx()].num as u32 },
            ready: self.queues[self.qidx()].ready,
            msix_vector: self.msix.queue_vectors.get(self.qidx()).copied().unwrap_or(0xffff),
            notify_off: self.queues[self.qidx()].notify_off,
            desc: self.queues[self.qidx()].desc,
            avail: self.queues[self.qidx()].avail,
            used: self.queues[self.qidx()].used,
        };
        pc::read_common(&st, self.device_features(), self.num_queues as u16, snap, off, data);
    }

    fn write_common(&mut self, off: u64, data: &[u8]) {
        match pc::write_common(off, data) {
            CommonWrite::SetDeviceFeatureSelect(v) => self.device_feature_select = v,
            CommonWrite::SetDriverFeatureSelect(v) => self.guest_feature_select = v,
            CommonWrite::SetDriverFeatures { word, .. } => {
                self.driver_features =
                    proto::apply_driver_features(self.driver_features, self.guest_feature_select, word);
                // Tell the async backend whether the guest negotiated the evio-managed bit, so a
                // non-zero `reserved` volume id resolves (or answers IOERR) even with no attached
                // evio volume; native drivers keep hitting the default disk.
                let evio = crate::virtio_core::evio_negotiated(self.driver_features);
                for w in self.workers.iter().flatten() {
                    w.shared.evio.store(evio, std::sync::atomic::Ordering::SeqCst);
                    w.shared.event_idx.store(self.driver_features & (1u64 << 29) != 0, std::sync::atomic::Ordering::SeqCst);
                }
                #[cfg(unix)]
                if let Some(p) = self.blk_proc.as_ref() { p.set_evio(evio); }
                if self.driver_features & (1u64 << 34) != 0 && crate::virtio_core::packed_offer() {
                    let mut any = false;
                    for q in self.queues.iter_mut() {
                        if !q.packed {
                            q.packed = true;
                            q.avail_idx = 0; q.avail_wrap = true;
                            q.used_idx = 0; q.used_wrap = true;
                            any = true;
                        }
                    }
                    if any {
                        tracing::info!("virtio-pci-blk: VIRTIO_F_RING_PACKED negotiated");
                        // The async backend must learn the packed layout too: its private ring is
                        // otherwise split and parses the guest's packed ring as split (garbage
                        // avail/used cursors, no completions).
                        for qi in 0..self.workers.len() { self.sync_queue_geom(qi); }
                        #[cfg(unix)]
                        self.publish_geom_proc();
                    }
                }
            }
            CommonWrite::SetDeviceStatus(v) => {
                self.device_status = v;
                if v == 0 {
                    for q in self.queues.iter_mut() { *q = Queue::default(); }
                    self.msix.queue_vectors.iter_mut().for_each(|v| *v = 0xffff);
                }
            }
            CommonWrite::SetQueueSelect(v) => {
                let nq = self.queues.len();
                self.queue_select = if nq == 0 { 0 } else { v.min((nq - 1) as u16) };
            }
            CommonWrite::SetQueueSize(n) => {
                let qi = self.qidx();
                self.queues[qi].num = n.min(QUEUE_MAX);
                self.sync_queue_geom(qi);
                if qi == 0 {
                    #[cfg(unix)]
                    self.publish_geom_proc();
                }
            }
            CommonWrite::SetQueueReady(en) => {
                let qi = self.qidx();
                if en {
                    if self.queues[qi].num == 0 { self.queues[qi].num = QUEUE_MAX; }
                    self.queues[qi].ready = true;
                } else {
                    self.queues[qi] = Queue::default();
                }
                self.sync_queue_geom(qi);
                if qi == 0 {
                    #[cfg(unix)]
                    self.publish_geom_proc();
                }
            }
            CommonWrite::SetQueueMsixVector(v) => {
                let qi = self.qidx();
                let nvec = self.msix.queue_vectors.len() as u16;
                if let Some(slot) = self.msix.queue_vectors.get_mut(qi) {
                    *slot = if v < nvec { v } else { 0xffff };
                }
                self.irq_gen = self.irq_gen.wrapping_add(1);
            }
            CommonWrite::SetQueueAddr { which, high, word } => {
                let qi = self.qidx();
                let (mut d, mut a, mut u) = (self.queues[qi].desc, self.queues[qi].avail, self.queues[qi].used);
                pc::apply_queue_addr(&mut d, &mut a, &mut u, which, high, word);
                self.queues[qi].desc = d; self.queues[qi].avail = a; self.queues[qi].used = u;
                self.sync_queue_geom(qi);
                if qi == 0 {
                    #[cfg(unix)]
                    self.publish_geom_proc();
                }
            }
            CommonWrite::None => {}
        }
    }

    fn legacy_device_features(&self) -> u64 {
        proto::legacy_device_features()
    }

    fn legacy_read(&mut self, offset: u64, data: &mut [u8]) {
        self.legacy_read_impl(offset, data)
    }

    fn legacy_write<M: GuestMem>(&mut self, offset: u64, data: &[u8], mem: &M) {
        self.legacy_write_impl(offset, data, mem)
    }


    fn collect_chain<M: GuestMem>(&self, mem: &M, head: u16) -> Vec<Desc> {
        proto::collect_chain(mem, self.queues[self.qidx()].desc, head)
    }

    fn process_q<M: GuestMem>(&mut self, qi: usize, mem: &M) {
        let q = self.queues[qi].clone();
        if !q.ready || q.num == 0 {
            return;
        }
        if q.packed {
            // Packed ring (virtio 1.2 §2.8): walk available chains through the shared Ring walker,
            // serve each, and post used entries at the chain's head slot with chain-length cursor
            // advance. Poll repeatedly so chains whose head became available after a preceding
            // completion are also handled.
            let mut r = q.ring_view();
            loop {
                let mut chains: Vec<(u16, Vec<virtio_ring::Desc>)> = Vec::new();
                r.collect_packed_async(mem, &mut chains);
                if chains.is_empty() {
                    break;
                }
                for (id, chain) in chains {
                    let chain: Vec<Desc> = chain.iter().map(|d| Desc {
                        addr: d.addr, len: d.len, flags: d.flags, next: d.next,
                    }).collect();
                    let written = self.handle_chain_descs(mem, &chain);
                    let _ = r.post_used_packed(mem, id, written);
                }
            }
            self.queues[qi].sync_from_ring(&r);
            return;
        }
        let mut idx_b = [0u8; 2];
        mem.read_bytes(q.avail + 2, &mut idx_b).ok();
        let avail_idx = u16::from_le_bytes(idx_b);
        while self.queues[qi].last_avail != avail_idx {
            let slot = (self.queues[qi].last_avail % q.num) as u64;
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
            self.queues[qi].last_avail = self.queues[qi].last_avail.wrapping_add(1);
        }
    }

    fn process<M: GuestMem>(&mut self, mem: &M) {
        self.process_q(self.qidx(), mem);
    }

    /// Deliver the virtqueue-completion MSI-X, if the guest enabled MSI-X and mapped a vector to the
    /// queue (queue_msix_vector != NO_VECTOR). Reads the table entry and arms pending_msi for the run
    /// loop to inject via KVM_SIGNAL_MSI.
    fn raise_queue_msix(&mut self) {
        if self.legacy_mode {
            return; // legacy INTx path handled in legacy_write (ISR + legacy_irq)
        }
        let qi = self.qidx();
        self.msix.raise_queue(qi);
    }

    /// The backing fd pair (buffered, optional O_DIRECT) for the dedicated io_uring worker.
    pub fn worker_fds(&self) -> Option<(crate::RawFd, Option<crate::RawFd>)> {
        self.disk.raw_fd().map(|fd| (fd, self.disk.raw_fd_direct()))
    }

    /// The io_uring worker serving queue `q` (None when not installed).
    fn worker_for(&self, q: usize) -> Option<&crate::virtio_blk_worker::BlkWorker> {
        self.workers.get(q).and_then(|w| w.as_ref())
    }

    /// True when an async backend (thread worker or P5 child process) owns the queue.
    fn has_backend(&self) -> bool {
        !self.workers.is_empty() || {
            #[cfg(unix)] { self.blk_proc.is_some() }
            #[cfg(not(unix))] { false }
        }
    }

    /// P5: attach the child-process backend and push the current queue geometry to it.
    #[cfg(unix)]
    pub fn install_proc(&mut self, p: crate::virtio_blk_worker::BackendProc) {
        self.set_geometry_to_proc(&p);
        self.blk_proc = Some(p);
    }
    #[cfg(unix)]
    fn set_geometry_to_proc(&self, p: &crate::virtio_blk_worker::BackendProc) {
        let q = &self.queues[0];
        p.set_geometry_packed(q.num as u16, q.desc, q.avail, q.used, q.ready, q.packed);
    }
    #[cfg(unix)]
    fn publish_geom_proc(&self) {
        if let Some(p) = self.blk_proc.as_ref() { self.set_geometry_to_proc(p); }
    }

    #[cfg(unix)]
    fn backend_seq(&self) -> Option<(u32, u32)> {
        if let Some(p) = self.blk_proc.as_ref() {
            return Some((
                p.ctrl_used_seq(),
                p.ctrl_acked_seq(),
            ));
        }
        self.workers.iter().flatten().next().map(|w| (
            w.shared.used_seq.load(std::sync::atomic::Ordering::SeqCst),
            w.shared.acked_seq.load(std::sync::atomic::Ordering::SeqCst),
        ))
    }
    fn kick_fd_backend(&self) -> Option<crate::RawFd> {
        if let Some(w) = self.workers.iter().flatten().next() { return w.kick_fd(); }
        #[cfg(unix)]
        if let Some(p) = self.blk_proc.as_ref() { return p.kick_fd(); }
        None
    }
    fn ack_backend(&self) {
        for w in self.workers.iter().flatten() {
            let cur = w.shared.used_seq.load(std::sync::atomic::Ordering::SeqCst);
            w.shared.acked_seq.store(cur, std::sync::atomic::Ordering::SeqCst);
        }
        #[cfg(unix)]
        if let Some(p) = self.blk_proc.as_ref() { p.ack_completions(); }
    }

    /// Snapshot/migration quiesce for the PCI transport: drain in-flight I/O and park the backend.
    pub fn prepare_snapshot_impl(&mut self) {
        for qi in 0..self.workers.len() {
            let Some(w) = self.worker_for(qi) else { continue };
            self.set_geometry_to(w, qi);
            if !w.quiesce(std::time::Duration::from_secs(2)) {
                tracing::warn!(q = qi, "virtio-pci-blk: worker quiesce timed out before snapshot");
            }
            let packed = self.queues.get(qi).map(|q| q.packed).unwrap_or(false);
            if packed {
                let (a, aw, u, uw) = w.parked_packed_cursors();
                if let Some(q) = self.queues.get_mut(qi) {
                    q.avail_idx = a; q.avail_wrap = aw;
                    q.used_idx = u; q.used_wrap = uw;
                }
            }
        }
        #[cfg(unix)]
        if let Some(p) = self.blk_proc.as_ref() {
            let q = &self.queues[0];
            p.set_geometry_packed(q.num as u16, q.desc, q.avail, q.used, q.ready, q.packed);
            if !p.quiesce(std::time::Duration::from_secs(2)) {
                tracing::warn!("virtio-pci-blk: backend process quiesce timed out before snapshot");
            }
            if self.queues[0].packed {
                let (a, aw, u, uw) = p.parked_packed_cursors();
                let q = &mut self.queues[0];
                q.avail_idx = a; q.avail_wrap = aw;
                q.used_idx = u; q.used_wrap = uw;
            }
        }
    }
    pub fn resume_after_snapshot_impl(&mut self) {
        for w in self.workers.iter().flatten() {
            w.unquiesce();
        }
        #[cfg(unix)]
        if let Some(p) = self.blk_proc.as_ref() {
            p.unquiesce();
        }
        // Snapshot quiesce may have completed an in-flight request (posting its used entry) after
        // the source vCPU was already parked, so the guest never saw the completion interrupt. On
        // restore/migration the guest would then wait forever for that interrupt. Re-arm the
        // queue's MSI-X (or INTx) when the backend has an unacknowledged completion.
        #[cfg(unix)]
        let unacked = self.restored_unacked
            || self.backend_seq().map(|(s, a)| s != a).unwrap_or(false);
        #[cfg(not(unix))]
        let unacked = self.restored_unacked;
        if unacked {
            if self.msix.enable {
                self.msix.raise_queue(self.qidx());
            } else if self.irq.allow_intx {
                self.legacy_isr |= 1;
                self.legacy_irq = true;
            }
        }
        self.restored_unacked = false;
    }

    /// Attach the io_uring worker for queue `q` and push that queue's current geometry to it.
    pub fn install_worker(&mut self, q: usize, w: crate::virtio_blk_worker::BlkWorker) {
        while self.workers.len() <= q {
            self.workers.push(None);
        }
        self.set_geometry_to(&w, q);
        self.workers[q] = Some(w);
    }

    fn set_geometry_to(&self, w: &crate::virtio_blk_worker::BlkWorker, q: usize) {
        let Some(qq) = self.queues.get(q) else { return };
        w.set_geometry_packed(qq.num as u16, qq.desc, qq.avail, qq.used, qq.ready, qq.packed);
    }

    /// Push queue `q`'s geometry to its worker (if installed).
    fn sync_queue_geom(&self, q: usize) {
        if let Some(w) = self.worker_for(q) {
            self.set_geometry_to(w, q);
        }
    }

    /// True once if the worker posted a completion batch (used by the run loop's poll path).
    pub fn take_worker_msi(&mut self) -> Option<(u64, u32)> {
        self.worker_msi.take()
    }

    /// Device-level reset to power-on state on a guest-requested system reset (0xCF9).
    pub fn reset_device(&mut self) {
        self.device_feature_select = 0;
        self.guest_feature_select = 0;
        self.driver_features = 0;
        self.device_status = 0;
        self.config_generation = 0;
        for q in self.queues.iter_mut() { *q = Queue::default(); }
        self.wce = true;
        let r = pc::reset_common(&mut self.msix);
        self.device_feature_select = r.device_feature_select;
        self.guest_feature_select = r.driver_feature_select;
        self.driver_features = r.driver_features;
        self.device_status = r.device_status;
        self.config_generation = r.config_generation;
        self.queue_select = r.queue_select;
        for w in self.workers.iter().flatten() {
            w.shared.direct_irq_fd.store(-1, std::sync::atomic::Ordering::Release);
        }
        #[cfg(unix)]
        if let Some(p) = self.blk_proc.as_ref() { p.set_direct_irq_fd(-1); }
        self.direct_irq_on.iter_mut().for_each(|v| *v = false);
        self.irq_gen = self.irq_gen.wrapping_add(1);
        let _ = self.disk.sync();
    }

    fn handle_chain<M: GuestMem>(&mut self, mem: &M, head: u16) -> u32 {
        let chain = self.collect_chain(mem, head);
        self.handle_chain_descs(mem, &chain)
    }

    fn handle_chain_descs<M: GuestMem>(&mut self, mem: &M, chain: &[Desc]) -> u32 {
        let evio = crate::virtio_core::evio_negotiated(self.driver_features);
        proto::serve_chain_vol(mem, self.disk.as_mut(), &mut self.volumes, &self.readonly_vols, evio, chain)
    }

    /// Phase G: attach a backend disk as evio volume `id` (0 is reserved for the default disk).
    pub fn add_volume(&mut self, id: u32, disk: Box<dyn crate::disk::Disk>, read_only: bool) -> bool {
        if id == 0 || self.volumes.contains_key(&id) {
            return false;
        }
        // The async io_uring worker routes volume requests by fd: register the volume fd in its
        // table when the worker is active (raw disks only; qcow2 volumes use the sync path).
        #[cfg(unix)]
        if let Some(fd) = disk.raw_fd() {
            for w in self.workers.iter().flatten() {
                w.shared
                    .vols
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push((id, fd, read_only));
            }
            if let Some(p) = self.blk_proc.as_ref() {
                p.add_volume_fd(id, fd, read_only);
            }
        }
        self.volumes.insert(id, disk);
        if read_only {
            self.readonly_vols.insert(id);
        }
        true
    }

    /// Phase G: detach volume `id`.
    pub fn remove_volume(&mut self, id: u32) -> bool {
        self.readonly_vols.remove(&id);
        let removed = self.volumes.remove(&id).is_some();
        if removed {
            #[cfg(unix)]
            {
                for w in self.workers.iter().flatten() {
                    w.shared
                        .vols
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .retain(|(vid, _, _)| *vid != id);
                }
                if let Some(p) = self.blk_proc.as_ref() {
                    p.remove_volume_fd(id);
                }
            }
        }
        removed
    }

    pub fn volume_ids(&self) -> Vec<u32> {
        self.volumes.keys().copied().collect()
    }
}

#[cfg(test)]
mod virtio_pci_blk_tests { include!("virtio_pci_blk_tests.rs"); }