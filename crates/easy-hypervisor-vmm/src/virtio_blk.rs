//! A modern virtio-mmio transport carrying one virtio-blk device.
//!
//! WHY MMIO: on `-machine microvm` there is no PCIe, and the shared kernel has
//! `CONFIG_VIRTIO_MMIO=y` (VERIFIED). The guest finds this device through ACPI's DSDT (`LNRO0005`,
//! see `acpi.rs`) because the kernel has no `VIRTIO_MMIO_CMDLINE_DEVICES`.
//!
//! SCOPE (M1.x): a synchronous, single-queue (queue 0) virtio-blk over a raw disk file, enough to let
//! the guest mount its root filesystem read/write. Multi-queue, flush barriers, and discard come later.
//!
//! THE MMIO REGISTER MAP (virtio spec 1.2, "MMIO Device Register Layout"), 0x200 bytes:
//!   0x000 MagicValue 0x74726976 ("virt")   0x004 Version 0x2
//!   0x008 DeviceID  0x02 (block)           0x00c VendorID
//!   0x010 DeviceFeatures                   0x014 DeviceFeaturesSel
//!   0x020 DriverFeatures                   0x024 DriverFeaturesSel
//!   0x030 QueueSel                         0x034 QueueNumMax
//!   0x038 QueueNum                         0x044 QueueReady
//!   0x050 QueueNotify                      0x060 InterruptStatus
//!   0x064 InterruptACK                     0x070 Status
//!   0x080 QueueDescLow/High  0x090 DriverLow/High  0x0a0 DeviceLow/High  0x0b0 ConfigGeneration
//!   0x100+ device config (virtio-blk: capacity in 512-byte sectors, u64)
//!
//! DESCRIPTOR/QUEUE MEMORY lives in guest RAM; this transport copies what the driver wrote via the
//! dart-style `GuestMemory` accessors and writes avail/used ring entries back.

use std::sync::Arc;

use crate::hv::GuestMem;
use crate::virtio_ring;
use crate::virtio_mmio;
use crate::virtio_mmio::{CONFIG_SPACE, QUEUE_DESC_HIGH, QUEUE_DESC_LOW, QUEUE_DEVICE_HIGH, QUEUE_DEVICE_LOW, QUEUE_DRIVER_HIGH, QUEUE_DRIVER_LOW, QUEUE_NUM, QUEUE_READY};
#[cfg(test)]
use crate::virtio_mmio::{INTERRUPT_ACK, QUEUE_NOTIFY};
use crate::virtio_dev::MmioVirtio;

// virtio-mmio register offsets
#[cfg(test)]
const MAGIC: u64 = 0x000;
#[cfg(test)]
const VERSION: u64 = 0x004;
#[cfg(test)]
const DEVICE_ID: u64 = 0x008;
#[cfg(test)]
const DEVICE_FEATURES: u64 = 0x010;
#[cfg(test)]
const DEVICE_FEATURES_SEL: u64 = 0x014;
#[cfg(test)]
const QUEUE_SEL: u64 = 0x030;
#[cfg(test)]
const INTERRUPT_STATUS: u64 = 0x060;
#[cfg(test)]
const STATUS: u64 = 0x070;

#[cfg(test)]
const MAGIC_VIRT: u32 = 0x7472_6976; // "virt"
const DEVICE_ID_BLOCK: u32 = 2;

// virtio-blk request types
const VIRTIO_BLK_T_IN: u32 = 0;
const VIRTIO_BLK_T_OUT: u32 = 1;
const VIRTIO_BLK_T_FLUSH: u32 = 4;
const VIRTIO_BLK_T_DISCARD: u32 = 11;
const VIRTIO_BLK_T_GET_ID: u32 = 8;
const SECTOR: u64 = 512;

// virtio-blk feature bits (linux/virtio_blk.h). We advertise the SAME set qemu's virtio-blk offers
// for a modern (VIRTIO_F_VERSION_1) device: SEG_MAX, GEOMETRY, BLK_SIZE, FLUSH, TOPOLOGY. MEASURED:
// under qemu NetBSD reports `features: 0x10002e54<...,FLUSH,BLK_SIZE,GEOMETRY,SEG_MAX>` and
// `max 254 segs`; our old minimal device reported only `0x100000000<V1>` and `max 1 segs`. Aligning
// means a guest negotiates the same capabilities it would on the reference.
const BLK_F_SEG_MAX: u32 = 2;
const BLK_F_GEOMETRY: u32 = 4;
const BLK_F_BLK_SIZE: u32 = 6;
const BLK_F_FLUSH: u32 = 9;
const BLK_F_TOPOLOGY: u32 = 10;
const BLK_F_DISCARD: u32 = 13;
const BLK_F_CONFIG_WCE: u32 = 11;
// Generic (transport) feature: indirect descriptors. qemu's virtio advertises it; supporting it means
// a driver may hand us a single "head" descriptor that points at a table of descriptors. We implement
// that (see collect_chain), so we advertise it too.
const VIRTIO_F_INDIRECT_DESC: u32 = 28;

// Geometry / topology values. qemu defaults: logical block size 512, no physical-block exponent,
// alignment 0, min_io 1 logical block, opt_io 1 logical block, and seg_max = 128 - 2 = 126.
const LOGICAL_BLOCK_SIZE: u32 = 512;
const SEG_MAX: u32 = 126;
// DISCARD limits (qemu virtio-blk defaults): max sectors per discard, one segment per request, and
// the sector alignment (= logical block size >> 9).
const MAX_DISCARD_SECTORS: u32 = 32768;
const MAX_DISCARD_SEG: u32 = 1;
const DISCARD_SECTOR_ALIGNMENT: u32 = LOGICAL_BLOCK_SIZE / 512;
const PHYSICAL_BLOCK_EXP: u8 = 0;
const ALIGNMENT_OFFSET: u8 = 0;
const MIN_IO_SIZE: u16 = 1; // in logical blocks
const OPT_IO_SIZE: u32 = 1; // in logical blocks

/// virtio-blk config-space byte offsets (struct virtio_blk_config, little-endian).
const CFG_CAPACITY: u64 = 0; // u64 (in 512-byte sectors)
const CFG_SIZE_MAX: u64 = 8; // u32
const CFG_SEG_MAX: u64 = 12; // u32
const CFG_BLK_SIZE: u64 = 20; // u32
const CFG_PHYSICAL_BLOCK_EXP: u64 = 24; // u8
const CFG_ALIGNMENT_OFFSET: u64 = 25; // u8
const CFG_MIN_IO_SIZE: u64 = 26; // u16
const CFG_OPT_IO_SIZE: u64 = 28; // u32
const CFG_WCE: u64 = 32; // u8 (guarded by CONFIG_WCE) - writable via set_config
const CFG_MAX_DISCARD_SECTORS: u64 = 36; // u32 (guarded by DISCARD)
const CFG_MAX_DISCARD_SEG: u64 = 40; // u32
const CFG_DISCARD_SECTOR_ALIGNMENT: u64 = 44; // u32
const CFG_LEN: u64 = 48;

const VIRTQ_DESC_F_WRITE: u16 = 2;
#[cfg(test)]
const VIRTQ_DESC_F_INDIRECT: u16 = 4; // descriptor points at a table of descriptors (test only)
#[cfg(test)]
const VIRTQ_DESC_F_NEXT2: u16 = 1; // VIRTQ_DESC_F_NEXT (test helper: chain within a table)

#[cfg(target_os = "linux")]
const QUEUE_MAX: u32 = virtio_ring::QUEUE_MAX as u32;

/// State of the one queue this transport exposes: the shared ring (desc/avail/used + ready) built
/// on the rust-vmm `virtio-queue` crate.
type Queue = virtio_ring::Ring;

/// A virtio-blk device behind a virtio-mmio transport at one guest-physical region.
pub struct VirtioBlkMmio {
    disk: Box<dyn crate::disk::Disk>,
    capacity_sectors: u64,
    tp: virtio_mmio::Transport,
    /// Virtqueues (1..=8). VIRTIO_BLK_F_MQ is offered when >1 (config num_queues at offset 34).
    queues: Vec<Queue>,
    num_queues: u16,
    /// Writeback cache enable, writable by the driver through config space (VIRTIO_BLK_F_CONFIG_WCE).
    /// qemu defaults it to the block backend's `enable_write_cache` (true for a raw file), so we do too.
    wce: bool,
    /// IRQ line the device raises (set by the machine; the run loop injects it).
    pub gsi: u32,
    /// Set when the device has a completion pending and the machine must inject `gsi`.
    pub irq_pending: bool,
    /// Set when the guest acknowledged (INTERRUPT_ACK) and the level line should be lowered.
    pub deassert: bool,
    /// ASYNC I/O: for a raw disk we drive reads/writes through io_uring so requests OVERLAP instead of
    /// running serially on the vCPU thread. Completion is deferred: QUEUE_NOTIFY submits and returns
    /// (the guest keeps running and posts more requests -> real queue depth), and `poll()` reaps ready
    /// completions each run-loop iteration, posting used entries + raising the IRQ. CH/FC do exactly
    /// this; serial pread made qd>=16 6x slower than CH because depth never materialised.
    #[cfg(target_os = "linux")]
    uring: Option<Box<io_uring::IoUring>>,
    /// An eventfd registered with io_uring (fires on every CQE). The VM's epoll thread watches it and
    /// kicks the vCPU out of KVM_RUN so `poll()` can post the completion + IRQ. This is what lets an
    /// I/O-bound guest parked in HLT wake exactly when its read finishes (no timer-latency stall).
    #[cfg(target_os = "linux")]
    pod: Option<crate::sys::EventFd>,
    /// In-flight requests, keyed by descriptor head (matched from the CQE's user_data). io_uring does
    /// not guarantee completion order equals submission order, so we match on the head explicitly.
    #[cfg(target_os = "linux")]
    inflight: Vec<InflightReq>,
    pub worker: Option<crate::virtio_blk_worker::BlkWorker>,
    /// P5 device process isolation: optional backend child process instead of the thread worker.
    /// Mutually exclusive with `worker`; the transport uses whichever is Some.
    #[cfg(target_os = "linux")]
    pub blk_proc: Option<crate::virtio_blk_worker::BackendProc>,
    /// Restored from a snapshot: the source had an unacknowledged async completion.
    restored_unacked: bool,
}

/// One outstanding io_uring request awaiting completion, in submission order.
#[cfg(target_os = "linux")]
struct InflightReq {
    head: u16,
    status_addr: u64,
    status_writable: bool,
    used_len: u32,
}

impl VirtioBlkMmio {
    pub fn new(disk: Box<dyn crate::disk::Disk>, gsi: u32) -> std::io::Result<Self> {
        let len = disk.len();
        Ok(VirtioBlkMmio {
            disk,
            capacity_sectors: len / SECTOR,
            tp: virtio_mmio::Transport::new(),
            queues: vec![Queue::default()],
            num_queues: 1,
            wce: true,
            gsi,
            irq_pending: false,
            deassert: false,
            #[cfg(target_os = "linux")]
            uring: None,
            #[cfg(target_os = "linux")]
            inflight: Vec::new(),
            #[cfg(target_os = "linux")]
            pod: None,
            worker: None,
            #[cfg(target_os = "linux")]
            blk_proc: None,
            restored_unacked: false,
        })
    }

    /// Multi-queue constructor (microvm mmio): `queues` virtqueues (1..=8). >1 offers
    /// VIRTIO_BLK_F_MQ and reports num_queues in config space. Requests are serviced per-queue.
    pub fn new_mq(disk: Box<dyn crate::disk::Disk>, gsi: u32, queues: u16) -> std::io::Result<Self> {
        let mut d = Self::new(disk, gsi)?;
        let nq = queues.clamp(1, 8);
        d.num_queues = nq;
        d.queues = (0..nq as usize).map(|_| Queue::default()).collect();
        Ok(d)
    }

    #[allow(dead_code)]
    fn qidx(&self) -> usize {
        (self.tp.queue_sel as usize).min(self.queues.len().saturating_sub(1))
    }

    pub fn worker_fds(&self) -> Option<(crate::RawFd, Option<crate::RawFd>)> {
        self.disk.raw_fd().map(|fd| (fd, self.disk.raw_fd_direct()))
    }
    /// True when an async backend (thread worker or P5 child process) owns the queue.
    fn has_backend(&self) -> bool {
        self.worker.is_some() || {
            #[cfg(target_os = "linux")] { self.blk_proc.is_some() }
            #[cfg(not(target_os = "linux"))] { false }
        }
    }
    /// P5: install the child-process backend.
    #[cfg(target_os = "linux")]
    pub fn install_proc(&mut self, p: crate::virtio_blk_worker::BackendProc) {
        self.set_geometry_to_proc(&p);
        self.blk_proc = Some(p);
    }
    #[cfg(target_os = "linux")]
    fn set_geometry_to_proc(&self, p: &crate::virtio_blk_worker::BackendProc) {
        let q = &self.queues[0];
        p.set_geometry_packed(q.num as u16, q.desc, q.avail, q.used, q.ready, q.packed);
    }
    #[cfg(target_os = "linux")]
    fn publish_geom_proc(&self) {
        if let Some(p) = self.blk_proc.as_ref() { self.set_geometry_to_proc(p); }
    }
    pub fn install_worker(&mut self, w: crate::virtio_blk_worker::BlkWorker) {
        self.set_geometry_to(&w);
        self.worker = Some(w);
    }
    /// Snapshot/migration quiesce: publish the current geometry, let the async backend drain
    /// in-flight I/O and park so guest RAM used ring/data/status are consistent when captured.
    pub fn prepare_snapshot_impl(&mut self) {
        if let Some(w) = self.worker.as_ref() {
            self.set_geometry_to(w);
            if !w.quiesce(std::time::Duration::from_secs(2)) {
                tracing::warn!("virtio-blk: worker quiesce timed out before snapshot");
            }
            if self.queues[0].packed {
                let (a, aw, u, uw) = w.parked_packed_cursors();
                self.queues[0].set_packed_cursors(a, aw, u, uw);
            }
        }
        #[cfg(target_os = "linux")]
        if let Some(p) = self.blk_proc.as_ref() {
            let q = &self.queues[0];
            p.set_geometry_packed(q.num as u16, q.desc, q.avail, q.used, q.ready, q.packed);
            if !p.quiesce(std::time::Duration::from_secs(2)) {
                tracing::warn!("virtio-blk: backend process quiesce timed out before snapshot");
            }
            if self.queues[0].packed {
                let (a, aw, u, uw) = p.parked_packed_cursors();
                self.queues[0].set_packed_cursors(a, aw, u, uw);
            }
        }
    }
    /// Release a snapshot quiesce so the backend resumes consuming avail entries.
    pub fn resume_after_snapshot_impl(&mut self) {
        if let Some(w) = self.worker.as_ref() {
            w.unquiesce();
        }
        #[cfg(target_os = "linux")]
        if let Some(p) = self.blk_proc.as_ref() {
            p.unquiesce();
        }
        // See VirtioPciBlk::resume_after_snapshot_impl: re-arm the completion interrupt if the
        // quiesce posted a used entry the guest has not acknowledged.
        let unacked = self.restored_unacked || self.worker.as_ref().map(|w| {
            w.shared.used_seq.load(std::sync::atomic::Ordering::SeqCst)
                != w.shared.acked_seq.load(std::sync::atomic::Ordering::SeqCst)
        }).unwrap_or(false) || {
            #[cfg(target_os = "linux")]
            { self.blk_proc.as_ref().map(|p| p.completion_pending()).unwrap_or(false) }
            #[cfg(not(target_os = "linux"))]
            { false }
        };
        self.restored_unacked = false;
        if unacked {
            self.tp.interrupt_status |= 1;
            self.irq_pending = true;
        }
    }
    pub fn take_worker_irq(&mut self) -> bool {
        // Report an unacked completion (used_seq != acked_seq). Do NOT clear it here: the guest clears
        // by ACKing (INTERRUPT_ACK advances acked_seq). The worker also writes the GSI irqfd directly
        // on completion; this run-loop path is only the running-vCPU bookkeeping and is deduped by the
        // level latch in inject_irq.
        let pending = match self.worker.as_ref() {
            Some(w) => {
                w.shared.used_seq.load(std::sync::atomic::Ordering::SeqCst)
                    != w.shared.acked_seq.load(std::sync::atomic::Ordering::SeqCst)
            }
            None => {
                #[cfg(target_os = "linux")]
                { self.blk_proc.as_ref().map(|p| p.completion_pending()).unwrap_or(false) }
                #[cfg(not(target_os = "linux"))]
                { false }
            }
        };
        if pending { self.tp.interrupt_status |= 1; }
        pending
    }
    fn set_geometry_to(&self, w: &crate::virtio_blk_worker::BlkWorker) {
        let q = &self.queues[0];
        w.set_geometry_packed(q.num as u16, q.desc, q.avail, q.used, q.ready, q.packed);
    }
    fn publish_geom(&self) {
        if let Some(w) = self.worker.as_ref() { self.set_geometry_to(w); }
    }

    /// Read an MMIO register (or device config) at `offset`.
    pub fn read(&self, offset: u64, data: &mut [u8]) {
        virtio_mmio::read(&self.tp, self, &self.queues, offset, data);
    }

    /// Write an MMIO register. Returns true when the driver kicked the queue (QUEUE_NOTIFY), so the
    /// caller can process it and schedule an IRQ.
    pub fn write<M: GuestMem>(&mut self, offset: u64, data: &[u8], mem: &M) -> bool {
        // publish_geom() runs at the SAME register points as the original write (the io_uring worker
        // consumes the ring's num/desc/avail/used; only those writes republish geometry, NOT feature
        // or status writes). A no-op when no worker is attached.
        let geom_reg = matches!(
            offset,
            QUEUE_NUM | QUEUE_READY
                | QUEUE_DESC_LOW | QUEUE_DESC_HIGH
                | QUEUE_DRIVER_LOW | QUEUE_DRIVER_HIGH
                | QUEUE_DEVICE_LOW | QUEUE_DEVICE_HIGH
        );
        let nq = self.queues.len();
        let outcome = virtio_mmio::write(
            &mut self.tp,
            &mut self.queues,
            nq,
            offset,
            data,
        );
        // VIRTIO_F_RING_PACKED (bit 34): once the driver selects it, switch every queue to the
        // packed layout before it programs the rings.
        if self.tp.driver_features & (1u64 << 34) != 0 && self.queues.iter().any(|q| !q.packed) {
            for q in self.queues.iter_mut() { q.set_packed(); }
            tracing::info!("virtio-blk: VIRTIO_F_RING_PACKED negotiated");
            self.publish_geom();
            #[cfg(target_os = "linux")]
            self.publish_geom_proc();
        }
        if geom_reg { self.publish_geom(); #[cfg(target_os = "linux")] self.publish_geom_proc(); }
        match outcome {
            virtio_mmio::WriteOutcome::Notify(q) => {
                if self.has_backend() {
                    self.publish_geom();
                    #[cfg(target_os = "linux")]
                    self.publish_geom_proc();
                } else { self.process_q(q, mem); }
                return true;
            }
            virtio_mmio::WriteOutcome::InterruptAck(val) => {
                if val & 1 != 0 {
                    if let Some(w) = self.worker.as_ref() {
                        let cur = w.shared.used_seq.load(std::sync::atomic::Ordering::SeqCst);
                        w.shared.acked_seq.store(cur, std::sync::atomic::Ordering::SeqCst);
                    }
                    #[cfg(target_os = "linux")]
                    if let Some(p) = self.blk_proc.as_ref() { p.ack_completions(); }
                }
                if self.tp.interrupt_status == 0 {
                    self.irq_pending = false;
                    self.deassert = true;
                }
                return false;
            }
            virtio_mmio::WriteOutcome::StatusReset => {
                for q in self.queues.iter_mut() { *q = Queue::default(); }
                return false;
            }
            virtio_mmio::WriteOutcome::Extra(off, _) => {
                if off >= CONFIG_SPACE && (off - CONFIG_SPACE) == CFG_WCE {
                    if let Some(&b) = data.first() { self.wce = b & 1 != 0; }
                }
                return false;
            }
            virtio_mmio::WriteOutcome::None => {}
        }
        false
    }

    #[allow(dead_code)]
    fn device_features(&self) -> u32 {
        match self.tp.device_features_sel {
            // Word 0: the qemu virtio-blk modern set (SEG_MAX|GEOMETRY|BLK_SIZE|FLUSH|TOPOLOGY).
            0 => {
                (1u32 << BLK_F_SEG_MAX)
                    | (1u32 << BLK_F_GEOMETRY)
                    | (1u32 << BLK_F_BLK_SIZE)
                    | (1u32 << BLK_F_FLUSH)
                    | (1u32 << BLK_F_TOPOLOGY)
                    | (1u32 << VIRTIO_F_INDIRECT_DESC)
                    | (1u32 << BLK_F_DISCARD)
                    | (1u32 << BLK_F_CONFIG_WCE)
                    | if self.num_queues > 1 { 1u32 << 22 } else { 0 } // VIRTIO_BLK_F_MQ
            }
            // Word 1 bit 0 = VIRTIO_F_VERSION_1 (feature bit 32). A version-2 (modern) mmio transport
            // MUST offer it; MEASURED: without it the kernel refuses the device with
            // `must provide VIRTIO_F_VERSION_1 feature`.
            1 => 1 | (1 << 2), // VIRTIO_F_VERSION_1 + VIRTIO_F_RING_PACKED (bit 34)
            _ => 0,
        }
    }

    /// The virtio-blk config space (struct virtio_blk_config), matching qemu virtio_blk_update_config.
    fn config_bytes(&self) -> [u8; CFG_LEN as usize] {
        let mut c = [0u8; CFG_LEN as usize];
        // capacity (512-byte sectors), u64 LE.
        c[CFG_CAPACITY as usize..CFG_CAPACITY as usize + 8]
            .copy_from_slice(&self.capacity_sectors.to_le_bytes());
        // size_max is only meaningful when VIRTIO_BLK_F_SIZE_MAX is offered; we do not offer it.
        c[CFG_SIZE_MAX as usize..CFG_SIZE_MAX as usize + 4].copy_from_slice(&0u32.to_le_bytes());
        // seg_max (guarded by SEG_MAX, which we offer).
        c[CFG_SEG_MAX as usize..CFG_SEG_MAX as usize + 4].copy_from_slice(&SEG_MAX.to_le_bytes());
        // geometry (guarded by GEOMETRY): qemu writes cyls/heads/secs from blk_get_geometry. For a
        // plain raw image qemu reports 0/0/0 (no CHS geometry), so we present 0s.
        // blk_size (guarded by BLK_SIZE): logical block size.
        c[CFG_BLK_SIZE as usize..CFG_BLK_SIZE as usize + 4]
            .copy_from_slice(&LOGICAL_BLOCK_SIZE.to_le_bytes());
        // topology (guarded by TOPOLOGY).
        c[CFG_PHYSICAL_BLOCK_EXP as usize] = PHYSICAL_BLOCK_EXP;
        c[CFG_ALIGNMENT_OFFSET as usize] = ALIGNMENT_OFFSET;
        c[CFG_MIN_IO_SIZE as usize..CFG_MIN_IO_SIZE as usize + 2]
            .copy_from_slice(&MIN_IO_SIZE.to_le_bytes());
        c[CFG_OPT_IO_SIZE as usize..CFG_OPT_IO_SIZE as usize + 4]
            .copy_from_slice(&OPT_IO_SIZE.to_le_bytes());
        // wce (guarded by CONFIG_WCE, offered): 1 = writeback cache enabled.
        c[CFG_WCE as usize] = if self.wce { 1 } else { 0 };
        // num_queues (offset 34, u16; guarded by VIRTIO_BLK_F_MQ).
        c[34..36].copy_from_slice(&self.num_queues.to_le_bytes());
        // discard config (guarded by DISCARD, offered).
        c[CFG_MAX_DISCARD_SECTORS as usize..CFG_MAX_DISCARD_SECTORS as usize + 4]
            .copy_from_slice(&MAX_DISCARD_SECTORS.to_le_bytes());
        c[CFG_MAX_DISCARD_SEG as usize..CFG_MAX_DISCARD_SEG as usize + 4]
            .copy_from_slice(&MAX_DISCARD_SEG.to_le_bytes());
        c[CFG_DISCARD_SECTOR_ALIGNMENT as usize..CFG_DISCARD_SECTOR_ALIGNMENT as usize + 4]
            .copy_from_slice(&DISCARD_SECTOR_ALIGNMENT.to_le_bytes());
        c
    }

    #[allow(dead_code)]
    fn driver_ok(&self) -> bool {
        self.tp.status & 0x4 != 0 // DRIVER_OK bit
    }

    /// Walk a descriptor chain from `head`, expanding indirect tables — delegated to the shared
    /// `virtio_ring` adapter (backend-neutral split-queue walker over `GuestMem`).
    #[allow(dead_code)]
    fn collect_chain<M: GuestMem>(&mut self, mem: &M, head: u16) -> Vec<virtio_ring::Desc> {
        let qi = self.qidx();
        self.queues[qi].collect_chain(mem, head)
    }

    /// Process every available descriptor chain in the queue, then mark used + raise IRQ.
    /// Best-effort DISCARD: punch a hole in the backing file for [off, off+len). Discard is advisory,
    /// so any failure (unsupported fs, unaligned range) is ignored - the sectors simply keep their old
    /// contents, which is always a legal outcome. This mirrors a trim on a real device.
    fn discard(&mut self, off: u64, len: u64) -> std::io::Result<()> {
        self.disk.discard(off, len)
    }

    fn process_q<M: GuestMem>(&mut self, qi: usize, mem: &M) {
        let qi = qi.min(self.queues.len().saturating_sub(1));
        if !self.queues[qi].ready || self.queues[qi].num == 0 {
            return;
        }
        if self.has_backend() { return; }
        // ASYNC: submit whatever the guest made available, WITHOUT blocking for completion. The vCPU
        // thread returns to the guest, which posts the next request; `poll()` reaps completions each run
        // iteration. That is what lets queue depth actually form (serial pread made qd>=16 6x slower
        // than CH). If io_uring is unavailable (qcow2, or ring create failed), we fall back to the
        // synchronous drain, which is still correct — just not overlapped.
        #[cfg(target_os = "linux")]
        {
            if self.uring.is_none() {
                self.ensure_uring();
            }
            if self.uring.is_some() {
                self.submit_async(qi, mem);
            } else {
                self.process_sync(qi, mem);
            }
        }
        #[cfg(not(target_os = "linux"))]
        self.process_sync(qi, mem);
    }

    #[allow(dead_code)]
    fn process<M: GuestMem>(&mut self, mem: &M) {
        self.process_q(self.qidx(), mem);
    }

    /// Lazily create the io_uring if the disk is a raw file. qcow2 (raw_fd()==None) stays synchronous.
    #[cfg(target_os = "linux")]
    fn ensure_uring(&mut self) {
        // io_uring async block I/O is ENABLED by default (overlapping pread/pwrite gives queue depth
        // for bulk sequential I/O). It is correct now that the HLT-vCPU wake is fixed: on an io_uring
        // completion the reactor kicks the vCPU, KVM_RUN returns EINTR, and the run loop's on_interrupt()
        // services devices (drive_irq_lines -> blk.poll) to reap the completion and raise its IRQ.
        // Before that fix a completion landing while the vCPU was HLT-parked was never reaped (guest
        // stuck in kvm_vcpu_block) — that was a run-loop EINTR bug, not an io_uring one.
        // Set EHYP_NO_URING=1 to force the fully-synchronous inline path (e.g. debugging).
        if crate::envcfg::flag("EHYP_NO_URING") { return; }
        if self.uring.is_some() {
            return;
        }
        if self.disk.raw_fd().is_some() {
            if let Ok(r) = io_uring::IoUring::new(QUEUE_MAX as u32) {
                // Register a completion eventfd so the epoll thread can wake the vCPU the instant I/O
                // finishes (otherwise an HLT-parked I/O-bound guest waits for its timer tick).
                if let Ok(efd) = crate::sys::EventFd::new(crate::sys::EFD_NONBLOCK) {
                    if r.submitter().register_eventfd(efd.as_raw_fd()).is_ok() {
                        self.pod = Some(efd);
                    }
                }
                self.uring = Some(Box::new(r));
            }
        }
    }

    #[cfg(not(target_os = "linux"))]
    fn ensure_uring(&mut self) {}

    /// The io_uring completion eventfd, if async I/O is active. The VM's epoll thread watches it so a
    /// completion kicks the vCPU out of KVM_RUN. `None` on the synchronous (qcow2/no-uring) path.
    #[cfg(target_os = "linux")]
    pub fn wake_fd(&self) -> Option<crate::RawFd> {
        // A worker owns its own io_uring and injects completion IRQs via the GSI irqfd from its thread,
        // so the reactor must NOT also watch a completion eventfd (there is none). None = reactor only
        // waits on the generic wake eventfd.
        if self.has_backend() {
            return None;
        }
        self.pod.as_ref().map(|e| e.as_raw_fd())
    }

    /// Windows: no io_uring, so the device is always synchronous and the reactor has no blk fd.
    #[cfg(not(target_os = "linux"))]
    pub fn wake_fd(&self) -> Option<crate::RawFd> {
        None
    }

    /// Create the io_uring + completion eventfd now (called once at VM start, before the epoll thread is
    /// set up, so the device's eventfd can be registered with it). No-op if already created or qcow2.
    pub fn init_async(&mut self) {
        // When the dedicated worker thread owns the io_uring, the device must NOT open a second ring
        // on the same fd. The worker writes the GSI irqfd directly on completion, so the reactor does
        // not need a blk completion eventfd at all (wake_fd returns None in that case).
        if self.has_backend() {
            return;
        }
        self.ensure_uring();
    }

    /// Synchronous drain (the pre-async path): serve every available chain inline, then mark used+IRQ.
    fn process_sync<M: GuestMem>(&mut self, qi: usize, mem: &M) {
        let mut ring = std::mem::take(&mut self.queues[qi]);
        let drained = ring.drain(mem, |_head, chain| Some(self.handle_chain(mem, chain)));
        self.queues[qi] = ring;
        if drained.any_used {
            self.tp.interrupt_status |= 1;
            self.irq_pending = true;
        }
    }

    #[cfg(not(target_os = "linux"))]
    pub fn poll<M: GuestMem>(&mut self, _mem: &M) -> bool {
        false
    }

    /// Reap io_uring completions (non-blocking), post used entries + IRQ, and if the ring has room,
    /// submit any chains the guest posted while we were in KVM_RUN. Called each run-loop iteration.
    /// Returns true if it did any work (useful to skip a pointless KVM_RUN).
    #[cfg(target_os = "linux")]
    pub fn poll<M: GuestMem>(&mut self, mem: &M) -> bool {
        if self.has_backend() { return false; }
        let Some(ring) = self.uring.as_mut() else {
            return false;
        };
        // Any ready queue can have pending requests / completions.
        let ready_qs: Vec<usize> = self.queues.iter().enumerate().filter(|(_, q)| q.ready).map(|(i, _)| i).collect();
        if ready_qs.is_empty() {
            return false;
        }
        let mut did = false;
        // 1) Reap every ready completion; match each CQE to its request by user_data (= head).
        let mut completed: Vec<(u16, u32, u64, bool, bool)> = Vec::new();
        {
            let mut cq = ring.completion();
            cq.sync();
            while let Some(cqe) = cq.next() {
                let r = cqe.result();
                let ok = r >= 0;
                let head = cqe.user_data() as u16;
                if let Some(pos) = self.inflight.iter().position(|q| q.head == head) {
                    let req = self.inflight.swap_remove(pos);
                    completed.push((req.head, req.used_len, req.status_addr, req.status_writable, ok));
                }
            }
        }
        if !completed.is_empty() {
            // Match each completion to the queue whose ring holds its head: find a ready queue with
            // that descriptor head still pending in its avail ring; fall back to queue 0.
            for (head, used, status_addr, status_writable, ok) in completed {
                if status_writable {
                    let _ = mem.write_obj(if ok { 0u8 } else { 1u8 }, status_addr);
                }
                let qi = self.queues.iter().position(|q| {
                    q.ready && {
                        let mut c = q.clone();
                        c.has_avail(mem) && c.collect_chain(mem, head).is_empty() == false
                    }
                }).unwrap_or(0);
                let mut rq = std::mem::take(&mut self.queues[qi]);
                let _ = crate::virtio_ring::virtio_ring_add_used(&mut rq, mem, head, used);
                self.queues[qi] = rq;
            }
            self.tp.interrupt_status |= 1;
            self.irq_pending = true;
            did = true;
        }
        // 2) Submit newly-available chains ONLY (do NOT resubmit merely because requests are still in
        // flight — that looped 2M times with an empty SQ and achieved nothing while burning the vCPU).
        for qi in ready_qs {
            if self.queue_has_avail(qi, mem) {
                self.submit_async(qi, mem);
                did = true;
            }
        }
        did
    }

    #[cfg(target_os = "linux")]
    /// True if the guest has posted new avail entries we have not yet consumed.
    fn queue_has_avail<M: GuestMem>(&self, qi: usize, mem: &M) -> bool {
        let mut rq = self.queues[qi].clone();
        rq.has_avail(mem)
    }

    #[cfg(target_os = "linux")]
    /// Submit all currently-available IN/OUT chains to io_uring without waiting. Anything we cannot do
    /// as a single overlapped pread/pwrite (multi-desc, fragmented, flush/discard/get-id) is served
    /// synchronously and completed immediately.
    fn submit_async<M: GuestMem>(&mut self, qi: usize, mem: &M) {
        // Collect the avail chains first (with a head list), then push SQEs.
        let mut chains: Vec<(u16, Vec<virtio_ring::Desc>)> = Vec::new();
        {
            let mut rq = std::mem::take(&mut self.queues[qi]);
            rq.collect_avail(mem, &mut chains);
            self.queues[qi] = rq;
        }
        let fd = self.disk.raw_fd();
        for (head, chain) in chains {
            if chain.len() < 2 {
                self.complete_inline(qi, mem, head, 0);
                continue;
            }
            let mut hdr = [0u8; 16];
            mem.read_bytes(chain[0].addr, &mut hdr).ok();
            let req_type = virtio_ring::le_u32(&hdr, 0).unwrap_or(u32::MAX);
            let sector = virtio_ring::le_u64(&hdr, 8).unwrap_or(0);
            let status_desc = *chain.last().unwrap();
            let data_descs = &chain[1..chain.len() - 1];

            let overlappable = matches!(req_type, VIRTIO_BLK_T_IN | VIRTIO_BLK_T_OUT)
                && data_descs.len() == 1
                && fd.is_some()
                // Only route LARGE requests through io_uring. Small (e.g. 4 KiB) requests win from the
                // inline pread: their completion latency dominates, and the async eventfd+poll round
                // trip made qd1 4k random ~2x slower while giving no batching benefit. Large requests
                // (bulk sequential: boot, streaming, big reads/writes) are where overlapping N of them
                // in one submit beats serial pread — measured 3.5 -> 6.7 GiB/s at qd16 seqread.
                && data_descs[0].len >= 16 * 1024;
            if overlappable {
                let d = data_descs[0];
                // One contiguous host view spanning the whole descriptor (only if it lies in a single
                // region). Backends that cannot expose a raw pointer return None -> inline copy path.
                let host: Option<(*mut u8, usize)> = if req_type == VIRTIO_BLK_T_OUT {
                    mem.host_slice(d.addr, d.len as usize)
                        .map(|s| (s.as_ptr() as *mut u8, s.len()))
                } else {
                    mem.host_slice_mut(d.addr, d.len as usize)
                        .map(|s| (s.as_mut_ptr(), s.len()))
                };
                if let Some((ptr, glen)) = host {
                    if glen >= d.len as usize {
                            let used = if req_type == VIRTIO_BLK_T_IN { d.len + 1 } else { 1 };
                            // Prefer the O_DIRECT fd when EVERYTHING is 4 KiB aligned (buffer, length,
                            // file offset) — O_DIRECT then bypasses the page cache and the batch runs
                            // in parallel (14.9 vs 5.6 GiB/s at qd32 on this host). Otherwise fall back
                            // to the buffered fd for correctness.
                            let aligned = d.addr % 4096 == 0
                                && (d.len as u64) % 4096 == 0
                                && (sector * SECTOR) % 4096 == 0;
                            let use_fd = if aligned {
                                self.disk.raw_fd_direct().or(fd)
                            } else {
                                fd
                            };
                            let pushed = self.push_sqe(
                                use_fd.unwrap(),
                                ptr,
                                d.len,
                                sector * SECTOR,
                                req_type == VIRTIO_BLK_T_OUT,
                                head,
                            );
                            if pushed {
                                self.inflight.push(InflightReq {
                                    head,
                                    status_addr: status_desc.addr,
                                    status_writable: status_desc.flags & VIRTQ_DESC_F_WRITE != 0,
                                    used_len: used,
                                });
                                continue;
                            }
                        }
                    }
            }
            // Non-overlappable: serve inline (correct, not overlapped).
            let used = self.handle_chain(mem, &chain);
            self.complete_inline(qi, mem, head, used);
        }
        self.flush();
    }

    #[cfg(target_os = "linux")]
    /// Push one pread/pwrite SQE. Returns false if the submission queue is full. `user_data` is set to
    /// the descriptor head so the completion can be matched to its request exactly (io_uring does not
    /// guarantee completion order equals submission order).
    fn push_sqe(&mut self, fd: crate::RawFd, ptr: *mut u8, len: u32, off: u64, write: bool, head: u16) -> bool {
        let Some(ring) = self.uring.as_mut() else {
            return false;
        };
        let f = io_uring::types::Fd(fd);
        let base = if write {
            io_uring::opcode::Write::new(f, ptr as *const u8, len).offset(off).build()
        } else {
            io_uring::opcode::Read::new(f, ptr, len).offset(off).build()
        };
        let entry = base.user_data(head as u64);
        // SAFETY: the SQE references a guest buffer that is a stable mmap for the VM's lifetime and is
        // not freed before the completion is reaped (we track it in `inflight`).
        let r = unsafe { ring.submission().push(&entry) };
        r.is_ok()
    }

    #[cfg(target_os = "linux")]
    /// Submit all queued SQEs to the kernel.
    fn flush(&mut self) {
        if let Some(ring) = self.uring.as_mut() {
            let _ = ring.submit();
        }
    }

    /// Post a used entry immediately (for chains served synchronously inside submit_async/poll).
    #[allow(dead_code)]
    fn complete_inline<M: GuestMem>(&mut self, qi: usize, mem: &M, head: u16, used: u32) {
        let qi = qi.min(self.queues.len().saturating_sub(1));
        let mut rq = std::mem::take(&mut self.queues[qi]);
        let _ = crate::virtio_ring::virtio_ring_add_used(&mut rq, mem, head, used);
        self.queues[qi] = rq;
        self.tp.interrupt_status |= 1;
        self.irq_pending = true;
    }

    /// Original synchronous drain (kept for the qcow2 / no-io_uring path).
    fn _unused_old_process<M: GuestMem>(&mut self, mem: &M) {
        let mut ring = std::mem::take(&mut self.queues[0]);
        let drained = ring.drain(mem, |_head, chain| Some(self.handle_chain(mem, chain)));
        self.queues[0] = ring;
        if drained.any_used {
            self.tp.interrupt_status |= 1;
            self.irq_pending = true;
        }
    }

    /// Serve one descriptor chain: header / data / status, per the virtio-blk request layout.
    fn handle_chain<M: GuestMem>(&mut self, mem: &M, chain: &[virtio_ring::Desc]) -> u32 {
        crate::metrics::global()
            .blk_requests
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if chain.len() < 2 {
            return 0;
        }
        // header: {type u32, reserved u32, sector u64}
        let mut hdr = [0u8; 16];
        mem.read_bytes(chain[0].addr, &mut hdr).ok();
        let Some(req_type) = virtio_ring::le_u32(&hdr, 0) else {
            return 0;
        };
        let Some(sector) = virtio_ring::le_u64(&hdr, 8) else {
            return 0;
        };
        // the last descriptor is the status byte (chain.len() >= 2 checked above; use split_last so
        // there is no unwrap to trust).
        let Some((status_desc, data_descs)) = chain.split_last() else {
            return 0;
        };
        let status_desc = *status_desc;
        // between header (index 0) and status (last) are the data descriptors.
        let data_descs = &data_descs[1..];

        let mut status: u8 = 0; // OK
        match req_type {
            VIRTIO_BLK_T_IN => {
                let mut off = sector * SECTOR;
                'outer_in: for d in data_descs {
                    // ZERO-COPY: read straight into the guest memory pages backing this descriptor
                    // when the backend exposes a contiguous host view; otherwise fall back to a
                    // bounce buffer written back through the copy path.
                    let dlen = d.len as usize;
                    if let Some(host) = mem.host_slice_mut(d.addr, dlen) {
                        if self.disk.read_into(host, off).is_err() {
                            status = 1;
                            break 'outer_in;
                        }
                    } else {
                        let mut buf = vec![0u8; dlen];
                        if self.disk.read_into(&mut buf, off).is_err() {
                            status = 1;
                            break 'outer_in;
                        }
                        if mem.write_bytes(d.addr, &buf).is_err() {
                            status = 1;
                            break 'outer_in;
                        }
                    }
                    off += d.len as u64;
                }
            }
            VIRTIO_BLK_T_OUT => {
                let mut off = sector * SECTOR;
                'outer_out: for d in data_descs {
                    let dlen = d.len as usize;
                    if let Some(host) = mem.host_slice(d.addr, dlen) {
                        if self.disk.write_from(host, off).is_err() {
                            status = 1;
                            break 'outer_out;
                        }
                    } else {
                        let mut buf = vec![0u8; dlen];
                        if mem.read_bytes(d.addr, &mut buf).is_err() {
                            status = 1;
                            break 'outer_out;
                        }
                        if self.disk.write_from(&buf, off).is_err() {
                            status = 1;
                            break 'outer_out;
                        }
                    }
                    off += d.len as u64;
                }
            }
            VIRTIO_BLK_T_FLUSH => {
                let _ = self.disk.sync();
            }
            VIRTIO_BLK_T_DISCARD => {
                // Discard ranges: each data descriptor may carry one or more
                // virtio_blk_discard_write_zeroes records. We honour them best-effort with a hole
                // punch; a failure is not an error (discard is advisory). Matches qemu advertising
                // DISCARD and servicing it as a trim.
                for d in data_descs {
                    let n = (d.len / 16) as usize;
                    for i in 0..n {
                        let base = d.addr + (i as u64) * 16;
                        let mut rec = [0u8; 16];
                        if mem.read_bytes(base, &mut rec).is_err() {
                            break;
                        }
                        let Some(sec) = virtio_ring::le_u64(&rec, 0) else {
                            break;
                        };
                        let Some(num) = virtio_ring::le_u32(&rec, 8) else {
                            break;
                        };
                        let _ = self.discard(sec * SECTOR, num as u64 * SECTOR);
                    }
                }
            }
            VIRTIO_BLK_T_GET_ID => {
                if let Some(d) = data_descs.first() {
                    let id = b"easy-hypervisor-blk\0";
                    let n = id.len().min(d.len as usize);
                    let _ = mem.write_bytes(d.addr, &id[..n]);
                }
            }
            _ => status = 2, // UNSUPP
        }
        if tracing::enabled!(tracing::Level::DEBUG) {
            let ndesc = data_descs.len();
            let first_len = data_descs.first().map(|d| d.len).unwrap_or(0);
            tracing::debug!(
                req_type,
                sector = format!("{:#x}", sector),
                ndesc,
                first_len,
                status,
                "BLK REQ"
            );
        }
        if status_desc.flags & VIRTQ_DESC_F_WRITE != 0 {
            let _ = mem.write_obj(status, status_desc.addr);
        }
        // used length: for an IN request, the data bytes written; else the status byte.
        let used = if req_type == VIRTIO_BLK_T_IN {
            data_descs.iter().map(|d| d.len).sum::<u32>() + 1
        } else {
            1
        };
        0.max(used)
    }
}

/// Convenience: the whole device wrapped for shared access by the MMIO exit path.
pub type SharedBlk = Arc<std::sync::Mutex<VirtioBlkMmio>>;


impl crate::virtio_mmio::DevInfo for VirtioBlkMmio {
    fn device_id(&self) -> u32 { DEVICE_ID_BLOCK }
    fn features_word(&self, sel: u32) -> u32 {
        match sel {
            0 => (1u32<<BLK_F_SEG_MAX)|(1u32<<BLK_F_GEOMETRY)|(1u32<<BLK_F_BLK_SIZE)|(1u32<<BLK_F_FLUSH)|(1u32<<BLK_F_TOPOLOGY)|(1u32<<VIRTIO_F_INDIRECT_DESC)|(1u32<<BLK_F_DISCARD)|(1u32<<BLK_F_CONFIG_WCE) | if self.num_queues > 1 { 1u32 << 22 } else { 0 },
            1 => 1 | (1 << 2), // VIRTIO_F_VERSION_1 + VIRTIO_F_RING_PACKED (bit 34)
            _ => 0,
        }
    }
    fn config_bytes(&self, out: &mut Vec<u8>) {
        let c = VirtioBlkMmio::config_bytes(self);
        out.extend_from_slice(&c);
    }
    fn interrupt_status(&self, tval: u32) -> u32 {
        let pending = self.worker.as_ref().map(|w| {
            w.shared.used_seq.load(std::sync::atomic::Ordering::SeqCst)
                != w.shared.acked_seq.load(std::sync::atomic::Ordering::SeqCst)
        }).unwrap_or(false) || {
            #[cfg(target_os = "linux")]
            { self.blk_proc.as_ref().map(|p| p.completion_pending()).unwrap_or(false) }
            #[cfg(not(target_os = "linux"))]
            { false }
        };
        tval | u32::from(pending)
    }
}


impl MmioVirtio for VirtioBlkMmio {
    fn device_id(&self) -> u32 { 2 }
    fn install_worker(&mut self, w: crate::virtio_blk_worker::BlkWorker) { VirtioBlkMmio::install_worker(self, w) }
    #[cfg(target_os = "linux")]
    fn install_blk_proc(&mut self, p: crate::virtio_blk_worker::BackendProc) { VirtioBlkMmio::install_proc(self, p) }
    #[cfg(target_os = "linux")]
    fn blk_backend_notify_fd(&self) -> Option<crate::RawFd> {
        self.blk_proc.as_ref().map(|p| p.notify_fd())
    }
    fn read(&self, off: u64, data: &mut [u8]) { VirtioBlkMmio::read(self, off, data) }
    fn write(&mut self, off: u64, data: &[u8], mem: &vm_memory::GuestMemoryMmap) { VirtioBlkMmio::write(self, off, data, mem); }
    fn irq_state(&mut self) -> (bool, bool) { let d = std::mem::take(&mut self.deassert); (self.irq_pending, d) }
    fn take_worker_irq(&mut self) -> bool { VirtioBlkMmio::take_worker_irq(self) }
    fn wants_poll(&self) -> bool { true }
    fn poll(&mut self, mem: &vm_memory::GuestMemoryMmap) { VirtioBlkMmio::poll(self, mem); }
    fn wake_fd(&self) -> Option<crate::RawFd> { VirtioBlkMmio::wake_fd(self) }
    fn completion_signal(&self) -> Option<crate::defer::EventSignal> {
        self.worker.as_ref().map(|w| w.completion_signal()).or_else(|| {
            #[cfg(target_os = "linux")]
            { self.blk_proc.as_ref().map(|p| p.completion_signal()) }
            #[cfg(not(target_os = "linux"))]
            { None }
        })
    }
    fn worker_fds(&self) -> Option<(crate::RawFd, Option<crate::RawFd>)> { VirtioBlkMmio::worker_fds(self) }
    fn init_async(&mut self) { VirtioBlkMmio::init_async(self) }
    fn prepare_snapshot(&mut self) { VirtioBlkMmio::prepare_snapshot_impl(self) }
    fn resume_after_snapshot(&mut self) { VirtioBlkMmio::resume_after_snapshot_impl(self) }
    fn snapshot_state(&self) -> Option<Vec<u8>> {
        let mut w = crate::snapshot::W::new();
        self.tp.snapshot_into(&mut w);
        w.u16(self.num_queues);
        w.u32(self.queues.len() as u32);
        for q in &self.queues { w.bytes(&q.snapshot_bytes()); }
        w.bool(self.wce);
        w.bool(self.irq_pending);
        w.bool(self.deassert);
        // Trailing async-backend completion flag (see VirtioPciBlk::snapshot_state).
        let unacked = self.worker.as_ref().map(|w| {
            w.shared.used_seq.load(std::sync::atomic::Ordering::SeqCst)
                != w.shared.acked_seq.load(std::sync::atomic::Ordering::SeqCst)
        }).unwrap_or(false) || {
            #[cfg(target_os = "linux")]
            { self.blk_proc.as_ref().map(|p| p.completion_pending()).unwrap_or(false) }
            #[cfg(not(target_os = "linux"))]
            { false }
        };
        w.bool(unacked);
        Some(w.finished())
    }
    fn restore_state(&mut self, b: &[u8]) -> bool {
        let mut r = crate::snapshot::R::new(b);
        let Some(tp) = crate::virtio_mmio::Transport::restore_from(&mut r) else { return false; };
        let (Some(nq), Some(nlen)) = (r.u16(), r.u32()) else { return false; };
        let mut qs = Vec::with_capacity(nlen as usize);
        for _ in 0..nlen {
            let Some(qb) = r.bytes() else { return false; };
            let mut q = Queue::default();
            if !q.restore_bytes(qb) { return false; }
            qs.push(q);
        }
        if qs.is_empty() { qs.push(Queue::default()); }
        let (Some(wce), Some(irq), Some(de)) = (r.bool(), r.bool(), r.bool()) else { return false; };
        let restored_unacked = if r.1 < b.len() { r.bool().unwrap_or(false) } else { false };
        self.restored_unacked = restored_unacked;
        self.tp = tp;
        self.num_queues = nq;
        self.queues = qs;
        self.wce = wce;
        self.irq_pending = irq;
        self.deassert = de;
        // Push the restored queue geometry to the async backend (the worker was installed at VM
        // startup with an empty queue) and clear any pending completion flag so restored / migrated
        // guests can continue disk I/O instead of hanging on a request the worker never sees.
        if let Some(w) = self.worker.as_ref() {
            let q = &self.queues[0];
            if q.packed {
                let (a, aw, u, uw) = q.packed_cursors();
                w.set_packed_cursors(a, aw, u, uw);
            }
            self.set_geometry_to(w);
            let cur = w.shared.used_seq.load(std::sync::atomic::Ordering::SeqCst);
            w.shared.acked_seq.store(cur, std::sync::atomic::Ordering::SeqCst);
        }
        #[cfg(target_os = "linux")]
        if let Some(p) = self.blk_proc.as_ref() {
            let q = &self.queues[0];
            p.set_geometry_packed(q.num as u16, q.desc, q.avail, q.used, q.ready, q.packed);
            if q.packed {
                let (a, aw, u, uw) = q.packed_cursors();
                p.set_packed_cursors(a, aw, u, uw);
            }
            p.ack_completions();
        }
        true
    }
}

#[cfg(test)]
mod virtio_blk_tests { include!("virtio_blk_tests.rs"); }