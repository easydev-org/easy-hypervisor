//! Dedicated virtio-blk I/O worker: the device runs on its OWN thread so the guest vCPU can keep
//! running and post many requests while I/O is in flight (the root cause of the throughput gap was
//! that the synchronous device processed each request on the vCPU thread INSIDE the MMIO exit, so the
//! guest could never run ahead to build depth). The kick reaches the worker via a KVM_IOEVENTFD
//! (datamatch=0u32 => len==4 matches the guest's "notify queue 0"); the worker submits the whole
//! currently-available batch to io_uring WITHOUT waiting, reaps completions non-blocking on the next
//! loop, posts used-ring entries, and flags the vCPU to raise the completion IRQ (which sets
//! interrupt_status so the guest's ISR drains rather than treating it as spurious).

use crate::RawFd;
#[cfg(unix)]
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};

use vm_memory::GuestMemoryMmap;
use crate::hv::{GuestMem, HvError};

/// Guest-memory handle for the worker: plain host RAM, or a DMA view translating through a
/// virtio-iommu when the block device is behind one.
pub enum WorkerMem {
    Plain(Arc<GuestMemoryMmap>),
    Iommu(crate::virtio_iommu::IommuView),
}

impl WorkerMem {
    #[allow(dead_code)]
    fn plain(&self) -> Option<&GuestMemoryMmap> {
        match self {
            WorkerMem::Plain(m) => Some(m),
            WorkerMem::Iommu(_) => None,
        }
    }
}

impl GuestMem for WorkerMem {
    fn write_u64(&self, gpa: u64, value: u64) -> Result<(), HvError> {
        match self { WorkerMem::Plain(m) => m.write_u64(gpa, value), WorkerMem::Iommu(v) => v.write_u64(gpa, value) }
    }
    fn write_bytes(&self, gpa: u64, bytes: &[u8]) -> Result<(), HvError> {
        match self { WorkerMem::Plain(m) => m.write_bytes(gpa, bytes), WorkerMem::Iommu(v) => v.write_bytes(gpa, bytes) }
    }
    fn read_u64(&self, gpa: u64) -> Result<u64, HvError> {
        match self { WorkerMem::Plain(m) => m.read_u64(gpa), WorkerMem::Iommu(v) => v.read_u64(gpa) }
    }
    fn read_bytes(&self, gpa: u64, buf: &mut [u8]) -> Result<(), HvError> {
        match self { WorkerMem::Plain(m) => m.read_bytes(gpa, buf), WorkerMem::Iommu(v) => v.read_bytes(gpa, buf) }
    }
    fn read_u8(&self, gpa: u64) -> Result<u8, HvError> {
        match self { WorkerMem::Plain(m) => m.read_u8(gpa), WorkerMem::Iommu(v) => v.read_u8(gpa) }
    }
    fn write_u8(&self, gpa: u64, b: u8) -> Result<(), HvError> {
        // NOTE: GuestMemoryMmap's GuestMem impl does not override write_u8 (it returns the default
        // Unavailable), so delegate through write_bytes, which every backend implements.
        self.write_bytes(gpa, &[b])
    }
    fn size(&self) -> u64 {
        match self { WorkerMem::Plain(m) => m.size(), WorkerMem::Iommu(v) => v.size() }
    }
    fn host_slice(&self, gpa: u64, len: usize) -> Option<&[u8]> {
        match self { WorkerMem::Plain(m) => m.host_slice(gpa, len), WorkerMem::Iommu(v) => v.host_slice(gpa, len) }
    }
    fn host_slice_mut(&self, gpa: u64, len: usize) -> Option<&mut [u8]> {
        match self { WorkerMem::Plain(m) => m.host_slice_mut(gpa, len), WorkerMem::Iommu(v) => v.host_slice_mut(gpa, len) }
    }
}

#[cfg(unix)]
use crate::virtio_ring::{Desc, Ring, QUEUE_MAX};

#[cfg(unix)]
const SECTOR: u64 = 512;

#[derive(Clone, Copy, Default)]
pub struct Geom {
    pub size: u16,
    pub desc: u64,
    pub avail: u64,
    pub used: u64,
    pub ready: bool,
    pub packed: bool,
    pub dirty: bool,
    /// Packed-ring cursors restored from a snapshot (valid when `cursors_dirty` is set): the worker
    /// adopts them instead of starting its fresh packed ring at avail/used = 0 / wrap = 1.
    pub avail_idx: u16,
    pub avail_wrap: bool,
    pub used_idx: u16,
    pub used_wrap: bool,
    pub cursors_dirty: bool,
}

pub struct Shared {
    pub geom: Mutex<Geom>,
    /// Monotonic count of completion batches the worker has posted to the used ring. The virtio ISR
    /// bit0 ("used ring updated") is `used_seq != acked_seq`, which is race-free: a boolean
    /// set-by-worker / cleared-by-guest races so the guest can read 0 right after being interrupted
    /// (MEASURED: guest ISRREAD=0 after a WIRQ, mount hangs). A pair of monotonic counters has no such
    /// window — if the worker advanced used_seq at any point after the guest's last ACK, the guest sees
    /// bit0 set. This mirrors how qemu/openvmm model the interrupt (level = used idx advanced).
    pub used_seq: std::sync::atomic::AtomicU32,
    /// The used_seq value the guest last acknowledged (INTERRUPT_ACK with bit0). Guest/device thread.
    pub acked_seq: std::sync::atomic::AtomicU32,
    /// Optional per-device direct-irqfd eventfd: when >= 0 the worker writes it on completion so KVM
    /// delivers the device's MSI-X directly (and wakes a HLT-parked vCPU) with no run-loop
    /// involvement, like the vhost-user direct-irqfd path. Set by the PCI virtio-blk transport once
    /// the guest enables MSI-X (via `set_direct_irq`); -1 = fall back to irq_fd / notify_wake.
    pub direct_irq_fd: std::sync::atomic::AtomicI32,
    /// Per-VM wake callback (wakes a HLT-parked vCPU when a completion needs the run loop).
    pub wake: Option<std::sync::Arc<dyn Fn() + Send + Sync>>,
    /// Reusable completion future (P1-3): the worker signals this whenever it posts a batch of
    /// used-ring entries, so the run-loop reactor can AWAIT the device completion instead of
    /// polling `used_seq`. Mirrors the `defer::EventSignal` future used by the other host-producer
    /// devices.
    pub completion: crate::defer::EventSignal,
    /// Snapshot/migration quiesce: when set, the worker stops consuming new avail entries, lets
    /// in-flight requests complete (posting their used entries), then sets `parked` and waits
    /// until the flag clears. This makes the guest RAM (used ring + data + status) and the
    /// device's ring cursors consistent at snapshot / stop-and-copy time.
    pub hold: std::sync::atomic::AtomicBool,
    /// Set by the worker once `hold` is set and all in-flight requests have completed.
    pub parked: std::sync::atomic::AtomicBool,
    /// Packed-ring cursors (avail_idx, avail_wrap, used_idx, used_wrap) of the worker's private
    /// Ring, kept up to date after every batch (and when parked). The transport's own queue
    /// cursors are never updated by the worker, so snapshot must read/restore these.
    pub parked_cursors: Mutex<(u16, bool, u16, bool)>,
    /// Phase G: evio-blk extra volumes (volume id -> (raw fd, read_only)). Requests with a non-zero
    /// `reserved` volume id in the virtio-blk request header route to the matching fd.
    pub vols: Mutex<Vec<(u32, RawFd, bool)>>,
    /// True once the guest driver negotiated the evio-managed feature bit: a non-zero `reserved`
    /// volume id must then resolve even when no evio volume is attached (VOLUME_REMOVE -> IOERR).
    pub evio: std::sync::atomic::AtomicBool,
    /// True once the guest negotiated VIRTIO_F_EVENT_IDX for the blk queue (completion irqfd is
    /// then gated by used_event in the worker).
    pub event_idx: std::sync::atomic::AtomicBool,
}

pub struct BlkWorker {
    pub shared: Arc<Shared>,
    notify: Option<crate::sys::EventFd>,
    /// The guest-kick eventfd passed to spawn (registered as the KVM ioeventfd for QUEUE_NOTIFY).
    guest_kick: RawFd,
    /// Optional IOMMU translator (when the device is behind a virtio-iommu): DMA addresses in the
    /// virtqueue are IOVAs and must be translated to guest-physical before touching guest RAM.
    /// Owned by the worker thread after spawn; kept here as a lifetime marker.
    #[allow(dead_code)]
    dma: Option<crate::virtio_iommu::IommuView>,
}

impl BlkWorker {
    pub fn set_geometry(&self, size: u16, desc: u64, avail: u64, used: u64, ready: bool) {
        self.set_geometry_packed(size, desc, avail, used, ready, false);
    }

    pub fn set_geometry_packed(&self, size: u16, desc: u64, avail: u64, used: u64, ready: bool, packed: bool) {
        {
            let mut g = self.shared.geom.lock().unwrap_or_else(|e| e.into_inner());
            let (cd, ai, aw, ui, uw) = (g.cursors_dirty, g.avail_idx, g.avail_wrap, g.used_idx, g.used_wrap);
            *g = Geom { size, desc, avail, used, ready, packed, dirty: true, avail_idx: ai, avail_wrap: aw, used_idx: ui, used_wrap: uw, cursors_dirty: cd };
        }
        if let Some(n) = self.notify.as_ref() {
            let _ = n.write(1);
        }
    }
    /// Adopt packed-ring cursors restored from a snapshot (the worker's fresh packed ring starts at
    /// 0/wrap=1, which would desync from the guest's restored packed ring).
    pub fn set_packed_cursors(&self, avail_idx: u16, avail_wrap: bool, used_idx: u16, used_wrap: bool) {
        {
            let mut g = self.shared.geom.lock().unwrap_or_else(|e| e.into_inner());
            g.avail_idx = avail_idx;
            g.avail_wrap = avail_wrap;
            g.used_idx = used_idx;
            g.used_wrap = used_wrap;
            g.cursors_dirty = true;
        }
        if let Some(n) = self.notify.as_ref() {
            let _ = n.write(1);
        }
    }
    /// The completion future signalled by the worker after each batch of used-ring posts.
    pub fn completion_signal(&self) -> crate::defer::EventSignal {
        self.shared.completion.clone()
    }
    /// Ask the worker to drain in-flight I/O and park; returns once it is parked (or timed out).
    pub fn quiesce(&self, timeout: std::time::Duration) -> bool {
        use std::sync::atomic::Ordering;
        self.shared.hold.store(true, Ordering::SeqCst);
        if let Some(n) = self.notify.as_ref() {
            let _ = n.write(1);
        }
        let deadline = std::time::Instant::now() + timeout;
        while std::time::Instant::now() < deadline {
            if self.shared.parked.load(Ordering::SeqCst) {
                return true;
            }
            std::thread::sleep(std::time::Duration::from_micros(200));
        }
        false
    }
    /// Packed-ring cursors the worker is currently at (live, updated after every batch).
    pub fn parked_packed_cursors(&self) -> (u16, bool, u16, bool) {
        *self.shared.parked_cursors.lock().unwrap_or_else(|e| e.into_inner())
    }
    /// Release a quiesce and let the worker consume new avail entries again.
    pub fn unquiesce(&self) {
        use std::sync::atomic::Ordering;
        self.shared.hold.store(false, Ordering::SeqCst);
        self.shared.parked.store(false, Ordering::SeqCst);
        if let Some(n) = self.notify.as_ref() {
            let _ = n.write(1);
        }
    }
    /// Attach an IOMMU translator (device behind virtio-iommu). Must be called before the worker
    /// starts servicing queues; the worker reads it at start via `spawn_with_dma`.
    pub fn kick_fd(&self) -> Option<RawFd> {
        if self.guest_kick >= 0 { Some(self.guest_kick) } else { None }
    }
}

#[cfg(unix)]
pub fn spawn(
    mem: Arc<GuestMemoryMmap>,
    fd_buf: RawFd,
    fd_dir: Option<RawFd>,
    notify_fd: RawFd,
    shared: Arc<Shared>,
    irq_fd: RawFd,
) -> std::io::Result<BlkWorker> {
    spawn_with_dma(mem, fd_buf, fd_dir, notify_fd, shared, irq_fd, None)
}

#[cfg(not(unix))]
pub fn spawn(
    _mem: Arc<GuestMemoryMmap>,
    _fd_buf: RawFd,
    _fd_dir: Option<RawFd>,
    _notify_fd: RawFd,
    _shared: Arc<Shared>,
    _irq_fd: RawFd,
) -> std::io::Result<BlkWorker> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "virtio-blk io_uring worker is Linux-only; using the synchronous device path on Windows",
    ))
}

/// Like [`spawn`] but with an optional IOMMU translator for devices behind a virtio-iommu. All DMA
/// addresses in the queue (rings, descriptors, data buffers) are translated through `dma` before
/// guest memory is touched.
#[cfg(unix)]
pub fn spawn_with_dma(
    mem: Arc<GuestMemoryMmap>,
    fd_buf: RawFd,
    fd_dir: Option<RawFd>,
    notify_fd: RawFd,
    shared: Arc<Shared>,
    irq_fd: RawFd,
    dma: Option<crate::virtio_iommu::IommuView>,
) -> std::io::Result<BlkWorker> {
    let notify = crate::sys::EventFd::new(crate::sys::EFD_NONBLOCK).ok();
    let wake_fd = notify.as_ref().map(|e| e.as_raw_fd());
    let shared_w = shared.clone();
    std::thread::Builder::new()
        .name("virtio-blk-io".into())
        .spawn(move || worker_main(mem, fd_buf, fd_dir, notify_fd, wake_fd, shared_w, irq_fd, dma))?;
    Ok(BlkWorker { shared, notify, guest_kick: notify_fd, dma: None })
}

/// Windows: the dedicated worker is io_uring-based (Linux-only), so the caller keeps the
/// synchronous virtio-blk path. This returns an unusable-worker error; callers log and fall back
/// to the in-device synchronous service path, which is fully functional.
#[cfg(not(unix))]
pub fn spawn_with_dma(
    _mem: Arc<GuestMemoryMmap>,
    _fd_buf: RawFd,
    _fd_dir: Option<RawFd>,
    _notify_fd: RawFd,
    _shared: Arc<Shared>,
    _irq_fd: RawFd,
    _dma: Option<crate::virtio_iommu::IommuView>,
) -> std::io::Result<BlkWorker> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "virtio-blk io_uring worker is Linux-only; using the synchronous device path on Windows",
    ))
}


/// Reap ready completions only (no new submissions): used by the snapshot quiesce path. Posts
/// the used-ring entries for the completed requests so guest RAM is consistent before a snapshot
/// One in-flight io_uring request, indexed by its fixed slot (the CQE user_data carries
/// `slot << 16 | head`). Replaces the per-request Vec push/remove + HashMap of iovecs: completion
/// lookup is O(1) and the table is allocated once per worker.
#[derive(Clone, Copy)]
struct InflightSlot {
    head: u16,
    addr: u64,
    sw: bool,
    used: u32,
    active: bool,
    /// Vectored request: iovec array stored in the per-slot `iov` buffer (Readv/Writev).
    vectored: bool,
}

const SLOT_N: usize = 256;

struct Inflight {
    slots: [InflightSlot; SLOT_N],
    count: usize,
    /// Per-slot iovec arrays for vectored requests (allocated lazily, reused across requests).
    iov: [Vec<libc::iovec>; SLOT_N],
    /// Next slot to try in `alloc` (free-slot search hint).
    hint: usize,
}

impl Inflight {
    fn new() -> Self {
        Inflight {
            slots: [InflightSlot { head: 0, addr: 0, sw: false, used: 0, active: false, vectored: false }; SLOT_N],
            count: 0,
            iov: std::array::from_fn(|_| Vec::new()),
            hint: 0,
        }
    }
    fn is_empty(&self) -> bool { self.count == 0 }
    fn len(&self) -> usize { self.count }
    /// Allocate a free slot index (None when full). Scans from the last allocated slot so a
    /// shallow queue (qd8) finds a free slot in O(1) instead of rescanning from 0.
    /// Release a slot reserved by alloc() when the SQE could not be pushed.
    fn release(&mut self, slot: usize) {
        self.slots[slot].active = false;
    }
    fn alloc(&mut self) -> Option<usize> {
        for k in 0..SLOT_N {
            let i = (self.hint + k) % SLOT_N;
            if !self.slots[i].active {
                self.hint = (i + 1) % SLOT_N;
                return Some(i);
            }
        }
        None
    }
    fn push(&mut self, slot: usize, head: u16, addr: u64, sw: bool, used: u32, vectored: bool) {
        self.slots[slot] = InflightSlot { head, addr, sw, used, active: true, vectored };
        self.count += 1;
    }
    /// Remove and return the slot for a CQE user_data (`slot << 16 | head`).
    fn take(&mut self, user_data: u64) -> Option<(u16, u64, bool, u32, bool)> {
        let slot = (user_data & 0xffff) as usize;
        let head = (user_data >> 16) as u16;
        if slot >= SLOT_N || !self.slots[slot].active || self.slots[slot].head != head {
            // Fallback: scan (should not happen).
            for s in 0..SLOT_N {
                if self.slots[s].active && self.slots[s].head == head {
                    let x = self.slots[s];
                    self.slots[s].active = false;
                    self.count -= 1;
                    return Some((x.head, x.addr, x.sw, x.used, x.vectored));
                }
            }
            return None;
        }
        let x = self.slots[slot];
        self.slots[slot].active = false;
        self.count -= 1;
        Some((x.head, x.addr, x.sw, x.used, x.vectored))
    }
}

/// or migration stop-and-copy.
#[cfg(unix)]
fn reap_completions<M: GuestMem>(
    mem: &M,
    ring: &mut io_uring::IoUring,
    q: &mut Ring,
    inflight: &mut Inflight,
) -> bool {
    let mut posted = false;
    let mut cq = ring.completion();
    cq.sync();
    while let Some(cqe) = cq.next() {
        let ok = cqe.result() >= 0;
        if let Some((h, addr, sw, used, _v)) = inflight.take(cqe.user_data()) {
            if sw {
                let _ = GuestMem::write_u8(&*mem, addr, if ok { 0u8 } else { 1u8 });
            }
            let _ = q.post_used(&*mem, h, used);
            posted = true;
        }
    }
    posted
}

/// One pass of the io_uring request/completion engine shared by the thread worker and the P5
/// backend process: reap ready CQEs, collect the guest's available chains, submit non-blocking
/// overlapped I/O, serve non-overlappable chains inline, and return true when any used-ring entry
/// was posted this pass.
#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
fn service_ring<M: GuestMem>(
    mem: &M,
    ring: &mut io_uring::IoUring,
    q: &mut Ring,
    inflight: &mut Inflight,
    chains: &mut Vec<(u16, Vec<Desc>)>,
    fd_buf: RawFd,
    fd_dir: Option<RawFd>,
    vols: &Mutex<Vec<(u32, RawFd, bool)>>,
    evio: bool,
) -> bool {
    let _ = fd_dir;
    // 1) Reap any ready completions (non-blocking), post used entries.
    let mut posted = false;
    {
        let mut cq = ring.completion();
        cq.sync();
        while let Some(cqe) = cq.next() {
            let ok = cqe.result() >= 0;
            if let Some((h, addr, sw, used, _v)) = inflight.take(cqe.user_data()) {
                if !ok {
                    tracing::debug!(head = h, res = cqe.result(), "virtio-blk worker: request failed");
                }
                if sw {
                    let _ = GuestMem::write_u8(&*mem, addr, if ok { 0u8 } else { 1u8 });
                }
                let _ = q.post_used(&*mem, h, used);
                posted = true;
            }
        }
    }

    // 2) Drain all currently-available chains and SUBMIT them (no wait) — the guest keeps running and
    //    adding more, so this batch can be large. Non-overlappable chains served inline.
    q.collect_avail_reuse(&*mem, chains);
    if !chains.is_empty() {
        {
            let mut sq = ring.submission();
            for (head, chain) in chains.iter() {
                if chain.len() < 2 {
                    let _ = q.post_used(&*mem, *head, 0);
                    posted = true;
                    continue;
                }
                let mut hdr = [0u8; 16];
                let _ = GuestMem::read_bytes(&*mem, chain[0].addr, &mut hdr);
                let req_type = crate::virtio_ring::le_u32(&hdr, 0).unwrap_or(u32::MAX);
                let vol = crate::virtio_ring::le_u32(&hdr, 4).unwrap_or(0);
                let sector = crate::virtio_ring::le_u64(&hdr, 8).unwrap_or(0);
                let status_desc = *chain.last().unwrap();
                let data = &chain[1..chain.len() - 1];
                let is_in = req_type == 0;
                let is_out = req_type == 1;
                // Phase G: route evio volume requests (header reserved != 0) to the volume fd.
                // Only the evio driver does this: when it negotiated evio-managed, a non-zero
                // reserved is always a volume id (missing -> IOERR, even with an empty table after
                // VOLUME_REMOVE). Native virtio drivers never negotiate it and may write non-zero
                // garbage into reserved; without an attached evio volume table they stay on the
                // default disk.
                let mut fd_use = fd_buf;
                let route_vol = vol != 0
                    && (evio || !vols.lock().unwrap_or_else(|e| e.into_inner()).is_empty());
                if route_vol {
                    let entry = vols
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .iter()
                        .find(|(id, _, _)| *id == vol)
                        .copied();
                    match entry {
                        Some((_, fd, ro)) if !(ro && (is_out || req_type == 4)) => fd_use = fd,
                        _ => {
                            if status_desc.flags & 2 != 0 {
                                let _ = GuestMem::write_u8(&*mem, status_desc.addr, 1u8);
                            }
                            let _ = q.post_used(&*mem, *head, 1);
                            posted = true;
                            continue;
                        }
                    }
                }
                // NOTE: the old per-request inline fast path (direct pread/pwrite for a single
                // small chain when nothing is in flight) was removed: it serialised the worker
                // thread on the disk read and bypassed io_uring's async pipelining, which cost
                // ~7% on 4K qd8 (95k -> 102k IOPS) and ~12% on 4K qd16 / 64K qd8 once enabled
                // for every single-chain request. All requests now go through io_uring.
                let mut overlapped = false;
                if (is_in || is_out) && data.len() > 1 {
                    // Fill the per-slot iovec buffer directly (no per-request Vec allocation).
                    // Linux blk-mq splits every 64K request into multi-descriptor chains, so
                    // this is the hot path for 64K workloads.
                    if let Some(slot) = inflight.alloc() {
                        let mut total: usize = 0;
                        let mut ok = true;
                        {
                            let slot_iov = &mut inflight.iov[slot];
                            slot_iov.clear();
                            for d in data {
                                let ptr = if is_out {
                                    mem.host_slice(d.addr, d.len as usize).map(|s| s.as_ptr() as *const u8 as *mut u8)
                                } else {
                                    mem.host_slice_mut(d.addr, d.len as usize).map(|s| s.as_mut_ptr())
                                };
                                match ptr {
                                    Some(p) => {
                                        slot_iov.push(libc::iovec { iov_base: p as *mut libc::c_void, iov_len: d.len as usize });
                                        total += d.len as usize;
                                    }
                                    None => { ok = false; break; }
                                }
                            }
                        }
                        if ok && total > 0 {
                            let off = sector * SECTOR;
                            let fd = fd_use;
                            let f = io_uring::types::Fd(fd);
                            let slot_iov = &inflight.iov[slot];
                            let entry = if is_out {
                                io_uring::opcode::Writev::new(f, slot_iov.as_ptr(), slot_iov.len() as u32).offset(off).build()
                            } else {
                                io_uring::opcode::Readv::new(f, slot_iov.as_ptr() as *const libc::iovec, slot_iov.len() as u32).offset(off).build()
                            }
                            .user_data(((*head as u64) << 16) | slot as u64);
                            // SAFETY: guest buffers are stable mmaps; the iovec lives in inflight.iov[slot] until reap.
                            if unsafe { sq.push(&entry) }.is_ok() {
                                let used = if is_in { total as u32 + 1 } else { 1 };
                                inflight.push(slot, *head, status_desc.addr, status_desc.flags & 2 != 0, used, true);
                                overlapped = true;
                            } else {
                                // SQ full: release the slot we reserved (push not called)
                                inflight.release(slot);
                            }
                        } else {
                            inflight.release(slot);
                        }
                    }
                }
                // ONE io_uring request for the whole contiguous data run. Linux splits each
                // read() into a chain of descriptors; submitting each descriptor separately made a
                // 1 MiB read complete as many sequential CQEs (the worker's own instrumentation
                // showed a 1 MiB request taking 1.2–2.4 ms on a multi-descriptor chain vs 0.22 ms
                // when it happened to arrive as one descriptor). Coalesce consecutive descriptors
                // that are physically contiguous into a single Read/Write of the total length.
                if (is_in || is_out) && !data.is_empty() {
                    let d0 = data[0];
                    let mut total: u64 = d0.len as u64;
                    for d in &data[1..] {
                        if d.addr == d0.addr + total {
                            total += d.len as u64;
                        } else {
                            total = 0;
                            break;
                        }
                    }
                    if total > 0 && total <= u32::MAX as u64 {
                        let host = if is_out {
                            mem.host_slice(d0.addr, total as usize).map(|s| s.as_ptr() as usize)
                        } else {
                            mem.host_slice_mut(d0.addr, total as usize).map(|s| s.as_mut_ptr() as usize)
                        };
                        if let Some(ptr) = host {
                            if let Some(slot) = inflight.alloc() {
                                let off = sector * SECTOR;
                                let fd = fd_use;
                                let f = io_uring::types::Fd(fd);
                                let entry = if is_out {
                                    io_uring::opcode::Write::new(f, ptr as *const u8, total as u32).offset(off).build()
                                } else {
                                    io_uring::opcode::Read::new(f, ptr as *mut u8, total as u32).offset(off).build()
                                }
                                .user_data(((*head as u64) << 16) | slot as u64);
                                // SAFETY: guest buffer is a stable mmap for the VM lifetime.
                                if unsafe { sq.push(&entry) }.is_ok() {
                                    let used = if is_in { total as u32 + 1 } else { 1 };
                                    inflight.push(slot, *head, status_desc.addr, status_desc.flags & 2 != 0, used, false);
                                    overlapped = true;
                                }
                            }
                        }
                    }
                }
                if !overlapped {
                    let used = inline_complete(&*mem, fd_use, chain);
                    if status_desc.flags & 2 != 0 {
                        let _ = GuestMem::write_u8(&*mem, status_desc.addr, 0u8);
                    }
                    let _ = q.post_used(&*mem, *head, used);
                    posted = true;
                }
            }
        }
    }
    posted
}

#[cfg(unix)]
fn worker_main(
    mem_plain: Arc<GuestMemoryMmap>,
    fd_buf: RawFd,
    _fd_dir: Option<RawFd>,
    notify_fd: RawFd,
    wake_fd: Option<RawFd>,
    shared: Arc<Shared>,
    irq_fd: RawFd,
    dma: Option<crate::virtio_iommu::IommuView>,
) {
    let mem: WorkerMem = match dma {
        Some(v) => WorkerMem::Iommu(v),
        None => WorkerMem::Plain(mem_plain),
    };
    let mem = Arc::new(mem);
    let mut ring = match io_uring::IoUring::new(QUEUE_MAX as u32) {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(err = %e, "virtio-blk worker: io_uring create failed");
            return;
        }
    };
    // Event-driven completions: register an eventfd that io_uring signals (async form, so it fires per
    // CQE without an extra userspace-read step) whenever a completion lands. The worker then blocks on
    // poll(notify, wake, cq) with NO timeout — a pure edge-driven loop, no 1ms polling. This is the
    // 'device truly awaits I/O' model; latency is the interrupt, not a timer tick.
    // Use register_eventfd (FULL notify), NOT register_eventfd_async. The async variant only signals for
    // IOs that complete asynchronously in the kernel; an IO that completes INLINE (e.g. a read that hits
    // the page cache) posts a CQE but does NOT signal the eventfd. This worker drains the CQ to empty
    // every iteration, so with register_eventfd every CQE (inline OR async) re-arms the edge and wakes
    // us. With _async, an inline-completed CQE while the guest is HLT-ed left us blocked in poll(-1) with
    // a CQE forever unread (MEASURED: the "worker hangs at mount" deadlock — mount re-reads metadata the
    // boot already cached, so those reads complete inline and never signalled).
    let cq_efd = match crate::sys::EventFd::new(crate::sys::EFD_NONBLOCK) {
        Ok(e) => {
            if ring.submitter().register_eventfd(e.as_raw_fd()).is_ok() {
                Some(e)
            } else {
                None
            }
        }
        Err(_) => None,
    };
    let cq_fd: RawFd = cq_efd.as_ref().map(|e| e.as_raw_fd()).unwrap_or(-1);
    let mut q = Ring::new();
    let mut first = true;
    // Last ring geometry the worker applied, so a geometry refresh with unchanged addresses does
    // not reset the cursor: re-aligning `next_avail` on every refresh would silently discard the
    // avail entry a guest just posted (and on restore/migration the PCI notify ioeventfd is not
    // registered yet, so every notify publishes geometry and triggers that reset).
    let mut last_geom: (u16, u64, u64, u64, bool) = (0, 0, 0, 0, false);
    let mut inflight = Inflight::new();
    // Pinned iovec arrays + guest pointers for in-flight vectored requests (readv/writev): freed on
    // CQE reap. Keeps the kernel's iovec pointers valid until completion.
    let mut chains: Vec<(u16, Vec<Desc>)> = Vec::new();
    // QEMU iothread adaptive poll window for the shallow-queue CQ poll above.
    let mut blk_poll_ns: u64 = 0;
    // QEMU vq->signalled_used: the used index at the last completion notification.
    let mut blk_signalled_used: u16 = 0;
    // Read once: envcfg::get takes the global cache mutex and clones a String per call, which was
    // a measurable per-pass cost on the qd1 hot path (QEMU has no such per-iteration lookup).
    // QEMU's iothread default poll_max_ns is 32768, but only handlers that registered a poll
    // callback (io_uring / host notifier) are polled and QEMU falls out of poll mode as soon as
    // the io_uring fd monitor has ready work; measured on this host, 32us busy-polling the blk
    // ring window made qd1 SLOWER (4K qd1 39k vs 64k with polling off) because the worker burns
    // vCPU-shared CPU while the guest is waiting on the completion IRQ. Default 0 = off
    // (EHYP_BLK_POLL_MAX_NS=32768 restores the poll window).
    let poll_max_ns = crate::envcfg::get("EHYP_BLK_POLL_MAX_NS")
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0);
    // Shared avail-ring state for the ppoll-time check (QEMU virtio_queue_host_notifier_aio_poll:
    // `vq->vring.desc && !virtio_queue_empty(vq)`): bit 63 = ready && desc != 0, bits 48..63 =
    // avail ring GPA, bits 0..16 = next_avail. Written whenever the geometry changes or next_avail
    // advances, read by the idle wait below.
    static BLK_AVAIL: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let publish_avail = |q: &Ring| {
        let v = if q.ready && q.desc != 0 && q.avail != 0 {
            (1u64 << 63) | ((q.avail & 0xFFFF_FFFF_FFFF) << 16) | (q.next_avail as u64)
        } else {
            0
        };
        BLK_AVAIL.store(v, std::sync::atomic::Ordering::Release);
    };
    // Reusable single-iovec slab for the common 1-descriptor data chain: the iovec must stay
    // valid until the io_uring CQE, so each head keeps its own slot and the Box is reused.

    loop {
        // WAIT STRATEGY — the model qemu / Firecracker / Cloud Hypervisor use, and the fix for the
        // "worker hangs at mount" deadlock. DO NOT block on an io_uring completion eventfd: it
        // coalesces ("at least one completion when completions exist"), so a completion that lands just
        // after we read the eventfd leaves us blocked in poll(-1) with a CQE unread (MEASURED: worker
        // stuck in do_poll forever, guest frozen at 1.077s). Instead:
        //   * requests IN FLIGHT -> submit_and_wait(1) == io_uring_enter(GETEVENTS, min_complete=1).
        //     Blocks in the kernel, returns EXACTLY when >=1 CQE is ready — no eventfd, no race. Every
        //     submitted SQE always gets a CQE (even on error), so this cannot hang.
        //   * nothing in flight -> poll(notify, wake) for a new guest kick / geometry change.
        if !inflight.is_empty() {
            // EVENTFD-DRIVEN COMPLETION (the Cloud Hypervisor / Firecracker io_uring model):
            // io_uring signals cq_efd on every CQE (register_eventfd, FULL notify). Order matters:
            //   1. drain cq_efd (non-blocking read) BEFORE looking at the CQ, so a CQE that was
            //      posted before the drain is still seen by the CQ check below (no lost wakeup);
            //   2. if the CQ has no completions and the guest has nothing pending, block in
            //      poll(notify, wake, cq_fd) instead of submit_and_wait(1);
            //   3. any CQE posted after the drain signals cq_efd again and wakes poll.
            // Note: cq_fd is only read right before blocking (below): reading it every pass
            // cost one eventfd syscall per completion batch even when the CQ already had entries.
            let cq_len = {
                let mut cq = ring.completion();
                cq.sync();
                cq.len()
            };
            let pending_avail = q.has_pending(&*mem);
            if cq_len == 0 && !pending_avail && ring.submission().len() == 0 {
                if cq_fd >= 0 {
                    // Drain cq_fd BEFORE the final CQ check. The eventfd is a counter: a CQE that
                    // lands between the cq.sync() above and this read is consumed by the read and
                    // would never re-arm the eventfd -> the worker would block in poll(-1) with
                    // an unread CQE (MEASURED: CI hang after rand_r64k_qd16 with the CQE landing
                    // in that window). Re-check the CQ after draining; if a CQE arrived in the
                    // window, skip the blocking poll and go reap it.
                    let mut b = [0u8; 8];
                    unsafe { libc::read(cq_fd, b.as_mut_ptr() as *mut libc::c_void, 8) };
                }
                let cq_len2 = {
                    let mut cq = ring.completion();
                    cq.sync();
                    cq.len()
                };
                if cq_len2 == 0 {
                let mut fds = [
                    libc::pollfd { fd: notify_fd, events: libc::POLLIN, revents: 0 },
                    libc::pollfd { fd: wake_fd.unwrap_or(-1), events: libc::POLLIN, revents: 0 },
                    libc::pollfd { fd: cq_fd, events: libc::POLLIN, revents: 0 },
                ];
                let timeout = if shared.hold.load(Ordering::SeqCst) { 5 } else { -1 };
                let rc = unsafe { libc::poll(fds.as_mut_ptr(), 3, timeout) };
                if rc > 0 {
                    for pfd in fds.iter() {
                        if pfd.fd >= 0 && pfd.revents & libc::POLLIN != 0 {
                            let mut b = [0u8; 8];
                            unsafe { libc::read(pfd.fd, b.as_mut_ptr() as *mut _, 8); }
                        }
                    }
                }
                }
            }
        } else {
            // QEMU iothread adaptive polling also covers the idle gap after a completion: in
            // poll mode the host notifier's poll callback checks the avail ring directly, so a
            // qd1 guest that posts its next request within poll_ns is picked up without a
            // blocking wait + futex wake. Use ppoll with the nanosecond poll window (poll(2)
            // only has millisecond resolution); when poll_ns is 0 this is the plain blocking wait.
            let mut fds = [
                libc::pollfd { fd: notify_fd, events: libc::POLLIN, revents: 0 },
                libc::pollfd { fd: wake_fd.unwrap_or(-1), events: libc::POLLIN, revents: 0 },
            ];
            let hold = shared.hold.load(Ordering::SeqCst);
            let iter_start = std::time::Instant::now();
            // QEMU poll mode: run_poll_handlers busy-polls the host notifier's poll callback
            // (avail ring non-empty — a guest memory read, no syscalls) for up to poll_ns before
            // falling back to the fd-monitor wait. Do NOT sleep in ppoll for the poll window:
            // a kick arriving during a ppoll sleep pays a kernel wakeup, while QEMU's iothread
            // is spinning on the ring and sees the new avail.idx immediately.
            let mut have_work = false;
            if !hold && poll_max_ns > 0 && blk_poll_ns > 0 {
                let deadline = iter_start + std::time::Duration::from_nanos(blk_poll_ns);
                loop {
                    let v = BLK_AVAIL.load(std::sync::atomic::Ordering::Acquire);
                    if v != 0 {
                        let avail = ((v >> 16) & 0xFFFF_FFFF_FFFF) as u64;
                        let next_avail = (v & 0xFFFF) as u16;
                        let mut b = [0u8; 2];
                        if crate::hv::GuestMem::read_bytes(mem.as_ref(), avail + 2, &mut b).is_ok()
                            && u16::from_le_bytes(b) != next_avail
                        {
                            have_work = true;
                            // Drain the kick eventfd that posted this work so the next idle
                            // wait blocks instead of waking on a stale kick (extra empty pass).
                            let mut kb = [0u8; 8];
                            unsafe { libc::read(notify_fd, kb.as_mut_ptr() as *mut libc::c_void, 8) };
                            break;
                        }
                    }
                    if std::time::Instant::now() >= deadline { break; }
                    std::hint::spin_loop();
                }
            }
            if !have_work {
                let rc = if hold {
                    unsafe { libc::poll(fds.as_mut_ptr(), 2, 5) }
                } else {
                    unsafe { libc::poll(fds.as_mut_ptr(), 2, -1) }
                };
                if rc > 0 {
                    for pfd in fds.iter() {
                        if pfd.fd >= 0 && pfd.revents & libc::POLLIN != 0 {
                            let mut b = [0u8; 8];
                            // SAFETY: eventfd counter read on a valid registered eventfd.
                            unsafe {
                                libc::read(pfd.fd, b.as_mut_ptr() as *mut _, 8);
                            }
                        }
                    }
                }
            }
            // adjust_polling_time: grow on a prompt kick (the guest keeps the queue busy),
            // reset when the wait outlived poll_max_ns (queue idle). Runs even when
            // blk_poll_ns == 0 so the window can start (4us) after the first prompt kick.
            if poll_max_ns > 0 && !hold {
                let block_ns = iter_start.elapsed().as_nanos() as u64;
                if block_ns <= blk_poll_ns {
                    // sweet spot
                } else if block_ns > poll_max_ns {
                    blk_poll_ns = 0;
                } else if blk_poll_ns < poll_max_ns {
                    // start at 4us like QEMU adjust_polling_time (was 0 * 2 = 0, so the idle
                    // window never turned on)
                    blk_poll_ns = if blk_poll_ns == 0 { 4_000 } else { (blk_poll_ns * 2).min(poll_max_ns) };
                }
            }
        }
        // Snapshot/migration quiesce: stop taking new avail chains; finish in-flight requests so
        // their used entries (and data/status writes) land in guest RAM, then park until released.
        // Checked before the geometry/ready gate: at early-boot snapshots the queue may not be
        // ready yet, and the worker must still park instead of blocking in poll until timeout.
        if shared.hold.load(Ordering::SeqCst) {
            if !inflight.is_empty() {
                let _ = ring.submit_and_wait(1);
                let posted = reap_completions(&*mem, &mut ring, &mut q, &mut inflight);
                if posted {
                    shared.used_seq.fetch_add(1, Ordering::SeqCst);
                    shared.completion.signal();
                }
                continue;
            }
            if q.ready && q.has_pending(&*mem) {
                let posted = service_ring(&*mem, &mut ring, &mut q, &mut inflight, &mut chains, fd_buf, _fd_dir, &shared.vols, shared.evio.load(Ordering::SeqCst));
        publish_avail(&q);
                if posted {
                    shared.used_seq.fetch_add(1, Ordering::SeqCst);
                    shared.completion.signal();
                }
                continue;
            }
            if q.packed {
                *shared.parked_cursors.lock().unwrap_or_else(|e| e.into_inner()) = q.packed_cursors();
            }
            shared.parked.store(true, Ordering::SeqCst);
            // Sleep briefly; unquiesce writes the notify eventfd which wakes poll() below.
            let mut fds = [
                libc::pollfd { fd: notify_fd, events: libc::POLLIN, revents: 0 },
                libc::pollfd { fd: wake_fd.unwrap_or(-1), events: libc::POLLIN, revents: 0 },
            ];
            let rc = unsafe { libc::poll(fds.as_mut_ptr(), 2, 5) };
            if rc > 0 {
                for pfd in fds.iter() {
                    if pfd.fd >= 0 && pfd.revents & libc::POLLIN != 0 {
                        let mut b = [0u8; 8];
                        unsafe { libc::read(pfd.fd, b.as_mut_ptr() as *mut _, 8); }
                    }
                }
            }
            if shared.hold.load(Ordering::SeqCst) {
                continue;
            }
            shared.parked.store(false, Ordering::SeqCst);
        }
        // Apply geometry if changed.
        {
            let mut g = shared.geom.lock().unwrap_or_else(|e| e.into_inner());
            if g.dirty || first {
                let was_packed = q.packed;
                let mut saved = if was_packed { Some(q.packed_cursors()) } else { None };
                if g.cursors_dirty {
                    saved = Some((g.avail_idx, g.avail_wrap, g.used_idx, g.used_wrap));
                    g.cursors_dirty = false;
                }
                q.num = g.size.max(1).min(QUEUE_MAX) as u32;
                q.desc = g.desc;
                q.avail = g.avail;
                q.used = g.used;
                if g.packed && !q.packed {
                    q.set_packed();
                }
                q.set_ready(g.ready);
                // A geometry refresh on an already-active packed queue must not rewind the
                // device's avail/used cursors: restore them after set_ready's fresh-ring reset.
                if let Some((a, aw, u, uw)) = saved {
                    if g.ready && g.packed {
                        q.set_packed_cursors(a, aw, u, uw);
                    }
                }
                g.dirty = false;
                first = false;
                // Only re-align the device cursors when the ring layout actually (re)appeared or
                // changed. A refresh with the same addresses must keep next_avail/next_used so a
                // pending avail entry is not skipped (see last_geom above).
                let new_geom = (g.size, g.desc, g.avail, g.used, g.ready);
                if g.ready && !q.packed && new_geom != last_geom {
                    q.align_cursors(&*mem);
                }
                last_geom = new_geom;
            }
            if !g.ready {
                publish_avail(&q);
                continue;
            }
        }
        publish_avail(&q);

        let posted = service_ring(&*mem, &mut ring, &mut q, &mut inflight, &mut chains, fd_buf, _fd_dir, &shared.vols, shared.evio.load(Ordering::SeqCst));
        // Deliver the completion interrupt right after reaping, BEFORE the next
        // submit/reap pass (deep queues keep the avail ring non-empty, so waiting for the
        // ring-empty tail delayed the IRQ until the whole burst drained). Honour the driver's
        // EVENT_IDX used_event when the guest negotiated it (Linux sets used_event = last_used +
        // 3/4 free in enable_cb_delayed, batching completion interrupts like QEMU ~111/1000 IOs);
        // when the feature is not negotiated (evio drivers) deliver on every batch as before.
        // Deliver the completion interrupt right after reaping, BEFORE the next submit/reap
        // pass (deep queues keep the avail ring non-empty, so waiting for the ring-empty tail
        // delayed the IRQ until the whole burst drained). Honour the driver's EVENT_IDX
        // used_event when negotiated (Linux sets it so completion interrupts batch like QEMU);
        // non-EVENT_IDX drivers (evio) get one interrupt per batch. This is the SINGLE irq site:
        // the old tail block wrote the direct irqfd a second time when the ring emptied, doubling
        // the interrupt count (measured 19540 vs QEMU 14004 over the 9 iobench runs).
        // QEMU parity: after processing, virtio_queue_set_notification(vq, 1) writes
        // avail_event = vring_avail_idx(vq) so the driver's vring_need_event() keeps kicking the
        // queue. Without this the split ring's avail_event stayed 0 and the guest stopped
        // kicking after the first request (MEASURED: split-ring boot hung after [vda]).
        if shared.event_idx.load(Ordering::Acquire) && q.ready && q.avail != 0 {
            q.publish_avail_event(&*mem);
        }
        if posted {
            shared.used_seq.fetch_add(1, Ordering::SeqCst);
            let direct = shared.direct_irq_fd.load(Ordering::Acquire);
            // QEMU parity (virtio_split_should_notify): compare the queue's used index against
            // the last signalled used index (vq->signalled_used) with
            // vring_need_event(used_event, new, old), not the pre-pass used index.
            let allow = if shared.event_idx.load(Ordering::Acquire) {
                let cur = q.indices().1;
                let n = q.should_notify_event_idx(&*mem, blk_signalled_used, cur);
                blk_signalled_used = cur;
                n
            } else {
                true
            };
            if direct >= 0 {
                if allow {
                    let one = 1u64.to_ne_bytes();
                    // SAFETY: direct is a live eventfd owned by the VMM; 8-byte eventfd protocol.
                    let _r = unsafe { libc::write(direct, one.as_ptr() as *const _, 8) };
                }
            } else if irq_fd >= 0 {
                if allow {
                    let one = 1u64.to_ne_bytes();
                    let _r = unsafe { libc::write(irq_fd, one.as_ptr() as *const _, 8) };
                }
            } else {
                if let Some(w) = &shared.wake { w(); }
                shared.completion.signal();
            }
        }
        // Deep queue: if more requests were just submitted and the guest may have posted more,
        // reap what is ready and submit again WITHOUT blocking in submit_and_wait(1) — blocking
        // there waits for >=1 completion and serialises a qd8 batch. Only block when the avail
        // ring is empty (nothing more to submit) and requests are in flight.
        if !inflight.is_empty() {
            // Submit only when service_ring actually queued new SQEs: a completion-only pass
            // (no new guest chains) must not pay an extra io_uring_enter syscall.
            if ring.submission().len() > 0 {
                let _ = ring.submit();
            }
            if q.has_pending(&*mem) {
                continue;
            }
            // QEMU iothread adaptive polling (util/aio-posix.c adjust_polling_time;
            // iothread.c IOTHREAD_POLL_MAX_NS_DEFAULT=32768): the io_uring iothread polls its
            // completion queue for up to poll_ns before blocking; the window starts at 4us,
            // doubles on progress up to poll_max_ns, and resets to 0 when the iteration took
            // longer than poll_max_ns. Same model as the virtio-net worker.
            let iter_start = std::time::Instant::now();
            if poll_max_ns > 0 && blk_poll_ns > 0 {
                let deadline = std::time::Instant::now()
                    + std::time::Duration::from_nanos(blk_poll_ns);
                // QEMU poll mode (try_poll_mode -> run_poll_handlers -> run_poll_handlers_once):
                // busy-poll the registered poll handlers for up to poll_ns with no syscalls.
                // Handlers here: the io_uring poll callback (block/io_uring.c
                // qemu_luring_poll_cb = io_uring_cq_ready) and the host notifier's poll callback
                // (virtio_queue_host_notifier_aio_poll = avail ring non-empty). If either makes
                // progress the poll ends and the handler runs.
                loop {
                    let n = {
                        let mut cq = ring.completion();
                        cq.sync();
                        cq.len()
                    };
                    if n > 0 { break; }
                    let v = BLK_AVAIL.load(std::sync::atomic::Ordering::Acquire);
                    if v != 0 {
                        let avail = ((v >> 16) & 0xFFFF_FFFF_FFFF) as u64;
                        let next_avail = (v & 0xFFFF) as u16;
                        let mut b = [0u8; 2];
                        if crate::hv::GuestMem::read_bytes(mem.as_ref(), avail + 2, &mut b).is_ok()
                            && u16::from_le_bytes(b) != next_avail
                        {
                            // The kick that posted this work is still pending on notify_fd; drain
                            // it now so the idle wait does not wake on a stale kick and run an
                            // extra empty pass (one wasted busy-poll window per qd1 IO).
                            let mut kb = [0u8; 8];
                            unsafe { libc::read(notify_fd, kb.as_mut_ptr() as *mut libc::c_void, 8) };
                            break;
                        }
                    }
                    if std::time::Instant::now() >= deadline { break; }
                    std::hint::spin_loop();
                }
            }
            // adjust_polling_time with block_ns = the whole iteration time.
            if poll_max_ns > 0 {
                let block_ns = iter_start.elapsed().as_nanos() as u64;
                if block_ns <= blk_poll_ns {
                    // sweet spot: keep
                } else if block_ns > poll_max_ns {
                    blk_poll_ns = 0;
                } else if blk_poll_ns < poll_max_ns {
                    blk_poll_ns = if blk_poll_ns == 0 { 4_000 } else { (blk_poll_ns * 2).min(poll_max_ns) };
                }
            }
            // NOTE: a similar spin after a completed qd1 request (posted && inflight empty)
            // was tried and REVERTED: spinning for the next kick right after writing the
            // completion irqfd blocked the worker from reaching the loop top to service a
            // notify that had already been consumed by the spin (the OVMF/boot path hung in
            // local testing). The <=2-in-flight CQ spin above is the only safe place to spin
            // because it checks the notify fd before blocking.
        }
        if q.packed {
            *shared.parked_cursors.lock().unwrap_or_else(|e| e.into_inner()) = q.packed_cursors();
        }

    }
}

/// Serve a non-overlappable chain synchronously via pread/pwrite; return used length.
#[cfg(unix)]
fn inline_complete<M: GuestMem>(mem: &M, fd: RawFd, chain: &[Desc]) -> u32 {
    if chain.len() < 2 {
        return 0;
    }
    let mut hdr = [0u8; 16];
    let _ = mem.read_bytes(chain[0].addr, &mut hdr);
    let req_type = crate::virtio_ring::le_u32(&hdr, 0).unwrap_or(u32::MAX);
    let sector = crate::virtio_ring::le_u64(&hdr, 8).unwrap_or(0);
    let status_desc = *chain.last().unwrap();
    let data = &chain[1..chain.len() - 1];
    let mut status = 0u8;
    match req_type {
        0 | 1 => {
            let is_in = req_type == 0;
            let mut off = sector * SECTOR;
            for d in data {
                let mut buf = vec![0u8; d.len as usize];
                // SAFETY: pread/pwrite on a valid fd into/from a local buffer.
                let r = unsafe {
                    if is_in {
                        libc::pread(fd, buf.as_mut_ptr() as *mut _, buf.len(), off as libc::off_t)
                    } else {
                        let _ = mem.read_bytes(d.addr, &mut buf);
                        libc::pwrite(fd, buf.as_ptr() as *const _, buf.len(), off as libc::off_t)
                    }
                };
                if r < 0 {
                    status = 1;
                    break;
                }
                if is_in {
                    let _ = mem.write_bytes(d.addr, &buf);
                }
                off += d.len as u64;
            }
        }
        4 => {
            // SAFETY: fsync on a valid fd.
            unsafe {
                libc::fsync(fd);
            }
        }
        _ => status = 2,
    }
    if status_desc.flags & 2 != 0 {
        let _ = mem.write_u8(status_desc.addr, status);
    }
    if req_type == 0 {
        data.iter().map(|d| d.len).sum::<u32>() + 1
    } else {
        1
    }
}


// ---- P5 device-process isolation: virtio-blk backend child process -----------------------------
//
// The io_uring worker can run in a dedicated child process (`ehyp blk-backend`) instead of a thread
// in the VMM process. The child gets: the disk fds, the guest-kick eventfd, a completion eventfd,
// a small shared control page (memfd) for used_seq/acked_seq/direct_irq, and the guest-RAM memfd
// regions which it maps at the SAME host virtual addresses as the parent (MAP_SHARED) so the ring
// and descriptor pointers stay valid. The parent keeps the transport, MSI-X and interrupt path;
// the child only serves virtqueue requests.
#[cfg(unix)]
pub struct BackendProc {
    pub pid: libc::pid_t,
    sock: RawFd,
    ctrl_ptr: u64,
    ctrl_len: usize,
    ctrl_fd: RawFd,
    notify: crate::sys::EventFd,
    guest_kick: RawFd,
    completion: crate::defer::EventSignal,
    io_thread: Option<std::thread::JoinHandle<()>>,
}

#[cfg(unix)]
unsafe impl Send for BackendProc {}
#[cfg(unix)]
unsafe impl Sync for BackendProc {}

/// Shared control page between the parent and the backend child (MAP_SHARED memfd).
#[cfg(unix)]
#[repr(C)]
#[derive(Default)]
pub struct BackendCtrl {
    pub used_seq: std::sync::atomic::AtomicU32,
    pub acked_seq: std::sync::atomic::AtomicU32,
    pub direct_irq: std::sync::atomic::AtomicI32,
    /// Snapshot/migration quiesce: parent sets hold=1; child drains in-flight I/O then sets parked=1.
    pub hold: std::sync::atomic::AtomicI32,
    pub parked: std::sync::atomic::AtomicI32,
    /// Restored packed-ring cursors (valid when `cursors_valid` = 1): avail_idx, flags(bit0 wrap),
    /// used_idx, flags(bit1 wrap).
    pub avail_idx: std::sync::atomic::AtomicU32,
    pub avail_wrap: std::sync::atomic::AtomicI32,
    pub used_idx: std::sync::atomic::AtomicU32,
    pub used_wrap: std::sync::atomic::AtomicI32,
    pub cursors_valid: std::sync::atomic::AtomicI32,
    /// Packed-ring cursors the child will resume from, written when it parks under `hold`.
    pub parked_avail_idx: std::sync::atomic::AtomicU32,
    pub parked_avail_wrap: std::sync::atomic::AtomicI32,
    pub parked_used_idx: std::sync::atomic::AtomicU32,
    pub parked_used_wrap: std::sync::atomic::AtomicI32,
    /// evio-managed negotiated by the guest (1 = non-zero reserved is always a volume id).
    pub evio: std::sync::atomic::AtomicI32,
}

#[cfg(unix)]
const CTL_PAGE: usize = 4096;

#[cfg(unix)]
impl BackendProc {
    fn ctrl(&self) -> &BackendCtrl {
        // SAFETY: ctrl_ptr is a live MAP_SHARED mapping of one page for the BackendProc lifetime.
        unsafe { &*(self.ctrl_ptr as *const BackendCtrl) }
    }
    pub fn set_evio(&self, on: bool) {
        self.ctrl().evio.store(on as i32, Ordering::SeqCst);
    }
    pub fn ctrl_used_seq(&self) -> u32 { self.ctrl().used_seq.load(Ordering::SeqCst) }
    pub fn ctrl_acked_seq(&self) -> u32 { self.ctrl().acked_seq.load(Ordering::SeqCst) }
    /// True when the child posted a completion batch the guest has not acknowledged yet.
    pub fn completion_pending(&self) -> bool {
        self.ctrl().used_seq.load(Ordering::SeqCst) != self.ctrl().acked_seq.load(Ordering::SeqCst)
    }
    /// The guest read the ISR: acknowledge the current completion sequence.
    pub fn ack_completions(&self) {
        let cur = self.ctrl().used_seq.load(Ordering::SeqCst);
        self.ctrl().acked_seq.store(cur, Ordering::SeqCst);
    }
    /// Publish the queue geometry to the child (sendmsg on the control socket).
    pub fn set_geometry_packed(&self, size: u16, desc: u64, avail: u64, used: u64, ready: bool, packed: bool) {
        let mut b = [0u8; 38];
        b[0..2].copy_from_slice(&size.to_le_bytes());
        b[2..10].copy_from_slice(&desc.to_le_bytes());
        b[10..18].copy_from_slice(&avail.to_le_bytes());
        b[18..26].copy_from_slice(&used.to_le_bytes());
        b[26] = ready as u8;
        b[27] = packed as u8;
        let _ = crate::ipc_fd::send_fds(self.sock, &b, &[]);
    }
    pub fn set_geometry(&self, size: u16, desc: u64, avail: u64, used: u64, ready: bool) {
        self.set_geometry_packed(size, desc, avail, used, ready, false);
    }
    /// Phase G: hand an evio-blk volume fd to the child backend (`[0xFE, 1, id u32 LE]` + fd).
    pub fn add_volume_fd(&self, id: u32, fd: RawFd, read_only: bool) {
        let mut b = [0u8; 7];
        b[0] = 0xFE;
        b[1] = 1;
        b[2] = read_only as u8;
        b[3..7].copy_from_slice(&id.to_le_bytes());
        let _ = crate::ipc_fd::send_fds(self.sock, &b, &[fd]);
    }
    /// Phase G: remove an evio-blk volume from the child backend (`[0xFE, 2, id u32 LE]`).
    pub fn remove_volume_fd(&self, id: u32) {
        let mut b = [0u8; 7];
        b[0] = 0xFE;
        b[1] = 2;
        b[2] = 0;
        b[3..7].copy_from_slice(&id.to_le_bytes());
        let _ = crate::ipc_fd::send_fds(self.sock, &b, &[]);
    }
    pub fn completion_signal(&self) -> crate::defer::EventSignal {
        self.completion.clone()
    }
    /// Ask the child to drain in-flight I/O and park (snapshot/migration quiesce).
    pub fn quiesce(&self, timeout: std::time::Duration) -> bool {
        self.ctrl().hold.store(1, Ordering::SeqCst);
        // Wake the child's poll via the kick eventfd (it polls notify_fd too).
        crate::sys::write_event(self.guest_kick);
        let deadline = std::time::Instant::now() + timeout;
        while std::time::Instant::now() < deadline {
            if self.ctrl().parked.load(Ordering::SeqCst) != 0 {
                return true;
            }
            std::thread::sleep(std::time::Duration::from_micros(200));
        }
        false
    }
    pub fn unquiesce(&self) {
        self.ctrl().parked.store(0, Ordering::SeqCst);
        self.ctrl().hold.store(0, Ordering::SeqCst);
        crate::sys::write_event(self.guest_kick);
    }
    /// Packed-ring cursors the parked child will resume from.
    pub fn parked_packed_cursors(&self) -> (u16, bool, u16, bool) {
        let c = self.ctrl();
        (
            c.parked_avail_idx.load(Ordering::SeqCst) as u16,
            c.parked_avail_wrap.load(Ordering::SeqCst) != 0,
            c.parked_used_idx.load(Ordering::SeqCst) as u16,
            c.parked_used_wrap.load(Ordering::SeqCst) != 0,
        )
    }
    /// Adopt packed-ring cursors restored from a snapshot in the child process.
    pub fn set_packed_cursors(&self, avail_idx: u16, avail_wrap: bool, used_idx: u16, used_wrap: bool) {
        let c = self.ctrl();
        c.avail_idx.store(avail_idx as u32, Ordering::SeqCst);
        c.avail_wrap.store(avail_wrap as i32, Ordering::SeqCst);
        c.used_idx.store(used_idx as u32, Ordering::SeqCst);
        c.used_wrap.store(used_wrap as i32, Ordering::SeqCst);
        c.cursors_valid.store(1, Ordering::SeqCst);
    }
    pub fn kick_fd(&self) -> Option<RawFd> {
        if self.guest_kick >= 0 { Some(self.guest_kick) } else { None }
    }
    /// The completion eventfd the reactor should watch (parent side).
    pub fn notify_fd(&self) -> RawFd {
        self.notify.as_raw_fd()
    }
    /// Set/clear the direct-irqfd target (a shared-page value the child reads on completion).
    pub fn set_direct_irq_fd(&self, fd: RawFd) {
        self.ctrl().direct_irq.store(fd, Ordering::Release);
    }
}

#[cfg(unix)]
impl Drop for BackendProc {
    fn drop(&mut self) {
        // Ask the child to quit, then terminate it as a backstop.
        let _ = crate::ipc_fd::send_fds(self.sock, &[0xFF], &[]);
        // SAFETY: pid is a child we spawned; SIGTERM ends its poll loop.
        unsafe { libc::kill(self.pid, libc::SIGTERM) };
        if let Some(t) = self.io_thread.take() {
            let _ = t.join();
        }
        // Reap the child so it does not linger as a zombie.
        let mut status = 0;
        // SAFETY: waitpid on our own child; WNOHANG avoids blocking if it is still exiting.
        unsafe { libc::waitpid(self.pid, &mut status, 0) };
        // SAFETY: sock/ctrl_fd/ctrl_ptr are owned by this BackendProc.
        unsafe {
            libc::close(self.sock);
            libc::close(self.ctrl_fd);
            if self.ctrl_ptr != 0 && self.ctrl_len > 0 {
                libc::munmap(self.ctrl_ptr as *mut libc::c_void, self.ctrl_len);
            }
        }
    }
}

/// Guest-RAM view for the backend child: maps the parent's shared memfd regions at the same host
/// addresses, so GPA -> host is a fixed table lookup (no per-access mmap).
#[cfg(unix)]
struct SharedRam {
    /// (gpa, len, host_addr)
    regions: Vec<(u64, u64, u64)>,
}

#[cfg(unix)]
impl SharedRam {
    fn host_of(&self, gpa: u64, len: usize) -> Option<*mut u8> {
        for &(g, l, h) in &self.regions {
            if gpa >= g && gpa - g < l && (len as u64) <= l - (gpa - g) {
                return Some((h + (gpa - g)) as *mut u8);
            }
        }
        None
    }
}

#[cfg(unix)]
impl GuestMem for SharedRam {
    fn write_u64(&self, gpa: u64, value: u64) -> Result<(), HvError> {
        self.write_bytes(gpa, &value.to_le_bytes())
    }
    fn write_bytes(&self, gpa: u64, bytes: &[u8]) -> Result<(), HvError> {
        let p = self.host_of(gpa, bytes.len()).ok_or_else(|| HvError::Unavailable("blk-backend: gpa oob".into()))?;
        // SAFETY: p is inside a live MAP_SHARED region of at least bytes.len() bytes.
        unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), p, bytes.len()) };
        Ok(())
    }
    fn write_u8(&self, gpa: u64, b: u8) -> Result<(), HvError> {
        self.write_bytes(gpa, &[b])
    }
    fn read_u64(&self, gpa: u64) -> Result<u64, HvError> {
        let mut b = [0u8; 8];
        self.read_bytes(gpa, &mut b)?;
        Ok(u64::from_le_bytes(b))
    }
    fn read_bytes(&self, gpa: u64, buf: &mut [u8]) -> Result<(), HvError> {
        let p = self.host_of(gpa, buf.len()).ok_or_else(|| HvError::Unavailable("blk-backend: gpa oob".into()))?;
        // SAFETY: p is inside a live MAP_SHARED region of at least buf.len() bytes.
        unsafe { std::ptr::copy_nonoverlapping(p, buf.as_mut_ptr(), buf.len()) };
        Ok(())
    }
    fn read_u8(&self, gpa: u64) -> Result<u8, HvError> {
        let mut b = [0u8; 1];
        self.read_bytes(gpa, &mut b)?;
        Ok(b[0])
    }
    fn size(&self) -> u64 {
        self.regions.iter().map(|(_, l, _)| *l).sum()
    }
    fn host_slice(&self, gpa: u64, len: usize) -> Option<&[u8]> {
        let p = self.host_of(gpa, len)?;
        Some(unsafe { std::slice::from_raw_parts(p, len) })
    }
    fn host_slice_mut(&self, gpa: u64, len: usize) -> Option<&mut [u8]> {
        let p = self.host_of(gpa, len)?;
        Some(unsafe { std::slice::from_raw_parts_mut(p, len) })
    }
}

#[cfg(unix)]
fn read_full_msg(fd: RawFd, buf: &mut [u8], fds: &mut Vec<RawFd>) -> std::io::Result<usize> {
    loop {
        let (n, got) = crate::ipc_fd::recv_fds(fd, buf)?;
        fds.extend(got);
        return Ok(n);
    }
}

/// Spawn the virtio-blk backend in a child process (`ehyp blk-backend`). The child receives the
/// disk fds, guest-kick/notify eventfds, control page and guest-RAM memfds over `sockpair`, maps
/// the guest RAM at the parent's addresses, then runs the shared io_uring pass loop.
#[cfg(unix)]
pub fn spawn_process(
    mem: Arc<GuestMemoryMmap>,
    regions: &[(u64, u64, u64, RawFd, u64)], // (gpa, len, parent host, fd, fd_offset)
    fd_buf: RawFd,
    fd_dir: Option<RawFd>,
    notify_fd: RawFd,
    shared: Arc<Shared>,
    irq_fd: RawFd,
) -> std::io::Result<BackendProc> {
    let (parent_sock, child_sock) = crate::ipc_fd::seqpacket_pair()?;
    // Control page memfd: used_seq/acked_seq/direct_irq shared between parent and child.
    let name = std::ffi::CString::new("ehyp-blk-ctrl").unwrap();
    let ctrl_fd = unsafe { libc::syscall(libc::SYS_memfd_create, name.as_ptr(), libc::MFD_CLOEXEC) } as RawFd;
    if ctrl_fd < 0 {
        unsafe { libc::close(parent_sock); libc::close(child_sock); }
        return Err(std::io::Error::last_os_error());
    }
    if unsafe { libc::ftruncate(ctrl_fd, CTL_PAGE as libc::off_t) } < 0 {
        let e = std::io::Error::last_os_error();
        unsafe { libc::close(parent_sock); libc::close(child_sock); libc::close(ctrl_fd); }
        return Err(e);
    }
    let ctrl = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            CTL_PAGE,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED,
            ctrl_fd,
            0,
        )
    };
    if ctrl == libc::MAP_FAILED {
        let e = std::io::Error::last_os_error();
        unsafe { libc::close(parent_sock); libc::close(child_sock); libc::close(ctrl_fd); }
        return Err(e);
    }
    let ctrl_ptr = ctrl as u64;
    // SAFETY: ctrl points to a fresh zero-filled MAP_SHARED page.
    unsafe { std::ptr::write_bytes(ctrl as *mut u8, 0, CTL_PAGE) };
    // Completion eventfd (child writes, parent's reactor reads).
    let notify = crate::sys::EventFd::new(crate::sys::EFD_NONBLOCK)?;
    let notify_child = notify.as_raw_fd();
    let exe = std::env::current_exe()?;
    // Build the init datagram (all regions + fds).
    let mut init = Vec::new();
    init.extend_from_slice(&[1u8]); // REQ_INIT
    init.extend_from_slice(&(regions.len() as u32).to_le_bytes());
    init.extend_from_slice(&(ctrl_ptr).to_le_bytes());
    init.extend_from_slice(&(fd_dir.unwrap_or(-1) as i32).to_le_bytes());
    for (gpa, len, host, _fd, off) in regions {
        init.extend_from_slice(&gpa.to_le_bytes());
        init.extend_from_slice(&len.to_le_bytes());
        init.extend_from_slice(&host.to_le_bytes());
        init.extend_from_slice(&off.to_le_bytes());
    }
    let mut fds: Vec<RawFd> = Vec::new();
    for (_gpa, _len, _host, fd, _off) in regions {
        fds.push(*fd);
    }
    fds.push(ctrl_fd);
    fds.push(fd_buf);
    fds.push(fd_dir.unwrap_or(-1));
    fds.push(notify_fd);
    fds.push(notify_child);
    let mut cmd = std::process::Command::new(&exe);
    cmd.arg("blk-backend");
    // SAFETY: in the child before exec, dup2 the child socket to fd 3 and clear CLOEXEC.
    unsafe {
        use std::os::unix::process::CommandExt;
        let cs = child_sock;
        cmd.pre_exec(move || {
            if libc::dup2(cs, 3) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            let flags = libc::fcntl(3, libc::F_GETFD);
            libc::fcntl(3, libc::F_SETFD, flags & !libc::FD_CLOEXEC);
            Ok(())
        });
    }
    let child = cmd.spawn();
    unsafe { libc::close(child_sock) };
    let child = match child {
        Ok(c) => c,
        Err(e) => {
            unsafe {
                libc::close(parent_sock);
                libc::close(ctrl_fd);
                libc::munmap(ctrl as *mut libc::c_void, CTL_PAGE);
            }
            return Err(e);
        }
    };
    let pid = child.id() as libc::pid_t;
    // Do not let the Child handle wait on drop: we reap explicitly in Drop.
    std::mem::forget(child);
    // Send the init datagram with all fds.
    if let Err(e) = crate::ipc_fd::send_fds(parent_sock, &init, &fds) {
        unsafe {
            libc::kill(pid, libc::SIGKILL);
            libc::close(parent_sock);
            libc::close(ctrl_fd);
            libc::munmap(ctrl as *mut libc::c_void, CTL_PAGE);
        }
        return Err(e);
    }
    let parent_ctrl = unsafe { &*(ctrl_ptr as *const BackendCtrl) };
    parent_ctrl.used_seq.store(0, Ordering::SeqCst);
    parent_ctrl.acked_seq.store(0, Ordering::SeqCst);
    parent_ctrl.direct_irq.store(-1, Ordering::Release);
    parent_ctrl.hold.store(0, Ordering::SeqCst);
    parent_ctrl.parked.store(0, Ordering::SeqCst);
    parent_ctrl.cursors_valid.store(0, Ordering::SeqCst);
    // Completion propagation thread: the child writes the completion eventfd after each batch;
    // this thread turns that into the P1-3 completion future + per-VM wake callback (and, for the
    // mmio path, writes the GSI irqfd directly so a HLT-parked vCPU wakes even if the run loop
    // does not iterate). Keeps the parent VMM thread free of the poll.
    let notify_dup = notify.try_clone()?;
    let _ = &notify;
    let completion = crate::defer::EventSignal::new();
    let completion_t = completion.clone();
    let wake = shared.wake.clone();
    let ctrl_ptr_t = ctrl_ptr;
    let io_thread = std::thread::Builder::new()
        .name("blk-backend-notify".into())
        .spawn(move || loop {
            let mut pfd = libc::pollfd { fd: notify_dup.as_raw_fd(), events: libc::POLLIN, revents: 0 };
            let rc = unsafe { libc::poll(&mut pfd, 1, 200) };
            if rc < 0 {
                let e = std::io::Error::last_os_error();
                if e.kind() == std::io::ErrorKind::Interrupted { continue; }
                break;
            }
            if rc == 0 {
                // Timed wait: check whether the child exited (its socket closed) by probing the
                // ctrl page's pid-independent state; the parent drop kills us, so just continue.
                continue;
            }
            if pfd.revents & libc::POLLIN != 0 {
                let _ = notify_dup.read();
                completion_t.signal();
                // The child already wrote direct_irq if the guest programmed one; the wake callback
                // handles the run-loop path (drain_pci_msi / take_worker_irq / GSI injection).
                if let Some(w) = &wake { w(); }
            }
        })?;
    let _ = (mem, irq_fd, ctrl_ptr_t);
    Ok(BackendProc {
        pid,
        sock: parent_sock,
        ctrl_ptr,
        ctrl_len: CTL_PAGE,
        ctrl_fd,
        notify,
        guest_kick: notify_fd,
        completion,
        io_thread: Some(io_thread),
    })
}

/// Child entry point (`ehyp blk-backend`): read the init datagram from fd 3, map guest RAM at the
/// parent's addresses, then run the shared io_uring loop with geometry from the control socket.
#[cfg(unix)]
pub fn run_backend_process() -> std::io::Result<()> {
    let sock = 3 as RawFd;
    let mut buf = vec![0u8; 4096];
    let mut fds = Vec::new();
    let n = read_full_msg(sock, &mut buf, &mut fds)?;
    if n < 1 + 4 + 8 + 4 || buf[0] != 1 {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "bad blk-backend init"));
    }
    let nreg = u32::from_le_bytes(buf[1..5].try_into().unwrap()) as usize;
    let ctrl_addr = u64::from_le_bytes(buf[5..13].try_into().unwrap());
    let _fd_dir_meta = i32::from_le_bytes(buf[13..17].try_into().unwrap());
    let mut off = 17usize;
    let mut regions = Vec::new();
    let mut regions_offsets: Vec<u64> = Vec::new();
    for _ in 0..nreg {
        let gpa = u64::from_le_bytes(buf[off..off + 8].try_into().unwrap());
        let len = u64::from_le_bytes(buf[off + 8..off + 16].try_into().unwrap());
        let host = u64::from_le_bytes(buf[off + 16..off + 24].try_into().unwrap());
        let foff = u64::from_le_bytes(buf[off + 24..off + 32].try_into().unwrap());
        off += 32;
        regions.push((gpa, len, host));
        regions_offsets.push(foff);
    }
    // fds: regions..., ctrl_fd, fd_buf, fd_dir, kick_fd, notify_fd
    if fds.len() < nreg + 5 {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "blk-backend: missing fds"));
    }
    let ctrl_fd = fds[nreg];
    let fd_buf = fds[nreg + 1];
    let fd_dir = if fds[nreg + 2] >= 0 { Some(fds[nreg + 2]) } else { None };
    let notify_fd = fds[nreg + 3];
    let completion_fd = fds[nreg + 4];
    // Map the guest RAM memfd regions at the SAME host virtual addresses the parent used
    // (MAP_SHARED | MAP_FIXED on the fd at its fd_offset), so every ring/descriptor pointer the
    // parent and guest computed stays valid. A small adapter implementing GuestMem over the
    // resulting (gpa -> host) table gives the shared ring walker the same view the parent has.
    let mut mapped: Vec<(u64, u64, u64)> = Vec::new(); // gpa, len, host_ptr
    for (i, (gpa, len, host)) in regions.iter().enumerate() {
        let fd = fds[i];
        let off = regions_offsets[i];
        let r = unsafe {
            libc::mmap(
                *host as *mut libc::c_void,
                *len as usize,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED | libc::MAP_FIXED,
                fd,
                off as libc::off_t,
            )
        };
        if r == libc::MAP_FAILED {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Other,
                format!("blk-backend: mmap gpa {gpa:#x} len {len:#x} at {host:#x} failed: {}", std::io::Error::last_os_error()),
            ));
        }
        mapped.push((*gpa, *len, *host));
    }
    let mem = Arc::new(SharedRam { regions: mapped });
    // Control page: map the shared memfd at any address in the child; the parent has its own
    // mapping of the same memfd (MAP_SHARED => same physical page, same atomic values).
    let ctl = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            CTL_PAGE,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED,
            ctrl_fd,
            0,
        )
    };
    if ctl == libc::MAP_FAILED {
        return Err(std::io::Error::last_os_error());
    }
    let _ = ctrl_addr;
    let ctrl = unsafe { &*(ctl as *const BackendCtrl) };
    // Geometry lives in a local mutex updated from the control socket; the main thread polls the
    // socket + kick + completion via poll(), then runs one service_ring pass.
    struct ProcGeom {
        size: u16,
        desc: u64,
        avail: u64,
        used: u64,
        ready: bool,
        packed: bool,
        dirty: bool,
        save_cursors: bool,
    }
    let geom = Arc::new(Mutex::new(ProcGeom { size: 0, desc: 0, avail: 0, used: 0, ready: false, packed: false, dirty: false, save_cursors: false }));
    // Phase G: evio-blk volume table of the child (id -> (fd, read_only)), filled from the control
    // socket by the geometry reader thread (the parent sends the volume fd with SCM_RIGHTS).
    let vols = Arc::new(Mutex::new(Vec::<(u32, RawFd, bool)>::new()));
    // Geometry reader thread: reads datagrams from `sock`, updates `geom`, writes the kick eventfd.
    let geom_r = geom.clone();
    let vols_r = vols.clone();
    let kick_fd = notify_fd;
    std::thread::Builder::new().name("blk-backend-ctl".into()).spawn(move || {
        let mut buf = vec![0u8; 128];
        loop {
            let (n, fds) = match crate::ipc_fd::recv_fds(sock, &mut buf) {
                Ok(v) => v,
                Err(_) => break,
            };
            if n == 0 || buf[0] == 0xFF { break; }
            if n >= 7 && buf[0] == 0xFE {
                let op = buf[1];
                let ro = buf[2] != 0;
                let id = u32::from_le_bytes([buf[3], buf[4], buf[5], buf[6]]);
                let mut v = vols_r.lock().unwrap_or_else(|e| e.into_inner());
                if op == 1 {
                    if let Some(&fd) = fds.first() {
                        v.retain(|(vid, old, _)| {
                            if *vid == id {
                                unsafe { libc::close(*old); }
                                false
                            } else {
                                true
                            }
                        });
                        v.push((id, fd, ro));
                    }
                } else if op == 2 {
                    v.retain(|(vid, old, _)| {
                        if *vid == id {
                            unsafe { libc::close(*old); }
                            false
                        } else {
                            true
                        }
                    });
                }
                let one = 1u64.to_ne_bytes();
                unsafe { libc::write(kick_fd, one.as_ptr() as *const _, 8); }
                continue;
            }
            if n >= 38 {
                let mut g = geom_r.lock().unwrap_or_else(|e| e.into_inner());
                g.size = u16::from_le_bytes([buf[0], buf[1]]);
                g.desc = u64::from_le_bytes(buf[2..10].try_into().unwrap());
                g.avail = u64::from_le_bytes(buf[10..18].try_into().unwrap());
                g.used = u64::from_le_bytes(buf[18..26].try_into().unwrap());
                g.ready = buf[26] != 0;
                g.packed = buf[27] != 0;
                g.dirty = true;
                let one = 1u64.to_ne_bytes();
                unsafe { libc::write(kick_fd, one.as_ptr() as *const _, 8); }
            }
        }
    })?;
    let mut ring = io_uring::IoUring::new(QUEUE_MAX as u32)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, format!("blk-backend: io_uring: {e}")))?;
    let mut q = Ring::new();
    let mut first = true;
    let mut inflight = Inflight::new();
    let mut chains: Vec<(u16, Vec<Desc>)> = Vec::new();
    let wake_fd = None::<RawFd>;
    loop {
        if !inflight.is_empty() {
            let _ = ring.submit_and_wait(1);
        } else {
            let mut fds = [
                libc::pollfd { fd: notify_fd, events: libc::POLLIN, revents: 0 },
                libc::pollfd { fd: wake_fd.unwrap_or(-1), events: libc::POLLIN, revents: 0 },
            ];
            let rc = unsafe { libc::poll(fds.as_mut_ptr(), 2, -1) };
            if rc > 0 {
                for pfd in fds.iter() {
                    if pfd.fd >= 0 && pfd.revents & libc::POLLIN != 0 {
                        let mut b = [0u8; 8];
                        unsafe { libc::read(pfd.fd, b.as_mut_ptr() as *mut _, 8); }
                    }
                }
            } else if rc < 0 {
                let e = std::io::Error::last_os_error();
                if e.kind() == std::io::ErrorKind::Interrupted { continue; }
                break;
            }
        }
        // Snapshot/migration quiesce (checked before geometry/ready so an early-boot snapshot where
        // the queue is not ready yet still parks instead of hanging the parent's quiesce timeout).
        if ctrl.hold.load(Ordering::SeqCst) != 0 {
            if !inflight.is_empty() {
                let _ = ring.submit_and_wait(1);
                let posted = reap_completions(&*mem, &mut ring, &mut q, &mut inflight);
                if posted {
                    ctrl.used_seq.fetch_add(1, Ordering::SeqCst);
                    let one = 1u64.to_ne_bytes();
                    let direct = ctrl.direct_irq.load(Ordering::Acquire);
                    if direct >= 0 {
                        unsafe { libc::write(direct, one.as_ptr() as *const _, 8); }
                    } else {
                        unsafe { libc::write(completion_fd, one.as_ptr() as *const _, 8); }
                    }
                }
                continue;
            }
            if q.ready && q.has_pending(&*mem) {
                let posted = service_ring(&*mem, &mut ring, &mut q, &mut inflight, &mut chains, fd_buf, fd_dir, &vols, ctrl.evio.load(Ordering::SeqCst) != 0);
                if posted {
                    ctrl.used_seq.fetch_add(1, Ordering::SeqCst);
                    let one = 1u64.to_ne_bytes();
                    let direct = ctrl.direct_irq.load(Ordering::Acquire);
                    if direct >= 0 {
                        unsafe { libc::write(direct, one.as_ptr() as *const _, 8); }
                    } else {
                        unsafe { libc::write(completion_fd, one.as_ptr() as *const _, 8); }
                    }
                }
                continue;
            }
            if q.packed {
                let (a, aw, u, uw) = q.packed_cursors();
                ctrl.parked_avail_idx.store(a as u32, Ordering::SeqCst);
                ctrl.parked_avail_wrap.store(aw as i32, Ordering::SeqCst);
                ctrl.parked_used_idx.store(u as u32, Ordering::SeqCst);
                ctrl.parked_used_wrap.store(uw as i32, Ordering::SeqCst);
            }
            ctrl.parked.store(1, Ordering::SeqCst);
            let mut fds = [
                libc::pollfd { fd: notify_fd, events: libc::POLLIN, revents: 0 },
                libc::pollfd { fd: -1, events: 0, revents: 0 },
            ];
            let rc = unsafe { libc::poll(fds.as_mut_ptr(), 2, 5) };
            if rc > 0 && fds[0].revents & libc::POLLIN != 0 {
                let mut b = [0u8; 8];
                unsafe { libc::read(notify_fd, b.as_mut_ptr() as *mut _, 8); }
            }
            if ctrl.hold.load(Ordering::SeqCst) != 0 {
                continue;
            }
            ctrl.parked.store(0, Ordering::SeqCst);
            continue;
        }
        {
            let mut g = geom.lock().unwrap_or_else(|e| e.into_inner());
            if g.dirty || first {
                if ctrl.cursors_valid.load(Ordering::SeqCst) != 0 {
                    g.save_cursors = true;
                }
                let was_packed = q.packed;
                let mut saved = if was_packed { Some(q.packed_cursors()) } else { None };
                if g.save_cursors {
                    saved = Some((
                        ctrl.avail_idx.load(Ordering::SeqCst) as u16,
                        ctrl.avail_wrap.load(Ordering::SeqCst) != 0,
                        ctrl.used_idx.load(Ordering::SeqCst) as u16,
                        ctrl.used_wrap.load(Ordering::SeqCst) != 0,
                    ));
                    // Clear the one-shot flag once adopted (parent resets cursors_valid separately).
                    g.save_cursors = false;
                }
                q.num = g.size.max(1).min(QUEUE_MAX) as u32;
                q.desc = g.desc;
                q.avail = g.avail;
                q.used = g.used;
                if g.packed && !q.packed { q.set_packed(); }
                q.set_ready(g.ready);
                if let Some((a, aw, u, uw)) = saved {
                    if g.ready && g.packed { q.set_packed_cursors(a, aw, u, uw); }
                }
                g.dirty = false;
                first = false;
                if g.ready && !q.packed { q.align_cursors(&*mem); }
            }
            if !g.ready { continue; }
        }
        let posted = service_ring(&*mem, &mut ring, &mut q, &mut inflight, &mut chains, fd_buf, fd_dir, &vols, ctrl.evio.load(Ordering::SeqCst) != 0);
        if q.packed {
            let (a, aw, u, uw) = q.packed_cursors();
            ctrl.parked_avail_idx.store(a as u32, Ordering::SeqCst);
            ctrl.parked_avail_wrap.store(aw as i32, Ordering::SeqCst);
            ctrl.parked_used_idx.store(u as u32, Ordering::SeqCst);
            ctrl.parked_used_wrap.store(uw as i32, Ordering::SeqCst);
        }
        if posted {
            ctrl.used_seq.fetch_add(1, Ordering::SeqCst);
            let one = 1u64.to_ne_bytes();
            // Direct irqfd if the guest programmed one, else completion eventfd to wake the reactor.
            let direct = ctrl.direct_irq.load(Ordering::Acquire);
            if direct >= 0 {
                unsafe { libc::write(direct, one.as_ptr() as *const _, 8); }
            } else {
                unsafe { libc::write(completion_fd, one.as_ptr() as *const _, 8); }
            }
        }
    }
    Ok(())
}


#[cfg(test)]
mod quiesce_tests {
    use super::*;
    #[test]
    fn geometry_preserves_restored_packed_cursors() {
        let shared = Arc::new(Shared {
            geom: Mutex::new(Geom::default()),
            used_seq: std::sync::atomic::AtomicU32::new(0),
            acked_seq: std::sync::atomic::AtomicU32::new(0),
            direct_irq_fd: std::sync::atomic::AtomicI32::new(-1),
            wake: None,
            completion: crate::defer::EventSignal::new(),
            hold: std::sync::atomic::AtomicBool::new(false),
            parked: std::sync::atomic::AtomicBool::new(false),
            parked_cursors: Mutex::new((0, true, 0, true)),
            vols: Mutex::new(Vec::new()),
            evio: std::sync::atomic::AtomicBool::new(false),
            event_idx: std::sync::atomic::AtomicBool::new(false),
        });
        let w = BlkWorker { shared: shared.clone(), notify: None, guest_kick: -1, dma: None };
        // Simulate a snapshot restore: packed cursors set first, then geometry published.
        w.set_packed_cursors(7, false, 5, true);
        w.set_geometry_packed(128, 0x1000, 0x2000, 0x3000, true, true);
        let g = shared.geom.lock().unwrap();
        assert!(g.ready && g.packed && g.dirty);
        assert!(g.cursors_dirty);
        assert_eq!((g.avail_idx, g.avail_wrap, g.used_idx, g.used_wrap), (7, false, 5, true));
    }

    #[test]
    fn quiesce_sets_hold_and_unquiesce_clears_it() {
        let shared = Arc::new(Shared {
            geom: Mutex::new(Geom::default()),
            used_seq: std::sync::atomic::AtomicU32::new(0),
            acked_seq: std::sync::atomic::AtomicU32::new(0),
            direct_irq_fd: std::sync::atomic::AtomicI32::new(-1),
            wake: None,
            completion: crate::defer::EventSignal::new(),
            hold: std::sync::atomic::AtomicBool::new(false),
            parked: std::sync::atomic::AtomicBool::new(false),
            parked_cursors: Mutex::new((0, true, 0, true)),
            vols: Mutex::new(Vec::new()),
            evio: std::sync::atomic::AtomicBool::new(false),
            event_idx: std::sync::atomic::AtomicBool::new(false),
        });
        let w = BlkWorker { shared: shared.clone(), notify: None, guest_kick: -1, dma: None };
        // Without a running worker thread, quiesce times out but must still set hold.
        assert!(!w.quiesce(std::time::Duration::from_millis(5)));
        assert!(shared.hold.load(std::sync::atomic::Ordering::SeqCst));
        w.unquiesce();
        assert!(!shared.hold.load(std::sync::atomic::Ordering::SeqCst));
    }
}
