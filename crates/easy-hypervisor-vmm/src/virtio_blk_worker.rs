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
            *g = Geom { size, desc, avail, used, ready, packed, dirty: true };
        }
        if let Some(n) = self.notify.as_ref() {
            let _ = n.write(1);
        }
    }
    /// The completion future signalled by the worker after each batch of used-ring posts.
    pub fn completion_signal(&self) -> crate::defer::EventSignal {
        self.shared.completion.clone()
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
    let _cq_fd = cq_efd.as_ref().map(|e| e.as_raw_fd());
    let mut q = Ring::new();
    let mut first = true;
    let mut inflight: Vec<(u16, u64, bool, u32, bool)> = Vec::new();
    // Pinned iovec arrays + guest pointers for in-flight vectored requests (readv/writev): freed on
    // CQE reap. Keeps the kernel's iovec pointers valid until completion.
    let mut vecs: std::collections::HashMap<u16, (Box<[libc::iovec]>, Box<[u8]>)> = std::collections::HashMap::new();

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
            let _w = ring.submit_and_wait(1);
        } else {
            let mut fds = [
                libc::pollfd { fd: notify_fd, events: libc::POLLIN, revents: 0 },
                libc::pollfd { fd: wake_fd.unwrap_or(-1), events: libc::POLLIN, revents: 0 },
            ];
            // SAFETY: valid 2-element array; poll writes at most 2 revents and blocks.
            let rc = unsafe { libc::poll(fds.as_mut_ptr(), 2, -1) };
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
        // Apply geometry if changed.
        {
            let mut g = shared.geom.lock().unwrap_or_else(|e| e.into_inner());
            if g.dirty || first {
                let was_packed = q.packed;
                let saved = if was_packed { Some(q.packed_cursors()) } else { None };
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
                // The worker's Ring is fresh; sync its cursors to where the guest already is so the
                // first completion is posted at the used slot the guest expects (see align_cursors).
                if g.ready && !q.packed {
                    q.align_cursors(&*mem);
                }
            }
            if !g.ready {
                continue;
            }
        }

        // 1) Reap any ready completions (non-blocking), post used entries.
        let mut posted = false;
        {
            let mut cq = ring.completion();
            cq.sync();
            while let Some(cqe) = cq.next() {
                let head = cqe.user_data() as u16;
                let ok = cqe.result() >= 0;
                if let Some(pos) = inflight.iter().position(|(h, ..)| *h == head) {
                    let (h, addr, sw, used, _v) = inflight.remove(pos);
                    vecs.remove(&h);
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
        let mut chains: Vec<(u16, Vec<Desc>)> = Vec::new();
        q.collect_avail(&*mem, &mut chains);
        if !chains.is_empty() {
            {
                let mut sq = ring.submission();
                for (head, chain) in &chains {
                    if chain.len() < 2 {
                        let _ = q.post_used(&*mem, *head, 0);
                        posted = true;
                        continue;
                    }
                    // SMALL-REQUEST INLINE FAST PATH: with nothing in flight and a single small
                    // (<=64 KiB) contiguous data chain, a direct pread/pwrite in the worker avoids
                    // the io_uring submit_and_wait round-trip for qd1 sequential streams (e.g. the
                    // 64 KiB seed reads). Deep queues (qd32 4 KiB) still use io_uring unchanged.
                    if inflight.is_empty() && chains.len() == 1 {
                        if let Some(used) = inline_small_io(&*mem, fd_buf, chain) {
                            let _ = q.post_used(&*mem, *head, used);
                            posted = true;
                            continue;
                        }
                    }
                    let mut hdr = [0u8; 16];
                    let _ = GuestMem::read_bytes(&*mem, chain[0].addr, &mut hdr);
                    let req_type = crate::virtio_ring::le_u32(&hdr, 0).unwrap_or(u32::MAX);
                    let sector = crate::virtio_ring::le_u64(&hdr, 8).unwrap_or(0);
                    let status_desc = *chain.last().unwrap();
                    let data = &chain[1..chain.len() - 1];
                    let is_in = req_type == 0;
                    let is_out = req_type == 1;
                    let mut overlapped = false;
                    if (is_in || is_out) && data.len() > 1 {
                        let mut total: usize = 0;
                        let mut iov: Vec<libc::iovec> = Vec::with_capacity(data.len());
                        let mut ok = true;
                        for d in data {
                            let ptr = if is_out {
                                mem.host_slice(d.addr, d.len as usize).map(|s| s.as_ptr() as *const u8 as *mut u8)
                            } else {
                                mem.host_slice_mut(d.addr, d.len as usize).map(|s| s.as_mut_ptr())
                            };
                            match ptr {
                                Some(p) => { iov.push(libc::iovec { iov_base: p as *mut libc::c_void, iov_len: d.len as usize }); total += d.len as usize; }
                                None => { ok = false; break; }
                            }
                        }
                        if ok && total > 0 {
                            let iov: Box<[libc::iovec]> = iov.into_boxed_slice();
                            let off = sector * SECTOR;
                            let fd = fd_buf;
                            let f = io_uring::types::Fd(fd);
                            let entry = if is_out {
                                io_uring::opcode::Writev::new(f, iov.as_ptr(), iov.len() as u32).offset(off).build()
                            } else {
                                io_uring::opcode::Readv::new(f, iov.as_ptr() as *const libc::iovec, iov.len() as u32).offset(off).build()
                            }
                            .user_data(*head as u64);
                            // SAFETY: guest buffers are stable mmaps; iovec array lives in `vecs` until reap.
                            if unsafe { sq.push(&entry) }.is_ok() {
                                let used = if is_in { total as u32 + 1 } else { 1 };
                                vecs.insert(*head, (iov, Box::new([])));
                                inflight.push((*head, status_desc.addr, status_desc.flags & 2 != 0, used, true));
                                overlapped = true;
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
                                let off = sector * SECTOR;
                                let fd = fd_buf;
                                let f = io_uring::types::Fd(fd);
                                let entry = if is_out {
                                    io_uring::opcode::Write::new(f, ptr as *const u8, total as u32).offset(off).build()
                                } else {
                                    io_uring::opcode::Read::new(f, ptr as *mut u8, total as u32).offset(off).build()
                                }
                                .user_data(*head as u64);
                                // SAFETY: guest buffer is a stable mmap for the VM lifetime.
                                if unsafe { sq.push(&entry) }.is_ok() {
                                    let used = if is_in { total as u32 + 1 } else { 1 };
                                    inflight.push((*head, status_desc.addr, status_desc.flags & 2 != 0, used, false));
                                    overlapped = true;
                                }
                            }
                        }
                    }
                    if !overlapped {
                        let used = inline_complete(&*mem, fd_buf, chain);
                        if status_desc.flags & 2 != 0 {
                            let _ = GuestMem::write_u8(&*mem, status_desc.addr, 0u8);
                        }
                        let _ = q.post_used(&*mem, *head, used);
                        posted = true;
                    }
                }
            }
            let _ = ring.submit();
        }

        if posted {
            // Publish "used ring advanced" BEFORE kicking, so the guest's ISR read always sees it.
            shared.used_seq.fetch_add(1, Ordering::SeqCst);
            // Signal the completion future (P1-3): the reactor awaits this instead of polling.
            shared.completion.signal();
            // DIRECT KVM_IRQFD WAKE: write the virtio GSI's irqfd from THIS thread, so KVM raises the
            // interrupt AND kicks the vCPU even if it is parked in KVM_RUN on HLT. This is what makes a
            // guest mounting its root over virtio-blk work: the run loop may never iterate while the
            // guest waits, so relying on the run loop to call inject_irq() deadlocks. The run loop's
            // take_worker_irq()/inject_irq() path remains as the level/latch bookkeeping for the
            // running-vCPU case; the irqfd write here is the guaranteed wake. (irq_fd < 0 = no irqfd,
            // e.g. qcow2/no-uring path, where the synchronous process_sync path is used instead.)
            // EVENT-DRIVEN COMPLETION: the GSI irqfd write is the ONLY wakeup we issue. KVM raises
            // the interrupt and kicks the vCPU out of KVM_RUN itself (kvm_set_irq takes the vcpu
            // lock and makes KVM_REQ_EVENT), and the run loop reaps the completion on its next
            // pass. MEASURED: the previous per-completion `kick_bsp()` SIGUSR1 + `notify_wake()`
            // were a workaround for the in-kernel-irqchip early-tick/PIC bug (now fixed) and made
            // every completion pay a signal delivery plus a reactor round-trip; the irqfd alone
            // boots all 21 OS images. `notify_wake()` is kept ONLY as a fallback for the case
            // where no irqfd could be registered (irq_fd < 0: qcow2/no-io_uring path), so the run
            // loop still services the used ring.
            let direct = shared.direct_irq_fd.load(Ordering::Acquire);
            let one = 1u64.to_ne_bytes();
            if direct >= 0 {
                // SAFETY: direct is a live eventfd owned by the VMM (duped/kept alive); 8 bytes is the
                // eventfd protocol. The fd is only replaced/closed by the VMM thread while the device
                // is quiescent (reset), and a stale write on a closed fd is ignored by the guest path.
                let _r = unsafe { libc::write(direct, one.as_ptr() as *const _, 8) };
            } else if irq_fd >= 0 {
                // SAFETY: irq_fd is a valid eventfd owned by the VMM, dup'd into this worker; write of
                // 8 bytes is the eventfd protocol. Errors are ignored (best-effort wake).
                let _r = unsafe { libc::write(irq_fd, one.as_ptr() as *const _, 8) };
            } else {
                if let Some(w) = &shared.wake { w(); }
            }
        }
    }
}

/// Small single-chain request fast path: a read/write of <= 64 KiB with contiguous guest buffers
/// goes straight through pread/pwrite into guest memory, bypassing io_uring submission overhead.
/// Returns the used-ring length, or None to fall back to the io_uring path.
#[cfg(unix)]
fn inline_small_io<M: GuestMem>(mem: &M, fd: RawFd, chain: &[Desc]) -> Option<u32> {
    if chain.len() < 3 {
        return None;
    }
    let status_desc = *chain.last().unwrap();
    if status_desc.flags & 2 == 0 {
        return None;
    }
    let data = &chain[1..chain.len() - 1];
    let d0 = data[0];
    let mut total: u64 = d0.len as u64;
    for d in &data[1..] {
        if d.addr == d0.addr + total {
            total += d.len as u64;
        } else {
            return None;
        }
    }
    if total == 0 || total > 64 * 1024 {
        return None;
    }
    let mut hdr = [0u8; 16];
    mem.read_bytes(chain[0].addr, &mut hdr).ok()?;
    let req_type = crate::virtio_ring::le_u32(&hdr, 0).unwrap_or(u32::MAX);
    let sector = crate::virtio_ring::le_u64(&hdr, 8).unwrap_or(0);
    let off = sector * SECTOR;
    let (status, used): (u8, u32) = match req_type {
        0 => {
            let host = mem.host_slice_mut(d0.addr, total as usize)?;
            // SAFETY: host slice is a valid writable guest-RAM mapping of `total` bytes.
            let r = unsafe {
                libc::pread(fd, host.as_mut_ptr() as *mut libc::c_void, total as usize, off as libc::off_t)
            };
            (if r < 0 { 1 } else { 0 }, total as u32 + 1)
        }
        1 => {
            let host = mem.host_slice(d0.addr, total as usize)?;
            // SAFETY: host slice is a valid readable guest-RAM mapping of `total` bytes.
            let r = unsafe {
                libc::pwrite(fd, host.as_ptr() as *const libc::c_void, total as usize, off as libc::off_t)
            };
            (if r < 0 { 1 } else { 0 }, 1)
        }
        _ => return None,
    };
    let _ = mem.write_u8(status_desc.addr, status);
    Some(used)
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
