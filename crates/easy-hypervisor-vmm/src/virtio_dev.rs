//! Unified virtio-mmio device trait + registry.
//!
//! WHY: every virtio-mmio device (blk, net, gpu, input, balloon) was a separate `Option<ConcreteType>`
//! field on `Devices`, with its own hand-written branch in `device_io`'s MMIO read and write arms, its
//! own entry in the `drive_irq_lines` IRQ tuple, its own hardcoded base constant in `lib.rs`, and its
//! own construction wiring. Adding a device meant editing ~6 places, and the read/write/IRQ paths could
//! drift out of sync.
//!
//! This trait makes a device a single object behind a `Box<dyn MmioVirtio>` stored in one registry,
//! keyed by its guest-physical base. The dispatcher finds the device whose `[base, base+WINDOW)` holds
//! the address and calls `read`/`write`; the IRQ driver iterates for completion edges; the run loop
//! iterates for async eventfds. **Adding a virtio-mmio device = implement this trait + push it into the
//! registry — no dispatcher, IRQ, or constant edits.**
//!
//! The trait is object-safe (`dyn MmioVirtio`): its memory parameter is the VMM's concrete
//! `GuestMemoryMmap` (the only type the machine uses), not a generic `M: GuestMem` (that would make the
//! trait non-dispatchable). Async/control methods default to no-ops / None, so a simple synchronous
//! device only implements `read`/`write`.

use crate::RawFd;
use vm_memory::GuestMemoryMmap;

/// The MMIO window length of one virtio-mmio transport (virtio 1.2 §4.2.2).
pub const VIRTIO_MMIO_WINDOW: u64 = 0x200;

/// A virtio-mmio device living at a fixed guest-physical base (the base is the registry key).
pub trait MmioVirtio: Send {
    /// The virtio device id (blk=2, net=1, gpu=16, input=18, balloon=5). Used by the run loop to find a
    /// specific device (e.g. the blk for async-worker wiring). Default 0 (unknown).
    fn device_id(&self) -> u32 {
        0
    }
    /// Service an MMIO read at `off` (already relative to the base, `< VIRTIO_MMIO_WINDOW`).
    fn read(&self, off: u64, data: &mut [u8]);
    /// Service an MMIO write at `off`.
    fn write(&mut self, off: u64, data: &[u8], mem: &GuestMemoryMmap);
    /// Service an MMIO write with a DMA view (the machine may pass an IOMMU-translating view for
    /// managed endpoints). Default: identity view forwards to [`MmioVirtio::write`].
    fn write_with(&mut self, off: u64, data: &[u8], mem: &crate::virtio_iommu::DmaView<'_>) {
        if let crate::virtio_iommu::DmaView::Plain(m) = mem {
            self.write(off, data, m);
        }
    }

    // ---- completion IRQ (default: none) --------------------------------------------------------
    /// This device's pending completion edge as `(assert, deassert)`, CLEARING the level so a
    /// re-asserted level is injected once. Default: no IRQ.
    fn irq_state(&mut self) -> (bool, bool) {
        (false, false)
    }
    /// True once if an async worker posted a completion (blk's worker writes the irqfd directly; this
    /// is the fallback signal). Default: none.
    fn take_worker_irq(&mut self) -> bool {
        false
    }

    // ---- per-loop async work (default: none) ---------------------------------------------------
    /// True when this device actually has per-loop async work for `poll`/`pump_rx` to do. Lets
    /// the IRQ drive skip the virtual calls for purely synchronous devices (virtio-rng, balloon,
    /// gpu, input, ...) on exit-heavy workloads. Default false; devices overriding `poll`, or
    /// wrapping a `VirtioDevice` that does, must report true.
    fn wants_poll(&self) -> bool {
        false
    }
    /// True when `pump_rx` can deliver host->guest frames (net tap/slirp/forwarder).
    fn wants_pump_rx(&self) -> bool {
        false
    }
    /// Reap async completions and submit newly-available requests (blk io_uring). Called each loop.
    fn poll(&mut self, _mem: &GuestMemoryMmap) {}
    /// Queue indices whose QUEUE_NOTIFY write can be routed through a KVM ioeventfd (so the
    /// guest's notify does not exit to userspace). The reactor delivers them via `notify_queue`.
    fn notify_queues(&self) -> Vec<u32> {
        Vec::new()
    }
    /// Service a QUEUE_NOTIFY for `qidx` outside the KVM exit path (ioeventfd path).
    fn notify_queue(&mut self, _qidx: u32, _mem: &GuestMemoryMmap) {}
    /// Pump host-side RX (net tap) into the guest. True if a frame was queued (raise IRQ).
    fn pump_rx(&mut self, _mem: &GuestMemoryMmap) -> bool {
        false
    }
    /// Queue an input event (virtio-input). Default: ignore.
    #[cfg(feature = "dev-virtio-input")]
    fn push_input(&mut self, _ev: crate::input::InputEvent) {}
    /// Deliver queued input events into guest buffers. True if any used entry was posted.
    #[cfg(feature = "dev-virtio-input")]
    fn flush_input(&mut self, _mem: &GuestMemoryMmap) -> bool {
        false
    }

    // ---- host control (default: none) ----------------------------------------------------------
    /// Ask the guest to return `pages` pages (virtio-balloon). Default: ignore.
    fn request_inflate(&mut self, _pages: u32) {}
    /// Ask the guest to report free pages via the FREE_PAGE_HINT queue (virtio-balloon). Default: ignore.
    fn request_free_page_hint(&mut self) {}
    /// Pages currently ballooned. Default: 0.
    fn balloon_actual(&self) -> u32 {
        0
    }
    /// Ask virtio-mem to set its requested size to `size` bytes. Default: ignore.
    fn request_mem_size(&mut self, _size: u64) {}
    /// virtio-mem status `(region, block, plugged, requested)` bytes. Default: None.
    fn mem_status(&self) -> Option<(u64, u64, u64, u64)> {
        None
    }

    // ---- async eventfds + one-time init (default: none) ----------------------------------------
    /// An eventfd the run-loop reactor should watch for this device's async completions.
    fn wake_fd(&self) -> Option<RawFd> {
        None
    }
    /// Future-based completion signal for a dedicated async worker (P1-3): the run-loop reactor
    /// awaits this alongside its eventfds so a device completion wakes the vCPU through the same
    /// `tokio::select!` path as every other host producer. Default: none.
    fn completion_signal(&self) -> Option<crate::defer::EventSignal> {
        None
    }
    /// Kick eventfds to register as KVM ioeventfds at QUEUE_NOTIFY: (queue index, raw fd).
    fn kick_fds(&self) -> Vec<(u32, RawFd)> {
        Vec::new()
    }
    /// Completion (call) eventfds for the run-loop reactor to watch: `(queue, fd, pending mask,
    /// direct-irqfd mask)`. A vhost-user device's back-end writes these on queue completion, so a
    /// HLT-parked vCPU must be woken when one becomes readable. Default: none.
    fn completion_watch_fds(
        &self,
    ) -> Vec<(
        u32,
        RawFd,
        std::sync::Arc<std::sync::atomic::AtomicU64>,
        std::sync::Arc<std::sync::atomic::AtomicU64>,
    )> {
        Vec::new()
    }
    // ---- VM snapshot state ---------------------------------------------------------------------
    /// Serialize device-visible state that lives outside guest RAM (virtio transport registers,
    /// queue cursors, device config state). Guest memory holds the rings/buffers themselves.
    /// `None` = device cannot be snapshotted (restore reports it).
    fn snapshot_state(&self) -> Option<Vec<u8>> {
        None
    }
    /// Restore state written by [`MmioVirtio::snapshot_state`]. Returns true on success.
    fn restore_state(&mut self, _b: &[u8]) -> bool {
        false
    }
    /// Quiesce an external data plane before a snapshot (see `VirtioDevice::prepare_snapshot`).
    fn prepare_snapshot(&mut self) {}
    /// Reconnect/re-enable after a snapshot save or restore.
    fn resume_after_snapshot(&mut self) {}
    /// JSON status for `vhost_user_status` (None for non-vhost-user devices).
    fn vhost_user_status(&self) -> Option<String> {
        None
    }
    /// `(completion_eventfd, o_direct_fd)` for a blk worker, if any.
    fn worker_fds(&self) -> Option<(RawFd, Option<RawFd>)> {
        None
    }
    /// One-time async setup (open the io_uring / start the worker). Default: nothing.
    fn init_async(&mut self) {}
    /// Install a dedicated async block worker (virtio-blk only; other devices ignore it). Default: none.
    #[cfg(feature = "dev-virtio-blk")]
    fn install_worker(&mut self, _w: crate::virtio_blk_worker::BlkWorker) {}
    /// P5: install the child-process virtio-blk backend (Unix only).
    #[cfg(unix)]
    fn install_blk_proc(&mut self, _p: crate::virtio_blk_worker::BackendProc) {}
    /// P5: completion eventfd the reactor should watch for a child-process backend.
    #[cfg(unix)]
    fn blk_backend_notify_fd(&self) -> Option<crate::RawFd> { None }
}

/// Find the registry entry whose `[base, base+VIRTIO_MMIO_WINDOW)` contains `addr`, returning
/// `(offset, &mut device)`.
pub fn resolve<'a>(
    reg: &'a mut Vec<(u64, Box<dyn MmioVirtio>)>,
    addr: u64,
) -> Option<(u64, &'a mut Box<dyn MmioVirtio>)> {
    reg.iter_mut().find_map(|(base, d)| {
        let off = addr.wrapping_sub(*base);
        if off < VIRTIO_MMIO_WINDOW {
            Some((off, d))
        } else {
            None
        }
    })
}
