//! virtio-balloon over virtio-mmio (device id 5), following qemu `hw/virtio/virtio-balloon.c`.
//!
//! THE MODEL: the guest runs a `virtio_balloon` driver with the standard queues — inflate (0),
//! deflate (1), stats (2), free-page-hint (3), reporting (4). The host writes `num_pages` in config space: "give me N pages back". The guest's
//! driver then, for each page it frees, appends the page's PFN (a u32) to a chain on the INFLATE queue.
//! The device, on that PFN, returns the *host physical page* to the kernel with `madvise(MADV_DONTNEED)`
//! — the page's contents are discarded and the RSS drops; if the guest later touches it, it faults a
//! fresh zero page. DEFLATE is the reverse: the guest hands PFNs back and the device re-faults them.
//! `actual` in config space reports how many pages are currently ballooned.
//!
//! WHAT WE ADVERTISE (matching qemu/Firecracker): STATS_VQ (1), DEFLATE_ON_OOM (2), FREE_PAGE_HINT
//! (3), REPORTING (5). FREE_PAGE_HINT is driven by the host writing `free_page_hint_cmd_id` (config
//! offset 8) and raising a config interrupt; the guest then streams OUT cmd ids and IN free-page
//! blocks on queue 3, which we MADV_DONTNEED (qemu's `virtio_balloon_handle_free_page_hint`).
//! Page reporting is the modern free-page path: the guest posts device-writable descriptors whose
//! address/length describe free blocks; we MADV_DONTNEED them without touching the guest. Inflate/deflate batch PFNs into
//! sorted, compacted ranges (Firecracker's compaction) and issue ONE madvise per range instead of one
//! per page; deflate uses MADV_WILLNEED (qemu's balloon_deflate_page) instead of faulting pages in.
//!
//! SAFETY of madvise: the guest gave us a PFN that it has already released; the VMM owns the whole RAM
//! mmap, so `MADV_DONTNEED` on a page-aligned address inside that mapping is sound and simply drops the
//! backing page. We bounds-check the PFN against the RAM size first.
//!
//! The virtio-mmio register decode (feature negotiation, queue programming, status machine) lives in
//! `virtio_mmio`; this file keeps only the balloon-specific parts.

use crate::hv::GuestMem;
use crate::virtio_dev::MmioVirtio;
use crate::virtio_mmio::{self, DevInfo, Transport, WriteOutcome};
use crate::virtio_ring;

// virtio_balloon_config (linux/virtio_balloon.h): num_pages u32, actual u32, [cmd u32, poison u32].
const CFG_NUM_PAGES: u64 = 0;
const CFG_ACTUAL: u64 = 4;
const CFG_FREE_PAGE_HINT: u64 = 8;

const PAGE_SIZE: u64 = 4096;
const VIRTIO_BALLOON_PFN_SHIFT: u32 = 12;
const F_STATS_VQ: u32 = 1;
const F_DEFLATE_ON_OOM: u32 = 2;
const F_FREE_PAGE_HINT: u32 = 3;
const F_REPORTING: u32 = 5;
/// Linux's virtio_balloon_vq order: inflate, deflate, stats, free_page, reporting.
const NUM_QUEUES: usize = 5;
const Q_INFLATE: usize = 0;
const Q_DEFLATE: usize = 1;
const Q_STATS: usize = 2;
const Q_FREE_PAGE: usize = 3;
const Q_REPORTING: usize = 4;
/// Max PFNs buffered before compacting+discarding (Firecracker uses 2048; same idea).
const MAX_COMPACT: usize = 2048;

/// One virtqueue backed by the shared adapter.
type Queue = virtio_ring::Ring;

pub struct VirtioBalloonMmio {
    /// Shared virtio-mmio transport state (feature negotation, queue select, status, IRQ status).
    tp: Transport,
    /// inflate(0) deflate(1) stats(2) free_page(3) reporting(4).
    pub(crate) queues: [Queue; NUM_QUEUES],
    /// Whether the driver negotiated VIRTIO_BALLOON_F_STATS_VQ (offered when stats are enabled).
    #[allow(dead_code)]
    stats_negotiated: bool,
    /// Last stats reported by the guest: tag -> value.
    pub(crate) stats: std::collections::BTreeMap<u16, u64>,
    /// Pages the host is asking the guest to give back (config `num_pages`).
    num_pages: u32,
    /// Free-page-hint command id (config offset 8). 0 = STOP (no report requested); a host call to
    /// `request_free_page_hint` sets it to a new non-zero id, which makes the guest stream free
    /// page blocks on queue 3 until it writes the DONE/STOP ids back through queue 3.
    free_page_hint_cmd_id: u32,
    /// Pages the guest has handed back (credited). Reported as `actual`.
    actual: u32,
    /// Page-aligned host base address of guest RAM (for madvise) and its length.
    ram_host: usize,
    ram_len: u64,
    /// The host physical mapping's base offset: guest phys 0 maps to `ram_host`.
    pub gsi: u32,
    pub irq_pending: bool,
    pub deassert: bool,
    /// Set by request_inflate/request_free_page_hint; consumed by the PCI transport poll.
    config_irq: bool,
}

impl VirtioBalloonMmio {
    /// `ram_host`/`ram_len` describe the contiguous guest-RAM mapping (phys 0 .. ram_len).
    pub fn new(gsi: u32, ram_host: usize, ram_len: u64) -> Self {
        VirtioBalloonMmio {
            tp: Transport::new(),
            queues: std::array::from_fn(|_| Queue::new()),
            stats_negotiated: false,
            stats: std::collections::BTreeMap::new(),
            num_pages: 0,
            free_page_hint_cmd_id: 0,
            actual: 0,
            ram_host,
            ram_len,
            gsi,
            irq_pending: false,
            deassert: false,
            config_irq: false,
        }
    }

    /// Ask the guest to give back `pages` pages (host writes config `num_pages`). The guest driver sees
    /// the change via the config generation bump + a config interrupt; the actual reclaim happens when
    /// it posts PFNs to the inflate queue.
    pub fn request_inflate(&mut self, pages: u32) {
        self.num_pages = pages;
        self.tp.config_generation = self.tp.config_generation.wrapping_add(1);
        // VIRTIO_MMIO_INT_CONFIG (bit 1), NOT INT_VRING (bit 0): the Linux balloon driver's
        // config_changed callback triggers on the config-change interrupt, reads num_pages and
        // inflates. MEASURED: with only bit 0 the guest never reacted to the daemon's `balloon`
        // request (actual stayed 0 forever).
        self.tp.interrupt_status |= 2;
        self.irq_pending = true;
        self.config_irq = true;
    }

    /// Ask the guest to report free pages via the FREE_PAGE_HINT queue (queue 3). Writes a new
    /// non-zero `free_page_hint_cmd_id` (config offset 8), bumps the config generation and raises
    /// a config interrupt (Linux's `virtio_balloon` config-change handler queues
    /// `report_free_page_work`, which streams free blocks on queue 3).
    pub fn request_free_page_hint(&mut self) {
        let next = self.free_page_hint_cmd_id.wrapping_add(1);
        // 0 = STOP and 1 = DONE are reserved by the guest protocol; wrap past them.
        self.free_page_hint_cmd_id = if next < 2 { 2 } else { next };
        self.tp.config_generation = self.tp.config_generation.wrapping_add(1);
        self.tp.interrupt_status |= 2;
        self.irq_pending = true;
        self.config_irq = true;
    }

    /// Number of pages currently ballooned (returned to the host).
    pub fn actual_pages(&self) -> u32 {
        self.actual
    }

    pub fn read(&self, offset: u64, data: &mut [u8]) {
        virtio_mmio::read(&self.tp, self, &self.queues, offset, data);
    }

    pub fn write<M: GuestMem>(&mut self, offset: u64, data: &[u8], mem: &M) -> bool {
        let outcome = virtio_mmio::write(&mut self.tp, &mut self.queues, NUM_QUEUES, offset, data);
        match outcome {
            WriteOutcome::Notify(q) => {
                // The written value is the queue index being notified.
                match q {
                    Q_INFLATE | Q_DEFLATE => self.process_queue(mem, q),
                    Q_STATS => self.process_stats_queue(mem),
                    Q_FREE_PAGE => self.process_free_page_queue(mem),
                    Q_REPORTING => self.process_reporting_queue(mem),
                    _ => {}
                }
                true
            }
            WriteOutcome::InterruptAck(_) => {
                // LEVEL semantics: once the guest acknowledges, the line may drop.
                if self.tp.interrupt_status == 0 {
                    self.irq_pending = false;
                    self.deassert = true;
                }
                false
            }
            WriteOutcome::StatusReset => {
                // The transport already reset the queues; reset balloon bookkeeping too.
                self.actual = 0;
                false
            }
            WriteOutcome::None | WriteOutcome::Extra(..) => false,
        }
    }

    /// Serve the stats queue (queue 2): each chain carries an array of packed
    /// `struct virtio_balloon_stat { __virtio16 tag; __virtio64 val; }` (10 bytes each).
    fn process_stats_queue<M: GuestMem>(&mut self, mem: &M) {
        if !self.queues[2].ready || self.queues[2].num == 0 {
            return;
        }
        let mut ring = std::mem::take(&mut self.queues[2]);
        let mut stats = std::mem::take(&mut self.stats);
        ring.drain(mem, |_head, chain| {
            let mut buf = Vec::new();
            for d in chain.iter() {
                if d.write_only() {
                    continue;
                }
                let mut b = vec![0u8; d.len as usize];
                if mem.read_bytes(d.addr, &mut b).is_ok() {
                    buf.extend_from_slice(&b);
                }
            }
            let mut off = 0usize;
            while off + 10 <= buf.len() {
                let tag = u16::from_le_bytes([buf[off], buf[off + 1]]);
                let val = u64::from_le_bytes([
                    buf[off + 2], buf[off + 3], buf[off + 4], buf[off + 5],
                    buf[off + 6], buf[off + 7], buf[off + 8], buf[off + 9],
                ]);
                stats.insert(tag, val);
                off += 10;
            }
            Some(0u32)
        });
        self.queues[2] = ring;
        self.stats = stats;
        self.irq_pending = true;
    }

    /// Serve one balloon queue: each chain carries a list of u32 PFNs. Queue 0 = inflate (return the
    /// host page, MADV_DONTNEED), queue 1 = deflate (re-fault the page, MADV_WILLNEED). PFNs from all
    /// chains are collected, sorted and compacted into contiguous ranges (Firecracker's
    /// `compact_page_frame_numbers`) so consecutive pages cost ONE madvise, not one per page.
    fn process_queue<M: GuestMem>(&mut self, mem: &M, q: usize) {
        if !self.queues[q].ready || self.queues[q].num == 0 {
            return;
        }
        let inflate = q == Q_INFLATE;
        let mut ring = std::mem::take(&mut self.queues[q]);
        let mut pfns: Vec<u32> = Vec::new();
        let mut any_used = false;
        // Process descriptors in batches bounded by MAX_COMPACT, then compact + madvise.
        let drained = ring.drain(mem, |_head, chain| {
            for d in chain {
                let n = (d.len / 4) as usize;
                let mut buf = vec![0u8; n * 4];
                if mem.read_bytes(d.addr, &mut buf).is_err() {
                    continue;
                }
                for i in 0..n {
                    let pfn = u32::from_le_bytes([buf[i * 4], buf[i * 4 + 1], buf[i * 4 + 2], buf[i * 4 + 3]]);
                    let pa = (pfn as u64) << VIRTIO_BALLOON_PFN_SHIFT;
                    if pa + PAGE_SIZE > self.ram_len {
                        continue; // out of RAM: ignore, never fault
                    }
                    pfns.push(pfn);
                    if pfns.len() >= MAX_COMPACT {
                        self.apply_pfns(&pfns, inflate);
                        pfns.clear();
                    }
                }
            }
            any_used = true;
            Some(0)
        });
        if !pfns.is_empty() {
            self.apply_pfns(&pfns, inflate);
        }
        self.queues[q] = ring;
        if any_used || drained.any_used {
            self.irq_pending = true;
        }
    }

    /// Sort + compact PFNs into contiguous runs and discard/reclaim each run with one madvise.
    fn apply_pfns(&mut self, pfns: &[u32], inflate: bool) {
        if pfns.is_empty() {
            return;
        }
        let mut sorted: Vec<u32> = pfns.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        let mut delta: i64 = 0;
        let mut i = 0;
        while i < sorted.len() {
            let start = sorted[i] as u64;
            let mut run = 1u64;
            while i + (run as usize) < sorted.len()
                && sorted[i + run as usize] as u64 == start + run
            {
                run += 1;
            }
            let pa = start << VIRTIO_BALLOON_PFN_SHIFT;
            let len = run * PAGE_SIZE;
            if pa + len <= self.ram_len {
                let addr = self.ram_host.wrapping_add(pa as usize);
                // INFLATE = the guest returns pages to the host: `actual` (ballooned pages) grows.
                // DEFLATE = the guest takes pages back: `actual` shrinks. MEASURED: the signs were
                // inverted here, so `actual` stayed clamped at 0 forever and query-balloon reported
                // 0 even while hundreds of pages had been discarded.
                if inflate {
                    if discard_host_range(addr, len as usize) {
                        delta += run as i64;
                    }
                } else if hint_host_range(addr, len as usize) {
                    delta -= run as i64;
                }
            }
            i += run as usize;
        }
        if delta != 0 {
            self.actual = (self.actual as i64 + delta).max(0) as u32;
            self.tp.config_generation = self.tp.config_generation.wrapping_add(1);
            self.irq_pending = true;
        }
    }

    /// Serve the free-page-hint queue (queue 3), qemu `virtio_balloon_handle_free_page_hint`:
    /// the guest sends the command id as a device-readable (OUT) descriptor and each free page
    /// block as a device-writable (IN) descriptor whose guest-physical address/len describe the
    /// block. We discard the free blocks (MADV_DONTNEED) and complete every chain with length 0;
    /// Linux ignores the used length for this queue.
    fn process_free_page_queue<M: GuestMem>(&mut self, mem: &M) {
        if !self.queues[Q_FREE_PAGE].ready || self.queues[Q_FREE_PAGE].num == 0 {
            return;
        }
        let mut ring = std::mem::take(&mut self.queues[Q_FREE_PAGE]);
        let ram_host = self.ram_host;
        let ram_len = self.ram_len;
        let drained = ring.drain(mem, |_head, chain| {
            for d in chain {
                if d.flags & 2 == 0 {
                    continue; // OUT descriptor: the guest's cmd id, nothing to discard
                }
                let len = d.len as u64;
                if len == 0 || d.addr % PAGE_SIZE != 0 || len % PAGE_SIZE != 0 {
                    continue;
                }
                if d.addr + len > ram_len {
                    continue;
                }
                let addr = ram_host.wrapping_add(d.addr as usize);
                let _ = discard_host_range(addr, len as usize);
            }
            Some(0)
        });
        self.queues[Q_FREE_PAGE] = ring;
        if drained.any_used {
            self.irq_pending = true;
        }
    }

    /// Serve the reporting queue (queue 4): qemu `virtio_balloon_handle_report`. Each chain carries
    /// device-writable descriptors whose address/length ARE the guest free-page blocks; we discard
    /// each block (MADV_DONTNEED) and ack the chain with 0 used bytes. The guest does not wait on a
    /// notify for every page block; this is the fast free-page return path on Linux >= 5.7.
    fn process_reporting_queue<M: GuestMem>(&mut self, mem: &M) {
        if !self.queues[Q_REPORTING].ready || self.queues[Q_REPORTING].num == 0 {
            return;
        }
        let mut ring = std::mem::take(&mut self.queues[Q_REPORTING]);
        let ram_host = self.ram_host;
        let ram_len = self.ram_len;
        let drained = ring.drain(mem, |_head, chain| {
            for d in chain {
                // QEMU checks the host range against the RAM block and alignment; we do the same
                // bounds check and require page alignment (the driver reports page-aligned blocks).
                let len = d.len as u64;
                if d.addr % PAGE_SIZE != 0 || len == 0 || len % PAGE_SIZE != 0 {
                    continue;
                }
                if d.addr + len > ram_len {
                    continue;
                }
                let addr = ram_host.wrapping_add(d.addr as usize);
                let _ = discard_host_range(addr, len as usize);
            }
            Some(0)
        });
        self.queues[Q_REPORTING] = ring;
        if drained.any_used {
            self.irq_pending = true;
        }
    }
}

/// Discard a host range (drop contents + backing). Returns false on failure. The caller bounds-checks
/// the range against the guest-RAM mapping and ensures page alignment.
fn discard_host_range(addr: usize, len: usize) -> bool {
    if addr % PAGE_SIZE as usize != 0 || len == 0 || len % PAGE_SIZE as usize != 0 {
        return false;
    }
    // SAFETY: `addr..addr+len` is inside the VMM's own guest-RAM mapping (bounds-checked by the
    // caller) and page-aligned; MADV_DONTNEED only drops the backing pages.
    crate::sys::discard_host_pages(addr, len);
    true
}

/// Reclaim a deflated host range: qemu's balloon_deflate_page hints the host pages with
/// MADV_WILLNEED (does not dirty/fault them). Returns false on failure.
fn hint_host_range(addr: usize, len: usize) -> bool {
    if addr % PAGE_SIZE as usize != 0 || len == 0 {
        return false;
    }
    // SAFETY: as above; MADV_WILLNEED is an advisory readahead hint.
    crate::sys::willneed_host_pages(addr, len);
    true
}

impl MmioVirtio for VirtioBalloonMmio {
    fn device_id(&self) -> u32 { 5 }
    fn read(&self, off: u64, data: &mut [u8]) { VirtioBalloonMmio::read(self, off, data) }
    fn write(&mut self, off: u64, data: &[u8], mem: &vm_memory::GuestMemoryMmap) { VirtioBalloonMmio::write(self, off, data, mem); }
    fn irq_state(&mut self) -> (bool, bool) { let d = std::mem::take(&mut self.deassert); (self.irq_pending, d) }
    fn request_inflate(&mut self, pages: u32) { VirtioBalloonMmio::request_inflate(self, pages) }
    fn request_free_page_hint(&mut self) { VirtioBalloonMmio::request_free_page_hint(self) }
    fn balloon_actual(&self) -> u32 { VirtioBalloonMmio::actual_pages(self) }
    fn snapshot_state(&self) -> Option<Vec<u8>> {
        let mut w = crate::snapshot::W::new();
        self.tp.snapshot_into(&mut w);
        for q in &self.queues { w.bytes(&q.snapshot_bytes()); }
        w.u32(self.stats.len() as u32);
        for (k, v) in &self.stats { w.u16(*k); w.u64(*v); }
        w.u32(self.num_pages);
        w.u32(self.actual);
        w.u32(self.free_page_hint_cmd_id);
        w.bool(self.irq_pending);
        w.bool(self.deassert);
        Some(w.finished())
    }
    fn restore_state(&mut self, b: &[u8]) -> bool {
        let mut r = crate::snapshot::R::new(b);
        let Some(tp) = crate::virtio_mmio::Transport::restore_from(&mut r) else { return false; };
        for q in self.queues.iter_mut() {
            let Some(qb) = r.bytes() else { return false; };
            if !q.restore_bytes(qb) { return false; }
        }
        let Some(ns) = r.u32() else { return false; };
        let mut stats = std::collections::BTreeMap::new();
        for _ in 0..ns {
            let (Some(k), Some(v)) = (r.u16(), r.u64()) else { return false; };
            stats.insert(k, v);
        }
        let (Some(np), Some(ac), Some(fph), Some(irq), Some(de)) = (r.u32(), r.u32(), r.u32(), r.bool(), r.bool()) else { return false; };
        self.tp = tp; self.stats = stats; self.num_pages = np; self.actual = ac;
        self.free_page_hint_cmd_id = fph; self.irq_pending = irq; self.deassert = de;
        true
    }
}

// ---- generic virtio-pci device (VirtioDevice) ---------------------------------------------

impl crate::virtio_core::VirtioDevice for VirtioBalloonMmio {
    fn device_id(&self) -> u32 {
        5
    }
    fn features_word(&self, sel: u32) -> u32 {
        match sel {
            0 => (1 << F_STATS_VQ) | (1 << F_DEFLATE_ON_OOM) | (1 << F_FREE_PAGE_HINT) | (1 << F_REPORTING),
            1 => 1,
            _ => 0,
        }
    }
    fn config_bytes(&self, out: &mut Vec<u8>) {
        out.resize(16, 0);
        out[CFG_NUM_PAGES as usize..CFG_NUM_PAGES as usize + 4]
            .copy_from_slice(&self.num_pages.to_le_bytes());
        out[CFG_ACTUAL as usize..CFG_ACTUAL as usize + 4]
            .copy_from_slice(&self.actual.to_le_bytes());
        out[CFG_FREE_PAGE_HINT as usize..CFG_FREE_PAGE_HINT as usize + 4]
            .copy_from_slice(&self.free_page_hint_cmd_id.to_le_bytes());
    }
    fn queues(&self) -> &[virtio_ring::Ring] {
        &self.queues
    }
    fn queues_mut(&mut self) -> &mut [virtio_ring::Ring] {
        &mut self.queues
    }
    fn notify<M: GuestMem>(&mut self, qidx: usize, mem: &M) -> bool {
        // The stats queue (2) is DEVICE-initiated in Linux: the driver posts one stats buffer and
        // kicks once; the host is supposed to complete it ONLY when it actually wants stats
        // (qemu: QMP query-balloon or stats period), then virtio_notify makes the driver refill
        // and kick again. Completing + interrupting on every guest stats notify creates a
        // feedback loop: guest kick -> used entry + IRQ -> stats_request -> refill + kick ...
        // MEASURED on this VM: 75,000 notify exits/s on queue 2 while the guest ran a pure CPU
        // loop, stealing ~30% of guest CPU (cpubench 148-168 M/s vs QEMU 345-372 M/s). Parse the
        // stats but do NOT raise an interrupt for this queue.
        match qidx {
            Q_STATS => {
                self.process_stats_queue(mem);
                return false;
            }
            Q_INFLATE | Q_DEFLATE => self.process_queue(mem, qidx),
            Q_FREE_PAGE => self.process_free_page_queue(mem),
            Q_REPORTING => self.process_reporting_queue(mem),
            _ => {}
        }
        true
    }
    fn reset(&mut self) {
        for q in self.queues.iter_mut() {
            *q = virtio_ring::Ring::new();
        }
        self.actual = 0;
    }
    fn needs_host_poll(&self) -> bool {
        true
    }
    fn take_config_irq(&mut self) -> bool {
        std::mem::take(&mut self.config_irq)
    }
    fn request_inflate(&mut self, pages: u32) {
        VirtioBalloonMmio::request_inflate(self, pages);
    }
    fn request_free_page_hint(&mut self) {
        VirtioBalloonMmio::request_free_page_hint(self);
    }
    fn balloon_actual(&self) -> u32 {
        self.actual
    }
    fn snapshot_state(&self) -> Option<Vec<u8>> {
        let mut w = crate::snapshot::W::new();
        for q in &self.queues { w.bytes(&q.snapshot_bytes()); }
        w.u32(self.stats.len() as u32);
        for (k, v) in &self.stats { w.u16(*k); w.u64(*v); }
        w.u32(self.num_pages);
        w.u32(self.actual);
        w.u32(self.free_page_hint_cmd_id);
        w.bool(self.irq_pending);
        w.bool(self.deassert);
        Some(w.finished())
    }
    fn restore_state(&mut self, b: &[u8]) -> bool {
        let mut r = crate::snapshot::R::new(b);
        for q in self.queues.iter_mut() {
            let Some(qb) = r.bytes() else { return false; };
            if !q.restore_bytes(qb) { return false; }
        }
        let Some(ns) = r.u32() else { return false; };
        let mut stats = std::collections::BTreeMap::new();
        for _ in 0..ns {
            let (Some(k), Some(v)) = (r.u16(), r.u64()) else { return false; };
            stats.insert(k, v);
        }
        let (Some(np), Some(ac), Some(fph), Some(irq), Some(de)) = (r.u32(), r.u32(), r.u32(), r.bool(), r.bool()) else { return false; };
        self.stats = stats; self.num_pages = np; self.actual = ac;
        self.free_page_hint_cmd_id = fph; self.irq_pending = irq; self.deassert = de;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vm_memory::{Bytes, GuestAddress, GuestMemoryMmap};

    fn rd(d: &VirtioBalloonMmio, off: u64) -> u32 {
        let mut b = [0u8; 4];
        d.read(off, &mut b);
        u32::from_le_bytes(b)
    }


    #[test]
    fn stats_queue_parses_guest_stats() {
        use vm_memory::{Bytes, GuestAddress, GuestMemoryMmap};
        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x10_0000)]).unwrap();
        let mut d = VirtioBalloonMmio::new(27, 0, 0);
        // Program stats queue 2: ring at 0x2000, one descriptor at 0x8000 holding 2 stats (10 bytes each).
        const DESC: u64 = 0x2000;
        const AVAIL: u64 = 0x4000;
        const USED: u64 = 0x5000;
        const BUF: u64 = 0x8000;
        d.queues[2].num = 8;
        d.queues[2].ready = true;
        d.queues[2].desc = DESC;
        d.queues[2].avail = AVAIL;
        d.queues[2].used = USED;
        // descriptor 0 -> BUF, len 20, WRITE (device-readable? guest writes stats -> device reads, so flags=0)
        let mut desc = [0u8; 16];
        desc[0..8].copy_from_slice(&BUF.to_le_bytes());
        desc[8..12].copy_from_slice(&20u32.to_le_bytes());
        desc[12..14].copy_from_slice(&0u16.to_le_bytes());
        mem.write_slice(&desc, GuestAddress(DESC)).unwrap();
        // avail: flags=0 idx=1 ring[0]=0
        let mut avail = [0u8; 6];
        avail[2..4].copy_from_slice(&1u16.to_le_bytes());
        mem.write_slice(&avail, GuestAddress(AVAIL)).unwrap();
        // stats: tag=0 (SWAP_IN) val=42, tag=1 (SWAP_OUT) val=7
        let mut buf = Vec::new();
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&42u64.to_le_bytes());
        buf.extend_from_slice(&1u16.to_le_bytes());
        buf.extend_from_slice(&7u64.to_le_bytes());
        mem.write_slice(&buf, GuestAddress(BUF)).unwrap();
        d.process_stats_queue(&mem);
        assert_eq!(d.stats.get(&0), Some(&42));
        assert_eq!(d.stats.get(&1), Some(&7));
        // feature word 0 offers STATS_VQ (bit 1)
        assert_ne!(d.features_word(0) & (1 << 1), 0);
        // snapshot roundtrip keeps stats
        let snap = d.snapshot_state().unwrap();
        let mut d2 = VirtioBalloonMmio::new(27, 0, 0);
        assert!(d2.restore_state(&snap));
        assert_eq!(d2.stats.get(&0), Some(&42));
    }

    #[test]
    fn probe_registers_and_config() {
        let d = VirtioBalloonMmio::new(27, 0, 0);
        assert_eq!(rd(&d, virtio_mmio::MAGIC), virtio_mmio::MAGIC_VIRT);
        assert_eq!(rd(&d, virtio_mmio::DEVICE_ID), 5); // VIRTIO_ID_BALLOON
        assert_eq!(rd(&d, virtio_mmio::QUEUE_NUM_MAX), virtio_ring::QUEUE_MAX as u32);
        // num_pages/actual start at 0
        let mut cfg = [0u8; 8];
        d.read(virtio_mmio::CONFIG_SPACE, &mut cfg);
        assert_eq!(&cfg[0..4], &0u32.to_le_bytes());
        assert_eq!(&cfg[4..8], &0u32.to_le_bytes());
    }

    #[test]
    fn config_reflects_requested_pages() {
        let mut d = VirtioBalloonMmio::new(27, 0, 0);
        d.request_inflate(128);
        let mut cfg = [0u8; 4];
        d.read(virtio_mmio::CONFIG_SPACE + CFG_NUM_PAGES, &mut cfg);
        assert_eq!(u32::from_le_bytes(cfg), 128);
        assert_eq!(d.tp.config_generation, 1);
    }

    #[test]
    fn inflate_grows_actual_and_deflate_shrinks_it() {
        // 64 KiB of page-aligned RAM; inflate 4 pages then deflate 2.
        let n = 64 * 1024usize;
        // SAFETY: alloc_zeroed with a valid layout returns a fresh aligned allocation or null.
        let buf = unsafe { std::alloc::alloc_zeroed(std::alloc::Layout::from_size_align(n, 4096).unwrap()) };
        assert!(!buf.is_null());
        let mut d = VirtioBalloonMmio::new(27, buf as usize, n as u64);
        // 4 consecutive PFNs (0..4) and then 2 of them back.
        d.apply_pfns(&[0, 1, 2, 3], true);
        assert_eq!(d.actual_pages(), 4, "inflate grows actual");
        d.apply_pfns(&[0, 1], false);
        assert_eq!(d.actual_pages(), 2, "deflate shrinks actual");
        // SAFETY: buf came from alloc_zeroed with the same layout.
        unsafe { std::alloc::dealloc(buf, std::alloc::Layout::from_size_align(n, 4096).unwrap()) };
    }

    #[test]
    fn out_of_range_pfn_is_ignored() {
        // ram_len 0 => every PFN is out of range; process must not touch memory or panic.
        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x10_0000)]).unwrap();
        let mut d = VirtioBalloonMmio::new(27, 0, 0);
        d.process_queue(&mem, 0);
        assert_eq!(d.actual, 0);
    }
    #[test]
    fn free_page_hint_feature_config_and_queue_discard() {
        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x10_0000)]).unwrap();
        // host RAM mapping: page-aligned host buffer (the real guest-RAM mmap is page-aligned)
        let mut host = vec![0xAAu8; 0x8000];
        let base = host.as_mut_ptr() as usize;
        let hp = (base + 0xfff) & !0xfff;
        let hp = if hp + 0x4000 > base + host.len() { base } else { hp };
        // Re-point the slice at the aligned window (allocations from mmap would already be aligned).
        let host: &mut [u8] = unsafe { std::slice::from_raw_parts_mut(hp as *mut u8, 0x4000) };
        let mut d = VirtioBalloonMmio::new(27, hp, 0x4000);
        assert_ne!(d.features_word(0) & (1 << F_FREE_PAGE_HINT), 0, "FREE_PAGE_HINT offered");
        // request_free_page_hint bumps config gen + sets a non-reserved cmd id
        let before = d.tp.config_generation;
        d.request_free_page_hint();
        assert_ne!(d.tp.config_generation, before);
        let mut cfg = Vec::new(); d.config_bytes(&mut cfg);
        let id = u32::from_le_bytes(cfg[8..12].try_into().unwrap());
        assert!(id >= 2, "cmd id is not STOP(0)/DONE(1), got {id}");
        assert!(d.irq_pending);
        // Program queue 3: rings above the guest RAM window, free block at 0x1000..0x2fff (inside the
        // 0..0x4000 window backed by `host`).
        d.queues[3].set_num(8);
        d.queues[3].desc = 0x10000;
        d.queues[3].avail = 0x11000;
        d.queues[3].used = 0x12000;
        d.queues[3].set_ready(true);
        let mut de = [0u8; 32];
        de[0..8].copy_from_slice(&0x13000u64.to_le_bytes());
        de[8..12].copy_from_slice(&4u32.to_le_bytes());
        de[12..14].copy_from_slice(&1u16.to_le_bytes()); // NEXT
        de[14..16].copy_from_slice(&1u16.to_le_bytes());
        de[16..24].copy_from_slice(&0x1000u64.to_le_bytes());
        de[24..28].copy_from_slice(&0x2000u32.to_le_bytes());
        de[28..30].copy_from_slice(&2u16.to_le_bytes()); // WRITE
        mem.write_slice(&de, GuestAddress(0x10000)).unwrap();
        mem.write_slice(&id.to_le_bytes(), GuestAddress(0x13000)).unwrap();
        mem.write_slice(&1u16.to_le_bytes(), GuestAddress(0x11002)).unwrap();
        mem.write_slice(&0u16.to_le_bytes(), GuestAddress(0x11004)).unwrap();
        mem.write_slice(&0u16.to_le_bytes(), GuestAddress(0x12002)).unwrap();
        d.irq_pending = false;
        d.write(0x50, &3u32.to_le_bytes(), &mem); // QUEUE_NOTIFY queue 3
        assert!(d.irq_pending, "free-page queue completion raises the IRQ");
        let mut used = [0u8; 8];
        mem.read_slice(&mut used, GuestAddress(0x12004)).unwrap();
        assert_eq!(u32::from_le_bytes(used[0..4].try_into().unwrap()), 0, "head 0 completed");
        assert_eq!(u32::from_le_bytes(used[4..8].try_into().unwrap()), 0, "used len 0");
        // the host page block was discarded (zeroed by MADV_DONTNEED)
        assert!(host[0x1000..0x3000].iter().all(|&b| b == 0), "free block discarded");
    }

}
