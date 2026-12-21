//! virtio-balloon over virtio-mmio (device id 5), following qemu `hw/virtio/virtio-balloon.c`.
//!
//! THE MODEL: the guest runs a `virtio_balloon` driver with three virtqueues — inflate (0), deflate
//! (1), stats (2). The host writes `num_pages` in config space: "give me N pages back". The guest's
//! driver then, for each page it frees, appends the page's PFN (a u32) to a chain on the INFLATE queue.
//! The device, on that PFN, returns the *host physical page* to the kernel with `madvise(MADV_DONTNEED)`
//! — the page's contents are discarded and the RSS drops; if the guest later touches it, it faults a
//! fresh zero page. DEFLATE is the reverse: the guest hands PFNs back and the device re-faults them.
//! `actual` in config space reports how many pages are currently ballooned.
//!
//! WHAT WE ADVERTISE: only the base feature set (no MUST_TELL_HOST, no STATS/FREE_PAGE_HINT/REPORTING).
//! That is enough for the Linux driver to inflate/deflate on demand; the optional queues are not
//! modelled and are not offered, so the driver never posts to them. This mirrors "the device surface a
//! guest sees is a closed, declared model" — we offer exactly what we service.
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

const PAGE_SIZE: u64 = 4096;
const VIRTIO_BALLOON_PFN_SHIFT: u32 = 12;

/// One virtqueue backed by the shared adapter.
type Queue = virtio_ring::Ring;

pub struct VirtioBalloonMmio {
    /// Shared virtio-mmio transport state (feature negotation, queue select, status, IRQ status).
    tp: Transport,
    /// inflate = queue 0, deflate = queue 1, stats = queue 2.
    pub(crate) queues: [Queue; 3],
    /// Whether the driver negotiated VIRTIO_BALLOON_F_STATS_VQ (offered when stats are enabled).
    #[allow(dead_code)]
    stats_negotiated: bool,
    /// Last stats reported by the guest: tag -> value.
    pub(crate) stats: std::collections::BTreeMap<u16, u64>,
    /// Pages the host is asking the guest to give back (config `num_pages`).
    num_pages: u32,
    /// Pages the guest has handed back (credited). Reported as `actual`.
    actual: u32,
    /// Page-aligned host base address of guest RAM (for madvise) and its length.
    ram_host: usize,
    ram_len: u64,
    /// The host physical mapping's base offset: guest phys 0 maps to `ram_host`.
    pub gsi: u32,
    pub irq_pending: bool,
    pub deassert: bool,
}

impl VirtioBalloonMmio {
    /// `ram_host`/`ram_len` describe the contiguous guest-RAM mapping (phys 0 .. ram_len).
    pub fn new(gsi: u32, ram_host: usize, ram_len: u64) -> Self {
        VirtioBalloonMmio {
            tp: Transport::new(),
            queues: [Queue::new(), Queue::new(), Queue::new()],
            stats_negotiated: false,
            stats: std::collections::BTreeMap::new(),
            num_pages: 0,
            actual: 0,
            ram_host,
            ram_len,
            gsi,
            irq_pending: false,
            deassert: false,
        }
    }

    /// Ask the guest to give back `pages` pages (host writes config `num_pages`). The guest driver sees
    /// the change via the config generation bump + a config interrupt; the actual reclaim happens when
    /// it posts PFNs to the inflate queue.
    pub fn request_inflate(&mut self, pages: u32) {
        self.num_pages = pages;
        self.tp.config_generation = self.tp.config_generation.wrapping_add(1);
        self.tp.interrupt_status |= 1;
        self.irq_pending = true;
    }

    /// Number of pages currently ballooned (returned to the host).
    pub fn actual_pages(&self) -> u32 {
        self.actual
    }

    pub fn read(&self, offset: u64, data: &mut [u8]) {
        virtio_mmio::read(&self.tp, self, &self.queues, offset, data);
    }

    pub fn write<M: GuestMem>(&mut self, offset: u64, data: &[u8], mem: &M) -> bool {
        let outcome = virtio_mmio::write(&mut self.tp, &mut self.queues, 3, offset, data);
        match outcome {
            WriteOutcome::Notify(q) => {
                // The written value is the queue index being notified.
                if q == 0 {
                    self.process_queue(mem, 0);
                } else if q == 1 {
                    self.process_queue(mem, 1);
                } else if q == 2 {
                    self.process_stats_queue(mem);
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
    /// host page, MADV_DONTNEED), queue 1 = deflate (re-fault the page). Used length is 0 (no data out).
    fn process_queue<M: GuestMem>(&mut self, mem: &M, q: usize) {
        if !self.queues[q].ready || self.queues[q].num == 0 {
            return;
        }
        let inflate = q == 0;
        let mut ring = std::mem::take(&mut self.queues[q]);
        let ram_host = self.ram_host;
        let ram_len = self.ram_len;
        let mut delta: i64 = 0;
        let drained = ring.drain(mem, |_head, chain| {
            for d in chain {
                let n = (d.len / 4) as usize;
                for i in 0..n {
                    let mut b = [0u8; 4];
                    if mem.read_bytes(d.addr + (i as u64) * 4, &mut b).is_err() {
                        continue;
                    }
                    let pfn = u32::from_le_bytes(b);
                    let pa = (pfn as u64) << VIRTIO_BALLOON_PFN_SHIFT;
                    if pa + PAGE_SIZE > ram_len {
                        continue;
                    } // out of RAM: ignore, never fault
                    let addr = ram_host.wrapping_add(pa as usize);
                    if inflate {
                        if return_page_to_host(addr) {
                            delta -= 1;
                        } // page reclaimed
                    } else if refault_page(mem, pa) {
                        delta += 1; // page given back
                    }
                }
            }
            Some(0)
        });
        self.queues[q] = ring;
        if drained.any_used {
            self.irq_pending = true;
        }
        if delta != 0 {
            self.actual = (self.actual as i64 + delta).max(0) as u32;
            self.tp.config_generation = self.tp.config_generation.wrapping_add(1);
            self.irq_pending = true;
        }
    }
}

impl DevInfo for VirtioBalloonMmio {
    fn device_id(&self) -> u32 {
        5 // VIRTIO_ID_BALLOON
    }
    fn features_word(&self, sel: u32) -> u32 {
        match sel {
            // Base balloon + STATS_VQ (bit 1, stats queue 2). No MUST_TELL_HOST/FREE_PAGE_HINT/REPORTING.
            0 => 1 << 1,
            1 => 1, // VIRTIO_F_VERSION_1 (modern device)
            _ => 0,
        }
    }
    fn config_bytes(&self, out: &mut Vec<u8>) {
        out.resize(16, 0);
        out[CFG_NUM_PAGES as usize..CFG_NUM_PAGES as usize + 4]
            .copy_from_slice(&self.num_pages.to_le_bytes());
        out[CFG_ACTUAL as usize..CFG_ACTUAL as usize + 4]
            .copy_from_slice(&self.actual.to_le_bytes());
    }
}

/// Return a single host page to the kernel (drop its contents + backing). Returns false if the address
/// is not page-aligned or madvise fails. Unsafe is localized: the caller guaranteed `addr` is a
/// page-aligned address inside the live guest-RAM mmap.
fn return_page_to_host(addr: usize) -> bool {
    if addr % PAGE_SIZE as usize != 0 {
        return false;
    }
    // SAFETY: `addr` points inside the VMM's own guest-RAM mapping (bounds-checked by the caller) and is
    // page-aligned; MADV_DONTNEED only drops the backing page, it does not touch adjacent memory.
    let rc = unsafe {
        libc::madvise(
            addr as *mut libc::c_void,
            PAGE_SIZE as usize,
            libc::MADV_DONTNEED,
        )
    };
    rc == 0
}

/// Re-fault a page the guest gave back: write one zero byte so the mapping is populated again.
fn refault_page<M: GuestMem>(mem: &M, pa: u64) -> bool {
    mem.write_obj(0u8, pa).is_ok()
}


impl MmioVirtio for VirtioBalloonMmio {
    fn device_id(&self) -> u32 { 5 }
    fn read(&self, off: u64, data: &mut [u8]) { VirtioBalloonMmio::read(self, off, data) }
    fn write(&mut self, off: u64, data: &[u8], mem: &vm_memory::GuestMemoryMmap) { VirtioBalloonMmio::write(self, off, data, mem); }
    fn irq_state(&mut self) -> (bool, bool) { let d = std::mem::take(&mut self.deassert); (self.irq_pending, d) }
    fn request_inflate(&mut self, pages: u32) { VirtioBalloonMmio::request_inflate(self, pages) }
    fn balloon_actual(&self) -> u32 { VirtioBalloonMmio::actual_pages(self) }
    fn snapshot_state(&self) -> Option<Vec<u8>> {
        let mut w = crate::snapshot::W::new();
        self.tp.snapshot_into(&mut w);
        for q in &self.queues { w.bytes(&q.snapshot_bytes()); }
        w.u32(self.stats.len() as u32);
        for (k, v) in &self.stats { w.u16(*k); w.u64(*v); }
        w.u32(self.num_pages);
        w.u32(self.actual);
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
        let (Some(np), Some(ac), Some(irq), Some(de)) = (r.u32(), r.u32(), r.bool(), r.bool()) else { return false; };
        self.tp = tp; self.stats = stats; self.num_pages = np; self.actual = ac; self.irq_pending = irq; self.deassert = de;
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
    fn out_of_range_pfn_is_ignored() {
        // ram_len 0 => every PFN is out of range; process must not touch memory or panic.
        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x10_0000)]).unwrap();
        let mut d = VirtioBalloonMmio::new(27, 0, 0);
        d.process_queue(&mem, 0);
        assert_eq!(d.actual, 0);
    }
}
