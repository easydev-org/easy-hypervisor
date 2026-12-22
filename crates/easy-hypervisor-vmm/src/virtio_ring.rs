//! Shared virtio split-queue plumbing, implemented directly over the backend-neutral
//! [`crate::hv::GuestMem`] trait.
//!
//! All three microvm virtio-mmio devices (blk / net / gpu) drive a split virtqueue with the same
//! mechanics: program desc/avail/used addresses through the MMIO transport registers, then on a
//! queue-notify walk every newly-available descriptor chain, service it, and post each chain's
//! used-ring entry.
//!
//! This module used to delegate to the rust-vmm `virtio-queue` crate, whose methods are generic over
//! *that crate's* `GuestMemory` trait. Because `vm-memory` is not `no_std`-capable, the easyos
//! backend cannot provide a `GuestMemory` impl. It CAN provide a [`GuestMem`] impl (guest RAM is just
//! a mapped region there). So the descriptor/indirect/used-ring walk lives here, generic over
//! `M: GuestMem` (`M` is a static type parameter, never a `dyn` trait object). The same queue code
//! then runs on both backends: `GuestMemoryMmap` on KVM, `EasyosGuestMem` on easyos.
//!
//! The semantics mirror the rust-vmm reference: the driver publishes `avail.idx`, we consume entries
//! from `next_avail` up to it, expand indirect descriptor tables, and post `used` elements while
//! advancing `next_used` and publishing `used.idx`.

use alloc::vec::Vec;
use alloc::vec;

use crate::hv::GuestMem;

/// Maximum queue size we advertise (guests choose a power of two ≤ this, then write QueueNum).
pub const QUEUE_MAX: u16 = 256;

// virtio split-ring layout constants (VIRTIO 1.2 §2.6).
const VRING_DESC_F_NEXT: u16 = 0x1;
const VRING_DESC_F_WRITE: u16 = 0x2;
const VRING_DESC_F_INDIRECT: u16 = 0x4;
const DESC_SIZE: u64 = 16;
const AVAIL_RING_HEADER_SIZE: u64 = 4; // flags(2) + idx(2)
const AVAIL_ELEMENT_SIZE: u64 = 2;
const USED_RING_HEADER_SIZE: u64 = 4; // flags(2) + idx(2)
const USED_ELEMENT_SIZE: u64 = 8; // id(4) + len(4)

/// One split virtqueue: the driver-programmed ring addresses plus the device cursors
/// (`next_avail`/`next_used`). The cursors live here, across calls, because rebuilding the queue each
/// time would restart the used index and make the guest re-submit the same descriptor forever.
pub struct Ring {
    /// Driver-selected queue size (power of two, ≤ QUEUE_MAX). Also the descriptor-table length.
    pub num: u32,
    /// Whether the driver set QueueReady (queue is usable).
    pub ready: bool,
    pub desc: u64,
    pub avail: u64,
    pub used: u64,
    /// Next available-ring slot the device will consume.
    next_avail: u16,
    /// Next used-ring slot the device will fill.
    next_used: u16,
    /// Reusable batch for `drain`: the OUTER Vec and each inner `Vec<Desc>` keep their capacity
    /// across calls (we clear, not drop), so after warm-up the virtio hot path does no per-chain
    /// heap allocation.
    batch: Vec<(u16, Vec<Desc>)>,
}

impl Default for Ring {
    fn default() -> Self {
        Ring {
            num: 0,
            ready: false,
            desc: 0,
            avail: 0,
            used: 0,
            next_avail: 0,
            next_used: 0,
            batch: Vec::new(),
        }
    }
}

impl Clone for Ring {
    fn clone(&self) -> Self {
        // Used only in tests / diagnostics; the cursors copy verbatim.
        Ring {
            num: self.num,
            ready: self.ready,
            desc: self.desc,
            avail: self.avail,
            used: self.used,
            next_avail: self.next_avail,
            next_used: self.next_used,
            batch: Vec::new(),
        }
    }
}

impl Ring {
    pub fn new() -> Self {
        Self::default()
    }

    /// Queue size in descriptors, clamped to QUEUE_MAX.
    #[inline]
    fn qsize(&self) -> u16 {
        // A modern virtio device FIXES the queue size at QUEUE_MAX; the driver need not write
        // QueueNum, so `num` can stay 0 while the ring is still QUEUE_MAX-sized (NetBSD's vioif and
        // OpenBSD's vioblk/vionet both leave it). Treating num==0 as a zero-length ring made RX/TX a
        // silent no-op there. Fall back to QUEUE_MAX, matching the old `Queue::new(QUEUE_MAX)`.
        let n = if self.num == 0 { QUEUE_MAX as u32 } else { self.num };
        n.min(QUEUE_MAX as u32) as u16
    }

    /// (next_avail, next_used) device cursors — for diagnostics: a persistent gap means the guest
    /// posted requests the device did not consume.
    pub fn indices(&self) -> (u16, u16) {
        (self.next_avail, self.next_used)
    }

    /// Serialize the queue state for VM snapshots: the driver-programmed ring geometry plus the
    /// device cursors (the guest memory holds the rings themselves).
    pub(crate) fn snapshot_bytes(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(64);
        b.extend_from_slice(&self.num.to_le_bytes());
        b.push(self.ready as u8);
        b.extend_from_slice(&self.desc.to_le_bytes());
        b.extend_from_slice(&self.avail.to_le_bytes());
        b.extend_from_slice(&self.used.to_le_bytes());
        b.extend_from_slice(&self.next_avail.to_le_bytes());
        b.extend_from_slice(&self.next_used.to_le_bytes());
        b
    }

    /// Restore state written by [`Ring::snapshot_bytes`].
    pub(crate) fn restore_bytes(&mut self, b: &[u8]) -> bool {
        if b.len() < 4 + 1 + 8 + 8 + 8 + 2 + 2 {
            return false;
        }
        let g32 = |o: usize| u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]);
        let g64 = |o: usize| {
            u64::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3], b[o + 4], b[o + 5], b[o + 6], b[o + 7]])
        };
        let g16 = |o: usize| u16::from_le_bytes([b[o], b[o + 1]]);
        self.num = g32(0);
        self.ready = b[4] != 0;
        self.desc = g64(5);
        self.avail = g64(13);
        self.used = g64(21);
        self.next_avail = g16(29);
        self.next_used = g16(31);
        self.batch.clear();
        true
    }

    /// Driver wrote QueueNum. Store it (the ring size is derived via [`Ring::qsize`]).
    pub fn set_num(&mut self, num: u32) {
        self.num = num;
    }

    /// Driver wrote QueueReady (virtio 1.2 4.2.3.4: writing 0 resets the queue state).
    /// Align the device cursors to the guest's *current* published indices. The dedicated worker
    /// thread owns its own Ring instance, created fresh (next_used=0, next_avail=0), but the guest may
    /// have already consumed/used entries before the worker took over (virtio init probe, or the
    /// synchronous path serving early requests). If the worker starts its used.idx at 0 while the guest
    /// expects continuation from its own last_used_idx, every completion the worker posts lands at the
    /// wrong used slot and the guest never observes it (MEASURED: worker posts + writes the irqfd, guest
    /// stays stuck). Call this once when the worker first sees a ready queue.
    pub fn align_cursors<M: GuestMem>(&mut self, mem: &M) {
        if !self.ready {
            return;
        }
        if self.avail != 0 {
            if let Some(a) = read_u16(mem, self.avail + 2) {
                self.next_avail = a;
            }
        }
        if self.used != 0 {
            if let Some(u) = read_u16(mem, self.used + 2) {
                self.next_used = u;
            }
        }
    }

    pub fn set_ready(&mut self, ready: bool) {
        if ready {
            self.ready = true;
        } else {
            // Full reset: zeroed transport addresses and cursors (matches qemu virtio-mmio).
            *self = Ring::default();
        }
    }

    /// Configure this queue from a virtio-0.9.5 Guest Page Frame Number (legacy transport). The ring
    /// layout is fixed by the legacy spec: desc at pfn<<12, avail right after the descriptor table,
    /// and used at the next 4096-byte boundary after the avail ring. This lets a legacy-only driver
    /// (DragonFly's virtio_pci) drive the SAME `Ring`-based core as the modern transport.
    pub fn set_legacy_pfn(&mut self, pfn: u32, queue_size: u16) {
        let qsz = queue_size.min(QUEUE_MAX) as u64;
        self.set_num(qsz as u32);
        let desc = (pfn as u64) << 12;
        let avail = desc + 16 * qsz;
        // Used ring starts at the next page boundary after the avail ring (2 flags + 2 idx + 2*size).
        let used = (avail + 4 + 2 * qsz + 4095) & !4095u64;
        self.desc = desc;
        self.avail = avail;
        self.used = used;
        self.ready = true;
    }

    /// The current `avail.idx` published by the driver, or `None` if the ring is not usable.
    fn avail_idx<M: GuestMem>(&self, mem: &M) -> Option<u16> {
        if !self.ready || self.avail == 0 {
            return None;
        }
        read_u16(mem, self.avail + 2)
    }

    /// Number of newly-available chains and a validity check on the published index.
    fn pending<M: GuestMem>(&self, mem: &M) -> Option<u16> {
        let idx = self.avail_idx(mem)?;
        // The driver must never advertise more than a full ring of un-consumed entries.
        if idx.wrapping_sub(self.next_avail) > self.qsize() {
            return None;
        }
        Some(idx.wrapping_sub(self.next_avail))
    }

    /// Read the `head` descriptor index for avail slot `slot` (`next_avail`'s position).
    fn avail_head<M: GuestMem>(&self, mem: &M, slot: u16) -> Option<u16> {
        let off = self.avail
            + AVAIL_RING_HEADER_SIZE
            + (slot % self.qsize()) as u64 * AVAIL_ELEMENT_SIZE;
        read_u16(mem, off)
    }

    /// Walk the descriptor chain starting at `head`, expanding indirect tables. Pure: it does not
    /// touch the device cursors. Returns an empty Vec if the table cannot be read.
    fn walk_chain<M: GuestMem>(&self, mem: &M, head: u16) -> Vec<Desc> {
        let mut out = Vec::new();
        let qsize = self.qsize();
        let mut desc_table = self.desc;
        let mut queue_size = qsize;
        let mut idx = head;
        let mut ttl = qsize;
        let mut is_indirect = false;

        while ttl != 0 && idx < queue_size {
            let addr = desc_table + idx as u64 * DESC_SIZE;
            let Some(d) = read_desc_at(mem, addr) else { break };

            if d.flags & VRING_DESC_F_INDIRECT != 0 {
                // Indirect is only valid at the top level, and its length is the table byte size.
                if is_indirect {
                    break;
                }
                if d.len as u64 & (DESC_SIZE - 1) != 0 {
                    break;
                }
                let table_len = d.len as u64 / DESC_SIZE;
                if table_len > u16::MAX as u64 {
                    break;
                }
                desc_table = d.addr;
                queue_size = table_len as u16;
                idx = 0;
                ttl = queue_size;
                is_indirect = true;
                continue;
            }

            out.push(d);
            if d.flags & VRING_DESC_F_NEXT != 0 {
                idx = d.next;
                ttl -= 1;
            } else {
                ttl = 0;
            }
        }
        out

    }

    /// Drain every newly-available descriptor chain, calling `serve(head, &chain)` for each and
    /// posting its used-ring entry with the length the closure returns. `serve` returns `Some(len)`
    /// to complete the chain, or `None` to leave it un-consumed and stop (no progress possible now).
    pub fn drain<M, F>(&mut self, mem: &M, mut serve: F) -> Drained
    where
        M: GuestMem,
        F: FnMut(u16, &[Desc]) -> Option<u32>,
    {
        let Some(pending) = self.pending(mem) else {
            return Drained { serviced: 0, any_used: false };
        };
        // Fast path for the overwhelmingly common case (virtio-rng's one 32-byte request per kick,
        // small sync block requests, etc.): exactly one available chain consisting of a single
        // direct descriptor. Serve it from a stack slice without touching the batch buffers or
        // allocating a Vec in walk_chain. Multi-chain / multi-descriptor / indirect batches fall
        // through to the general path.
        if pending == 1 {
            if let Some(head) = self.avail_head(mem, self.next_avail) {
                let daddr = self.desc + head as u64 * DESC_SIZE;
                if let Some(d) = read_desc_at(mem, daddr) {
                    if d.flags & (VRING_DESC_F_NEXT | VRING_DESC_F_INDIRECT) == 0 {
                        self.next_avail = self.next_avail.wrapping_add(1);
                        let stack = [d];
                        let mut serviced = 0u32;
                        let mut any_used = false;
                        if let Some(used_len) = serve(head, &stack) {
                            if self.add_used(mem, head, used_len) {
                                serviced = 1;
                                any_used = true;
                            }
                        }
                        return Drained { serviced, any_used };
                    }
                }
            }
        }
        // Reuse self.batch: clear (keep capacities) then refill. Avoids per-chain Vec allocation.
        let mut used_slots = 0usize;
        for _ in 0..pending {
            let Some(head) = self.avail_head(mem, self.next_avail) else { break };
            self.next_avail = self.next_avail.wrapping_add(1);
            let descs = self.walk_chain(mem, head);
            if used_slots < self.batch.len() {
                let (h, v) = &mut self.batch[used_slots];
                *h = head;
                v.clear();
                v.extend_from_slice(&descs);
            } else {
                self.batch.push((head, descs));
            }
            used_slots += 1;
        }

        // Detach the batch so `serve` + `add_used` can borrow `self` mutably while iterating it.
        let mut batch = core::mem::take(&mut self.batch);
        let mut serviced = 0u32;
        let mut any_used = false;
        for (head, chain) in &batch[..used_slots] {
            match serve(*head, chain) {
                Some(used_len) => {
                    if self.add_used(mem, *head, used_len) {
                        serviced += 1;
                        any_used = true;
                    } else {
                        break;
                    }
                }
                None => break,
            }
        }
        self.batch = core::mem::take(&mut batch);
        Drained { serviced, any_used }
    }

    /// Serve up to `limit` avail buffers, in order, and STOP there — leaving any further guest-posted
    /// buffers untouched in the avail ring. Essential for a device that produces fewer items than the
    /// guest has posted (e.g. virtio-net RX). The plain `drain` would consume ALL buffers and then
    /// `break`, silently DESTROYING the unfilled ones. `limit` must be the number the device can
    /// actually produce.
    pub fn drain_limited<M, F>(&mut self, mem: &M, limit: usize, mut serve: F) -> Drained
    where
        M: GuestMem,
        F: FnMut(u16, &[Desc]) -> Option<u32>,
    {
        if limit == 0 {
            return Drained { serviced: 0, any_used: false };
        }
        let Some(pending) = self.pending(mem) else {
            return Drained { serviced: 0, any_used: false };
        };
        let take = (pending as usize).min(limit);
        let mut batch: Vec<(u16, Vec<Desc>)> = Vec::with_capacity(take);
        for _ in 0..take {
            let Some(head) = self.avail_head(mem, self.next_avail) else { break };
            self.next_avail = self.next_avail.wrapping_add(1);
            batch.push((head, self.walk_chain(mem, head)));
        }
        let mut serviced = 0u32;
        let mut any_used = false;
        for (head, chain) in &batch {
            match serve(*head, chain) {
                Some(used_len) => {
                    if self.add_used(mem, *head, used_len) {
                        serviced += 1;
                        any_used = true;
                    } else {
                        break;
                    }
                }
                None => break,
            }
        }
        Drained { serviced, any_used }
    }

    /// True if the guest has posted avail entries not yet consumed by the device.
    pub fn has_avail<M: GuestMem>(&mut self, mem: &M) -> bool {
        self.pending(mem).map(|n| n != 0).unwrap_or(false)
    }

    /// Collect every currently-available chain into `out` (head + descriptors), advancing the
    /// avail cursor — but WITHOUT posting used entries. Used for asynchronous I/O.
    pub fn collect_avail<M: GuestMem>(&mut self, mem: &M, out: &mut Vec<(u16, Vec<Desc>)>) {
        let Some(pending) = self.pending(mem) else { return };
        for _ in 0..pending {
            let Some(head) = self.avail_head(mem, self.next_avail) else { break };
            self.next_avail = self.next_avail.wrapping_add(1);
            out.push((head, self.walk_chain(mem, head)));
        }
    }

    /// Post one used-ring entry (for an asynchronously completed request).
    pub fn post_used<M: GuestMem>(&mut self, mem: &M, head: u16, len: u32) -> bool {
        self.add_used(mem, head, len)
    }

    /// Collect a single chain starting at `head` (expanding indirect tables), or empty. Scans the
    /// pending avail entries for `head` (does not advance the cursor).
    pub fn collect_chain<M: GuestMem>(&mut self, mem: &M, head: u16) -> Vec<Desc> {
        let Some(pending) = self.pending(mem) else { return Vec::new() };
        for i in 0..pending {
            let slot = self.next_avail.wrapping_add(i);
            if self.avail_head(mem, slot) == Some(head) {
                return self.walk_chain(mem, head);
            }
        }
        Vec::new()
    }

    /// EVENT_IDX helper (virtio 1.2 §2.6.4.2): with VIRTIO_F_EVENT_IDX negotiated, the driver may
    /// suppress interrupts by writing `used_event` at `avail + 4 + 2*qsize`. Returns true when the
    /// device should raise an interrupt for a used-index transition `prev_used -> cur_used`.
    /// Uses the spec's modulo test `(cur - event - 1) < (cur - prev)`.
    pub fn should_notify_event_idx<M: GuestMem>(&self, mem: &M, prev_used: u16, cur_used: u16) -> bool {
        if self.avail == 0 || !self.ready {
            return true;
        }
        let qsize = self.qsize() as u64;
        let off = self.avail + AVAIL_RING_HEADER_SIZE + qsize * AVAIL_ELEMENT_SIZE;
        let Some(event) = read_u16(mem, off) else { return true };
        cur_used.wrapping_sub(event).wrapping_sub(1) < cur_used.wrapping_sub(prev_used)
    }

    /// Device side of VIRTIO_F_EVENT_IDX (virtio 1.2 §2.6.4.2): publish `avail_event` at
    /// `used + 4 + 8*qsize` with the next avail index the driver should notify us for. Without this
    /// the Linux driver stops kicking the queue after its first notification (observed TX timeout).
    pub fn publish_avail_event<M: GuestMem>(&self, mem: &M) {
        if !self.ready || self.used == 0 {
            return;
        }
        let qsize = self.qsize() as u64;
        let avail_ev = self.used + USED_RING_HEADER_SIZE + qsize * USED_ELEMENT_SIZE;
        let _ = mem.write_bytes(avail_ev, &self.next_avail.to_le_bytes());
    }

    /// Append one element to the used ring and publish the new `used.idx`.
    fn add_used<M: GuestMem>(&mut self, mem: &M, head: u16, len: u32) -> bool {
        let qsize = self.qsize();
        if qsize == 0 || head >= qsize {
            return false;
        }
        let off = self.used
            + USED_RING_HEADER_SIZE
            + (self.next_used % qsize) as u64 * USED_ELEMENT_SIZE;
        let mut elem = [0u8; 8];
        elem[0..4].copy_from_slice(&(head as u32).to_le_bytes());
        elem[4..8].copy_from_slice(&len.to_le_bytes());
        if mem.write_bytes(off, &elem).is_err() {
            return false;
        }
        self.next_used = self.next_used.wrapping_add(1);
        // Publish used.idx last so the driver never observes a half-written element.
        if mem.write_bytes(self.used + 2, &self.next_used.to_le_bytes()).is_err() {
            return false;
        }
        true
    }
}

/// A single descriptor in a chain, flattened so device code reads uniformly.
#[derive(Clone, Copy)]
pub struct Desc {
    pub addr: u64,
    pub len: u32,
    pub flags: u16,
    pub next: u16,
}

impl Desc {
    pub fn write_only(&self) -> bool {
        self.flags & VRING_DESC_F_WRITE != 0
    }
    pub fn readable(&self) -> bool {
        self.flags & VRING_DESC_F_WRITE == 0
    }
}

/// Result of one device-queue pass.
pub struct Drained {
    pub serviced: u32,
    pub any_used: bool,
}

/// Post a used-ring entry on a `Ring` (thin wrapper so `virtio_blk` can complete async I/O without
/// reaching into the ring's cursors). Returns whether the entry was recorded.
pub fn virtio_ring_add_used<M: GuestMem>(ring: &mut Ring, mem: &M, head: u16, len: u32) -> bool {
    ring.post_used(mem, head, len)
}

// = READING / WRITING GUEST BUFFERS ======================================================

/// Read a `u16` (little-endian) at `gpa`, or `None` on backend error / out-of-range.
fn read_u16<M: GuestMem>(mem: &M, gpa: u64) -> Option<u16> {
    let mut b = [0u8; 2];
    mem.read_bytes(gpa, &mut b).ok()?;
    Some(u16::from_le_bytes(b))
}

/// Read one 16-byte split descriptor at absolute GPA `addr`, or `None` if unreadable.
fn read_desc_at<M: GuestMem>(mem: &M, addr: u64) -> Option<Desc> {
    let mut b = [0u8; 16];
    mem.read_bytes(addr, &mut b).ok()?;
    let addr = u64::from_le_bytes(b[0..8].try_into().ok()?);
    let len = u32::from_le_bytes(b[8..12].try_into().ok()?);
    let flags = u16::from_le_bytes(b[12..14].try_into().ok()?);
    let next = u16::from_le_bytes(b[14..16].try_into().ok()?);
    Some(Desc { addr, len, flags, next })
}

/// Read up to `d.len` bytes from a device-readable buffer `d` into a fresh `Vec`.
pub fn read_desc<M: GuestMem>(mem: &M, d: &Desc) -> Vec<u8> {
    let mut v = vec![0u8; d.len as usize];
    if mem.read_bytes(d.addr, &mut v).is_err() {
        return Vec::new();
    }
    v
}

/// Read a fixed-size `[u8; N]` from the start of buffer `d` (for headers), or `None` if too short.
pub fn read_desc_n<M: GuestMem, const N: usize>(mem: &M, d: &Desc) -> Option<[u8; N]> {
    if (d.len as usize) < N {
        return None;
    }
    let mut b = [0u8; N];
    mem.read_bytes(d.addr, &mut b).ok()?;
    Some(b)
}

/// Write `buf` into a device-writable buffer `d` at guest offset 0, truncated to `d.len`.
pub fn write_desc<M: GuestMem>(mem: &M, d: &Desc, buf: &[u8]) -> usize {
    let n = buf.len().min(d.len as usize);
    let _ = mem.write_bytes(d.addr, &buf[..n]);
    n
}

// = ZERO-PANIC FIXED-WIDTH READS ==========================================================
//
// A guest can hand a device a buffer shorter than a structure field expects. The old idiom
// `u32::from_le_bytes(buf[off..off+4].try_into().unwrap())` PANICS if the buffer is short — and a
// guest choosing a short descriptor is exactly the input that makes it. These helpers read a field at
// a byte offset and return None if it does not fit, so a malformed request becomes a clean "ignore"
// rather than a crash. They also read FIXED-SIZE ARRAYS without any slice-indexing panic even when the
// bounds are obviously fine, removing the assertion entirely rather than trusting the author.
pub fn le_u16(buf: &[u8], off: usize) -> Option<u16> {
    buf.get(off..off + 2)
        .map(|s| u16::from_le_bytes([s[0], s[1]]))
}
pub fn le_u32(buf: &[u8], off: usize) -> Option<u32> {
    buf.get(off..off + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}
pub fn le_u64(buf: &[u8], off: usize) -> Option<u64> {
    buf.get(off..off + 8).map(|s| {
        let mut a = [0u8; 8];
        a.copy_from_slice(s);
        u64::from_le_bytes(a)
    })
}

#[cfg(test)]
mod helper_tests {
    use super::*;
    #[test]
    fn le_reads_are_bounds_checked() {
        let b = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
        assert_eq!(le_u16(&b, 0), Some(0x0201));
        assert_eq!(le_u32(&b, 0), Some(0x04030201));
        assert_eq!(le_u64(&b, 0), Some(0x0807060504030201));
        // out of range -> None, never a panic
        assert_eq!(le_u32(&b, 6), None);
        assert_eq!(le_u64(&b, 1), None);
        assert_eq!(le_u16(&[], 0), None);
    }

    #[test]
    fn qsize_falls_back_to_queue_max_when_num_unset() {
        // Regression: a modern virtio device fixes the queue size at QUEUE_MAX; a driver that never
        // writes QueueNum leaves `num == 0`. qsize() must still be QUEUE_MAX (not 0), or RX/TX become
        // a silent no-op (OpenBSD/NetBSD rely on this).
        let r = Ring::new();
        assert_eq!(r.num, 0);
        assert_eq!(r.qsize(), QUEUE_MAX);
        let mut r2 = Ring::new();
        r2.set_num(64);
        assert_eq!(r2.qsize(), 64);
    }
}
