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
// Packed virtqueue (VIRTIO_F_RING_PACKED, feature bit 34) descriptor bits and layout.
pub const VRING_PACKED_DESC_F_AVAIL: u16 = 1 << 7;
pub const VRING_PACKED_DESC_F_USED: u16 = 1 << 15;
const VRING_PACKED_DESC_SIZE: u64 = 16;
#[allow(dead_code)]
const VRING_PACKED_EVENT_F_WRAP_CTR: u16 = 15;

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
    /// VIRTIO_F_RING_PACKED negotiated for this queue (feature bit 34).
    pub packed: bool,
    /// Packed ring: next-avail slot in 0..qsize and its wrap counter (starts 1 per spec).
    avail_idx: u16,
    avail_wrap: bool,
    /// Packed ring: next-used slot and wrap counter (starts 1 per spec).
    used_idx: u16,
    used_wrap: bool,
    /// Packed ring: chains consumed asynchronously and not yet completed: (id, head_slot, wrap, slots).
    packed_meta: Vec<(u16, u16, bool, u16)>,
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
            packed: false,
            avail_idx: 0,
            avail_wrap: true,
            used_idx: 0,
            used_wrap: true,
            packed_meta: Vec::new(),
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
            packed: self.packed,
            avail_idx: self.avail_idx,
            avail_wrap: self.avail_wrap,
            used_idx: self.used_idx,
            used_wrap: self.used_wrap,
            packed_meta: Vec::new(),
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
        b.push(self.packed as u8);
        b.extend_from_slice(&self.avail_idx.to_le_bytes());
        b.push(self.avail_wrap as u8);
        b.extend_from_slice(&self.used_idx.to_le_bytes());
        b.push(self.used_wrap as u8);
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
        if b.len() >= 40 {
            self.packed = b[33] != 0;
            self.avail_idx = g16(34);
            self.avail_wrap = b[36] != 0;
            self.used_idx = g16(37);
            self.used_wrap = b[39] != 0;
        }
        self.packed_meta.clear();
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
            if self.packed {
                // Fresh packed ring per reset/ready (§2.7.5: avail wrap starts at 1).
                self.avail_idx = 0;
                self.avail_wrap = true;
                self.used_idx = 0;
                self.used_wrap = true;
                self.packed_meta.clear();
            }
        } else {
            // Full reset: zeroed transport addresses and cursors (matches qemu virtio-mmio).
            *self = Ring::default();
        }
    }

    /// Negotiate the packed ring layout for this queue (VIRTIO_F_RING_PACKED).
    pub fn set_packed(&mut self) {
        self.packed = true;
        self.avail_idx = 0;
        self.avail_wrap = true;
        self.used_idx = 0;
        self.used_wrap = true;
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
        if self.packed {
            return Some(self.packed_avail_count(mem) as u16);
        }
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

    /// Packed ring: true when the descriptor slot at `(slot, wrap)` is available to the device
    /// (AVAIL bit == wrap, USED bit != wrap; virtio 1.2 §2.7.5).
    fn packed_slot_available<M: GuestMem>(&self, mem: &M, slot: u16, wrap: bool) -> bool {
        let off = self.desc + slot as u64 * VRING_PACKED_DESC_SIZE + 14;
        let Some(flags) = read_u16(mem, off) else { return false };
        let avail = flags & VRING_PACKED_DESC_F_AVAIL != 0;
        let used = flags & VRING_PACKED_DESC_F_USED != 0;
        avail == wrap && used != wrap
    }

    /// Packed ring: how many consecutive descriptors are currently available.
    fn packed_avail_count<M: GuestMem>(&self, mem: &M) -> u32 {
        let qsize = self.qsize() as u16;
        if !self.ready || self.desc == 0 || qsize == 0 {
            return 0;
        }
        let mut n = 0u32;
        let mut slot = self.avail_idx;
        let mut wrap = self.avail_wrap;
        while n < qsize as u32 && self.packed_slot_available(mem, slot, wrap) {
            n += 1;
            slot += 1;
            if slot == qsize {
                slot = 0;
                wrap = !wrap;
            }
        }
        n
    }

    /// Packed ring: consume the next available chain. Returns `(id, chain, slots_used)`.
    fn packed_consume_chain<M: GuestMem>(&mut self, mem: &M) -> Option<(u16, Vec<Desc>, u16)> {
        let qsize = self.qsize() as u16;
        if !self.ready || self.desc == 0 || qsize == 0 {
            return None;
        }
        let mut slot = self.avail_idx;
        let mut wrap = self.avail_wrap;
        if !self.packed_slot_available(mem, slot, wrap) {
            return None;
        }
        let mut out = Vec::new();
        let mut id = 0u16;
        let mut slots = 0u16;
        loop {
            if slots >= qsize {
                break;
            }
            let base = self.desc + slot as u64 * VRING_PACKED_DESC_SIZE;
            let mut b = [0u8; 16];
            if mem.read_bytes(base, &mut b).is_err() {
                break;
            }
            let addr = u64::from_le_bytes(b[0..8].try_into().unwrap());
            let len = u32::from_le_bytes(b[8..12].try_into().unwrap());
            let desc_id = u16::from_le_bytes(b[12..14].try_into().unwrap());
            let flags = u16::from_le_bytes(b[14..16].try_into().unwrap());
            if slots == 0 {
                id = desc_id;
            }
            let clean = flags & !(VRING_PACKED_DESC_F_AVAIL | VRING_PACKED_DESC_F_USED);
            if clean & VRING_DESC_F_INDIRECT != 0 {
                // Indirect table is an ordinary split descriptor table.
                if len % 16 == 0 && len / 16 > 0 {
                    let max = (len / 16) as u16;
                    let mut i = 0u16;
                    for _ in 0..max {
                        let Some(sd) = read_desc_at(mem, addr + i as u64 * DESC_SIZE) else { break };
                        let has_next = sd.flags & VRING_DESC_F_NEXT != 0;
                        out.push(Desc {
                            addr: sd.addr,
                            len: sd.len,
                            flags: sd.flags & !(VRING_DESC_F_INDIRECT | VRING_DESC_F_NEXT),
                            next: sd.next,
                        });
                        if !has_next {
                            break;
                        }
                        i = sd.next;
                    }
                }
                slots += 1;
                slot += 1;
                if slot == qsize {
                    slot = 0;
                    wrap = !wrap;
                }
                break;
            }
            let has_next = clean & VRING_DESC_F_NEXT != 0;
            out.push(Desc { addr, len, flags: clean, next: 0 });
            slots += 1;
            slot += 1;
            if slot == qsize {
                slot = 0;
                wrap = !wrap;
            }
            if !has_next {
                break;
            }
        }
        self.avail_idx = slot;
        self.avail_wrap = wrap;
        Some((id, out, slots))
    }

    /// Packed ring: complete a consumed chain occupying `slots` slots starting at
    /// `(head_slot, head_wrap)`. Marks each slot used with the used wrap counter, writes `len`
    /// into the head descriptor and advances the device's used cursor.
    fn add_used_packed_at<M: GuestMem>(
        &mut self,
        mem: &M,
        head_slot: u16,
        head_wrap: bool,
        slots: u16,
        len: u32,
    ) -> bool {
        let qsize = self.qsize() as u16;
        if qsize == 0 || self.desc == 0 {
            return false;
        }
        let slot = head_slot % qsize;
        // Only the HEAD descriptor of the chain becomes used (virtio 1.2 §2.7.5): the driver
        // advances its last_used_idx by the chain length (desc_state[id].num). The other
        // descriptors retain their available flags; marking them used too makes the driver see
        // stale "used" entries once its cursor walks into them.
        let off = self.desc + slot as u64 * VRING_PACKED_DESC_SIZE + 14;
        let Some(old) = read_u16(mem, off) else { return false };
        let mut flags = old & !(VRING_PACKED_DESC_F_AVAIL | VRING_PACKED_DESC_F_USED);
        // Used descriptor: AVAIL == USED == used wrap (wrap=1 sets both bits, wrap=0 clears both).
        if head_wrap {
            flags |= VRING_PACKED_DESC_F_AVAIL | VRING_PACKED_DESC_F_USED;
        }
        // Total written length goes into the head descriptor's len field.
        let _ = mem.write_bytes(
            self.desc + slot as u64 * VRING_PACKED_DESC_SIZE + 8,
            &len.to_le_bytes(),
        );
        if mem.write_bytes(off, &flags.to_le_bytes()).is_err() {
            return false;
        }
        let mut next = slot + 1;
        if next >= qsize {
            next = 0;
        }
        self.used_idx = next;
        self.used_wrap = if slot + 1 >= qsize { !head_wrap } else { head_wrap };
        let _ = slots;
        true
    }

    /// Packed ring: complete a chain identified by its descriptor `id` (async completion path).
    fn add_used_packed<M: GuestMem>(&mut self, mem: &M, id: u16, len: u32) -> bool {
        let pos = self.packed_meta.iter().position(|(mid, _, _, _)| *mid == id);
        let (slot, wrap, slots) = match pos {
            Some(p) => {
                let (_, s, w, n) = self.packed_meta.remove(p);
                (s, w, n)
            }
            None => (self.used_idx, self.used_wrap, 1),
        };
        self.add_used_packed_at(mem, slot, wrap, slots, len)
    }

    /// Packed ring drain: complete up to `limit` available chains.
    fn drain_packed<M, F>(&mut self, mem: &M, limit: usize, mut serve: F) -> Drained
    where
        M: GuestMem,
        F: FnMut(u16, &[Desc]) -> Option<u32>,
    {
        let mut serviced = 0u32;
        let mut any_used = false;
        let mut done = 0usize;
        while done < limit {
            let qsize = self.qsize() as u16;
            let (head_slot, head_wrap) = (self.avail_idx, self.avail_wrap);
            let Some((id, chain, slots)) = self.packed_consume_chain(mem) else { break };
            done += 1;
            match serve(id, &chain) {
                Some(len) => {
                    let _ = qsize;
                    if self.add_used_packed_at(mem, head_slot, head_wrap, slots, len) {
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

    /// Drain every newly-available descriptor chain, calling `serve(head, &chain)` for each and
    /// posting its used-ring entry with the length the closure returns. `serve` returns `Some(len)`
    /// to complete the chain, or `None` to leave it un-consumed and stop (no progress possible now).
    pub fn drain<M, F>(&mut self, mem: &M, mut serve: F) -> Drained
    where
        M: GuestMem,
        F: FnMut(u16, &[Desc]) -> Option<u32>,
    {
        if self.packed {
            return self.drain_packed(mem, usize::MAX, serve);
        }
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
        if self.packed {
            return self.drain_packed(mem, limit, serve);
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
        if self.packed {
            loop {
                let (head_slot, head_wrap) = (self.avail_idx, self.avail_wrap);
                let Some((id, chain, slots)) = self.packed_consume_chain(mem) else { break };
                self.packed_meta.push((id, head_slot, head_wrap, slots));
                out.push((id, chain));
            }
            return;
        }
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
        if self.packed {
            return self.add_used_packed(mem, head, len);
        }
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

#[cfg(test)]
mod packed_tests {
    use super::*;
    use crate::hv::GuestMem;
    use vm_memory::{Bytes, GuestAddress, GuestMemoryMmap};

    fn mem() -> GuestMemoryMmap {
        GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x10000)]).unwrap()
    }
    fn put_desc(m: &GuestMemoryMmap, base: u64, idx: u16, addr: u64, len: u32, id: u16, flags: u16) {
        let mut b = [0u8; 16];
        b[0..8].copy_from_slice(&addr.to_le_bytes());
        b[8..12].copy_from_slice(&len.to_le_bytes());
        b[12..14].copy_from_slice(&id.to_le_bytes());
        b[14..16].copy_from_slice(&flags.to_le_bytes());
        m.write_slice(&b, GuestAddress(base + idx as u64 * 16)).unwrap();
    }
    fn get_flags(m: &GuestMemoryMmap, base: u64, idx: u16) -> u16 {
        let mut b = [0u8; 2];
        m.read_slice(&mut b, GuestAddress(base + idx as u64 * 16 + 14)).unwrap();
        u16::from_le_bytes(b)
    }

    #[test]
    fn packed_single_chain_roundtrip_and_wrap() {
        let m = mem();
        let mut r = Ring::new();
        r.set_num(4);
        r.desc = 0x1000;
        r.set_packed();
        r.set_ready(true);
        // Driver makes slot 0 available (wrap=1): flags = AVAIL (0x80).
        put_desc(&m, 0x1000, 0, 0x2000, 8, 0, VRING_PACKED_DESC_F_AVAIL);
        assert_eq!(r.packed_avail_count(&m), 1);
        let mut served = 0;
        let d = r.drain(&m, |head, chain| {
            served = head;
            assert_eq!(chain.len(), 1);
            assert_eq!(chain[0].addr, 0x2000);
            Some(4)
        });
        assert_eq!(d.serviced, 1);
        assert_eq!(served, 0);
        let f = get_flags(&m, 0x1000, 0);
        assert_eq!(f & (VRING_PACKED_DESC_F_AVAIL | VRING_PACKED_DESC_F_USED),
                   VRING_PACKED_DESC_F_AVAIL | VRING_PACKED_DESC_F_USED);
        // Driver reuses slot 0 for wrap=1? No: after consuming slot 0 at wrap=1, slot 1..3 are still wrap=1.
        put_desc(&m, 0x1000, 1, 0x2100, 8, 1, VRING_PACKED_DESC_F_AVAIL);
        let d2 = r.drain(&m, |head, _| { assert_eq!(head, 1); Some(8) });
        assert_eq!(d2.serviced, 1);
        // Fill slots 2 and 3 with a 2-descriptor chain (NEXT).
        put_desc(&m, 0x1000, 2, 0x2200, 4, 2, VRING_PACKED_DESC_F_AVAIL | VRING_DESC_F_NEXT);
        put_desc(&m, 0x1000, 3, 0x2300, 4, 2, VRING_PACKED_DESC_F_AVAIL | VRING_DESC_F_WRITE);
        let d3 = r.drain(&m, |head, chain| {
            assert_eq!(head, 2);
            assert_eq!(chain.len(), 2);
            assert!(chain[1].write_only());
            Some(4)
        });
        assert_eq!(d3.serviced, 1);
        assert_eq!(r.avail_idx, 0);
        assert!(!r.avail_wrap, "wrap toggles after slot 3");
        // Wrap=0: driver flags have USED (0x8000) set and AVAIL cleared.
        put_desc(&m, 0x1000, 0, 0x2400, 8, 0, VRING_PACKED_DESC_F_USED);
        assert_eq!(r.packed_avail_count(&m), 1);
        let d4 = r.drain(&m, |head, _| { assert_eq!(head, 0); Some(1) });
        assert_eq!(d4.serviced, 1);
        let f = get_flags(&m, 0x1000, 0);
        assert_eq!(f & (VRING_PACKED_DESC_F_AVAIL | VRING_PACKED_DESC_F_USED), 0,
                   "wrap=0 used descriptor clears both bits");
    }

    #[test]
    fn packed_indirect_chain() {
        let m = mem();
        // Indirect table at 0x3000 with 2 split descriptors.
        let mut sd = [0u8; 16];
        sd[0..8].copy_from_slice(&0x4000u64.to_le_bytes());
        sd[8..12].copy_from_slice(&4u32.to_le_bytes());
        sd[12..14].copy_from_slice(&1u16.to_le_bytes());
        sd[14..16].copy_from_slice(&1u16.to_le_bytes());
        m.write_slice(&sd, GuestAddress(0x3000)).unwrap();
        sd = [0u8; 16];
        sd[0..8].copy_from_slice(&0x4100u64.to_le_bytes());
        sd[8..12].copy_from_slice(&4u32.to_le_bytes());
        sd[12..14].copy_from_slice(&2u16.to_le_bytes());
        m.write_slice(&sd, GuestAddress(0x3010)).unwrap();
        let mut r = Ring::new();
        r.set_num(4);
        r.desc = 0x1000;
        r.set_packed();
        r.set_ready(true);
        put_desc(&m, 0x1000, 0, 0x3000, 32, 0,
                 VRING_PACKED_DESC_F_AVAIL | VRING_DESC_F_INDIRECT);
        let d = r.drain(&m, |head, chain| {
            assert_eq!(head, 0);
            assert_eq!(chain.len(), 2);
            assert_eq!(chain[0].addr, 0x4000);
            assert_eq!(chain[1].addr, 0x4100);
            assert!(chain[1].write_only());
            Some(8)
        });
        assert_eq!(d.serviced, 1);
    }

    #[test]
    fn packed_async_collect_and_post_used() {
        let m = mem();
        let mut r = Ring::new();
        r.set_num(4);
        r.desc = 0x1000;
        r.set_packed();
        r.set_ready(true);
        put_desc(&m, 0x1000, 0, 0x2000, 8, 7, VRING_PACKED_DESC_F_AVAIL);
        let mut out = Vec::new();
        r.collect_avail(&m, &mut out);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].0, 7);
        assert!(r.post_used(&m, 7, 123));
        let mut lenb = [0u8; 4];
        m.read_slice(&mut lenb, GuestAddress(0x1000 + 8)).unwrap();
        assert_eq!(u32::from_le_bytes(lenb), 123);
        let f = get_flags(&m, 0x1000, 0);
        assert_eq!(f & (VRING_PACKED_DESC_F_AVAIL | VRING_PACKED_DESC_F_USED),
                   VRING_PACKED_DESC_F_AVAIL | VRING_PACKED_DESC_F_USED);
    }
}
