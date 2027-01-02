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
const VRING_PACKED_EVENT_F_WRAP_CTR: u16 = 15;
const VRING_PACKED_EVENT_FLAG_ENABLE: u16 = 0;
const VRING_PACKED_EVENT_FLAG_DISABLE: u16 = 1;
const VRING_PACKED_EVENT_FLAG_DESC: u16 = 2;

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
    pub(crate) next_avail: u16,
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
    /// QEMU `vq->signalled_used`: the used index at the last completion notification. The
    /// VIRTIO_F_EVENT_IDX check compares the current used index against THIS value (QEMU
    /// virtio_split_should_notify / vring_packed_need_event), not against the pre-pass index.
    pub signalled_used: u16,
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
            signalled_used: 0,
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
            signalled_used: self.signalled_used,
        }
    }
}

impl Ring {
    pub fn new() -> Self {
        Self::default()
    }

    /// Queue size in descriptors, clamped to QUEUE_MAX.
    #[inline]
    pub(crate) fn qsize(&self) -> u16 {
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
        if self.packed {
            (self.avail_idx, self.used_idx)
        } else {
            (self.next_avail, self.next_used)
        }
    }

    /// Packed ring: the ring's four cursors (avail slot/wrap, used slot/wrap). Used by transports
    /// that keep their own queue struct (the dedicated virtio-pci-blk transport) and by snapshot
    /// code, which serializes them.
    pub fn packed_cursors(&self) -> (u16, bool, u16, bool) {
        (self.avail_idx, self.avail_wrap, self.used_idx, self.used_wrap)
    }

    /// Restore cursors saved by [`Ring::packed_cursors`].
    pub fn set_packed_cursors(&mut self, avail_idx: u16, avail_wrap: bool, used_idx: u16, used_wrap: bool) {
        self.avail_idx = avail_idx;
        self.avail_wrap = avail_wrap;
        self.used_idx = used_idx;
        self.used_wrap = used_wrap;
    }

    pub fn is_packed(&self) -> bool {
        self.packed
    }

    /// Packed ring: expose a chain's descriptor id + slot count so a dedicated transport (which
    /// keeps its own queue struct instead of embedding `Ring`) can complete it later. Decomposes the
    /// chain into its flattened descriptors without posting a used entry.
    pub fn collect_packed_async<M: GuestMem>(&mut self, mem: &M, out: &mut Vec<(u16, Vec<Desc>)>) {
        debug_assert!(self.packed);
        loop {
            let (head_slot, head_wrap) = (self.avail_idx, self.avail_wrap);
            let Some((id, chain, slots)) = self.packed_consume_chain(mem) else { break };
            self.packed_meta.push((id, head_slot, head_wrap, slots));
            out.push((id, chain));
        }
    }

    /// Packed ring: post one used entry for `id` (the id returned by `collect_packed_async` /
    /// `collect_avail`) and advance the device cursor by that chain's slot count.
    pub fn post_used_packed<M: GuestMem>(&mut self, mem: &M, id: u16, len: u32) -> bool {
        debug_assert!(self.packed);
        self.add_used_packed(mem, id, len)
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
            self.signalled_used = 0;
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

    /// True when the guest has published avail entries the device has not consumed yet. Used by
    /// the snapshot/migration quiesce path to drain the ring before parking.
    pub fn has_pending<M: GuestMem>(&self, mem: &M) -> bool {
        if self.packed {
            return self.packed_avail_count(mem) > 0;
        }
        self.pending(mem).map(|n| n > 0).unwrap_or(false)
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
        self.walk_chain_into(mem, head, &mut out);
        out
    }

    /// walk_chain writing into an existing Vec (caller clears it first): the hot path
    /// (collect_avail_reuse / drain_limited) reuses the chain buffers so per-request walking
    /// does no heap allocation.
    fn walk_chain_into<M: GuestMem>(&self, mem: &M, head: u16, out: &mut Vec<Desc>) {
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

    /// Packed ring: consume the next available chain into `out` (cleared first, capacity reused).
    /// Returns `(id, slots_used)` or `None` when no chain is available.
    fn packed_consume_chain_into<M: GuestMem>(&mut self, mem: &M, out: &mut Vec<Desc>) -> Option<(u16, u16)> {
        out.clear();
        let qsize = self.qsize() as u16;
        if !self.ready || self.desc == 0 || qsize == 0 {
            return None;
        }
        let mut slot = self.avail_idx;
        let mut wrap = self.avail_wrap;
        if !self.packed_slot_available(mem, slot, wrap) {
            return None;
        }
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
                // Packed indirect table (virtio 1.2 §2.8.19): an array of `len / 16` packed
                // descriptors (addr, len, id, flags), in order, with no NEXT chain (the ids are
                // unused and flags carry only WRITE). NOT a split descriptor table.
                if len % VRING_PACKED_DESC_SIZE as u32 == 0 && len > 0 {
                    let max = len / VRING_PACKED_DESC_SIZE as u32;
                    for i in 0..max {
                        let base = addr + i as u64 * VRING_PACKED_DESC_SIZE;
                        let mut b = [0u8; 16];
                        if mem.read_bytes(base, &mut b).is_err() {
                            break;
                        }
                        let addr = u64::from_le_bytes(b[0..8].try_into().unwrap());
                        let len = u32::from_le_bytes(b[8..12].try_into().unwrap());
                        let flags = u16::from_le_bytes(b[14..16].try_into().unwrap());
                        out.push(Desc {
                            addr,
                            len,
                            flags: flags & !(VRING_PACKED_DESC_F_AVAIL | VRING_PACKED_DESC_F_USED),
                            next: 0,
                        });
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
        Some((id, slots))
    }

    /// Packed ring: consume the next available chain. Returns `(id, chain, slots_used)`.
    fn packed_consume_chain<M: GuestMem>(&mut self, mem: &M) -> Option<(u16, Vec<Desc>, u16)> {
        let mut out = Vec::new();
        let (id, slots) = self.packed_consume_chain_into(mem, &mut out)?;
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
        // Advance the device's used cursor by the whole chain length (virtio 1.2 §2.8.12):
        // the driver advances last_used_idx by desc_state[id].num descriptors. Crossing the
        // ring end toggles the device wrap counter.
        let mut next = slot + slots.max(1);
        let mut wrap = head_wrap;
        while next >= qsize {
            next -= qsize;
            wrap = !wrap;
        }
        self.used_idx = next;
        self.used_wrap = wrap;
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
        let mut chain_buf: Vec<Desc> = Vec::new();
        while done < limit {
            let qsize = self.qsize() as u16;
            let (head_slot, head_wrap) = (self.avail_idx, self.avail_wrap);
            // Single direct-descriptor fast path (same shape as the split fast path): avoid the
            // per-chain Vec allocation for the common one-buffer chain (net/rng/serial).
            if self.packed_slot_available(mem, head_slot, head_wrap) {
                let base = self.desc + head_slot as u64 * VRING_PACKED_DESC_SIZE;
                let mut b = [0u8; 16];
                if mem.read_bytes(base, &mut b).is_ok() {
                    let addr = u64::from_le_bytes(b[0..8].try_into().unwrap());
                    let len = u32::from_le_bytes(b[8..12].try_into().unwrap());
                    let id = u16::from_le_bytes(b[12..14].try_into().unwrap());
                    let raw_flags = u16::from_le_bytes(b[14..16].try_into().unwrap());
                    let flags = raw_flags & !(VRING_PACKED_DESC_F_AVAIL | VRING_PACKED_DESC_F_USED);
                    if flags & (VRING_DESC_F_NEXT | VRING_DESC_F_INDIRECT) == 0 {
                        let d = Desc { addr, len, flags, next: 0 };
                        let mut next = head_slot + 1;
                        let mut wrap = head_wrap;
                        if next >= qsize { next = 0; wrap = !wrap; }
                        self.avail_idx = next;
                        self.avail_wrap = wrap;
                        done += 1;
                        match serve(id, &[d]) {
                            Some(len) => {
                                if self.add_used_packed_at(mem, head_slot, head_wrap, 1, len) {
                                    serviced += 1;
                                    any_used = true;
                                } else {
                                    break;
                                }
                            }
                            None => break,
                        }
                        continue;
                    }
                }
            }
            let Some((id, slots)) = self.packed_consume_chain_into(mem, &mut chain_buf) else { break };
            done += 1;
            match serve(id, &chain_buf) {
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
        // Reuse self.batch (keeps the inner Vec capacities across calls; the old code allocated a
        // fresh Vec + one Vec per chain on every call — on the net TX path that is a heap
        // alloc/free per kick).
        let mut used_slots = 0usize;
        let mut scratch: Vec<(u16, Vec<Desc>)> = core::mem::take(&mut self.batch);
        for _ in 0..take {
            let Some(head) = self.avail_head(mem, self.next_avail) else { break };
            self.next_avail = self.next_avail.wrapping_add(1);
            if used_slots < scratch.len() {
                let (h, v) = &mut scratch[used_slots];
                *h = head;
                v.clear();
                self.walk_chain_into(mem, head, v);
            } else {
                let mut v = Vec::with_capacity(4);
                self.walk_chain_into(mem, head, &mut v);
                scratch.push((head, v));
            }
            used_slots += 1;
        }
        let mut batch = scratch;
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
        batch.truncate(used_slots);
        self.batch = core::mem::take(&mut batch);
        Drained { serviced, any_used }
    }

    /// True if the guest has posted avail entries not yet consumed by the device.
    pub fn has_avail<M: GuestMem>(&mut self, mem: &M) -> bool {
        self.pending(mem).map(|n| n != 0).unwrap_or(false)
    }

    /// Collect every currently-available chain into `out` (head + descriptors), advancing the
    /// avail cursor — but WITHOUT posting used entries. Used for asynchronous I/O.
    /// Like `collect_avail` but fills `out` (whose length is reset first) while reusing the
    /// existing inner `Vec<Desc>` capacity of each slot (avoids per-request chain allocations on
    /// the hot path). The inner vectors keep their capacity across calls.
    pub fn collect_avail_reuse<M: GuestMem>(&mut self, mem: &M, out: &mut Vec<(u16, Vec<Desc>)>) {
        let mut n = 0usize;
        if self.packed {
            loop {
                let (head_slot, head_wrap) = (self.avail_idx, self.avail_wrap);
                let Some((id, chain, slots)) = self.packed_consume_chain(mem) else { break };
                self.packed_meta.push((id, head_slot, head_wrap, slots));
                if n < out.len() {
                    out[n].0 = id;
                    out[n].1.clear();
                    out[n].1.extend_from_slice(&chain);
                } else {
                    out.push((id, chain));
                }
                n += 1;
            }
            out.truncate(n);
            return;
        }
        let Some(pending) = self.pending(mem) else { out.clear(); return };
        for _ in 0..pending {
            let Some(head) = self.avail_head(mem, self.next_avail) else { break };
            self.next_avail = self.next_avail.wrapping_add(1);
            if n < out.len() {
                out[n].0 = head;
                out[n].1.clear();
                self.walk_chain_into(mem, head, &mut out[n].1);
            } else {
                let mut v = Vec::with_capacity(4);
                self.walk_chain_into(mem, head, &mut v);
                out.push((head, v));
            }
            n += 1;
        }
        out.truncate(n);
    }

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
        if !self.ready || self.avail == 0 {
            return true;
        }
        if self.packed {
            return self.packed_should_notify(mem, prev_used, cur_used);
        }
        let qsize = self.qsize() as u64;
        let off = self.avail + AVAIL_RING_HEADER_SIZE + qsize * AVAIL_ELEMENT_SIZE;
        let Some(event) = read_u16(mem, off) else { return true };
        cur_used.wrapping_sub(event).wrapping_sub(1) < cur_used.wrapping_sub(prev_used)
    }

    /// QEMU `virtio_should_notify` (split rings, no EVENT_IDX): the driver clears/sets
    /// `VRING_AVAIL_F_NO_INTERRUPT` (bit 0 of avail.flags) to suppress interrupts. With
    /// EVENT_IDX negotiated the `used_event` field replaces the flag (virtio 1.2 §2.6.4.2).
    pub fn split_interrupts_suppressed<M: GuestMem>(&self, mem: &M) -> bool {
        if !self.ready || self.avail == 0 || self.packed {
            return false;
        }
        read_u16(mem, self.avail).map(|f| f & 1 != 0).unwrap_or(false)
    }

    /// QEMU `virtio_notify` -> `virtio_should_notify` for the current used index:
    ///  * `signalled_used` is the used index at the previous notification (QEMU vq->signalled_used);
    ///  * with EVENT_IDX (`event_idx = true`): `vring_need_event(used_event, cur, signalled_used)`
    ///    for split rings, the driver-event suppression for packed rings;
    ///  * without EVENT_IDX: split rings honour `VRING_AVAIL_F_NO_INTERRUPT` (packed rings: the
    ///    event suppression flags are still honoured via `packed_should_notify`).
    /// Updates `signalled_used` to `cur` whenever the check runs (QEMU does this unconditionally
    /// inside virtio_split_should_notify). Every device's completion path should call this one
    /// helper so interrupt gating is identical across transports and devices.
    pub fn notify_used_event<M: GuestMem>(&mut self, mem: &M, event_idx: bool) -> bool {
        let cur = self.indices().1;
        let old = self.signalled_used;
        self.signalled_used = cur;
        if !self.ready || self.avail == 0 {
            return true;
        }
        if self.packed {
            return self.packed_should_notify(mem, old, cur);
        }
        if !event_idx {
            return !self.split_interrupts_suppressed(mem);
        }
        let qsize = self.qsize() as u64;
        let off = self.avail + AVAIL_RING_HEADER_SIZE + qsize * AVAIL_ELEMENT_SIZE;
        let Some(event) = read_u16(mem, off) else { return true };
        cur.wrapping_sub(event).wrapping_sub(1) < cur.wrapping_sub(old)
    }

    /// Packed driver-event suppression (virtio 1.2 §2.8.10/§2.8.14): the Driver Event Suppression
    /// structure lives in the Driver Area (`self.avail`). flags 0 = interrupt on every used buffer,
    /// 1 = interrupt disabled, 2 = interrupt when the used position passes `off_wrap` (requires
    /// VIRTIO_F_EVENT_IDX). `prev_used`/`cur_used` are the device's used slot positions before and
    /// after the batch. The wrap comparison mirrors qemu's `vring_packed_need_event`.
    fn packed_should_notify<M: GuestMem>(&self, mem: &M, prev_used: u16, cur_used: u16) -> bool {
        let off_wrap = read_u16(mem, self.avail).unwrap_or(VRING_PACKED_EVENT_FLAG_ENABLE);
        let flags = read_u16(mem, self.avail + 2).unwrap_or(VRING_PACKED_EVENT_FLAG_ENABLE) & 0x3;
        match flags {
            VRING_PACKED_EVENT_FLAG_ENABLE => true,
            VRING_PACKED_EVENT_FLAG_DISABLE => false,
            VRING_PACKED_EVENT_FLAG_DESC => {
                let qsize = self.qsize();
                if qsize == 0 || prev_used == cur_used {
                    return false;
                }
                let mut event = off_wrap & !(1u16 << VRING_PACKED_EVENT_F_WRAP_CTR);
                let event_wrap = off_wrap & (1u16 << VRING_PACKED_EVENT_F_WRAP_CTR) != 0;
                if event_wrap != self.used_wrap {
                    event = event.wrapping_sub(qsize);
                }
                cur_used.wrapping_sub(event).wrapping_sub(1) < cur_used.wrapping_sub(prev_used)
            }
            _ => true,
        }
    }

    /// Device side of VIRTIO_F_EVENT_IDX (virtio 1.2 §2.6.4.2): publish `avail_event` at
    /// `used + 4 + 8*qsize` with the next avail index the driver should notify us for. Without this
    /// the Linux driver stops kicking the queue after its first notification (observed TX timeout).
    pub fn publish_avail_event<M: GuestMem>(&self, mem: &M) {
        if !self.ready || self.used == 0 {
            return;
        }
        if self.packed {
            // Packed Device Event Suppression structure lives in the Device Area (`self.used`):
            // off_wrap = next available slot | driver-wrap<<15, flags = DESC (kick when the next
            // buffer at/after this position is made available). Write off_wrap before flags.
            let off_wrap = self.avail_idx
                | ((self.avail_wrap as u16) << VRING_PACKED_EVENT_F_WRAP_CTR);
            let _ = mem.write_bytes(self.used, &off_wrap.to_le_bytes());
            let flags = VRING_PACKED_EVENT_FLAG_DESC;
            let _ = mem.write_bytes(self.used + 2, &flags.to_le_bytes());
            return;
        }
        let qsize = self.qsize() as u64;
        let avail_ev = self.used + USED_RING_HEADER_SIZE + qsize * USED_ELEMENT_SIZE;
        // QEMU vring_set_avail_event(vq, vring_avail_idx(vq)): publish the DRIVER's current
        // avail.idx (read from the ring), NOT the device's consumed cursor. When a pass consumes
        // only part of the posted buffers (e.g. virtio-snd completes one period per pass), the
        // driver's vring_need_event(avail_event, new, old) would be false for every subsequent
        // kick if avail_event lagged behind the driver's idx (snd SNDFAIR stalled to 59s).
        let ev = read_u16(mem, self.avail + 2).unwrap_or(self.next_avail);
        let _ = mem.write_bytes(avail_ev, &ev.to_le_bytes());
    }

    /// Append one element to the used ring and publish the new `used.idx`.
    pub(crate) fn add_used<M: GuestMem>(&mut self, mem: &M, head: u16, len: u32) -> bool {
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
pub(crate) fn read_u16<M: GuestMem>(mem: &M, gpa: u64) -> Option<u16> {
    let mut b = [0u8; 2];
    mem.read_bytes(gpa, &mut b).ok()?;
    Some(u16::from_le_bytes(b))
}

/// Read one 16-byte split descriptor at absolute GPA `addr`, or `None` if unreadable.
pub(crate) fn read_desc_at<M: GuestMem>(mem: &M, addr: u64) -> Option<Desc> {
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
        // Indirect table at 0x3000: TWO packed descriptors (virtio 1.2 §2.8.19): addr/len/id/flags.
        // The second descriptor is device-writable; no NEXT flag is used in a packed indirect table.
        let mut sd = [0u8; 16];
        sd[0..8].copy_from_slice(&0x4000u64.to_le_bytes());
        sd[8..12].copy_from_slice(&4u32.to_le_bytes());
        sd[12..14].copy_from_slice(&0u16.to_le_bytes());
        sd[14..16].copy_from_slice(&0u16.to_le_bytes());
        m.write_slice(&sd, GuestAddress(0x3000)).unwrap();
        sd = [0u8; 16];
        sd[0..8].copy_from_slice(&0x4100u64.to_le_bytes());
        sd[8..12].copy_from_slice(&4u32.to_le_bytes());
        sd[12..14].copy_from_slice(&0u16.to_le_bytes());
        sd[14..16].copy_from_slice(&VRING_DESC_F_WRITE.to_le_bytes());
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
    fn packed_used_cursor_advances_by_chain_length_across_wrap() {
        let m = mem();
        let mut r = Ring::new();
        r.set_num(4);
        r.desc = 0x1000;
        r.set_packed();
        r.set_ready(true);
        // A 3-descriptor chain at slots 0,1,2; the used cursor must jump to slot 3 afterwards.
        put_desc(&m, 0x1000, 0, 0x2000, 4, 5, VRING_PACKED_DESC_F_AVAIL | VRING_DESC_F_NEXT);
        put_desc(&m, 0x1000, 1, 0x2100, 4, 5, VRING_PACKED_DESC_F_AVAIL | VRING_DESC_F_NEXT);
        put_desc(&m, 0x1000, 2, 0x2200, 4, 5, VRING_PACKED_DESC_F_AVAIL | VRING_DESC_F_WRITE);
        let d = r.drain(&m, |_h, c| { assert_eq!(c.len(), 3); Some(4) });
        assert_eq!(d.serviced, 1);
        assert_eq!((r.used_idx, r.used_wrap), (3, true), "used cursor advances by slots");
        // Complete a 2-descriptor chain at slots 3,0 (crossing the ring end): wrap flips to 0.
        put_desc(&m, 0x1000, 3, 0x2300, 4, 6, VRING_PACKED_DESC_F_AVAIL | VRING_DESC_F_NEXT);
        put_desc(&m, 0x1000, 0, 0x2400, 4, 6, VRING_PACKED_DESC_F_AVAIL | VRING_DESC_F_WRITE);
        let d = r.drain(&m, |h, c| { assert_eq!(h, 6); assert_eq!(c.len(), 2); Some(4) });
        assert_eq!(d.serviced, 1);
        assert_eq!((r.used_idx, r.used_wrap), (1, false), "crossing end wraps to slot 1, wrap=0");
        assert_eq!(r.indices(), (1, 1), "packed indices() report slot positions");
    }

    #[test]
    fn packed_event_idx_flags_and_off_wrap() {
        let m = mem();
        let mut r = Ring::new();
        r.set_num(4);
        r.desc = 0x1000;
        r.avail = 0x5000; // Driver Event Suppression (off_wrap u16, flags u16)
        r.used = 0x6000;  // Device Event Suppression
        r.set_packed();
        r.set_ready(true);
        // ENABLE (0): notify on every used transition.
        m.write_slice(&0u16.to_le_bytes(), GuestAddress(0x5002)).unwrap();
        assert!(r.should_notify_event_idx(&m, 0, 1));
        // DISABLE (1): suppress everything.
        m.write_slice(&1u16.to_le_bytes(), GuestAddress(0x5002)).unwrap();
        assert!(!r.should_notify_event_idx(&m, 0, 1));
        // DESC (2): off_wrap = slot 0, wrap 1 (matches used_wrap=true). Notify only when used
        // passes the event descriptor ((cur - event - 1) < (cur - prev)).
        m.write_slice(&(0u16 | (1u16 << 15)).to_le_bytes(), GuestAddress(0x5000)).unwrap();
        m.write_slice(&2u16.to_le_bytes(), GuestAddress(0x5002)).unwrap();
        assert!(r.should_notify_event_idx(&m, 0, 1), "used 0->1 passes event 0");
        assert!(!r.should_notify_event_idx(&m, 0, 0), "no used advance => no interrupt");
        // event at slot 1: used 0->1 does NOT pass it yet, 0->2 does.
        m.write_slice(&(1u16 | (1u16 << 15)).to_le_bytes(), GuestAddress(0x5000)).unwrap();
        assert!(!r.should_notify_event_idx(&m, 0, 1));
        assert!(r.should_notify_event_idx(&m, 0, 2));
        // Wrap mismatch: event slot 3 with wrap 0 while device used_wrap is 1 refers to the NEXT
        // lap; qemu subtracts qsize (3-4=-1), so it must NOT fire during the wrap-1 lap...
        m.write_slice(&3u16.to_le_bytes(), GuestAddress(0x5000)).unwrap();
        assert!(!r.should_notify_event_idx(&m, 0, 1));
        // ...but once the device wraps to a new lap (used_wrap=false) the wrap matches and it fires
        // when used passes slot 3 (new - event - 1 < new - old), i.e. the transition that uses the
        // event descriptor itself.
        r.used_wrap = false;
        assert!(r.should_notify_event_idx(&m, 3, 4));
        assert!(!r.should_notify_event_idx(&m, 2, 3));
        r.used_wrap = true;
        // publish_avail_event writes the packed Device Event Suppression area (used area).
        r.avail_idx = 2;
        r.avail_wrap = false;
        r.publish_avail_event(&m);
        let mut b = [0u8; 4];
        m.read_slice(&mut b, GuestAddress(0x6000)).unwrap();
        assert_eq!(u16::from_le_bytes([b[0], b[1]]), 2, "off_wrap slot");
        assert_eq!(u16::from_le_bytes([b[2], b[3]]), 2, "flags=DESC");
        // off_wrap bit15 encodes the driver wrap counter.
        r.avail_idx = 1;
        r.avail_wrap = true;
        r.publish_avail_event(&m);
        m.read_slice(&mut b, GuestAddress(0x6000)).unwrap();
        assert_eq!(u16::from_le_bytes([b[0], b[1]]), 1 | (1 << 15));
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
