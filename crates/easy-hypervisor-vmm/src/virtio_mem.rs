//! virtio-mem (device id 24): pluggable memory region.
//!
//! Config space: `struct virtio_mem_config { u64 block_size; u16 node_id; u8 padding[6]; u64 addr;
//! u64 region_size; u64 usable_region_size; u64 plugged_size; u64 requested_size; }` (packed, 56
//! bytes). Features: VIRTIO_F_VERSION_1 (word 1 bit 0). Queue 0 carries requests:
//! `struct virtio_mem_req { u16 type; u16 padding[3]; u64 addr; u16 nb_blocks; u16 padding[3]; }`
//! (24 bytes) and responses `struct virtio_mem_resp { u16 type; u16 padding[3]; u16 state; }`
//! (24 bytes; we zero-pad). Types: PLUG(0)/UNPLUG(1)/UNPLUG_ALL(2)/STATE(3).
//!
//! The host plugs/unplugs memory blocks by mapping/unmapping sub-ranges of the pre-allocated region
//! in KVM (done by the machine via `plug_callback`); the device only tracks the plugged set and
//! answers requests. `requested_size` is the maximum the guest may plug; the guest can only plug
//! what the host has requested, and the host drives growth via `request_size`.

use crate::hv::GuestMem;
use crate::virtio_core::VirtioDevice;
use crate::virtio_ring::Ring;

const REQ_PLUG: u16 = 0;
const REQ_UNPLUG: u16 = 1;
const REQ_UNPLUG_ALL: u16 = 2;
const REQ_STATE: u16 = 3;

const RESP_ACK: u16 = 0;
const RESP_NACK: u16 = 1;
const RESP_ERROR: u16 = 3;

const STATE_UNPLUGGED: u16 = 0;
const STATE_PLUGGED: u16 = 1;
const STATE_MIXED: u16 = 2;

/// Callback invoked when the guest plugs/unplugs a byte range (host address, len, plug).
pub type PlugCb = Box<dyn FnMut(u64, u64, bool) + Send>;

pub struct VirtioMemCore {
    queues: Vec<Ring>,
    pub block_size: u64,
    pub addr: u64,
    pub region_size: u64,
    pub usable_region_size: u64,
    pub plugged_size: u64,
    pub requested_size: u64,
    /// Plugged block bitmap (one bit per block_size).
    plugged: Vec<bool>,
    cb: Option<PlugCb>,
    /// Optional host base address of the pluggable region (host addr = ram_host + region offset).
    ram_host: usize,
    /// Set by `request_size`; the transport bumps its config generation and raises a config IRQ,
    /// then clears this via `take_config_irq`.
    config_irq: bool,
}

impl VirtioMemCore {
    pub fn new(
        addr: u64,
        region_size: u64,
        block_size: u64,
        requested_size: u64,
        ram_host: usize,
    ) -> Self {
        let nblocks = (region_size / block_size.max(1)) as usize;
        VirtioMemCore {
            queues: vec![Ring::new()],
            block_size,
            addr,
            region_size,
            usable_region_size: region_size,
            plugged_size: 0,
            requested_size: requested_size.min(region_size),
            plugged: vec![false; nblocks],
            cb: None,
            ram_host,
            config_irq: false,
        }
    }

    pub fn set_callback(&mut self, cb: PlugCb) {
        self.cb = Some(cb);
    }

    /// Host-side: ask the guest to grow/shrink to `size` (clamped to `region_size`). The transport
    /// bumps config generation and raises a config-change interrupt on the next loop; the Linux
    /// `virtio_mem` driver then reads `requested_size` and plugs/unplugs blocks via queue 0.
    pub fn request_size(&mut self, size: u64) {
        self.requested_size = size.min(self.region_size);
        self.config_irq = true;
    }

    /// Current host-requested size in bytes.
    pub fn requested(&self) -> u64 {
        self.requested_size
    }

    /// Consume a pending config-change interrupt.
    pub fn take_config_irq(&mut self) -> bool {
        std::mem::take(&mut self.config_irq)
    }

    fn blocks_in(&self, addr: u64, nb: u64) -> Option<(usize, usize)> {
        let start = addr.checked_sub(self.addr)?;
        if start % self.block_size != 0 {
            return None;
        }
        let first = (start / self.block_size) as usize;
        let count = nb as usize;
        if count == 0 || first + count > self.plugged.len() {
            return None;
        }
        Some((first, first + count))
    }

    fn set_plugged(&mut self, first: usize, last: usize, plug: bool) -> bool {
        let mut changed = false;
        for i in first..last {
            if self.plugged[i] != plug {
                self.plugged[i] = plug;
                changed = true;
            }
        }
        if changed {
            let n = self.plugged.iter().filter(|&&b| b).count() as u64;
            self.plugged_size = n * self.block_size;
            // madvise the corresponding host range: unplugged memory is discarded and inaccessible
            // to the guest (MADV_DONTNEED), plugged memory is faulted in on first guest touch.
            // `rel` is the offset inside the pluggable region; `off` is the guest-physical address.
            let rel = first as u64 * self.block_size;
            let off = self.addr + rel;
            let len = (last - first) as u64 * self.block_size;
            // Pre-fault the block backing pages before the KVM slot is mapped (so a guest access
            // never races the first anonymous page fault with KVM's fault-in), and discard them
            // after the slot is unmapped. Touching zero pages here is cheap relative to guest use.
            if self.ram_host != 0 {
                // SAFETY: ram_host is the host mapping base of the pluggable region (offset 0);
                // rel/len are bounds-checked against plugged.len() by blocks_in.
                let p = (self.ram_host as u64 + rel) as *mut libc::c_void;
                if plug {
                    for pg in 0..(len / 4096) {
                        // SAFETY: writable anonymous mapping inside the region.
                        unsafe { *(p as *mut u8).add((pg * 4096) as usize) = 0 };
                    }
                } else {
                    // SAFETY: MADV_DONTNEED on our own anonymous mapping drops the backing pages.
                    unsafe { libc::madvise(p, len as usize, libc::MADV_DONTNEED) };
                }
            }
            if let Some(cb) = self.cb.as_mut() {
                cb(off, len, plug);
            }
        }
        changed
    }

    fn state_of(&self, first: usize, last: usize) -> u16 {
        let mut any_plugged = false;
        let mut any_unplugged = false;
        for i in first..last {
            if self.plugged[i] {
                any_plugged = true;
            } else {
                any_unplugged = true;
            }
        }
        match (any_plugged, any_unplugged) {
            (false, true) => STATE_UNPLUGGED,
            (true, false) => STATE_PLUGGED,
            _ => STATE_MIXED,
        }
    }

    fn handle_req(&mut self, req: &[u8]) -> [u8; 24] {
        let mut resp = [0u8; 24];
        if req.len() < 24 {
            resp[0..2].copy_from_slice(&RESP_ERROR.to_le_bytes());
            return resp;
        }
        let typ = u16::from_le_bytes([req[0], req[1]]);
        let addr = u64::from_le_bytes(req[8..16].try_into().unwrap());
        let nb = u16::from_le_bytes([req[16], req[17]]) as u64;
        let (rt, state) = match typ {
            REQ_PLUG => {
                if let Some((f, l)) = self.blocks_in(addr, nb) {
                    let want_end = addr - self.addr + nb * self.block_size;
                    if want_end <= self.requested_size {
                        self.set_plugged(f, l, true);
                        (RESP_ACK, 0)
                    } else {
                        (RESP_NACK, 0)
                    }
                } else {
                    (RESP_ERROR, 0)
                }
            }
            REQ_UNPLUG => {
                if let Some((f, l)) = self.blocks_in(addr, nb) {
                    self.set_plugged(f, l, false);
                    (RESP_ACK, 0)
                } else {
                    (RESP_ERROR, 0)
                }
            }
            REQ_UNPLUG_ALL => {
                self.set_plugged(0, self.plugged.len(), false);
                (RESP_ACK, 0)
            }
            REQ_STATE => match self.blocks_in(addr, nb) {
                Some((f, l)) => (RESP_ACK, self.state_of(f, l)),
                None => (RESP_ERROR, 0),
            },
            _ => (RESP_ERROR, 0),
        };
        resp[0..2].copy_from_slice(&rt.to_le_bytes());
        resp[8..10].copy_from_slice(&state.to_le_bytes());
        resp
    }
}

impl VirtioDevice for VirtioMemCore {
    fn device_id(&self) -> u32 {
        24
    }
    fn features_word(&self, sel: u32) -> u32 {
        if sel == 1 { 1 } else { 0 }
    }
    fn config_bytes(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.block_size.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // node_id
        out.extend_from_slice(&[0u8; 6]);
        out.extend_from_slice(&self.addr.to_le_bytes());
        out.extend_from_slice(&self.region_size.to_le_bytes());
        out.extend_from_slice(&self.usable_region_size.to_le_bytes());
        out.extend_from_slice(&self.plugged_size.to_le_bytes());
        out.extend_from_slice(&self.requested_size.to_le_bytes());
    }
    fn queues(&self) -> &[Ring] {
        &self.queues
    }
    fn queues_mut(&mut self) -> &mut [Ring] {
        &mut self.queues
    }
    fn notify<M: GuestMem>(&mut self, qidx: usize, mem: &M) -> bool {
        if qidx != 0 {
            return false;
        }
        let mut ring = std::mem::take(&mut self.queues[0]);
        let mut any = false;
        let _ = ring.drain(mem, |_head, chain| {
            let mut req = Vec::new();
            let mut resp_desc: Option<(u64, u32)> = None;
            for d in chain.iter() {
                if d.flags & 2 == 0 {
                    let mut b = vec![0u8; d.len as usize];
                    if mem.read_bytes(d.addr, &mut b).is_ok() {
                        req.extend_from_slice(&b);
                    }
                } else if resp_desc.is_none() {
                    resp_desc = Some((d.addr, d.len));
                }
            }
            let resp = self.handle_req(&req);
            if let Some((addr, len)) = resp_desc {
                let n = (len as usize).min(resp.len());
                let _ = mem.write_bytes(addr, &resp[..n]);
                any = true;
                return Some(n as u32);
            }
            any = true;
            Some(0)
        });
        self.queues[0] = ring;
        any
    }
    fn supports_packed(&self) -> bool {
        true
    }
    fn kind(&self) -> Option<&'static str> {
        Some("virtio-mem")
    }
    fn snapshot_state(&self) -> Option<Vec<u8>> {
        let mut w = crate::snapshot::W::new();
        w.u64(self.requested_size);
        w.u64(self.plugged_size);
        w.u64(self.region_size);
        w.u64(self.block_size);
        w.u64(self.addr);
        w.u64(self.usable_region_size);
        w.bool(self.config_irq);
        w.u32(self.plugged.len() as u32);
        for &b in &self.plugged {
            w.bool(b);
        }
        Some(w.finished())
    }
    fn restore_state(&mut self, b: &[u8]) -> bool {
        let mut r = crate::snapshot::R::new(b);
        let (Some(req), Some(pl), Some(reg), Some(blk), Some(addr), Some(use_reg), Some(ci)) =
            (r.u64(), r.u64(), r.u64(), r.u64(), r.u64(), r.u64(), r.bool())
        else {
            return false;
        };
        let Some(n) = r.u32() else { return false; };
        if n as usize != self.plugged.len() {
            return false;
        }
        let mut plugged = Vec::with_capacity(n as usize);
        for _ in 0..n {
            let Some(x) = r.bool() else { return false; };
            plugged.push(x);
        }
        // Only adopt the state into a core with the same region geometry; plugging state is
        // host-side config, not something the guest can shrink or move.
        if reg != self.region_size || blk != self.block_size || addr != self.addr {
            return false;
        }
        self.requested_size = req;
        self.plugged_size = pl;
        self.usable_region_size = use_reg;
        self.plugged = plugged;
        self.config_irq = ci;
        true
    }
    fn needs_host_poll(&self) -> bool {
        // The run loop must call `poll` so the transport can notice `take_config_irq` after a
        // host-side `request_size`.
        true
    }
    fn take_config_irq(&mut self) -> bool {
        VirtioMemCore::take_config_irq(self)
    }
    fn request_mem_size(&mut self, size: u64) {
        self.request_size(size);
    }
    fn mem_status(&self) -> Option<(u64, u64, u64, u64)> {
        Some((self.region_size, self.block_size, self.plugged_size, self.requested_size))
    }
    fn reset(&mut self) {
        for q in self.queues.iter_mut() {
            *q = Ring::new();
        }
    }
}



#[cfg(test)]
mod tests {
    use super::*;
    use crate::pci::PciDeviceInfo;
    use crate::virtio_core::VirtioPci;
    use vm_memory::{Bytes, GuestAddress, GuestMemoryMmap};

    fn req(typ: u16, addr: u64, nb: u16) -> [u8; 24] {
        let mut r = [0u8; 24];
        r[0..2].copy_from_slice(&typ.to_le_bytes());
        r[8..16].copy_from_slice(&addr.to_le_bytes());
        r[16..18].copy_from_slice(&nb.to_le_bytes());
        r
    }

    #[test]
    fn golden_identity_config_and_plug_flow() {
        let mut d = VirtioMemCore::new(0x1_0000_0000, 16 << 20, 2 << 20, 4 << 20, 0);
        assert_eq!(d.device_id(), 24);
        assert_eq!(d.features_word(0), 0);
        assert_eq!(d.features_word(1), 1);
        let mut cfg = Vec::new();
        d.config_bytes(&mut cfg);
        assert_eq!(cfg.len(), 56);
        assert_eq!(u64::from_le_bytes(cfg[0..8].try_into().unwrap()), 2 << 20, "block_size");
        assert_eq!(u64::from_le_bytes(cfg[16..24].try_into().unwrap()), 0x1_0000_0000, "addr");
        assert_eq!(u64::from_le_bytes(cfg[24..32].try_into().unwrap()), 16 << 20, "region_size");
        assert_eq!(u64::from_le_bytes(cfg[48..56].try_into().unwrap()), 4 << 20, "requested_size");
        let p = VirtioPci::new(VirtioMemCore::new(0, 4096, 4096, 4096, 0), 21);
        assert_eq!(p.device_id(), 0x1058, "0x1040 + 24");
        let r = d.handle_req(&req(REQ_STATE, 0x1_0000_0000, 1));
        assert_eq!(u16::from_le_bytes([r[0], r[1]]), RESP_ACK);
        assert_eq!(u16::from_le_bytes([r[8], r[9]]), STATE_UNPLUGGED);
        let r = d.handle_req(&req(REQ_PLUG, 0x1_0000_0000, 2));
        assert_eq!(u16::from_le_bytes([r[0], r[1]]), RESP_ACK);
        assert_eq!(d.plugged_size, 4 << 20);
        let r = d.handle_req(&req(REQ_STATE, 0x1_0000_0000, 2));
        assert_eq!(u16::from_le_bytes([r[8], r[9]]), STATE_PLUGGED);
        let r = d.handle_req(&req(REQ_PLUG, 0x1_0000_0000 + (4 << 20), 2));
        assert_eq!(u16::from_le_bytes([r[0], r[1]]), RESP_NACK);
        let r = d.handle_req(&req(REQ_UNPLUG, 0x1_0000_0000, 1));
        assert_eq!(u16::from_le_bytes([r[0], r[1]]), RESP_ACK);
        assert_eq!(d.plugged_size, 2 << 20);
        let r = d.handle_req(&req(REQ_STATE, 0x1_0000_0000, 2));
        assert_eq!(u16::from_le_bytes([r[8], r[9]]), STATE_MIXED);
        let r = d.handle_req(&req(REQ_UNPLUG_ALL, 0, 0));
        assert_eq!(u16::from_le_bytes([r[0], r[1]]), RESP_ACK);
        assert_eq!(d.plugged_size, 0);
    }

    #[test]
    fn request_size_sets_config_irq_and_clamps() {
        let mut d = VirtioMemCore::new(0x1000, 16 << 20, 2 << 20, 4 << 20, 0);
        assert!(!d.take_config_irq());
        d.request_size(8 << 20);
        assert_eq!(d.requested(), 8 << 20);
        assert!(d.take_config_irq());
        assert!(!d.take_config_irq());
        d.request_size(64 << 20);
        assert_eq!(d.requested(), 16 << 20);
        assert!(d.take_config_irq());
        d.request_size(0);
        assert_eq!(d.requested(), 0);
        assert!(d.take_config_irq());
    }

    #[test]
    fn pci_transport_raises_config_irq_on_host_request() {
        let p = VirtioPci::new(VirtioMemCore::new(0x1000, 16 << 20, 2 << 20, 4 << 20, 0), 21);
        let st = p.mem_status().unwrap();
        assert_eq!(st, (16 << 20, 2 << 20, 0, 4 << 20));
        let mut p = p;
        p.request_mem_size(6 << 20);
        assert_eq!(p.mem_status().unwrap().3, 6 << 20);
        // The device's config IRQ is pending until poll_net_dma drains it.
        assert!(p.inner.take_config_irq(), "mmio test: direct core check");
        // Now verify via the transport: request again, then poll.
        p.request_mem_size(8 << 20);
        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x1000)]).unwrap();
        {
            let dev: &mut dyn crate::pci::PciDeviceInfo = &mut p;
            let _ = dev.poll_net_dma(&crate::virtio_iommu::DmaView::Plain(&mem));
        }
        // Transport consumed the core's pending config IRQ.
        assert!(!p.inner.take_config_irq());
    }

    #[test]
    fn snapshot_roundtrip_preserves_plugged_and_requested() {
        let mut d = VirtioMemCore::new(0x1000, 16 << 20, 2 << 20, 8 << 20, 0);
        let r = d.handle_req(&req(REQ_PLUG, 0x1000, 2));
        assert_eq!(u16::from_le_bytes([r[0], r[1]]), RESP_ACK);
        assert_eq!(d.plugged_size, 4 << 20);
        let snap = d.snapshot_state().unwrap();
        let mut d2 = VirtioMemCore::new(0x1000, 16 << 20, 2 << 20, 0, 0);
        assert!(d2.restore_state(&snap));
        assert_eq!(d2.plugged_size, 4 << 20);
        assert_eq!(d2.requested(), 8 << 20);
        let mut bad = VirtioMemCore::new(0x1000, 32 << 20, 2 << 20, 0, 0);
        assert!(!bad.restore_state(&snap));
    }

    #[test]
    fn request_through_queue_returns_resp() {
        let m = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x10_0000)]).unwrap();
        let mut d = VirtioMemCore::new(0x1000, 4096, 4096, 4096, 0);
        let q = &mut d.queues[0];
        q.set_num(8);
        q.desc = 0x1000;
        q.avail = 0x2000;
        q.used = 0x3000;
        q.set_ready(true);
        let rq = req(REQ_PLUG, 0x1000, 1);
        m.write_slice(&rq, GuestAddress(0x4000)).unwrap();
        let mut de = [0u8; 32];
        de[0..8].copy_from_slice(&0x4000u64.to_le_bytes());
        de[8..12].copy_from_slice(&24u32.to_le_bytes());
        de[12..14].copy_from_slice(&1u16.to_le_bytes());
        de[14..16].copy_from_slice(&1u16.to_le_bytes());
        de[16..24].copy_from_slice(&0x5000u64.to_le_bytes());
        de[24..28].copy_from_slice(&24u32.to_le_bytes());
        de[28..30].copy_from_slice(&2u16.to_le_bytes());
        m.write_slice(&de, GuestAddress(0x1000)).unwrap();
        m.write_slice(&1u16.to_le_bytes(), GuestAddress(0x2002)).unwrap();
        m.write_slice(&0u16.to_le_bytes(), GuestAddress(0x2004)).unwrap();
        m.write_slice(&0u16.to_le_bytes(), GuestAddress(0x3002)).unwrap();
        assert!(d.notify(0, &m));
        let mut rb = [0u8; 2];
        m.read_slice(&mut rb, GuestAddress(0x5000)).unwrap();
        assert_eq!(u16::from_le_bytes(rb), RESP_ACK);
        assert_eq!(d.plugged_size, 4096);
    }
}
