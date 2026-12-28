//! evio-shmem (device id 43, PCI `1af4:106b`): private shared-memory data plane.
//!
//! The host allocates a page-aligned shared window (anonymous `MAP_SHARED|MAP_ANONYMOUS` or a
//! backing file when `path` is set), maps it as a KVM memory slot at a fixed guest-physical
//! address, and advertises `base`/`size` in device config space. The guest maps the window and
//! uses queue 0 as a doorbell/control channel: `struct evio_shmem_msg { u32 op; u32 flags; u64
//! offset; u64 len; }` (24 bytes).
//!
//! Config space (32 bytes): base u64, size u64, version u32, features u32, notify_queue_size u32,
//! reserved u32.
//!
//! The data layout inside the window is defined by the upper-layer protocol (EVRP media frames,
//! file chunks, ...); this device only provides the memory window and doorbell queue.

use std::sync::{Arc, Mutex};

use crate::hv::GuestMem;
use crate::virtio_core::VirtioDevice;
use crate::virtio_ring::Ring;

/// Device type used for PCI id `0x1040 + 43 = 0x106b`.
pub const EVIO_SHMEM_DEVICE_ID: u32 = 43;
pub const MSG_LEN: usize = 24;

pub const OP_NOTIFY: u32 = 1;
pub const OP_ACK: u32 = 2;
pub const OP_SYNC: u32 = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShmemMsg {
    pub op: u32,
    pub flags: u32,
    pub offset: u64,
    pub len: u64,
}

impl ShmemMsg {
    pub fn decode(b: &[u8]) -> Option<Self> {
        if b.len() < MSG_LEN {
            return None;
        }
        let u32_at = |o: usize| u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]);
        let u64_at = |o: usize| {
            u64::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3], b[o + 4], b[o + 5], b[o + 6], b[o + 7]])
        };
        Some(ShmemMsg {
            op: u32_at(0),
            flags: u32_at(4),
            offset: u64_at(8),
            len: u64_at(16),
        })
    }
}

/// Shared window backing: host virtual address + length, optionally file-backed for SYNC.
#[derive(Clone)]
pub struct ShmemWindow {
    pub ptr: usize,
    pub len: u64,
    pub file_backed: bool,
}

impl ShmemWindow {
    pub fn zeroed(&self) -> bool {
        self.ptr != 0 && self.len > 0
    }
    pub fn sync(&self) {
        if self.file_backed && self.ptr != 0 && self.len > 0 {
            // SAFETY: ptr/len describe the mmap'd shared window held by the machine.
            crate::sys::sync_mapped_range(self.ptr, self.len as usize);
        }
    }
}

/// evio-shmem device core.
pub struct VirtioEvioShmemCore {
    queues: Vec<Ring>,
    base: u64,
    size: u64,
    window: Option<Arc<Mutex<ShmemWindow>>>,
    /// Last doorbell messages observed from the guest (diagnostics / host-side polling).
    last_notify: Option<ShmemMsg>,
    notify_count: u64,
    /// Phase I: number of NOTIFY doorbells handled in the most recent batch, and total batches.
    last_batch_notifies: u32,
    batch_count: u64,
    sync_count: u64,
    /// Window protocol v1 consumer state (g2h descriptors consumed / h2g posted).
    win_consumed: u64,
    win_posted: u64,
    win_ready: bool,
}

impl VirtioEvioShmemCore {
    pub fn new(base: u64, size: u64, window: Option<Arc<Mutex<ShmemWindow>>>) -> Self {
        VirtioEvioShmemCore {
            queues: vec![Ring::new()],
            base,
            size,
            window,
            last_notify: None,
            notify_count: 0,
            last_batch_notifies: 0,
            batch_count: 0,
            sync_count: 0,
            win_consumed: 0,
            win_posted: 0,
            win_ready: false,
        }
    }

    /// Initialise the frozen v1 window header in the shared window if it is not already
    /// initialised (magic/version mismatch or zeroed). Keeps an existing valid header so a
    /// file-backed window shared by two VMs is not reset on the second open.
    pub fn init_window(&mut self) -> Result<(), i32> {
        let Some(win) = &self.window else { return Err(E_NOENT) };
        let g = win.lock().unwrap_or_else(|e| e.into_inner());
        if g.ptr == 0 || g.len < HDR_LEN as u64 {
            return Err(E_INVAL);
        }
        let base = g.ptr as *mut u8;
        let cur = unsafe { std::slice::from_raw_parts(base, HDR_LEN) };
        if WindowHeader::decode(cur).is_some() {
            if let Some(mut h) = WindowHeader::decode(cur) {
                if h.validate(g.len).is_ok() {
                    h.flags |= WIN_F_HOST_READY;
                    unsafe { std::ptr::copy_nonoverlapping(h.encode().as_ptr(), base, HDR_LEN) };
                    drop(g);
                    self.win_ready = true;
                    return Ok(());
                }
            }
        }
        let Some(mut h) = WindowHeader::new_layout(g.len, 256, 0, g.file_backed) else {
            return Err(E_INVAL);
        };
        h.flags |= WIN_F_HOST_READY;
        let enc = h.encode();
        unsafe { std::ptr::copy_nonoverlapping(enc.as_ptr(), base, HDR_LEN) };
        drop(g);
        self.win_ready = true;
        Ok(())
    }

    /// Read the current window header (validated against the real window size).
    pub fn window_header(&self) -> Option<WindowHeader> {
        let win = self.window.as_ref()?;
        let g = win.lock().unwrap_or_else(|e| e.into_inner());
        if g.ptr == 0 || g.len < HDR_LEN as u64 {
            return None;
        }
        let base = g.ptr as *const u8;
        let cur = unsafe { std::slice::from_raw_parts(base, HDR_LEN) };
        let h = WindowHeader::decode(cur)?;
        h.validate(g.len).ok()?;
        Some(h)
    }

    /// Consume up to `max` new guest->host descriptors from the window ring. Each consumed
    /// descriptor is validated, marked DONE in place, its payload is returned (offset, len,
    /// kind, seq, flags), and the ring tail/credit are advanced. Returns an empty vec when the
    /// window is absent or the ring is empty.
    pub fn consume_g2h(&mut self, max: usize) -> Vec<WindowDesc> {
        let mut out = Vec::new();
        let Some(win) = &self.window else { return out };
        let g = win.lock().unwrap_or_else(|e| e.into_inner());
        if g.ptr == 0 || g.len < HDR_LEN as u64 {
            return out;
        }
        let base = g.ptr as *mut u8;
        let cur = unsafe { std::slice::from_raw_parts(base, HDR_LEN) };
        let Some(mut h) = WindowHeader::decode(cur) else { return out };
        if h.validate(g.len).is_err() {
            return out;
        }
        let entries = h.ring_entries;
        let mut consumed = 0usize;
        while h.g2h_tail != h.g2h_head && consumed < max {
            let slot = ring_slot(h.g2h_tail, entries);
            let off = h.g2h_ring_off + (slot as u64) * DESC_LEN as u64;
            let raw = unsafe { std::slice::from_raw_parts(base.add(off as usize), DESC_LEN) };
            let Some(mut d) = WindowDesc::decode(raw) else { break };
            if d.validate(&h).is_err() {
                d.status = E_INVAL;
            } else if d.flags & DESC_F_HOST_OWNED == 0 {
                d.status = E_INVAL;
            } else {
                d.status = E_OK;
                d.flags |= DESC_F_DONE;
            }
            let enc = d.encode();
            unsafe { std::ptr::copy_nonoverlapping(enc.as_ptr(), base.add(off as usize), DESC_LEN) };
            h.g2h_tail = h.g2h_tail.wrapping_add(1);
            h.g2h_credit = h.g2h_credit.saturating_add(d.len).min(h.data_len.min(u32::MAX as u64) as u32);
            consumed += 1;
            out.push(d);
        }
        if consumed > 0 {
            let enc = h.encode();
            unsafe { std::ptr::copy_nonoverlapping(enc.as_ptr(), base, HDR_LEN) };
            self.win_consumed = self.win_consumed.wrapping_add(consumed as u64);
        }
        out
    }

    /// Post one host->guest descriptor into the window ring. Returns the sequence number on
    /// success or a negative errno. The payload bytes must already be written at
    /// `data_off + off` in the window.
    pub fn post_h2g(&mut self, off: u64, len: u32, kind: u32, flags: u32) -> Result<u32, i32> {
        let Some(win) = &self.window else { return Err(E_NOENT) };
        let g = win.lock().unwrap_or_else(|e| e.into_inner());
        if g.ptr == 0 || g.len < HDR_LEN as u64 {
            return Err(E_INVAL);
        }
        let base = g.ptr as *mut u8;
        let cur = unsafe { std::slice::from_raw_parts(base, HDR_LEN) };
        let Some(mut h) = WindowHeader::decode(cur) else { return Err(E_INVAL) };
        if h.validate(g.len).is_err() {
            return Err(E_INVAL);
        }
        let d = WindowDesc::new(off, len, kind, h.h2g_head, flags);
        d.validate(&h)?;
        if WindowHeader::ring_full(h.h2g_head, h.h2g_tail, h.ring_entries) {
            return Err(E_BUSY);
        }
        if len > h.h2g_credit {
            return Err(E_NOSPC);
        }
        let slot = ring_slot(h.h2g_head, h.ring_entries);
        let roff = h.h2g_ring_off + (slot as u64) * DESC_LEN as u64;
        let enc = d.encode();
        unsafe { std::ptr::copy_nonoverlapping(enc.as_ptr(), base.add(roff as usize), DESC_LEN) };
        h.h2g_head = h.h2g_head.wrapping_add(1);
        h.h2g_credit -= len;
        let henc = h.encode();
        unsafe { std::ptr::copy_nonoverlapping(henc.as_ptr(), base, HDR_LEN) };
        drop(g);
        self.win_posted = self.win_posted.wrapping_add(1);
        Ok(d.seq)
    }

    pub fn win_consumed(&self) -> u64 {
        self.win_consumed
    }
    pub fn win_posted(&self) -> u64 {
        self.win_posted
    }

    pub fn base(&self) -> u64 {
        self.base
    }
    pub fn size(&self) -> u64 {
        self.size
    }
    pub fn last_notify(&self) -> Option<ShmemMsg> {
        self.last_notify
    }
    pub fn notify_count(&self) -> u64 {
        self.notify_count
    }

    /// Phase I: doorbells coalesced in the last batch, and total notify batches.
    pub fn last_batch_notifies(&self) -> u32 {
        self.last_batch_notifies
    }
    pub fn batch_count(&self) -> u64 {
        self.batch_count
    }
    pub fn sync_count(&self) -> u64 {
        self.sync_count
    }
}

impl VirtioDevice for VirtioEvioShmemCore {
    fn device_id(&self) -> u32 {
        EVIO_SHMEM_DEVICE_ID
    }
    fn features_word(&self, sel: u32) -> u32 {
        if sel == 1 {
            1
        } else {
            0
        }
    }
    fn config_bytes(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.base.to_le_bytes());
        out.extend_from_slice(&self.size.to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes()); // version
        out.extend_from_slice(&0x3u32.to_le_bytes()); // features: writable + notify queue
        out.extend_from_slice(&256u32.to_le_bytes()); // notify_queue_size
        out.extend_from_slice(&0u32.to_le_bytes());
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
        let mut batch_notifies = 0u32;
        let _ = ring.drain(mem, |_head, chain| {
            let mut buf = [0u8; MSG_LEN];
            let mut got = 0usize;
            for d in chain.iter() {
                if d.flags & 2 != 0 {
                    continue;
                }
                let take = (d.len as usize).min(MSG_LEN - got);
                if take > 0 && mem.read_bytes(d.addr, &mut buf[got..got + take]).is_ok() {
                    got += take;
                }
            }
            if got >= MSG_LEN {
                if let Some(m) = ShmemMsg::decode(&buf) {
                    match m.op {
                        OP_NOTIFY => {
                            self.last_notify = Some(m);
                            self.notify_count = self.notify_count.wrapping_add(1);
                            batch_notifies = batch_notifies.saturating_add(1);
                            // Batch doorbell: consume up to 64 g2h descriptors per NOTIFY, but
                            // coalesce the per-batch accounting so a guest that posts N doorbells
                            // in one notify round-trip is visible as a single batch.
                            let _ = self.consume_g2h(64);
                        }
                        OP_SYNC => {
                            if let Some(w) = &self.window {
                                if let Ok(g) = w.lock() {
                                    g.sync();
                                }
                            }
                            self.sync_count = self.sync_count.wrapping_add(1);
                        }
                        _ => {}
                    }
                }
            }
            any = true;
            Some(0)
        });
        self.queues[0] = ring;
        if any {
            self.last_batch_notifies = batch_notifies;
            self.batch_count = self.batch_count.wrapping_add(1);
        }
        any
    }
    fn supports_packed(&self) -> bool {
        true
    }
    fn kind(&self) -> Option<&'static str> {
        Some("evio-shmem")
    }
    fn reset(&mut self) {
        for q in self.queues.iter_mut() {
            *q = Ring::new();
        }
    }
    fn snapshot_state(&self) -> Option<Vec<u8>> {
        let mut w = crate::snapshot::W::new();
        w.u64(self.base);
        w.u64(self.size);
        w.u32(self.queues.len() as u32);
        for q in &self.queues {
            w.bytes(&q.snapshot_bytes());
        }
        match &self.last_notify {
            Some(m) => {
                w.bool(true);
                w.u32(m.op);
                w.u32(m.flags);
                w.u64(m.offset);
                w.u64(m.len);
            }
            None => w.bool(false),
        }
        w.u64(self.notify_count);
        w.u64(self.batch_count);
        w.u32(self.last_batch_notifies);
        w.u64(self.sync_count);
        w.u64(self.win_consumed);
        w.u64(self.win_posted);
        match &self.window {
            Some(win) => {
                let g = win.lock().unwrap_or_else(|e| e.into_inner());
                let ok = g.ptr != 0 && g.len > 0 && g.len <= (1u64 << 30);
                w.bool(ok);
                if ok {
                    let data = unsafe { std::slice::from_raw_parts(g.ptr as *const u8, g.len as usize) };
                    w.bytes(data);
                }
            }
            None => w.bool(false),
        }
        Some(w.finished())
    }
    fn restore_state(&mut self, b: &[u8]) -> bool {
        let mut r = crate::snapshot::R::new(b);
        let (Some(base), Some(size)) = (r.u64(), r.u64()) else { return false; };
        let Some(nq) = r.u32() else { return false; };
        let mut qs = Vec::with_capacity(nq as usize);
        for _ in 0..nq {
            let Some(qb) = r.bytes() else { return false; };
            let mut q = Ring::new();
            if !q.restore_bytes(qb) { return false; }
            qs.push(q);
        }
        let Some(has_ln) = r.bool() else { return false; };
        let last_notify = if has_ln {
            let (Some(op), Some(flags), Some(offset), Some(len)) =
                (r.u32(), r.u32(), r.u64(), r.u64())
            else { return false; };
            Some(ShmemMsg { op, flags, offset, len })
        } else { None };
        let (Some(nc), Some(bc), Some(lbn), Some(sc)) =
            (r.u64(), r.u64(), r.u32(), r.u64())
        else { return false; };
        let (Some(wc), Some(wp)) = (r.u64(), r.u64()) else { return false; };
        let Some(has_win) = r.bool() else { return false; };
        let win_data = if has_win {
            let Some(d) = r.bytes() else { return false; };
            Some(d.to_vec())
        } else { None };
        if base != self.base || size != self.size { return false; }
        self.queues = qs;
        self.last_notify = last_notify;
        self.notify_count = nc;
        self.batch_count = bc;
        self.last_batch_notifies = lbn;
        self.sync_count = sc;
        self.win_consumed = wc;
        self.win_posted = wp;
        if let (Some(d), Some(win)) = (win_data, &self.window) {
            let g = win.lock().unwrap_or_else(|e| e.into_inner());
            if g.ptr != 0 && g.len as usize == d.len() {
                unsafe {
                    std::ptr::copy_nonoverlapping(d.as_ptr(), g.ptr as *mut u8, d.len());
                }
                g.sync();
            }
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pci::PciDeviceInfo;
    use crate::virtio_core::VirtioPci;
    use vm_memory::{Bytes, GuestAddress, GuestMemoryMmap};

    #[test]
    fn message_layout_is_24_bytes() {
        let mut b = Vec::new();
        b.extend_from_slice(&OP_NOTIFY.to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(&0x1234u64.to_le_bytes());
        b.extend_from_slice(&0x2000u64.to_le_bytes());
        let m = ShmemMsg::decode(&b).unwrap();
        assert_eq!(m.op, OP_NOTIFY);
        assert_eq!(m.offset, 0x1234);
        assert_eq!(m.len, 0x2000);
        assert_eq!(ShmemMsg::decode(&b[..10]), None);
    }

    #[test]
    fn golden_identity_and_config() {
        let d = VirtioEvioShmemCore::new(0x1000_0000, 0x0100_0000, None);
        assert_eq!(d.device_id(), 43);
        assert_eq!(d.features_word(0), 0);
        assert_eq!(d.features_word(1), 1);
        let mut cfg = Vec::new();
        d.config_bytes(&mut cfg);
        assert_eq!(cfg.len(), 32);
        assert_eq!(u64::from_le_bytes(cfg[0..8].try_into().unwrap()), 0x1000_0000);
        assert_eq!(u64::from_le_bytes(cfg[8..16].try_into().unwrap()), 0x0100_0000);
        assert_eq!(u32::from_le_bytes(cfg[16..20].try_into().unwrap()), 1);
        let p = VirtioPci::new(d, 21);
        assert_eq!(p.device_id(), 0x106B, "0x1040 + 43");
    }

    #[test]
    fn doorbell_notify_is_recorded() {
        let m = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x10_0000)]).unwrap();
        let mut d = VirtioEvioShmemCore::new(0, 0x1000, None);
        let q = &mut d.queues[0];
        q.set_num(8);
        q.desc = 0x1000;
        q.avail = 0x2000;
        q.used = 0x3000;
        // descriptor 0: readable 24-byte message at 0x4000
        let mut msg = Vec::new();
        msg.extend_from_slice(&OP_NOTIFY.to_le_bytes());
        msg.extend_from_slice(&0u32.to_le_bytes());
        msg.extend_from_slice(&0x100u64.to_le_bytes());
        msg.extend_from_slice(&0x200u64.to_le_bytes());
        m.write_slice(&msg, GuestAddress(0x4000)).unwrap();
        let mut desc = [0u8; 16];
        desc[0..8].copy_from_slice(&0x4000u64.to_le_bytes());
        desc[8..12].copy_from_slice(&(MSG_LEN as u32).to_le_bytes());
        m.write_slice(&desc, GuestAddress(0x1000)).unwrap();
        // avail ring: flags=0, idx=1, ring[0]=0
        m.write_slice(&1u16.to_le_bytes(), GuestAddress(0x2002)).unwrap();
        m.write_slice(&0u16.to_le_bytes(), GuestAddress(0x2004)).unwrap();
        q.ready = true;
        assert!(d.notify(0, &m));
        assert_eq!(d.notify_count(), 1);
        assert_eq!(d.last_notify().unwrap().offset, 0x100);
    }

    #[test]
    fn batch_doorbell_counts_notifies_per_batch() {
        let m = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x10_0000)]).unwrap();
        let mut d = VirtioEvioShmemCore::new(0, 0x1000, None);
        let q = &mut d.queues[0];
        q.set_num(8);
        q.desc = 0x1000;
        q.avail = 0x2000;
        q.used = 0x3000;
        // 3 readable 24-byte NOTIFY descriptors at 0x4000, 0x4040, 0x4080.
        for i in 0..3u64 {
            let mut msg = Vec::new();
            msg.extend_from_slice(&OP_NOTIFY.to_le_bytes());
            msg.extend_from_slice(&0u32.to_le_bytes());
            msg.extend_from_slice(&(0x100u64 * (i + 1)).to_le_bytes());
            msg.extend_from_slice(&0x200u64.to_le_bytes());
            m.write_slice(&msg, GuestAddress(0x4000 + i * 0x40)).unwrap();
            let mut desc = [0u8; 16];
            desc[0..8].copy_from_slice(&(0x4000 + i * 0x40).to_le_bytes());
            desc[8..12].copy_from_slice(&(MSG_LEN as u32).to_le_bytes());
            m.write_slice(&desc, GuestAddress(0x1000 + i * 16)).unwrap();
        }
        // avail ring idx=3, ring = [0,1,2]
        m.write_slice(&3u16.to_le_bytes(), GuestAddress(0x2002)).unwrap();
        for i in 0..3u16 {
            m.write_slice(&i.to_le_bytes(), GuestAddress(0x2004 + 2 * i as u64)).unwrap();
        }
        q.ready = true;
        assert!(d.notify(0, &m));
        assert_eq!(d.notify_count(), 3);
        assert_eq!(d.last_batch_notifies(), 3);
        assert_eq!(d.batch_count(), 1);
        assert_eq!(d.last_notify().unwrap().offset, 0x300);
        // A second empty notify round does not add a batch.
        assert!(!d.notify(0, &m));
        assert_eq!(d.batch_count(), 1);
    }

    #[test]
    fn snapshot_roundtrip_with_window() {
        use std::sync::{Arc, Mutex};
        // 4 KiB host window backing the shared-memory device.
        let mut buf = vec![0u8; 4096];
        for (i, v) in buf.iter_mut().enumerate() { *v = (i % 251) as u8; }
        let win = Arc::new(Mutex::new(ShmemWindow {
            ptr: buf.as_mut_ptr() as usize,
            len: buf.len() as u64,
            file_backed: false,
        }));
        let mut d = VirtioEvioShmemCore::new(0x1000_0000, 4096, Some(win.clone()));
        let m = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x10000)]).unwrap();
        let q = &mut d.queues[0];
        q.set_num(8);
        q.desc = 0x1000;
        q.avail = 0x2000;
        q.used = 0x3000;
        let mut msg = Vec::new();
        msg.extend_from_slice(&OP_NOTIFY.to_le_bytes());
        msg.extend_from_slice(&0u32.to_le_bytes());
        msg.extend_from_slice(&0x100u64.to_le_bytes());
        msg.extend_from_slice(&0x200u64.to_le_bytes());
        m.write_slice(&msg, GuestAddress(0x4000)).unwrap();
        let mut desc = [0u8; 16];
        desc[0..8].copy_from_slice(&0x4000u64.to_le_bytes());
        desc[8..12].copy_from_slice(&(MSG_LEN as u32).to_le_bytes());
        m.write_slice(&desc, GuestAddress(0x1000)).unwrap();
        m.write_slice(&1u16.to_le_bytes(), GuestAddress(0x2002)).unwrap();
        m.write_slice(&0u16.to_le_bytes(), GuestAddress(0x2004)).unwrap();
        q.ready = true;
        assert!(d.notify(0, &m));
        let blob = d.snapshot_state().unwrap();
        // Fresh device + zeroed window: restore must bring back cursors, counters and window bytes.
        let mut buf2 = vec![0u8; 4096];
        let win2 = Arc::new(Mutex::new(ShmemWindow {
            ptr: buf2.as_mut_ptr() as usize,
            len: buf2.len() as u64,
            file_backed: false,
        }));
        let mut d2 = VirtioEvioShmemCore::new(0x1000_0000, 4096, Some(win2));
        assert!(d2.restore_state(&blob));
        assert_eq!(d2.notify_count(), 1);
        assert_eq!(d2.last_notify().unwrap().offset, 0x100);
        assert_eq!(d2.queues[0].ready, true);
        assert_eq!(buf2, buf);
        // A mismatched window base is rejected.
        let mut d3 = VirtioEvioShmemCore::new(0x2000_0000, 4096, None);
        assert!(!d3.restore_state(&blob));
    }
}

// ---- Upper-layer window protocol (evio-shmem v1, frozen 2026-12-27) ------------------------
//
// The shared window starts with a 128-byte header, followed by two descriptor rings (guest->host
// and host->guest) and a data area. All multi-byte fields are little-endian. The layout is frozen
// in docs/evio-devices.md and mirrored by easy-vm-virtio's evio_shmem_abi.h / evio_shmem.rs.

pub const WIN_MAGIC: u32 = 0x314D_5345; // "ESM1" little-endian
pub const WIN_VERSION: u32 = 1;
pub const HDR_LEN: usize = 128;
pub const DESC_LEN: usize = 64;

pub const WIN_F_HOST_READY: u32 = 1 << 0;
pub const WIN_F_GUEST_READY: u32 = 1 << 1;
pub const WIN_F_FILE_BACKED: u32 = 1 << 2;

pub const DESC_F_HOST_OWNED: u32 = 1 << 0;
pub const DESC_F_DONE: u32 = 1 << 1;
pub const DESC_F_READONLY: u32 = 1 << 2;
pub const DESC_F_ZEROCOPY: u32 = 1 << 3;

pub const KIND_CONTROL: u32 = 0;
pub const KIND_FILE: u32 = 1;
pub const KIND_GPU_FB: u32 = 2;
pub const KIND_EVRP: u32 = 3;
pub const KIND_NET: u32 = 4;

pub const E_OK: i32 = 0;
pub const E_INVAL: i32 = -22;
pub const E_NOSYS: i32 = -38;
pub const E_IO: i32 = -5;
pub const E_NOMEM: i32 = -12;
pub const E_BUSY: i32 = -16;
pub const E_NOSPC: i32 = -28;
pub const E_NOENT: i32 = -2;

/// Fixed-size window header at offset 0 of the shared window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WindowHeader {
    pub magic: u32,
    pub version: u32,
    pub flags: u32,
    pub hdr_size: u32,
    pub window_size: u64,
    pub data_off: u64,
    pub data_len: u64,
    pub g2h_ring_off: u64,
    pub h2g_ring_off: u64,
    pub ring_entries: u32,
    pub desc_size: u32,
    pub g2h_head: u32,
    pub g2h_tail: u32,
    pub h2g_head: u32,
    pub h2g_tail: u32,
    pub g2h_credit: u32,
    pub h2g_credit: u32,
    pub max_chunk: u32,
    pub generation: u32,
    pub reserved: [u8; 32],
}

impl WindowHeader {
    pub fn new_layout(window_size: u64, ring_entries: u32, max_chunk: u32, file_backed: bool) -> Option<Self> {
        let ring_bytes = (ring_entries as u64).checked_mul(DESC_LEN as u64)?;
        let data_off = (HDR_LEN as u64)
            .checked_add(ring_bytes.checked_mul(2)?)?
            .checked_add(63)?
            & !63u64;
        if ring_entries == 0 || data_off >= window_size {
            return None;
        }
        let data_len = window_size - data_off;
        let max_chunk = if max_chunk == 0 {
            core::cmp::min(data_len, 1 << 20) as u32
        } else {
            core::cmp::min(max_chunk as u64, data_len) as u32
        };
        Some(WindowHeader {
            magic: WIN_MAGIC,
            version: WIN_VERSION,
            flags: if file_backed { WIN_F_FILE_BACKED } else { 0 },
            hdr_size: HDR_LEN as u32,
            window_size,
            data_off,
            data_len,
            g2h_ring_off: HDR_LEN as u64,
            h2g_ring_off: HDR_LEN as u64 + ring_bytes,
            ring_entries,
            desc_size: DESC_LEN as u32,
            g2h_head: 0,
            g2h_tail: 0,
            h2g_head: 0,
            h2g_tail: 0,
            g2h_credit: data_len.min(u32::MAX as u64) as u32,
            h2g_credit: data_len.min(u32::MAX as u64) as u32,
            max_chunk,
            generation: 1,
            reserved: [0; 32],
        })
    }

    pub fn encode(&self) -> [u8; HDR_LEN] {
        let mut b = [0u8; HDR_LEN];
        b[0..4].copy_from_slice(&self.magic.to_le_bytes());
        b[4..8].copy_from_slice(&self.version.to_le_bytes());
        b[8..12].copy_from_slice(&self.flags.to_le_bytes());
        b[12..16].copy_from_slice(&self.hdr_size.to_le_bytes());
        b[16..24].copy_from_slice(&self.window_size.to_le_bytes());
        b[24..32].copy_from_slice(&self.data_off.to_le_bytes());
        b[32..40].copy_from_slice(&self.data_len.to_le_bytes());
        b[40..48].copy_from_slice(&self.g2h_ring_off.to_le_bytes());
        b[48..56].copy_from_slice(&self.h2g_ring_off.to_le_bytes());
        b[56..60].copy_from_slice(&self.ring_entries.to_le_bytes());
        b[60..64].copy_from_slice(&self.desc_size.to_le_bytes());
        b[64..68].copy_from_slice(&self.g2h_head.to_le_bytes());
        b[68..72].copy_from_slice(&self.g2h_tail.to_le_bytes());
        b[72..76].copy_from_slice(&self.h2g_head.to_le_bytes());
        b[76..80].copy_from_slice(&self.h2g_tail.to_le_bytes());
        b[80..84].copy_from_slice(&self.g2h_credit.to_le_bytes());
        b[84..88].copy_from_slice(&self.h2g_credit.to_le_bytes());
        b[88..92].copy_from_slice(&self.max_chunk.to_le_bytes());
        b[92..96].copy_from_slice(&self.generation.to_le_bytes());
        b[96..128].copy_from_slice(&self.reserved);
        b
    }

    pub fn decode(b: &[u8]) -> Option<Self> {
        if b.len() < HDR_LEN {
            return None;
        }
        let u32_at = |o: usize| u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]);
        let u64_at = |o: usize| {
            u64::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3], b[o + 4], b[o + 5], b[o + 6], b[o + 7]])
        };
        let mut reserved = [0u8; 32];
        reserved.copy_from_slice(&b[96..128]);
        let h = WindowHeader {
            magic: u32_at(0),
            version: u32_at(4),
            flags: u32_at(8),
            hdr_size: u32_at(12),
            window_size: u64_at(16),
            data_off: u64_at(24),
            data_len: u64_at(32),
            g2h_ring_off: u64_at(40),
            h2g_ring_off: u64_at(48),
            ring_entries: u32_at(56),
            desc_size: u32_at(60),
            g2h_head: u32_at(64),
            g2h_tail: u32_at(68),
            h2g_head: u32_at(72),
            h2g_tail: u32_at(76),
            g2h_credit: u32_at(80),
            h2g_credit: u32_at(84),
            max_chunk: u32_at(88),
            generation: u32_at(92),
            reserved,
        };
        if h.magic != WIN_MAGIC || h.version != WIN_VERSION {
            return None;
        }
        Some(h)
    }

    pub fn validate(&self, window_size: u64) -> Result<(), i32> {
        if self.magic != WIN_MAGIC || self.version != WIN_VERSION {
            return Err(E_NOSYS);
        }
        if self.hdr_size as usize != HDR_LEN || self.desc_size as usize != DESC_LEN {
            return Err(E_INVAL);
        }
        if self.window_size != window_size || self.ring_entries == 0 {
            return Err(E_INVAL);
        }
        let ring_bytes = (self.ring_entries as u64).checked_mul(DESC_LEN as u64).ok_or(E_INVAL)?;
        let g2h_end = self.g2h_ring_off.checked_add(ring_bytes).ok_or(E_INVAL)?;
        let h2g_end = self.h2g_ring_off.checked_add(ring_bytes).ok_or(E_INVAL)?;
        if self.g2h_ring_off < HDR_LEN as u64
            || self.h2g_ring_off < g2h_end
            || h2g_end > self.data_off
            || self.data_off > self.window_size
            || self.data_off.checked_add(self.data_len) != Some(self.window_size)
        {
            return Err(E_INVAL);
        }
        Ok(())
    }

    pub fn ring_full(head: u32, tail: u32, entries: u32) -> bool {
        head.wrapping_sub(tail) >= entries
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WindowDesc {
    pub off: u64,
    pub len: u32,
    pub flags: u32,
    pub seq: u32,
    pub kind: u32,
    pub status: i32,
    pub reserved: [u8; 32],
}

impl WindowDesc {
    pub fn new(off: u64, len: u32, kind: u32, seq: u32, flags: u32) -> Self {
        WindowDesc { off, len, flags, seq, kind, status: E_OK, reserved: [0; 32] }
    }

    pub fn encode(&self) -> [u8; DESC_LEN] {
        let mut b = [0u8; DESC_LEN];
        b[0..8].copy_from_slice(&self.off.to_le_bytes());
        b[8..12].copy_from_slice(&self.len.to_le_bytes());
        b[12..16].copy_from_slice(&self.flags.to_le_bytes());
        b[16..20].copy_from_slice(&self.seq.to_le_bytes());
        b[20..24].copy_from_slice(&self.kind.to_le_bytes());
        b[24..28].copy_from_slice(&self.status.to_le_bytes());
        b[32..64].copy_from_slice(&self.reserved);
        b
    }

    pub fn decode(b: &[u8]) -> Option<Self> {
        if b.len() < DESC_LEN {
            return None;
        }
        let u32_at = |o: usize| u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]);
        let u64_at = |o: usize| {
            u64::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3], b[o + 4], b[o + 5], b[o + 6], b[o + 7]])
        };
        let mut reserved = [0u8; 32];
        reserved.copy_from_slice(&b[32..64]);
        Some(WindowDesc {
            off: u64_at(0),
            len: u32_at(8),
            flags: u32_at(12),
            seq: u32_at(16),
            kind: u32_at(20),
            status: u32_at(24) as i32,
            reserved,
        })
    }

    pub fn validate(&self, hdr: &WindowHeader) -> Result<(), i32> {
        if self.len == 0 || self.len > hdr.max_chunk {
            return Err(E_INVAL);
        }
        let end = self.off.checked_add(self.len as u64).ok_or(E_INVAL)?;
        if end > hdr.data_len {
            return Err(E_NOSPC);
        }
        Ok(())
    }
}

pub fn ring_slot(idx: u32, entries: u32) -> u32 {
    idx % entries
}

#[cfg(test)]
mod window_proto_tests {
    use super::*;

    #[test]
    fn header_layout_roundtrip_and_validate() {
        let h = WindowHeader::new_layout(16 << 20, 256, 0, false).unwrap();
        assert_eq!(h.data_off, 128 + 256 * 64 * 2);
        assert_eq!(h.data_len, (16 << 20) - h.data_off);
        let enc = h.encode();
        assert_eq!(enc.len(), HDR_LEN);
        let dec = WindowHeader::decode(&enc).unwrap();
        assert_eq!(dec, h);
        assert_eq!(h.validate(16 << 20), Ok(()));
        assert_eq!(h.validate(8 << 20), Err(E_INVAL));
        let mut bad = enc;
        bad[0] ^= 0xff;
        assert_eq!(WindowHeader::decode(&bad), None);
        let mut badv = enc;
        badv[4] = 9;
        assert_eq!(WindowHeader::decode(&badv), None);
        assert!(WindowHeader::new_layout(128, 4, 0, false).is_none());
        assert!(WindowHeader::new_layout(1 << 20, 0, 0, false).is_none());
        let f = WindowHeader::new_layout(1 << 20, 64, 1 << 30, true).unwrap();
        assert_eq!(f.flags & WIN_F_FILE_BACKED, WIN_F_FILE_BACKED);
        assert_eq!(f.max_chunk as u64, f.data_len);
    }

    #[test]
    fn descriptor_layout_and_bounds() {
        let h = WindowHeader::new_layout(1 << 20, 64, 4096, false).unwrap();
        let d = WindowDesc::new(0x100, 0x800, KIND_FILE, 7, DESC_F_HOST_OWNED);
        let enc = d.encode();
        assert_eq!(enc.len(), DESC_LEN);
        let dec = WindowDesc::decode(&enc).unwrap();
        assert_eq!(dec, d);
        assert_eq!(d.validate(&h), Ok(()));
        assert_eq!(WindowDesc::new(0, 0, KIND_FILE, 0, 0).validate(&h), Err(E_INVAL));
        assert_eq!(WindowDesc::new(0, 4097, KIND_FILE, 0, 0).validate(&h), Err(E_INVAL));
        assert_eq!(WindowDesc::new(u64::MAX, 8, KIND_FILE, 0, 0).validate(&h), Err(E_INVAL));
        assert_eq!(WindowDesc::new(h.data_len - 4, 8, KIND_FILE, 0, 0).validate(&h), Err(E_NOSPC));
        assert_eq!(WindowDesc::decode(&enc[..10]), None);
    }

    #[test]
    fn ring_geometry_and_wraparound() {
        let h = WindowHeader::new_layout(64 << 10, 8, 0, false).unwrap();
        assert_eq!(ring_slot(0, 8), 0);
        assert_eq!(ring_slot(7, 8), 7);
        assert_eq!(ring_slot(8, 8), 0);
        assert!(WindowHeader::ring_full(8, 0, 8));
        assert!(!WindowHeader::ring_full(7, 0, 8));
        // Wrapping counters still detect full: head=4, tail=0xfffffffc -> 4 - (-4) = 8.
        assert!(WindowHeader::ring_full(4, u32::MAX - 3, 8));
        assert!(!WindowHeader::ring_full(3, u32::MAX - 3, 8));
        let mut bad = h;
        bad.h2g_ring_off = bad.g2h_ring_off;
        assert_eq!(bad.validate(64 << 10), Err(E_INVAL));
    }

    #[test]
    fn window_ring_consume_and_post() {
        use std::sync::{Arc, Mutex};
        let mut buf = vec![0u8; 64 << 10];
        let win = Arc::new(Mutex::new(ShmemWindow {
            ptr: buf.as_mut_ptr() as usize,
            len: buf.len() as u64,
            file_backed: false,
        }));
        let mut d = VirtioEvioShmemCore::new(0x1000_0000, buf.len() as u64, Some(win.clone()));
        d.init_window().expect("window header initialised");
        let h = d.window_header().expect("header readable");
        assert_eq!(h.magic, WIN_MAGIC);
        assert_eq!(h.version, WIN_VERSION);
        assert_eq!(h.flags & WIN_F_HOST_READY, WIN_F_HOST_READY);
        assert_eq!(h.ring_entries, 256);
        assert_eq!(h.validate(buf.len() as u64), Ok(()));

        // Re-init is idempotent and preserves the valid header.
        d.init_window().unwrap();
        let h2 = d.window_header().unwrap();
        assert_eq!(h2.g2h_head, 0);

        // Guest appends one descriptor to the g2h ring.
        {
            let mut g = win.lock().unwrap();
            let base = g.ptr as *mut u8;
            let mut h = WindowHeader::decode(unsafe { std::slice::from_raw_parts(base, HDR_LEN) }).unwrap();
            let desc = WindowDesc::new(0x40, 0x100, KIND_FILE, 1, DESC_F_HOST_OWNED);
            let off = h.g2h_ring_off + (ring_slot(h.g2h_head, h.ring_entries) as u64) * DESC_LEN as u64;
            let enc = desc.encode();
            unsafe { std::ptr::copy_nonoverlapping(enc.as_ptr(), base.add(off as usize), DESC_LEN) };
            h.g2h_head = h.g2h_head.wrapping_add(1);
            let henc = h.encode();
            unsafe { std::ptr::copy_nonoverlapping(henc.as_ptr(), base, HDR_LEN) };
            let _ = &mut g;
        }
        let got = d.consume_g2h(8);
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].kind, KIND_FILE);
        assert_eq!(got[0].status, E_OK);
        assert!(got[0].flags & DESC_F_DONE != 0);
        assert_eq!(d.win_consumed(), 1);
        // Tail advanced and credit restored; second consume is empty.
        let h3 = d.window_header().unwrap();
        assert_eq!(h3.g2h_tail, 1);
        assert_eq!(h3.g2h_credit, h3.data_len.min(u32::MAX as u64) as u32);
        assert!(d.consume_g2h(8).is_empty());

        // Host posts one h2g descriptor: head advances, credit decreases, ring-full rejected.
        let seq = d.post_h2g(0x80, 0x200, KIND_EVRP, 0).unwrap();
        assert_eq!(seq, 0);
        let h4 = d.window_header().unwrap();
        assert_eq!(h4.h2g_head, 1);
        assert_eq!(h4.h2g_credit, h3.h2g_credit - 0x200);
        assert_eq!(d.win_posted(), 1);
        // Invalid descriptor (zero length / out of bounds) rejected.
        assert_eq!(d.post_h2g(0, 0, KIND_FILE, 0), Err(E_INVAL));
        assert_eq!(d.post_h2g(h4.data_len, 8, KIND_FILE, 0), Err(E_NOSPC));
    }
}
