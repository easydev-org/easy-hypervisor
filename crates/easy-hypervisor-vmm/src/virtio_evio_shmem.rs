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
    sync_count: u64,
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
            sync_count: 0,
        }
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
}
