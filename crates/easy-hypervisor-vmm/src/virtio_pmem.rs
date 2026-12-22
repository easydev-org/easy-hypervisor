//! virtio-pmem (device id 27): persistent-memory window + flush request queue.
//!
//! Config space: `struct virtio_pmem_config { u64 start; u64 size; }` (guest-physical window).
//! Queue 0: requests `virtio_pmem_req { u32 type }` (0 = FLUSH) -> responses
//! `virtio_pmem_resp { u32 ret }` (0 = success). FLUSH calls msync on the backing mapping.
//! Features: VIRTIO_F_VERSION_1 only (no SHMEM_REGION; Linux reads start/size from config).
//!
//! Note: Linux's `virtio_pmem` driver creates the pmem region from config space itself; no ACPI
//! NFIT is needed (qemu's virtio-pmem does not emit one either).

use std::sync::{Arc, Mutex};

use crate::hv::GuestMem;
use crate::virtio_core::VirtioDevice;
use crate::virtio_ring::Ring;

const REQ_FLUSH: u32 = 0;

/// virtio-pmem core.
pub struct VirtioPmemCore {
    queues: Vec<Ring>,
    pub start: u64,
    pub size: u64,
    /// Backing mapping to msync on FLUSH (host address, length).
    backing: Option<Arc<Mutex<(usize, usize)>>>,
}

impl VirtioPmemCore {
    pub fn new(start: u64, size: u64, backing: Option<Arc<Mutex<(usize, usize)>>>) -> Self {
        VirtioPmemCore {
            queues: vec![Ring::new()],
            start,
            size,
            backing,
        }
    }

    fn flush(&self) -> u32 {
        if let Some(b) = &self.backing {
            if let Ok(g) = b.lock() {
                let (ptr, len) = *g;
                if ptr != 0 && len > 0 {
                    // SAFETY: ptr/len describe the mmap'd pmem file mapping held by the machine.
                    let rc = unsafe { libc::msync(ptr as *mut libc::c_void, len, libc::MS_SYNC) };
                    if rc != 0 {
                        return 1;
                    }
                }
            }
        }
        0
    }
}

impl VirtioDevice for VirtioPmemCore {
    fn device_id(&self) -> u32 {
        27
    }
    fn features_word(&self, sel: u32) -> u32 {
        if sel == 1 { 1 } else { 0 }
    }
    fn config_bytes(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.start.to_le_bytes());
        out.extend_from_slice(&self.size.to_le_bytes());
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
            let mut typ = REQ_FLUSH;
            let mut resp_desc: Option<(u64, u32)> = None;
            for d in chain.iter() {
                if d.flags & 2 == 0 {
                    let mut b = [0u8; 4];
                    if mem.read_bytes(d.addr, &mut b).is_ok() {
                        typ = u32::from_le_bytes(b);
                    }
                } else if resp_desc.is_none() {
                    resp_desc = Some((d.addr, d.len));
                }
            }
            let ret = if typ == REQ_FLUSH { self.flush() } else { 1 };
            if let Some((addr, len)) = resp_desc {
                let _ = mem.write_bytes(addr, &ret.to_le_bytes()[..len.min(4) as usize]);
                any = true;
                return Some(len.min(4));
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
        Some("virtio-pmem")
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
    fn golden_identity_and_flush() {
        let d = VirtioPmemCore::new(0x1000_0000, 0x0400_0000, None);
        assert_eq!(d.device_id(), 27);
        assert_eq!(d.features_word(0), 0);
        assert_eq!(d.features_word(1), 1);
        let mut cfg = Vec::new();
        d.config_bytes(&mut cfg);
        assert_eq!(cfg.len(), 16);
        assert_eq!(u64::from_le_bytes(cfg[0..8].try_into().unwrap()), 0x1000_0000);
        assert_eq!(u64::from_le_bytes(cfg[8..16].try_into().unwrap()), 0x0400_0000);
        let p = VirtioPci::new(VirtioPmemCore::new(0, 4096, None), 21);
        assert_eq!(p.device_id(), 0x105B, "0x1040 + 27");
        // flush request through the queue
        let m = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x10_0000)]).unwrap();
        let mut d = VirtioPmemCore::new(0, 4096, None);
        let q = &mut d.queues[0];
        q.set_num(8);
        q.desc = 0x1000;
        q.avail = 0x2000;
        q.used = 0x3000;
        q.set_ready(true);
        // chain: readable req (4 bytes @0x4000), writable resp (4 bytes @0x5000)
        m.write_slice(&0u32.to_le_bytes(), GuestAddress(0x4000)).unwrap();
        let mut de = [0u8; 32];
        de[0..8].copy_from_slice(&0x4000u64.to_le_bytes());
        de[8..12].copy_from_slice(&4u32.to_le_bytes());
        de[12..14].copy_from_slice(&1u16.to_le_bytes());
        de[14..16].copy_from_slice(&1u16.to_le_bytes());
        de[16..24].copy_from_slice(&0x5000u64.to_le_bytes());
        de[24..28].copy_from_slice(&4u32.to_le_bytes());
        de[28..30].copy_from_slice(&2u16.to_le_bytes());
        m.write_slice(&de, GuestAddress(0x1000)).unwrap();
        m.write_slice(&1u16.to_le_bytes(), GuestAddress(0x2002)).unwrap();
        m.write_slice(&0u16.to_le_bytes(), GuestAddress(0x2004)).unwrap();
        m.write_slice(&0u16.to_le_bytes(), GuestAddress(0x3002)).unwrap();
        assert!(d.notify(0, &m));
        let mut r = [0u8; 4];
        m.read_slice(&mut r, GuestAddress(0x5000)).unwrap();
        assert_eq!(u32::from_le_bytes(r), 0, "flush ok");
    }
}
