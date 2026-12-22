//! virtio-rng (device id 4), matching qemu's `hw/virtio/virtio-rng.c`.
//!
//! One virtqueue (requestq, index 0). The guest posts writable buffers; the device fills each chain's
//! writable descriptors with bytes from the host RNG (`getrandom(2)`) and posts the used entry with
//! the number of bytes written. No request header is consumed — qemu's virtio-rng writes directly
//! into the chain's in-sg (`iov_from_buf(elem->in_sg, ...)`), which is what Linux's `virtio-rng`
//! driver expects.
//!
//! FEATURES: none beyond VIRTIO_F_VERSION_1 (qemu's virtio-rng offers no device-specific features).
//! CONFIG SPACE: empty.

use crate::hv::GuestMem;
use crate::virtio_core::VirtioDevice;
use crate::virtio_ring::Ring;

/// virtio-rng device core.
pub struct VirtioRngCore {
    queues: Vec<Ring>,
    /// Optional deterministic source for tests (bytes are returned instead of getrandom).
    test_source: Option<Vec<u8>>,
    test_pos: usize,
    /// Buffered host entropy. The Linux virtio-rng driver issues one 32-byte request per read()
    /// (one MMIO round trip each), so calling getrandom(2) per request spent a syscall on every
    /// request. Refilling a 64 KiB pool in one getrandom call keeps the same randomness with 1/2048
    /// the syscalls (MEASURED: the per-request getrandom syscall was a visible share of rng time;
    /// CH runs ~1.5x faster at the same 32-byte request pattern).
    pool: Vec<u8>,
    pool_pos: usize,
}

impl Default for VirtioRngCore {
    fn default() -> Self {
        Self::new()
    }
}

impl VirtioRngCore {
    pub fn new() -> Self {
        VirtioRngCore {
            queues: vec![Ring::new()],
            test_source: None,
            test_pos: 0,
            pool: Vec::new(),
            pool_pos: 0,
        }
    }

    /// Deterministic byte stream (unit tests only).
    pub fn with_test_source(bytes: Vec<u8>) -> Self {
        VirtioRngCore {
            queues: vec![Ring::new()],
            test_source: Some(bytes),
            test_pos: 0,
            pool: Vec::new(),
            pool_pos: 0,
        }
    }

    fn fill(&mut self, buf: &mut [u8]) -> usize {
        if let Some(src) = &self.test_source {
            for b in buf.iter_mut() {
                *b = src[self.test_pos % src.len().max(1)];
                self.test_pos += 1;
            }
            return buf.len();
        }
        let mut done = 0usize;
        while done < buf.len() {
            if self.pool_pos >= self.pool.len() {
                const POOL: usize = 64 * 1024;
                self.pool.resize(POOL, 0);
                // SAFETY: pool is a valid writable buffer of POOL bytes.
                let n = unsafe {
                    libc::getrandom(
                        self.pool.as_mut_ptr() as *mut libc::c_void,
                        POOL,
                        0,
                    )
                };
                if n <= 0 {
                    break;
                }
                self.pool.truncate(n as usize);
                self.pool_pos = 0;
            }
            let avail = self.pool.len() - self.pool_pos;
            let take = avail.min(buf.len() - done);
            buf[done..done + take].copy_from_slice(&self.pool[self.pool_pos..self.pool_pos + take]);
            self.pool_pos += take;
            done += take;
        }
        done
    }
}

impl VirtioDevice for VirtioRngCore {
    fn device_id(&self) -> u32 {
        4
    }

    fn features_word(&self, sel: u32) -> u32 {
        // No device-specific feature bits; word 1 is VIRTIO_F_VERSION_1 only.
        if sel == 1 {
            1
        } else {
            0
        }
    }

    fn config_bytes(&self, _out: &mut Vec<u8>) {
        // virtio_rng has an empty config space.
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
        let mut completed = false;
        let _ = ring.drain(mem, |_head, chain| {
            // qemu fills only the chain's writable (device-writable) descriptors.
            let mut written: u32 = 0;
            for d in chain.iter() {
                // VIRTQ_DESC_F_WRITE = 2
                if d.flags & 2 == 0 || d.len == 0 {
                    continue;
                }
                // Zero-copy fast path: fill the guest pages directly when contiguous. Falls back
                // to the bounce buffer for fragmented descriptors. MEASURED: the guest issues one
                // 32-byte request per read(), so avoiding an allocation + copy per request matters.
                let n = if let Some(host) = mem.host_slice_mut(d.addr, d.len as usize) {
                    self.fill(host)
                } else {
                    let mut buf = vec![0u8; d.len as usize];
                    let n = self.fill(&mut buf);
                    if n > 0 && mem.write_bytes(d.addr, &buf[..n]).is_err() {
                        0
                    } else {
                        n
                    }
                };
                if n == 0 {
                    break;
                }
                written += n as u32;
            }
            completed = true;
            Some(written)
        });
        self.queues[0] = ring;
        completed
    }

    fn supports_packed(&self) -> bool {
        true
    }
    fn kind(&self) -> Option<&'static str> {
        Some("virtio-rng")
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
    use crate::hv::GuestMem;
    use crate::pci::PciDeviceInfo;
    use crate::virtio_core::{VirtioMmio, VirtioPci};
    use crate::virtio_dev::MmioVirtio;
    use vm_memory::{Bytes, GuestAddress, GuestMemoryMmap};

    fn mem() -> GuestMemoryMmap {
        GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x10_0000)]).unwrap()
    }

    #[test]
    fn golden_identity_features_config() {
        let d = VirtioRngCore::new();
        assert_eq!(d.device_id(), 4);
        assert_eq!(d.features_word(0), 0, "no device-specific features");
        assert_eq!(d.features_word(1), 1, "VERSION_1");
        let mut cfg = Vec::new();
        d.config_bytes(&mut cfg);
        assert!(cfg.is_empty(), "virtio-rng config space is empty");
        // PCI shape: modern id 0x1044, rev 1, class 0xff/0x00 (PCI_CLASS_OTHERS)
        let p = VirtioPci::new(VirtioRngCore::new(), 21);
        assert_eq!(p.vendor_id(), 0x1AF4);
        assert_eq!(p.device_id(), 0x1044);
        assert_eq!(p.revision(), 1);
        assert_eq!(p.subsystem_id(), 0x1044);
    }

    #[test]
    fn fills_writable_buffers_and_reports_length() {
        let m = mem();
        let mut d = VirtioRngCore::with_test_source(vec![0xab]);
        let mut ring = Ring::new();
        ring.set_num(8);
        ring.desc = 0x1000;
        ring.avail = 0x2000;
        ring.used = 0x3000;
        ring.set_ready(true);
        d.queues[0] = ring;
        // chain: desc0 (writable 16 bytes @0x4000) -> desc1 (writable 8 bytes @0x5000)
        let mut desc = [0u8; 32];
        desc[0..8].copy_from_slice(&0x4000u64.to_le_bytes());
        desc[8..12].copy_from_slice(&16u32.to_le_bytes());
        desc[12..14].copy_from_slice(&3u16.to_le_bytes()); // NEXT | WRITE
        desc[14..16].copy_from_slice(&1u16.to_le_bytes());
        desc[16..24].copy_from_slice(&0x5000u64.to_le_bytes());
        desc[24..28].copy_from_slice(&8u32.to_le_bytes());
        desc[28..30].copy_from_slice(&2u16.to_le_bytes()); // WRITE
        m.write_slice(&desc, GuestAddress(0x1000)).unwrap();
        m.write_slice(&1u16.to_le_bytes(), GuestAddress(0x2002)).unwrap();
        m.write_slice(&0u16.to_le_bytes(), GuestAddress(0x2004)).unwrap();
        m.write_slice(&0u16.to_le_bytes(), GuestAddress(0x3002)).unwrap();
        assert!(d.notify(0, &m));
        // used ring: id 0, len 24 (16+8), idx 1
        let mut used = [0u8; 8];
        m.read_slice(&mut used, GuestAddress(0x3004)).unwrap();
        assert_eq!(u32::from_le_bytes([used[0], used[1], used[2], used[3]]), 0);
        assert_eq!(u32::from_le_bytes([used[4], used[5], used[6], used[7]]), 24);
        let mut idx = [0u8; 2];
        m.read_slice(&mut idx, GuestAddress(0x3002)).unwrap();
        assert_eq!(u16::from_le_bytes(idx), 1);
        let mut b = [0u8; 16];
        m.read_slice(&mut b, GuestAddress(0x4000)).unwrap();
        assert!(b.iter().all(|&x| x == 0xab), "first buffer filled from the source");
        let mut b2 = [0u8; 8];
        m.read_slice(&mut b2, GuestAddress(0x5000)).unwrap();
        assert!(b2.iter().all(|&x| x == 0xab), "second buffer filled from the source");
    }

    #[test]
    fn mmio_wrapper_probe_registers() {
        let d = VirtioMmio::new(VirtioRngCore::new(), 30);
        let mut b = [0u8; 4];
        d.read(crate::virtio_mmio::MAGIC, &mut b);
        assert_eq!(u32::from_le_bytes(b), crate::virtio_mmio::MAGIC_VIRT);
        d.read(crate::virtio_mmio::DEVICE_ID, &mut b);
        assert_eq!(u32::from_le_bytes(b), 4);
        d.read(crate::virtio_mmio::QUEUE_NUM_MAX, &mut b);
        assert_eq!(u32::from_le_bytes(b), crate::virtio_ring::QUEUE_MAX as u32);
    }
}
