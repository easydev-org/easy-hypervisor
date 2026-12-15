//! Backend-neutral virtio-blk over the shared [`crate::virtio_ring::Ring`] and a **flat in-memory
//! disk**. This is the no_std-capable block device the easyos ring-3 VMM serves the guest's rootfs
//! from: the rootfs image is mapped as a region, `MmioBlk` reads sectors straight out of it into
//! guest descriptors. (The KVM path keeps its richer `virtio_blk.rs` with io_uring/O_DIRECT; this is
//! the portable model both can fall back to, and it is unit-tested on the host.)
//!
//! virtio-mmio transport register layout is handled by the caller (it maps MMIO writes into
//! [`VirtioBlkMmio::write`]); the queue walk + request service lives here so it is shared and testable.

use crate::hv::GuestMem;
use crate::virtio_ring::{self, Desc, Ring, QUEUE_MAX};

const VIRTIO_BLK_T_IN: u32 = 0; // read: device -> guest
const VIRTIO_BLK_T_OUT: u32 = 1; // write: guest -> device
const VIRTIO_BLK_T_FLUSH: u32 = 4;
const VIRTIO_BLK_T_GET_ID: u32 = 8;
const SECTOR: u64 = 512;

// virtio-mmio transport register offsets (virtio 1.2, same as virtio_blk.rs).
const MAGIC: u64 = 0x000;
const VERSION: u64 = 0x004;
const DEVICE_ID: u64 = 0x008;
const VENDOR_ID: u64 = 0x00c;
const DEVICE_FEATURES: u64 = 0x010;
const DEVICE_FEATURES_SEL: u64 = 0x014;
const DRIVER_FEATURES: u64 = 0x020;
const DRIVER_FEATURES_SEL: u64 = 0x024;
const QUEUE_SEL: u64 = 0x030;
const QUEUE_NUM_MAX: u64 = 0x034;
const QUEUE_NUM: u64 = 0x038;
const QUEUE_READY: u64 = 0x044;
const QUEUE_NOTIFY: u64 = 0x050;
const INTERRUPT_STATUS: u64 = 0x060;
const INTERRUPT_ACK: u64 = 0x064;
const STATUS: u64 = 0x070;
const QUEUE_DESC_LOW: u64 = 0x080;
const QUEUE_DESC_HIGH: u64 = 0x084;
const QUEUE_DRIVER_LOW: u64 = 0x090;
const QUEUE_DRIVER_HIGH: u64 = 0x094;
const QUEUE_DEVICE_LOW: u64 = 0x0a0;
const QUEUE_DEVICE_HIGH: u64 = 0x0a4;
const CONFIG_GENERATION: u64 = 0x0fc;
const CONFIG: u64 = 0x100; // virtio_blk_config: capacity(u64) @0, ... blk_size(u32) @20

// Feature bits we advertise: VERSION_1 (bit 32) so a modern driver takes the MMIO v2 path.
// Offer standard virtio-blk features FreeBSD's vtblk expects (harmless for Linux):
// SIZE_MAX(1), SEG_MAX(2), BLK_SIZE(6), FLUSH(9). Version1 set via FEATURES_HI bit0 (bit32).
const FEATURES_LO: u64 = (1 << 1) | (1 << 2) | (1 << 6) | (1 << 9);
const FEATURES_HI: u64 = 1 << 0; // bit 32 overall = VIRTIO_F_VERSION_1

/// A virtio-blk device over a flat disk image (`&[u8]`), serviced from the shared [`Ring`].
pub struct VirtioBlkMmio {
    ring: Ring,
    queue_sel: u32,
    device_features_sel: u32,
    driver_features_sel: u32,
    driver_features: u64,
    status: u32,
    interrupt_status: u32,
    config_generation: u32,
    /// Number of 512-byte sectors in the backing disk.
    capacity_sectors: u64,
    desc: u64,
    avail: u64,
    used: u64,
    last_avail: u16,
}

impl VirtioBlkMmio {
    pub fn new(disk_bytes: u64) -> Self {
        VirtioBlkMmio {
            ring: Ring::new(),
            queue_sel: 0,
            device_features_sel: 0,
            driver_features_sel: 0,
            driver_features: 0,
            status: 0,
            interrupt_status: 0,
            config_generation: 0,
            capacity_sectors: disk_bytes / SECTOR,
            desc: 0,
            avail: 0,
            used: 0,
            last_avail: 0,
        }
    }

    /// True if the device wants to assert its IRQ (the run loop clears via [`Self::ack_interrupt`]).
    pub fn irq_pending(&self) -> bool {
        self.interrupt_status & 1 != 0
    }
    pub fn ack_interrupt(&mut self) {
        self.interrupt_status = 0;
    }
    /// (next_avail, next_used) ring cursors — diagnostics only.
    pub fn indices(&self) -> (u16, u16) { self.ring.indices() }
    /// (avail_gpa, used_gpa, desc_gpa) — diagnostics.
    pub fn ring_addrs(&self) -> (u64, u64, u64) { (self.avail, self.used, self.desc) }

    /// Guest MMIO read at `offset` (little-endian `data.len()` bytes).
    pub fn read(&self, offset: u64, data: &mut [u8]) {
        let mut v: u64 = match offset {
            MAGIC => 0x7472_6976,        // "virt"
            VERSION => 2,                // modern MMIO
            DEVICE_ID => 2,              // block
            VENDOR_ID => 0,
            QUEUE_NUM_MAX => QUEUE_MAX as u64,
            QUEUE_READY => self.ring.ready as u64,
            INTERRUPT_STATUS => self.interrupt_status as u64,
            STATUS => self.status as u64,
            CONFIG_GENERATION => self.config_generation as u64,
            DEVICE_FEATURES => match self.device_features_sel {
                0 => FEATURES_LO,
                _ => FEATURES_HI,
            },
            _ if offset >= CONFIG => {
                // virtio_blk_config: capacity (u64) at 0, blk_size (u32) at 20.
                // virtio_blk_config: capacity(u64)@0, size_max(u32)@8, seg_max(u32)@12,
                // blk_size(u32)@20. NetBSD's vtblk rejects seg_max==0 ("Invalid SEG_MAX 0"), so a
                // real value for seg_max (and size_max, advertised via SIZE_MAX) is required.
                let off = offset - CONFIG;
                let word = |base_off: u64, val: u64| -> u64 {
                    if off >= base_off && off < base_off + 4 { val >> ((off - base_off) * 8) } else { 0 }
                };
                if off < 8 {
                    self.capacity_sectors >> (off * 8)
                } else if off >= 8 && off < 12 {
                    word(8, 0x0200_0000)      // size_max = 32 MiB (one request segment cap)
                } else if off >= 12 && off < 16 {
                    word(12, 128)             // seg_max = 128 segments
                } else if off >= 20 && off < 24 {
                    512 >> ((off - 20) * 8)   // blk_size = 512
                } else {
                    0
                }
            }
            _ => 0,
        };
        for b in data.iter_mut() {
            *b = (v & 0xff) as u8;
            v >>= 8;
        }
    }

    /// Guest MMIO write at `offset`.
    pub fn write(&mut self, offset: u64, data: &[u8]) {
        let mut v: u64 = 0;
        for (i, b) in data.iter().enumerate().take(8) {
            v |= (*b as u64) << (i * 8);
        }
        match offset {
            DEVICE_FEATURES_SEL => self.device_features_sel = v as u32,
            DRIVER_FEATURES_SEL => self.driver_features_sel = v as u32,
            DRIVER_FEATURES => {
                if self.driver_features_sel == 0 {
                    self.driver_features = (self.driver_features & !0xffff_ffff) | (v & 0xffff_ffff);
                } else {
                    self.driver_features = (self.driver_features & 0xffff_ffff) | (v << 32);
                }
            }
            QUEUE_SEL => self.queue_sel = v as u32,
            QUEUE_NUM => self.ring.set_num(v as u32),
            QUEUE_READY => {
                self.ring.set_ready(v != 0);
                if v == 0 {
                    self.desc = 0;
                    self.avail = 0;
                    self.used = 0;
                    self.last_avail = 0;
                }
            }
            QUEUE_DESC_LOW => self.desc = (self.desc & !0xffff_ffff) | (v & 0xffff_ffff),
            QUEUE_DESC_HIGH => self.desc = (self.desc & 0xffff_ffff) | (v << 32),
            QUEUE_DRIVER_LOW => self.avail = (self.avail & !0xffff_ffff) | (v & 0xffff_ffff),
            QUEUE_DRIVER_HIGH => self.avail = (self.avail & 0xffff_ffff) | (v << 32),
            QUEUE_DEVICE_LOW => self.used = (self.used & !0xffff_ffff) | (v & 0xffff_ffff),
            QUEUE_DEVICE_HIGH => self.used = (self.used & 0xffff_ffff) | (v << 32),
            INTERRUPT_ACK => self.interrupt_status &= !(v as u32),
            STATUS => {
                self.status = v as u32;
                if self.status == 0 {
                    // Device reset (virtio 4.2.2.2): the driver re-inits from QueueSel=0. Reset the
                    // whole queue state INCLUDING the ring's next_avail/next_used cursors. Without this,
                    // a driver that resets the device then re-publishes avail.idx from 0 finds our
                    // next_avail stuck at the old value, so its new requests are never consumed.
                    self.interrupt_status = 0;
                    self.driver_features = 0;
                    self.ring = crate::virtio_ring::Ring::new();
                    self.desc = 0; self.avail = 0; self.used = 0; self.last_avail = 0;
                }
            }
            QUEUE_NOTIFY => { /* serviced by the run loop via `service` */ }
            _ => {}
        }
    }

    /// Program the ring addresses from the last MMIO writes and service every available request
    /// against `disk`. Returns the number of requests completed (0 = nothing to do).
    pub fn service<M: GuestMem>(&mut self, mem: &M, disk: &mut [u8]) -> u32 {
        if !self.ring.ready || self.desc == 0 {
            return 0;
        }
        self.ring.desc = self.desc;
        self.ring.avail = self.avail;
        self.ring.used = self.used;
        let mut done = 0u32;
        let dp = disk.as_mut_ptr();
        let dlen = disk.len();
        let drained = self.ring.drain(mem, |_head, chain| {
            let d = unsafe { core::slice::from_raw_parts_mut(dp, dlen) };
            Some(serve(chain, mem, d))
        });
        done += drained.serviced;
        if drained.any_used {
            self.interrupt_status |= 1;
        }
        done
    }
}

/// Serve one descriptor chain: header, data buffers, status. Returns the used length.
fn serve<M: GuestMem>(chain: &[Desc], mem: &M, disk: &mut [u8]) -> u32 {
    if chain.len() < 2 {
        return 0;
    }
    let hdr = virtio_ring::read_desc_n::<M, 16>(mem, &chain[0]).unwrap_or([0u8; 16]);
    let req_type = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
    let sector = u64::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11], hdr[12], hdr[13], hdr[14], hdr[15]]);
    let status_desc = *chain.last().unwrap();
    let data = &chain[1..chain.len() - 1];
    let mut status = 0u8;
    let mut off = sector * SECTOR;
    match req_type {
        VIRTIO_BLK_T_IN => {
            // Zero-alloc: stream the disk bytes to the guest descriptor in a fixed 4 KiB stack
            // chunk. The no_std easyos allocator cannot reliably satisfy a single large (e.g. a
            // 32 KiB guest readahead) `Vec`, and when that allocation failed the request was never
            // completed — so a guest `read()` of a big (multi-block, indirect-mapped) file hung
            // forever while small single-block reads (open/exec of tiny files) worked. Copying in
            // bounded chunks needs no heap at all, so every request size completes.
            const CHUNK: usize = 4096;
            let mut chunk = [0u8; CHUNK];
            for d in data {
                let len = d.len as usize;
                let mut written = 0usize;
                while written < len {
                    let n = (len - written).min(CHUNK);
                    let start = off as usize;
                    let end = start.saturating_add(n);
                    if start < disk.len() {
                        let m = end.min(disk.len()) - start;
                        chunk[..m].copy_from_slice(&disk[start..start + m]);
                        for b in chunk[m..n].iter_mut() { *b = 0; } // short read past EOF -> zero fill
                    } else {
                        for b in chunk[..n].iter_mut() { *b = 0; }
                    }
                    let _ = mem.write_bytes(d.addr + written as u64, &chunk[..n]);
                    off += n as u64;
                    written += n;
                }
            }
        }
        VIRTIO_BLK_T_OUT => {
            // Real write: copy the guest's sector data into the (RAM-backed) disk buffer so a guest
            // that mounts its root read-write sees a consistent disk (writes ignored -> stale reads
            // -> init loops. ehyp-kvm's writable/overlay disk completes; match it here).
            for d in data {
                let len = d.len as usize;
                let start = off as usize;
                if start < disk.len() {
                    let m = (disk.len() - start).min(len);
                    let mut tmp = [0u8; 4096];
                    let mut done_w = 0usize;
                    while done_w < m {
                        let n = (m - done_w).min(tmp.len());
                        if mem.read_bytes(d.addr + done_w as u64, &mut tmp[..n]).is_ok() {
                            disk[start + done_w..start + done_w + n].copy_from_slice(&tmp[..n]);
                        }
                        done_w += n;
                    }
                }
                off += len as u64;
            }
        }
        VIRTIO_BLK_T_GET_ID => {
            // Return a NUL-terminated device serial in the data buffer (virtio spec 5.2.5). FreeBSD's
            // vtblk issues GET_ID at attach; returning an empty buffer made it log "IO error" and can
            // leave the disk half-initialized. Fill "easyos-vda" and zero the rest.
            const ID: &[u8] = b"easyos-vda";
            for d in data {
                let len = d.len as usize;
                let mut buf = [0u8; 256];
                let n = len.min(256);
                let c = ID.len().min(n);
                buf[..c].copy_from_slice(&ID[..c]);
                let _ = mem.write_bytes(d.addr, &buf[..n]);
            }
        }
        VIRTIO_BLK_T_FLUSH => {}
        _ => status = 2, // unsupported
    }
    let _ = mem.write_obj(status, status_desc.addr);
    if req_type == VIRTIO_BLK_T_IN {
        data.iter().map(|d| d.len).sum::<u32>() + 1
    } else if req_type == VIRTIO_BLK_T_GET_ID {
        11 // "easyos-vda\0"
    } else {
        1
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hv::HvError;

    /// Minimal in-memory GuestMem over a Vec for host tests.
    struct VecMem(alloc::vec::Vec<u8>);
    impl GuestMem for VecMem {
        fn write_u64(&self, gpa: u64, v: u64) -> Result<(), HvError> {
            self.write_bytes(gpa, &v.to_le_bytes())
        }
        fn write_bytes(&self, gpa: u64, b: &[u8]) -> Result<(), HvError> {
            let p = gpa as usize;
            if p + b.len() > self.0.len() { return Err(HvError::Unavailable("oob".into())); }
            // SAFETY: bounds-checked; test single-threaded.
            unsafe { core::ptr::copy_nonoverlapping(b.as_ptr(), (self.0.as_ptr() as *mut u8).add(p), b.len()) };
            Ok(())
        }
        fn write_u8(&self, gpa: u64, b: u8) -> Result<(), HvError> { self.write_bytes(gpa, &[b]) }
        fn read_bytes(&self, gpa: u64, out: &mut [u8]) -> Result<(), HvError> {
            let p = gpa as usize;
            if p + out.len() > self.0.len() { return Err(HvError::Unavailable("oob".into())); }
            out.copy_from_slice(&self.0[p..p + out.len()]);
            Ok(())
        }
        fn read_u8(&self, gpa: u64) -> Result<u8, HvError> { let mut b=[0u8;1]; self.read_bytes(gpa,&mut b)?; Ok(b[0]) }
        fn size(&self) -> u64 { self.0.len() as u64 }
    }

    // Build a ring in VecMem with one VIRTIO_BLK_T_IN request reading sector 0.
    fn setup_read(mem: &VecMem, desc: u64, avail: u64, used: u64, data_addr: u64, data_len: u32) {
        // header descriptor at 0 (read-only), data at 1 (write), status at 2 (write)
        let mut d = [0u8; 16];
        d[0..8].copy_from_slice(&0x1000u64.to_le_bytes()); // hdr addr
        d[8..12].copy_from_slice(&16u32.to_le_bytes());
        d[12..14].copy_from_slice(&1u16.to_le_bytes()); // F_NEXT
        d[14..16].copy_from_slice(&1u16.to_le_bytes());
        mem.write_bytes(desc, &d).unwrap();
        let mut d1 = [0u8; 16];
        d1[0..8].copy_from_slice(&data_addr.to_le_bytes());
        d1[8..12].copy_from_slice(&data_len.to_le_bytes());
        d1[12..14].copy_from_slice(&3u16.to_le_bytes()); // F_NEXT | F_WRITE
        d1[14..16].copy_from_slice(&2u16.to_le_bytes());
        mem.write_bytes(desc + 16, &d1).unwrap();
        let mut d2 = [0u8; 16];
        d2[0..8].copy_from_slice(&0x3000u64.to_le_bytes()); // status addr
        d2[8..12].copy_from_slice(&1u32.to_le_bytes());
        d2[12..14].copy_from_slice(&2u16.to_le_bytes()); // F_WRITE
        mem.write_bytes(desc + 32, &d2).unwrap();
        // header: T_IN, sector 0
        mem.write_bytes(0x1000, &0u32.to_le_bytes()).unwrap();
        mem.write_bytes(0x1008, &0u64.to_le_bytes()).unwrap();
        // avail: flags=0 idx=1 ring[0]=0
        mem.write_bytes(avail, &0u16.to_le_bytes()).unwrap();
        mem.write_bytes(avail + 2, &1u16.to_le_bytes()).unwrap();
        mem.write_bytes(avail + 4, &0u16.to_le_bytes()).unwrap();
        mem.write_bytes(used, &0u16.to_le_bytes()).unwrap();
        mem.write_bytes(used + 2, &0u16.to_le_bytes()).unwrap();
    }

    #[test]
    fn read_serves_sector_from_disk() {
        let mut disk = alloc::vec![0u8; 4096];
        disk[0] = 0xAB; disk[1] = 0xCD;
        let mem = VecMem(alloc::vec![0u8; 0x8000]);
        let (desc, avail, used) = (0x2000, 0x4000, 0x5000);
        setup_read(&mem, desc, avail, used, 0x6000, 512);
        let mut dev = VirtioBlkMmio::new(disk.len() as u64);
        dev.write(QUEUE_NUM, &16u32.to_le_bytes());
        dev.write(QUEUE_READY, &1u32.to_le_bytes());
        dev.write(QUEUE_DESC_LOW, &(desc as u32).to_le_bytes());
        dev.write(QUEUE_DRIVER_LOW, &(avail as u32).to_le_bytes());
        dev.write(QUEUE_DEVICE_LOW, &(used as u32).to_le_bytes());
        let n = dev.service(&mem, &disk);
        assert_eq!(n, 1, "one request serviced");
        let mut b = [0u8; 2];
        mem.read_bytes(0x6000, &mut b).unwrap();
        assert_eq!(b, [0xAB, 0xCD], "guest data buffer holds disk sector 0");
        assert_eq!(mem.read_u8(0x3000).unwrap(), 0, "status OK");
        assert_eq!(mem.read_obj::<u16>(used + 2).unwrap(), 1, "used.idx advanced");
    }

    #[test]
    fn config_reports_capacity() {
        let dev = VirtioBlkMmio::new(96 * 1024 * 1024);
        let mut b = [0u8; 8];
        dev.read(CONFIG, &mut b);
        assert_eq!(u64::from_le_bytes(b), 96 * 1024 * 1024 / 512, "capacity in sectors");
        let mut bs = [0u8; 4];
        dev.read(CONFIG + 20, &mut bs);
        assert_eq!(u32::from_le_bytes(bs), 512, "blk_size");
    }
}
