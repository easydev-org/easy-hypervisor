//! Shared virtio-blk protocol pieces for the two PCI transports.
//!
//! `virtio_pci_blk.rs` (modern-only 0x1042) and `virtio_pci_blk_legacy.rs` (transitional qemu
//! 0x1001) present different PCI shapes (BAR layout, 0x98 capability chain, legacy 0.9.5 I/O
//! window) but implement the exact same virtio-blk device contract: feature words, config space,
//! descriptor-chain walking (split + indirect), and request execution. This module owns that
//! protocol once; the devices keep only their transport state and layout quirks.

use crate::disk::Disk;
use crate::hv::GuestMem;
use crate::virtio_ring;

pub(crate) const SECTOR: u64 = 512;

// virtio-blk feature bits (same set as the mmio transport).
pub(crate) const BLK_F_SEG_MAX: u32 = 2;
pub(crate) const BLK_F_GEOMETRY: u32 = 4;
pub(crate) const BLK_F_BLK_SIZE: u32 = 6;
pub(crate) const BLK_F_FLUSH: u32 = 9;
pub(crate) const BLK_F_TOPOLOGY: u32 = 10;
pub(crate) const BLK_F_DISCARD: u32 = 13;
pub(crate) const BLK_F_CONFIG_WCE: u32 = 11;
pub(crate) const VIRTIO_F_INDIRECT_DESC: u32 = 28;

pub(crate) const VIRTIO_BLK_T_IN: u32 = 0;
pub(crate) const VIRTIO_BLK_T_OUT: u32 = 1;
pub(crate) const VIRTIO_BLK_T_FLUSH: u32 = 4;
pub(crate) const VIRTIO_BLK_T_DISCARD: u32 = 11;
pub(crate) const VIRTIO_BLK_T_GET_ID: u32 = 8;

pub(crate) const VIRTQ_DESC_F_NEXT: u16 = 1;
pub(crate) const VIRTQ_DESC_F_WRITE: u16 = 2;
pub(crate) const VIRTQ_DESC_F_INDIRECT: u16 = 4;

/// One virtqueue descriptor, in transport-independent form.
#[derive(Clone, Copy, Default)]
pub(crate) struct Desc {
    pub(crate) addr: u64,
    pub(crate) len: u32,
    pub(crate) flags: u16,
    pub(crate) next: u16,
}

/// Device feature word `sel` for a modern virtio-blk function.
///
/// `num_queues > 1` advertises VIRTIO_BLK_F_MQ; `iommu` advertises VIRTIO_F_ACCESS_PLATFORM;
/// `packed` advertises VIRTIO_F_RING_PACKED (the modern-only transport supports it, the
/// transitional device does not).
pub(crate) fn device_features(sel: u32, num_queues: u16, iommu: bool, packed: bool) -> u32 {
    match sel {
        0 => {
            // QEMU DEFINE_VIRTIO_COMMON_FEATURES (NOTIFY_ON_EMPTY 24, ANY_LAYOUT 27,
            // RING_INDIRECT_DESC 28, RING_EVENT_IDX 29) + the QEMU virtio-blk default set.
            crate::virtio_core::common_features_word0()
                | (1u32 << BLK_F_SEG_MAX)
                | (1u32 << BLK_F_GEOMETRY)
                | (1u32 << BLK_F_BLK_SIZE)
                | (1u32 << BLK_F_FLUSH)
                | (1u32 << BLK_F_TOPOLOGY)
                | (1u32 << BLK_F_DISCARD)
                | (1u32 << BLK_F_CONFIG_WCE)
                | if num_queues > 1 { 1u32 << 12 } else { 0 } // VIRTIO_BLK_F_MQ
        }
        1 => {
            let mut w = 1u32; // VIRTIO_F_VERSION_1
            if packed {
                w |= 1 << 2; // VIRTIO_F_RING_PACKED (bit 34)
            }
            if iommu {
                w |= 1 << 1; // VIRTIO_F_ACCESS_PLATFORM (bit 33)
            }
            // evio dual-mode extension bits (ignored unless the evio driver negotiates them).
            w |= crate::virtio_core::evio_offer();
            w
        }
        _ => 0,
    }
}

/// Legacy 0.9.5 device features (blk bitmask, no modern-only VERSION_1 bit 32).
pub(crate) fn legacy_device_features() -> u64 {
    (1u64 << BLK_F_SEG_MAX)
        | (1u64 << BLK_F_GEOMETRY)
        | (1u64 << BLK_F_BLK_SIZE)
        | (1u64 << BLK_F_FLUSH)
        | (1u64 << BLK_F_TOPOLOGY)
        | (1u64 << BLK_F_DISCARD)
        | (1u64 << BLK_F_CONFIG_WCE)
}

/// The 48-byte `struct virtio_blk_config` image shared by both PCI transports and the mmio one.
pub(crate) fn device_config_bytes(capacity_sectors: u64, wce: bool, num_queues: u16) -> Vec<u8> {
    let mut c = vec![0u8; 48];
    c[0..8].copy_from_slice(&capacity_sectors.to_le_bytes());
    c[12..16].copy_from_slice(&126u32.to_le_bytes()); // seg_max
    c[20..24].copy_from_slice(&512u32.to_le_bytes()); // blk_size
    c[32] = if wce { 1 } else { 0 };
    c[34..36].copy_from_slice(&num_queues.to_le_bytes()); // num_queues (MQ)
    c[36..40].copy_from_slice(&32768u32.to_le_bytes()); // max_discard_sectors
    c[40..44].copy_from_slice(&1u32.to_le_bytes()); // max_discard_seg
    c[44..48].copy_from_slice(&1u32.to_le_bytes()); // discard_sector_alignment
    c
}

/// Apply a driver-features word write for the selected feature word (0 = low, 1 = high).
pub(crate) fn apply_driver_features(driver_features: u64, select: u32, word: u32) -> u64 {
    if select == 0 {
        (driver_features & !0xffff_ffff) | word as u64
    } else {
        (driver_features & 0xffff_ffff) | ((word as u64) << 32)
    }
}

pub(crate) fn read_desc<M: GuestMem>(mem: &M, desc_base: u64, idx: u16) -> Desc {
    let base = desc_base + (idx as u64) * 16;
    let mut b = [0u8; 16];
    mem.read_bytes(base, &mut b).ok();
    Desc {
        addr: virtio_ring::le_u64(&b, 0).unwrap_or(0),
        len: virtio_ring::le_u32(&b, 8).unwrap_or(0),
        flags: virtio_ring::le_u16(&b, 12).unwrap_or(0),
        next: virtio_ring::le_u16(&b, 14).unwrap_or(0),
    }
}

/// Walk the (possibly indirect) descriptor chain starting at `head`.
pub(crate) fn collect_chain<M: GuestMem>(mem: &M, desc_base: u64, head: u16) -> Vec<Desc> {
    let mut chain = Vec::new();
    let mut idx = head;
    let mut guard = 0;
    loop {
        guard += 1;
        if guard > 512 {
            break;
        }
        let d = read_desc(mem, desc_base, idx);
        if d.flags & VIRTQ_DESC_F_INDIRECT != 0 {
            // The indirect descriptor points at an array of count = len/16 descriptors. The
            // USED entries form a chain starting at index 0 and are linked by NEXT; the
            // remaining array slots are unused garbage. Walk the chain (do NOT push all
            // count slots -- that fed unused entries to the block I/O path as bogus data
            // descriptors and corrupted large transfers such as savecore's core dump).
            let count = (d.len / 16) as u16;
            let mut j: u16 = 0;
            let mut inner_guard = 0;
            loop {
                inner_guard += 1;
                if inner_guard > count || chain.len() >= 512 {
                    break;
                }
                let mut b = [0u8; 16];
                if mem
                    .read_bytes(d.addr + (j as u64) * 16, &mut b)
                    .is_err()
                {
                    break;
                }
                let e = Desc {
                    addr: virtio_ring::le_u64(&b, 0).unwrap_or(0),
                    len: virtio_ring::le_u32(&b, 8).unwrap_or(0),
                    flags: virtio_ring::le_u16(&b, 12).unwrap_or(0),
                    next: virtio_ring::le_u16(&b, 14).unwrap_or(0),
                };
                chain.push(e);
                if e.flags & VIRTQ_DESC_F_NEXT == 0 {
                    break;
                }
                j = e.next;
                if j >= count {
                    break;
                }
            }
            break;
        }
        chain.push(d);
        if d.flags & VIRTQ_DESC_F_NEXT == 0 {
            break;
        }
        idx = d.next;
    }
    chain
}

/// Serve one descriptor chain against `disk`; returns the used-ring "len" (bytes written to
/// guest-writable buffers: data-in bytes + status for IN, just status otherwise).
pub(crate) fn serve_chain<M: GuestMem>(mem: &M, disk: &mut dyn Disk, chain: &[Desc]) -> u32 {
    serve_chain_vol(mem, disk, &mut std::collections::BTreeMap::new(), &std::collections::BTreeSet::new(), false, chain)
}

/// Serve one chain selecting the evio volume from the request header's `reserved` field
/// (0 = the default `disk`). Volume ids come from evio-channel VOLUME_ADD/REMOVE; a request to a
/// missing volume, or a write to a read-only volume, completes with status IOERR.
///
/// `evio` is true when the guest driver negotiated the evio-managed feature bit. Only then is a
/// non-zero `reserved` field a volume id that must resolve (even when no evio volume is currently
/// attached: after VOLUME_REMOVE the removed id must answer IOERR, not fall back to the default
/// disk). Native virtio drivers never negotiate it and may put non-zero garbage in `reserved`;
/// their requests always go to the default disk unless an evio volume table is attached.
pub(crate) fn serve_chain_vol<M: GuestMem>(
    mem: &M,
    default_disk: &mut dyn Disk,
    volumes: &mut std::collections::BTreeMap<u32, Box<dyn Disk>>,
    readonly: &std::collections::BTreeSet<u32>,
    evio: bool,
    chain: &[Desc],
) -> u32 {
    if chain.len() < 2 {
        return 0;
    }
    let mut hdr = [0u8; 16];
    mem.read_bytes(chain[0].addr, &mut hdr).ok();
    let Some(req_type) = virtio_ring::le_u32(&hdr, 0) else {
        return 0;
    };
    let vol = virtio_ring::le_u32(&hdr, 4).unwrap_or(0);
    let Some(status_desc) = chain.last().copied() else {
        return 0;
    };
    let data_descs = &chain[1..chain.len() - 1];
    // Only the evio driver uses the header reserved field as a volume id. Native virtio
    // drivers (e.g. AppleVirtIOBlockStorageDevice on macOS) put non-zero garbage there; when the
    // evio-managed bit is not negotiated and no evio volume is attached the request must stay on
    // the default disk (standard virtio).
    let route_vol = vol != 0 && (evio || !volumes.is_empty());
    if route_vol {
        let is_write = matches!(
            req_type,
            VIRTIO_BLK_T_OUT | VIRTIO_BLK_T_FLUSH | VIRTIO_BLK_T_DISCARD
        );
        let ok = volumes.contains_key(&vol) && !(is_write && readonly.contains(&vol));
        if !ok {
            if status_desc.flags & VIRTQ_DESC_F_WRITE != 0 {
                let _ = mem.write_obj(1u8, status_desc.addr);
            }
            return 1;
        }
    }
    // Split borrow: look up the selected volume, fall back to the default disk.
    if !route_vol {
        return serve_chain_impl(mem, default_disk, chain, &hdr, req_type);
    }
    match volumes.get_mut(&vol) {
        Some(vd) => serve_chain_impl(mem, vd.as_mut(), chain, &hdr, req_type),
        None => 1,
    }
}

fn serve_chain_impl<M: GuestMem>(
    mem: &M,
    disk: &mut dyn Disk,
    chain: &[Desc],
    hdr: &[u8; 16],
    req_type: u32,
) -> u32 {
    let Some(sector) = virtio_ring::le_u64(hdr, 8) else {
        return 0;
    };
    let Some(status_desc) = chain.last().copied() else {
        return 0;
    };
    let data_descs = &chain[1..chain.len() - 1];
    let mut status: u8 = 0;
    match req_type {
        VIRTIO_BLK_T_IN => {
            let mut off = sector * SECTOR;
            'outer_in: for d in data_descs {
                let dlen = d.len as usize;
                // ZERO-COPY: read straight into the guest pages backing this descriptor when
                // the backend exposes a contiguous host view (same fast path as VirtioBlkMmio);
                // fall back to a bounce buffer only for fragmented descriptors.
                if let Some(host) = mem.host_slice_mut(d.addr, dlen) {
                    if disk.read_into(host, off).is_err() {
                        status = 1;
                        break 'outer_in;
                    }
                } else {
                    let mut buf = vec![0u8; dlen];
                    if disk.read_into(&mut buf, off).is_err() {
                        status = 1;
                        break 'outer_in;
                    }
                    if mem.write_bytes(d.addr, &buf).is_err() {
                        status = 1;
                        break 'outer_in;
                    }
                }
                off += d.len as u64;
            }
        }
        VIRTIO_BLK_T_OUT => {
            let mut off = sector * SECTOR;
            'outer_out: for d in data_descs {
                let dlen = d.len as usize;
                if let Some(host) = mem.host_slice(d.addr, dlen) {
                    if disk.write_from(host, off).is_err() {
                        status = 1;
                        break 'outer_out;
                    }
                } else {
                    let mut buf = vec![0u8; dlen];
                    if mem.read_bytes(d.addr, &mut buf).is_err() {
                        status = 1;
                        break 'outer_out;
                    }
                    if disk.write_from(&buf, off).is_err() {
                        status = 1;
                        break 'outer_out;
                    }
                }
                off += d.len as u64;
            }
        }
        VIRTIO_BLK_T_FLUSH => {
            let _ = disk.sync();
        }
        VIRTIO_BLK_T_DISCARD => {
            for d in data_descs {
                let n = (d.len / 16) as usize;
                for i in 0..n {
                    let mut rec = [0u8; 16];
                    if mem
                        .read_bytes(d.addr + (i as u64) * 16, &mut rec)
                        .is_err()
                    {
                        break;
                    }
                    let Some(sec) = virtio_ring::le_u64(&rec, 0) else {
                        break;
                    };
                    let Some(num) = virtio_ring::le_u32(&rec, 8) else {
                        break;
                    };
                    // Best-effort discard; the Disk backend holes-punches or ignores. qcow2 keeps
                    // its allocation map consistent; raw fallocates PUNCH_HOLE.
                    let _ = disk.discard(sec * SECTOR, num as u64 * SECTOR);
                }
            }
        }
        VIRTIO_BLK_T_GET_ID => {
            // Return a 20-byte device serial (virtio-blk spec: max 20 bytes, no NUL required).
            // FreeBSD's vtblk calls this during attach; returning UNSUPP makes it log
            // "error getting device identifier" and (in some paths) retry. Give it a stable id.
            if let Some(d) = data_descs.first() {
                let id = b"easy-hypervisor-vblk0";
                let mut buf = vec![0u8; d.len as usize];
                let n = id.len().min(buf.len());
                buf[..n].copy_from_slice(&id[..n]);
                let _ = mem.write_bytes(d.addr, &buf);
            }
        }
        _ => status = 2,
    }
    if status_desc.flags & VIRTQ_DESC_F_WRITE != 0 {
        let _ = mem.write_obj(status, status_desc.addr);
    }
    if req_type == VIRTIO_BLK_T_IN {
        data_descs.iter().map(|d| d.len).sum::<u32>() + 1
    } else {
        1
    }
}
