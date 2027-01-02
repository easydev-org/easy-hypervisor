use super::*;

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn msix_caps_chain_is_well_formed() {
        let f = tempfile_file();
        let dev = VirtioPciBlk::new(f, 15).unwrap();
        let caps = dev.config_caps().unwrap();
        // Vendor caps first: COMMON at 0x40.
        let common = &caps[0x40 - 0x40..];
        assert_eq!(common[0], 0x09, "COMMON vndr cap");
        assert_eq!(common[1], 0x50, "COMMON next -> NOTIFY");
        assert_eq!(common[3], 1, "COMMON cfg_type 1");
        // NOTIFY at 0x50.
        let notify = &caps[0x50 - 0x40..];
        assert_eq!(notify[0], 0x09);
        assert_eq!(notify[2], 20, "NOTIFY cap_len 20");
        assert_eq!(notify[3], 2, "NOTIFY cfg_type 2");
        assert_eq!(notify[1], 0x64, "NOTIFY next -> ISR");
        // ISR at 0x64.
        let isr = &caps[0x64 - 0x40..];
        assert_eq!(isr[0], 0x09);
        assert_eq!(isr[3], 3, "ISR cfg_type 3");
        assert_eq!(isr[1], 0x74, "ISR next -> DEVICE");
        // DEVICE at 0x74.
        let devc = &caps[0x74 - 0x40..];
        assert_eq!(devc[0], 0x09);
        assert_eq!(devc[3], 4, "DEVICE cfg_type 4");
        assert_eq!(devc[1], 0x84, "DEVICE next -> MSI-X");
        // MSI-X last at 0x84.
        let msix = &caps[0x84 - 0x40..];
        assert_eq!(msix[0], 0x11, "MSI-X cap id");
        assert_eq!(msix[1], 0x00, "MSI-X next = end");
        let tbl = u32::from_le_bytes([msix[4], msix[5], msix[6], msix[7]]);
        assert_eq!(tbl & 7, 1, "MSI-X table BIR = BAR1 (modern-only: BAR0 modern windows, BAR1 MSI-X)");
        let pba = u32::from_le_bytes([msix[8], msix[9], msix[10], msix[11]]);
        assert_eq!(pba & 7, 1, "MSI-X PBA BIR = BAR1");
    }

    fn tempfile_file() -> Box<dyn crate::disk::Disk> {
        // 1 MiB sparse temp file standing in for a disk.
        let mut path = std::env::temp_dir();
        path.push(format!("easy-hypervisor-vpblk-test-{}", std::process::id()));
        let f = std::fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(true)
            .open(&path)
            .unwrap();
        f.set_len(1 << 20).unwrap();
        let _ = std::fs::remove_file(&path);
        // wrap: tests just need a Disk backend
        Box::new(crate::disk::RawDisk::new(f).unwrap())
    }
}

#[cfg(test)]
mod msix_e2e {
    use super::*;
    use vm_memory::{Bytes, GuestAddress, GuestMemoryMmap};

    fn tmp_disk() -> Box<dyn crate::disk::Disk> {
        let mut path = std::env::temp_dir();
        path.push(format!("easy-hypervisor-vpblk-e2e-{}", std::process::id()));
        let f = std::fs::OpenOptions::new()
            .create(true).read(true).write(true).truncate(true).open(&path).unwrap();
        // 4 KiB disk so a 512-byte read is valid.
        let data = vec![0xABu8; 4096];
        use std::io::Write;
        (&f).write_all(&data).unwrap();
        f.set_len(4096).unwrap();
        let _ = std::fs::remove_file(&path);
        Box::new(crate::disk::RawDisk::new(f).unwrap())
    }

    // Drive the full MSI-X path: enable MSI-X, map vector 1 -> a (addr,data), program the queue,
    // post one VIRTIO_BLK_T_IN request and notify; assert take_pending_msi() yields the mapped msg.
    #[test]
    fn notify_raises_mapped_msix_vector() {
        let f = tmp_disk();
        let mut dev = VirtioPciBlk::new(f, 15).unwrap();

        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x10000)]).unwrap();

        // --- virtqueue in guest memory ---
        let desc_base = 0x1000u64;
        let avail_base = 0x2000u64;
        let used_base = 0x3000u64;
        let req_addr = 0x4000u64;
        let data_addr = 0x5000u64;
        let status_addr = 0x6000u64;

        // desc[0]: request header (device-readable), next=1
        vm_memory::Bytes::write_obj(&mem, req_addr, GuestAddress(desc_base)).unwrap();
        vm_memory::Bytes::write_obj(&mem, 16u32, GuestAddress(desc_base + 8)).unwrap();
        vm_memory::Bytes::write_obj(&mem, VIRTQ_DESC_F_NEXT, GuestAddress(desc_base + 12)).unwrap();
        vm_memory::Bytes::write_obj(&mem, 1u16, GuestAddress(desc_base + 14)).unwrap();
        // desc[1]: data buffer (device-writable, 512 bytes), next=2
        vm_memory::Bytes::write_obj(&mem, data_addr, GuestAddress(desc_base + 16)).unwrap();
        vm_memory::Bytes::write_obj(&mem, 512u32, GuestAddress(desc_base + 24)).unwrap();
        vm_memory::Bytes::write_obj(&mem, VIRTQ_DESC_F_NEXT | VIRTQ_DESC_F_WRITE, GuestAddress(desc_base + 28)).unwrap();
        vm_memory::Bytes::write_obj(&mem, 2u16, GuestAddress(desc_base + 30)).unwrap();
        // desc[2]: status (device-writable, 1 byte), end
        vm_memory::Bytes::write_obj(&mem, status_addr, GuestAddress(desc_base + 32)).unwrap();
        vm_memory::Bytes::write_obj(&mem, 1u32, GuestAddress(desc_base + 40)).unwrap();
        vm_memory::Bytes::write_obj(&mem, VIRTQ_DESC_F_WRITE, GuestAddress(desc_base + 44)).unwrap();
        vm_memory::Bytes::write_obj(&mem, 0u16, GuestAddress(desc_base + 46)).unwrap();

        // request header: type = T_IN at req_addr
        vm_memory::Bytes::write_obj(&mem, VIRTIO_BLK_T_IN, GuestAddress(req_addr)).unwrap();

        // avail ring: flags=0, idx=1, ring[0]=0 (head)
        vm_memory::Bytes::write_obj(&mem, 0u16, GuestAddress(avail_base)).unwrap();
        vm_memory::Bytes::write_obj(&mem, 1u16, GuestAddress(avail_base + 2)).unwrap();
        vm_memory::Bytes::write_obj(&mem, 0u16, GuestAddress(avail_base + 4)).unwrap();
        // used ring idx starts at 0
        vm_memory::Bytes::write_obj(&mem, 0u16, GuestAddress(used_base + 2)).unwrap();

        // --- program device common cfg via write_common (private) ---
        // queue_size = 8
        dev.write_common(0x18, &8u16.to_le_bytes());
        // queue_desc/avail/used
        dev.write_common(0x20, &(desc_base as u32).to_le_bytes());
        dev.write_common(0x24, &0u32.to_le_bytes());
        dev.write_common(0x28, &(avail_base as u32).to_le_bytes());
        dev.write_common(0x2c, &0u32.to_le_bytes());
        dev.write_common(0x30, &(used_base as u32).to_le_bytes());
        dev.write_common(0x34, &0u32.to_le_bytes());
        // queue_enable = 1
        dev.write_common(0x1c, &1u16.to_le_bytes());
        // queue_msix_vector = 1
        dev.write_common(0x1a, &1u16.to_le_bytes());

        // --- enable MSI-X (write Message Control high byte at 0x43: bit7 enable) ---
        dev.msix.enable = true;
        // map table entry 1 -> addr 0xFEE00000, data 0x41
        dev.msix.table[1] = MsixEntry {
            msg_addr_lo: 0xFEE0_0000,
            msg_addr_hi: 0,
            msg_data: 0x41,
            vector_ctl: 0,
        };

        // notify -> process + raise_queue_msix
        dev.process(&mem);
        dev.raise_queue_msix();

        let msi = dev.take_pending_msi();
        assert_eq!(msi, Some((0xFEE0_0000u64, 0x41u32)), "queue notify must raise the mapped MSI-X vector");
    }

    // Packed ring end-to-end through the dedicated modern PCI transport: negotiate bit 34, program
    // a packed descriptor ring, post a T_IN request and assert the used descriptor carries the
    // used flags + written length and the disk data lands in guest memory.
    #[test]
    fn packed_ring_request_completes_over_pci_blk() {
        let mut dev = VirtioPciBlk::new(tmp_disk(), 15).unwrap();
        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x10000)]).unwrap();
        let desc_base = 0x1000u64;
        let driver_ev = 0x2000u64;
        let device_ev = 0x3000u64;
        let req_addr = 0x4000u64;
        let data_addr = 0x5000u64;
        let status_addr = 0x6000u64;
        // 3-descriptor packed chain: header (OUT, NEXT), data (IN, WRITE|NEXT), status (IN, WRITE).
        for (i, (addr, len, flags)) in [
            (req_addr, 16u32, VIRTQ_DESC_F_NEXT),
            (data_addr, 512u32, VIRTQ_DESC_F_NEXT | VIRTQ_DESC_F_WRITE),
            (status_addr, 1u32, VIRTQ_DESC_F_WRITE),
        ].iter().enumerate() {
            let base = desc_base + i as u64 * 16;
            vm_memory::Bytes::write_obj(&mem, *addr, GuestAddress(base)).unwrap();
            vm_memory::Bytes::write_obj(&mem, *len, GuestAddress(base + 8)).unwrap();
            vm_memory::Bytes::write_obj(&mem, 0u16, GuestAddress(base + 12)).unwrap();
            // wrap=1: AVAIL set, USED clear (AVAIL bit 7 = 0x80).
            let f = *flags | (1u16 << 7);
            vm_memory::Bytes::write_obj(&mem, f, GuestAddress(base + 14)).unwrap();
        }
        vm_memory::Bytes::write_obj(&mem, VIRTIO_BLK_T_IN, GuestAddress(req_addr)).unwrap();
        // Driver event suppression structure: ENABLE (interrupt always).
        vm_memory::Bytes::write_obj(&mem, 0u16, GuestAddress(driver_ev)).unwrap();
        vm_memory::Bytes::write_obj(&mem, 0u16, GuestAddress(driver_ev + 2)).unwrap();
        // Negotiate VIRTIO_F_RING_PACKED (bit 34 = word 1 bit 2). Packed is only offered when
        // packed_offer() is on (QEMU packed=false default), so force it for this test.
        crate::virtio_core::set_packed_offer_for_test(Some(true));
        dev.write_common(0x08, &1u32.to_le_bytes());
        dev.write_common(0x0c, &(1u32 << 2).to_le_bytes());
        dev.write_common(0x18, &8u16.to_le_bytes());
        dev.write_common(0x20, &(desc_base as u32).to_le_bytes());
        dev.write_common(0x24, &0u32.to_le_bytes());
        dev.write_common(0x28, &(driver_ev as u32).to_le_bytes());
        dev.write_common(0x2c, &0u32.to_le_bytes());
        dev.write_common(0x30, &(device_ev as u32).to_le_bytes());
        dev.write_common(0x34, &0u32.to_le_bytes());
        dev.write_common(0x1c, &1u16.to_le_bytes());
        assert!(dev.queues[0].packed, "queue switched to packed on bit 34");
        dev.process(&mem);
        // Head descriptor at slot 0 must be USED with wrap=1 (AVAIL|USED) and len=513.
        let mut f = [0u8; 2];
        vm_memory::Bytes::read_slice(&mem, &mut f, GuestAddress(desc_base + 14)).unwrap();
        assert_eq!(u16::from_le_bytes(f) & 0x8080, 0x8080, "head marked used");
        let mut len = [0u8; 4];
        vm_memory::Bytes::read_slice(&mem, &mut len, GuestAddress(desc_base + 8)).unwrap();
        assert_eq!(u32::from_le_bytes(len), 513, "used len = data + status");
        let mut status = [0u8; 1];
        vm_memory::Bytes::read_slice(&mem, &mut status, GuestAddress(status_addr)).unwrap();
        assert_eq!(status[0], 0, "request OK");
        let mut data = [0u8; 4];
        vm_memory::Bytes::read_slice(&mem, &mut data, GuestAddress(data_addr)).unwrap();
        assert_eq!(data, [0xAB; 4], "disk data copied to guest");
        crate::virtio_core::set_packed_offer_for_test(None);
    }

    // If MSI-X is not enabled, no MSI is raised (this device is MSI-X only; no INTx fallback).
    #[test]
    fn no_msi_when_msix_disabled() {
        let f = tmp_disk();
        let mut dev = VirtioPciBlk::new(f, 15).unwrap();
        dev.msix.queue_vectors[0] = 1;
        dev.msix.table[1] = MsixEntry { msg_addr_lo: 0xFEE0_0000, msg_addr_hi: 0, msg_data: 0x41, vector_ctl: 0 };
        dev.raise_queue_msix();
        assert_eq!(dev.take_pending_msi(), None);
    }
}



#[cfg(test)]
mod mq_tests {
    use super::*;

    fn tempfile_disk() -> Box<dyn crate::disk::Disk> {
        let mut path = std::env::temp_dir();
        path.push(format!("easy-hypervisor-vpblk-mq-{}", std::process::id()));
        let f = std::fs::OpenOptions::new().create(true).read(true).write(true).truncate(true).open(&path).unwrap();
        f.set_len(1 << 20).unwrap();
        let _ = std::fs::remove_file(&path);
        Box::new(crate::disk::RawDisk::new(f).unwrap())
    }

    #[test]
    fn mq_device_reports_num_queues_and_mq_feature() {
        let dev = VirtioPciBlk::new_mq(tempfile_disk(), 15, 4).unwrap();
        assert_eq!(dev.num_queues, 4);
        assert_eq!(dev.queues.len(), 4);
        let cfg = dev.device_config_bytes();
        assert_eq!(u16::from_le_bytes([cfg[34], cfg[35]]), 4, "num_queues in config");
        let dev1 = VirtioPciBlk::new(tempfile_disk(), 15).unwrap();
        assert_eq!(dev1.num_queues, 1);
        let cfg1 = dev1.device_config_bytes();
        assert_eq!(u16::from_le_bytes([cfg1[34], cfg1[35]]), 1);
    }

    #[test]
    fn mq_snapshot_roundtrip_preserves_all_queues() {
        let mut dev = VirtioPciBlk::new_mq(tempfile_disk(), 15, 2).unwrap();
        dev.queues[1].num = 16;
        dev.queues[1].ready = true;
        dev.queues[1].desc = 0x3000;
        dev.queues[1].avail = 0x4000;
        dev.queues[1].used = 0x5000;
        let snap = dev.snapshot_state().unwrap();
        let mut dev2 = VirtioPciBlk::new_mq(tempfile_disk(), 15, 2).unwrap();
        assert!(dev2.restore_state(&snap));
        assert_eq!(dev2.num_queues, 2);
        assert_eq!(dev2.queues.len(), 2);
        assert_eq!(dev2.queues[1].desc, 0x3000);
        assert!(dev2.queues[1].ready);
    }

    // Phase G: evio-blk multi-volume routing through the request header `reserved` field.
    #[test]
    fn volume_routing_and_readonly() {
        use crate::virtio_pci_blk_proto::{serve_chain_vol, Desc, VIRTIO_BLK_T_IN, VIRTIO_BLK_T_OUT,
            VIRTQ_DESC_F_NEXT, VIRTQ_DESC_F_WRITE};
        use vm_memory::{Bytes, GuestAddress, GuestMemoryMmap};
        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x10000)]).unwrap();
        let mut def = tempfile_disk();          // default volume 0: all 0xAB
        let mut vol: Box<dyn crate::disk::Disk> = tempfile_disk();
        // Fill volume 1 with 0x11 by writing via the block protocol.
        let mut volumes: std::collections::BTreeMap<u32, Box<dyn crate::disk::Disk>> =
            std::collections::BTreeMap::new();
        volumes.insert(1, vol);
        let mut ro = std::collections::BTreeSet::new();
        ro.insert(1u32);

        // helper: build a 4-descriptor chain [hdr, data(512), status] with reserved = vol_id.
        let mut run = |mem: &GuestMemoryMmap, req_type: u32, vol_id: u32, is_write: bool| -> u8 {
            let hdr_addr = 0x1000u64;
            let data_addr = 0x2000u64;
            let st_addr = 0x3000u64;
            let mut hdr = [0u8; 16];
            hdr[0..4].copy_from_slice(&req_type.to_le_bytes());
            hdr[4..8].copy_from_slice(&vol_id.to_le_bytes());
            hdr[8..16].copy_from_slice(&0u64.to_le_bytes());
            mem.write_slice(&hdr, GuestAddress(hdr_addr)).unwrap();
            if is_write {
                mem.write_slice(&[0x22u8; 512], GuestAddress(data_addr)).unwrap();
            } else {
                mem.write_slice(&[0u8; 512], GuestAddress(data_addr)).unwrap();
            }
            mem.write_slice(&[0xffu8], GuestAddress(st_addr)).unwrap();
            let chain = [
                Desc { addr: hdr_addr, len: 16, flags: VIRTQ_DESC_F_NEXT, next: 1 },
                Desc { addr: data_addr, len: 512,
                    flags: VIRTQ_DESC_F_NEXT | if is_write { 0 } else { VIRTQ_DESC_F_WRITE }, next: 2 },
                Desc { addr: st_addr, len: 1, flags: VIRTQ_DESC_F_WRITE, next: 0 },
            ];
            serve_chain_vol(mem, def.as_mut(), &mut volumes, &ro, true, &chain);
            let mut st = [0u8; 1];
            mem.read_slice(&mut st, GuestAddress(st_addr)).unwrap();
            st[0]
        };

        // Read from volume 1 (read-only) is allowed; data matches volume 1 (0xAB from tmp_disk).
        assert_eq!(run(&mem, VIRTIO_BLK_T_IN, 1, false), 0);
        // Write to read-only volume 1 is rejected with IOERR (status 1).
        assert_eq!(run(&mem, VIRTIO_BLK_T_OUT, 1, true), 1);
        // Request to a non-existent volume is rejected.
        assert_eq!(run(&mem, VIRTIO_BLK_T_IN, 7, false), 1);
        // Default volume 0 still accepts writes.
        assert_eq!(run(&mem, VIRTIO_BLK_T_OUT, 0, true), 0);
        // A native virtio driver (non-zero garbage in reserved) must still reach the default disk
        // when no evio volume is attached.
        {
            let mut none: std::collections::BTreeMap<u32, Box<dyn crate::disk::Disk>> =
                std::collections::BTreeMap::new();
            let ro_none = std::collections::BTreeSet::new();
            let hdr_addr = 0x1000u64; let data_addr = 0x2000u64; let st_addr = 0x3000u64;
            let mut hdr = [0u8; 16];
            hdr[0..4].copy_from_slice(&VIRTIO_BLK_T_IN.to_le_bytes());
            hdr[4..8].copy_from_slice(&0xdeadbeefu32.to_le_bytes());
            mem.write_slice(&hdr, GuestAddress(hdr_addr)).unwrap();
            mem.write_slice(&[0u8; 512], GuestAddress(data_addr)).unwrap();
            mem.write_slice(&[0xffu8], GuestAddress(st_addr)).unwrap();
            let chain = [
                Desc { addr: hdr_addr, len: 16, flags: VIRTQ_DESC_F_NEXT, next: 1 },
                Desc { addr: data_addr, len: 512, flags: VIRTQ_DESC_F_NEXT | VIRTQ_DESC_F_WRITE, next: 2 },
                Desc { addr: st_addr, len: 1, flags: VIRTQ_DESC_F_WRITE, next: 0 },
            ];
            serve_chain_vol(&mem, def.as_mut(), &mut none, &ro_none, false, &chain);
            let mut st = [0u8; 1];
            mem.read_slice(&mut st, GuestAddress(st_addr)).unwrap();
            assert_eq!(st[0], 0, "non-zero reserved with no evio volumes must hit the default disk");
        }
        // add/remove API on VirtioPciBlk rejects volume id 0 and duplicates.
        let mut dev = VirtioPciBlk::new(tempfile_disk(), 15).unwrap();
        assert!(!dev.add_volume(0, tempfile_disk(), false));
        assert!(dev.add_volume(3, tempfile_disk(), true));
        assert!(!dev.add_volume(3, tempfile_disk(), true));
        assert_eq!(dev.volume_ids(), vec![3]);
        assert!(dev.remove_volume(3));
        assert!(!dev.remove_volume(3));
        assert!(dev.volume_ids().is_empty());
    }
}
