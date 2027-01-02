use super::*;

#[cfg(test)]
mod tests {
    use super::*;
    use vm_memory::{GuestAddress, GuestMemoryMmap};

    fn dev() -> VirtioBlkMmio {
        // An empty temp file used as the backing disk; capacity is irrelevant to register semantics.
        let f = std::fs::File::create(
            std::env::temp_dir().join(format!("easy-hypervisor-vblk-test-{}.img", std::process::id())),
        )
        .unwrap();
        VirtioBlkMmio::new(Box::new(crate::disk::RawDisk::new(f).unwrap()), 12).unwrap()
    }

    fn mem() -> GuestMemoryMmap {
        GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x10_0000)]).unwrap()
    }

    fn wr(d: &mut VirtioBlkMmio, off: u64, v: u32, m: &GuestMemoryMmap) {
        d.write(off, &v.to_le_bytes(), m);
    }
    fn rd(d: &VirtioBlkMmio, off: u64) -> u32 {
        let mut b = [0u8; 4];
        d.read(off, &mut b);
        u32::from_le_bytes(b)
    }

    #[test]
    fn magic_version_device_id() {
        let d = dev();
        assert_eq!(rd(&d, MAGIC), MAGIC_VIRT);
        assert_eq!(rd(&d, VERSION), 2); // modern (spec 1.2) transport
        assert_eq!(rd(&d, DEVICE_ID), DEVICE_ID_BLOCK);
    }

    #[test]
    fn version_1_feature_offered_in_word1() {
        let mut d = dev();
        let m = mem();
        wr(&mut d, DEVICE_FEATURES_SEL, 1, &m);
        assert_eq!(
            rd(&d, DEVICE_FEATURES) & 1,
            1,
            "VIRTIO_F_VERSION_1 (bit 32) offered"
        );
    }

    #[test]
    fn queue_ready_zero_resets_queue_state() {
        let mut d = dev();
        let m = mem();
        // Program a queue fully.
        wr(&mut d, QUEUE_DESC_LOW, 0x1000, &m);
        wr(&mut d, QUEUE_DESC_HIGH, 0, &m);
        wr(&mut d, QUEUE_DRIVER_LOW, 0x2000, &m);
        wr(&mut d, QUEUE_DEVICE_LOW, 0x3000, &m);
        wr(&mut d, QUEUE_NUM, 16, &m);
        wr(&mut d, QUEUE_READY, 1, &m);
        assert!(d.queues[0].ready);
        assert_eq!(d.queues[0].desc, 0x1000);
        // Writing 0 to QueueReady must reset addresses and ready state (spec 4.2.3.4).
        wr(&mut d, QUEUE_READY, 0, &m);
        assert!(!d.queues[0].ready, "ready cleared");
        assert_eq!(d.queues[0].desc, 0, "desc address reset");
        assert_eq!(d.queues[0].avail, 0, "avail address reset");
        assert_eq!(d.queues[0].used, 0, "used address reset");
        assert_eq!(d.queues[0].num, 0, "queue size reset");
    }

    #[test]
    fn status_zero_resets_device() {
        let mut d = dev();
        let m = mem();
        wr(&mut d, QUEUE_DESC_LOW, 0x1000, &m);
        wr(&mut d, QUEUE_READY, 1, &m);
        wr(&mut d, STATUS, 0x0f, &m); // ACK|DRIVER|DRIVER_OK|FEATURES_OK
        assert_eq!(rd(&d, STATUS), 0x0f, "status reads back");
        wr(&mut d, STATUS, 0, &m); // reset
        assert_eq!(rd(&d, STATUS), 0, "status cleared");
        assert!(!d.queues[0].ready, "queue reset on device reset");
    }

    #[test]
    fn feature_word0_matches_qemu_modern_set() {
        let mut d = dev();
        let m = mem();
        wr(&mut d, DEVICE_FEATURES_SEL, 0, &m);
        let f = rd(&d, DEVICE_FEATURES);
        for bit in [
            BLK_F_SEG_MAX,
            BLK_F_GEOMETRY,
            BLK_F_BLK_SIZE,
            BLK_F_FLUSH,
            BLK_F_TOPOLOGY,
        ] {
            assert_ne!(f & (1 << bit), 0, "feature bit {bit} offered");
        }
        // Exactly those bits (no RO/MQ/DISCARD/WRITE_ZEROES/SCSI on this minimal device).
        assert_ne!(
            f & (1 << VIRTIO_F_INDIRECT_DESC),
            0,
            "INDIRECT_DESC offered"
        );
        assert_ne!(f & (1 << BLK_F_DISCARD), 0, "DISCARD offered");
        assert_ne!(f & (1 << BLK_F_CONFIG_WCE), 0, "CONFIG_WCE offered");
        // QEMU DEFINE_VIRTIO_COMMON_FEATURES (NOTIFY_ON_EMPTY 24, ANY_LAYOUT 27,
        // RING_INDIRECT_DESC 28, RING_EVENT_IDX 29) + the device-specific set.
        let expect = crate::virtio_core::common_features_word0()
            | (1u32 << BLK_F_SEG_MAX)
            | (1u32 << BLK_F_GEOMETRY)
            | (1u32 << BLK_F_BLK_SIZE)
            | (1u32 << BLK_F_FLUSH)
            | (1u32 << BLK_F_TOPOLOGY)
            | (1u32 << BLK_F_DISCARD)
            | (1u32 << BLK_F_CONFIG_WCE);
        assert_eq!(f, expect, "exact feature word 0");
    }

    #[test]
    fn config_space_matches_qemu_layout() {
        // Backing file sized to a known number of 512-byte sectors.
        let path =
            std::env::temp_dir().join(format!("easy-hypervisor-vblk-cfg-{}.img", std::process::id()));
        let f = std::fs::File::create(&path).unwrap();
        f.set_len(4096).unwrap(); // 8 sectors
        let d = VirtioBlkMmio::new(Box::new(crate::disk::RawDisk::new(f).unwrap()), 12).unwrap();
        let cfg = d.config_bytes();
        // capacity at offset 0 = 8 sectors.
        assert_eq!(u64::from_le_bytes(cfg[0..8].try_into().unwrap()), 8);
        // size_max at 8 = 0 (not offered).
        assert_eq!(u32::from_le_bytes(cfg[8..12].try_into().unwrap()), 0);
        // seg_max at 12 = 126 (qemu 128-2).
        assert_eq!(u32::from_le_bytes(cfg[12..16].try_into().unwrap()), SEG_MAX);
        // blk_size at 20 = 512.
        assert_eq!(u32::from_le_bytes(cfg[20..24].try_into().unwrap()), 512);
        // physical_block_exp at 24, alignment_offset at 25, min_io at 26, opt_io at 28.
        assert_eq!(cfg[24], PHYSICAL_BLOCK_EXP);
        assert_eq!(cfg[25], ALIGNMENT_OFFSET);
        assert_eq!(
            u16::from_le_bytes(cfg[26..28].try_into().unwrap()),
            MIN_IO_SIZE
        );
        assert_eq!(
            u32::from_le_bytes(cfg[28..32].try_into().unwrap()),
            OPT_IO_SIZE
        );
        // discard config (guarded by DISCARD): @36 max sectors, @40 max seg, @44 alignment.
        assert_eq!(
            u32::from_le_bytes(cfg[36..40].try_into().unwrap()),
            MAX_DISCARD_SECTORS
        );
        assert_eq!(
            u32::from_le_bytes(cfg[40..44].try_into().unwrap()),
            MAX_DISCARD_SEG
        );
        assert_eq!(
            u32::from_le_bytes(cfg[44..48].try_into().unwrap()),
            DISCARD_SECTOR_ALIGNMENT
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn mq_reports_num_queues_and_mq_feature() {
        let path = std::env::temp_dir().join(format!("easy-hypervisor-vblk-mq-{}.img", std::process::id()));
        let f = std::fs::File::create(&path).unwrap();
        f.set_len(1 << 20).unwrap();
        let mut d = VirtioBlkMmio::new_mq(Box::new(crate::disk::RawDisk::new(f).unwrap()), 12, 4).unwrap();
        assert_eq!(d.queues.len(), 4);
        let cfg = d.config_bytes();
        assert_eq!(u16::from_le_bytes(cfg[34..36].try_into().unwrap()), 4, "num_queues");
        // DEVICE_FEATURES word 0 has VIRTIO_BLK_F_MQ (feature bit 12, uapi linux/virtio_blk.h;
        // the old test checked bit 22 which is not MQ).
        use crate::virtio_mmio::DevInfo;
        let feats = d.features_word(0);
        assert_ne!(feats & (1 << 12), 0, "MQ offered");
        // Selecting queue 1 programs queues[1], not queues[0].
        let m = vm_memory::GuestMemoryMmap::from_ranges(&[(vm_memory::GuestAddress(0), 0x10000)]).unwrap();
        d.write(QUEUE_SEL, &1u32.to_le_bytes(), &m);
        d.write(QUEUE_DESC_LOW, &0x2000u32.to_le_bytes(), &m);
        d.write(QUEUE_READY, &1u32.to_le_bytes(), &m);
        assert_eq!(d.queues[1].desc, 0x2000);
        assert_eq!(d.queues[0].desc, 0);
        assert!(d.queues[1].ready);
        assert!(!d.queues[0].ready);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn mq_snapshot_roundtrip_preserves_queues() {
        let path = std::env::temp_dir().join(format!("easy-hypervisor-vblk-mqs-{}.img", std::process::id()));
        let f = std::fs::File::create(&path).unwrap();
        f.set_len(1 << 20).unwrap();
        let mut d = VirtioBlkMmio::new_mq(Box::new(crate::disk::RawDisk::new(f).unwrap()), 12, 2).unwrap();
        d.queues[1].num = 8;
        d.queues[1].ready = true;
        d.queues[1].desc = 0x3000;
        let snap = d.snapshot_state().unwrap();
        let f2 = std::fs::File::create(&path).unwrap();
        f2.set_len(1 << 20).unwrap();
        let mut d2 = VirtioBlkMmio::new_mq(Box::new(crate::disk::RawDisk::new(f2).unwrap()), 12, 2).unwrap();
        assert!(d2.restore_state(&snap));
        assert_eq!(d2.num_queues, 2);
        assert_eq!(d2.queues.len(), 2);
        assert_eq!(d2.queues[1].desc, 0x3000);
        assert!(d2.queues[1].ready);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn config_wce_is_writable() {
        let mut d = dev();
        let m = mem();
        // Default writeback on (matches a raw block backend).
        let mut b = [0u8; 1];
        d.read(CONFIG_SPACE + CFG_WCE, &mut b);
        assert_eq!(b[0], 1, "wce default 1");
        // Driver disables writeback by writing 0 to the wce byte in config space.
        d.write(CONFIG_SPACE + CFG_WCE, &[0u8], &m);
        d.read(CONFIG_SPACE + CFG_WCE, &mut b);
        assert_eq!(b[0], 0, "wce writable to 0");
        // Re-enable.
        d.write(CONFIG_SPACE + CFG_WCE, &[1u8], &m);
        d.read(CONFIG_SPACE + CFG_WCE, &mut b);
        assert_eq!(b[0], 1, "wce writable to 1");
    }

    #[test]
    fn interrupt_ack_clears_status() {
        let mut d = dev();
        let m = mem();
        d.tp.interrupt_status = 1;
        wr(&mut d, INTERRUPT_ACK, 1, &m);
        assert_eq!(rd(&d, INTERRUPT_STATUS), 0);
    }

    #[test]
    fn indirect_descriptor_chain_reads_disk() {
        use vm_memory::Bytes;
        // Backing disk with a known 512-byte sector at LBA 1.
        let path = std::env::temp_dir().join(format!("easy-hypervisor-ind-{}.img", std::process::id()));
        {
            let mut f = std::fs::File::create(&path).unwrap();
            use std::io::Write;
            f.write_all(&[0u8; 512]).unwrap(); // sector 0
            f.write_all(&[0xAB; 512]).unwrap(); // sector 1 (the one we read)
        }
        let f = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        let mut d =
            VirtioBlkMmio::new(Box::new(crate::disk::RawDisk::new(f).unwrap()), 12).unwrap();
        let m = mem();

        // Layout in guest memory:
        //  0x1000: the indirect descriptor table (3 entries: header, data, status)
        //  0x2000: header (type=IN, sector=1)
        //  0x3000: data buffer (512 bytes, guest writable)
        //  0x4000: status byte
        //  0x5000: the real queue: 1 head descriptor that is INDIRECT -> table at 0x1000
        //  desc ring at 0x6000, avail at 0x7000, used at 0x8000
        let ind = 0x1000u64;
        let write_desc = |base: u64, addr: u64, len: u32, flags: u16, next: u16| {
            let mut b = [0u8; 16];
            b[0..8].copy_from_slice(&addr.to_le_bytes());
            b[8..12].copy_from_slice(&len.to_le_bytes());
            b[12..14].copy_from_slice(&flags.to_le_bytes());
            b[14..16].copy_from_slice(&next.to_le_bytes());
            m.write_slice(&b, GuestAddress(base)).unwrap();
        };
        // Indirect table entries: [0]=header(read,NEXT), [1]=data(write,NEXT), [2]=status(write).
        // Per virtio 1.2 2.7.5.3 the table's descriptors form a chain via the NEXT flag (the crate
        // honours this; a flat table without NEXT would be a single-descriptor chain).
        write_desc(ind + 0, 0x2000, 16, VIRTQ_DESC_F_NEXT2, 1);
        write_desc(
            ind + 16,
            0x3000,
            512,
            VIRTQ_DESC_F_WRITE | VIRTQ_DESC_F_NEXT2,
            2,
        );
        write_desc(ind + 32, 0x4000, 1, VIRTQ_DESC_F_WRITE, 0);
        // header: type=VIRTIO_BLK_T_IN(0), reserved, sector=1
        let mut hdr = [0u8; 16];
        hdr[0..4].copy_from_slice(&VIRTIO_BLK_T_IN.to_le_bytes());
        hdr[8..16].copy_from_slice(&1u64.to_le_bytes());
        m.write_slice(&hdr, GuestAddress(0x2000)).unwrap();
        // status init to 0xff
        vm_memory::Bytes::write_obj(&m, 0xffu8, GuestAddress(0x4000)).unwrap();
        // The real descriptor ring: desc[0] = INDIRECT pointing at table (len 48 = 3*16)
        let desc_ring = 0x6000u64;
        write_desc(desc_ring + 0, ind, 48, VIRTQ_DESC_F_INDIRECT, 0);
        let avail = 0x7000u64;
        let used = 0x8000u64;
        // avail: flags=0, idx=1, ring[0]=0
        vm_memory::Bytes::write_obj(&m, 0u16, GuestAddress(avail)).unwrap();
        vm_memory::Bytes::write_obj(&m, 1u16, GuestAddress(avail + 2)).unwrap();
        vm_memory::Bytes::write_obj(&m, 0u16, GuestAddress(avail + 4)).unwrap();
        // used: flags=0, idx=0
        vm_memory::Bytes::write_obj(&m, 0u16, GuestAddress(used)).unwrap();
        vm_memory::Bytes::write_obj(&m, 0u16, GuestAddress(used + 2)).unwrap();

        // Program the queue.
        let mm = mem();
        wr(&mut d, QUEUE_DESC_LOW, desc_ring as u32, &mm);
        wr(&mut d, QUEUE_DRIVER_LOW, avail as u32, &mm);
        wr(&mut d, QUEUE_DEVICE_LOW, used as u32, &mm);
        wr(&mut d, QUEUE_NUM, 16, &mm);
        wr(&mut d, QUEUE_READY, 1, &mm);
        // notify
        d.write(QUEUE_NOTIFY, &0u32.to_le_bytes(), &m);
        // The device serves asynchronously; drive completion (reap + drain) before checking.
        for _ in 0..1000 {
            if d.poll(&m) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }

        // Verify: data buffer contains 0xAB bytes, status==0, used idx advanced.
        let mut data = [0u8; 512];
        m.read_slice(&mut data, GuestAddress(0x3000)).unwrap();
        assert!(
            data.iter().all(|&b| b == 0xAB),
            "indirect data read from sector 1"
        );
        let status: u8 = vm_memory::Bytes::read_obj(&m, GuestAddress(0x4000)).unwrap();
        assert_eq!(status, 0, "status OK");
        let used_idx: u16 = vm_memory::Bytes::read_obj(&m, GuestAddress(used + 2)).unwrap();
        assert_eq!(used_idx, 1, "used ring advanced");
        let _ = std::fs::remove_file(&path);
    }
}
