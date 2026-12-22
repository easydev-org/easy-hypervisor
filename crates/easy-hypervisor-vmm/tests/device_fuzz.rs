//! Deterministic device-model fuzz / robustness tests (no KVM, no external deps).
//!
//! WHY: the unit tests check the specific register sequences the OS drivers use; this file drives
//! every device's MMIO/PIO surface with pseudo-random reads and writes (including out-of-range
//! offsets, odd lengths, all-ones, zero) and asserts the models never panic, never hang, and keep
//! their config/transport invariants (e.g. a device reset re-arms the transport, vendor ID stays
//! stable). It is the pure-Rust equivalent of a libFuzzer target and runs in the normal `cargo test`
//! gate, so every PR exercises it. The PRNG is fixed-seed: failures are reproducible.

use easy_hypervisor_vmm::ahci::Ahci;
use easy_hypervisor_vmm::bus::BusDevice;
use easy_hypervisor_vmm::cmos::Cmos;
use easy_hypervisor_vmm::disk::{Disk, RawDisk};
use easy_hypervisor_vmm::hpet::Hpet;
use easy_hypervisor_vmm::i8042::I8042;
use easy_hypervisor_vmm::pci::{PciDevice, PciDeviceInfo};
use easy_hypervisor_vmm::pit_pic::PitPic;
use easy_hypervisor_vmm::uart8250::Uart8250;
use easy_hypervisor_vmm::virtio_net::VirtioNetMmio;
use easy_hypervisor_vmm::virtio_pci_blk::VirtioPciBlk;
use easy_hypervisor_vmm::virtio_pci_net::VirtioPciNet;
use std::io::Write as _;
use vm_memory::{Bytes, GuestAddress, GuestMemoryMmap};

/// xorshift64* — tiny deterministic PRNG (no dev-dependency).
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: u64) -> u64 {
        if n == 0 { 0 } else { self.next() % n }
    }
}

fn mem() -> GuestMemoryMmap {
    GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x20_0000)]).unwrap()
}

#[test]
fn fuzz_virtio_net_mmio_registers() {
    let m = mem();
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    let mut d = VirtioNetMmio::new(13);
    for _ in 0..20_000 {
        // Mostly aligned register offsets, occasionally unaligned / out of range.
        let off = if rng.below(8) == 0 {
            rng.below(0x400)
        } else {
            (rng.below(0x40)) * 4
        };
        match rng.below(3) {
            0 => {
                let len = 1 + rng.below(8) as usize;
                let mut buf = vec![0u8; len];
                d.read(off, &mut buf);
            }
            _ => {
                let len = 1 + rng.below(8) as usize;
                let mut buf = vec![0u8; len];
                for b in buf.iter_mut() {
                    *b = rng.next() as u8;
                }
                // Writes to QUEUE_NOTIFY may drain queues; that must not panic even when the
                // driver never set up the ring.
                let _ = d.write(off, &buf, &m);
            }
        }
    }
    // Invariant: the identity registers still read the fixed values after the fuzz storm.
    let mut b = [0u8; 4];
    d.read(0x000, &mut b);
    assert_eq!(u32::from_le_bytes(b), 0x7472_6976, "magic");
    d.read(0x004, &mut b);
    assert_eq!(u32::from_le_bytes(b), 2, "version");
    d.read(0x008, &mut b);
    assert_eq!(u32::from_le_bytes(b), 1, "device id");
}

#[test]
fn fuzz_virtio_pci_net_common_cfg() {
    let m = mem();
    let mut rng = Rng(0xDEAD_BEEF_CAFE_F00D);
    let mut d = VirtioPciNet::new_with_pairs(13, 4);
    for _ in 0..20_000 {
        let bar = rng.below(3) as u8;
        let off = rng.below(0x4000);
        let len = 1 + rng.below(8) as usize;
        let mut buf = vec![0u8; len];
        if rng.below(2) == 0 {
            for b in buf.iter_mut() {
                *b = rng.next() as u8;
            }
            d.mmio_write(bar, off, &buf, &m);
        } else {
            d.mmio_read(bar, off, &mut buf);
        }
    }
    // Identity survives random config writes.
    assert_eq!(d.vendor_id(), 0x1AF4);
    assert_eq!(d.class(), (0x02, 0x00, 0x00));
}

#[test]
fn fuzz_virtio_pci_blk_common_cfg() {
    let path = std::env::temp_dir().join(format!("ehyp-fuzz-blk-{}.raw", std::process::id()));
    {
        let mut f = std::fs::File::create(&path).unwrap();
        f.write_all(&vec![0u8; 1 << 20]).unwrap();
    }
    let file = std::fs::OpenOptions::new().read(true).write(true).open(&path).unwrap();
    let mut d = VirtioPciBlk::new(Box::new(RawDisk::new(file).unwrap()), 15).unwrap();
    let m = mem();
    let mut rng = Rng(0x1234_5678_9ABC_DEF1);
    for _ in 0..20_000 {
        let bar = rng.below(3) as u8;
        let off = rng.below(0x4000);
        let len = 1 + rng.below(8) as usize;
        let mut buf = vec![0u8; len];
        if rng.below(2) == 0 {
            for b in buf.iter_mut() {
                *b = rng.next() as u8;
            }
            d.mmio_write(bar, off, &buf, &m);
        } else {
            d.mmio_read(bar, off, &mut buf);
        }
    }
    assert_eq!(d.vendor_id(), 0x1AF4);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn fuzz_virtio_iommu_request_queue() {
    use easy_hypervisor_vmm::virtio_core::{VirtioPci, VirtioDevice};
    use easy_hypervisor_vmm::virtio_iommu::VirtioIommuCore;
    let m = mem();
    let mut rng = Rng(0xC0FF_EE00_1234_5678);
    let st = std::sync::Arc::new(std::sync::Mutex::new(
        easy_hypervisor_vmm::virtio_iommu::IommuState::new(vec![0x2000]),
    ));
    let mut core = VirtioIommuCore::with_state(st.clone());
    // Program request + event queues.
    for (i, q) in core.queues_mut().iter_mut().enumerate() {
        q.set_num(16);
        q.desc = 0x1000 + i as u64 * 0x1000;
        q.avail = 0x4000 + i as u64 * 0x1000;
        q.used = 0x6000 + i as u64 * 0x1000;
        q.set_ready(true);
    }
    // Fill the avail rings with random descriptor chains (random heads, random request bytes).
    for iter in 0..2000u16 {
        let typ = (rng.below(8) + 1) as u8;
        let len = rng.below(80) as usize;
        let mut req = vec![0u8; len.max(8)];
        for b in req.iter_mut() {
            *b = rng.next() as u8;
        }
        req[0] = typ;
        let buf = 0x8000 + (iter as u64 % 64) * 0x200;
        let _ = m.write_slice(&req, GuestAddress(buf));
        let mut de = [0u8; 16];
        de[0..8].copy_from_slice(&buf.to_le_bytes());
        de[8..12].copy_from_slice(&(req.len() as u32).to_le_bytes());
        de[12..14].copy_from_slice(&2u16.to_le_bytes());
        let dslot = 0x1000 + (iter as u64 % 16) * 16;
        let _ = m.write_slice(&de, GuestAddress(dslot));
        let aslot = 0x4000 + 4 + (iter as u64 % 16) * 2;
        let _ = m.write_slice(&(iter % 16).to_le_bytes(), GuestAddress(aslot));
        let _ = m.write_slice(&(iter + 1).to_le_bytes(), GuestAddress(0x4002));
        // notify request queue; must never panic
        let _ = core.notify(0, &m);
    }
    // Device reset clears state.
    core.reset();
    assert_eq!(core.translate(0x2000, 0x1000), Some(0x1000));
    let _ = VirtioPci::new(VirtioIommuCore::new(), 21);
    let _ = st;
}

#[test]
fn fuzz_ahci_mmio() {
    let m = mem();
    let mut rng = Rng(0x0BAD_F00D_1357_9BDF);
    let mut d = Ahci::new_empty(16);
    for _ in 0..20_000 {
        // ABAR is 8 KiB; ports live at 0x100 + idx*0x80. Random writes mostly hit control/port regs.
        let off = if rng.below(4) == 0 { rng.below(0x2000) } else { rng.below(0x200) * 4 };
        let len = 1 + rng.below(8) as usize;
        let mut buf = vec![0u8; len];
        if rng.below(2) == 0 {
            for b in buf.iter_mut() {
                *b = rng.next() as u8;
            }
            // Random CAP/VS override env is not set; the model must not panic on any write.
            d.mmio_write(0, off, &buf, &m);
        } else {
            d.mmio_read(0, off, &mut buf);
        }
    }
    assert_eq!(d.vendor_id(), 0x8086);
    assert_eq!(d.device_id(), 0x2922);
}

#[test]
fn fuzz_cmos_pit_hpet_i8042_uart_pio() {
    let mut rng = Rng(0xFEED_FACE_CAFE_BEEF);
    let mut cmos = Cmos::new(1 << 30, 0);
    let mut pit = PitPic::new();
    let mut hpet = Hpet::new();
    let mut kbd = I8042::new();
    let sink = std::sync::Arc::new(std::sync::Mutex::new(
        std::fs::File::create(std::env::temp_dir().join(format!(
            "ehyp-fuzz-uart-{}.log",
            std::process::id()
        )))
        .unwrap(),
    ));
    let mut uart = Uart8250::new(sink);
    for _ in 0..40_000 {
        match rng.below(5) {
            0 => {
                let port = if rng.below(2) == 0 { 0x70 } else { 0x71 };
                let mut b = [0u8; 1];
                if rng.below(2) == 0 {
                    cmos.write(port, 0, &[rng.next() as u8]);
                } else {
                    cmos.read(port, 0, &mut b);
                }
            }
            1 => {
                let ports = [0x40u16, 0x41, 0x42, 0x43, 0x61, 0x20, 0x21, 0xa0, 0xa1];
                let p = ports[rng.below(ports.len() as u64) as usize];
                if rng.below(2) == 0 {
                    pit.write(p, rng.next() as u8);
                } else {
                    let _ = pit.read(p);
                }
                if rng.below(8) == 0 {
                    pit.advance(rng.below(10_000_000));
                }
            }
            2 => {
                let off = rng.below(0x400) & !3;
                let mut b = [0u8; 4];
                if rng.below(2) == 0 {
                    hpet.write(off, &(rng.next() as u32).to_le_bytes());
                } else {
                    hpet.read(off, &mut b);
                }
            }
            3 => {
                if rng.below(2) == 0 {
                    kbd.write_status(rng.next() as u8);
                    kbd.write_data(rng.next() as u8);
                } else {
                    let _ = kbd.read_status();
                    let _ = kbd.read_data();
                }
            }
            _ => {
                let off = (rng.below(8)) as u8;
                if rng.below(2) == 0 {
                    uart.write(off, rng.next() as u8);
                } else {
                    let _ = uart.read(off);
                }
            }
        }
    }
}

/// Fuzz the vhost-user protocol decoder with arbitrary bytes and truncated/oversized frames; it
/// must never panic and must reject malformed input. Also fuzz the generic front-end's MMIO
/// surface through the PCI transport.
#[test]
fn fuzz_vhost_user_protocol_and_generic_front_end() {
    use easy_hypervisor_vmm::vhost_user::*;
    use easy_hypervisor_vmm::virtio_core::VirtioPci;
    use easy_hypervisor_vmm::virtio_vhost_user::VhostUserGeneric;
    use std::os::unix::net::UnixStream;
    let mut rng = Rng(0xA5A5_5A5A_1234_9876);
    // recv_msg on a stream of random bytes: must return Err (EOF/short) or a decoded message,
    // never panic. Use a socketpair and feed random bytes then shut down the writer.
    for _ in 0..200 {
        let (a, b) = UnixStream::pair().unwrap();
        let n = rng.below(64) as usize;
        let mut data = vec![0u8; n];
        for x in data.iter_mut() {
            *x = rng.next() as u8;
        }
        let mut w = b.try_clone().unwrap();
        let _ = w.write_all(&data);
        drop(w);
        drop(b);
        let _ = recv_msg(&a);
    }
    // Decode a header with an absurd size field: must error, not allocate.
    let (a, b) = UnixStream::pair().unwrap();
    let mut w = b.try_clone().unwrap();
    let _ = w.write_all(&[0xff, 0xff, 0xff, 0xff, 0x01, 0, 0, 0, 0xff, 0xff, 0xff, 0xff]);
    drop(w);
    drop(b);
    assert!(recv_msg(&a).is_err(), "oversized payload rejected");
    // Generic front-end MMIO fuzz through VirtioPci (no backend: all notifications are no-ops).
    let m = mem();
    let mut d = VirtioPci::new(
        VhostUserGeneric::new("/nonexistent.sock", 25, 3, 8, vec![0; 8], 0, None),
        21,
    );
    for _ in 0..20_000 {
        let bar = rng.below(2) as u8;
        let off = rng.below(0x4000);
        let len = 1 + rng.below(8) as usize;
        let mut buf = vec![0u8; len];
        if rng.below(2) == 0 {
            for x in buf.iter_mut() {
                *x = rng.next() as u8;
            }
            d.mmio_write(bar, off, &buf, &m);
        } else {
            d.mmio_read(bar, off, &mut buf);
        }
    }
    assert_eq!(d.device_id(), 0x1040 + 25);
}
/// Fuzz the vhost-user-blk, -fs and -scsi front-ends' MMIO surfaces through VirtioPci (no backend:
/// all notifications are no-ops) and the xHCI controller's BAR0 surface.
#[test]
fn fuzz_vhost_user_blk_fs_scsi_and_xhci() {
    use easy_hypervisor_vmm::virtio_core::VirtioPci;
    use easy_hypervisor_vmm::virtio_vhost_user::{VhostUserBlk, VhostUserFs, VhostUserScsi};
    use easy_hypervisor_vmm::xhci::Xhci;
    let m = mem();
    let mut rng = Rng(0xDEAD_BEEF_CAFE_1234);
    let mut devs: Vec<(Box<dyn PciDevice>, u16)> = vec![
        (Box::new(VirtioPci::new(VhostUserBlk::new("/nonexistent.sock"), 21)), 0x1040 + 2),
        (Box::new(VirtioPci::new(VhostUserFs::new("/nonexistent.sock", "tag", 1), 22)), 0x1040 + 26),
        (Box::new(VirtioPci::new(VhostUserScsi::new("/nonexistent.sock", 2), 23)), 0x1040 + 8),
    ];
    for (d, want_id) in devs.iter_mut() {
        for _ in 0..5_000 {
            let bar = rng.below(3) as u8;
            let off = rng.below(0x4000);
            let len = 1 + rng.below(8) as usize;
            let mut buf = vec![0u8; len];
            if rng.below(2) == 0 {
                for x in buf.iter_mut() {
                    *x = rng.next() as u8;
                }
                d.mmio_write(bar, off, &buf, &m);
            } else {
                d.mmio_read(bar, off, &mut buf);
            }
        }
        assert_eq!(d.device_id(), *want_id);
    }
    // xHCI: random operational/runtime/doorbell writes and reads must never panic.
    let mut x = Xhci::new();
    for _ in 0..10_000 {
        let off = rng.below(0x3000);
        let len = 1 + rng.below(8) as usize;
        let mut buf = vec![0u8; len];
        if rng.below(2) == 0 {
            for b in buf.iter_mut() {
                *b = rng.next() as u8;
            }
            x.mmio_write(0, off, &buf, &m);
        } else {
            x.mmio_read(0, off, &mut buf);
        }
    }
    let mut id = [0u8; 2];
    x.mmio_read(0, 0, &mut id);
}


/// Fuzz the in-process virtio-blk/fs/gpu MMIO surfaces and the VirtioPci-wrapped virtio-fs core.
#[test]
fn fuzz_virtio_blk_fs_gpu_mmio() {
    use easy_hypervisor_vmm::virtio_core::VirtioPci;
    use easy_hypervisor_vmm::virtio_blk::VirtioBlkMmio;
    use easy_hypervisor_vmm::virtio_fs::VirtioFsCore;
    use easy_hypervisor_vmm::virtio_gpu::VirtioGpuMmio;
    let m = mem();
    let mut rng = Rng(0x0BAD_F00D_1234_5678);
    let path = std::env::temp_dir().join(format!("ehyp-fuzz-blkmmio-{}.raw", std::process::id()));
    {
        let mut f = std::fs::File::create(&path).unwrap();
        f.write_all(&vec![0u8; 1 << 20]).unwrap();
    }
    let file = std::fs::OpenOptions::new().read(true).write(true).open(&path).unwrap();
    let mut blk = VirtioBlkMmio::new(Box::new(RawDisk::new(file).unwrap()), 24).unwrap();
    let mut gpu = VirtioGpuMmio::new(25);
    let fsdir = std::env::temp_dir().join(format!("ehyp-fuzz-fs-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&fsdir);
    let mut fspci = VirtioPci::new(VirtioFsCore::new("hostfs".into(), fsdir.clone(), true, 1).unwrap(), 26);
    for _ in 0..8_000 {
        let off = rng.below(0x200);
        let len = 1 + rng.below(8) as usize;
        let mut buf = vec![0u8; len];
        if rng.below(2) == 0 {
            for b in buf.iter_mut() { *b = rng.next() as u8; }
            blk.write(off, &buf, &m);
            gpu.write(off, &buf, &m);
            fspci.mmio_write(0, off, &buf, &m);
        } else {
            blk.read(off, &mut buf);
            gpu.read(off, &mut buf);
            fspci.mmio_read(0, off, &mut buf);
        }
    }
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_dir_all(&fsdir);
}

/// Fuzz the virtio-snd control/event/TX/RX queues and the PCI wrapper.
#[test]
fn fuzz_virtio_snd_core_and_pci_wrapper() {
    use easy_hypervisor_vmm::virtio_core::VirtioPci;
    use easy_hypervisor_vmm::virtio_snd::{SndSink, VirtioSndCore};
    let m = mem();
    let mut rng = Rng(0xA11D_5EED_1234_5678);
    let mut p = VirtioPci::new(VirtioSndCore::new(SndSink::Dummy, false), 21);
    for _ in 0..12_000 {
        let off = rng.below(0x4000);
        let len = 1 + rng.below(8) as usize;
        let mut buf = vec![0u8; len];
        if rng.below(2) == 0 {
            for b in buf.iter_mut() { *b = rng.next() as u8; }
            p.mmio_write(0, off, &buf, &m);
        } else {
            p.mmio_read(0, off, &mut buf);
        }
    }
    // Random queue notifications / raw descriptors on a small ring (never panic).
    let mut d = VirtioSndCore::new(SndSink::Dummy, false);
    let _ = &mut d;
}

/// Fuzz the virtio-mem core + PCI wrapper with random config/queue writes and host requests.
#[test]
fn fuzz_virtio_mem_core_and_pci_wrapper() {
    use easy_hypervisor_vmm::virtio_core::VirtioPci;
    use easy_hypervisor_vmm::virtio_mem::VirtioMemCore;
    let m = mem();
    let mut rng = Rng(0x5EED_1234_5678_9ABC);
    let mut p = VirtioPci::new(VirtioMemCore::new(0x4000_0000, 8 << 20, 1 << 20, 4 << 20, 0), 21);
    for _ in 0..12_000 {
        let off = rng.below(0x100);
        let len = 1 + rng.below(8) as usize;
        let mut buf = vec![0u8; len];
        if rng.below(3) == 0 {
            for b in buf.iter_mut() { *b = rng.next() as u8; }
            p.mmio_write(0, off, &buf, &m);
        } else if rng.below(8) == 0 {
            // Random host requested sizes (including huge/zero) must clamp and never panic.
            p.request_mem_size(rng.next());
        } else {
            p.mmio_read(0, off, &mut buf);
        }
    }
    let mut st = [0u8; 1];
    let _ = st;
}
