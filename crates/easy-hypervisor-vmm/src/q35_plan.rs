//! The q35/pc PCI *layout*: which functions exist, and where each one goes.
//!
//! This is the single place that decides a slot number. Before it existed the constructor itself
//! decided (`br.add(0, 2, 0, ..)`) and a second, unrelated list decided the ACPI route
//! (`pci_irqs.push((2, 0, GSI))`). Two real bugs came out of that split: a GPU whose `_PRT` row
//! named dev 2 while virtio-gpu sat at dev 1 (BlissOS got "no GSI" and a black screen), and a
//! stdvga silently shadowed by the UEFI virtio-blk on the same slot.
//!
//! [`Q35Layout::plan`] resolves both by construction: slots are allocated here, collisions are an
//! error (`DevicePlan::place`), and `_PRT` is [`DevicePlan::prt`] — never written by hand again.

use easy_hypervisor_config::MachineConfig;

use crate::device_plan::{DevicePlan, Placement};
use crate::VmmError;

/// Fixed slots, chosen to match qemu's q35 reference where a guest driver actually cares.
///
/// `0:1.0` is the PIIX3 ISA bridge for a legacy-BIOS boot and `0:1f.0` the ICH9 LPC, so a display
/// function that needs "dev 1" only gets it on the UEFI path. `0:2.0` is qemu's stdvga slot; a
/// virtio-blk disk also wants it (qemu uses 2 for virtio-blk too), so the layout keeps ONE of them
/// there and moves the other to [`SLOT_SPARE`].
pub const SLOT_HOST_BRIDGE: u8 = 0;
pub const SLOT_PIIX3: u8 = 1;
pub const SLOT_BLK: u8 = 2;
pub const SLOT_NET: u8 = 3;
pub const SLOT_AHCI: u8 = 4;
pub const SLOT_NVME2: u8 = 5;
pub const SLOT_SEED: u8 = 6;
/// xHCI USB controller (qemu-xhci's usual slot 7 on q35). Opt-in: EASY_HYPERVISOR_XHCI + `dev-xhci`.
pub const SLOT_XHCI: u8 = 7;
/// Overflow slot for a function whose natural qemu slot is already taken (display vs disk).
/// Kept free of xHCI: the display overflow uses 8 when xHCI owns 7.
pub const SLOT_SPARE: u8 = 7;
pub const SLOT_SPARE2: u8 = 8;

/// Which display function the machine exposes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DisplayKind {
    None,
    /// Bochs-VBE stdvga: qemu's `-device VGA`, for guests whose console is a VGA framebuffer.
    Vga,
    /// Modern virtio-gpu: the normal desktop path.
    VirtioGpu,
}

/// Which NIC the machine exposes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NicKind {
    None,
    Virtio,
    /// 82540EM (classic PCI, level INTx) — qemu's `-device e1000`.
    E1000,
    /// 82574L (PCIe, MSI-X only, no INTx line).
    E1000E,
}

/// Where the second disk lives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecondDisk {
    None,
    Nvme,
    Virtio,
}

/// The resolved device set for one pc machine.
#[derive(Debug, Clone)]
pub struct Q35Layout {
    pub plan: DevicePlan,
    pub display: DisplayKind,
    pub nic: NicKind,
    pub second_disk: SecondDisk,
    /// True when the boot disk is on AHCI (config.ahci), false when it is virtio-blk.
    pub ahci: bool,
    /// True when the boot disk is exposed as virtio-blk (may coexist with AHCI's in the kernel path).
    pub virtio_blk: bool,
    /// True when the boot disk is ALSO exposed as NVMe (`create_pc_kernel`).
    pub nvme_primary: bool,
    /// True when the primary boot disk is exposed as NVMe on slot 2 (`EASY_HYPERVISOR_DISK0_NVME`,
    /// for guests with only an inbox NVMe driver and no virtio-blk, e.g. Windows Server 2025).
    pub primary_nvme: bool,
    pub cloud_seed: bool,
    /// Legacy-BIOS south bridge at 0:1.0.
    pub piix3: bool,
    /// ICH9 LPC at 0:1f.0 (vs the qemu pure-PIIX3 experiment).
    pub lpc: bool,
    pub piix3_topology: bool,
    /// True when an xHCI controller (with USB HID keyboard + tablet) is placed at SLOT_XHCI.
    pub xhci: bool,
}

impl Q35Layout {
    /// Read the machine configuration once and resolve every slot.
    ///
    /// `bios` is true for a SeaBIOS (legacy) boot, where the PIIX3 occupies 0:1.0.
    /// `kernel_boot` is true for `create_pc_kernel`, which exposes the boot disk as BOTH NVMe (0:4)
    /// and virtio-blk (0:2) — the path used to boot a bzImage directly on the q35 machine.
    pub fn resolve(config: &MachineConfig, bios: bool, kernel_boot: bool) -> Result<Self, VmmError> {
        let mut plan = DevicePlan::new();
        let piix3_topology = std::env::var_os("EASY_HYPERVISOR_PIIX3_TOPOLOGY").is_some();
        let lpc = !piix3_topology;
        let piix3 = bios;

        // ---- chipset ----------------------------------------------------------------
        plan.place(
            "host-bridge",
            Placement::new(0, SLOT_HOST_BRIDGE, 0),
            None,
            0,
        )?;
        if lpc {
            plan.place("ich9-lpc", Placement::new(0, 0x1f, 0), None, 0)?;
        } else {
            plan.place("piix3-ide", Placement::new(0, SLOT_PIIX3, 1), None, 0)?;
            plan.place("piix4-acpi", Placement::new(0, SLOT_PIIX3, 3), None, 0)?;
        }
        if piix3 {
            plan.place("piix3-isa", Placement::new(0, SLOT_PIIX3, 0), None, 0)?;
        }
        // ---- xHCI USB host controller (opt-in) --------------------------------------
        let xhci = std::env::var_os("EASY_HYPERVISOR_XHCI").is_some();
        if xhci {
            #[cfg(feature = "dev-xhci")]
            plan.place_intx("xhci", Placement::new(0, SLOT_XHCI, 0), crate::PCI_XHCI_GSI)?;
            #[cfg(not(feature = "dev-xhci"))]
            {
                let _ = &mut plan;
                return Err(crate::device_support::missing("dev-xhci", "machine xHCI"));
            }
        }

        // ---- storage ----------------------------------------------------------------
        let has_disk = config.disks.first().is_some();
        let has_cd = !config.cdroms.is_empty();
        let mut ahci = false;
        let mut virtio_blk = false;
        let mut nvme_primary = false;
        let mut primary_nvme = false;
        if kernel_boot {
            // The kernel-boot path keeps BOTH transports so a guest can pick either.
            if has_disk {
                plan.place_intx("nvme", Placement::new(0, SLOT_AHCI, 0), crate::PCI_NVME_GSI)?;
                nvme_primary = true;
                plan.place_intx("virtio-blk", Placement::new(0, SLOT_BLK, 0), crate::PCI_BLK_GSI)?;
                virtio_blk = true;
            }
        } else if has_disk {
            if config.ahci {
                plan.place_intx("ahci", Placement::new(0, SLOT_AHCI, 0), crate::PCI_AHCI_GSI)?;
                ahci = true;
            } else if std::env::var_os("EASY_HYPERVISOR_DISK0_NVME").is_some() {
                plan.place_intx("nvme0", Placement::new(0, SLOT_BLK, 0), crate::PCI_NVME_GSI)?;
                primary_nvme = true;
            } else {
                plan.place_intx("virtio-blk", Placement::new(0, SLOT_BLK, 0), crate::PCI_BLK_GSI)?;
                virtio_blk = true;
            }
        } else if has_cd {
            plan.place_intx("ahci", Placement::new(0, SLOT_AHCI, 0), crate::PCI_AHCI_GSI)?;
            ahci = true;
        }

        // ---- second disk ------------------------------------------------------------
        let second_disk = if kernel_boot {
            SecondDisk::None
        } else if config.disks.get(1).is_some() {
            if std::env::var_os("EASY_HYPERVISOR_DISK2_VIRTIO").is_some() {
                plan.place_intx("virtio-blk2", Placement::new(0, SLOT_NVME2, 0), crate::PCI_NVME_GSI)?;
                SecondDisk::Virtio
            } else {
                plan.place_intx("nvme2", Placement::new(0, SLOT_NVME2, 0), crate::PCI_NVME_GSI)?;
                SecondDisk::Nvme
            }
        } else {
            SecondDisk::None
        };

        // ---- display ----------------------------------------------------------------
        // qemu puts the stdvga at 0:2.0 and virtio-gpu wherever it is asked to (commonly 0:1.0 for
        // virtio-gpu-pci on q35). Both of those natural slots can be occupied: 0:2.0 by virtio-blk,
        // 0:1.0 by the PIIX3 on a BIOS boot. When that happens the display moves to SLOT_SPARE
        // instead of shadowing the other device (the pre-plan behaviour) or losing its _PRT row.
        let display = if config.display.is_some() {
            if std::env::var_os("EASY_HYPERVISOR_VGA").is_some() {
                // 0:2.0 is qemu's stdvga slot; only a virtio-blk disk also wants it (AHCI lives at
                // 0:4.0), so the VGA only moves when virtio-blk actually took SLOT_BLK.
                let slot = if virtio_blk {
                    if xhci { SLOT_SPARE2 } else { SLOT_SPARE }
                } else {
                    SLOT_BLK
                };
                plan.place_intx("stdvga", Placement::new(0, slot, 0), crate::PCI_GPU_GSI)?;
                DisplayKind::Vga
            } else {
                let slot = if piix3 {
                    if xhci { SLOT_SPARE2 } else { SLOT_SPARE }
                } else {
                    SLOT_PIIX3
                };
                plan.place_intx("virtio-gpu", Placement::new(0, slot, 0), crate::PCI_GPU_GSI)?;
                DisplayKind::VirtioGpu
            }
        } else {
            DisplayKind::None
        };

        // ---- NIC --------------------------------------------------------------------
        let nic = if std::env::var_os("EASY_HYPERVISOR_NO_NIC").is_some() {
            NicKind::None
        } else {
            let slot = std::env::var("EASY_HYPERVISOR_NIC_DEV")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(SLOT_NET);
            match std::env::var("EASY_HYPERVISOR_NIC").as_deref() {
                Ok("e1000e") => {
                    // MSI-X only: no legacy INTx line, so no _PRT row (plan gsi = None).
                    plan.place("e1000e", Placement::new(0, slot, 0), None, 0)?;
                    NicKind::E1000E
                }
                Ok("e1000") => {
                    plan.place_intx("e1000", Placement::new(0, slot, 0), crate::PCI_NET_GSI)?;
                    NicKind::E1000
                }
                _ => {
                    plan.place_intx("virtio-net", Placement::new(0, slot, 0), crate::PCI_NET_GSI)?;
                    NicKind::Virtio
                }
            }
        };

        // ---- cloud-init seed disk ---------------------------------------------------
        let cloud_seed = config.cloud_seed.is_some();
        if cloud_seed {
            plan.place_intx("seed-blk", Placement::new(0, SLOT_SEED, 0), crate::PCI_SEED_GSI)?;
        }

        Ok(Q35Layout {
            plan,
            display,
            nic,
            second_disk,
            ahci,
            virtio_blk,
            nvme_primary,
            primary_nvme,
            cloud_seed,
            piix3,
            lpc,
            piix3_topology,
            xhci,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use easy_hypervisor_config::{Chipset, Disk, Firmware, MachineKind};

    /// The env switches (EASY_HYPERVISOR_VGA / _NIC) are process-global; tests that set them must not
    /// run concurrently with each other.
    static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn cfg(disks: Vec<Disk>, display: bool, ahci: bool) -> MachineConfig {
        MachineConfig {
            machine: MachineKind::Pc,
            chipset: Chipset::Q35,
            cdroms: Vec::new(),
            memory_mib: 1024,
            vcpus: 2,
            acpi: true,
            mptable: false,
            pit: true,
            irqchip: easy_hypervisor_config::Irqchip::Kernel,
            legacy_pci_config: false,
            smp: false,
            pci: true,
            nvme: false,
            ahci,
            input: false,
            balloon: false,
            tpm: false,
            hotplug: false,
            kernel: None,
            initrd: None,
            cmdline: None,
            firmware: Some(Firmware {
                code: "/c".into(),
                vars: "/v".into(),
                kind: None,
            }),
            disks,
            net: None,
            display: display.then(|| easy_hypervisor_config::Display {
                vnc: "127.0.0.1:5900".into(),
                width: 1024,
                height: 768,
            }),
            share: None,
            metrics: None,
            metrics_interval_secs: None,
            cloud_seed: None,
            work_dir: "/work".into(),
            serial_log: None,
            serial_in: None,
        }
    }

    fn disk(path: &str) -> Disk {
        Disk {
            path: path.into(),
            overlay: false,
        }
    }

    /// The BlissOS regression: virtio-gpu's `_PRT` row must name the slot virtio-gpu is planned at.
    #[test]
    fn uefi_virtio_gpu_route_matches_its_slot() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let c = cfg(vec![disk("/d.raw")], true, false);
        let l = Q35Layout::resolve(&c, false, false).expect("layout");
        let gpu = l.plan.require("virtio-gpu").expect("gpu planned");
        let prt = l.plan.prt();
        let gpu_row = prt
            .iter()
            .find(|(_, _, gsi)| *gsi == crate::PCI_GPU_GSI)
            .expect("gpu has a route");
        assert_eq!(gpu_row.0, gpu.dev, "route names the GPU's real slot");
    }

    /// The shadowing regression: stdvga and virtio-blk both wanted 0:2.0.
    #[test]
    fn stdvga_does_not_shadow_virtio_blk() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // Force the stdvga path for this test only.
        std::env::set_var("EASY_HYPERVISOR_VGA", "1");
        let c = cfg(vec![disk("/d.raw")], true, false);
        let l = Q35Layout::resolve(&c, false, false).expect("layout");
        std::env::remove_var("EASY_HYPERVISOR_VGA");
        let blk = l.plan.require("virtio-blk").expect("blk planned");
        let vga = l.plan.require("stdvga").expect("vga planned");
        assert_ne!(blk, vga, "distinct slots");
        assert!(l.plan.prt().iter().any(|(d, _, g)| *d == vga.dev && *g == crate::PCI_GPU_GSI));
        assert!(l.plan.prt().iter().any(|(d, _, g)| *d == blk.dev && *g == crate::PCI_BLK_GSI));
    }

    /// AROS / ReactOS shape: AHCI (0:4.0) + Bochs-VBE stdvga. The stdvga stays at qemu's 0:2.0 —
    /// only a virtio-blk disk competes for that slot, not AHCI.
    #[test]
    fn ahci_plus_stdvga_keeps_qemu_slot_two() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::env::set_var("EASY_HYPERVISOR_VGA", "1");
        let c = cfg(vec![disk("/d.raw")], true, true);
        let l = Q35Layout::resolve(&c, true, false).expect("layout");
        std::env::remove_var("EASY_HYPERVISOR_VGA");
        assert_eq!(l.plan.require("stdvga").unwrap().dev, SLOT_BLK, "stdvga at 0:2.0");
        assert_eq!(l.plan.require("ahci").unwrap().dev, SLOT_AHCI);
    }

    /// A BIOS boot has the PIIX3 at 0:1.0, so virtio-gpu must move rather than collide with it.
    #[test]
    fn bios_virtio_gpu_avoids_the_piix3() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let c = cfg(vec![disk("/d.raw")], true, false);
        let l = Q35Layout::resolve(&c, true, false).expect("layout");
        let gpu = l.plan.require("virtio-gpu").expect("gpu");
        assert_ne!(gpu.dev, SLOT_PIIX3, "0:1.0 belongs to the PIIX3 on BIOS");
        assert_eq!(l.plan.require("piix3-isa").unwrap().dev, SLOT_PIIX3);
    }

    /// AHCI at 0:4.0 and the second disk must not land on the same slot (they used to).
    #[test]
    fn second_disk_does_not_collide_with_ahci() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let c = cfg(vec![disk("/d.raw"), disk("/d2.raw")], false, true);
        let l = Q35Layout::resolve(&c, false, false).expect("layout");
        assert_eq!(l.plan.require("ahci").unwrap().dev, SLOT_AHCI);
        assert_eq!(l.plan.require("nvme2").unwrap().dev, SLOT_NVME2);
    }

    /// xHCI at slot 7 gets a _PRT row and never collides with a display that needs the spare slot.
    #[cfg(feature = "dev-xhci")]
    #[test]
    fn xhci_placement_has_prt_and_moves_overflow_display() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::env::set_var("EASY_HYPERVISOR_XHCI", "1");
        std::env::set_var("EASY_HYPERVISOR_VGA", "1");
        let c = cfg(vec![disk("/d.raw")], true, false); // virtio-blk takes 0:2 -> stdvga wants spare
        let l = Q35Layout::resolve(&c, false, false).expect("layout");
        std::env::remove_var("EASY_HYPERVISOR_XHCI");
        std::env::remove_var("EASY_HYPERVISOR_VGA");
        assert!(l.xhci);
        assert_eq!(l.plan.require("xhci").unwrap().dev, SLOT_XHCI);
        assert!(l
            .plan
            .prt()
            .iter()
            .any(|(d, _, g)| *d == SLOT_XHCI && *g == crate::PCI_XHCI_GSI));
        assert_eq!(l.plan.require("stdvga").unwrap().dev, SLOT_SPARE2, "stdvga moves past xHCI");
    }

    /// EASY_HYPERVISOR_DISK0_NVME puts the boot disk on NVMe at slot 2 with the NVMe GSI.
    #[test]
    fn primary_nvme_takes_slot_two_with_nvme_gsi() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::env::set_var("EASY_HYPERVISOR_DISK0_NVME", "1");
        let c = cfg(vec![disk("/d.raw")], false, false);
        let l = Q35Layout::resolve(&c, false, false).expect("layout");
        std::env::remove_var("EASY_HYPERVISOR_DISK0_NVME");
        assert!(l.primary_nvme);
        assert!(!l.virtio_blk);
        assert_eq!(l.plan.require("nvme0").unwrap().dev, SLOT_BLK);
        assert!(l
            .plan
            .prt()
            .iter()
            .any(|(d, _, g)| *d == SLOT_BLK && *g == crate::PCI_NVME_GSI));
    }

    /// An MSI-X-only NIC has no legacy line, so it must not claim a _PRT row.
    #[test]
    fn msi_only_nic_has_no_prt_row() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::env::set_var("EASY_HYPERVISOR_NIC", "e1000e");
        let c = cfg(vec![disk("/d.raw")], false, false);
        let l = Q35Layout::resolve(&c, false, false).expect("layout");
        std::env::remove_var("EASY_HYPERVISOR_NIC");
        assert!(l.plan.require("e1000e").is_ok());
        assert!(!l.plan.prt().iter().any(|(_, _, g)| *g == crate::PCI_NET_GSI));
    }
}
