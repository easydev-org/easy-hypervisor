//! The q35/pc PCI *layout*: which functions exist, and where each one goes.
//!
//! This is the single place that decides a slot number. [`Q35Layout::resolve`] places every
//! function into a [`DevicePlan`] (collisions are a construction error) and the ACPI `_PRT` is
//! derived from the same plan — never written by hand again.

use easy_hypervisor_config::{DisplayDevice, MachineConfig, NicDevice, StorageController};

use crate::device_plan::{DevicePlan, Placement};
use crate::VmmError;

pub const SLOT_HOST_BRIDGE: u8 = 0;
pub const SLOT_PIIX3: u8 = 1;
pub const SLOT_BLK: u8 = 2;
pub const SLOT_NET: u8 = 3;
pub const SLOT_AHCI: u8 = 4;
pub const SLOT_NVME2: u8 = 5;
pub const SLOT_SEED: u8 = 6;
/// xHCI USB controller (qemu-xhci usual slot 7 on q35).
pub const SLOT_XHCI: u8 = 7;
/// Overflow slot for a function whose natural qemu slot is already taken (display vs disk).
pub const SLOT_SPARE: u8 = 7;
pub const SLOT_SPARE2: u8 = 8;

/// Which display function the machine exposes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DisplayKind {
    None,
    Vga,
    VirtioGpu,
}

/// Which NIC the machine exposes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NicKind {
    None,
    Virtio,
}

/// Where the second disk lives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecondDisk {
    None,
    Nvme,
    Virtio,
    VirtioLegacy,
}

/// The resolved device set for one pc machine.
#[derive(Debug, Clone)]
pub struct Q35Layout {
    pub plan: DevicePlan,
    pub display: DisplayKind,
    pub nic: NicKind,
    pub second_disk: SecondDisk,
    /// True when the boot disk is on AHCI.
    pub ahci: bool,
    /// True when the boot disk is exposed as virtio-blk (modern or legacy).
    pub virtio_blk: bool,
    /// True when the boot disk is transitional virtio-blk-legacy (0x1001).
    pub blk_legacy: bool,
    /// True when the disks are served by a virtio-scsi controller (`[storage] controller = "virtio-scsi"`).
    pub virtio_scsi: bool,
    /// Extra `[virtio.scsi]` request queues when the SCSI device is added via `[virtio.scsi]`.
    pub virtio_scsi_queues: u16,
    /// True when the boot disk is ALSO exposed as NVMe (`create_pc_kernel`).
    pub nvme_primary: bool,
    /// True when the primary boot disk is NVMe on slot 2 (for guests with only an NVMe driver).
    pub primary_nvme: bool,
    /// True when an extra AHCI controller (SATA disks + CD-ROMs) is placed beside a non-AHCI primary.
    pub extra_ahci: bool,
    pub cloud_seed: bool,
    pub piix3: bool,
    pub lpc: bool,
    pub piix3_topology: bool,
    /// True when an xHCI controller (with USB HID keyboard + tablet) is placed at SLOT_XHCI.
    pub xhci: bool,
    /// Planned PCI placements of the enabled `[virtio.*]` devices, in `enabled_names()` order.
    /// `(device_name, placement, gsi)`; gsi is the legacy INTx line (0 when INTx is disabled).
    pub virtio_extra: Vec<(&'static str, Placement, u32)>,
}

/// First PCI slot used for extra `[virtio.*]` devices (0..=8 are the fixed machine functions).
pub const SLOT_VIRTIO_EXTRA_START: u8 = 9;
/// First legacy INTx GSI for extra virtio devices (11, 15..=20 are taken by AHCI/blk/gpu/nvme/net/seed/xhci).
pub const PCI_VIRTIO_GSI_BASE: u32 = 21;
/// Number of PCI slots reserved for extra virtio devices (9..=18).
pub const VIRTIO_EXTRA_SLOTS: u8 = 10;

impl Q35Layout {
    /// Read the machine configuration once and resolve every slot.
    ///
    /// `bios` is true for a SeaBIOS (legacy) boot, where the PIIX3 occupies 0:1.0.
    /// `kernel_boot` is true for `create_pc_kernel`, which exposes the boot disk as BOTH NVMe (0:4)
    /// and virtio-blk (0:2) — the path used to boot a bzImage directly on the q35 machine.
    pub fn resolve(config: &MachineConfig, bios: bool, kernel_boot: bool) -> Result<Self, VmmError> {
        let mut plan = DevicePlan::new();
        // i440fx is a real PIIX3/PIIX4 south bridge: one multifunction chipset at 0:1 (ISA 0:1.0,
        // IDE 0:1.1, ACPI 0:1.3) and no ICH9 LPC at 0:1f.0. q35 keeps the ICH9 LPC (plus the PIIX3
        // ISA bridge only on the SeaBIOS path, where real-mode firmware expects 0:1.0).
        let piix3_topology = config.machine.is_i440fx();
        let lpc = !piix3_topology;
        let piix3 = bios || piix3_topology;

        // ---- chipset ----------------------------------------------------------------
        plan.place("host-bridge", Placement::new(0, SLOT_HOST_BRIDGE, 0), None, 0)?;
        if lpc {
            plan.place("ich9-lpc", Placement::new(0, 0x1f, 0), None, 0)?;
        } else {
            plan.place("piix3-ide", Placement::new(0, SLOT_PIIX3, 1), None, 0)?;
            plan.place("piix4-acpi", Placement::new(0, SLOT_PIIX3, 3), None, 0)?;
        }
        if piix3 {
            plan.place("piix3-isa", Placement::new(0, SLOT_PIIX3, 0), None, 0)?;
        }
        // ---- xHCI USB host controller ------------------------------------------------
        let xhci = config.input.xhci;
        if xhci {
            #[cfg(feature = "dev-xhci")]
            plan.place_intx("xhci", Placement::new(0, SLOT_XHCI, 0), crate::PCI_XHCI_GSI)?;
            #[cfg(not(feature = "dev-xhci"))]
            {
                return Err(crate::device_support::missing("dev-xhci", "input.xhci"));
            }
        }

        // ---- storage ----------------------------------------------------------------
        let disks = config.resolved_disks();
        let has_disk = !disks.is_empty();
        let has_cd = !config.cdroms.is_empty();
        let mut ahci = false;
        let mut extra_ahci = false;
        let mut virtio_blk = false;
        let mut blk_legacy = false;
        let mut virtio_scsi = false;
        let mut virtio_scsi_queues: u16 = 0;
        let mut nvme_primary = false;
        let mut primary_nvme = false;
        if kernel_boot {
            if has_disk {
                if config.storage.controller == StorageController::VirtioScsi {
                    // Direct-kernel boot with virtio-scsi: a single virtio-scsi controller owns all
                    // disks/cdroms as LUNs (no NVMe/virtio-blk duplication).
                    plan.place_intx("virtio-scsi", Placement::new(0, SLOT_BLK, 0), crate::PCI_BLK_GSI)?;
                    virtio_scsi = true;
                } else {
                    plan.place_intx("nvme", Placement::new(0, SLOT_AHCI, 0), crate::PCI_NVME_GSI)?;
                    nvme_primary = true;
                    let (name, gsi) = if config.storage.controller == StorageController::VirtioBlkLegacy {
                        ("virtio-blk-legacy", crate::PCI_BLK_GSI)
                    } else {
                        ("virtio-blk", crate::PCI_BLK_GSI)
                    };
                    plan.place_intx(name, Placement::new(0, SLOT_BLK, 0), gsi)?;
                    virtio_blk = true;
                    blk_legacy = name == "virtio-blk-legacy";
                }
            }
        } else if has_disk {
            match config.storage.controller {
                StorageController::Ahci => {
                    plan.place_intx("ahci", Placement::new(0, SLOT_AHCI, 0), crate::PCI_AHCI_GSI)?;
                    ahci = true;
                }
                StorageController::Nvme => {
                    plan.place_intx("nvme0", Placement::new(0, SLOT_BLK, 0), crate::PCI_NVME_GSI)?;
                    primary_nvme = true;
                }
                StorageController::VirtioBlkLegacy => {
                    plan.place_intx("virtio-blk-legacy", Placement::new(0, SLOT_BLK, 0), crate::PCI_BLK_GSI)?;
                    virtio_blk = true;
                    blk_legacy = true;
                }
                StorageController::VirtioBlk => {
                    plan.place_intx("virtio-blk", Placement::new(0, SLOT_BLK, 0), crate::PCI_BLK_GSI)?;
                    virtio_blk = true;
                }
                StorageController::VirtioScsi => {
                    // virtio-scsi on the disk slot; all disks/cdroms become LUNs of this controller.
                    plan.place_intx("virtio-scsi", Placement::new(0, SLOT_BLK, 0), crate::PCI_BLK_GSI)?;
                    virtio_scsi = true;
                }
            }
        } else if has_cd || !config.sata_disks.is_empty() {
            plan.place_intx("ahci", Placement::new(0, SLOT_AHCI, 0), crate::PCI_AHCI_GSI)?;
            ahci = true;
        }
        // Extra AHCI controller for SATA disks / CD-ROMs beside a virtio-blk or NVMe primary.
        if has_disk && !ahci && (has_cd || !config.sata_disks.is_empty()) {
            plan.place_intx("ahci-extra", Placement::new(0, SLOT_AHCI, 0), crate::PCI_AHCI_GSI)?;
            extra_ahci = true;
        }

        // ---- second disk ------------------------------------------------------------
        let second_disk = if kernel_boot {
            SecondDisk::None
        } else if disks.get(1).is_some() {
            match config.storage.second_disk {
                easy_hypervisor_config::SecondDiskKind::Nvme => {
                    plan.place_intx("nvme2", Placement::new(0, SLOT_NVME2, 0), crate::PCI_NVME_GSI)?;
                    SecondDisk::Nvme
                }
                easy_hypervisor_config::SecondDiskKind::VirtioBlk => {
                    plan.place_intx("virtio-blk2", Placement::new(0, SLOT_NVME2, 0), crate::PCI_NVME_GSI)?;
                    SecondDisk::Virtio
                }
                easy_hypervisor_config::SecondDiskKind::VirtioBlkLegacy => {
                    plan.place_intx("virtio-blk-legacy2", Placement::new(0, SLOT_NVME2, 0), crate::PCI_NVME_GSI)?;
                    SecondDisk::VirtioLegacy
                }
            }
        } else {
            SecondDisk::None
        };

        // ---- display ----------------------------------------------------------------
        let display = match config.display.as_ref().map(|d| d.device) {
            None | Some(DisplayDevice::None) => DisplayKind::None,
            Some(DisplayDevice::Stdvga) => {
                // qemu's `-device VGA` on q35 (UEFI) is at 0:1.0. OpenIndiana's illumosfb driver
                // opens /dev/fb0, whose devfs link is built from the PCI path (display@1); moving
                // the VGA to another slot (2 or 8) makes the installed disk's Xorg fail with
                // "illumosfb: No devices detected" even though the framebuffer itself works.
                // Slot 1 is free on q35/OVMF (ICH9 LPC is at 0:1f.0); SeaBIOS and i440fx keep the
                // PIIX3 there, so those still fall back to slot 2 / an overflow slot.
                let slot = if !piix3 {
                    SLOT_PIIX3
                } else if virtio_blk || primary_nvme || virtio_scsi {
                    if xhci { SLOT_SPARE2 } else { SLOT_SPARE }
                } else {
                    SLOT_BLK
                };
                plan.place_intx("stdvga", Placement::new(0, slot, 0), crate::PCI_GPU_GSI)?;
                DisplayKind::Vga
            }
            Some(DisplayDevice::VirtioGpu) | Some(DisplayDevice::VirtioVga) => {
                let slot = if piix3 {
                    if xhci { SLOT_SPARE2 } else { SLOT_SPARE }
                } else {
                    SLOT_PIIX3
                };
                plan.place_intx("virtio-gpu", Placement::new(0, slot, 0), crate::PCI_GPU_GSI)?;
                DisplayKind::VirtioGpu
            }
        };

        // ---- NIC --------------------------------------------------------------------
        let net_dev = config.network.as_ref().map(|n| n.device).unwrap_or(NicDevice::VirtioNet);
        let net_slot = config
            .network
            .as_ref()
            .and_then(|n| n.slot)
            .unwrap_or(SLOT_NET);
        let nic = match net_dev {
            NicDevice::None => NicKind::None,
            NicDevice::VirtioNet => {
                plan.place_intx("virtio-net", Placement::new(0, net_slot, 0), crate::PCI_NET_GSI)?;
                NicKind::Virtio
            }
        };

        // ---- cloud-init seed disk ---------------------------------------------------
        let cloud_seed = config.cloud_seed.is_some();
        if cloud_seed {
            plan.place_intx("seed-blk", Placement::new(0, SLOT_SEED, 0), crate::PCI_SEED_GSI)?;
        }

        // ---- extra `[virtio.*]` devices (rng/serial/vsock/9p/scsi/fs/iommu/pmem/mem) ----
        // Auto slot: the device's requested slot, else the next free slot from 9 upward. Explicit
        // requests that collide are reported by DevicePlan::place (construction error naming both).
        let mut virtio_extra: Vec<(&'static str, Placement, u32)> = Vec::new();
        {
            let mut next_auto = SLOT_VIRTIO_EXTRA_START;
            // Monotonic GSI cursor: virtio-input is a keyboard+tablet pair and consumes TWO
            // consecutive GSIs (gsi for the keyboard, gsi+1 for the tablet), so a device after
            // it must start at gsi+2 instead of colliding with the tablet's GSI (which shared
            // an INTx line and hung NetBSD's softints).
            let mut next_gsi = PCI_VIRTIO_GSI_BASE;
            for name in config.virtio.enabled_names().into_iter() {
                let slot = match config.virtio.slot_of(name) {
                    Some(s) => s,
                    None => {
                        // skip fixed machine slots and slots whose PIRQ collides with AHCI
                        // (slot 4). On q35 (ICH9) the swizzle (slot%4)+4 gives slot 4 and slots
                        // 12/16 the same PIRQ E. On i440fx SeaBIOS routes PIIX4 PIRQ A,B to ISA
                        // IRQ 10 and C,D to IRQ 11, so slot 4 (D) and every slot with pirq C/D
                        // (11,12,15,16) share IRQ 11. A polling virtio device there (e.g.
                        // virtio-input during its selftest) asserts INTx briefly, Haiku logs
                        // "Disabling unhandled io interrupt 11" and AHCI then times out.
                        while next_auto == SLOT_XHCI || next_auto == SLOT_SPARE || next_auto == SLOT_SPARE2
                            || (piix3_topology && crate::pirq::piix_pirq(next_auto, 0) >= 2)
                            || (!piix3_topology && next_auto % 4 == 0)
                        {
                            next_auto += 1;
                        }
                        let s = next_auto;
                        next_auto += 1;
                        s
                    }
                };
                if slot < SLOT_VIRTIO_EXTRA_START && config.virtio.slot_of(name).is_none() {
                    return Err(VmmError::Load(format!(
                        "no free PCI slot for {name} (reserved extra virtio slots are 9..={})",
                        SLOT_VIRTIO_EXTRA_START + VIRTIO_EXTRA_SLOTS - 1
                    )));
                }
                // A static name is required by PlannedPci; map each known device to its literal.
                // [virtio.scsi] with a non-scsi storage controller: attach a SCSI controller
                // (disks stay on their controller; the SCSI LUNs come from config.disks/cdroms).
                let static_name: &'static str = match name {
                    "virtio-rng" => "virtio-rng",
                    "virtio-balloon" => "virtio-balloon",
                    "virtio-input" => "virtio-input",
                    "virtio-serial" => "virtio-serial",
                    "virtio-vsock" => "virtio-vsock",
                    "virtio-9p" => "virtio-9p",
                    "virtio-scsi" => "virtio-scsi",
                    "virtio-fs" => "virtio-fs",
                    "virtio-iommu" => "virtio-iommu",
                    "virtio-pmem" => "virtio-pmem",
                    "virtio-mem" => "virtio-mem",
                    "virtio-snd" => "virtio-snd",
                    "evio-channel" => "evio-channel",
                    "evio-shmem" => "evio-shmem",
                    "virtio-vhost-user" => "virtio-vhost-user",
                    _ => "virtio-extra",
                };
                let gsi = next_gsi;
                next_gsi += 1;
                // evio-channel / evio-shmem are host control/data-plane transports driven by
                // evcore over MSI-X (or polling); their guests never claim a legacy INTx line.
                // On ICH9 the PIRQ swizzle shares one PIRQ (16+pirq) between 4 slots, so an
                // unclaimed INTx line left asserted by evio-channel (no ISR reader) kept a PIRQ
                // shared with virtio-rng/virtio-balloon high forever -> NetBSD "softints stuck".
                // Plan them WITHOUT a legacy GSI so they never drive an INTx line.
                let no_intx = matches!(static_name, "evio-channel" | "evio-shmem");
                if no_intx {
                    plan.place(static_name, Placement::new(0, slot, 0), None, 0)?;
                } else {
                    plan.place_intx(static_name, Placement::new(0, slot, 0), gsi)?;
                }
                if static_name == "virtio-scsi" {
                    virtio_scsi = true;
                    virtio_scsi_queues = config.virtio.scsi.queues;
                }
                virtio_extra.push((static_name, Placement::new(0, slot, 0), gsi));
                // virtio-input is a keyboard + tablet pair: place the tablet at the next slot.
                if static_name == "virtio-input" {
                    let mut slot2 = slot + 1;
                    while slot2 == SLOT_XHCI || slot2 == SLOT_SPARE || slot2 == SLOT_SPARE2
                        || (piix3_topology && crate::pirq::piix_pirq(slot2, 0) >= 2)
                        || (!piix3_topology && slot2 % 4 == 0)
                    {
                        slot2 += 1;
                    }
                    if slot2 < SLOT_VIRTIO_EXTRA_START
                        || slot2 >= SLOT_VIRTIO_EXTRA_START + VIRTIO_EXTRA_SLOTS
                    {
                        return Err(VmmError::Load(format!(
                            "no free PCI slot for virtio-input tablet (reserved extra virtio slots are 9..={})",
                            SLOT_VIRTIO_EXTRA_START + VIRTIO_EXTRA_SLOTS - 1
                        )));
                    }
                    let gsi2 = gsi + 1;
                    next_gsi = gsi2 + 1;
                    plan.place_intx("virtio-input-tab", Placement::new(0, slot2, 0), gsi2)?;
                    virtio_extra.push(("virtio-input-tab", Placement::new(0, slot2, 0), gsi2));
                    // Keep the auto-slot cursor past the tablet so later devices do not collide.
                    if next_auto <= slot2 {
                        next_auto = slot2 + 1;
                    }
                }
            }
        }
        if !config.irq.allow_intx() {
            plan.clear_intx();
        }
        Ok(Q35Layout {
            plan,
            display,
            nic,
            second_disk,
            ahci,
            virtio_blk,
            blk_legacy,
            virtio_scsi,
            virtio_scsi_queues,
            nvme_primary,
            primary_nvme,
            extra_ahci,
            cloud_seed,
            piix3,
            lpc,
            piix3_topology,
            xhci,
            virtio_extra,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use easy_hypervisor_config::{
        AcpiConfig, CpuModel, DebugConfig, Disk, Display, Firmware, FirmwareKind,
        FirmwareSpec, InputConfig, Irqchip, MachineKind, Network, StorageConfig,
    };

    fn cfg(disks: Vec<Disk>, display: Option<DisplayDevice>, controller: StorageController) -> MachineConfig {
        MachineConfig {
            machine: MachineKind::Q35,
            hypervisor: Default::default(),
            memory_mib: 1024,
            vcpus: 2,
            cpu: CpuModel::SkylakeClientV4,
            cpu_features: Default::default(),
            memory: Default::default(),
            mptable: false,
            pit: true,
            legacy_pci_config: false,
            irqchip: Irqchip::Kernel,
            smp: false,
            balloon: false,
            tpm: false,
            hotplug: false,
            pci: true,
            memory_low_mib: None,
            mperf_fix: false,
            kernel: None,
            initrd: None,
            cmdline: None,
            firmware: Some(FirmwareSpec::Kind(FirmwareKind::Ovmf)),
            disk: None,
            disks,
            cdroms: Vec::new(),
            sata_disks: Vec::new(),
            usb_cdroms: Vec::new(),
            usb_disks: Vec::new(),
            storage: StorageConfig { controller, second_disk: Default::default(), ..Default::default() },
            display: display.map(|device| Display {
                device,
                vnc: Some("127.0.0.1:5900".into()),
                ctrl: None,
                ctrl_token: None,
                width: 1024,
                height: 768,
                vga_compat: false,
                vgabios: None,
                backend: "in-process".into(),
                socket: None,
                ramfb: false,
                sercon: false,
            }),
            network: Some(Network::default()),
            input: InputConfig::default(),
            acpi: AcpiConfig::default(),
            virtio: Default::default(),
            // Existing layout tests assert INTx _PRT rows, so they opt in explicitly; the default
            // (MSI-X only) is asserted separately in `default_policy_exposes_no_intx_routes`.
            irq: easy_hypervisor_config::IrqConfig {
                allow_msi: false,
                allow_intx_fallback: true,
            },
            debug: DebugConfig::default(),
            sandbox: Default::default(),
            agent: Default::default(),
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
        Disk { path: path.into(), overlay: false }
    }

    #[test]
    fn uefi_virtio_gpu_route_matches_its_slot() {
        let c = cfg(vec![disk("/d.raw")], Some(DisplayDevice::VirtioGpu), StorageController::VirtioBlk);
        let l = Q35Layout::resolve(&c, false, false).expect("layout");
        let gpu = l.plan.require("virtio-gpu").expect("gpu planned");
        let prt = l.plan.prt();
        let gpu_row = prt.iter().find(|(_, _, gsi)| *gsi == crate::PCI_GPU_GSI).expect("route");
        assert_eq!(gpu_row.0, gpu.dev);
    }

    #[test]
    fn stdvga_does_not_shadow_virtio_blk() {
        let c = cfg(vec![disk("/d.raw")], Some(DisplayDevice::Stdvga), StorageController::VirtioBlk);
        let l = Q35Layout::resolve(&c, false, false).expect("layout");
        let blk = l.plan.require("virtio-blk").expect("blk");
        let vga = l.plan.require("stdvga").expect("vga");
        assert_ne!(blk, vga);
        assert!(l.plan.prt().iter().any(|(d, _, g)| *d == vga.dev && *g == crate::PCI_GPU_GSI));
    }

    #[test]
    fn ahci_plus_stdvga_keeps_qemu_slot_two() {
        // BIOS boot: PIIX3 owns 0:1.0, so stdvga stays on slot 2 next to AHCI at slot 4.
        let c = cfg(vec![disk("/d.raw")], Some(DisplayDevice::Stdvga), StorageController::Ahci);
        let l = Q35Layout::resolve(&c, true, false).expect("layout");
        assert_eq!(l.plan.require("stdvga").unwrap().dev, SLOT_BLK);
        assert_eq!(l.plan.require("ahci").unwrap().dev, SLOT_AHCI);
        // UEFI boot: qemu puts stdvga at 0:1.0, so ehyp does too.
        let u = Q35Layout::resolve(&c, false, false).expect("uefi layout");
        assert_eq!(u.plan.require("stdvga").unwrap().dev, SLOT_PIIX3);
        assert_eq!(u.plan.require("ahci").unwrap().dev, SLOT_AHCI);
    }

    #[test]
    fn bios_virtio_gpu_avoids_the_piix3() {
        let c = cfg(vec![disk("/d.raw")], Some(DisplayDevice::VirtioGpu), StorageController::VirtioBlk);
        let l = Q35Layout::resolve(&c, true, false).expect("layout");
        let gpu = l.plan.require("virtio-gpu").expect("gpu");
        assert_ne!(gpu.dev, SLOT_PIIX3);
        assert_eq!(l.plan.require("piix3-isa").unwrap().dev, SLOT_PIIX3);
    }

    #[test]
    fn i440fx_uses_piix3_south_bridge_without_ich9_lpc() {
        let mut c = cfg(vec![disk("/d.raw")], None, StorageController::Ahci);
        c.machine = MachineKind::I440fx;
        // Even with an OVMF (or any non-bios) firmware path, i440fx is the PIIX3 multifunction at 0:1.
        let l = Q35Layout::resolve(&c, false, false).expect("layout");
        assert!(l.piix3_topology && l.piix3 && !l.lpc);
        assert!(l.plan.require("ich9-lpc").is_err());
        let isa = l.plan.require("piix3-isa").unwrap();
        let ide = l.plan.require("piix3-ide").unwrap();
        let acpi = l.plan.require("piix4-acpi").unwrap();
        assert_eq!((isa.dev, isa.func), (1, 0));
        assert_eq!((ide.dev, ide.func), (1, 1));
        assert_eq!((acpi.dev, acpi.func), (1, 3));
        // q35 (default) keeps the ICH9 LPC at 0:1f.0.
        let q = cfg(vec![disk("/d.raw")], None, StorageController::Ahci);
        let lq = Q35Layout::resolve(&q, false, false).expect("layout");
        assert!(!lq.piix3_topology && lq.lpc);
        assert_eq!(lq.plan.require("ich9-lpc").unwrap().dev, 0x1f);
        assert!(lq.plan.require("piix3-ide").is_err() && lq.plan.require("piix4-acpi").is_err());
    }

    #[test]
    fn second_disk_does_not_collide_with_ahci() {
        let c = cfg(vec![disk("/d.raw"), disk("/d2.raw")], None, StorageController::Ahci);
        let l = Q35Layout::resolve(&c, false, false).expect("layout");
        assert_eq!(l.plan.require("ahci").unwrap().dev, SLOT_AHCI);
        assert_eq!(l.plan.require("nvme2").unwrap().dev, SLOT_NVME2);
    }

    #[cfg(feature = "dev-xhci")]
    #[test]
    fn xhci_placement_has_prt_and_moves_overflow_display() {
        let mut c = cfg(vec![disk("/d.raw")], Some(DisplayDevice::Stdvga), StorageController::VirtioBlk);
        c.input.xhci = true;
        // q35/OVMF: stdvga sits at 0:1.0 like qemu `-device VGA` (illumosfb's /dev/fb0 devfs path
        // depends on display@1); xHCI keeps its usual slot 7.
        let l = Q35Layout::resolve(&c, false, false).expect("layout");
        assert!(l.xhci);
        assert_eq!(l.plan.require("xhci").unwrap().dev, SLOT_XHCI);
        assert!(l.plan.prt().iter().any(|(d, _, g)| *d == SLOT_XHCI && *g == crate::PCI_XHCI_GSI));
        assert_eq!(l.plan.require("stdvga").unwrap().dev, SLOT_PIIX3);
        // SeaBIOS/i440fx have the PIIX3 at 0:1.0, so stdvga still falls back to an overflow slot.
        let lb = Q35Layout::resolve(&c, true, false).expect("bios layout");
        assert_eq!(lb.plan.require("stdvga").unwrap().dev, SLOT_SPARE2);
    }

    #[test]
    fn primary_nvme_takes_slot_two_with_nvme_gsi() {
        let c = cfg(vec![disk("/d.raw")], None, StorageController::Nvme);
        let l = Q35Layout::resolve(&c, false, false).expect("layout");
        assert!(l.primary_nvme);
        assert!(!l.virtio_blk);
        assert_eq!(l.plan.require("nvme0").unwrap().dev, SLOT_BLK);
        assert!(l.plan.prt().iter().any(|(d, _, g)| *d == SLOT_BLK && *g == crate::PCI_NVME_GSI));
    }

    #[test]
    fn virtio_blk_legacy_controller_plans_legacy_device() {
        let c = cfg(vec![disk("/d.raw")], None, StorageController::VirtioBlkLegacy);
        let l = Q35Layout::resolve(&c, false, false).expect("layout");
        assert!(l.blk_legacy);
        assert_eq!(l.plan.require("virtio-blk-legacy").unwrap().dev, SLOT_BLK);
    }

    #[test]
    fn default_policy_exposes_no_intx_routes() {
        let mut c = cfg(vec![disk("/d.raw")], Some(DisplayDevice::VirtioGpu), StorageController::VirtioBlk);
        c.irq = Default::default();
        let l = Q35Layout::resolve(&c, false, false).expect("layout");
        assert!(l.plan.prt().is_empty(), "MSI-X-only default must not advertise INTx _PRT rows");
        assert!(l.plan.entries().iter().all(|e| e.gsi.is_none() && e.pin == 0));
    }

    #[test]
    fn allow_intx_policy_restores_prt_routes() {
        let mut c = cfg(vec![disk("/d.raw")], Some(DisplayDevice::VirtioGpu), StorageController::VirtioBlk);
        c.irq = easy_hypervisor_config::IrqConfig { allow_msi: false, allow_intx_fallback: true };
        let l = Q35Layout::resolve(&c, false, false).expect("layout");
        let gpu = l.plan.require("virtio-gpu").expect("gpu");
        assert!(l.plan.prt().iter().any(|(d, _, g)| *d == gpu.dev && *g == crate::PCI_GPU_GSI));
    }

    #[test]
    fn virtio_scsi_with_cdrom_and_stdvga_do_not_share_slot_two() {
        // MEASURED (Solaris ISO, issue #2): with virtio-scsi owning the disk and a CD-ROM, and
        // stdvga configured, both were placed at 0:2.0 -> "PCI placement conflict". stdvga must
        // move to an overflow slot.
        let mut c = cfg(vec![disk("/d.raw")], Some(DisplayDevice::Stdvga), StorageController::VirtioScsi);
        c.cdroms.push("/cd.iso".into());
        let l = Q35Layout::resolve(&c, false, false).expect("virtio-scsi + stdvga layout");
        let scsi = l.plan.require("virtio-scsi").expect("scsi");
        let vga = l.plan.require("stdvga").expect("vga");
        assert_eq!(scsi.dev, SLOT_BLK);
        assert_ne!(vga.dev, scsi.dev, "stdvga must not collide with virtio-scsi");
    }

}
