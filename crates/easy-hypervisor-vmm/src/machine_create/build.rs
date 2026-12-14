//! Named build steps extracted from `MicroVm::create()` so the microvm constructor reads as a sequence
//! of steps: build the PCI host bridge, build the virtio-mmio devices + TPM, and load/detect the kernel.
//! Kept in their own submodule so `machine_create.rs` stays under the file-size budget.

use crate::*;

/// Assemble the q35 PCI host bridge from `config` (machine.pci): a modern virtio-pci-blk on 0:2.0, plus
/// optional AHCI (0:3.0) and NVMe (0:4.0). Returns `None` when `machine.pci` is off. Extracted from
/// `create` so the constructor reads as named steps.
pub(crate) fn build_pci_bridge(config: &MachineConfig) -> Result<Option<pci::PciBridge>, VmmError> {
    if !config.pci {
        return Ok(None);
    }
    let mut br = pci::PciBridge::new();
    if let Some(d) = config.disks.first() {
        tracing::info!(path = %d.path, overlay = d.overlay, "opening disk (overlay setup may copy)");
        let file = diskfile::open_disk(&d.path, d.overlay, &config.work_dir)
            .map_err(|e| VmmError::Load(format!("open disk {}: {e}", d.path)))?;
        let dev = virtio_pci_blk::VirtioPciBlk::new(file, PCI_BLK_GSI)
            .map_err(|e| VmmError::Load(format!("virtio-pci-blk: {e}")))?;
        br.add(0, 2, 0, Box::new(dev));
    }
    if config.ahci {
        br.add(0, 3, 0, Box::new(ahci::Ahci::new_empty(16)));
    }
    if config.nvme {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/disks/nvme.raw")
            .map_err(|e| VmmError::Load(format!("open /disks/nvme.raw (set by machine.nvme): {e}")))?;
        let dev = nvme::Nvme::new(file, PCI_NVME_GSI).map_err(|e| VmmError::Load(format!("nvme: {e}")))?;
        br.add(0, 4, 0, Box::new(dev));
    }
    Ok(Some(br))
}

/// The virtio-mmio devices + TPM built in `create`, plus the ACPI MMIO descriptor list advertising them.
pub(crate) struct VdevBundle {
    pub(crate) blk: Option<VirtioBlkMmio>,
    pub(crate) net: Option<VirtioNetMmio>,
    pub(crate) gpu_dev: Option<VirtioGpuMmio>,
    pub(crate) input_kbd: Option<virtio_input::VirtioInput>,
    pub(crate) input_tab: Option<virtio_input::VirtioInput>,
    pub(crate) balloon: Option<virtio_balloon::VirtioBalloonMmio>,
    pub(crate) tpm: Option<tpm_tis::TpmTis>,
    pub(crate) mmio_devs: Vec<acpi::MmioDev>,
    pub(crate) pci_bridge: Option<pci::PciBridge>,}

/// Build every virtio-mmio device (blk/gpu/input/balloon/net) and the TPM from `config`, together with
/// the ACPI MMIO descriptors that advertise them (and the reserved hotplug slot). Extracted from
/// `create()` so the constructor reads as named steps and this cohesive ~145-line device-wiring block
/// lives on its own.
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_virtio_devices(
    config: &MachineConfig,
    mem: &std::sync::Arc<GuestMemoryMmap>,
    mem_size: u64,
    virtio_irq_base: u32,
    blk_gsi: u32,
    net_gsi: u32,
    gpu_gsi: u32,
    wake_bsp: impl Fn() + Send + 'static,
) -> Result<VdevBundle, VmmError> {
        // virtio-blk over the first disk, described in ACPI so the guest finds it (no CMDLINE_DEVICES).
        let mut blk: Option<VirtioBlkMmio> = None;
        let mut mmio_devs: Vec<acpi::MmioDev> = Vec::new();
        if let Some(d) = config.disks.first() {
            tracing::info!(path = %d.path, overlay = d.overlay, "opening disk (overlay setup may copy)");
            let file = diskfile::open_disk(&d.path, d.overlay, &config.work_dir)
                .map_err(|e| VmmError::Load(format!("open disk {}: {e}", d.path)))?;
            blk = Some(
                VirtioBlkMmio::new(file, blk_gsi)
                    .map_err(|e| VmmError::Load(format!("virtio-blk: {e}")))?,
            );
            mmio_devs.push(acpi::MmioDev {
                uid: 0,
                addr: VIRTIO_MMIO_ADDR,
                len: VIRTIO_MMIO_LEN,
                gsi: blk_gsi,
            });
        }
        // = PCI host bridge (q35 prerequisite) — one named step; see build_pci_bridge(). =====
        let pci_bridge: Option<pci::PciBridge> = build_pci_bridge(config)?;
        // virtio-net over a second virtio-mmio transport, if the config asks for a NIC.
        let mut gpu_dev: Option<VirtioGpuMmio> = None;
        if config.display.is_some() {
            let (dw, dh) = config.display.as_ref().map(|d| (d.width, d.height)).unwrap_or((0, 0));
            gpu_dev = Some(VirtioGpuMmio::with_size(gpu_gsi, dw, dh));
            mmio_devs.push(acpi::MmioDev {
                uid: 2,
                addr: VIRTIO_GPU_ADDR,
                len: VIRTIO_MMIO_LEN,
                gsi: gpu_gsi,
            });
        }
        // Optional virtio-input (keyboard + tablet) as extra virtio-mmio slots, only when a display is
        // configured AND `machine.input` is set (the guest kernel needs CONFIG_VIRTIO_INPUT to bind them).
        let mut input_kbd: Option<virtio_input::VirtioInput> = None;
        let mut input_tab: Option<virtio_input::VirtioInput> = None;
        if config.display.is_some() && config.input {
            let kbd = virtio_input::VirtioInput::new(
                virtio_input::InputKind::Keyboard,
                virtio_irq_base + 3,
            );
            let tab = virtio_input::VirtioInput::new(
                virtio_input::InputKind::Tablet,
                virtio_irq_base + 4,
            );
            mmio_devs.push(acpi::MmioDev {
                uid: 3,
                addr: VIRTIO_INPUT_KBD_ADDR,
                len: VIRTIO_MMIO_LEN,
                gsi: virtio_irq_base + 3,
            });
            mmio_devs.push(acpi::MmioDev {
                uid: 4,
                addr: VIRTIO_INPUT_TAB_ADDR,
                len: VIRTIO_MMIO_LEN,
                gsi: virtio_irq_base + 4,
            });
            input_kbd = Some(kbd);
            input_tab = Some(tab);
        }
        // virtio-balloon over slot 5, when requested. Needs the RAM host base (for madvise) and len.
        let mut balloon: Option<virtio_balloon::VirtioBalloonMmio> = None;
        if config.balloon {
            let ram_host = mem
                .get_host_address(GuestAddress(0))
                .map(|p| p as usize)
                .unwrap_or(0);
            let dev =
                virtio_balloon::VirtioBalloonMmio::new(virtio_irq_base + 5, ram_host, mem_size);
            mmio_devs.push(acpi::MmioDev {
                uid: 5,
                addr: VIRTIO_BALLOON_ADDR,
                len: VIRTIO_MMIO_LEN,
                gsi: virtio_irq_base + 5,
            });
            balloon = Some(dev);
        }
        // TPM 2.0 TIS over MMIO, when requested. The TPM implementation is external (swtpm); the VMM
        // connects to its unix socket at <work_dir>/swtpm.sock. The guest's tpm_tis driver binds the
        // MMIO region at 0xFED40000 (described in the DSDT) and drives commands through the FIFO.
        let mut tpm: Option<tpm_tis::TpmTis> = None;
        if config.tpm {
            let sock = format!("{}/swtpm.sock", config.work_dir.trim_end_matches('/'));
            tpm = Some(
                tpm_tis::TpmTis::connect(&sock, TPM_TIS_GSI)
                    .map_err(|e| VmmError::Load(format!("tpm: {e}")))?,
            );
            mmio_devs.push(acpi::MmioDev {
                uid: 7,
                addr: TPM_TIS_ADDR,
                len: TPM_TIS_LEN,
                gsi: TPM_TIS_GSI,
            });
            tracing::info!(sock = %sock, "TPM 2.0 TIS attached (swtpm backend)");
        }
        // Reserve slot 6 in the DSDT for a runtime hot-added block device (no device attached yet).
        if config.hotplug {
            mmio_devs.push(acpi::MmioDev {
                uid: 6,
                addr: VIRTIO_HOTPLUG_ADDR,
                len: VIRTIO_MMIO_LEN,
                gsi: virtio_irq_base + 6,
            });
        }
        let mut net: Option<VirtioNetMmio> = None;
        if let Some(ncfg) = config.net.as_ref() {
            let mut nd = VirtioNetMmio::new(net_gsi);
            // MAC: from config if set, else derive deterministically from the tap name so two instances
            // never share a MAC by accident (the fixed default would collide on a shared L2 segment).
            let mac = if !ncfg.mac.is_empty() {
                parse_mac(&ncfg.mac).unwrap_or_else(|| {
                    tracing::warn!(mac = %ncfg.mac, "invalid MAC in config; deriving from tap name");
                    derive_mac(&ncfg.tap)
                })
            } else {
                derive_mac(&ncfg.tap)
            };
            nd.set_mac(mac);
            tracing::info!(mac = %format_mac(&mac), tap = %ncfg.tap, "virtio-net MAC");
            if ncfg.up {
                // REAL TAP: open the host interface and start the RX reader thread. The reader pushes
                // frames into an inbox and wakes the vCPU; the run loop drains it in drive_irq_lines.
                match tap::Tap::open(&ncfg.tap) {
                    Ok(t) => {
                        tracing::info!(tap = %ncfg.tap, "virtio-net: attached real TAP backend");
                        nd.attach_tap(t);
                        let inbox = nd.rx_inbox.clone().unwrap();
                        nd.tap.as_ref().unwrap().spawn_reader(inbox, wake_bsp);
                    }
                    Err(e) => {
                        // LOUD, not silent: a guest that boots with an unopened tap has no network and
                        // the reason must be in the log, not a hang later.
                        tracing::warn!(tap = %ncfg.tap, err = %e, "virtio-net: could not open TAP; falling back to loopback (no connectivity)");
                    }
                }
            }
            net = Some(nd);
            mmio_devs.push(acpi::MmioDev {
                uid: 1,
                addr: VIRTIO_NET_ADDR,
                len: VIRTIO_MMIO_LEN,
                gsi: net_gsi,
            });
        }
        tracing::info!(mmio = mmio_devs.len(), uids = ?mmio_devs.iter().map(|d| d.uid).collect::<Vec<_>>(), "create: mmio devices");
    Ok(VdevBundle { blk, net, gpu_dev, input_kbd, input_tab, balloon, tpm, mmio_devs, pci_bridge })
}

/// Load the guest kernel into `mem`, detecting its format (Linux bzImage / ELF PVH [+ Multiboot /
/// ELF32-PVH]) and returning the format plus the loader outputs the caller needs (the bzImage setup
/// header, or the PVH/multiboot 32-bit entry point). Extracted from `create()` so the constructor reads
/// as named steps; this is a self-contained ~190-line format-detection + load routine.
pub(crate) fn load_kernel(
    config: &MachineConfig,
    kernel: &str,
    mem: &GuestMemoryMmap,
    mem_size: u64,
) -> Result<(KernelFormat, Option<linux_loader::loader::bootparam::setup_header>, Option<u64>), VmmError> {
        // 1. DETECT THE KERNEL FORMAT AND LOAD IT ============================================
        // Linux publishes a bzImage (MZ header) entered per the 64-bit Linux boot protocol. NetBSD and
        // FreeBSD publish an ELF kernel with a PVH note (XEN_ELFNOTE_PHYS32_ENTRY) entered per the PVH
        // x86/HVM direct boot ABI. Both are firmware-free; we pick by magic number.
        use linux_loader::loader::KernelLoader;
        let mut image = std::fs::File::open(kernel)
            .map_err(|e| VmmError::Load(format!("open {kernel}: {e}")))?;
        let mut magic = [0u8; 4];
        {
            use std::io::Read;
            image
                .read_exact(&mut magic)
                .map_err(|e| VmmError::Load(format!("read {kernel} magic: {e}")))?;
        }
        // Rewind so the loader reads the whole file from the start.
        {
            use std::io::Seek;
            image
                .seek(std::io::SeekFrom::Start(0))
                .map_err(|e| VmmError::Load(format!("seek {kernel}: {e}")))?;
        }
        let is_elf = magic == [0x7f, b'E', b'L', b'F'];
        // An ELF may be a PVH kernel (NetBSD/FreeBSD) or a Multiboot kernel (Unikraft). Multiboot is
        // detected by its header magic+checksum in the first 8 KiB; it is checked FIRST because
        // linux-loader's Elf::load rejects a multiboot ELF32 (`InvalidProgramHeaderSize`).
        let mb_header = if is_elf {
            use std::io::{Read, Seek};
            let mut all = Vec::new();
            let _ = image.seek(std::io::SeekFrom::Start(0));
            let _ = image.read_to_end(&mut all);
            let _ = image.seek(std::io::SeekFrom::Start(0));
            if multiboot::find_header(&all).is_ok() {
                Some(all)
            } else {
                None
            }
        } else {
            None
        };

        let (kernel_format, setup_header, pvh_entry) = if is_elf && mb_header.is_some() {
            // MULTIBOOT: load PT_LOAD segments (ELF32/64) and build multiboot_info.
            let all = mb_header.as_ref().unwrap();
            // Load the initrd high in RAM (page-aligned, below 4G) and pass it as mods[0], because
            // Unikraft's CONFIG_KVM_BOOT_PROTO_MULTIBOOT expects its .cpio initrd as a multiboot module.
            let mut initrd_loc: Option<(u64, u64)> = None;
            if let Some(ipath) = &config.initrd {
                let initrd = std::fs::read(ipath)
                    .map_err(|e| VmmError::Load(format!("initrd {ipath}: {e}")))?;
                let size = initrd.len() as u64;
                if size > 0 {
                    let addr = ((mem_size.saturating_sub(size).saturating_sub(0x10_0000))
                        & !0xFFFu64)
                        & 0xFFFF_FFFFu64;
                    mem.write_slice(&initrd, GuestAddress(addr))
                        .map_err(|e| VmmError::Memory(e.to_string()))?;
                    tracing::info!(
                        addr = format!("{:#x}", addr),
                        size,
                        "loaded multiboot initrd module"
                    );
                    initrd_loc = Some((addr, size));
                }
            }
            // qemu multiboot parity (hw/i386/multiboot.c): the multiboot cmdline is
            // "<kernel_filename> <kernel_cmdline>" — the kernel path becomes argv[0], and the user
            // cmdline tokens follow. Unikraft's ukboot/uk_argnparse treats argv[0] as the program
            // name and passes argv[1..] to the app; without the kernel-name prefix a single-token
            // cmdline like "/main.wasm" would land in argv[0] and the WAMR iwasm app sees argc==0
            // (prints usage). Prepending the kernel path restores qemu behavior.
            let user_cmdline = config.cmdline.as_deref().unwrap_or("");
            let mb_cmdline = format!("{} {}", kernel, user_cmdline);
            let entry = multiboot::load(
                &mem,
                all,
                &mb_cmdline,
                mem_size,
                initrd_loc,
            )
            .map_err(|e| VmmError::Load(format!("multiboot: {e}")))?;
            tracing::info!(
                entry = format!("{:#x}", entry),
                info = format!("{:#x}", multiboot::MB_INFO_ADDR),
                mods = initrd_loc.is_some(),
                "loaded Multiboot kernel"
            );
            (KernelFormat::Multiboot, None, Some(entry))
        } else if is_elf {
            // Detect ELFCLASS32 up front: linux-loader's Elf::load requires ELF64 and rejects ELF32
            // (`InvalidProgramHeaderSize`), but qemu boots a 32-bit PVH kernel (e.g. a `gcc -m32`
            // unikernel with a Xen PHYS32_ENTRY note). Handle ELF32 ourselves via multiboot::load_pvh32.
            let elf32 = {
                use std::io::{Read, Seek, SeekFrom};
                let _ = image.seek(SeekFrom::Start(0));
                let mut h = [0u8; 6];
                let r = image.read_exact(&mut h).is_ok();
                let _ = image.seek(SeekFrom::Start(0));
                r && h[4] == 1
            };
            let entry = if elf32 {
                use std::io::{Read, Seek, SeekFrom};
                let _ = image.seek(SeekFrom::Start(0));
                let mut all = Vec::new();
                let _ = image.read_to_end(&mut all);
                let e = multiboot::load_pvh32(&mem, &all)
                    .map_err(|e| VmmError::Load(format!("PVH32 load: {e}")))?;
                tracing::info!(pvh_entry = format!("{:#x}", e), "loaded ELF32/PVH kernel");
                e
            } else {
                // PVH/ELF: the loader copies each PT_LOAD segment to its p_paddr and reports the PVH
                // 32-bit entry point parsed from the ELF note.
                let loaded = linux_loader::loader::Elf::load(&*mem, None, &mut image, None)
                    .map_err(|e| VmmError::Load(format!("Elf::load: {e:?}")))?;
                let entry = match loaded.pvh_boot_cap {
                linux_loader::loader::elf::PvhBootCapability::PvhEntryPresent(addr) => addr.0,
                other => return Err(VmmError::Load(format!(
                    "ELF kernel has no PVH entry point ({other}); easy-hypervisor requires PVH for ELF kernels"))),
            };
                tracing::info!(
                    pvh_entry = format!("{:#x}", entry),
                    kernel_load = format!("{:#x}", loaded.kernel_load.0),
                    "loaded ELF/PVH kernel"
                );
                // = ZERO THE .bss TAIL OF EVERY PT_LOAD ==========================================
                // linux-loader copies only p_filesz bytes per segment; the trailing p_memsz-p_filesz
                // region (.bss) is left as whatever was in guest RAM. MEASURED on FreeBSD: its global
                // `kenvp` (char **) lives in .bss; a non-zero garbage value made kenv_acquire() walk an
                // unterminated environment array and strtoq() spin parsing garbage digits forever - the
                // "100% CPU, no exits" hang. A real loader zeroes BSS; we must too.
                {
                    use std::io::{Read, Seek, SeekFrom};
                    let _ = image.seek(SeekFrom::Start(0));
                    let mut hdr = [0u8; 64];
                    if image.read_exact(&mut hdr).is_ok() && hdr[4] == 2
                    /* ELFCLASS64 */
                    {
                        let e_phoff = virtio_ring::le_u64(&hdr, 32).unwrap_or(0);
                        let e_phentsize = virtio_ring::le_u16(&hdr, 54).unwrap_or(0) as u64;
                        let e_phnum = virtio_ring::le_u16(&hdr, 56).unwrap_or(0) as u64;
                        for i in 0..e_phnum {
                            let mut ph = [0u8; 56];
                            if image
                                .seek(SeekFrom::Start(e_phoff + i * e_phentsize))
                                .is_err()
                            {
                                break;
                            }
                            if image.read_exact(&mut ph).is_err() {
                                break;
                            }
                            let p_type = virtio_ring::le_u32(&ph, 0).unwrap_or(0);
                            if p_type != 1 {
                                continue;
                            } // PT_LOAD
                            let p_offset = virtio_ring::le_u64(&ph, 8).unwrap_or(0);
                            let p_paddr = virtio_ring::le_u64(&ph, 24).unwrap_or(0);
                            let p_filesz = virtio_ring::le_u64(&ph, 32).unwrap_or(0);
                            let p_memsz = virtio_ring::le_u64(&ph, 40).unwrap_or(0);
                            if p_memsz > p_filesz {
                                let start = p_paddr + p_filesz;
                                let len = p_memsz - p_filesz;
                                let _ =
                                    mem.write_slice(&vec![0u8; len as usize], GuestAddress(start));
                            }
                            let _ = p_offset;
                        }
                        tracing::info!("zeroed ELF .bss tails");
                    }
                }
                entry // value of the 64-bit (else) branch
            }; // end elf32/elf64 split; `entry` is now the PVH entry either way
            (KernelFormat::Pvh, None, Some(entry))
        } else {
            // bzImage (MZ). Load per the Linux boot protocol at 1 MiB.
            let loaded = linux_loader::loader::BzImage::load(
                &*mem,
                Some(GuestAddress(KERNEL_LOAD_ADDR)),
                &mut image,
                Some(GuestAddress(0)),
            )
            .map_err(|e| VmmError::Load(format!("BzImage::load: {e:?}")))?;
            let sh = loaded
                .setup_header
                .ok_or_else(|| VmmError::Load("bzImage did not return a setup header".into()))?;
            tracing::info!("loaded bzImage kernel");
            (KernelFormat::BzImage, Some(sh), None)
        };
    Ok((kernel_format, setup_header, pvh_entry))
}
