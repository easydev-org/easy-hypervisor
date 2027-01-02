//! AArch64 `virt` machine constructor: direct Linux `Image` boot + DTB + GICv3 + PL011 + virtio-mmio.
//!
//! The shared machine code is written against the neutral `hv` traits. On AArch64 the x86 boot
//! protocols (zero page/PVH/UEFI/ACPI/PCI) do not apply; this module builds the `virt` machine:
//!   * RAM at `VIRT_RAM_BASE` (0x4000_0000), `memory_mib`;
//!   * the kernel `Image` loaded at `ram_base + text_offset` (2 MiB aligned);
//!   * an FDT built by [`super::boot::build_virt_dtb`] placed page-aligned after the kernel;
//!   * GICv3 via `Vm::init_gic`, PL011 on `VIRT_UART0` wired to the serial sink;
//!   * virtio-mmio transports at `VIRT_VIRTIO_MMIO + i*0x200` with GIC SPI numbers (SPI 32+i);
//!   * the BSP starts at the Image entry with x0 = DTB address, EL1h, MMU off.

use std::sync::Arc;

use crate::arch::aarch64::boot::{
    build_virt_dtb_reserved, ImageHeader, VIRT_RAM_BASE, VIRT_VIRTIO_MMIO, VIRT_VIRTIO_MMIO_COUNT,
    VIRT_VIRTIO_MMIO_STRIDE,
};
use crate::arch::aarch64::pl011::Pl011;
use crate::arch::aarch64::virtio::build_arm_virtio;
use crate::hv;
use crate::{DevCtx, Devices, KernelFormat, MicroVm, VmmError};
use easy_hypervisor_config::MachineConfig;
use vm_memory::{Bytes, GuestAddress, GuestMemoryMmap};


/// Build the AArch64 PCIe host bridge when `config.pci` is enabled: a modern virtio-pci block
/// device on 0:2.0 (slot 2, same as x86/qemu virt), using the GICv2m MSI frame for MSI-X and
/// INTx fallback via the DSDT PCI0._PRT (SPI link devices L000..L003).
fn build_arm_pci(
    config: &MachineConfig,
) -> Result<(
    Option<crate::pci::PciBridge>,
    Option<crate::input::HidQueue>,
    Option<crate::framebuffer::SharedFb>,
), VmmError> {
    if !config.pci {
        return Ok((None, None, None));
    }
    let mut br = crate::pci::PciBridge::with_irq_policy(crate::pci::IrqPolicy {
        allow_msi: config.irq.allow_msi,
        allow_intx: config.irq.allow_intx(),
    });
    // INTx routing: link devices L000..L003 map to GIC SPIs 35..38 (from aml_pci_host_bridge).
    // Each device's INTx pin maps to GIC SPI 35 + ((dev + pin) % 4) (the same swizzle the ACPI
    // _PRT and the DT interrupt-map use).
    if let Some(d) = config.resolved_disks().first().cloned() {
        #[cfg(feature = "dev-virtio-blk")]
        {
            let file = crate::diskfile::open_disk(&d.path, d.overlay, &config.work_dir)
                .map_err(|e| VmmError::Load(format!("open disk {}: {e}", d.path)))?;
            // INTx: 0:2.0 pin INTA -> _PRT entry (dev+pin)%4 = 2 -> link L002 -> GIC SPI 37.
            let gsi = 37;
            let legacy = config.storage.controller
                == easy_hypervisor_config::StorageController::VirtioBlkLegacy;
            let dev = crate::make_virtio_blk(file, gsi, legacy)
                .map_err(|e| VmmError::Load(format!("virtio-pci-blk: {e}")))?;
            br.add(0, 2, 0, dev);
        }
        #[cfg(not(feature = "dev-virtio-blk"))]
        {
            let _ = d;
            return Err(VmmError::Load(
                "machine.pci disk requested but this build lacks the `dev-virtio-blk` feature".into(),
            ));
        }
    }
    // xHCI USB controller (qemu-xhci 1B36:000D) with HID keyboard + tablet on 0:3.0, for the
    // Windows/macOS input path (also used by the WoA installer's USB HID stack). The HID queue is
    // returned to the caller so the VNC/ctrl input path can feed it.
    #[cfg(feature = "dev-xhci")]
    let mut hid_queue = None;
    // NVMe target disk (second `disks` entry, e.g. the Windows install target): WinPE has no
    // virtio-blk/virtio-scsi driver but ships inbox stornvme.sys. Placed on 0:7.0 with INTx routed
    // through _PRT link L003 -> GIC SPI 38 (dev+pin)%4 = 3 (requires irq.allow_intx_fallback = true,
    // since nvme.rs has no MSI-X capability and the Windows PCI bus driver then falls back to INTx).
    #[cfg(feature = "dev-nvme")]
    if let Some(d) = config.resolved_disks().get(1).cloned() {
        let f = crate::diskfile::open_disk_file(&d.path, d.overlay, &config.work_dir)
            .map_err(|e| VmmError::Load(format!("open nvme disk {}: {e}", d.path)))?;
        let gsi = 35 + ((7u32 + 0) % 4); // _PRT link L003 -> SPI 38
        br.add(
            0,
            7,
            0,
            Box::new(crate::nvme::Nvme::new(f, gsi).map_err(|e| VmmError::Load(format!("nvme: {e}")))?),
        );
        tracing::info!(path = %d.path, gsi, "arm pci: NVMe (install target) at 0:7.0");
    }
    #[cfg(feature = "dev-xhci")]
    if config.input.xhci {
        // Optional USB mass-storage devices (CD-ROMs / disks): the Windows PE environment has
        // inbox usbstor.sys + cdrom.sys (no virtio-scsi driver), so the Win11 installer media can
        // be exposed through xHCI USB storage in addition to (or instead of) virtio-scsi.
        let mut msds: Vec<crate::usb_msd::UsbMsd> = Vec::new();
        for cd in config.usb_cdroms.iter() {
            tracing::info!(path = %cd, "opening USB mass-storage CD-ROM (arm xhci)");
            let f = crate::diskfile::open_disk(cd, true, &config.work_dir)
                .map_err(|e| VmmError::Load(format!("open usb cdrom {cd}: {e}")))?;
            msds.push(crate::usb_msd::UsbMsd::new(f, 2048, true));
        }
        for ud in config.usb_disks.iter() {
            tracing::info!(path = %ud, "opening USB mass-storage disk (arm xhci)");
            let f = crate::diskfile::open_disk(ud, false, &config.work_dir)
                .map_err(|e| VmmError::Load(format!("open usb disk {ud}: {e}")))?;
            msds.push(crate::usb_msd::UsbMsd::new(f, 512, false));
        }
        let xhci = crate::xhci::Xhci::with_storage(config.input.xhci_ports, msds);
        hid_queue = Some(xhci.hid_queue());
        // 0:3.0 pin INTA -> (3+0)%4 = 3 -> link L003 -> GIC SPI 38.
        br.add(0, 3, 0, Box::new(xhci));
        tracing::info!(usb_cdroms = config.usb_cdroms.len(), usb_disks = config.usb_disks.len(), "arm pci: xHCI USB controller (keyboard + tablet) at 0:3.0");
    }
    #[cfg(not(feature = "dev-xhci"))]
    if config.input.xhci {
        return Err(VmmError::Load("input.xhci requested but this build lacks `dev-xhci`".into()));
    }
    // virtio-gpu-pci (0:4.0) when a display is configured: class 0x0380 (UEFI GOP) unless vga_compat.
    // With `display.ramfb = true` (arm UEFI) no virtio-gpu is added: AAVMF's QemuRamfbDxe provides
    // the GOP as a linear framebuffer (the virtio-gpu GOP is PixelBltOnly, which the Windows boot
    // manager's direct-framebuffer path cannot use).
    let mut display_fb = None;
    #[cfg(feature = "dev-virtio-gpu")]
    if let Some(disp) = config.display.as_ref() {
        if disp.ramfb {
            display_fb = Some(std::sync::Arc::new(std::sync::Mutex::new(
                crate::framebuffer::Framebuffer::blank(disp.width.max(640), disp.height.max(480)),
            )));
            tracing::info!(w = disp.width.max(640), h = disp.height.max(480), "arm pci: ramfb display (fw_cfg etc/ramfb), no virtio-gpu");
        } else {
        let dw = disp.width.max(640);
        let dh = disp.height.max(480);
        let vga = disp.device == easy_hypervisor_config::DisplayDevice::VirtioVga || disp.vga_compat;
        let gpu = crate::virtio_pci_gpu::VirtioPciGpu::with_size_mode(39, dw, dh, vga);
        display_fb = Some(gpu.shared_fb());
        // 0:4.0 pin INTA -> (4+0)%4 = 0 -> link L000 -> GIC SPI 35.
        br.add(0, 4, 0, Box::new(gpu));
        tracing::info!(w = dw, h = dh, "arm pci: virtio-gpu-pci at 0:4.0");
        }
    }
    #[cfg(not(feature = "dev-virtio-gpu"))]
    if config.display.as_ref().map(|d| !d.ramfb).unwrap_or(false) {
        return Err(VmmError::Load("display requested but this build lacks `dev-virtio-gpu`".into()));
    }
    // virtio-scsi-pci (0:6.0): disks + CD-ROMs (the Windows on Arm installer needs a CD-ROM). Used
    // whenever storage.controller = "virtio-scsi" or cdroms is non-empty and no virtio-blk disk
    // occupies 0:2.0; when a primary disk is also present it stays on 0:2.0 and the controller
    // carries only the CD-ROMs (luns = cdroms).
    #[cfg(feature = "dev-virtio-scsi")]
    if !config.cdroms.is_empty() {
        let mut luns: Vec<crate::virtio_scsi::ScsiLun> = Vec::new();
        for cd in &config.cdroms {
            let disk = crate::diskfile::open_disk(cd, true, &config.work_dir)
                .map_err(|e| VmmError::Load(format!("open cdrom (virtio-scsi) {cd}: {e}")))?;
            luns.push(crate::virtio_scsi::ScsiLun { disk, cdrom: true });
        }
        let core = crate::virtio_scsi::VirtioScsiCore::new(luns, config.virtio.scsi.queues);
        // 0:6.0 pin INTA -> (6+0)%4 = 2 -> link L002 -> GIC SPI 37.
        br.add(0, 6, 0, Box::new(crate::virtio_core::VirtioPci::new(core, 37)));
        tracing::info!(cdroms = config.cdroms.len(), "arm pci: virtio-scsi-pci (CD-ROMs) at 0:6.0");
    }
    #[cfg(not(feature = "dev-virtio-scsi"))]
    if !config.cdroms.is_empty() {
        return Err(VmmError::Load("cdroms requested but this build lacks `dev-virtio-scsi`".into()));
    }
    // virtio-net-pci (0:5.0) when a network is configured (in-process slirp backend).
    #[cfg(feature = "dev-virtio-net")]
    if let Some(ncfg) = config.network.as_ref() {
        let mut n = crate::virtio_pci_net::VirtioPciNet::new_with_pairs(36, ncfg.queue_pairs);
        // No PCI I/O port space on the arm PCIe host bridge: modern-only (mem BAR0 + MSI-X BAR1).
        n.set_modern_only();
        if let Some(m) = crate::parse_mac(&ncfg.mac) {
            n.set_mac(m);
        }
        // 0:5.0 pin INTA -> (5+0)%4 = 1 -> link L001 -> GIC SPI 36.
        br.add(0, 5, 0, Box::new(n));
        tracing::info!("arm pci: virtio-net-pci at 0:5.0");
    }
    #[cfg(not(feature = "dev-virtio-net"))]
    if config.network.is_some() {
        return Err(VmmError::Load("network requested but this build lacks `dev-virtio-net`".into()));
    }
    Ok((Some(br), hid_queue, display_fb))
}

/// Load an arm64 `Image` and place the DTB right after it. Returns `(entry, dtb_addr)`.
pub(crate) fn load_image_and_dtb(
    config: &MachineConfig,
    kernel: &str,
    mem: &GuestMemoryMmap,
    mem_size: u64,
    vcpus: u32,
    virtio: &[(u64, u32)],
    gicv3: bool,
    reserved: &[(u64, u64)],
    flash: &[(u64, u64)],
) -> Result<(u64, u64), VmmError> {
    let image = std::fs::read(kernel)
        .map_err(|e| VmmError::Load(format!("read {kernel}: {e}")))?;
    if image.len() < 64 {
        return Err(VmmError::Load(format!("{kernel}: too small for an arm64 Image")));
    }
    let mut hdr = [0u8; 64];
    hdr.copy_from_slice(&image[..64]);
    let h = ImageHeader::parse(&hdr).map_err(|e| VmmError::Load(format!("{kernel}: {e}")))?;
    let load = h.load_addr(VIRT_RAM_BASE);
    let end = load + image.len() as u64;
    if end > VIRT_RAM_BASE + mem_size {
        return Err(VmmError::Load(format!(
            "Image {:#x}..{:#x} exceeds RAM {:#x}..{:#x}",
            load,
            end,
            VIRT_RAM_BASE,
            VIRT_RAM_BASE + mem_size
        )));
    }
    mem.write_slice(&image, GuestAddress(load))
        .map_err(|e| VmmError::Memory(format!("load Image: {e}")))?;
    // Optional initramfs: placed 2 MiB-aligned after the kernel image (its declared image_size
    // covers .bss, so use that when it is larger than the file length).
    let kernel_end = load + h.image_size.max(image.len() as u64);
    let mut initrd_range = None;
    let mut next_free = (end + 0xfff) & !0xfff;
    if let Some(path) = config.initrd.as_ref() {
        let initrd = std::fs::read(path)
            .map_err(|e| VmmError::Load(format!("read initrd {path}: {e}")))?;
        let start = (kernel_end + 0x1f_ffff) & !0x1f_ffff;
        let istart = start;
        let iend = istart + initrd.len() as u64;
        if iend > VIRT_RAM_BASE + mem_size {
            return Err(VmmError::Load(format!(
                "initrd {:#x}..{:#x} exceeds RAM", istart, iend
            )));
        }
        mem.write_slice(&initrd, GuestAddress(istart))
            .map_err(|e| VmmError::Memory(format!("load initrd: {e}")))?;
        initrd_range = Some((istart, iend));
        next_free = (iend + 0xfff) & !0xfff;
    }
    let dtb_addr = next_free;
    let dtb_max = 0x10000u64;
    if dtb_addr + dtb_max > VIRT_RAM_BASE + mem_size {
        return Err(VmmError::Load("not enough RAM for the DTB".into()));
    }
    let bootargs = config.cmdline.clone().unwrap_or_default();
    let dtb = build_virt_dtb_reserved(vcpus, mem_size, &bootargs, virtio, initrd_range, dtb_addr, dtb_max, gicv3, reserved, flash);
    mem.write_slice(&dtb, GuestAddress(dtb_addr))
        .map_err(|e| VmmError::Memory(format!("load DTB: {e}")))?;
    tracing::info!(
        entry = format!("{:#x}", load),
        dtb = format!("{:#x}", dtb_addr),
        dtb_len = dtb.len(),
        initrd = ?initrd_range,
        "loaded arm64 Image + initrd + DTB"
    );
    Ok((load, dtb_addr))
}

impl MicroVm {
    /// Build the AArch64 `virt` machine (direct Image boot, GICv3, PL011, virtio-mmio).
    pub fn create_aarch64(config: &MachineConfig) -> Result<Self, VmmError> {
        let fw = config.resolved_firmware();
        if let Some(fw) = fw.as_ref() {
            return Self::create_aarch64_uefi(config, fw);
        }
        let kernel = config
            .kernel
            .as_ref()
            .ok_or_else(|| VmmError::Load("virt machine needs a kernel Image".into()))?;
        let mem_size: u64 = (config.memory_mib as u64) << 20;
        if mem_size == 0 {
            return Err(VmmError::Memory("memory_mib must be > 0".into()));
        }
        let (mem, memory_map) = crate::allocate_guest_memory_ranges_with_map(
            config,
            &[(GuestAddress(VIRT_RAM_BASE), mem_size as usize)],
        )?;
        let hv: Arc<dyn hv::Hypervisor> = crate::open_hypervisor(config)?;
        let vm: Arc<dyn hv::Vm> = Arc::from(
            hv.create_vm(mem_size)
                .map_err(|e| VmmError::Kvm(e.to_string()))?,
        );
        let ctl = Arc::new(crate::control::VmContext::new());
        // GICv3: SPIs start at 32 on the virt machine; virtio-mmio uses SPI 32..
        vm.arm_fwcfg(mem_size, config.vcpus.max(1) as u32)
            .map_err(|e| VmmError::Kvm(format!("arm fwcfg: {e}")))?;
        vm.init_gic(config.hypervisor != easy_hypervisor_config::HypervisorKind::Tcg || config.arm_gic.as_deref() == Some("v3")).map_err(|e| VmmError::Kvm(e.to_string()))?;
        let host_base = {
            use vm_memory::{GuestMemoryBackend, GuestMemoryRegion};
            let region = mem
                .find_region(GuestAddress(VIRT_RAM_BASE))
                .ok_or_else(|| VmmError::Memory("RAM region not found".into()))?;
            region
                .get_host_address(vm_memory::MemoryRegionAddress(0))
                .map_err(|e| VmmError::Memory(e.to_string()))? as u64
        };
        vm.set_memory_slot(hv::MemorySlot {
            slot: 0,
            guest_phys_addr: VIRT_RAM_BASE,
            memory_size: mem_size,
            userspace_addr: host_base,
            flags: 0,
        })
        .map_err(|e| VmmError::Kvm(e.to_string()))?;
        ctl.ram_slots
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push((0, VIRT_RAM_BASE, mem_size));

        // GIC interrupt ids: SPIs start at 32; virtio-mmio slot i uses SPI 16+i (GIC id 48+i),
        // matching qemu's `virt` machine layout.
        let mut virtio_irqs: Vec<(u64, u32)> = Vec::new();
        for i in 0..VIRT_VIRTIO_MMIO_COUNT.min(8) {
            virtio_irqs.push((
                VIRT_VIRTIO_MMIO + i * VIRT_VIRTIO_MMIO_STRIDE,
                48 + i as u32,
            ));
        }
        let acpi_base = crate::arch::aarch64::acpi::reserved_base(VIRT_RAM_BASE, mem_size);
        let gicv3_dt = config.hypervisor != easy_hypervisor_config::HypervisorKind::Tcg
            || config.arm_gic.as_deref() == Some("v3");
        let (entry, dtb_addr) = load_image_and_dtb(
            config,
            kernel,
            &mem,
            mem_size,
            config.vcpus.max(1) as u32,
            &virtio_irqs,
            gicv3_dt,
            &[(acpi_base, crate::arch::aarch64::acpi::ACPI_SIZE)],
            &[],
        )?;

        // ACPI tables for the arm virt machine (used by UEFI firmware and UEFI-aware OSes; the
        // DT-boot Linux path ignores them). Placed in the top-of-RAM reserved area (DTB
        // /reserved-memory keeps the DT-boot kernel away from it).
        {
            let gicv3_hw = config.hypervisor != easy_hypervisor_config::HypervisorKind::Tcg
                || config.arm_gic.as_deref() == Some("v3");
            let mmio: Vec<crate::arch::aarch64::acpi::MmioDev> = virtio_irqs
                .iter()
                .enumerate()
                .map(|(i, &(base, gsi))| crate::arch::aarch64::acpi::MmioDev { uid: i as u8, addr: base, gsi })
                .collect();
            let built = crate::arch::aarch64::acpi::build(
                config.vcpus.max(1) as u32, gicv3_hw, &mmio, acpi_base + 0x1000);
            use vm_memory::Bytes;
            mem.write_slice(&built.rsdp, GuestAddress(acpi_base))
                .map_err(|e| VmmError::Memory(format!("load arm ACPI RSDP: {e}")))?;
            mem.write_slice(&built.tables, GuestAddress(acpi_base + 0x1000))
                .map_err(|e| VmmError::Memory(format!("load arm ACPI tables: {e}")))?;
            tracing::info!(rsdp = format!("{:#x}", acpi_base), tables = built.tables.len(), "arm ACPI tables loaded");
        }

        // Serial sink: the PL011 writes to the configured serial log (the same SharedSink the x86
        // machines use); None when no log path is configured.
        let serial = config
            .serial_log
            .as_ref()
            .and_then(|p| std::fs::File::create(p).ok())
            .map(|f| Arc::new(std::sync::Mutex::new(f)));
        let serial_rx = Arc::new(std::sync::Mutex::new(std::collections::VecDeque::<u8>::new()));
        let serial_rx_pending = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let uart = Pl011::new(crate::arch::aarch64::boot::VIRT_UART0, 33, serial.clone()); // GIC ID 33 = SPI 1
        let virtio = build_arm_virtio(config, &mem, &virtio_irqs)?;
        let (pci, hid_queue, display_fb) = build_arm_pci(config)?;
        let devices = Devices {
            serial: serial.clone(),
            virtio,
            #[cfg(all(feature = "dev-tpm", target_os = "linux"))]
            tpm: None,
            input_events: Arc::new(std::sync::Mutex::new(std::collections::VecDeque::new())),
            display_fb,
            arm_ramfb: None,
            snd_tap: None,
            pci,
            blk_irqfd: None,
            net_irqfd: None,
            gpu_irqfd: None,
            pci_irqfd: None,
            pit_irqfd: None,
            serial_irqfd: None,
            net_ioeventfds: Vec::new(),
            vhost_ioeventfds: Vec::new(),
            vhost_ioevent_done: std::collections::HashSet::new(),
            direct_irqfds: Vec::new(),
            direct_irq_gen_seen: Vec::new(),
            vhost_call_fds: Vec::new(),
            pci_irqfds: std::collections::HashMap::new(),
            pci_intx_level: Vec::new(),
            level_asserted: [false; 48],
            virtio_msi_latch: [false; 48],
            ioapic2_irqfds: std::collections::HashMap::new(),
            serial_rx: serial_rx.clone(),
            serial_rx_pending: serial_rx_pending.clone(),
            #[cfg(feature = "dev-pflash")]
            pflash: None,
            #[cfg(feature = "dev-applesmc")]
            applesmc: None,
            x86: None,
            arm_uart: Some(uart),
            arm_uart_irq_latched: false,
        };
        let vm_arc = vm.clone();
        let mem_arc = mem.clone();
        // Scripted HID key for the UEFI boot prompt ("Press any key to boot from CD or DVD"):
        // EHYP_HID_KEY=<ascii char> pushed to the xHCI keyboard queue every EHYP_HID_KEY_EVERY_MS
        // starting EHYP_HID_KEY_MS after boot (defaults 500 / 500 ms).
        if let (Some(q), Some(ch)) = (hid_queue.clone(), crate::envcfg::get("EHYP_HID_KEY").and_then(|s| s.chars().next())) {
            let ms: u64 = crate::envcfg::get("EHYP_HID_KEY_MS").and_then(|v| v.parse().ok()).unwrap_or(500);
            let every: u64 = crate::envcfg::get("EHYP_HID_KEY_EVERY_MS").and_then(|v| v.parse().ok()).unwrap_or(500);
            let until: u64 = crate::envcfg::get("EHYP_HID_KEY_UNTIL_MS").and_then(|v| v.parse().ok()).unwrap_or(60000);
            std::thread::spawn(move || {
                let t0 = std::time::Instant::now();
                std::thread::sleep(std::time::Duration::from_millis(ms));
                while t0.elapsed().as_millis() as u64 <= until {
                    if let Ok(mut g) = q.lock() {
                        g.push_back(crate::input::HidEvent::Key { ch, down: true });
                        g.push_back(crate::input::HidEvent::Key { ch, down: false });
                    }
                    std::thread::sleep(std::time::Duration::from_millis(every));
                }
            });
        }
        Ok(MicroVm {
            hv,
            vm: vm_arc.clone(),
            memory: mem,
            memory_map,
            device_process: config.sandbox.device_process,
            _fw_memory: None,
            fw_vars_path: None,
            split_irqchip: false,
            virtio_irq_base: 48,
            ecam_base: crate::arch::aarch64::boot::VIRT_PCIE_ECAM_BASE,
            kernel_format: KernelFormat::Image,
            entry_rip: entry,
            dtb_addr: dtb_addr,
            vcpus: config.vcpus.max(1),
            smp: config.smp,
            cpu_model: config.cpu,
            cpu_features: config.cpu_features.clone(),
            acpi_flags: config.acpi_flags(),
            gdb_addr: if config.debug.gdb.is_empty() {
                None
            } else {
                Some(config.debug.gdb.clone())
            },
            mperf_fix: false,
            devices: Arc::new(std::sync::Mutex::new(devices)),
            ctx: DevCtx {
                serial_path_for_tick: config.serial_log.clone(),
                vm: vm_arc.clone(),
                memory: mem_arc,
                split_irqchip: false,
                virtio_irq_base: 48,
                ecam_base: crate::arch::aarch64::boot::VIRT_PCIE_ECAM_BASE,
                ctl: ctl.clone(),
            },
            vp_yield: Arc::new(crate::cpuio::NeedsYield::new()),
            ctl,
            hid_queue,
        })
    }
}

/// Shared post-setup helper for the arm virt machine: build the Devices struct and MicroVm.
impl MicroVm {
    /// Build the AArch64 `virt` machine with UEFI firmware (AAVMF / EDK2 ArmVirtQemu):
    ///   * CODE pflash at guest-physical 0 (64 MiB), VARS pflash at 0x0400_0000 (64 MiB);
    ///   * RAM at 0x4000_0000 (the firmware's PciHostBridge and loader use the DT /memory node);
    ///   * DT built with /flash@0 (the firmware's flash driver finds the pflash) + ACPI blob in
    ///     the top-of-RAM reserved area, exposed to the firmware via `/chosen/linux,initrd-*` not
    ///     needed: EDK2 reads ACPI from its own tables if it finds the RSDP in the EFI config table,
    ///     which the firmware's virt platform (ArmVirtQemu) gets from the DT `chosen` node's
    ///     `linux,uefi-system-table`? No — the firmware ITSELF creates ACPI if given the DT; a
    ///     UEFI-booted Linux finds ACPI through the EFI config table the firmware publishes.
    ///   * the BSP starts at EL1h with PC = 0 (the CODE pflash reset vector) and x0 = DTB.
    pub(crate) fn create_aarch64_uefi(
        config: &MachineConfig,
        fw: &easy_hypervisor_config::Firmware,
    ) -> Result<Self, VmmError> {
        let mem_size: u64 = (config.memory_mib as u64) << 20;
        if mem_size == 0 {
            return Err(VmmError::Memory("memory_mib must be > 0".into()));
        }
        let code = std::fs::read(&fw.code)
            .map_err(|e| VmmError::Load(format!("read UEFI CODE {}: {e}", fw.code)))?;
        let vars = if fw.vars.is_empty() {
            Vec::new()
        } else {
            std::fs::read(&fw.vars)
                .map_err(|e| VmmError::Load(format!("read UEFI VARS {}: {e}", fw.vars)))?
        };
        // ARM virt pflash layout (qemu): two 64 MiB banks. CODE at 0, VARS at 0x0400_0000.
        const PFLASH_BANK: usize = 0x400_0000;
        let mut code_img = vec![0xFFu8; PFLASH_BANK];
        let n = code.len().min(PFLASH_BANK);
        code_img[..n].copy_from_slice(&code[..n]);
        let mut vars_img = vec![0xFFu8; PFLASH_BANK];
        let nv = vars.len().min(PFLASH_BANK);
        vars_img[..nv].copy_from_slice(&vars[..nv]);
        if code.len() > PFLASH_BANK {
            tracing::warn!(len = code.len(), "UEFI CODE larger than 64 MiB bank; truncated");
        }
        let (mem, memory_map) = crate::allocate_guest_memory_ranges_with_map(
            config,
            &[(GuestAddress(VIRT_RAM_BASE), mem_size as usize)],
        )?;
        let hv: Arc<dyn hv::Hypervisor> = crate::open_hypervisor(config)?;
        let vm: Arc<dyn hv::Vm> = Arc::from(
            hv.create_vm(mem_size)
                .map_err(|e| VmmError::Kvm(e.to_string()))?,
        );
        let ctl = Arc::new(crate::control::VmContext::new());
        vm.init_gic(config.hypervisor != easy_hypervisor_config::HypervisorKind::Tcg || config.arm_gic.as_deref() == Some("v3")).map_err(|e| VmmError::Kvm(e.to_string()))?;
        let host_base = {
            use vm_memory::{GuestMemoryBackend, GuestMemoryRegion};
            let region = mem
                .find_region(GuestAddress(VIRT_RAM_BASE))
                .ok_or_else(|| VmmError::Memory("RAM region not found".into()))?;
            region
                .get_host_address(vm_memory::MemoryRegionAddress(0))
                .map_err(|e| VmmError::Memory(e.to_string()))? as u64
        };
        vm.set_memory_slot(hv::MemorySlot {
            slot: 0,
            guest_phys_addr: VIRT_RAM_BASE,
            memory_size: mem_size,
            userspace_addr: host_base,
            flags: 0,
        })
        .map_err(|e| VmmError::Kvm(e.to_string()))?;
        ctl.ram_slots
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push((0, VIRT_RAM_BASE, mem_size));
        // Map the two pflash banks into the VM (backend-side device; TCG only for now).
        vm.arm_fwcfg(mem_size, config.vcpus.max(1) as u32)
            .map_err(|e| VmmError::Kvm(format!("arm fwcfg: {e}")))?;
        vm.map_arm_pflash(0, code_img)
            .map_err(|e| VmmError::Kvm(format!("map arm pflash CODE: {e}")))?;
        vm.map_arm_pflash(0x0400_0000, vars_img)
            .map_err(|e| VmmError::Kvm(format!("map arm pflash VARS: {e}")))?;

        let mut virtio_irqs: Vec<(u64, u32)> = Vec::new();
        for i in 0..VIRT_VIRTIO_MMIO_COUNT.min(8) {
            virtio_irqs.push((VIRT_VIRTIO_MMIO + i * VIRT_VIRTIO_MMIO_STRIDE, 48 + i as u32));
        }
        // ACPI tables for the UEFI path: EDK2 (ArmVirtQemu) installs ACPI only through the qemu
        // fw_cfg table-loader files (etc/acpi/tables, etc/table-loader, etc/acpi/rsdp). Without
        // them the firmware publishes no ACPI tables and a Linux EFI stub gets an empty ACPI
        // configuration table (and hangs in early init).
        {
            let mmio_acpi: Vec<crate::arch::aarch64::acpi::MmioDev> = virtio_irqs
                .iter()
                .enumerate()
                .map(|(i, &(base, gsi))| crate::arch::aarch64::acpi::MmioDev { uid: i as u8, addr: base, gsi })
                .collect();
            let gicv3_hw = config.arm_gic.as_deref() == Some("v3")
                || config.hypervisor != easy_hypervisor_config::HypervisorKind::Tcg;
            let la = crate::arch::aarch64::acpi::build_loader(
                config.vcpus.max(1) as u32, gicv3_hw, &mmio_acpi);
            // SMBIOS/DMI tables (AAVMF's SmbiosPlatformDxe reads etc/smbios/smbios-tables +
            // etc/smbios/smbios-anchor from fw_cfg, exactly like OVMF/qemu).
            let smbios_tables = crate::smbios::build_table_n(
                config.vcpus.max(1) as u32,
                (mem_size >> 20) as u32,
                false,
            );
            let mut fwfiles = vec![
                ("etc/acpi/tables".to_string(), la.tables),
                ("etc/table-loader".to_string(), la.loader),
                ("etc/acpi/rsdp".to_string(), la.rsdp),
                ("etc/smbios/smbios-tables".to_string(), smbios_tables.clone()),
                ("etc/smbios/smbios-anchor".to_string(), crate::smbios::build_anchor(smbios_tables.len())),
            ];
            // AAVMF installs the EFI_MEMORY_ATTRIBUTE_PROTOCOL (ArmMmuLib) unless this fw_cfg file
            // says otherwise. With the protocol present, the Windows boot manager (cdboot/bootmgfw)
            // rebuilds its own page tables from the GCD attributes and marks its own code pages XP
            // -> instruction abort at EL1. qemu/dockur pass the same opt-out; do the same.
            if !crate::envcfg::flag("EHYP_ARM_KEEP_MEMATTR") {
                fwfiles.push((
                    "opt/org.tianocore/UninstallMemAttrProtocol".to_string(),
                    b"y".to_vec(),
                ));
            }
            let ramfb = config.display.as_ref().map(|d| d.ramfb).unwrap_or(false);
            if ramfb {
                // QemuRamfbDxe: 28-byte RAMFB_CONFIG, zeroed until the firmware writes it.
                fwfiles.push(("etc/ramfb".to_string(), vec![0u8; 28]));
            }
            vm.arm_fwcfg_files(fwfiles)
                .map_err(|e| VmmError::Kvm(format!("arm fwcfg files: {e}")))?;
            if ramfb {
                vm.arm_fwcfg_writable_files(vec!["etc/ramfb".to_string()])
                    .map_err(|e| VmmError::Kvm(format!("arm fwcfg writable: {e}")))?;
            }
        }
        let acpi_base = crate::arch::aarch64::acpi::reserved_base(VIRT_RAM_BASE, mem_size);
        // DTB placed at the top of the low 2 MiB of RAM? The firmware expects the DTB pointer in
        // x0 at entry, anywhere in RAM that does not overlap the firmware's own allocations: put
        // it at a fixed low RAM address (0x4000_0000 + 0x100000 = 1 MiB into RAM).
        // AAVMF's PrePi parses the DT from a FIXED address (the start of RAM, 0x4000_0000), unlike
        // the Linux Image path where x0 = wherever we place it. QEMU's firmware boot puts the DTB
        // at the RAM base; do the same here or the firmware sees no /memory node (defaults to
        // 128 MiB) and builds an empty page table.
        let dtb_addr = VIRT_RAM_BASE;
        let dtb_max = 0x10000u64;
        let flash: Vec<(u64, u64)> = vec![(0u64, PFLASH_BANK as u64), (0x0400_0000u64, PFLASH_BANK as u64)];
        let bootargs = config.cmdline.clone().unwrap_or_default();
        let gicv3_uefi = config.arm_gic.as_deref() == Some("v3")
            || config.hypervisor != easy_hypervisor_config::HypervisorKind::Tcg;
        let dtb = crate::arch::aarch64::boot::build_virt_dtb_reserved(
            config.vcpus.max(1) as u32,
            mem_size,
            &bootargs,
            &virtio_irqs,
            None,
            dtb_addr,
            dtb_max,
            gicv3_uefi,
            &[(acpi_base, crate::arch::aarch64::acpi::ACPI_SIZE)],
            &flash,
        );
        use vm_memory::Bytes;
        mem.write_slice(&dtb, GuestAddress(dtb_addr))
            .map_err(|e| VmmError::Memory(format!("load UEFI DTB: {e}")))?;
        // The ACPI tables are published to the firmware via fw_cfg table-loader (see above).
        let serial = config
            .serial_log
            .as_ref()
            .and_then(|p| std::fs::File::create(p).ok())
            .map(|f| Arc::new(std::sync::Mutex::new(f)));
        let serial_rx = Arc::new(std::sync::Mutex::new(std::collections::VecDeque::<u8>::new()));
        let serial_rx_pending = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let uart = Pl011::new(crate::arch::aarch64::boot::VIRT_UART0, 33, serial.clone());
        let virtio = build_arm_virtio(config, &mem, &virtio_irqs)?;
        let (pci, hid_queue, display_fb) = build_arm_pci(config)?;
        let devices = Devices {
            serial: serial.clone(),
            virtio,
            #[cfg(all(feature = "dev-tpm", target_os = "linux"))]
            tpm: None,
            input_events: Arc::new(std::sync::Mutex::new(std::collections::VecDeque::new())),
            display_fb,
            arm_ramfb: None,
            snd_tap: None,
            pci,
            blk_irqfd: None,
            net_irqfd: None,
            gpu_irqfd: None,
            pci_irqfd: None,
            pit_irqfd: None,
            serial_irqfd: None,
            net_ioeventfds: Vec::new(),
            vhost_ioeventfds: Vec::new(),
            vhost_ioevent_done: std::collections::HashSet::new(),
            direct_irqfds: Vec::new(),
            direct_irq_gen_seen: Vec::new(),
            vhost_call_fds: Vec::new(),
            pci_irqfds: std::collections::HashMap::new(),
            pci_intx_level: Vec::new(),
            level_asserted: [false; 48],
            virtio_msi_latch: [false; 48],
            ioapic2_irqfds: std::collections::HashMap::new(),
            serial_rx: serial_rx.clone(),
            serial_rx_pending: serial_rx_pending.clone(),
            #[cfg(feature = "dev-pflash")]
            pflash: None,
            #[cfg(feature = "dev-applesmc")]
            applesmc: None,
            x86: None,
            arm_uart: Some(uart),
            arm_uart_irq_latched: false,
        };
        let vm_arc = vm.clone();
        let mem_arc = mem.clone();
        Ok(MicroVm {
            hv,
            vm: vm_arc.clone(),
            memory: mem,
            memory_map,
            device_process: config.sandbox.device_process,
            _fw_memory: None,
            fw_vars_path: None,
            split_irqchip: false,
            virtio_irq_base: 48,
            ecam_base: crate::arch::aarch64::boot::VIRT_PCIE_ECAM_BASE,
            kernel_format: KernelFormat::Uefi,
            entry_rip: 0,
            dtb_addr,
            vcpus: config.vcpus.max(1),
            smp: config.smp,
            cpu_model: config.cpu,
            cpu_features: config.cpu_features.clone(),
            acpi_flags: config.acpi_flags(),
            gdb_addr: if config.debug.gdb.is_empty() {
                None
            } else {
                Some(config.debug.gdb.clone())
            },
            mperf_fix: false,
            devices: Arc::new(std::sync::Mutex::new(devices)),
            ctx: DevCtx {
                serial_path_for_tick: config.serial_log.clone(),
                vm: vm_arc.clone(),
                memory: mem_arc,
                split_irqchip: false,
                virtio_irq_base: 48,
                ecam_base: crate::arch::aarch64::boot::VIRT_PCIE_ECAM_BASE,
                ctl: ctl.clone(),
            },
            vp_yield: Arc::new(crate::cpuio::NeedsYield::new()),
            ctl,
            hid_queue: hid_queue.clone(),
        })
    }
}
