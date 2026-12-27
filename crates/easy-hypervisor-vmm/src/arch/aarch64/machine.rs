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
    build_virt_dtb, build_virt_dtb_reserved, ImageHeader, VIRT_RAM_BASE, VIRT_VIRTIO_MMIO, VIRT_VIRTIO_MMIO_COUNT,
    VIRT_VIRTIO_MMIO_STRIDE,
};
use crate::arch::aarch64::pl011::Pl011;
use crate::arch::aarch64::virtio::build_arm_virtio;
use crate::hv;
use crate::{DevCtx, Devices, KernelFormat, MicroVm, VmmError};
use easy_hypervisor_config::MachineConfig;
use vm_memory::{Bytes, GuestAddress, GuestMemoryMmap};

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
    let dtb = build_virt_dtb_reserved(vcpus, mem_size, &bootargs, virtio, initrd_range, dtb_addr, dtb_max, gicv3, reserved);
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
        vm.init_gic(false).map_err(|e| VmmError::Kvm(e.to_string()))?;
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
        let (entry, dtb_addr) = load_image_and_dtb(
            config,
            kernel,
            &mem,
            mem_size,
            config.vcpus.max(1) as u32,
            &virtio_irqs,
            config.hypervisor != easy_hypervisor_config::HypervisorKind::Tcg,
            &[(acpi_base, crate::arch::aarch64::acpi::ACPI_SIZE)],
        )?;

        // ACPI tables for the arm virt machine (used by UEFI firmware and UEFI-aware OSes; the
        // DT-boot Linux path ignores them). Placed in the top-of-RAM reserved area (DTB
        // /reserved-memory keeps the DT-boot kernel away from it).
        {
            let gicv3_hw = config.hypervisor != easy_hypervisor_config::HypervisorKind::Tcg;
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
        let devices = Devices {
            serial: serial.clone(),
            virtio,
            #[cfg(all(feature = "dev-tpm", target_os = "linux"))]
            tpm: None,
            input_events: Arc::new(std::sync::Mutex::new(std::collections::VecDeque::new())),
            display_fb: None,
            snd_tap: None,
            pci: None,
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
            ecam_base: 0,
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
                ecam_base: 0,
                ctl: ctl.clone(),
            },
            vp_yield: Arc::new(crate::cpuio::NeedsYield::new()),
            ctl,
            hid_queue: None,
        })
    }
}
