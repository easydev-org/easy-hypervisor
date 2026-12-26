//! Machine construction (MicroVm::create + boot setup), split out of lib.rs.

#![allow(unused_imports)]
mod build;
use build::{build_pci_bridge, build_virtio_devices, load_kernel, VdevBundle};
use crate::*;

/// Create the shared PCM tap for `[virtio.snd]` when the device is enabled, and install it on the
/// virtio-snd core during device construction. Returns `None` when virtio-snd is not configured.
pub(crate) fn build_snd_tap(
    config: &MachineConfig,
) -> Option<std::sync::Arc<std::sync::Mutex<crate::virtio_snd::PcmTap>>> {
    #[cfg(feature = "dev-virtio-snd")]
    {
        if config.virtio.snd.enabled {
            return Some(std::sync::Arc::new(std::sync::Mutex::new(crate::virtio_snd::PcmTap::new())));
        }
    }
    let _ = config;
    None
}

impl MicroVm {
    pub fn create(config: &MachineConfig) -> Result<Self, VmmError> {
        crate::virtio_core::set_evio_offer(if config.virtio.evio_offer { crate::virtio_core::EVIO_F_MANAGED | crate::virtio_core::EVIO_F_SHMEM | crate::virtio_core::EVIO_F_HOST_EVENTS } else { 0 });
        if !config.machine.is_direct() {
            return Err(VmmError::NotMicrovm(config.machine.clone()));
        }
        let kernel = config
            .kernel
            .as_ref()
            .ok_or_else(|| VmmError::Load("microvm needs a kernel".into()))?;

        // MEMORY IS CONFIG-DRIVEN. (Previously this was a hard-coded 512 MiB constant that ignored
        // config.memory_mib - a real bug. The guest must see exactly the RAM the config asks for.)
        let mem_size: u64 = (config.memory_mib as u64) << 20;
        let (mem, memory_map) = crate::allocate_guest_memory_with_map(config, mem_size)?;

        let hv: std::sync::Arc<dyn hv::Hypervisor> = crate::open_hypervisor(config)?;
        tracing::info!(max_vcpus = hv.max_vcpus(), max_vcpu_id = hv.max_vcpu_id(), "hypervisor caps");
        let vm: std::sync::Arc<dyn hv::Vm> = std::sync::Arc::from(
            hv.create_vm(mem_size).map_err(|e| VmmError::Kvm(e.to_string()))?,
        );
        let ctl = std::sync::Arc::new(control::VmContext::new());
        setup_irqchip(&vm, config.vcpus.max(1) as u64, config, &ctl)?;
        vm.set_memory_slot(hv::MemorySlot {
            slot: 0,
            guest_phys_addr: 0,
            memory_size: mem_size,
            userspace_addr: mem.get_host_address(GuestAddress(0)).unwrap() as u64,
            flags: 0,
        })
        .map_err(|e| VmmError::Kvm(e.to_string()))?;
        ctl.ram_slots.lock().unwrap_or_else(|e| e.into_inner()).push((0, 0, mem_size));

        // = IRQ TOPOLOGY / ACPI MODE (matches qemu hw/i386/microvm.c) ======================
        // With ioapic2 (ACPI-on) virtio-mmio IRQs are on GSIs 24..47; WITHOUT ioapic2 (acpi=off — the
        // layout the Firecracker/MICROVM guest kernels are built for) they stay on virtio_irq_base = 5,
        // and qemu auto-appends "virtio_mmio.device=512@0x..:irq" per transport to the cmdline.
        // `machine.acpi = false` selects the acpi=off layout (MP table + virtio on GSI 5..); ACPI on
        // (default) uses ioapic2/GSI24+.
        let acpi_off = !config.acpi.tables;
        // Base GSI for the virtio-mmio transports. A caller may pin it with an explicit
        // `virtio_mmio.device=...:N` hint. Otherwise the default depends on the guest:
        //   * bzImage (Linux): GSI 5. Under acpi=off with no MADT/MP table parsed, Linux uses
        //     virtual-wire mode and reads the legacy `virtio_mmio.device=...:5` IRQ; a GSI >= 24 has
        //     no route there (measured: Linux fails to find vda on :24).
        //   * ELF/PVH (NetBSD, FreeBSD): GSI 24 (2nd IOAPIC). NetBSD's virtio_mmio intr_establish
        //     REJECTS legacy ISA IRQs 5..10 (`interrupting on -1`, boot stalls); it accepts GSI >= 24
        //     routed through a second IOAPIC (which we declare in the MP table when base >= 24).
        //     FreeBSD boots on either. So ELF/PVH guests default to 24 to satisfy NetBSD without a
        //     hand-written hint.
        let is_elf_kernel = {
            use std::io::Read;
            let mut m = [0u8; 4];
            std::fs::File::open(kernel.as_str())
                .and_then(|mut f| f.read_exact(&mut m))
                .map(|_| m == [0x7f, b'E', b'L', b'F'])
                .unwrap_or(false)
        };
        // Default virtio-mmio GSI base:
        //   * ACPI ON  -> 24 (the 2nd IOAPIC, GSIs 24..47). Under ACPI the FADT/MADT declare ioapic2
        //     and its GSI-24 window, and delivery is via a direct MSI route to the BSP LAPIC — which
        //     KVM accepts into the LAPIC IRR regardless of whether the guest has programmed an IOAPIC
        //     pin RTE yet. That is what makes an early virtio-blk completion never get dropped.
        //     MEASURED: acpi=on + Linux + GSI24 = 12/12 boots under irqchip=kernel (vs ~50% hang on
        //     GSI5, where the in-kernel IOAPIC pin-5 RTE is not yet programmed during early boot and
        //     the completion IRQ is silently dropped). It also satisfies NetBSD (which rejects legacy
        //     ISA IRQs 5..10). So ACPI guests ALL use 24, Linux included.
        //   * ACPI OFF -> legacy virtual-wire: Linux reads the `virtio_mmio.device=...:5` cmdline hint
        //     (GSI>=24 has no route without the MADT/ioapic2), so bzImage stays on 5; ELF/PVH guests
        //     go through the MP-table 2nd IOAPIC on 24.
        let default_virtio_irq_base = if config.machine == MachineKind::Firecracker {
            // Firecracker ABI: virtio-mmio on GSI 5.. (single IOAPIC, no ioapic2), for any kernel.
            5
        } else if acpi_off {
            if is_elf_kernel { 24 } else { 5 }
        } else {
            24
        };
        let virtio_irq_base: u32 = config
            .cmdline
            .as_deref()
            .and_then(parse_virtio_mmio_irq)
            .unwrap_or(default_virtio_irq_base);
        let blk_gsi = virtio_irq_base;
        let net_gsi = virtio_irq_base + 1;
        let gpu_gsi = virtio_irq_base + 2;

        // 1. DETECT THE KERNEL FORMAT AND LOAD IT (named step; see load_kernel).
        let (kernel_format, setup_header, pvh_entry) = load_kernel(config, kernel, &mem, mem_size)?;

        // = VIRTIO-MMIO DEVICES + TPM (one named step; see build_virtio_devices) =============
        #[allow(unused_variables)]
        // virtio-snd PCM tap (ehctrl audio): created once and shared with Devices + the snd device.
        let snd_tap = build_snd_tap(config);
        let VdevBundle { #[cfg(feature = "dev-virtio-blk")] blk, #[cfg(feature = "dev-virtio-blk")] blk_vhost_user, #[cfg(feature = "dev-virtio-net")] net, #[cfg(feature = "dev-virtio-net")] net_vhost_user, #[cfg(feature = "dev-virtio-gpu")] gpu_dev, #[cfg(feature = "dev-virtio-input")] input_kbd, #[cfg(feature = "dev-virtio-input")] input_tab, #[cfg(feature = "dev-virtio-balloon")] balloon, #[cfg(all(feature = "dev-tpm", unix))] tpm, mmio_devs, extra_mmio, pci_bridge } =
            build_virtio_devices(config, &mem, mem_size, virtio_irq_base, blk_gsi, net_gsi, gpu_gsi, { let ctl_wake = ctl.clone(); move || ctl_wake.wake_bsp() }, vm.clone(), memory_map.clone(), snd_tap.clone())?;
        // Build + place ACPI (RSDP at 0xE0000, tables at 0xE1000). The kernel finds RSDP by scanning.
        if config.acpi.tables {
            let ecam = if pci_bridge.is_some() {
                Some(acpi::Ecam {
                    base: PCI_ECAM_ADDR,
                    bus_end: 0,
                    ram_top: mem_size,
                    pirq: None,
                })
            } else {
                None
            };
            let acpi = acpi::build_with_pci(
                config.vcpus,
                IOAPIC_GSI_BASE,
                &mmio_devs,
                ecam,
                None,
                &[],
                config.tpm,
                config.acpi_flags(),
            );
            mem.write_slice(&acpi.rsdp, GuestAddress(acpi::RSDP_ADDR))
                .map_err(|e| VmmError::Memory(e.to_string()))?;
            mem.write_slice(&acpi.tables, GuestAddress(acpi::TABLES_ADDR))
                .map_err(|e| VmmError::Memory(e.to_string()))?;
        }
        // Legacy MP table for non-ACPI guests (NetBSD/FreeBSD MICROVM kernels). Harmless for Linux.
        if config.mptable {
            mptable::install(&mem, config.vcpus.max(1), virtio_irq_base, config.cpu)?;
        }

        // 2. WRITE THE BOOT PARAMETERS FOR THE CHOSEN PROTOCOL ===============================
        let cmdline = {
            let base = config.cmdline.clone().unwrap_or_default();
            // Only auto-inject when the caller did not already hand-write a virtio_mmio.device hint —
            // otherwise we would append a second (conflicting) hint for the same address (qemu skips
            // this too; a user-supplied hint is authoritative).
            if (acpi_off || config.machine == MachineKind::Firecracker)
                && !base.contains("virtio_mmio.device=")
            {
                // qemu microvm_fix_kernel_cmdline: append a virtio_mmio.device hint per attached
                // transport so an acpi=off guest (Linux/FreeBSD/NetBSD Firecracker configs) discovers
                // the devices without ACPI. Layout: base+i*512, IRQ = virtio_irq_base + i.
                let mut c = base;
                for (i, present) in [
                    (
                        0u32,
                        !mmio_devs.is_empty() && !config.resolved_disks().is_empty(),
                    ),
                    (1u32, {
                        #[cfg(feature = "dev-virtio-net")]
                        { net.is_some() }
                        #[cfg(not(feature = "dev-virtio-net"))]
                        { false }
                    }),
                    (2u32, {
                        #[cfg(feature = "dev-virtio-gpu")]
                        { gpu_dev.is_some() }
                        #[cfg(not(feature = "dev-virtio-gpu"))]
                        { false }
                    }),
                ] {
                    if present {
                        c.push_str(&format!(
                            " virtio_mmio.device=512@0x{:x}:{}",
                            VIRTIO_MMIO_BASE + (i as u64) * VIRTIO_MMIO_LEN,
                            virtio_irq_base + i,
                        ));
                    }
                }
                c
            } else {
                base
            }
        };
        let entry_rip = match kernel_format {
            // create() (the microvm constructor) never produces Uefi; that is create_pc().
            KernelFormat::Uefi => unreachable!("microvm constructor produced Uefi format"),
            #[cfg(feature = "boot-bzimage")]
            KernelFormat::BzImage => {
                // Zero page (boot_params) at 0x7000: setup header + loader tag + e820.
                let mut params = linux_loader::loader::bootparam::boot_params {
                    hdr: setup_header
                        .ok_or_else(|| VmmError::Load("bzImage has no setup header".into()))?,
                    ..Default::default()
                };
                params.hdr.type_of_loader = 0xff; // "no assigned bootloader id"
                params.hdr.cmd_line_ptr = CMDLINE_ADDR as u32;
                params.hdr.boot_flag = 0xAA55;
                // Load the initrd (if any) high in RAM, page-aligned, and point the kernel at it. The
                // bzImage protocol reads initrd at hdr.ramdisk_image/size. Place it just below the top
                // of RAM (clear of the kernel at 1 MiB and the zero page / cmdline at low memory).
                if let Some(ipath) = &config.initrd {
                    let initrd = std::fs::read(ipath)
                        .map_err(|e| VmmError::Load(format!("initrd {ipath}: {e}")))?;
                    let size = initrd.len() as u64;
                    let top = mem_size;
                    let addr = ((top - size - 0x10_0000) & !0xFFFu64) & 0xFFFF_FFFFu64; // below 4G, page-aligned
                    mem.write_slice(&initrd, GuestAddress(addr))
                        .map_err(|e| VmmError::Memory(e.to_string()))?;
                    params.hdr.ramdisk_image = addr as u32;
                    params.hdr.ramdisk_size = size as u32;
                    tracing::info!(addr = format!("{:#x}", addr), size, "loaded initrd");
                }
                // Point the kernel straight at our RSDP (Firecracker sets this too).
                params.acpi_rsdp_addr = acpi::RSDP_ADDR;
                // e820: low RAM (0..640 KiB) and high RAM from 1 MiB to the top of guest memory.
                add_e820(&mut params, 0, 0x9_FC00, 1)?;
                add_e820(
                    &mut params,
                    KERNEL_LOAD_ADDR,
                    mem_size - KERNEL_LOAD_ADDR,
                    1,
                )?;
                mem.write_obj(params, GuestAddress(ZERO_PAGE_START))
                    .map_err(|e| VmmError::Memory(e.to_string()))?;
                // command line at 0x20000
                if !cmdline.is_empty() {
                    mem.write_slice(cmdline.as_bytes(), GuestAddress(CMDLINE_ADDR))
                        .map_err(|e| VmmError::Memory(e.to_string()))?;
                    mem.write_obj(0u8, GuestAddress(CMDLINE_ADDR + cmdline.len() as u64))
                        .map_err(|e| VmmError::Memory(e.to_string()))?;
                }
                KERNEL_LOAD_ADDR + 0x200
            }
            #[cfg(not(feature = "boot-bzimage"))]
            KernelFormat::BzImage => {
                return Err(crate::device_support::missing("boot-bzimage", "a bzImage kernel"));
            }
            #[cfg(feature = "boot-multiboot")]
            KernelFormat::Multiboot => {
                // multiboot::load already loaded the segments and wrote multiboot_info + mmap +
                // cmdline; the entry point is all this arm needs to return.
                pvh_entry
                    .ok_or_else(|| VmmError::Load("multiboot kernel has no entry point".into()))?
            }
            #[cfg(not(feature = "boot-multiboot"))]
            KernelFormat::Multiboot => {
                return Err(crate::device_support::missing("boot-multiboot", "a Multiboot kernel"));
            }
            KernelFormat::Pvh => {
                // Command line: zero-terminated ASCII, reachable below 1 MiB.
                if !cmdline.is_empty() {
                    mem.write_slice(cmdline.as_bytes(), GuestAddress(PVH_CMDLINE_ADDR))
                        .map_err(|e| VmmError::Memory(e.to_string()))?;
                    mem.write_obj(0u8, GuestAddress(PVH_CMDLINE_ADDR + cmdline.len() as u64))
                        .map_err(|e| VmmError::Memory(e.to_string()))?;
                }
                // hvm_memmap_table_entry array: low RAM window and high RAM (from 1 MiB).
                use linux_loader::loader::elf::start_info::{
                    hvm_memmap_table_entry, hvm_start_info,
                };
                let mut entries: Vec<hvm_memmap_table_entry> = Vec::new();
                let mut push = |addr: u64, size: u64, type_: u32| {
                    entries.push(hvm_memmap_table_entry {
                        addr,
                        size,
                        type_,
                        reserved: 0,
                    });
                };
                push(0, 0x9_FC00, E820_RAM); // low 640 KiB
                push(0x9_FC00, 0x400, E820_RESERVED); // EBDA/BIOS area
                push(KERNEL_LOAD_ADDR, mem_size - KERNEL_LOAD_ADDR, E820_RAM); // 1 MiB..top
                                                                               // Write the memmap table.
                for (i, e) in entries.iter().enumerate() {
                    mem.write_obj(*e, GuestAddress(PVH_MEMMAP_ADDR + (i as u64) * 24))
                        .map_err(|e| VmmError::Memory(e.to_string()))?;
                }
                // hvm_start_info: magic, version, memmap, cmdline, rsdp.
                let mut si = hvm_start_info::default();
                si.magic = XEN_HVM_START_MAGIC_VALUE;
                si.version = 1;
                si.flags = 0;
                si.nr_modules = 0;
                si.modlist_paddr = 0;
                si.cmdline_paddr = if cmdline.is_empty() {
                    0
                } else {
                    PVH_CMDLINE_ADDR
                };
                si.rsdp_paddr = if !config.acpi.tables { 0 } else { acpi::RSDP_ADDR };
                si.memmap_paddr = PVH_MEMMAP_ADDR;
                si.memmap_entries = entries.len() as u32;
                mem.write_obj(si, GuestAddress(PVH_START_INFO_ADDR))
                    .map_err(|e| VmmError::Memory(e.to_string()))?;
                tracing::info!(
                    start_info = format!("{:#x}", PVH_START_INFO_ADDR),
                    memmap = format!("{:#x}", PVH_MEMMAP_ADDR),
                    entries = entries.len(),
                    "PVH boot params written"
                );
                pvh_entry.ok_or_else(|| VmmError::Load("PVH kernel has no entry point".into()))?
            }
        };

        let serial = config
            .serial_log
            .as_ref()
            .and_then(|p| std::fs::File::create(p).ok())
            .map(|f| std::sync::Arc::new(std::sync::Mutex::new(f)));

        // COM1 RX: if a serial_in path is given, a background thread tails it into a queue the IoIn
        // handler drains. This is how a person (or a test) types into the guest console.
        let serial_rx = Arc::new(std::sync::Mutex::new(
            std::collections::VecDeque::<u8>::new(),
        ));
        let serial_rx_pending = Arc::new(std::sync::atomic::AtomicBool::new(false));
        if let Some(path) = config.serial_in.as_ref() {
            match std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .open(path)
            {
                Ok(mut f) => {
                    let q = serial_rx.clone();
                    let pend = serial_rx_pending.clone();
                    let ctl_wake = ctl.clone();
                    let wake_cb = move || ctl_wake.notify_wake();
                    std::thread::spawn(move || {
                        use std::io::Read;
                        let mut buf = [0u8; 256];
                        loop {
                            match f.read(&mut buf) {
                                // A FIFO read returns 0 on EOF (writer gone) — back off, don't spin.
                                Ok(0) => std::thread::sleep(std::time::Duration::from_millis(50)),
                                Ok(n) => {
                                    let mut g = q.lock().unwrap_or_else(|e| e.into_inner());
                                    for &b in &buf[..n] {
                                        g.push_back(b);
                                    }
                                    pend.store(true, std::sync::atomic::Ordering::Release);
                                    drop(g);
                                    // Event-driven: wake the run loop NOW to deliver GSI4, instead of a
                                    // 5 ms poll thread checking the queue. (notify_wake = eventfd -> epoll
                                    // -> SIGUSR1 kick, all edge-triggered, no idle CPU.)
                                    wake_cb();
                                }
                                Err(_) => std::thread::sleep(std::time::Duration::from_millis(50)),
                            }
                        }
                    });
                }
                Err(e) => tracing::warn!("could not open serial_in {path}: {e}"),
            }
        }
        #[cfg(feature = "dev-virtio-gpu")]
        let gpu_fb = gpu_dev.as_ref().map(|g| g.core.shared_fb());
        #[cfg(not(feature = "dev-virtio-gpu"))]
        let gpu_fb: Option<crate::framebuffer::SharedFb> = None;
        let uart_sink = serial.clone().unwrap_or_else(uart8250::null_sink);
        let uart = uart8250::Uart8250::new(uart_sink.clone());
        let uart_irq = uart.irq.clone();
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
            split_irqchip: config.irqchip == easy_hypervisor_config::Irqchip::Split || vm_arc.requires_userspace_irqchip(),
            virtio_irq_base: virtio_irq_base,
            ecam_base: PCI_ECAM_ADDR,
            kernel_format: kernel_format,
            entry_rip: entry_rip,
            vcpus: config.vcpus.max(1),
            smp: config.smp,
            cpu_model: config.cpu,
            cpu_features: config.cpu_features.clone(),
            acpi_flags: config.acpi_flags(),
            gdb_addr: if config.debug.gdb.is_empty() { None } else { Some(config.debug.gdb.clone()) },
            mperf_fix: config.mperf_fix,
            devices: std::sync::Arc::new(std::sync::Mutex::new(Devices {
                fw_cfg: None,
                port92: 0x02, // bit1 = A20 gate enabled, as a real PC is after reset
                cmos: cmos::Cmos::new(mem_size, 0),
                dma: dma::Dma8237::new(),
                acpi_pm: acpi_pm::AcpiPm::new(),
                cpu_hotplug: cpu_hotplug::CpuHotplug::new(config.vcpus.max(1) as u32),
                ged: ged::Ged::new(),
                ioapic2: ioapic::IoApic2::new(),
                hpet: hpet::Hpet::new(),
                hpet_enabled: false,
                legacy_pci_config: false,
                ioapic0: ioapic::IoApic2::with(ioapic::IOAPIC0_BASE, 0, 0),
                split_last_tick: std::time::Instant::now(),
                rtc_last_tick: std::time::Instant::now(),
                pit_pic: pit_pic::PitPic::new(),
                i8042: i8042::I8042::new(),
                #[cfg(feature = "dev-pflash")]
                pflash: None,
                #[cfg(feature = "dev-applesmc")]
                applesmc: None,
                virtio_msi_latch: [false; 48],
                serial: serial,
                virtio: {
                    #[allow(unused_mut)]
                    let mut v: Vec<(u64, Box<dyn crate::virtio_dev::MmioVirtio>)> = Vec::new();
                    #[cfg(feature = "dev-virtio-blk")]
                    if let Some(b) = blk { v.push((VIRTIO_MMIO_ADDR, Box::new(b))); }
                    #[cfg(feature = "dev-virtio-blk")]
                    if let Some(b) = blk_vhost_user { v.push((VIRTIO_MMIO_ADDR, b)); }
                    #[cfg(feature = "dev-virtio-net")]
                    if let Some(n) = net { v.push((VIRTIO_NET_ADDR, Box::new(n))); }
                    #[cfg(feature = "dev-virtio-net")]
                    if let Some(n) = net_vhost_user { v.push((VIRTIO_NET_ADDR, n)); }
                    #[cfg(feature = "dev-virtio-gpu")]
                    if let Some(g) = gpu_dev { v.push((VIRTIO_GPU_ADDR, Box::new(g))); }
                    #[cfg(feature = "dev-virtio-input")]
                    if let Some(k) = input_kbd { v.push((VIRTIO_INPUT_KBD_ADDR, Box::new(k))); }
                    #[cfg(feature = "dev-virtio-input")]
                    if let Some(t) = input_tab { v.push((VIRTIO_INPUT_TAB_ADDR, Box::new(t))); }
                    #[cfg(feature = "dev-virtio-balloon")]
                    if let Some(b) = balloon { v.push((VIRTIO_BALLOON_ADDR, Box::new(b))); }
                    v.extend(extra_mmio);
                    v
                },
                #[cfg(all(feature = "dev-tpm", unix))]
                tpm: tpm,
                input_events: std::sync::Arc::new(std::sync::Mutex::new(
                    std::collections::VecDeque::new(),
                )),
                display_fb: gpu_fb,
                snd_tap: snd_tap,
                pci: pci_bridge,
                serial_rx: serial_rx,
                serial_rx_pending: serial_rx_pending,
                net_ioeventfds: Vec::new(),
                vhost_ioeventfds: Vec::new(),
                vhost_ioevent_done: std::collections::HashSet::new(),
                direct_irqfds: Vec::new(),
                direct_irq_gen_seen: Vec::new(),
                vhost_call_fds: Vec::new(),
                blk_irqfd: None,
                pit_irqfd: None,
                serial_irqfd: None,
                net_irqfd: None,
                gpu_irqfd: None,
                pci_irqfd: None,
                pci_irqfds: std::collections::HashMap::new(),
                pci_intx_level: Vec::new(),
                ioapic2_irqfds: std::collections::HashMap::new(),
                level_asserted: [false; 48],
                uart_irq: uart_irq.clone(),
                uart,
                uart2: uart8250::Uart8250::with_sink(uart8250::MutexFile::new(uart_sink)),
            })),
            ctx: DevCtx {
                serial_path_for_tick: config.serial_log.clone(),
                vm: vm_arc.clone(),
                memory: mem_arc,
                split_irqchip: config.irqchip == easy_hypervisor_config::Irqchip::Split || vm_arc.requires_userspace_irqchip(),
                virtio_irq_base: virtio_irq_base,
                ecam_base: PCI_ECAM_ADDR,
                ctl: ctl.clone(),
            },
            vp_yield: std::sync::Arc::new(cpuio::NeedsYield::new()),
            ctl,
            hid_queue: None,
        })
    }

    /// Enter a PVH/ELF kernel exactly as Firecracker does (arch/x86_64/regs.rs, BootProtocol::PvhBoot):
    /// 32-bit protected mode (CR0 = PE|ET, CR4 = 0, no paging, no EFER.LME), a 4-entry GDT whose code
    /// descriptor has limit 0xffff_ffff, a real TSS (limit 0x67), %rbx = hvm_start_info, and NO rsp
    /// (the guest sets up its own stack). This is the value-for-value PVH contract; the 32-bit stub in
    /// the kernel then switches itself to long mode.
    pub(crate) fn setup_pvh_boot(
        &self,
        vcpu: &mut dyn crate::hv::VcpuState,
        mem: &(impl crate::hv::GuestMem + ?Sized),
        entry: u64,
        multiboot: bool,
    ) -> Result<(), VmmError> {
        let gdt_table: [u64; 4] = [
            gdt_entry(0, 0, 0),                // NULL
            gdt_entry(0xc09b, 0, 0xffff_ffff), // CODE: 32-bit, g=1, db=1
            gdt_entry(0xc093, 0, 0xffff_ffff), // DATA: 32-bit, g=1, db=1
            gdt_entry(0x008b, 0, 0x67),        // TSS: 32-bit available, limit 0x67
        ];
        for (i, e) in gdt_table.iter().enumerate() {
            mem.write_u64(BOOT_GDT_OFFSET + (i as u64) * 8, *e)?;
        }
        // A real (zeroed) TSS body at the GDT's TSS base 0 is not needed because tr.base stays 0; but
        // the descriptor must be present. Write a zeroed IDT slot as Firecracker does (limit 7).
        mem.write_u64(BOOT_IDT_OFFSET, 0u64)?;

        let code_seg = kvm_segment_from_gdt(gdt_table[1], 1);
        let data_seg = kvm_segment_from_gdt(gdt_table[2], 2);
        let tss_seg = kvm_segment_from_gdt(gdt_table[3], 3);

        let mut sregs = vcpu.get_sregs()?;
        sregs.gdt.base = BOOT_GDT_OFFSET;
        sregs.gdt.limit = (std::mem::size_of_val(&gdt_table)) as u16 - 1;
        sregs.idt.base = BOOT_IDT_OFFSET;
        sregs.idt.limit = (std::mem::size_of::<u64>()) as u16 - 1;
        sregs.cs = code_seg;
        sregs.ds = data_seg;
        sregs.es = data_seg;
        sregs.fs = data_seg;
        sregs.gs = data_seg;
        sregs.ss = data_seg;
        sregs.tr = tss_seg;
        // PVH: 32-bit protected mode, paging OFF. CR0 = PE | ET; CR4 = 0; EFER untouched.
        sregs.cr0 = X86_CR0_PE | 0x10; // PE | ET
        sregs.cr4 = 0;
        sregs.cr3 = 0;
        sregs.efer &= !(EFER_LME | EFER_LMA);
        vcpu.set_sregs(&sregs)?;

        let _ = multiboot;
        let regs = if multiboot {
            #[cfg(feature = "boot-multiboot")]
            {
                // MULTIBOOT v1: %eax = 0x2BADB002, %ebx = &multiboot_info; 32-bit PM, paging off.
                crate::hv_regs::Regs {
                    rflags: 0x2,
                    rax: multiboot::MULTIBOOT_BOOT_MAGIC as u64,
                    rbx: multiboot::MB_INFO_ADDR,
                    rip: entry,
                    ..Default::default()
                }
            }
            #[cfg(not(feature = "boot-multiboot"))]
            {
                return Err(crate::device_support::missing("boot-multiboot", "a Multiboot kernel"));
            }
        } else {
            // PVH regs: rflags=2, rbx=start_info, rip=entry; rsp/rbp/rsi all 0.
            // %rbx is the RAW PHYSICAL address of hvm_start_info, exactly as qemu's pvh_main passes it
            // and as the x86/HVM direct boot ABI specifies. FreeBSD's hammer_time_xen deliberately does
            // `start_info = %rbx - 0x80000000` to form the KERNBASE virtual alias; the kernel's initial
            // page tables map that alias back to the same physical page. Passing a pre-biased %rbx makes
            // the kernel subtract twice, leaving a raw physical pointer used as virtual -> bogus memory
            // map -> CR3 far outside RAM -> #PF (KVM_EXIT_INTERNAL_ERROR DELIVERY_EV). NetBSD reads the raw
            // address directly. Both want the raw physical value, so there is no bias to apply.
            crate::hv_regs::Regs {
                rflags: 0x2,
                rbx: PVH_START_INFO_ADDR,
                rip: entry,
                ..Default::default()
            }
        };
        vcpu.set_regs(&regs)?;
        if multiboot {
            #[cfg(feature = "boot-multiboot")]
            tracing::info!(
                entry = format!("{:#x}", entry),
                info = format!("{:#x}", multiboot::MB_INFO_ADDR),
                "Multiboot boot: 32-bit protected mode, %eax=0x2BADB002, %ebx=multiboot_info"
            );
        } else {
            tracing::info!(
                entry = format!("{:#x}", entry),
                start_info = format!("{:#x}", PVH_START_INFO_ADDR),
                "PVH boot: 32-bit protected mode, %rbx=start_info (Firecracker parity)"
            );
        }
        Ok(())
    }

    /// Enter the CPU in its architectural reset state so it starts executing OVMF at the reset
    /// vector: real mode, CS.base = 0xFFFF0000, CS.selector = 0xF000, EIP = 0xFFF0 (=> linear
    /// 0xFFFFFFF0), CR0 = 0 (PE=0), paging off, all data segments flat. This is exactly what a real
    /// x86 does out of reset, and it is how OVMF's reset stub (`jmp` into 32/64-bit setup) runs.
    pub(crate) fn setup_uefi_reset(&self, vcpu: &mut dyn crate::hv::VcpuState) -> Result<(), VmmError> {
        let mut sregs = vcpu.get_sregs()?;
        // Real-mode code segment at the reset base with a 64 KiB limit.
        sregs.cs = crate::hv_regs::Segment {
            base: 0xFFFF_0000,
            limit: 0xFFFF,
            selector: 0xF000,
            type_: 0xB, // code, execute/read, accessed
            present: 1,
            dpl: 0,
            db: 0, // 16-bit
            s: 1,
            l: 0,
            g: 0,
            avl: 0,
            unusable: 0,
            padding: 0,
        };
        // Real-mode data segments, flat base 0.
        let data = crate::hv_regs::Segment {
            base: 0,
            limit: 0xFFFF,
            selector: 0,
            type_: 0x3,
            present: 1,
            dpl: 0,
            db: 0,
            s: 1,
            l: 0,
            g: 0,
            avl: 0,
            unusable: 0,
            padding: 0,
        };
        sregs.ds = data;
        sregs.es = data;
        sregs.fs = data;
        sregs.gs = data;
        sregs.ss = data;
        // Reset state: no paging, no protected mode, no long mode.
        sregs.cr0 = 0;
        sregs.cr3 = 0;
        sregs.cr4 = 0;
        sregs.efer = 0;
        sregs.gdt.base = 0;
        sregs.gdt.limit = 0;
        sregs.idt.base = 0;
        sregs.idt.limit = 0xFFFF;
        vcpu.set_sregs(&sregs)?;
        // EIP = 0xFFF0; CS:base 0xFFFF0000 => linear 0xFFFFFFF0.
        let regs = crate::hv_regs::Regs {
            rip: 0xFFF0,
            rflags: 0x2,
            ..Default::default()
        };
        vcpu.set_regs(&regs)?;
        tracing::info!("UEFI reset: CS.base=0xffff0000 EIP=0xfff0 (linear 0xffffff f0), real mode");
        Ok(())
    }

    #[cfg(feature = "boot-bzimage")]
    pub(crate) fn setup_long_mode(&self, vcpu: &mut dyn crate::hv::VcpuState, mem: &(impl crate::hv::GuestMem + ?Sized), rip: u64) -> Result<(), VmmError> {
        // = EXACTLY FIRECRACKER'S LinuxBoot sregs/regs (arch/x86_64/regs.rs) ==================
        // Identity-page [0,1GiB) with 2MiB pages.
        mem.write_u64(PML4_START, PDPTE_START | 0x03)?;
        mem.write_u64(PDPTE_START, PDE_START | 0x03)?;
        for i in 0..512u64 {
            mem.write_u64(PDE_START + i * 8, (i << 21) | 0x83)?;
        }
        // GDT: [null, CODE 0xa09b, DATA 0xc093, TSS 0x808b] -> cs=0x08, ds=0x10, tr=0x18.
        let gdt: [u64; 4] = [
            gdt_entry(0, 0, 0),
            gdt_entry(0xa09b, 0, 0xfffff),
            gdt_entry(0xc093, 0, 0xfffff),
            gdt_entry(0x808b, 0, 0xfffff),
        ];
        for (i, e) in gdt.iter().enumerate() {
            mem.write_u64(BOOT_GDT_OFFSET + (i as u64) * 8, *e)?;
        }
        // A real 8-byte IDT at BOOT_IDT_OFFSET (0x520), like Firecracker (idt.limit = 7).
        mem.write_u64(BOOT_IDT_OFFSET, 0u64)?;

        let code = kvm_segment_from_gdt(gdt[1], 1);
        let data = kvm_segment_from_gdt(gdt[2], 2);
        let tss = kvm_segment_from_gdt(gdt[3], 3);

        let mut sregs = vcpu.get_sregs()?;
        sregs.cs = code;
        sregs.ds = data;
        sregs.es = data;
        sregs.fs = data;
        sregs.gs = data;
        sregs.ss = data;
        sregs.tr = tss;
        sregs.gdt.base = BOOT_GDT_OFFSET;
        sregs.gdt.limit = (gdt.len() * 8 - 1) as u16;
        sregs.idt.base = BOOT_IDT_OFFSET;
        sregs.idt.limit = 7;
        sregs.cr3 = PML4_START;
        sregs.cr4 |= X86_CR4_PAE;
        sregs.cr0 |= X86_CR0_PE | X86_CR0_PG;
        sregs.efer |= EFER_LME | EFER_LMA;
        vcpu.set_sregs(&sregs)?;

        let regs = crate::hv_regs::Regs {
            rflags: 0x2,
            rip,
            rsp: BOOT_STACK_POINTER,
            rbp: BOOT_STACK_POINTER,
            rsi: ZERO_PAGE_START,
            ..Default::default()
        };
        vcpu.set_regs(&regs)?;
        Ok(())
    }
}
