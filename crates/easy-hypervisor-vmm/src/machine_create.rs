//! Machine construction (MicroVm::create + boot setup), split out of lib.rs.

#![allow(unused_imports)]
use crate::*;

impl MicroVm {
    pub fn create(config: &MachineConfig) -> Result<Self, VmmError> {
        if config.machine != MachineKind::Microvm {
            return Err(VmmError::NotMicrovm(config.machine.clone()));
        }
        let kernel = config
            .kernel
            .as_ref()
            .ok_or_else(|| VmmError::Load("microvm needs a kernel".into()))?;

        // MEMORY IS CONFIG-DRIVEN. (Previously this was a hard-coded 512 MiB constant that ignored
        // config.memory_mib - a real bug. The guest must see exactly the RAM the config asks for.)
        let mem_size: u64 = (config.memory_mib as u64) << 20;
        let mem = Arc::new(
            GuestMemoryMmap::from_ranges(&[(GuestAddress(0), mem_size as usize)])
                .map_err(|e| VmmError::Memory(e.to_string()))?,
        );

        let kvm = Kvm::new().map_err(|e| VmmError::Kvm(e.to_string()))?;
        tracing::info!(
            max_vcpus = kvm.check_extension_int(kvm_ioctls::Cap::MaxVcpus),
            max_vcpu_id = kvm.check_extension_int(kvm_ioctls::Cap::MaxVcpuId),
            "KVM caps"
        );
        let vm = kvm.create_vm().map_err(|e| VmmError::Kvm(e.to_string()))?;
        setup_irqchip(&vm, config.vcpus.max(1) as u64, config)?;
        let region = kvm_bindings::kvm_userspace_memory_region {
            slot: 0,
            guest_phys_addr: 0,
            memory_size: mem_size,
            userspace_addr: mem.get_host_address(GuestAddress(0)).unwrap() as u64,
            flags: 0,
        };
        // Guest-RAM policy: prefer 2 MiB THP + prefault (cheap TLB/paging win; safe, best-effort).
        crate::apply_memory_policy(
            mem.get_host_address(GuestAddress(0)).unwrap() as usize,
            mem_size,
        );
        // SAFETY: `region` describes owned guest memory that outlives the VM; KVM reads it during the call only.
        unsafe {
            vm.set_user_memory_region(region)
                .map_err(|e| VmmError::Kvm(e.to_string()))?
        };

        // = IRQ TOPOLOGY / ACPI MODE (matches qemu hw/i386/microvm.c) ======================
        // With ioapic2 (ACPI-on) virtio-mmio IRQs are on GSIs 24..47; WITHOUT ioapic2 (acpi=off — the
        // layout the Firecracker/MICROVM guest kernels are built for) they stay on virtio_irq_base = 5,
        // and qemu auto-appends "virtio_mmio.device=512@0x..:irq" per transport to the cmdline.
        // `machine.acpi = false` selects the acpi=off layout (MP table + virtio on GSI 5..); ACPI on
        // (default) uses ioapic2/GSI24+.
        let acpi_off = !config.acpi;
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
        let default_virtio_irq_base = if acpi_off {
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
        let VdevBundle { blk, net, gpu_dev, input_kbd, input_tab, balloon, tpm, mmio_devs, pci_bridge } =
            build_virtio_devices(config, &mem, mem_size, virtio_irq_base, blk_gsi, net_gsi, gpu_gsi, wake_bsp)?;
        // Build + place ACPI (RSDP at 0xE0000, tables at 0xE1000). The kernel finds RSDP by scanning.
        if config.acpi {
            let ecam = if pci_bridge.is_some() {
                Some(acpi::Ecam {
                    base: PCI_ECAM_ADDR,
                    bus_end: 0,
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
            );
            mem.write_slice(&acpi.rsdp, GuestAddress(acpi::RSDP_ADDR))
                .map_err(|e| VmmError::Memory(e.to_string()))?;
            mem.write_slice(&acpi.tables, GuestAddress(acpi::TABLES_ADDR))
                .map_err(|e| VmmError::Memory(e.to_string()))?;
        }
        // Legacy MP table for non-ACPI guests (NetBSD/FreeBSD MICROVM kernels). Harmless for Linux.
        if config.mptable {
            mptable::install(&mem, config.vcpus.max(1), virtio_irq_base)?;
        }

        // 2. WRITE THE BOOT PARAMETERS FOR THE CHOSEN PROTOCOL ===============================
        let cmdline = {
            let base = config.cmdline.clone().unwrap_or_default();
            // Only auto-inject when the caller did not already hand-write a virtio_mmio.device hint —
            // otherwise we would append a second (conflicting) hint for the same address (qemu skips
            // this too; a user-supplied hint is authoritative).
            if acpi_off && !base.contains("virtio_mmio.device=") {
                // qemu microvm_fix_kernel_cmdline: append a virtio_mmio.device hint per attached
                // transport so an acpi=off guest (Linux/FreeBSD/NetBSD Firecracker configs) discovers
                // the devices without ACPI. Layout: base+i*512, IRQ = virtio_irq_base + i.
                let mut c = base;
                for (i, present) in [
                    (
                        0u32,
                        !mmio_devs.is_empty() && config.disks.first().is_some(),
                    ),
                    (1u32, net.is_some()),
                    (2u32, gpu_dev.is_some()),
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
            KernelFormat::Multiboot => {
                // multiboot::load already loaded the segments and wrote multiboot_info + mmap +
                // cmdline; the entry point is all this arm needs to return.
                pvh_entry
                    .ok_or_else(|| VmmError::Load("multiboot kernel has no entry point".into()))?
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
                si.rsdp_paddr = if !config.acpi { 0 } else { acpi::RSDP_ADDR };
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
        if let Some(path) = config.serial_in.as_ref() {
            match std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .open(path)
            {
                Ok(mut f) => {
                    let q = serial_rx.clone();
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
                                    drop(g);
                                    // Event-driven: wake the run loop NOW to deliver GSI4, instead of a
                                    // 5 ms poll thread checking the queue. (notify_wake = eventfd -> epoll
                                    // -> SIGUSR1 kick, all edge-triggered, no idle CPU.)
                                    notify_wake();
                                }
                                Err(_) => std::thread::sleep(std::time::Duration::from_millis(50)),
                            }
                        }
                    });
                }
                Err(e) => tracing::warn!("could not open serial_in {path}: {e}"),
            }
        }
        let gpu_fb = gpu_dev.as_ref().map(|g| g.core.shared_fb());
        let uart_sink = serial.clone().unwrap_or_else(uart8250::null_sink);
        let vm_arc = std::sync::Arc::new(vm);
        let mem_arc = mem.clone();
        Ok(MicroVm {
            _kvm: kvm,
            vm: vm_arc.clone(),
            memory: mem,
            _fw_memory: None,
            split_irqchip: config.irqchip == easy_hypervisor_config::Irqchip::Split,
            virtio_irq_base: virtio_irq_base,
            ecam_base: PCI_ECAM_ADDR,
            serial_path_for_tick: config.serial_log.clone(),
            kernel_format: kernel_format,
            entry_rip: entry_rip,
            vcpus: config.vcpus.max(1),
            smp: config.smp,
            devices: std::sync::Arc::new(std::sync::Mutex::new(Devices {
                fw_cfg: None,
                cmos: cmos::Cmos::new(mem_size, 0),
                dma: dma::Dma8237::new(),
                acpi_pm: acpi_pm::AcpiPm::new(),
                ged: ged::Ged::new(),
                ioapic2: ioapic::IoApic2::new(),
                hpet: hpet::Hpet::new(),
                hpet_enabled: false,
                legacy_pci_config: false,
                ioapic0: ioapic::IoApic2::with(ioapic::IOAPIC0_BASE, 0, 0),
                split_last_tick: std::time::Instant::now(),
                pit_pic: pit_pic::PitPic::new(),
                i8042: i8042::I8042::new(),
                virtio_msi_latch: [false; 48],
                serial: serial,
                virtio: {
                    let mut v: Vec<(u64, Box<dyn crate::virtio_dev::MmioVirtio>)> = Vec::new();
                    if let Some(b) = blk { v.push((VIRTIO_MMIO_ADDR, Box::new(b))); }
                    if let Some(n) = net { v.push((VIRTIO_NET_ADDR, Box::new(n))); }
                    if let Some(g) = gpu_dev { v.push((VIRTIO_GPU_ADDR, Box::new(g))); }
                    if let Some(k) = input_kbd { v.push((VIRTIO_INPUT_KBD_ADDR, Box::new(k))); }
                    if let Some(t) = input_tab { v.push((VIRTIO_INPUT_TAB_ADDR, Box::new(t))); }
                    if let Some(b) = balloon { v.push((VIRTIO_BALLOON_ADDR, Box::new(b))); }
                    v
                },
                tpm: tpm,
                input_events: std::sync::Arc::new(std::sync::Mutex::new(
                    std::collections::VecDeque::new(),
                )),
                display_fb: gpu_fb,
                pci: pci_bridge,
                serial_rx: serial_rx,
                blk_irqfd: None,
                net_irqfd: None,
                gpu_irqfd: None,
                pci_irqfd: None,
                uart: std::sync::Arc::new(std::sync::Mutex::new(uart8250::Uart8250::new(
                    uart_sink,
                ))),
            })),
            ctx: DevCtx {
                vm: vm_arc.clone(),
                memory: mem_arc,
                split_irqchip: config.irqchip == easy_hypervisor_config::Irqchip::Split,
                virtio_irq_base: virtio_irq_base,
                ecam_base: PCI_ECAM_ADDR,
                serial_path_for_tick: config.serial_log.clone(),
            },
            vp_yield: std::sync::Arc::new(cpuio::NeedsYield::new()),
        })
    }

    /// Enter a PVH/ELF kernel exactly as Firecracker does (arch/x86_64/regs.rs, BootProtocol::PvhBoot):
    /// 32-bit protected mode (CR0 = PE|ET, CR4 = 0, no paging, no EFER.LME), a 4-entry GDT whose code
    /// descriptor has limit 0xffff_ffff, a real TSS (limit 0x67), %rbx = hvm_start_info, and NO rsp
    /// (the guest sets up its own stack). This is the value-for-value PVH contract; the 32-bit stub in
    /// the kernel then switches itself to long mode.
    pub(crate) fn setup_pvh_boot(
        &self,
        vcpu: &mut impl crate::hv::VcpuSetup,
        mem: &impl crate::hv::GuestMem,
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

        let regs = if multiboot {
            // MULTIBOOT v1: %eax = 0x2BADB002, %ebx = &multiboot_info; 32-bit PM, paging off.
            crate::hv_regs::Regs {
                rflags: 0x2,
                rax: multiboot::MULTIBOOT_BOOT_MAGIC as u64,
                rbx: multiboot::MB_INFO_ADDR,
                rip: entry,
                ..Default::default()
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
    pub(crate) fn setup_uefi_reset(&self, vcpu: &mut impl crate::hv::VcpuSetup) -> Result<(), VmmError> {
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

    pub(crate) fn setup_long_mode(&self, vcpu: &mut impl crate::hv::VcpuSetup, mem: &impl crate::hv::GuestMem, rip: u64) -> Result<(), VmmError> {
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

/// Assemble the q35 PCI host bridge from `config` (machine.pci): a modern virtio-pci-blk on 0:2.0, plus
/// optional AHCI (0:3.0) and NVMe (0:4.0). Returns `None` when `machine.pci` is off. Extracted from
/// `create` so the constructor reads as named steps.
fn build_pci_bridge(config: &MachineConfig) -> Result<Option<pci::PciBridge>, VmmError> {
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
        br.add(0, 3, 0, Box::new(ahci::Ahci::new(16)));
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
struct VdevBundle {
    blk: Option<VirtioBlkMmio>,
    net: Option<VirtioNetMmio>,
    gpu_dev: Option<VirtioGpuMmio>,
    input_kbd: Option<virtio_input::VirtioInput>,
    input_tab: Option<virtio_input::VirtioInput>,
    balloon: Option<virtio_balloon::VirtioBalloonMmio>,
    tpm: Option<tpm_tis::TpmTis>,
    mmio_devs: Vec<acpi::MmioDev>,
    pci_bridge: Option<pci::PciBridge>,
}

/// Build every virtio-mmio device (blk/gpu/input/balloon/net) and the TPM from `config`, together with
/// the ACPI MMIO descriptors that advertise them (and the reserved hotplug slot). Extracted from
/// `create()` so the constructor reads as named steps and this cohesive ~145-line device-wiring block
/// lives on its own.
#[allow(clippy::too_many_arguments)]
fn build_virtio_devices(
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
fn load_kernel(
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
