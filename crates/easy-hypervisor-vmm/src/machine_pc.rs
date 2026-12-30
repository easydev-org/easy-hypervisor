//! The `pc` (UEFI/q35) machine constructors, split out of lib.rs.

#![allow(unused_imports)]
use crate::*;

/// Parse a `xx:xx:xx:xx:xx:xx` MAC string; None when empty or malformed.
#[allow(dead_code)]
fn parse_mac_opt(s: &str) -> Option<[u8; 6]> {
    let parts: Vec<&str> = s.split(':').collect();
    if parts.len() != 6 { return None; }
    let mut out = [0u8; 6];
    for (i, p) in parts.iter().enumerate() {
        out[i] = u8::from_str_radix(p, 16).ok()?;
    }
    Some(out)
}

use easy_hypervisor_config::DisplayDevice;

/// True when the config exposes a display device (None device = headless).
fn display_configured(config: &MachineConfig) -> bool {
    matches!(config.display.as_ref(), Some(d) if d.device != DisplayDevice::None)
}

impl MicroVm {
    /// Build the `pc` machine: a UEFI (OVMF) PC. RAM at 0, OVMF firmware mapped in the top 4 MiB, a
    /// PCIe host bridge with an NVMe disk (and optional AHCI + virtio), ACPI with MCFG. The vCPU is
    /// entered at the x86 reset vector and runs the firmware, which finds and boots the disk.
    pub fn create_pc(config: &MachineConfig) -> Result<Self, VmmError> {
        crate::virtio_core::set_evio_offer(if config.virtio.evio_offer { crate::virtio_core::EVIO_F_MANAGED | crate::virtio_core::EVIO_F_SHMEM | crate::virtio_core::EVIO_F_HOST_EVENTS } else { 0 });
        if !config.machine.is_pc() {
            return Err(VmmError::NotMicrovm(config.machine.clone()));
        }
        let agent_forward = crate::net_forward::ForwardTarget::from_config_spec(&config.agent.forward)
            .map_err(VmmError::Load)?;
        // The host HTTP share (if configured) is reachable from a slirp-only guest at
        // 172.30.0.1:<share-port> / 10.0.2.2:<share-port>; without this forward a guest with no tap
        // could not fetch files (e.g. SetupComplete.cmd downloading easyvm-agent).
        let share_forward: Option<(u16, crate::net_forward::ForwardTarget)> = config
            .share
            .as_ref()
            .and_then(|sh| {
                let port: u16 = sh.listen.rsplit(':').next()?.parse().ok()?;
                let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
                Some((port, crate::net_forward::ForwardTarget::Tcp(addr)))
            });
        let fw = config
            .resolved_firmware()
            .ok_or_else(|| VmmError::Load("pc needs `firmware` (OVMF code+vars)".into()))?;
        #[cfg(not(feature = "dev-applesmc"))]
        if config.input.applesmc {
            return Err(crate::device_support::missing("dev-applesmc", "AppleSMC"));
        }

        // Guest RAM is ONE contiguous range at guest-physical 0. The 32-bit PCI MMIO window (ACPI DWord
        // Memory) + ECAM (0xE0000000) + firmware (0xFFC00000) live in the hole above it, so RAM must not
        // reach past 0xC0000000 (>=4 GiB overlaps ECAM/firmware and KVM_SET_USER_MEMORY_REGION fails with
        // EEXIST). Clamp to 3 GiB below the PCI hole; guests asking for more simply see the clamped size.
        // NOTE: do NOT split low RAM around the hole (2 GiB low + high@4GiB): MEASURED that the split
        // regresses OpenBSD (boot stalls, never reaches login), while a flat map + the single-entry e820
        // below boots both the old AND new OVMF. The real OVMF fix is the contiguous-from-0 e820, not a
        // memory split.
        const LOW_RAM_MAX: u64 = 0xC000_0000; // 3 GiB: below the 32-bit PCI/ECAM window
        const HIGH_RAM_BASE: u64 = 0x1_0000_0000; // RAM above the 4 GiB boundary (qemu-style split)
        let low_ram_max: u64 = match config.memory_low_mib {
            Some(mib) => ((mib as u64) << 20).min(LOW_RAM_MAX),
            None => LOW_RAM_MAX,
        };
        let want: u64 = (config.memory_mib as u64) << 20;
        // qemu q35 splits guest RAM around the PCI hole: [0, low) + [4 GiB, ...), which yields a
        // 3-entry e820 and a 46-bit physical map. A single clamped low map makes Windows' memory
        // manager hang, and macOS XNU's DMA allocator places xHCI/display structures in the 3-4 GiB
        // hole unless the low block is capped at 2 GiB. Any remainder goes above 4 GiB.
        let low_ram = want.min(low_ram_max);
        let high_ram = want.saturating_sub(low_ram);
        let mut ranges: Vec<(GuestAddress, usize)> = vec![(GuestAddress(0), low_ram as usize)];
        if high_ram > 0 {
            ranges.push((GuestAddress(HIGH_RAM_BASE), high_ram as usize));
        }
        let mem_size = low_ram;
        tracing::info!(requested_mib = config.memory_mib, low_mib = low_ram >> 20,
            high_mib = high_ram >> 20, "pc: guest RAM layout (qemu-style low+high split)");
        let (mem, memory_map) = crate::allocate_guest_memory_ranges_with_map(config, &ranges)?;

        let hv: std::sync::Arc<dyn hv::Hypervisor> = crate::open_hypervisor(config)?;
        tracing::info!(max_vcpus = hv.max_vcpus(), max_vcpu_id = hv.max_vcpu_id(), "hypervisor caps");
        let vm: std::sync::Arc<dyn hv::Vm> = std::sync::Arc::from(
            hv.create_vm(want).map_err(|e| VmmError::Kvm(e.to_string()))?,
        );
        let ctl = std::sync::Arc::new(control::VmContext::new());
        ctl.mperf_fix.store(config.mperf_fix, std::sync::atomic::Ordering::SeqCst);
        setup_irqchip(&vm, config.vcpus.max(1) as u64, config, &ctl)?;

        // slot 0: low RAM
        vm.set_memory_slot(hv::MemorySlot {
            slot: 0,
            guest_phys_addr: 0,
            memory_size: mem_size,
            userspace_addr: mem.get_host_address(GuestAddress(0)).unwrap() as u64,
            flags: 0,
        })
        .map_err(|e| VmmError::Kvm(e.to_string()))?;
        ctl.ram_slots.lock().unwrap_or_else(|e| e.into_inner()).push((0, 0, mem_size));
        if high_ram > 0 {
            crate::apply_memory_policy(
                mem.get_host_address(GuestAddress(HIGH_RAM_BASE)).unwrap() as usize,
                high_ram,
            );
            vm.set_memory_slot(hv::MemorySlot {
                slot: 2,
                guest_phys_addr: HIGH_RAM_BASE,
                memory_size: high_ram,
                userspace_addr: mem.get_host_address(GuestAddress(HIGH_RAM_BASE)).unwrap() as u64,
                flags: 0,
            })
            .map_err(|e| VmmError::Kvm(e.to_string()))?;
            ctl.ram_slots.lock().unwrap_or_else(|e| e.into_inner()).push((2, HIGH_RAM_BASE, high_ram));
        }

        // RAM-backed display framebuffer: give the display's linear framebuffer a KVM RAM slot so
        // pixel writes are plain guest stores ("no MMIO trap"), which is what qemu does for
        // virtio-vga (BAR0 *is* the 8 MiB VRAM), stdvga's linear window and macOS WindowServer.
        //
        // WHY this is not opt-in anymore (BlissOS 2-vCPU rcu_preempt stall, issue #2): with a
        // trapped BAR0 every `fbcon` glyph store and every guest blit became one VM exit. Measured on
        // the same runner + disk: with the MMIO path the Android-x86 6.1 kernel reached "IPI shorthand
        // broadcast: enabled" only after 98-436 s and intermittently blew up in
        // `smp_call_function_many_cond` (the BSP spins waiting for a CALL_FUNCTION IPI while the AP is
        // parked in `native_safe_halt`, vIRR pending but `irr_pending` stale). With the RAM-backed
        // BAR0 the same boot takes 2.6-3.3 s to that line and 5/5 runs pass in ~35 s. The console
        // path also stops starving RCU because the guest no longer spends its early boot in the MMIO
        // emulator with interrupts off.
        //
        // Two KVM slots: primary at 0xC0000000 (what firmware programs BAR0 to on q35/OVMF) and an
        // alternate at 0x80000000 (XNU's early console window — OpenCore programs BAR0 twice).
        // stdvga keeps its own aliased host-LFB path further below (a second slot at 0xC0000000 for
        // stdvga regressed SeaBIOS guests whose BAR0 lives at 0xFD000000 and OpenBSD's efifb), so it
        // still needs `display.ramfb = true` to opt in.
        let mut pc_fb_mem: Option<std::sync::Arc<vm_memory::GuestMemoryMmap>> = None;
        let mut pc_fb_alt: Option<(std::sync::Arc<vm_memory::GuestMemoryMmap>, u64)> = None;
        const PC_FB_PADDR: u64 = 0xC000_0000;
        // Default ON for virtio-gpu/virtio-vga (the device shapes whose BAR0 is a plain VRAM window);
        // stdvga keeps its own aliased-LFB path below unless the manifest opts in.
        let ram_fb_default = config
            .display
            .as_ref()
            .map(|d| matches!(d.device, DisplayDevice::VirtioGpu | DisplayDevice::VirtioVga))
            .unwrap_or(false);
        if let Some(disp) = config.display.as_ref().filter(|d| d.ramfb || ram_fb_default) {
            let fb_size: u64 = if disp.device == DisplayDevice::Stdvga {
                16 * 1024 * 1024
            } else {
                // Unified virtio-vga device: BAR0 is an 8 MiB VGA VRAM window.
                8 * 1024 * 1024
            };
            if PC_FB_PADDR >= mem_size && PC_FB_PADDR + fb_size <= firmware::FIRMWARE_BASE {
                let fbm = std::sync::Arc::new(
                    vm_memory::GuestMemoryMmap::from_ranges(&[(GuestAddress(PC_FB_PADDR), fb_size as usize)])
                        .map_err(|e| VmmError::Memory(e.to_string()))?,
                );
                let fb_region = hv::MemorySlot {
                    slot: 3,
                    guest_phys_addr: PC_FB_PADDR,
                    memory_size: fb_size,
                    userspace_addr: fbm.get_host_address(GuestAddress(PC_FB_PADDR)).unwrap() as u64,
                    flags: 0,
                };
                match vm.set_memory_slot(fb_region) {
                    Ok(()) => {
                        tracing::info!(base = format!("{:#x}", PC_FB_PADDR), size_mib = fb_size >> 20,
                            "pc: RAM-backed display framebuffer slot (no MMIO trap)");
                        pc_fb_mem = Some(fbm);
                    }
                    Err(e) => tracing::warn!(err = %e, "pc: RAM-backed display framebuffer slot failed"),
                }
                let extra = 0x8000_0000u64;
                if extra + fb_size <= mem_size {
                    // Not usable when low RAM extends past 0x80000000; only map the alternate window
                    // when it does not overlap guest RAM.
                } else if let Ok(em) = GuestMemoryMmap::from_ranges(&[(GuestAddress(extra), fb_size as usize)]) {
                    let em = std::sync::Arc::new(em);
                    let r = hv::MemorySlot {
                        slot: 9,
                        guest_phys_addr: extra,
                        memory_size: fb_size,
                        userspace_addr: em.get_host_address(GuestAddress(extra)).unwrap() as u64,
                        flags: 0,
                    };
                    match vm.set_memory_slot(r) {
                        Ok(()) => {
                            tracing::info!(base = format!("{:#x}", extra), "pc: secondary display BAR0 RAM slot");
                            pc_fb_alt = Some((em, extra));
                        }
                        Err(e) => tracing::warn!(err = %e, "pc: secondary display BAR0 RAM slot failed"),
                    }
                }
            } else {
                tracing::warn!(mem_size, "pc: display RAM framebuffer overlaps guest RAM; keeping MMIO path");
            }
        }

        // slot 1: firmware at the top of the 32-bit address space. UEFI (OVMF) is a split VARS|CODE
        // 4 MiB image at 0xFFC00000; a legacy BIOS (SeaBIOS) is a flat image placed so its last byte
        // is 0xFFFFFFFF (reset vector inside its final 16 bytes). Both enter at 0xFFFFFFF0 in real mode.
        let (fw_image, fw_base, fw_vlen) = if fw.is_bios() {
            let (img, base) = firmware::load_bios(&fw.code)
                .map_err(|e| VmmError::Load(format!("bios firmware: {e}")))?;
            tracing::info!(path = %fw.code, base = format!("{:#x}", base), len = img.len(), "loading legacy BIOS image");
            let vl = img.len();
            (img, base, vl) // BIOS: keep the whole image as RAM (vlen == len)
        } else {
            let (img, base, vlen) = firmware::load_sized(&fw.code, &fw.vars)
                .map_err(|e| VmmError::Load(format!("firmware: {e}")))?;
            tracing::info!(code = %fw.code, base = format!("{:#x}", base), len = img.len(), vlen, "loading UEFI firmware (size-aware, VARS|CODE split)");
            (img, base, vlen)
        };
        // VARS half [fw_base .. fw_base+fw_vlen) is exposed as CFI pflash MMIO when `dev-pflash` is
        // compiled in and enabled: OVMF's QemuFlashDetected() then sees writable flash (SetVariable
        // persists BootOrder). CODE half [fw_base+fw_vlen .. end) stays KVM RAM. For BIOS, vlen ==
        // len so the RAM region covers the whole image and no pflash is made.
        #[cfg(feature = "dev-pflash")]
        let fw_pflash = if !fw.is_bios() {
            Some(crate::pflash::PFlash::new(fw_base, fw_image[..fw_vlen].to_vec()))
        } else {
            None
        };
        // Legacy BIOS: the whole firmware image is plain executable RAM (no pflash), so map it
        // from fw_base. UEFI: only the CODE half is KVM RAM; the VARS half is served by pflash MMIO.
        let (code_base, code_image): (u64, &[u8]) = if fw.is_bios() {
            (fw_base, &fw_image[..])
        } else {
            (fw_base + fw_vlen as u64, &fw_image[fw_vlen..])
        };
        let fw_mem: Arc<GuestMemoryMmap> = Arc::new(
            GuestMemoryMmap::from_ranges(&[(
                GuestAddress(code_base),
                code_image.len(),
            )])
            .map_err(|e| VmmError::Memory(e.to_string()))?,
        );
        fw_mem
            .write_slice(code_image, GuestAddress(code_base))
            .map_err(|e| VmmError::Memory(e.to_string()))?;
        // LEGACY BIOS LOW SHADOW: a real PC exposes the ROM at BOTH the top (reset vector at
        // 0xFFFFFFF0) and the classic low 1 MiB window 0xE0000..0xFFFFF. SeaBIOS's reset stub is
        // `jmp f000:e05b` -> linear 0xFE05B, which lives in that low window; without a copy there the
        // jump lands in empty RAM and the guest triple-faults right after reset. Mirror the image into
        // 0xE0000..0xFFFFF (the last 128 KiB of the image, which carries the low entry code) so both
        // the top reset vector and the low entry are backed by real bytes.
        if fw.is_bios() {
            const LOW_WINDOW: u64 = 0xE0000;
            const LOW_LEN: usize = 0x2_0000; // 0xE0000..0x100000 = 128 KiB
            let img = &fw_image;
            // bios.bin is exactly 128 KiB -> fits. bios-256k.bin: its tail 128 KiB is the low image.
            let src: &[u8] = if img.len() >= LOW_LEN { &img[img.len() - LOW_LEN..] } else { img };
            let dst_off = LOW_WINDOW + (LOW_LEN - src.len()) as u64;
            match mem.write_slice(src, GuestAddress(dst_off)) {
                Ok(()) => tracing::info!(at = format!("{:#x}", dst_off), len = src.len(), "BIOS low shadow written"),
                Err(e) => tracing::warn!("BIOS low shadow failed: {e}"),
            }
            // VGA OPTION ROM. SeaBIOS's vgarom_setup() does NOT scan memory for a VGA ROM; it calls
            // map_pcirom() on the PCI VGA function, which reads config 0x30 (ROM BAR), sizes the ROM,
            // COPIES it to 0xC0000 (BUILD_ROM_START) and executes it to install int10 + VBE. Crucially
            // map_pcirom() REJECTS a ROM BAR in the low 16 MiB (`(orig+4MiB) < 20MiB -> fail`), so the
            // old placement of the vgabios AT 0xC0000 with a 0xC0000 ROM BAR meant SeaBIOS never ran
            // it (int10 stayed on SeaBIOS's own F000 handler, no VBE -> Haiku "Framebuffer not found",
            // Redox stuck at its resolution menu). We therefore stage the ROM image HIGH in guest RAM
            // and point the VGA function's ROM BAR (see vga.rs rom_bar()) at that staging copy; SeaBIOS
            // copies it down to 0xC0000 and runs it.
            #[cfg(feature = "dev-vga")]
            {
                let vga_rom = config
                    .display
                    .as_ref()
                    .and_then(|d| d.vgabios.clone())
                    .unwrap_or_else(|| "/usr/share/seabios/vgabios-stdvga.bin".to_string());
                if let Ok(rom) = std::fs::read(&vga_rom) {
                    if rom.len() >= 4 && rom[0] == 0x55 && rom[1] == 0xAA {
                        let stage = vga::VGA_ROM_STAGE_ADDR;
                        match mem.write_slice(&rom, GuestAddress(stage)) {
                            Ok(()) => tracing::info!(path = %vga_rom, len = rom.len(), at = format!("{:#x}", stage), "VGA option ROM staged for SeaBIOS"),
                            Err(e) => tracing::warn!("VGA option ROM load failed: {e}"),
                        }
                    } else {
                        tracing::warn!(path = %vga_rom, "vgabios missing 0x55AA signature; not loaded");
                    }
                } else {
                    tracing::warn!(path = %vga_rom, "vgabios not found; SeaBIOS will have no text console");
                }
            }
        }
        vm.set_memory_slot(hv::MemorySlot {
            slot: 1,
            guest_phys_addr: code_base,
            memory_size: code_image.len() as u64,
            userspace_addr: fw_mem
                .get_host_address(GuestAddress(code_base))
                .unwrap() as u64,
            flags: 0,
        })
        .map_err(|e| VmmError::Kvm(e.to_string()))?;

        // PCI host bridge: NVMe (primary), AHCI (optional), all over ECAM (MCFG) placed in the PCIe
        // MMIO window just below the firmware (32-bit, non-overlapping with RAM at load).
        const PC_ECAM_ADDR: u64 = 0xE000_0000; // 0xE0000000..0xE0FFFFFF (16 MiB), below firmware
        // EHYP_ECAM_Q35: advertise qemu q35's standard MMCONFIG base 0xB0000000 in MCFG (and in the
        // e820 reserved window) instead of 0xE0000000. MEASURED: qemu's MCFG on q35 is
        // base=0xB0000000 seg=0 bus 0..255, while ehyp emitted 0xE0000000; on ehyp Genode's userland
        // makes ZERO PCI config accesses at runtime (all ECAM/CF8 accesses are SeaBIOS's, in the
        // first 33 ms), so it never enumerates PCI and never re-programs the VGA mode. The device
        // dispatcher already accepts both bases (ECAM_Q35 = 0xB0000000).
        let pc_ecam_addr: u64 = PC_ECAM_ADDR;
        // RESOLVE THE PCI LAYOUT FIRST: one plan owns every slot and the _PRT is derived from it,
        // so a device cannot be added at a slot the interrupt table does not describe.
        let layout = crate::q35_plan::Q35Layout::resolve(config, fw.is_bios(), false)?;
        tracing::info!(
            plan = ?layout.plan.entries().iter().map(|e| format!("{}@{}", e.name, e.placement.label())).collect::<Vec<_>>(),
            "pc: PCI device plan"
        );
        #[allow(unused_mut, unused_assignments)]
        let mut hid_queue: Option<crate::input::HidQueue> = None;
        let mut br = pci::PciBridge::with_irq_policy(pci::IrqPolicy {
            allow_msi: config.irq.allow_msi,
            allow_intx: config.irq.allow_intx(),
        });
        // Route PCI INTx through the south bridge's PIRQ model (ICH9 q35: PIRQ E-H for slots
        // 0..24; PIIX3 i440fx: PIRQ A-D). Device config 0x3c, LPC/PIIX PIRQx_ROUT and ACPI
        // `_PRT`/LNKx then all describe the same interrupt.
        br.pirq_scheme = Some(if config.machine.is_i440fx() {
            crate::pirq::Scheme::Piix
        } else {
            crate::pirq::Scheme::Ich9
        });
        let mut pc_display_fb: Option<framebuffer::SharedFb> = None;
        let snd_tap = crate::machine_create::build_snd_tap(config);
        // Host bridge at 0:00.0 so firmware/OS see a real PCI bus (OVMF stops enumerating if the
        // first slot reads all-ones).
        // HOST BRIDGE IDENTITY: `machine = "i440fx"` selects the legacy 440FX personality (8086:1237);
        // `q35` (the default PC) keeps 8086:29c0.
        //
        // `i440fx` has to be asked for
        // explicitly because of a MEASURED firmware fact: SeaBIOS 1.17 in this image boots from 8086:1237
        // but wedges on 8086:29c0 before it writes a single serial byte, then triple-faults — even now
        // that the ICH9 LPC models everything that firmware's q35 init touches (ELCR1/ELCR2 at I/O
        // 0x4D0/0x4D1, the RCBA at config 0xF0, the PIRQ router). Same binary, same config, one variable:
        //
        //   0x1237 -> Haiku First Boot 145/145, 786,144-px desktop
        //   0x29c0 -> 0 serial bytes, triple fault
        //
        // SeaBIOS's `make_bios_writable` takes a dedicated Q35_MCH branch (PAM0 at 0x90 instead of
        // i440fx's 0x59) which this memory map does not satisfy. qemu only exercises that branch with a
        // real q35 chipset behind it. So q35 stays the default identity, and a legacy-BIOS guest that
        // needs the 440FX route says so in its config.
        let hb = layout.plan.require("host-bridge")?;
        br.add(
            hb.bus,
            hb.dev,
            hb.func,
            Box::new(if config.machine.is_i440fx() {
                pci::HostBridge::with_i440fx()
            } else {
                pci::HostBridge::new()
            }),
        );
        // PURE-PIIX3 TOPOLOGY EXPERIMENT (EASY_HYPERVISOR_PIIX3_TOPOLOGY=1).
        // MEASURED: qemu `-machine pc` exposes ONE multifunction chipset device at 0:1 —
        //   0:1.0 8086:7000 ISA, 0:1.1 8086:7010 IDE, 0:1.3 8086:7113 ACPI — and no ICH9 LPC at all
        // (qemu `info pci`). We used to expose the ICH9 LPC at 0:1f.0 *and* the PIIX3 ISA bridge at
        // 0:1.0 simultaneously, i.e. two south bridges with two PM bases, which is not a machine any
        // OS's chipset driver was written for. ReactOS's NT kernel spins at IF=0 after enumerating the
        // bus, so this switch lets the whole PC personality be tested against the qemu shape.
        if layout.lpc {
            // ICH9 LPC bridge at 0:1f.0: OVMF finds the ACPI PM base here (PMBASE/ACPI_CTRL registers).
            let lpc = layout.plan.require("ich9-lpc")?;
            br.add(lpc.bus, lpc.dev, lpc.func, Box::new(pci::LpcBridge::new()));
        } else {
            // qemu's PIIX3 layout: function 1 is the IDE controller, function 3 is ACPI (PM base).
            let ide = layout.plan.require("piix3-ide")?;
            let acpi = layout.plan.require("piix4-acpi")?;
            br.add(ide.bus, ide.dev, ide.func, Box::new(pci::Piix3Ide));
            br.add(acpi.bus, acpi.dev, acpi.func, Box::new(pci::Piix4Acpi::new()));
        }
        // NOTE: the host bridge above is q35 (8086:29c0) for BOTH firmware paths. It used to be
        // i440fx (8086:1237) whenever the firmware was a legacy BIOS, as a workaround for SeaBIOS not
        // enumerating PCI on this bus. That workaround is gone: q35 is what the real machine is, what
        // UEFI has always used, and what qemu's q35 reference does. The actual cause of the old BIOS
        // failure was the ICH9 LPC being under-modelled (see LpcBridge in pci.rs: ELCR1/ELCR2 at I/O
        // 0x4D0/0x4D1, the RCBA and the PIRQ router). SeaBIOS's q35 init writes all of them before it
        // probes anything, so leaving them unmodelled made the guest wedge inside the firmware with an
        // empty serial log — MEASURED, and it made Haiku triple-fault. With them modelled, Haiku boots
        // to its desktop on q35 (First Boot 145/145) and even finds its PS/2 keyboard, which the
        // i440fx personality never managed.
        //
        // The PIIX3 below is retained only as the ISA/LPC bridge that 16-bit real-mode firmware
        // expects to find at 0:1.0 while it sets up ISA IRQ routing (qemu's i440fx has one there).
        // The ICH9 LPC at 0:1f.0 (added above) is what the q35 init path uses.
        if layout.piix3 {
            let p = layout.plan.require("piix3-isa")?;
            br.add(p.bus, p.dev, p.func, Box::new(pci::Piix3::new()));
        }
        let all_disks = config.resolved_disks();
        if let Some(d) = all_disks.first() {
            tracing::info!(path = %d.path, overlay = d.overlay, "opening disk (overlay setup may copy)");
            let ifile = diskfile::open_disk(&d.path, d.overlay, &config.work_dir)
                .map_err(|e| VmmError::Load(format!("open disk {}: {e}", d.path)))?;
            if layout.ahci {
                // Guests with NO virtio-blk driver (Redox ahcid, GNU/Hurd Mach SATA, Haiku ahci) get the
                // boot disk on a real SATA/AHCI controller at the ICH9 slot 0:1f.2 instead. SATA disks
                // from `sata_disks` and every CD-ROM follow on subsequent ports of the SAME controller.
                #[cfg(feature = "dev-ahci")]
                {
                    let p = layout.plan.require("ahci")?;
                    let mut ports: Vec<(Box<dyn disk::Disk>, bool)> = vec![(ifile, false)];
                    for sd in config.sata_disks.iter() {
                        tracing::info!(path = %sd, "opening SATA disk on AHCI");
                        let f = diskfile::open_disk(sd, true, &config.work_dir)
                            .map_err(|e| VmmError::Load(format!("open sata disk {sd}: {e}")))?;
                        ports.push((f, false));
                    }
                    for cd in config.cdroms.iter() {
                        tracing::info!(path = %cd, "opening CD-ROM (SATAPI on AHCI)");
                        let cdfile = diskfile::open_disk(cd, true, &config.work_dir)
                            .map_err(|e| VmmError::Load(format!("open cdrom {cd}: {e}")))?;
                        ports.push((cdfile, true));
                    }
                    let dev: Box<dyn pci::PciDevice> = if ports.len() == 1 {
                        Box::new(ahci::Ahci::new(PCI_AHCI_GSI, ports.pop().unwrap().0))
                    } else {
                        Box::new(ahci::Ahci::new_with_ports(PCI_AHCI_GSI, ports))
                    };
                    br.add(p.bus, p.dev, p.func, dev);
                }
                #[cfg(not(feature = "dev-ahci"))]
                {
                    let _ = ifile;
                    return Err(crate::device_support::missing("dev-ahci", "machine.ahci"));
                }
            } else if layout.primary_nvme {
                #[cfg(feature = "dev-nvme")]
                {
                    let file = diskfile::open_disk_file(&d.path, d.overlay, &config.work_dir)
                        .map_err(|e| VmmError::Load(format!("open disk (nvme) {}: {e}", d.path)))?;
                    let p = layout.plan.require("nvme0")?;
                    br.add(
                        p.bus,
                        p.dev,
                        p.func,
                        Box::new(
                            nvme::Nvme::new(file, PCI_NVME_GSI)
                                .map_err(|e| VmmError::Load(format!("nvme-primary: {e}")))?,
                        ),
                    );
                    let _ = ifile;
                }
                #[cfg(not(feature = "dev-nvme"))]
                {
                    let _ = ifile;
                    return Err(crate::device_support::missing("dev-nvme", "an NVMe boot disk"));
                }
            } else if layout.virtio_blk {
                #[cfg(feature = "dev-virtio-blk")]
                {
                    let p = layout.plan.require(if layout.blk_legacy { "virtio-blk-legacy" } else { "virtio-blk" })?;
                    if config.storage.backend == "vhost-user" {
                        #[cfg(unix)]
                        {
                            let _ = ifile; // the back-end owns the disk file
                            let sock = config.storage.socket.clone().unwrap_or_default();
                            let fe = crate::virtio_vhost_user::VhostUserBlk::with_memory_queues(
                                &sock,
                                Some(memory_map.clone()),
                                config.storage.queues,
                            );
                            tracing::info!(socket = %sock, "pc: virtio-blk backed by vhost-user");
                            br.add(
                                p.bus,
                                p.dev,
                                p.func,
                                Box::new(crate::virtio_core::VirtioPci::new(fe, PCI_BLK_GSI)),
                            );
                        }
                        #[cfg(not(unix))]
                        {
                            let _ = (ifile, memory_map.clone());
                            return Err(VmmError::Load(
                                "storage.backend = \"vhost-user\" requires Unix domain sockets; use the in-process backend on Windows".into(),
                            ));
                        }
                    } else {
                        let dev = if config.storage.queues > 1 && !layout.blk_legacy {
                            crate::make_virtio_blk_mq(ifile, PCI_BLK_GSI, config.storage.queues)
                                .map_err(|e| VmmError::Load(format!("virtio-pci-blk(mq): {e}")))?
                        } else {
                            crate::make_virtio_blk(ifile, PCI_BLK_GSI, layout.blk_legacy)
                                .map_err(|e| VmmError::Load(format!("virtio-pci-blk: {e}")))?
                        };
                        br.add(p.bus, p.dev, p.func, dev);
                    }
                }
                #[cfg(not(feature = "dev-virtio-blk"))]
                {
                    let _ = ifile;
                    return Err(crate::device_support::missing("dev-virtio-blk", "a virtio-blk disk"));
                }
            }
        } else if !config.cdroms.is_empty() || !config.sata_disks.is_empty() {
            // No primary disk: SATA disks and CD-ROMs occupy the AHCI ports in order.
            #[cfg(feature = "dev-ahci")]
            {
                let p = layout.plan.require("ahci")?;
                let mut ports: Vec<(Box<dyn disk::Disk>, bool)> = Vec::new();
                for sd in config.sata_disks.iter() {
                    tracing::info!(path = %sd, "opening SATA disk on AHCI");
                    let f = diskfile::open_disk(sd, true, &config.work_dir)
                        .map_err(|e| VmmError::Load(format!("open sata disk {sd}: {e}")))?;
                    ports.push((f, false));
                }
                for cd in config.cdroms.iter() {
                    tracing::info!(path = %cd, "opening CD-ROM (SATAPI on AHCI)");
                    let cdfile = diskfile::open_disk(cd, true, &config.work_dir)
                        .map_err(|e| VmmError::Load(format!("open cdrom {cd}: {e}")))?;
                    ports.push((cdfile, true));
                }
                br.add(p.bus, p.dev, p.func, Box::new(ahci::Ahci::new_with_ports(PCI_AHCI_GSI, ports)));
            }
            #[cfg(not(feature = "dev-ahci"))]
            {
                return Err(crate::device_support::missing("dev-ahci", "a CD-ROM"));
            }
        }
        if layout.virtio_scsi {
            #[cfg(feature = "dev-virtio-scsi")]
            {
                let p = layout.plan.require("virtio-scsi")?;
                let core = crate::virtio_extra::build_scsi_core(config)?;
                let gsi = layout
                    .virtio_extra
                    .iter()
                    .find(|(n, _, _)| *n == "virtio-scsi")
                    .map(|(_, _, g)| *g)
                    .unwrap_or(PCI_BLK_GSI);
                br.add(
                    p.bus,
                    p.dev,
                    p.func,
                    Box::new(crate::virtio_core::VirtioPci::new(core, gsi)),
                );
                tracing::info!("pc: virtio-scsi controller ({} LUNs)", config.resolved_disks().len() + config.cdroms.len());
            }
            #[cfg(not(feature = "dev-virtio-scsi"))]
            {
                return Err(crate::device_support::missing("dev-virtio-scsi", "the virtio-scsi controller"));
            }
        }
        // Extra AHCI controller: SATA disks + CD-ROMs beside a virtio-blk/NVMe primary disk.
        if layout.extra_ahci {
            #[cfg(feature = "dev-ahci")]
            {
                let p = layout.plan.require("ahci-extra")?;
                let mut ports: Vec<(Box<dyn disk::Disk>, bool)> = Vec::new();
                for sd in config.sata_disks.iter() {
                    tracing::info!(path = %sd, "opening SATA disk on AHCI (extra controller)");
                    let f = diskfile::open_disk(sd, true, &config.work_dir)
                        .map_err(|e| VmmError::Load(format!("open sata disk {sd}: {e}")))?;
                    ports.push((f, false));
                }
                for cd in config.cdroms.iter() {
                    tracing::info!(path = %cd, "opening CD-ROM (SATAPI on AHCI extra controller)");
                    let cdfile = diskfile::open_disk(cd, true, &config.work_dir)
                        .map_err(|e| VmmError::Load(format!("open cdrom {cd}: {e}")))?;
                    ports.push((cdfile, true));
                }
                br.add(p.bus, p.dev, p.func, Box::new(ahci::Ahci::new_with_ports(PCI_AHCI_GSI, ports)));
            }
            #[cfg(not(feature = "dev-ahci"))]
            {
                return Err(crate::device_support::missing("dev-ahci", "the AHCI controller"));
            }
        }
        // A SECOND disk. macOS's boot flow is OpenCore on one disk + the macOS APFS data disk
        // on another. macOS has NO virtio-blk driver, so attach the data disk as NVMe (Apple's native
        // NVMe driver). If EASY_HYPERVISOR_DISK2_VIRTIO is set, fall back to virtio-blk (other multi-disk guests).
        match layout.second_disk {
            crate::q35_plan::SecondDisk::None => {}
            crate::q35_plan::SecondDisk::Virtio | crate::q35_plan::SecondDisk::VirtioLegacy => {
                let legacy = matches!(layout.second_disk, crate::q35_plan::SecondDisk::VirtioLegacy);
                #[cfg(feature = "dev-virtio-blk")]
                {
                    let d = &all_disks[1];
                    let ifile = diskfile::open_disk(&d.path, d.overlay, &config.work_dir)
                        .map_err(|e| VmmError::Load(format!("open 2nd disk {}: {e}", d.path)))?;
                    let p = layout.plan.require(if legacy { "virtio-blk-legacy2" } else { "virtio-blk2" })?;
                    br.add(
                        p.bus,
                        p.dev,
                        p.func,
                        crate::make_virtio_blk(ifile, PCI_NVME_GSI, legacy)
                            .map_err(|e| VmmError::Load(format!("virtio-pci-blk-2: {e}")))?,
                    );
                }
                #[cfg(not(feature = "dev-virtio-blk"))]
                {
                    let _ = legacy;
                    return Err(crate::device_support::missing("dev-virtio-blk", "a second virtio-blk disk"));
                }
            }
            crate::q35_plan::SecondDisk::Nvme => {
                #[cfg(feature = "dev-nvme")]
                {
                    let d = &all_disks[1];
                    // NVMe with a plain File (macOS data disks are raw .raw images).
                    let nfile = std::fs::OpenOptions::new()
                        .read(true)
                        .write(true)
                        .open(&d.path)
                        .map_err(|e| VmmError::Load(format!("open 2nd disk (nvme) {}: {e}", d.path)))?;
                    let p = layout.plan.require("nvme2")?;
                    br.add(
                        p.bus,
                        p.dev,
                        p.func,
                        Box::new(
                            nvme::Nvme::new(nfile, PCI_NVME_GSI)
                                .map_err(|e| VmmError::Load(format!("nvme-2: {e}")))?,
                        ),
                    );
                }
                #[cfg(not(feature = "dev-nvme"))]
                {
                    return Err(crate::device_support::missing("dev-nvme", "a second NVMe disk"));
                }
            }
        }
        // and the OS's virtio-gpu DRM driver drives it later. Same modern transport as virtio-pci-blk.
        if let Some(disp) = config.display.as_ref().filter(|d| d.device != DisplayDevice::None) {
            let (dw, dh) = (disp.width, disp.height);
            match layout.display {
                crate::q35_plan::DisplayKind::None => {}
                crate::q35_plan::DisplayKind::Vga => {
                    #[cfg(feature = "dev-vga")]
                    {
                        // Standard Bochs-VBE VGA for guests whose console is a VGA framebuffer (Solaris,
                        // illumos): a linear framebuffer BAR + dispi ports, read back via /api/screen.png.
                        let (vw, vh) = (if dw == 0 { 640 } else { dw }, if dh == 0 { 480 } else { dh });
                        let vga = match pc_fb_mem.clone() {
                            Some(fbm) => crate::vga::Vga::new_ram_backed2(
                                fbm, PC_FB_PADDR, pc_fb_alt.clone().map(|(m, _)| m), 0x8000_0000,
                            ),
                            None => {
                                let v = crate::vga::Vga::with_size(vw, vh);
                                // Map the LFB (BAR0 @ 0xFD000000) directly into the guest's KVM address
                                // space so pixel writes are plain memory stores (zero exits).
                                {
                                    let (lfb_ptr, lfb_len) = v.lfb_region();
                                    const LFB_GPA: u64 = 0xFD00_0000;
                                    if lfb_ptr != 0 && LFB_GPA >= mem_size {
                                        let region = hv::MemorySlot {
                                            slot: 30,
                                            guest_phys_addr: LFB_GPA,
                                            memory_size: lfb_len,
                                            userspace_addr: lfb_ptr,
                                            flags: 0,
                                        };
                                        match vm.set_memory_slot(region) {
                                            Ok(()) => tracing::info!(gpa = format!("{:#x}", LFB_GPA), len = lfb_len, "VGA LFB mapped as KVM memory region"),
                                            Err(e) => tracing::warn!(%e, "VGA LFB KVM mapping failed; falling back to MMIO exits"),
                                        }
                                    } else if LFB_GPA < mem_size {
                                        tracing::warn!(mem_size, "VGA LFB overlaps guest RAM; keeping MMIO path");
                                    }
                                }
                                v
                            }
                        };
                        pc_display_fb = Some(vga.fb());
                        let p = layout.plan.require("stdvga")?;
                        br.add(p.bus, p.dev, p.func, Box::new(vga));
                    }
                    #[cfg(not(feature = "dev-vga"))]
                    {
                        let _ = (dw, dh);
                        return Err(crate::device_support::missing("dev-vga", "the VGA display"));
                    }
                }
                crate::q35_plan::DisplayKind::VirtioGpu => {
                    #[cfg(feature = "dev-virtio-gpu")]
                    {
                        if disp.backend == "vhost-user" {
                            #[cfg(unix)]
                            {
                                let sock = disp.socket.clone().unwrap_or_default();
                                let fe = crate::virtio_vhost_user::VhostUserGpu::with_memory(
                                    &sock,
                                    1,
                                    Some(memory_map.clone()),
                                );
                                let p = layout.plan.require("virtio-gpu")?;
                                br.add(p.bus, p.dev, p.func, Box::new(crate::virtio_core::VirtioPci::new(fe, PCI_GPU_GSI)));
                                tracing::info!(socket = %sock, "pc: virtio-gpu backed by vhost-user");
                            }
                            #[cfg(not(unix))]
                            {
                                let _ = memory_map.clone();
                                return Err(VmmError::Load(
                                    "display.backend = \"vhost-user\" requires Unix domain sockets; use the in-process virtio-gpu on Windows".into(),
                                ));
                            }
                        } else {
                            // One device shape (qemu virtio-vga): 8 MiB VGA VRAM BAR0 (RAM-backed when
                            // configured), modern windows + DISPI/legacy VGA on BAR2, MSI-X on BAR4,
                            // VGA option ROM. The PCI class follows `virtio-vga`/`vga_compat`:
                            // 0x0300 + SeaVGABIOS ROM for virtio-vga / Android / macOS; 0x0380 with no
                            // ROM for plain virtio-gpu (OVMF's Virtio10Dxe needs 0x0380, and a BIOS
                            // guest like Redox that drives virtio-gpud itself must NOT get a VGA BIOS:
                            // MEASURED, forcing the 0x0300+ROM shape for every BIOS guest made Redox
                            // spin in SeaVGABIOS "VBE mode info request: 406a" and never reach login).
                            let vga_class = disp.device == DisplayDevice::VirtioVga
                                || disp.vga_compat;
                            // Keep the RAM-backed BAR0 mapping alive: the KVM memslots 3/9 registered
                            // above point at this mmap, so dropping the Arc here leaves KVM with a
                            // dangling HVA and the guest's first VRAM access makes KVM_RUN fail with
                            // EFAULT ("Bad address"). MEASURED on macOS: regression from the unified
                            // display refactor, which replaced with_vga(.., pc_fb_mem, ..) with
                            // with_size_mode().
                            let alt = pc_fb_alt
                                .clone()
                                .map(|(m, _)| (m, 0x8000_0000u64));
                            let gpu = virtio_pci_gpu::VirtioPciGpu::with_vga_class(
                                PCI_GPU_GSI, dw, dh, pc_fb_mem.clone(), PC_FB_PADDR, alt, vga_class,
                            );
                            pc_display_fb = Some(gpu.shared_fb());
                            let p = layout.plan.require("virtio-gpu")?;
                            br.add(p.bus, p.dev, p.func, Box::new(gpu));
                        }
                    }
                    #[cfg(not(feature = "dev-virtio-gpu"))]
                    {
                        let _ = (dw, dh);
                        return Err(crate::device_support::missing("dev-virtio-gpu", "the virtio-gpu display"));
                    }
                }
            }
        }
        // virtio-net NIC @dev3, matching the qemu q35 reference so the guest has a link and
        // systemd-networkd-wait-online does not block forever on a NIC-less machine.
        // EASY_HYPERVISOR_NO_NIC disables it (diagnostic: is the FreeBSD init-handoff stall the NIC?).
        match layout.nic {
            crate::q35_plan::NicKind::None => {}
            crate::q35_plan::NicKind::Virtio => {
                #[cfg(feature = "dev-virtio-net")]
                {
                    // Optional kernel vhost-net data plane (opt-in): /dev/vhost-net + the configured
                    // TAP must exist; otherwise log and fall through to the in-process virtio-net.
                    let mut kernel_net = false;
                    if let Some(nc) = config.network.as_ref().filter(|n| n.backend == "vhost-kernel") {
                        #[cfg(unix)]
                        {
                            let probe = crate::vhost_kernel::probe_kind(crate::vhost_kernel::KernelVhostKind::Net);
                            match probe {
                                crate::vhost_kernel::KernelVhostProbe::Available { .. } => {
                                    let mac = parse_mac_opt(&nc.mac).unwrap_or([0x52, 0x54, 0x00, 0x12, 0x34, 0x56]);
                                    match crate::vhost_kernel::KernelVhostNet::new(
                                        &nc.tap,
                                        crate::vhost_kernel::VHOST_NET_PATH,
                                        mac,
                                        nc.queue_pairs,
                                        Some(memory_map.clone()),
                                    ) {
                                        Ok(mut kd) => match crate::tap::Tap::open(&nc.tap) {
                                            Ok(t) => match kd.attach_tap(t.raw_fd()) {
                                                Ok(()) => {
                                                    tracing::info!(tap = %nc.tap, "pc: virtio-net backed by kernel vhost-net");
                                                    let p = layout.plan.require("virtio-net")?;
                                                    br.add(p.bus, p.dev, p.func, Box::new(crate::virtio_core::VirtioPci::new(kd, PCI_NET_GSI)));
                                                    std::mem::forget(t);
                                                    kernel_net = true;
                                                }
                                                Err(e) => tracing::warn!(tap = %nc.tap, err = %e, "vhost-kernel: attaching TAP failed; falling back to the in-process virtio-net"),
                                            },
                                            Err(e) => tracing::warn!(tap = %nc.tap, err = %e, "vhost-kernel: opening TAP failed; falling back to the in-process virtio-net"),
                                        },
                                        Err(e) => tracing::warn!(err = %e, "vhost-kernel: net device setup failed; falling back to the in-process virtio-net"),
                                    }
                                }
                                crate::vhost_kernel::KernelVhostProbe::Fallback(reason) => {
                                    tracing::info!(reason = %reason, "vhost-kernel: /dev/vhost-net unavailable; using the in-process virtio-net");
                                }
                            }
                        }
                        #[cfg(not(unix))]
                        {
                            let _ = (nc, memory_map.clone());
                            tracing::warn!("vhost-kernel is Linux-only; using the in-process virtio-net");
                        }
                    }
                    if !kernel_net {
                    if let Some(nc) = config.network.as_ref().filter(|n| n.backend == "vhost-user") {
                        #[cfg(unix)]
                        {
                            let sock = nc.socket.clone().unwrap_or_default();
                            let mac = parse_mac_opt(&nc.mac).unwrap_or([0x52, 0x54, 0x00, 0x12, 0x34, 0x56]);
                            let pairs = nc.queue_pairs;
                            let fe = crate::virtio_vhost_user::VhostUserNet::with_memory_pairs(&sock, mac, Some(memory_map.clone()), pairs);
                            let p = layout.plan.require("virtio-net")?;
                            br.add(p.bus, p.dev, p.func, Box::new(crate::virtio_core::VirtioPci::new(fe, PCI_NET_GSI)));
                            tracing::info!(socket = %sock, "pc: virtio-net backed by vhost-user");
                        }
                        #[cfg(not(unix))]
                        {
                            let _ = (nc, memory_map.clone());
                            return Err(VmmError::Load(
                                "network.backend = \"vhost-user\" requires Unix domain sockets; use the in-process backend on Windows".into(),
                            ));
                        }
                    } else {
                    let ncfg = config.network.as_ref();
                    let mut n = virtio_pci_net::VirtioPciNet::new_with_pairs(PCI_NET_GSI, ncfg.map(|n| n.queue_pairs).unwrap_or(1));
                    // MAC from config (e.g. 52:54:00:56:4d:01, the published disks' expected address).
                    if let Some(m) = ncfg.and_then(|c| crate::parse_mac(&c.mac)) {
                        n.set_mac(m);
                    }
                    // REAL TAP: when [network] tap/up are set, the host bridge is the wire (DHCP/NAT
                    // and the HTTP share live on the host side, like qemu's -netdev tap).
                    if let Some(c) = ncfg.filter(|c| c.up && !c.tap.is_empty() && !config.sandbox.device_process) {
                        #[cfg(unix)]
                        match crate::tap::Tap::open(&c.tap) {
                            Ok(t) => {
                                tracing::info!(tap = %c.tap, "virtio-net: attached real TAP backend");
                                n.attach_tap(t);
                                { let c = ctl.clone(); n.spawn_tap_reader(move || c.notify_wake()); }
                            }
                            Err(e) => {
                                tracing::warn!(tap = %c.tap, err = %e, "virtio-net: could not open TAP; falling back to in-process net");
                            }
                        }
                        #[cfg(not(unix))]
                        {
                            let _ = c;
                            tracing::warn!("virtio-net: TAP is Linux-only; using the in-process slirp backend");
                        }
                    }
                    // Bridge guest 10.0.2.2:47590 -> host 127.0.0.1:47590 so the reverse agent connects.
                    if let Some(t) = &agent_forward {
                        n.enable_forwarder_to(crate::net_forward::DEFAULT_REVERSE_PORT, t.clone());
                    } else {
                        n.enable_forwarder(crate::net_forward::DEFAULT_REVERSE_PORT);
                    }
                    if let Some((port, t)) = &share_forward {
                        n.add_forward(*port, t.clone());
                    }
                    if let Some(nc) = config.network.as_ref() {
                        let fwds: Vec<crate::slirp::PortForward> = nc.forward.iter().filter_map(|f| crate::slirp::PortForward::parse(f).ok()).collect();
                        let dns = nc.dns.as_ref().and_then(|d| d.parse::<std::net::Ipv4Addr>().ok()).map(|ip| std::net::SocketAddr::from((ip, 53)));
                        n.configure_slirp(&fwds, dns);
                    }
                    { let c = ctl.clone(); n.set_wake(std::sync::Arc::new(move || c.notify_wake())); }
                    // P5 device process isolation: host-side net backend in a child process.
                    #[cfg(unix)]
                    if config.sandbox.device_process {
                        let mac = ncfg.and_then(|c| crate::parse_mac(&c.mac)).unwrap_or([0x52, 0x54, 0x00, 0x12, 0x34, 0x56]);
                        let ft = agent_forward.clone();
                        let nb = crate::net_backend::NetBackendConfig {
                            mac,
                            forward: Some(ft.clone().unwrap_or_default()),
                            forward_port: crate::net_forward::DEFAULT_REVERSE_PORT,
                            extras: share_forward.iter().map(|(p, t)| (*p, t.clone())).collect(),
                            slirp_forwards: config.network.as_ref().map(|nc| nc.forward.iter().filter_map(|f| crate::slirp::PortForward::parse(f).ok()).collect()).unwrap_or_default(),
                            dns: config.network.as_ref().and_then(|nc| nc.dns.as_ref()).and_then(|d| d.parse::<std::net::Ipv4Addr>().ok()).map(|ip| std::net::SocketAddr::from((ip, 53))),
                            tap: config.network.as_ref().filter(|c| c.up && !c.tap.is_empty()).map(|c| c.tap.clone()),
                        };
                        let c = ctl.clone();
                        match crate::net_backend::spawn_process(&nb, std::sync::Arc::new(move || c.notify_wake())) {
                            Ok(p) => {
                                tracing::info!(pid = p.pid, "pci net backend running in isolated child process");
                                n.set_net_process(p);
                            }
                            Err(e) => tracing::warn!(err = %e, "pci net backend process spawn failed; using in-process backend"),
                        }
                    }
                    let p = layout.plan.require("virtio-net")?;
                    br.add(p.bus, p.dev, p.func, Box::new(n));
                    }
                }
                }
                #[cfg(not(feature = "dev-virtio-net"))]
                {
                    return Err(crate::device_support::missing("dev-virtio-net", "the NIC"));
                }
            }
        }
        if let Some(seed) = &config.cloud_seed {
            #[cfg(feature = "dev-virtio-blk")]
            {
                let sf = std::fs::File::open(seed).map_err(|e| VmmError::Load(format!("seed: {e}")))?;
                let sd: Box<dyn disk::Disk> = Box::new(disk::RawDisk::new(sf).map_err(|e| VmmError::Load(format!("seed raw: {e}")))?);
                let dev = crate::make_virtio_blk(sd, PCI_SEED_GSI, false)
                    .map_err(|e| VmmError::Load(format!("seed blk: {e}")))?;
                let p = layout.plan.require("seed-blk")?;
                br.add(p.bus, p.dev, p.func, dev);
            }
            #[cfg(not(feature = "dev-virtio-blk"))]
            {
                let _ = seed;
                return Err(crate::device_support::missing("dev-virtio-blk", "the cloud-init seed disk"));
            }
        }
        #[cfg(feature = "dev-xhci")]
        if layout.xhci {
            let mut msds: Vec<crate::usb_msd::UsbMsd> = Vec::new();
            for cd in config.usb_cdroms.iter() {
                tracing::info!(path = %cd, "opening USB mass-storage CD-ROM");
                let f = diskfile::open_disk(cd, true, &config.work_dir)
                    .map_err(|e| VmmError::Load(format!("open usb cdrom {cd}: {e}")))?;
                msds.push(crate::usb_msd::UsbMsd::new(f, 2048, true));
            }
            for ud in config.usb_disks.iter() {
                // USB mass-storage is read-only (UsbMsd refuses WRITE(10/16)); open the image
                // directly instead of making a per-boot sparse overlay copy. MEASURED: the copy
                // of the 3.2 GB macOS recovery image took 29 s under I/O contention, pushing the
                // VM's start() past the caller's 30 s API-ready deadline.
                tracing::info!(path = %ud, "opening USB mass-storage disk");
                let f = diskfile::open_disk(ud, false, &config.work_dir)
                    .map_err(|e| VmmError::Load(format!("open usb disk {ud}: {e}")))?;
                msds.push(crate::usb_msd::UsbMsd::new(f, 512, false));
            }
            let xhci = crate::xhci::Xhci::with_storage(config.input.xhci_ports, msds);
            hid_queue = Some(xhci.hid_queue());
            let p = layout.plan.require("xhci")?;
            br.add(p.bus, p.dev, p.func, Box::new(xhci));
            tracing::info!(usb_cdroms = config.usb_cdroms.len(), "pc: xHCI USB controller (keyboard + tablet)");
        }
        // Shared virtio-iommu state when `[virtio.iommu]` is enabled: the iommu device model writes
        // it from the guest's request queue and the managed endpoints read it on every DMA access.
        let iommu_state = if config.virtio.iommu.enabled {
            Some(std::sync::Arc::new(std::sync::Mutex::new(
                crate::virtio_iommu::IommuState::new(Vec::new()),
            )))
        } else {
            None
        };
        // Extra `[virtio.*]` devices on the PCI transport, placed by the same plan that produced the
        // _PRT rows.
        for (name, placement, gsi) in layout.virtio_extra.clone() {
            let dev = match name {
                #[cfg(feature = "dev-virtio-pmem")]
                "virtio-pmem" => crate::virtio_extra::build_pmem_pci(config, &vm, gsi)?,
                #[cfg(feature = "dev-virtio-mem")]
                "virtio-mem" => crate::virtio_extra::build_mem_pci(config, &vm, gsi)?,
                #[cfg(feature = "dev-evio")]
                "evio-shmem" => crate::virtio_extra::build_evio_shmem_pci(config, &vm, gsi)?,
                _ => crate::virtio_extra::build_pci_extra_with_tap(name, gsi, config, iommu_state.clone(), memory_map.clone(), { let c = ctl.clone(); std::sync::Arc::new(move || c.notify_wake()) }, snd_tap.clone())?,
            };
            br.add(placement.bus, placement.dev, placement.func, dev);
            tracing::info!(name, slot = %placement.label(), gsi, "pc: extra virtio-pci device");
        }
        let viot = iommu_state.as_ref().and_then(|st| {
            crate::virtio_iommu::bind_pci_iommu(&mut br, &config.virtio.iommu.devices, st).map(
                |(bdf, endpoints)| {
                    tracing::info!(iommu_bdf = format!("{bdf:#x}"), endpoints = ?endpoints, "pc: virtio-iommu bound (VIOT)");
                    acpi::Viot { iommu_bdf: bdf, endpoints }
                },
            )
        });
        let pci_bridge = Some(br);

        // ACPI: MADT + MCFG (ECAM). Linux needs MCFG to use ECAM for PCI config; without it the kernel
        // prints "PCI: Fatal: No config space access function found" and never sees the NVMe disk.
        // OVMF installs ACPI ONLY through the etc/table-loader script (QemuFwCfgAcpiPlatform), so build
        // a loader-compatible payload: etc/acpi/tables (XSDT first, internal pointers relative),
        // etc/table-loader (allocate + AddPointer + AddChecksum + WritePointer), etc/acpi/rsdp.
        let mut mmio_devs: Vec<acpi::MmioDev> = Vec::new();
        let _ = &mut mmio_devs;
        // PCI IRQ routing table (_PRT): one row per PRESENT device only, and never two rows for the
        // same device number. A fixed table that always listed dev 3 (GPU), 4 (NVMe) and 6 (seed)
        // even when those devices were absent produced DUPLICATE rows for dev 3 once the NIC was moved
        // to slot 3 (qemu's reference slot for virtio-net), which broke INTx routing for guests that use
        // it (e.g. DragonFly) while MSI-X guests were unaffected. Build it from what is actually added.
        // _PRT rows come from the SAME plan that placed the devices (see device_plan.rs).
        let pci_irqs: Vec<(u8, u8, u32)> = layout.plan.prt();
        let acpi_flags = config.acpi_flags();
        let lacpi = acpi::build_loader_viot(
            config.vcpus,
            IOAPIC_GSI_BASE,
            &mmio_devs,
            Some(acpi::Ecam {
                base: pc_ecam_addr,
                bus_end: 0xff,
                ram_top: mem_size,
                pirq: Some(if config.machine.is_i440fx() { crate::pirq::Scheme::Piix } else { crate::pirq::Scheme::Ich9 }),
            }),
            Some(0x608),
            &pci_irqs[..],
            config.tpm,
            acpi_flags,
            viot.clone(),
        );
        // Also leave an RSDP+tables in RAM. A legacy BIOS (SeaBIOS) finds ACPI by scanning
        // 0xE0000..0xFFFFF for the "RSD PTR " signature and does NOT run qemu's table-loader, so the
        // loader payload (relative internal pointers) is unusable to it. For BIOS we must write a
        // COMPLETE ACPI blob whose XSDT entries are ABSOLUTE addresses — otherwise SeaBIOS reads a
        // broken XSDT, never sees MCFG, never learns the PCI ECAM window, falls back to the legacy
        // CF8 config scan that only touches device 0, and never enumerates the AHCI disk (observed:
        // "Booting from Hard Disk... could not read the boot disk"). OVMF keeps the loader payload.
        // Hurd/GNU-Mach ACPI layout when EASY_HYPERVISOR_SEABIOS_FSEG_RSDP is set: tables in the
        // e820-reserved flash window 0xFFC10000 (Mach will not recycle it).
        const HURD_ACPI_TABLES: u64 = 0xFFC1_0000;
        let bios_complete: Option<acpi::BuiltAcpi> = if fw.is_bios() {
            // SeaBIOS EXECUTES from bios.bin shadowed at 0xE0000..0xFFFFF, and linear 0xE1000 there is
            // its relocation pointer table. Writing ACPI tables at acpi::TABLES_ADDR (0xE1000)
            // clobbered that and derailed its PCI probe (it never scanned past device 0). Lay the
            // tables out high in RAM instead; only the 36-byte RSDP stays at 0xE0000 (the spec scan
            // window, which is zero-padding in bios.bin) and points its XSDT at the high tables.
            // 126 MiB (0x07E0_0000). The previous value, 0x7F00_0000 (= 2032 MiB), exceeded any
            // realistic guest RAM size (1024 MiB in the Sculpt config), so `mem.write_slice` below
            // failed silently (its Result was discarded with `let _ =`) and NO ACPI table was ever
            // written in the legacy-BIOS path. MEASURED: with the typo, a full-RAM search for
            // "RSD PTR " and "FACP" found nothing; GRUB therefore emitted no multiboot2 ACPI tag
            // and bender never mapped the ACPI DSDT page or the per-CPU 0x70... page table entry
            // (PD[0x180]=0) that the Genode kernel entry needs for its stack -> triple fault.
            const BIOS_ACPI_TABLES: u64 = 0x07E0_0000; // 126 MiB, above SeaBIOS code/data, below 2 GiB
            // EHYP_ACPI_TOP_RESERVED: place the BIOS ACPI tables in the TOP 0x21000 of RAM and mark
            // that window reserved in e820, exactly as qemu q35 does (qemu: tables at
            // 0x3ffdf000..0x3fffffff, e820 entry [4] reserved 0x21000). MEASURED on Sculpt: with the
            // tables at 0x07E00000 (inside an e820 RAM entry) Genode's memory allocator recycles
            // that page: an EHYP_DUMP_PA of 0x7e00000 at t=12 s shows the XSDT header was zeroed, so
            // the ACPI namespace disappears after early boot and Genode never enumerates PCI.
            let top_reserved: u64 = 0x21000;
            let top_tables_base = mem_size.saturating_sub(top_reserved);
            let use_top = acpi_flags.top_reserved;
            // EHYP_ACPI_TOP_SHADOW: SeaBIOS derives its e820 from FW_CFG_RAM_SIZE, NOT from
            // etc/e820 (MEASURED: our etc/e820 split/reserved windows never appear in the
            // multiboot2 memory map). So tell SeaBIOS RAM is 0x100000 smaller, put the BIOS ACPI
            // tables in that last 1 MiB of real RAM (below mem_size, so they exist in KVM's memory
            // region), and the memory map handed to GRUB/Genode ends at mem_size-0x100000: the
            // tables live OUTSIDE what the guest considers RAM and cannot be recycled. Top 1 MiB
            // is also far from GRUB's module load address (0x200000+), so it is not overwritten.
            let use_top_shadow = false;
            let shadow_tables_base = mem_size.saturating_sub(0x80_0000);
            // EHYP_ACPI_RESERVED_PAGE: put the BIOS ACPI tables in the LAST 4 KiB page of RAM
            // (mem_size-0x1000). SeaBIOS marks exactly that page reserved in its e820 (measured
            // multiboot2 entry [4] base=0x3ffff000 len=0x1000 type=2), so Genode will not recycle
            // it; all our tables total ~1.1 KiB. This is the only page the guest's memory map
            // already calls reserved, so no e820 edit is needed.
            let use_rsv_page = acpi_flags.reserved_page;
            let rsv_page_tables_base = mem_size.saturating_sub(0x1000);
            // Provide the ECAM window so a legacy-BIOS boot's ACPI ALSO carries an MCFG table. Without
            // it, a guest that enumerates PCI via ACPI MCFG (Redox's pcid: "ACPI for enumerating the
            // host bridges. MCFG only describes the first host bridge") finds no MCFG, gets no ECAM
            // base, enumerates ZERO PCI devices, and so its ahcid driver never binds the AHCI disk —
            // which is exactly why Redox logged only the pcid header row then no devices, and its
            // redoxfs root mount failed. The UEFI path already passed Some(Ecam); the BIOS path did
            // not. Same window the UEFI path and SeaBIOS's own MMCONFIG use.
            //
            // The SAME blob (same base, therefore same XSDT/RSDT pointers) must be both written into
            // RAM here and handed to SeaBIOS via fw_cfg "etc/acpi/rsdp"/"etc/acpi/tables" below.
            // MEASURED BUG: the fw_cfg copy used to be rebuilt separately with acpi::build_with_pci()
            // (base TABLES_ADDR = 0xE1000), so the RSDP SeaBIOS/GRUB read pointed its XSDT at 0xE1000
            // where no table exists - GRUB then could not find the ACPI tables even when the RAM
            // copy at 0x7E00000 was present.
            let fseg_rsdp_pre = acpi_flags.fseg_rsdp;
            let tables_base = if fseg_rsdp_pre {
                HURD_ACPI_TABLES
            } else if use_rsv_page {
                rsv_page_tables_base
            } else if use_top_shadow {
                shadow_tables_base
            } else if use_top {
                top_tables_base
            } else {
                BIOS_ACPI_TABLES
            };
            let mut complete = acpi::build_with_pci_at_viot(
                config.vcpus,
                IOAPIC_GSI_BASE,
                &mmio_devs,
                Some(acpi::Ecam {
                    base: pc_ecam_addr,
                    bus_end: 0xff,
                    ram_top: mem_size,
                    pirq: Some(if config.machine.is_i440fx() { crate::pirq::Scheme::Piix } else { crate::pirq::Scheme::Ich9 }),
                }),
                Some(0x608),
                &pci_irqs[..],
                config.tpm,
                tables_base,
                acpi_flags,
                viot.clone(),
            );
            // DIAGNOSTIC (EHYP_ACPI_QEMU_BLOB=<path>): replace the whole ACPI tables with a blob
            // captured from qemu at the same physical address (0x3FFDF000) and point the RSDP's
            // RSDT at the blob's RSDT. This tests whether the difference in ACPI table CONTENTS
            // (FADT/DSDT/MADT shapes) is what stops Genode's platform driver from enumerating PCI.
            if false {
                let blob_path = String::new();
                if let Ok(blob) = std::fs::read(&blob_path) {
                    const QEMU_BLOB_ADDR: u64 = 0x3FFD_F000;
                    mem.write_slice(&blob, GuestAddress(QEMU_BLOB_ADDR))
                        .map_err(|e| VmmError::Memory(format!("write qemu acpi blob: {e}")))?;
                    let off = blob.windows(4).position(|w| w == b"RSDT").unwrap_or(0);
                    let rsdt = QEMU_BLOB_ADDR + off as u64;
                    let mut r = Vec::with_capacity(20);
                    r.extend_from_slice(b"RSD PTR ");
                    r.push(0);
                    r.extend_from_slice(b"EASYEM");
                    r.push(0);
                    r.extend_from_slice(&(rsdt as u32).to_le_bytes());
                    let sum: u8 = r.iter().fold(0u8, |a, b| a.wrapping_add(*b));
                    r[8] = (!sum).wrapping_add(1);
                    complete.rsdp = r;
                    tracing::info!(blob = %blob_path, rsdt = format!("{:#x}", rsdt), "ACPI: qemu blob injected");
                }
            }
            mem.write_slice(&complete.rsdp, GuestAddress(acpi::RSDP_ADDR))
                .map_err(|e| VmmError::Memory(format!("write RSDP: {e}")))?;
            if !fseg_rsdp_pre {
                mem.write_slice(&complete.tables, GuestAddress(tables_base))
                    .map_err(|e| VmmError::Memory(format!("write ACPI tables at {tables_base:#x}: {e}")))?;
            }
            Some(complete)
        } else {
            // UEFI/OVMF: OVMF installs ACPI from etc/acpi/tables + etc/table-loader and publishes its
            // own RSDP (which on q35 OVMF places in the F-segment). The low-RAM loader template must
            // NOT be written at 0xE0000: it is the RELATIVE-pointer payload (XSDT=0, filled in by
            // OVMF's table-loader at a DIFFERENT address), and Linux scans 0xE0000..0xFFFFF first,
            // finds it, and fails table init ("ACPI: Failed to initialize tables, status=0x4
            // (AE_NO_MEMORY)") — losing the MADT and booting SMP as 1 CPU even with vcpus=2.
            // Instead place a COMPLETE absolute-pointer blob in high RAM (below the 2 GiB PCI hole)
            // and point the RSDP at it, so a kernel that scans before/without OVMF's RSDP still gets
            // working ACPI (the F-segment RSDP from OVMF, when present, is found earlier and wins).
            //
            // The blob must not collide with firmware/OVMF's own allocations: 126 MiB is below OVMF's
            // low-memory allocation area for our RAM sizes (>= 512 MiB) and inside the reboot-visible
            // RAM range (OVMF's boot RAM map covers 0..mem_size). For tiny RAM, place it near the top.
            // NOTE: do NOT write an RSDP at 0xE0000 or an "escort" table blob into low RAM here.
            // OVMF's QemuFwCfgAcpiPlatform installs the tables from etc/acpi/tables +
            // etc/table-loader and publishes its own RSDP in the F-segment. Writing our RSDP at
            // 0xE0000 puts a pointer to a low-RAM blob into the scan range: on the WHPX q35 smoke
            // OVMF picked it up and executed the blob's first bytes (#UD at RIP 0xE0020, inside the
            // RSDP), and for 256 MiB RAM the old escort base (mem_size/2 = 0x08000000) also
            // overlapped OVMF's DXE allocations.
            None
        };
        // Dump the whole ACPI region (RSDP + tables) to a file so we can validate the XSDT/MCFG chain
        // (signatures, lengths, checksums) offline.
        if fw.is_bios() {
            if let Ok(mut f) = std::fs::File::create("/tmp/acpi_dump.bin") {
                use std::io::Write;
                let mut buf = vec![0u8; 0x3000];
                let _ = mem.read_slice(&mut buf, GuestAddress(acpi::RSDP_ADDR));
                let _ = f.write_all(&buf);
            }
        }

        // fw_cfg: OVMF's boot inputs. e820 is a single contiguous [0..RAM) RAM entry plus the top-of-4GiB
        // firmware flash reserved (see the set_e820 call below for why contiguity is load-bearing).
        let mut fwc = fw_cfg::FwCfg::new();
        fwc.set_ram_size(low_ram + high_ram); // FW_CFG_RAM_SIZE = total guest RAM
        // FW_CFG_MAX_CPUS must agree with NB_CPUS or SeaBIOS smp_setup() spins forever.
        fwc.set_max_cpus(config.vcpus.max(1) as u32);
        fwc.set_nb_cpus(config.vcpus.max(1) as u32);
        // Firmware console selection (FW_CFG_NOGRAPHIC): no display -> serial console on COM1.
        fwc.set_nographic(display_configured(config) == false);
        // edk2 OvmfPkg reads "etc/sercon-port" (u16 LE I/O port) to add a serial console to ConOut.
        // We add it ONLY when there is no graphics display (nographic). With a display present we want
        // OVMF to use the VIRTIO-GPU graphics console so its GOP (and the Windows boot manager's early
        // graphical output) actually renders to our framebuffer; adding sercon alongside graphics made
        // OVMF prefer the serial console and never paint the GPU (measured: UEFI Shell + Windows both
        // drawn nothing to the 1920x1080 framebuffer -> black). Keep serial output for the log by ALSO
        // keeping the debug console where possible, but graphics must be the ConOut head.
        if !display_configured(config)
            || config.display.as_ref().map(|d| d.sercon).unwrap_or(false)
        {
            fwc.add_file("etc/sercon-port", 0x03F8u16.to_le_bytes().to_vec());
        }
        // e820. CRITICAL: low RAM is ONE contiguous entry starting at address 0 —
        //   e820_add_entry(0, below_4g_mem_size, E820_RAM)
        // — exactly as qemu q35 does, NOT split around the EBDA/BIOS gap. This is THE fix that lets the
        // newer OVMF boot: OVMF's PlatformGetLowMemoryCB only accumulates RAM entries whose BaseAddr
        // equals the running LowMemory, starting from 0. Splitting low RAM into (0,0x9FC00)+(0x100000,..)
        // makes OVMF's LowMemory stop at 640 KiB (the 0x9FC00..0x100000 reserved hole breaks
        // contiguity), so it mis-sizes RAM and places its permanent PEI memory / IDT / stack into the PCI
        // hole at 0xfc07xxxx (MEASURED: rep-stos fill dest 0xfc074c00, IDTR.base 0xfc073b58), then the
        // first #PF reads an unbacked IDT entry -> KVM_INTERNAL_ERROR_DELIVERY_EV / EPT misconfig
        // (suberror 3, reason 0x31, gpa 0xfc073c38). The single contiguous entry fixes it for both the
        // old and new OVMF. We additionally reserve the top 4 MiB flash so the OS does not use it.
        let mut e820_base: Vec<(u64, u64, u32)> = vec![
            (0, mem_size, 1),                                      // low RAM: single contiguous entry from 0
        ];
        if high_ram > 0 {
            e820_base.push((HIGH_RAM_BASE, high_ram, 1));          // high RAM above the 4 GiB hole
        }
        e820_base.push((firmware::FIRMWARE_BASE, firmware::FIRMWARE_SIZE, 2)); // flash reserved (top 4 MiB)
        fwc.set_e820(&e820_base);
        // For a legacy BIOS ALSO reserve the PCI ECAM/MMCONFIG window and the other MMIO regions in
        // e820 (type 2 = reserved). SeaBIOS only enables MMCONFIG-based PCI enumeration if the ECAM
        // window it reads from MCFG is marked reserved in the memory map; without this it ignored
        // MCFG, fell back to the legacy CF8 scan that stopped after device 0, and never found the
        // AHCI disk. qemu's e820 has exactly these reserved MMIO ranges on q35.
        if fw.is_bios() {
            if acpi_flags.e820_qemu {
                // DIAGNOSTIC: reproduce qemu q35's observed BIOS e820 exactly (read out of the
                // multiboot2 memory map qemu hands GRUB at 0x1010c8):
                //   [0] 0x0          / 0x9fc00        RAM
                //   [1] 0x9fc00      / 0x400          reserved (EBDA)
                //   [2] 0xf0000      / 0x10000        reserved
                //   [3] 0x100000     / (mem-0x21000-0x100000) RAM
                //   [4] mem-0x21000  / 0x21000        reserved (ACPI tables at top of low RAM)
                //   [5] 0xb0000000   / 0x10000000     reserved (PCI MMIO hole, 256 MiB)
                //   [6] 0xfed1c000   / 0x4000         reserved
                //   [7] 0xfeffc000   / 0x4000         reserved
                //   [8] 0xfffc0000   / 0x40000        reserved (BIOS image)
                //
                // WHY: Sculpt's Genode kernel maps the per-CPU entry stack at 0xffffffe070000000
                // using the memory map it was handed. MEASURED (EHYP_SINGLESTEP): on ehyp the
                // kernel entry computes rsp=0xffffffe07000fff8 and the first push faults because
                // PD[0x180] is 0 in the page table bender built; on qemu the same image boots.
                // The only input that differs between the two is this memory map.
                let top_reserved: u64 = 0x21000;
                let ram_end = mem_size.saturating_sub(top_reserved);
                fwc.set_e820(&[
                    (0, 0x9fc00, 1),
                    (0x9fc00, 0x400, 2),
                    (0xF0000, 0x10000, 2),
                    (0x100000, ram_end.saturating_sub(0x100000), 1),
                    (ram_end, top_reserved, 2),
                    (0xB000_0000, 0x1000_0000, 2),
                    (0xFED1_C000, 0x4000, 2),
                    (0xFEFF_C000, 0x4000, 2),
                    (0xFFFC_0000, 0x40000, 2),
                ]);
            } else {
            let (ecam_e820_base, ecam_e820_len) = (0xE000_0000u64, 0x1000_0000u64);
            // EHYP_ACPI_TOP_RESERVED: reserve the top 0x21000 of RAM (qemu q35's ACPI window,
            // e820 entry [4]) so the BIOS ACPI tables placed there are not recycled as free RAM.
            let ram_entry_len: u64 = if acpi_flags.top_reserved {
                mem_size.saturating_sub(0x21000)
            } else {
                mem_size
            };
            // EHYP_ACPI_RESERVED_WINDOW: keep the BIOS ACPI tables at 0x07E00000 (where they survive
            // GRUB/bender - the top-of-RAM window gets overwritten by GRUB loading the module) but
            // mark 0x07E00000..0x07E20000 RESERVED in e820 (splitting the RAM entry around it) so
            // Genode's allocator does not recycle the tables as free RAM.
            // MEASURED: with 0x07E00000 inside an e820 RAM entry, EHYP_DUMP_PA 0x7e00000 at t=12 s
            // shows the XSDT header zeroed - Genode reused the page, the ACPI namespace vanished
            // after early boot and its platform driver never enumerated PCI (no ECAM accesses at
            // runtime, VBE mode never re-set, screen 0 px).
            let acpi_rsv = false;
            let mut e820: Vec<(u64, u64, u32)> = Vec::new();
            if acpi_rsv {
                const WIN_BASE: u64 = 0x07E0_0000;
                const WIN_LEN: u64 = 0x20_0000;
                e820.push((0, WIN_BASE, 1));
                e820.push((WIN_BASE, WIN_LEN, 2));
                if mem_size > WIN_BASE + WIN_LEN {
                    e820.push((WIN_BASE + WIN_LEN, mem_size - (WIN_BASE + WIN_LEN), 1));
                }
            } else {
                e820.push((0, ram_entry_len, 1));
                if acpi_flags.top_reserved {
                    e820.push((ram_entry_len, 0x21000, 2));
                }
            }
            e820.push((ecam_e820_base, ecam_e820_len, 2)); // ECAM/MMCONFIG
            // VGA linear framebuffer: the Bochs-VBE stdvga places its LFB at 0xFE000000 (BAR0).
            // Reserve it (0xFE000000..0xFE800000) so an OS kernel treats it as device memory and
            // maps it for userland. MEASURED: with 0xFE000000 left OUTSIDE every e820 entry, Haiku's
            // vesa driver got no mmappable framebuffer and app_server never painted the screen
            // (loader painted the splash with its own mapping, then stopped). qemu's e820 marks the
            // whole PCI MMIO hole reserved.
            e820.push((0xFD00_0000, 0x0100_0000, 2)); // VGA LFB 0xFD000000..0xFDFFFFFF (16 MiB)
            e820.push((0xFEC0_0000, 0x0140_0000, 2)); // IOAPIC/LAPIC/HPET MMIO 0xFEC00000..0xFFD3FFFF
            e820.push((firmware::FIRMWARE_BASE, firmware::FIRMWARE_SIZE, 2));
            fwc.set_e820(&e820);
            }
        }
        // ACPI via the qemu table-loader interface (the only path OVMF's QemuFwCfgAcpiPlatform uses).
        // SMBIOS/DMI tables (OVMF SmbiosPlatformDxe reads etc/smbios/smbios-tables directly). Gives
        // Linux/Windows a populated DMI (otherwise "DMI not present or invalid").
        let smbios_tables = smbios::build_table_n(config.vcpus.max(1) as u32, ((low_ram + high_ram) >> 20) as u32, fw.smbios_qemu);
        fwc.add_file(
            "etc/smbios/smbios-anchor",
            smbios::build_anchor(smbios_tables.len()),
        );
        fwc.add_file("etc/smbios/smbios-tables", smbios_tables);
        // A legacy BIOS (SeaBIOS) reads ACPI through fw_cfg "etc/acpi/rsdp"+"etc/acpi/tables" and does
        // NOT run the table-loader, so give it the COMPLETE blob (absolute XSDT pointers). OVMF wants the
        // loader payload (relative pointers + table-loader script). Without this, SeaBIOS got an RSDP
        // whose XSDT pointer is 0 (the loader leaves it for WritePointer), saw no MCFG, never learned the
        // PCI ECAM window, and its PCI probe stopped after device 0 -> no AHCI -> "could not read the
        // boot disk".
        if fw.is_bios() {
            let _fseg_rsdp_pre = acpi_flags.fseg_rsdp;
            // Reuse the blob built above (same base as the RAM copy) - do NOT rebuild it at another
            // base: the RSDP published to SeaBIOS must point at the tables that actually exist.
            let complete = bios_complete.as_ref().expect("BIOS ACPI built above");
            // Default (Redox and most BIOS guests read ACPI directly at 0xE0000/RSDP.xsdt): publish the
            // absolute ACPl blob as-is. Opt-in (EASY_HYPERVISOR_SEABIOS_FSEG_RSDP) ALSO give SeaBIOS an
            // etc/table-loader that copies the RSDP into FSEGMENT, which is the only place GNU Mach's
            // acpi_get_rsdp scans (EBDA + 0xE0000..0xFFFFF are SeaBIOS ROM shadow / EBDA and hold no
            // RSDP). That is what lets Hurd get past acpi_apic_init (-3 -> OK). Kept opt-in so the
            // default single-blob path Redox depends on is unchanged.
            let fseg_rsdp = acpi_flags.fseg_rsdp;
            fwc.add_file("etc/acpi/tables", complete.tables.clone());
            fwc.add_file("etc/acpi/rsdp", complete.rsdp.clone());
            // EHYP_BIOS_RSDP_LOADER: give SeaBIOS the same etc/table-loader (ALLOC_FSEG of
            // etc/acpi/rsdp) WITHOUT moving the tables to the Hurd flash window. SeaBIOS 1.17 only
            // builds/publishes ACPI tables when etc/table-loader is present; without it GRUB cannot
            // find an RSDP ("RSD PTR " is absent from RAM), so it emits no multiboot2 ACPI_OLD tag.
            // MEASURED on Sculpt: ehyp's multiboot2 tag list has 12 tags (no type-14), qemu's has 13
            // (with ACPI_OLD), and that is what makes bender's mapping loop skip the r8=0x180 group
            // that builds PD[0x180] for 0xffffffe070000000 (per-CPU stack).
            if acpi_flags.bios_rsdp_loader {
                fwc.add_file("etc/table-loader", acpi::build_rsdp_fseg_loader());
            }
            if fseg_rsdp {
                // Back the reserved flash window with our own guest memory and write the tables there,
                // so the RSDP (which points its RSDT at HURD_ACPI_TABLES) resolves to real, surviving
                // tables that Mach will not recycle.
                let flash_mem: Arc<GuestMemoryMmap> = Arc::new(
                    GuestMemoryMmap::from_ranges(&[(
                        GuestAddress(HURD_ACPI_TABLES),
                        0x1_0000usize,
                    )])
                    .map_err(|e| VmmError::Memory(e.to_string()))?,
                );
                flash_mem
                    .write_slice(&complete.tables, GuestAddress(HURD_ACPI_TABLES))
                    .map_err(|e| VmmError::Memory(e.to_string()))?;
                vm.set_memory_slot(hv::MemorySlot {
                    slot: 31,
                    guest_phys_addr: HURD_ACPI_TABLES,
                    memory_size: 0x1_0000,
                    userspace_addr: flash_mem
                        .get_host_address(GuestAddress(HURD_ACPI_TABLES))
                        .unwrap() as u64,
                    flags: 0,
                })
                .map_err(|e| VmmError::Kvm(e.to_string()))?;
                tracing::info!(base = format!("{:#x}", HURD_ACPI_TABLES), "Hurd ACPI tables mapped in reserved flash window");
                // Leak the Arc so the guest memory outlives the function (KVM only keeps the descriptor).
                std::mem::forget(flash_mem);
                fwc.add_file("etc/table-loader", acpi::build_rsdp_fseg_loader());
            }
        } else if !fw.is_bios() {
            fwc.add_file("etc/acpi/tables", lacpi.tables.clone());
            fwc.add_file("etc/acpi/rsdp", lacpi.rsdp.clone());
            fwc.add_file("etc/table-loader", lacpi.loader.clone());
        }
        // DIAGNOSTIC: SeaBIOS reads "etc/debuglevel" (one byte) and raises its own debug-printf level
        // accordingly; level 8 dumps every boot step to the isa-debugcon port (0x402), which ehyp
        // forwards to the serial log. Only enabled via env so production output is unchanged.
        if fw.debug_level > 0 {
            fwc.add_file("etc/debuglevel", vec![fw.debug_level]);
        }
        // SeaBIOS reads "etc/debugcon" (u16 LE ISO port) to choose its debug console; without it the
        // debug port variable (0xf8a2a) stays 0 and ALL debug output past the banner is discarded.
        // Point it at the isa-debugcon port 0x402, which ehyp forwards to the serial log.
        if fw.debug_level > 0 {
            fwc.add_file("etc/debugcon", 0x0402u16.to_le_bytes().to_vec());
        }
        let serial = config
            .serial_log
            .as_ref()
            .and_then(|p| std::fs::File::create(p).ok())
            .map(|f| std::sync::Arc::new(std::sync::Mutex::new(f)));
        let serial_rx = Arc::new(std::sync::Mutex::new(
            std::collections::VecDeque::<u8>::new(),
        ));
        let serial_rx_pending = Arc::new(std::sync::atomic::AtomicBool::new(false));
        // COM1 RX for the pc/UEFI machine: tail serial_in (a fifo/socket path) into the RX queue the
        // COM1 IoIn handler drains, so a person or test can type into the UEFI Shell / guest console.
        if let Some(path) = config.serial_in.as_ref() {
            if let Ok(mut f) = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .open(path)
            {
                let q = serial_rx.clone();
                let pend = serial_rx_pending.clone();
                let ctl_wake = ctl.clone();
                std::thread::spawn(move || {
                    use std::io::Read;
                    let mut buf = [0u8; 256];
                    loop {
                        match f.read(&mut buf) {
                            Ok(0) => std::thread::sleep(std::time::Duration::from_millis(50)),
                            Ok(n) => {
                                let mut g = q.lock().unwrap_or_else(|e| e.into_inner());
                                for &b in &buf[..n] {
                                    g.push_back(b);
                                }
                                pend.store(true, std::sync::atomic::Ordering::Release);
                                drop(g);
                                ctl_wake.notify_wake();
                            }
                            Err(_) => std::thread::sleep(std::time::Duration::from_millis(50)),
                        }
                    }
                });
            } else if let Some(p) = config.serial_in.as_ref() {
                tracing::warn!("could not open serial_in {p}");
            }
        }

        tracing::info!(
            mem_mib = config.memory_mib,
            fw = firmware::FIRMWARE_BASE,
            ecam = pc_ecam_addr,
            "pc (UEFI) machine created; entering at reset vector"
        );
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
            _fw_memory: Some(fw_mem),
            fw_vars_path: if !fw.is_bios() && !fw.vars.starts_with("/usr/share/") {
                Some(fw.vars.clone())
            } else {
                None
            },
            ecam_base: pc_ecam_addr,
            split_irqchip: config.irqchip == easy_hypervisor_config::Irqchip::Split || vm_arc.requires_userspace_irqchip(),
            virtio_irq_base: VIRTIO_IRQ_BASE,
            kernel_format: KernelFormat::Uefi,
            entry_rip: firmware::RESET_VECTOR,
            vcpus: config.vcpus.max(1),
            smp: config.smp,
            cpu_model: config.cpu,
            cpu_features: config.cpu_features.clone(),
            acpi_flags: config.acpi_flags(),
            gdb_addr: if config.debug.gdb.is_empty() { None } else { Some(config.debug.gdb.clone()) },
            mperf_fix: config.mperf_fix,
            hid_queue,
            devices: std::sync::Arc::new(std::sync::Mutex::new(Devices {
                serial: serial,
                virtio: Vec::new(),
                #[cfg(all(feature = "dev-tpm", unix))]
                tpm: None,
                input_events: std::sync::Arc::new(std::sync::Mutex::new(
                    std::collections::VecDeque::new(),
                )),
                display_fb: pc_display_fb,
                snd_tap: snd_tap.clone(),
                pci: pci_bridge,
                fw_cfg: Some(fwc),
                port92: 0x02, // bit1 = A20 gate enabled, as a real PC is after reset
                cmos: cmos::Cmos::new(mem_size, 0),
                dma: dma::Dma8237::new(),
                acpi_pm: acpi_pm::AcpiPm::new(),
                cpu_hotplug: cpu_hotplug::CpuHotplug::new(config.vcpus.max(1) as u32),
                ged: ged::Ged::new(),
                ioapic2: ioapic::IoApic2::new(),
                hpet: hpet::Hpet::new(),
                hpet_enabled: true,
                // A legacy BIOS (SeaBIOS) probes PCI via config mechanism #1: it writes 0xCF8 then
                // READS IT BACK to confirm the mechanism works before scanning devices 1..31. If the
                // read-back returns all-ones the scan is skipped and only the already-seen device 0 is
                // used -> no AHCI. Always answer CF8 read-back for a BIOS boot regardless of config.
                legacy_pci_config: config.legacy_pci_config || fw.is_bios(),
                ioapic0: ioapic::IoApic2::with(ioapic::IOAPIC0_BASE, 0, 0),
                split_last_tick: std::time::Instant::now(),
                rtc_last_tick: std::time::Instant::now(),
                pit_pic: pit_pic::PitPic::new(),
                i8042: i8042::I8042::new(),
                #[cfg(feature = "dev-pflash")]
                pflash: fw_pflash,
                #[cfg(feature = "dev-applesmc")]
                applesmc: if config.input.applesmc {
                    Some(applesmc::AppleSmc::new(applesmc::DEFAULT_IOBASE, applesmc::DEFAULT_OSK))
                } else {
                    None
                },
                virtio_msi_latch: [false; 48],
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
                virtio_irq_base: VIRTIO_IRQ_BASE,
                ecam_base: pc_ecam_addr,
                ctl: ctl.clone(),
            },
            vp_yield: std::sync::Arc::new(cpuio::NeedsYield::new()),
            ctl,
        })
    }

    /// The pc machine with DIRECT Linux kernel boot (no OVMF): same PCI host bridge, NVMe, optional
    /// virtio-gpu, ACPI (with MCFG so the kernel uses ECAM), ACPI PM block, serial, CMOS and DMA as
    /// `create_pc`, but the vCPU starts at a bzImage's 64-bit entry with the caller's cmdline (+initrd).
    /// This is the path that lets us inject arbitrary kernel parameters (e.g. systemd.log_target=console)
    /// and directly observe the guest.
    #[cfg(feature = "boot-bzimage")]
    pub fn create_pc_kernel(config: &MachineConfig) -> Result<Self, VmmError> {
        crate::virtio_core::set_evio_offer(if config.virtio.evio_offer { crate::virtio_core::EVIO_F_MANAGED | crate::virtio_core::EVIO_F_SHMEM | crate::virtio_core::EVIO_F_HOST_EVENTS } else { 0 });
        if !config.machine.is_pc() {
            return Err(VmmError::NotMicrovm(config.machine.clone()));
        }
        #[cfg(not(feature = "dev-applesmc"))]
        if config.input.applesmc {
            return Err(crate::device_support::missing("dev-applesmc", "AppleSMC"));
        }
        let agent_forward = crate::net_forward::ForwardTarget::from_config_spec(&config.agent.forward)
            .map_err(VmmError::Load)?;
        // The host HTTP share (if configured) is reachable from a slirp-only guest at
        // 172.30.0.1:<share-port> / 10.0.2.2:<share-port>; without this forward a guest with no tap
        // could not fetch files (e.g. SetupComplete.cmd downloading easyvm-agent).
        let share_forward: Option<(u16, crate::net_forward::ForwardTarget)> = config
            .share
            .as_ref()
            .and_then(|sh| {
                let port: u16 = sh.listen.rsplit(':').next()?.parse().ok()?;
                let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
                Some((port, crate::net_forward::ForwardTarget::Tcp(addr)))
            });
        let kernel_path = config
            .kernel
            .as_ref()
            .ok_or_else(|| VmmError::Load("create_pc_kernel needs `kernel`".into()))?;
        const PC_RAM_MAX: u64 = 0xC000_0000;
        let mut mem_size: u64 = (config.memory_mib as u64) << 20;
        if mem_size > PC_RAM_MAX { mem_size = PC_RAM_MAX; }
        let (mem, memory_map) = crate::allocate_guest_memory_with_map(config, mem_size)?;
        let hv: std::sync::Arc<dyn hv::Hypervisor> = crate::open_hypervisor(config)?;
        tracing::info!(max_vcpus = hv.max_vcpus(), max_vcpu_id = hv.max_vcpu_id(), "hypervisor caps");
        let vm: std::sync::Arc<dyn hv::Vm> = std::sync::Arc::from(
            hv.create_vm(mem_size).map_err(|e| VmmError::Kvm(e.to_string()))?,
        );
        let ctl = std::sync::Arc::new(control::VmContext::new());
        ctl.mperf_fix.store(config.mperf_fix, std::sync::atomic::Ordering::SeqCst);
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

        const PC_ECAM_ADDR: u64 = 0xE000_0000;
        // SAME plan as create_pc (kernel_boot=true also exposes the boot disk as virtio-blk beside
        // NVMe), so slot allocation and the _PRT can never disagree between the two entry points.
        let layout = crate::q35_plan::Q35Layout::resolve(config, false, true)?;
        tracing::info!(
            plan = ?layout.plan.entries().iter().map(|e| format!("{}@{}", e.name, e.placement.label())).collect::<Vec<_>>(),
            "pc(kernel): PCI device plan"
        );
        let mut br = pci::PciBridge::with_irq_policy(pci::IrqPolicy {
            allow_msi: config.irq.allow_msi,
            allow_intx: config.irq.allow_intx(),
        });
        // Same PIRQ routing as create_pc (ICH9 q35 / PIIX3 i440fx).
        br.pirq_scheme = Some(if config.machine.is_i440fx() {
            crate::pirq::Scheme::Piix
        } else {
            crate::pirq::Scheme::Ich9
        });
        #[allow(unused_mut, unused_assignments)]
        let mut hid_queue: Option<crate::input::HidQueue> = None;
        let mut pc_display_fb: Option<framebuffer::SharedFb> = None;
        let snd_tap = crate::machine_create::build_snd_tap(config);
        let hb = layout.plan.require("host-bridge")?;
        br.add(hb.bus, hb.dev, hb.func, Box::new(pci::HostBridge::new()));
        let lpc = layout.plan.require("ich9-lpc")?;
        br.add(lpc.bus, lpc.dev, lpc.func, Box::new(pci::LpcBridge::new()));
        let all_disks = config.resolved_disks();
        if let Some(d) = all_disks.first().filter(|_| !layout.virtio_scsi) {
            tracing::info!(path = %d.path, overlay = d.overlay, "opening disk (overlay setup may copy)");
            let file = diskfile::open_disk_file(&d.path, d.overlay, &config.work_dir)
                .map_err(|e| VmmError::Load(format!("open disk {}: {e}", d.path)))?;
            #[cfg(feature = "dev-nvme")]
            {
                let np = layout.plan.require("nvme")?;
                br.add(
                    np.bus,
                    np.dev,
                    np.func,
                    Box::new(nvme::Nvme::new(file, PCI_NVME_GSI).map_err(|e| VmmError::Load(format!("nvme: {e}")))?),
                );
            }
            #[cfg(not(feature = "dev-nvme"))]
            {
                let _ = file;
                return Err(crate::device_support::missing("dev-nvme", "the NVMe boot disk"));
            }
            // Also expose the same disk as modern virtio-blk so Linux drives it over PCI MSI-X
            // (/dev/vda). Re-open the backing file for the second device.
            let ifile = diskfile::open_disk(&d.path, d.overlay, &config.work_dir)
                .map_err(|e| VmmError::Load(format!("open disk (virtio) {}: {e}", d.path)))?;
            #[cfg(feature = "dev-virtio-blk")]
            {
                let bp = layout.plan.require(if layout.blk_legacy { "virtio-blk-legacy" } else { "virtio-blk" })?;
                if config.storage.backend == "vhost-user" {
                    #[cfg(unix)]
                    {
                        let _ = ifile;
                        let sock = config.storage.socket.clone().unwrap_or_default();
                        let fe = crate::virtio_vhost_user::VhostUserBlk::with_memory_queues(
                            &sock,
                            Some(memory_map.clone()),
                            config.storage.queues,
                        );
                        tracing::info!(socket = %sock, "pc(kernel): virtio-blk backed by vhost-user");
                        br.add(
                            bp.bus,
                            bp.dev,
                            bp.func,
                            Box::new(crate::virtio_core::VirtioPci::new(fe, PCI_BLK_GSI)),
                        );
                    }
                    #[cfg(not(unix))]
                    {
                        let _ = (ifile, memory_map.clone());
                        return Err(VmmError::Load(
                            "storage.backend = \"vhost-user\" requires Unix domain sockets; use the in-process backend on Windows".into(),
                        ));
                    }
                } else {
                    let dev = if config.storage.queues > 1 && !layout.blk_legacy {
                        crate::make_virtio_blk_mq(ifile, PCI_BLK_GSI, config.storage.queues)
                            .map_err(|e| VmmError::Load(format!("virtio-pci-blk(mq): {e}")))?
                    } else {
                        crate::make_virtio_blk(ifile, PCI_BLK_GSI, layout.blk_legacy)
                            .map_err(|e| VmmError::Load(format!("virtio-pci-blk: {e}")))?
                    };
                    br.add(bp.bus, bp.dev, bp.func, dev);
                }
            }
            #[cfg(not(feature = "dev-virtio-blk"))]
            {
                let _ = ifile;
                return Err(crate::device_support::missing("dev-virtio-blk", "the virtio-blk boot disk"));
            }
        }
        if layout.virtio_scsi {
            #[cfg(feature = "dev-virtio-scsi")]
            {
                let p = layout.plan.require("virtio-scsi")?;
                let core = crate::virtio_extra::build_scsi_core(config)?;
                let gsi = layout
                    .virtio_extra
                    .iter()
                    .find(|(n, _, _)| *n == "virtio-scsi")
                    .map(|(_, _, g)| *g)
                    .unwrap_or(PCI_BLK_GSI);
                br.add(
                    p.bus,
                    p.dev,
                    p.func,
                    Box::new(crate::virtio_core::VirtioPci::new(core, gsi)),
                );
                tracing::info!("pc(kernel): virtio-scsi controller");
            }
            #[cfg(not(feature = "dev-virtio-scsi"))]
            {
                return Err(crate::device_support::missing("dev-virtio-scsi", "the virtio-scsi controller"));
            }
        }
        if let Some(disp) = config.display.as_ref().filter(|d| d.device != DisplayDevice::None) {
            let (dw, dh) = (disp.width, disp.height);
            match layout.display {
                crate::q35_plan::DisplayKind::None => {}
                crate::q35_plan::DisplayKind::Vga => {
                    #[cfg(feature = "dev-vga")]
                    {
                        // Standard Bochs-VBE VGA for guests whose console is a VGA framebuffer (Solaris,
                        // illumos): a linear framebuffer BAR + dispi ports, read back via /api/screen.png.
                        let (vw, vh) = (if dw == 0 { 640 } else { dw }, if dh == 0 { 480 } else { dh });
                        let vga = crate::vga::Vga::with_size(vw, vh);
                        pc_display_fb = Some(vga.fb());
                        {
                            let (lfb_ptr, lfb_len) = vga.lfb_region();
                            const LFB_GPA: u64 = 0xFD00_0000;
                            if lfb_ptr != 0 && LFB_GPA >= mem_size {
                                let region = hv::MemorySlot {
                                    slot: 30,
                                    guest_phys_addr: LFB_GPA,
                                    memory_size: lfb_len,
                                    userspace_addr: lfb_ptr,
                                    flags: 0,
                                };
                                match vm.set_memory_slot(region) {
                                    Ok(()) => tracing::info!(gpa = format!("{:#x}", LFB_GPA), len = lfb_len, "VGA LFB mapped as KVM memory region (uefi path)"),
                                    Err(e) => tracing::warn!(%e, "VGA LFB KVM mapping failed (uefi path)"),
                                }
                            }
                        }
                        let p = layout.plan.require("stdvga")?;
                        br.add(p.bus, p.dev, p.func, Box::new(vga));
                    }
                    #[cfg(not(feature = "dev-vga"))]
                    {
                        let _ = (dw, dh);
                        return Err(crate::device_support::missing("dev-vga", "the VGA display"));
                    }
                }
                crate::q35_plan::DisplayKind::VirtioGpu => {
                    #[cfg(feature = "dev-virtio-gpu")]
                    {
                        if disp.backend == "vhost-user" {
                            #[cfg(unix)]
                            {
                                let sock = disp.socket.clone().unwrap_or_default();
                                let fe = crate::virtio_vhost_user::VhostUserGpu::with_memory(
                                    &sock,
                                    1,
                                    Some(memory_map.clone()),
                                );
                                let p = layout.plan.require("virtio-gpu")?;
                                br.add(p.bus, p.dev, p.func, Box::new(crate::virtio_core::VirtioPci::new(fe, PCI_GPU_GSI)));
                                tracing::info!(socket = %sock, "pc: virtio-gpu backed by vhost-user");
                            }
                            #[cfg(not(unix))]
                            {
                                let _ = memory_map.clone();
                                return Err(VmmError::Load(
                                    "display.backend = \"vhost-user\" requires Unix domain sockets; use the in-process virtio-gpu on Windows".into(),
                                ));
                            }
                        } else {
                            let vga_class = disp.device == DisplayDevice::VirtioVga
                                || disp.vga_compat;
                            let gpu = virtio_pci_gpu::VirtioPciGpu::with_size_mode(PCI_GPU_GSI, dw, dh, vga_class);
                            pc_display_fb = Some(gpu.shared_fb());
                            let p = layout.plan.require("virtio-gpu")?;
                            br.add(p.bus, p.dev, p.func, Box::new(gpu));
                        }
                    }
                    #[cfg(not(feature = "dev-virtio-gpu"))]
                    {
                        let _ = (dw, dh);
                        return Err(crate::device_support::missing("dev-virtio-gpu", "the virtio-gpu display"));
                    }
                }
            }
        }
        // virtio-net NIC, matching the qemu q35 reference so the guest has a link and
        // systemd-networkd-wait-online does not block forever on a NIC-less machine.
        // EASY_HYPERVISOR_NO_NIC disables it (diagnostic: is the FreeBSD init-handoff stall the NIC?).
        match layout.nic {
            crate::q35_plan::NicKind::None => {}
            crate::q35_plan::NicKind::Virtio => {
                #[cfg(feature = "dev-virtio-net")]
                {
                    if let Some(nc) = config.network.as_ref().filter(|n| n.backend == "vhost-user") {
                        #[cfg(unix)]
                        {
                            let sock = nc.socket.clone().unwrap_or_default();
                            let mac = parse_mac_opt(&nc.mac).unwrap_or([0x52, 0x54, 0x00, 0x12, 0x34, 0x56]);
                            let pairs = nc.queue_pairs;
                            let fe = crate::virtio_vhost_user::VhostUserNet::with_memory_pairs(&sock, mac, Some(memory_map.clone()), pairs);
                            let p = layout.plan.require("virtio-net")?;
                            br.add(p.bus, p.dev, p.func, Box::new(crate::virtio_core::VirtioPci::new(fe, PCI_NET_GSI)));
                            tracing::info!(socket = %sock, "pc: virtio-net backed by vhost-user");
                        }
                        #[cfg(not(unix))]
                        {
                            let _ = (nc, memory_map.clone());
                            return Err(VmmError::Load(
                                "network.backend = \"vhost-user\" requires Unix domain sockets; use the in-process backend on Windows".into(),
                            ));
                        }
                    } else {
                    let mut n = virtio_pci_net::VirtioPciNet::new_with_pairs(PCI_NET_GSI, config.network.as_ref().map(|n| n.queue_pairs).unwrap_or(1));
                    if let Some(t) = &agent_forward {
                        n.enable_forwarder_to(crate::net_forward::DEFAULT_REVERSE_PORT, t.clone());
                    } else {
                        n.enable_forwarder(crate::net_forward::DEFAULT_REVERSE_PORT);
                    }
                    if let Some((port, t)) = &share_forward {
                        n.add_forward(*port, t.clone());
                    }
                    if let Some(nc) = config.network.as_ref() {
                        let fwds: Vec<crate::slirp::PortForward> = nc.forward.iter().filter_map(|f| crate::slirp::PortForward::parse(f).ok()).collect();
                        let dns = nc.dns.as_ref().and_then(|d| d.parse::<std::net::Ipv4Addr>().ok()).map(|ip| std::net::SocketAddr::from((ip, 53)));
                        n.configure_slirp(&fwds, dns);
                    }
                    { let c = ctl.clone(); n.set_wake(std::sync::Arc::new(move || c.notify_wake())); }
                    #[cfg(unix)]
                    if config.sandbox.device_process {
                        let mac = config.network.as_ref().and_then(|c| crate::parse_mac(&c.mac)).unwrap_or([0x52, 0x54, 0x00, 0x12, 0x34, 0x56]);
                        let nb = crate::net_backend::NetBackendConfig {
                            mac,
                            forward: Some(agent_forward.clone().unwrap_or_default()),
                            forward_port: crate::net_forward::DEFAULT_REVERSE_PORT,
                            extras: share_forward.iter().map(|(p, t)| (*p, t.clone())).collect(),
                            slirp_forwards: config.network.as_ref().map(|nc| nc.forward.iter().filter_map(|f| crate::slirp::PortForward::parse(f).ok()).collect()).unwrap_or_default(),
                            dns: config.network.as_ref().and_then(|nc| nc.dns.as_ref()).and_then(|d| d.parse::<std::net::Ipv4Addr>().ok()).map(|ip| std::net::SocketAddr::from((ip, 53))),
                            tap: None,
                        };
                        let c = ctl.clone();
                        match crate::net_backend::spawn_process(&nb, std::sync::Arc::new(move || c.notify_wake())) {
                            Ok(p) => {
                                tracing::info!(pid = p.pid, "pci net backend running in isolated child process");
                                n.set_net_process(p);
                            }
                            Err(e) => tracing::warn!(err = %e, "pci net backend process spawn failed; using in-process backend"),
                        }
                    }
                    let p = layout.plan.require("virtio-net")?;
                    br.add(p.bus, p.dev, p.func, Box::new(n));
                    }
                }
                #[cfg(not(feature = "dev-virtio-net"))]
                {
                    return Err(crate::device_support::missing("dev-virtio-net", "the NIC"));
                }
            }
        }
        if let Some(seed) = &config.cloud_seed {
            #[cfg(feature = "dev-virtio-blk")]
            {
                let sf = std::fs::File::open(seed).map_err(|e| VmmError::Load(format!("seed: {e}")))?;
                let sd: Box<dyn disk::Disk> = Box::new(disk::RawDisk::new(sf).map_err(|e| VmmError::Load(format!("seed raw: {e}")))?);
                let dev = crate::make_virtio_blk(sd, PCI_SEED_GSI, false)
                    .map_err(|e| VmmError::Load(format!("seed blk: {e}")))?;
                let p = layout.plan.require("seed-blk")?;
                br.add(p.bus, p.dev, p.func, dev);
            }
            #[cfg(not(feature = "dev-virtio-blk"))]
            {
                let _ = seed;
                return Err(crate::device_support::missing("dev-virtio-blk", "the cloud-init seed disk"));
            }
        }
        #[cfg(feature = "dev-xhci")]
        if layout.xhci {
            let mut msds: Vec<crate::usb_msd::UsbMsd> = Vec::new();
            for cd in config.usb_cdroms.iter() {
                tracing::info!(path = %cd, "opening USB mass-storage CD-ROM (kernel)");
                let f = diskfile::open_disk(cd, true, &config.work_dir)
                    .map_err(|e| VmmError::Load(format!("open usb cdrom {cd}: {e}")))?;
                msds.push(crate::usb_msd::UsbMsd::new(f, 2048, true));
            }
            for ud in config.usb_disks.iter() {
                tracing::info!(path = %ud, "opening USB mass-storage disk (kernel)");
                let f = diskfile::open_disk(ud, false, &config.work_dir)
                    .map_err(|e| VmmError::Load(format!("open usb disk {ud}: {e}")))?;
                msds.push(crate::usb_msd::UsbMsd::new(f, 512, false));
            }
            let xhci = crate::xhci::Xhci::with_storage(config.input.xhci_ports, msds);
            hid_queue = Some(xhci.hid_queue());
            let p = layout.plan.require("xhci")?;
            br.add(p.bus, p.dev, p.func, Box::new(xhci));
            tracing::info!(usb_cdroms = config.usb_cdroms.len(), "pc(kernel): xHCI USB controller (keyboard + tablet)");
        }
        let iommu_state = if config.virtio.iommu.enabled {
            Some(std::sync::Arc::new(std::sync::Mutex::new(
                crate::virtio_iommu::IommuState::new(Vec::new()),
            )))
        } else {
            None
        };
        for (name, placement, gsi) in layout.virtio_extra.clone() {
            let dev = match name {
                #[cfg(feature = "dev-virtio-pmem")]
                "virtio-pmem" => crate::virtio_extra::build_pmem_pci(config, &vm, gsi)?,
                #[cfg(feature = "dev-virtio-mem")]
                "virtio-mem" => crate::virtio_extra::build_mem_pci(config, &vm, gsi)?,
                #[cfg(feature = "dev-evio")]
                "evio-shmem" => crate::virtio_extra::build_evio_shmem_pci(config, &vm, gsi)?,
                _ => crate::virtio_extra::build_pci_extra_with_tap(name, gsi, config, iommu_state.clone(), memory_map.clone(), { let c = ctl.clone(); std::sync::Arc::new(move || c.notify_wake()) }, snd_tap.clone())?,
            };
            br.add(placement.bus, placement.dev, placement.func, dev);
            tracing::info!(name, slot = %placement.label(), gsi, "pc(kernel): extra virtio-pci device");
        }
        let viot = iommu_state.as_ref().and_then(|st| {
            crate::virtio_iommu::bind_pci_iommu(&mut br, &config.virtio.iommu.devices, st).map(
                |(bdf, endpoints)| {
                    tracing::info!(iommu_bdf = format!("{bdf:#x}"), endpoints = ?endpoints, "pc(kernel): virtio-iommu bound (VIOT)");
                    acpi::Viot { iommu_bdf: bdf, endpoints }
                },
            )
        });
        let pci_bridge = Some(br);

        // ACPI with absolute pointers, placed in low RAM at TABLES_ADDR (the kernel finds the RSDP via
        // boot_params.acpi_rsdp_addr). MCFG makes Linux use ECAM for PCI config.
        // _PRT rows come from the SAME plan that placed the devices (see device_plan.rs).
        let pci_irqs: Vec<(u8, u8, u32)> = layout.plan.prt();
        let acpi = acpi::build_with_pci_viot(
            config.vcpus,
            IOAPIC_GSI_BASE,
            &[],
            Some(acpi::Ecam {
                base: PC_ECAM_ADDR,
                bus_end: 0xff,
                ram_top: mem_size,
                pirq: Some(if config.machine.is_i440fx() { crate::pirq::Scheme::Piix } else { crate::pirq::Scheme::Ich9 }),
            }),
            Some(0x608),
            &pci_irqs[..],
            config.tpm,
            config.acpi_flags(),
            viot,
        );
        mem.write_slice(&acpi.rsdp, GuestAddress(acpi::RSDP_ADDR))
            .map_err(|e| VmmError::Memory(e.to_string()))?;
        mem.write_slice(&acpi.tables, GuestAddress(acpi::TABLES_ADDR))
            .map_err(|e| VmmError::Memory(e.to_string()))?;

        // Load the bzImage at 1 MiB.
        let mut image = crate::sys::FileVolatile::open(kernel_path)
            .map_err(|e| VmmError::Load(format!("open kernel {kernel_path}: {e}")))?;
        use linux_loader::loader::KernelLoader;
        let loaded = linux_loader::loader::BzImage::load(
            &*mem,
            Some(GuestAddress(KERNEL_LOAD_ADDR)),
            &mut image,
            Some(GuestAddress(0)),
        )
        .map_err(|e| VmmError::Load(format!("BzImage::load: {e:?}")))?;
        let setup_header = loaded
            .setup_header
            .ok_or_else(|| VmmError::Load("bzImage missing setup header".into()))?;

        let cmdline = config.cmdline.clone().unwrap_or_default();
        let mut params = linux_loader::loader::bootparam::boot_params {
            hdr: setup_header,
            ..Default::default()
        };
        params.hdr.type_of_loader = 0xff;
        params.hdr.cmd_line_ptr = CMDLINE_ADDR as u32;
        params.hdr.boot_flag = 0xAA55;
        params.acpi_rsdp_addr = acpi::RSDP_ADDR;
        add_e820(&mut params, 0, 0x9_FC00, 1)?;
        add_e820(
            &mut params,
            KERNEL_LOAD_ADDR,
            mem_size - KERNEL_LOAD_ADDR,
            1,
        )?;
        if !cmdline.is_empty() {
            mem.write_slice(cmdline.as_bytes(), GuestAddress(CMDLINE_ADDR))
                .map_err(|e| VmmError::Memory(e.to_string()))?;
            mem.write_obj(0u8, GuestAddress(CMDLINE_ADDR + cmdline.len() as u64))
                .map_err(|e| VmmError::Memory(e.to_string()))?;
        }
        if let Some(ipath) = &config.initrd {
            let initrd =
                std::fs::read(ipath).map_err(|e| VmmError::Load(format!("initrd {ipath}: {e}")))?;
            let size = initrd.len() as u64;
            let addr = ((mem_size - size - 0x20_0000) & !0xFFFu64) & 0xFFFF_FFFFu64;
            mem.write_slice(&initrd, GuestAddress(addr))
                .map_err(|e| VmmError::Memory(e.to_string()))?;
            params.hdr.ramdisk_image = addr as u32;
            params.hdr.ramdisk_size = size as u32;
            tracing::info!(addr = format!("{:#x}", addr), size, "loaded initrd");
        }
        mem.write_obj(params, GuestAddress(ZERO_PAGE_START))
            .map_err(|e| VmmError::Memory(e.to_string()))?;

        let serial = config
            .serial_log
            .as_ref()
            .and_then(|p| std::fs::File::create(p).ok())
            .map(|f| std::sync::Arc::new(std::sync::Mutex::new(f)));
        let serial_rx = Arc::new(std::sync::Mutex::new(
            std::collections::VecDeque::<u8>::new(),
        ));
        let serial_rx_pending = Arc::new(std::sync::atomic::AtomicBool::new(false));
        tracing::info!(
            mem_mib = config.memory_mib,
            ecam = PC_ECAM_ADDR,
            "pc (direct-kernel) machine created; entering bzImage 64-bit entry"
        );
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
            ecam_base: PC_ECAM_ADDR,
            split_irqchip: config.irqchip == easy_hypervisor_config::Irqchip::Split || vm_arc.requires_userspace_irqchip(),
            virtio_irq_base: VIRTIO_IRQ_BASE,
            kernel_format: KernelFormat::BzImage,
            entry_rip: KERNEL_LOAD_ADDR + 0x200,
            vcpus: config.vcpus.max(1),
            smp: config.smp,
            cpu_model: config.cpu,
            cpu_features: config.cpu_features.clone(),
            acpi_flags: config.acpi_flags(),
            gdb_addr: if config.debug.gdb.is_empty() { None } else { Some(config.debug.gdb.clone()) },
            mperf_fix: config.mperf_fix,
            hid_queue,
            devices: std::sync::Arc::new(std::sync::Mutex::new(Devices {
                serial: serial,
                virtio: Vec::new(),
                #[cfg(all(feature = "dev-tpm", unix))]
                tpm: None,
                input_events: std::sync::Arc::new(std::sync::Mutex::new(
                    std::collections::VecDeque::new(),
                )),
                display_fb: pc_display_fb,
                snd_tap: snd_tap.clone(),
                pci: pci_bridge,
                fw_cfg: None,
                port92: 0x02, // bit1 = A20 gate enabled, as a real PC is after reset
                cmos: cmos::Cmos::new(mem_size, 0),
                dma: dma::Dma8237::new(),
                acpi_pm: acpi_pm::AcpiPm::new(),
                cpu_hotplug: cpu_hotplug::CpuHotplug::new(config.vcpus.max(1) as u32),
                ged: ged::Ged::new(),
                ioapic2: ioapic::IoApic2::new(),
                hpet: hpet::Hpet::new(),
                hpet_enabled: true,
                legacy_pci_config: config.legacy_pci_config,
                ioapic0: ioapic::IoApic2::with(ioapic::IOAPIC0_BASE, 0, 0),
                split_last_tick: std::time::Instant::now(),
                rtc_last_tick: std::time::Instant::now(),
                pit_pic: pit_pic::PitPic::new(),
                i8042: i8042::I8042::new(),
                #[cfg(feature = "dev-pflash")]
                pflash: None,
                #[cfg(feature = "dev-applesmc")]
                applesmc: if config.input.applesmc {
                    Some(applesmc::AppleSmc::new(applesmc::DEFAULT_IOBASE, applesmc::DEFAULT_OSK))
                } else {
                    None
                },
                virtio_msi_latch: [false; 48],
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
                virtio_irq_base: VIRTIO_IRQ_BASE,
                ecam_base: PC_ECAM_ADDR,
                ctl: ctl.clone(),
            },
            vp_yield: std::sync::Arc::new(cpuio::NeedsYield::new()),
            ctl,
        })
    }

    /// Direct-kernel boot on the q35 machine loads a Linux bzImage (zero page + long mode). That
    /// loader is compiled out in builds without `boot-bzimage` (e.g. `minimal`, which boots ELF/PVH
    /// kernels only, like qemu `-M microvm`). Fail with a sentence instead of a missing symbol.
    #[cfg(not(feature = "boot-bzimage"))]
    pub fn create_pc_kernel(_config: &MachineConfig) -> Result<Self, VmmError> {
        Err(crate::device_support::missing(
            "boot-bzimage",
            "direct bzImage boot on the pc machine",
        ))
    }
}
