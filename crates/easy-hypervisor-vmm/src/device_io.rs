//! The `Devices::handle_exit` MMIO/PIO dispatcher, split out of lib.rs.

#![allow(unused_imports)]
use crate::*;
use crate::mmio_device::MmioDevice;

// Hot-path env switches go through the crate-wide cache in `envcfg` (a single memoised read per
// variable for the process lifetime); see that module for why a bare `env::var_os` is too heavy here.
fn env_flag(name: &str) -> bool {
    crate::envcfg::flag(name)
}

impl Devices {
    /// Service one vCPU exit against the devices. Called with `&mut self` (the shared machine) from
    /// the vCPU thread that took the exit — the Firecracker/Cloud Hypervisor model: every vCPU thread
    /// services its OWN MMIO/PIO exits against the same devices, no forwarding to another thread.
    pub(crate) fn handle_exit(&mut self, ex: crate::hv::Exit<'_>, ctx: &DevCtx) -> ExitAction {
        use crate::hv::{Exit as HvExit, IoAccess};
        match ex {
            HvExit::Io(IoAccess::PioOut { port: addr, data }) => {
                // COM1/COM2 THR and line-control writes are the hottest legacy PIO path (a Linux
                // 8250 console does one 0x3F8 write per byte). Handle them before the general
                // device dispatch chain so a console flood does not walk every unrelated model.
                if let Some(off) = uart8250::port_offset(addr) {
                    let uart = if addr >= 0x2F8 && addr <= 0x2FF { &mut self.uart2 } else { &mut self.uart };
                    for &b in data {
                        uart.write(off, b);
                    }
                    return ExitAction::Continue;
                }
                // Legacy ATA/IDE ports: absorb writes (no IDE disk present; see pio_in).
                if matches!(addr, 0x1f0..=0x1f7 | 0x170..=0x177 | 0x3f6 | 0x376) {
                    return ExitAction::Continue;
                }
                // Legacy FDC (0x3F0..=0x3F7): absorb writes. There is no floppy drive, and the
                // firmware probes for one right after it reads the ARC paths. MEASURED on ReactOS
                // (release ISO): the last thing it writes before stopping is FDC DOR 0x3F2, i.e. it
                // is in the middle of that probe. Reads answer "no drive" (see pio_in) so the probe
                // completes instead of being retried.
                if (0x3F0..=0x3F7).contains(&addr) {
                    return ExitAction::Continue;
                }
                // TRAP: catch every 0x70/0x71 OUT before any routing.
                
                // = Bochs VBE dispi ports (0x1CE index / 0x1CF data), for the VGA console =========
                #[cfg(feature = "dev-vga")]
                if addr == crate::vga::VGA_DISPI_INDEX || addr == crate::vga::VGA_DISPI_DATA {
                    let is_index = addr == crate::vga::VGA_DISPI_INDEX;
                    if crate::envcfg::flag("EHYP_TRACE_VGA") {
                        eprintln!("VGA_R index={}", if is_index { "idx" } else { "data" });
                    }
                    let val = data.iter().rev().fold(0u16, |a, &b| (a << 8) | b as u16);
                    // EHYP_TRACE_VGA: mirror qemu's `-trace vga_vbe_write` so the two register
                    // sequences can be diffed line for line. Needed because ReactOS never sets a
                    // graphics mode here while it does under qemu, and the probe sequence is the
                    // only place that decision is made.
                    if crate::envcfg::flag("EHYP_TRACE_VGA") {
                        eprintln!("VGA_W index={} val={:#x}", if is_index { "idx" } else { "data" }, val);
                    }
                    if let Some(br) = self.pci.as_mut() {
                        for slot in br.slots.iter_mut() {
                            if slot.dev_obj.vga_dispi(is_index, true, val).is_some() {
                                break;
                            }
                        }
                    }
                    return ExitAction::Continue;
                }
                // = isa-debugcon (0x402): OVMF writes DEBUG()/assert output here ======
                if addr == 0x402 {
                    if let Some(arc) = self.serial.as_ref() {
                        if let Ok(mut f) = arc.lock() {
                            let _ = f.write_all(data);
                            let _ = f.flush();
                        }
                    }
                    return ExitAction::Continue;
                }
                // = Device I/O BAR (legacy virtio-0.9.5, OVMF reads/writes via PciIo->Io) =====
                if let Some((si, bar, off)) = self.pci.as_ref().and_then(|br| br.find_io(addr)) {
                    if let Some(pb) = self.pci.as_mut() {
                        pb.slots[si].dev_obj.mmio_write(bar, off, data, &ctx.memory);
                    }
                    // A legacy queue-notify can complete a request and raise the queue's MSI-X
                    // vector; inject it now, exactly as the MMIO BAR path does.
                    self.drain_pci_msi(ctx);
                    return ExitAction::Continue;
                }
                if tracing::enabled!(tracing::Level::DEBUG) && (0x600..=0x60f).contains(&addr) {
                    tracing::info!(port = format!("{:#x}", addr), val = ?data, "PM OUT");
                }
                // = q35 CPU hotplug I/O block (0x0CD8..): selector/command/flags ============
                if cpu_hotplug::CpuHotplug::owns(addr) {
                    self.cpu_hotplug.write(addr, data);
                    return ExitAction::Continue;
                }
                // = ACPI fixed-hardware PM block (PM1a_EVT 0x600, PM1a_CNT 0x604) =======
                if acpi_pm::AcpiPm::owns(addr) {
                    if data.len() >= 2 && (addr == 0x600 || addr == 0x602 || addr == 0x604) {
                        // 16-bit write at the register base.
                        let v = u16::from_le_bytes([data[0], data[1]]);
                        match addr {
                            0x600 => {
                                self.acpi_pm.write(0x600, v as u8);
                                self.acpi_pm.write(0x601, (v >> 8) as u8);
                            }
                            0x602 => {
                                self.acpi_pm.write(0x602, v as u8);
                                self.acpi_pm.write(0x603, (v >> 8) as u8);
                            }
                            0x604 => self.acpi_pm.write_cnt(v),
                            _ => {}
                        }
                    } else {
                        for (i, &b) in data.iter().enumerate() {
                            self.acpi_pm.write(addr + i as u16, b);
                        }
                    }
                    if self.acpi_pm.power_off {
                        tracing::info!("guest requested ACPI S5 poweroff");
                        return ExitAction::Stop;
                    }
                    return ExitAction::Continue;
                }
                // = ACPI SMI command port (0xB2): ACPI_ENABLE/ACPI_DISABLE =================
                if addr == 0xB2 {
                    if let Some(&b) = data.first() {
                        self.acpi_pm.smi_command(b);
                    }
                    if tracing::enabled!(tracing::Level::DEBUG) {
                        tracing::info!(val = ?data, "SMI_CMD 0xB2");
                    }
                    return ExitAction::Continue;
                }
                if addr == 0x4D0 || addr == 0x4D1 {
                    let idx = (addr - 0x4D0) as usize;
                    let v = data.first().copied().unwrap_or(0);
                    if let Some(br) = self.pci.as_mut() {
                        for slot in br.slots.iter_mut() {
                            if slot.dev_obj.set_lpc_elcr(idx, v) {
                                break;
                            }
                        }
                    }
                    return ExitAction::Continue;
                }
                // = Reset-control port 0xCF9 (FADT RESET_REG) ==========================
                // A write with bit1 (SYS_RST) requests a system reset (OVMF's ResetSystem2 warm
                // reboot after first-boot setup, Windows OOBE). Latch it; the vCPU run loop moves
                // the vCPU to the firmware reset vector and resets the device model.
                if addr == 0xCF9 {
                    let v = data.first().copied().unwrap_or(0);
                    if v & 0x02 != 0 {
                        ctx.ctl.request_reset();
                        // Reset the device model on the same exit (before the BSP re-enters KVM_RUN
                        // and jumps to the reset vector): qemu resets devices first and then the
                        // CPUs. Leaving stale device state (xHCI/MSI/PIT/IOAPIC) exposed to the
                        // first 4 s of re-booted firmware wedged the second macOS installer reboot.
                        ctx.ctl
                            .device_reset_pending
                            .store(true, std::sync::atomic::Ordering::SeqCst);
                        tracing::info!(val = v, "guest requested system reset via 0xCF9");
                    }
                    return ExitAction::Continue;
                }
                // = AppleSMC (macOS): I/O base 0x300, data/cmd/err ======================
                #[cfg(feature = "dev-applesmc")]
                if let Some(smc) = self.applesmc.as_mut() {
                    if smc.owns(addr) {
                        let off = addr - applesmc::DEFAULT_IOBASE;
                        for &b in data {
                            smc.write(off, b);
                        }
                        return ExitAction::Continue;
                    }
                }
                // = Port 0x92 (system control: A20 + fast reset): LATCH it =================
                if addr == 0x92 {
                    if let Some(&b) = data.first() {
                        // bit0 = fast A20 / INIT_RAM, bit1 = A20 gate, bit2 = fast reset.
                        // The guest memory map is FLAT (one KVM region covers 0..mem_size), so A20 is
                        // physically always enabled and cannot be modelled by unmapping anything.
                        // Report bit1 as permanently set: a real PC comes out of reset with A20 on,
                        // and SeaBIOS's A20 probe (in $0x92 / set / verify) otherwise concludes the
                        // gate is stuck shut and jumps to the wrap address. MEASURED: that probe
                        // failing is what sent the q35 boot to 0xbeffbadc and triple-faulted.
                        self.port92 = b | 0x02;
                    }
                    return ExitAction::Continue;
                }
                // = Legacy PIO devices (DMA / PIT+PIC / CMOS / i8042) via the declarative port map ===
                // One map + a match instead of an order-sensitive if-chain; see pio_map::route.
                match crate::pio_map::route(addr) {
                    Some(crate::pio_map::PioDev::Dma) => {
                        for &b in data { self.dma.write(addr, b); }
                        return ExitAction::Continue;
                    }
                    Some(crate::pio_map::PioDev::PitPic) => {
                        self.pit_pic.write(addr, data.first().copied().unwrap_or(0));
                        // Split mode: the PIT timer thread sleeps until channel 0 is programmed;
                        // wake it so it re-reads next_tick_ns() instead of waiting for its poll window.
                        if ctx.split_irqchip && self.pit_pic.ch0_programmed() {
                            ctx.ctl.notify_pit_wake();
                        }
                        return ExitAction::Continue;
                    }
                    Some(crate::pio_map::PioDev::Cmos) => {
                        if let Some(&b) = data.first() {
                            if addr == 0x70 {
                                if env_flag("EASY_HYPERVISOR_CMOSTR") { eprintln!("CMOSIDX b={:#x}", b); }
                                self.cmos.write_index(b);
                            } else {
                                if env_flag("EASY_HYPERVISOR_CMOSW") { eprintln!("CMOSWR rawidx={:#x} idx={:#x} v={:#x}", self.cmos.peek_raw_index(), self.cmos.peek_index(), b); }
                                self.cmos.write_data(b);
                                // RTC register A/B may have enabled PIE; wake the RTC timer thread.
                                ctx.ctl.notify_pit_wake();
                            }
                        }
                        return ExitAction::Continue;
                    }
                    Some(crate::pio_map::PioDev::I8042) => {} // i8042 handled below (serial-first ordering)
                    None => {}
                }
                // = fw_cfg selector port (0x510): the guest `outw`s the key, so the bytes arrive
                // little-endian (LSB first). Parse LE, not BE. ==========================
                if addr == fw_cfg::SELECTOR_PORT && self.fw_cfg.is_some() {
                    let mut v = 0u16;
                    for (i, &b) in data.iter().take(2).enumerate() {
                        v |= (b as u16) << (8 * i);
                    }
                    self.fw_cfg.as_mut().unwrap().write_selector(v);
                    if tracing::enabled!(tracing::Level::DEBUG) {
                        tracing::info!(key = format!("{:#x}", v), "fw_cfg SELECT");
                    }
                    return ExitAction::Continue;
                }
                // = fw_cfg DMA address register (0x514..0x51b) =========================
                // Firmware writes the HIGH dword to 0x514, then the LOW dword to 0x518, which
                // triggers the transfer. Support the split (two 4-byte) and single 8-byte forms.
                if self.fw_cfg.is_some() && (fw_cfg::DMA_PORT..fw_cfg::DMA_PORT + 8).contains(&addr)
                {
                    if tracing::enabled!(tracing::Level::DEBUG) {
                        tracing::info!(
                            addr = format!("{:#x}", addr),
                            len = data.len(),
                            "fw_cfg DMA WR"
                        );
                    }
                    if data.len() >= 8 && addr == fw_cfg::DMA_PORT {
                        let mut v = 0u64;
                        for (i, &b) in data.iter().take(8).enumerate() {
                            v |= (b as u64) << (8 * i);
                        }
                        let fa = self.fw_cfg.as_mut().unwrap();
                        fa.write_dma(v);
                        fa.dma_transfer(&ctx.memory);
                    } else if data.len() == 4 && addr == fw_cfg::DMA_PORT {
                        let v = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
                        if tracing::enabled!(tracing::Level::DEBUG) {
                            tracing::info!(val = format!("{:#x}", v), "DMA HIGH(0x514)");
                        }
                        self.fw_cfg.as_mut().unwrap().set_dma_high(v);
                    } else if data.len() == 4 && addr == fw_cfg::DMA_PORT + 4 {
                        let v = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
                        if tracing::enabled!(tracing::Level::DEBUG) {
                            tracing::info!(val = format!("{:#x}", v), "DMA LOW(0x518)");
                        }
                        let fa = self.fw_cfg.as_mut().unwrap();
                        fa.set_dma_low(v);
                        fa.dma_transfer(&ctx.memory);
                    }
                    return ExitAction::Continue;
                }
                // = PCI legacy config mechanism (0xCF8 address latch, 0xCFC data) ==========
                if let Some(br) = self.pci.as_mut() {
                    if addr == pci::CONFIG_ADDRESS {
                        if data.len() == 4 {
                            br.addr_latch = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
                            if tracing::enabled!(tracing::Level::DEBUG) {
                                tracing::info!(addr = format!("{:#x}", br.addr_latch), "CF8 WR");
                            }
                            return ExitAction::Continue;
                        }
                    }
                    if (pci::CONFIG_DATA..pci::CONFIG_DATA + 4).contains(&addr) {
                        let (en, bus, dev, func, reg) = pci::PciBridge::<vm_memory::GuestMemoryMmap>::decode_addr(br.addr_latch);
                        if en {
                            // Fold the byte lane (0xCFC..0xCFF) into the config offset and shift
                            // the written value into place, so `outw 0xCFE` targets DeviceID etc.
                            let lane = (addr - pci::CONFIG_DATA) as u8;
                            let coff = reg.wrapping_add(lane);
                            // A guest may access the config-data register with 1/2/4-byte widths
                            // (e.g. illumos does outw 0xCFE). Build the value from whatever bytes are
                            // present; indexing data[2]/[3] on a 2-byte write panicked the VMM.
                            let mut rb = [0u8; 4];
                            for (i, b) in data.iter().take(4).enumerate() {
                                rb[i] = *b;
                            }
                            let raw = u32::from_le_bytes(rb);
                            // `coff` already folds the byte lane into the config offset, so pass the raw
                            // (UNSHIFTED) value. MEASURED: we also shifted val left by the lane, which
                            // double-counted it — a 2-byte write of the MSI-X Message Control at port
                            // 0xCFE (lane 2) of register 0x84 landed its enable byte at 0x88 instead of
                            // 0x87, so msix_enable was never set and BlissOS (which configures virtio
                            // via legacy CF8/CFC, unlike ECAM-using Linux) got no completion interrupt.
                            // Lane 0 (4-byte writes, the common OVMF case) is unaffected: raw<<0 == raw.
                            br.write_config(bus, dev, func, coff, data.len(), raw);
                        }
                        return ExitAction::Continue;
                    }
                }
                // Route COM1 (0x3F8..0x3FF) / COM2 (0x2F8..0x2FF) through the vm-superio 16550A
                // models. Each has its OWN register file; COM2 shares COM1's line-buffered log sink.
                // A THR write (offset 0, not DLAB) is forwarded to the sink; every other register
                // (IER/FCR/LCR/MCR/SCR/DLL/DLM) is latched so a driver that reads it back sees a
                // consistent chip.
                if let Some(off) = uart8250::port_offset(addr) {
                    // The 16550A register file must ALWAYS be updated, including when debug logging is
                    // on. This used to take a `tracing::enabled!(DEBUG)` shortcut that forwarded THR to
                    // the serial sink and dropped every other register write. That is not just a log
                    // detail: MEASURED with ReactOS, whose FreeLoader probes a UART by writing 0..255 to
                    // the scratch register (port+7) and reading each value back, a dropped scratch write
                    // makes all 256 iterations fail, so the loader concludes the port is absent. A debug
                    // build would then take a different boot path from a release build - the worst kind
                    // of diagnostic skew. Keep the model authoritative and only tee THR to the sink.
                    let port_is_com2 = addr >= 0x2F8 && addr <= 0x2FF;
                    let uart = if port_is_com2 { &mut self.uart2 } else { &mut self.uart };
                    for &b in data {
                        uart.write(off, b);
                    }
                    // No second write to the sink here. `Uart8250::write(0, b)` already forwards THR
                    // bytes to the shared serial-log sink; writing `data` again duplicated every line
                    // in the console log. MEASURED on ReactOS: 66 log lines of which only 43 were
                    // unique, with every kernel line doubled (`kdb:> kdb:>`, `Eip: Eip:`), which read
                    // as "the debugger echoed each key twice" and sent several rounds chasing a
                    // keyboard bug that did not exist. The i8042 side was verified clean at the same
                    // time: one key event -> one PUSH_KEY -> one 0x60 read -> OBF back to 0.
                } else if addr == i8042::STATUS {
                    self.i8042.write_status(data.first().copied().unwrap_or(0));
                } else if addr == i8042::DATA {
                    self.i8042.write_data(data.first().copied().unwrap_or(0));
                } else if (0x3b0..=0x3df).contains(&addr) || (0xb000..=0xb02f).contains(&addr) {
                    if crate::envcfg::flag("EHYP_TRACE_VGA") {
                        static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
                        let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        if n < 60 {
                            eprintln!(
                                "VGALEG_W port={:#x} val={:#x}",
                                addr,
                                data.first().copied().unwrap_or(0)
                            );
                        } else if n == 60 {
                            eprintln!("VGALEG_W ... (further writes suppressed)");
                        }
                    }
                    // Legacy VGA register set. OS loaders (Haiku) program these to finish a VBE mode.
                    // They reach it either at the standard ports 0x3B0..0x3DF or through a legacy I/O
                    // window whose base they treat as 0xB000 (offset 0 => 0x3B0); legacy_io() remaps
                    // a 0x00..0x2F offset to 0x3B0.. automatically.
                    let v = data.first().copied().unwrap_or(0);
                    let port = if (0xb000..=0xb02f).contains(&addr) { addr - 0xb000 } else { addr };
                    if let Some(br) = self.pci.as_mut() {
                        for slot in br.slots.iter_mut() {
                            if slot.dev_obj.vga_io(port, true, v).is_some() {
                                break;
                            }
                        }
                    }
                } else {
                    // Unmodeled port write. These are absorbed (in-kernel PIT/PIC swallow the
                    // legacy ones); we only warn, throttled, so a silent model gap is visible.
                    warn_unmodeled_io("out", addr);
                }
            }
            HvExit::Io(IoAccess::PioIn { port: addr, data }) => {
                // COM1/COM2 reads: LSR polling (0x3FD) is one exit per byte of console output.
                if let Some(off) = uart8250::port_offset(addr) {
                    let mut incoming: Vec<u8> = Vec::new();
                    if self.serial_rx_pending.swap(false, std::sync::atomic::Ordering::AcqRel) {
                        let mut q = self.serial_rx.lock().unwrap_or_else(|e| e.into_inner());
                        if !q.is_empty() {
                            incoming.extend(q.drain(..));
                        }
                    }
                    let uart = if addr >= 0x2F8 && addr <= 0x2FF { &mut self.uart2 } else { &mut self.uart };
                    if !incoming.is_empty() {
                        uart.enqueue_input(&incoming);
                    }
                    let mut v = uart.read(off);
                    // The transmitter sink is synchronous (a file write, never backs up), so THRE
                    // (bit5) and TEMT (bit6) are always set. XNU's serial console writes a byte then
                    // polls LSR for THRE; force both bits so the console write always completes.
                    if off == 5 {
                        v |= 0x60;
                    }
                    // Reading IIR (offset 2) acks the serial interrupt: drop the pending IRQ line.
                    if off == 2 {
                        uart.irq.store(false, std::sync::atomic::Ordering::SeqCst);
                    }
                    for b in data.iter_mut() {
                        *b = v;
                    }
                    return ExitAction::Continue;
                }
                
                // = ELCR1/ELCR2 (0x4D0/0x4D1): ISA edge/level trigger select, owned by the ICH9 LPC
                // (ICH9_LPC_PORT_ELCR1/2). SeaBIOS's q35 init writes them unconditionally from
                // `mch_isa_bridge_setup`, and a guest may read them back.
                if addr == 0x4D0 || addr == 0x4D1 {
                    let idx = (addr - 0x4D0) as usize;
                    let mut v = 0u8;
                    if let Some(br) = self.pci.as_ref() {
                        for slot in br.slots.iter() {
                            if let Some(r) = slot.dev_obj.lpc_elcr(idx) {
                                v = r;
                                break;
                            }
                        }
                    }
                    for b in data.iter_mut() {
                        *b = v;
                    }
                    return ExitAction::Continue;
                }
                // = AppleSMC (macOS): I/O base 0x300, data/cmd/err (read) ================
                #[cfg(feature = "dev-applesmc")]
                if let Some(smc) = self.applesmc.as_mut() {
                    if smc.owns(addr) {
                        let off = addr - applesmc::DEFAULT_IOBASE;
                        for b in data.iter_mut() {
                            // `insb` from DATA reads the next data byte each time; other ports
                            // have a single byte so repeating is harmless.
                            *b = smc.read(off);
                        }
                        return ExitAction::Continue;
                    }
                }
                // = Port 0x92 (system control) read: return the latched byte (A20 state) ==========
                if addr == 0x92 {
                    for b in data.iter_mut() {
                        *b = self.port92 | 0x02; // A20 is physically always on (flat memory map)
                    }
                    return ExitAction::Continue;
                }
                // = Legacy ATA/IDE ports: report "no device" (status 0) ===================
                // There is no legacy IDE disk (the boot disk is on AHCI). A real absent ATA channel
                // reads status 0 (BSY=0, DRDY=0, ERR=0) and alt-status/control as 0. Returning the
                // unmodeled default 0xff makes the status look BUSY (bit7) forever, so a driver that
                // probes IDE first and waits for BSY to clear (9front's sd, some BSDs) hangs instead of
                // falling through to its SATA/AHCI path. Answer the whole primary/secondary ATA window
                // with zeros so the probe terminates immediately.
                if matches!(addr, 0x1f0..=0x1f7 | 0x170..=0x177 | 0x3f6 | 0x376) {
                    for b in data.iter_mut() {
                        *b = 0;
                    }
                    return ExitAction::Continue;
                }
                // Legacy FDC (0x3F0..=0x3F7): report "no drive, not busy" instead of the unmodelled
                // 0xFF. On a real machine with no floppy:
                //   MSR (0x3F4) reads 0x80 (RQM set, DIO/NDMA/BUSY clear) -> a transfer request that
                //   a driver answers with SENSE INTERRUPT and gets "invalid command" for.
                //   DIR (0x3F7) reads 0x80 (DSKCHG set) -> "no disk in the drive".
                //   DOR (0x3F2) reads back the last written value.
                // Returning 0xFF here (BUSY=1 plus all status bits) is exactly the "stuck" value that
                // makes a probe wait forever, which is why the whole window is answered.
                if (0x3F0..=0x3F7).contains(&addr) {
                    let v = match addr {
                        0x3F4 => 0x80u8,
                        0x3F5 => 0x80u8, // invalid-command result byte for the SENSE INTERRUPT reply
                        0x3F7 => 0x80u8,
                        _ => 0x00u8,
                    };
                    for b in data.iter_mut() {
                        *b = v;
                    }
                    return ExitAction::Continue;
                }
                // = Legacy PIO device reads (DMA / PIT+PIC / CMOS) via the declarative port map =======
                match crate::pio_map::route(addr) {
                    Some(crate::pio_map::PioDev::Dma) => {
                        if addr == 0x0 {
                            // OVMF early delay loop: two reads of port 0x0 must differ; return a
                            // free-running counter byte (not gated behind DEBUG).
                            static CTR: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);
                            let v = CTR.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            for b in data.iter_mut() { *b = v; }
                        } else {
                            let v = self.dma.read(addr);
                            for b in data.iter_mut() { *b = v; }
                        }
                        return ExitAction::Continue;
                    }
                    Some(crate::pio_map::PioDev::PitPic) => {
                        let v = self.pit_pic.read(addr);
                        for b in data.iter_mut() { *b = v; }
                        return ExitAction::Continue;
                    }
                    Some(crate::pio_map::PioDev::Cmos) => {
                        if addr == 0x71 {
                            let v = self.cmos.read_data();
                            
                            if env_flag("EASY_HYPERVISOR_CMOSTR") { eprintln!("CMOSRD v={:#x}", v); }
                            for b in data.iter_mut() { *b = v; }
                        } else {
                            // 0x70 index port reads 0xFF (write-only).
                            for b in data.iter_mut() { *b = 0xFF; }
                        }
                        return ExitAction::Continue;
                    }
                    Some(crate::pio_map::PioDev::I8042) => {} // handled below (serial-first ordering)
                    None => {}
                }
                // Bochs VBE dispi read (index 0x1CE / data 0x1CF).
                #[cfg(feature = "dev-vga")]
                if addr == crate::vga::VGA_DISPI_INDEX || addr == crate::vga::VGA_DISPI_DATA {
                    let is_index = addr == crate::vga::VGA_DISPI_INDEX;
                    let mut v = 0u16;
                    if let Some(br) = self.pci.as_mut() {
                        for slot in br.slots.iter_mut() {
                            if let Some(r) = slot.dev_obj.vga_dispi(is_index, false, 0) {
                                v = r;
                                break;
                            }
                        }
                    }
                    if crate::envcfg::flag("EHYP_TRACE_VGA") {
                        eprintln!("VGA_RD index={} val={:#x}", if is_index { "idx" } else { "data" }, v);
                    }
                    let bytes = v.to_le_bytes();
                    for (i, b) in data.iter_mut().enumerate() {
                        *b = *bytes.get(i).unwrap_or(&0);
                    }
                    return ExitAction::Continue;
                }
                if tracing::enabled!(tracing::Level::DEBUG) {
                    static C: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
                    let n = C.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if n % 400000 == 0 {
                        tracing::info!(n, port = format!("{:#x}", addr), "HOT IO IN (sampled)");
                    }
                }
                // = Device I/O BAR read (legacy virtio-0.9.5 via PciIo->Io) =============
                if let Some((si, bar, off)) = self.pci.as_ref().and_then(|br| br.find_io(addr)) {
                    if let Some(pb) = self.pci.as_mut() {
                        pb.slots[si].dev_obj.mmio_read(bar, off, data);
                    }
                    return ExitAction::Continue;
                }
                // = ACPI PM block (0x600-0x60f) debug =================================
                if tracing::enabled!(tracing::Level::DEBUG) && (0x600..=0x60f).contains(&addr) {
                    tracing::info!(port = format!("{:#x}", addr), len = data.len(), "PM IN");
                }
                // = q35 CPU hotplug I/O block read (present bitmap / CPU flags) =========
                if cpu_hotplug::CpuHotplug::owns(addr) {
                    self.cpu_hotplug.read(addr, data);
                    return ExitAction::Continue;
                }
                // = ACPI fixed-hardware PM block reads (PM1a_EVT 0x600, PM1a_CNT 0x604) ==
                if acpi_pm::AcpiPm::owns(addr) {
                    // PM timer overflow flag: the timer is 24-bit; bit 23 was set on the last tick.
                    let overflow = crate::pm_timer_ticks_clock(&ctx.vm) & (1 << 23) != 0;
                    for (i, b) in data.iter_mut().enumerate() {
                        *b = self.acpi_pm.read(addr + i as u16, overflow);
                    }
                    return ExitAction::Continue;
                }
                // = ACPI PM timer (0x608): free-running 3.579545 MHz counter =============
                if addr == 0x608 {
                    // Guest-clock based (see pm_timer_ticks_clock): the Windows HAL calibrates TSC
                    // against this; host wall-clock gives a bogus frequency and the guest stalls.
                    let ticks = crate::pm_timer_ticks_clock(&ctx.vm);
                    let bytes = ticks.to_le_bytes();
                    for (i, b) in data.iter_mut().enumerate() {
                        *b = bytes.get(i).copied().unwrap_or(0);
                    }
                    return ExitAction::Continue;
                }
                // = fw_cfg data port (0x511): next byte of the selected item ============
                if addr == fw_cfg::DATA_PORT && self.fw_cfg.is_some() {
                    for b in data.iter_mut() {
                        *b = self.fw_cfg.as_mut().unwrap().read_data_keyed();
                    }
                    
                    if tracing::enabled!(tracing::Level::DEBUG) {
                        let (k, off) = {
                            let f = self.fw_cfg.as_ref().unwrap();
                            (f.cur_key(), f.cur_offset())
                        };
                        tracing::info!(
                            key = format!("{:#x}", k),
                            off,
                            len = data.len(),
                            "fw_cfg data RD"
                        );
                    }
                    return ExitAction::Continue;
                }
                // = fw_cfg DMA signature read (0x514..0x51b): "QEMU CFG" ================
                if self.fw_cfg.is_some() && (fw_cfg::DMA_PORT..fw_cfg::DMA_PORT + 8).contains(&addr)
                {
                    let rel = (addr - fw_cfg::DMA_PORT) as usize;
                    let sig = fw_cfg::DMA_SIGNATURE.to_be_bytes(); // bytes as laid out in memory
                    for (k, b) in data.iter_mut().enumerate() {
                        *b = sig.get(rel + k).copied().unwrap_or(0);
                    }
                    return ExitAction::Continue;
                }
                // = PCI legacy config ADDRESS read (0xCF8..0xCFB) ======================
                // Linux's pci_conf1_detect() writes an address to 0xCF8 then reads it back; a kernel
                // built WITHOUT (or failing) MMCONFIG support (e.g. the Android-x86/BlissOS kernel,
                // which prints 'PCI: Fatal: No config space access function found') relies entirely on
                // this legacy mechanism #1 to find any PCI device. We previously handled only the
                // WRITE, so the read-back returned all-ones and the probe failed. Return the latched
                // address, honoring the byte lane for 1/2/4-byte accesses (some probes read CF8 a byte
                // or word at a time). The latch is only meaningful once a 4-byte write set it.
                if let Some(br) = self.pci.as_ref() {
                    if self.legacy_pci_config && (pci::CONFIG_ADDRESS..pci::CONFIG_ADDRESS + 4).contains(&addr) {
                        let lane = (addr - pci::CONFIG_ADDRESS) as usize;
                        let v = br.addr_latch.to_le_bytes();
                        for (k, b) in data.iter_mut().enumerate() {
                            *b = v.get(lane + k).copied().unwrap_or(0);
                        }
                        return ExitAction::Continue;
                    }
                }
                // = PCI legacy config data read (0xCFC..0xCFF) ==========================
                if let Some(br) = self.pci.as_mut() {
                    if (pci::CONFIG_DATA..pci::CONFIG_DATA + 4).contains(&addr) {
                        let (en, bus, dev, func, reg) = pci::PciBridge::<vm_memory::GuestMemoryMmap>::decode_addr(br.addr_latch);
                        // The port address within 0xCFC..0xCFF selects the byte lane inside the
                        // 32-bit config DWORD. OVMF reads the DeviceID with `inw 0xCFE` (lane 2);
                        // ignoring the lane returned the VendorID instead (measured: it looped
                        // reading 0x8086 as the device id). Fold the lane into the config offset.
                        let lane = (addr - pci::CONFIG_DATA) as u8;
                        let coff = reg.wrapping_add(lane);
                        let v = if en {
                            br.read_config(bus, dev, func, coff, data.len())
                        } else {
                            0xFFFF_FFFF
                        };
                        if tracing::enabled!(tracing::Level::DEBUG) {
                            tracing::info!(
                                b = bus,
                                d = dev,
                                f = func,
                                off = format!("{:#x}", coff),
                                val = format!("{:#x}", v),
                                "CFC RD"
                            );
                        }
                        for (i, b) in data.iter_mut().enumerate() {
                            *b = (v >> (8 * i)) as u8;
                        }
                        return ExitAction::Continue;
                    }
                }
                // A GUEST THAT READS AN UNMAPPED PORT LOOPS FOREVER (the decompressor once polled
                // 0x1021 two million times). COM1 is answered by the 16550A model; every other port
                // returns 0xFF ("nothing there") - the honest value of an absent device - and we
                if let Some(off) = uart8250::port_offset(addr) {
                    // NOTE: do NOT take a DEBUG-only shortcut here. A `if DEBUG { return canned bytes }`
                    // branch used to sit here: running with RUST_LOG=debug then bypassed the 16550A
                    // register model entirely (no RX FIFO, no IIR ack, no IRQ line clear) and a guest
                    // writing/reading the console stalled before its first byte (MEASURED: serial
                    // benchmark never reached BENCHREADY under RUST_LOG=debug, while it worked at info).
                    // The register model must be authoritative in every log level; only the trace tee
                    // below is debug-gated.
                    // Move any pending typed input from the serial_rx queue into the UART's RX FIFO
                    // (the crate owns the FIFO, LSR.DR and RBR pop semantics), then read the bank.
                    // Skip the mutex entirely when the reader thread has not flagged new input: the
                    // serial flood does one PIO read per byte and has nothing to do with COM1 RX.
                    let mut incoming: Vec<u8> = Vec::new();
                    if self.serial_rx_pending.swap(false, std::sync::atomic::Ordering::AcqRel) {
                        let mut q = self.serial_rx.lock().unwrap_or_else(|e| e.into_inner());
                        if !q.is_empty() {
                            incoming.extend(q.drain(..));
                        }
                    }
                    let port_is_com2 = addr >= 0x2F8 && addr <= 0x2FF;
                    let uart = if port_is_com2 { &mut self.uart2 } else { &mut self.uart };
                    if !incoming.is_empty() {
                        uart.enqueue_input(&incoming);
                    }
                    let mut v = uart.read(off);
                    // The transmitter sink is synchronous (a file write, never backs up), so THRE (bit5)
                    // and TEMT (bit6) are always set. MEASURED: XNU's verbatim serial console writes a
                    // byte to 0x3F8 then polls LSR 0x3FD for THRE (bit 0x20); if the crate reports it
                    // clear (its model tracks a FIFO the guest never drains), the kernel spins printing.
                    // Force both "transmitter empty" bits set so the console write always completes.
                    if off == 5 {
                        v |= 0x60;
                    }
                    // Reading IIR (offset 2) acks the serial interrupt: drop the pending IRQ line
                    // so the level-triggered GSI4 can be re-raised on the next event.
                    if off == 2 {
                        uart.irq.store(false, std::sync::atomic::Ordering::SeqCst);
                    }
                    for b in data.iter_mut() {
                        *b = v;
                    }
                } else if addr == i8042::STATUS {
                    // EHYP_TRACE_I8042: record PS/2 controller polls ONLY after a keystroke has been
                    // injected. ReactOS's kernel debugger (kdps2kbd.c KdbpTryGetCharKeyboard) reads
                    // its commands from 0x64/0x60, never from COM1, so this is the only channel that
                    // can drive `kdb:>`. Gating on PS2_INJECT_ARMED matters: a fixed budget is spent
                    // by boot-time polls before any prompt exists.
                    if crate::envcfg::flag("EHYP_TRACE_I8042")
                        && ctx.ctl.ps2_inject_armed.load(std::sync::atomic::Ordering::Relaxed)
                    {
                        static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
                        let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        if n < 600 {
                            eprintln!("I8042_STATUS_RD obf={}", self.i8042.has_output());
                        }
                    }
                    // i8042 status: OBF (bit0) reflects whether a response byte is queued; IBF (bit1)
                    // is always clear. See crate::i8042 for why a constant byte cannot satisfy both
                    // the kernel DELAY poll and the atkbdc/atkbd command protocol.
                    let v = self.i8042.read_status();
                    for b in data.iter_mut() {
                        *b = v;
                    }
                } else if addr == i8042::DATA {
                    if crate::envcfg::flag("EHYP_TRACE_I8042")
                        && ctx.ctl.ps2_inject_armed.load(std::sync::atomic::Ordering::Relaxed)
                    {
                        static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
                        let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        if n < 200 {
                            eprintln!("I8042_DATA_RD queued={}", self.i8042.has_output());
                        }
                    }
                    let v = self.i8042.read_data();
                    for b in data.iter_mut() {
                        *b = v;
                    }
                } else {
                    if (0x3b0..=0x3df).contains(&addr) || (0xb000..=0xb02f).contains(&addr) {
                        let port = if (0xb000..=0xb02f).contains(&addr) { addr - 0xb000 } else { addr };
                        let mut rv = 0xffu8;
                        if let Some(br) = self.pci.as_mut() {
                            for slot in br.slots.iter_mut() {
                                if let Some(r) = slot.dev_obj.vga_io(port, false, 0) {
                                    rv = r;
                                    break;
                                }
                            }
                        }
                        for b in data.iter_mut() {
                            *b = rv;
                        }
                        return ExitAction::Continue;
                    }
                    warn_unmodeled_io("in", addr);
                    for b in data.iter_mut() {
                        *b = 0xff;
                    }
                }
            }
            HvExit::Io(IoAccess::MmioRead { addr, data }) => {
                // virtio-mmio window fast path: a virtio-rng request is 1 notify write + status
                // read + ACK write, all in this window; resolve it before the unrelated pflash /
                // ECAM / PCI BAR / fixed-MMIO checks.
                if addr >= crate::VIRTIO_MMIO_BASE
                    && addr < crate::VIRTIO_MMIO_BASE + 8 * crate::virtio_dev::VIRTIO_MMIO_WINDOW
                {
                    if let Some((off, d)) = crate::virtio_dev::resolve(&mut self.virtio, addr) {
                        d.read(off, data);
                        return ExitAction::Continue;
                    }
                }
                // = OVMF variable-store CFI pflash (trapped VARS region) ==================
                // Must run BEFORE the ECAM/BAR dispatch: the VARS range is plain firmware MMIO, not
                // a PCI BAR. Returns flash contents (or status/ID in command mode).
                #[cfg(feature = "dev-pflash")]
                if let Some(pf) = self.pflash.as_ref() {
                    if pf.owns(addr) {
                        pf.read(addr, data);
                        return ExitAction::Continue;
                    }
                }
                // = PCI ECAM window (MCFG): addr encodes bus/dev/fn/reg ==================
                // Accept the advertised ECAM base AND the q35-standard MMCONFIG base 0xB0000000:
                // Redox's pcid uses 0xB0000000 hardcoded (q35 default) instead of reading our MCFG, so
                // without this its scan reads empty MMIO, finds zero devices and never binds ahcid.
                const ECAM_Q35: u64 = 0xB000_0000;
                let ecam_off = if addr >= ctx.ecam_base && addr < ctx.ecam_base + PCI_ECAM_SIZE {
                    Some(addr - ctx.ecam_base)
                } else if addr >= ECAM_Q35 && addr < ECAM_Q35 + PCI_ECAM_SIZE {
                    Some(addr - ECAM_Q35)
                } else {
                    None
                };
                if let Some(o) = ecam_off {
                    if let Some(br) = self.pci.as_mut() {
                        let bus = ((o >> 20) & 0xff) as u8;
                        let dev = ((o >> 15) & 0x1f) as u8;
                        let func = ((o >> 12) & 0x7) as u8;
                        // The config-space byte offset is the low 12 bits. Do NOT mask to 0xFC:
                        // firmware reads the 3-byte ClassCode at offset 0x09 (NvmExpressDxe's
                        // Supported()), and a 3-byte read at 0x09 must return pi/sub/cls. Masking
                        // to 0xFC turned 0x09 into 0x08 and returned rev/pi/sub, making the NVMe
                        // class code wrong -> the driver returned UNSUPPORTED and never bound.
                        let reg_full = (o & 0xfff) as usize;
                        // PCIe extended config space (offset >= 256) needs 4 KiB per device. Our devices
                        // expose only the 256-byte legacy config; return 0 for the extended region so a
                        // guest (Haiku) reading offset 256 gets "no PCIe extended capability" instead of
                        // a truncated register (reg as u8 wrapped 256->0), which corrupted its probe.
                        let v = if reg_full >= 256 {
                            0
                        } else {
                            br.read_config(bus, dev, func, reg_full as u8, data.len())
                        };
                        if tracing::enabled!(tracing::Level::DEBUG) {
                            tracing::info!(
                                b = bus,
                                d = dev,
                                f = func,
                                off = format!("{:#x}", reg_full),
                                val = format!("{:#x}", v),
                                "ECAM RD"
                            );
                        }
                        for (i, b) in data.iter_mut().enumerate() {
                            *b = (v >> (8 * i)) as u8;
                        }
                    } else {
                        for b in data.iter_mut() {
                            *b = 0xff;
                        }
                    }
                    return ExitAction::Continue;
                }
                if tracing::enabled!(tracing::Level::DEBUG) {
                    tracing::info!(
                        addr = format!("{:#x}", addr),
                        len = data.len(),
                        "MMIO READ (all)"
                    );
                }
                // = PCI expansion ROM BAR read (config 0x30) ==========================
                if let Some((si, roff)) = self.pci.as_ref().and_then(|br| br.find_rom(addr)) {
                    if let Some(pb) = self.pci.as_ref() {
                        if let Some(rom) = pb.slots[si].dev_obj.expansion_rom() {
                            for (i, b) in data.iter_mut().enumerate() {
                                *b = rom.get(roff + i).copied().unwrap_or(0xff);
                            }
                        }
                    }
                    return ExitAction::Continue;
                }
                // = PCI MMIO BAR read =================================================
                let mmio_hit = self.pci.as_ref().and_then(|br| br.find_mmio(addr));
                if let Some((si, bar, off)) = mmio_hit {
                    if let Some(pb) = self.pci.as_mut() {
                        pb.slots[si].dev_obj.mmio_read(bar, off, &mut data[..]);
                    }
                    if tracing::enabled!(tracing::Level::DEBUG) {
                        let did = self.pci.as_ref().and_then(|br| br.slots.get(si)).map(|s| s.dev_obj.device_id()).unwrap_or(0);
                        tracing::info!(
                            slot = si,
                            devid = format!("{:#x}", did),
                            bar,
                            off = format!("{:#x}", off),
                            len = data.len(),
                            "BAR RD"
                        );
                    }
                    return ExitAction::Continue;
                }
                // = AppleSMC 2nd-gen MMIO window (0xFEF00000..0xFEF0FFFF): macOS AppleSMC ====
                // `smcInitKeyInterface` maps this Memory32Fixed resource as `fSMC12NKIAddr` and
                // switches to the MMIO command interface when LDKN >= 2. Checked before the
                // fixed-MMIO map (which does not cover this range).
                #[cfg(feature = "dev-applesmc")]
                if let Some(smc) = self.applesmc.as_mut() {
                    if applesmc::AppleSmc::owns_mmio(addr) {
                        smc.mmio_read((addr - applesmc::MMIO_BASE) as u16, data);
                        return ExitAction::Continue;
                    }
                }
                // = Fixed-MMIO devices (GED / HPET / IOAPIC0 / IOAPIC2 / TPM): route by address ====
                // One declarative map instead of an order-sensitive if-chain; see mmio_map::route.
                match crate::mmio_map::route(addr, self.hpet_enabled, ctx.split_irqchip) {
                    Some(crate::mmio_map::MmioDev::Ged) => {
                        self.ged.dev_read(addr, &mut data[..]);
                        return ExitAction::Continue;
                    }
                    Some(crate::mmio_map::MmioDev::Hpet) => {
                        self.hpet.dev_read(addr, &mut data[..]);
                        return ExitAction::Continue;
                    }
                    Some(crate::mmio_map::MmioDev::IoApic2) => {
                        self.ioapic2.dev_read(addr, &mut data[..]);
                        return ExitAction::Continue;
                    }
                    Some(crate::mmio_map::MmioDev::IoApic0) => {
                        self.ioapic0.dev_read(addr, &mut data[..]);
                        return ExitAction::Continue;
                    }
                    Some(crate::mmio_map::MmioDev::Tpm) => {
                        #[cfg(all(feature = "dev-tpm", unix))]
                        if let Some(t) = self.tpm.as_mut() {
                            t.dev_read(addr, data);
                        }
                        #[cfg(not(all(feature = "dev-tpm", unix)))]
                        let _ = (addr, data);
                        return ExitAction::Continue;
                    }
                    None => {}
                }
                if let Some((off, d)) = crate::virtio_dev::resolve(&mut self.virtio, addr) {
                    d.read(off, data);
                } else {
                    for b in data.iter_mut() { *b = 0xff; }
                }
            }
            HvExit::Io(IoAccess::MmioWrite { addr, data }) => {
                // virtio-mmio window fast path (see the MmioRead arm).
                if addr >= crate::VIRTIO_MMIO_BASE
                    && addr < crate::VIRTIO_MMIO_BASE + 8 * crate::virtio_dev::VIRTIO_MMIO_WINDOW
                {
                    if let Some((off, d)) = crate::virtio_dev::resolve(&mut self.virtio, addr) {
                        d.write(off, data, &ctx.memory);
                        return ExitAction::Continue;
                    }
                }
                // = OVMF variable-store CFI pflash (trapped VARS region) ==================
                // Emulate the flash command state machine (not a plain RAM store) so OVMF's
                // QemuFlashDetected() sees writable flash and SetVariable persists BootOrder.
                #[cfg(feature = "dev-pflash")]
                if let Some(pf) = self.pflash.as_mut() {
                    if pf.owns(addr) {
                        pf.write(addr, data);
                        return ExitAction::Continue;
                    }
                }
                // = PCI ECAM window write =============================================
                const ECAM_Q35: u64 = 0xB000_0000;
                let ecam_off = if addr >= ctx.ecam_base && addr < ctx.ecam_base + PCI_ECAM_SIZE {
                    Some(addr - ctx.ecam_base)
                } else if addr >= ECAM_Q35 && addr < ECAM_Q35 + PCI_ECAM_SIZE {
                    Some(addr - ECAM_Q35)
                } else {
                    None
                };
                if let Some(o) = ecam_off {
                    if let Some(br) = self.pci.as_mut() {
                        let bus = ((o >> 20) & 0xff) as u8;
                        let dev = ((o >> 15) & 0x1f) as u8;
                        let func = ((o >> 12) & 0x7) as u8;
                        // Keep the exact byte offset (see the read path); masking to 0xFC broke
                        // 3-byte ClassCode accesses (NvmExpressDxe Supported()).
                        let reg = (o & 0xfff) as u8;
                        let mut v = [0u8; 4];
                        for (i, b) in data.iter().take(4).enumerate() {
                            v[i] = *b;
                        }
                        if tracing::enabled!(tracing::Level::DEBUG) {
                            tracing::info!(
                                d = dev,
                                off = format!("{:#x}", reg),
                                val = format!("{:#x}", u32::from_le_bytes(v)),
                                "ECAM WR"
                            );
                        }
                        br.write_config(bus, dev, func, reg, data.len(), u32::from_le_bytes(v));
                    }
                    // A BAR base may just have been assigned: register any vhost-user kick fds
                    // that are now reachable at their notify register.
                    self.register_vhost_ioevents(ctx);
                    return ExitAction::Continue;
                }
                // = PCI MMIO BAR access (device registers) =============================
                let mmio_hit = self.pci.as_ref().and_then(|br| br.find_mmio(addr));
                if let Some((si, bar, off)) = mmio_hit {
                    if let Some(pb) = self.pci.as_mut() {
                        let view = Self::pci_slot_dma_view(pb, si, &ctx.memory);
                        pb.slots[si].dev_obj.mmio_write_dma(bar, off, data, &view);
                    }
                    if tracing::enabled!(tracing::Level::DEBUG) {
                        let did = self.pci.as_ref().and_then(|br| br.slots.get(si)).map(|s| s.dev_obj.device_id()).unwrap_or(0);
                        tracing::info!(slot = si, devid = format!("{:#x}", did), bar, off = format!("{:#x}", off), val = format!("{:#x}", u32::from_le_bytes([data[0], *data.get(1).unwrap_or(&0), *data.get(2).unwrap_or(&0), *data.get(3).unwrap_or(&0)])), "BAR WR");
                    }
                    // A BAR write can complete a device command and raise an MSI (e.g. NVMe
                    // doorbell -> command done). Inject it now.
                    self.drain_pci_msi(ctx);
                    return ExitAction::Continue;
                }
                // = AppleSMC 2nd-gen MMIO window (0xFEF00000..0xFEF0FFFF): macOS AppleSMC ====
                #[cfg(feature = "dev-applesmc")]
                if let Some(smc) = self.applesmc.as_mut() {
                    if applesmc::AppleSmc::owns_mmio(addr) {
                        smc.mmio_write((addr - applesmc::MMIO_BASE) as u16, data);
                        return ExitAction::Continue;
                    }
                }
                // = Fixed-MMIO devices (GED / HPET / IOAPIC0 / IOAPIC2 / TPM): route by address ====
                match crate::mmio_map::route(addr, self.hpet_enabled, ctx.split_irqchip) {
                    Some(crate::mmio_map::MmioDev::Ged) => {
                        self.ged.dev_write(addr, data);
                        if self.ged.power_off {
                            tracing::info!("guest requested poweroff via ACPI GED");
                            return ExitAction::Stop;
                        }
                        if self.ged.reset {
                            tracing::info!("guest requested reset via ACPI GED (unsupported)");
                            self.ged.reset = false;
                        }
                        return ExitAction::Continue;
                    }
                    Some(crate::mmio_map::MmioDev::Hpet) => {
                        self.hpet.dev_write(addr, data);
                        return ExitAction::Continue;
                    }
                    Some(crate::mmio_map::MmioDev::IoApic2) => {
                        self.ioapic2.dev_write(addr, data);
                        return ExitAction::Continue;
                    }
                    Some(crate::mmio_map::MmioDev::IoApic0) => {
                        self.ioapic0.dev_write(addr, data);
                        if tracing::enabled!(tracing::Level::DEBUG) {
                            let v = data
                                .iter()
                                .take(4)
                                .enumerate()
                                .fold(0u32, |a, (i, b)| a | ((*b as u32) << (8 * i)));
                            tracing::info!(
                                addr = format!("{:#x}", addr),
                                val = format!("{:#x}", v),
                                sel = self.ioapic0.sel(),
                                "IOAPIC0 WR"
                            );
                        }
                        return ExitAction::Continue;
                    }
                    Some(crate::mmio_map::MmioDev::Tpm) => {
                        #[cfg(all(feature = "dev-tpm", unix))]
                        if let Some(t) = self.tpm.as_mut() {
                            t.dev_write(addr, data);
                        }
                        #[cfg(not(all(feature = "dev-tpm", unix)))]
                        let _ = (addr, data);
                        return ExitAction::Continue;
                    }
                    None => {}
                }
                if let Some((off, d)) = crate::virtio_dev::resolve(&mut self.virtio, addr) {
                    d.write(off, data, &ctx.memory);
                }
            }
            HvExit::Shutdown => {
                // Report the last sampled vCPU state at the triple fault. The sampler in
                // machine_run's before_run hook refreshes SAMPLE_RIP/SAMPLE_CR3 every iteration, so
                // this is the closest state to the fault that is reachable from here (the device
                // dispatch has no vCPU handle, and KVM has already reset RIP by the time this
                // exit is delivered).
                let rip = ctx.ctl.sample_rip.load(std::sync::atomic::Ordering::Relaxed);
                let cr3 = ctx.ctl.sample_cr3.load(std::sync::atomic::Ordering::Relaxed);
                tracing::warn!(last_sample_rip = format!("{:#x}", rip), last_sample_cr3 = format!("{:#x}", cr3), "guest shutdown (triple fault)");
                return ExitAction::Stop;
            }
            HvExit::Hlt => {
                // KVM normally blocks a HLT-ed vCPU in-kernel (kvm_vcpu_block) and wakes it on the next
                // interrupt; a userspace HLT exit is the rare case where it returned instead. Cloud
                // Hypervisor treats this as "KVM should handle it" and does NOT stop the guest. We must
                // NOT stop either: re-enter KVM_RUN so the interrupt (timer/IPI) that is due can be
                // delivered and the guest resumes. Stopping here froze any guest that HLT-ed at "clk:".
                tracing::debug!("guest HLT exit; re-entering KVM_RUN");
            }
            HvExit::Yield => {
                // Halted / interrupt-window / spurious wake: nothing to do, re-enter.
                tracing::debug!("neutral yield exit");
            }
            // MSR accesses and backend-internal errors are handled by the backend-specific run loop,
            // not the device model, so they never reach here in the KVM path; treat defensively.
            HvExit::MsrWrite { .. } | HvExit::MsrRead { .. }
            | HvExit::InternalError(_) | HvExit::Other(_) => {
                tracing::debug!("neutral non-I/O exit; nothing for devices to do");
            }
        }
        ExitAction::Continue
    }
}
