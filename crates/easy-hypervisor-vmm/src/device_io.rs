//! The `Devices::handle_exit` MMIO/PIO dispatcher, split out of lib.rs.

#![allow(unused_imports)]
use crate::*;

// Cached once at first use: std::env::var_os takes the process env lock and walks the environment,
// which is far too heavy to call on the PIO hot path (the UART is probed on every serial character —
// tens of thousands of times per boot). Read once into a static.
fn env_flag(name: &str) -> bool {
    static NO_UART: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    static CMOS_TRACE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    static CMOS_WRITE_TRACE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    match name {
        "EASY_HYPERVISOR_NO_UART" => *NO_UART.get_or_init(|| std::env::var_os(name).is_some()),
        "EASY_HYPERVISOR_CMOSTR" => *CMOS_TRACE.get_or_init(|| std::env::var_os(name).is_some()),
        "EASY_HYPERVISOR_CMOSW" => *CMOS_WRITE_TRACE.get_or_init(|| std::env::var_os(name).is_some()),
        _ => std::env::var_os(name).is_some(),
    }
}

impl Devices {
    /// Service one vCPU exit against the devices. Called with `&mut self` (the shared machine) from
    /// the vCPU thread that took the exit — the Firecracker/Cloud Hypervisor model: every vCPU thread
    /// services its OWN MMIO/PIO exits against the same devices, no forwarding to another thread.
    pub(crate) fn handle_exit(&mut self, ex: VcpuExit, ctx: &DevCtx) -> ExitAction {
        match ex {
            VcpuExit::IoOut(addr, data) => {
                // = Bochs VBE dispi ports (0x1CE index / 0x1CF data), for the VGA console =========
                if addr == crate::vga::VGA_DISPI_INDEX || addr == crate::vga::VGA_DISPI_DATA {
                    let is_index = addr == crate::vga::VGA_DISPI_INDEX;
                    let val = data.iter().rev().fold(0u16, |a, &b| (a << 8) | b as u16);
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
                // = Port 0x92 (A20 / fast reset): accept silently ======================
                if addr == 0x92 {
                    return ExitAction::Continue;
                }
                // = ISA DMA controller (8237) ==========================================
                if dma::Dma8237::owns(addr) {
                    for &b in data {
                        self.dma.write(addr, b);
                    }
                    return ExitAction::Continue;
                }
                // = CMOS/RTC index (0x70) / data (0x71) =================================
                if addr == 0x70 {
                    if let Some(&b) = data.first() {
                        if env_flag("EASY_HYPERVISOR_CMOSTR") { eprintln!("CMOSIDX b={:#x}", b); }
                        self.cmos.write_index(b);
                    }
                    return ExitAction::Continue;
                }
                if addr == 0x71 {
                    if let Some(&b) = data.first() {
                        if env_flag("EASY_HYPERVISOR_CMOSW") { eprintln!("CMOSWR rawidx={:#x} idx={:#x} v={:#x}", self.cmos.peek_raw_index(), self.cmos.peek_index(), b); }
                        self.cmos.write_data(b);
                    }
                    return ExitAction::Continue;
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
                    if addr == pci::CONFIG_ADDRESS && data.len() == 4 {
                        br.addr_latch = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
                        if tracing::enabled!(tracing::Level::DEBUG) {
                            tracing::info!(addr = format!("{:#x}", br.addr_latch), "CF8 WR");
                        }
                        return ExitAction::Continue;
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
                // = i8254 PIT + i8259 PIC (userspace, split-irqchip) ====================
                if pit_pic::PitPic::owns(addr) {
                    self.pit_pic.write(addr, data.first().copied().unwrap_or(0));
                    return ExitAction::Continue;
                }
                // Route COM1 (0x3F8..0x3FF) through the vm-superio 16550A model. A THR write (offset
                // 0, not DLAB) is forwarded by the crate to the shared serial-log sink; every other
                // register (IER/FCR/LCR/MCR/SCR/DLL/DLM) is latched so a driver that reads it back
                // sees a consistent chip.
                if let Some(off) = if env_flag("EASY_HYPERVISOR_NO_UART") { None } else { uart8250::port_offset(addr) } {
                    if tracing::enabled!(tracing::Level::DEBUG) {
                        // Polled 16550A: THR (offset 0) -> serial file; all else ignored. Forces a
                        // driver that would use IRQs onto pure polling (IER always reads 0).
                        if off == 0 {
                            if let Some(arc) = self.serial.as_ref() {
                                if let Ok(mut f) = arc.lock() {
                                    use std::io::Write;
                                    let _ = f.write_all(&data);
                                    let _ = f.flush();
                                }
                            }
                        }
                    } else {
                        for &b in data {
                            self.uart
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .write(off, b);
                        }
                    }
                } else if addr == i8042::STATUS {
                    self.i8042.write_status(data.first().copied().unwrap_or(0));
                } else if addr == i8042::DATA {
                    self.i8042.write_data(data.first().copied().unwrap_or(0));
                } else {
                    // Unmodeled port write. These are absorbed (in-kernel PIT/PIC swallow the
                    // legacy ones); we only warn, throttled, so a silent model gap is visible.
                    warn_unmodeled_io("out", addr);
                }
            }
            VcpuExit::IoIn(addr, data) => {
                // Bochs VBE dispi read (index 0x1CE / data 0x1CF).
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
                // = ACPI fixed-hardware PM block reads (PM1a_EVT 0x600, PM1a_CNT 0x604) ==
                if acpi_pm::AcpiPm::owns(addr) {
                    // PM timer overflow flag: the timer is 24-bit; bit 23 was set on the last tick.
                    let overflow = pm_timer_ticks() & (1 << 23) != 0;
                    for (i, b) in data.iter_mut().enumerate() {
                        *b = self.acpi_pm.read(addr + i as u16, overflow);
                    }
                    return ExitAction::Continue;
                }
                // = ACPI PM timer (0x608): free-running 3.579545 MHz counter =============
                if addr == 0x608 {
                    let ticks = pm_timer_ticks();
                    let bytes = ticks.to_le_bytes();
                    for (i, b) in data.iter_mut().enumerate() {
                        *b = bytes.get(i).copied().unwrap_or(0);
                    }
                    return ExitAction::Continue;
                }
                // = ISA DMA controller (8237) read =====================================
                if dma::Dma8237::owns(addr) {
                    // Port 0x0 (DMA chan0 address) is used by OVMF's early delay loop: it reads the
                    // port twice and needs the two reads to differ. Return a free-running counter
                    // byte for 0x0 so a two-read diff advances; other DMA ports use the device.
                    if addr == 0x0 {
                        // OVMF's early delay loop reads port 0x0 twice and needs the two reads to
                        // differ. Always return a free-running counter byte (previously this was
                        // mistakenly gated behind DEBUG logging, so at INFO level the delay loop did
                        // not advance and OVMF behaved differently/broke).
                        static CTR: std::sync::atomic::AtomicU8 =
                            std::sync::atomic::AtomicU8::new(0);
                        let v = CTR.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        for b in data.iter_mut() {
                            *b = v;
                        }
                        return ExitAction::Continue;
                    }
                    let v = self.dma.read(addr);
                    for b in data.iter_mut() {
                        *b = v;
                    }
                    return ExitAction::Continue;
                }
                // = CMOS/RTC data read (0x71) ==========================================
                if addr == 0x71 {
                    let v = self.cmos.read_data();
                    if env_flag("EASY_HYPERVISOR_CMOSTR") { eprintln!("CMOSRD v={:#x}", v); }
                    for b in data.iter_mut() {
                        *b = v;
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
                // warn (throttled) so a model gap is observable instead of a silent stall.
                // i8254 PIT + i8259 PIC reads (userspace, split-irqchip): service via the model.
                if pit_pic::PitPic::owns(addr) {
                    let v = self.pit_pic.read(addr);
                    for b in data.iter_mut() {
                        *b = v;
                    }
                    return ExitAction::Continue;
                }
                if let Some(off) = if env_flag("EASY_HYPERVISOR_NO_UART") { None } else { uart8250::port_offset(addr) } {
                    if tracing::enabled!(tracing::Level::DEBUG) {
                        // Polled: LSR(5)=THRE|TEMT (+DR if rx pending); IER(1)=0; RBR(0)=rx byte;
                        // IIR(2)=no-int; else 0.
                        let rxbyte = self
                            .serial_rx
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .pop_front();
                        let v = match off {
                            0 => rxbyte.unwrap_or(0),
                            1 => 0,
                            2 => 0x01,
                            5 => {
                                if rxbyte.is_some() {
                                    0x61
                                } else {
                                    0x60
                                }
                            }
                            _ => 0,
                        };
                        for b in data.iter_mut() {
                            *b = v;
                        }
                        return ExitAction::Continue;
                    }
                    // Move any pending typed input from the serial_rx queue into the UART's RX FIFO
                    // (the crate owns the FIFO, LSR.DR and RBR pop semantics), then read the bank.
                    let incoming: Vec<u8> = {
                        let mut q = self.serial_rx.lock().unwrap_or_else(|e| e.into_inner());
                        if q.is_empty() {
                            Vec::new()
                        } else {
                            q.drain(..).collect()
                        }
                    };
                    let mut u = self.uart.lock().unwrap_or_else(|e| e.into_inner());
                    if !incoming.is_empty() {
                        u.enqueue_input(&incoming);
                    }
                    let mut v = u.read(off);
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
                        u.irq.store(false, std::sync::atomic::Ordering::SeqCst);
                    }
                    for b in data.iter_mut() {
                        *b = v;
                    }
                } else if addr == i8042::STATUS {
                    // i8042 status: OBF (bit0) reflects whether a response byte is queued; IBF (bit1)
                    // is always clear. See crate::i8042 for why a constant byte cannot satisfy both
                    // the kernel DELAY poll and the atkbdc/atkbd command protocol.
                    let v = self.i8042.read_status();
                    for b in data.iter_mut() {
                        *b = v;
                    }
                } else if addr == i8042::DATA {
                    let v = self.i8042.read_data();
                    for b in data.iter_mut() {
                        *b = v;
                    }
                } else {
                    warn_unmodeled_io("in", addr);
                    for b in data.iter_mut() {
                        *b = 0xff;
                    }
                }
            }
            VcpuExit::MmioRead(addr, data) => {
                // = PCI ECAM window (MCFG): addr encodes bus/dev/fn/reg ==================
                if addr >= ctx.ecam_base && addr < ctx.ecam_base + PCI_ECAM_SIZE {
                    if let Some(br) = self.pci.as_mut() {
                        let o = addr - ctx.ecam_base;
                        let bus = ((o >> 20) & 0xff) as u8;
                        let dev = ((o >> 15) & 0x1f) as u8;
                        let func = ((o >> 12) & 0x7) as u8;
                        // The config-space byte offset is the low 12 bits. Do NOT mask to 0xFC:
                        // firmware reads the 3-byte ClassCode at offset 0x09 (NvmExpressDxe's
                        // Supported()), and a 3-byte read at 0x09 must return pi/sub/cls. Masking
                        // to 0xFC turned 0x09 into 0x08 and returned rev/pi/sub, making the NVMe
                        // class code wrong -> the driver returned UNSUPPORTED and never bound.
                        let reg = (o & 0xfff) as u8;
                        let v = br.read_config(bus, dev, func, reg, data.len());
                        if tracing::enabled!(tracing::Level::DEBUG) {
                            tracing::info!(
                                b = bus,
                                d = dev,
                                f = func,
                                off = format!("{:#x}", reg),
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
                // = ACPI GED (microvm) MMIO: EVT selector + sleep/reset regs ==========
                if ged::Ged::owns(addr) {
                    self.ged.read(addr, &mut data[..]);
                    return ExitAction::Continue;
                }
                // = ACPI HPET (pc machine) at 0xfed00000 ===============================
                // MUST precede the ioapic2 check: both live at 0xfed00000, but HPET is only enabled on
                // the pc machine while ioapic2 only exists for the microvm, so the flags are exclusive.
                if self.hpet_enabled && hpet::Hpet::owns(addr) {
                    self.hpet.read(addr - hpet::HPET_BASE, &mut data[..]);
                    return ExitAction::Continue;
                }
                // = IOAPIC2 (microvm) userspace model at 0xfed00000 ======================
                if ioapic::IoApic2::owns(addr) {
                    self.ioapic2.read(addr, &mut data[..]);
                    return ExitAction::Continue;
                }
                // = IOAPIC0 (split-irqchip) userspace model at 0xfec00000 ================
                // KVM's split irqchip has no in-kernel IOAPIC0, so the guest's IOAPIC0 MMIO would
                // otherwise read all-ones and be skipped (no route for GSI 0-23, incl. the PIT
                // timer on GSI2). Service the RTE/IOREGSEL window here like qemu does.
                if ctx.split_irqchip && self.ioapic0.owns_addr(addr) {
                    self.ioapic0.read(addr, &mut data[..]);
                    return ExitAction::Continue;
                }
                // = TPM 2.0 TIS MMIO (0xFED40000) ==================================
                let tpm_off = addr.wrapping_sub(TPM_TIS_ADDR);
                if tpm_off < TPM_TIS_LEN && self.tpm.is_some() {
                    if let Some(t) = self.tpm.as_mut() {
                        t.read(tpm_off, data);
                    }
                    return ExitAction::Continue;
                }
                let gpu_off = addr.wrapping_sub(VIRTIO_GPU_ADDR);
                let net_off = addr.wrapping_sub(VIRTIO_NET_ADDR);
                let blk_off = addr.wrapping_sub(VIRTIO_MMIO_ADDR);
                let kbd_off = addr.wrapping_sub(VIRTIO_INPUT_KBD_ADDR);
                let tab_off = addr.wrapping_sub(VIRTIO_INPUT_TAB_ADDR);
                let balloon_off = addr.wrapping_sub(VIRTIO_BALLOON_ADDR);
                let hot_off = addr.wrapping_sub(VIRTIO_HOTPLUG_ADDR);
                if gpu_off < VIRTIO_MMIO_LEN && self.gpu.is_some() {
                    if let Some(g) = self.gpu.as_ref() {
                        g.read(gpu_off, data);
                    }
                } else if kbd_off < VIRTIO_MMIO_LEN && self.input_kbd.is_some() {
                    if let Some(k) = self.input_kbd.as_ref() {
                        k.read(kbd_off, data);
                    }
                } else if tab_off < VIRTIO_MMIO_LEN && self.input_tab.is_some() {
                    if let Some(t) = self.input_tab.as_ref() {
                        t.read(tab_off, data);
                    }
                } else if balloon_off < VIRTIO_MMIO_LEN && self.balloon.is_some() {
                    if let Some(b) = self.balloon.as_ref() {
                        b.read(balloon_off, data);
                    }
                } else if hot_off < VIRTIO_MMIO_LEN && self.hot_blk.is_some() {
                    if let Some(b) = self.hot_blk.as_ref() {
                        b.read(hot_off, data);
                    }
                } else if net_off < VIRTIO_MMIO_LEN && self.net.is_some() {
                    if let Some(n) = self.net.as_ref() {
                        n.read(net_off, data);
                    }
                    if tracing::enabled!(tracing::Level::DEBUG) {
                        tracing::info!(
                            off = format!("{:#x}", net_off),
                            val = format!(
                                "{:#x}",
                                data.iter().rev().fold(0u32, |a, &b| (a << 8) | b as u32)
                            ),
                            "NET RD"
                        );
                    }
                } else if blk_off < VIRTIO_MMIO_LEN {
                    if let Some(blk) = self.blk.as_ref() {
                        blk.read(blk_off, data);
                    } else {
                        for b in data.iter_mut() {
                            *b = 0;
                        }
                    }
                } else {
                    for b in data.iter_mut() {
                        *b = 0xff;
                    }
                }
            }
            VcpuExit::MmioWrite(addr, data) => {
                // = PCI ECAM window write =============================================
                if addr >= ctx.ecam_base && addr < ctx.ecam_base + PCI_ECAM_SIZE {
                    if let Some(br) = self.pci.as_mut() {
                        let o = addr - ctx.ecam_base;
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
                    return ExitAction::Continue;
                }
                // = PCI MMIO BAR access (device registers) =============================
                let mmio_hit = self.pci.as_ref().and_then(|br| br.find_mmio(addr));
                if let Some((si, bar, off)) = mmio_hit {
                    if let Some(pb) = self.pci.as_mut() {
                        pb.slots[si].dev_obj.mmio_write(bar, off, data, &ctx.memory);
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
                // = ACPI GED (microvm) MMIO: EVT selector + sleep/reset regs ==========
                if ged::Ged::owns(addr) {
                    self.ged.write(addr, data);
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
                // = ACPI HPET (pc machine) at 0xfed00000 ===============================
                if self.hpet_enabled && hpet::Hpet::owns(addr) {
                    self.hpet.write(addr - hpet::HPET_BASE, data);
                    return ExitAction::Continue;
                }
                // = IOAPIC2 (microvm) userspace model at 0xfed00000 ======================
                if ioapic::IoApic2::owns(addr) {
                    self.ioapic2.write(addr, data);
                    return ExitAction::Continue;
                }
                // = IOAPIC0 (split-irqchip) userspace model at 0xfec00000 ================
                if ctx.split_irqchip && self.ioapic0.owns_addr(addr) {                    self.ioapic0.write(addr, data);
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
                // = TPM 2.0 TIS MMIO (0xFED40000) ==================================
                let tpm_off = addr.wrapping_sub(TPM_TIS_ADDR);
                if tpm_off < TPM_TIS_LEN && self.tpm.is_some() {
                    if let Some(t) = self.tpm.as_mut() {
                        t.write(tpm_off, data);
                    }
                    return ExitAction::Continue;
                }
                let gpu_off = addr.wrapping_sub(VIRTIO_GPU_ADDR);
                let net_off = addr.wrapping_sub(VIRTIO_NET_ADDR);
                let blk_off = addr.wrapping_sub(VIRTIO_MMIO_ADDR);
                let kbd_off = addr.wrapping_sub(VIRTIO_INPUT_KBD_ADDR);
                let tab_off = addr.wrapping_sub(VIRTIO_INPUT_TAB_ADDR);
                let balloon_off = addr.wrapping_sub(VIRTIO_BALLOON_ADDR);
                let hot_off = addr.wrapping_sub(VIRTIO_HOTPLUG_ADDR);
                if gpu_off < VIRTIO_MMIO_LEN && self.gpu.is_some() {
                    if tracing::enabled!(tracing::Level::DEBUG) {
                        let v = if data.len() >= 4 {
                            u32::from_le_bytes([data[0], data[1], data[2], data[3]])
                        } else {
                            data[0] as u32
                        };
                        tracing::info!(
                            off = format!("{:#x}", gpu_off),
                            val = format!("{:#x}", v),
                            "GPU WR"
                        );
                    }
                    if let Some(g) = self.gpu.as_mut() {
                        g.write(gpu_off, data, &ctx.memory);
                    }
                } else if kbd_off < VIRTIO_MMIO_LEN && self.input_kbd.is_some() {
                    if let Some(k) = self.input_kbd.as_mut() {
                        k.write(kbd_off, data, &ctx.memory);
                    }
                } else if tab_off < VIRTIO_MMIO_LEN && self.input_tab.is_some() {
                    if let Some(t) = self.input_tab.as_mut() {
                        t.write(tab_off, data, &ctx.memory);
                    }
                } else if balloon_off < VIRTIO_MMIO_LEN && self.balloon.is_some() {
                    if let Some(b) = self.balloon.as_mut() {
                        b.write(balloon_off, data, &ctx.memory);
                    }
                } else if hot_off < VIRTIO_MMIO_LEN && self.hot_blk.is_some() {
                    if let Some(b) = self.hot_blk.as_mut() {
                        b.write(hot_off, data, &ctx.memory);
                    }
                } else if net_off < VIRTIO_MMIO_LEN && self.net.is_some() {
                    if let Some(n) = self.net.as_mut() {
                        n.write(net_off, data, &ctx.memory);
                    }
                } else if blk_off < VIRTIO_MMIO_LEN {
                    if let Some(b) = self.blk.as_mut() {
                        b.write(blk_off, data, &ctx.memory);
                    }
                }
            }
            VcpuExit::Shutdown => {
                tracing::warn!("guest shutdown (triple fault)");
                return ExitAction::Stop;
            }
            VcpuExit::Hlt => {
                // KVM normally blocks a HLT-ed vCPU in-kernel (kvm_vcpu_block) and wakes it on the next
                // interrupt; a userspace HLT exit is the rare case where it returned instead. Cloud
                // Hypervisor treats this as "KVM should handle it" and does NOT stop the guest. We must
                // NOT stop either: re-enter KVM_RUN so the interrupt (timer/IPI) that is due can be
                // delivered and the guest resumes. Stopping here froze any guest that HLT-ed at "clk:".
                tracing::debug!("guest HLT exit; re-entering KVM_RUN");
            }
            VcpuExit::Debug(_) => {
                // No guest-debug (single-step/HW breakpoints) is armed in normal operation, so
                // this exit should not occur; if it does, just continue.
            }
            VcpuExit::IrqWindowOpen => {
                tracing::debug!("irq window open");
            }
            VcpuExit::Intr => {
                tracing::debug!("guest interrupt window");
            }
            other => {
                let _ = &other;
            }
        }
        ExitAction::Continue
    }
}
