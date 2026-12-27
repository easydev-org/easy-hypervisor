//! A minimal MC146818-compatible CMOS/RTC at I/O 0x70 (index) / 0x71 (data).
//!
//! WHY IT MATTERS FOR UEFI: OVMF reads the conventional-memory and extended-memory sizes from CMOS
//! (registers 0x17/0x18, 0x30/0x31, 0x34/0x35, 0x5b/0x5c) exactly as SeaBIOS does - qemu programs
//! those in pc.c. If CMOS reads garbage (an unmodeled 0xFF), the firmware believes RAM is enormous and
//! builds page tables above 4 GiB, then triple-faults. MEASURED: OVMF died at rip=0x8361c5 touching
//! 0x100fef000 (>4GiB) with no CMOS modelled. This provides the memory-size registers with qemu's
//! formulas, plus a ticking-free RTC (time fields are static 0; only the memory size is load-bearing
//! for boot).
//!
//! Register file is 128 bytes. 0x70 write selects the index (bit7 = NMI disable, masked off); 0x71
//! reads/writes the selected byte.

pub struct Cmos {
    regs: [u8; 128],
    index: u8,
    raw_index: u8,
    /// When register B bit7 (SET) is set by the guest, the RTC freezes its time registers (a real
    /// MC146818 stops updating in SET mode). MEASURED (Windows HAL): the HAL sets B.SET, reads the
    /// whole time block, then clears SET; if time keeps advancing DURING the SET window the two reads
    /// of a straddling second disagree and the HAL's consistency retry loop never terminates (the
    /// observed port-0x71 spin). We snapshot the wall clock at the 0->1 SET transition and serve it
    /// until SET clears.
    frozen_secs: Option<u64>,
    /// Nanoseconds accumulated toward the next periodic (register A rate) interrupt. The MC146818
    /// raises PF (register C bit6) at that rate whenever register B bit6 (PIE) is set, and drives
    /// IRQ8 through the slave PIC.
    periodic_acc_ns: u64,
    /// Latched register C interrupt flags. A real chip holds these until register C is read, and
    /// reading C clears them - that is the whole point of the register for a driver.
    irq_flags: u8,
    /// Guest-programmable RTC offset (seconds). qemu's MC146818 lets the guest set the time by
    /// writing the time registers; we keep the host clock as the base and add this signed offset
    /// (updated whenever the guest writes the time block, as qemu does in rtc_set_time).
    rtc_offset_secs: i64,
}

impl Cmos {
    /// Build the CMOS with qemu's memory-size registers filled from the RAM sizes below/above 4 GiB.
    /// `below_4g` is the RAM below 4 GiB (qemu's `below_4g_mem_size`), `above_4g` the RAM above 4 GiB
    /// (`above_4g_mem_size`, placed at 4 GiB). qemu's `pc_cmos_init` writes both: regs 0x34/0x35 for
    /// memory between 16 MiB and 4 GiB, and regs 0x5b/0x5c/0x5d for memory above 4 GiB. Modern OVMF
    /// reads the above-4GiB register to learn the high memory window; leaving it 0 (as a flat layout
    /// did) makes OVMF mis-size RAM and place its IDT into the PCI hole, which then faults.
    pub fn new(below_4g: u64, above_4g: u64) -> Self {
        let mut regs = [0u8; 128];
        // Status registers: a valid RTC/CMOS state so OVMF does not think it is broken.
        regs[0x0A] = 0x26; // UIP=0, DV=010, RS=0110
        regs[0x0B] = 0x02; // 24h, BCD off? use binary (bit2=0 -> BCD); keep 0x02
        regs[0x0D] = 0x80; // valid RAM and time
        regs[0x0F] = 0x00; // shutdown status
        regs[0x10] = 0x00; // floppy type
        regs[0x32] = 0x00; // century placeholder (BCD)
                           // Memory sizes (qemu hw/i386/pc.c), in the units each register expects:
                           //   0x17/0x18: extended memory (next 64 MiB) in KiB, clamped 0xffff
                           //   0x30/0x31: same value (duplicate)
                           //   0x34/0x35: memory 16MiB..4GiB in 64 KiB units
                           //   0x5b/0x5c/0x5d: memory above 4 GiB in 64 KiB units (from `above_4g`)
        let kib64 = if below_4g > 1 * 1024 * 1024 {
            ((below_4g - 1 * 1024 * 1024) / 1024).min(0xffff)
        } else {
            0
        };
        regs[0x17] = (kib64 & 0xff) as u8;
        regs[0x18] = ((kib64 >> 8) & 0xff) as u8;
        regs[0x30] = (kib64 & 0xff) as u8;
        regs[0x31] = ((kib64 >> 8) & 0xff) as u8;
        let m16_4g = if below_4g > 16 * 1024 * 1024 {
            ((below_4g - 16 * 1024 * 1024) / (64 * 1024)).min(0xffff)
        } else {
            0
        };
        regs[0x34] = (m16_4g & 0xff) as u8;
        regs[0x35] = ((m16_4g >> 8) & 0xff) as u8;
        // Memory above 4 GiB, in 64 KiB units (qemu pc_cmos_init regs 0x5b/0x5c/0x5d).
        let above64k = (above_4g / (64 * 1024)).min(0xff_ffff) as u32;
        regs[0x5b] = (above64k & 0xff) as u8;
        regs[0x5c] = ((above64k >> 8) & 0xff) as u8;
        regs[0x5d] = ((above64k >> 16) & 0xff) as u8;
        // Base memory in KiB at 0x15/0x16 (640).
        regs[0x15] = 0x80;
        regs[0x16] = 0x02; // 0x0280 = 640 KiB
        Cmos {
            regs,
            index: 0,
            raw_index: 0,
            frozen_secs: None,
            periodic_acc_ns: 0,
            irq_flags: 0,
            rtc_offset_secs: 0,
        }
    }

    /// Write the index port 0x70. Bit 7 is the NMI-disable flag; the low 7 bits select the register.
    pub fn write_index(&mut self, v: u8) {
        self.raw_index = v;
        self.index = v & 0x7F;
    }

    /// Current selected register index (for diagnostics).
    pub fn peek_index(&self) -> u8 {
        self.index
    }

    /// Raw value last written to port 0x70 (incl. the bit-7 NMI-disable flag).
    pub fn peek_raw_index(&self) -> u8 {
        self.raw_index
    }

    /// Read the selected data register.
    /// The value this register would return, without side effects. Used only by the EHYP_TRACE_CMOS
    /// logging path, so the trace cannot change what the guest observes (reading register C twice
    /// would shift the sequence a polling driver sees).
    fn peek(&self, i: u8) -> u8 {
        match i {
            0x00 => bcd(self.rtc_now().5 as u32),
            0x02 => bcd(self.rtc_now().4 as u32),
            0x04 => bcd(self.rtc_now().3 as u32),
            0x06 => self.rtc_now().6,
            0x07 => bcd(self.rtc_now().2 as u32),
            0x08 => bcd(self.rtc_now().1 as u32),
            0x09 => bcd((self.rtc_now().0 % 100) as u32),
            0x32 => bcd((self.rtc_now().0 / 100) as u32),
            0x0A => {
                let uip = if Self::uip_active() { 0x80 } else { 0x00 };
                uip | (self.regs[0x0A] & 0x7F)
            }
            0x0C => self.irq_flags,
            0x0D => 0x80,
            _ => self.regs[i as usize],
        }
    }

    /// Is the periodic interrupt enabled (register B bit6, PIE)?
    pub fn periodic_enabled(&self) -> bool {
        self.regs[0x0B] & 0x40 != 0
    }

    /// Periodic rate from register A bits RS3..RS0: `32768 >> (RS-1)` Hz; RS=0 means "off". The reset
    /// default RS=0110 is 1024 Hz; ReactOS's HAL writes register A = 0x2D (RS=1101), i.e.
    /// 32768 >> 12 = 8 Hz = one interrupt every 125 ms - the same number its stall calibration
    /// divides by (`mov ecx,125000 ; RTC fires every 125 ms` in hal/halx86/generic/systimer.S).
    fn periodic_hz(&self) -> u32 {
        let rs = self.regs[0x0A] & 0x0F;
        if rs == 0 {
            return 0;
        }
        let shift = (rs as u32).saturating_sub(1).min(15);
        32768u32 >> shift
    }

    /// Advance the simulated periodic-interrupt phase by `ns` and latch PF.
    ///
    /// WHY THIS EXISTS: `HalpCalibrateStallExecution` (hal/halx86/generic/systimer.S) programs
    /// register B = 0x42 (PIE), register A = 0x2D, unmasks IRQ8 on the slave PIC, and then sits in a
    /// bare register loop with interrupts enabled waiting for the RTC periodic interrupt; the second
    /// one is where it computes the stall scale factor. MEASURED against qemu on the same release
    /// ISO: qemu delivers it (register C reads back 0x40) and the HAL finishes in ~125 ms.
    /// easy-hypervisor never raised IRQ8 and never latched PF, so register C read 0x00 forever, the
    /// loop never exited, and the guest burned ~98% CPU re-reading the whole RTC block (MEASURED
    /// ~7400 register-0x71 reads/s versus qemu's ~44/s).
    ///
    /// Returns true when a new periodic tick elapsed while PIE was set (caller should deliver IRQ8).
    pub fn advance_periodic(&mut self, ns: u64) -> bool {
        let hz = self.periodic_hz();
        if hz == 0 {
            self.periodic_acc_ns = 0;
            return false;
        }
        let period_ns = 1_000_000_000u64 / hz as u64;
        if period_ns == 0 {
            return false;
        }
        self.periodic_acc_ns = self.periodic_acc_ns.saturating_add(ns);
        if self.periodic_acc_ns < period_ns {
            return false;
        }
        self.periodic_acc_ns %= period_ns;
        if !self.periodic_enabled() {
            return false;
        }
        self.irq_flags |= 0x40; // PF: periodic interrupt flag
        true
    }

    /// Nanoseconds until the next periodic interrupt when PIE is enabled and RS != 0, else None.
    /// Used by the host RTC timer thread (qemu's mc146818 has its own timer, independent of the PIT).
    pub fn next_periodic_ns(&self) -> Option<u64> {
        if !self.periodic_enabled() {
            return None;
        }
        let hz = self.periodic_hz();
        if hz == 0 {
            return None;
        }
        let period_ns = 1_000_000_000u64 / hz as u64;
        if period_ns == 0 {
            return None;
        }
        Some(period_ns.saturating_sub(self.periodic_acc_ns).max(1))
    }

    /// Current latched interrupt flags (diagnostics).
    pub fn interrupt_flags(&self) -> u8 {
        self.irq_flags
    }

    /// Read register C: returns the latched flags and clears them, as the MC146818 does. Without the
    /// clear, a driver that polls C for PF would see it stuck high.
    fn take_interrupt_flags(&mut self) -> u8 {
        let v = self.irq_flags;
        self.irq_flags = 0;
        v
    }

    /// Test-only: force latched flags without waiting for wall time.
    pub fn force_interrupt_flags(&mut self, v: u8) {
        self.irq_flags = v;
    }

    pub fn read_data(&mut self) -> u8 {
        let i = self.index & 0x7F;
        // EHYP_TRACE_CMOS: report the byte handed back for every register, not just which register was
        // selected. MEASURED need: ReactOS reads Status A/B/C/D back to back at 0x8092f90c..0x8092f949
        // and the exact values decide whether its RTC probe passes - logging the index alone cannot
        // answer "did Vrt read 1". (Answer for this guest: 0x0C=0x00, 0x0D=0x80, i.e. the probe
        // succeeds, which is why it is not the stall.)
        if crate::envcfg::flag("EHYP_TRACE_CMOS") {
            let v = self.peek(i);
            eprintln!("CMOS_RD reg={:#04x} val={:#04x}", i, v);
            return v;
        }
        // RTC time registers are synthesized from the host clock (BCD, per register B bit2=0), so
        // firmware's PcRtc reads see a valid, advancing time. MEASURED: with static-0 time fields and
        // a writable register D, OVMF's PcRtc wrote D=0 (clearing Vrt) and then RtcWaitToUpdate failed
        // with EFI_DEVICE_ERROR -> ASSERT [PcRtc] PcRtcEntry.c(181) -> the pc machine never reached BDS.
        match i {
            0x00 => return bcd(self.rtc_now().5 as u32), // seconds
            0x02 => return bcd(self.rtc_now().4 as u32), // minutes
            0x04 => return bcd(self.rtc_now().3 as u32), // hours (24h, register B bit1=1)
            0x06 => return self.rtc_now().6,             // day of week (1..7)
            0x07 => return bcd(self.rtc_now().2 as u32), // day of month
            0x08 => return bcd(self.rtc_now().1 as u32), // month
            0x09 => return bcd((self.rtc_now().0 % 100) as u32), // year (2-digit BCD)
            0x32 => return bcd((self.rtc_now().0 / 100) as u32), // century (2-digit BCD)
            // Register A: report a real update cycle by toggling UIP (bit 7) briefly each second, as a
            // real MC146818 does. MEASURED: Windows HAL busy-polled this register forever (34M+ reads
            // of port 0x71, 0x0A selected) with UIP hardwired to 0; a driver that waits for an update
            // cycle to begin never observed one. Keep DV=010 and RS=0110 (0x26) in bits 6:0.
            0x0A => {
                let uip = if Self::uip_active() { 0x80 } else { 0x00 };
                return uip | (self.regs[0x0A] & 0x7F);
            }
            // Register C: latched interrupt flags (IRQF/PF/AF/UF), cleared by this read.
            0x0C => return self.take_interrupt_flags(),
            // Register D: Vrt (bit7) is the "valid RAM and time" battery flag and MUST read 1; it is
            // read-only. OVMF clears D then re-reads it and requires Vrt=1.
            0x0D => return 0x80,
            _ => {}
        }
        self.regs[i as usize]
    }

    /// Current broken-down UTC time as (year, month, day, hour, minute, second, day_of_week).
    fn rtc_now(&self) -> (u32, u8, u8, u8, u8, u8, u8) {
        use std::time::{SystemTime, UNIX_EPOCH};
        // SET-mode freeze: while register B bit7 is set, return the snapshot taken when SET was set,
        // so a read-block straddling a second boundary is self-consistent (see frozen_secs).
        if let Some(f) = self.frozen_secs {
            return civil_from_unix(f);
        }
        // Optional frozen clock (EASY_HYPERVISOR_RTC_FREEZE): every register read returns the SAME instant, so a
        // driver that reads the time block twice and retries until two reads match cannot see a
        // second-boundary mismatch. Diagnostic for the Windows HAL RTC retry loop.
        let host = if crate::envcfg::flag("EASY_HYPERVISOR_RTC_FREEZE") {
            1_700_000_000i64 // fixed instant (2023-11-14)
        } else {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0)
        };
        let secs = host.saturating_add(self.rtc_offset_secs).max(0) as u64;
        civil_from_unix(secs)
    }

    /// True during a (simulated) RTC update cycle. A real MC146818 keeps UIP set ~2 ms around each
    /// one-second boundary (toggling 500 Hz state). We mark UIP for the first ~3 ms of each wall-clock
    /// second (based on sub-second nanoseconds), which is what Windows' HAL and other waiters expect
    /// to see occasionally.
    fn uip_active() -> bool {
        use std::time::{SystemTime, UNIX_EPOCH};
        // Real MC146818: UIP is set for ~2 ms ending at each 1-second update boundary, and CLEAR the
        // rest of the second. MEASURED (Windows): a fast 15ms-on/15ms-off toggle made Windows' RTC
        // "read time then verify UIP unchanged" loop retry forever (Status A 0x0A polled 21713x) --
        // the bit flipped mid-read every time. Report UIP set only for the first 2 ms of each second
        // so a read that starts when UIP=0 sees it stay 0 for the whole (~microsecond) register read.
        if crate::envcfg::flag("EASY_HYPERVISOR_NO_UIP") { return false; }
        if crate::envcfg::flag("EASY_HYPERVISOR_UIP_ALWAYS") { return true; }
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.subsec_millis() < 2)
            .unwrap_or(false)
    }

    /// Write the selected data register (memory-size regs are read-only to the guest here, but RTC
    /// time/status writes are accepted so the firmware's probes don't fault).
    pub fn write_data(&mut self, v: u8) {
        let i = (self.index & 0x7F) as usize;
        // Keep the memory-size registers authoritative even if the guest writes them.
        if matches!(
            i,
            0x17 | 0x18 | 0x30 | 0x31 | 0x34 | 0x35 | 0x5b | 0x5c | 0x15 | 0x16
        ) {
            return;
        }
        // RTC time registers: the guest sets the time by writing the block (normally with B.SET
        // held, then cleared). qemu's rtc_set_time stores the new time; we keep the host clock as
        // base and record the delta so the guest-visible time is exactly what it programmed.
        if matches!(i, 0x00 | 0x02 | 0x04 | 0x06 | 0x07 | 0x08 | 0x09 | 0x32) {
            let bcd_in = self.regs[0x0B] & 0x04 == 0;
            let val = if bcd_in { bcd_to_bin(v) } else { v };
            match i {
                0x00 => self.regs[0x00] = v,
                0x02 => self.regs[0x02] = v,
                0x04 => self.regs[0x04] = v,
                0x06 => self.regs[0x06] = v,
                0x07 => self.regs[0x07] = v,
                0x08 => self.regs[0x08] = v,
                0x09 => self.regs[0x09] = v,
                0x32 => self.regs[0x32] = v,
                _ => {}
            }
            let _ = val;
            self.recompute_rtc_offset();
            return;
        }
        // Register D bit7 (Vrt) is read-only battery status; never let a write clear it.
        if i == 0x0D {
            self.regs[0x0D] = 0x80;
            return;
        }
        // Register A/0x0A: keep DV/RS bits sane even if written.
        if i == 0x0A {
            self.regs[0x0A] = (v & 0x7F) & !0x80; // force UIP=0
            return;
        }
        // Register B/0x0B: bit7 = SET (freeze updates). Freeze the time snapshot on the 0->1 edge and
        // release it on the 1->0 edge, so a HAL that sets SET, reads the block, then clears SET sees a
        // consistent time. MEASURED (Windows HAL): not freezing here made the port-0x71 retry loop.
        if i == 0x0B {
            let was_set = self.regs[0x0B] & 0x80 != 0;
            let now_set = v & 0x80 != 0;
            if now_set && !was_set {
                use std::time::{SystemTime, UNIX_EPOCH};
                self.frozen_secs = Some(
                    SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map(|d| d.as_secs())
                        .unwrap_or(0),
                );
            } else if !now_set && was_set {
                self.frozen_secs = None;
            }
            self.regs[0x0B] = v;
            return;
        }
        self.regs[i] = v;
    }
}

/// Route the MC146818 over the generic `Bus`: port 0x70 is the index latch (reads return 0xFF, as
/// qemu's mc146818 does), port 0x71 reads/writes the selected register. `base` is expected to be 0x70.
impl crate::bus::BusDevice for Cmos {
    fn read(&mut self, base: u64, offset: u64, data: &mut [u8]) {
        let port = base + offset;
        let v = match port {
            0x70 => 0xFF, // index port is write-only; a read returns 0xFF (qemu parity)
            0x71 => self.read_data(),
            _ => return,
        };
        for b in data.iter_mut() {
            *b = v;
        }
    }

    fn write(&mut self, base: u64, offset: u64, data: &[u8]) {
        let port = base + offset;
        let Some(&b) = data.first() else { return };
        match port {
            0x70 => self.write_index(b),
            0x71 => self.write_data(b),
            _ => {}
        }
    }
}

/// Convert a 2-digit BCD byte to binary.
fn bcd_to_bin(v: u8) -> u8 {
    (v & 0x0F) + ((v >> 4) * 10)
}

impl Cmos {
    /// After a guest write to the time registers, recompute the signed offset from the host clock so
    /// rtc_now() returns the time the guest programmed (qemu rtc_set_time semantics).
    fn recompute_rtc_offset(&mut self) {
        use std::time::{SystemTime, UNIX_EPOCH};
        let bcd_in = self.regs[0x0B] & 0x04 == 0;
        let dec = |x: u8| if bcd_in { bcd_to_bin(x) } else { x };
        let sec = dec(self.regs[0x00]) as i64;
        let min = dec(self.regs[0x02]) as i64;
        let hour = dec(self.regs[0x04]) as i64;
        let day = dec(self.regs[0x07]) as i64;
        let mon = dec(self.regs[0x08]) as i64;
        let year = dec(self.regs[0x09]) as i64 + dec(self.regs[0x32]) as i64 * 100;
        let host = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let (hy, hm, hd, _, _, _, _) = civil_from_unix(host.max(0) as u64);
        let _ = hy;
        let _ = hm;
        let _ = hd;
        if !(1..=12).contains(&mon) || !(1..=31).contains(&day) || year < 1970 {
            return;
        }
        let target = civil_to_unix(year as u32, mon as u8, day as u8, hour as u8, min as u8, sec as u8);
        self.rtc_offset_secs = target - host;
    }
}

/// Days from 1970-01-01 to the given civil date (Howard Hinnant's days_from_civil).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

fn civil_to_unix(y: u32, m: u8, d: u8, hh: u8, mm: u8, ss: u8) -> i64 {
    let days = days_from_civil(y as i64, m as i64, d as i64);
    days * 86400 + hh as i64 * 3600 + mm as i64 * 60 + ss as i64
}

/// Convert a value to 2-digit BCD.
fn bcd(v: u32) -> u8 {
    let d = (v % 100) as u8;
    ((d / 10) << 4) | (d % 10)
}

/// Convert Unix seconds to (year, month, day, hour, minute, second, day_of_week[1..7]).
/// Standard civil-from-days algorithm (Howard Hinnant).
fn civil_from_unix(secs: u64) -> (u32, u8, u8, u8, u8, u8, u8) {
    let days = (secs / 86400) as i64;
    let sec_of_day = (secs % 86400) as u32;
    let hour = (sec_of_day / 3600) as u8;
    let minute = ((sec_of_day % 3600) / 60) as u8;
    let second = (sec_of_day % 60) as u8;
    // 1970-01-01 was a Thursday; UEFI day-of-week is 1=Sunday..7=Saturday.
    let dow0 = (((days % 7) + 7) % 7) as u8; // 0 for Thursday
    let dow = ((dow0 + 4) % 7) + 1;
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u8;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u8;
    let year = (y + if m <= 2 { 1 } else { 0 }) as u32;
    (year, m, d, hour, minute, second, dow)
}

impl Cmos {
    /// Snapshot the CMOS register file + RTC state for VM snapshots.
    pub(crate) fn snapshot_state(&self) -> Vec<u8> {
        let mut w = crate::snapshot::W::new();
        w.bytes(&self.regs);
        w.u8(self.index);
        w.u8(self.raw_index);
        match self.frozen_secs {
            Some(v) => { w.u8(1); w.u64(v); }
            None => w.u8(0),
        }
        w.u64(self.periodic_acc_ns);
        w.u8(self.irq_flags);
        w.u64(self.rtc_offset_secs as u64);
        w.finished()
    }
    pub(crate) fn restore_state(&mut self, b: &[u8]) -> bool {
        let mut r = crate::snapshot::R::new(b);
        let Some(regs) = r.bytes() else { return false; };
        if regs.len() != 128 { return false; }
        self.regs.copy_from_slice(regs);
        let Some(index) = r.u8() else { return false; };
        self.index = index;
        let Some(raw) = r.u8() else { return false; };
        self.raw_index = raw;
        let Some(has) = r.u8() else { return false; };
        self.frozen_secs = if has != 0 { match r.u64() { Some(v) => Some(v), None => return false } } else { None };
        let Some(acc) = r.u64() else { return false; };
        self.periodic_acc_ns = acc;
        let Some(f) = r.u8() else { return false; };
        self.irq_flags = f;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bus::BusDevice;

    #[test]
    fn busdevice_index_and_data_ports() {
        let mut c = Cmos::new(1 << 30, 0);
        // Read of index port 0x70 returns 0xFF (write-only).
        let mut buf = [0u8; 1];
        c.read(0x70, 0, &mut buf);
        assert_eq!(buf[0], 0xFF);
        // Select reg 0x15 (base memory low) via 0x70, read it via 0x71 = 640 & 0xff = 0x80.
        c.write(0x70, 0, &[0x15]);
        c.read(0x70, 1, &mut buf);
        assert_eq!(buf[0], 640u32 as u8);
        // Guest-set time: write a valid BCD time block (SET mode), clear SET, read it back.
        c.write(0x70, 0, &[0x0B]);
        c.write(0x70, 1, &[0x82]); // SET | 24h | BCD
        for (reg, val) in [(0x00u8, 0x30u8), (0x02, 0x15), (0x04, 0x12), (0x07, 0x15), (0x08, 0x06), (0x09, 0x24), (0x32, 0x20)] {
            c.write(0x70, 0, &[reg]);
            c.write(0x70, 1, &[val]);
        }
        c.write(0x70, 0, &[0x0B]);
        c.write(0x70, 1, &[0x02]); // clear SET (24h, BCD)
        c.write(0x70, 0, &[0x00]);
        c.read(0x70, 1, &mut buf);
        assert_eq!(buf[0], 0x30, "guest-programmed seconds read back");
        c.write(0x70, 0, &[0x02]);
        c.read(0x70, 1, &mut buf);
        assert_eq!(buf[0], 0x15, "guest-programmed minutes read back");
    }

    #[test]
    fn cmos_through_generic_bus() {
        use std::sync::{Arc, RwLock};
        let bus = crate::bus::Bus::new();
        let dev: Arc<RwLock<dyn BusDevice>> = Arc::new(RwLock::new(Cmos::new(1 << 30, 0)));
        bus.insert(dev.clone(), 0x70, 2).unwrap(); // owns 0x70..0x72
        // Select reg 0x15 then read 0x71 over the bus.
        bus.write(0x70, &[0x15]).unwrap();
        let mut buf = [0u8; 1];
        bus.read(0x71, &mut buf).unwrap();
        assert_eq!(buf[0], 640u32 as u8);
        // Index-port read returns 0xFF (write-only), not the bus default 0x00.
        bus.read(0x70, &mut buf).unwrap();
        assert_eq!(buf[0], 0xFF);
    }
    fn rd(c: &mut Cmos, idx: u8) -> u8 {
        c.write_index(idx);
        c.read_data()
    }

    #[test]
    fn extended_memory_kib_for_1gib() {
        // below_4g = 1 GiB -> extended memory = (1GiB - 1MiB)/1KiB = 1047552 -> clamped 0xffff.
        let mut c = Cmos::new(1 << 30, 0);
        let hi = rd(&mut c, 0x30) as u16 | ((rd(&mut c, 0x31) as u16) << 8);
        assert_eq!(hi, 0xffff, "ext mem clamped to 0xffff");
    }

    #[test]
    fn mem_16m_4g_units_for_1gib() {
        // (1GiB - 16MiB)/64KiB = 16128 = 0x3F00.
        let mut c = Cmos::new(1 << 30, 0);
        let v = rd(&mut c, 0x34) as u16 | ((rd(&mut c, 0x35) as u16) << 8);
        assert_eq!(v, 0x3f00);
    }

    #[test]
    fn above_4g_is_zero() {
        let mut c = Cmos::new(1 << 30, 0);
        assert_eq!(rd(&mut c, 0x5b), 0);
        assert_eq!(rd(&mut c, 0x5c), 0);
        assert_eq!(rd(&mut c, 0x5d), 0);
    }

    #[test]
    fn above_4g_size_in_64k_units() {
        // 1 GiB above 4 GiB -> 1GiB/64KiB = 0x4000 -> regs 0x5b=0x00, 0x5c=0x40, 0x5d=0x00.
        let mut c = Cmos::new(2 << 30, 1 << 30);
        assert_eq!(rd(&mut c, 0x5b), 0x00);
        assert_eq!(rd(&mut c, 0x5c), 0x40);
        assert_eq!(rd(&mut c, 0x5d), 0x00);
    }

    /// Golden MC146818 register A/B/C/D reset and read/write semantics (qemu hw/rtc/mc146818rtc.c):
    /// A and B are stored; C returns and clears latched flags; D reads 0x80 (VRT battery valid).
    #[test]
    fn golden_registers_a_b_c_d() {
        let mut c = Cmos::new(1 << 30, 0);
        // Reg D reset value: VRT bit (0x80) set.
        assert_eq!(rd(&mut c, 0x0D), 0x80, "reg D VRT set on reset");
        // Reg A low nibble is the rate-select field; writing 0x2D stores 0x2D.
        c.write_index(0x0A);
        c.write_data(0x2D);
        assert_eq!(rd(&mut c, 0x0A) & 0x0F, 0x0D, "reg A rate select round-trips");
        // Reg B NMI-disable bit (0x80) is not stored (the bit is a port-0x70 NMI mask in qemu).
        c.write_index(0x0B);
        c.write_data(0x42);
        assert_eq!(rd(&mut c, 0x0B), 0x42, "reg B PIE + 24h round-trips");
        // Reg C reads 0 initially and writes are ignored.
        assert_eq!(rd(&mut c, 0x0C), 0x00, "reg C clear at reset");
        c.write_index(0x0C);
        c.write_data(0xFF);
        assert_eq!(rd(&mut c, 0x0C), 0x00, "reg C is read-only");
        // Reg D is read-only too.
        c.write_index(0x0D);
        c.write_data(0x00);
        assert_eq!(rd(&mut c, 0x0D), 0x80, "reg D is read-only");
        // Status reg B bit0 (DST) / bit1 (24h) / bit7 (SET) are plain storage bits.
        c.write_index(0x0B);
        c.write_data(0x02);
        assert_eq!(rd(&mut c, 0x0B), 0x02, "24h bit round-trips");
    }

    #[test]
    fn base_memory_640k() {
        let mut c = Cmos::new(1 << 30, 0);
        let v = rd(&mut c, 0x15) as u16 | ((rd(&mut c, 0x16) as u16) << 8);
        assert_eq!(v, 640);
    }
}

#[cfg(test)]
mod periodic_interrupt_model {
    use super::*;

    /// ReactOS's `HalpCalibrateStallExecution` (hal/halx86/generic/systimer.S) programs register B
    /// to 0x42 (PIE) and register A to 0x2D, then waits for the RTC periodic interrupt; qemu on the
    /// same ISO answers register C with 0x40 (PF) and the HAL proceeds. easy-hypervisor used to latch
    /// nothing, so register C read 0x00 forever.
    #[test]
    fn periodic_tick_latches_pf_and_reading_c_clears_it() {
        let mut c = Cmos::new(1024 << 20, 0);
        // Program exactly what the HAL does.
        c.write_index(0x0A);
        c.write_data(0x2D); // RS=1101 -> 500 Hz
        c.write_index(0x0B);
        c.write_data(0x42); // PIE set
        assert!(c.periodic_enabled());

        // One full period must latch PF.
        // RS=13 -> 32768 >> 12 = 8 Hz, i.e. a 125 ms period.
        let period_ns = 1_000_000_000u64 / 8;
        assert!(!c.advance_periodic(period_ns / 2), "half a period must not fire");
        assert!(c.advance_periodic(period_ns), "a full period must fire");
        assert_eq!(c.interrupt_flags() & 0x40, 0x40, "PF latched");

        // Reading register C returns it and clears it.
        c.write_index(0x0C);
        let v = c.read_data();
        assert_eq!(v & 0x40, 0x40, "register C reports PF");
        assert_eq!(c.interrupt_flags(), 0, "reading C cleared the flags");
        c.write_index(0x0C);
        assert_eq!(c.read_data(), 0x00, "second read is clear");
    }

    /// With PIE clear the model must not latch anything: a driver that disables the periodic
    /// interrupt must stop seeing PF.
    #[test]
    fn no_pf_without_pie() {
        let mut c = Cmos::new(1024 << 20, 0);
        c.write_index(0x0A);
        c.write_data(0x2D);
        c.write_index(0x0B);
        c.write_data(0x02); // PIE clear
        assert!(!c.periodic_enabled());
        assert!(!c.advance_periodic(1_000_000_000));
        assert_eq!(c.interrupt_flags(), 0);
    }

    /// RS=0 selects "no periodic interrupt", so no amount of elapsed time may latch PF.
    #[test]
    fn rs_zero_means_no_periodic() {
        let mut c = Cmos::new(1024 << 20, 0);
        c.write_index(0x0A);
        c.write_data(0x20); // RS=0, DV set
        c.write_index(0x0B);
        c.write_data(0x42);
        assert!(!c.advance_periodic(1_000_000_000));
        assert_eq!(c.interrupt_flags(), 0);
    }
}
