//! A minimal ACPI HPET (High Precision Event Timer) MMIO model at 0xFED0_0000, matching the device
//! qemu q35 exposes by default (and advertises in an HPET ACPI table + the FADT HPET_BLK field).
//!
//! WHY: MEASURED against a qemu q35 boot of the same Windows/BlissOS disks, qemu's ACPI includes an
//! HPET table pointing at 0xFED00000, and both the Windows 10 HAL and the Linux kernel pick HPET (or
//! fall back to it) as a clocksource/clockevent. easy-hypervisor exposed no HPET at all, so a guest that
//! programs HPET (or probes it and finds nothing) can stall in its timer/HAL init. This model reports
//! the standard capabilities, a free-running main counter derived from the host monotonic clock, and
//! three comparators (enough for the "3 timers, 64-bit, 1 comparator each" qemu default: GCAP says
//! NUM_TIM_CAP=2). Each comparator delivers its interrupt through the FSB (MSI) route the guest
//! programs (qemu's default HPET wiring, hw/timer/hpet.c hpet_timer_fire), latching GEN_INT_STS
//! and asserting the timer's FSB interrupt. Guests that use HPET as a clockevent (Linux/Windows)
//! therefore get real comparator interrupts, not just a readable counter.

pub const HPET_BASE: u64 = 0xFED0_0000;
pub const HPET_SIZE: u64 = 0x400;

// Register block (offsets from HPET_BASE, all 64-bit, accessed 32-bit halves by guests).
const REG_GCAP_ID: u64 = 0x00; // General Capabilities and ID
const REG_GEN_CONF: u64 = 0x10; // General Configuration
const REG_GEN_INT_STS: u64 = 0x20; // General Interrupt Status
const REG_MAIN_COUNTER: u64 = 0xF0; // Main Counter Value

/// Femto-seconds per tick. MEASURED: qemu's HPET_CLK_PERIOD is 10 ns (100 MHz) — the guests calibrate
/// the HPET frequency from GCAP/period and from the observed counter rate, so a wrong period makes the
/// Windows 10 HAL's timer init fail (bugcheck 0x5C Arg1=0x110 HAL_TIMER_INITIALIZATION_FAILURE). Use
/// 10 ns to match qemu exactly.
const CLK_PERIOD_FS: u64 = 10_000_000; // 10 ns

pub struct Hpet {
    gen_conf: u64,
    gen_int_sts: u64,
    /// Guest-programmed per-timer config/compare (3 timers, 0x20 bytes each from 0x100).
    timers: [[u32; 8]; 3], // 8 dwords per timer: cfg/complo/comphi/fsb (0x20 bytes)
    /// Host instant at construction, for the counter.
    start: std::time::Instant,
    /// Guest-written main counter value and the host instant it was written (qemu allows the guest
    /// to set the main counter; counter = main_base + elapsed ticks since main_base_at).
    main_base: u64,
    main_base_at: std::time::Instant,
    /// Pending FSB (MSI) interrupts queued by a comparator match: (address, data).
    pending_fsb: Vec<(u64, u32)>,
    /// Periodic/one-shot state already fired per timer (one-shot fires once per compare write).
    fired: [bool; 3],
}

impl Default for Hpet {
    fn default() -> Self {
        Self::new()
    }
}

impl Hpet {
    pub fn new() -> Self {
        Hpet {
            gen_conf: 0,
            gen_int_sts: 0,
            timers: [[0u32; 8]; 3],
            start: std::time::Instant::now(),
            main_base: 0,
            main_base_at: std::time::Instant::now(),
            pending_fsb: Vec::new(),
            fired: [false; 3],
        }
    }

    pub fn owns(addr: u64) -> bool {
        (HPET_BASE..HPET_BASE + HPET_SIZE).contains(&addr)
    }

    /// GCAP_ID: REV_ID=1 (bits 0..8), NUM_TIM_CAP=2 (3 timers, bits 8..13), COUNT_SIZE_CAP=1 (64-bit,
    /// bit 13), LEG_RT_CAP=1 (bit 15), VENDOR_ID=0x8086 (bits 16..32), COUNTER_SIZE=1 (bit 32).
    /// GCAP_ID (offset 0x00) + PERIOD (offset 0x04). In the 64-bit view of the first register,
    /// bits 32..63 are the main-counter tick period in femtoseconds. MEASURED: qemu reports 10 ns
    /// (10_000_000 fs); returning anything else (we returned 1 fs via a stray 1<<32) makes the Windows
    /// 10 HAL compute a bogus HPET frequency and fail timer init (bugcheck 0x5C Arg1=0x110
    /// HAL_TIMER_INITIALIZATION_FAILURE). REV_ID=1, NUM_TIM_CAP=2 (3 timers), COUNT_SIZE_CAP=1 (bit13,
    /// 64-bit), LEG_RT_CAP=1 (bit15), VENDOR_ID=0x8086 (bits16..31).
    fn gcap_id(&self) -> u64 {
        (1u64)
            | (2u64 << 8)
            | (1u64 << 13)
            | (1u64 << 15)
            | (0x8086u64 << 16)
            | (CLK_PERIOD_FS << 32)
    }

    fn main_counter(&self) -> u64 {
        // qemu HPET_CLK_PERIOD is 10 ns (100 MHz). Counter starts at the guest-written base
        // (default 0) and advances with host monotonic time.
        let ns = self.main_base_at.elapsed().as_nanos() as u64;
        self.main_base.wrapping_add(ns / 10)
    }

    /// True when any timer comparator has its interrupt enabled (config bit 2) and the main counter
    /// is enabled. Lets the per-exit poll skip the comparator scan (and the clock read) otherwise.
    pub fn any_interrupt_enabled(&self) -> bool {
        self.counter_enabled() && (0..3).any(|t| self.timers[t][0] & 4 != 0)
    }

    /// True when the HPET main counter is enabled (GEN_CONF.ENABLE_CNF, bit 0).
    fn counter_enabled(&self) -> bool {
        self.gen_conf & 1 != 0
    }

    /// Check enabled comparators against the main counter and queue FSB interrupts on match.
    /// Mirrors qemu hw/timer/hpet.c: a match latches GEN_INT_STS[t] and, when the timer's FSB
    /// enable (cfg bit 14) is set and the interrupt is enabled (cfg bit 2), signals the FSB route.
    pub fn advance(&mut self) {
        if !self.counter_enabled() {
            return;
        }
        let now = self.main_counter();
        for t in 0..3 {
            let cfg = self.timers[t][0];
            let enabled = cfg & 1 != 0; // TN_INT_ENB_CNF (bit 2) is in cfg; bit 1 is TN_TYPE_CNF
            let int_en = cfg & 4 != 0;
            let periodic = cfg & 8 != 0;
            let fsb_en = cfg & (1 << 14) != 0;
            let _ = enabled;
            if !int_en {
                continue;
            }
            let cmp = (self.timers[t][1] as u64) | ((self.timers[t][2] as u64) << 32);
            let cmp = cmp & 0xffff_ffff_ffff_ffff;
            if self.fired[t] && !periodic {
                continue;
            }
            let matched = if periodic {
                // Period is the 64-bit comparator value (qemu uses it as the reload period).
                cmp != 0 && now >= cmp && !self.fired[t]
            } else {
                now >= cmp && !self.fired[t]
            };
            if matched {
                self.fired[t] = true;
                self.gen_int_sts |= 1 << t;
                if fsb_en {
                    let addr = (self.timers[t][4] as u64) | ((self.timers[t][5] as u64) << 32);
                    let data = self.timers[t][6];
                    if addr != 0 {
                        self.pending_fsb.push((addr, data));
                    }
                }
            }
        }
    }

    /// Drain queued FSB (MSI) interrupts produced by comparator matches.
    pub fn take_pending_fsb(&mut self) -> Vec<(u64, u32)> {
        std::mem::take(&mut self.pending_fsb)
    }

    /// Bitmask of timer interrupts currently pending (GEN_INT_STS).
    pub fn pending_status(&self) -> u64 {
        self.gen_int_sts
    }

    /// Nanoseconds until the next enabled comparator match, or None when no timer is armed.
    pub fn next_event_ns(&self) -> Option<u64> {
        if !self.counter_enabled() {
            return None;
        }
        let now = self.main_counter();
        let mut best: Option<u64> = None;
        for t in 0..3 {
            let cfg = self.timers[t][0];
            if cfg & 4 == 0 || self.fired[t] {
                continue;
            }
            let cmp = (self.timers[t][1] as u64) | ((self.timers[t][2] as u64) << 32);
            let delta = cmp.saturating_sub(now);
            let ns = delta.saturating_mul(10);
            best = Some(best.map_or(ns, |b| b.min(ns)));
        }
        best
    }

    pub fn read(&self, off: u64, data: &mut [u8]) {
        // Select the register value as a 64-bit word at the aligned offset.
        let (base, word): (u64, u64) = match off & !0x7 {
            REG_GCAP_ID => (REG_GCAP_ID, self.gcap_id()),
            REG_GEN_CONF => (REG_GEN_CONF, self.gen_conf),
            REG_GEN_INT_STS => (REG_GEN_INT_STS, self.gen_int_sts),
            REG_MAIN_COUNTER => (REG_MAIN_COUNTER, self.main_counter()),
            o if (0x100..0x100 + 3 * 0x20).contains(&o) => {
                let t = ((o - 0x100) / 0x20) as usize;
                let w = ((o - 0x100) % 0x20) / 4;
                let lo = self.timers[t][w as usize] as u64;
                let hi = if w < 7 { self.timers[t][w as usize + 1] as u64 } else { 0 };
                (o, (hi << 32) | lo)
            }
            o => (o, 0),
        };
        let lane = (off - base) as usize; // 0..8 byte lane within the selected 64-bit word
        for (k, b) in data.iter_mut().enumerate() {
            let byte_idx = lane + k;
            *b = if byte_idx < 8 { (word >> (8 * byte_idx)) as u8 } else { 0 };
        }
    }

    pub fn write(&mut self, off: u64, data: &[u8]) {
        // Assemble the written bytes into a 64-bit word at the aligned register.
        let base = off & !0x7;
        let lane = (off - base) as usize;
        let mut word: u64 = match base {
            REG_GEN_CONF => self.gen_conf,
            REG_GEN_INT_STS => self.gen_int_sts,
            o if (0x100..0x100 + 3 * 0x20).contains(&o) => {
                let t = ((o - 0x100) / 0x20) as usize;
                let w = ((o - 0x100) % 0x20) / 4;
                let lo = self.timers[t][w as usize] as u64;
                let hi = if w < 7 { self.timers[t][w as usize + 1] as u64 } else { 0 };
                (hi << 32) | lo
            }
            _ => 0,
        };
        for (k, &b) in data.iter().enumerate() {
            let byte_idx = lane + k;
            if byte_idx < 8 {
                word &= !(0xFFu64 << (8 * byte_idx));
                word |= (b as u64) << (8 * byte_idx);
            }
        }
        match base {
            REG_GEN_CONF => {
                // ENABLE_CNF (bit0), LEG_RT_CNF (bit1). On enable, the counter resumes from its
                // current value (qemu: enabling starts the main counter from 0 or the written base).
                let was = self.counter_enabled();
                self.gen_conf = word & 0x3;
                if !was && self.counter_enabled() {
                    self.main_base_at = std::time::Instant::now();
                }
            }
            REG_GEN_INT_STS => {
                // Write-1-to-clear the timer interrupt status bits.
                self.gen_int_sts &= !word;
            }
            REG_MAIN_COUNTER => {
                // Guest-written main counter value (qemu hpet_ram_write).
                self.main_base = word;
                self.main_base_at = std::time::Instant::now();
            }
            o if (0x100..0x100 + 3 * 0x20).contains(&o) => {
                let t = ((o - 0x100) / 0x20) as usize;
                let w = ((o - 0x100) % 0x20) / 4;
                self.timers[t][w as usize] = word as u32;
                if w < 7 {
                    self.timers[t][w as usize + 1] = (word >> 32) as u32;
                }
                // Programming the config or comparator (re)arms the timer.
                if w == 0 || w == 1 {
                    self.fired[t] = false;
                }
            }
            _ => {}
        }
    }
}

impl Hpet {
    pub(crate) fn snapshot_state(&self) -> Vec<u8> {
        let mut w = crate::snapshot::W::new();
        w.u64(self.gen_conf);
        w.u64(self.gen_int_sts);
        for t in &self.timers {
            for v in t { w.u32(*v); }
        }
        w.u64(self.start.elapsed().as_nanos() as u64);
        w.u64(self.main_counter());
        for f in self.fired { w.bool(f); }
        w.finished()
    }
    pub(crate) fn restore_state(&mut self, b: &[u8]) -> bool {
        let mut r = crate::snapshot::R::new(b);
        let Some(gc) = r.u64() else { return false; };
        let Some(gs) = r.u64() else { return false; };
        let mut timers = [[0u32; 8]; 3];
        for t in timers.iter_mut() {
            for v in t.iter_mut() {
                let Some(x) = r.u32() else { return false; };
                *v = x;
            }
        }
        let Some(el) = r.u64() else { return false; };
        self.gen_conf = gc; self.gen_int_sts = gs; self.timers = timers;
        self.start = std::time::Instant::now() - std::time::Duration::from_nanos(el);
        if let Some(mc) = r.u64() {
            self.main_base = mc;
            self.main_base_at = std::time::Instant::now();
        }
        for t in 0..3 {
            if let Some(f) = r.bool() { self.fired[t] = f; }
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write64(h: &mut Hpet, off: u64, v: u64) {
        h.write(off, &v.to_le_bytes());
    }
    fn read64(h: &Hpet, off: u64) -> u64 {
        let mut b = [0u8; 8];
        h.read(off, &mut b);
        u64::from_le_bytes(b)
    }

    #[test]
    fn guest_written_main_counter_reads_back() {
        let mut h = Hpet::new();
        write64(&mut h, REG_GEN_CONF, 1); // enable
        write64(&mut h, REG_MAIN_COUNTER, 0x1000);
        let c = read64(&h, REG_MAIN_COUNTER);
        assert!(c >= 0x1000 && c < 0x1000 + 1000, "counter starts at guest base, got {c:#x}");
    }

    #[test]
    fn comparator_match_latches_status_and_fsb() {
        let mut h = Hpet::new();
        write64(&mut h, REG_GEN_CONF, 1);
        write64(&mut h, REG_MAIN_COUNTER, 0);
        // Timer 0: int enable (bit2) | FSB enable (bit14); comparator at 0; FSB addr/data.
        write64(&mut h, 0x100, (1 << 2) | (1 << 14));
        write64(&mut h, 0x108, 0);
        write64(&mut h, 0x110, 0xFEE0_0000);
        write64(&mut h, 0x118, 0x40);
        h.advance();
        assert_ne!(h.pending_status() & 1, 0, "timer 0 status latched");
        let fsb = h.take_pending_fsb();
        assert_eq!(fsb.len(), 1);
        assert_eq!(fsb[0].0, 0xFEE0_0000);
        assert_eq!(fsb[0].1, 0x40);
        // W1C clears status.
        write64(&mut h, REG_GEN_INT_STS, 1);
        assert_eq!(h.pending_status() & 1, 0);
    }
}
