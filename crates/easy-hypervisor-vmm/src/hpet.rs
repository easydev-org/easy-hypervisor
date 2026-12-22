//! ACPI HPET (High Precision Event Timer) MMIO model at 0xFED0_0000, matching the device qemu q35
//! exposes by default (HPET ACPI table + FADT HPET_BLK field at 0xFED00000).
//!
//! Model: the standard capabilities (3 timers, 64-bit counter, legacy replacement route), a
//! free-running main counter on the host monotonic clock, per-timer config/comparator/FSB registers,
//! general interrupt status, and COMPARATOR INTERRUPTS. MEASURED (Windows 11 Setup): Windows'
//! HPET HAL programs timer0 in 32-bit one-shot mode (`cfg=0x104`), enables the main counter with the
//! legacy replacement route (`GEN_CONF=0x3`, timer0 -> IRQ0/GSI2) and re-arms the comparator
//! (offset 0x108) for every clock event. Without comparator interrupt delivery the guest received
//! no timer tick from HPET and fell back to a ~1.1 s polling cadence, which throttled AHCI/ATAPI
//! command issue to ~40 KB/s during WIM apply.

pub const HPET_BASE: u64 = 0xFED0_0000;
pub const HPET_SIZE: u64 = 0x400;

// Register block (offsets from HPET_BASE, all 64-bit, accessed 32-bit halves by guests).
const REG_GCAP_ID: u64 = 0x00;
const REG_GEN_CONF: u64 = 0x10; // General Configuration (bit0 ENABLE, bit1 LEGACY route)
const REG_GEN_INT_STS: u64 = 0x20; // General Interrupt Status (W1C)
const REG_MAIN_COUNTER: u64 = 0xF0; // Main Counter Value

/// Femto-seconds per tick. qemu's HPET_CLK_PERIOD is 10 ns (100 MHz).
const CLK_PERIOD_FS: u64 = 10_000_000; // 10 ns

// Per-timer config bits (offset 0x100 + 0x20*t).
const TN_INT_TYPE: u64 = 1 << 1; // 1 = level triggered
const TN_INT_ENB: u64 = 1 << 2;
const TN_PERIODIC: u64 = 1 << 3;
const TN_SETVAL: u64 = 1 << 6;
const TN_32BIT: u64 = 1 << 8;

fn ticks_for_ns(ns: u64) -> u64 {
    ns / 10
}

pub struct Hpet {
    gen_conf: u64,
    gen_int_sts: u64,
    /// Guest-programmed per-timer config/compare (3 timers, 0x20 bytes each from 0x100).
    timers: [[u32; 8]; 3], // 8 dwords per timer: cfg/res/cmp_lo/cmp_hi/fsb (0x20 bytes)
    /// Host instant at construction, used while the counter is running.
    start: std::time::Instant,
    /// Base counter value captured when the counter is disabled / reprogrammed.
    base_ticks: u64,
    /// Instant the counter was last enabled (None = halted).
    enabled_at: Option<std::time::Instant>,
    /// Absolute 64-bit comparator deadline per timer (counter ticks).
    armed: [Option<u64>; 3],
    /// Auto-reload period per timer (counter ticks), used by periodic mode.
    period: [u64; 3],
    /// Legacy/GSI-routed comparator interrupts queued for the device model to deliver.
    pending_gsi: Vec<u32>,
    /// FSB (MSI) interrupts queued by comparator matches: (address, data).
    pending_fsb: Vec<(u64, u32)>,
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
            base_ticks: 0,
            enabled_at: None,
            armed: [None; 3],
            period: [0; 3],
            pending_gsi: Vec::new(),
            pending_fsb: Vec::new(),
        }
    }

    pub fn owns(addr: u64) -> bool {
        (HPET_BASE..HPET_BASE + HPET_SIZE).contains(&addr)
    }

    /// True while the legacy replacement route is active (timer0 -> IRQ0/GSI2, timer1 -> IRQ8).
    pub fn legacy_mode(&self) -> bool {
        self.gen_conf & 0x2 != 0
    }

    /// GCAP_ID: REV_ID=1, NUM_TIM_CAP=2 (3 timers), COUNT_SIZE_CAP=1 (64-bit), LEG_RT_CAP=1,
    /// VENDOR_ID=0x8086, COUNTER_SIZE=1 (bit 32), plus the 10 ns tick period in bits 32..63.
    fn gcap_id(&self) -> u64 {
        (1u64)
            | (2u64 << 8)
            | (1u64 << 13)
            | (1u64 << 15)
            | (0x8086u64 << 16)
            | (CLK_PERIOD_FS << 32)
    }

    fn main_counter(&self) -> u64 {
        match self.enabled_at {
            Some(t) => self.base_ticks + ticks_for_ns(t.elapsed().as_nanos() as u64),
            None => self.base_ticks,
        }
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

    fn timer_cfg(&self, t: usize) -> u64 {
        ((self.timers[t][1] as u64) << 32) | self.timers[t][0] as u64
    }

    fn timer_cmp_reg(&self, t: usize) -> u64 {
        ((self.timers[t][3] as u64) << 32) | self.timers[t][2] as u64
    }

    fn set_timer_cmp_reg(&mut self, t: usize, v: u64) {
        if self.timer_cfg(t) & TN_32BIT != 0 {
            self.timers[t][2] = v as u32;
            self.timers[t][3] = 0;
        } else {
            self.timers[t][2] = v as u32;
            self.timers[t][3] = (v >> 32) as u32;
        }
    }

    /// Compute the absolute 64-bit comparator deadline like qemu's hpet_set_timer().
    fn compute_deadline(&mut self, t: usize) -> Option<u64> {
        let cfg = self.timer_cfg(t);
        if self.gen_conf & 1 == 0 || cfg & TN_INT_ENB == 0 {
            self.armed[t] = None;
            return None;
        }
        let cur = self.main_counter();
        let raw = self.timer_cmp_reg(t);
        let mut d = if cfg & TN_32BIT != 0 {
            let mut r = (cur & !0xffff_ffffu64) | (raw & 0xffff_ffffu64);
            if r < cur {
                r += 1u64 << 32;
            }
            r
        } else {
            raw
        };
        // In periodic mode the comparator register written by the guest is the PERIOD unless SETVAL
        // is set; qemu stores it in timer->period. The next expiry is based on the comparator.
        if cfg & TN_PERIODIC != 0 && cfg & TN_SETVAL == 0 && self.period[t] != 0 {
            // A freshly written period starts from the current comparator; if the raw comparator is
            // behind the counter, schedule cur + period.
            if d <= cur {
                d = cur.saturating_add(self.period[t]);
            }
        }
        self.armed[t] = Some(d);
        Some(d)
    }

    fn raise_timer(&mut self, t: usize, out: &mut Vec<u32>) {
        let cfg = self.timer_cfg(t);
        if cfg & TN_INT_ENB == 0 {
            self.armed[t] = None;
            return;
        }
        self.gen_int_sts |= 1 << t;
        if crate::envcfg::flag("EHYP_TRACE_HPET") {
            eprintln!("HPET_RAISE timer={} cfg={:#x} cur={:#x}", t, cfg, self.main_counter());
        }
        let gsi = if t <= 1 && self.legacy_mode() {
            if t == 0 { 2 } else { 8 }
        } else {
            ((cfg >> 9) & 0x1f) as u32
        };
        if cfg & (1 << 14) != 0 {
            // FSB (MSI) route: queue (address, data) for the device model.
            let addr = (self.timers[t][4] as u64) | ((self.timers[t][5] as u64) << 32);
            let data = self.timers[t][6];
            if addr != 0 {
                self.pending_fsb.push((addr, data));
            }
        } else {
            out.push(gsi);
        }
        if cfg & TN_PERIODIC != 0 {
            let cur = self.main_counter();
            let p = self.period[t];
            if p != 0 {
                // Re-arm the next deadline one period from the current comparator.
                let prev = self.armed[t].unwrap_or(cur);
                let mut next = prev.saturating_add(p);
                if next <= cur {
                    next = cur.saturating_add(p);
                }
                self.armed[t] = Some(next);
            } else {
                self.armed[t] = None;
            }
        } else {
            self.armed[t] = None;
        }
    }

    /// Poll for expired comparators; returns the GSIs whose interrupt should be delivered now.
    /// Called from the host timer/PIT thread (Devices::advance_pit) on a ~1 ms cadence.
    pub fn poll(&mut self) -> Vec<u32> {
        let mut out = Vec::new();
        if self.gen_conf & 1 == 0 {
            return out;
        }
        let cur = self.main_counter();
        for t in 0..3usize {
            if let Some(deadline) = self.armed[t] {
                if cur >= deadline {
                    self.raise_timer(t, &mut out);
                }
            }
        }
        self.pending_gsi.extend(out.iter().copied());
        out
    }

    /// Advance comparators and queue any interrupts (main's API shape).
    pub fn advance(&mut self) {
        let _ = self.poll();
    }

    /// Drain queued FSB (MSI) interrupts produced by comparator matches.
    pub fn take_pending_fsb(&mut self) -> Vec<(u64, u32)> {
        std::mem::take(&mut self.pending_fsb)
    }

    /// Drain queued GSI-routed (legacy or GSI-field) comparator interrupts.
    pub fn take_pending_gsi(&mut self) -> Vec<u32> {
        std::mem::take(&mut self.pending_gsi)
    }

    /// Bitmask of timer interrupts currently pending (GEN_INT_STS).
    pub fn pending_status(&self) -> u64 {
        self.gen_int_sts
    }

    /// Nanoseconds until the next enabled comparator match, or None when no timer is armed.
    pub fn next_event_ns(&self) -> Option<u64> {
        if self.gen_conf & 1 == 0 {
            return None;
        }
        let now = self.main_counter();
        let mut best: Option<u64> = None;
        for t in 0..3 {
            if self.armed[t].is_none() {
                continue;
            }
            let cfg = self.timer_cfg(t);
            if cfg & TN_INT_ENB == 0 {
                continue;
            }
            let cmp = self.armed[t].unwrap_or(now);
            let delta = cmp.saturating_sub(now);
            let ns = delta.saturating_mul(10);
            best = Some(best.map_or(ns, |b| b.min(ns)));
        }
        best
    }

    pub(crate) fn snapshot_state(&self) -> Vec<u8> {
        let mut w = crate::snapshot::W::new();
        w.u64(self.gen_conf);
        w.u64(self.gen_int_sts);
        for t in &self.timers {
            for v in t { w.u32(*v); }
        }
        let elapsed_ns = self
            .enabled_at
            .map(|t| t.elapsed().as_nanos() as u64)
            .unwrap_or(0);
        w.u64(elapsed_ns);
        w.u64(self.base_ticks);
        w.bool(self.enabled_at.is_some());
        for t in 0..3 {
            w.bool(self.armed[t].is_some());
            w.u64(self.armed[t].unwrap_or(0));
            w.u64(self.period[t]);
        }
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
        let (Some(el), Some(bt), Some(en)) = (r.u64(), r.u64(), r.bool()) else { return false; };
        let mut armed = [None; 3];
        let mut period = [0u64; 3];
        for t in 0..3 {
            let (Some(a), Some(v), Some(p)) = (r.bool(), r.u64(), r.u64()) else { return false; };
            armed[t] = if a { Some(v) } else { None };
            period[t] = p;
        }
        self.gen_conf = gc;
        self.gen_int_sts = gs;
        self.timers = timers;
        self.base_ticks = bt;
        self.enabled_at = if en {
            Some(std::time::Instant::now() - std::time::Duration::from_nanos(el))
        } else {
            None
        };
        self.armed = armed;
        self.period = period;
        true
    }

    pub fn read(&self, off: u64, data: &mut [u8]) {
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
        let lane = (off - base) as usize;
        for (k, b) in data.iter_mut().enumerate() {
            let byte_idx = lane + k;
            *b = if byte_idx < 8 { (word >> (8 * byte_idx)) as u8 } else { 0 };
        }
    }

    pub fn write(&mut self, off: u64, data: &[u8]) {
        let base = off & !0x7;
        let lane = (off - base) as usize;
        let mut word: u64 = match base {
            REG_GEN_CONF => self.gen_conf,
            REG_GEN_INT_STS => self.gen_int_sts,
            REG_MAIN_COUNTER => self.main_counter(),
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
        if crate::envcfg::flag("EHYP_TRACE_HPET") {
            eprintln!("HPET_WR off={:#x} val={:#x}", off, word);
        }
        match base {
            REG_GEN_CONF => {
                let old = self.gen_conf;
                let new = word & 0x3;
                self.gen_conf = new;
                if old & 1 == 0 && new & 1 != 0 {
                    // Enable main counter from the latched base value.
                    self.enabled_at = Some(std::time::Instant::now());
                    for t in 0..3 {
                        self.compute_deadline(t);
                    }
                } else if old & 1 != 0 && new & 1 == 0 {
                    self.base_ticks = self.main_counter();
                    self.enabled_at = None;
                    self.armed = [None; 3];
                }
            }
            REG_GEN_INT_STS => {
                // Write-1-to-clear.
                self.gen_int_sts &= !word;
            }
            REG_MAIN_COUNTER => {
                // Guest-written main counter value (qemu hpet_ram_write).
                self.base_ticks = word;
                if self.enabled_at.is_some() {
                    // Re-base the running counter at the written value.
                    self.enabled_at = Some(std::time::Instant::now());
                }
            }
            o if (0x100..0x100 + 3 * 0x20).contains(&o) => {
                let t = ((o - 0x100) / 0x20) as usize;
                let r = (o - 0x100) % 0x20;
                match r {
                    0x00 | 0x04 => {
                        // Timer configuration: low dword at 0x00, high (reserved 32..63) at 0x04.
                        if r == 0x00 {
                            self.timers[t][0] = word as u32;
                        } else {
                            self.timers[t][1] = word as u32;
                        }
                        if self.timer_cfg(t) & TN_32BIT != 0 {
                            self.timers[t][3] = 0;
                            self.period[t] &= 0xffff_ffff;
                        }
                        if self.gen_conf & 1 != 0 {
                            self.compute_deadline(t);
                        }
                    }
                    0x08 | 0x0c => {
                        let cfg = self.timer_cfg(t);
                        if cfg & TN_32BIT != 0 {
                            if r == 0x0c {
                                return; // high dword ignored in 32-bit mode
                            }
                            self.timers[t][2] = word as u32;
                            self.timers[t][3] = 0;
                            if cfg & TN_PERIODIC != 0 {
                                if cfg & TN_SETVAL != 0 {
                                    // SETVAL comparator write: comparator established, clear SETVAL.
                                    self.timers[t][0] &= !(TN_SETVAL as u32);
                                } else {
                                    // Period write.
                                    self.period[t] = word & 0xffff_ffff;
                                }
                            }
                        } else {
                            if r == 0x08 {
                                self.timers[t][2] = word as u32;
                            } else {
                                self.timers[t][3] = word as u32;
                            }
                            if cfg & TN_PERIODIC != 0 {
                                if cfg & TN_SETVAL != 0 {
                                    self.timers[t][0] &= !(TN_SETVAL as u32);
                                } else {
                                    self.period[t] = self.timer_cmp_reg(t);
                                }
                            }
                        }
                        if self.gen_conf & 1 != 0 {
                            self.compute_deadline(t);
                        }
                    }
                    0x10 | 0x14 => {
                        self.timers[t][4] = word as u32;
                        self.timers[t][5] = (word >> 32) as u32;
                    }
                    0x18 | 0x1c => {
                        // FSB interrupt data (low dword at 0x18, high reserved at 0x1c).
                        if r == 0x18 {
                            self.timers[t][6] = word as u32;
                        }
                    }
                    _ => {}
                }
            }
            _ => {}
        }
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
