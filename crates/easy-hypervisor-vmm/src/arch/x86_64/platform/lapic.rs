//! Software xAPIC (local APIC) model for backends without an in-kernel LAPIC.
//!
//! The HVF-x86 backend runs the local APIC in userspace: the guest's APIC MMIO page (normally at
//! 0xFEE00000) is not mapped in the hypervisor's EPT, so every access traps and is serviced here,
//! and device interrupts (`signal_msi`) / PIC vectors are injected into the IRR and delivered by the
//! backend through the VMCS VM-entry interruption-information field. This matches the userspace
//! IOAPIC/PIC/PIT model the microvm machine already runs in split-irqchip mode.
//!
//! Modeled: ID/VER/TPR/PPR/LDR/DFR/SVR/ISR/TMR/IRR/ESR/ICR (fixed + shorthand + INIT/SIPI)/LVT
//! (timer/thermal/perf/LINT0/LINT1/error)/initial count/current count/divide config/EOI, the APIC
//! timer (one-shot and periodic), and the APICBASE MSR (enable/base/BSP bit). x2APIC MSR mode and
//! TSC-deadline mode are not modeled (the HVF backend clears the CPUID x2APIC / TSC-deadline bits,
//! so guests use the xAPIC MMIO page and the LVT timer).
//!
//! Pure data + pure functions: unit-tested on any x86_64 host without a hypervisor.

use crate::arch::x86_64::regs::LapicState;

/// Default local-APIC physical base address.
pub const APIC_DEFAULT_BASE: u64 = 0xFEE0_0000;
/// APIC timer bus frequency (Hz) used to decrement the current-count register. The value only has to
/// be self-consistent: Linux calibrates the timer against the PIT/TSC and derives the initial count
/// from the observed decrement rate. 1 GHz keeps the calibration window short.
pub const APIC_BUS_HZ: u64 = 1_000_000_000;

/// vCPU boot state driven by INIT/SIPI IPIs.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BootState {
    /// Powered-on / after INIT: waiting for a STARTUP IPI.
    WaitForSipi,
    /// A STARTUP IPI arrived; the vCPU should start at `start_eip`.
    Running,
}

/// An outgoing inter-processor interrupt decoded from an ICR-low write.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Ipi {
    /// Destination APIC id (flat physical addressing).
    pub dest: u8,
    /// Shorthand: 0 = destination field, 1 = self, 2 = all including self, 3 = all excluding self.
    pub shorthand: u8,
    /// Delivery mode: 0 fixed, 1 lowest priority, 4 NMI, 5 INIT, 6 SIPI, 7 ExtINT.
    pub delivery: u8,
    /// Vector (for fixed / lowest priority / SIPI).
    pub vector: u8,
    /// Level bit of the ICR low dword (INIT assert vs deassert).
    pub level: bool,
}

pub struct Lapic {
    /// APIC id (0..255).
    pub id: u8,
    /// IA32_APIC_BASE MSR value (base | BSP bit 8 | enable bit 11 | x2APIC bit 10).
    pub apic_base: u64,
    /// INIT/SIPI boot state.
    pub boot_state: BootState,
    /// Start address (vector << 12) from the last STARTUP IPI.
    pub start_eip: u64,
    /// Pending NMI (delivery mode 4 IPI).
    pub nmi_pending: bool,
    /// Software PIC-mode delivery: the guest runs with the 8259 PIC (`acpi=off` / "APIC disabled
    /// via kernel command line") and never enables the LAPIC SVR or writes LAPIC EOI. Vectors
    /// injected through `signal_msi` are then taken directly from IRR without latching ISR (a
    /// latched ISR bit would never be EOI'd and would block all same-class interrupts forever).
    pub pic_mode: bool,

    tpr: u32,
    ldr: u32,
    dfr: u32,
    svr: u32,
    esr: u32,
    isr: [u32; 8],
    tmr: [u32; 8],
    irr: [u32; 8],
    lvt_timer: u32,
    lvt_thermal: u32,
    lvt_perf: u32,
    lvt_lint0: u32,
    lvt_lint1: u32,
    lvt_err: u32,
    icr_low: u32,
    icr_high: u32,
    init_count: u32,
    cur_count: u32,
    div_cfg: u32,
    timer_last_ns: u64,
    timer_running: bool,
}

/// Decode the divide-configuration register (bits 0, 1, 3) into its divisor.
pub fn divide_value(cfg: u32) -> u64 {
    // Bits 0, 1 and 3 form the divisor code (bit 3 is the high bit): 0..3 -> 2..16, 8..11 -> 32..1.
    match cfg & 0xB {
        0x0 => 2,
        0x1 => 4,
        0x2 => 8,
        0x3 => 16,
        0x8 => 32,
        0x9 => 64,
        0xA => 128,
        _ => 1,
    }
}

impl Lapic {
    pub fn new(id: u8, is_bsp: bool) -> Self {
        Lapic {
            id,
            apic_base: APIC_DEFAULT_BASE | 0x800 | if is_bsp { 0x100 } else { 0 },
            boot_state: BootState::Running,
            start_eip: 0,
            nmi_pending: false,
            pic_mode: false,
            tpr: 0,
            ldr: 0,
            dfr: 0xFFFF_FFFF,
            svr: 0x0000_00FF,
            esr: 0,
            isr: [0; 8],
            tmr: [0; 8],
            irr: [0; 8],
            lvt_timer: 0x0001_0000, // masked
            lvt_thermal: 0x0001_0000,
            lvt_perf: 0x0001_0000,
            lvt_lint0: 0x0001_0000,
            lvt_lint1: 0x0001_0000,
            lvt_err: 0x0001_0000,
            icr_low: 0,
            icr_high: 0,
            init_count: 0,
            cur_count: 0,
            div_cfg: 0,
            timer_last_ns: 0,
            timer_running: false,
        }
    }

    pub fn ver(&self) -> u32 {
        // version 0x14, max LVT entry 5, EOI-broadcast suppression supported.
        (1 << 24) | (5 << 16) | 0x14
    }

    pub fn enabled(&self) -> bool {
        self.apic_base & (1 << 11) != 0
    }

    pub fn svr_enabled(&self) -> bool {
        self.svr & 0x100 != 0
    }

    fn highest_bit(reg: &[u32; 8]) -> Option<u8> {
        for i in (0..8).rev() {
            let w = reg[i];
            if w != 0 {
                return Some((i * 32 + (31 - w.leading_zeros() as usize)) as u8);
            }
        }
        None
    }

    pub fn highest_isr(&self) -> Option<u8> {
        Self::highest_bit(&self.isr)
    }

    /// Diagnostic accessors (EHYP_X86_TCG_TRACE halted-state dump).
    pub fn svr(&self) -> u32 {
        self.svr
    }
    pub fn set_svr(&mut self, v: u32) {
        self.svr = v & 0x1FF;
    }
    /// Enable the software LAPIC delivery path for PIC-mode guests (see `pic_mode`).
    pub fn enable_pic_mode(&mut self) {
        self.pic_mode = true;
        self.svr |= 0x100;
    }
    pub fn tpr(&self) -> u32 {
        self.tpr
    }
    pub fn irr(&self) -> [u32; 8] {
        self.irr
    }
    pub fn isr(&self) -> [u32; 8] {
        self.isr
    }

    /// Processor priority: max(TPR, highest in-service vector class).
    pub fn ppr(&self) -> u32 {
        let tpr = self.tpr & 0xF0;
        let isr = self.highest_isr().map(|v| (v & 0xF0) as u32).unwrap_or(0);
        tpr.max(isr)
    }

    /// Highest-priority IRR vector that is deliverable (above PPR, APIC and SVR enabled).
    ///
    /// Per the xAPIC spec the priority comparison is per vector CLASS (bits 7:4): every pending
    /// vector in the highest non-empty IRR class is eligible as long as that class is above PPR,
    /// and the highest vector within the class wins. (A class is only blocked when its class value
    /// is <= PPR; PPR itself is the highest in-service class.)
    pub fn pending_vector(&self) -> Option<u8> {
        if !self.enabled() || !self.svr_enabled() {
            return None;
        }
        let ppr = self.ppr();
        let top = Self::highest_bit(&self.irr)?;
        if (top & 0xF0) as u32 <= ppr {
            return None;
        }
        Some(top)
    }

    /// Move `v` from IRR to ISR (called when the backend injects it into the guest).
    pub fn accept_interrupt(&mut self, v: u8) -> bool {
        let word = (v / 32) as usize;
        let bit = 1u32 << (v % 32);
        if self.irr[word] & bit == 0 {
            return false;
        }
        self.irr[word] &= !bit;
        if !self.pic_mode {
            self.isr[word] |= bit;
        }
        true
    }

    /// Raise `v` in the IRR. `trigger` selects level-triggered (sets the TMR bit).
    pub fn set_irr(&mut self, v: u8, trigger: bool) {
        if v < 16 {
            return;
        }
        let word = (v / 32) as usize;
        let bit = 1u32 << (v % 32);
        self.irr[word] |= bit;
        if trigger {
            self.tmr[word] |= bit;
        }
    }

    /// End-of-interrupt: retire the highest-priority in-service vector.
    pub fn eoi(&mut self) {
        if let Some(v) = self.highest_isr() {
            let word = (v / 32) as usize;
            let bit = 1u32 << (v % 32);
            self.isr[word] &= !bit;
            self.tmr[word] &= !bit;
        }
    }

    /// Read one APIC register (by MMIO byte offset). `now_ns` advances the timer for the current
    /// count register.
    pub fn read(&mut self, offset: u32, now_ns: u64) -> u32 {
        let off = offset & 0xFFF;
        match off {
            0x020 => (self.id as u32) << 24,
            0x030 => self.ver(),
            0x080 => self.tpr,
            0x0a0 => self.ppr(),
            0x0d0 => self.ldr,
            0x0e0 => self.dfr,
            0x0f0 => self.svr,
            0x100..=0x170 => self.isr[((off - 0x100) / 0x10) as usize],
            0x180..=0x1f0 => self.tmr[((off - 0x180) / 0x10) as usize],
            0x200..=0x270 => self.irr[((off - 0x200) / 0x10) as usize],
            0x280 => self.esr,
            0x300 => self.icr_low,
            0x310 => self.icr_high,
            0x320 => self.lvt_timer,
            0x330 => self.lvt_thermal,
            0x340 => self.lvt_perf,
            0x350 => self.lvt_lint0,
            0x360 => self.lvt_lint1,
            0x370 => self.lvt_err,
            0x380 => self.init_count,
            0x390 => {
                self.advance_timer(now_ns);
                self.cur_count
            }
            0x3e0 => self.div_cfg,
            _ => 0,
        }
    }

    /// Write one APIC register (by MMIO byte offset). Returns an outgoing IPI when the write
    /// triggered one (ICR low dword).
    pub fn write(&mut self, offset: u32, val: u32, now_ns: u64) -> Option<Ipi> {
        let off = offset & 0xFFF;
        match off {
            0x080 => self.tpr = val & 0xFF,
            0x0b0 => self.eoi(),
            0x0d0 => self.ldr = val,
            0x0e0 => self.dfr = val,
            0x0f0 => self.svr = val & 0x1FF,
            0x280 => self.esr = 0,
            0x300 => {
                self.icr_low = val & !(1 << 12);
                return Some(Ipi {
                    dest: ((self.icr_high >> 24) & 0xff) as u8,
                    shorthand: ((val >> 18) & 3) as u8,
                    delivery: ((val >> 8) & 7) as u8,
                    vector: (val & 0xff) as u8,
                    level: (val & (1 << 14)) != 0,
                });
            }
            0x310 => self.icr_high = val,
            0x320 => {
                self.lvt_timer = val;
                if crate::envcfg::flag("EHYP_X86_TCG_TRACE") {
                    eprintln!("[x86-tcg] apic LVT_TIMER={:#x} (vec={:#x} mask={} mode={})", val, val & 0xff, (val >> 16) & 1, (val >> 17) & 3);
                }
            }
            0x330 => self.lvt_thermal = val | (1 << 16),
            0x340 => self.lvt_perf = val,
            0x350 => self.lvt_lint0 = val,
            0x360 => self.lvt_lint1 = val,
            0x370 => self.lvt_err = val,
            0x380 => {
                if crate::envcfg::flag("EHYP_X86_TCG_TRACE") {
                    eprintln!("[x86-tcg] apic TIMER_INIT_COUNT={:#x} div_cfg={:#x} now={}", val, self.div_cfg, now_ns);
                }
                self.init_count = val;
                if val == 0 {
                    self.cur_count = 0;
                    self.timer_running = false;
                } else {
                    self.cur_count = val;
                    self.timer_running = true;
                    self.timer_last_ns = now_ns;
                }
            }
            0x3e0 => {
                self.div_cfg = val;
                if crate::envcfg::flag("EHYP_X86_TCG_TRACE") {
                    eprintln!("[x86-tcg] apic DIV_CFG={:#x} -> div {}", val, divide_value(val));
                }
            }
            _ => {}
        }
        None
    }

    /// Advance the APIC timer to `now_ns`; returns true when a timer interrupt was raised into IRR.
    pub fn advance_timer(&mut self, now_ns: u64) -> bool {
        if !self.timer_running {
            return false;
        }
        let elapsed = now_ns.saturating_sub(self.timer_last_ns);
        if elapsed == 0 {
            return false;
        }
        self.timer_last_ns = now_ns;
        let div = divide_value(self.div_cfg) as u128;
        let ticks = (elapsed as u128) * ((APIC_BUS_HZ as u128) / div) / 1_000_000_000u128;
        if ticks == 0 {
            return false;
        }
        if ticks < self.cur_count as u128 {
            self.cur_count -= ticks as u32;
            return false;
        }
        let mode = (self.lvt_timer >> 17) & 3;
        let masked = self.lvt_timer & (1 << 16) != 0;
        let vec = (self.lvt_timer & 0xff) as u8;
        if mode == 1 {
            // periodic: reload and keep running
            let period = self.init_count.max(1) as u128;
            let over = ticks - self.cur_count as u128;
            let rem = over % period;
            self.cur_count = if rem == 0 { period as u32 } else { (period - rem) as u32 };
        } else {
            self.cur_count = 0;
            self.timer_running = false;
        }
        if !masked && vec >= 16 {
            if crate::envcfg::flag("EHYP_X86_TCG_TRACE") {
                static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
                if N.fetch_add(1, std::sync::atomic::Ordering::Relaxed) < 20 {
                    eprintln!("[x86-tcg] apic timer fire vec={:#x} elapsed={}ns init={:#x} div={} mode={} now={}", vec, elapsed, self.init_count, div, mode, now_ns);
                }
            }
            self.set_irr(vec, false);
            return true;
        }
        false
    }

    /// Time in nanoseconds until the timer next expires, if one is armed.
    pub fn next_timer_deadline_ns(&self, now_ns: u64) -> Option<u64> {
        if !self.timer_running || self.cur_count == 0 {
            return None;
        }
        let div = divide_value(self.div_cfg) as u128;
        let ticks_per_ns = (APIC_BUS_HZ as u128) / div / 1_000_000_000u128;
        // Use the full precision formula to avoid a zero rate for large divisors.
        let ns = (self.cur_count as u128) * 1_000_000_000u128 * div / (APIC_BUS_HZ as u128);
        let _ = ticks_per_ns;
        Some(now_ns.saturating_add(ns as u64))
    }

    /// Reconstruct a LAPIC from the 1024-byte xAPIC register page (snapshot / `set_lapic`).
    pub fn from_state(state: &LapicState, is_bsp: bool, now_ns: u64) -> Self {
        let g = |off: usize| -> u32 {
            u32::from_le_bytes([
                state.regs[off],
                state.regs[off + 1],
                state.regs[off + 2],
                state.regs[off + 3],
            ])
        };
        let mut l = Lapic::new(((g(0x20) >> 24) & 0xff) as u8, is_bsp);
        l.tpr = g(0x80) & 0xFF;
        l.ldr = g(0xd0);
        l.dfr = g(0xe0);
        l.svr = g(0xf0) & 0x1FF;
        for i in 0..8 {
            l.isr[i] = g(0x100 + i * 0x10);
            l.tmr[i] = g(0x180 + i * 0x10);
            l.irr[i] = g(0x200 + i * 0x10);
        }
        l.esr = g(0x280);
        l.icr_low = g(0x300) & !(1 << 12);
        l.icr_high = g(0x310);
        l.lvt_timer = g(0x320);
        l.lvt_thermal = g(0x330);
        l.lvt_perf = g(0x340);
        l.lvt_lint0 = g(0x350);
        l.lvt_lint1 = g(0x360);
        l.lvt_err = g(0x370);
        l.init_count = g(0x380);
        l.cur_count = g(0x390);
        l.div_cfg = g(0x3e0);
        l.timer_running = l.init_count != 0 && l.cur_count != 0;
        l.timer_last_ns = now_ns;
        l
    }

    /// Serialize the xAPIC register page (1024 bytes) for snapshots / `get_lapic`.
    pub fn to_state(&self) -> LapicState {
        let mut regs = [0u8; 1024];
        let put = |regs: &mut [u8; 1024], off: usize, v: u32| {
            regs[off..off + 4].copy_from_slice(&v.to_le_bytes());
        };
        put(&mut regs, 0x20, (self.id as u32) << 24);
        put(&mut regs, 0x30, self.ver());
        put(&mut regs, 0x80, self.tpr);
        put(&mut regs, 0xa0, self.ppr());
        put(&mut regs, 0xd0, self.ldr);
        put(&mut regs, 0xe0, self.dfr);
        put(&mut regs, 0xf0, self.svr);
        for i in 0..8 {
            put(&mut regs, 0x100 + i * 0x10, self.isr[i]);
            put(&mut regs, 0x180 + i * 0x10, self.tmr[i]);
            put(&mut regs, 0x200 + i * 0x10, self.irr[i]);
        }
        put(&mut regs, 0x280, self.esr);
        put(&mut regs, 0x300, self.icr_low);
        put(&mut regs, 0x310, self.icr_high);
        put(&mut regs, 0x320, self.lvt_timer);
        put(&mut regs, 0x330, self.lvt_thermal);
        put(&mut regs, 0x340, self.lvt_perf);
        put(&mut regs, 0x350, self.lvt_lint0);
        put(&mut regs, 0x360, self.lvt_lint1);
        put(&mut regs, 0x370, self.lvt_err);
        put(&mut regs, 0x380, self.init_count);
        put(&mut regs, 0x390, self.cur_count);
        put(&mut regs, 0x3e0, self.div_cfg);
        LapicState { regs }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn priority_and_irr_delivery() {
        let mut l = Lapic::new(0, true);
        // APIC id in the xAPIC ID register is bits 31:24.
        assert_eq!(l.read(0x20, 0), 0);
        let mut l1 = Lapic::new(3, false);
        assert_eq!(l1.read(0x20, 0), 3 << 24);
        // SVR reset has enable bit clear -> nothing deliverable.
        assert!(l.pending_vector().is_none());
        l.write(0xf0, 0x1ff, 0); // enable + spurious 0xff
        l.set_irr(0x30, false);
        l.set_irr(0x24, false);
        // Highest vector wins.
        assert_eq!(l.pending_vector(), Some(0x30));
        l.accept_interrupt(0x30);
        assert_eq!(l.highest_isr(), Some(0x30));
        // PPR is now 0x30; 0x24 (class 0x20) is blocked.
        assert_eq!(l.ppr(), 0x30);
        assert!(l.pending_vector().is_none());
        l.eoi();
        assert_eq!(l.ppr(), 0);
        assert_eq!(l.pending_vector(), Some(0x24));
        // TPR blocks vectors of lower or equal priority (class <= TPR).
        l.write(0x80, 0x30, 0);
        assert!(l.pending_vector().is_none());
        l.write(0x80, 0x20, 0);
        assert!(l.pending_vector().is_none(), "class 0x20 is masked by TPR 0x20");
        l.write(0x80, 0x10, 0);
        assert_eq!(l.pending_vector(), Some(0x24));
        // Within a class the highest vector wins and the whole class is eligible above PPR.
        l.write(0x80, 0, 0);
        l.accept_interrupt(0x24);
        l.eoi();
        l.set_irr(0x21, false);
        l.set_irr(0x2f, false);
        l.write(0x80, 0x10, 0);
        assert_eq!(l.pending_vector(), Some(0x2f));
        l.write(0x80, 0x20, 0);
        assert!(l.pending_vector().is_none());
        // Masking the APIC (APICBASE.EN=0) blocks delivery.
        l.apic_base &= !(1 << 11);
        assert!(l.pending_vector().is_none());
    }

    #[test]
    fn timer_oneshot_and_periodic() {
        let mut l = Lapic::new(0, true);
        l.write(0xf0, 0x1ff, 0);
        // one-shot, vector 0x40, divide by 1 (0xb), initial count 1000 = 1000 ns at 1 GHz.
        l.write(0x320, 0x40, 0);
        l.write(0x3e0, 0xb, 0);
        l.write(0x380, 1000, 0);
        assert_eq!(l.next_timer_deadline_ns(0), Some(1000));
        assert!(!l.advance_timer(500));
        assert_eq!(l.read(0x390, 500), 500);
        assert!(l.advance_timer(1000));
        assert_eq!(l.pending_vector(), Some(0x40));
        assert_eq!(l.read(0x390, 2000), 0);
        assert!(!l.advance_timer(3000));
        // Masked timer counts but raises no interrupt.
        l.accept_interrupt(0x40);
        l.eoi();
        l.write(0x320, (1 << 16) | 0x41, 0);
        l.write(0x380, 100, 0);
        assert!(!l.advance_timer(200));
        assert!(l.pending_vector().is_none());
        // periodic mode (bits 17-18 = 1), vector 0x42, period 1000 ns, armed at t=1000.
        l.write(0x320, (1 << 17) | 0x42, 1000);
        l.write(0x380, 1000, 1000);
        assert!(l.advance_timer(2000));
        assert_eq!(l.pending_vector(), Some(0x42));
        l.accept_interrupt(0x42);
        l.eoi();
        // 500 ns into the next period: 500 left, no fire.
        assert!(!l.advance_timer(2500));
        assert_eq!(l.read(0x390, 2500), 500);
        assert!(l.advance_timer(3000));
        assert_eq!(l.pending_vector(), Some(0x42));
    }

    #[test]
    fn icr_write_decodes_ipi_and_shorthand() {
        let mut l = Lapic::new(0, true);
        l.write(0x310, 2 << 24, 0); // dest APIC id 2
        let ipi = l.write(0x300, 0x0000_4000 | (5 << 8) | 0x20, 0).unwrap(); // INIT, level assert
        assert_eq!(ipi.dest, 2);
        assert_eq!(ipi.delivery, 5);
        assert_eq!(ipi.level, true);
        let ipi = l.write(0x300, (3 << 18) | 0x41, 0).unwrap(); // shorthand all-excluding-self
        assert_eq!(ipi.shorthand, 3);
        assert_eq!(ipi.delivery, 0);
        assert_eq!(ipi.vector, 0x41);
        // Reading ICR low never reports "send pending" (we complete synchronously).
        assert_eq!(l.read(0x300, 0) & (1 << 12), 0);
    }

    #[test]
    fn state_roundtrip_preserves_registers() {
        let mut l = Lapic::new(5, false);
        l.write(0xf0, 0x1ff, 0);
        l.write(0x80, 0x50, 0);
        l.write(0x320, 0x43, 0);
        l.write(0x3e0, 0x3, 0);
        l.write(0x380, 12345, 0);
        l.set_irr(0x43, true);
        let st = l.to_state();
        let mut r = Lapic::from_state(&st, false, 0);
        assert_eq!(r.id, 5);
        assert_eq!(r.tpr, 0x50);
        assert_eq!(r.svr, 0x1ff);
        assert_eq!(r.lvt_timer, 0x43);
        assert_eq!(r.div_cfg, 0x3);
        assert_eq!(r.init_count, 12345);
        assert_eq!(r.cur_count, 12345);
        let bit = 1u32 << 3; // 0x43 % 32, word 0x43 / 32 = 2
        assert_eq!(r.tmr[2] & bit, bit);
        assert!(r.pending_vector().is_none()); // TPR 0x50 blocks 0x43
        r.write(0x80, 0, 0);
        assert_eq!(r.pending_vector(), Some(0x43));
    }

    #[test]
    fn divide_config_table() {
        assert_eq!(divide_value(0xB), 1);
        assert_eq!(divide_value(0x3), 16);
        assert_eq!(divide_value(0x8), 32);
        assert_eq!(divide_value(0x9), 64);
        assert_eq!(divide_value(0xA), 128);
        assert_eq!(divide_value(0x0), 2);
        assert_eq!(divide_value(0x1), 4);
        assert_eq!(divide_value(0x2), 8);
    }
}
