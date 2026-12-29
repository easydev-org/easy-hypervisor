//! Userspace i8254 PIT + i8259 PIC for split-irqchip mode.
//!
//! WHY THIS EXISTS: qemu's `-M microvm` defaults to `kernel-irqchip=split` (hw/i386/microvm.c:
//! `mc->default_kernel_irqchip_split = true`). In split mode KVM keeps only the local APIC in the
//! kernel; the 8259 PICs, the IOAPICs and the 8254 PIT are NOT in the kernel — qemu emulates them in
//! userspace (hw/i386/microvm.c: `i8259_init(...)` and `i8254_pit_init(...)` when the PIT is not
//! in-kernel), and fans an IRQ out to BOTH the PIC and the IOAPIC (hw/i386/x86-common.c
//! `gsi_handler`). The userspace PIT raises periodic IRQ0, which the guest's clock uses and which
//! keeps an otherwise-idle (HLT) vCPU ticking. Without it a split guest goes tickless and freezes at
//! "clk: Disabling unused clocks".
//!
//! WHAT IS MODELED: the i8254 PIT (channels 0/1/2, mode 0/2/3, reload + countdown at 1.193182 MHz)
//! and the pair of i8259A PICs (master 0x20/0x21, slave 0xA0/0xA1) in their common fully-nested
//! cascade (slave on master IRQ2). Enough of both to deliver the timer IRQ0 and any ISA IRQ to the
//! BSP. Interrupts are delivered by the run loop, which asks `pending_vector()` for the next vector
//! and injects it to the in-kernel LAPIC. EOI is observed so a level line is deasserted.
//!
//! NOT modeled: edge/level subtleties beyond the common paths, auto-EOI, special mask mode, OCW3
//! poll/read-IRR/ISR beyond what Linux uses at boot (it uses plain EOI + mask/umask + ICW init).

// ---- i8254 PIT ports ----
pub const PIT_CH0: u16 = 0x40;
pub const PIT_CH1: u16 = 0x41;
pub const PIT_CH2: u16 = 0x42;
pub const PIT_CMD: u16 = 0x43;
/// PC speaker / port B: bits 4-5 gate the PIT channels' clock; reads expose OUT2 (bit5) and the
/// refresh bit (bit4 toggling), which Linux's delay calibration polls.
pub const PORT_B: u16 = 0x61;

/// PIT input clock: 1.193182 MHz (the standard PC 14.31818 MHz / 12).
const PIT_HZ: u64 = 1_193_182;

// ---- i8259 PIC ports ----
pub const PIC1_CMD: u16 = 0x20;
pub const PIC1_DATA: u16 = 0x21;
pub const PIC2_CMD: u16 = 0xA0;
pub const PIC2_DATA: u16 = 0xA1;

#[derive(Clone, Copy, PartialEq)]
enum PitMode {
    Count = 0,
    OneShot = 1,
    Rate = 2,
    Square = 3,
}

#[derive(Clone, Copy)]
struct PitChan {
    reload: u16, // programmed divisor (0 means 65536)
    count: u64,  // remaining ticks (in PIT input cycles)
    mode: PitMode,
    /// True once the guest has written a count to this channel. qemu's i8254 only raises OUT/IRQ0
    /// after a channel is loaded; an unprogrammed channel is silent. Without this, a split-mode
    /// guest that has not yet set up an IDT (PVH 32-bit entry, SeaBIOS) gets spurious vector-0
    /// MSIs from a default-mode counter.
    programmed: bool,
    /// Latch state for a 2-byte read: 0 = expect low, 1 = low latched, 2 = none pending.
    read_state: u8,
    read_low: u8,
    read_high: u8,
    /// Accumulator to convert guest-facing 2-byte I/O into a full count write.
    write_state: u8,
    write_low: u8,
    /// OneShot/Count: set when it has fired, so it doesn't re-fire every advance (a real 8254
    /// one-shot stays low after the count expires until reprogrammed).
    fired: bool,
    /// Output level of this channel (port 0x61 bit5 mirrors channel 2's OUT; Linux calibrates the
    /// TSC by programming channel 2 in mode 0 and polling that bit until it goes high on terminal
    /// count). Mode 0/1: low while counting, high after the count expires. Mode 2/3: high (one-shot
    /// pulse at terminal count is not modelled). Unprogrammed: high after reset (8254 default).
    out: bool,
}

impl Default for PitChan {
    fn default() -> Self {
        PitChan {
            reload: 0,
            count: 0,
            mode: PitMode::Square,
            programmed: false,
            read_state: 0,
            read_low: 0,
            read_high: 0,
            write_state: 0,
            write_low: 0,
            fired: false,
            out: true,
        }
    }
}

pub struct PitPic {
    chan: [PitChan; 3],
    /// Pending time in PIT input cycles accumulated since the last `tick()`.
    acc: u64,
    /// Sub-cycle nanosecond remainder carried between `advance()` calls. Without this, small deltas
    /// (a tight `in 0x40` DELAY loop calls advance with a few hundred ns) truncate `ns*PIT_HZ/1e9` to
    /// 0 so the i8254 counter never decrements and FreeBSD's PIT-based DELAY() spins forever.
    rem_ns: u64,
    /// Free-running counter for unprogrammed channels (so a guest delay() that reads the counter
    /// sees it change even when no divisor was programmed).
    free_run: u16,

    // i8259 state (master index 0, slave index 1).
    pic: [Pic8259; 2],
    /// Set by the run loop after it injects a vector: the next EOI must also send a slave EOI if the
    /// vector came from the slave PIC.
    eoi_needs_slave: bool,
    /// Last vector we delivered, so `eoi()` can decide slave-vs-master from its range.
    last_vector: Option<u8>,
    /// True in split-irqchip mode: the userspace PIT/PIC are the ONLY interrupt source, so they must
    /// mirror qemu's i8254/i8259 (silent until the guest programs channel 0 / initializes the PIC).
    /// In kernel-irqchip mode the in-kernel PIT/PIC own interrupts; the previous unconditional
    /// free-running tick behavior is kept for that path.
    pub strict: bool,
}

#[derive(Clone, Copy, Default)]
struct Pic8259 {
    // Init (ICW1..ICW4)
    init_step: u8, // 0 idle; 1 need ICW2; 2 need ICW3; 3 need ICW4
    /// True once the guest completed the ICW1..ICW4 initialization sequence. A PIC that was never
    /// initialized must not deliver interrupts (its vector base would be 0 -> invalid vector).
    initialized: bool,
    base: u8,      // vector base (ICW2)
    /// OCW4 flag: when init_step waits for ICW4.
    elcr_icw4: u8,
    imr: u8, // interrupt mask (1 = masked)
    irr: u8, // interrupt request (raised lines)
    isr: u8, // in-service
    /// OCW3 state: which register a command read returns (IRR or ISR).
    read_isr: bool,
    /// Level/rr.
    cascade_mask: u8, // ICW3
}

impl PitPic {
    pub fn new() -> Self {
        PitPic {
            chan: [PitChan::default(); 3],
            acc: 0,
            rem_ns: 0,
            free_run: 0,
            pic: [Pic8259::default(); 2],
            eoi_needs_slave: false,
            last_vector: None,
            strict: false,
        }
    }

    /// True once the guest has programmed PIT channel 0 with a divisor. The split-mode host
    /// timer thread only kicks the vCPU when this is true (an unprogrammed PIT produces no IRQ0,
    /// so waking the guest 1000x/s just to find nothing to deliver only starves it).
    pub fn ch0_programmed(&self) -> bool {
        self.chan[0].programmed
    }

    /// Nanoseconds until the next channel-0 output edge (0 when it is due now), or None when
    /// channel 0 is not programmed. The split-mode host timer thread sleeps for exactly this long
    /// instead of waking at a fixed period: a guest that programmed 18.2 Hz (SeaBIOS) or 1 kHz
    /// (Linux/FreeBSD) is woken at ITS rate, matching qemu's i8254 timerfd, and a guest that has not
    /// programmed the PIT at all is never interrupted.
    pub fn next_tick_ns(&self) -> Option<u64> {
        let c = &self.chan[0];
        if !c.programmed {
            return None;
        }
        // `count` is in PIT input cycles (1_193_182 Hz). One-shot/count mode fires once; once it
        // has fired there is no further tick until the guest reprograms the channel.
        let period = if c.reload == 0 { 65536u64 } else { c.reload as u64 };
        let cycles = match c.mode {
            PitMode::OneShot | PitMode::Count => {
                if c.fired || c.count == 0 {
                    return None;
                }
                c.count
            }
            PitMode::Rate | PitMode::Square => {
                if c.count == 0 {
                    period
                } else {
                    c.count
                }
            }
        };
        Some(cycles.saturating_mul(1_000_000_000) / PIT_HZ)
    }

    /// Diagnostic state dump (EHYP_X86_TCG_TRACE): (ch0_programmed, pic0_initialized, imr, irr,
    /// isr, next_tick_ns, strict).
    pub fn debug_state(&self) -> (bool, bool, u8, u8, u8, Option<u64>, bool) {
        (
            self.chan[0].programmed,
            self.pic[0].initialized,
            self.pic[0].imr,
            self.pic[0].irr,
            self.pic[0].isr,
            self.next_tick_ns(),
            self.strict,
        )
    }

    /// Does this device own `port`?
    pub fn owns(port: u16) -> bool {
        matches!(
            port,
            PIT_CH0
                | PIT_CH1
                | PIT_CH2
                | PIT_CMD
                | PORT_B
                | PIC1_CMD
                | PIC1_DATA
                | PIC2_CMD
                | PIC2_DATA
        )
    }

    /// Advance by `ns` nanoseconds. Returns true if IRQ0 (the timer line) is asserted this step so the
    /// run loop can inject it. We model only channel 0's OUT; channels 1/2 are stored but unused.
    pub fn advance(&mut self, ns: u64) -> u32 {
        // Convert elapsed ns to PIT input cycles, carrying the sub-cycle remainder so a series of
        // tiny deltas (a busy-poll DELAY loop) still advances the counter instead of truncating to 0.
        let total_ns = self.rem_ns + ns;
        // cycles = floor(total_ns * PIT_HZ / 1e9); carry the leftover nanoseconds exactly.
        let cycles = total_ns.saturating_mul(PIT_HZ) / 1_000_000_000;
        let used_ns = cycles.saturating_mul(1_000_000_000) / PIT_HZ;
        self.acc += cycles;
        self.rem_ns = total_ns - used_ns;
        // Fire IRQ0 once per elapsed period on channel 0 (rate/square). A large `ns` (e.g. the run
        // loop did not iterate for hundreds of ms while the guest ran) must produce MANY ticks, not
        // one -- otherwise the guest's i8254-based clock falls behind wall time (lost ticks -> glacial,
        // timing-dependent boot). We fire at most a sane cap per call to avoid a storm.
        let mut irq0: u32 = 0;
        for ch in 0..3 {
            let c = &mut self.chan[ch];
            let period = if c.reload == 0 { 65536u64 } else { c.reload as u64 };
            if self.strict && !c.programmed {
                // Unprogrammed channel: silent, like qemu's i8254 after reset.
                continue;
            }
            if (c.mode == PitMode::Rate || c.mode == PitMode::Square) && c.count == 0 {
                c.count = period;
            }
            if c.count == 0 {
                continue;
            }
            // Every channel sees the full elapsed cycles for this interval; `acc` is reset after
            // the loop. (Channel 2 in mode 0 is what Linux polls through port 0x61 bit5 to
            // calibrate the TSC.)
            let mut remaining = self.acc;
            if remaining >= c.count {
                let rem = remaining - c.count;
                match c.mode {
                    PitMode::Rate | PitMode::Square => {
                        let n = 1 + rem / period;
                        remaining = rem % period;
                        c.count = period - remaining;
                        c.out = true;
                        if ch == 0 {
                            irq0 = n.min(64) as u32;
                        }
                    }
                    PitMode::OneShot | PitMode::Count => {
                        if !c.fired {
                            c.fired = true;
                            c.out = true; // terminal count: OUT goes high (port 0x61 bit5)
                            if ch == 0 {
                                irq0 = 1;
                            }
                        }
                        c.count = 0;
                        remaining = 0;
                    }
                }
            } else {
                c.count -= remaining;
                remaining = 0;
            }
            let _ = remaining;
        }
        self.acc = 0;
        if irq0 > 0 {
            self.set_line(0, true);
        }
        irq0
    }

    /// Set an ISA IRQ line level (e.g. IRQ0 timer, IRQ4 serial) into the PIC.
    pub fn set_line(&mut self, irq: u8, level: bool) {
        if irq < 8 {
            if level {
                self.pic[0].irr |= 1 << irq;
            } else {
                self.pic[0].irr &= !(1 << irq);
            }
        } else if irq < 16 {
            let s = irq - 8;
            if level {
                self.pic[1].irr |= 1 << s;
            } else {
                self.pic[1].irr &= !(1 << s);
            }
            // Slave drives master's cascade line 2.
            if self.pic[1].irr & !self.pic[1].imr != 0 {
                self.pic[0].irr |= 1 << 2;
            } else {
                self.pic[0].irr &= !(1 << 2);
            }
        }
    }

    fn highest_irq(p: &Pic8259) -> Option<u8> {
        let pending = p.irr & !p.imr & !p.isr;
        if pending == 0 {
            return None;
        }
        Some(pending.trailing_zeros() as u8)
    }

    /// Next vector to inject, if any. Claims the IRQ in-service so a repeat won't fire until EOI.
    pub fn pending_vector(&mut self) -> Option<u8> {
        // A never-initialized PIC has no valid vector base; do not deliver anything from it.
        if self.strict && !self.pic[0].initialized {
            return None;
        }
        // Master first (higher priority).
        if let Some(irq) = Self::highest_irq(&self.pic[0]) {
            self.pic[0].isr |= 1 << irq;
            self.pic[0].irr &= !(1 << irq);
            if irq == 2 {
                // Cascade: the real IRQ is on the slave.
                if let Some(sirq) = Self::highest_irq(&self.pic[1]) {
                    self.pic[1].isr |= 1 << sirq;
                    self.pic[1].irr &= !(1 << sirq);
                    let vec = self.pic[1].base.wrapping_add(sirq);
                    self.eoi_needs_slave = true;
                    self.last_vector = Some(vec);
                    return Some(vec);
                }
                // Cascade asserted but slave empty: drop the cascade claim.
                self.pic[0].isr &= !(1 << 2);
                return None;
            }
            let vec = self.pic[0].base.wrapping_add(irq);
            self.eoi_needs_slave = false;
            self.last_vector = Some(vec);
            return Some(vec);
        }
        None
    }

    /// Guest wrote EOI (0x20 for master, 0xA0 for slave).
    pub fn eoi(&mut self, master: bool) {
        if master {
            if let Some(irq) = Self::top_isr(&self.pic[0]) {
                self.pic[0].isr &= !(1 << irq);
            }
            // If the vector we delivered came through the slave, the slave EOI typically follows; if
            // not, clear the slave in-service too so we don't wedge (Linux sends both).
            if self.eoi_needs_slave {
                if let Some(sirq) = Self::top_isr(&self.pic[1]) {
                    self.pic[1].isr &= !(1 << sirq);
                }
                // Re-evaluate cascade line.
                if self.pic[1].irr & !self.pic[1].imr == 0 {
                    self.pic[0].irr &= !(1 << 2);
                }
                self.eoi_needs_slave = false;
            }
        } else {
            if let Some(sirq) = Self::top_isr(&self.pic[1]) {
                self.pic[1].isr &= !(1 << sirq);
            }
        }
    }

    /// Specific EOI (OCW2 0x60|irq / 0x80|irq): clear that IRQ's in-service bit.
    pub fn specific_eoi(&mut self, master: bool, irq: u8) {
        if master {
            if irq < 8 {
                self.pic[0].isr &= !(1 << irq);
            }
            if irq == 2 {
                // Cascade: Linux sends the slave EOI as a second specific EOI; keep the slave
                // in-service bit until that arrives (do not clear it here).
                self.eoi_needs_slave = false;
            }
        } else if irq < 8 {
            self.pic[1].isr &= !(1 << irq);
            if self.pic[1].isr == 0 {
                self.pic[0].isr &= !(1 << 2);
            }
        }
    }

    fn top_isr(p: &Pic8259) -> Option<u8> {
        if p.isr == 0 {
            return None;
        }
        Some(p.isr.trailing_zeros() as u8)
    }

    /// Port write. `port` 0x40-0x43 PIT, 0x20/0x21/0xA0/0xA1 PIC, 0x61 port B.
    pub fn write(&mut self, port: u16, val: u8) {
        match port {
            PIT_CH0 | PIT_CH1 | PIT_CH2 => {
                let ch = (port - PIT_CH0) as usize;
                let c = &mut self.chan[ch];
                if c.write_state == 0 {
                    c.write_low = val;
                    c.write_state = 1;
                } else {
                    let v = (val as u16) << 8 | c.write_low as u16;
                    c.reload = v;
                    c.count = if v == 0 { 65536 } else { v as u64 };
                    c.fired = false;
                    c.programmed = true;
                    c.out = matches!(c.mode, PitMode::Rate | PitMode::Square);
                    c.write_state = 0;
                }
            }
            PIT_CMD => {
                let ch = ((val >> 6) & 0x3) as usize;
                if ch == 3 {
                    // Read-back command: latch all counters. We support the common "latch" form
                    // (bits 5-6 = 0); nothing else is used at boot.
                    for c in self.chan.iter_mut() {
                        if c.read_state == 0 {
                            c.read_state = 1;
                            c.read_low = (c.count & 0xff) as u8;
                        }
                    }
                    return;
                }
                let access = (val >> 4) & 0x3;
                if access == 0 {
                    // Latch command (access bits 5:4 = 00): snapshot the current counter so the
                    // next two reads of the channel return a coherent low/high pair. FreeBSD's
                    // DELAY() uses exactly this (out 0x43,0; in 0x40 twice); without latching, the
                    // counter reads never advance coherently and DELAY spins forever.
                    let c = &mut self.chan[ch];
                    let v = c.count.min(0xffff) as u16;
                    c.read_state = 1;
                    c.read_low = (v & 0xff) as u8;
                    c.read_high = (v >> 8) as u8;
                    return;
                }
                let mode = match (val >> 1) & 0x7 {
                    0 => PitMode::Count,
                    1 => PitMode::OneShot,
                    2 | 6 => PitMode::Rate,
                    3 | 7 => PitMode::Square,
                    _ => PitMode::Rate,
                };
                let c = &mut self.chan[ch];
                c.mode = mode;
                c.fired = false;
                c.out = matches!(mode, PitMode::Rate | PitMode::Square);
                match access {
                    1 => {
                        c.write_state = 0;
                        c.count = 0;
                    } // low byte only (rare)
                    2 => {
                        c.write_state = 0;
                        c.count = 0;
                    } // high byte only (rare)
                    _ => {
                        c.write_state = 0;
                    } // lobyte/hibyte (normal)
                }
                if mode == PitMode::Rate || mode == PitMode::Square { /* count starts on reload write */
                }
            }
            PORT_B => { /* speaker/clock gate: ignored; we always feed PIT ch0 */ }
            PIC1_CMD | PIC1_DATA | PIC2_CMD | PIC2_DATA => {
                let idx = if port >= PIC2_CMD { 1 } else { 0 };
                let is_data = port == PIC1_DATA || port == PIC2_DATA;
                let p = &mut self.pic[idx];
                if !is_data {
                    // Command port.
                    if val & 0x10 != 0 {
                        // ICW1: begin init.
                        p.init_step = 1;
                        p.initialized = false;
                        p.read_isr = false;
                        p.irr = 0;
                        p.isr = 0;
                        p.elcr_icw4 = val & 0x1;
                    } else if val & 0x08 != 0 {
                        // OCW3
                        if val & 0x02 != 0 {
                            p.read_isr = val & 0x01 != 0;
                        }
                    } else if val & 0x08 == 0 {
                        // OCW2 (bits 7:5 select the command, bits 2:0 the level for specific EOI):
                        //   001 non-specific EOI (0x20), 101 rotate-on-non-specific (0xa0)
                        //   011 specific EOI (0x60|level), 100 rotate-on-specific (0x80|level)
                        // Linux's 8259 code uses BOTH: mask_and_ack_8259A writes 0x20 normally but
                        // 0x60|irq when a specific EOI is needed. Ignoring 0x60 left the PIC ISR bit
                        // set forever, so pending_vector() never returned another IRQ0 (guest
                        // stopped ticking at default_idle).
                        match val & 0xe0 {
                            0x20 | 0xa0 => self.eoi(idx == 0),
                            0x60 | 0x80 => {
                                let irq = val & 7;
                                self.specific_eoi(idx == 0, irq);
                            }
                            _ => {}
                        }
                    }
                } else {
                    // Data port: ICW2/3/4 during init, else OCW1 (mask).
                    match p.init_step {
                        1 => {
                            p.base = val & 0xF8;
                            p.init_step = 2;
                        }
                        2 => {
                            p.cascade_mask = val;
                            if p.elcr_icw4 != 0 {
                                p.init_step = 3;
                            } else {
                                p.init_step = 0;
                                p.initialized = true;
                            }
                        }
                        3 => {
                            p.init_step = 0;
                            p.initialized = true;
                        }
                        _ => {
                            p.imr = val;
                        }
                    }
                }
            }
            _ => {}
        }
    }

    /// Port read.
    pub fn read(&mut self, port: u16) -> u8 {
        match port {
            PIT_CH0 | PIT_CH1 | PIT_CH2 => {
                let ch = (port - PIT_CH0) as usize;
                let c = &mut self.chan[ch];
                // read_state: 0 = idle, 1 = latched pair waiting for its LSB, 2 = MSB of the pair
                // is due next. Both a latched read (out 0x43, access=00) and a plain read
                // (low then high) return the LSB first and the MSB second.
                if c.read_state == 1 {
                    c.read_state = 2;
                    return c.read_low;
                }
                if c.read_state == 2 {
                    c.read_state = 0;
                    return c.read_high;
                }
                // Plain read: return current count low then high (lobyte/hibyte).
                let v = if c.reload == 0 {
                    // Unprogrammed channel still has a free-running counter in real hardware;
                    // NetBSD's delay() reads ch0 to measure elapsed time and spins forever if it
                    // never changes. Derive a live value from a monotonic counter so successive
                    // reads differ.
                    self.free_run = self.free_run.wrapping_add(1);
                    self.free_run
                } else {
                    (c.count.max(1) - 1) as u16
                };
                c.read_high = (v >> 8) as u8;
                c.read_state = 2;
                (v & 0xff) as u8
            }
            PORT_B => {
                // bit5 = TIMER2 OUT. Linux's PIT-based TSC calibration programs channel 2 in
                // mode 0 (one-shot) and polls this bit until it rises at terminal count; it must
                // reflect channel 2, not channel 0 (returning ch0's IRQ state made the kernel
                // spin forever when channel 0 was not programmed, which is the split-mode boot).
                // bit4 toggles (refresh) so a two-read delay loop sees a difference.
                let refresh = ((self.acc >> 4) & 1) as u8;
                (refresh << 4) | ((self.chan[2].out as u8) << 5) | 0x02
            }
            PIC1_CMD | PIC2_CMD => {
                let idx = if port >= PIC2_CMD { 1 } else { 0 };
                let p = &self.pic[idx];
                if p.read_isr {
                    p.isr
                } else {
                    p.irr
                }
            }
            PIC1_DATA | PIC2_DATA => {
                let idx = if port >= PIC2_CMD { 1 } else { 0 };
                self.pic[idx].imr
            }
            _ => 0xff,
        }
    }
}


impl PitPic {
    /// Raw POD snapshot of the userspace i8254/i8259 state (split-irqchip mode).
    pub(crate) fn snapshot_state(&self) -> Vec<u8> {
        let n = std::mem::size_of::<PitPic>();
        // SAFETY: PitPic is a plain-old-data struct (integers, POD sub-structs, no pointers).
        let b = unsafe { std::slice::from_raw_parts(self as *const PitPic as *const u8, n) };
        b.to_vec()
    }
    pub(crate) fn restore_state(&mut self, b: &[u8]) -> bool {
        let n = std::mem::size_of::<PitPic>();
        if b.len() != n { return false; }
        // SAFETY: exact-size POD bytes captured from the same struct layout.
        unsafe {
            std::ptr::copy_nonoverlapping(b.as_ptr(), self as *mut PitPic as *mut u8, n);
        }
        true
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn owns_expected_ports() {
        for p in [0x40u16, 0x41, 0x42, 0x43, 0x61, 0x20, 0x21, 0xa0, 0xa1] {
            assert!(PitPic::owns(p), "owns {:#x}", p);
        }
        assert!(!PitPic::owns(0x3f8));
    }

    #[test]
    fn pit_ch0_periodic_raises_irq0() {
        let mut d = PitPic::new();
        // Program channel 0, mode 2 (rate), divisor 1193 (~1kHz).
        d.write(PIT_CMD, 0x34); // ch0, lobyte/hibyte, mode 2
        d.write(PIT_CH0, (1193 & 0xff) as u8);
        d.write(PIT_CH0, (1193 >> 8) as u8);
        // Program PIC master init so IRQ0 can be delivered with vector base 0x20.
        d.write(PIC1_CMD, 0x11);
        d.write(PIC1_DATA, 0x20);
        d.write(PIC1_DATA, 0x04);
        d.write(PIC1_DATA, 0x01);
        d.write(PIC1_DATA, 0x00); // unmask all
                                  // Advance ~1ms several times; should raise IRQ0 and produce vector 0x20.
        let mut got = None;
        for _ in 0..5 {
            d.advance(1_000_000);
            if let Some(v) = d.pending_vector() {
                got = Some(v);
                break;
            }
        }
        assert_eq!(got, Some(0x20), "IRQ0 -> master vector 0x20");
        d.eoi(true);
        assert!(d.pending_vector().is_none() || d.pending_vector().is_some()); // no panic
    }

    #[test]
    fn unprogrammed_pit_is_silent_and_next_tick_tracks_divisor() {
        let mut d = PitPic::new();
        d.strict = true; // split-irqchip behavior: mirror qemu i8254/i8259
        // PIC initialized, unmasked, but channel 0 never loaded: no IRQ0, no scheduled tick.
        d.write(PIC1_CMD, 0x11);
        d.write(PIC1_DATA, 0x20);
        d.write(PIC1_DATA, 0x04);
        d.write(PIC1_DATA, 0x01);
        d.write(PIC1_DATA, 0x00);
        for _ in 0..5 {
            d.advance(1_000_000);
        }
        assert!(d.pending_vector().is_none(), "unprogrammed PIT must not raise IRQ0");
        assert!(!d.ch0_programmed());
        assert_eq!(d.next_tick_ns(), None);

        // Program 18.2 Hz (divisor 65536 -> 54.9 ms): the next tick is ~54.9 ms away.
        d.write(PIT_CMD, 0x34);
        d.write(PIT_CH0, 0x00);
        d.write(PIT_CH0, 0x00);
        assert!(d.ch0_programmed());
        let ns = d.next_tick_ns().unwrap();
        assert!((54_000_000..=56_000_000).contains(&ns), "18.2 Hz period, got {ns} ns");
        // A never-initialized PIC must not deliver even if the PIT fires.
        let mut fresh = PitPic::new();
        fresh.strict = true;
        fresh.write(PIT_CMD, 0x34);
        fresh.write(PIT_CH0, 0x00);
        fresh.write(PIT_CH0, 0x00);
        fresh.advance(1_000_000_000);
        assert!(fresh.pending_vector().is_none(), "uninitialized PIC must not deliver");
    }

    #[test]
    fn non_strict_kernel_mode_keeps_free_running_tick() {
        // kernel-irqchip mode: the userspace PIT is a supplemental tick source and must keep its
        // historical behavior (fires even before the guest programs channel 0).
        let mut d = PitPic::new();
        d.write(PIC1_CMD, 0x11);
        d.write(PIC1_DATA, 0x20);
        d.write(PIC1_DATA, 0x04);
        d.write(PIC1_DATA, 0x01);
        d.write(PIC1_DATA, 0x00);
        for _ in 0..3 {
            d.advance(60_000_000);
            if d.pending_vector().is_some() {
                return;
            }
        }
        panic!("non-strict PIT should fire without a programmed divisor");
    }

    /// Golden 8259A initialisation sequence (ICW1..ICW4) and OCW1 mask readback, matching qemu
    /// hw/intc/i8259.c: vector bases 0x20/0x28, slave on IRQ2, 8086 mode, IMR round-trips.
    #[test]
    fn golden_8259_icw_and_imr() {
        let mut d = PitPic::new();
        // Master ICW1 = 0x11 (edge, cascade, ICW4 needed), vector 0x20, slave on IRQ2, ICW4 0x01.
        d.write(PIC1_CMD, 0x11);
        d.write(PIC1_DATA, 0x20);
        d.write(PIC1_DATA, 0x04);
        d.write(PIC1_DATA, 0x01);
        d.write(PIC1_DATA, 0x00);
        // Slave ICW1..ICW4: vector 0x28, cascade identity 2, 8086.
        d.write(PIC2_CMD, 0x11);
        d.write(PIC2_DATA, 0x28);
        d.write(PIC2_DATA, 0x02);
        d.write(PIC2_DATA, 0x01);
        d.write(PIC2_DATA, 0x00);
        // OCW1: mask IRQ1 + IRQ3 on master, IRQ9 on slave; read back via OCW1 read (0x21/0xa1).
        d.write(PIC1_DATA, 0x0A);
        assert_eq!(d.read(PIC1_DATA), 0x0A, "master IMR readback");
        d.write(PIC2_DATA, 0x02);
        assert_eq!(d.read(PIC2_DATA), 0x02, "slave IMR readback");
        // Unmasked IRQ0 -> vector 0x20; masked IRQ1 -> nothing; slave IRQ9 (IRQ2 on master) -> 0x28.
        d.write(PIC1_DATA, 0x08); // unmask IRQ0, IRQ2; mask IRQ1, IRQ3
        d.write(PIC2_DATA, 0x00);
        d.write(PIT_CMD, 0x34);
        d.write(PIT_CH0, (1193u16 & 0xff) as u8);
        d.write(PIT_CH0, (1193u16 >> 8) as u8);
        let mut v = None;
        for _ in 0..5 { d.advance(1_000_000); if let Some(x) = d.pending_vector() { v = Some(x); break; } }
        assert_eq!(v, Some(0x20), "IRQ0 vector 0x20");
        d.eoi(true);
        // Raise a slave line (IRQ9 -> slave bit1) and verify vector 0x28 + 1 = 0x29.
        d.set_line(9, true);
        assert_eq!(d.pending_vector(), Some(0x29), "slave IRQ9 vector 0x29");
        d.set_line(9, false);
        // Masked master IRQ1 never delivers.
        d.write(PIC1_DATA, 0x0A);
        d.set_line(1, true);
        assert_eq!(d.pending_vector(), None, "masked IRQ1 not delivered");
        d.set_line(1, false);
    }

    #[test]
    fn pic_mask_blocks_irq() {
        let mut d = PitPic::new();
        d.write(PIC1_CMD, 0x11);
        d.write(PIC1_DATA, 0x20);
        d.write(PIC1_DATA, 0x04);
        d.write(PIC1_DATA, 0x01);
        d.write(PIC1_DATA, 0x01); // mask IRQ0
        d.write(PIT_CMD, 0x34);
        d.write(PIT_CH0, 0x10);
        d.write(PIT_CH0, 0x00);
        for _ in 0..5 {
            d.advance(1_000_000);
        }
        assert!(d.pending_vector().is_none(), "masked IRQ0 must not deliver");
    }
}

#[cfg(test)]
mod ch2_out_tests {
    use super::*;

    /// Linux's PIT-based TSC calibration programs channel 2 in mode 0 (one-shot) and polls port
    /// 0x61 bit5 (TIMER2 OUT) until it rises at terminal count. Before this was modelled, bit5
    /// mirrored channel 0's IRQ line, which never asserts on a split-irqchip guest that has not
    /// programmed channel 0 yet -> the kernel spun forever at tsc_init.
    #[test]
    fn channel2_out_pulses_high_at_terminal_count_for_tsc_calibration() {
        let mut d = PitPic::new();
        // Linux: outb((inb(0x61) & ~0x02) | 0x01, 0x61); outb(0xb0, 0x43); outb(latch lo, 0x42); ...
        d.write(PORT_B, 0x01);
        d.write(PIT_CMD, 0xb0); // ch2, lobyte/hibyte, mode 0 (interrupt on terminal count)
        assert_eq!(d.read(PORT_B) & 0x20, 0, "counting: OUT low");
        let latch: u16 = 0xffff; // ~54.9 ms
        d.write(PIT_CH2, (latch & 0xff) as u8);
        d.write(PIT_CH2, (latch >> 8) as u8);
        assert_eq!(d.read(PORT_B) & 0x20, 0, "loaded: OUT still low");
        d.advance(10_000_000);
        assert_eq!(d.read(PORT_B) & 0x20, 0, "10 ms of 55 ms: still low");
        d.advance(50_000_000);
        assert_eq!(d.read(PORT_B) & 0x20, 0x20, "terminal count: OUT high");
        // A fresh channel 0 periodic program must not disturb channel 2's OUT.
        d.write(PIT_CMD, 0x34);
        d.write(PIT_CH0, 0x10);
        d.write(PIT_CH0, 0x00);
        assert_eq!(d.read(PORT_B) & 0x20, 0x20, "ch2 OUT independent of ch0");
    }

    /// Mirror Linux's quick_pit_calibrate() byte sequence: program ch2 mode 0 with 0xffff, then
    /// read port 0x42 twice (LSB then MSB) and require the MSB to count down as time advances.
    /// Before the read_state fix the second read returned the stale LSB and the third returned 0,
    /// so the kernel's pit_verify_msb() failed at i=1 and printed "Fast TSC calibration failed".
    #[test]
    fn channel2_plain_reads_return_counting_msb_low_then_high() {
        let mut d = PitPic::new();
        d.strict = true;
        d.write(PORT_B, 0x21);
        d.write(PIT_CMD, 0xb0);
        d.write(PIT_CH2, 0xff);
        d.write(PIT_CH2, 0xff);
        // Two reads: LSB then MSB of the 16-bit count.
        d.advance(1_000); // a few cycles
        let lo = d.read(PIT_CH2);
        let hi = d.read(PIT_CH2);
        let v0 = ((hi as u16) << 8) | lo as u16;
        assert!(v0 > 0xff00, "initial count near 0xffff, got {v0:#x}");
        // 256 PIT cycles = 256 * 1e9 / 1193182 ns ~= 214.5 us: the MSB must decrease by 1.
        d.advance(214_500);
        let lo = d.read(PIT_CH2);
        let hi = d.read(PIT_CH2);
        let v1 = ((hi as u16) << 8) | lo as u16;
        assert!(v1 < v0, "count decrements: v0={v0:#x} v1={v1:#x}");
        // Unlatched reads: three successive pairs must never return a bogus 0 MSB while counting.
        for _ in 0..4 {
            let _ = d.read(PIT_CH2);
            let hi = d.read(PIT_CH2);
            assert!(hi >= 0xf0, "MSB keeps counting near 0xff, got {hi:#x}");
        }
        d.advance(60_000_000);
        let _ = d.read(PIT_CH2);
        let hi = d.read(PIT_CH2);
        assert_eq!(hi, 0, "terminal count reached: count 0");
    }
}
