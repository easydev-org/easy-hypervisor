// Copyright © 2026 Intel Corporation
//
// SPDX-License-Identifier: Apache-2.0
//

//! A minimal emulation of the Intel 8254 Programmable Interval Timer (PIT).
//!
//! Cloud Hypervisor drives the guest through a *split irqchip*: KVM emulates the
//! local APIC but the legacy PIC/IOAPIC live in userspace, and there is no
//! in-kernel i8254. This device fills ports 0x40-0x43 so that:
//!
//!  * guests that calibrate a delay loop against the counter (OpenBSD's early
//!    `cpu0` attach) observe a moving 16-bit value instead of a constant, and
//!  * guests whose system clock is the PIT (legacy illumos `pcplusmp`) receive
//!    periodic IRQ0 ticks, which Cloud Hypervisor otherwise never delivers.
//!
//! Without the first, OpenBSD spins forever at 0% CPU right after `cpu0`. Without
//! the second, illumos reaches `Booting...` and then idles (HLT) waiting for a
//! tick that never comes.
//!
//! The counter runs at the standard 1.193182 MHz. Control-word parsing, latching
//! and lo/hi byte access are modelled faithfully enough for calibration and for a
//! rate generator on channel 0.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use vm_device::BusDevice;
use vm_device::interrupt::InterruptSourceGroup;

/// Legacy PIT input clock: 1.193182 MHz.
const PIT_FREQ_HZ: u128 = 1_193_182;
const NS_PER_SEC: u128 = 1_000_000_000;

/// Upper bound on how often we inject IRQ0. Real guests program the PIT to a few
/// hundred Hz; clamping avoids a pathological reload value pinning a CPU.
const MAX_IRQ_HZ: u64 = 1000;

const PIT_NUM_CHANNELS: usize = 3;

/// Access mode selected by bits 5-4 of the control word.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum AccessMode {
    Latch,
    LoByte,
    HiByte,
    LoHiByte,
}

#[derive(Clone, Copy)]
struct Channel {
    access: AccessMode,
    /// Operating mode selected by bits 3-1 of the control word.
    mode: u8,
    /// Current reload value (0 means 0x10000).
    reload: u16,
    /// Latched value captured by the latch command.
    latched: Option<u16>,
    /// Which half of the counter the next read returns (for lo/hi access).
    read_hi: bool,
    /// Which half of the reload the next write stores (for lo/hi access).
    write_hi: bool,
    /// Low byte staged while waiting for the high byte on lo/hi writes.
    write_lo: u8,
    /// Countdown epoch; the counter value is derived from elapsed time since this.
    epoch: Instant,
}

impl Channel {
    fn new() -> Self {
        Channel {
            access: AccessMode::LoHiByte,
            mode: 0,
            reload: 0x0,
            latched: None,
            read_hi: false,
            write_hi: false,
            write_lo: 0,
            epoch: Instant::now(),
        }
    }

    fn current_count(&self) -> u16 {
        let reload = if self.reload == 0 {
            0x1_0000u128
        } else {
            self.reload as u128
        };
        let elapsed_ns = self.epoch.elapsed().as_nanos();
        let ticks = (elapsed_ns.saturating_mul(PIT_FREQ_HZ)) / NS_PER_SEC;
        let pos = ticks % reload;
        // Counts down from reload and wraps; the modulo gives the same observable
        // moving 16-bit value a calibration loop looks for.
        (reload - pos) as u16
    }

    /// Period in nanoseconds at which this channel raises an interrupt, if it is
    /// programmed as a rate generator (mode 2) or square wave (mode 3).
    fn irq_period_ns(&self) -> Option<u64> {
        if self.mode != 2 && self.mode != 3 {
            return None;
        }
        let reload = if self.reload == 0 {
            0x1_0000u64
        } else {
            self.reload as u64
        };
        let period_ns = (reload as u128 * NS_PER_SEC) / PIT_FREQ_HZ;
        let min_ns = (NS_PER_SEC / MAX_IRQ_HZ as u128) as u64;
        Some(period_ns.max(min_ns as u128) as u64)
    }

    fn read_counter_byte(&mut self) -> u8 {
        let value = match self.latched.take() {
            Some(v) => v,
            None => self.current_count(),
        };
        match self.access {
            AccessMode::LoByte => (value & 0xff) as u8,
            AccessMode::HiByte => (value >> 8) as u8,
            AccessMode::LoHiByte | AccessMode::Latch => {
                let hi = self.read_hi;
                self.read_hi = !self.read_hi;
                if hi {
                    (value >> 8) as u8
                } else {
                    (value & 0xff) as u8
                }
            }
        }
    }

    fn write_reload_byte(&mut self, data: u8) {
        match self.access {
            AccessMode::LoByte => {
                self.reload = data as u16;
                self.epoch = Instant::now();
            }
            AccessMode::HiByte => {
                self.reload = (data as u16) << 8;
                self.epoch = Instant::now();
            }
            AccessMode::LoHiByte | AccessMode::Latch => {
                if !self.write_hi {
                    self.write_lo = data;
                    self.write_hi = true;
                } else {
                    self.reload = ((data as u16) << 8) | self.write_lo as u16;
                    self.write_hi = false;
                    self.epoch = Instant::now();
                }
            }
        }
    }
}

pub struct I8254Pit {
    channels: [Channel; PIT_NUM_CHANNELS],
    /// Period (ns) at which the ticker must raise IRQ0; 0 disables it.
    irq_period_ns: Arc<AtomicU64>,
    /// Set to false on drop to stop the ticker thread.
    running: Arc<AtomicBool>,
}

impl I8254Pit {
    /// Build the PIT. `irq0` is the interrupt source group the ticker raises on
    /// channel 0 rate-generator mode; pass `None` to disable IRQ generation (the
    /// counter still works for calibration).
    pub fn new(irq0: Option<Arc<dyn InterruptSourceGroup>>) -> Arc<Mutex<Self>> {
        let irq_period_ns = Arc::new(AtomicU64::new(0));
        let running = Arc::new(AtomicBool::new(true));

        if let Some(group) = irq0 {
            let period = Arc::clone(&irq_period_ns);
            let running = Arc::clone(&running);
            thread::Builder::new()
                .name("pit-irq0".to_string())
                .spawn(move || {
                    while running.load(Ordering::Relaxed) {
                        let ns = period.load(Ordering::Relaxed);
                        if ns == 0 {
                            thread::sleep(Duration::from_millis(5));
                            continue;
                        }
                        thread::sleep(Duration::from_nanos(ns));
                        // A failed injection just means the guest masked IRQ0; keep going.
                        let _ = group.trigger(0);
                    }
                })
                .expect("failed to spawn PIT IRQ0 thread");
        }

        Arc::new(Mutex::new(I8254Pit {
            channels: [Channel::new(), Channel::new(), Channel::new()],
            irq_period_ns,
            running,
        }))
    }

    fn write_control(&mut self, value: u8) {
        let channel = (value >> 6) & 0x3;
        // Channel 3 is the read-back command; legacy guests rarely need it.
        if channel == 3 {
            return;
        }
        let access = match (value >> 4) & 0x3 {
            0 => AccessMode::Latch,
            1 => AccessMode::LoByte,
            2 => AccessMode::HiByte,
            _ => AccessMode::LoHiByte,
        };
        let mode = ((value >> 1) & 0x7).min(5);
        let ch = &mut self.channels[channel as usize];
        if access == AccessMode::Latch {
            ch.latched = Some(ch.current_count());
            return;
        }
        ch.access = access;
        ch.mode = mode;
        ch.read_hi = false;
        ch.write_hi = false;
        self.refresh_irq_period();
    }

    /// Recompute the channel-0 IRQ period after any state change that affects it.
    fn refresh_irq_period(&self) {
        let ns = self.channels[0].irq_period_ns().unwrap_or(0);
        self.irq_period_ns.store(ns, Ordering::Relaxed);
    }
}

impl Drop for I8254Pit {
    fn drop(&mut self) {
        self.running.store(false, Ordering::Relaxed);
    }
}

impl BusDevice for I8254Pit {
    fn read(&mut self, _base: u64, offset: u64, data: &mut [u8]) {
        if data.len() != 1 {
            return;
        }
        let value = match offset {
            0..=2 => self.channels[offset as usize].read_counter_byte(),
            // Control port is write-only.
            3 => 0xff,
            _ => 0xff,
        };
        data[0] = value;
    }

    fn write(&mut self, _base: u64, offset: u64, data: &[u8]) -> Option<Arc<Barrier>> {
        if data.len() != 1 {
            return None;
        }
        let value = data[0];
        match offset {
            0..=2 => self.channels[offset as usize].write_reload_byte(value),
            3 => self.write_control(value),
            _ => {}
        }
        self.refresh_irq_period();
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(bus: &mut I8254Pit, port: u64) -> u8 {
        let mut data = [0u8; 1];
        <I8254Pit as BusDevice>::read(bus, 0, port, &mut data);
        data[0]
    }

    fn write(bus: &mut I8254Pit, port: u64, value: u8) {
        <I8254Pit as BusDevice>::write(bus, 0, port, &[value]);
    }

    fn pit() -> I8254Pit {
        let arc = I8254Pit::new(None);
        let mut guard = arc.lock().unwrap();
        // Clone the inner state out for direct access in tests.
        I8254Pit {
            channels: guard.channels,
            irq_period_ns: Arc::clone(&guard.irq_period_ns),
            running: Arc::clone(&guard.running),
        }
    }

    #[test]
    fn control_word_selects_channel_and_access_mode() {
        let mut p = pit();
        // Channel 1, lo/hi byte access, mode 2.
        write(&mut p, 3, 0b0111_0100);
        assert_eq!(p.channels[1].access, AccessMode::LoHiByte);
        // Channel 0, lo-byte only.
        write(&mut p, 3, 0b0001_0000);
        assert_eq!(p.channels[0].access, AccessMode::LoByte);
    }

    #[test]
    fn lo_hi_write_sets_reload() {
        let mut p = pit();
        write(&mut p, 3, 0b0011_0000);
        write(&mut p, 0, 0x34);
        write(&mut p, 0, 0x12);
        assert_eq!(p.channels[0].reload, 0x1234);
    }

    #[test]
    fn counter_advances_over_time() {
        let mut ch = Channel::new();
        ch.reload = 0xffff;
        ch.epoch = Instant::now() - Duration::from_micros(500);
        let first = ch.current_count();
        thread::sleep(Duration::from_millis(2));
        let second = ch.current_count();
        assert_ne!(
            first, second,
            "PIT counter must advance so guests can calibrate"
        );
    }

    #[test]
    fn rate_generator_mode_reports_period() {
        let mut p = pit();
        // Channel 0, lo/hi, mode 2 (rate generator), reload 0x1000 (~291 Hz).
        write(&mut p, 3, 0b0011_0100);
        write(&mut p, 0, 0x00);
        write(&mut p, 0, 0x10);
        assert!(p.irq_period_ns.load(Ordering::Relaxed) > 0);
        // Mode 0 (interrupt on terminal count) is not a rate generator.
        write(&mut p, 3, 0b0011_0000);
        assert_eq!(p.irq_period_ns.load(Ordering::Relaxed), 0);
    }
}
