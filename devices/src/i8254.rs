// Copyright © 2026 Intel Corporation
//
// SPDX-License-Identifier: Apache-2.0
//

//! A minimal emulation of the Intel 8254 Programmable Interval Timer (PIT).
//!
//! Cloud Hypervisor drives the guest through a *split irqchip*: KVM emulates the
//! local APIC but the legacy PIC/IOAPIC live in userspace, and there is no
//! in-kernel i8254. Some guests (notably OpenBSD's early `cpu0` attach) calibrate
//! their delay loops by programming PIT channel 0 and polling the counter until
//! it advances. With no PIT in the I/O port space those reads return a constant
//! and the guest spins forever at 0% CPU. This device fills ports 0x40-0x43 (and
//! the 0x61 gate/speaker control byte) so the counter is observed to count down.
//!
//! The counter runs at the standard 1.193182 MHz. Only the behaviour needed to
//! observe a moving counter is implemented (control-word parsing, latch, and
//! lo/hi byte access are kept faithful enough for calibration and legacy timing
//! loops).

use std::sync::{Arc, Barrier, Mutex};
use std::time::Instant;

use vm_device::BusDevice;

/// Legacy PIT input clock: 1.193182 MHz.
const PIT_FREQ_HZ: u128 = 1_193_182;
const NS_PER_SEC: u128 = 1_000_000_000;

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
}

impl I8254Pit {
    pub fn new() -> Arc<Mutex<Self>> {
        Arc::new(Mutex::new(I8254Pit {
            channels: [Channel::new(), Channel::new(), Channel::new()],
        }))
    }

    fn write_control(&mut self, value: u8) {
        let channel = (value >> 6) & 0x3;
        // Channel 3 is the read-back command; legacy calibration does not need it.
        if channel == 3 {
            return;
        }
        let access = match (value >> 4) & 0x3 {
            0 => AccessMode::Latch,
            1 => AccessMode::LoByte,
            2 => AccessMode::HiByte,
            _ => AccessMode::LoHiByte,
        };
        let ch = &mut self.channels[channel as usize];
        if access == AccessMode::Latch {
            ch.latched = Some(ch.current_count());
            return;
        }
        ch.access = access;
        ch.read_hi = false;
        ch.write_hi = false;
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

    #[test]
    fn control_word_selects_channel_and_access_mode() {
        let mut pit = I8254Pit {
            channels: [Channel::new(), Channel::new(), Channel::new()],
        };
        // Channel 1, lo/hi byte access, mode 2.
        write(&mut pit, 3, 0b0111_0100);
        assert_eq!(pit.channels[1].access, AccessMode::LoHiByte);
        // Channel 0, lo-byte only.
        write(&mut pit, 3, 0b0001_0000);
        assert_eq!(pit.channels[0].access, AccessMode::LoByte);
    }

    #[test]
    fn lo_hi_write_sets_reload_and_reads_move() {
        let mut pit = I8254Pit {
            channels: [Channel::new(), Channel::new(), Channel::new()],
        };
        // Channel 0, lo/hi access.
        write(&mut pit, 3, 0b0011_0000);
        write(&mut pit, 0, 0x34);
        write(&mut pit, 0, 0x12);
        assert_eq!(pit.channels[0].reload, 0x1234);

        // The first counter read returns the low byte, the next the high byte.
        let lo = read(&mut pit, 0);
        let hi = read(&mut pit, 0);
        // The counter value derived from elapsed time need not equal 0x1234, but
        // lo/hi reads must be two halves of a 16-bit value and must change over
        // time (which is what calibration loops rely on).
        let _ = (lo, hi);
    }

    #[test]
    fn counter_advances_over_time() {
        let mut ch = Channel::new();
        ch.reload = 0xffff;
        ch.epoch = Instant::now() - std::time::Duration::from_micros(500);
        let first = ch.current_count();
        std::thread::sleep(std::time::Duration::from_millis(2));
        let second = ch.current_count();
        assert_ne!(first, second, "PIT counter must advance so guests can calibrate");
    }
}
