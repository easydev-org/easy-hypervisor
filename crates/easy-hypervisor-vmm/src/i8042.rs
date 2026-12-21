//! Minimal AT keyboard controller (i8042) model.
//!
//! WHY THIS EXISTS: FreeBSD's atkbdc/atkbd driver drives the controller through a real
//! command/response protocol, and the kernel's `DELAY()`/pause also polls the status register.
//! Returning a single constant on ports 0x64/0x60 cannot satisfy all of the guests' poll loops at
//! once:
//!
//!   * `in al,64; test al,2; je done`  -- waits for IBF (bit1) to be CLEAR before writing;
//!   * `in al,64; test al,1; je back`  -- waits for OBF (bit0) to be SET before reading data;
//!   * atkbdc self-test / atkbd probe  -- issues commands and reads back ACKs / results.
//!
//! A constant 0xFF keeps the first loop spinning the full 0xFFFF iterations, a constant 0x00 hangs
//! the second, and neither completes the keyboard protocol, so the boot stalls. This module models
//! just enough of the controller: an output queue (OBF set iff non-empty), IBF always clear (we
//! consume each write immediately), a config byte, and the controller/keyboard command responses
//! (self-test 0x55, interface-test 0x00, keyboard ACK 0xFA, reset 0xFA+0xAA, identify 0xFA+0xAB+0x83).
//!
//! The net effect: every status poll terminates promptly and the keyboard protocol completes, so a
//! headless guest proceeds past keyboard init.

use std::collections::VecDeque;

pub const STATUS: u16 = 0x64;
pub const DATA: u16 = 0x60;

#[derive(Default)]
pub struct I8042 {
    /// Bytes the controller will return on reads of the data port (0x60). OBF is set iff non-empty.
    outq: VecDeque<u8>,
    /// Controller configuration byte (returned by the 0x20 "read config" command).
    config: u8,
    /// Controller command that expects one data byte to follow on port 0x60.
    expect_ctrl_data: Option<u8>,
    /// Keyboard command that expects one parameter byte to follow on port 0x60.
    kbd_expect: Option<u8>,
    /// True if the last write was to the command port (0x64) rather than the data port (0x60).
    last_was_cmd: bool,
    /// Self-test (0xAA) has passed -> status bit2 (SYS) set.
    sys: bool,
}

impl I8042 {
    pub fn new() -> Self {
        let mut s = I8042::default();
        // A real controller reports SYS=1 and translation enabled in its config byte after reset.
        s.config = 0x45;
        s.sys = true;
        s
    }

    /// Read the status register (port 0x64).
    ///
    /// bit0 OBF: output buffer full (guest may read 0x60)
    /// bit1 IBF: input buffer full -> always 0 (writes are consumed synchronously)
    /// bit2 SYS: system flag (self-test passed)
    /// bit3 CMD: 1 if the last write was a command (0x64), 0 if data (0x60)
    pub fn read_status(&self) -> u8 {
        let mut s = 0u8;
        if !self.outq.is_empty() {
            s |= 0x01;
        }
        if self.sys {
            s |= 0x04;
        }
        if self.last_was_cmd {
            s |= 0x08;
        }
        s
    }

    /// The controller's output port (P2) bits a normal board drives: bit0 A20 gate (set while A20 is
    /// enabled, which firmware/OSes leave on), bit1 aux data line, bit2 keyboard clock line. Reading
    /// this register back through command 0xD0 must return a byte, so it cannot be a no-op.
    fn output_port(&self) -> u8 {
        0x03
    }

    /// Read the data port (port 0x60): pop the next queued response byte.
    pub fn read_data(&mut self) -> u8 {
        self.outq.pop_front().unwrap_or(0x00)
    }

    /// True while there is a byte for the guest to read on 0x60 (OBF). Used to drive IRQ1 (the PS/2
    /// keyboard interrupt) so a guest that waits on the interrupt — not just polls 0x60 — sees keys.
    pub fn has_output(&self) -> bool {
        !self.outq.is_empty()
    }

    /// Inject one hardware key: push make then break scancodes for the given set-1 (XT) scan code so
    /// a guest polling 0x60 / IRQ1 sees a full keypress. Used by /api/command key/type to drive a
    /// guest's BIOS/loader menus (e.g. Haiku's boot menu). Only meaningful once the guest has enabled
    /// the keyboard; we always queue it.
    pub fn push_key(&mut self, scancode: u8) {
        // MAKE **AND** BREAK. The break byte is not optional: a text consumer such as ReactOS's
        // kernel debugger tracks the previous key to suppress auto-repeat, and it only clears that
        // state when it sees a released code:
        //
        //     if (scancode & 0x80) { last_key = 0; }            // released -> reset
        //     else if (last_key != scancode) { last_key = scancode; ... return c; }
        //
        // MEASURED: with make-only, typing `0xffdff000` reached the prompt as `0xfdf0` - every
        // doubled character was silently dropped, so any command containing a repeated hex digit
        // (or a doubled letter) was corrupted. An earlier round removed the break code to stop a
        // doubled echo, but that echo was really the duplicate COM1 THR write (fixed since), so
        // dropping the break only traded one bug for another.
        self.outq.push_back(scancode); // make
        self.outq.push_back(scancode | 0x80); // break
    }

    /// Write the command port (0x64).
    pub fn write_status(&mut self, b: u8) {
        self.last_was_cmd = true;
        match b {
            // Read configuration byte.
            0x20 => self.outq.push_back(self.config),
            // Write configuration byte: one data byte follows.
            0x60 => self.expect_ctrl_data = Some(0x60),
            // Controller self-test.
            0xAA => {
                self.sys = true;
                self.outq.push_back(0x55);
            }
            // Interface (keyboard port) test.
            0xAB => self.outq.push_back(0x00),
            // Write keyboard output buffer / write keyboard input buffer / write to keyboard.
            0xD2 => self.expect_ctrl_data = Some(0xD2),
            0xD3 => self.expect_ctrl_data = Some(0xD3),
            0xD4 => self.expect_ctrl_data = Some(0xD4),
            // Read input port (P1). Returns one byte; the standard value has bit4 (both RAM banks
            // enabled) and bit5 (manufacturing/aux clock) set, i.e. 0x30 for a normal board. This
            // MUST produce a byte: the classic sequence is
            //     out 0x64, 0xC0 ; poll 0x64 for OBF ; in 0x60
            // so returning nothing leaves OBF clear forever and the guest spins in that poll.
            // MEASURED on ReactOS: 2,222,707 consecutive RIP samples at one address in the Fast486
            // I/O emulation path with rdx=0x64 - a permanent OBF wait.
            0xC0 => self.outq.push_back(0x30),
            // Read output port (P2): bit0 = A20 gate, bit1 = aux data, bit2 = kbd clock. Report the
            // lines a normal controller drives (A20 enabled, both pulls high) = 0x03.
            0xD0 => self.outq.push_back(self.output_port()),
            // Pulse output line / enable-address-line / disable/enable keyboard / write output port:
            // genuinely no data response.
            0xA7 | 0xA8 | 0xAD | 0xAE | 0xD1 => {}
            // Reset: ACK then the 0xAA "self-test OK" completion byte.
            0xFF => {
                self.outq.clear();
                self.outq.push_back(0xFA);
                self.outq.push_back(0xAA);
            }
            // Unknown controller command: no response (guests that issue it know its semantics).
            _ => {}
        }
    }

    /// Write the data port (0x60).
    pub fn write_data(&mut self, b: u8) {
        self.last_was_cmd = false;
        if let Some(cmd) = self.expect_ctrl_data.take() {
            match cmd {
                0x60 => self.config = b,
                0xD4 => self.aux_command(b),
                // 0xD2/0xD3 inject a byte into the keyboard/output path; ignore.
                _ => {}
            }
            return;
        }
        self.kbd_command(b);
    }

    /// Handle a byte addressed to the keyboard itself.
    fn kbd_command(&mut self, b: u8) {
        if let Some(cmd) = self.kbd_expect.take() {
            // Parameter byte for a prior two-byte keyboard command: ACK it.
            if cmd == 0xF0 {
                // Set-scancode takes two parameters (code 0x00 = "get", or 1/2/3). Keep expecting
                // one more so the classic 0xF0 0x00 sequence is fully consumed.
                if b == 0x00 {
                    self.kbd_expect = Some(0xF0);
                }
            }
            self.outq.push_back(0xFA);
            return;
        }
        match b {
            // Set LEDs: ACK, then one parameter byte follows.
            0xED => {
                self.outq.push_back(0xFA);
                self.kbd_expect = Some(0xED);
            }
            // Set scancode set: ACK, then parameter byte(s).
            0xF0 => {
                self.outq.push_back(0xFA);
                self.kbd_expect = Some(0xF0);
            }
            // Set typematic rate/delay: ACK, then one parameter byte follows.
            0xF3 => {
                self.outq.push_back(0xFA);
                self.kbd_expect = Some(0xF3);
            }
            // Identify: ACK then a two-byte device id (MF2 keyboard + translation).
            0xF2 => {
                self.outq.push_back(0xFA);
                self.outq.push_back(0xAB);
                self.outq.push_back(0x83);
            }
            // Enable / disable / set defaults / resend / echo: ACK.
            0xF4 | 0xF5 | 0xF6 | 0xEE | 0xFE | 0xE8 => self.outq.push_back(0xFA),
            // Reset: ACK then 0xAA (self-test passed).
            0xFF => {
                self.outq.push_back(0xFA);
                self.outq.push_back(0xAA);
            }
            // Anything else: acknowledge so the driver's protocol always makes progress.
            _ => self.outq.push_back(0xFA),
        }
    }

    /// Handle a byte addressed to the auxiliary device (PS/2 mouse) via controller command 0xD4.
    /// A real mouse answers reset (0xFF) with ACK 0xFA then 0xAA (self-test pass) then 0x00 (device
    /// ID); enable (0xF4)/set-defaults(0xF6) with ACK. Without device ID 0x00 an OS's ps2 mouse driver
    /// fails its reset/identify loop ("tried to reset mouse N times, giving up") and never gets a
    /// pointing device. Kept minimal but protocol-correct so the driver's handshake completes.
    fn aux_command(&mut self, b: u8) {
        match b {
            0xFF => {
                // Reset: ACK, self-test OK, then mouse device id 0x00.
                self.outq.push_back(0xFA);
                self.outq.push_back(0xAA);
                self.outq.push_back(0x00);
            }
            // Enable data reporting / set defaults / set sample rate|resolution (param follows) /
            // set stream mode / resend: ACK.
            0xF4 | 0xF6 | 0xF3 | 0xE8 | 0xEA | 0xFE | 0xE6 | 0xE7 | 0xE9 | 0xEB | 0xF0 | 0xF1 | 0xF2 => {
                self.outq.push_back(0xFA);
            }
            // Get device id / status request: return device id 0x00.
            0xF2 => self.outq.push_back(0x00),
            _ => self.outq.push_back(0xFA),
        }
    }

    pub fn owns(port: u16) -> bool {
        port == STATUS || port == DATA
    }
}

impl I8042 {
    pub(crate) fn snapshot_state(&self) -> Vec<u8> {
        let mut w = crate::snapshot::W::new();
        let q: Vec<u8> = self.outq.iter().copied().collect();
        w.bytes(&q);
        w.u8(self.config);
        match self.expect_ctrl_data { Some(v) => { w.u8(1); w.u8(v); } None => w.u8(0) }
        match self.kbd_expect { Some(v) => { w.u8(1); w.u8(v); } None => w.u8(0) }
        w.bool(self.last_was_cmd);
        w.bool(self.sys);
        w.finished()
    }
    pub(crate) fn restore_state(&mut self, b: &[u8]) -> bool {
        let mut r = crate::snapshot::R::new(b);
        let Some(q) = r.bytes() else { return false; };
        self.outq = q.iter().copied().collect();
        let Some(cfg) = r.u8() else { return false; };
        self.config = cfg;
        let Some(h) = r.u8() else { return false; };
        self.expect_ctrl_data = if h != 0 { match r.u8() { Some(v) => Some(v), None => return false } } else { None };
        let Some(h2) = r.u8() else { return false; };
        self.kbd_expect = if h2 != 0 { match r.u8() { Some(v) => Some(v), None => return false } } else { None };
        let Some(lw) = r.bool() else { return false; };
        self.last_was_cmd = lw;
        let Some(sys) = r.bool() else { return false; };
        self.sys = sys;
        true
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn takes_data_addressed_to_the_keyboard() {
        let mut k = I8042::new();
        // 0xED (set LEDs) -> ACK, then one parameter byte -> ACK.
        k.write_data(0xED);
        assert_eq!(k.read_status() & 1, 1, "OBF set after ACK queued");
        assert_eq!(k.read_data(), 0xFA);
        assert_eq!(k.read_status() & 1, 0, "OBF clear once drained");
        k.write_data(0x02); // LED mask parameter
        assert_eq!(k.read_data(), 0xFA);
    }
}
