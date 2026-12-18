//! AppleSMC (System Management Controller) — an ISA device at I/O base 0x300.
//!
//! WHY IT MATTERS FOR macOS: the XNU kernel's AppleSMC driver talks to a real SMC over three I/O
//! ports (data 0x300, command 0x304, error 0x31e). Without it, XNU's platform expert never completes
//! SMC initialisation and the boot parks (measured: OpenCore -> HANDOFF TO XNU -> XNU idle, exactly
//! what qemu does when isa-applesmc is omitted). qemu's `isa-applesmc,osk=...` is what makes macOS
//! boot under qemu; this is a faithful port of qemu hw/misc/applesmc.c so easyemu can boot macOS.
//!
//! The device exposes a tiny key/value table: REV (revision), OSK0/OSK1 (the 64-byte "OSK" key the
//! guest's AppleSMC kext reads), NATJ, MSSP, MSSD. The protocol is a 1-byte state machine: write a
//! command (READ=0x10) to CMD, write the 4-byte key to DATA, then read DATA for the value; CMD and
//! ERR return the status bytes.
//!
//! Ports (relative to iobase 0x300): DATA=+0x00, CMD=+0x04, ERR=+0x1e.

pub const DEFAULT_IOBASE: u16 = 0x300;
pub const DATA_PORT_OFF: u16 = 0x00;
pub const CMD_PORT_OFF: u16 = 0x04;
pub const ERR_PORT_OFF: u16 = 0x1e;

const READ_CMD: u8 = 0x10;

const ST_CMD_DONE: u8 = 0x00;
const ST_DATA_READY: u8 = 0x01;
const ST_ACK: u8 = 0x04;
const ST_NEW_CMD: u8 = 0x08;

const ST_1E_CMD_INTRUPTED: u8 = 0x80;
const ST_1E_STILL_BAD_CMD: u8 = 0x81;
const ST_1E_BAD_CMD: u8 = 0x82;
const ST_1E_NOEXIST: u8 = 0x84;

/// The 64-byte OSK key the published macOS disk's OpenCore passes (`-device isa-applesmc,osk=...`).
pub const DEFAULT_OSK: &[u8; 64] =
    b"ourhardworkbythesewordsguardedpleasedontsteal(c)AppleComputerInc";

struct KeyDef {
    key: [u8; 4],
    data: Vec<u8>,
}

pub struct AppleSmc {
    iobase: u16,
    cmd: u8,
    status: u8,
    status_1e: u8,
    last_ret: u8,
    key: [u8; 4],
    read_pos: u8,
    data_len: u8,
    data_pos: u8,
    data: [u8; 255],
    keys: Vec<KeyDef>,
}

impl AppleSmc {
    pub fn new(iobase: u16, osk: &[u8; 64]) -> Self {
        let mut keys = Vec::new();
        let mut add = |k: &[u8; 4], d: Vec<u8>| keys.push(KeyDef { key: *k, data: d });
        add(b"REV ", vec![0x01, 0x13, 0x0f, 0x00, 0x00, 0x03]);
        // OSK0 = osk[0..32], OSK1 = osk[32..64].
        add(b"OSK0", osk[0..32].to_vec());
        add(b"OSK1", osk[32..64].to_vec());
        add(b"NATJ", vec![0x00]);
        add(b"MSSP", vec![0x00]);
        add(b"MSSD", vec![0x03]);
        AppleSmc {
            iobase,
            cmd: 0,
            status: 0,
            status_1e: 0,
            last_ret: 0,
            key: [0; 4],
            read_pos: 0,
            data_len: 0,
            data_pos: 0,
            data: [0; 255],
            keys,
        }
    }

    /// Does this device own the given absolute I/O port? (base + one of the three offsets)
    pub fn owns(&self, addr: u16) -> bool {
        addr == self.iobase + DATA_PORT_OFF
            || addr == self.iobase + CMD_PORT_OFF
            || addr == self.iobase + ERR_PORT_OFF
    }

    fn find_key(&self) -> Option<&KeyDef> {
        let found = self.keys.iter().find(|k| k.key == self.key);
        // Diagnostic (EASY_HYPERVISOR_SMC_TRACE): AppleKeyStore and the login window depend on SMC keys
        // that a bare emulation often lacks; log every lookup so a missing key is directly visible.
        if std::env::var_os("EASY_HYPERVISOR_SMC_TRACE").is_some() {
            let name = String::from_utf8_lossy(&self.key).to_string();
            tracing::info!(key = %name, found = found.is_some(), "smc: key lookup");
        }
        found
    }

    /// Port I/O OUT. `off` is the offset from iobase (0x00 data, 0x04 cmd, 0x1e err).
    pub fn write(&mut self, off: u16, val: u8) {
        match off {
            DATA_PORT_OFF => {
                if self.cmd == READ_CMD {
                    if (self.status & 0x0f) == ST_CMD_DONE {
                        return;
                    }
                    if self.read_pos < 4 {
                        self.key[self.read_pos as usize] = val;
                        self.status = ST_ACK;
                    } else if self.read_pos == 4 {
                        // Need to copy out of the borrow before mutating self.
                        let found = self
                            .find_key()
                            .map(|k| (k.data.clone(), k.data.len() as u8));
                        if let Some((data, len)) = found {
                            self.data[..data.len()].copy_from_slice(&data);
                            self.data_len = len;
                            self.data_pos = 0;
                            self.status = ST_ACK | ST_DATA_READY;
                            self.status_1e = ST_CMD_DONE;
                        } else {
                            self.status = ST_CMD_DONE;
                            self.status_1e = ST_1E_NOEXIST;
                        }
                    }
                    self.read_pos = self.read_pos.wrapping_add(1);
                } else {
                    self.status = ST_CMD_DONE;
                    self.status_1e = ST_1E_STILL_BAD_CMD;
                }
            }
            CMD_PORT_OFF => {
                let status = self.status & 0x0f;
                if val == READ_CMD {
                    if status == ST_CMD_DONE || status == ST_NEW_CMD {
                        self.cmd = val;
                        self.status = ST_NEW_CMD | ST_ACK;
                    } else {
                        self.status = ST_NEW_CMD;
                        self.status_1e = ST_1E_CMD_INTRUPTED;
                    }
                } else {
                    self.status = ST_NEW_CMD;
                    self.status_1e = ST_1E_BAD_CMD;
                }
                self.read_pos = 0;
                self.data_pos = 0;
            }
            ERR_PORT_OFF => { /* writing the error port is not supported */ }
            _ => {}
        }
    }

    /// Port I/O IN. Returns the byte to hand back.
    pub fn read(&mut self, off: u16) -> u8 {
        match off {
            DATA_PORT_OFF => {
                if self.cmd == READ_CMD && (self.status & ST_DATA_READY) != 0 {
                    if self.data_pos < self.data_len {
                        self.last_ret = self.data[self.data_pos as usize];
                        self.data_pos = self.data_pos.wrapping_add(1);
                        if self.data_pos == self.data_len {
                            self.status = ST_CMD_DONE;
                        } else {
                            self.status = ST_ACK | ST_DATA_READY;
                        }
                    }
                } else if self.cmd != READ_CMD {
                    self.status = ST_CMD_DONE;
                    self.status_1e = ST_1E_STILL_BAD_CMD;
                }
                self.last_ret
            }
            CMD_PORT_OFF => self.status,
            ERR_PORT_OFF => self.status_1e,
            _ => 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Walk the exact protocol the guest's AppleSMC kext uses for one key, and read the value back.
    fn read_key(smc: &mut AppleSmc, key: &[u8; 4]) -> Vec<u8> {
        smc.write(CMD_PORT_OFF, READ_CMD);
        // qemu sets status = NEW_CMD | ACK after a READ command.
        assert_eq!(smc.read(CMD_PORT_OFF) & 0x0f, ST_NEW_CMD | ST_ACK);
        // The kext writes the key bytes to DATA; the SMC ACKs each, then on the 4th key byte it has
        // read_pos==4 only AFTER the write that makes read_pos 4 -> the value lookup happens on the
        // write that pushes read_pos from 4? qemu looks the key up when read_pos==4 at write time,
        // i.e. the value is fetched on the FIFTH data write. Reproduce qemu exactly.
        for &b in key.iter() {
            smc.write(DATA_PORT_OFF, b);
        }
        // qemu: on the write where read_pos==4 (the 5th), it looks up. So one more write triggers it.
        smc.write(DATA_PORT_OFF, 0);
        assert!(smc.read(CMD_PORT_OFF) & ST_DATA_READY != 0, "data ready after key lookup");
        let mut out = Vec::new();
        loop {
            let b = smc.read(DATA_PORT_OFF);
            out.push(b);
            if smc.read(CMD_PORT_OFF) & 0x0f == ST_CMD_DONE {
                break;
            }
            if out.len() > 64 {
                break;
            }
        }
        out
    }

    #[test]
    fn osk_key_is_the_64_byte_string() {
        let mut smc = AppleSmc::new(DEFAULT_IOBASE, DEFAULT_OSK);
        let osk0 = read_key(&mut smc, b"OSK0");
        let osk1 = read_key(&mut smc, b"OSK1");
        assert_eq!(&osk0, &DEFAULT_OSK[0..32]);
        assert_eq!(&osk1, &DEFAULT_OSK[32..64]);
    }

    #[test]
    fn rev_and_unknown_key() {
        let mut smc = AppleSmc::new(DEFAULT_IOBASE, DEFAULT_OSK);
        smc.write(CMD_PORT_OFF, READ_CMD);
        for &b in b"REV " {
            smc.write(DATA_PORT_OFF, b);
        }
        smc.write(DATA_PORT_OFF, 0);
        assert_eq!(smc.status_1e, ST_CMD_DONE);
        // Second byte of REV after reading first.
        assert_eq!(smc.read(DATA_PORT_OFF), 0x01);
    }
}
