//! A minimal QEMU-compatible CFI pflash (Intel/Sharp-style command set) for the OVMF variable store.
//!
//! WHY: OVMF's variable driver (OvmfPkg/QemuFlashFvbServicesRuntimeDxe) probes the firmware region
//! with `QemuFlashDetected()`: it writes CLEAR_STATUS_CMD (0x50), reads it back, and if the readback
//! equals what it wrote it concludes "FD behaves as RAM" and calls the store WRITE_PROTECTED — so the
//! guest gets NO writable NVRAM. Windows bootmgr records boot-attempt/boot-success and Boot#### via
//! SetVariable; with a read-only store it decides the last boot failed and drops into "Preparing
//! Automatic Repair" -> 0xc0000225. qemu avoids this because its `-drive if=pflash` is a real
//! pflash_cfi01 whose writes behave like flash commands, not RAM stores.
//!
//! So we expose the VARS half of the firmware region as a trapped MMIO device that emulates the
//! subset of qemu's hw/block/pflash_cfi01.c state machine OVMF uses: read-array, status register,
//! single-byte program, block erase, and clear-status. Reads in array mode return the backing store;
//! command writes mutate state instead of storing the command byte (which is exactly what makes a
//! RAM mapping fail the detection).
//!
//! The CODE half stays in KVM RAM (it is executed); only the variable store is trapped.

/// CLEAR_STATUS (0x50): zero the status register and return to read-array mode.
const CMD_CLEAR_STATUS: u8 = 0x50;
/// READ_STATUS (0x70): a following read returns the status register.
const CMD_READ_STATUS: u8 = 0x70;
/// READ_ARRAY (0xFF): return to array (normal memory) mode.
const CMD_READ_ARRAY: u8 = 0xFF;
/// Single-byte program (0x10 / 0x40): a following data write programs one byte.
const CMD_PROGRAM: u8 = 0x10;
const CMD_PROGRAM_ALT: u8 = 0x40;
/// Block erase (0x20 / 0x28): erase the 4 KiB sector containing the offset to 0xFF.
const CMD_BLOCK_ERASE: u8 = 0x20;
const CMD_BLOCK_ERASE_ALT: u8 = 0x28;
/// Read device id (0x90) and CFI query (0x98) — acknowledged, minimal responses.
const CMD_READ_ID: u8 = 0x90;
const CMD_CFI_QUERY: u8 = 0x98;
/// "Write to buffer" (0xE8) then "program buffer" (0x1F) / confirm (0xD0): the CFI multi-word
/// program sequence EDK2's QemuFlash driver uses for variable-store writes (qemu pflash_cfi01).
const CMD_WRITE_TO_BUFFER: u8 = 0xE8;
const CMD_PROGRAM_BUFFER: u8 = 0x1F;
const CMD_PROGRAM_CONFIRM: u8 = 0xD0;
/// Status register: bit7 = ready, bit4 = programming error.
const STATUS_READY: u8 = 0x80;

/// Sector (erase block) size for the variable store, matching OVMF's PcdOvmfFirmwareBlockSize (4 KiB).
const SECTOR: u64 = 0x1000;

pub struct PFlash {
    /// Backing store for the variable FV (the OVMF_VARS image contents).
    storage: Vec<u8>,
    /// Base guest-physical address of this flash region.
    base: u64,
    /// qemu pflash write-cycle counter: 0 = array/read mode.
    wcycle: u8,
    /// The last command byte (interprets wcycle==1 writes).
    cmd: u8,
    /// Status register (bit7 ready, bit4 program error).
    status: u8,
    /// CFI write-to-buffer state: 0 = idle, 1 = saw 0xE8 (expect 0x1F), 2 = data phase, 3 = confirm.
    buf_state: u8,
    /// Byte offset of the first buffer data write (qemu: buffer starts wherever the first write
    /// after 0x1F lands).
    buf_off: usize,
}

impl PFlash {
    pub fn new(base: u64, storage: Vec<u8>) -> Self {
        PFlash {
            storage,
            base,
            wcycle: 0,
            cmd: 0,
            status: STATUS_READY,
            buf_state: 0,
            buf_off: 0,
        }
    }

    pub fn owns(&self, addr: u64) -> bool {
        addr >= self.base && addr < self.base + self.storage.len() as u64
    }

    pub fn base(&self) -> u64 {
        self.base
    }

    /// Current backing store (for persisting back to the vars file on exit).
    pub fn storage(&self) -> &[u8] {
        &self.storage
    }

    /// Read `data.len()` bytes at guest address `addr`. In read-array mode returns the store; if a
    /// status-register read is pending (cmd==READ_STATUS) returns the status byte everywhere.
    pub fn read(&self, addr: u64, data: &mut [u8]) {
        let off = (addr - self.base) as usize;
        if crate::envcfg::flag("EASY_HYPERVISOR_PFTRACE") {
            eprintln!("PFTRACE rd addr={:#x} off={:#x} len={} cmd={:#x}", addr, off, data.len(), self.cmd);
        }
        for (i, b) in data.iter_mut().enumerate() {
            let o = off + i;
            if self.buf_state != 0 {
                // qemu pflash during the write-to-buffer sequence returns the status register
                // (0x80 = ready) on reads (AAVMF polls it after the 0xE8 command).
                *b = STATUS_READY;
                continue;
            }
            *b = match self.cmd {
                CMD_READ_STATUS => self.status,
                CMD_READ_ID => {
                    // Manufacturer 0x89 (Intel) / device id; enough for a plausibility check.
                    if o & 1 == 0 {
                        0x89
                    } else {
                        0x18
                    }
                }
                _ => self.storage.get(o).copied().unwrap_or(0xFF),
            };
        }
    }

    /// Apply a write of `data` at guest address `addr`, emulating the CFI command state machine.
    ///
    /// EDK2's QemuFlash driver writes 32-bit words; multi-word (buffer) programming uses the CFI
    /// sequence 0xE8 -> 0x1F -> data words -> 0xD0, followed by 0x70 (status) / 0xFF (read array).
    /// Single-byte command handling (0x10/0x40 program, 0x20/0x28 erase, 0x70, 0x50, 0x90, 0x98)
    /// stays in the legacy path.
    pub fn write(&mut self, addr: u64, data: &[u8]) {
        if crate::envcfg::flag("EASY_HYPERVISOR_PFTRACE") {
            eprintln!("PFTRACE wr addr={:#x} data={:02x?}", addr, data);
        }
        let off = (addr - self.base) as usize;
        // QEMU's CFI pflash is a 16-bit device on the data bus even when the guest issues 32-bit
        // stores: a command write 0x00E800E8 arrives as bytes [E8,00,E8,00]. Match command words
        // per 16-bit lane (low byte = command, high byte = 0) rather than requiring every byte.
        fn is_cmd(data: &[u8], cmd: u8) -> bool {
            !data.is_empty()
                && data.iter().enumerate().all(|(i, &b)| if i % 2 == 0 { b == cmd } else { b == 0 })
        }
        match self.buf_state {
            1 => {
                if is_cmd(data, CMD_PROGRAM_BUFFER) {
                    self.buf_state = 2;
                    self.buf_off = off;
                    return;
                }
                self.buf_state = 0;
                self.legacy_cmd(data, off);
            }
            2 => {
                // Data phase: program each byte (flash AND semantics). A 0xD0-only word confirms.
                if is_cmd(data, CMD_PROGRAM_CONFIRM) {
                    self.buf_state = 0;
                    self.status = STATUS_READY;
                    return;
                }
                for (i, &b) in data.iter().enumerate() {
                    if let Some(dst) = self.storage.get_mut(off + i) {
                        *dst &= b;
                    }
                }
            }
            _ => {
                if is_cmd(data, CMD_WRITE_TO_BUFFER) {
                    self.buf_state = 1;
                    return;
                }
                self.legacy_cmd(data, off);
            }
        }
    }

    fn legacy_cmd(&mut self, data: &[u8], off: usize) {
        if self.cmd == CMD_PROGRAM || self.cmd == CMD_PROGRAM_ALT {
            for (i, &b) in data.iter().enumerate() {
                if let Some(dst) = self.storage.get_mut(off + i) {
                    *dst &= b;
                }
            }
            self.status = STATUS_READY;
            self.wcycle = 0;
            self.cmd = 0;
            return;
        }
        // QEMU-style 16-bit-lane command words (e.g. 0x00900090 for READ_ID / 0xFF00FF for
        // READ_ARRAY) also arrive in the legacy path.
        fn is_cmd_lane(data: &[u8], cmd: u8) -> bool {
            !data.is_empty()
                && data.iter().enumerate().all(|(i, &b)| if i % 2 == 0 { b == cmd } else { b == 0 })
        }
        for c in [CMD_READ_ARRAY, CMD_READ_STATUS, CMD_CLEAR_STATUS, CMD_READ_ID, CMD_CFI_QUERY] {
            if is_cmd_lane(data, c) {
                self.write_byte(off, c);
                return;
            }
        }
        if data.len() > 1 {
            // Multi-byte non-buffer write: treat first byte as command, rest as data if program
            // was latched; otherwise ignore.
            self.write_byte(off, data[0]);
            if self.cmd == CMD_PROGRAM || self.cmd == CMD_PROGRAM_ALT {
                for (i, &b) in data[1..].iter().enumerate() {
                    if let Some(dst) = self.storage.get_mut(off + 1 + i) {
                        *dst &= b;
                    }
                }
                self.status = STATUS_READY;
                self.wcycle = 0;
                self.cmd = 0;
            }
            return;
        }
        self.write_byte(off, data[0]);
    }

    fn write_byte(&mut self, off: usize, cmd: u8) {
        match self.wcycle {
            0 => match cmd {
                CMD_CLEAR_STATUS => {
                    // Clear the error bits but keep the ready bit (qemu reports 0x80 on the
                    // following READ_STATUS; firmware polls bit7).
                    self.status = STATUS_READY;
                    self.cmd = 0;
                    self.wcycle = 0;
                }
                CMD_READ_STATUS => {
                    self.cmd = CMD_READ_STATUS;
                }
                CMD_READ_ARRAY => {
                    self.cmd = 0;
                    self.wcycle = 0;
                }
                CMD_PROGRAM | CMD_PROGRAM_ALT | CMD_BLOCK_ERASE | CMD_BLOCK_ERASE_ALT
                | CMD_READ_ID | CMD_CFI_QUERY => {
                    self.cmd = cmd;
                    self.wcycle = 1;
                }
                _ => {
                    // Unknown command: emulate qemu's error_flash -> back to read array.
                    self.cmd = 0;
                    self.wcycle = 0;
                }
            },
            _ => {
                // Second cycle: interpret based on the latched command.
                match self.cmd {
                    CMD_PROGRAM | CMD_PROGRAM_ALT => {
                        // Program one byte (flash can only clear bits 1->0; emulate simply).
                        if let Some(b) = self.storage.get_mut(off) {
                            *b &= cmd;
                        }
                        self.status = STATUS_READY;
                        self.wcycle = 0;
                        self.cmd = 0;
                    }
                    CMD_BLOCK_ERASE | CMD_BLOCK_ERASE_ALT => {
                        if cmd == 0xD0 {
                            // Erase confirm: set the whole sector to 0xFF.
                            let start = off as u64 & !(SECTOR - 1);
                            let end = (start + SECTOR).min(self.storage.len() as u64);
                            for b in &mut self.storage[start as usize..end as usize] {
                                *b = 0xFF;
                            }
                            self.status = STATUS_READY;
                        }
                        self.wcycle = 0;
                        self.cmd = 0;
                    }
                    CMD_READ_ID | CMD_CFI_QUERY => {
                        // Address cycle for id/CFI query; return to array.
                        self.cmd = 0;
                        self.wcycle = 0;
                    }
                    _ => {
                        self.cmd = 0;
                        self.wcycle = 0;
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ovmf_detection_sequence_sees_flash_not_ram() {
        // Emulate QemuFlashDetected(): probe byte, clear-status, read back, read status, program,
        // read status again. On a RAM mapping the CLEAR_STATUS write would read back as 0x50; on
        // flash it must NOT.
        let mut f = PFlash::new(0xFFC0_0000, vec![0xFFu8; SECTOR as usize]);
        // *Ptr = CLEAR_STATUS_CMD (0x50)
        f.write(0xFFC0_0000, &[CMD_CLEAR_STATUS]);
        let mut b = [0u8; 1];
        f.read(0xFFC0_0000, &mut b);
        // After clear-status we're in read-array mode -> returns storage (0xFF), not 0x50.
        assert_ne!(b[0], CMD_CLEAR_STATUS, "flash must not echo the clear-status command");
        // *Ptr = READ_STATUS_CMD (0x70); ProbeUint8 = *Ptr -> status register (0x00, cleared).
        f.write(0xFFC0_0000, &[CMD_READ_STATUS]);
        f.read(0xFFC0_0000, &mut b);
        assert_eq!(b[0], 0x80, "status register reads as READY with no errors (0x80)");
    }

    #[test]
    fn program_and_erase() {
        let mut f = PFlash::new(0, vec![0xFFu8; SECTOR as usize]);
        // Program 0x12 at offset 0x10: write CMD_PROGRAM then the data byte.
        f.write(0x10, &[CMD_PROGRAM]);
        f.write(0x10, &[0x12]);
        let mut b = [0u8; 1];
        f.read(0x10, &mut b);
        assert_eq!(b[0], 0x12);
        // Erase the sector (0x20 then 0xD0 confirm).
        f.write(0x10, &[CMD_BLOCK_ERASE]);
        f.write(0x10, &[0xD0]);
        f.read(0x10, &mut b);
        assert_eq!(b[0], 0xFF);
    }
}
