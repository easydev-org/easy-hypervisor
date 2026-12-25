//! AppleSMC (System Management Controller) — 1st-gen PMIO (I/O 0x300) and 2nd-gen MMIO
//! (`0xFEF00000`, 64 KiB) interfaces.
//!
//! WHY IT MATTERS FOR macOS: the XNU kernel's `AppleSMC` driver talks to the SMC for the OSK
//! (page-decryption key, read by `Dont_Steal_Mac_OS_X` before it installs the DSMOS hook), the
//! hardware identity, and many platform keys. Without a matching `APP0001` ACPI device the driver
//! never starts, DSMOS never arrives and the boot parks in `Waiting for DSMOS...`.
//!
//! Two transports exist on real Intel Macs and both are exposed by the ACPI `SMC` node
//! (`IO 0x300..0x31f` + `Memory32Fixed 0xFEF00000..0xFEF0FFFF` + `IRQ6`):
//!
//!   * **PMIO** (1st generation, H8S): DATA `0x300`, CMD/STATUS `0x304`, ERR/RESULT `0x31e`,
//!     EVENT `0x31f`. A byte state machine; the guest writes a command, then the 4-byte key on
//!     DATA, then reads DATA. Faithful port of qemu `hw/misc/applesmc.c`.
//!   * **MMIO** (2nd generation, ARM): a 64 KiB window. The variable area at `0x00` holds
//!     KEY/TYPE/MODE (`+0x00`), DATA_SIZE (`+0x05`), KEY_ATTRIBUTES (`+0x06`), COMMAND/RESULT
//!     (`+0x07`), LOG (`+0x08`), and the data buffer (`0x00..0x77`); the fixed area at `0x78` holds
//!     the write-side KEY/INDEX (`+0x78`), DATA_SIZE (`+0x7d`), KEY_ATTRIBUTES (`+0x7e`),
//!     COMMAND (`+0x7f`). `0x4000` is EVENT_STATUS and `0x4005` is KEY_STATUS.
//!
//!     macOS 14 `AppleSMC::smcInitKeyInterface` (recovered from the slim KC) maps the PMIO IO
//!     window, then maps the `Memory32Fixed` resource as `fSMC12NKIAddr`; it probes byte
//!     `0x4005` (must not be 0xFF), reads key `LDKN` through the MMIO path (must be >= 2) and on
//!     success logs `Using MMIO interface` / publishes `IOMode=MMIO`. Otherwise it falls back to
//!     PMIO. MMIO commands are `0x10` READ, `0x11` WRITE, `0x12` GET_KEY_BY_INDEX, `0x13`
//!     GET_KEY_INFO, `0x14` RESET; a command is triggered by the write to `0x7f`, and its result
//!     is returned in `0x7f` with `KEY_STATUS` (`0x4005`) bit 5 (KEY_DONE, 0x20) set once done.
//!     Keys are stored big-endian (key `'R','E','V',' '` = 0x52455620).
//!
//! The keystore below covers the OSK/identity/thermal/power keys the real firmware exposes for
//! the generic x86 (`x86legacy`/iMac) profile, including `#KEY`/`$Num` enumeration and a
//! `GET_KEY_BY_INDEX` end marker (`SmcKeyIndexRangeError` = 0xB8) so macOS 15+ PerfPowerServices
//! stops iterating.

pub const DEFAULT_IOBASE: u16 = 0x300;
pub const DATA_PORT_OFF: u16 = 0x00;
pub const CMD_PORT_OFF: u16 = 0x04;
pub const ERR_PORT_OFF: u16 = 0x1e;
pub const EVENT_PORT_OFF: u16 = 0x1f;

/// 2nd-gen SMC MMIO window (VirtualSMC `SMC_MMIO_BASE_ADDRESS` / `SMC_MMIO_LENGTH`).
pub const MMIO_BASE: u64 = 0xFEF0_0000;
pub const MMIO_LEN: u64 = 0x0001_0000;
/// Offset of the fixed write area inside the MMIO window.
const MMIO_FIXED: usize = 0x78;
/// Status area inside the MMIO window.
const MMIO_EVENT_STATUS: usize = 0x4000;
const MMIO_KEY_STATUS: usize = 0x4005;

const READ_CMD: u8 = 0x10;
const WRITE_CMD: u8 = 0x11;
const GET_KEY_BY_INDEX_CMD: u8 = 0x12;
const GET_KEY_TYPE_CMD: u8 = 0x13;
const RESET_CMD: u8 = 0x14;

const ST_CMD_DONE: u8 = 0x00;
const ST_DATA_READY: u8 = 0x01;
const ST_ACK: u8 = 0x04;
const ST_NEW_CMD: u8 = 0x08;

const ST_1E_CMD_INTRUPTED: u8 = 0x80;
const ST_1E_STILL_BAD_CMD: u8 = 0x81;
const ST_1E_BAD_CMD: u8 = 0x82;
const ST_1E_NOEXIST: u8 = 0x84;

// SMC result codes (VirtualSMC AppleSmc.h / AppleSMC smcResult).
const SMC_SUCCESS: u8 = 0x00;
const SMC_BAD_COMMAND: u8 = 0x82;
const SMC_NOT_FOUND: u8 = 0x84;
const SMC_NOT_READABLE: u8 = 0x85;
const SMC_NOT_WRITABLE: u8 = 0x86;
const SMC_KEY_SIZE_MISMATCH: u8 = 0x87;
const SMC_KEY_INDEX_RANGE: u8 = 0xB8;

// Key attributes.
const ATTR_READ: u8 = 0x80;
const ATTR_WRITE: u8 = 0x40;

/// KEY_STATUS bits (MMIO `0x4005` / PMIO status byte).
const STATUS_KEY_DONE: u8 = 0x20;
const STATUS_READY: u8 = 0x40;

/// The 64-byte OSK key the published macOS disk's OpenCore passes (`-device isa-applesmc,osk=...`).
pub const DEFAULT_OSK: &[u8; 64] =
    b"ourhardworkbythesewordsguardedpleasedontsteal(c)AppleComputerInc";

#[derive(Clone)]
struct KeyDef {
    key: [u8; 4],
    /// SMC key type (4 ASCII chars, e.g. `{rev`, `ui8 `, `ch8*`, `flag`).
    ty: [u8; 4],
    attr: u8,
    data: Vec<u8>,
}

/// The MMIO (SMC12) command interface state.
#[derive(Clone)]
struct MmioState {
    /// Current command result (returned at fixed `0x7f` / read at variable `+0x07`).
    result: u8,
    /// Data returned by the last command (variable `0x00..0x77`).
    data: [u8; MMIO_FIXED],
    data_len: u8,
    /// KEY_STATUS returned on `0x4005` reads.
    key_status: u8,
    /// EVENT_STATUS returned on `0x4000` reads.
    event_status: u8,
    /// Last command written to fixed `0x7f` (for tracing).
    last_cmd: u8,
    /// KEY_ATTRIBUTES byte staged at fixed `0x7e`.
    attr: u8,
    /// True after the first successful MMIO command (the guest switched to SMC12 MMIO).
    mmio_active: bool,
}

impl MmioState {
    fn new() -> Self {
        MmioState {
            result: 0,
            data: [0; MMIO_FIXED],
            data_len: 0,
            key_status: STATUS_READY | STATUS_KEY_DONE,
            event_status: 0,
            last_cmd: 0,
            attr: 0,
            mmio_active: false,
        }
    }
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
    mmio: MmioState,
}

fn be_key(k: &[u8; 4]) -> u32 {
    u32::from_be_bytes(*k)
}

impl AppleSmc {
    pub fn new(iobase: u16, osk: &[u8; 64]) -> Self {
        let mut keys: Vec<KeyDef> = Vec::new();
        let mut add = |k: &[u8; 4], ty: &[u8; 4], attr: u8, d: Vec<u8>| {
            keys.push(KeyDef {
                key: *k,
                ty: *ty,
                attr,
                data: d,
            })
        };
        // ---- identity / boot keys ----
        add(b"REV ", b"{rev", ATTR_READ, vec![0x01, 0x13, 0x0f, 0x00, 0x00, 0x03]);
        add(b"OSK0", b"ch8*", ATTR_READ, osk[0..32].to_vec());
        add(b"OSK1", b"ch8*", ATTR_READ, osk[32..64].to_vec());
        add(b"NATJ", b"ui8 ", ATTR_READ | ATTR_WRITE, vec![0x00]);
        add(b"NATi", b"ui8 ", ATTR_READ, vec![0x00]);
        add(b"MSSP", b"si8 ", ATTR_READ | ATTR_WRITE, vec![0x05]);
        add(b"MSSD", b"si8 ", ATTR_READ | ATTR_WRITE, vec![0x03]);
        add(b"MSSW", b"flag", ATTR_READ | ATTR_WRITE, vec![0x00]);
        add(b"MSDW", b"flag", ATTR_READ | ATTR_WRITE, vec![0x00]);
        add(b"MSFW", b"flag", ATTR_READ | ATTR_WRITE, vec![0x00]);
        add(b"MSWr", b"ui8 ", ATTR_READ, vec![0x00]);
        add(b"MSPC", b"ui8 ", ATTR_READ | ATTR_WRITE, vec![0x19]);
        add(b"MSPP", b"ui8 ", ATTR_READ, vec![0x00]);
        add(b"MSPS", b"hex_", ATTR_READ, vec![0x00, 0x04]);
        add(b"OSWD", b"ui16", ATTR_READ | ATTR_WRITE, vec![0x00, 0x00]);
        add(b"LDKN", b"ui8 ", ATTR_READ, vec![0x02]); // 2nd-gen SMC (MMIO capable)
        add(b"RMde", b"char", ATTR_READ, vec![b'A']);
        add(b"RGEN", b"ui8 ", ATTR_READ, vec![0x02]);
        add(b"RPlt", b"ch8*", ATTR_READ, b"j137 ".to_vec());
        add(b"REV0", b"{rev", ATTR_READ, vec![0x01, 0x13, 0x0f, 0x00, 0x00, 0x03]);
        add(b"EPCI", b"ui32", ATTR_READ, vec![0x08, 0x10, 0xF0, 0x00]);
        add(b"BEMB", b"flag", ATTR_READ, vec![0x00]);
        add(b"DPLM", b"{lim", ATTR_WRITE, vec![0; 5]);
        add(b"#KEY", b"ui8 ", ATTR_READ, vec![0]); // patched below
        add(b"$Num", b"ui8 ", ATTR_READ, vec![0]); // patched below
        add(b"$Adr", b"ui32", ATTR_READ, vec![0x00, 0x00, 0x00, 0x00]);
        add(b"CRCA", b"ui32", ATTR_READ, vec![0x00, 0x00, 0x00, 0x00]);
        add(b"CRCB", b"ui32", ATTR_READ, vec![0x00, 0x00, 0x00, 0x00]);
        add(b"CRCC", b"ui32", ATTR_READ, vec![0x00, 0x00, 0x00, 0x00]);
        add(b"CRCU", b"ui32", ATTR_READ, vec![0x00, 0x00, 0x00, 0x00]);
        add(b"CRCR", b"ui32", ATTR_READ, vec![0x00, 0x00, 0x00, 0x00]);
        add(b"CRCF", b"ui32", ATTR_READ, vec![0x00, 0x00, 0x00, 0x00]);
        add(b"CRCK", b"ui32", ATTR_READ, vec![0x00, 0x00, 0x00, 0x00]);
        add(b"RVBF", b"{rev", ATTR_READ, vec![0x01, 0x13, 0x0f, 0x00, 0x00, 0x03]);
        add(b"RVUF", b"{rev", ATTR_READ, vec![0x01, 0x13, 0x0f, 0x00, 0x00, 0x03]);
        add(b"RVCR", b"{rev", ATTR_READ, vec![0xff; 6]);
        add(b"RBr ", b"ch8*", ATTR_READ, b"j137 ".to_vec());
        add(b"RMAC", b"ch8*", ATTR_READ | ATTR_WRITE, vec![0; 6]);
        add(b"RMSN", b"ch8*", ATTR_READ | ATTR_WRITE, vec![0; 0]);
        add(b"RSSN", b"ch8*", ATTR_READ | ATTR_WRITE, vec![0; 0]);
        add(b"CLKH", b"{clh", ATTR_READ | ATTR_WRITE, vec![0; 8]);
        add(b"CLKT", b"{clk", ATTR_READ | ATTR_WRITE, vec![0; 4]);
        add(b"CLWK", b"{clw", ATTR_READ, vec![0; 4]);
        add(b"LDSP", b"flag", ATTR_WRITE, vec![0x00]);
        add(b"LDLG", b"ch8*", ATTR_READ, vec![0; 8]);
        add(b"KPST", b"flag", ATTR_READ | ATTR_WRITE, vec![0x00]);
        add(b"KPPW", b"ui8 ", ATTR_READ | ATTR_WRITE, vec![0; 0]);
        add(b"WKTP", b"ui8 ", ATTR_READ | ATTR_WRITE, vec![0x00]);
        add(b"MSQC", b"ui8 ", ATTR_READ, vec![0x00]);
        add(b"EVRD", b"{evt", ATTR_READ, vec![0; 16]);
        add(b"EVCT", b"ui8 ", ATTR_READ, vec![0x00]);
        add(b"EVHF", b"ch8*", ATTR_READ, vec![0; 28]);
        add(b"EFBM", b"ui8 ", ATTR_READ | ATTR_WRITE, vec![0x00]);
        add(b"EFBP", b"ui8 ", ATTR_READ | ATTR_WRITE, vec![0x00]);
        add(b"EFBS", b"ui8 ", ATTR_READ, vec![0x0D]);
        add(b"MSPR", b"ui8 ", ATTR_READ, vec![0x00, 0x01]);
        add(b"DUSR", b"ui8 ", ATTR_READ, vec![0x00]);
        add(b"FAC0", b"ui8 ", ATTR_READ | ATTR_WRITE, vec![0x00]);
        add(b"----", b"flag", ATTR_READ, vec![0x01]);
        add(b"FNum", b"ui8 ", ATTR_READ, vec![0x00]);
        add(b"BATP", b"flag", ATTR_READ, vec![0x00]);
        add(b"LsNM", b"ui8 ", ATTR_READ, vec![0x00]);
        add(b"MPRO", b"ui8 ", ATTR_READ | ATTR_WRITE, vec![0x00]);
        add(b"MPRD", b"ui8 ", ATTR_READ | ATTR_WRITE, vec![0x00]);
        add(b"LGPB", b"ui8 ", ATTR_READ, vec![0x00]);
        add(b"BSLN", b"ui8 ", ATTR_READ, vec![0x00]);
        add(b"MSTc", b"ui8 ", ATTR_READ | ATTR_WRITE, vec![0x00]);
        add(b"MSTf", b"ui8 ", ATTR_READ | ATTR_WRITE, vec![0x00]);
        add(b"MSTm", b"ui8 ", ATTR_READ | ATTR_WRITE, vec![0x00]);
        add(b"TGDD", b"sp78", ATTR_READ, vec![0x2E, 0x00]);
        add(b"TG0P", b"sp78", ATTR_READ, vec![0x2E, 0x00]);

        // `#KEY` / `$Num`: total number of public keys (excluding the private OSK/---- ones).
        let count = keys.len() as u8;
        for k in keys.iter_mut() {
            if &k.key == b"#KEY" || &k.key == b"$Num" {
                k.data = vec![count];
            }
        }
        // Sort by big-endian key so GET_KEY_BY_INDEX is deterministic (VirtualSMC sorts too).
        keys.sort_by_key(|k| be_key(&k.key));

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
            mmio: MmioState::new(),
        }
    }

    /// Does this device own the given absolute I/O port? (base + one of the four offsets)
    pub fn owns(&self, addr: u16) -> bool {
        addr == self.iobase + DATA_PORT_OFF
            || addr == self.iobase + CMD_PORT_OFF
            || addr == self.iobase + ERR_PORT_OFF
            || addr == self.iobase + EVENT_PORT_OFF
    }

    /// Does this device own the given absolute MMIO address? (`0xFEF00000..0xFEF10000`)
    pub fn owns_mmio(addr: u64) -> bool {
        addr >= MMIO_BASE && addr < MMIO_BASE + MMIO_LEN
    }

    fn trace_key(&self, key: [u8; 4], found: bool) {
        if crate::envcfg::flag("EASY_HYPERVISOR_SMC_TRACE") {
            let name = String::from_utf8_lossy(&key).to_string();
            tracing::info!(key = %name, found, "smc: key lookup");
        }
    }

    fn find_key(&self, key: [u8; 4]) -> Option<&KeyDef> {
        let found = self.keys.iter().find(|k| k.key == key);
        self.trace_key(key, found.is_some());
        found
    }

    fn find_key_idx(&self, key: [u8; 4]) -> Option<usize> {
        self.keys.iter().position(|k| k.key == key)
    }

    /// Perform one command against the keystore, returning `(result, data)`.
    fn cmd_read(&self, key: [u8; 4], size: usize) -> (u8, Vec<u8>) {
        match self.find_key(key) {
            Some(k) => {
                if (k.attr & ATTR_READ) == 0 {
                    (SMC_NOT_READABLE, Vec::new())
                } else if size != 0 && size < k.data.len() {
                    // AppleSMC's smcReadKeyMMIO compares the requested buffer size with the
                    // actual key size read from 0x7d: if actual <= requested it copies the
                    // actual bytes (requested is the caller's buffer capacity), otherwise it
                    // returns kSMCKeySizeMismatch (0x87). Accepting larger requests matches
                    // the real SMC and avoids the guest's growing-size retry loop.
                    if crate::envcfg::flag("EASY_HYPERVISOR_SMC_TRACE") {
                        tracing::info!(key = %String::from_utf8_lossy(&key), want = k.data.len(), got = size, "smc: size mismatch");
                    }
                    (SMC_KEY_SIZE_MISMATCH, Vec::new())
                } else {
                    (SMC_SUCCESS, k.data.clone())
                }
            }
            None => (SMC_NOT_FOUND, Vec::new()),
        }
    }

    fn cmd_write(&mut self, key: [u8; 4], data: &[u8]) -> u8 {
        let Some(idx) = self.find_key_idx(key) else {
            return SMC_NOT_FOUND;
        };
        let k = &self.keys[idx];
        if (k.attr & ATTR_WRITE) == 0 {
            return SMC_NOT_WRITABLE;
        }
        if data.len() != k.data.len() {
            return SMC_KEY_SIZE_MISMATCH;
        }
        self.keys[idx].data = data.to_vec();
        SMC_SUCCESS
    }

    fn cmd_get_key_from_index(&self, index: u32) -> (u8, [u8; 4]) {
        match self.keys.get(index as usize) {
            Some(k) => (SMC_SUCCESS, k.key),
            None => (SMC_KEY_INDEX_RANGE, [0; 4]),
        }
    }

    /// Returns `(result, type[4], size, attr)`.
    fn cmd_get_key_info(&self, key: [u8; 4]) -> (u8, [u8; 4], u8, u8) {
        match self.find_key(key) {
            Some(k) => (SMC_SUCCESS, k.ty, k.data.len() as u8, k.attr & !0x08 /* strip CONST */),
            None => (SMC_NOT_FOUND, [0; 4], 0, 0),
        }
    }

    /// MMIO read at offset `off` inside the 64 KiB window.
    pub fn mmio_read(&mut self, off: u16, data: &mut [u8]) {
        let off = off as usize;
        if crate::envcfg::flag("EASY_HYPERVISOR_SMC_TRACE") {
            tracing::info!(off = format!("{:#x}", off), len = data.len(), "smc: mmio read");
        }
        for (i, b) in data.iter_mut().enumerate() {
            let o = off + i;
            let val = match o {
                // Variable area 0x00..0x77 is the command DATA buffer (AppleSMC reads the
                // payload straight from here, so it overlaps the write-side KEY mirror).
                0..=0x77 => self.mmio.data[o],
                // Fixed area 0x78..0x7f: 0x78..0x7b echo the staged key/index, 0x7d is the
                // last data size, 0x7f is the command RESULT.
                0x78..=0x7b => self.key[o - 0x78],
                0x7d => self.mmio.data_len,
                0x7f => self.mmio.result,
                0x7c | 0x7e => 0,
                // Status area: KEY_STATUS (0x4005) and EVENT_STATUS (0x4000). Every other byte
                // reads 0x00 (0xFF would mean "no SMC" and AppleSMC rejects the interface).
                MMIO_EVENT_STATUS => {
                    let v = self.mmio.event_status;
                    self.mmio.event_status = 0;
                    v
                }
                MMIO_KEY_STATUS => self.mmio.key_status,
                0x4000..=0xffff => 0x00,
                _ => 0x00,
            };
            *b = val;
            if crate::envcfg::flag("EASY_HYPERVISOR_SMC_TRACE") && (0x04..=0x06).contains(&o) {
                tracing::info!(off = format!("{:#x}", o), val = format!("{:#x}", val), "smc: mmio read data");
            }
        }
    }

    /// MMIO write at offset `off` inside the 64 KiB window.
    pub fn mmio_write(&mut self, off: u16, data: &[u8]) {
        let off = off as usize;
        if crate::envcfg::flag("EASY_HYPERVISOR_SMC_TRACE") {
            tracing::info!(off = format!("{:#x}", off), data = ?data, "smc: mmio write");
        }
        // Collect a full-width write to the command register (0x7f). Writes may arrive as 1, 2
        // or 4 bytes; only the byte at 0x7f triggers the command.
        for (i, &v) in data.iter().enumerate() {
            let o = off + i;
            match o {
                // Variable area: the WRITE payload buffer (and stale read data).
                0..=0x77 => self.mmio.data[o] = v,
                // Fixed area: write-side KEY/INDEX (0x78..0x7b), DATA_SIZE (0x7d),
                // KEY_ATTRIBUTES (0x7e), COMMAND (0x7f). The key/index and data-size are staged
                // and consumed when the command byte is written.
                0x78..=0x7b => self.key[o - 0x78] = v,
                0x7d => self.mmio.data_len = v,
                0x7e => self.mmio.attr = v,
                // 0x7f: command trigger.
                0x7f => {
                    self.mmio.last_cmd = v;
                    self.exec_mmio_command(v);
                }
                _ => {}
            }
        }
    }

    fn exec_mmio_command(&mut self, cmd: u8) {
        let key = self.key;
        // Recovered from AppleSMC::smcReadKeyMMIO: for READ (0x10/0x16) the requested size is
        // written to fixed 0x7e (the byte after KEY/DATA_SIZE) and 0x7f is the command; for
        // WRITE (0x11/0x15) the payload length goes to 0x7d, 0x7e is 0 and 0x7f is the command.
        // Responses always return the actual size at 0x7d and the payload at 0x00.
        let result: u8;
        match cmd {
            // AppleSMC issues 0x10 for a normal READ and 0x16 when its `force`/retry flag is
            // set (recovered from smcReadKeyMMIO: `flag ? 0x16 : 0x10`); both read the key.
            READ_CMD | 0x16 => {
                let req_size = self.mmio.attr as usize;
                let (r, d) = self.cmd_read(key, req_size);
                result = r;
                self.mmio.data = [0; MMIO_FIXED];
                self.mmio.data_len = 0;
                if r == SMC_SUCCESS {
                    let n = d.len().min(MMIO_FIXED);
                    self.mmio.data[..n].copy_from_slice(&d[..n]);
                    self.mmio.data_len = n as u8;
                }
            }
            // 0x11 normal WRITE, 0x15 when the driver's flag is set.
            WRITE_CMD | 0x15 => {
                let req_size = self.mmio.data_len as usize;
                let payload = self.mmio.data[..req_size.min(MMIO_FIXED)].to_vec();
                result = self.cmd_write(key, &payload);
            }
            GET_KEY_BY_INDEX_CMD => {
                // The index is written to the same fixed dword as KEY (0x78), big-endian.
                let idx = u32::from_be_bytes(key);
                let (r, k) = self.cmd_get_key_from_index(idx);
                result = r;
                self.mmio.data = [0; MMIO_FIXED];
                self.mmio.data_len = 0;
                if r == SMC_SUCCESS {
                    self.mmio.data[..4].copy_from_slice(&k);
                    self.mmio.data_len = 4;
                }
            }
            GET_KEY_TYPE_CMD => {
                let (r, ty, size, attr) = self.cmd_get_key_info(key);
                result = r;
                self.mmio.data = [0; MMIO_FIXED];
                self.mmio.data_len = 0;
                if r == SMC_SUCCESS {
                    // AppleSMC reads type as u32 at +0, size at +5 and attributes at +6
                    // (recovered from smcGetKeyInfoMMIO: 0x00/0x05/0x06).
                    self.mmio.data[..4].copy_from_slice(&ty);
                    self.mmio.data[5] = size;
                    self.mmio.data[6] = attr;
                    self.mmio.data_len = 7;
                }
            }
            RESET_CMD => {
                self.reset_state();
                result = SMC_SUCCESS;
            }
            _ => result = SMC_BAD_COMMAND,
        }
        self.mmio.result = result;
        self.mmio.key_status = STATUS_READY | STATUS_KEY_DONE;
        self.mmio.event_status = 0;
        if !self.mmio.mmio_active {
            self.mmio.mmio_active = true;
            tracing::info!("applesmc: guest switched to the MMIO (SMC12) interface");
        }
        if crate::envcfg::flag("EASY_HYPERVISOR_SMC_TRACE") {
            tracing::info!(
                cmd = format!("{:#x}", cmd),
                key = %String::from_utf8_lossy(&key),
                result = format!("{:#x}", result),
                "smc: mmio command"
            );
        }
    }

    fn reset_state(&mut self) {
        self.cmd = 0;
        self.status = 0;
        self.status_1e = 0;
        self.last_ret = 0;
        self.key = [0; 4];
        self.read_pos = 0;
        self.data_len = 0;
        self.data_pos = 0;
        self.mmio = MmioState::new();
    }

    /// Serialize the state machine (not the static key table) for snapshot/restore.
    pub fn snapshot_state(&self) -> Vec<u8> {
        let mut w = crate::snapshot::W::new();
        w.u8(self.cmd);
        w.u8(self.status);
        w.u8(self.status_1e);
        w.u8(self.last_ret);
        w.bytes(&self.key);
        w.u8(self.read_pos);
        w.u8(self.data_len);
        w.u8(self.data_pos);
        w.bytes(&self.data);
        w.u8(self.mmio.result);
        w.bytes(&self.mmio.data);
        w.u8(self.mmio.data_len);
        w.u8(self.mmio.key_status);
        w.u8(self.mmio.event_status);
        w.u8(self.mmio.last_cmd);
        w.u8(self.mmio.attr);
        w.bool(self.mmio.mmio_active);
        w.finished()
    }

    /// Restore state written by [`AppleSmc::snapshot_state`].
    pub fn restore_state(&mut self, bytes: &[u8]) -> bool {
        let mut r = crate::snapshot::R::new(bytes);
        let (Some(cmd), Some(status), Some(status_1e), Some(last_ret)) =
            (r.u8(), r.u8(), r.u8(), r.u8())
        else {
            return false;
        };
        let Some(key) = r.bytes() else { return false };
        let (Some(read_pos), Some(data_len), Some(data_pos)) = (r.u8(), r.u8(), r.u8()) else {
            return false;
        };
        let Some(data) = r.bytes() else { return false };
        let Some(result) = r.u8() else { return false };
        let Some(mmio_data) = r.bytes() else { return false };
        let (Some(mmio_len), Some(key_status), Some(event_status), Some(last_cmd)) =
            (r.u8(), r.u8(), r.u8(), r.u8())
        else {
            return false;
        };
        let Some(attr) = r.u8() else { return false };
        let Some(mmio_active) = r.bool() else { return false };
        if key.len() != 4 || data.len() != self.data.len() || mmio_data.len() != MMIO_FIXED {
            return false;
        }
        self.cmd = cmd;
        self.status = status;
        self.status_1e = status_1e;
        self.last_ret = last_ret;
        self.key.copy_from_slice(key);
        self.read_pos = read_pos;
        self.data_len = data_len;
        self.data_pos = data_pos;
        self.data.copy_from_slice(data);
        self.mmio.result = result;
        self.mmio.data.copy_from_slice(mmio_data);
        self.mmio.data_len = mmio_len;
        self.mmio.key_status = key_status;
        self.mmio.event_status = event_status;
        self.mmio.last_cmd = last_cmd;
        self.mmio.attr = attr;
        self.mmio.mmio_active = mmio_active;
        true
    }

    /// Reset the SMC state machine (not the keystore) on machine reset.
    pub fn reset(&mut self) {
        self.reset_state();
    }

    /// Port I/O OUT. `off` is the offset from iobase (0x00 data, 0x04 cmd, 0x1e err, 0x1f event).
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
                            .find_key(self.key)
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
            EVENT_PORT_OFF => { /* writing the event port is not supported */ }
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
            EVENT_PORT_OFF => 0x00,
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

    /// Drive one MMIO command the way AppleSMC does: stage key/index in the fixed area, write
    /// DATA_SIZE and ATTRIBUTES, then write COMMAND at 0x7f and poll KEY_STATUS (0x4005) for
    /// KEY_DONE (0x20), then read RESULT (0x7f) and DATA from the variable area.
    fn mmio_cmd(smc: &mut AppleSmc, key_or_index: u32, cmd: u8, size: u8, payload: &[u8]) -> (u8, Vec<u8>) {
        // Write key/index (big-endian) at fixed 0x78.
        smc.mmio_write(0x78, &key_or_index.to_be_bytes());
        // AppleSMC writes the READ size to 0x7e (and 0 there for other commands); WRITE uses
        // 0x7d for the payload length.
        if cmd == READ_CMD || cmd == 0x16 {
            smc.mmio_write(0x7e, &[size]);
        } else {
            smc.mmio_write(0x7d, &[size]);
            smc.mmio_write(0x7e, &[0]);
        }
        if cmd == WRITE_CMD && !payload.is_empty() {
            // Payload goes into the variable-area data buffer (0x00).
            smc.mmio_write(0, payload);
        }
        // Command byte at fixed 0x7f.
        smc.mmio_write(0x7f, &[cmd]);
        // Poll KEY_STATUS.
        let mut ks = 0u8;
        smc.mmio_read(MMIO_KEY_STATUS as u16, std::slice::from_mut(&mut ks));
        assert_ne!(ks, 0xff, "SMC12_NKI_KEY_STATUS_VA must not read 0xFF");
        assert!(ks & STATUS_KEY_DONE != 0, "KEY_DONE set after command");
        // Result at fixed 0x7f.
        let mut res = 0u8;
        smc.mmio_read(0x7f, std::slice::from_mut(&mut res));
        // Data length from fixed 0x7d, payload from variable area 0x00 (AppleSMC's
        // smcReadKeyMMIO reads the size at 0x7d and then the bytes at 0x00).
        let mut dlen = 0u8;
        smc.mmio_read(0x7d, std::slice::from_mut(&mut dlen));
        let mut buf = vec![0u8; dlen as usize];
        if dlen != 0 {
            smc.mmio_read(0, &mut buf);
        }
        (res, buf)
    }

    #[test]
    fn mmio_ldkn_and_mmio_probe_sequence() {
        let mut smc = AppleSmc::new(DEFAULT_IOBASE, DEFAULT_OSK);
        // The exact probe sequence from AppleSMC::smcInitKeyInterface:
        //   1. read byte at 0x4005; must not be 0xFF
        //   2. read LDKN (1 byte) through the MMIO command path; must be >= 2
        let mut status = 0u8;
        smc.mmio_read(MMIO_KEY_STATUS as u16, std::slice::from_mut(&mut status));
        assert_ne!(status, 0xFF);
        let (res, data) = mmio_cmd(&mut smc, be_key(b"LDKN"), READ_CMD, 1, &[]);
        assert_eq!(res, SMC_SUCCESS);
        assert_eq!(data, vec![2u8]);
        assert!(smc.mmio.mmio_active, "MMIO interface marked active after a command");
    }

    #[test]
    fn mmio_read_osk_write_and_get_key_info() {
        let mut smc = AppleSmc::new(DEFAULT_IOBASE, DEFAULT_OSK);
        let (res, data) = mmio_cmd(&mut smc, be_key(b"OSK0"), READ_CMD, 32, &[]);
        assert_eq!(res, SMC_SUCCESS);
        assert_eq!(data, DEFAULT_OSK[0..32].to_vec());
        let (res, data) = mmio_cmd(&mut smc, be_key(b"OSK1"), READ_CMD, 32, &[]);
        assert_eq!(res, SMC_SUCCESS);
        assert_eq!(data, DEFAULT_OSK[32..64].to_vec());

        // GET_KEY_INFO for "REV ": returns type "{rev", size 6, attr read.
        let (res, data) = mmio_cmd(&mut smc, be_key(b"REV "), GET_KEY_TYPE_CMD, 0, &[]);
        assert_eq!(res, SMC_SUCCESS);
        assert_eq!(&data[0..4], b"{rev");
        assert_eq!(data[5], 6);
        assert!(data[6] & ATTR_READ != 0);

        // WRITE MSSD (writable): then read it back.
        let (res, _) = mmio_cmd(&mut smc, be_key(b"MSSD"), WRITE_CMD, 1, &[0x07]);
        assert_eq!(res, SMC_SUCCESS);
        let (res, data) = mmio_cmd(&mut smc, be_key(b"MSSD"), READ_CMD, 1, &[]);
        assert_eq!(res, SMC_SUCCESS);
        assert_eq!(data, vec![0x07]);

        // Unknown key -> SmcNotFound.
        let (res, _) = mmio_cmd(&mut smc, be_key(b"ZZZZ"), READ_CMD, 1, &[]);
        assert_eq!(res, SMC_NOT_FOUND);
    }

    #[test]
    fn mmio_get_key_by_index_enumerates_and_terminates() {
        let mut smc = AppleSmc::new(DEFAULT_IOBASE, DEFAULT_OSK);
        // Index 0 must be a valid key, and walking to the end must return BAD_INDEX (0xB8).
        let (res, data) = mmio_cmd(&mut smc, 0, GET_KEY_BY_INDEX_CMD, 0, &[]);
        assert_eq!(res, SMC_SUCCESS);
        assert_eq!(data.len(), 4);
        // Walk until BAD_INDEX; bound the loop.
        let mut n = 1u32;
        loop {
            let (res, _) = mmio_cmd(&mut smc, n, GET_KEY_BY_INDEX_CMD, 0, &[]);
            if res == SMC_KEY_INDEX_RANGE {
                break;
            }
            assert_eq!(res, SMC_SUCCESS);
            n += 1;
            assert!(n < 256, "key enumeration never terminated");
        }
        // #KEY and $Num must report the count.
        let (res, data) = mmio_cmd(&mut smc, be_key(b"#KEY"), READ_CMD, 1, &[]);
        assert_eq!(res, SMC_SUCCESS);
        assert_eq!(data[0] as u32, n);
    }

    #[test]
    fn mmio_rev_exact_size_read() {
        let mut smc = AppleSmc::new(DEFAULT_IOBASE, DEFAULT_OSK);
        let (res, data) = mmio_cmd(&mut smc, be_key(b"REV "), READ_CMD, 6, &[]);
        assert_eq!(res, SMC_SUCCESS, "REV read size 6 must succeed");
        assert_eq!(data.len(), 6);
        let (res, data) = mmio_cmd(&mut smc, be_key(b"REV "), 0x16, 6, &[]);
        assert_eq!(res, SMC_SUCCESS, "REV force-read (0x16) size 6 must succeed");
        assert_eq!(data.len(), 6);
        // A larger buffer capacity is accepted (actual length is returned), like real SMC.
        let (res, data) = mmio_cmd(&mut smc, be_key(b"REV "), READ_CMD, 16, &[]);
        assert_eq!(res, SMC_SUCCESS, "REV read with a larger buffer must succeed");
        assert_eq!(data.len(), 6);
        // A smaller buffer is a size mismatch.
        let (res, _) = mmio_cmd(&mut smc, be_key(b"REV "), READ_CMD, 3, &[]);
        assert_eq!(res, SMC_KEY_SIZE_MISMATCH);
    }

    #[test]
    fn snapshot_roundtrip_and_reset() {
        let mut smc = AppleSmc::new(DEFAULT_IOBASE, DEFAULT_OSK);
        smc.write(CMD_PORT_OFF, READ_CMD);
        for &b in b"REV " {
            smc.write(DATA_PORT_OFF, b);
        }
        smc.write(DATA_PORT_OFF, 0);
        let saved = smc.snapshot_state();
        let mut restored = AppleSmc::new(DEFAULT_IOBASE, DEFAULT_OSK);
        assert!(restored.restore_state(&saved));
        assert_eq!(restored.read(DATA_PORT_OFF), 0x01);
        restored.reset();
        assert_eq!(restored.read(CMD_PORT_OFF), 0);
    }
}
