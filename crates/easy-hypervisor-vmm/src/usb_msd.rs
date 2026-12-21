//! USB Mass Storage (Bulk-Only Transport + SCSI transparent command set) behind the xHCI
//! controller. This is the qemu `usb-storage` device: the Windows install recipe attaches the
//! answer CD (`answer-windows-11.iso`) and the virtio-win driver CD as `usb-storage` on the xHCI
//! bus, and Windows' inbox `usbstor.sys` + `disk.sys`/`cdrom.sys` bind to interface class 0x08
//! subclass 0x06 protocol 0x50. The AHCI SATAPI path alone was not enough: Setup's answer-file
//! lookup scans removable USB storage first on the qemu reference, and the media here are
//! read-only CD-ROM images.
//!
//! Scope: read-only SCSI media (CD-ROM / DVD-ROM), the commands Windows' `usbstor` sends while
//! enumerating and reading an ISO: INQUIRY, TEST UNIT READY, REQUEST SENSE, READ CAPACITY(10/16),
//! MODE SENSE(6/10), READ TOC, GET CONFIGURATION, READ DISC INFORMATION, READ DVD STRUCTURE,
//! GET EVENT STATUS NOTIFICATION, READ(10/12), REPORT LUNS, plus the no-data control commands.
//! Writes are refused with CHECK CONDITION (the media are mounted read-only).

use crate::disk::Disk;

/// CBW / CSW signatures (USB Mass Storage Class Bulk-Only Transport 1.0 §5).
const CBW_SIG: u32 = 0x4342_5355; // "USBC"
const CSW_SIG: u32 = 0x5342_5355; // "USBS"

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Idle,
    DataIn,
    DataOut,
    Status,
}

/// One USB mass-storage device backed by a raw image.
pub struct UsbMsd {
    disk: Box<dyn Disk>,
    block_size: u64,
    cdrom: bool,
    state: State,
    tag: u32,
    reply: Vec<u8>,
    pos: usize,
    residue: u32,
    status: u8,
    out_remaining: u32,
    /// Partial CBW accumulator (a host may split the 31-byte CBW across transfers).
    cbw_buf: Vec<u8>,
}

impl UsbMsd {
    pub fn new(disk: Box<dyn Disk>, block_size: u64, cdrom: bool) -> Self {
        UsbMsd {
            disk,
            block_size,
            cdrom,
            state: State::Idle,
            tag: 0,
            reply: Vec::new(),
            pos: 0,
            residue: 0,
            status: 0,
            out_remaining: 0,
            cbw_buf: Vec::new(),
        }
    }

    pub fn is_cdrom(&self) -> bool {
        self.cdrom
    }

    pub fn block_size(&self) -> u64 {
        self.block_size
    }

    pub fn len(&self) -> u64 {
        self.disk.len()
    }

    pub fn is_idle(&self) -> bool {
        self.state == State::Idle
    }

    fn blocks(&self) -> u64 {
        self.disk.len() / self.block_size
    }

    /// Parse a 31-byte Command Block Wrapper and start executing the SCSI command.
    /// Returns false if the CBW signature is invalid.
    pub fn handle_cbw(&mut self, cbw: &[u8; 31]) -> bool {
        let sig = u32::from_le_bytes([cbw[0], cbw[1], cbw[2], cbw[3]]);
        if sig != CBW_SIG {
            return false;
        }
        self.tag = u32::from_le_bytes([cbw[4], cbw[5], cbw[6], cbw[7]]);
        let data_len = u32::from_le_bytes([cbw[8], cbw[9], cbw[10], cbw[11]]);
        let dir_in = cbw[12] & 0x80 != 0;
        let cb_len = (cbw[14] as usize).min(16);
        let mut cdb = [0u8; 16];
        cdb[..cb_len].copy_from_slice(&cbw[15..15 + cb_len]);
        self.pos = 0;
        self.reply.clear();
        self.residue = 0;
        self.status = 0;

        let (data, ok) = self.scsi_command(&cdb, data_len as usize);
        if !ok && crate::envcfg::flag("EHYP_TRACE_USBMSD") {
            tracing::info!(cdb = format!("{:02x?}", &cdb[..12]), data_len, dir_in, "usb_msd: CHECK CONDITION");
        }
        if !ok {
            // CHECK CONDITION: status 1 in the CSW, sense key in REQUEST SENSE.
            self.status = 1;
            self.residue = data_len;
            if dir_in && data_len > 0 {
                // Sending an empty data phase is legal for a failed command; some hosts expect
                // the CSW immediately, so go straight to Status.
                self.state = State::Status;
            } else if !dir_in && data_len > 0 {
                self.out_remaining = data_len;
                self.state = State::DataOut;
            } else {
                self.state = State::Status;
            }
            return true;
        }
        if dir_in && data_len > 0 {
            let mut d = data;
            if d.len() > data_len as usize {
                d.truncate(data_len as usize);
            }
            self.residue = data_len.saturating_sub(d.len() as u32);
            self.reply = d;
            self.state = if self.reply.is_empty() { State::Status } else { State::DataIn };
        } else if !dir_in && data_len > 0 {
            self.out_remaining = data_len;
            self.state = State::DataOut;
        } else {
            self.residue = 0;
            self.state = State::Status;
        }
        true
    }

    /// Feed one bulk-OUT payload. While idle it accumulates the 31-byte CBW; during a data-out
    /// phase it consumes the payload. Returns the number of bytes accepted (always all of `data`).
    pub fn feed_out(&mut self, data: &[u8]) -> usize {
        if self.state == State::DataOut {
            let n = (self.out_remaining as usize).min(data.len());
            self.out_remaining -= n as u32;
            self.residue = self.out_remaining;
            if self.out_remaining == 0 {
                self.state = State::Status;
            }
            return data.len();
        }
        if self.state != State::Idle {
            return data.len();
        }
        let mut off = 0usize;
        while off < data.len() {
            let need = 31 - self.cbw_buf.len();
            let take = need.min(data.len() - off);
            self.cbw_buf.extend_from_slice(&data[off..off + take]);
            off += take;
            if self.cbw_buf.len() == 31 {
                let mut cbw = [0u8; 31];
                cbw.copy_from_slice(&self.cbw_buf);
                self.cbw_buf.clear();
                if !self.handle_cbw(&cbw) {
                    // Invalid CBW: stall the pipe (report phase error).
                    self.status = 2;
                    self.state = State::Status;
                }
                // If the command has a data-out phase, subsequent bytes belong to it.
                if self.state == State::DataOut && off < data.len() {
                    let n = (self.out_remaining as usize).min(data.len() - off);
                    self.out_remaining -= n as u32;
                    self.residue = self.out_remaining;
                    if self.out_remaining == 0 {
                        self.state = State::Status;
                    }
                    off += n;
                }
            }
        }
        data.len()
    }

    /// True when the device has data or a CSW ready for a bulk-IN transfer.
    pub fn has_in(&self) -> bool {
        matches!(self.state, State::DataIn | State::Status)
    }

    /// Produce the next bulk-IN chunk for a transfer of at most `max` bytes.
    /// Returns None when the device would NAK (nothing to send yet).
    pub fn next_in(&mut self, max: usize) -> Option<Vec<u8>> {
        match self.state {
            State::Idle | State::DataOut => None,
            State::DataIn => {
                // USB BOT: the data phase and the CSW are SEPARATE bulk-IN transfers. Never
                // concatenate the CSW onto the last data packet — Windows' usbstor treats the
                // short data packet as end-of-data and then expects a fresh CSW transfer.
                let remaining = self.reply.len() - self.pos;
                let n = remaining.min(max);
                let out = self.reply[self.pos..self.pos + n].to_vec();
                self.pos += n;
                if self.pos >= self.reply.len() {
                    self.state = State::Status;
                }
                Some(out)
            }
            State::Status => {
                let out = self.csw().to_vec();
                self.state = State::Idle;
                Some(out)
            }
        }
    }

    fn csw(&self) -> [u8; 13] {
        let mut c = [0u8; 13];
        c[0..4].copy_from_slice(&CSW_SIG.to_le_bytes());
        c[4..8].copy_from_slice(&self.tag.to_le_bytes());
        c[8..12].copy_from_slice(&self.residue.to_le_bytes());
        c[12] = self.status;
        c
    }

    fn read_blocks(&mut self, lba: u64, count: u64, max_len: usize) -> Option<Vec<u8>> {
        let total_blocks = self.blocks();
        if lba >= total_blocks {
            return None;
        }
        let count = count.min(total_blocks - lba);
        let mut bytes = (count * self.block_size) as usize;
        if max_len != 0 {
            bytes = bytes.min(max_len);
        }
        // Round up to a whole number of blocks; the SCSI layer transfers whole blocks.
        bytes = (bytes / self.block_size as usize) * self.block_size as usize;
        let mut out = vec![0u8; bytes];
        if bytes > 0 {
            self.disk.read_at(&mut out, lba * self.block_size).ok()?;
        }
        Some(out)
    }

    /// Execute one SCSI CDB. Returns `(data, ok)` where `ok == false` means CHECK CONDITION.
    fn scsi_command(&mut self, cdb: &[u8; 16], data_len: usize) -> (Vec<u8>, bool) {
        let be16 = |b: &[u8]| u16::from_be_bytes([b[0], b[1]]);
        let be32 = |b: &[u8]| u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
        match cdb[0] {
            // TEST UNIT READY
            0x00 => (Vec::new(), true),
            // REQUEST SENSE: fixed-format sense data. The key is 0 for the read-only media.
            0x03 => {
                let mut d = vec![0u8; 18];
                d[0] = 0x70 | 0x80;
                d[2] = 0x05; // ILLEGAL REQUEST (no sense data captured for the previous command)
                d[7] = 10;
                d[12] = 0x20;
                let n = (cdb[4] as usize).clamp(1, d.len());
                d.truncate(n);
                (d, true)
            }
            // INQUIRY: 36-byte standard response. CD-ROMs use PDT 0x05 with the removable bit.
            // EVPD (cdb[1] bit0) selects a VPD page: 0x00 = supported pages, 0x80 = unit serial.
            0x12 => {
                let alloc = be16(&cdb[3..5]) as usize;
                if cdb[1] & 1 != 0 {
                    let page = cdb[2];
                    let d = match page {
                        0x00 => vec![0x00, 0x00, 0x00, 0x03, 0x00, 0x80, 0x83],
                        0x80 => {
                            let serial = b"QM00001";
                            let mut v = vec![0x00, 0x80, 0x00, serial.len() as u8];
                            v.extend_from_slice(serial);
                            v
                        }
                        0x83 => {
                            let id = b"QEMU HARDDISK   2.5+";
                            let mut v = vec![0x00, 0x83, 0x00, (id.len() + 4) as u8];
                            v.push(0x02); // code set: ASCII
                            v.push(0x01); // identifier type: T10 vendor ID
                            v.push(0x00);
                            v.push(id.len() as u8);
                            v.extend_from_slice(id);
                            v
                        }
                        _ => Vec::new(),
                    };
                    if d.is_empty() {
                        return (Vec::new(), false);
                    }
                    let n = if alloc == 0 { d.len() } else { alloc.min(d.len()) };
                    return (d[..n].to_vec(), true);
                }
                let mut d = vec![0u8; 36];
                if self.cdrom {
                    d[0] = 0x05;
                    d[1] = 0x80;
                    d[8..16].copy_from_slice(b"QEMU    ");
                    d[16..32].copy_from_slice(b"QEMU DVD-ROM    ");
                    d[32..36].copy_from_slice(b"2.5+");
                } else {
                    d[0] = 0x00;
                    d[1] = 0x00;
                    d[8..16].copy_from_slice(b"QEMU    ");
                    d[16..32].copy_from_slice(b"QEMU HARDDISK   ");
                    d[32..36].copy_from_slice(b"2.5+");
                }
                d[2] = 0x02; // SCSI-2
                d[3] = 0x02; // response data format
                d[4] = 31; // additional length
                let n = if alloc == 0 { d.len() } else { alloc.min(d.len()) };
                d.truncate(n);
                (d, true)
            }
            // READ CAPACITY(10)
            0x25 => {
                let last = self.blocks().saturating_sub(1).min(u32::MAX as u64) as u32;
                let mut d = vec![0u8; 8];
                d[0..4].copy_from_slice(&last.to_be_bytes());
                d[4..8].copy_from_slice(&(self.block_size as u32).to_be_bytes());
                (d, true)
            }
            // SERVICE ACTION IN(16) / READ CAPACITY(16)
            0x9E => {
                let last = self.blocks().saturating_sub(1);
                let mut d = vec![0u8; 32];
                d[0..8].copy_from_slice(&last.to_be_bytes());
                d[8..12].copy_from_slice(&(self.block_size as u32).to_be_bytes());
                (d, true)
            }
            // MODE SENSE(6) / MODE SENSE(10): header plus an optional page. Windows' cdrom.sys
            // asks for page 0x2A (MM capabilities/mechanical status) and page 0x3F (all pages);
            // a reply whose page code does not echo the request makes it retry every ~11 s.
            0x1A => {
                let page = cdb[2] & 0x3f;
                let alloc = cdb[4] as usize;
                if page == 0x2a {
                    let mut d = vec![0u8; 4 + 0x20];
                    d[0] = (d.len() - 1) as u8;
                    d[2] = 0x2a;
                    d[3] = 0x1c;
                    d[4] = 0x2a;
                    d[5] = 0x1c;
                    if alloc != 0 && alloc < d.len() {
                        d.truncate(alloc);
                    }
                    (d, true)
                } else if page == 0x3f {
                    let mut d = vec![0u8; 4 + 4];
                    d[0] = 7;
                    d[2] = 0x2a;
                    d[3] = 0x04;
                    d[4] = 0x2a;
                    d[5] = 0x04;
                    if alloc != 0 && alloc < d.len() {
                        d.truncate(alloc);
                    }
                    (d, true)
                } else {
                    let n = if alloc == 0 { 4 } else { alloc.min(4) };
                    (vec![0u8; n], true)
                }
            }
            0x5A => {
                let page = cdb[2] & 0x3f;
                let alloc = be16(&cdb[7..9]) as usize;
                if page == 0x2a {
                    let mut d = vec![0u8; 8 + 0x20];
                    let dl = (d.len() - 2) as u16;
                    d[0..2].copy_from_slice(&dl.to_be_bytes());
                    d[4] = 0x2a;
                    d[5] = 0x1c;
                    d[8] = 0x2a;
                    d[9] = 0x1c;
                    if alloc != 0 && alloc < d.len() {
                        d.truncate(alloc);
                    }
                    (d, true)
                } else if page == 0x3f {
                    let mut d = vec![0u8; 8 + 4];
                    let dl = (d.len() - 2) as u16;
                    d[0..2].copy_from_slice(&dl.to_be_bytes());
                    d[4] = 0x2a;
                    d[5] = 0x04;
                    d[8] = 0x2a;
                    d[9] = 0x04;
                    if alloc != 0 && alloc < d.len() {
                        d.truncate(alloc);
                    }
                    (d, true)
                } else {
                    let n = if alloc == 0 { 8 } else { alloc.min(8) };
                    (vec![0u8; n], true)
                }
            }
            // PREVENT ALLOW MEDIUM REMOVAL / START STOP UNIT / SYNCHRONIZE CACHE / VERIFY(10)
            0x1E | 0x1B | 0x35 | 0x2F => (Vec::new(), true),
            // READ(10)
            0x28 => {
                let lba = be32(&cdb[2..6]) as u64;
                let n = be16(&cdb[7..9]) as u64;
                match self.read_blocks(lba, n, data_len) {
                    Some(d) => (d, true),
                    None => (Vec::new(), false),
                }
            }
            // READ(12)
            0xA8 => {
                let lba = be32(&cdb[2..6]) as u64;
                let n = be32(&cdb[6..10]) as u64;
                match self.read_blocks(lba, n, data_len) {
                    Some(d) => (d, true),
                    None => (Vec::new(), false),
                }
            }
            // READ TOC/PMA/ATIP
            0x43 => {
                let msf = cdb[1] & 0x02 != 0;
                let fmt = cdb[2] & 0x0f;
                let blocks = self.blocks();
                let addr = |lba: u64| -> [u8; 4] {
                    if msf {
                        let f = lba + 150;
                        [0, (f / (60 * 75)) as u8, ((f / 75) % 60) as u8, (f % 75) as u8]
                    } else {
                        let l = lba as u32;
                        [((l >> 24) & 0xff) as u8, ((l >> 16) & 0xff) as u8, ((l >> 8) & 0xff) as u8, (l & 0xff) as u8]
                    }
                };
                const DESC_ADR_CTRL: u8 = 0x14;
                let mut d: Vec<u8> = Vec::new();
                if fmt == 0x01 {
                    d = vec![0u8; 12];
                    d[1] = 0x0a;
                    d[2] = 1;
                    d[3] = 1;
                } else if fmt == 0x02 {
                    let mut body: Vec<u8> = Vec::new();
                    let mut add = |body: &mut Vec<u8>, nr: u8, adr: [u8; 4]| {
                        body.push(1);
                        body.push(DESC_ADR_CTRL);
                        body.push(0);
                        body.push(nr);
                        body.extend_from_slice(&[adr[0], adr[1], adr[2], 0]);
                        body.extend_from_slice(&[adr[0], adr[1], adr[2]]);
                    };
                    add(&mut body, 0x01, addr(0));
                    add(&mut body, 0xAA, addr(blocks));
                    let total = body.len() + 2;
                    d.extend_from_slice(&(total as u16).to_be_bytes());
                    d.push(1);
                    d.push(1);
                    d.extend_from_slice(&body);
                } else {
                    let mut descs: Vec<u8> = Vec::new();
                    for (nr, lba) in [(0x01u8, 0u64), (0xAAu8, blocks)] {
                        descs.push(0);
                        descs.push(DESC_ADR_CTRL);
                        descs.push(0);
                        descs.push(nr);
                        descs.extend_from_slice(&addr(lba));
                    }
                    let len = 2 + descs.len();
                    d.extend_from_slice(&(len as u16).to_be_bytes());
                    d.push(1);
                    d.push(1);
                    d.extend_from_slice(&descs);
                }
                let alloc = be16(&cdb[7..9]) as usize;
                if alloc != 0 && alloc < d.len() {
                    d.truncate(alloc);
                }
                (d, true)
            }
            // GET CONFIGURATION (MMC feature/profile)
            0x46 => {
                if cdb[2] != 0 || cdb[3] != 0 {
                    return (Vec::new(), false);
                }
                let max_len = (be16(&cdb[7..9]) as usize).min(512);
                let blocks = self.blocks();
                let is_dvd = blocks > 360_000;
                let mut d = vec![0u8; 20];
                let current: u16 = if blocks == 0 {
                    0
                } else if is_dvd {
                    0x0010
                } else {
                    0x0008
                };
                d[6..8].copy_from_slice(&current.to_be_bytes());
                d[10] = 0x03;
                d[12..14].copy_from_slice(&0x0010u16.to_be_bytes());
                d[14] = u8::from(current == 0x0010);
                d[16..18].copy_from_slice(&0x0008u16.to_be_bytes());
                d[18] = u8::from(current == 0x0008);
                d[11] = 8;
                d[0..4].copy_from_slice(&16u32.to_be_bytes());
                if max_len < d.len() {
                    d.truncate(max_len);
                }
                (d, true)
            }
            // READ DISC INFORMATION
            0x51 => {
                if cdb[1] & 7 != 0 {
                    return (Vec::new(), false);
                }
                let max_len = be16(&cdb[7..9]) as usize;
                let mut d = vec![0u8; 34];
                d[1] = 32;
                d[2] = 0x0e;
                d[3] = 1;
                d[4] = 1;
                d[5] = 1;
                d[6] = 1;
                d[7] = 0x20;
                d[8] = 0x00;
                if max_len != 0 && max_len < d.len() {
                    d.truncate(max_len);
                }
                (d, true)
            }
            // READ DVD STRUCTURE
            0xAD => {
                let media = cdb[1];
                let format = cdb[7];
                let max_len = be16(&cdb[8..10]) as usize;
                let blocks = self.blocks();
                let is_cd = blocks > 0 && blocks <= 360_000;
                if format < 0xff && (is_cd || blocks == 0) {
                    return (Vec::new(), false);
                }
                if media != 0 {
                    return (Vec::new(), false);
                }
                let (mut d, len): (Vec<u8>, usize) = match format {
                    0x00 => {
                        let mut v = vec![0u8; 2052];
                        v[4] = 1;
                        v[5] = 0x0f;
                        v[6] = 1;
                        let last = blocks.saturating_sub(1).min(u32::MAX as u64) as u32;
                        v[0..2].copy_from_slice(&(2048u16 + 2).to_be_bytes());
                        v[12..16].copy_from_slice(&last.to_be_bytes());
                        v[16..20].copy_from_slice(&last.to_be_bytes());
                        (v, 2052)
                    }
                    0x01 => {
                        let mut v = vec![0u8; 8];
                        v[0..2].copy_from_slice(&6u16.to_be_bytes());
                        (v, 8)
                    }
                    0x04 => {
                        let mut v = vec![0u8; 2052];
                        v[0..2].copy_from_slice(&(2048u16 + 2).to_be_bytes());
                        (v, 2052)
                    }
                    0xff => {
                        let mut v = vec![0u8; 20];
                        v[4] = 0x00;
                        v[5] = 0x40;
                        v[6..8].copy_from_slice(&2052u16.to_be_bytes());
                        v[8] = 0x01;
                        v[9] = 0x40;
                        v[10..12].copy_from_slice(&8u16.to_be_bytes());
                        v[12] = 0x03;
                        v[13] = 0x40;
                        v[14..16].copy_from_slice(&192u16.to_be_bytes());
                        v[16] = 0x04;
                        v[17] = 0x40;
                        v[18..20].copy_from_slice(&2052u16.to_be_bytes());
                        v[0..2].copy_from_slice(&18u16.to_be_bytes());
                        (v, 20)
                    }
                    _ => return (Vec::new(), false),
                };
                let n = len.min(max_len);
                d.truncate(n);
                (d, true)
            }
            // GET EVENT STATUS NOTIFICATION (polled): media present
            0x4A => {
                if cdb[1] & 1 == 0 {
                    return (Vec::new(), false);
                }
                let class = cdb[4];
                let max_len = be16(&cdb[7..9]) as usize;
                let blocks = self.blocks();
                let mut d = vec![0u8; 8];
                d[3] = 1 << 4;
                if class & (1 << 4) != 0 {
                    d[2] = 1 << 4;
                    d[4] = 0;
                    d[5] = if blocks > 0 { 2 } else { 1 };
                } else {
                    d[2] = 0x80;
                }
                d[0..2].copy_from_slice(&4u16.to_be_bytes());
                if max_len != 0 && max_len < d.len() {
                    d.truncate(max_len);
                }
                (d, true)
            }
            // REPORT LUNS: one LUN, 16-byte reply.
            0xA0 => {
                let mut d = vec![0u8; 16];
                d[3] = 8;
                (d, true)
            }
            // GET PERFORMANCE (0xAC): MMC performance descriptor. Windows' cdrom.sys polls this
            // for the read/write speed page; reply with a zero-length descriptor list instead of
            // CHECK CONDITION (which made it retry every ~21 s and stalled the setup flow).
            0xAC => {
                let max_len = be16(&cdb[8..10]) as usize;
                let n = if max_len == 0 { 8 } else { max_len.min(8) };
                (vec![0u8; n], true)
            }
            // Writes are refused: the media are read-only.
            0x2A | 0xAA | 0x04 | 0x15 | 0x55 => (Vec::new(), false),
            _ => (Vec::new(), false),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MemDisk(Vec<u8>);
    impl Disk for MemDisk {
        fn len(&self) -> u64 {
            self.0.len() as u64
        }
        fn read_at(&mut self, buf: &mut [u8], offset: u64) -> std::io::Result<()> {
            let o = offset as usize;
            if o + buf.len() > self.0.len() {
                return Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "eof"));
            }
            buf.copy_from_slice(&self.0[o..o + buf.len()]);
            Ok(())
        }
        fn write_at(&mut self, _buf: &[u8], _offset: u64) -> std::io::Result<()> {
            Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, "ro"))
        }
        fn sync(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn cbw(tag: u32, len: u32, dir_in: bool, cdb: &[u8]) -> [u8; 31] {
        let mut b = [0u8; 31];
        b[0..4].copy_from_slice(&CBW_SIG.to_le_bytes());
        b[4..8].copy_from_slice(&tag.to_le_bytes());
        b[8..12].copy_from_slice(&len.to_le_bytes());
        b[12] = if dir_in { 0x80 } else { 0 };
        b[14] = cdb.len() as u8;
        b[15..15 + cdb.len()].copy_from_slice(cdb);
        b
    }

    #[test]
    fn inquiry_reports_cdrom() {
        let disk = Box::new(MemDisk(vec![0u8; 2048 * 16]));
        let mut m = UsbMsd::new(disk, 2048, true);
        assert!(m.handle_cbw(&cbw(7, 36, true, &[0x12, 0, 0, 0, 36, 0])));
        let data = m.next_in(36).unwrap();
        assert_eq!(data.len(), 36);
        assert_eq!(data[0], 0x05);
        assert_eq!(&data[8..16], b"QEMU    ");
        let csw = m.next_in(13).unwrap();
        assert_eq!(csw.len(), 13);
        assert_eq!(&csw[0..4], b"USBS");
        assert_eq!(&csw[4..8], &7u32.to_le_bytes());
        assert_eq!(csw[12], 0);
        assert!(m.is_idle());
    }

    #[test]
    fn read10_returns_blocks_and_csw() {
        let mut img = vec![0u8; 2048 * 4];
        for (i, b) in img.iter_mut().enumerate() {
            *b = (i % 251) as u8;
        }
        let mut m = UsbMsd::new(Box::new(MemDisk(img)), 2048, true);
        let cdb = [0x28, 0, 0, 0, 0, 1, 0, 0, 2, 0];
        assert!(m.handle_cbw(&cbw(9, 4096, true, &cdb)));
        let data = m.next_in(4096).unwrap();
        assert_eq!(data.len(), 4096);
        assert_eq!(data[0], (2048 % 251) as u8);
        let csw = m.next_in(13).unwrap();
        assert_eq!(csw[12], 0);
        assert!(m.is_idle());
    }

    #[test]
    fn data_and_csw_are_separate_transfers() {
        let mut img = vec![0u8; 2048 * 4];
        img[2048] = 0xab;
        let mut m = UsbMsd::new(Box::new(MemDisk(img)), 2048, true);
        let cdb = [0x28, 0, 0, 0, 0, 1, 0, 0, 1, 0];
        assert!(m.handle_cbw(&cbw(11, 2048, true, &cdb)));
        let data = m.next_in(2048 + 13).unwrap();
        assert_eq!(data.len(), 2048);
        assert_eq!(data[0], 0xab);
        assert!(m.has_in());
        let csw = m.next_in(13).unwrap();
        assert_eq!(csw.len(), 13);
        assert_eq!(&csw[0..4], b"USBS");
        assert!(m.is_idle());
    }

    #[test]
    fn test_unit_ready_goes_straight_to_csw() {
        let disk = Box::new(MemDisk(vec![0u8; 2048]));
        let mut m = UsbMsd::new(disk, 2048, true);
        assert!(m.handle_cbw(&cbw(3, 0, false, &[0x00, 0, 0, 0, 0, 0])));
        let csw = m.next_in(13).unwrap();
        assert_eq!(csw.len(), 13);
        assert_eq!(csw[12], 0);
    }
}
