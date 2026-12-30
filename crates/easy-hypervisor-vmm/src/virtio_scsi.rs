//! virtio-scsi (device id 8): control queue 0 + `num_queues` request queues (1..=4).
//!
//! Follows the virtio-scsi spec (Linux `virtio_scsi.h`): a request buffer is a packed
//! `virtio_scsi_cmd_req` (8-byte LUN, u64 tag, task_attr, prio, crn, 32-byte CDB) followed by
//! device-writable data-in buffers and a `virtio_scsi_cmd_resp` (sense_len, resid, status_qualifier,
//! status, response, 96-byte sense). Guest->host data-out (WRITE) is placed in a separate
//! device-readable descriptor chain after the request.
//!
//! SCSI command layer: INQUIRY (standard + VPD 0x00/0x80/0x83), TEST UNIT READY, REQUEST SENSE,
//! READ CAPACITY(10), READ(10)/WRITE(10), READ(16)/WRITE(16), SYNCHRONIZE CACHE(10), REPORT LUNS,
//! START STOP UNIT, MODE SENSE(6/10) minimal, UNMAP. Disks come from the normal `disks` list (one
//! LUN each) and `cdroms` (read-only SCSI CD-ROM). Invalid opcodes/fields return CHECK CONDITION
//! with ILLEGAL REQUEST sense — never a panic.
//!
//! FEATURES: VERSION_1 + MQ when queues > 1 (VIRTIO_SCSI_F_MQ = bit 0x8000, word 1 bit 15).


use crate::disk::Disk;
use crate::hv::GuestMem;
use crate::virtio_core::VirtioDevice;
use crate::virtio_ring::Ring;

pub const REQ_LEN: usize = 51; // lun[8] + tag[8] + attr + prio + crn + cdb[32]
pub const RESP_LEN: usize = 108; // sense_len u32 + resid u32 + status_qual u16 + status u8 + response u8 + sense[96]
const SENSE_LEN: usize = 96;

const F_MQ: u32 = 15; // VIRTIO_SCSI_F_MQ

    #[cfg(test)]
const VIRTIO_SCSI_S_OK: u8 = 0;
const VIRTIO_SCSI_S_INCORRECT_LUN: u8 = 6;

const GOOD: u8 = 0x00;
const CHECK_CONDITION: u8 = 0x02;

const SCSI_OP_TEST_UNIT_READY: u8 = 0x00;
const SCSI_OP_REQUEST_SENSE: u8 = 0x03;
const SCSI_OP_INQUIRY: u8 = 0x12;
const SCSI_OP_START_STOP_UNIT: u8 = 0x1b;
const SCSI_OP_READ_CAPACITY10: u8 = 0x25;
const SCSI_OP_READ10: u8 = 0x28;
const SCSI_OP_WRITE10: u8 = 0x2a;
const SCSI_OP_SYNC_CACHE10: u8 = 0x35;
const SCSI_OP_READ16: u8 = 0x88;
const SCSI_OP_WRITE16: u8 = 0x8a;
const SCSI_OP_REPORT_LUNS: u8 = 0xa0;
const SCSI_OP_MODE_SENSE6: u8 = 0x1a;
const SCSI_OP_MODE_SENSE10: u8 = 0x5a;
const SCSI_OP_UNMAP: u8 = 0x42;
const SCSI_OP_READ_CAPACITY16: u8 = 0x9e;

/// One SCSI LUN backed by a disk.
pub struct ScsiLun {
    pub disk: Box<dyn Disk>,
    pub cdrom: bool,
}

/// SCSI command result: status, response, sense bytes, data transferred (for resid), and optional
/// data-in bytes for commands that produce inline data.
pub struct ScsiResult {
    pub status: u8,
    pub response: u8,
    pub sense: Vec<u8>,
    pub data_in: Vec<u8>,
    pub data_out_consumed: u32,
}

impl ScsiResult {
    fn good(data_in: Vec<u8>) -> Self {
        ScsiResult { status: GOOD, response: 0, sense: Vec::new(), data_in, data_out_consumed: 0 }
    }
    fn check_cond(sense_key: u8, asc: u8, ascq: u8) -> Self {
        let mut sense = vec![0u8; SENSE_LEN];
        // Fixed-format sense data (0x70), sense key, ASC, ASCQ.
        sense[0] = 0x70;
        sense[2] = sense_key;
        sense[7] = 10;
        sense[12] = asc;
        sense[13] = ascq;
        ScsiResult { status: CHECK_CONDITION, response: 0, sense, data_in: Vec::new(), data_out_consumed: 0 }
    }
}

fn be16(b: &[u8], o: usize) -> u16 {
    u16::from_be_bytes([b[o], b[o + 1]])
}
fn be32(b: &[u8], o: usize) -> u32 {
    u32::from_be_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}
fn be64(b: &[u8], o: usize) -> u64 {
    u64::from_be_bytes(b[o..o + 8].try_into().unwrap())
}

/// Execute one SCSI CDB against `lun`. `data_out` is the guest->host payload (WRITE); `data_in_max`
/// bounds the data-in length (from the response descriptors).
pub fn execute_scsi(lun: &mut ScsiLun, cdb: &[u8], data_out: &[u8], data_in_max: usize) -> ScsiResult {
    if cdb.is_empty() {
        return ScsiResult::check_cond(0x05, 0x20, 0x00); // ILLEGAL REQUEST / invalid command
    }
    let op = cdb[0];
    if crate::envcfg::flag("EHYP_TRACE_SCSI") && op != SCSI_OP_TEST_UNIT_READY && op != SCSI_OP_REQUEST_SENSE {
        use std::sync::OnceLock;
        static T0: OnceLock<std::time::Instant> = OnceLock::new();
        let ms = T0.get_or_init(std::time::Instant::now).elapsed().as_millis();
        eprintln!("[scsi] t={}ms op={:#04x} lun_cdrom={} cdb={:02x?} in_max={}", ms, op, lun.cdrom, &cdb[..cdb.len().min(16)], data_in_max);
    }
    let res = execute_scsi_inner(lun, cdb, data_out, data_in_max);
    if crate::envcfg::flag("EHYP_TRACE_SCSI") && res.status != GOOD {
        eprintln!("[scsi] FAIL op={:#04x} status={:#x} sense={:02x?} cdb={:02x?}", op, res.status, res.sense, &cdb[..cdb.len().min(16)]);
    }
    return res;
}

fn execute_scsi_inner(lun: &mut ScsiLun, cdb: &[u8], data_out: &[u8], data_in_max: usize) -> ScsiResult {
    let op = cdb[0];
    match op {
        SCSI_OP_TEST_UNIT_READY => ScsiResult::good(Vec::new()),
        SCSI_OP_REQUEST_SENSE => {
            let mut d = vec![0u8; 18];
            d[0] = 0x70;
            d[7] = 10;
            let n = (be16(&cdb, 7) as usize).min(d.len());
            ScsiResult::good(d[..n].to_vec())
        }
        SCSI_OP_INQUIRY => {
            let evpd = cdb[1] & 1 != 0;
            let page = cdb[2];
            let alloc = be16(&cdb, 3) as usize;
            let data = if !evpd {
                let mut d = vec![0u8; 36];
                d[0] = if lun.cdrom { 0x05 } else { 0x00 }; // peripheral type: CD-ROM / direct-access
                d[1] = if lun.cdrom { 0x80 } else { 0x00 }; // removable
                d[2] = 0x05; // SPC-3
                d[3] = 0x02;
                d[4] = 31; // additional length
                d[8..16].copy_from_slice(b"EHYP    ");
                d[16..32].copy_from_slice(b"VIRTIO-SCSI-DISK");
                d[32..36].copy_from_slice(b"0001");
                d
            } else {
                match page {
                    0x00 => {
                        let mut d = vec![0u8; 6];
                        d[0] = 0x00;
                        d[1] = 0x00;
                        d[3] = 3;
                        d[4] = 0x00;
                        d[5] = 0x80;
                        d
                    }
                    0x80 => {
                        let mut d = vec![0u8; 4 + 16];
                        d[0] = 0x80;
                        d[3] = 16;
                        d[4..20].copy_from_slice(b"EHYP-VIRTIO-SCSI");
                        d
                    }
                    0x83 => {
                        let mut d = vec![0u8; 4 + 8 + 4 + 8];
                        d[0] = 0x83;
                        d[3] = 20;
                        d[4] = 1; // T10 vendor id
                        d[5] = 8;
                        d[6..14].copy_from_slice(b"EHYP    ");
                        d[14] = 2; // EUI-64
                        d[15] = 8;
                        d[16..24].copy_from_slice(&[0x52, 0x54, 0x00, 0x56, 0x4d, 0x00, 0x00, 0x01]);
                        d
                    }
                    _ => return ScsiResult::check_cond(0x05, 0x24, 0x00), // INVALID FIELD IN CDB
                }
            };
            let n = alloc.min(data.len());
            ScsiResult::good(data[..n].to_vec())
        }
        SCSI_OP_READ_CAPACITY10 => {
            let sectors = lun.disk.len() / 512;
            let last = sectors.saturating_sub(1).min(u32::MAX as u64) as u32;
            let mut d = Vec::with_capacity(8);
            d.extend_from_slice(&last.to_be_bytes());
            d.extend_from_slice(&512u32.to_be_bytes());
            ScsiResult::good(d)
        }
        SCSI_OP_READ_CAPACITY16 => {
            let sectors = lun.disk.len() / 512;
            let last = sectors.saturating_sub(1);
            let mut d = Vec::with_capacity(32);
            d.extend_from_slice(&last.to_be_bytes());
            d.extend_from_slice(&512u32.to_be_bytes());
            d.extend_from_slice(&[0u8; 20]);
            ScsiResult::good(d)
        }
        SCSI_OP_READ10 => {
            let lba = be32(cdb, 2) as u64;
            let n = be16(cdb, 7) as u64;
            read_sectors(lun, lba, n, data_in_max)
        }
        SCSI_OP_READ16 => {
            let lba = be64(cdb, 2);
            let n = be32(cdb, 10) as u64;
            read_sectors(lun, lba, n, data_in_max)
        }
        SCSI_OP_WRITE10 => {
            if lun.cdrom {
                return ScsiResult::check_cond(0x07, 0x27, 0x00); // DATA PROTECT
            }
            let lba = be32(cdb, 2) as u64;
            let n = be16(cdb, 7) as u64;
            write_sectors(lun, lba, n, data_out)
        }
        SCSI_OP_WRITE16 => {
            if lun.cdrom {
                return ScsiResult::check_cond(0x07, 0x27, 0x00);
            }
            let lba = be64(cdb, 2);
            let n = be32(cdb, 10) as u64;
            write_sectors(lun, lba, n, data_out)
        }
        SCSI_OP_SYNC_CACHE10 => {
            if let Err(_) = lun.disk.sync() {
                return ScsiResult::check_cond(0x03, 0x0c, 0x00);
            }
            ScsiResult::good(Vec::new())
        }
        SCSI_OP_REPORT_LUNS => {
            let alloc = be32(cdb, 6) as usize;
            let mut d = vec![0u8; 16 + 8];
            d[0..4].copy_from_slice(&8u32.to_be_bytes());
            // single LUN 0
            d[16..24].copy_from_slice(&[0u8; 8]);
            let n = alloc.min(d.len());
            ScsiResult::good(d[..n].to_vec())
        }
        SCSI_OP_START_STOP_UNIT => ScsiResult::good(Vec::new()),
        SCSI_OP_MODE_SENSE6 => {
            let mut d = vec![0u8; 4 + 4];
            d[0] = 3;
            d[3] = 0;
            let n = (cdb[4] as usize).min(d.len());
            ScsiResult::good(d[..n].to_vec())
        }
        SCSI_OP_MODE_SENSE10 => {
            let mut d = vec![0u8; 8];
            d[1] = 6;
            let n = (be16(cdb, 7) as usize).min(d.len());
            ScsiResult::good(d[..n].to_vec())
        }
        SCSI_OP_UNMAP => {
            if lun.cdrom {
                return ScsiResult::check_cond(0x07, 0x27, 0x00);
            }
            // Minimal: accept and ignore the block descriptor list.
            ScsiResult::good(Vec::new())
        }
        _ => ScsiResult::check_cond(0x05, 0x20, 0x00),
    }
}

fn read_sectors(lun: &mut ScsiLun, lba: u64, n: u64, max: usize) -> ScsiResult {
    let off = lba.saturating_mul(512);
    let len = (n.saturating_mul(512)).min(max as u64) as usize;
    if len == 0 || off.saturating_add(len as u64) > lun.disk.len() {
        return ScsiResult::check_cond(0x05, 0x21, 0x00); // LBA OUT OF RANGE
    }
    let mut buf = vec![0u8; len];
    match lun.disk.read_at(&mut buf, off) {
        Ok(()) => ScsiResult::good(buf),
        Err(_) => ScsiResult::check_cond(0x03, 0x11, 0x00), // UNRECOVERED READ ERROR
    }
}

fn write_sectors(lun: &mut ScsiLun, lba: u64, n: u64, data: &[u8]) -> ScsiResult {
    let off = lba.saturating_mul(512);
    let want = n.saturating_mul(512) as usize;
    if want == 0 || off.saturating_add(want as u64) > lun.disk.len() {
        return ScsiResult::check_cond(0x05, 0x21, 0x00);
    }
    if data.len() < want {
        return ScsiResult::check_cond(0x05, 0x24, 0x00);
    }
    match lun.disk.write_at(&data[..want], off) {
        Ok(()) => ScsiResult {
            status: GOOD,
            response: 0,
            sense: Vec::new(),
            data_in: Vec::new(),
            data_out_consumed: want as u32,
        },
        Err(_) => ScsiResult::check_cond(0x03, 0x0c, 0x00), // WRITE ERROR
    }
}

/// virtio-scsi core.
pub struct VirtioScsiCore {
    /// queue 0 = control, 1 = event, 2..=2+n-1 = request queues (Linux layout: VQ_BASE = 2)
    queues: Vec<Ring>,
    pub luns: Vec<ScsiLun>,
    num_queues: u16,
    cdb_size: u32,
    sense_size: u32,
}

impl VirtioScsiCore {
    pub fn new(luns: Vec<ScsiLun>, queues: u16) -> Self {
        let n = queues.clamp(1, 4);
        VirtioScsiCore {
            queues: (0..(2 + n as usize)).map(|_| Ring::new()).collect(),
            luns,
            num_queues: n,
            cdb_size: 32,
            sense_size: SENSE_LEN as u32,
        }
    }

    /// Parse a LUN from the 8-byte SAM LUN field. Linux's virtio-scsi driver fills it as
    /// peripheral-device addressing: `lun[0]=1`, `lun[1]=target id`, `lun[2]=0x40|(lun>>8)`,
    /// `lun[3]=lun & 0xff` (virtio_scsi_init_hdr). Flat-space LUNs (`lun[0] = lun id`, rest 0) are
    /// also accepted.
    fn parse_lun(b: &[u8]) -> u32 {
        if b[0] & 0xc0 == 0x40 || b[0] == 0x01 {
            ((b[2] as u32 & 0x3f) << 8) | b[3] as u32
        } else if b[0] & 0xc0 == 0xc0 {
            ((b[0] as u32 & 0x3f) << 8) | b[1] as u32
        } else {
            b[0] as u32
        }
    }

    /// Real request processing: consumes each available chain, executes the SCSI command and posts
    /// the used entry with the actual byte count. The walk is implemented inline (collect chains
    /// without posting, then post the real used lengths) because `Ring::drain` posts used entries
    /// from inside its callback's return value, while a SCSI response's used length depends on the
    /// bytes actually written into the data-in buffers.
    fn serve_queue<M: GuestMem>(&mut self, qidx: usize, mem: &M) -> bool {
        let mut ring = std::mem::take(&mut self.queues[qidx]);
        let mut chains: Vec<(u16, Vec<crate::virtio_ring::Desc>)> = Vec::new();
        ring.collect_avail(mem, &mut chains);
        if chains.is_empty() {
            self.queues[qidx] = ring;
            return false;
        }
        let luns = &mut self.luns;
        for (head, chain) in chains {
            // Linux virtqueue layout (__virtscsi_add_cmd): device-readable request header, optional
            // data-out; then device-writable RESPONSE header, then data-in. So the first writable
            // descriptor is the response, the rest are data-in buffers.
            let mut req = Vec::new();
            let mut data_out = Vec::new();
            let mut in_descs: Vec<(u64, u32)> = Vec::new();
            let mut resp_addr = 0u64;
            let mut resp_len = 0u32;
            let mut seen_writable = false;
            for d in chain.iter() {
                if d.flags & 2 == 0 {
                    let mut b = vec![0u8; d.len as usize];
                    if mem.read_bytes(d.addr, &mut b).is_ok() {
                        if req.len() < REQ_LEN {
                            let need = REQ_LEN.saturating_sub(req.len());
                            req.extend_from_slice(&b[..need.min(b.len())]);
                            if b.len() > need {
                                data_out.extend_from_slice(&b[need..]);
                            }
                        } else {
                            data_out.extend_from_slice(&b);
                        }
                    }
                } else if !seen_writable {
                    seen_writable = true;
                    resp_addr = d.addr;
                    resp_len = d.len;
                } else {
                    in_descs.push((d.addr, d.len));
                }
            }
            let data_in_max: usize = in_descs.iter().map(|(_, l)| *l as usize).sum();
            let resp = if req.len() < REQ_LEN {
                ScsiResult {
                    status: CHECK_CONDITION,
                    response: 1,
                    sense: vec![0u8; SENSE_LEN],
                    data_in: Vec::new(),
                    data_out_consumed: 0,
                }
            } else {
                let lun_id = Self::parse_lun(&req[0..8]);
                let cdb = &req[19..REQ_LEN.min(req.len())];
                match luns.get_mut(lun_id as usize) {
                    Some(l) => execute_scsi(l, cdb, &data_out, data_in_max),
                    None => ScsiResult {
                        status: GOOD,
                        response: VIRTIO_SCSI_S_INCORRECT_LUN,
                        sense: Vec::new(),
                        data_in: Vec::new(),
                        data_out_consumed: 0,
                    },
                }
            };
            let mut written_in = 0u32;
            if !resp.data_in.is_empty() {
                let mut off = 0usize;
                for (addr, len) in in_descs.iter() {
                    let take = (*len as usize).min(resp.data_in.len() - off);
                    if take == 0 {
                        break;
                    }
                    if mem.write_bytes(*addr, &resp.data_in[off..off + take]).is_err() {
                        break;
                    }
                    off += take;
                    written_in += take as u32;
                }
            }
            let mut rb = vec![0u8; RESP_LEN];
            rb[0..4].copy_from_slice(&(resp.sense.len().min(SENSE_LEN) as u32).to_le_bytes());
            let resid = resp.data_in.len() as u32 - written_in;
            rb[4..8].copy_from_slice(&resid.to_le_bytes());
            rb[8..10].copy_from_slice(&0u16.to_le_bytes());
            rb[10] = resp.status;
            rb[11] = resp.response;
            let sl = resp.sense.len().min(SENSE_LEN);
            rb[12..12 + sl].copy_from_slice(&resp.sense[..sl]);
            let resp_written = (resp_len as usize).min(rb.len());
            if resp_addr != 0 {
                let _ = mem.write_bytes(resp_addr, &rb[..resp_written]);
            }
            ring.post_used(
                mem,
                head,
                written_in + resp_written as u32 + resp.data_out_consumed,
            );
        }
        self.queues[qidx] = ring;
        true
    }

    fn process_control<M: GuestMem>(&mut self, mem: &M) -> bool {
        let mut ring = std::mem::take(&mut self.queues[0]);
        let mut any = false;
        let _ = ring.drain(mem, |_head, chain| {
            any = true;
            // Control commands: TMF / AN_QUERY / AN_NOTIFY / SUBSCRIBE / EVENT_INFO. Minimal:
            // acknowledge every control request with response OK where the layout has one.
            if let Some(d) = chain.last() {
                if d.flags & 2 != 0 {
                    let n = (d.len as usize).min(4);
                    let _ = mem.write_bytes(d.addr, &vec![0u8; n]);
                    return Some(n as u32);
                }
            }
            Some(0)
        });
        self.queues[0] = ring;
        any
    }
}

impl VirtioDevice for VirtioScsiCore {
    fn device_id(&self) -> u32 {
        8
    }
    fn features_word(&self, sel: u32) -> u32 {
        if sel == 1 {
            if self.num_queues > 1 {
                1 | (1u32 << F_MQ)
            } else {
                1
            }
        } else {
            0
        }
    }
    fn config_bytes(&self, out: &mut Vec<u8>) {
        // struct virtio_scsi_config (packed): num_queues, seg_max, max_sectors, cmd_per_lun,
        // event_info_size, sense_size, cdb_size, max_channel, max_target, max_lun
        out.extend_from_slice(&(self.num_queues as u32).to_le_bytes());
        out.extend_from_slice(&128u32.to_le_bytes()); // seg_max
        out.extend_from_slice(&0xffff_ffffu32.to_le_bytes()); // max_sectors
        out.extend_from_slice(&128u32.to_le_bytes()); // cmd_per_lun
        out.extend_from_slice(&32u32.to_le_bytes()); // event_info_size
        out.extend_from_slice(&self.sense_size.to_le_bytes());
        out.extend_from_slice(&self.cdb_size.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // max_channel
        out.extend_from_slice(&0u16.to_le_bytes()); // max_target = 0 (one target, LUNs 0..N-1)
        out.extend_from_slice(&(self.luns.len().saturating_sub(1) as u32).to_le_bytes()); // max_lun
    }

    /// Handle a guest write to the device config space (Linux writes cdb_size / sense_size during
    /// probe; accept and clamp).
    fn config_write(&mut self, off: u64, data: &[u8]) {
        if data.len() < 4 {
            return;
        }
        let v = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
        match off {
            20 => self.sense_size = v.clamp(8, 96),
            24 => self.cdb_size = v.clamp(6, 32),
            _ => {}
        }
    }
    fn queues(&self) -> &[Ring] {
        &self.queues
    }
    fn queues_mut(&mut self) -> &mut [Ring] {
        &mut self.queues
    }
    fn notify<M: GuestMem>(&mut self, qidx: usize, mem: &M) -> bool {
        if qidx == 0 {
            self.process_control(mem)
        } else if qidx == 1 {
            // Event queue: we never raise asynchronous events, so just leave the buffers posted.
            false
        } else if qidx < self.queues.len() {
            self.serve_queue(qidx, mem)
        } else {
            false
        }
    }
    fn supports_packed(&self) -> bool {
        true
    }
    fn kind(&self) -> Option<&'static str> {
        Some("virtio-scsi")
    }
    fn reset(&mut self) {
        for q in self.queues.iter_mut() {
            *q = Ring::new();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::disk::Disk;
    use crate::pci::PciDeviceInfo;
    use crate::virtio_core::VirtioPci;
    use vm_memory::{Bytes, GuestAddress, GuestMemoryMmap};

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
        fn write_at(&mut self, buf: &[u8], offset: u64) -> std::io::Result<()> {
            let o = offset as usize;
            if o + buf.len() > self.0.len() {
                return Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "eof"));
            }
            self.0[o..o + buf.len()].copy_from_slice(buf);
            Ok(())
        }
        fn sync(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn lun() -> ScsiLun {
        ScsiLun { disk: Box::new(MemDisk(vec![0x5a; 1 << 20])), cdrom: false }
    }

    #[test]
    fn inquiry_and_read_capacity_and_read_write() {
        let mut l = lun();
        let mut cdb = [0u8; 32];
        cdb[0] = SCSI_OP_INQUIRY;
        cdb[3] = 36;
        let r = execute_scsi(&mut l, &cdb, &[], 36);
        assert_eq!(r.status, GOOD);
        assert_eq!(r.data_in.len(), 36);
        assert_eq!(r.data_in[0], 0x00, "direct-access");
        assert_eq!(&r.data_in[8..16], b"EHYP    ");
        // VPD 0x00
        cdb[1] = 1;
        cdb[2] = 0x00;
        let r = execute_scsi(&mut l, &cdb, &[], 64);
        assert_eq!(&r.data_in[4..6], &[0x00, 0x80]);
        // READ CAPACITY(10)
        cdb = [0u8; 32];
        cdb[0] = SCSI_OP_READ_CAPACITY10;
        let r = execute_scsi(&mut l, &cdb, &[], 8);
        assert_eq!(r.data_in.len(), 8);
        assert_eq!(be32(&r.data_in, 0), (1 << 20) / 512 - 1);
        assert_eq!(be32(&r.data_in, 4), 512);
        // WRITE(10) 1 sector at LBA 2, then READ(10) it back
        cdb = [0u8; 32];
        cdb[0] = SCSI_OP_WRITE10;
        cdb[5] = 2;
        cdb[8] = 1;
        let payload = vec![0x33u8; 512];
        let r = execute_scsi(&mut l, &cdb, &payload, 0);
        assert_eq!(r.status, GOOD);
        cdb = [0u8; 32];
        cdb[0] = SCSI_OP_READ10;
        cdb[5] = 2;
        cdb[8] = 1;
        let r = execute_scsi(&mut l, &cdb, &[], 512);
        assert_eq!(r.status, GOOD);
        assert!(r.data_in.iter().all(|&b| b == 0x33));
        // invalid opcode -> CHECK CONDITION / ILLEGAL REQUEST
        cdb = [0u8; 32];
        cdb[0] = 0xff;
        let r = execute_scsi(&mut l, &cdb, &[], 0);
        assert_eq!(r.status, CHECK_CONDITION);
        assert_eq!(r.sense[2], 0x05);
        assert_eq!(r.sense[12], 0x20);
    }

    #[test]
    fn pci_common_cfg_exposes_version_1_word1() {
        use crate::pci::{PciDevice, PciDeviceInfo};
        let mut p = VirtioPci::new(VirtioScsiCore::new(vec![lun()], 1), 15);
        let mut b = [0u8; 4];
        p.mmio_read(0, 0x00, &mut b);
        assert_eq!(u32::from_le_bytes(b), 0, "select word 0");
        p.mmio_read(0, 0x04, &mut b);
        assert_eq!(u32::from_le_bytes(b), 0, "word 0");
        // select word 1
        p.mmio_write(0, 0x00, &1u32.to_le_bytes(), &vm_memory::GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x1000)]).unwrap());
        p.mmio_read(0, 0x04, &mut b);
        let w1 = u32::from_le_bytes(b);
        assert_eq!(w1 & 1, 1, "word 1 = VERSION_1");
        assert_eq!(w1 & (1 << 2), 1 << 2, "VIRTIO_F_RING_PACKED offered");
    }

    #[test]
    fn golden_identity_and_config() {
        let d = VirtioScsiCore::new(vec![lun()], 1);
        assert_eq!(d.device_id(), 8);
        assert_eq!(d.features_word(0), 0);
        assert_eq!(d.features_word(1), 1);
        let mut cfg = Vec::new();
        d.config_bytes(&mut cfg);
        assert_eq!(cfg.len(), 36);
        assert_eq!(u32::from_le_bytes([cfg[0], cfg[1], cfg[2], cfg[3]]), 1, "num_queues");
        assert_eq!(u32::from_le_bytes([cfg[32], cfg[33], cfg[34], cfg[35]]), 0, "max_lun = 0");
        let p = VirtioPci::new(VirtioScsiCore::new(vec![lun()], 1), 21);
        assert_eq!(p.device_id(), 0x1048, "0x1040 + 8");
        assert_eq!(p.vendor_id(), 0x1AF4);
    }

    #[test]
    fn request_through_queue_returns_inquiry_and_response() {
        let m = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x10_0000)]).unwrap();
        let mut d = VirtioScsiCore::new(vec![lun()], 1);
        // request queue = 2 (0 = control, 1 = event)
        let q = &mut d.queues[2];
        q.set_num(8);
        q.desc = 0x1000;
        q.avail = 0x2000;
        q.used = 0x3000;
        q.set_ready(true);
        // chain (Linux order): desc0 readable request @0x4000 (51 bytes), desc1 writable response
        // @0x6000 (108), desc2 writable data-in @0x5000 (36)
        let mut req = vec![0u8; REQ_LEN];
        req[19] = SCSI_OP_INQUIRY;
        req[19 + 4] = 36;
        m.write_slice(&req, GuestAddress(0x4000)).unwrap();
        let mut de = [0u8; 48];
        // d0
        de[0..8].copy_from_slice(&0x4000u64.to_le_bytes());
        de[8..12].copy_from_slice(&(REQ_LEN as u32).to_le_bytes());
        de[12..14].copy_from_slice(&1u16.to_le_bytes()); // NEXT
        de[14..16].copy_from_slice(&1u16.to_le_bytes());
        // d1: response (first writable)
        de[16..24].copy_from_slice(&0x6000u64.to_le_bytes());
        de[24..28].copy_from_slice(&(RESP_LEN as u32).to_le_bytes());
        de[28..30].copy_from_slice(&3u16.to_le_bytes()); // NEXT | WRITE
        de[30..32].copy_from_slice(&2u16.to_le_bytes());
        // d2: data-in
        de[32..40].copy_from_slice(&0x5000u64.to_le_bytes());
        de[40..44].copy_from_slice(&36u32.to_le_bytes());
        de[44..46].copy_from_slice(&2u16.to_le_bytes()); // WRITE
        m.write_slice(&de, GuestAddress(0x1000)).unwrap();
        m.write_slice(&1u16.to_le_bytes(), GuestAddress(0x2002)).unwrap();
        m.write_slice(&0u16.to_le_bytes(), GuestAddress(0x2004)).unwrap();
        m.write_slice(&0u16.to_le_bytes(), GuestAddress(0x3002)).unwrap();
        assert!(d.notify(2, &m));
        // data-in at 0x5000: INQUIRY response
        let mut di = [0u8; 36];
        m.read_slice(&mut di, GuestAddress(0x5000)).unwrap();
        assert_eq!(di[0], 0x00);
        assert_eq!(&di[8..16], b"EHYP    ");
        // response at 0x6000: status GOOD, response OK, sense_len 0, resid 0
        let mut rb = [0u8; RESP_LEN];
        m.read_slice(&mut rb, GuestAddress(0x6000)).unwrap();
        assert_eq!(rb[10], GOOD);
        assert_eq!(rb[11], VIRTIO_SCSI_S_OK);
        assert_eq!(u32::from_le_bytes([rb[0], rb[1], rb[2], rb[3]]), 0);
        let mut u = [0u8; 8];
        m.read_slice(&mut u, GuestAddress(0x3004)).unwrap();
        assert_eq!(u32::from_le_bytes([u[4], u[5], u[6], u[7]]), 36 + RESP_LEN as u32);
    }
}
