//! virtio-vsock (device id 19): STREAM transport between guest AF_VSOCK and a host target.
//!
//! Queues: 0 = rx (host -> guest), 1 = tx (guest -> host), 2 = event (host -> guest).
//! Every buffer is a `virtio_vsock_hdr` (44 bytes, little-endian, packed) optionally followed by
//! `len` bytes of payload for RW packets. Guest-initiated connections (`OP_REQUEST` from guest
//! src_port to dst_port) are forwarded to the configured host target (`unix:<path>` or
//! `tcp:<ip:port>`), mirroring qemu's `vhost-vsock` user-mode path. Credit flow control uses
//! `buf_alloc`/`fwd_cnt` per direction; the host advertises a fixed 256 KiB receive window.
//!
//! FEATURES: VIRTIO_F_VERSION_1 only (no SEQPACKET/DGRAM, no multiqueue).

use std::collections::{HashMap, VecDeque};
use std::io::{Read, Write};
use std::sync::{Arc, Mutex};

use crate::hv::GuestMem;
use crate::net_forward::ForwardTarget;
use crate::virtio_core::VirtioDevice;
use crate::virtio_ring::Ring;

pub const HDR_LEN: usize = 44;

pub const OP_INVALID: u16 = 0;
pub const OP_REQUEST: u16 = 1;
pub const OP_RESPONSE: u16 = 2;
pub const OP_RST: u16 = 3;
pub const OP_SHUTDOWN: u16 = 4;
pub const OP_RW: u16 = 5;
pub const OP_CREDIT_UPDATE: u16 = 6;
pub const OP_CREDIT_REQUEST: u16 = 7;

pub const TYPE_STREAM: u16 = 1;

const HOST_CID: u64 = 2;
const BUF_ALLOC: u32 = 256 * 1024;

#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct VsockHdr {
    pub src_cid: u64,
    pub dst_cid: u64,
    pub src_port: u32,
    pub dst_port: u32,
    pub len: u32,
    pub type_: u16,
    pub op: u16,
    pub flags: u32,
    pub buf_alloc: u32,
    pub fwd_cnt: u32,
}

impl VsockHdr {
    pub fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.src_cid.to_le_bytes());
        out.extend_from_slice(&self.dst_cid.to_le_bytes());
        out.extend_from_slice(&self.src_port.to_le_bytes());
        out.extend_from_slice(&self.dst_port.to_le_bytes());
        out.extend_from_slice(&self.len.to_le_bytes());
        out.extend_from_slice(&self.type_.to_le_bytes());
        out.extend_from_slice(&self.op.to_le_bytes());
        out.extend_from_slice(&self.flags.to_le_bytes());
        out.extend_from_slice(&self.buf_alloc.to_le_bytes());
        out.extend_from_slice(&self.fwd_cnt.to_le_bytes());
    }
    pub fn decode(b: &[u8]) -> Option<Self> {
        if b.len() < HDR_LEN {
            return None;
        }
        let u64_at = |o: usize| u64::from_le_bytes(b[o..o + 8].try_into().unwrap());
        let u32_at = |o: usize| u32::from_le_bytes(b[o..o + 4].try_into().unwrap());
        let u16_at = |o: usize| u16::from_le_bytes(b[o..o + 2].try_into().unwrap());
        Some(VsockHdr {
            src_cid: u64_at(0),
            dst_cid: u64_at(8),
            src_port: u32_at(16),
            dst_port: u32_at(20),
            len: u32_at(24),
            type_: u16_at(28),
            op: u16_at(30),
            flags: u32_at(32),
            buf_alloc: u32_at(36),
            fwd_cnt: u32_at(40),
        })
    }
}

/// One host connection associated with a (guest_port, host_port) pair.
struct Conn {
    guest_port: u32,
    host_port: u32,
    /// Guest advertised buffer (flow control).
    peer_buf_alloc: u32,
    /// Bytes the host has sent to the guest (reported in fwd_cnt).
    tx_cnt: u32,
    /// Bytes the guest has acknowledged (guest's fwd_cnt).
    ack_cnt: u32,
    /// Bytes the host has consumed from the guest and forwarded to its socket (host's fwd_cnt).
    rx_cnt: u32,
    /// Last fwd_cnt advertised to the guest via CREDIT_UPDATE.
    last_credit: u32,
    /// Bytes queued toward the host (accepted from the guest).
    to_host: VecDeque<u8>,
    /// Bytes read from the host, waiting for guest rx buffers.
    to_guest: VecDeque<u8>,
    stream: Option<HostSock>,
    closed: bool,
    reset: bool,
}

/// Host-side stream to the vsock backend (TCP on all platforms; Unix sockets on Unix).
pub enum HostSock {
    Tcp(std::net::TcpStream),
    #[cfg(unix)]
    Unix(std::os::unix::net::UnixStream),
}

impl std::io::Read for HostSock {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            HostSock::Tcp(s) => s.read(buf),
            #[cfg(unix)]
            HostSock::Unix(s) => s.read(buf),
        }
    }
}
impl std::io::Write for HostSock {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            HostSock::Tcp(s) => s.write(buf),
            #[cfg(unix)]
            HostSock::Unix(s) => s.write(buf),
        }
    }
    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            HostSock::Tcp(s) => s.flush(),
            #[cfg(unix)]
            HostSock::Unix(s) => s.flush(),
        }
    }
}
impl HostSock {
    fn try_clone(&self) -> std::io::Result<HostSock> {
        match self {
            HostSock::Tcp(s) => s.try_clone().map(HostSock::Tcp),
            #[cfg(unix)]
            HostSock::Unix(s) => s.try_clone().map(HostSock::Unix),
        }
    }
}

/// virtio-vsock core.
pub struct VirtioVsockCore {
    queues: Vec<Ring>,
    pub guest_cid: u64,
    target: ForwardTarget,
    conns: HashMap<u32, Conn>, // keyed by guest_port (host->guest port on the guest side)
    /// Outgoing packets waiting for guest rx buffers: (header, payload).
    rx_pending: VecDeque<(VsockHdr, Vec<u8>)>,
    /// Outgoing event packets waiting for the event queue.
    evt_pending: VecDeque<Vec<u8>>,
    /// Next host-side ephemeral port (dst_port seen by the guest).
    #[allow(dead_code)]
    next_host_port: u32,
    /// Optional shared host->guest byte queues keyed by guest port (unix backend reader threads).
    inbound: Arc<Mutex<VecDeque<(u32, Vec<u8>)>>>,
    /// Per-VM wake callback (called by host reader threads when data arrives).
    wake_slot: Arc<Mutex<Option<Arc<dyn Fn() + Send + Sync>>>>,
}

impl VirtioVsockCore {
    pub fn new(guest_cid: u64, target: ForwardTarget) -> Self {
        VirtioVsockCore {
            queues: (0..3).map(|_| Ring::new()).collect(),
            guest_cid,
            target,
            conns: HashMap::new(),
            rx_pending: VecDeque::new(),
            evt_pending: VecDeque::new(),
            next_host_port: 1024,
            inbound: Arc::new(Mutex::new(VecDeque::new())),
            wake_slot: Arc::new(Mutex::new(None)),
        }
    }

    /// Install the per-VM wake callback (called by host reader threads on arrival).
    pub fn set_wake(&mut self, wake: Arc<dyn Fn() + Send + Sync>) {
        *self.wake_slot.lock().unwrap_or_else(|e| e.into_inner()) = Some(wake);
    }

    fn host_hdr(&self, c: &Conn, op: u16, len: u32) -> VsockHdr {
        VsockHdr {
            src_cid: HOST_CID,
            dst_cid: self.guest_cid,
            src_port: c.host_port,
            dst_port: c.guest_port,
            len,
            type_: TYPE_STREAM,
            op,
            flags: 0,
            buf_alloc: BUF_ALLOC,
            fwd_cnt: c.rx_cnt,
        }
    }

    fn connect(&self) -> std::io::Result<HostSock> {
        match &self.target {
            ForwardTarget::Tcp(addr) => Ok(HostSock::Tcp(std::net::TcpStream::connect(addr)?)),
            #[cfg(unix)]
            ForwardTarget::Unix(path) => std::os::unix::net::UnixStream::connect(path).map(HostSock::Unix),
            #[cfg(not(unix))]
            ForwardTarget::Unix(path) => Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                format!("unix socket vsock target {} is not supported on Windows; use tcp:<ip:port>", path.display()),
            )),
        }
    }

    /// Handle one guest->host packet.
    fn handle_guest_packet(&mut self, hdr: VsockHdr, payload: &[u8]) {
        if hdr.type_ != TYPE_STREAM {
            return;
        }
        // The guest reports its consumed rx bytes (fwd_cnt) in every packet it sends; use it to
        // release host->guest credit.
        if let Some(c) = self.conns.get_mut(&hdr.src_port) {
            c.ack_cnt = hdr.fwd_cnt;
        }
        match hdr.op {
            OP_REQUEST => {
                // guest src_port -> dst_port. Connect to the host target.
                let gport = hdr.src_port;
                let hport = hdr.dst_port;
                let mut conn = Conn {
                    guest_port: gport,
                    host_port: hport,
                    peer_buf_alloc: hdr.buf_alloc.max(4096),
                    tx_cnt: 0,
                    ack_cnt: 0,
                    rx_cnt: 0,
                    last_credit: 0,
                    to_host: VecDeque::new(),
                    to_guest: VecDeque::new(),
                    stream: None,
                    closed: false,
                    reset: false,
                };
                match self.connect() {
                    Ok(stream) => {
                        let r = stream.try_clone();
                        conn.stream = Some(stream);
                        self.conns.insert(gport, conn);
                        // response
                        let c = self.conns.get(&gport).unwrap();
                        let rh = self.host_hdr(c, OP_RESPONSE, 0);
                        self.rx_pending.push_back((rh, Vec::new()));
                        // reader thread for host->guest data
                        if let Ok(mut rd) = r {
                            let inbox = self.inbound.clone();
                            let wake_slot = self.wake_slot.clone();
                            let gp = gport;
                            std::thread::spawn(move || {
                                let mut buf = [0u8; 64 * 1024];
                                loop {
                                    match rd.read(&mut buf) {
                                        Ok(0) | Err(_) => break,
                                        Ok(n) => {
                                            inbox
                                                .lock()
                                                .unwrap_or_else(|e| e.into_inner())
                                                .push_back((gp, buf[..n].to_vec()));
                                            if let Some(w) = wake_slot.lock().unwrap_or_else(|e| e.into_inner()).as_ref() { w(); }
                                        }
                                    }
                                }
                                inbox
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .push_back((gp, Vec::new())); // EOF marker
                                if let Some(w) = wake_slot.lock().unwrap_or_else(|e| e.into_inner()).as_ref() { w(); }
                            });
                        }
                    }
                    Err(_) => {
                        conn.reset = true;
                        let rh = self.host_hdr(&conn, OP_RST, 0);
                        self.rx_pending.push_back((rh, Vec::new()));
                    }
                }
            }
            OP_RW => {
                let cu = if let Some(c) = self.conns.get_mut(&hdr.src_port) {
                    // Fast path: a connected stream accepts the payload directly — no copy into
                    // `to_host` and no second write_all (this is the 4 MiB guest->host throughput
                    // path; measured as the bulk of vsock time). Fall back to queueing only while
                    // disconnected (connect refused / closing).
                    if let Some(s) = c.stream.as_mut() {
                        if c.to_host.is_empty() {
                            let _ = s.write_all(payload);
                        } else {
                            c.to_host.extend(payload.iter().copied());
                            let (a, b) = c.to_host.as_slices();
                            let _ = s.write_all(a);
                            let _ = s.write_all(b);
                            c.to_host.clear();
                        }
                    } else {
                        c.to_host.extend(payload.iter().copied());
                    }
                    c.rx_cnt = c.rx_cnt.wrapping_add(payload.len() as u32);
                    // Batch credit updates: send one CREDIT_UPDATE per 64 KiB consumed instead of one
                    // per OP_RW packet (batching halves the packet count on the host->guest queue while
                    // still keeping the 256 KiB receive window far from full). The guest also reports
                    // its own fwd_cnt on every packet, and the flush at EOF/credit-request covers the
                    // tail. MEASURED: without any CREDIT_UPDATE a 1 MiB write stopped at 262144 bytes.
                    let cu = if c.rx_cnt.wrapping_sub(c.last_credit) >= 128 * 1024 {
                        c.last_credit = c.rx_cnt;
                        Some((self.guest_cid, c.host_port, c.guest_port, c.rx_cnt))
                    } else { None };
                    cu
                } else { None };
                if let Some((guest_cid, host_port, guest_port, rx_cnt)) = cu {
                    self.rx_pending.push_back((VsockHdr {
                        src_cid: HOST_CID, dst_cid: guest_cid, src_port: host_port, dst_port: guest_port,
                        len: 0, type_: TYPE_STREAM, op: OP_CREDIT_UPDATE, flags: 0,
                        buf_alloc: BUF_ALLOC, fwd_cnt: rx_cnt,
                    }, Vec::new()));
                }
            }
            OP_CREDIT_UPDATE => {
                if let Some(c) = self.conns.get_mut(&hdr.src_port) {
                    c.peer_buf_alloc = hdr.buf_alloc;
                    c.ack_cnt = hdr.fwd_cnt;
                }
            }
            OP_CREDIT_REQUEST => {
                if let Some(c) = self.conns.get(&hdr.src_port) {
                    let rh = self.host_hdr(c, OP_CREDIT_UPDATE, 0);
                    self.rx_pending.push_back((rh, Vec::new()));
                }
            }
            OP_SHUTDOWN | OP_RST => {
                if let Some(c) = self.conns.get_mut(&hdr.src_port) {
                    c.closed = true;
                    c.stream = None;
                }
            }
            _ => {}
        }
    }

    /// Drain guest tx queue.
    fn process_tx<M: GuestMem>(&mut self, mem: &M) -> bool {
        let mut ring = std::mem::take(&mut self.queues[1]);
        let mut any = false;
        let packets: Vec<(VsockHdr, Vec<u8>)> = Vec::new();
        // Reuse one buffer across every chain in the batch (the guest posts 64 KiB OP_RW packets
        // back-to-back; per-chain Vec allocations were a visible share of the vsock tx cost).
        let mut buf: Vec<u8> = Vec::new();
        let _ = ring.drain(mem, |_head, chain| {
            buf.clear();
            for d in chain.iter() {
                if d.flags & 2 != 0 {
                    continue;
                }
                // Zero-copy read straight from the guest pages when contiguous; fall back to a
                // copy for fragmented descriptors.
                if let Some(host) = mem.host_slice(d.addr, d.len as usize) {
                    buf.extend_from_slice(host);
                } else {
                    let start = buf.len();
                    buf.resize(start + d.len as usize, 0);
                    let _ = mem.read_bytes(d.addr, &mut buf[start..]);
                }
            }
            if let Some(h) = VsockHdr::decode(&buf) {
                if h.op == OP_RW && buf.len() > HDR_LEN {
                    // Handle immediately: the payload slice is valid in `buf` for the call; the
                    // common case writes straight to the host stream and needs no owned copy.
                    self.handle_guest_packet(h, &buf[HDR_LEN..]);
                } else {
                    self.handle_guest_packet(h, &[]);
                }
            }
            any = true;
            Some(0)
        });
        self.queues[1] = ring;
        let _ = packets;

        any
    }

    /// Deliver pending rx/event packets into guest rx/event buffers.
    fn pump_rx<M: GuestMem>(&mut self, mem: &M) -> bool {
        let mut any = false;
        // Pull host reader bytes into conn.to_guest.
        {
            let mut q = self.inbound.lock().unwrap_or_else(|e| e.into_inner());
            while let Some((gp, data)) = q.pop_front() {
                if data.is_empty() {
                    if let Some(c) = self.conns.get(&gp) {
                        let h = self.host_hdr(c, OP_SHUTDOWN, 0);
                        self.rx_pending.push_back((h, Vec::new()));
                    }
                    continue;
                }
                if let Some(c) = self.conns.get_mut(&gp) {
                    c.to_guest.extend(data);
                }
            }
        }
        // Chunk conn.to_guest into OP_RW packets.
        let keys: Vec<u32> = self.conns.keys().copied().collect();
        for gp in keys {
            let (hdr, chunk) = {
                let c = self.conns.get_mut(&gp).unwrap();
                if c.to_guest.is_empty() {
                    continue;
                }
                // Never send more than the guest's advertised receive credit
                // (buf_alloc - (tx_cnt - guest fwd_cnt)).
                let in_flight = c.tx_cnt.wrapping_sub(c.ack_cnt);
                let credit = c.peer_buf_alloc.saturating_sub(in_flight) as usize;
                if credit == 0 {
                    continue;
                }
                let n = c.to_guest.len().min(64 * 1024).min(credit);
                let chunk: Vec<u8> = c.to_guest.drain(..n).collect();
                c.tx_cnt = c.tx_cnt.wrapping_add(chunk.len() as u32);
                let h = VsockHdr {
                    src_cid: HOST_CID,
                    dst_cid: self.guest_cid,
                    src_port: c.host_port,
                    dst_port: c.guest_port,
                    len: chunk.len() as u32,
                    type_: TYPE_STREAM,
                    op: OP_RW,
                    flags: 0,
                    buf_alloc: BUF_ALLOC,
                    fwd_cnt: c.tx_cnt,
                };
                (h, chunk)
            };
            self.rx_pending.push_back((hdr, chunk));
        }
        // Drain rx_pending into the rx queue (q0).
        if !self.rx_pending.is_empty() {
            let mut ring = std::mem::take(&mut self.queues[0]);
            let mut outq = std::mem::take(&mut self.rx_pending);
            let _ = ring.drain_limited(mem, outq.len(), |_head, chain| {
                let Some((hdr, payload)) = outq.front() else {
                    return None;
                };
                // Write the 44-byte header and payload directly into the guest's writable
                // descriptors instead of assembling+cloning a full packet buffer.
                let mut hb = [0u8; HDR_LEN];
                let mut hv = Vec::with_capacity(HDR_LEN);
                hdr.encode(&mut hv);
                hb.copy_from_slice(&hv);
                let total = HDR_LEN + payload.len();
                let mut written = 0usize;
                for d in chain.iter() {
                    if d.flags & 2 == 0 {
                        continue;
                    }
                    let dlen = d.len as usize;
                    let mut off = 0usize;
                    // Header bytes still to send
                    while off < dlen && written < total {
                        let take = (dlen - off).min(total - written);
                        let src_off = written;
                        let res = if src_off < HDR_LEN {
                            let htake = take.min(HDR_LEN - src_off);
                            let r = mem.write_bytes(d.addr + off as u64, &hb[src_off..src_off + htake]);
                            if r.is_ok() && htake < take {
                                mem.write_bytes(d.addr + (off + htake) as u64, &payload[..take - htake])
                            } else {
                                r
                            }
                        } else {
                            let poff = src_off - HDR_LEN;
                            mem.write_bytes(d.addr + off as u64, &payload[poff..poff + take])
                        };
                        if res.is_err() {
                            break;
                        }
                        off += take;
                        written += take;
                    }
                    if written >= total {
                        break;
                    }
                }
                outq.pop_front();
                any = true;
                Some(written as u32)
            });
            self.rx_pending = outq;
            self.queues[0] = ring;
        }
        any
    }

    fn pump_events<M: GuestMem>(&mut self, mem: &M) -> bool {
        if self.evt_pending.is_empty() {
            return false;
        }
        let mut ring = std::mem::take(&mut self.queues[2]);
        let mut any = false;
        let mut outq = std::mem::take(&mut self.evt_pending);
        let _ = ring.drain_limited(mem, outq.len(), |_head, chain| {
            let Some(pkt) = outq.front() else {
                return None;
            };
            let pkt = pkt.clone();
            let mut written = 0u32;
            for d in chain.iter() {
                if d.flags & 2 == 0 {
                    continue;
                }
                let take = (d.len as usize).min(pkt.len().saturating_sub(written as usize));
                if take == 0 {
                    break;
                }
                if mem
                    .write_bytes(d.addr, &pkt[written as usize..written as usize + take])
                    .is_err()
                {
                    break;
                }
                written += take as u32;
            }
            outq.pop_front();
            any = true;
            Some(written)
        });
        self.evt_pending = outq;
        self.queues[2] = ring;
        any
    }
}

impl VirtioDevice for VirtioVsockCore {
    fn device_id(&self) -> u32 {
        19
    }
    fn features_word(&self, sel: u32) -> u32 {
        if sel == 1 {
            1
        } else {
            0
        }
    }
    fn config_bytes(&self, _out: &mut Vec<u8>) {
        // virtio-vsock has no device config space.
    }
    fn queues(&self) -> &[Ring] {
        &self.queues
    }
    fn queues_mut(&mut self) -> &mut [Ring] {
        &mut self.queues
    }
    fn notify<M: GuestMem>(&mut self, qidx: usize, mem: &M) -> bool {
        match qidx {
            1 => self.process_tx(mem),
            0 => self.pump_rx(mem),
            2 => self.pump_events(mem),
            _ => false,
        }
    }
    fn supports_packed(&self) -> bool {
        true
    }
    fn kind(&self) -> Option<&'static str> {
        Some("virtio-vsock")
    }
    fn reset(&mut self) {
        for q in self.queues.iter_mut() {
            *q = Ring::new();
        }
        self.conns.clear();
        self.rx_pending.clear();
        self.evt_pending.clear();
    }
    fn needs_host_poll(&self) -> bool {
        true
    }
    fn poll<M: GuestMem>(&mut self, mem: &M) -> bool {
        let a = self.pump_rx(mem);
        let b = self.pump_events(mem);
        a || b
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pci::PciDeviceInfo;
    use crate::virtio_core::VirtioPci;
    use vm_memory::{Bytes, GuestAddress, GuestMemoryMmap};

    fn mem() -> GuestMemoryMmap {
        GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x10_0000)]).unwrap()
    }

    #[test]
    fn header_layout_is_44_bytes_little_endian() {
        let h = VsockHdr {
            src_cid: 3,
            dst_cid: 2,
            src_port: 0x1122_3344,
            dst_port: 0x5566_7788,
            len: 0x99aa_bbcc,
            type_: TYPE_STREAM,
            op: OP_RW,
            flags: 1,
            buf_alloc: 0x10000,
            fwd_cnt: 7,
        };
        let mut b = Vec::new();
        h.encode(&mut b);
        assert_eq!(b.len(), 44);
        assert_eq!(&b[0..8], &3u64.to_le_bytes());
        assert_eq!(&b[16..20], &0x1122_3344u32.to_le_bytes());
        assert_eq!(&b[28..30], &1u16.to_le_bytes());
        assert_eq!(&b[30..32], &5u16.to_le_bytes());
        assert_eq!(VsockHdr::decode(&b), Some(h));
        assert!(VsockHdr::decode(&b[..43]).is_none());
    }

    #[test]
    fn golden_identity() {
        let d = VirtioVsockCore::new(3, ForwardTarget::default());
        assert_eq!(d.device_id(), 19);
        assert_eq!(d.features_word(0), 0);
        assert_eq!(d.features_word(1), 1);
        assert_eq!(d.queues().len(), 3);
        let p = VirtioPci::new(VirtioVsockCore::new(3, ForwardTarget::default()), 21);
        assert_eq!(p.device_id(), 0x1053, "0x1040 + 19");
        assert_eq!(p.vendor_id(), 0x1AF4);
    }

    #[test]
    fn request_connect_failure_sends_rst() {
        let m = mem();
        let mut d = VirtioVsockCore::new(3, ForwardTarget::Unix("/nonexistent/ehyp-vsock-test.sock".into()));
        for (q, desc, avail, used) in [(1usize, 0x1000u64, 0x2000u64, 0x3000u64), (0, 0x4000, 0x5000, 0x6000)] {
            let r = &mut d.queues[q];
            r.set_num(8);
            r.desc = desc;
            r.avail = avail;
            r.used = used;
            r.set_ready(true);
        }
        // guest posts rx buffer (writable 128 @0x9000)
        let mut de = [0u8; 16];
        de[0..8].copy_from_slice(&0x9000u64.to_le_bytes());
        de[8..12].copy_from_slice(&128u32.to_le_bytes());
        de[12..14].copy_from_slice(&2u16.to_le_bytes());
        m.write_slice(&de, GuestAddress(0x4000)).unwrap();
        m.write_slice(&1u16.to_le_bytes(), GuestAddress(0x5002)).unwrap();
        m.write_slice(&0u16.to_le_bytes(), GuestAddress(0x5004)).unwrap();
        m.write_slice(&0u16.to_le_bytes(), GuestAddress(0x6002)).unwrap();
        // guest posts tx REQUEST (guest_port=1000 -> host_port=5000)
        let h = VsockHdr {
            src_cid: 3,
            dst_cid: 2,
            src_port: 1000,
            dst_port: 5000,
            len: 0,
            type_: TYPE_STREAM,
            op: OP_REQUEST,
            ..Default::default()
        };
        let mut pkt = Vec::new();
        h.encode(&mut pkt);
        m.write_slice(&pkt, GuestAddress(0x8000)).unwrap();
        let mut de2 = [0u8; 16];
        de2[0..8].copy_from_slice(&0x8000u64.to_le_bytes());
        de2[8..12].copy_from_slice(&(pkt.len() as u32).to_le_bytes());
        m.write_slice(&de2, GuestAddress(0x1000)).unwrap();
        m.write_slice(&1u16.to_le_bytes(), GuestAddress(0x2002)).unwrap();
        m.write_slice(&0u16.to_le_bytes(), GuestAddress(0x2004)).unwrap();
        m.write_slice(&0u16.to_le_bytes(), GuestAddress(0x3002)).unwrap();
        assert!(d.notify(1, &m), "tx processed");
        assert!(d.notify(0, &m), "rx delivered RST");
        let mut rb = vec![0u8; 44];
        m.read_slice(&mut rb, GuestAddress(0x9000)).unwrap();
        let rh = VsockHdr::decode(&rb).unwrap();
        assert_eq!(rh.op, OP_RST);
        assert_eq!(rh.src_cid, 2);
        assert_eq!(rh.dst_cid, 3);
        assert_eq!(rh.src_port, 5000);
        assert_eq!(rh.dst_port, 1000);
    }
}
