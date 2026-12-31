//! evio-channel (device id 42, PCI `1af4:106a`): private connection-oriented byte-stream channel.
//!
//! This is easy-virtio's own host<->guest channel, replacing virtio-vsock's role for our own
//! evcore/EVRP without any OS socket integration. It is **not** virtio-vsock: the frame format,
//! opcodes and error semantics are defined by `docs/evio-devices.md`.
//!
//! Queues: 0 = rx (host -> guest), 1 = tx (guest -> host). Every descriptor chain is one evio
//! frame (32-byte header + payload). Guest `CONNECT` connects to the configured host target
//! (`unix:<path>` or `tcp:<ip:port>`); a host reader thread queues inbound bytes which `poll()`
//! turns into `DATA` frames subject to the guest's advertised credit.
//!
//! Config space (32 bytes): version u32, max_channels u32, max_frame u32, features u32,
//! rx_queue_size u32, tx_queue_size u32, reserved u32, reserved u32.

use std::collections::{HashMap, VecDeque};
use std::io::{Read, Write};
use std::sync::{Arc, Mutex};

use crate::hv::GuestMem;
use crate::net_forward::ForwardTarget;
use crate::virtio_core::VirtioDevice;
use crate::virtio_ring::Ring;

pub const EVIO_MAGIC: u32 = 0x4556_494f; // "EVIO"
pub const EVIO_VERSION: u16 = 1;
pub const HDR_LEN: usize = 32;
pub const MAX_FRAME: u32 = 64 * 1024;
pub const MAX_CHANNELS: u32 = 16;
pub const BUF_ALLOC: u32 = 256 * 1024;
/// Device type used for PCI id `0x1040 + 42 = 0x106a`.
pub const EVIO_CHANNEL_DEVICE_ID: u32 = 42;

pub const OP_CONNECT: u16 = 1;
pub const OP_CONNECT_ACK: u16 = 2;
pub const OP_DATA: u16 = 3;
pub const OP_CREDIT_UPDATE: u16 = 4;
pub const OP_SHUTDOWN: u16 = 5;
pub const OP_RESET: u16 = 6;
pub const OP_PING: u16 = 7;
pub const OP_PONG: u16 = 8;

#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct EvioHdr {
    pub magic: u32,
    pub version: u16,
    pub op: u16,
    pub rsvd: u16,
    pub channel: u32,
    pub flags: u32,
    pub len: u32,
    pub seq: u32,
    pub credit: u32,
}

impl EvioHdr {
    pub fn encode(&self) -> [u8; HDR_LEN] {
        let mut b = [0u8; HDR_LEN];
        b[0..4].copy_from_slice(&self.magic.to_le_bytes());
        b[4..6].copy_from_slice(&self.version.to_le_bytes());
        b[6..8].copy_from_slice(&self.op.to_le_bytes());
        b[8..10].copy_from_slice(&self.rsvd.to_le_bytes());
        b[10..14].copy_from_slice(&self.channel.to_le_bytes());
        b[14..18].copy_from_slice(&self.flags.to_le_bytes());
        b[18..22].copy_from_slice(&self.len.to_le_bytes());
        b[22..26].copy_from_slice(&self.seq.to_le_bytes());
        b[26..30].copy_from_slice(&self.credit.to_le_bytes());
        b
    }
    pub fn decode(b: &[u8]) -> Option<Self> {
        if b.len() < HDR_LEN {
            return None;
        }
        let u32_at = |o: usize| u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]);
        let u16_at = |o: usize| u16::from_le_bytes([b[o], b[o + 1]]);
        let h = EvioHdr {
            magic: u32_at(0),
            version: u16_at(4),
            op: u16_at(6),
            rsvd: u16_at(8),
            channel: u32_at(10),
            flags: u32_at(14),
            len: u32_at(18),
            seq: u32_at(22),
            credit: u32_at(26),
        };
        if h.magic != EVIO_MAGIC || h.version != EVIO_VERSION {
            return None;
        }
        Some(h)
    }
}

struct Conn {
    channel: u32,
    /// Bytes accepted from the guest and awaiting the host socket (only while disconnected).
    to_host: VecDeque<u8>,
    /// Bytes read from the host, waiting for guest rx buffers / credit.
    to_guest: VecDeque<u8>,
    stream: Option<HostSock>,
    /// Guest advertised receive window (bytes).
    peer_buf_alloc: u32,
    /// Bytes the host has sent to the guest (reported as credit/fwd_cnt to the guest).
    tx_cnt: u32,
    /// Bytes the guest has acknowledged (guest's credit field).
    ack_cnt: u32,
    /// Bytes the host has consumed from the guest and forwarded (host receive window).
    rx_cnt: u32,
    last_credit: u32,
    closed: bool,
    reset: bool,
    host_eof: bool,
    /// Connection generation: threads spawned for an older `Conn` on the same channel tag their
    /// inbound data with it so a stale reader cannot feed or EOF a newer connection.
    gen: u64,
}

/// Host-side stream to the channel target (TCP everywhere; Unix sockets on Unix).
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

/// evio-channel device core.
pub struct VirtioEvioChannelCore {
    queues: Vec<Ring>,
    target: ForwardTarget,
    conns: HashMap<u32, Conn>,
    /// Outgoing frames waiting for guest rx buffers: (header, payload).
    rx_pending: VecDeque<(EvioHdr, Vec<u8>)>,
    /// Host reader bytes keyed by (channel, generation).
    inbound: Arc<Mutex<VecDeque<(u32, u64, Vec<u8>)>>>,
    next_gen: u64,
    /// Per-VM wake callback (called by host reader threads when data arrives).
    wake_slot: Arc<Mutex<Option<Arc<dyn Fn() + Send + Sync>>>>,
    /// Next sequence number for host->guest frames per channel.
    seq: HashMap<u32, u32>,
    /// evio control plane (channel CH_CTRL): negotiated capability set from the guest's HELLO.
    ctrl_caps: Option<u32>,
    /// Last control-plane message received from the guest (opcode), for diagnostics.
    ctrl_last_op: Option<u8>,
    /// Capabilities the host offers in CAPS (intersection with guest caps).
    ctrl_host_caps: u32,
    /// Stable multi-volume table (Phase G): id -> (sectors, read_only).
    volumes: std::collections::BTreeMap<u32, (u64, bool)>,
    /// Network ports (Phase H): id -> mac.
    ports: std::collections::BTreeMap<u32, [u8; 6]>,
    /// Last VOLUME_ACK / PORT_ACK seen from the guest.
    last_volume_ack: Option<(u32, i32)>,
    last_port_ack: Option<(u32, i32)>,
    /// Phase I: last guest STATS_REPLY received on channel 0.
    last_stats_reply: Option<(u64, u64, u64)>,
    /// Phase I: control-plane counters (frames received/sent, requests serviced).
    ctrl_rx_frames: u64,
    ctrl_tx_frames: u64,
    ctrl_requests: u64,
}

impl VirtioEvioChannelCore {
    pub fn new(target: ForwardTarget) -> Self {
        VirtioEvioChannelCore {
            queues: (0..2).map(|_| Ring::new()).collect(),
            target,
            conns: HashMap::new(),
            rx_pending: VecDeque::new(),
            inbound: Arc::new(Mutex::new(VecDeque::new())),
            next_gen: 1,
            wake_slot: Arc::new(Mutex::new(None)),
            seq: HashMap::new(),
            ctrl_caps: None,
            ctrl_last_op: None,
            ctrl_host_caps: crate::evio_ctrl::cap::ALL,
            volumes: std::collections::BTreeMap::new(),
            ports: std::collections::BTreeMap::new(),
            last_volume_ack: None,
            last_port_ack: None,
            last_stats_reply: None,
            ctrl_rx_frames: 0,
            ctrl_tx_frames: 0,
            ctrl_requests: 0,
        }
    }

    /// True once the guest sent a valid evio control-plane HELLO on channel CH_CTRL.
    pub fn ctrl_negotiated(&self) -> bool {
        self.ctrl_caps.is_some()
    }

    /// Capability bits agreed with the guest (guest HELLO caps & host caps).
    pub fn ctrl_caps(&self) -> u32 {
        self.ctrl_caps.unwrap_or(0) & self.ctrl_host_caps
    }

    /// Push a host->guest control message on channel CH_CTRL.
    pub fn send_ctrl(&mut self, msg: &crate::evio_ctrl::CtrlMsg) {
        let (buf, n) = crate::evio_ctrl::encode_frame(crate::evio_ctrl::CH_CTRL, msg);
        let frame = buf[..n].to_vec();
        self.ctrl_tx_frames = self.ctrl_tx_frames.wrapping_add(1);
        let seq = self.next_seq(crate::evio_ctrl::CH_CTRL);
        let h = EvioHdr {
            magic: EVIO_MAGIC,
            version: EVIO_VERSION,
            op: OP_DATA,
            rsvd: 0,
            channel: crate::evio_ctrl::CH_CTRL,
            flags: 0,
            len: frame.len() as u32,
            seq,
            credit: BUF_ALLOC,
        };
        self.rx_pending.push_back((h, frame));
    }

    /// Handle a control-plane frame received on channel CH_CTRL.
    fn handle_ctrl_frame(&mut self, payload: &[u8]) {
        // A frame with the ECP1 magic but an unknown version/opcode must be answered with
        // ERROR(-38) so the peer learns it is unsupported (evio-devices.md control semantics).
        if let Some(hdr) = crate::evio_ctrl::CtrlHeader::decode(payload) {
            if crate::evio_ctrl::CtrlMsg::decode(hdr.op, &payload[crate::evio_ctrl::CTRL_HDR_LEN..]).is_none() {
                self.ctrl_last_op = Some(crate::evio_ctrl::op::ERROR);
                self.send_ctrl(&crate::evio_ctrl::CtrlMsg::Error { code: -38 });
                return;
            }
        } else if payload.len() >= crate::evio_ctrl::CTRL_HDR_LEN
            && u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]) == crate::evio_ctrl::CTRL_MAGIC
        {
            // Valid magic, unsupported version.
            self.ctrl_last_op = Some(crate::evio_ctrl::op::ERROR);
            self.send_ctrl(&crate::evio_ctrl::CtrlMsg::Error { code: -38 });
            return;
        } else {
            return;
        }
        let Some((_ch, msg)) = crate::evio_ctrl::decode_frame(payload) else { return };
        use crate::evio_ctrl::CtrlMsg;
        self.ctrl_rx_frames = self.ctrl_rx_frames.wrapping_add(1);
        self.ctrl_last_op = Some(crate::evio_ctrl::CtrlMsg::opcode(&msg));
        match msg {
            CtrlMsg::Hello { version: _, caps } => {
                self.ctrl_caps = Some(caps);
                let agreed = caps & self.ctrl_host_caps;
                self.send_ctrl(&CtrlMsg::Caps { caps: agreed, instance: 1 });
            }
            CtrlMsg::StatsReq => {
                self.ctrl_requests = self.ctrl_requests.wrapping_add(1);
                let (rx, tx) = self.conn_byte_totals();
                self.send_ctrl(&CtrlMsg::StatsReply {
                    rx_bytes: rx,
                    tx_bytes: tx,
                    requests: self.ctrl_requests,
                });
            }
            CtrlMsg::StatsReply { rx_bytes, tx_bytes, requests } => {
                self.last_stats_reply = Some((rx_bytes, tx_bytes, requests));
            }
            CtrlMsg::VolumeAck { volume, status } => {
                self.last_volume_ack = Some((volume, status));
            }
            CtrlMsg::PortAck { port, status } => {
                self.last_port_ack = Some((port, status));
            }
            CtrlMsg::DisplayAck { .. }
            | CtrlMsg::SnapshotAck { .. }
            | CtrlMsg::ResumeAck { .. }
            | CtrlMsg::Error { .. } => {
                // Acknowledgements/counters are consumed by callers polling ctrl_last_op.
            }
            _ => {}
        }
    }

    /// Phase I: total bytes received from / sent to the guest across all data channels.
    fn conn_byte_totals(&self) -> (u64, u64) {
        let mut rx = 0u64;
        let mut tx = 0u64;
        for c in self.conns.values() {
            rx = rx.wrapping_add(c.rx_cnt as u64);
            tx = tx.wrapping_add(c.tx_cnt as u64);
        }
        (rx, tx)
    }

    pub fn ctrl_rx_frames(&self) -> u64 {
        self.ctrl_rx_frames
    }
    pub fn ctrl_tx_frames(&self) -> u64 {
        self.ctrl_tx_frames
    }
    pub fn ctrl_requests(&self) -> u64 {
        self.ctrl_requests
    }
    pub fn last_stats_reply(&self) -> Option<(u64, u64, u64)> {
        self.last_stats_reply
    }

    /// Phase I: ask the guest for its evio-channel statistics (STATS_REQ on channel 0).
    /// The guest answers with STATS_REPLY, stored in `last_stats_reply`.
    pub fn request_stats(&mut self) -> bool {
        if !self.ctrl_negotiated() {
            return false;
        }
        self.send_ctrl(&crate::evio_ctrl::CtrlMsg::StatsReq);
        true
    }

    /// Phase I: host-side evio-channel counters (frames/requests + last guest reply).
    pub fn stats_snapshot(&self) -> (u64, u64, u64, Option<(u64, u64, u64)>) {
        (self.ctrl_rx_frames, self.ctrl_tx_frames, self.ctrl_requests, self.last_stats_reply)
    }

    /// Phase G: register a volume in the stable table and announce VOLUME_ADD to the guest.
    /// Returns false if the id is already present or the control plane is not negotiated.
    pub fn volume_add(&mut self, volume: u32, sectors: u64, read_only: bool) -> bool {
        if !self.ctrl_negotiated() || self.volumes.contains_key(&volume) {
            return false;
        }
        self.volumes.insert(volume, (sectors, read_only));
        self.send_ctrl(&crate::evio_ctrl::CtrlMsg::VolumeAdd { volume, sectors, read_only });
        true
    }

    /// Phase G: remove a volume and announce VOLUME_REMOVE.
    pub fn volume_remove(&mut self, volume: u32) -> bool {
        if !self.ctrl_negotiated() || self.volumes.remove(&volume).is_none() {
            return false;
        }
        self.send_ctrl(&crate::evio_ctrl::CtrlMsg::VolumeRemove { volume });
        true
    }

    pub fn volumes(&self) -> &std::collections::BTreeMap<u32, (u64, bool)> {
        &self.volumes
    }

    pub fn last_volume_ack(&self) -> Option<(u32, i32)> {
        self.last_volume_ack
    }

    /// Phase H: register a network port and announce PORT_ADD.
    pub fn port_add(&mut self, port: u32, mac: [u8; 6]) -> bool {
        if !self.ctrl_negotiated() || self.ports.contains_key(&port) {
            return false;
        }
        self.ports.insert(port, mac);
        self.send_ctrl(&crate::evio_ctrl::CtrlMsg::PortAdd { port, mac });
        true
    }

    pub fn port_remove(&mut self, port: u32) -> bool {
        if !self.ctrl_negotiated() || self.ports.remove(&port).is_none() {
            return false;
        }
        self.send_ctrl(&crate::evio_ctrl::CtrlMsg::PortRemove { port });
        true
    }

    pub fn ports(&self) -> &std::collections::BTreeMap<u32, [u8; 6]> {
        &self.ports
    }

    pub fn port_ids(&self) -> Vec<u32> {
        self.ports.keys().copied().collect()
    }

    pub fn last_port_ack(&self) -> Option<(u32, i32)> {
        self.last_port_ack
    }

    /// Install the per-VM wake callback (called by host reader threads on arrival).
    pub fn set_wake(&mut self, wake: Arc<dyn Fn() + Send + Sync>) {
        *self.wake_slot.lock().unwrap_or_else(|e| e.into_inner()) = Some(wake);
    }

    fn next_seq(&mut self, channel: u32) -> u32 {
        let s = self.seq.entry(channel).or_insert(0);
        let v = *s;
        *s = s.wrapping_add(1);
        v
    }

    fn connect(&self) -> std::io::Result<HostSock> {
        match &self.target {
            ForwardTarget::Tcp(addr) => Ok(HostSock::Tcp(std::net::TcpStream::connect(addr)?)),
            #[cfg(unix)]
            ForwardTarget::Unix(path) => std::os::unix::net::UnixStream::connect(path).map(HostSock::Unix),
            #[cfg(not(unix))]
            ForwardTarget::Unix(path) => Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                format!(
                    "unix socket evio-channel target {} is not supported on Windows; use tcp:<ip:port>",
                    path.display()
                ),
            )),
        }
    }


    fn queue_frame(&mut self, channel: u32, op: u16, payload: Vec<u8>) {
        let seq = self.next_seq(channel);
        let h = EvioHdr {
            magic: EVIO_MAGIC,
            version: EVIO_VERSION,
            op,
            rsvd: 0,
            channel,
            flags: 0,
            len: payload.len() as u32,
            seq,
            credit: BUF_ALLOC,
        };
        self.rx_pending.push_back((h, payload));
    }

    /// Handle one guest->host frame.
    fn handle_guest_frame(&mut self, h: EvioHdr, payload: &[u8]) {
        match h.op {
            OP_CONNECT => {
                let ch = h.channel;
                // Channel 0 is the evio control plane (ECP1 frames), not a host byte stream:
                // acknowledge the connect and leave `conns` alone.
                if ch == crate::evio_ctrl::CH_CTRL {
                    let mut ack = Vec::with_capacity(4);
                    ack.extend_from_slice(&0u32.to_le_bytes());
                    self.queue_frame(ch, OP_CONNECT_ACK, ack);
                    return;
                }
                // Drop any previous host stream for this channel so the old reader thread sees EOF
                // and exits (guest reconnect after a stream reset).
                if let Some(old) = self.conns.remove(&ch) {
                    if let Some(s) = old.stream.as_ref() {
                        if let HostSock::Tcp(t) = s {
                            let _ = t.shutdown(std::net::Shutdown::Both);
                        }
                        #[cfg(unix)]
                        if let HostSock::Unix(u) = s {
                            let _ = u.shutdown(std::net::Shutdown::Both);
                        }
                    }
                }
                let gen = self.next_gen;
                self.next_gen = self.next_gen.wrapping_add(1);
                let mut conn = Conn {
                    channel: ch,
                    to_host: VecDeque::new(),
                    to_guest: VecDeque::new(),
                    stream: None,
                    peer_buf_alloc: h.credit.max(4096),
                    tx_cnt: 0,
                    ack_cnt: 0,
                    rx_cnt: 0,
                    last_credit: 0,
                    closed: false,
                    reset: false,
                    host_eof: false,
                    gen,
                };
                match self.connect() {
                    Ok(stream) => {
                        let r = stream.try_clone();
                        conn.stream = Some(stream);
                        self.conns.insert(ch, conn);
                        let mut ack = Vec::with_capacity(4);
                        ack.extend_from_slice(&0u32.to_le_bytes());
                        self.queue_frame(ch, OP_CONNECT_ACK, ack);
                        if let Ok(mut rd) = r {
                            let inbox = self.inbound.clone();
                            let wake_slot = self.wake_slot.clone();
                            std::thread::spawn(move || {
                                let mut buf = [0u8; 64 * 1024];
                                loop {
                                    match rd.read(&mut buf) {
                                        Ok(0) | Err(_) => break,
                                        Ok(n) => {
                                            inbox
                                                .lock()
                                                .unwrap_or_else(|e| e.into_inner())
                                                .push_back((ch, gen, buf[..n].to_vec()));
                                            if let Some(w) =
                                                wake_slot.lock().unwrap_or_else(|e| e.into_inner()).as_ref()
                                            {
                                                w();
                                            }
                                        }
                                    }
                                }
                                inbox
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .push_back((ch, gen, Vec::new())); // EOF marker
                                if let Some(w) = wake_slot.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
                                    w();
                                }
                            });
                        }
                    }
                    Err(e) => {
                        let code = e.raw_os_error().unwrap_or(111) as u32;
                        self.queue_frame(ch, OP_CONNECT_ACK, code.to_le_bytes().to_vec());
                    }
                }
            }
            OP_DATA => {
                if h.channel == crate::evio_ctrl::CH_CTRL {
                    self.handle_ctrl_frame(payload);
                    return;
                }
                if let Some(c) = self.conns.get_mut(&h.channel) {
                    // Guest's credit field is its current free receive window.
                    let outstanding = c.peer_buf_alloc.saturating_sub(h.credit);
                    c.ack_cnt = c.tx_cnt.wrapping_sub(outstanding);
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
                    let need_credit = c.rx_cnt.wrapping_sub(c.last_credit) >= 128 * 1024;
                    if need_credit {
                        c.last_credit = c.rx_cnt;
                        let ch = c.channel;
                        self.queue_frame(ch, OP_CREDIT_UPDATE, Vec::new());
                    }
                }
            }
            OP_CREDIT_UPDATE => {
                if let Some(c) = self.conns.get_mut(&h.channel) {
                    let outstanding = c.peer_buf_alloc.saturating_sub(h.credit);
                    c.ack_cnt = c.tx_cnt.wrapping_sub(outstanding);
                }
            }
            OP_SHUTDOWN | OP_RESET => {
                if let Some(c) = self.conns.get_mut(&h.channel) {
                    c.closed = true;
                    if let Some(s) = c.stream.take() {
                        match s {
                            HostSock::Tcp(t) => { let _ = t.shutdown(std::net::Shutdown::Both); }
                            #[cfg(unix)]
                            HostSock::Unix(u) => { let _ = u.shutdown(std::net::Shutdown::Both); }
                        }
                    }
                    c.to_host.clear();
                    c.to_guest.clear();
                }
            }
            OP_PING => {
                let ch = h.channel;
                self.queue_frame(ch, OP_PONG, payload.to_vec());
            }
            _ => {}
        }
    }

    /// Drain guest tx queue (queue 1).
    fn process_tx<M: GuestMem>(&mut self, mem: &M) -> bool {
        let mut ring = std::mem::take(&mut self.queues[1]);
        let mut any = false;
        let mut buf: Vec<u8> = Vec::new();
        let _ = ring.drain(mem, |_head, chain| {
            buf.clear();
            for d in chain.iter() {
                if d.flags & 2 != 0 {
                    continue;
                }
                if let Some(host) = mem.host_slice(d.addr, d.len as usize) {
                    buf.extend_from_slice(host);
                } else {
                    let start = buf.len();
                    buf.resize(start + d.len as usize, 0);
                    let _ = mem.read_bytes(d.addr, &mut buf[start..]);
                }
            }
            if let Some(h) = EvioHdr::decode(&buf) {
                let n = h.len as usize;
                if buf.len() >= HDR_LEN + n {
                    // Copy the payload so `self` can be borrowed mutably.
                    let payload = buf[HDR_LEN..HDR_LEN + n].to_vec();
                    self.handle_guest_frame(h, &payload);
                }
            }
            any = true;
            Some(0)
        });
        self.queues[1] = ring;
        any
    }

    /// Deliver pending host->guest frames into guest rx buffers (queue 0).
    fn pump_rx<M: GuestMem>(&mut self, mem: &M) -> bool {
        let mut any = false;
        // Pull host reader bytes into conn.to_guest.
        {
            let mut q = self.inbound.lock().unwrap_or_else(|e| e.into_inner());
            while let Some((ch, gen, data)) = q.pop_front() {
                let Some(c) = self.conns.get_mut(&ch) else { continue };
                // Only honour data/EOF from the current connection generation: after the guest
                // reconnects (new `Conn`) an old reader thread's bytes must not feed or tear down
                // the fresh host stream.
                if c.gen != gen {
                    continue;
                }
                if data.is_empty() {
                    c.host_eof = true;
                } else {
                    c.to_guest.extend(data);
                }
            }
        }
        // Chunk conn.to_guest into DATA frames subject to guest credit.
        let keys: Vec<u32> = self.conns.keys().copied().collect();
        for ch in keys {
            let (hdr, chunk) = {
                let Some(c) = self.conns.get_mut(&ch) else { continue };
                if c.to_guest.is_empty() {
                    if c.host_eof && !c.reset {
                        c.reset = true;
                        let seq = *self.seq.entry(ch).or_insert(0);
                        *self.seq.entry(ch).or_insert(0) = seq.wrapping_add(1);
                        let h = EvioHdr {
                            magic: EVIO_MAGIC,
                            version: EVIO_VERSION,
                            op: OP_SHUTDOWN,
                            rsvd: 0,
                            channel: ch,
                            flags: 0,
                            len: 0,
                            seq,
                            credit: BUF_ALLOC,
                        };
                        (h, Vec::new())
                    } else {
                        continue;
                    }
                } else {
                    let in_flight = c.tx_cnt.wrapping_sub(c.ack_cnt);
                    let credit = c.peer_buf_alloc.saturating_sub(in_flight) as usize;
                    if credit == 0 {
                        continue;
                    }
                    // The guest shim posts one 4096-byte RX buffer per frame
                    // (evio_channel_dev RX_BUF_LEN), so a DATA frame payload must
                    // stay within 4096 - 32 = 4064 bytes. Larger chunks were
                    // silently truncated by the guest and corrupted the EVRP stream.
                    let n = c.to_guest.len().min(4064).min(credit);
                    let chunk: Vec<u8> = c.to_guest.drain(..n).collect();
                    c.tx_cnt = c.tx_cnt.wrapping_add(chunk.len() as u32);
                    let seq = *self.seq.entry(ch).or_insert(0);
                    *self.seq.entry(ch).or_insert(0) = seq.wrapping_add(1);
                    let h = EvioHdr {
                        magic: EVIO_MAGIC,
                        version: EVIO_VERSION,
                        op: OP_DATA,
                        rsvd: 0,
                        channel: ch,
                        flags: 0,
                        len: chunk.len() as u32,
                        seq,
                        credit: BUF_ALLOC.saturating_sub(c.rx_cnt),
                    };
                    (h, chunk)
                }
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
                let hb = hdr.encode();
                let total = HDR_LEN + payload.len();
                let mut written = 0usize;
                for d in chain.iter() {
                    if d.flags & 2 == 0 {
                        continue;
                    }
                    let dlen = d.len as usize;
                    let mut off = 0usize;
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
}

impl VirtioDevice for VirtioEvioChannelCore {
    fn device_id(&self) -> u32 {
        EVIO_CHANNEL_DEVICE_ID
    }
    fn features_word(&self, sel: u32) -> u32 {
        if sel == 1 {
            1
        } else {
            0
        }
    }
    fn config_bytes(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&1u32.to_le_bytes()); // version
        out.extend_from_slice(&MAX_CHANNELS.to_le_bytes());
        out.extend_from_slice(&MAX_FRAME.to_le_bytes());
        out.extend_from_slice(&0x3u32.to_le_bytes()); // features: credit + shmem handle
        out.extend_from_slice(&256u32.to_le_bytes()); // rx queue size
        out.extend_from_slice(&256u32.to_le_bytes()); // tx queue size
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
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
            _ => false,
        }
    }
    fn supports_packed(&self) -> bool {
        true
    }
    fn kind(&self) -> Option<&'static str> {
        Some("evio-channel")
    }
    fn reset(&mut self) {
        // NOTE: keep both the guest's queue rings and the host bridge `conns` across a device
        // reset. macOS evcore writes device_status=0 several times while probing/attaching
        // (selftest -> rpc_init -> evio_ctrl_init) and then re-enables the same queues without
        // re-publishing new ring addresses. Dropping the rings left pump_rx spinning on an
        // addressless ring (the guest never saw host->guest DATA); dropping conns orphaned the
        // host EVRP bridge session so the guest's replies arrived for a connection the device no
        // longer knew. Either way every EVRP call timed out.
        self.rx_pending.clear();
        self.seq.clear();
        self.ctrl_caps = None;
        self.ctrl_last_op = None;
        self.volumes.clear();
        self.ports.clear();
        self.last_volume_ack = None;
        self.last_port_ack = None;
        self.last_stats_reply = None;
        self.ctrl_rx_frames = 0;
        self.ctrl_tx_frames = 0;
        self.ctrl_requests = 0;
    }
    fn evio_volume_add(&mut self, id: u32, sectors: u64, read_only: bool) -> bool {
        self.volume_add(id, sectors, read_only)
    }
    fn evio_volume_remove(&mut self, id: u32) -> bool {
        self.volume_remove(id)
    }
    fn evio_port_add(&mut self, port: u32, mac: [u8; 6]) -> bool {
        self.port_add(port, mac)
    }
    fn evio_port_remove(&mut self, port: u32) -> bool {
        self.port_remove(port)
    }
    fn evio_port_ids(&self) -> Vec<u32> {
        self.port_ids()
    }
    fn evio_request_stats(&mut self) -> bool {
        self.request_stats()
    }
    fn evio_stats(&self) -> (u64, u64, u64, Option<(u64, u64, u64)>) {
        self.stats_snapshot()
    }
    fn needs_host_poll(&self) -> bool {
        true
    }
    fn poll<M: GuestMem>(&mut self, mem: &M) -> bool {
        self.pump_rx(mem)
    }
    fn snapshot_state(&self) -> Option<Vec<u8>> {
        let mut w = crate::snapshot::W::new();
        w.u32(self.queues.len() as u32);
        for q in &self.queues {
            w.bytes(&q.snapshot_bytes());
        }
        let mut keys: Vec<u32> = self.conns.keys().copied().collect();
        keys.sort_unstable();
        w.u32(keys.len() as u32);
        for k in keys {
            let c = &self.conns[&k];
            w.u32(c.channel);
            w.u32(c.peer_buf_alloc);
            w.u32(c.tx_cnt);
            w.u32(c.ack_cnt);
            w.u32(c.rx_cnt);
            w.u32(c.last_credit);
            w.bool(c.closed);
            w.bool(c.reset);
            w.bool(c.host_eof);
            w.u64(c.gen);
            let to_host: Vec<u8> = c.to_host.iter().copied().collect();
            let to_guest: Vec<u8> = c.to_guest.iter().copied().collect();
            w.bytes(&to_host);
            w.bytes(&to_guest);
        }
        w.u32(self.rx_pending.len() as u32);
        for (h, pl) in &self.rx_pending {
            w.bytes(&h.encode());
            w.bytes(pl);
        }
        w.u64(self.next_gen);
        let mut skeys: Vec<u32> = self.seq.keys().copied().collect();
        skeys.sort_unstable();
        w.u32(skeys.len() as u32);
        for k in skeys {
            w.u32(k);
            w.u32(self.seq[&k]);
        }
        // evio control-plane negotiation state (v2 extension).
        w.bool(self.ctrl_caps.is_some());
        w.u32(self.ctrl_caps.unwrap_or(0));
        w.u32(self.ctrl_host_caps);
        w.u8(self.ctrl_last_op.unwrap_or(0));
        Some(w.finished())
    }
    fn restore_state(&mut self, b: &[u8]) -> bool {
        let mut r = crate::snapshot::R::new(b);
        let Some(nq) = r.u32() else { return false; };
        let mut qs = Vec::with_capacity(nq as usize);
        for _ in 0..nq {
            let Some(qb) = r.bytes() else { return false; };
            let mut q = Ring::new();
            if !q.restore_bytes(qb) { return false; }
            qs.push(q);
        }
        if qs.len() != 2 { return false; }
        let Some(nc) = r.u32() else { return false; };
        let mut conns: HashMap<u32, Conn> = HashMap::new();
        for _ in 0..nc {
            let (Some(ch), Some(pba), Some(tx), Some(ack), Some(rx), Some(lc)) =
                (r.u32(), r.u32(), r.u32(), r.u32(), r.u32(), r.u32())
            else { return false; };
            let (Some(closed), Some(reset), Some(eof), Some(gen)) =
                (r.bool(), r.bool(), r.bool(), r.u64())
            else { return false; };
            let (Some(th), Some(tg)) = (r.bytes(), r.bytes()) else { return false; };
            conns.insert(ch, Conn {
                channel: ch,
                to_host: th.iter().copied().collect(),
                to_guest: tg.iter().copied().collect(),
                stream: None,
                peer_buf_alloc: pba,
                tx_cnt: tx,
                ack_cnt: ack,
                rx_cnt: rx,
                last_credit: lc,
                closed,
                reset,
                host_eof: eof,
                gen,
            });
        }
        let Some(np) = r.u32() else { return false; };
        let mut rxp = VecDeque::new();
        for _ in 0..np {
            let (Some(hb), Some(pl)) = (r.bytes(), r.bytes()) else { return false; };
            let Some(h) = EvioHdr::decode(hb) else { return false; };
            rxp.push_back((h, pl.to_vec()));
        }
        let Some(ng) = r.u64() else { return false; };
        let Some(ns) = r.u32() else { return false; };
        let mut seq = HashMap::new();
        for _ in 0..ns {
            let (Some(k), Some(v)) = (r.u32(), r.u32()) else { return false; };
            seq.insert(k, v);
        }
        // Optional v2 control-plane tail (older snapshots end here).
        if let (Some(has_caps), Some(caps), Some(host_caps), Some(last_op)) =
            (r.bool(), r.u32(), r.u32(), r.u8())
        {
            self.ctrl_caps = if has_caps { Some(caps) } else { None };
            self.ctrl_host_caps = host_caps;
            self.ctrl_last_op = if last_op == 0 { None } else { Some(last_op) };
        }
        self.queues = qs;
        self.rx_pending = rxp;
        self.next_gen = ng;
        self.seq = seq;
        for c in self.conns.values_mut() {
            if let Some(s) = c.stream.take() {
                match s {
                    HostSock::Tcp(t) => { let _ = t.shutdown(std::net::Shutdown::Both); }
                    #[cfg(unix)]
                    HostSock::Unix(u) => { let _ = u.shutdown(std::net::Shutdown::Both); }
                }
            }
        }
        for (ch, mut c) in conns {
            if !c.closed && !c.reset {
                if let Ok(stream) = self.connect() {
                    if let Ok(mut rd) = stream.try_clone() {
                        c.stream = Some(stream);
                        let inbox = self.inbound.clone();
                        let wake_slot = self.wake_slot.clone();
                        let gen = c.gen;
                        std::thread::spawn(move || {
                            let mut buf = [0u8; 64 * 1024];
                            loop {
                                match rd.read(&mut buf) {
                                    Ok(0) | Err(_) => break,
                                    Ok(n) => {
                                        inbox.lock().unwrap_or_else(|e| e.into_inner())
                                            .push_back((ch, gen, buf[..n].to_vec()));
                                        if let Some(w) = wake_slot.lock().unwrap_or_else(|e| e.into_inner()).as_ref() { w(); }
                                    }
                                }
                            }
                            inbox.lock().unwrap_or_else(|e| e.into_inner())
                                .push_back((ch, gen, Vec::new()));
                            if let Some(w) = wake_slot.lock().unwrap_or_else(|e| e.into_inner()).as_ref() { w(); }
                        });
                    } else {
                        c.stream = Some(stream);
                    }
                }
            }
            self.conns.insert(ch, c);
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pci::PciDeviceInfo;
    use crate::virtio_core::VirtioPci;
    use vm_memory::{Bytes, GuestAddress, GuestMemoryMmap};

    #[test]
    fn header_layout_is_32_bytes_little_endian() {
        let h = EvioHdr {
            magic: EVIO_MAGIC,
            version: EVIO_VERSION,
            op: OP_DATA,
            rsvd: 0,
            channel: 0x1122_3344,
            flags: 1,
            len: 0x99aa_bbcc,
            seq: 7,
            credit: 0x10000,
        };
        let b = h.encode();
        assert_eq!(b.len(), HDR_LEN);
        assert_eq!(EvioHdr::decode(&b), Some(h));
        // bad magic rejected
        let mut bad = b;
        bad[0] = 0;
        assert_eq!(EvioHdr::decode(&bad), None);
    }

    #[test]
    fn pump_rx_chunks_to_guest_rx_buffer() {
        // The guest shim posts 4096-byte RX buffers; DATA frames must be <= 4064 payload.
        let m = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x10_0000)]).unwrap();
        let mut d = VirtioEvioChannelCore::new(ForwardTarget::Tcp("127.0.0.1:1".parse().unwrap()));
        d.queues[0].set_num(16);
        d.queues[0].set_ready(true);
        d.queues[0].desc = 0x1000;
        d.queues[0].avail = 0x2000;
        d.queues[0].used = 0x3000;
        // post one 4096-byte rx buffer
        let mut desc = [0u8; 16];
        desc[0..8].copy_from_slice(&0x10000u64.to_le_bytes());
        desc[8..12].copy_from_slice(&4096u32.to_le_bytes());
        desc[12..14].copy_from_slice(&2u16.to_le_bytes());
        m.write_slice(&desc, GuestAddress(0x1000)).unwrap();
        m.write_slice(&1u16.to_le_bytes(), GuestAddress(0x2002)).unwrap();
        m.write_slice(&0u16.to_le_bytes(), GuestAddress(0x2004)).unwrap();
        // fake host->guest data of 10000 bytes on channel 1
        let mut c = Conn {
            channel: 1,
            to_host: VecDeque::new(),
            to_guest: (0..10000usize).map(|i| (i & 0xff) as u8).collect(),
            stream: None,
            peer_buf_alloc: 256 * 1024,
            tx_cnt: 0, ack_cnt: 0, rx_cnt: 0, last_credit: 0,
            closed: false, reset: false, host_eof: false, gen: 1,
        };
        c.peer_buf_alloc = 256 * 1024;
        d.conns.insert(1, c);
        // pump once delivers what the ring can drain (one 4096-byte buffer);
        // the DATA frame payload must be <= 4064 so the 32-byte header + payload fits.
        let _ = d.pump_rx(&m);
        let mut hdr = [0u8; 32];
        m.read_slice(&mut hdr, GuestAddress(0x10000)).unwrap();
        let h = EvioHdr::decode(&hdr).expect("frame header written");
        assert_eq!(h.op, OP_DATA);
        assert!(h.len as usize <= 4064, "payload {} exceeds guest RX buffer", h.len);
    }

    #[test]
    fn golden_identity_and_config() {
        let d = VirtioEvioChannelCore::new(ForwardTarget::Tcp("127.0.0.1:1".parse().unwrap()));
        assert_eq!(d.device_id(), 42);
        assert_eq!(d.features_word(0), 0);
        assert_eq!(d.features_word(1), 1);
        let mut cfg = Vec::new();
        d.config_bytes(&mut cfg);
        assert_eq!(cfg.len(), 32);
        assert_eq!(u32::from_le_bytes(cfg[0..4].try_into().unwrap()), 1);
        assert_eq!(u32::from_le_bytes(cfg[4..8].try_into().unwrap()), MAX_CHANNELS);
        let p = VirtioPci::new(d, 21);
        assert_eq!(p.device_id(), 0x106A, "0x1040 + 42");
    }

    #[test]
    fn snapshot_roundtrip_preserves_queues_and_conn_state() {
        let m = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x10_0000)]).unwrap();
        let mut d = VirtioEvioChannelCore::new(ForwardTarget::Tcp("127.0.0.1:1".parse().unwrap()));
        d.queues[1].set_num(16);
        d.queues[1].set_ready(true);
        d.queues[1].desc = 0x1000;
        d.queues[1].avail = 0x2000;
        d.queues[1].used = 0x3000;
        // Guest PING frame -> device queues PONG (rx_pending) and advances seq.
        let h = EvioHdr {
            magic: EVIO_MAGIC, version: EVIO_VERSION, op: OP_PING, rsvd: 0,
            channel: 3, flags: 0, len: 4, seq: 1, credit: BUF_ALLOC,
        };
        let mut frame = h.encode().to_vec();
        frame.extend_from_slice(b"ping");
        m.write_slice(&frame, GuestAddress(0x4000)).unwrap();
        let mut desc = [0u8; 16];
        desc[0..8].copy_from_slice(&0x4000u64.to_le_bytes());
        desc[8..12].copy_from_slice(&(frame.len() as u32).to_le_bytes());
        m.write_slice(&desc, GuestAddress(0x1000)).unwrap();
        m.write_slice(&1u16.to_le_bytes(), GuestAddress(0x2002)).unwrap();
        m.write_slice(&0u16.to_le_bytes(), GuestAddress(0x2004)).unwrap();
        assert!(d.notify(1, &m));
        assert_eq!(d.rx_pending.len(), 1);
        let blob = d.snapshot_state().unwrap();
        let mut d2 = VirtioEvioChannelCore::new(ForwardTarget::Tcp("127.0.0.1:1".parse().unwrap()));
        assert!(d2.restore_state(&blob));
        assert!(d2.queues[1].ready);
        assert_eq!(d2.queues[1].num, 16);
        assert_eq!(d2.rx_pending.len(), 1);
        assert_eq!(d2.rx_pending[0].0.op, OP_PONG);
        assert_eq!(d2.rx_pending[0].1, b"ping");
        assert_eq!(d2.seq.get(&3).copied(), Some(1));
        // Truncated blob rejected.
        assert!(!d2.restore_state(&blob[..8]));
    }

    #[test]
    fn ctrl_plane_stats_req_replies_with_counters() {
        use crate::evio_ctrl::{encode_frame, decode_frame, CtrlMsg, CH_CTRL};
        let mut d = VirtioEvioChannelCore::new(ForwardTarget::Tcp("127.0.0.1:1".parse().unwrap()));
        let (hb, hn) = encode_frame(CH_CTRL, &CtrlMsg::Hello { version: 1, caps: crate::evio_ctrl::cap::ALL });
        let h = EvioHdr { magic: EVIO_MAGIC, version: EVIO_VERSION, op: OP_DATA, rsvd: 0, channel: CH_CTRL, flags: 0, len: hn as u32, seq: 1, credit: BUF_ALLOC };
        d.handle_guest_frame(h, &hb[..hn]);
        let _ = d.rx_pending.pop_front();
        // Guest asks for stats; host replies STATS_REPLY with requests=1.
        let (sb, sn) = encode_frame(CH_CTRL, &CtrlMsg::StatsReq);
        let sh = EvioHdr { magic: EVIO_MAGIC, version: EVIO_VERSION, op: OP_DATA, rsvd: 0, channel: CH_CTRL, flags: 0, len: sn as u32, seq: 2, credit: BUF_ALLOC };
        d.handle_guest_frame(sh, &sb[..sn]);
        let (_rh, rp) = d.rx_pending.pop_front().expect("STATS_REPLY queued");
        assert_eq!(decode_frame(&rp).unwrap().1, CtrlMsg::StatsReply { rx_bytes: 0, tx_bytes: 0, requests: 1 });
        assert_eq!(d.ctrl_requests(), 1);
        assert!(d.ctrl_rx_frames() >= 2);
        assert!(d.ctrl_tx_frames() >= 2);
        // Guest STATS_REPLY is recorded.
        let (gb, gn) = encode_frame(CH_CTRL, &CtrlMsg::StatsReply { rx_bytes: 11, tx_bytes: 22, requests: 33 });
        let gh = EvioHdr { magic: EVIO_MAGIC, version: EVIO_VERSION, op: OP_DATA, rsvd: 0, channel: CH_CTRL, flags: 0, len: gn as u32, seq: 3, credit: BUF_ALLOC };
        d.handle_guest_frame(gh, &gb[..gn]);
        assert_eq!(d.last_stats_reply(), Some((11, 22, 33)));
    }

    #[test]
    fn host_request_stats_queues_stats_req_and_snapshots_counters() {
        use crate::evio_ctrl::{encode_frame, decode_frame, CtrlMsg, CH_CTRL};
        let mut d = VirtioEvioChannelCore::new(ForwardTarget::Tcp("127.0.0.1:1".parse().unwrap()));
        // Refused before the control plane is negotiated.
        assert!(!d.request_stats());
        assert_eq!(d.stats_snapshot(), (0, 0, 0, None));
        let (hb, hn) = encode_frame(CH_CTRL, &CtrlMsg::Hello { version: 1, caps: crate::evio_ctrl::cap::ALL });
        let h = EvioHdr { magic: EVIO_MAGIC, version: EVIO_VERSION, op: OP_DATA, rsvd: 0, channel: CH_CTRL, flags: 0, len: hn as u32, seq: 1, credit: BUF_ALLOC };
        d.handle_guest_frame(h, &hb[..hn]);
        d.rx_pending.pop_front(); // CAPS
        assert!(d.request_stats());
        let (_rh, rp) = d.rx_pending.pop_front().expect("STATS_REQ queued");
        assert_eq!(decode_frame(&rp).unwrap().1, CtrlMsg::StatsReq);
        let (gb, gn) = encode_frame(CH_CTRL, &CtrlMsg::StatsReply { rx_bytes: 5, tx_bytes: 6, requests: 7 });
        let gh = EvioHdr { magic: EVIO_MAGIC, version: EVIO_VERSION, op: OP_DATA, rsvd: 0, channel: CH_CTRL, flags: 0, len: gn as u32, seq: 2, credit: BUF_ALLOC };
        d.handle_guest_frame(gh, &gb[..gn]);
        let (rx, tx, reqs, reply) = d.stats_snapshot();
        assert!(rx >= 2 && tx >= 2 && reqs == 0);
        assert_eq!(reply, Some((5, 6, 7)));
    }

    #[test]
    fn ctrl_plane_volume_and_port_hotplug() {
        use crate::evio_ctrl::{encode_frame, decode_frame, CtrlMsg, CH_CTRL};
        let mut d = VirtioEvioChannelCore::new(ForwardTarget::Tcp("127.0.0.1:1".parse().unwrap()));
        // Not negotiated yet: add/remove refused.
        assert!(!d.volume_add(1, 4096, false));
        assert!(!d.port_add(1, [0x52, 0x54, 0, 0, 0, 1]));
        // HELLO -> CAPS
        let (hb, hn) = encode_frame(CH_CTRL, &CtrlMsg::Hello { version: 1, caps: crate::evio_ctrl::cap::ALL });
        let h = EvioHdr { magic: EVIO_MAGIC, version: EVIO_VERSION, op: OP_DATA, rsvd: 0, channel: CH_CTRL, flags: 0, len: hn as u32, seq: 1, credit: BUF_ALLOC };
        d.handle_guest_frame(h, &hb[..hn]);
        assert!(d.ctrl_negotiated());
        let _ = d.rx_pending.pop_front();
        assert!(d.volume_add(2, 8192, true));
        assert!(!d.volume_add(2, 8192, true), "duplicate id rejected");
        let (_h, pl) = d.rx_pending.pop_front().unwrap();
        assert_eq!(decode_frame(&pl).unwrap().1, CtrlMsg::VolumeAdd { volume: 2, sectors: 8192, read_only: true });
        assert_eq!(d.volumes().get(&2), Some(&(8192, true)));
        assert!(d.volume_remove(2));
        let (_h, pl) = d.rx_pending.pop_front().unwrap();
        assert_eq!(decode_frame(&pl).unwrap().1, CtrlMsg::VolumeRemove { volume: 2 });
        assert!(d.volume_remove(2) == false);
        assert!(d.port_add(4, [0x52, 0x54, 0, 0, 0, 9]));
        let (_h, pl) = d.rx_pending.pop_front().unwrap();
        assert_eq!(decode_frame(&pl).unwrap().1, CtrlMsg::PortAdd { port: 4, mac: [0x52, 0x54, 0, 0, 0, 9] });
        // Guest ACKs are consumed into last_*_ack.
        let (ab, an) = encode_frame(CH_CTRL, &CtrlMsg::VolumeAck { volume: 2, status: 0 });
        let ah = EvioHdr { magic: EVIO_MAGIC, version: EVIO_VERSION, op: OP_DATA, rsvd: 0, channel: CH_CTRL, flags: 0, len: an as u32, seq: 2, credit: BUF_ALLOC };
        d.handle_guest_frame(ah, &ab[..an]);
        assert_eq!(d.last_volume_ack(), Some((2, 0)));
        let (pb, pn) = encode_frame(CH_CTRL, &CtrlMsg::PortAck { port: 4, status: -22 });
        let ph = EvioHdr { magic: EVIO_MAGIC, version: EVIO_VERSION, op: OP_DATA, rsvd: 0, channel: CH_CTRL, flags: 0, len: pn as u32, seq: 3, credit: BUF_ALLOC };
        d.handle_guest_frame(ph, &pb[..pn]);
        assert_eq!(d.last_port_ack(), Some((4, -22)));
    }

    #[test]
    fn ctrl_plane_channel0_connect_and_unknown_op_error() {
        use crate::evio_ctrl::{encode_frame, decode_frame, CtrlHeader, CtrlMsg, CH_CTRL};
        let mut d = VirtioEvioChannelCore::new(ForwardTarget::Tcp("127.0.0.1:1".parse().unwrap()));
        // Guest CONNECT on channel 0: no host socket dial, CONNECT_ACK(0) queued.
        let ch = EvioHdr {
            magic: EVIO_MAGIC, version: EVIO_VERSION, op: OP_CONNECT, rsvd: 0,
            channel: CH_CTRL, flags: 0, len: 0, seq: 1, credit: BUF_ALLOC,
        };
        d.handle_guest_frame(ch, &[]);
        assert!(!d.conns.contains_key(&CH_CTRL));
        let (ah, ap) = d.rx_pending.pop_front().expect("CONNECT_ACK queued");
        assert_eq!(ah.channel, CH_CTRL);
        assert_eq!(ah.op, OP_CONNECT_ACK);
        assert_eq!(u32::from_le_bytes([ap[0], ap[1], ap[2], ap[3]]), 0);

        // Unknown opcode 0x7e -> host replies ERROR(-38) on channel 0.
        let mut frame = [0u8; crate::evio_ctrl::CTRL_HDR_LEN];
        frame.copy_from_slice(&CtrlHeader::new(0x7e, CH_CTRL).encode());
        let dh = EvioHdr {
            magic: EVIO_MAGIC, version: EVIO_VERSION, op: OP_DATA, rsvd: 0,
            channel: CH_CTRL, flags: 0, len: frame.len() as u32, seq: 2, credit: BUF_ALLOC,
        };
        d.handle_guest_frame(dh, &frame);
        assert_eq!(d.ctrl_last_op, Some(crate::evio_ctrl::op::ERROR));
        let (_eh, ep) = d.rx_pending.pop_front().expect("ERROR queued");
        let (_c, msg) = decode_frame(&ep).expect("ERROR decodes");
        assert_eq!(msg, CtrlMsg::Error { code: -38 });

        // Unsupported version with valid magic also gets ERROR(-38).
        let mut bad = [0u8; crate::evio_ctrl::CTRL_HDR_LEN];
        bad.copy_from_slice(&CtrlHeader::new(crate::evio_ctrl::op::CAPS, CH_CTRL).encode());
        bad[4] = 9;
        let bh = EvioHdr {
            magic: EVIO_MAGIC, version: EVIO_VERSION, op: OP_DATA, rsvd: 0,
            channel: CH_CTRL, flags: 0, len: bad.len() as u32, seq: 3, credit: BUF_ALLOC,
        };
        d.handle_guest_frame(bh, &bad);
        let (_eh, ep) = d.rx_pending.pop_front().expect("ERROR queued");
        assert_eq!(decode_frame(&ep).unwrap().1, CtrlMsg::Error { code: -38 });

        // A HELLO still gets CAPS after the error exchanges.
        let (hb, hn) = encode_frame(CH_CTRL, &CtrlMsg::Hello { version: 1, caps: crate::evio_ctrl::cap::ALL });
        let hh = EvioHdr {
            magic: EVIO_MAGIC, version: EVIO_VERSION, op: OP_DATA, rsvd: 0,
            channel: CH_CTRL, flags: 0, len: hn as u32, seq: 4, credit: BUF_ALLOC,
        };
        d.handle_guest_frame(hh, &hb[..hn]);
        assert!(d.ctrl_negotiated());
        let (_ch, msg) = decode_frame(&d.rx_pending.pop_front().unwrap().1).unwrap();
        assert!(matches!(msg, CtrlMsg::Caps { .. }));
    }

    #[test]
    fn ctrl_plane_hello_caps_display_set_roundtrip() {
        use crate::evio_ctrl::{encode_frame, decode_frame, CtrlMsg, CH_CTRL};
        let mut d = VirtioEvioChannelCore::new(ForwardTarget::Tcp("127.0.0.1:1".parse().unwrap()));
        assert!(!d.ctrl_negotiated());
        assert_eq!(d.ctrl_caps(), 0);

        // Guest sends HELLO on CH_CTRL (not an OP_CONNECT stream).
        let (hb, hn) = encode_frame(CH_CTRL, &CtrlMsg::Hello { version: 1, caps: crate::evio_ctrl::cap::ALL });
        let hello = &hb[..hn];
        let h = EvioHdr {
            magic: EVIO_MAGIC, version: EVIO_VERSION, op: OP_DATA, rsvd: 0,
            channel: CH_CTRL, flags: 0, len: hello.len() as u32, seq: 1, credit: BUF_ALLOC,
        };
        d.handle_guest_frame(h, hello);
        assert!(d.ctrl_negotiated());
        assert_eq!(d.ctrl_caps(), crate::evio_ctrl::cap::ALL);
        // Host queued CAPS as the first rx_pending frame.
        assert_eq!(d.rx_pending.len(), 1);
        let (rh, rp) = d.rx_pending.pop_front().unwrap();
        assert_eq!(rh.channel, CH_CTRL);
        let (_ch, msg) = decode_frame(&rp).expect("CAPS decodes");
        assert_eq!(msg, CtrlMsg::Caps { caps: crate::evio_ctrl::cap::ALL, instance: 1 });

        // Host sends DISPLAY_SET; guest would receive it.
        d.send_ctrl(&CtrlMsg::DisplaySet { width: 1920, height: 1080 });
        let (dh, dp) = d.rx_pending.pop_front().unwrap();
        assert_eq!(dh.channel, CH_CTRL);
        let (_ch, msg) = decode_frame(&dp).expect("DISPLAY_SET decodes");
        assert_eq!(msg, CtrlMsg::DisplaySet { width: 1920, height: 1080 });

        // Guest acknowledges; state survives snapshot/restore.
        let (ab, an) = encode_frame(CH_CTRL, &CtrlMsg::DisplayAck { status: 0, width: 1920, height: 1080 });
        let ack = &ab[..an];
        let ah = EvioHdr {
            magic: EVIO_MAGIC, version: EVIO_VERSION, op: OP_DATA, rsvd: 0,
            channel: CH_CTRL, flags: 0, len: ack.len() as u32, seq: 2, credit: BUF_ALLOC,
        };
        d.handle_guest_frame(ah, ack);
        assert_eq!(d.ctrl_last_op, Some(crate::evio_ctrl::op::DISPLAY_ACK));
        let blob = d.snapshot_state().unwrap();
        let mut d2 = VirtioEvioChannelCore::new(ForwardTarget::Tcp("127.0.0.1:1".parse().unwrap()));
        assert!(d2.restore_state(&blob));
        assert!(d2.ctrl_negotiated());
        assert_eq!(d2.ctrl_caps(), crate::evio_ctrl::cap::ALL);
        assert_eq!(d2.ctrl_last_op, Some(crate::evio_ctrl::op::DISPLAY_ACK));
    }
}
