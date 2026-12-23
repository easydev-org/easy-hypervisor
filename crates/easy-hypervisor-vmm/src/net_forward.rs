//! Minimal in-process TCP "guest → host service" forwarder (slirp-style), so an unmapped guest can
//! reach a host-local TCP service at `10.0.2.2:<port>` — the exact bridge qemu's user-net provides
//! for easyfsmod's reverse agent (guest dials `10.0.2.2:47590`, host listens on `127.0.0.1:47590`).
//!
//! Scope: just enough TCP to carry a small, long-lived request/response stream (the agent's
//! varint+protobuf frames) reliably. We implement: handshake, in-order delivery with ACKs in both
//! directions, **duplicate/retransmit suppression on the guest side** (a retransmitted guest segment
//! is re-ACKed but NOT written to the host twice), **retransmission of unacknowledged host→guest
//! data**, MSS-sized segmentation, and FIN/teardown. We do NOT implement window scaling / SACK /
//! congestion control — acceptable for a localhost-style client.
//!
//! Flow: the virtio-net TX path, on an IPv4/TCP frame destined to `10.0.2.2:<fwd_port>`, calls
//! [`TcpForwarder::on_guest_frame`]. That returns Ethernet frames to enqueue on the RX queue
//! (SYN-ACK, ACKs, data, RST). A background reader thread per connection pulls host→guest bytes into
//! a shared buffer; [`TcpForwarder::pump`] (called every run-loop iteration) drains it into the send
//! buffer and emits data frames, retransmitting anything the guest has not acknowledged.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
#[cfg(unix)]
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Guest IP / gateway (slirp defaults), mirrored from virtio_net.rs.
const GUEST_IP: [u8; 4] = [10, 0, 2, 15];
const GATEWAY_IP: [u8; 4] = [10, 0, 2, 2];
/// The easyvm bridge address the published Windows/macOS disks' `easyvm-agent -connect
/// 172.30.0.1:47590` dials. A guest on the slirp subnet routes an off-subnet 172.30.0.1 through
/// the gateway MAC, so accepting this destination too lets those disks reach the host service.
const BRIDGE_IP: [u8; 4] = [172, 30, 0, 1];

/// Default host port the guest reaches at `10.0.2.2` (the easyvm reverse-agent bridge). Lives here
/// rather than in `agent_reverse` so the NICs can enable the forwarder in a build that has no agent
/// protocol (`agent-protocol` off).
pub const DEFAULT_REVERSE_PORT: u16 = 47590;

/// Default MSS we advertise / use when the guest offers none.
const DEFAULT_MSS: usize = 1460;
/// Retransmit unacknowledged host→guest bytes after this long.
const RETX: Duration = Duration::from_millis(250);

/// Where the host-side end of a guest->host TCP connection is dialled. The guest still dials
/// `10.0.2.2:47590`; only the host destination changes, which lets each VM point at its own
/// control-daemon ingress (unix socket or dedicated TCP port) instead of the single shared
/// `127.0.0.1:47590`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ForwardTarget {
    Tcp(SocketAddr),
    Unix(PathBuf),
}

impl Default for ForwardTarget {
    fn default() -> Self {
        ForwardTarget::Tcp(SocketAddr::from(([127, 0, 0, 1], DEFAULT_REVERSE_PORT)))
    }
}

impl ForwardTarget {
    /// Parse `tcp:127.0.0.1:47590` or `unix:/run/ehyp/agent.sock`.
    pub fn parse(spec: &str) -> Result<ForwardTarget, String> {
        let spec = spec.trim();
        if let Some(path) = spec.strip_prefix("unix:") {
            if path.is_empty() {
                return Err("agent forward target `unix:` needs a path".into());
            }
            return Ok(ForwardTarget::Unix(PathBuf::from(path)));
        }
        let addr = spec
            .strip_prefix("tcp:")
            .ok_or_else(|| format!("agent forward target {spec:?}: expected `tcp:<ip:port>` or `unix:<path>`"))?;
        addr.parse::<SocketAddr>()
            .map(ForwardTarget::Tcp)
            .map_err(|e| format!("agent forward target {spec:?}: {e}"))
    }

    /// Parse a `[agent] forward` config string; the default target returns `None` so callers keep
    /// the legacy `TcpForwarder::new(47590, mac)` path unchanged.
    pub fn from_config_spec(spec: &str) -> Result<Option<ForwardTarget>, String> {
        let t = ForwardTarget::parse(spec)?;
        if t == ForwardTarget::default() {
            Ok(None)
        } else {
            Ok(Some(t))
        }
    }

    pub fn label(&self) -> String {
        match self {
            ForwardTarget::Tcp(a) => format!("tcp:{a}"),
            ForwardTarget::Unix(p) => format!("unix:{}", p.display()),
        }
    }
}

/// The host end of a forwarded connection: either a real TCP socket or a unix-domain socket
/// (control-daemon per-VM ingress). Both are non-blocking and cloneable for the reader thread.
enum HostStream {
    Tcp(TcpStream),
    #[cfg(unix)]
    Unix(UnixStream),
}

impl HostStream {
    fn connect(target: &ForwardTarget) -> std::io::Result<HostStream> {
        match target {
            ForwardTarget::Tcp(addr) => TcpStream::connect(addr).map(HostStream::Tcp),
            #[cfg(unix)]
            ForwardTarget::Unix(path) => UnixStream::connect(path).map(HostStream::Unix),
            #[cfg(not(unix))]
            ForwardTarget::Unix(path) => Err(std::io::Error::new(std::io::ErrorKind::Unsupported, format!("unix socket target {} is not supported on Windows; use tcp:<ip:port>", path.display()))),
        }
    }

    fn try_clone(&self) -> std::io::Result<HostStream> {
        match self {
            HostStream::Tcp(s) => s.try_clone().map(HostStream::Tcp),
            #[cfg(unix)]
            HostStream::Unix(s) => s.try_clone().map(HostStream::Unix),
        }
    }

    fn set_nonblocking(&self) -> std::io::Result<()> {
        match self {
            HostStream::Tcp(s) => s.set_nonblocking(true),
            #[cfg(unix)]
            HostStream::Unix(s) => s.set_nonblocking(true),
        }
    }
    /// Put the stream into blocking mode (the dedicated reader thread blocks in read()).
    fn set_blocking(&self) -> std::io::Result<()> {
        match self {
            HostStream::Tcp(s) => s.set_nonblocking(false),
            #[cfg(unix)]
            HostStream::Unix(s) => s.set_nonblocking(false),
        }
    }

}

impl Read for HostStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            HostStream::Tcp(s) => s.read(buf),
            #[cfg(unix)]
            HostStream::Unix(s) => s.read(buf),
        }
    }
}

impl Write for HostStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            HostStream::Tcp(s) => s.write(buf),
            #[cfg(unix)]
            HostStream::Unix(s) => s.write(buf),
        }
    }
    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            HostStream::Tcp(s) => s.flush(),
            #[cfg(unix)]
            HostStream::Unix(s) => s.flush(),
        }
    }
}

struct Conn {
    host: HostStream,
    /// The guest NIC MAC (learned from the SYN's ethernet src) — dst for frames we send to the guest.
    guest_mac: [u8; 6],
    guest_port: u16,
    /// Guest-visible service port (our TCP source port in frames to the guest).
    src_port: u16,

    // --- Our send side (gateway:host_port -> guest) ---
    /// Sequence number of `outbuf[0]` (oldest unacknowledged byte).
    snd_una: u32,
    /// Sequence number one past the last byte we have transmitted.
    snd_nxt: u32,
    /// Bytes we still owe the guest: `outbuf[0]` is at seq `snd_una`. Bytes `[0, in_flight)` have
    /// been transmitted (may need retransmit); the rest are queued but not yet sent.
    outbuf: Vec<u8>,
    /// When `snd_una` last advanced (or the connection was opened): retransmit timer base.
    last_progress: Instant,

    // --- Guest send side (guest -> gateway:host_port) ---
    /// Next guest sequence number we expect to receive.
    rcv_nxt: u32,
    /// The destination IP the guest addressed this connection to (10.0.2.2 or 172.30.0.1). Our
    /// TCP replies MUST carry this as their source IP or the guest's stack has no matching socket.
    gw_ip: [u8; 4],

    /// Guest advertised receive window (bytes), clamped to a sane value.
    guest_window: u16,
    /// Max segment size the guest will accept (from its SYN MSS option).
    peer_mss: usize,

    /// Bytes read from the host waiting to be moved into `outbuf`.
    to_guest: Arc<Mutex<Vec<u8>>>,
    /// Set by the reader thread when the host side closes (EOF).
    eof: Arc<AtomicBool>,
}

/// The forwarder: owns live connections keyed by guest source port.
pub struct TcpForwarder {
    /// The guest-visible destination port we match on (47590 for the reverse agent).
    host_port: u16,
    /// Where the host-side end is dialled (TCP address or unix socket).
    target: ForwardTarget,
    /// Static additional port forwards: guest-visible port -> host target.
    forwards: HashMap<u16, ForwardTarget>,
    conns: HashMap<u16, Conn>,
    /// Monotonic ISN generator.
    isn: AtomicU16,
    /// Our (gateway) MAC used as the Ethernet src on frames we send to the guest.
    mac: [u8; 6],
    /// Per-VM wake callback (called by host reader threads when data arrives for the guest).
    wake: Option<std::sync::Arc<dyn Fn() + Send + Sync>>,
}

/// What the device should do with a forwarded frame: enqueue these Ethernet frames on RX.
pub struct ForwardResult {
    pub frames: Vec<Vec<u8>>,
    /// True if a connection's payload was consumed (so the device shouldn't loop it back).
    pub handled: bool,
}

fn self_with_target(listen_port: u16, target: ForwardTarget, mac: [u8; 6]) -> TcpForwarder {
    TcpForwarder { host_port: listen_port, target, forwards: HashMap::new(), conns: HashMap::new(), isn: AtomicU16::new(0x1000), mac, wake: None }
}

impl TcpForwarder {
    /// Forward guest `10.0.2.2:<host_port>` to host `127.0.0.1:<host_port>` (legacy/shared mode).
    pub fn new(host_port: u16, mac: [u8; 6]) -> Self {
        self_with_target(
            host_port,
            ForwardTarget::Tcp(SocketAddr::from(([127, 0, 0, 1], host_port))),
            mac,
        )
    }

    /// Forward guest `10.0.2.2:<listen_port>` to an explicit host target (e.g. a per-VM control
    /// daemon unix socket), leaving the guest-side address unchanged.
    /// Drop all bridged connections (snapshot restore: guest TCP state was restored to an earlier
    /// point, so stale host sockets must be discarded). Returns RST frames addressed to the guest so
    /// each restored guest socket is closed immediately (the guest's agent then reconnects on its own).
    pub fn reset_connections(&mut self) -> Vec<Vec<u8>> {
        let mac = self.mac;
        let mut out = Vec::new();
        for conn in self.conns.values() {
            out.push(Self::rst_frame(mac, conn));
        }
        self.conns.clear();
        out
    }

    fn rst_frame(mac: [u8; 6], conn: &Conn) -> Vec<u8> {
        Self::build_tcp_static(conn.src_port, mac, conn, conn.snd_nxt, conn.rcv_nxt, 0x14, &[], &[])
    }

    /// Snapshot the active guest-side connections (ports + sequence state) so a restore into a NEW
    /// process (whose `conns` map starts empty) can still tell the restored guest which sockets are
    /// dead and must be re-established.
    pub fn snapshot_conns(&self) -> Vec<(u16, [u8; 6], [u8; 4], u16, u32, u32)> {
        self.conns
            .values()
            .map(|c| (c.guest_port, c.guest_mac, c.gw_ip, c.src_port, c.snd_nxt, c.rcv_nxt))
            .collect()
    }

    /// After a restore, send RST to the guest for every connection that was alive at snapshot time
    /// (the host-side sockets are gone; the guest must close and re-dial).
    pub fn rst_for_saved(&mut self, saved: &[(u16, [u8; 6], [u8; 4], u16, u32, u32)]) -> Vec<Vec<u8>> {
        let mac = self.mac;
        saved
            .iter()
            .map(|&(guest_port, guest_mac, gw_ip, src_port, snd_nxt, rcv_nxt)| {
                Self::rst_frame_raw(mac, guest_mac, gw_ip, src_port, guest_port, snd_nxt, rcv_nxt)
            })
            .collect()
    }

    fn rst_frame_raw(mac: [u8; 6], guest_mac: [u8; 6], gw_ip: [u8; 4], src_port: u16, guest_port: u16, seq: u32, ack: u32) -> Vec<u8> {
        let mut f = vec![0u8; 14 + 20 + 20];
        f[0..6].copy_from_slice(&guest_mac);
        f[6..12].copy_from_slice(&mac);
        f[12] = 0x08;
        f[13] = 0x00;
        let ip = &mut f[14..34];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&40u16.to_be_bytes());
        ip[8] = 64;
        ip[9] = 6;
        ip[12..16].copy_from_slice(&gw_ip);
        ip[16..20].copy_from_slice(&GUEST_IP);
        let ipck = Self::checksum(&ip[..20]);
        ip[10..12].copy_from_slice(&ipck.to_be_bytes());
        let tcp = &mut f[34..54];
        tcp[0..2].copy_from_slice(&src_port.to_be_bytes());
        tcp[2..4].copy_from_slice(&guest_port.to_be_bytes());
        tcp[4..8].copy_from_slice(&seq.to_be_bytes());
        tcp[8..12].copy_from_slice(&ack.to_be_bytes());
        tcp[12] = 5 << 4;
        tcp[13] = 0x14;
        tcp[14..16].copy_from_slice(&0u16.to_be_bytes());
        let mut pseudo = Vec::with_capacity(32);
        pseudo.extend_from_slice(&gw_ip);
        pseudo.extend_from_slice(&GUEST_IP);
        pseudo.push(0);
        pseudo.push(6);
        pseudo.extend_from_slice(&20u16.to_be_bytes());
        pseudo.extend_from_slice(&f[34..54]);
        let ck = Self::checksum(&pseudo);
        f[34 + 16..34 + 18].copy_from_slice(&ck.to_be_bytes());
        f
    }

    pub fn new_to(listen_port: u16, target: ForwardTarget, mac: [u8; 6]) -> Self {
        self_with_target(listen_port, target, mac)
    }

    /// Install the per-VM wake callback (called by connection reader threads on host data).
    pub fn set_wake(&mut self, wake: std::sync::Arc<dyn Fn() + Send + Sync>) {
        self.wake = Some(wake);
    }

    /// Register an additional static TCP forward: guest `10.0.2.2:<guest_port>` (or the destination
    /// IP the guest used) -> `host`. Independent of the primary `host_port`/`target`.
    pub fn add_forward(&mut self, guest_port: u16, host: SocketAddr) {
        self.forwards.insert(guest_port, ForwardTarget::Tcp(host));
    }

    /// Register an additional static TCP forward to an explicit [`ForwardTarget`] (TCP or unix
    /// socket), e.g. the host HTTP share's port in a slirp-only guest.
    pub fn add_forward_target(&mut self, guest_port: u16, target: ForwardTarget) {
        self.forwards.insert(guest_port, target);
    }

    fn isn(&self) -> u32 {
        0x1000_0000u32.wrapping_add(self.isn.fetch_add(0x4000, Ordering::Relaxed) as u32)
    }

    fn checksum(data: &[u8]) -> u16 {
        let mut sum: u32 = 0;
        let mut i = 0;
        while i + 1 < data.len() {
            sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
            i += 2;
        }
        if i < data.len() {
            sum += (data[i] as u32) << 8;
        }
        while sum >> 16 != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }

    /// Handle one guest Ethernet frame. Returns frames to inject + whether it consumed the frame.
    pub fn on_guest_frame(&mut self, frame: &[u8]) -> ForwardResult {
        let mut out = ForwardResult { frames: Vec::new(), handled: false };
        if frame.len() < 14 {
            return out;
        }
        if u16::from_be_bytes([frame[12], frame[13]]) != 0x0800 {
            return out;
        }
        let ip = &frame[14..];
        if ip.len() < 20 || ip[9] != 6 {
            return out; // not TCP
        }
        let ihl = ((ip[0] & 0x0f) as usize) * 4;
        if ip.len() < ihl + 20 {
            return out;
        }
        let dst_ip = [ip[16], ip[17], ip[18], ip[19]];
        if dst_ip != GATEWAY_IP && dst_ip != BRIDGE_IP {
            return out; // only 10.0.2.2 (slirp gateway) and 172.30.0.1 (easyvm bridge)
        }
        let tcp = &ip[ihl..];
        let sport = u16::from_be_bytes([tcp[0], tcp[1]]);
        let dport = u16::from_be_bytes([tcp[2], tcp[3]]);
        let target = if dport == self.host_port {
            self.target.clone()
        } else if let Some(t) = self.forwards.get(&dport) {
            t.clone()
        } else {
            return out; // only the host service port and configured forwards are bridged
        };
        out.handled = true;

        let seq = u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]);
        let ack = u32::from_be_bytes([tcp[8], tcp[9], tcp[10], tcp[11]]);
        let data_off = ((tcp[12] >> 4) as usize) * 4;
        let flags = tcp[13];
        let window = u16::from_be_bytes([tcp[14], tcp[15]]);
        let payload: &[u8] = if tcp.len() > data_off { &tcp[data_off..] } else { &[] };

        let guest_mac: [u8; 6] = [frame[6], frame[7], frame[8], frame[9], frame[10], frame[11]];
        let syn = flags & 0x02 != 0;
        let fin = flags & 0x01 != 0;
        let rst = flags & 0x04 != 0;
        let has_ack = flags & 0x10 != 0;
        tracing::debug!(sport, dport, flags, len = tcp.len(), payload = payload.len(), "FWD guest TCP to host service");

        if rst {
            self.conns.remove(&sport);
            return out;
        }

        // Unknown connection (not SYN): after a snapshot restore the guest's TCP state can reference a
        // connection the new process never had. Reply with RST (RFC 793) so the guest closes its stale
        // socket and reconnects (e.g. the guest agent) instead of retransmitting forever.
        if !syn && !self.conns.contains_key(&sport) {
            let ack = seq.wrapping_add(payload.len() as u32);
            let mut f = vec![0u8; 14 + 20 + 20];
            f[0..6].copy_from_slice(&guest_mac);
            f[6..12].copy_from_slice(&self.mac);
            f[12] = 0x08;
            f[13] = 0x00;
            let ip = &mut f[14..34];
            ip[0] = 0x45;
            ip[2..4].copy_from_slice(&40u16.to_be_bytes());
            ip[8] = 64;
            ip[9] = 6;
            ip[12..16].copy_from_slice(&dst_ip);
            ip[16..20].copy_from_slice(&GUEST_IP);
            let ipck = Self::checksum(&ip[..20]);
            ip[10..12].copy_from_slice(&ipck.to_be_bytes());
            let tcp = &mut f[34..54];
            tcp[0..2].copy_from_slice(&dport.to_be_bytes());
            tcp[2..4].copy_from_slice(&sport.to_be_bytes());
            tcp[4..8].copy_from_slice(&0u32.to_be_bytes());
            tcp[8..12].copy_from_slice(&ack.to_be_bytes());
            tcp[12] = 5 << 4;
            tcp[13] = 0x14; // RST|ACK
            tcp[14..16].copy_from_slice(&0u16.to_be_bytes());
            let mut pseudo = Vec::with_capacity(12 + 20);
            pseudo.extend_from_slice(&dst_ip);
            pseudo.extend_from_slice(&GUEST_IP);
            pseudo.push(0);
            pseudo.push(6);
            pseudo.extend_from_slice(&20u16.to_be_bytes());
            pseudo.extend_from_slice(&f[34..54]);
            let csum = Self::checksum(&pseudo);
            f[34 + 16..34 + 18].copy_from_slice(&csum.to_be_bytes());
            out.frames.push(f);
            return out;
        }

        // New connection: dial the host service and emit SYN-ACK.
        if syn && !self.conns.contains_key(&sport) {
            let peer_mss = Self::syn_mss(tcp, data_off);
            let wake = self.wake.clone();
            match HostStream::connect(&target) {
                Ok(stream) => {
                    let _ = stream.set_nonblocking();
                    let my_isn = self.isn();
                    let to_guest: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(Vec::new()));
                    let eof = Arc::new(AtomicBool::new(false));
                    let mut rs = match stream.try_clone() {
                        Ok(s) => s,
                        Err(_) => return out,
                    };
                    let tg = to_guest.clone();
                    let eof_w = eof.clone();
                    // Blocking read in the reader thread (no WouldBlock + 2ms sleep polling): the
                    // thread sleeps in the kernel until the host replies and then wakes the vCPU.
                    let _ = rs.set_blocking();
                    std::thread::spawn(move || {
                        let mut buf = [0u8; 8192];
                        loop {
                            match rs.read(&mut buf) {
                                Ok(0) => break,
                                Ok(n) => {
                                    tg.lock().unwrap_or_else(|e| e.into_inner()).extend_from_slice(&buf[..n]);
                                    // Wake a HLT-parked vCPU so the run loop pumps this host reply onto
                                    // the guest RX queue. Without it the bytes sit in `to_guest` until the
                                    // guest itself transmits again (measured: the reverse-agent reply
                                    // stalled ~27 s and the host 15 s read timeout killed the session).
                                    if let Some(w) = &wake { w(); }
                                }
                                Err(_) => break,
                            }
                        }
                        eof_w.store(true, Ordering::Relaxed);
                    });
                    let conn = Conn {
                        host: stream,
                        guest_mac,
                        guest_port: sport,
                        src_port: dport,
                        snd_una: my_isn.wrapping_add(1),
                        snd_nxt: my_isn.wrapping_add(1),
                        outbuf: Vec::new(),
                        last_progress: Instant::now(),
                        rcv_nxt: seq.wrapping_add(1),
                        gw_ip: dst_ip,
                        guest_window: window.max(1024),
                        peer_mss: peer_mss.max(256),
                        to_guest,
                        eof,
                    };
                    // SYN-ACK with an MSS option (real stacks, incl. illumos, expect it).
                    let mss = Self::effective_mss(&conn);
                    let opts = [2u8, 4, (mss >> 8) as u8, (mss & 0xff) as u8];
                    let f = Self::build_tcp_static(dport, self.mac, &conn, my_isn, seq.wrapping_add(1), 0x12, &[], &opts);
                    out.frames.push(f);
                    self.conns.insert(sport, conn);
                }
                Err(_) => {
                    // Emit RST so the client fails fast instead of hanging.
                    let conn = Conn {
                        host: match HostStream::connect(&ForwardTarget::Tcp(SocketAddr::from(([127, 0, 0, 1], 1)))) {
                            Ok(s) => s,
                            Err(_) => return out,
                        },
                        guest_mac,
                        guest_port: sport,
                        src_port: dport,
                        snd_una: 1,
                        snd_nxt: 1,
                        outbuf: Vec::new(),
                        last_progress: Instant::now(),
                        rcv_nxt: seq.wrapping_add(1),
                        gw_ip: dst_ip,
                        guest_window: 1024,
                        peer_mss: DEFAULT_MSS,
                        to_guest: Arc::new(Mutex::new(Vec::new())),
                        eof: Arc::new(AtomicBool::new(true)),
                    };
                    let f = Self::build_tcp_static(dport, self.mac, &conn, 0, seq.wrapping_add(1), 0x14, &[], &[]);
                    out.frames.push(f);
                }
            }
            return out;
        }

        let mac = self.mac;
        if let Some(conn) = self.conns.get_mut(&sport) {
            // ACK of our (host→guest) data: advance snd_una and drop acknowledged bytes.
            if has_ack {
                let adv = ack.wrapping_sub(conn.snd_una);
                let in_flight = conn.snd_nxt.wrapping_sub(conn.snd_una);
                if (adv as i32) > 0 && adv <= in_flight {
                    conn.outbuf.drain(..adv as usize);
                    conn.snd_una = ack;
                    conn.last_progress = Instant::now();
                    tracing::debug!(sport, ack, advance = adv, inflight_after = conn.snd_nxt.wrapping_sub(conn.snd_una), "FWD guest ACKed our data");
                } else if has_ack {
                    tracing::debug!(sport, ack, una = conn.snd_una, nxt = conn.snd_nxt, "FWD guest ACK (no advance)");
                }
            }

            // Guest data → host, with duplicate suppression. Only in-order, first-seen bytes are
            // written; a retransmitted segment is re-ACKed but NOT re-written (writing it twice
            // corrupts the host-side byte stream — this is what broke illumos's protocol).
            if !payload.is_empty() {
                let adv = seq.wrapping_sub(conn.rcv_nxt);
                if adv == 0 {
                    let _ = conn.host.write_all(payload);
                    conn.rcv_nxt = conn.rcv_nxt.wrapping_add(payload.len() as u32);
                }
                // ACK the next byte we expect (for a duplicate this is a dup-ACK, prompting retx).
                let ackf = Self::build_tcp_static(conn.src_port, mac, conn, conn.snd_nxt, conn.rcv_nxt, 0x10, &[], &[]);
                out.frames.push(ackf);
            }

            if fin {
                conn.rcv_nxt = conn.rcv_nxt.wrapping_add(1);
                let f = Self::build_tcp_static(conn.src_port, mac, conn, conn.snd_nxt, conn.rcv_nxt, 0x11, &[], &[]);
                out.frames.push(f);
                if conn.outbuf.is_empty() {
                    self.conns.remove(&sport);
                }
            }
        }
        out
    }

    /// Move freshly-read host bytes into each connection's send buffer and transmit anything not yet
    /// sent; retransmit unacknowledged data that has stalled. Called every run-loop iteration so a
    /// reply reaches an idle guest even when it isn't transmitting.
    /// True when there is no live connection and nothing queued (fast-path for per-exit pumping).
    pub fn idle(&self) -> bool {
        self.conns.is_empty()
    }

    pub fn pump(&mut self) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        // Fast path: no forwarded TCP connections -> nothing can be pending. Avoids an Instant::now()
        // and the conn map scan on every vCPU exit of a guest with no forwarded connection.
        if self.conns.is_empty() {
            return out;
        }
        let mac = self.mac;
        let now = Instant::now();
        let mut done: Vec<u16> = Vec::new();
        for (port, conn) in self.conns.iter_mut() {
            // Fold newly-read host bytes into the send buffer.
            {
                let mut tg = conn.to_guest.lock().unwrap_or_else(|e| e.into_inner());
                if !tg.is_empty() {
                    let v: Vec<u8> = tg.drain(..).collect();
                    conn.outbuf.extend_from_slice(&v);
                }
            }

            let in_flight = conn.snd_nxt.wrapping_sub(conn.snd_una) as usize;
            let mut idx = in_flight.min(conn.outbuf.len());

            // Send queued-but-unsent bytes, one MSS segment each.
            let mss = Self::effective_mss(conn);
            while idx < conn.outbuf.len() {
                let n = mss.min(conn.outbuf.len() - idx);
                let seq = conn.snd_una.wrapping_add(idx as u32);
                let frame = Self::build_tcp_static(conn.src_port, mac, conn, seq, conn.rcv_nxt, 0x18, &conn.outbuf[idx..idx + n], &[]);
                tracing::debug!(guest_port = conn.guest_port, seq, ack = conn.rcv_nxt, n, "FWD send data to guest");
                out.push(frame);
                idx += n;
                conn.snd_nxt = conn.snd_una.wrapping_add(idx as u32);
            }
            let sent_new = idx > in_flight;

            // Retransmit the in-flight window if the guest hasn't acknowledged it in a while.
            if !sent_new && in_flight > 0 && now.duration_since(conn.last_progress) >= RETX {
                let mut off = 0;
                while off < in_flight {
                    let n = mss.min(in_flight - off);
                    let seq = conn.snd_una.wrapping_add(off as u32);
                    let frame = Self::build_tcp_static(conn.src_port, mac, conn, seq, conn.rcv_nxt, 0x18, &conn.outbuf[off..off + n], &[]);
                    out.push(frame);
                    off += n;
                }
                conn.last_progress = now; // rate-limit the next retransmit
            }

            // Host closed and everything is delivered → FIN and tear down.
            if conn.eof.load(Ordering::Relaxed) && conn.outbuf.is_empty() {
                let f = Self::build_tcp_static(conn.src_port, mac, conn, conn.snd_nxt, conn.rcv_nxt, 0x11, &[], &[]);
                out.push(f);
                done.push(*port);
            }
        }
        for p in done {
            self.conns.remove(&p);
        }
        out
    }

    fn effective_mss(c: &Conn) -> usize {
        // Never exceed the guest's advertised window, our peer MSS, or a conservative default.
        let win = c.guest_window as usize;
        let m = c.peer_mss.min(win.max(256)).min(DEFAULT_MSS);
        m.max(256)
    }

    /// Parse the MSS option from a SYN's TCP options; fall back to the default.
    fn syn_mss(tcp: &[u8], data_off: usize) -> usize {
        let end = data_off.min(tcp.len());
        let mut i = 20;
        while i + 1 < end {
            let kind = tcp[i];
            if kind == 0 {
                break; // end of options
            }
            if kind == 1 {
                i += 1; // NOP
                continue;
            }
            if i + 2 > end {
                break;
            }
            let len = tcp[i + 1] as usize;
            if len < 2 || i + len > end {
                break;
            }
            if kind == 2 && len == 4 {
                return u16::from_be_bytes([tcp[i + 2], tcp[i + 3]]) as usize;
            }
            i += len;
        }
        DEFAULT_MSS
    }

    /// Build one Ethernet+IPv4+TCP frame from the gateway (10.0.2.2) to the guest. `opts` must be a
    /// multiple of 4 bytes (raw TCP option bytes, without padding).
    fn build_tcp_static(host_port: u16, mac: [u8; 6], c: &Conn, seq: u32, ack: u32, flags: u8, payload: &[u8], opts: &[u8]) -> Vec<u8> {
        let data_off_words = 5 + opts.len() / 4;
        let header_len = data_off_words * 4;
        let mut f = vec![0u8; 14 + 20 + header_len + payload.len()];
        // Ethernet: dst = guest NIC MAC, src = gateway MAC.
        f[0..6].copy_from_slice(&c.guest_mac);
        f[6..12].copy_from_slice(&mac);
        f[12] = 0x08;
        f[13] = 0x00;
        // IPv4
        let ip = &mut f[14..34];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&((20 + header_len + payload.len()) as u16).to_be_bytes());
        ip[8] = 64; // ttl
        ip[9] = 6; // TCP
        ip[12..16].copy_from_slice(&c.gw_ip);
        ip[16..20].copy_from_slice(&GUEST_IP);
        let ipck = Self::checksum(&ip[..20]);
        ip[10..12].copy_from_slice(&ipck.to_be_bytes());
        // TCP
        let tcp = &mut f[34..];
        tcp[0..2].copy_from_slice(&host_port.to_be_bytes()); // src = host service port
        tcp[2..4].copy_from_slice(&c.guest_port.to_be_bytes()); // dst port
        tcp[4..8].copy_from_slice(&seq.to_be_bytes());
        tcp[8..12].copy_from_slice(&ack.to_be_bytes());
        tcp[12] = (data_off_words as u8) << 4; // data offset
        tcp[13] = flags;
        tcp[14..16].copy_from_slice(&c.guest_window.to_be_bytes());
        if !opts.is_empty() {
            tcp[20..20 + opts.len()].copy_from_slice(opts);
        }
        if !payload.is_empty() {
            tcp[header_len..header_len + payload.len()].copy_from_slice(payload);
        }
        let seglen = header_len + payload.len();
        // TCP checksum over pseudo-header + TCP segment.
        let mut pseudo = Vec::with_capacity(12 + seglen);
        pseudo.extend_from_slice(&c.gw_ip);
        pseudo.extend_from_slice(&GUEST_IP);
        pseudo.push(0);
        pseudo.push(6);
        pseudo.extend_from_slice(&(seglen as u16).to_be_bytes());
        pseudo.extend_from_slice(&f[34..34 + seglen]);
        let ck = Self::checksum(&pseudo);
        f[34 + 16..34 + 18].copy_from_slice(&ck.to_be_bytes());
        f
    }

}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn reset_connections_emits_rst_to_guest() {
        // Build a forwarder, manually insert a connection state, then reset: one RST frame addressed
        // from the gateway port to the guest port with flags RST|ACK.
        let mut f = TcpForwarder::new(47590, [0x52, 0x55, 0x0a, 0x00, 0x02, 0x02]);
        let dummy = TcpForwarder::new(1, [0; 6]);
        let _ = dummy;
        // Insert via a synthetic Conn (host stream is a socketpair end).
        let (a, _b) = {
                UnixStream::pair().unwrap()
        };
        a.set_nonblocking(true).unwrap();
        let target = ForwardTarget::parse("tcp:127.0.0.1:47590").unwrap();
        // Start a listener so a SYN creates a real Conn.
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let t = std::thread::spawn(move || { let _ = l.accept(); });
        let mut f2 = TcpForwarder::new_to(47590, ForwardTarget::Tcp(addr), [0x52, 0x55, 0x0a, 0x00, 0x02, 0x02]);
        let _ = &mut f; let _ = target;
        // Build a SYN frame from guest 10.0.2.15:40000 -> 10.0.2.2:47590.
        let syn = build_guest_syn([0x52, 0x54, 0x00, 0x12, 0x34, 0x56], 40000, 47590, 1000);
        let r = f2.on_guest_frame(&syn);
        assert!(r.handled);
        assert!(!r.frames.is_empty(), "SYN-ACK");
        let saved = f2.snapshot_conns();
        assert_eq!(saved.len(), 1, "one saved connection");
        // A fresh forwarder (new process) restores the saved connection list and emits RST for it.
        let mut f3 = TcpForwarder::new_to(47590, ForwardTarget::Tcp(addr), [0x52, 0x55, 0x0a, 0x00, 0x02, 0x02]);
        let rst = f3.rst_for_saved(&saved);
        assert_eq!(rst.len(), 1, "RST for restored connection");
        assert_eq!(rst[0][14 + 20 + 13] & 0x04, 0x04, "RST flag");
        assert_eq!(u16::from_be_bytes([rst[0][34], rst[0][35]]), 47590, "src = host port");
        assert_eq!(u16::from_be_bytes([rst[0][36], rst[0][37]]), 40000, "dst = guest port");
        let rst2 = f2.reset_connections();
        assert_eq!(rst2.len(), 1, "reset_connections emits one RST");
        let _ = t.join();
    }

    fn build_guest_syn(guest_mac: [u8; 6], sport: u16, dport: u16, seq: u32) -> Vec<u8> {
        let mut f = vec![0u8; 14 + 20 + 20];
        f[0..6].copy_from_slice(&[0x52, 0x55, 0x0a, 0x00, 0x02, 0x02]);
        f[6..12].copy_from_slice(&guest_mac);
        f[12] = 0x08; f[13] = 0x00;
        let ip = &mut f[14..34];
        ip[0] = 0x45; ip[2..4].copy_from_slice(&40u16.to_be_bytes()); ip[8] = 64; ip[9] = 6;
        ip[12..16].copy_from_slice(&GUEST_IP);
        ip[16..20].copy_from_slice(&[10, 0, 2, 2]);
        let ipck = TcpForwarder::checksum(&ip[..20]);
        ip[10..12].copy_from_slice(&ipck.to_be_bytes());
        let tcp = &mut f[34..54];
        tcp[0..2].copy_from_slice(&sport.to_be_bytes());
        tcp[2..4].copy_from_slice(&dport.to_be_bytes());
        tcp[4..8].copy_from_slice(&seq.to_be_bytes());
        tcp[12] = 5 << 4; tcp[13] = 0x02;
        tcp[14..16].copy_from_slice(&65535u16.to_be_bytes());
        let mut pseudo = Vec::new();
        pseudo.extend_from_slice(&GUEST_IP);
        pseudo.extend_from_slice(&[10, 0, 2, 2]);
        pseudo.push(0); pseudo.push(6); pseudo.extend_from_slice(&20u16.to_be_bytes());
        pseudo.extend_from_slice(&f[34..54]);
        let ck = TcpForwarder::checksum(&pseudo);
        f[34 + 16..34 + 18].copy_from_slice(&ck.to_be_bytes());
        f
    }

    #[test]
    fn forward_target_parse() {
        assert!(ForwardTarget::parse("127.0.0.1:47590").is_err(), "tcp: prefix required");
        assert_eq!(
            ForwardTarget::parse("tcp:127.0.0.1:47590").unwrap(),
            ForwardTarget::Tcp(SocketAddr::from(([127, 0, 0, 1], 47590)))
        );
        assert_eq!(
            ForwardTarget::parse("tcp:127.0.0.1:47600").unwrap(),
            ForwardTarget::Tcp(SocketAddr::from(([127, 0, 0, 1], 47600)))
        );
        assert_eq!(
            ForwardTarget::parse("unix:/run/ehyp/agent/vm1.sock").unwrap(),
            ForwardTarget::Unix(PathBuf::from("/run/ehyp/agent/vm1.sock"))
        );
        assert!(ForwardTarget::parse("unix:").is_err());
        assert!(ForwardTarget::parse("bogus").is_err());
        assert_eq!(
            ForwardTarget::from_config_spec("tcp:127.0.0.1:47590").unwrap(),
            None,
            "the default target keeps the legacy TcpForwarder::new path"
        );
        assert_eq!(
            ForwardTarget::from_config_spec("unix:/tmp/a.sock").unwrap(),
            Some(ForwardTarget::Unix(PathBuf::from("/tmp/a.sock")))
        );
    }

    #[test]
    fn multiple_forward_ports_dispatch_by_dport() {
        // Two listeners stand in for the reverse agent (47590) and the host HTTP share (8080).
        let dir = std::env::temp_dir().join(format!("ehyp-fwd-multi-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let p1 = dir.join("agent.sock");
        let p2 = dir.join("share.sock");
        let _l1 = std::os::unix::net::UnixListener::bind(&p1).unwrap();
        let l2 = std::os::unix::net::UnixListener::bind(&p2).unwrap();
        let mut fwd = TcpForwarder::new_to(
            DEFAULT_REVERSE_PORT,
            ForwardTarget::Unix(p1.clone()),
            [0x52, 0x55, 0x0a, 0x00, 0x02, 0x02],
        );
        fwd.add_forward_target(8080, ForwardTarget::Unix(p2.clone()));
        let syn = |dport: u16| {
            let mut frame = vec![0u8; 14 + 20 + 20];
            frame[0..6].copy_from_slice(&[0x52, 0x54, 0x00, 0x12, 0x34, 0x56]);
            frame[6..12].copy_from_slice(&[0x52, 0x54, 0x00, 0x12, 0x34, 0x56]);
            frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
            let ip = &mut frame[14..34];
            ip[0] = 0x45;
            ip[9] = 6;
            ip[12..16].copy_from_slice(&[10, 0, 2, 15]);
            ip[16..20].copy_from_slice(&[172, 30, 0, 1]);
            let tcp = &mut frame[34..54];
            tcp[0..2].copy_from_slice(&40001u16.to_be_bytes());
            tcp[2..4].copy_from_slice(&dport.to_be_bytes());
            tcp[12] = 0x50;
            tcp[13] = 0x02;
            frame
        };
        // Port 8080 is handled and dials the second listener, not the first.
        let r = fwd.on_guest_frame(&syn(8080));
        assert!(r.handled);
        assert_eq!(r.frames.len(), 1);
        let (mut conn, _) = l2.accept().unwrap();
        conn.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let mut buf = [0u8; 1];
        let _ = conn.read(&mut buf).ok();
        // An unconfigured port is not consumed.
        assert!(!fwd.on_guest_frame(&syn(9999)).handled);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unix_target_dials_the_socket() {
        // A unix listener standing in for a per-VM control-daemon ingress.
        let path = std::env::temp_dir().join(format!("ehyp-fwd-test-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let l = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let mut fwd = TcpForwarder::new_to(
            DEFAULT_REVERSE_PORT,
            ForwardTarget::Unix(path.clone()),
            [0x52, 0x55, 0x0a, 0x00, 0x02, 0x02],
        );
        // Build a minimal guest SYN (Ethernet + IPv4 + TCP) to 10.0.2.2:47590.
        let mut frame = vec![0u8; 14 + 20 + 20];
        frame[0..6].copy_from_slice(&[0x52, 0x54, 0x00, 0x12, 0x34, 0x56]);
        frame[6..12].copy_from_slice(&[0x52, 0x54, 0x00, 0x12, 0x34, 0x56]);
        frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        let ip = &mut frame[14..34];
        ip[0] = 0x45;
        ip[9] = 6;
        ip[12..16].copy_from_slice(&[10, 0, 2, 15]);
        ip[16..20].copy_from_slice(&[10, 0, 2, 2]);
        let tcp = &mut frame[34..54];
        tcp[0..2].copy_from_slice(&40000u16.to_be_bytes());
        tcp[2..4].copy_from_slice(&47590u16.to_be_bytes());
        tcp[12] = 0x50;
        tcp[13] = 0x02; // SYN
        let r = fwd.on_guest_frame(&frame);
        assert!(r.handled);
        assert_eq!(r.frames.len(), 1, "SYN-ACK returned when the unix target accepts");
        assert_eq!(r.frames[0][12..14], [0x08, 0x00]);
        let tcp13 = r.frames[0][34 + 13];
        assert_eq!(tcp13 & 0x12, 0x12, "SYN+ACK flags");
        // The listener actually got a connection.
        let (mut conn, _) = l.accept().unwrap();
        conn.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let mut buf = [0u8; 1];
        let _ = conn.read(&mut buf).ok();
        let _ = std::fs::remove_file(&path);
    }
}
