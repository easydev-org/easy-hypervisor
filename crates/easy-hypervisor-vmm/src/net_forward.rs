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
use std::net::TcpStream;
use std::os::unix::io::AsRawFd;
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

struct Conn {
    host: TcpStream,
    /// The guest NIC MAC (learned from the SYN's ethernet src) — dst for frames we send to the guest.
    guest_mac: [u8; 6],
    guest_port: u16,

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
    /// The one host service we bridge (47590 for the reverse agent by default).
    host_port: u16,
    conns: HashMap<u16, Conn>,
    /// Monotonic ISN generator.
    isn: AtomicU16,
    /// Our (gateway) MAC used as the Ethernet src on frames we send to the guest.
    mac: [u8; 6],
}

/// What the device should do with a forwarded frame: enqueue these Ethernet frames on RX.
pub struct ForwardResult {
    pub frames: Vec<Vec<u8>>,
    /// True if a connection's payload was consumed (so the device shouldn't loop it back).
    pub handled: bool,
}

impl TcpForwarder {
    pub fn new(host_port: u16, mac: [u8; 6]) -> Self {
        TcpForwarder { host_port, conns: HashMap::new(), isn: AtomicU16::new(0x1000), mac }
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
        if dport != self.host_port {
            return out; // only the host service port is bridged
        }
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
        tracing::info!(sport, dport, flags, len = tcp.len(), payload = payload.len(), "FWD guest TCP to host service");

        if rst {
            self.conns.remove(&sport);
            return out;
        }

        // New connection: dial the host service and emit SYN-ACK.
        if syn && !self.conns.contains_key(&sport) {
            let peer_mss = Self::syn_mss(tcp, data_off);
            match TcpStream::connect(("127.0.0.1", self.host_port)) {
                Ok(stream) => {
                    unsafe {
                        libc::fcntl(stream.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK);
                    }
                    let my_isn = self.isn();
                    let to_guest: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(Vec::new()));
                    let eof = Arc::new(AtomicBool::new(false));
                    let mut rs = match stream.try_clone() {
                        Ok(s) => s,
                        Err(_) => return out,
                    };
                    let tg = to_guest.clone();
                    let eof_w = eof.clone();
                    std::thread::spawn(move || {
                        use std::io::Read;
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
                                    crate::notify_wake();
                                }
                                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                                    std::thread::sleep(Duration::from_millis(2));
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
                    let f = Self::build_tcp_static(self.host_port, self.mac, &conn, my_isn, seq.wrapping_add(1), 0x12, &[], &opts);
                    out.frames.push(f);
                    self.conns.insert(sport, conn);
                }
                Err(_) => {
                    // Emit RST so the client fails fast instead of hanging.
                    let conn = Conn {
                        host: match TcpStream::connect(("127.0.0.1", 1)) {
                            Ok(s) => s,
                            Err(_) => return out,
                        },
                        guest_mac,
                        guest_port: sport,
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
                    let f = Self::build_tcp_static(self.host_port, self.mac, &conn, 0, seq.wrapping_add(1), 0x14, &[], &[]);
                    out.frames.push(f);
                }
            }
            return out;
        }

        let host_port = self.host_port;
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
                    tracing::info!(sport, ack, advance = adv, inflight_after = conn.snd_nxt.wrapping_sub(conn.snd_una), "FWD guest ACKed our data");
                } else if has_ack {
                    tracing::info!(sport, ack, una = conn.snd_una, nxt = conn.snd_nxt, "FWD guest ACK (no advance)");
                }
            }

            // Guest data → host, with duplicate suppression. Only in-order, first-seen bytes are
            // written; a retransmitted segment is re-ACKed but NOT re-written (writing it twice
            // corrupts the host-side byte stream — this is what broke illumos's protocol).
            if !payload.is_empty() {
                let adv = seq.wrapping_sub(conn.rcv_nxt);
                if adv == 0 {
                    use std::io::Write;
                    let _ = conn.host.write_all(payload);
                    conn.rcv_nxt = conn.rcv_nxt.wrapping_add(payload.len() as u32);
                }
                // ACK the next byte we expect (for a duplicate this is a dup-ACK, prompting retx).
                let ackf = Self::build_tcp_static(host_port, mac, conn, conn.snd_nxt, conn.rcv_nxt, 0x10, &[], &[]);
                out.frames.push(ackf);
            }

            if fin {
                conn.rcv_nxt = conn.rcv_nxt.wrapping_add(1);
                let f = Self::build_tcp_static(host_port, mac, conn, conn.snd_nxt, conn.rcv_nxt, 0x11, &[], &[]);
                out.frames.push(f);
                if conn.outbuf.is_empty() {
                    self.conns.remove(&sport);
                }
            }
        }
        let _ = host_port;
        out
    }

    /// Move freshly-read host bytes into each connection's send buffer and transmit anything not yet
    /// sent; retransmit unacknowledged data that has stalled. Called every run-loop iteration so a
    /// reply reaches an idle guest even when it isn't transmitting.
    pub fn pump(&mut self) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        let mac = self.mac;
        let host_port = self.host_port;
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
                let frame = Self::build_tcp_static(host_port, mac, conn, seq, conn.rcv_nxt, 0x18, &conn.outbuf[idx..idx + n], &[]);
                tracing::info!(guest_port = conn.guest_port, seq, ack = conn.rcv_nxt, n, "FWD send data to guest");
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
                    let frame = Self::build_tcp_static(host_port, mac, conn, seq, conn.rcv_nxt, 0x18, &conn.outbuf[off..off + n], &[]);
                    out.push(frame);
                    off += n;
                }
                conn.last_progress = now; // rate-limit the next retransmit
            }

            // Host closed and everything is delivered → FIN and tear down.
            if conn.eof.load(Ordering::Relaxed) && conn.outbuf.is_empty() {
                let f = Self::build_tcp_static(host_port, mac, conn, conn.snd_nxt, conn.rcv_nxt, 0x11, &[], &[]);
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
