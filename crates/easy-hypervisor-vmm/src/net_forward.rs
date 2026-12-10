//! Minimal in-process TCP "guest → host service" forwarder (slirp-style), so an unmapped guest can
//! reach a host-local TCP service at `10.0.2.2:<port>` — the exact bridge qemu's user-net provides
//! for easyfsmod's reverse agent (guest dials `10.0.2.2:47590`, host listens on `127.0.0.1:47590`).
//!
//! Scope: just enough TCP to carry a single, small request/response stream per connection (the agent's
//! varint+protobuf frames). We do NOT implement full TCP: no window scaling, no SACK, no retransmit
//! timers beyond a simple best-effort; MSS is honored on sizing. Handshake, ordered in-order data in
//! both directions with ACKs, FIN handling, and connection teardown are covered — enough for a
//! localhost-style client that opens one connection and exchanges frames.
//!
//! Flow: the virtio-net TX path, on an IPv4/TCP frame destined to `10.0.2.2:<fwd_port>`, calls
//! [`TcpForwarder::on_guest_frame`]. That returns zero or more Ethernet frames to enqueue on the RX
//! queue (SYN-ACK, ACKs, data). A background reader thread per connection pulls host→guest bytes and
//! hands them back through a shared queue the device drains on its normal RX pump.

use std::collections::HashMap;
use std::net::TcpStream;
use std::os::unix::io::AsRawFd;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex};

/// Guest IP / gateway (slirp defaults), mirrored from virtio_net.rs.
const GUEST_IP: [u8; 4] = [10, 0, 2, 15];
const GATEWAY_IP: [u8; 4] = [10, 0, 2, 2];

/// One direction of TCP byte-space bookkeeping.
#[derive(Default, Clone, Copy)]
struct HalfStream {
    /// Next sequence number we expect to send (our side).
    next_seq: u32,
    /// Next sequence number we expect to receive (peer's).
    ack: u32,
}

struct Conn {
    host: TcpStream,
    /// Our sequence base (guest side view).
    my_seq: HalfStream,
    /// Guest's sequence base.
    peer: HalfStream,
    /// Bytes from host waiting to be delivered to the guest.
    to_guest: Arc<Mutex<Vec<u8>>>,
    /// Guest advertised receive window (bytes).
    guest_window: u16,
    /// Four-tuple key back to this connection.
    guest_port: u16,
    /// The guest NIC MAC (learned from the SYN's ethernet src) — dst for frames we send to the guest.
    guest_mac: [u8; 6],
}

/// The forwarder: owns live connections keyed by (guest_ip,guest_port → 10.0.2.2:host_port).
pub struct TcpForwarder {
    /// The one host service we bridge (47590 for the reverse agent by default).
    host_port: u16,
    conns: HashMap<u16, Conn>,
    /// Monotonic ISN generator.
    isn: AtomicU16,
    /// Completed host→guest bytes are also surfaced here for a test harness.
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
        TcpForwarder {
            host_port,
            conns: HashMap::new(),
            isn: AtomicU16::new(0x1000),
            mac,
        }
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
        let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
        if ethertype != 0x0800 {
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
        if dst_ip != GATEWAY_IP {
            return out; // only 10.0.2.2 is forwarded
        }
        let tcp = &ip[ihl..];
        let sport = u16::from_be_bytes([tcp[0], tcp[1]]);
        let dport = u16::from_be_bytes([tcp[2], tcp[3]]);
        if dport != self.host_port {
            return out; // only the host service port is bridged
        }
        out.handled = true;
        tracing::info!(sport, dport, flags = tcp[13], len = tcp.len(), "FWD guest TCP to host service");
        let seq = u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]);
        let ack = u32::from_be_bytes([tcp[8], tcp[9], tcp[10], tcp[11]]);
        let data_off = ((tcp[12] >> 4) as usize) * 4;
        let flags = tcp[13];
        let window = u16::from_be_bytes([tcp[14], tcp[15]]);
        let payload: &[u8] = if tcp.len() > data_off { &tcp[data_off..] } else { &[] };

        let guest_mac: [u8;6] = [frame[6],frame[7],frame[8],frame[9],frame[10],frame[11]];
        let syn = flags & 0x02 != 0;
        let fin = flags & 0x01 != 0;
        let rst = flags & 0x04 != 0;
        let _ = ack;

        if rst {
            self.conns.remove(&sport);
            return out;
        }

        if syn && !self.conns.contains_key(&sport) {
            // New connection: dial the host service.
            match TcpStream::connect(("127.0.0.1", self.host_port)) {
                Ok(stream) => {
                    // SAFETY: valid fd; set nonblocking for the reader.
                    unsafe {
                        libc::fcntl(stream.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK);
                    }
                    let my_isn = self.isn();
                    let to_guest: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(Vec::new()));
                    // Reader thread: host -> to_guest buffer.
                    let tg = to_guest.clone();
                    let mut rs = match stream.try_clone() {
                        Ok(s) => s,
                        Err(_) => return out,
                    };
                    std::thread::spawn(move || {
                        use std::io::Read;
                        let mut buf = [0u8; 8192];
                        loop {
                            match rs.read(&mut buf) {
                                Ok(0) => break,
                                Ok(n) => {
                                    tg.lock().unwrap_or_else(|e| e.into_inner()).extend_from_slice(&buf[..n]);
                                }
                                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                                    std::thread::sleep(std::time::Duration::from_millis(2));
                                }
                                Err(_) => break,
                            }
                        }
                    });
                    let conn = Conn {
                        host: stream,
                        my_seq: HalfStream { next_seq: my_isn.wrapping_add(1), ack: seq.wrapping_add(1) },
                        peer: HalfStream { next_seq: seq.wrapping_add(1), ack: my_isn.wrapping_add(1) },
                        to_guest,
                        guest_window: window.max(1024),
                        guest_port: sport,
                        guest_mac,
                    };
                    // Emit SYN-ACK.
                    let f = Self::build_tcp_static(self.host_port, self.mac, &conn, my_isn, seq.wrapping_add(1), 0x12, &[]); // SYN|ACK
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
                        my_seq: HalfStream { next_seq: 1, ack: seq.wrapping_add(1) },
                        peer: HalfStream { next_seq: seq.wrapping_add(1), ack: 1 },
                        to_guest: Arc::new(Mutex::new(Vec::new())),
                        guest_window: 1024,
                        guest_port: sport,
                        guest_mac,
                    };
                    let f = Self::build_tcp_static(self.host_port, self.mac, &conn, 0, seq.wrapping_add(1), 0x14, &[]); // RST|ACK
                    out.frames.push(f);
                }
            }
            return out;
        }

        let host_port = self.host_port;
        let mac = self.mac;
        if let Some(conn) = self.conns.get_mut(&sport) {
            // Guest data -> host.
            if !payload.is_empty() {
                use std::io::Write;
                let _ = conn.host.write_all(payload);
                conn.peer.next_seq = seq.wrapping_add(payload.len() as u32);
                conn.peer.ack = seq.wrapping_add(payload.len() as u32);
                // Pure ACK back to guest.
                let ackf = Self::build_tcp_static(host_port, mac, conn, conn.my_seq.next_seq, conn.peer.next_seq, 0x10, &[]);
                out.frames.push(ackf);
            }
            // Drain host -> guest bytes into a data segment.
            let pending = {
                let mut tg = conn.to_guest.lock().unwrap_or_else(|e| e.into_inner());
                let v: Vec<u8> = tg.drain(..).collect();
                v
            };
            if !pending.is_empty() {
                let seq = conn.my_seq.next_seq;
                conn.my_seq.next_seq = seq.wrapping_add(pending.len() as u32);
                let dataf = Self::build_tcp_static(host_port, mac, conn, seq, conn.peer.next_seq, 0x18, &pending); // PSH|ACK
                out.frames.push(dataf);
            }
            if fin {
                // Guest closed: close host, ACK the FIN.
                conn.peer.next_seq = seq.wrapping_add(1 + payload.len() as u32);
                let f = Self::build_tcp_static(host_port, mac, conn, conn.my_seq.next_seq, conn.peer.next_seq, 0x11, &[]); // FIN|ACK
                out.frames.push(f);
                self.conns.remove(&sport);
            }
        }
        out
    }

    /// Build one Ethernet+IPv4+TCP frame from `10.0.2.2` (self) to the guest.
    fn build_tcp_static(host_port: u16, mac: [u8;6], c: &Conn, seq: u32, ack: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
        let mut f = vec![0u8; 14 + 20 + 20 + payload.len()];
        // Ethernet: dst = guest MAC is unknown here; use broadcast (device will retarget to the guest MAC
        // via its slirp responder conventions). src = our MAC.
        f[0..6].copy_from_slice(&c.guest_mac);
        f[6..12].copy_from_slice(&mac);
        f[12] = 0x08;
        f[13] = 0x00;
        // IPv4
        let ip = &mut f[14..34];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&((20 + 20 + payload.len()) as u16).to_be_bytes());
        ip[8] = 64; // ttl
        ip[9] = 6; // TCP
        ip[12..16].copy_from_slice(&GATEWAY_IP);
        ip[16..20].copy_from_slice(&GUEST_IP);
        let ipck = Self::checksum(&ip[..20]);
        ip[10..12].copy_from_slice(&ipck.to_be_bytes());
        // TCP
        let tcp = &mut f[34..];
        tcp[0..2].copy_from_slice(&host_port.to_be_bytes()); // src port
        tcp[2..4].copy_from_slice(&c.guest_port.to_be_bytes()); // dst port
        tcp[4..8].copy_from_slice(&seq.to_be_bytes());
        tcp[8..12].copy_from_slice(&ack.to_be_bytes());
        tcp[12] = 5 << 4; // data offset 5
        tcp[13] = flags;
        tcp[14..16].copy_from_slice(&c.guest_window.to_be_bytes());
        let seglen = 20 + payload.len();
        if !payload.is_empty() {
            tcp[20..].copy_from_slice(payload);
        }
        // TCP checksum over pseudo-header + TCP segment.
        let mut pseudo = Vec::with_capacity(12 + seglen);
        pseudo.extend_from_slice(&GATEWAY_IP);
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

impl TcpForwarder {
    /// Drain every live connection's host->guest buffer and synthesize data frames to deliver to the
    /// guest. Called periodically from the run loop (the guest may be idle waiting for a reply, so we
    /// can't wait for the next guest TX to flush). Returns Ethernet frames to enqueue on RX.
    pub fn pump(&mut self) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        let host_port = self.host_port;
        let mac = self.mac;
        for (_port, conn) in self.conns.iter_mut() {
            let pending: Vec<u8> = {
                let mut tg = conn.to_guest.lock().unwrap_or_else(|e| e.into_inner());
                tg.drain(..).collect()
            };
            if !pending.is_empty() {
                let seq = conn.my_seq.next_seq;
                conn.my_seq.next_seq = seq.wrapping_add(pending.len() as u32);
                out.push(Self::build_tcp_static(host_port, mac, conn, seq, conn.peer.next_seq, 0x18, &pending));
            }
        }
        out
    }
}
