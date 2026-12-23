//! Slirp-style NAT for the in-process virtio-net: UDP (incl. DNS) and ICMP echo outbound, plus
//! arbitrary port forwarding rules (`[network] forward = ["tcp:8080:127.0.0.1:80", "udp:5353:..."])`.
//!
//! The TCP path lives in `net_forward.rs` (the reverse-agent forwarder + configured TCP forwards);
//! this module handles the datagram side:
//!   * UDP: a guest datagram to `10.0.2.2:<dport>` or any external address is sent from a host UDP
//!     socket (one per guest source port, with a timeout); replies are wrapped back to the guest.
//!   * DNS: UDP/53 to `10.0.2.3` is rewritten to the host resolver (from `/etc/resolv.conf`, or the
//!     `dns` override) and forwarded through the same UDP NAT.
//!   * ICMP echo: pings to the gateway `10.0.2.2` are answered locally; pings to other addresses
//!     are sent through an unprivileged ICMP datagram socket when available (Linux
//!     `SOCK_DGRAM/IPPROTO_ICMP`), otherwise answered only for the gateway.
//!   * Forwarded ports: `tcp:<guest_port>:<host>:<port>` is registered in the TCP forwarder,
//!     `udp:<guest_port>:<host>:<port>` is a static UDP mapping served by this module.

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::net_forward::ForwardResult;

const GUEST_IP: [u8; 4] = [10, 0, 2, 15];
const GATEWAY_IP: [u8; 4] = [10, 0, 2, 2];
const DNS_IP: [u8; 4] = [10, 0, 2, 3];
const BRIDGE_IP: [u8; 4] = [172, 30, 0, 1];

/// How long an idle UDP mapping is kept before the host socket is closed.
const UDP_TIMEOUT: Duration = Duration::from_secs(60);

/// One configured port forward.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PortForward {
    /// `tcp:<guest_port>:<host>:<port>` — handled by `TcpForwarder`.
    Tcp { guest_port: u16, host: SocketAddr },
    /// `udp:<guest_port>:<host>:<port>` — handled by [`Slirp`].
    Udp { guest_port: u16, host: SocketAddr },
}

impl PortForward {
    /// Parse `tcp:8080:127.0.0.1:80` or `udp:5353:127.0.0.1:53`.
    pub fn parse(spec: &str) -> Result<PortForward, String> {
        let spec = spec.trim();
        let (proto, rest) = spec
            .split_once(':')
            .ok_or_else(|| format!("forward {spec:?}: expected `tcp:<guest_port>:<host>:<port>` or `udp:...`"))?;
        let mut it = rest.splitn(2, ':');
        let guest_port: u16 = it
            .next()
            .ok_or_else(|| format!("forward {spec:?}: missing guest port"))?
            .parse()
            .map_err(|e| format!("forward {spec:?}: bad guest port: {e}"))?;
        let host_str = it
            .next()
            .ok_or_else(|| format!("forward {spec:?}: missing host address"))?;
        let host: SocketAddr = host_str
            .parse()
            .map_err(|e| format!("forward {spec:?}: bad host address {host_str:?}: {e}"))?;
        if guest_port == 0 {
            return Err(format!("forward {spec:?}: guest port 0 is not valid"));
        }
        match proto {
            "tcp" => Ok(PortForward::Tcp { guest_port, host }),
            "udp" => Ok(PortForward::Udp { guest_port, host }),
            other => Err(format!("forward {spec:?}: unknown protocol {other:?} (expected tcp or udp)")),
        }
    }
}

/// One live UDP mapping (guest source port -> host socket).
struct UdpConn {
    sock: UdpSocket,
    /// Datagrams received by the per-connection reader thread (so an idle guest is woken by the
    /// eventfd path via `notify_wake` instead of waiting for its next vCPU exit).
    inbox: Arc<Mutex<Vec<Vec<u8>>>>,
    guest_mac: [u8; 6],
    guest_port: u16,
    /// Guest-visible destination IP (10.0.2.2, 10.0.2.3, or an external address); our replies use it
    /// as the source IP so the guest's socket matches.
    dst_ip: [u8; 4],
    /// Guest-visible destination port (the port the guest sent to).
    dst_port: u16,
    /// Host destination the datagram is actually sent to (DNS rewritten to the host resolver).
    host_dst: SocketAddr,
    last_used: Instant,
}

/// The slirp datagram NAT: UDP + ICMP.
pub struct Slirp {
    mac: [u8; 6],
    /// Per-VM wake callback cell (writes this VM's wake eventfd / signals its reactor), installed by
    /// the device that owns this slirp. Host reader threads read it on each arrival.
    wake_slot: Arc<Mutex<Option<Arc<dyn Fn() + Send + Sync>>>>,
    udp: HashMap<u16, UdpConn>,
    /// Static `udp:<guest_port>:<host>` forwards.
    udp_forwards: HashMap<u16, SocketAddr>,
    /// Host DNS resolver for queries sent to 10.0.2.3:53 (parsed from /etc/resolv.conf or configured).
    dns_server: Option<SocketAddr>,
    /// Unprivileged ICMP datagram socket, if the host allows it.
    icmp: Option<UdpSocket>,
    /// Whether ICMP echo to non-gateway addresses is enabled (only when a socket opened).
    icmp_enabled: bool,
    /// In-flight ICMP echo requests we forwarded: id/seq -> (guest_mac, dst_ip, sent_at).
    icmp_pending: HashMap<u16, ([u8; 6], [u8; 4], Instant)>,
    /// ICMP echo replies received by the reader thread: (payload, source addr).
    icmp_inbox: Arc<Mutex<Vec<(Vec<u8>, Option<SocketAddr>)>>>,
}


/// Wait until `fd` is readable (or a short timeout elapses). Used by the nonblocking reader
/// threads instead of a fixed sleep-poll loop: the thread sleeps in poll(2) and wakes on data.
#[cfg(unix)]
fn wait_readable(fd: std::os::unix::io::RawFd, timeout_ms: i32) -> bool {
    let mut pfd = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
    // SAFETY: pfd is a valid pollfd for the duration of the call.
    let rc = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
    rc > 0 && (pfd.revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0
}

impl Slirp {
    pub fn new(mac: [u8; 6]) -> Self {
        let dns_server = default_dns_server();
        let wake_slot: Arc<Mutex<Option<Arc<dyn Fn() + Send + Sync>>>> = Arc::new(Mutex::new(None));
        // SAFETY: socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP) returns a new fd or -1; on success we
        // take ownership and wrap it in a UdpSocket (the unprivileged ping socket).
        #[cfg(unix)]
        let icmp = unsafe {
            let fd = libc::socket(libc::AF_INET, libc::SOCK_DGRAM, libc::IPPROTO_ICMP);
            if fd >= 0 {
                use std::os::unix::io::FromRawFd;
                let s = UdpSocket::from_raw_fd(fd);
                let _ = s.set_nonblocking(true);
                Some(s)
            } else {
                None
            }
        };
        // Windows: unprivileged ICMP datagram sockets are not exposed the same way; non-gateway
        // pings are answered only for the gateway (same behavior as a host without ping sockets).
        #[cfg(not(unix))]
        let icmp: Option<UdpSocket> = None;
        let icmp_enabled = icmp.is_some();
        let icmp_inbox: Arc<Mutex<Vec<(Vec<u8>, Option<SocketAddr>)>>> = Arc::new(Mutex::new(Vec::new()));
        #[cfg(unix)]
        #[cfg(unix)]
        if let Some(rs) = icmp.as_ref().and_then(|s| s.try_clone().ok()) {
            let ib = icmp_inbox.clone();
            // The wake callback is installed after construction; the reader thread reads it from the
            // shared slot on each packet.
            let wake_slot2 = wake_slot.clone();
            std::thread::Builder::new()
                .name("slirp-icmp-rx".into())
                .spawn(move || {
                    let mut buf = [0u8; 2048];
                    use std::os::unix::io::AsRawFd;
                    loop {
                        if !wait_readable(rs.as_raw_fd(), 200) { continue; }
                        match rs.recv_from(&mut buf) {
                            Ok((n, from)) => {
                                ib.lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .push((buf[..n].to_vec(), Some(from)));
                                if let Some(w) = wake_slot2.lock().unwrap_or_else(|e| e.into_inner()).as_ref() { w(); }
                            }
                            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                            Err(_) => break,
                        }
                    }
                })
                .ok();
        }
        Slirp {
            mac,
            udp: HashMap::new(),
            udp_forwards: HashMap::new(),
            dns_server,
            icmp,
            icmp_enabled,
            icmp_pending: HashMap::new(),
            icmp_inbox,
            wake_slot,
        }
    }

    /// Configure static UDP port forwards (`udp:<guest_port>:<host>`).
    pub fn set_udp_forwards(&mut self, fwds: &[PortForward]) {
        self.udp_forwards.clear();
        for f in fwds {
            if let PortForward::Udp { guest_port, host } = f {
                self.udp_forwards.insert(*guest_port, *host);
            }
        }
    }

    /// Host DNS resolver currently used for guest queries to 10.0.2.3:53.
    pub fn dns_server(&self) -> Option<SocketAddr> {
        self.dns_server
    }

    pub fn set_dns_server(&mut self, addr: Option<SocketAddr>) {
        if addr.is_some() {
            self.dns_server = addr;
        }
    }

    /// True if the host allows unprivileged ICMP echo (for non-gateway pings).
    pub fn icmp_enabled(&self) -> bool {
        self.icmp_enabled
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
    /// Install the per-VM wake callback (called by reader threads when host packets arrive).
    pub fn set_wake(&mut self, wake: std::sync::Arc<dyn Fn() + Send + Sync>) {
        *self.wake_slot.lock().unwrap_or_else(|e| e.into_inner()) = Some(wake);
    }

    pub fn on_guest_frame(&mut self, frame: &[u8]) -> ForwardResult {
        let mut out = ForwardResult { frames: Vec::new(), handled: false };
        if frame.len() < 14 {
            return out;
        }
        let et = u16::from_be_bytes([frame[12], frame[13]]);
        if et != 0x0800 {
            return out;
        }
        let ip = &frame[14..];
        if ip.len() < 20 {
            return out;
        }
        let ihl = ((ip[0] & 0x0f) as usize) * 4;
        if ihl < 20 || ip.len() < ihl {
            return out;
        }
        let proto = ip[9];
        let src_ip = [ip[12], ip[13], ip[14], ip[15]];
        let dst_ip = [ip[16], ip[17], ip[18], ip[19]];
        let guest_mac: [u8; 6] = [frame[6], frame[7], frame[8], frame[9], frame[10], frame[11]];
        match proto {
            17 => {
                if ip.len() < ihl + 8 {
                    return out;
                }
                let udp = &ip[ihl..];
                let sport = u16::from_be_bytes([udp[0], udp[1]]);
                let dport = u16::from_be_bytes([udp[2], udp[3]]);
                let ulen = u16::from_be_bytes([udp[4], udp[5]]) as usize;
                let payload = if ulen >= 8 && ulen <= udp.len() {
                    &udp[8..ulen]
                } else {
                    &udp[8..]
                };
                // DHCP is answered by virtio_net::ipv4_reply before this module is consulted.
                if dport == 67 && (src_ip == [0, 0, 0, 0] || sport == 68) {
                    return out;
                }
                let host_dst: SocketAddr = if dport == 53 && dst_ip == DNS_IP {
                    match self.dns_server {
                        Some(d) => d,
                        None => SocketAddr::from(([10, 0, 2, 3], 53)),
                    }
                } else if let Some(host) = self.udp_forwards.get(&dport) {
                    *host
                } else if dst_ip == GATEWAY_IP || dst_ip == DNS_IP || dst_ip == BRIDGE_IP {
                    SocketAddr::from(([127, 0, 0, 1], dport))
                } else {
                    SocketAddr::from((dst_ip, dport))
                };
                if self.udp.contains_key(&sport) {
                    if let Some(c) = self.udp.get_mut(&sport) {
                        c.last_used = Instant::now();
                        c.guest_mac = guest_mac;
                        c.dst_ip = dst_ip;
                        c.dst_port = dport;
                        c.host_dst = host_dst;
                        let _ = c.sock.send_to(payload, host_dst);
                    }
                } else {
                    // Bind an ephemeral host UDP socket and send the first datagram.
                    let bind: SocketAddr = if host_dst.is_ipv4() {
                        SocketAddr::from(([0, 0, 0, 0], 0))
                    } else {
                        SocketAddr::from(([0, 0, 0, 0], 0))
                    };
                    let Ok(sock) = UdpSocket::bind(bind) else { return out };
                    let _ = sock.set_nonblocking(true);
                    let _ = sock.send_to(payload, host_dst);
                    let inbox: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
                    if let Ok(rs) = sock.try_clone() {
                        let ib = inbox.clone();
                        let wake_slot2 = self.wake_slot.clone();
                        std::thread::Builder::new()
                            .name("slirp-udp-rx".into())
                            .spawn(move || {
                                let mut buf = [0u8; 65535];
                                loop {
                                    // Readiness wait: poll() on Unix, short backoff on Windows
                                    // (nonblocking recv_from otherwise).
                                    #[cfg(unix)]
                                    let ready = {
                                        use std::os::unix::io::AsRawFd;
                                        wait_readable(rs.as_raw_fd(), 200)
                                    };
                                    #[cfg(not(unix))]
                                    let ready = {
                                        std::thread::sleep(std::time::Duration::from_millis(5));
                                        true
                                    };
                                    if !ready { continue; }
                                    match rs.recv_from(&mut buf) {
                                        Ok((n, _from)) => {
                                            ib.lock()
                                                .unwrap_or_else(|e| e.into_inner())
                                                .push(buf[..n].to_vec());
                                            if let Some(w) = wake_slot2.lock().unwrap_or_else(|e| e.into_inner()).as_ref() { w(); }
                                        }
                                        Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                                        Err(_) => break,
                                    }
                                }
                            })
                            .ok();
                    }
                    self.udp.insert(
                        sport,
                        UdpConn {
                            sock,
                            inbox,
                            guest_mac,
                            guest_port: sport,
                            dst_ip,
                            dst_port: dport,
                            host_dst,
                            last_used: Instant::now(),
                        },
                    );
                }
                out.handled = true;
                let _ = src_ip;
            }
            1 => {
                // ICMP: only echo request (type 8) is handled.
                if ip.len() < ihl + 8 || ip[ihl] != 8 {
                    return out;
                }
                let icmp = &ip[ihl..];
                let id = u16::from_be_bytes([icmp[4], icmp[5]]);
                let seq = u16::from_be_bytes([icmp[6], icmp[7]]);
                out.handled = true;
                if dst_ip == GATEWAY_IP || dst_ip == DNS_IP {
                    // Answer locally: echo reply with the same id/seq/payload.
                    out.frames.push(build_icmp_echo_reply(
                        self.mac,
                        guest_mac,
                        GATEWAY_IP,
                        GUEST_IP,
                        id,
                        seq,
                        &icmp[8..],
                    ));
                } else if self.icmp_enabled {
                    // Forward through the unprivileged ICMP datagram socket.
                    if let Some(sock) = self.icmp.as_ref() {
                        let mut echo = Vec::with_capacity(icmp.len());
                        echo.extend_from_slice(&icmp[..]);
                        // Kernel fills the checksum for SOCK_DGRAM ICMP; keep type/code/id/seq/payload.
                        echo[2] = 0;
                        echo[3] = 0;
                        let ck = Self::checksum(&echo);
                        echo[2..4].copy_from_slice(&ck.to_be_bytes());
                        let _ = sock.send_to(&echo, SocketAddr::from((dst_ip, 0)));
                        self.icmp_pending
                            .insert(id, (guest_mac, dst_ip, Instant::now()));
                    }
                }
            }
            _ => {}
        }
        out
    }

    /// Drain host UDP replies and forwarded ICMP echo replies into Ethernet frames.
    /// True when no UDP session / forwarded ICMP echo is in flight (fast-path for per-exit pumping).
    pub fn idle(&self) -> bool {
        self.udp.is_empty() && self.icmp_pending.is_empty()
    }

    pub fn pump(&mut self) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        if self.udp.is_empty() && self.icmp_pending.is_empty() {
            return out;
        }
        let now = Instant::now();
        // UDP replies
        let mut dead: Vec<u16> = Vec::new();
        for (sport, c) in self.udp.iter_mut() {
            // Reader-thread inbox (event-driven wake) + direct nonblocking drain as fallback.
            let mut datagrams: Vec<(Vec<u8>, Option<SocketAddr>)> = Vec::new();
            {
                let mut ib = c.inbox.lock().unwrap_or_else(|e| e.into_inner());
                for d in ib.drain(..) {
                    datagrams.push((d, None));
                }
            }
            loop {
                let mut buf = [0u8; 65535];
                match c.sock.recv_from(&mut buf) {
                    Ok((n, from)) => datagrams.push((buf[..n].to_vec(), Some(from))),
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(_) => break,
                }
            }
            for (payload, from) in datagrams {
                let src_ip = match from.map(|f| f.ip()) {
                    Some(std::net::IpAddr::V4(v4)) => v4.octets(),
                    _ => c.dst_ip,
                };
                let from_port = from.map(|f| f.port()).unwrap_or(c.dst_port);
                // Preserve the guest-visible destination IP/port when the mapping was
                // rewritten (DNS 10.0.2.3:53, forwarded ports, gateway services).
                let (reply_src_ip, reply_src_port) = if c.dst_ip == DNS_IP || c.dst_ip == GATEWAY_IP {
                    (c.dst_ip, c.dst_port)
                } else if self.udp_forwards.contains_key(&c.dst_port) {
                    (c.dst_ip, c.dst_port)
                } else {
                    (src_ip, from_port)
                };
                out.push(build_udp_frame(
                    self.mac,
                    c.guest_mac,
                    reply_src_ip,
                    reply_src_port,
                    GUEST_IP,
                    c.guest_port,
                    &payload,
                ));
            }
            if now.duration_since(c.last_used) >= UDP_TIMEOUT {
                dead.push(*sport);
            }
        }
        for p in dead {
            self.udp.remove(&p);
        }
        // ICMP echo replies from the host (reader-thread inbox + direct drain).
        {
            let mut replies: Vec<(Vec<u8>, Option<SocketAddr>)> = Vec::new();
            {
                let mut ib = self.icmp_inbox.lock().unwrap_or_else(|e| e.into_inner());
                replies.extend(ib.drain(..));
            }
            if let Some(sock) = self.icmp.as_ref() {
                loop {
                    let mut buf = [0u8; 2048];
                    match sock.recv_from(&mut buf) {
                        Ok((n, from)) => replies.push((buf[..n].to_vec(), Some(from))),
                        Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                        Err(_) => break,
                    }
                }
            }
            for (buf, from) in replies {
                if buf.len() < 8 || buf[0] != 0 {
                    continue;
                }
                let id = u16::from_be_bytes([buf[4], buf[5]]);
                let seq = u16::from_be_bytes([buf[6], buf[7]]);
                let Some((guest_mac, dst_ip, _)) = self.icmp_pending.remove(&id) else { continue };
                let src_ip = match from.map(|f| f.ip()) {
                    Some(std::net::IpAddr::V4(v4)) => v4.octets(),
                    _ => dst_ip,
                };
                out.push(build_icmp_echo_reply(
                    self.mac,
                    guest_mac,
                    src_ip,
                    GUEST_IP,
                    id,
                    seq,
                    &buf[8..],
                ));
            }
        }
        self.icmp_pending
            .retain(|_, (_, _, t)| now.duration_since(*t) < Duration::from_secs(10));
        out
    }
}

/// Host DNS resolver for guest queries to 10.0.2.3:53.
///
/// Unix: the first IPv4 `nameserver` in /etc/resolv.conf. Windows: the first DNS server of the
/// active network parameters via `GetNetworkParams` (iphlpapi), so a guest's DHCP-advertised
/// resolver 10.0.2.3 actually resolves without an explicit `[network] dns` override. Returns None
/// when no IPv4 resolver can be discovered (the guest then gets a clear DNS timeout).
fn default_dns_server() -> Option<SocketAddr> {
    #[cfg(not(windows))]
    {
        let text = std::fs::read_to_string("/etc/resolv.conf").ok()?;
        for line in text.lines() {
            let line = line.trim();
            if let Some(rest) = line.strip_prefix("nameserver") {
                let addr = rest.trim();
                if let Ok(ip) = addr.parse::<Ipv4Addr>() {
                    return Some(SocketAddr::V4(SocketAddrV4::new(ip, 53)));
                }
            }
        }
        None
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::NetworkManagement::IpHelper::{
            GetNetworkParams, FIXED_INFO_W2KSP1,
        };
        // First call gets the required buffer size (ERROR_BUFFER_OVERFLOW == 111).
        let mut size: u32 = 0;
        // SAFETY: null fixed-info pointer with a valid size out-parameter is the documented
        // size-query call.
        let rc = unsafe { GetNetworkParams(std::ptr::null_mut(), &mut size) };
        if rc != 111 || size == 0 {
            return None;
        }
        let mut buf = vec![0u8; size as usize];
        // SAFETY: buf is `size` bytes, as GetNetworkParams expects.
        let rc = unsafe { GetNetworkParams(buf.as_mut_ptr() as *mut FIXED_INFO_W2KSP1, &mut size) };
        if rc != 0 {
            return None;
        }
        // SAFETY: buf is aligned enough for FIXED_INFO_W2KSP1 (heap allocation) and initialized by
        // the successful call.
        let info = unsafe { &*(buf.as_ptr() as *const FIXED_INFO_W2KSP1) };
        let mut node: *const _ = &info.DnsServerList;
        // Walk the linked list of DNS server strings; take the first IPv4 address.
        for _ in 0..8 {
            if node.is_null() {
                break;
            }
            // SAFETY: node points into the GetNetworkParams buffer (or its list entries).
            let n = unsafe { &*node };
            let raw: [u8; 16] = unsafe { std::mem::transmute(n.IpAddress.String) };
            let end = raw.iter().position(|b| *b == 0).unwrap_or(raw.len());
            if let Ok(text) = std::str::from_utf8(&raw[..end]) {
                if let Ok(ip) = text.parse::<Ipv4Addr>() {
                    return Some(SocketAddr::V4(SocketAddrV4::new(ip, 53)));
                }
            }
            // Sibling entries live in a separate allocation only for some providers; Next is
            // null for the single-entry list GetNetworkParams returns. Stop otherwise.
            node = n.Next as *const _;
        }
        None
    }
}

/// Build an Ethernet+IPv4+UDP frame.
#[allow(clippy::too_many_arguments)]
fn build_udp_frame(
    gateway_mac: [u8; 6],
    guest_mac: [u8; 6],
    src_ip: [u8; 4],
    src_port: u16,
    dst_ip: [u8; 4],
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp_len = 8 + payload.len();
    let total = 20 + udp_len;
    let mut f = vec![0u8; 14 + total];
    f[0..6].copy_from_slice(&guest_mac);
    f[6..12].copy_from_slice(&gateway_mac);
    f[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    let ip = &mut f[14..34];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    ip[8] = 64;
    ip[9] = 17;
    ip[12..16].copy_from_slice(&src_ip);
    ip[16..20].copy_from_slice(&dst_ip);
    let ipck = Slirp::checksum(&ip[..20]);
    ip[10..12].copy_from_slice(&ipck.to_be_bytes());
    let udp = &mut f[34..];
    udp[0..2].copy_from_slice(&src_port.to_be_bytes());
    udp[2..4].copy_from_slice(&dst_port.to_be_bytes());
    udp[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
    udp[8..].copy_from_slice(payload);
    // UDP checksum with IPv4 pseudo-header.
    let mut pseudo = Vec::with_capacity(12 + udp_len);
    pseudo.extend_from_slice(&src_ip);
    pseudo.extend_from_slice(&dst_ip);
    pseudo.push(0);
    pseudo.push(17);
    pseudo.extend_from_slice(&(udp_len as u16).to_be_bytes());
    pseudo.extend_from_slice(&f[34..34 + udp_len]);
    let mut ck = Slirp::checksum(&pseudo);
    if ck == 0 {
        ck = 0xFFFF;
    }
    f[34 + 6..34 + 8].copy_from_slice(&ck.to_be_bytes());
    f
}

/// Build an Ethernet+IPv4+ICMP echo reply frame.
#[allow(clippy::too_many_arguments)]
fn build_icmp_echo_reply(
    gateway_mac: [u8; 6],
    guest_mac: [u8; 6],
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    id: u16,
    seq: u16,
    payload: &[u8],
) -> Vec<u8> {
    let icmp_len = 8 + payload.len();
    let total = 20 + icmp_len;
    let mut f = vec![0u8; 14 + total];
    f[0..6].copy_from_slice(&guest_mac);
    f[6..12].copy_from_slice(&gateway_mac);
    f[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    let ip = &mut f[14..34];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    ip[8] = 64;
    ip[9] = 1; // ICMP
    ip[12..16].copy_from_slice(&src_ip);
    ip[16..20].copy_from_slice(&dst_ip);
    let ipck = Slirp::checksum(&ip[..20]);
    ip[10..12].copy_from_slice(&ipck.to_be_bytes());
    let icmp = &mut f[34..];
    icmp[0] = 0; // echo reply
    icmp[1] = 0;
    icmp[4..6].copy_from_slice(&id.to_be_bytes());
    icmp[6..8].copy_from_slice(&seq.to_be_bytes());
    icmp[8..].copy_from_slice(payload);
    let ck = Slirp::checksum(&icmp[..icmp_len]);
    icmp[2..4].copy_from_slice(&ck.to_be_bytes());
    f
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_port_forwards() {
        assert_eq!(
            PortForward::parse("tcp:8080:127.0.0.1:80").unwrap(),
            PortForward::Tcp {
                guest_port: 8080,
                host: "127.0.0.1:80".parse().unwrap()
            }
        );
        assert_eq!(
            PortForward::parse("udp:5353:127.0.0.1:53").unwrap(),
            PortForward::Udp {
                guest_port: 5353,
                host: "127.0.0.1:53".parse().unwrap()
            }
        );
        assert!(PortForward::parse("tcp:0:127.0.0.1:80").is_err());
        assert!(PortForward::parse("sctp:1:127.0.0.1:2").is_err());
        assert!(PortForward::parse("tcp:8080").is_err());
    }

    fn eth_ip_udp(src: [u8; 6], dst_ip: [u8; 4], sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
        let udp_len = 8 + payload.len();
        let total = 20 + udp_len;
        let mut f = vec![0u8; 14 + total];
        f[0..6].copy_from_slice(&[0x02, 0, 0, 0, 0, 0x02]);
        f[6..12].copy_from_slice(&src);
        f[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        let ip = &mut f[14..34];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        ip[8] = 64;
        ip[9] = 17;
        ip[12..16].copy_from_slice(&GUEST_IP);
        ip[16..20].copy_from_slice(&dst_ip);
        let ck = Slirp::checksum(&ip[..20]);
        ip[10..12].copy_from_slice(&ck.to_be_bytes());
        let udp = &mut f[34..];
        udp[0..2].copy_from_slice(&sport.to_be_bytes());
        udp[2..4].copy_from_slice(&dport.to_be_bytes());
        udp[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
        udp[8..].copy_from_slice(payload);
        f
    }

    #[test]
    fn udp_roundtrip_through_host_socket() {
        // Host UDP echo server.
        let srv = UdpSocket::bind("127.0.0.1:0").unwrap();
        let host_addr = srv.local_addr().unwrap();
        let h = std::thread::spawn(move || {
            let mut buf = [0u8; 64];
            let (n, from) = srv.recv_from(&mut buf).unwrap();
            srv.send_to(&buf[..n], from).unwrap();
        });
        let mac = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];
        let mut sl = Slirp::new(mac);
        // Forward udp:9000 -> host echo server.
        sl.set_udp_forwards(&[PortForward::Udp { guest_port: 9000, host: host_addr }]);
        let guest_mac = [0x02, 0, 0, 0, 0, 0x02];
        let frame = eth_ip_udp(guest_mac, GATEWAY_IP, 40000, 9000, b"ping-udp");
        let r = sl.on_guest_frame(&frame);
        assert!(r.handled, "udp consumed");
        h.join().unwrap();
        // Pump replies until we get a frame back (allow the host echo a moment).
        let mut frames = Vec::new();
        for _ in 0..200 {
            frames = sl.pump();
            if !frames.is_empty() {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(!frames.is_empty(), "udp reply produced");
        let f = &frames[0];
        assert_eq!(u16::from_be_bytes([f[12], f[13]]), 0x0800);
        assert_eq!(f[14 + 9], 17, "UDP");
        let ihl = ((f[14] & 0xf) as usize) * 4;
        let udp = &f[14 + ihl..];
        assert_eq!(u16::from_be_bytes([udp[0], udp[1]]), 9000, "src port = guest-visible dport");
        assert_eq!(u16::from_be_bytes([udp[2], udp[3]]), 40000, "dst port = guest sport");
        assert_eq!(&udp[8..16], b"ping-udp");
        // Source IP is the gateway (the destination the guest addressed).
        assert_eq!(&f[14 + 12..14 + 16], &GATEWAY_IP);
        assert_eq!(&f[14 + 16..14 + 20], &GUEST_IP);
    }

    #[test]
    fn icmp_echo_to_gateway_is_answered() {
        let mac = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];
        let mut sl = Slirp::new(mac);
        let guest_mac = [0x02, 0, 0, 0, 0, 0x02];
        // Build echo request to 10.0.2.2, id=7, seq=1, payload "abcd".
        let payload = b"abcd";
        let total = 20 + 8 + payload.len();
        let mut f = vec![0u8; 14 + total];
        f[0..6].copy_from_slice(&[0x02, 0, 0, 0, 0, 0x03]);
        f[6..12].copy_from_slice(&guest_mac);
        f[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        let ip = &mut f[14..34];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        ip[8] = 64;
        ip[9] = 1;
        ip[12..16].copy_from_slice(&GUEST_IP);
        ip[16..20].copy_from_slice(&GATEWAY_IP);
        let ck = Slirp::checksum(&ip[..20]);
        ip[10..12].copy_from_slice(&ck.to_be_bytes());
        let icmp = &mut f[34..];
        icmp[0] = 8;
        icmp[4..6].copy_from_slice(&7u16.to_be_bytes());
        icmp[6..8].copy_from_slice(&1u16.to_be_bytes());
        icmp[8..].copy_from_slice(payload);
        let ick = Slirp::checksum(&icmp[..]);
        icmp[2..4].copy_from_slice(&ick.to_be_bytes());
        let r = sl.on_guest_frame(&f);
        assert!(r.handled);
        assert_eq!(r.frames.len(), 1, "echo reply");
        let rep = &r.frames[0];
        assert_eq!(rep[14 + 9], 1, "ICMP");
        let rihl = ((rep[14] & 0xf) as usize) * 4;
        let ricmp = &rep[14 + rihl..];
        assert_eq!(ricmp[0], 0, "echo reply type");
        assert_eq!(u16::from_be_bytes([ricmp[4], ricmp[5]]), 7);
        assert_eq!(u16::from_be_bytes([ricmp[6], ricmp[7]]), 1);
        assert_eq!(&ricmp[8..12], payload);
        assert_eq!(&rep[14 + 12..14 + 16], &GATEWAY_IP);
        assert_eq!(&rep[14 + 16..14 + 20], &GUEST_IP);
    }
}
