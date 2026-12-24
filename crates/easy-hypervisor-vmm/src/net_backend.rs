//! P5 device-process isolation for virtio-net: the host-side network backend (slirp NAT, TCP
//! forwarder, optional TAP) runs in a dedicated child process (`ehyp net-backend`).
//!
//! Wire protocol: a `SOCK_SEQPACKET` socketpair carries length-prefixed control records after the
//! init datagram; Ethernet frames flow as two-byte length + raw frame datagrams in both directions.
//! The child owns all host sockets/reader threads; the VMM parent keeps the virtqueue transport and
//! interrupt path, and simply forwards TX frames / drains RX frames.

#![cfg(unix)]

use std::io;
use std::os::unix::io::RawFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use crate::defer::EventSignal;
use crate::net_forward::ForwardTarget;
use crate::slirp::PortForward;

const INIT_MAGIC: u32 = 0x4e455431; // "NET1"

/// Backend configuration sent once at startup.
#[derive(Debug, Clone, Default)]
pub struct NetBackendConfig {
    pub mac: [u8; 6],
    /// Primary TCP forward for the reverse-agent port (guest 10.0.2.2:47590 -> target).
    pub forward: Option<ForwardTarget>,
    /// Optional listen port for the primary forward (default DEFAULT_REVERSE_PORT).
    pub forward_port: u16,
    /// Additional static TCP forwards (guest port -> target).
    pub extras: Vec<(u16, ForwardTarget)>,
    /// Slirp static forwards (TCP/UDP) and optional DNS override.
    pub slirp_forwards: Vec<PortForward>,
    pub dns: Option<std::net::SocketAddr>,
    /// Optional TAP interface name (opened by the child; needs /dev/net/tun in its namespace).
    pub tap: Option<String>,
}

/// Parent-side handle to the net backend process.
pub struct NetBackendProc {
    pub pid: libc::pid_t,
    sock: RawFd,
    has_tap: AtomicBool,
    rx: Arc<Mutex<std::collections::VecDeque<Vec<u8>>>>,
    rx_notify: EventSignal,
    alivet: Arc<AtomicBool>,
    reader: Option<std::thread::JoinHandle<()>>,
}

unsafe impl Send for NetBackendProc {}
unsafe impl Sync for NetBackendProc {}

impl NetBackendProc {
    /// Queue one guest TX Ethernet frame to the backend. Returns true when the frame was handed to
    /// a host-side transport that owns the wire (TAP attached); when false the parent may answer
    /// gateway-local requests (ARP/DHCP) in-process, matching the in-process slirp behaviour.
    pub fn tx_frame(&self, frame: &[u8]) -> bool {
        if frame.len() > 65535 {
            return true;
        }
        let mut buf = Vec::with_capacity(2 + frame.len());
        buf.extend_from_slice(&(frame.len() as u16).to_le_bytes());
        buf.extend_from_slice(frame);
        let _ = crate::ipc_fd::send_fds(self.sock, &buf, &[]);
        // The parent knows from the config whether a TAP was attached; store it as a flag.
        self.has_tap.load(Ordering::Relaxed)
    }

    /// Drain all RX frames the reader thread has received so far.
    pub fn take_rx(&self) -> Vec<Vec<u8>> {
        let mut q = self.rx.lock().unwrap_or_else(|e| e.into_inner());
        q.drain(..).collect()
    }

    pub fn rx_pending(&self) -> bool {
        !self.rx.lock().unwrap_or_else(|e| e.into_inner()).is_empty()
    }

    /// Completion future signalled by the reader thread when a frame arrives.
    pub fn completion_signal(&self) -> EventSignal {
        self.rx_notify.clone()
    }

    // The completion future is signalled by the reader thread (which also calls the per-VM wake
    // callback captured by the device's `set_wake` closure at spawn time).

    /// True while the child process is still alive.
    pub fn is_alive(&self) -> bool {
        self.alivet.load(Ordering::SeqCst)
    }
}

impl Drop for NetBackendProc {
    fn drop(&mut self) {
        // Tell the child to exit.
        let _ = crate::ipc_fd::send_fds(self.sock, &[0u8, 0u8], &[]);
        // SAFETY: pid is our child process.
        unsafe { libc::kill(self.pid, libc::SIGTERM) };
        self.alivet.store(false, Ordering::SeqCst);
        if let Some(t) = self.reader.take() {
            let _ = t.join();
        }
        let mut status = 0;
        // SAFETY: waitpid on our own child.
        unsafe { libc::waitpid(self.pid, &mut status, 0) };
        // SAFETY: sock is owned by this struct and closed once.
        unsafe { libc::close(self.sock) };
    }
}

fn send_init(sock: RawFd, cfg: &NetBackendConfig) -> io::Result<()> {
    let mut b = Vec::new();
    b.extend_from_slice(&INIT_MAGIC.to_le_bytes());
    b.extend_from_slice(&cfg.mac);
    b.extend_from_slice(&cfg.forward_port.to_le_bytes());
    b.push(cfg.forward.is_some() as u8);
    if let Some(t) = &cfg.forward {
        encode_target(&mut b, t);
    }
    b.extend_from_slice(&(cfg.extras.len() as u32).to_le_bytes());
    for (port, t) in &cfg.extras {
        b.extend_from_slice(&port.to_le_bytes());
        encode_target(&mut b, t);
    }
    b.extend_from_slice(&(cfg.slirp_forwards.len() as u32).to_le_bytes());
    for f in &cfg.slirp_forwards {
        match f {
            PortForward::Tcp { guest_port, host } => {
                b.push(0);
                b.extend_from_slice(&guest_port.to_le_bytes());
                encode_sockaddr(&mut b, *host);
            }
            PortForward::Udp { guest_port, host } => {
                b.push(1);
                b.extend_from_slice(&guest_port.to_le_bytes());
                encode_sockaddr(&mut b, *host);
            }
        }
    }
    b.push(cfg.dns.is_some() as u8);
    if let Some(d) = cfg.dns {
        encode_sockaddr(&mut b, d);
    }
    b.push(cfg.tap.is_some() as u8);
    if let Some(t) = &cfg.tap {
        let bytes = t.as_bytes();
        b.extend_from_slice(&(bytes.len() as u16).to_le_bytes());
        b.extend_from_slice(bytes);
    }
    crate::ipc_fd::send_fds(sock, &b, &[])
}

fn encode_target(b: &mut Vec<u8>, t: &ForwardTarget) {
    match t {
        ForwardTarget::Tcp(addr) => {
            b.push(0);
            encode_sockaddr(b, *addr);
        }
        ForwardTarget::Unix(p) => {
            b.push(1);
            let bytes = p.to_string_lossy();
            let bytes = bytes.as_bytes();
            b.extend_from_slice(&(bytes.len() as u16).to_le_bytes());
            b.extend_from_slice(bytes);
        }
    }
}

fn encode_sockaddr(b: &mut Vec<u8>, addr: std::net::SocketAddr) {
    match addr {
        std::net::SocketAddr::V4(v4) => {
            b.push(4);
            b.extend_from_slice(&v4.ip().octets());
            b.extend_from_slice(&v4.port().to_be_bytes());
        }
        std::net::SocketAddr::V6(v6) => {
            b.push(6);
            b.extend_from_slice(&v6.ip().octets());
            b.extend_from_slice(&v6.port().to_be_bytes());
        }
    }
}

struct Cur<'a> {
    b: &'a [u8],
    p: usize,
}
impl<'a> Cur<'a> {
    fn u8(&mut self) -> Option<u8> {
        let v = *self.b.get(self.p)?;
        self.p += 1;
        Some(v)
    }
    fn u16(&mut self) -> Option<u16> {
        let s = self.b.get(self.p..self.p + 2)?;
        self.p += 2;
        Some(u16::from_le_bytes([s[0], s[1]]))
    }
    fn u32(&mut self) -> Option<u32> {
        let s = self.b.get(self.p..self.p + 4)?;
        self.p += 4;
        Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }
    fn bytes(&mut self, n: usize) -> Option<&'a [u8]> {
        let s = self.b.get(self.p..self.p + n)?;
        self.p += n;
        Some(s)
    }
    fn sockaddr(&mut self) -> Option<std::net::SocketAddr> {
        let fam = self.u8()?;
        match fam {
            4 => {
                let ip = self.bytes(4)?;
                let port = u16::from_be_bytes(self.bytes(2)?.try_into().ok()?);
                Some(std::net::SocketAddr::from((
                    std::net::Ipv4Addr::new(ip[0], ip[1], ip[2], ip[3]),
                    port,
                )))
            }
            6 => {
                let ip = self.bytes(16)?;
                let port = u16::from_be_bytes(self.bytes(2)?.try_into().ok()?);
                let mut o = [0u8; 16];
                o.copy_from_slice(ip);
                Some(std::net::SocketAddr::from((std::net::Ipv6Addr::from(o), port)))
            }
            _ => None,
        }
    }
    fn target(&mut self) -> Option<ForwardTarget> {
        match self.u8()? {
            0 => Some(ForwardTarget::Tcp(self.sockaddr()?)),
            1 => {
                let n = self.u16()? as usize;
                let s = std::str::from_utf8(self.bytes(n)?).ok()?;
                Some(ForwardTarget::Unix(std::path::PathBuf::from(s)))
            }
            _ => None,
        }
    }
}

fn parse_init(b: &[u8]) -> Option<NetBackendConfig> {
    let mut c = Cur { b, p: 0 };
    if c.u32()? != INIT_MAGIC {
        return None;
    }
    let mac_b = c.bytes(6)?;
    let mut mac = [0u8; 6];
    mac.copy_from_slice(mac_b);
    let forward_port = c.u16()?;
    let forward_port = if forward_port == 0 { crate::net_forward::DEFAULT_REVERSE_PORT } else { forward_port };
    let forward = if c.u8()? != 0 { Some(c.target()?) } else { None };
    let nextras = c.u32()? as usize;
    let mut extras = Vec::new();
    for _ in 0..nextras.min(256) {
        let port = c.u16()?;
        let t = c.target()?;
        extras.push((port, t));
    }
    let nslirp = c.u32()? as usize;
    let mut slirp_forwards = Vec::new();
    for _ in 0..nslirp.min(256) {
        let proto = c.u8()?;
        let guest_port = c.u16()?;
        let host = c.sockaddr()?;
        slirp_forwards.push(match proto {
            0 => PortForward::Tcp { guest_port, host },
            _ => PortForward::Udp { guest_port, host },
        });
    }
    let dns = if c.u8()? != 0 { Some(c.sockaddr()?) } else { None };
    let tap = if c.u8()? != 0 {
        let n = c.u16()? as usize;
        Some(std::str::from_utf8(c.bytes(n)?).ok()?.to_string())
    } else {
        None
    };
    Some(NetBackendConfig { mac, forward, forward_port, extras, slirp_forwards, dns, tap })
}

/// Spawn the net backend child process and return the parent handle.
pub fn spawn_process(cfg: &NetBackendConfig, wake: Arc<dyn Fn() + Send + Sync>) -> io::Result<NetBackendProc> {
    let (parent_sock, child_sock) = crate::ipc_fd::seqpacket_pair()?;
    let exe = std::env::current_exe()?;
    let mut cmd = std::process::Command::new(&exe);
    cmd.arg("net-backend");
    // SAFETY: in the child before exec, dup2 the child socket to fd 3 and clear CLOEXEC.
    unsafe {
        use std::os::unix::process::CommandExt;
        cmd.pre_exec(move || {
            if libc::dup2(child_sock, 3) < 0 {
                return Err(io::Error::last_os_error());
            }
            let flags = libc::fcntl(3, libc::F_GETFD);
            libc::fcntl(3, libc::F_SETFD, flags & !libc::FD_CLOEXEC);
            Ok(())
        });
    }
    let child = cmd.spawn();
    // SAFETY: the child has its own dup of child_sock now (or spawn failed); close ours.
    unsafe { libc::close(child_sock) };
    let child = match child {
        Ok(c) => c,
        Err(e) => {
            unsafe { libc::close(parent_sock) };
            return Err(e);
        }
    };
    let pid = child.id() as libc::pid_t;
    std::mem::forget(child);
    if let Err(e) = send_init(parent_sock, cfg) {
        unsafe {
            libc::kill(pid, libc::SIGKILL);
            libc::close(parent_sock);
        }
        return Err(e);
    }
    let rx: Arc<Mutex<std::collections::VecDeque<Vec<u8>>>> =
        Arc::new(Mutex::new(std::collections::VecDeque::new()));
    let rx_notify = EventSignal::new();
    let alive = Arc::new(AtomicBool::new(true));
    let rx2 = rx.clone();
    let sig2 = rx_notify.clone();
    let alive2 = alive.clone();
    let reader = std::thread::Builder::new()
        .name("net-backend-rx".into())
        .spawn(move || {
            let mut buf = vec![0u8; 65535 + 2];
            loop {
                let (n, fds) = match crate::ipc_fd::recv_fds(parent_sock, &mut buf) {
                    Ok(v) => v,
                    Err(e) => {
                        if e.kind() == io::ErrorKind::Interrupted {
                            continue;
                        }
                        break;
                    }
                };
                for f in fds {
                    // Child should never send fds on this channel; close defensively.
                    // SAFETY: f is an owned descriptor received over SCM_RIGHTS.
                    unsafe { libc::close(f) };
                }
                if n == 0 {
                    break;
                }
                if n == 2 && buf[0] == 0 && buf[1] == 0 {
                    // shutdown notification
                    break;
                }
                if n < 2 {
                    continue;
                }
                let len = u16::from_le_bytes([buf[0], buf[1]]) as usize;
                if len == 0 || n < 2 + len {
                    continue;
                }
                rx2.lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push_back(buf[2..2 + len].to_vec());
                sig2.signal();
                wake();
            }
            alive2.store(false, Ordering::SeqCst);
        })?;
    Ok(NetBackendProc {
        pid,
        sock: parent_sock,
        has_tap: AtomicBool::new(cfg.tap.is_some()),
        rx,
        rx_notify,
        alivet: alive,
        reader: Some(reader),
    })
}

/// Child entry point (`ehyp net-backend`): read the init datagram from fd 3, build the slirp +
/// forwarder (+ optional TAP + tap reader), then loop: relay guest TX frames to the backend and
/// poll host->guest frames back. Host producer threads wake the poll via a self-pipe/eventfd.
pub fn run_backend_process() -> io::Result<()> {
    let sock = 3 as RawFd;
    let mut buf = vec![0u8; 8192];
    let (n, _fds) = crate::ipc_fd::recv_fds(sock, &mut buf)?;
    let cfg = parse_init(&buf[..n])
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "net-backend: bad init"))?;
    // Per-VM wake: write a byte to an eventfd the poll loop waits on.
    let wake_efd = crate::sys::EventFd::new(crate::sys::EFD_NONBLOCK)?;
    let wake_clone = wake_efd.try_clone()?;
    let wake: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
        let _ = wake_clone.write(1);
    });
    let mut fwd = match &cfg.forward {
        Some(t) => crate::net_forward::TcpForwarder::new_to(cfg.forward_port, t.clone(), cfg.mac),
        None => crate::net_forward::TcpForwarder::new(cfg.forward_port, cfg.mac),
    };
    for (port, t) in &cfg.extras {
        fwd.add_forward_target(*port, t.clone());
    }
    let mut slirp = crate::slirp::Slirp::new([0x52, 0x55, 0x0a, 0x00, 0x02, 0x02]);
    slirp.set_udp_forwards(&cfg.slirp_forwards);
    if let Some(d) = cfg.dns {
        slirp.set_dns_server(Some(d));
    }
    slirp.set_wake(wake.clone());
    fwd.set_wake(wake.clone());
    let mut tap: Option<crate::tap::Tap> = None;
    let mut rx_inbox: Option<Arc<Mutex<std::collections::VecDeque<Vec<u8>>>>> = None;
    if let Some(name) = &cfg.tap {
        match crate::tap::Tap::open(name) {
            Ok(t) => {
                let inbox = Arc::new(Mutex::new(std::collections::VecDeque::new()));
                let w = wake.clone();
                t.spawn_reader(inbox.clone(), move || w());
                rx_inbox = Some(inbox);
                tap = Some(t);
            }
            Err(e) => {
                tracing::warn!(tap = %name, err = %e, "net-backend: TAP open failed; using slirp only");
            }
        }
    }
    // Helper: send one RX frame to the parent.
    let send_frame = |frame: &[u8]| {
        if frame.len() > 65535 {
            return;
        }
        let mut b = Vec::with_capacity(2 + frame.len());
        b.extend_from_slice(&(frame.len() as u16).to_le_bytes());
        b.extend_from_slice(frame);
        let _ = crate::ipc_fd::send_fds(sock, &b, &[]);
    };
    // make the socket nonblocking for the poll loop (datagram receive)
    unsafe {
        let fl = libc::fcntl(sock, libc::F_GETFL);
        if fl >= 0 {
            libc::fcntl(sock, libc::F_SETFL, fl | libc::O_NONBLOCK);
        }
    }
    let wake_fd = wake_efd.as_raw_fd();
    loop {
        let mut fds = [
            libc::pollfd { fd: sock, events: libc::POLLIN, revents: 0 },
            libc::pollfd { fd: wake_fd, events: libc::POLLIN, revents: 0 },
        ];
        let rc = unsafe { libc::poll(fds.as_mut_ptr(), 2, 50) };
        if rc < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }
        if fds[1].revents & libc::POLLIN != 0 {
            let _ = wake_efd.read();
        }
        if fds[0].revents & (libc::POLLHUP | libc::POLLERR) != 0 {
            break;
        }
        if fds[0].revents & libc::POLLIN != 0 {
            loop {
                let mut b = [0u8; 65535 + 2];
                let (n, _fds) = match crate::ipc_fd::recv_fds(sock, &mut b) {
                    Ok(v) => v,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(_) => return Ok(()),
                };
                if n == 0 || (n == 2 && b[0] == 0 && b[1] == 0) {
                    return Ok(());
                }
                if n < 2 {
                    continue;
                }
                let len = u16::from_le_bytes([b[0], b[1]]) as usize;
                if n < 2 + len || len == 0 {
                    continue;
                }
                let frame = &b[2..2 + len];
                let mut handled = false;
                if let Some(t) = tap.as_ref() {
                    handled = true;
                    let _ = t.write_frame(frame);
                }
                if !handled {
                    let r = fwd.on_guest_frame(frame);
                    if r.handled {
                        for f in r.frames {
                            send_frame(&f);
                        }
                    } else {
                        let s = slirp.on_guest_frame(frame);
                        if s.handled {
                            for f in s.frames {
                                send_frame(&f);
                            }
                        }
                    }
                }
            }
        }
        // Pump host->guest frames from TAP inbox, forwarder and slirp.
        if let Some(inbox) = rx_inbox.as_ref() {
            let frames: Vec<Vec<u8>> = {
                let mut q = inbox.lock().unwrap_or_else(|e| e.into_inner());
                q.drain(..).collect()
            };
            for f in frames {
                send_frame(&f);
            }
        }
        for f in fwd.pump() {
            send_frame(&f);
        }
        for f in slirp.pump() {
            send_frame(&f);
        }
    }
    Ok(())
}
