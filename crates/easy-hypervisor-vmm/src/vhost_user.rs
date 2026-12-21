//! vhost-user protocol layer (virtio front-end <-> external back-end over a unix socket).
//!
//! Wire format (QEMU `vhost-user.c` / virtio spec 1.2 §5.7): each message is a 12-byte
//! little-endian header `{ u32 request; u32 flags; u32 size; }` followed by `size` payload bytes;
//! file descriptors travel as `SCM_RIGHTS` ancillary data on the same `sendmsg`. `flags` low two
//! bits are the protocol version (1), bit 2 marks a reply, bit 3 requests a reply.
//!
//! This module is the transport-neutral protocol implementation plus a `VhostUserClient` used by a
//! front-end (vhost-user-net / vhost-user-vsock) and a tiny in-process `TestBackend` used by the
//! unit tests. The guest-visible virtio device stays `VirtioPci<D>` / `VirtioMmio<D>`; only the
//! queue kick/call eventfds are handed to the back-end via `SET_VRING_KICK` / `SET_VRING_CALL`.
//!
//! Memory backend requirement: `SET_MEM_TABLE` passes the guest RAM regions' host addresses and
//! memfd fds, so the machine must use `[memory] backend = "memfd"` (validated in config).

use std::io::{Read, Write};
use std::os::unix::io::{AsRawFd, RawFd};
use std::os::unix::net::UnixStream;

pub const VERSION_MASK: u32 = 0x3;
pub const REPLY_MASK: u32 = 1 << 2;
pub const NEED_REPLY_MASK: u32 = 1 << 3;

// Request ids (QEMU enum vhost_user_request).
pub const GET_FEATURES: u32 = 1;
pub const SET_FEATURES: u32 = 2;
pub const SET_OWNER: u32 = 3;
pub const RESET_OWNER: u32 = 4;
pub const SET_MEM_TABLE: u32 = 5;
pub const SET_VRING_NUM: u32 = 8;
pub const SET_VRING_ADDR: u32 = 9;
pub const SET_VRING_BASE: u32 = 10;
pub const GET_VRING_BASE: u32 = 11;
pub const SET_VRING_KICK: u32 = 12;
pub const SET_VRING_CALL: u32 = 13;
pub const SET_VRING_ERR: u32 = 14;
pub const GET_PROTOCOL_FEATURES: u32 = 15;
pub const SET_PROTOCOL_FEATURES: u32 = 16;
pub const GET_QUEUE_NUM: u32 = 17;
pub const SET_VRING_ENABLE: u32 = 18;
pub const SET_STATUS: u32 = 40;
pub const GET_STATUS: u32 = 41;
pub const GET_CONFIG: u32 = 24;
pub const SET_CONFIG: u32 = 25;

// Protocol feature bits (QEMU include/hw/virtio/vhost-user.h enum VhostUserProtocolFeature).
pub const PROTOCOL_F_MQ: u64 = 1 << 0;
pub const PROTOCOL_F_REPLY_ACK: u64 = 1 << 3;
pub const PROTOCOL_F_CONFIG: u64 = 1 << 9;

/// One vhost-user message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VhostUserMsg {
    pub request: u32,
    pub flags: u32,
    pub payload: Vec<u8>,
    /// Attached file descriptors (not compared for equality in tests).
    pub fds: Vec<RawFd>,
}

impl VhostUserMsg {
    pub fn new(request: u32, payload: Vec<u8>) -> Self {
        VhostUserMsg {
            request,
            flags: 1, // version 1
            payload,
            fds: Vec::new(),
        }
    }
    pub fn with_fd(mut self, fd: RawFd) -> Self {
        self.fds.push(fd);
        self
    }
    pub fn is_reply(&self) -> bool {
        self.flags & REPLY_MASK != 0
    }
    pub fn u64_payload(&self) -> u64 {
        if self.payload.len() >= 8 {
            u64::from_le_bytes(self.payload[0..8].try_into().unwrap())
        } else {
            0
        }
    }
    pub fn u64_value(request: u32, v: u64) -> Self {
        VhostUserMsg::new(request, v.to_le_bytes().to_vec())
    }
}

/// Serialize a message (header + payload; fds are sent separately with `send_msg`).
pub fn encode_header(msg: &VhostUserMsg) -> [u8; 12] {
    let mut h = [0u8; 12];
    h[0..4].copy_from_slice(&msg.request.to_le_bytes());
    h[4..8].copy_from_slice(&(msg.flags | 1).to_le_bytes());
    h[8..12].copy_from_slice(&(msg.payload.len() as u32).to_le_bytes());
    h
}

/// Read exactly one message from `stream`, collecting any SCM_RIGHTS fds.
pub fn recv_msg(stream: &UnixStream) -> std::io::Result<VhostUserMsg> {
    let fd = stream.as_raw_fd();
    let mut hdr = [0u8; 12];
    let mut got = 0usize;
    // recvmsg for the header (so we can pick up ancillary fds sent with it).
    let mut fds: Vec<RawFd> = Vec::new();
    while got < 12 {
        let mut cmsg = [0u8; 256];
        let mut iov = libc::iovec {
            iov_base: hdr[got..].as_mut_ptr() as *mut libc::c_void,
            iov_len: 12 - got,
        };
        // SAFETY: msghdr/iovec/cmsg buffers are valid for the call; recvmsg fills them.
        let n = unsafe {
            let mut msg: libc::msghdr = std::mem::zeroed();
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = cmsg.as_mut_ptr() as *mut libc::c_void;
            msg.msg_controllen = cmsg.len() as _;
            let n = libc::recvmsg(fd, &mut msg, 0);
            if n > 0 {
                let mut c = libc::CMSG_FIRSTHDR(&msg);
                while !c.is_null() {
                    if (*c).cmsg_level == libc::SOL_SOCKET && (*c).cmsg_type == libc::SCM_RIGHTS {
                        let data = libc::CMSG_DATA(c);
                        let count = ((*c).cmsg_len as usize - libc::CMSG_LEN(0) as usize) / std::mem::size_of::<RawFd>();
                        for i in 0..count {
                            let mut f = 0i32;
                            std::ptr::copy_nonoverlapping(data.add(i * 4), &mut f as *mut i32 as *mut u8, 4);
                            fds.push(f);
                        }
                    }
                    c = libc::CMSG_NXTHDR(&msg, c);
                }
            }
            n
        };
        if n < 0 {
            let e = std::io::Error::last_os_error();
            if e.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e);
        }
        if n == 0 {
            return Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "vhost-user eof"));
        }
        got += n as usize;
    }
    let request = u32::from_le_bytes(hdr[0..4].try_into().unwrap());
    let flags = u32::from_le_bytes(hdr[4..8].try_into().unwrap());
    let size = u32::from_le_bytes(hdr[8..12].try_into().unwrap()) as usize;
    if size > (1 << 20) {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "vhost-user payload too large"));
    }
    let mut payload = vec![0u8; size];
    if size > 0 {
        let mut s = stream;
        s.read_exact(&mut payload)?;
    }
    Ok(VhostUserMsg { request, flags, payload, fds })
}

/// Send one message, attaching `msg.fds` as SCM_RIGHTS. Takes ownership of the fds (they are
/// closed after sending; the receiver gets duplicates).
pub fn send_msg(stream: &UnixStream, msg: &VhostUserMsg) -> std::io::Result<()> {
    let fd = stream.as_raw_fd();
    let hdr = encode_header(msg);
    let mut data = Vec::with_capacity(12 + msg.payload.len());
    data.extend_from_slice(&hdr);
    data.extend_from_slice(&msg.payload);
    let mut off = 0usize;
    let mut fds_sent = false;
    while off < data.len() {
        let mut iov = libc::iovec {
            iov_base: data[off..].as_mut_ptr() as *mut libc::c_void,
            iov_len: data.len() - off,
        };
        let mut cmsg = [0u8; 256];
        // SAFETY: msghdr/iovec/cmsg buffers are valid for the call; sendmsg reads them.
        let n = unsafe {
            let mut m: libc::msghdr = std::mem::zeroed();
            m.msg_iov = &mut iov;
            m.msg_iovlen = 1;
            if !fds_sent && !msg.fds.is_empty() {
                let nfds = msg.fds.len().min(16);
                let space = libc::CMSG_SPACE((nfds * 4) as u32) as usize;
                if space <= cmsg.len() {
                    m.msg_control = cmsg.as_mut_ptr() as *mut libc::c_void;
                    m.msg_controllen = space as _;
                    let c = libc::CMSG_FIRSTHDR(&m);
                    (*c).cmsg_level = libc::SOL_SOCKET;
                    (*c).cmsg_type = libc::SCM_RIGHTS;
                    (*c).cmsg_len = libc::CMSG_LEN((nfds * 4) as u32) as _;
                    let d = libc::CMSG_DATA(c);
                    for (i, f) in msg.fds.iter().take(nfds).enumerate() {
                        std::ptr::copy_nonoverlapping(
                            f as *const RawFd as *const u8,
                            d.add(i * 4),
                            4,
                        );
                    }
                }
            }
            let n = libc::sendmsg(fd, &m, 0);
            if n > 0 && !fds_sent && !msg.fds.is_empty() {
                fds_sent = true;
            }
            n
        };
        if n < 0 {
            let e = std::io::Error::last_os_error();
            if e.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e);
        }
        off += n as usize;
    }
    for f in &msg.fds {
        // SAFETY: fds were dup'd/owned by the message and the receiver has its own copies.
        unsafe { libc::close(*f) };
    }
    Ok(())
}

/// Memory region descriptor for `SET_MEM_TABLE`.
#[derive(Debug, Clone, Copy)]
pub struct MemRegion {
    pub guest_phys_addr: u64,
    pub memory_size: u64,
    pub userspace_addr: u64,
    /// Optional backing memfd to pass with SET_MEM_TABLE.
    pub fd: Option<RawFd>,
}

/// Vring address descriptor for `SET_VRING_ADDR`.
#[derive(Debug, Clone, Copy, Default)]
pub struct VringAddr {
    pub index: u32,
    pub flags: u32,
    pub desc_user_addr: u64,
    pub used_user_addr: u64,
    pub avail_user_addr: u64,
    pub log_guest_addr: u64,
}

/// Front-end client speaking vhost-user to a back-end.
pub struct VhostUserClient {
    stream: UnixStream,
    /// Raw feature set reported by the back-end (GET_FEATURES).
    pub features: u64,
    /// Feature set actually negotiated with the back-end (GET_FEATURES & guest-offered).
    pub negotiated_features: u64,
    pub protocol_features: u64,
    pub queue_num: u32,
}

impl VhostUserClient {
    pub fn connect(path: &str) -> std::io::Result<Self> {
        let stream = UnixStream::connect(path)?;
        Ok(VhostUserClient { stream, features: 0, negotiated_features: 0, protocol_features: 0, queue_num: 0 })
    }

    pub fn from_stream(stream: UnixStream) -> Self {
        VhostUserClient { stream, features: 0, negotiated_features: 0, protocol_features: 0, queue_num: 0 }
    }

    fn get_reply(&self) -> std::io::Result<VhostUserMsg> {
        recv_msg(&self.stream)
    }

    /// Send a request and wait for its reply.
    pub fn request(&self, req: u32, payload: Vec<u8>) -> std::io::Result<VhostUserMsg> {
        send_msg(&self.stream, &VhostUserMsg::new(req, payload))?;
        self.get_reply()
    }

    /// Full handshake: features, protocol features, owner, queue count. `SET_FEATURES` carries the
    /// INTERSECTION of the back-end's advertised features and what the front-end offers the guest
    /// (sending the back-end's raw set would ack features the guest never sees, and violates the
    /// protocol's negotiated-features semantics).
    pub fn negotiate(&mut self) -> std::io::Result<()> {
        self.negotiate_with(u64::MAX)
    }

    /// [`negotiate`] restricted to the features the front-end offers (`offered`).
    pub fn negotiate_with(&mut self, offered: u64) -> std::io::Result<()> {
        let r = self.request(GET_FEATURES, Vec::new())?;
        self.features = r.u64_payload();
        self.negotiated_features = self.features & offered;
        send_msg(
            &self.stream,
            &VhostUserMsg::u64_value(SET_FEATURES, self.negotiated_features),
        )?;
        send_msg(&self.stream, &VhostUserMsg::new(SET_OWNER, Vec::new()))?;
        let r = self.request(GET_PROTOCOL_FEATURES, Vec::new())?;
        self.protocol_features = r.u64_payload();
        send_msg(
            &self.stream,
            &VhostUserMsg::u64_value(SET_PROTOCOL_FEATURES, self.protocol_features),
        )?;
        let r = self.request(GET_QUEUE_NUM, Vec::new())?;
        // VHOST_USER_GET_QUEUE_NUM replies with a u64 queue count (QEMU vhost_user_get_queue_num);
        // the payload is always 8 bytes, so the old `payload.len()` returned 8 regardless of queues.
        self.queue_num = r.u64_payload() as u32;
        Ok(())
    }

    pub fn set_mem_table(&self, regions: &[MemRegion]) -> std::io::Result<()> {
        let mut p = Vec::new();
        p.extend_from_slice(&(regions.len() as u32).to_le_bytes());
        p.extend_from_slice(&0u32.to_le_bytes());
        let mut fds = Vec::new();
        for r in regions {
            p.extend_from_slice(&r.guest_phys_addr.to_le_bytes());
            p.extend_from_slice(&r.memory_size.to_le_bytes());
            p.extend_from_slice(&r.userspace_addr.to_le_bytes());
            p.extend_from_slice(&0u64.to_le_bytes());
            if let Some(fd) = r.fd {
                fds.push(fd);
            }
        }
        let mut m = VhostUserMsg::new(SET_MEM_TABLE, p);
        m.fds = fds;
        // Note: when REPLY_ACK is enabled the fds travel on the request; send_acked reads the reply.
        if !self.reply_ack() {
            return send_msg(&self.stream, &m);
        }
        m.flags |= NEED_REPLY_MASK;
        send_msg(&self.stream, &m)?;
        let reply = self.get_reply()?;
        if reply.is_reply() && reply.payload.len() >= 4 {
            let errno = u32::from_le_bytes([reply.payload[0], reply.payload[1], reply.payload[2], reply.payload[3]]);
            if errno != 0 {
                return Err(std::io::Error::from_raw_os_error(errno as i32));
            }
        }
        Ok(())
    }

    pub fn set_vring_num(&self, index: u32, num: u32) -> std::io::Result<()> {
        let mut p = Vec::new();
        p.extend_from_slice(&index.to_le_bytes());
        p.extend_from_slice(&num.to_le_bytes());
        send_msg(&self.stream, &VhostUserMsg::new(SET_VRING_NUM, p))
    }

    pub fn set_vring_addr(&self, a: &VringAddr) -> std::io::Result<()> {
        let mut p = Vec::new();
        p.extend_from_slice(&a.index.to_le_bytes());
        p.extend_from_slice(&a.flags.to_le_bytes());
        p.extend_from_slice(&a.desc_user_addr.to_le_bytes());
        p.extend_from_slice(&a.used_user_addr.to_le_bytes());
        p.extend_from_slice(&a.avail_user_addr.to_le_bytes());
        p.extend_from_slice(&a.log_guest_addr.to_le_bytes());
        self.send_acked(VhostUserMsg::new(SET_VRING_ADDR, p))
    }

    pub fn set_vring_base(&self, index: u32, base: u32) -> std::io::Result<()> {
        let mut p = Vec::new();
        p.extend_from_slice(&index.to_le_bytes());
        p.extend_from_slice(&base.to_le_bytes());
        send_msg(&self.stream, &VhostUserMsg::new(SET_VRING_BASE, p))
    }

    pub fn set_vring_kick(&self, index: u32, fd: RawFd) -> std::io::Result<()> {
        let mut p = Vec::new();
        p.extend_from_slice(&index.to_le_bytes());
        p.extend_from_slice(&0u32.to_le_bytes());
        // send_msg takes ownership of (and closes) the fd it passes; dup so the caller keeps its own.
        // SAFETY: fd is a live fd owned by the caller; dup returns a new owned fd or -1.
        let dup = unsafe { libc::dup(fd) };
        if dup < 0 {
            return Err(std::io::Error::last_os_error());
        }
        send_msg(&self.stream, &VhostUserMsg::new(SET_VRING_KICK, p).with_fd(dup))
    }

    pub fn set_vring_call(&self, index: u32, fd: RawFd) -> std::io::Result<()> {
        let mut p = Vec::new();
        p.extend_from_slice(&index.to_le_bytes());
        p.extend_from_slice(&0u32.to_le_bytes());
        // SAFETY: fd is a live fd owned by the caller; dup returns a new owned fd or -1.
        let dup = unsafe { libc::dup(fd) };
        if dup < 0 {
            return Err(std::io::Error::last_os_error());
        }
        send_msg(&self.stream, &VhostUserMsg::new(SET_VRING_CALL, p).with_fd(dup))
    }

    pub fn set_vring_enable(&self, index: u32, enable: bool) -> std::io::Result<()> {
        let mut p = Vec::new();
        p.extend_from_slice(&index.to_le_bytes());
        p.extend_from_slice(&(enable as u32).to_le_bytes());
        self.send_acked(VhostUserMsg::new(SET_VRING_ENABLE, p))
    }

    pub fn set_status(&self, status: u8) -> std::io::Result<()> {
        send_msg(&self.stream, &VhostUserMsg::new(SET_STATUS, vec![status]))
    }

    /// True when the back-end negotiated `VHOST_USER_PROTOCOL_F_REPLY_ACK`.
    pub fn reply_ack(&self) -> bool {
        self.protocol_features & PROTOCOL_F_REPLY_ACK != 0
    }

    /// Send a request that expects an ack when `REPLY_ACK` was negotiated: sets the NEED_REPLY flag,
    /// then reads the reply and checks its 4-byte errno payload. Without `REPLY_ACK`, sends the
    /// request as-is (fire and forget), matching QEMU.
    fn send_acked(&self, msg: VhostUserMsg) -> std::io::Result<()> {
        if !self.reply_ack() {
            return send_msg(&self.stream, &msg);
        }
        let mut m = msg;
        m.flags |= NEED_REPLY_MASK;
        send_msg(&self.stream, &m)?;
        let reply = self.get_reply()?;
        if !reply.is_reply() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "vhost-user: expected ack reply",
            ));
        }
        if reply.payload.len() >= 4 {
            let errno = u32::from_le_bytes([reply.payload[0], reply.payload[1], reply.payload[2], reply.payload[3]]);
            if errno != 0 {
                return Err(std::io::Error::from_raw_os_error(errno as i32));
            }
        }
        Ok(())
    }

    /// Ask the back-end for the current `last_avail_idx` of queue `index`.
    pub fn get_vring_base(&self, index: u32) -> std::io::Result<u32> {
        let r = self.request(GET_VRING_BASE, index.to_le_bytes().to_vec())?;
        let payload = r.payload;
        // struct vhost_vring_state { u32 index; u32 num; }
        if payload.len() >= 8 {
            Ok(u32::from_le_bytes([payload[4], payload[5], payload[6], payload[7]]))
        } else {
            Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "vhost-user: short GET_VRING_BASE reply",
            ))
        }
    }

    /// Hand the back-end an error eventfd (written when the back-end hits a vring error).
    pub fn set_vring_err(&self, index: u32, fd: RawFd) -> std::io::Result<()> {
        let mut p = Vec::new();
        p.extend_from_slice(&index.to_le_bytes());
        p.extend_from_slice(&0u32.to_le_bytes());
        // SAFETY: fd is a live fd owned by the caller; dup returns a new owned fd or -1.
        let dup = unsafe { libc::dup(fd) };
        if dup < 0 {
            return Err(std::io::Error::last_os_error());
        }
        send_msg(&self.stream, &VhostUserMsg::new(SET_VRING_ERR, p).with_fd(dup))
    }

    /// Release ownership (back-end resets device state).
    pub fn reset_owner(&self) -> std::io::Result<()> {
        send_msg(&self.stream, &VhostUserMsg::new(RESET_OWNER, Vec::new()))
    }

    /// Query the back-end's current device status (0 on error / unsupported).
    pub fn get_status(&self) -> std::io::Result<u8> {
        let r = self.request(GET_STATUS, Vec::new())?;
        Ok(r.payload.first().copied().unwrap_or(0))
    }

    /// Fetch the device config bytes from the back-end (`PROTOCOL_F_CONFIG`).
    pub fn get_config(&self, size: usize) -> std::io::Result<Vec<u8>> {
        let mut p = Vec::new();
        p.extend_from_slice(&(size as u32).to_le_bytes());
        p.extend_from_slice(&0u32.to_le_bytes());
        p.extend_from_slice(&0u32.to_le_bytes());
        p.extend_from_slice(&0u32.to_le_bytes());
        p.extend_from_slice(&(size as u32).to_le_bytes());
        let r = self.request(GET_CONFIG, p)?;
        Ok(r.payload)
    }

    /// Push the device config bytes to the back-end (`PROTOCOL_F_CONFIG`).
    pub fn set_config(&self, data: &[u8]) -> std::io::Result<()> {
        let mut p = Vec::new();
        p.extend_from_slice(&(data.len() as u32).to_le_bytes());
        p.extend_from_slice(&0u32.to_le_bytes());
        p.extend_from_slice(&0u32.to_le_bytes());
        p.extend_from_slice(&0u32.to_le_bytes());
        p.extend_from_slice(&(data.len() as u32).to_le_bytes());
        p.extend_from_slice(data);
        self.send_acked(VhostUserMsg::new(SET_CONFIG, p))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;

    fn pair() -> (UnixStream, UnixStream) {
        let dir = std::env::temp_dir();
        let path = dir.join(format!("ehyp-vhu-test-{}-{}.sock", std::process::id(), rand_suffix()));
        let _ = std::fs::remove_file(&path);
        let l = UnixListener::bind(&path).unwrap();
        let c = UnixStream::connect(&path).unwrap();
        let (s, _) = l.accept().unwrap();
        let _ = std::fs::remove_file(&path);
        (c, s)
    }

    fn rand_suffix() -> u64 {
        use std::time::{SystemTime, UNIX_EPOCH};
        SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos() as u64
    }

    #[test]
    fn header_encoding_and_flags() {
        let m = VhostUserMsg::new(SET_FEATURES, 0x1234_5678_9abc_def0u64.to_le_bytes().to_vec());
        let h = encode_header(&m);
        assert_eq!(u32::from_le_bytes(h[0..4].try_into().unwrap()), SET_FEATURES);
        assert_eq!(u32::from_le_bytes(h[4..8].try_into().unwrap()) & VERSION_MASK, 1);
        assert_eq!(u32::from_le_bytes(h[8..12].try_into().unwrap()), 8);
        assert_eq!(m.u64_payload(), 0x1234_5678_9abc_def0);
        let mut r = VhostUserMsg::new(1, vec![]);
        r.flags |= REPLY_MASK;
        assert!(r.is_reply());
    }


    #[test]
    fn reply_ack_success_and_error() {
        let (client_s, server_s) = pair();
        let h = std::thread::spawn(move || {
            // First acked SET_VRING_ENABLE: reply 0.
            let m = recv_msg(&server_s).unwrap();
            assert_eq!(m.request, SET_VRING_ENABLE);
            assert_ne!(m.flags & NEED_REPLY_MASK, 0, "NEED_REPLY set");
            let mut r = VhostUserMsg::new(SET_VRING_ENABLE, 0u32.to_le_bytes().to_vec());
            r.flags |= REPLY_MASK;
            send_msg(&server_s, &r).unwrap();
            // Second acked SET_VRING_ENABLE: reply EINVAL (22).
            let m = recv_msg(&server_s).unwrap();
            assert_eq!(m.request, SET_VRING_ENABLE);
            let mut r = VhostUserMsg::new(SET_VRING_ENABLE, 22u32.to_le_bytes().to_vec());
            r.flags |= REPLY_MASK;
            send_msg(&server_s, &r).unwrap();
        });
        let mut c = VhostUserClient::from_stream(client_s);
        c.protocol_features = PROTOCOL_F_REPLY_ACK;
        c.set_vring_enable(0, true).unwrap();
        let err = c.set_vring_enable(0, false).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(22));
        h.join().unwrap();
    }

    #[test]
    fn vring_base_err_reset_owner_and_status_roundtrip() {
        let (client_s, server_s) = pair();
        let h = std::thread::spawn(move || {
            // GET_VRING_BASE(1) -> { index: 1, num: 37 }
            let m = recv_msg(&server_s).unwrap();
            assert_eq!(m.request, GET_VRING_BASE);
            let mut p = Vec::new();
            p.extend_from_slice(&1u32.to_le_bytes());
            p.extend_from_slice(&37u32.to_le_bytes());
            send_msg(&server_s, &VhostUserMsg::new(GET_VRING_BASE, p)).unwrap();
            // SET_VRING_ERR carries one fd
            let m = recv_msg(&server_s).unwrap();
            assert_eq!(m.request, SET_VRING_ERR);
            assert_eq!(m.fds.len(), 1);
            for fd in m.fds {
                // SAFETY: received fd is owned by us.
                unsafe { libc::close(fd) };
            }
            // RESET_OWNER
            let m = recv_msg(&server_s).unwrap();
            assert_eq!(m.request, RESET_OWNER);
            // GET_STATUS -> 0x0f
            let m = recv_msg(&server_s).unwrap();
            assert_eq!(m.request, GET_STATUS);
            send_msg(&server_s, &VhostUserMsg::new(GET_STATUS, vec![0x0f])).unwrap();
            // GET_CONFIG -> 8 bytes
            let m = recv_msg(&server_s).unwrap();
            assert_eq!(m.request, GET_CONFIG);
            send_msg(&server_s, &VhostUserMsg::new(GET_CONFIG, vec![1, 2, 3, 4, 5, 6, 7, 8])).unwrap();
            // SET_CONFIG
            let m = recv_msg(&server_s).unwrap();
            assert_eq!(m.request, SET_CONFIG);
            assert!(m.payload.ends_with(&[0xaa, 0xbb]));
        });
        let c = VhostUserClient::from_stream(client_s);
        assert_eq!(c.get_vring_base(1).unwrap(), 37);
        // eventfd for SET_VRING_ERR
        // SAFETY: eventfd returns a new fd or -1.
        let efd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
        assert!(efd >= 0);
        c.set_vring_err(1, efd).unwrap();
        // SAFETY: efd is ours.
        unsafe { libc::close(efd) };
        c.reset_owner().unwrap();
        assert_eq!(c.get_status().unwrap(), 0x0f);
        assert_eq!(c.get_config(8).unwrap(), vec![1, 2, 3, 4, 5, 6, 7, 8]);
        c.set_config(&[0xaa, 0xbb]).unwrap();
        h.join().unwrap();
    }

    #[test]
    fn handshake_and_vring_setup() {
        let (client_s, server_s) = pair();
        // Test back-end thread: answers GET_FEATURES / GET_PROTOCOL_FEATURES / GET_QUEUE_NUM,
        // records the vring config.
        let h = std::thread::spawn(move || {
            let mut got = Vec::new();
            // GET_FEATURES
            let m = recv_msg(&server_s).unwrap();
            assert_eq!(m.request, GET_FEATURES);
            send_msg(&server_s, &VhostUserMsg::u64_value(GET_FEATURES, 0x1_0000_0001)).unwrap();
            // SET_FEATURES, SET_OWNER
            let m = recv_msg(&server_s).unwrap();
            assert_eq!(m.request, SET_FEATURES);
            assert_eq!(m.u64_payload(), 0x1_0000_0001);
            let m = recv_msg(&server_s).unwrap();
            assert_eq!(m.request, SET_OWNER);
            // GET_PROTOCOL_FEATURES
            let m = recv_msg(&server_s).unwrap();
            assert_eq!(m.request, GET_PROTOCOL_FEATURES);
            send_msg(&server_s, &VhostUserMsg::u64_value(GET_PROTOCOL_FEATURES, PROTOCOL_F_MQ | PROTOCOL_F_REPLY_ACK)).unwrap();
            // SET_PROTOCOL_FEATURES
            let m = recv_msg(&server_s).unwrap();
            assert_eq!(m.request, SET_PROTOCOL_FEATURES);
            assert_eq!(m.u64_payload(), PROTOCOL_F_MQ | PROTOCOL_F_REPLY_ACK);
            // GET_QUEUE_NUM: reply payload is a u64 queue count (2 for net)
            let m = recv_msg(&server_s).unwrap();
            assert_eq!(m.request, GET_QUEUE_NUM);
            send_msg(&server_s, &VhostUserMsg::u64_value(GET_QUEUE_NUM, 2)).unwrap();
            // remaining setup messages: ack any request that asked for a reply
            loop {
                match recv_msg(&server_s) {
                    Ok(m) => {
                        if m.flags & NEED_REPLY_MASK != 0 {
                            let mut r = VhostUserMsg::new(m.request, 0u32.to_le_bytes().to_vec());
                            r.flags |= REPLY_MASK;
                            let _ = send_msg(&server_s, &r);
                        }
                        got.push(m);
                    }
                    Err(_) => break,
                }
            }
            got
        });
        let mut c = VhostUserClient::from_stream(client_s);
        c.negotiate().unwrap();
        assert_eq!(c.features, 0x1_0000_0001);
        assert_eq!(c.protocol_features, PROTOCOL_F_MQ | PROTOCOL_F_REPLY_ACK);
        assert_eq!(c.queue_num, 2);
        // memory table with a memfd
        let memfd = {
            // SAFETY: memfd_create returns a new fd or -1.
            let fd = unsafe { libc::syscall(libc::SYS_memfd_create, b"ehyp-vhu\0".as_ptr() as *const libc::c_char, 0u32) };
            fd as RawFd
        };
        assert!(memfd >= 0);
        let dupfd = {
            // SAFETY: memfd is a valid fd.
            unsafe { libc::dup(memfd) }
        };
        c.set_mem_table(&[MemRegion {
            guest_phys_addr: 0,
            memory_size: 0x1000_0000,
            userspace_addr: 0x7f00_0000_0000,
            fd: Some(dupfd),
        }])
        .unwrap();
        c.set_vring_num(0, 128).unwrap();
        c.set_vring_addr(&VringAddr {
            index: 0,
            desc_user_addr: 0x1000,
            used_user_addr: 0x3000,
            avail_user_addr: 0x2000,
            ..Default::default()
        })
        .unwrap();
        c.set_vring_base(0, 0).unwrap();
        let kick = unsafe { libc::dup(memfd) };
        c.set_vring_kick(0, kick).unwrap();
        let call = unsafe { libc::dup(memfd) };
        c.set_vring_call(0, call).unwrap();
        c.set_vring_enable(0, true).unwrap();
        c.set_status(0x0f).unwrap();
        drop(c);
        let got = h.join().unwrap();
        let reqs: Vec<u32> = got.iter().map(|m| m.request).collect();
        assert_eq!(
            reqs,
            vec![
                SET_MEM_TABLE,
                SET_VRING_NUM,
                SET_VRING_ADDR,
                SET_VRING_BASE,
                SET_VRING_KICK,
                SET_VRING_CALL,
                SET_VRING_ENABLE,
                SET_STATUS
            ]
        );
        // SET_MEM_TABLE carried one fd
        assert_eq!(got[0].fds.len(), 1);
        // SET_VRING_ADDR payload layout: index, flags, desc, used, avail, log
        let a = &got[2].payload;
        assert_eq!(u64::from_le_bytes(a[8..16].try_into().unwrap()), 0x1000);
        assert_eq!(u64::from_le_bytes(a[16..24].try_into().unwrap()), 0x3000);
        assert_eq!(u64::from_le_bytes(a[24..32].try_into().unwrap()), 0x2000);
        for m in got {
            for fd in m.fds {
                // SAFETY: fds received via SCM_RIGHTS are owned by us.
                unsafe { libc::close(fd) };
            }
        }
        // SAFETY: memfd is our fd.
        unsafe { libc::close(memfd) };
    }
}
