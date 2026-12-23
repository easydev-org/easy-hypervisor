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

use std::io::Read;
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
pub const IOTLB_MSG: u32 = 22;
pub const GET_CONFIG: u32 = 24;
pub const SET_CONFIG: u32 = 25;
pub const RESET_DEVICE: u32 = 34;
// NOTE: SET_STATUS is 39 and GET_STATUS is 40 (rust-vmm vhost `FrontendReq` / QEMU
// `VHOST_USER_SET_STATUS`); 40/41 was off by one.
pub const SET_STATUS: u32 = 39;
pub const GET_STATUS: u32 = 40;
pub const SET_DEVICE_STATE_FD: u32 = 42;
pub const CHECK_DEVICE_STATE: u32 = 43;
pub const GET_SHMEM_CONFIG: u32 = 44;

/// Back-end-initiated messages for shared memory regions (vhost-user spec).
pub const BACKEND_SHMEM_MAP: u32 = 9;
pub const BACKEND_SHMEM_UNMAP: u32 = 10;

/// Device-state transfer direction for `SET_DEVICE_STATE_FD` (QEMU VhostTransferStateDirection).
pub const DEVICE_STATE_SAVE: u32 = 0; // back-end writes its state to the fd
pub const DEVICE_STATE_LOAD: u32 = 1; // front-end writes the state to the fd
/// Transfer phase: device and all vrings are stopped.
pub const DEVICE_STATE_PHASE_STOPPED: u32 = 0;

// Backend-initiated messages (front-end reads these from the same socket; no reply expected).
pub const BACKEND_IOTLB_MSG: u32 = 1;
pub const BACKEND_CONFIG_CHANGE_MSG: u32 = 2;
pub const BACKEND_VRING_HOST_NOTIFIER_MSG: u32 = 3;
pub const BACKEND_VRING_CALL: u32 = 4;
pub const BACKEND_VRING_ERR: u32 = 5;

/// `struct vhost_iotlb_msg` type values (include/standard-headers/linux/vhost_types.h).
pub const VHOST_IOTLB_MISS: u8 = 1;
pub const VHOST_IOTLB_UPDATE: u8 = 2;
pub const VHOST_IOTLB_INVALIDATE: u8 = 3;
pub const VHOST_IOTLB_ACCESS_FAIL: u8 = 4;
/// `struct vhost_iotlb_msg` perm bits.
pub const VHOST_ACCESS_RO: u8 = 0x1;
pub const VHOST_ACCESS_WO: u8 = 0x2;
pub const VHOST_ACCESS_RW: u8 = 0x3;

// Protocol feature bits (QEMU include/hw/virtio/vhost-user.h enum VhostUserProtocolFeature).
pub const PROTOCOL_F_MQ: u64 = 1 << 0;
pub const PROTOCOL_F_REPLY_ACK: u64 = 1 << 3;
pub const PROTOCOL_F_BACKEND_REQ: u64 = 1 << 5;
pub const PROTOCOL_F_CONFIG: u64 = 1 << 9;
pub const PROTOCOL_F_RESET_DEVICE: u64 = 1 << 13;
pub const PROTOCOL_F_STATUS: u64 = 1 << 16;
pub const PROTOCOL_F_DEVICE_STATE: u64 = 1 << 19;
/// Back-end accepts guest-physical addresses in SET_MEM_TABLE / SET_VRING_ADDR (no HVA needed).
pub const PROTOCOL_F_GPA_ADDRESSES: u64 = 1 << 21;
/// Back-end supports VIRTIO shared memory regions (DAX): GET_SHMEM_CONFIG + SHMEM_MAP/UNMAP.
pub const PROTOCOL_F_SHMEM: u64 = 1 << 22;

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
    /// Offset of this region within the backing fd (0 for a single-region / independent fd).
    pub fd_offset: u64,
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

/// One VIRTIO shared memory region mapping requested by the back-end (`VHOST_USER_BACKEND_SHMEM_MAP`):
/// `struct VhostUserMMap { u8 shmid; u8 padding[7]; u64 fd_offset; u64 shm_offset; u64 len; u64 flags; }`
/// plus the fd the back-end passed (owned by the front-end; closed on unmap/reset).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShmemMap {
    pub shmid: u8,
    pub fd_offset: u64,
    pub shm_offset: u64,
    pub len: u64,
    pub flags: u64,
    pub fd: RawFd,
}

/// Parse a `VhostUserMMap` payload (40 bytes) into a [`ShmemMap`]; `fd` is the attached descriptor.
pub fn parse_shmem_map(payload: &[u8], fd: RawFd) -> Option<ShmemMap> {
    if payload.len() < 40 {
        return None;
    }
    let g = |o: usize| u64::from_le_bytes(payload[o..o + 8].try_into().unwrap());
    Some(ShmemMap {
        shmid: payload[0],
        fd_offset: g(8),
        shm_offset: g(16),
        len: g(24),
        flags: g(32),
        fd,
    })
}

/// State shared between the control-plane client and its background reader thread: back-end
/// initiated messages (`CONFIG_CHANGE`, `VRING_ERR`, ...) and connection loss are recorded here.
#[derive(Default)]
pub struct BackendShared {
    pub config_dirty: std::sync::atomic::AtomicBool,
    pub vring_err: std::sync::atomic::AtomicU64,
    pub disconnected: std::sync::atomic::AtomicBool,
    /// Optional eventfd written by the reader thread to wake the VMM reactor on backend messages.
    pub notify_fd: std::sync::atomic::AtomicI32,
    /// Backend IOTLB misses / access failures: (iova, size, perm, is_access_fail).
    pub iotlb_faults: std::sync::Mutex<Vec<(u64, u64, u8, bool)>>,
    /// Request id the control plane is currently waiting a reply for (0 = none). Lets the reader
    /// treat a reply that lacks the REPLY flag as a reply when its id matches (some simple back-ends
    /// answer GET_FEATURES/GET_QUEUE_NUM without setting REPLY).
    pub pending_req: std::sync::atomic::AtomicU32,
    /// Shared-memory region mappings requested by the back-end (SHMEM_MAP / SHMEM_UNMAP), in order.
    pub shmem_maps: std::sync::Mutex<Vec<ShmemMap>>,
    /// Shared-memory regions the back-end asked to unmap since the last drain.
    pub shmem_unmapped: std::sync::Mutex<Vec<ShmemMap>>,
    /// Number of SHMEM_UNMAP messages processed (diagnostic).
    pub shmem_unmaps: std::sync::atomic::AtomicU64,
}

impl BackendShared {
    fn notify(&self) {
        let fd = self.notify_fd.load(std::sync::atomic::Ordering::Relaxed);
        if fd >= 0 {
            let one = 1u64.to_ne_bytes();
            // SAFETY: fd is an eventfd owned by the front-end device (valid while shared).
            unsafe { libc::write(fd, one.as_ptr() as *const _, 8) };
        }
    }
}

/// Front-end client speaking vhost-user to a back-end. A background reader thread owns the receive
/// side of the socket: it routes reply messages to waiters and handles backend-initiated messages
/// (config change / vring err) without blocking synchronous requests.
pub struct VhostUserClient {
    stream: std::sync::Arc<UnixStream>,
    /// Replies received by the reader thread, in arrival order.
    replies: std::sync::Arc<(std::sync::Mutex<std::collections::VecDeque<VhostUserMsg>>, std::sync::Condvar)>,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// Shared backend-message state (config change, vring error, disconnect).
    pub backend: std::sync::Arc<BackendShared>,
    reader: Option<std::thread::JoinHandle<()>>,
    /// Raw feature set reported by the back-end (GET_FEATURES).
    pub features: u64,
    /// Feature set actually negotiated with the back-end (GET_FEATURES & guest-offered).
    pub negotiated_features: u64,
    pub protocol_features: u64,
    pub queue_num: u32,
}

/// Parse a `struct VhostUserShMemConfig` reply: `u32 num_regions, u32 padding, u64 sizes[256]`.
pub fn parse_shmem_config(payload: &[u8]) -> Vec<u64> {
    if payload.len() < 8 {
        return Vec::new();
    }
    let n = u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]) as usize;
    let n = n.min(256).min((payload.len() - 8) / 8);
    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        let o = 8 + i * 8;
        out.push(u64::from_le_bytes(payload[o..o + 8].try_into().unwrap()));
    }
    out
}

/// Create an anonymous memfd for device-state transfer.
fn new_memfd(name: &str) -> Option<RawFd> {
    let c = std::ffi::CString::new(name).ok()?;
    // SAFETY: c is a valid C string; memfd_create returns a new fd or -1.
    let fd = unsafe { libc::syscall(libc::SYS_memfd_create, c.as_ptr(), libc::MFD_CLOEXEC) } as RawFd;
    if fd < 0 { None } else { Some(fd) }
}

impl VhostUserClient {
    pub fn connect(path: &str) -> std::io::Result<Self> {
        let stream = UnixStream::connect(path)?;
        Ok(Self::from_stream(stream))
    }

    pub fn from_stream(stream: UnixStream) -> Self {
        let stream = std::sync::Arc::new(stream);
        let replies = std::sync::Arc::new((
            std::sync::Mutex::new(std::collections::VecDeque::new()),
            std::sync::Condvar::new(),
        ));
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let backend = std::sync::Arc::new(BackendShared {
            notify_fd: std::sync::atomic::AtomicI32::new(-1),
            ..Default::default()
        });
        let reader = {
            let stream = stream.clone();
            let replies = replies.clone();
            let stop = stop.clone();
            let backend = backend.clone();
            std::thread::Builder::new()
                .name("vhost-user-reader".into())
                .spawn(move || {
                    loop {
                        if stop.load(std::sync::atomic::Ordering::Relaxed) {
                            break;
                        }
                        match recv_msg(&stream) {
                            Ok(m) if m.is_reply()
                                || (m.request
                                    == backend.pending_req.load(std::sync::atomic::Ordering::Acquire)
                                    && m.request != 0) =>
                            {
                                let (lock, cv) = &*replies;
                                lock.lock().unwrap_or_else(|e| e.into_inner()).push_back(m);
                                cv.notify_all();
                            }
                            Ok(m) => {
                                use std::sync::atomic::Ordering;
                                match m.request {
                                    BACKEND_CONFIG_CHANGE_MSG => {
                                        backend.config_dirty.store(true, Ordering::SeqCst);
                                    }
                                    BACKEND_VRING_ERR => {
                                        backend.vring_err.fetch_add(1, Ordering::SeqCst);
                                    }
                                    BACKEND_IOTLB_MSG => {
                                        // struct vhost_iotlb_msg: iova(8) size(8) uaddr(8) perm(1) type(1)
                                        if m.payload.len() >= 26 {
                                            let g = |o: usize| u64::from_le_bytes([
                                                m.payload[o], m.payload[o + 1], m.payload[o + 2], m.payload[o + 3],
                                                m.payload[o + 4], m.payload[o + 5], m.payload[o + 6], m.payload[o + 7],
                                            ]);
                                            let iova = g(0);
                                            let size = g(8);
                                            let perm = m.payload[24];
                                            let typ = m.payload[25];
                                            let is_fail = typ == VHOST_IOTLB_ACCESS_FAIL;
                                            if typ == VHOST_IOTLB_MISS || is_fail {
                                                backend
                                                    .iotlb_faults
                                                    .lock()
                                                    .unwrap_or_else(|e| e.into_inner())
                                                    .push((iova, size, perm, is_fail));
                                                tracing::warn!(
                                                    iova = format!("{iova:#x}"),
                                                    size,
                                                    typ,
                                                    "vhost-user: backend IOTLB fault"
                                                );
                                            }
                                        }
                                        // Backend IOTLB messages may request a reply (reply_ack); the
                                        // backend sets NEED_REPLY. Reply with errno 0 when asked.
                                        if m.flags & NEED_REPLY_MASK != 0 {
                                            let mut r = VhostUserMsg::new(BACKEND_IOTLB_MSG, 0u32.to_le_bytes().to_vec());
                                            r.flags |= REPLY_MASK;
                                            let _ = send_msg(stream.as_ref(), &r);
                                        }
                                    }
                                    BACKEND_SHMEM_MAP => {
                                        // One fd attached; record the mapping (the transport decides how
                                        // to expose the region to the guest).
                                        let fd = m.fds.first().copied().unwrap_or(-1);
                                        if let Some(mut sm) = parse_shmem_map(&m.payload, fd) {
                                            if sm.fd < 0 {
                                                sm.fd = -1;
                                            }
                                            tracing::info!(
                                                shmid = sm.shmid,
                                                shm_offset = format!("{:#x}", sm.shm_offset),
                                                len = format!("{:#x}", sm.len),
                                                "vhost-user: back-end SHMEM_MAP"
                                            );
                                            backend
                                                .shmem_maps
                                                .lock()
                                                .unwrap_or_else(|e| e.into_inner())
                                                .push(sm);
                                        }
                                        if m.flags & NEED_REPLY_MASK != 0 {
                                            let mut r = VhostUserMsg::u64_value(BACKEND_SHMEM_MAP, 0);
                                            r.flags |= REPLY_MASK;
                                            let _ = send_msg(stream.as_ref(), &r);
                                        }
                                    }
                                    BACKEND_SHMEM_UNMAP => {
                                        if let Some(sm) = parse_shmem_map(&m.payload, -1) {
                                            let mut maps = backend
                                                .shmem_maps
                                                .lock()
                                                .unwrap_or_else(|e| e.into_inner());
                                            if let Some(pos) = maps.iter().position(|x| {
                                                x.shmid == sm.shmid
                                                    && x.shm_offset == sm.shm_offset
                                                    && x.len == sm.len
                                            }) {
                                                let old = maps.remove(pos);
                                                if old.fd >= 0 {
                                                    // SAFETY: fd was received by this reader thread.
                                                    unsafe { libc::close(old.fd) };
                                                }
                                            }
                                            backend
                                                .shmem_unmapped
                                                .lock()
                                                .unwrap_or_else(|e| e.into_inner())
                                                .push(ShmemMap { fd: -1, ..sm });
                                            backend.shmem_unmaps.fetch_add(1, Ordering::SeqCst);
                                        }
                                        if m.flags & NEED_REPLY_MASK != 0 {
                                            let mut r = VhostUserMsg::u64_value(BACKEND_SHMEM_UNMAP, 0);
                                            r.flags |= REPLY_MASK;
                                            let _ = send_msg(stream.as_ref(), &r);
                                        }
                                    }
                                    BACKEND_VRING_CALL | BACKEND_VRING_HOST_NOTIFIER_MSG => {
                                        tracing::debug!(req = m.request, "vhost-user: backend message");
                                    }
                                    other => {
                                        tracing::debug!(req = other, "vhost-user: unknown backend message");
                                    }
                                }
                                backend.notify();
                            }
                            Err(_) => {
                                backend.disconnected.store(true, std::sync::atomic::Ordering::SeqCst);
                                let (lock, cv) = &*replies;
                                let _g = lock.lock().unwrap_or_else(|e| e.into_inner());
                                cv.notify_all();
                                // Release the read half on our Arc clone; dropping `self` closes the
                                // last reference once the owner is gone.
                                drop(_g);
                                break;
                            }
                        }
                    }
                })
                .ok()
        };
        VhostUserClient {
            stream,
            replies,
            stop,
            backend,
            reader,
            features: 0,
            negotiated_features: 0,
            protocol_features: 0,
            queue_num: 0,
        }
    }

    fn get_reply(&self) -> std::io::Result<VhostUserMsg> {
        use std::sync::atomic::Ordering;
        let (lock, cv) = &*self.replies;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let mut q = lock.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if let Some(m) = q.pop_front() {
                return Ok(m);
            }
            if self.backend.disconnected.load(Ordering::SeqCst) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "vhost-user: back-end disconnected",
                ));
            }
            let now = std::time::Instant::now();
            if now >= deadline {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "vhost-user: reply timed out",
                ));
            }
            let (g, _) = cv
                .wait_timeout(q, deadline - now)
                .unwrap_or_else(|e| e.into_inner());
            q = g;
        }
    }

    /// Send a request and wait for its reply.
    pub fn request(&self, req: u32, payload: Vec<u8>) -> std::io::Result<VhostUserMsg> {
        self.backend
            .pending_req
            .store(req, std::sync::atomic::Ordering::Release);
        let r = send_msg(self.stream.as_ref(), &VhostUserMsg::new(req, payload))
            .and_then(|_| self.get_reply());
        self.backend
            .pending_req
            .store(0, std::sync::atomic::Ordering::Release);
        r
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
        send_msg(self.stream.as_ref(), &VhostUserMsg::new(SET_OWNER, Vec::new()))?;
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
            p.extend_from_slice(&r.fd_offset.to_le_bytes());
            if let Some(fd) = r.fd {
                fds.push(fd);
            }
        }
        let mut m = VhostUserMsg::new(SET_MEM_TABLE, p);
        m.fds = fds;
        // Note: when REPLY_ACK is enabled the fds travel on the request; send_acked reads the reply.
        if !self.reply_ack() {
            return send_msg(self.stream.as_ref(), &m);
        }
        m.flags |= NEED_REPLY_MASK;
        self.backend
            .pending_req
            .store(SET_MEM_TABLE, std::sync::atomic::Ordering::Release);
        let r = send_msg(self.stream.as_ref(), &m).and_then(|_| self.get_reply());
        self.backend
            .pending_req
            .store(0, std::sync::atomic::Ordering::Release);
        let reply = r?;
        if reply.payload.len() >= 4 {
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
        send_msg(self.stream.as_ref(), &VhostUserMsg::new(SET_VRING_NUM, p))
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
        send_msg(self.stream.as_ref(), &VhostUserMsg::new(SET_VRING_BASE, p))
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
        send_msg(self.stream.as_ref(), &VhostUserMsg::new(SET_VRING_KICK, p).with_fd(dup))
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
        send_msg(self.stream.as_ref(), &VhostUserMsg::new(SET_VRING_CALL, p).with_fd(dup))
    }

    pub fn set_vring_enable(&self, index: u32, enable: bool) -> std::io::Result<()> {
        let mut p = Vec::new();
        p.extend_from_slice(&index.to_le_bytes());
        p.extend_from_slice(&(enable as u32).to_le_bytes());
        self.send_acked(VhostUserMsg::new(SET_VRING_ENABLE, p))
    }

    /// SET_STATUS: qemu sends the status as a u64 payload (`vhost_user_set_u64`), not a single byte.
    /// A 1-byte payload makes real back-ends (virtiofsd) reject the message as InvalidMessage and
    /// drop the connection.
    /// Callers must check [`Self::supports_status`] first: a back-end that did not negotiate
    /// `PROTOCOL_F_STATUS` (e.g. virtiofsd) rejects the message as InvalidMessage.
    pub fn set_status(&self, status: u8) -> std::io::Result<()> {
        send_msg(
            self.stream.as_ref(),
            &VhostUserMsg::u64_value(SET_STATUS, status as u64),
        )
    }

    /// True when the back-end negotiated `PROTOCOL_F_GPA_ADDRESSES` (addresses in SET_MEM_TABLE /
    /// SET_VRING_ADDR are guest-physical, not host virtual).
    pub fn gpa_addresses(&self) -> bool {
        self.protocol_features & PROTOCOL_F_GPA_ADDRESSES != 0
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
            return send_msg(self.stream.as_ref(), &msg);
        }
        let mut m = msg;
        m.flags |= NEED_REPLY_MASK;
        self.backend
            .pending_req
            .store(m.request, std::sync::atomic::Ordering::Release);
        let r = send_msg(self.stream.as_ref(), &m).and_then(|_| self.get_reply());
        self.backend
            .pending_req
            .store(0, std::sync::atomic::Ordering::Release);
        let reply = r?;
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
        send_msg(self.stream.as_ref(), &VhostUserMsg::new(SET_VRING_ERR, p).with_fd(dup))
    }

    /// Release ownership (back-end resets device state). Legacy: modern back-ends (virtiofsd)
    /// reject `VHOST_USER_RESET_OWNER`; prefer [`Self::set_status`]/[`Self::reset_device`] when the
    /// corresponding protocol feature was negotiated.
    pub fn reset_owner(&self) -> std::io::Result<()> {
        send_msg(self.stream.as_ref(), &VhostUserMsg::new(RESET_OWNER, Vec::new()))
    }

    /// True when the back-end negotiated `PROTOCOL_F_STATUS` (SET_STATUS/GET_STATUS valid).
    pub fn supports_status(&self) -> bool {
        self.protocol_features & PROTOCOL_F_STATUS != 0
    }

    /// True when the back-end negotiated `PROTOCOL_F_RESET_DEVICE` (RESET_DEVICE valid).
    pub fn supports_reset_device(&self) -> bool {
        self.protocol_features & PROTOCOL_F_RESET_DEVICE != 0
    }

    /// Ask the back-end to reset its device state (`VHOST_USER_RESET_DEVICE`). Only valid when
    /// `PROTOCOL_F_RESET_DEVICE` was negotiated; otherwise returns `ENOSYS` like QEMU.
    pub fn reset_device(&self) -> std::io::Result<()> {
        if !self.supports_reset_device() {
            return Err(std::io::Error::from_raw_os_error(libc::ENOSYS));
        }
        send_msg(self.stream.as_ref(), &VhostUserMsg::new(RESET_DEVICE, Vec::new()))
    }

    /// Drain the shared-memory mappings requested by the back-end since the last call.
    pub fn take_shmem_maps(&self) -> Vec<ShmemMap> {
        std::mem::take(&mut *self.backend.shmem_maps.lock().unwrap_or_else(|e| e.into_inner()))
    }

    /// Drain the shared-memory regions the back-end asked to unmap since the last call.
    pub fn take_shmem_unmaps(&self) -> Vec<ShmemMap> {
        std::mem::take(&mut *self.backend.shmem_unmapped.lock().unwrap_or_else(|e| e.into_inner()))
    }

    /// Query the back-end's VIRTIO shared memory regions (`PROTOCOL_F_SHMEM`): returns the sizes of
    /// each region (index = shmid), or an empty vec when unsupported. Used by vhost-user-fs DAX.
    pub fn get_shmem_config(&self) -> Vec<u64> {
        if self.protocol_features & PROTOCOL_F_SHMEM == 0 {
            return Vec::new();
        }
        let Ok(r) = self.request(GET_SHMEM_CONFIG, Vec::new()) else {
            return Vec::new();
        };
        parse_shmem_config(&r.payload)
    }

    /// Save the back-end's internal device state (`PROTOCOL_F_DEVICE_STATE`): pass a memfd via
    /// `SET_DEVICE_STATE_FD(SAVE, STOPPED)`, wait for the ack, then read the bytes written to it.
    /// Returns None when the back-end does not support DEVICE_STATE or fails.
    pub fn save_device_state(&self) -> Option<Vec<u8>> {
        if self.protocol_features & PROTOCOL_F_DEVICE_STATE == 0 {
            return None;
        }
        let fd = new_memfd("vhost-user-state")?;
        let mut p = Vec::new();
        p.extend_from_slice(&DEVICE_STATE_SAVE.to_le_bytes());
        p.extend_from_slice(&DEVICE_STATE_PHASE_STOPPED.to_le_bytes());
        let mut msg = VhostUserMsg::new(SET_DEVICE_STATE_FD, p);
        let dup = unsafe { libc::dup(fd) };
        if dup < 0 {
            unsafe { libc::close(fd) };
            return None;
        }
        msg.fds.push(dup);
        if self.reply_ack() {
            msg.flags |= NEED_REPLY_MASK;
        }
        self.backend.pending_req.store(SET_DEVICE_STATE_FD, std::sync::atomic::Ordering::Release);
        let r = send_msg(self.stream.as_ref(), &msg);
        let mut ok = r.is_ok();
        if ok && self.reply_ack() {
            ok = match self.get_reply() {
                Ok(reply) => reply.payload.len() < 4
                    || u32::from_le_bytes([reply.payload[0], reply.payload[1], reply.payload[2], reply.payload[3]]) == 0,
                Err(_) => false,
            };
        }
        self.backend.pending_req.store(0, std::sync::atomic::Ordering::Release);
        if !ok {
            unsafe { libc::close(fd) };
            return None;
        }
        // The back-end wrote its state into the memfd; read from offset 0 to EOF.
        let mut out = Vec::new();
        let mut off = 0usize;
        loop {
            let mut buf = [0u8; 65536];
            let n = unsafe { libc::pread(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), off as libc::off_t) };
            if n <= 0 {
                break;
            }
            out.extend_from_slice(&buf[..n as usize]);
            off += n as usize;
            if out.len() > (64 << 20) {
                break;
            }
        }
        unsafe { libc::close(fd) };
        Some(out)
    }

    /// Restore the back-end's internal device state (`PROTOCOL_F_DEVICE_STATE`): write `data` to a
    /// memfd and pass it via `SET_DEVICE_STATE_FD(LOAD, STOPPED)`, then `CHECK_DEVICE_STATE`.
    pub fn load_device_state(&self, data: &[u8]) -> bool {
        if self.protocol_features & PROTOCOL_F_DEVICE_STATE == 0 {
            return false;
        }
        let Some(fd) = new_memfd("vhost-user-state") else { return false };
        let mut off = 0usize;
        while off < data.len() {
            let n = unsafe {
                libc::pwrite(
                    fd,
                    data[off..].as_ptr() as *const libc::c_void,
                    data.len() - off,
                    off as libc::off_t,
                )
            };
            if n <= 0 {
                unsafe { libc::close(fd) };
                return false;
            }
            off += n as usize;
        }
        let mut p = Vec::new();
        p.extend_from_slice(&DEVICE_STATE_LOAD.to_le_bytes());
        p.extend_from_slice(&DEVICE_STATE_PHASE_STOPPED.to_le_bytes());
        let mut msg = VhostUserMsg::new(SET_DEVICE_STATE_FD, p);
        let dup = unsafe { libc::dup(fd) };
        if dup < 0 {
            unsafe { libc::close(fd) };
            return false;
        }
        msg.fds.push(dup);
        if self.reply_ack() {
            msg.flags |= NEED_REPLY_MASK;
        }
        self.backend.pending_req.store(SET_DEVICE_STATE_FD, std::sync::atomic::Ordering::Release);
        let mut ok = send_msg(self.stream.as_ref(), &msg).is_ok();
        if ok && self.reply_ack() {
            ok = match self.get_reply() {
                Ok(reply) => reply.payload.len() < 4
                    || u32::from_le_bytes([reply.payload[0], reply.payload[1], reply.payload[2], reply.payload[3]]) == 0,
                Err(_) => false,
            };
        }
        self.backend.pending_req.store(0, std::sync::atomic::Ordering::Release);
        unsafe { libc::close(fd) };
        if !ok {
            return false;
        }
        // CHECK_DEVICE_STATE reports any error during the transfer (0 = ok).
        if let Ok(reply) = self.request(CHECK_DEVICE_STATE, Vec::new()) {
            if reply.payload.len() >= 4 {
                let errno = u32::from_le_bytes([reply.payload[0], reply.payload[1], reply.payload[2], reply.payload[3]]);
                if errno != 0 {
                    return false;
                }
            }
        }
        true
    }

    /// Send a `VHOST_USER_IOTLB_MSG` update/invalidate for a mapping. Payload is
    /// `struct vhost_iotlb_msg` padded to 32 bytes (iova, size, uaddr, perm, type).
    pub fn send_iotlb(
        &self,
        iova: u64,
        size: u64,
        uaddr: u64,
        perm: u8,
        typ: u8,
    ) -> std::io::Result<()> {
        let mut p = vec![0u8; 32];
        p[0..8].copy_from_slice(&iova.to_le_bytes());
        p[8..16].copy_from_slice(&size.to_le_bytes());
        p[16..24].copy_from_slice(&uaddr.to_le_bytes());
        p[24] = perm;
        p[25] = typ;
        let mut msg = VhostUserMsg::new(IOTLB_MSG, p);
        if self.reply_ack() {
            msg.flags |= NEED_REPLY_MASK;
        }
        self.backend
            .pending_req
            .store(IOTLB_MSG, std::sync::atomic::Ordering::Release);
        let r = if self.reply_ack() {
            send_msg(self.stream.as_ref(), &msg)
                .and_then(|_| self.get_reply())
                .and_then(|reply| {
                    if reply.payload.len() >= 4 {
                        let errno = u32::from_le_bytes([
                            reply.payload[0], reply.payload[1], reply.payload[2], reply.payload[3],
                        ]);
                        if errno != 0 {
                            return Err(std::io::Error::from_raw_os_error(errno as i32));
                        }
                    }
                    Ok(())
                })
        } else {
            send_msg(self.stream.as_ref(), &msg)
        };
        self.backend
            .pending_req
            .store(0, std::sync::atomic::Ordering::Release);
        r
    }

    /// Query the back-end's current device status (0 on error / unsupported).
    pub fn get_status(&self) -> std::io::Result<u8> {
        let r = self.request(GET_STATUS, Vec::new())?;
        // qemu sends/receives GET_STATUS as u64; accept a short legacy reply too.
        if r.payload.len() >= 8 {
            Ok(r.u64_payload() as u8)
        } else {
            Ok(r.payload.first().copied().unwrap_or(0))
        }
    }

    /// Fetch device config bytes at `offset` (`PROTOCOL_F_CONFIG`). Request payload is
    /// `struct vhost_user_config { u32 offset; u32 size; u32 flags; }`; the reply is the same header
    /// followed by the config data (QEMU `vhost_user_get_config`).
    pub fn get_config(&self, offset: u32, size: u32) -> std::io::Result<Vec<u8>> {
        let mut p = Vec::new();
        p.extend_from_slice(&offset.to_le_bytes());
        p.extend_from_slice(&size.to_le_bytes());
        p.extend_from_slice(&0u32.to_le_bytes());
        let r = self.request(GET_CONFIG, p)?;
        if r.payload.len() < 12 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "vhost-user: short GET_CONFIG reply",
            ));
        }
        Ok(r.payload[12..].to_vec())
    }

    /// Push device config bytes at `offset` to the back-end (`PROTOCOL_F_CONFIG`).
    pub fn set_config(&self, offset: u32, data: &[u8]) -> std::io::Result<()> {
        let mut p = Vec::new();
        p.extend_from_slice(&offset.to_le_bytes());
        p.extend_from_slice(&(data.len() as u32).to_le_bytes());
        p.extend_from_slice(&1u32.to_le_bytes()); // VHOST_USER_CONFIG_WRITABLE
        p.extend_from_slice(data);
        self.send_acked(VhostUserMsg::new(SET_CONFIG, p))
    }
}


impl Drop for VhostUserClient {
    fn drop(&mut self) {
        use std::os::unix::io::AsRawFd;
        self.stop.store(true, std::sync::atomic::Ordering::SeqCst);
        // Wake the reader thread out of recvmsg and release its clone of the socket.
        // SAFETY: stream fd is live for the duration of self.
        unsafe { libc::shutdown(self.stream.as_raw_fd(), libc::SHUT_RDWR) };
        if let Some(h) = self.reader.take() {
            let _ = h.join();
        }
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
    fn backend_initiated_config_change_and_vring_err() {
        let (client_s, server_s) = pair();
        let c = VhostUserClient::from_stream(client_s);
        // Backend sends a config-change message, then a vring error, then closes.
        let mut m = VhostUserMsg::new(BACKEND_CONFIG_CHANGE_MSG, Vec::new());
        m.flags = 1;
        send_msg(&server_s, &m).unwrap();
        let mut m = VhostUserMsg::new(BACKEND_VRING_ERR, 0u32.to_le_bytes().to_vec());
        m.flags = 1;
        send_msg(&server_s, &m).unwrap();
        // Wait for the reader thread to process both.
        let mut ok = false;
        for _ in 0..200 {
            if c.backend.config_dirty.load(std::sync::atomic::Ordering::SeqCst)
                && c.backend.vring_err.load(std::sync::atomic::Ordering::SeqCst) == 1
            {
                ok = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert!(ok, "backend messages processed");
        assert!(!c.backend.disconnected.load(std::sync::atomic::Ordering::SeqCst));
        drop(server_s);
        let mut disc = false;
        for _ in 0..200 {
            if c.backend.disconnected.load(std::sync::atomic::Ordering::SeqCst) {
                disc = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert!(disc, "disconnect observed");
    }

    #[test]
    fn request_fails_fast_when_backend_disconnects() {
        let (client_s, server_s) = pair();
        let c = VhostUserClient::from_stream(client_s);
        drop(server_s);
        std::thread::sleep(std::time::Duration::from_millis(50));
        let err = c.get_status().unwrap_err();
        assert!(err.kind() == std::io::ErrorKind::UnexpectedEof || err.kind() == std::io::ErrorKind::BrokenPipe,
            "expected EOF/broken pipe, got {err:?}");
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
            send_msg(&server_s, &VhostUserMsg::u64_value(GET_STATUS, 0x0f)).unwrap();
            // GET_CONFIG -> VhostUserConfig header + 8 data bytes
            let m = recv_msg(&server_s).unwrap();
            assert_eq!(m.request, GET_CONFIG);
            let mut p = Vec::new();
            p.extend_from_slice(&0u32.to_le_bytes());
            p.extend_from_slice(&8u32.to_le_bytes());
            p.extend_from_slice(&0u32.to_le_bytes());
            p.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
            send_msg(&server_s, &VhostUserMsg::new(GET_CONFIG, p)).unwrap();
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
        assert_eq!(c.get_config(0, 8).unwrap(), vec![1, 2, 3, 4, 5, 6, 7, 8]);
        c.set_config(0, &[0xaa, 0xbb]).unwrap();
        h.join().unwrap();
    }

    #[test]
    fn reset_device_and_status_feature_gating() {
        let (client_s, server_s) = pair();
        let h = std::thread::spawn(move || {
            // SET_STATUS carries an 8-byte u64 payload, not a single byte.
            let m = recv_msg(&server_s).unwrap();
            assert_eq!(m.request, SET_STATUS);
            assert_eq!(m.payload.len(), 8);
            assert_eq!(m.u64_payload(), 0x0f);
            // RESET_DEVICE carries no payload.
            let m = recv_msg(&server_s).unwrap();
            assert_eq!(m.request, RESET_DEVICE);
            assert!(m.payload.is_empty());
        });
        let c = VhostUserClient::from_stream(client_s);
        assert!(!c.supports_status());
        assert!(!c.supports_reset_device());
        assert_eq!(c.reset_device().unwrap_err().raw_os_error(), Some(libc::ENOSYS));
        let mut c = c;
        c.protocol_features = PROTOCOL_F_STATUS | PROTOCOL_F_RESET_DEVICE;
        assert!(c.supports_status());
        assert!(c.supports_reset_device());
        c.set_status(0x0f).unwrap();
        c.reset_device().unwrap();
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
            fd_offset: 0,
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
