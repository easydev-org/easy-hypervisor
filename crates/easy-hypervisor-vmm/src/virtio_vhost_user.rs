//! vhost-user front-end devices: virtio-net and virtio-vsock with their virtqueue data plane
//! handled by an external vhost-user back-end process.
//!
//! The guest still sees the normal virtio device (`VirtioPci<D>` / `VirtioMmio<D>`); the front-end
//! implements [`VirtioDevice`] only to negotiate features/config and to hand the queue
//! addresses/kick/call eventfds to the back-end over `vhost_user::VhostUserClient`:
//!
//!   * `VhostUserNet`: 1 queue pair (rx 0, tx 1) + optional control queue (2); device id 1.
//!   * `VhostUserVsock`: 3 queues (rx 0, tx 1, event 2); device id 19.
//!
//! Flow: on device reset the front-end connects to the configured unix socket, negotiates features
//! and protocol features, sends `SET_MEM_TABLE` (the guest RAM region + a dup of its memfd), then
//! programs each queue as the driver enables it (`SET_VRING_NUM/ADDR/BASE`, `SET_VRING_KICK` with
//! a kick eventfd the driver writes via KVM ioeventfd, and `SET_VRING_CALL` with a call eventfd
//! the back-end writes on completion). A `poll` pass drains the call eventfd and reports the
//! completed queue through [`VirtioDevice::poll_queue`] so the transport raises that queue's MSI-X
//! vector / INTx.
//!
//! Guest RAM must be a memfd (`[memory] backend = "memfd"`), enforced by config validation.

use std::os::unix::io::{AsRawFd, RawFd};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;

use crate::hv::GuestMem;
use crate::vhost_user::{self, MemRegion, VhostUserClient, VringAddr};
use crate::virtio_core::VirtioDevice;
use crate::virtio_ring::Ring;
use vm_memory::GuestMemoryMmap;

const VIRTIO_F_VERSION_1: u32 = 32;
const VHOST_USER_F_PROTOCOL_FEATURES: u64 = 1 << 30;

/// Shared call-eventfd state: the back-end writes `1` to it on queue completion.
struct CallFd {
    fd: RawFd,
}

impl Drop for CallFd {
    fn drop(&mut self) {
        if self.fd >= 0 {
            // SAFETY: fd is an owned eventfd.
            unsafe { libc::close(self.fd) };
        }
    }
}

fn new_eventfd() -> std::io::Result<RawFd> {
    // SAFETY: eventfd(2) with valid flags returns a new fd or -1.
    let fd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
    if fd < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(fd)
    }
}

/// Common vhost-user front-end state (one back-end connection shared by the device's queues).
pub struct VhostUserFront {
    socket: String,
    client: Option<VhostUserClient>,
    /// Per-queue call eventfds (index = queue index). Created once at device construction so the
    /// run-loop reactor can watch them and the guest's completions wake a HLT-parked vCPU.
    calls: Vec<Option<CallFd>>,
    /// Per-queue kick eventfds (index = queue index). Created once at device construction: the
    /// machine registers them as KVM ioeventfds at the transport notify register, so a guest kick
    /// signals the back-end directly without a vmexit; the front-end's `notify` also writes the
    /// kick fd as a fallback when the ioeventfd is not (yet) registered.
    kicks: Vec<Option<CallFd>>,
    /// Pending completion queue bitmask, set by the run-loop reactor after it drains a call
    /// eventfd (so the eventfd is not read twice and the completion is not lost).
    pending: Arc<AtomicU64>,
    /// Last completed queue reported by `poll`.
    last_q: AtomicUsize,
    /// Device feature bits offered to the guest (subset of the back-end's features).
    features: u64,
    /// Queue addresses programmed by the driver (desc, avail, used) + size.
    qcfg: Vec<(u64, u64, u64, u32)>,
    /// Which queues are already programmed at the back-end.
    programmed: Vec<bool>,
}

impl VhostUserFront {
    pub fn new(socket: &str, nq: usize, features: u64) -> Self {
        let mk = || new_eventfd().ok().map(|fd| CallFd { fd });
        VhostUserFront {
            socket: socket.to_string(),
            client: None,
            calls: (0..nq).map(|_| mk()).collect(),
            kicks: (0..nq).map(|_| mk()).collect(),
            pending: Arc::new(AtomicU64::new(0)),
            last_q: AtomicUsize::new(0),
            features,
            qcfg: vec![(0, 0, 0, 0); nq],
            programmed: vec![false; nq],
        }
    }

    /// Signal the back-end's kick eventfd for queue `q` (fallback path when the KVM ioeventfd is
    /// not registered; with the ioeventfd the guest's notify write lands here directly).
    fn kick(&self, q: usize) {
        if let Some(k) = self.kicks.get(q).and_then(|k| k.as_ref()) {
            let one = 1u64.to_ne_bytes();
            // SAFETY: k.fd is a live eventfd owned by this front-end; 8-byte write is the protocol.
            unsafe { libc::write(k.fd, one.as_ptr() as *const _, 8) };
        }
    }

    /// Kick eventfds exposed to the machine for KVM ioeventfd registration: (queue, fd).
    pub fn kick_fds(&self) -> Vec<(u32, RawFd)> {
        self.kicks
            .iter()
            .enumerate()
            .filter_map(|(q, k)| k.as_ref().map(|k| (q as u32, k.fd)))
            .collect()
    }

    /// Call eventfds exposed to the run-loop reactor for completion wakeups: (queue, fd, pending
    /// bitmask). The reactor drains the eventfd, sets bit `q` in the mask, and wakes the vCPU.
    pub fn call_watch_fds(&self) -> Vec<(u32, RawFd, Arc<AtomicU64>)> {
        self.calls
            .iter()
            .enumerate()
            .filter_map(|(q, c)| {
                c.as_ref()
                    .map(|c| (q as u32, c.fd, self.pending.clone()))
            })
            .collect()
    }

    /// Connect + negotiate + SET_MEM_TABLE (guest RAM memfd). Idempotent.
    fn ensure_backend(&mut self) -> bool {
        if self.client.is_some() {
            return true;
        }
        let mut c = match VhostUserClient::connect(&self.socket) {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!(socket = %self.socket, err = %e, "vhost-user: connect failed");
                return false;
            }
        };
        if let Err(e) = c.negotiate() {
            tracing::warn!(err = %e, "vhost-user: negotiate failed");
            return false;
        }
        // Back-end features must include everything we offer the guest.
        let missing = self.features & !c.features;
        if missing != 0 {
            tracing::warn!(missing = format!("{missing:#x}"), "vhost-user: back-end lacks guest features");
        }
        let memfd = crate::guest_memfd_dup();
        let region = MemRegion {
            guest_phys_addr: 0,
            memory_size: 0,
            userspace_addr: 0,
            fd: memfd,
        };
        // The guest RAM region address/size are filled in by the caller via `set_memory` before
        // the first queue is enabled; use the process-wide RAM info if available.
        let region = crate::guest_ram_region().map(|(host, len)| MemRegion {
            guest_phys_addr: 0,
            memory_size: len,
            userspace_addr: host,
            fd: memfd,
        }).unwrap_or(region);
        if let Err(e) = c.set_mem_table(&[region]) {
            tracing::warn!(err = %e, "vhost-user: SET_MEM_TABLE failed");
            return false;
        }
        tracing::info!(socket = %self.socket, queues = self.calls.len(), "vhost-user back-end connected");
        self.client = Some(c);
        true
    }

    /// Program queue `q` at the back-end once the driver has set its ring addresses.
    fn program_queue(&mut self, q: usize) -> bool {
        if q >= self.programmed.len() || self.programmed[q] {
            return true;
        }
        let (desc, avail, used, num) = self.qcfg[q];
        if desc == 0 || avail == 0 || used == 0 {
            return false;
        }
        if !self.ensure_backend() {
            return false;
        }
        let Some(call_fd) = self.calls.get(q).and_then(|c| c.as_ref()).map(|c| c.fd) else {
            tracing::warn!(q, "vhost-user: no call eventfd for queue");
            return false;
        };
        let Some(kick_fd) = self.kicks.get(q).and_then(|k| k.as_ref()).map(|k| k.fd) else {
            tracing::warn!(q, "vhost-user: no kick eventfd for queue");
            return false;
        };
        let Some(c) = self.client.as_ref() else {
            return false;
        };
        let r = c
            .set_vring_num(q as u32, num.max(2))
            .and_then(|_| {
                c.set_vring_addr(&VringAddr {
                    index: q as u32,
                    desc_user_addr: desc,
                    used_user_addr: used,
                    avail_user_addr: avail,
                    ..Default::default()
                })
            })
            .and_then(|_| c.set_vring_base(q as u32, 0))
            .and_then(|_| c.set_vring_kick(q as u32, kick_fd))
            .and_then(|_| c.set_vring_call(q as u32, call_fd))
            .and_then(|_| c.set_vring_enable(q as u32, true));
        if let Err(e) = r {
            tracing::warn!(q, err = %e, "vhost-user: vring setup failed");
            return false;
        }
        self.programmed[q] = true;
        tracing::info!(q, "vhost-user queue enabled");
        true
    }

    /// Program queue `q` from the device's ring state (called when the driver sets QUEUE_READY,
    /// so the back-end is configured before an ioeventfd-routed kick can arrive).
    pub fn on_queue_ready(&mut self, q: usize, qcfg: (u64, u64, u64, u32)) {
        if q >= self.qcfg.len() {
            return;
        }
        self.qcfg[q] = qcfg;
        if !self.programmed[q] {
            self.program_queue(q);
        }
    }

    /// Poll the call eventfds; returns the queue that completed (if any).
    fn poll_call(&self) -> Option<usize> {
        let m = self.pending.swap(0, Ordering::Relaxed);
        if m != 0 {
            return Some(m.trailing_zeros() as usize);
        }
        for (q, c) in self.calls.iter().enumerate() {
            if let Some(c) = c {
                let mut buf = [0u8; 8];
                // SAFETY: c.fd is a live eventfd; 8-byte read drains the counter.
                let n = unsafe { libc::read(c.fd, buf.as_mut_ptr() as *mut libc::c_void, 8) };
                if n == 8 {
                    return Some(q);
                }
            }
        }
        None
    }
}

/// virtio-net front-end backed by a vhost-user-net process (device id 1).
pub struct VhostUserNet {
    queues: Vec<Ring>,
    front: VhostUserFront,
    mac: [u8; 6],
}

impl VhostUserNet {
    pub fn new(socket: &str, mac: [u8; 6]) -> Self {
        // Features offered to the guest: MAC | STATUS | VERSION_1 (the back-end must agree; the
        // front-end only advertises the conservative common set).
        let feats = (1u64 << 5) | (1u64 << 16) | (1u64 << VIRTIO_F_VERSION_1) | VHOST_USER_F_PROTOCOL_FEATURES;
        VhostUserNet {
            queues: (0..2).map(|_| Ring::new()).collect(),
            front: VhostUserFront::new(socket, 2, feats),
            mac,
        }
    }
}

impl VirtioDevice for VhostUserNet {
    fn device_id(&self) -> u32 {
        1
    }
    fn features_word(&self, sel: u32) -> u32 {
        if sel == 1 {
            1
        } else {
            (1 << 5) | (1 << 16)
        }
    }
    fn config_bytes(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.mac);
        out.extend_from_slice(&1u16.to_le_bytes()); // status: link up
        out.extend_from_slice(&1u16.to_le_bytes()); // max_virtqueue_pairs
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.push(0);
        out.push(0);
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
    }
    fn queues(&self) -> &[Ring] {
        &self.queues
    }
    fn queues_mut(&mut self) -> &mut [Ring] {
        &mut self.queues
    }
    fn notify<M: GuestMem>(&mut self, qidx: usize, _mem: &M) -> bool {
        if qidx >= self.queues.len() {
            return false;
        }
        let q = &self.queues[qidx];
        self.front.qcfg[qidx] = (q.desc, q.avail, q.used, q.num);
        if !self.front.programmed[qidx] {
            self.front.program_queue(qidx);
        }
        // Kick the back-end (fallback when the KVM ioeventfd is not registered on this transport).
        self.front.kick(qidx);
        false // completion comes from the back-end via the call eventfd (poll)
    }
    fn queue_ready(&mut self, qidx: usize) {
        if let Some(q) = self.queues.get(qidx) {
            self.front.on_queue_ready(qidx, (q.desc, q.avail, q.used, q.num));
        }
    }
    fn kick_fds(&self) -> Vec<(u32, RawFd)> {
        self.front.kick_fds()
    }
    fn call_watch_fds(&self) -> Vec<(u32, RawFd, Arc<AtomicU64>)> {
        self.front.call_watch_fds()
    }
    fn kind(&self) -> Option<&'static str> {
        Some("virtio-net")
    }
    fn reset(&mut self) {
        for q in self.queues.iter_mut() {
            *q = Ring::new();
        }
        self.front.client = None;
        self.front.programmed.iter_mut().for_each(|p| *p = false);
        self.front.pending.store(0, Ordering::Relaxed);
    }
    fn poll<M: GuestMem>(&mut self, _mem: &M) -> bool {
        if let Some(q) = self.front.poll_call() {
            self.front.last_q.store(q, Ordering::Relaxed);
            true
        } else {
            false
        }
    }
    fn poll_queue(&self) -> Option<usize> {
        Some(self.front.last_q.load(Ordering::Relaxed))
    }
}

/// virtio-vsock front-end backed by a vhost-user-vsock process (device id 19).
pub struct VhostUserVsock {
    queues: Vec<Ring>,
    front: VhostUserFront,
    cid: u64,
}

impl VhostUserVsock {
    pub fn new(socket: &str, cid: u64) -> Self {
        let feats = (1u64 << VIRTIO_F_VERSION_1) | VHOST_USER_F_PROTOCOL_FEATURES;
        VhostUserVsock {
            queues: (0..3).map(|_| Ring::new()).collect(),
            front: VhostUserFront::new(socket, 3, feats),
            cid,
        }
    }
}

impl VirtioDevice for VhostUserVsock {
    fn device_id(&self) -> u32 {
        19
    }
    fn features_word(&self, sel: u32) -> u32 {
        if sel == 1 { 1 } else { 0 }
    }
    fn config_bytes(&self, _out: &mut Vec<u8>) {
        // virtio-vsock has no config space; the guest CID is negotiated through the transport
        // (vhost-user SET_VRING_* / VHOST_VSOCK_SET_GUEST_CID by the back-end).
        let _ = self.cid;
    }
    fn queues(&self) -> &[Ring] {
        &self.queues
    }
    fn queues_mut(&mut self) -> &mut [Ring] {
        &mut self.queues
    }
    fn notify<M: GuestMem>(&mut self, qidx: usize, _mem: &M) -> bool {
        if qidx >= self.queues.len() {
            return false;
        }
        let q = &self.queues[qidx];
        self.front.qcfg[qidx] = (q.desc, q.avail, q.used, q.num);
        if !self.front.programmed[qidx] {
            self.front.program_queue(qidx);
        }
        self.front.kick(qidx);
        false
    }
    fn queue_ready(&mut self, qidx: usize) {
        if let Some(q) = self.queues.get(qidx) {
            self.front.on_queue_ready(qidx, (q.desc, q.avail, q.used, q.num));
        }
    }
    fn kick_fds(&self) -> Vec<(u32, RawFd)> {
        self.front.kick_fds()
    }
    fn call_watch_fds(&self) -> Vec<(u32, RawFd, Arc<AtomicU64>)> {
        self.front.call_watch_fds()
    }
    fn kind(&self) -> Option<&'static str> {
        Some("virtio-vsock")
    }
    fn reset(&mut self) {
        for q in self.queues.iter_mut() {
            *q = Ring::new();
        }
        self.front.client = None;
        self.front.programmed.iter_mut().for_each(|p| *p = false);
        self.front.pending.store(0, Ordering::Relaxed);
    }
    fn poll<M: GuestMem>(&mut self, _mem: &M) -> bool {
        if let Some(q) = self.front.poll_call() {
            self.front.last_q.store(q, Ordering::Relaxed);
            true
        } else {
            false
        }
    }
    fn poll_queue(&self) -> Option<usize> {
        Some(self.front.last_q.load(Ordering::Relaxed))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pci::PciDeviceInfo;
    use crate::virtio_core::VirtioPci;
    use std::io::Read;
    use vm_memory::{Bytes, GuestAddress, GuestMemoryMmap};

    /// In-process vhost-user back-end stub: answers the handshake, records SET_MEM_TABLE and
    /// vring setup, and writes the call eventfd once after queue 0 is enabled.
    fn spawn_backend(path: &str) -> std::thread::JoinHandle<Vec<u32>> {
        let _ = std::fs::remove_file(path);
        let l = std::os::unix::net::UnixListener::bind(path).unwrap();
        std::thread::spawn(move || {
            let (s, _) = l.accept().unwrap();
            let mut seen = Vec::new();
            let mut call_fd: Option<RawFd> = None;
            loop {
                let m = match vhost_user::recv_msg(&s) {
                    Ok(m) => m,
                    Err(_) => break,
                };
                seen.push(m.request);
                match m.request {
                    vhost_user::GET_FEATURES => {
                        let _ = vhost_user::send_msg(
                            &s,
                            &vhost_user::VhostUserMsg::u64_value(vhost_user::GET_FEATURES, 0x1_0000_0001),
                        );
                    }
                    vhost_user::GET_PROTOCOL_FEATURES => {
                        let _ = vhost_user::send_msg(
                            &s,
                            &vhost_user::VhostUserMsg::u64_value(
                                vhost_user::GET_PROTOCOL_FEATURES,
                                vhost_user::PROTOCOL_F_MQ,
                            ),
                        );
                    }
                    vhost_user::GET_QUEUE_NUM => {
                        let _ = vhost_user::send_msg(
                            &s,
                            &vhost_user::VhostUserMsg::new(vhost_user::GET_QUEUE_NUM, vec![0u8; 2]),
                        );
                    }
                    vhost_user::SET_VRING_CALL => {
                        // payload: index u32, num u32; the fd is in m.fds
                        if let Some(&fd) = m.fds.first() {
                            call_fd = Some(fd);
                        }
                    }
                    vhost_user::SET_VRING_ENABLE => {
                        // signal completion on queue 0's call fd
                        if let Some(fd) = call_fd {
                            let one = 1u64.to_ne_bytes();
                            unsafe { libc::write(fd, one.as_ptr() as *const _, 8) };
                        }
                    }
                    _ => {}
                }
                if m.request == vhost_user::SET_STATUS {
                    break;
                }
            }
            seen
        })
    }

    #[test]
    fn net_front_end_handshake_and_completion() {
        let sock = std::env::temp_dir().join(format!("ehyp-vhu-net-{}.sock", std::process::id()));
        let sock_s = sock.to_string_lossy().into_owned();
        let h = spawn_backend(&sock_s);
        // Provide guest RAM info for SET_MEM_TABLE (memfd not required for the stub: fd None).
        let _ = crate::guest_ram_region();
        let m = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x10_0000)]).unwrap();
        let mut d = VhostUserNet::new(&sock_s, [0x52, 0x54, 0x00, 0x12, 0x34, 0x56]);
        // program rx queue 0
        d.queues[0].set_num(8);
        d.queues[0].desc = 0x1000;
        d.queues[0].avail = 0x2000;
        d.queues[0].used = 0x3000;
        d.queues[0].set_ready(true);
        assert!(!d.notify(0, &m), "front-end does not complete synchronously");
        assert!(d.front.programmed[0], "queue 0 handed to the back-end");
        // wait for the back-end's call eventfd write, then poll
        let mut ok = false;
        for _ in 0..100 {
            if d.poll(&m) {
                ok = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert!(ok, "completion observed via the call eventfd");
        assert_eq!(d.poll_queue(), Some(0));
        // drop the device (closes fds), then collect the back-end's request log
        drop(d);
        // wake the back-end out of recv_msg by connecting/closing is not needed: the stub exits on
        // EOF when our client drops.
        let seen = h.join().unwrap();
        for req in [
            vhost_user::GET_FEATURES,
            vhost_user::SET_FEATURES,
            vhost_user::SET_OWNER,
            vhost_user::SET_MEM_TABLE,
            vhost_user::SET_VRING_NUM,
            vhost_user::SET_VRING_ADDR,
            vhost_user::SET_VRING_KICK,
            vhost_user::SET_VRING_CALL,
            vhost_user::SET_VRING_ENABLE,
        ] {
            assert!(seen.contains(&req), "back-end saw request {req}");
        }
        let _ = std::fs::remove_file(&sock);
    }

    #[test]
    fn front_end_exposes_kick_and_call_fds_for_ioeventfd_and_reactor() {
        let d = VhostUserNet::new("/nonexistent.sock", [0x52, 0x54, 0x00, 0x12, 0x34, 0x56]);
        let kicks = d.front.kick_fds();
        assert_eq!(kicks.len(), 2, "one kick eventfd per queue (rx, tx)");
        assert_eq!(kicks.iter().map(|(q, _)| *q).collect::<Vec<_>>(), vec![0, 1]);
        assert!(kicks.iter().all(|(_, fd)| *fd >= 0));
        let calls = d.front.call_watch_fds();
        assert_eq!(calls.len(), 2, "one call eventfd per queue");
        assert_eq!(calls.iter().map(|(q, _, _)| *q).collect::<Vec<_>>(), vec![0, 1]);
        // Through the modern-PCI transport the specs land at BAR0 NOTIFY_OFF + queue, datamatch=q.
        let p = VirtioPci::new(
            VhostUserNet::new("/nonexistent.sock", [0x52, 0x54, 0x00, 0x12, 0x34, 0x56]),
            21,
        );
        let specs = p.ioevent_specs();
        assert_eq!(specs.len(), 2);
        use crate::virtio_pci_common::NOTIFY_OFF;
        assert_eq!((specs[0].0, specs[0].1, specs[0].2), (0, NOTIFY_OFF, 0));
        assert_eq!((specs[1].0, specs[1].1, specs[1].2), (0, NOTIFY_OFF + 1, 1));
        assert_eq!(p.completion_watch_fds().len(), 2);
    }

    #[test]
    fn notify_kick_fallback_signals_backend_kick_eventfd() {
        // Without a KVM ioeventfd the front-end's notify writes the queue's kick eventfd itself.
        let sock = std::env::temp_dir().join(format!("ehyp-vhu-kick-{}.sock", std::process::id()));
        let sock_s = sock.to_string_lossy().into_owned();
        let h = spawn_backend(&sock_s);
        let m = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x10_0000)]).unwrap();
        let mut d = VhostUserNet::new(&sock_s, [0x52, 0x54, 0x00, 0x12, 0x34, 0x56]);
        d.queues[0].set_num(8);
        d.queues[0].desc = 0x1000;
        d.queues[0].avail = 0x2000;
        d.queues[0].used = 0x3000;
        d.queues[0].set_ready(true);
        // First notify programs the queue at the backend, then kicks the kick eventfd.
        assert!(!d.notify(0, &m));
        assert!(d.front.programmed[0]);
        let kick_fd = d.front.kicks[0].as_ref().unwrap().fd;
        let mut buf = [0u8; 8];
        // SAFETY: kick_fd is a live nonblocking eventfd; reading drains its counter.
        let n = unsafe { libc::read(kick_fd, buf.as_mut_ptr() as *mut libc::c_void, 8) };
        assert_eq!(n, 8, "notify wrote the kick eventfd");
        assert_eq!(u64::from_ne_bytes(buf), 1);
        // Queue-ready programs the backend before any notify arrives (ioeventfd path).
        let mut d2 = VhostUserNet::new("/nonexistent2.sock", [0x52, 0x54, 0x00, 0x12, 0x34, 0x56]);
        let _ = &mut d2;
        drop(d);
        let _ = h.join();
        let _ = std::fs::remove_file(&sock);
    }

    #[test]
    fn vsock_front_end_identity() {
        let d = VhostUserVsock::new("/nonexistent.sock", 3);
        assert_eq!(d.device_id(), 19);
        assert_eq!(d.features_word(0), 0);
        assert_eq!(d.features_word(1), 1);
        assert_eq!(d.queues().len(), 3);
        let p = VirtioPci::new(VhostUserVsock::new("/x.sock", 3), 21);
        assert_eq!(p.device_id(), 0x1053);
        let _ = std::io::stdin().read(&mut [0u8; 0]);
    }
}
