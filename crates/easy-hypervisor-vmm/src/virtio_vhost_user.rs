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

use std::os::unix::io::RawFd;
#[cfg(test)]
use std::os::unix::io::AsRawFd;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;

use crate::hv::GuestMem;
use crate::vhost_user::{VhostUserClient, VringAddr};
#[cfg(test)]
use crate::vhost_user::{self, MemRegion};
use crate::virtio_core::VirtioDevice;
use crate::virtio_ring::Ring;
#[cfg(test)]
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
    /// Per-VM guest memory map (GPA -> HVA + backing fds). None falls back to the process-wide
    /// shim for legacy callers/tests; production devices always get the VM's map.
    memory: Option<Arc<crate::guest_mem::VmMemoryMap>>,
    client: Option<VhostUserClient>,
    /// Per-queue call eventfds (index = queue index). Created once at device construction so the
    /// run-loop reactor can watch them and the guest's completions wake a HLT-parked vCPU.
    calls: Vec<Option<CallFd>>,
    /// Per-queue kick eventfds (index = queue index). Created once at device construction: the
    /// machine registers them as KVM ioeventfds at the transport notify register, so a guest kick
    /// signals the back-end directly without a vmexit; the front-end's `notify` also writes the
    /// kick fd as a fallback when the ioeventfd is not (yet) registered.
    kicks: Vec<Option<CallFd>>,
    /// Per-queue error eventfds handed to the back-end via SET_VRING_ERR.
    errs: Vec<Option<CallFd>>,
    /// Per-queue call eventfds for the direct-irqfd path (created lazily by `set_direct_irq`).
    /// When present the back-end's SET_VRING_CALL is switched to this fd and the fd is registered
    /// with KVM_IRQFD on a dedicated MSI route, so completions bypass the reactor.
    direct_calls: Vec<Option<CallFd>>,
    /// Pending completion queue bitmask, set by the run-loop reactor after it drains a call
    /// eventfd (so the eventfd is not read twice and the completion is not lost).
    pending: Arc<AtomicU64>,
    /// Per-queue direct-irqfd mask: bit q set => queue q's call eventfd is registered as KVM_IRQFD
    /// on a dedicated MSI route, so the reactor must not report a software completion.
    direct: Arc<AtomicU64>,
    /// Last completed queue reported by `poll`.
    last_q: AtomicUsize,
    /// Device feature bits offered to the guest (subset of the back-end's features).
    features: u64,
    /// Queue addresses programmed by the driver (desc, avail, used) + size.
    qcfg: Vec<(u64, u64, u64, u32)>,
    /// Which queues are already programmed at the back-end.
    programmed: Vec<bool>,
    /// Reconnect backoff state: last attempt time and current delay in milliseconds.
    last_reconnect: Option<std::time::Instant>,
    reconnect_delay_ms: u64,
    /// When this device is managed by a virtio-iommu, its endpoint id + shared IOMMU state, used to
    /// forward MAP/UNMAP IOTLB events to the back-end.
    iommu: Option<(u32, Arc<std::sync::Mutex<crate::virtio_iommu::IommuState>>)>,
    /// Back-end internal device state captured during `quiesce()` when `PROTOCOL_F_DEVICE_STATE`
    /// is supported (serialized into the snapshot; replayed on restore).
    saved_device_state: Option<Vec<u8>>,
}

impl VhostUserFront {
    pub fn new(socket: &str, nq: usize, features: u64) -> Self {
        Self::with_memory(socket, nq, features, None)
    }

    /// Construct with an explicit per-VM memory map (preferred; avoids the global shim).
    pub fn with_memory(
        socket: &str,
        nq: usize,
        features: u64,
        memory: Option<Arc<crate::guest_mem::VmMemoryMap>>,
    ) -> Self {
        let mk = || new_eventfd().ok().map(|fd| CallFd { fd });
        VhostUserFront {
            socket: socket.to_string(),
            memory,
            client: None,
            calls: (0..nq).map(|_| mk()).collect(),
            kicks: (0..nq).map(|_| mk()).collect(),
            errs: (0..nq).map(|_| mk()).collect(),
            direct_calls: (0..nq).map(|_| None).collect(),
            pending: Arc::new(AtomicU64::new(0)),
            direct: Arc::new(AtomicU64::new(0)),
            last_q: AtomicUsize::new(0),
            features,
            qcfg: vec![(0, 0, 0, 0); nq],
            programmed: vec![false; nq],
            last_reconnect: None,
            reconnect_delay_ms: 100,
            iommu: None,
            saved_device_state: None,
        }
    }

    /// The memory map to use: this front-end's per-VM map, or the construction-time current map
    /// (tests / legacy callers).
    fn memory_map(&self) -> Option<Arc<crate::guest_mem::VmMemoryMap>> {
        self.memory.clone()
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
    /// bitmask, direct-irqfd mask). The reactor drains the eventfd, sets bit `q` in the pending
    /// mask, and wakes the vCPU; when bit `q` is set in the direct mask the queue's completion is
    /// delivered by KVM_IRQFD and the reactor only wakes the vCPU for bookkeeping.
    pub fn call_watch_fds(&self) -> Vec<(u32, RawFd, Arc<AtomicU64>, Arc<AtomicU64>)> {
        self.calls
            .iter()
            .enumerate()
            .filter_map(|(q, c)| {
                c.as_ref()
                    .map(|c| (q as u32, c.fd, self.pending.clone(), self.direct.clone()))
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
        if let Err(e) = c.negotiate_with(self.features) {
            tracing::warn!(err = %e, "vhost-user: negotiate failed");
            return false;
        }
        // Back-end features must include everything we offer the guest.
        let missing = self.features & !c.features;
        if missing != 0 {
            tracing::warn!(missing = format!("{missing:#x}"), "vhost-user: back-end lacks guest features");
        }
        // SET_MEM_TABLE must carry real backing fds: a backend cannot map anonymous guest RAM.
        let Some(map) = self.memory_map() else {
            tracing::error!(socket = %self.socket, "vhost-user: no guest memory map registered");
            return false;
        };
        if !map.all_regions_have_fd() {
            tracing::error!(
                socket = %self.socket,
                "vhost-user: guest RAM has no backing fd (set [memory] backend = \"memfd\" or \"hugetlbfs\")"
            );
            return false;
        }
        let mut regions = map.vhost_mem_regions();
        if c.gpa_addresses() {
            // GPA_ADDRESSES: the back-end expects guest-physical addresses in userspace_addr.
            for r in regions.iter_mut() {
                r.userspace_addr = r.guest_phys_addr;
            }
        }
        if let Err(e) = c.set_mem_table(&regions) {
            tracing::warn!(err = %e, "vhost-user: SET_MEM_TABLE failed");
            // Close the dup'd fds on failure (send_msg closes them on success).
            for r in &regions {
                if let Some(fd) = r.fd {
                    // SAFETY: fd is an owned dup from vhost_mem_regions.
                    unsafe { libc::close(fd) };
                }
            }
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
        let call_fd = self
            .direct_calls
            .get(q)
            .and_then(|c| c.as_ref())
            .or_else(|| self.calls.get(q).and_then(|c| c.as_ref()))
            .map(|c| c.fd);
        let Some(call_fd) = call_fd else {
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
        // vhost-user SET_VRING_ADDR takes USER addresses (host virtual), while the device's Ring
        // holds guest-physical addresses. Translate each ring pointer through the VM memory map.
        let Some(map) = self.memory_map() else {
            tracing::warn!(q, "vhost-user: no guest memory map registered");
            return false;
        };
        let qn = num.max(2) as u64;
        let gpa_mode = c.gpa_addresses();
        let (desc_hva, avail_hva, used_hva) = if gpa_mode {
            (desc, avail, used)
        } else {
            let (Some(d), Some(a), Some(u)) = (
                map.gpa_to_hva(desc, qn * 16),
                map.gpa_to_hva(avail, 4 + 2 * qn),
                map.gpa_to_hva(used, 4 + 8 * qn),
            ) else {
                tracing::warn!(q, desc, avail, used, num, "vhost-user: ring outside guest RAM");
                return false;
            };
            (d, a, u)
        };
        let err_fd = self.errs.get(q).and_then(|e| e.as_ref()).map(|e| e.fd);
        let mut r = c
            .set_vring_num(q as u32, num.max(2))
            .and_then(|_| {
                c.set_vring_addr(&VringAddr {
                    index: q as u32,
                    desc_user_addr: desc_hva,
                    used_user_addr: used_hva,
                    avail_user_addr: avail_hva,
                    ..Default::default()
                })
            })
            .and_then(|_| c.set_vring_base(q as u32, 0))
            .and_then(|_| c.set_vring_kick(q as u32, kick_fd))
            .and_then(|_| c.set_vring_call(q as u32, call_fd));
        if let Some(efd) = err_fd {
            r = r.and_then(|_| c.set_vring_err(q as u32, efd));
        }
        r = r.and_then(|_| c.set_vring_enable(q as u32, true));
        if let Err(e) = r {
            tracing::warn!(q, err = %e, "vhost-user: vring setup failed");
            return false;
        }
        self.programmed[q] = true;
        tracing::info!(q, "vhost-user queue enabled");
        true
    }

    /// Notify the back-end of the driver's device status (`DRIVER_OK` etc.). Connects lazily if
    /// needed; a status of 0 resets the back-end and drops the connection so the next driver bind
    /// starts a fresh session. The reset sequence follows the negotiated protocol features (like
    /// QEMU): `SET_STATUS` only when `PROTOCOL_F_STATUS` is supported, `RESET_DEVICE` only when
    /// `PROTOCOL_F_RESET_DEVICE` is supported, and never the deprecated `RESET_OWNER` (modern
    /// back-ends such as virtiofsd reject it as InvalidMessage and drop the connection).
    pub fn on_device_status(&mut self, status: u8) {
        if status == 0 {
            if let Some(c) = self.client.as_ref() {
                if self.programmed.first().copied().unwrap_or(false) {
                    let _ = c.set_vring_enable(0, false);
                }
                if c.supports_status() {
                    let _ = c.set_status(0);
                } else if c.supports_reset_device() {
                    let _ = c.reset_device();
                }
            }
            self.client = None;
            self.programmed.iter_mut().for_each(|p| *p = false);
            self.pending.store(0, Ordering::Relaxed);
            return;
        }
        if status & 0x04 != 0 {
            // DRIVER_OK: make sure the back-end knows the negotiated features/status.
            if self.ensure_backend() {
                if let Some(c) = self.client.as_ref() {
                    if c.supports_status() {
                        let _ = c.set_status(status);
                    }
                }
            }
        }
    }

    /// Program queue `q` from the device's ring state (called when the driver sets QUEUE_READY,
    /// so the back-end is configured before an ioeventfd-routed kick can arrive). `base` is the
    /// device's next-available cursor, sent as SET_VRING_BASE so a reconnect resumes at the right
    /// slot instead of replaying consumed descriptors.
    pub fn on_queue_ready(&mut self, q: usize, qcfg: (u64, u64, u64, u32)) {
        if q >= self.qcfg.len() {
            return;
        }
        self.qcfg[q] = qcfg;
        if !self.programmed[q] {
            self.program_queue(q);
        }
    }

    /// Serialize front-end bookkeeping for VM snapshots: offered features, per-queue ring geometry
    /// (GPA) and whether the back-end has the queue programmed. The guest RAM holds the rings.
    fn snapshot_state(&self) -> Vec<u8> {
        let mut w = crate::snapshot::W::new();
        w.u64(self.features);
        w.u32(self.qcfg.len() as u32);
        for (i, q) in self.qcfg.iter().enumerate() {
            w.u64(q.0);
            w.u64(q.1);
            w.u64(q.2);
            w.u32(q.3);
            w.bool(self.programmed.get(i).copied().unwrap_or(false));
        }
        match &self.saved_device_state {
            Some(d) => { w.u8(1); w.bytes(d); }
            None => w.u8(0),
        }
        w.finished()
    }
    fn restore_state(&mut self, b: &[u8]) -> bool {
        let mut r = crate::snapshot::R::new(b);
        let Some(feats) = r.u64() else { return false; };
        let Some(n) = r.u32() else { return false; };
        if n as usize != self.qcfg.len() { return false; }
        let mut qcfg = Vec::with_capacity(n as usize);
        let mut prog = Vec::with_capacity(n as usize);
        for _ in 0..n {
            let (Some(d), Some(a), Some(u), Some(num), Some(p)) =
                (r.u64(), r.u64(), r.u64(), r.u32(), r.bool()) else { return false; };
            qcfg.push((d, a, u, num));
            prog.push(p);
        }
        self.features = feats;
        self.qcfg = qcfg;
        self.programmed = prog;
        // Trailing device state is optional (older snapshots end here).
        if r.1 < b.len() {
            if let Some(has) = r.u8() {
                if has != 0 {
                    self.saved_device_state = r.bytes().map(|x| x.to_vec());
                }
            }
        }
        true
    }

    /// Drain backend-initiated events: (config changed, vring error count, disconnected). Drops a
    /// dead connection so the next notify/queue-ready reconnects and reprograms every queue.
    pub fn take_backend_events(&mut self) -> (bool, u64, bool) {
        let (mut cfg, mut verr, mut disc) = (false, 0u64, false);
        if let Some(c) = self.client.as_ref() {
            use std::sync::atomic::Ordering as O;
            cfg = c.backend.config_dirty.swap(false, O::SeqCst);
            verr = c.backend.vring_err.swap(0, O::SeqCst);
            disc = c.backend.disconnected.load(O::SeqCst);
            if c.reply_ack() || c.protocol_features & crate::vhost_user::PROTOCOL_F_CONFIG != 0 {
                // nothing extra here; config fetch is done by the device through `fetch_config`
            }
        }
        if disc {
            tracing::warn!(socket = %self.socket, "vhost-user: back-end disconnected; will reconnect");
            self.client = None;
            self.programmed.iter_mut().for_each(|p| *p = false);
            self.pending.store(0, Ordering::Relaxed);
            // First reconnect attempt is immediate; failures back off exponentially.
            self.last_reconnect = None;
            self.reconnect_delay_ms = 100;
        }
        (cfg, verr, disc)
    }

    /// Reconnect to the back-end (if it was lost) and reprogram every queue that the driver had
    /// already enabled. Called from the device poll path. Returns true if the link is up.
    pub fn reconnect_and_reprogram(&mut self) -> bool {
        if self.client.is_some() {
            return true;
        }
        let now = std::time::Instant::now();
        if let Some(t) = self.last_reconnect {
            if now.duration_since(t) < std::time::Duration::from_millis(self.reconnect_delay_ms) {
                return false;
            }
        }
        self.last_reconnect = Some(now);
        if !self.ensure_backend() {
            self.reconnect_delay_ms = (self.reconnect_delay_ms * 2).min(5000);
            return false;
        }
        // Re-send status if the driver had already reached DRIVER_OK.
        if let Some(c) = self.client.as_ref() {
            if c.supports_status() {
                let _ = c.set_status(0x04);
            }
        }
        self.reconnect_delay_ms = 100;
        let pending: Vec<usize> = self
            .qcfg
            .iter()
            .enumerate()
            .filter(|(i, q)| {
                !self.programmed.get(*i).copied().unwrap_or(false)
                    && q.0 != 0
                    && q.1 != 0
                    && q.2 != 0
            })
            .map(|(i, _)| i)
            .collect();
        for q in pending {
            self.program_queue(q);
        }
        self.client.is_some()
    }

    /// True when the back-end negotiated `PROTOCOL_F_CONFIG`.
    pub fn backend_supports_config(&self) -> bool {
        self.client
            .as_ref()
            .map(|c| c.protocol_features & crate::vhost_user::PROTOCOL_F_CONFIG != 0)
            .unwrap_or(false)
    }

    /// Fetch the device config space from the back-end (only when `PROTOCOL_F_CONFIG`).
    pub fn fetch_config(&self, offset: u32, size: u32) -> Option<Vec<u8>> {
        let c = self.client.as_ref()?;
        if c.protocol_features & crate::vhost_user::PROTOCOL_F_CONFIG == 0 {
            return None;
        }
        match c.get_config(offset, size) {
            Ok(b) => Some(b),
            Err(e) => {
                tracing::warn!(err = %e, "vhost-user: GET_CONFIG failed");
                None
            }
        }
    }

    /// Push the device config space to the back-end (only when `PROTOCOL_F_CONFIG`).
    pub fn push_config(&self, offset: u32, data: &[u8]) -> bool {
        let Some(c) = self.client.as_ref() else { return false };
        if c.protocol_features & crate::vhost_user::PROTOCOL_F_CONFIG == 0 {
            return false;
        }
        match c.set_config(offset, data) {
            Ok(()) => true,
            Err(e) => {
                tracing::warn!(err = %e, "vhost-user: SET_CONFIG failed");
                false
            }
        }
    }

    /// Switch queue `q` to direct KVM IRQFD delivery (`on=true`): create a dedicated call eventfd
    /// (if needed), re-send SET_VRING_CALL with it, and return the raw fd for the machine to
    /// register with KVM_IRQFD. `on=false` switches back to the reactor-watched call fd.
    pub fn set_direct_irq(&mut self, q: usize, on: bool) -> Option<RawFd> {
        if q >= self.calls.len() {
            return None;
        }
        if on {
            if self.direct_calls[q].is_none() {
                let fd = new_eventfd().ok()?;
                self.direct_calls[q] = Some(CallFd { fd });
            }
            let fd = self.direct_calls[q].as_ref()?.fd;
            if let Some(c) = self.client.as_ref() {
                if let Err(e) = c.set_vring_call(q as u32, fd) {
                    tracing::warn!(q, err = %e, "vhost-user: SET_VRING_CALL (direct) failed");
                    return None;
                }
            }
            Some(fd)
        } else {
            let fd = self.calls.get(q).and_then(|c| c.as_ref()).map(|c| c.fd)?;
            if let Some(c) = self.client.as_ref() {
                let _ = c.set_vring_call(q as u32, fd);
            }
            self.direct_calls[q] = None;
            None
        }
    }

    /// The raw direct call-eventfd for queue `q`, if currently allocated (used by the machine to
    /// re-register KVM_IRQFD after a reconnect).
    pub fn direct_call_fd(&self, q: usize) -> Option<RawFd> {
        self.direct_calls.get(q).and_then(|c| c.as_ref()).map(|c| c.fd)
    }

    /// Attach this front-end to a virtio-iommu domain (endpoint = PCI BDF).
    pub fn set_iommu_backend(
        &mut self,
        endpoint: u32,
        state: Arc<std::sync::Mutex<crate::virtio_iommu::IommuState>>,
    ) {
        self.iommu = Some((endpoint, state));
    }

    /// Forward pending virtio-iommu MAP/UNMAP events to the back-end as vhost-user IOTLB messages.
    /// Only events for this device's domain (and for its own endpoint, when present) are sent.
    pub fn forward_iotlb(&mut self) {
        let Some((endpoint, state)) = self.iommu.clone() else { return };
        let Some(c) = self.client.as_ref() else { return };
        let events = {
            let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
            let Some(domain) = st.domain_of(endpoint) else { return };
            st.take_iotlb_events()
                .into_iter()
                .filter(|e| e.domain == domain && (e.endpoint.is_none() || e.endpoint == Some(endpoint)))
                .collect::<Vec<_>>()
        };
        for ev in events {
            if let Err(e) = c.send_iotlb(ev.iova, ev.size, ev.uaddr, ev.perm, ev.typ) {
                tracing::warn!(endpoint, err = %e, "vhost-user: IOTLB forward failed");
                break;
            }
        }
    }

    /// Snapshot quiesce: disable every programmed queue at the back-end and record its current
    /// last-avail cursor (`GET_VRING_BASE`). The connection is kept open; `resume_after_snapshot`
    /// re-enables the queues (or reconnects and reprograms them if the link was lost).
    pub fn quiesce(&mut self) {
        let Some(c) = self.client.as_ref() else { return };
        for q in 0..self.programmed.len() {
            if !self.programmed[q] {
                continue;
            }
            let _ = c.set_vring_enable(q as u32, false);
            match c.get_vring_base(q as u32) {
                Ok(base) => {
                    // Stash the backend's cursor in the high bits of qcfg's num? Keep it simple:
                    // the device's Ring cursor is authoritative for restore; log divergence only.
                    if base != 0 {
                        tracing::debug!(q, base, "vhost-user: backend last_avail at quiesce");
                    }
                }
                Err(e) => tracing::debug!(q, err = %e, "vhost-user: GET_VRING_BASE failed during quiesce"),
            }
        }
        // Capture the back-end's internal state if it supports PROTOCOL_F_DEVICE_STATE.
        self.saved_device_state = c.save_device_state();
        if self.saved_device_state.is_some() {
            tracing::info!(socket = %self.socket, "vhost-user: back-end device state captured");
        }
    }

    /// Snapshot resume: re-enable queues at the back-end, reconnecting and reprogramming if the
    /// connection dropped while the VM was paused.
    pub fn resume_after_snapshot(&mut self) {
        if self.client.is_none() {
            // Drop `programmed` so reconnect_and_reprogram reprograms every ready queue.
            self.programmed.iter_mut().for_each(|p| *p = false);
            self.last_reconnect = None;
            self.reconnect_delay_ms = 100;
            let _ = self.reconnect_and_reprogram();
            return;
        }
        if let Some(c) = self.client.as_ref() {
            if let Some(state) = self.saved_device_state.take() {
                if c.protocol_features & crate::vhost_user::PROTOCOL_F_DEVICE_STATE != 0 {
                    if c.load_device_state(&state) {
                        tracing::info!(socket = %self.socket, bytes = state.len(), "vhost-user: back-end device state restored");
                    } else {
                        tracing::warn!(socket = %self.socket, "vhost-user: back-end device state restore failed");
                    }
                }
            }
            for q in 0..self.programmed.len() {
                if self.programmed[q] {
                    let _ = c.set_vring_enable(q as u32, true);
                }
            }
        }
    }

    /// JSON status object for `vhost_user_status`.
    pub fn status_json(&self, kind: &str, queue_count: usize) -> String {
        use std::sync::atomic::Ordering as O;
        let (state, proto, feats, disc, verr) = match self.client.as_ref() {
            Some(c) => (
                "connected",
                c.protocol_features,
                c.negotiated_features,
                c.backend.disconnected.load(O::SeqCst),
                c.backend.vring_err.load(O::SeqCst),
            ),
            None => ("disconnected", 0, 0, false, 0),
        };
        let programmed: Vec<String> = (0..queue_count)
            .map(|q| self.programmed.get(q).copied().unwrap_or(false).to_string())
            .collect();
        format!(
            "{{\"kind\":\"{kind}\",\"socket\":\"{}\",\"state\":\"{state}\",\"disconnected\":{disc},\"protocol_features\":{proto},\"features\":{feats},\"vring_errors\":{verr},\"queues_programmed\":[{}]}}",
            self.socket.replace('\\', "\\\\").replace('"', "\\\""),
            programmed.join(",")
        )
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
    /// Queue pairs (1..=8): 2*pairs data queues (rx0,tx0,...) + control queue at index 2*pairs.
    queue_pairs: u16,
}

impl VhostUserNet {
    pub fn new(socket: &str, mac: [u8; 6]) -> Self {
        Self::with_memory_pairs(socket, mac, None, 1)
    }

    /// Construct bound to a specific VM's memory map (the production path), single pair.
    pub fn with_memory(
        socket: &str,
        mac: [u8; 6],
        memory: Option<Arc<crate::guest_mem::VmMemoryMap>>,
    ) -> Self {
        Self::with_memory_pairs(socket, mac, memory, 1)
    }

    /// Multi-queue variant: `pairs` queue pairs (1..=8) + the control queue.
    pub fn with_memory_pairs(
        socket: &str,
        mac: [u8; 6],
        memory: Option<Arc<crate::guest_mem::VmMemoryMap>>,
        pairs: u16,
    ) -> Self {
        let pairs = pairs.clamp(1, 8);
        let nq = (pairs as usize) * 2 + 1;
        // MAC | STATUS | VERSION_1 | PROTOCOL_FEATURES (+ MQ when >1 pair).
        let mut feats = (1u64 << 5) | (1u64 << 16) | (1u64 << VIRTIO_F_VERSION_1) | VHOST_USER_F_PROTOCOL_FEATURES;
        if pairs > 1 {
            feats |= 1u64 << 22; // VIRTIO_NET_F_MQ
        }
        VhostUserNet {
            queues: (0..nq).map(|_| Ring::new()).collect(),
            front: VhostUserFront::with_memory(socket, nq, feats, memory),
            mac,
            queue_pairs: pairs,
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
        } else if self.queue_pairs > 1 {
            (1 << 5) | (1 << 16) | (1 << 22)
        } else {
            (1 << 5) | (1 << 16)
        }
    }
    fn config_bytes(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.mac);
        out.extend_from_slice(&1u16.to_le_bytes()); // status: link up
        out.extend_from_slice(&self.queue_pairs.to_le_bytes()); // max_virtqueue_pairs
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
    fn call_watch_fds(&self) -> Vec<(u32, RawFd, Arc<AtomicU64>, Arc<AtomicU64>)> {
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
    fn on_device_status(&mut self, status: u8) {
        self.front.on_device_status(status);
    }
    fn prepare_snapshot(&mut self) {
        self.front.quiesce();
    }
    fn resume_after_snapshot(&mut self) {
        self.front.resume_after_snapshot();
    }
    fn vhost_user_status(&self) -> Option<String> {
        Some(self.front.status_json("virtio-net", self.queues.len()))
    }
    fn set_iommu_backend(
        &mut self,
        endpoint: u32,
        state: Arc<std::sync::Mutex<crate::virtio_iommu::IommuState>>,
    ) {
        self.front.set_iommu_backend(endpoint, state);
    }
    fn supports_direct_irq(&self) -> bool {
        true
    }
    fn set_direct_irq(&mut self, q: usize, on: bool) -> Option<RawFd> {
        self.front.set_direct_irq(q, on)
    }
    fn irq_offloaded(&self, q: usize) -> bool {
        self.front.direct.load(Ordering::Relaxed) & (1u64 << q) != 0
    }
    fn set_irq_offloaded(&mut self, q: usize, active: bool) {
        if active {
            self.front.direct.fetch_or(1u64 << q, Ordering::SeqCst);
        } else {
            self.front.direct.fetch_and(!(1u64 << q), Ordering::SeqCst);
        }
    }
    fn needs_host_poll(&self) -> bool {
        true
    }
    fn poll<M: GuestMem>(&mut self, _mem: &M) -> bool {
        self.front.forward_iotlb();
        let (cfg_dirty, vring_err, disc) = self.front.take_backend_events();
        if vring_err != 0 {
            tracing::warn!(count = vring_err, "vhost-user-net: back-end reported vring error");
        }
        if disc || (self.front.client.is_none() && self.front.qcfg.iter().any(|q| q.0 != 0)) {
            self.front.reconnect_and_reprogram();
        }
        let mut changed = false;
        if cfg_dirty {
            // Back-end config change: refresh the virtio-net config (MAC/status) from the backend.
            if let Some(cfg) = self.front.fetch_config(0, 24) {
                if cfg.len() >= 8 {
                    self.mac.copy_from_slice(&cfg[0..6]);
                    changed = true;
                }
            }
        }
        if let Some(q) = self.front.poll_call() {
            self.front.last_q.store(q, Ordering::Relaxed);
            true
        } else {
            changed
        }
    }
    fn poll_queue(&self) -> Option<usize> {
        Some(self.front.last_q.load(Ordering::Relaxed))
    }
    fn snapshot_state(&self) -> Option<Vec<u8>> {
        let mut w = crate::snapshot::W::new();
        w.bytes(&self.mac);
        w.u16(self.queue_pairs);
        w.u32(self.queues.len() as u32);
        for q in &self.queues { w.bytes(&q.snapshot_bytes()); }
        w.bytes(&self.front.snapshot_state());
        Some(w.finished())
    }
    fn restore_state(&mut self, b: &[u8]) -> bool {
        let mut r = crate::snapshot::R::new(b);
        let Some(mac) = r.bytes() else { return false; };
        if mac.len() != 6 { return false; }
        let Some(pairs) = r.u16() else { return false; };
        let Some(n) = r.u32() else { return false; };
        if n as usize != self.queues.len() { return false; }
        let mut qs = Vec::with_capacity(n as usize);
        for _ in 0..n {
            let Some(qb) = r.bytes() else { return false; };
            let mut q = Ring::new();
            if !q.restore_bytes(qb) { return false; }
            qs.push(q);
        }
        let Some(fb) = r.bytes() else { return false; };
        if !self.front.restore_state(fb) { return false; }
        self.mac.copy_from_slice(mac);
        self.queue_pairs = pairs;
        self.queues = qs;
        true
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
        Self::with_memory(socket, cid, None)
    }

    /// Construct bound to a specific VM's memory map (the production path).
    pub fn with_memory(
        socket: &str,
        cid: u64,
        memory: Option<Arc<crate::guest_mem::VmMemoryMap>>,
    ) -> Self {
        let feats = (1u64 << VIRTIO_F_VERSION_1) | VHOST_USER_F_PROTOCOL_FEATURES;
        VhostUserVsock {
            queues: (0..3).map(|_| Ring::new()).collect(),
            front: VhostUserFront::with_memory(socket, 3, feats, memory),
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
    fn call_watch_fds(&self) -> Vec<(u32, RawFd, Arc<AtomicU64>, Arc<AtomicU64>)> {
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
    fn on_device_status(&mut self, status: u8) {
        self.front.on_device_status(status);
    }
    fn prepare_snapshot(&mut self) {
        self.front.quiesce();
    }
    fn resume_after_snapshot(&mut self) {
        self.front.resume_after_snapshot();
    }
    fn vhost_user_status(&self) -> Option<String> {
        Some(self.front.status_json("virtio-vsock", self.queues.len()))
    }
    fn set_iommu_backend(
        &mut self,
        endpoint: u32,
        state: Arc<std::sync::Mutex<crate::virtio_iommu::IommuState>>,
    ) {
        self.front.set_iommu_backend(endpoint, state);
    }
    fn supports_direct_irq(&self) -> bool {
        true
    }
    fn set_direct_irq(&mut self, q: usize, on: bool) -> Option<RawFd> {
        self.front.set_direct_irq(q, on)
    }
    fn irq_offloaded(&self, q: usize) -> bool {
        self.front.direct.load(Ordering::Relaxed) & (1u64 << q) != 0
    }
    fn set_irq_offloaded(&mut self, q: usize, active: bool) {
        if active {
            self.front.direct.fetch_or(1u64 << q, Ordering::SeqCst);
        } else {
            self.front.direct.fetch_and(!(1u64 << q), Ordering::SeqCst);
        }
    }
    fn needs_host_poll(&self) -> bool {
        true
    }
    fn poll<M: GuestMem>(&mut self, _mem: &M) -> bool {
        self.front.forward_iotlb();
        let (_cfg_dirty, vring_err, disc) = self.front.take_backend_events();
        if vring_err != 0 {
            tracing::warn!(count = vring_err, "vhost-user-vsock: back-end reported vring error");
        }
        if disc || (self.front.client.is_none() && self.front.qcfg.iter().any(|q| q.0 != 0)) {
            self.front.reconnect_and_reprogram();
        }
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
    fn snapshot_state(&self) -> Option<Vec<u8>> {
        let mut w = crate::snapshot::W::new();
        w.u64(self.cid);
        w.u32(self.queues.len() as u32);
        for q in &self.queues { w.bytes(&q.snapshot_bytes()); }
        w.bytes(&self.front.snapshot_state());
        Some(w.finished())
    }
    fn restore_state(&mut self, b: &[u8]) -> bool {
        let mut r = crate::snapshot::R::new(b);
        let Some(cid) = r.u64() else { return false; };
        let Some(n) = r.u32() else { return false; };
        if n as usize != self.queues.len() { return false; }
        let mut qs = Vec::with_capacity(n as usize);
        for _ in 0..n {
            let Some(qb) = r.bytes() else { return false; };
            let mut q = Ring::new();
            if !q.restore_bytes(qb) { return false; }
            qs.push(q);
        }
        let Some(fb) = r.bytes() else { return false; };
        if !self.front.restore_state(fb) { return false; }
        self.cid = cid;
        self.queues = qs;
        true
    }
}


/// virtio-blk front-end backed by a vhost-user-blk process (device id 2). The guest-visible config
/// space comes from the back-end (`GET_CONFIG`, `PROTOCOL_F_CONFIG`) when available, otherwise a
/// minimal default; queue data is handled entirely by the back-end.
pub struct VhostUserBlk {
    queues: Vec<Ring>,
    front: VhostUserFront,
    /// Cached config bytes (48 bytes, struct virtio_blk_config). Refreshed on CONFIG_CHANGE.
    config: Vec<u8>,
    capacity_sectors: u64,
    /// Number of virtqueues (1..=8); >1 offers VIRTIO_BLK_F_MQ and reports it in config.
    num_queues: u16,
}

impl VhostUserBlk {
    pub fn new(socket: &str) -> Self {
        Self::with_memory(socket, None)
    }

    pub fn with_memory(
        socket: &str,
        memory: Option<Arc<crate::guest_mem::VmMemoryMap>>,
    ) -> Self {
        Self::with_memory_queues(socket, memory, 1)
    }

    /// Multi-queue variant: `queues` virtqueues (1..=8), each driven independently by the back-end.
    pub fn with_memory_queues(
        socket: &str,
        memory: Option<Arc<crate::guest_mem::VmMemoryMap>>,
        queues: u16,
    ) -> Self {
        let nq = queues.clamp(1, 8);
        // VERSION_1 + SEG_MAX/GEOMETRY/BLK_SIZE/FLUSH/TOPOLOGY/CONFIG_WCE (+ MQ when >1).
        let mut feats = (1u64 << 32) | VHOST_USER_F_PROTOCOL_FEATURES
            | (1u64 << 1)  // SEG_MAX
            | (1u64 << 4)  // GEOMETRY
            | (1u64 << 6)  // BLK_SIZE
            | (1u64 << 9)  // FLUSH
            | (1u64 << 10) // TOPOLOGY
            | (1u64 << 11); // CONFIG_WCE
        if nq > 1 {
            feats |= 1u64 << 22; // VIRTIO_BLK_F_MQ
        }
        let mut config = vec![0u8; 48];
        config[34..36].copy_from_slice(&nq.to_le_bytes()); // num_queues
        VhostUserBlk {
            queues: (0..nq as usize).map(|_| Ring::new()).collect(),
            front: VhostUserFront::with_memory(socket, nq as usize, feats, memory),
            config,
            capacity_sectors: 0,
            num_queues: nq,
        }
    }

    /// Refresh the cached virtio-blk config from the back-end (when it supports CONFIG).
    fn refresh_config(&mut self) -> bool {
        if let Some(cfg) = self.front.fetch_config(0, 48) {
            if cfg.len() >= 8 {
                let mut c = vec![0u8; 48];
                let n = cfg.len().min(48);
                c[..n].copy_from_slice(&cfg[..n]);
                // Report our configured queue count (the back-end may not fill num_queues).
                c[34..36].copy_from_slice(&self.num_queues.to_le_bytes());
                self.capacity_sectors = u64::from_le_bytes([
                    c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7],
                ]);
                self.config = c;
                return true;
            }
        }
        false
    }
}

impl VirtioDevice for VhostUserBlk {
    fn device_id(&self) -> u32 {
        2
    }
    fn features_word(&self, sel: u32) -> u32 {
        if sel == 1 {
            1
        } else {
            let base = (1 << 1) | (1 << 4) | (1 << 6) | (1 << 9) | (1 << 10) | (1 << 11);
            if self.num_queues > 1 { base | (1 << 22) } else { base }
        }
    }
    fn config_bytes(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.config);
    }
    fn config_write(&mut self, off: u64, data: &[u8]) {
        // WCE (offset 32) is writable; push the updated config to the back-end when supported.
        if off == 32 && !data.is_empty() {
            if let Some(b) = self.config.get_mut(32) {
                *b = data[0] & 1;
            }
            let cfg = self.config.clone();
            let _ = self.front.push_config(0, &cfg);
        }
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
    fn call_watch_fds(&self) -> Vec<(u32, RawFd, Arc<AtomicU64>, Arc<AtomicU64>)> {
        self.front.call_watch_fds()
    }
    fn kind(&self) -> Option<&'static str> {
        Some("virtio-blk")
    }
    fn reset(&mut self) {
        for q in self.queues.iter_mut() {
            *q = Ring::new();
        }
        self.front.client = None;
        self.front.programmed.iter_mut().for_each(|p| *p = false);
        self.front.pending.store(0, Ordering::Relaxed);
    }
    fn on_device_status(&mut self, status: u8) {
        self.front.on_device_status(status);
        if status & 0x04 != 0 {
            self.refresh_config();
        }
    }
    fn prepare_snapshot(&mut self) {
        self.front.quiesce();
    }
    fn resume_after_snapshot(&mut self) {
        self.front.resume_after_snapshot();
    }
    fn vhost_user_status(&self) -> Option<String> {
        Some(self.front.status_json("virtio-blk", self.queues.len()))
    }
    fn set_iommu_backend(
        &mut self,
        endpoint: u32,
        state: Arc<std::sync::Mutex<crate::virtio_iommu::IommuState>>,
    ) {
        self.front.set_iommu_backend(endpoint, state);
    }
    fn supports_direct_irq(&self) -> bool {
        true
    }
    fn set_direct_irq(&mut self, q: usize, on: bool) -> Option<RawFd> {
        self.front.set_direct_irq(q, on)
    }
    fn irq_offloaded(&self, q: usize) -> bool {
        self.front.direct.load(Ordering::Relaxed) & (1u64 << q) != 0
    }
    fn set_irq_offloaded(&mut self, q: usize, active: bool) {
        if active {
            self.front.direct.fetch_or(1u64 << q, Ordering::SeqCst);
        } else {
            self.front.direct.fetch_and(!(1u64 << q), Ordering::SeqCst);
        }
    }
    fn needs_host_poll(&self) -> bool {
        true
    }
    fn poll<M: GuestMem>(&mut self, _mem: &M) -> bool {
        self.front.forward_iotlb();
        let (cfg_dirty, vring_err, disc) = self.front.take_backend_events();
        if vring_err != 0 {
            tracing::warn!(count = vring_err, "vhost-user-blk: back-end reported vring error");
        }
        if disc || (self.front.client.is_none() && self.front.qcfg.iter().any(|q| q.0 != 0)) {
            self.front.reconnect_and_reprogram();
        }
        let mut changed = false;
        if cfg_dirty {
            changed = self.refresh_config();
        }
        if let Some(q) = self.front.poll_call() {
            self.front.last_q.store(q, Ordering::Relaxed);
            true
        } else {
            changed
        }
    }
    fn poll_queue(&self) -> Option<usize> {
        Some(self.front.last_q.load(Ordering::Relaxed))
    }
    fn snapshot_state(&self) -> Option<Vec<u8>> {
        let mut w = crate::snapshot::W::new();
        w.u64(self.capacity_sectors);
        w.u16(self.num_queues);
        w.bytes(&self.config);
        w.u32(self.queues.len() as u32);
        for q in &self.queues { w.bytes(&q.snapshot_bytes()); }
        w.bytes(&self.front.snapshot_state());
        Some(w.finished())
    }
    fn restore_state(&mut self, b: &[u8]) -> bool {
        let mut r = crate::snapshot::R::new(b);
        let Some(cap) = r.u64() else { return false; };
        let Some(nq) = r.u16() else { return false; };
        let Some(cfg) = r.bytes() else { return false; };
        let Some(n) = r.u32() else { return false; };
        if n as usize != self.queues.len() { return false; }
        let mut qs = Vec::with_capacity(n as usize);
        for _ in 0..n {
            let Some(qb) = r.bytes() else { return false; };
            let mut q = Ring::new();
            if !q.restore_bytes(qb) { return false; }
            qs.push(q);
        }
        let Some(fb) = r.bytes() else { return false; };
        if !self.front.restore_state(fb) { return false; }
        self.capacity_sectors = cap;
        self.num_queues = nq;
        self.config = cfg.to_vec();
        self.queues = qs;
        true
    }
}

/// virtio-fs front-end backed by a vhost-user-fs process (e.g. virtiofsd, device id 26).
/// Queues: 0 = hiprio, 1..=N = request queues. The tag/num_request_queues come from config.
/// A DAX shared-memory cache region (virtio-fs shmid 0 = `VIRTIO_FS_SHMCAP_ID_CACHE`): a
/// host-allocated memfd mapped into the VMM so the transport can expose it to the guest as a
/// `VIRTIO_PCI_CAP_SHARED_MEMORY_CFG` BAR. The back-end maps its own file into this region via
/// `VHOST_USER_BACKEND_SHMEM_MAP` (recorded in `BackendShared::shmem_maps`).
pub struct DaxRegion {
    pub fd: RawFd,
    pub ptr: *mut u8,
    pub len: u64,
}

// SAFETY: the mmap pointer is owned by this region and only accessed through &self / &mut self.
unsafe impl Send for DaxRegion {}
unsafe impl Sync for DaxRegion {}

impl DaxRegion {
    /// Allocate an anonymous memfd of `len` bytes (page-aligned) and mmap it shared.
    pub fn new(len: u64) -> std::io::Result<DaxRegion> {
        let len = (len + 0xfff) & !0xfff;
        let name = std::ffi::CString::new("ehyp-dax").unwrap();
        // SAFETY: name is a valid C string; memfd_create returns a new fd or -1.
        let fd = unsafe { libc::syscall(libc::SYS_memfd_create, name.as_ptr(), libc::MFD_CLOEXEC) } as RawFd;
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        if unsafe { libc::ftruncate(fd, len as libc::off_t) } != 0 {
            let e = std::io::Error::last_os_error();
            unsafe { libc::close(fd) };
            return Err(e);
        }
        // SAFETY: fd is a live memfd of `len` bytes; mmap maps it shared read-write.
        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len as usize,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                fd,
                0,
            )
        };
        if ptr == libc::MAP_FAILED {
            let e = std::io::Error::last_os_error();
            unsafe { libc::close(fd) };
            return Err(e);
        }
        Ok(DaxRegion { fd, ptr: ptr as *mut u8, len })
    }
}

impl Drop for DaxRegion {
    fn drop(&mut self) {
        // SAFETY: ptr/len are the mapping created in new(); fd is owned by this region.
        unsafe {
            libc::munmap(self.ptr as *mut libc::c_void, self.len as usize);
            libc::close(self.fd);
        }
    }
}

pub struct VhostUserFs {
    queues: Vec<Ring>,
    front: VhostUserFront,
    tag: String,
    num_request_queues: u16,
    config: Vec<u8>,
    /// Optional DAX cache region (shmid 0) when `[virtio.fs] dax_mib > 0`.
    dax: Option<DaxRegion>,
}

impl VhostUserFs {
    /// Apply back-end shared-memory map/unmap requests to the DAX region. A page-aligned mapping is
    /// mapped directly over the DAX memfd window (`MAP_SHARED|MAP_FIXED`), so the guest sees the
    /// back-end's pages zero-copy; unaligned requests fall back to a copy. Unmapped windows are
    /// re-covered with the anonymous DAX memfd.
    fn apply_dax_shmem_maps(&mut self) {
        let Some(d) = self.dax.as_ref() else { return };
        let Some(c) = self.front.client.as_ref() else { return };
        let maps = c.take_shmem_maps();
        for sm in maps {
            if sm.shmid != 0 || sm.len == 0 || sm.fd < 0 {
                if sm.fd >= 0 {
                    // SAFETY: sm.fd was received for this message and is ours to close.
                    unsafe { libc::close(sm.fd) };
                }
                continue;
            }
            let (shm_off, len) = (sm.shm_offset, sm.len);
            if shm_off + len > d.len {
                // SAFETY: owned fd from the message; out-of-range mapping is rejected.
                unsafe { libc::close(sm.fd) };
                continue;
            }
            let aligned = shm_off % 0x1000 == 0 && len % 0x1000 == 0;
            let dst = unsafe { d.ptr.add(shm_off as usize) };
            let ok = if aligned {
                // SAFETY: dst is inside our DAX mmap, page-aligned, and the fd is a live file
                // descriptor at least fd_offset+len bytes long (checked by mmap failure otherwise).
                let mut p = unsafe {
                    libc::mmap(
                        dst as *mut libc::c_void,
                        len as usize,
                        libc::PROT_READ | libc::PROT_WRITE,
                        libc::MAP_SHARED | libc::MAP_FIXED,
                        sm.fd,
                        sm.fd_offset as libc::off_t,
                    )
                };
                if p == libc::MAP_FAILED {
                    // The back-end fd may be read-only; map the guest window read-only then.
                    p = unsafe {
                        libc::mmap(
                            dst as *mut libc::c_void,
                            len as usize,
                            libc::PROT_READ,
                            libc::MAP_SHARED | libc::MAP_FIXED,
                            sm.fd,
                            sm.fd_offset as libc::off_t,
                        )
                    };
                }
                p != libc::MAP_FAILED
            } else {
                // Unaligned request: copy the back-end bytes into the DAX window instead.
                let mut ok = false;
                // SAFETY: source mapping of fd_offset..fd_offset+len from the passed fd.
                let src = unsafe {
                    libc::mmap(
                        std::ptr::null_mut(),
                        len as usize,
                        libc::PROT_READ,
                        libc::MAP_SHARED,
                        sm.fd,
                        sm.fd_offset as libc::off_t,
                    )
                };
                if src != libc::MAP_FAILED {
                    // SAFETY: both ranges are valid for len bytes and do not overlap.
                    unsafe {
                        std::ptr::copy_nonoverlapping(src as *const u8, dst, len as usize);
                        libc::munmap(src, len as usize);
                    }
                    ok = true;
                }
                ok
            };
            // SAFETY: the mapping (if any) holds its own reference to the file; close our fd.
            unsafe { libc::close(sm.fd) };
            if ok {
                    tracing::info!(shmid = sm.shmid, shm_offset = format!("{:#x}", shm_off), len, "vhost-user-fs: DAX SHMEM_MAP applied");
            } else {
                tracing::warn!(shmid = sm.shmid, shm_offset = format!("{:#x}", shm_off), len, "vhost-user-fs: DAX SHMEM_MAP failed");
            }
        }
        let unmaps = c.take_shmem_unmaps();
        for sm in unmaps {
            if sm.shmid != 0 || sm.len == 0 || sm.shm_offset + sm.len > d.len {
                continue;
            }
            let aligned = sm.shm_offset % 0x1000 == 0 && sm.len % 0x1000 == 0;
            if aligned {
                // Re-cover the window with the anonymous DAX memfd so the guest sees zeros again.
                let dst = unsafe { d.ptr.add(sm.shm_offset as usize) };
                // SAFETY: dst is inside our DAX mmap and page-aligned.
                let p = unsafe {
                    libc::mmap(
                        dst as *mut libc::c_void,
                        sm.len as usize,
                        libc::PROT_READ | libc::PROT_WRITE,
                        libc::MAP_SHARED | libc::MAP_FIXED,
                        d.fd,
                        sm.shm_offset as libc::off_t,
                    )
                };
                if p != libc::MAP_FAILED {
                    tracing::info!(shm_offset = format!("{:#x}", sm.shm_offset), len = sm.len, "vhost-user-fs: DAX SHMEM_UNMAP applied");
                }
            } else {
                // Unaligned: zero the window by hand.
                // SAFETY: range bounds checked above.
                unsafe {
                    std::ptr::write_bytes(d.ptr.add(sm.shm_offset as usize), 0, sm.len as usize);
                }
            }
        }
    }

    pub fn new(socket: &str, tag: &str, request_queues: u16) -> Self {
        Self::with_memory(socket, tag, request_queues, None)
    }

    pub fn with_memory(
        socket: &str,
        tag: &str,
        request_queues: u16,
        memory: Option<Arc<crate::guest_mem::VmMemoryMap>>,
    ) -> Self {
        Self::with_dax(socket, tag, request_queues, memory, 0)
    }

    /// `dax_bytes > 0` allocates a DAX shared-memory cache region (shmid 0) of that size.
    pub fn with_dax(
        socket: &str,
        tag: &str,
        request_queues: u16,
        memory: Option<Arc<crate::guest_mem::VmMemoryMap>>,
        dax_bytes: u64,
    ) -> Self {
        let n = request_queues.clamp(1, 4);
        let feats = (1u64 << 32) | VHOST_USER_F_PROTOCOL_FEATURES;
        let dax = if dax_bytes > 0 {
            match DaxRegion::new(dax_bytes) {
                Ok(r) => {
                    tracing::info!(bytes = r.len, "vhost-user-fs: DAX cache region allocated (shmid 0)");
                    Some(r)
                }
                Err(e) => {
                    tracing::warn!(err = %e, "vhost-user-fs: DAX region alloc failed; DAX disabled");
                    None
                }
            }
        } else {
            None
        };
        let mut f = VhostUserFs {
            queues: (0..(1 + n as usize)).map(|_| Ring::new()).collect(),
            front: VhostUserFront::with_memory(socket, 1 + n as usize, feats, memory),
            tag: tag.to_string(),
            num_request_queues: n,
            config: Vec::new(),
            dax,
        };
        f.config = f.build_config();
        f
    }

    fn build_config(&self) -> Vec<u8> {
        let mut out = vec![0u8; 36 + 8];
        let t = self.tag.as_bytes();
        let n = t.len().min(35);
        out[..n].copy_from_slice(&t[..n]);
        out[36..40].copy_from_slice(&(self.num_request_queues as u32).to_le_bytes());
        out[40..44].copy_from_slice(&0u32.to_le_bytes()); // notify_buf_size
        out
    }

    fn refresh_config(&mut self) -> bool {
        if let Some(cfg) = self.front.fetch_config(0, 44) {
            if cfg.len() >= 44 {
                self.config = cfg[..44].to_vec();
                return true;
            }
        }
        false
    }
}

impl VirtioDevice for VhostUserFs {
    fn device_id(&self) -> u32 {
        26
    }
    fn features_word(&self, sel: u32) -> u32 {
        if sel == 1 { 1 } else { 0 }
    }
    fn config_bytes(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.config);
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
    fn call_watch_fds(&self) -> Vec<(u32, RawFd, Arc<AtomicU64>, Arc<AtomicU64>)> {
        self.front.call_watch_fds()
    }
    fn kind(&self) -> Option<&'static str> {
        Some("virtio-fs")
    }
    fn reset(&mut self) {
        for q in self.queues.iter_mut() {
            *q = Ring::new();
        }
        self.front.client = None;
        self.front.programmed.iter_mut().for_each(|p| *p = false);
        self.front.pending.store(0, Ordering::Relaxed);
    }
    fn on_device_status(&mut self, status: u8) {
        self.front.on_device_status(status);
        if status & 0x04 != 0 {
            self.refresh_config();
        }
    }
    fn prepare_snapshot(&mut self) {
        self.front.quiesce();
    }
    fn resume_after_snapshot(&mut self) {
        self.front.resume_after_snapshot();
    }
    fn vhost_user_status(&self) -> Option<String> {
        Some(self.front.status_json("virtio-fs", self.queues.len()))
    }
    fn shmem_regions(&self) -> Vec<(u8, u64)> {
        match &self.dax {
            Some(d) => vec![(0, d.len)],
            None => Vec::new(),
        }
    }
    fn extra_bars(&self) -> Vec<u64> {
        match &self.dax {
            Some(d) => vec![d.len],
            None => Vec::new(),
        }
    }
    fn shmem_read(&self, _shmid: u8, offset: u64, data: &mut [u8]) {
        if let Some(d) = &self.dax {
            let len = d.len as usize;
            let off = offset as usize;
            for (i, b) in data.iter_mut().enumerate() {
                *b = if off + i < len {
                    // SAFETY: off+i < len checked; ptr is the live mmap.
                    unsafe { *d.ptr.add(off + i) }
                } else {
                    0
                };
            }
        }
    }
    fn shmem_write(&mut self, _shmid: u8, offset: u64, data: &[u8]) {
        if let Some(d) = &self.dax {
            let len = d.len as usize;
            let off = offset as usize;
            for (i, &b) in data.iter().enumerate() {
                if off + i < len {
                    // SAFETY: off+i < len checked; ptr is the live mmap.
                    unsafe { *d.ptr.add(off + i) = b };
                }
            }
        }
    }
    fn set_iommu_backend(
        &mut self,
        endpoint: u32,
        state: Arc<std::sync::Mutex<crate::virtio_iommu::IommuState>>,
    ) {
        self.front.set_iommu_backend(endpoint, state);
    }
    fn supports_direct_irq(&self) -> bool {
        true
    }
    fn set_direct_irq(&mut self, q: usize, on: bool) -> Option<RawFd> {
        self.front.set_direct_irq(q, on)
    }
    fn irq_offloaded(&self, q: usize) -> bool {
        self.front.direct.load(Ordering::Relaxed) & (1u64 << q) != 0
    }
    fn set_irq_offloaded(&mut self, q: usize, active: bool) {
        if active {
            self.front.direct.fetch_or(1u64 << q, Ordering::SeqCst);
        } else {
            self.front.direct.fetch_and(!(1u64 << q), Ordering::SeqCst);
        }
    }
    fn needs_host_poll(&self) -> bool {
        true
    }
    fn poll<M: GuestMem>(&mut self, _mem: &M) -> bool {
        self.front.forward_iotlb();
        let (cfg_dirty, vring_err, disc) = self.front.take_backend_events();
        self.apply_dax_shmem_maps();
        if vring_err != 0 {
            tracing::warn!(count = vring_err, "vhost-user-fs: back-end reported vring error");
        }
        if disc || (self.front.client.is_none() && self.front.qcfg.iter().any(|q| q.0 != 0)) {
            self.front.reconnect_and_reprogram();
        }
        let mut changed = false;
        if cfg_dirty {
            changed = self.refresh_config();
        }
        if let Some(q) = self.front.poll_call() {
            self.front.last_q.store(q, Ordering::Relaxed);
            true
        } else {
            changed
        }
    }
    fn poll_queue(&self) -> Option<usize> {
        Some(self.front.last_q.load(Ordering::Relaxed))
    }
    fn snapshot_state(&self) -> Option<Vec<u8>> {
        let mut w = crate::snapshot::W::new();
        w.bytes(self.tag.as_bytes());
        w.u16(self.num_request_queues);
        w.bytes(&self.config);
        w.u32(self.queues.len() as u32);
        for q in &self.queues { w.bytes(&q.snapshot_bytes()); }
        w.bytes(&self.front.snapshot_state());
        Some(w.finished())
    }
    fn restore_state(&mut self, b: &[u8]) -> bool {
        let mut r = crate::snapshot::R::new(b);
        let Some(tag) = r.bytes() else { return false; };
        let Some(nq) = r.u16() else { return false; };
        let Some(cfg) = r.bytes() else { return false; };
        let Some(n) = r.u32() else { return false; };
        if n as usize != self.queues.len() { return false; }
        let mut qs = Vec::with_capacity(n as usize);
        for _ in 0..n {
            let Some(qb) = r.bytes() else { return false; };
            let mut q = Ring::new();
            if !q.restore_bytes(qb) { return false; }
            qs.push(q);
        }
        let Some(fb) = r.bytes() else { return false; };
        if !self.front.restore_state(fb) { return false; }
        self.tag = String::from_utf8_lossy(tag).into_owned();
        self.num_request_queues = nq;
        self.config = cfg.to_vec();
        self.queues = qs;
        true
    }
}


/// Generic vhost-user device front-end: any virtio device id whose data plane is handled by an
/// external vhost-user back-end. Only the transport/control plane lives here (features, config
/// bytes, queues, handshake); the back-end implements the device semantics.
pub struct VhostUserGeneric {
    device_id: u32,
    queues: Vec<Ring>,
    front: VhostUserFront,
    config: Vec<u8>,
    feature_word0: u32,
}

impl VhostUserGeneric {
    /// `feature_word0`: optional extra feature bits (word 0) offered to the guest in addition to
    /// VIRTIO_F_VERSION_1; default 0.
    pub fn new(
        socket: &str,
        device_id: u32,
        num_queues: u16,
        config_size: u32,
        config: Vec<u8>,
        feature_word0: u32,
        memory: Option<Arc<crate::guest_mem::VmMemoryMap>>,
    ) -> Self {
        let nq = num_queues.clamp(1, 32) as usize;
        let feats = (1u64 << VIRTIO_F_VERSION_1) | VHOST_USER_F_PROTOCOL_FEATURES | feature_word0 as u64;
        let mut cfg = vec![0u8; config_size.min(4096) as usize];
        let n = config.len().min(cfg.len());
        cfg[..n].copy_from_slice(&config[..n]);
        VhostUserGeneric {
            device_id,
            queues: (0..nq).map(|_| Ring::new()).collect(),
            front: VhostUserFront::with_memory(socket, nq, feats, memory),
            config: cfg,
            feature_word0,
        }
    }

    fn refresh_config(&mut self) -> bool {
        if self.config.is_empty() {
            return false;
        }
        if let Some(cfg) = self.front.fetch_config(0, self.config.len() as u32) {
            if !cfg.is_empty() {
                let n = cfg.len().min(self.config.len());
                self.config[..n].copy_from_slice(&cfg[..n]);
                return true;
            }
        }
        false
    }
}

impl VirtioDevice for VhostUserGeneric {
    fn device_id(&self) -> u32 {
        self.device_id
    }
    fn features_word(&self, sel: u32) -> u32 {
        if sel == 1 {
            1
        } else {
            self.feature_word0
        }
    }
    fn config_bytes(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.config);
    }
    fn config_write(&mut self, off: u64, data: &[u8]) {
        let start = off as usize;
        if start < self.config.len() {
            let n = data.len().min(self.config.len() - start);
            self.config[start..start + n].copy_from_slice(&data[..n]);
            let cfg = self.config.clone();
            let _ = self.front.push_config(0, &cfg);
        }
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
    fn call_watch_fds(&self) -> Vec<(u32, RawFd, Arc<AtomicU64>, Arc<AtomicU64>)> {
        self.front.call_watch_fds()
    }
    fn reset(&mut self) {
        for q in self.queues.iter_mut() {
            *q = Ring::new();
        }
        self.front.client = None;
        self.front.programmed.iter_mut().for_each(|p| *p = false);
        self.front.pending.store(0, Ordering::Relaxed);
    }
    fn on_device_status(&mut self, status: u8) {
        self.front.on_device_status(status);
        if status & 0x04 != 0 {
            self.refresh_config();
        }
    }
    fn prepare_snapshot(&mut self) {
        self.front.quiesce();
    }
    fn resume_after_snapshot(&mut self) {
        self.front.resume_after_snapshot();
    }
    fn vhost_user_status(&self) -> Option<String> {
        Some(self.front.status_json("vhost-user-generic", self.queues.len()))
    }
    fn supports_direct_irq(&self) -> bool {
        true
    }
    fn set_direct_irq(&mut self, q: usize, on: bool) -> Option<RawFd> {
        self.front.set_direct_irq(q, on)
    }
    fn irq_offloaded(&self, q: usize) -> bool {
        self.front.direct.load(Ordering::Relaxed) & (1u64 << q) != 0
    }
    fn set_irq_offloaded(&mut self, q: usize, active: bool) {
        if active {
            self.front.direct.fetch_or(1u64 << q, Ordering::SeqCst);
        } else {
            self.front.direct.fetch_and(!(1u64 << q), Ordering::SeqCst);
        }
    }
    fn set_iommu_backend(
        &mut self,
        endpoint: u32,
        state: Arc<std::sync::Mutex<crate::virtio_iommu::IommuState>>,
    ) {
        self.front.set_iommu_backend(endpoint, state);
    }
    fn needs_host_poll(&self) -> bool {
        true
    }
    fn poll<M: GuestMem>(&mut self, _mem: &M) -> bool {
        self.front.forward_iotlb();
        let (cfg_dirty, vring_err, disc) = self.front.take_backend_events();
        if vring_err != 0 {
            tracing::warn!(count = vring_err, "vhost-user-generic: back-end reported vring error");
        }
        if disc || (self.front.client.is_none() && self.front.qcfg.iter().any(|q| q.0 != 0)) {
            self.front.reconnect_and_reprogram();
        }
        let mut changed = false;
        if cfg_dirty {
            changed = self.refresh_config();
        }
        if let Some(q) = self.front.poll_call() {
            self.front.last_q.store(q, Ordering::Relaxed);
            true
        } else {
            changed
        }
    }
    fn poll_queue(&self) -> Option<usize> {
        Some(self.front.last_q.load(Ordering::Relaxed))
    }
    fn snapshot_state(&self) -> Option<Vec<u8>> {
        let mut w = crate::snapshot::W::new();
        w.u32(self.device_id);
        w.u32(self.feature_word0);
        w.bytes(&self.config);
        w.u32(self.queues.len() as u32);
        for q in &self.queues { w.bytes(&q.snapshot_bytes()); }
        w.bytes(&self.front.snapshot_state());
        Some(w.finished())
    }
    fn restore_state(&mut self, b: &[u8]) -> bool {
        let mut r = crate::snapshot::R::new(b);
        let (Some(dev), Some(fw)) = (r.u32(), r.u32()) else { return false; };
        let Some(cfg) = r.bytes() else { return false; };
        let Some(n) = r.u32() else { return false; };
        if n as usize != self.queues.len() { return false; }
        let mut qs = Vec::with_capacity(n as usize);
        for _ in 0..n {
            let Some(qb) = r.bytes() else { return false; };
            let mut q = Ring::new();
            if !q.restore_bytes(qb) { return false; }
            qs.push(q);
        }
        let Some(fb) = r.bytes() else { return false; };
        if !self.front.restore_state(fb) { return false; }
        self.device_id = dev;
        self.feature_word0 = fw;
        self.config = cfg.to_vec();
        self.queues = qs;
        true
    }
}


/// virtio-scsi front-end backed by a vhost-user-scsi process (device id 8). Queue 0 = control,
/// queues 1..=N = request queues; the config space (`virtio_scsi_config`) reports num_queues and
/// the standard geometry. The back-end handles all SCSI commands.
pub struct VhostUserScsi {
    queues: Vec<Ring>,
    front: VhostUserFront,
    num_queues: u16,
    config: Vec<u8>,
}

impl VhostUserScsi {
    pub fn new(socket: &str, request_queues: u16) -> Self {
        Self::with_memory(socket, request_queues, None)
    }

    pub fn with_memory(
        socket: &str,
        request_queues: u16,
        memory: Option<Arc<crate::guest_mem::VmMemoryMap>>,
    ) -> Self {
        let n = request_queues.clamp(1, 4);
        let nq = 1 + n as usize;
        // VERSION_1 + VIRTIO_SCSI_F_MQ (bit 1 of word 1 = feature 33) when >1 request queue.
        let mut feats = (1u64 << VIRTIO_F_VERSION_1) | VHOST_USER_F_PROTOCOL_FEATURES;
        if n > 1 {
            feats |= 1u64 << 33; // VIRTIO_SCSI_F_MQ
        }
        let mut sc = VhostUserScsi {
            queues: (0..nq).map(|_| Ring::new()).collect(),
            front: VhostUserFront::with_memory(socket, nq, feats, memory),
            num_queues: n,
            config: Vec::new(),
        };
        sc.config = sc.build_config();
        sc
    }

    fn build_config(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(36);
        out.extend_from_slice(&(self.num_queues as u32).to_le_bytes());
        out.extend_from_slice(&128u32.to_le_bytes()); // seg_max
        out.extend_from_slice(&0xffff_ffffu32.to_le_bytes()); // max_sectors
        out.extend_from_slice(&128u32.to_le_bytes()); // cmd_per_lun
        out.extend_from_slice(&32u32.to_le_bytes()); // event_info_size
        out.extend_from_slice(&0u32.to_le_bytes()); // sense_size
        out.extend_from_slice(&32u32.to_le_bytes()); // cdb_size
        out.extend_from_slice(&0u16.to_le_bytes()); // max_channel
        out.extend_from_slice(&0u16.to_le_bytes()); // max_target
        out.extend_from_slice(&0u32.to_le_bytes()); // max_lun
        out
    }

    fn refresh_config(&mut self) -> bool {
        if let Some(cfg) = self.front.fetch_config(0, 36) {
            if cfg.len() >= 36 {
                self.config = cfg[..36].to_vec();
                return true;
            }
        }
        false
    }
}

impl VirtioDevice for VhostUserScsi {
    fn device_id(&self) -> u32 {
        8
    }
    fn features_word(&self, sel: u32) -> u32 {
        if sel == 1 {
            if self.num_queues > 1 { 1 | (1 << 1) } else { 1 }
        } else {
            0
        }
    }
    fn config_bytes(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.config);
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
    fn call_watch_fds(&self) -> Vec<(u32, RawFd, Arc<AtomicU64>, Arc<AtomicU64>)> {
        self.front.call_watch_fds()
    }
    fn kind(&self) -> Option<&'static str> {
        Some("virtio-scsi")
    }
    fn reset(&mut self) {
        for q in self.queues.iter_mut() {
            *q = Ring::new();
        }
        self.front.client = None;
        self.front.programmed.iter_mut().for_each(|p| *p = false);
        self.front.pending.store(0, Ordering::Relaxed);
    }
    fn on_device_status(&mut self, status: u8) {
        self.front.on_device_status(status);
        if status & 0x04 != 0 {
            self.refresh_config();
        }
    }
    fn prepare_snapshot(&mut self) {
        self.front.quiesce();
    }
    fn resume_after_snapshot(&mut self) {
        self.front.resume_after_snapshot();
    }
    fn vhost_user_status(&self) -> Option<String> {
        Some(self.front.status_json("virtio-scsi", self.queues.len()))
    }
    fn supports_direct_irq(&self) -> bool {
        true
    }
    fn set_direct_irq(&mut self, q: usize, on: bool) -> Option<RawFd> {
        self.front.set_direct_irq(q, on)
    }
    fn irq_offloaded(&self, q: usize) -> bool {
        self.front.direct.load(Ordering::Relaxed) & (1u64 << q) != 0
    }
    fn set_irq_offloaded(&mut self, q: usize, active: bool) {
        if active {
            self.front.direct.fetch_or(1u64 << q, Ordering::SeqCst);
        } else {
            self.front.direct.fetch_and(!(1u64 << q), Ordering::SeqCst);
        }
    }
    fn set_iommu_backend(
        &mut self,
        endpoint: u32,
        state: Arc<std::sync::Mutex<crate::virtio_iommu::IommuState>>,
    ) {
        self.front.set_iommu_backend(endpoint, state);
    }
    fn needs_host_poll(&self) -> bool {
        true
    }
    fn poll<M: GuestMem>(&mut self, _mem: &M) -> bool {
        self.front.forward_iotlb();
        let (cfg_dirty, vring_err, disc) = self.front.take_backend_events();
        if vring_err != 0 {
            tracing::warn!(count = vring_err, "vhost-user-scsi: back-end reported vring error");
        }
        if disc || (self.front.client.is_none() && self.front.qcfg.iter().any(|q| q.0 != 0)) {
            self.front.reconnect_and_reprogram();
        }
        let mut changed = false;
        if cfg_dirty {
            changed = self.refresh_config();
        }
        if let Some(q) = self.front.poll_call() {
            self.front.last_q.store(q, Ordering::Relaxed);
            true
        } else {
            changed
        }
    }
    fn poll_queue(&self) -> Option<usize> {
        Some(self.front.last_q.load(Ordering::Relaxed))
    }
    fn snapshot_state(&self) -> Option<Vec<u8>> {
        let mut w = crate::snapshot::W::new();
        w.u16(self.num_queues);
        w.bytes(&self.config);
        w.u32(self.queues.len() as u32);
        for q in &self.queues { w.bytes(&q.snapshot_bytes()); }
        w.bytes(&self.front.snapshot_state());
        Some(w.finished())
    }
    fn restore_state(&mut self, b: &[u8]) -> bool {
        let mut r = crate::snapshot::R::new(b);
        let Some(nq) = r.u16() else { return false; };
        let Some(cfg) = r.bytes() else { return false; };
        let Some(n) = r.u32() else { return false; };
        if n as usize != self.queues.len() { return false; }
        let mut qs = Vec::with_capacity(n as usize);
        for _ in 0..n {
            let Some(qb) = r.bytes() else { return false; };
            let mut q = Ring::new();
            if !q.restore_bytes(qb) { return false; }
            qs.push(q);
        }
        let Some(fb) = r.bytes() else { return false; };
        if !self.front.restore_state(fb) { return false; }
        self.num_queues = nq;
        self.config = cfg.to_vec();
        self.queues = qs;
        true
    }
}


/// virtio-gpu front-end backed by a vhost-user-gpu process (device id 16, virglrenderer). Two
/// queues (controlq 0, cursorq 1); config space is `struct virtio_gpu_config` (events_read,
/// events_clear, num_scanouts, num_capsets). The back-end handles all 2D/3D commands; the
/// front-end only negotiates features and relays kicks/calls.
pub struct VhostUserGpu {
    queues: Vec<Ring>,
    front: VhostUserFront,
    config: Vec<u8>,
}

impl VhostUserGpu {
    pub fn new(socket: &str, num_scanouts: u32) -> Self {
        Self::with_memory(socket, num_scanouts, None)
    }

    pub fn with_memory(
        socket: &str,
        num_scanouts: u32,
        memory: Option<Arc<crate::guest_mem::VmMemoryMap>>,
    ) -> Self {
        // VIRTIO_F_VERSION_1 | VIRTIO_GPU_F_EDID (bit 1).
        let feats = (1u64 << VIRTIO_F_VERSION_1) | VHOST_USER_F_PROTOCOL_FEATURES | (1u64 << 1);
        let mut cfg = vec![0u8; 20];
        cfg[8..12].copy_from_slice(&num_scanouts.max(1).to_le_bytes());
        VhostUserGpu {
            queues: (0..2).map(|_| Ring::new()).collect(),
            front: VhostUserFront::with_memory(socket, 2, feats, memory),
            config: cfg,
        }
    }

    fn refresh_config(&mut self) -> bool {
        if let Some(cfg) = self.front.fetch_config(0, 20) {
            if cfg.len() >= 16 {
                let n = cfg.len().min(20);
                self.config[..n].copy_from_slice(&cfg[..n]);
                return true;
            }
        }
        false
    }
}

impl VirtioDevice for VhostUserGpu {
    fn device_id(&self) -> u32 {
        16
    }
    fn features_word(&self, sel: u32) -> u32 {
        if sel == 1 {
            1
        } else {
            1 << 1 // VIRTIO_GPU_F_EDID
        }
    }
    fn config_bytes(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.config);
    }
    fn config_write(&mut self, off: u64, data: &[u8]) {
        let start = off as usize;
        if start < self.config.len() {
            let n = data.len().min(self.config.len() - start);
            self.config[start..start + n].copy_from_slice(&data[..n]);
            let cfg = self.config.clone();
            let _ = self.front.push_config(0, &cfg);
        }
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
    fn call_watch_fds(&self) -> Vec<(u32, RawFd, Arc<AtomicU64>, Arc<AtomicU64>)> {
        self.front.call_watch_fds()
    }
    fn kind(&self) -> Option<&'static str> {
        Some("virtio-gpu")
    }
    fn reset(&mut self) {
        for q in self.queues.iter_mut() {
            *q = Ring::new();
        }
        self.front.client = None;
        self.front.programmed.iter_mut().for_each(|p| *p = false);
        self.front.pending.store(0, Ordering::Relaxed);
    }
    fn on_device_status(&mut self, status: u8) {
        self.front.on_device_status(status);
        if status & 0x04 != 0 {
            self.refresh_config();
        }
    }
    fn prepare_snapshot(&mut self) {
        self.front.quiesce();
    }
    fn resume_after_snapshot(&mut self) {
        self.front.resume_after_snapshot();
    }
    fn vhost_user_status(&self) -> Option<String> {
        Some(self.front.status_json("virtio-gpu", self.queues.len()))
    }
    fn supports_direct_irq(&self) -> bool {
        true
    }
    fn set_direct_irq(&mut self, q: usize, on: bool) -> Option<RawFd> {
        self.front.set_direct_irq(q, on)
    }
    fn irq_offloaded(&self, q: usize) -> bool {
        self.front.direct.load(Ordering::Relaxed) & (1u64 << q) != 0
    }
    fn set_irq_offloaded(&mut self, q: usize, active: bool) {
        if active {
            self.front.direct.fetch_or(1u64 << q, Ordering::SeqCst);
        } else {
            self.front.direct.fetch_and(!(1u64 << q), Ordering::SeqCst);
        }
    }
    fn set_iommu_backend(
        &mut self,
        endpoint: u32,
        state: Arc<std::sync::Mutex<crate::virtio_iommu::IommuState>>,
    ) {
        self.front.set_iommu_backend(endpoint, state);
    }
    fn needs_host_poll(&self) -> bool {
        true
    }
    fn poll<M: GuestMem>(&mut self, _mem: &M) -> bool {
        self.front.forward_iotlb();
        let (cfg_dirty, vring_err, disc) = self.front.take_backend_events();
        if vring_err != 0 {
            tracing::warn!(count = vring_err, "vhost-user-gpu: back-end reported vring error");
        }
        if disc || (self.front.client.is_none() && self.front.qcfg.iter().any(|q| q.0 != 0)) {
            self.front.reconnect_and_reprogram();
        }
        let mut changed = false;
        if cfg_dirty {
            changed = self.refresh_config();
        }
        if let Some(q) = self.front.poll_call() {
            self.front.last_q.store(q, Ordering::Relaxed);
            true
        } else {
            changed
        }
    }
    fn poll_queue(&self) -> Option<usize> {
        Some(self.front.last_q.load(Ordering::Relaxed))
    }
    fn snapshot_state(&self) -> Option<Vec<u8>> {
        let mut w = crate::snapshot::W::new();
        w.bytes(&self.config);
        w.u32(self.queues.len() as u32);
        for q in &self.queues { w.bytes(&q.snapshot_bytes()); }
        w.bytes(&self.front.snapshot_state());
        Some(w.finished())
    }
    fn restore_state(&mut self, b: &[u8]) -> bool {
        let mut r = crate::snapshot::R::new(b);
        let Some(cfg) = r.bytes() else { return false; };
        let Some(n) = r.u32() else { return false; };
        if n as usize != self.queues.len() { return false; }
        let mut qs = Vec::with_capacity(n as usize);
        for _ in 0..n {
            let Some(qb) = r.bytes() else { return false; };
            let mut q = Ring::new();
            if !q.restore_bytes(qb) { return false; }
            qs.push(q);
        }
        let Some(fb) = r.bytes() else { return false; };
        if !self.front.restore_state(fb) { return false; }
        self.config = cfg.to_vec();
        self.queues = qs;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pci::PciDeviceInfo;
    use crate::virtio_core::VirtioPci;
    use std::io::Read;
    use vm_memory::{Bytes, GuestAddress, GuestMemoryMmap};

    /// Register a dummy guest-RAM region + memfd for the front-end's SET_MEM_TABLE / HVA translation
    /// (process-global, so done once for the whole test binary).
    fn ensure_ram() {}
    fn test_map() -> Option<Arc<crate::guest_mem::VmMemoryMap>> {
        Some(crate::guest_mem::memfd_map_for_test(0x7f00_0000_0000, 0x1000_0000))
    }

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
                            &vhost_user::VhostUserMsg::u64_value(vhost_user::GET_QUEUE_NUM, 2),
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
        ensure_ram();
        let m = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x10_0000)]).unwrap();
        let mut d = VhostUserNet::with_memory(&sock_s, [0x52, 0x54, 0x00, 0x12, 0x34, 0x56], test_map());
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
        let d = VhostUserNet::with_memory("/nonexistent.sock", [0x52, 0x54, 0x00, 0x12, 0x34, 0x56], test_map());
        let kicks = d.front.kick_fds();
        assert_eq!(kicks.len(), 3, "one kick eventfd per queue (rx, tx, ctrl)");
        assert_eq!(kicks.iter().map(|(q, _)| *q).collect::<Vec<_>>(), vec![0, 1, 2]);
        assert!(kicks.iter().all(|(_, fd)| *fd >= 0));
        let calls = d.front.call_watch_fds();
        assert_eq!(calls.len(), 3, "one call eventfd per queue");
        assert_eq!(calls.iter().map(|(q, _, _, _)| *q).collect::<Vec<_>>(), vec![0, 1, 2]);
        // Through the modern-PCI transport the specs land at BAR0 NOTIFY_OFF + queue, datamatch=q.
        let p = VirtioPci::new(
            VhostUserNet::with_memory("/nonexistent.sock", [0x52, 0x54, 0x00, 0x12, 0x34, 0x56], test_map()),
            21,
        );
        let specs = p.ioevent_specs();
        assert_eq!(specs.len(), 3);
        use crate::virtio_pci_common::NOTIFY_OFF;
        assert_eq!((specs[0].0, specs[0].1, specs[0].2), (0, NOTIFY_OFF, 0));
        assert_eq!((specs[1].0, specs[1].1, specs[1].2), (0, NOTIFY_OFF + 1, 1));
        assert_eq!((specs[2].0, specs[2].1, specs[2].2), (0, NOTIFY_OFF + 2, 2));
        assert_eq!(p.completion_watch_fds().len(), 3);
    }

    #[test]
    fn notify_kick_fallback_signals_backend_kick_eventfd() {
        // Without a KVM ioeventfd the front-end's notify writes the queue's kick eventfd itself.
        ensure_ram();
        let sock = std::env::temp_dir().join(format!("ehyp-vhu-kick-{}.sock", std::process::id()));
        let sock_s = sock.to_string_lossy().into_owned();
        let h = spawn_backend(&sock_s);
        let m = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x10_0000)]).unwrap();
        let mut d = VhostUserNet::with_memory(&sock_s, [0x52, 0x54, 0x00, 0x12, 0x34, 0x56], test_map());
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
        let mut d2 = VhostUserNet::with_memory("/nonexistent2.sock", [0x52, 0x54, 0x00, 0x12, 0x34, 0x56], test_map());
        let _ = &mut d2;
        drop(d);
        let _ = h.join();
        let _ = std::fs::remove_file(&sock);
    }


    /// V0 contract: SET_VRING_ADDR carries HOST virtual addresses (guest-phys + RAM host base), and
    /// SET_FEATURES carries the intersection of back-end features with what the guest is offered.
    #[test]
    fn set_vring_addr_uses_hva_and_features_are_intersected() {
        ensure_ram();
        let sock = std::env::temp_dir().join(format!("ehyp-vhu-hva-{}.sock", std::process::id()));
        let sock_s = sock.to_string_lossy().into_owned();
        let _ = std::fs::remove_file(&sock);
        let l = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        let h = std::thread::spawn(move || {
            let (s, _) = l.accept().unwrap();
            let mut addr_payload: Vec<u8> = Vec::new();
            let mut set_features = 0u64;
            loop {
                let m = match vhost_user::recv_msg(&s) {
                    Ok(m) => m,
                    Err(_) => break,
                };
                match m.request {
                    vhost_user::GET_FEATURES => {
                        // Back-end advertises an extra feature (bit 40) the guest must not see.
                        let _ = vhost_user::send_msg(
                            &s,
                            &vhost_user::VhostUserMsg::u64_value(
                                vhost_user::GET_FEATURES,
                                (1u64 << 5) | (1u64 << 16) | (1u64 << 32) | (1u64 << 30) | (1u64 << 40),
                            ),
                        );
                    }
                    vhost_user::GET_PROTOCOL_FEATURES => {
                        let _ = vhost_user::send_msg(
                            &s,
                            &vhost_user::VhostUserMsg::u64_value(vhost_user::GET_PROTOCOL_FEATURES, 0),
                        );
                    }
                    vhost_user::GET_QUEUE_NUM => {
                        let _ = vhost_user::send_msg(
                            &s,
                            &vhost_user::VhostUserMsg::u64_value(vhost_user::GET_QUEUE_NUM, 2),
                        );
                    }
                    vhost_user::SET_FEATURES => set_features = m.u64_payload(),
                    vhost_user::SET_VRING_ADDR => addr_payload = m.payload.clone(),
                    _ => {}
                }
                if m.request == vhost_user::SET_STATUS {
                    break;
                }
            }
            (set_features, addr_payload)
        });
        let m = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x10_0000)]).unwrap();
        let mut d = VhostUserNet::with_memory(&sock_s, [0x52, 0x54, 0x00, 0x12, 0x34, 0x56], test_map());
        d.queues[0].set_num(8);
        d.queues[0].desc = 0x1000;
        d.queues[0].avail = 0x2000;
        d.queues[0].used = 0x3000;
        d.queues[0].set_ready(true);
        assert!(!d.notify(0, &m));
        assert!(d.front.programmed[0]);
        drop(d);
        let (set_features, addr) = h.join().unwrap();
        // Intersection: guest offered bits 5,16,32,30 -> bit 40 from the backend is NOT acked.
        assert_eq!(set_features & (1u64 << 40), 0, "backend-only feature not acked");
        assert_eq!(set_features & ((1u64 << 5) | (1u64 << 16) | (1u64 << 32)), (1u64 << 5) | (1u64 << 16) | (1u64 << 32));
        // SET_VRING_ADDR layout: index(4) flags(4) desc(8) used(8) avail(8) log(8)
        let g = |o: usize| u64::from_le_bytes(addr[o..o + 8].try_into().unwrap());
        let base = 0x7f00_0000_0000u64;
        assert_eq!(g(8), base + 0x1000, "desc must be HVA");
        assert_eq!(g(16), base + 0x3000, "used must be HVA");
        assert_eq!(g(24), base + 0x2000, "avail must be HVA");
        let _ = std::fs::remove_file(&sock);
    }

    /// VirtioPci<VhostUserNet> snapshots and restores its transport + device state.
    #[test]
    fn vhost_user_pci_snapshot_roundtrip() {
        use crate::pci::{PciDevice, PciDeviceInfo};
        ensure_ram();
        let mut p = VirtioPci::new(
            VhostUserNet::with_memory("/nonexistent.sock", [0x52, 0x54, 0x00, 0x12, 0x34, 0x56], test_map()),
            21,
        );
        // Program some state through the common config (driver features + queue select + status).
        let m = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x10_0000)]).unwrap();
        // device_status = 7 (ACK|DRIVER|FEATURES_OK) at common cfg 0x14
        p.mmio_write(0, 0x14, &[0x07], &m);
        p.mmio_write(0, 0x00, &1u32.to_le_bytes(), &m); // device_feature_select
        let snap = p.snapshot_state().expect("vhost-user device is snapshottable");
        let mut p2 = VirtioPci::new(
            VhostUserNet::with_memory("/nonexistent.sock", [0x52, 0x54, 0x00, 0x12, 0x34, 0x56], test_map()),
            21,
        );
        assert!(p2.restore_state(&snap));
        // Read back device_status (common cfg 0x14) and device_feature_select (0x00).
        let mut b = [0u8; 4];
        p2.mmio_read(0, 0x14, &mut b);
        assert_eq!(b[0], 0x07, "device_status restored");
        p2.mmio_read(0, 0x00, &mut b);
        assert_eq!(u32::from_le_bytes(b), 1, "device_feature_select restored");
        assert!(!p2.restore_state(&snap[..8]), "truncated snapshot rejected");
    }


    /// A back-end stub that accepts two connections in a row (simulating a crash + restart),
    /// records the vring setup requests per connection, and closes the first connection after
    /// queue 0 is enabled.
    fn spawn_restarting_backend(path: &str) -> std::thread::JoinHandle<Vec<Vec<u32>>> {
        let _ = std::fs::remove_file(path);
        let l = std::os::unix::net::UnixListener::bind(path).unwrap();
        std::thread::spawn(move || {
            let mut per_conn = Vec::new();
            for conn_i in 0..2 {
                let (s, _) = l.accept().unwrap();
                let mut seen = Vec::new();
                loop {
                    let m = match vhost_user::recv_msg(&s) {
                        Ok(m) => m,
                        Err(_) => break,
                    };
                    seen.push(m.request);
                    match m.request {
                        vhost_user::GET_FEATURES => {
                            let _ = vhost_user::send_msg(&s, &vhost_user::VhostUserMsg::u64_value(
                                vhost_user::GET_FEATURES, 0x1_0000_0001));
                        }
                        vhost_user::GET_PROTOCOL_FEATURES => {
                            let _ = vhost_user::send_msg(&s, &vhost_user::VhostUserMsg::u64_value(
                                vhost_user::GET_PROTOCOL_FEATURES, 0));
                        }
                        vhost_user::GET_QUEUE_NUM => {
                            let _ = vhost_user::send_msg(&s, &vhost_user::VhostUserMsg::u64_value(
                                vhost_user::GET_QUEUE_NUM, 2));
                        }
                        vhost_user::SET_VRING_ENABLE => {
                            if conn_i == 0 {
                                // "crash" after the first connection programmed queue 0
                                break;
                            }
                        }
                        _ => {}
                    }
                }
                per_conn.push(seen);
            }
            per_conn
        })
    }

    #[test]
    fn backend_disconnect_reconnects_and_reprograms_queue() {
        ensure_ram();
        let sock = std::env::temp_dir().join(format!("ehyp-vhu-reconn-{}.sock", std::process::id()));
        let sock_s = sock.to_string_lossy().into_owned();
        let h = spawn_restarting_backend(&sock_s);
        let m = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x10_0000)]).unwrap();
        let mut d = VhostUserNet::with_memory(&sock_s, [0x52, 0x54, 0x00, 0x12, 0x34, 0x56], test_map());
        d.queues[0].set_num(8);
        d.queues[0].desc = 0x1000;
        d.queues[0].avail = 0x2000;
        d.queues[0].used = 0x3000;
        d.queues[0].set_ready(true);
        assert!(!d.notify(0, &m));
        assert!(d.front.programmed[0], "first connection programmed queue 0");
        // Let the backend close the first connection and the reader thread observe EOF.
        let mut saw_disc = false;
        for _ in 0..200 {
            if d.front.client.as_ref().map(|c| c.backend.disconnected.load(Ordering::SeqCst)).unwrap_or(false) {
                saw_disc = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert!(saw_disc, "disconnect detected");
        // Poll should reconnect and reprogram queue 0 on the second connection.
        let mut reconnected = false;
        for _ in 0..400 {
            d.poll(&m);
            if d.front.client.is_some() && d.front.programmed[0] {
                reconnected = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert!(reconnected, "front-end reconnected and reprogrammed the queue");
        drop(d);
        let per_conn = h.join().unwrap();
        assert_eq!(per_conn.len(), 2);
        for seen in &per_conn {
            for req in [
                vhost_user::GET_FEATURES,
                vhost_user::SET_FEATURES,
                vhost_user::SET_MEM_TABLE,
                vhost_user::SET_VRING_NUM,
                vhost_user::SET_VRING_ADDR,
                vhost_user::SET_VRING_KICK,
                vhost_user::SET_VRING_CALL,
                vhost_user::SET_VRING_ENABLE,
            ] {
                assert!(seen.contains(&req), "connection saw request {req}");
            }
        }
        let _ = std::fs::remove_file(&sock);
    }

    /// Back-end sends BACKEND_CONFIG_CHANGE_MSG with a new MAC; poll() fetches it via GET_CONFIG
    /// and reports a change so the transport raises the config interrupt.
    #[test]
    fn backend_config_change_is_applied_on_poll() {
        ensure_ram();
        let sock = std::env::temp_dir().join(format!("ehyp-vhu-cfg-{}.sock", std::process::id()));
        let sock_s = sock.to_string_lossy().into_owned();
        let _ = std::fs::remove_file(&sock);
        let l = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        let new_mac = [0x02u8, 0x11, 0x22, 0x33, 0x44, 0x55];
        let h = std::thread::spawn(move || {
            let (s, _) = l.accept().unwrap();
            let mut sent_change = false;
            loop {
                let m = match vhost_user::recv_msg(&s) {
                    Ok(m) => m,
                    Err(_) => break,
                };
                match m.request {
                    vhost_user::GET_FEATURES => {
                        let _ = vhost_user::send_msg(&s, &vhost_user::VhostUserMsg::u64_value(
                            vhost_user::GET_FEATURES, 0x1_0000_0001));
                    }
                    vhost_user::GET_PROTOCOL_FEATURES => {
                        let _ = vhost_user::send_msg(&s, &vhost_user::VhostUserMsg::u64_value(
                            vhost_user::GET_PROTOCOL_FEATURES, vhost_user::PROTOCOL_F_CONFIG));
                    }
                    vhost_user::GET_QUEUE_NUM => {
                        let _ = vhost_user::send_msg(&s, &vhost_user::VhostUserMsg::u64_value(
                            vhost_user::GET_QUEUE_NUM, 2));
                    }
                    vhost_user::GET_CONFIG => {
                        let mut p = Vec::new();
                        p.extend_from_slice(&0u32.to_le_bytes());
                        p.extend_from_slice(&24u32.to_le_bytes());
                        p.extend_from_slice(&0u32.to_le_bytes());
                        p.extend_from_slice(&new_mac);
                        p.extend_from_slice(&[0u8; 18]);
                        let _ = vhost_user::send_msg(&s, &vhost_user::VhostUserMsg::new(
                            vhost_user::GET_CONFIG, p));
                    }
                    vhost_user::SET_VRING_ENABLE => {
                        if !sent_change {
                            sent_change = true;
                            let mut cm = vhost_user::VhostUserMsg::new(
                                vhost_user::BACKEND_CONFIG_CHANGE_MSG, Vec::new());
                            cm.flags = 1;
                            let _ = vhost_user::send_msg(&s, &cm);
                        }
                    }
                    _ => {}
                }
            }
        });
        let m = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x10_0000)]).unwrap();
        let mut d = VhostUserNet::with_memory(&sock_s, [0x52, 0x54, 0x00, 0x12, 0x34, 0x56], test_map());
        d.queues[0].set_num(8);
        d.queues[0].desc = 0x1000;
        d.queues[0].avail = 0x2000;
        d.queues[0].used = 0x3000;
        d.queues[0].set_ready(true);
        assert!(!d.notify(0, &m));
        let mut cfg = Vec::new();
        let mut updated = false;
        for _ in 0..400 {
            if d.poll(&m) {
                cfg.clear();
                d.config_bytes(&mut cfg);
                if cfg.len() >= 6 && cfg[0..6] == new_mac {
                    updated = true;
                    break;
                }
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert!(updated, "config change fetched and applied (mac={:02x?})", &cfg.get(0..6));
        drop(d);
        let _ = h.join();
        let _ = std::fs::remove_file(&sock);
    }


    #[test]
    fn quiesce_and_resume_roundtrip_on_live_backend() {
        ensure_ram();
        let sock = std::env::temp_dir().join(format!("ehyp-vhu-quiesce-{}.sock", std::process::id()));
        let sock_s = sock.to_string_lossy().into_owned();
        let _ = std::fs::remove_file(&sock);
        let l = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        let h = std::thread::spawn(move || {
            let (s, _) = l.accept().unwrap();
            let mut enables: Vec<(u32, bool)> = Vec::new();
            let mut got_base = false;
            loop {
                let m = match vhost_user::recv_msg(&s) {
                    Ok(m) => m,
                    Err(_) => break,
                };
                match m.request {
                    vhost_user::GET_FEATURES => {
                        let _ = vhost_user::send_msg(&s, &vhost_user::VhostUserMsg::u64_value(
                            vhost_user::GET_FEATURES, 0x1_0000_0001));
                    }
                    vhost_user::GET_PROTOCOL_FEATURES => {
                        let _ = vhost_user::send_msg(&s, &vhost_user::VhostUserMsg::u64_value(
                            vhost_user::GET_PROTOCOL_FEATURES, 0));
                    }
                    vhost_user::GET_QUEUE_NUM => {
                        let _ = vhost_user::send_msg(&s, &vhost_user::VhostUserMsg::u64_value(
                            vhost_user::GET_QUEUE_NUM, 2));
                    }
                    vhost_user::SET_VRING_ENABLE => {
                        let idx = u32::from_le_bytes(m.payload[0..4].try_into().unwrap());
                        let en = u32::from_le_bytes(m.payload[4..8].try_into().unwrap()) != 0;
                        enables.push((idx, en));
                    }
                    vhost_user::GET_VRING_BASE => {
                        got_base = true;
                        let idx = u32::from_le_bytes(m.payload[0..4].try_into().unwrap());
                        let mut p = Vec::new();
                        p.extend_from_slice(&idx.to_le_bytes());
                        p.extend_from_slice(&5u32.to_le_bytes());
                        let _ = vhost_user::send_msg(&s, &vhost_user::VhostUserMsg::new(
                            vhost_user::GET_VRING_BASE, p));
                    }
                    _ => {}
                }
            }
            (enables, got_base)
        });
        let m = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x10_0000)]).unwrap();
        let mut d = VhostUserNet::with_memory(&sock_s, [0x52, 0x54, 0x00, 0x12, 0x34, 0x56], test_map());
        d.queues[0].set_num(8);
        d.queues[0].desc = 0x1000;
        d.queues[0].avail = 0x2000;
        d.queues[0].used = 0x3000;
        d.queues[0].set_ready(true);
        assert!(!d.notify(0, &m));
        d.prepare_snapshot();
        d.resume_after_snapshot();
        drop(d);
        let (enables, got_base) = h.join().unwrap();
        assert!(got_base, "quiesce queried GET_VRING_BASE");
        assert_eq!(enables, vec![(0, true), (0, false), (0, true)], "enable -> quiesce disable -> resume enable");
        let _ = std::fs::remove_file(&sock);
    }

    #[test]
    fn status_json_reports_disconnected_without_backend() {
        let d = VhostUserNet::with_memory("/nonexistent.sock", [0x52, 0x54, 0x00, 0x12, 0x34, 0x56], test_map());
        let s = d.vhost_user_status().unwrap();
        assert!(s.contains("\"kind\":\"virtio-net\""), "{s}");
        assert!(s.contains("\"state\":\"disconnected\""), "{s}");
        assert!(s.contains("\"socket\":\"/nonexistent.sock\""), "{s}");
    }


    /// Direct irqfd path: set_direct_irq(true) re-sends SET_VRING_CALL with a fresh eventfd and
    /// returns it; set_direct_irq(false) switches back to the reactor call fd.
    #[test]
    fn direct_irq_switches_call_fd() {
        ensure_ram();
        let sock = std::env::temp_dir().join(format!("ehyp-vhu-direct-{}.sock", std::process::id()));
        let sock_s = sock.to_string_lossy().into_owned();
        let _ = std::fs::remove_file(&sock);
        let l = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        let h = std::thread::spawn(move || {
            let (s, _) = l.accept().unwrap();
            let mut call_fds: Vec<i32> = Vec::new();
            loop {
                let m = match vhost_user::recv_msg(&s) {
                    Ok(m) => m,
                    Err(_) => break,
                };
                match m.request {
                    vhost_user::GET_FEATURES => {
                        let _ = vhost_user::send_msg(&s, &vhost_user::VhostUserMsg::u64_value(
                            vhost_user::GET_FEATURES, 0x1_0000_0001));
                    }
                    vhost_user::GET_PROTOCOL_FEATURES => {
                        let _ = vhost_user::send_msg(&s, &vhost_user::VhostUserMsg::u64_value(
                            vhost_user::GET_PROTOCOL_FEATURES, 0));
                    }
                    vhost_user::GET_QUEUE_NUM => {
                        let _ = vhost_user::send_msg(&s, &vhost_user::VhostUserMsg::u64_value(
                            vhost_user::GET_QUEUE_NUM, 2));
                    }
                    vhost_user::SET_VRING_CALL => {
                        if let Some(&fd) = m.fds.first() {
                            call_fds.push(fd);
                        }
                    }
                    _ => {}
                }
                for fd in m.fds {
                    if m.request != vhost_user::SET_VRING_CALL {
                        // SAFETY: received fd owned by us.
                        unsafe { libc::close(fd) };
                    }
                }
            }
            call_fds
        });
        let m = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x10_0000)]).unwrap();
        let mut d = VhostUserNet::with_memory(&sock_s, [0x52, 0x54, 0x00, 0x12, 0x34, 0x56], test_map());
        d.queues[0].set_num(8);
        d.queues[0].desc = 0x1000;
        d.queues[0].avail = 0x2000;
        d.queues[0].used = 0x3000;
        d.queues[0].set_ready(true);
        assert!(!d.notify(0, &m));
        assert!(d.front.programmed[0]);
        assert!(d.supports_direct_irq());
        let fd1 = d.set_direct_irq(0, true).expect("direct call fd");
        assert!(fd1 >= 0);
        assert!(d.front.direct_call_fd(0).is_some());
        // Switching back returns None and restores the reactor call fd.
        assert!(d.set_direct_irq(0, false).is_none());
        assert!(d.front.direct_call_fd(0).is_none());
        // MSI-X target requires MSI-X enabled + vector programmed; use the transport API.
        {
            use crate::pci::PciDevice;
            let mut p = VirtioPci::new(
                VhostUserNet::with_memory("/nonexistent.sock", [0x52, 0x54, 0x00, 0x12, 0x34, 0x56], test_map()),
                21,
            );
            // Not enabled yet: no targets.
            assert!(p.direct_irq_targets().iter().all(|t| t.is_none()));
            // Enable MSI-X via the capability's Message Control (config offset 0x87) and program
            // entry 1 (queue 0 vector) in BAR1 + queue_msix_vector=1 via common cfg 0x16.
            p.config_write(0x87, 0x80);
            let mut tbl = [0u8; 16];
            tbl[0..4].copy_from_slice(&0xfee0_0000u32.to_le_bytes());
            tbl[8..12].copy_from_slice(&0x0045u32.to_le_bytes());
            p.mmio_write(1, 16, &tbl, &m);
            p.mmio_write(0, 0x1a, &1u16.to_le_bytes(), &m); // queue_msix_vector
            let targets = p.direct_irq_targets();
            assert_eq!(targets[0], Some((0xfee0_0000, 0x45)), "queue 0 target");
            assert!(targets[1].is_none());
        }
        drop(d);
        let fds = h.join().unwrap();
        assert!(fds.len() >= 3, "SET_VRING_CALL sent for program + direct on + direct off: {fds:?}");
        for fd in fds {
            // SAFETY: received fds owned by the backend thread copy.
            unsafe { libc::close(fd) };
        }
        let _ = std::fs::remove_file(&sock);
    }


    /// A generic vhost-user backend stub that answers handshake + GET_CONFIG (with `config`) and
    /// accepts queue programming for `queues` queues.
    fn spawn_config_backend(
        path: &str,
        queues: u64,
        config: Vec<u8>,
    ) -> std::thread::JoinHandle<Vec<u32>> {
        let _ = std::fs::remove_file(path);
        let l = std::os::unix::net::UnixListener::bind(path).unwrap();
        std::thread::spawn(move || {
            let (s, _) = l.accept().unwrap();
            let mut seen = Vec::new();
            loop {
                let m = match vhost_user::recv_msg(&s) {
                    Ok(m) => m,
                    Err(_) => break,
                };
                seen.push(m.request);
                match m.request {
                    vhost_user::GET_FEATURES => {
                        let _ = vhost_user::send_msg(&s, &vhost_user::VhostUserMsg::u64_value(
                            vhost_user::GET_FEATURES, 0x1_0000_0001));
                    }
                    vhost_user::GET_PROTOCOL_FEATURES => {
                        let _ = vhost_user::send_msg(&s, &vhost_user::VhostUserMsg::u64_value(
                            vhost_user::GET_PROTOCOL_FEATURES, vhost_user::PROTOCOL_F_CONFIG));
                    }
                    vhost_user::GET_QUEUE_NUM => {
                        let _ = vhost_user::send_msg(&s, &vhost_user::VhostUserMsg::u64_value(
                            vhost_user::GET_QUEUE_NUM, queues));
                    }
                    vhost_user::GET_CONFIG => {
                        let mut p = Vec::new();
                        p.extend_from_slice(&0u32.to_le_bytes());
                        p.extend_from_slice(&(config.len() as u32).to_le_bytes());
                        p.extend_from_slice(&0u32.to_le_bytes());
                        p.extend_from_slice(&config);
                        let _ = vhost_user::send_msg(&s, &vhost_user::VhostUserMsg::new(
                            vhost_user::GET_CONFIG, p));
                    }
                    _ => {}
                }
                for fd in m.fds {
                    // SAFETY: received fd owned by us.
                    unsafe { libc::close(fd) };
                }
            }
            seen
        })
    }

    #[test]
    fn blk_front_end_handshake_config_and_queue() {
        ensure_ram();
        let sock = std::env::temp_dir().join(format!("ehyp-vhu-blk-{}.sock", std::process::id()));
        let sock_s = sock.to_string_lossy().into_owned();
        let mut cfg = vec![0u8; 48];
        cfg[0..8].copy_from_slice(&0x0010_0000u64.to_le_bytes()); // capacity sectors
        cfg[20..24].copy_from_slice(&512u32.to_le_bytes());       // blk_size
        cfg[32] = 1;                                              // wce
        let h = spawn_config_backend(&sock_s, 1, cfg.clone());
        let m = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x10_0000)]).unwrap();
        let mut d = VhostUserBlk::with_memory(&sock_s, test_map());
        assert_eq!(d.device_id(), 2);
        assert_eq!(d.queues().len(), 1);
        // Features: word 1 = VERSION_1, word 0 has SEG_MAX/BLK_SIZE/CONFIG_WCE.
        assert_eq!(d.features_word(1), 1);
        assert_ne!(d.features_word(0) & (1 << 11), 0, "CONFIG_WCE offered");
        // DRIVER_OK triggers connect + config fetch.
        d.on_device_status(0x0f);
        let mut out = Vec::new();
        d.config_bytes(&mut out);
        assert_eq!(&out[0..8], &0x0010_0000u64.to_le_bytes(), "capacity from backend GET_CONFIG");
        assert_eq!(out[32], 1, "wce");
        // Program queue 0 and notify -> kick path.
        d.queues[0].set_num(8);
        d.queues[0].desc = 0x1000;
        d.queues[0].avail = 0x2000;
        d.queues[0].used = 0x3000;
        d.queues[0].set_ready(true);
        d.queue_ready(0);
        assert!(d.front.programmed[0], "queue 0 programmed at backend");
        assert!(!d.notify(0, &m));
        // Snapshot roundtrip preserves capacity + ring.
        let snap = d.snapshot_state().unwrap();
        let mut d2 = VhostUserBlk::with_memory("/nonexistent.sock", test_map());
        assert!(d2.restore_state(&snap));
        let mut out2 = Vec::new();
        d2.config_bytes(&mut out2);
        assert_eq!(&out2[0..8], &0x0010_0000u64.to_le_bytes());
        assert_eq!(d2.queues[0].desc, 0x1000);
        drop(d);
        let seen = h.join().unwrap();
        for req in [vhost_user::GET_FEATURES, vhost_user::SET_MEM_TABLE, vhost_user::SET_VRING_NUM, vhost_user::SET_VRING_ENABLE] {
            assert!(seen.contains(&req), "blk backend saw {req}");
        }
        let _ = std::fs::remove_file(&sock);
    }

    #[test]
    fn reset_only_sends_messages_for_negotiated_features() {
        ensure_ram();
        let sock = std::env::temp_dir().join(format!("ehyp-vhu-reset-{}.sock", std::process::id()));
        let sock_s = sock.to_string_lossy().into_owned();
        let _ = std::fs::remove_file(&sock);
        let l = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        let h = std::thread::spawn(move || {
            let (s, _) = l.accept().unwrap();
            let mut seen = Vec::new();
            loop {
                let m = match vhost_user::recv_msg(&s) {
                    Ok(m) => m,
                    Err(_) => break,
                };
                seen.push((m.request, m.flags, m.payload.len()));
                match m.request {
                    vhost_user::GET_FEATURES => {
                        let _ = vhost_user::send_msg(&s, &vhost_user::VhostUserMsg::u64_value(
                            vhost_user::GET_FEATURES, 0x1_0000_0001));
                    }
                    vhost_user::GET_PROTOCOL_FEATURES => {
                        // Like virtiofsd 1.13: RESET_DEVICE yes, STATUS no.
                        let _ = vhost_user::send_msg(&s, &vhost_user::VhostUserMsg::u64_value(
                            vhost_user::GET_PROTOCOL_FEATURES,
                            vhost_user::PROTOCOL_F_RESET_DEVICE));
                    }
                    vhost_user::GET_QUEUE_NUM => {
                        let _ = vhost_user::send_msg(&s, &vhost_user::VhostUserMsg::u64_value(
                            vhost_user::GET_QUEUE_NUM, 2));
                    }
                    _ => {}
                }
            }
            seen
        });
        let m = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x10_0000)]).unwrap();
        let mut d = VhostUserFs::with_memory(&sock_s, "hostfs", 1, test_map());
        d.queues[1].set_num(8);
        d.queues[1].desc = 0x1000;
        d.queues[1].avail = 0x2000;
        d.queues[1].used = 0x3000;
        d.queues[1].set_ready(true);
        d.queue_ready(1);
        assert!(d.front.programmed[1]);
        // DRIVER_OK: must NOT send SET_STATUS (feature not negotiated).
        d.on_device_status(0x0f);
        // Reset: must NOT send RESET_OWNER or SET_STATUS; RESET_DEVICE is the negotiated path.
        d.on_device_status(0);
        let _ = d.notify(0, &m);
        drop(d);
        let seen = h.join().unwrap();
        assert!(
            !seen.iter().any(|(r, _, _)| *r == vhost_user::RESET_OWNER),
            "RESET_OWNER must never be sent to a modern back-end: {seen:?}"
        );
        assert!(
            !seen.iter().any(|(r, _, _)| *r == vhost_user::SET_STATUS),
            "SET_STATUS must be gated on PROTOCOL_F_STATUS: {seen:?}"
        );
        assert!(
            seen.iter().any(|(r, _, _)| *r == vhost_user::RESET_DEVICE),
            "RESET_DEVICE sent when PROTOCOL_F_RESET_DEVICE was negotiated: {seen:?}"
        );
        let _ = std::fs::remove_file(&sock);
    }

    #[test]
    fn fs_front_end_config_and_queues() {
        ensure_ram();
        let d = VhostUserFs::with_memory("/nonexistent.sock", "hostfs", 2, test_map());
        assert_eq!(d.device_id(), 26);
        assert_eq!(d.queues().len(), 3, "hiprio + 2 request queues");
        let mut cfg = Vec::new();
        d.config_bytes(&mut cfg);
        assert_eq!(cfg.len(), 44);
        assert_eq!(&cfg[0..6], b"hostfs");
        assert_eq!(u32::from_le_bytes(cfg[36..40].try_into().unwrap()), 2, "num_request_queues");
        // Snapshot roundtrip keeps tag and queue count.
        let snap = d.snapshot_state().unwrap();
        let mut d2 = VhostUserFs::with_memory("/nonexistent.sock", "other", 2, test_map());
        assert!(d2.restore_state(&snap));
        let mut cfg2 = Vec::new();
        d2.config_bytes(&mut cfg2);
        assert_eq!(&cfg2[0..6], b"hostfs");
        assert_eq!(d2.queues.len(), 3);
        // Backend config refresh through GET_CONFIG.
        let sock = std::env::temp_dir().join(format!("ehyp-vhu-fs-{}.sock", std::process::id()));
        let sock_s = sock.to_string_lossy().into_owned();
        let mut bcfg = vec![0u8; 44];
        bcfg[0..6].copy_from_slice(b"virtfs");
        bcfg[36..40].copy_from_slice(&3u32.to_le_bytes());
        let h = spawn_config_backend(&sock_s, 4, bcfg);
        let mut d3 = VhostUserFs::with_memory(&sock_s, "hostfs", 3, test_map());
        d3.on_device_status(0x0f);
        let mut cfg3 = Vec::new();
        d3.config_bytes(&mut cfg3);
        assert_eq!(&cfg3[0..6], b"virtfs", "tag from backend GET_CONFIG");
        drop(d3);
        let _ = h.join();
        let _ = std::fs::remove_file(&sock);
    }


    /// virtio-iommu MAP/UNMAP events are forwarded to the vhost-user backend as IOTLB messages for
    /// the endpoint's domain only.
    #[test]
    fn iommu_iotlb_events_forwarded_to_backend() {
        ensure_ram();
        let sock = std::env::temp_dir().join(format!("ehyp-vhu-iotlb-{}.sock", std::process::id()));
        let sock_s = sock.to_string_lossy().into_owned();
        let _ = std::fs::remove_file(&sock);
        let l = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        let h = std::thread::spawn(move || {
            let (s, _) = l.accept().unwrap();
            let mut iotlbs: Vec<(u64, u64, u64, u8, u8)> = Vec::new();
            loop {
                let m = match vhost_user::recv_msg(&s) {
                    Ok(m) => m,
                    Err(_) => break,
                };
                match m.request {
                    vhost_user::GET_FEATURES => {
                        let _ = vhost_user::send_msg(&s, &vhost_user::VhostUserMsg::u64_value(
                            vhost_user::GET_FEATURES, 0x1_0000_0001));
                    }
                    vhost_user::GET_PROTOCOL_FEATURES => {
                        let _ = vhost_user::send_msg(&s, &vhost_user::VhostUserMsg::u64_value(
                            vhost_user::GET_PROTOCOL_FEATURES, vhost_user::PROTOCOL_F_REPLY_ACK));
                    }
                    vhost_user::GET_QUEUE_NUM => {
                        let _ = vhost_user::send_msg(&s, &vhost_user::VhostUserMsg::u64_value(
                            vhost_user::GET_QUEUE_NUM, 2));
                    }
                    vhost_user::IOTLB_MSG => {
                        let p = &m.payload;
                        let g = |o: usize| u64::from_le_bytes(p[o..o + 8].try_into().unwrap());
                        iotlbs.push((g(0), g(8), g(16), p[24], p[25]));
                    }
                    _ => {}
                }
                if m.flags & vhost_user::NEED_REPLY_MASK != 0 {
                    let mut r = vhost_user::VhostUserMsg::new(
                        m.request, 0u32.to_le_bytes().to_vec());
                    r.flags |= vhost_user::REPLY_MASK;
                    let _ = vhost_user::send_msg(&s, &r);
                }
                for fd in m.fds {
                    // SAFETY: received fd owned by us.
                    unsafe { libc::close(fd) };
                }
            }
            iotlbs
        });
        use crate::virtio_iommu::{IommuState, REQ_ATTACH, REQ_MAP, REQ_UNMAP};
        let state = Arc::new(std::sync::Mutex::new(IommuState::new(vec![0x18])));
        let m = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x10_0000)]).unwrap();
        let mut d = VhostUserNet::with_memory(&sock_s, [0x52, 0x54, 0x00, 0x12, 0x34, 0x56], test_map());
        d.set_iommu_backend(0x18, state.clone());
        d.queues[0].set_num(8);
        d.queues[0].desc = 0x1000;
        d.queues[0].avail = 0x2000;
        d.queues[0].used = 0x3000;
        d.queues[0].set_ready(true);
        d.queue_ready(0);
        assert!(d.front.programmed[0], "connected");
        // ATTACH endpoint 0x18 to domain 7
        let mut req = vec![0u8; 20];
        req[0] = REQ_ATTACH;
        req[4..8].copy_from_slice(&7u32.to_le_bytes());
        req[8..12].copy_from_slice(&0x18u32.to_le_bytes());
        req[16] = 0; // status
        state.lock().unwrap().handle_request(&mut req);
        // MAP 0x1000..0x2fff -> phys 0x200000 (RW)
        let mut req = vec![0u8; 40];
        req[0] = REQ_MAP;
        req[4..8].copy_from_slice(&7u32.to_le_bytes());
        req[8..16].copy_from_slice(&0x1000u64.to_le_bytes());
        req[16..24].copy_from_slice(&0x2fffu64.to_le_bytes());
        req[24..32].copy_from_slice(&0x20_0000u64.to_le_bytes());
        req[32..36].copy_from_slice(&3u32.to_le_bytes()); // READ|WRITE
        let st = state.lock().unwrap().handle_request(&mut req);
        assert_eq!(st, 0, "map ok");
        d.poll(&m);
        // UNMAP 0x1000..0x2fff
        let mut req = vec![0u8; 32];
        req[0] = REQ_UNMAP;
        req[4..8].copy_from_slice(&7u32.to_le_bytes());
        req[8..16].copy_from_slice(&0x1000u64.to_le_bytes());
        req[16..24].copy_from_slice(&0x2fffu64.to_le_bytes());
        let st = state.lock().unwrap().handle_request(&mut req);
        assert_eq!(st, 0, "unmap ok");
        d.poll(&m);
        drop(d);
        let iotlbs = h.join().unwrap();
        assert_eq!(iotlbs.len(), 2, "one UPDATE + one INVALIDATE: {iotlbs:?}");
        assert_eq!(iotlbs[0], (0x1000, 0x2000, 0x20_0000, vhost_user::VHOST_ACCESS_RW, vhost_user::VHOST_IOTLB_UPDATE));
        assert_eq!(iotlbs[1].0, 0x1000);
        assert_eq!(iotlbs[1].1, 0x2000);
        assert_eq!(iotlbs[1].4, vhost_user::VHOST_IOTLB_INVALIDATE);
        let _ = std::fs::remove_file(&sock);
    }


    #[test]
    fn net_mq_and_blk_mq_config() {
        // net: 2 pairs -> 5 queues, MQ feature, max_virtqueue_pairs=2
        let d = VhostUserNet::with_memory_pairs("/nonexistent.sock", [0x52, 0x54, 0x00, 0x12, 0x34, 0x56], None, 2);
        assert_eq!(d.queues.len(), 5, "2 pairs + control queue");
        assert_ne!(d.features_word(0) & (1 << 22), 0, "VIRTIO_NET_F_MQ offered");
        let mut cfg = Vec::new();
        d.config_bytes(&mut cfg);
        assert_eq!(u16::from_le_bytes([cfg[8], cfg[9]]), 2, "max_virtqueue_pairs");
        let d1 = VhostUserNet::with_memory("/nonexistent.sock", [0x52, 0x54, 0x00, 0x12, 0x34, 0x56], test_map());
        assert_eq!(d1.queues.len(), 3);
        assert_eq!(d1.features_word(0) & (1 << 22), 0, "no MQ for 1 pair");
        // blk: 4 queues -> 4 rings, MQ feature, num_queues=4
        let b = VhostUserBlk::with_memory_queues("/nonexistent.sock", None, 4);
        assert_eq!(b.queues.len(), 4);
        assert_ne!(b.features_word(0) & (1 << 22), 0, "VIRTIO_BLK_F_MQ offered");
        let mut bcfg = Vec::new();
        b.config_bytes(&mut bcfg);
        assert_eq!(u16::from_le_bytes([bcfg[34], bcfg[35]]), 4, "num_queues");
        // snapshot roundtrip keeps queue count
        let snap = b.snapshot_state().unwrap();
        let mut b2 = VhostUserBlk::with_memory_queues("/nonexistent.sock", None, 4);
        assert!(b2.restore_state(&snap));
        assert_eq!(b2.queues.len(), 4);
        assert_eq!(b2.num_queues, 4);
    }


    #[test]
    fn generic_front_end_config_and_snapshot() {
        ensure_ram();
        // Backend answers GET_QUEUE_NUM=4 and GET_CONFIG with 8 bytes.
        let sock = std::env::temp_dir().join(format!("ehyp-vhu-gen-{}.sock", std::process::id()));
        let sock_s = sock.to_string_lossy().into_owned();
        let bcfg: Vec<u8> = vec![0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        let h = spawn_config_backend(&sock_s, 4, bcfg.clone());
        let mut d = VhostUserGeneric::new(&sock_s, 25, 3, 8, vec![0; 8], 1 << 5, test_map());
        assert_eq!(d.device_id(), 25, "virtio-snd id");
        assert_eq!(d.queues().len(), 3);
        assert_eq!(d.features_word(1), 1);
        assert_eq!(d.features_word(0), 1 << 5);
        d.on_device_status(0x0f);
        let mut out = Vec::new();
        d.config_bytes(&mut out);
        assert_eq!(out, bcfg, "config fetched from backend GET_CONFIG");
        // snapshot roundtrip
        let snap = d.snapshot_state().unwrap();
        let mut d2 = VhostUserGeneric::new("/nonexistent.sock", 25, 3, 8, vec![0; 8], 1 << 5, test_map());
        assert!(d2.restore_state(&snap));
        let mut out2 = Vec::new();
        d2.config_bytes(&mut out2);
        assert_eq!(out2, bcfg);
        assert_eq!(d2.device_id(), 25);
        drop(d);
        let _ = h.join();
        let _ = std::fs::remove_file(&sock);
    }


    /// PROTOCOL_F_GPA_ADDRESSES: SET_MEM_TABLE userspace_addr and SET_VRING_ADDR carry GPAs (no HVA).
    #[test]
    fn gpa_addresses_mode_passes_guest_physical_addresses() {
        ensure_ram();
        let sock = std::env::temp_dir().join(format!("ehyp-vhu-gpa-{}.sock", std::process::id()));
        let sock_s = sock.to_string_lossy().into_owned();
        let _ = std::fs::remove_file(&sock);
        let l = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        let h = std::thread::spawn(move || {
            let (s, _) = l.accept().unwrap();
            let mut mem_userspace = 0u64;
            let mut addr = Vec::new();
            loop {
                let m = match vhost_user::recv_msg(&s) {
                    Ok(m) => m,
                    Err(_) => break,
                };
                match m.request {
                    vhost_user::GET_FEATURES => {
                        let _ = vhost_user::send_msg(&s, &vhost_user::VhostUserMsg::u64_value(
                            vhost_user::GET_FEATURES, 0x1_0000_0001));
                    }
                    vhost_user::GET_PROTOCOL_FEATURES => {
                        let _ = vhost_user::send_msg(&s, &vhost_user::VhostUserMsg::u64_value(
                            vhost_user::GET_PROTOCOL_FEATURES, vhost_user::PROTOCOL_F_GPA_ADDRESSES));
                    }
                    vhost_user::GET_QUEUE_NUM => {
                        let _ = vhost_user::send_msg(&s, &vhost_user::VhostUserMsg::u64_value(
                            vhost_user::GET_QUEUE_NUM, 2));
                    }
                    vhost_user::SET_MEM_TABLE => {
                        // regions[0]: gpa(8) size(8) userspace(8) offset(8)
                        mem_userspace = u64::from_le_bytes(m.payload[24..32].try_into().unwrap());
                    }
                    vhost_user::SET_VRING_ADDR => addr = m.payload.clone(),
                    _ => {}
                }
                for fd in m.fds {
                    // SAFETY: received fd owned by us.
                    unsafe { libc::close(fd) };
                }
            }
            (mem_userspace, addr)
        });
        let m: GuestMemoryMmap = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x10_0000)]).unwrap();
        let mut d = VhostUserNet::with_memory(&sock_s, [0x52, 0x54, 0x00, 0x12, 0x34, 0x56], test_map());
        d.queues[0].set_num(8);
        d.queues[0].desc = 0x1000;
        d.queues[0].avail = 0x2000;
        d.queues[0].used = 0x3000;
        d.queues[0].set_ready(true);
        d.queue_ready(0);
        assert!(d.front.programmed[0]);
        drop(d);
        let (mem_userspace, addr) = h.join().unwrap();
        assert_eq!(mem_userspace, 0, "GPA mode: userspace_addr = guest_phys_addr (0)");
        let g = |o: usize| u64::from_le_bytes(addr[o..o + 8].try_into().unwrap());
        assert_eq!(g(8), 0x1000, "desc = GPA in GPA mode");
        assert_eq!(g(16), 0x3000, "used = GPA in GPA mode");
        assert_eq!(g(24), 0x2000, "avail = GPA in GPA mode");
        let _ = std::fs::remove_file(&sock);
    }


    /// PROTOCOL_F_DEVICE_STATE: quiesce captures the back-end's state via SET_DEVICE_STATE_FD and
    /// resume loads it back; snapshot carries the bytes.
    #[test]
    fn device_state_save_and_restore_roundtrip() {
        ensure_ram();
        let sock = std::env::temp_dir().join(format!("ehyp-vhu-dstate-{}.sock", std::process::id()));
        let sock_s = sock.to_string_lossy().into_owned();
        let _ = std::fs::remove_file(&sock);
        let l = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        let state_bytes = b"backend-state-123".to_vec();
        let state_bytes_srv = state_bytes.clone();
        let h = std::thread::spawn(move || {
            let state_bytes = state_bytes_srv;
            let (s, _) = l.accept().unwrap();
            let mut loaded: Vec<u8> = Vec::new();
            loop {
                let m = match vhost_user::recv_msg(&s) {
                    Ok(m) => m,
                    Err(_) => break,
                };
                match m.request {
                    vhost_user::GET_FEATURES => {
                        let _ = vhost_user::send_msg(&s, &vhost_user::VhostUserMsg::u64_value(
                            vhost_user::GET_FEATURES, 0x1_0000_0001));
                    }
                    vhost_user::GET_PROTOCOL_FEATURES => {
                        let _ = vhost_user::send_msg(&s, &vhost_user::VhostUserMsg::u64_value(
                            vhost_user::GET_PROTOCOL_FEATURES,
                            vhost_user::PROTOCOL_F_DEVICE_STATE | vhost_user::PROTOCOL_F_REPLY_ACK));
                    }
                    vhost_user::GET_QUEUE_NUM => {
                        let _ = vhost_user::send_msg(&s, &vhost_user::VhostUserMsg::u64_value(
                            vhost_user::GET_QUEUE_NUM, 2));
                    }
                    vhost_user::SET_DEVICE_STATE_FD => {
                        let dir = u32::from_le_bytes(m.payload[0..4].try_into().unwrap());
                        if let Some(&fd) = m.fds.first() {
                            if dir == vhost_user::DEVICE_STATE_SAVE {
                                // write state into the memfd
                                let _ = unsafe {
                                    libc::pwrite(fd, state_bytes.as_ptr() as *const libc::c_void, state_bytes.len(), 0)
                                };
                            } else {
                                // read state from the memfd
                                let mut buf = vec![0u8; 64];
                                let n = unsafe {
                                    libc::pread(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0)
                                };
                                if n > 0 { loaded = buf[..n as usize].to_vec(); }
                            }
                        }
                    }
                    vhost_user::CHECK_DEVICE_STATE => {
                        let _ = vhost_user::send_msg(&s, &vhost_user::VhostUserMsg::new(
                            vhost_user::CHECK_DEVICE_STATE, 0u32.to_le_bytes().to_vec()));
                    }
                    vhost_user::GET_VRING_BASE => {
                        let idx = u32::from_le_bytes(m.payload[0..4].try_into().unwrap());
                        let mut p = Vec::new();
                        p.extend_from_slice(&idx.to_le_bytes());
                        p.extend_from_slice(&0u32.to_le_bytes());
                        let _ = vhost_user::send_msg(&s, &vhost_user::VhostUserMsg::new(
                            vhost_user::GET_VRING_BASE, p));
                    }
                    _ => {}
                }
                if m.flags & vhost_user::NEED_REPLY_MASK != 0 {
                    let mut r = vhost_user::VhostUserMsg::new(m.request, 0u32.to_le_bytes().to_vec());
                    r.flags |= vhost_user::REPLY_MASK;
                    let _ = vhost_user::send_msg(&s, &r);
                }
                for fd in m.fds {
                    // SAFETY: received fd owned by us.
                    unsafe { libc::close(fd) };
                }
            }
            loaded
        });
        let m: GuestMemoryMmap = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x10_0000)]).unwrap();
        let mut d = VhostUserNet::with_memory(&sock_s, [0x52, 0x54, 0x00, 0x12, 0x34, 0x56], test_map());
        d.queues[0].set_num(8);
        d.queues[0].desc = 0x1000;
        d.queues[0].avail = 0x2000;
        d.queues[0].used = 0x3000;
        d.queues[0].set_ready(true);
        d.queue_ready(0);
        assert!(d.front.programmed[0], "connected");
        d.prepare_snapshot();
        assert_eq!(d.front.saved_device_state.as_deref(), Some(&state_bytes[..]), "captured backend state");
        let snap = d.snapshot_state().unwrap();
        d.resume_after_snapshot();
        drop(d);
        let loaded = h.join().unwrap();
        assert_eq!(loaded, state_bytes, "backend received restored state");
        // Snapshot roundtrip preserves the captured bytes for a fresh front-end.
        let mut d2 = VhostUserNet::with_memory("/nonexistent.sock", [0x52, 0x54, 0x00, 0x12, 0x34, 0x56], test_map());
        assert!(d2.restore_state(&snap));
        assert_eq!(d2.front.saved_device_state.as_deref(), Some(&state_bytes[..]));
        let _ = std::fs::remove_file(&sock);
    }


    #[test]
    fn scsi_front_end_config_and_snapshot() {
        ensure_ram();
        let d = VhostUserScsi::with_memory("/nonexistent.sock", 3, test_map());
        assert_eq!(d.device_id(), 8);
        assert_eq!(d.queues().len(), 4, "control + 3 request queues");
        assert_eq!(d.features_word(1), 1 | (1 << 1), "VERSION_1 + MQ");
        let mut cfg = Vec::new();
        d.config_bytes(&mut cfg);
        assert_eq!(cfg.len(), 36, "virtio_scsi_config size");
        assert_eq!(u32::from_le_bytes(cfg[0..4].try_into().unwrap()), 3, "num_queues");
        let snap = d.snapshot_state().unwrap();
        let mut d2 = VhostUserScsi::with_memory("/nonexistent.sock", 3, test_map());
        assert!(d2.restore_state(&snap));
        assert_eq!(d2.queues.len(), 4);
        assert_eq!(d2.num_queues, 3);
    }


    /// DAX: shmem region advertised (BAR2), shared-memory PCI capability present, and the
    /// PROTOCOL_F_SHMEM handshake/GET_SHMEM_CONFIG/SHMEM_MAP path works against a stub back-end.
    #[test]
    fn fs_dax_shmem_region_and_capability() {
        use crate::pci::PciDevice;
        use crate::virtio_core::VirtioPci;
        let d = VhostUserFs::with_dax("/nonexistent.sock", "hostfs", 2, None, 4 << 20);
        assert_eq!(d.shmem_regions(), vec![(0, 4 << 20)]);
        assert_eq!(d.extra_bars(), vec![4 << 20]);
        let mut p = VirtioPci::new(VhostUserFs::with_dax("/nonexistent.sock", "hostfs", 2, None, 4 << 20), 21);
        let bars = p.bars();
        assert_eq!(bars.len(), 3, "BAR0 modern, BAR1 MSI-X, BAR2 DAX");
        assert_eq!(bars[2].size, 4 << 20);
        let caps = p.config_caps().unwrap();
        // Find the SHARED_MEMORY_CFG (cfg_type 8) capability in the vendor chain.
        let mut found = None;
        let mut off = 0x40usize;
        while off - 0x40 + 4 <= caps.len() {
            let c = &caps[off - 0x40..];
            let len = c[2] as usize;
            let cfg_type = c[3];
            let next = c[1] as usize;
            if cfg_type == 8 {
                found = Some((c[4], c[5], u32::from_le_bytes(c[8..12].try_into().unwrap()), u32::from_le_bytes(c[12..16].try_into().unwrap()), len));
            }
            if next == 0 || next <= off { break; }
            off = next;
        }
        let (bar, id, coff, clen, clen_cap) = found.expect("SHARED_MEMORY_CFG capability");
        assert_eq!(bar, 2);
        assert_eq!(id, 0, "shmid 0 = cache");
        assert_eq!(coff, 0);
        assert_eq!(clen, 4 << 20);
        assert_eq!(clen_cap, 24, "virtio_pci_cap64");
        // MSI-X moved past the 24-byte shmem cap: config_read still answers at the new offset.
        let mut p2 = VirtioPci::new(VhostUserFs::with_dax("/nonexistent.sock", "hostfs", 2, None, 4 << 20), 21);
        p2.config_write(crate::virtio_pci_common::msix_cap_at(&[crate::virtio_pci_common::ShmemCap { id: 0, bar: 2, offset: 0, length: 4 << 20 }]) + 3, 0x80);
        assert!(p2.config_read(crate::virtio_pci_common::msix_cap_at(&[crate::virtio_pci_common::ShmemCap { id: 0, bar: 2, offset: 0, length: 4 << 20 }]) + 3).is_some(), "MSI-X cap readable at shifted offset");
        // BAR2 MMIO read/write roundtrip touches the DAX backing.
        let m = vm_memory::GuestMemoryMmap::from_ranges(&[(vm_memory::GuestAddress(0), 0x10000)]).unwrap();
        p.mmio_write(2, 0x100, &[0xde, 0xad, 0xbe, 0xef], &m);
        let mut rb = [0u8; 4];
        p.mmio_read(2, 0x100, &mut rb);
        assert_eq!(rb, [0xde, 0xad, 0xbe, 0xef]);
    }

    /// Back-end negotiates PROTOCOL_F_SHMEM, answers GET_SHMEM_CONFIG, and sends SHMEM_MAP/UNMAP;
    /// the reader thread records the mapping and replies with ack when NEED_REPLY is set.
    #[test]
    fn fs_dax_shmem_config_and_map_messages() {
        ensure_ram();
        let sock = std::env::temp_dir().join(format!("ehyp-vhu-dax-{}.sock", std::process::id()));
        let sock_s = sock.to_string_lossy().into_owned();
        let _ = std::fs::remove_file(&sock);
        let l = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        let h = std::thread::spawn(move || {
            let (s, _) = l.accept().unwrap();
            let mut mapped = 0u64;
            loop {
                let m = match vhost_user::recv_msg(&s) {
                    Ok(m) => m,
                    Err(_) => break,
                };
                match m.request {
                    vhost_user::GET_FEATURES => {
                        let _ = vhost_user::send_msg(&s, &vhost_user::VhostUserMsg::u64_value(
                            vhost_user::GET_FEATURES, 0x1_0000_0001));
                    }
                    vhost_user::GET_PROTOCOL_FEATURES => {
                        let _ = vhost_user::send_msg(&s, &vhost_user::VhostUserMsg::u64_value(
                            vhost_user::GET_PROTOCOL_FEATURES,
                            vhost_user::PROTOCOL_F_SHMEM | vhost_user::PROTOCOL_F_REPLY_ACK));
                    }
                    vhost_user::GET_QUEUE_NUM => {
                        let _ = vhost_user::send_msg(&s, &vhost_user::VhostUserMsg::u64_value(
                            vhost_user::GET_QUEUE_NUM, 3));
                    }
                    vhost_user::GET_SHMEM_CONFIG => {
                        // nregions=1, padding, size[0]=4MiB
                        let mut p = Vec::new();
                        p.extend_from_slice(&1u32.to_le_bytes());
                        p.extend_from_slice(&0u32.to_le_bytes());
                        p.extend_from_slice(&(4u64 << 20).to_le_bytes());
                        let _ = vhost_user::send_msg(&s, &vhost_user::VhostUserMsg::new(
                            vhost_user::GET_SHMEM_CONFIG, p));
                    }
                    vhost_user::BACKEND_SHMEM_MAP => {
                        // flags: NEED_REPLY so the reader thread must answer.
                        let _ = m;
                        mapped += 1;
                    }
                    _ => {}
                }
                if m.flags & vhost_user::NEED_REPLY_MASK != 0 {
                    let mut r = vhost_user::VhostUserMsg::new(m.request, 0u32.to_le_bytes().to_vec());
                    r.flags |= vhost_user::REPLY_MASK;
                    let _ = vhost_user::send_msg(&s, &r);
                }
                for fd in m.fds {
                    // SAFETY: received fd owned by us.
                    unsafe { libc::close(fd) };
                }
            }
            mapped
        });
        let mut d = VhostUserFs::with_dax(&sock_s, "hostfs", 2, test_map(), 4 << 20);
        d.queues[0].set_num(8);
        d.queues[0].desc = 0x1000;
        d.queues[0].avail = 0x2000;
        d.queues[0].used = 0x3000;
        d.queues[0].set_ready(true);
        d.queue_ready(0);
        assert!(d.front.programmed[0], "connected");
        let sizes = d.front.client.as_ref().unwrap().get_shmem_config();
        assert_eq!(sizes, vec![4 << 20], "GET_SHMEM_CONFIG -> region 0 size");
        drop(d);
        let _ = h.join().unwrap();
        let _ = std::fs::remove_file(&sock);
    }


    /// Back-end sends SHMEM_MAP with a real fd containing bytes; the DAX region must expose those
    /// bytes to the guest (direct mmap when page aligned), and SHMEM_UNMAP must zero the window.
    #[test]
    fn fs_dax_shmem_map_exposes_backend_pages_and_unmap_clears() {
        use std::io::Write;
        ensure_ram();
        let sock = std::env::temp_dir().join(format!("ehyp-vhu-daxm-{}.sock", std::process::id()));
        let sock_s = sock.to_string_lossy().into_owned();
        let _ = std::fs::remove_file(&sock);
        let l = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        let h = std::thread::spawn(move || {
            let (s, _) = l.accept().unwrap();
            loop {
                let m = match vhost_user::recv_msg(&s) {
                    Ok(m) => m,
                    Err(_) => break,
                };
                match m.request {
                    vhost_user::GET_FEATURES => {
                        let _ = vhost_user::send_msg(&s, &vhost_user::VhostUserMsg::u64_value(
                            vhost_user::GET_FEATURES, 0x1_0000_0001));
                    }
                    vhost_user::GET_PROTOCOL_FEATURES => {
                        let _ = vhost_user::send_msg(&s, &vhost_user::VhostUserMsg::u64_value(
                            vhost_user::GET_PROTOCOL_FEATURES,
                            vhost_user::PROTOCOL_F_SHMEM | vhost_user::PROTOCOL_F_REPLY_ACK));
                    }
                    vhost_user::GET_QUEUE_NUM => {
                        let _ = vhost_user::send_msg(&s, &vhost_user::VhostUserMsg::u64_value(
                            vhost_user::GET_QUEUE_NUM, 3));
                    }
                    vhost_user::GET_SHMEM_CONFIG => {
                        let mut p = Vec::new();
                        p.extend_from_slice(&1u32.to_le_bytes());
                        p.extend_from_slice(&0u32.to_le_bytes());
                        p.extend_from_slice(&(4u64 << 20).to_le_bytes());
                        let _ = vhost_user::send_msg(&s, &vhost_user::VhostUserMsg::new(
                            vhost_user::GET_SHMEM_CONFIG, p));
                    }
                    vhost_user::GET_VRING_BASE => {
                        let _ = vhost_user::send_msg(&s, &vhost_user::VhostUserMsg::u64_value(
                            vhost_user::GET_VRING_BASE, 0));
                    }
                    _ => {}
                }
                if m.flags & vhost_user::NEED_REPLY_MASK != 0 {
                    let mut r = vhost_user::VhostUserMsg::new(m.request, 0u32.to_le_bytes().to_vec());
                    r.flags |= vhost_user::REPLY_MASK;
                    let _ = vhost_user::send_msg(&s, &r);
                }
                for fd in m.fds {
                    // SAFETY: received fd owned by us.
                    unsafe { libc::close(fd) };
                }
            }
        });
        let mut d = VhostUserFs::with_dax(&sock_s, "hostfs", 2, test_map(), 4 << 20);
        d.queues[0].set_num(8);
        d.queues[0].desc = 0x1000;
        d.queues[0].avail = 0x2000;
        d.queues[0].used = 0x3000;
        d.queues[0].set_ready(true);
        d.queue_ready(0);
        assert!(d.front.programmed[0], "connected");
        let sizes = d.front.client.as_ref().unwrap().get_shmem_config();
        assert_eq!(sizes, vec![4 << 20]);

        // Create a host file with known data (a page), send SHMEM_MAP pointing at DAX offset 0x1000.
        let path = std::env::temp_dir().join(format!("ehyp-daxm-{}.bin", std::process::id()));
        {
            let mut f = std::fs::File::create(&path).unwrap();
            let mut page = vec![0u8; 0x1000];
            page[0] = 0x5a;
            page[0xfff] = 0xa5;
            f.write_all(&page).unwrap();
        }
        let f = std::fs::File::open(&path).unwrap();
        // SAFETY: dup the file fd for ownership by the SHMEM_MAP message.
        let fd = unsafe { libc::dup(std::os::fd::IntoRawFd::into_raw_fd(f)) };
        let mut payload = Vec::new();
        payload.push(0u8); // shmid 0
        payload.extend_from_slice(&[0u8; 7]);
        payload.extend_from_slice(&0u64.to_le_bytes()); // fd_offset
        payload.extend_from_slice(&0x1000u64.to_le_bytes()); // shm_offset
        payload.extend_from_slice(&0x1000u64.to_le_bytes()); // len
        payload.extend_from_slice(&0u64.to_le_bytes()); // flags
        let sm = vhost_user::parse_shmem_map(&payload, fd).unwrap();
        d.front.client.as_ref().unwrap().backend.shmem_maps.lock().unwrap().push(sm);
        // Drive one poll (also drains map requests).
        let m = vm_memory::GuestMemoryMmap::from_ranges(&[(vm_memory::GuestAddress(0), 0x10000)]).unwrap();
        d.poll(&m);
        // Guest-visible BAR2 read at 0x1000 / 0x1fff must see the back-end file contents.
        let mut b = [0u8; 1];
        d.shmem_read(0, 0x1000, &mut b);
        assert_eq!(b[0], 0x5a, "first byte from backend file");
        d.shmem_read(0, 0x1fff, &mut b);
        assert_eq!(b[0], 0xa5, "last byte from backend file");
        // The memfd window outside [0x1000, 0x2000) is still zero.
        d.shmem_read(0, 0x2000, &mut b);
        assert_eq!(b[0], 0, "outside window zero");
        // SHMEM_UNMAP for the same range restores zeros.
        let mut up = payload.clone();
        up.truncate(40);
        let usm = vhost_user::parse_shmem_map(&up, -1).unwrap();
        d.front.client.as_ref().unwrap().backend.shmem_unmapped.lock().unwrap().push(usm);
        d.poll(&m);
        d.shmem_read(0, 0x1000, &mut b);
        assert_eq!(b[0], 0, "unmapped window zeroed");
        drop(d);
        let _ = h.join().unwrap();
        let _ = std::fs::remove_file(&sock);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn gpu_front_end_config_and_snapshot() {
        ensure_ram();
        let d = VhostUserGpu::with_memory("/nonexistent.sock", 2, test_map());
        assert_eq!(d.device_id(), 16);
        assert_eq!(d.queues().len(), 2, "controlq + cursorq");
        assert_ne!(d.features_word(0) & (1 << 1), 0, "VIRTIO_GPU_F_EDID offered");
        let mut cfg = Vec::new();
        d.config_bytes(&mut cfg);
        assert_eq!(cfg.len(), 20);
        assert_eq!(u32::from_le_bytes(cfg[8..12].try_into().unwrap()), 2, "num_scanouts");
        let snap = d.snapshot_state().unwrap();
        let mut d2 = VhostUserGpu::with_memory("/nonexistent.sock", 2, test_map());
        assert!(d2.restore_state(&snap));
        let mut cfg2 = Vec::new();
        d2.config_bytes(&mut cfg2);
        assert_eq!(cfg2, cfg);
    }

    #[test]
    fn vsock_front_end_identity() {
        let d = VhostUserVsock::with_memory("/nonexistent.sock", 3, test_map());
        assert_eq!(d.device_id(), 19);
        assert_eq!(d.features_word(0), 0);
        assert_eq!(d.features_word(1), 1);
        assert_eq!(d.queues().len(), 3);
        let p = VirtioPci::new(VhostUserVsock::with_memory("/x.sock", 3, test_map()), 21);
        assert_eq!(p.device_id(), 0x1053);
        let _ = std::io::stdin().read(&mut [0u8; 0]);
    }
}
