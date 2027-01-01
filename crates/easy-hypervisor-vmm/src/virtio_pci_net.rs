//! A modern virtio-pci transport for virtio-net, wrapping the shared [`VirtioNetMmio`] core.
//!
//! WHY: the pc machine lacks any NIC, so a stock Ubuntu image blocks in
//! `systemd-networkd-wait-online` (it waits forever for a link that never exists). qemu's q35 reference
//! always presents a virtio-net NIC, so adding one here makes the pc machine's device set match the
//! reference and lets the guest bring the interface up normally. Layout matches `virtio_pci_blk`:
//! BAR0 holds CAP_COMMON_CFG / CAP_NOTIFY_CFG / CAP_ISR_CFG / CAP_DEVICE_CFG windows with four PCI
//! vendor capabilities in config space at 0x40, plus a **MSI-X** capability (BAR1 table+PBA) so
//! drivers that require MSI-X (e.g. illumos's `vioif`, which refuses our INTx-only net with
//! `DL_ATTACH_REQ errno 22`) can attach. INTx remains as the fallback for drivers that don't enable
//! MSI-X (NetBSD/FreeBSD/Linux bind and work through it). virtio-net has TWO virtqueues (0 = receiveq,
//! 1 = transmitq), so num_queues = 2.

use crate::pci::{Bar, PciDevice, PciDeviceInfo};
use crate::virtio_pci_common::{
    self as pc, CommonCfg, CommonWrite, MsixState, QueueSnap,
};
use crate::virtio_net::{Queue, VirtioNetMmio, QUEUE_MAX};
use crate::hv::GuestMem;

// BAR0 layout (same silicon as the gpu/blk transports).
const BAR0_SIZE: u64 = 0x4000;

// BAR1: MSI-X table (offset 0) + PBA (0x1000). Offer extra vectors (config + rx + tx + spare) so a
// driver that wants a dedicated config vector plus one per queue (illumos vioif, OpenBSD vio) has
// enough; queue_msix_vector only indexes 0/1 so unused entries are harmless.
const MSIX_PBA_BAR_OFFSET: u64 = 0x1000;
/// MSI-X table entries exposed by the NIC. qemu sizes this from the queue count (2 per queue pair
/// + config + spare); our previous fixed 4 meant a guest with `queue_pairs = 2` (6 queues + config
/// = 7 vectors) lost vectors 4..6 (Linux mapped them to NO_VECTOR), so TX/RX on the extra queues
/// got no interrupt. Keep a hard ceiling and size the table from the actual queue count in `new`.
const MSIX_ENTRIES: usize = 4;
const MSIX_ENTRIES_MAX: usize = 20; // up to 8 pairs (16 data queues) + ctrl + config + spare
const MSIX_PBA_SIZE: u64 = 0x1000;
const MSIX_BAR_SIZE: u64 = MSIX_PBA_BAR_OFFSET + MSIX_PBA_SIZE;
/// One TX completion interrupt per this many advanced batches (capped).
const TX_IRQ_EVERY: u32 = 4;
// Where the MSI-X capability lives in config space (last in the vendor cap chain).
const MSIX_CAP_AT: u8 = 0x84;

// Queue count is dynamic: 2*queue_pairs data queues + 1 control queue (see VirtioNetMmio).

pub struct VirtioPciNet {
    core: VirtioNetMmio,
    queue_select: u16,
    /// Shared MSI-X state (table sized to the queue count; pending is a queue: one notify can
    /// raise RX and TX vectors in the same pass).
    msix: MsixState,
    /// LEGACY/TRANSITIONAL mode (EASY_HYPERVISOR_NET_LEGACY=1): expose a legacy 0.9.5 I/O-port BAR0 (device id
    /// 0x1000, revision 0, INTx) so a legacy-only driver (DragonFly's virtio_pci, which binds ids
    /// 0x1000..0x103F with revision 0) can drive the NIC. The same `VirtioNetMmio` core is reused; the
    /// legacy PFN writes are translated into the core's desc/avail/used ring addresses.
    legacy_mode: bool,
    /// Legacy INTx assert pending (a completed TX/RX sets ISR bit 0; reading ISR clears it).
    legacy_irq: bool,
    /// Whether we currently have the level INTx line asserted (so we can emit a deassert edge once the
    /// guest acks via the ISR read; without this the level line stays high and storms the guest).
    legacy_irq_asserted: bool,
    /// Legacy ISR status byte.
    legacy_isr: u8,
    /// Last time the level INTx line was asserted (re-assert throttle, like virtio-blk/AHCI).
    /// Legacy Device Features read toggle (0 => low 32, 1 => high 32).
    legacy_devfeat_read: u8,
    /// Legacy Guest Features write toggle.
    legacy_guestfeat_write: u8,
    /// Legacy guest features (negotiated).
    legacy_guest_features: u64,
    /// Legacy queue-select register.
    legacy_queue_select: u16,
    /// MODERN-with-INTx mode (EASY_HYPERVISOR_NET_NO_MSIX=1): a modern (0x1041, rev 1) single-memory-BAR
    /// device with NO MSI-X capability, delivering completion via the level INTx line. This is the
    /// shape illumos's vioif accepted earlier (it attaches but its mac_register fails when MSI-X is
    /// offered); the modern virtio vendor caps + config are unchanged, only the MSI-X cap/BAR is dropped.
    no_msix: bool,
    /// Interrupt fallback policy (`[irq]`): INTx is exposed/driven only when allow_intx is set.
    irq: crate::pci::IrqPolicy,
    /// virtio-iommu translation for this device (endpoint = PCI BDF, shared state).
    iommu: Option<(u32, std::sync::Arc<std::sync::Mutex<crate::virtio_iommu::IommuState>>)>,
    /// Per-queue kick eventfds for the TX/control queues (queue index, eventfd). Registered with
    /// KVM as ioeventfds by `register_vhost_ioevents` once the BAR is programmed, so a guest TX
    /// notify is handled by the dedicated net worker thread instead of exiting the vCPU.
    #[cfg(unix)]
    kick_fds: Vec<(u32, crate::sys::EventFd)>,
    /// MSI-X generation: bumped whenever the MSI-X table/enable/queue vectors change so the run
    /// loop's direct-irqfd sync re-evaluates the TX/RX queues.
    irq_gen: u64,
    /// Queues whose completion interrupt is delivered by a direct KVM irqfd (set by the run loop).
    direct: std::sync::Arc<std::sync::atomic::AtomicU64>,
    /// TX completions pending an irqfd write (bit q = queue q); set and flushed immediately in
    /// service_kick now that the driver batches kicks via VIRTIO_F_EVENT_IDX.
    pending_tx_irq: u64,
    /// Advanced TX batches since the last irqfd write (caps TX interrupts at 1/TX_IRQ_EVERY).
    tx_batches: u32,
    /// Deadline for a deferred TX completion interrupt (EHYP_NET_COALESCE_US coalescing).
    tx_irq_deadline: Option<std::time::Instant>,
    /// Per-queue last signalled used index (QEMU vq->signalled_used): EVENT_IDX checks compare
    /// against the previously signalled used index, not the pre-batch one.
    tx_signalled_used: Vec<u16>,
    /// Per-queue last signalled used index for RX queues (QEMU vq->signalled_used).
    rx_signalled_used: Vec<u16>,
    /// Per-queue direct completion eventfd (TX queues): the net worker writes it on completion and
    /// KVM injects the guest's MSI-X vector directly (no vCPU exit, no drain_pci_msi ioctl).
    #[cfg(unix)]
    direct_irq_fds: Vec<Option<crate::sys::EventFd>>,
}

/// TX queue-1 ring state shared with the net worker thread for QEMU-style polling
/// (`virtio_queue_host_notifier_aio_poll`: `vq->vring.desc && !virtio_queue_empty(vq)`):
/// bit 63 = ready && desc != 0, bits 48..63 = avail ring GPA, bits 0..16 = next_avail.
/// 0 = not ready. Updated by the device on queue setup and after each service pass.
pub(crate) static NET_TX_POLL: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn publish_tx_poll(q: &Queue) {
    let v = if q.ready && q.desc != 0 && q.avail != 0 {
        (1u64 << 63) | ((q.avail & 0xFFFF_FFFF_FFFF) << 16) | (q.next_avail as u64)
    } else {
        0
    };
    NET_TX_POLL.store(v, std::sync::atomic::Ordering::Release);
}

/// Legacy virtio-0.9.5 I/O-port BAR size: register window (0x00..) + virtio_net_config from 0x14.
const LEGACY_IO_BAR_SIZE: u64 = 0x100;

impl VirtioPciNet {
    /// Signal TX completion for queue `q` (direct irqfd when offloaded, else software MSI),
    /// honoring EVENT_IDX `used_event` and the TX_IRQ_EVERY batch cap, with an immediate flush
    /// when the TX ring is drained. Called from `handle_notify` so both the worker thread
    /// (ioeventfd) and the vCPU thread (synchronous notify) take the same path.
    fn signal_tx_done<M: GuestMem>(&mut self, q: usize, before: u16, mem: &M) {
        #[cfg(unix)]
        {
            // Interrupt coalescing for the one-frame-per-kick netbench shape: when the TX ring
            // is drained (worker caught up) we do NOT raise the completion interrupt every frame
            // — that costs a KVM irqfd + guest ISR + re-kick per frame (~half the round trip).
            // Instead defer the completion irqfd until either TX_IRQ_EVERY advanced batches or
            // EHYP_NET_COALESCE_US has elapsed since the first deferred completion (measured in
            // the worker loop via flush_due_tx_irq). The guest's TX queue fills with a few
            // in-flight frames; when the interrupt finally fires, its NAPI handler reclaims all
            // of them at once. A guest that stops sending (idle) gets the interrupt on the next
            // worker wake-up (poll timeout) so a single frame never waits forever.
            // QEMU parity (virtio_split_should_notify): notify when the used index moved past
            // the last signalled used index and vring_need_event(used_event, new, old) says the
            // driver wants an interrupt. No TX_IRQ_EVERY cap: QEMU has none, and the driver's
            // used_event (set to last_used + 3/4 free in enable_cb_delayed) already batches
            // completion interrupts. ehyp's custom cap was an invented optimization.
            let cur = self.core.queues.get(q).map(|qq| qq.indices().1).unwrap_or(before);
            let allow = if self.core.event_idx_enabled() {
                let old = self.tx_signalled_used.get(q).copied().unwrap_or(0);
                let new = cur;
                let need = self.core.queues.get(q)
                    .map(|qq| qq.should_notify_event_idx(mem, old, new))
                    .unwrap_or(true);
                if q < self.tx_signalled_used.len() {
                    self.tx_signalled_used[q] = new;
                }
                need
            } else {
                true
            };
            if allow {
                self.pending_tx_irq |= 1u64 << q;
                self.flush_tx_irq();
            }
        }
        #[cfg(not(unix))]
        {
            let _ = (q, before, mem);
        }
    }

    /// Write the irqfd (or queue the software MSI) for every queue whose TX completion was
    /// deferred by the batch coalescer.
    fn flush_tx_irq(&mut self) {
        let bits = std::mem::take(&mut self.pending_tx_irq);
        self.tx_batches = 0;
        self.tx_irq_deadline = None;
        if bits == 0 {
            return;
        }
        #[cfg(unix)]
        for q in 0..64usize {
            if bits & (1u64 << q) == 0 {
                continue;
            }
            if q < self.direct_irq_fds.len()
                && self.direct.load(std::sync::atomic::Ordering::Relaxed) & (1u64 << q) != 0
            {
                if let Some(efd) = self.direct_irq_fds[q].as_ref() {
                    let _ = efd.write(1);
                }
            } else if q < self.msix.queue_vectors.len() {
                if let Some((a, d)) = self.msix.msi_for_queue(q) {
                    self.msix.pending.push((a, d));
                }
            }
        }
    }

    pub fn new(gsi: u32) -> Self {
        Self::new_with_pairs(gsi, 1)
    }

    /// Build a virtio-net PCI device with `pairs` queue pairs (MQ when > 1).
    pub fn new_with_pairs(gsi: u32, pairs: u16) -> Self {
        let pairs = pairs.clamp(1, 8);
        VirtioPciNet {
            core: VirtioNetMmio::new_with_pairs(gsi, pairs),
            queue_select: 0,
            msix: MsixState::new(
                pc::msix_bar_index(false),
                0x84,
                ((pairs as usize) * 2 + 2).min(MSIX_ENTRIES_MAX),
                (pairs as usize) * 2 + 1,
            ),
            legacy_mode: false,
            legacy_irq: false,
            legacy_irq_asserted: false,
            legacy_isr: 0,
            legacy_devfeat_read: 0,
            legacy_guestfeat_write: 0,
            legacy_guest_features: 0,
            legacy_queue_select: 0,
            no_msix: false,
            irq: crate::pci::IrqPolicy::default(),
            iommu: None,
            #[cfg(unix)]
            kick_fds: (0..(pairs as u32 * 2 + 1))
                .filter(|q| q % 2 == 1 || *q == pairs as u32 * 2)
                .filter_map(|q| crate::sys::EventFd::new(0).ok().map(|e| (q, e)))
                .collect(),
            irq_gen: 0,
            direct: std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0)),
            pending_tx_irq: 0,
            tx_batches: 0,
            tx_irq_deadline: None,
            tx_signalled_used: vec![0u16; pairs as usize * 2 + 1],
            rx_signalled_used: vec![0u16; pairs as usize * 2 + 1],
            #[cfg(unix)]
            direct_irq_fds: (0..(pairs as usize * 2 + 1)).map(|_| None).collect(),
        }
    }

    /// Override the NIC MAC (from `[network] mac`). Must be called before the guest runs.
    pub fn set_mac(&mut self, mac: [u8; 6]) {
        self.core.set_mac(mac);
    }

    /// Attach a real host TAP backend (Linux bridge + DHCP/NAT on the host side).
    #[cfg(unix)]
    pub fn attach_tap(&mut self, tap: crate::tap::Tap) {
        self.core.attach_tap(tap);
    }

    /// Start the TAP reader thread; received frames land in the core's rx_inbox and are pumped
    /// into the guest RX queue by `poll_net` on every run-loop pass.
    #[cfg(unix)]
    pub fn spawn_tap_reader(&self, wake: impl Fn() + Send + 'static) {
        if let (Some(tap), Some(inbox)) = (self.core.tap.as_ref(), self.core.rx_inbox.as_ref()) {
            tap.spawn_reader(inbox.clone(), wake);
        }
    }
    #[cfg(not(unix))]
    pub fn spawn_tap_reader(&self, _wake: impl Fn() + Send + 'static) {}

    /// Enable the in-process slirp-style TCP forwarder so the guest can reach a host-local TCP service
    /// at `10.0.2.2:<host_port>` (used for the reverse agent on 47590). No real tap needed.
    pub fn enable_forwarder(&mut self, host_port: u16) {
        let mac = self.core.mac_for_forwarder();
        self.core.forwarder = Some(crate::net_forward::TcpForwarder::new(host_port, mac));
    }

    /// Forward guest 10.0.2.2:47590 to an explicit host target (per-VM control-daemon ingress).
    pub fn enable_forwarder_to(&mut self, listen_port: u16, target: crate::net_forward::ForwardTarget) {
        let mac = self.core.mac_for_forwarder();
        self.core.forwarder = Some(crate::net_forward::TcpForwarder::new_to(listen_port, target, mac));
    }

    /// Install the per-VM wake callback on the slirp and the TCP forwarder.
    pub fn set_wake(&mut self, wake: std::sync::Arc<dyn Fn() + Send + Sync>) {
        self.core.set_wake(wake);
    }
    /// P5: route the host-side network backend to a child process.
    #[cfg(unix)]
    pub fn set_net_process(&mut self, p: crate::net_backend::NetBackendProc) {
        self.core.set_net_process(p);
    }
    /// Completion future fired on host-producer data (P1-3).
    pub fn completion_signal(&self) -> crate::defer::EventSignal {
        self.core.completion_signal()
    }

    /// Configure static port forwards (tcp/udp) and optional DNS override for the slirp.
    pub fn configure_slirp(&mut self, forwards: &[crate::slirp::PortForward], dns: Option<std::net::SocketAddr>) {
        self.core.configure_slirp(forwards, dns);
    }

    /// Add another guest-visible TCP port (e.g. the host HTTP share's port) to the in-process
    /// forwarder, so the guest can reach it at 10.0.2.2:<port> / 172.30.0.1:<port> without a tap.
    pub fn add_forward(&mut self, listen_port: u16, target: crate::net_forward::ForwardTarget) {
        if let Some(f) = self.core.forwarder.as_mut() {
            f.add_forward_target(listen_port, target);
        }
    }


    /// Service a queue notify for queue `idx` (TX/control from the ioeventfd worker, or the
    /// legacy exit path). Raises the MSI-X vector(s) of the queues whose used ring advanced.
    pub(crate) fn handle_notify<M: GuestMem>(&mut self, idx: usize, mem: &M) {
    // virtio 1.x: the value written to Queue Notify is the virtqueue index
    // (0=receiveq, 1=transmitq, 2=controlq). Dispatch on the WRITTEN value, not on
    // queue_sel (Linux writes the index in the notify register itself; queue_sel
    // can be stale from the last queue_setup write). Without the controlq case the
    // Rust-agent FileOS guests fail CTRL_MAC/CTRL_RX: Linux logs "Fail to set num of
    // queue pairs to 1" / "Failed to disable promisc mode" and the agent never
    // reaches 10.0.2.2:47590 (measured against qemu).
    let n_data = (self.core.queue_pairs as usize) * 2;
    // Track which used rings actually advanced. virtio 1.2 4.1.5.1: an interrupt MUST
    // only be raised for a queue whose used ring was updated. Raising both vectors on
    // every notify made Solaris vtionet self-interrupt: its RX handler notifies queue 0
    // again, which raised RX again, spinning 128 notifies in 3 ms and never scheduling
    // the TX queue (measured: ehyp TX notify count 0 vs qemu 41).
    let mut tx_used = false;
    let mut rx_used = false;
    let mut ctrl_used = false;
    // Capture the paired queues' used indices before processing (EVENT_IDX needs the
    // transition prev -> cur to decide whether the driver's used_event was crossed).
    let (tx_q, rx_q) = if idx < n_data {
        if idx % 2 == 1 { (idx, idx - 1) } else { (idx + 1, idx) }
    } else {
        (usize::MAX, usize::MAX)
    };
    let prev_tx = if tx_q != usize::MAX { self.core.queues.get(tx_q).map(|q| q.indices().1) } else { None };
    let _ = rx_q;
    // Snapshot the RX used indices in a fixed inline array (no per-kick Vec allocation; the old
    // rx_used_snapshot() allocated on every TX notify). Must always be taken: a TX notify can
    // deliver loopback replies on the RX queue inside process_tx, and the RX completion irqfd is
    // written from the comparison below (skipping it lost RX interrupts: NETRX recv=0).
    let n_rx = self.active_rx_queues();
    let mut prev_rx_buf = [0u16; 8];
    for p in 0..n_rx {
        prev_rx_buf[p] = self.core.queues[p * 2].indices().1;
    }
    let prev_rx_all: &[u16] = &prev_rx_buf[..n_rx];
    if idx < n_data {
        if idx % 2 == 1 {
            let (t, _r) = self.core.process_tx(idx / 2, mem);
            tx_used = t;
        } else {
            rx_used = self.core.process_rx(idx / 2, mem);
        }
    } else if idx == n_data {
        ctrl_used = self.core.process_ctrl(mem);
    }
    tracing::debug!(idx, tx_used, rx_used, ctrl_used, "NET notify");
    // Direct-irqfd delivery for RX: loopback/reply frames are pumped inside process_tx, so the RX
    // queue advances even when the notify was for TX (rx_used is false). Compare against the
    // snapshot taken before processing and write each offloaded RX queue's irqfd directly.
    #[cfg(unix)]
    for (p, &before) in prev_rx_all.iter().enumerate() {
        let q = p * 2;
        let cur = self.core.queues[q].indices().1;
        if cur != before && self.irq_offloaded(q) {
            // QEMU parity: virtio_notify() first checks virtio_should_notify() (used_event via
            // vq->signalled_used) and only then signals the guest notifier. Writing the RX irqfd
            // on every advanced batch bypassed that check.
            let need = if self.core.event_idx_enabled() {
                let old = self.rx_signalled_used.get(q).copied().unwrap_or(0);
                let n = self.core.queues[q].should_notify_event_idx(mem, old, cur);
                if q < self.rx_signalled_used.len() {
                    self.rx_signalled_used[q] = cur;
                }
                n
            } else {
                true
            };
            if need {
                if let Some(efd) = self.direct_irq_fds.get(q).and_then(|e| e.as_ref()) {
                    let _ = efd.write(1);
                }
            }
        }
    }
    if tx_q != usize::MAX && tx_q < self.core.queues.len() {
        publish_tx_poll(&self.core.queues[tx_q]);
    }
    if self.msix.enable {
        if tx_used {
            // Write the direct irqfd (or queue a software MSI) right here: this runs on the
            // vCPU thread when the notify is handled synchronously, and on the worker thread
            // when it arrives via ioeventfd. raise_queue_msix would skip an offloaded queue.
            self.signal_tx_done(tx_q, prev_tx.unwrap_or(0), mem);
        }
        // Any active RX queue may have advanced (round-robin RX pump across pairs).
        let _ = rx_used;
        self.raise_advanced_rx_msix(&prev_rx_all, mem);
        if ctrl_used {
            self.raise_queue_msix(idx);
            if self.msix.config_vector < MSIX_ENTRIES as u16 {
                let e = self.msix.table[self.msix.config_vector as usize];
                if !e.masked() {
                    let addr = ((e.msg_addr_hi as u64) << 32) | e.msg_addr_lo as u64;
                    if addr != 0 {
                        self.msix.pending.push((addr, e.msg_data));
                    }
                }
            }
        }
    } else if self.irq.allow_intx && (tx_used || rx_used || ctrl_used) {
        // INTx fallback (MSI-X off): set ISR bit0 + assert the level line until the
        // guest reads the ISR window and clears it.
        self.core.tp.interrupt_status |= 1;
        self.core.irq_pending = true;
        self.legacy_isr |= 1;
        self.legacy_irq = true;
    }
    }

    fn read_common(&self, off: u64, data: &mut [u8]) {
        let qi = (self.queue_select as usize).min(self.core.queues.len() - 1);
        let q = &self.core.queues[qi];
        let st = CommonCfg {
            device_feature_select: self.core.tp.device_features_sel,
            driver_feature_select: self.core.tp.driver_features_sel,
            driver_features: self.core.tp.driver_features,
            msix_config: self.msix.config_vector,
            device_status: self.core.tp.status as u8,
            config_generation: self.core.tp.config_generation as u8,
            queue_select: self.queue_select,
        };
        let snap = QueueSnap {
            // Report the ring's REAL default (virtio_ring::QUEUE_MAX) when the driver has not
            // written QueueNum: the ring walker uses qsize()==QUEUE_MAX, and a driver that trusts
            // the reported queue_size (macOS AppleVirtIO) sizes its own ring from it. Reporting the
            // shared 128 here made AppleVirtIOQueue::getTransaction read used entries past its ring
            // (RAX=0x81..0x2ca) and page-fault on NULL.
            size: if q.num == 0 { QUEUE_MAX } else { q.num },
            ready: q.ready,
            msix_vector: self.msix.queue_vectors.get(qi).copied().unwrap_or(0xffff),
            notify_off: qi as u16,
            desc: q.desc,
            avail: q.avail,
            used: q.used,
        };
        let mut dfw = self.core.device_features();
        if self.iommu.is_some() && self.core.tp.device_features_sel == 1 {
            dfw |= 1 << 1; // VIRTIO_F_ACCESS_PLATFORM (bit 33)
        }
        // num_queues = 2*queue_pairs data queues + 1 control queue (was hardcoded 3, so a
        // multi-queue guest saw only 3 queues in the common config and never set up pair 1).
        let num_q: u16 = self.core.queues.len() as u16;
        pc::read_common(&st, dfw, num_q, snap, off, data);
    }

    fn write_common(&mut self, off: u64, data: &[u8]) {
        let qi = (self.queue_select as usize).min(self.core.queues.len() - 1);
        match pc::write_common(off, data) {
            CommonWrite::SetDeviceFeatureSelect(v) => self.core.tp.device_features_sel = v,
            CommonWrite::SetDriverFeatureSelect(v) => self.core.tp.driver_features_sel = v,
            CommonWrite::SetDriverFeatures { word, .. } => {
                if self.core.tp.driver_features_sel == 0 {
                    self.core.tp.driver_features = (self.core.tp.driver_features & !0xffff_ffff) | word as u64;
                } else {
                    self.core.tp.driver_features = (self.core.tp.driver_features & 0xffff_ffff) | ((word as u64) << 32);
                }
                tracing::debug!(sel = self.core.tp.driver_features_sel, word = format!("{:#x}", word), total = format!("{:#x}", self.core.tp.driver_features), "NET driver features");
                self.core.negotiate_packed();
            }
            CommonWrite::SetDeviceStatus(v) => {
                self.core.tp.status = v as u32;
                if v == 0 {
                    self.core.queues = (0..(self.core.queue_pairs as usize * 2 + 1)).map(|_| Queue::new()).collect();
                    NET_TX_POLL.store(0, std::sync::atomic::Ordering::Release);
                    self.msix.queue_vectors = vec![0xffff; self.core.queues.len()];
                    self.msix.config_vector = 0xffff;
                    // Full reset: forget the previous driver's feature negotiation, otherwise a
                    // re-init that writes feature word 0 first still sees the old word 1 (e.g.
                    // VIRTIO_F_RING_PACKED from a previous driver) and switches the fresh queues
                    // to packed layout.
                    self.core.tp.driver_features = 0;
                    self.core.tp.driver_features_sel = 0;
                    self.core.tp.device_features_sel = 0;
                    self.queue_select = 0;
                }
            }
            CommonWrite::SetQueueSelect(v) => self.queue_select = v.min((self.core.queues.len() - 1) as u16),
            CommonWrite::SetQueueSize(n) => self.core.queues[qi].set_num((n as u32).min(QUEUE_MAX)),
            CommonWrite::SetQueueReady(en) => {
                self.core.queues[qi].set_ready(en);
                if qi == 1 { publish_tx_poll(&self.core.queues[1]); }
            }
            CommonWrite::SetQueueMsixVector(v) => {
                if qi < self.msix.queue_vectors.len() {
                    self.msix.queue_vectors[qi] = if (v as usize) < self.msix.table.len() { v } else { 0xffff };
                    self.irq_gen = self.irq_gen.wrapping_add(1);
                }
            }
            CommonWrite::SetQueueAddr { which, high, word } => {
                let q = &mut self.core.queues[qi];
                let (mut d, mut a, mut u) = (q.desc, q.avail, q.used);
                pc::apply_queue_addr(&mut d, &mut a, &mut u, which, high, word);
                q.desc = d; q.avail = a; q.used = u;
                if qi == 1 { publish_tx_poll(&self.core.queues[1]); }
            }
            CommonWrite::None => {
                // Device-specific: msix_config (0x10/0x11) with byte-split stores.
                match off as usize {
                    0x10 => {
                        if data.len() >= 2 {
                            let v = pc::u16_at(data);
                            self.msix.config_vector = if (v as usize) < self.msix.table.len() { v } else { 0xffff };
                        } else if let Some(b) = data.first() {
                            self.msix.config_vector = (self.msix.config_vector & 0xff00) | *b as u16;
                        }
                    }
                    0x11 => {
                        if let Some(b) = data.first() {
                            self.msix.config_vector = (self.msix.config_vector & 0x00ff) | ((*b as u16) << 8);
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    /// Deliver the completion MSI-X for `queue`, if the guest enabled MSI-X and mapped a vector to it.
    /// Reads the table entry and arms `pending_msi` for the run loop to inject via KVM_SIGNAL_MSI.
    /// Honors VIRTIO_F_EVENT_IDX: when the driver negotiated it and its `used_event` has not been
    /// passed by the queue's used index, no interrupt is sent.
    fn raise_queue_msix_ev<M: GuestMem>(&mut self, queue: usize, prev_used: u16, mem: &M) {
        let allow = self.core.event_idx_allows(queue, prev_used, mem);
        if !allow {
            tracing::debug!(queue, prev_used, "EVENT_IDX suppressed interrupt");
            return;
        }
        tracing::debug!(queue, prev_used, "raise_queue_msix_ev -> MSI-X");
        self.raise_queue_msix(queue);
    }

    /// Active RX queues 0..(active_rx_pairs*2 even).
    fn active_rx_queues(&self) -> usize {
        (self.core.active_rx_pairs as usize).clamp(1, self.core.queue_pairs as usize)
    }

    /// Snapshot each active RX queue's used index before a TX/RX pass.
    fn rx_used_snapshot(&self) -> Vec<u16> {
        let n = self.active_rx_queues();
        (0..n).map(|p| self.core.queues[p * 2].indices().1).collect()
    }

    /// Raise the MSI-X vector of every active RX queue whose used index advanced since `prev`.
    /// With multiple queue pairs the round-robin RX pump may deliver a TX-induced reply (DHCP/ARP/
    /// TCP forwarder) on any active pair, not necessarily the notified TX queue's partner.
    fn raise_advanced_rx_msix<M: GuestMem>(&mut self, prev: &[u16], mem: &M) -> bool {
        // QEMU parity (virtio_split_should_notify): compare the queue's used index against the
        // last signalled used index (vq->signalled_used) with vring_need_event(used_event, new,
        // old), not against the pre-batch snapshot.
        let mut any = false;
        for (p, &before) in prev.iter().enumerate() {
            let q = p * 2;
            let cur = self.core.queues[q].indices().1;
            if cur != before {
                let need = if self.core.event_idx_enabled() {
                    let old = self.rx_signalled_used.get(q).copied().unwrap_or(0);
                    let n = self.core.queues[q]
                        .should_notify_event_idx(mem, old, cur);
                    if q < self.rx_signalled_used.len() {
                        self.rx_signalled_used[q] = cur;
                    }
                    n
                } else {
                    true
                };
                if need {
                    self.raise_queue_msix(q);
                }
                any = true;
            }
        }
        any
    }

    fn raise_queue_msix(&mut self, queue: usize) {
        // Direct-irqfd delivery: the worker thread already signalled the queue's completion
        // eventfd (KVM injects the guest's MSI-X vector), so do not also queue a software MSI.
        if self.irq_offloaded(queue) {
            return;
        }
        self.msix.raise_queue(queue);
    }

    /// Legacy virtio-0.9.5 device-features low 32 bits: the net feature set without the modern-only
    /// A TRUE transitional virtio-net-pci (qemu's default shape): device id 0x1000, revision 0, with
    /// BOTH a legacy 0.9.5 I/O BAR0 *and* the modern memory windows + MSI-X. Each guest's virtio driver
    /// picks its preferred transport from the same device without any per-OS configuration: FreeBSD's
    /// vtnet / DragonFly take the legacy I/O BAR, while Linux / NetBSD / OpenBSD / illumos take the
    /// modern windows via the PCI vendor capabilities. This is exactly what qemu's `virtio-net-pci`
    /// advertises, so it is the single universal shape.
    fn is_transitional(&self) -> bool {
        // The universal shape is always transitional (qemu's virtio-net-pci): legacy I/O BAR0 +
        // modern windows + MSI-X. Each guest's own driver picks its transport; there is no per-OS knob.
        !self.legacy_mode && !self.no_msix
    }
    /// BAR index that holds the modern virtio windows (shared layout rule; see virtio_pci_common).
    fn modern_bar_index(&self) -> u8 {
        pc::modern_bar_index(self.is_transitional())
    }
    /// BAR index that holds the MSI-X table+PBA (shared layout rule; see virtio_pci_common).
    fn msix_bar_index(&self) -> u8 {
        pc::msix_bar_index(self.is_transitional())
    }

    /// VIRTIO_F_VERSION_1 (bit 32). Matches the modern base (MAC + STATUS) so the same slirp path runs.
    fn legacy_device_features(&self) -> u64 {
        // Legacy (0.9.5) drivers see the SAME low-32 feature set as modern ones. In particular Solaris
        // 11.4's `vtionet` takes the legacy path on our transitional id (pci1af4,1000) and REFUSES to
        // attach unless INDIRECT_DESC (bit 28) is offered ("vtio_pcil_init: indirect descriptors are
        // not available (negotiated features: 0) -> vtionet_attach: failed to setup virtio device").
        // It also wants the control-vq MAC set. Reuse the modern low-32 set so legacy vtionet binds
        // exactly like illumos's vioif does. (VERSION_1/bit 32 is modern-only, so it's excluded here.)
        // NET_F_MAC=5, NET_F_STATUS=16, VIRTIO_F_RING_INDIRECT_DESC=28.
        // Legacy 0.9.5 transport: MAC | STATUS | INDIRECT_DESC. Deliberately NOT CTRL_VQ: FreeBSD's
        // vtnet, NetBSD and DragonFly, when they take the legacy transport, mis-handle the extra
        // control virtqueue and fail DHCP ("No DHCPOFFERS received"). Devices that need the control
        // virtqueue (illumos vioif, Solaris vtionet) use the MODERN windows and read device_features()
        // instead, which still advertises CTRL_VQ.
        let low = (1u32 << 5) | (1u32 << 16) | (1u32 << 28);
        low as u64
    }

    /// Serve the legacy 0.9.5 I/O-window register image. Device config (struct virtio_net_config)
    /// begins at 0x14 (no MSI-X vector registers in legacy mode).
    fn legacy_read(&mut self, offset: u64, data: &mut [u8]) {
        let mut img = [0u8; 0x100];
        match offset {
            0x00..=0x03 => {
                // Legacy 0.9.5 DeviceFeatures is a single 32-bit register: the LOW half of the
                // offered feature set. Do NOT toggle low/high per read: MEASURED on Windows Server
                // 2025's NetKVM, the driver reads 0x00 once, resets the device, then re-reads 0x00
                // during init — the second read returned the HIGH half (0), so no features were
                // negotiated and TX was never notified.
                let v = (self.legacy_device_features() & 0xffff_ffff) as u32;
                img[0..4].copy_from_slice(&v.to_le_bytes());
            }
            0x04..=0x07 => {
                let v = if self.legacy_guestfeat_write == 0 {
                    (self.legacy_guest_features & 0xffff_ffff) as u32
                } else {
                    (self.legacy_guest_features >> 32) as u32
                };
                img[4..8].copy_from_slice(&v.to_le_bytes());
            }
            // 0x08 Guest Page Frame (per-queue, set via Queue Select; read 0)
            0x0c..=0x0d => img[12..14].copy_from_slice(&(QUEUE_MAX as u16).to_le_bytes()),
            0x0e..=0x0f => img[14..16].copy_from_slice(&self.legacy_queue_select.to_le_bytes()),
            0x12 => img[0x12] = self.core.tp.status as u8,
            0x13 => {
                img[0x13] = self.legacy_isr;
                self.legacy_isr = 0; // read clears ISR
                self.legacy_irq = false; // ...and deasserts the level INTx line
            }
            0x14..=0x15 if self.msix.enable => {
                // Transitional legacy layout with MSI-X enabled (virtio 0.9.5 A): 0x14 = config
                // vector, 0x16 = queue vector, device config starts at 0x18. NetBSD's legacy
                // virtio_pci writes/reads these here and aborts attach if they don't round-trip.
                img[0x14..0x16].copy_from_slice(&self.msix.config_vector.to_le_bytes());
            }
            0x16..=0x17 if self.msix.enable => {
                let qi = (self.legacy_queue_select as usize).min(self.core.queues.len() - 1);
                img[0x16..0x18].copy_from_slice(&self.msix.queue_vectors[qi].to_le_bytes());
            }
            _ if self.msix.enable && offset >= 0x18 => {
                let cfg = self.core.config_bytes();
                let i = (offset - 0x18) as usize;
                for (k, b) in data.iter_mut().enumerate() {
                    *b = cfg.get(i + k).copied().unwrap_or(0);
                }
                return;
            }
            0x14..=0xff => {
                // Legacy device-specific config (no MSI-X): struct virtio_net_config begins at 0x14.
                let cfg = self.core.config_bytes();
                let i = (offset - 0x14) as usize;
                for (k, b) in data.iter_mut().enumerate() {
                    *b = cfg.get(i + k).copied().unwrap_or(0);
                }
                return;
            }
            _ => {}
        }
        let o = offset as usize;
        for (k, b) in data.iter_mut().enumerate() {
            *b = img.get(o + k).copied().unwrap_or(0);
        }
    }

    /// Apply a legacy 0.9.5 I/O-window write: guest features, per-queue PFN (translates to the core
    /// ring addresses), queue-select, queue-notify (drives TX/RX), status, and ISR-ack.
    fn legacy_write<M: GuestMem>(&mut self, offset: u64, data: &[u8], mem: &M) {
        let v32 = || pc::u32_at(data);
        match offset {
            0x04..=0x07 => {
                if self.legacy_guestfeat_write == 0 {
                    self.legacy_guest_features =
                        (self.legacy_guest_features & !0xffff_ffff) | v32() as u64;
                } else {
                    self.legacy_guest_features =
                        (self.legacy_guest_features & 0xffff_ffff) | ((v32() as u64) << 32);
                }
                self.legacy_guestfeat_write ^= 1;
                // Mirror into the core so device_features()/driver_features agree.
                self.core.tp.driver_features = self.legacy_guest_features;
            }
            0x08..=0x0b => {
                // Guest Page Frame Number for the currently-selected queue.
                let pfn = v32();
                let qi = (self.legacy_queue_select as usize).min(self.core.queues.len() - 1);
                self.core.queues[qi].set_legacy_pfn(pfn, QUEUE_MAX as u16);
            }
            0x0e..=0x0f => self.legacy_queue_select = pc::u16_at(data),
            0x10..=0x11 => {
                // Queue notify: THE VALUE WRITTEN IS THE QUEUE INDEX (virtio 0.9.5 section 2.1.2:
                // "the driver writes the virtqueue index to the Queue Notify register"), NOT the
                // QueueSel register (which is only for queue configuration). MEASURED on Windows/
                // LTSC: the guest sets QueueSel=1 (tx) to program its PFN, then notifies queue 0
                // (rx) by writing 0; dispatching on QueueSel ran process_tx for an rx notify so TX
                // was never drained and DHCP never answered. Dispatch on the written value.
                let qidx = pc::u16_at(data);
                let n_data = (self.core.queue_pairs as usize) * 2;
                let qidx = qidx as usize;
                let mut tx_used = false;
                let mut rx_used = false;
                let mut ctrl_used = false;
                let (tx_q, rx_q) = if qidx < n_data {
                    if qidx % 2 == 1 { (qidx, qidx - 1) } else { (qidx + 1, qidx) }
                } else {
                    (usize::MAX, usize::MAX)
                };
                let prev_tx = if tx_q != usize::MAX { self.core.queues.get(tx_q).map(|q| q.indices().1) } else { None };
                let _ = rx_q;
                let prev_rx_all = self.rx_used_snapshot();
                if qidx < n_data {
                    if qidx % 2 == 1 {
                        let (t, _r) = self.core.process_tx(qidx / 2, mem);
                        tx_used = t;
                    } else {
                        rx_used = self.core.process_rx(qidx / 2, mem);
                    }
                } else if qidx == n_data {
                    ctrl_used = self.core.process_ctrl(mem);
                }
                if self.msix.enable {
                    // MSI-X enabled from the legacy I/O BAR (transitional + NetBSD): raise only the
                    // per-queue vectors whose used ring actually advanced.
                    if tx_used { self.raise_queue_msix_ev(tx_q, prev_tx.unwrap_or(0), mem); }
                    let _ = rx_used;
                    self.raise_advanced_rx_msix(&prev_rx_all, mem);
                    if ctrl_used {
                        if self.msix.config_vector < MSIX_ENTRIES as u16 {
                            let e = self.msix.table[self.msix.config_vector as usize];
                            if !e.masked() {
                                let addr = ((e.msg_addr_hi as u64) << 32) | e.msg_addr_lo as u64;
                                if addr != 0 {
                                    self.msix.pending.push((addr, e.msg_data));
                                }
                            }
                        }
                    }
                } else if tx_used || rx_used || ctrl_used {
                    // A TX may have produced an in-process reply (DHCP/ARP/forwarder) on RX; a
                    // completed request sets the used bit and asserts INTA.
                    self.legacy_isr |= 1;
                    self.legacy_irq = true;
                }
            }
            0x14..=0x15 if self.msix.enable => {
                let v = pc::u16_at(data);
                self.msix.config_vector = if (v as usize) < self.msix.table.len() { v } else { 0xffff };
            }
            0x16..=0x17 if self.msix.enable => {
                let v = pc::u16_at(data);
                let qi = (self.legacy_queue_select as usize).min(self.core.queues.len() - 1);
                if qi < self.msix.queue_vectors.len() {
                    self.msix.queue_vectors[qi] = if (v as usize) < self.msix.table.len() { v } else { 0xffff };
                }
            }
            0x12 => {
                if !data.is_empty() {
                    self.core.tp.status = data[0] as u32;
                    if self.core.tp.status == 0 {
                        self.core.queues = (0..(self.core.queue_pairs as usize * 2 + 1)).map(|_| crate::virtio_net::Queue::new()).collect();
                        self.legacy_queue_select = 0;
                    }
                }
            }
            _ => {}
        }
    }
}

impl PciDeviceInfo for VirtioPciNet {
    fn set_iommu(
        &mut self,
        endpoint: u32,
        state: std::sync::Arc<std::sync::Mutex<crate::virtio_iommu::IommuState>>,
    ) {
        self.iommu = Some((endpoint, state));
    }
    fn iommu_binding(
        &self,
    ) -> Option<(u32, std::sync::Arc<std::sync::Mutex<crate::virtio_iommu::IommuState>>)> {
        self.iommu.clone()
    }
    fn iommu_kind(&self) -> Option<&'static str> {
        Some("virtio-net")
    }
    fn completion_signal(&self) -> Option<crate::defer::EventSignal> {
        Some(self.core.completion_signal())
    }
    /// Warm reset (0xCF9): return to power-on state so the post-reboot driver probe starts clean.
    fn reset(&mut self) {
        self.core.tp = crate::virtio_mmio::Transport::new();
        let nq = (self.core.queue_pairs as usize) * 2 + 1;
        self.core.queues = (0..nq).map(|_| Queue::new()).collect();
        self.core.rx_pending.clear();
        self.core.irq_pending = false;
        self.core.deassert = false;
        self.queue_select = 0;
        self.msix.config_vector = 0xffff;
        self.msix.enable = false;
        self.msix.function_mask = false;
        self.msix.reset();
        self.msix.queue_vectors = vec![0xffff; nq];
        self.legacy_irq = false;
        self.legacy_irq_asserted = false;
        self.legacy_isr = 0;
        self.legacy_devfeat_read = 0;
        self.legacy_guestfeat_write = 0;
        self.legacy_guest_features = 0;
        self.legacy_queue_select = 0;
    }
    fn set_irq_policy(&mut self, policy: crate::pci::IrqPolicy) {
        self.irq = policy;
        if !self.irq.allow_intx {
            self.legacy_irq = false;
            self.legacy_irq_asserted = false;
        }
    }
    fn vendor_id(&self) -> u16 {
        0x1AF4
    }
    fn device_id(&self) -> u16 {
        // qemu presents virtio-net-pci as the TRANSITIONAL id 0x1000, revision 0 (with I/O BAR0 +
        // modern BAR1). Solaris-family drivers (illumos vioif) bind pci1af4,1000. Match that when
        // EASY_HYPERVISOR_NET_TRADITIONAL is set, keeping the modern memory transport/caps.
        if self.legacy_mode || self.is_transitional() {
            return 0x1000;
        }
        0x1041
    }
    fn revision(&self) -> u8 {
        if self.legacy_mode || self.is_transitional() {
            return 0;
        }
        1
    }
    fn subsystem_id(&self) -> u16 {
        if self.legacy_mode || self.is_transitional() {
            return 1;
        }
        0x1041
    }
    fn class(&self) -> (u8, u8, u8) {
        (0x02, 0x00, 0x00)
    } // network, ethernet
    fn bars(&self) -> Vec<Bar> {
        if self.legacy_mode {
            // One legacy 0.9.5 I/O-port BAR0 (register window + virtio_net_config). No MSI-X.
            return vec![Bar::io(LEGACY_IO_BAR_SIZE)];
        }
        if self.no_msix {
            // Modern single-memory-BAR device, INTx only (no MSI-X table BAR).
            return vec![Bar::mem(BAR0_SIZE)];
        }
        if self.is_transitional() {
            // TRUE transitional (qemu virtio-net-pci): legacy I/O BAR0 + modern memory BAR1 + MSI-X BAR2.
            return vec![
                Bar::io(LEGACY_IO_BAR_SIZE),
                Bar::mem(BAR0_SIZE),
                Bar::mem(MSIX_BAR_SIZE),
            ];
        }
        vec![Bar::mem(BAR0_SIZE), Bar::mem(MSIX_BAR_SIZE)]
    }

    fn mmio_read(&mut self, bar: u8, offset: u64, data: &mut [u8]) {
        if self.legacy_mode {
            self.legacy_read(offset, data);
            return;
        }
        // Transitional: BAR0 is the legacy 0.9.5 I/O window (a legacy guest drives it here).
        if self.is_transitional() && bar == 0 {
            self.legacy_read(offset, data);
            return;
        }
        // The MSI-X table (0..0x1000) + PBA (0x1000..0x2000) live on their own BAR.
        if bar as usize == self.msix_bar_index() as usize {
            pc::msix_bar_read(&self.msix.table, offset, data);
            return;
        }
        match pc::classify(offset) {
            pc::Window::Common(o) => self.read_common(o, data),
            pc::Window::Isr(_) => {
                if !data.is_empty() {
                    if self.msix.enable {
                        // MSI-X in use: the ISR byte is unused (virtio 1.2 4.1.5.1.2).
                        data[0] = 0;
                    } else {
                        // Reading ISR acks and deasserts the level INTx (see virtio_pci_gpu for the storm).
                        let v = (self.core.tp.interrupt_status as u8) | self.legacy_isr;
                        self.core.tp.interrupt_status = 0;
                        self.core.irq_pending = false;
                        self.core.deassert = true;
                        self.legacy_isr = 0;
                        self.legacy_irq = false;
                        data[0] = v;
                    }
                    for b in data.iter_mut().skip(1) {
                        *b = 0;
                    }
                }
            }
            pc::Window::DeviceCfg(i) => {
                let cfg = self.core.config_bytes();
                pc::serve_bytes(&cfg, i as usize, data);
            }
            // NOTIFY reads as zero; unknown offsets 0.
            _ => {
                for b in data.iter_mut() {
                    *b = 0;
                }
            }
        }
    }

    fn config_caps(&self) -> Option<Vec<u8>> {
        if self.legacy_mode {
            return None; // legacy: no virtio vendor caps, no MSI-X
        }
        Some(pc::build_caps(
            self.modern_bar_index(),
            self.msix_bar_index(),
            self.msix.table.len() as u16,
            self.msix.enable,
            self.msix.function_mask,
            !self.no_msix,
        ))
    }

    fn config_read(&self, off: u8) -> Option<u8> {
        if self.legacy_mode || self.no_msix {
            return None; // no MSI-X cap in these modes
        }
        let mbar = self.msix_bar_index();
        if off >= MSIX_CAP_AT && off < MSIX_CAP_AT + 12 {
            let c = pc::msix_cap(mbar, self.msix.table.len() as u16, self.msix.enable, self.msix.function_mask);
            return Some(c[(off - MSIX_CAP_AT) as usize]);
        }
        None
    }

    fn config_write(&mut self, off: u8, val: u8) {
        // Message Control lives at MSIX_CAP_AT+2 .. +4 (table-size bits RO; enable/mask in high byte).
        if off == MSIX_CAP_AT + 3 {
            self.msix.enable = val & 0x80 != 0;
            self.msix.function_mask = val & 0x40 != 0;
            self.irq_gen = self.irq_gen.wrapping_add(1);
        }
    }

    fn gsi(&self) -> Option<u32> {
        if !self.irq.allow_intx {
            return None;
        }
        if self.legacy_mode {
            return Some(self.core.gsi); // legacy INTx line (ACPI _PRT dev 5 pin INTA)
        }
        // Keep an INTx GSI as a fallback; when the guest enables MSI-X it is unused.
        Some(self.core.gsi)
    }
    fn interrupt_pin(&self) -> u8 {
        if self.irq.allow_intx { 1 } else { 0 }
    } // INTA
    fn irq_actions(&mut self) -> (bool, bool) {
        if !self.irq.allow_intx {
            return (false, false);
        }
        if !self.msix.enable {
            // Level INTx: inject_irq is idempotent on a steady level (resample irqfd).
            return (self.legacy_irq, !self.legacy_irq);
        }
        (false, false)
    }
    fn intx_level(&self) -> bool {
        self.irq.allow_intx && !self.msix.enable && self.legacy_irq
    }
    fn take_pending_msi(&mut self) -> Option<(u64, u32)> {
        if self.msix.pending.is_empty() {
            None
        } else {
            Some(self.msix.pending.remove(0))
        }
    }

    fn wants_pci_poll(&self) -> bool {
        true
    }
    #[cfg(unix)]
    fn kick_fds(&self) -> Vec<(u32, crate::RawFd)> {
        self.kick_fds.iter().map(|(q, e)| (*q, e.as_raw_fd())).collect()
    }
    fn ioevent_specs(&self) -> Vec<(u8, u64, u32, crate::RawFd)> {
        // TX/control queue notifies: guest writes u16 queue index at NOTIFY_OFF + q*4 (the
        // notify_off_multiplier is 4), so one ioeventfd per queue at its own address.
        #[cfg(unix)]
        {
            if self.legacy_mode {
                return Vec::new();
            }
            if std::env::var_os("EHYP_NET_VCPU_NOTIFY").is_some() {
                return Vec::new();
            }
            let bar = self.modern_bar_index();
            self.kick_fds
                .iter()
                .map(|(q, e)| (bar, pc::NOTIFY_OFF + (*q as u64) * 4, *q, e.as_raw_fd()))
                .collect()
        }
        #[cfg(not(unix))]
        {
            Vec::new()
        }
    }
    fn flush_due_tx_irq(&mut self) {
        if self.pending_tx_irq != 0 {
            if let Some(d) = self.tx_irq_deadline {
                if std::time::Instant::now() >= d {
                    self.flush_tx_irq();
                }
            }
        }
    }
    fn service_kick(&mut self, qidx: u32, mem: &crate::virtio_iommu::DmaView<'_>) {
        // Called from the dedicated net worker thread for a TX/control queue kick that KVM
        // delivered through an ioeventfd (no vCPU exit). handle_notify now signals the TX
        // completion (direct irqfd / software MSI) itself, so both the worker path and the
        // synchronous vCPU-notify path share one implementation.
        self.handle_notify(qidx as usize, mem);
    }
    fn supports_direct_irq(&self) -> bool {
        true
    }
    fn direct_irq_generation(&self) -> u64 {
        self.irq_gen
    }
    fn direct_irq_targets(&self) -> Vec<Option<(u64, u32)>> {
        let nq = self.core.queues.len();
        let mut out = vec![None; nq];
        for q in 0..nq {
            // Only the TX queues and the control queue are serviced by the worker thread.
            let is_tx = q % 2 == 1 && q < (self.core.queue_pairs as usize) * 2;
            let is_ctrl = q == (self.core.queue_pairs as usize) * 2;
            // RX queues too: loopback/reply frames are delivered from process_tx (called on the
            // TX notify path), and their completion is raised from handle_notify on the worker
            // thread; a direct irqfd avoids the KVM_SIGNAL_MSI ioctl + kick_bsp per RX batch.
            let is_rx = q % 2 == 0 && q < (self.core.queue_pairs as usize) * 2;
            if is_tx || is_ctrl || is_rx {
                out[q] = self.msix.msi_for_queue(q);
            }
        }
        out
    }
    fn set_direct_irq(&mut self, q: usize, on: bool) -> Option<crate::RawFd> {
        #[cfg(unix)]
        {
            if q >= self.direct_irq_fds.len() {
                return None;
            }
            if on && self.direct_irq_fds[q].is_none() {
                self.direct_irq_fds[q] = crate::sys::EventFd::new(crate::sys::EFD_NONBLOCK).ok();
            }
            return self.direct_irq_fds[q].as_ref().map(|e| e.as_raw_fd());
        }
        #[cfg(not(unix))]
        {
            let _ = (q, on);
            None
        }
    }
    fn irq_offloaded(&self, q: usize) -> bool {
        self.direct.load(std::sync::atomic::Ordering::Relaxed) & (1u64 << q) != 0
    }
    fn set_irq_offloaded(&mut self, q: usize, active: bool) {
        if active {
            self.direct.fetch_or(1u64 << q, std::sync::atomic::Ordering::SeqCst);
        } else {
            self.direct.fetch_and(!(1u64 << q), std::sync::atomic::Ordering::SeqCst);
        }
    }
    fn poll_net(&mut self, mem: &crate::GuestMem) -> bool {
        self.poll_net_generic(mem)
    }
    fn poll_net_dma(&mut self, mem: &crate::virtio_iommu::DmaView<'_>) -> bool {
        self.poll_net_generic(mem)
    }

    fn snapshot_state(&self) -> Option<Vec<u8>> {
        let mut w = crate::snapshot::W::new();
        w.bytes(&self.core.snapshot_bytes());
        w.u16(self.queue_select);
        w.u16(self.msix.config_vector);
        w.bool(self.msix.enable);
        w.bool(self.msix.function_mask);
        pc::write_msix(&mut w, &self.msix.table);
        w.u32(self.msix.queue_vectors.len() as u32);
        for v in &self.msix.queue_vectors { w.u16(*v); }
        w.u32(self.msix.pending.len() as u32);
        for (a, d) in &self.msix.pending { w.u64(*a); w.u32(*d); }
        w.bool(self.legacy_mode);
        w.bool(self.legacy_irq);
        w.bool(self.legacy_irq_asserted);
        w.u8(self.legacy_isr);
        w.u8(self.legacy_devfeat_read);
        w.u8(self.legacy_guestfeat_write);
        w.u64(self.legacy_guest_features);
        w.u16(self.legacy_queue_select);
        w.bool(self.no_msix);
        Some(w.finished())
    }
    fn restore_state(&mut self, b: &[u8]) -> bool {
        let mut r = crate::snapshot::R::new(b);
        let Some(core) = r.bytes() else { return false; };
        if !self.core.restore_bytes(core) { return false; }
        let (Some(qs), Some(mc), Some(me), Some(mfm)) = (r.u16(), r.u16(), r.bool(), r.bool()) else { return false; };
        let mut table = self.msix.table.clone();
        if !pc::read_msix(&mut r, &mut table) { return false; }
        let Some(nv) = r.u32() else { return false; };
        if nv as usize != self.msix.queue_vectors.len() { return false; }
        for v in self.msix.queue_vectors.iter_mut() {
            let Some(x) = r.u16() else { return false; };
            *v = x;
        }
        let Some(np) = r.u32() else { return false; };
        let mut pmsi = Vec::with_capacity(np as usize);
        for _ in 0..np {
            let (Some(a), Some(d)) = (r.u64(), r.u32()) else { return false; };
            pmsi.push((a, d));
        }
        let (Some(lm), Some(li), Some(lia), Some(lisr)) = (r.bool(), r.bool(), r.bool(), r.u8()) else { return false; };
        let (Some(ldr), Some(lgw), Some(lgf)) = (r.u8(), r.u8(), r.u64()) else { return false; };
        let (Some(lqs), Some(nm)) = (r.u16(), r.bool()) else { return false; };
        self.queue_select = qs;
        self.msix.config_vector = mc;
        self.msix.enable = me;
        self.msix.function_mask = mfm;
        self.msix.table = table;
        self.msix.pending = pmsi;
        self.legacy_mode = lm;
        self.legacy_irq = li;
        self.legacy_irq_asserted = lia;
        self.legacy_isr = lisr;
        self.legacy_devfeat_read = ldr;
        self.legacy_guestfeat_write = lgw;
        self.legacy_guest_features = lgf;
        self.legacy_queue_select = lqs;
        self.no_msix = nm;
        true
    }

}

impl VirtioPciNet {
    fn poll_net_generic<M: GuestMem>(&mut self, mem: &M) -> bool {
        // Fast path: nothing can be pending if there is no forwarder/slirp session/rx_pending. This
        // walks the per-exit PCI poll loop, so skipping the Instant::now() + mutex work matters on
        // exit-heavy workloads (serial, blk).
        if self.core.rx_pending.is_empty()
            && !self.core.tap_rx_pending()
            && self.core.forwarder.as_ref().map(|f| f.idle()).unwrap_or(true)
            && self.core.slirp.idle()
        {
            return false;
        }
        // Remember each active RX queue's used index so asynchronous delivery can signal the
        // queue(s) that actually advanced (not always queue 0: a multi-queue guest gives pair 1 its
        // own MSI-X vector; signaling only vector 0 left frames queued on pair 1 until some
        // unrelated exit).
        let n = (self.core.active_rx_pairs as usize).clamp(1, self.core.queue_pairs as usize);
        let before: Vec<u16> = (0..n).map(|p| self.core.queues[p * 2].indices().1).collect();
        let mut delivered = self.core.pump_forwarder(mem);
        // REAL TAP: deliver frames the host reader thread received into the guest RX queue.
        if self.core.pump_tap_rx(mem) {
            delivered = true;
        }
        // Flush any frames stranded in rx_pending (e.g. a DHCP OFFER produced during TX while the
        // guest's RX ring was momentarily empty). Without this they wait for the guest's NEXT
        // transmit, which starves DHCP: the guest is waiting for exactly this reply.
        if self.core.flush_rx(mem) {
            delivered = true;
        }
        if delivered {
            if !self.msix.enable && self.irq.allow_intx {
                // INTx fallback: a delivered RX frame must raise the used bit + assert INTA.
                self.core.tp.interrupt_status |= 1;
                self.core.irq_pending = true;
                self.legacy_isr |= 1;
                self.legacy_irq = true;
            } else if self.msix.enable {
                for p in 0..n {
                    let q = p * 2;
                    if self.core.queues[q].indices().1 != before[p] {
                        self.raise_queue_msix(q);
                    }
                }
            }
        }
        delivered
    }
}

impl<M: GuestMem> PciDevice<M> for VirtioPciNet {
    fn mmio_write(&mut self, bar: u8, offset: u64, data: &[u8], mem: &M) {
        self.mmio_write_impl(bar, offset, data, mem);
    }
    fn mmio_write_dma(
        &mut self,
        bar: u8,
        offset: u64,
        data: &[u8],
        mem: &crate::virtio_iommu::DmaView<'_, M>,
    ) {
        self.mmio_write_impl(bar, offset, data, mem);
    }
}

impl VirtioPciNet {
    fn mmio_write_impl<M: GuestMem>(&mut self, bar: u8, offset: u64, data: &[u8], mem: &M) {
        if self.legacy_mode {
            self.legacy_write(offset, data, mem);
            return;
        }
        if self.is_transitional() && bar == 0 {
            self.legacy_write(offset, data, mem);
            return;
        }
        if bar as usize == self.msix_bar_index() as usize {
            pc::msix_bar_write(&mut self.msix.table, offset, data);
            self.irq_gen = self.irq_gen.wrapping_add(1);
            return;
        }
        match pc::classify(offset) {
            pc::Window::Common(o) => {
                self.write_common(o, data)
            }
            pc::Window::Notify(_) => {
                // virtio 1.x: the value written to Queue Notify is the virtqueue index
                // (0=receiveq, 1=transmitq, 2=controlq).
                let idx = pc::u16_at(data) as usize;
                self.handle_notify(idx, mem);
            }
            _ => {}
        }
    }

}


#[cfg(test)]
mod tests {
    use super::*;
    use crate::pci::PciBridge;

    #[test]
    fn ids_and_caps() {
        // Default is qemu's virtio-net-pci shape: transitional id 0x1000, rev 0.
        let mut br: PciBridge = PciBridge::new();
        br.add(0, 5, 0, Box::new(VirtioPciNet::new(18)));
        let id = br.read_config(0, 5, 0, 0x00, 4);
        assert_eq!(id & 0xffff, 0x1AF4);
        assert_eq!((id >> 16) & 0xffff, 0x1000, "virtio-net transitional (qemu default)");
        let cls = br.read_config(0, 5, 0, 0x0a, 2);
        assert_eq!(cls & 0xff, 0x00, "subclass ethernet");
        assert_eq!((cls >> 8) & 0xff, 0x02, "class network");
        assert_eq!(br.read_config(0, 5, 0, 0x34, 1) & 0xff, 0x40);
        // MSI-X capability present at 0x84.
        assert_eq!(br.read_config(0, 5, 0, 0x84, 1) & 0xff, 0x11, "MSI-X cap id");
    }

    /// A multi-queue NIC exposes 2*pairs+1 queues in the common config and enough MSI-X table
    /// entries for every queue plus config (qemu: 2*pairs+2). The old fixed 3 queues / 4 vectors
    /// meant a `queue_pairs = 2` guest could not set up pair 1 and REQ_NUM_QUEUES reported 3.
    #[test]
    fn mq_exposes_all_queues_and_enough_msix_vectors() {
        use crate::pci::PciDevice;
        let mut d = VirtioPciNet::new_with_pairs(18, 2);
        // 2 pairs -> 5 queues (rx0,tx0,rx1,tx1,ctrl); config reads num_queues at 0x12.
        let mut common = vec![0u8; 0x40];
        d.mmio_read(1, 0x00, &mut common);
        assert_eq!(u16::from_le_bytes([common[0x12], common[0x13]]), 5, "num_queues = 2*pairs+1");
        // MSI-X message control table size field = entries - 1: 2*2+2 = 6 entries -> 5.
        let mc = d.config_read(0x84 + 2).unwrap() as u16 | ((d.config_read(0x84 + 3).unwrap() as u16) << 8);
        assert_eq!(mc & 0x7ff, 5, "MSI-X table has 2*pairs+2 entries");
        // Queue 4 (ctrl) must accept vector 4 (was NO_VECTOR with the fixed 4-entry table).
        let m = vm_memory::GuestMemoryMmap::from_ranges(&[(vm_memory::GuestAddress(0), 0x10_0000)]).unwrap();
        d.mmio_write(1, 0x16, &4u16.to_le_bytes(), &m);
        d.mmio_write(1, 0x1a, &4u16.to_le_bytes(), &m);
        let mut snap = vec![0u8; 0x40];
        d.mmio_read(1, 0x00, &mut snap);
        assert_eq!(u16::from_le_bytes([snap[0x1a], snap[0x1b]]), 4, "queue_msix_vector 4 stored");
        // A single-pair NIC keeps the compact 4-entry table (2+2).
        let d1 = VirtioPciNet::new(18);
        let mc1 = d1.config_read(0x84 + 2).unwrap() as u16 | ((d1.config_read(0x84 + 3).unwrap() as u16) << 8);
        assert_eq!(mc1 & 0x7ff, 3, "1 pair -> 4 entries");
    }
}
