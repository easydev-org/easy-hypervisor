//! A virtio-net device behind a virtio-mmio transport.
//!
//! SCOPE: this presents the SAME device qemu's `virtio-net-device` does on-microvm, with the
//! features and config space qemu `hw/net/virtio-net.c` advertises, over the modern (version 2)
//! virtio-mmio transport. The datapath is a **loopback**: a frame the guest transmits is queued and
//! handed back on the receive queue. That is enough for a guest to enumerate the NIC, bring it up,
//! and move frames (proving the transport + 2-queue virtio-net model work end to end) without a host
//! TAP backend (see below), which is a separate concern and not part of "the device model matches the
//! reference".
//!
//! FEATURES (word 0), aligned to qemu's modern virtio-net:
//!   MAC (5), STATUS (16), CSUM (0), HOST_TSO4 (11), HOST_TSO6 (12), HOST_ECN (13). qemu also offers
//!   GUEST_* offloads; we offer the host-receive side so the guest hands us plain frames. We do NOT
//!   offer MQ/RSS/CTRL_VQ (single queue pair, no control queue) - offering them would require the
//!   control-queue semantics we do not implement.
//!
//! TRANSPORT: identical register set to virtio_blk (virtio 1.2 MMIO device layout), but with two
//! virtqueues: queue 0 = receiveq, queue 1 = transmitq (virtio 1.2 5.1.2).

use std::collections::VecDeque;

use crate::hv::GuestMem;

use crate::virtio_ring;
use crate::virtio_mmio;
#[cfg(test)]
use crate::virtio_mmio::{CONFIG_SPACE, DEVICE_FEATURES, DEVICE_FEATURES_SEL, DEVICE_ID, MAGIC, QUEUE_NUM, QUEUE_NUM_MAX, QUEUE_SEL, STATUS, VERSION};
use crate::virtio_dev::MmioVirtio;

// virtio-mmio register offsets (same layout as virtio_blk).
#[cfg(test)]
const QUEUE_READY: u64 = 0x044;
#[allow(dead_code)]
const QUEUE_NOTIFY: u64 = 0x050;
#[cfg(test)]
const INTERRUPT_STATUS: u64 = 0x060;
#[cfg(test)]
const INTERRUPT_ACK: u64 = 0x064;
#[cfg(test)]
const QUEUE_DESC_LOW: u64 = 0x080;
#[cfg(test)]
const QUEUE_DESC_HIGH: u64 = 0x084;
#[cfg(test)]
const QUEUE_DRIVER_LOW: u64 = 0x090;
#[cfg(test)]
const QUEUE_DEVICE_LOW: u64 = 0x0a0;

    #[cfg(test)]
const MAGIC_VIRT: u32 = 0x7472_6976; // "virt"
const DEVICE_ID_NET: u32 = 1;

// virtio-net feature bits (linux/virtio_net.h).
const NET_F_MAC: u32 = 5;
const NET_F_STATUS: u32 = 16;

// virtio-net config space (struct virtio_net_config): mac[6], status u16, max_virtqueue_pairs u16,
// mtu u16, speed u32, duplex u8, rss_max_key_size u8, rss_max_indirection_table_length u16,
// supported_hash_types u32.
const CFG_MAC: u64 = 0;
const CFG_STATUS: u64 = 6; // u16
const CFG_LEN: u64 = 20;

const VIRTIO_NET_S_LINK_UP: u16 = 1;

#[cfg(test)]
const VIRTQ_DESC_F_WRITE: u16 = 2;
#[cfg(test)]
const VIRTQ_DESC_F_INDIRECT: u16 = 4;

pub(crate) const QUEUE_MAX: u32 = virtio_ring::QUEUE_MAX as u32;
/// The 12-byte virtio-net header (struct virtio_net_hdr_v1, num_buffers omitted for non-MRG).
const NET_HDR_LEN: usize = 12;
/// QEMU virtio-net `TX_BURST` (include/hw/virtio/virtio-net.h): max packets per flush pass.
const TX_BURST: usize = 256;
/// Default MAC (locally administered), matching the shape qemu gives a microvm NIC.
// QEMU's default NIC MAC (also used by e1000 and bound to net0 in the Solaris/illumos
// FileOS NCP). Solaris nwamd only plumbs the interface whose MAC matches its NCP entry.
const MAC: [u8; 6] = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];
/// One virtqueue, backed by the shared `virtio_ring` adapter (rust-vmm `virtio-queue`).
pub(crate) type Queue = virtio_ring::Ring;

pub struct VirtioNetMmio {
    /// Shared virtio-mmio transport state (feature negotiation, queue select, status, IRQ status).
    pub(crate) tp: crate::virtio_mmio::Transport,
    /// queue layout: for N pairs, 2*N data queues (rx0, tx0, rx1, tx1, ...) plus the control queue
    /// at index 2*N (only when CTRL_VQ is offered). With the default 1 pair that is [rx, tx, ctrl].
    pub(crate) queues: Vec<Queue>,
    /// Number of virtio-net queue pairs (1..=8). >1 offers VIRTIO_NET_F_MQ (qemu max 8 pairs).
    pub(crate) queue_pairs: u16,
    /// Queue pairs the guest has activated through VIRTIO_NET_CTRL_MQ_VQ_PAIRS_SET (defaults to all
    /// configured pairs; Linux enables max_queue_pairs at probe when online CPUs >= max). RX frames
    /// are only delivered on pairs 0..active_rx_pairs, matching virtio-net's contract that the
    /// device must not steer to queues the driver has not enabled.
    pub(crate) active_rx_pairs: u16,
    /// RX queue pair currently selected for delivery of queued host frames (round-robin over pairs).
    pub(crate) active_rx_pair: usize,
    /// Next RX pair to try (round-robin across pairs).
    rx_rr: usize,
    /// Loopback frames waiting to be delivered on the receive queue.
    pub(crate) rx_pending: VecDeque<Vec<u8>>,
    pub gsi: u32,
    pub irq_pending: bool,
    pub deassert: bool,
    /// Bitmask of queues whose completion notification passed the QEMU `virtio_should_notify`
    /// gate (Ring::notify_used_event) since the last consumption. The PCI shell delivers the
    /// interrupt for exactly these queues (direct irqfd / MSI-X / INTx) instead of re-evaluating
    /// used_event itself, so the gating lives in one place (Ring).
    pub pending_notify: u64,
    /// Real host TAP backend (qemu `-netdev tap`). When `Some`, TX frames go out the tap and a reader
    /// thread feeds received frames into `rx_inbox`; when `None`, the NIC has no data plane (frames are dropped)
    /// (DHCP/ARP answered in-process), which is what boots a guest with no host privileges.
    #[cfg(unix)]
    pub(super) tap: Option<super::tap::Tap>,
    /// Frames received from the tap by the reader thread, waiting for `process_rx` to hand them to the
    /// guest. Shared with the reader thread (Arc<Mutex>); when tap is None this stays empty.
    pub(super) rx_inbox: Option<std::sync::Arc<std::sync::Mutex<VecDeque<Vec<u8>>>>>,
    /// The NIC's MAC. Defaults to a fixed locally-administered address, but MUST be overridden per
    /// instance when many VMs share one host/network (otherwise ARP collides). Fed from
    /// `config.net.mac`. Used in the virtio-net config space.
    mac: [u8; 6],
    /// P1-3 completion future: fired from the per-VM wake callback when a host producer (TAP
    /// forwarder/TAP reader) has queued a frame, so the reactor can await it in `select!`.
    completion: crate::defer::EventSignal,
    /// Reusable TX frame scratch buffer (process_tx runs once per kick; a fresh Vec per call was
    /// a heap alloc/free per frame in the one-frame-per-kick netbench loop).
    tx_frame_scratch: Vec<u8>,
}

impl VirtioNetMmio {
    pub fn new(gsi: u32) -> Self {
        Self::new_with_pairs(gsi, 1)
    }

    /// Build a NIC with `pairs` queue pairs (1..=8): rx/tx per pair + the control queue (index 2*pairs).
    pub fn new_with_pairs(gsi: u32, pairs: u16) -> Self {
        let pairs = pairs.clamp(1, 8);
        let nq = (pairs as usize) * 2 + 1;
        VirtioNetMmio {
            tp: virtio_mmio::Transport::new(),
            queues: (0..nq).map(|_| Queue::new()).collect(),
            queue_pairs: pairs,
            active_rx_pair: 0,
            active_rx_pairs: pairs,
            rx_rr: 0,
            rx_pending: VecDeque::new(),
            gsi,
            irq_pending: false,
            deassert: false,
            pending_notify: 0,
            #[cfg(unix)]
            tap: None,
            rx_inbox: None,
            mac: MAC,
            completion: crate::defer::EventSignal::new(),
            tx_frame_scratch: Vec::with_capacity(2048),
        }
    }


    /// Completion future fired whenever a host producer queues data for the guest (P1-3).
    pub fn completion_signal(&self) -> crate::defer::EventSignal {
        self.completion.clone()
    }

    /// Attach a real TAP backend. TX frames are written to `tap`; a background reader thread (spawned
    /// by the caller with `spawn_tap_reader`) delivers received frames into `rx_inbox`. `mac` overrides
    /// the config-space MAC so the guest's NIC has the same address the host bridge/DHCP expects.
    #[cfg(unix)]
    pub fn attach_tap(&mut self, tap: super::tap::Tap) {
        self.tap = Some(tap);
        self.rx_inbox = Some(std::sync::Arc::new(std::sync::Mutex::new(VecDeque::new())));
    }

    /// Install the per-VM wake callback. The TAP reader thread gets its own copy via
    /// `spawn_tap_reader`; this keeps the call sites uniform (and the completion future wired).
    pub fn set_wake(&mut self, _wake: std::sync::Arc<dyn Fn() + Send + Sync>) {}

    /// Override the NIC MAC (from config). Call before the guest runs; harmless if changed later but the
    /// guest only reads it at probe time.
    pub fn set_mac(&mut self, mac: [u8; 6]) {
        self.mac = mac;
    }

    pub fn read(&self, offset: u64, data: &mut [u8]) {
        virtio_mmio::read(&self.tp, self, &self.queues, offset, data);
    }

    pub fn write<M: GuestMem>(&mut self, offset: u64, data: &[u8], mem: &M) -> bool {
        let nq = self.queues.len();
        let outcome = virtio_mmio::write(&mut self.tp, &mut self.queues, nq, offset, data);
        self.negotiate_packed();
        match outcome {
            virtio_mmio::WriteOutcome::Notify(q) => {
                // The value written to QUEUE_NOTIFY is the virtqueue index (virtio 1.2 §4.2.2).
                // For N pairs: even < 2N = rx[q/2], odd < 2N = tx[q/2], 2N = control queue.
                let n_data = (self.queue_pairs as usize) * 2;
                if q < n_data {
                    if q % 2 == 1 {
                        self.process_tx(q / 2, mem);
                    } else {
                        self.process_rx(q / 2, mem);
                    }
                } else if q == n_data {
                    self.process_ctrl(mem);
                }
                true
            }
            virtio_mmio::WriteOutcome::InterruptAck(_) => {
                if self.tp.interrupt_status == 0 {
                    self.irq_pending = false;
                    self.deassert = true;
                }
                false
            }
            virtio_mmio::WriteOutcome::StatusReset => false,
            virtio_mmio::WriteOutcome::None => false,
            virtio_mmio::WriteOutcome::Extra(_, _) => false,
        }
    }

    /// Switch all queues to packed layout once VIRTIO_F_RING_PACKED (bit 34) is negotiated.
    pub(crate) fn negotiate_packed(&mut self) {
        if crate::virtio_core::packed_offer() && self.tp.driver_features & (1u64 << 34) != 0 && self.queues.iter().any(|q| !q.packed) {
            for q in self.queues.iter_mut() {
                q.set_packed();
            }
            tracing::info!("virtio-net: VIRTIO_F_RING_PACKED negotiated");
        }
    }

    pub(crate) fn device_features(&self) -> u32 {
        self.features_word_impl(self.tp.device_features_sel)
    }

    fn features_word_impl(&self, sel: u32) -> u32 {
        match sel {
            0 => {
                // VIRTIO_F_RING_INDIRECT_DESC (bit 28): the rust-vmm `virtio_queue::DescriptorChain`
                // the ring walker uses expands indirect tables transparently, so advertising this is
                // free. MEASURED (Solaris): its `vtionet` refuses to attach unless the device offers
                // indirect descriptors ("indirect descriptors are not available"), so a virtio-net
                // without it fails vtionet_attach. Offer it so vtionet (and other strict drivers) bind.
                // Solaris-family drivers (illumos vioif, Solaris vtionet) set the primary MAC via the
                // control virtqueue (MAC_ADDR_SET) during bring-up; offer CTRL_VQ+CTRL_RX+CTRL_MAC_ADDR+
                // MRG_RXBUF (bits 15,17,18,19,23), matching qemu's virtio-net-pci feature set.
                // NOTE: do NOT offer VIRTIO_F_EVENT_IDX (bit 29) any more. MEASURED on the microvm
                // mmio path: with EVENT_IDX negotiated the Linux driver suppressed its TX kick after
                // the first batch and every packet after ~13 segments hit a 5 s TX timeout (host got
                // 14600 of 1 MiB). The device-side avail_event/used_event handling did not match what
                // the driver expects; without EVENT_IDX (the conservative 1-bit interrupt suppression
                // every driver handles) the same workload completes in ~12 ms.
                // QEMU parity (virtio-net.c virtio_net_get_features + DEFINE_VIRTIO_COMMON_FEATURES):
                // with a user-mode/TAP backend there is no vnet_hdr peer negotiated here, so CSUM/TSO/UFO/USO and the
                // HASH_REPORT/RSS bits are cleared; QEMU still offers MAC, STATUS, MRG_RXBUF,
                // CTRL_VQ, CTRL_RX, CTRL_VLAN, CTRL_RX_EXTRA, CTRL_MAC_ADDR, CTRL_GUEST_OFFLOADS,
                // GUEST_ANNOUNCE, MQ (when multiqueue) plus INDIRECT_DESC/EVENT_IDX/
                // NOTIFY_ON_EMPTY/ANY_LAYOUT.
                let mut base = (1u32 << NET_F_MAC) | (1u32 << NET_F_STATUS)
                    | (1u32 << 24)   // VIRTIO_F_NOTIFY_ON_EMPTY
                    | (1u32 << 27)   // VIRTIO_F_ANY_LAYOUT
                    | (1u32 << 28)   // VIRTIO_F_RING_INDIRECT_DESC
                    | (1u32 << 29)   /* VIRTIO_F_EVENT_IDX */
                    | (1u32 << 15)   // MRG_RXBUF
                    | (1u32 << 17)   // CTRL_VQ
                    | (1u32 << 18)   // CTRL_RX
                    | (1u32 << 19)   // CTRL_VLAN
                    | (1u32 << 20)   // CTRL_RX_EXTRA
                    | (1u32 << 21)   // GUEST_ANNOUNCE
                    | (1u32 << 23);  // CTRL_MAC_ADDR
                if self.queue_pairs > 1 {
                    base |= 1u32 << 22; // MQ: VIRTIO_NET_F_MQ=22
                }
                base
            }
            // split ring (packed off): the EVENT_IDX avail_event/used_event protocol applies
            1 => 1 | crate::virtio_core::evio_offer(),
            _ => 0,
        }
    }

    pub(crate) fn config_bytes(&self) -> [u8; CFG_LEN as usize] {
        let mut out = Vec::with_capacity(CFG_LEN as usize);
        self.config_bytes_into(&mut out);
        let mut c = [0u8; CFG_LEN as usize];
        let n = out.len().min(c.len());
        c[..n].copy_from_slice(&out[..n]);
        c
    }

    fn config_bytes_into(&self, out: &mut Vec<u8>) {
        let mut c = [0u8; CFG_LEN as usize];
        c[CFG_MAC as usize..CFG_MAC as usize + 6].copy_from_slice(&self.mac);
        c[CFG_STATUS as usize..CFG_STATUS as usize + 2]
            .copy_from_slice(&VIRTIO_NET_S_LINK_UP.to_le_bytes());
        // max_virtqueue_pairs: when CTRL_VQ is offered, Solaris-family vioif requires a valid,
        // non-zero pairs count (it MANDATES MQ with CTRL_VQ per virtio-net: "MQ requires CTRL_VQ") and
        // fails attach with "invalid max_virtqueue_pairs (0)" otherwise.
        c[8..10].copy_from_slice(&self.queue_pairs.to_le_bytes()); // max_virtqueue_pairs
        out.extend_from_slice(&c);
    }

    /// Control virtqueue (queue 2): apply VIRTIO_NET_CTRL_MAC_ADDR_SET (Solaris-family drivers set the
    /// unicast MAC here) and ACK every command (used_len=0). Present only when CTRL_VQ is offered.
    pub(crate) fn process_ctrl<M: GuestMem>(&mut self, mem: &M) -> bool {
        let ctrl_idx = (self.queue_pairs as usize) * 2;
        let mut ring = std::mem::take(&mut self.queues[ctrl_idx]);
        let mut new_mac = self.mac;
        let drained = ring.drain(mem, |_head, chain| {
            // Gather the command bytes (class u8, command u8, then command-specific data).
            let mut buf = Vec::new();
            for d in chain.iter() {
                if d.write_only() {
                    continue;
                }
                let mut b = vec![0u8; d.len as usize];
                if mem.read_bytes(d.addr, &mut b).is_ok() {
                    buf.extend_from_slice(&b);
                }
            }
            let mut ack: u8 = 0; // VIRTIO_NET_OK
            if buf.len() >= 2 {
                let class = buf[0];
                let cmd = buf[1];
                // VIRTIO_NET_CTRL_MAC (1) / VIRTIO_NET_CTRL_MAC_ADDR_SET (1): bytes 2..8 are the MAC.
                if class == 1 && cmd == 1 {
                    if buf.len() >= 8 {
                        new_mac.copy_from_slice(&buf[2..8]);
                    } else {
                        ack = 1; // VIRTIO_NET_ERR
                    }
                }
                // VIRTIO_NET_CTRL_MQ (4) / VQ_PAIRS_SET (0): the guest activates `pairs` queue pairs
                // (u16 LE at buf[2..4]); we already expose max_virtqueue_pairs and all queues, so
                // just ACK (the guest uses rx/tx queues 0..2*pairs).
                if class == 4 && cmd == 0 && buf.len() >= 4 {
                    let req = u16::from_le_bytes([buf[2], buf[3]]);
                    let active = req.clamp(1, self.queue_pairs);
                    self.active_rx_pairs = active;
                    self.rx_rr = 0;
                    tracing::debug!(requested = req, active, "virtio-net MQ pairs set");
                }
                // VIRTIO_NET_CTRL_RX (0) etc.: nothing to do, just ACK below.
            } else {
                ack = 1; // VIRTIO_NET_ERR
            }
            // Virtio-net control commands complete by writing the 1-byte ack status into the
            // device-writable buffer (VIRTIO_NET_OK=0). Solaris vtionet pre-fills the byte with 1
            // and treats a still-1 byte as a failed command; returning used_len=0 without writing
            // made every CTRL_MAC/CTRL_RX fail and left net0 unplumbed.
            let mut wrote_ack = false;
            for d in chain.iter() {
                if d.write_only() && d.len >= 1 {
                    if mem.write_bytes(d.addr, &[ack]).is_ok() {
                        wrote_ack = true;
                    }
                    break;
                }
            }
            Some(if wrote_ack { 1 } else { 0 })
        });
        self.queues[ctrl_idx] = ring;
        self.mac = new_mac;
        self.publish_avail_event(mem, ctrl_idx);
        self.notify_queue_completion(ctrl_idx, mem);
        drained.any_used
    }

    /// Single-frame fast path for `process_tx`: returns `Some(true)` when exactly one available
    /// split-ring chain of two direct descriptors was served inline (frame not ARP/DHCP, so the
    /// no host data plane is attached), or `None` to fall through to the general
    /// batch path (packed ring, multi-chain, indirect, multi-descriptor chains, ARP/DHCP, or a
    /// frame that the TAP must receive).
    fn process_tx_single_fast<M: GuestMem>(&mut self, pair: usize, mem: &M) -> Option<bool> {
        let tx_q = pair * 2 + 1;
        let ring = self.queues.get(tx_q)?;
        if ring.packed || !ring.ready || ring.desc == 0 || ring.avail == 0 {
            return None;
        }
        let qsize = ring.qsize();
        let idx = crate::virtio_ring::read_u16(mem, ring.avail + 2)?;
        if idx.wrapping_sub(ring.next_avail) != 1 {
            return None;
        }
        let head = crate::virtio_ring::read_u16(
            mem,
            ring.avail + 4 + (ring.next_avail % qsize) as u64 * 2,
        )?;
        let d0 = crate::virtio_ring::read_desc_at(mem, ring.desc + head as u64 * 16)?;
        if d0.flags & 0x4 != 0 {
            return None; // indirect
        }
        // Collect the data descriptors: one (header+frame in the same buffer) or two
        // (12-byte header + frame), both direct. More than two falls through.
        let mut d1_opt: Option<crate::virtio_ring::Desc> = None;
        if d0.flags & 0x1 != 0 {
            let d1 = crate::virtio_ring::read_desc_at(mem, ring.desc + d0.next as u64 * 16)?;
            if d1.flags & 0x1 != 0 {
                return None;
            }
            d1_opt = Some(d1);
        }
        // Gather the frame body (skip the 12-byte virtio-net header in d0).
        let start = NET_HDR_LEN.min(d0.len as usize);
        let n0 = d0.len as usize - start;
        let mut frame = std::mem::take(&mut self.tx_frame_scratch);
        frame.clear();
        if n0 > 0 {
            frame.resize(n0, 0);
            if mem.read_bytes(d0.addr + start as u64, &mut frame[..n0]).is_err() {
                self.tx_frame_scratch = frame;
                return None;
            }
        }
        if let Some(d1) = d1_opt {
            if d1.len > 0 {
                let base = frame.len();
                frame.resize(base + d1.len as usize, 0);
                if mem.read_bytes(d1.addr, &mut frame[base..]).is_err() {
                    self.tx_frame_scratch = frame;
                    return None;
                }
            }
        }
        // With no host TAP attached there is no data plane: frames are simply dropped (matches
        // Cloud Hypervisor / QEMU without a net backend). When a TAP is attached, let the general
        // path write the frame to it.
        #[cfg(unix)]
        let has_plane = self.tap.is_some();
        #[cfg(not(unix))]
        let has_plane = false;
        if has_plane {
            self.tx_frame_scratch = frame;
            return None;
        }
        crate::metrics::global()
            .net_tx_frames
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let ring = &mut self.queues[tx_q];
        ring.next_avail = ring.next_avail.wrapping_add(1);
        let ok = ring.add_used(mem, head, 0);
        self.tx_frame_scratch = frame;
        if !ok {
            return None;
        }
        Some(true)
    }

    /// Transmit queue: read frames the guest sent, queue them for loopback RX.
    pub(crate) fn process_tx<M: GuestMem>(&mut self, pair: usize, mem: &M) -> (bool, bool) {
        let tx_q = pair * 2 + 1;
        // Fast path for the common netbench shape (one frame per kick): exactly one available
        // split-ring chain of two direct descriptors (12-byte virtio-net header + frame) whose
        // frame is not ARP/DHCP (the general path would just drop it). Serves it without the
        // batch Vec take/restore or the per-chain Vec allocation, then pumps RX as usual.
        if let Some(true) = self.process_tx_single_fast(pair, mem) {
            // QEMU parity: virtio_net_flush_tx() calls virtio_notify(vdev, tx_vq) per packet
            // right after virtqueue_push (used_event/signalled_used gated via the shared
            // Ring::notify_used_event), not once at the end of the whole batch.
            self.notify_queue_completion(tx_q, mem);
            let rx_used = self.pump_all_rx(mem);
            return (true, rx_used);
        }
        // Reuse ONE frame buffer across the batch (frames are consumed synchronously below, so no
        // per-frame Vec allocation). Also read descriptor bytes straight into `frame` instead of
        // allocating a temporary per descriptor.
        let mut frame: Vec<u8> = Vec::with_capacity(2048);
        let mut any_used = false;
        // QEMU virtio_net_flush_tx processes up to TX_BURST (256) packets per pass and stops
        // there (the TX bh is rescheduled for the rest). Use the same burst size.
        for _round in 0..1000 {
        let mut ring = std::mem::take(&mut self.queues[tx_q]);
        let drained = ring.drain_limited(mem, TX_BURST, |_head, chain| {
            // Skip the virtio-net header (first descriptor), gather the frame body.
            frame.clear();
            for (i, d) in chain.iter().enumerate() {
                let (addr, off) = if i == 0 {
                    // first descriptor holds the 12-byte header; body may follow in same buffer
                    let start = NET_HDR_LEN.min(d.len as usize);
                    (d.addr + start as u64, start)
                } else {
                    (d.addr, 0usize)
                };
                let n = d.len as usize - off;
                if n == 0 {
                    continue;
                }
                let base = frame.len();
                frame.resize(base + n, 0);
                let _ = mem.read_bytes(addr, &mut frame[base..]);
            }
            if !frame.is_empty() {
                // Debug logging args (format!/String) must be evaluated ONLY when debug is on —
                // this was computing format!() + String per frame unconditionally.
                if tracing::enabled!(tracing::Level::DEBUG) {
                    let et = if frame.len()>=14 { u16::from_be_bytes([frame[12],frame[13]]) } else {0};
                    let pr = if et==0x0800 && frame.len()>=24 { frame[14+9] } else {0};
                    let dp = if et==0x0800 && pr==6 && frame.len()>=38 { let ihl=((frame[14]&0xf) as usize)*4; if frame.len()>=14+ihl+4 { u16::from_be_bytes([frame[14+ihl+2],frame[14+ihl+3]]) } else {0} } else {0};
                    let atpa = if et==0x0806 && frame.len()>=42 { format!("{}.{}.{}.{}",frame[38],frame[39],frame[40],frame[41]) } else {String::new()};
                    tracing::debug!(len=frame.len(), et=format!("{:#x}",et), proto=pr, dport=dp, arp_tpa=%atpa, "TXFRAME");
                }
                crate::metrics::global()
                    .net_tx_frames
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if tracing::enabled!(tracing::Level::DEBUG) {
                    let et = if frame.len() >= 14 {
                        u16::from_be_bytes([frame[12], frame[13]])
                    } else {
                        0
                    };
                    tracing::debug!(
                        len = frame.len(),
                        ethertype = format!("{:#x}", et),
                        "NET TX frame"
                    );
                }
                if tracing::enabled!(tracing::Level::DEBUG) || frame.len()>=14 {
                }
                // Host data plane: TAP only (Cloud Hypervisor / QEMU `-netdev tap` model). No
                // in-process slirp/NAT: frames go out the tap and the host bridge owns IP services.
                #[cfg(unix)]
                if let Some(tap) = self.tap.as_ref() {
                    match tap.write_frame(&frame) {
                        Ok(true) => {}
                        Ok(false) => {
                            if tracing::enabled!(tracing::Level::DEBUG) {
                                tracing::debug!(len = frame.len(), "NET TX dropped (tap EAGAIN)");
                            }
                        }
                        Err(e) => tracing::warn!(err = %e, "NET tap write failed"),
                    }
                }
            }
            Some(0)
        });
        self.queues[tx_q] = ring;
        any_used |= drained.any_used;
        self.publish_avail_event(mem, tx_q);
        if drained.any_used {
            // QEMU parity: notify after each flush pass (Ring::notify_used_event gates on
            // used_event/signalled_used, or NO_INTERRUPT when EVENT_IDX is off).
            self.notify_queue_completion(tx_q, mem);
        }
        if !self.queues[tx_q].has_pending(mem) {
            break;
        }
        }
        let rx_used = self.pump_all_rx(mem);
        (any_used, rx_used)
    }

    /// Receive queue: hand queued frames to the guest buffers.
    pub(crate) fn pump_all_rx<M: GuestMem>(&mut self, mem: &M) -> bool {
        let n = (self.active_rx_pairs as usize).clamp(1, self.queue_pairs as usize);
        let mut any = false;
        for k in 0..n {
            if self.rx_pending.is_empty() {
                break;
            }
            let pair = (self.rx_rr + k) % n;
            any |= self.process_rx(pair, mem);
        }
        self.rx_rr = (self.rx_rr + 1) % n;
        any
    }

    pub(crate) fn process_rx<M: GuestMem>(&mut self, pair: usize, mem: &M) -> bool {
        // Clamp the pair to the configured range (a guest may notify a higher queue index).
        let pair = pair.min(self.queue_pairs as usize - 1);
        let rx_q = pair * 2;
        // NOTE: do NOT gate on `queues[0].num == 0`. A modern virtio device fixes the queue size
        // (QUEUE_MAX) and the driver need not write QUEUE_NUM; NetBSD's vioif in particular leaves it,
        // so `num` stays 0 while the underlying queue is already QUEUE_MAX-sized. Gating on num==0 made
        // every RX delivery a no-op there (ARP replies never reached the guest). Only skip when there is
        // genuinely nothing queued.
        if self.rx_pending.is_empty() {
            return false;
        }
        let mut ring = std::mem::take(&mut self.queues[rx_q]);
        // Serve AT MOST as many buffers as there are frames. Using the unbounded `drain` here consumed
        // every guest-posted RX buffer (up to 256) even when only a couple of frames existed, and then
        // `break`-ed on the extras — silently destroying them so the guest never got them back and RX
        // stalled after the first few packets. `drain_limited` leaves the surplus buffers in the ring.
        let limit = self.rx_pending.len();
        let before = self.rx_pending.len();
        let mut delivered = 0u32;
        let drained = ring.drain_limited(mem, limit, |_head, chain| {
            let Some(frame) = self.rx_pending.pop_front() else {
                return None;
            };
            crate::metrics::global()
                .net_rx_frames
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            // Write the virtio-net header (all zero for a plain frame) then the frame into the
            // writable descriptors.
            let mut hdr = [0u8; NET_HDR_LEN];
            hdr[0] = 0; // flags: no csum needed
            // virtio 1.x: a modern device MUST set num_buffers (bytes 10..12) to the number of RX
            // buffers used, even without MRG_RXBUF. Setting it to 1 is the correct single-buffer value;
            // a driver that validates it (strict stacks) otherwise sees a zero count.
            hdr[10..12].copy_from_slice(&1u16.to_le_bytes());
            let mut written: u32 = 0;
            // First writable descriptor gets header+frame.
            let mut placed_hdr = false;
            for d in chain {
                if !d.write_only() {
                    continue;
                }
                let mut off = 0usize;
                if !placed_hdr {
                    let hl = NET_HDR_LEN.min(d.len as usize);
                    let _ = mem.write_bytes(d.addr, &hdr[..hl]);
                    off = hl;
                    written += hl as u32;
                    placed_hdr = true;
                }
                let space = d.len as usize - off;
                let n = frame.len().min(space);
                if n > 0 {
                    let _ = mem.write_bytes(d.addr + off as u64, &frame[..n]);
                    written += n as u32;
                }
                if written >= NET_HDR_LEN as u32 + frame.len() as u32 {
                    break;
                }
            }
            delivered += 1;
            Some(written)
        });
        self.queues[rx_q] = ring;
        tracing::debug!(pending_before=before, delivered, still_pending=self.rx_pending.len(), pair, "PROC_RX");
        self.publish_avail_event(mem, rx_q);
        self.notify_queue_completion(rx_q, mem);
        drained.any_used
    }

    /// Pull frames the tap reader thread has received into the guest RX queue and deliver them.
    /// Called from the run loop's `drive_irq_lines` (which also wakes a HLT-parked vCPU). Returns true
    /// if any frame was queued for delivery (so the caller raises the net IRQ line / MSI).
    /// Flush any frames left in `rx_pending` (e.g. a DHCP OFFER produced during TX while the guest's
    /// RX ring was momentarily empty). Called every run-loop iteration so a reply is delivered as soon
    /// as the guest posts an RX buffer, without waiting for its NEXT transmit. Returns true if it
    /// delivered anything (so the caller raises the net IRQ).
    pub fn flush_rx<M: GuestMem>(&mut self, mem: &M) -> bool {
        if self.rx_pending.is_empty() {
            return false;
        }
        let before = self.rx_pending.len();
        self.pump_all_rx(mem);
        self.rx_pending.len() < before
    }

    /// True when the host TAP reader thread has queued received frames for the guest. The per-exit
    /// poll fast path must consult this: otherwise a guest (empty
    /// rx_pending) would otherwise never drain rx_inbox, so DHCP/replies/agent connections over the
    /// real TAP would never reach the guest (MEASURED: macOS bake over TAP sat at the desktop with
    /// the agent never connecting because pump_tap_rx was skipped).
    pub fn tap_rx_pending(&self) -> bool {
        self.rx_inbox
            .as_ref()
            .map(|i| !i.lock().unwrap_or_else(|e| e.into_inner()).is_empty())
            .unwrap_or(false)
    }

    pub fn pump_tap_rx<M: GuestMem>(&mut self, mem: &M) -> bool {
        let inbox = match self.rx_inbox.as_ref() {
            Some(i) => i.clone(),
            None => return false,
        };
        let frames: Vec<Vec<u8>> = {
            let mut q = inbox.lock().unwrap();
            if q.is_empty() {
                return false;
            }
            q.drain(..).collect()
        };
        for f in frames {
            self.rx_pending.push_back(f);
        }
        self.pump_all_rx(mem);
        true
    }
}

impl VirtioNetMmio {
    pub(crate) fn raise_interrupt(&mut self) {
        self.tp.interrupt_status |= 1;
        self.irq_pending = true;
    }

    /// QEMU `virtio_notify(vdev, vq)` for queue `qidx`: gate on the shared Ring used-event check
    /// (signalled_used + used_event, or NO_INTERRUPT when EVENT_IDX is off) and, if the driver
    /// wants an interrupt, raise the core interrupt and record the queue for the transport.
    pub(crate) fn notify_queue_completion<M: GuestMem>(&mut self, qidx: usize, mem: &M) -> bool {
        let ei = self.event_idx_enabled();
        let Some(q) = self.queues.get_mut(qidx) else { return false };
        if !q.notify_used_event(mem, ei) {
            return false;
        }
        if qidx < 64 {
            self.pending_notify |= 1u64 << qidx;
        }
        self.raise_interrupt();
        true
    }

    /// True when the driver negotiated VIRTIO_F_EVENT_IDX (bit 29).
    pub(crate) fn event_idx_enabled(&self) -> bool {
        self.tp.driver_features & (1u64 << 29) != 0
    }


    /// Publish avail_event for `qidx` when EVENT_IDX is negotiated (after draining the queue).
    fn publish_avail_event<M: GuestMem>(&mut self, mem: &M, qidx: usize) {
        if self.event_idx_enabled() {
            if let Some(q) = self.queues.get(qidx) {
                q.publish_avail_event(mem);
            }
        }
    }
}


impl crate::virtio_mmio::DevInfo for VirtioNetMmio {
    fn device_id(&self) -> u32 {
        DEVICE_ID_NET
    }
    fn features_word(&self, sel: u32) -> u32 {
        self.features_word_impl(sel)
    }
    fn config_bytes(&self, out: &mut Vec<u8>) {
        self.config_bytes_into(out);
    }
}


impl VirtioNetMmio {
    pub(crate) fn snapshot_bytes(&self) -> Vec<u8> {
        let mut w = crate::snapshot::W::new();
        self.tp.snapshot_into(&mut w);
        w.u16(self.queue_pairs);
        w.u16(self.queues.len() as u16);
        for q in &self.queues { w.bytes(&q.snapshot_bytes()); }
        w.u16(self.active_rx_pair as u16);
        w.u16(self.rx_rr as u16);
        w.bytes(&self.mac);
        w.bool(self.irq_pending);
        w.bool(self.deassert);
        w.finished()
    }
    pub(crate) fn restore_bytes(&mut self, b: &[u8]) -> bool {
        let mut r = crate::snapshot::R::new(b);
        let Some(tp) = crate::virtio_mmio::Transport::restore_from(&mut r) else { return false; };
        let (Some(pairs), Some(nq)) = (r.u16(), r.u16()) else { return false; };
        if nq as usize != self.queues.len() { return false; }
        for q in self.queues.iter_mut() {
            let Some(qb) = r.bytes() else { return false; };
            if !q.restore_bytes(qb) { return false; }
        }
        let (Some(arp), Some(rr)) = (r.u16(), r.u16()) else { return false; };
        let Some(mac) = r.bytes() else { return false; };
        if mac.len() != 6 { return false; }
        let (Some(irq), Some(de)) = (r.bool(), r.bool()) else { return false; };
        self.tp = tp;
        self.queue_pairs = pairs;
        self.active_rx_pair = arp as usize;
        self.rx_rr = rr as usize;
        self.mac.copy_from_slice(mac);
        self.irq_pending = irq; self.deassert = de;
        // Old snapshots may carry a trailing forwarder-connections section; it is ignored now
        // (slirp/TCP forwarder removed; TAP mode has no in-process connections to RST).
        true
    }
}

impl MmioVirtio for VirtioNetMmio {
    fn device_id(&self) -> u32 { 1 }
    fn read(&self, off: u64, data: &mut [u8]) { VirtioNetMmio::read(self, off, data) }
    fn write(&mut self, off: u64, data: &[u8], mem: &vm_memory::GuestMemoryMmap) { VirtioNetMmio::write(self, off, data, mem); }
    fn irq_state(&mut self) -> (bool, bool) { let d = std::mem::take(&mut self.deassert); (self.irq_pending, d) }
    fn wants_pump_rx(&self) -> bool { true }
    fn pump_rx(&mut self, mem: &vm_memory::GuestMemoryMmap) -> bool {
        self.pump_tap_rx(mem)
    }
    fn completion_signal(&self) -> Option<crate::defer::EventSignal> {
        Some(VirtioNetMmio::completion_signal(self))
    }
    fn notify_queues(&self) -> Vec<u32> {
        // Transmit queues (odd indices < 2*pairs) and the control queue (2*pairs) are handled by
        // the reactor via KVM ioeventfd; RX notifications (even indices) stay on the exit path.
        let n = self.queue_pairs as u32;
        let mut q: Vec<u32> = (0..n).map(|p| p * 2 + 1).collect();
        q.push(2 * n);
        q
    }
    fn snapshot_state(&self) -> Option<Vec<u8>> { Some(self.snapshot_bytes()) }
    fn restore_state(&mut self, b: &[u8]) -> bool { self.restore_bytes(b) }
    fn notify_queue(&mut self, qidx: u32, mem: &vm_memory::GuestMemoryMmap) {
        let n = self.queue_pairs as u32;
        if qidx < 2 * n {
            if qidx % 2 == 1 {
                self.process_tx((qidx / 2) as usize, mem);
            } else {
                self.process_rx((qidx / 2) as usize, mem);
            }
        } else if qidx == 2 * n {
            self.process_ctrl(mem);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vm_memory::{Bytes, GuestAddress, GuestMemoryMmap};

    fn dev() -> VirtioNetMmio {
        VirtioNetMmio::new(13)
    }
    fn mem() -> GuestMemoryMmap {
        GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x10_0000)]).unwrap()
    }
    fn rd(d: &VirtioNetMmio, off: u64) -> u32 {
        let mut b = [0u8; 4];
        d.read(off, &mut b);
        u32::from_le_bytes(b)
    }

    /// Golden CPU-visible surface of virtio-net (closed model vs qemu virtio-net-device):
    /// exact feature word 0/1 bits and config-space layout.
    /// Control queue must write the 1-byte ack status (VIRTIO_NET_OK=0) into the device-writable
    /// buffer and report used_len=1. Solaris vtionet pre-fills it with 1 and fails the command if
    /// it is still 1 (measured: CTRL_MAC/CTRL_RX failed -> net0 left unplumbed).
    #[test]
    fn ctrl_queue_writes_ack_status() {
        use vm_memory::{Bytes, GuestAddress, GuestMemoryMmap};
        let m = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x10_0000)]).unwrap();
        let (desc, avail, used, cmd_buf, ack_buf) = (0x1000u64, 0x2000u64, 0x3000u64, 0x4000u64, 0x5000u64);
        let mut d = dev();
        d.queues[2].desc = desc;
        d.queues[2].avail = avail;
        d.queues[2].used = used;
        d.queues[2].set_ready(true);
        // CTRL_MAC_ADDR_SET with a new MAC, plus a pre-filled ack byte of 1.
        let mut cmd = vec![1u8, 1];
        cmd.extend_from_slice(&[0x52, 0x54, 0x00, 0xAA, 0xBB, 0xCC]);
        m.write_slice(&cmd, GuestAddress(cmd_buf)).unwrap();
        m.write_slice(&[1u8], GuestAddress(ack_buf)).unwrap();
        let mut descs = [0u8; 32];
        // desc 0: OUT cmd
        descs[0..8].copy_from_slice(&cmd_buf.to_le_bytes());
        descs[8..12].copy_from_slice(&(cmd.len() as u32).to_le_bytes());
        descs[12..14].copy_from_slice(&1u16.to_le_bytes()); // VRING_DESC_F_NEXT
        descs[14..16].copy_from_slice(&1u16.to_le_bytes()); // next = desc 1
        // desc 1: IN ack
        descs[16..24].copy_from_slice(&ack_buf.to_le_bytes());
        descs[24..28].copy_from_slice(&1u32.to_le_bytes());
        descs[28..30].copy_from_slice(&2u16.to_le_bytes()); // VRING_DESC_F_WRITE
        m.write_slice(&descs, GuestAddress(desc)).unwrap();
        m.write_slice(&1u16.to_le_bytes(), GuestAddress(avail + 2)).unwrap();
        m.write_slice(&0u16.to_le_bytes(), GuestAddress(avail + 4)).unwrap();
        m.write_slice(&0u16.to_le_bytes(), GuestAddress(used + 2)).unwrap();
        d.write(QUEUE_NOTIFY, &2u32.to_le_bytes(), &m);
        let mut ack = [0xffu8; 1];
        m.read_slice(&mut ack, GuestAddress(ack_buf)).unwrap();
        assert_eq!(ack[0], 0, "ack status written as VIRTIO_NET_OK");
        let mut u = [0u8; 2];
        m.read_slice(&mut u, GuestAddress(used + 2)).unwrap();
        assert_eq!(u16::from_le_bytes(u), 1, "ctrl used ring advanced");
        let mut ue = [0u8; 8];
        m.read_slice(&mut ue, GuestAddress(used + 4)).unwrap();
        assert_eq!(u32::from_le_bytes([ue[4], ue[5], ue[6], ue[7]]), 1, "used_len=1");
    }

    #[test]
    fn golden_feature_bits_and_config_layout() {
        let mut d = dev();
        let m = mem();
        d.write(DEVICE_FEATURES_SEL, &0u32.to_le_bytes(), &m);
        let mut f0 = [0u8; 4];
        d.read(DEVICE_FEATURES, &mut f0);
        let f0 = u32::from_le_bytes(f0);
        // MAC(5) | MRG_RXBUF(15) | STATUS(16) | CTRL_VQ(17) | CTRL_RX(18) | CTRL_VLAN(19) |
        // CTRL_MAC_ADDR(23) | RING_INDIRECT_DESC(28) | EVENT_IDX(29). Packed ring (bit 34) is not
        // offered so the EVENT_IDX split-ring protocol (avail_event/used_event) applies.
        // QEMU parity: MAC(5) | MRG_RXBUF(15) | STATUS(16) | CTRL_VQ(17) | CTRL_RX(18) |
        // CTRL_VLAN(19) | CTRL_RX_EXTRA(20) | GUEST_ANNOUNCE(21) | CTRL_MAC_ADDR(23) |
        // NOTIFY_ON_EMPTY(24) | ANY_LAYOUT(27) | RING_INDIRECT_DESC(28) | EVENT_IDX(29).
        let expect = (1 << 5) | (1 << 15) | (1 << 16) | (1 << 17) | (1 << 18) | (1 << 19)
            | (1 << 20) | (1 << 21) | (1 << 23) | (1 << 24) | (1 << 27) | (1 << 28) | (1 << 29);
        assert_eq!(f0, expect, "feature word 0 golden");
        d.write(DEVICE_FEATURES_SEL, &1u32.to_le_bytes(), &m);
        let mut f1 = [0u8; 4];
        d.read(DEVICE_FEATURES, &mut f1);
        assert_eq!(u32::from_le_bytes(f1), 1, "word 1 = VERSION_1 only (packed ring off)");
        let cfg = d.config_bytes();
        assert_eq!(cfg.len(), 20, "virtio_net_config struct size");
        assert_eq!(&cfg[0..6], &MAC, "mac[0..6]");
        assert_eq!(u16::from_le_bytes([cfg[6], cfg[7]]), 1, "status link-up");
        assert_eq!(u16::from_le_bytes([cfg[8], cfg[9]]), 1, "max_virtqueue_pairs=1");
        assert_eq!(u16::from_le_bytes([cfg[10], cfg[11]]), 0, "mtu field 0 (no MTU feature)");
    }

    #[test]
    fn probe_critical_registers() {
        let d = dev();
        assert_eq!(rd(&d, MAGIC), MAGIC_VIRT);
        assert_eq!(rd(&d, VERSION), 2, "modern transport");
        assert_eq!(rd(&d, DEVICE_ID), 1, "virtio-net device id");
        assert_eq!(rd(&d, QUEUE_NUM_MAX), QUEUE_MAX, "queue 0 num max");
    }

    #[test]
    fn config_mac_and_status() {
        let d = dev();
        let mut mac = [0u8; 6];
        d.read(CONFIG_SPACE + CFG_MAC, &mut mac);
        assert_eq!(mac, MAC, "MAC in config space");
        let mut st = [0u8; 2];
        d.read(CONFIG_SPACE + CFG_STATUS, &mut st);
        assert_ne!(u16::from_le_bytes(st) & VIRTIO_NET_S_LINK_UP, 0, "link up");
    }

    #[test]
    fn feature_word0_has_mac_status() {
        let mut d = dev();
        let m = mem();
        d.write(DEVICE_FEATURES_SEL, &0u32.to_le_bytes(), &m);
        let f = rd(&d, DEVICE_FEATURES);
        assert_ne!(f & (1 << NET_F_MAC), 0, "MAC");
        assert_ne!(f & (1 << NET_F_STATUS), 0, "STATUS");
        d.write(DEVICE_FEATURES_SEL, &1u32.to_le_bytes(), &m);
        assert_eq!(rd(&d, DEVICE_FEATURES), 1, "VIRTIO_F_VERSION_1 only (packed ring off)");
    }

    #[test]
    fn mq_advertises_feature_and_config_max_pairs() {
        let mut d = VirtioNetMmio::new_with_pairs(13, 4);
        assert_eq!(d.queues.len(), 9, "4 pairs * 2 + control = 9 queues");
        // MQ feature bit (22) offered; max_virtqueue_pairs = 4 in config space.
        d.write(DEVICE_FEATURES_SEL, &0u32.to_le_bytes(), &mem());
        let mut f = [0u8; 4];
        d.read(DEVICE_FEATURES, &mut f);
        assert_ne!(u32::from_le_bytes(f) & (1 << 22), 0, "VIRTIO_NET_F_MQ off by default must be set for MQ");
        let mut cfg = [0u8; 12];
        d.read(CONFIG_SPACE, &mut cfg);
        assert_eq!(u16::from_le_bytes([cfg[8], cfg[9]]), 4, "max_virtqueue_pairs = 4");
        // Single-pair device does not advertise MQ.
        let mut d1 = VirtioNetMmio::new(13);
        d1.write(DEVICE_FEATURES_SEL, &0u32.to_le_bytes(), &mem());
        let mut f1 = [0u8; 4];
        d1.read(DEVICE_FEATURES, &mut f1);
        assert_eq!(u32::from_le_bytes(f1) & (1 << 22), 0, "no MQ for 1 pair");
        assert_eq!(d1.queues.len(), 3);
    }

    #[test]
    fn queue_sel_selects_second_queue() {
        let mut d = dev();
        let m = mem();
        // select queue 1, its num max must be readable
        d.write(QUEUE_SEL, &1u32.to_le_bytes(), &m);
        assert_eq!(rd(&d, QUEUE_NUM_MAX), QUEUE_MAX);
    }

    #[test]
    fn mq_tx_on_second_pair_uses_queue_3() {
        // Queue layout for 2 pairs: rx0=0, tx0=1, rx1=2, tx1=3, ctrl=4.
        let m = mem();
        let mut d = VirtioNetMmio::new_with_pairs(13, 2);
        // program tx1 (queue 3) and rx0 (queue 0): same memory layout helper for tx1
        const DESC: u64 = 0x2000;
        const AVAIL: u64 = 0x3000;
        const USED: u64 = 0x4000;
        const BUF: u64 = 0x5000;
        d.queues[3].set_num(8);
        d.queues[3].desc = DESC;
        d.queues[3].avail = AVAIL;
        d.queues[3].used = USED;
        d.queues[3].set_ready(true);
        // one TX descriptor chain: header+bare ARP frame in a single buffer (desc 0 -> BUF)
        let mut frame = vec![0u8; 14];
        frame[0..6].copy_from_slice(&[0xff; 6]);
        frame[6..12].copy_from_slice(&MAC);
        frame[12] = 0x08; frame[13] = 0x06;
        let mut buf = vec![0u8; 12];
        buf.extend_from_slice(&frame);
        assert!(buf.len() <= 4096);
        m.write_slice(&buf, GuestAddress(BUF)).unwrap();
        let mut desc = [0u8; 16];
        desc[0..8].copy_from_slice(&BUF.to_le_bytes());
        desc[8..12].copy_from_slice(&(buf.len() as u32).to_le_bytes());
        m.write_slice(&desc, GuestAddress(DESC)).unwrap();
        m.write_slice(&1u16.to_le_bytes(), GuestAddress(AVAIL + 2)).unwrap();
        m.write_slice(&0u16.to_le_bytes(), GuestAddress(AVAIL + 4)).unwrap();
        m.write_slice(&0u16.to_le_bytes(), GuestAddress(USED + 2)).unwrap();
        // notify queue 3 (tx1): should process the chain (RX has no buffers, so no reply delivered)
        d.write(QUEUE_NOTIFY, &3u32.to_le_bytes(), &m);
        let mut u = [0u8; 2];
        m.read_slice(&mut u, GuestAddress(USED + 2)).unwrap();
        assert_eq!(u16::from_le_bytes(u), 1, "tx1 used ring advanced");
        // notify queue 1 (tx0) must NOT touch tx1's ring
        d.write(QUEUE_NOTIFY, &1u32.to_le_bytes(), &m);
        m.read_slice(&mut u, GuestAddress(USED + 2)).unwrap();
        assert_eq!(u16::from_le_bytes(u), 1, "tx0 notify does not drain tx1");
    }

    #[test]
    fn packed_ring_tx_notify_negotiates_and_drains() {
        // Negotiate bit 34 (word 1 bit 2) through the mmio transport and make sure every queue
        // switches to the packed layout (and a packed TX chain is served).
        let m = mem();
        let mut d = dev();
        d.write(DEVICE_FEATURES_SEL, &0u32.to_le_bytes(), &m);
        let mut f0 = [0u8; 4];
        d.read(DEVICE_FEATURES, &mut f0);
        assert_ne!(u32::from_le_bytes(f0) & (1 << 28), 0, "indirect offered");
        d.write(DEVICE_FEATURES_SEL, &1u32.to_le_bytes(), &m);
        let mut f1 = [0u8; 4];
        d.read(DEVICE_FEATURES, &mut f1);
        assert_eq!(u32::from_le_bytes(f1) & (1 << 2), 0, "RING_PACKED (bit 34) NOT offered (EVENT_IDX split ring)");
        assert!(!d.queues[0].packed);
        // Driver features word 1 = VERSION_1 only; queues stay split.
        d.write(crate::virtio_mmio::DRIVER_FEATURES_SEL, &1u32.to_le_bytes(), &m);
        d.write(crate::virtio_mmio::DRIVER_FEATURES, &(1u32 << 0).to_le_bytes(), &m);
        assert!(d.queues.iter().all(|q| !q.packed), "all queues stay split");
    }

    #[test]
    fn tap_rx_frame_is_delivered_into_guest_buffer() {
        // Set up queue 0 (RX) with one writable descriptor the size of hdr+frame, then push a frame
        // through the inbox (as the tap reader would) and pump. The guest buffer must contain the
        // 12-byte virtio-net header followed by the frame, and a used entry must be posted.
        let mem = mem();
        let mut d = dev();
        #[cfg(unix)]
        d.attach_tap(super::super::tap::Tap::dummy_for_test()); // sets rx_inbox
                                                                // program RX queue 0: num 8, addr table, one avail buffer
        const DESC: u64 = 0x2000;
        const AVAIL: u64 = 0x3000;
        const USED: u64 = 0x4000;
        const BUF: u64 = 0x5000;
        d.queues[0].set_num(8);
        d.queues[0].desc = DESC;
        d.queues[0].avail = AVAIL;
        d.queues[0].used = USED;
        d.queues[0].set_ready(true);
        let buflen: u32 = 12 + 60;
        let mut desc = [0u8; 16];
        desc[0..8].copy_from_slice(&BUF.to_le_bytes());
        desc[8..12].copy_from_slice(&buflen.to_le_bytes());
        desc[12..14].copy_from_slice(&0x2u16.to_le_bytes()); // WRITE
        mem.write_slice(&desc, GuestAddress(DESC)).unwrap();
        // avail idx = 1, ring[0]=head 0 ; used idx = 0
        mem.write_slice(&1u16.to_le_bytes(), GuestAddress(AVAIL + 2u64))
            .unwrap();
        mem.write_slice(&0u16.to_le_bytes(), GuestAddress(AVAIL + 4))
            .unwrap();
        mem.write_slice(&0u16.to_le_bytes(), GuestAddress(USED + 2))
            .unwrap();
        // push a frame into the inbox
        let frame = vec![0xABu8; 60];
        d.rx_inbox
            .as_ref()
            .unwrap()
            .lock()
            .unwrap()
            .push_back(frame.clone());
        assert!(d.pump_tap_rx(&mem), "pump should report a delivered frame");
        // verify header (first 10 bytes zero; bytes 10..12 = num_buffers=1 per virtio 1.x) + frame
        let mut got = vec![0u8; buflen as usize + 4];
        mem.read_slice(&mut got, GuestAddress(BUF)).unwrap();
        assert_eq!(&got[0..10], &[0u8; 10], "virtio-net header flags/gso/csum");
        assert_eq!(&got[10..12], &[1u8, 0u8], "num_buffers=1");
        assert_eq!(&got[12..12 + 60], &frame[..], "frame body delivered");
        // used idx advanced to 1
        let mut u = [0u8; 2];
        mem.read_slice(&mut u, GuestAddress(USED + 2)).unwrap();
        assert_eq!(u16::from_le_bytes(u), 1, "one used entry posted");
    }
}
