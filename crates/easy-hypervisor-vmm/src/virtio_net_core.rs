//! Backend-neutral virtio-net device over the shared [`crate::virtio_mmio`] transport and
//! [`crate::virtio_ring`] split ring, with the *frame I/O direction* abstracted behind the
//! [`NetBackend`] trait.
//!
//! This is the architecture point: the virtio-net **protocol** (transport registers, 2 queues
//! (receive=0, transmit=1), feature negotiation, config space, DHCP/ARP slirp replies, RX delivery)
//! lives here ONCE and depends only on [`GuestMem`] + the shared ring/transport helpers. It is
//! `no_std`-capable. What differs per platform is *where a transmitted frame goes* and *where a
//! received frame comes from* — that is the [`NetBackend`]:
//!
//!   * KVM (`virtio_net.rs`) implements it with a real host TAP (`/dev/net/tun`) and a reader thread.
//!   * easyos (the no_std ring-3 server) implements it with an in-process slirp-like loopback (or,
//!     later, an easyos IPC endpoint).
//!
//! So the device is NOT re-implemented per platform: only the thin `NetBackend` adapter is. That is
//! exactly the "swap the VMX backend and the device adapts" property — the device core is shared, the
//! I/O source is the (unavoidably) platform-specific seam.

use alloc::collections::VecDeque;
use alloc::vec;
use alloc::vec::Vec;

use crate::hv::GuestMem;
use crate::virtio_mmio::{self, DevInfo, Transport, WriteOutcome};
use crate::virtio_ring::{Desc, Ring};

/// Where the device sends/receives ethernet frames. The only platform-specific part of virtio-net.
/// `no_std`-friendly (no threads, no std types): a backend is a plain object the owner pumps.
pub trait NetBackend {
    /// Called with an ethernet frame the guest transmitted (virtio-net header already stripped).
    /// The backend may synchronously enqueue a reply via [`NetBackend::poll_rx`]'s return.
    fn transmit(&mut self, frame: &[u8]);

    /// Drain any frames the backend has ready to hand to the guest. Returns at most `max` frames so the
    /// caller can bound work per exit. Default: none (a pure-TX backend).
    fn poll_rx(&mut self, max: usize) -> Vec<Vec<u8>> {
        let _ = max;
        Vec::new()
    }
}

/// A backend that answers DHCP/ARP in-process (slirp-like) — what boots a guest to `link up` with no
/// host privileges. This is a *shared* implementation usable by any platform; KVM wraps it when no tap
/// is attached, and easyos uses it directly. It only pulls in the slirp reply logic, no std I/O.
pub struct LoopbackBackend {
    /// Frames synthesised in response to a TX (DHCP OFFER/ACK, ARP reply), waiting for the guest RX.
    pending: VecDeque<Vec<u8>>,
    mac: [u8; 6],
}

// Slirp default network: guest 10.0.2.15/24, gateway 10.0.2.2, DNS 10.0.2.3. Same addresses qemu
// uses, so a guest's default DHCP client bring-up "just works".
const NET_GUEST_IP: [u8; 4] = [10, 0, 2, 15];
const NET_GATEWAY_IP: [u8; 4] = [10, 0, 2, 2];
const NET_DNS_IP: [u8; 4] = [10, 0, 2, 3];
const NET_NETMASK: [u8; 4] = [255, 255, 255, 0];
const NET_BROADCAST_IP: [u8; 4] = [10, 0, 2, 255];
/// Gateway MAC, distinct from the guest NIC MAC (else guests drop the replies as self-echoes).
const GATEWAY_MAC: [u8; 6] = [0x52, 0x55, 0x0a, 0x00, 0x02, 0x02];

/// Internet checksum (RFC 1071), zero-padding an odd trailing byte.
pub fn checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 1 < data.len() {
        sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
        i += 2;
    }
    if i < data.len() {
        sum += (data[i] as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

impl LoopbackBackend {
    pub fn new(mac: [u8; 6]) -> Self {
        LoopbackBackend { pending: VecDeque::new(), mac }
    }

    /// Produce a reply for a guest TX frame (DHCP/ARP only), mirroring qemu/slirp's minimal services.
    fn respond(&self, frame: &[u8]) -> Option<Vec<u8>> {
        if frame.len() < 14 {
            return None;
        }
        match u16::from_be_bytes([frame[12], frame[13]]) {
            0x0806 => self.arp_reply(frame),
            0x0800 => self.ipv4_reply(frame),
            _ => None,
        }
    }

    fn arp_reply(&self, frame: &[u8]) -> Option<Vec<u8>> {
        if frame.len() < 42 {
            return None;
        }
        let arp = &frame[14..];
        if u16::from_be_bytes([arp[0], arp[1]]) != 0x0001 {
            return None;
        }
        if u16::from_be_bytes([arp[2], arp[3]]) != 0x0800 {
            return None;
        }
        if arp[6] != 0 || arp[7] != 1 {
            return None;
        }
        let sha = &arp[8..14];
        let spa = [arp[14], arp[15], arp[16], arp[17]];
        let tpa = [arp[24], arp[25], arp[26], arp[27]];
        // Reply only for the gateway/DNS (never the guest's own address — a DAD probe would then see
        // a phantom duplicate and refuse the address).
        if tpa != NET_GATEWAY_IP && tpa != NET_DNS_IP {
            return None;
        }
        let mut r = vec![0u8; 42];
        r[0..6].copy_from_slice(sha);
        r[6..12].copy_from_slice(&GATEWAY_MAC);
        r[12] = 0x08;
        r[13] = 0x06;
        r[14..16].copy_from_slice(&1u16.to_be_bytes());
        r[16..18].copy_from_slice(&0x0800u16.to_be_bytes());
        r[18] = 6;
        r[19] = 4;
        r[20..22].copy_from_slice(&2u16.to_be_bytes());
        r[22..28].copy_from_slice(&GATEWAY_MAC);
        r[28..32].copy_from_slice(&tpa);
        r[32..38].copy_from_slice(sha);
        r[38..42].copy_from_slice(&spa);
        Some(r)
    }

    fn ipv4_reply(&self, frame: &[u8]) -> Option<Vec<u8>> {
        if frame.len() < 14 + 20 + 8 + 240 {
            return None;
        }
        let ip = &frame[14..];
        if ip[9] != 17 {
            return None;
        }
        let ihl = ((ip[0] & 0x0f) as usize) * 4;
        if frame.len() < 14 + ihl + 8 + 240 {
            return None;
        }
        let udp = &frame[14 + ihl..];
        if u16::from_be_bytes([udp[2], udp[3]]) != 67 {
            return None;
        }
        let dhcp = &frame[14 + ihl + 8..];
        if dhcp.len() < 240 || dhcp[0] != 1 || dhcp[236..240] != [0x63, 0x82, 0x53, 0x63] {
            return None;
        }
        let mut msg_type = 0u8;
        let mut i = 240;
        while i < dhcp.len() {
            let opt = dhcp[i];
            if opt == 255 {
                break;
            }
            if opt == 0 {
                i += 1;
                continue;
            }
            let l = *dhcp.get(i + 1).unwrap_or(&0) as usize;
            if opt == 53 && l >= 1 {
                msg_type = *dhcp.get(i + 2).unwrap_or(&0);
            }
            i += 2 + l;
        }
        let reply_type = match msg_type {
            1 => 2,
            3 => 5,
            _ => return None,
        };
        Some(self.build_dhcp_reply(&dhcp[..240], &dhcp[4..8], reply_type))
    }

    fn build_dhcp_reply(&self, req: &[u8], xid: &[u8], msg_type: u8) -> Vec<u8> {
        let mut f = vec![0u8; 14];
        let chaddr = &req[28..34];
        f[0..6].copy_from_slice(chaddr);
        f[6..12].copy_from_slice(&GATEWAY_MAC);
        f[12] = 0x08;
        f[13] = 0x00;
        let mut dhcp = vec![0u8; 240];
        dhcp[0] = 2;
        dhcp[1] = 1;
        dhcp[2] = 6;
        dhcp[3] = 0;
        dhcp[4..8].copy_from_slice(xid);
        dhcp[10..12].copy_from_slice(&req[10..12]);
        dhcp[16..20].copy_from_slice(&NET_GUEST_IP);
        dhcp[20..24].copy_from_slice(&NET_GATEWAY_IP);
        dhcp[28..34].copy_from_slice(chaddr);
        dhcp[236..240].copy_from_slice(&[0x63, 0x82, 0x53, 0x63]);
        dhcp.push(53);
        dhcp.push(1);
        dhcp.push(msg_type);
        dhcp.push(54);
        dhcp.push(4);
        dhcp.extend_from_slice(&NET_GATEWAY_IP);
        dhcp.push(51);
        dhcp.push(4);
        dhcp.extend_from_slice(&86400u32.to_be_bytes());
        dhcp.push(1);
        dhcp.push(4);
        dhcp.extend_from_slice(&NET_NETMASK);
        dhcp.push(3);
        dhcp.push(4);
        dhcp.extend_from_slice(&NET_GATEWAY_IP);
        dhcp.push(6);
        dhcp.push(4);
        dhcp.extend_from_slice(&NET_DNS_IP);
        dhcp.push(28);
        dhcp.push(4);
        dhcp.extend_from_slice(&NET_BROADCAST_IP);
        dhcp.push(255);
        while dhcp.len() < 300 {
            dhcp.push(0);
        }
        let udp_len = 8 + dhcp.len();
        let mut udp = vec![0u8; 8];
        udp[0..2].copy_from_slice(&67u16.to_be_bytes());
        udp[2..4].copy_from_slice(&68u16.to_be_bytes());
        udp[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
        let total_len = 20 + udp_len;
        let mut ip = vec![0u8; 20];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
        ip[8] = 64;
        ip[9] = 17;
        ip[12..16].copy_from_slice(&NET_GATEWAY_IP);
        ip[16..20].copy_from_slice(&[255, 255, 255, 255]);
        let ip_csum = checksum(&ip);
        ip[10..12].copy_from_slice(&ip_csum.to_be_bytes());
        {
            let mut pseudo = Vec::with_capacity(12 + udp_len);
            pseudo.extend_from_slice(&NET_GATEWAY_IP);
            pseudo.extend_from_slice(&[255, 255, 255, 255]);
            pseudo.push(0);
            pseudo.push(17);
            pseudo.extend_from_slice(&(udp_len as u16).to_be_bytes());
            pseudo.extend_from_slice(&udp);
            pseudo.extend_from_slice(&dhcp);
            let mut ck = checksum(&pseudo);
            if ck == 0 {
                ck = 0xFFFF;
            }
            udp[6..8].copy_from_slice(&ck.to_be_bytes());
        }
        f.extend_from_slice(&ip);
        f.extend_from_slice(&udp);
        f.extend_from_slice(&dhcp);
        f
    }

    /// The MAC the device advertises (overridable at construction).
    pub fn mac(&self) -> [u8; 6] {
        self.mac
    }
}

impl NetBackend for LoopbackBackend {
    fn transmit(&mut self, frame: &[u8]) {
        if let Some(reply) = self.respond(frame) {
            self.pending.push_back(reply);
        }
    }
    fn poll_rx(&mut self, max: usize) -> Vec<Vec<u8>> {
        let n = self.pending.len().min(max);
        self.pending.drain(..n).collect()
    }
}

pub(crate) const QUEUE_MAX: u32 = crate::virtio_ring::QUEUE_MAX as u32;
const NET_HDR_LEN: usize = 12;
pub const DEFAULT_MAC: [u8; 6] = [0x52, 0x54, 0x00, 0x56, 0x4d, 0x01];

// virtio-net feature bits.
const NET_F_MAC: u32 = 5;
const NET_F_STATUS: u32 = 16;
const NET_F_VERSION_1_BIT28: u32 = 28; // VIRTIO_F_RING_INDIRECT_DESC (ring walker expands it)

// virtio_net_config: mac[6], status u16, max_virtqueue_pairs u16, mtu u16, ...
const CFG_MAC: usize = 0;
const CFG_STATUS: usize = 6;
const CFG_MTU: usize = 10;
const CFG_LEN: usize = 20;
const VIRTIO_NET_S_LINK_UP: u16 = 1;

/// A backend-neutral virtio-net device: 2 queues (0=rx, 1=tx), over the shared transport.
pub struct VirtioNetCore<B: NetBackend> {
    tp: Transport,
    queues: [Ring; 2],
    backend: B,
    mac: [u8; 6],
    irq_pending: bool,
}

impl<B: NetBackend> VirtioNetCore<B> {
    pub fn new(backend: B, mac: [u8; 6]) -> Self {
        VirtioNetCore {
            tp: Transport::new(),
            queues: [Ring::new(), Ring::new()],
            backend,
            mac,
            irq_pending: false,
        }
    }

    pub fn backend(&mut self) -> &mut B {
        &mut self.backend
    }
    pub fn irq_pending(&self) -> bool {
        self.irq_pending
    }
    pub fn ack_interrupt(&mut self) {
        self.tp.interrupt_status = 0;
        self.irq_pending = false;
    }

    /// Guest MMIO read.
    pub fn read(&self, offset: u64, data: &mut [u8]) {
        virtio_mmio::read(&self.tp, self, &self.queues, offset, data);
    }

    /// Guest MMIO write. On QUEUE_NOTIFY, drains the indicated queue (tx when queue_sel==1, else rx).
    pub fn write<M: GuestMem>(&mut self, offset: u64, data: &[u8], mem: &M) -> bool {
        match virtio_mmio::write(&mut self.tp, &mut self.queues, 2, offset, data) {
            WriteOutcome::Notify(q) => {
                // QUEUE_NOTIFY carries the notified queue index as its VALUE (q); dispatch on that,
                // not on queue_sel (which is whatever the driver last selected).
                match q {
                    1 => self.process_tx(mem),
                    _ => self.process_rx(mem),
                }
                true
            }
            WriteOutcome::InterruptAck(_) => {
                if self.tp.interrupt_status == 0 {
                    self.irq_pending = false;
                }
                false
            }
            _ => false,
        }
    }

    /// Service the transmit queue: read frames the guest sent, hand them to the backend.
    pub fn process_tx<M: GuestMem>(&mut self, mem: &M) {
        let mut ring = core::mem::replace(&mut self.queues[1], Ring::new());
        let mut tx_frames: Vec<Vec<u8>> = Vec::new();
        let _ = ring.drain(mem, |_head, chain| {
            let mut frame = Vec::new();
            for (i, d) in chain.iter().enumerate() {
                if i == 0 {
                    if d.len as usize > NET_HDR_LEN {
                        let mut buf = vec![0u8; d.len as usize];
                        if mem.read_bytes(d.addr, &mut buf).is_ok() {
                            frame.extend_from_slice(&buf[NET_HDR_LEN..]);
                        }
                    }
                    continue;
                }
                let mut buf = vec![0u8; d.len as usize];
                if mem.read_bytes(d.addr, &mut buf).is_ok() {
                    frame.extend_from_slice(&buf);
                }
            }
            if !frame.is_empty() {
                tx_frames.push(frame);
            }
            Some(0)
        });
        self.queues[1] = ring;
        for f in &tx_frames {
            self.backend.transmit(f);
        }
        // Deliver any RX the backend synthesised in response, then raise the IRQ.
        self.deliver_rx(mem);
        if !tx_frames.is_empty() {
            self.irq_pending = true;
        }
    }

    /// Service the receive queue: deliver frames the backend has ready into guest RX buffers.
    pub fn process_rx<M: GuestMem>(&mut self, mem: &M) {
        self.deliver_rx(mem);
    }

    /// Pull up to N frames from the backend and post them into the guest RX ring. Public so a run loop
    /// can poll an async backend (a TAP reader, an easyos endpoint) even when the guest is idle.
    pub fn pump_rx<M: GuestMem>(&mut self, mem: &M) -> bool {
        self.deliver_rx(mem)
    }

    fn deliver_rx<M: GuestMem>(&mut self, mem: &M) -> bool {
        // Peek one frame to learn whether there is anything to deliver without consuming a guest
        // buffer for nothing. We pull in a bounded batch (up to the number of posted RX buffers).
        let mut ring = core::mem::replace(&mut self.queues[0], Ring::new());
        let mut delivered = 0u32;
        // Count guest RX buffers by draining in a bounded loop; poll the backend just-in-time.
        let _ = ring.drain_limited(mem, QUEUE_MAX as usize, |_head, chain| {
            let mut frames = self.backend.poll_rx(1);
            let Some(frame) = frames.pop() else {
                return None; // nothing to deliver: leave this buffer in the ring
            };
            let mut hdr = [0u8; NET_HDR_LEN];
            hdr[10..12].copy_from_slice(&1u16.to_le_bytes()); // num_buffers = 1
            let mut written: u32 = 0;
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
        self.queues[0] = ring;
        if delivered > 0 {
            self.irq_pending = true;
        }
        delivered > 0
    }
}

impl<B: NetBackend> DevInfo for VirtioNetCore<B> {
    fn device_id(&self) -> u32 {
        1 // net
    }
    fn features_word(&self, sel: u32) -> u32 {
        match sel {
            // MAC | STATUS | MRG_RXBUF (bit 15). The minimal modern virtio-net feature set that Linux's
            // virtio_net accepts (it does not require indirect descriptors; requiring MRG_RXBUF lets the
            // driver fill multi-frame RX buffers). VERSION_1 is in word 1.
            0 => (1 << NET_F_MAC) | (1 << NET_F_STATUS) | (1 << 15) // MRG_RXBUF
                | (1 << 0) | (1 << 1)   // CSUM | GUEST_CSUM
                | (1 << 11) | (1 << 12) | (1 << 13), // HOST_TSO4|HOST_TSO6|HOST_ECN
            1 => 1, // VIRTIO_F_VERSION_1
            _ => 0,
        }
    }
    fn config_bytes(&self, out: &mut Vec<u8>) {
        let mut c = [0u8; CFG_LEN];
        c[CFG_MAC..CFG_MAC + 6].copy_from_slice(&self.mac);
        c[CFG_STATUS..CFG_STATUS + 2].copy_from_slice(&VIRTIO_NET_S_LINK_UP.to_le_bytes());
        c[CFG_MTU..CFG_MTU + 2].copy_from_slice(&1500u16.to_le_bytes());
        out.extend_from_slice(&c);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // A tiny guest-memory mock (identity: gpa == offset into a Vec).
    struct VecMem(Vec<u8>);
    impl GuestMem for VecMem {
        fn write_u64(&self, _gpa: u64, _v: u64) -> Result<(), crate::hv::HvError> {
            Ok(())
        }
        fn write_bytes(&self, gpa: u64, b: &[u8]) -> Result<(), crate::hv::HvError> {
            let base = gpa as usize;
            // Interior mutability via raw pointer (test-only, single-threaded).
            let p = self.0.as_ptr() as *mut u8;
            for (i, x) in b.iter().enumerate() {
                unsafe { *p.add(base + i) = *x; }
            }
            Ok(())
        }
        fn read_u64(&self, gpa: u64) -> Result<u64, crate::hv::HvError> {
            let b = &self.0[gpa as usize..gpa as usize + 8];
            Ok(u64::from_le_bytes(b.try_into().unwrap()))
        }
        fn read_bytes(&self, gpa: u64, out: &mut [u8]) -> Result<(), crate::hv::HvError> {
            let s = &self.0[gpa as usize..gpa as usize + out.len()];
            out.copy_from_slice(s);
            Ok(())
        }
        fn read_u8(&self, gpa: u64) -> Result<u8, crate::hv::HvError> {
            Ok(self.0[gpa as usize])
        }
        fn size(&self) -> u64 {
            self.0.len() as u64
        }
    }

    #[test]
    fn device_identity_and_features() {
        let d = VirtioNetCore::new(LoopbackBackend::new(DEFAULT_MAC), DEFAULT_MAC);
        assert_eq!(DevInfo::device_id(&d), 1);
        let f0 = DevInfo::features_word(&d, 0);
        assert_ne!(f0 & (1 << NET_F_MAC), 0);
        assert_ne!(f0 & (1 << NET_F_STATUS), 0);
        assert_eq!(DevInfo::features_word(&d, 1), 1);
    }

    #[test]
    fn config_mac_and_link_up() {
        let d = VirtioNetCore::new(LoopbackBackend::new(DEFAULT_MAC), DEFAULT_MAC);
        let mut out = Vec::new();
        DevInfo::config_bytes(&d, &mut out);
        assert_eq!(&out[0..6], &DEFAULT_MAC);
        assert_eq!(u16::from_le_bytes([out[6], out[7]]), VIRTIO_NET_S_LINK_UP);
    }

    #[test]
    fn checksum_known_value() {
        // RFC 1071 example-ish: checksum of [0x0001,0xf203] etc. Use the standard "RFC1071" vector.
        let data = [0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7];
        let c = checksum(&data);
        // Verified against Python: sum then !.
        assert_eq!(c, 0x220d);
    }

    #[test]
    fn loopback_answers_arp_for_gateway() {
        let mut be = LoopbackBackend::new(DEFAULT_MAC);
        // Ethernet(14)+ARP(28): request for 10.0.2.2 (gateway) from guest 10.0.2.15.
        let mut f = vec![0u8; 42];
        f[6..12].copy_from_slice(&DEFAULT_MAC); // src = guest
        f[12] = 0x08;
        f[13] = 0x06;
        f[14..16].copy_from_slice(&1u16.to_be_bytes());
        f[16..18].copy_from_slice(&0x0800u16.to_be_bytes());
        f[18] = 6;
        f[19] = 4;
        f[20..22].copy_from_slice(&1u16.to_be_bytes()); // request
        f[22..28].copy_from_slice(&DEFAULT_MAC);
        f[28..32].copy_from_slice(&NET_GUEST_IP);
        f[38..42].copy_from_slice(&NET_GATEWAY_IP); // target = gateway
        be.transmit(&f);
        let got = be.poll_rx(4);
        assert_eq!(got.len(), 1, "loopback must answer ARP for the gateway");
        assert_eq!(u16::from_be_bytes([got[0][20], got[0][21]]), 2); // reply opcode
    }

    #[test]
    fn loopback_ignores_arp_for_guest_own_ip() {
        let mut be = LoopbackBackend::new(DEFAULT_MAC);
        let mut f = vec![0u8; 42];
        f[12] = 0x08;
        f[13] = 0x06;
        f[14..16].copy_from_slice(&1u16.to_be_bytes());
        f[16..18].copy_from_slice(&0x0800u16.to_be_bytes());
        f[18] = 6;
        f[19] = 4;
        f[22..28].copy_from_slice(&DEFAULT_MAC);
        f[28..32].copy_from_slice(&NET_GUEST_IP);
        f[38..42].copy_from_slice(&NET_GUEST_IP); // DAD for own IP
        be.transmit(&f);
        assert_eq!(be.poll_rx(4).len(), 0, "must NOT answer a DAD probe for the guest's own IP");
    }

    #[test]
    fn end_to_end_tx_arp_loopback_to_rx_ring() {
        // FULL datapath through the shared core: program both virtqueues via MMIO writes, post a
        // 3-descriptor TX chain carrying an ARP request for the gateway, notify TX, and verify the
        // loopback's ARP reply is delivered into a guest RX buffer — exactly what a real driver does.
        let mem = VecMem(vec![0u8; 0x20000]);
        let mut d = VirtioNetCore::new(LoopbackBackend::new(DEFAULT_MAC), DEFAULT_MAC);
        // mmio register offsets (virtio-mmio modern)
        const STATUS: u64 = 0x070;
        const DRIVER_FEATURES: u64 = 0x020;
        const DRIVER_FEATURES_SEL: u64 = 0x024;
        const QUEUE_SEL: u64 = 0x030;
        const QUEUE_NUM: u64 = 0x038;
        const QUEUE_READY: u64 = 0x044;
        const QUEUE_NOTIFY: u64 = 0x050;
        const QD: u64 = 0x080;
        const QA: u64 = 0x090;
        const QU: u64 = 0x0a0;
        let w = |d: &mut VirtioNetCore<LoopbackBackend>, off: u64, v: u32| {
            d.write(off, &v.to_le_bytes(), &mem);
        };
        // Layout.
        let tx_desc=0x1000u64; let tx_avail=0x2000u64; let tx_used=0x2400u64;
        let rx_desc=0x3000u64; let rx_avail=0x4000u64; let rx_used=0x4400u64;
        let tx_hdr=0x6000u64; let tx_body=0x6100u64;
        let rx_buf=0x7000u64;
        // Driver init: ACK|DRIVER, negotiate features, FEATURES_OK, DRIVER_OK.
        w(&mut d, STATUS, 1); w(&mut d, STATUS, 3);
        w(&mut d, DRIVER_FEATURES_SEL, 0); w(&mut d, DRIVER_FEATURES, 0xffff_ffff);
        w(&mut d, DRIVER_FEATURES_SEL, 1); w(&mut d, DRIVER_FEATURES, 1);
        w(&mut d, STATUS, 0xb);
        // ---- TX queue (index 1): desc 0 = net hdr (12B), desc 1 = frame, desc 2 = status ----
        let arp = {
            let mut f = vec![0u8; 42];
            f[6..12].copy_from_slice(&DEFAULT_MAC);
            f[12]=0x08; f[13]=0x06;
            f[14..16].copy_from_slice(&1u16.to_be_bytes());
            f[16..18].copy_from_slice(&0x0800u16.to_be_bytes());
            f[18]=6; f[19]=4; f[20..22].copy_from_slice(&1u16.to_be_bytes());
            f[22..28].copy_from_slice(&DEFAULT_MAC);
            f[28..32].copy_from_slice(&NET_GUEST_IP);
            f[38..42].copy_from_slice(&NET_GATEWAY_IP);
            f
        };
        mem.write_bytes(tx_hdr, &[0u8;12]).unwrap();
        mem.write_bytes(tx_body, &arp).unwrap();
        mem.write_bytes(0x6200, &[0xffu8]).unwrap(); // status byte
        let mut dd = [0u8;16];
        dd[0..8].copy_from_slice(&tx_hdr.to_le_bytes()); dd[8..12].copy_from_slice(&12u32.to_le_bytes());
        dd[12..14].copy_from_slice(&1u16.to_le_bytes()); dd[14..16].copy_from_slice(&1u16.to_le_bytes());
        mem.write_bytes(tx_desc, &dd).unwrap();
        let mut dd=dd; dd[0..8].copy_from_slice(&tx_body.to_le_bytes()); dd[8..12].copy_from_slice(&42u32.to_le_bytes());
        dd[12..14].copy_from_slice(&1u16.to_le_bytes()); dd[14..16].copy_from_slice(&2u16.to_le_bytes());
        mem.write_bytes(tx_desc+16, &dd).unwrap();
        let mut dd=dd; dd[0..8].copy_from_slice(&0x6200u64.to_le_bytes()); dd[8..12].copy_from_slice(&1u32.to_le_bytes());
        dd[12..14].copy_from_slice(&2u16.to_le_bytes()); dd[14..16].copy_from_slice(&0u16.to_le_bytes());
        mem.write_bytes(tx_desc+32, &dd).unwrap();
        mem.write_bytes(tx_avail, &0u16.to_le_bytes()).unwrap();
        mem.write_bytes(tx_avail+2, &1u16.to_le_bytes()).unwrap();
        mem.write_bytes(tx_avail+4, &0u16.to_le_bytes()).unwrap();
        mem.write_bytes(tx_used, &0u16.to_le_bytes()).unwrap();
        mem.write_bytes(tx_used+2, &0u16.to_le_bytes()).unwrap();
        w(&mut d, QUEUE_SEL, 1); w(&mut d, QUEUE_NUM, 16);
        w(&mut d, QD, tx_desc as u32); w(&mut d, QA, tx_avail as u32); w(&mut d, QU, tx_used as u32);
        w(&mut d, QUEUE_READY, 1);
        // ---- RX queue (index 0): one writable buffer ----
        let mut dd=[0u8;16];
        dd[0..8].copy_from_slice(&rx_buf.to_le_bytes()); dd[8..12].copy_from_slice(&2048u32.to_le_bytes());
        dd[12..14].copy_from_slice(&2u16.to_le_bytes()); dd[14..16].copy_from_slice(&0u16.to_le_bytes());
        mem.write_bytes(rx_desc, &dd).unwrap();
        mem.write_bytes(rx_avail, &0u16.to_le_bytes()).unwrap();
        mem.write_bytes(rx_avail+2, &1u16.to_le_bytes()).unwrap();
        mem.write_bytes(rx_avail+4, &0u16.to_le_bytes()).unwrap();
        mem.write_bytes(rx_used, &0u16.to_le_bytes()).unwrap();
        mem.write_bytes(rx_used+2, &0u16.to_le_bytes()).unwrap();
        w(&mut d, QUEUE_SEL, 0); w(&mut d, QUEUE_NUM, 16);
        w(&mut d, QD, rx_desc as u32); w(&mut d, QA, rx_avail as u32); w(&mut d, QU, rx_used as u32);
        w(&mut d, QUEUE_READY, 1);
        w(&mut d, STATUS, 0xf); // DRIVER_OK
        // Notify TX: the core drains TX -> backend (loopback ARP reply) -> delivers to RX ring.
        w(&mut d, QUEUE_NOTIFY, 1);
        // Verify: TX used.idx advanced, and an ARP reply frame is in rx_buf after the 12-byte hdr.
        let tx_used_idx = { let mut _b=[0u8;2]; mem.read_bytes(tx_used + 2, &mut _b).unwrap(); u16::from_le_bytes(_b) };
        assert!(tx_used_idx >= 1, "TX request consumed (used.idx={tx_used_idx})");
        let rx_used_idx = { let mut _b=[0u8;2]; mem.read_bytes(rx_used + 2, &mut _b).unwrap(); u16::from_le_bytes(_b) };
        assert!(rx_used_idx >= 1, "RX buffer filled (used.idx={rx_used_idx})");
        let mut op = [0u8; 2];
        mem.read_bytes(rx_buf + 12 + 20, &mut op).unwrap(); // hdr(12) + eth/arp offset 20 = opcode
        assert_eq!(u16::from_be_bytes(op), 2, "delivered frame is an ARP reply");
    }
}
