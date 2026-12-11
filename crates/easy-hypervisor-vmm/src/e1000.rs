//! A minimal Intel 82540EM (e1000) NIC model for guests whose virtio-net driver does not attach
//! (notably Oracle Solaris 11.4's `vtionet`, which rejects virtio-net-pci entirely and needs a real
//! `e1000g`). The device is selected with `EASYEMU_NIC=e1000`; the default remains virtio-net, so the
//! OSes that already reach the guest are unaffected.
//!
//! Scope: enough of the 82540EM to let an in-guest e1000 driver bring the link up, DHCP via the
//! in-process slirp responder (same 10.0.2.0/24 layout as virtio-net), and — critically — reach the
//! reverse agent at guest `10.0.2.2:47590` through the shared [`crate::net_forward::TcpForwarder`].
//! Implemented: BAR0 MMIO register file (CTRL/STATUS/IMC/IMS/ICR/RCTL/TCTL/RDBAL/RDLEN/RDH/RDT/
//! TDBAL/TDLEN/TDH/TDT plus EEPROM read), legacy RX/TX descriptor rings, and a level INTx.
//! Not implemented: MSI/MSI-X, checksum/TSO offload, multicast filters, statistics.

use std::collections::VecDeque;

use vm_memory::{Bytes, GuestAddress};

use crate::net_forward::TcpForwarder;
use crate::pci::{Bar, PciDevice};
use crate::GuestMem;

// slirp network (identical to virtio_net so the same agent bridge applies).
const NET_GUEST_IP: [u8; 4] = [10, 0, 2, 15];
const NET_GATEWAY_IP: [u8; 4] = [10, 0, 2, 2];
const NET_DNS_IP: [u8; 4] = [10, 0, 2, 3];
const NET_NETMASK: [u8; 4] = [255, 255, 255, 0];
const NET_BROADCAST_IP: [u8; 4] = [10, 0, 2, 255];
/// Gateway MAC — MUST differ from the NIC MAC so the guest accepts ARP replies.
const GATEWAY_MAC: [u8; 6] = [0x52, 0x55, 0x0a, 0x00, 0x02, 0x02];
/// The NIC (guest) MAC.
const NIC_MAC: [u8; 6] = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];

// --- e1000 register offsets (subset) ---
const REG_CTRL: u64 = 0x0000;
const REG_STATUS: u64 = 0x0008;
const REG_EECD: u64 = 0x0010; // EEPROM read
const REG_EERD: u64 = 0x0014; // EEPROM read (82540)
const REG_MDIC: u64 = 0x0020; // MDI/PHY control (bit 28 = READY)
const REG_ICR: u64 = 0x00C0;
const REG_ITR: u64 = 0x00C4;
const REG_IMS: u64 = 0x00D0;
const REG_IMC: u64 = 0x00D8;
const REG_RCTL: u64 = 0x0100;
const REG_TCTL: u64 = 0x0400;
const REG_TIPG: u64 = 0x0410;
const REG_RDBAL: u64 = 0x2800;
const REG_RDBAH: u64 = 0x2804;
const REG_RDLEN: u64 = 0x2808;
const REG_RDH: u64 = 0x2810;
const REG_RDT: u64 = 0x2818;
const REG_TDBAL: u64 = 0x3800;
const REG_TDBAH: u64 = 0x3804;
const REG_TDLEN: u64 = 0x3808;
const REG_TDH: u64 = 0x3810;
const REG_TDT: u64 = 0x3818;
const REG_MTA: u64 = 0x5200; // multicast table array (0x80 bytes)
const REG_RAL: u64 = 0x5400; // receive address low
const REG_RAH: u64 = 0x5404; // receive address high

const CTRL_LRST: u32 = 1 << 3;
const CTRL_ASDE: u32 = 1 << 5;
const CTRL_SLU: u32 = 1 << 6;
const STATUS_LU: u32 = 1 << 1; // link up
const RCTL_EN: u32 = 1 << 1;
const TCTL_EN: u32 = 1 << 1;
const ICR_TXDW: u32 = 1 << 0; // TX descriptor written back
const ICR_TXQE: u32 = 1 << 1;
const ICR_LSC: u32 = 1 << 2; // link status change
const ICR_RXDMT0: u32 = 1 << 4;
const ICR_RXT0: u32 = 1 << 7; // RX timer / packet received
const EERD_START: u32 = 1 << 0;
const EERD_DONE: u32 = 1 << 4;

const TXD_CMD_EOP: u8 = 1;
const TXD_CMD_IFCS: u8 = 2;
const TXD_CMD_RS: u8 = 8;
const TXD_STATUS_DD: u8 = 1;
const RXD_STATUS_DD: u8 = 1;
const RXD_STATUS_EOP: u8 = 2;

/// Legacy TX descriptor (16 bytes): u64 addr, u16 length, u8 cso, u8 cmd, u8 status, u8 css,
/// u16 special.
const TX_DESC_LEN: u64 = 16;
/// Legacy RX descriptor (16 bytes): u64 addr, u16 length, u16 csum, u8 status, u8 errors, u16 special.
const RX_DESC_LEN: u64 = 16;
const RX_BUF_SIZE: usize = 2048;

pub struct E1000 {
    /// Register file (32 KiB covers every modeled register offset; indexed by off>>2, bounds-checked).
    regs: Vec<u32>,
    mac: [u8; 6],
    forwarder: Option<TcpForwarder>,
    rx_pending: VecDeque<Vec<u8>>,
    /// Pending interrupt cause bits (ICR) and level INTx assert state.
    icr: u32,
    ims: u32,
    intx_asserted: bool,
    /// MSI capability state (qemu's e1000 exposes one; guests that prefer MSI program msg addr/data).
    msi_enable: bool,
    msi_addr: u32,
    msi_data: u16,
    /// Pending MSI (address, data) to inject via KVM_SIGNAL_MSI; drained by the run loop.
    pending_msi: Option<(u64, u32)>,
    gsi: u32,
    // RX ring state
    rx_base: u64,
    rx_len: u32,
    rx_head: u32,
    rx_tail: u32,
    // TX ring state
    tx_base: u64,
    tx_len: u32,
    tx_head: u32,
    tx_tail: u32,
}

impl E1000 {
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
        while (sum >> 16) != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }

    pub fn new(gsi: u32) -> Self {
        let mut mac = NIC_MAC;
        // Honor EASYEMU_NIC_MAC=<hex> if provided (e.g. 525400123456).
        if let Some(h) = std::env::var_os("EASYEMU_NIC_MAC") {
            if let Some(v) = parse_mac(&h.to_string_lossy()) {
                mac = v;
            }
        }
        E1000 {
            regs: vec![0u32; 0x2000], // 32 KiB register file (covers up to 0x7FFF), zeroed
            mac,
            forwarder: None,
            rx_pending: VecDeque::new(),
            icr: ICR_LSC, // start with link-status-change pending so the driver notices the link
            ims: 0,
            intx_asserted: false,
            msi_enable: false,
            msi_addr: 0,
            msi_data: 0,
            pending_msi: None,
            gsi,
            rx_base: 0,
            rx_len: 0,
            rx_head: 0,
            rx_tail: 0,
            tx_base: 0,
            tx_len: 0,
            tx_head: 0,
            tx_tail: 0,
        }
    }

    pub fn enable_forwarder(&mut self, host_port: u16) {
        self.forwarder = Some(TcpForwarder::new(host_port, GATEWAY_MAC));
    }

    fn reg(&self, off: u64) -> u32 {
        let i = (off as usize) >> 2;
        self.regs.get(i).copied().unwrap_or(0)
    }

    /// Synthetic 82540-style EEPROM: word0 = MAC[0..2] (with the 0x?? signature high byte convention),
    /// word1 = MAC[2..4], word2 = MAC[4..6], word3 = compat/config, others 0xFFFF (empty). The 82540
    /// auto-reads words 0..2 into RAL/RAH at reset; e1000g also does explicit EERD reads to validate.
    fn eeprom_word(&self, addr: u16) -> u16 {
        // 82540 EEPROM byte layout: w0=signature|mac0, w1=mac1|mac2<<8, w2=mac3|mac4<<8,
        // w3=mac5|signature<<8. The e1000g driver also validates the EEPROM checksum: the 16-bit sum
        // of words 0x00..0x3E plus the checksum word at 0x3F must equal 0xBABA. Returning 0xFFFF for
        // all other words made that check fail and the driver aborted after a few retries.
        let m = self.mac;
        if addr == 0x3F {
            // Compute the checksum word so the total sum is 0xBABA.
            let mut sum: u32 = 0;
            for a in 0..0x3Fu16 {
                sum += self.eeprom_word_base(a) as u32;
            }
            return (0xBABAu32.wrapping_sub(sum) & 0xFFFF) as u16;
        }
        self.eeprom_word_base(addr)
    }

    fn eeprom_word_base(&self, addr: u16) -> u16 {
        let m = self.mac;
        match addr {
            0 => (0x00u16) | ((m[0] as u16) << 8),
            1 => (m[1] as u16) | ((m[2] as u16) << 8),
            2 => (m[3] as u16) | ((m[4] as u16) << 8),
            3 => (m[5] as u16) | (0x00u16 << 8),
            0x0A => 0x0001, // some plausible config words (non-0xFFFF so "programmed")
            _ => 0x0000,
        }
    }
    fn set_reg(&mut self, off: u64, v: u32) {
        let i = (off as usize) >> 2;
        if i < self.regs.len() {
            self.regs[i] = v;
        }
    }

    fn raise(&mut self, cause: u32) {
        self.icr |= cause;
        // If MSI is enabled by the guest, deliver the interrupt as an MSI message (qemu's e1000 does
        // this once the driver programs the MSI capability); otherwise the level INTx path in
        // irq_actions() drives it.
        if self.msi_enable && self.msi_addr != 0 {
            self.pending_msi = Some((self.msi_addr as u64, self.msi_data as u32));
        }
    }

    /// Answer ARP requests for the gateway/DNS, and DHCP DISCOVER/REQUEST (slirp semantics).
    fn respond(&mut self, frame: &[u8]) -> Option<Vec<u8>> {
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
        if u16::from_be_bytes([arp[0], arp[1]]) != 0x0001
            || u16::from_be_bytes([arp[2], arp[3]]) != 0x0800
            || arp[6] != 0
            || arp[7] != 1
        {
            return None;
        }
        let sha = &arp[8..14];
        let spa = [arp[14], arp[15], arp[16], arp[17]];
        let tpa = [arp[24], arp[25], arp[26], arp[27]];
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

    fn ipv4_reply(&mut self, frame: &[u8]) -> Option<Vec<u8>> {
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
            let l = dhcp.get(i + 1).copied().unwrap_or(0) as usize;
            if opt == 53 && l >= 1 {
                msg_type = dhcp.get(i + 2).copied().unwrap_or(0);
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
        let mut ip = vec![0u8; 20];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&((20 + udp_len) as u16).to_be_bytes());
        ip[8] = 64;
        ip[9] = 17;
        ip[12..16].copy_from_slice(&NET_GATEWAY_IP);
        let ip_dst = [255u8, 255, 255, 255];
        ip[16..20].copy_from_slice(&ip_dst);
        let ipck = Self::checksum(&ip);
        ip[10..12].copy_from_slice(&ipck.to_be_bytes());
        {
            let mut pseudo = Vec::with_capacity(12 + udp_len);
            pseudo.extend_from_slice(&NET_GATEWAY_IP);
            pseudo.extend_from_slice(&ip_dst);
            pseudo.push(0);
            pseudo.push(17);
            pseudo.extend_from_slice(&(udp_len as u16).to_be_bytes());
            pseudo.extend_from_slice(&udp);
            pseudo.extend_from_slice(&dhcp);
            let mut ck = Self::checksum(&pseudo);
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

    /// Handle one guest→wire Ethernet frame (called from TX descriptor processing).
    fn on_guest_frame(&mut self, frame: &[u8]) {
        if let Some(f) = self.forwarder.as_mut() {
            let r = f.on_guest_frame(frame);
            if r.handled {
                for f in r.frames {
                    self.rx_pending.push_back(f);
                }
                return;
            }
        }
        if let Some(reply) = self.respond(frame) {
            self.rx_pending.push_back(reply);
        }
    }

    /// Process the TX ring: DMA-read descriptors, hand each completed frame to the wire, write back DD.
    fn process_tx(&mut self, mem: &GuestMem) {
        if self.tx_len == 0 || self.tx_base == 0 {
            return;
        }
        let n_desc = (self.tx_len / TX_DESC_LEN as u32).max(1);
        let mut progressed = false;
        while self.tx_head != self.tx_tail {
            let idx = (self.tx_head % n_desc) as u64;
            let daddr = self.tx_base + idx * TX_DESC_LEN;
            let mut d = [0u8; 16];
            if mem.read_slice(&mut d, GuestAddress(daddr)).is_err() {
                break;
            }
            let buf_addr = u64::from_le_bytes(d[0..8].try_into().unwrap());
            let length = u16::from_le_bytes([d[8], d[9]]) as usize;
            let cmd = d[11];
            if cmd & TXD_CMD_EOP != 0 && length > 0 && length <= 9216 {
                let mut frame = vec![0u8; length];
                if mem.read_slice(&mut frame, GuestAddress(buf_addr)).is_ok() {
                    self.on_guest_frame(&frame);
                }
            }
            // Write back status DD (descriptor-written-back).
            if cmd & TXD_CMD_RS != 0 {
                let mut st = [d[12]];
                st[0] |= TXD_STATUS_DD;
                let _ = mem.write_slice(&st, GuestAddress(daddr + 12));
                self.raise(ICR_TXDW);
            }
            self.tx_head = self.tx_head.wrapping_add(1);
            progressed = true;
        }
        if progressed {
            self.set_reg(REG_TDH, self.tx_head);
        }
    }

    /// Move queued RX frames into the RX ring (one frame per descriptor), writing back DD+EOP.
    fn process_rx(&mut self, mem: &GuestMem) {
        if self.rx_len == 0 || self.rx_base == 0 {
            return;
        }
        let n_desc = (self.rx_len / RX_DESC_LEN as u32).max(1);
        let mut delivered = false;
        while !self.rx_pending.is_empty() {
            // RDH chases RDT: one free descriptor is between head and tail.
            if self.rx_head.wrapping_add(1) % n_desc == self.rx_tail % n_desc {
                break;
            }
            let idx = (self.rx_head % n_desc) as u64;
            let daddr = self.rx_base + idx * RX_DESC_LEN;
            let mut d = [0u8; 16];
            if mem.read_slice(&mut d, GuestAddress(daddr)).is_err() {
                break;
            }
            let buf_addr = u64::from_le_bytes(d[0..8].try_into().unwrap());
            let Some(frame) = self.rx_pending.front() else { break };
            if frame.len() > RX_BUF_SIZE {
                self.rx_pending.pop_front();
                continue;
            }
            let n = frame.len();
            if mem.write_slice(frame, GuestAddress(buf_addr)).is_err() {
                break;
            }
            self.rx_pending.pop_front();
            // Descriptor: length(u16), csum(u16), status(u8), errors(u8), special(u16).
            let mut desc = [0u8; 16];
            desc[8..10].copy_from_slice(&(n as u16).to_le_bytes());
            desc[12] = RXD_STATUS_DD | RXD_STATUS_EOP;
            let _ = mem.write_slice(&desc, GuestAddress(daddr));
            self.rx_head = self.rx_head.wrapping_add(1);
            delivered = true;
        }
        if delivered {
            self.set_reg(REG_RDH, self.rx_head);
            self.raise(ICR_RXT0);
        }
    }

    fn read_mmio(&mut self, offset: u64, data: &mut [u8]) {
        let v: u32 = match offset {
            REG_CTRL => self.reg(REG_CTRL) | CTRL_SLU | CTRL_ASDE,
            REG_STATUS => self.reg(REG_STATUS) | STATUS_LU,
            REG_EECD => {
                // EEPROM/Flash Control. EE_PRES (bit 8) = EEPROM present; AUTO_READ (bit 12) = the
                // controller auto-loaded the MAC into RAL/RAH at reset, so the driver uses RAL/RAH
                // instead of bit-banging SK/CS/DI/DO (which we don't model). Without AUTO_READ the
                // driver probes the EEPROM type via bit-bang and gives up.
                0x0000_1000 | 0x0000_0100 | 0x0000_0010 // AUTO_READ | EE_PRES | EE_DONE
            }
            REG_ICR => {
                let v = self.icr;
                self.icr = 0;
                // Deassert is emitted by irq_actions() (want=false while intx_asserted=true).
                v
            }
            REG_EERD => {
                // 82540 EERD: guest writes START(bit0) | (addr<<8); we return DONE(bit4) | (word<<16).
                let req = self.reg(REG_EERD);
                let addr = ((req >> 8) & 0xFF) as u16;
                let word = self.eeprom_word(addr);
                EERD_DONE | ((word as u32) << 16)
            }
            REG_MDIC => {
                // MDI/PHY control: bit 28 = READY. The e1000g driver spins here until READY is set
                // (it was looping 15k+ times because we never set it). Always report READY; for a read
                // command (opcode 2) return a plausible MII status word with LINK_UP so link check passes.
                let req = self.reg(REG_MDIC);
                let data = if ((req >> 26) & 0x3) == 0x2 {
                    0x796Du32 // MII BMSR: link up + autoneg complete capable
                } else {
                    req & 0xFFFF
                };
                0x1000_0000 | data // MDIC_READY (bit 28)
            }
            REG_RAL => {
                let m = self.mac;
                u32::from_le_bytes([m[0], m[1], m[2], m[3]])
            }
            REG_RAH => {
                let m = self.mac;
                (u32::from_le_bytes([m[4], m[5], 0, 0])) | 0x8000_0000
            }
            _ => self.reg(offset),
        };
        let bytes = v.to_le_bytes();
        for (k, b) in data.iter_mut().enumerate() {
            *b = bytes.get(k).copied().unwrap_or(0);
        }
    }

    fn write_mmio(&mut self, offset: u64, data: &[u8], mem: &GuestMem) {
        let mut v = [0u8; 4];
        for (i, b) in data.iter().take(4).enumerate() {
            v[i] = *b;
        }
        let val = u32::from_le_bytes(v);
        match offset {
            REG_ICR => { /* write-1-to-clear: clear the written cause bits */ self.icr &= !val; }
            REG_IMS => self.ims |= val,
            REG_IMC => self.ims &= !val,
            REG_RDBAL => self.rx_base = (self.rx_base & 0xFFFF_FFFF_0000_0000) | val as u64,
            REG_RDBAH => self.rx_base = (self.rx_base & 0xFFFF_FFFF) | ((val as u64) << 32),
            REG_RDLEN => self.rx_len = val & 0x000F_FFF8,
            REG_RDT => {
                self.rx_tail = val;
                self.process_rx(mem);
            }
            REG_TDBAL => self.tx_base = (self.tx_base & 0xFFFF_FFFF_0000_0000) | val as u64,
            REG_TDBAH => self.tx_base = (self.tx_base & 0xFFFF_FFFF) | ((val as u64) << 32),
            REG_TDLEN => self.tx_len = val & 0x000F_FFF8,
            REG_TDT => {
                self.tx_tail = val;
                self.process_tx(mem);
                self.process_rx(mem);
            }
            REG_RCTL | REG_TCTL | REG_CTRL => {
                self.set_reg(offset, val);
                if offset == REG_CTRL && (val & CTRL_LRST) != 0 {
                    // Link reset: report link up immediately.
                    self.icr |= ICR_LSC;
                }
            }
            _ => self.set_reg(offset, val),
        }
    }
}

fn parse_mac(s: &str) -> Option<[u8; 6]> {
    let hex: String = s.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    if hex.len() != 12 {
        return None;
    }
    let mut m = [0u8; 6];
    for i in 0..6 {
        m[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(m)
}

impl PciDevice for E1000 {
    fn vendor_id(&self) -> u16 {
        0x8086
    }
    fn device_id(&self) -> u16 {
        0x100E // 82540EM
    }
    fn revision(&self) -> u8 {
        // The real 82540EM reports revision 0x03; qemu's `-device e1000` does too, and Solaris's
        // e1000g keys off it. (My earlier 0x02 made the probe decline to attach.)
        0x03
    }
    fn subsystem_id(&self) -> u16 {
        // Match the PCI subsystem the e1000g driver expects: qemu's e1000 uses subsystem vendor
        // 0x1af4 / subsystem device 0x1100. The bridge synthesizes subsystem vendor = vendor, so set
        // the subsystem device id explicitly to the value the driver matches.
        0x1100
    }
    fn class(&self) -> (u8, u8, u8) {
        (0x02, 0x00, 0x00) // network, ethernet
    }
    fn bars(&self) -> Vec<Bar> {
        // Match qemu's e1000 exactly: BAR0 = 32-bit memory register window (128 KiB), BAR1 = a small
        // I/O-port window. Solaris e1000g expects BOTH BARs present (it probes the I/O BAR too); a
        // device with only BAR0 is declined.
        vec![Bar::mem(0x20000), Bar::io(0x40)]
    }
    fn interrupt_pin(&self) -> u8 {
        1 // INTA
    }
    fn gsi(&self) -> Option<u32> {
        Some(self.gsi)
    }
    fn irq_actions(&mut self) -> (bool, bool) {
        // With MSI enabled the driver uses the MSI message (take_pending_msi); keep INTx quiet, but
        // emit one deassert edge if we had it asserted before the guest enabled MSI.
        if self.msi_enable {
            if self.intx_asserted {
                self.intx_asserted = false;
                return (false, true);
            }
            return (false, false);
        }
        // Level INTx with an assert/deassert edge: assert once when ICR has unmasked causes; deassert
        // once the guest acks (reads ICR -> intx_asserted cleared). Without the edge the level line
        // stays high every loop and livelocks the guest's interrupt handler.
        let want = self.icr & self.ims != 0;
        if want && !self.intx_asserted {
            self.intx_asserted = true;
            return (true, false);
        }
        if !want && self.intx_asserted {
            self.intx_asserted = false;
            return (false, true);
        }
        (false, false)
    }
    fn take_pending_msi(&mut self) -> Option<(u64, u32)> {
        self.pending_msi.take()
    }
    fn mmio_read(&mut self, _bar: u8, offset: u64, data: &mut [u8]) {
        self.read_mmio(offset, data);
    }
    fn mmio_write(&mut self, _bar: u8, offset: u64, data: &[u8], mem: &GuestMem) {
        self.write_mmio(offset, data, mem);
    }
    fn config_caps(&self) -> Option<Vec<u8>> {
        // Capability chain like qemu's e1000: a Power Management cap (0x01) then a Message Signaled
        // Interrupt cap (0x05). Solaris's e1000g inspects the capability list; without it the probe
        // declines to attach. Both are static (no live state the guest pokes is required to bind).
        let mut caps = Vec::new();
        // PM capability (PCI_CAP_ID_PM=0x01), 8 bytes: id, next, PMC(u16), PMCSR(u16), bridge(u8), pad.
        let pm_at = 0x40u8;
        let mut pm = vec![0u8; 8];
        pm[0] = 0x01; // CAP_ID_PM
        pm[1] = pm_at + 8; // next -> MSI cap
        pm[2..4].copy_from_slice(&0x0003u16.to_le_bytes()); // PMC: version 3
        pm[4..6].copy_from_slice(&0x0000u16.to_le_bytes()); // PMCSR
        caps.extend_from_slice(&pm);
        // MSI capability (PCI_CAP_ID_MSI=0x05), 10 bytes: id, next, msgctl(u16), msgaddr(u32),
        // msgdata(u16). 64-bit capable bit clear; enable bit clear initially.
        let mut msi = vec![0u8; 10];
        msi[0] = 0x05;
        msi[1] = 0x00; // end of chain
        msi[2..4].copy_from_slice(&0x0080u16.to_le_bytes()); // Message Control (64-bit off, disabled)
        caps.extend_from_slice(&msi);
        Some(caps)
    }
    fn config_read(&self, off: u8) -> Option<u8> {
        // Serve the PM and MSI capability bytes (Message Control enable bit is what the guest sets).
        let pm_at = 0x40u8;
        if off >= pm_at && off < pm_at + 8 {
            let mut pm = [0u8; 8];
            pm[0] = 0x01;
            pm[1] = pm_at + 8;
            pm[2..4].copy_from_slice(&0x0003u16.to_le_bytes());
            return Some(pm[(off - pm_at) as usize]);
        }
        if off >= pm_at + 8 && off < pm_at + 18 {
            let mut msi = [0u8; 10];
            msi[0] = 0x05;
            msi[1] = 0x00;
            let mut mc: u16 = 0x0080; // 64-bit off
            if self.msi_enable {
                mc |= 1 << 0; // MSI enable
            }
            msi[2..4].copy_from_slice(&mc.to_le_bytes());
            msi[4..8].copy_from_slice(&self.msi_addr.to_le_bytes());
            msi[8..10].copy_from_slice(&self.msi_data.to_le_bytes());
            return Some(msi[(off - (pm_at + 8)) as usize]);
        }
        None
    }
    fn config_write(&mut self, off: u8, val: u8) {
        let msi_at = 0x40u8 + 8;
        // MSI Message Control low byte at msi_at+2 (enable bit 0), high byte +3 (64-bit capable RO).
        if off == msi_at + 2 {
            self.msi_enable = val & 0x01 != 0;
        } else if (msi_at + 4..msi_at + 8).contains(&off) {
            let shift = ((off - (msi_at + 4)) as u32) * 8;
            self.msi_addr = (self.msi_addr & !(0xFF << shift)) | ((val as u32) << shift);
        } else if (msi_at + 8..msi_at + 10).contains(&off) {
            let shift = ((off - (msi_at + 8)) as u32) * 8;
            self.msi_data = (self.msi_data & !(0xFF << shift)) | (val as u16) << shift;
        }
    }
    fn poll_net(&mut self, mem: &crate::GuestMem) -> bool {
        // Drain host→guest TCP-forwarder replies into the RX ring even when the guest is idle.
        if let Some(f) = self.forwarder.as_mut() {
            for fr in f.pump() {
                self.rx_pending.push_back(fr);
            }
        }
        let had = !self.rx_pending.is_empty();
        self.process_rx(mem);
        had
    }
}
