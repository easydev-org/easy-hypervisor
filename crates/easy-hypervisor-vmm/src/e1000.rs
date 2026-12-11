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
const TXD_CMD_RPS: u8 = 0x10; // Report Packet Sent (also requests status writeback, like RS)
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
    /// 64-word EEPROM (qemu's e1000_eeprom_template with the MAC + device id + checksum patched in).
    eeprom: [u16; 64],
    /// Live PHY register file (32 regs), seeded from phy_init(); a driver that writes a PHY reg
    /// (e.g. M88E1000_PHY_SPEC_CTRL / BMCR) and reads it back must see the written value, else its
    /// link-config verification fails and carrier never comes up.
    phy: [u16; 32],
    /// Microwire EEPROM bit-bang state (CS/SK/DI sequence; see qemu's set_eecd/get_eecd).
    eecd_old: u32,
    eecd_val_in: u32,
    eecd_bitnum_in: u16,
    eecd_bitnum_out: u16,
    eecd_reading: bool,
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
    rx_dbg: u32,
    rx_dbg2: u32,
    diag: u32,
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
            regs: {
                // Seed the register file with qemu's e1000 reset values (mac_reg_init[]): PBA 0x1000,
                // LEDCTL 0x602, CTRL SWDPIN2|SWDPIN0|SPD_1000|SLU (0x140240), STATUS
                // GIO_MASTER_ENABLE|ASDV|MTXCKOK|SPEED_1000|FD|LU (0x80080083), MANC 0x... . e1000g's
                // id_led_init reads PBA/LEDCTL; leaving them 0 can make setup_link abort.
                let mut r = vec![0u32; 0x2000];
                let mut set = |off: u64, v: u32| {
                    let i = (off as usize) >> 2;
                    if i < r.len() {
                        r[i] = v;
                    }
                };
                set(0x1000, 0x00100030); // PBA
                set(0x0E00, 0x00000602); // LEDCTL
                set(0x0000, 0x0014_0240); // CTRL: SWDPIN2|SWDPIN0|SPD_1000|SLU
                set(0x0008, 0x8008_0083); // STATUS: GIO_MASTER_ENABLE|ASDV|MTXCKOK|SPEED_1000|FD|LU
                set(0x5800, 0x0050_0188); // MANC: EN_MNG2HOST|RCV_TCO_EN|ARP_EN|0298_EN|RMCP_EN
                r
            }, // 32 KiB register file (covers up to 0x7FFF), seeded with qemu reset values
            mac,
            eeprom: Self::build_eeprom(mac),
            phy: Self::phy_init(),
            eecd_old: 0,
            eecd_val_in: 0,
            eecd_bitnum_in: 0,
            eecd_bitnum_out: 0,
            eecd_reading: false,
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
            rx_dbg: 0,
            rx_dbg2: 0,
            diag: 0,
        }
    }

    /// qemu's e1000_eeprom_template with the MAC (words 0..2), device id (words 11,13) and the
    /// checksum word (0x3F, so sum == 0xBABA) patched in — exactly e1000x_core_prepare_eeprom().
    /// Linux bit-bangs this via EECD and validates the checksum, so the exact template matters.
    fn build_eeprom(mac: [u8; 6]) -> [u16; 64] {
        let mut e: [u16; 64] = [
            0x0000, 0x0000, 0x0000, 0x0000, 0xffff, 0x0000, 0x0000, 0x0000, 0x3000, 0x1000, 0x6403,
            0x0000, 0x8086, 0x0000, 0x8086, 0x3040, 0x0008, 0x2000, 0x7e14, 0x0048, 0x1000, 0x00d8,
            0x0000, 0x2700, 0x6cc9, 0x3150, 0x0722, 0x040b, 0x0984, 0x0000, 0xc000, 0x0706, 0x1008,
            0x0000, 0x0f04, 0x7fff, 0x4d01, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
            0xffff, 0xffff, 0xffff, 0xffff, 0x0100, 0x4000, 0x121c, 0xffff, 0xffff, 0xffff, 0xffff,
            0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0x0000,
        ];
        for i in 0..3 {
            e[i] = ((mac[2 * i + 1] as u16) << 8) | mac[2 * i] as u16;
        }
        e[11] = 0x100E; // dev id
        e[13] = 0x100E;
        let mut checksum: u16 = 0;
        for i in 0..0x3F {
            checksum = checksum.wrapping_add(e[i]);
        }
        e[0x3F] = (0xBABAu16).wrapping_sub(checksum);
        e
    }

    pub fn enable_forwarder(&mut self, host_port: u16) {
        self.forwarder = Some(TcpForwarder::new(host_port, GATEWAY_MAC));
    }

    fn reg(&self, off: u64) -> u32 {
        let i = (off as usize) >> 2;
        self.regs.get(i).copied().unwrap_or(0)
    }

    /// 82540EM PHY register init (qemu's phy_reg_init[], with PHY ID2 = 0xC20 for the 82540).
    fn phy_init() -> [u16; 32] {
        let mut p = [0u16; 32];
        for r in 0..32u8 { p[r as usize] = Self::phy_default(r); }
        p
    }

    fn phy_default(reg: u8) -> u16 {
        match reg {
            0 => 0x1140,                    // BMCR: speed1000|FD|AUTOEN
            1 => 0x796d,                    // BMSR: link up, autoneg-capable, 10/100 FD+HD
            2 => 0x0141,                    // PHYID1
            3 => 0x0c20,                    // PHYID2 (8254xx default) -> full id 0x01410c20
            4 => 0x0de1,                    // ANAR
            5 => 0x45e1,                    // ANLPAR (10/10FD/TX/TXFD + ACK)
            6 => 0x0005,                    // ANER
            9 => 0x0e00,                    // CTRL1000: FULL|PORT|MASTER
            10 => 0x3c00,                   // STAT1000
            16 => 0x0360,                   // M88E1000_PHY_SPEC_CTRL (0x10)
            17 => 0xac00,                   // M88E1000_PHY_SPEC_STATUS (0x11)
            20 => 0x0d60,                   // M88E1000_EXT_PHY_SPEC_CTRL (0x14)
            _ => 0x0000,
        }
    }

    /// Which PHY registers can be read (qemu's phy_regcap[] & PHY_R). Must include 0x10 (16), else
    /// the driver's copper_link_mgp_setup read of M88E1000_PHY_SPEC_CTRL fails -> "Hardware Error".
    fn phy_readable(reg: u8) -> bool {
        matches!(reg, 0 | 1 | 2 | 3 | 4 | 5 | 6 | 9 | 10 | 16 | 17 | 20)
    }

    /// EECD read: qemu's get_eecd(). Reports EEPROM present + grant, plus the current data-out bit
    /// while a microwire read is in progress. Linux bit-bangs CS/SK/DI and samples DO.
    fn get_eecd(&self) -> u32 {
        let mut ret = 0x0100u32 | 0x0080u32 | self.eecd_old; // EECD_PRES | EECD_GNT | old
        let bit = if !self.eecd_reading {
            true
        } else {
            let idx = ((self.eecd_bitnum_out >> 4) & 0x3f) as usize;
            let shift = (self.eecd_bitnum_out & 0xf) ^ 0xf;
            ((self.eeprom.get(idx).copied().unwrap_or(0) >> shift) & 1) != 0
        };
        if bit {
            ret |= 0x0008; // EECD_DO
        }
        ret
    }

    /// EECD write: qemu's set_eecd() microwire state machine. Tracks CS/SK/DI edges to (a) clock out
    /// the read opcode+address and (b) drive bitnum_out for get_eecd's DO sampling.
    fn set_eecd(&mut self, val: u32) {
        const SK: u32 = 0x1;
        const CS: u32 = 0x2;
        const DI: u32 = 0x4;
        const FWE_MASK: u32 = 0x30;
        const REQ: u32 = 0x40;
        let old = self.eecd_old;
        self.eecd_old = val & (SK | CS | DI | FWE_MASK | REQ);
        if CS & val == 0 {
            return; // chip select inactive
        }
        if CS & (val ^ old) != 0 {
            // CS rising edge: reset the shift state.
            self.eecd_val_in = 0;
            self.eecd_bitnum_in = 0;
            self.eecd_bitnum_out = 0;
            self.eecd_reading = false;
        }
        if SK & (val ^ old) == 0 {
            return; // no clock edge
        }
        if SK & val == 0 {
            // falling edge
            self.eecd_bitnum_out = self.eecd_bitnum_out.wrapping_add(1);
            return;
        }
        // rising edge: shift in a DI bit
        self.eecd_val_in = (self.eecd_val_in << 1) | ((val & DI != 0) as u32);
        self.eecd_bitnum_in = self.eecd_bitnum_in.wrapping_add(1);
        if self.eecd_bitnum_in == 9 && !self.eecd_reading {
            self.eecd_bitnum_out = (((self.eecd_val_in & 0x3f) << 4).wrapping_sub(1)) as u16;
            self.eecd_reading = ((self.eecd_val_in >> 6) & 7) == 0x6; // EEPROM_READ_OPCODE_MICROWIRE
        }
    }

    /// EERD read: qemu's flash_eerd_read(). DONE|data<<16 when START is set; the word comes from the
    /// EEPROM array.
    fn read_eerd(&self) -> u32 {
        let r = self.regs.get((REG_EERD as usize) >> 2).copied().unwrap_or(0);
        if r & 1 == 0 {
            return r;
        }
        let r = r & !1;
        let index = (r >> 8) as usize;
        if index > 0x3F {
            return 0x10 | r;
        }
        ((self.eeprom[index] as u32) << 16) | 0x10 | r
    }

    /// MDIC read: qemu semantics — the write handler (set_mdic) already computed the result and
    /// stored `result | READY` in the register; a read returns it as-is.
    fn read_mdic(&self) -> u32 {
        self.regs.get((REG_MDIC as usize) >> 2).copied().unwrap_or(0)
    }

    /// MDIC write (qemu set_mdic): a PHY-register write updates the live PHY array so a later read
    /// returns the value the driver set (BMCR autoneg-restart, PHY_SPEC_CTRL, ...). Self-clearing
    /// bits (BMCR.RESET/ANRESTART) are masked off like qemu's set_phy_ctrl.
    fn set_mdic(&mut self, val: u32) {
        // qemu set_mdic(): result carries READY; for a read op the data word is placed in bits 0..16.
        let data = val & 0xFFFF;
        let addr = ((val & 0x001F_0000) >> 16) as u8;
        let phy = (val & 0x03E0_0000) >> 21;
        let mut v = val;
        if phy != 1 {
            v |= 0x4000_0000; // MDIC_ERROR
        } else if val & 0x0800_0000 != 0 {
            // op READ
            if !Self::phy_readable(addr) {
                v |= 0x4000_0000;
            } else {
                v = (v ^ data) | self.phy[addr as usize] as u32;
            }
        } else if val & 0x0400_0000 != 0 {
            // op WRITE
            if Self::phy_readable(addr) {
                let mut d = data as u16;
                if addr == 0 {
                    // BMCR: RESET(15)/ANRESTART(9) self-clear.
                    d &= !((1u16 << 15) | (1u16 << 9));
                }
                self.phy[addr as usize] = d;
            }
        }
        self.set_reg(REG_MDIC, v | 0x1000_0000); // READY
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
        // Honor the BOOTP broadcast flag: if the client did NOT set the broadcast bit (flags & 0x8000
        // == 0, which Solaris's dhcpagent does), it expects a UNICAST reply to the address it is
        // being offered (yiaddr). Sending an IP-broadcast reply to a flags=0 client made Solaris
        // ignore the ACK and re-REQUEST forever. L2 stays unicast to the client's chaddr.
        let broadcast = req[10] & 0x80 != 0;
        let ip_dst = if broadcast {
            [255u8, 255, 255, 255]
        } else {
            NET_GUEST_IP
        };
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
                    self.queue_rx(f);
                }
                return;
            }
        }
        if let Some(reply) = self.respond(frame) {
            self.queue_rx(reply);
        }
    }

    /// Enqueue an outbound Ethernet frame for the guest RX ring, padding to the 60-byte Ethernet
    /// minimum (a real NIC pads runts; a 42-byte ARP reply is otherwise dropped by strict drivers,
    /// which made Solaris re-ARP forever).
    fn queue_rx(&mut self, mut frame: Vec<u8>) {
        if frame.len() >= 14 && frame.len() < 60 {
            frame.resize(60, 0);
        }
        if self.rx_pending.len() < 4096 {
            self.rx_pending.push_back(frame);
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
            // Write back status DD (descriptor-written-back). qemu's e1000 writes DD when EITHER
            // RS (bit27) or RPS (bit28) is set (txdesc_writeback: `if (!(lower & (RS|RPS))) return;`).
            // A driver that requests completion via RPS only (Solaris e1000g can) would otherwise never
            // see DD set, time out waiting for TX completion, and reset the NIC in a loop.
            if cmd & (TXD_CMD_RS | TXD_CMD_RPS) != 0 {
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
            // e1000 ring semantics (qemu e1000_has_rxbufs): the NIC may fill descriptors from RDH up
            // to (not including) RDT. A free descriptor exists iff RDH != RDT. The previous
            // `(head+1)%n == tail%n` check kept one descriptor free and, for the common RDT=1/RDH=0
            // case, blocked BEFORE delivering anything -> DHCP ACK/TCP replies never reached the
            // guest (Solaris re-REQUESTed forever). Match qemu: deliver while head != tail.
            if self.rx_head % n_desc == self.rx_tail % n_desc {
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
            // e1000 RX legacy descriptor: buffer_addr(0..8) [PRESERVE - driver reads it],
            // length(8..10), checksum(10..12), status(12), errors(13), special(14..16).
            // Only overwrite length/status; keep the descriptor's buffer_addr intact.
            let _ = mem.write_slice(&(n as u16).to_le_bytes(), GuestAddress(daddr + 8));
            let _ = mem.write_obj(0u16, GuestAddress(daddr + 10)); // checksum
            let _ = mem.write_obj(RXD_STATUS_DD | RXD_STATUS_EOP, GuestAddress(daddr + 12));
            let _ = mem.write_obj(0u8, GuestAddress(daddr + 13)); // errors
            self.rx_head = self.rx_head.wrapping_add(1);
            delivered = true;
        }
        if delivered {
            self.set_reg(REG_RDH, self.rx_head);
            self.raise(ICR_RXT0);
            if self.rx_dbg < 20 {
                self.rx_dbg += 1;
                tracing::info!(delivered = true, head = self.rx_head, tail = self.rx_tail, pending = self.rx_pending.len(), msi = self.msi_enable, "e1000 RX delivered");
            }
        } else if self.rx_dbg2 < 20 && !self.rx_pending.is_empty() {
            self.rx_dbg2 += 1;
            tracing::info!(head = self.rx_head, tail = self.rx_tail, len = self.rx_len, base = format!("{:#x}", self.rx_base), pending = self.rx_pending.len(), "e1000 RX BLOCKED (no free desc)");
        }
    }

    fn read_mmio(&mut self, offset: u64, data: &mut [u8]) {
        let v: u32 = match offset {
            REG_CTRL => self.reg(REG_CTRL) | CTRL_SLU | CTRL_ASDE,
            REG_STATUS => {
                // qemu reset value: GIO_MASTER_ENABLE|ASDV|MTXCKOK|SPEED_1000|FD|LU (+ the top bit).
                0x8000_0000
                    | 0x0008_0000 // GIO_MASTER_ENABLE
                    | 0x0000_0080 // SPEED_1000
                    | 0x0000_0001 // FD
                    | 0x0000_0002 // LU
            }
            REG_EECD => self.get_eecd(),
            REG_ICR => {
                let v = self.icr;
                self.icr = 0;
                v
            }
            REG_EERD => self.read_eerd(),
            REG_MDIC => self.read_mdic(),
            REG_IMS | REG_IMC => self.ims, // read returns the current interrupt mask (IMS==IMC on read)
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
            REG_EECD => {
                // Microwire EEPROM bit-bang (Linux drives CS/SK/DI here).
                self.set_eecd(val);
                self.set_reg(offset, val);
            }
            REG_EERD => self.set_reg(offset, val), // read handler drives the word
            REG_MDIC => self.set_mdic(val),
            REG_ICR => { /* write-1-to-clear: clear the written cause bits */ self.icr &= !val; }
            REG_IMS => {
                self.ims |= val;
                // Announce the initial link-status-change so the driver's interrupt handler runs
                // e1000_check_for_link() and calls netif_carrier_on (real hardware raises LSC when the
                // link comes up; without a fresh LSC the interface can stay carrier-off, blocking
                // systemd-networkd-wait-online and thus the agent).
                if val & 0x04 != 0 {
                    self.icr |= 0x04; // ICR_LSC
                }
            }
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
            REG_RCTL => self.set_reg(offset, val),
            REG_TCTL => {
                self.set_reg(offset, val);
                self.process_tx(mem);
            }
            REG_CTRL => {
                // RST is self-clearing; LRST reports link up.
                self.set_reg(offset, val & !(1 << 26));
                if (val & CTRL_LRST) != 0 {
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
                self.queue_rx(fr);
            }
        }
        let had = !self.rx_pending.is_empty();
        self.process_rx(mem);
        had
    }
}
