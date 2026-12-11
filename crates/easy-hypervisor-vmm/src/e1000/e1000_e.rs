//! e1000e (Intel 82574L) PCI/PCIe + MSI-X plumbing for the E1000 core.
//!
//! The 82574L ("e1000e") is an evolved 82540EM: same register file and RX/TX descriptor model, but it
//! lives on PCIe and delivers interrupts through **MSI-X** (5 vectors) instead of the 82540EM's level
//! INTx line. Solaris 11.4's `e1000g` driver binds `8086:10d3` and uses MSI-X; qemu's e1000e connects
//! Solaris reliably (3/3) whereas the pure-INTx 82540EM path flaked. This module supplies the PCIe
//! capability, the MSI-X capability + table/PBA BAR layout, and the vector->MSI bookkeeping; the data
//! path (registers, rings, DHCP) is the shared E1000 core.

use crate::pci::Bar;

/// MSI-X vectors for 82574L: 1 config/Q0 + RX + TX + other (qemu E1000E_MSIX_VEC_NUM = 5).
pub(crate) const MSIX_VEC_NUM: u16 = 5;
/// BAR index that holds the MSI-X table (0..0x1000) + PBA (0x2000..). e1000e: BAR0=MMIO, BAR1=flash,
/// BAR2=IO, BAR3=MSI-X (qemu E1000E_MSIX_IDX = 3).
pub(crate) const MSIX_BAR_INDEX: u8 = 3;
pub(crate) const MSIX_BAR_SIZE: u64 = 0x4000; // table 0x0000..0x2000, PBA 0x2000..0x4000
pub(crate) const MSIX_TABLE_OFF: u64 = 0x0000;
pub(crate) const MSIX_PBA_OFF: u64 = 0x2000;

/// `E1000E_MSI`-style capability layout offsets within the PCI config capability chain. The chain is
/// PM(0x40,8) -> PCIe(0x48,0x3c) -> MSI-X(0x84,12). MSI-X is what the guest programs.
pub(crate) const PM_AT: u8 = 0x40;
pub(crate) const PCIE_AT: u8 = 0x48;
pub(crate) const MSIX_CAP_AT: u8 = 0x84;

/// One MSI-X table entry (16 bytes: addr lo/hi, msg data, vector control).
#[derive(Clone, Copy, Default)]
pub(crate) struct MsixEntry {
    pub addr_lo: u32,
    pub addr_hi: u32,
    pub data: u32,
    pub ctrl: u32,
}

impl MsixEntry {
    pub(crate) fn masked(&self) -> bool {
        self.ctrl & 1 != 0
    }
}

/// e1000e BAR list: BAR0 MMIO (128 KiB) for the register file, BAR1 flash (128 KiB, dummy), BAR2 IO
/// (32 bytes), BAR3 MSI-X (16 KiB). qemu registers exactly these.
pub(crate) fn bars() -> Vec<Bar> {
    vec![
        Bar::mem(0x20000),           // BAR0: MMIO register window
        Bar::mem(0x20000),           // BAR1: flash (dummy, guests read the MAC here)
        Bar::io(0x20),               // BAR2: I/O
        Bar::mem(MSIX_BAR_SIZE),     // BAR3: MSI-X table + PBA
    ]
}

/// Build the static capability chain (PM + PCIe + MSI-X) as a byte vector starting at PM_AT.
/// Message Control enable/mask bits are filled live by the device via `config_read`.
pub(crate) fn caps(msix_enable: bool, fn_mask: bool) -> Vec<u8> {
    let mut c = Vec::new();
    // Power Management capability (8 bytes).
    let mut pm = vec![0u8; 8];
    pm[0] = 0x01; // CAP_ID_PM
    pm[1] = PCIE_AT; // next -> PCIe
    pm[2..4].copy_from_slice(&0x0003u16.to_le_bytes());
    pm[4..6].copy_from_slice(&0x0000u16.to_le_bytes());
    c.extend_from_slice(&pm);
    // PCI Express capability (0x3c bytes, endpoint). Len at PM_AT+8 must reach MSIX_CAP_AT: 0x84-0x48
    // = 0x3C bytes inclusive of the 2-byte header.
    let mut pcie = vec![0u8; 0x3C];
    pcie[0] = 0x10; // CAP_ID_EXP
    pcie[1] = MSIX_CAP_AT; // next -> MSI-X
    // PCI Express Capabilities: version 1 (bits3:0=1), device/port type = 0 (PCIe Endpoint).
    pcie[2..4].copy_from_slice(&0x0001u16.to_le_bytes());
    // Device Capabilities (0x04): set "MSI/MSI-X capable" hint bits are per-spec elsewhere; leave sane
    // defaults (endpoint). Linux/Solaris read the Link Capabilities/Status we leave as zero, which is
    // fine for an emulated endpoint with no real link.
    c.extend_from_slice(&pcie);
    // MSI-X capability (12 bytes) at MSIX_CAP_AT (0x84).
    let mut msix = vec![0u8; 12];
    msix[0] = 0x11; // CAP_ID_MSIX
    msix[1] = 0x00; // end of chain
    let mut mc: u16 = MSIX_VEC_NUM - 1; // table size = N-1
    if fn_mask {
        mc |= 1 << 14;
    }
    if msix_enable {
        mc |= 1 << 15;
    }
    msix[2..4].copy_from_slice(&mc.to_le_bytes());
    // Table / PBA BIR+offset: BIR = MSIX_BAR_INDEX (3), offset 8-byte aligned.
    let tbl: u32 = (MSIX_BAR_INDEX as u32) | (((MSIX_TABLE_OFF as u32) >> 3) << 3);
    msix[4..8].copy_from_slice(&tbl.to_le_bytes());
    let pba: u32 = (MSIX_BAR_INDEX as u32) | (((MSIX_PBA_OFF as u32) >> 3) << 3);
    msix[8..12].copy_from_slice(&pba.to_le_bytes());
    c.extend_from_slice(&msix);
    c
}
