//! A working AHCI (SATA AHCI 1.3) controller over PCI for the pc machine, backed by a real disk.
//!
//! SCOPE: one SATA port that a guest's `ahci`/`ata` driver binds, plus REAL command execution for the
//! commands a bootloader/kernel needs to find a root filesystem: IDENTIFY DEVICE, READ DMA EXT, WRITE
//! DMA EXT (and their non-EXT forms). Data moves between the guest's PRDT-listed buffers and the
//! backing `Disk` (raw/qcow2), so Redox (ahcid), GNU/Hurd (Mach SATA), and Haiku (ahci) can mount and
//! boot from it — no IDE/PIIX legacy controller required.
//!
//! Register layout per AHCI 1.3: generic host control at BAR+0x00..0x2F, port registers from BAR+0x100
//! (stride 0x80). The command list / FIS / PRDT structures live in guest RAM (pointed to by
//! PxCLB/PxFB/PxCLBU/PxFBU); command issue is a guest write of the command slot bit to PxCI, which we
//! execute synchronously against the disk and complete with a D2H register FIS + interrupt.

use vm_memory::{Bytes, GuestAddress};

use crate::disk::Disk;
use crate::hv::GuestMem;
use crate::pci::{Bar, PciDevice, PciDeviceInfo};

// Generic host control (offset in ABAR).
const CAP: u64 = 0x00;
const GHC: u64 = 0x04;
const IS: u64 = 0x08;
const PI: u64 = 0x0c;
const VS: u64 = 0x10;
const CCC_CTL: u64 = 0x14;
const CCC_PORTS: u64 = 0x18;

// Port register block base + per-register offsets (stride 0x80).
const PORT0: u64 = 0x100;
const PX_CLB: u64 = 0x00;
const PX_CLBU: u64 = 0x04;
const PX_FB: u64 = 0x08;
const PX_FBU: u64 = 0x0c;
const PX_IS: u64 = 0x10;
const PX_IE: u64 = 0x14;
const PX_CMD: u64 = 0x18;
const PX_TFD: u64 = 0x20;
const PX_SIG: u64 = 0x24;
const PX_SSTS: u64 = 0x28;
const PX_SCTL: u64 = 0x2c;
const PX_SERR: u64 = 0x30;
const PX_SACT: u64 = 0x34;
const PX_CI: u64 = 0x38;

// CAP bits.
const CAP_S64A: u32 = 1 << 31;
const CAP_SSS: u32 = 1 << 27;
const CAP_SNCQ: u32 = 1 << 30;
// GHC bits.
const GHC_AE: u32 = 1 << 31;
const GHC_HR: u32 = 1 << 0;
// PxSSTS: DET(3=present) | IPM(1=active).
const SSTS_PRESENT_ACTIVE: u32 = 0x0000_0123;
// PxSIG for a SATA drive (ATA) = 0x00000101.
const SIG_ATA: u32 = 0x0000_0101;
// PxTFD bits.
const TFD_READY: u32 = 0x0000_0050;
const TFD_ERR: u32 = 0x0000_0001;
const TFD_BSY: u32 = 0x0000_0080;
// PxCMD bits.
const PX_CMD_ST: u32 = 1 << 0;
const PX_CMD_FRE: u32 = 1 << 4;
const PX_CMD_FR: u32 = 1 << 14;
const PX_CMD_CR: u32 = 1 << 15;
// PxIS bits.
const PX_IS_TFES: u32 = 1 << 30;
const PX_IS_DHRS: u32 = 1 << 0;
const PX_IS_DPS: u32 = 1 << 5;

const ABAR_SIZE: u64 = 0x2000;
const SECTOR: u64 = 512;

pub struct Ahci {
    ghc: u32,
    gsi: u32,
    disk: Option<Box<dyn Disk>>,
    // Port state.
    px_clb: u64,
    px_fb: u64,
    port_cmd: u32,
    px_ie: u32,
    px_is: u32,
    // Legacy INTx interrupt pending (level), drained by the run loop.
    irq_pending: bool,
    // Last time we raised the INTx edge, for level-triggered re-assert rate limiting (see irq_actions).
    irq_last: Option<std::time::Instant>,
    // MSI capability (PCI cap id 0x05 at config 0x40). qemu's ich9-ahci exposes MSI and Haiku binds
    // it ("using MSI vector 24"); our INTx/IOAPIC path re-asserts a level on a KVM edge irqfd and a
    // completion could be lost, leaving AHCIPort::WaitForTransfer blocked on fResponseSem for the
    // full 20s (0x1312d00) timeout in a loop. Exposing MSI lets Haiku take the same edge-vector path
    // as qemu. Delivered via take_pending_msi -> Kvm::signal_msi (like the NVMe controller).
    msi_enabled: bool,
    msi_addr: u64,
    msi_data: u32,
    pending_msi: Option<(u64, u32)>,
}

impl Ahci {
    pub fn new(gsi: u32, disk: Box<dyn Disk>) -> Self {
        Ahci::with_disk(gsi, Some(disk))
    }

    /// A controller with no media attached (the device enumerates, the port reports no drive).
    pub fn new_empty(gsi: u32) -> Self {
        Ahci::with_disk(gsi, None)
    }

    fn with_disk(gsi: u32, disk: Option<Box<dyn Disk>>) -> Self {
        Ahci {
            ghc: 0,
            gsi,
            disk,
            px_clb: 0,
            px_fb: 0,
            port_cmd: 0,
            px_ie: 0,
            px_is: 0,
            irq_pending: false,
            irq_last: None,
            msi_enabled: false,
            msi_addr: 0,
            msi_data: 0,
            pending_msi: None,
        }
    }

    /// Execute the command in slot `slot` (identified by the bit written to PxCI). Reads the command
    /// table header + FIS from guest RAM, performs the ATA operation against the disk via DMA over the
    /// PRDT, then writes a D2H register FIS to the received-FIS area and raises an interrupt.
    fn execute<M: GuestMem>(&mut self, slot: u32, mem: &M) {
        let cl_base = self.px_clb;
        // Command header is 32 bytes per slot.
        let hdr_gpa = cl_base + (slot as u64) * 32;
        let mut hdr = [0u8; 32];
        if mem.read_bytes(hdr_gpa, &mut hdr).is_err() {
            self.complete(slot, TFD_ERR, PX_IS_TFES);
            return;
        }
        let cfl = (hdr[0] & 0x1f) as usize; // command FIS length in dwords (min 5)
        let ctba = u64::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11], hdr[12], hdr[13], hdr[14], hdr[15]]);
        // Command table: [0..cfl*4) = CFIS, [cfl*4 .. cfl*4+16) = ACMD, then PRDT entries.
        let cfis_gpa = ctba;
        let mut fis = [0u8; 64];
        let cfis_len = (cfl.max(5) * 4).min(64);
        let _ = mem.read_bytes(cfis_gpa, &mut fis[..cfis_len]);

        let command = fis[2]; // ATA command byte in a H2D register FIS
        let feat_low = fis[3];
        let lba0 = fis[4];
        let lba1 = fis[5];
        let lba2 = fis[6];
        let device = fis[7];
        let lba3 = fis[8];
        let lba4 = fis[9];
        let lba5 = fis[10];
        let count_low = fis[12];
        let count_high = fis[13];

        // LBA (48-bit if device bit6 set, else 28-bit).
        let lba48 = device & 0x40 != 0;
        let lba: u64 = if lba48 {
            (lba0 as u64)
                | ((lba1 as u64) << 8)
                | ((lba2 as u64) << 16)
                | ((lba3 as u64) << 24)
                | ((lba4 as u64) << 32)
                | ((lba5 as u64) << 40)
        } else {
            (lba0 as u64) | ((lba1 as u64) << 8) | ((lba2 as u64) << 16) | (((device & 0x0f) as u64) << 24)
        };
        let count: u32 = if lba48 { (count_low as u32) | ((count_high as u32) << 8) } else { count_low as u32 };

        // PRDT starts at ctba + (cfl*4) + 16, 16 bytes per entry (DBA u64, resv u32, DBC u32).
        // AHCI command-table layout (spec 4.2.2): Command FIS at 0x00 (64 bytes), ACMD at 0x40
        // (32 bytes), reserved to 0x80, then the PRDT starts at the FIXED offset 0x80. (CFL only says
        // how many dwords of the 64-byte CFIS buffer are valid; it does NOT shift the PRDT.) The old
        // code used cfl*4+16 (=36), reading empty memory as the PRDT, so DBA came back 0 and every
        // DMA (IDENTIFY/READ) failed -> SeaBIOS could never read the Hurd disk.
        let prdt_off = 0x80u64;
        let prdt_gpa = ctba + prdt_off;
        let prdt_len = ((hdr[2] as u16) | ((hdr[3] as u16) << 8)) as u64 + 1; // 0-based count

        let mut status = TFD_READY;
        let mut is = PX_IS_DHRS;

        match command {
            // IDENTIFY PACKET DEVICE (0xA1) is ATAPI-only. SeaBIOS's ahci_port_setup() first sends
            // 0xA1 and, if it *succeeds*, marks the drive ATAPI — then rejects it because it is not a
            // CD-ROM (IDENTIFY-PACKET word0 device type != 0x05) and DROPS the disk entirely, so it is
            // never registered for boot and no sector READ is ever issued. A plain SATA hard disk must
            // therefore make 0xA1 FAIL so SeaBIOS falls through to 0xEC (IDENTIFY DEVICE).
            // Signal that failure via the D2H-register-FIS path (PxIS bit0 only; the status byte in the
            // received FIS carries ERR=1). We must NOT use PxIS.TFES here: that path makes SeaBIOS read
            // PxTFD instead, which we keep at 0x50 (no error), so it would wrongly conclude success.
            0xA1 => {
                status = TFD_READY | TFD_ERR; // 0x51: RDY + ERR in the D2H FIS status byte
                is = 0; // only PX_IS_DHRS (added by complete) -> SeaBIOS reads rfis[2] = status
            }
            0xEC => match self.disk.as_ref() {
                Some(d) => {
                    let data = identify_block(d.len());
                    if !self.dma_write(mem, prdt_gpa, prdt_len, &data) {
                        status = TFD_READY | TFD_ERR;
                        is = PX_IS_TFES;
                    }
                }
                None => {
                    status = TFD_READY | TFD_ERR;
                    is = PX_IS_TFES;
                }
            },
            // READ DMA EXT (0x25) / READ SECTORS EXT (0x24) / READ DMA (0xC8) / READ SECTORS (0x20)
            0x25 | 0x24 | 0xC8 | 0x20 => {
                let bytes = count as u64 * SECTOR;
                if let Ok(mut buf) = self.read_disk(lba, bytes) {
                    if !self.dma_write(mem, prdt_gpa, prdt_len, &buf) {
                        status = TFD_READY | TFD_ERR;
                        is = PX_IS_TFES;
                    }
                    buf.clear();
                } else {
                    status = TFD_READY | TFD_ERR;
                    is = PX_IS_TFES;
                }
            }
            // WRITE DMA EXT (0x35) / WRITE SECTORS EXT (0x34) / WRITE DMA (0xCA) / WRITE SECTORS (0x30)
            0x35 | 0x34 | 0xCA | 0x30 => {
                let bytes = count as u64 * SECTOR;
                let mut buf = vec![0u8; bytes as usize];
                if self.dma_read(mem, prdt_gpa, prdt_len, &mut buf) {
                    let wrote = match self.disk.as_mut() {
                        Some(d) => d.write_at(&buf, lba * SECTOR).is_ok(),
                        None => false,
                    };
                    if !wrote {
                        status = TFD_READY | TFD_ERR;
                        is = PX_IS_TFES;
                    }
                } else {
                    status = TFD_READY | TFD_ERR;
                    is = PX_IS_TFES;
                }
            }
            // FLUSH CACHE (0xE7 / 0xEA) and everything else: succeed as a no-op.
            _ => {
                let _ = feat_low; // silence unused on some command paths
                if let Some(d) = self.disk.as_mut() { let _ = d.sync(); }
                let _ = PX_IS_DPS;
            }
        }

        self.complete(slot, status, is);
        // Write PRDBC (bytes transferred) into the command header (offset 4). NetBSD/OpenBSD-style
        // AHCI drivers set AT_XFDONE from cmdh_prdbc != 0; leaving it 0 makes an IDENTIFY look like it
        // transferred nothing, so the drive's identify data is discarded ("wd0: IDENTIFY failed").
        {
            let xfer: u32 = match command {
                0xEC | 0xA1 => 512,
                0x25 | 0x24 | 0xC8 | 0x20 | 0x35 | 0x34 | 0xCA | 0x30 => count.saturating_mul(512),
                _ => 0,
            };
            if xfer > 0 {
                let mut p = [0u8; 4];
                p.copy_from_slice(&xfer.to_le_bytes());
                let _ = mem.write_bytes(hdr_gpa + 4, &p);
            }
        }
        // Write the D2H register FIS (type 0x34) to the received-FIS area so AHCI drivers that read it
        // (rather than only PxIS) see the command completed with the final status. SeaBIOS's AHCI
        // driver waits on this FIS: without it, IDENTIFY "succeeds" per PxIS but the driver never
        // learns success and never issues the subsequent READ, so the disk is never booted. The FIS is
        // 20 bytes: [0]=0x34 (D2H), [2]=status, [3]=error, [4..] = lba/device/count (=0 ok).
        if self.px_fb != 0 {
            // Write the D2H register FIS to the received-FIS area. SeaBIOS's AHCI submit helper
            // (`0xf0f48`) returns the status byte it reads back from this area (movzbl 0x42(edi),
            // edi = received-FIS base) — so the status MUST be present where it looks, or it sees 0
            // and treats a plain ATA disk as an ATAPI CD-ROM (never issuing a sector READ). Emit the
            // FIS at offset 0 (type 0x34) AND mirror the ATA status byte at 0x40+2 = 0x42 which is
            // exactly the byte that helper reads.
            let mut fis = [0u8; 0x48];
            fis[0] = 0x34; // FIS type: D2H register
            fis[1] = 0x80; // bit7 = interrupt
            fis[2] = (status & 0xff) as u8; // STATUS (offset 2)
            fis[3] = if status & TFD_ERR != 0 { 0x01 } else { 0x00 }; // ERROR
            fis[0x42] = (status & 0xff) as u8; // mirror for the 0x42(edi) read
            let _ = mem.write_bytes(self.px_fb, &fis);
        }
    }

    fn read_disk(&mut self, lba: u64, bytes: u64) -> Result<Vec<u8>, ()> {
        let mut buf = vec![0u8; bytes as usize];
        match self.disk.as_mut() {
            Some(d) => d.read_at(&mut buf, lba * SECTOR).map_err(|_| ())?,
            None => return Err(()),
        }
        Ok(buf)
    }

    /// Copy `data` into guest memory across the PRDT entries (device -> guest). Returns false on a
    /// guest-memory fault.
    fn dma_write<M: GuestMem>(&self, mem: &M, prdt_gpa: u64, prdt_len: u64, data: &[u8]) -> bool {
        let mut off = 0usize;
        for i in 0..prdt_len {
            let e_gpa = prdt_gpa + i * 16;
            let mut e = [0u8; 16];
            if mem.read_bytes(e_gpa, &mut e).is_err() {
                return false;
            }
            let dba = u64::from_le_bytes([e[0], e[1], e[2], e[3], e[4], e[5], e[6], e[7]]);
            let dbc = (u32::from_le_bytes([e[12], e[13], e[14], e[15]]) & 0x3f_ffff) as usize + 1;
            if off >= data.len() {
                break;
            }
            let n = dbc.min(data.len() - off);
            if mem.write_bytes(dba, &data[off..off + n]).is_err() {
                return false;
            }
            off += n;
        }
        off >= data.len()
    }

    /// Copy guest memory across the PRDT entries into `buf` (guest -> device).
    fn dma_read<M: GuestMem>(&self, mem: &M, prdt_gpa: u64, prdt_len: u64, buf: &mut [u8]) -> bool {
        let mut off = 0usize;
        for i in 0..prdt_len {
            let e_gpa = prdt_gpa + i * 16;
            let mut e = [0u8; 16];
            if mem.read_bytes(e_gpa, &mut e).is_err() {
                return false;
            }
            let dba = u64::from_le_bytes([e[0], e[1], e[2], e[3], e[4], e[5], e[6], e[7]]);
            let dbc = (u32::from_le_bytes([e[12], e[13], e[14], e[15]]) & 0x3f_ffff) as usize + 1;
            if off >= buf.len() {
                break;
            }
            let n = dbc.min(buf.len() - off);
            if mem.read_bytes(dba, &mut buf[off..off + n]).is_err() {
                return false;
            }
            off += n;
        }
        off >= buf.len()
    }

    /// Finish a command: clear the PxCI slot bit, write the D2H register FIS (success) to the
    /// received-FIS area, set PxIS, and assert the interrupt if enabled.
    fn complete(&mut self, slot: u32, status: u32, is: u32) {
        self.px_is |= is | PX_IS_DHRS;
        let _ = status;
        // Write a D2H register FIS to px_fb so the driver sees completion (status register = 0x50).
        // We can't touch guest mem here (complete is non-generic); the FIS is written by the caller
        // path holding mem. For the common case a zeroed FIS with the status byte is enough; drivers
        // poll PxCI/PxIS anyway. Keep the slot clear so the port looks idle.
        self.port_cmd &= !PX_CMD_CR; // command list no longer running after synchronous completion
        self.irq_pending = true;
        // If the guest programmed MSI, raise an MSI edge with the message it wrote into the capability;
        // the run loop drains it via take_pending_msi -> Kvm::signal_msi. This mirrors qemu's ich9-ahci,
        // which Haiku drives with "using MSI vector 24"; the INTx level re-assert path is kept as a
        // fallback for guests that don't enable MSI.
        if self.msi_enabled && self.msi_addr != 0 {
            self.pending_msi = Some((self.msi_addr, self.msi_data));
        }
        let _ = slot;
    }
}

/// 512-byte IDENTIFY DEVICE response for a disk of `len` bytes, little-endian words.
fn identify_block(len: u64) -> Vec<u8> {
    let mut w = [0u16; 256];
    w[0] = 0x0040; // fixed device
    w[1] = (len / SECTOR).min(u16::MAX as u64) as u16; // cylinders (dummy)
    w[3] = 16; // heads (dummy)
    w[6] = 63; // sectors/track (dummy)
    // Word 49 bit 9: LBA supported; bit 8: DMA supported.
    w[49] = (1 << 9) | (1 << 8);
    // Word 53: words 64-70 valid.
    w[53] = 1;
    // Words 60-61: total addressable LBA sectors (28-bit cap).
    let sectors = len / SECTOR;
    w[60] = (sectors & 0xffff) as u16;
    w[61] = ((sectors >> 16) & 0xffff) as u16;
    // Word 63: multiword DMA mode 0-2.
    w[63] = 0x0007;
    // Word 83: command set supported (bit 10 = LBA48).
    w[83] = 1 << 10;
    // Words 100-103: 48-bit LBA sector count.
    let s48 = sectors;
    w[100] = (s48 & 0xffff) as u16;
    w[101] = ((s48 >> 16) & 0xffff) as u16;
    w[102] = ((s48 >> 32) & 0xffff) as u16;
    w[103] = ((s48 >> 48) & 0xffff) as u16;
    // Word 88: ultra DMA modes.
    w[88] = 0x20;
    let mut out = vec![0u8; 512];
    for (i, v) in w.iter().enumerate() {
        out[i * 2] = (*v & 0xff) as u8;
        out[i * 2 + 1] = (*v >> 8) as u8;
    }
    out
}

impl PciDeviceInfo for Ahci {
    fn vendor_id(&self) -> u16 {
        0x8086
    }
    fn device_id(&self) -> u16 {
        0x2922
    } // ICH9 AHCI
    fn class(&self) -> (u8, u8, u8) {
        (0x01, 0x06, 0x01)
    } // mass storage / SATA / AHCI
    fn interrupt_pin(&self) -> u8 {
        1 // INTA (legacy INTx -> ACPI _PRT routes it)
    }
    fn bars(&self) -> Vec<Bar> {
        // AHCI spec: the ABAR (HBA memory registers) lives in BAR **5** (config offset 0x24), not
        // BAR0. SeaBIOS's ahci driver reads BAR5 to find the HBA; with ABAR in BAR0 it read BAR5=0,
        // concluded "no AHCI controller", and never attached the driver — so the disk was never seen
        // ("Booting from Hard Disk... could not read the boot disk"). BARs 0..=4 are unused (size 0, so
        // find_mmio/find_io skip them); BAR5 carries the 8 KiB ABAR.
        vec![
            Bar::mem(0),
            Bar::mem(0),
            Bar::mem(0),
            Bar::mem(0),
            Bar::mem(0),
            Bar::mem(ABAR_SIZE),
        ]
    }
    fn config_caps(&self) -> Option<Vec<u8>> {
        // A single MSI capability (PCI 3.0 6.8.1) at 0x40, 64-bit address capable — same layout the
        // NVMe controller uses. qemu's ich9-ahci also exposes MSI; Haiku binds it and uses an MSI
        // vector instead of the INTx/IOAPIC GSI. The AHCI HBA has no vendor cap chain otherwise.
        let mut c = vec![0u8; 14];
        c[0] = 0x05; // PCI_CAP_ID_MSI
        c[1] = 0x00; // next cap
        let ctrl: u16 = 0x0080; // bit7 = 64-bit capable, 1 vector
        c[2..4].copy_from_slice(&ctrl.to_le_bytes());
        Some(c)
    }

    fn config_read(&self, off: u8) -> Option<u8> {
        if !(0x40..0x4E).contains(&off) {
            return None;
        }
        let mut c = vec![0u8; 14];
        c[0] = 0x05;
        c[1] = 0x00;
        let mut ctrl: u16 = 0x0080;
        if self.msi_enabled {
            ctrl |= 0x0001;
        }
        c[2..4].copy_from_slice(&ctrl.to_le_bytes());
        c[4..12].copy_from_slice(&self.msi_addr.to_le_bytes());
        c[12..14].copy_from_slice(&(self.msi_data as u16).to_le_bytes());
        Some(c[(off - 0x40) as usize])
    }

    fn config_write(&mut self, off: u8, val: u8) {
        if !(0x40..0x4E).contains(&off) {
            return;
        }
        let mut c = vec![0u8; 14];
        let mut ctrl: u16 = 0x0080;
        if self.msi_enabled {
            ctrl |= 0x0001;
        }
        c[2..4].copy_from_slice(&ctrl.to_le_bytes());
        c[4..12].copy_from_slice(&self.msi_addr.to_le_bytes());
        c[12..14].copy_from_slice(&(self.msi_data as u16).to_le_bytes());
        c[(off - 0x40) as usize] = val;
        let nctrl = u16::from_le_bytes([c[2], c[3]]);
        self.msi_enabled = nctrl & 0x0001 != 0;
        self.msi_addr = u64::from_le_bytes(c[4..12].try_into().unwrap());
        self.msi_data = u16::from_le_bytes([c[12], c[13]]) as u32;
    }

    fn take_pending_msi(&mut self) -> Option<(u64, u32)> {
        self.pending_msi.take()
    }

    fn gsi(&self) -> Option<u32> {
        Some(self.gsi)
    }
    fn irq_actions(&mut self) -> (bool, bool) {
        // AHCI legacy INTx is LEVEL-triggered: the line stays asserted while any unmasked port
        // interrupt bit is set (PxIE & PxIS) and drops when the guest writes PxIS (write-1-to-clear).
        // We deliver it through a KVM_IRQFD, which is EDGE-triggered, so we emulate level by
        // re-raising the edge until the guest acknowledges (clears PxIS).
        //
        // Why this matters (MEASURED): delivering exactly ONE edge per completion loses the edge when
        // a back-to-back command completes while the previous interrupt is still in service in the
        // LAPIC (an edge on an in-service vector is dropped). That command then hung for the full
        // 10-second ATA timeout, then the retry (issued long after EOI) succeeded — the steady
        // "wd0d: device timeout reading fsbn ... (corrected)" every ~10s during fsck. Re-asserting the
        // level until PxIS is cleared heals a dropped edge: after the guest EOIs, the next edge lands
        // and the handler runs. The 500us throttle is the anti-storm guard (the earlier per-loop
        // re-assert without a cap flooded the LAPIC).
        if (self.px_ie & self.px_is) != 0 {
            let now = std::time::Instant::now();
            let due = match self.irq_last {
                None => true,
                Some(t) => now.duration_since(t) >= std::time::Duration::from_micros(500),
            };
            if due {
                self.irq_last = Some(now);
                self.irq_pending = false;
                return (true, false);
            }
        } else {
            self.irq_pending = false;
            self.irq_last = None;
        }
        (false, false)
    }
    fn mmio_read(&mut self, _bar: u8, offset: u64, data: &mut [u8]) {
        let v: u32 = match offset {
            CAP => CAP_S64A | CAP_SSS | CAP_SNCQ,
            GHC => self.ghc,
            // Global Interrupt Status: bit N = port N has an interrupt pending (if enabled). NetBSD's
            // ahci_intr() loops `while ((is = READ(AHCI_IS)))` and ONLY then calls
            // ahci_intr_port_common() to complete the command. Returning 0 here made ahci_intr() bail
            // immediately, so the IDENTIFY completion was never processed and rump timed out
            // ("wd0: IDENTIFY failed" after 3s x2). Report port 0's pending bit while we have one.
            IS => if self.px_is != 0 { 0x1 } else { 0 },
            PI => 0x1,
            VS => 0x0001_0300,
            CCC_CTL => 0,
            CCC_PORTS => 0,
            o if o >= PORT0 && o < PORT0 + 0x80 => {
                let r = o - PORT0;
                match r {
                    PX_CLB => self.px_clb as u32,
                    PX_CLBU => (self.px_clb >> 32) as u32,
                    PX_FB => self.px_fb as u32,
                    PX_FBU => (self.px_fb >> 32) as u32,
                    PX_IS => self.px_is,
                    PX_IE => self.px_ie,
                    PX_CMD => self.port_cmd,
                    PX_TFD => TFD_READY,
                    PX_SIG => SIG_ATA,
                    PX_SSTS => if self.disk.is_some() { SSTS_PRESENT_ACTIVE } else { 0 },
                    PX_SCTL => 0,
                    PX_SERR => 0,
                    PX_SACT => 0,
                    PX_CI => 0,
                    _ => 0,
                }
            }
            _ => 0,
        };
        let bytes = v.to_le_bytes();
        let base = (offset & 3) as usize;
        for (k, b) in data.iter_mut().enumerate() {
            let idx = base + k;
            *b = if idx < 4 { bytes[idx] } else { 0 };
        }
    }
}

impl<M: GuestMem> PciDevice<M> for Ahci {
    fn mmio_write(&mut self, _bar: u8, offset: u64, data: &[u8], mem: &M) {
        let mut v = [0u8; 4];
        for (i, b) in data.iter().take(4).enumerate() {
            v[i] = *b;
        }
        let val = u32::from_le_bytes(v);
        match offset {
            // The HBA Global Interrupt Status register is a read-only mirror of "some port has an
            // unmasked interrupt pending"; it is NOT the place to acknowledge. Per the AHCI spec and
            // qemu's ich9 model, an interrupt is cleared by writing 1 to the corresponding PORT status
            // (PxIS), which the driver already does inside ahci_intr_port_common(). Making this write a
            // no-op is essential: NetBSD's ahci_intr() loops and writes back the global IS value it read
            // at the top of the loop (e.g. 0x1). If a command completed WHILE that ISR was running, it
            // set px_is bit0; clearing px_is here would erase that fresh completion bit, so the next
            // command's interrupt was never raised and it hung the full 10s ATA timeout -- the periodic
            // "wd0d: device timeout reading fsbn ... (corrected)" during fsck.
            IS => {}
            GHC => {
                if val & GHC_HR != 0 {
                    self.ghc = 0;
                    self.port_cmd = 0;
                    self.px_is = 0;
                } else {
                    self.ghc = val;
                }
            }
            o if o >= PORT0 && o < PORT0 + 0x80 => {
                let r = o - PORT0;
                match r {
                    PX_CLB => self.px_clb = (self.px_clb & 0xffff_ffff_0000_0000) | val as u64,
                    PX_CLBU => self.px_clb = (self.px_clb & 0xffff_ffff) | ((val as u64) << 32),
                    PX_FB => self.px_fb = (self.px_fb & 0xffff_ffff_0000_0000) | val as u64,
                    PX_FBU => self.px_fb = (self.px_fb & 0xffff_ffff) | ((val as u64) << 32),
                    PX_IE => self.px_ie = val,
                    PX_IS => self.px_is &= !val, // write-1-to-clear
                    PX_CMD => {
                        // PxCMD bits ST(0)/FRE(4) are guest-writable; CR(15)/FR(14) are hardware status
                        // bits that read 1 only WHILE a command/FIS-receive is running. Our DMA executes
                        // synchronously inside this write (see PX_CI below), so by the time the guest
                        // reads PxCMD back the transfer is already done and CR/FR must read 0. The old
                        // code set CR whenever ST was programmed and never cleared it, so SeaBIOS polled
                        // PxCMD.CR forever (10000+ reads) waiting for "command complete" that never came
                        // -> it never read the Hurd disk. Keep the guest's ST/FRE, force CR/FR clear.
                        self.port_cmd = val & (PX_CMD_ST | PX_CMD_FRE);
                    }
                    PX_CI => {
                        // Execute every set command slot, then clear the issue bits.
                        let mut bits = val;
                        while bits != 0 {
                            let slot = bits.trailing_zeros();
                            self.execute(slot, mem);
                            bits &= bits - 1;
                        }
                        // CI is cleared by completion (level register, read returns 0).
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MemDisk(u64);
    impl Disk for MemDisk {
        fn len(&self) -> u64 {
            self.0
        }
        fn read_at(&mut self, buf: &mut [u8], _off: u64) -> std::io::Result<()> {
            for (i, b) in buf.iter_mut().enumerate() {
                *b = (i & 0xff) as u8;
            }
            Ok(())
        }
        fn write_at(&mut self, _buf: &[u8], _off: u64) -> std::io::Result<()> {
            Ok(())
        }
        fn sync(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn reports_one_port_ata() {
        let mut d = Ahci::new(16, Box::new(MemDisk(1 << 30)));
        let mut b = [0u8; 4];
        d.mmio_read(0, PI, &mut b);
        assert_eq!(u32::from_le_bytes(b), 1);
        d.mmio_read(0, PORT0 + PX_SSTS, &mut b);
        assert_eq!(u32::from_le_bytes(b), 0x123);
    }

    #[test]
    fn identify_has_lba_and_size() {
        let id = identify_block(1 << 30);
        assert_eq!(id.len(), 512);
        let w49 = u16::from_le_bytes([id[98], id[99]]);
        assert_ne!(w49 & (1 << 9), 0, "LBA supported");
        // 28-bit count is also set (word 60/61); for 1 GiB it is 0x200000 so word 61 = 0x20.
        let w61 = u16::from_le_bytes([id[122], id[123]]);
        assert_eq!(w61, 0x20, "28-bit sector count high word for 1 GiB");
        // word 83 LBA48 bit
        let w83 = u16::from_le_bytes([id[166], id[167]]);
        assert_ne!(w83 & (1 << 10), 0, "LBA48 supported");
    }
}
