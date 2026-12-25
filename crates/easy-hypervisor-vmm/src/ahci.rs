//! A working AHCI (SATA AHCI 1.3) controller over PCI for the pc machine, backed by a real disk
//! and/or a real CD-ROM image.
//!
//! SCOPE: SATA ports that a guest's `ahci`/`ata` driver binds, plus REAL command execution for the
//! commands a bootloader/kernel needs to find a root filesystem: IDENTIFY DEVICE, READ DMA EXT, WRITE
//! DMA EXT (and their non-EXT forms), and — for a SATAPI (SATA ATAPI) CD-ROM — IDENTIFY PACKET DEVICE
//! plus the SCSI PACKET command set (INQUIRY / TEST UNIT READY / READ CAPACITY / READ(10) / MODE SENSE).
//! Data moves between the guest's PRDT-listed buffers and the backing `Disk` (raw/qcow2), so Redox
//! (ahcid), GNU/Hurd (Mach SATA), Haiku (ahci), and the CD-only guests (KolibriOS, AROS, ReactOS —
//! which ship El Torito / ISO9660 media) can boot from it. This is the SATA/AHCI path: no IDE/PIIX
//! legacy controller and no ISA DMA are involved, including for the CD.
//!
//! Register layout per AHCI 1.3: generic host control at BAR+0x00..0x2F, port registers from BAR+0x100
//! (stride 0x80). The command list / FIS / PRDT structures live in guest RAM (pointed to by
//! PxCLB/PxFB/PxCLBU/PxFBU); command issue is a guest write of the command slot bit to PxCI, which we
//! execute synchronously against the disk and complete with a D2H register FIS + interrupt.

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
const PORT_BASE: u64 = 0x100;
const PORT_STRIDE: u64 = 0x80;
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
#[cfg(test)]
const CAP_S64A: u32 = 1 << 31;
#[cfg(test)]
const CAP_SSS: u32 = 1 << 27;
#[cfg(test)]
const CAP_SNCQ: u32 = 1 << 30;
// GHC bits.
const GHC_AE: u32 = 1 << 31;
#[cfg(test)]
const GHC_HR: u32 = 1 << 0;
// PxSSTS: DET(3=present) | IPM(1=active).
const SSTS_PRESENT_ACTIVE: u32 = 0x0000_0113;
// PxSIG for a SATA drive (ATA) = 0x00000101; for a SATAPI (ATAPI) device = 0xEB140101.
const SIG_ATA: u32 = 0x0000_0101;
const SIG_ATAPI: u32 = 0xEB14_0101;
// PxTFD bits.
const TFD_READY: u32 = 0x0000_0050;
/// ATA ABORTED command error code (HD_ERROR), stored in the high byte of our `status` word
/// so PxTFD / the D2H FIS error field both see qemu's ABRT_ERR (0x04), not a generic 0x01.
const ERR_ABRT: u32 = 0x0000_0400;
const TFD_ERR: u32 = 0x0000_0001;
#[cfg(test)]
const TFD_BSY: u32 = 0x0000_0080;
// PxCMD bits.
const PX_CMD_ST: u32 = 1 << 0;
const PX_CMD_FRE: u32 = 1 << 4;
const PX_CMD_FR: u32 = 1 << 14;
const PX_CMD_CR: u32 = 1 << 15;
// PxIS bits.
const PX_IS_TFES: u32 = 1 << 30;
const PX_IS_DHRS: u32 = 1 << 0;
const PX_IS_PSS: u32 = 1 << 1; // PIO Setup FIS Interrupt Status (qemu sets this on ATAPI PACKET)
const PX_IS_SDBS: u32 = 1 << 3; // Set Device Bits FIS (qemu sets this on ATA command completion)
const PX_IS_DPS: u32 = 1 << 5;

/// Diagnostic timestamp (ms since first call), printed only under EHYP_TRACE_ATAPI.
fn dbg_ms() -> u128 {
    use std::sync::OnceLock;
    static T0: OnceLock<std::time::Instant> = OnceLock::new();
    T0.get_or_init(std::time::Instant::now).elapsed().as_millis()
}

/// Diagnostic nanosecond timestamp since the same T0 as dbg_ms, for timing slow commands.
fn dbg_ns() -> u128 {
    use std::sync::OnceLock;
    static T0: OnceLock<std::time::Instant> = OnceLock::new();
    T0.get_or_init(std::time::Instant::now).elapsed().as_nanos()
}

const ABAR_SIZE: u64 = 0x2000;
const SECTOR: u64 = 512;
/// The CD-ROM block size the SCSI layer reports and reads in.
const CD_SECTOR: u64 = 2048;

/// Per-port AHCI state. A port is either a SATA hard disk or a SATAPI CD-ROM; both are backed by a
/// `Disk`, the CD's media being a 2048-byte-block ISO image.
struct Port {
    disk: Option<Box<dyn Disk>>,
    /// True for a SATAPI (ATAPI packet) device — a CD-ROM. PxSIG says so, and the ATA command set is
    /// replaced by IDENTIFY PACKET DEVICE (0xA1) + PACKET (0xA0) carrying a SCSI CDB.
    atapi: bool,
    clb: u64,
    fb: u64,
    cmd: u32,
    ie: u32,
    is: u32,
    /// Command-issue bits written while PxCMD.ST=0; qemu keeps them in cmd_issue and runs them
    /// once ST is enabled (Redox's ahcid writes PxCI before enabling ST).
    pending_ci: u32,
    /// Last command's write/read start time (diagnostic).
    last_cmd_ns: u128,
    last_cmd_op: u8,
    /// Last command's bytes transferred (diagnostic).
    last_cmd_bytes: u32,
    /// Last time this port raised its level INTx edge, for the re-assert throttle (see irq_actions).
    irq_last: Option<std::time::Instant>,
    /// True while the INTx line is asserted (EHYP_AHCI_LEVEL_IRQ level-semantics mode).
    irq_asserted: bool,
    /// True once a command has been issued since ST was set. CR/FR read 1 right after ST is
    /// programmed (AROS waits for that) but MUST clear once commands complete, or Windows'
    /// storahci polls PxCMD forever waiting for CR=0 and never sees the disk.
    cmd_seen: bool,
    /// True after SET FEATURES 0x10 (SMART ENABLE). qemu's cmd_smart refuses READ DATA/THRESH/LOG
    /// until SMART is enabled, so Windows' storahci enables SMART first and expects it to work.
    smart_enabled: bool,
    /// PxTFD shadow: (error << 8) | status, updated on every completion like qemu's
    /// ahci_write_fis_d2h / ahci_write_fis_pio. Reset value for a present disk is 0x130
    /// (qemu reset_port sets status = SEEK|WRERR = 0x30 and error = 1, then sends init D2H FIS).
    tfd: u32,
    /// True once the initial D2H Register FIS has been written after FIS receive was enabled
    /// (qemu AHCIDevice.init_d2h_sent). While false, enabling PxCMD.FRE sends that FIS and
    /// raises PxIS.DHRS, which storahci waits for before probing the device.
    init_d2h_sent: bool,
    /// qemu ahci_reset_port sets pr->sig = 0xFFFFFFFF and only ahci_init_d2h() (called when the
    /// FIS receive engine starts) replaces it with the real signature. So right after an HBA
    /// reset (GHC.HR), PxSIG reads 0xFFFFFFFF until the guest enables FRE.
    hr_sig_reset: bool,
    /// True between the two halves of an ATA software reset (SRST): the first H2D FIS with
    /// PxCI's C bit (cmd_fis[1]&0x80) clear and SRST (fis[15]&0x04) set enters the reset state,
    /// the second with SRST clear performs the port reset + D2H FIS (qemu `port_state`).
    srst_pending: bool,
}

impl Port {
    fn new(disk: Box<dyn Disk>, atapi: bool) -> Self {
        Port {
            disk: Some(disk),
            atapi,
            clb: 0,
            fb: 0,
            cmd: 0,
            ie: 0,
            is: 0,
            pending_ci: 0,
            last_cmd_ns: 0,
            last_cmd_op: 0,
            last_cmd_bytes: 0,
            irq_last: None,
            irq_asserted: false,
            cmd_seen: false,
            // qemu's ide_init() sets smart_enabled = 1 (hw/ide/core.c); storahci's first SDH
            // probe is SMART RETURN STATUS (0xB0/0xDA) and it treats an ABORT as "no SMART disk".
            smart_enabled: true,
            tfd: if atapi { 0x150 } else { 0x130 },
            init_d2h_sent: false,
            hr_sig_reset: false,
            srst_pending: false,
        }
    }

    fn empty(atapi: bool) -> Self {
        Port {
            disk: None,
            atapi,
            clb: 0,
            fb: 0,
            cmd: 0,
            ie: 0,
            is: 0,
            pending_ci: 0,
            last_cmd_ns: 0,
            last_cmd_op: 0,
            last_cmd_bytes: 0,
            irq_last: None,
            irq_asserted: false,
            cmd_seen: false,
            smart_enabled: true,
            tfd: 0x7f,
            init_d2h_sent: false,
            hr_sig_reset: false,
            srst_pending: false,
        }
    }

    /// The signature the guest reads from PxSIG: a hard disk reports 0x101, a CD-ROM 0xEB140101.
    fn sig(&self) -> u32 {
        if self.hr_sig_reset {
            0xFFFF_FFFF // qemu ahci_reset_port sets 0xFFFFFFFF until init D2H FIS
        } else if self.disk.is_none() {
            0 // no device attached: PxSIG reads 0 (qemu empty port)
        } else if self.atapi {
            SIG_ATAPI
        } else {
            SIG_ATA
        }
    }
}

pub struct Ahci {
    ghc: u32,
    gsi: u32,
    ports: Vec<Port>,
    // MSI capability (PCI cap id 0x05 at config 0x40). qemu's ich9-ahci exposes MSI and Haiku binds
    // it ("using MSI vector 24"); our INTx/IOAPIC path re-asserts a level on a KVM edge irqfd and a
    // completion could be lost, leaving AHCIPort::WaitForTransfer blocked on fResponseSem for the
    // full 20s (0x1312d00) timeout in a loop. Exposing MSI lets Haiku take the same edge-vector path
    // as qemu. Delivered via take_pending_msi -> Kvm::signal_msi (like the NVMe controller).
    msi_enabled: bool,
    msi_addr: u64,
    msi_data: u32,
    pending_msi: Option<(u64, u32)>,
    /// Interrupt fallback policy (`[irq]`): MSI and INTx are exposed/driven only when enabled.
    irq: crate::pci::IrqPolicy,
}

impl Ahci {
    /// One SATA port carrying the boot hard disk (the long-standing single-disk shape).
    pub fn new(gsi: u32, disk: Box<dyn Disk>) -> Self {
        Ahci::build(gsi, vec![Port::new(disk, false)])
    }

    /// A controller with no media attached (the device enumerates, the port reports no drive).
    pub fn new_empty(gsi: u32) -> Self {
        Ahci::build(gsi, vec![Port::empty(false)])
    }

    /// A hard disk on port 0 plus a SATAPI CD-ROM on port 1 — the shape a machine with both a target
    /// disk and an installer/live CD presents (qemu `ide-hd` + `ide-cd` on one AHCI controller).
    pub fn new_with_cdrom(gsi: u32, disk: Box<dyn Disk>, cdrom: Box<dyn Disk>) -> Self {
        Ahci::build(
            gsi,
            vec![Port::new(disk, false), Port::new(cdrom, true)],
        )
    }

    /// A CD-ROM alone on port 0 (a live CD with no target disk).
    pub fn new_cdrom(gsi: u32, cdrom: Box<dyn Disk>) -> Self {
        Ahci::build(gsi, vec![Port::new(cdrom, true)])
    }

    /// An arbitrary port list in port order: `(disk, is_atapi)`. Used for SATA disks followed by
    /// one or more SATAPI CD-ROMs (Windows media, macOS Recovery + install-state share).
    pub fn new_with_ports(gsi: u32, ports: Vec<(Box<dyn Disk>, bool)>) -> Self {
        Ahci::build(
            gsi,
            ports.into_iter().map(|(d, atapi)| Port::new(d, atapi)).collect(),
        )
    }

    fn build(gsi: u32, mut ports: Vec<Port>) -> Self {
        // qemu ich9-ahci exposes 6 ports (CAP.NP=5, PI=0x3f) with empty ports reporting no device.
        // Windows storahci compares PI against CAP.NP and rejected a 4-port PI=0xf HBA.
        while ports.len() < 6 {
            ports.push(Port::empty(false));
        }
        Ahci {
            ghc: 0,
            gsi,
            ports,
            msi_enabled: false,
            msi_addr: 0,
            msi_data: 0,
            pending_msi: None,
            irq: crate::pci::IrqPolicy::default(),
        }
    }

    fn port_index(offset: u64) -> Option<usize> {
        if offset < PORT_BASE {
            return None;
        }
        let idx = ((offset - PORT_BASE) / PORT_STRIDE) as usize;
        let within = (offset - PORT_BASE) % PORT_STRIDE;
        if within < 0x80 {
            Some(idx)
        } else {
            None
        }
    }

    /// Execute the command in slot `slot` of port `p` (identified by the bit written to PxCI). Reads
    /// the command table header + FIS from guest RAM, performs the ATA/ATAPI operation against the
    /// backing media via DMA over the PRDT, then writes a D2H register FIS to the received-FIS area
    /// and raises an interrupt.
    fn execute<M: GuestMem>(&mut self, p: usize, slot: u32, mem: &M) {
        let (clb, atapi) = match self.ports.get(p) {
            Some(port) => (port.clb, port.atapi),
            None => return,
        };
        if let Some(port) = self.ports.get_mut(p) {
            port.cmd_seen = true;
        }
        // Command header is 32 bytes per slot.
        let hdr_gpa = clb + (slot as u64) * 32;
        let mut hdr = [0u8; 32];
        if mem.read_bytes(hdr_gpa, &mut hdr).is_err() {
            self.complete(p, TFD_ERR, PX_IS_TFES);
            return;
        }
        let cfl = (hdr[0] & 0x1f) as usize; // command FIS length in dwords (min 5)
        let ctba = u64::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11], hdr[12], hdr[13], hdr[14], hdr[15]]);
        let cfis_gpa = ctba;
        let mut fis = [0u8; 64];
        let cfis_len = (cfl.max(5) * 4).min(64);
        let _ = mem.read_bytes(cfis_gpa, &mut fis[..cfis_len]);

        // qemu handle_reg_h2d_fis: a H2D FIS without the C (command) bit (fis[1] & 0x80) is NOT
        // an ATA command — it is the ATA software-reset (SRST) control FIS. illumos's
        // ahci_software_reset() sends two of them (SRST set, then clear) directly into slot 0
        // without registering ahciport_slot_pkts[0]. Treating the first as command 0x00 and
        // aborting it with PxIS.TFES triggered fatal error recovery on that null slot packet
        // (ahci_mop_commands -> ahci_add_doneq(NULL) -> #pf at 0xc8). Mirror qemu's SRST state
        // machine: first FIS enters RESET, second FIS (SRST clear) resets the device and sends
        // the signature D2H FIS + DHRS.
        if fis[1] & 0x80 == 0 {
            let srst = fis[15] & 0x04 != 0; // ATA_DEVCTL_SRST
            let was_pending = self.ports.get(p).map(|x| x.srst_pending).unwrap_or(false);
            if srst {
                if let Some(port) = self.ports.get_mut(p) {
                    port.srst_pending = true;
                    // qemu: opts & AHCI_CMD_CLR_BUSY clears the slot's PxCI bit on the SRST-set FIS.
                    port.pending_ci &= !(1u32 << slot);
                }
                tracing::debug!(port = p, "AHCI H2D SRST set");
            } else if was_pending {
                if let Some(port) = self.ports.get_mut(p) {
                    port.srst_pending = false;
                }
                tracing::debug!(port = p, "AHCI H2D SRST clear -> port reset + D2H");
                self.port_soft_reset(p, mem);
            }
            return;
        }

        let command = fis[2]; // ATA command byte in a H2D register FIS
        let cmd_t0_ns = dbg_ns();
        if let Some(port) = self.ports.get_mut(p) {
            port.last_cmd_ns = cmd_t0_ns;
            port.last_cmd_op = command;
        }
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

        // LBA48 is selected by the command opcode (the EXT commands), NOT by device bit6.
        // Device bit6 is the 28-bit "LBA mode" bit and Windows sets it (device=0xE0) on every
        // ordinary READ/WRITE DMA (0xC8/0xCA). Treating bit6 as LBA48 made count=0 on 0xCA mean
        // 65536 sectors instead of 256 (32 MiB per write instead of 128 KiB), which corrupted
        // the disk and made Setup crawl.
        let lba48 = matches!(command, 0x24 | 0x25 | 0x34 | 0x35 | 0xEA | 0x60 | 0x61);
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
        // ATA sector-count encoding: a count of 0 means 256 sectors for 28-bit commands and
        // 65536 sectors for 48-bit commands (ATA8-ACS 7.22). MEASURED (ReactOS 0.4.16): its
        // CmpLoadHiveThread reads each registry hive with READ DMA (0xC8) count=0 (256 sectors);
        // treating count=0 as "0 bytes" made the command complete with 0 bytes transferred, which
        // surfaced as `Failed to read the whole hive` -> STATUS_CANNOT_LOAD_REGISTRY_FILE
        // (bugcheck 0xC0000218). Same normalization qemu's ide/ahci core uses.
        let count: u32 = if lba48 {
            let c = (count_low as u32) | ((count_high as u32) << 8);
            if c == 0 { 65536 } else { c }
        } else {
            let c = count_low as u32;
            if c == 0 { 256 } else { c }
        };

        // PRDT starts at ctba + 0x80 (FIXED offset per AHCI 4.2.2), 16 bytes per entry.
        let prdt_gpa = ctba + 0x80u64;
        // AHCI 4.2.2: PRDTL (hdr[2..4]) is the NUMBER of PRDT entries (not 0-based). The old +1
        // read one entry past the table; for a SMART command whose PRDT was empty the bogus entry
        // pointed at address 0 with DBC=1 and dma_write failed, completing with PxIS.TFES.
        let prdt_len = ((hdr[2] as u16) | ((hdr[3] as u16) << 8)) as u64;
        if crate::envcfg::flag("EHYP_TRACE_ATAPI") && !atapi {
            let mut e0 = [0u8; 16];
            let _ = mem.read_bytes(prdt_gpa, &mut e0);
            eprintln!(
                "ATA_HDR port={} cmd={:#04x} hdr={:02x?} prdt_len={} prdt0={:02x?}",
                p, fis[2], &hdr[..20], prdt_len, e0
            );
        }

        let mut status = TFD_READY;
        // qemu ich9-ahci completion type (traced on Windows storahci):
        //   DMA commands (READ/WRITE DMA EXT 0x25/0x35, DMA 0xC8/0xCA, NCQ 0x60/0x61)
        //     -> Set Device Bits FIS, PxIS = 0x8 (SDBS)
        //   PIO commands (IDENTIFY 0xEC, READ/WRITE SECTORS 0x24/0x34, SMART 0xB0, FLUSH 0xEA,
        //     SET FEATURES 0xEF)
        //     -> PIO Setup FIS, PxIS = 0x3 (DHRS|PSS)
        //   ATAPI -> DHRS/PSS as before.
        // qemu ich9-ahci (hw/ide/ahci.c): a non-NCQ command completes via ahci_cmd_done() ->
        // ahci_write_fis_d2h(ad, true) which raises DHRS (bit 0). PSS (bit 1) is raised only when a
        // PIO data phase went through ahci_pio_transfer(). SDBS (bit 3) is NCQ-only
        // (ahci_write_fis_sdb). MEASURED: Windows AtaAtapiPassThru polls PxIS for DHRS after
        // READ DMA EXT (0x25); answering SDBS (0x8) made it spin forever and never issue the read.
        let mut is_dma = !atapi && matches!(command, 0x25 | 0x35 | 0xC8 | 0xCA | 0x60 | 0x61);
        let mut is = PX_IS_DHRS;
        let mut xfer: u32 = 0;
        // EHYP_AHCI_PSS / qemu semantics: a successful ATAPI command completes with a PIO Setup FIS
        // (PxIS.PSS set, FIS type 0x3D at received-FIS offset 0x20). MEASURED (ReactOS): its AHCI
        // driver waits for PSS / the PIO Setup FIS after IDENTIFY PACKET DEVICE and times out on
        // 0xa1 forever when only DHRS is set. AROS boots fine with PSS too.
        let mut atapi_pio_len: u32 = 0;
        if atapi {
            // For an ATAPI (packet) device the H2D FIS "LBA" bytes are NOT an LBA: lba_mid/lba_high
            // carry the PACKET byte-count limit and the rest are reserved. Printing the decoded `lba`
            // for these commands produced a constant, meaningless `lba=524288` (the byte limit 2048
            // spread across the FIS fields) that looked like an out-of-range sector number and caused
            // several rounds of "the CD read is broken" investigation. Print what the fields mean.
            let byte_count = ((fis[5] as u32) | ((fis[6] as u32) << 8)) as usize;
            tracing::debug!(
                port = p,
                cmd = format!("{:#04x}", command),
                atapi_bytes = byte_count,
                dma = fis[3] & 0x01 != 0,
                "AHCI ATAPI command"
            );
        } else {
            if crate::envcfg::flag("EHYP_TRACE_ATAPI") {
                eprintln!("ATA_CMD t={} port={} cmd={:#04x} lba={} count={} slot={}", dbg_ms(), p, command, lba, count, slot);
            }
            tracing::debug!(port = p, cmd = format!("{:#04x}", command), lba, count, "AHCI ATA command");
        }

        // The AHCI spec (4.2.2): PxCI is a per-port bitmap of command slots; PxSACT is the
        // NCQ tag bitmap. Windows' storahci reads PxCI back and waits for its bit to clear; we
        // complete synchronously, so 0 is correct. (Nothing to do here.)
        // ATA command logging for diagnostics (EHYP_TRACE_ATAPI), before the ATAPI branch.
        if crate::envcfg::flag("EHYP_TRACE_ATAPI") && !atapi {
            eprintln!("ATA_CMD t={} port={} cmd={:#04x} lba={} count={} slot={} fis={:02x?}", dbg_ms(), p, command, lba, count, slot, &fis[..20]);
        }
        if atapi {
            // A SATAPI device answers IDENTIFY PACKET DEVICE, then everything else arrives as the
            // PACKET command (0xA0) carrying a SCSI CDB in the command table's ACMD area (offset 0x40).
            match command {
                0xA1 => {
                    let data = identify_packet();
                    let prdt_cap = self.prdt_bytes(mem, prdt_gpa, prdt_len);
                    let ok = self.dma_write(mem, prdt_gpa, prdt_len, &data);
                    tracing::debug!(prdt_len, prdt_cap, ok, "AHCI 0xA1 identify packet");
                    if !ok {
                        status = TFD_READY | TFD_ERR;
                        is = PX_IS_TFES;
                    } else {
                        xfer = 512;
                        atapi_pio_len = 512;
                        is |= PX_IS_PSS;
                    }
                }
                0xA0 => {
                    // The ATAPI byte-count limit lives in the FIS (lba_mid/lba_high), not the PRDT.
                    let byte_limit = ((fis[5] as u32) | ((fis[6] as u32) << 8)) as usize;
                    // Bit 0 of the features byte is "DMA": set for the DMA-capable PACKET protocol.
                    // It decides how the transfer is paced (see cd_read).
                    let dma = fis[3] & 0x01 != 0;
                    // ATAPI DMA (features bit0=1) completes with DHRS only; the tail logic must not
                    // re-add PSS for it (it keys off `is_dma`).
                    is_dma = dma;
                    let mut cdb = [0u8; 16];
                    let _ = mem.read_bytes(ctba + 0x40, &mut cdb);
                    if crate::envcfg::flag("EHYP_TRACE_ATAPI") {
                        eprintln!("ATAPI_CDB t={} port={} op={:#04x} cdb={:02x?} limit={} dma={}", dbg_ms(), p, cdb[0], &cdb[..12], byte_limit, dma);
                    }
                    tracing::debug!(op = format!("{:02x?}", &cdb[..12]), byte_limit, dma, "ATAPI CDB");
                    match self.atapi_packet(p, cdb, byte_limit, dma, mem, prdt_gpa, prdt_len) {
                        Ok(n) => {
                            tracing::debug!(op = format!("{:#04x}", cdb[0]), n, limit = byte_limit, "ATAPI packet ok");
                            // EHYP_AHCI_PSS: also report PSS (PIO Setup FIS) on ATAPI completion, as
                            // qemu's ich9-ahci does (qemu trace: PxIS=0x3 = DHRS|PSS after ATAPI; ehyp
                            // gives 0x1). AROS's AHCI driver resets the controller after the last
                            // read; testing whether the missing PSS bit is why.
                            // qemu only raises PSS / writes a PIO Setup FIS when the command has a
                            // data phase (n > 0). MEASURED in qemu's ich9 trace: after a 0-byte
                            // ATAPI command (TEST UNIT READY, 0x00) PxIS reads 0x1 (DHRS only); after
                            // INQUIRY (36 bytes) PxIS reads 0x3 (DHRS|PSS). Marking PSS on the
                            // zero-length TUR made ReactOS's driver think its TUR had a data phase /
                            // got a bad PIO Setup FIS and retry TUR+REQUEST SENSE ~30,000 times.
                            // PSS / PIO Setup FIS belongs to PIO data phases only. A DMA
                            // ATAPI command (e.g. READ(10) with features bit0=1, which Windows
                            // storahci uses for SetupHost.exe and Install.wim) completes like
                            // qemu's ahci_dma_rw_buf path with DHRS only (PxIS=0x1). Setting PSS
                            // on DMA made Windows read the 16-bit PIO Setup FIS transfer count
                            // (which wraps for >64 KiB) and treat the DMA read as short -> WIM
                            // header parse failed with 0x8007000D.
                            if !dma && n > 0 {
                                is |= PX_IS_PSS;
                                atapi_pio_len = n as u32;
                            }
                            xfer = n as u32
                        }
                        Err(()) => {
                            if crate::envcfg::flag("EHYP_TRACE_ATAPI") {
                                eprintln!("ATAPI_ERR port={} op={:#04x} cdb={:02x?} limit={}", p, cdb[0], &cdb[..12], byte_limit);
                            }
                            tracing::debug!(op = format!("{:#04x}", cdb[0]), "ATAPI packet ERR");
                            status = TFD_READY | TFD_ERR;
                            is = PX_IS_TFES;
                        }
                    }
                }
                // SET FEATURES / FLUSH on a CD: succeed as a no-op (qemu's ide core accepts
                // them). Everything else — notably IDENTIFY DEVICE (0xEC) and the ATA disk
                // read/write commands — is INVALID on an ATAPI device and must ABORT with ERR.
                // MEASURED (illumos/Solaris SATA framework): it first sends IDENTIFY DEVICE
                // (0xEC) to every port and classifies a successful all-zero reply as an ATA disk
                // with word 49 (LBA) = 0, then loops forever on "SATA disk device at port 0 does
                // not support LBA" and never issues IDENTIFY PACKET DEVICE. qemu's ide-cd aborts
                // 0xEC, so illumos retries with 0xA1 and sees the CD-ROM.
                //
                // CRITICAL (illumos ahci.c): a failed ATA command is ONLY surfaced as
                // SATA_PKT_DEV_ERROR when PxIS.TFES is set (qemu's ahci_write_fis_d2h raises TFES
                // whenever status has ERR_STAT, and only raises DHRS otherwise). Returning DHRS
                // with ERR|ABRT in the D2H FIS makes illumos's ahci_mop_commands treat the slot as
                // SATA_PKT_COMPLETED with status 0x51, and sata_fetch_device_identify_data then
                // copies a zeroed 512-byte identify buffer and classifies the CD as an ATA disk
                // with capacity 0 -> the infinite "does not support LBA" loop. TFES routes it
                // through ahci_intr_fatal_error -> SATA_PKT_DEV_ERROR -> SATA_RETRY, and the sata
                // framework falls back to IDENTIFY PACKET DEVICE (0xA1) as intended.
                0xEF | 0xE7 | 0xEA => {
                    let _ = (feat_low, lba, count);
                }
                _ => {
                    tracing::debug!(port = p, cmd = format!("{:#04x}", command), "AHCI ATAPI invalid cmd -> ABRT");
                    status = TFD_READY | TFD_ERR | ERR_ABRT;
                    is = PX_IS_TFES;
                }
            }
        } else {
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
                0xEC => match self.ports.get(p).and_then(|x| x.disk.as_ref()) {
                    Some(d) => {
                        let data = identify_block(d.len());
                        if !self.dma_write(mem, prdt_gpa, prdt_len, &data) {
                            status = TFD_READY | TFD_ERR;
                            is = PX_IS_TFES;
                        } else {
                            xfer = 512;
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
                    match self.read_media(p, lba, SECTOR, bytes) {
                        Some(buf) => {
                            if !self.dma_write(mem, prdt_gpa, prdt_len, &buf) {
                                status = TFD_READY | TFD_ERR;
                                is = PX_IS_TFES;
                            } else {
                                xfer = bytes as u32;
                            }
                        }
                        None => {
                            status = TFD_READY | TFD_ERR;
                            is = PX_IS_TFES;
                        }
                    }
                }
                // WRITE DMA EXT (0x35) / WRITE SECTORS EXT (0x34) / WRITE DMA (0xCA) / WRITE SECTORS (0x30)
                0x35 | 0x34 | 0xCA | 0x30 => {
                    let bytes = count as u64 * SECTOR;
                    let mut buf = vec![0u8; bytes as usize];
                    if self.dma_read(mem, prdt_gpa, prdt_len, &mut buf) {
                        let wrote = match self.ports.get_mut(p).and_then(|x| x.disk.as_mut()) {
                            Some(d) => d.write_at(&buf, lba * SECTOR).is_ok(),
                            None => false,
                        };
                        if wrote {
                            xfer = bytes as u32;
                        } else {
                            status = TFD_READY | TFD_ERR;
                            is = PX_IS_TFES;
                        }
                    } else {
                        status = TFD_READY | TFD_ERR;
                        is = PX_IS_TFES;
                    }
                }
                // SMART READ DATA (0xB0 with feature 0xD0): return a valid 512-byte SMART data
                // block (zeros with a valid checksum). Windows storahci probes SMART at init; a
                // success status with ZERO bytes transferred (what the generic branch below did)
                // leaves its command state stuck and the disk never appears to Setup.
                0xB0 => {
                    // SMART, matching qemu's cmd_smart() (hw/ide/core.c + ide-internal.h):
                    //   feature 0xD8 SMART_ENABLE          -> set smart_enabled, no data, OK
                    //   feature 0xD9 SMART_DISABLE         -> clear smart_enabled, no data, OK
                    //   feature 0xD0 SMART_READ_DATA       -> 512-byte data-in
                    //   feature 0xD1 SMART_READ_THRESH     -> 512-byte data-in
                    //   feature 0xD2 SMART_ATTR_AUTOSAVE   -> sector 0x00/0xF1 OK, else ABORT, no data
                    //   feature 0xD5 SMART_READ_LOG        -> sector 0x01/0x06 -> data-in, else ABORT
                    //   feature 0xD4 SMART_EXECUTE_OFFLINE -> sector 0/1/2 OK, else ABORT, no data
                    //   feature 0xDA SMART_STATUS          -> no data, OK
                    //   feature 0xD3 / 0xD6 / others        -> ABORT (error ABRT=0x04)
                    // Preconditions (qemu): lcyl=0x4F, hcyl=0xC2, and SMART enabled (or ENABLE itself).
                    // MEASURED (Windows storahci 2nd probe): sending 0xD8 and getting ABRT made the
                    // driver abort the disk probe; 0xD8 must SUCCEED and enable SMART.
                    let smart_sig = lba1 == 0x4f && lba2 == 0xc2;
                    let smart_on = self.ports.get(p).map(|x| x.smart_enabled).unwrap_or(false);
                    let abort = || (TFD_READY | TFD_ERR | ERR_ABRT, PX_IS_DHRS);
                    if !smart_sig || (!smart_on && feat_low != 0xD8) {
                        let (st, i) = abort();
                        status = st;
                        is = i;
                    } else {
                        let mut data_out = false;
                        let mut data = vec![0u8; 512];
                        match feat_low {
                            0xD8 => {
                                if let Some(port) = self.ports.get_mut(p) {
                                    port.smart_enabled = true;
                                }
                            }
                            0xD9 => {
                                if let Some(port) = self.ports.get_mut(p) {
                                    port.smart_enabled = false;
                                }
                            }
                            0xD0 | 0xD1 => {
                                data[0] = 0x01; // revision
                                data_out = true;
                            }
                            0xD2 => {
                                if lba0 != 0x00 && lba0 != 0xF1 {
                                    let (st, i) = abort();
                                    status = st;
                                    is = i;
                                }
                            }
                            0xD5 => {
                                if lba0 == 0x01 || lba0 == 0x06 {
                                    data[0] = 0x01;
                                    data_out = true;
                                } else {
                                    let (st, i) = abort();
                                    status = st;
                                    is = i;
                                }
                            }
                            0xD4 => {
                                if !matches!(lba0, 0x00 | 0x01 | 0x02) {
                                    let (st, i) = abort();
                                    status = st;
                                    is = i;
                                }
                            }
                            0xDA => {} // SMART RETURN STATUS: no data
                            _ => {
                                let (st, i) = abort();
                                status = st;
                                is = i;
                            }
                        }
                        if data_out {
                            let mut sum: u16 = 0;
                            for i in (0..510).step_by(2) {
                                sum = sum.wrapping_add(u16::from_le_bytes([data[i], data[i + 1]]));
                            }
                            let ck = 0u16.wrapping_sub(sum).to_le_bytes();
                            data[510] = ck[0];
                            data[511] = ck[1];
                            let ok = if prdt_len == 0 {
                                false
                            } else {
                                self.dma_write(mem, prdt_gpa, prdt_len, &data)
                            };
                            if !ok {
                                let (st, i) = abort();
                                status = st;
                                is = i;
                            } else {
                                xfer = 512;
                            }
                        }
                    }
                }
                // SET FEATURES (0xEF): track SMART enable (feature 0x10) and write cache (0x02/0x82).
                // ACK the rest like qemu's cmd_set_features().
                0xEF => {
                    if let Some(port) = self.ports.get_mut(p) {
                        match feat_low {
                            0x10 => port.smart_enabled = true,
                            0xD8 | 0xAA | 0x02 | 0x82 | 0x03 => {}
                            _ => {}
                        }
                    }
                }
                // FLUSH CACHE (0xE7 / 0xEA) and everything else: succeed as a no-op.
                _ => {
                    if let Some(d) = self.ports.get_mut(p).and_then(|x| x.disk.as_mut()) {
                        let _ = d.sync();
                    }
                    let _ = PX_IS_DPS;
                }
            }
        }

        // PSS (PIO Setup FIS) is raised by qemu's ahci_pio_transfer() only for PIO data phases
        // (READ SECTORS 0x24, IDENTIFY 0xEC, SMART 0xB0, ATAPI data). A DMA command (0x25/0x35)
        // completes with DHRS alone (PxIS=0x1).
        if xfer > 0 && !is_dma && is & PX_IS_DHRS != 0 && is & PX_IS_PSS == 0 {
            is |= PX_IS_PSS;
        }
        if let Some(port) = self.ports.get_mut(p) {
            port.last_cmd_bytes = xfer;
        }
        self.complete(p, status, is);
        // qemu ahci_clear_cmd_issue: PxCI bit clears only when the command finished without
        // ERR_STAT (and without BSY/DRQ). A failed command keeps its PxCI bit set so the guest's
        // fatal-error recovery can still identify the slot as outstanding.
        if status & TFD_ERR == 0 {
            if let Some(port) = self.ports.get_mut(p) {
                port.pending_ci &= !(1u32 << slot);
            }
        }
        // Write PRDBC (bytes transferred) into the command header (offset 4). NetBSD/OpenBSD-style
        // AHCI drivers set AT_XFDONE from cmdh_prdbc != 0; leaving it 0 makes an IDENTIFY look like it
        // transferred nothing, so the drive's identify data is discarded ("wd0: IDENTIFY failed").
        if xfer > 0 {
            let mut pr = [0u8; 4];
            pr.copy_from_slice(&xfer.to_le_bytes());
            let _ = mem.write_bytes(hdr_gpa + 4, &pr);
        }
        // Received FIS structure (AHCI 1.3, section 4.2.1) layout relative to PxFB:
        //   0x00 DMA Setup FIS
        //   0x20 PIO Setup FIS (type 0x3D) - status at +0x22, transfer count at +0x30
        //   0x40 D2H Register FIS (type 0x34) - status at +0x42 (the byte SeaBIOS reads via 0x42(edi))
        //   0x58 Set Device Bits FIS
        // MEASURED: we used to write the D2H FIS at offset 0x00 (the DMA Setup slot) and never wrote
        // a PIO Setup FIS, so ReactOS's driver (which waits for PIO Setup/PSS after IDENTIFY PACKET)
        // timed out on 0xa1 forever.
        let fb = self.ports.get(p).map(|x| x.fb).unwrap_or(0);
        let port_atapi = self.ports.get(p).map(|x| x.atapi).unwrap_or(false);
        if fb != 0 {
            // Register bytes of the "device": for a SATAPI CD-ROM the signature is
            // sector=1, lcyl=0x14, hcyl=0xeb, nsector=1 (= PxSIG 0xEB140101).
            // MEASURED (ReactOS Uniata): after the SRST command it computes the device signature
            // from the D2H FIS as (R[6]<<24)|(R[5]<<16)|(R[4]<<8)|R[12]; with those fields left 0
            // it saw signature 0x0000 (ATA) instead of 0xeb14 (ATAPI), misclassified the CD-ROM and
            // then polled IDENTIFY PACKET DEVICE (0xa1) forever.
            let (r4, r5, r6, r7, r12) = if port_atapi {
                (0x01u8, 0x14u8, 0xebu8, 0xa0u8, 0x01u8)
            } else {
                (lba0, lba1, lba2, device | 0x40, 0x01u8)
            };
            let mut rfis = [0u8; 0x60];
            // PIO Setup FIS (0x20) for every PIO data phase: ATAPI (0xA1/0xA0 with data) AND ATA
            // PIO data-in commands (IDENTIFY 0xEC, READ SECTORS 0x24, SMART 0xB0). Windows storahci
            // treats PxIS.PSS as "read the PIO Setup FIS for the transfer count"; a PSS with a zeroed
            // FIS made it think nothing was transferred and retry the same READ SECTORS forever.
            let pio_len = if is & PX_IS_PSS != 0 && xfer > 0 { xfer } else { atapi_pio_len };
            if pio_len > 0 {
                let f = &mut rfis[0x20..0x40];
                f[0] = 0x5F; // FIS type: PIO Setup (AHCI 1.3: 0x5F; 0x3D was wrong and storahci ignored it)
                f[1] = 1 << 6; // interrupt bit (I)
                f[2] = (status & 0xff) as u8; // status
                f[3] = ((status >> 8) & 0xff) as u8; // error (qemu: ABRT=0x04 on abort)
                f[4] = r4; // sector / lba low
                f[5] = r5; // lcyl
                f[6] = r6; // hcyl
                f[7] = r7; // select / device
                f[12] = r12; // nsector
                f[15] = (status & 0xff) as u8; // E_Status
                f[16] = (pio_len & 0xff) as u8; // transfer count lo
                f[17] = ((pio_len >> 8) & 0xff) as u8; // transfer count hi
            }
            if is & PX_IS_SDBS != 0 {
                // Set Device Bits FIS (0x58): type 0xA1, I=1, status byte, error byte.
                let b = &mut rfis[0x58..0x60];
                b[0] = 0xA1;
                b[1] = 1 << 6;
                b[2] = (status & 0xff) as u8;
                b[3] = if status & TFD_ERR != 0 { 0x01 } else { 0x00 };
                b[4] = 0;
                b[5] = 0;
            }
            let d = &mut rfis[0x40..0x60];
            d[0] = 0x34; // FIS type: D2H register
            d[1] = 1 << 6; // interrupt bit
            d[2] = (status & 0xff) as u8; // STATUS (offset 0x42)
            d[3] = ((status >> 8) & 0xff) as u8; // ERROR
            d[4] = r4;
            d[5] = r5;
            d[6] = r6;
            d[7] = r7;
            d[12] = r12;
            let _ = mem.write_bytes(fb, &rfis);
        }
    }

    /// Read `bytes` of media starting at block `lba`, where one block is `block` bytes. The CD path
    /// uses 2048-byte blocks. Returns None on a host I/O error.
    fn read_media(&mut self, p: usize, lba: u64, block: u64, bytes: u64) -> Option<Vec<u8>> {
        let mut buf = vec![0u8; bytes as usize];
        match self.ports.get_mut(p).and_then(|x| x.disk.as_mut()) {
            Some(d) => d.read_at(&mut buf, lba * block).ok()?,
            None => return None,
        }
        Some(buf)
    }

    /// Serve one SCSI CDB arriving in an ATAPI PACKET command. Returns the number of bytes transferred
    /// (for PRDBC), or Err to complete the command with an error status.
    fn atapi_packet<M: GuestMem>(
        &mut self,
        p: usize,
        cdb: [u8; 16],
        byte_limit: usize,
        dma: bool,
        mem: &M,
        prdt_gpa: u64,
        prdt_len: u64,
    ) -> Result<usize, ()> {
        let be32 = |b: &[u8]| u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
        let be16 = |b: &[u8]| u16::from_be_bytes([b[0], b[1]]);
        let cd_blocks = |ahci: &Self| -> u64 {
            ahci.ports
                .get(p)
                .and_then(|port| port.disk.as_ref().filter(|_| port.atapi))
                .map(|d| d.len() / CD_SECTOR)
                .unwrap_or(0)
        };
        match cdb[0] {
            // INQUIRY: a 36-byte standard response with peripheral device type 0x05 (CD-ROM), which is
            // exactly what scsi_drive_setup() reads to classify the drive as a CD.
            0x12 => {
                let alloc = be16(&cdb[3..5]) as usize;
                let mut d = vec![0u8; 36];
                d[0] = 0x05; // PDT: CD-ROM
                d[1] = 0x80; // removable
                d[2] = 0x02; // SCSI-2
                d[3] = 0x02; // response data format
                d[4] = 31; // additional length
                d[8..16].copy_from_slice(b"QEMU    ");
                d[16..32].copy_from_slice(b"QEMU DVD-ROM    ");
                d[32..36].copy_from_slice(b"2.5+");
                let n = alloc.clamp(36, d.len());
                if !self.dma_write(mem, prdt_gpa, prdt_len, &d[..n]) {
                    return Err(());
                }
                Ok(n)
            }
            // TEST UNIT READY: no data, always ready.
            0x00 => Ok(0),
            // REQUEST SENSE: qemu's cmd_request_sense reply: fixed-format sense header
            //   [0] = 0x70 | 0x80 (current error, valid), [2] = sense key, [7] = 10,
            //   [12] = ASC; transfer min(18, cdb[4]).
            // MEASURED (ReactOS): with an all-zero 18-byte reply the AHCI driver looped
            // REQUEST SENSE/TEST UNIT READY ~26,000 times per boot instead of proceeding.
            0x03 => {
                let mut d = [0u8; 18];
                d[0] = 0x70 | 0x80;
                d[7] = 10;
                let max_len = cdb[4] as usize;
                let n = if max_len == 0 { d.len() } else { max_len.min(d.len()) };
                if !self.dma_write(mem, prdt_gpa, prdt_len, &d[..n]) {
                    return Err(());
                }
                Ok(n)
            }
            // READ CAPACITY(10): last LBA and 2048-byte block size, big-endian.
            0x25 => {
                let blocks = self
                    .ports
                    .get(p)
                    .and_then(|port| port.disk.as_ref().filter(|_| port.atapi))
                    .map(|d| d.len() / CD_SECTOR)
                    .unwrap_or(0);
                let last = blocks.saturating_sub(1).min(u32::MAX as u64) as u32;
                let mut d = [0u8; 8];
                d[0..4].copy_from_slice(&last.to_be_bytes());
                d[4..8].copy_from_slice(&(CD_SECTOR as u32).to_be_bytes());
                if !self.dma_write(mem, prdt_gpa, prdt_len, &d) {
                    return Err(());
                }
                Ok(8)
            }
            // SERVICE ACTION IN(16) / READ CAPACITY(16): 32 bytes, last LBA and block size.
            0x9E => {
                let blocks = self
                    .ports
                    .get(p)
                    .and_then(|port| port.disk.as_ref().filter(|_| port.atapi))
                    .map(|d| d.len() / CD_SECTOR)
                    .unwrap_or(0);
                let last = blocks.saturating_sub(1);
                let mut d = [0u8; 32];
                d[0..8].copy_from_slice(&last.to_be_bytes());
                d[8..12].copy_from_slice(&(CD_SECTOR as u32).to_be_bytes());
                if !self.dma_write(mem, prdt_gpa, prdt_len, &d) {
                    return Err(());
                }
                Ok(32)
            }
            // MODE SENSE(6)/(10): a short header with no pages. Enough for a probe to succeed.
            0x1A => {
                let d = [0u8; 4];
                if !self.dma_write(mem, prdt_gpa, prdt_len, &d) {
                    return Err(());
                }
                Ok(4)
            }
            0x5A => {
                let d = [0u8; 8];
                if !self.dma_write(mem, prdt_gpa, prdt_len, &d) {
                    return Err(());
                }
                Ok(8)
            }
            // READ TOC/PMA/ATIP (0x43): AROS's bootloader issues this right after loading the
            // El Torito image and uses the reply to decide whether the medium is bootable (qemu
            // answers it; the ATAPI trace on qemu shows cmd 0x43 x5 after READ(10) LBA 99414).
            // Reply per SCSI/MMC READ TOC format 0x00 (or 0x01): 2-byte TOC data length (BE),
            // then one 8-byte descriptor for track 0xAA (lead-out) and/or the single data track 1.
            // Also cover format 0x02 (full TOC) by returning the same minimal descriptor list.
            0x43 => {
                // READ TOC/PMA/ATIP, MMC-6 / SPC. AROS's ATA driver sends format 0 twice: first with
                // allocation length 4 to read the TOC data length, then with 0x1a for the whole TOC.
                // Format 0/1 layout: [data length u16 BE][first track][last track][8-byte descriptors],
                // where the data length counts everything after the length field (first/last + descs).
                // Each descriptor: [reserved=0][control<<4|ADR=1][TNO=0][POINT][address u32].
                // The old reply omitted the first/last track header bytes, misaligning AROS's parser
                // so it retried the probe every 3 s forever.
                let msf = cdb[1] & 0x02 != 0;
                let fmt = cdb[2] & 0x0f;
                let blocks = self
                    .ports
                    .get(p)
                    .and_then(|port| port.disk.as_ref().filter(|_| port.atapi))
                    .map(|d| d.len() / CD_SECTOR)
                    .unwrap_or(0);
                let addr = |lba: u64| -> [u8; 4] {
                    if msf {
                        // MSF counts from 00:02:00 (2 s = 150 frames lead-in), like qemu's lba_to_msf.
                        let f = lba + 150;
                        let m = f / (60 * 75);
                        let sec = (f / 75) % 60;
                        let fr = f % 75;
                        [0, m as u8, sec as u8, fr as u8]
                    } else {
                        let l = lba as u32;
                        [((l >> 24) & 0xff) as u8, ((l >> 16) & 0xff) as u8, ((l >> 8) & 0xff) as u8, (l & 0xff) as u8]
                    }
                };
                let mut d: Vec<u8> = Vec::new();
                // MMC descriptor control byte: ADR (high nibble) = 1, CONTROL (low nibble) = 4
                // (data track). I previously had the nibbles swapped (0x41 = ADR 4, control 1
                // audio), so AROS parsed the TOC as an audio disc and mis-read the filesystem.
                const DESC_ADR_CTRL: u8 = 0x14;
                if fmt == 0x01 {
                    // multi-session TOC (qemu cmd_read_toc_pma_atip case 1): 12 bytes, only a
                    // single session defined. AROS sends this after two format-0 queries and
                    // then expects the short 12-byte reply; answering with a format-0 descriptor
                    // list made its parser fail and it retried the probe every 3 s forever.
                    d = vec![0u8; 12];
                    d[1] = 0x0a;
                    d[2] = 0x01;
                    d[3] = 0x01;
                } else if fmt == 0x02 {
                    // full TOC: header [len u16][first session][last session], 11-byte descriptors
                    let mut body: Vec<u8> = Vec::new();
                    let add = |body: &mut Vec<u8>, nr: u8, adr: [u8; 4]| {
                        body.push(1); // session
                        body.push(DESC_ADR_CTRL); // ADR=1, control=4 (data)
                        body.push(0); // TNO
                        body.push(nr); // POINT
                        body.extend_from_slice(&[adr[0], adr[1], adr[2], 0]); // MIN/SEC/FRAME/ZERO
                        body.extend_from_slice(&[adr[0], adr[1], adr[2]]); // PMIN/PSEC/PFRAME
                    };
                    add(&mut body, 0x01, addr(0));
                    add(&mut body, 0xAA, addr(blocks));
                    let total = body.len() + 2;
                    d.extend_from_slice(&(total as u16).to_be_bytes());
                    d.push(1); // first session
                    d.push(1); // last session
                    d.extend_from_slice(&body);
                } else {
                    // format 0/1: header [len u16][first track][last track] + 8-byte descriptors
                    let mut descs: Vec<u8> = Vec::new();
                    for (nr, lba) in [(0x01u8, 0u64), (0xAAu8, blocks)] {
                        descs.push(0); // reserved
                        descs.push(DESC_ADR_CTRL); // ADR=1, control=4 (data)
                        descs.push(0); // TNO
                        descs.push(nr); // POINT
                        descs.extend_from_slice(&addr(lba));
                    }
                    let len = 2 + descs.len();
                    d.extend_from_slice(&(len as u16).to_be_bytes());
                    d.push(1); // first track
                    d.push(1); // last track
                    d.extend_from_slice(&descs);
                }
                let alloc = be16(&cdb[7..9]) as usize;
                let mut n = d.len();
                if alloc != 0 && alloc < n {
                    n = alloc;
                }
                if !self.dma_write(mem, prdt_gpa, prdt_len, &d[..n]) {
                    return Err(());
                }
                Ok(n)
            }

            // GET CONFIGURATION (0x46): MMC feature/profile query. Windows' CD-ROM class
            // driver asks for this before deciding CD vs DVD; qemu answers with the current
            // profile (DVD-ROM when the image exceeds CD_MAX_SECTORS) plus the DVD-ROM and
            // CD-ROM profile descriptors. Returning 0 bytes (the old fallthrough) made Windows
            // classify the Windows 11 ISO as a plain CD. It then used the 32-bit ISO9660/Joliet
            // directory size for install.wim (2,573,664,841, the low 32 bits of 6,868,632,137),
            // which is smaller than the WIM XML resource offset 6,868,603,367 -> wimgapi
            // "ReadWimHeader: invalid offset/size" -> Setup error 0x8007000D - 0x4002C.
            0x46 => {
                if cdb[2] != 0 || cdb[3] != 0 {
                    return Err(());
                }
                let max_len = (be16(&cdb[7..9]) as usize).min(512);
                let blocks = cd_blocks(self);
                let is_dvd = blocks > 360_000; // CD_MAX_SECTORS (1,440,000 512B sectors)
                let mut d = vec![0u8; 20];
                let current: u16 = if blocks == 0 {
                    0
                } else if is_dvd {
                    0x0010 // MMC_PROFILE_DVD_ROM
                } else {
                    0x0008 // MMC_PROFILE_CD_ROM
                };
                d[6..8].copy_from_slice(&current.to_be_bytes());
                d[10] = 0x03; // persistent and current
                d[12..14].copy_from_slice(&0x0010u16.to_be_bytes());
                d[14] = u8::from(current == 0x0010);
                d[16..18].copy_from_slice(&0x0008u16.to_be_bytes());
                d[18] = u8::from(current == 0x0008);
                d[11] = 8; // additional length: two profiles
                d[0..4].copy_from_slice(&16u32.to_be_bytes()); // len - 4
                let n = d.len().min(max_len);
                if !self.dma_write(mem, prdt_gpa, prdt_len, &d[..n]) {
                    return Err(());
                }
                Ok(n)
            }
            // READ DISC INFORMATION (0x51): 34-byte MMC reply. qemu answers windows' probe
            // here (old code returned 0 bytes, leaving the drive looking like a bare CD).
            0x51 => {
                let ty = cdb[1] & 7;
                if ty != 0 {
                    return Err(());
                }
                let max_len = be16(&cdb[7..9]) as usize;
                let mut d = vec![0u8; 34];
                d[1] = 32;
                d[2] = 0x0e; // last session complete, disc finalized
                d[3] = 1; // first track
                d[4] = 1; // number of sessions
                d[5] = 1; // first track of last session
                d[6] = 1; // last track of last session
                d[7] = 0x20; // unrestricted use
                d[8] = 0x00; // CD-ROM or DVD-ROM
                let n = d.len().min(max_len);
                if !self.dma_write(mem, prdt_gpa, prdt_len, &d[..n]) {
                    return Err(());
                }
                Ok(n)
            }
            // READ DVD STRUCTURE (0xAD): format 0 is what Windows reads to get the 64-bit
            // media size and the DVD-ROM layer info. qemu returns 2048+4 bytes with the last
            // sector in bytes 12..20. Without this, Windows fell back to CDFS (32-bit size).
            0xAD => {
                let media = cdb[1];
                let format = cdb[7];
                let max_len = be16(&cdb[8..10]) as usize;
                let blocks = cd_blocks(self);
                let is_cd = blocks > 0 && blocks <= 360_000;
                if format < 0xff && (is_cd || blocks == 0) {
                    return Err(());
                }
                if media != 0 {
                    return Err(());
                }
                let (d, len): (Vec<u8>, usize) = match format {
                    0x00 => {
                        let mut v = vec![0u8; 2052];
                        v[4] = 1; // DVD-ROM
                        v[5] = 0x0f; // 120mm disc
                        v[6] = 1; // one layer, read-only
                        let last = blocks.saturating_sub(1).min(u32::MAX as u64) as u32;
                        v[0..2].copy_from_slice(&(2048u16 + 2).to_be_bytes());
                        v[12..16].copy_from_slice(&last.to_be_bytes());
                        v[16..20].copy_from_slice(&last.to_be_bytes());
                        (v, 2052)
                    }
                    0x01 => {
                        let mut v = vec![0u8; 8];
                        v[0..2].copy_from_slice(&6u16.to_be_bytes());
                        (v, 8)
                    }
                    0x04 => {
                        let mut v = vec![0u8; 2052];
                        v[0..2].copy_from_slice(&(2048u16 + 2).to_be_bytes());
                        (v, 2052)
                    }
                    0xff => {
                        let mut v = vec![0u8; 20];
                        v[4] = 0x00; // physical format
                        v[5] = 0x40; // not writable, readable
                        v[6..8].copy_from_slice(&2052u16.to_be_bytes());
                        v[8] = 0x01;
                        v[9] = 0x40;
                        v[10..12].copy_from_slice(&8u16.to_be_bytes());
                        v[12] = 0x03;
                        v[13] = 0x40;
                        v[14..16].copy_from_slice(&192u16.to_be_bytes());
                        v[16] = 0x04;
                        v[17] = 0x40;
                        v[18..20].copy_from_slice(&2052u16.to_be_bytes());
                        v[0..2].copy_from_slice(&18u16.to_be_bytes());
                        (v, 20)
                    }
                    _ => return Err(()),
                };
                let n = len.min(max_len);
                if !self.dma_write(mem, prdt_gpa, prdt_len, &d[..n]) {
                    return Err(());
                }
                Ok(n)
            }
            // GET EVENT STATUS NOTIFICATION (0x4A): polling media status. qemu answers
            // "media present" for the media class; old fallthrough returned 0 bytes.
            0x4A => {
                let polled = cdb[1] & 1 != 0;
                if !polled {
                    return Err(());
                }
                let class = cdb[4];
                let max_len = be16(&cdb[7..9]) as usize;
                let blocks = cd_blocks(self);
                let mut d = vec![0u8; 8];
                d[3] = 1 << 4; // supported_events: GESN_MEDIA
                if class & (1 << 4) != 0 {
                    d[2] = 1 << 4; // notification_class: GESN_MEDIA
                    d[4] = 0; // MEC_NO_CHANGE
                    d[5] = if blocks > 0 { 2 } else { 1 }; // MS_MEDIA_PRESENT / MS_TRAY_OPEN
                } else {
                    d[2] = 0x80; // no event available
                }
                d[0..2].copy_from_slice(&4u16.to_be_bytes()); // used_len(8) - 4
                let n = d.len().min(max_len);
                if !self.dma_write(mem, prdt_gpa, prdt_len, &d[..n]) {
                    return Err(());
                }
                Ok(n)
            }
            // READ(10): lba at 2..6, block count at 7..9.
            0x28 => {
                let lba = be32(&cdb[2..6]) as u64;
                let n = be16(&cdb[7..9]) as u64;
                self.cd_read(p, lba, n, byte_limit, dma, mem, prdt_gpa, prdt_len)
            }
            // READ(12): lba at 2..6, block count at 6..10.
            0xA8 => {
                let lba = be32(&cdb[2..6]) as u64;
                let n = be32(&cdb[6..10]) as u64;
                self.cd_read(p, lba, n, byte_limit, dma, mem, prdt_gpa, prdt_len)
            }
            // START STOP UNIT / PREVENT ALLOW MEDIUM REMOVAL / READ TOC / everything else: succeed with
            // no data. A boot loader only needs the reads above; answering these keeps probes happy.
            _ => Ok(0),
        }
    }

    fn cd_read<M: GuestMem>(
        &mut self,
        p: usize,
        lba: u64,
        blocks: u64,
        byte_limit: usize,
        dma: bool,
        mem: &M,
        prdt_gpa: u64,
        prdt_len: u64,
    ) -> Result<usize, ()> {
        // ATAPI PACING: a real device transfers at most `byte_limit` bytes per PACKET command (the
        // byte-count limit in the H2D FIS), then raises DRQ and waits. It does NOT dump the whole CDB
        // request in one go. Reporting more than the limit is a protocol violation that corrupts the
        // consumer's buffer arithmetic — MEASURED with AROS: it asked for 16 blocks with limit=2048
        // and we answered n=32768, after which its loader gave up with "Waiting for bootable media"
        // even though every byte it read was correct.
        //
        // SeaBIOS also sets limit=2048 while asking for 32 blocks; it issues the reads as a PRDT with
        // a large buffer and consumes whatever arrives, so honouring the limit is safe for it too.
        let mut bytes = (blocks * CD_SECTOR) as usize;
        // EHYP_ATAPI_LIMIT_DMA: honour the byte-count limit in DMA mode too. MEASURED with AROS:
        // its AHCI driver issues READ(10) with count=10 and a 2048-byte PACKET limit; we answer
        // n=20480 and AROS's loader stops issuing commands after that (never sends TEST UNIT READY
        // / READ TOC) and halts at "Waiting for bootable media". A real ATAPI device transfers at
        // most byte_limit bytes per PACKET command.
        // ATAPI byte-count limit: 0 and 0xFFFE/0xFFFF mean "no limit" (OVMF's AtaAtapiPassThru
        // sends 0xFFFE when it wants a whole READ(10) of e.g. 503 blocks in one PACKET; truncating
        // that to 64 KiB made BOOTX64.EFI load short -> BdsDxe "Unsupported").
        // The ATAPI byte-count limit is honoured by qemu only to PACE PIO transfers: qemu's
        // ide_atapi_cmd_reply_end() sends `byte_count_limit` bytes per DRQ and the guest keeps
        // reading the rest of the same PACKET command. This model completes the whole PACKET in
        // one shot and reports the total via PRDBC, so truncating the transfer to byte_limit
        // drops data the guest believes it received. MEASURED (Windows 11 Setup):
        //   * SetupHost.exe (last 59 blocks, dma=true, byte_limit=55296): truncation made Setup's
        //     own SetupHost.exe hash check fail -> EarlyF6DriverInstall found no install media ->
        //     UnattendDriverInstall never loaded $WinPEDriver$\viostor.
        //   * Install.wim (512-block PIO reads, byte_limit=65534): Windows advanced LBA by 512
        //     blocks while only 65534 bytes arrived -> LogWimInfo failed with 0x8007000D.
        // Transfer the CDB's full block count (bounded by the PRDT), as a one-shot device.
        let _ = (byte_limit, dma);
        let prdt_cap = self.prdt_bytes(mem, prdt_gpa, prdt_len);
        if prdt_cap != 0 && prdt_cap < bytes {
            bytes = prdt_cap;
        }
        // DIAGNOSTIC (EHYP_TRACE_ATAPI): print the PRDT entries and the final transfer size for
        // every multi-block ATAPI read (AROS's loader stalls after READ(10) LBA=99414 nb=10).
        if crate::envcfg::flag("EHYP_TRACE_ATAPI") {
            let mut desc = String::new();
            for i in 0..prdt_len.min(16) {
                let e_gpa = prdt_gpa + i * 16;
                let mut e = [0u8; 16];
                if mem.read_bytes(e_gpa, &mut e).is_err() {
                    break;
                }
                let dba = u64::from_le_bytes([e[0], e[1], e[2], e[3], e[4], e[5], e[6], e[7]]);
                let dbc = (u32::from_le_bytes([e[12], e[13], e[14], e[15]]) & 0x3f_ffff) as usize + 1;
                desc.push_str(&format!(" [{}]dba={:#x} dbc={:#x}", i, dba, dbc));
            }
            if blocks > 1 {
                eprintln!(
                    "ATAPI_READ t={} lba={} blocks={} byte_limit={} dma={} prdt_len={} prdt_cap={} bytes={}{}",
                    dbg_ms(), lba, blocks, byte_limit, dma, prdt_len, prdt_cap, bytes, desc
                );
            }
        }
        if bytes == 0 {
            return Ok(0);
        }
        let buf = match self.ports.get_mut(p).and_then(|x| {
            if x.atapi { x.disk.as_mut() } else { None }
        }) {
            Some(d) => {
                let mut b = vec![0u8; bytes];
                if let Err(e) = d.read_at(&mut b, lba * CD_SECTOR) {
                    if crate::envcfg::flag("EHYP_TRACE_ATAPI") {
                        eprintln!("ATAPI_READERR port={} lba={} bytes={} err={}", p, lba, bytes, e);
                    }
                    return Err(());
                }
                b
            }
            None => return Err(()),
        };
        if !self.dma_write(mem, prdt_gpa, prdt_len, &buf) {
            return Err(());
        }
        if crate::envcfg::flag("EHYP_TRACE_ATAPI_VERIFY") {
            // Full readback: walk the PRDT the same way dma_write did and compare EVERY byte of the
            // transfer against what the guest sees (detects partial/high-RAM GPA mis-writes that a
            // 16-byte prefix check would miss).
            let mut off = 0usize;
            let mut mismatch = 0usize;
            let mut first_bad: Option<(usize, u8, u8)> = None;
            for i in 0..prdt_len {
                let e_gpa = prdt_gpa + i * 16;
                let mut e = [0u8; 16];
                if mem.read_bytes(e_gpa, &mut e).is_err() {
                    break;
                }
                let dba = u64::from_le_bytes([e[0], e[1], e[2], e[3], e[4], e[5], e[6], e[7]]);
                let dbc = (u32::from_le_bytes([e[12], e[13], e[14], e[15]]) & 0x3f_ffff) as usize + 1;
                if off >= buf.len() {
                    break;
                }
                let n = dbc.min(buf.len() - off);
                let mut rb = vec![0u8; n];
                if mem.read_bytes(dba, &mut rb).is_err() {
                    mismatch += n;
                    continue;
                }
                for k in 0..n {
                    if rb[k] != buf[off + k] {
                        mismatch += 1;
                        if first_bad.is_none() {
                            first_bad = Some((off + k, buf[off + k], rb[k]));
                        }
                    }
                }
                off += n;
            }
            eprintln!(
                "ATAPI_VERIFY lba={} bytes={} checked={} mismatch={} first_bad={:?}",
                lba, bytes, off, mismatch, first_bad
            );
        }
        Ok(bytes)
    }

    /// Total capacity described by the PRDT entries, in bytes.
    fn prdt_bytes<M: GuestMem>(&self, mem: &M, prdt_gpa: u64, prdt_len: u64) -> usize {
        let mut total = 0usize;
        for i in 0..prdt_len {
            let e_gpa = prdt_gpa + i * 16;
            let mut e = [0u8; 16];
            if mem.read_bytes(e_gpa, &mut e).is_err() {
                break;
            }
            let dbc = (u32::from_le_bytes([e[12], e[13], e[14], e[15]]) & 0x3f_ffff) as usize + 1;
            total += dbc;
        }
        total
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

    /// qemu `ahci_reset_port()` for an ATA software reset (the SRST-clear H2D FIS): reset the port
    /// task file, restore the device signature (CD 0xeb1401 / disk 0x0001) and send the initial
    /// D2H Register FIS with DHRS, so the guest's SRST sequence completes.
    fn port_soft_reset<M: GuestMem>(&mut self, p: usize, mem: &M) {
        let (fb, atapi) = match self.ports.get(p) {
            Some(port) => (port.fb, port.atapi),
            None => return,
        };
        // qemu: CD -> status = SEEK|WRERR|READY (0x70), disk -> SEEK|WRERR (0x30); error = 1.
        // tfd packs (error << 8) | status: 0x150 for the CD, 0x130 for the disk.
        let (r4, r5, r6, r12, tfd) = if atapi {
            (0x01u8, 0x14u8, 0xebu8, 0x01u8, 0x150u32)
        } else {
            (0x01u8, 0x00u8, 0x00u8, 0x01u8, 0x130u32)
        };
        if fb != 0 {
            let mut d = [0u8; 32];
            d[0] = 0x34; // D2H Register FIS
            d[1] = 1 << 6; // interrupt bit
            d[2] = (tfd & 0xff) as u8; // status
            d[3] = ((tfd >> 8) & 0xff) as u8; // error
            d[4] = r4;
            d[5] = r5;
            d[6] = r6;
            d[12] = r12;
            let _ = mem.write_bytes(fb + 0x40, &d);
        }
        if let Some(port) = self.ports.get_mut(p) {
            port.init_d2h_sent = true;
            port.hr_sig_reset = false;
            // qemu ahci_reset_port: pr->cmd_issue = 0
            port.pending_ci = 0;
        }
        self.complete(p, tfd, PX_IS_DHRS);
    }

    /// Finish a command on port `p`: set PxIS and assert the interrupt if enabled. The slot is cleared
    /// implicitly because PxCI always reads 0 after a synchronous completion.
    fn complete(&mut self, p: usize, _status: u32, is: u32) {
        let cmd_t1_ns = dbg_ns();
        if let Some(port) = self.ports.get_mut(p) {
            if crate::envcfg::flag("EHYP_TRACE_SLOW") {
                let done = port.last_cmd_ns;
                if done != 0 {
                    let dt_ms = (cmd_t1_ns.saturating_sub(done)) / 1_000_000;
                    if dt_ms >= 20 {
                        eprintln!("AHCI_SLOW t={} port={} cmd={:#04x} bytes={} ms={}",
                            dbg_ms(), p, port.last_cmd_op, port.last_cmd_bytes, dt_ms);
                    }
                }
            }
            port.is |= is;
            port.cmd &= !PX_CMD_CR; // command list is idle again after synchronous completion
            port.tfd = (_status & 0xff) | ((_status >> 8) & 0xff) << 8;
            if crate::envcfg::flag("EHYP_TRACE_ATAPI") {
                eprintln!("AHCI_COMPLETE port={} status={:#x} is={:#x} cmd={:#x}", p, _status, port.is, port.cmd);
            }
        }
        // qemu's ahci_trigger_irq() -> ahci_check_irq() only raises the line when a PENDING bit
        // is MASKED IN by PxIE: `if (pr->irq_stat & pr->irq_mask)`. We always raise on completion;
        // Windows' storahci sets PxIE=0 while polling PxIS by hand and relies on NO interrupt
        // until it enables PxIE (qemu trace: PxIE is written 0x7d40004f once, late). Spurious
        // edges while masked confuse its state machine.
        let masked_in = self
            .ports
            .get(p)
            .map(|port| (port.ie & port.is) != 0)
            .unwrap_or(false);
        // If the guest programmed MSI, raise an MSI edge with the message it wrote into the capability;
        // the run loop drains it via take_pending_msi -> Kvm::signal_msi. This mirrors qemu's ich9-ahci,
        // which Haiku drives with "using MSI vector 24"; the INTx level re-assert path is kept as a
        // fallback for guests that don't enable MSI.
        if masked_in && self.msi_enabled && self.msi_addr != 0 {
            if crate::envcfg::flag("EHYP_TRACE_ATAPI") {
                eprintln!("AHCI_MSI_SET port={} t={} addr={:#x} data={:#x} is={:#x} ie={:#x}", p, dbg_ms(), self.msi_addr, self.msi_data, self.ports[p].is, self.ports[p].ie);
            }
            self.pending_msi = Some((self.msi_addr, self.msi_data));
        }
    }
}

/// 512-byte IDENTIFY DEVICE response for a disk of `len` bytes, little-endian words.
/// Modelled on qemu's ide_identify(): a realistic ATA8-ACS/SATA identity with LBA48, UDMA,
/// physical/logical sector sizes, and a valid checksum (word 255). Windows storahci rejects a
/// sparse/minimal identity and then never sends READ CAPACITY, so the disk is invisible to Setup.
fn identify_block(len: u64) -> Vec<u8> {
    // Modelled WORD-FOR-WORD on qemu's ide_identify() (hw/ide/core.c) for an ide-hd:
    // cylinders=16383, heads=16, sectors=63, MAX_MULT_SECTORS=16, NCQ off.
    // MEASURED (Windows storahci): with byte 53 = 0x01 (word 88 NOT declared valid) the driver
    // ignored the UDMA capability and fell back to PIO READ SECTORS (0x24) instead of the DMA
    // path (0x25) that qemu uses; with qemu's exact identify words it negotiates DMA and
    // exposes the disk to Setup.
    let mut w = [0u16; 256];
    let cylinders: u32 = 16383;
    let heads: u32 = 16;
    let sectors_track: u32 = 63;
    let sectors = len / SECTOR;
    let lba28 = sectors.min(0x0FFF_FFFF);
    let oldsize = cylinders * heads * sectors_track;
    let put = |w: &mut [u16; 256], start: usize, s: &[u8]| {
        for (i, chunk) in s.chunks(2).enumerate() {
            let hi = *chunk.first().unwrap_or(&b' ') as u16;
            let lo = *chunk.get(1).unwrap_or(&b' ') as u16;
            w[start + i] = (hi << 8) | lo;
        }
    };
    w[0] = 0x0040;
    w[1] = cylinders as u16;
    w[3] = heads as u16;
    w[4] = (512 * sectors_track) as u16;
    w[5] = 512;
    w[6] = sectors_track as u16;
    put(&mut w, 10, b"QM00001");
    w[20] = 3;
    w[21] = 512;
    w[22] = 4;
    put(&mut w, 23, b"2.5+");
    put(&mut w, 27, b"QEMU HARDDISK");
    w[47] = 0x8000 | 16;
    w[48] = 1;
    w[49] = (1 << 11) | (1 << 9) | (1 << 8); // DMA + LBA supported
    w[51] = 0x200;
    w[52] = 0x200;
    w[53] = 1 | (1 << 1) | (1 << 2); // words 54-58, 64-70, 88 valid
    w[54] = cylinders as u16;
    w[55] = heads as u16;
    w[56] = sectors_track as u16;
    w[57] = oldsize as u16;
    w[58] = (oldsize >> 16) as u16;
    w[59] = 0x100 | 16;
    w[60] = lba28 as u16;
    w[61] = (lba28 >> 16) as u16;
    w[62] = 0x07;
    w[63] = 0x07;
    w[64] = 0x03;
    w[65] = 120;
    w[66] = 120;
    w[67] = 120;
    w[68] = 120;
    w[80] = 0xf0;
    w[81] = 0x16;
    w[82] = (1 << 14) | (1 << 5) | 1;
    w[83] = (1 << 14) | (1 << 13) | (1 << 12) | (1 << 10);
    w[84] = 1 << 14;
    w[85] = (1 << 14) | (1 << 5) | 1;
    w[86] = (1 << 13) | (1 << 12) | (1 << 10);
    w[87] = 1 << 14;
    w[88] = 0x3f | (1 << 13);
    w[93] = 1 | (1 << 14) | 0x2000;
    w[100] = sectors as u16;
    w[101] = (sectors >> 16) as u16;
    w[102] = (sectors >> 32) as u16;
    w[103] = (sectors >> 48) as u16;
    w[254] = 0;
    // ATA checksum: sum of all 256 words must be 0 (qemu leaves 255 zero because its words sum
    // to 0 naturally; compute it so any future edit stays valid).
    let mut sum: u16 = 0;
    for v in w.iter().take(255) {
        sum = sum.wrapping_add(*v);
    }
    w[255] = 0u16.wrapping_sub(sum);
    words_to_bytes(&w)
}

/// 512-byte IDENTIFY PACKET DEVICE response for a SATAPI CD-ROM. Word 0 = 0x8580: bits 15..12 = 0x8
/// (ATAPI), bit 7 = removable, and device type 0x05 in bits 12..8 — which is the exact test SeaBIOS's
/// `ahci_port_setup()` applies (`((buffer[0] >> 8) & 0x1f) == 0x05`) before it registers the drive as
/// a CD. Words 27..46 carry the model and 47..62 the firmware revision.
fn identify_packet() -> Vec<u8> {
    // Modelled on qemu's ide_atapi_identify() (hw/ide/core.c, USE_DMA_CDROM off):
    // word 0 = 0x85c0 (ATAPI CD-ROM, removable, 12-byte packets); words 49/53/63/64-68 give the
    // PIO/DMA capability picture qemu reports. illumos/Solaris's SATA framework reads these.
    let mut w = [0u16; 256];
    w[0] = 0x85c0; // (2<<14)|(5<<8)|(1<<7)|(2<<5): ATAPI, device type 5 (CD-ROM)
    let put = |w: &mut [u16; 256], start: usize, s: &[u8]| {
        // ATA strings are byte-swapped words, space padded to their field width.
        for i in 0..s.len() / 2 {
            w[start + i] = u16::from_be_bytes([s[i * 2], s[i * 2 + 1]]);
        }
    };
    put(&mut w, 10, b"QM00001             ");
    w[20] = 3; // buffer type
    w[21] = 512; // cache size in sectors
    w[22] = 4; // ECC bytes
    put(&mut w, 23, b"2.5+    ");
    put(&mut w, 27, b"QEMU DVD-ROM                            ");
    w[48] = 1; // dword I/O
    w[49] = 1 << 9; // LBA supported
    w[53] = 3; // words 64-70, 54-58 valid
    w[63] = 0x0103; // DMA modes (qemu, no DMA CD-ROM)
    w[64] = 3; // pio3-4 supported
    w[65] = 0xb4;
    w[66] = 0xb4;
    w[67] = 0x12c;
    w[68] = 0xb4;
    w[71] = 30;
    w[72] = 30;
    w[80] = 0x70; // ATA/ATAPI-6
    words_to_bytes(&w)
}

fn words_to_bytes(w: &[u16; 256]) -> Vec<u8> {
    let mut out = vec![0u8; 512];
    for (i, v) in w.iter().enumerate() {
        out[i * 2] = (*v & 0xff) as u8;
        out[i * 2 + 1] = (*v >> 8) as u8;
    }
    out
}

impl PciDeviceInfo for Ahci {
    fn reset(&mut self) {
        // qemu ahci_reset(): GHC = HOST_CTL_AHCI_EN; each port ahci_reset_port -> irq_stat/mask 0,
        // cmd = SPIN_UP|POWER_ON, tfdata 0x7F, sig 0xFFFFFFFF, init_d2h_sent false.
        self.ghc = GHC_AE;
        self.msi_enabled = false;
        self.msi_addr = 0;
        self.msi_data = 0;
        self.pending_msi = None;
        for p in self.ports.iter_mut() {
            p.clb = 0;
            p.fb = 0;
            p.cmd = 0x6;
            p.ie = 0;
            p.is = 0;
            p.pending_ci = 0;
            p.irq_last = None;
            p.irq_asserted = false;
            p.cmd_seen = false;
            p.smart_enabled = true;
            p.tfd = 0x7f;
            p.init_d2h_sent = false;
            p.hr_sig_reset = true;
            p.srst_pending = false;
        }
    }
    fn set_irq_policy(&mut self, policy: crate::pci::IrqPolicy) {
        self.irq = policy;
        if !self.irq.allow_msi {
            self.msi_enabled = false;
            self.msi_addr = 0;
            self.pending_msi = None;
        }
        if !self.irq.allow_intx {
            for p in self.ports.iter_mut() {
                p.irq_asserted = false;
                p.irq_last = None;
            }
        }
    }
    fn vendor_id(&self) -> u16 {
        0x8086
    }
    fn device_id(&self) -> u16 {
        0x2922
    } // ICH9 AHCI
    fn class(&self) -> (u8, u8, u8) {
        (0x01, 0x06, 0x01)
    } // mass storage / SATA / AHCI
    fn revision(&self) -> u8 {
        0x02 // qemu ich9-ahci revision
    }
    fn subsystem_vendor_id(&self) -> u16 {
        0x1AF4 // qemu ich9-ahci subsystem (1af4:1100)
    }
    fn subsystem_id(&self) -> u16 {
        0x1100
    }
    fn interrupt_pin(&self) -> u8 {
        if self.irq.allow_intx { 1 } else { 0 } // INTA (legacy INTx -> ACPI _PRT routes it)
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
        if !self.irq.allow_msi {
            return None; // MSI fallback disabled: no MSI capability exposed
        }
        let mut c = vec![0u8; 14];
        c[0] = 0x05; // PCI_CAP_ID_MSI
        c[1] = 0x00; // next cap
        let ctrl: u16 = 0x0080; // bit7 = 64-bit capable, 1 vector
        c[2..4].copy_from_slice(&ctrl.to_le_bytes());
        Some(c)
    }

    fn config_read(&self, off: u8) -> Option<u8> {
        // ICH9 AHCI-specific PCI config block at 0x40..0x58 (qemu's ich9-ahci shape), only when
        // the MSI cap does not occupy 0x40 (allow_msi=false = INTx fallback). Windows storahci
        // reads 0x40 (AHCI version) and 0x44 (ports implemented); zeros make it reject the HBA.
        if !self.irq.allow_msi && (0x40..0x58).contains(&off) {
            let v: u32 = match off & 0xfc {
                0x40 => 0x0001_0200,
                0x44 => 0x0000_003f,
                0x48 => 0x0000_0001,
                _ => 0,
            };
            return Some(((v >> ((off & 3) * 8)) & 0xff) as u8);
        }
        if !self.irq.allow_msi || !(0x40..0x4E).contains(&off) {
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
        if !self.irq.allow_msi {
            self.msi_enabled = false;
            return;
        }
        self.msi_enabled = nctrl & 0x0001 != 0;
        self.msi_addr = u64::from_le_bytes(c[4..12].try_into().unwrap());
        self.msi_data = u16::from_le_bytes([c[12], c[13]]) as u32;
    }

    fn take_pending_msi(&mut self) -> Option<(u64, u32)> {
        if !self.irq.allow_msi {
            self.pending_msi = None;
            return None;
        }
        let r = self.pending_msi.take();
        if crate::envcfg::flag("EHYP_TRACE_ATAPI") && r.is_some() {
            eprintln!("AHCI_MSI_TAKE t={} msg={:?}", dbg_ms(), r);
        }
        r
    }

    /// Snapshot the AHCI register file (global + per-port registers) and the pending MSI. The data
    /// path is synchronous and has no in-flight state between commands; the backing disk bytes are
    /// part of the VM's disk image, not device state. Only registers and the MSI latch are saved.
    fn snapshot_state(&self) -> Option<Vec<u8>> {
        let mut w = crate::snapshot::W::new();
        w.u32(self.ghc);
        w.u32(self.gsi);
        w.bool(self.msi_enabled);
        w.u64(self.msi_addr);
        w.u32(self.msi_data);
        match self.pending_msi {
            Some((a, d)) => { w.u8(1); w.u64(a); w.u32(d); }
            None => w.u8(0),
        }
        w.u32(self.ports.len() as u32);
        for p in &self.ports {
            w.bool(p.atapi);
            w.u64(p.clb);
            w.u64(p.fb);
            w.u32(p.cmd);
            w.u32(p.ie);
            w.u32(p.is);
            w.u32(p.pending_ci);
            w.bool(p.irq_asserted);
            w.bool(p.srst_pending);
        }
        Some(w.finished())
    }

    fn restore_state(&mut self, b: &[u8]) -> bool {
        let mut r = crate::snapshot::R::new(b);
        let (Some(ghc), Some(gsi), Some(msi_enabled)) = (r.u32(), r.u32(), r.bool()) else { return false; };
        let (Some(msi_addr), Some(msi_data), Some(has)) = (r.u64(), r.u32(), r.u8()) else { return false; };
        let pending_msi = if has != 0 {
            let (Some(a), Some(d)) = (r.u64(), r.u32()) else { return false; };
            Some((a, d))
        } else {
            None
        };
        let Some(np) = r.u32() else { return false; };
        if np as usize != self.ports.len() { return false; }
        let mut ports = Vec::with_capacity(np as usize);
        for _ in &self.ports {
            let (Some(atapi), Some(clb), Some(fb), Some(cmd), Some(ie), Some(is), Some(pending_ci), Some(irq_asserted), Some(srst_pending)) =
                (r.bool(), r.u64(), r.u64(), r.u32(), r.u32(), r.u32(), r.u32(), r.bool(), r.bool())
            else { return false; };
            let mut np = Port {
                disk: None, // restored below by index without moving the Box<dyn Disk>
                atapi,
                clb,
                fb,
                cmd,
                ie,
                is,
                pending_ci,
                irq_asserted,
                srst_pending,
                ..Port::empty(atapi)
            };
            let _ = &mut np;
            ports.push(np);
        }
        self.ghc = ghc;
        self.gsi = gsi;
        self.msi_enabled = msi_enabled;
        self.msi_addr = msi_addr;
        self.msi_data = msi_data;
        self.pending_msi = pending_msi;
        for (dst, src) in self.ports.iter_mut().zip(ports.into_iter()) {
            dst.atapi = src.atapi;
            dst.clb = src.clb;
            dst.fb = src.fb;
            dst.cmd = src.cmd;
            dst.ie = src.ie;
            dst.is = src.is;
            dst.pending_ci = src.pending_ci;
            dst.irq_asserted = src.irq_asserted;
            dst.srst_pending = src.srst_pending;
        }
        true
    }

    fn gsi(&self) -> Option<u32> {
        if self.irq.allow_intx { Some(self.gsi) } else { None }
    }
    fn irq_actions(&mut self) -> (bool, bool) {
        if !self.irq.allow_intx {
            return (false, false);
        }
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
        // MSI is edge-delivered directly (take_pending_msi), so INTx level state is only driven
        // when MSI is off.
        //
        // DEFAULT: true LEVEL semantics for INTx. Assert once while (PxIE & PxIS) != 0 and deassert
        // once the guest clears PxIS. MEASURED (ReactOS): its kernel uses the 8259 PIC with the
        // slave ELCR marking IRQ3 (GSI11) level-triggered; KVM's irqfd path emulates a level line as
        // a short edge pulse (set_irq(1) then set_irq(0)), which a level-triggered PIC discards
        // before the vCPU runs, so ReactOS never saw an AHCI interrupt and spun on IDENTIFY PACKET
        // (0xa1). With a real KVM_IRQ_LINE level (see Devices::inject_irq) ReactOS runs its full
        // ATAPI driver (5072 READ(10)s, matching qemu's 5041). Opt out with EHYP_AHCI_EDGE_IRQ=1.
        if self.msi_enabled && self.msi_addr != 0 {
            for p in self.ports.iter_mut() {
                p.irq_asserted = false;
            }
            return (false, false);
        }
        {
            let pending = self.ports.iter().any(|p| (p.ie & p.is) != 0);
            let asserted = self.ports.iter().any(|p| p.irq_asserted);
            if pending && !asserted {
                for p in self.ports.iter_mut() {
                    p.irq_asserted = true;
                }
                return (true, false);
            }
            if !pending && asserted {
                for p in self.ports.iter_mut() {
                    p.irq_asserted = false;
                }
                return (false, true);
            }
            return (false, false);
        }
    }
    fn intx_level(&self) -> bool {
        if !self.irq.allow_intx {
            return false;
        }
        if self.msi_enabled && self.msi_addr != 0 {
            return false;
        }
        self.ports.iter().any(|p| (p.ie & p.is) != 0)
    }
    fn mmio_read(&mut self, _bar: u8, offset: u64, data: &mut [u8]) {
        let v: u32 = match offset {
            CAP => {
                // MEASURED: qemu ich9-ahci reports CAP=0xc0141f05 (NP=5, NCS=31, SSS, S64A, VS=1.0),
                // ehyp reports 0xc8000000 (NP=0, NCS=0, SNCQ|SSS|S64A, VS=1.3.0). AROS's AHCI driver
                // reads CAP before/after its HBA reset; on ehyp it stops right after re-reading CAP.
                // EHYP_AHCI_CAP / EHYP_AHCI_VS let us A/B the reported identity.
                // DEFAULT (matching qemu ich9-ahci): CAP=0xc0141f05 = NP=5, NCS=31, SSS, S64A.
                // MEASURED (AROS): with the old 0xc8000000 (SNCQ, NCS=0, VS=1.3.0) AROS's AHCI driver
                // stopped after its HBA reset; with qemu's CAP/VS it enters its kernel ata.device
                // loop, queries READ TOC and boots to the Wanderer desktop (783,886 px).
                // qemu ich9-ahci reports 0xc0141f05 (SNCQ set), but we do not implement NCQ
                // (READ/WRITE FPDMA QUEUED 0x60/0x61); Windows' storahci sees SNCQ and switches to
                // NCQ, whose commands were silently ignored -> the disk never appeared to Setup.
                // Clear SNCQ (bit30) so the guest uses READ/WRITE DMA EXT, which we implement.
                let default_cap: u32 = 0x8014_1f05;
                default_cap
            }
            GHC => {
                // qemu ahci_reset() sets control_regs.ghc = HOST_CTL_AHCI_EN (0x80000000) and
                // ahci_mem_write forces AE on every non-reset write: `ghc = (val & 0x3) | AE`.
                // CAP has HOST_CAP_AHCI (SAM=1), so AE is read-only 1 (ICH9 AHCI 1.0 spec).
                // MEASURED (Windows storahci): it writes GHC=1 (HR) and then READS GHC back; ehyp
                // returned 0x0, qemu returns 0x80000000. Sticking AE into the stored value matches.
                self.ghc | GHC_AE
            }
            // Global Interrupt Status: bit N = port N has an interrupt pending (if enabled). NetBSD's
            // ahci_intr() loops `while ((is = READ(AHCI_IS)))` and ONLY then calls
            // ahci_intr_port_common() to complete the command. Returning 0 here made ahci_intr() bail
            // immediately, so the IDENTIFY completion was never processed and rump timed out
            // ("wd0: IDENTIFY failed" after 3s x2). Report the pending port bits while we have them.
            IS => {
                let mut bits = 0u32;
                for (i, p) in self.ports.iter().enumerate() {
                    if p.is != 0 {
                        bits |= 1 << i;
                    }
                }
                bits
            }
            PI => {
                let mut bits = 0u32;
                for i in 0..self.ports.len() {
                    bits |= 1 << i;
                }
                bits
            }
            VS => {
                // DEFAULT: qemu ich9-ahci reports AHCI 1.0 (0x00010000); the old 0x00010300 (1.3)
                // made AROS's driver reject the controller after its HBA reset.
                0x0001_0000
            }
            CCC_CTL => 0,
            CCC_PORTS => 0,
            o if Self::port_index(o).is_some() => {
                let idx = Self::port_index(o).unwrap();
                let r = o - (PORT_BASE + idx as u64 * PORT_STRIDE);
                match self.ports.get(idx) {
                    Some(port) => match r {
                        PX_CLB => port.clb as u32,
                        PX_CLBU => (port.clb >> 32) as u32,
                        PX_FB => port.fb as u32,
                        PX_FBU => (port.fb >> 32) as u32,
                        PX_IS => port.is,
                        PX_IE => port.ie,
                        PX_CMD => {
                            // MEASURED (qemu ich9-ahci vs ehyp): after AROS's kernel writes PxCMD=0x10000016
                            // (ST|SUD|POD|FRE) qemu reads back 0x0000c017 (CR=1, FR=1), and AROS then proceeds
                            // (reads PxSSTS/PxSERR/PxTFD and issues commands). We masked PxCMD to ST|FRE and
                            // forced CR/FR clear, so AROS polls PxCMD forever (hundreds of reads) after the
                            // controller re-init. Under EHYP_AHCI_CMDCR we keep the guest's full PxCMD value
                            // (incl. SUD/POD) and report CR when ST is set and FR when FRE is set.
                            // qemu's ich9-ahci keeps CR/FR set while ST/FRE are set (traced:
                            // Windows storahci reads PxCMD 0xc017 and requires CR=1; clearing it
                            // after the first command made storahci reset the port and loop on MBR
                            // reads, never seeing the disk).
                            let mut v = port.cmd;
                            if port.cmd & PX_CMD_ST != 0 {
                                v |= PX_CMD_CR;
                            }
                            if port.cmd & PX_CMD_FRE != 0 {
                                v |= PX_CMD_FR;
                            }
                            v
                        }
                        PX_TFD => port.tfd,
                        PX_SIG => port.sig(),
                        PX_SSTS => {
                            if port.disk.is_some() {
                                SSTS_PRESENT_ACTIVE
                            } else {
                                0
                            }
                        }
                        PX_SCTL => 0,
                        PX_SERR => 0,
                        PX_SACT => 0,
                        // qemu ahci_port_read: PxCI returns pr->cmd_issue. Completion clears the
                        // slot bit ONLY when the command succeeded (no ERR_STAT); an aborted/failed
                        // command keeps its bit set (ahci_clear_cmd_issue skips ERR_STAT). illumos's
                        // ahci_mop_commands computes finished_tags = pending_tags & ~PxCI and
                        // otherwise treats the failed slot as already completed, frees
                        // slot_pkts[0], then crashes in the failed-tags branch on the NULL packet.
                        PX_CI => port.pending_ci,
                        _ => 0,
                    },
                    None => 0,
                }
            }
            _ => 0,
        };
        // EHYP_TRACE_AHCI: print every AHCI register read value (used to see what status bits
        // AROS reads after its READ(10) LBA=99414 and whether it resets the controller because of
        // one of them).
        if crate::envcfg::flag("EHYP_TRACE_AHCI") && data.len() >= 4 && (offset & 3) == 0 {
            eprintln!("AHCI_RD t={} off={:#x} val={:#x}", dbg_ms(), offset, v);
        }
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
        if crate::envcfg::flag("EHYP_TRACE_AHCI") && (offset & 3) == 0 {
            eprintln!("AHCI_WR t={} off={:#x} val={:#x}", dbg_ms(), offset, val);
        }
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
                if (val & 1) != 0 {
                    // qemu ahci_reset(): GHC = HOST_CTL_AHCI_EN, every port reset via ahci_reset_port.
                    self.ghc = GHC_AE;
                    self.pending_msi = None;
                    for p in self.ports.iter_mut() {
                        // qemu ahci_reset: irq_stat=0, irq_mask=0, scr_ctl=0,
                        // cmd = PORT_CMD_SPIN_UP | PORT_CMD_POWER_ON (0x6).
                        // ahci_reset_port: tfdata=0x7F, sig=0xFFFFFFFF, cmd_issue=0,
                        // init_d2h_sent=false (the D2H FIS + real sig/tfdata arrive when
                        // the guest later enables the FIS receive engine).
                        p.cmd = 0x6;
                        p.ie = 0;
                        p.is = 0;
                        p.pending_ci = 0;
                        p.tfd = 0x7f;
                        p.init_d2h_sent = false;
                        p.hr_sig_reset = true;
                        p.srst_pending = false;
                        p.irq_asserted = false;
                        p.irq_last = None;
                    }
                } else {
                    // qemu: s->control_regs.ghc = (val & 0x3) | HOST_CTL_AHCI_EN;
                    self.ghc = (val & 0x3) | GHC_AE;
                }
            }
            o if Self::port_index(o).is_some() => {
                let idx = Self::port_index(o).unwrap();
                let r = o - (PORT_BASE + idx as u64 * PORT_STRIDE);
                if idx >= self.ports.len() {
                    return;
                }
                match r {
                    PX_CLB => {
                        let p = &mut self.ports[idx];
                        p.clb = (p.clb & 0xffff_ffff_0000_0000) | val as u64;
                    }
                    PX_CLBU => {
                        let p = &mut self.ports[idx];
                        p.clb = (p.clb & 0xffff_ffff) | ((val as u64) << 32);
                    }
                    PX_FB => {
                        let p = &mut self.ports[idx];
                        p.fb = (p.fb & 0xffff_ffff_0000_0000) | val as u64;
                    }
                    PX_FBU => {
                        let p = &mut self.ports[idx];
                        p.fb = (p.fb & 0xffff_ffff) | ((val as u64) << 32);
                    }
                    PX_IE => self.ports[idx].ie = val,
                    PX_IS => self.ports[idx].is &= !val, // write-1-to-clear
                    PX_CMD => {
                        // PxCMD bits ST(0)/FRE(4) are guest-writable; CR(15)/FR(14) are hardware status
                        // bits that read 1 only WHILE a command/FIS-receive is running. Our DMA executes
                        // synchronously inside this write (see PX_CI below), so by the time the guest
                        // reads PxCMD back the transfer is already done and CR/FR must read 0. The old
                        // code set CR whenever ST was programmed and never cleared it, so SeaBIOS polled
                        // PxCMD.CR forever (10000+ reads) waiting for "command complete" that never came
                        // -> it never read the Hurd disk. Keep the guest's ST/FRE, force CR/FR clear.
                        self.ports[idx].cmd = {
                            // qemu ahci_port_write: pr->cmd = (old & RO_MASK) | (val & ~(RO_MASK|ICC));
                            // i.e. KEEP every guest-writable bit (ST, SUD, POD, FRE, ...), only force
                            // ICC (28..31) to 0 and let CR/FR be derived read-only status. MEASURED
                            // (ReactOS): it writes PxCMD=0x100c017 (ICC=1, SUD/POD, ST=1) and qemu reads
                            // back 0xc017; masking to ST|FRE dropped ST and ReactOS then looped on 0xa1.
                            let old = self.ports[idx].cmd;
                            let newc = (old & (PX_CMD_CR | PX_CMD_FR))
                                | (val & !0xf000_0000 & !(PX_CMD_CR | PX_CMD_FR));
                            // qemu ahci_port_write: clearing ST discards pending cmd_issue bits.
                            if old & PX_CMD_ST != 0 && newc & PX_CMD_ST == 0 {
                                self.ports[idx].pending_ci = 0;
                            }
                            if old & PX_CMD_ST == 0 && newc & PX_CMD_ST != 0 {
                                self.ports[idx].cmd_seen = false;
                            }
                            newc
                        };
                        // qemu ahci_port_write: once FIS receive is running, send the initial
                        // D2H Register FIS from the device (signature + status) and raise PxIS.DHRS.
                        // storahci waits for this before it uploads IDENTIFY/READ commands.
                        if self.ports[idx].cmd & PX_CMD_FRE != 0
                            && !self.ports[idx].init_d2h_sent
                            && self.ports[idx].disk.is_some()
                        {
                            let fb = self.ports[idx].fb;
                            let (atapi, status) = (self.ports[idx].atapi, self.ports[idx].tfd);
                            let (r4, r5, r6, r12) = if atapi {
                                (0x01u8, 0x14u8, 0xebu8, 0x01u8)
                            } else {
                                (0x01u8, 0x00u8, 0x00u8, 0x01u8)
                            };
                            if fb != 0 {
                                let mut d = [0u8; 32];
                                d[0] = 0x34; // D2H Register FIS
                                d[1] = 1 << 6; // interrupt bit
                                d[2] = (status & 0xff) as u8;
                                d[3] = ((status >> 8) & 0xff) as u8;
                                d[4] = r4;
                                d[5] = r5;
                                d[6] = r6;
                                d[12] = r12;
                                let _ = mem.write_bytes(fb + 0x40, &d);
                            }
                            self.ports[idx].init_d2h_sent = true;
                            self.ports[idx].hr_sig_reset = false;
                            self.ports[idx].tfd = if atapi { 0x150 } else { 0x130 };
                            self.ports[idx].is |= PX_IS_DHRS;
                        }
                        // qemu calls check_cmd() after a PxCMD write: if ST is now enabled, run any
                        // command-issue bits latched while ST was 0.
                        if self.ports[idx].cmd & PX_CMD_ST != 0 && self.ports[idx].pending_ci != 0 {
                            let mut bits = self.ports[idx].pending_ci;
                            while bits != 0 {
                                let slot = bits.trailing_zeros();
                                bits &= bits - 1;
                                self.execute(idx, slot, mem);
                            }
                        }

                    }
                    PX_CI => {
                        // qemu ahci_port_write: pr->cmd_issue |= val; check_cmd() only runs them
                        // when PxCMD.ST is set. Bits written while ST=0 are remembered and run when
                        // ST is enabled (Redox ahcid writes PxCI first, then sets ST). Bits are NOT
                        // cleared up-front: execute() clears a slot bit on success and leaves it set
                        // on error (qemu ahci_clear_cmd_issue), which is what illumos relies on.
                        self.ports[idx].pending_ci |= val;
                        if self.ports[idx].cmd & PX_CMD_ST != 0 {
                            let mut bits = self.ports[idx].pending_ci;
                            while bits != 0 {
                                let slot = bits.trailing_zeros();
                                bits &= bits - 1;
                                self.execute(idx, slot, mem);
                            }
                        }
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

    struct MemDisk(u64, u8);
    impl Disk for MemDisk {
        fn len(&self) -> u64 {
            self.0
        }
        fn read_at(&mut self, buf: &mut [u8], _off: u64) -> std::io::Result<()> {
            for (i, b) in buf.iter_mut().enumerate() {
                *b = ((i as u8).wrapping_add(self.1)) & 0xff;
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
        let mut d = Ahci::new(16, Box::new(MemDisk(1 << 30, 0)));
        let mut b = [0u8; 4];
        d.mmio_read(0, PI, &mut b);
        assert_eq!(u32::from_le_bytes(b), 0x3f, "qemu ich9-ahci exposes 6 ports");
        d.mmio_read(0, PORT_BASE + PX_SSTS, &mut b);
        assert_eq!(u32::from_le_bytes(b), 0x113);
        d.mmio_read(0, PORT_BASE + PX_SIG, &mut b);
        assert_eq!(u32::from_le_bytes(b), SIG_ATA);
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

    #[test]
    fn cdrom_port_advertises_atapi_signature_and_pi() {
        let mut d = Ahci::new_with_cdrom(
            16,
            Box::new(MemDisk(1 << 30, 0)),
            Box::new(MemDisk(8 << 20, 1)),
        );
        let mut b = [0u8; 4];
        // Six ports exposed (qemu ich9-ahci); the disk is port 0 and the CD-ROM port 1.
        d.mmio_read(0, PI, &mut b);
        assert_eq!(u32::from_le_bytes(b), 0x3f);
        d.mmio_read(0, PORT_BASE + PX_SIG, &mut b);
        assert_eq!(u32::from_le_bytes(b), SIG_ATA);
        d.mmio_read(0, PORT_BASE + PORT_STRIDE + PX_SIG, &mut b);
        assert_eq!(u32::from_le_bytes(b), SIG_ATAPI);
        d.mmio_read(0, PORT_BASE + PORT_STRIDE + PX_SSTS, &mut b);
        assert_eq!(u32::from_le_bytes(b), 0x113, "CD port reports media present");
    }

    /// Golden AHCI identity (qemu ich9-ahci): PCI 8086:2922 class 0106, ABAR in BAR5 (8 KiB),
    /// CAP reports 64-bit + NCQ + SSS, VS = 1.31 (0x00010300), PI reflects implemented ports.
    #[test]
    fn golden_ahci_identity_and_capabilities() {
        use crate::pci::PciDeviceInfo;
        let mut d = Ahci::new(16, Box::new(MemDisk(1 << 30, 0)));
        assert_eq!(d.vendor_id(), 0x8086);
        assert_eq!(d.device_id(), 0x2922);
        assert_eq!(d.class(), (0x01, 0x06, 0x01));
        let bars = d.bars();
        assert_eq!(bars.len(), 6, "6 BARs, ABAR in BAR5");
        assert_eq!(bars[5].size, ABAR_SIZE);
        assert_eq!(ABAR_SIZE, 0x2000, "8 KiB ABAR");
        let mut b = [0u8; 4];
        d.mmio_read(0, CAP, &mut b);
        let cap = u32::from_le_bytes(b);
        // qemu ich9-ahci CAP (NP=5, NCS=31, S64A) with SNCQ cleared: NCQ is not implemented and
        // Windows' storahci would switch to FPDMA commands we do not service.
        assert_eq!(cap, 0x8014_1f05, "CAP (qemu ich9-ahci minus SNCQ)");
        assert_ne!(cap & CAP_S64A, 0, "CAP.S64A");
        assert_eq!(cap & CAP_SNCQ, 0, "CAP.SNCQ clear (no NCQ)");
        assert_eq!(cap & CAP_SSS, 0, "CAP.SSS clear in qemu ich9-ahci");
        d.mmio_read(0, VS, &mut b);
        assert_eq!(u32::from_le_bytes(b), 0x0001_0000, "VS 1.0 (qemu ich9-ahci)");
        d.mmio_read(0, PI, &mut b);
        assert_eq!(u32::from_le_bytes(b), 0x3f, "qemu ich9-ahci exposes 6 ports");
    }

    #[test]
    fn snapshot_restore_roundtrips_port_registers() {
        let mut d = Ahci::new_empty(0);
        d.ghc = 0x8000_0003;
        d.msi_enabled = true;
        d.msi_addr = 0xfee0_1000;
        d.msi_data = 0x24;
        d.pending_msi = Some((0xfee0_1000, 0x24));
        d.ports[0].clb = 0x1234_5000;
        d.ports[0].fb = 0x6789_a000;
        d.ports[0].cmd = 0x15;
        d.ports[0].ie = 0x42;
        d.ports[0].is = 0x41;
        d.ports[0].pending_ci = 0x7;
        d.ports[0].irq_asserted = true;
        let b = d.snapshot_state().expect("snapshot");
        let mut d2 = Ahci::new_empty(0);
        assert!(d2.restore_state(&b));
        assert_eq!(d2.ghc, d.ghc);
        assert_eq!(d2.msi_enabled, d.msi_enabled);
        assert_eq!(d2.msi_addr, d.msi_addr);
        assert_eq!(d2.msi_data, d.msi_data);
        assert_eq!(d2.pending_msi, d.pending_msi);
        assert_eq!(d2.ports[0].clb, d.ports[0].clb);
        assert_eq!(d2.ports[0].fb, d.ports[0].fb);
        assert_eq!(d2.ports[0].cmd, d.ports[0].cmd);
        assert_eq!(d2.ports[0].ie, d.ports[0].ie);
        assert_eq!(d2.ports[0].is, d.ports[0].is);
        assert_eq!(d2.ports[0].pending_ci, d.ports[0].pending_ci);
        assert_eq!(d2.ports[0].irq_asserted, d.ports[0].irq_asserted);
        assert!(!d2.restore_state(&b[..4]), "truncated snapshot rejected");
    }

    #[test]
    fn identify_packet_is_a_cdrom() {
        let id = identify_packet();
        assert_eq!(id.len(), 512);
        let w0 = u16::from_le_bytes([id[0], id[1]]);
        assert_eq!(w0, 0x85c0, "ATAPI, removable, device type 5 (CD-ROM)");
        // SeaBIOS's exact classification test.
        assert_eq!((w0 >> 8) & 0x1f, 0x05);
    }
}
