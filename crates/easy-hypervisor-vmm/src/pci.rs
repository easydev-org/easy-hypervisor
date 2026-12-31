//! A minimal PCI host bridge: legacy 0xCF8/0xCFC configuration mechanism plus a device list.
//!
//! SCOPE: this is the pc-machine prerequisite - enough PCI for a guest's PCI core to enumerate a bus with
//! one (or more) functions, read their type-0 config space, size their BARs, and assign addresses.
//! qemu's `q35` uses ECAM (MCFG) on top of the same type-0 config space; the per-function config
//! layout here matches the PCI spec (and qemu hw/pci) byte-for-byte, so adding ECAM later is just an
//! alternate window to the same `read_config`/`write_config`.
//!
//! DEVICES are registered with a vendor/device id, class, and one or more BARs. The bridge answers
//! config reads/writes for (bus,dev,fn) and routes BAR MMIO to the device via `Device::mmio_read`
//! / `Device::mmio_write` (the device decides which BAR offset was hit).

use crate::hv::GuestMem;
use tracing;

/// PCI configuration address/data ports (legacy mechanism, PCI 3.0 3.2.2.3.2).
pub const CONFIG_ADDRESS: u16 = 0xCF8;
pub const CONFIG_DATA: u16 = 0xCFC;

const CONFIG_ENABLE: u32 = 1 << 31;

/// PCI expansion-ROM BAR size: round the image length up to a power of two, minimum 2 KiB (PCI spec).
fn rom_size(len: u64) -> u64 {
    let mut s = 2048u64;
    while s < len {
        s <<= 1;
    }
    s
}

/// A BAR as the guest sees it: a base address, a size, and whether it is I/O (bit0=1) or memory.
#[derive(Clone, Copy, Default)]
pub struct Bar {
    /// Current base programmed by the guest (I/O or memory space).
    pub base: u64,
    /// Size in bytes (power of two).
    pub size: u64,
    /// True for an I/O BAR, false for a memory BAR.
    pub is_io: bool,
    /// For a 64-bit memory BAR (the function consumes two BAR slots).
    pub is_64: bool,
    /// Set while the guest is doing the "write all-ones, read size" sizing probe on this BAR.
    pub probe: bool,
}

impl Bar {
    pub fn mem(size: u64) -> Bar {
        Bar {
            base: 0,
            size,
            is_io: false,
            is_64: false,
            probe: false,
        }
    }
    pub fn io(size: u64) -> Bar {
        Bar {
            base: 0,
            size,
            is_io: true,
            is_64: false,
            probe: false,
        }
    }
    /// A 64-bit prefetchable memory BAR (consumes two BAR slots). qemu's virtio-gpu exposes its
    /// virtio windows as a 64-bit prefetchable BAR; some drivers key off that.
    pub fn mem64(size: u64) -> Bar {
        Bar {
            base: 0,
            size,
            is_io: false,
            is_64: true,
            probe: false,
        }
    }
}

/// The ICH9 LPC (ISA bridge) at bus 0, device 0x1f, function 0. MEASURED with a reference qemu q35
/// trace: OVMF's AcpiTimerLib finds its PM base through this function's config space - it polls
/// ICH9_LPC_ACPI_CTRL (0x44) for ACPI_EN and reads ICH9_LPC_PMBASE (0x40) for the PM I/O base. With
/// the slot absent (all-ones) OVMF cannot locate the PM timer and deadloops. We expose device 0x2918,
/// PMBASE=0x600 (so the PM timer at PMBASE+8 = 0x608 matches our PM timer model) and ACPI_EN set.
pub struct LpcBridge {
    /// ICH9_LPC_PMBASE (0x40): bits 15:7 are the PM I/O base; bit 0 = RTE.
    pmbase: u32,
    /// ICH9_LPC_ACPI_CTRL (0x44): bit 7 = ACPI_EN, bits 2:0 = SCI IRQ select.
    acpi_ctrl: u8,
    /// ICH9_LPC_RCBA (0xF0): Root Complex Register Block BAR, 16 KiB, bit 0 = enable.
    rcrb: u32,
    /// PIRQ[A-D] routing (0x60..=0x63) and PIRQ[E-H] (0x68..=0x6B), qemu reset value 0x80
    /// (PIC route disabled). Seeded by firmware/OS with the ISA IRQ for PIC mode; APIC mode always
    /// uses GSI 16 + pirq (see [`crate::pirq`]).
    pirq: crate::pirq::PirqRegs,
    /// ELCR1/ELCR2 (I/O 0x4D0/0x4D1): edge/level trigger select, one bit per ISA IRQ. The ICH9 LPC
    /// owns them and SeaBIOS's q35 init (`mch_isa_bridge_setup`) writes them unconditionally; keeping
    /// them unmodelled left the write with no home and the read returning 0xff.
    elcr: [u8; 2],
}
impl LpcBridge {
    pub fn new() -> Self {
        LpcBridge {
            // PBASE is a 128-byte aligned address with bit0 = RTE. 0x400 is what q35 uses (PM timer at
            // 0x408); we report 0x600|1 to keep the existing 0x608 PM-timer model the ACPI tables
            // advertise (see the `Some(0x608)` passed to build_loader).
            pmbase: 0x0601,
            acpi_ctrl: 0x80,
            rcrb: 0xFED1_C001,
            pirq: crate::pirq::PirqRegs::new(),
            elcr: [0; 2],
        }
    }
}
impl PciDeviceInfo for LpcBridge {
    fn vendor_id(&self) -> u16 {
        0x8086
    }
    fn device_id(&self) -> u16 {
        0x2918
    } // ICH9 LPC
    fn class(&self) -> (u8, u8, u8) {
        (0x06, 0x01, 0x00)
    } // bridge / ISA
    fn bars(&self) -> Vec<Bar> {
        Vec::new()
    }
    fn mmio_read(&mut self, _b: u8, _o: u64, d: &mut [u8]) {
        for b in d.iter_mut() {
            *b = 0;
        }
    }

    fn config_read(&self, off: u8) -> Option<u8> {
        match off {
            0x40..=0x43 => Some((self.pmbase >> ((off - 0x40) * 8)) as u8),
            0x44 => Some(self.acpi_ctrl),
            0x60..=0x63 => self.pirq.get((off - 0x60) as usize),
            0x68..=0x6B => self.pirq.get((off - 0x68) as usize + 4),
            0xF0..=0xF3 => Some((self.rcrb >> ((off - 0xF0) * 8)) as u8),
            _ => None,
        }
    }
    fn config_write(&mut self, off: u8, val: u8) {
        match off {
            0x40..=0x43 => {
                let shift = (off - 0x40) * 8;
                self.pmbase = (self.pmbase & !(0xffu32 << shift)) | ((val as u32) << shift);
            }
            0x44 => self.acpi_ctrl = val,
            0x60..=0x63 => { self.pirq.set((off - 0x60) as usize, val); }
            0x68..=0x6B => { self.pirq.set((off - 0x68) as usize + 4, val); }
            0xF0..=0xF3 => {
                let shift = (off - 0xF0) * 8;
                self.rcrb = (self.rcrb & !(0xffu32 << shift)) | ((val as u32) << shift);
            }
            _ => {}
        }
    }
    fn lpc_elcr(&self, idx: usize) -> Option<u8> {
        self.elcr.get(idx).copied()
    }
    fn set_lpc_elcr(&mut self, idx: usize, val: u8) -> bool {
        match self.elcr.get_mut(idx) {
            Some(slot) => {
                *slot = val;
                true
            }
            None => false,
        }
    }
    fn pirq_regs(&self) -> Option<crate::pirq::PirqRegs> {
        Some(self.pirq)
    }
    fn snapshot_state(&self) -> Option<Vec<u8>> {
        let mut w = crate::snapshot::W::new();
        w.u32(self.pmbase);
        w.u8(self.acpi_ctrl);
        w.u32(self.rcrb);
        w.bytes(&self.pirq.snapshot());
        w.bytes(&self.elcr);
        Some(w.finished())
    }
    fn restore_state(&mut self, b: &[u8]) -> bool {
        let mut r = crate::snapshot::R::new(b);
        let (Some(pmbase), Some(acpi_ctrl), Some(rcrb)) = (r.u32(), r.u8(), r.u32()) else { return false; };
        let Some(pirq) = r.bytes() else { return false; };
        let Some(elcr) = r.bytes() else { return false; };
        if !self.pirq.restore(pirq) || elcr.len() < 2 { return false; }
        self.pmbase = pmbase;
        self.acpi_ctrl = acpi_ctrl;
        self.rcrb = rcrb;
        self.elcr = [elcr[0], elcr[1]];
        true
    }
}

impl<M: GuestMem> PciDevice<M> for LpcBridge {
    fn mmio_write(&mut self, _b: u8, _o: u64, _d: &[u8], _m: &M) {}
}

/// Minimal Intel PIIX3 ISA/LPC bridge (8086:7000) for the legacy-i440fx personality. qemu's i440fx
/// presents PIIX3 at bus 0 device 1 function 0 (multifunction, header type 0x80) and SeaBIOS's
/// `pci_bios_init_bus` reads its PIRQ router (config 0x60..=0x63) to set up ISA IRQ routing before it
/// will proceed to `pci_probe_devices`. Without a PIIX3 at 1.0 the scan aborts after device 0. This
/// serves the PIRQ router bytes (Q0..Q3) and the standard SMBus BAR sizing so the router read
/// succeeds. Modeled only for the BIOS boot path; OVMF/real OSes use the ICH9 LPC at 1f.0.
pub struct Piix3 {
    /// PIRQ router registers 0x60..=0x63 (PIRQA..D -> ISA IRQ select), qemu reset default 0x80
    /// (PIC route disabled) until firmware/OS programs them.
    pirq: crate::pirq::PirqRegs,
}
impl Default for Piix3 {
    fn default() -> Self { Self::new() }
}
impl Piix3 {
    pub fn new() -> Self {
        // qemu piix_reset programs PIRQ[A-D]_ROUT to 0x80 (PIC routing disabled); SeaBIOS then
        // writes its ISA IRQ table (10,10,11,11).
        Piix3 { pirq: crate::pirq::PirqRegs::new() }
    }
}
impl PciDeviceInfo for Piix3 {
    fn vendor_id(&self) -> u16 { 0x8086 }
    fn device_id(&self) -> u16 { 0x7000 } // PIIX3 ISA bridge
    fn class(&self) -> (u8, u8, u8) { (0x06, 0x01, 0x00) } // bridge / ISA
    fn header_type(&self) -> u8 { 0x80 } // multifunction (PIIX3 also owns IDE/USB funcs in qemu)
    fn revision(&self) -> u8 { 0x00 }
    fn bars(&self) -> Vec<Bar> { Vec::new() }
    fn mmio_read(&mut self, _b: u8, _o: u64, d: &mut [u8]) { for b in d.iter_mut() { *b = 0; } }
    fn config_read(&self, off: u8) -> Option<u8> {
        match off {
            0x60..=0x63 => self.pirq.get((off - 0x60) as usize),
            // ACPI/PM base at 0x40..=0x43 mirrors the ICH9 LPC so the PM timer is found.
            0x40..=0x43 => Some((0x0601u32 >> ((off - 0x40) * 8)) as u8),
            0x44 => Some(0x80),
            _ => None,
        }
    }
    fn config_write(&mut self, off: u8, val: u8) {
        if (0x60..=0x63).contains(&off) {
            self.pirq.set((off - 0x60) as usize, val);
        }
    }
    fn pirq_regs(&self) -> Option<crate::pirq::PirqRegs> {
        Some(self.pirq)
    }
    fn snapshot_state(&self) -> Option<Vec<u8>> {
        let mut w = crate::snapshot::W::new();
        w.bytes(&self.pirq.snapshot());
        Some(w.finished())
    }
    fn restore_state(&mut self, b: &[u8]) -> bool {
        let mut r = crate::snapshot::R::new(b);
        let Some(pirq) = r.bytes() else { return false; };
        self.pirq.restore(pirq)
    }
}
impl<M: GuestMem> PciDevice<M> for Piix3 {    fn mmio_write(&mut self, _b: u8, _o: u64, _d: &[u8], _m: &M) {}
}

/// PIIX3 IDE function (0:1.1, PCI 8086:7010). qemu's `-machine pc` exposes one, and a legacy-BIOS
/// guest (ReactOS's FreeLoader enumerated the whole bus and then its NT kernel sat in an IF=0 spin)
/// expects the chipset to look like the real 430FX: ISA bridge + IDE + ACPI on the SAME multifunction
/// device at 0:1. MEASURED inventory of qemu `info pci` on `-machine pc`:
///
///   0:0.0 8086:1237 host | 0:1.0 8086:7000 ISA | 0:1.1 8086:7010 IDE
///   0:1.3 8086:7113 ACPI | 0:2.0 e1000 | 0:3.0 1234:1111 VGA | 0:4.0 8086:2922 AHCI
///
/// This function is deliberately inert: it advertises zero BARs because the machine keeps its own
/// disk/CD model on the AHCI controller. It exists so PCI enumeration sees the topology the guest's
/// chipset driver probes for, instead of a multifunction ISA bridge whose functions 1..7 read back as
/// "no device".
pub struct Piix3Ide;
impl Default for Piix3Ide {
    fn default() -> Self {
        Self
    }
}
impl PciDeviceInfo for Piix3Ide {
    fn vendor_id(&self) -> u16 {
        0x8086
    }
    fn device_id(&self) -> u16 {
        0x7010
    }
    fn class(&self) -> (u8, u8, u8) {
        (0x01, 0x01, 0x80)
    } // mass storage / IDE / bus-master
    fn revision(&self) -> u8 {
        0x00
    }
    fn header_type(&self) -> u8 {
        0x00
    }
    fn bars(&self) -> Vec<Bar> {
        // Real 7010 has BARs for the bus-master IDE port (0x00), the primary/secondary I/O windows
        // (0x08..0x1F) and a 16-bit native port. Ship the standard PIIX3 layout so a driver that
        // reads them sees a plausible controller; nothing is backed behind them because our disks live
        // on AHCI and qemu's own i440fx reference leaves the same situation for `-machine pc` when no
        // IDE drive is attached.
        let io = |size: u64| Bar {
            base: 0,
            size,
            is_io: true,
            is_64: false,
            probe: false,
        };
        vec![
            io(0x10), // 0x00 bus-master IDE
            io(0x08), // 0x08 primary command block
            io(0x04), // 0x0C primary control block
            io(0x08), // 0x10 secondary command block
            io(0x04), // 0x14 secondary control block
            io(0x10), // 0x18 native/bus-master
        ]
    }
    fn mmio_read(&mut self, _b: u8, _o: u64, d: &mut [u8]) {
        for b in d.iter_mut() {
            *b = 0;
        }
    }
    fn config_read(&self, off: u8) -> Option<u8> {
        // Programming interface 0x09 = 0x80 (bus master IDE), read-only in the standard header.
        match off {
            0x09 => Some(0x80),
            _ => None,
        }
    }
}
impl<M: crate::hv::GuestMem> PciDevice<M> for Piix3Ide {
    fn mmio_write(&mut self, _b: u8, _o: u64, _d: &[u8], _m: &M) {}
}

/// PIIX4 ACPI function (0:1.3, PCI 8086:7113). It carries the PM base (config 0x40..0x43, default
/// 0x0600) so the ACPI PM timer answers at 0x608 — the same address the q35 ICH9 LPC publishes, so
/// machine_pc's existing 0x608 handler keeps working unchanged. It also owns ELCR1/ELCR2
/// (I/O 0x4D0/0x4D1) whenever the ICH9 LPC is absent, because SeaBIOS's i440fx path programs them.
pub struct Piix4Acpi {
    pmbase: u32,
    elcr: [u8; 2],
}
impl Default for Piix4Acpi {
    fn default() -> Self {
        Self::new()
    }
}
impl Piix4Acpi {
    pub fn new() -> Self {
        // qemu's piix4 PM base reset value.
        Piix4Acpi { pmbase: 0x0600, elcr: [0, 0] }
    }
}
impl PciDeviceInfo for Piix4Acpi {
    fn vendor_id(&self) -> u16 {
        0x8086
    }
    fn device_id(&self) -> u16 {
        0x7113
    }
    fn class(&self) -> (u8, u8, u8) {
        (0x06, 0x80, 0x00)
    } // bridge / other
    fn revision(&self) -> u8 {
        0x03
    }
    fn bars(&self) -> Vec<Bar> {
        Vec::new()
    }
    fn mmio_read(&mut self, _b: u8, _o: u64, d: &mut [u8]) {
        for b in d.iter_mut() {
            *b = 0;
        }
    }
    fn config_read(&self, off: u8) -> Option<u8> {
        match off {
            0x40..=0x43 => Some((self.pmbase >> ((off - 0x40) * 8)) as u8),
            // 0x80 = PIRQD..PIRQA routing disable defaults (qemu leaves the router in the ISA bridge);
            // reading 0 here is what piix4 does when the BIOS has not programmed it.
            0x60..=0x63 => Some(0x00),
            _ => None,
        }
    }
    fn config_write(&mut self, off: u8, val: u8) {
        if (0x40..=0x43).contains(&off) {
            let shift = (off - 0x40) * 8;
            self.pmbase = (self.pmbase & !(0xffu32 << shift)) | ((val as u32) << shift);
        }
    }
    fn lpc_elcr(&self, idx: usize) -> Option<u8> {
        self.elcr.get(idx).copied()
    }
    fn set_lpc_elcr(&mut self, idx: usize, val: u8) -> bool {
        match self.elcr.get_mut(idx) {
            Some(slot) => {
                *slot = val;
                true
            }
            None => false,
        }
    }
}
impl<M: crate::hv::GuestMem> PciDevice<M> for Piix4Acpi {
    fn mmio_write(&mut self, _b: u8, _o: u64, _d: &[u8], _m: &M) {}
}

/// A PCI host bridge function at bus 0, device 0, function 0. MEASURED: OVMF's PCI enumeration
/// stops at 0:00.0 if it reads all-ones there (it concludes there is no PCI bus); q35 exposes a
/// host bridge at that slot, so we do too. It is a class-0x06 (bridge) / subclass-0x00 (host) device
/// with no BARs (config space only).
pub struct HostBridge {
    /// q35 MCH PAM (Programmable Attribute Map) registers, config 0x80..=0x92 (19 bytes). A legacy
    /// BIOS (SeaBIOS) writes these to shadow/map the BIOS ROM area (0xC0000..0x100000) into RAM for
    /// execute-in-place. Value 0x33 = read/write RAM (shadowed); 0x00 = ROM. We latch whatever the
    /// BIOS writes and read it back, which is enough for it to believe the remap succeeded.
    pam: [u8; 0x18],
    /// i440fx shadow control bytes (0x58..=0x5F).
    i440fx: [u8; 8],
    /// When true, present as an i440fx host bridge (id 0x1237) so a legacy BIOS takes the CF8 PCI
    /// scan path; otherwise q35 (id 0x29C0) as UEFI and real OSes expect.
    as_i440fx: bool,
}
impl Default for HostBridge {
    fn default() -> Self { Self::new() }
}
impl HostBridge {
    pub fn new() -> Self {
        // Reset default: PAM0 (0x80) reads 0x00, PAM1..6 (0x81..0x92) default to 0x00 (ROM) except
        // PAM0 upper nibble; q35 resets these to 0. Use 0x00; the BIOS programs them.
        HostBridge { pam: [0u8; 0x18], i440fx: [0u8; 8], as_i440fx: false }
    }
    /// Present as an i440fx host bridge (id 0x1237) instead of q35 — for a legacy BIOS boot.
    pub fn with_i440fx() -> Self {
        HostBridge { pam: [0u8; 0x18], i440fx: [0u8; 8], as_i440fx: true }
    }
    /// True when config offset `off` is in the PAM range.
    fn is_pam(off: u8) -> bool { (0x80..=0x97).contains(&off) }
    /// i440fx PAM registers (PAM0..PAM7 at 0x59..0x5F; DRAM row boundary at 0x58). A BIOS that treats
    /// this as i440fx (host bridge id 0x1237) programs these instead of the q35 0x80..0x97 set. Latch
    /// them too so the shadow step succeeds regardless of which chipset profile the guest assumes.
    fn is_i440fx_shadow(off: u8) -> bool { (0x58..=0x5F).contains(&off) }
}
impl PciDeviceInfo for HostBridge {
    fn config_read(&self, off: u8) -> Option<u8> {
        if Self::is_pam(off) {
            Some(self.pam[(off - 0x80) as usize])
        } else if Self::is_i440fx_shadow(off) {
            Some(self.i440fx[(off - 0x58) as usize])
        } else {
            None
        }
    }
    fn config_write(&mut self, off: u8, val: u8) {
        if Self::is_pam(off) {
            self.pam[(off - 0x80) as usize] = val;
        } else if Self::is_i440fx_shadow(off) {
            self.i440fx[(off - 0x58) as usize] = val;
        }
    }
    fn vendor_id(&self) -> u16 {
        0x8086
    }
    fn device_id(&self) -> u16 {
        if self.as_i440fx { 0x1237 } else { 0x29C0 }
    } // i440fx (0x1237) for legacy BIOS, else q35 (0x29C0)
    fn class(&self) -> (u8, u8, u8) {
        (0x06, 0x00, 0x00)
    } // bridge / host
    fn header_type(&self) -> u8 {
        0x00
    }
    fn bars(&self) -> Vec<Bar> {
        Vec::new()
    }
    fn mmio_read(&mut self, _b: u8, _o: u64, d: &mut [u8]) {
        for b in d.iter_mut() {
            *b = 0;
        }
    }

    /// Expose a PCI Express Root Complex capability (cap id 0x10, type 0x4) on the host bridge at
    /// config 0x40. FreeBSD's pci_alloc_msix() blacklists MSI-X system-wide unless at least one PCI
    /// function carries a PCIY_EXPRESS capability ("assume a PCI-express chipset if we have at least
    /// one PCI-express device"); without it FreeBSD reports "unable to allocate MSI" for virtio AND
    /// nvme. A Root Complex capability is the semantically-correct place to advertise this on the host
    /// bridge (qemu q35's 00:00.0 is a PCIe root complex). Linux/OVMF accept a PCIe RC on 00:00.0.
    fn config_caps(&self) -> Option<Vec<u8>> {
        // PCIe capability on a Root Complex (0x14 bytes): version 1 (bits3:0), device/port type =
        // 0x4 Root Complex (bits7:4), slot implemented 0. Device Capabilities Link fields zero.
        let mut c = vec![0u8; 0x14];
        c[0] = 0x10; // PCI_CAP_ID_EXP
        c[1] = 0x00; // next = end
        // PCI Express Capabilities Register: bits 3:0 = capability version (must be 1), bits 7:4 =
        // device/port type (4 = Root Complex). The old value 0x0004 put 4 in the VERSION nibble
        // (version 4) and type 0 (endpoint): illumos rejected it ("PCIe capability with unsupported
        // capability version: 0x4") and treated 00:00.0 as an endpoint. Correct value = 0x0041.
        c[2..4].copy_from_slice(&0x0041u16.to_le_bytes());
        Some(c)
    }
}

impl<M: GuestMem> PciDevice<M> for HostBridge {    fn mmio_write(&mut self, _b: u8, _o: u64, _d: &[u8], _m: &M) {}
}

/// A PCI function attached to the bridge.
///
/// Generic over the guest-memory backend `M` (defaulting to `GuestMemoryMmap`, the KVM path) so the
/// same PCI device source — chipset functions, virtio-pci transports, AHCI, NVMe — runs on either
/// backend. On KVM `PciDevice` with the default parameter keeps working as `Box<dyn PciDevice>`; on
/// easyos the bus is `PciDevice<EasyosGuestMem>`.
/// Per-device interrupt fallback policy, resolved from `[irq]` in the machine config.
///
/// MSI-X is always allowed (devices that have it expose it unconditionally). The two lower tiers are
/// opt-in: `allow_msi` permits exposing/using a PCI MSI capability; `allow_intx` permits exposing the
/// legacy INTx pin/GSI and driving the INTx line. With both false a device is MSI-X only.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IrqPolicy {
    pub allow_msi: bool,
    pub allow_intx: bool,
}

pub trait PciDeviceInfo: Send {
    /// Apply the machine's interrupt fallback policy. Default: devices without MSI/MSI-X/INTx
    /// choices ignore it.
    fn set_irq_policy(&mut self, _policy: IrqPolicy) {}
    /// Re-blit a RAM-backed display device's guest-written framebuffer into its shared screenshot
    /// buffer on demand (the daemon's `/api/screen.png`). Default: nothing to sync. Per-device, so
    /// two VMs in one process never share a display mirror.
    fn refresh_display(&self) {}
    fn vendor_id(&self) -> u16;
    fn device_id(&self) -> u16;
    fn class(&self) -> (u8, u8, u8); // (class, subclass, prog-if)
    /// PCI subsystem device id. Defaults to the device id; virtio devices override it with the
    /// virtio subsystem code (e.g. block = 2) which OVMF's VirtioBlkDxe requires to bind.
    fn subsystem_id(&self) -> u16 {
        self.device_id()
    }
    /// PCI subsystem vendor id (config 0x2c). Defaults to the device vendor id; devices that should
    /// present a qemu-compatible subsystem (stdvga: 1af4:1100) override it.
    fn subsystem_vendor_id(&self) -> u16 {
        self.vendor_id()
    }
    fn header_type(&self) -> u8 {
        0x00
    } // single-function type-0
    /// PCI revision id (config 0x08). Modern-only virtio devices use revision 1; transitional/legacy
    /// use 0. Defaults to 0.
    fn revision(&self) -> u8 {
        0x00
    }
    /// Number of BARs this function exposes (1..=6).
    fn bars(&self) -> Vec<Bar>;
    /// Address of this function's PCI expansion ROM (config 0x30, ROM BAR), or 0 for none. SeaBIOS
    /// discovers and EXECUTES an option ROM (like the VGA BIOS that provides int10/VBE) by reading
    /// config 0x30 on each device; a device with 0x30 == 0 is assumed ROM-less and its option ROM is
    /// never run. The VGA function returns the guest-physical address its vgabios was loaded at
    /// (0xC0000) so SeaBIOS runs it and installs the int10 VBE hooks Haiku/Redox need.
    fn rom_bar(&self) -> u32 {
        0
    }
    /// Optional PCI expansion ROM image (config 0x30 ROM BAR), read-only. When present the bridge
    /// exposes it as a ROM BAR of size round_up_pow2(image_len) and routes reads in [base, base+size)
    /// to it. Used by VGA devices to give firmware/OpenCore the VGA option ROM (VBE mode table).
    fn expansion_rom(&self) -> Option<&'static [u8]> {
        None
    }
    /// Read `len` bytes from the function's MMIO BAR region `bar` at `offset`.
    fn mmio_read(&mut self, bar: u8, offset: u64, data: &mut [u8]);
    /// Optional raw byte of configuration space at `off` (0x00..0xFF) beyond the standard type-0
    /// header fields the bridge synthesizes. Used by chipset functions (e.g. the LPC bridge's PMBASE
    /// register at 0x40) whose registers live in config space but are not vendor capabilities.
    fn config_read(&self, _off: u8) -> Option<u8> {
        None
    }
    /// Write a device-specific config byte (paired with `config_read`).
    fn config_write(&mut self, _off: u8, _val: u8) {}
    /// The IRQ line (GSI) this function asserts, if any.
    fn gsi(&self) -> Option<u32> {
        None
    }
    /// PCI interrupt pin: 0 = none, 1 = INTA, 2 = INTB, 3 = INTC, 4 = INTD. Devices that raise a legacy
    /// INTx interrupt must report their pin here (config 0x3d) or the OS sees IRQ 0 / no route and
    /// request_irq() fails (e.g. virtio-pci "failed to find virt queues"). The pin is mapped to a GSI
    /// through the ACPI _PRT.
    fn interrupt_pin(&self) -> u8 {
        0
    }
    /// Called by the loop to drive IRQs; returns (assert, deassert) work for the machine.
    fn irq_actions(&mut self) -> (bool, bool) {
        (false, false)
    }
    /// Current level of this function's INTx line (true = asserted), queried by the PIRQ model
    /// after calling `irq_actions()` (which lets stateful devices update their ack/deassert
    /// bookkeeping). Unlike the edge-oriented `irq_actions` result this is idempotent and can be
    /// OR-ed across devices sharing a PIRQ wire. Default: never asserted.
    fn intx_level(&self) -> bool {
        false
    }
    /// Reset the device to power-on state on a guest-requested system reset (0xCF9). Default no-op.
    fn reset(&mut self) {}
    /// Optional vendor capability chain placed in config space starting at byte 0x40. Returns the
    /// capability-list bytes (a chain of `virtio_pci_cap` structs); the status register's
    /// CAPABILITIES_LIST bit is synthesized by the bridge when this is non-empty.
    fn config_caps(&self) -> Option<Vec<u8>> {
        None
    }
    /// If the device has a pending MSI to deliver (address, data), return and clear it. The run loop
    /// calls `Kvm::signal_msi` with it. Used by the NVMe controller, which needs a real interrupt.
    /// True when this PCI function overrides any of `poll_net`/`poll_hid`/`poll_pci_dma` with real
    /// background work. The run loop skips building a DMA view and dispatching the three polls for
    /// slots that do not (e.g. NVMe, LPC bridge, plain virtio-blk with no worker pending).
    fn wants_pci_poll(&self) -> bool {
        false
    }
    /// Periodic device poll for devices that do background work (e.g. virtio-net's slirp TCP
    /// forwarder draining host->guest data). Default: nothing. Returns true if it queued RX frames.
    fn poll_net(&mut self, _mem: &crate::GuestMem) -> bool {
        false
    }
    /// Periodic host->guest poll with a DMA view (IOMMU-translating for managed endpoints).
    /// Default: the identity view forwards to [`PciDeviceInfo::poll_net`].
    fn poll_net_dma(&mut self, mem: &crate::virtio_iommu::DmaView<'_>) -> bool {
        if let crate::virtio_iommu::DmaView::Plain(m) = mem {
            self.poll_net(m)
        } else {
            false
        }
    }
    /// HID poll with a DMA view. Default: the identity view forwards to [`PciDeviceInfo::poll_hid`].
    fn poll_hid_dma(&mut self, mem: &crate::virtio_iommu::DmaView<'_>) -> bool {
        if let crate::virtio_iommu::DmaView::Plain(m) = mem {
            self.poll_hid(m)
        } else {
            false
        }
    }

    /// Periodic poll for a HID device (xHCI): drain queued key/mouse events and complete any pending
    /// interrupt-IN TRBs by DMA into guest memory. Returns true if it delivered something. Default no-op.
    fn poll_hid(&mut self, _mem: &crate::GuestMem) -> bool {
        false
    }

    fn take_pending_msi(&mut self) -> Option<(u64, u32)> {
        None
    }
    /// Host-side device-specific control: change virtio-mem requested size (no-op for others).
    fn request_mem_size(&mut self, _size: u64) {}
    /// Phase G: attach/remove an evio-blk volume backend disk (virtio-blk only).
    fn add_volume(&mut self, _id: u32, _disk: Box<dyn crate::disk::Disk>, _read_only: bool) -> bool {
        false
    }
    fn remove_volume(&mut self, _id: u32) -> bool {
        false
    }
    fn volume_ids(&self) -> Vec<u32> {
        Vec::new()
    }
    /// Phase G/H: announce an evio volume/port over the evio-channel control plane.
    fn evio_volume_add(&mut self, _id: u32, _sectors: u64, _read_only: bool) -> bool {
        false
    }
    fn evio_volume_remove(&mut self, _id: u32) -> bool {
        false
    }
    fn evio_port_add(&mut self, _port: u32, _mac: [u8; 6]) -> bool {
        false
    }
    fn evio_port_remove(&mut self, _port: u32) -> bool {
        false
    }
    fn evio_port_ids(&self) -> Vec<u32> {
        Vec::new()
    }
    /// Phase I: request guest evio-channel statistics (STATS_REQ); false if not supported.
    fn evio_request_stats(&mut self) -> bool {
        false
    }
    /// Phase I: host-side evio-channel counters: (rx_frames, tx_frames, requests, last_reply).
    fn evio_stats(&self) -> (u64, u64, u64, Option<(u64, u64, u64)>) {
        (0, 0, 0, None)
    }
    /// Host-side balloon control: ask the guest to return `pages` pages (virtio-balloon).
    fn request_inflate(&mut self, _pages: u32) {}
    /// Host-side input event (virtio-input).
    fn push_input_event(&mut self, _ev: crate::input::InputEvent) {}
    /// Host-side balloon control: ask the guest to report free pages (FREE_PAGE_HINT).
    fn request_free_page_hint(&mut self) {}
    /// Pages currently ballooned (virtio-balloon `actual`).
    fn balloon_actual(&self) -> u32 {
        0
    }
    /// Host-side device-specific status: `(region, block, plugged, requested)` for virtio-mem.
    fn mem_status(&self) -> Option<(u64, u64, u64, u64)> {
        None
    }
    /// Per-loop poll for an async PCI device (e.g. the virtio-blk io_uring worker). Returns true if
    /// a completion raised an MSI that should be injected now (drained via take_pending_msi).
    fn poll_pci_dma(&mut self, _mem: &crate::virtio_iommu::DmaView<'_>) -> bool {
        false
    }
    /// Kick eventfds of a queue serviced by a dedicated in-process worker thread (PCI virtio-net
    /// TX/control): (queue index, raw eventfd). The machine starts one worker per fd that waits on
    /// the eventfd and calls `service_kick`.
    fn kick_fds(&self) -> Vec<(u32, crate::RawFd)> {
        Vec::new()
    }
    /// Service a queue notify received on an ioeventfd (called by the device's worker thread,
    /// which then drains the device's pending MSI via `take_pending_msi`/`drain_pci_msi`).
    fn service_kick(&mut self, _qidx: u32, _mem: &crate::virtio_iommu::DmaView<'_>) {}
    /// Worker idle hook: flush completion interrupts deferred by kick coalescing (the worker
    /// calls this when no new kick arrived within its short poll window).
    fn flush_kick_irq(&mut self) {}
    /// Backing fd pair (buffered, optional O_DIRECT) for a device that runs on a dedicated io_uring
    /// worker (PCI virtio-blk). Default: none.
    fn blk_worker_fds(&self) -> Option<(crate::RawFd, Option<crate::RawFd>)> {
        None
    }
    /// Install the dedicated block worker for virtqueue `q` (PCI virtio-blk). Default: ignore.
    #[cfg(feature = "dev-virtio-blk")]
    fn install_blk_worker(&mut self, _q: usize, _w: crate::virtio_blk_worker::BlkWorker) {}
    /// Number of virtqueues of a PCI virtio-blk function (for per-queue worker spawn). Default 1.
    fn blk_queue_count(&self) -> usize {
        1
    }
    /// P5: install the child-process virtio-blk backend (Unix only).
    #[cfg(unix)]
    fn install_blk_proc(&mut self, _p: crate::virtio_blk_worker::BackendProc) {}
    /// P5: completion eventfd the reactor should watch for a child-process backend.
    #[cfg(unix)]
    fn blk_backend_notify_fd(&self) -> Option<crate::RawFd> { None }

    /// Kick eventfds that should be registered as KVM ioeventfds once the BAR is programmed:
    /// `(bar index, offset within the BAR, datamatch value, raw eventfd)`. Devices whose data plane
    /// runs in an external process (vhost-user) return their per-queue kick fds here so a guest
    /// notify signals the back-end directly without a vmexit.
    fn ioevent_specs(&self) -> Vec<(u8, u64, u32, crate::RawFd)> {
        Vec::new()
    }

    /// Completion eventfds the run-loop reactor should watch to wake a parked vCPU (vhost-user
    /// call fds written by the back-end): (queue, raw fd, pending completion bitmask).
    /// Future-based completion signal of a dedicated async worker (P1-3), if any.
    fn completion_signal(&self) -> Option<crate::defer::EventSignal> {
        None
    }
    fn completion_watch_fds(
        &self,
    ) -> Vec<(
        u32,
        crate::RawFd,
        std::sync::Arc<std::sync::atomic::AtomicU64>,
        std::sync::Arc<std::sync::atomic::AtomicU64>,
    )> {
        Vec::new()
    }
    /// Per-queue MSI message (address, data) when the device's completion interrupt for that queue
    /// can be delivered by a direct KVM IRQFD; None for queues without a valid MSI-X target or for
    /// devices that do not support offloaded interrupts.
    fn direct_irq_targets(&self) -> Vec<Option<(u64, u32)>> {
        Vec::new()
    }
    /// Enable/disable the direct-irqfd marker for queue `q`.
    fn set_irq_offloaded(&mut self, _q: usize, _active: bool) {}
    /// True when the completion interrupt for queue `q` is offloaded to a KVM IRQFD (the software
    /// transport must not also raise an MSI/INTx for it).
    fn irq_offloaded(&self, _q: usize) -> bool {
        false
    }
    /// True when the device supports direct-irqfd delivery (vhost-user data plane).
    fn supports_direct_irq(&self) -> bool {
        false
    }
    /// Switch queue `q`'s completion eventfd to/from direct KVM IRQFD delivery (returns the fd to
    /// register when `on`, None on failure/unsupported).
    fn set_direct_irq(&mut self, _q: usize, _on: bool) -> Option<crate::RawFd> {
        None
    }
    /// Monotonic generation of the device's MSI-X configuration; bumped on guest MSI-X writes so the
    /// machine knows when to refresh direct-irqfd routes.
    fn direct_irq_generation(&self) -> u64 {
        0
    }
    /// Route this device's DMA through the virtio-iommu state as endpoint `endpoint` (PCI BDF).
    fn set_iommu(
        &mut self,
        _endpoint: u32,
        _state: std::sync::Arc<std::sync::Mutex<crate::virtio_iommu::IommuState>>,
    ) {
    }
    /// The (endpoint, state) binding installed by [`PciDeviceInfo::set_iommu`], if any.
    fn iommu_binding(
        &self,
    ) -> Option<(u32, std::sync::Arc<std::sync::Mutex<crate::virtio_iommu::IommuState>>)> {
        None
    }
    /// Config name matched by `[virtio.iommu] devices` (e.g. "virtio-blk"), if supported.
    fn iommu_kind(&self) -> Option<&'static str> {
        None
    }
    /// True when the guest driver negotiated the evio extension feature bit (evio-managed mode).
    fn evio_managed(&self) -> bool {
        false
    }
    /// Serialize device state for VM snapshots (transport/device registers + queue cursors; guest
    /// RAM is saved separately). `None` = not snapshottable.
    fn snapshot_state(&self) -> Option<Vec<u8>> {
        None
    }
    /// Restore state written by [`PciDeviceInfo::snapshot_state`].
    fn restore_state(&mut self, _b: &[u8]) -> bool {
        false
    }
    /// Let a device with an external data plane quiesce before a snapshot (see
    /// `VirtioDevice::prepare_snapshot`).
    fn prepare_snapshot(&mut self) {}
    /// Re-enable/reconnect after a snapshot save or restore.
    fn resume_after_snapshot(&mut self) {}
    /// JSON status for `vhost_user_status` (None for devices not backed by vhost-user).
    fn vhost_user_status(&self) -> Option<String> {
        None
    }

    /// VGA dispi register hook (Bochs VBE). `is_index` true for a write to the index port 0x1CE
    /// (select register), false for data port 0x1CF. `write` distinguishes direction. Returns the
    /// value for a data read; ignored otherwise. Default: the device is not a VGA.
    fn vga_dispi(&mut self, _is_index: bool, _write: bool, _val: u16) -> Option<u16> {
        None
    }

    /// Legacy VGA I/O port hook for ports 0x3B0..=0x3DF (CRTC/sequencer/graphics/attribute/DAC/misc).
    /// OS loaders program these directly to finish a VBE graphics mode. `write` distinguishes
    /// direction. Returns Some(value) for a read or Some(0) for a consumed write, None if the device
    /// does not decode the port. Default: not a VGA.
    fn vga_io(&mut self, _port: u16, _write: bool, _val: u8) -> Option<u8> {
        None
    }

    /// ICH9 LPC ELCR1/ELCR2 (I/O 0x4D0/0x4D1) read: `idx` 0 = ELCR1, 1 = ELCR2. SeaBIOS's q35
    /// initialisation writes both unconditionally and a guest may read them back. Default: this
    /// function does not own the ELCR.
    fn lpc_elcr(&self, _idx: usize) -> Option<u8> {
        None
    }

    /// ICH9 LPC ELCR1/ELCR2 write. Returns true when the device owns the register.
    fn set_lpc_elcr(&mut self, _idx: usize, _val: u8) -> bool {
        false
    }

    /// The south bridge's PIRQ routing registers, when this function owns them (ICH9 LPC or PIIX3
    /// ISA bridge). The bridge reads this to route each private PIRQ line onto the guest's PIC
    /// IRQ as well as the fixed APIC GSI 16+pirq.
    fn pirq_regs(&self) -> Option<crate::pirq::PirqRegs> {
        None
    }
}

/// A PCI function's MMIO write path. Only this method needs the guest-memory backend `M`, so the
/// rest of the device surface lives on the non-generic [`PciDeviceInfo`] supertrait — keeping calls
/// like `dev.vendor_id()` unambiguous on both backends. `M` defaults to `GuestMemoryMmap` (KVM), so
/// `Box<dyn PciDevice>` continues to mean the KVM path.
pub trait PciDevice<M: crate::hv::GuestMem = vm_memory::GuestMemoryMmap>: PciDeviceInfo {
    /// Write `data` to the function's MMIO BAR region `bar` at `offset`.
    fn mmio_write(&mut self, bar: u8, offset: u64, data: &[u8], mem: &M);
    /// Write with a DMA view. Default: the identity view forwards to [`PciDevice::mmio_write`].
    /// Devices that support virtio-iommu override this to translate DMA through the view.
    fn mmio_write_dma(
        &mut self,
        bar: u8,
        offset: u64,
        data: &[u8],
        mem: &crate::virtio_iommu::DmaView<'_, M>,
    ) {
        if let crate::virtio_iommu::DmaView::Plain(m) = mem {
            self.mmio_write(bar, offset, data, m);
        }
    }
}

/// A registered device at (bus, dev, fn).
pub struct Slot<M: crate::hv::GuestMem = vm_memory::GuestMemoryMmap> {
    pub bus: u8,
    pub dev: u8,
    pub func: u8,
    pub dev_obj: Box<dyn PciDevice<M>>,
    /// BARs live alongside the device; the bridge owns the guest-programmed addresses.
    pub bars: Vec<Bar>,
    /// Expansion-ROM sizing probe latch: set while the guest writes the all-ones probe to config
    /// 0x30 to read back the ROM region size. Mirrors `Bar::probe` but for the ROM BAR.
    pub rom_probe: bool,
    /// Guest-programmed expansion-ROM BAR base + enable (bit0) for devices exposing
    /// `expansion_rom()`. 0xFFFF_FFFF latches the size probe.
    pub rom_base: u32,
    /// PCI command register (config 0x04). Persisted so pci_enable_device()/reads see the bits the
    /// guest set (MEM/IO/bus-master). MEASURED: returning 0 always made some drivers (nvme) fail
    /// probe with -EINVAL after "enabling device".
    pub command: u16,
    /// PCI interrupt line register (config 0x3c). Standard R/W: the guest/OS writes the IRQ it
    /// assigned and reads it back. MEASURED (Windows 11 PnP rescan): the OS clears 0x3c to 0 during
    /// rebalance and expects to read 0 back (qemu: @0x3c -> 0x100 after write 0). Returning the
    /// static ACPI GSI instead (0x0f) made the assigned IRQ and the reported line disagree.
    pub irq_line: u8,
    /// PCI status register (config 0x06/0x07): sticky error bits cleared by writing 1 (W1C).
    /// qemu's pci_default_write_config clears them on `@0x6 <- 0xf900`. We keep 0 (no error bits)
    /// and simply absorb W1C writes; CAPABILITIES_LIST (0x10) stays set when caps exist.
    pub status_w1c: u16,
}

/// The host bridge: a flat list of slots (single bus, like a microvm's one PCI bus).
pub struct PciBridge<M: crate::hv::GuestMem = vm_memory::GuestMemoryMmap> {
    pub slots: Vec<Slot<M>>,
    /// The legacy config-address latch (written to 0xCF8).
    pub addr_latch: u32,
    /// Interrupt fallback policy applied to every device added to this bridge.
    pub irq_policy: IrqPolicy,
    /// True if ANY slot has an I/O-space BAR. Lets the PIO fast paths skip the full slot scan
    /// (`find_io`) on every guest port access when no device uses I/O BARs (the common modern-PCI
    /// case: only virtio-blk/net/gpu + NVMe/AHCI, all MMIO). MEASURED: q35 serial was ~1.8x slower
    /// than microvm because every COM1 byte exit walked all PCI slots twice (read+write).
    pub has_io_bars: bool,
    /// True if ANY slot has a memory BAR (fast-path for `find_mmio`).
    pub has_mmio_bars: bool,
    /// PIRQ swizzle scheme of the south bridge (ICH9 q35: PIRQ E-H for slots 0..24; PIIX3 i440fx:
    /// PIRQ A-D). Set by the pc machine; `None` = device `gsi()` is used verbatim (microvm, tests).
    pub pirq_scheme: Option<crate::pirq::Scheme>,
    /// 8 private PIRQ line levels (bit per PIRQ A..H), mirrored into the ICH9/PIIX LPC so the
    /// turquoise LPC can deliver them to the in-kernel PIC as ELCR level lines and the APIC as
    /// GSI 16+pirq. Devices in a slot share the line via OR; a PIRQ line is `(slot+intx)%8`.
    pub pirq_level: [bool; crate::pirq::MAX_PIRQS],
    /// Per-ISA-IRQ level currently driven into the 8259 PIC (OR of every PIRQ mapped to that IRQ by
    /// PIRQx_ROUT, qemu ich9_lpc_update_pic). 16 ISA IRQ lines.
    pub pic_irq_level: [bool; 16],
}

impl<M: crate::hv::GuestMem> PciBridge<M> {
    pub fn new() -> Self {
        PciBridge {
            slots: Vec::new(),
            addr_latch: 0,
            irq_policy: IrqPolicy::default(),
            has_io_bars: false,
            has_mmio_bars: false,
            pirq_scheme: None,
            pirq_level: [false; crate::pirq::MAX_PIRQS],
            pic_irq_level: [false; 16],
        }
    }

    /// A bridge whose devices all receive `policy` (MSI-X only by default).
    pub fn with_irq_policy(policy: IrqPolicy) -> Self {
        PciBridge {
            slots: Vec::new(),
            addr_latch: 0,
            irq_policy: policy,
            has_io_bars: false,
            has_mmio_bars: false,
            pirq_scheme: None,
            pirq_level: [false; crate::pirq::MAX_PIRQS],
            pic_irq_level: [false; 16],
        }
    }

    /// PIRQ wire for a slot/pin (pin is 1-based INTA..D) under the bridge's scheme.
    pub fn pirq_for_pin(&self, dev: u8, pin: u8) -> Option<u8> {
        let scheme = self.pirq_scheme?;
        Some(crate::pirq::pirq_for(scheme, dev, pin.saturating_sub(1)))
    }

    /// The PIRQ routing registers currently programmed into the south bridge (LPC/PIIX).
    pub fn pirq_regs(&self) -> Option<crate::pirq::PirqRegs> {
        self.slots.iter().find_map(|s| s.dev_obj.pirq_regs())
    }

    /// Swizzled PIRQ for each slot that asserts INTx, in slot order:
    /// `(slot_index, pirq)` (empty when no PIRQ scheme is configured or no INTx device exists).
    pub fn slot_pirqs(&self) -> Vec<(usize, u8)> {
        let Some(scheme) = self.pirq_scheme else { return Vec::new() };
        self.slots
            .iter()
            .enumerate()
            .filter_map(|(si, s)| {
                let pin = s.dev_obj.interrupt_pin();
                if pin == 0 {
                    return None;
                }
                Some((si, crate::pirq::pirq_for(scheme, s.dev, pin - 1)))
            })
            .collect()
    }

    pub fn add(&mut self, bus: u8, dev: u8, func: u8, mut dev_obj: Box<dyn PciDevice<M>>) {
        dev_obj.set_irq_policy(self.irq_policy);
        let bars = dev_obj.bars();
        if bars.iter().any(|b| b.is_io) {
            self.has_io_bars = true;
        }
        if bars.iter().any(|b| !b.is_io) {
            self.has_mmio_bars = true;
        }
        // qemu resets PCI_INTERRUPT_LINE (0x3c) to 0; firmware/OS then programs it. Under the PIRQ
        // model the device's constructor gsi is not a routed IRQ number, so start at 0 too.
        let irq_line = if self.pirq_scheme.is_some() {
            0
        } else {
            dev_obj.gsi().map(|g| g as u8).unwrap_or(0)
        };
        self.slots.push(Slot {
            bus,
            dev,
            func,
            dev_obj,
            bars,
            rom_probe: false,
            rom_base: 0,
            command: 0,
            irq_line,
            status_w1c: 0,
        });
    }

    /// Serialize the bridge-level PCI state: the legacy config latch, and for each slot its
    /// guest-programmed BARs (base/probe), command register, ROM probe latch, plus the device's own
    /// transport state via [`PciDeviceInfo::snapshot_state`]. Slot ordering is the creation order.
    pub(crate) fn snapshot_state(&self) -> Vec<u8> {
        let mut w = crate::snapshot::W::new();
        w.u32(self.addr_latch);
        for b in self.pirq_level { w.bool(b); }
        for b in self.pic_irq_level { w.bool(b); }
        w.u32(self.slots.len() as u32);
        for s in &self.slots {
            w.u8(s.bus);
            w.u8(s.dev);
            w.u8(s.func);
            w.u8(s.irq_line);
            w.u16(s.command);
            w.bool(s.rom_probe);
            w.u32(s.bars.len() as u32);
            for b in &s.bars {
                w.u64(b.base);
                w.bool(b.probe);
            }
            match s.dev_obj.snapshot_state() {
                Some(dev) => { w.u8(1); w.bytes(&dev); }
                None => w.u8(0),
            }
        }
        w.finished()
    }

    /// Quiesce every device's external data plane before a snapshot.
    pub(crate) fn prepare_snapshot(&mut self) {
        for s in self.slots.iter_mut() {
            s.dev_obj.prepare_snapshot();
        }
    }

    /// Resume/reconnect every device's external data plane after a snapshot save or restore.
    pub(crate) fn resume_after_snapshot(&mut self) {
        for s in self.slots.iter_mut() {
            s.dev_obj.resume_after_snapshot();
        }
    }

    /// Collect per-device vhost-user status JSON fragments.
    pub(crate) fn vhost_user_status(&self) -> Vec<String> {
        self.slots
            .iter()
            .filter_map(|s| s.dev_obj.vhost_user_status())
            .collect()
    }

    /// Restore state written by [`PciBridge::snapshot_state`].
    pub(crate) fn restore_state(&mut self, bytes: &[u8]) -> bool {
        let mut r = crate::snapshot::R::new(bytes);
        let Some(latch) = r.u32() else { return false; };
        for b in self.pirq_level.iter_mut() {
            let Some(v) = r.bool() else { return false; };
            *b = v;
        }
        for b in self.pic_irq_level.iter_mut() {
            let Some(v) = r.bool() else { return false; };
            *b = v;
        }
        let Some(n) = r.u32() else { return false; };
        if n as usize != self.slots.len() { return false; }
        self.addr_latch = latch;
        for s in self.slots.iter_mut() {
            let (Some(bus), Some(dev), Some(func), Some(irq_line), Some(cmd)) = (r.u8(), r.u8(), r.u8(), r.u8(), r.u16()) else { return false; };
            s.irq_line = irq_line;
            let Some(rom) = r.bool() else { return false; };
            if (bus, dev, func) != (s.bus, s.dev, s.func) { return false; }
            s.command = cmd;
            s.rom_probe = rom;
            let Some(nb) = r.u32() else { return false; };
            if nb as usize != s.bars.len() { return false; }
            for b in s.bars.iter_mut() {
                let (Some(base), Some(probe)) = (r.u64(), r.bool()) else { return false; };
                b.base = base;
                b.probe = probe;
            }
            let Some(has) = r.u8() else { return false; };
            if has != 0 {
                let Some(devb) = r.bytes() else { return false; };
                if !s.dev_obj.restore_state(devb) { return false; }
            }
        }
        true
    }

    fn find(&mut self, bus: u8, dev: u8, func: u8) -> Option<&mut Slot<M>> {
        self.slots
            .iter_mut()
            .find(|s| s.bus == bus && s.dev == dev && s.func == func)
    }
    fn find_ref(&self, bus: u8, dev: u8, func: u8) -> Option<&Slot<M>> {
        self.slots
            .iter()
            .find(|s| s.bus == bus && s.dev == dev && s.func == func)
    }

    /// Decode the legacy config address latch into (enable, bus, dev, func, reg).
    pub fn decode_addr(a: u32) -> (bool, u8, u8, u8, u8) {
        let enable = a & CONFIG_ENABLE != 0;
        let bus = ((a >> 16) & 0xff) as u8;
        let dev = ((a >> 11) & 0x1f) as u8;
        let func = ((a >> 8) & 0x7) as u8;
        let reg = (a & 0xfc) as u8;
        (enable, bus, dev, func, reg)
    }

    /// Read `len` bytes of config space at `reg` for the function, synthesizing the standard type-0
    /// header (ids, class, header type, BARs) and delegating vendor-specific bytes as zero.
    pub fn read_config(&mut self, bus: u8, dev: u8, func: u8, reg: u8, len: usize) -> u32 {
        let ret = self.read_config_inner(bus, dev, func, reg, len);
        if crate::envcfg::flag("EHYP_TRACE_PCI_CFG") && bus == 0 {
            eprintln!("PCICFG_RD dev={} reg={:#x} len={} val={:#x}", dev, reg, len, ret);
        }
        ret
    }
    fn read_config_inner(&mut self, bus: u8, dev: u8, func: u8, reg: u8, len: usize) -> u32 {
        let slot = match self.find_ref(bus, dev, func) {
            Some(s) => s,
            None => return 0xFFFF_FFFF, // no function: all ones (PCI "absent")
        };
        let mut out = [0u8; 4];
        for (i, o) in out.iter_mut().enumerate().take(len.min(4)) {
            *o = self.config_byte(slot, reg.wrapping_add(i as u8));
        }
        u32::from_le_bytes(out)
    }

    /// One byte of type-0 config space for a function.
    fn config_byte(&self, slot: &Slot<M>, off: u8) -> u8 {
        // Device-specific config bytes (e.g. the LPC bridge's PMBASE at 0x40, or xHCI's MSI
        // capability pointer + status at 0x06/0x34) take precedence. Every device's config_read
        // returns None for standard-header offsets it does not own (verified: LPC/NVMe/AHCI/e1000/
        // virtio only answer their own cap or PMBASE windows), so querying it for ALL offsets is
        // safe — and required: Xhci::config_read synthesizes the CAPABILITIES_LIST status bit (0x06)
        // and capability pointer (0x34) that live in the type-0 header; restricting config_read to
        // off >= 0x40 made illumos see no capabilities, skip MSI, fall back to FIXED INTx, time out
        // its Enable Slot command and panic in xhci_fm_runtime_reset ("XHCI runtime reset required").
        if let Some(b) = slot.dev_obj.config_read(off) {
            return b;
        }
        // Vendor capability chain, if any, lives at 0x40.. (served below).
        let caps = slot.dev_obj.config_caps();
        // Standard type-0 header fields.
        let (vid, did) = (slot.dev_obj.vendor_id(), slot.dev_obj.device_id());
        let (cls, sub, pi) = slot.dev_obj.class();
        match off {
            0x00 => (vid & 0xff) as u8,
            0x01 => (vid >> 8) as u8,
            0x02 => (did & 0xff) as u8,
            0x03 => (did >> 8) as u8,
            0x04 => (slot.command & 0xff) as u8, // command low
            0x05 => (slot.command >> 8) as u8,   // command high
            0x06 => {
                (slot.status_w1c & 0xff) as u8
                    | if caps.is_some() { 0x10 } else { 0x00 }
            } // status low: CAPABILITIES_LIST + sticky W1C bits
            0x07 => (slot.status_w1c >> 8) as u8, // status high
            0x08 => slot.dev_obj.revision(), // revision id (0 = transitional/legacy)
            0x09 => pi,
            0x0a => sub,
            0x0b => cls,
            0x0c => 0x00, // cache line
            0x0d => 0x00, // latency
            0x0e => slot.dev_obj.header_type(),
            0x0f => 0x00, // BIST
            // BARs start at 0x10; each memory BAR is 4 bytes (or 8 for 64-bit), I/O 4 bytes.
            0x10..=0x27 => self.bar_byte(slot, off),
            0x2c => (slot.dev_obj.subsystem_vendor_id() & 0xff) as u8, // subsystem vendor
            0x2d => (slot.dev_obj.subsystem_vendor_id() >> 8) as u8,
            0x2e => (slot.dev_obj.subsystem_id() & 0xff) as u8, // subsystem id (virtio: device type)
            0x2f => (slot.dev_obj.subsystem_id() >> 8) as u8,
            // 0x30..0x33 = Expansion ROM base address register. Non-zero tells SeaBIOS the device
            // has an option ROM at that address, which it then copies/executes (the vgabios that
            // provides int10 VBE). The low 11 bits are the enable/region-size mask; SeaBIOS expects
            // the base aligned and the enable bit set after it enables decode. We keep the base
            // (0xC0000) visible; bit0 (enable) reads 1 so SeaBIOS treats the ROM as present.
            0x30..=0x33 => {
                if let Some(rom) = slot.dev_obj.expansion_rom() {
                    let size = rom_size(rom.len() as u64);
                    let val = if slot.rom_base == 0xFFFF_FFFF {
                        (!(size - 1)) as u32 & !0x1
                    } else {
                        (slot.rom_base & !0x1) | (slot.rom_base & 1)
                    };
                    return ((val >> (((off - 0x30) as u32) * 8)) & 0xff) as u8;
                }
                let rb = slot.dev_obj.rom_bar();
                if rb == 0 {
                    0x00
                } else if slot.rom_probe {
                    // Sizing probe: report the alignment mask for the ROM's size. SeaBIOS writes
                    // all-ones then expects ~(size-1) so it learns the ROM region size, assigns a
                    // base, and runs the option ROM. vgabios-stdvga is 0x9A00 (rounded up to a power
                    // of two 0x10000 = 64 KiB), so 0x10000-1 mask. Low (enable) bit reads 0 in probe
                    // mode per PCI spec.
                    let mask: u32 = 0xFFFF_0000; // size 0x10000
                    ((mask >> (8 * (off - 0x30))) & 0xff) as u8
                } else {
                    let v = rb | 0x1u32;
                    ((v >> (8 * (off - 0x30))) & 0xff) as u8
                }
            }
            0x34 => {
                if caps.is_some() {
                    0x40
                } else {
                    0x00
                }
            } // capability list pointer
            0x3c => slot.irq_line, // interrupt line (R/W; firmware writes the PIRQ ISA IRQ)
            0x3d => slot.dev_obj.interrupt_pin(), // interrupt pin (INTA..D)
            0x3e => 0x00,
            0x3f => 0x00,
            _ if off >= 0x40 => {
                if let Some(c) = &caps {
                    let i = (off - 0x40) as usize;
                    return c.get(i).copied().unwrap_or(0);
                }
                0x00
            }
            _ => 0x00,
        }
    }

    /// BAR bytes, including the "size probe" behavior: writing all-ones and reading back tells the
    /// guest the BAR size (PCI 3.0 6.2.5.1). We don't track the all-ones probe explicitly; instead
    /// we report the BAR base, and on a size-probe (write 0xFFFFFFFF) we return ~(size-1) mask.
    fn bar_byte(&self, slot: &Slot<M>, off: u8) -> u8 {
        // BAR index by walking slot.bars and their slot widths.
        let mut byte_off = 0x10u32;
        for (bi, bar) in slot.bars.iter().enumerate() {
            let width = if bar.is_64 && !bar.is_io { 8u32 } else { 4u32 };
            if (off as u32) >= byte_off && (off as u32) < byte_off + width {
                let rel = ((off as u32) - byte_off) as u64;
                // Value the guest reads: the programmed base (low bits masked per BAR type), except
                // in the "probe" state we return the size mask. Since we always report base, the
                // guest's sizing probe of 0xFFFFFFFF will read back our base; to be spec-correct for
                // sizing we return ~(size-1) masked with the address, but only the guest knows it is
                // probing. qemu tracks it; we emulate the common result by returning base for reads
                // and remembering writes below.
                let v = if bar.probe {
                    // Sizing probe: report ~(size-1), with the low type bits: I/O keeps bit1..0 = 01,
                    // memory keeps bit3..0 = 0; a 64-bit prefetchable BAR keeps 0xc (type 10 |
                    // prefetchable bit2), matching qemu's virtio-blk-pci BAR4 probe (0xffffc00c).
                    let mask = !(bar.size - 1);
                    if bar.is_io {
                        (mask & !0x3u64) | 0x1
                    } else if bar.is_64 {
                        (mask & !0xfu64) | 0xc
                    } else {
                        mask & !0xfu64
                    }
                } else if bar.is_io {
                    (bar.base & !0x3) | 0x1
                } else if bar.is_64 {
                    (bar.base & !0xfu64) | 0xc
                } else {
                    bar.base & !0xf
                };
                if let Some(b) = v.to_le_bytes().get(rel as usize) {
                    return *b;
                }
                return 0;
            }
            byte_off += width;
            let _ = bi;
        }
        0
    }

    /// Capability pointer (offset of first capability in config space). We place vendor caps after
    /// the 64-byte header. Devices that need caps implement `cap_pointer` via this default of 0x40.
    #[allow(dead_code)]
    fn cap_pointer(&self, _slot: &Slot<M>) -> u8 {
        0x40
    }

    /// Write config space. Handles BAR programming and the "write 0xFFFFFFFF then size" probe.
    pub fn write_config(&mut self, bus: u8, dev: u8, func: u8, reg: u8, len: usize, val: u32) {
        if crate::envcfg::flag("EHYP_TRACE_PCI_CFG") && bus == 0 {
            eprintln!("PCICFG_WR dev={} reg={:#x} len={} val={:#x}", dev, reg, len, val);
        }
        let slot = match self.find(bus, dev, func) {
            Some(s) => s,
            None => return,
        };
        // BARs at 0x10..0x28.
        if (0x10..0x28).contains(&reg) {
            let mut byte_off = 0x10u32;
            for bar in slot.bars.iter_mut() {
                let width = if bar.is_64 && !bar.is_io { 8u32 } else { 4u32 };
                if (reg as u32) >= byte_off && (reg as u32) < byte_off + width {
                    let rel = (reg as u32) - byte_off; // 0 = low dword, 4 = high dword (64-bit BAR)
                    let shift = rel * 8;
                    // Sizing probe detection applies to the LOW dword only. A guest writes all-ones
                    // to a BAR to read back its size (PCI 3.0 6.2.5.1); the low type/decode bits are
                    // forced to the BAR's type (memory 0xFFFFFFF0 / I/O 0xFFFFFFFD). For a 64-bit
                    // BAR the high dword write of 0xFFFFFFFF is the second half of the probe and must
                    // not be treated as a new probe or as an address.
                    let is_probe = rel == 0
                        && if bar.is_io {
                            (val & !0x3) == 0xFFFF_FFFC
                        } else {
                            (val & !0xf) == 0xFFFF_FFF0
                        };
                    if bar.is_64 && !bar.is_io && rel == 4 {
                        // High dword of a 64-bit BAR: address bits 32..63 are ALL writable (masking
                        // the low 4 bits here cleared e.g. base 0x800000000 -> 0x0). During a sizing
                        // probe (probe set by the low dword's all-ones write) the high write is the
                        // second half of the probe; leave probe set so the readback shows the size.
                        if !bar.probe {
                            bar.base = (bar.base & 0xFFFF_FFFF) | ((val as u64) << 32);
                            tracing::info!(
                                dev,
                                reg = format!("{:#x}", reg),
                                base = format!("{:#x}", bar.base),
                                is64 = bar.is_64,
                                is_io = bar.is_io,
                                "BAR programmed"
                            );
                        }
                    } else if is_probe {
                        bar.probe = true; // next read reports the size mask
                    } else {
                        bar.probe = false;
                        // Program the low 32 bits of the base (low 4 bits are type/decode flags).
                        let w = (val & 0xFFFF_FFFF) as u64;
                        let clear = !((0xFFFF_FFFFu64) << shift);
                        bar.base = (bar.base & clear) | ((w & !0xf) << shift);
                        tracing::info!(
                            dev,
                            reg = format!("{:#x}", reg),
                            base = format!("{:#x}", bar.base),
                            is64 = bar.is_64,
                            is_io = bar.is_io,
                            "BAR programmed"
                        );
                    }
                    return;
                }
                byte_off += width;
            }
            return;
        }
        // Command register (0x04/0x05): persist the bits the guest sets, masked like qemu's
        // pci_init_wmask(): PCI_COMMAND_IO | MEMORY | MASTER | SERR | INTX_DISABLE = 0x0507.
        // MEASURED (Windows 11 PnP rebalance with virtio-blk-pci): keeping the non-writable bits
        // (OVMF had left bit4 "Memory Write and Invalidate" / bit5 "VGA palette snoop" set) made
        // the command register read 0x17 where qemu reads 0x7/0x407.
        const COMMAND_WMASK: u16 = 0x0507;
        if reg == 0x04 || reg == 0x05 {
            let mut cur = slot.command;
            let b = val.to_le_bytes();
            for (i, &byte) in b.iter().enumerate().take(len.min(4)) {
                let off = reg.wrapping_add(i as u8);
                if off == 0x04 {
                    cur = (cur & 0xff00) | byte as u16;
                } else if off == 0x05 {
                    cur = (cur & 0x00ff) | ((byte as u16) << 8);
                }
            }
            slot.command = cur & COMMAND_WMASK;
            return;
        }
        // PCI status register (0x06/0x07): the error bits (detected parity / system error /
        // master abort / target abort / signaled system error / DEVSEL timing) are W1C; the
        // CAPABILITIES_LIST bit (0x10) is read-only. qemu's pci_default_write_config clears the
        // sticky bits on `@0x6 <- 0xf900`; without this the OS's status write is a no-op.
        if reg == 0x06 || reg == 0x07 {
            const STATUS_W1C: u16 = 0xf900;
            let mut cur = slot.status_w1c;
            let b = val.to_le_bytes();
            for (i, &byte) in b.iter().enumerate().take(len.min(4)) {
                let off = reg.wrapping_add(i as u8);
                if off == 0x06 {
                    cur = (cur & 0xff00) | byte as u16;
                } else if off == 0x07 {
                    cur = (cur & 0x00ff) | ((byte as u16) << 8);
                }
            }
            // Writing 1 clears the corresponding W1C bit; writing 0 leaves it unchanged.
            slot.status_w1c &= !(cur & STATUS_W1C);
            return;
        }
        // Interrupt line register (0x3c): standard R/W byte. Firmware writes the PIRQ ISA IRQ, the
        // OS writes the IRQ it assigned; reads return what was written (qemu pci_default_write_config).
        if reg == 0x3c {
            slot.irq_line = val as u8;
            return;
        }
        // Expansion ROM BAR (0x30): latch the all-ones sizing probe, and accept an enable/base write.
        if (0x30..=0x33).contains(&reg) {
            if slot.dev_obj.expansion_rom().is_some() {
                if (val & 0xFFFF_F800) == 0xFFFF_F800 {
                    slot.rom_base = 0xFFFF_FFFF;
                } else {
                    slot.rom_base = val & 0xFFFF_F801; // base (aligned) + enable bit0
                }
                tracing::info!(dev, val = format!("{:#x}", val), rom_base = format!("{:#x}", slot.rom_base), "PCI expansion ROM BAR programmed");
                return;
            }
            if slot.dev_obj.rom_bar() != 0 {
                let is_probe = (val & 0xFFFF_F800) == 0xFFFF_F800; // address bits all ones
                if is_probe {
                    slot.rom_probe = true;
                } else {
                    slot.rom_probe = false;
                }
            }
            return;
        }
        // Device-specific config bytes (e.g. LPC PMBASE) at 0x40..: deliver to the device.
        if reg >= 0x40 {
            let bytes = val.to_le_bytes();
            let mut handled = false;
            for (i, &b) in bytes.iter().enumerate().take(len.min(4)) {
                if let Some(_) = slot.dev_obj.config_read(reg.wrapping_add(i as u8)) {
                    slot.dev_obj.config_write(reg.wrapping_add(i as u8), b);
                    handled = true;
                }
            }
            if handled {
                return;
            }
        }
        // Capability writes and other bytes: ignored (read-only model for this milestone).
        tracing::debug!(
            reg = format!("{:#x}", reg),
            val = format!("{:#x}", val),
            "pci cfg write (ignored)"
        );
    }

    /// Route an MMIO access to the function whose memory BAR contains `addr`. Returns Some(bar_index,
    /// offset) if matched.
    pub fn find_mmio(&self, addr: u64) -> Option<(usize, u8, u64)> {
        if !self.has_mmio_bars {
            return None;
        }
        for (si, slot) in self.slots.iter().enumerate() {
            for (bi, bar) in slot.bars.iter().enumerate() {
                if !bar.is_io && bar.size > 0 && addr >= bar.base && addr < bar.base + bar.size {
                    return Some((si, bi as u8, addr - bar.base));
                }
            }
        }
        None
    }

    /// Route a read of a device's PCI expansion ROM to (slot_index, rom_offset). Matches only when
    /// the device exposes a ROM, its ROM BAR is enabled (bit0), and addr is in [base, base+size).
    pub fn find_rom(&self, addr: u64) -> Option<(usize, usize)> {
        for (si, slot) in self.slots.iter().enumerate() {
            if let Some(rom) = slot.dev_obj.expansion_rom() {
                if slot.rom_base & 1 == 0 {
                    continue;
                }
                let base = (slot.rom_base & !0x1) as u64;
                let size = rom_size(rom.len() as u64);
                if addr >= base && addr < base + size {
                    return Some((si, (addr - base) as usize));
                }
            }
        }
        None
    }

    /// Route an I/O-port access to the function whose I/O BAR contains `port`. Returns
    /// Some(slot_index, bar_index, offset) if matched. Legacy virtio-0.9.5 uses an I/O BAR (OVMF's
    /// VirtioPciDevice reads it via PciIo->Io), so devices with a legacy I/O BAR are reached here.
    pub fn find_io(&self, port: u16) -> Option<(usize, u8, u64)> {
        if !self.has_io_bars {
            return None;
        }
        let addr = port as u64;
        for (si, slot) in self.slots.iter().enumerate() {
            for (bi, bar) in slot.bars.iter().enumerate() {
                // Skip UNASSIGNED I/O BARs (base == 0). A legacy virtio I/O BAR starts with base 0
                // until the guest programs it; treating base 0 as a real address makes the BAR claim
                // every low ISA port 0x00..size — which swallowed port 0x70 (CMOS index), so SeaBIOS's
                // get_global_cpu_count() read the RTC seconds instead of CMOS[0x5f] and spun forever in
                // its SMP AP wait. Real PCI I/O BARs are never assigned port 0 (the lowest are near
                // 0xc000), so base 0 unambiguously means "not yet assigned".
                if bar.is_io && bar.base != 0 && bar.size > 0 && addr >= bar.base && addr < bar.base + bar.size {
                    return Some((si, bi as u8, addr - bar.base));
                }
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn ich9_lpc_owns_elcr_rcba_and_pirq() {
        // SeaBIOS's q35 init (`mch_isa_bridge_setup`) writes the ELCR pair and the PIRQ router and
        // expects to read them back; leaving these unmodelled is what wedged the q35 BIOS boot.
        let mut lpc = LpcBridge::new();
        assert_eq!(lpc.lpc_elcr(0), Some(0), "ELCR1 starts clear");
        assert!(lpc.set_lpc_elcr(0, 0x0B));
        assert!(lpc.set_lpc_elcr(1, 0x08));
        assert_eq!(lpc.lpc_elcr(0), Some(0x0B));
        assert_eq!(lpc.lpc_elcr(1), Some(0x08));
        assert_eq!(lpc.lpc_elcr(2), None, "only two ELCR bytes exist");

        // PIRQ[A-D] at 0x60..=0x63 and PIRQ[E-H] at 0x68..=0x6B are distinct registers, so writing
        // one must not disturb another (an alias would collapse the two router banks).
        for (i, off) in (0x60u8..=0x63).enumerate() {
            lpc.config_write(off, 0x10 + i as u8);
        }
        for (i, off) in (0x68u8..=0x6B).enumerate() {
            lpc.config_write(off, 0x20 + i as u8);
        }
        for (i, off) in (0x60u8..=0x63).enumerate() {
            assert_eq!(lpc.config_read(off), Some(0x10 + i as u8), "PIRQA..D at {off:#x}");
        }
        for (i, off) in (0x68u8..=0x6B).enumerate() {
            assert_eq!(lpc.config_read(off), Some(0x20 + i as u8), "PIRQE..H at {off:#x}");
        }

        // RCBA (0xF0) is a 32-bit little-endian BAR; q35 resets it to 0xFED1C001.
        let mut lo = [0u8; 4];
        for (k, b) in lo.iter_mut().enumerate() {
            *b = lpc.config_read(0xF0 + k as u8).unwrap();
        }
        assert_eq!(u32::from_le_bytes(lo), 0xFED1_C001);
        lpc.config_write(0xF0, 0x00);
        assert_eq!(lpc.config_read(0xF0), Some(0x00));
    }

    use super::*;
    type M = vm_memory::GuestMemoryMmap;

    struct Dummy;
    impl PciDeviceInfo for Dummy {
        fn vendor_id(&self) -> u16 {
            0x1AF4
        }
        fn device_id(&self) -> u16 {
            0x1042
        }
        fn class(&self) -> (u8, u8, u8) {
            (1, 0, 0)
        }
        fn bars(&self) -> Vec<Bar> {
            vec![Bar::mem(0x4000)]
        }
        fn mmio_read(&mut self, _b: u8, _o: u64, d: &mut [u8]) {
            for b in d.iter_mut() {
                *b = 0xAB;
            }
        }

    }

impl<M: GuestMem> PciDevice<M> for Dummy {        fn mmio_write(&mut self, _b: u8, _o: u64, _d: &[u8], _m: &M) {}
}

    #[test]
    fn decode_addr_fields() {
        // enable | bus 0 | dev 2 | func 0 | reg 0
        let a = 0x8000_0000u32 | (2 << 11);
        let (en, bus, dev, func, reg) = PciBridge::<M>::decode_addr(a);
        assert!(en);
        assert_eq!(bus, 0);
        assert_eq!(dev, 2);
        assert_eq!(func, 0);
        assert_eq!(reg, 0);
    }

    #[test]
    fn absent_function_reads_all_ones() {
        let mut br = PciBridge::<M>::new();
        assert_eq!(br.read_config(0, 5, 0, 0, 4), 0xFFFF_FFFF);
    }

    #[test]
    fn vendor_device_and_class() {
        let mut br = PciBridge::<M>::new();
        br.add(0, 2, 0, Box::new(Dummy));
        let id = br.read_config(0, 2, 0, 0x00, 4);
        assert_eq!(id & 0xffff, 0x1AF4, "vendor id");
        assert_eq!((id >> 16) & 0xffff, 0x1042, "device id");
        let cls = br.read_config(0, 2, 0, 0x09, 3);
        assert_eq!(cls & 0xff, 0x00, "prog-if");
        assert_eq!((cls >> 8) & 0xff, 0x00, "subclass");
        assert_eq!((cls >> 16) & 0xff, 0x01, "class = mass storage");
    }

    #[test]
    fn bar_size_probe_and_assignment() {
        let mut br = PciBridge::<M>::new();
        br.add(0, 2, 0, Box::new(Dummy));
        // Size probe: write all-ones to BAR0, read back ~(size-1).
        br.write_config(0, 2, 0, 0x10, 4, 0xFFFF_FFFF);
        let mask = br.read_config(0, 2, 0, 0x10, 4);
        assert_eq!(mask, !(0x4000u32 - 1) & !0xf, "probe returns ~(size-1)");
        // Assign base.
        br.write_config(0, 2, 0, 0x10, 4, 0xC000_0000);
        assert_eq!(
            br.read_config(0, 2, 0, 0x10, 4),
            0xC000_0000,
            "base readback"
        );
        // find_mmio routes a hit.
        assert_eq!(br.find_mmio(0xC000_0010).map(|(_, _, off)| off), Some(0x10));
        assert!(br.find_mmio(0xD000_0000).is_none());
    }
}

#[cfg(all(test, feature = "dev-virtio-blk"))]
mod cap_tests {
    use super::*;
    type M = vm_memory::GuestMemoryMmap;
    #[test]
    fn virtio_pci_cap_chain() {
        let mut br = PciBridge::<M>::new();
        let f = std::fs::File::create(
            std::env::temp_dir().join(format!("pci-cap-{}.img", std::process::id())),
        )
        .unwrap();
        let dev = crate::virtio_pci_blk::VirtioPciBlk::new(
            Box::new(crate::disk::RawDisk::new(f).unwrap()), 15).unwrap();
        br.add(0, 2, 0, Box::new(dev));
        // Capability pointer at 0x34 must be 0x40.
        assert_eq!(
            br.read_config(0, 2, 0, 0x34, 1) & 0xff,
            0x40,
            "cap pointer = 0x40"
        );
        // Status (0x06) bit4 (CAPABILITIES_LIST) set.
        assert_ne!(
            br.read_config(0, 2, 0, 0x06, 1) & 0x10,
            0,
            "status CAP list"
        );
        // First cap at 0x40 is the COMMON vendor capability (0x09), next -> 0x50 (NOTIFY).
        let c0 = br.read_config(0, 2, 0, 0x40, 4);
        assert_eq!(c0 & 0xff, 0x09, "PCI_CAP_ID_VNDR (COMMON) at 0x40");
        assert_eq!((c0 >> 8) & 0xff, 0x50, "next cap 0x50");
        assert_eq!((c0 >> 24) & 0xff, 1, "COMMON_CFG type");
        // NOTIFY at 0x50: cap_vndr=0x09, type = 2 at offset +3.
        let c1 = br.read_config(0, 2, 0, 0x50, 4);
        assert_eq!(c1 & 0xff, 0x09, "PCI_CAP_ID_VNDR (NOTIFY) at 0x50");
        assert_eq!((c1 >> 24) & 0xff, 2, "NOTIFY type");
        // MSI-X cap is last, at 0x84 (id 0x11).
        assert_eq!(
            br.read_config(0, 2, 0, 0x84, 1) & 0xff,
            0x11,
            "PCI_CAP_ID_MSIX at 0x84"
        );
    }

    #[test]
    fn read_0x40_single_byte() {
        let mut br = PciBridge::<M>::new();
        let f = std::fs::File::create(
            std::env::temp_dir().join(format!("pci-40-{}.img", std::process::id())),
        )
        .unwrap();
        let dev = crate::virtio_pci_blk::VirtioPciBlk::new(
            Box::new(crate::disk::RawDisk::new(f).unwrap()), 15).unwrap();
        br.add(0, 2, 0, Box::new(dev));
        // 1-byte read at 0x40 must be 0x09 (PCI_CAP_ID_VNDR): COMMON cap leads the chain.
        assert_eq!(
            br.read_config(0, 2, 0, 0x40, 1) & 0xff,
            0x09,
            "cap id at 0x40 = VNDR (COMMON)"
        );
    }
}

#[cfg(test)]
mod config_space_golden {
    use super::*;
    type M = vm_memory::GuestMemoryMmap;

    /// Golden type-0 PCI config header (PCI 3.0 6.1) for real devices: vendor/device, class code,
    /// BAR type/size encoding, capability-list status bit and pointer, absent function all-ones.
    #[test]
    fn golden_type0_header_and_bar_encoding() {
        let mut br = PciBridge::<M>::with_irq_policy(IrqPolicy { allow_msi: true, allow_intx: true });
        // AHCI @ 0:4.0 (8086:2922, class 010601, ABAR in BAR5).
        let d = crate::ahci::Ahci::new_empty(16);
        br.add(0, 4, 0, Box::new(d));
        // absent function
        assert_eq!(br.read_config(0, 7, 0, 0x00, 4), 0xFFFF_FFFF, "absent = all ones");
        assert_eq!(br.read_config(0, 4, 0, 0x00, 2) & 0xffff, 0x8086, "vendor 8086");
        assert_eq!(br.read_config(0, 4, 0, 0x02, 2) & 0xffff, 0x2922, "device 2922");
        assert_eq!(br.read_config(0, 4, 0, 0x0e, 1) & 0xff, 0x00, "header type 0");
        // Capability list present: status bit4 + pointer at 0x34 pointing to a valid cap id.
        let status = br.read_config(0, 4, 0, 0x06, 2);
        assert_ne!(status & 0x10, 0, "STATUS.CAP_LIST");
        let cap_ptr = (br.read_config(0, 4, 0, 0x34, 1) & 0xff) as u8;
        let cap_id = br.read_config(0, 4, 0, cap_ptr, 1) & 0xff;
        assert_eq!(cap_id, 0x05, "MSI capability id at 0x40 (ich9-ahci)");
        // Interrupt pin INTA (1) with INTx enabled, interrupt line = GSI.
        assert_eq!(br.read_config(0, 4, 0, 0x3d, 1) & 0xff, 1, "INTA");
        assert_eq!(br.read_config(0, 4, 0, 0x3c, 1) & 0xff, 16, "interrupt line = GSI");
    }

    /// Golden AHCI config header (8086:2922 class 010601, ABAR in BAR5, MSI cap at 0x40).
    #[test]
    fn golden_ahci_config_header() {
        let mut br = PciBridge::<M>::with_irq_policy(IrqPolicy { allow_msi: true, allow_intx: true });
        let d = crate::ahci::Ahci::new_empty(16);
        br.add(0, 4, 0, Box::new(d));
        assert_eq!(br.read_config(0, 4, 0, 0x00, 2) & 0xffff, 0x8086);
        assert_eq!(br.read_config(0, 4, 0, 0x02, 2) & 0xffff, 0x2922);
        let cls = br.read_config(0, 4, 0, 0x09, 3);
        assert_eq!(cls & 0xff, 0x01, "prog-if AHCI");
        assert_eq!((cls >> 8) & 0xff, 0x06, "subclass SATA");
        assert_eq!((cls >> 16) & 0xff, 0x01, "class mass storage");
        // BAR0..4 empty (0), BAR5 = ABAR memory BAR.
        for off in [0x10u8, 0x14, 0x18, 0x1c, 0x20] {
            assert_eq!(br.read_config(0, 4, 0, off, 4), 0, "unused BAR at {off:#x}");
        }
        let bar5 = br.read_config(0, 4, 0, 0x24, 4);
        assert_eq!(bar5 & 0x1, 0, "BAR5 memory");
        let cap_ptr = (br.read_config(0, 4, 0, 0x34, 1) & 0xff) as u8;
        assert_eq!(cap_ptr, 0x40, "MSI cap at 0x40");
        assert_eq!(br.read_config(0, 4, 0, 0x40, 1) & 0xff, 0x05, "MSI cap id 05");
    }

    /// Config 0x3c is a normal R/W byte under the PIRQ model: firmware writes the PIRQ ISA IRQ and
    /// the OS writes the IRQ it assigned; the bridge just stores and returns it.
    #[test]
    fn irq_line_register_is_read_write() {
        let mut br = PciBridge::<M>::with_irq_policy(IrqPolicy { allow_msi: true, allow_intx: true });
        br.add(0, 4, 0, Box::new(crate::ahci::Ahci::new_empty(11)));
        br.write_config(0, 4, 0, 0x3c, 1, 0x0a);
        assert_eq!(br.read_config(0, 4, 0, 0x3c, 1) & 0xff, 10, "0x3c reads back what was written");
    }

    /// PIRQ swizzle + LPC route registers are reachable through the bridge, and the slot->PIRQ map
    /// follows qemu's ICH9 (PIRQ E-H for slots 0..24) and PIIX3 (A-D) schemes.
    #[test]
    fn pirq_slot_swizzle_and_lpc_routes() {
        let mut br = PciBridge::<M>::with_irq_policy(IrqPolicy { allow_msi: true, allow_intx: true });
        br.pirq_scheme = Some(crate::pirq::Scheme::Ich9);
        br.add(0, 0x1f, 0, Box::new(LpcBridge::new()));
        br.add(0, 4, 0, Box::new(crate::ahci::Ahci::new_empty(11)));
        // AHCI slot 4 INTA -> PIRQ E (4) on ICH9.
        assert_eq!(br.pirq_for_pin(4, 1), Some(4));
        let regs = br.pirq_regs().expect("LPC owns the PIRQ regs");
        assert_eq!(regs.pic_irq(4), None, "reset route 0x80 disables PIC delivery");
        // Writing LPC config 0x68 (PIRQE_ROUT) updates the route the bridge reports.
        br.write_config(0, 0x1f, 0, 0x68, 1, 10);
        let regs = br.pirq_regs().expect("LPC owns the PIRQ regs");
        assert_eq!(regs.pic_irq(4), Some(10));
        assert_eq!(br.slot_pirqs(), vec![(1, 4)], "only the AHCI slot asserts INTx");
    }
}

#[cfg(test)]
mod hostbridge_tests {
    use super::*;
    type M = vm_memory::GuestMemoryMmap;
    #[test]
    fn host_bridge_present_at_0_0_0() {
        let mut br = PciBridge::<M>::new();
        br.add(0, 0, 0, Box::new(HostBridge::new()));
        let id = br.read_config(0, 0, 0, 0x00, 4);
        assert_eq!(id, 0x29C0_8086, "vendor 8086 device 29c0");
        let cls = br.read_config(0, 0, 0, 0x09, 3);
        assert_eq!((cls >> 16) & 0xff, 0x06, "class bridge");
    }
}

#[cfg(test)]
mod read_width_tests {
    use super::*;
    type M = vm_memory::GuestMemoryMmap;
    #[test]
    fn host_bridge_word_read_at_2_is_device_id() {
        let mut br = PciBridge::<M>::new();
        br.add(0, 0, 0, Box::new(HostBridge::new()));
        // 16-bit read at 0x2 should be 0x29c0 (device id).
        assert_eq!(br.read_config(0, 0, 0, 0x02, 2) & 0xffff, 0x29c0);
        // 16-bit read at 0x0 = vendor 0x8086.
        assert_eq!(br.read_config(0, 0, 0, 0x00, 2) & 0xffff, 0x8086);
        // 4-byte at 0 = 0x29c08086.
        assert_eq!(br.read_config(0, 0, 0, 0x00, 4), 0x29c0_8086);
    }
}

#[cfg(all(test, feature = "dev-virtio-gpu"))]
mod gpucap_test {
    use super::*;
    type M = vm_memory::GuestMemoryMmap;
    #[test]
    fn gpu_common_cap_4byte_read() {
        let mut br = PciBridge::<M>::new();
        br.add(
            0,
            3,
            0,
            Box::new(crate::virtio_pci_gpu::VirtioPciGpu::new(16)),
        );
        let v = br.read_config(0, 3, 0, 0x40, 4);
        eprintln!("0x40 4-byte = {:#x}", v);
        assert_eq!(v & 0xff, 0x09, "cap id");
        assert_eq!((v >> 8) & 0xff, 0x50, "next");
        assert_eq!((v >> 16) & 0xff, 16, "cap_len should be 16");
        assert_eq!((v >> 24) & 0xff, 1, "COMMON cfg_type");
    }
}

#[cfg(all(test, feature = "dev-nvme"))]
mod nvme_class_test {
    use super::*;
    type M = vm_memory::GuestMemoryMmap;
    #[test]
    fn nvme_classcode_3byte_at_0x09() {
        let mut br = PciBridge::<M>::new();
        let f = std::fs::File::create(
            std::env::temp_dir().join(format!("nvme-cls-{}.img", std::process::id())),
        )
        .unwrap();
        let dev = crate::nvme::Nvme::new(f, 17).unwrap();
        br.add(0, 4, 0, Box::new(dev));
        // 3-byte read at 0x09: prog-if=0x02, subclass=0x08, class=0x01
        let v = br.read_config(0, 4, 0, 0x09, 3);
        assert_eq!(v & 0xff, 0x02, "prog-if NVMHCI");
        assert_eq!((v >> 8) & 0xff, 0x08, "subclass NVM");
        assert_eq!((v >> 16) & 0xff, 0x01, "class mass storage");
        assert_eq!(v, 0x010802, "full 3-byte class code");
    }
}
