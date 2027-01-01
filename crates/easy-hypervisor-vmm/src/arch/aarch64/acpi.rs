//! Minimal AArch64 `virt` ACPI tables: RSDP / XSDT / FADT / MADT / GTDT / IORT / SPCR / DSDT.
//!
//! Built by hand (same style as the x86 `platform::acpi`): each table's bytes are laid out from the
//! ACPI 6.3 spec and checksummed so the sum of bytes is 0 mod 256. UEFI (EDK2 ArmVirtQemu / AAVMF)
//! and Linux can boot from the device tree, but Windows on Arm and UEFI Linux expect ACPI; the
//! `virt` machine uses this module for both the DT-boot (DT `/chosen/linux,uefi-system-table` is
//! used by the EFI stub) and the UEFI-boot paths.
//!
//! Layout: RSDP at `RSDP_ADDR`, all other tables consecutively from `TABLES_ADDR`.

#[cfg(test)]
use super::boot::{VIRT_VIRTIO_MMIO, VIRT_VIRTIO_MMIO_STRIDE};
use super::boot::{
    VIRT_GIC_DIST, VIRT_GIC_REDIST, VIRT_GIC_V2M_BASE, VIRT_GIC_V2M_NUM_SPIS, VIRT_GIC_V2M_SPI_BASE,
    VIRT_PCIE_ECAM_BASE, VIRT_PCIE_MMIO32_BASE, VIRT_PCIE_MMIO32_LAST,
    VIRT_PCIE_MMIO64_BASE, VIRT_PCIE_MMIO64_SIZE, VIRT_UART0,
};

/// Default guest-physical address of the RSDP structure: the top 2 MiB of RAM is reserved for the
/// ACPI blob (reserved in the DTB `/reserved-memory` node so Linux's DT boot does not allocate it).
pub const ACPI_SIZE: u64 = 0x20_0000;
pub const RSDP_ADDR: u64 = 0x3f00_0000;
/// Guest-physical base of the tables blob (after the RSDP page).
pub const TABLES_ADDR: u64 = 0x3f00_1000;

/// The guest-physical base of the reserved ACPI area for a machine with `mem_size` bytes of RAM
/// starting at `ram_base`.
pub fn reserved_base(ram_base: u64, mem_size: u64) -> u64 {
    (ram_base + mem_size - ACPI_SIZE) & !0xfff
}

const OEM_ID: [u8; 6] = *b"EASYAR";
const OEM_REV: u32 = 1;

/// One virtio-mmio transport described in the DSDT.
#[derive(Clone, Copy)]
pub struct MmioDev {
    pub uid: u8,
    pub addr: u64,
    pub gsi: u32,
}

pub struct BuiltAcpi {
    /// RSDP (rev 2, 36 bytes) — lives at [`RSDP_ADDR`].
    pub rsdp: Vec<u8>,
    /// Tables blob — lives at [`TABLES_ADDR`].
    pub tables: Vec<u8>,
}

fn checksum_add(t: &mut [u8]) {
    t[9] = 0;
    let sum = t.iter().fold(0u8, |a, &b| a.wrapping_add(b));
    t[9] = 0u8.wrapping_sub(sum);
}

/// 36-byte ACPI table header + body, checksummed.
fn table(sig: &[u8; 4], table_id: &[u8; 8], rev: u8, body: &[u8]) -> Vec<u8> {
    let mut t = vec![0u8; 36 + body.len()];
    t[0..4].copy_from_slice(sig);
    t[4..8].copy_from_slice(&((36 + body.len()) as u32).to_le_bytes());
    t[8] = rev;
    t[10..16].copy_from_slice(&OEM_ID);
    t[16..24].copy_from_slice(table_id);
    t[24..28].copy_from_slice(&OEM_REV.to_le_bytes());
    t[28..32].copy_from_slice(b"EASY");
    t[32..36].copy_from_slice(&1u32.to_le_bytes());
    t[36..].copy_from_slice(body);
    checksum_add(&mut t);
    t
}

/// GTDT — generic timer. PPIs: secure 29, non-secure EL1 physical 30, virtual 27, hypervisor 26.
fn build_gtdt() -> Vec<u8> {
    // ACPI GTDT layout (table offsets): 36 CounterBlockAddress(8), 44 Reserved(4),
    // 48 SecureEL1Interrupt(4), 52 SecureEL1Flags(4), 56 NonSecureEL1Interrupt(4),
    // 60 NonSecureEL1Flags(4), 64 VirtualTimerInterrupt(4), 68 VirtualTimerFlags(4),
    // 72 NonSecureEL2Interrupt(4), 76 NonSecureEL2Flags(4), 80 CounterReadBlock(8),
    // 88 PlatformTimerCount(4), 92 PlatformTimerOffset(4).
    let mut body = vec![0u8; 96 - 36];
    let w32 = |b: &mut Vec<u8>, off: usize, v: u32| b[off - 36..off - 32].copy_from_slice(&v.to_le_bytes());
    let w64 = |b: &mut Vec<u8>, off: usize, v: u64| b[off - 36..off - 28].copy_from_slice(&v.to_le_bytes());
    // Mirror QEMU's virt GTDT byte-for-byte in the fields Windows' HAL reads
    // (HalpTimerInitializeClock -> HalpTimerConfigureInterrupt queries the timer via GTDT;
    // an active-low flag (0x2) made Windows bugcheck 0x5C HAL_TIMER_INITIALIZATION_FAILED).
    w64(&mut body, 36, 0xffff_ffff_ffff_ffff); // CounterBlockAddress: none (use sysreg)
    w32(&mut body, 44, 0); // Reserved
    w32(&mut body, 48, 29); // SecureEL1Interrupt (PPI 29)
    w32(&mut body, 52, 0); // SecureEL1Flags: level, active-high
    w32(&mut body, 56, 30); // NonSecureEL1Interrupt: CNTP NS EL1 PPI 30
    w32(&mut body, 60, 0x4); // NonSecureEL1Flags: level, active-high, always-on capable
    w32(&mut body, 64, 27); // VirtualTimerInterrupt: CNTV EL1 PPI 27
    w32(&mut body, 68, 0); // VirtualTimerFlags: level, active-high
    w32(&mut body, 72, 26); // NonSecureEL2Interrupt (PPI 26)
    w32(&mut body, 76, 0); // NonSecureEL2Flags
    w64(&mut body, 80, 0xffff_ffff_ffff_ffff); // CounterReadBlockAddress: none
    w32(&mut body, 88, 0); // PlatformTimerCount
    w32(&mut body, 92, 0); // PlatformTimerOffset
    table(b"GTDT", b"EASYARGT", 3, &body)
}

/// MADT (APIC) with GICC / GICD / GICR entries (GICv2 if `!gicv3`, GICv3 otherwise).
fn build_madt(vcpus: u32, gicv3: bool) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&(VIRT_GIC_DIST as u32).to_le_bytes()); // GICD base (legacy field)
    b.extend_from_slice(&0u32.to_le_bytes()); // flags
    // GICC (type 0xB, length 80): ACPI 6.3 layout.
    for cpu in 0..vcpus {
        let mut e = [0u8; 80];
        e[0] = 0x0b;
        e[1] = 80;
        e[4..8].copy_from_slice(&cpu.to_le_bytes()); // CPU interface number
        e[8..12].copy_from_slice(&cpu.to_le_bytes()); // processor UID
        e[12..16].copy_from_slice(&1u32.to_le_bytes()); // enabled
        if !gicv3 {
            e[32..40].copy_from_slice(&(VIRT_GIC_DIST + 0x1_0000).to_le_bytes()); // GICC base
        } else {
            e[60..68].copy_from_slice(&(VIRT_GIC_REDIST + cpu as u64 * 0x2_0000).to_le_bytes());
        }
        e[68..76].copy_from_slice(&(cpu as u64).to_le_bytes()); // MPIDR (Aff0; Aff1/2 zero)
        b.extend_from_slice(&e);
    }
    // GICD (type 0xC, 24 bytes): GIC version at offset 16 (2 = GICv2, 3 = GICv3).
    let mut gicd = [0u8; 24];
    gicd[0] = 0x0c;
    gicd[1] = 24;
    gicd[4..8].copy_from_slice(&0u32.to_le_bytes()); // GIC ID
    gicd[8..16].copy_from_slice(&VIRT_GIC_DIST.to_le_bytes());
    // ACPI 6.3 MADT GICD (type 0xC, 24 bytes): 0 type, 1 length, 2-3 reserved, 4-7 GIC ID,
    // 8-15 physical base, 16-19 reserved, 20 GIC version, 21-23 reserved. (Was written at
    // offset 16 as a u32 -> Windows' GICv3 discovery read version at offset 20 and saw 0,
    // rejected GICv3, and fell back to the GICv2 HAL driver, breaking timer interrupts.)
    gicd[20] = if gicv3 { 3 } else { 2 };
    b.extend_from_slice(&gicd);
    if !gicv3 {
        // GIC MSI frame (type 0xD, 24 bytes): GICv2m at VIRT_GIC_V2M_BASE (SPI base 64, 64 SPIs).
        // Linux's gicv2m driver reads the MSI_TYPER register of the frame (base<<16 | num), or the
        // explicit SpiBase/SpiCount when Flags bit0 (ACPI_MADT_OVERRIDE_SPI_VALUES) is set.
        let mut e = [0u8; 24];
        e[0] = 0x0d;
        e[1] = 24;
        e[4..8].copy_from_slice(&0u32.to_le_bytes()); // MSI frame ID
        e[8..16].copy_from_slice(&VIRT_GIC_V2M_BASE.to_le_bytes());
        e[16..20].copy_from_slice(&1u32.to_le_bytes()); // flags: override SPI values
        e[20..22].copy_from_slice(&(VIRT_GIC_V2M_NUM_SPIS as u16).to_le_bytes());
        e[22..24].copy_from_slice(&(VIRT_GIC_V2M_SPI_BASE as u16).to_le_bytes());
        b.extend_from_slice(&e);
    }
    if gicv3 {
        // GICR (type 0xE, 16 bytes): 2 reserved bytes, 8-byte discovery range base, 4-byte length.
        // One entry covers the whole redistributor region (one 128 KiB frame per CPU, stride
        // 0x20000).
        let mut e = [0u8; 16];
        e[0] = 0x0e;
        e[1] = 16;
        e[4..12].copy_from_slice(&VIRT_GIC_REDIST.to_le_bytes());
        let len = (vcpus.max(1) as u64 * 0x2_0000).min(super::boot::VIRT_GIC_REDIST_SIZE) as u32;
        e[12..16].copy_from_slice(&len.to_le_bytes());
        b.extend_from_slice(&e);
        // GIC ITS (type 0xF, 20 bytes): base 0x0808_0000, type ACPI_MADT_ITS_TYPE (0? m->type?)
        // Layout: 0 type=0xF, 1 length=20, 2..4 reserved, 4..8 ITS ID, 8..16 base addr,
        // 16..20 reserved.
        let mut e = [0u8; 20];
        e[0] = 0x0f;
        e[1] = 20;
        e[4..8].copy_from_slice(&0u32.to_le_bytes());
        e[8..16].copy_from_slice(&0x0808_0000u64.to_le_bytes());
        b.extend_from_slice(&e);
    }
    table(b"APIC", b"EASYARMA", 5, &b)
}

/// Minimal IORT: no SMMU/ITS nodes (TCG GIC has no ITS); a valid zero-node table satisfies
/// firmware that looks for IORT before falling back to "no IOMMU".
fn build_iort(gicv3: bool) -> Vec<u8> {
    if !gicv3 {
        let mut b = Vec::new();
        b.extend_from_slice(&0u32.to_le_bytes()); // node count
        b.extend_from_slice(&16u32.to_le_bytes()); // node offset
        b.extend_from_slice(&0u32.to_le_bytes()); // reserved
        return table(b"IORT", b"EASYARIO", 0, &b);
    }
    // IORT node header (16 bytes): Type(1), Length(2), Revision(1), Identifier(4),
    // MappingCount(4), MappingOffset(4). Offsets in mappings are relative to the IORT table.
    // Field values mirror QEMU virt's IORT (dumped from QEMU 10.2 gic-version=3): ITS group
    // node rev 1 at offset 0x30, PCI root complex node rev 3 with IdCount 0xffff and
    // MemoryProperties 0x0300_0000_0000_0001, OutputReference -> ITS group node.
    let mut its_node = Vec::new();
    its_node.push(0); // type ITS_GROUP
    its_node.extend_from_slice(&24u16.to_le_bytes()); // length
    its_node.push(1); // revision (QEMU virt: 1)
    its_node.extend_from_slice(&0u32.to_le_bytes()); // identifier
    its_node.extend_from_slice(&0u32.to_le_bytes()); // mapping count
    its_node.extend_from_slice(&0u32.to_le_bytes()); // mapping offset
    its_node.extend_from_slice(&1u32.to_le_bytes()); // ItsCount = 1
    its_node.extend_from_slice(&0u32.to_le_bytes()); // Identifiers[0] = ITS id 0
    // Node 1: PCI root complex (type 2, length 56): header 16 + node data 20 + ID mapping 20.
    let node0_off = 48u32; // IORT header: 36 SDT + 4 node count + 4 node offset + 4 reserved
    let mut rc = Vec::new();
    rc.push(2); // type PCI_ROOT_COMPLEX
    rc.extend_from_slice(&56u16.to_le_bytes()); // length
    rc.push(3); // revision (QEMU virt: 3)
    rc.extend_from_slice(&0u32.to_le_bytes()); // identifier
    rc.extend_from_slice(&1u32.to_le_bytes()); // mapping count
    rc.extend_from_slice(&36u32.to_le_bytes()); // mapping offset (16 header + 20 data)
    rc.extend_from_slice(&0x0300_0000_0000_0001u64.to_le_bytes()); // MemoryProperties (QEMU virt)
    rc.extend_from_slice(&0u32.to_le_bytes()); // AtsAttribute
    rc.extend_from_slice(&0u32.to_le_bytes()); // PciSegmentNumber 0
    rc.push(64); // MemoryAddressLimit: 64-bit DMA (Linux reads this for the DMA mask)
    rc.extend_from_slice(&0u16.to_le_bytes()); // PasidCapabilities
    rc.push(0); // reserved
    rc.extend_from_slice(&0u32.to_le_bytes()); // InputBase 0
    rc.extend_from_slice(&0xffffu32.to_le_bytes()); // IdCount: all 16-bit device IDs (QEMU: 0xffff)
    rc.extend_from_slice(&0u32.to_le_bytes()); // OutputBase 0
    rc.extend_from_slice(&node0_off.to_le_bytes()); // OutputReference: ITS group node
    rc.extend_from_slice(&0u32.to_le_bytes()); // Flags
    let mut b = Vec::new();
    b.extend_from_slice(&2u32.to_le_bytes()); // node count
    b.extend_from_slice(&node0_off.to_le_bytes()); // node offset (from table start)
    b.extend_from_slice(&0u32.to_le_bytes()); // reserved
    b.extend_from_slice(&its_node);
    b.extend_from_slice(&rc);
    table(b"IORT", b"EASYARIO", 0, &b)
}

/// FADT (rev 6, 276 bytes) — hardware-reduced, PSCI-compliant, no PM timer / GPE blocks.
/// Offsets follow ACPI 6.3 Table 5.9 (FADT rev 6): FLAGS at 112, RESET_REG GAS at 116..128,
/// ARM_BOOT_ARCH at 128 (PSCI bit1), FADT_MINOR at 129, X_DSDT at 140.
fn build_fadt(dsdt_addr: u32) -> Vec<u8> {
    // ACPI 6.3 FADT layout (offsets are TABLE offsets, including the 36-byte SDT header):
    //   36 FACS(4) 40 DSDT(4) 44 Model 45 PreferredProfile 46 SCI_INT(2) 48 SMI_CMD(4)
    //   52 ACPI_ENABLE 53 ACPI_DISABLE 54 S4BIOS_REQ 55 PSTATE
    //   56..88 PM1a/PM1b EVT/CNT, PM2, PM_TMR, GPE0/1 blocks (all zero: hardware-reduced)
    //   88..95 block lengths etc.; 108 CENTURY; 109 IAPC_BOOT_ARCH(2); 111 RESERVED;
    //   112 FLAGS(4); 116 RESET_REG GAS(12); 128 RESET_VALUE; 129 ARM_BOOT_ARCH(2);
    //   131 MINOR_REVISION; 132 X_FACS(8); 140 X_DSDT(8); ... 276 total.
    let mut body = vec![0u8; 276 - 36];
    let w32 = |b: &mut Vec<u8>, off: usize, v: u32| b[off - 36..off - 32].copy_from_slice(&v.to_le_bytes());
    let w16 = |b: &mut Vec<u8>, off: usize, v: u16| b[off - 36..off - 34].copy_from_slice(&v.to_le_bytes());
    let w8 = |b: &mut Vec<u8>, off: usize, v: u8| b[off - 36] = v;
    w32(&mut body, 36, 0); // FACS (none)
    w32(&mut body, 40, dsdt_addr); // DSDT
    w8(&mut body, 44, 0); // Model
    w8(&mut body, 45, 1); // PreferredProfile
    w16(&mut body, 46, 0); // SCI_INT (none: hardware-reduced)
    w32(&mut body, 48, 0); // SMI_CMD
    // FLAGS: HW_REDUCED_ACPI (bit 20) | WBINVD (bit 0).
    w32(&mut body, 112, (1 << 20) | (1 << 0));
    // ARM_BOOT_ARCH: PSCI-compliant (bit0) + HVC conduit (bit1) -> 0x3.
    w16(&mut body, 129, 0x3);
    w8(&mut body, 131, 0); // minor revision
    table(b"FACP", b"EASYARFA", 6, &body)
}

/// SPCR — PL011 serial console at VIRT_UART0, GIC SPI 1 (GIC id 33).
fn build_spcr() -> Vec<u8> {
    // SPCR v2 (ACPI 6.3 Table 5.71): 0 InterfaceType, 1 Reserved, 2-3 Reserved,
    // 4..16 GAS (space, bit width, bit offset, access size, 8-byte address),
    // 16 InterruptType, 17 Reserved, 18..22 GSI(4), 22 BaudRate, 23 Parity, 24 StopBits,
    // 25 FlowControl, 26 TerminalType, 27 Language, 28..40 PCI device/vendor/bus/dev/fn...
    let mut b = vec![0u8; 80 - 36];
    b[0] = 0x0d; // interface type: ARM PL011
    b[4] = 0x00; // GAS space id: system memory
    b[5] = 32; // register bit width
    b[6] = 0; // bit offset
    b[7] = 0; // access size
    b[8..16].copy_from_slice(&VIRT_UART0.to_le_bytes());
    b[16] = 0x08; // interrupt type: ARM GIC
    b[18..22].copy_from_slice(&33u32.to_le_bytes()); // GSI = GIC id 33 (SPI 1)
    b[22] = 7; // baud rate 115200
    b[23] = 0; // parity none
    b[24] = 0; // stop bits 1
    b[25] = 0; // flow control none
    b[26] = 0; // terminal type vt100
    table(b"SPCR", b"EASYARSP", 2, &b)
}

/// Minimal DSDT AML with the `virt` platform devices:
///   * PL011 UART (ARMH0011) at VIRT_UART0 with GIC interrupt 33;
///   * one device per virtio-mmio transport (`LNRO0005` is the x86 ACPI id; Linux's virtio-mmio
///     ACPI driver uses "ARMH0005"? Virtio-mmio has no standard ACPI HID: QEMU's arm virt uses
///     `LNRO0005`? Actually QEMU arm virt DSDT emits `Device (VR00) { Name (_HID, "LNRO0005") ...}`.
///     Linux's virtio_mmio ACPI table matches `LNRO0005`; keep that for compatibility.
fn build_dsdt(mmio: &[MmioDev]) -> Vec<u8> {
    let mut aml: Vec<u8> = Vec::new();

    // Helper: emit Scope (\_SB_) { ... }
    // PkgLength encoding helper: len includes the PkgLength bytes themselves.
    fn pkg_len(body: &[u8]) -> Vec<u8> {
        let n = body.len() + 1 + 0; // +1 for the first PkgLength byte
        let extra = if n <= 0x3f {
            0
        } else if n <= 0xfff {
            1
        } else {
            2
        };
        let total = body.len() + 1 + extra;
        if extra == 0 {
            vec![total as u8]
        } else if extra == 1 {
            vec![(0x40 | ((total & 0x0f) as u8)), ((total >> 4) & 0xff) as u8]
        } else {
            vec![
                (0x80 | ((total & 0x0f) as u8)),
                ((total >> 4) & 0xff) as u8,
                ((total >> 12) & 0xff) as u8,
            ]
        }
    }
    fn name_string(n: &[u8; 4]) -> Vec<u8> {
        n.to_vec()
    }
    fn string(s: &str) -> Vec<u8> {
        let mut v = vec![0x0d];
        v.extend_from_slice(s.as_bytes());
        v.push(0);
        v
    }
    fn name(hid: &[u8; 4], value: Vec<u8>) -> Vec<u8> {
        let mut v = vec![0x08];
        v.extend_from_slice(&name_string(hid));
        v.extend(value);
        v
    }
    fn dword(v: u32) -> Vec<u8> {
        let mut o = vec![0x0c];
        o.extend_from_slice(&v.to_le_bytes());
        o
    }
    fn buffer(bytes: &[u8]) -> Vec<u8> {
        let mut b = vec![0x11];
        // Buffer: PkgLength covers BufferSize + data
        let mut inner = Vec::new();
        // BufferSize as TermArg (small integer)
        if bytes.is_empty() {
            inner.push(0x0a); // BytePrefix for zero? Use ZeroOp 0x00 for 0
            inner.pop();
            inner.push(0x00); // ZeroOp
        } else {
            inner.push(0x0a);
            inner.push(bytes.len() as u8);
        }
        inner.extend_from_slice(bytes);
        let mut pk = pkg_len(&inner);
        b.append(&mut pk);
        b.extend_from_slice(&inner);
        b
    }
    fn resource_mem32(base: u32, len: u32) -> Vec<u8> {
        // Memory32Fixed descriptor (ACPI 6.x): tag 0x86, length 9, Info(1: bit0=1 => read/write),
        // 32-bit Address, 32-bit AddressLength, then EndTag 0x79 0x00.  (Earlier this emitted
        // base/max instead of info/addr/length, so the declared length 9 did not match the 8
        // payload bytes and the resource parser ran past the descriptor.)
        let mut r = Vec::new();
        r.push(0x86);
        r.extend_from_slice(&9u16.to_le_bytes());
        r.push(0x01); // info: read/write
        r.extend_from_slice(&base.to_le_bytes());
        r.extend_from_slice(&len.to_le_bytes());
        r.push(0x79);
        r.push(0x00);
        r
    }
    fn crs(hid: &[u8; 4], base: u32, len: u32) -> Vec<u8> {
        name(hid, buffer(&resource_mem32(base, len)))
    }
    fn interrupt(gsiv: u32) -> Vec<u8> {
        // Interrupt (ResourceConsumer, Level, ActiveHigh, Exclusive) { gsiv }
        let mut b = vec![0x89, 0x06, ((gsiv as u8) & 0xff), 0x00];
        // Use ExtendedInterrupt (0x89) with a descriptor of 6 bytes: type, flags, GSI(4)
        b.clear();
        b.push(0x89);
        b.push(6u8); // length
        b.push(0x09); // resource type + flags? (level, active high) -> 0x09
        b.extend_from_slice(&gsiv.to_le_bytes());
        let mut r = buffer(&b);
        // buffer() wraps the raw descriptor bytes as Buffer.
        r.push(0x79);
        r.push(0x00);
        // Remove the trailing end tag from inside? Keep descriptors in a buffer with EndTag inside.
        // Simpler: return the buffer without the EndTag at the end (we just appended inside after
        // the buffer package closed) -- rebuild:
        let mut res = b;
        res.extend_from_slice(&[0x79, 0x00]);
        let mut out = vec![0x11];
        let mut inner = Vec::new();
        inner.push(0x0a);
        inner.push(res.len() as u8);
        inner.extend_from_slice(&res);
        out.extend_from_slice(&pkg_len(&inner));
        out.extend_from_slice(&inner);
        let _ = r;
        out
    }

    // Device(name) { ... }
    fn device(name: &[u8; 4], body: &[u8]) -> Vec<u8> {
        let mut inner = Vec::new();
        inner.extend_from_slice(name);
        inner.extend_from_slice(body);
        let mut o = vec![0x5b, 0x82];
        let mut pk = pkg_len(&inner);
        o.append(&mut pk);
        o.extend_from_slice(&inner);
        o
    }

    // PL011
    {
        let mut d = Vec::new();
        d.extend(name(b"_HID", string("ARMH0011")));
        // _UID = 0
        d.extend(name(b"_UID", vec![0x00]));
        // _CRS: Memory32Fixed(0x0900_0000, 0x1000) + Interrupt(33)
        let mut res = resource_mem32(VIRT_UART0 as u32, 0x1000);
        // ExtendedInterrupt: tag 0x89, length 6, flags(0x09 = level, active high, exclusive),
        // count = 1, one 32-bit GSI.
        res.push(0x89);
        res.extend_from_slice(&6u16.to_le_bytes());
        res.push(0x09);
        res.push(1);
        res.extend_from_slice(&33u32.to_le_bytes());
        res.extend_from_slice(&[0x79, 0x00]);
        let mut buf = vec![0x11];
        let mut inner = vec![0x0a, res.len() as u8];
        inner.extend_from_slice(&res);
        buf.extend_from_slice(&pkg_len(&inner));
        buf.extend_from_slice(&inner);
        d.extend(name(b"_CRS", buf));
        aml.extend(device(b"URT0", &d));
    }
    // virtio-mmio transports
    for m in mmio {
        let mut d = Vec::new();
        d.extend(name(b"_HID", string("LNRO0005")));
        d.extend(name(b"_UID", dword(m.uid as u32)));
        let mut res = resource_mem32(m.addr as u32, 0x200);
        res.push(0x89);
        res.extend_from_slice(&6u16.to_le_bytes());
        res.push(0x09);
        res.push(1);
        res.extend_from_slice(&m.gsi.to_le_bytes());
        res.extend_from_slice(&[0x79, 0x00]);
        let mut buf = vec![0x11];
        let mut inner = vec![0x0a, res.len() as u8];
        inner.extend_from_slice(&res);
        buf.extend_from_slice(&pkg_len(&inner));
        buf.extend_from_slice(&inner);
        d.extend(name(b"_CRS", buf));
        // _STA = 0x0F (present, enabled)
        d.extend(name(b"_STA", dword(0x0f)));
        let mut nm = *b"VR00";
        nm[2] = b'0' + (m.uid / 10) % 10;
        nm[3] = b'0' + (m.uid % 10);
        aml.extend(device(&nm, &d));
    }
    // PCIe host bridge (ECAM/MCFG/DSDT PCI0). Always present on the arm virt machine (qemu emits
    // it even with no devices); Linux then enumerates the PCI bus from the MCFG/ECAM tables.
    aml.extend(aml_pci_host_bridge());
    // Power button? Not modeled on arm virt; skip.
    let _ = crs;
    let _ = interrupt;

    // Scope (\_SB_) { aml }
    // Scope (\_SB_) { aml }: RootChar(0x5C) + NameSeg("_SB_") = 5 bytes. (0x2E is DualNamePrefix and
    // would consume the NEXT 4 bytes as a second NameSeg, desyncing the whole DSDT parse.)
    let esc_sb: [u8; 5] = [0x5c, 0x5f, 0x53, 0x42, 0x5f];
    let mut sb_inner = Vec::new();
    sb_inner.extend_from_slice(&esc_sb[..5]);
    sb_inner.extend_from_slice(&aml);
    let mut dsdt_aml = vec![0x10];
    let mut pk = pkg_len(&sb_inner);
    dsdt_aml.append(&mut pk);
    dsdt_aml.extend_from_slice(&sb_inner);
    // Pad the AML body to a 4-byte multiple (the tables blob is walked in 4-byte steps by some
    // consumers); the ACPI table length covers the padding and the checksum is over all bytes.
    while dsdt_aml.len() % 4 != 0 {
        dsdt_aml.push(0);
    }
    table(b"DSDT", b"EASYARDT", 5, &dsdt_aml)
}

/// ACPI MCFG (PCI Express ECAM) table for the arm `virt` PCIe host bridge.
fn build_mcfg() -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&0u64.to_le_bytes()); // reserved
    b.extend_from_slice(&VIRT_PCIE_ECAM_BASE.to_le_bytes()); // base address
    b.extend_from_slice(&0u16.to_le_bytes()); // PCI segment group
    b.push(0); // start bus
    b.push(0xff); // end bus
    b.extend_from_slice(&0u32.to_le_bytes()); // reserved
    table(b"MCFG", b"EASYARMF", 1, &b)
}

/// DSDT AML for the PCIe host bridge: Link devices L000..L003 (PNP0C0F, GIC SPIs 35..38) and
/// `Device (PCI0)` (PNP0A08/PNP0A03) with `_CRS` (bus range, 32-bit MMIO window, 64-bit MMIO
/// window, 32-bit IO window), `_PRT` (INTx routing: link devices -> SPIs 35..38) and `_CBA`
/// (configuration base address = ECAM base, read by Linux's ACPI PCI root driver).
fn aml_pci_host_bridge() -> Vec<u8> {
    fn pkg_len(content_len: usize) -> Vec<u8> {
        let mut nbytes = 1;
        loop {
            let total = content_len + nbytes;
            let need = if total < 0x40 { 1 } else if total < 0x1000 { 2 } else if total < 0x10_0000 { 3 } else { 4 };
            if need <= nbytes {
                let mut out = Vec::new();
                if nbytes == 1 {
                    out.push((total & 0x3f) as u8);
                } else {
                    out.push((((nbytes as u8) - 1) << 6) | ((total & 0x0f) as u8));
                    let mut v = total >> 4;
                    for _ in 1..nbytes {
                        out.push((v & 0xff) as u8);
                        v >>= 8;
                    }
                }
                return out;
            }
            nbytes = need;
        }
    }
    fn int(v: u64, out: &mut Vec<u8>) {
        match v {
            0 => out.push(0x00),
            1 => out.push(0x01),
            _ if v < 0x100 => { out.push(0x0a); out.push(v as u8); }
            _ if v < 0x10000 => { out.push(0x0b); out.extend_from_slice(&(v as u16).to_le_bytes()); }
            _ => { out.push(0x0c); out.extend_from_slice(&(v as u32).to_le_bytes()); }
        }
    }
    fn buffer(res: &[u8]) -> Vec<u8> {
        let mut out = vec![0x11];
        let mut inner = Vec::new();
        if res.len() < 0x100 {
            inner.push(0x0a);
            inner.push(res.len() as u8);
        } else {
            inner.push(0x0c);
            inner.extend_from_slice(&(res.len() as u32).to_le_bytes());
        }
        inner.extend_from_slice(res);
        out.extend_from_slice(&pkg_len(inner.len()));
        out.extend_from_slice(&inner);
        out
    }
    fn name(n: &[u8; 4], value: &[u8]) -> Vec<u8> {
        let mut o = vec![0x08];
        o.extend_from_slice(n);
        o.extend_from_slice(value);
        o
    }
    // EISA ID encoding for PNP ids (constant DWord).
    fn eisa(three: &[u8; 3], id: u16) -> Vec<u8> {
        let mut v = vec![0x0c];
        let mut chars = [0u32; 3];
        let at = b'@' as u32;
        for (i, &c) in three.iter().enumerate() {
            let c = c as u32;
            chars[i] = c.saturating_sub(at);
        }
        let hi = ((chars[0] << 2) | (chars[1] >> 3)) & 0x1f;
        let mid = ((chars[1] << 5) | (chars[2] << 2)) & 0xff;
        let lo = id & 0xff;
        let v32: u32 = (hi << 10) | ((mid as u32) << 2) | ((lo as u32) >> 6) | 0; // wrong; see below
        let _ = v32;
        // EISA ID = 4 bytes: b0 = (c0<<2)|(c1>>3), b1 = (c1<<5)|(c2), b2 = id_hi, b3 = id_lo
        let b0 = (((chars[0] << 2) | (chars[1] >> 3)) & 0xff) as u8;
        let b1 = (((chars[1] << 5) | chars[2]) & 0xff) as u8;
        let b2 = (id >> 8) as u8;
        let b3 = (id & 0xff) as u8;
        v.extend_from_slice(&[b0, b1, b2, b3]);
        v
    }
    fn device(name_: &[u8; 4], body: &[u8]) -> Vec<u8> {
        let mut inner = Vec::new();
        inner.extend_from_slice(name_);
        inner.extend_from_slice(body);
        let mut o = vec![0x5b, 0x82];
        o.extend_from_slice(&pkg_len(inner.len()));
        o.extend_from_slice(&inner);
        o
    }
    fn link_device(nm: [u8; 4], uid: u32, gsi: u32) -> Vec<u8> {
        let mut res = Vec::new();
        res.push(0x89);
        res.extend_from_slice(&6u16.to_le_bytes());
        res.push(0x09); // bridging, level, active high, exclusive
        res.push(1); // interrupt count
        res.extend_from_slice(&gsi.to_le_bytes());
        res.extend_from_slice(&[0x79, 0x00]);
        let buf = buffer(&res);
        let mut d = Vec::new();
        d.extend(name(b"_HID", &eisa(b"PNP", 0x0C0F)));
        d.extend(name(b"_UID", &{ let mut o = Vec::new(); int(uid as u64, &mut o); o }));
        d.extend(name(b"_PRS", &buf));
        d.extend(name(b"_CRS", &buf));
        device(&nm, &d)
    }
    let mut aml = Vec::new();
    for (i, gsi) in [(0u32, 35u32), (1, 36), (2, 37), (3, 38)] {
        let mut nm = *b"L000";
        nm[3] = b'0' + i as u8;
        aml.extend(link_device(nm, i, gsi));
    }
    // PCI0:
    let mut pci = Vec::new();
    pci.extend(name(b"_HID", &eisa(b"PNP", 0x0A08)));
    pci.extend(name(b"_CID", &eisa(b"PNP", 0x0A03)));
    pci.extend(name(b"_SEG", &[0x00]));
    pci.extend(name(b"_BBN", &[0x00]));
    pci.extend(name(b"_UID", &[0x00]));
    // _CCA = 1: the PCIe host bridge (and everything under it) is cache-coherent for DMA.
    // MEASURED: arm64 kernels built with CONFIG_ACPI_CCA_REQUIRED=y treat a PCI device with no
    // _CCA as DEV_DMA_NOT_SUPPORTED, install dma_dummy_ops, and then dma_set_mask() fails with
    // -EIO ("virtio-pci: Failed to enable 64-bit or 32-bit DMA", "xhci_hcd: can't setup: -5").
    pci.extend(name(b"_CCA", &[0x01]));
    // _PRT: for each device 0..32, 4 pins -> link devices L000..L003 round-robin.
    let mut prt_entries = Vec::new();
    for dev in 0..32u32 {
        for pin in 0..4u32 {
            let mut e = Vec::new();
            int(((dev << 16) | 0xffff) as u64, &mut e);
            int(pin as u64, &mut e);
            let mut nm = *b"L000";
            nm[3] = b'0' + ((dev + pin) % 4) as u8;
            e.clear();
            int(((dev << 16) | 0xffff) as u64, &mut e);
            int(pin as u64, &mut e);
            e.extend_from_slice(&nm);
            int(0, &mut e);
            let mut pkg = vec![0x12];
            let body = vec![0x04u8]; // 4 elements
            let mut inner = body;
            inner.extend_from_slice(&e);
            pkg.extend_from_slice(&pkg_len(inner.len()));
            pkg.extend_from_slice(&inner);
            prt_entries.extend_from_slice(&pkg);
        }
    }
    let mut prt = vec![0x12];
    let mut prt_inner = Vec::new();
    let n = 32 * 4usize; // 128 < 256: one-byte NumElements
    prt_inner.push(n as u8);
    prt_inner.extend_from_slice(&prt_entries);
    prt.extend_from_slice(&pkg_len(prt_inner.len()));
    prt.extend_from_slice(&prt_inner);
    pci.extend(name(b"_PRT", &prt));
    // _CBA: configuration base address (ECAM base) -- Linux reads it for the ECAM window.
    {
        let mut cba = vec![0x14]; // MethodOp
        let mut inner = Vec::new();
        inner.extend_from_slice(b"_CBA");
        inner.push(0x00); // flags 0, 0 args
        // Return(QWordConst)
        inner.push(0xa4);
        inner.push(0x0e);
        inner.extend_from_slice(&VIRT_PCIE_ECAM_BASE.to_le_bytes());
        cba.extend_from_slice(&pkg_len(inner.len()));
        cba.extend_from_slice(&inner);
        pci.extend(cba);
    }
    // _CRS
    {
        let mut res = Vec::new();
        // WordBusNumber (0x88, type 1) 0..0xff
        res.push(0x88);
        res.extend_from_slice(&0x0du16.to_le_bytes());
        res.push(0x02); // bus number
        res.push(0x0c);
        res.push(0x00);
        res.extend_from_slice(&0u16.to_le_bytes());
        res.extend_from_slice(&0u16.to_le_bytes());
        res.extend_from_slice(&0xffu16.to_le_bytes());
        res.extend_from_slice(&0u16.to_le_bytes());
        res.extend_from_slice(&0x100u16.to_le_bytes());
        // DWordMemory (0x87, len 23): 32-bit MMIO window
        res.push(0x87);
        res.extend_from_slice(&23u16.to_le_bytes());
        res.push(0x00);
        res.push(0x0c);
        res.push(0x01);
        res.extend_from_slice(&0u32.to_le_bytes());
        res.extend_from_slice(&(VIRT_PCIE_MMIO32_BASE as u32).to_le_bytes());
        res.extend_from_slice(&(VIRT_PCIE_MMIO32_LAST as u32).to_le_bytes());
        res.extend_from_slice(&0u32.to_le_bytes());
        res.extend_from_slice(&((VIRT_PCIE_MMIO32_LAST - VIRT_PCIE_MMIO32_BASE + 1) as u32).to_le_bytes());
        // QWordMemory (0x8a, len 43): 64-bit MMIO window.
        // NOTE: the 64-bit "Length" field must stay <= MAXULONG (0xffff_ffff).  Windows' ACPI
        // resource parser bugchecks 0xA5 arg1=0x14 ("length exceeds MAXULONG") if a QWord
        // resource's length field is bigger, e.g. the 0x80_0000_0000 (512 GiB) window that the
        // DT advertises.  A 64-bit MMIO length above 4 GiB is not representable in the
        // CM_RESOURCE_LIST the ACPI driver builds, so expose a 2 GiB window for ACPI instead.
        let mmio64_size = VIRT_PCIE_MMIO64_SIZE.min(0x8000_0000);
        res.push(0x8a);
        res.extend_from_slice(&43u16.to_le_bytes());
        res.push(0x00);
        res.push(0x0c);
        res.push(0x01);
        res.extend_from_slice(&0u64.to_le_bytes());
        res.extend_from_slice(&VIRT_PCIE_MMIO64_BASE.to_le_bytes());
        res.extend_from_slice(&(VIRT_PCIE_MMIO64_BASE + mmio64_size - 1).to_le_bytes());
        res.extend_from_slice(&0u64.to_le_bytes());
        res.extend_from_slice(&mmio64_size.to_le_bytes());
        // WordIO (0x88, type 2) 0x0000..0xffff, translation 0
        res.push(0x88);
        res.extend_from_slice(&0x0du16.to_le_bytes());
        res.push(0x01); // IO range
        res.push(0x0c);
        res.push(0x03);
        res.extend_from_slice(&0u16.to_le_bytes());
        res.extend_from_slice(&0u16.to_le_bytes());
        res.extend_from_slice(&0xffffu16.to_le_bytes());
        res.extend_from_slice(&0u16.to_le_bytes());
        res.extend_from_slice(&0x0000u16.to_le_bytes()); // length cell in the 13-byte form (0 = 64K)
        res.push(0x79);
        res.push(0x00);
        pci.extend(name(b"_CRS", &buffer(&res)));
    }
    aml.extend(device(b"PCI0", &pci));
    aml
}

fn build_rsdp(xsdt: u64) -> Vec<u8> {
    let mut r = vec![0u8; 36];
    r[0..8].copy_from_slice(b"RSD PTR ");
    // Byte 8 is the v1 checksum; OEM ID occupies 9..15 and revision is byte 15 (ACPI spec).
    r[9..15].copy_from_slice(&OEM_ID);
    r[15] = 2; // revision 2
    r[20..24].copy_from_slice(&36u32.to_le_bytes()); // length
    r[24..32].copy_from_slice(&xsdt.to_le_bytes());
    // ACPI rev2 requires both the 20-byte v1 checksum (byte 8) and the 36-byte extended checksum
    // (byte 32).
    let sum1 = r[0..20].iter().fold(0u8, |a, &b| a.wrapping_add(b));
    r[8] = 0u8.wrapping_sub(sum1);
    let sum2 = r.iter().fold(0u8, |a, &b| a.wrapping_add(b));
    r[32] = 0u8.wrapping_sub(sum2);
    r
}

/// Result of building the qemu-compatible ACPI table-loader payload for UEFI (AAVMF) boots: the
/// tables blob with internal pointers as offsets relative to blob start (XSDT first), the loader
/// script (ALLOCATE / ADD_POINTER / ADD_CHECKSUM / WRITE_POINTER), and the RSDP whose XSDT field
/// is filled by the loader.
pub struct LoaderAcpi {
    pub tables: Vec<u8>,
    pub loader: Vec<u8>,
    pub rsdp: Vec<u8>,
}

const QEMU_LOADER_ENTRY_SIZE: usize = 128;
const QEMU_LOADER_FNAME_SIZE: usize = 56;
const CMD_ALLOCATE: u32 = 1;
const CMD_ADD_POINTER: u32 = 2;
const CMD_ADD_CHECKSUM: u32 = 3;
const CMD_WRITE_POINTER: u32 = 4;
const ALLOC_HIGH: u8 = 1;

fn loader_entry(cmd_type: u32) -> Vec<u8> {
    let mut e = vec![0u8; QEMU_LOADER_ENTRY_SIZE];
    e[0..4].copy_from_slice(&cmd_type.to_le_bytes());
    e
}
fn put_name(dst: &mut [u8], name: &str) {
    let b = name.as_bytes();
    let n = b.len().min(QEMU_LOADER_FNAME_SIZE - 1);
    dst[..n].copy_from_slice(&b[..n]);
}

/// Build the ACPI tables + qemu table-loader for UEFI (AAVMF/QemuFwCfgAcpiPlatform) boots.
/// Layout: XSDT at blob offset 0, then FADT(rev6, 276 bytes), MADT, GTDT, IORT, SPCR, DSDT.
/// All internal pointers are emitted as offsets (the loader adds the allocated base).
pub fn build_loader(vcpus: u32, gicv3: bool, mmio: &[MmioDev]) -> LoaderAcpi {
    let xsdt_len = 36 + 6 * 8;
    let fadt_off = xsdt_len as u64;
    let fadt_len = 276u64;
    let madt_off = fadt_off + fadt_len;
    let madt = build_madt(vcpus, gicv3);
    let gtdt_off = madt_off + madt.len() as u64;
    let gtdt = build_gtdt();
    let iort_off = gtdt_off + gtdt.len() as u64;
    let iort = build_iort(gicv3);
    let spcr_off = iort_off + iort.len() as u64;
    let spcr = build_spcr();
    let mcfg_off = spcr_off + spcr.len() as u64;
    let mcfg = build_mcfg();
    let dsdt_off = mcfg_off + mcfg.len() as u64;
    let dsdt = build_dsdt(mmio);
    let xsdt_off = 0u64;
    let _ = &xsdt_off;

    // FADT with DSDT pointers as offsets (32-bit DSDT field at 40, 64-bit X_DSDT at 140).
    let mut fadt = build_fadt(0);
    fadt[40..44].copy_from_slice(&(dsdt_off as u32).to_le_bytes());
    fadt[140..148].copy_from_slice(&dsdt_off.to_le_bytes());
    // DSDT 32-bit pointer is patched by AddPointer (4 bytes) as well.

    // XSDT with entries as offsets relative to blob start.
    let mut xsdt_body = Vec::new();
    for off in [fadt_off, madt_off, gtdt_off, iort_off, spcr_off, mcfg_off] {
        xsdt_body.extend_from_slice(&off.to_le_bytes());
    }
    let mut xsdt = table(b"XSDT", b"EASYARXS", 1, &xsdt_body);
    // Clear checksums for tables that get re-checksummed by the loader.
    xsdt[9] = 0;
    fadt[9] = 0;

    let mut tables = Vec::new();
    tables.extend_from_slice(&xsdt);
    tables.extend_from_slice(&fadt);
    tables.extend_from_slice(&madt);
    tables.extend_from_slice(&gtdt);
    tables.extend_from_slice(&iort);
    tables.extend_from_slice(&spcr);
    tables.extend_from_slice(&mcfg);
    tables.extend_from_slice(&dsdt);

    let mut loader = Vec::new();
    // 1) ALLOCATE etc/acpi/tables
    let mut e = loader_entry(CMD_ALLOCATE);
    put_name(&mut e[4..4 + QEMU_LOADER_FNAME_SIZE], "etc/acpi/tables");
    e[4 + QEMU_LOADER_FNAME_SIZE..4 + QEMU_LOADER_FNAME_SIZE + 4]
        .copy_from_slice(&16u32.to_le_bytes());
    e[4 + QEMU_LOADER_FNAME_SIZE + 4] = ALLOC_HIGH;
    loader.extend_from_slice(&e);
    // 2) ADD_POINTER for each XSDT entry.
    for i in 0..6usize {
        let xo = 36 + i * 8;
        let mut e = loader_entry(CMD_ADD_POINTER);
        put_name(&mut e[4..4 + QEMU_LOADER_FNAME_SIZE], "etc/acpi/tables");
        put_name(
            &mut e[4 + QEMU_LOADER_FNAME_SIZE..4 + 2 * QEMU_LOADER_FNAME_SIZE],
            "etc/acpi/tables",
        );
        let po = 4 + 2 * QEMU_LOADER_FNAME_SIZE;
        e[po..po + 4].copy_from_slice(&(xo as u32).to_le_bytes());
        e[po + 4] = 8;
        loader.extend_from_slice(&e);
    }
    // 3) ADD_POINTER for FADT DSDT (4-byte at fadt_off+40) and X_DSDT (8-byte at fadt_off+140).
    for (off, size) in [(fadt_off as usize + 40, 4usize), (fadt_off as usize + 140, 8usize)] {
        let mut e = loader_entry(CMD_ADD_POINTER);
        put_name(&mut e[4..4 + QEMU_LOADER_FNAME_SIZE], "etc/acpi/tables");
        put_name(
            &mut e[4 + QEMU_LOADER_FNAME_SIZE..4 + 2 * QEMU_LOADER_FNAME_SIZE],
            "etc/acpi/tables",
        );
        let po = 4 + 2 * QEMU_LOADER_FNAME_SIZE;
        e[po..po + 4].copy_from_slice(&(off as u32).to_le_bytes());
        e[po + 4] = size as u8;
        loader.extend_from_slice(&e);
    }
    // 4) ADD_CHECKSUM for XSDT and FACP.
    for (toff, tlen) in [(0usize, xsdt_len), (fadt_off as usize, fadt_len as usize)] {
        let mut e = loader_entry(CMD_ADD_CHECKSUM);
        put_name(&mut e[4..4 + QEMU_LOADER_FNAME_SIZE], "etc/acpi/tables");
        let p = 4 + QEMU_LOADER_FNAME_SIZE;
        e[p..p + 4].copy_from_slice(&((toff + 9) as u32).to_le_bytes());
        e[p + 4..p + 8].copy_from_slice(&(toff as u32).to_le_bytes());
        e[p + 8..p + 12].copy_from_slice(&(tlen as u32).to_le_bytes());
        loader.extend_from_slice(&e);
    }
    // 5) WRITE_POINTER: patch etc/acpi/rsdp's XSDT field (offset 24, 8 bytes) at tables + 0.
    {
        let mut e = loader_entry(CMD_WRITE_POINTER);
        put_name(&mut e[4..4 + QEMU_LOADER_FNAME_SIZE], "etc/acpi/rsdp");
        put_name(
            &mut e[4 + QEMU_LOADER_FNAME_SIZE..4 + 2 * QEMU_LOADER_FNAME_SIZE],
            "etc/acpi/tables",
        );
        let p = 4 + 2 * QEMU_LOADER_FNAME_SIZE;
        e[p..p + 4].copy_from_slice(&24u32.to_le_bytes());
        e[p + 4..p + 8].copy_from_slice(&0u32.to_le_bytes());
        e[p + 8] = 8;
        loader.extend_from_slice(&e);
    }

    // RSDP with XSDT field zero; OVMF recomputes checksums after WRITE_POINTER.
    let rsdp = build_rsdp(0);
    LoaderAcpi { tables, loader, rsdp }
}

/// Build the arm `virt` ACPI tables. `tables_load` is the guest-physical base of the tables blob.
pub fn build(vcpus: u32, gicv3: bool, mmio: &[MmioDev], tables_load: u64) -> BuiltAcpi {
    let madt = build_madt(vcpus, gicv3);
    let gtdt = build_gtdt();
    let iort = build_iort(gicv3);
    let spcr = build_spcr();
    let dsdt = build_dsdt(mmio);

    let fadt_len = 276usize;
    let fadt_addr = tables_load;
    let madt_addr = fadt_addr + fadt_len as u64;
    let gtdt_addr = madt_addr + madt.len() as u64;
    let iort_addr = gtdt_addr + gtdt.len() as u64;
    let mcfg = build_mcfg();
    let spcr_addr = iort_addr + iort.len() as u64;
    let mcfg_addr = spcr_addr + spcr.len() as u64;
    let dsdt_addr = mcfg_addr + mcfg.len() as u64;
    let xsdt_addr = dsdt_addr + dsdt.len() as u64;

    let fadt = build_fadt(dsdt_addr as u32);
    let mut xsdt_body = Vec::new();
    for a in [fadt_addr, madt_addr, gtdt_addr, iort_addr, spcr_addr, mcfg_addr] {
        xsdt_body.extend_from_slice(&a.to_le_bytes());
    }
    let xsdt = table(b"XSDT", b"EASYARXS", 1, &xsdt_body);

    let mut tables = Vec::new();
    tables.extend_from_slice(&fadt);
    tables.extend_from_slice(&madt);
    tables.extend_from_slice(&gtdt);
    tables.extend_from_slice(&iort);
    tables.extend_from_slice(&spcr);
    tables.extend_from_slice(&mcfg);
    tables.extend_from_slice(&dsdt);
    tables.extend_from_slice(&xsdt);

    let rsdp = build_rsdp(xsdt_addr);
    BuiltAcpi { rsdp, tables }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn acpi_tables_have_valid_checksums_and_headers() {
        let mmio: Vec<MmioDev> = (0..8)
            .map(|i| MmioDev { uid: i, addr: VIRT_VIRTIO_MMIO + i as u64 * VIRT_VIRTIO_MMIO_STRIDE, gsi: 48 + i as u32 })
            .collect();
        for gicv3 in [false, true] {
            let b = build(2, gicv3, &mmio, TABLES_ADDR);
            assert_eq!(b.tables.len() as u64 % 4, 0);
            let mut off = 0usize;
            let mut sigs = Vec::new();
            while off + 36 <= b.tables.len() {
                let len = u32::from_le_bytes(b.tables[off + 4..off + 8].try_into().unwrap()) as usize;
                assert!(len >= 36 && off + len <= b.tables.len(), "bad length");
                let sum = b.tables[off..off + len].iter().fold(0u8, |a, &x| a.wrapping_add(x));
                assert_eq!(sum, 0, "checksum of {:?} len={}", &b.tables[off..off + 4], len);
                sigs.push(b.tables[off..off + 4].to_vec());
                off += len;
            }
            assert_eq!(off, b.tables.len());
            assert!(sigs.contains(&b"FACP".to_vec()));
            assert!(sigs.contains(&b"APIC".to_vec()));
            assert!(sigs.contains(&b"GTDT".to_vec()));
            assert!(sigs.contains(&b"DSDT".to_vec()));
            assert!(sigs.contains(&b"XSDT".to_vec()));
            let sum = b.rsdp.iter().fold(0u8, |a, &x| a.wrapping_add(x));
            assert_eq!(sum, 0, "rsdp checksum");
            assert_eq!(&b.rsdp[0..8], b"RSD PTR ");
            let xsdt = u64::from_le_bytes(b.rsdp[24..32].try_into().unwrap());
            assert!(xsdt > TABLES_ADDR && xsdt < TABLES_ADDR + b.tables.len() as u64);
        }
    }

    #[test]
    fn loader_blob_has_xsdt_first_and_valid_loader_commands() {
        let mmio: Vec<MmioDev> = (0..4)
            .map(|i| MmioDev { uid: i, addr: VIRT_VIRTIO_MMIO + i as u64 * VIRT_VIRTIO_MMIO_STRIDE, gsi: 48 + i as u32 })
            .collect();
        let l = build_loader(2, false, &mmio);
        // XSDT first at offset 0, with FADT at offset xsdt_len.
        assert_eq!(&l.tables[0..4], b"XSDT");
        let xsdt_len = u32::from_le_bytes(l.tables[4..8].try_into().unwrap()) as usize;
        assert_eq!(&l.tables[xsdt_len..xsdt_len + 4], b"FACP");
        // All XSDT entries are offsets inside the blob.
        let mut off = 36usize;
        while off + 8 <= xsdt_len {
            let o = u64::from_le_bytes(l.tables[off..off + 8].try_into().unwrap()) as usize;
            assert!(o + 4 <= l.tables.len(), "XSDT entry {:#x} outside blob", o);
            off += 8;
        }
        // Loader: 128-byte entries, starts with ALLOCATE of etc/acpi/tables, ends with WRITE_POINTER.
        assert_eq!(l.loader.len() % 128, 0);
        assert_eq!(u32::from_le_bytes(l.loader[0..4].try_into().unwrap()), CMD_ALLOCATE);
        let last = l.loader.len() - 128;
        assert_eq!(u32::from_le_bytes(l.loader[last..last + 4].try_into().unwrap()), CMD_WRITE_POINTER);
        // RSDP has a valid v1 checksum over the first 20 bytes.
        assert_eq!(&l.rsdp[0..8], b"RSD PTR ");
        let s1: u8 = l.rsdp[0..20].iter().fold(0, |a, &x| a.wrapping_add(x));
        assert_eq!(s1, 0);
    }
}



