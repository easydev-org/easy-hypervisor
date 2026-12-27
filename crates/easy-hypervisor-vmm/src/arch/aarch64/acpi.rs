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
use super::boot::{VIRT_GIC_DIST, VIRT_GIC_REDIST, VIRT_UART0};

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
    let mut b = Vec::with_capacity(104);
    let flags: u32 = 0; // no secure EL1 timer, no trap to EL2/EL3
    b.extend_from_slice(&flags.to_le_bytes());
    b.extend_from_slice(&u32::MAX.to_le_bytes()); // counter frequency: read from CNTFRQ
    b.extend_from_slice(&0u32.to_le_bytes()); // CNTFRQ read via sysreg
    b.extend_from_slice(&30u32.to_le_bytes()); // CNTP_EL0? (ACPI: non-secure EL1 physical timer)
    b.extend_from_slice(&(0x2u32).to_le_bytes()); // level, non-secure
    b.extend_from_slice(&30u32.to_le_bytes()); // CNTP NS EL1 interrupt
    b.extend_from_slice(&(0x2u32).to_le_bytes()); // flags
    b.extend_from_slice(&30u32.to_le_bytes()); // CNTP NS EL1 virtual timer (ACPI 6.3: VT_EL0?)
    b.extend_from_slice(&0u32.to_le_bytes()); // CNTV_EL0? placeholder
    b.extend_from_slice(&27u32.to_le_bytes()); // CNTV EL1 interrupt (PPI 27)
    b.extend_from_slice(&(0x2u32).to_le_bytes()); // flags level
    b.extend_from_slice(&0u32.to_le_bytes()); // EL2 timer interrupt (absent)
    b.extend_from_slice(&0u32.to_le_bytes()); // EL2 flags
    b.extend_from_slice(&0u32.to_le_bytes()); // reserved
    b.extend_from_slice(&0u64.to_le_bytes()); // virtual EL2 timer base
    b.extend_from_slice(&0u64.to_le_bytes()); // reserved
    table(b"GTDT", b"EASYARGT", 3, &b)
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
    gicd[16..20].copy_from_slice(&(if gicv3 { 3u32 } else { 2u32 }).to_le_bytes());
    b.extend_from_slice(&gicd);
    if gicv3 {
        // GICR (type 0xE, 16 bytes) per CPU: discovery range base + length 0x20000 (128 KiB).
        for cpu in 0..vcpus {
            let mut e = [0u8; 16];
            e[0] = 0x0e;
            e[1] = 16;
            e[2..10].copy_from_slice(&(VIRT_GIC_REDIST + cpu as u64 * 0x2_0000).to_le_bytes());
            e[10..14].copy_from_slice(&0x0u32.to_le_bytes()); // 0 length -> single redistributor at base
            b.extend_from_slice(&e);
        }
    }
    table(b"APIC", b"EASYARMA", 5, &b)
}

/// Minimal IORT: no SMMU/ITS nodes (TCG GIC has no ITS); a valid zero-node table satisfies
/// firmware that looks for IORT before falling back to "no IOMMU".
fn build_iort() -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&0u32.to_le_bytes()); // node count
    b.extend_from_slice(&16u32.to_le_bytes()); // node offset
    b.extend_from_slice(&0u32.to_le_bytes()); // reserved
    table(b"IORT", b"EASYARIO", 0, &b)
}

/// FADT (rev 6, 276 bytes) — hardware-reduced, PSCI-compliant, no PM timer / GPE blocks.
/// Offsets follow ACPI 6.3 Table 5.9 (FADT rev 6): FLAGS at 112, RESET_REG GAS at 116..128,
/// ARM_BOOT_ARCH at 128 (PSCI bit1), FADT_MINOR at 129, X_DSDT at 140.
fn build_fadt(dsdt_addr: u32) -> Vec<u8> {
    let mut body = vec![0u8; 276 - 36];
    let w32 = |b: &mut Vec<u8>, off: usize, v: u32| b[off - 36..off - 36 + 4].copy_from_slice(&v.to_le_bytes());
    let w8 = |b: &mut Vec<u8>, off: usize, v: u8| b[off - 36] = v;
    w32(&mut body, 40, 0); // FIRMWARE_CTRL
    w32(&mut body, 44, dsdt_addr); // DSDT
    w8(&mut body, 46, 1); // PM1_PROFILE (unused)
    w32(&mut body, 48, 0); // SCI_INT (none: HW-reduced)
    w32(&mut body, 52, 0); // SMI_CMD
    // PM1/PM2/PM_TMR/GPE blocks all zero (hardware-reduced: no power management registers).
    // FLAGS: HW_REDUCED_ACPI (bit20) | WBINVD (bit0).
    w32(&mut body, 112, (1 << 20) | (1 << 0));
    // ARM_BOOT_ARCH (offset 128): PSCI-compliant (bit1).
    w8(&mut body, 128, 0x02);
    w8(&mut body, 129, 0); // FADT minor
    table(b"FACP", b"EASYARFA", 6, &body)
}

/// SPCR — PL011 serial console at VIRT_UART0, GIC SPI 1 (GIC id 33).
fn build_spcr() -> Vec<u8> {
    let mut b = vec![0u8; 80 - 36];
    b[0] = 0x0d; // interface type: ARM PL011
    b[4] = 0x00; // GAS space id: system memory
    b[6] = 0x00; // reg bit width (0 = 32-bit)
    b[8..12].copy_from_slice(&(VIRT_UART0 as u32).to_le_bytes());
    b[12] = 0x08; // interrupt type: ARM GIC
    b[14..18].copy_from_slice(&33u32.to_le_bytes()); // GSI = GIC id 33 (SPI 1)
    b[18] = 7; // baud rate 115200
    b[21] = 0; // terminal type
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
    fn qword(v: u64) -> Vec<u8> {
        let mut o = vec![0x0e];
        o.extend_from_slice(&v.to_le_bytes());
        o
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
        // Memory32Fixed descriptor: 0x86 len(2)=9 min(4) max(4) + EndTag 0x79 0x00
        let mut r = Vec::new();
        r.push(0x86);
        r.extend_from_slice(&9u16.to_le_bytes());
        r.extend_from_slice(&base.to_le_bytes());
        r.extend_from_slice(&(base + len - 1).to_le_bytes());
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
        res.push(0x89);
        res.push(6);
        res.push(0x09);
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
        res.push(6);
        res.push(0x09);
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
    // Power button? Not modeled on arm virt; skip.
    let _ = crs;
    let _ = interrupt;

    // Scope (\_SB_) { aml }
    let esc_sb: [u8; 6] = [0x5c, 0x2e, 0x5f, 0x53, 0x42, 0x5f]; // \._SB_ is 6 bytes
    let mut sb_inner = Vec::new();
    sb_inner.extend_from_slice(&esc_sb[..6]);
    sb_inner.extend_from_slice(&aml);
    let mut dsdt_aml = vec![0x10];
    let mut pk = pkg_len(&sb_inner);
    dsdt_aml.append(&mut pk);
    dsdt_aml.extend_from_slice(&sb_inner);
    table(b"DSDT", b"EASYARDT", 5, &dsdt_aml)
}

fn build_rsdp(xsdt: u64) -> Vec<u8> {
    let mut r = vec![0u8; 36];
    r[0..8].copy_from_slice(b"RSD PTR ");
    r[8..14].copy_from_slice(&OEM_ID);
    r[15] = 2; // revision 2
    r[20..24].copy_from_slice(&36u32.to_le_bytes()); // length
    r[24..32].copy_from_slice(&xsdt.to_le_bytes());
    let sum = r.iter().fold(0u8, |a, &b| a.wrapping_add(b));
    r[32] = 0u8.wrapping_sub(sum);
    r
}

/// Build the arm `virt` ACPI tables. `tables_load` is the guest-physical base of the tables blob.
pub fn build(vcpus: u32, gicv3: bool, mmio: &[MmioDev], tables_load: u64) -> BuiltAcpi {
    let madt = build_madt(vcpus, gicv3);
    let gtdt = build_gtdt();
    let iort = build_iort();
    let spcr = build_spcr();
    let dsdt = build_dsdt(mmio);

    let fadt_len = 276usize;
    let fadt_addr = tables_load;
    let madt_addr = fadt_addr + fadt_len as u64;
    let gtdt_addr = madt_addr + madt.len() as u64;
    let iort_addr = gtdt_addr + gtdt.len() as u64;
    let spcr_addr = iort_addr + iort.len() as u64;
    let dsdt_addr = spcr_addr + spcr.len() as u64;
    let xsdt_addr = dsdt_addr + dsdt.len() as u64;

    let fadt = build_fadt(dsdt_addr as u32);
    let mut xsdt_body = Vec::new();
    for a in [fadt_addr, madt_addr, gtdt_addr, iort_addr, spcr_addr] {
        xsdt_body.extend_from_slice(&a.to_le_bytes());
    }
    let xsdt = table(b"XSDT", b"EASYARXS", 1, &xsdt_body);

    let mut tables = Vec::new();
    tables.extend_from_slice(&fadt);
    tables.extend_from_slice(&madt);
    tables.extend_from_slice(&gtdt);
    tables.extend_from_slice(&iort);
    tables.extend_from_slice(&spcr);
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
                assert_eq!(sum, 0, "checksum of {:?}", &b.tables[off..off + 4]);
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
}
