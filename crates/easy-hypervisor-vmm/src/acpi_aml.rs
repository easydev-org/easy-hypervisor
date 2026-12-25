//! Hand-emitted AML for the pc DSDT, split out of acpi.rs.

#![allow(unused_imports)]
use crate::acpi::*;

/// AML for one virtio-mmio device, hand-emitted with the exact ACPI encodings (no builder crate).
/// `Device(Vxxx){ Name(_HID,"LNRO0005"); Name(_UID,n); Name(_CCA,1);
///               Name(_CRS, ResourceTemplate{ Memory32Fixed(rw, base, len);
///                                            Interrupt(consumer, level, active-high, exclusive, gsi) }) }`
/// A PCI host bridge Device (\_SB.PCI0) with _HID PNP0A03 and a _CRS of bus range + MMIO/IO windows.
/// Linux's ACPI PCI root driver instantiates the root bus from this device; without it the kernel
/// prints "PCI: System does not support PCI" and never enumerates even with a valid MCFG.
pub(crate) fn aml_pci_host_bridge(
    ecam: &Ecam,
    pci_irqs: &[(u8, u8, u32)],
    eisa_hid: bool,
    pirq: Option<crate::pirq::Scheme>,
    smc: bool,
) -> Vec<u8> {
    // The PCI MMIO window MUST start at the RAM ceiling: OVMF's resource allocator places device BARs
    // immediately above guest RAM. A fixed 0xC0000000 window (the old 3 GiB assumption) made
    // OpenBSD's strict acpipci0 reject BARs at 0x80000000 with `mem address conflict` and stall the
    // boot when memory_mib <= 2048 (measured: the new easy-vm-filemod OpenBSD image under ehyp at
    // 2048 MiB stalls at softraid0, while qemu at the same 2048 MiB boots to login).
    let ram_top: u64 = ecam.ram_top;
    let win_min: u32 = ram_top.min(0xC000_0000).max(0x8000_0000) as u32;
    // _CRS: BusNumber(0,0), WordBusNumber resource (large item 0x88), Memory32Fixed windows for MMIO,
    // and an I/O port range. A minimal but valid set that Linux accepts:
    //   QWordMemory? use Memory32Fixed for the 32-bit PCI MMIO window (0xC0000000, 256MiB) and the
    //   ECAM window; plus WordIO (0xCF8..0xCFF is legacy config, not a BAR window, so give a small IO).
    let mut res = Vec::new();
    // BusNumber (large item 0x88): len 5 => flags u8, bus_start u8, bus_end u8, reserved u16 (actually
    // the ACPI "Bus Number" resource is: tag 0x88, len 0x0005, then 3 bytes: bus_start, bus_end, flags
    // -- but the standard length is 5 incl. the 2 length bytes? Use the iasl-known layout:
    //   0x88, len=0x05, [bus_start, bus_end, flags, ...]. We emit the 3-byte body padded.
    // Simpler and universally accepted: WordBusNumber (0x88).
    // WordBusNumber (large item 0x88), 13-byte body, exactly as iasl emits:
    //   tag(1) len(2)=0x0d  resource_type(1)=2  gen_flags(1)=0x0c  type_flags(1)=0
    //   gran u16=0  min u16=0  max u16=bus_end  translation u16=0  length u16=(bus_end+1)
    res.push(0x88);
    res.extend_from_slice(&0x0Du16.to_le_bytes());
    res.push(0x02); // resource type: bus number
    res.push(0x0C); // general flags: consume? producer, min/max fixed, pos decode
    res.push(0x00); // type-specific flags
    res.extend_from_slice(&0u16.to_le_bytes()); // granularity
    res.extend_from_slice(&0u16.to_le_bytes()); // min bus = 0
    res.extend_from_slice(&(ecam.bus_end as u16).to_le_bytes()); // max bus
    res.extend_from_slice(&0u16.to_le_bytes()); // translation
    res.extend_from_slice(&((ecam.bus_end as u16) + 1).to_le_bytes()); // length = number of buses
                                                                       // NOTE: the ECAM window is described by MCFG, NOT here. Listing it as a _CRS memory window would
                                                                       // make Linux allocate device BARs into it (MEASURED: BAR0 landed at 0xb0000000, overlapping ECAM).
                                                                       // The PCI MMIO window for device BARs MUST be a movable BRIDGE resource (DWord Memory, tag 0x87,
                                                                       // POS_DECODE|MIN_FIXED|MAX_FIXED), exactly as qemu's build_crs emits, NOT Memory32Fixed (0x86,
                                                                       // tag = a fixed non-relocatable window). MEASURED: firmware's PCI resource allocator needs the
                                                                       // bridge form to place BARs into the window; with a fixed window it re-enumerates the bus forever
                                                                       // (BARs assigned outside the declared range). Window: 0x80000000..0xFEBFFFFF (the 32-bit PCI hole
                                                                       // below the firmware flash at 0xFFC00000), granularity 0, translation 0.
    {
        // DWord Memory (large item 0x87), exactly as qemu aml_dword_memory(AML_POS_DECODE,
        // AML_MIN_FIXED, AML_MAX_FIXED, AML_NON_CACHEABLE, AML_READ_WRITE, 0, min, max, 0, len):
        //   tag(0x87) len u16 LE(=23)  type(=0 memory) flags(=0x0c: min_fixed|max_fixed|pos) type_flags(=0x01 RW)
        //   gran u32 min u32 max u32 trans u32 len u32
        // The window must NOT overlap RAM. easy-hypervisor maps guest RAM as one contiguous low block up to
        // PC_RAM_MAX (0xC0000000); declaring the window from 0x80000000 made firmware/OS advertise BARs
        // down inside RAM, and a guest (macOS) that picks a BAR in 0xC0008000 lands in a hole we neither
        // EPT-map nor service -> EPT_MISCONFIG storm. Start the window at the RAM ceiling. Env-overridable
        // for A/B (EASY_HYPERVISOR_PCI_WIN_LOW=0x80000000 restores the old value).
        let win_max: u32 = 0xFEBF_FFFF;
        let win_len: u32 = win_max - win_min + 1;
        res.push(0x87);
        res.extend_from_slice(&23u16.to_le_bytes()); // desc length (2 bytes LE)
        res.push(0x00); // resource type: memory range
        res.push(0x0C); // general flags: min_fixed(0x04)|max_fixed(0x08)|pos_decode(0x00)
        res.push(0x01); // type-specific flags: read/write (bit0), non-cacheable (bit1=0)
                        // MEASURED: the DWord Memory descriptor's granularity is a UINT32 (4 bytes), not UINT16. Emitting
                        // only 2 bytes made the descriptor 21 bytes while its length field said 23, so ACPICA consumed 2
                        // bytes of the following WordIO descriptor and `_CRS` parsing failed with error -5
                        // ("failed to parse _CRS method" / "no secondary bus range in _CRS"), leaving the root bus with
                        // no bus-number window and no usable INTx routing.
        res.extend_from_slice(&0u32.to_le_bytes()); // granularity (UINT32)
        res.extend_from_slice(&win_min.to_le_bytes());
        res.extend_from_slice(&win_max.to_le_bytes());
        res.extend_from_slice(&0u32.to_le_bytes()); // translation
        res.extend_from_slice(&win_len.to_le_bytes());
    }
    // 64-bit PCI MMIO window (QWord Memory, tag 0x8A): OVMF's dynamic MMIO window on this
    // machine places Pci64 at 0xC000000000 with size 0x4000000000 (256 GiB), as logged in the
    // firmware serial console ("PlatformDynamicMmioWindow: Pci64 Base 0xC000000000 / Pci64 Size
    // 0x4000000000"). Windows assigns 64-bit BARs (virtio-blk-pci BAR4) from this window; declare
    // exactly OVMF's window so the BAR allocation is covered by _CRS.
    // Layout: tag 0x8A, len=43, type=0 memory, flags=0x0C (min_fixed|max_fixed|pos_decode),
    // type_flags=0x03 (read/write | cacheable), gran/min/max/trans/len u64.
    {
        let start: u64 = 0x0000_00C0_0000_0000;
        let size: u64 = 0x0000_0040_0000_0000;
        let max = start + size - 1;
        res.push(0x8A);
        res.extend_from_slice(&43u16.to_le_bytes());
        res.push(0x00);
        res.push(0x0C);
        res.push(0x03);
        res.extend_from_slice(&0u64.to_le_bytes());
        res.extend_from_slice(&start.to_le_bytes());
        res.extend_from_slice(&max.to_le_bytes());
        res.extend_from_slice(&0u64.to_le_bytes());
        res.extend_from_slice(&size.to_le_bytes());
    }
    // I/O port range: split exactly like qemu's q35 DSDT — ISA space 0x0000..0x0CF7 (which
    // contains the LPC/ISA bridge's 0x0000..0x03FF child window), legacy PCI config
    // 0x0CF8..0x0CFF, PCI I/O 0x0D00..0xFFFF.
    // MEASURED on Windows Server 2025: declaring the whole 0x0000..0xFFFF as PCI0's I/O window (or a
    // 0x47 small descriptor with Length=0, which ACPI defines as the whole 64 KiB space) made the
    // ISA/LPC range and every PCI I/O BAR collide -> CM_PROB_NORMAL_CONFLICT (12) on ACPI\PNP0A06
    // and the VirtIO NIC. Use WordIO large descriptors (0x88, type 1 = IO range) with explicit
    // 16-bit lengths: 0x0400..0x0CF7, 0x0CF8..0x0CF8 len 8, 0x0D00..0xFFFF.
    let push_word_io = |res: &mut Vec<u8>, min: u16, max: u16, len: u16| {
        res.push(0x88); // Word Address Space Descriptor
        res.extend_from_slice(&0x0Du16.to_le_bytes()); // descriptor length = 13
        res.push(0x01); // resource type = 1 (IO range)
        res.push(0x0C); // general flags: min_fixed | max_fixed | pos_decode
        res.push(0x03); // type flags: entire range (qemu AML_ENTIRE_RANGE)
        res.extend_from_slice(&0u16.to_le_bytes()); // granularity
        res.extend_from_slice(&min.to_le_bytes());
        res.extend_from_slice(&max.to_le_bytes());
        res.extend_from_slice(&0u16.to_le_bytes()); // translation
        res.extend_from_slice(&len.to_le_bytes());
    };
    // The ISA/LPC range starts at 0x0000, exactly like qemu's q35 DSDT
    // (aml_word_io(0x0000, 0x0CF7)). The LPCB child node below declares its own ISA window
    // 0x0000..0x03FF; a child's _CRS must lie inside the parent PCI0 _CRS. Starting PCI0's
    // window at 0x0400 left the LPCB range outside it, which Windows reported as
    // ACPI\PNP0A06 CM_PROB_NORMAL_CONFLICT (12) / 0xC0000018.
    push_word_io(&mut res, 0x0000, 0x0CF7, 0x0CF7 - 0x0000 + 1);
    push_word_io(&mut res, 0x0CF8, 0x0CF8, 8);
    push_word_io(&mut res, 0x0D00, 0xFFFF, 0xFFFF - 0x0D00 + 1);
    res.push(0x79);
    res.push(0x00); // EndTag

    // _CRS as a Buffer(BytePrefix size, data). AML BufferOp encoding:
    //   0x11 <PkgLength> 0x0A <size> <data...>
    // PkgLength counts everything AFTER the PkgLength byte(s): BytePrefix(1) + size(1) + data(res.len()).
    // MEASURED: this was off by one (emitted res.len()+3 instead of res.len()+2), so Linux's ACPI parser
    // failed "_CRS method, error code -5", could not read the bus-number resource, reported
    // "Bus 0000:00 not present in PCI namespace", and the NVMe probe failed with -EINVAL.
    let mut crs = Vec::new();
    crs.push(0x11); // BufferOp
                    // PkgLength counts the PkgLength bytes THEMSELVES plus everything after them. Bytes after the
                    // PkgLength field here are: BytePrefix(0x0A) + size byte + resource bytes = res.len() + 2. Use the
                    // shared encoder (which adds its own length bytes) instead of hand-packing a single byte.
                    // MEASURED: hand-packing `res.len()+2` as the raw PkgLength byte made the package one byte SHORT,
                    // so the trailing EndTag 0x00 fell outside the Buffer and was parsed as a stray AML `Zero` term
                    // right before _PRT. That corrupted ACPICA namespace loading, `_PRT` was never registered, and
                    // Linux logged "can't derive routing for PCI INT A" / "PCI INT A: no GSI" for every PCI INTx
                    // device (virtio-gpu then failed virtio_find_vqs with no IRQ: "failed to find virt queues").
    crs.extend_from_slice(&aml_pkg_length(res.len() + 2));
    crs.push(0x0A); // BytePrefix: the buffer size is one byte
    crs.push(res.len() as u8); // buffer size
    crs.extend_from_slice(&res);

    let mut body = Vec::new();
    // Name(_HID, EISAID("PNP0A08")) + Name(_CID, EISAID("PNP0A03")), matching qemu q35's DSDT.
    // MEASURED: qemu's DSDT has PCI0._HID = 0x080AD041 (DWord integer) and _CID = 0x030AD041;
    // our old DSDT emitted the _HID as a STRING ("PNP0A03"). Genode's table_wrapper compares the
    // _HID as an integer against 0x080AD041 / 0x030AD041, so a string ID does not match and its
    // platform driver never recognises the PCI host bridge.
    // EHYP_ACPI_EISA_HID gates the change so it can be A/B tested.
    if eisa_hid {
        body.push(0x08);
        body.extend_from_slice(b"_HID");
        body.push(0x0C); // DWordPrefix
        body.extend_from_slice(&0x080A_D041u32.to_le_bytes()); // PNP0A08
        body.push(0x08);
        body.extend_from_slice(b"_CID");
        body.push(0x0C);
        body.extend_from_slice(&0x030A_D041u32.to_le_bytes()); // PNP0A03
    } else {
        // Name(_HID, "PNP0A03")
        body.push(0x08);
        body.extend_from_slice(b"_HID");
        body.push(0x0D);
        body.extend_from_slice(b"PNP0A03");
        body.push(0x00);
    }
    // Name(_UID, 0)
    body.push(0x08);
    body.extend_from_slice(b"_UID");
    push_aml_int(&mut body, 0);
    // Name(_CRS, Buffer)
    body.push(0x08);
    body.extend_from_slice(b"_CRS");
    body.extend_from_slice(&crs);
    if let Some(scheme) = pirq {
        // ICH9/PIIX PIRQ routing model: `_PRT` returns PRTP (link-device table) in PIC mode and
        // PRTA (static GSI 16+pirq table) in APIC mode; the link devices and IQST/IQCR live in
        // \_SB and the PIRQx_ROUT PCI_Config OperationRegion sits on the LPC/PIIX function here.
        body.extend_from_slice(&aml_pirq_pci0(scheme, pci_irqs));
    } else {
        // Static-GSI `_PRT` for machines without a PIRQ router (microvm/tests).
        // Name(_PRT, Package) - each entry is Package(4){ Address, Pin, Source(0), SourceIndex(GSI) }.
        body.push(0x08);
        body.extend_from_slice(b"_PRT");
        body.extend_from_slice(&aml_pci_prt(pci_irqs));
    }
    // LPC/ISA bridge at PCI 0x1F.0 with COM1 nested inside it (qemu q35 does the same). See
    // aml_lpc_with_serial: a bare \_SB.COM1 has no parent I/O window and FreeBSD rejects its _CRS.
    body.extend_from_slice(&aml_lpc_with_serial(smc));

    let name = b"PCI0";
    let content_len = name.len() + body.len();
    let mut dev = Vec::new();
    dev.push(0x5B);
    dev.push(0x82);
    dev.extend_from_slice(&aml_pkg_length(content_len));
    dev.extend_from_slice(name);
    dev.extend_from_slice(&body);
    dev
}

/// Build the `_PRT` Package: Package { Package{ dev/pin/src/srcidx } ... }.
/// Each inner Package is a 4-element Package (AML PackageOp 0x12, one BytePrefix element count).
pub(crate) fn aml_pci_prt(pci_irqs: &[(u8, u8, u32)]) -> Vec<u8> {
    // Build each entry Package{Address, Pin, Source(0), SourceIndex(GSI)}.
    let mut entries = Vec::new();
    for &(dev, pin, gsi) in pci_irqs {
        let mut e = Vec::new();
        let address: u32 = (dev as u32) << 16; // function 0
        push_aml_int(&mut e, address as u64);
        push_aml_int(&mut e, pin as u64);
        push_aml_int(&mut e, 0); // Source = 0: route to the GSI in SourceIndex
        push_aml_int(&mut e, gsi as u64);
        // Package(4): 0x12, PkgLength, NumElements=4, body
        let mut pkg = Vec::new();
        pkg.push(0x12);
        let mut pkg_len_content = 1 /*NumElements*/ + e.len();
        let pl = aml_pkg_length(pkg_len_content);
        pkg.extend_from_slice(&pl);
        // aml_pkg_length includes the length of its own bytes; recompute body: NumElements + e
        pkg.push(0x04); // 4 elements
        pkg.extend_from_slice(&e);
        let _ = &mut pkg_len_content;
        entries.extend_from_slice(&pkg);
    }
    // Outer Package: 0x12, PkgLength, NumElements, entries...
    let mut out = Vec::new();
    out.push(0x12);
    let n = pci_irqs.len();
    // PkgLength for outer: NumElements byte (1 if n<256) + entries
    let nelem_bytes = if n < 256 { 1 } else { 2 };
    let outer_content = nelem_bytes + entries.len();
    out.extend_from_slice(&aml_pkg_length(outer_content));
    if n < 256 {
        out.push(n as u8);
    } else {
        out.push(0xFF);
        out.push((n - 256) as u8);
    }
    out.extend_from_slice(&entries);
    out
}

// ---- ICH9 / PIIX PIRQ routing AML -------------------------------------------------------------

/// Encode an AML integer constant (same rules as `push_aml_int`, re-exported for local use).
fn aml_int(v: u64) -> Vec<u8> {
    let mut out = Vec::new();
    push_aml_int(&mut out, v);
    out
}

/// `Name(name, value)`.
fn aml_name(name: &[u8; 4], value: &[u8]) -> Vec<u8> {
    let mut out = vec![0x08];
    out.extend_from_slice(name);
    out.extend_from_slice(value);
    out
}

/// `Name(name, EisaId(...))` for a PNP id such as "PNP0C0F".
fn aml_name_eisa(name: &[u8; 4], eisa: &str) -> Vec<u8> {
    let b = eisa.as_bytes();
    assert_eq!(b.len(), 7);
    let v = ((u32::from(b[0] - 0x40) << 26)
        | (u32::from(b[1] - 0x40) << 21)
        | (u32::from(b[2] - 0x40) << 16)
        | (u32::from((b[3] as char).to_digit(16).unwrap()) << 12)
        | (u32::from((b[4] as char).to_digit(16).unwrap()) << 8)
        | (u32::from((b[5] as char).to_digit(16).unwrap()) << 4)
        | u32::from((b[6] as char).to_digit(16).unwrap()))
    .swap_bytes();
    let mut val = vec![0x0C];
    val.extend_from_slice(&v.to_le_bytes());
    aml_name(name, &val)
}

/// Extended Interrupt (0x89) descriptor for `irqs` (consumer, level, active-high, shared).
fn irq_desc(irqs: &[u32]) -> Vec<u8> {
    let len = 2 + irqs.len() * 4;
    let mut out = vec![0x89];
    out.extend_from_slice(&(len as u16).to_le_bytes());
    out.push(0x01 | (0x00 << 1) | (0x00 << 2) | (0x01 << 3)); // consumer, level, active-high, shared
    out.push(irqs.len() as u8);
    for irq in irqs {
        out.extend_from_slice(&irq.to_le_bytes());
    }
    out
}

/// ResourceTemplate buffer from raw resource bytes (adds EndTag + Buffer wrapper).
fn resource_template(res: &[u8]) -> Vec<u8> {
    let mut bytes = res.to_vec();
    bytes.push(0x79);
    bytes.push(0x00);
    let mut out = vec![0x11];
    out.extend_from_slice(&aml_pkg_length(2 + bytes.len()));
    out.push(0x0A);
    out.push(bytes.len() as u8);
    out.extend_from_slice(&bytes);
    out
}

/// `Method(name, args, serialized, body...)`.
fn aml_method_named(name: &[u8; 4], args: u8, serialized: bool, body: &[u8]) -> Vec<u8> {
    let mut content = Vec::with_capacity(5 + body.len());
    content.extend_from_slice(name);
    content.push((args & 7) | ((serialized as u8) << 3));
    content.extend_from_slice(body);
    let mut out = vec![0x14];
    out.extend_from_slice(&aml_pkg_length(content.len()));
    out.extend_from_slice(&content);
    out
}

/// `Package(n) { elements }` where elements are already-encoded AML terms.
fn aml_package(elements: &[Vec<u8>]) -> Vec<u8> {
    let body: Vec<u8> = elements.iter().flatten().copied().collect();
    let mut content = Vec::with_capacity(1 + body.len());
    content.push(elements.len() as u8);
    content.extend_from_slice(&body);
    let mut out = vec![0x12];
    out.extend_from_slice(&aml_pkg_length(content.len()));
    out.extend_from_slice(&content);
    out
}

/// `_HID = PNP0C0F` link-device boilerplate: `_HID`, `_UID`, `_PRS` with `irqs`.
fn aml_link_header(uid: u8, irqs: &[u32]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&aml_name_eisa(b"_HID", "PNP0C0F"));
    body.extend_from_slice(&aml_name(b"_UID", &aml_int(uid as u64)));
    body.extend_from_slice(&aml_name(b"_PRS", &resource_template(&irq_desc(irqs))));
    body
}

/// Wrap `body` in `Device(name)`.
fn aml_named_device(name: &[u8; 4], body: &[u8]) -> Vec<u8> {
    let mut content = Vec::with_capacity(4 + body.len());
    content.extend_from_slice(name);
    content.extend_from_slice(body);
    let mut out = vec![0x5B, 0x82];
    out.extend_from_slice(&aml_pkg_length(content.len()));
    out.extend_from_slice(&content);
    out
}

/// `IQST(Arg0)`: 0x09 when bit7 of the route byte is set (route disabled), else 0x0B.
fn aml_iqst() -> Vec<u8> {
    // If (And(0x80, Arg0, Zero)) { Return(0x09) } Return(0x0B)
    let mut body = Vec::new();
    let mut and_body = Vec::new();
    and_body.push(0x7B); // AndOp
    and_body.extend_from_slice(&aml_int(0x80));
    and_body.push(0x68); // Arg0
    and_body.push(0x00); // Zero target
    and_body.push(0xA4); // Return
    and_body.extend_from_slice(&aml_int(0x09));
    body.push(0xA0); // IfOp
    body.extend_from_slice(&aml_pkg_length(and_body.len()));
    body.extend_from_slice(&and_body);
    body.push(0xA4);
    body.extend_from_slice(&aml_int(0x0B));
    aml_method_named(b"IQST", 1, false, &body)
}

/// `IQCR(Arg0)`: returns a resource template with the current ISA IRQ for a link.
/// ICH9/q35 (qemu build_iqcr_method(false)): PRRI = Arg0 & 0x0F.
/// PIIX4/i440fx (qemu build_iqcr_method(true)): if Arg0 < 0x80 then PRRI = Arg0 (else 0).
fn aml_iqcr(scheme: crate::pirq::Scheme) -> Vec<u8> {
    let mut body = Vec::new();
    // Name(PRR0, ResourceTemplate(){ Interrupt(..., 0) })
    let mut prr0 = aml_name(b"PRR0", &resource_template(&irq_desc(&[0])));
    body.append(&mut prr0);
    // CreateDWordField(PRR0, 5, PRRI)
    body.push(0x8A);
    body.extend_from_slice(b"PRR0");
    body.extend_from_slice(&aml_int(5));
    body.extend_from_slice(b"PRRI");
    match scheme {
        crate::pirq::Scheme::Ich9 => {
            // PRRI = Arg0 & 0x0F  (AndOp a=Arg0 b=0x0F target=PRRI)
            body.push(0x7B);
            body.push(0x68);
            body.extend_from_slice(&aml_int(0x0F));
            body.extend_from_slice(b"PRRI");
        }
        crate::pirq::Scheme::Piix => {
            // If (LLess(Arg0, 0x80)) { PRRI = Arg0 }
            let mut if_body = Vec::new();
            if_body.push(0x95); // LLessOp
            if_body.push(0x68);
            if_body.extend_from_slice(&aml_int(0x80));
            if_body.push(0x70); // StoreOp: Store(Arg0, PRRI)
            if_body.push(0x68);
            if_body.extend_from_slice(b"PRRI");
            body.push(0xA0);
            body.extend_from_slice(&aml_pkg_length(if_body.len()));
            body.extend_from_slice(&if_body);
        }
    }
    // Return(PRR0)
    body.push(0xA4);
    body.extend_from_slice(b"PRR0");
    aml_method_named(b"IQCR", 1, true, &body)
}

/// Link device LNKA..H using PIRQ route field `prq` (PRQA..H on q35, PRQ0..3 on PIIX).
fn aml_pirq_link(uid: u8, prq: &[u8; 4]) -> Vec<u8> {
    let name = [
        b'L', b'N', b'K', b'A' + uid,
    ];
    // _PRS possible ISA IRQs, qemu uses {5,10,11}.
    let mut body = Vec::new();
    body.extend_from_slice(&aml_link_header(uid, &[5, 10, 11]));
    // _STA: Return(IQST(PRQx))
    let mut sta = vec![0xA4]; // ReturnOp
    sta.extend_from_slice(b"IQST");
    sta.extend_from_slice(prq);
    body.extend_from_slice(&aml_method_named(b"_STA", 0, false, &sta));
    // _DIS: PRQx |= 0x80  -> OrOp a=PRQx b=0x80 target=PRQx
    let mut dis = vec![0x7D];
    dis.extend_from_slice(prq);
    dis.extend_from_slice(&aml_int(0x80));
    dis.extend_from_slice(prq);
    body.extend_from_slice(&aml_method_named(b"_DIS", 0, false, &dis));
    // _CRS: Return(IQCR(PRQx))
    let mut crs = vec![0xA4];
    crs.extend_from_slice(b"IQCR");
    crs.extend_from_slice(prq);
    body.extend_from_slice(&aml_method_named(b"_CRS", 0, false, &crs));
    // _SRS: CreateDWordField(Arg0, 5, PRRI); PRQx = PRRI
    let mut srs = Vec::new();
    srs.push(0x8A); // CreateDWordFieldOp
    srs.push(0x68); // Arg0
    srs.extend_from_slice(&aml_int(5));
    srs.extend_from_slice(b"PRRI");
    srs.push(0x70); // StoreOp: Store(PRRI, PRQx)
    srs.extend_from_slice(b"PRRI");
    srs.extend_from_slice(prq);
    body.extend_from_slice(&aml_method_named(b"_SRS", 1, false, &srs));
    aml_named_device(&name, &body)
}

/// GSI link device GSIA..H (q35 APIC mode): _UID = GSI (0x10..0x17, qemu's build_gsi_link_dev)
/// and _CRS = _PRS = GSI.
fn aml_gsi_link(pri: u8, gsi: u32) -> Vec<u8> {
    let name = [b'G', b'S', b'I', b'A' + pri];
    let mut body = Vec::new();
    body.extend_from_slice(&aml_link_header(gsi as u8, &[gsi]));
    body.extend_from_slice(&aml_name(b"_CRS", &resource_template(&irq_desc(&[gsi]))));
    body.extend_from_slice(&aml_method_named(b"_DIS", 0, false, &[]));
    body.extend_from_slice(&aml_method_named(b"_SRS", 1, false, &[]));
    aml_named_device(&name, &body)
}

/// One `_PRT` entry: Package(4){ Address, Pin, Source, SourceIndex }.
/// `link`: Some(name seg) for PIC-mode link routing, None for static GSI SourceIndex.
fn aml_prt_entry_terms(dev: u8, pin: u8, link: Option<[u8; 4]>, gsi: u32) -> Vec<u8> {
    let mut e = Vec::new();
    push_aml_int(&mut e, ((dev as u64) << 16) | 0xFFFF);
    push_aml_int(&mut e, pin as u64);
    match link {
        Some(n) => {
            // Source is a NameString (the link device), SourceIndex is Zero.
            e.extend_from_slice(&n);
            push_aml_int(&mut e, 0);
        }
        None => {
            push_aml_int(&mut e, 0); // Source = 0: route to the GSI in SourceIndex
            push_aml_int(&mut e, gsi as u64);
        }
    }
    let mut content = vec![0x04];
    content.extend_from_slice(&e);
    let mut pkg = vec![0x12];
    pkg.extend_from_slice(&aml_pkg_length(content.len()));
    pkg.extend_from_slice(&content);
    pkg
}

/// The `\_SB`-scope half of the PIRQ model: IQST/IQCR helpers, the LNKA..H link devices (and for
/// ICH9 the GSIA..H APIC-mode links). Emitted as siblings of PCI0 inside `Scope(\_SB)`.
pub(crate) fn aml_pirq_sb_devices(scheme: crate::pirq::Scheme) -> Vec<u8> {
    use crate::pirq::{PirqRegs, MAX_PIRQS};
    let npirq = match scheme {
        crate::pirq::Scheme::Ich9 => MAX_PIRQS,
        crate::pirq::Scheme::Piix => 4,
    };
    let mut out = Vec::new();
    out.extend_from_slice(&aml_iqst());
    out.extend_from_slice(&aml_iqcr(scheme));
    for pri in 0..npirq as u8 {
        let prq: [u8; 4] = match scheme {
            crate::pirq::Scheme::Ich9 => [b'P', b'R', b'Q', b'A' + pri],
            crate::pirq::Scheme::Piix => [b'P', b'R', b'Q', b'0' + pri],
        };
        out.extend_from_slice(&aml_pirq_link(pri, &prq));
    }
    if scheme == crate::pirq::Scheme::Ich9 {
        for pri in 0..npirq as u8 {
            out.extend_from_slice(&aml_gsi_link(pri, PirqRegs::apic_gsi(pri as usize)));
        }
    }
    out
}

/// The `PCI0`-scope half of the PIRQ model: `_PRT` (PRTP link table in PIC mode / PRTA static GSI
/// table in APIC mode for ICH9; link table always for PIIX), plus the south-bridge function that
/// owns the PIRQx_ROUT PCI_Config OperationRegion (ICH9 `SF8` at 1f.0, PIIX `S08` at 1.0) and the
/// `Scope(\_SB){Field(...)}` that declares PRQA..H / PRQ0..3.
pub(crate) fn aml_pirq_pci0(scheme: crate::pirq::Scheme, pci_irqs: &[(u8, u8, u32)]) -> Vec<u8> {
    use crate::pirq::{pirq_for, PirqRegs, MAX_PIRQS};
    let npirq = match scheme {
        crate::pirq::Scheme::Ich9 => MAX_PIRQS,
        crate::pirq::Scheme::Piix => 4,
    };
    let link_name = |pirq: u8| -> [u8; 4] { [b'L', b'N', b'K', b'A' + pirq] };
    let mut prtp_entries = Vec::new();
    for &(dev, pin, _gsi) in pci_irqs {
        let pri = pirq_for(scheme, dev, pin);
        if pri as usize >= npirq {
            continue;
        }
        prtp_entries.push(aml_prt_entry_terms(dev, pin, Some(link_name(pri)), 0));
    }
    let mut out = Vec::new();
    out.extend_from_slice(&aml_name(b"PRTP", &aml_package(&prtp_entries)));
    if scheme == crate::pirq::Scheme::Ich9 {
        let mut prta_entries = Vec::new();
        for &(dev, pin, _gsi) in pci_irqs {
            let pri = pirq_for(scheme, dev, pin);
            if pri as usize >= npirq {
                continue;
            }
            // qemu's PRTA references the GSIA..H link devices (Source = name, SourceIndex = 0).
            let gsi_name = [b'G', b'S', b'I', b'A' + pri];
            prta_entries.push(aml_prt_entry_terms(dev, pin, Some(gsi_name), 0));
        }
        out.extend_from_slice(&aml_name(b"PRTA", &aml_package(&prta_entries)));
        // Method(_PRT) { If (LEqual(PICF, Zero)) { Return(PRTP) } Return(PRTA) }
        let mut body = Vec::new();
        let mut if_body = Vec::new();
        if_body.push(0x93); // LEqualOp
        if_body.extend_from_slice(b"PICF");
        if_body.push(0x00); // Zero
        if_body.push(0xA4); // Return
        if_body.extend_from_slice(b"PRTP");
        body.push(0xA0); // IfOp
        body.extend_from_slice(&aml_pkg_length(if_body.len()));
        body.extend_from_slice(&if_body);
        body.push(0xA4); // Return(PRTA)
        body.extend_from_slice(b"PRTA");
        out.extend_from_slice(&aml_method_named(b"_PRT", 0, false, &body));
    } else {
        let mut body = vec![0xA4];
        body.extend_from_slice(b"PRTP");
        out.extend_from_slice(&aml_method_named(b"_PRT", 0, false, &body));
    }

    // South-bridge PIRQx_ROUT OperationRegion + PRQ field names in \_SB.
    let (dev_name, dev_adr, reg_name, letters): ([u8; 4], u64, [u8; 4], &[u8]) = match scheme {
        crate::pirq::Scheme::Ich9 => (*b"SF8_", 0x001F_0000, *b"PIRQ", b"ABCDEFGH"),
        crate::pirq::Scheme::Piix => (*b"S08_", 0x0001_0000, *b"P40C", b"0123"),
    };
    let reg_len: u64 = match scheme {
        crate::pirq::Scheme::Ich9 => 0x0C,
        crate::pirq::Scheme::Piix => 0x04,
    };
    let mut fld = Vec::new();
    fld.push(0x2F);
    fld.push(0x03);
    fld.extend_from_slice(b"PCI0");
    fld.extend_from_slice(&dev_name);
    fld.extend_from_slice(&reg_name);
    fld.push(0x01); // ByteAcc | NoLock | Preserve
    for (i, c) in letters.iter().enumerate() {
        if i == 4 {
            // Offset(0x08): skip bytes 4..8 (32 bits).
            fld.push(0x00);
            fld.extend_from_slice(&aml_field_len(32));
        }
        fld.extend_from_slice(&[b'P', b'R', b'Q', *c]);
        fld.extend_from_slice(&aml_field_len(8));
    }
    let mut field_op = vec![0x5B, 0x81];
    field_op.extend_from_slice(&aml_pkg_length(fld.len()));
    field_op.extend_from_slice(&fld);
    let mut scope_sb = vec![0x10];
    scope_sb.extend_from_slice(&aml_pkg_length(5 + field_op.len()));
    scope_sb.push(0x5C);
    scope_sb.extend_from_slice(b"_SB_");
    scope_sb.extend_from_slice(&field_op);

    let mut sb_body = Vec::new();
    sb_body.extend_from_slice(&aml_name(b"_ADR", &aml_int(dev_adr)));
    sb_body.extend_from_slice(&[0x5B, 0x80]); // OperationRegion
    sb_body.extend_from_slice(&reg_name);
    sb_body.push(0x02); // PCI_Config
    sb_body.extend_from_slice(&aml_int(0x60));
    sb_body.extend_from_slice(&aml_int(reg_len));
    sb_body.extend_from_slice(&scope_sb);
    out.extend_from_slice(&aml_named_device(&dev_name, &sb_body));
    out
}

/// Root-scope `PICF` + `_PIC` method (qemu: `Name(PICF, Zero); Method(_PIC,1){PICF=Arg0}`).
pub(crate) fn aml_pic_model() -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&aml_name(b"PICF", &aml_int(0)));
    // Store(Arg0, PICF)
    let mut body = vec![0x70, 0x68];
    body.extend_from_slice(b"PICF");
    out.extend_from_slice(&aml_method_named(b"_PIC", 1, false, &body));
    out
}

/// AML for the TPM 2.0 TIS device: `Device(TPM){ Name(_HID,"MSFT0101"); Name(_UID,0); _CRS{...} }`.
/// HID `MSFT0101` is what Linux's `tpm_tis`/`tpm_crb` match (qemu's tpm-tis uses it too), so the
/// guest binds the TIS driver and probes the FIFO at `base`. The _CRS is a Memory32Fixed window plus
/// the interrupt line, the same shape as the virtio-mmio devices.
pub(crate) fn aml_tpm(base: u32, len: u32, gsi: u32) -> Vec<u8> {
    let mut res = Vec::new();
    // Memory32Fixed (0x86) over the TIS register window.
    res.push(0x86);
    res.extend_from_slice(&9u16.to_le_bytes());
    res.push(0x01); // read/write
    res.extend_from_slice(&base.to_le_bytes());
    res.extend_from_slice(&len.to_le_bytes());
    // Extended Interrupt (0x89): level, active-high, exclusive, one IRQ.
    res.push(0x89);
    res.extend_from_slice(&6u16.to_le_bytes());
    res.push(0x01);
    res.push(0x01);
    res.extend_from_slice(&gsi.to_le_bytes());
    res.push(0x79);
    res.push(0x00);

    let mut crs = Vec::new();
    crs.push(0x11); // BufferOp
    let total = 2 + res.len();
    assert!(total + 1 < 0x40, "tpm _CRS too big for 1-byte pkglen");
    crs.push((total + 1) as u8);
    crs.push(0x0A);
    crs.push(res.len() as u8);
    crs.extend_from_slice(&res);

    let mut body = Vec::new();
    // Name(_HID, "MSFT0101")
    body.push(0x08);
    body.extend_from_slice(b"_HID");
    body.push(0x0D);
    body.extend_from_slice(b"MSFT0101");
    body.push(0x00);
    // Name(_UID, 0)
    body.push(0x08);
    body.extend_from_slice(b"_UID");
    push_aml_int(&mut body, 0);
    // Name(_STA, 0x0F): present + enabled + shown + functioning.
    body.push(0x08);
    body.extend_from_slice(b"_STA");
    body.push(0x0A);
    body.push(0x0F);
    // Name(_CRS, Buffer{...})
    body.push(0x08);
    body.extend_from_slice(b"_CRS");
    body.extend_from_slice(&crs);

    let name = b"TPM_";
    let content_len = name.len() + body.len();
    let mut dev = Vec::new();
    dev.push(0x5B);
    dev.push(0x82);
    dev.extend_from_slice(&aml_pkg_length(content_len));
    dev.extend_from_slice(name);
    dev.extend_from_slice(&body);
    dev
}

pub(crate) fn aml_virtio_dev(d: &MmioDev) -> Vec<u8> {
    // ---- _CRS resource template body ----
    let mut res = Vec::new();
    // Memory32Fixed (LARGE resource item, tag 0x86): tag, LENGTH u16 LE (=9), info u8, base u32, len u32
    res.push(0x86);
    res.extend_from_slice(&9u16.to_le_bytes()); // payload length
    res.push(0x01); // info: bit0 = read/write
    res.extend_from_slice(&(d.addr as u32).to_le_bytes());
    res.extend_from_slice(&(d.len as u32).to_le_bytes());
    // Extended Interrupt (LARGE item, tag 0x89): tag, LENGTH u16 LE (=6), flags u8, count u8, irq u32...
    res.push(0x89);
    res.extend_from_slice(&6u16.to_le_bytes()); // payload length (flags+count+one u32 = 6)
                                                // flags: bit0 consumer=1, bit1 edge=0 (level), bit2 active-low=0 (active-high), bit3 shared=0
    res.push(0x01);
    res.push(0x01); // count = 1
    res.extend_from_slice(&d.gsi.to_le_bytes());
    // EndTag (small item 0x79, 0x00)
    res.push(0x79);
    res.push(0x00);

    // ResourceTemplate is a Buffer(0x11): BufferOp, PkgLength, <integer BufferSize>, bytes.
    // THE BUFFER SIZE IS AN AML INTEGER OBJECT, NOT A RAW BYTE: it carries the 0x0A BytePrefix.
    // MEASURED: writing it as a bare byte made both iasl and the kernel read the buffer contents as
    // AML opcodes ("Notify (Zero, One)"), so `_CRS` failed AE_TYPE and the device never appeared.
    let mut crs = Vec::new();
    crs.push(0x11); // BufferOp
    let size_obj_len = 2; // 0x0A + byte
    let total = size_obj_len + res.len(); // content after the PkgLength bytes
                                          // 1-byte PkgLength holds values < 0x40 and includes itself: value = total + 1.
    assert!(total + 1 < 0x40, "buffer too big for 1-byte pkglen");
    crs.push((total + 1) as u8); // PkgLength
    crs.push(0x0A); // BytePrefix for the BufferSize integer
    crs.push(res.len() as u8);
    crs.extend_from_slice(&res);

    // ---- the Device body: four Name(...) objects ----
    let mut body = Vec::new();
    // Name(_HID, "LNRO0005")
    body.push(0x08); // NameOp
    body.extend_from_slice(b"_HID");
    body.push(0x0D); // StringPrefix
    body.extend_from_slice(b"LNRO0005");
    body.push(0x00);
    // Name(_UID, n)
    body.push(0x08);
    body.extend_from_slice(b"_UID");
    push_aml_int(&mut body, d.uid as u64);
    // Name(_CCA, 1)
    body.push(0x08);
    body.extend_from_slice(b"_CCA");
    push_aml_int(&mut body, 1);
    // Name(_STA, 0x0F): present + enabled + shown + functioning. Without a _STA an ACPI device is
    // treated as absent, and the kernel never creates its platform device.
    body.push(0x08);
    body.extend_from_slice(b"_STA");
    body.push(0x0A); // BytePrefix
    body.push(0x0F);
    // Name(_CRS, Buffer{...})
    body.push(0x08);
    body.extend_from_slice(b"_CRS");
    body.extend_from_slice(&crs);

    // ---- DeviceOp (0x5B 0x82) + PkgLength + NameString + body ----
    let name = format!("V{:03}", d.uid);
    let content_len = name.len() + body.len();
    let mut dev = Vec::new();
    dev.push(0x5B);
    dev.push(0x82);
    dev.extend_from_slice(&aml_pkg_length(content_len));
    dev.extend_from_slice(name.as_bytes());
    dev.extend_from_slice(&body);
    dev
}

/// Build the ACPI Generic Event Device `\_SB.GED` (ACPI0013), mirroring qemu microvm's
/// `build_ged_aml`. Hardware-reduced microvm has no PM1 control block; poweroff/reset go through the
/// GED. The guest's `acpi_ged` driver binds ACPI0013, walks `_CRS` for its IRQ, and calls `_EVT(sel)`
/// on an interrupt. Our `_EVT` notifies the power button (PWRB) so a GED power-down event triggers the
/// normal button path. IRQ line = GED_GSI (9), matching qemu microvm's GED_MMIO_IRQ.
pub(crate) fn aml_ged(ged_gsi: u32) -> Vec<u8> {
    let mut body = Vec::new();
    // Name(_HID, "ACPI0013")
    body.push(0x08);
    body.extend_from_slice(b"_HID");
    body.push(0x0D);
    body.extend_from_slice(b"ACPI0013");
    body.push(0x00);
    // Name(_UID, "GED")
    body.push(0x08);
    body.extend_from_slice(b"_UID");
    body.push(0x0D);
    body.extend_from_slice(b"GED");
    body.push(0x00);
    // Name(_CRS, Buffer{ Interrupt(IRQ ged_gsi) })  — same shape as qemu (interrupt only).
    let mut res = Vec::new();
    // Extended Interrupt (0x89): len 6, flags consumer+level+active-high+exclusive, count 1, irq u32.
    res.push(0x89);
    res.extend_from_slice(&6u16.to_le_bytes());
    res.push(0x01); // flags: consumer, level, active-high, exclusive
    res.push(0x01); // count = 1
    res.extend_from_slice(&ged_gsi.to_le_bytes());
    res.push(0x79);
    res.push(0x00); // EndTag
    let mut crs = Vec::new();
    crs.push(0x11); // BufferOp
    crs.extend_from_slice(&aml_pkg_length(2 + res.len())); // BytePrefix+size + data
    crs.push(0x0A);
    crs.push(res.len() as u8);
    crs.extend_from_slice(&res);
    body.push(0x08);
    body.extend_from_slice(b"_CRS");
    body.extend_from_slice(&crs);
    // Method(_EVT, 1) { }  — the guest's acpi_ged driver requires an _EVT method to exist (it looks
    // it up and errors otherwise). We don't generate dynamic GED events (hotplug/power-button IRQs) in
    // this model; poweroff/reset are guest-initiated writes to SLEEP_CTL/RESET, handled by the GED MMIO
    // device directly, so an empty _EVT is correct and sufficient.
    {
        let mut meth = Vec::new();
        meth.push(0x14); // MethodOp
        let name = b"_EVT";
        let flags = 0x08u8 | 0x01; // Serialized, 1 argument
        let content = name.len() + 1 /*flags*/ + 0 /*body*/;
        meth.extend_from_slice(&aml_pkg_length(content));
        meth.extend_from_slice(name);
        meth.push(flags);
        body.extend_from_slice(&meth);
    }
    let name = b"GED_"; // AML NameSeg is exactly 4 bytes; qemu's GED_DEVICE is "GED", padded to "GED_".
    let content_len = name.len() + body.len();
    let mut dev = Vec::new();
    dev.push(0x5B);
    dev.push(0x82);
    dev.extend_from_slice(&aml_pkg_length(content_len));
    dev.extend_from_slice(name);
    dev.extend_from_slice(&body);
    dev
}

/// Build the COM1 serial device `\_SB.COM1` (PNP0501) at I/O 0x3F8-0x3FF, IRQ4, mirroring qemu
/// microvm's serial ACPI description. The kernel's serial8250 driver binds it and creates /dev/ttyS0,
/// which systemd's serial-getty@ttyS0 needs.
pub(crate) fn aml_serial() -> Vec<u8> {
    let mut body = Vec::new();
    // Name(_HID, "PNP0501") as a STRING (StringPrefix 0x0D). Our power button with a string _HID
    // attaches fine; the integer EISAID form did not match FreeBSD's uart HID table, so uart0 never
    // bound. Use the string form (ACPICA accepts either; FreeBSD's acpi_match_hid matches both, but
    // the string path is the one proven to attach on this guest).
    body.push(0x08);
    body.extend_from_slice(b"_HID");
    body.push(0x0D);
    body.extend_from_slice(b"PNP0501");
    body.push(0x00);
    // Name(_STA, 0x0F): device present, enabled, shown in UI, functioning. Without an explicit _STA,
    // some ACPI drivers treat a device with only _HID/_CRS as not-present and skip binding uart.
    body.push(0x08);
    body.extend_from_slice(b"_STA");
    body.push(0x0A);
    body.push(0x0F);
    // Name(_UID, 1)
    body.push(0x08);
    body.extend_from_slice(b"_UID");
    body.push(0x0A);
    body.push(0x01);
    // _CRS: IO(0x3F8-0x3FF) + IRQ(4)
    let mut res = Vec::new();
    // IO Port Descriptor is a SMALL resource item: tag 0x47 = 0b0100_0111 (bit7=0 small; bits6:3=1000
    // = IO Port type; bits2:0=7 = 7 data bytes). Payload: decode(1) min(2) max(2) align(1) len(1).
    // Generic I/O Port Descriptor (small item tag 0x47, 7 data bytes): decode(1) min(2) max(2)
    // align(1) len(1). decode=0 (16-bit), align=1, len=8 => the standard fixed 8-byte COM1 range that
    // FreeBSD's acpi_io_range()/qemu both use. (10-bit decode, or align/len=0, are rejected.)
    // EXACT qemu/ACPICA form for COM1: IO(Decode16, min=0x3F8, max=0x3F8, align=1, len=8). Note min
    // == max == base (the range length is the separate Len field), NOT min=0x3F8/max=0x3FF. ACPI's
    // resource validator requires Min==Max for a fixed base; min<max made FreeBSD reject the device
    // ("unknown: I/O range not supported") and never attach uart0.
    res.push(0x47);
    res.push(0x01); // Information: bit0=1 => 16-bit I/O decode
    res.extend_from_slice(&0x3F8u16.to_le_bytes()); // min (MinBase)
    res.extend_from_slice(&0x3F8u16.to_le_bytes()); // max (MaxBase) == min
    res.push(0x01); // alignment
    res.push(0x08); // length = 8
                    // IRQ descriptor (0x22 = IRQNoFlags small resource): a 2-byte IRQ MASK, not an IRQ number.
                    // IRQ4 => mask (1 << 4) = 0x0010. (Writing 4 here sets bit 2 = IRQ2, the PIC cascade — which is
                    // exactly the bogus "irq = 2" the kernel logged for ttyS0.)
    res.push(0x22);
    res.extend_from_slice(&(1u16 << 4).to_le_bytes());
    res.push(0x79);
    res.push(0x00); // EndTag
    // _CRS = Buffer { resource-template }. AML BufferOp grammar is:
    //   0x11 PkgLength BufferSize ByteList
    // so we MUST include the BufferSize term (0x0A <len> = one-byte integer constant) before the raw
    // resource bytes; PkgLength covers BufferSize + ByteList. Two earlier bugs broke COM1: the IO
    // descriptor used the wrong tag (0x47, a small-resource header) instead of the Large IO Port tag
    // (0x87, len 7), and PkgLength omitted the BufferSize term. FreeBSD's strict ACPI parser then
    // logged "unknown: I/O range not supported" + "AE_AML_..." and never attached uart0.
    //   0x87 0x07 0x01 <min u16> <max u16> <align> <len>   (IO Port Descriptor, 16-bit decode)
    //   0x22 0x10 0x00                                     (IRQNoFlags{4}, 2-byte IRQ mask)
    //   0x79 0x00                                          (EndTag)
    let mut crs = Vec::new();
    crs.push(0x11); // BufferOp
    crs.extend_from_slice(&aml_pkg_length(2 + res.len())); // BufferSize (0x0A+byte) + ByteList
    crs.push(0x0A); // BytePrefix for the BufferSize integer constant
    crs.push(res.len() as u8); // BufferSize = number of resource bytes
    crs.extend_from_slice(&res);
    body.push(0x08);
    body.extend_from_slice(b"_CRS");
    body.extend_from_slice(&crs);
    let name = b"COM1";
    let content_len = name.len() + body.len();
    let mut dev = Vec::new();
    dev.push(0x5B);
    dev.push(0x82);
    dev.extend_from_slice(&aml_pkg_length(content_len));
    dev.extend_from_slice(name);
    dev.extend_from_slice(&body);
    dev
}

/// Wrap a set of already-encoded child Device nodes in a parent Device node `name` with extra `body`
/// items (e.g. `_ADR`, `_HID`). Mirrors the AML `Device(name) { body children }` shape.
pub(crate) fn aml_device(name: &[u8], body: &[u8], children: &[u8]) -> Vec<u8> {
    let mut content = Vec::new();
    content.extend_from_slice(body);
    content.extend_from_slice(children);
    let mut dev = Vec::new();
    dev.push(0x5B);
    dev.push(0x82); // ExtOp Device
    dev.extend_from_slice(&aml_pkg_length(name.len() + content.len()));
    dev.extend_from_slice(name);
    dev.extend_from_slice(&content);
    dev
}

/// Build the LPC/ISA bridge device `\_SB.PCI0.LPCB` (PCI device 0x1F.0, `_ADR 0x001F0000`) and nest
/// COM1 under it, exactly as qemu's q35 DSDT does. WHY NEST: a serial device declared directly under
/// \_SB has no parent I/O-space window, so FreeBSD's acpi_io_range() rejects its _CRS with "unknown:
/// I/O range not supported" and never attaches uart0 (-> /dev/ttyu0 missing -> getty/rc stalls). Under
/// the LPC bridge (which owns the legacy I/O window) the range is valid and uart0 attaches.
pub(crate) fn aml_lpc_with_serial(smc: bool) -> Vec<u8> {
    let mut body = Vec::new();
    // NOTE: deliberately NO `_ADR` here. A node with both `_ADR` (a PCI child) and a container
    // `_HID` (PNP0A06) is claimed by two illumos acpidev class drivers (PCI and container); both call
    // acpica_tag_devinfo -> AcpiAttachData on the same handle, the second returns AE_ALREADY_EXISTS,
    // and illumos' `ASSERT(ACPI_SUCCESS(status))` in osl.c acpica_tag_devinfo() panics at
    // acpidev_boot_probe (measured: `panic: assertion failed: ACPI_SUCCESS(status), osl.c line 1600`).
    // qemu's q35 DSDT does not declare this PCI LPC node as a container either. Keeping only the
    // container HID + _CRS preserves the ISA parent I/O window FreeBSD's acpi_io_range() needs.
    // Name(_HID, "PNP0A06") -- generic ISA bridge so FreeBSD creates an ISA bus under it.
    body.push(0x08);
    body.extend_from_slice(b"_HID");
    body.push(0x0D);
    body.extend_from_slice(b"PNP0A06");
    body.push(0x00);
    // Name(_CRS): the legacy I/O window this bridge owns (0x0000..0xFFFF). A child device (COM1) may
    // only claim an I/O range that lies inside a parent bridge's window; this is what makes FreeBSD's
    // acpi_io_range() accept COM1's _CRS. Small IO descriptor 0x47: decode, min, max, align, len.
    // WordIO 0x0000..0x03FF with explicit 16-bit length 0x0400 (covers COM1 0x3F8..0x3FF). The
    // 0x47 small descriptor's Length=0 means the whole 0..0xFFFF space and collided with PCI0 and
    // the virtio-net BAR (CM_PROB_NORMAL_CONFLICT 12 on Server 2025).
    let mut res = Vec::new();
    res.push(0x88);
    res.extend_from_slice(&0x0Du16.to_le_bytes());
    res.push(0x01); // resource type = 1 (IO range)
    res.push(0x0C); // min_fixed | max_fixed | pos_decode
    res.push(0x03); // type flags: entire range (qemu AML_ENTIRE_RANGE)
    res.extend_from_slice(&0u16.to_le_bytes()); // granularity
    res.extend_from_slice(&0x0000u16.to_le_bytes());
    res.extend_from_slice(&0x03FFu16.to_le_bytes());
    res.extend_from_slice(&0u16.to_le_bytes()); // translation
    res.extend_from_slice(&0x0400u16.to_le_bytes());
    res.push(0x79);
    res.push(0x00); // EndTag
    let mut crs = Vec::new();
    crs.push(0x11); // BufferOp
    crs.extend_from_slice(&aml_pkg_length(2 + res.len()));
    crs.push(0x0A);
    crs.push(res.len() as u8);
    crs.extend_from_slice(&res);
    body.push(0x08);
    body.extend_from_slice(b"_CRS");
    body.extend_from_slice(&crs);
    let mut children = aml_serial();
    children.extend_from_slice(&aml_rtc());
    if smc {
        children.extend_from_slice(&aml_smc());
    }
    aml_device(b"LPCB", &body, &children)
}

/// Apple SMC (`APP0001`) ACPI node, matching a real Intel Mac / qemu's `build_applesmc_aml`:
///   Device (SMC) {
///     Name (_HID, EisaId ("APP0001"))
///     Name (_CID, "smc-huronriver")
///     Name (_STA, 0x0B)
///     Name (_CRS, ResourceTemplate () {
///       IO (Decode16, 0x0300, 0x0300, 0x01, 0x20)
///       Memory32Fixed (ReadWrite, 0xFEF00000, 0x00010000)
///       IRQNoFlags () {6}
///     })
///   }
/// AppleSMC.kext's `smcInitKeyInterface` (recovered from macOS 14) first maps the IO window for
/// the 1st-gen PMIO interface, then looks up the `Memory32Fixed` resource as index 1 and maps it
/// as `fSMC12NKIAddr`; it probes byte 0x4005 (KEY_STATUS, must not be 0xFF), reads `LDKN`
/// (must be >= 2) and if that succeeds switches to the 2nd-gen MMIO interface (`IOMode=MMIO`).
/// The IO + Memory32Fixed layout is the real iMac14,2/iMac17,1 DSDT shape; IRQ6 is declared for
/// parity (the emulation does not raise it; the guest polls KEY_STATUS bit 5).
pub(crate) fn aml_smc() -> Vec<u8> {
    let mut res = Vec::new();
    // IO (Decode16, 0x0300, 0x0300, align 1, len 0x20): small descriptor 0x47.
    res.push(0x47);
    res.push(0x01); // 16-bit decode
    res.extend_from_slice(&0x0300u16.to_le_bytes());
    res.extend_from_slice(&0x0300u16.to_le_bytes());
    res.push(0x01);
    res.push(0x20);
    // Memory32Fixed (ReadWrite, 0xFEF00000, 0x00010000): large descriptor 0x86, len 9.
    res.push(0x86);
    res.extend_from_slice(&9u16.to_le_bytes());
    res.push(0x01);
    res.extend_from_slice(&0xFEF0_0000u32.to_le_bytes());
    res.extend_from_slice(&0x0001_0000u32.to_le_bytes());
    // IRQNoFlags {6}: 0x22 + 2-byte mask (1 << 6).
    res.push(0x22);
    res.extend_from_slice(&(1u16 << 6).to_le_bytes());
    res.push(0x79);
    res.push(0x00);

    let mut crs = Vec::new();
    crs.push(0x11);
    crs.extend_from_slice(&aml_pkg_length(2 + res.len()));
    crs.push(0x0A);
    crs.push(res.len() as u8);
    crs.extend_from_slice(&res);

    let mut body = Vec::new();
    body.extend_from_slice(&aml_name_eisa(b"_HID", "APP0001"));
    // Name(_CID, "smc-huronriver") -- the real 2nd-gen SMC compatible id; AppleSMC does not
    // require it but it selects the modern SMC personality on models that check it.
    body.push(0x08);
    body.extend_from_slice(b"_CID");
    body.push(0x0D);
    body.extend_from_slice(b"smc-huronriver");
    body.push(0x00);
    // Name(_STA, 0x0B): present, enabled, not shown in UI, functioning.
    body.push(0x08);
    body.extend_from_slice(b"_STA");
    body.push(0x0A);
    body.push(0x0B);
    body.push(0x08);
    body.extend_from_slice(b"_CRS");
    body.extend_from_slice(&crs);
    aml_device(b"SMC_", &body, &[])
}

/// MC146818 RTC (PNP0B00) under LPCB, matching qemu q35's DSDT RTC node. MEASURED (both BlissOS
/// and the Android-x86 kernel): without an ACPI RTC device, Linux's `rtc_cmos` platform driver fails
/// to probe ("rtc_cmos 00:04: probe of rtc_cmos failed with error -22") and never sets the system
/// clock, which stalls Android userspace init. qemu declares this node with _CRS = IO(0x70..0x71) +
/// IRQ(8); the driver then registers rtc0 and sets the system clock. This is the one ACPI device the
/// easy-hypervisor DSDT was missing relative to qemu q35.
pub(crate) fn aml_rtc() -> Vec<u8> {
    let mut body = Vec::new();
    // Name(_HID, EISAID("PNP0B00")) as an EISAID DWORD (bytes 0c 41 d0 0b 00 = DWordPrefix +
    // 0x41d00b00 LE), qemu's mc146818rtc rtc_build_aml form. AppleRTC matches the EISAID DWORD
    // device id, NOT the string "PNP0B00"; the string form made macOS never print "found RTC
    // service" and stall before rooting.
    body.push(0x08);
    body.extend_from_slice(b"_HID");
    body.push(0x0c); // DWordPrefix
    body.extend_from_slice(&[0x41, 0xd0, 0x0b, 0x00]); // EISAID 0x41d00b00 stored little-endian
    // Name(_STA, 0x0F): present, enabled, functioning.
    body.push(0x08);
    body.extend_from_slice(b"_STA");
    body.push(0x0A);
    body.push(0x0F);
    // _CRS: IO(0x70..0x77, len 0x08, DECODE16) + IRQ(8), byte-identical to qemu rtc_build_aml's
    // aml_io(AML_DECODE16, 0x70, 0x70, 0x01, 0x08) + aml_irq_no_flags(8): small 0x47 descriptor.
    let mut res = Vec::new();
    res.push(0x47); // small IO descriptor, DECODE16
    res.push(0x01); // decode: 16-bit I/O
    res.extend_from_slice(&0x0070u16.to_le_bytes()); // min
    res.extend_from_slice(&0x0070u16.to_le_bytes()); // max == min
    res.push(0x01); // align
    res.push(0x08); // len = 8 (0x70..0x77, qemu parity)
    res.push(0x22); // IRQNoFlags small resource
    res.extend_from_slice(&(1u16 << 8).to_le_bytes()); // IRQ8 => mask bit8
    res.push(0x79); // EndTag
    res.push(0x00);
    let mut crs = Vec::new();
    crs.push(0x11); // BufferOp
    crs.extend_from_slice(&aml_pkg_length(2 + res.len()));
    crs.push(0x0A);
    crs.push(res.len() as u8);
    crs.extend_from_slice(&res);
    body.push(0x08);
    body.extend_from_slice(b"_CRS");
    body.extend_from_slice(&crs);
    // ACPI NameSeg is exactly 4 bytes; pad "RTC" to "RTC_" (a 3-byte NameSeg desynchronises the
    // AML parser so XNU's ACPI walk fails).
    let name = b"RTC_";
    let content_len = name.len() + body.len();
    let mut dev = Vec::new();
    dev.push(0x5B);
    dev.push(0x82);
    dev.extend_from_slice(&aml_pkg_length(content_len));
    dev.extend_from_slice(name);
    dev.extend_from_slice(&body);
    dev
}
/// microvm's `acpi_dsdt_add_power_button`. The kernel's acpi button driver binds it and routes the
/// PM1 power-button event (handled by `acpi_pm`) to systemd-logind for a clean poweroff.
pub(crate) fn aml_power_button() -> Vec<u8> {
    let mut body = Vec::new();
    // Name(_HID, "PNP0C0C")
    body.push(0x08);
    body.extend_from_slice(b"_HID");
    body.push(0x0D);
    body.extend_from_slice(b"PNP0C0C");
    body.push(0x00);
    // Name(_UID, 0)
    body.push(0x08);
    body.extend_from_slice(b"_UID");
    push_aml_int(&mut body, 0);
    // Name(_STA, 0x0F): present+enabled+shown+functioning so the ACPI button driver binds it.
    body.push(0x08);
    body.extend_from_slice(b"_STA");
    body.push(0x0A);
    body.push(0x0F);
    let name = b"PWRB";
    let content_len = name.len() + body.len();
    let mut dev = Vec::new();
    dev.push(0x5B);
    dev.push(0x82);
    dev.extend_from_slice(&aml_pkg_length(content_len));
    dev.extend_from_slice(name);
    dev.extend_from_slice(&body);
    dev
}

/// Build the root `\_S5` System State package (ACPI 5.0 Table 7-209): Package{ SLP_TYP_S5=0, 0, 0, 0 }.
/// qemu microvm wraps this in `Scope(\) { Name(_S5, ...) }`; a bare top-level Name is not valid AML.
pub(crate) fn aml_s5() -> Vec<u8> {
    // Name(_S5, Package(4){0,0,0,0})
    let mut name = Vec::new();
    name.push(0x08); // NameOp
    name.extend_from_slice(b"_S5_");
    name.push(0x12); // PackageOp
    name.extend_from_slice(&aml_pkg_length(1 + 4)); // NumElements + 4 Zero bytes
    name.push(0x04);
    name.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
    // Scope(\) { Name(...) } : ScopeOp, PkgLength, RootChar(0x5C) + NullName(0x00)
    let mut scope = Vec::new();
    scope.push(0x10); // ScopeOp
    let name_str_len = 2; // '\' + NullName
    scope.extend_from_slice(&aml_pkg_length(name_str_len + name.len()));
    scope.push(0x5C); // RootChar '\'
    scope.push(0x00); // NullName terminates the scope NameString
    scope.extend_from_slice(&name);
    scope
}

/// Encode an AML PkgLength for a package whose CONTENTS after the PkgLength are `content_len` bytes.
/// The encoded value includes its own length.
pub(crate) fn aml_pkg_length(content_len: usize) -> Vec<u8> {
    let mut nbytes = 1;
    loop {
        let total = content_len + nbytes;
        let need = if total < 0x40 {
            1
        } else if total < 0x1000 {
            2
        } else if total < 0x10_0000 {
            3
        } else {
            4
        };
        if need <= nbytes {
            let total = content_len + nbytes;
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

/// PkgLength encoding WITHOUT the self-inclusive adjustment: AML FieldList bit lengths and
/// `Offset(n)` use the PkgLength byte format but carry a plain value (acpi_tables' Field does the
/// same with `create_pkg_length(n, false)`). Using `aml_pkg_length(n)` here would encode n+1 bits.
fn aml_field_len(n: usize) -> Vec<u8> {
    if n < 0x40 {
        vec![n as u8]
    } else if n < 0x1000 {
        vec![(1 << 6) | (n & 0x0f) as u8, (n >> 4) as u8]
    } else if n < 0x10_0000 {
        vec![(2 << 6) | (n & 0x0f) as u8, (n >> 4) as u8, (n >> 12) as u8]
    } else {
        vec![(3 << 6) | (n & 0x0f) as u8, (n >> 4) as u8, (n >> 12) as u8, (n >> 20) as u8]
    }
}

/// AML integer encoding: Zero/One opcodes for 0/1, else Byte/Word/DWord prefix.
pub(crate) fn push_aml_int(out: &mut Vec<u8>, v: u64) {
    match v {
        0 => out.push(0x00),
        1 => out.push(0x01),
        _ if v < 0x100 => {
            out.push(0x0A);
            out.push(v as u8);
        }
        _ if v < 0x10000 => {
            out.push(0x0B);
            out.extend_from_slice(&(v as u16).to_le_bytes());
        }
        _ => {
            out.push(0x0C);
            out.extend_from_slice(&(v as u32).to_le_bytes());
        }
    }
}

// ---- qemu-verbatim CPU container (ACPI0010) + hotplug resource (PNP0A06) for macOS AP bring-up ----
// MEASURED (easyemu 563d809): macOS's AppleACPICPU only registers CPUs it finds under a \_SB.CPUS
// processor-container (HID ACPI0010) whose CSTA consults the PNP0A06 CPLK present-bitmap; bare
// Processor objects under \_SB are NOT registered, APs stay at the reset vector, and macOS stalls.
// Copied BYTE-FOR-BYTE from qemu's dumped DSDT (4 processors C000..C003).
pub(crate) fn aml_cpu_pres_qemu() -> Vec<u8> {
    vec![
        0x5b, 0x82, 0x48, 0x0a, 0x5c, 0x2f, 0x03, 0x5f, 0x53, 0x42, 0x5f, 0x50, 0x43, 0x49, 0x30, 0x50,
        0x52, 0x45, 0x53, 0x08, 0x5f, 0x48, 0x49, 0x44, 0x0c, 0x41, 0xd0, 0x0a, 0x06, 0x08, 0x5f, 0x55,
        0x49, 0x44, 0x0d, 0x43, 0x50, 0x55, 0x20, 0x48, 0x6f, 0x74, 0x70, 0x6c, 0x75, 0x67, 0x20, 0x72,
        0x65, 0x73, 0x6f, 0x75, 0x72, 0x63, 0x65, 0x73, 0x00, 0x5b, 0x01, 0x43, 0x50, 0x4c, 0x4b, 0x00,
        0x08, 0x5f, 0x43, 0x52, 0x53, 0x11, 0x0d, 0x0a, 0x0a, 0x47, 0x01, 0xd8, 0x0c, 0xd8, 0x0c, 0x01,
        0x0c, 0x79, 0x00, 0x5b, 0x80, 0x50, 0x52, 0x53, 0x54, 0x01, 0x0b, 0xd8, 0x0c, 0x0a, 0x0c, 0x5b,
        0x81, 0x28, 0x50, 0x52, 0x53, 0x54, 0x41, 0x00, 0x20, 0x43, 0x50, 0x45, 0x4e, 0x01, 0x43, 0x49,
        0x4e, 0x53, 0x01, 0x43, 0x52, 0x4d, 0x56, 0x01, 0x43, 0x45, 0x4a, 0x30, 0x01, 0x43, 0x45, 0x4a,
        0x46, 0x01, 0x00, 0x03, 0x43, 0x43, 0x4d, 0x44, 0x08, 0x5b, 0x81, 0x12, 0x50, 0x52, 0x53, 0x54,
        0x03, 0x43, 0x53, 0x45, 0x4c, 0x20, 0x00, 0x20, 0x43, 0x44, 0x41, 0x54, 0x20, 0x14, 0x0c, 0x5f,
        0x49, 0x4e, 0x49, 0x08, 0x70, 0x00, 0x43, 0x53, 0x45, 0x4c,
    ]
}

pub(crate) fn aml_cpus_qemu() -> Vec<u8> {
    vec![
        0x5b, 0x82, 0x4f, 0x47, 0x5c, 0x2e, 0x5f, 0x53, 0x42, 0x5f, 0x43, 0x50, 0x55, 0x53, 0x08, 0x5f,
        0x48, 0x49, 0x44, 0x0d, 0x41, 0x43, 0x50, 0x49, 0x30, 0x30, 0x31, 0x30, 0x00, 0x08, 0x5f, 0x43,
        0x49, 0x44, 0x0c, 0x41, 0xd0, 0x0a, 0x05, 0x14, 0x34, 0x43, 0x54, 0x46, 0x59, 0x02, 0xa0, 0x0a,
        0x93, 0x68, 0x00, 0x86, 0x43, 0x30, 0x30, 0x30, 0x69, 0xa0, 0x0a, 0x93, 0x68, 0x01, 0x86, 0x43,
        0x30, 0x30, 0x31, 0x69, 0xa0, 0x0b, 0x93, 0x68, 0x0a, 0x02, 0x86, 0x43, 0x30, 0x30, 0x32, 0x69,
        0xa0, 0x0b, 0x93, 0x68, 0x0a, 0x03, 0x86, 0x43, 0x30, 0x30, 0x33, 0x69, 0x14, 0x48, 0x06, 0x43,
        0x53, 0x54, 0x41, 0x09, 0x5b, 0x23, 0x5c, 0x2f, 0x04, 0x5f, 0x53, 0x42, 0x5f, 0x50, 0x43, 0x49,
        0x30, 0x50, 0x52, 0x45, 0x53, 0x43, 0x50, 0x4c, 0x4b, 0xff, 0xff, 0x70, 0x68, 0x5c, 0x2f, 0x04,
        0x5f, 0x53, 0x42, 0x5f, 0x50, 0x43, 0x49, 0x30, 0x50, 0x52, 0x45, 0x53, 0x43, 0x53, 0x45, 0x4c,
        0x70, 0x00, 0x60, 0xa0, 0x1a, 0x93, 0x5c, 0x2f, 0x04, 0x5f, 0x53, 0x42, 0x5f, 0x50, 0x43, 0x49,
        0x30, 0x50, 0x52, 0x45, 0x53, 0x43, 0x50, 0x45, 0x4e, 0x01, 0x70, 0x0a, 0x0f, 0x60, 0x5b, 0x27,
        0x5c, 0x2f, 0x04, 0x5f, 0x53, 0x42, 0x5f, 0x50, 0x43, 0x49, 0x30, 0x50, 0x52, 0x45, 0x53, 0x43,
        0x50, 0x4c, 0x4b, 0xa4, 0x60, 0x14, 0x4d, 0x05, 0x43, 0x45, 0x4a, 0x30, 0x09, 0x5b, 0x23, 0x5c,
        0x2f, 0x04, 0x5f, 0x53, 0x42, 0x5f, 0x50, 0x43, 0x49, 0x30, 0x50, 0x52, 0x45, 0x53, 0x43, 0x50,
        0x4c, 0x4b, 0xff, 0xff, 0x70, 0x68, 0x5c, 0x2f, 0x04, 0x5f, 0x53, 0x42, 0x5f, 0x50, 0x43, 0x49,
        0x30, 0x50, 0x52, 0x45, 0x53, 0x43, 0x53, 0x45, 0x4c, 0x70, 0x01, 0x5c, 0x2f, 0x04, 0x5f, 0x53,
        0x42, 0x5f, 0x50, 0x43, 0x49, 0x30, 0x50, 0x52, 0x45, 0x53, 0x43, 0x45, 0x4a, 0x30, 0x5b, 0x27,
        0x5c, 0x2f, 0x04, 0x5f, 0x53, 0x42, 0x5f, 0x50, 0x43, 0x49, 0x30, 0x50, 0x52, 0x45, 0x53, 0x43,
        0x50, 0x4c, 0x4b, 0x14, 0x4a, 0x1a, 0x43, 0x53, 0x43, 0x4e, 0x08, 0x5b, 0x23, 0x5c, 0x2f, 0x04,
        0x5f, 0x53, 0x42, 0x5f, 0x50, 0x43, 0x49, 0x30, 0x50, 0x52, 0x45, 0x53, 0x43, 0x50, 0x4c, 0x4b,
        0xff, 0xff, 0x08, 0x43, 0x4e, 0x45, 0x57, 0x12, 0x02, 0xff, 0x08, 0x43, 0x45, 0x4a, 0x4c, 0x12,
        0x02, 0xff, 0x70, 0x00, 0x63, 0x70, 0x01, 0x64, 0xa2, 0x40, 0x16, 0x93, 0x64, 0x01, 0x70, 0x00,
        0x64, 0x70, 0x01, 0x60, 0x70, 0x00, 0x61, 0x70, 0x00, 0x65, 0xa2, 0x4f, 0x0b, 0x90, 0x93, 0x60,
        0x01, 0x95, 0x63, 0x0a, 0x04, 0x70, 0x00, 0x60, 0x70, 0x63, 0x5c, 0x2f, 0x04, 0x5f, 0x53, 0x42,
        0x5f, 0x50, 0x43, 0x49, 0x30, 0x50, 0x52, 0x45, 0x53, 0x43, 0x53, 0x45, 0x4c, 0x70, 0x00, 0x5c,
        0x2f, 0x04, 0x5f, 0x53, 0x42, 0x5f, 0x50, 0x43, 0x49, 0x30, 0x50, 0x52, 0x45, 0x53, 0x43, 0x43,
        0x4d, 0x44, 0xa0, 0x17, 0x95, 0x5c, 0x2f, 0x04, 0x5f, 0x53, 0x42, 0x5f, 0x50, 0x43, 0x49, 0x30,
        0x50, 0x52, 0x45, 0x53, 0x43, 0x44, 0x41, 0x54, 0x63, 0xa5, 0xa0, 0x0e, 0x91, 0x93, 0x61, 0x0a,
        0xff, 0x93, 0x65, 0x0a, 0xff, 0x70, 0x01, 0x64, 0xa5, 0x70, 0x5c, 0x2f, 0x04, 0x5f, 0x53, 0x42,
        0x5f, 0x50, 0x43, 0x49, 0x30, 0x50, 0x52, 0x45, 0x53, 0x43, 0x44, 0x41, 0x54, 0x63, 0xa0, 0x24,
        0x93, 0x5c, 0x2f, 0x04, 0x5f, 0x53, 0x42, 0x5f, 0x50, 0x43, 0x49, 0x30, 0x50, 0x52, 0x45, 0x53,
        0x43, 0x49, 0x4e, 0x53, 0x01, 0x70, 0x63, 0x88, 0x43, 0x4e, 0x45, 0x57, 0x61, 0x00, 0x75, 0x61,
        0x70, 0x01, 0x60, 0xa0, 0x24, 0x93, 0x5c, 0x2f, 0x04, 0x5f, 0x53, 0x42, 0x5f, 0x50, 0x43, 0x49,
        0x30, 0x50, 0x52, 0x45, 0x53, 0x43, 0x52, 0x4d, 0x56, 0x01, 0x70, 0x63, 0x88, 0x43, 0x45, 0x4a,
        0x4c, 0x65, 0x00, 0x75, 0x65, 0x70, 0x01, 0x60, 0x75, 0x63, 0x70, 0x00, 0x62, 0xa2, 0x45, 0x04,
        0x95, 0x62, 0x61, 0x70, 0x83, 0x88, 0x43, 0x4e, 0x45, 0x57, 0x62, 0x00, 0x63, 0x43, 0x54, 0x46,
        0x59, 0x63, 0x01, 0x70, 0x63, 0x5b, 0x31, 0x70, 0x63, 0x5c, 0x2f, 0x04, 0x5f, 0x53, 0x42, 0x5f,
        0x50, 0x43, 0x49, 0x30, 0x50, 0x52, 0x45, 0x53, 0x43, 0x53, 0x45, 0x4c, 0x70, 0x01, 0x5c, 0x2f,
        0x04, 0x5f, 0x53, 0x42, 0x5f, 0x50, 0x43, 0x49, 0x30, 0x50, 0x52, 0x45, 0x53, 0x43, 0x49, 0x4e,
        0x53, 0x75, 0x62, 0x70, 0x00, 0x62, 0xa2, 0x42, 0x04, 0x95, 0x62, 0x65, 0x70, 0x83, 0x88, 0x43,
        0x45, 0x4a, 0x4c, 0x62, 0x00, 0x63, 0x43, 0x54, 0x46, 0x59, 0x63, 0x0a, 0x03, 0x70, 0x63, 0x5c,
        0x2f, 0x04, 0x5f, 0x53, 0x42, 0x5f, 0x50, 0x43, 0x49, 0x30, 0x50, 0x52, 0x45, 0x53, 0x43, 0x53,
        0x45, 0x4c, 0x70, 0x01, 0x5c, 0x2f, 0x04, 0x5f, 0x53, 0x42, 0x5f, 0x50, 0x43, 0x49, 0x30, 0x50,
        0x52, 0x45, 0x53, 0x43, 0x52, 0x4d, 0x56, 0x75, 0x62, 0x5b, 0x27, 0x5c, 0x2f, 0x04, 0x5f, 0x53,
        0x42, 0x5f, 0x50, 0x43, 0x49, 0x30, 0x50, 0x52, 0x45, 0x53, 0x43, 0x50, 0x4c, 0x4b, 0x14, 0x4d,
        0x09, 0x43, 0x4f, 0x53, 0x54, 0x0c, 0x5b, 0x23, 0x5c, 0x2f, 0x04, 0x5f, 0x53, 0x42, 0x5f, 0x50,
        0x43, 0x49, 0x30, 0x50, 0x52, 0x45, 0x53, 0x43, 0x50, 0x4c, 0x4b, 0xff, 0xff, 0x70, 0x68, 0x5c,
        0x2f, 0x04, 0x5f, 0x53, 0x42, 0x5f, 0x50, 0x43, 0x49, 0x30, 0x50, 0x52, 0x45, 0x53, 0x43, 0x53,
        0x45, 0x4c, 0x70, 0x01, 0x5c, 0x2f, 0x04, 0x5f, 0x53, 0x42, 0x5f, 0x50, 0x43, 0x49, 0x30, 0x50,
        0x52, 0x45, 0x53, 0x43, 0x43, 0x4d, 0x44, 0x70, 0x69, 0x5c, 0x2f, 0x04, 0x5f, 0x53, 0x42, 0x5f,
        0x50, 0x43, 0x49, 0x30, 0x50, 0x52, 0x45, 0x53, 0x43, 0x44, 0x41, 0x54, 0x70, 0x0a, 0x02, 0x5c,
        0x2f, 0x04, 0x5f, 0x53, 0x42, 0x5f, 0x50, 0x43, 0x49, 0x30, 0x50, 0x52, 0x45, 0x53, 0x43, 0x43,
        0x4d, 0x44, 0x70, 0x6a, 0x5c, 0x2f, 0x04, 0x5f, 0x53, 0x42, 0x5f, 0x50, 0x43, 0x49, 0x30, 0x50,
        0x52, 0x45, 0x53, 0x43, 0x44, 0x41, 0x54, 0x5b, 0x27, 0x5c, 0x2f, 0x04, 0x5f, 0x53, 0x42, 0x5f,
        0x50, 0x43, 0x49, 0x30, 0x50, 0x52, 0x45, 0x53, 0x43, 0x50, 0x4c, 0x4b, 0x5b, 0x83, 0x38, 0x43,
        0x30, 0x30, 0x30, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x14, 0x0c, 0x5f, 0x53, 0x54, 0x41, 0x08,
        0xa4, 0x43, 0x53, 0x54, 0x41, 0x00, 0x08, 0x5f, 0x4d, 0x41, 0x54, 0x11, 0x0b, 0x0a, 0x08, 0x00,
        0x08, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x14, 0x0e, 0x5f, 0x4f, 0x53, 0x54, 0x0b, 0x43, 0x4f,
        0x53, 0x54, 0x00, 0x68, 0x69, 0x6a, 0x5b, 0x83, 0x45, 0x04, 0x43, 0x30, 0x30, 0x31, 0x01, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x14, 0x0c, 0x5f, 0x53, 0x54, 0x41, 0x08, 0xa4, 0x43, 0x53, 0x54, 0x41,
        0x01, 0x08, 0x5f, 0x4d, 0x41, 0x54, 0x11, 0x0b, 0x0a, 0x08, 0x00, 0x08, 0x01, 0x01, 0x01, 0x00,
        0x00, 0x00, 0x14, 0x0b, 0x5f, 0x45, 0x4a, 0x30, 0x01, 0x43, 0x45, 0x4a, 0x30, 0x01, 0x14, 0x0e,
        0x5f, 0x4f, 0x53, 0x54, 0x0b, 0x43, 0x4f, 0x53, 0x54, 0x01, 0x68, 0x69, 0x6a, 0x5b, 0x83, 0x48,
        0x04, 0x43, 0x30, 0x30, 0x32, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x14, 0x0d, 0x5f, 0x53, 0x54,
        0x41, 0x08, 0xa4, 0x43, 0x53, 0x54, 0x41, 0x0a, 0x02, 0x08, 0x5f, 0x4d, 0x41, 0x54, 0x11, 0x0b,
        0x0a, 0x08, 0x00, 0x08, 0x02, 0x02, 0x01, 0x00, 0x00, 0x00, 0x14, 0x0c, 0x5f, 0x45, 0x4a, 0x30,
        0x01, 0x43, 0x45, 0x4a, 0x30, 0x0a, 0x02, 0x14, 0x0f, 0x5f, 0x4f, 0x53, 0x54, 0x0b, 0x43, 0x4f,
        0x53, 0x54, 0x0a, 0x02, 0x68, 0x69, 0x6a, 0x5b, 0x83, 0x48, 0x04, 0x43, 0x30, 0x30, 0x33, 0x03,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x14, 0x0d, 0x5f, 0x53, 0x54, 0x41, 0x08, 0xa4, 0x43, 0x53, 0x54,
        0x41, 0x0a, 0x03, 0x08, 0x5f, 0x4d, 0x41, 0x54, 0x11, 0x0b, 0x0a, 0x08, 0x00, 0x08, 0x03, 0x03,
        0x01, 0x00, 0x00, 0x00, 0x14, 0x0c, 0x5f, 0x45, 0x4a, 0x30, 0x01, 0x43, 0x45, 0x4a, 0x30, 0x0a,
        0x03, 0x14, 0x0f, 0x5f, 0x4f, 0x53, 0x54, 0x0b, 0x43, 0x4f, 0x53, 0x54, 0x0a, 0x03, 0x68, 0x69,
        0x6a,
    ]
}
