//! Minimal ACPI for a microvm, written by hand.
//!
//! WHY HAND-BUILT, NOT A CRATE: the tables a microvm needs are tiny and their layouts are fixed by
//! the ACPI spec (RSDP, XSDT, FADT hardware-reduced, MADT, DSDT). Hand-writing the few hundred bytes
//! is more auditable than bending a general AML builder, and it keeps easy-hypervisor's dependency surface
//! small. Each table's checksum is computed so all bytes sum to 0 mod 256 (the classic first bug).
//!
//! WHY ACPI AT ALL: the shared `microvm-bzImage` (Firecracker config) has `CONFIG_VIRTIO_MMIO=y` but
//! NOT `CONFIG_VIRTIO_MMIO_CMDLINE_DEVICES` (VERIFIED). So on x86 the guest learns virtio-mmio devices
//! ONLY from the DSDT (`_HID = "LNRO0005"`). This module builds that.
//!
//! LAYOUT: RSDP at 0xE0000 (where the kernel scans 0xE0000..0xFFFFF for "RSD PTR "), and the rest at
//! 0xE1000: XSDT, FADT, MADT, DSDT, in that order. `build` returns the concatenation plus the RSDP.

pub const RSDP_ADDR: u64 = 0x000E_0000;
pub const TABLES_ADDR: u64 = 0x000E_1000;

// The `aml_as_bytes!` macro expands to `impl Aml for $x { fn to_aml_bytes(&self, sink: &mut dyn
// AmlSink) ... }` using bare trait names, so bring them into scope for our subtable structs.
use acpi_tables::{Aml, AmlSink};
use crate::acpi_aml::*;
// `IntoBytes::as_bytes` is what `aml_as_bytes!` calls on our zerocopy structs.
use zerocopy::IntoBytes as _;

/// A virtio-mmio device to describe in the DSDT.
pub struct MmioDev {
    pub uid: u8,
    pub addr: u64,
    pub len: u64,
    pub gsi: u32,
}

pub struct BuiltAcpi {
    pub rsdp: Vec<u8>,
    pub tables: Vec<u8>,
}

/// A 36-byte ACPI table header followed by `body`, checksummed — built by the rust-vmm
/// `acpi_tables` crate's `Sdt` (header layout, OEM fields, and checksum), then the raw body appended.
fn table(sig: &[u8; 4], oem_id: &[u8; 6], oem_table: &[u8; 8], rev: u8, body: &[u8]) -> Vec<u8> {
    use acpi_tables::sdt::Sdt;
    let mut sdt = Sdt::new(*sig, 36, rev, *oem_id, *oem_table, 1);
    sdt.append_slice(body);
    sdt.as_slice().to_vec()
}

// ---- MADT subtable structures (fed to acpi_tables' MADT::add_structure) ----------------------------
//
// acpi_tables 0.2 models the MADT header and a few structures, but not the x2APIC Processor Local
// APIC (type 9) or Interrupt Source Override (type 2) that our x2APIC guests require. We define them
// here as repr(C, packed) + zerocopy (IntoBytes/Immutable) so MADT::add_structure accepts them, and
// implement `Aml` via the crate's `aml_as_bytes!` macro (the same mechanism its own tables use). This
// lets the whole MADT go through the crate (header, checksum, structure list) instead of hand bytes.

#[repr(C, packed)]
#[derive(Clone, Copy, zerocopy::IntoBytes, zerocopy::Immutable)]
struct X2Apic {
    r#type: u8,
    length: u8,
    reserved: u16,
    x2apic_id: u32,
    flags: u32,
    acpi_uid: u32,
}

/// TYPE 0 PROCESSOR LOCAL APIC (8 bytes): ACPI processor id, 8-bit APIC id, flags. macOS's XNU
/// `max_cpus_from_firmware` (mp_desc.c) only counts type-0 entries; a MADT with only type-9 (x2APIC)
/// made it see 0 CPUs -> 'percpu: max_cpus_from_firmware not yet initialized' panic and kext load
/// skipped. Emitted behind EASY_HYPERVISOR_MADT_XAPIC for the macOS experiment.
#[repr(C, packed)]
#[derive(Clone, Copy, zerocopy::IntoBytes, zerocopy::Immutable)]
struct LocalApic {
    r#type: u8,
    length: u8,
    acpi_processor_id: u8,
    apic_id: u8,
    flags: u32,
}

#[repr(C, packed)]
#[derive(Clone, Copy, zerocopy::IntoBytes, zerocopy::Immutable)]
struct IoApic {
    r#type: u8,
    length: u8,
    io_apic_id: u8,
    reserved: u8,
    io_apic_addr: u32,
    gsi_base: u32,
}

#[repr(C, packed)]
#[derive(Clone, Copy, zerocopy::IntoBytes, zerocopy::Immutable)]
struct IsoOverride {
    r#type: u8,
    length: u8,
    bus: u8,
    source: u8,
    gsi: u32,
    flags: u16,
}

/// TYPE 4 LOCAL APIC NMI (6 bytes): ACPI processor uid, flags, LINT# (1 = LINT1).
#[repr(C, packed)]
#[derive(Clone, Copy, zerocopy::IntoBytes, zerocopy::Immutable)]
struct LocalApicNmi {
    r#type: u8,
    length: u8,
    acpi_processor_uid: u8,
    flags: u16,
    lint: u8,
}

acpi_tables::aml_as_bytes!(X2Apic);
acpi_tables::aml_as_bytes!(LocalApic);
acpi_tables::aml_as_bytes!(IoApic);
acpi_tables::aml_as_bytes!(IsoOverride);
acpi_tables::aml_as_bytes!(LocalApicNmi);

/// Build the tables. `mmio` are the virtio-mmio devices to expose.
/// MCFG (PCI ECAM) description, when the machine has a PCI host bridge.
pub struct Ecam {
    pub base: u64,
    pub bus_end: u8, // last bus in this segment (0 for a single bus)
    /// Top of guest RAM (bytes); the PCI MMIO window in the host bridge _CRS starts here. 0 = the
    /// legacy 3 GiB assumption (0xC0000000), used by unit tests and callers without a memory size.
    pub ram_top: u64,
    /// South-bridge PIRQ scheme to describe in the DSDT (ICH9/I440fx): emits `_PIC`, LNK/GSI
    /// link devices and the LPC/PIIX PIRQx_ROUT OperationRegion. `None` = static-GSI `_PRT`
    /// (unit tests/microvm without a PIRQ router).
    pub pirq: Option<crate::pirq::Scheme>,
}

/// VIOT (Virtual I/O Translation Table) description: the virtio-iommu PCI function (segment 0,
/// BDF) and the PCI endpoints it manages (each becomes a PCI range node whose endpoint_start is
/// the BDF, so Linux's endpoint id equals the BDF we translate on).
#[derive(Clone)]
pub struct Viot {
    pub iommu_bdf: u16,
    pub endpoints: Vec<u16>,
}

/// Build the ACPI VIOT table (ACPI 6.4 §5.2.25 / qemu hw/acpi/viot.c):
/// header(36) + node_count u16 + node_offset u16 (=48) + reserved[8];
/// node 0: virtio-iommu PCI node (type 3, len 16): segment u16, bdf u16, reserved[8];
/// then one PCI range node per endpoint (type 1, len 24): endpoint_start u32, segment_start u16,
/// segment_end u16, bdf_start u16, bdf_end u16, output_node u16 (=48), reserved[6].
pub fn build_viot(oem_id: &[u8; 6], v: &Viot) -> Vec<u8> {
    let node_offset: u16 = 48;
    let mut body = Vec::new();
    body.extend_from_slice(&((1 + v.endpoints.len()) as u16).to_le_bytes()); // node_count
    body.extend_from_slice(&node_offset.to_le_bytes());
    body.extend_from_slice(&[0u8; 8]); // reserved
    // node 0: virtio-iommu PCI
    body.push(3); // ACPI_VIOT_NODE_VIRTIO_IOMMU_PCI
    body.push(0);
    body.extend_from_slice(&16u16.to_le_bytes());
    body.extend_from_slice(&0u16.to_le_bytes()); // segment
    body.extend_from_slice(&v.iommu_bdf.to_le_bytes());
    body.extend_from_slice(&[0u8; 8]);
    for &bdf in &v.endpoints {
        body.push(1); // ACPI_VIOT_NODE_PCI_RANGE
        body.push(0);
        body.extend_from_slice(&24u16.to_le_bytes());
        body.extend_from_slice(&(bdf as u32).to_le_bytes()); // endpoint_start
        body.extend_from_slice(&0u16.to_le_bytes()); // segment_start
        body.extend_from_slice(&0u16.to_le_bytes()); // segment_end
        body.extend_from_slice(&bdf.to_le_bytes()); // bdf_start
        body.extend_from_slice(&bdf.to_le_bytes()); // bdf_end
        body.extend_from_slice(&node_offset.to_le_bytes()); // output_node
        body.extend_from_slice(&[0u8; 6]);
    }
    table(b"VIOT", oem_id, b"EASYEMVI", 0, &body)
}

pub fn build(ncpus: u8, ioapic_gsi_base: u32, mmio: &[MmioDev]) -> BuiltAcpi {
    build_with_pci(ncpus, ioapic_gsi_base, mmio, None, None, &[], false, Default::default())
}

/// `pci_irqs` lists (device, INTx pin 0..3, GSI) for the _PRT routed from the PCI root. Only the pc
/// machine supplies entries; microvm passes an empty slice.
pub fn build_with_pci(
    ncpus: u8,
    ioapic_gsi_base: u32,
    mmio: &[MmioDev],
    ecam: Option<Ecam>,
    pm_tmr: Option<u16>,
    pci_irqs: &[(u8, u8, u32)],
    tpm: bool,
    flags: easy_hypervisor_config::AcpiFlags,
) -> BuiltAcpi {
    build_with_pci_at(ncpus, ioapic_gsi_base, mmio, ecam, pm_tmr, pci_irqs, tpm, TABLES_ADDR, flags)
}

/// Like [`build_with_pci`] but also publishes a VIOT table describing a virtio-iommu.
pub fn build_with_pci_viot(
    ncpus: u8,
    ioapic_gsi_base: u32,
    mmio: &[MmioDev],
    ecam: Option<Ecam>,
    pm_tmr: Option<u16>,
    pci_irqs: &[(u8, u8, u32)],
    tpm: bool,
    flags: easy_hypervisor_config::AcpiFlags,
    viot: Option<Viot>,
) -> BuiltAcpi {
    build_with_pci_at_viot(
        ncpus,
        ioapic_gsi_base,
        mmio,
        ecam,
        pm_tmr,
        pci_irqs,
        tpm,
        TABLES_ADDR,
        flags,
        viot,
    )
}

/// Like [`build_with_pci`] but lays the tables blob out at `tables_base` (all internal absolute
/// pointers use that base, and the RSDP's XSDT pointer points there). Lets a legacy BIOS place the
/// tables outside its own ROM image (0xE0000..0xFFFFF) so it does not clobber SeaBIOS code.
pub fn build_with_pci_at(
    ncpus: u8,
    ioapic_gsi_base: u32,
    mmio: &[MmioDev],
    ecam: Option<Ecam>,
    pm_tmr: Option<u16>,
    pci_irqs: &[(u8, u8, u32)],
    tpm: bool,
    tables_base: u64,
    flags: easy_hypervisor_config::AcpiFlags,
) -> BuiltAcpi {
    build_with_pci_at_viot(
        ncpus,
        ioapic_gsi_base,
        mmio,
        ecam,
        pm_tmr,
        pci_irqs,
        tpm,
        tables_base,
        flags,
        None,
    )
}

/// Full builder: [`build_with_pci_at`] plus an optional VIOT table.
pub fn build_with_pci_at_viot(
    ncpus: u8,
    ioapic_gsi_base: u32,
    mmio: &[MmioDev],
    ecam: Option<Ecam>,
    pm_tmr: Option<u16>,
    pci_irqs: &[(u8, u8, u32)],
    tpm: bool,
    tables_base: u64,
    flags: easy_hypervisor_config::AcpiFlags,
    viot: Option<Viot>,
) -> BuiltAcpi {
    let oem_id = *b"EASYEM";
    let ncpus = ncpus.max(1);

    // ---- MADT (APIC): built with acpi_tables' MADT; x2APIC (type 9) + IOAPIC (type 1) + IRQ0
    //      override (type 2) are our own zerocopy subtable structs fed via add_structure. ----
    let mut madt = acpi_tables::madt::MADT::new(
        oem_id,
        *b"EASYEMAD",
        1,
        acpi_tables::madt::LocalInterruptController::Address(0xFEE0_0000),
    );
    let madt_xapic = flags.madt_xapic;
    let madt_both = flags.madt_both;
    // EHYP_MADT_QEMU: reproduce qemu q35's MADT shape byte-for-byte in structure list:
    //   type 0 (LAPIC: uid=cpu, apic=cpu, flags=1)   (NO type 9 x2APIC - qemu emits none)
    //   type 1 (IOAPIC id 0, addr 0xFEC00000, gsi base)
    //   type 2 ISO: IRQ0->GSI2 flags 0, IRQ 5/9/10/11->same GSI flags 0x000D
    //   type 4 LAPIC NMI: uid 0xFF (all), flags 0, LINT1
    // MEASURED: qemu's MADT (120 B, rev 3) has exactly these; ehyp's default has a type-9 x2APIC
    // entry instead of type-0 and no type-4, and Genode's MADT walk loop (0x2195cc, seen on qemu
    // with r14=MADT base and r13 stepping over its entries) is never taken on ehyp.
    let madt_qemu = flags.madt_qemu;
    for cpu in 0..ncpus {
        // TYPE 9 PROCESSOR LOCAL x2APIC. MEASURED: only type-0 (xAPIC) while the guest runs x2APIC
        // means the LAPIC timer never fires and boot parks in HLT. qemu emits type 9 in x2apic mode.
        // macOS (EASY_HYPERVISOR_MADT_XAPIC): also/only emit type 0 so XNU's max_cpus_from_firmware counts CPUs.
        // EASY_HYPERVISOR_MADT_BOTH: emit BOTH type-0 (so XNU's max_cpus_from_firmware counts CPUs) AND type-9
        // (so the OS is told x2APIC exists and can switch to x2APIC mode, which makes KVM handle the
        // TSC-deadline MSR 0x6e0 in-kernel instead of a per-arm vmexit storm).
        if madt_qemu {
            madt.add_structure(LocalApic {
                r#type: 0,
                length: 8,
                acpi_processor_id: cpu,
                apic_id: cpu,
                flags: 1,
            });
        } else if madt_both {
            madt.add_structure(LocalApic {
                r#type: 0,
                length: 8,
                acpi_processor_id: cpu,
                apic_id: cpu,
                flags: 1,
            });
            madt.add_structure(X2Apic {
                r#type: 9,
                length: 16,
                reserved: 0,
                x2apic_id: cpu as u32,
                flags: 1,
                acpi_uid: cpu as u32,
            });
        } else if madt_xapic {
            madt.add_structure(LocalApic {
                r#type: 0,
                length: 8,
                acpi_processor_id: cpu,
                apic_id: cpu,
                flags: 1,
            });
        } else if (cpu as u32) <= 0xFE {
            // Default MADT: qemu and OpenVMM both emit a type-0 Local APIC entry for every
            // processor whose APIC id fits in 8 bits (<= 0xFE; 0xFF is the broadcast id) and only
            // use type-9 x2APIC for ids >= 0xFF. MEASURED: Linux's `acpi_parse_x2apic` drops a
            // type-9 entry whose apic_id < 0xff when type-0 entries are present, and for a MADT
            // containing ONLY type-9 entries with ids < 0xff it logs "ACPI: x2apic entry ignored"
            // and registers NO CPUs at all (vcpus=2 booted as "Brought up 1 node, 1 CPU").
            // Emitting type-0 for low ids matches qemu's q35 MADT (the guest still enables x2APIC
            // later from CPUID leaf1 ECX bit21, independent of the MADT entry type).
            madt.add_structure(LocalApic {
                r#type: 0,
                length: 8,
                acpi_processor_id: cpu,
                apic_id: cpu,
                flags: 1,
            });
        } else {
            madt.add_structure(X2Apic {
                r#type: 9,
                length: 16,
                reserved: 0,
                x2apic_id: cpu as u32,
                flags: 1,
                acpi_uid: cpu as u32,
            });
        }
    }
    madt.add_structure(IoApic {
        r#type: 1,
        length: 12,
        io_apic_id: 0,
        reserved: 0,
        io_apic_addr: 0xFEC0_0000,
        gsi_base: ioapic_gsi_base,
    });
    // Second IOAPIC (ioapic2) for the microvm shape (virtio-mmio present, no PCI host bridge):
    // id 1 at 0xFED00000, GSI base 24 — matches qemu's IO_APIC_SECONDARY_IRQBASE default.
    // Only add the second IOAPIC (GSI base 24) when some virtio-mmio device actually uses a GSI >= 24.
    // If virtio is on GSI<24 (the irqfd layout), the guest must NOT see a second IOAPIC — its IRQs then
    // route through IOAPIC0 and KVM's irqfd delivers them directly.
    let needs_ioapic2 = ecam.is_none() && mmio.iter().any(|d| d.gsi >= 24);
    if needs_ioapic2 {
        madt.add_structure(IoApic {
            r#type: 1,
            length: 12,
            io_apic_id: 1,
            reserved: 0,
            io_apic_addr: 0xFED0_0000,
            gsi_base: 24,
        });
    }
    // TYPE 2 interrupt source override: ISA IRQ0 -> GSI2 (the 8254 timer line).
    // qemu-microvm does NOT emit this (apic_xrupt_override is pc-only); keeping IRQ0=IRQ0 lets the
    // guest use the in-kernel LAPIC TSC-deadline, whereas forcing IRQ0->GSI2 in split points the legacy
    // timer at a GSI nothing delivers. Gate it off in split (no in-kernel PIT) for the experiment.
    // DIAGNOSTIC (debug builds only): skip the IRQ0->GSI2 ISO override with EASY_HYPERVISOR_NO_IRQ0_OVERRIDE.
    #[cfg(debug_assertions)]
    let skip_irq0 = false;
    #[cfg(not(debug_assertions))]
    let skip_irq0 = false;
    if !skip_irq0 {
        madt.add_structure(IsoOverride {
            r#type: 2,
            length: 10,
            bus: 0,
            source: 0,
            gsi: 2,
            flags: 0,
        });
    }
    // qemu q35 additionally emits overrides for the PCI legacy IRQs 5/9/10/11 as level-triggered,
    // active-high (flags 0x000D = polarity 1<<1 | trigger 1<<3 | reserved... actually ISO flags:
    // bit1 = 1 means active-LOW, bit3 = 1 means LEVEL). qemu uses high-level for these: polarity
    // default (bit1=0), trigger=level (bit3=1) -> flags 0x000D sets bits 0,2,3? qemu passes 0x000D
    // (MPS_INTTRIG_LEVEL|MP_IRQ_POLARITY? ) — use 0x000D to match qemu's `ACPI INT_SRC_OVR (bus 0
    // bus_irq X global_irq X high level)` lines. These matter for PCI INTx routing on Windows.
    // Only the PC machine (pm_tmr set = legacy IRQs exist) emits them.
    if pm_tmr.is_some() {
        for irq in [5u8, 9, 10, 11] {
            madt.add_structure(IsoOverride {
                r#type: 2,
                length: 10,
                bus: 0,
                source: irq,
                gsi: irq as u32,
                flags: 0x000D, // active-high, level-triggered (qemu: "high level")
            });
        }
    }
    if madt_qemu {
        // qemu q35: Local APIC NMI -> LINT1 for all processors (uid 0xFF, flags 0, LINT# 1).
        madt.add_structure(LocalApicNmi {
            r#type: 4,
            length: 6,
            acpi_processor_uid: 0xFF,
            flags: 0,
            lint: 1,
        });
    }
    let mut madt_tbl: Vec<u8> = Vec::new();
    madt.to_aml_bytes(&mut madt_tbl);
    // The crate's MADT serializes a *complete* APIC table (its own 36-byte header + structures), so we
    // use those bytes directly. Patch the PC-AT compatibility flag (table offset 40 = header 36 + local
    // APIC addr 4) to 1 — the crate hardcodes 0 but our guests need the legacy-8259 bit (qemu sets it) —
    // then recompute the table checksum (byte 9) so the table stays valid.
    if madt_tbl.len() >= 44 {
        madt_tbl[40..44].copy_from_slice(&1u32.to_le_bytes());
        // MADT revision: qemu builds rev 3 (ACPI 5.0+, which formally specifies the x2APIC
        // structures). acpi_tables hardcodes rev 1. MEASURED: qemu's macOS guest runs in x2APIC mode
        // (it writes x2APIC MSRs 0x830/0x6e0 that KVM handles internally), while our guest stays in
        // xAPIC (0x6e0 is forwarded to userspace on every re-arm = a vmexit storm). A rev-3 MADT is a
        // prerequisite for the OS to consider x2APIC. Patch revision (SDT header offset 8) to 3.
        madt_tbl[8] = 3;
        madt_tbl[9] = 0;
        let sum: u8 = madt_tbl.iter().fold(0u8, |a, b| a.wrapping_add(*b));
        madt_tbl[9] = (!sum).wrapping_add(1);
    }

    // ---- DSDT: the PCI host bridge + one Device per virtio-mmio + the always-present devices ----
    // This whole builder is only called when the caller wants ACPI, so the DSDT must always carry its
    // mandatory device set (COM1, power button, GED, S5), even for a machine with no PCI bus and no
    // virtio-mmio devices (e.g. the serial-only microvm used for cold-start/console benchmarks).
    // MEASURED BUG: gating the body on `ecam.is_some() || !mmio.is_empty()` emitted a 36-byte EMPTY
    // DSDT (header only) for a serial-only microvm, so the guest saw NO ACPI devices and fell back to
    // the legacy ISA ttyS0 (0x3f8/IRQ4, fifosize=1, per-char console, ~2 KVM exits/byte) instead of
    // binding our PNP0501 platform port (fifosize=16, serial8250_console_fifo_write, ~1.1 exits/byte).
    let mut dsdt_body = Vec::new();
    {
        // Devices live under \_SB so the OS/firmware PnP enumerates them.
        let mut inner = Vec::new();
        // A PCI host bridge (\_SB.PCI0, PNP0A03) so the guest creates a PCI root bus and its firmware
        // driver can obtain the bus I/O+MMIO windows from _CRS. This must be emitted whenever the
        // machine HAS a PCI bus (ecam present), even with no virtio-mmio devices - the pc machine
        // passes an empty mmio list but still needs PCI0, or PCI enumeration deadloops.
        if let Some(e) = ecam.as_ref() {
            let pirq = e.pirq;
            if pirq.is_some() {
                // `_PIC`/PICF live at the root scope, LNK/GSI devices in \_SB next to PCI0.
                inner.extend_from_slice(&aml_pirq_sb_devices(pirq.unwrap()));
            }
            inner.extend_from_slice(&aml_pci_host_bridge(e, pci_irqs, flags.eisa_hid, pirq, flags.smc));
        }
        // qemu-verbatim \_SB.CPUS processor-container (ACPI0010) + PNP0A06 CPLK present bitmap,
        // so macOS's AppleACPICPU registers CPUs and brings up APs.
        if flags.cpus {
            // BOTH halves of qemu's CPU hotplug AML: the PNP0A06 resource device \_SB.PCI0.PRES
            // (CPLK present bitmap at 0x0cd8) AND the \_SB.CPUS ACPI0010 container whose CSTA reads
            // it. Emitting only CPUS left CSTA referencing a missing PRES.CPLK, so Windows saw
            // only the BSP (NUMBER_OF_PROCESSORS=1 -> "processor needs two or more cores").
            inner.extend_from_slice(&aml_cpu_pres_qemu());
            inner.extend_from_slice(&aml_cpus_qemu());
        }
        for d in mmio {
            inner.extend_from_slice(&aml_virtio_dev(d));
        }
        // TPM 2.0 TIS at 0xFED40000 (qemu tpm-tis default), when machine.tpm is set.
        if tpm {
            inner.extend_from_slice(&aml_tpm(0xFED4_0000, 0x1000, 8));
        }
        // COM1 16550A UART (PNP0501). For the pc/PCI machine it is nested under PCI0.LPCB (see
        // aml_lpc_with_serial) so FreeBSD's acpi_io_range accepts its _CRS; for the microvm (no PCI
        // host bridge) keep a direct \_SB.COM1 so Linux's serial8250 still finds /dev/ttyS0.
        if ecam.is_none() {
            inner.extend_from_slice(&aml_serial());
        }
        // Fixed-feature power button (PNP0C0C), matching qemu microvm's acpi_dsdt_add_power_button.
        // Only meaningful for the microvm machine (pc gets a real LPC/PM); harmless elsewhere and keeps
        // the DSDT shape close to the reference.
        inner.extend_from_slice(&aml_power_button());
        // ACPI Generic Event Device (ACPI0013): qemu microvm's hw-reduced ACPI power/reset path. Emit it
        // for the microvm shape (virtio-mmio present, no PCI host bridge) to match qemu's default
        // microvm, where poweroff/reset flow through the GED rather than a PM1 block.
        if ecam.is_none() && !mmio.is_empty() {
            inner.extend_from_slice(&aml_ged(9)); // GED_MMIO_IRQ = 9
        }
        let mut scope = Vec::new();
        scope.push(0x10); // ScopeOp
        let content_len = 5 /* NameString "\_SB_" */ + inner.len();
        scope.extend_from_slice(&aml_pkg_length(content_len));
        scope.extend_from_slice(&[0x5C, 0x5F, 0x53, 0x42, 0x5F]); // '\' '_' 'S' 'B' '_'
        scope.extend_from_slice(&inner);
        dsdt_body.extend_from_slice(&scope);
        // Root-scope PICF + _PIC when the PIRQ model is active (qemu q35 emits the same pair).
        if ecam.as_ref().and_then(|e| e.pirq).is_some() {
            dsdt_body.extend_from_slice(&aml_pic_model());
        }
        // Root \_S5 package (clean ACPI S5 poweroff), as qemu microvm emits.
        dsdt_body.extend_from_slice(&aml_s5());
    }
    let dsdt_tbl = table(b"DSDT", &oem_id, b"EASYEMDS", 1, &dsdt_body);

    // Lay out XSDT -> FADT -> MADT -> DSDT -> [MCFG].
    // The DSDT is NOT listed in the RSDT/XSDT. It is reachable ONLY through the FADT Dsdt/X_Dsdt
    // pointer, exactly as qemu builds it (hw/i386/acpi-build.c adds FADT, MADT, ... to the RSDT but
    // never the DSDT/FACS). MEASURED: listing the DSDT *also* in the XSDT made Linux's ACPICA install
    // it twice; acpi_tb_load_namespace() then failed with AE_NO_ACPI_TABLES, the whole ACPI namespace
    // (including PCI0 and its _PRT) never loaded, `pnp: PnP ACPI: found 0 devices`, and every PCI INTx
    // device got irq 0 -> "can't derive routing for PCI INT A" -> virtio_find_vqs() returned before
    // touching any queue ("failed to find virt queues"). EDK2's QemuFwCfgAcpiPlatform likewise reaches
    // the DSDT via the FADT pointer, so UEFI boots are also correct with this layout.
    let n_xsdt = if ecam.is_some() { 3 } else { 2 }; // FADT, MADT [, MCFG]  (DSDT is via FADT only)
    // HPET is additionally listed in the XSDT for the PC machine (pm_tmr set); reserve one more slot so
    // every table address below is laid out after the final XSDT length.
    let n_xsdt = n_xsdt + if pm_tmr.is_some() { 1 } else { 0 };
    let n_xsdt = n_xsdt + if viot.is_some() { 1 } else { 0 };
    let xsdt_len = 36 + 8 * n_xsdt;
    // A legacy 32-bit RSDT with the same table list (4-byte pointers). Redox's ACPI parser reads only
    // the RSDT, so we publish one alongside the XSDT. Laid out right after the XSDT.
    let rsdt_len = 36 + 4 * n_xsdt;
    let rsdt_addr = tables_base + xsdt_len as u64;
    let fadt_addr = tables_base + (xsdt_len + rsdt_len) as u64;
    // FADT is a fixed 276 bytes (36 header + 240 body).
    let fadt_total = 276usize;
    let madt_addr = fadt_addr + fadt_total as u64;
    let madt_len = madt_tbl.len() as u64;
    let dsdt_addr = madt_addr + madt_len;

    // ---- FACS (Firmware ACPI Control Structure) ----
    // qemu q35 always publishes a FACS and points the FADT FIRMWARE_CTRL/X_FIRMWARE_CTRL at it.
    // MEASURED (Windows 10 HAL): with no FACS the HAL's ACPI power/NVS path (pmsleep.c) fails its
    // non-volatile-data check and bugchecks 0x5C HAL_INITIALIZATION_FAILED (Arg1=0x8200,
    // Arg2=STATUS_UNSUCCESSFUL). The FACS is a 64-byte structure; at boot only the signature, length,
    // hardware-signature (0) and version are meaningful; the OS fills the rest. Lay it out right after
    // the DSDT so the FADT below can point at it.
    let facs_addr = dsdt_addr + dsdt_tbl.len() as u64;
    let mut facs = vec![0u8; 64];
    facs[0..4].copy_from_slice(b"FACS");
    facs[4..8].copy_from_slice(&64u32.to_le_bytes()); // length
    // HardwareSignature (offset 8) = 0: firmware does not need to reinit hardware on resume.
    facs[12..16].copy_from_slice(&0u32.to_le_bytes()); // FIRMWARE_WAKING_VECTOR
    facs[16..20].copy_from_slice(&0u32.to_le_bytes()); // GLOBAL_LOCK
    facs[20..24].copy_from_slice(&0u32.to_le_bytes()); // FLAGS
    facs[24..32].copy_from_slice(&0u64.to_le_bytes()); // X_FIRMWARE_WAKING_VECTOR
    facs[32..40].copy_from_slice(&0u64.to_le_bytes()); // X_GLOBAL_LOCK
    facs[40] = 2; // VERSION (current FACS version)

    let fadt_tbl = build_fadt(&oem_id, dsdt_addr as u32, facs_addr as u32, pm_tmr);
    // ---- MCFG (PCI ECAM), if a PCI host bridge is present ----
    let mcfg_tbl: Option<Vec<u8>> = ecam.as_ref().map(|e| {
        // struct acpi_mcfg_allocation (16 bytes): base u64, segment u16, bus_start u8, bus_end u8,
        // reserved u32. One allocation for bus 0..bus_end.
        let mut body = Vec::new();
        // ACPI MCFG: 8 reserved bytes BEFORE the first allocation (after the 36-byte SDT header).
        body.extend_from_slice(&[0u8; 8]);
        body.extend_from_slice(&e.base.to_le_bytes());
        body.extend_from_slice(&0u16.to_le_bytes()); // PCI segment group
        body.push(0); // bus start
        body.push(e.bus_end); // bus end
        body.extend_from_slice(&0u32.to_le_bytes()); // reserved
        table(b"MCFG", &oem_id, b"EASYEMCF", 1, &body)
    });
    let mcfg_addr = facs_addr + facs.len() as u64;
    let _ = &mcfg_tbl;

    // ---- HPET (High Precision Event Timer) ACPI table + FADT HPET_BLK pointer, matching qemu q35.
    // MEASURED: qemu's q35 ACPI exposes an HPET table at 0xFED00000 and the FADT points to it; both
    // the Windows 10 HAL and Linux pick/fall back to HPET as a clocksource/clockevent. easy-hypervisor
    // shipped none, so a guest that programs HPET could stall in timer/HAL init. Only for the PC
    // machine (pm_tmr set). WAET ("Windows ACPI Emulated Timer") is a small signature-only table that
    // tells Windows the FADT PM timer is reliable (qemu emits it); it is found by signature scan, not
    // listed in the XSDT.
    let hpet_present = pm_tmr.is_some();
    let hpet_tbl: Option<Vec<u8>> = if hpet_present {
        // struct acpi_hpet (ACPI spec, and Linux's struct acpi_hpet): the header is followed DIRECTLY
        // by event_timer_block_id (u32) then the base_address GAS (12 bytes:
        // space_id, bit_width, bit_offset, access_size, address u64). MEASURED (OpenBSD): an earlier
        // version emitted a spurious 4-byte "reserved" word BEFORE timer_block_id, which shifted the
        // GAS by 4 bytes so OpenBSD parsed the HPET base as 0xfed00000<<32 = 0xfed0000000000000 and
        // panicked ("extent_do_alloc_region: region lies outside extent"). There is NO reserved word.
        let mut body = Vec::new();
        body.extend_from_slice(&0x8086_A201u32.to_le_bytes()); // event_timer_block_id (qemu value)
        body.push(0); // GAS space id = system memory
        body.push(0); // bit width
        body.push(0); // bit offset
        body.push(0); // access size
        body.extend_from_slice(&crate::hpet::HPET_BASE.to_le_bytes());
        // ACPI HPET table body after the GAS: hpet_number (u8), minimum_tick (u16), page_protection
        // (u8). Total 36 + 20 = 56 bytes = qemu's HPET table length (0x38). MEASURED (Genode
        // platform -> acpi): with our 52-byte HPET table the acpi component throws
        // `Genode::Mmio<56ul>::Range_violation` ("MMIO range is unexpectedly too small") right after
        // parsing MCFG, which aborts the platform driver - so no PCI enumeration and no VBE
        // re-programming follow. qemu emits 56 bytes; add the 4 missing bytes.
        body.push(0); // hpet_number (0 = first HPET)
        body.extend_from_slice(&0u16.to_le_bytes()); // minimum_tick
        body.push(0); // page_protection
        Some(table(b"HPET", &oem_id, b"EASYEMHP", 1, &body))
    } else {
        None
    };
    let waet_tbl: Option<Vec<u8>> = if hpet_present {
        // WAET: 36-byte header + 4-byte flags; emulate all timers (bit0 = ACPI PM timer, bit1 = HPET).
        let mut body = Vec::new();
        body.extend_from_slice(&0x3u32.to_le_bytes()); // ACPI PM timer + HPET emulated as advertised
        Some(table(b"WAET", &oem_id, b"EASYEMWA", 1, &body))
    } else {
        None
    };
    let hpet_addr = mcfg_addr + mcfg_tbl.as_ref().map_or(0, |m| m.len()) as u64;
    let waet_addr = hpet_addr + hpet_tbl.as_ref().map_or(0, |m| m.len()) as u64;
    let viot_tbl: Option<Vec<u8>> = viot.as_ref().map(|v| build_viot(&oem_id, v));
    let viot_addr = waet_addr + waet_tbl.as_ref().map_or(0, |m| m.len()) as u64;

    // ---- XSDT: 64-bit pointers to every table EXCEPT the DSDT (reached via the FADT pointer). ----
    let mut xsdt_body = Vec::new();
    xsdt_body.extend_from_slice(&fadt_addr.to_le_bytes());
    xsdt_body.extend_from_slice(&madt_addr.to_le_bytes());
    if mcfg_tbl.is_some() {
        xsdt_body.extend_from_slice(&mcfg_addr.to_le_bytes());
    }
    if hpet_tbl.is_some() {
        xsdt_body.extend_from_slice(&hpet_addr.to_le_bytes());
    }
    if viot_tbl.is_some() {
        xsdt_body.extend_from_slice(&viot_addr.to_le_bytes());
    }
    let _ = waet_addr;
    let n_listed = xsdt_body.len() / 8;
    let _ = n_listed;
    let xsdt_tbl = table(b"XSDT", &oem_id, b"EASYEMXS", 1, &xsdt_body);

    // RSDT: same table list as the XSDT, but with 32-bit addresses (legacy parsers, e.g. Redox).
    let mut rsdt_body = Vec::new();
    rsdt_body.extend_from_slice(&(fadt_addr as u32).to_le_bytes());
    rsdt_body.extend_from_slice(&(madt_addr as u32).to_le_bytes());
    if mcfg_tbl.is_some() {
        rsdt_body.extend_from_slice(&(mcfg_addr as u32).to_le_bytes());
    }
    if hpet_tbl.is_some() {
        rsdt_body.extend_from_slice(&(hpet_addr as u32).to_le_bytes());
    }
    if viot_tbl.is_some() {
        rsdt_body.extend_from_slice(&(viot_addr as u32).to_le_bytes());
    }
    let rsdt_tbl = table(b"RSDT", &oem_id, b"EASYEMRS", 1, &rsdt_body);

    let mut tables = Vec::new();
    tables.extend_from_slice(&xsdt_tbl);
    tables.extend_from_slice(&rsdt_tbl);
    tables.extend_from_slice(&fadt_tbl);
    tables.extend_from_slice(&madt_tbl);
    tables.extend_from_slice(&dsdt_tbl);
    tables.extend_from_slice(&facs);
    if let Some(m) = mcfg_tbl {
        tables.extend_from_slice(&m);
    }
    if let Some(h) = hpet_tbl {
        tables.extend_from_slice(&h);
    }
    if let Some(w) = waet_tbl {
        tables.extend_from_slice(&w);
    }
    if let Some(v) = viot_tbl {
        tables.extend_from_slice(&v);
    }

    // GNU Mach/Hurd's userspace acpi translator (like qemu's Hurd) only parses the 32-bit RSDT and
    // fails to read the RSDT when the RSDP is a rev-2 XSDT-only style (it prints the RSDP but never
    // "ACPI: RSDT"). qemu publishes an ACPI-1.0 rev-0 RSDP for Hurd. Emit a real rev-0 (20-byte,
    // RSDT-only) RSDP when EASY_HYPERVISOR_ACPI_V1_RSDP is set; tables stay at their absolute
    // 0x7F000000 base with absolute internal pointers, so NO ADD_POINTER relocation is involved.
    let rsdp = if flags.v1_rsdp {
        build_rsdp_rev0(&oem_id, rsdt_addr)
    } else {
        build_rsdp(&oem_id, rsdt_addr, tables_base)
    };
    BuiltAcpi { rsdp, tables }
}

/// Result of building the qemu-compatible ACPI "table-loader" payload: the tables blob (with
/// *relative* internal pointers), the loader script, and the RSDP (XSDT pointer left for the loader to
/// patch). The pc/UEFI path needs this because OVMF's QemuFwCfgAcpiPlatform installs ACPI ONLY through
/// the etc/table-loader script (Allocate/AddPointer/WritePointer/AddChecksum). Without it OVMF logs
/// "InstallAcpiTables: Not Found", Linux gets no MCFG, prints "PCI: Fatal: No config space access
/// function found" and "PCI: System does not support PCI", so the initramfs never sees the NVMe root
/// disk. See QemuFwCfgAcpi.c (ProcessCmdAllocate/AddPointer/WritePointer/AddChecksum).
pub struct LoaderAcpi {
    /// ect/acpi/tables content: XSDT + FADT + MADT + DSDT + MCFG, with internal pointers holding
    /// OFFSETS relative to the blob start (the loader adds the allocated base).
    pub tables: Vec<u8>,
    /// etc/table-loader content: a sequence of 128-byte QEMU_LOADER_ENTRY commands.
    pub loader: Vec<u8>,
    /// etc/acpi/rsdp content: 36-byte RSDP with the XSDT field zero (patched by WritePointer).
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

/// Minimal SeaBIOS table-loader: ALLOCATE an already-absolute RSDP into FSEGMENT verbatim (no pointer or
/// checksum fixups). Used for guests (GNU Mach/Hurd) whose ACPI scan only looks at the EBDA and
/// 0xE0000..0xFFFFF: SeaBIOS publishes ACPI only via etc/table-loader -> find_acpi_rsdp() over the
/// F-segment. The caller passes an RSDP whose XSDT already points at the absolute tables (0x7F000000),
/// so a plain FSEG copy is sufficient.
pub fn build_rsdp_fseg_loader() -> Vec<u8> {
    let mut loader = Vec::new();
    let mut e = loader_entry(CMD_ALLOCATE);
    put_name(&mut e[4..4 + QEMU_LOADER_FNAME_SIZE], "etc/acpi/rsdp");
    e[4 + QEMU_LOADER_FNAME_SIZE..4 + QEMU_LOADER_FNAME_SIZE + 4]
        .copy_from_slice(&16u32.to_le_bytes());
    e[4 + QEMU_LOADER_FNAME_SIZE + 4] = 2; // ALLOC_FSEG
    loader.extend_from_slice(&e);
    loader
}

/// Build the tables + table-loader + RSDP for the qemu ACPI loader interface.
pub fn build_loader(
    ncpus: u8,
    ioapic_gsi_base: u32,
    mmio: &[MmioDev],
    ecam: Option<Ecam>,
    pm_tmr: Option<u16>,
    pci_irqs: &[(u8, u8, u32)],
    tpm: bool,
    flags: easy_hypervisor_config::AcpiFlags,
) -> LoaderAcpi {
    build_loader_viot(ncpus, ioapic_gsi_base, mmio, ecam, pm_tmr, pci_irqs, tpm, flags, None)
}

/// [`build_loader`] plus an optional VIOT table.
pub fn build_loader_viot(
    ncpus: u8,
    ioapic_gsi_base: u32,
    mmio: &[MmioDev],
    ecam: Option<Ecam>,
    pm_tmr: Option<u16>,
    pci_irqs: &[(u8, u8, u32)],
    tpm: bool,
    flags: easy_hypervisor_config::AcpiFlags,
    viot: Option<Viot>,
) -> LoaderAcpi {
    // Reuse the existing builder but with *relative* internal pointers. We build the tables with
    // absolute addresses, then subtract TABLES_ADDR to turn every internal pointer into a relative
    // offset, then emit AddPointer commands so OVMF re-adds the allocated base.
    let built = build_with_pci_at_viot(
        ncpus,
        ioapic_gsi_base,
        mmio,
        ecam,
        pm_tmr,
        pci_irqs,
        tpm,
        TABLES_ADDR,
        flags,
        viot,
    );
    let mut tables = built.tables;
    // Walk the XSDT: its entries (8-byte, at offset 36..) are absolute table addresses; convert to
    // offsets relative to the blob start (offset 0 = XSDT itself, which is TABLES_ADDR).
    let xsdt_len = {
        // XSDT length field at offset 4.
        u32::from_le_bytes([tables[4], tables[5], tables[6], tables[7]]) as usize
    };
    let mut xsdt_entry_offsets = Vec::new();
    let mut off = 36usize;
    while off + 8 <= xsdt_len {
        let abs = u64::from_le_bytes(tables[off..off + 8].try_into().unwrap());
        let rel = abs.wrapping_sub(TABLES_ADDR);
        tables[off..off + 8].copy_from_slice(&rel.to_le_bytes());
        xsdt_entry_offsets.push(off);
        off += 8;
    }
    // FADT internal DSDT pointers: 32-bit at offset 40, 64-bit X_DSDT at 0x8C. Their absolute value was
    // DSDT's address; convert to relative offset of the DSDT within the blob.
    let fadt_off = find_table(&tables, b"FACP");
    let dsdt_off = find_table(&tables, b"DSDT");
    let facs_off = find_table(&tables, b"FACS");
    let mut fadt_dsdt_fields = Vec::new(); // (offset_in_blob, size)
    if let Some(fo) = fadt_off {
        if dsdt_off.is_some() {
            let p = fo + 40;
            tables[p..p + 4].copy_from_slice(&(dsdt_off.unwrap() as u32).to_le_bytes());
            fadt_dsdt_fields.push((p, 4usize));
            let p64 = fo + 0x8C;
            tables[p64..p64 + 8].copy_from_slice(&(dsdt_off.unwrap() as u64).to_le_bytes());
            fadt_dsdt_fields.push((p64, 8usize));
        }
        // FACS: FIRMWARE_CTRL (32-bit) at FADT table offset 0x24, X_FIRMWARE_CTRL (64-bit) at 0x84.
        if let Some(fa) = facs_off {
            let p = fo + 0x24;
            tables[p..p + 4].copy_from_slice(&(fa as u32).to_le_bytes());
            fadt_dsdt_fields.push((p, 4usize));
            let p64 = fo + 0x84;
            tables[p64..p64 + 8].copy_from_slice(&(fa as u64).to_le_bytes());
            fadt_dsdt_fields.push((p64, 8usize));
        }
    }
    // CRITICAL: zero the checksum byte (offset 9) of every table we will re-checksum via AddChecksum
    // (XSDT and FACP). OVMF's ProcessCmdAddChecksum does `byte = CalculateCheckSum8(range)` WITHOUT
    // clearing the byte first, so a nonzero stale checksum corrupts the result (MEASURED: the FACP
    // kept a bad checksum -> Process2ndPass reported "not found; marking fw_cfg blob as opaque" -> the
    // FADT was never installed -> Linux "Unable to enable ACPI"). qemu emits these with checksum 0.
    for sig in [b"XSDT", b"FACP"] {
        if let Some(toff) = find_table(&tables, sig) {
            tables[toff + 9] = 0;
        }
    }

    // ---- loader script ----
    let mut loader = Vec::new();
    // 1) Allocate etc/acpi/tables (zone high, align 16 - enough; there are no 32-bit-only tables).
    let mut e = loader_entry(CMD_ALLOCATE);
    put_name(&mut e[4..4 + QEMU_LOADER_FNAME_SIZE], "etc/acpi/tables");
    e[4 + QEMU_LOADER_FNAME_SIZE..4 + QEMU_LOADER_FNAME_SIZE + 4]
        .copy_from_slice(&16u32.to_le_bytes()); // Alignment
    e[4 + QEMU_LOADER_FNAME_SIZE + 4] = ALLOC_HIGH; // Zone
    loader.extend_from_slice(&e);
    // 2) AddPointer for each XSDT entry: field holds relative offset -> add tables base.
    for &xo in &xsdt_entry_offsets {
        let mut e = loader_entry(CMD_ADD_POINTER);
        put_name(&mut e[4..4 + QEMU_LOADER_FNAME_SIZE], "etc/acpi/tables"); // PointerFile
        put_name(
            &mut e[4 + QEMU_LOADER_FNAME_SIZE..4 + 2 * QEMU_LOADER_FNAME_SIZE],
            "etc/acpi/tables",
        ); // PointeeFile
        let po = 4 + 2 * QEMU_LOADER_FNAME_SIZE;
        e[po..po + 4].copy_from_slice(&(xo as u32).to_le_bytes()); // PointerOffset
        e[po + 4] = 8; // PointerSize
        loader.extend_from_slice(&e);
    }
    // 3) AddPointer for FADT DSDT / X_DSDT fields.
    for &(foff, fsize) in &fadt_dsdt_fields {
        let mut e = loader_entry(CMD_ADD_POINTER);
        put_name(&mut e[4..4 + QEMU_LOADER_FNAME_SIZE], "etc/acpi/tables");
        put_name(
            &mut e[4 + QEMU_LOADER_FNAME_SIZE..4 + 2 * QEMU_LOADER_FNAME_SIZE],
            "etc/acpi/tables",
        );
        let po = 4 + 2 * QEMU_LOADER_FNAME_SIZE;
        e[po..po + 4].copy_from_slice(&(foff as u32).to_le_bytes());
        e[po + 4] = fsize as u8;
        loader.extend_from_slice(&e);
    }
    // 4) AddChecksum for each table that had pointers patched (XSDT and FADT). Checksum byte is at
    //    table offset 9; compute over the whole table [start..start+len).
    for sig in [b"XSDT", b"FACP"] {
        if let Some(toff) = find_table(&tables, sig) {
            let tlen = u32::from_le_bytes(tables[toff + 4..toff + 8].try_into().unwrap()) as u32;
            let mut e = loader_entry(CMD_ADD_CHECKSUM);
            put_name(&mut e[4..4 + QEMU_LOADER_FNAME_SIZE], "etc/acpi/tables");
            let p = 4 + QEMU_LOADER_FNAME_SIZE;
            e[p..p + 4].copy_from_slice(&((toff + 9) as u32).to_le_bytes()); // ResultOffset
            e[p + 4..p + 8].copy_from_slice(&(toff as u32).to_le_bytes()); // Start
            e[p + 8..p + 12].copy_from_slice(&tlen.to_le_bytes()); // Length
            loader.extend_from_slice(&e);
        }
    }
    // 5) WritePointer: patch etc/acpi/rsdp's XSDT address (offset 24, 8 bytes) to the tables base +
    //    offset of the XSDT (0, since XSDT is first in the blob).
    {
        let mut e = loader_entry(CMD_WRITE_POINTER);
        put_name(&mut e[4..4 + QEMU_LOADER_FNAME_SIZE], "etc/acpi/rsdp"); // PointerFile
        put_name(
            &mut e[4 + QEMU_LOADER_FNAME_SIZE..4 + 2 * QEMU_LOADER_FNAME_SIZE],
            "etc/acpi/tables",
        ); // PointeeFile
        let p = 4 + 2 * QEMU_LOADER_FNAME_SIZE;
        e[p..p + 4].copy_from_slice(&24u32.to_le_bytes()); // PointerOffset (RSDP XSDT field)
        e[p + 4..p + 8].copy_from_slice(&0u32.to_le_bytes()); // PointeeOffset (XSDT at blob offset 0)
        e[p + 8] = 8; // PointerSize
        loader.extend_from_slice(&e);
    }

    // RSDP with XSDT field zero (WritePointer fills it), checksums left as-is: OVMF/kernel recompute
    // or tolerate; the v1 checksum covers only bytes 0..20 which we keep valid.
    let mut rsdp = build_rsdp(&*b"EASYEM", 0, 0);
    let _ = &mut rsdp;

    LoaderAcpi {
        tables,
        loader,
        rsdp,
    }
}

/// Find a table by its 4-byte signature in a concatenated table blob; returns its byte offset.
fn find_table(blob: &[u8], sig: &[u8; 4]) -> Option<usize> {
    let mut off = 0usize;
    while off + 36 <= blob.len() {
        if &blob[off..off + 4] == sig {
            return Some(off);
        }
        let len = u32::from_le_bytes(blob[off + 4..off + 8].try_into().ok()?) as usize;
        if len < 36 {
            return None;
        }
        off += len;
    }
    None
}

/// FADT: a hardware-reduced table. The FADT is 276 bytes total (36 header + 240 body) in ACPI 6.x;
/// the DSDT address is at table offset 40 (0x28) and the Flags at 0x70. We zero everything else, which
/// is correct for hardware-reduced ACPI (the PM blocks are ignored).
fn build_fadt(oem_id: &[u8; 6], dsdt_addr: u32, facs_addr: u32, pm_tmr: Option<u16>) -> Vec<u8> {
    let mut b = vec![0u8; 240]; // body
                                // DSDT (32-bit) at table offset 40, AND X_DSDT (64-bit) at table offset 0x8C. MEASURED: an ACPI 6.x
                                // FADT makes the kernel prefer X_DSDT; leaving it 0 while only DSDT is set meant the DSDT was never
                                // found, so PnP saw 0 devices. We set both.
    b[40 - 36..44 - 36].copy_from_slice(&dsdt_addr.to_le_bytes());
    let x_dsdt_off = 0x8C - 36;
    b[x_dsdt_off..x_dsdt_off + 8].copy_from_slice(&(dsdt_addr as u64).to_le_bytes());
    // FIRMWARE_CTRL (32-bit) at table offset 0x24, X_FIRMWARE_CTRL (64-bit) at 0x84: point at the FACS.
    // MEASURED (Windows 10 HAL): the ACPI power/NVS path bugchecks 0x5C HAL_INITIALIZATION_FAILED when
    // no FACS is published; qemu q35 always provides one.
    b[0x24 - 36..0x28 - 36].copy_from_slice(&facs_addr.to_le_bytes());
    let x_facs_off = 0x84 - 36;
    b[x_facs_off..x_facs_off + 8].copy_from_slice(&(facs_addr as u64).to_le_bytes());
    let flags_off = 0x70 - 36; // table offset 0x70 -> body offset 0x4C
    match pm_tmr {
        // The `pc` machine: a FULL (non hardware-reduced) ACPI with a PM timer at `pm_tmr`. OVMF's
        // AcpiTimerLib reads PM_TMR_BLK for its microsecond delay; with HW_REDUCED (PM_TMR_BLK=0) OVMF
        // fell back to reading port 0 and hung. Provide PM1a_EVT/CNT and PM_TMR so it has a real clock.
        Some(port) => {
            // PM1a_EVT_BLK (table 0x38), PM1a_CNT_BLK (0x40), PM_TMR_BLK (0x4C), GPE0_BLK (0x50).
            b[0x38 - 36..0x3C - 36].copy_from_slice(&0x600u32.to_le_bytes()); // PM1a_EVT
            b[0x40 - 36..0x44 - 36].copy_from_slice(&0x604u32.to_le_bytes()); // PM1a_CNT
            b[0x4C - 36..0x50 - 36].copy_from_slice(&(port as u32).to_le_bytes()); // PM_TMR
            b[0x50 - 36..0x54 - 36].copy_from_slice(&0x620u32.to_le_bytes()); // GPE0
                                                                              // Lengths (table offsets): PM1_EVT_LEN 0x58=4, PM1_CNT_LEN 0x59=2, PM_TMR_LEN 0x5B=4,
                                                                              // GPE0_LEN 0x5C=4.
            b[0x58 - 36] = 4;
            b[0x59 - 36] = 2;
            b[0x5B - 36] = 4;
            b[0x5C - 36] = 4;
            // Extended (ACPI 2.0+) GENERIC ADDRESS STRUCTURE copies of the PM blocks. Linux prefers
            // these when present; leaving them zero made acpi_enable() write/read the wrong place and
            // report "AcpiEnable failed" -> "ACPI: Unable to enable ACPI" -> no MCFG -> no PCI.
            // GAS = space_id(1)=1(I/O), bit_width(1), bit_offset(1)=0, access_size(1)=0, address(8).
            let gas = |b: &mut [u8], off: usize, bits: u8, addr: u64| {
                b[off - 36] = 1; // AddressSpaceId = I/O
                b[off - 36 + 1] = bits; // RegisterBitWidth
                b[off - 36 + 2] = 0; // RegisterBitOffset
                b[off - 36 + 3] = 0; // AccessSize
                b[off - 36 + 4..off - 36 + 12].copy_from_slice(&addr.to_le_bytes());
            };
            gas(&mut b, 0x94, (4 * 8) as u8, 0x600); // X_PM1a_EVT_BLK
            gas(&mut b, 0xAC, (2 * 8) as u8, 0x604); // X_PM1a_CNT_BLK
            gas(&mut b, 0xD0, (4 * 8) as u8, port as u64); // X_PM_TMR_BLK
            gas(&mut b, 0xDC, (4 * 8) as u8, 0x620); // X_GPE0_BLK
                                                     // SMI command port + enable/disable values (qemu models port 0xB2): Linux's acpi_enable()
                                                     // writes ACPI_ENABLE (0xF1) to SMI_CMD and then polls PM1_CNT for SCI_EN. We model 0xB2 to
                                                     // set SCI_EN on the enable command. Table offsets: SMI_CMD 0x30, ACPI_ENABLE 0x34,
                                                     // ACPI_DISABLE 0x35.
            b[0x30 - 36..0x34 - 36].copy_from_slice(&0xB2u32.to_le_bytes()); // SMI_CMD
            b[0x34 - 36] = 0xF1; // ACPI_ENABLE
            b[0x35 - 36] = 0xF0; // ACPI_DISABLE
            // MEASURED (Windows 10 HAL, pmregs.c): the HAL rejects a FADT whose SCI_INT is 0 and whose
            // power-management fields are zeroed; it bugchecks 0x5C HAL_INITIALIZATION_FAILED with the
            // fault attributed to acpi\pmregs.c. Match qemu q35 (ICH9) exactly for the fields the HAL
            // validates:
            //   SCI_INT (table 0x2E) = 9          (qemu q35 SCI GSI)
            //   INT_MODEL (0x25)     = 1          (Multiple APIC) -- ACPI 1.0 field, reserved in 2.0+
            //   RTC_CENTURY (0x6C)   = 0x32       (CMOS century register index)
            //   P_LVL2/3_LAT (0x60/0x62) = 0xFFF  (C2/C3 not supported)
            //   RESET_REG (0x74 GAS) = I/O 0xCF9, RESET_VALUE 0x0F, + RESET_REG_SUP flag
            b[0x2E - 36..0x30 - 36].copy_from_slice(&9u16.to_le_bytes()); // SCI_INT
            b[0x2C - 36] = 1; // INT_MODEL = Multiple APIC (ACPI 1.0 field; reserved 2.0+)
            b[0x6C - 36] = 0x32; // CENTURY
            // IAPC_BOOT_ARCH (table 0x6D, 2 bytes): bit1 = 8042 keyboard controller present.
            b[0x6D - 36..0x6F - 36].copy_from_slice(&2u16.to_le_bytes());
            b[0x60 - 36..0x62 - 36].copy_from_slice(&0x0FFFu16.to_le_bytes()); // P_LVL2_LAT
            b[0x62 - 36..0x64 - 36].copy_from_slice(&0x0FFFu16.to_le_bytes()); // P_LVL3_LAT
            // RESET_REG: Generic Address Structure at table offset 0x74 (I/O space, 1 byte, port 0xCF9).
            {
                let r = 0x74 - 36;
                b[r] = 1; // AddressSpaceId = I/O
                b[r + 1] = 8; // RegisterBitWidth
                b[r + 2] = 0; // RegisterBitOffset
                b[r + 3] = 0; // AccessSize
                b[r + 4..r + 12].copy_from_slice(&0xCF9u64.to_le_bytes());
                b[0x74 - 36 + 12] = 0x0F; // RESET_VALUE
            }
            // Flags: NOT hardware-reduced (so OVMF uses the PM timer). Set WBINVD (bit 0), PROC_C1
            // (bit 1), SLP_BUTTON (bit 2), RTC_S4 (bit 5), USE_PLATFORM_CLOCK (bit 6), RESET_REG_SUP
            // (bit 10) — qemu q35's set minus FORCE_APIC_CLUSTER_MODEL.
            let flags: u32 = (1 << 0) | (1 << 1) | (1 << 2) | (1 << 5) | (1 << 6) | (1 << 10);
            b[flags_off..flags_off + 4].copy_from_slice(&flags.to_le_bytes());
        }
        None => {
            let hw_reduced: u32 = 1 << 20; // HW_REDUCED_ACPI
            b[flags_off..flags_off + 4].copy_from_slice(&hw_reduced.to_le_bytes());
        }
    }
    // REVISION 3 (ACPI 2.0), matching qemu q35/ICH9. MEASURED (Windows 10 HAL): a rev-6 FADT must
    // also carry valid SLEEP_CONTROL_REG / SLEEP_STATUS_REG GAS entries (table >= 0x114); ours were
    // zero, and the HAL's ACPI PM-register parser (pmregs.c) rejects it and bugchecks 0x5C
    // HAL_INITIALIZATION_FAILED. Rev 3 ends at X_GPE1_BLK (276-byte table) which is what we emit, and
    // it still carries X_DSDT so the kernel prefers it. This is exactly qemu q35's FADT revision.
    table(b"FACP", oem_id, b"EASYEMFT", 3, &b)
}

/// ACPI 1.0 (rev 0) RSDP: exactly 20 bytes, RSDT pointer only, no length/XSDT/extended-checksum
/// fields. This is the shape qemu emits for its Hurd guest and what GNU Mach's userspace acpi
/// translator expects (a rev-2 RSDP made it print the RSDP then fail to read the RSDT). The RSDT
/// pointer is the ABSOLUTE address of our RSDT (tables_base + xsdt_len), so no relocation is needed.
fn build_rsdp_rev0(oem_id: &[u8; 6], rsdt_addr: u64) -> Vec<u8> {
    let mut r = Vec::with_capacity(20);
    r.extend_from_slice(b"RSD PTR ");
    r.push(0); // checksum placeholder
    r.extend_from_slice(oem_id);
    r.push(0); // revision 0 (ACPI 1.0)
    r.extend_from_slice(&(rsdt_addr as u32).to_le_bytes());
    let sum: u8 = r.iter().fold(0u8, |a, b| a.wrapping_add(*b));
    r[8] = (!sum).wrapping_add(1);
    r
}

fn build_rsdp(oem_id: &[u8; 6], rsdt_addr: u64, xsdt_addr: u64) -> Vec<u8> {
    let mut r = Vec::with_capacity(36);
    r.extend_from_slice(b"RSD PTR ");
    r.push(0); // checksum (v1) placeholder
    r.extend_from_slice(oem_id);
    r.push(2); // revision 2 (ACPI 2.0+, has XSDT)
    // RSDT pointer. A legacy 32-bit RSDT (4-byte table pointers) is what older ACPI parsers read;
    // MEASURED: Redox OS's acpi crate walks the RSDT only and never looks at the XSDT, so with this
    // field left 0 it reported "no MADT found" and could not bring up SMP/timers. qemu always emits
    // BOTH an RSDT and an XSDT; we now do too (see build_with_pci_at). 0 means "no RSDT" (kept only
    // for the UEFI table-loader path, which allocates tables later and fills the pointer via AddPointer).
    r.extend_from_slice(&(rsdt_addr as u32).to_le_bytes());
    r.extend_from_slice(&36u32.to_le_bytes()); // length
    r.extend_from_slice(&xsdt_addr.to_le_bytes());
    // extended checksum placeholder
    r.push(0);
    r.extend_from_slice(&[0u8; 3]);
    // v1 checksum over first 20 bytes into byte 8
    let sum1: u8 = r[0..20].iter().fold(0u8, |a, b| a.wrapping_add(*b));
    r[8] = (!sum1).wrapping_add(1);
    // extended checksum over all 36 bytes into byte 32
    let sum2: u8 = r.iter().fold(0u8, |a, b| a.wrapping_add(*b));
    r[32] = (!sum2).wrapping_add(1);
    r
}

#[cfg(test)]
mod acpi_tests { include!("acpi_tests.rs"); }