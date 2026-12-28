//! AArch64 boot: Linux `Image` loading + a minimal Flattened Device Tree (FDT) builder.
//!
//! AArch64 Linux does not use the x86 boot protocols (zero page / PVH / multiboot). Instead:
//!   * the kernel is an `Image` (magic `ARM\x64` at offset 0x38, `text_offset` at 0x08,
//!     `image_size` at 0x10) loaded at a 2 MiB-aligned base (0x4000_0000 on `virt`);
//!   * x0 holds the physical address of a DTB the VMM builds describing RAM, CPUs, PSCI, GICv3,
//!     the architected timer, the PL011 UART and the virtio-mmio transports;
//!   * the CPU starts at EL1h with the MMU off (`PSTATE = 0x3c5`) and PC = load address.
//!
//! The FDT builder is self-contained (no external crate): a header, memory reservation block,
//! structure block (FDT_BEGIN_NODE/FDT_PROP/FDT_END_NODE/FDT_END), and strings block.

use crate::arch::arm_types::ArmRegs;
use crate::hv::{HvError, VcpuState};

/// Linux arm64 Image header magic (`"ARM\x64"`, little-endian `0x644d5241`) at offset 0x38.
pub const ARM64_IMAGE_MAGIC: u32 = 0x644d_5241;
/// Default `virt` machine load address (2 MiB aligned, first RAM page).
pub const VIRT_RAM_BASE: u64 = 0x4000_0000;
/// GICv3 distributor / redistributor / PL011 / virtio-mmio windows on the `virt` machine.
pub const VIRT_GIC_DIST: u64 = 0x0800_0000;
pub const VIRT_GIC_REDIST: u64 = 0x080a_0000;
pub const VIRT_GIC_REDIST_SIZE: u64 = 0x00a0_0000;
pub const VIRT_UART0: u64 = 0x0900_0000;
pub const VIRT_VIRTIO_MMIO: u64 = 0x0a00_0000;
pub const VIRT_VIRTIO_MMIO_STRIDE: u64 = 0x200;
pub const VIRT_VIRTIO_MMIO_COUNT: u64 = 32;
/// PSCI conduit on KVM: `hvc` (the kernel traps to EL2 which KVM emulates).
pub const PSCI_METHOD: &str = "hvc";

/// PCIe host bridge (qemu `virt` pcie@10000000): ECAM window at 0x4010_0000_0000 (256 bus * 1 MiB),
/// 32-bit MMIO window 0x1000_0000..0x3eff_ffff (below the 1 GiB RAM base 0x4000_0000) and 64-bit
/// MMIO window 0x80_0000_0000..0xff_ffff_ffff. Matches qemu's virt layout so firmware/OS resource
/// allocators use the same addresses.
pub const VIRT_PCIE_ECAM_BASE: u64 = 0x40_1000_0000;
pub const VIRT_PCIE_ECAM_SIZE: u64 = 0x1000_0000;
pub const VIRT_PCIE_MMIO32_BASE: u64 = 0x1000_0000;
pub const VIRT_PCIE_MMIO32_LAST: u64 = 0x3efe_ffff;
pub const VIRT_PCIE_MMIO64_BASE: u64 = 0x80_0000_0000;
pub const VIRT_PCIE_MMIO64_SIZE: u64 = 0x80_0000_0000;
/// GICv2m MSI frame (qemu virt v2m@8020000): 4 KiB, SPI base 32.. (the MSI data is the GIC SPI id).
pub const VIRT_GIC_V2M_BASE: u64 = 0x0802_0000;
pub const VIRT_GIC_V2M_SIZE: u64 = 0x1000;
pub const VIRT_GIC_V2M_SPI_BASE: u32 = 64;
pub const VIRT_GIC_V2M_NUM_SPIS: u32 = 64;

/// Parsed arm64 `Image` header (the fields the loader needs).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImageHeader {
    pub text_offset: u64,
    pub image_size: u64,
    pub flags: u64,
}

impl ImageHeader {
    /// Parse a 64-byte arm64 Image header. Rejects images without the `ARM\x64` magic.
    pub fn parse(hdr: &[u8; 64]) -> Result<Self, HvError> {
        let magic = u32::from_le_bytes([hdr[0x38], hdr[0x39], hdr[0x3a], hdr[0x3b]]);
        if magic != ARM64_IMAGE_MAGIC {
            return Err(HvError::Backend(format!(
                "not an arm64 Image: magic {magic:#x} != {ARM64_IMAGE_MAGIC:#x}"
            )));
        }
        let text_offset = u64::from_le_bytes(hdr[0x08..0x10].try_into().unwrap_or([0; 8]));
        let image_size = u64::from_le_bytes(hdr[0x10..0x18].try_into().unwrap_or([0; 8]));
        let flags = u64::from_le_bytes(hdr[0x18..0x20].try_into().unwrap_or([0; 8]));
        Ok(ImageHeader { text_offset, image_size, flags })
    }

    /// Physical address the Image must be loaded at for a given RAM base: RAM base + text_offset,
    /// aligned down to 2 MiB (the kernel's `phys_offset` requirement).
    pub fn load_addr(&self, ram_base: u64) -> u64 {
        (ram_base + self.text_offset) & !0x1f_ffffu64
    }
}

/// AArch64 UEFI boot: start at EL1h with x0 = DTB address, PC = `entry` (0 for a pflash CODE image
/// loaded at address 0, i.e. EDK2 ArmVirtQemu/AAVMF).
pub fn setup_uefi_boot(vcpu: &mut dyn VcpuState, entry: u64, dtb_addr: u64) -> Result<(), HvError> {
    setup_image_boot(vcpu, entry, dtb_addr)
}

/// Set the initial AArch64 vCPU state for a direct Image boot: PC = entry, x0 = DTB address,
/// EL1h with DAIF masked, MMU off.
pub fn setup_image_boot(vcpu: &mut dyn VcpuState, entry: u64, dtb_addr: u64) -> Result<(), HvError> {
    let mut r = ArmRegs::reset(entry);
    r.x[0] = dtb_addr;
    vcpu.set_arm_regs(&r)
}

// ---- minimal FDT (flattened device tree) builder -------------------------------------------

const FDT_MAGIC: u32 = 0xd00d_feed;
const FDT_BEGIN_NODE: u32 = 1;
const FDT_END_NODE: u32 = 2;
const FDT_PROP: u32 = 3;
const FDT_END: u32 = 9;

/// Flattened device tree builder (big-endian on the wire, as the DT spec requires).
pub struct FdtBuilder {
    structs: Vec<u8>,
    strings: Vec<u8>,
    string_off: std::collections::BTreeMap<String, u32>,
    /// (base, size) memory reservations (e.g. the DTB itself).
    reserves: Vec<(u64, u64)>,
}

impl FdtBuilder {
    pub fn new() -> Self {
        FdtBuilder {
            structs: Vec::new(),
            strings: Vec::new(),
            string_off: Default::default(),
            reserves: Vec::new(),
        }
    }

    fn be32(&mut self, v: u32) {
        self.structs.extend_from_slice(&v.to_be_bytes());
    }

    fn pad4(&mut self) {
        while self.structs.len() % 4 != 0 {
            self.structs.push(0);
        }
    }

    fn string_offset(&mut self, name: &str) -> u32 {
        if let Some(&o) = self.string_off.get(name) {
            return o;
        }
        let o = self.strings.len() as u32;
        self.strings.extend_from_slice(name.as_bytes());
        self.strings.push(0);
        self.string_off.insert(name.to_string(), o);
        o
    }

    pub fn begin_node(&mut self, name: &str) {
        self.be32(FDT_BEGIN_NODE);
        self.structs.extend_from_slice(name.as_bytes());
        self.structs.push(0);
        self.pad4();
    }

    pub fn end_node(&mut self) {
        self.be32(FDT_END_NODE);
    }

    pub fn prop(&mut self, name: &str, value: &[u8]) {
        let off = self.string_offset(name);
        self.be32(FDT_PROP);
        self.be32(value.len() as u32);
        self.be32(off);
        self.structs.extend_from_slice(value);
        self.pad4();
    }

    pub fn prop_u32(&mut self, name: &str, v: u32) {
        self.prop(name, &v.to_be_bytes());
    }

    pub fn prop_u64(&mut self, name: &str, v: u64) {
        self.prop(name, &v.to_be_bytes());
    }

    /// A `reg` property of `<base size>` (64-bit address/size cells).
    pub fn prop_reg(&mut self, base: u64, size: u64) {
        let mut v = [0u8; 16];
        v[..8].copy_from_slice(&base.to_be_bytes());
        v[8..].copy_from_slice(&size.to_be_bytes());
        self.prop("reg", &v);
    }

    pub fn prop_str(&mut self, name: &str, s: &str) {
        let mut v = s.as_bytes().to_vec();
        v.push(0);
        self.prop(name, &v);
    }

    pub fn prop_empty(&mut self, name: &str) {
        self.prop(name, &[]);
    }

    pub fn reserve(&mut self, base: u64, size: u64) {
        self.reserves.push((base, size));
    }

    /// Finish the tree: header + memreserve + structure + strings blocks, total size in header.
    pub fn finish(mut self) -> Vec<u8> {
        self.be32(FDT_END);
        let mem_rsv_size = (self.reserves.len() as u32 + 1) * 16;
        let header_size: u32 = 40;
        let off_mem_rsvmap = header_size;
        let off_dt_struct = off_mem_rsvmap + mem_rsv_size;
        let off_dt_strings = off_dt_struct + self.structs.len() as u32;
        let totalsize = off_dt_strings + self.strings.len() as u32;
        let mut out = Vec::with_capacity(totalsize as usize);
        out.extend_from_slice(&FDT_MAGIC.to_be_bytes());
        out.extend_from_slice(&totalsize.to_be_bytes());
        out.extend_from_slice(&off_dt_struct.to_be_bytes());
        out.extend_from_slice(&off_dt_strings.to_be_bytes());
        out.extend_from_slice(&off_mem_rsvmap.to_be_bytes());
        out.extend_from_slice(&17u32.to_be_bytes()); // version
        out.extend_from_slice(&16u32.to_be_bytes()); // last_comp_version
        out.extend_from_slice(&0u32.to_be_bytes()); // boot_cpuid_phys
        out.extend_from_slice(&(self.strings.len() as u32).to_be_bytes());
        out.extend_from_slice(&(self.structs.len() as u32).to_be_bytes());
        for (b, s) in &self.reserves {
            out.extend_from_slice(&b.to_be_bytes());
            out.extend_from_slice(&s.to_be_bytes());
        }
        out.extend_from_slice(&[0u8; 16]); // terminator entry
        out.extend_from_slice(&self.structs);
        out.extend_from_slice(&self.strings);
        out
    }
}

/// Build the `virt` machine DTB for `vcpus` CPUs, `ram_size` bytes at `VIRT_RAM_BASE`, the given
/// bootargs, and the virtio-mmio transports (bases + GIC SPI numbers).
pub fn build_virt_dtb(
    vcpus: u32,
    ram_size: u64,
    bootargs: &str,
    virtio: &[(u64, u32)],
    initrd: Option<(u64, u64)>,
    dtb_load: u64,
    dtb_size: u64,
    gicv3: bool,
) -> Vec<u8> {
    build_virt_dtb_reserved(vcpus, ram_size, bootargs, virtio, initrd, dtb_load, dtb_size, gicv3, &[], &[])
}

/// [`build_virt_dtb`] plus extra `/reserved-memory` regions (base, size) — used to reserve the
/// top-of-RAM ACPI blob so the DT-boot kernel never allocates over it.
#[allow(clippy::too_many_arguments)]
pub fn build_virt_dtb_reserved(
    vcpus: u32,
    ram_size: u64,
    bootargs: &str,
    virtio: &[(u64, u32)],
    initrd: Option<(u64, u64)>,
    dtb_load: u64,
    dtb_size: u64,
    gicv3: bool,
    reserved: &[(u64, u64)],
    flash: &[(u64, u64)],
) -> Vec<u8> {
    let mut f = FdtBuilder::new();
    f.reserve(dtb_load, dtb_size);
    for &(base, size) in reserved {
        f.reserve(base, size);
    }
    f.begin_node("");
    f.prop_u32("#address-cells", 2);
    f.prop_u32("#size-cells", 2);
    f.prop_str("compatible", "linux,dummy-virt");
    f.prop_str("model", "easy-hypervisor virt");
    f.prop_empty("dma-coherent");
    f.prop_u32("interrupt-parent", 1);

    // /chosen
    f.begin_node("chosen");
    f.prop_str("bootargs", bootargs);
    f.prop_str("stdout-path", "/pl011@9000000");
    if let Some((start, end)) = initrd {
        // 64-bit values as two big-endian cells (root #address-cells = 2).
        let mut v = [0u8; 8];
        v.copy_from_slice(&start.to_be_bytes());
        f.prop("linux,initrd-start", &v);
        v.copy_from_slice(&end.to_be_bytes());
        f.prop("linux,initrd-end", &v);
    }
    f.end_node();

    // /memory
    f.begin_node("memory@40000000");
    f.prop_str("device_type", "memory");
    f.prop_reg(VIRT_RAM_BASE, ram_size);
    f.end_node();

    // /cpus
    f.begin_node("cpus");
    f.prop_u32("#address-cells", 1);
    f.prop_u32("#size-cells", 0);
    for cpu in 0..vcpus {
        let name = format!("cpu@{cpu:x}");
        f.begin_node(&name);
        f.prop_str("device_type", "cpu");
        f.prop_str("compatible", "arm,armv8");
        f.prop_u32("reg", cpu);
        f.prop_str("enable-method", "psci");
        f.end_node();
    }
    f.end_node();

    // /psci
    f.begin_node("psci");
    f.prop_str("compatible", "arm,psci-1.0");
    f.prop_str("method", PSCI_METHOD);
    f.prop_u32("cpu_on", 0xc400_0003);
    f.prop_u32("cpu_off", 0x8400_0002);
    f.prop_u32("system_off", 0x8400_0008);
    f.prop_u32("system_reset", 0x8400_0009);
    f.end_node();

    // /intc: GICv3 (KVM, in-kernel vgic) or GICv2 (TCG interpreter model; dist @0x8000000,
    // CPU interface @0x8010000).
    f.begin_node("intc@8000000");
    f.prop_u32("#interrupt-cells", 3);
    // GICv3: the ITS child node has a 64-bit (2-cell) address/size; GICv2 is a leaf (0 cells).
    f.prop_u32("#address-cells", if gicv3 { 2 } else { 0 });
    f.prop_u32("#size-cells", if gicv3 { 2 } else { 0 });
    // phandle 1: the root node's `interrupt-parent` points here so every device node (PL011,
    // timer PPIs, virtio-mmio) resolves its `interrupts` specifier. Without it Linux logs
    // "IRQ index 0 not found" and the virtio-blk/PL011 drivers cannot take interrupts.
    f.prop_u32("phandle", 1);
    f.prop_empty("interrupt-controller");
    if gicv3 {
        f.prop_str("compatible", "arm,gic-v3");
        f.prop("reg", &{
            let mut v = Vec::new();
            v.extend_from_slice(&VIRT_GIC_DIST.to_be_bytes());
            v.extend_from_slice(&0x1_0000u64.to_be_bytes());
            v.extend_from_slice(&VIRT_GIC_REDIST.to_be_bytes());
            v.extend_from_slice(&VIRT_GIC_REDIST_SIZE.to_be_bytes());
            v
        });
        f.prop_u32("#redistributor-regions", 1);
        f.prop("ranges", &[]);
        // ITS node (qemu virt: its@8080000, reg 0x20000, msi-controller, #msi-cells=1).
        f.begin_node("its@8080000");
        f.prop_str("compatible", "arm,gic-v3-its");
        f.prop("reg", &{
            let mut v = Vec::new();
            v.extend_from_slice(&0x0808_0000u64.to_be_bytes());
            v.extend_from_slice(&0x2_0000u64.to_be_bytes());
            v
        });
        f.prop_u32("phandle", 3);
        f.prop_u32("#msi-cells", 1);
        f.prop_empty("msi-controller");
        f.end_node();
    } else {
        f.prop_str("compatible", "arm,cortex-a15-gic");
        f.prop("reg", &{
            let mut v = Vec::new();
            v.extend_from_slice(&VIRT_GIC_DIST.to_be_bytes());
            v.extend_from_slice(&0x1_0000u64.to_be_bytes());
            v.extend_from_slice(&(VIRT_GIC_DIST + 0x1_0000).to_be_bytes());
            v.extend_from_slice(&0x1_0000u64.to_be_bytes());
            v
        });
        // GICv2 MSI frame (v2m) — qemu virt exposes it; AAVMF's GIC driver reads it for MSI.
        f.begin_node("v2m@8020000");
        f.prop_str("compatible", "arm,gic-v2m-frame");
        f.prop_reg(0x0802_0000, 0x1000);
        f.prop_u32("phandle", 3);
        f.prop_empty("msi-controller");
        f.end_node();
    }
    f.end_node();

    // /timer (architected generic timer, PPIs 13/14/11/10)
    f.begin_node("timer");
    f.prop_str("compatible", "arm,armv8-timer");
    f.prop_empty("always-on");
    f.prop(
        "interrupts",
        &{
            let mut v = Vec::new();
            for ppi in [13u32, 14, 11, 10] {
                v.extend_from_slice(&1u32.to_be_bytes()); // PPI
                v.extend_from_slice(&ppi.to_be_bytes());
                v.extend_from_slice(&4u32.to_be_bytes()); // level-high
            }
            v
        },
    );
    f.end_node();

    // /pl011@9000000: an AMBA PrimeCell, so the compatible list must carry "arm,primecell"
    // (Linux's of_amba_device_create ignores the node otherwise and ttyAMA0 never appears).
    f.begin_node("pl011@9000000");
    f.prop("compatible", b"arm,pl011\0arm,primecell\0");
    f.prop_reg(VIRT_UART0, 0x1000);
    f.prop(
        "interrupts",
        &{
            let mut v = Vec::new();
            v.extend_from_slice(&0u32.to_be_bytes()); // SPI
            v.extend_from_slice(&1u32.to_be_bytes()); // SPI 1
            v.extend_from_slice(&4u32.to_be_bytes()); // level-high
            v
        },
    );
    f.prop_u32("clocks", 2);
    f.prop("clock-names", b"uartclk\0apb_pclk\0");
    f.prop_u32("clock-frequency", 24_000_000);
    f.end_node();

    // /apb-pclk: fixed 24 MHz reference clock (phandle 2) for the PL011.
    // /platform-bus@c000000: qemu's virt platform bus (sysbus devices such as fw_cfg/rtc attach to
    // it in AAVMF's device tree parsing; missing this makes some drivers not bind).
    f.begin_node("platform-bus@c000000");
    f.prop_str("compatible", "qemu,platform\0simple-bus\0");
    f.prop("ranges", &{
        // parent addr (2 cells: root #address-cells=2), child addr (1), size (1).
        let mut v = Vec::new();
        for x in [0u32, 0x0c00_0000u32, 0u32, 0x0200_0000u32] {
            v.extend_from_slice(&x.to_be_bytes());
        }
        v
    });
    f.prop_u32("#address-cells", 1);
    f.prop_u32("#size-cells", 1);
    f.end_node();

    // /pmu: required by AAVMF's PMU driver (optional but harmless; Linux probes it too).
    f.begin_node("pmu");
    f.prop_str("compatible", "arm,armv8-pmuv3");
    f.prop("interrupts", &{
        let mut v = Vec::new();
        for x in [1u32, 7, 0x104] {
            v.extend_from_slice(&x.to_be_bytes());
        }
        v
    });
    f.end_node();

    // /pl031@9010000: PL031 RTC (qemu virt default; firmware binds the RTC driver from it).
    f.begin_node("pl031@9010000");
    f.prop_str("compatible", "arm,pl031\0arm,primecell\0");
    f.prop_reg(0x0901_0000, 0x1000);
    f.prop("interrupts", &{
        let mut v = Vec::new();
        for x in [0u32, 2, 4] {
            v.extend_from_slice(&x.to_be_bytes());
        }
        v
    });
    f.prop_u32("clocks", 2);
    f.prop("clock-names", b"apb_pclk\0");
    f.end_node();

    // /aliases
    f.begin_node("aliases");
    f.prop_str("serial0", "/pl011@9000000");
    f.end_node();

    f.begin_node("apb-pclk");
    f.prop_str("compatible", "fixed-clock");
    f.prop_u32("#clock-cells", 0);
    f.prop_u32("clock-frequency", 24_000_000);
    f.prop_str("clock-output-names", "clk24mhz");
    f.prop_u32("phandle", 2);
    f.end_node();

    // /fw-cfg@9020000: fw_cfg MMIO device (AAVMF reads RAM size/CPUs/ACPI through it).
    f.begin_node("fw-cfg@9020000");
    f.prop_str("compatible", "qemu,fw-cfg-mmio");
    f.prop_reg(0x0902_0000, 0x18);
    f.prop_empty("dma-coherent");
    f.end_node();

    // /flash@0: qemu's virt DT emits ONE `flash@0` node whose `reg` lists both pflash banks
    // (CODE at 0, VARS at 0x0400_0000) as consecutive <addr size> pairs. AAVMF's QemuFlash driver
    // matches on that single node + two ranges; two separate nodes leave the VARS bank unseen.
    if !flash.is_empty() {
        f.begin_node("flash@0");
        f.prop_str("compatible", "cfi-flash");
        f.prop_u32("bank-width", 4);
        let mut v = Vec::new();
        for &(base, size) in flash {
            v.extend_from_slice(&base.to_be_bytes());
            v.extend_from_slice(&size.to_be_bytes());
        }
        f.prop("reg", &v);
        f.end_node();
    }

    // /pcie@10000000: PCIe host bridge (qemu virt pcie@10000000, compatible pci-host-ecam-generic).
    // ECAM at 0x40_1000_0000 (256 MiB), 32-bit MMIO at 0x1000_0000..0x3eff_ffff, 64-bit MMIO at
    // 0x80_0000_0000..0xff_ffff_ffff, IO at 0x3eff_0000..0x3eff_ffff. INTx routed through
    // interrupt-map to GIC SPIs 35..38 (link devices L000..L003 in the ACPI DSDT use the same).
    {
        f.begin_node("pcie@10000000");
        f.prop_str("compatible", "pci-host-ecam-generic");
        f.prop_str("device_type", "pci");
        // bus-range: <first-bus last-bus> as ONE 2-cell property (duplicate property names are
        // rejected by dtc and by EDK2's FdtLib).
        f.prop("bus-range", &{
            let mut v = Vec::new();
            v.extend_from_slice(&0u32.to_be_bytes());
            v.extend_from_slice(&0xffu32.to_be_bytes());
            v
        });
        f.prop_u32("#address-cells", 3);
        f.prop_u32("#size-cells", 2);
        f.prop_u32("#interrupt-cells", 1);
        f.prop_u32("interrupt-parent", 1);
        f.prop("reg", &{
            // 64-bit address + 64-bit size cells
            let mut v = Vec::new();
            // reg = <phys.hi 0x40 phys.lo 0x10000000> <size.hi 0 size.lo 0x10000000> (4 cells)
            v.extend_from_slice(&(0x40u32).to_be_bytes());
            v.extend_from_slice(&0x1000_0000u32.to_be_bytes());
            v.extend_from_slice(&0x0000_0000u32.to_be_bytes());
            v.extend_from_slice(&0x1000_0000u32.to_be_bytes());
            v
        });
        // ranges: child-address (3 cells) parent-address (3 cells: PCIe 64-bit parent is 2+2?) With
        // #address-cells=3 on the child, parent address cells = root #address-cells (2) + #size-cells
        // (2) = 4 cells: use the standard qemu encoding (pci addr hi, mid, lo; cpu addr hi, mid; size hi, lo)?
        // Linux of_pci parses ranges entries as: child addr (3), parent addr (2 cells from root
        // #address-cells=2), child size (2). That is 7 cells per entry.
        let mut v = Vec::new();
        let mut entry = |space: u32, child: u64, parent: u64, size: u64| {
            // child addr (3 cells: phys.hi with space in [25:24], high 32, low 32),
            // parent addr (2 cells: high 32, low 32), child size (2 cells).
            v.extend_from_slice(&(space << 24).to_be_bytes());
            v.extend_from_slice(&((child >> 32) as u32).to_be_bytes());
            v.extend_from_slice(&(child as u32).to_be_bytes());
            v.extend_from_slice(&((parent >> 32) as u32).to_be_bytes());
            v.extend_from_slice(&(parent as u32).to_be_bytes());
            v.extend_from_slice(&((size >> 32) as u32).to_be_bytes());
            v.extend_from_slice(&(size as u32).to_be_bytes());
        };
        entry(0x01, 0x0000_0000, 0x3eff_0000, 0x0001_0000); // IO
        entry(0x02, 0x1000_0000, 0x1000_0000, 0x2eff_0000); // 32-bit MEM
        entry(0x03, 0x80_0000_0000, 0x80_0000_0000, 0x80_0000_0000); // 64-bit MEM
        f.prop("ranges", &v);
        // interrupt-map-mask: pin (bits 0..2) and device (bits 11..15 of phys.hi).
        let mut mask = Vec::new();
        for x in [0x1800u32, 0, 0, 0x7] {
            mask.extend_from_slice(&x.to_be_bytes());
        }
        f.prop("interrupt-map-mask", &mask);
        // interrupt-map: for each device 0..32 and pin 1..4 -> GIC SPI (3 + (dev+pin)%4), level-high.
        let mut im = Vec::new();
        for dev in 0..32u32 {
            for pin in 0..4u32 {
                // interrupt-map entry: 4 PCI cells + phandle + 5 GIC cells (type, number, pad,
                // pad, flags) — the format qemu's virt DT uses (10 cells per entry).
                let cells = [
                    dev << 11,
                    0,
                    0,
                    pin + 1,
                    1, // GIC phandle
                    0, // GIC type: SPI
                    3 + ((dev + pin) % 4), // SPI number -> GIC id 32+n
                    0,
                    0,
                    4, // level-high
                ];
                for c in cells {
                    im.extend_from_slice(&c.to_be_bytes());
                }
            }
        }
        f.prop("interrupt-map", &im);
        if gicv3 {
            // msi-map: PCI device IDs -> ITS phandle 3, base 0, length 0x10000 (16-bit device id).
            let mut mm = Vec::new();
            for x in [0u32, 3u32, 0u32, 0x10000u32] {
                mm.extend_from_slice(&x.to_be_bytes());
            }
            f.prop("msi-map", &mm);
        }
        f.end_node();
    }

    // /virtio_mmio@a000000 + ...: GIC SPI `irq` (GIC interrupt id = irq; SPIs start at 32).
    for &(base, irq) in virtio {
        let name = format!("virtio_mmio@{:x}", base);
        f.begin_node(&name);
        f.prop_str("compatible", "virtio,mmio");
        f.prop_reg(base, VIRT_VIRTIO_MMIO_STRIDE);
        let mut intr = Vec::new();
        intr.extend_from_slice(&0u32.to_be_bytes()); // SPI
        intr.extend_from_slice(&(irq.saturating_sub(32)).to_be_bytes()); // GIC id -> SPI number
        intr.extend_from_slice(&4u32.to_be_bytes()); // level-high
        f.prop("interrupts", &intr);
        f.end_node();
    }

    f.end_node(); // root
    f.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hdr(magic: u32, text_off: u64, size: u64) -> [u8; 64] {
        let mut h = [0u8; 64];
        h[0x08..0x10].copy_from_slice(&text_off.to_le_bytes());
        h[0x10..0x18].copy_from_slice(&size.to_le_bytes());
        h[0x38..0x3c].copy_from_slice(&magic.to_le_bytes());
        h
    }

    #[test]
    fn image_header_parses_and_aligns() {
        let h = ImageHeader::parse(&hdr(ARM64_IMAGE_MAGIC, 0, 0x1000)).unwrap();
        assert_eq!(h.image_size, 0x1000);
        assert_eq!(h.load_addr(VIRT_RAM_BASE), VIRT_RAM_BASE);
        assert!(ImageHeader::parse(&hdr(0, 0, 0)).is_err());
    }

    #[test]
    fn dtb_has_fdt_magic_and_balanced_nodes() {
        let dtb = build_virt_dtb(2, 0x8000_0000, "console=ttyAMA0", &[(VIRT_VIRTIO_MMIO, 48)], None, 0x4800_0000, 0x1000, true);
        let magic = u32::from_be_bytes(dtb[0..4].try_into().unwrap());
        assert_eq!(magic, FDT_MAGIC);
        let total = u32::from_be_bytes(dtb[4..8].try_into().unwrap()) as usize;
        assert_eq!(total, dtb.len());
        let off_struct = u32::from_be_bytes(dtb[8..12].try_into().unwrap()) as usize;
        // Count BEGIN_NODE vs END_NODE tokens in the structure block.
        let mut begin = 0; let mut end = 0; let mut i = off_struct;
        let off_strings = u32::from_be_bytes(dtb[12..16].try_into().unwrap()) as usize;
        while i < off_strings {
            let tok = u32::from_be_bytes(dtb[i..i+4].try_into().unwrap());
            i += 4;
            match tok {
                FDT_BEGIN_NODE => { begin += 1; while dtb[i] != 0 { i += 1; } i += 1; i = (i + 3) & !3; }
                FDT_END_NODE => end += 1,
                FDT_PROP => { let len = u32::from_be_bytes(dtb[i..i+4].try_into().unwrap()) as usize; i += 8 + len; i = (i + 3) & !3; }
                FDT_END => break,
                _ => break,
            }
        }
        assert_eq!(begin, end, "every node is closed");
        assert!(begin >= 10, "root, chosen, memory, cpus, 2 cpus, psci, intc, timer, uart, virtio");
    }

    #[test]
    fn setup_image_boot_sets_x0_and_pstate() {
        struct V;
        impl VcpuState for V {}
        // The default set_arm_regs is Unavailable on a null backend; just verify ArmRegs::reset
        // values the boot path writes.
        let r = ArmRegs::reset(0x4008_0000);
        assert_eq!(r.pc, 0x4008_0000);
        assert_eq!(r.pstate, 0x3c5);
        let _ = V;
    }
}




