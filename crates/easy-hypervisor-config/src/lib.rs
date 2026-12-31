//! easy-hypervisor's typed machine configuration (TOML).
//!
//! One file describes a whole VM — from the minimal
//!
//! ```toml
//! machine = "pc"
//! disk = "/disks/foo.raw"
//! ```
//!
//! up to the full form with `[firmware]`, `[acpi]`, `[storage]`, `[display]`, `[network]`,
//! `[input]` and `[debug]`. There are no legacy env switches and no legacy field aliases: everything
//! a guest needs is a typed field, and defaults are chosen so the simple forms work.
//!
//! What used to be `EASY_HYPERVISOR_*` variables is now config:
//!   * display device (`stdvga` | `virtio-gpu`) and `vga_compat`  <- EASY_HYPERVISOR_VGA / GPU_CLASS_VGA
//!   * NIC (`virtio-net` | `none`)                                 <- EASY_HYPERVISOR_NIC / NO_NIC
//!   * storage controller (`ahci` | `virtio-blk` | `virtio-blk-legacy` | `nvme`) <- DISK0_NVME / BLK_LEGACY
//!   * `[acpi] layout` (`default` | `qemu-q35` | `hurd` | `sculpt`) <- SEABIOS_FSEG_RSDP / ACPI_V1_RSDP /
//!                                                                   MADT_XAPIC / BIOS_RSDP_LOADER /
//!                                                                   ACPI_RESERVED_PAGE / MADT_QEMU
//!   * `cpu` (`skylake-client-v4` | `x86-64-v3` | `epyc-rome-v3` | `host`)
//!   * `[input] xhci` / `applesmc`                                  <- EASY_HYPERVISOR_XHCI / APPLESMC
//!   * `[debug] gdb`                                                <- EASY_HYPERVISOR_GDB

use serde::{Deserialize, Serialize};

/// The machine preset. Every value is a *preset* of the underlying switches (firmware, PCI,
/// ACPI, irqchip, GSI base, ...): `from_toml` fills the unset fields from the preset, and an
/// explicit field always wins. `validate` only rejects combinations that are semantically
/// impossible (e.g. a Firecracker guest with PCI or ACPI).
///
/// The values mirror qemu's `-machine` dimension:
///   * `q35`         - modern PC: 82Q35 + ICH9 LPC, PCIe ECAM, OVMF (or SeaBIOS).
///   * `i440fx`      - classic PC: 440FX + PIIX3/PIIX4, CF8/CFC + PAM 0x58..0x5F, SeaBIOS default.
///   * `microvm`     - no firmware, direct kernel boot; `pci=false` is qemu-microvm style
///                     (virtio-mmio), `pci=true` is Cloud-Hypervisor style (virtio-pci + ACPI).
///   * `firecracker` - Firecracker ABI: no PCI, no ACPI, MP table + GSI 5 from the
///                     kernel cmdline. Serializes as `firecracker`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MachineKind {
    #[default]
    Q35,
    I440fx,
    /// virtio-MMIO (or virtio-pci with `pci = true`), direct kernel boot.
    Microvm,
    #[serde(rename = "firecracker")]
    Firecracker,
}

impl MachineKind {
    /// True for the firmware-booted PC personalities (q35 / i440fx).
    pub fn is_pc(&self) -> bool {
        matches!(self, MachineKind::Q35 | MachineKind::I440fx)
    }
    /// True for the direct-kernel personalities (microvm / firecracker).
    pub fn is_direct(&self) -> bool {
        matches!(self, MachineKind::Microvm | MachineKind::Firecracker)
    }
    /// True for the qemu `-machine pc` chipset personality.
    pub fn is_i440fx(&self) -> bool {
        matches!(self, MachineKind::I440fx)
    }
}

/// CPU model presented to the guest. Only these four exist; the model is applied to the
/// KVM-supported CPUID set (never a raw passthrough of an undeclared host model).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CpuModel {
    /// Intel Skylake-Client v4 (family 6 / model 0x5e / stepping 3), the established default.
    #[default]
    SkylakeClientV4,
    /// The x86-64-v3 psABI baseline (Haswell-class feature set, no TSX, no AVX-512).
    #[serde(rename = "x86-64-v3")]
    X8664V3,
    /// AMD EPYC-Rome v3 (AuthenticAMD, family 0x17 / model 0x71 / stepping 0).
    EpycRomeV3,
    /// Pass KVM's host-supported CPUID through (qemu `-cpu host`).
    Host,
}

/// Guest-RAM backing backend (`[memory]`). Matches qemu's memory-backend choice at the level ehyp
/// needs: anonymous (default), memfd (shareable, named), or hugetlbfs (2 MiB hugepages).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MemoryBackend {
    /// Anonymous private mmap (MADV_HUGEPAGE best-effort). The default.
    #[default]
    Anonymous,
    /// memfd_create + MAP_SHARED (same shared-memory semantics as qemu memory-backend-memfd).
    Memfd,
    /// MAP_HUGETLB mapping from the hugetlbfs pool (fails loudly when pages are not reserved).
    Hugetlbfs,
}

/// `[memory]`: guest RAM backing options.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryConfig {
    /// Backend selection (default anonymous).
    #[serde(default)]
    pub backend: MemoryBackend,
    /// For `backend = "hugetlbfs"` or anonymous THP: request 2 MiB hugepages.
    #[serde(default)]
    pub hugepage_2m: bool,
    /// Touch every guest page at startup (fault-in now instead of on first guest access).
    #[serde(default)]
    pub prealloc: bool,
}

/// Per-model CPU feature knobs. They were process-wide `EASY_HYPERVISOR_*` environment escape
/// hatches (no_avx2 / no_fsgsbase / safe_cpu / raw_xsave); they are guest-visible CPUID policy and
/// therefore part of the declared machine configuration, selected per OS manifest in `os/*.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CpuFeatures {
    /// Mask AVX2/BMI1/BMI2 out of CPUID leaf 7 EBX.
    #[serde(default)]
    pub no_avx2: bool,
    /// Mask FSGSBASE out of CPUID leaf 7 EBX.
    #[serde(default)]
    pub no_fsgsbase: bool,
    /// Blank leaf 7 EBX entirely (conservative CPU for old guests).
    #[serde(default)]
    pub safe_cpu: bool,
    /// Pass the host XSAVE layout through unmodified (no XCR0/XSAVES masking; debugging only).
    #[serde(default)]
    pub raw_xsave: bool,
    /// Override the CPUID leaf 0 vendor string (12 ASCII bytes, e.g. "GenuineIntel" or
    /// "AuthenticAMD"). Mirrors qemu's `-cpu <model>,vendor=...`: by default a named model keeps
    /// the real host's vendor string (Linux needs AMD fixups on AMD hardware), but guests like
    /// macOS XNU require GenuineIntel regardless of the host (the qemu macOS recipe passes
    /// `vendor=GenuineIntel` for this reason).
    #[serde(default, alias = "vendor")]
    pub cpu_vendor: Option<String>,
}

/// Interrupt-controller model.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Irqchip {
    /// KVM's in-kernel PIC/IOAPIC/PIT (the pc default).
    Kernel,
    /// KVM_CAP_SPLIT_IRQCHIP: in-kernel LAPIC, userspace PIC/IOAPIC/PIT (the microvm default).
    #[default]
    Split,
}

/// Which hypervisor backend runs the guest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HypervisorKind {
    /// Linux KVM (`/dev/kvm`), the production backend.
    #[default]
    Kvm,
    /// easyos `SYS_VCPU_*` capability backend (requires an easyos target build).
    Easyos,
    /// Windows Hypervisor Platform (WHPX) on Windows 10/11 / Server 2019+.
    Whpx,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FirmwareKind {
    Bios,
    #[default]
    Ovmf,
}

/// Firmware image. `firmware = "bios"` / `"ovmf"` are shorthand; the table form lets you point at
/// custom images. Default is the host's OVMF (`/usr/share/OVMF/...`) for `pc`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum FirmwareSpec {
    /// `firmware = "bios"` or `firmware = "ovmf"`.
    Kind(FirmwareKind),
    /// Full table: `[firmware] kind/code/vars`.
    Table(Firmware),
}

impl FirmwareSpec {
    pub fn resolve(&self) -> Firmware {
        match self {
            FirmwareSpec::Kind(k) => match k {
                FirmwareKind::Bios => Firmware {
                    kind: Some("bios".into()),
                    code: "/usr/share/seabios/bios.bin".into(),
                    vars: String::new(),
                    debug_level: 0,
                    smbios_qemu: false,
                },
                FirmwareKind::Ovmf => Firmware {
                    kind: None,
                    code: "/usr/share/OVMF/OVMF_CODE_4M.fd".into(),
                    vars: "/usr/share/OVMF/OVMF_VARS_4M.fd".into(),
                    debug_level: 0,
                    smbios_qemu: false,
                },
            },
            FirmwareSpec::Table(f) => f.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Firmware {
    /// "bios" (flat SeaBIOS image) or "uefi"/absent (OVMF CODE+VARS).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    pub code: String,
    /// OVMF VARS image path (required for UEFI; ignored for BIOS).
    #[serde(default)]
    pub vars: String,
    /// SeaBIOS debug level (`etc/debuglevel`, 0 = off).
    #[serde(default)]
    pub debug_level: u8,
    /// Report qemu's SMBIOS type-1/2 identity (Manufacturer=QEMU) instead of EASY-HYPERVISOR.
    #[serde(default)]
    pub smbios_qemu: bool,
}

impl Firmware {
    pub fn is_bios(&self) -> bool {
        matches!(self.kind.as_deref(), Some("bios") | Some("BIOS") | Some("seabios"))
    }
}

/// ACPI table layout presets. Each preset is the exact set of switches a guest needed; individual
/// booleans in the table form are still available for experiments.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AcpiLayout {
    #[default]
    Default,
    /// qemu q35's MADT shape (type 0 + IOAPIC + ISO + type 4 LAPIC NMI).
    QemuQ35,
    /// GNU/Hurd: FSEG RSDP + ACPI-1.0 rev-0 RSDP + xAPIC-only MADT.
    Hurd,
    /// SeaBIOS table-loader RSDP + reserved last page + qemu MADT (Sculpt/Genode).
    Sculpt,
}

/// The `[acpi]` table: build ACPI tables (the old `acpi` boolean) and select a layout preset.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcpiConfig {
    /// Build ACPI tables (RSDP/XSDT/FADT/MADT/DSDT). Off = the acpi=off layout (MP table + virtio
    /// on GSI 5.., for BSD/MICROVM kernels). Default true.
    #[serde(default = "default_true")]
    pub tables: bool,
    #[serde(default)]
    pub layout: AcpiLayout,
    /// Per-field overrides (rarely needed; the layouts set these).
    #[serde(default)]
    pub eisa_hid: bool,
    #[serde(default)]
    pub v1_rsdp: bool,
    #[serde(default)]
    pub madt_xapic: bool,
    #[serde(default)]
    pub madt_both: bool,
    #[serde(default)]
    pub madt_qemu: bool,
    #[serde(default)]
    pub fseg_rsdp: bool,
    #[serde(default)]
    pub bios_rsdp_loader: bool,
    #[serde(default)]
    pub reserved_page: bool,
    #[serde(default)]
    pub top_reserved: bool,
    #[serde(default)]
    pub e820_qemu: bool,
    /// Emit qemu's \_SB.CPUS processor-container (ACPI0010) + PNP0A06 CPLK present bitmap so
    /// macOS's AppleACPICPU registers CPUs and starts APs.
    #[serde(default)]
    pub cpus: bool,
}

impl Default for AcpiConfig {
    fn default() -> Self {
        AcpiConfig {
            tables: true,
            layout: AcpiLayout::Default,
            eisa_hid: false,
            v1_rsdp: false,
            madt_xapic: false,
            madt_both: false,
            madt_qemu: false,
            fseg_rsdp: false,
            bios_rsdp_loader: false,
            reserved_page: false,
            top_reserved: false,
            e820_qemu: false,
            cpus: false,
        }
    }
}

impl AcpiConfig {
    /// The resolved effective switches (layout preset + explicit overrides).
    pub fn resolved(&self) -> AcpiFlags {
        let mut f = AcpiFlags::default();
        match self.layout {
            AcpiLayout::Default => {}
            AcpiLayout::QemuQ35 => {
                f.madt_qemu = true;
                f.madt_xapic = true;
                f.eisa_hid = true;
            }
            AcpiLayout::Hurd => {
                f.fseg_rsdp = true;
                f.v1_rsdp = true;
                f.madt_xapic = true;
            }
            AcpiLayout::Sculpt => {
                f.bios_rsdp_loader = true;
                f.reserved_page = true;
                f.madt_qemu = true;
            }
        }
        f.eisa_hid |= self.eisa_hid;
        f.v1_rsdp |= self.v1_rsdp;
        f.madt_xapic |= self.madt_xapic;
        f.madt_both |= self.madt_both;
        f.madt_qemu |= self.madt_qemu;
        f.fseg_rsdp |= self.fseg_rsdp;
        f.bios_rsdp_loader |= self.bios_rsdp_loader;
        f.reserved_page |= self.reserved_page;
        f.top_reserved |= self.top_reserved;
        f.e820_qemu |= self.e820_qemu;
        f.cpus |= self.cpus;
        f
    }
}

/// Resolved ACPI layout switches, consumed by the acpi/machine code (no env lookups).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AcpiFlags {
    pub eisa_hid: bool,
    pub v1_rsdp: bool,
    pub madt_xapic: bool,
    pub madt_both: bool,
    pub madt_qemu: bool,
    pub fseg_rsdp: bool,
    pub bios_rsdp_loader: bool,
    pub reserved_page: bool,
    pub top_reserved: bool,
    pub e820_qemu: bool,
    pub cpus: bool,
    /// Emit the AppleSMC ACPI node (`APP0001`, IO 0x300 + 64 KiB MMIO window at 0xFEF00000).
    pub smc: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Disk {
    pub path: String,
    #[serde(default = "default_true")]
    pub overlay: bool,
}

/// Which controller carries the primary disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum StorageController {
    /// Modern-only virtio-blk (0x1042). Default.
    #[default]
    VirtioBlk,
    /// Transitional virtio-blk (0x1001, legacy I/O BAR + modern BAR).
    VirtioBlkLegacy,
    /// SATA/AHCI (ICH9 AHCI).
    Ahci,
    /// NVMe (primary disk on NVMe; for guests with only an inbox NVMe driver).
    Nvme,
    /// virtio-scsi controller (LUN per disk, optional CD-ROMs; `[virtio.scsi]`).
    VirtioScsi,
}

/// Which controller carries the second disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SecondDiskKind {
    /// NVMe on slot 5 (default; macOS has no virtio-blk driver).
    #[default]
    Nvme,
    /// Virtio-blk (modern) on slot 5.
    VirtioBlk,
    /// Virtio-blk-legacy (transitional) on slot 5.
    VirtioBlkLegacy,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StorageConfig {
    #[serde(default)]
    pub controller: StorageController,
    /// Controller for the second `disks` entry (slot 5).
    #[serde(default)]
    pub second_disk: SecondDiskKind,
    /// Data-plane back-end for the primary virtio-blk disk: "in-process" (default) or
    /// "vhost-user" (external vhost-user-blk process at `socket`; requires memfd/hugetlbfs RAM).
    #[serde(default = "default_net_backend")]
    pub backend: String,
    /// Unix socket of the vhost-user-blk back-end (when `backend = "vhost-user"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub socket: Option<String>,
    /// Virtqueue count for the primary virtio-blk disk (1..=8). >1 offers VIRTIO_BLK_F_MQ.
    /// 0 (the default) = auto: one queue per vCPU (1 vCPU -> 1 queue, 2+ vCPUs -> MQ, each
    /// queue has its own io_uring worker thread + direct irqfd, matching QEMU's iothread pool).
    #[serde(default)]
    pub queues: u16,
}

impl Default for StorageConfig {
    fn default() -> Self {
        StorageConfig {
            controller: StorageController::default(),
            second_disk: SecondDiskKind::default(),
            backend: default_net_backend(),
            socket: None,
            queues: 0,
        }
    }
}

/// Display device kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DisplayDevice {
    /// Bochs-VBE stdvga.
    Stdvga,
    /// Modern virtio-gpu (the normal desktop path).
    #[default]
    VirtioGpu,
    /// qemu `-device virtio-vga` shape (1af4:1050, class 0x0300, BAR0 8 MiB VGA VRAM,
    /// BAR2 modern virtio windows, BAR4 MSI-X, VGA option ROM). macOS binds this via
    /// IONDRVFramebuffer/AppleVirtIO.
    VirtioVga,
    /// No display device.
    None,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Display {
    #[serde(default)]
    pub device: DisplayDevice,
    /// VNC listen address for the built-in VNC server. If absent, no VNC listener (the framebuffer
    /// is still available through `/api/screen.png` when serving).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vnc: Option<String>,
    /// ehctrl cloud-desktop listen address (WebSocket `/ctrl` + browser UI `/ctrl-ui`), e.g.
    /// `127.0.0.1:18080`. The preferred remote-desktop channel; VNC stays available as a
    /// compatibility fallback if `vnc` is also set. `--ctrl-listen` overrides this.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ctrl: Option<String>,
    /// ehctrl CONTROL token; empty/absent disables auth (every connection is CONTROL).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ctrl_token: Option<String>,
    #[serde(default = "default_width")]
    pub width: u32,
    #[serde(default = "default_height")]
    pub height: u32,
    /// Advertise virtio-gpu with the VGA-compatible class 0x0300 (BlissOS / Android-x86 binds its
    /// DRM driver only with this).
    #[serde(default)]
    pub vga_compat: bool,
    /// VGA option ROM path for stdvga (default: host SeaVGABIOS stdvga image).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vgabios: Option<String>,
    /// virtio-gpu data plane: "in-process" (default, built-in 2D model) or "vhost-user"
    /// (external vhost-user-gpu process at `socket`; requires memfd/hugetlbfs RAM).
    #[serde(default = "default_net_backend")]
    pub backend: String,
    /// Unix socket of the vhost-user-gpu back-end (when `backend = "vhost-user"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub socket: Option<String>,
    /// Back the display's linear framebuffer with a KVM RAM slot (no MMIO trap per pixel write).
    /// Required for a paintless macOS WindowServer desktop (27M trapped pixel writes otherwise).
    #[serde(default)]
    pub ramfb: bool,
    /// Also add the OVMF serial console (etc/sercon-port) alongside the graphics console.
    #[serde(default)]
    pub sercon: bool,
}

fn default_width() -> u32 {
    1024
}
fn default_height() -> u32 {
    768
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum NicDevice {
    #[default]
    VirtioNet,
    None,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Network {
    #[serde(default)]
    pub device: NicDevice,
    /// Explicit PCI slot for the NIC (default 3).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slot: Option<u8>,
    /// MAC address (e.g. `52:54:00:56:4d:01`). Empty = derived from the tap name.
    #[serde(default)]
    pub mac: String,
    /// Real host TAP backend: interface name to open (empty = in-process loopback only).
    #[serde(default)]
    pub tap: String,
    /// Attach the real TAP when `tap` is set (false = loopback only).
    #[serde(default)]
    pub up: bool,
    /// Virtio-net queue pairs (1..=8). >1 offers VIRTIO_NET_F_MQ and 2*pairs+1 queues (rx0,tx0,...,ctrl).
    #[serde(default = "default_queue_pairs")]
    pub queue_pairs: u16,
    /// Data-plane back-end: "in-process" (default: ehyp's own virtio-net + slirp/TAP) or
    /// "vhost-user" (queue kick/call handled by an external vhost-user-net process; requires
    /// `[memory] backend = "memfd"` and `socket`).
    #[serde(default = "default_net_backend")]
    pub backend: String,
    /// Unix socket of the vhost-user back-end (when `backend = "vhost-user"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub socket: Option<String>,
    /// Static port forwards for the in-process slirp: `tcp:<guest_port>:<host>:<port>` or
    /// `udp:<guest_port>:<host>:<port>` (e.g. `tcp:8080:127.0.0.1:80`).
    #[serde(default)]
    pub forward: Vec<String>,
    /// Override the host DNS resolver used for guest queries to 10.0.2.3:53 (default: the host
    /// resolver discovered automatically: the first nameserver in /etc/resolv.conf on Unix, or the
    /// active DNS server from GetNetworkParams on Windows).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns: Option<String>,
}

fn default_net_backend() -> String {
    "in-process".to_string()
}

fn default_queue_pairs() -> u16 {
    1
}

impl Default for Network {
    fn default() -> Self {
        Network {
            device: NicDevice::VirtioNet,
            slot: None,
            mac: String::new(),
            tap: String::new(),
            up: false,
            queue_pairs: 1,
            backend: default_net_backend(),
            socket: None,
            forward: Vec::new(),
            dns: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InputConfig {
    /// xHCI USB controller with HID keyboard + tablet (Windows/macOS input path).
    #[serde(default)]
    pub xhci: bool,
    /// Number of xHCI root ports to expose (2 or 8; 2 = small layout, 8 = qemu-xhci parity
    /// used by the macOS disk recipe).
    #[serde(default = "default_xhci_ports")]
    pub xhci_ports: u8,
    /// virtio-input keyboard + tablet over virtio-mmio (guest needs CONFIG_VIRTIO_INPUT).
    #[serde(default)]
    pub virtio_input: bool,
    /// AppleSMC at I/O 0x300 (macOS XNU platform expert).
    #[serde(default)]
    pub applesmc: bool,
}

impl Default for InputConfig {
    fn default() -> Self {
        InputConfig {
            xhci: false,
            xhci_ports: default_xhci_ports(),
            virtio_input: false,
            applesmc: false,
        }
    }
}

/// Interrupt fallback policy for PCI devices.
///
/// MSI-X is the only interrupt mechanism enabled by default. Devices that can fall back to MSI or
/// to legacy INTx only expose/use those when explicitly opted in here:
///   * `allow_msi` — expose the PCI MSI capability and let a device deliver via MSI when MSI-X is
///     unavailable or not enabled by the guest.
///   * `allow_intx_fallback` — expose the legacy INTx pin/GSI (ACPI `_PRT` row, config 0x3c/0x3d)
///     and let a device assert INTx when neither MSI-X nor MSI is in use.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IrqConfig {
    #[serde(default)]
    pub allow_msi: bool,
    #[serde(default)]
    pub allow_intx_fallback: bool,
}

impl IrqConfig {
    /// True when legacy INTx lines may be exposed and driven.
    pub fn allow_intx(&self) -> bool {
        self.allow_intx_fallback
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DebugConfig {
    /// GDB remote-serial-protocol listen address (e.g. "127.0.0.1:1234"); empty = off.
    #[serde(default)]
    pub gdb: String,
}

/// `[sandbox]`: opt-in worker sandboxing for the `run` VM process (default OFF). Applied in the
/// single-threaded startup phase before vCPU/device threads exist. Uses Landlock for a filesystem
/// boundary (only the paths a VM needs are readable/writable) + `no_new_privs` + the seccomp
/// denylist. Namespace isolation (mount/net/user ns) is attempted when the host permits it, but
/// containers without CAP_SYS_ADMIN skip it gracefully.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SandboxConfig {
    /// Enable the sandbox (Landlock + no_new_privs + seccomp denylist). Default false.
    #[serde(default)]
    pub strict: bool,
    /// P5 device process isolation: run the virtio-blk I/O backend and the virtio-net host-side
    /// backend (slirp / TCP forwarder / TAP) in dedicated child processes instead of threads in the
    /// VMM process. Linux only; requires guest RAM backed by memfd (auto-selected for blk).
    /// Default false (in-process remains the default for latency and the OS regression matrix).
    #[serde(default)]
    pub device_process: bool,
    /// Extra read-only paths to allow (beyond the built-in set: /dev/kvm, firmware, /usr/share,
    /// /etc/ld.so*, /proc, /sys, /dev/null/zero/urandom, config/work_dir/serial_log parents).
    #[serde(default)]
    pub read_only: Vec<String>,
    /// Extra read-write paths to allow (e.g. a shared directory).
    #[serde(default)]
    pub read_write: Vec<String>,
}

/// `[agent]`: where the in-VM slirp forwarder delivers the guest's reverse-agent connection.
///
/// The guest always dials `10.0.2.2:47590` (or `172.30.0.1:47590`); this setting only changes the
/// HOST side, so several VMs can point at distinct control-daemon ingresses (per-VM unix sockets
/// or per-VM TCP ports) instead of all sharing `127.0.0.1:47590`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentConfig {
    /// Host target: `tcp:127.0.0.1:47590` (default), `127.0.0.1:47590`, or `unix:/run/ehyp/agent/<vm>.sock`.
    #[serde(default = "default_agent_forward")]
    pub forward: String,
}

impl Default for AgentConfig {
    fn default() -> Self {
        AgentConfig { forward: default_agent_forward() }
    }
}

fn default_agent_forward() -> String {
    "tcp:127.0.0.1:47590".to_string()
}

impl AgentConfig {
    /// Validate the `forward` spec syntax at parse/validation time (the VMM parses it again into
    /// `net_forward::ForwardTarget`). Accepts `tcp:<ip:port>`, `<ip:port>`, or `unix:<path>`.
    pub fn validate_forward(&self) -> anyhow::Result<()> {
        let s = self.forward.trim();
        if let Some(path) = s.strip_prefix("unix:") {
            if path.is_empty() {
                anyhow::bail!("[agent] forward = \"unix:\" needs a socket path");
            }
            return Ok(());
        }
        let addr = s
            .strip_prefix("tcp:")
            .ok_or_else(|| anyhow::anyhow!("[agent] forward = {:?}: expected `tcp:<ip:port>` or `unix:<path>`", self.forward))?;
        addr.parse::<std::net::SocketAddr>()
            .map_err(|e| anyhow::anyhow!("[agent] forward = {:?}: {e}", self.forward))?;
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Metrics {
    pub listen: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Share {
    pub listen: String,
    pub dir: String,
}

/// Transport for an extra virtio device. Defaults per machine: PCI on q35/i440fx, MMIO on
/// microvm/firecracker.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum VirtioTransport {
    /// Pick the machine default (PCI for pc, MMIO for microvm/firecracker).
    #[default]
    Auto,
    Pci,
    Mmio,
}

/// `[virtio.rng]`: virtio-rng (device id 4). One queue; host fills guest buffers from getrandom(2).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VirtioRngConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub transport: VirtioTransport,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slot: Option<u8>,
}

/// `[virtio.balloon]`: virtio-balloon (device id 5). The host writes `num_pages` in config
/// space and the guest returns pages (inflate/deflate) on the standard queues.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VirtioBalloonConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub transport: VirtioTransport,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slot: Option<u8>,
}

/// `[virtio.input]`: virtio-input keyboard + tablet (device id 18), over PCI or MMIO. The
/// host pushes VNC input events to the guest through the event queue.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VirtioInputConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub transport: VirtioTransport,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slot: Option<u8>,
}

/// One virtio-serial port: guest-visible name + host backend.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VirtioSerialPort {
    /// Port name exposed through the control queue (e.g. "console", "agent").
    pub name: String,
    /// Host backend: "console" (writes to the machine's serial log / reads serial_in),
    /// "unix:<path>" (bidirectional unix socket), or "file:<path>" (write-only log file).
    #[serde(default = "default_serial_backend")]
    pub backend: String,
}

fn default_serial_backend() -> String {
    "console".to_string()
}

/// `[virtio.serial]`: virtio-serial + virtio-console (device id 3). Multiport control queue plus
/// one rx/tx queue pair per port (up to 8 ports).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VirtioSerialConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub transport: VirtioTransport,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slot: Option<u8>,
    /// Ports to expose. Empty with `enabled = true` means a single "console" port.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub port: Vec<VirtioSerialPort>,
}

/// `[virtio.vsock]`: virtio-vsock (device id 19). Guest CID -> host target (unix socket or TCP).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VirtioVsockConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub transport: VirtioTransport,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slot: Option<u8>,
    /// Guest CID advertised through the transport (must not be 0/1/2; default 3).
    #[serde(default = "default_vsock_cid")]
    pub cid: u32,
    /// Host target for guest-initiated connections: `unix:<path>` or `tcp:<ip:port>`.
    #[serde(default = "default_vsock_listen")]
    pub listen: String,
    /// Data-plane back-end: "in-process" (default) or "vhost-user" (external vhost-user-vsock
    /// process at `socket`; requires `[memory] backend = "memfd"`).
    #[serde(default = "default_net_backend")]
    pub backend: String,
    /// Unix socket of the vhost-user-vsock back-end (when `backend = "vhost-user"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub socket: Option<String>,
}

fn default_vsock_cid() -> u32 {
    3
}
fn default_vsock_listen() -> String {
    "unix:/tmp/ehyp-vsock.sock".to_string()
}
impl Default for VirtioVsockConfig {
    fn default() -> Self {
        VirtioVsockConfig {
            enabled: false,
            transport: VirtioTransport::Auto,
            slot: None,
            cid: 3,
            listen: default_vsock_listen(),
            backend: default_net_backend(),
            socket: None,
        }
    }
}

/// `[virtio.9p]`: virtio-9p (device id 9), 9P2000.L over a host directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Virtio9pConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub transport: VirtioTransport,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slot: Option<u8>,
    /// Mount tag (max 19 bytes, config space `char tag[20]`). Default "hostshare".
    #[serde(default = "default_9p_tag")]
    pub tag: String,
    /// Host directory to share.
    #[serde(default)]
    pub share: String,
    #[serde(default)]
    pub readonly: bool,
}

fn default_9p_tag() -> String {
    "hostshare".to_string()
}
impl Default for Virtio9pConfig {
    fn default() -> Self {
        Virtio9pConfig {
            enabled: false,
            transport: VirtioTransport::Auto,
            slot: None,
            tag: default_9p_tag(),
            share: String::new(),
            readonly: true,
        }
    }
}

/// `[virtio.scsi]`: virtio-scsi (device id 8). Disks/CD-ROMs come from the normal `disks`/`cdroms`
/// lists when `[storage] controller = "virtio-scsi"`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VirtioScsiConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub transport: VirtioTransport,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slot: Option<u8>,
    /// Request queues (1..=4). >1 offers VIRTIO_SCSI_F_MQ.
    #[serde(default = "default_one_u16")]
    pub queues: u16,
    /// Data-plane back-end: "in-process" (default) or "vhost-user" (external vhost-user-scsi
    /// process at `socket`; requires memfd/hugetlbfs RAM).
    #[serde(default = "default_net_backend")]
    pub backend: String,
    /// Unix socket of the vhost-user-scsi back-end (when `backend = "vhost-user"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub socket: Option<String>,
}

fn default_one_u16() -> u16 {
    1
}
impl Default for VirtioScsiConfig {
    fn default() -> Self {
        VirtioScsiConfig {
            enabled: false,
            transport: VirtioTransport::Auto,
            slot: None,
            queues: 1,
            backend: default_net_backend(),
            socket: None,
        }
    }
}

/// `[virtio.fs]`: virtio-fs (device id 26), FUSE over virtio queues.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VirtioFsConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub transport: VirtioTransport,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slot: Option<u8>,
    #[serde(default = "default_fs_tag")]
    pub tag: String,
    #[serde(default)]
    pub share: String,
    #[serde(default)]
    pub readonly: bool,
    /// Request queues (1..=4).
    #[serde(default = "default_one_u16")]
    pub queues: u16,
    /// Data-plane back-end: "in-process" (default) or "vhost-user" (external virtiofsd at `socket`).
    #[serde(default = "default_net_backend")]
    pub backend: String,
    /// Unix socket of the vhost-user-fs back-end (when `backend = "vhost-user"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub socket: Option<String>,
    /// DAX shared-memory cache size in MiB (0 = off). When >0 and the back-end negotiates
    /// `PROTOCOL_F_SHMEM`, the front-end allocates a shared memory region (shmid 0, virtio-fs
    /// SHMCAP_ID_CACHE) and exposes it via a `VIRTIO_PCI_CAP_SHARED_MEMORY_CFG` capability.
    #[serde(default)]
    pub dax_mib: u32,
}

fn default_fs_tag() -> String {
    "hostfs".to_string()
}
impl Default for VirtioFsConfig {
    fn default() -> Self {
        VirtioFsConfig {
            enabled: false,
            transport: VirtioTransport::Auto,
            slot: None,
            tag: default_fs_tag(),
            share: String::new(),
            readonly: true,
            queues: 1,
            backend: default_net_backend(),
            socket: None,
            dax_mib: 0,
        }
    }
}

/// `[virtio.iommu]`: virtio-iommu (device id 23), DMA address translation + ACPI VIOT.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VirtioIommuConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub transport: VirtioTransport,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slot: Option<u8>,
    /// Device names whose DMA goes through the IOMMU (empty = device present, no translations).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub devices: Vec<String>,
}

/// `[virtio.pmem]`: virtio-pmem (device id 27), persistent memory window + NFIT.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VirtioPmemConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub transport: VirtioTransport,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slot: Option<u8>,
    /// Backing file for the pmem window (created/truncated to `size_mib` if missing).
    #[serde(default)]
    pub path: String,
    #[serde(default = "default_pmem_size")]
    pub size_mib: u64,
}

fn default_pmem_size() -> u64 {
    64
}
impl Default for VirtioPmemConfig {
    fn default() -> Self {
        VirtioPmemConfig {
            enabled: false,
            transport: VirtioTransport::Auto,
            slot: None,
            path: String::new(),
            size_mib: 64,
        }
    }
}

/// `[virtio.snd]`: virtio-snd (device id 25), in-process sound device (playback stream + optional
/// capture stream). `sink` is `"dummy"` (discard, count bytes) or `"file:<path>"` (append raw PCM).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VirtioSndConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub transport: VirtioTransport,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slot: Option<u8>,
    /// Host output sink: "dummy" (default) or "file:<path>".
    #[serde(default = "default_snd_sink")]
    pub sink: String,
    /// Also expose a capture stream (RX queue; returns silence).
    #[serde(default)]
    pub capture: bool,
}

fn default_snd_sink() -> String {
    "dummy".to_string()
}

impl Default for VirtioSndConfig {
    fn default() -> Self {
        VirtioSndConfig {
            enabled: false,
            transport: VirtioTransport::Auto,
            slot: None,
            sink: default_snd_sink(),
            capture: false,
        }
    }
}

/// `[virtio.mem]`: virtio-mem (device id 24), pluggable memory region.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VirtioMemConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub transport: VirtioTransport,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slot: Option<u8>,
    /// Total pluggable region size in MiB.
    #[serde(default = "default_mem_size")]
    pub size_mib: u64,
    /// Block size in MiB (must be a power of two and divide `size_mib`; default 2).
    #[serde(default = "default_mem_block")]
    pub block_size_mib: u64,
}

fn default_mem_size() -> u64 {
    512
}
fn default_mem_block() -> u64 {
    2
}
impl Default for VirtioMemConfig {
    fn default() -> Self {
        VirtioMemConfig {
            enabled: false,
            transport: VirtioTransport::Auto,
            slot: None,
            size_mib: 512,
            block_size_mib: 2,
        }
    }
}

/// `[vhost_user]`: a generic vhost-user device: any virtio device id whose data plane is handled
/// by an external vhost-user back-end, without a dedicated front-end in ehyp. The front-end only
/// provides the transport + config/queue handshake (`VhostUserGeneric`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VhostUserGenericConfig {
    /// Virtio device id (virtio spec §5: net=1, blk=2, ... snd=25, i2c=34, gpio=38, spi=45).
    #[serde(default)]
    pub device_id: u32,
    /// Number of virtqueues (1..=32).
    #[serde(default = "default_one_u16")]
    pub num_queues: u16,
    /// Device config space size in bytes (0..=4096).
    #[serde(default)]
    pub config_size: u32,
    /// Initial device config bytes (hex, optional; padded/truncated to config_size).
    #[serde(default)]
    pub config_hex: String,
    /// PCI slot (optional; only on the PCI transport).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slot: Option<u8>,
    /// Transport: auto (PCI on pc machines, mmio on microvm), pci, or mmio.
    #[serde(default)]
    pub transport: VirtioTransport,
    /// Unix socket of the vhost-user back-end.
    #[serde(default)]
    pub socket: String,
    /// Optional comma-separated feature bit list/word0 override offered to the guest (default:
    /// just VIRTIO_F_VERSION_1).
    #[serde(default)]
    pub features: Vec<String>,
}

impl Default for VhostUserGenericConfig {
    fn default() -> Self {
        VhostUserGenericConfig {
            device_id: 0,
            num_queues: 1,
            config_size: 0,
            config_hex: String::new(),
            slot: None,
            transport: VirtioTransport::Auto,
            socket: String::new(),
            features: Vec::new(),
        }
    }
}

/// `[virtio.evio-channel]`: private easy-virtio channel device (device id 42, PCI 1af4:106a).
/// A connection-oriented byte-stream channel for our own evcore/EVRP; it is NOT virtio-vsock and
/// has no OS socket integration. The host target is `unix:<path>` or `tcp:<ip:port>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VirtioEvioChannelConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub transport: VirtioTransport,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slot: Option<u8>,
    /// Host target for guest CONNECT: `evrp:` (in-process EVRP bridge, replaces easyvm-agent),
    /// `unix:<path>` or `tcp:<ip:port>`.
    #[serde(default = "default_evio_listen")]
    pub listen: String,
}

fn default_evio_listen() -> String {
    "unix:/tmp/ehyp-evio.sock".to_string()
}
impl Default for VirtioEvioChannelConfig {
    fn default() -> Self {
        VirtioEvioChannelConfig {
            enabled: false,
            transport: VirtioTransport::Auto,
            slot: None,
            listen: default_evio_listen(),
        }
    }
}

/// `[virtio.evio-shmem]`: private easy-virtio shared-memory data plane (device id 43, PCI 1af4:106b).
/// The host allocates a page-aligned shared window, maps it as a KVM memory slot at a fixed
/// guest-physical address, and advertises base/size in device config space. The guest maps the
/// window and uses queue 0 as a doorbell/control channel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VirtioEvioShmemConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub transport: VirtioTransport,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slot: Option<u8>,
    /// Shared window size in MiB (default 16, max 4096).
    #[serde(default = "default_evio_shmem_size")]
    pub size_mib: u64,
    /// Optional backing file; empty = anonymous shared memory.
    #[serde(default)]
    pub path: String,
}

fn default_evio_shmem_size() -> u64 {
    16
}
impl Default for VirtioEvioShmemConfig {
    fn default() -> Self {
        VirtioEvioShmemConfig {
            enabled: false,
            transport: VirtioTransport::Auto,
            slot: None,
            size_mib: 16,
            path: String::new(),
        }
    }
}

/// `[virtio]`: extra virtio devices beyond the built-in storage/display/network/input ones. Every
/// device defaults to disabled; enabled devices are placed on the machine's default transport
/// (PCI for q35/i440fx, MMIO for microvm/firecracker) unless `transport` says otherwise.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VirtioConfig {
    #[serde(default)]
    pub rng: VirtioRngConfig,
    #[serde(default)]
    pub balloon: VirtioBalloonConfig,
    #[serde(default)]
    pub input: VirtioInputConfig,
    #[serde(default)]
    pub serial: VirtioSerialConfig,
    #[serde(default)]
    pub vsock: VirtioVsockConfig,
    #[serde(default, rename = "9p")]
    pub ninep: Virtio9pConfig,
    #[serde(default)]
    pub scsi: VirtioScsiConfig,
    #[serde(default)]
    pub fs: VirtioFsConfig,
    #[serde(default)]
    pub iommu: VirtioIommuConfig,
    #[serde(default)]
    pub pmem: VirtioPmemConfig,
    #[serde(default)]
    pub mem: VirtioMemConfig,
    #[serde(default)]
    pub snd: VirtioSndConfig,
    #[serde(default, rename = "evio-channel")]
    pub evio_channel: VirtioEvioChannelConfig,
    #[serde(default, rename = "evio-shmem")]
    pub evio_shmem: VirtioEvioShmemConfig,
    /// Generic vhost-user device (`[virtio.vhost-user]`), optional.
    #[serde(default, rename = "vhost-user", skip_serializing_if = "Option::is_none")]
    pub vhost_user: Option<VhostUserGenericConfig>,
    /// Offer the evio dual-mode extension feature bits on the standard virtio devices
    /// (word 1 bits 20..22). Standard OS drivers ignore them; the evio driver negotiates them to
    /// unlock evio-only behaviour. Off by default (pure standard virtio).
    #[serde(default)]
    pub evio_offer: bool,
}

impl VirtioConfig {
    /// Names of the enabled extra devices, in a stable placement order.
    pub fn enabled_names(&self) -> Vec<&'static str> {
        let mut v = Vec::new();
        if self.rng.enabled { v.push("virtio-rng"); }
        if self.balloon.enabled { v.push("virtio-balloon"); }
        if self.input.enabled { v.push("virtio-input"); }
        if self.serial.enabled { v.push("virtio-serial"); }
        if self.vsock.enabled { v.push("virtio-vsock"); }
        if self.ninep.enabled { v.push("virtio-9p"); }
        if self.scsi.enabled { v.push("virtio-scsi"); }
        if self.fs.enabled { v.push("virtio-fs"); }
        if self.iommu.enabled { v.push("virtio-iommu"); }
        if self.pmem.enabled { v.push("virtio-pmem"); }
        if self.mem.enabled { v.push("virtio-mem"); }
        if self.snd.enabled { v.push("virtio-snd"); }
        if self.evio_channel.enabled { v.push("evio-channel"); }
        if self.evio_shmem.enabled { v.push("evio-shmem"); }
        if self.vhost_user.is_some() { v.push("virtio-vhost-user"); }
        v
    }
    pub fn any_enabled(&self) -> bool {
        !self.enabled_names().is_empty()
    }
    /// The requested slot for device `name`, if set.
    pub fn slot_of(&self, name: &str) -> Option<u8> {
        match name {
            "virtio-rng" => self.rng.slot,
            "virtio-balloon" => self.balloon.slot,
            "virtio-input" => self.input.slot,
            "virtio-serial" => self.serial.slot,
            "virtio-vsock" => self.vsock.slot,
            "virtio-9p" => self.ninep.slot,
            "virtio-scsi" => self.scsi.slot,
            "virtio-fs" => self.fs.slot,
            "virtio-iommu" => self.iommu.slot,
            "virtio-pmem" => self.pmem.slot,
            "virtio-mem" => self.mem.slot,
            "virtio-snd" => self.snd.slot,
            "evio-channel" => self.evio_channel.slot,
            "evio-shmem" => self.evio_shmem.slot,
            "virtio-vhost-user" => self.vhost_user.as_ref().and_then(|v| v.slot),
            _ => None,
        }
    }
    /// The explicit transport for device `name` (Auto if unset).
    pub fn transport_of(&self, name: &str) -> VirtioTransport {
        match name {
            "virtio-rng" => self.rng.transport,
            "virtio-balloon" => self.balloon.transport,
            "virtio-input" => self.input.transport,
            "virtio-serial" => self.serial.transport,
            "virtio-vsock" => self.vsock.transport,
            "virtio-9p" => self.ninep.transport,
            "virtio-scsi" => self.scsi.transport,
            "virtio-fs" => self.fs.transport,
            "virtio-iommu" => self.iommu.transport,
            "virtio-pmem" => self.pmem.transport,
            "virtio-mem" => self.mem.transport,
            "virtio-snd" => self.snd.transport,
            "evio-channel" => self.evio_channel.transport,
            "evio-shmem" => self.evio_shmem.transport,
            "virtio-vhost-user" => self.vhost_user.as_ref().map(|v| v.transport).unwrap_or(VirtioTransport::Auto),
            _ => VirtioTransport::Auto,
        }
    }
}

/// The whole machine description.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MachineConfig {
    #[serde(default)]
    pub machine: MachineKind,
    /// Hypervisor backend (`kvm` default, or `easyos` on the easyos target). Every other field is
    /// backend-neutral; this selects which `hv::Hypervisor` implementation the VMM opens.
    #[serde(default)]
    pub hypervisor: HypervisorKind,
    #[serde(default = "default_memory")]
    pub memory_mib: u32,
    #[serde(default = "default_vcpus")]
    pub vcpus: u8,
    #[serde(default)]
    pub cpu: CpuModel,
    /// CPU feature policy overrides for the selected model (guest-visible CPUID, not host knobs).
    #[serde(default)]
    pub cpu_features: CpuFeatures,
    /// Guest-RAM backing (anonymous / memfd / hugetlbfs, prealloc).
    #[serde(default)]
    pub memory: MemoryConfig,

    // --- machine shape ---------------------------------------------------------------------
    /// Emit a legacy Intel MP table (harmless to Linux; needed by non-ACPI BSD kernels).
    #[serde(default = "default_true")]
    pub mptable: bool,
    /// Create the in-kernel 8254 PIT (required for TSC calibration on the in-kernel irqchip path).
    #[serde(default = "default_true")]
    pub pit: bool,
    /// Answer legacy PCI CF8 reads (config mechanism #1). Needed by the Android-x86/BlissOS
    /// kernel; off by default (some Linux initramfs misbehave with 0xCF8 read-back).
    #[serde(default)]
    pub legacy_pci_config: bool,
    #[serde(default)]
    pub irqchip: Irqchip,
    /// Bring up secondary vCPUs (APIC INIT/SIPI). Inferred true when `vcpus > 1`.
    #[serde(default)]
    pub smp: bool,
    /// virtio-balloon (over virtio-mmio).
    #[serde(default)]
    pub balloon: bool,
    /// TPM 2.0 TIS over MMIO backed by swtpm at `<work_dir>/swtpm.sock`.
    #[serde(default)]
    pub tpm: bool,
    /// Reserve the spare virtio-mmio slot for runtime disk hotplug.
    #[serde(default)]
    pub hotplug: bool,
    /// PC-only override: expose the PCI bus. Default true for `pc`; microvm defaults false.
    #[serde(default)]
    pub pci: bool,
    /// Maximum guest RAM placed below the 4 GiB PCI hole (MiB). Remaining RAM (if any) is mapped
    /// above 4 GiB as a second region (qemu q35 layout). Default 3072 (3 GiB); macOS recipes use
    /// 2048 (2 GiB low + high@4GiB) so XNU's DMA allocator stays below 2 GiB.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_low_mib: Option<u32>,
    /// Answer forwarded IA32_MPERF/APERF (0xE7/0xE8) RDMSR with a monotonic value (macOS XNU
    /// derives CPU/TSC frequency from them). Off by default.
    #[serde(default)]
    pub mperf_fix: bool,

    // --- direct kernel boot (microvm, or pc with a bzImage) ---------------------------------
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kernel: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initrd: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cmdline: Option<String>,

    // --- firmware / disks / subsystems -----------------------------------------------------
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub firmware: Option<FirmwareSpec>,

    /// Primary disk (shorthand). Equivalent to a single `[[disks]]` entry with overlay=true.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk: Option<String>,
    /// Disks (after `disk` if both are set).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub disks: Vec<Disk>,
    /// CD-ROM media attached on AHCI (SATAPI), one per port after any SATA disks. The AHCI
    /// controller is added automatically when any CD-ROM or `sata_disks` entry is present, even
    /// when the primary disk is on virtio-blk/NVMe.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cdroms: Vec<String>,
    /// Extra disks attached as SATA drives on the ICH9 AHCI controller (ports before the CD-ROMs).
    /// Used for guests that read SATA natively but need more than the two virtio/NVMe disk slots
    /// (macOS: OpenCore boot disk + target on virtio-blk, Recovery + install-state on SATA).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sata_disks: Vec<String>,
    /// CD-ROM images attached as USB mass-storage devices behind the xHCI controller (qemu
    /// `usb-storage` shape, SCSI BOT). Windows Setup looks for its answer file on removable USB
    /// storage; the qemu reference recipe attaches the answer CD and the virtio-win driver CD this
    /// way. Requires `[input] xhci = true`; up to 6 entries in the compact layout (2 HID ports + 6).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub usb_cdroms: Vec<String>,
    /// Raw disk images attached as USB mass-storage devices behind the xHCI controller (512-byte
    /// sectors, read-only, SCSI disk). macOS Recovery is a raw HFS disk image qemu attaches as
    /// `usb-storage`; easy-hypervisor has only two virtio-blk disk slots, so the recovery medium
    /// rides USB like the qemu recipe. Requires `[input] xhci = true`; shares the same port budget
    /// as `usb_cdroms`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub usb_disks: Vec<String>,

    #[serde(default)]
    pub storage: StorageConfig,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display: Option<Display>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<Network>,
    #[serde(default)]
    pub input: InputConfig,
    #[serde(default)]
    pub acpi: AcpiConfig,
    #[serde(default)]
    pub irq: IrqConfig,
    #[serde(default)]
    pub virtio: VirtioConfig,
    #[serde(default)]
    pub debug: DebugConfig,
    /// Opt-in worker sandbox (`[sandbox]`), default off.
    #[serde(default)]
    pub sandbox: SandboxConfig,
    /// Reverse-agent forwarder host target (`[agent] forward`).
    #[serde(default)]
    pub agent: AgentConfig,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub share: Option<Share>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metrics: Option<Metrics>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metrics_interval_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cloud_seed: Option<String>,

    pub work_dir: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serial_log: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serial_in: Option<String>,
}

fn default_true() -> bool {
    true
}
fn default_xhci_ports() -> u8 {
    2
}
fn default_memory() -> u32 {
    1536
}
fn default_vcpus() -> u8 {
    1
}

impl VirtioConfig {
    /// Validate the `[virtio.*]` tables against the machine.
    pub fn validate(&self, cfg: &MachineConfig) -> anyhow::Result<()> {
        for name in self.enabled_names() {
            let t = self.transport_of(name);
            match t {
                VirtioTransport::Auto => {}
                VirtioTransport::Mmio => {
                    if !cfg.machine.is_direct() {
                        anyhow::bail!("[virtio] {name}: transport = \"mmio\" needs machine = \"microvm\" or \"firecracker\"");
                    }
                }
                VirtioTransport::Pci => {
                    if !cfg.pci {
                        anyhow::bail!("[virtio] {name}: transport = \"pci\" needs `pci = true`");
                    }
                }
            }
            if let Some(slot) = self.slot_of(name) {
                if !cfg.pci || t == VirtioTransport::Mmio {
                    anyhow::bail!("[virtio] {name}: `slot` is only valid on the PCI transport");
                }
                if slot > 31 {
                    anyhow::bail!("[virtio] {name}: PCI slot {slot} is outside 0..=31");
                }
            }
        }
        if self.serial.enabled {
            if self.serial.port.len() > 8 {
                anyhow::bail!("[virtio.serial] supports at most 8 ports (got {})", self.serial.port.len());
            }
            for p in &self.serial.port {
                if p.name.is_empty() || p.name.len() > 31 {
                    anyhow::bail!("[virtio.serial] port name {:?} must be 1..=31 bytes", p.name);
                }
                validate_backend("virtio.serial", &p.backend)?;
            }
        }
        if self.vsock.enabled {
            if self.vsock.cid < 3 {
                anyhow::bail!("[virtio.vsock] cid {} is reserved (use >= 3)", self.vsock.cid);
            }
            match self.vsock.backend.as_str() {
                "in-process" => {}
                "vhost-user" => {
                    if !matches!(cfg.memory.backend, MemoryBackend::Memfd | MemoryBackend::Hugetlbfs) {
                        anyhow::bail!(
                            "[virtio.vsock] backend = \"vhost-user\" needs [memory] backend = \"memfd\" or \"hugetlbfs\""
                        );
                    }
                    if self.vsock.socket.as_deref().unwrap_or("").is_empty() {
                        anyhow::bail!("[virtio.vsock] backend = \"vhost-user\" needs `socket`");
                    }

                }
                // Optional Linux kernel vhost-vsock data plane; missing /dev/vhost-vsock falls back
                // to the in-process TCP/Unix backend (same guest-visible device).
                "vhost-kernel" => {}
                other => anyhow::bail!(
                    "[virtio.vsock] backend {other:?}: expected \"in-process\", \"vhost-user\" or \"vhost-kernel\""
                ),
            }
            let l = self.vsock.listen.trim();
            let ok = (l.starts_with("unix:") && l.len() > 5) || (l.starts_with("tcp:") && l[4..].parse::<std::net::SocketAddr>().is_ok());
            if !ok {
                anyhow::bail!("[virtio.vsock] listen = {:?}: expected `unix:<path>` or `tcp:<ip:port>`", self.vsock.listen);
            }
        }
        if self.ninep.enabled {
            if self.ninep.tag.is_empty() || self.ninep.tag.len() > 19 {
                anyhow::bail!("[virtio.9p] tag {:?} must be 1..=19 bytes", self.ninep.tag);
            }
            if self.ninep.share.is_empty() {
                anyhow::bail!("[virtio.9p] needs `share = \"/host/dir\"`");
            }
        }
        if self.iommu.enabled {
            if !self.iommu.devices.is_empty() && !cfg.pci {
                anyhow::bail!("[virtio.iommu] devices need the PCI bus (`pci = true`); VIOT only describes PCI endpoints");
            }
            let known = [
                "virtio-blk", "virtio-net", "virtio-gpu", "virtio-rng", "virtio-serial",
                "virtio-vsock", "virtio-9p", "virtio-scsi", "virtio-fs", "virtio-pmem", "virtio-mem", "virtio-snd",
            ];
            for d in &self.iommu.devices {
                if !known.contains(&d.as_str()) {
                    anyhow::bail!(
                        "[virtio.iommu] devices: unknown device {d:?} (expected one of {known:?})"
                    );
                }
            }
        } else if !self.iommu.devices.is_empty() {
            anyhow::bail!("[virtio.iommu] devices is set but enabled = false");
        }
        if self.scsi.enabled && (self.scsi.queues == 0 || self.scsi.queues > 4) {
            anyhow::bail!("[virtio.scsi] queues must be 1..=4 (got {})", self.scsi.queues);
        }
        if self.fs.enabled {
            if self.fs.tag.is_empty() || self.fs.tag.len() > 35 {
                anyhow::bail!("[virtio.fs] tag {:?} must be 1..=35 bytes", self.fs.tag);
            }
            // The in-process backend serves `share`; the vhost-user backend owns its own share
            // (virtiofsd), so `share` is optional there.
            if self.fs.backend != "vhost-user" && self.fs.share.is_empty() {
                anyhow::bail!("[virtio.fs] needs `share = \"/host/dir\"`");
            }
            if self.fs.queues == 0 || self.fs.queues > 4 {
                anyhow::bail!("[virtio.fs] queues must be 1..=4 (got {})", self.fs.queues);
            }
        }
        if self.pmem.enabled {
            if self.pmem.size_mib == 0 || self.pmem.size_mib > 65536 {
                anyhow::bail!("[virtio.pmem] size_mib must be 1..=65536 (got {})", self.pmem.size_mib);
            }
            if self.pmem.path.is_empty() {
                anyhow::bail!("[virtio.pmem] needs `path = \"/path/to/pmem.img\"`");
            }
        }
        if self.snd.enabled {
            let sink = self.snd.sink.trim();
            if sink != "dummy" && !sink.starts_with("file:") {
                anyhow::bail!(
                    "[virtio.snd] sink {sink:?}: expected \"dummy\" or \"file:<path>\""
                );
            }
            if let Some(path) = sink.strip_prefix("file:") {
                if path.is_empty() {
                    anyhow::bail!("[virtio.snd] sink \"file:\" needs a path");
                }
            }
        }
        if self.evio_channel.enabled {
            let l = self.evio_channel.listen.trim();
            // `evrp:` starts ehyp's in-process EVRP-over-evio bridge (replaces easyvm-agent);
            // `unix:`/`tcp:` dial an external host target as before.
            let ok = matches!(l, "evrp:" | "evrp" | "inproc:evrp" | "inproc:")
                || (l.starts_with("unix:") && l.len() > 5)
                || (l.starts_with("tcp:") && l[4..].parse::<std::net::SocketAddr>().is_ok());
            if !ok {
                anyhow::bail!(
                    "[virtio.evio-channel] listen = {:?}: expected `evrp:` (in-process EVRP bridge), `unix:<path>` or `tcp:<ip:port>`",
                    self.evio_channel.listen
                );
            }
        }
        if self.evio_shmem.enabled {
            if self.evio_shmem.size_mib == 0 || self.evio_shmem.size_mib > 4096 {
                anyhow::bail!(
                    "[virtio.evio-shmem] size_mib must be 1..=4096 (got {})",
                    self.evio_shmem.size_mib
                );
            }
        }
        if self.mem.enabled {
            let bs = self.mem.block_size_mib;
            if bs == 0 || !bs.is_power_of_two() || self.mem.size_mib == 0 || self.mem.size_mib % bs != 0 {
                anyhow::bail!(
                    "[virtio.mem] size_mib ({}) must be a positive multiple of block_size_mib ({}, power of two)",
                    self.mem.size_mib, bs
                );
            }
        }
        Ok(())
    }
}

fn validate_backend(dev: &str, backend: &str) -> anyhow::Result<()> {
    let b = backend.trim();
    if b == "console" {
        return Ok(());
    }
    for p in ["unix:", "file:"] {
        if let Some(path) = b.strip_prefix(p) {
            if path.is_empty() {
                anyhow::bail!("[{dev}] backend {b:?} needs a path");
            }
            return Ok(());
        }
    }
    anyhow::bail!("[{dev}] backend {b:?}: expected `console`, `unix:<path>` or `file:<path>`")
}

impl MachineConfig {
    /// Resolved firmware (shorthand expanded). A pc machine with neither `firmware` nor `kernel`
    /// defaults to OVMF; a microvm has none.
    pub fn resolved_firmware(&self) -> Option<Firmware> {
        match &self.firmware {
            Some(f) => Some(f.resolve()),
            None if self.machine.is_pc() && self.kernel.is_none() => {
                Some(FirmwareSpec::Kind(FirmwareKind::Ovmf).resolve())
            }
            None => None,
        }
    }

    /// Expand `disk` shorthand + `disks` into the effective disk list.
    pub fn resolved_disks(&self) -> Vec<Disk> {
        let mut out = Vec::new();
        if let Some(p) = &self.disk {
            out.push(Disk {
                path: p.clone(),
                overlay: true,
            });
        }
        out.extend(self.disks.iter().cloned());
        out
    }

    pub fn acpi_flags(&self) -> AcpiFlags {
        let mut f = self.acpi.resolved();
        // `[input] applesmc` also publishes the ACPI SMC device (APP0001) that AppleSMC.kext
        // matches; it declares both the legacy PMIO port window and the 2nd-gen MMIO window.
        f.smc |= self.input.applesmc;
        f
    }

    /// Fail with a sentence when the description is internally inconsistent.
    pub fn validate(&self) -> anyhow::Result<()> {
        if let Some(n) = &self.network {
            if n.queue_pairs == 0 || n.queue_pairs > 8 {
                anyhow::bail!("[network] queue_pairs must be between 1 and 8 (got {})", n.queue_pairs);
            }
            for f in &n.forward {
                let spec = f.trim();
                let (proto, rest) = spec
                    .split_once(':')
                    .ok_or_else(|| anyhow::anyhow!("[network] forward {spec:?}: expected `tcp:<guest_port>:<host>:<port>` or `udp:...`"))?;
                if proto != "tcp" && proto != "udp" {
                    anyhow::bail!("[network] forward {spec:?}: protocol must be tcp or udp");
                }
                let mut it = rest.splitn(2, ':');
                let gp: u16 = it
                    .next()
                    .and_then(|v| v.parse().ok())
                    .ok_or_else(|| anyhow::anyhow!("[network] forward {spec:?}: bad guest port"))?;
                if gp == 0 {
                    anyhow::bail!("[network] forward {spec:?}: guest port 0 is not valid");
                }
                let host = it
                    .next()
                    .ok_or_else(|| anyhow::anyhow!("[network] forward {spec:?}: missing host address"))?;
                host.parse::<std::net::SocketAddr>()
                    .map_err(|e| anyhow::anyhow!("[network] forward {spec:?}: bad host address {host:?}: {e}"))?;
            }
            if let Some(d) = &n.dns {
                let ip: std::net::IpAddr = d
                    .parse()
                    .map_err(|e| anyhow::anyhow!("[network] dns {d:?}: {e}"))?;
                if !ip.is_ipv4() {
                    anyhow::bail!("[network] dns {d:?}: only IPv4 resolvers are supported");
                }
            }
            match n.backend.as_str() {
                "in-process" => {}
                "vhost-user" => {
                    if !matches!(self.memory.backend, MemoryBackend::Memfd | MemoryBackend::Hugetlbfs) {
                        anyhow::bail!(
                            "[network] backend = \"vhost-user\" needs [memory] backend = \"memfd\" or \"hugetlbfs\" (SET_MEM_TABLE passes backing fds)"
                        );
                    }

                    let sock = n.socket.as_deref().unwrap_or("");
                    if sock.is_empty() {
                        anyhow::bail!("[network] backend = \"vhost-user\" needs `socket = \"/path/to/vhost-user.sock\"`");
                    }
                    if n.device != NicDevice::VirtioNet {
                        anyhow::bail!("[network] backend = \"vhost-user\" requires device = \"virtio-net\"");
                    }
                }
                // Optional Linux kernel vhost-net data plane. When /dev/vhost-net is missing the
                // machine falls back to the in-process device model (logged, guest sees the same
                // device), so no host capability is required at validation time.
                "vhost-kernel" => {
                    if n.device != NicDevice::VirtioNet {
                        anyhow::bail!("[network] backend = \"vhost-kernel\" requires device = \"virtio-net\"");
                    }
                    if n.tap.is_empty() {
                        anyhow::bail!("[network] backend = \"vhost-kernel\" needs `tap = \"<ifname>\"` (the TAP the kernel vhost-net backend attaches)");
                    }
                }
                other => anyhow::bail!(
                    "[network] backend {other:?}: expected \"in-process\", \"vhost-user\" or \"vhost-kernel\""
                ),
            }
        }
        if self.storage.queues > 8 {
            anyhow::bail!("[storage] queues must be between 0 (auto) and 8 (got {})", self.storage.queues);
        }
        if self.storage.backend != "in-process" {
            if self.storage.backend != "vhost-user" {
                anyhow::bail!(
                    "[storage] backend {:?}: expected \"in-process\" or \"vhost-user\"",
                    self.storage.backend
                );
            }
            if self.storage.controller != StorageController::VirtioBlk {
                anyhow::bail!("[storage] backend = \"vhost-user\" requires controller = \"virtio-blk\"");
            }
            if !matches!(self.memory.backend, MemoryBackend::Memfd | MemoryBackend::Hugetlbfs) {
                anyhow::bail!(
                    "[storage] backend = \"vhost-user\" needs [memory] backend = \"memfd\" or \"hugetlbfs\""
                );
            }
            if self.storage.socket.as_deref().unwrap_or("").is_empty() {
                anyhow::bail!("[storage] backend = \"vhost-user\" needs `socket = \"/path/to/vhost-user-blk.sock\"`");
            }

        }
        if self.virtio.scsi.backend != "in-process" {
            if self.virtio.scsi.backend != "vhost-user" {
                anyhow::bail!(
                    "[virtio.scsi] backend {:?}: expected \"in-process\" or \"vhost-user\"",
                    self.virtio.scsi.backend
                );
            }
            if !matches!(self.memory.backend, MemoryBackend::Memfd | MemoryBackend::Hugetlbfs) {
                anyhow::bail!(
                    "[virtio.scsi] backend = \"vhost-user\" needs [memory] backend = \"memfd\" or \"hugetlbfs\""
                );
            }
            if self.virtio.scsi.socket.as_deref().unwrap_or("").is_empty() {
                anyhow::bail!("[virtio.scsi] backend = \"vhost-user\" needs `socket`");
            }
        }
        if let Some(d) = &self.display {
            if d.backend != "in-process" {
                if d.backend != "vhost-user" {
                    anyhow::bail!(
                        "[display] backend {:?}: expected \"in-process\" or \"vhost-user\"",
                        d.backend
                    );
                }
                if d.device != DisplayDevice::VirtioGpu {
                    anyhow::bail!("[display] backend = \"vhost-user\" needs device = \"virtio-gpu\"");
                }
                if !matches!(self.memory.backend, MemoryBackend::Memfd | MemoryBackend::Hugetlbfs) {
                    anyhow::bail!(
                        "[display] backend = \"vhost-user\" needs [memory] backend = \"memfd\" or \"hugetlbfs\""
                    );
                }
                if d.socket.as_deref().unwrap_or("").is_empty() {
                    anyhow::bail!("[display] backend = \"vhost-user\" needs `socket`");
                }
            }
        }
        if self.virtio.fs.dax_mib > 0 {
            if self.virtio.fs.backend != "vhost-user" {
                anyhow::bail!("[virtio.fs] dax_mib needs backend = \"vhost-user\"");
            }
            if self.virtio.fs.dax_mib > 65536 {
                anyhow::bail!("[virtio.fs] dax_mib {} is too large (max 65536 MiB)", self.virtio.fs.dax_mib);
            }
        }
        if self.virtio.fs.backend != "in-process" {
            if self.virtio.fs.backend != "vhost-user" {
                anyhow::bail!(
                    "[virtio.fs] backend {:?}: expected \"in-process\" or \"vhost-user\"",
                    self.virtio.fs.backend
                );
            }
            if !matches!(self.memory.backend, MemoryBackend::Memfd | MemoryBackend::Hugetlbfs) {
                anyhow::bail!(
                    "[virtio.fs] backend = \"vhost-user\" needs [memory] backend = \"memfd\" or \"hugetlbfs\""
                );
            }
            if self.virtio.fs.socket.as_deref().unwrap_or("").is_empty() {
                anyhow::bail!("[virtio.fs] backend = \"vhost-user\" needs `socket`");
            }

        }
        if let Some(vh) = &self.virtio.vhost_user {
            if vh.device_id == 0 || vh.device_id > 0x3f {
                anyhow::bail!("[vhost_user] device_id {} is outside 1..=63", vh.device_id);
            }
            if vh.num_queues == 0 || vh.num_queues > 32 {
                anyhow::bail!("[vhost_user] num_queues must be 1..=32 (got {})", vh.num_queues);
            }
            if vh.config_size > 4096 {
                anyhow::bail!("[vhost_user] config_size must be <= 4096 (got {})", vh.config_size);
            }
            if vh.socket.is_empty() {
                anyhow::bail!("[vhost_user] needs `socket = \"/path/to/backend.sock\"`");
            }
            if !matches!(self.memory.backend, MemoryBackend::Memfd | MemoryBackend::Hugetlbfs) {
                anyhow::bail!(
                    "[vhost_user] needs [memory] backend = \"memfd\" or \"hugetlbfs\""
                );
            }
            if !vh.config_hex.is_empty() {
                let h = vh.config_hex.trim();
                if h.len() % 2 != 0 || !h.chars().all(|c| c.is_ascii_hexdigit()) {
                    anyhow::bail!("[vhost_user] config_hex must be an even-length hex string");
                }
            }
            if let Some(slot) = vh.slot {
                if slot > 31 {
                    anyhow::bail!("[vhost_user] PCI slot {slot} is outside 0..=31");
                }
            }
        }
        if self.memory_mib < 128 {
            anyhow::bail!("memory_mib={} is below the 128 MiB floor", self.memory_mib);
        }
        if self.vcpus == 0 || self.vcpus > 64 {
            anyhow::bail!("vcpus={} is outside 1..=64", self.vcpus);
        }
        match self.machine {
            MachineKind::Microvm => {
                if self.kernel.is_none() {
                    anyhow::bail!("a microvm needs `kernel` (the image it boots directly)");
                }
                if self.firmware.is_some() {
                    anyhow::bail!("a microvm boots a kernel directly; `firmware` is for the PC machines (q35/i440fx)");
                }
            }
            MachineKind::Firecracker => {
                if self.kernel.is_none() {
                    anyhow::bail!("firecracker needs `kernel` (the image it boots directly)");
                }
                if self.firmware.is_some() {
                    anyhow::bail!("firecracker boots a kernel directly; `firmware` is for the PC machines (q35/i440fx)");
                }
                if self.pci {
                    anyhow::bail!("firecracker has no PCI/PCIe bus; `pci` must be false");
                }
                if self.acpi.tables {
                    anyhow::bail!("firecracker has no ACPI; set [acpi] tables = false (or drop the explicit `true`)");
                }
                if !self.cdroms.is_empty() {
                    anyhow::bail!("firecracker has no PCI/AHCI; `cdroms` is not supported");
                }
            }
            MachineKind::Q35 | MachineKind::I440fx => {
                // Absent `firmware` defaults to OVMF (q35) / SeaBIOS (i440fx); `firmware` + `kernel` is ambiguous.
                if self.firmware.is_some() && self.kernel.is_some() {
                    anyhow::bail!("the PC machine takes `firmware` OR `kernel`, not both");
                }
            }
        }
        self.agent.validate_forward()?;
        let disks = self.resolved_disks();
        if disks.is_empty() && self.cdroms.is_empty() && self.machine.is_pc() {
            anyhow::bail!("the PC machine needs at least one disk (or a `cdroms` entry)");
        }
        if self.input.xhci && !self.pci {
            anyhow::bail!("input.xhci attaches to the PCI bus; set `pci = true`");
        }
        if self.input.xhci_ports != 2 && self.input.xhci_ports != 8 {
            anyhow::bail!("input.xhci_ports must be 2 or 8 (got {})", self.input.xhci_ports);
        }
        if !self.usb_cdroms.is_empty() || !self.usb_disks.is_empty() {
            if !self.input.xhci {
                anyhow::bail!("`usb_cdroms`/`usb_disks` attach to the xHCI controller; set `[input] xhci = true`");
            }
            let max = if self.input.xhci_ports == 8 { 2 } else { 6 };
            let n = self.usb_cdroms.len() + self.usb_disks.len();
            if n > max {
                anyhow::bail!(
                    "`usb_cdroms` + `usb_disks` hold {} entries; the {}-port xHCI layout has room for {}",
                    n, self.input.xhci_ports, max
                );
            }
        }
        if self.acpi.fseg_rsdp && self.acpi.reserved_page {
            anyhow::bail!("acpi.fseg_rsdp and acpi.reserved_page are mutually exclusive table bases");
        }
        self.virtio.validate(self)?;
        self.validate_platform()?;
        Ok(())
    }

    /// Reject configurations that need host facilities the current platform does not provide.
    /// Kept separate from `validate` so the Unix/Linux checks stay host-independent and the
    /// Windows-only rejections can be unit-tested on Linux via `validate_platform_for(true)`.
    ///
    /// The VMM device model is shared between platforms; what differs is the host primitive a
    /// feature rides on (Unix domain sockets, `/dev/net/tun`, memfd/hugetlbfs, Landlock/seccomp,
    /// POSIX metadata for 9p, an external vhost-user process). On Windows those are rejected here
    /// with the platform reason and the supported alternative, instead of failing deep inside a
    /// device constructor or silently downgrading to something the user did not ask for.
    pub fn validate_platform(&self) -> anyhow::Result<()> {
        self.validate_platform_for(cfg!(not(unix)))
    }

    /// See [`MachineConfig::validate_platform`]. `windows = true` applies the Windows rules.
    pub fn validate_platform_for(&self, windows: bool) -> anyhow::Result<()> {
        if !windows {
            return Ok(());
        }
        // --- sandbox / TPM ----------------------------------------------------------------
        if self.sandbox.strict {
            anyhow::bail!(
                "sandbox.strict requires Linux Landlock/seccomp; not available on Windows (set [sandbox] strict = false)"
            );
        }
        if self.sandbox.device_process {
            anyhow::bail!(
                "sandbox.device_process requires Unix domain sockets + memfd; not available on Windows (set [sandbox] device_process = false)"
            );
        }
        if self.tpm {
            anyhow::bail!("machine.tpm requires a Unix socket to swtpm; not available on Windows");
        }
        // --- NIC: TAP is a Linux kernel interface ------------------------------------------
        if let Some(n) = &self.network {
            if n.up && !n.tap.is_empty() {
                anyhow::bail!(
                    "[network] tap = {:?} / up = true requires Linux TAP (/dev/net/tun); not available on Windows. Use the in-process slirp backend (omit tap/up)",
                    n.tap
                );
            }
            if n.backend == "vhost-user" {
                anyhow::bail!(
                    "[network] backend = \"vhost-user\" requires Unix domain sockets; use the in-process backend on Windows"
                );
            }
        }
        // --- vhost-user data-plane back-ends ----------------------------------------------
        if self.storage.backend == "vhost-user" {
            anyhow::bail!(
                "storage.backend = \"vhost-user\" requires Unix domain sockets; use the in-process backend on Windows"
            );
        }
        if let Some(d) = &self.display {
            if d.backend == "vhost-user" {
                anyhow::bail!(
                    "display.backend = \"vhost-user\" requires Unix domain sockets; use the in-process virtio-gpu on Windows"
                );
            }
        }
        if self.virtio.scsi.backend == "vhost-user" {
            anyhow::bail!(
                "[virtio.scsi] backend = \"vhost-user\" requires Unix; use the in-process backend on Windows"
            );
        }
        if self.virtio.vsock.backend == "vhost-user" {
            anyhow::bail!(
                "[virtio.vsock] backend = \"vhost-user\" requires Unix; use the in-process tcp backend on Windows"
            );
        }
        if self.virtio.fs.backend == "vhost-user" {
            anyhow::bail!(
                "[virtio.fs] backend = \"vhost-user\" requires Unix; not available on Windows"
            );
        }
        if self.virtio.vhost_user.is_some() {
            anyhow::bail!(
                "[virtio.vhost-user] requires Unix domain sockets; not available on Windows"
            );
        }
        // --- Unix-only virtio devices -----------------------------------------------------
        if self.virtio.ninep.enabled {
            anyhow::bail!(
                "[virtio.9p] is Unix-only (POSIX metadata); not available on Windows"
            );
        }
        if self.virtio.fs.enabled && self.virtio.fs.backend != "vhost-user" {
            anyhow::bail!(
                "[virtio.fs] in-process backend is Unix-only; use a platform share on Windows"
            );
        }
        if self.virtio.pmem.enabled {
            anyhow::bail!(
                "[virtio.pmem] is Linux-only (mmap of a file); not available on Windows"
            );
        }
        if self.virtio.mem.enabled {
            anyhow::bail!(
                "[virtio.mem] is Linux-only (anonymous mmap + memory-slot plug/unplug); not available on Windows"
            );
        }
        // --- Unix-socket endpoints --------------------------------------------------------
        if self.virtio.serial.enabled {
            for p in &self.virtio.serial.port {
                if p.backend.trim().starts_with("unix:") {
                    anyhow::bail!(
                        "[virtio.serial] port {:?} backend {:?}: unix-socket serial ports are not supported on Windows; use backend = \"console\" or \"file:<path>\"",
                        p.name, p.backend
                    );
                }
            }
        }
        if self.virtio.vsock.enabled && self.virtio.vsock.listen.trim().starts_with("unix:") {
            anyhow::bail!(
                "[virtio.vsock] listen = {:?}: unix-socket targets are not supported on Windows; use tcp:<ip:port>",
                self.virtio.vsock.listen
            );
        }
        if self.agent.forward.trim().starts_with("unix:") {
            anyhow::bail!(
                "[agent] forward = {:?}: unix-socket agent ingress is not supported on Windows; use tcp:127.0.0.1:PORT",
                self.agent.forward
            );
        }
        // --- guest RAM backing (last, so vhost-user gets its own message above) -----------
        match self.memory.backend {
            MemoryBackend::Anonymous => {}
            MemoryBackend::Memfd => anyhow::bail!(
                "[memory] backend = \"memfd\" is Linux-only (memfd_create); use \"anonymous\" on Windows"
            ),
            MemoryBackend::Hugetlbfs => anyhow::bail!(
                "[memory] backend = \"hugetlbfs\" is Linux-only (MAP_HUGETLB); use \"anonymous\" on Windows"
            ),
        }
        Ok(())
    }

    /// Serialize this config back to TOML (multi-VM leader -> child config file round-trip).
    pub fn to_toml(&self) -> anyhow::Result<String> {
        Ok(toml::to_string(self)?)
    }

    pub fn from_toml(text: &str) -> anyhow::Result<Self> {
        let raw: toml::Value = toml::from_str(text)?;
        let mut cfg: MachineConfig = toml::from_str(text)?;
        // Per-machine preset defaults for fields whose serde default is the microvm value.
        // Detected from the raw table so an explicit value always wins (explicit > preset).
        let acpi_tables_explicit = raw
            .get("acpi")
            .and_then(|a| a.get("tables"))
            .is_some();
        match cfg.machine {
            MachineKind::Q35 | MachineKind::I440fx => {
                let want_bios = cfg.machine == MachineKind::I440fx;
                if cfg.firmware.is_none() && cfg.kernel.is_none() {
                    cfg.firmware = Some(FirmwareSpec::Kind(if want_bios {
                        FirmwareKind::Bios
                    } else {
                        FirmwareKind::Ovmf
                    }));
                }
                if raw.get("pci").is_none() {
                    cfg.pci = true;
                }
                if raw.get("irqchip").is_none() {
                    cfg.irqchip = Irqchip::Kernel;
                }
            }
            MachineKind::Microvm => {}
            MachineKind::Firecracker => {
                // Firecracker ABI: no PCI, no ACPI, in-kernel irqchip.
                if raw.get("pci").is_none() {
                    cfg.pci = false;
                }
                if !acpi_tables_explicit {
                    cfg.acpi.tables = false;
                }
                if raw.get("irqchip").is_none() {
                    cfg.irqchip = Irqchip::Kernel;
                }
            }
        }
        if cfg.vcpus > 1 {
            cfg.smp = true;
        }
        if cfg.serial_log.is_none() {
            cfg.serial_log = Some(format!("{}/serial.log", cfg.work_dir.trim_end_matches('/')));
        }
        cfg.validate()?;
        Ok(cfg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_ctrl_config_parses() {
        let toml = "machine = \"microvm\"\nkernel = \"/k\"\nwork_dir = \"/tmp\"\n[display]\nctrl = \"127.0.0.1:18080\"\nctrl_token = \"secret\"\n";
        let cfg = MachineConfig::from_toml(toml).unwrap();
        let d = cfg.display.unwrap();
        assert_eq!(d.ctrl.as_deref(), Some("127.0.0.1:18080"));
        assert_eq!(d.ctrl_token.as_deref(), Some("secret"));
    }

    #[test]
    fn machine_presets_fill_defaults_and_explicit_fields_win() {
        // q35: OVMF + PCI + kernel irqchip.
        let q35 = MachineConfig::from_toml("machine = \"q35\"\ndisk = \"/d.img\"\nwork_dir = \"/tmp\"").unwrap();
        assert!(q35.pci && !q35.resolved_firmware().unwrap().is_bios() && q35.irqchip == Irqchip::Kernel);
        // i440fx: SeaBIOS default, PCI, kernel irqchip; explicit firmware still wins.
        let i4 = MachineConfig::from_toml("machine = \"i440fx\"\ndisk = \"/d.img\"\nwork_dir = \"/tmp\"").unwrap();
        assert!(i4.pci && i4.resolved_firmware().unwrap().is_bios() && i4.irqchip == Irqchip::Kernel);
        let i4o = MachineConfig::from_toml("machine = \"i440fx\"\nfirmware = \"ovmf\"\ndisk = \"/d.img\"\nwork_dir = \"/tmp\"").unwrap();
        assert!(!i4o.resolved_firmware().unwrap().is_bios());
        // microvm: no firmware, split irqchip, explicitly opt into PCI (Cloud-Hypervisor style).
        let mv = MachineConfig::from_toml("machine = \"microvm\"\nkernel = \"/k\"\nwork_dir = \"/tmp\"").unwrap();
        assert!(!mv.pci && mv.irqchip == Irqchip::Split && mv.acpi.tables);
        let mv_pci = MachineConfig::from_toml("machine = \"microvm\"\nkernel = \"/k\"\npci = true\nwork_dir = \"/tmp\"").unwrap();
        assert!(mv_pci.pci);
        // `firecracker` parses; the old `fc` shorthand is rejected.
        let fc = MachineConfig::from_toml("machine = \"firecracker\"\nkernel = \"/k\"\nwork_dir = \"/tmp\"").unwrap();
        assert_eq!(fc.machine, MachineKind::Firecracker);
        assert!(!fc.pci && !fc.acpi.tables && fc.irqchip == Irqchip::Kernel);
        assert!(MachineConfig::from_toml("machine = \"fc\"\nkernel = \"/k\"\nwork_dir = \"/tmp\"").is_err());
        let t = fc.to_toml().unwrap();
        assert!(t.contains("machine = \"firecracker\"") || t.contains("machine = \"firecracker\""), "{t}");
        assert!(!t.contains("chipset"));
    }

    #[test]
    fn firecracker_rejects_pci_acpi_firmware_and_old_fields() {
        assert!(MachineConfig::from_toml("machine = \"firecracker\"\nkernel = \"/k\"\npci = true\nwork_dir = \"/tmp\"").is_err());
        assert!(MachineConfig::from_toml("machine = \"firecracker\"\nkernel = \"/k\"\n[acpi]\ntables = true\nwork_dir = \"/tmp\"").is_err());
        assert!(MachineConfig::from_toml("machine = \"firecracker\"\nkernel = \"/k\"\nfirmware = \"bios\"\nwork_dir = \"/tmp\"").is_err());
        // Old fields are gone: `machine = "pc"`, `chipset`, and the removed periodic-kick knob
        // `timer_tick_us` must fail to parse (no compatibility shims).
        assert!(MachineConfig::from_toml("machine = \"pc\"\ndisk = \"/d\"\nwork_dir = \"/tmp\"").is_err());
        assert!(MachineConfig::from_toml("machine = \"q35\"\nchipset = \"i440fx\"\ndisk = \"/d\"\nwork_dir = \"/tmp\"").is_err());
        assert!(MachineConfig::from_toml("machine = \"q35\"\ndisk = \"/d\"\nwork_dir = \"/tmp\"\ntimer_tick_us = 1000").is_err());
    }

    #[test]
    fn hypervisor_field_defaults_to_kvm_and_parses_easyos() {
        let c = MachineConfig::from_toml("machine = \"microvm\"\nkernel = \"/k\"\nwork_dir = \"/tmp\"").unwrap();
        assert_eq!(c.hypervisor, HypervisorKind::Kvm, "default backend is kvm");
        let e = MachineConfig::from_toml(
            "machine = \"microvm\"\nkernel = \"/k\"\nwork_dir = \"/tmp\"\nhypervisor = \"easyos\"",
        )
        .unwrap();
        assert_eq!(e.hypervisor, HypervisorKind::Easyos);
        assert!(MachineConfig::from_toml(
            "machine = \"microvm\"\nkernel = \"/k\"\nwork_dir = \"/tmp\"\nhypervisor = \"bogus\""
        )
        .is_err());
        // Round-trips through TOML.
        let t = e.to_toml().unwrap();
        assert!(t.contains("hypervisor = \"easyos\""), "{t}");
    }

    #[test]
    fn minimal_pc_uses_ovmf_pci_and_kernel_irqchip() {
        let c = MachineConfig::from_toml("machine = \"q35\"\ndisk = \"/d.raw\"\nwork_dir = \"/tmp\"").unwrap();
        assert!(c.pci, "pc defaults to PCI");
        assert_eq!(c.irqchip, Irqchip::Kernel, "pc defaults to kernel irqchip");
        assert_eq!(c.vcpus, 1, "vcpus default is 1");
        let fw = c.resolved_firmware().unwrap();
        assert!(!fw.is_bios(), "pc default firmware is OVMF");
        assert_eq!(c.serial_log.as_deref(), Some("/tmp/serial.log"));
        assert_eq!(c.resolved_disks().len(), 1);
        assert!(c.resolved_disks()[0].overlay);
    }

    #[test]
    fn bios_shorthand_expands_to_seabios() {
        let c = MachineConfig::from_toml(
            "machine = \"q35\"\nfirmware = \"bios\"\ndisk = \"/d.raw\"\nwork_dir = \"/tmp\"",
        )
        .unwrap();
        let fw = c.resolved_firmware().unwrap();
        assert!(fw.is_bios());
        assert_eq!(fw.code, "/usr/share/seabios/bios.bin");
        assert!(c.pci);
        assert_eq!(c.irqchip, Irqchip::Kernel);
    }

    #[test]
    fn cdroms_and_sata_disks_may_coexist_with_virtio_blk() {
        let ok = "machine = \"q35\"\ndisk = \"/d.raw\"\ncdroms = [\"/a.iso\", \"/b.iso\", \"/c.iso\"]\nsata_disks = [\"/r.raw\"]\nwork_dir = \"/tmp\"";
        let c = MachineConfig::from_toml(ok).unwrap();
        assert_eq!(c.cdroms.len(), 3);
        assert_eq!(c.sata_disks.len(), 1);
        assert_eq!(c.storage.controller, StorageController::VirtioBlk);
    }

    #[test]
    fn acpi_layouts_resolve_to_flags() {
        let c = MachineConfig::from_toml(
            "machine = \"q35\"\nfirmware = \"bios\"\ndisk = \"/d.raw\"\nwork_dir = \"/tmp\"\n[acpi]\nlayout = \"hurd\"",
        )
        .unwrap();
        let f = c.acpi_flags();
        assert!(f.fseg_rsdp && f.v1_rsdp && f.madt_xapic);

        let c = MachineConfig::from_toml(
            "machine = \"q35\"\nfirmware = \"bios\"\ndisk = \"/d.raw\"\nwork_dir = \"/tmp\"\n[acpi]\nlayout = \"sculpt\"",
        )
        .unwrap();
        let f = c.acpi_flags();
        assert!(f.bios_rsdp_loader && f.reserved_page && f.madt_qemu);
    }

    #[test]
    fn microvm_infers_smp_and_split() {
        let toml = "machine = \"microvm\"\nmemory_mib = 1024\nvcpus = 2\nkernel = \"/k\"\nwork_dir = \"/tmp\"\n";
        let cfg = MachineConfig::from_toml(toml).unwrap();
        assert!(cfg.smp);
        assert_eq!(cfg.irqchip, Irqchip::Split);
    }

    #[test]
    fn cpu_model_rejects_unknown_names() {
        let bad = "machine = \"q35\"\ndisk = \"/d\"\nwork_dir = \"/tmp\"\ncpu = \"bogus\"\n";
        assert!(MachineConfig::from_toml(bad).is_err());
        let good = "machine = \"q35\"\ndisk = \"/d\"\nwork_dir = \"/tmp\"\ncpu = \"epyc-rome-v3\"\n";
        assert_eq!(MachineConfig::from_toml(good).unwrap().cpu, CpuModel::EpycRomeV3);
    }

    #[test]
    fn unknown_legacy_fields_are_rejected() {
        let old = "machine = \"q35\"\nfirmware = \"bios\"\n[[disks]]\npath = \"/d\"\nahci = true\nwork_dir = \"/tmp\"\n";
        assert!(MachineConfig::from_toml(old).is_err());
        let old2 = "machine = \"q35\"\nfirmware = \"bios\"\ndisk = \"/d\"\nwork_dir = \"/tmp\"\n[net]\ntap = \"x\"\n";
        assert!(MachineConfig::from_toml(old2).is_err());
    }

    #[test]
    fn irq_defaults_to_msix_only_and_fallbacks_are_opt_in() {
        let c = MachineConfig::from_toml(
            "machine = \"q35\"\ndisk = \"/d.raw\"\nwork_dir = \"/tmp\"",
        )
        .unwrap();
        assert!(!c.irq.allow_msi, "MSI fallback is off by default");
        assert!(!c.irq.allow_intx_fallback, "INTx fallback is off by default");
        let c = MachineConfig::from_toml(
            "machine = \"q35\"\ndisk = \"/d.raw\"\nwork_dir = \"/tmp\"\n[irq]\nallow_msi = true\nallow_intx_fallback = true\n",
        )
        .unwrap();
        assert!(c.irq.allow_msi && c.irq.allow_intx_fallback);
        let bad = "machine = \"q35\"\ndisk = \"/d.raw\"\nwork_dir = \"/tmp\"\n[irq]\nbogus = true\n";
        assert!(MachineConfig::from_toml(bad).is_err());
    }

    #[test]
    fn agent_forward_default_and_validation() {
        let c = MachineConfig::from_toml("machine = \"q35\"\ndisk = \"/d.raw\"\nwork_dir = \"/tmp\"").unwrap();
        assert_eq!(c.agent.forward, "tcp:127.0.0.1:47590");
        let c = MachineConfig::from_toml(
            "machine = \"q35\"\ndisk = \"/d.raw\"\nwork_dir = \"/tmp\"\n[agent]\nforward = \"unix:/run/ehyp/agent/a.sock\"\n",
        )
        .unwrap();
        assert_eq!(c.agent.forward, "unix:/run/ehyp/agent/a.sock");
        let c = MachineConfig::from_toml(
            "machine = \"q35\"\ndisk = \"/d.raw\"\nwork_dir = \"/tmp\"\n[agent]\nforward = \"tcp:127.0.0.1:47600\"\n",
        )
        .unwrap();
        assert_eq!(c.agent.forward, "tcp:127.0.0.1:47600");
        let bad = "machine = \"q35\"\ndisk = \"/d.raw\"\nwork_dir = \"/tmp\"\n[agent]\nforward = \"bogus\"\n";
        assert!(MachineConfig::from_toml(bad).is_err());
        let unknown = "machine = \"q35\"\ndisk = \"/d.raw\"\nwork_dir = \"/tmp\"\n[agent]\nport = 1\n";
        assert!(MachineConfig::from_toml(unknown).is_err());
    }

    #[test]
    fn toml_roundtrip() {
        let t = "machine = \"microvm\"\nkernel = \"/k\"\ncmdline = \"console=ttyS0\"\nwork_dir = \"/work\"\nmemory_mib = 1536\nvcpus = 4\n[[disks]]\npath = \"/d.raw\"\noverlay = true\n";
        let c = MachineConfig::from_toml(t).unwrap();
        let back = MachineConfig::from_toml(&c.to_toml().unwrap()).unwrap();
        assert_eq!(c, back);
    }

    #[test]
    fn network_queue_pairs_parse_and_validate() {
        let t = "machine = \"q35\"\ndisk = \"/d.raw\"\nwork_dir = \"/tmp\"\n[network]\ndevice = \"virtio-net\"\nqueue_pairs = 4\n";
        let c = MachineConfig::from_toml(t).unwrap();
        assert_eq!(c.network.unwrap().queue_pairs, 4);
        let bad = "machine = \"q35\"\ndisk = \"/d.raw\"\nwork_dir = \"/tmp\"\n[network]\nqueue_pairs = 0\n";
        assert!(MachineConfig::from_toml(bad).is_err(), "0 pairs rejected");
        let bad2 = "machine = \"q35\"\ndisk = \"/d.raw\"\nwork_dir = \"/tmp\"\n[network]\nqueue_pairs = 9\n";
        assert!(MachineConfig::from_toml(bad2).is_err(), ">8 pairs rejected");
    }

    #[test]
    fn virtio_config_parse_and_validate() {
        let t = "machine = \"q35\"\ndisk = \"/d.raw\"\nwork_dir = \"/tmp\"\n[virtio.rng]\nenabled = true\n[virtio.vsock]\nenabled = true\ncid = 4\nlisten = \"tcp:127.0.0.1:5000\"\n[virtio.9p]\nenabled = true\nshare = \"/srv\"\n";
        let c = MachineConfig::from_toml(t).unwrap();
        assert!(c.virtio.rng.enabled);
        assert_eq!(c.virtio.vsock.cid, 4);
        assert!(c.virtio.ninep.enabled);
        assert_eq!(c.virtio.enabled_names(), vec!["virtio-rng", "virtio-vsock", "virtio-9p"]);
        let snd = MachineConfig::from_toml(
            "machine = \"q35\"\ndisk = \"/d\"\nwork_dir = \"/tmp\"\n[virtio.snd]\nenabled = true\nsink = \"file:/tmp/a.raw\"\n",
        )
        .unwrap();
        assert_eq!(snd.virtio.enabled_names(), vec!["virtio-snd"]);
        assert_eq!(snd.virtio.snd.sink, "file:/tmp/a.raw");
        assert!(!snd.virtio.snd.capture);
        let snd_def = MachineConfig::from_toml(
            "machine = \"q35\"\ndisk = \"/d\"\nwork_dir = \"/tmp\"\n[virtio.snd]\nenabled = true\n",
        )
        .unwrap();
        assert_eq!(snd_def.virtio.snd.sink, "dummy");
        // defaults: disabled, auto transport
        let d = MachineConfig::from_toml("machine = \"microvm\"\nkernel = \"/k\"\nwork_dir = \"/tmp\"").unwrap();
        assert!(!d.virtio.any_enabled());
        // invalid: mmio on q35, bad vsock cid/listen, 9p without share, bad mem block size
        for bad in [
            "machine = \"q35\"\ndisk = \"/d\"\nwork_dir = \"/tmp\"\n[virtio.rng]\nenabled = true\ntransport = \"mmio\"\n",
            "machine = \"q35\"\ndisk = \"/d\"\nwork_dir = \"/tmp\"\n[virtio.vsock]\nenabled = true\ncid = 2\n",
            "machine = \"q35\"\ndisk = \"/d\"\nwork_dir = \"/tmp\"\n[virtio.vsock]\nenabled = true\nlisten = \"localhost\"\n",
            "machine = \"q35\"\ndisk = \"/d\"\nwork_dir = \"/tmp\"\n[virtio.9p]\nenabled = true\n",
            "machine = \"q35\"\ndisk = \"/d\"\nwork_dir = \"/tmp\"\n[virtio.mem]\nenabled = true\nsize_mib = 10\nblock_size_mib = 4\n",
            "machine = \"q35\"\ndisk = \"/d\"\nwork_dir = \"/tmp\"\n[virtio.pmem]\nenabled = true\n",
            "machine = \"q35\"\ndisk = \"/d\"\nwork_dir = \"/tmp\"\n[virtio.rng]\nenabled = true\nslot = 40\n",
            "machine = \"q35\"\ndisk = \"/d\"\nwork_dir = \"/tmp\"\n[virtio.snd]\nenabled = true\nsink = \"alsa\"\n",
            "machine = \"q35\"\ndisk = \"/d\"\nwork_dir = \"/tmp\"\n[virtio.snd]\nenabled = true\nsink = \"file:\"\n",
        ] {
            let e = MachineConfig::from_toml(bad);
            assert!(e.is_err(), "expected rejection for: {bad}");
        }
        // slot is only valid on PCI
        let e = MachineConfig::from_toml("machine = \"microvm\"\nkernel = \"/k\"\nwork_dir = \"/tmp\"\n[virtio.rng]\nenabled = true\ntransport = \"mmio\"\nslot = 9\n");
        assert!(e.is_err());
    }

    #[test]
    fn t_memory_and_cpu_features_parse() {
        let t = r#"
machine = "q35"
memory_mib = 512
work_dir = "/tmp"
[memory]
backend = "memfd"
hugepage_2m = true
prealloc = true
[cpu_features]
no_avx2 = true
no_fsgsbase = true
safe_cpu = false
raw_xsave = false
cpu_vendor = "GenuineIntel"
"#;
        let c: MachineConfig = toml::from_str(t).expect("parse memory/cpu_features");
        assert_eq!(c.memory.backend, MemoryBackend::Memfd);
        assert!(c.memory.hugepage_2m && c.memory.prealloc);
        assert!(c.cpu_features.no_avx2 && c.cpu_features.no_fsgsbase);
        assert!(!c.cpu_features.safe_cpu);
        assert_eq!(c.cpu_features.cpu_vendor.as_deref(), Some("GenuineIntel"));
        // unknown memory backend is rejected (deny_unknown_fields + enum)
        let bad = "machine = \"q35\"\nwork_dir = \"/tmp\"\n[memory]\nbackend = \"nope\"\n";
        assert!(toml::from_str::<MachineConfig>(bad).is_err());
    }

    // ---- platform capability validation (Windows rules, testable on Linux) ----------------
    #[test]
    fn platform_validation_rejects_unix_only_features_on_windows() {
        let cases: &[(&str, &str)] = &[
            (
                "machine = \"microvm\"\nkernel = \"/k\"\nwork_dir = \"/tmp\"\n[memory]\nbackend = \"memfd\"\n",
                "memfd",
            ),
            (
                "machine = \"microvm\"\nkernel = \"/k\"\nwork_dir = \"/tmp\"\n[memory]\nbackend = \"hugetlbfs\"\n",
                "hugetlbfs",
            ),
            (
                "machine = \"microvm\"\nkernel = \"/k\"\nwork_dir = \"/tmp\"\n[sandbox]\nstrict = true\n",
                "sandbox.strict",
            ),
            (
                "machine = \"microvm\"\nkernel = \"/k\"\ntpm = true\nwork_dir = \"/tmp\"\n",
                "machine.tpm",
            ),
            (
                "machine = \"microvm\"\nkernel = \"/k\"\nwork_dir = \"/tmp\"\n[network]\ntap = \"tap0\"\nup = true\n",
                "TAP",
            ),
            (
                "machine = \"microvm\"\nkernel = \"/k\"\nwork_dir = \"/tmp\"\n[memory]\nbackend = \"memfd\"\n[network]\nbackend = \"vhost-user\"\nsocket = \"/x.sock\"\n",
                "vhost-user",
            ),
            (
                "machine = \"microvm\"\nkernel = \"/k\"\nwork_dir = \"/tmp\"\n[memory]\nbackend = \"memfd\"\n[storage]\nbackend = \"vhost-user\"\nsocket = \"/x.sock\"\n",
                "vhost-user",
            ),
            (
                "machine = \"microvm\"\nkernel = \"/k\"\nwork_dir = \"/tmp\"\n[memory]\nbackend = \"memfd\"\n[display]\nbackend = \"vhost-user\"\nsocket = \"/x.sock\"\n",
                "vhost-user",
            ),
            (
                "machine = \"microvm\"\nkernel = \"/k\"\nwork_dir = \"/tmp\"\n[virtio.9p]\nenabled = true\nshare = \"/tmp\"\n",
                "virtio.9p",
            ),
            (
                "machine = \"microvm\"\nkernel = \"/k\"\nwork_dir = \"/tmp\"\n[virtio.fs]\nenabled = true\nshare = \"/tmp\"\n",
                "virtio.fs",
            ),
            (
                "machine = \"microvm\"\nkernel = \"/k\"\nwork_dir = \"/tmp\"\n[virtio.pmem]\nenabled = true\npath = \"/tmp/p.img\"\n",
                "virtio.pmem",
            ),
            (
                "machine = \"microvm\"\nkernel = \"/k\"\nwork_dir = \"/tmp\"\n[virtio.mem]\nenabled = true\n",
                "virtio.mem",
            ),
            (
                "machine = \"microvm\"\nkernel = \"/k\"\nwork_dir = \"/tmp\"\n[virtio.serial]\nenabled = true\n[[virtio.serial.port]]\nname = \"s\"\nbackend = \"unix:/tmp/s.sock\"\n",
                "unix-socket serial",
            ),
            (
                "machine = \"microvm\"\nkernel = \"/k\"\nwork_dir = \"/tmp\"\n[virtio.vsock]\nenabled = true\nlisten = \"unix:/tmp/v.sock\"\n",
                "unix-socket targets",
            ),
            (
                "machine = \"microvm\"\nkernel = \"/k\"\nwork_dir = \"/tmp\"\n[agent]\nforward = \"unix:/tmp/a.sock\"\n",
                "unix-socket agent ingress",
            ),
        ];
        for (toml, needle) in cases {
            // Parse on Linux (host rules accept these), then apply the Windows rules.
            let cfg = MachineConfig::from_toml(toml).unwrap_or_else(|e| panic!("parse {toml}: {e}"));
            let err = cfg
                .validate_platform_for(true)
                .expect_err(&format!("expected a Windows platform error for: {toml}"))
                .to_string();
            assert!(
                err.contains(needle),
                "error {err:?} for config {toml:?} should mention {needle:?}"
            );
            // And the same config is accepted by the Unix rules.
            cfg.validate_platform_for(false).unwrap_or_else(|e| panic!("unix rules rejected {toml}: {e}"));
        }
    }

    #[test]
    fn platform_validation_accepts_cross_platform_configs_on_windows() {
        // microvm with slirp virtio-net + virtio-blk + serial console + TCP vsock + TCP agent
        // forward: everything the Windows smoke exercises must pass the Windows rules.
        let toml = r#"
machine = "microvm"
hypervisor = "whpx"
kernel = "/k"
work_dir = "/tmp"
[network]
device = "virtio-net"
forward = ["tcp:8080:127.0.0.1:80"]
[virtio.serial]
enabled = true
[[virtio.serial.port]]
name = "console"
backend = "console"
[virtio.vsock]
enabled = true
listen = "tcp:127.0.0.1:12345"
[agent]
forward = "tcp:127.0.0.1:47590"
"#;
        let cfg = MachineConfig::from_toml(toml).unwrap();
        cfg.validate_platform_for(true).unwrap();
        // q35 + OVMF with virtio-blk and in-process NIC is also cross-platform.
        let q35 = "machine = \"q35\"\ndisk = \"/d.raw\"\nwork_dir = \"/tmp\"\n[storage]\ncontroller = \"virtio-blk\"\n";
        let cfg = MachineConfig::from_toml(q35).unwrap();
        cfg.validate_platform_for(true).unwrap();
        // TAP configured but not brought up is only MAC derivation; allowed.
        let tap_off = "machine = \"microvm\"\nkernel = \"/k\"\nwork_dir = \"/tmp\"\n[network]\ntap = \"tap0\"\n";
        let cfg = MachineConfig::from_toml(tap_off).unwrap();
        cfg.validate_platform_for(true).unwrap();
    }
}
