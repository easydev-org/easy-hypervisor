//! The KVM-backed machine — M1: memory, vCPU, and a bootable `-kernel` (bzImage) guest.
//!
//! WHAT M1 PROVES: a microvm is created on `/dev/kvm`, its memory is mapped and registered, a bzImage
//! is loaded at the Linux boot protocol's address, the zero page (`boot_params`) is built with the
//! setup header and an e820 map, the vCPU is placed in long mode with identity page tables and a boot
//! GDT, and the guest's serial output is captured as it boots. virtio-blk (the root disk) and the
//! console/framebuffer are the next slice; this file is the spine.
//!
//! THE BOOT RECIPE (from Documentation/arch/x86/boot.html and Cloud Hypervisor / Firecracker):
//!   1. `linux_loader::loader::BzImage::load` copies the protected-mode kernel to its load address
//!      and returns the parsed `setup_header`.
//!   2. Build a 4 KiB `boot_params` at 0x7000: copy the setup header, set `type_of_loader`,
//!      `cmd_line_ptr`, and the e820 table describing the guest's RAM.
//!   3. Write the NUL-terminated command line at 0x20000.
//!   4. Build identity page tables (first 1 GiB, 2 MiB pages) and a boot GDT; set CR0/CR3/CR4/EFER and
//!      the segments for 64-bit long mode.
//!   5. RIP = kernel_load + 0x200 (the 64-bit entry point), RSI = 0x7000 (boot_params), RFLAGS.IF=0.

// `alloc` is available on both the std (Linux/KVM) and the planned `no_std` (easyos) builds, so
// shared, backend-neutral code can `use alloc::…` directly. Under std this is a no-op re-export.
extern crate alloc;

// ---- Backend-neutral core: always built ------------------------------------------------
// `hv` holds the hypervisor seam (Exit/IoAccess, HvError, GuestMem, the backend traits);
// `virtio_ring` is the backend-neutral split-virtqueue walker. Both are generic over `GuestMem`
// and pull in no KVM/vm-memory/libc/tokio. This is the "same code" the easyos build compiles.
pub mod hv;
pub mod hv_easyos;
pub mod hv_kvm;
pub mod vp;
#[cfg(feature = "dev-ahci")]
pub mod ahci;
pub mod cmos;

pub mod cpu_hotplug;
pub mod dma;
pub mod firmware;
pub mod fw_cfg;
pub mod ged;
pub mod hpet;
pub mod i8042;
pub mod ioapic;
pub mod mptable;
#[cfg(feature = "dev-nvme")]
pub mod nvme;
pub mod pci;
pub mod pirq;
pub mod pit_pic;
pub mod hv_regs;
pub mod acpi;
pub mod acpi_aml;
pub mod acpi_pm;
pub mod cpuio;
pub mod exec;
pub mod vnc;
pub mod smbios;
#[cfg(feature = "dev-virtio-blk")]
pub mod virtio_pci_blk;
#[cfg(feature = "dev-virtio-blk-legacy")]
pub mod virtio_pci_blk_legacy;
#[cfg(feature = "dev-virtio-gpu")]
pub mod virtio_pci_gpu;
#[cfg(feature = "dev-virtio-net")]
pub mod virtio_pci_net;
#[cfg(feature = "dev-vga")]
pub mod vga;
/// CFI pflash for the OVMF VARS half (writable NVRAM). `dev-pflash`.
#[cfg(feature = "dev-pflash")]
pub mod pflash;
/// AppleSMC at I/O 0x300 (macOS XNU platform expert). `dev-applesmc`.
#[cfg(feature = "dev-applesmc")]
pub mod applesmc;
/// xHCI USB host controller (qemu-xhci + HID keyboard/tablet). `dev-xhci`.
#[cfg(feature = "dev-xhci")]
pub mod usb_msd;
pub mod xhci;
/// Optional GDB remote-serial-protocol stub (`debug-gdbstub`).
#[cfg(feature = "debug-gdbstub")]
pub mod gdbstub;
/// The guest memory type used throughout the device models.
pub type GuestMem = GuestMemoryMmap;

/// Build the PCI virtio-blk device: modern-only (`virtio-blk`, 0x1042), or the transitional
/// `virtio-blk-legacy` (0x1001, legacy I/O BAR0 + modern BAR1) when `legacy` is true. Both share
/// the same block core.
#[cfg(feature = "dev-virtio-blk")]
pub(crate) fn make_virtio_blk(
    disk: Box<dyn disk::Disk>,
    gsi: u32,
    legacy: bool,
) -> std::io::Result<Box<dyn pci::PciDevice>> {
    #[cfg(feature = "dev-virtio-blk-legacy")]
    if legacy {
        return Ok(Box::new(virtio_pci_blk_legacy::VirtioPciBlkLegacy::new(disk, gsi)?));
    }
    #[cfg(not(feature = "dev-virtio-blk-legacy"))]
    let _ = legacy;
    Ok(Box::new(virtio_pci_blk::VirtioPciBlk::new(disk, gsi)?))
}

/// Build the modern-only PCI virtio-blk with `queues` virtqueues (MQ when > 1).
#[cfg(feature = "dev-virtio-blk")]
pub(crate) fn make_virtio_blk_mq(
    disk: Box<dyn disk::Disk>,
    gsi: u32,
    queues: u16,
) -> std::io::Result<Box<dyn pci::PciDevice>> {
    Ok(Box::new(virtio_pci_blk::VirtioPciBlk::new_mq(disk, gsi, queues)?))
}

#[cfg(feature = "agent-protocol")]
pub mod agent_reverse;
pub mod bus;
pub mod cpumodel;
pub mod defer;
pub mod control;
pub mod envcfg;
pub mod mmio_map;
pub mod mmio_device;
pub mod pio_map;
// Re-export the control plane so existing `crate::request_stop`, `crate::SHUTDOWN`, ... keep working.
pub use control::{
    balloon_actual, kick_bsp, mem_status, notify_wake, pause_vm, request_balloon, request_free_page_hint,
    request_hotplug, request_mem_size, request_stop, request_vm_stop, resume_vm, wake, VmContext,
};
pub use control::{install_signal_handlers, is_paused, is_shutdown};
pub(crate) use control::sigusr1_noop;
pub mod device_io;
pub mod device_plan;
pub mod device_support;
pub mod framebuffer;
pub mod q35_plan;
pub mod devices;
pub use devices::{DevCtx, Devices};
pub mod disk;
pub mod diskfile;
pub mod guest_agent;
pub mod machine_ap;
pub mod machine_create;
pub mod machine_pc;
pub mod machine_run;
pub mod metrics;
#[cfg(feature = "boot-multiboot")]
pub mod multiboot;
pub mod pvh;
pub mod net_forward;
pub mod share;
pub mod snapshot;
pub mod tap;
#[cfg(feature = "dev-tpm")]
pub mod tpm_tis;
pub mod uart8250;
#[cfg(feature = "dev-virtio-balloon")]
pub mod virtio_balloon;
#[cfg(feature = "dev-virtio-blk")]
pub mod virtio_blk;
#[cfg(feature = "dev-virtio-blk")]
pub mod virtio_blk_worker;
#[cfg(feature = "dev-virtio-gpu")]
pub mod virtio_gpu;
pub mod input;
#[cfg(feature = "dev-virtio-input")]
pub mod virtio_input;
#[cfg(feature = "dev-virtio-net")]
pub mod virtio_net;
pub mod virtio_ring;// ring + desc walker
pub mod virtio_mmio;
pub mod virtio_dev;
pub mod virtio_pci_common; // unified virtio-mmio device trait + registry
pub mod virtio_core;
pub mod guest_mem;
pub mod slirp;
pub mod vhost_user;
pub mod virtio_vhost_user;
pub mod virtio_extra;
#[cfg(feature = "dev-virtio-rng")]
pub mod virtio_rng;
#[cfg(feature = "dev-virtio-serial")]
pub mod virtio_serial;
#[cfg(feature = "dev-virtio-vsock")]
pub mod virtio_vsock;
#[cfg(feature = "dev-virtio-scsi")]
pub mod virtio_scsi;
#[cfg(feature = "dev-virtio-9p")]
pub mod virtio_9p;
#[cfg(feature = "dev-virtio-fs")]
pub mod virtio_fs;
#[cfg(feature = "dev-virtio-pmem")]
pub mod virtio_pmem;
#[cfg(feature = "dev-virtio-mem")]
pub mod virtio_mem;
#[cfg(feature = "dev-virtio-snd")]
pub mod virtio_snd;
#[cfg(feature = "dev-virtio-iommu")]
pub mod virtio_iommu;


use std::io::Write;
use std::sync::Arc;

use kvm_ioctls::Kvm;
use vm_memory::{Bytes, GuestAddress, GuestMemoryBackend, GuestMemoryMmap, GuestMemoryRegion};

use easy_hypervisor_config::{MachineConfig, MachineKind};
#[cfg(feature = "dev-virtio-blk")]
use virtio_blk::VirtioBlkMmio;
#[cfg(feature = "dev-virtio-gpu")]
use virtio_gpu::VirtioGpuMmio;
#[cfg(feature = "dev-virtio-net")]
use virtio_net::VirtioNetMmio;

// Linux boot protocol memory layout (the addresses Cloud Hypervisor and Firecracker use).
const KERNEL_LOAD_ADDR: u64 = 0x10_0000; // 1 MiB
const CMDLINE_ADDR: u64 = 0x2_0000;
const ZERO_PAGE_START: u64 = 0x7000;
const BOOT_GDT_OFFSET: u64 = 0x500;
const BOOT_IDT_OFFSET: u64 = 0x520;
const PML4_START: u64 = 0x9000;
const PDPTE_START: u64 = 0xA000;
const PDE_START: u64 = 0xB000;
const BOOT_STACK_POINTER: u64 = 0x8FF0;

// = PVH (x86/HVM direct boot ABI) layout for ELF kernels (NetBSD/FreeBSD, and Linux vmlinux) =========
// The guest is entered in 32-bit protected mode with %ebx -> hvm_start_info; see
// include/hw/xen/start_info.h and qemu's pvh_main.c. Nothing is loaded at physical 0, so these low
// addresses are free: we place the start_info, its memmap table and the kernel command line below
// 1 MiB (where the CPU's first fetch and the 16-bit->32-bit path can reach them).
const PVH_START_INFO_ADDR: u64 = 0x6000; // hvm_start_info struct
const PVH_MEMMAP_ADDR: u64 = 0x7000; // hvm_memmap_table_entry array
const PVH_CMDLINE_ADDR: u64 = 0x2_0000; // zero-terminated command line (same slot as bzImage's)
const XEN_HVM_START_MAGIC_VALUE: u32 = 0x336e_c578;
const E820_RAM: u32 = 1;
const E820_RESERVED: u32 = 2;

// virtio-mmio transport region and its IRQ. Aligned to qemu's microvm reference
// (hw/i386/microvm.c + include/hw/i386/microvm.h): VIRTIO_MMIO_BASE = 0xfeb00000, one transport per
// `base + i*512` slot. qemu's DEFAULT microvm enables a second IOAPIC (ioapic2) and puts virtio IRQs on
// GSIs 24..47 (virtio_irq_base = IO_APIC_SECONDARY_IRQBASE = 24). KVM's in-kernel irqchip only models
// IOAPIC0, so we emulate IOAPIC2 in userspace (module ioapic) at 0xfed00000 and inject its vectors via
// KVM_SIGNAL_MSI — giving the guest the same topology as qemu (two IOAPICs, virtio on 24+).
pub(crate) const VIRTIO_MMIO_BASE: u64 = 0xFEB0_0000;
const VIRTIO_MMIO_LEN: u64 = 0x200;
const VIRTIO_IRQ_BASE: u32 = 24;
// Slot 0: virtio-blk.
const VIRTIO_MMIO_ADDR: u64 = VIRTIO_MMIO_BASE;
// Slot 1: virtio-net.
const VIRTIO_NET_ADDR: u64 = VIRTIO_MMIO_BASE + 1 * VIRTIO_MMIO_LEN;
// Slot 2: virtio-gpu.
const VIRTIO_GPU_ADDR: u64 = VIRTIO_MMIO_BASE + 2 * VIRTIO_MMIO_LEN;
// Slots 3/4: virtio-input keyboard + tablet (only when EASY_HYPERVISOR_INPUT + display).
const VIRTIO_INPUT_KBD_ADDR: u64 = VIRTIO_MMIO_BASE + 3 * VIRTIO_MMIO_LEN;
const VIRTIO_INPUT_TAB_ADDR: u64 = VIRTIO_MMIO_BASE + 4 * VIRTIO_MMIO_LEN;
// Slot 5: virtio-balloon (only when machine.balloon).
const VIRTIO_BALLOON_ADDR: u64 = VIRTIO_MMIO_BASE + 5 * VIRTIO_MMIO_LEN;
/// TPM 2.0 TIS over MMIO (only when machine.tpm). The TCG TIS MMIO region lives at 0xFED40000 on x86
/// (qemu's tpm-tis default), 4 KiB per locality; we expose locality 0 at this base.
const TPM_TIS_ADDR: u64 = 0xFED4_0000;
const TPM_TIS_LEN: u64 = 0x1000;
const TPM_TIS_GSI: u32 = 8;
// Slot 6: spare slot for a HOT-ADDED virtio-blk (machine.hotplug pre-declares it in the DSDT).
const VIRTIO_HOTPLUG_ADDR: u64 = VIRTIO_MMIO_BASE + 6 * VIRTIO_MMIO_LEN;
// PCI ECAM window (MCFG). 256MB covers bus 0; a microvm/q35 bus needs far less but ECAM size for one
// bus is 1MB; we reserve 16MB at 0xB0000000 (below the 4GiB MMIO hole, above RAM at 512MiB).
const PCI_ECAM_ADDR: u64 = 0xB000_0000;
const PCI_ECAM_SIZE: u64 = 0x1000_0000; // 256 MiB = 256 buses * 1MiB (ECAM covers bus 0..0xff)
const PCI_BLK_GSI: u32 = 15;
/// IRQ line for the pc machine's virtio-gpu (PCI function) so the firmware/OS sees its completion.
const PCI_GPU_GSI: u32 = 16;
/// Legacy INTx GSI advertised in _PRT for the NVMe controller (it additionally uses MSI).
const PCI_NVME_GSI: u32 = 17;
/// Legacy INTx GSI for the pc machine's virtio-net NIC (present so the guest has a link, matching the
/// qemu q35 reference which always offers a virtio-net NIC).
const PCI_NET_GSI: u32 = 18;
/// Legacy INTx GSI for the optional NoCloud cloud-init seed disk (virtio-blk @dev6).
const PCI_SEED_GSI: u32 = 19;
/// Legacy INTx GSI for the xHCI USB host controller (MSI is also wired).
pub const PCI_XHCI_GSI: u32 = 20;
const PCI_AHCI_GSI: u32 = 11;
const IOAPIC_GSI_BASE: u32 = 0;

// control-register / EFER bits for long mode.
const X86_CR0_PE: u64 = 1 << 0;
const X86_CR0_PG: u64 = 1 << 31;
const X86_CR4_PAE: u64 = 1 << 5;
const EFER_LME: u64 = 1 << 8;
const EFER_LMA: u64 = 1 << 10;

#[derive(Debug, thiserror::Error)]
pub enum VmmError {
    #[error("KVM is not available: {0}")]
    Kvm(String),
    #[error(
        "only the microvm machine boots via the Linux boot protocol; {0:?} is a UEFI/pc machine"
    )]
    NotMicrovm(MachineKind),
    #[error("kernel load failed: {0}")]
    Load(String),
    #[error("memory: {0}")]
    Memory(String),
    #[error(transparent)]
    KvmIo(#[from] kvm_ioctls::Error),
    #[error("vCPU setup: {0}")]
    Setup(String),
}

impl From<crate::hv::HvError> for VmmError {
    fn from(e: crate::hv::HvError) -> Self {
        VmmError::Setup(e.to_string())
    }
}

/// A booted-or-bootable microvm.

/// Result of servicing one vCPU exit.
#[derive(PartialEq, Eq, Clone, Copy, Debug)]
pub enum ExitAction {
    Continue,
    Stop,
}


/// Read a DIAGNOSTIC env switch. These are escape hatches used only while debugging a specific guest
/// on a specific host (e.g. EASY_HYPERVISOR_NO_X2APIC, EASY_HYPERVISOR_NO_TSD) to A/B one hypothesis at a time. They
/// are honoured ONLY in debug builds: a release binary ignores them, so production behaviour is fixed
/// and cannot be silently altered by a stray environment variable (Cloud Hypervisor / Firecracker have
/// no such runtime behaviour switches either). A real feature is a Config field or a compile feature.
#[inline]
fn dbg_env(name: &str) -> bool {
    #[cfg(debug_assertions)]
    {
        crate::envcfg::flag(name)
    }
    #[cfg(not(debug_assertions))]
    {
        let _ = name;
        false
    }
}



/// Parse a `xx:xx:xx:xx:xx:xx` MAC string. Returns None on bad shape/non-hex.
fn parse_mac(s: &str) -> Option<[u8; 6]> {
    let mut out = [0u8; 6];
    let parts: Vec<&str> = s.split(':').collect();
    if parts.len() != 6 {
        return None;
    }
    for (i, p) in parts.iter().enumerate() {
        out[i] = u8::from_str_radix(p, 16).ok()?;
    }
    Some(out)
}

/// Derive a stable, locally-administered MAC from a tap name (FNV-1a hash). Deterministic, so the same
/// instance gets the same MAC across restarts, but distinct tap names get distinct MACs. The high byte
/// is forced to 0x52 (locally administered, unicast) to stay in the same space as qemu's defaults.
fn derive_mac(tap: &str) -> [u8; 6] {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in tap.bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    let mut m = [0x52u8, 0x54, 0x00, 0, 0, 0];
    m[3] = (h >> 16) as u8;
    m[4] = (h >> 8) as u8;
    m[5] = h as u8;
    m
}

fn format_mac(m: &[u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        m[0], m[1], m[2], m[3], m[4], m[5]
    )
}


/// How the guest kernel is entered: the Linux bzImage boot protocol (64-bit entry, %rsi=zero page)
/// or the PVH x86/HVM direct boot ABI (32-bit protected mode, %ebx=hvm_start_info).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KernelFormat {
    /// Linux bzImage (64-bit boot protocol). Produced only by a `boot-bzimage` build.
    BzImage,
    /// ELF with a Xen PVH note: 32-bit protected mode, %ebx = hvm_start_info. Always available; it is
    /// the baseline boot path (qemu `-M microvm` equivalent).
    Pvh,
    /// Multiboot v1 (Unikraft etc.): 32-bit protected mode, %eax=0x2BADB002, %ebx=&multiboot_info.
    /// Produced only by a `boot-multiboot` build.
    Multiboot,
    /// UEFI: the vCPU is entered at the x86 reset vector and runs OVMF (the `pc` machine). No kernel
    /// is loaded by easy-hypervisor - the firmware finds and boots the disk.
    Uefi,
}

pub struct MicroVm {
    pub(crate) _kvm: Kvm,
    pub(crate) vm: std::sync::Arc<kvm_ioctls::VmFd>,
    pub(crate) memory: Arc<GuestMemoryMmap>,
    /// Per-VM guest memory map (GPA -> HVA + backing fds) for vhost-user back-ends.
    #[allow(dead_code)]
    pub(crate) memory_map: Arc<crate::guest_mem::VmMemoryMap>,
    /// Backing store for the OVMF firmware region (slot 1), kept alive for the VM's lifetime.
    pub(crate) _fw_memory: Option<Arc<GuestMemoryMmap>>,
    /// Path of the OVMF variable-store (VARS) file, so the CFI pflash contents can be flushed back on
    /// exit (qemu parity): SetVariable then persists across boots. None for BIOS/microvm or when the
    /// path is a read-only system image (`/usr/share/...`).
    pub(crate) fw_vars_path: Option<String>,
    pub(crate) split_irqchip: bool,
    /// Base GSI of the virtio-mmio transports: 24 (ioapic2, ACPI-on) or 5 (acpi=off). Run() uses it to
    /// decide irqfd (GSI<24, in-kernel IOAPIC0) vs KVM_SIGNAL_MSI (GSI>=24, userspace IOAPIC2).
    pub(crate) virtio_irq_base: u32,
    /// The ECAM (MMCONFIG) base address the machine advertises in MCFG, so the MMIO handler decodes
    /// the same window the guest was told about (microvm: 0xB0000000, pc: 0xE0000000).
    #[allow(dead_code)]
    pub(crate) ecam_base: u64,
    /// The console log path, so the paced-PIT thread can wait until systemd is up before pulsing.
    /// Which boot protocol the loaded kernel uses; the run loop picks the entry point accordingly.
    pub(crate) kernel_format: KernelFormat,
    /// The RIP the vCPU must start at (bzImage 64-bit entry, or the PVH 32-bit entry).
    pub(crate) entry_rip: u64,
    /// Number of vCPUs to run (BSP + APs). APs are spawned as bare KVM_RUN threads.
    pub(crate) vcpus: u8,
    /// Bring up secondary vCPUs (APIC INIT/SIPI). From `machine.smp`.
    pub(crate) smp: bool,
    /// CPU model presented to the guest (skylake-client-v4 | x86-64-v3 | epyc-rome-v3 | host).
    pub(crate) cpu_model: easy_hypervisor_config::CpuModel,
    /// CPU feature policy from the machine config (see CpuFeatures).
    pub(crate) cpu_features: easy_hypervisor_config::CpuFeatures,
    /// Resolved ACPI layout switches (preset + overrides).
    pub(crate) acpi_flags: easy_hypervisor_config::AcpiFlags,
    /// Host timer kick period in microseconds (0 = off).
    /// Optional GDB stub listen address (`[debug] gdb`).
    pub(crate) gdb_addr: Option<String>,
    /// Answer forwarded IA32_MPERF/APERF (0xE7/0xE8) RDMSR with a monotonic value (macOS).
    pub(crate) mperf_fix: bool,
    /// The devices and their shared state (CH-style DeviceManager): every vCPU services its own
    /// MMIO/PIO exits against this set under a short lock, so an AP never forwards to the BSP.
    pub(crate) devices: std::sync::Arc<std::sync::Mutex<Devices>>,
    /// Immutable context the device manager needs (vm fd, memory, IRQ layout).
    pub(crate) ctx: DevCtx,
    /// Cooperative yield request for the per-VP loop (OpenVMM's `NeedsYield`). Pause/snapshot/stop and
    /// future device notifications request a yield here; the loop honours it at the top of each iteration.
    pub(crate) vp_yield: std::sync::Arc<cpuio::NeedsYield>,
    /// Per-VM control context (stop/pause/reset/wake/hotplug), shared with DevCtx and vCPUs.
    pub(crate) ctl: std::sync::Arc<control::VmContext>,
}

fn kvm_segment_from_gdt(entry: u64, table_index: u8) -> crate::hv_regs::Segment {
    let _get = |v: u64, shift: u64, mask: u64| ((v & mask) >> shift) as u32;
    let base: u64 = ((entry & 0xFF00_0000_0000_0000) >> 32)
        | ((entry & 0x0000_00FF_0000_0000) >> 16)
        | ((entry & 0x0000_0000_FFFF_0000) >> 16);
    let mut limit = (((entry & 0x000F_0000_0000_0000) >> 32) | (entry & 0xFFFF)) as u32;
    let g = ((entry >> 55) & 1) as u8;
    if g == 1 {
        limit = (limit << 12) | 0xFFF;
    }
    let p = ((entry >> 47) & 1) as u8;
    crate::hv_regs::Segment {
        base,
        limit,
        selector: (table_index as u16) * 8,
        type_: ((entry >> 40) & 0xF) as u8,
        present: p,
        dpl: ((entry >> 45) & 0x3) as u8,
        db: ((entry >> 54) & 1) as u8,
        s: ((entry >> 44) & 1) as u8,
        l: ((entry >> 53) & 1) as u8,
        g,
        avl: ((entry >> 52) & 1) as u8,
        padding: 0,
        unusable: if p == 0 { 1 } else { 0 },
    }
}

fn gdt_entry(flags: u16, base: u32, limit: u32) -> u64 {
    ((u64::from(base) & 0xff00_0000) << (56 - 24))
        | ((u64::from(flags) & 0x0000_f0ff) << 40)
        | ((u64::from(limit) & 0x000f_0000) << (48 - 16))
        | ((u64::from(base) & 0x00ff_ffff) << 16)
        | (u64::from(limit) & 0x0000_ffff)
}

/// `GuestMem` over a KVM `GuestMemoryMmap`: the main path's guest RAM. The `vm-memory` write already
/// validates the GPA range, so an out-of-range write becomes an `HvError`.
impl crate::hv::GuestMem for GuestMemoryMmap {
    fn write_u64(&self, gpa: u64, value: u64) -> Result<(), crate::hv::HvError> {
        vm_memory::Bytes::write_obj(self, value, GuestAddress(gpa))
            .map_err(|e| crate::hv::HvError::Backend(format!("guest write_u64 @{gpa:#x}: {e}")))
    }
    fn write_bytes(&self, gpa: u64, bytes: &[u8]) -> Result<(), crate::hv::HvError> {
        self.write_slice(bytes, GuestAddress(gpa))
            .map_err(|e| crate::hv::HvError::Backend(format!("guest write_bytes @{gpa:#x}: {e}")))
    }
    fn read_u8(&self, gpa: u64) -> Result<u8, crate::hv::HvError> {
        vm_memory::Bytes::read_obj(self, GuestAddress(gpa))
            .map_err(|e| crate::hv::HvError::Backend(format!("guest read_u8 @{gpa:#x}: {e}")))
    }
    fn read_bytes(&self, gpa: u64, buf: &mut [u8]) -> Result<(), crate::hv::HvError> {
        self.read_slice(buf, GuestAddress(gpa))
            .map_err(|e| crate::hv::HvError::Backend(format!("guest read_bytes @{gpa:#x}: {e}")))
    }
    fn size(&self) -> u64 { self.last_addr().0.saturating_add(1) }
    fn host_slice(&self, gpa: u64, len: usize) -> Option<&[u8]> {
        // Expose a raw host view only when the range lies in one region (a stable mmap). Multi-region
        // straddles fall back to the copy path by returning None.
        let addr = GuestAddress(gpa);
        let region = self.find_region(addr)?;
        if gpa.saturating_sub(region.start_addr().0).saturating_add(len as u64) > region.len() {
            return None;
        }
        let host = self.get_host_address(addr).ok()? as *const u8;
        // SAFETY: the range is within one region's mapped host memory, and the region outlives `self`.
        Some(unsafe { core::slice::from_raw_parts(host, len) })
    }
    fn host_slice_mut(&self, gpa: u64, len: usize) -> Option<&mut [u8]> {
        let addr = GuestAddress(gpa);
        let region = self.find_region(addr)?;
        if gpa.saturating_sub(region.start_addr().0).saturating_add(len as u64) > region.len() {
            return None;
        }
        let host = self.get_host_address(addr).ok()? as *mut u8;
        // SAFETY: as above; devices own the guest buffer for the duration of the call.
        Some(unsafe { core::slice::from_raw_parts_mut(host, len) })
    }
}

/// Set up the in-kernel irqchip, x2APIC caps, PIT and GSI routing. Shared by the microvm and pc
/// constructors. MEASURED: the PIT is required (the kernel calibrates TSC against it) and GSI routing
/// is required (without it IRQFD/IRQ_LINE go nowhere).
fn setup_irqchip(
    vm: &kvm_ioctls::VmFd,
    max_vcpu_id: u64,
    cfg: &MachineConfig,
    ctl: &control::VmContext,
) -> Result<(), VmmError> {
    let use_split = cfg.irqchip == easy_hypervisor_config::Irqchip::Split;
    // in-kernel irqchip + IOAPIC + PIT. THE PIT IS NOT OPTIONAL: MEASURED, without it the kernel
    // stalls at `tsc: Unable to calibrate against PIT` / `No reference (HPET/PMTIMER) available`
    // and never reaches userspace - it needs a timer to calibrate the TSC.
    // KVM_CAP_SPLIT_IRQCHIP (userspace PIC/IOAPIC + in-kernel LAPIC) is an ALTERNATIVE to
    // KVM_CREATE_IRQCHIP — enabling it after create_irq_chip returns EEXIST. qemu microvm uses this by
    // default (default_kernel_irqchip_split=true), and in this pod it is what lets -smp 2 boot to login
    // (our in-kernel-irqchip path freezes at kernel_init_freeable). Selected by `machine.irqchip`.
    if use_split {
        // ORDER MATTERS (Cloud Hypervisor create_hypervisor_vm does identity-map -> tss -> split in that
        // order): set the identity-map and real-mode TSS addresses BEFORE enabling split-irqchip. With
        // split-irqchip KVM keeps the realmode/BIOS INT emulation, which needs the TSS page; setting
        // them after the split cap (as we did) could leave that path unconfigured. Same constants as
        // qemu/CH (KVM_IDENTITY_MAP_START=0xfffbc000, KVM_TSS_START=0xfffbd000).
        let identity: u64 = 0xfffbc000;
        let tss: u64 = 0xfffbd000;
        let _ = vm.set_identity_map_address(identity);
        let _ = vm.set_tss_address(tss as usize);
        // Enable before any vCPU. args[0] = number of GSI lines routed to the userspace IOAPIC.
        let mut caps: kvm_bindings::kvm_enable_cap = Default::default();
        caps.cap = kvm_bindings::KVM_CAP_SPLIT_IRQCHIP;
        caps.args[0] = 24;
        vm.enable_cap(&caps)
            .map_err(|e| VmmError::Kvm(format!("SPLIT_IRQCHIP: {e}")))?;
        tracing::info!("KVM_CAP_SPLIT_IRQCHIP enabled (userspace IOAPIC, 24 lines)");
    } else {
        vm.create_irq_chip()
            .map_err(|e| VmmError::Kvm(e.to_string()))?;
    }
    // = MODERN x2APIC ONLY: no legacy xAPIC/MMIO path =============================
    // easy-hypervisor targets only the modern interrupt model. Enable KVM's x2APIC API with 32-bit
    // IDs so the guest's `x2apic enabled` mode is fully supported, and pin the max APIC id
    // to our single vCPU (id 0) so CPUID, MADT and the vCPUs all agree.
    {
        let mut cap: kvm_bindings::kvm_enable_cap = Default::default();
        cap.cap = kvm_bindings::KVM_CAP_X2APIC_API;
        // KVM_X2APIC_API_USE_32BIT_IDS (1<<0) | KVM_X2APIC_API_DISABLE_BROADCAST_QUIRK (1<<1)
        cap.args[0] = 0b11;
        match vm.enable_cap(&cap) {
            Ok(()) => tracing::info!("KVM_CAP_X2APIC_API enabled"),
            Err(e) => tracing::warn!("KVM_CAP_X2APIC_API NOT enabled: {e}"),
        }
        let mut cap2: kvm_bindings::kvm_enable_cap = Default::default();
        cap2.cap = kvm_bindings::KVM_CAP_MAX_VCPU_ID;
        // KVM_CREATE_VCPU(id) requires id <= max_vcpu_id. MEASURED: setting this to vcpus-1 (=1 for
        // a 2-vCPU guest) made the AP bring-up unreliable / fail ("AP #1 failed"); using the host
        // maximum (what shipped and passed) is correct — KVM only needs id <= max and the guest
        // drives INIT/SIPI. Keep the host maximum.
        cap2.args[0] = max_vcpu_id.max(1);
        match vm.enable_cap(&cap2) {
            Ok(()) => tracing::info!(max_vcpu_id = cap2.args[0], "KVM_CAP_MAX_VCPU_ID enabled"),
            Err(e) => {
                tracing::warn!(max_vcpu_id = cap2.args[0], err = %e, "KVM_CAP_MAX_VCPU_ID enable failed")
            }
        }
        // TSC-DEADLINE TIMER: a modern per-vCPU clock event on x2APIC + TSC guests. KVM exposes it as a
        // plain capability (checked on the VM fd) — NOT an enable-cap. MEASURED: calling
        // enable_cap(KVM_CAP_TSC_DEADLINE_TIMER) returns EINVAL, so TSC_DEADLINE was never advertised
        // (leaf1 ECX bit24 = 0) and the guest fell back to a PIT/LAPIC tick that does not fire once a
        // second vCPU is up. Checking the extension and advertising the CPUID bit lets the kernel
        // program MSR_IA32_TSCDEADLINE, which KVM arms precisely, so idle vCPUs wake on time (incl. SMP).
        if vm.check_extension_int(kvm_ioctls::Cap::TscDeadlineTimer) > 0 {
            tracing::info!("KVM_CAP_TSC_DEADLINE_TIMER available");
            ctl.tsc_deadline_ok.store(true, std::sync::atomic::Ordering::Relaxed);
        } else {
            tracing::warn!("KVM_CAP_TSC_DEADLINE_TIMER NOT available");
        }
    }
    // qemu always reads the KVM clock after creating the irqchip (kvmclock_create + get_clock). It
    // initializes KVM's in-kernel clock subsystem early; skipping it can leave the LAPIC/timer clock
    // base uninitialized so an idle (HLT) vCPU's one-shot timer never fires. Do the same.
    {
        let _ = vm.get_clock();
    }
    // PIT is required on the in-kernel irqchip path (TSC calibration). With SPLIT_IRQCHIP the in-kernel
    // PIT can't be created (it needs the in-kernel PIC/IOAPIC) -> create_pit2 returns ENOENT.
    if cfg.pit && !use_split {
        // KVM_PIT_SPEAKER_DUMMY: port 0x61 (the PC speaker control) is written by the kernel
        // during timer setup; without this flag that write becomes a VM exit we must handle,
        // and the timer calibration stalls. Firecracker sets exactly this.
        let mut pit = kvm_bindings::kvm_pit_config::default();
        pit.flags = kvm_bindings::KVM_PIT_SPEAKER_DUMMY;
        vm.create_pit2(pit)
            .map_err(|e| VmmError::Kvm(e.to_string()))?;
    }
    // GSI routing (needed with in-kernel irqchip so GSI0/1/2 and the IOAPIC pins are wired):
    // qemu installs this; without it a GSI may have no route and IRQFD/IRQ_LINE go nowhere.
    // With SPLIT_IRQCHIP the PIC/IOAPIC are in userspace, so IRQCHIP routing returns ENOENT — skip it
    // (the userspace IOAPIC would service GSIs 0-23 instead).
    if !use_split {
        const IOAPIC: u32 = 2;
        let mut routes: Vec<(u32, u32, u32)> = Vec::new();
        // Every GSI 0..23 -> IOAPIC pin i. This EXACTLY includes GSI2, which the guest routes its
        // IRQ0 timer to via the MADT ISO override (IRQ0->GSI2). The previous version skipped GSI2
        // (`i != 2`) and added GSI0 twice (PIC + IOAPIC) — a malformed table that left the guest's
        // timer line (GSI2) with NO route, so the 8254/PIT tick never reached the guest and its
        // clockevent stopped. A modern x2APIC guest programs the IOAPIC itself; only the IOAPIC
        // routes are needed here (no separate PIC pin routes for the same GSI).
        // Match qemu's kvm_pc_setup_irq_routing() exactly:
        //   * GSI 0 (ISA IRQ0 / PIT) -> IOAPIC pin 2 (the MADT INT_SRC_OVR IRQ0->GSI2 means the
        //     guest programs IOAPIC pin 2 for its timer; qemu wires the PIT's GSI0 there).
        //   * GSI 2 is NOT routed at all: qemu skips it for both PIC and IOAPIC because GSI2 on
        //     the PIC is the slave-cascade pin, not a device line.
        //   * every other GSI i -> IOAPIC pin i.
        for i in 0..24u32 {
            if i == 2 {
                continue;
            }
            let pin = if i == 0 { 2 } else { i };
            routes.push((i, IOAPIC, pin));
        }
        // ALSO route the legacy ISA IRQs through the 8259 PICs. KVM delivers a KVM_IRQ_LINE to
        // BOTH the in-kernel PIC and the IOAPIC only when a route exists for each: "Not possible to
        // detect if the guest uses the PIC or the IOAPIC. So set the bit in both"
        // (virt/kvm/irq_comm.c). With IOAPIC-only routes, a 16-bit real-mode guest — SeaBIOS's own
        // int16 keyboard handler hooks IRQ1 through the PIC — never saw the keyboard interrupt and
        // spun forever in `dequeue_key`'s yield_toirq() (MEASURED: KolibriOS and ReactOS both stuck
        // at cs=0xf000 rip=0xbdd5 with IF=1 and the scancode still sitting in the i8042). qemu's
        // kvm_irqchip_add_irq_route installs exactly this second set: IRQ 0..7 on the PIC master,
        // 8..15 on the slave. KVM_IRQCHIP_PIC_MASTER/SLAVE are 0/1.
        const PIC_MASTER: u32 = 0;
        const PIC_SLAVE: u32 = 1;
        for i in 0..16u32 {
            if i == 2 {
                // qemu: the cascade pin (PIC master pin 2) has no GSI route of its own. Routing
                // GSI2 to PIC pin 2 let an early GSI2/PIT edge be delivered by the in-kernel
                // 8259 while the guest still had irq_base=0 (vector 0 = #DE), which crashed the
                // 7.0 microvm guest right after local_irq_enable() with "Oops: divide error".
                continue;
            }
            if i < 8 {
                routes.push((i, PIC_MASTER, i));
            } else {
                routes.push((i, PIC_SLAVE, i - 8));
            }
        }
        let mut routing = kvm_bindings::KvmIrqRouting::new(routes.len())
            .map_err(|e| VmmError::Kvm(e.to_string()))?;
        let mut saved: Vec<kvm_bindings::kvm_irq_routing_entry> = Vec::with_capacity(routes.len());
        for (slot, &(gsi, chip, pin)) in routing.as_mut_slice().iter_mut().zip(routes.iter()) {
            slot.gsi = gsi;
            slot.type_ = kvm_bindings::KVM_IRQ_ROUTING_IRQCHIP;
            slot.flags = 0;
            slot.u = kvm_bindings::kvm_irq_routing_entry__bindgen_ty_1 {
                irqchip: kvm_bindings::kvm_irq_routing_irqchip { irqchip: chip, pin },
            };
            saved.push(*slot);
        }
        vm.set_gsi_routing(&routing)
            .map_err(|e| VmmError::Kvm(format!("set_gsi_routing: {e}")))?;
        ctl.set_base_routes(saved);
        tracing::info!(count = routes.len(), "gsi routing installed");
    } else {
        // SPLIT IRQCHIP: qemu still installs GSI routing — one MSI route per IOAPIC pin (GSI 0..23),
        // each pointing at the BSP LAPIC — because the userspace IOAPIC raises a GSI by SIGNALING that
        // route (KVM_SIGNAL_MSI), and the kernel needs the route to exist to deliver it to a LAPIC
        // (kvm_arch_init_irq_routing "reserve MSI routes for signaling interrupts to the local apics").
        // Without these, a userspace-IOAPIC-delivered interrupt (timer GSI2, serial GSI4, ...) has no
        // route and is dropped, which is how the 2-vCPU boot wedges. We build MSI routes for GSI 0..23.
        let mut entries: Vec<kvm_bindings::kvm_irq_routing_entry> = Vec::new();
        for gsi in 0..24u32 {
            let mut e: kvm_bindings::kvm_irq_routing_entry = Default::default();
            e.gsi = gsi;
            e.type_ = kvm_bindings::KVM_IRQ_ROUTING_MSI;
            e.flags = 0;
            // qemu sets the reserved split MSI routes with address_lo=0/data=0 (a pure reservation;
            // the real address/vector is supplied per-call to KVM_SIGNAL_MSI). Match it.
            e.u.msi = kvm_bindings::kvm_irq_routing_msi {
                address_lo: 0,
                address_hi: 0,
                data: 0,
                ..Default::default()
            };
            entries.push(e);
        }
        let mut routing = kvm_bindings::KvmIrqRouting::new(entries.len())
            .map_err(|e| VmmError::Kvm(e.to_string()))?;
        for (slot, ent) in routing.as_mut_slice().iter_mut().zip(entries.iter()) {
            *slot = *ent;
        }
        vm.set_gsi_routing(&routing)
            .map_err(|e| VmmError::Kvm(format!("set_gsi_routing(split): {e}")))?;
        ctl.set_base_routes(entries);
        tracing::info!("split gsi routing installed (24 MSI routes to LAPIC)");
    }

    Ok(())
}

impl MicroVm {
    /// Shared VNC input queue (delegates to the device set).
    pub fn input_queue(
        &self,
    ) -> std::sync::Arc<std::sync::Mutex<std::collections::VecDeque<input::InputEvent>>>
    {
        self.devices
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .input_queue()
    }
    /// Shared display framebuffer (delegates to the device set).
    pub fn display_fb(&self) -> Option<framebuffer::SharedFb> {
        self.devices
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .display_fb()
    }
    /// Build the VM and load+boot-prep the kernel for a `microvm`. The `pc` machine is rejected here — it is a UEFI
    /// machine that grows its own constructor.

    /// The contiguous guest-RAM mapping as `(host_base, len)` — what `snapshot::save`/`load` need.
    /// `host_base` is 0 if the address is unavailable.
    pub fn ram_region(&self) -> (usize, u64) {
        // Guest phys 0 maps to the start of the single memory region, whose host address we read.
        let host = self
            .memory
            .get_host_address(GuestAddress(0))
            .map(|p| p as usize)
            .unwrap_or(0);
        let len = self.memory.last_addr().0.saturating_add(1);
        (host, len)
    }

}

/// Apply the guest-RAM memory policy: prefer transparent hugepages (`MADV_HUGEPAGE`).
///
/// MEASURED: only THP is a win (and it is free). `MADV_HUGEPAGE` tells the kernel to *prefer* 2 MiB
/// THP for this range; it is idempotent under `THP=always` hosts and enables THP under the common
/// `THP=madvise` default. It never fails hard (falls back to 4 KiB).
///
/// NOT prefaulted: an earlier version also did `MADV_WILLNEED` over the whole range to "prefault".
/// MEASURED BUG: on a 4 GiB guest that blocked cold start for ~48 s (it faults every page of the
/// anonymous, mostly-never-touched guest RAM up front) and bloated RSS. A micro-VM guest touches only
/// a small fraction of its RAM during boot, so eager prefault is pure cost. Removed.
///
/// (Explicit hugetlb pools are deliberately NOT used — they need pre-reserved hugepages and fail hard
/// when none exist; THP gets most of the benefit with zero configuration.)
/// Allocate guest RAM according to `config.memory`: anonymous (default), memfd (`memfd_create` +
/// MAP_SHARED), or hugetlbfs (2 MiB hugepages; requires reserved hugepages, fails loudly otherwise).
/// `prealloc` touches every page at startup instead of faulting on first guest access.
/// The guest-RAM memfd kept alive for vhost-user SET_MEM_TABLE (set when `[memory] backend = "memfd"`).
static GUEST_MEMFD: std::sync::OnceLock<std::os::unix::io::RawFd> = std::sync::OnceLock::new();

/// The guest RAM (host base, length) for vhost-user SET_MEM_TABLE; set by the machine constructor.
static GUEST_RAM_REGION: std::sync::OnceLock<(u64, u64)> = std::sync::OnceLock::new();

/// Record the guest RAM host mapping for vhost-user back-ends.
pub fn set_guest_ram_region(host: u64, len: u64) {
    let _ = GUEST_RAM_REGION.set((host, len));
}

/// The guest RAM host mapping (base, length), if a VM has been created.
pub fn guest_ram_region() -> Option<(u64, u64)> {
    GUEST_RAM_REGION.get().copied()
}

/// The active VM's device set (for daemon status queries); set by `MicroVm::run`.
static ACTIVE_DEVICES: std::sync::Mutex<Option<Arc<std::sync::Mutex<Devices>>>> =
    std::sync::Mutex::new(None);

/// Publish the active VM's device set for out-of-band queries (daemon `vhost_user_status`).
pub fn set_active_devices(devices: Arc<std::sync::Mutex<Devices>>) {
    *ACTIVE_DEVICES.lock().unwrap_or_else(|e| e.into_inner()) = Some(devices);
}

/// JSON array of the active VM's device inventory (daemon `inspect`).
pub fn devices_json() -> String {
    match ACTIVE_DEVICES.lock().unwrap_or_else(|e| e.into_inner()).clone() {
        Some(d) => d.lock().unwrap_or_else(|e| e.into_inner()).devices_json(),
        None => "[]".to_string(),
    }
}

/// JSON array of vhost-user device status objects for the active VM (daemon `vhost_user_status`).
pub fn vhost_user_status_json() -> String {
    match ACTIVE_DEVICES.lock().unwrap_or_else(|e| e.into_inner()).clone() {
        Some(d) => d.lock().unwrap_or_else(|e| e.into_inner()).vhost_user_status_json(),
        None => "[]".to_string(),
    }
}

/// Register a memfd as the guest-RAM backing for vhost-user SET_MEM_TABLE (tests / custom setups).
pub fn set_guest_memfd(fd: std::os::unix::io::RawFd) {
    let _ = GUEST_MEMFD.set(fd);
}

/// A dup of the guest-RAM memfd (for vhost-user SET_MEM_TABLE), or None for non-memfd backends.
pub fn guest_memfd_dup() -> Option<std::os::unix::io::RawFd> {
    let &fd = GUEST_MEMFD.get()?;
    // SAFETY: fd is a live memfd owned by the process; dup returns a new owned fd or -1.
    let d = unsafe { libc::dup(fd) };
    if d >= 0 { Some(d) } else { None }
}

#[allow(dead_code)]
pub(crate) fn allocate_guest_memory(
    config: &MachineConfig,
    mem_size: u64,
) -> Result<Arc<GuestMemoryMmap>, VmmError> {
    allocate_guest_memory_ranges(config, &[(GuestAddress(0), mem_size as usize)])
}

/// Like [`allocate_guest_memory`], also returning the per-VM [`crate::guest_mem::VmMemoryMap`]
/// (GPA -> HVA + backing fd) that vhost-user front-ends need. Allocates one contiguous range.
pub(crate) fn allocate_guest_memory_with_map(
    config: &MachineConfig,
    mem_size: u64,
) -> Result<(Arc<GuestMemoryMmap>, Arc<crate::guest_mem::VmMemoryMap>), VmmError> {
    allocate_guest_memory_ranges_with_map(config, &[(GuestAddress(0), mem_size as usize)])
}

/// Allocate guest RAM at the given guest-physical ranges (qemu-style low+high split around the PCI
/// hole). Honors `[memory] backend` (anonymous / memfd / hugetlbfs) and `prealloc`.
pub(crate) fn allocate_guest_memory_ranges(
    config: &MachineConfig,
    ranges: &[(GuestAddress, usize)],
) -> Result<Arc<GuestMemoryMmap>, VmmError> {
    Ok(allocate_guest_memory_ranges_with_map(config, ranges)?.0)
}

/// Like [`allocate_guest_memory_ranges`], also returning the per-VM [`crate::guest_mem::VmMemoryMap`]
/// with one [`crate::guest_mem::RamRegion`] per guest-physical range.
pub(crate) fn allocate_guest_memory_ranges_with_map(
    config: &MachineConfig,
    ranges: &[(GuestAddress, usize)],
) -> Result<(Arc<GuestMemoryMmap>, Arc<crate::guest_mem::VmMemoryMap>), VmmError> {
    use easy_hypervisor_config::MemoryBackend;
    let total: u64 = ranges.iter().map(|(_, l)| *l as u64).sum();
    let mem: GuestMemoryMmap = match config.memory.backend {
        MemoryBackend::Anonymous => GuestMemoryMmap::from_ranges(ranges)
            .map_err(|e| VmmError::Memory(e.to_string()))?,
        MemoryBackend::Memfd => {
            // qemu memory-backend-memfd: anonymous shared memory file with a name, MAP_SHARED.
            let name = std::ffi::CString::new("easy-hypervisor-guest-ram").unwrap();
            // SAFETY: valid C string and flags; returns a new memfd or -1.
            let fd = unsafe { libc::syscall(libc::SYS_memfd_create, name.as_ptr(), libc::MFD_CLOEXEC) };
            if fd < 0 {
                return Err(VmmError::Memory(format!(
                    "memfd_create: {}",
                    std::io::Error::last_os_error()
                )));
            }
            // Keep a dup of the memfd for vhost-user SET_MEM_TABLE (the File is consumed by the
            // mmap helper and dropped, but the mapping and the dup stay alive).
            // SAFETY: fd is a live memfd; dup returns a new owned fd or -1.
            let keep = unsafe { libc::dup(fd as i32) };
            if keep >= 0 {
                let _ = GUEST_MEMFD.set(keep);
            }
            // SAFETY: fd is a freshly created memfd owned by this function; File takes ownership (closes on drop,
            // but mmap keeps the mapping alive after the File is dropped).
            let file = unsafe { <std::fs::File as std::os::unix::io::FromRawFd>::from_raw_fd(fd as i32) };
            file.set_len(total)
                .map_err(|e| VmmError::Memory(format!("memfd ftruncate: {e}")))?;
            let mut off = 0u64;
            let mut entries = Vec::new();
            for (addr, len) in ranges {
                let fo = vm_memory::FileOffset::new(
                    file.try_clone().map_err(|e| VmmError::Memory(format!("memfd clone: {e}")))?,
                    off,
                );
                entries.push((*addr, *len, Some(fo)));
                off += *len as u64;
            }
            GuestMemoryMmap::from_ranges_with_files(&entries)
                .map_err(|e| VmmError::Memory(format!("memfd map: {e}")))?
        }
        MemoryBackend::Hugetlbfs => {
            // Map from the hugetlbfs pool. Requires `nr_hugepages` reserved by the host; guest RAM is
            // rounded up to 2 MiB (hugepage size) so the mapping is valid.
            const HP: u64 = 2 << 20;
            let alloc = (total + HP - 1) & !(HP - 1);
            let path = crate::envcfg::hugetlbfs_dir();
            let p = std::path::Path::new(&path).join(format!("ehyp-{}.mem", std::process::id()));
            let file = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(true)
                .open(&p)
                .map_err(|e| VmmError::Memory(format!("hugetlbfs open {p:?}: {e}")))?;
            file.set_len(alloc)
                .map_err(|e| VmmError::Memory(format!("hugetlbfs ftruncate: {e}")))?;
            let mut off = 0u64;
            let mut entries = Vec::new();
            for (addr, len) in ranges {
                let fo = vm_memory::FileOffset::new(
                    file.try_clone().map_err(|e| VmmError::Memory(format!("hugetlbfs clone: {e}")))?,
                    off,
                );
                entries.push((*addr, *len, Some(fo)));
                off += (*len as u64 + HP - 1) & !(HP - 1);
            }
            let m = GuestMemoryMmap::from_ranges_with_files(&entries)
                .map_err(|e| VmmError::Memory(format!("hugetlbfs map: {e}")))?;
            // Best effort cleanup of the backing file name; the mapping stays valid.
            let _ = std::fs::remove_file(&p);
            m
        }
    };
    for (addr, len) in ranges {
        if let Ok(host) = mem.get_host_address(*addr) {
            apply_memory_policy(host as usize, *len as u64);
            if config.memory.prealloc {
                // SAFETY: host..host+len is the guest RAM mapping owned by the VM; touching every
                // page faults it into the process now, which is what prealloc means.
                unsafe {
                    let mut p = host as *mut u8;
                    let end = p.add(*len);
                    while p < end {
                        std::ptr::write_volatile(p, 0);
                        p = p.add(4096);
                    }
                }
            }
        }
    }
    let mem = Arc::new(mem);
    // Build the per-VM map: one region per guest-physical range (vhost-user needs fd + offset).
    let mut regions = Vec::with_capacity(ranges.len());
    let mut backing_fd: Option<std::os::unix::io::RawFd> = None;
    if let Some(&fd) = GUEST_MEMFD.get() {
        // SAFETY: fd is a live memfd owned by the process; dup returns a new owned fd or -1.
        let d = unsafe { libc::dup(fd) };
        if d >= 0 {
            backing_fd = Some(d);
        }
    }
    let mut off = 0u64;
    for (addr, len) in ranges {
        let host = mem
            .get_host_address(*addr)
            .map_err(|e| VmmError::Memory(format!("guest RAM host address: {e}")))?
            as u64;
        let fd = if config.memory.backend == MemoryBackend::Anonymous {
            None
        } else if let Some(b) = backing_fd {
            // SAFETY: b is a live owned fd; dup returns a new owned fd or -1.
            let d = unsafe { libc::dup(b) };
            if d >= 0 { Some(d) } else { None }
        } else {
            None
        };
        regions.push(crate::guest_mem::RamRegion {
            gpa: addr.0,
            len: *len as u64,
            host,
            fd,
            fd_offset: off,
        });
        off += *len as u64;
    }
    let map = Arc::new(crate::guest_mem::VmMemoryMap::new(regions));
    // Hand the map to construction-time lookups (vhost-user front-ends built during machine setup).
    let _ = crate::guest_mem::set_current(map.clone());
    Ok((mem, map))
}

pub(crate) fn apply_memory_policy(host_base: usize, len: u64) {
    if host_base == 0 || len == 0 {
        return;
    }
    // SAFETY: host_base/len describe the guest RAM mmap owned by the VM (valid for its lifetime);
    // madvise only advises the kernel on that range and cannot move or free it.
    unsafe {
        let p = host_base as *mut libc::c_void;
        let l = len as libc::size_t;
        let thp = libc::madvise(p, l, libc::MADV_HUGEPAGE);
        if thp != 0 {
            tracing::debug!(len_mib = len >> 20, "guest RAM: MADV_HUGEPAGE unavailable (4K pages)");
        }
    }
}

/// Throttled warning for an I/O port we do not model. Keeps each distinct (dir, port) to a handful
/// of log lines so a real model gap is visible without flooding the console.
/// Inject one MSI (an (address, data) pair from a guest-programmed IOAPIC RTE) via KVM_SIGNAL_MSI.
/// The single MSI-injection point for the whole VMM, so the `kvm_msi` struct is built in exactly one
/// place instead of at every device site.
/// Parse the IRQ number from a `virtio_mmio.device=512@0xADDR:IRQ` cmdline token, if present.
/// Lets a guest select a virtio GSI base different from the default 5 (e.g. NetBSD/MICROVM on 24).
fn parse_virtio_mmio_irq(cmdline: &str) -> Option<u32> {
    for tok in cmdline.split_whitespace() {
        if let Some(rest) = tok.strip_prefix("virtio_mmio.device=") {
            // rest = "<size>@<addr>:<irq>"
            if let Some(irq) = rest.rsplit(':').next() {
                if let Ok(v) = irq.parse::<u32>() {
                    return Some(v);
                }
            }
        }
    }
    None
}

fn signal_msi_raw(vm: &kvm_ioctls::VmFd, addr: u64, data: u32) -> Result<(), kvm_ioctls::Error> {
    let msi = kvm_bindings::kvm_msi {
        address_lo: (addr & 0xffff_ffff) as u32,
        address_hi: (addr >> 32) as u32,
        data,
        flags: 0,
        devid: 0,
        pad: [0; 12],
    };
    match vm.signal_msi(msi) {
        Ok(ret) => {
            if crate::envcfg::flag("EHYP_TRACE_ATAPI") {
                eprintln!("KVM_SIGNAL_MSI addr={:#x} data={:#x} ret={}", addr, data, ret);
            }
            Ok(())
        }
        Err(e) => Err(e),
    }
}

/// Process-wide ACPI PM timer base. ONE instant for ALL readers (the PM1a status overflow check and
/// the PM_TMR value at 0x608) so both handlers derive the same monotonic 3.579545 MHz counter. Two
/// separate OnceLock STARTs initialized at different first-call times produced mutually inconsistent
/// PM-timer values; FreeBSD's DELAY()/timecounter reads PM_TMR in a loop and could then wait forever.
fn pm_timer_ticks() -> u32 {
    use std::sync::OnceLock;
    static START: OnceLock<std::time::Instant> = OnceLock::new();
    let t0 = START.get_or_init(std::time::Instant::now);
    let ns = t0.elapsed().as_nanos() as u64;
    ((ns * 3_579_545 / 1_000_000_000) as u32) & 0x00FF_FFFF
}

/// PM-timer ticks (3.579545 MHz, 24-bit) derived from the KVM **guest clock** (`get_clock().clock` =
/// guest NS since reset), NOT host wall-clock. WHY: the Windows HAL calibrates TSC against this
/// timer read at port 0x608; a host-wall-clock basis gives a bogus PM-timer->TSC frequency and the
/// guest bugchecks/spins at high IRQL. OVMF points FADT PM_TMR at 0x608 and does not emulate it.
/// Using ONE guest-clock source makes PM-timer and TSC advance together, as qemu's
/// QEMU_CLOCK_VIRTUAL does. Fall back to the wall-clock base only if get_clock fails.
pub(crate) fn pm_timer_ticks_clock(vm: &kvm_ioctls::VmFd) -> u32 {
    // MEASURED (AMD CI runners, host_is_intel=false): KVM_GET_CLOCK returns a non-positive
    // `clock` before the guest clock is published. The old `.max(0)` clamped that to 0 forever,
    // so the PM timer at port 0x608 read constant 0; OVMF's PM-timer wait loop (`in eax,dx` at
    // 0xbff64591, rdx=0x608) never advanced and the firmware hung before the boot loader
    // (Bliss black screen; RIP sampler showed 4.4M samples in that single loop).
    // While the guest clock is non-positive, fall back to the monotonic host-clock base (the
    // same source the PM1 overflow status uses), and never go backwards at the hand-over.
    let clk = vm.get_clock();
    if crate::envcfg::flag("EHYP_CLOCK_DIAG") {
        use std::sync::{Mutex, OnceLock};
        static LAST: OnceLock<Mutex<std::time::Instant>> = OnceLock::new();
        let m = LAST.get_or_init(|| Mutex::new(std::time::Instant::now() - std::time::Duration::from_secs(99)));
        let mut t = m.lock().unwrap_or_else(|e| e.into_inner());
        if t.elapsed().as_millis() >= 1000 {
            *t = std::time::Instant::now();
            match &clk {
                Ok(c) => eprintln!("CLOCK_DIAG clock={} flags={:#x}", c.clock, c.flags),
                Err(e) => eprintln!("CLOCK_DIAG err={e}"),
            }
        }
    }
    let ticks = match clk {
        Ok(c) if c.clock > 0 => {
            ((c.clock as u128 * 3_579_545u128 / 1_000_000_000u128) as u32) & 0x00FF_FFFF
        }
        _ => pm_timer_ticks(),
    };
    // Monotonic floor: at most advance by host elapsed since the previous read, so a source
    // hand-over (host-clock base -> guest clock) cannot jump backwards and stall a wait loop.
    {
        use std::sync::{Mutex, OnceLock};
        static LAST: OnceLock<Mutex<(u32, std::time::Instant)>> = OnceLock::new();
        let m = LAST.get_or_init(|| Mutex::new((ticks, std::time::Instant::now())));
        let mut st = m.lock().unwrap_or_else(|e| e.into_inner());
        let floor = st.0.wrapping_add(
            ((st.1.elapsed().as_nanos() as u128 * 3_579_545u128 / 1_000_000_000u128) as u32)
                & 0x00FF_FFFF,
        ) & 0x00FF_FFFF;
        let out = if ((ticks.wrapping_sub(floor) as i32) as u32 & 0x8000_0000) != 0 {
            floor
        } else {
            ticks
        };
        st.0 = out;
        st.1 = std::time::Instant::now();
        out
    }
}

fn warn_unmodeled_io(dir: &str, port: u16) {
    use std::collections::HashSet;
    use std::sync::Mutex;
    use std::sync::OnceLock;
    // Ports that are DELIBERATELY absent (not a model gap), so no warning:
    //  - PCI config (0xCF8/0xCFC/0xCF9): qemu microvm with pcie=off has no PCI bus; reading them as
    //    0xFF is exactly what the reference does. FreeBSD probes them and correctly finds no device.
    //  - 0x80 (POST/delay), 0x92 (A20), 0x70/0x71 (CMOS index/data), 0x61 (speaker, handled by KVM PIT).
    const KNOWN_ABSENT: &[u16] = &[0xCF8, 0xCFC, 0xCFD, 0xCFE, 0xCFF, 0xCF9, 0x80, 0x92, 0x61];
    if KNOWN_ABSENT.contains(&port) {
        return;
    }
    static SEEN: OnceLock<Mutex<HashSet<(String, u16)>>> = OnceLock::new();
    let set = SEEN.get_or_init(|| Mutex::new(HashSet::new()));
    let mut g = set.lock().unwrap_or_else(|e| e.into_inner());
    if g.len() < 64 && g.insert((dir.to_string(), port)) {
        tracing::warn!(
            dir,
            port = format!("{:#x}", port),
            "unmodeled I/O port access"
        );
    }
}

/// Apply the fixed Skylake-Client-v4 CPU model (qemu target/i386/cpu.c, version 4) to the
/// host-supported CPUID entries in place. This is a pure transform so it can be unit-tested against
/// the reference definition. `tsc_deadline` reflects whether KVM_CAP_TSC_DEADLINE_TIMER is usable.
///
/// PRINCIPLE (learned from FreeBSD-only bugs): the CPU a guest sees is a CLOSED, declared model, not
/// the host passed through. Leaves above the model bounds are zeroed (host-leak guard); the model's
/// identity, topology, feature masks and TSC/XSAVE leaves are set explicitly; leaf 0xD is left alone
/// because it must match KVM's real XSAVE area.
/// Add the KVM PV Timing Info leaf (CPUID 0x40000010: EAX = TSC kHz, EBX = local-APIC bus frequency)
/// to `entries`, raising the KVM signature leaf's max basic leaf so the guest probes it. This is what
/// Cloud Hypervisor does explicitly; the host-supported CPUID does not include this leaf. A Linux KVM
/// guest reads it to learn the exact TSC rate instead of calibrating — impossible in split-irqchip,
/// which has no in-kernel PIT — so without it the TSC-deadline timer is armed against the wrong
/// frequency and the idle vCPU never wakes.

#[cfg(feature = "boot-bzimage")]
fn add_e820(
    params: &mut linux_loader::loader::bootparam::boot_params,
    addr: u64,
    size: u64,
    typ: u32,
) -> Result<(), VmmError> {
    let n = params.e820_entries as usize;
    if n >= params.e820_table.len() {
        return Err(VmmError::Memory("e820 table full".into()));
    }
    params.e820_table[n].addr = addr;
    params.e820_table[n].size = size;
    params.e820_table[n].r#type = typ;
    params.e820_entries += 1;
    Ok(())
}

/// Whether this environment can run KVM — fail fast with a clear message.
pub fn kvm_available() -> bool {
    std::path::Path::new("/dev/kvm").exists()
}

/// Install the SIGTERM/SIGINT handler early (before VM creation), so a supervisor's stop request during
/// setup is not the default terminate action but sets `SHUTDOWN`: the run loop then sees it and returns
/// Ok, letting destructors flush the overlay and close fds. Safe to call more than once.
/// Ask a running `MicroVm::run()` to stop cleanly (same flag SIGTERM sets). Used by the daemon's
/// `stop` command. The run loop returns Ok and destructors flush the overlay.
/// Kick the BSP out of KVM_RUN with a direct SIGUSR1 so it re-enters the run loop (reaps devices,
/// injects pending IRQs). Unlike the shared wake eventfd (which coalesces and whose reactor thread can
/// miss the edge), this is a per-call signal to the BSP thread: the worker's virtio-blk completion path
/// uses it so a HLT-parked vCPU is woken for EVERY completion, not just when the coalesced eventfd
/// happens to fire. No-op before the run loop records its tid.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_and_derive_mac() {
        assert_eq!(
            parse_mac("52:54:00:56:4d:01"),
            Some([0x52, 0x54, 0x00, 0x56, 0x4d, 0x01])
        );
        assert_eq!(parse_mac("52:54:00:56:4d"), None);
        assert_eq!(parse_mac("zz:54:00:56:4d:01"), None);
        // derived MACs are stable and distinct per tap name, and locally administered (0x52 first byte)
        let a1 = derive_mac("ee-0");
        let a2 = derive_mac("ee-0");
        let b = derive_mac("ee-1");
        assert_eq!(a1, a2, "deterministic per name");
        assert_ne!(a1, b, "distinct names -> distinct MACs");
        assert_eq!(a1[0], 0x52, "locally administered unicast prefix");
        assert_eq!(format_mac(&a1).split(':').count(), 6);
    }

    #[test]
    fn gdt_code_descriptor() {
        // 64-bit code: flags 0xa09b -> access 0x9b, flags 0xa (L=1, G=1).
        let e = gdt_entry(0xa09b, 0, 0xfffff);
        assert_eq!(e & 0xffff, 0xffff); // limit low
        assert_eq!((e >> 40) & 0xff, 0x9b); // access
    }

    #[cfg(feature = "boot-bzimage")]
    #[test]
    fn e820_fills_entries() {
        let mut p = linux_loader::loader::bootparam::boot_params::default();
        add_e820(&mut p, 0, 0x9fc00, 1).unwrap();
        add_e820(&mut p, 0x100000, 0x1000, 1).unwrap();
        assert_eq!(p.e820_entries, 2);
        // `boot_params` is a packed struct: read the field through a raw pointer rather than forming
        // an unaligned reference (E0793).
        // SAFETY: `e820_table` is a fixed-size array inside the packed `boot_params`; `as_ptr().add(1)`
        // stays within it, and `read_unaligned` reads a u64 without forming a reference to a misaligned
        // packed field.
        let addr = unsafe {
            let base = p.e820_table.as_ptr().add(1) as *const u8;
            (base as *const u64).read_unaligned()
        };
        assert_eq!(addr, 0x100000);
    }
}
