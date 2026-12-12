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
//
// Without the `kvm` feature this crate is `no_std` (the easyos build): the remaining modules --
// `hv` (seam), `hv_regs` (architectural state), `virtio_ring` (split-virtqueue), `hv_easyos` (the
// easyos SYS_VCPU_* backend) -- use only `core` + `alloc`. The `kvm` feature re-enables std for the
// full Linux VMM.
#![cfg_attr(not(feature = "kvm"), no_std)]
extern crate alloc;

// ---- Backend-neutral core: always built ------------------------------------------------
// `hv` holds the hypervisor seam (Exit/IoAccess, HvError, GuestMem, the backend traits);
// `virtio_ring` is the backend-neutral split-virtqueue walker. Both are generic over `GuestMem`
// and pull in no KVM/vm-memory/libc/tokio. This is the "same code" the easyos build compiles.
pub mod dispatch;
pub mod hv;
pub mod hv_easyos;
pub mod hv_regs;
pub mod policy;
pub mod virtio_ring;

// ---- KVM backend + full Linux VMM: `kvm` feature only ----------------------------------
// Everything below drives a real KVM VM: it needs kvm-ioctls/kvm-bindings, vm-memory, libc,
// tokio, io_uring, and the host filesystem/sockets. Gated behind `kvm` (on by default) so the
// crate can be built — eventually on `no_std`/easyos — with those deps absent.
#[cfg(feature = "kvm")]
pub mod acpi;
#[cfg(feature = "kvm")]
pub mod acpi_aml;
#[cfg(feature = "kvm")]
pub mod acpi_pm;
#[cfg(feature = "kvm")]
pub mod cpuio;
#[cfg(feature = "kvm")]
pub mod exec;
#[cfg(feature = "kvm")]
pub mod hv_kvm;
#[cfg(feature = "kvm")]
pub mod vp;
#[cfg(feature = "kvm")]
pub mod ahci;
#[cfg(feature = "kvm")]
pub mod cmos;
#[cfg(feature = "kvm")]
pub mod dma;
#[cfg(feature = "kvm")]
pub mod firmware;
#[cfg(feature = "kvm")]
pub mod fw_cfg;
#[cfg(feature = "kvm")]
pub mod ged;
#[cfg(feature = "kvm")]
pub mod hpet;
#[cfg(feature = "kvm")]
pub mod i8042;
#[cfg(feature = "kvm")]
pub mod ioapic;
#[cfg(feature = "kvm")]
pub mod mptable;
#[cfg(feature = "kvm")]
pub mod nvme;
#[cfg(feature = "kvm")]
pub mod pci;
#[cfg(feature = "kvm")]
pub mod pit_pic;
#[cfg(feature = "kvm")]
pub mod smbios;
#[cfg(feature = "kvm")]
pub mod virtio_pci_blk;
#[cfg(feature = "kvm")]
pub mod virtio_pci_gpu;
#[cfg(feature = "kvm")]
pub mod virtio_pci_net;

#[cfg(feature = "kvm")]
pub mod agent_reverse;
#[cfg(feature = "kvm")]
pub mod bus;
#[cfg(feature = "kvm")]
pub mod cpumodel;
#[cfg(feature = "kvm")]
pub mod defer;
#[cfg(feature = "kvm")]
pub mod device_io;
#[cfg(feature = "kvm")]
pub mod devices;
#[cfg(feature = "kvm")]
pub use devices::{DevCtx, Devices};
#[cfg(feature = "kvm")]
pub mod disk;
#[cfg(feature = "kvm")]
pub mod diskfile;
#[cfg(feature = "kvm")]
pub mod guest_agent;
#[cfg(feature = "kvm")]
pub mod machine_ap;
#[cfg(feature = "kvm")]
pub mod machine_create;
#[cfg(feature = "kvm")]
pub mod machine_pc;
#[cfg(feature = "kvm")]
pub mod machine_run;
#[cfg(feature = "kvm")]
pub mod metrics;
#[cfg(feature = "kvm")]
pub mod multiboot;
#[cfg(feature = "kvm")]
pub mod share;
#[cfg(feature = "kvm")]
pub mod snapshot;
#[cfg(feature = "kvm")]
pub mod tap;
#[cfg(feature = "kvm")]
pub mod tpm_tis;
#[cfg(feature = "kvm")]
pub mod uart8250;
#[cfg(feature = "kvm")]
pub mod virtio_balloon;
#[cfg(feature = "kvm")]
pub mod virtio_blk;
#[cfg(feature = "kvm")]
pub mod virtio_blk_worker;
#[cfg(feature = "kvm")]
pub mod virtio_gpu;
#[cfg(feature = "kvm")]
pub mod virtio_input;
#[cfg(feature = "kvm")]
pub mod virtio_net;
#[cfg(feature = "kvm")]
pub mod vnc;

#[cfg(feature = "kvm")]
use std::io::Write;
#[cfg(feature = "kvm")]
use std::sync::Arc;

#[cfg(feature = "kvm")]
use kvm_ioctls::{Kvm, VcpuExit};
#[cfg(feature = "kvm")]
use vm_memory::{Bytes, GuestAddress, GuestMemoryBackend, GuestMemoryMmap, GuestMemoryRegion};

#[cfg(feature = "kvm")]
use easyemu_config::{MachineConfig, MachineKind};
#[cfg(feature = "kvm")]
use virtio_blk::VirtioBlkMmio;
#[cfg(feature = "kvm")]
use virtio_gpu::VirtioGpuMmio;
#[cfg(feature = "kvm")]
use virtio_net::VirtioNetMmio;

#[cfg(feature = "kvm")]
// Linux boot protocol memory layout (the addresses Cloud Hypervisor and Firecracker use).
const KERNEL_LOAD_ADDR: u64 = 0x10_0000; // 1 MiB
#[cfg(feature = "kvm")]
const CMDLINE_ADDR: u64 = 0x2_0000;
#[cfg(feature = "kvm")]
const ZERO_PAGE_START: u64 = 0x7000;
#[cfg(feature = "kvm")]
const BOOT_GDT_OFFSET: u64 = 0x500;
#[cfg(feature = "kvm")]
const BOOT_IDT_OFFSET: u64 = 0x520;
#[cfg(feature = "kvm")]
const PML4_START: u64 = 0x9000;
#[cfg(feature = "kvm")]
const PDPTE_START: u64 = 0xA000;
#[cfg(feature = "kvm")]
const PDE_START: u64 = 0xB000;
#[cfg(feature = "kvm")]
const BOOT_STACK_POINTER: u64 = 0x8FF0;
#[cfg(feature = "kvm")]

// = PVH (x86/HVM direct boot ABI) layout for ELF kernels (NetBSD/FreeBSD, and Linux vmlinux) =========
// The guest is entered in 32-bit protected mode with %ebx -> hvm_start_info; see
// include/hw/xen/start_info.h and qemu's pvh_main.c. Nothing is loaded at physical 0, so these low
// addresses are free: we place the start_info, its memmap table and the kernel command line below
// 1 MiB (where the CPU's first fetch and the 16-bit->32-bit path can reach them).
const PVH_START_INFO_ADDR: u64 = 0x6000; // hvm_start_info struct
#[cfg(feature = "kvm")]
const PVH_MEMMAP_ADDR: u64 = 0x7000; // hvm_memmap_table_entry array
#[cfg(feature = "kvm")]
const PVH_CMDLINE_ADDR: u64 = 0x2_0000; // zero-terminated command line (same slot as bzImage's)
#[cfg(feature = "kvm")]
const XEN_HVM_START_MAGIC_VALUE: u32 = 0x336e_c578;
#[cfg(feature = "kvm")]
const E820_RAM: u32 = 1;
#[cfg(feature = "kvm")]
const E820_RESERVED: u32 = 2;
#[cfg(feature = "kvm")]

// virtio-mmio transport region and its IRQ. Aligned to qemu's microvm reference
// (hw/i386/microvm.c + include/hw/i386/microvm.h): VIRTIO_MMIO_BASE = 0xfeb00000, one transport per
// `base + i*512` slot. qemu's DEFAULT microvm enables a second IOAPIC (ioapic2) and puts virtio IRQs on
// GSIs 24..47 (virtio_irq_base = IO_APIC_SECONDARY_IRQBASE = 24). KVM's in-kernel irqchip only models
// IOAPIC0, so we emulate IOAPIC2 in userspace (module ioapic) at 0xfed00000 and inject its vectors via
// KVM_SIGNAL_MSI — giving the guest the same topology as qemu (two IOAPICs, virtio on 24+).
const VIRTIO_MMIO_BASE: u64 = 0xFEB0_0000;
#[cfg(feature = "kvm")]
const VIRTIO_MMIO_LEN: u64 = 0x200;
#[cfg(feature = "kvm")]
const VIRTIO_IRQ_BASE: u32 = 24;
#[cfg(feature = "kvm")]
// Slot 0: virtio-blk.
const VIRTIO_MMIO_ADDR: u64 = VIRTIO_MMIO_BASE;
#[cfg(feature = "kvm")]
const VIRTIO_GSI: u32 = VIRTIO_IRQ_BASE + 0;
#[cfg(feature = "kvm")]
// Slot 1: virtio-net.
const VIRTIO_NET_ADDR: u64 = VIRTIO_MMIO_BASE + 1 * VIRTIO_MMIO_LEN;
#[cfg(feature = "kvm")]
const VIRTIO_NET_GSI: u32 = VIRTIO_IRQ_BASE + 1;
#[cfg(feature = "kvm")]
// Slot 2: virtio-gpu.
const VIRTIO_GPU_ADDR: u64 = VIRTIO_MMIO_BASE + 2 * VIRTIO_MMIO_LEN;
#[cfg(feature = "kvm")]
// Slots 3/4: virtio-input keyboard + tablet (only when EASYEMU_INPUT + display).
const VIRTIO_INPUT_KBD_ADDR: u64 = VIRTIO_MMIO_BASE + 3 * VIRTIO_MMIO_LEN;
#[cfg(feature = "kvm")]
const VIRTIO_INPUT_TAB_ADDR: u64 = VIRTIO_MMIO_BASE + 4 * VIRTIO_MMIO_LEN;
#[cfg(feature = "kvm")]
// Slot 5: virtio-balloon (only when machine.balloon).
const VIRTIO_BALLOON_ADDR: u64 = VIRTIO_MMIO_BASE + 5 * VIRTIO_MMIO_LEN;
#[cfg(feature = "kvm")]
/// TPM 2.0 TIS over MMIO (only when machine.tpm). The TCG TIS MMIO region lives at 0xFED40000 on x86
/// (qemu's tpm-tis default), 4 KiB per locality; we expose locality 0 at this base.
const TPM_TIS_ADDR: u64 = 0xFED4_0000;
#[cfg(feature = "kvm")]
const TPM_TIS_LEN: u64 = 0x1000;
#[cfg(feature = "kvm")]
const TPM_TIS_GSI: u32 = 8;
#[cfg(feature = "kvm")]
// Slot 6: spare slot for a HOT-ADDED virtio-blk (machine.hotplug pre-declares it in the DSDT).
const VIRTIO_HOTPLUG_ADDR: u64 = VIRTIO_MMIO_BASE + 6 * VIRTIO_MMIO_LEN;
#[cfg(feature = "kvm")]
const VIRTIO_GPU_GSI: u32 = VIRTIO_IRQ_BASE + 2;
#[cfg(feature = "kvm")]
// PCI ECAM window (MCFG). 256MB covers bus 0; a microvm/q35 bus needs far less but ECAM size for one
// bus is 1MB; we reserve 16MB at 0xB0000000 (below the 4GiB MMIO hole, above RAM at 512MiB).
const PCI_ECAM_ADDR: u64 = 0xB000_0000;
#[cfg(feature = "kvm")]
const PCI_ECAM_SIZE: u64 = 0x1000_0000; // 256 MiB = 256 buses * 1MiB (ECAM covers bus 0..0xff)
#[cfg(feature = "kvm")]
const PCI_BLK_GSI: u32 = 15;
#[cfg(feature = "kvm")]
/// IRQ line for the pc machine's virtio-gpu (PCI function) so the firmware/OS sees its completion.
const PCI_GPU_GSI: u32 = 16;
#[cfg(feature = "kvm")]
/// Legacy INTx GSI advertised in _PRT for the NVMe controller (it additionally uses MSI).
const PCI_NVME_GSI: u32 = 17;
#[cfg(feature = "kvm")]
/// Legacy INTx GSI for the pc machine's virtio-net NIC (present so the guest has a link, matching the
/// qemu q35 reference which always offers a virtio-net NIC).
const PCI_NET_GSI: u32 = 18;
#[cfg(feature = "kvm")]
/// Legacy INTx GSI for the optional NoCloud cloud-init seed disk (virtio-blk @dev6).
const PCI_SEED_GSI: u32 = 19;
#[cfg(feature = "kvm")]
const IOAPIC_GSI_BASE: u32 = 0;
#[cfg(feature = "kvm")]

// control-register / EFER bits for long mode.
const X86_CR0_PE: u64 = 1 << 0;
#[cfg(feature = "kvm")]
const X86_CR0_PG: u64 = 1 << 31;
#[cfg(feature = "kvm")]
const X86_CR4_PAE: u64 = 1 << 5;
#[cfg(feature = "kvm")]
const EFER_LME: u64 = 1 << 8;
#[cfg(feature = "kvm")]
const EFER_LMA: u64 = 1 << 10;
#[cfg(feature = "kvm")]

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
#[cfg(feature = "kvm")]

impl From<crate::hv::HvError> for VmmError {
    fn from(e: crate::hv::HvError) -> Self {
        VmmError::Setup(e.to_string())
    }
}
#[cfg(feature = "kvm")]

/// A booted-or-bootable microvm.
static TSC_DEADLINE_OK: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
#[cfg(feature = "kvm")]
static BSP_TID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
#[cfg(feature = "kvm")]
/// The guest's current LAPIC-timer vector (from LAPIC reg 0x320), published by the run loop for the
/// host timer thread to inject. 0 = not yet programmed.
static BSP_TIMER_VEC: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);
#[cfg(feature = "kvm")]
/// vCPU thread ids for the stall watchdog (diagnostic).
static AP_TIDS: std::sync::Mutex<Vec<u64>> = std::sync::Mutex::new(Vec::new());
#[cfg(feature = "kvm")]
/// Millisecond timestamp of the last vCPU exit, for the stall watchdog (diagnostic).
static LAST_EXIT_MS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
#[cfg(feature = "kvm")]
/// Set by the BSP just before it first enters the guest (KVM_RUN). AP threads wait for it so they do
/// not hammer KVM_RUN during the BSP's guest setup, which was one source of an early-boot race.
static BSP_ENTERED_GUEST: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
#[cfg(feature = "kvm")]

/// Result of servicing one vCPU exit.
#[derive(PartialEq, Eq, Clone, Copy, Debug)]
pub enum ExitAction {
    Continue,
    Stop,
}
#[cfg(feature = "kvm")]

fn now_millis() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}
#[cfg(feature = "kvm")]

/// Read a DIAGNOSTIC env switch. These are escape hatches used only while debugging a specific guest
/// on a specific host (e.g. EASYEMU_NO_X2APIC, EASYEMU_NO_TSD) to A/B one hypothesis at a time. They
/// are honoured ONLY in debug builds: a release binary ignores them, so production behaviour is fixed
/// and cannot be silently altered by a stray environment variable (Cloud Hypervisor / Firecracker have
/// no such runtime behaviour switches either). A real feature is a Config field or a compile feature.
#[inline]
fn dbg_env(name: &str) -> bool {
    #[cfg(debug_assertions)]
    {
        std::env::var(name).is_ok()
    }
    #[cfg(not(debug_assertions))]
    {
        let _ = name;
        false
    }
}
#[cfg(feature = "kvm")]

/// Set by the SIGTERM/SIGINT handler. The run loop checks it each iteration and exits cleanly so the
/// MicroVm's destructors run (fds close, the disk overlay flushes) — this is what lets an external
/// supervisor stop a VM without a dirty overlay or a half-serviced virtio queue.
static SHUTDOWN: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
#[cfg(feature = "kvm")]
/// Set by `request_vm_stop()`: stops the CURRENT VM only, WITHOUT marking the whole process as shutting
/// down. The daemon uses this for its `stop` command (tear down the guest, keep serving); SIGTERM uses
/// `SHUTDOWN` instead, which also ends `easyemu serve`'s loop.
static VM_STOP: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
#[cfg(feature = "kvm")]
/// Set by `pause_vm()`; the run loop stops entering KVM_RUN and spin-holds (sleeping) until cleared.
/// Snapshot, and the daemon's pause, use this: the vCPU must be OUTSIDE KVM_RUN so its full state can be
/// read/restored consistently.
static PAUSED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
#[cfg(feature = "kvm")]

/// A pending hotplug request, serviced by the run loop (which holds `&mut MicroVm`). `Some(path)` = add,
/// `Some("")` = remove. The daemon sets it; the loop applies it in `drive_irq_lines` and clears it.
static HOTPLUG_REQ: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);
#[cfg(feature = "kvm")]

/// Event-driven wake: an eventfd that any producer thread (VNC input, tap RX, serial RX) writes to.
/// A single epoll thread waits on it (blocking, no polling sleep) and kicks the BSP out of KVM_RUN so
/// the run loop drains the queues. This replaces the old `sleep(5ms)` watcher loops.
static WAKE_FD: std::sync::OnceLock<std::os::unix::io::RawFd> = std::sync::OnceLock::new();
#[cfg(feature = "kvm")]

/// Notify the VMM that an input/net/serial event is pending. Cheap: one 8-byte write to the eventfd.
pub fn notify_wake() {
    if let Some(&fd) = WAKE_FD.get() {
        let one = 1u64.to_ne_bytes();
        // SAFETY: fd is a valid eventfd owned by the process; write of 8 bytes is the eventfd protocol.
        unsafe {
            libc::write(fd, one.as_ptr() as *const _, 8);
        }
    }
}
#[cfg(feature = "kvm")]

/// Dispatch to notify_wake (used by the input queue from VNC etc.).
pub fn wake() {
    notify_wake();
}
#[cfg(feature = "kvm")]

/// Ask the run loop to hot-add a disk at the spare slot (empty path = hot-remove).
pub fn request_hotplug(path: &str) {
    *HOTPLUG_REQ.lock().unwrap_or_else(|e| e.into_inner()) = Some(path.to_string());
}
#[cfg(feature = "kvm")]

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
#[cfg(feature = "kvm")]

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
#[cfg(feature = "kvm")]

fn format_mac(m: &[u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        m[0], m[1], m[2], m[3], m[4], m[5]
    )
}
#[cfg(feature = "kvm")]

/// Wake the BSP vCPU out of KVM_RUN (so the run loop re-enters and drains device queues). Used by the
/// tap reader thread and the input watcher. A no-op before the run loop has published its thread id.
fn wake_bsp() {
    // Route through the event-driven wake (tap reader uses this): the epoll thread kicks the BSP.
    notify_wake();
}
#[cfg(feature = "kvm")]
#[cfg(unix)]
extern "C" fn sigusr1_noop(_sig: libc::c_int) {}
#[cfg(feature = "kvm")]

/// SIGTERM/SIGINT handler: mark shutdown and kick the BSP out of KVM_RUN (same SIGUSR1 wake the
/// input watcher uses) so a HLT-parked vCPU notices promptly. Async-signal-safe: only an atomic store
/// and pthread_kill.
#[cfg(unix)]
extern "C" fn sigterm_handler(_sig: libc::c_int) {
    SHUTDOWN.store(true, std::sync::atomic::Ordering::SeqCst);
    let t = BSP_TID.load(std::sync::atomic::Ordering::Relaxed);
    if t != 0 {
        // SAFETY: `t` is a pthread_t the run loop stored from its own pthread_self(); pthread_kill only
        // sends a signal to that thread and takes no user pointer.
        unsafe {
            libc::pthread_kill(t as libc::pthread_t, libc::SIGUSR1);
        }
    }
}
#[cfg(feature = "kvm")]

/// How the guest kernel is entered: the Linux bzImage boot protocol (64-bit entry, %rsi=zero page)
/// or the PVH x86/HVM direct boot ABI (32-bit protected mode, %ebx=hvm_start_info).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KernelFormat {
    BzImage,
    Pvh,
    /// Multiboot v1 (Unikraft etc.): 32-bit protected mode, %eax=0x2BADB002, %ebx=&multiboot_info.
    Multiboot,
    /// UEFI: the vCPU is entered at the x86 reset vector and runs OVMF (the `pc` machine). No kernel
    /// is loaded by easyemu - the firmware finds and boots the disk.
    Uefi,
}
#[cfg(feature = "kvm")]

pub struct MicroVm {
    pub(crate) _kvm: Kvm,
    pub(crate) vm: std::sync::Arc<kvm_ioctls::VmFd>,
    pub(crate) memory: Arc<GuestMemoryMmap>,
    /// Backing store for the OVMF firmware region (slot 1), kept alive for the VM's lifetime.
    pub(crate) _fw_memory: Option<Arc<GuestMemoryMmap>>,
    pub(crate) split_irqchip: bool,
    /// Base GSI of the virtio-mmio transports: 24 (ioapic2, ACPI-on) or 5 (acpi=off). Run() uses it to
    /// decide irqfd (GSI<24, in-kernel IOAPIC0) vs KVM_SIGNAL_MSI (GSI>=24, userspace IOAPIC2).
    pub(crate) virtio_irq_base: u32,
    /// The ECAM (MMCONFIG) base address the machine advertises in MCFG, so the MMIO handler decodes
    /// the same window the guest was told about (microvm: 0xB0000000, pc: 0xE0000000).
    pub(crate) ecam_base: u64,
    /// The console log path, so the paced-PIT thread can wait until systemd is up before pulsing.
    pub(crate) serial_path_for_tick: Option<String>,
    /// Which boot protocol the loaded kernel uses; the run loop picks the entry point accordingly.
    pub(crate) kernel_format: KernelFormat,
    /// The RIP the vCPU must start at (bzImage 64-bit entry, or the PVH 32-bit entry).
    pub(crate) entry_rip: u64,
    /// Number of vCPUs to run (BSP + APs). APs are spawned as bare KVM_RUN threads.
    pub(crate) vcpus: u8,
    /// Bring up secondary vCPUs (APIC INIT/SIPI). From `machine.smp`.
    pub(crate) smp: bool,
    /// The devices and their shared state (CH-style DeviceManager): every vCPU services its own
    /// MMIO/PIO exits against this set under a short lock, so an AP never forwards to the BSP.
    pub(crate) devices: std::sync::Arc<std::sync::Mutex<Devices>>,
    /// Immutable context the device manager needs (vm fd, memory, IRQ layout).
    pub(crate) ctx: DevCtx,
    /// Cooperative yield request for the per-VP loop (OpenVMM's `NeedsYield`). Pause/snapshot/stop and
    /// future device notifications request a yield here; the loop honours it at the top of each iteration.
    pub(crate) vp_yield: std::sync::Arc<cpuio::NeedsYield>,
}
#[cfg(feature = "kvm")]

fn kvm_segment_from_gdt(entry: u64, table_index: u8) -> crate::hv_regs::Segment {
    let get = |v: u64, shift: u64, mask: u64| ((v & mask) >> shift) as u32;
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
#[cfg(feature = "kvm")]

fn gdt_entry(flags: u16, base: u32, limit: u32) -> u64 {
    ((u64::from(base) & 0xff00_0000) << (56 - 24))
        | ((u64::from(flags) & 0x0000_f0ff) << 40)
        | ((u64::from(limit) & 0x000f_0000) << (48 - 16))
        | ((u64::from(base) & 0x00ff_ffff) << 16)
        | (u64::from(limit) & 0x0000_ffff)
}
#[cfg(feature = "kvm")]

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
#[cfg(feature = "kvm")]

/// Set up the in-kernel irqchip, x2APIC caps, PIT and GSI routing. Shared by the microvm and pc
/// constructors. MEASURED: the PIT is required (the kernel calibrates TSC against it) and GSI routing
/// is required (without it IRQFD/IRQ_LINE go nowhere).
fn setup_irqchip(
    vm: &kvm_ioctls::VmFd,
    max_vcpu_id: u64,
    cfg: &MachineConfig,
) -> Result<(), VmmError> {
    let use_split = cfg.irqchip == easyemu_config::Irqchip::Split;
    // in-kernel irqchip + IOAPIC + PIT. THE PIT IS NOT OPTIONAL: MEASURED, without it the kernel
    // stalls at `tsc: Unable to calibrate against PIT` / `No reference (HPET/PMTIMER) available`
    // and never reaches userspace - it needs a timer to calibrate the TSC.
    if true {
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
        // easyemu targets only the modern interrupt model. Enable KVM's x2APIC API with 32-bit
        // IDs so the guest's `x2apic enabled` mode is fully supported, and pin the max APIC id
        // to our single vCPU (id 0) so CPUID, MADT and the vCPUs all agree.
        {
            let mut cap: kvm_bindings::kvm_enable_cap = Default::default();
            cap.cap = kvm_bindings::KVM_CAP_X2APIC_API;
            // KVM_X2APIC_API_USE_32BIT_IDS (1<<0) | KVM_X2APIC_API_DISABLE_BROADCAST_QUIRK (1<<1)
            cap.args[0] = 0b11;
            if dbg_env("EASYEMU_NO_X2APIC") {
                tracing::warn!("KVM_CAP_X2APIC_API SKIPPED (exp)");
            } else {
                match vm.enable_cap(&cap) {
                    Ok(()) => tracing::info!("KVM_CAP_X2APIC_API enabled"),
                    Err(e) => tracing::warn!("KVM_CAP_X2APIC_API NOT enabled: {e}"),
                }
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
            if vm.check_extension_int(kvm_ioctls::Cap::TscDeadlineTimer) > 0
                && std::env::var_os("EASYEMU_NO_TSD").is_none()
            {
                tracing::info!("KVM_CAP_TSC_DEADLINE_TIMER available");
                TSC_DEADLINE_OK.store(true, std::sync::atomic::Ordering::Relaxed);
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
            for i in 0..24u32 {
                routes.push((i, IOAPIC, i));
            }
            let mut routing = kvm_bindings::KvmIrqRouting::new(routes.len())
                .map_err(|e| VmmError::Kvm(e.to_string()))?;
            for (slot, &(gsi, chip, pin)) in routing.as_mut_slice().iter_mut().zip(routes.iter()) {
                slot.gsi = gsi;
                slot.type_ = kvm_bindings::KVM_IRQ_ROUTING_IRQCHIP;
                slot.flags = 0;
                slot.u = kvm_bindings::kvm_irq_routing_entry__bindgen_ty_1 {
                    irqchip: kvm_bindings::kvm_irq_routing_irqchip { irqchip: chip, pin },
                };
            }
            vm.set_gsi_routing(&routing)
                .map_err(|e| VmmError::Kvm(format!("set_gsi_routing: {e}")))?;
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
            if dbg_env("EASYEMU_NO_SPLIT_ROUTING") {
                tracing::info!("split gsi routing SKIPPED (exp)");
            } else {
                vm.set_gsi_routing(&routing)
                    .map_err(|e| VmmError::Kvm(format!("set_gsi_routing(split): {e}")))?;
                tracing::info!("split gsi routing installed (24 MSI routes to LAPIC)");
            }
        }
    }
    Ok(())
}
#[cfg(feature = "kvm")]

impl MicroVm {
    /// Shared VNC input queue (delegates to the device set).
    pub fn input_queue(
        &self,
    ) -> std::sync::Arc<std::sync::Mutex<std::collections::VecDeque<virtio_input::InputEvent>>>
    {
        self.devices
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .input_queue()
    }
    /// Shared display framebuffer (delegates to the device set).
    pub fn display_fb(&self) -> Option<virtio_gpu::SharedFb> {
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
#[cfg(feature = "kvm")]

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
#[cfg(feature = "kvm")]

fn signal_msi_raw(vm: &kvm_ioctls::VmFd, addr: u64, data: u32) -> Result<(), kvm_ioctls::Error> {
    let msi = kvm_bindings::kvm_msi {
        address_lo: (addr & 0xffff_ffff) as u32,
        address_hi: (addr >> 32) as u32,
        data,
        flags: 0,
        devid: 0,
        pad: [0; 12],
    };
    vm.signal_msi(msi).map(|_| ())
}
#[cfg(feature = "kvm")]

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
#[cfg(feature = "kvm")]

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
#[cfg(feature = "kvm")]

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
#[cfg(feature = "kvm")]

/// Whether this environment can run KVM — fail fast with a clear message.
pub fn kvm_available() -> bool {
    std::path::Path::new("/dev/kvm").exists()
}
#[cfg(feature = "kvm")]

/// Install the SIGTERM/SIGINT handler early (before VM creation), so a supervisor's stop request during
/// setup is not the default terminate action but sets `SHUTDOWN`: the run loop then sees it and returns
/// Ok, letting destructors flush the overlay and close fds. Safe to call more than once.
/// Ask a running `MicroVm::run()` to stop cleanly (same flag SIGTERM sets). Used by the daemon's
/// `stop` command. The run loop returns Ok and destructors flush the overlay.
pub fn request_stop() {
    SHUTDOWN.store(true, std::sync::atomic::Ordering::SeqCst);
    let t = BSP_TID.load(std::sync::atomic::Ordering::Relaxed);
    if t != 0 {
        // SAFETY: `t` came from the run loop's pthread_self(); pthread_kill only signals that thread.
        unsafe {
            libc::pthread_kill(t as libc::pthread_t, libc::SIGUSR1);
        }
    }
}
#[cfg(feature = "kvm")]

/// Ask the running VM to stop WITHOUT stopping the daemon process. Used by the daemon `stop` command:
/// the current guest is torn down (destructors flush the overlay) but `easyemu serve` keeps accepting
/// requests, so the slot returns to `not_started` and a later `launch` can start a new guest.
pub fn request_vm_stop() {
    VM_STOP.store(true, std::sync::atomic::Ordering::SeqCst);
    let t = BSP_TID.load(std::sync::atomic::Ordering::Relaxed);
    if t != 0 {
        // SAFETY: `t` came from the run loop's pthread_self(); pthread_kill only signals that thread.
        unsafe {
            libc::pthread_kill(t as libc::pthread_t, libc::SIGUSR1);
        }
    }
}
#[cfg(feature = "kvm")]

/// Pause the running VM: the run loop stops re-entering KVM_RUN and holds until `resume_vm()`. The
/// vCPU is kicked out of KVM_RUN (SIGUSR1) so the pause takes effect promptly. Used by snapshot and the
/// daemon's pause; the caller should poll `is_paused()` (or sleep briefly) before reading vCPU state.
pub fn pause_vm() {
    PAUSED.store(true, std::sync::atomic::Ordering::SeqCst);
    let t = BSP_TID.load(std::sync::atomic::Ordering::Relaxed);
    if t != 0 {
        // SAFETY: `t` came from the run loop's pthread_self(); pthread_kill only signals that thread.
        unsafe {
            libc::pthread_kill(t as libc::pthread_t, libc::SIGUSR1);
        }
    }
}
#[cfg(feature = "kvm")]

/// Resume after `pause_vm()`.
pub fn resume_vm() {
    PAUSED.store(false, std::sync::atomic::Ordering::SeqCst);
}
#[cfg(feature = "kvm")]

/// Whether the VM is currently paused (the run loop is holding outside KVM_RUN).
pub fn is_paused() -> bool {
    PAUSED.load(std::sync::atomic::Ordering::SeqCst)
}
#[cfg(feature = "kvm")]

/// Whether a SIGTERM/SIGINT has requested shutdown (used by the daemon's serve loop).
pub fn is_shutdown() -> bool {
    SHUTDOWN.load(std::sync::atomic::Ordering::SeqCst)
}
#[cfg(feature = "kvm")]

pub fn install_signal_handlers() {
    SHUTDOWN.store(false, std::sync::atomic::Ordering::SeqCst);
    PAUSED.store(false, std::sync::atomic::Ordering::SeqCst);
    // SAFETY: `sa` is a zeroed, fully-initialized sigaction for SIGTERM/SIGINT; sigaction reads it for
    // the duration of the call only. The handler is async-signal-safe (atomic store + pthread_kill).
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = sigterm_handler as usize;
        sa.sa_flags = 0;
        libc::sigemptyset(&mut sa.sa_mask);
        libc::sigaction(libc::SIGTERM, &sa, std::ptr::null_mut());
        libc::sigaction(libc::SIGINT, &sa, std::ptr::null_mut());
    }
}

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
