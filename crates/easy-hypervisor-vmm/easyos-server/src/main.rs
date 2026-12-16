//! easyemu_vmm_rs — the easyemu VMM as an easyos ring-3 server.
//!
//! Links the real easyemu library (built `--no-default-features`, the `hv_easyos` backend over
//! SYS_VCPU_*) and drives it from an easyos user program. The per-exit *policy* (CPUID/MSR) and the
//! neutral exit dispatch live in the shared crate (`easy_hypervisor_vmm::policy`/`dispatch`); the
//! block device is the shared `easy_hypervisor_vmm::virtio_blk_dev`. This file is only platform glue:
//! entry, static heap, the `ExitCtx` impl over `SYS_VCPU_*`, MMIO MOV decode, and the run loop.
#![no_std]
#![no_main]

extern crate alloc;
extern crate easy_hypervisor_vmm;
extern crate easyrt;

use alloc::boxed::Box;
use easy_hypervisor_vmm::dispatch::{self, ExitCtx, Outcome};
use easy_hypervisor_vmm::hv::{Hypervisor, Vcpu, Vm};
use easy_hypervisor_vmm::hv_easyos::{EasyosHv, EasyosVcpu, Sys};
use easy_hypervisor_vmm::virtio_blk_dev::VirtioBlkMmio;
use easy_hypervisor_vmm::virtio_net_core::{LoopbackBackend, VirtioNetCore};

const LOG_UP: u64 = 0xE0_0000;
static mut PIC_MASTER_BASE: u8 = 0x08;
static mut PIC_SLAVE_BASE: u8 = 0x70;
static mut PIC_MASTER_IMR: u8 = 0xFF;
static mut PIC_SLAVE_IMR: u8 = 0xFF;
static mut PIC_ICW: u8 = 0;
const LOG_OK: u64 = 0xE0_0001;
const LOG_VM: u64 = 0xE0_0002;
const LOG_VC: u64 = 0xE0_0003;
const LOG_RUN: u64 = 0xE0_0004;
const LOG_BLK: u64 = 0xE0_0005;

// virtio-mmio block MMIO base GPA, stashed by the kernel at region+0x1020.
const VIRT_MMIO_BASE_DEFAULT: u64 = 0xF000_0000;

// ---- static bump allocator (no extra region: the guest RAM region is the kernel's) ----
struct Bump;
// Bump allocator never releases, and the guest makes many short-lived Vecs (every PioOut does
// to_vec(), virtio service allocates). 64 KiB exhausted mid-boot -> alloc_error panic. 16 MiB is
// plenty for a single-VM server and comfortably fits in the static BSS image.
static mut HEAP: [u8; 16 << 20] = [0u8; 16 << 20];
static NEXT: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
unsafe impl core::alloc::GlobalAlloc for Bump {
    unsafe fn alloc(&self, layout: core::alloc::Layout) -> *mut u8 {
        let base = core::ptr::addr_of_mut!(HEAP) as *mut u8;
        let cur = NEXT.load(core::sync::atomic::Ordering::Relaxed);
        let aligned = (cur + layout.align() - 1) & !(layout.align() - 1);
        let end = aligned + layout.size();
        if end > (16 << 20) { return core::ptr::null_mut(); }
        NEXT.store(end, core::sync::atomic::Ordering::Relaxed);
        base.add(aligned)
    }
    unsafe fn dealloc(&self, _p: *mut u8, _l: core::alloc::Layout) {}
}
#[global_allocator]
static ALLOC: Bump = Bump;

/// `ExitCtx` over the vCPU's `Sys` + the mapped guest region + the virtio-blk device.
/// Console RX injection: bytes fed to the guest's COM1 (RBR 0x3f8 / LSR 0x3fd) so a headless
/// FreeBSD/NetBSD single-user shell can be driven to prove userspace execution. RX_IDX is the next
/// byte to hand out; LSR reports DATA-READY while bytes remain so the guest's tty reads them.
/// The guest disk image, held for the lifetime of the run so its contiguous VA backs virtio-blk.
/// Owned by the VMM (any size), independent of the fixed init disk-region.
static mut DISK_BUF: Option<easyrt::SharedBuffer> = None;

// ---- Flat (base-linux KVM) virtio-mmio MMIO service hook ---------------------
// Under flattened KVM the backend gets KVM_EXIT_MMIO for any GPA that is not RAM (our virtio-mmio
// transports at virt_base). KVM has already decoded the instruction and advanced RIP, so we serve
// the device model directly from the resolved GPA -- no `region_va + rip` instruction re-fetch
// (that path faults for the kernel's high-half VA and was the cause of the mid-boot panic).
#[cfg(target_os = "linux")]
#[derive(Clone, Copy)]
struct MmioCtx {
    region_va: u64, region_len: u64, virt_base: u64, disk_va: u64, disk_len: u64,
    blk: *mut VirtioBlkMmio, net: *mut VirtioNetCore<LoopbackBackend>,
}
// Userspace IOAPIC2 model (ioapic2@0xFED00000, GSI base 24). The guest (NetBSD) programs RTE24/25/26
// here for the virtio-mmio IRQs via IOREGSEL(0x00)/IOWIN(0x10). We store the 24 redirection entries
// and remember the vector programmed for GSI24 so a virtio completion can be delivered as an MSI.
static mut IOAPIC2_SEL: u32 = 0;
static mut IOAPIC2_RTE: [u64; 24] = [0; 24]; // RTE gsi24..47 (index = gsi-24)
#[cfg(target_os = "linux")]
static mut MMIO_CTX: Option<MmioCtx> = None;

#[cfg(target_os = "linux")]
fn iowin_read(is_write: bool, val: u64, read_val: u32) -> u32 { if is_write { val as u32 } else { read_val } }
fn flat_mmio(gpa: u64, len: u8, is_write: bool, val: u64) -> u64 {
    let c = match unsafe { MMIO_CTX } { Some(c) => c, None => return 0 };
    // Userspace IOAPIC2 @ 0xFED00000: indirect register file via IOREGSEL(0x00)/IOWIN(0x10).
    if gpa >= 0xFED0_0000 && gpa < 0xFED0_1000 {
        let reg = (gpa - 0xFED0_0000) & 0xfff;
        unsafe {
            if reg == 0x00 { // IOREGSEL
                if is_write { IOAPIC2_SEL = (val as u32) & 0xff; }
                return IOAPIC2_SEL as u64;
            } else if reg >= 0x10 && reg < 0x14 { // IOWIN (indirect data)
                let sel = IOAPIC2_SEL; // register index 0..0x2f
                // IOAPIC indirect regs: 0x00=ID, 0x01=VER, 0x02=ARB, 0x10..0x2f = RTE[0..15] lo/hi pairs.
                if sel == 0x00 { return iowin_read(is_write, val, 0x03) as u64; } // APIC id = 3 (ioapic2id)
                if sel == 0x01 { let v: u32 = 0x0017_0020; return iowin_read(is_write, val, v) as u64; } // VER: version 0x20, max redir 0x17 (=24 pins) -- match ehyp dmesg
                if sel >= 0x10 && sel < 0x10 + 48 {
                    let rr = ((sel - 0x10) / 2) as usize; // RTE index (0..23)
                    let hi = (sel & 1) == 1;
                    if rr < 24 {
                        if is_write {
                            if !hi { IOAPIC2_RTE[rr] = (IOAPIC2_RTE[rr] & 0xffff_ffff_0000_0000) | (val as u32 as u64); }
                            else { IOAPIC2_RTE[rr] = (IOAPIC2_RTE[rr] & 0xffff_ffff) | ((val as u32 as u64) << 32); }
                        }
                        return (if !hi { IOAPIC2_RTE[rr] & 0xffff_ffff } else { (IOAPIC2_RTE[rr] >> 32) & 0xffff_ffff }) as u64;
                    }
                }
                return 0;
            }
        }
        return 0;
    }
    // Userspace xAPIC @ 0xFEE00000 (4KB): the guest reaches LAPIC registers via MMIO (KVM exits here
    // for some regs). Model the essential ones so timer calibration works: ID/VER, SPIV, and crucially
    // TMCCT (0x390, current count) as a DECREASING value derived from TSC divided by the divider; a
    // guest polling 0x390 must see it change or its LAPIC-timer calibration spins forever and it never
    // arms the timer (that was the blocker). TMCCT divisor from TDCR (0x3E0); init count from TMICT.
    if gpa >= 0xFEE0_0000 && gpa < 0xFEE0_1000 {
        let reg = (gpa - 0xFEE0_0000) & 0xfff;
        static mut L_VER: u32 = 0x0005_0014;   // LAPIC version, 6 LVT entries
        static mut L_SVR: u32 = 0x1FF;
        static mut L_TDCR: u32 = 0x0B;         // divide by 1
        static mut L_TMICT: u32 = 0;
        static mut L_TMCCT: u32 = 0;
        static mut L_TSC0: u64 = 0;
        unsafe {
            let now = { let lo:u32; let hi:u32; core::arch::asm!("rdtsc", out("eax") lo, out("edx") hi, options(nostack)); ((hi as u64)<<32)|lo as u64 };
            return match reg {
                0x020 => 0x0000_0000,           // APIC ID = 0
                0x030 => L_VER as u64,          // LVR / version
                0x0F0 => { if is_write { L_SVR = val as u32; } L_SVR as u64 } // SPIV
                0x3E0 => { if is_write { L_TDCR = val as u32 & 0x0f; } L_TDCR as u64 } // TDCR
                0x380 => { // TMICT: on write, (re)base and set current count
                    if is_write { L_TMICT = val as u32; L_TSC0 = now; L_TMCCT = val as u32; }
                    L_TMICT as u64
                }
                0x390 => { // TMCCT: return a DECREASING current count from TSC (bus ~ 100MHz / divider)
                    let div = match (L_TDCR & 0x0f) { 0=>2,1=>4,2=>8,3=>16,8=>1,9=>2,10=>4,11=>1, _=>1 } as u64;
                    let bus = (now.wrapping_sub(L_TSC0)) as u128 * 100_000_000u128 / 2_279_000_000u128 / div as u128;
                    let cur = (L_TMICT as u128).saturating_sub(bus) as u32;
                    L_TMCCT = cur;
                    cur as u64
                }
                0x320 => 0,                     // LVTT (guest writes; KVM keeps its own copy via MMIO? model read 0)
                0x0B0 => { 0 }                  // EOI
                _ => 0,
            };
        }
    }
    let off = gpa.wrapping_sub(c.virt_base);
    // virtio-mmio transports: blk at 0x000..0x200, net at 0x1000..0x1200, spare 2..7 at 0x2000+.
    if off >= 0x1200 && off < 0x2000 { return 0; } // gap
    if off >= 0x2000 {
        // Absent spare transports: report magic+version, DEVICE_ID 0 (NetBSD/qemu behaviour).
        let rel = off - 0x3000;
        return match rel & 0x1ff { 0x000 => 0x7472_6976, 0x004 => 2, _ => 0 };
    }
    let size = len.min(8) as usize;
    if off >= 0x1000 {
        // net transport
        let net = unsafe { &mut *c.net };
        let noff = off - 0x200;
        if is_write {
            let mut b = [0u8; 8];
            for i in 0..size { b[i] = (val >> (i * 8)) as u8; }
            let view = memview::RegionMem { base: c.region_va, len: c.region_len };
            net.write(noff, &b[..size], &view);
            0
        } else {
            let mut b = [0u8; 8];
            net.read(noff, &mut b[..size]);
            let mut v = 0u64; for i in 0..size { v |= (b[i] as u64) << (i * 8); } v
        }
    } else {
        let blk = unsafe { &mut *c.blk };
        if is_write {
            if off >= 0x200 { return 0; }
            let mut b = [0u8; 8];
            for i in 0..size { b[i] = (val >> (i * 8)) as u8; }
            blk.write(off, &b[..size]);
            let disk = unsafe { core::slice::from_raw_parts_mut(c.disk_va as *mut u8, c.disk_len as usize) };
            let view = memview::RegionMem { base: c.region_va, len: c.region_len };
            blk.service(&view, disk);
            // Deliver the completion interrupt through KVM's in-kernel IOAPIC (GSI 11 == the DSDT
            // ExtendedInterrupt). Assert then deassert (edge) so the LAPIC sees the level line; the
            // guest reads INTERRUPT_STATUS at off 0x60 and acks. This replaces the microkernel's
            // VMCS-0x4016 injection, which is a shadow field under flattened KVM.
            if blk.irq_pending() {
                // NetBSD (virtio @0xFEB00000, GSI24 via userspace IOAPIC2): deliver the vector the
                // guest programmed into RTE24 (IOAPIC2 sel 0x10/0x11) as an MSI to the BSP LAPIC.
                // Linux/FreeBSD (DSDT GSI11) keep the in-kernel IOAPIC GSI11 line.
                if c.virt_base == 0xFEB0_0000 {
                    let rte = unsafe { IOAPIC2_RTE[0] };
                    let vec = (rte & 0xff) as u8;
                    let masked = (rte & (1<<16)) != 0;
                    if vec >= 0x20 && !masked { let _ = easyrt::linux_kvm::signal_msi(0, vec); }
                } else {
                    let _ = easyrt::linux_kvm::irq_line(0, 11, 1);
                }
            }
            if off == 0x64 {
                if c.virt_base != 0xFEB0_0000 { let _ = easyrt::linux_kvm::irq_line(0, 11, 0); }
            }
            0
        } else {
            let mut b = [0u8; 8];
            blk.read(off, &mut b[..size]);
            let mut v = 0u64; for i in 0..size { v |= (b[i] as u64) << (i * 8); } v
        }
    }
}
static mut RX_BUF: [u8; 512] = [0; 512];
// Userspace i8254 + i8259 for the flat base-linux backend (KVM's in-kernel PIT/PIC masked the timer
// so NetBSD attached no clock; serving them ourselves and advancing on host time lets BSD's attimer
// attach and tick). Shared between the PIO handler and the run-loop/ticker advance.
static mut PITPIC: Option<easy_hypervisor_vmm::pit_pic::PitPic> = None;
static mut PIT_LAST_NS: u64 = 0;
static mut RX_LEN: usize = 0;
static mut RX_IDX: usize = 0;

struct XCtx<'a> {
    sys: &'a mut dyn Sys,
    slot: u64,
    region_va: u64,
    region_pa: u64,
    region_len: u64,
    disk_va: u64,
    disk_len: u64,
    virt_base: u64,
    blk: *mut VirtioBlkMmio,
    net: *mut VirtioNetCore<LoopbackBackend>,
    tsc: u64,
}

impl XCtx<'_> {
    /// Translate a guest virtual RIP to guest physical by walking the guest page tables (CR3). Only
    /// the identity-ish low mapping the PVH trampoline uses is needed at entry; returns `rip`
    /// unchanged (identity) if the walk fails. `passthru` low-memory is identity-mapped in EPT.
    fn gva_to_gpa(&mut self, va: u64) -> u64 {
        // The PVH 32-bit trampoline runs with paging off (CR0.PG=0), so VA == PA. For the 64-bit
        // Linux path paging is on and CR3 walks are needed; the kernel's staged bzImage path boots
        // with identity EPT and the loader's own tables. We only decode MMIO MOVs, which occur at
        // low identity addresses in both paths before the guest installs its own mapping.
        let _ = self;
        va
    }

    fn guest_read_u8(&self, gpa: u64) -> u8 {
        unsafe { core::ptr::read_volatile((self.region_va + gpa) as *const u8) }
    }
    fn gpr(&mut self, idx: u64) -> u64 { self.sys.getgpr(self.slot, idx) }
    fn setgpr(&mut self, idx: u64, v: u64) { self.sys.setgpr(self.slot, idx, v); }
}

impl ExitCtx for XCtx<'_> {
    fn get_gpr(&mut self, idx: u64) -> u64 { self.sys.getgpr(self.slot, idx) }
    fn set_gpr(&mut self, idx: u64, val: u64) { self.sys.setgpr(self.slot, idx, val); }
    fn advance_rip(&mut self, n: u64) {
        let rip = self.sys.vmread(self.slot, 0x681e);
        self.sys.vmwrite(self.slot, 0x681e, rip.wrapping_add(n));
    }
    fn vmread(&mut self, field: u32) -> u64 { self.sys.vmread(self.slot, field) }
    fn vmwrite(&mut self, field: u32, val: u64) { self.sys.vmwrite(self.slot, field, val); }
    fn guest_write(&mut self, gpa: u64, bytes: &[u8]) {
        for (i, b) in bytes.iter().enumerate() {
            let dst = (self.region_va + gpa + i as u64) as *mut u8;
            unsafe { core::ptr::write_volatile(dst, *b) };
        }
    }
    fn tsc(&mut self) -> u64 {
        // Return the real host TSC, matching the guest's native RDTSC (which is not trapped). A fake
        // per-exit counter breaks guest timekeeping/calibration (RDMSR IA32_TSC is used in TSC
        // verification/watchdog paths) and mis-scales the TSC-deadline timer emulation.
        let lo: u32; let hi: u32;
        unsafe { core::arch::asm!("rdtsc", out("eax") lo, out("edx") hi, options(nostack)); }
        self.tsc = ((hi as u64) << 32) | lo as u64;
        self.tsc
    }
    fn pio(&mut self, port: u16, _size: u8, is_write: bool, val: u64) -> u64 {
        if easy_hypervisor_vmm::pit_pic::PitPic::owns(port) {
            let pp = unsafe { PITPIC.get_or_insert_with(easy_hypervisor_vmm::pit_pic::PitPic::new) };
            if is_write { pp.write(port, val as u8); return 0; }
            return pp.read(port) as u64;
        }
        // ACPI PM timer (FADT PM_TMR_BLK=0x608): a 3.58 MHz free-running 24-bit counter. NetBSD's
        // ACPI-attached event timer / Linux's acpi_pm read this; without it there is no ACPI clock.
        // Derive it from the host TSC so it advances with wall time.
        if port >= 0x600 && port <= 0x60F {
            let tsc = self.tsc();
            // 3.579545 MHz: tsc * 3579545 / HOST_TSC_HZ. Approx HOST_TSC_HZ ~ 2.279e9.
            let pm = (tsc.wrapping_mul(3_579_545u64) / 2_279_000_000u64) & 0x00FF_FFFF;
            match port {
                0x608 | 0x609 | 0x60A | 0x60B => {
                    let sh = ((port - 0x608) * 8) as u32;
                    return ((pm >> sh) & 0xFF) as u64;
                }
                _ => return 0, // PM1_EVT/CNT: reads of status -> 0
            }
        }
        // MC146818 CMOS/RTC at 0x70 (index) / 0x71 (data). FreeBSD/NetBSD read the RTC at boot;
        // an unmodelled port returns 0 -> "preposterous TOD clock time" / "no time-of-day clock",
        // and their init can stall on a sane wall clock. Inline minimal model (the vmm crate's
        // full cmos is feature="kvm"-gated and absent from the easyos-real-sys build): a valid
        // binary time block with a plausible fixed date and the status regs BSD checks.
        if port == 0x70 || port == 0x71 {
            static mut CMOS_IDX: u8 = 0;
            unsafe {
                if port == 0x70 {
                    if is_write { CMOS_IDX = val as u8 & 0x7f; }
                    return CMOS_IDX as u64;
                } else {
                    if is_write { return 0; }
                    // Binary (not BCD), 24h. A fixed but sane date so TOD is not "preposterous".
                    return match CMOS_IDX {
                        0x00 => 0x00, // seconds
                        0x02 => 0x00, // minutes
                        0x04 => 0x12, // hours
                        0x06 => 0x03, // day of week
                        0x07 => 0x15, // day of month
                        0x08 => 0x12, // month
                        0x09 => 0x26, // year (2026)
                        0x0A => 0x26, // status A: UIP=0, DV=010, RS=0110
                        0x0B => 0x02, // status B: 24h, binary (DM=0)
                        0x0D => 0x80, // status D: valid RAM and time
                        0x32 => 0x00, // century (binary)
                        _ => 0,
                    } as u64;
                }
            }
        }
        // Minimal-but-probe-able 16550 UART (COM1 @ 0x3f8..0x3ff). Real UART register file so
        // FreeBSD's `uart(4)` probe (which does a scratch-register (SCR 0x3ff) write/read and checks
        // DLL/DLM/LCR readback) attaches ttyu0 -- without which /dev/console never appears and init
        // blocks. Linux's serial driver is happy with the same model.
        // --- 8259 PIC model for virtual-wire mode (no IOAPIC) ---
        // Trap 0x20/0x21 (master) and 0xa0/0xa1 (slave) so we learn the vector base + IRQ mask the
        // guest programs, and can deliver the virtio completion IRQ on the exact vector.
        if port == 0x20 || port == 0x21 || port == 0xa0 || port == 0xa1 {
            unsafe {
                match port {
                    0x20 | 0xa0 => {
                        if is_write {
                            let b = val as u8;
                            if b & 0x10 != 0 {
                                // ICW1: init; next write on 0x21/0xa1 is ICW2 (vector base).
                                PIC_ICW = 1;
                            }
                            // OCW2/3 for EOI etc: ignore.
                            0
                        } else { 0 }
                    }
                    0x21 => {
                        if is_write {
                            let b = val as u8;
                            if PIC_ICW == 1 { PIC_MASTER_BASE = b & 0xF8; PIC_ICW = 2; unsafe { easyrt::log(0xC8A0u64 | ((0x20u64)<<16) | ((b as u64 & 0xff)<<24)); } }
                            else { PIC_MASTER_IMR = b; unsafe { easyrt::log(0xC8A2u64 | ((0x21u64)<<16) | ((b as u64 & 0xff)<<24)); } }
                            0
                        } else { PIC_MASTER_IMR as u64 }
                    }
                    0xa1 => {
                        if is_write {
                            let b = val as u8;
                            if PIC_ICW == 2 { PIC_SLAVE_BASE = b & 0xF8; PIC_ICW = 3; unsafe { easyrt::log(0xC8A1u64 | ((0xa0u64)<<16) | ((b as u64 & 0xff)<<24)); } }
                            else { PIC_SLAVE_IMR = b; }
                            0
                        } else { PIC_SLAVE_IMR as u64 }
                    }
                    _ => 0,
                }
            }
        } else {
        // Module-level register state (single COM1).
        unsafe {
            static mut SCR: u8 = 0;      // 0x3ff scratch
            static mut DLL: u8 = 1;      // divisor low (DLAB=1 at 0x3f8)
            static mut DLM: u8 = 0;      // divisor high (DLAB=1 at 0x3f9)
            static mut LCR: u8 = 0x03;   // line control (8N1)
            static mut MCR: u8 = 0x03;   // modem control (DTR|RTS)
            static mut FCR: u8 = 0;      // FIFO control (write) / IIR (read)
            static mut IER: u8 = 0;
            match port & 7 {
                0x0 => { // THR (write) / RBR (read) / DLL (when DLAB)
                    if is_write {
                        if LCR & 0x80 != 0 { DLL = val as u8; }
                        else {
                            easyrt::console_put(val as u8);
                        }
                    } else if LCR & 0x80 != 0 { return DLL as u64; }
                    else if RX_IDX < RX_LEN { let b = RX_BUF[RX_IDX]; RX_IDX += 1; return b as u64; }
                    else { return 0; }
                    0
                }
                0x1 => { // IER / DLM
                    if is_write {
                        if LCR & 0x80 != 0 { DLM = val as u8; }
                        else { IER = val as u8; }
                    }
                    else if LCR & 0x80 != 0 { return DLM as u64; }
                    else { return IER as u64; }
                    0
                }
                0x2 => { // IIR (read) / FCR (write)
                    if is_write { FCR = val as u8; 0 }
                    else {
                        // IIR: bit0=0 => interrupt pending; report "no interrupt" (0xC1) unless RX data.
                        let dr = RX_IDX < RX_LEN;
                        if dr { 0x04 } else { 0xC1 } // 0xC1 = FIFOs enabled, no pending
                    }
                }
                0x3 => { if is_write { LCR = val as u8; 0 } else { LCR as u64 } }
                0x4 => { if is_write { MCR = val as u8; 0 } else { MCR as u64 } }
                0x5 => { // LSR: THRE|TEMT (+DATA-READY)
                    let dr = RX_IDX < RX_LEN;
                    if dr { 0x61 } else { 0x60 }
                }
                0x6 => 0xb0, // MSR: CTS|DSR|DCD|RI
                0x7 => { // SCR scratch (probe writes/reads this)
                    if is_write { SCR = val as u8; 0 } else { SCR as u64 }
                }
                _ => 0,
            }
        }
        }
    }
    fn mmio(&mut self, gpa: u64, size: u8, is_write: bool, val: u64) -> u64 {
        let off = gpa.wrapping_sub(self.virt_base);
        if off < 0x1200 {
            // blk transport 0 (0x000..0x200); net transport at 0x200..0x1200.
            if off >= 0x1000 && off < 0x1200 {
                let net = unsafe { &mut *self.net };
                let noff = off - 0x200;
                if is_write {
                    let mut b = [0u8; 8];
                    for i in 0..size.min(8) as usize { b[i] = (val >> (i * 8)) as u8; }
                    let view = memview::RegionMem { base: self.region_va, len: self.region_len };
                    net.write(noff, &b[..size as usize], &view);
                    return 0;
                } else {
                    let mut b = [0u8; 8];
                    net.read(noff, &mut b[..size as usize]);
                    let mut v = 0u64;
                    for i in 0..size.min(8) as usize { v |= (b[i] as u64) << (i * 8); }
                    return v;
                }
            }
            let blk = unsafe { &mut *self.blk };
            if is_write {
                // Only transport 0 (off<0x200) is real; ignore writes to transports 2-7 so a probe of
                // an absent transport does not clobber the block device's registers.
                if off >= 0x200 { return 0; }
                let mut b = [0u8; 8];
                for i in 0..size.min(8) as usize { b[i] = (val >> (i * 8)) as u8; }
                blk.write(off, &b[..size as usize]);
                // Service after any write in the virtio window (see service_mmio for why).
                if off < 0x200 {
                    let disk = unsafe {
                        core::slice::from_raw_parts_mut(self.disk_va as *mut u8, self.disk_len as usize)
                    };
                    let view = memview::RegionMem { base: self.region_va, len: self.region_len };
                    blk.service(&view, disk);
                }
                0
            } else {
                // Transports 2-7 are absent: report virtio magic+version but DEVICE_ID 0, exactly like
                // QEMU microvm's spare virtio-mmio transports (NetBSD scans for this to skip them).
                if off >= 0x2000 {
                    let rel = off - 0x3000;
                    return match rel & 0x1ff {
                        0x000 => 0x7472_6976, // MAGIC "virt"
                        0x004 => 2,           // VERSION
                        _ => 0,               // DEVICE_ID 0, etc -> absent
                    };
                }
                let mut b = [0u8; 8];
                blk.read(off, &mut b[..size as usize]);
                let mut v = 0u64;
                for i in 0..size.min(8) as usize { v |= (b[i] as u64) << (i * 8); }
                v
            }
        } else {
            0
        }
    }
    fn inject_irq(&mut self, vector: u8) {
        if vector != 0 { self.sys.vmwrite(self.slot, 0x4016, 0x8000_0000u64 | (vector as u64)); }
    }
}

// The virtio-blk device's `service` needs a `GuestMem` over the region. The easyos side already has
/// `EasyosGuestMem`; but the disk region is the kernel's mapped region too. We build one from the
/// vcpu's region base. To keep the server glue simple we expose a tiny view via the region VA.
// (Handled through `Sys::mem_view` below — a `GuestMem` over the mapped guest RAM.)

mod memview;
use memview::RegionMem;
mod guestfs_stream;

/// Compute x86 instruction length for the MOV forms above (best effort; virtio-mmio uses absolute/
/// RIP-relative 32/64-bit forms). `b1` is the ModRM byte.
fn mov_len(op: u8, modrm: u8, is_imm: bool, size: usize) -> u64 {
    let mut len = 2u64; // opcode + modrm
    let md = modrm >> 6;
    let rm = modrm & 7;
    if md != 3 && rm == 4 { len += 1; } // SIB
    match md {
        0 => {
            // mod=00: no displacement EXCEPT rm=101 = RIP-relative disp32 (and rm=100+SIB with
            // base=101 also disp32, but that needs the SIB byte to detect; the RIP-relative case is
            // what Linux's MMIO accessors compile to — `mov eax,[rip+disp32]`). Missing this made
            // advance_rip skip only 2 bytes, so the guest re-executed mid-instruction and corrupted
            // its own state right after the disk probe.
            if rm == 5 { len += 4; }
        }
        1 => len += 1,       // disp8
        2 => len += 4,       // disp32
        _ => {}              // md==3: register direct, no disp
    }
    if is_imm { len += if size == 1 { 1 } else { 4 }; }
    len
}

struct EptScratch;
impl EptScratch { const LAPIC: u64 = 0x0FE0_3000; const IOAPIC: u64 = 0x0FE0_5000; }

/// Fill the KVM pvclock struct at guest physical `gpa` so the guest's clocksource advances.
fn update_kvmclock(region_va: u64, gpa: u64) {
    // tsc_to_system_mul for 2.9 GHz -> ns.
    let mul: u32 = (((1_000_000_000u128) << 32) / 2_900_000_000u128) as u32;
    let base = region_va + gpa;
    let w32 = |o: u64, v: u32| unsafe { core::ptr::write_volatile((base + o) as *mut u32, v) };
    let w64 = |o: u64, v: u64| unsafe { core::ptr::write_volatile((base + o) as *mut u64, v) };
    let lo: u32; let hi: u32;
    unsafe { core::arch::asm!("rdtsc", out("eax") lo, out("edx") hi, options(nostack)); }
    let tsc = ((hi as u64) << 32) | lo as u64;
    // system_time = ns at tsc_timestamp. Use real host time so the guest's kvmclock ADVANCES.
    let ns = (tsc as u128 * 1_000_000_000u128 / 2_900_000_000u128) as u64;
    w32(0, 0xffff_ffff); // version odd (updating)
    w64(8, tsc);         // tsc_timestamp = current TSC
    w64(16, ns);         // system_time (ns at tsc_timestamp)
    w32(24, mul);        // tsc_to_system_mul
    unsafe { core::ptr::write_volatile((base + 28) as *mut u8, 0u8); } // tsc_shift
    unsafe { core::ptr::write_volatile((base + 29) as *mut u8, 0u8); } // flags
    unsafe { core::ptr::write_volatile((base + 30) as *mut u8, 0u8); }
    unsafe { core::ptr::write_volatile((base + 31) as *mut u8, 0u8); }
    w32(0, 0);           // version 0 (stable, even)
}

fn run(vcpu: &mut EasyosVcpu, region_va: u64, region_pa: u64, region_len: u64,
       disk_va: u64, disk_len: u64, virt_base: u64, blk: *mut VirtioBlkMmio,
       net: *mut VirtioNetCore<LoopbackBackend>, bsd_guest: bool) {
    let slot = vcpu.slot();
    // Which hypervisor backend are we on? Flat host KVM (Linux) skips the microkernel-only VMX-shadow
    // device models below so the vCPU takes a clean HLT and the host in-kernel LAPIC timer self-fires.
    let flat = vcpu.sys_mut().is_flat_kvm();
    let mut tsc: u64 = 0;
    let mut n: u64 = 0;
    let mut hlt_seen = false;
    let mut tsc_loop_seen = false;
    let mut tsc_hits = 0;
    // LAPIC timer model state (mirrors vmm_rs): decrement current-count from init-count at a fixed
    // bus rate so the guest's TSC calibration / callout wheel sees time advance, and inject the
    // LVT timer vector periodically so early-boot wait loops terminate.
    let mut lapic_init_seen: u32 = 0;
    let mut lapic_base_tsc: u64 = 0;
    let mut lapic_fired: u32 = 0;
    let mut lapic_last_tick: u64 = 0;
    let mut hlt_last_tick: u64 = 0;
    let mut tsc_deadline: u64 = 0;
    let mut want_tick = false;
    let mut iw_on = false;
    let mut virtio_pending = false;
    let mut virtio_vec: u64 = 0;
    let mut uart_pending = false;
    let mut uart_last_tick: u64 = 0;
    let mut timer_ready = false;
    let mut last_host_tick: u64 = 0;
    const LAPIC_BUS_HZ: u64 = 100_000_000;
    // Real host TSC frequency from CPUID at run start (leaf 0x16 base MHz, else leaf 0x15 ratio),
    // falling back to 2.9 GHz. Hardcoding a wrong value mis-scales the LAPIC timer model and the tick
    // throttle so guest time races ahead of wall-clock (measured ~7x off with a 2.9 GHz constant on a
    // 2.3 GHz host).
    let HOST_TSC_HZ: u64 = unsafe {
        let mut a=0u32; let mut bx=0u32; let mut cx=0u32; let mut dx=0u32;
        core::arch::asm!("mov {t}, rbx", "cpuid", "mov {o:e}, ebx", "mov rbx, {t}",
            t = out(reg) _, o = out(reg) bx, inout("eax") 0x16u32 => a, inout("ecx") 0u32 => cx, out("edx") dx);
        let base_mhz = (a & 0xffff) as u64;
        if base_mhz > 0 {
            base_mhz * 1_000_000
        } else {
            let mut a2=0u32; let mut b2=0u32; let mut c2=0u32; let mut d2=0u32;
            core::arch::asm!("mov {t}, rbx", "cpuid", "mov {o:e}, ebx", "mov rbx, {t}",
                t = out(reg) _, o = out(reg) b2, inout("eax") 0x15u32 => a2, inout("ecx") 0u32 => c2, out("edx") d2);
            if a2 != 0 && b2 != 0 { (c2 as u64).saturating_mul(b2 as u64) / a2 as u64 } else { 2_900_000_000 }
        }
    };
    // kvmclock GPA (set by the guest via MSR_KVM_SYSTEM_TIME_NEW); we fill it periodically.
    let mut kvmclock_gpa: u64 = 0;
    let mut kvmclock_on = false;
    let mut long_locked = false;
    let read_tsc = || -> u64 {
        let lo: u32; let hi: u32;
        unsafe { core::arch::asm!("rdtsc", out("eax") lo, out("edx") hi, options(nostack)); }
        ((hi as u64) << 32) | lo as u64
    };
    loop {
        #[cfg(target_os = "linux")]
        if bsd_guest && n > 4500 && unsafe { easyrt::linux_kvm::LAPIC_INIT_ENABLE } {
            easyrt::linux_kvm::setup_msi_routing(slot);
            easyrt::linux_kvm::start_ticker(slot);
            easyrt::linux_kvm::enable_timer_inject(0xEC); // allow EINTR idle-wake to inject LVT vec
        }
        if bsd_guest && n > 4500 && n % 64 == 0 { easyrt::linux_kvm::refresh_tick_vec(slot);
        }
        iw_on = false;
        // --- LAPIC timer + long-mode handling (PVH), before each entry ---
        {
            let sys = vcpu.sys_mut();
            let lb = region_va + EptScratch::LAPIC;
            let rd = |o: u64| -> u32 { unsafe { core::ptr::read_volatile((lb + o) as *const u32) } };
            let wr = |o: u64, v: u32| unsafe { core::ptr::write_volatile((lb + o) as *mut u32, v) };
            let init = rd(0x380);
            let lvt = rd(0x320);
            let periodic = (lvt & (1u32 << 17)) != 0;
            let masked = (lvt & (1u32 << 16)) != 0;
            // Restart the countdown only on a 0->nonzero arm (a fresh start), not on every init
            // rewrite: FreeBSD's calibration rewrites init and re-basing each time made the current
            // count never appear to decrement.
            if init != 0 && lapic_init_seen == 0 { lapic_base_tsc = read_tsc(); }
            lapic_init_seen = init;
            if init != 0 {
                let now = read_tsc();
                let elapsed = (now.wrapping_sub(lapic_base_tsc) as u128 * LAPIC_BUS_HZ as u128 / HOST_TSC_HZ as u128) as u64;
                let initv = init as u64;
                if elapsed < initv {
                    wr(0x390, (initv - elapsed) as u32);
                } else {
                    let periods = if periodic { elapsed / initv } else { 1 };
                    let adv = ((periods * initv) as u128 * HOST_TSC_HZ as u128 / LAPIC_BUS_HZ as u128) as u64;
                    lapic_base_tsc = lapic_base_tsc.wrapping_add(adv);
                    let rem = (now.wrapping_sub(lapic_base_tsc) as u128 * LAPIC_BUS_HZ as u128 / HOST_TSC_HZ as u128) as u64;
                    wr(0x390, if rem < initv { (initv - rem) as u32 } else { init as u32 });
                    let svr = rd(0xF0);
                    let vec = (lvt & 0xff) as u64;
                    let guest_if = (sys.vmread(slot, 0x6820) & (1 << 9)) != 0;
                    // Do NOT gate on VMCS GUEST_IDTR_BASE (0x6818): with descriptor-table exiting off
                    // the guest's `lidt` never updates that VMCS field (stays 0), which suppressed the
                    // LAPIC timer entirely. The guest programs LVT/init only once its IDT is ready.
                    let idt_ok = true;
                    // For a one-shot timer the guest re-arms with the same init each tick, so
                    // (periods != lapic_fired) never re-fires. Gate one-shot on "this armed period has
                    // elapsed" (elapsed >= initv) and reset the phase on each fire; periodic keeps the
                    // (periods != lapic_fired) gate.
                    let fire_gate = if periodic { (periods as u32) != lapic_fired } else { elapsed >= initv };
                    let should_fire = !masked && (svr & (1 << 8)) != 0 && guest_if && idt_ok
                        && vec >= 0x20 && vec < 0xff && fire_gate;
                    if should_fire {
                        // Throttle LAPIC-driven ticks to at most ~1 kHz of REAL time so guest callout
                        // /softclock timing tracks wall-clock (a per-HLT tick made it race ~70x).
                        let now2 = read_tsc();
                        if now2.wrapping_sub(lapic_last_tick) >= HOST_TSC_HZ / 500 {
                            lapic_last_tick = now2;
                            want_tick = true;
                        }
                        lapic_fired = periods as u32;
                        if !periodic {
                            // One-shot: NetBSD re-arms LVT/init with the SAME value each tick, so the
                            // (periods != lapic_fired) gate would never fire again. Reset the phase so
                            // the next armed period counts from scratch and fires.
                            lapic_base_tsc = read_tsc();
                            lapic_fired = 0;
                        }
                    }
                }
            }
            // LAPIC current-count (0x390): always keep it ADVANCING every VM-exit, as a down-counter
            // from whatever init-count (0x380) is armed (0 => free-running). The guest reads 0x390
            // natively (the LAPIC page is EPT-mapped), so between the frequent preemption-timer exits
            // it would otherwise see a frozen value — and a clock calibration that polls 0x390 (e.g.
            // FreeBSD clockcalib) then spins forever. Pure device-model behaviour: independent of any
            // guest identity/OS and of whether an init-count is armed.
            if !flat {
                let lb = region_va + EptScratch::LAPIC;
                let init = unsafe { core::ptr::read_volatile((lb + 0x380) as *const u32) };
                let bus_ticks = (read_tsc() as u128 * LAPIC_BUS_HZ as u128 / HOST_TSC_HZ as u128) as u32;
                unsafe { core::ptr::write_volatile((lb + 0x390) as *mut u32, init.wrapping_sub(bus_ticks)); }
            }
            // kvmclock: fill the pvclock struct every 8th exit so the guest's clocksource advances.
            if kvmclock_on && n % 8 == 0 && kvmclock_gpa < 0x0fff_0000 {
                update_kvmclock(region_va, kvmclock_gpa);
            }
            // virtio-mmio IRQ: a virtio-blk I/O completed (service() set interrupt_status). Route it
            // through interrupt-window exiting (like the LAPIC tick) rather than a raw 0x4016 write,
            // because a raw external-interrupt injection isn't reliably delivered to the guest here.
            // With the IOAPIC EPT-mapped (FreeBSD/NetBSD), the guest's IOREGSEL/IOWIN writes land in the
            // IOAPIC scratch page, not a trapped model, so service_ioapic never sees them. Poll the
            // scratch: [0]=last IOREGSEL, [0x10]=last IOWIN. When the selector is the low word of the
            // GSI-5 (0x10+2*5=0x1A) or GSI-10 (0x24) redirection entry, latch the vector so virtio
            // completions can be injected on it.
            {
                let sb = region_va + EptScratch::IOAPIC;
                let sel = unsafe { core::ptr::read_volatile((sb) as *const u32) };
                let win = unsafe { core::ptr::read_volatile((sb + 0x10) as *const u32) };
                // GSI 5 (old NetBSD cmdline), GSI 10 (Linux DSDT), GSI 24 (current NetBSD cmdline
                // virtio_mmio.device=...:24) all route the virtio-mmio block IRQ. Latch whichever the
                // guest actually programs so virtio completions can be injected on it. Without GSI24
                // here, NetBSD's dkwedge_discover read never sees its completion -> config_pending
                // stays non-zero -> 'waiting for devices: ld0' forever.
                if (sel == 0x10 + 2*5 || sel == 0x10 + 2*10 || sel == 0x10 + 2*24 || sel == 0x10 + 2*11) {
                    let vec = (win & 0xff) as u32;
                    if vec >= 0x20 && vec < 0xff {
                        const VEC10_SCRATCH: u64 = 0x0FE0_7E00;
                        unsafe { core::ptr::write_volatile((region_va + VEC10_SCRATCH) as *mut u32, vec); }
                    }
                }
                // GSI4 = COM1 (uart). FreeBSD wires it to a vector (observed 0x31). We can't see the
                // driver's IER (its IO passes through to qemu's 16550), but once TX is interrupt-driven
                // (`uart0: fast interrupt`) a THRE interrupt is what drains getty's output. Latch the
                // vector so we can deliver it while the guest idles.
                if sel == 0x10 + 2*4 {
                    let vec = (win & 0xff) as u32;
                    if vec >= 0x20 && vec < 0xff {
                        const UART_VEC_SCRATCH: u64 = 0x0FE0_7E08;
                        unsafe { core::ptr::write_volatile((region_va + UART_VEC_SCRATCH) as *mut u32, vec); }
                    }
                }
            }
            if unsafe { (*blk).irq_pending() } {
                // Level-triggered, but re-raise periodically while the line stays asserted: a driver may
                // drain the used ring without writing InterruptACK (0x64), leaving irq_pending() true.
                // Re-pulsing every few exits guarantees each batch of completions gets an interrupt so
                // the block layer keeps issuing the next read (needed to mount ext4 sector-by-sector).
                // Level-triggered line, but raise only ONE pending injection per new used element. A
                // per-loop repulse armed interrupt-window continuously and re-injected an external
                // interrupt into a guest that was mid-sequence, stampeding it into a bogus RIP
                // (FreeBSD jumped to a DMAP address and never progressed). Debounce on used.idx.
                const VEC10_SCRATCH: u64 = 0x0FE0_7E00;
                let ioapic_vec = unsafe { core::ptr::read_volatile((region_va + VEC10_SCRATCH) as *const u32) } as u64;
                // In virtual-wire mode (no ACPI MADT / no IOAPIC — the microvm guest Linux reports
                // "Switch to virtual wire mode"), the virtio IRQ is delivered via the legacy 8259 PIC,
                // whose vectors are remapped to 0x20+irq. Our cmdline puts virtio-mmio on IRQ 11, so the
                // vector is 0x20+11 = 0x2B. Fall back to that when the IOAPIC latch is empty.
                // In virtual-wire mode the IOAPIC latch is meaningless (no IOAPIC); any stale value
                // it holds is a bogus vector (caused 'No irq handler for 0.43'). Always use the legacy
                // PIC vector for IRQ 11 = 0x20+11 = 0x2B. (When a real IOAPIC is present the latch path
                // below drives the LAPIC-tick model; this only affects the virtio completion line.)
                // With the MP table installed, Linux discovers the IOAPIC and programs a real vector
                // for virtio IRQ 11 into the IOAPIC RTE (service_ioapic latches it into VEC10_SCRATCH).
                // Prefer that exact vector; fall back to the PIC slave base only if the IOAPIC latch is
                // empty (virtual-wire, pre-MP-table).
                let sb = unsafe { PIC_SLAVE_BASE };
                let vec = if ioapic_vec >= 0x20 && ioapic_vec < 0xff {
                    ioapic_vec
                } else if sb != 0 { (sb as u64) + 3 } else { 0x28 + 3 }.min(0xff);
                let (_na, nu) = unsafe { (*blk).indices() };
                static mut LAST_NU: u16 = 0xFFFF;
                let is_new = unsafe { let n=LAST_NU; LAST_NU = nu; n != nu };
                if is_new && vec >= 0x20 && vec < 0xff && !virtio_pending {
                    virtio_pending = true; virtio_vec = vec;
                }
            }
        }

        // Ticks are driven by the guest's own TSC_DEADLINE (MSR 0x6E0): when the host TSC reaches the
        // armed deadline, deliver a LAPIC tick (interrupt-window, vector 0xEC). Linux re-arms 0x6E0 from
        // lapic_next_deadline after each tick, giving a real 100 Hz-ish tick stream tied to guest time.
        // (A separate 'tick every 500 exits' rule was removed: it caused a reason-7 interrupt-window
        // exit storm - 469/562 samples - that starved real guest execution.)
        {
            if tsc_deadline != 0 && read_tsc() >= tsc_deadline {
                want_tick = true;
                tsc_deadline = 0;
            }
            // Host-TSC-driven ~1 kHz tick while the clockevent is up: guarantees a steady tick stream
            // (guest jiffies advance ~1:1 with wall) regardless of how sparsely the guest re-arms 0x6E0.
            if timer_ready {
                let now = read_tsc();
                if now.wrapping_sub(last_host_tick) >= HOST_TSC_HZ / 1000 {
                    last_host_tick = now;
                    want_tick = true;
                }
            }
        }
        // Interrupt-window exiting: if a LAPIC tick or a virtio completion is pending, enable it so we
        // VM-exit at the next IF=1 / non-blocking guest point and inject there (reliable delivery).
        if (want_tick || virtio_pending || uart_pending) && !iw_on {
            let pri = vcpu.sys_mut().vmread(slot, 0x4002);
            vcpu.sys_mut().vmwrite(slot, 0x4002, pri | (1u64 << 2));
            iw_on = true;
        }

        // Enable the VMX preemption timer once the guest runs 64-bit kernel code (RIP > 4 GiB).
        // For PVH it is a no-exit-spin watchdog; for Linux (idle=poll, which never HLTs) it is the
        // SOLE source of periodic VM-exits, so the run loop keeps servicing the virtio-blk used ring
        // and delivering ticks even if a driver skips a QUEUE_NOTIFY (event suppression) or the guest
        // spins in a kernel __delay. Without it, large-ELF demand-paging reads stall. (Enabling it
        // during the 32-bit PVH stub at 0x93b013 livelocked, hence the RIP gate.)
        {
            let rip = vcpu.sys_mut().vmread(slot, 0x681e);
            // PVH guests idle with HLT (timer via LAPIC/IOAPIC model); the preemption timer is only
            // needed for Linux (idle=poll). Arming it for PVH fired with no benefit.
            // Arm the preemption timer for ALL guests once in 64-bit kernel code. For Linux it is the
            // tick source; for NetBSD/FreeBSD it is a watchdog that forces periodic VM-exits so the
            // LAPIC current-count (0x390, EPT-mapped/native) is refreshed while the guest polls it
            // (NetBSD 'lapic timer stopped ticking' otherwise). The r16==52 handler only injects a
            // vector when timer_ready (Linux MSR 0x6E0), so PVH gets exits without spurious IRQs.
            if rip > 0x1_0000_0000 {
                static mut ARMED: bool = false;
                unsafe { if !ARMED {
                    let pin = vcpu.sys_mut().vmread(slot, 0x4000);
                    vcpu.sys_mut().vmwrite(slot, 0x4000, pin | (1u64 << 6));
                    vcpu.sys_mut().vmwrite(slot, 0x482E, 0x4000);
                    ARMED = true;
                } }
            }
        }
        // Poll the virtio-blk queue each iteration: FreeBSD's vtblk_poll_request polls the used ring
        // and may never issue a QUEUE_NOTIFY MMIO write, so relying on the notify path alone would
        // leave its request unserviced (root-mount read hangs). service() is a cheap no-op when the
        // avail ring has no new descriptors.
        {
            let disk = unsafe { core::slice::from_raw_parts_mut(disk_va as *mut u8, disk_len as usize) };
            let view = RegionMem { base: region_va, len: region_len };
            unsafe { (*blk).service(&view, disk); }
        }
        let raw = vcpu.sys_mut().vcpu_run(slot);
        if n < 12 { easyrt::log(0xDB00u64 | ((raw & 0xffff) << 16)); }
        {
            let rip = vcpu.sys_mut().vmread(slot, 0x681e);
            if rip == 0x93b08a && n < 20 {
                let q = vcpu.sys_mut().exitinfo(slot, 0);
                easyrt::log(0xBE30u64 | ((raw & 0xffff) << 16));
                easyrt::log(0xBE31u64 | ((q & 0xffff) << 16));
                easyrt::log(0xBE32u64 | (((q >> 16) & 0xffff) << 16));
                easyrt::log(0xBE33u64 | (((q >> 32) & 0xffff) << 16));
            }
        }
        if n < 400 {
            let rip = vcpu.sys_mut().vmread(slot, 0x681e);
            easyrt::log(0xDB01u64 | ((rip & 0xffff) << 16));
            easyrt::log(0xDB02u64 | (((rip >> 16) & 0xffff) << 16));
            easyrt::log(0xDB03u64 | (((rip >> 32) & 0xffff) << 16));
        }
        // Periodic RIP sample (allowed tag 0xDB04/05/06) every 5000 exits to see progress/spin.
        if n % 5000 == 0 {
            let rip = vcpu.sys_mut().vmread(slot, 0x681e);
            easyrt::log(0xDB04u64 | ((rip & 0xffff) << 16));
            easyrt::log(0xDB05u64 | (((rip >> 16) & 0xffff) << 16));
            easyrt::log(0xDB06u64 | (((rip >> 32) & 0xffff) << 16));
        }
        // One-shot at the TSC delay/wait loop: dump R8 (tick threshold), RDI (start TSC), RAX:RDX
        // (current rdtsc at the last exit), plus RSP, to tell "r8 enormous" from "rdtsc frozen".
        if tsc_hits < 8 {
            let rip = vcpu.sys_mut().vmread(slot, 0x681e);
            if rip == 0xffff_ffff_8273_54c7 || rip == 0xffff_ffff_8273_54bc || rip == 0xffff_ffff_8273_54f2 {
                tsc_hits += 1;
                let emit = |base: u64, v: u64| {
                    easyrt::log(base | ((v & 0xffff) << 16));
                    easyrt::log(base + 1 | (((v >> 16) & 0xffff) << 16));
                    easyrt::log(base + 2 | (((v >> 32) & 0xffff) << 16));
                    easyrt::log(base + 3 | (((v >> 48) & 0xffff) << 16));
                };
                emit(0xDBA0, vcpu.sys_mut().getgpr(slot, 8)); // R8 threshold
                emit(0xDBA4, vcpu.sys_mut().getgpr(slot, 7)); // RDI start TSC
                emit(0xDBA8, vcpu.sys_mut().getgpr(slot, 0)); // RAX
                emit(0xDBAC, vcpu.sys_mut().getgpr(slot, 2)); // RDX
                emit(0xDBB0, vcpu.sys_mut().getgpr(slot, 9)); // R9
            }
        }
        // One-shot: after decompression should have written the kernel to guest phys 0x1000000, dump
        // the first bytes there and at the ELF entry (0x3f26440) to confirm the decompressed image is
        // correct (expect 66 90 0f ae e8 at 0x1000000, 49 89 f7 ... at 0x3f26440).
        if n == 3000 {
            let rd = |gpa: u64| -> u64 { unsafe { core::ptr::read_volatile((region_va + (gpa & 0x0fff_ffff)) as *const u64) } };
            let p0 = rd(0x1000000);
            let p1 = rd(0x3f26440);
            easyrt::log(0xDB70u64 | ((p0 & 0xffff) << 16));
            easyrt::log(0xDB71u64 | (((p0 >> 16) & 0xffff) << 16));
            easyrt::log(0xDB72u64 | (((p0 >> 32) & 0xffff) << 16));
            easyrt::log(0xDB73u64 | ((p1 & 0xffff) << 16));
            easyrt::log(0xDB74u64 | (((p1 >> 16) & 0xffff) << 16));
            easyrt::log(0xDB75u64 | (((p1 >> 32) & 0xffff) << 16));
        }
        if raw == u64::MAX {
            easyrt::console_write(b"[easyemu] vcpu_run u64::MAX\n");
            return;
        }
        // Clear the VM-entry interrupt-info slot after each exit (nested KVM doesn't clear it).
        vcpu.sys_mut().vmwrite(slot, 0x4016, 0);
        if n == 0 { easyrt::log(0xDE01);
            unsafe {
            }
        }
        if n % 1000 == 0 { easyrt::log(0xDC00u64 | ((raw & 0xffff) << 16)); }
        let r16 = raw & 0xffff;
        if raw == 0xFFFE {
            // KVM_RUN was interrupted (SIGALRM) while the vCPU was idle/parked. Flat-KVM equivalent of
            // ehyp's preemption-timer exit: returns control to the run loop so it can service devices.
            // CRITICAL: with SIGALRM armed the vCPU returns 0xFFFE, NOT HLT(12), so the HLT branch's
            // virtio-completion delivery never runs -> a task waiting on disk I/O (NetBSD rc's $(ls))
            // sleeps in biowait/idle_loop forever. Service virtio here exactly like the HLT branch.
            #[cfg(target_os = "linux")]
            {
                if unsafe { (*blk).irq_pending() } {
                    let vec = (unsafe { IOAPIC2_RTE[0] } & 0xff) as u64;
                    if vec >= 0x20 && vec < 0xff {
                        let _ = easyrt::linux_kvm::signal_msi(slot, vec as u8);
                    }
                }
                // UART THRE (COM1 = GSI4). On flat KVM the in-kernel IOAPIC owns GSI0..23, so the
                // guest's GSI4 RTE never reaches service_ioapic and UART_VEC_SCRATCH stays 0. Instead we
                // model the 16550 THR-empty condition in the UART itself (linux_kvm) and raise GSI4 through
                // KVM's own IOAPIC via an irqfd: KVM resolves the vector the guest programmed. Without this
                // an interrupt-driven console fills one 16-byte FIFO then sleeps forever ("=== NETBSD-UP =="
                // is exactly 16 bytes). Rate-limited so we don't storm.
                let nowu = read_tsc();
                if easyrt::linux_kvm::uart_thre_pending()
                    && nowu.wrapping_sub(uart_last_tick) >= HOST_TSC_HZ / 1000
                {
                    uart_last_tick = nowu;
                    let _ = easyrt::linux_kvm::irq_line(slot, 4, 1);
                }
            }
            n += 1;
            if n >= 400_000_000 { break; }
            continue;
        }
        if r16 == 52 {
            // VMX preemption-timer exit. It fires regularly even after the guest switches clocksource to
            // tsc (when it stops re-arming MSR 0x6E0). Use it as the tick source: deliver the guest's own
            // LVT-timer vector so it keeps getting timer interrupts (need_resched etc.), then re-arm the
            // one-shot preemption timer.
            // State-gated: only tick once the guest has a live clockevent (timer_ready) AND an unmasked
            // LVT-timer vector. A tick before the clockevent handler is registered is reported as
            // 'Spurious LAPIC timer interrupt' and shuts the timer down; we never invent a vector.
            if timer_ready {
                let lb = region_va + EptScratch::LAPIC;
                let lvt_raw = unsafe { core::ptr::read_volatile((lb + 0x320) as *const u32) };
                let lvt_vec = (lvt_raw & 0xff) as u64;
                let masked = (lvt_raw & (1 << 16)) != 0;
                if !masked && lvt_vec >= 0x20 && lvt_vec < 0xff {
                    // Direct VM-entry external-interrupt injection (the handler is registered by now,
                    // so this is accepted, not spurious). Avoids an extra interrupt-window exit per tick.
                    vcpu.sys_mut().vmwrite(slot, 0x4016, 0x8000_0000u64 | lvt_vec);
                }
            }
            vcpu.sys_mut().vmwrite(slot, 0x482E, 0x4000);
        }
        if r16 == 7 && iw_on {
            // Interrupt-window exit: the guest is at an IF=1, non-blocking point. Deliver a pending
            // virtio-blk completion first (if any), else the LAPIC tick; 0x4016 is 0 from the clear above.
            let lb = region_va + EptScratch::LAPIC;
            let vec_opt: Option<u64> = if uart_pending {
                const UART_VEC_SCRATCH: u64 = 0x0FE0_7E08;
                let v = unsafe { core::ptr::read_volatile((region_va + UART_VEC_SCRATCH) as *const u32) } as u64;
                uart_pending = false;
                if v >= 0x20 && v < 0xff { Some(v) } else { None }
            } else if virtio_pending {
                let v = virtio_vec;
                virtio_pending = false;
                Some(v)
            } else {
                // Tick: deliver the vector the guest actually programmed into its LVT timer, and only
                // if the timer is unmasked. This is purely state-driven — injecting a bogus 0xEC when
                // the guest has no LVT-timer vector makes a guest take a #GP in an idle `ret` (no IDT
                // entry), so we never invent a vector: if the LVT timer is unset/masked, skip.
                let lvt_raw = unsafe { core::ptr::read_volatile((lb + 0x320) as *const u32) };
                let lvt_vec = (lvt_raw & 0xff) as u64;
                let masked = (lvt_raw & (1 << 16)) != 0;
                want_tick = false;
                if !masked && lvt_vec >= 0x20 && lvt_vec < 0xff { Some(lvt_vec) } else { None }
            };
            if let Some(vec) = vec_opt {
                // Model the LAPIC in-service register in our EPT-mapped scratch page so FreeBSD's
                // lapic_handle_intr (which bit-scans ISR to find the vector) accepts the interrupt
                // instead of treating it as spurious. ISR occupies 0x100..0x170 (256 bits, one/vector).
                // Set the bit for `vec`; FreeBSD clears it by writing EOI (0xB0) which we model below.
                let lb = region_va + EptScratch::LAPIC;
                let isr_word = 0x100u64 + (vec / 32) * 0x10;
                let bit = 1u32 << (vec % 32);
                let cur = unsafe { core::ptr::read_volatile((lb + isr_word) as *const u32) };
                unsafe { core::ptr::write_volatile((lb + isr_word) as *mut u32, cur | bit); }
                vcpu.sys_mut().vmwrite(slot, 0x4016, 0x8000_0000u64 | vec);
            }
            let pri = vcpu.sys_mut().vmread(slot, 0x4002);
            vcpu.sys_mut().vmwrite(slot, 0x4002, pri & !(1u64 << 2));
            iw_on = false;
            n += 1;
            continue;
        }
        if r16 == 0xFFFF {
            // VM-entry FAILED. The kernel stashed the VM-instruction-error in last_exit_qual
            // (exitinfo(slot,0)). Log it + RIP so we can see which VMCS field is invalid.
            let ie = vcpu.sys_mut().exitinfo(slot, 0);
            let rip = vcpu.sys_mut().vmread(slot, 0x681e);
            let cr0 = vcpu.sys_mut().vmread(slot, 0x6800);
            let cr4 = vcpu.sys_mut().vmread(slot, 0x6804);
            let efer = vcpu.sys_mut().vmread(slot, 0x2806);
            let intr = vcpu.sys_mut().vmread(slot, 0x4016);
            easyrt::log(0xC720u64 | ((ie & 0xffff) << 16));      // VM-instruction-error
            easyrt::log(0xC701u64 | ((rip & 0xffff) << 16));
            easyrt::log(0xC702u64 | (((rip >> 16) & 0xffff) << 16));
            easyrt::log(0xC706u64 | ((cr0 & 0xffff) << 16));
            easyrt::log(0xC708u64 | ((cr4 & 0xffff) << 16));
            easyrt::log(0xC721u64 | ((efer & 0xffff) << 16));
            easyrt::log(0xC730u64 | ((intr & 0xffff) << 16));     // 0x4016 intr-info
            // Control fields (error 7 = invalid control field). Log ENTRY/EXIT/PRIMARY/SECONDARY/PIN.
            let ent = vcpu.sys_mut().vmread(slot, 0x4012);
            let exi = vcpu.sys_mut().vmread(slot, 0x400c);
            let pri = vcpu.sys_mut().vmread(slot, 0x4002);
            let sec = vcpu.sys_mut().vmread(slot, 0x401e);
            let pin = vcpu.sys_mut().vmread(slot, 0x4000);
            let eptp = vcpu.sys_mut().vmread(slot, 0x201a);
            easyrt::log(0xC731u64 | ((ent & 0xffff) << 16));
            easyrt::log(0xC732u64 | ((exi & 0xffff) << 16));
            easyrt::log(0xC733u64 | ((pri & 0xffff) << 16));
            easyrt::log(0xC734u64 | ((sec & 0xffff) << 16));
            easyrt::log(0xC735u64 | ((pin & 0xffff) << 16));
            easyrt::log(0xC736u64 | ((eptp & 0xffff) << 16));
            easyrt::console_write(b"[easyemu] VMFAIL (VM-entry failed)\n");
            return;
        }
        if r16 == 0 {
            // Exception exit (we trap #PF/#GP via the exception bitmap). Reinject faithfully so the
            // guest's own IDT handler runs (VM-entry interruption info 0x4016 + error code 0x4018).
            let info = vcpu.sys_mut().vmread(slot, 0x4404); // VM-exit interruption info
            let errc = vcpu.sys_mut().vmread(slot, 0x4406); // VM-exit interruption error code
            let ei = (info & 0x7ff) | (1u64 << 31); // keep vector/type/deliver-err, set valid
            vcpu.sys_mut().vmwrite(slot, 0x4016, ei);
            if info & (1 << 11) != 0 {
                vcpu.sys_mut().vmwrite(slot, 0x4018, errc & 0xffff_ffff);
            }
            { static mut EX: u64=0; unsafe { EX+=1; if EX<=4000 {
                let vec = info & 0xff;
                let cr2 = vcpu.sys_mut().exitinfo(slot, 30);
                let rif = vcpu.sys_mut().vmread(slot, 0x681e);
                easyrt::log(0xC701u64 | ((vec & 0xffff) << 16));       // vector
                easyrt::log(0xC704u64 | ((cr2 & 0xffff) << 16));       // CR2 lo
                easyrt::log(0xC705u64 | (((cr2 >> 16) & 0xffff) << 16));
                easyrt::log(0xC706u64 | (((cr2 >> 32) & 0xffff) << 16)); // CR2 hi
                easyrt::log(0xC707u64 | ((rif & 0xffff) << 16));       // faulting RIP lo
            } } }
            n += 1;
            if n >= 400_000_000 { break; }
            continue;
        }
        if r16 == 2 {
            let rip = vcpu.sys_mut().vmread(slot, 0x681e);
            let cr2 = vcpu.sys_mut().exitinfo(slot, 30);
            let cr0 = vcpu.sys_mut().vmread(slot, 0x6800);
            let cr3 = vcpu.sys_mut().vmread(slot, 0x6802);
            let cr4 = vcpu.sys_mut().vmread(slot, 0x6804);
            easyrt::log(0xC701u64 | ((rip & 0xffff) << 16));       // RIP lo (C7 allowed)
            easyrt::log(0xC702u64 | (((rip >> 16) & 0xffff) << 16));
            easyrt::log(0xC703u64 | (((rip >> 32) & 0xffff) << 16));
            easyrt::log(0xC704u64 | ((cr2 & 0xffff) << 16));       // CR2 (faulting addr)
            easyrt::log(0xC705u64 | (((cr2 >> 16) & 0xffff) << 16));
            easyrt::log(0xC709u64 | (((cr2 >> 32) & 0xffff) << 16));
            easyrt::log(0xC70Au64 | (((cr2 >> 48) & 0xffff) << 16));
            easyrt::log(0xC70Bu64 | (((rip >> 32) & 0xffff) << 16));
            easyrt::log(0xC70Cu64 | (((rip >> 48) & 0xffff) << 16));
            easyrt::log(0xC706u64 | ((cr0 & 0xffff) << 16));
            easyrt::log(0xC707u64 | ((cr3 & 0xffff) << 16));       // CR3 lo
            easyrt::log(0xC708u64 | ((cr4 & 0xffff) << 16));
            // Walk the guest's page tables (CR3) for the faulting VA to see if the walk target is
            // outside the 256 MiB region/EPT. Dump PML4E/PDPTE/PDE/PTE (tags C710..C717).
            let va = cr2;
            let rdw = |g: u64| -> u64 { unsafe { core::ptr::read_volatile((region_va + (g & 0x0fff_ffff)) as *const u64) } };
            let c3 = cr3 & !0xfff;
            let i4 = (va >> 39) & 0x1ff;
            let i3 = (va >> 30) & 0x1ff;
            let i2 = (va >> 21) & 0x1ff;
            let i1 = (va >> 12) & 0x1ff;
            let e4 = rdw(c3 + i4 * 8);
            let e3 = rdw((e4 & 0x000f_ffff_ffff_f000) + i3 * 8);
            let e2 = rdw((e3 & 0x000f_ffff_ffff_f000) + i2 * 8);
            easyrt::log(0xC710u64 | ((c3 & 0xffff) << 16));       // CR3 low (region offset)
            easyrt::log(0xC711u64 | ((e4 & 0xffff) << 16));       // PML4E low
            easyrt::log(0xC712u64 | (((e4 >> 16) & 0xffff) << 16));
            easyrt::log(0xC713u64 | ((e3 & 0xffff) << 16));       // PDPTE low
            easyrt::log(0xC714u64 | (((e3 >> 16) & 0xffff) << 16));
            easyrt::log(0xC715u64 | ((e2 & 0xffff) << 16));       // PDE low
            easyrt::log(0xC716u64 | (((e2 >> 16) & 0xffff) << 16));
            easyrt::log(0xC717u64 | (((va >> 32) & 0xffff) << 16)); // VA high bits
            let _ = i1;
            let ie = vcpu.sys_mut().exitinfo(slot, 0); // VM-instruction-error (on VM-entry failure)
            let efer = vcpu.sys_mut().vmread(slot, 0x2806);
            let pat = vcpu.sys_mut().vmread(slot, 0x2804);
            easyrt::log(0xC720u64 | ((ie & 0xffff) << 16));        // VM-instruction-error
            easyrt::log(0xC721u64 | ((efer & 0xffff) << 16));      // EFER
            easyrt::log(0xC722u64 | ((pat & 0xffff) << 16));       // PAT low
            {
                // Post-fault guest memory: did the decompressor's `add [0x118a002],rax` GDT-base
                // patch take effect (base should be 0x118a010)? And what is RSP? And entry bytes?
                let rd = |gpa: u64| -> u64 { unsafe { core::ptr::read_volatile((region_va + (gpa & 0x0fff_ffff)) as *const u64) } };
                let gdt_base = rd(0x118a002);   // patched GDT base field
                let gdt2 = rd(0x118a020);       // GDT selector 0x10 target
                let rsp = vcpu.sys_mut().vmread(slot, 0x681c);
                easyrt::log(0xC730u64 | ((gdt_base & 0xffff) << 16));
                easyrt::log(0xC731u64 | (((gdt_base >> 16) & 0xffff) << 16));
                easyrt::log(0xC732u64 | (((gdt_base >> 32) & 0xffff) << 16));
                easyrt::log(0xC733u64 | ((gdt2 & 0xffff) << 16));
                easyrt::log(0xC734u64 | (((gdt2 >> 16) & 0xffff) << 16));
                easyrt::log(0xC735u64 | (((gdt2 >> 32) & 0xffff) << 16));
                easyrt::log(0xC736u64 | ((rsp & 0xffff) << 16));
                easyrt::log(0xC737u64 | (((rsp >> 16) & 0xffff) << 16));
                easyrt::log(0xC738u64 | (((rsp >> 32) & 0xffff) << 16));
                // The decompressor computes RSP from [rsi+0x260](init_size) and [rsi+0x230](align)
                // with rsi=boot_params=0x90000. RSP at fault was 0x1fff99000 (huge) -> init_size or
                // alignment is being read wrong. Dump what's actually at boot_params+0x230/+0x260.
                let a230 = rd(0x90230);
                let a260 = rd(0x90260);
                easyrt::log(0xC740u64 | ((a230 & 0xffff) << 16));
                easyrt::log(0xC741u64 | ((a260 & 0xffff) << 16));
                easyrt::log(0xC742u64 | (((a260 >> 16) & 0xffff) << 16));
                // entry bytes at 0x100200 to confirm the staged image
                let e0 = rd(0x100200);
                easyrt::log(0xC743u64 | ((e0 & 0xffff) << 16));
            }
            easyrt::console_write(b"[easyemu] TRIPLE FAULT at mov cr0 (paging enable)\n");
            return;
        }
        if r16 == 10 {
            easyrt::log(0xDE0A);
            // CPUID VM-exit: leaf=EAX, subleaf=ECX. Execute host CPUID, apply the shared guest policy,
            // write EAX:EBX:ECX:EDX back, advance RIP by 2 (CPUID length).
            let mut c = XCtx {
                sys: vcpu.sys_mut(), slot, region_va, region_pa, region_len,
                disk_va, disk_len, virt_base, blk, net, tsc,
            };
            let leaf = c.get_gpr(0) as u32; // RAX
            let sub = c.get_gpr(1) as u32;  // RCX
            if n < 30 {
                let rr = c.vmread(0x681e);
                easyrt::log(0xDB10u64 | ((rr & 0xffff) << 16));
                easyrt::log(0xDB11u64 | (((rr >> 16) & 0xffff) << 16));
                easyrt::log(0xDB12u64 | ((leaf as u64 & 0xffff) << 16)); // leaf
            }
            let (a, b, cc, d);
            unsafe {
                core::arch::asm!(
                    "push rbx",
                    "cpuid",
                    "mov {ebx:e}, ebx",
                    "pop rbx",
                    inout("eax") leaf => a,
                    inout("ecx") sub => cc,
                    ebx = out(reg) b,
                    out("edx") d,
                );
            }
            let r = easy_hypervisor_vmm::policy::cpuid(leaf, sub, [a, b, cc, d]);
            c.set_gpr(0, r[0] as u64); // EAX
            c.set_gpr(3, r[1] as u64); // EBX
            c.set_gpr(1, r[2] as u64); // ECX
            c.set_gpr(2, r[3] as u64); // EDX
            c.advance_rip(2);
            tsc = c.tsc;
            n += 1;
            if n >= 400_000_000 { break; }
            continue;
        }
        if r16 == 12 && n < 64 { easyrt::log(0xDE02 | (12u64 << 16)); }
        if r16 == 12 {
            // HLT exit (reason 12).
            // FLAT KVM: KVM handles HLT itself -- the vCPU blocks in the host until an interrupt (e.g.
            // the in-kernel LAPIC timer, which ftrace proved self-fires ~100Hz and wakes HLT). We must
            // NOT advance RIP: skipping the `hlt` byte turns it into a NOP, so the guest never actually
            // idles and KVM's host-timer wakeup path is defeated. Just re-enter KVM_RUN; it blocks.
            /// MICROKERNEL (VMX shadow): HLT does not auto-advance RIP, so advance past the 1-byte hlt.
            let rip = vcpu.sys_mut().vmread(slot, 0x681e);
            if !hlt_seen {
                hlt_seen = true;
                // First halt: dump guest state (cleanly spaced tags) to tell panic-halt from idle-wait.
                let emit = |base: u64, v: u64| {
                    easyrt::log(base | ((v & 0xffff) << 16));
                    easyrt::log(base + 1 | (((v >> 16) & 0xffff) << 16));
                    easyrt::log(base + 2 | (((v >> 32) & 0xffff) << 16));
                };
                emit(0xDB40, rip);
                emit(0xDB44, vcpu.sys_mut().getgpr(slot, 7)); // RDI
                emit(0xDB48, vcpu.sys_mut().getgpr(slot, 6)); // RSI
                emit(0xDB4C, vcpu.sys_mut().getgpr(slot, 5)); // RBP
                emit(0xDB50, vcpu.sys_mut().getgpr(slot, 2)); // RDX
                emit(0xDB54, vcpu.sys_mut().getgpr(slot, 0)); // RAX
                emit(0xDB58, vcpu.sys_mut().vmread(slot, 0x681c)); // RSP
                emit(0xDB5C, vcpu.sys_mut().vmread(slot, 0x6802)); // CR3
            }
            // Idle-wake: the guest HLTed with no interrupt pending. Re-assert the level-triggered
            // sources it is sleeping on, driven purely by MODELLED STATE (never by guest kind), so
            // every guest is treated identically:
            //   1. Timer: if the guest has a live periodic timer — either it armed the TSC-deadline
            //      MSR (Linux clockevent, `timer_ready`) OR it programmed an unmasked LVT timer (the
            //      local-APIC periodic/one-shot timer BSDs, and Linux too) — request a tick at ~100 Hz
            //      of REAL time so its softclock keeps running. Both are MODELLED STATE (what the guest
            //      actually programmed), never a guest identity. The interrupt-window path (reason 7)
            //      delivers the tick vector at the next IF=1 point; a direct 0x4016 injection at the HLT
            //      exit fails VM-entry (reason 33) under nested VMX. We do NOT tick when no timer is
            //      live: that would race guest time (every idle poll counted as a tick).
            //   2. UART THRE: an interrupt-driven 8250 console fills its xmit FIFO then enables the TX
            //      interrupt and sleeps; without the THRE interrupt the buffered userspace output
            //      (echo / shell) never drains and /dev/console writes hang. Poke the COM1 vector
            //      (latched from the guest's IOAPIC GSI4 RTE) at ~200 Hz real time.
            //   3. virtio-blk completion outstanding (guest HLTed waiting for exactly that IRQ).
            {
                let nowt = read_tsc();
                // A live periodic timer exists if the guest armed the TSC-deadline MSR (Linux) or
                // programmed an unmasked LVT timer (BSD local-APIC timer, and Linux too). Either way
                // this is modelled guest state, not an OS check.
                let lb = region_va + EptScratch::LAPIC;
                let lvt_raw = unsafe { core::ptr::read_volatile((lb + 0x320) as *const u32) };
                let lvt_vec = (lvt_raw & 0xff) as u64;
                let lvt_masked = (lvt_raw & (1 << 16)) != 0;
                let lvt_live = !lvt_masked && lvt_vec >= 0x20 && lvt_vec < 0xff;
                if (timer_ready || lvt_live) && nowt.wrapping_sub(hlt_last_tick) >= HOST_TSC_HZ / 100 {
                    hlt_last_tick = nowt;
                    want_tick = true;
                }
                #[cfg(target_os = "linux")]
                if flat
                    && easyrt::linux_kvm::uart_thre_pending()
                    && nowt.wrapping_sub(uart_last_tick) >= HOST_TSC_HZ / 1000
                {
                    // Flat: raise the modelled THRE on GSI4 through KVM's in-kernel IOAPIC (irqfd).
                    uart_last_tick = nowt;
                    let _ = easyrt::linux_kvm::irq_line(slot, 4, 1);
                }
                const UART_VEC_SCRATCH: u64 = 0x0FE0_7E08;
                let uv = unsafe { core::ptr::read_volatile((region_va + UART_VEC_SCRATCH) as *const u32) } as u64;
                if !flat && uv >= 0x20 && uv < 0xff && nowt.wrapping_sub(uart_last_tick) >= HOST_TSC_HZ / 200 {
                    uart_last_tick = nowt;
                    uart_pending = true;
                }
                if unsafe { (*blk).irq_pending() } {
                    // FLAT: the guest programs the real IOAPIC2 RTE0 for GSI24 (virtio); flat_mmio stored
                    // it in IOAPIC2_RTE[0]. The old VEC10_SCRATCH is only filled on the microkernel path,
                    // so on flat it was always 0 -> virtio completion was never delivered while the
                    // guest idled in HLT waiting for it (NetBSD's $(ls) disk read hangs). Use the real vec.
                    const VEC10_SCRATCH: u64 = 0x0FE0_7E00;
                    let v = if flat {
                        (unsafe { IOAPIC2_RTE[0] } & 0xff) as u64
                    } else {
                        (unsafe { core::ptr::read_volatile((region_va + VEC10_SCRATCH) as *const u32) }) as u64
                    };
                    if v >= 0x20 && v < 0xff {
                        if flat {
                            // Deliver immediately via KVM_SIGNAL_MSI to the guest LAPIC (the VM ioctl works
                            // from this thread); the 0x4016 interrupt-window path below is shadow-only on
                            // flat KVM and does not actually inject. This is what wakes the idle guest so
                            // its virtio read (e.g. rc $(ls)) completes.
                            let _ = easyrt::linux_kvm::signal_msi(slot, v as u8);
                        } else {
                            virtio_pending = true; virtio_vec = v;
                        }
                    }
                }
            }
            if !flat {
                // Microkernel backend only: advance past the 1-byte `hlt` (VMX shadow does not).
                vcpu.sys_mut().vmwrite(slot, 0x681e, rip.wrapping_add(1));
            }
            n += 1;
            if n >= 400_000_000 { break; }
            continue;
        }

        // MMIO (EPT violation) exits: service the virtio-mmio/IOAPIC/LAPIC backing, advance RIP.
        if r16 == 48 {
            // The faulting guest-physical address is VMCS GUEST_PHYSICAL_ADDRESS (0x2400), NOT the
            // exit-qualification (which is EPT-violation detail). With paging on, the RIP is a guest
            // VIRTUAL address -> translate via the guest page tables (CR3) to fetch the instruction.
            let gpa = vcpu.sys_mut().exitinfo(slot, 0); // kernel now stores GUEST_PHYSICAL_ADDRESS(0x2400) for reason 48
            let cr3 = vcpu.sys_mut().vmread(slot, 0x6802);
            let gva = vcpu.sys_mut().vmread(slot, 0x681e); // RIP (guest virtual)
            let cr0 = vcpu.sys_mut().vmread(slot, 0x6800);
            let rpa = if cr0 & (1u64 << 31) == 0 { gva } else { gva_to_gpa(region_va, cr3, gva) };
            let mut c = XCtx {
                sys: vcpu.sys_mut(), slot, region_va, region_pa, region_len,
                disk_va, disk_len, virt_base, blk, net, tsc,
            };
            let handled = if rpa != u64::MAX {
                // IOAPIC MMIO (0xFEC00000) is EPT-scratch-mapped (blank page -> version 0 -> 0 GSI).
                // Route it to a minimal IOAPIC model so Linux learns 24 GSI pins and can route IRQs.
                if (0xFEC0_0000..0xFEC0_1000).contains(&gpa) {
                    service_ioapic(&mut c, rpa, gpa)
                } else {
                    service_mmio(&mut c, rpa, gpa.wrapping_sub(virt_base))
                }
            } else {
                false
            };
            tsc = c.tsc;
            n += 1;
            if !handled {
                // Could not decode (e.g. RIP page not walkable / unknown opcode). Acknowledge with a
                // zero read and skip the instruction so we don't livelock on an unmodelled MMIO page
                // (LAPIC/IOAPIC/etc.). Best-effort length: assume a 2-byte MOV skeleton is too short;
                // advance by 3 (opcode+modrm+short disp) and zero RAX.
                let hw_len = c.sys.vmread(slot, 0x440c);
                let n_adv = if (1..=15).contains(&hw_len) { hw_len } else { 3 };
                c.set_gpr(0, 0);
                c.advance_rip(n_adv);
            }
            if n >= 400_000_000 { break; }
            continue;
        }

        let ex = match easy_hypervisor_vmm::hv_easyos::from_easyos(vcpu.sys_mut(), slot, raw) {
            Ok(e) => e,
            Err(_) => { easyrt::console_write(b"[easyemu] from_easyos err\n"); easyrt::log(0xEE_0010); return; }
        };
        // Capture kvmclock MSR setup (SYSTEM_TIME_NEW 0x4b564d01, WALL_CLOCK 0x4b564d00) so we can
        // fill the pvclock struct each exit. EAX:EDX hold the GPA (| enable bit for SYSTEM_TIME).
        if let easy_hypervisor_vmm::hv::OwnedExit::MsrWrite { index, data } = &ex {
            if *index == 0x4b56_4d00 || *index == 0x4b56_4d01 {
                let gpa = *data;
                kvmclock_gpa = gpa & !0x1;
                kvmclock_on = (*index == 0x4b56_4d00) || (gpa & 0x1) != 0;
                easyrt::log(0xE001 | ((kvmclock_gpa & 0xffff) << 16));
                // Fill the pvclock struct SYNCHRONOUSLY here, before resuming the guest: on the
                // SYSTEM_TIME write the guest immediately reads tsc_to_system_mul back (e.g. Linux's
                // kvm_get_tsc_khz -> pvclock_tsc_khz does `1e6<<32 / mul`). If mul were still 0 the
                // guest would divide by zero. The periodic fill in the run loop is only for advancing
                // system_time afterwards.
                if kvmclock_on && kvmclock_gpa < 0x0fff_0000 {
                    update_kvmclock(region_va, kvmclock_gpa);
                }
            }
            // Apply guest MSRs that live in VMCS guest state. WRMSR to these must update the VMCS
            // (EFER → 0x2806, FS_BASE → 0x680e, GS_BASE → 0x6810), otherwise a later VM-entry has an
            // inconsistent EFER (e.g. guest set LME but VMCS EFER=0) → VM-instruction-error 7.
            match *index {
                0xc000_0080 => { // EFER: LMA (bit10) is hardware-managed = (CR0.PG && EFER.LME); never take
                    // it from the guest write, and force it consistent with the CURRENT CR0.PG so the
                    // VMCS never holds the invalid LMA=1/PG=0 combination. Read back to confirm.
                    let cr0 = vcpu.sys_mut().vmread(slot, 0x6800);
                    let pg = (cr0 & (1u64 << 31)) != 0;
                    let efer = if pg { *data } else { *data & !(1u64 << 10) };
                    vcpu.sys_mut().vmwrite(slot, 0x2806, efer);
                    let back = vcpu.sys_mut().vmread(slot, 0x2806);
                    if back != efer { easyrt::log(0xE0F0 | ((back & 0xffff) << 16)); }
                }
                0xc000_0100 => vcpu.sys_mut().vmwrite(slot, 0x680e, *data), // FS_BASE
                0xc000_0101 => vcpu.sys_mut().vmwrite(slot, 0x6810, *data), // GS_BASE
                0xc000_0102 => vcpu.sys_mut().setmsrshadow(slot, 1, *data), // KERNEL_GS_BASE: shadow -> physical MSR on entry (guest swapgs)
                // SYSCALL/SYSRET MSRs: shadow into the guest_* fields so run() loads them into the physical
                // MSRs before entry. Without this the guest kernel's WRMSR to LSTAR/STAR was silently
                // dropped by the `_ => {}` arm, so a userspace `syscall` jumped to easyos's own syscall
                // entry (wrong address/CR3) instead of the guest kernel's -> fault/paranoid loop. Exceptions
                // (int3/#PF) worked because they don't use these MSRs, which is why only syscall hung.
                0xc000_0081 => vcpu.sys_mut().setmsrshadow(slot, 3, *data), // STAR
                0xc000_0082 => vcpu.sys_mut().setmsrshadow(slot, 4, *data), // LSTAR
                0xc000_0083 => vcpu.sys_mut().setmsrshadow(slot, 5, *data), // CSTAR
                0xc000_0084 => vcpu.sys_mut().setmsrshadow(slot, 6, *data), // FMASK
                0x6e0 => { tsc_deadline = *data; timer_ready = true; } // IA32_TSC_DEADLINE: emulate
                _ => {}
            }
        }
        let (out, new_tsc) = {
            let mut c = XCtx {
                sys: vcpu.sys_mut(), slot, region_va, region_pa, region_len,
                disk_va, disk_len, virt_base, blk, net, tsc,
            };
            let o = dispatch::handle(&mut c, ex);
            (o, c.tsc)
        };
        tsc = new_tsc;
        n += 1;
        if n <= 30 || n % 5000 == 0 { easyrt::log(0xEE00u64 | ((n & 0xffff) << 16)); }
        match out {
            Outcome::Shutdown | Outcome::Error => break,
            Outcome::Continue => {}
        }
        if n >= 400_000_000 { break; }
    }
    easyrt::log(0xDE0B | (((n.min(0xffff)) as u64) << 16));
}

/// Service one MMIO MOV at guest RIP touching virtio-mmio offset `off`. Returns true if handled.
/// Walk the guest's 4-level page tables (CR3) for virtual `va`, returning the guest-physical address,
/// or u64::MAX if unmapped. Reads tables from the identity region view.
fn gva_to_gpa(region_va: u64, cr3: u64, va: u64) -> u64 {
    let rdq = |gpa: u64| -> u64 {
        unsafe { core::ptr::read_volatile((region_va + (gpa & 0x0fff_ffff)) as *const u64) }
    };
    let c = cr3 & !0xfffu64;
    let pml4e = rdq(c + ((va >> 39) & 0x1ff) * 8);
    if pml4e & 1 == 0 { return u64::MAX; }
    let pdpt = pml4e & 0x000f_ffff_ffff_f000;
    let pdpte = rdq(pdpt + ((va >> 30) & 0x1ff) * 8);
    if pdpte & 1 == 0 { return u64::MAX; }
    if pdpte & 0x80 != 0 { // 1 GiB page
        return (pdpte & 0x000f_ffff_c000_0000) | (va & 0x3fff_ffff);
    }
    let pd = pdpte & 0x000f_ffff_ffff_f000;
    let pde = rdq(pd + ((va >> 21) & 0x1ff) * 8);
    if pde & 1 == 0 { return u64::MAX; }
    if pde & 0x80 != 0 { // 2 MiB page
        return (pde & 0x000f_ffff_ffe0_0000) | (va & 0x1f_ffff);
    }
    let pt = pde & 0x000f_ffff_ffff_f000;
    let pte = rdq(pt + ((va >> 12) & 0x1ff) * 8);
    if pte & 1 == 0 { return u64::MAX; }
    (pte & 0x000f_ffff_ffff_f000) | (va & 0xfff)
}

/// Service one MMIO MOV at guest-physical `rip` touching virtio-mmio offset `off`. Returns true if
/// handled. (For MMIO outside the virtio page, the caller decides; this returns false.)
/// Minimal IOAPIC model: Linux accesses it via IOREGSEL (0xFEC00000, write index) + IOWIN
/// (0xFEC00010, read/write selected register). We latch the selected index in a scratch word inside the
/// region (persists across exits) and serve the register array; the version register (index 1) reports
/// 0x00180011 => 25 GSI pins (0..24) so Linux/NetBSD route IRQs (virtio on GSI 10 / GSI 24).
fn service_ioapic(c: &mut XCtx, rip: u64, gpa: u64) -> bool {
    const SEL_SCRATCH: u64 = 0x0FE0_7F00; // spare scratch word in the region for the IOREGSEL latch
    let rv = c.region_va;
    let ra = |gpa: u64| unsafe { core::ptr::read_volatile((rv + gpa) as *const u8) };
    // Decode a 32-bit MOV between a GPR and [disp32] (the only form Linux uses for the IOAPIC).
    let mut b0 = ra(rip);
    let mut pfx = 0u64; let mut rexw = false; let mut rex_r = 0u8;
    if b0 & 0xf0 == 0x40 { rexw = b0 & 0x08 != 0; rex_r = (b0 >> 2) & 1; pfx = 1; b0 = ra(rip + 1); }
    let b1 = ra(rip + pfx + 1);
    let reg3 = |m: u8| -> u64 { (((m >> 3) & 7) as u64) | ((rex_r as u64) << 3) };
    let (is_write, reg_field) = match b0 {
        0x89 => (true, reg3(b1)),  // mov r/m32, r32
        0x8b => (false, reg3(b1)), // mov r32, r/m32
        0xc7 => (true, 0u64),      // mov r/m32, imm32 (FreeBSD writes IOREGSEL/IOWIN this way)
        _ => return false,
    };
    let ilen = mov_len(b0, b1, false, if rexw { 8 } else { 4 }) + pfx;
    let reg_off = (gpa & 0xfff) as u64;
    let sel = unsafe { core::ptr::read_volatile((rv + SEL_SCRATCH) as *const u32) };
    if reg_off == 0x00 {
        if is_write {
            let v = if b0 == 0xc7 {
                let imm_off = mov_len(b0, b1, false, 4);
                let mut x = 0u64; for i in 0..4u64 { x |= (ra(rip+imm_off+i) as u64) << (i*8); } x as u32
            } else { c.get_gpr(reg_field) as u32 };
            unsafe { core::ptr::write_volatile((rv + SEL_SCRATCH) as *mut u32, v); }
        } else {
            c.set_gpr(reg_field, sel as u64);
        }
    } else if reg_off == 0x10 {
        if is_write {
            let val = if b0 == 0xc7 {
                let imm_off = mov_len(b0, b1, false, 4);
                let mut x = 0u64; for i in 0..4u64 { x |= (ra(rip+imm_off+i) as u64) << (i*8); } x as u32
            } else { c.get_gpr(reg_field) as u32 };
            // IOAPIC redirection table entries occupy IOWIN indices 0x10..0x3F (two 32-bit words per
            // pin: index 0x10+2*gsi = low word with vector in bits[7:0]). Record the vector the guest
            // programmed for GSI 10 (the virtio-mmio IRQ) into a region scratch word so the run loop
            // can inject that vector when virtio-blk has a completion pending.
            if (0x10..0x40).contains(&sel) && (sel & 1) == 0 {
                let gsi = (sel - 0x10) / 2;
                // Capture the vector for whichever GSI the guest actually wires the virtio-mmio IRQ to.
                // Linux puts it on GSI 10; NetBSD (QEMU-microvm cmdline "...:5") puts it on IRQ/GSI 5.
                // Recording any unmasked vector lets the completion be injected on both.
                // GSI 10 = Linux (DSDT ExtendedInterrupt irq=10); GSI 5 = NetBSD (QEMU-microvm cmdline
                // virtio_mmio.device=...:5). Capture whichever the guest wires the virtio IRQ to.
                let mask = (val & 0x1_0000) != 0;
                let vec = val & 0xff;
                if gsi == 10 || gsi == 5 || gsi == 24 || gsi == 11 {
                    // Keep the most recent non-zero, unmasked vector (ignore later mask/0 writes that
                    // would otherwise disable our injection). Linux programmed GSI10 -> 0x20.
                    if !mask && vec != 0 {
                        const VEC10_SCRATCH: u64 = 0x0FE0_7E00;
                        unsafe { core::ptr::write_volatile((rv + VEC10_SCRATCH) as *mut u32, vec); }
                    }
                }
                if gsi == 4 {
                    // GSI4 = COM1 (8250 ttyS0). Latch the vector the guest wired the UART IRQ to, so the
                    // idle-wake path can deliver a THRE interrupt and drain buffered userspace console
                    // output (echo/shell). Without this Linux's tty output never leaves the xmit FIFO.
                    if !mask && vec != 0 {
                        const UART_VEC_SCRATCH: u64 = 0x0FE0_7E08;
                        unsafe { core::ptr::write_volatile((rv + UART_VEC_SCRATCH) as *mut u32, vec); }
                    }
                }
            }
        } else {
            // Minimal IOAPIC register file reads. IOAPIC ID (sel 0) must match the MP-table ioapic id (2)
            // or a guest may reject the IOAPIC; version (sel 1) = 0x00180011 (25 pins, 0..24). RTEs read back 0.
            let v: u32 = match sel {
                0 => 0u32 << 24,        // IOAPIC ID = 0 (bits 27:24); must match the MADT IOAPIC entry id (acpi::build emits 0)
                1 => 0x0018_0011,       // version 0x17, max redir 0x18 => 25 pins (0..24): NetBSD wires virtio to GSI 24
                _ => 0,
            };
            c.set_gpr(reg_field, v as u64);
        }
    }
    c.advance_rip(ilen);
    true
}


fn service_mmio(c: &mut XCtx, rip: u64, off: u64) -> bool {
    let read_u8 = |gpa: u64| unsafe { core::ptr::read_volatile((c.region_va + gpa) as *const u8) };
    let mut b0 = read_u8(rip);
    let mut pfx = 0u64;
    let mut rexw = false;
    let mut rex_r = 0u8;
    if b0 & 0xf0 == 0x40 {
        rexw = b0 & 0x08 != 0;
        rex_r = (b0 >> 2) & 1; // REX.R extends ModRM.reg to R8-R15
        pfx = 1; b0 = read_u8(rip + 1);
    }
    let b1 = read_u8(rip + pfx + 1);
    let reg3 = |m: u8| -> u64 { (((m >> 3) & 7) as u64) | ((rex_r as u64) << 3) };
    let (is_write, size, reg_field, is_imm) = match b0 {
        0x88 => (true, 1usize, reg3(b1), false),
        0x8a => (false, 1usize, reg3(b1), false),
        0x89 => (true, if rexw { 8 } else { 4 }, reg3(b1), false),
        0x8b => (false, if rexw { 8 } else { 4 }, reg3(b1), false),
        0xc6 => (true, 1usize, 0u64, true),
        0xc7 => (true, 4usize, 0u64, true),
        0xa0 => (false, 1usize, 0u64, false),
        0xa1 => (false, 4usize, 0u64, false),
        0xa2 => (true, 1usize, 0u64, false),
        0xa3 => (true, 4usize, 0u64, false),
        // Read-modify forms FreeBSD uses on the LAPIC SVR: `and r32, r/m32` (0x23) and
        // `or r32, r/m32` (0x0b). Both READ the MMIO operand; result applied to dest GPR below.
        0x23 => (false, 4usize, reg3(b1), false),
        0x0b => (false, 4usize, reg3(b1), false),
        _ => return false,
    };
    // Prefer the hardware VM-exit instruction length (VMCS 0x440C = guest-instruction-length): it is
    // exact for every addressing form (RIP-relative, SIB, multi-byte), so advance_rip() can never
    // desync on an instruction the hand-written decoder doesn't cover. Fall back to the decoder only
    // if hardware reports 0 (e.g. an exit type that doesn't populate it).
    let hw_len = c.sys.vmread(c.slot, 0x440c);
    let ilen = if (1..=15).contains(&hw_len) { hw_len } else { mov_len(b0, b1, is_imm, size) + pfx };
    let blk = unsafe { &mut *c.blk };
    if is_write {
        let v = if is_imm {
            // immediate follows opcode+modrm(+sib+disp)
            let imm_off = mov_len(b0, b1, false, size);
            let mut v = 0u64;
            for i in 0..size as u64 { v |= (read_u8(rip + imm_off + i) as u64) << (i * 8); }
            v
        } else {
            let mask = if size == 1 { 0xff } else if size == 8 { !0u64 } else { 0xffff_ffff };
            c.get_gpr(reg_field as u64) & mask
        };
        // Transport 1 (0x200..0x400) = virtio-net.
        if off >= 0x1000 && off < 0x1200 {
            let net = unsafe { &mut *c.net };
            let base = 0x1000u64;
            let mut b = [0u8; 8];
            for i in 0..size { b[i] = (v >> (i * 8)) as u8; }
            let view = RegionMem { base: c.region_va, len: c.region_len };
            net.write(off - base, &b[..size], &view);
            c.advance_rip(ilen);
            return true;
        }
        // Only transport 0 (off<0x200) is real; ignore writes to transports 2-7 (absent devices).
        if off >= 0x1200 { c.advance_rip(ilen); return true; }
        let mut b = [0u8; 8];
        for i in 0..size { b[i] = (v >> (i * 8)) as u8; }
        blk.write(off, &b[..size]);
        // Service the queue after ANY virtio-mmio write (not only when the offset decodes to
        // QUEUE_NOTIFY 0x50): FreeBSD's notify write may use an instruction form whose offset we don't
        // decode to 0x50, in which case the request would never be serviced and its vtblk_poll would
        // hang. service() is a cheap no-op when the avail ring has no new descriptors.
        {
            let disk = unsafe { core::slice::from_raw_parts_mut(c.disk_va as *mut u8, c.disk_len as usize) };
            let view = RegionMem { base: c.region_va, len: c.region_len };
            blk.service(&view, disk);
        }
    } else {
        // Transport 0 = blk; transport 1 = net; transports 2-7 = EMPTY virtio-mmio transport
        // (MAGIC "virt", VERSION 2, DEVICE_ID 0) so NetBSD probes and skips them, exactly like QEMU.
        let mut v = 0u64;
        if off >= 0x1000 && off < 0x1200 {
            let net = unsafe { &mut *c.net };
            let base = 0x1000u64;
            let mut b = [0u8; 8];
            net.read(off - base, &mut b[..size]);
            for i in 0..size { v |= (b[i] as u64) << (i * 8); }
        } else if off < 0x200 {
            let mut b = [0u8; 8];
            blk.read(off, &mut b[..size]);
            for i in 0..size { v |= (b[i] as u64) << (i * 8); }
        } else {
            let rel = off - 0x1200;
            v = match rel & 0x1ff { 0x000 => 0x7472_6976, 0x004 => 2, _ => 0 };
        }
        if b0 == 0x23 {
            let cur = c.get_gpr(reg_field as u64);
            c.set_gpr(reg_field as u64, cur & v);
        } else if b0 == 0x0b {
            let cur = c.get_gpr(reg_field as u64);
            c.set_gpr(reg_field as u64, cur | v);
        } else if size == 8 {
            c.set_gpr(reg_field as u64, v);
        } else if reg_field == 0 {
            c.set_gpr(0, v & 0xffff_ffff);
        } else {
            c.set_gpr(0, v & 0xffff_ffff);
            c.set_gpr(reg_field as u64, v & 0xffff_ffff);
        }
    }
    c.advance_rip(ilen);
    true
}

// Entry: `easy_entry!` emits the right `_start` for BOTH worlds. On the microkernel
// it forwards straight to `main` (the kernel jumps in with a ready stack). On
// base-linux it emits a stack-realigning `_start` shim + `adopt()` (Linux starts a
// process with RSP%16==8 and no return address, which faults an aligned `movaps`).
easyrt::easy_entry!(main);

// Bridge for the hv_easyos RealSys backend on base-linux: the core VMM crate cannot depend
// on easyrt, so it calls this symbol; here we forward to easyrt's syscall ABI, which is
// `int 0x80` on the microkernel and the Linux dispatcher (KVM-flattened VCPU) on base-linux.
#[cfg(target_os = "linux")]
#[no_mangle]
pub extern "C" fn __easyrt_syscall(n: u64, a: u64, b: u64, c: u64, d: u64) -> u64 {
    unsafe { easyrt::sys::raw4(n, a, b, c, d) }
}

fn main() -> ! {
    easyrt::console_write(b"[easyemu] enter BUILD=2026a\n");
    // base-linux: install the VMM's CPUID policy onto every KVM vCPU, so the guest sees the
    // masked feature set (LA57/SMAP/SMEP/AVX512 cleared) exactly as under the microkernel —
    // that masking is what lets these kernels boot. (No-op on the microkernel target.)
    #[cfg(target_os = "linux")]
    easyrt::linux_kvm::set_cpuid_policy(|function, index, host| {
        easy_hypervisor_vmm::policy::cpuid(function, index, host)
    });
    // base-linux: KVM takes an IN result from kvm_run.io.data, not RAX, so register the device
    // model's port-read here. Early boot only needs a 16550 LSR that reports THRE|TEMT (0x60) so
    // the kernel's polled serial write proceeds; RBR/IIR/other regs return simple values.
    #[cfg(target_os = "linux")]
    easyrt::linux_kvm::set_pio_in(|port, _size| {
        match port & 7 {
            0x5 => 0x60, // LSR: THRE|TEMT (no RX data)
            0x2 => 0xC1, // IIR: FIFOs enabled, no pending interrupt
            _ => 0,
        }
    });
    // Unique build marker (allowed tag 0xE1xx) so we can prove the running server binary is the freshly
    // built one (guards against the intermittent 'can't find crate core' leaving a stale binary).
    easyrt::log(0xE1AAu64 | ((0xBEEFu64) << 16));
    easyrt::log(LOG_UP);
    easyrt::console_write(b"[easyemu] up, building hv\n");

    let hv = EasyosHv::with_factory(|| Box::new(easy_hypervisor_vmm::hv_easyos::RealSys));
    easyrt::console_write(b"[easyemu] hv built\n");
    easyrt::console_write(b"[easyemu] find_region/create_vm\n");
    // Resolve the guest-RAM region BY NAME (init grants it tagged "guest-ram-region").
    let vm = match easyrt::cap_slot_named(easyrt::CAP_REGION, b"guest-ram-region") {
        Some(slot) => { easyrt::console_write(b"[easyemu] path=adopt_region\n"); hv.adopt_region(slot as u64) },
        None => { easyrt::console_write(b"[easyemu] path=create_vm\n"); hv.create_vm(512 * 1024 * 1024) },
    };
    let vm = match vm {
        Ok(vm) => { easyrt::console_write(b"[easyemu] vm=Ok\n"); vm },
        Err(_) => { easyrt::console_write(b"[easyemu] vm fail\n"); easyrt::log(0xEE_0001); easyrt::exit(1); }
    };
    easyrt::console_write(b"[easyemu] vm ok\n");
    easyrt::log(LOG_VM);

    let mut vcpu = match vm.create_vcpu(0) {
        Ok(v) => v,
        Err(_) => { easyrt::console_write(b"[easyemu] vcpu fail\n"); easyrt::log(0xEE_0002); easyrt::exit(2); }
    };
    easyrt::console_write(b"[easyemu] vcpu ok\n");
    easyrt::log(LOG_VC);

    easyrt::console_write(b"[easyemu] A: before region()\n");
    let (rva, rpa, _pg) = vcpu.region();
    easyrt::console_write(b"[easyemu] B: after region()\n");
    let region_len = 256u64 * 1024 * 1024;
    // Route-B self-loading: if init granted us the VFS shared page (we were started as a declared
    // service from the easyfs rootfs), fetch the guest kernel + disk from /guest/ and stage them
    // ourselves — the kernel staged nothing. Otherwise fall back to the kernel-staged region.
    // Route-B (self-load guest from a filesystem) is selected when init granted us the VFS
    // control page — OR, on base-linux, whenever we can read the guest images off the host
    // filesystem (no easyos fs server in a bare native run).
    #[cfg(target_os = "linux")]
    let route_b = {
        easyrt::console_write(b"[easyemu] C: probe host images\n");
        let h = guestfs_stream::host_guest_images_present();
        easyrt::console_write(if h { b"[easyemu] D: host images present\n" } else { b"[easyemu] D: no host images\n" });
        h
    };
    #[cfg(not(target_os = "linux"))]
    let route_b = easyrt::cap_slot_named(easyrt::CAP_SHAREDPAGE, b"fs-ctl-page-rw").is_some();
    if route_b {
        {
            easyrt::console_write(b"[easyemu] route-B: self-loading guest from VFS\n");
            easyrt::log(0xE300_0001 | ((rva & 0xffff) << 16));
            easyrt::log(0xE300_0002 | (((rva >> 16) & 0xffff) << 16));
            easyrt::log(0xE300_0003 | (((rva >> 32) & 0xffff) << 16));
            easyrt::log(0xE300_0004 | (((rva >> 48) & 0xffff) << 16));
            // Disk first (so we know the sector count to record for virtio-blk). The backing is a
            // VMM-owned SharedBuffer (NOT the fixed 64 MiB init disk-region), so the guest disk can be
            // as large as guest RAM / a scatter region allows.
            let mut sectors = unsafe { core::ptr::read_volatile((rva + 0x1028) as *const u64) };
            easyrt::console_write(b"[easyemu] loading disk\n");
            if let Some((buf, dl)) = guestfs_stream::load_disk_from_vfs() {
                sectors = (dl / 512) as u64;
                unsafe { DISK_BUF = Some(buf); }
            }
            // Guest selection: if /guest/linux.bzImage exists stage Linux; otherwise if a PVH ELF
            // (/guest/bsd.elf or /guest/netbsd.elf) exists stage that. The netbsd flag chooses whether
            // the IOAPIC stays trapped.
            // Record the disk sector count for the PVH path too (the Linux stager writes 0x1028 itself;
            // PVH does not, so disk_len would stay 0 -> virtio-blk reports 0 MB -> mountroot waits).
            unsafe { core::ptr::write_volatile((rva + 0x1028) as *mut u64, sectors); }
            easyrt::console_write(b"[easyemu] staging linux\n");
            if guestfs_stream::stage_linux_from_vfs(rva, VIRT_MMIO_BASE_DEFAULT, sectors, 2279000).is_none() {
                // Not Linux: try a PVH ELF (FreeBSD first, then NetBSD). Each attempt does its own
                // read_file which returns None cleanly when the path is absent.
                if guestfs_stream::stage_pvh_from_vfs(b"/guest/linux.elf", rva, 2).is_some() {
                    easyrt::console_write(b"[easyemu] route-B: staged Linux PVH guest\n");
                } else if guestfs_stream::stage_pvh_from_vfs(b"/guest/netbsd.elf", rva, 1).is_some() {
                    easyrt::console_write(b"[easyemu] route-B: staged NetBSD PVH guest\n");
                } else if guestfs_stream::stage_pvh_from_vfs(b"/guest/bsd.elf", rva, 0).is_some() {
                    easyrt::console_write(b"[easyemu] route-B: staged FreeBSD PVH guest\n");
                } else {
                    easyrt::console_write(b"[easyemu] route-B: guest image not found, using kernel-staged region\n");
                }
            }
        }
    }
    let pvh_mode = unsafe { core::ptr::read_volatile((rva + 0x1008) as *const u8) } == 1;
    let elf_entry = unsafe { core::ptr::read_volatile((rva + 0x1000) as *const u64) };
    { let p4 = unsafe { core::ptr::read_volatile((rva + 0x4000) as *const u64) }; let p5 = unsafe { core::ptr::read_volatile((rva + 0x5000) as *const u64) }; let p6 = unsafe { core::ptr::read_volatile((rva + 0x6000) as *const u64) };
      easyrt::log(0xE020u64 | ((p4 & 0xffff) << 16)); easyrt::log(0xE021u64 | ((p5 & 0xffff) << 16)); easyrt::log(0xE022u64 | ((p6 & 0xffff) << 16)); }
    easyrt::log(0xE010u64 | ((elf_entry & 0xffff) << 16));
    easyrt::log(0xE011u64 | (((elf_entry >> 16) & 0xffff) << 16));
    easyrt::log(0xE012u64 | (((elf_entry >> 32) & 0xffff) << 16));
    easyrt::log(0xE013u64 | ((pvh_mode as u64) << 16));
    // NetBSD flag (region+0x1030): 1 => keep the IOAPIC TRAPPED so service_ioapic captures the vector
    // NetBSD wires the virtio IRQ to (GSI 5). FreeBSD leaves it 0: the IOAPIC is EPT-mapped (set up in
    // setup_vmcs_pvh via ept::map_ioapic_pvh) because FreeBSD walks its DMAP to the IOAPIC early.
    let netbsd_mode = unsafe { core::ptr::read_volatile((rva + 0x1030) as *const u64) } != 0;
    #[cfg(target_os = "linux")]
    // The SIGALRM ticker (which makes KVM_RUN return 0xFFFE so the run loop can service devices while
    // the vCPU idles in HLT) is gated on LAPIC_INIT_ENABLE. FreeBSD also parks in HLT inside KVM_RUN
    // with no in-kernel timer wake, so it needs the same ticker -- enable it for ANY BSD guest, not
    // just NetBSD. (set_lapic_init also force-enables SVR/LINT which is harmless for FreeBSD.)
    easyrt::linux_kvm::set_lapic_init(netbsd_mode || pvh_mode);
    let setup = if pvh_mode {
        // Keep the IOAPIC TRAPPED for BOTH BSDs: service_ioapic then answers IOREGSEL/IOWIN with a real
        // 24-pin IOAPIC (version 0x180011) and latches the vector each guest wires the virtio IRQ to.
        // EPT-mapping it to a dumb scratch page made FreeBSD see "ioapic0 <Version 0.0> irqs 0-0" (no
        // pins) so it could not route IRQ 11 and the virtio completion was never delivered.
        if netbsd_mode {
            // NetBSD's ioapic_attach bus_space_maps 0xFEC00000 and writes registers directly; a trapped
            // (not-present) IOAPIC makes that mapping fail (null ioreg -> uvm_fault at [0]). EPT-map it
            // to the seeded IOAPIC scratch (version 0x180011, 24 pins) so bus_space_map succeeds.
            vcpu.setup_vmcs_pvh().map(|_| ())
        } else {
            // FreeBSD (PVH) also needs the IOAPIC EPT-mapped to the seeded scratch page: if it is
            // left trapped, the guest's IOAPIC VER read returns 0 ("ioapic0 <Version 0.0>") and its
            // early interrupt/taskqgroup bring-up page-faults. Mapping it is a hardware-fidelity fix
            // (a real IOAPIC is memory-mapped with a valid VER), not an OS-specific choice — exactly
            // like NetBSD above. Both PVH guests take the same path.
            vcpu.setup_vmcs_pvh().map(|_| ())
        }
    } else if elf_entry != 0 {
        // Direct vmlinux/ELF: entry stashed at rgn+0x1000; it's a pre-set 64-bit image.
        let r = vcpu.setup_vmcs(elf_entry).map(|_| ());
        if r.is_ok() {
            let slot = vcpu.slot();
            vcpu.sys_mut().setgpr(slot, 6, 0x90000); // RSI = boot_params
        }
        r
    } else {
        // Linux bzImage: enter at KERNEL_LOAD_ADDR+0x200 = 0x100200 in 64-bit long mode, exactly as the
        // working KVM baseline does (machine_create.rs entry_rip = KERNEL_LOAD_ADDR + 0x200, entered via
        // setup_long_mode). CR0/CR4/EFER/GDT/IDT match KVM's KVM_GET_SREGS at that entry.
        vcpu.setup_vmcs_linux(0x100200)
    };
    if setup.is_err() {
        easyrt::console_write(b"[easyemu] setup fail\n");
        easyrt::log(0xEE_0003);
        easyrt::exit(3);
    }
    // Trap the COM1 serial port so the guest's console writes reach our console model. The VMCS IO
    // bitmap was programmed by the kernel at vcpu creation (VMCS 0x2000/0x2002); the setup_* primary
    // controls now set USE_IO_BITMAPS (bit8) to activate it. Without trapping 0x3f8 the kernel's
    // console output is silently lost and the guest appears to never boot.
    {
        let slot = vcpu.slot();
        vcpu.sys_mut().trapio(slot, 0x3f8, true);
        // Trap the 16550 UART's other registers too (0x3f8..0x3ff) so init/IRQ probing behaves.
        for p in 0x3f8u16..=0x3ffu16 { vcpu.sys_mut().trapio(slot, p, true); }
        // Trap the 8259 PIC ports so we can model virtual-wire interrupt delivery: learn the vector
        // base + IRQ mask the guest programs, and deliver the virtio completion IRQ on the real vector.
        for p in [0x20u16, 0x21, 0xa0, 0xa1] { vcpu.sys_mut().trapio(slot, p, true); }
        // DIAG: for PVH also trap common ISA/PCI-config ports NetBSD may poll during device probe.
        if pvh_mode {
            for p in 0x0000u16..=0x0FFFu16 { vcpu.sys_mut().trapio(slot, p, true); }
        }
        // GS_BASE is emulated into the VMCS guest-GS field (0x6810) by the RDMSR/WRMSR handler. For
        // KERNEL_GS_BASE we DO NOT passthrough: a passthrough under nested VMX leaves the guest's
        // KERNEL_GS_BASE un-shadowed (kgsbase=0), so the guest's syscall `swapgs` lands on GS=0 and
        // double-faults in syscall entry (exactly what FreeBSD's cpu_fetch_syscall_args hit). Keep it
        // TRAPPED so the WRMSR handler shadows it (setmsrshadow which=1) and run() loads the physical
        // KERNEL_GS_BASE per entry — the same mechanism that fixed Linux glibc. (Was passthrough.)
    }
    easyrt::console_write(if pvh_mode { b"[easyemu] setup ok (PVH), running\n" } else { b"[easyemu] setup ok (Linux), running\n" });
    // Read back the VMCS guest state right after setup (before the run loop mutates anything), to
    // confirm what setup_vmcs_linux actually programmed (esp. CR0.PG).
    {
        let slot = vcpu.slot();
        let sc0 = vcpu.sys_mut().vmread(slot, 0x6800);
        let sc4 = vcpu.sys_mut().vmread(slot, 0x6804);
        let sefer = vcpu.sys_mut().vmread(slot, 0x2806);
        let srip = vcpu.sys_mut().vmread(slot, 0x681e);
        easyrt::log(0xC7C0u64 | ((sc0 & 0xffff) << 16));
        easyrt::log(0xC7C1u64 | (((sc0 >> 16) & 0xffff) << 16));
        easyrt::log(0xC7C2u64 | ((sc4 & 0xffff) << 16));
        easyrt::log(0xC7C3u64 | ((sefer & 0xffff) << 16));
        easyrt::log(0xC7C4u64 | ((srip & 0xffff) << 16));
        easyrt::log(0xC7C5u64 | (((srip >> 16) & 0xffff) << 16));
        let sent = vcpu.sys_mut().vmread(slot, 0x4012);
        let spar = vcpu.sys_mut().vmread(slot, 0x4002);
        let ssec = vcpu.sys_mut().vmread(slot, 0x401e);
        let scsar = vcpu.sys_mut().vmread(slot, 0x4816);
        let srfl = vcpu.sys_mut().vmread(slot, 0x6820);
        easyrt::log(0xC7C6u64 | ((sent & 0xffff) << 16));
        easyrt::log(0xC7C7u64 | ((spar & 0xffff) << 16));
        easyrt::log(0xC7C8u64 | ((ssec & 0xffff) << 16));
        easyrt::log(0xC7C9u64 | ((scsar & 0xffff) << 16));
        easyrt::log(0xC7CAu64 | ((srfl & 0xffff) << 16));
    }
    easyrt::log(0xDE20);
    easyrt::log(LOG_RUN);
    easyrt::log(0xC760u64 | ((rva & 0xffff) << 16));
    easyrt::log(0xC761u64 | (((rva >> 16) & 0xffff) << 16));
    easyrt::log(0xC762u64 | (((rva >> 32) & 0xffff) << 16));
    easyrt::log(0xC763u64 | ((rpa & 0xffff) << 16));
    easyrt::log(0xC764u64 | (((rpa >> 16) & 0xffff) << 16));
    let q = |off: u64| -> u64 { unsafe { core::ptr::read_volatile((rva + off) as *const u64) } };
    easyrt::log(0xC765u64 | ((q(0x200000) & 0xffff) << 16));
    easyrt::log(0xC766u64 | (((q(0x200000) >> 16) & 0xffff) << 16));
    easyrt::log(0xC767u64 | ((q(0x93b000) & 0xffff) << 16));
    easyrt::log(0xC768u64 | (((q(0x93b000) >> 16) & 0xffff) << 16));
    // Map the kernel-granted disk region (region cap #1) and read the virtio-mmio base from RAM.
    let virt_base = unsafe { core::ptr::read_volatile((rva + 0x1020) as *const u64) };
    let virt_base = if virt_base == 0 { VIRT_MMIO_BASE_DEFAULT } else { virt_base };
    let cap_sectors = unsafe { core::ptr::read_volatile((rva + 0x1028) as *const u64) };
    let mut disk_va = 0u64;
    let mut disk_len = 0u64;
    // Disk backing: the VMM-owned buffer loaded above (any size), else fall back to the init
    // disk-region if for some reason we did not self-load.
    let disk_buf_ptr;
    match unsafe { &DISK_BUF } {
        Some(b) => { disk_buf_ptr = b.as_slice().as_ptr(); disk_len = b.len() as u64; disk_va = disk_buf_ptr as u64; }
        None => {
            if let Some(slot) = easyrt::cap_slot_named(easyrt::CAP_REGION, b"disk-region") {
                if let Some(va) = easyrt::region_map(slot) { disk_va = va as u64; }
                disk_len = cap_sectors * 512;
            }
            disk_buf_ptr = disk_va as *const u8;
        }
    }
    let _ = disk_buf_ptr;
    easyrt::log(LOG_BLK | ((virt_base & 0xffff) << 16));
    let mut blk = VirtioBlkMmio::new(disk_len);
    let blk_ptr: *mut VirtioBlkMmio = &mut blk;
    // Second virtio-mmio device: virtio-NET (transport 1), from the SHARED backend-neutral core with
    // the in-process slirp loopback backend (DHCP/ARP answered without host privileges). This is the
    // same `VirtioNetCore` the KVM path builds; only the NetBackend differs.
    let mut net = VirtioNetCore::new(LoopbackBackend::new(easy_hypervisor_vmm::virtio_net_core::DEFAULT_MAC),
                                     easy_hypervisor_vmm::virtio_net_core::DEFAULT_MAC);
    let net_ptr: *mut VirtioNetCore<LoopbackBackend> = &mut net;
    #[cfg(target_os = "linux")]
    unsafe {
        MMIO_CTX = Some(MmioCtx { region_va: rva, region_len, virt_base, disk_va, disk_len, blk: blk_ptr, net: net_ptr });
        easyrt::linux_kvm::set_mmio_hook(flat_mmio);
    }

    let mut vcpu2 = vcpu;
    // Seed the COM1 RX buffer with a script so a headless BSD single-user shell is driven to
    // prove userspace execution. Harmless for Linux (its init doesn't read the console as a script).
    unsafe {
        let script: &[u8] = if pvh_mode {
            b"echo FREEBSD-SHELL-RUNNING\nuname -a\necho SHELL-EXEC-OK\n"
        } else { b"" };
        let n = script.len().min(RX_BUF.len());
        RX_BUF[..n].copy_from_slice(&script[..n]);
        RX_LEN = n; RX_IDX = 0;
        // Flat KVM: feed the same script to the flat UART RBR so the guest console actually receives it.
        if !script.is_empty() { easyrt::linux_kvm::uart_rx_load(script); }
    }
    run(&mut vcpu2, rva, rpa, region_len, disk_va, disk_len, virt_base, blk_ptr, net_ptr, pvh_mode);

    easyrt::console_write(b"[easyemu] guest loop ended\n");
    easyrt::log(LOG_OK);
    easyrt::exit(0);
}
