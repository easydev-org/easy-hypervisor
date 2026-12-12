//! easy_hypervisor_vmm_rs — the easyemu VMM as an easyos ring-3 server.
//!
//! Links the real easyemu library (built `--no-default-features`, the `hv_easyos` backend over
//! SYS_VCPU_*) and drives it from an easyos user program, exactly as `vmm_rs` does today. The
//! per-exit policy (CPUID/MSR/RIP) is `easy_hypervisor_vmm::dispatch` (shared with the KVM driver); device
//! I/O goes through `easy_hypervisor_vmm::dispatch::ExitCtx`, implemented here over the mapped guest region.
#![no_std]
#![no_main]

extern crate alloc;
extern crate easy_hypervisor_vmm;
extern crate libeasyrt;

use alloc::boxed::Box;
use easy_hypervisor_vmm::dispatch::{self, ExitCtx, Outcome};
use easy_hypervisor_vmm::hv::{Hypervisor, Vcpu, Vm};
use easy_hypervisor_vmm::hv_easyos::{EasyosHv, EasyosVcpu, Sys};
use easy_hypervisor_vmm::policy::GuestKind;

const LOG_UP: u64 = 0xE0_0000;
const LOG_OK: u64 = 0xE0_0001;
const LOG_VM: u64 = 0xE0_0002;
const LOG_VC: u64 = 0xE0_0003;
const LOG_RUN: u64 = 0xE0_0004;

// ---- static bump allocator (no extra region: the guest RAM region is the kernel's) ----
struct Bump;
static mut HEAP: [u8; 1 << 16] = [0u8; 1 << 16];
static NEXT: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
unsafe impl core::alloc::GlobalAlloc for Bump {
    unsafe fn alloc(&self, layout: core::alloc::Layout) -> *mut u8 {
        let base = core::ptr::addr_of_mut!(HEAP) as *mut u8;
        let cur = NEXT.load(core::sync::atomic::Ordering::Relaxed);
        let aligned = (cur + layout.align() - 1) & !(layout.align() - 1);
        let end = aligned + layout.size();
        if end > (1 << 16) { return core::ptr::null_mut(); }
        NEXT.store(end, core::sync::atomic::Ordering::Relaxed);
        base.add(aligned)
    }
    unsafe fn dealloc(&self, _p: *mut u8, _l: core::alloc::Layout) {}
}
#[global_allocator]
static ALLOC: Bump = Bump;

/// `ExitCtx` over the vCPU's `Sys` + the mapped guest region. Device I/O is minimal (a COM1 UART
/// sink to the easyos console, plus a stub for MMIO that the virtio model will replace).
struct XCtx<'a> {
    sys: &'a mut dyn Sys,
    slot: u64,
    region_va: u64,
    tsc: u64,
    kind: GuestKind,
}

impl ExitCtx for XCtx<'_> {
    fn guest_kind(&self) -> GuestKind { self.kind }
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
            // SAFETY: gpa is a guest physical address inside the mapped region.
            unsafe { core::ptr::write_volatile(dst, *b) };
        }
    }
    fn tsc(&mut self) -> u64 { self.tsc = self.tsc.wrapping_add(1000); self.tsc }
    fn pio(&mut self, port: u16, size: u8, is_write: bool, val: u64) -> u64 {
        // COM1 (0x3f8): write bytes to the easyos console; reads return 0.
        if port == 0x3f8 && is_write {
            libeasyrt::console_put(val as u8);
            let _ = size;
            return 0;
        }
        0
    }
    fn mmio(&mut self, _gpa: u64, _size: u8, _is_write: bool, _val: u64) -> u64 { 0 }
    fn inject_irq(&mut self, vector: u8) {
        if vector != 0 { self.sys.vmwrite(self.slot, 0x4016, 0x8000_0000u64 | (vector as u64)); }
    }
}

fn run(vcpu: &mut EasyosVcpu, region_va: u64, _region_pa: u64) {
    let slot = vcpu.slot();
    let mut tsc: u64 = 0;
    let mut n: u64 = 0;
    loop {
        // Run one exit through the mechanism directly so we can log the raw reason.
        let slot2 = vcpu.slot();
        let raw = vcpu.sys_mut().vcpu_run(slot2);
        if n < 12 { libeasyrt::log(0xDD00u64 | ((raw & 0xffff) << 16)); }
        if raw == u64::MAX { libeasyrt::console_write(b"[easyemu] vcpu_run u64::MAX\n"); return; }
        if n == 0 { libeasyrt::log(0xDE01); } // vmm_rs protocol: VM-entry happened (first exit)
        let r16 = raw & 0xffff;
        if r16 == 10 { libeasyrt::log(0xDE0A); }            // guest CPUID exit
        if r16 == 12 && n < 64 { libeasyrt::log(0xDE02 | (12u64 << 16)); } // HLT exit
        let ex = match easy_hypervisor_vmm::hv_easyos::from_easyos(vcpu.sys_mut(), slot2, raw) {
            Ok(e) => e,
            Err(_) => { libeasyrt::console_write(b"[easyemu] from_easyos err\n"); libeasyrt::log(0xEE_0010); return; }
        };
        // Rebuild the context around a fresh &mut sys for each exit (no borrow held across run_owned).
        let (out, new_tsc) = {
            let mut c = XCtx { sys: vcpu.sys_mut(), slot, region_va, tsc, kind: GuestKind::Linux };
            let o = dispatch::handle(&mut c, ex);
            (o, c.tsc)
        };
        tsc = new_tsc;
        n += 1;
        if n <= 30 || n % 5000 == 0 {
            libeasyrt::log(0xEE00u64 | ((n & 0xffff) << 16));
        }
        match out {
            Outcome::Shutdown | Outcome::Error => break,
            Outcome::Continue => {}
        }
        // Bound for a bring-up integration test so sched::run() returns and the kernel can evaluate
        // its VMM checks. A full server runs until the guest powers off.
        if n >= 20000 { break; }
    }
    let _ = n;
    // vmm_rs protocol: report how many exits the dispatch loop handled (>=3 => PASS).
    libeasyrt::log(0xDE0B | (((n.min(0xffff)) as u64) << 16));
}

#[no_mangle]
pub extern "C" fn _start() -> ! {
    libeasyrt::console_write(b"[easyemu] enter\n");
    libeasyrt::log(LOG_UP);

    let hv = EasyosHv::with_factory(|| Box::new(easy_hypervisor_vmm::hv_easyos::RealSys));
    let vm = match libeasyrt::find_region() {
        Some(slot) => hv.adopt_region(slot as u64),
        None => hv.create_vm(256 * 1024 * 1024),
    };
    let vm = match vm {
        Ok(vm) => vm,
        Err(_) => { libeasyrt::console_write(b"[easyemu] vm fail\n"); libeasyrt::log(0xEE_0001); libeasyrt::exit(1); }
    };
    libeasyrt::console_write(b"[easyemu] vm ok\n");
    libeasyrt::log(LOG_VM);

    let mut vcpu = match vm.create_vcpu(0) {
        Ok(v) => v,
        Err(_) => { libeasyrt::console_write(b"[easyemu] vcpu fail\n"); libeasyrt::log(0xEE_0002); libeasyrt::exit(2); }
    };
    libeasyrt::console_write(b"[easyemu] vcpu ok\n");
    libeasyrt::log(LOG_VC);

    // The easyos kernel stages a 32-bit PVH guest (mode byte at region+0x1008 == 1); otherwise
    // fall back to the 64-bit Linux entry. Match vmm_rs's selection.
    let (rva, _rpa, _pg) = vcpu.region();
    let pvh_mode = unsafe { core::ptr::read_volatile((rva + 0x1008) as *const u8) } == 1;
    let setup = if pvh_mode { vcpu.setup_vmcs_pvh().map(|_| ()) } else { vcpu.setup_vmcs(0x10_0000) };
    if setup.is_err() {
        libeasyrt::console_write(b"[easyemu] setup fail\n");
        libeasyrt::log(0xEE_0003);
        libeasyrt::exit(3);
    }
    libeasyrt::console_write(if pvh_mode { b"[easyemu] setup ok (PVH), running\n" } else { b"[easyemu] setup ok (Linux), running\n" });
    libeasyrt::log(0xDE20); // vmm_rs protocol: all VMCS fields written via the kernel mechanism
    libeasyrt::log(LOG_RUN);

    let (va, pa, _pages) = vcpu.region();
    run(&mut vcpu, va, pa);

    libeasyrt::console_write(b"[easyemu] guest loop ended\n");
    libeasyrt::log(LOG_OK);
    libeasyrt::exit(0);
}
