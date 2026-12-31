//! easyos-vmm — ring-3 VMM probe binary (easyos target, feature `easyos`).
//!
//! Boots on easyos as a standalone task: builds the minimal guest through
//! `RealBackend` (seL4 VCPU ABI), enters it once with `SYS_VM_ENTER` and
//! prints the VM-exit reason on the console. `hlt` guest -> reason 12.
#![cfg_attr(feature = "easyos", no_std)]
#![cfg_attr(feature = "easyos", no_main)]

#[cfg(feature = "easyos")]
extern crate alloc;

/// Static bump allocator for the probe (no untyped-backed allocator yet; a
/// production service should use the memmgr untyped like coreland services).
#[cfg(feature = "easyos")]
struct Bump;
#[cfg(feature = "easyos")]
static mut HEAP: [u8; 1 << 16] = [0u8; 1 << 16];
#[cfg(feature = "easyos")]
static NEXT: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
#[cfg(feature = "easyos")]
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
#[cfg(feature = "easyos")]
#[global_allocator]
static ALLOC: Bump = Bump;

#[cfg(feature = "easyos")]
fn put_hex(v: u64) {
    use easyrt as e;
    e::console_write(b"0x");
    let mut started = false;
    for i in (0..16).rev() {
        let d = ((v >> (i * 4)) & 0xf) as u8;
        if d != 0 || started || i == 0 {
            started = true;
            let c = if d < 10 { b'0' + d } else { b'a' + d - 10 };
            e::console_put(c);
        }
    }
}

#[cfg(feature = "easyos")]
fn main() -> ! {
    use easyos_vmm::real::{run_once, RealBackend};
    use easyos_vmm::service::Service;
    use easyrt as e;
    unsafe {
        let scratch_va = 0x7000_0000_0000u64;
        let mut svc = Service::new(RealBackend::new(scratch_va), scratch_va);
        let idx = svc.vm_create(e::SELF_TCB);
        if idx & 0x8000_0000_0000_0000 != 0 {
            e::console_write(b"[easyos-vmm] vm_create failed\n");
            e::exit(1);
        }
        let reason = svc.vcpu_run(idx);
        e::console_write(b"[easyos-vmm] exit reason=");
        put_hex(reason);
        e::console_write(b"\n");
        if reason == 12 { e::console_write(b"EASYOS_VMM_OK\n"); }
        let _ = run_once;
        loop { e::yield_now(); }
    }
}

#[cfg(feature = "easyos")]
easyrt::easy_entry!(main);

#[cfg(feature = "easyos")]
#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    easyrt::console_write(b"[easyos-vmm] panic\n");
    easyrt::exit(127)
}

#[cfg(not(feature = "easyos"))]
fn main() { println!("easyos-vmm: build for x86_64-unknown-none with --features easyos"); }
