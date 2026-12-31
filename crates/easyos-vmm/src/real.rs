//! The real seL4 VCPU backend over `easyrt` (feature `easyos`, x86_64 easyos target).
//!
//! Every method maps 1:1 onto an easyrt seL4 ABI wrapper:
//!   * `vcpu_create` -> `untyped_retype(OT_X86_VCPU)` into a fresh slot
//!   * `vcpu_set_tcb` -> `easyrt::vcpu_set_tcb`
//!   * `vcpu_write_vmcs`/`vcpu_read_vmcs` -> `easyrt::vcpu_write_vmcs` / `vcpu_read_vmcs`
//!   * `vcpu_write_registers` -> `easyrt::vcpu_write_registers`
//!   * `vcpu_write_msr`/`vcpu_read_msr` -> `easyrt::vcpu_write_msrs` / `vcpu_read_msr`
//!   * `vm_enter` -> `easyrt::vm_enter(eip, ppc, int_info)` and decode the 25
//!     MRs (MR0..3 in registers, MR4..24 in the IPC buffer)
//!   * `ept_pml4_create` -> `untyped_retype(OT_X86_EPT_PML4)`
//!   * `ept_map_frame` -> `easyrt::frame_map_ept(frame, ept, gpa, rights, attrs)`
//!   * `tcb_set_ept_root` -> `easyrt::tcb_set_ept_root`
//!   * `frame_create` -> `untyped_retype(OT_X86_4K)` + `frame_get_address`
//!   * `frame_map_self` / `frame_unmap_self` -> `frame_map` / `frame_unmap`
//!   * `page_write_*` -> volatile stores into our own mapping of the frame.
//!
//! Objects are retyped from the first non-device RAM untyped in BootInfo into
//! dynamic slots starting at [`SLOT_BASE`] (above the seL4 initial caps and the
//! service's init-granted caps; a real service should pass its own CNode
//! region, but for the standalone probe this is the root CNode).

#![cfg(feature = "easyos")]

use crate::backend::{BackendError, SeL4Vcpu};
use crate::exit::{decode_vm_exit, VmExitInfo};
use easyrt as e;

/// First dynamic slot this backend allocates (above the seL4 initial caps).
pub const SLOT_BASE: u64 = 64;
/// ASID pool cap slot granted to the root task (CAP_INIT_THREAD_ASID_POOL = 6).
const ASID_POOL_SLOT: u64 = 6;

fn map_err(_e: e::Error) -> BackendError {
    BackendError::SeL4(3) // IllegalOperation for any failed invocation
}

/// A RAM untyped from BootInfo (the largest non-device one).
fn ram_untyped() -> Option<u64> {
    unsafe {
        let (start, end) = e::bootinfo_region(e::BI_UNTYPED);
        let cnt = end.saturating_sub(start).min(e::MAX_NUM_BOOTINFO_UNTYPED_CAPS as u64);
        let mut best = 0u64;
        let mut best_bits = 0u64;
        for i in 0..cnt {
            let (_, bits, dev) = e::bootinfo_untyped_desc(i as usize);
            if !dev && bits > best_bits { best_bits = bits; best = start + i; }
        }
        if best != 0 { Some(best) } else { None }
    }
}

/// The real easyos backend.
pub struct RealBackend {
    next_slot: u64,
    next_page_va: u64,
    /// Last SYS_VM_ENTER exit: the 25 MRs (MR0..MR3 from registers, MR4..24
    /// from the IPC buffer). `exitinfo`/`getgpr` read this.
    last_mr: [u64; 25],
    /// Physical base of the mapped guest-RAM region (first frame PA).
    region_pa: u64,
}

impl RealBackend {
    pub fn new(scratch_va: u64) -> Self {
        RealBackend { next_slot: SLOT_BASE, next_page_va: scratch_va, last_mr: [0; 25], region_pa: 0 }
    }

    fn slot(&mut self) -> u64 {
        let s = self.next_slot;
        self.next_slot += 1;
        s
    }

    /// Retype one object of `ty` with `size_bits` from a RAM untyped.
    fn retype(&mut self, ty: u64, size_bits: u64) -> Result<u64, BackendError> {
        let ut = ram_untyped().ok_or(BackendError::NoMemory)?;
        let slot = self.slot();
        unsafe { e::untyped_retype(ut, ty, size_bits, e::SELF_CNODE, 0, 0, slot, 1) }
            .map_err(map_err)?;
        Ok(slot)
    }
}

impl SeL4Vcpu for RealBackend {
    fn vcpu_create(&mut self) -> Result<u64, BackendError> {
        self.retype(e::OT_X86_VCPU, 12)
    }
    fn vcpu_set_tcb(&mut self, vcpu: u64, tcb: u64) -> Result<(), BackendError> {
        unsafe { e::vcpu_set_tcb(vcpu, tcb) }.map_err(map_err)
    }
    fn vcpu_write_vmcs(&mut self, vcpu: u64, field: u32, value: u64) -> Result<(), BackendError> {
        unsafe { e::vcpu_write_vmcs(vcpu, field as u64, value) }.map_err(map_err)
    }
    fn vcpu_read_vmcs(&mut self, vcpu: u64, field: u32) -> Result<u64, BackendError> {
        unsafe { e::vcpu_read_vmcs(vcpu, field as u64) }.map_err(map_err)
    }
    fn vcpu_write_registers(&mut self, vcpu: u64, gprs: &[u64; 15]) -> Result<(), BackendError> {
        unsafe { e::vcpu_write_registers(vcpu, gprs) }.map_err(map_err)
    }
    fn vcpu_write_msr(&mut self, vcpu: u64, msr: u32, value: u64) -> Result<(), BackendError> {
        unsafe { e::vcpu_write_msrs(vcpu, msr as u64, value) }.map_err(map_err)
    }
    fn vcpu_read_msr(&mut self, vcpu: u64, msr: u32) -> Result<u64, BackendError> {
        unsafe { e::vcpu_read_msr(vcpu, msr as u64) }.map_err(map_err)
    }
    fn vm_enter(&mut self, _vcpu: u64, eip: u64, ppc: u64, int_info: u64) -> Result<VmExitInfo, BackendError> {
        let o = unsafe { e::vm_enter(eip, ppc, int_info) };
        // MR0..3 are in registers; MR4..24 were written into the IPC buffer.
        let mut mr = [0u64; 25];
        mr[0] = o.mr[0]; mr[1] = o.mr[1]; mr[2] = o.mr[2]; mr[3] = o.mr[3];
        for i in 4..25 {
            mr[i] = unsafe { e::ipc_buf_get(e::IPC_W_MSG + i) };
        }
        self.last_mr = mr;
        Ok(decode_vm_exit(&mr))
    }
    fn ept_pml4_create(&mut self) -> Result<u64, BackendError> {
        self.retype(e::OT_X86_EPT_PML4, 12)
    }
    fn ept_map_frame(&mut self, ept: u64, frame: u64, gpa: u64, writable: bool) -> Result<(), BackendError> {
        let rights = if writable { e::CAP_READ_WRITE } else { e::CAP_READ };
        unsafe { e::frame_map_ept(frame, ept, gpa, rights, 0) }.map_err(map_err)
    }
    fn tcb_set_ept_root(&mut self, tcb: u64, ept: u64) -> Result<(), BackendError> {
        unsafe { e::tcb_set_ept_root(tcb, ept) }.map_err(map_err)
    }
    fn frame_create(&mut self) -> Result<(u64, u64), BackendError> {
        let frame = self.retype(e::OT_X86_4K, 12)?;
        let pa = unsafe { e::frame_get_address(frame) }.map_err(map_err)?;
        Ok((frame, pa))
    }
    fn frame_map_self(&mut self, frame: u64, va: u64) -> Result<(), BackendError> {
        unsafe { e::frame_map(frame, e::SELF_VSPACE, va, e::CAP_READ_WRITE, 0) }.map_err(map_err)
    }
    fn frame_unmap_self(&mut self, frame: u64) -> Result<(), BackendError> {
        unsafe { e::frame_unmap(frame) }.map_err(map_err)
    }
    fn page_write_u8(&mut self, va: u64, off: u64, b: u8) {
        unsafe { core::ptr::write_volatile((va + off) as *mut u8, b) };
    }
    fn page_write_u64(&mut self, va: u64, off: u64, v: u64) {
        unsafe { core::ptr::write_volatile((va + off) as *mut u64, v) };
    }
}

impl RealBackend {
    /// Allocate + map `pages` 4 KiB guest-RAM frames at the fixed guest-region
    /// VA (0x7000_0000_0000); returns the VA (region handle) and records the
    /// physical base (first frame PA) for `region_phys`.
    pub fn map_region(&mut self, pages: u64) -> u64 {
        let ut = match ram_untyped() { Some(u) => u, None => return u64::MAX };
        let va0: u64 = 0x7000_0000_0000;
        for i in 0..pages {
            let slot = self.slot();
            unsafe {
                if e::untyped_retype(ut, e::OT_X86_4K, 12, e::SELF_CNODE, 0, 0, slot, 1).is_err() { return u64::MAX; }
                if e::frame_map(slot, e::SELF_VSPACE, va0 + i * 0x1000, e::CAP_READ_WRITE, 0).is_err() { return u64::MAX; }
                if i == 0 { self.region_pa = e::frame_get_address(slot).unwrap_or(0); }
            }
        }
        va0
    }
    /// Physical base of the mapped guest region.
    pub fn region_phys(&self) -> u64 { self.region_pa }
    /// One MR of the last exit (MR0..3 in registers, MR4..24 in the IPC buffer).
    pub fn last_mr(&self, idx: usize) -> u64 {
        if idx < 25 { self.last_mr[idx] } else { 0 }
    }
}

/// Convenience: build a real backend and let the service run one guest entry.
pub fn run_once(scratch_va: u64) -> Result<u64, BackendError> {
    use crate::service::Service;
    let mut svc = Service::new(RealBackend::new(scratch_va), scratch_va);
    let idx = svc.vm_create(e::SELF_TCB);
    if idx & 0x8000_0000_0000_0000 != 0 { return Err(BackendError::SeL4(idx & 0xffff)); }
    let reason = svc.vcpu_run(idx);
    if reason == u64::MAX { return Err(BackendError::SeL4(3)); }
    Ok(reason)
}
