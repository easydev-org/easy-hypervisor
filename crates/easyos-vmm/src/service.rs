//! easyos-vmm service protocol logic (host-testable) and the request loop.
//!
//! Wire shape matches coreland's `easy_svc::session` (Call with `label = op`,
//! `word0..` arguments, one-word Reply::ok(value) / Reply::err(errno)).

use crate::backend::{BackendError, SeL4Vcpu};
use crate::exit::{exit_field, VmExitInfo};
use crate::proto;
use alloc::vec::Vec;

/// A VCPU the service owns: the kernel VCPU cap slot + its EPT root.
#[derive(Clone, Copy, Debug)]
pub struct VcpuHandle {
    pub vcpu: u64,
    pub ept: u64,
}

/// The host-testable service state.
pub struct Service<B: SeL4Vcpu> {
    pub backend: B,
    pub vcpus: Vec<VcpuHandle>,
    pub last_exit: Option<VmExitInfo>,
    pub scratch_va: u64,
}

impl<B: SeL4Vcpu> Service<B> {
    pub fn new(backend: B, scratch_va: u64) -> Self {
        Service { backend, vcpus: Vec::new(), last_exit: None, scratch_va }
    }

    fn err(e: BackendError) -> u64 {
        match e {
            BackendError::VtxUnavailable => 0x8000_0000_0000_0003, // IllegalOperation
            BackendError::NoMemory => 0x8000_0000_0000_000a,       // NotEnoughMemory
            BackendError::SeL4(c) => 0x8000_0000_0000_0000 | (c & 0xffff),
        }
    }

    /// `OP_PING` -> `PING_MAGIC`.
    pub fn ping(&self) -> u64 { proto::PING_MAGIC }

    /// `OP_VM_CREATE`: allocate the EPT root, a VCPU bound to our own TCB and
    /// the minimal guest. Returns the vCPU slot (index into `vcpus`).
    pub fn vm_create(&mut self, tcb: u64) -> u64 {
        let ept = match self.backend.ept_pml4_create() { Ok(v) => v, Err(e) => return Self::err(e) };
        let vcpu = match self.backend.vcpu_create() { Ok(v) => v, Err(e) => return Self::err(e) };
        if let Err(e) = self.backend.vcpu_set_tcb(vcpu, tcb) { return Self::err(e); }
        if let Err(e) = self.backend.tcb_set_ept_root(tcb, ept) { return Self::err(e); }
        let layout = match crate::guest::setup_guest(&mut self.backend, ept, self.scratch_va) {
            Ok(l) => l, Err(e) => return Self::err(e),
        };
        if let Err(e) = crate::guest::setup_vmcs64(&mut self.backend, vcpu, &layout, 0) {
            return Self::err(e);
        }
        let idx = self.vcpus.len() as u64;
        self.vcpus.push(VcpuHandle { vcpu, ept });
        idx
    }

    /// `OP_VCPU_RUN`: enter the guest and return the raw exit reason
    /// (u64::MAX when VM entry failed).
    pub fn vcpu_run(&mut self, idx: u64) -> u64 {
        let Some(h) = self.vcpus.get(idx as usize).copied() else { return u64::MAX };
        match self.backend.vm_enter(h.vcpu, 0, 0, 0) {
            Ok(info) => {
                let reason = if info.vmfail { u64::MAX } else { info.reason };
                self.last_exit = Some(info);
                reason
            }
            Err(_) => u64::MAX,
        }
    }

    /// `OP_VCPU_EXITINFO(which)`: read a field of the last exit.
    pub fn exitinfo(&self, which: u64) -> u64 {
        self.last_exit.as_ref().map(|e| exit_field(e, which)).unwrap_or(0)
    }

    /// Dispatch one protocol request (`op`, `words`) -> reply word.
    pub fn dispatch(&mut self, op: u32, words: &[u64], tcb: u64) -> u64 {
        match op {
            proto::OP_PING => self.ping(),
            proto::OP_VM_CREATE => self.vm_create(tcb),
            proto::OP_VCPU_RUN => self.vcpu_run(words.first().copied().unwrap_or(0)),
            proto::OP_VCPU_EXITINFO => self.exitinfo(words.first().copied().unwrap_or(0)),
            _ => 0x8000_0000_0000_0000 | 38, // ENOSYS
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::MockBackend;
    use crate::exit::{reason, VmExitInfo};

    #[test]
    fn ping_and_unknown_op() {
        let mut s = Service::new(MockBackend::new(), 0x7000_0000);
        assert_eq!(s.dispatch(proto::OP_PING, &[], 1), proto::PING_MAGIC);
        assert_eq!(s.dispatch(999, &[], 1) & 0xffff_ffff, 38);
    }

    #[test]
    fn vm_create_then_run_returns_exit() {
        let mut e = VmExitInfo::default();
        e.rip = 0x1000;
        e.reason = reason::HLT;
        e.qual = 0x42;
        e.gprs[0] = 0xaa;
        let mut s = Service::new(MockBackend::with_exits(&[e]), 0x7000_0000);
        let idx = s.dispatch(proto::OP_VM_CREATE, &[], 7);
        assert_eq!(idx, 0);
        let r = s.dispatch(proto::OP_VCPU_RUN, &[idx], 7);
        assert_eq!(r, reason::HLT);
        assert_eq!(s.dispatch(proto::OP_VCPU_EXITINFO, &[0], 7), 0x1000);
        assert_eq!(s.dispatch(proto::OP_VCPU_EXITINFO, &[2], 7), 0x42);
        assert_eq!(s.dispatch(proto::OP_VCPU_EXITINFO, &[5], 7), 0xaa);
    }

    #[test]
    fn vtx_unavailable_reports_illegal_operation() {
        let mut b = MockBackend::new();
        b.vtx = false;
        let mut s = Service::new(b, 0x7000_0000);
        let r = s.dispatch(proto::OP_VM_CREATE, &[], 7);
        assert_eq!(r & 0xffff, 3);
    }
}
