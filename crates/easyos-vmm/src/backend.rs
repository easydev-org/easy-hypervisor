//! The `SeL4Vcpu` backend trait (seL4 VCPU ABI) and a host-testable mock.

use crate::exit::VmExitInfo;

/// A backend error: either the seL4 invocation returned a non-zero error
/// (`seL4_Error`) or the backend is unavailable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BackendError {
    /// seL4 invocation failed with this `seL4_Error` value.
    SeL4(u64),
    /// The kernel does not expose VT-x (VCPU objects are IllegalOperation).
    VtxUnavailable,
    /// Out of slots / memory.
    NoMemory,
}

/// The seL4 VCPU ABI an easyos VMM needs. Every method takes plain integers /
/// capability slots so the trait stays object-safe.
pub trait SeL4Vcpu {
    /// Retype a fresh `VCPU` object into our CNode; returns its cap slot.
    fn vcpu_create(&mut self) -> Result<u64, BackendError>;
    /// `VCPU_SetTCB(vcpu, tcb)` — bind the VCPU to a TCB (normally the
    /// calling thread's own `SELF_TCB`, seL4 root-task style).
    fn vcpu_set_tcb(&mut self, vcpu: u64, tcb: u64) -> Result<(), BackendError>;
    /// `VCPU_WriteVMCS(vcpu, field, value)`.
    fn vcpu_write_vmcs(&mut self, vcpu: u64, field: u32, value: u64) -> Result<(), BackendError>;
    /// `VCPU_ReadVMCS(vcpu, field)`.
    fn vcpu_read_vmcs(&mut self, vcpu: u64, field: u32) -> Result<u64, BackendError>;
    /// `VCPU_WriteRegisters(vcpu, gprs)` — 15 guest GPRs in seL4 order.
    fn vcpu_write_registers(&mut self, vcpu: u64, gprs: &[u64; 15]) -> Result<(), BackendError>;
    /// `VCPU_WriteMSR(vcpu, msr, value)` (seL4 x86_64 VTX 64-bit guests).
    fn vcpu_write_msr(&mut self, vcpu: u64, msr: u32, value: u64) -> Result<(), BackendError>;
    /// `VCPU_ReadMSR(vcpu, msr)`.
    fn vcpu_read_msr(&mut self, vcpu: u64, msr: u32) -> Result<u64, BackendError>;
    /// `SYS_VM_ENTER(eip, ppc, int_info)` — run the bound guest until a VM exit.
    fn vm_enter(&mut self, vcpu: u64, eip: u64, ppc: u64, int_info: u64) -> Result<VmExitInfo, BackendError>;
    /// Allocate a fresh `EPT PML4` object (cap slot).
    fn ept_pml4_create(&mut self) -> Result<u64, BackendError>;
    /// Map a 4 KiB frame into the EPT at `gpa` (seL4 `X86_Page_Map_EPT`).
    fn ept_map_frame(&mut self, ept: u64, frame: u64, gpa: u64, writable: bool) -> Result<(), BackendError>;
    /// `TCB_SetEPTRoot(tcb, ept)` — install the EPT root on the running TCB.
    fn tcb_set_ept_root(&mut self, tcb: u64, ept: u64) -> Result<(), BackendError>;
    /// Allocate a 4 KiB frame object (cap slot) and return its physical address.
    fn frame_create(&mut self) -> Result<(u64, u64), BackendError>;
    /// Map a 4 KiB frame into our own VSpace at `va` so the VMM can write it.
    fn frame_map_self(&mut self, frame: u64, va: u64) -> Result<(), BackendError>;
    /// Unmap a frame from our own VSpace (seL4: a Frame cap maps into one place
    /// at a time, so unmap before mapping it into the EPT).
    fn frame_unmap_self(&mut self, frame: u64) -> Result<(), BackendError>;
    /// Write a byte at `va + off` of a frame currently mapped in our VSpace
    /// (the real backend does a volatile store; the mock records it).
    fn page_write_u8(&mut self, va: u64, off: u64, b: u8);
    /// Write a u64 at `va + off` of a frame currently mapped in our VSpace.
    fn page_write_u64(&mut self, va: u64, off: u64, v: u64);
}

/// Host-testable mock: records VMCS writes and replays scripted exits.
pub struct MockBackend {
    pub writes: alloc::vec::Vec<(u32, u64)>,
    pub exits: alloc::collections::VecDeque<VmExitInfo>,
    pub vtx: bool,
    pub next_slot: u64,
    pub next_pa: u64,
    /// Recorded `(va, off, byte)` writes made while a frame was mapped.
    pub page_bytes: alloc::vec::Vec<(u64, u64, u8)>,
    /// Recorded `(va, off, value)` u64 writes.
    pub page_words: alloc::vec::Vec<(u64, u64, u64)>,
}

impl MockBackend {
    pub fn new() -> Self {
        MockBackend {
            writes: alloc::vec::Vec::new(),
            exits: alloc::collections::VecDeque::new(),
            vtx: true,
            next_slot: 100,
            next_pa: 0x1000_0000,
            page_bytes: alloc::vec::Vec::new(),
            page_words: alloc::vec::Vec::new(),
        }
    }
    pub fn with_exits(exits: &[VmExitInfo]) -> Self {
        let mut m = Self::new();
        for e in exits { m.exits.push_back(*e); }
        m
    }
    fn slot(&mut self) -> u64 { let s = self.next_slot; self.next_slot += 1; s }
}

impl Default for MockBackend {
    fn default() -> Self { Self::new() }
}

impl SeL4Vcpu for MockBackend {
    fn vcpu_create(&mut self) -> Result<u64, BackendError> {
        if !self.vtx { return Err(BackendError::VtxUnavailable); }
        Ok(self.slot())
    }
    fn vcpu_set_tcb(&mut self, _v: u64, _t: u64) -> Result<(), BackendError> { Ok(()) }
    fn vcpu_write_vmcs(&mut self, _v: u64, f: u32, val: u64) -> Result<(), BackendError> {
        self.writes.push((f, val));
        Ok(())
    }
    fn vcpu_read_vmcs(&mut self, _v: u64, f: u32) -> Result<u64, BackendError> {
        Ok(self.writes.iter().rev().find(|(wf, _)| *wf == f).map(|(_, v)| *v).unwrap_or(0))
    }
    fn vcpu_write_registers(&mut self, _v: u64, _g: &[u64; 15]) -> Result<(), BackendError> { Ok(()) }
    fn vcpu_write_msr(&mut self, _v: u64, _m: u32, _val: u64) -> Result<(), BackendError> { Ok(()) }
    fn vcpu_read_msr(&mut self, _v: u64, _m: u32) -> Result<u64, BackendError> { Ok(0) }
    fn vm_enter(&mut self, _v: u64, _eip: u64, _ppc: u64, _int: u64) -> Result<VmExitInfo, BackendError> {
        self.exits.pop_front().ok_or(BackendError::SeL4(3))
    }
    fn ept_pml4_create(&mut self) -> Result<u64, BackendError> { Ok(self.slot()) }
    fn ept_map_frame(&mut self, _e: u64, _f: u64, _gpa: u64, _w: bool) -> Result<(), BackendError> { Ok(()) }
    fn tcb_set_ept_root(&mut self, _t: u64, _e: u64) -> Result<(), BackendError> { Ok(()) }
    fn frame_create(&mut self) -> Result<(u64, u64), BackendError> {
        let s = self.slot();
        let pa = self.next_pa;
        self.next_pa += 0x1000;
        Ok((s, pa))
    }
    fn frame_map_self(&mut self, _f: u64, _va: u64) -> Result<(), BackendError> { Ok(()) }
    fn frame_unmap_self(&mut self, _f: u64) -> Result<(), BackendError> { Ok(()) }
    fn page_write_u8(&mut self, va: u64, off: u64, b: u8) {
        self.page_bytes.push((va, off, b));
    }
    fn page_write_u64(&mut self, va: u64, off: u64, v: u64) {
        self.page_words.push((va, off, v));
    }
}
