//! Backend-neutral VM-exit **dispatch**: the reusable per-exit policy loop body.
//!
//! This is the "policy" that, given one guest exit, decides what to write back. It is pure logic
//! over the [`ExitCtx`] trait, so it is identical for every backend and unit-testable on the host:
//!   * the easyos ring-3 VMM implements [`ExitCtx`] over `SYS_VCPU_*` (regs via SETGPR/VMWRITE, guest
//!     memory via the mapped region, device I/O via its virtio/UART models);
//!   * a KVM driver can implement it too (regs via KVM_GET/SET_REGS, memory via GuestMemoryMmap).
//!
//! Keeping this in the shared crate — not copy-pasted into each server — is the point of "same
//! code, swap the backend": the exit semantics (CPUID masking, MSR virtualization, RIP advance) must
//! not drift between KVM and easyos. Device models (virtio/UART) plug in via [`ExitCtx::pio`]/
//! [`ExitCtx::mmio`].

use crate::hv::OwnedExit;
use crate::hv_regs::Regs;
use crate::policy::{self, GuestKind, Wrmsr};

/// Intel general-purpose register indices (SYS_VCPU_GETGPR/SETGPR order).
pub mod gpr {
    pub const RAX: u64 = 0;
    pub const RCX: u64 = 1;
    pub const RDX: u64 = 2;
    pub const RBX: u64 = 3;
    pub const RSP: u64 = 4;
    pub const RBP: u64 = 5;
    pub const RSI: u64 = 6;
    pub const RDI: u64 = 7;
}

/// What the loop should do after one exit.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Outcome {
    /// Re-enter the guest.
    Continue,
    /// Stop the VM (shutdown/HLT per policy).
    Shutdown,
    /// A backend error occurred (message already surfaced via the ctx).
    Error,
}

/// The backend surface the dispatcher needs. Everything the exit handler must read/write the guest
/// through goes here, so the dispatcher is pure and the same for all backends.
pub trait ExitCtx {
    /// Which guest family is booting (drives a few CPUID/MSR rules).
    fn guest_kind(&self) -> GuestKind;

    /// Guest general-purpose register (Intel index, see [`gpr`]).
    fn get_gpr(&mut self, idx: u64) -> u64;
    /// Set a guest general-purpose register.
    fn set_gpr(&mut self, idx: u64, val: u64);
    /// Advance the guest RIP by `n` bytes (used to skip the exiting instruction).
    fn advance_rip(&mut self, n: u64);

    /// Read a VMCS field (e.g. GUEST_EFER = 0x2806, GUEST_FS_BASE = 0x680e).
    fn vmread(&mut self, field: u32) -> u64;
    /// Write a VMCS field.
    fn vmwrite(&mut self, field: u32, val: u64);

    /// Write `bytes` into guest physical memory at `gpa` (for kvmclock structs etc.).
    fn guest_write(&mut self, gpa: u64, bytes: &[u8]);

    /// The value the VMM hands back for IA32_TSC on RDMSR; the caller advances it per exit.
    fn tsc(&mut self) -> u64;

    /// Service an x86 port-I/O access. `is_write == false` must return the value to place in the
    /// guest register (RAX); `is_write == true` delivers `val`. Device models live behind this.
    fn pio(&mut self, port: u16, size: u8, is_write: bool, val: u64) -> u64;

    /// Service an MMIO access (virtio-mmio etc.). Same read/write convention as [`ExitCtx::pio`].
    fn mmio(&mut self, gpa: u64, size: u8, is_write: bool, val: u64) -> u64;

    /// Inject an interrupt vector (0 = none).
    fn inject_irq(&mut self, _vector: u8) {}
}

/// Host MSR fields we read from VMCS guest state on a guest RDMSR (they have no separate value).
const GUEST_EFER: u32 = 0x2806;
const GUEST_FS_BASE: u32 = 0x680e;
const GUEST_GS_BASE: u32 = 0x6810;

/// Handle one guest exit. This is the shared body of the run loop's per-exit step.
pub fn handle<C: ExitCtx>(ctx: &mut C, exit: OwnedExit) -> Outcome {
    match exit {
        OwnedExit::Hlt => Outcome::Continue,
        OwnedExit::Shutdown => Outcome::Shutdown,
        OwnedExit::Yield => Outcome::Continue,
        OwnedExit::InternalError => Outcome::Error,
        OwnedExit::Other(_) => Outcome::Continue,

        OwnedExit::PioIn { port, data } => {
            let size = data.len() as u8;
            let v = ctx.pio(port, size, false, 0);
            ctx.set_gpr(gpr::RAX, v);
            Outcome::Continue
        }
        OwnedExit::PioOut { port, data } => {
            let size = data.len() as u8;
            let mut v = 0u64;
            for (i, b) in data.iter().enumerate() {
                v |= (*b as u64) << (i as u64 * 8);
            }
            let _ = ctx.pio(port, size, true, v);
            Outcome::Continue
        }
        OwnedExit::MmioRead { addr, data } => {
            let size = data.len() as u8;
            let v = ctx.mmio(addr, size, false, 0);
            ctx.set_gpr(gpr::RAX, v);
            Outcome::Continue
        }
        OwnedExit::MmioWrite { addr, data } => {
            let size = data.len() as u8;
            let mut v = 0u64;
            for (i, b) in data.iter().enumerate() {
                v |= (*b as u64) << (i as u64 * 8);
            }
            let _ = ctx.mmio(addr, size, true, v);
            Outcome::Continue
        }

        OwnedExit::MsrRead { index, .. } => {
            handle_rdmsr(ctx, index);
            Outcome::Continue
        }
        OwnedExit::MsrWrite { index, data } => {
            handle_wrmsr(ctx, index, data);
            Outcome::Continue
        }
    }
}

/// `create_vm`-style callers also route CPUID through here when they read the exit reason directly.
/// (The easyos backend surfaces CPUID as `OwnedExit::Other(10)`; treat it specially.)

/// Apply CPUID policy for a guest CPUID exit. Caller supplies the raw host CPUID result.
/// Returns nothing; writes EAX/EBX/ECX/EDX + advances RIP.
pub fn apply_cpuid<C: ExitCtx>(ctx: &mut C, host: [u32; 4]) {
    let leaf = ctx.get_gpr(gpr::RAX) as u32;
    let sub = ctx.get_gpr(gpr::RCX) as u32;
    let r = policy::cpuid(leaf, sub, host, ctx.guest_kind());
    ctx.set_gpr(gpr::RAX, r[0] as u64);
    ctx.set_gpr(gpr::RBX, r[1] as u64);
    ctx.set_gpr(gpr::RCX, r[2] as u64);
    ctx.set_gpr(gpr::RDX, r[3] as u64);
    ctx.advance_rip(2);
}

fn handle_rdmsr<C: ExitCtx>(ctx: &mut C, msr: u32) {
    let val = match msr {
        // Guest-owned MSRs that live in VMCS guest state.
        0xc000_0080 => ctx.vmread(GUEST_EFER),
        0xc000_0100 => ctx.vmread(GUEST_FS_BASE),
        0xc000_0101 => ctx.vmread(GUEST_GS_BASE),
        // Synthesized (TSC, APIC base).
        _ => policy::rdmsr(msr, ctx.tsc()).unwrap_or(0),
    };
    ctx.set_gpr(gpr::RAX, val & 0xffff_ffff);
    ctx.set_gpr(gpr::RDX, (val >> 32) & 0xffff_ffff);
    ctx.advance_rip(2);
}

fn handle_wrmsr<C: ExitCtx>(ctx: &mut C, msr: u32, val: u64) {
    match policy::wrmsr(msr, val) {
        Wrmsr::Accepted => {}
        Wrmsr::Default => {
            // Guest MSRs already live in VMCS guest state (EFER/FS/GS) — nothing to do. Others are
            // left to the backend (it may shadow/host-write); the dispatcher does not own that.
            let _ = (msr, val);
        }
    }
    ctx.advance_rip(2);
}

/// Snapshot the four CPUID registers helper (used by backends that hold a [`Regs`]).
pub fn cpuid_regs(r: &Regs) -> (u32, u32) {
    (r.rax as u32, r.rcx as u32)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::GuestKind;

    struct MockCtx {
        gprs: [u64; 16],
        rip: u64,
        vmcs: [u64; 40000],
        ram: [u8; 0x1000],
        pio_log: alloc::vec::Vec<(u16, u8, bool, u64)>,
        kind: GuestKind,
    }
    impl MockCtx {
        fn new(kind: GuestKind) -> Self {
            MockCtx { gprs: [0; 16], rip: 0x1000, vmcs: [0; 40000], ram: [0; 0x1000], pio_log: alloc::vec::Vec::new(), kind }
        }
    }
    impl ExitCtx for MockCtx {
        fn guest_kind(&self) -> GuestKind { self.kind }
        fn get_gpr(&mut self, idx: u64) -> u64 { self.gprs[idx as usize] }
        fn set_gpr(&mut self, idx: u64, val: u64) { self.gprs[idx as usize] = val; }
        fn advance_rip(&mut self, n: u64) { self.rip += n; }
        fn vmread(&mut self, field: u32) -> u64 { self.vmcs[(field as usize) % 40000] }
        fn vmwrite(&mut self, field: u32, val: u64) { self.vmcs[(field as usize) % 40000] = val; }
        fn guest_write(&mut self, gpa: u64, bytes: &[u8]) {
            let o = (gpa as usize) & 0xfff;
            let n = bytes.len().min(0x1000 - o);
            self.ram[o..o + n].copy_from_slice(&bytes[..n]);
        }
        fn tsc(&mut self) -> u64 { 0x1234 }
        fn pio(&mut self, port: u16, size: u8, is_write: bool, val: u64) -> u64 {
            self.pio_log.push((port, size, is_write, val));
            if is_write { 0 } else { 0x41 } // e.g. UART would return a byte
        }
        fn mmio(&mut self, _gpa: u64, _size: u8, _is_write: bool, _val: u64) -> u64 { 0 }
    }

    #[test]
    fn apply_cpuid_linux_masks_and_advances() {
        let mut c = MockCtx::new(GuestKind::Linux);
        c.set_gpr(gpr::RAX, 1); // leaf
        c.set_gpr(gpr::RCX, 0); // sub
        let host = [1, 1, 0xffff_ffff, 1];
        apply_cpuid(&mut c, host);
        assert_eq!(c.get_gpr(gpr::RCX) & (1 << 31), 0, "no hypervisor bit");
        assert_eq!(c.rip, 0x1002, "rip advanced by CPUID length");
    }

    #[test]
    fn rdmsr_tsc_returns_and_advances() {
        let mut c = MockCtx::new(GuestKind::Linux);
        let r = handle(&mut c, OwnedExit::MsrRead { index: 0x10, error: 0 });
        assert_eq!(r, Outcome::Continue);
        assert_eq!(c.get_gpr(gpr::RAX), 0x1234);
        assert_eq!(c.rip, 0x1002);
    }

    #[test]
    fn rdmsr_efer_reads_vmcs() {
        let mut c = MockCtx::new(GuestKind::Pvh);
        c.vmwrite(0x2806, 0x500); // EFER LME|LMA
        handle(&mut c, OwnedExit::MsrRead { index: 0xc000_0080, error: 0 });
        assert_eq!(c.get_gpr(gpr::RAX), 0x500);
    }

    #[test]
    fn pio_in_sets_rax_from_device() {
        let mut c = MockCtx::new(GuestKind::Linux);
        let r = handle(&mut c, OwnedExit::PioIn { port: 0x3f8, data: alloc::vec![0u8] });
        assert_eq!(r, Outcome::Continue);
        assert_eq!(c.get_gpr(gpr::RAX), 0x41); // device returned 'A'
        assert_eq!(c.pio_log.last(), Some(&(0x3f8, 1, false, 0)));
    }

    #[test]
    fn pio_out_delivers_value() {
        let mut c = MockCtx::new(GuestKind::Linux);
        handle(&mut c, OwnedExit::PioOut { port: 0x3f8, data: alloc::vec![b'M'] });
        assert_eq!(c.pio_log.last(), Some(&(0x3f8, 1, true, b'M' as u64)));
    }
}
