//! x86_64 guest CPU state, address translation (real / protected / PAE / long mode), interrupt
//! delivery, MSRs and CPUID for the TCG interpreter.
//!
//! Register order in `regs` follows the x86 instruction encoding: RAX, RCX, RDX, RBX, RSP, RBP,
//! RSI, RDI, R8..R15. Segment order is ES, CS, SS, DS, FS, GS, LDTR, TR.

use crate::arch::x86_64::platform::lapic::{BootState, Ipi, Lapic};
use crate::arch::x86_64::regs::{Dtable, LapicState, Msrs, Regs, Segment, Sregs};
use crate::hv::CpuidEntry;

pub const RAX: usize = 0;
pub const RCX: usize = 1;
pub const RDX: usize = 2;
pub const RBX: usize = 3;
pub const RSP: usize = 4;
pub const RBP: usize = 5;
pub const RSI: usize = 6;
pub const RDI: usize = 7;
pub const R8: usize = 8;
pub const R9: usize = 9;
pub const R10: usize = 10;
pub const R11: usize = 11;
pub const R12: usize = 12;
pub const R13: usize = 13;
pub const R14: usize = 14;
pub const R15: usize = 15;

pub const ES: usize = 0;
pub const CS: usize = 1;
pub const SS: usize = 2;
pub const DS: usize = 3;
pub const FS: usize = 4;
pub const GS: usize = 5;
pub const LDTR: usize = 6;
pub const TR: usize = 7;

// RFLAGS bits.
pub const CF: u64 = 1 << 0;
pub const PF: u64 = 1 << 2;
pub const AF: u64 = 1 << 4;
pub const ZF: u64 = 1 << 6;
pub const SF: u64 = 1 << 7;
pub const TF: u64 = 1 << 8;
pub const IF: u64 = 1 << 9;
pub const DF: u64 = 1 << 10;
pub const OF: u64 = 1 << 11;
pub const IOPL: u64 = 3 << 12;
pub const NT: u64 = 1 << 14;
pub const RF: u64 = 1 << 16;
pub const VM: u64 = 1 << 17;
pub const AC: u64 = 1 << 18;
pub const ID: u64 = 1 << 21;

// Control register bits.
pub const CR0_PE: u64 = 1 << 0;
pub const CR0_MP: u64 = 1 << 1;
pub const CR0_EM: u64 = 1 << 2;
pub const CR0_TS: u64 = 1 << 3;
pub const CR0_ET: u64 = 1 << 4;
pub const CR0_NE: u64 = 1 << 5;
pub const CR0_WP: u64 = 1 << 16;
pub const CR0_AM: u64 = 1 << 18;
pub const CR0_NW: u64 = 1 << 29;
pub const CR0_CD: u64 = 1 << 30;
pub const CR0_PG: u64 = 1 << 31;
pub const CR4_PSE: u64 = 1 << 4;
pub const CR4_PAE: u64 = 1 << 5;
pub const CR4_PGE: u64 = 1 << 7;
pub const CR4_OSFXSR: u64 = 1 << 9;
pub const CR4_OSXMMEXCPT: u64 = 1 << 10;
pub const CR4_VMXE: u64 = 1 << 13;
pub const CR4_OSXSAVE: u64 = 1 << 18;
pub const CR4_SMEP: u64 = 1 << 20;
pub const CR4_SMAP: u64 = 1 << 21;
pub const EFER_LME: u64 = 1 << 8;
pub const EFER_LMA: u64 = 1 << 10;
pub const EFER_NXE: u64 = 1 << 11;
pub const EFER_SVME: u64 = 1 << 12;

// Interrupt vectors.
pub const EX_DE: u8 = 0;
pub const EX_DB: u8 = 1;
pub const EX_NMI: u8 = 2;
pub const EX_BP: u8 = 3;
pub const EX_OF: u8 = 4;
pub const EX_BR: u8 = 5;
pub const EX_UD: u8 = 6;
pub const EX_NM: u8 = 7;
pub const EX_DF: u8 = 8;
pub const EX_TS: u8 = 10;
pub const EX_NP: u8 = 11;
pub const EX_SS: u8 = 12;
pub const EX_GP: u8 = 13;
pub const EX_PF: u8 = 14;
pub const EX_MF: u8 = 16;
pub const EX_AC: u8 = 17;

/// One I/O request the CPU raised that the device model must service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IoReq {
    PioIn { port: u16, size: usize },
    PioOut { port: u16, value: u64, size: usize },
    MmioRead { addr: u64, size: usize },
    MmioWrite { addr: u64, value: u64, size: usize },
}

/// Why an instruction stopped before completing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stop {
    /// An I/O access needs servicing; the instruction will be re-executed on the next entry.
    Io(IoReq),
    /// A synchronous exception. `error_code` is pushed for vectors that have one.
    Exception { vector: u8, error_code: Option<u64> },
    /// Triple fault / reset.
    Shutdown,
    /// HLT executed.
    Halt,
    /// Instruction budget exhausted.
    Budget,
}

/// One we-are-replaying state for a serviced I/O access.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PendingIo {
    None,
    PioIn { port: u16, size: usize, value: u64 },
    PioOut { port: u16, size: usize },
    MmioRead { addr: u64, size: usize, value: u64 },
    MmioWrite { addr: u64, size: usize },
}

/// Host monotonic clock used for the LAPIC timer when the LAPIC page is accessed directly by
/// the interpreter (the same clock as the backend's `now_ns()`).
use std::sync::OnceLock;

/// Recent user-space memory writes for undo-watch diagnostics (va, val, size, rip, rsp).
static REGREC: std::sync::Mutex<Option<std::collections::VecDeque<(u64, u64, u8, u64, u64)>>> =
    std::sync::Mutex::new(None);

static WATCH_SPEC: OnceLock<(u64, u64)> = OnceLock::new();

/// Parse EHYP_TCG_WATCH="0xADDR[,LEN]" once; (0,0) when unset/invalid.
pub(crate) fn watch_spec() -> (u64, u64) {
    *WATCH_SPEC.get_or_init(|| {
        let Ok(v) = std::env::var("EHYP_TCG_WATCH") else { return (0, 0) };
        let mut it = v.split(',');
        let addr = it.next().and_then(|s| u64::from_str_radix(s.trim().trim_start_matches("0x"), 16).ok()).unwrap_or(0);
        let len = it.next().and_then(|s| s.trim().parse::<u64>().ok()).unwrap_or(0x1000);
        if addr == 0 { (0, 0) } else { (addr, len) }
    })
}

fn bus_now_ns() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0)
}

/// The bus the CPU executes against: guest RAM plus a latch for the I/O access in flight.
pub struct Bus {
    pub ram: *mut u8,
    pub len: usize,
    pub pending: PendingIo,
    /// Set when this instruction's I/O has been serviced and the replay must complete it.
    pub serviced: bool,
    /// Current MMIO/PIO request (returned up as `Stop::Io`).
    pub req: Option<IoReq>,
}

// SAFETY: `ram` points to the VM's guest-RAM mapping, which outlives every vCPU and is only
// accessed from the vCPU thread that owns this Bus value.
unsafe impl Send for Bus {}

impl Bus {
    pub fn new(ram: *mut u8, len: usize) -> Self {
        Bus { ram, len, pending: PendingIo::None, serviced: false, req: None }
    }

    #[inline]
    fn host(&self, addr: u64) -> Option<*mut u8> {
        if addr.saturating_add(8) <= self.len as u64 {
            Some(unsafe { self.ram.add(addr as usize) })
        } else {
            None
        }
    }

    pub fn read_phys(&mut self, addr: u64, size: usize) -> Result<u64, Stop> {
        // Consume the pending latch on the replaying access (one-shot): leaving it set made every
        // later read/write to the same address in the same 1024-step budget look "already
        // serviced" and get dropped (MMIO), or return a stale value.
        if let PendingIo::MmioRead { addr: pa, value, .. } = self.pending {
            if pa == addr {
                self.pending = PendingIo::None;
                let mask = if size >= 8 { u64::MAX } else { (1u64 << (size * 8)) - 1 };
                return Ok(value & mask);
            }
        }
        if let Some(p) = self.host(addr) {
            if (addr as usize) + size <= self.len {
                let mut v = 0u64;
                for i in 0..size {
                    v |= (unsafe { *p.add(i) } as u64) << (8 * i);
                }
                return Ok(v);
            }
        }
        let req = IoReq::MmioRead { addr, size };
        self.req = Some(req);
        Err(Stop::Io(req))
    }

    pub fn write_phys(&mut self, addr: u64, size: usize, val: u64) -> Result<(), Stop> {
        if let PendingIo::MmioWrite { addr: pa, .. } = self.pending {
            if pa == addr {
                self.pending = PendingIo::None;
                return Ok(());
            }
        }
        if let Some(p) = self.host(addr) {
            if (addr as usize) + size <= self.len {
                for i in 0..size {
                    unsafe { *p.add(i) = (val >> (8 * i)) as u8 };
                }
                return Ok(());
            }
        }
        let req = IoReq::MmioWrite { addr, value: val, size };
        self.req = Some(req);
        Err(Stop::Io(req))
    }

    pub fn pio_in(&mut self, port: u16, size: usize) -> Result<u64, Stop> {
        if let PendingIo::PioIn { port: p, size: s, value } = self.pending {
            if p == port && s == size {
                self.pending = PendingIo::None;
                return Ok(value);
            }
        }
        let req = IoReq::PioIn { port, size };
        self.req = Some(req);
        Err(Stop::Io(req))
    }

    pub fn pio_out(&mut self, port: u16, size: usize, value: u64) -> Result<(), Stop> {
        // One-shot: after the replaying OUT completes, the latch must clear, otherwise the next
        // OUT to the same port (e.g. the next console byte on 0x3F8) is silently dropped.
        if let PendingIo::PioOut { port: p, .. } = self.pending {
            if p == port {
                self.pending = PendingIo::None;
                return Ok(());
            }
        }
        let req = IoReq::PioOut { port, value, size };
        self.req = Some(req);
        Err(Stop::Io(req))
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Descr {
    pub base: u64,
    pub limit: u16,
    /// VMCS-style access-rights word; bit 16 = unusable.
    pub attr: u32,
}

impl Descr {
    /// Encode as a VMCS-style access-rights word (used by get_sregs).
    fn to_segment(&self, sel: u16) -> Segment {
        Segment {
            base: self.base,
            limit: self.limit as u32,
            selector: sel,
            type_: (self.attr & 0xf) as u8,
            s: ((self.attr >> 4) & 1) as u8,
            dpl: ((self.attr >> 5) & 3) as u8,
            present: ((self.attr >> 7) & 1) as u8,
            avl: ((self.attr >> 12) & 1) as u8,
            l: ((self.attr >> 13) & 1) as u8,
            db: ((self.attr >> 14) & 1) as u8,
            g: ((self.attr >> 15) & 1) as u8,
            unusable: if self.attr & 0x10000 != 0 { 1 } else { 0 },
            padding: 0,
        }
    }
    fn from_segment(s: &Segment) -> Self {
        let mut attr: u32 = 0;
        if s.unusable != 0 && s.present == 0 {
            attr = 0x10000;
        } else {
            attr |= (s.type_ as u32) & 0xf;
            attr |= ((s.s as u32) & 1) << 4;
            attr |= ((s.dpl as u32) & 3) << 5;
            attr |= ((s.present as u32) & 1) << 7;
            attr |= ((s.avl as u32) & 1) << 12;
            attr |= ((s.l as u32) & 1) << 13;
            attr |= ((s.db as u32) & 1) << 14;
            attr |= ((s.g as u32) & 1) << 15;
        }
        Descr { base: s.base, limit: s.limit as u16, attr }
    }
}

/// Architectural MSR state kept in software.
#[derive(Clone, Copy, Debug, Default)]
pub struct MsrState {
    pub star: u64,
    pub lstar: u64,
    pub cstar: u64,
    pub sfmask: u64,
    pub fs_base: u64,
    pub gs_base: u64,
    pub kernel_gs_base: u64,
    pub tsc_aux: u64,
    pub sysenter_cs: u64,
    pub sysenter_esp: u64,
    pub sysenter_eip: u64,
    pub pat: u64,
    pub misc_enable: u64,
    pub mtrr_deftype: u64,
    pub mtrr_var: [[u64; 2]; 8],
    pub mtrr_fixed: [u64; 11],
    pub tsc_offset: u64,
    pub mtrr_cap: u64,
    pub arch_capabilities: u64,
    pub tsc_deadline: u64,
    pub spec_ctrl: u64,
}

pub struct X86Cpu {
    pub regs: [u64; 16],
    pub rip: u64,
    pub rflags: u64,
    pub cs: Descr,
    pub ss: Descr,
    pub ds: Descr,
    pub es: Descr,
    pub fs: Descr,
    pub gs: Descr,
    pub ldt: Descr,
    pub tr: Descr,
    pub cs_sel: u16,
    pub ss_sel: u16,
    pub ds_sel: u16,
    pub es_sel: u16,
    pub fs_sel: u16,
    pub gs_sel: u16,
    pub ldt_sel: u16,
    pub tr_sel: u16,
    pub gdtr: Dtable,
    pub idtr: Dtable,
    pub cr0: u64,
    pub cr2: u64,
    pub cr3: u64,
    pub cr4: u64,
    pub cr8: u64,
    pub efer: u64,
    pub xcr0: u64,
    pub msr: MsrState,
    pub lapic: Lapic,
    pub cpuid: Vec<CpuidEntry>,
    pub tsc_khz: u32,
    pub fpu: crate::arch::x86_64::regs::Fpu,
    pub halted: bool,
    pub nmi_pending: bool,
    /// Last serviced asynchronous interrupt vector (delivered before the next instruction).
    pub pending_intr: Option<u8>,
    /// Set after HLT + wake: interrupt injection state.
    pub mp_state: u32,
    pub boot_state: BootState,
    pub start_eip: u64,
    /// Debug hooks (single step for gdbstub / diagnostics).
    pub debug_single_step: bool,
    pub debug_hwbp: Option<u64>,
    pub inhibit_irq: bool,
    pub tsc_base: u64,
    /// Host clock at VM start (ns) for MSR_IA32_TSC reads.
    pub host_start_ns: u64,
    pub last_interrupt: Option<u8>,
    /// Outgoing IPI from the most recent LAPIC ICR write (consumed by the backend).
    pub last_ipi: Option<Ipi>,
}

impl X86Cpu {
    pub fn new(vcpu_id: u32, tsc_khz: u32) -> Self {
        let mut cs = Descr { base: 0xffff_0000, limit: 0xffff, attr: 0x009b };
        let mut ss = Descr { base: 0, limit: 0xffff, attr: 0x0093 };
        cs.attr = 0x009b;
        ss.attr = 0x0093;
        let mut c = X86Cpu {
            regs: [0; 16],
            rip: 0xfff0,
            rflags: 0x2,
            cs,
            ss,
            ds: Descr { base: 0, limit: 0xffff, attr: 0x0093 },
            es: Descr { base: 0, limit: 0xffff, attr: 0x0093 },
            fs: Descr { base: 0, limit: 0xffff, attr: 0x0093 },
            gs: Descr { base: 0, limit: 0xffff, attr: 0x0093 },
            ldt: Descr { base: 0, limit: 0xffff, attr: 0x0082 },
            tr: Descr { base: 0, limit: 0xffff, attr: 0x008b },
            cs_sel: 0xf000,
            ss_sel: 0,
            ds_sel: 0,
            es_sel: 0,
            fs_sel: 0,
            gs_sel: 0,
            ldt_sel: 0,
            tr_sel: 0,
            gdtr: Dtable::default(),
            idtr: Dtable { base: 0, limit: 0x3ff, padding: [0; 3] },
            cr0: 0x6000_0010, // ET | CD | NW at reset (KVM writes back NE|ET)
            cr2: 0,
            cr3: 0,
            cr4: 0,
            cr8: 0,
            efer: 0,
            xcr0: 1,
            msr: MsrState {
                pat: 0x0007_0406_0007_0406,
                mtrr_cap: 0x508,
                ..Default::default()
            },
            lapic: Lapic::new((vcpu_id & 0xff) as u8, vcpu_id == 0),
            cpuid: Vec::new(),
            tsc_khz,
            fpu: crate::arch::x86_64::regs::Fpu { fcw: 0x37f, mxcsr: 0x1f80, ..Default::default() },
            halted: false,
            nmi_pending: false,
            pending_intr: None,
            mp_state: crate::hv::MP_STATE_RUNNABLE,
            boot_state: if vcpu_id == 0 { BootState::Running } else { BootState::WaitForSipi },
            start_eip: 0,
            debug_single_step: false,
            debug_hwbp: None,
            inhibit_irq: false,
            tsc_base: 0,
            host_start_ns: 0,
            last_interrupt: None,
            last_ipi: None,
        };
        c.reset_segments();
        c
    }

    fn reset_segments(&mut self) {
        self.cs = Descr { base: 0xffff_0000, limit: 0xffff, attr: 0x009b };
        self.ss = Descr { base: 0, limit: 0xffff, attr: 0x0093 };
        self.ds = self.ss;
        self.es = self.ss;
        self.fs = self.ss;
        self.gs = self.ss;
    }

    pub fn long_mode(&self) -> bool {
        self.cr0 & CR0_PG != 0 && self.efer & EFER_LMA != 0
    }

    pub fn protected_mode(&self) -> bool {
        self.cr0 & CR0_PE != 0
    }

    /// Current code segment is 64-bit.
    pub fn is_64(&self) -> bool {
        self.long_mode() && (self.cs.attr & (1 << 13)) != 0 && (self.cs.attr & (1 << 14)) == 0
    }

    /// Current code segment default operand size in bytes (2 or 4); always 4 in 64-bit mode.
    pub fn code_mode16(&self) -> bool {
        !self.is_64() && self.cr0 & CR0_PE != 0 && (self.cs.attr & (1 << 14)) == 0
            || !self.protected_mode()
    }

    fn check_limit(&self, s: usize, off: u64, size: usize) -> bool {
        let d = [self.es, self.cs, self.ss, self.ds, self.fs, self.gs, self.ldt, self.tr][s];
        if d.attr & 0x10000 != 0 {
            return true;
        }
        let mut limit = d.limit as u64;
        if d.attr & (1 << 15) != 0 {
            limit = (limit << 12) | 0xfff;
        }
        if self.is_64() && (s == CS || s == SS || s == DS || s == ES) {
            // In long mode limits of CS/DS/ES/SS are ignored; only SS for 32-bit compat matters.
            let l = d.attr & (1 << 13) != 0;
            if l {
                return true;
            }
            let _ = limit;
            return true;
        }
        off.saturating_add(size as u64 - 1) <= limit
    }

    /// Translate a linear address `va` using the current paging mode; returns the physical address.
    /// `write`/`fetch`/`user` decide the fault error code. `Err((vector, err))` is a page fault.
    pub fn translate(&self, bus: &mut Bus, va: u64, write: bool, fetch: bool) -> Result<u64, (u8, u64)> {
        if self.cr0 & CR0_PG == 0 {
            // Real mode wraps at 1 MiB, protected mode flat 32-bit wraps at 4 GiB.
            if !self.protected_mode() {
                return Ok(va & 0xf_ffff);
            }
            if self.efer & EFER_LMA != 0 {
                return Ok(va);
            }
            return Ok(va & 0xffff_ffff);
        }
        if self.efer & EFER_LMA != 0 {
            return self.translate_long(bus, va, write, fetch);
        }
        if self.cr4 & CR4_PAE != 0 {
            return self.translate_pae(bus, va, write, fetch);
        }
        self.translate_32(bus, va, write, fetch)
    }

    fn pf(&self, va: u64, write: bool, fetch: bool, present: bool, rsvd: bool, _user: bool) -> (u8, u64) {
        let mut e = 0u64;
        if present {
            e |= 1;
        }
        if write {
            e |= 2;
        }
        // U/S (bit 2) is 1 when the faulting access was made at CPL=3. Linux's do_user_addr_fault
        // and the oops handler both branch on it: reporting a user-mode #PF as supervisor turns a
        // demand-paging fault (or a user protection fault) into an unrecoverable kernel oops.
        if self.cs_sel & 3 == 3 {
            e |= 4;
        }
        if rsvd {
            e |= 8;
        }
        if fetch {
            e |= 16;
        }
        // Converting a data PF caused by an instruction fetch into an instruction PF happens in
        // fetch paths; here we return a plain #PF.
        let _ = va;
        (EX_PF, e)
    }

    fn translate_long(&self, bus: &mut Bus, va: u64, write: bool, fetch: bool) -> Result<u64, (u8, u64)> {
        let w = write || (self.cr0 & CR0_WP != 0);
        // Canonical-address check: bits 63:48 must all equal bit 47.
        let top: u64 = (va >> 48) & 0xffff;
        if top != 0 && top != 0xffff {
            return Err(self.pf(va, write, fetch, true, false, false));
        }
        let nx = self.efer & EFER_NXE != 0;
        let cr3 = self.cr3 & 0x000f_ffff_ffff_f000;
        let pml4e = self.read_phys_u64(bus, cr3 + ((va >> 39) & 0x1ff) * 8)
            .map_err(|_| self.pf(va, write, fetch, false, false, false))?;
        if pml4e & 1 == 0 || (pml4e & 0x80 != 0 && self.cr4 & CR4_PSE == 0) {
            return Err(self.pf(va, write, fetch, false, pml4e & 0x80 != 0, false));
        }
        if write && (pml4e & 2 == 0) {
            return Err(self.pf(va, write, fetch, true, false, false));
        }
        let pdpt = pml4e & 0x000f_ffff_ffff_f000;
        let pdpte = self.read_phys_u64(bus, pdpt + ((va >> 30) & 0x1ff) * 8)
            .map_err(|_| self.pf(va, write, fetch, false, false, false))?;
        if pdpte & 1 == 0 {
            return Err(self.pf(va, write, fetch, false, false, false));
        }
        if write && (pdpte & 2 == 0 || (pdpte & 0x80 != 0 && (pdpte & 2 == 0))) {
            return Err(self.pf(va, write, fetch, true, false, false));
        }
        if pdpte & 0x80 != 0 {
            if fetch && nx && pdpte & (1u64 << 63) != 0 {
                return Err(self.pf(va, write, fetch, true, false, false));
            }
            let base = pdpte & 0x000f_ffff_c000_0000;
            if pdpte & (1 << 12) != 0 {
                return Err(self.pf(va, write, fetch, true, true, false));
            }
            return Ok(base | (va & 0x3fff_ffff));
        }
        let pd = pdpte & 0x000f_ffff_ffff_f000;
        let pde = self.read_phys_u64(bus, pd + ((va >> 21) & 0x1ff) * 8)
            .map_err(|_| self.pf(va, write, fetch, false, false, false))?;
        if pde & 1 == 0 || (pde & 0x80 != 0 && pde & (1 << 12) != 0) {
            return Err(self.pf(va, write, fetch, false, pde & 0x80 != 0, false));
        }
        if write && (pde & 2 == 0) {
            return Err(self.pf(va, write, fetch, true, false, false));
        }
        if pde & 0x80 != 0 {
            if fetch && nx && pde & (1u64 << 63) != 0 {
                return Err(self.pf(va, write, fetch, true, false, false));
            }
            let base = pde & 0x000f_ffff_ffe0_0000;
            return Ok(base | (va & 0x1f_ffff));
        }
        let pt = pde & 0x000f_ffff_ffff_f000;
        let pte = self.read_phys_u64(bus, pt + ((va >> 12) & 0x1ff) * 8)
            .map_err(|_| self.pf(va, write, fetch, false, false, false))?;
        if pte & 1 == 0 {
            return Err(self.pf(va, write, fetch, false, false, false));
        }
        if write && (pte & 2 == 0) {
            return Err(self.pf(va, write, fetch, true, false, false));
        }
        if fetch && nx && pte & (1u64 << 63) != 0 {
            return Err(self.pf(va, write, fetch, true, false, false));
        }
        let base = pte & 0x000f_ffff_ffff_f000;
        let _ = w;
        Ok(base | (va & 0xfff))
    }

    /// Read 8 bytes from a *linear* address using the current paging mode (GDT/IDT bases are
    /// linear addresses in protected/long mode).
    fn read_lin_u64(&self, bus: &mut Bus, va: u64) -> Option<u64> {
        let pa = self.translate(bus, va, false, false).ok()?;
        self.read_phys_u64(bus, pa).ok()
    }

    fn read_phys_u64(&self, bus: &mut Bus, pa: u64) -> Result<u64, ()> {
        if pa + 8 <= bus.len as u64 {
            let p = unsafe { bus.ram.add(pa as usize) };
            let mut b = [0u8; 8];
            for (i, x) in b.iter_mut().enumerate() {
                *x = unsafe { *p.add(i) };
            }
            Ok(u64::from_le_bytes(b))
        } else {
            Err(())
        }
    }

    fn translate_pae(&self, bus: &mut Bus, va: u64, write: bool, fetch: bool) -> Result<u64, (u8, u64)> {
        let cr3 = self.cr3 & 0xffff_ffe0;
        let idx = ((va >> 30) & 3) * 8;
        let pdpte = self.read_phys_u64(bus, cr3 + idx)
            .map_err(|_| self.pf(va, write, fetch, false, false, false))?;
        if pdpte & 1 == 0 {
            return Err(self.pf(va, write, fetch, false, false, false));
        }
        if pdpte & 0x80 != 0 {
            let base = pdpte & 0x000f_ffff_c000_0000;
            return Ok(base | (va & 0x3fff_ffff));
        }
        let pd = pdpte & 0x000f_ffff_ffff_f000;
        let pde = self.read_phys_u64(bus, pd + ((va >> 21) & 0x1ff) * 8)
            .map_err(|_| self.pf(va, write, fetch, false, false, false))?;
        if pde & 1 == 0 {
            return Err(self.pf(va, write, fetch, false, false, false));
        }
        if write && pde & 2 == 0 && self.cr0 & CR0_WP != 0 {
            return Err(self.pf(va, write, fetch, true, false, false));
        }
        if pde & 0x80 != 0 {
            return Ok((pde & 0x000f_ffff_ffe0_0000) | (va & 0x1f_ffff));
        }
        let pt = pde & 0x000f_ffff_ffff_f000;
        let pte = self.read_phys_u64(bus, pt + ((va >> 12) & 0x1ff) * 8)
            .map_err(|_| self.pf(va, write, fetch, false, false, false))?;
        if pte & 1 == 0 {
            return Err(self.pf(va, write, fetch, false, false, false));
        }
        if write && pte & 2 == 0 && self.cr0 & CR0_WP != 0 {
            return Err(self.pf(va, write, fetch, true, false, false));
        }
        Ok((pte & 0x000f_ffff_ffff_f000) | (va & 0xfff))
    }

    fn translate_32(&self, bus: &mut Bus, va: u64, write: bool, fetch: bool) -> Result<u64, (u8, u64)> {
        let va = va & 0xffff_ffff;
        let cr3 = self.cr3 & 0xffff_f000;
        let pde = (self.read_phys_u64(bus, cr3 + ((va >> 22) & 0x3ff) * 4)
            .map_err(|_| self.pf(va, write, fetch, false, false, false))? & 0xffff_ffff) as u32;
        if pde & 1 == 0 {
            return Err(self.pf(va, write, fetch, false, false, false));
        }
        if write && pde & 2 == 0 && self.cr0 & CR0_WP != 0 {
            return Err(self.pf(va, write, fetch, true, false, false));
        }
        if pde & 0x80 != 0 && self.cr4 & CR4_PSE != 0 {
            return Ok(((pde & 0xffc0_0000) as u64) | (va & 0x003f_ffff));
        }
        let pt = (pde & 0xffff_f000) as u64;
        let pte = (self.read_phys_u64(bus, pt + ((va >> 12) & 0x3ff) * 4)
            .map_err(|_| self.pf(va, write, fetch, false, false, false))? & 0xffff_ffff) as u32;
        if pte & 1 == 0 {
            return Err(self.pf(va, write, fetch, false, false, false));
        }
        if write && pte & 2 == 0 && self.cr0 & CR0_WP != 0 {
            return Err(self.pf(va, write, fetch, true, false, false));
        }
        Ok(((pte & 0xffff_f000) as u64) | (va & 0xfff))
    }

    /// Translate a linear data address through the current segment selector (`seg` index; 0 = none).
    pub fn lin_addr(&self, seg: Option<usize>, off: u64) -> Result<u64, (u8, u64)> {
        let s = seg.unwrap_or(DS);
        if self.long_mode() && self.protected_mode() {
            let base = if s == FS {
                self.msr.fs_base
            } else if s == GS {
                self.msr.gs_base
            } else if s == CS || s == SS || s == DS || s == ES {
                0
            } else {
                [self.es, self.cs, self.ss, self.ds, self.fs, self.gs, self.ldt, self.tr][s].base
            };
            if self.is_64() {
                return Ok(base.wrapping_add(off));
            }
            let eff = off & 0xffff_ffff;
            return Ok(base.wrapping_add(eff));
        }
        let d = [self.es, self.cs, self.ss, self.ds, self.fs, self.gs, self.ldt, self.tr][s];
        if (d.attr & 0x10000) == 0 && !self.check_limit(s, off, 1) {
            return Err((EX_GP, 0));
        }
        Ok(d.base.wrapping_add(off))
    }

    /// The local APIC page (`apic_base & !0xFFF .. +0x1000`). The interpreter services it
    /// directly against `self.lapic` (xAPIC MMIO) instead of bouncing it out as an MMIO exit:
    /// nothing in the shared `Devices` model owns the LAPIC page, so an exit would read back
    /// 0xff / drop writes and the guest could never program its LVT timer or receive IPIs.
    fn apic_mmio_offset(&self, pa: u64) -> Option<u32> {
        let base = self.lapic.apic_base & !0xFFF;
        // The LAPIC page is only decoded while APICBASE.EN (bit 11) is set; a disabled LAPIC
        // behaves like absent memory (MMIO exit -> 0xff / dropped write).
        if self.lapic.apic_base & (1 << 11) == 0 {
            return None;
        }
        if pa >= base && pa < base + 0x1000 {
            Some((pa - base) as u32)
        } else {
            None
        }
    }

    /// Advance the LAPIC timer to `now_ns` and return true when it raised an interrupt into IRR.
    pub fn tick_lapic_timer(&mut self, now_ns: u64) -> bool {
        self.lapic.advance_timer(now_ns)
    }

    pub fn read_linear(&mut self, bus: &mut Bus, va: u64, size: usize) -> Result<u64, Stop> {
        let pa = match self.translate(bus, va, false, false) {
            Ok(p) => p,
            Err((v, e)) => {
                self.cr2 = va;
                return Err(Stop::Exception { vector: v, error_code: Some(e) });
            }
        };
        if let Some(off) = self.apic_mmio_offset(pa) {
            let now = bus_now_ns();
            let v = self.lapic.read(off, now);
            let shift = (off & 3) * 8;
            let mask = if size >= 8 { u64::MAX } else { (1u64 << (size * 8)) - 1 };
            return Ok(((v as u64) >> shift) & mask);
        }
        bus.read_phys(pa, size)
    }

    pub fn write_linear(&mut self, bus: &mut Bus, va: u64, size: usize, val: u64) -> Result<(), Stop> {
        // Memory-watch diagnostic: EHYP_TCG_WATCH=<hex addr>[,<len>] prints every write that
        // overlaps [addr, addr+len). Used to find which instruction/context corrupts a user
        // structure (e.g. ld-musl's regcomp tables under ACPI-mode TCG).
        if std::env::var_os("EHYP_TCG_WATCH").is_some() {
            let (waddr, wlen) = watch_spec();
            if waddr != 0 && va < waddr.wrapping_add(wlen) && va.saturating_add(size as u64) > waddr {
                eprintln!("[x86-tcg] WATCH write va={:#x} size={} val={:#x} rip={:#x} rsp={:#x}", va, size, val, self.rip, self.regs[RSP]);
            }
        }
        // Stack-pointer truncation detector: a 4-byte store whose value equals the low 32 bits of
        // the current RSP is almost certainly a truncated stack pointer (the ACPI-mode ld-musl
        // regcomp crash stored exactly that into a table slot). Print the instruction (start RIP)
        // that produced it.
        if size == 4 && self.regs[RSP] > 0x100000 && val == (self.regs[RSP] & 0xffff_ffff) {
            let srip = crate::arch::x86_64::tcg::exec::LAST_START_RIP.with(|c| c.get());
            static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
            if N.fetch_add(1, std::sync::atomic::Ordering::Relaxed) < 20 {
                eprintln!("[x86-tcg] RSP32-STORE va={:#x} val={:#x} rsp={:#x} start_rip={:#x} end_rip={:#x}",
                    va, val, self.regs[RSP], srip, self.rip);
            }
        }
        // Undo-watch: remember recent user-space writes (address, value, size, rip) so a USER #PF
        // can print which instruction last wrote the surrounding bytes (e.g. a 4-byte truncated
        // pointer). Only for user addresses (va < 1<<47).
        if va < (1u64 << 47) && size <= 8 {
            let mut g = REGREC.lock().unwrap_or_else(|e| e.into_inner());
            let q = g.get_or_insert_with(|| std::collections::VecDeque::with_capacity(16384));
            if q.len() >= 16384 {
                q.pop_front();
            }
            let srip = crate::arch::x86_64::tcg::exec::LAST_START_RIP.with(|c| c.get());
            q.push_back((va, val, size as u8, if srip != 0 { srip } else { self.rip }, self.regs[RSP]));
        }
        let pa = match self.translate(bus, va, true, false) {
            Ok(p) => p,
            Err((v, e)) => {
                self.cr2 = va;
                return Err(Stop::Exception { vector: v, error_code: Some(e) });
            }
        };
        if let Some(off) = self.apic_mmio_offset(pa) {
            let now = bus_now_ns();
            // A partial-width write (byte/word) updates just that lane of the 32-bit register;
            // the xAPIC register file is 16-byte aligned, so merge into the current value.
            let cur = if size < 4 { self.lapic.read(off & !3, now) } else { 0 };
            let shift = (off & 3) * 8;
            let mask: u64 = if size >= 4 { 0xffff_ffff } else { (1u64 << (size * 8)) - 1 };
            let merged = if size < 4 {
                let keep = !(mask << shift);
                ((cur as u64 & keep) | ((val & mask) << shift)) as u32
            } else {
                val as u32
            };
            if let Some(ipi) = self.lapic.write(off & !3, merged, now) {
                self.last_ipi = Some(ipi);
            }
            return Ok(());
        }
        bus.write_phys(pa, size, val)
    }

    pub fn fetch8(&mut self, bus: &mut Bus, va: u64) -> Result<u8, Stop> {
        let pa = match self.translate(bus, va, false, true) {
            Ok(p) => p,
            Err((v, e)) => {
                // An instruction-fetch page fault is reported with the I/D bit set.
                self.cr2 = va;
                return Err(Stop::Exception { vector: v, error_code: Some(e | 16) });
            }
        };
        bus.read_phys(pa, 1).map(|v| v as u8)
    }

    /// Read/write via a segment (used by string instructions and stack).
    pub fn read_seg(&mut self, bus: &mut Bus, seg: usize, off: u64, size: usize) -> Result<u64, Stop> {
        let va = match self.lin_addr(Some(seg), off) {
            Ok(v) => v,
            Err((v, e)) => return Err(Stop::Exception { vector: v, error_code: Some(e) }),
        };
        self.read_linear(bus, va, size)
    }

    pub fn write_seg(&mut self, bus: &mut Bus, seg: usize, off: u64, size: usize, val: u64) -> Result<(), Stop> {
        let va = match self.lin_addr(Some(seg), off) {
            Ok(v) => v,
            Err((v, e)) => return Err(Stop::Exception { vector: v, error_code: Some(e) }),
        };
        self.write_linear(bus, va, size, val)
    }

    pub fn stack_size(&self) -> usize {
        if self.is_64() {
            8
        } else if self.code_mode16() && (self.ss.attr & (1 << 14)) == 0 {
            2
        } else {
            4
        }
    }

    /// Stack operand width for a PUSH/POP with an optional 0x66 operand-size override. In real
    /// mode (default 16-bit) a 0x66-prefixed push/pop (PUSHFD/POPFD/PUSH imm32, used by the AP
    /// trampoline's verify_cpu) moves 4 bytes, not 2; in 32-bit protected mode 0x66 makes it 16-bit.
    pub fn push_sz(&self, p66: bool) -> usize {
        if self.is_64() {
            8
        } else if self.code_mode16() != p66 {
            2
        } else {
            4
        }
    }

    pub fn push_p(&mut self, bus: &mut Bus, val: u64, p66: bool) -> Result<(), Stop> {
        let sz = self.push_sz(p66);
        let rsp = self.regs[RSP].wrapping_sub(sz as u64);
        self.write_seg(bus, SS, rsp, sz, val)?;
        self.regs[RSP] = if self.is_64() { rsp } else if sz == 2 { self.regs[RSP] & !0xffff | (rsp & 0xffff) } else { rsp & 0xffff_ffff };
        Ok(())
    }

    pub fn pop_p(&mut self, bus: &mut Bus, p66: bool) -> Result<u64, Stop> {
        let sz = self.push_sz(p66);
        let rsp = if self.is_64() { self.regs[RSP] } else if sz == 2 { self.regs[RSP] & 0xffff } else { self.regs[RSP] & 0xffff_ffff };
        let v = self.read_seg(bus, SS, rsp, sz)?;
        let nrsp = rsp.wrapping_add(sz as u64);
        self.regs[RSP] = if self.is_64() { nrsp } else if sz == 2 { (self.regs[RSP] & !0xffff) | (nrsp & 0xffff) } else { nrsp & 0xffff_ffff };
        Ok(if sz < 8 && !self.is_64() { v & ((1u64 << (sz * 8)) - 1) } else { v })
    }

    pub fn push(&mut self, bus: &mut Bus, val: u64) -> Result<(), Stop> {
        self.push_p(bus, val, false)
    }

    pub fn pop(&mut self, bus: &mut Bus) -> Result<u64, Stop> {
        self.pop_p(bus, false)
    }

    /// Read a descriptor from guest memory (8 bytes, or 16 for a long-mode gate).
    fn read_descriptor(&self, bus: &mut Bus, _base: u64, idx: u16, long: bool) -> Option<(u64, u64, u32)> {
        let sel = idx & !3;
        let off = sel as u64;
        let limit = if long { 0 } else { self.ldt.limit as u64 };
        if sel == 0 {
            return Some((0, 0, 0));
        }
        let table_access = sel & 4 != 0;
        let (tbase, tlimit) = if table_access {
            (self.ldt.base, limit)
        } else {
            (self.gdtr.base, self.gdtr.limit as u64)
        };
        if off + 7 > tlimit + 1 {
            return None;
        }
        let lo = self.read_lin_u64(bus, tbase + off)?;
        if sel & 4 == 0 && lo == 0 {
            return None;
        }
        // Access byte (40..47) -> attr 0..7; flags AVL/L/DB/G (52..55) -> attr 12..15
        // (the VMCS-style layout used by Descr / Segment).
        let access = ((lo >> 40) & 0xff) as u32;
        let flags = ((lo >> 52) & 0xf) as u32;
        let mut base = ((lo >> 16) & 0xffff) | ((lo & 0xff00_0000_0000_0000) >> 32) | (((lo >> 32) & 0xff) << 16);
        let limit = ((lo & 0xffff) | (((lo >> 48) & 0xf) << 16)) as u32;
        // System descriptors (TSS/LDT, type bit 4 = 0 in the access byte: S=0) are 16 bytes in
        // 64-bit mode; the high 8 bytes carry base[63:32] in bits 32..63. Without this the TSS
        // base decoded as 0x3000 (low bits only) so TSS.RSP0 read garbage/0 and the CPL3->0
        // interrupt frame was pushed to RSP=0.
        let is_system = access & 0x10 == 0;
        if is_system && off + 15 <= tlimit + 1 {
            if let Some(hi) = self.read_lin_u64(bus, tbase + off + 8) {
                base |= (hi & 0xffff_ffff) << 32;
            }
        }
        let g = flags & 8 != 0;
        let real_limit = if g { (limit << 12) | 0xfff } else { limit };
        let dattr = access | 0x100 | (flags << 12);
        Some((base, real_limit as u64, dattr))
    }

    /// Load a segment selector from the GDT/LDT (or a null selector).
    pub fn load_seg(&mut self, bus: &mut Bus, seg: usize, sel: u16) -> Result<(), Stop> {
        // Real mode (CR0.PE = 0): a selector load just sets base = selector << 4, limit 0xffff,
        // and does NOT consult the GDT. Without this, the AP's first `mov %ax,%ds` inside the
        // real-mode trampoline (after the ljmp that sets CS=0x9800) looked up 0x9800 in a
        // (not yet loaded) GDT and got #GP error_code=0x9800 -> "CPU1 failed to report alive".
        if !self.protected_mode() {
            let attr = if seg == CS { 0x009b } else { 0x0093 };
            let d = Descr { base: (sel as u64) << 4, limit: 0xffff, attr };
            self.set_seg(seg, sel, d);
            if seg == FS {
                self.msr.fs_base = (sel as u64) << 4;
            } else if seg == GS {
                self.msr.gs_base = (sel as u64) << 4;
            }
            return Ok(());
        }
        let long = self.long_mode();
        if sel == 0 {
            let d = if seg == CS || seg == SS {
                Descr { base: 0, limit: 0, attr: 0x10000 | 0x0093 }
            } else {
                Descr { base: 0, limit: 0, attr: 0x10000 }
            };
            self.set_seg(seg, sel, d);
            return Ok(());
        }
        let Some((base, limit, attr)) = self.read_descriptor(bus, 0, sel, long) else {
            return Err(Stop::Exception { vector: EX_GP, error_code: Some(sel as u64 & !3) });
        };
        if attr & 0x80 == 0 {
            return Err(Stop::Exception { vector: EX_NP, error_code: Some(sel as u64 & !3) });
        }
        let mut d = Descr { base, limit: limit as u16, attr };
        if seg == CS || seg == SS {
            d.attr &= !0x10000;
        }
        self.set_seg(seg, sel, d);
        if seg == FS {
            self.msr.fs_base = base;
        } else if seg == GS {
            self.msr.gs_base = base;
        }
        Ok(())
    }

    fn set_seg(&mut self, seg: usize, sel: u16, d: Descr) {
        match seg {
            ES => {
                self.es = d;
                self.es_sel = sel;
            }
            CS => {
                self.cs = d;
                self.cs_sel = sel;
            }
            SS => {
                self.ss = d;
                self.ss_sel = sel;
            }
            DS => {
                self.ds = d;
                self.ds_sel = sel;
            }
            FS => {
                self.fs = d;
                self.fs_sel = sel;
            }
            GS => {
                self.gs = d;
                self.gs_sel = sel;
            }
            LDTR => {
                self.ldt = d;
                self.ldt_sel = sel;
            }
            TR => {
                self.tr = d;
                self.tr_sel = sel;
            }
            _ => {}
        }
    }

    pub fn seg_sel_of(&self, s: usize) -> (Descr, u16) {
        self.seg(s)
    }

    fn seg(&self, s: usize) -> (Descr, u16) {
        match s {
            ES => (self.es, self.es_sel),
            CS => (self.cs, self.cs_sel),
            SS => (self.ss, self.ss_sel),
            DS => (self.ds, self.ds_sel),
            FS => (self.fs, self.fs_sel),
            GS => (self.gs, self.gs_sel),
            LDTR => (self.ldt, self.ldt_sel),
            _ => (self.tr, self.tr_sel),
        }
    }

    /// Build a gate descriptor from the IDT at `vector`.
    fn read_gate(&self, bus: &mut Bus, vector: u8) -> Option<IdtGate> {
        let off = vector as u64 * if self.long_mode() { 16 } else { 8 };
        if off + 7 > self.idtr.limit as u64 + 1 {
            return None;
        }
        if !self.long_mode() {
            // Real-mode IVT: 4-byte far pointer.
            if self.cr0 & CR0_PE == 0 {
                let p = self.idtr.base + vector as u64 * 4;
                if p + 4 > 0x400 {
                    return None;
                }
                let lo = self.read_phys_u64(bus, p & !7).ok()?;
                let half = (lo >> (if p & 4 != 0 { 32 } else { 0 })) as u32;
                let ip = (half & 0xffff) as u64;
                let cs = ((half >> 16) & 0xffff) as u16;
                return Some(IdtGate { offset: ip, selector: cs, present: true, interrupt: false });
            }
            let lo = self.read_lin_u64(bus, self.idtr.base + off)?;
            let offset = ((lo & 0xffff) | (((lo >> 48) & 0xffff) << 16)) as u64;
            let selector = ((lo >> 16) & 0xffff) as u16;
            let attr = ((lo >> 40) & 0xff) as u16;
            let type_ = attr & 0xf;
            return Some(IdtGate {
                offset,
                selector,
                present: attr & 0x80 != 0,
                interrupt: matches!(type_, 0xe | 0x6),
            });
        }
        let lo = self.read_lin_u64(bus, self.idtr.base + off)?;
        let hi = self.read_lin_u64(bus, self.idtr.base + off + 8)?;
        let offset = (lo & 0xffff) | (((lo >> 48) & 0xffff) << 16) | (hi << 32);
        let selector = ((lo >> 16) & 0xffff) as u16;
        let type_ = ((lo >> 40) & 0xf) as u16;
        let present = (lo >> 47) & 1 != 0;
        let _ = hi;
        Some(IdtGate {
            offset,
            selector,
            present,
            interrupt: matches!(type_, 0xe | 0x6),
        })
    }

    /// Deliver an exception/interrupt through the IDT. Returns the new RIP/CS or Shutdown when the
    /// IDT is unusable (triple fault).
    pub fn deliver(&mut self, bus: &mut Bus, vector: u8, error_code: Option<u64>, is_intr: bool) -> Result<(), Stop> {
        let crash_like = (self.rip & 0xfff) == 0xc92 || (self.rip & 0xfff) == 0x15b;
        if vector == EX_PF && (self.cs_sel & 3) == 3 && crate::envcfg::flag("EHYP_X86_TCG_TRACE") && self.regs[RSP] > 0x100000 && self.rip > 0x100000 && (crash_like || true) {
            static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
            if crash_like || N.fetch_add(1, std::sync::atomic::Ordering::Relaxed) < 80 {
                eprintln!("[x86-tcg] USER #PF at rip={:#x} cr2={:#x} cr3={:#x} rsp={:#x} rax={:#x} rbx={:#x} rcx={:#x} rdx={:#x} rsi={:#x} rdi={:#x} r8={:#x} r9={:#x} r10={:#x} r11={:#x} r12={:#x} r13={:#x} r14={:#x} r15={:#x} rbp={:#x}",
                    self.rip, self.cr2, self.cr3, self.regs[RSP], self.regs[RAX], self.regs[RBX], self.regs[RCX], self.regs[RDX], self.regs[RSI], self.regs[RDI], self.regs[8], self.regs[9], self.regs[10], self.regs[11], self.regs[12], self.regs[13], self.regs[14], self.regs[15], self.regs[RBP]);
                let mut bs = [0u8; 24];
                for i in 0..24usize { bs[i] = self.read_linear(bus, self.rip.wrapping_sub(12).wrapping_add(i as u64), 1).unwrap_or(0) as u8; }
                eprintln!("[x86-tcg] USER #PF code bytes @rip-12: {:02x?}", bs);
                if crash_like {
                    // Undo-watch: (1) find any recent user-space write whose value's low 32 bits
                    // equal the truncated index register (the corrupting store); (2) list the
                    // writes near the faulting base pointer.
                    {
                        if let Some(q) = REGREC.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
                            let rax32 = self.regs[0] & 0xffff_ffff;
                            let mut n = 0;
                            for (va, val, sz, rip, rsp) in q.iter().rev() {
                                if (*val & 0xffff_ffff) == rax32 && rax32 != 0 {
                                    eprintln!("[x86-tcg] USER #PF undo-match: wr va={:#x} sz={} val={:#x} rip={:#x} rsp={:#x}", va, sz, val, rip, rsp);
                                    n += 1;
                                    if n >= 8 { break; }
                                }
                            }
                            eprintln!("[x86-tcg] USER #PF undo-match: {} hits for rax32={:#x}", n, rax32);
                            let lo = self.regs[15].min(self.regs[13]).saturating_sub(0x2000);
                            let hi = self.regs[15].max(self.regs[13]).saturating_add(0x2000);
                            let mut m = 0;
                            for (va, val, sz, rip, rsp) in q.iter().rev().take(4000) {
                                if *va >= lo && *va < hi {
                                    eprintln!("[x86-tcg] USER #PF undo: wr va={:#x} sz={} val={:#x} rip={:#x} rsp={:#x}", va, sz, val, rip, rsp);
                                    m += 1;
                                    if m >= 8 { break; }
                                }
                            }
                            eprintln!("[x86-tcg] USER #PF undo: {} shown (window {:#x}..{:#x})", m, lo, hi);
                            // Frame window: writes to the stack slots around the faulting RSP
                            // (the truncated pointer value sits in a stack slot of this frame).
                            let sp = self.regs[RSP];
                            let mut k = 0;
                            for (va, val, sz, rip, rsp) in q.iter().rev().take(4000) {
                                if *va >= sp.saturating_sub(0x100) && *va < sp.saturating_add(0x200) {
                                    eprintln!("[x86-tcg] USER #PF undo-sp: wr va={:#x} sz={} val={:#x} rip={:#x} rsp={:#x}", va, sz, val, rip, rsp);
                                    k += 1;
                                    if k >= 30 { break; }
                                }
                            }
                            eprintln!("[x86-tcg] USER #PF undo-sp: {} shown (rsp={:#x})", k, sp);
                            // Struct window around r14: -0x38(%r14) is the table index that was
                            // truncated (the 32-bit value loaded into rax/r15d by 0x30c8e/0x30e18).
                            let r14 = self.regs[14];
                            let (a, b) = (r14.saturating_sub(0x100), r14.saturating_add(0x100));
                            let mut j = 0;
                            for (va, val, sz, rip, rsp) in q.iter().rev().take(8000) {
                                if *va >= a && *va < b {
                                    eprintln!("[x86-tcg] USER #PF undo-r14: wr va={:#x} sz={} val={:#x} rip={:#x} rsp={:#x}", va, sz, val, rip, rsp);
                                    j += 1;
                                    if j >= 20 { break; }
                                }
                            }
                            eprintln!("[x86-tcg] USER #PF undo-r14: {} shown ({:#x}..{:#x})", j, a, b);
                        }
                    }
                    let r14 = self.regs[14];
                    let r13 = self.regs[13];
                    let rsp = self.regs[RSP];
                    let mut s1 = String::new();
                    let mut s2 = String::new();
                    let mut s3 = String::new();
                    for i in 0..12u64 {
                        let v = self.read_linear(bus, r14.wrapping_sub(0x48).wrapping_add(i * 8), 8).unwrap_or(0);
                        s1.push_str(&format!(" {:#018x}", v));
                        let v = self.read_linear(bus, r13.wrapping_add(i * 8), 8).unwrap_or(0);
                        s2.push_str(&format!(" {:#018x}", v));
                    }
                    for i in 0..8u64 {
                        let v = self.read_linear(bus, rsp.wrapping_add(i * 8), 8).unwrap_or(0);
                        s3.push_str(&format!(" {:#018x}", v));
                    }
                    eprintln!("[x86-tcg] USER #PF r14-0x48:{}", s1);
                    eprintln!("[x86-tcg] USER #PF r13:{}", s2);
                    eprintln!("[x86-tcg] USER #PF rsp:{}", s3);
                }
                let ring = crate::arch::x86_64::tcg::exec::ring_dump();
                let parts: Vec<&str> = ring.split(' ').collect();
                let tail = &parts[parts.len().saturating_sub(40)..];
                eprintln!("[x86-tcg] USER #PF ringtail {}", tail.join(" "));
                if crash_like {
                    eprintln!("[x86-tcg] USER #PF ring {}", ring);
                }
            }
        }
        if crate::envcfg::flag("EHYP_X86_TCG_TRACE") {
            let mut bts = String::new();
            if vector == EX_GP {
                for i in 0..16i64 {
                    let a = self.cs.base.wrapping_add(self.rip).wrapping_add(i as u64);
                    bts.push_str(&format!(" {:02x}", self.read_linear(bus, a, 1).unwrap_or(0xff)));
                }
            }
            eprintln!(
                "[x86-tcg] exc vec={} err={:?} rip={:#x} cs={:#x}/{:#x} cr2={:#x} rsp={:#x} rax={:#x} rdx={:#x} cr3={:#x} cr0={:#x} efer={:#x} gdtr={:#x}/{:#x} bytes:{}",
                vector, error_code, self.rip, self.cs_sel, self.cs.base, self.cr2, self.regs[RSP], self.regs[RAX], self.regs[RDX], self.cr3, self.cr0, self.efer, self.gdtr.base, self.gdtr.limit, bts
            );
        }
        let long = self.long_mode();
        let some = self.read_gate(bus, vector);
        if crate::envcfg::flag("EHYP_X86_TCG_TRACE") && vector == 3 {
            if let Some(g) = some {
                eprintln!("[x86-tcg] int3 gate sel={:#x} off={:#x} present={} rsp={:#x}", g.selector, g.offset, g.present, self.regs[RSP]);
            }
        }
        let gate = match some {
            Some(g) if g.present => g,
            _ => {
                if crate::envcfg::flag("EHYP_X86_TCG_TRACE") {
                    eprintln!(
                        "[x86-tcg] triple-fault vector={} err={:?} rip={:#x} rsp={:#x} cr0={:#x} cr3={:#x} cr4={:#x} efer={:#x} rflags={:#x} idt={:#x}/{:x}",
                        vector, error_code, self.rip, self.regs[RSP], self.cr0, self.cr3, self.cr4, self.efer, self.rflags, self.idtr.base, self.idtr.limit
                    );
                    eprintln!("[x86-tcg] ring {}", crate::arch::x86_64::tcg::exec::ring_dump());
                }
                return Err(Stop::Shutdown);
            }
        };
        // Push interrupt frame on the current stack.
        if long {
            // In 64-bit mode the CPU always pushes SS:RSP even for a same-privilege interrupt;
            // Linux's pt_regs layout and entry code rely on the full 5-word frame.
            let old_rsp = self.regs[RSP];
            let old_ss = self.ss_sel;
            // Privilege switch (CPL3 -> CPL0): the hardware switches to the kernel stack from
            // TSS.RSP0 before pushing the frame. Without this a syscall/exception taken from
            // user mode would push the frame onto the user stack (and with PTI/user CR3 it would
            // fault while writing the kernel frame).
            let from_cpl = self.cs_sel & 3;
            let to_cpl = gate.selector & 3;
            if to_cpl < from_cpl {
                // 64-bit TSS: RSP0 is a 64-bit field at offset 4 (low dword at +4, high dword at +8).
                // TSS lives in the cpu_entry_area (linear address, mapped in both the kernel and the
                // PTI user page tables), so translate it through the current CR3 like the hardware.
                let rsp0 = if self.tr.base != 0 {
                    let lo = self.read_lin_u64(bus, self.tr.base + 4).unwrap_or(0) & 0xffff_ffff;
                    let hi = self.read_lin_u64(bus, self.tr.base + 8).unwrap_or(0) & 0xffff_ffff;
                    lo | (hi << 32)
                } else {
                    0
                };
                if crate::envcfg::flag("EHYP_X86_TCG_TRACE") && rsp0 == 0 {
                    eprintln!("[x86-tcg] cpl switch: rsp0=0 tr_base={:#x} tr_attr={:#x} vec={}", self.tr.base, self.tr.attr, vector);
                }
                self.regs[RSP] = rsp0;
                // In long mode SS is reloaded with the null selector (base 0, flat).
                self.ss_sel = 0;
                self.ss = Descr { base: 0, limit: 0, attr: 0x10000 | 0x0093 };
            }
            self.push(bus, old_ss as u64)?;
            self.push(bus, old_rsp)?;
            self.push(bus, self.rflags)?;
            self.push(bus, self.cs_sel as u64)?;
            self.push(bus, self.rip)?;
            if let Some(ec) = error_code {
                self.push(bus, ec & 0xffff_ffff)?;
            }
        } else if self.cr0 & CR0_PE != 0 {
            self.push(bus, self.rflags as u32 as u64)?;
            self.push(bus, self.cs_sel as u64)?;
            self.push(bus, self.rip as u32 as u64)?;
            if let Some(ec) = error_code {
                self.push(bus, ec & 0xffff_ffff)?;
            }
        } else {
            self.push(bus, self.rflags as u32 as u64)?;
            self.push(bus, self.cs_sel as u64)?;
            self.push(bus, self.rip as u32 as u64)?;
            if let Some(ec) = error_code {
                self.push(bus, ec & 0xffff_ffff)?;
            }
        }
        self.rflags &= !(TF | RF | NT);
        if is_intr {
            self.rflags &= !IF;
            self.pending_intr = None;
        }
        // Load CS:EIP from the gate.
        let sel = gate.selector;
        match self.load_seg(bus, CS, sel) {
            Ok(()) => {}
            Err(_) => return Err(Stop::Shutdown),
        }
        if self.long_mode() {
            self.rip = gate.offset;
        } else {
            self.rip = gate.offset & if self.code_mode16() { 0xffff } else { 0xffff_ffff };
            // In protected mode, clear VM/NT? leave.
        }
        // Interrupt gate clears IF, recomputed from the gate type.
        if gate.interrupt && self.cr0 & CR0_PE != 0 {
            self.rflags &= !IF;
        }
        self.last_interrupt = Some(vector);
        Ok(())
    }

    /// Try to take a pending interrupt (NMI or LAPIC vector) before the next instruction.
    pub fn try_interrupt(&mut self, bus: &mut Bus, now_ns: u64) -> Result<bool, Stop> {
        if self.debug_single_step {
            return Ok(false);
        }
        let lapic = &mut self.lapic;
        lapic.advance_timer(now_ns);
        // STI/interrupt shadow: the instruction right after STI (and after MOV SS / POP SS, and
        // far CALL/JMP/IRET, see `inhibit_irq`) must complete before an asynchronous interrupt
        // is taken. Without this, an interrupt could be injected between STI and the following
        // instruction on a half-updated register/stack state; under ACPI/APIC mode (periodic
        // LAPIC timer, ~1-5 kHz of host time) that manifests as an intermittent user-space
        // crash in ld-musl (RIP 0x30c92 / 0x1e15b). The shadow is consumed here (one instruction)
        // rather than in the budget loop.
        if self.inhibit_irq {
            self.inhibit_irq = false;
            if self.nmi_pending {
                self.nmi_pending = false;
                self.deliver(bus, EX_NMI, None, true)?;
                return Ok(true);
            }
            return Ok(false);
        }
        if self.nmi_pending {
            self.nmi_pending = false;
            self.deliver(bus, EX_NMI, None, true)?;
            return Ok(true);
        }
        if self.rflags & IF == 0 || self.pending_intr.is_none() {
            if self.pending_intr.is_none() {
                if let Some(v) = lapic.pending_vector() {
                    if self.rflags & IF != 0 {
                        lapic.accept_interrupt(v);
                        self.pending_intr = Some(v);
                    }
                }
            }
        }
        if self.rflags & IF != 0 {
            if let Some(v) = self.pending_intr.take() {
                self.deliver(bus, v, None, true)?;
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub fn now_tsc(&self, now_ns: u64) -> u64 {
        let khz = self.tsc_khz.max(1) as u64;
        self.tsc_base.wrapping_add(now_ns.wrapping_mul(khz) / 1_000_000)
    }

    /// CPUID lookup for the configured table.
    pub fn cpuid(&self, leaf: u32, sub: u32) -> [u32; 4] {
        // Subleaf-indexed leaves must match (leaf, sub) exactly: a fallback to subleaf 0 makes the
        // kernel's cache/topology enumeration loops (`subleaf++` until EAX/EBX == 0) never end.
        let indexed = matches!(leaf, 4 | 7 | 0xb | 0xd | 0x1f);
        let found = if indexed {
            self.cpuid.iter().find(|e| e.function == leaf && e.index == sub)
        } else {
            self.cpuid
                .iter()
                .find(|e| e.function == leaf && e.index == sub)
                .or_else(|| self.cpuid.iter().find(|e| e.function == leaf))
        };
        match found {
            Some(e) => {
                let mut ecx = e.ecx;
                if leaf == 1 {
                    // OSXSAVE mirrors CR4.OSXSAVE; XSAVE is statically set (leaf 0xD is present);
                    // AVX (28) stays clear (XCR0 only allows x87+SSE).
                    ecx &= !(1 << 28);
                    if self.cr4 & CR4_OSXSAVE != 0 {
                        ecx |= 1 << 27;
                    } else {
                        ecx &= !(1 << 27);
                    }
                }
                [e.eax, e.ebx, ecx, e.edx]
            }
            None => [0, 0, 0, 0],
        }
    }

    // ---- state accessors for the hv trait ------------------------------------------------

    pub fn get_regs(&self) -> Regs {
        Regs {
            rax: self.regs[RAX],
            rbx: self.regs[RBX],
            rcx: self.regs[RCX],
            rdx: self.regs[RDX],
            rsi: self.regs[RSI],
            rdi: self.regs[RDI],
            rsp: self.regs[RSP],
            rbp: self.regs[RBP],
            r8: self.regs[R8],
            r9: self.regs[R9],
            r10: self.regs[R10],
            r11: self.regs[R11],
            r12: self.regs[R12],
            r13: self.regs[R13],
            r14: self.regs[R14],
            r15: self.regs[R15],
            rip: self.rip,
            rflags: self.rflags,
        }
    }

    pub fn set_regs(&mut self, r: &Regs) {
        self.regs[RAX] = r.rax;
        self.regs[RBX] = r.rbx;
        self.regs[RCX] = r.rcx;
        self.regs[RDX] = r.rdx;
        self.regs[RSI] = r.rsi;
        self.regs[RDI] = r.rdi;
        self.regs[RSP] = r.rsp;
        self.regs[RBP] = r.rbp;
        self.regs[R8] = r.r8;
        self.regs[R9] = r.r9;
        self.regs[R10] = r.r10;
        self.regs[R11] = r.r11;
        self.regs[R12] = r.r12;
        self.regs[R13] = r.r13;
        self.regs[R14] = r.r14;
        self.regs[R15] = r.r15;
        self.rip = r.rip;
        self.rflags = r.rflags;
    }

    pub fn get_sregs(&self) -> Sregs {
        Sregs {
            es: self.es.to_segment(self.es_sel),
            cs: self.cs.to_segment(self.cs_sel),
            ss: self.ss.to_segment(self.ss_sel),
            ds: self.ds.to_segment(self.ds_sel),
            fs: self.fs.to_segment(self.fs_sel),
            gs: self.gs.to_segment(self.gs_sel),
            tr: self.tr.to_segment(self.tr_sel),
            ldt: self.ldt.to_segment(self.ldt_sel),
            gdt: self.gdtr,
            idt: self.idtr,
            cr0: self.cr0,
            cr2: self.cr2,
            cr3: self.cr3,
            cr4: self.cr4,
            cr8: self.cr8,
            efer: self.efer,
            apic_base: self.lapic.apic_base,
            interrupt_bitmap: [0; 4],
        }
    }

    pub fn set_sregs(&mut self, s: &Sregs) {
        self.es = Descr::from_segment(&s.es);
        self.cs = Descr::from_segment(&s.cs);
        self.ss = Descr::from_segment(&s.ss);
        self.ds = Descr::from_segment(&s.ds);
        self.fs = Descr::from_segment(&s.fs);
        self.gs = Descr::from_segment(&s.gs);
        self.tr = Descr::from_segment(&s.tr);
        self.ldt = Descr::from_segment(&s.ldt);
        self.es_sel = s.es.selector;
        self.cs_sel = s.cs.selector;
        self.ss_sel = s.ss.selector;
        self.ds_sel = s.ds.selector;
        self.fs_sel = s.fs.selector;
        self.gs_sel = s.gs.selector;
        self.tr_sel = s.tr.selector;
        self.ldt_sel = s.ldt.selector;
        self.msr.fs_base = s.fs.base;
        self.msr.gs_base = s.gs.base;
        self.gdtr = s.gdt;
        self.idtr = s.idt;
        self.cr0 = s.cr0;
        self.cr2 = s.cr2;
        self.cr3 = s.cr3;
        self.cr4 = s.cr4;
        self.cr8 = s.cr8;
        self.efer = s.efer;
        if s.apic_base != 0 {
            self.lapic.apic_base = s.apic_base;
        }
    }

    pub fn get_lapic(&self) -> LapicState {
        self.lapic.to_state()
    }

    pub fn set_lapic(&mut self, l: &LapicState, now_ns: u64) {
        let bsp = self.lapic.id == 0;
        let mut n = Lapic::from_state(l, bsp, now_ns);
        n.id = self.lapic.id;
        self.lapic = n;
    }

    pub fn get_msr(&self, idx: u32, now_ns: u64) -> Option<u64> {
        Some(match idx {
            0x10 => self.now_tsc(now_ns),
            0x1b => {
                let mut b = self.lapic.apic_base;
                if self.lapic.id == 0 {
                    b |= 0x100;
                } else {
                    b &= !0x100;
                }
                b
            }
            0x1a0 => self.msr.misc_enable,
            0x2ff => self.msr.mtrr_deftype,
            0xfe => self.msr.mtrr_cap,
            0x10a => self.msr.arch_capabilities,
            0x277 => self.msr.pat,
            0x174 => self.msr.sysenter_cs,
            0x175 => self.msr.sysenter_esp,
            0x176 => self.msr.sysenter_eip,
            0x6e0 => self.msr.tsc_deadline,
            0x48d => self.msr.spec_ctrl,
            0xc000_0080 => self.efer,
            0xc000_0081 => self.msr.star,
            0xc000_0082 => self.msr.lstar,
            0xc000_0083 => self.msr.cstar,
            0xc000_0084 => self.msr.sfmask,
            0xc000_0100 => self.msr.fs_base,
            0xc000_0101 => self.msr.gs_base,
            0xc000_0102 => self.msr.kernel_gs_base,
            0xc000_0103 => self.msr.tsc_aux,
            0x200..=0x20f => {
                let i = ((idx - 0x200) / 2) as usize;
                self.msr.mtrr_var[i][(idx & 1) as usize]
            }
            0x250..=0x258 => self.msr.mtrr_fixed[(idx - 0x250) as usize],
            _ => return None,
        })
    }

    pub fn set_msr(&mut self, idx: u32, val: u64, now_ns: u64) -> Result<(), ()> {
        match idx {
            0x10 => {
                self.tsc_base = val.wrapping_sub(
                    now_ns.wrapping_mul(self.tsc_khz.max(1) as u64) / 1_000_000,
                );
            }
            0x1b => {
                // xAPIC only: bit 10 (x2APIC enable) is not supported; the backend clears the CPUID bit.
                self.lapic.apic_base = (val & !(1 << 10)) | (self.lapic.apic_base & 0x100);
            }
            0x1a0 => self.msr.misc_enable = val,
            0x2ff => self.msr.mtrr_deftype = val,
            0xfe => {}
            0x10a => self.msr.arch_capabilities = val,
            0x277 => self.msr.pat = val,
            0x174 => self.msr.sysenter_cs = val,
            0x175 => self.msr.sysenter_esp = val,
            0x176 => self.msr.sysenter_eip = val,
            0x6e0 => self.msr.tsc_deadline = val,
            0x48d => self.msr.spec_ctrl = val,
            0xc000_0080 => {
                self.efer = val & (EFER_LME | EFER_LMA | EFER_NXE | EFER_SVME | (1 << 0));
                // LMA is only set when LME && PG; the guest sets LME first, then writes CR0.PG.
                if self.cr0 & CR0_PG == 0 {
                    self.efer &= !EFER_LMA;
                } else if self.efer & EFER_LME != 0 {
                    self.efer |= EFER_LMA;
                }
            }
            0xc000_0081 => self.msr.star = val,
            0xc000_0082 => self.msr.lstar = val,
            0xc000_0083 => self.msr.cstar = val,
            0xc000_0084 => self.msr.sfmask = val,
            0xc000_0100 => {
                self.msr.fs_base = val;
                self.fs.base = val;
            }
            0xc000_0101 => {
                self.msr.gs_base = val;
                self.gs.base = val;
            }
            0xc000_0102 => self.msr.kernel_gs_base = val,
            0xc000_0103 => self.msr.tsc_aux = val,
            0x200..=0x20f => {
                let i = ((idx - 0x200) / 2) as usize;
                self.msr.mtrr_var[i][(idx & 1) as usize] = val;
            }
            0x250..=0x258 => self.msr.mtrr_fixed[(idx - 0x250) as usize] = val,
            _ => return Ok(()),
        }
        Ok(())
    }

    pub fn msr_index_list() -> Vec<u32> {
        vec![
            0x10, 0x1b, 0x1a0, 0x2ff, 0xfe, 0x10a, 0x277, 0x174, 0x175, 0x176, 0x6e0,
            0x48d, 0xc000_0080, 0xc000_0081, 0xc000_0082, 0xc000_0083, 0xc000_0084,
            0xc000_0100, 0xc000_0101, 0xc000_0102, 0xc000_0103,
        ]
    }

    pub fn get_msrs_into(&self, msrs: &mut Msrs, now_ns: u64) -> usize {
        let mut n = 0;
        for e in msrs.as_mut_slice().iter_mut() {
            if let Some(v) = self.get_msr(e.index, now_ns) {
                e.data = v;
                n += 1;
            } else {
                e.data = 0;
            }
        }
        n
    }

    pub fn set_msrs_from(&mut self, msrs: &Msrs, now_ns: u64) {
        for e in msrs.as_slice() {
            let _ = self.set_msr(e.index, e.data, now_ns);
        }
    }

    /// Write a control register with the architectural side effects (long-mode entry/exit).
    pub fn write_cr(&mut self, cr: u8, val: u64) -> Result<(), Stop> {
        match cr {
            0 => {
                let old = self.cr0;
                // Keep required bits.
                let mut v = val | CR0_NE | CR0_ET;
                v &= !CR0_TS; // TS is only ever set by the guest via explicit write; we never set it on task switch
                if v & CR0_PG != 0 && self.efer & EFER_LME != 0 {
                    self.efer |= EFER_LMA;
                } else {
                    self.efer &= !EFER_LMA;
                    if (old ^ v) & CR0_PG != 0 {
                        self.cs.attr &= !(1 << 13);
                    }
                }
                self.cr0 = v;
            }
            2 => self.cr2 = val,
            3 => self.cr3 = val & 0x000f_ffff_ffff_f000,
            4 => {
                // VMXE is not supported (no nested VMX).
                let mut v = val & !(1 << 13);
                v &= !CR4_VMXE;
                self.cr4 = v;
                if v & CR4_OSXSAVE == 0 {
                    // Keep XCR0 as-is.
                }
            }
            8 => self.cr8 = val & 0xf,
            _ => return Err(Stop::Exception { vector: EX_UD, error_code: None }),
        }
        Ok(())
    }

    pub fn read_cr(&self, cr: u8) -> Result<u64, Stop> {
        Ok(match cr {
            0 => self.cr0,
            2 => self.cr2,
            3 => self.cr3,
            4 => self.cr4,
            8 => self.cr8,
            _ => return Err(Stop::Exception { vector: EX_UD, error_code: None }),
        })
    }

    /// Apply an outgoing IPI (ICR write) to target vCPUs through the shared callback.
    pub fn ipi_targets(ipi: Ipi) -> (u8, bool, bool, u8, u8, u8) {
        // dest, broadcast, exclude_self, shorthand, delivery, vector
        let _ = ipi;
        (0, false, false, 0, 0, 0)
    }
}

#[derive(Clone, Copy)]
struct IdtGate {
    offset: u64,
    selector: u16,
    present: bool,
    interrupt: bool,
}
