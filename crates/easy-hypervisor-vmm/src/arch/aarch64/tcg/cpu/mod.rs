//! AArch64 (ARMv8-A, A64): integer, scalar FP and Advanced SIMD, EL0/EL1, stage-1 MMU,
//! generic timer and GIC interrupts; single core.
//!
//! Supported: data-processing (immediate & register), bitfield/extract, move-wide,
//! ADR/ADRP, all integer loads/stores (imm, register offset, pre/post-index, pairs,
//! literal), branches, CSEL family, CCMP/CCMN, MUL/DIV/MADD, CLZ/REV/RBIT,
//! NOP/barriers, exclusives (LDXR/STXR/LDXP/STXP), load-acquire/store-release,
//! LSE atomics (LDADD.., SWP, CAS), HVC/SMC (PSCI), scalar FP (`fp`), Advanced SIMD (`neon`).
//! Exception levels EL0/EL1: VBAR_EL1 vectors, ESR/ELR/SPSR/FAR_EL1, ERET, SP_EL0/SP_EL1,
//! DAIF, synchronous exceptions (SVC, BRK, undefined, data/instruction abort).
//! While VBAR_EL1 is 0, SVC is a host syscall and faults stop the VM (bare programs).
//! Stage-1 MMU (4 KiB granule, see `mmu`), TLB, cache/TLB maintenance instructions.
//! Not supported: EL2/EL3, 16K/64K granules, hardware A/D updates.

use super::bus::{Bus, Clint};
use super::psci::Psci;
use super::{Cpu, Stop};
use crate::arch::aarch64::tcg::sext;

mod crypto;
mod fp;
pub(super) mod mmu;
mod neon;
mod simd;
use mmu::TlbEntry;

/// System-register key: the o0:op1:CRn:CRm:op2 field of MRS/MSR (bits 19:5).
const fn sr(op0: u32, op1: u32, crn: u32, crm: u32, op2: u32) -> u32 {
    (op0 - 2) << 14 | op1 << 11 | crn << 7 | crm << 3 | op2
}
const SYS_NZCV: u32 = sr(3, 3, 4, 2, 0);
const SYS_DAIF: u32 = sr(3, 3, 4, 2, 1);
const SYS_CURRENT_EL: u32 = sr(3, 0, 4, 2, 2);
const SYS_SPSEL: u32 = sr(3, 0, 4, 2, 0);
const SYS_SPSR_EL1: u32 = sr(3, 0, 4, 0, 0);
const SYS_ELR_EL1: u32 = sr(3, 0, 4, 0, 1);
const SYS_SP_EL0: u32 = sr(3, 0, 4, 1, 0);
const SYS_ESR_EL1: u32 = sr(3, 0, 5, 2, 0);
const SYS_FAR_EL1: u32 = sr(3, 0, 6, 0, 0);
const SYS_VBAR_EL1: u32 = sr(3, 0, 12, 0, 0);
const SYS_MIDR_EL1: u32 = sr(3, 0, 0, 0, 0);
const SYS_MPIDR_EL1: u32 = sr(3, 0, 0, 0, 5);
const SYS_CNTFRQ_EL0: u32 = sr(3, 3, 14, 0, 0);
const SYS_CNTPCT_EL0: u32 = sr(3, 3, 14, 0, 1);
const SYS_CNTVCT_EL0: u32 = sr(3, 3, 14, 0, 2);
/// PMU cycle counter (EDK2's ArmPerformanceCounterLib / TimerLib calibration reads it).
const SYS_PMCCNTR_EL0: u32 = sr(3, 3, 9, 13, 0);
const SYS_PMCR_EL0: u32 = sr(3, 3, 9, 12, 0);
const SYS_CNTP_TVAL: u32 = sr(3, 3, 14, 2, 0);
const SYS_CNTP_CTL: u32 = sr(3, 3, 14, 2, 1);
const SYS_CNTP_CVAL: u32 = sr(3, 3, 14, 2, 2);
const SYS_CNTV_TVAL: u32 = sr(3, 3, 14, 3, 0);
const SYS_CNTV_CTL: u32 = sr(3, 3, 14, 3, 1);
const SYS_CNTV_CVAL: u32 = sr(3, 3, 14, 3, 2);
const SYS_SCTLR_EL1: u32 = sr(3, 0, 1, 0, 0);
const SYS_TTBR0_EL1: u32 = sr(3, 0, 2, 0, 0);
const SYS_TTBR1_EL1: u32 = sr(3, 0, 2, 0, 1);
const SYS_TCR_EL1: u32 = sr(3, 0, 2, 0, 2);
const SYS_MAIR_EL1: u32 = sr(3, 0, 10, 2, 0);
const SYS_REVIDR_EL1: u32 = sr(3, 0, 0, 0, 6);
const SYS_CTR_EL0: u32 = sr(3, 3, 0, 0, 1);
const SYS_DCZID_EL0: u32 = sr(3, 3, 0, 0, 7);
const SYS_CLIDR_EL1: u32 = sr(3, 1, 0, 0, 1);
const fn sr_cntkctl() -> u32 {
    sr(3, 0, 14, 1, 0)
}
const SYS_FPCR: u32 = sr(3, 3, 4, 4, 0);
const SYS_FPSR: u32 = sr(3, 3, 4, 4, 1);

/// ID_AA64* / ID_* register values (read-only). A Cortex-A57 r1p3-like CPU without
/// EL2/EL3, PMU, SVE, pointer authentication or hardware A/D updates (but with AES/SHA/CRC32/LSE).
fn id_reg(key: u32) -> Option<u64> {
    const fn r(crm: u32, op2: u32) -> u32 {
        sr(3, 0, 0, crm, op2)
    }
    Some(match key {
        k if k == r(4, 0) => 0x0000_0000_0000_0011, // ID_AA64PFR0: EL0/EL1 = AArch64, FP + AdvSIMD present
        k if k == r(5, 0) => 0x0000_0000_0000_0006, // ID_AA64DFR0: ARMv8.0 debug, no PMU
        k if k == r(6, 0) => 0x0000_0000_0021_1120, // ID_AA64ISAR0: AES+PMULL, SHA1, SHA2, CRC32, LSE atomics
        k if k == r(7, 0) => 0x0000_0000_0f00_0022, // ID_AA64MMFR0: 40-bit PA, 16-bit ASID, 4K granule only
        // ID_AA64MMFR1_EL1: HA/HD (hardware A/D) = 0 (not implemented), LVA = 0, VH = 0.
        // ID_AA64MMFR2_EL1: CNP=0, UAO=0, LSM=0, FWB=0, TTST=0, ...
        k if k == r(7, 1) => 0,
        k if k == r(7, 2) => 0,
        // everything else in the ID block (PFR1, DFR1, AFR, ISAR0-2, MMFR1-2, ZFR0, AArch32 regs) reads as 0
        k if k >> 14 == 1 && (k >> 11) & 7 == 0 && (k >> 7) & 15 == 0 && (k >> 3) & 15 >= 1 => 0,
        _ => return None,
    })
}

// exception classes (ESR_ELx.EC)
/// Recent (pc, sp, x0, x1, x2, x3) ring for EL1 exception diagnostics.
/// Last guest PC executed (updated at JIT block entry and in the interpreter): lets MMIO device
/// trace code in the bus (`EHYP_ARM_IRQ_TRACE`) attribute register writes to the guest PC.
pub static LAST_PC: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

pub(crate) static PC_RING: std::sync::Mutex<Option<std::collections::VecDeque<(u64, u64, u64, u64, u64, u64)>>> =
    std::sync::Mutex::new(None);

const EC_UNKNOWN: u32 = 0x00;
const EC_SVC64: u32 = 0x15;
const EC_IABORT_LOWER: u32 = 0x20;
const EC_DABORT_LOWER: u32 = 0x24;

thread_local! {
    /// Ring of recent synchronous exceptions: (n, el, pc, ec, iss, far, x30, x0, x1).
    pub(crate) static ABORT_RING: std::cell::RefCell<Vec<(u64, u8, u64, u32, u32, u64, u64, u64, u64)>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

thread_local! {
    /// Recent (pc, x8, x9) history for EHYP_ARM_FASTFAIL_TRACE (interpreter + JIT block entries).
    pub(crate) static HIST_RING: std::cell::RefCell<std::collections::VecDeque<(u64, u64, u64, u8)>> =
        const { std::cell::RefCell::new(std::collections::VecDeque::new()) };
    pub(crate) static HIST_ON: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[inline(always)]
pub(crate) fn hist_push(pc: u64, x8: u64, x9: u64, tag: u8) {
    if !HIST_ON.with(|c| c.get()) { return; }
    HIST_RING.with(|r| {
        let mut r = r.borrow_mut();
        if r.len() >= 4096 { r.pop_front(); }
        r.push_back((pc, x8, x9, tag));
    });
}

pub(crate) fn hist_enabled() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| crate::envcfg::flag("EHYP_ARM_FASTFAIL_TRACE"))
}

/// Dump the recent synchronous-exception ring (used from the bugcheck dump in machine.rs).
pub(crate) fn dump_abort_ring(kbase: u64) {
    ABORT_RING.with(|r| {
        let r = r.borrow();
        eprintln!("[bugcheck-abort-ring] last {} sync exceptions:", r.len());
        for &(n, el, pc, ec, iss, far, x30, x0, x1) in r.iter() {
            eprintln!("[ring] n={} el={} pc={:#x} (rva={:#x}) ec={:#x} iss={:#x} far={:#x} x30={:#x} (rva={:#x}) x0={:#x} x1={:#x}",
                n, el, pc, pc.wrapping_sub(kbase), ec, iss, far, x30, x30.wrapping_sub(kbase), x0, x1);
        }
    });
}
const EC_BRK: u32 = 0x3c;

/// Why an instruction did not complete. Boxed so that `Result<T, Ex>` stays two words wide
/// (the common, successful path returns in registers); allocation only happens on faults.
pub struct Ex(Box<ExKind>);

enum ExKind {
    Stop(Stop),
    /// Synchronous exception: class, syndrome, faulting address, return to next insn?
    Sync { ec: u32, iss: u32, far: Option<u64>, next: bool },
}

impl Ex {
    #[cold]
    fn sync(ec: u32, iss: u32, far: Option<u64>, next: bool) -> Ex {
        Ex(Box::new(ExKind::Sync { ec, iss, far, next }))
    }
    #[cold]
    fn stop(s: Stop) -> Ex {
        Ex(Box::new(ExKind::Stop(s)))
    }
}

impl From<Stop> for Ex {
    fn from(s: Stop) -> Ex {
        Ex::stop(s)
    }
}

#[repr(C)]
pub struct Aarch64 {
    pub(super) x: [u64; 31],
    pub(super) sp: u64,
    pub(super) pc: u64,
    pub(super) n: u8,
    pub(super) z: u8,
    pub(super) c: u8,
    pub(super) v: u8,
    /// Current exception level (0 or 1) and PSTATE.SP / PSTATE.DAIF.
    pub(super) el: u32,
    pub(super) spsel: bool,
    pub(super) daif: u32,
    /// The banked stack pointer that is not currently selected (SP_EL0 or SP_EL1).
    pub(super) sp_other: u64,
    /// Exclusive monitor: (address, size) of the last LDXR.
    pub(super) excl: Option<(u64, usize)>,
    /// System registers, indexed by the 15-bit MRS/MSR key `(op0-2)<<14|op1<<11|crn<<7|crm<<3|op2`.
    /// A flat array (QEMU's `cp15` idea) instead of a HashMap: `pre()` reads VBAR_EL1 every batch
    /// and EL0/EL1 code hits TPIDR_EL0/CNTKCTL/etc. on hot paths.
    sysregs: Box<[u64; 0x8000]>,
    // MMU
    pub(super) sctlr: u64,
    pub(super) tcr: u64,
    pub(super) ttbr0: u64,
    pub(super) ttbr1: u64,
    pub(super) asid: u16,
    pub(super) tlb: Vec<TlbEntry>,
    /// Host pointer to `tlb.as_ptr()` (stable: the Vec is never resized). Read by the x86-64 JIT
    /// for its inline TLB lookup.
    pub(super) tlb_ptr: usize,
    pub(super) tlb_gen: u32,
    /// Compiled translation blocks (x86-64 JIT cache) and the per-page "has code" map used to
    /// detect self-modifying-code stores.
    #[cfg(unix)]
    pub(super) tbs: std::collections::HashMap<(u64, u32), super::trans::Tb>,
    pub(super) code_map: Vec<u8>,
    /// Instruction-fetch fast path: VPN + 1 of the current code page, host pointer to the page.
    pub(super) fetch_vpn: u64,
    pub(super) fetch_ptr: usize,
    pub(super) fetch_el: u32,
    /// Next data access is an unprivileged one (LDTR/STTR).
    pub(super) unpriv: bool,
    /// Generic timers: [0] = physical (CNTP), [1] = virtual (CNTV): (ctl, cval).
    pub(super) timer: [(u64, u64); 2],
    /// `mtime` value at which a timer comparator next changes state.
    pub(super) timer_deadline: u64,
    pub(super) cntkctl: u64,
    pub(super) fpcr: u32,
    pub(super) fpsr: u32,
    /// SIMD & FP register file (scalar B/H/S/D/Q registers are the low bits).
    pub(super) vr: [u128; 32],
    /// Debug aid (env RUVM_LOG_UNDEF): log every undefined-instruction exception.
    log_undef: bool,
    last_insn: u32,
    /// CPU number (MPIDR Aff0).
    pub(super) id: usize,
    /// Interrupt-relevant state changed: end the current batch so `pre` runs again.
    pub(super) recheck: bool,
    /// A stop raised by an interpreter fallback instruction inside the JIT loop, surfaced by
    /// `run_tcg` on the next iteration.
    #[cfg(unix)]
    pub(super) jit_stop: Option<Stop>,
    /// Per-CPU JIT switch: `None` = default (JIT on unless EH_NO_JIT), `Some(true/false)` = forced.
    pub(super) jit_forced: Option<bool>,
}

#[inline(always)]
fn ones(n: u32) -> u64 {
    if n >= 64 { !0 } else { (1u64 << n) - 1 }
}

#[inline(always)]
fn ror(v: u64, r: u32, size: u32) -> u64 {
    if size == 32 {
        (v as u32).rotate_right(r) as u64
    } else {
        v.rotate_right(r)
    }
}

/// Precomputed `DecodeBitMasks` table (QEMU keeps the same kind of cache in
/// `translate-a64.c:logic_imm_decode_wmask`): 8192 entries `(N<<12)|(immr<<6)|imms`, built once.
/// Invalid encodings are `None`. For logical immediates the all-ones pattern is rejected at
/// lookup time (identical to the ARM ARM rule `imms & levels == levels`).
static BITMASK_TABLE: std::sync::OnceLock<Vec<Option<(u64, u64)>>> = std::sync::OnceLock::new();

#[inline(always)]
pub(crate) fn bitmasks_cached(n: u32, imms: u32, immr: u32, immediate: bool, datasize: u32) -> Option<(u64, u64)> {
    let key = ((n as usize) << 12) | ((immr as usize) << 6) | (imms as usize);
    let tbl = BITMASK_TABLE.get_or_init(|| {
        let mut v = vec![None; 8192];
        for n in 0..2u32 {
            for immr in 0..64u32 {
                for imms in 0..64u32 {
                    let k = ((n as usize) << 12) | ((immr as usize) << 6) | (imms as usize);
                    v[k] = decode_bitmasks(n, imms, immr, false, 64);
                }
            }
        }
        v
    });
    let (wmask, tmask) = (*tbl.get(key).unwrap_or(&None))?;
    if datasize == 32 {
        // decode_bitmasks rejects esize > datasize; the table is built for 64-bit, so re-apply
        // the 32-bit element-size rule (N=1 or imms bit4? -> len too large).
        let x = (n << 6) | (!imms & 0x3f);
        let len = 31 - x.leading_zeros();
        if len < 1 || (1u32 << len) > 32 {
            return None;
        }
        // NB: do NOT reject (wmask==u32::MAX && tmask==u32::MAX) here: that is the encoding of
        // `lsr wD, wN, #0` / `lsl wD, wN, #0` (UBFM with imms=31, immr=0), a legal instruction
        // Windows (ntoskrnl) executes. `immediate` (AND/ORR/EOR) already rejects all-ones below.
        let _ = (wmask, tmask);
        if immediate && wmask as u32 == u32::MAX {
            return None; // logical immediate cannot be all-ones
        }
        return Some((wmask as u32 as u64, tmask as u32 as u64));
    }
    if immediate && wmask == u64::MAX {
        return None;
    }
    Some((wmask, tmask))
}

/// ARM ARM `DecodeBitMasks`: returns (wmask, tmask).
/// ARM ARM `DecodeBitMasks`: returns (wmask, tmask).
fn decode_bitmasks(n: u32, imms: u32, immr: u32, immediate: bool, datasize: u32) -> Option<(u64, u64)> {
    let x = (n << 6) | (!imms & 0x3f);
    if x == 0 {
        return None;
    }
    let len = 31 - x.leading_zeros();
    if len < 1 || (1u32 << len) > datasize {
        return None;
    }
    let esize = 1u32 << len;
    let levels = esize - 1;
    if immediate && (imms & levels) == levels {
        return None;
    }
    let s = imms & levels;
    let r = immr & levels;
    let d = s.wrapping_sub(r) & levels;
    let welem = ones(s + 1);
    let telem = ones(d + 1);
    let wrot = if r == 0 { welem } else { ((welem >> r) | (welem << (esize - r))) & ones(esize) };
    let rep = |e: u64| {
        let mut o = 0u64;
        let mut p = 0;
        while p < datasize {
            o |= e << p;
            p += esize;
        }
        o
    };
    Some((rep(wrot), rep(telem)))
}

#[inline(always)]
fn shift_val(v: u64, kind: u32, amt: u32, sf: bool) -> u64 {
    if sf {
        let a = amt & 63;
        match kind {
            0 => v << a,
            1 => v >> a,
            2 => ((v as i64) >> a) as u64,
            _ => v.rotate_right(a),
        }
    } else {
        let a = amt & 31;
        let w = v as u32;
        (match kind {
            0 => w << a,
            1 => w >> a,
            2 => ((w as i32) >> a) as u32,
            _ => w.rotate_right(a),
        }) as u64
    }
}

#[inline(always)]
fn extend(v: u64, opt: u32) -> u64 {
    match opt {
        0 => v & 0xff,
        1 => v & 0xffff,
        2 => v & 0xffff_ffff,
        4 => sext(v & 0xff, 8),
        5 => sext(v & 0xffff, 16),
        6 => sext(v & 0xffff_ffff, 32),
        _ => v,
    }
}

/// AddWithCarry; returns (result, (N, Z, C, V)).
fn awc(a: u64, b: u64, cin: bool, sf: bool) -> (u64, (bool, bool, bool, bool)) {
    if sf {
        let (r1, c1) = a.overflowing_add(b);
        let (r, c2) = r1.overflowing_add(cin as u64);
        let v = ((a ^ r) & (b ^ r)) >> 63 == 1;
        (r, (r >> 63 == 1, r == 0, c1 || c2, v))
    } else {
        let (a, b) = (a as u32, b as u32);
        let (r1, c1) = a.overflowing_add(b);
        let (r, c2) = r1.overflowing_add(cin as u32);
        let v = ((a ^ r) & (b ^ r)) >> 31 == 1;
        (r as u64, (r >> 31 == 1, r == 0, c1 || c2, v))
    }
}

impl Aarch64 {
    /// Requests from other CPUs: TLB flush, power-on (PSCI CPU_ON).
    fn service_ctl(&mut self, bus: &mut Bus) {
        let id = self.id;
        if std::mem::take(&mut bus.ctl[id].flush_tlb) {
            self.flush_tlb_impl();
        }
        if let Some((pc, ctx)) = bus.ctl[id].start.take() {
            // power-on reset state: EL1h, MMU off, interrupts masked, x0 = context id
            *self = Aarch64::new(id);
            self.pc = pc;
            self.x[0] = ctx;
            bus.ctl[id].parked = false;
            bus.ctl[id].waiting = false;
        }
    }

    /// Timers and interrupts, checked between instructions. Returns true if an IRQ was taken.
    #[inline(always)]
    fn pre(&mut self, bus: &mut Bus) -> bool {
        // Diagnostic: EHYP_ARM_TRAP_PC_MOD/MASK/WORD/MAX — breakpoint at a KASLR-independent
        // kernel function entry. Checked at batch boundaries here and (to catch functions
        // entered mid-batch) at every JIT block start in try_jit / every interpreter insn.
        // Workaround: at MiCopyPage+0xc8 (0x40f6b0: ldr w8,[x26,#0x20] — the src/dst
        // CacheAttribute compare) make the destination PFN's CacheAttribute (bits 6-7 of
        // _MMPFN byte 0x22 = bits 22-23 of the dword at PFN+0x20) equal to the source's so
        // the compare does not branch to MiChangePageAttribute(dst), which is called while
        // the caller (MiTradeBootImagePage) already holds dst's PFN lock (self-deadlock).
        if (self.pc & 0xfff) == 0x6b0
            && self.pc >= 0xffff_0000_0000_0000
            && !crate::envcfg::flag("EHYP_ARM_NO_COPY_ATTR_FIX")
            && self.code_word(bus, self.pc) == Some(0xb940_2348)
        {
            let src = self.x[26];
            let dst = self.x[19];
            if pc_is_kernel(src) && pc_is_kernel(dst) {
                let sa = self.debug_read_va(bus, src.wrapping_add(0x20));
                let da = self.debug_read_va(bus, dst.wrapping_add(0x20));
                if let (Some(sw), Some(dw)) = (sa, da) {
                    let sattr = (sw >> 22) & 3;
                    let newd = (dw & !0x00c0_0000) | (sattr << 22);
                    if newd != dw {
                        // pub(super) translate / wr are available on Aarch64
                        if let Ok(pa) = self.translate(bus, dst.wrapping_add(0x20), super::cpu::mmu::Access::Write, false) {
                            let _ = bus.write(pa, 4, newd as u64);
                        }
                    }
                }
            }
        }
        if let Some(t) = crate::envcfg::get("EHYP_ARM_TRAP_PC_MOD") {
            let pcm = self.pc;
            let mask = crate::envcfg::get("EHYP_ARM_TRAP_PC_MASK")
                .and_then(|m| u64::from_str_radix(m.trim().trim_start_matches("0x"), 16).ok())
                .unwrap_or(0xffff);
            let val = u64::from_str_radix(t.trim().trim_start_matches("0x"), 16).unwrap_or(0);
            let word_ok = match crate::envcfg::get("EHYP_ARM_TRAP_PC_WORD") {
                Some(w) => u64::from_str_radix(w.trim().trim_start_matches("0x"), 16).ok()
                    .map(|want| self.debug_read_va(bus, pcm) == Some(want as u32)).unwrap_or(false),
                None => true,
            };
            if pcm & mask == val && pcm >= 0xffff_0000_0000_0000 && word_ok {
                let _ = &bus;
                static HITS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
                let n = HITS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let max = crate::envcfg::get("EHYP_ARM_TRAP_PC_MAX").and_then(|v| v.parse::<u64>().ok()).unwrap_or(1);
                {
                    let mut cw = Vec::new();
                    for k in (-0x40i64..=8i64).step_by(4) {
                        let a = (pcm as i64 + k) as u64;
                        match self.debug_read_va(bus, a) { Some(v) => cw.push(v), None => cw.push(0) }
                    }
                    eprintln!("[trap-code] pc-0x40..pc+8: {:08x?}", cw);
                    // Anchor check: which candidate kbase has the MZ/PE header at its base?
                    for cand in [0x40d9ccu64, 0x3dd9cc, 0x20d9cc, 0x60d9cc, 0x0] {
                        if let Some(kb) = pcm.checked_sub(cand) {
                            let mz = self.debug_read_va(bus, kb).unwrap_or(0);
                            eprintln!("[trap-base] cand_rva={:#x} kbase={:#x} first_word={:#010x}", cand, kb, mz);
                        }
                    }
                    // Raw walk of the pc page (no TLB): first 4 words at pc-0x10
                    let pva = pcm & !0xfff;
                    let mut walk2 = String::new();
                    {
                        let tcr = self.tcr;
                        let va_hi3 = (pcm >> 55) & 1 == 1;
                        let tsz = if va_hi3 { (tcr >> 16) & 63 } else { tcr & 63 };
                        let ttbr = if va_hi3 { self.ttbr1 } else { self.ttbr0 };
                        let iasize = 64 - tsz.clamp(16, 48) as u32;
                        let levels = (iasize - 12 + 8) / 9;
                        let start = 4 - levels.min(4);
                        let canon = if va_hi3 { pcm | (0xffu64 << 56) } else { pcm & 0x00ff_ffff_ffff_ffff };
                        let start_shift = 12 + 9 * (3 - start);
                        let tbl_bits = (iasize.saturating_sub(start_shift)).max(3);
                        let mut table = ttbr & 0x0000_ffff_ffff_ffff & !((1u64 << tbl_bits) - 1);
                        let mut lv = start;
                        let mut pa = 0u64;
                        for _ in 0..4 {
                            let shift = 12 + 9 * (3 - lv);
                            let mask = if lv == start { (1u64 << (iasize - shift)) - 1 } else { 0x1ff };
                            let idx = (canon >> shift) & mask;
                            let d = bus.read(table + idx * 8, 8).unwrap_or(0);
                            walk2.push_str(&format!(" L{}[d={:#x}]", lv, d));
                            if d & 1 == 0 || lv == 3 || d & 2 == 0 { break; }
                            if lv == 3 { pa = (d & 0x0000_ffff_ffff_f000) | (pcm & 0xfff); break; }
                            table = d & 0x0000_ffff_ffff_f000;
                            lv += 1;
                        }
                        let w = bus.read(pa & !0xf, 8).ok();
                        walk2.push_str(&format!(" pa={:#x} raw@pc-0x8..: {:?}", pa, w));
                    }
                    eprintln!("[trap-code-raw]{}", walk2);
                }
                eprintln!("[trap-pre] #{} pc={:#x} x0={:#x} x1={:#x} x2={:#x} x3={:#x} x4={:#x} x5={:#x} x6={:#x} x7={:#x} x8={:#x} x9={:#x} x10={:#x} x11={:#x} x12={:#x} x13={:#x} x14={:#x} x15={:#x} x19={:#x} x20={:#x} x21={:#x} x22={:#x} x23={:#x} x24={:#x} x25={:#x} x26={:#x} x27={:#x} sp={:#x} x30={:#x} daif={:#x}",
                    n, pcm, self.x[0], self.x[1], self.x[2], self.x[3], self.x[4], self.x[5], self.x[6], self.x[7], self.x[8], self.x[9], self.x[10], self.x[11], self.x[12], self.x[13], self.x[14], self.x[15], self.x[19], self.x[20], self.x[21], self.x[22], self.x[23], self.x[24], self.x[25], self.x[26], self.x[27], self.sp, self.x[30], self.daif);
                for &r in &[19usize, 20, 21, 22, 23, 24, 25] {
                    let base = self.x[r];
                    if pc_is_kernel(base) {
                        let mut w = Vec::new();
                        for i in 0..16u64 {
                            match self.debug_read_va(bus, base + i * 4) {
                                Some(v) => w.push(v),
                                None => break,
                            }
                        }
                        // Also show the qword the JIT would load for [x19,#0x18] (if r==19):
                        let q18 = if r == 19 {
                            let a = base.wrapping_add(0x18);
                            let pa = self.translate(bus, a, super::cpu::mmu::Access::Read, false).ok();
                            let lo = self.debug_read_va(bus, a).map(|v| v as u64);
                            let hi = self.debug_read_va(bus, a + 4).map(|v| v as u64);
                            let raw = pa.and_then(|p| { let l = bus.read(p, 8).ok(); l });
                            // try with el0=true as well
                            let pa1 = self.translate(bus, a, super::cpu::mmu::Access::Read, true).ok();
                            let raw1 = pa1.and_then(|p| { let l = bus.read(p, 8).ok(); l });
                            // TLB entry for this VA as the JIT sees it
                            let vpn = (a >> 12) as usize;
                            let te = &self.tlb[vpn & (super::cpu::mmu::TLB_SIZE - 1)];
                            let tlb = format!(" tlb[vpn={:#x}]={{vpn={:#x} ppn={:#x} gen={} asid={:#x} ng={} perm={:#x}}} cur_gen={} cur_asid={:#x}",
                                vpn, te.vpn, te.ppn, te.gen, te.asid, te.ng, te.perm, self.tlb_gen, self.asid);
                            // manual page-table walk without touching the TLB
                            let mut walk = String::new();
                            let va_hi2 = (a >> 55) & 1 == 1;
                            let tcr = self.tcr;
                            let tsz = if va_hi2 { (tcr >> 16) & 63 } else { tcr & 63 };
                            let ttbr = if va_hi2 { self.ttbr1 } else { self.ttbr0 };
                            let iasize = 64 - tsz.clamp(16, 48) as u32;
                            let levels = (iasize - 12 + 8) / 9;
                            let start = 4 - levels.min(4);
                            let canon = if va_hi2 { a | (0xffu64 << 56) } else { a & 0x00ff_ffff_ffff_ffff };
                            let start_shift = 12 + 9 * (3 - start);
                            let tbl_bits = (iasize.saturating_sub(start_shift)).max(3);
                            let mut table = ttbr & 0x0000_ffff_ffff_ffff & !((1u64 << tbl_bits) - 1);
                            let mut lv = start;
                            for _ in 0..4 {
                                let shift = 12 + 9 * (3 - lv);
                                let mask = if lv == start { (1u64 << (iasize - shift)) - 1 } else { 0x1ff };
                                let idx = (canon >> shift) & mask;
                                let d = bus.read(table + idx * 8, 8).unwrap_or(u64::MAX);
                                walk.push_str(&format!(" L{}[tbl={:#x} idx={:#x} d={:#x}]", lv, table, idx, d));
                                if d & 1 == 0 || lv == 3 || d & 2 == 0 { break; }
                                table = d & 0x0000_ffff_ffff_f000;
                                lv += 1;
                            }
                            format!(" [x19+0x18] va={:#x} pa={:?} lo={:?} hi={:?} qword={:?} raw={:?} pa_el0={:?} raw_el0={:?} sctlr={:#x} tcr={:#x} el={} ttbr0={:#x} ttbr1={:#x}{}{}", a, pa, lo, hi, lo.zip(hi).map(|(l,h)| l | (h<<32)), raw, pa1, raw1, self.sctlr, self.tcr, self.el, self.ttbr0, self.ttbr1, tlb, walk)
                        } else { String::new() };
                        eprintln!("[trap-mem] x{}= {:#x}: {:08x?}{}", r, base, w, q18);
                    }
                }
                {
                    let mut fp = self.x[29];
                    for f in 0..10 {
                        if !pc_is_kernel(fp) || fp & 7 != 0 { break; }
                        let p_lo = self.debug_read_va(bus, fp);
                        let p_hi = self.debug_read_va(bus, fp + 4);
                        let l_lo = self.debug_read_va(bus, fp + 8);
                        let l_hi = self.debug_read_va(bus, fp + 12);
                        let (Some(plo), Some(phi), Some(llo), Some(lhi)) = (p_lo, p_hi, l_lo, l_hi) else { break };
                        let prev = (plo as u64) | ((phi as u64) << 32);
                        let lr = (llo as u64) | ((lhi as u64) << 32);
                        eprintln!("[trap-bt] f{} fp={:#x} lr={:#x}", f, fp, lr);
                        if prev <= fp || !pc_is_kernel(prev) { break; }
                        fp = prev;
                    }
                }
                if n + 1 >= max { std::process::exit(0); }
            }
        }
        if bus.clint.mtime >= self.timer_deadline {
            self.update_timers(bus);
        }
        // QEMU checks `cpu_test_interrupt` before reading the vector base; keep VBAR last so the
        // common (no IRQ) path is one bool load.
        if bus.gic.irq_line[self.id] && self.daif & 2 == 0 && self.sysreg(SYS_VBAR_EL1) != 0 {
            if crate::envcfg::flag("EHYP_ARM_IRQ_TRACE") && self.pc >= 0xffff_0000_0000_0000 {
                static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
                let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if n < 200 {
                    eprintln!("[irq-tr] TAKE IRQ pc={:#x} daif={:#x} el={} vbar={:#x} timer0={:x?} timer1={:x?} deadline={:#x} now={:#x}",
                        self.pc, self.daif, self.el, self.sysreg(SYS_VBAR_EL1), self.timer[0], self.timer[1], self.timer_deadline, bus.clint.mtime);
                }
            }
            self.irq_exception();
            return true;
        }
        false
    }

    /// Handle an exception that stopped an instruction: enter the EL1 handler, or stop the VM.
    #[cold]
    #[inline(never)]
    fn handle_ex(&mut self, bus: &mut Bus, e: Ex) -> Result<(), Stop> {
        // A device-MMIO fault is not a guest exception: stop the step and let the VMM service it.
        if bus.mmio_exit.is_some() {
            return Ok(());
        }
        match *e.0 {
            ExKind::Stop(s) => Err(s),
            ExKind::Sync { ec, iss, far, next } => {
                if self.sysreg(SYS_VBAR_EL1) == 0 {
                    let i = bus.read(self.pc, 4).unwrap_or(0);
                    return Err(Stop::Fatal(match ec {
                        EC_UNKNOWN => format!("undefined instruction {:#010x} at pc={:#x}", i, self.pc),
                        EC_BRK => format!("BRK #{} at pc={:#x}", iss, self.pc),
                        _ => format!(
                            "unhandled exception EC={:#x} ISS={:#x} FAR={:#x} at pc={:#x} (data abort / bus error, VBAR_EL1 not set)",
                            ec, iss, far.unwrap_or(0), self.pc
                        ),
                    }));
                }
                if ec == EC_UNKNOWN && self.log_undef {
                    eprintln!("[undef] EL{} pc={:#x} insn={:08x}", self.el, self.pc, self.last_insn);
                }
                // Rate-limit the trace: an abort loop (e.g. an EL1 handler that faults again) can
                // fire millions of times and flood the log / disk.
                static EXC_N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
                let exc_n = EXC_N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                // Diagnostic: EHYP_ARM_ABORT_TRACE=1 logs every synchronous exception (capped).
                if crate::envcfg::flag("EHYP_ARM_ABORT_TRACE") && exc_n < 200_000 {
                    eprintln!("[abort] n={} el={} pc={:#x} ec={:#x} iss={:#x} far={:#x} x30={:#x} x0={:#x} x1={:#x}",
                        exc_n, self.el, self.pc, ec, iss, far.unwrap_or(0), self.x[30], self.x[0], self.x[1]);
                }
                // Diagnostic: EHYP_ARM_EL0_TRACE=1 logs EL0 data aborts (first 512) with the faulting
                // instruction word so user-mode crashes can be analysed.
                // Diagnostic: EHYP_ARM_FASTFAIL_TRACE=1 — on an EL0 BRK #0xf003 (__fastfail), dump the
                // code around pc, the caller and a short frame-chain so we can see what module
                // called __fastfail and what its code looks like.
                if crate::envcfg::flag("EHYP_ARM_FASTFAIL_TRACE") && self.el == 0 && ec == EC_BRK && iss == 0xf003 {
                    let pc = self.pc;
                    let mut words = Vec::new();
                    for i in 0..24u64 {
                        match self.debug_read_va(bus, pc.wrapping_sub(0x40) + i * 4) {
                            Some(v) => words.push(v),
                            None => break,
                        }
                    }
                    eprintln!("[fastfail] pc={:#x} x0={:#x} x1={:#x} x2={:#x} x3={:#x} x8={:#x} x9={:#x} sp={:#x} x29={:#x} x30={:#x}",
                        pc, self.x[0], self.x[1], self.x[2], self.x[3], self.x[8], self.x[9], self.sp, self.x[29], self.x[30]);
                    // dump the qword at the page offset the ldr-literal at pc-0x18 targets (0x3090) and the
                    // page at rva 0x3000..0x4000 words around it
                    for off in [0x88u64, 0x90, 0x94] {
                        let a = (pc & !0xfff) + off;
                        if let Some(v) = self.debug_read_va(bus, a) {
                            let hi = self.debug_read_va(bus, a + 4).unwrap_or(0);
                            eprintln!("[fastfail] mem[{:#x}] = {:08x}{:08x}", a, hi, v);
                        }
                    }
                    eprintln!("[fastfail] code pc-0x40..: {:08x?}", words);
                    let mut fp = self.x[29];
                    let mut frames = Vec::new();
                    for _ in 0..12 {
                        if fp < 0x10000 || fp & 7 != 0 { break; }
                        let prev_lo = self.debug_read_va(bus, fp);
                        let prev_hi = self.debug_read_va(bus, fp + 4);
                        let lr_lo = self.debug_read_va(bus, fp + 8);
                        let lr_hi = self.debug_read_va(bus, fp + 12);
                        match (prev_lo, prev_hi, lr_lo, lr_hi) {
                            (Some(a), Some(b), Some(c), Some(d)) => {
                                let prev = (a as u64) | ((b as u64) << 32);
                                let lr = (c as u64) | ((d as u64) << 32);
                                frames.push((fp, prev, lr));
                                if prev <= fp { break; }
                                fp = prev;
                            }
                            _ => break,
                        }
                    }
                    for (fp, prev, lr) in &frames {
                        eprintln!("[fastfail] fp={:#x} prev={:#x} lr={:#x}", fp, prev, lr);
                    }
                    let mut spw = Vec::new();
                    for i in 0..16u64 {
                        if let Some(v) = self.debug_read_va(bus, self.sp.wrapping_add(i * 4)) { spw.push(v); } else { break; }
                    }
                    eprintln!("[fastfail] stack sp..: {:08x?}", spw);
                    HIST_RING.with(|r| {
                        let r = r.borrow();
                        eprintln!("[fastfail] hist ({} entries, last 120):", r.len());
                        let start = r.len().saturating_sub(120);
                        for (k, &(pc, x8, x9, tag)) in r.iter().enumerate().skip(start) {
                            eprintln!("[fastfail] hist {:4} {} pc={:#x} x8={:#x} x9={:#x}", k, if tag == 1 { "J" } else { "I" }, pc, x8, x9);
                        }
                    });
                    // Locate the module base (MZ) by scanning down and dump the data page(s) the
                    // cookie check reads (adrp target 0x4000 above the code page).
                    let mut mb = pc & !0xffff;
                    let mut mbase = 0u64;
                    for _ in 0..64 {
                        if self.debug_read_va(bus, mb).map(|w| w & 0xffff == 0x5a4d).unwrap_or(false) { mbase = mb; break; }
                        if mb < 0x10000 { break; }
                        mb -= 0x10000;
                    }
                    let mut mw = Vec::new();
                    for i in 0..16u64 { if let Some(v) = self.debug_read_va(bus, mbase + i * 4) { mw.push(v); } else { break; } }
                    eprintln!("[fastfail] module base guess={:#x} head={:08x?}", mbase, mw);
                    for pg in [0x7ff0000u64, 0x7000u64] { let _ = pg; }
                    let dp = (pc & !0xfff).wrapping_add(0x4000);
                    let mut dw = Vec::new();
                    for i in 0..16u64 { if let Some(v) = self.debug_read_va(bus, dp + i * 4) { dw.push(v); } else { break; } }
                    eprintln!("[fastfail] data page {:#x}: {:08x?}", dp, dw);
                    // PE header of the module: e_lfanew, SizeOfImage, section names, and the page the
                    // failing adrp (instruction at pc-0x28) points to.
                    if mbase != 0 {
                        let lf = self.debug_read_va(bus, mbase + 0x3c).unwrap_or(0) as u64;
                        let pe = self.debug_read_va(bus, mbase + lf);
                        let nsec: u32 = self.debug_read_va(bus, mbase + lf + 6).map(|v| v >> 16 & 0xffff).unwrap_or(0);
                        let optsize = self.debug_read_va(bus, mbase + lf + 20).map(|v| v >> 16 & 0xffff).unwrap_or(0);
                        // SizeOfImage is at OptionalHeader + 56 for PE32+ (magic at +24)
                        let soi = self.debug_read_va(bus, mbase + lf + 24 + 56);
                        eprintln!("[fastfail] pe={:#x?} lfanew={:#x} nsec={} optsize={:#x} size_of_image={:#x?}", pe, lf, nsec, optsize, soi);
                        for k in 0..nsec.min(10) {
                            let so = mbase + lf + 24 + optsize as u64 + k as u64 * 40;
                            let mut nm = Vec::new();
                            for i in 0..2u64 { if let Some(v) = self.debug_read_va(bus, so + i * 4) { nm.push(v.to_le_bytes()); } }
                            let flat: Vec<u8> = nm.into_iter().flatten().collect();
                            eprintln!("[fastfail] sec{} name={:?}", k, String::from_utf8_lossy(&flat));
                        }
                        // failing adrp: at pc-0x28 (word index 6 of the code dump)
                        if words.len() > 6 {
                            let w = words[6];
                            let immlo = (w >> 29) & 3;
                            let immhi = (w >> 5) & 0x7ffff;
                            let imm = ((immhi << 2) | immlo) as i64;
                            let imm = if imm & (1 << 20) != 0 { imm - (1 << 21) } else { imm };
                            let tgt = (pc.wrapping_sub(0x28) & !0xfff).wrapping_add((imm as u64) << 12);
                            let mut tw = Vec::new();
                            for i in 0..16u64 { if let Some(v) = self.debug_read_va(bus, tgt + i * 4) { tw.push(v); } else { break; } }
                            eprintln!("[fastfail] adrp target={:#x} (rva={:#x}) content={:08x?}", tgt, tgt.wrapping_sub(mbase), tw);
                        }
                    }
                    static FF_N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
                    let _ = FF_N;
                    if crate::envcfg::flag("EHYP_ARM_FASTFAIL_EXIT") { std::process::exit(0); }
                }
                if crate::envcfg::flag("EHYP_ARM_EL0_TRACE") && self.el == 0 && ec == EC_DABORT_LOWER {
                    static N0: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
                    let k = N0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if k < 512 {
                        eprintln!("[el0-abort] n={} pc={:#x} insn={:08x} ec={:#x} iss={:#x} far={:#x} x30={:#x} sp={:#x} x0={:#x} x1={:#x} x2={:#x} x3={:#x} x8={:#x}",
                            k, self.pc, self.last_insn, ec, iss, far.unwrap_or(0), self.x[30], self.sp, self.x[0], self.x[1], self.x[2], self.x[3], self.x[8]);
                    }
                }
                // Always keep the last few sync exceptions in a ring so a later bugcheck dump can
                // show what preceded it (no env flag needed; cheap).
                ABORT_RING.with(|r| {
                    let mut r = r.borrow_mut();
                    if r.len() >= 48 { r.remove(0); }
                    r.push((exc_n, self.el as u8, self.pc, ec, iss, far.unwrap_or(0), self.x[30], self.x[0], self.x[1]));
                });
                // EHYP_ARM_BUGCHECK_TRACE=1: print any return address (x30) within KeBugCheck /
                // bugcheck-related code (RVA 0x25ba00..0x25d000) — tells us the caller + bugcheck code.
                // EHYP_ARM_BUGCHECK_DATA=1: on a kernel BRK at low bits 0x1370
                // (RtlpBreakWithStatusInstruction, RVA 0x201370), derive the kernel base, read
                // KiBugCheckData (RVA 0xdba960: bugcheck code + 4 params) via VA translation, and
                // unwind the x29 frame chain to see who raised it.
                if crate::envcfg::flag("EHYP_ARM_BUGCHECK_DATA") && pc_is_kernel(self.pc) && (self.pc & 0xfff) == 0x370 {
                    let kbase = self.pc.wrapping_sub(0x201370);
                    let rd32 = |cpu: &mut Aarch64, bus: &mut Bus, a: u64| -> Option<u32> {
                        cpu.debug_read_va(bus, a & !3).map(|v| v)
                    };
                    let mut vals = Vec::new();
                    for i in 0..10u64 {
                        match rd32(self, bus, kbase + 0xdba960 + i * 4) { Some(w) => vals.push(w), None => break }
                    }
                    eprintln!("[bugcheck-data] pc={:#x} kbase={:#x} KiBugCheckData={:08x?}", self.pc, kbase, vals);
                    // Dump interrupt controller list head: kbase+0xe05000+0x690 (list head), nodes are
                    // controller structs; problem fields: +0x13c code, +0x140 status, +0x148 text, +0x150 line.
                    // ops table ptr at +0x28, flags at +0xf0/+0xf4/+0xf8.
                    {
                        let rd64 = |cpu: &mut Aarch64, bus: &mut Bus, a: u64| -> Option<u64> {
                            let lo = rd32(cpu, bus, a)? as u64;
                            let hi = rd32(cpu, bus, a + 4)? as u64;
                            Some(lo | (hi << 32))
                        };
                        let head = kbase + 0xe05000 + 0x690;
                        let mut node = rd64(self, bus, head).unwrap_or(0);
                        let mut n = 0;
                        while n < 8 && node != 0 && node != head && pc_is_kernel(node) {
                            let parent = rd64(self, bus, node).unwrap_or(0);
                            let f_d8 = rd32(self, bus, node + 0xd8).unwrap_or(0);
                            let f_e0 = rd32(self, bus, node + 0xe0).unwrap_or(0);
                            let f_f0 = rd32(self, bus, node + 0xf0).unwrap_or(0);
                            let f_f4 = rd32(self, bus, node + 0xf4).unwrap_or(0);
                            let f_f8 = rd32(self, bus, node + 0xf8).unwrap_or(0);
                            let f_fc = rd32(self, bus, node + 0xfc).unwrap_or(0);
                            let ops = rd64(self, bus, node + 0x28).unwrap_or(0);
                            let ctrl = rd64(self, bus, node + 0x10).unwrap_or(0);
                            let prob_code = rd32(self, bus, node + 0x13c).unwrap_or(0);
                            let prob_status = rd32(self, bus, node + 0x140).unwrap_or(0);
                            let prob_text = rd64(self, bus, node + 0x148).unwrap_or(0);
                            let prob_line = rd32(self, bus, node + 0x150).unwrap_or(0);
                            let ty = rd32(self, bus, node + 0xec).unwrap_or(0);
                            eprintln!("[irq-ctrl] #{} node={:#x} next={:#x} type={:#x} ops={:#x} (rva={:#x}) ctrl={:#x} flags f0={:#x} f4={:#x} f8={:#x} fc={:#x} d8={:#x} e0={:#x} problem: code={} status={:#x} line={} text={:#x}",
                                n, node, parent, ty, ops, ops.wrapping_sub(kbase), ctrl, f_f0, f_f4, f_f8, f_fc, f_d8, f_e0, prob_code, prob_status, prob_line, prob_text);
                            if parent == node { break; }
                            node = parent;
                            n += 1;
                        }
                    }
                    // Dump IOMMU controller list head: kbase+0xe03000+0xd90.
                    {
                        let rd64 = |cpu: &mut Aarch64, bus: &mut Bus, a: u64| -> Option<u64> {
                            Some(rd32(cpu, bus, a)? as u64 | ((rd32(cpu, bus, a + 4)? as u64) << 32))
                        };
                        let head = kbase + 0xe03000 + 0xd90;
                        let mut node = rd64(self, bus, head).unwrap_or(0);
                        let mut n = 0;
                        while n < 8 && node != 0 && node != head && pc_is_kernel(node) {
                            let next = rd64(self, bus, node).unwrap_or(0);
                            let mut f = Vec::new();
                            for off in [0x8u64, 0x10, 0x18, 0x20, 0x28, 0x30, 0x38, 0x40, 0x48, 0x50, 0x58, 0x60, 0x160, 0x188, 0x1b0, 0x200, 0x218, 0x240] {
                                f.push(rd64(self, bus, node + off).unwrap_or(0));
                            }
                            eprintln!("[iommu-ctrl] #{} node={:#x} next={:#x} fields={:x?}", n, node, next, f);
                            // also dump the vtable at +0x38 (ops) up to 24 pointers
                            let ops = f[6];
                            if pc_is_kernel(ops) {
                                let mut v = Vec::new();
                                for i in 0..24u64 {
                                    v.push(rd64(self, bus, ops + i * 8).unwrap_or(0).wrapping_sub(kbase));
                                }
                                eprintln!("[iommu-ops] #{} ops={:#x} rvas={:x?}", n, ops, v);
                            }
                            if next == node { break; }
                            node = next;
                            n += 1;
                        }
                    }
                    eprintln!("[bugcheck-regs] x19={:#x} x20={:#x} x21={:#x} x22={:#x} x23={:#x} x24={:#x} x25={:#x} x26={:#x} x27={:#x} x28={:#x}",
                        self.x[19], self.x[20], self.x[21], self.x[22], self.x[23], self.x[24], self.x[25], self.x[26], self.x[27], self.x[28]);
                    let mut fp = self.x[29];
                    for f in 0..16 {
                        if !pc_is_kernel(fp) || fp & 7 != 0 { break; }
                        let p_lo = rd32(self, bus, fp);
                        let p_hi = rd32(self, bus, fp + 4);
                        let l_lo = rd32(self, bus, fp + 8);
                        let l_hi = rd32(self, bus, fp + 12);
                        let (Some(plo), Some(phi), Some(llo), Some(lhi)) = (p_lo, p_hi, l_lo, l_hi) else { break };
                        let prev = (plo as u64) | ((phi as u64) << 32);
                        let lr = (llo as u64) | ((lhi as u64) << 32);
                        eprintln!("[bugcheck-bt] f{} fp={:#x} lr={:#x} (rva={:#x})", f, fp, lr, lr.wrapping_sub(kbase));
                        if prev <= fp || !pc_is_kernel(prev) { break; }
                        fp = prev;
                    }
                }
                if crate::envcfg::flag("EHYP_ARM_BUGCHECK_TRACE") {
                    let m = ec as u64;
                    let _ = m;
                    let ra = self.x[30];
                    // Heuristic: kernel VA with low 20 bits near 0x5c000..0x5d000 (KeBugCheck area)
                    if ra >= 0xffff_0000_0000_0000 && ((ra & 0xfff_ffff) >= 0x5b000 && (ra & 0xfff_ffff) < 0x5d000) {
                        eprintln!("[bugcheck-trace] exc_n={} ec={:#x} pc={:#x} x0={:#x} x1={:#x} x2={:#x} x3={:#x} x4={:#x} x30={:#x}",
                            exc_n, ec, self.pc, self.x[0], self.x[1], self.x[2], self.x[3], self.x[4], self.x[30]);
                    }
                }
                if crate::envcfg::flag("EHYP_ARM_EXC_TRACE") && (exc_n < 40 || exc_n % 100000 == 0) {
                    eprintln!("[arm-exc] EL{} ec={:#x} iss={:#x} far={:?} pc={:#x} insn={:08x} x0={:#x} x1={:#x} x2={:#x} x3={:#x} sp={:#x} x30={:#x} vbar={:#x}", self.el, ec, iss, far, self.pc, self.last_insn, self.x[0], self.x[1], self.x[2], self.x[3], self.sp, self.x[30], self.sysreg(SYS_VBAR_EL1));
                    eprintln!("[arm-exc] sctlr={:#x} tcr={:#x} ttbr0={:#x} ttbr1={:#x} mair={:#x} tsz0={} tsz1={}", self.sctlr, self.tcr, self.ttbr0, self.ttbr1, self.sysreg(SYS_MAIR_EL1), self.tcr & 63, (self.tcr >> 16) & 63);
                    if let Some(va) = far {
                        // Manual page-table walk dump for the faulting VA (diagnostic).
                        let hi = (va >> 55) & 1 == 1;
                        let tcr = self.tcr;
                        let (tsz, ttbr) = if hi { ((tcr >> 16) & 63, self.ttbr1) } else { (tcr & 63, self.ttbr0) };
                        let iasize = 64 - tsz.clamp(16, 39) as u32;
                        let start: u32 = match iasize { ..=30 => 2, 31..=39 => 1, _ => 0 };
                        let canon = if hi { va | (0xffu64 << 56) } else { va & 0x00ff_ffff_ffff_ffff };
                        let mut table = ttbr & 0x0000_ffff_ffff_f000;
                        let mut lv = start;
                        while lv <= 3 {
                            let shift = 12 + 9 * (3 - lv);
                            let idx = (canon >> shift) & 0x1ff;
                            let addr = table + idx * 8;
                            let desc = bus.read(addr, 8).unwrap_or(0);
                            eprintln!("[arm-exc] walk L{} idx={:#x} addr={:#x} desc={:#x} table={}", lv, idx, addr, desc, table);
                            if desc & 3 == 3 && lv < 3 {
                                table = desc & 0x0000_ffff_ffff_f000;
                                lv += 1;
                            } else {
                                break;
                            }
                        }
                    }
                    let mut extra = String::new();
                    for r in 4..30 { extra.push_str(&format!(" x{}={:#x}", r, self.x[r])); }
                    eprintln!("[arm-exc] {} lr={:#x} elr={:#x} esr={:#x} far_reg={:#x}", extra, self.x[30], self.sysreg(SYS_ELR_EL1), self.sysreg(SYS_ESR_EL1), self.sysreg(SYS_FAR_EL1));
                    if let Some(src) = far { let _ = src; }
                    // dump the source buffer (x1) for diagnostics: 8 words
                    let src = self.x[1];
                    let mut w = [0u32; 8];
                    for i in 0..8 { if let Ok(v) = bus.read(src + (i*4) as u64, 4) { w[i] = v as u32; } }
                    eprintln!("[arm-exc] mem @x1={:#x}: {:08x?}", src, w);
                    let mut w2 = [0u32; 8];
                    for i in 0..8 { if let Ok(v) = bus.read(src.wrapping_sub(0x20) + (i*4) as u64, 4) { w2[i] = v as u32; } }
                    eprintln!("[arm-exc] mem @x1-0x20={:#x}: {:08x?}", src.wrapping_sub(0x20), w2);
                    if let Some(list) = crate::envcfg::get("EHYP_ARM_EXC_DUMP_ADDR") {
                        for tok in list.split(',') {
                            let t = tok.trim().trim_start_matches("0x");
                            if let Ok(a) = u64::from_str_radix(t, 16) {
                                let mut q = [0u64; 16];
                                for i in 0..16 { let mut b = [0u8; 8]; let mut ok = true; for k in 0..8 { match bus.read(a + (i*8+k) as u64, 1) { Ok(v) => b[k] = v as u8, Err(_) => { ok = false; break; } } } if ok { q[i] = u64::from_le_bytes(b); } }
                                eprintln!("[arm-exc] dump @{:#x}: {:016x?}", a, q);
                            }
                        }
                    }
                    for (nm, a) in [("x30", self.x[30]), ("x30-0x40", self.x[30].wrapping_sub(0x40))] {
                        let mut ww = [0u32; 16];
                        for i in 0..16 { if let Ok(v) = bus.read(a + (i*4) as u64, 4) { ww[i] = v as u32; } }
                        eprintln!("[arm-exc] code @{}={:#x}: {:08x?}", nm, a, ww);
                    }
                    // walk the x29 frame chain
                    let mut fp = self.x[29];
                    for _ in 0..10 {
                        if fp == 0 { break; }
                        let mut b = [0u8; 16];
                        let mut ok = true;
                        for k in 0..16usize { match bus.read(fp.wrapping_add(k as u64), 1) { Ok(v) => b[k] = v as u8, Err(_) => { ok = false; break; } } }
                        if !ok { break; }
                        let prev = u64::from_le_bytes([b[0],b[1],b[2],b[3],b[4],b[5],b[6],b[7]]);
                        let ret = u64::from_le_bytes([b[8],b[9],b[10],b[11],b[12],b[13],b[14],b[15]]);
                        eprintln!("[arm-exc] frame fp={:#x} prev={:#x} ret={:#x} (va_ret={:#x})", fp, prev, ret, ret.wrapping_sub(0xae360830));
                        if prev <= fp { break; }
                        fp = prev;
                    }
                    if let Some(q) = PC_RING.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
                        let v: Vec<String> = q.iter().rev().take(48).rev().map(|(pc, x30, x0, x1, x2, x3)| format!("{:#x}:{:#x}:{:#x}:{:#x}:{:#x}:{:#x}", pc, x30, x0, x1, x2, x3)).collect();
                        eprintln!("[arm-exc] ring {}", v.join(" "));
                    }
                }
                let ret = if next { self.pc.wrapping_add(4) } else { self.pc };
                self.exception(ec, iss, far, ret);
                Ok(())
            }
        }
    }

    /// Invalidate every cached translation (used when a remote CPU broadcasts TLBI).
    pub fn flush_tlb(&mut self) {
        self.flush_tlb_impl();
    }

    /// Drop all compiled translation blocks and the per-page code map (x86-64 JIT cache).
    #[cfg(unix)]
    pub(super) fn clear_tbs(&mut self) {
        self.tbs.clear();
        self.code_map.clear();
    }

    /// If the CPU is about to write guest RAM at `pa` that belongs to a page with compiled
    /// code, drop the JIT cache (self-modifying code).
    #[cfg(unix)]
    #[inline]
    pub(super) fn check_code_write(&mut self, bus: &Bus, pa: u64) {
        if self.code_map.is_empty() {
            return;
        }
        let off = pa.wrapping_sub(bus.ram_base());
        let idx = (off >> 12) as usize;
        if idx < self.code_map.len() && self.code_map[idx] != 0 {
            self.clear_tbs();
        }
    }

    /// Fetch the instruction word at `pc` for translation without changing `self.pc`.
    pub(super) fn code_word(&mut self, bus: &mut Bus, pc: u64) -> Option<u32> {
        let pa = self.translate(bus, pc, mmu::Access::Fetch, false).ok()?;
        bus.read(pa, 4).ok().map(|w| w as u32)
    }

    /// Physical page number backing the code at `pc` (used to tag translation blocks).
    pub(super) fn code_page(&mut self, bus: &mut Bus, pc: u64) -> Option<u64> {
        self.translate(bus, pc & !0xfff, mmu::Access::Fetch, false).ok().map(|pa| pa >> 12)
    }

    pub fn new(id: usize) -> Self {
        let tlb = vec![TlbEntry::default(); mmu::TLB_SIZE];
        let tlb_ptr = tlb.as_ptr() as usize;
        Aarch64 {
            x: [0; 31],
            sp: 0,
            pc: 0,
            n: 0,
            z: 0,
            c: 0,
            v: 0,
            el: 1,
            spsel: true,
            daif: 0xf,
            sp_other: 0,
            excl: None,
            sysregs: Box::new([0u64; 0x8000]),
            sctlr: 0x30d0_0800, // RES1 bits
            tcr: 0,
            ttbr0: 0,
            ttbr1: 0,
            asid: 0,
            tlb,
            tlb_ptr,
            tlb_gen: 1,
            #[cfg(unix)]
            tbs: std::collections::HashMap::new(),
            code_map: Vec::new(),
            fetch_vpn: 0,
            fetch_ptr: 0,
            fetch_el: 0,
            unpriv: false,
            timer: [(0, 0); 2],
            timer_deadline: u64::MAX,
            cntkctl: 0,
            fpcr: 0,
            fpsr: 0,
            vr: [0; 32],
            log_undef: crate::envcfg::get("RUVM_LOG_UNDEF").is_some(),
            last_insn: 0,
            id,
            recheck: false,
            #[cfg(unix)]
            jit_stop: None,
            jit_forced: None,
        }
    }

    /// General register `r` (31 reads as zero).
    pub fn reg(&self, r: usize) -> u64 {
        if r < 31 { self.x[r] } else { 0 }
    }

    /// Stack pointer register (`SP`), i.e. the currently selected bank.
    pub fn sp(&self) -> u64 {
        self.sp
    }
    /// Diagnostic: read a small word from guest virtual address `va` using the current EL1
    /// translation (for sampling code at kernel VAs that the dumper cannot reach physically).
    pub fn debug_read_va(&mut self, bus: &mut Bus, va: u64) -> Option<u32> {
        let pa = self.translate(bus, va & !3, super::cpu::mmu::Access::Read, false).ok()?;
        bus.read(pa, 4).ok().map(|v| v as u32)
    }
    pub fn set_sp(&mut self, v: u64) {
        self.sp = v;
    }
    /// Restore PSTATE bits (NZCV / DAIF / EL / SPSel) from an SPSR-shaped value.
    pub fn set_pstate(&mut self, v: u64) {
        self.set_flags((v >> 31 & 1 == 1, v >> 30 & 1 == 1, v >> 29 & 1 == 1, v >> 28 & 1 == 1));
        self.daif = (v >> 6) as u32 & 0xf;
        self.set_mode(((v >> 2) & 3).min(1) as u32, v & 1 == 1);
    }
    pub fn set_reg(&mut self, r: usize, v: u64) {
        if r < 31 {
            self.x[r] = v;
        }
    }

    #[inline(always)]
    fn rz(&self, r: usize) -> u64 {
        if r == 31 { 0 } else { self.x[r] }
    }
    #[inline(always)]
    fn rs(&self, r: usize) -> u64 {
        if r == 31 { self.sp } else { self.x[r] }
    }
    #[inline(always)]
    fn wz(&mut self, r: usize, v: u64, sf: bool) {
        if r != 31 {
            self.x[r] = if sf { v } else { v as u32 as u64 };
        }
    }
    #[inline(always)]
    fn ws(&mut self, r: usize, v: u64, sf: bool) {
        let v = if sf { v } else { v as u32 as u64 };
        if r == 31 { self.sp = v } else { self.x[r] = v }
    }

    #[inline(always)]
    fn set_flags(&mut self, f: (bool, bool, bool, bool)) {
        self.n = f.0 as u8;
        self.z = f.1 as u8;
        self.c = f.2 as u8;
        self.v = f.3 as u8;
    }

    #[inline(always)]
    fn nzcv(&self) -> u64 {
        ((self.n as u64) << 31) | ((self.z as u64) << 30) | ((self.c as u64) << 29) | ((self.v as u64) << 28)
    }

    #[inline(always)]
    fn cond(&self, c: u32) -> bool {
        let r = match c >> 1 {
            0 => self.z != 0,
            1 => self.c != 0,
            2 => self.n != 0,
            3 => self.v != 0,
            4 => self.c != 0 && self.z == 0,
            5 => self.n == self.v,
            6 => self.n == self.v && self.z == 0,
            _ => true,
        };
        if c & 1 == 1 && c != 15 { !r } else { r }
    }

    /// DFSC 0x10 = synchronous external abort; bit 6 (WnR) marks writes.
    fn abort(&self, addr: u64, write: bool) -> Ex {
        Ex::sync(EC_DABORT_LOWER, 0x10 | (write as u32) << 6, Some(addr), false)
    }
    /// Recompute timer interrupt lines (PPI 30 = physical, PPI 27 = virtual) and the
    /// next time anything about them changes.
    fn update_timers(&mut self, bus: &mut Bus) {
        let now = bus.clint.mtime;
        let mut deadline = u64::MAX;
        for (k, ppi) in [30u32, 27].into_iter().enumerate() {
            let (ctl, cval) = self.timer[k];
            let enabled = ctl & 1 == 1;
            let met = now >= cval;
            let line = enabled && ctl & 2 == 0 && met;
            if crate::envcfg::flag("EHYP_ARM_IRQ_TRACE") {
                let was = bus.gic.irq_line[self.id];
                if line && self.pc >= 0xffff_0000_0000_0000 {
                    static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
                    let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if n < 120 {
                        eprintln!("[irq-tr] timer line ppi={} ctl={:#x} cval={:#x} now={:#x} pc={:#x} daif={:#x} irq_line={} gic_en={:#x} igrpen={:#x} dctl={:#x}",
                            ppi, ctl, cval, now, self.pc, self.daif, was, bus.gic.cpu_enable_bits(self.id), bus.gic.icc_igrpen1_bits(self.id), bus.gic.d_ctl_v3_bits());
                    }
                }
            }
            bus.gic.set_ppi(self.id, ppi, line);
            if enabled && !met {
                deadline = deadline.min(cval);
            }
        }
        self.timer_deadline = deadline;
    }

    fn timer_ctl(&self, k: usize, now: u64) -> u64 {
        let (ctl, cval) = self.timer[k];
        (ctl & 3) | ((ctl & 1 == 1 && now >= cval) as u64) << 2
    }

    fn sysreg_read(&mut self, bus: &mut Bus, key: u32) -> u64 {
        let now = bus.clint.mtime;
        if let Some(v) = id_reg(key) {
            // ID_AA64PFR0_EL1.GIC (bits 27:24): 1 = GICv3 system register interface implemented.
            // EDK2's ArmHasGicSystemRegisters() reads this field to choose the GICv3 driver vs
            // the GICv2 MMIO path; Linux also checks it for GICv3.
            if key == sr(3, 0, 0, 4, 0) && bus.gic.is_v3() {
                return v | (1 << 24);
            }
            return v;
        }
        // GICv3 CPU-interface system registers (ICC_*_EL1).
        {
            const fn icc(op0: u32, op1: u32, crn: u32, crm: u32, op2: u32) -> u32 {
                (op0 - 2) << 14 | op1 << 11 | crn << 7 | crm << 3 | op2
            }
            const IAR1: u32 = icc(3, 0, 12, 12, 0);
            const SRE: u32 = icc(3, 0, 12, 12, 5);
            const CTLR: u32 = icc(3, 0, 12, 12, 4);
            const PMR: u32 = icc(3, 0, 4, 6, 0);
            const BPR1: u32 = icc(3, 0, 12, 12, 3);
            const IGRPEN1: u32 = icc(3, 0, 12, 12, 7);
            const HPPIR1: u32 = icc(3, 0, 12, 12, 2);
            if crate::envcfg::flag("EHYP_ARM_ICC_TRACE") && crate::envcfg::get("EHYP_ARM_ICC_TRACE").is_some() && self.pc >= 0xffff_0000_0000_0000 {
                let kk = key;
                if kk == IAR1 || kk == SRE || kk == CTLR || kk == PMR || kk == BPR1 || kk == IGRPEN1 || kk == HPPIR1 {
                    static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
                    let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if n < 200 { eprintln!("[icc-tr] RD key={:#x} pc={:#x}", kk, self.pc); }
                }
            }
            if key == IAR1 {
                if let Some(v) = bus.gic.icc_iar1(self.id) {
                    return v;
                }
            } else if let Some(v) = bus.gic.icc_read(self.id, key) {
                return v;
            }
        }
        match key {
            SYS_NZCV => self.nzcv(),
            SYS_DAIF => (self.daif as u64) << 6,
            SYS_CURRENT_EL => (self.el as u64) << 2,
            SYS_SPSEL => self.spsel as u64,
            SYS_SP_EL0 => self.sp_el0(),
            SYS_MIDR_EL1 => 0x411f_d073, // Cortex-A57 r1p3
            SYS_MPIDR_EL1 => 0x8000_0000 | self.id as u64,
            SYS_REVIDR_EL1 => 0,
            SYS_CTR_EL0 => 0x8444_c004,
            SYS_DCZID_EL0 => 4, // DC ZVA allowed, 64-byte blocks
            // Minimal cache description (L1 I+D present; LoUU=LoC=0) so guests that enumerate
            // caches via CLIDR/CCSIDR (Windows cache-maintenance loops) do not spin on CLIDR=0.
            SYS_CLIDR_EL1 => 0x0200_0003,
            SYS_CNTFRQ_EL0 => Clint::FREQ,
            SYS_CNTPCT_EL0 | SYS_CNTVCT_EL0 | SYS_PMCCNTR_EL0 => now,
            SYS_PMCR_EL0 => self.sysreg(key) | 0x4100_0000, // N=1 (64-bit), version 1
            SYS_CNTP_CTL => self.timer_ctl(0, now),
            SYS_CNTV_CTL => self.timer_ctl(1, now),
            SYS_CNTP_CVAL => self.timer[0].1,
            SYS_CNTV_CVAL => self.timer[1].1,
            SYS_CNTP_TVAL => self.timer[0].1.wrapping_sub(now) as u32 as u64,
            SYS_CNTV_TVAL => self.timer[1].1.wrapping_sub(now) as u32 as u64,
            sr if sr == sr_cntkctl() => self.cntkctl,
            SYS_SCTLR_EL1 => self.sctlr,
            SYS_TTBR0_EL1 => self.ttbr0,
            SYS_TTBR1_EL1 => self.ttbr1,
            SYS_TCR_EL1 => self.tcr,
            SYS_FPCR => self.fpcr as u64,
            SYS_FPSR => self.fpsr as u64,
            _ => {
                self.sysreg(key)
            }
        }
    }

    fn sysreg_write(&mut self, bus: &mut Bus, key: u32, v: u64) {
        self.recheck = true;
        let now = bus.clint.mtime;
        // GICv3 CPU-interface system registers (ICC_*_EL1): dispatches to the GIC model.
        {
            const fn icc(op0: u32, op1: u32, crn: u32, crm: u32, op2: u32) -> u32 {
                (op0 - 2) << 14 | op1 << 11 | crn << 7 | crm << 3 | op2
            }
            const ICC_KEYS: [u32; 10] = [
                icc(3, 0, 12, 12, 5), // SRE
                icc(3, 0, 12, 12, 4), // CTLR
                icc(3, 0, 4, 6, 0),   // PMR
                icc(3, 0, 12, 12, 3), // BPR1
                icc(3, 0, 12, 12, 7), // IGRPEN1
                icc(3, 0, 12, 12, 1), // EOIR1
                icc(3, 0, 12, 11, 1), // DIR
                icc(3, 0, 12, 11, 5), // SGI1R
                icc(3, 0, 12, 11, 6), // ASGI1R
                icc(3, 4, 12, 9, 5),  // ICC_SRE_EL2
            ];
            if crate::envcfg::flag("EHYP_ARM_ICC_TRACE") && ICC_KEYS.contains(&key) && self.pc >= 0xffff_0000_0000_0000 {
                static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
                let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if n < 200 { eprintln!("[icc-tr] WR key={:#x} val={:#x} pc={:#x} daif={:#x}", key, v, self.pc, self.daif); }
            }
            if ICC_KEYS.contains(&key) {
                if bus.gic.icc_write(self.id, key, v) {
                    return;
                }
            }
        }
        match key {
            SYS_NZCV => self.set_flags((v >> 31 & 1 == 1, v >> 30 & 1 == 1, v >> 29 & 1 == 1, v >> 28 & 1 == 1)),
            SYS_DAIF => self.daif = (v >> 6) as u32 & 0xf,
            SYS_SPSEL => self.set_mode(self.el, v & 1 == 1),
            SYS_SP_EL0 => self.set_sp_el0(v),
            SYS_CURRENT_EL | SYS_MIDR_EL1 | SYS_MPIDR_EL1 | SYS_CNTPCT_EL0 | SYS_CNTVCT_EL0 => {}
            SYS_CNTP_CTL | SYS_CNTV_CTL => {
                let k = (key == SYS_CNTV_CTL) as usize;
                self.timer[k].0 = v & 3;
                if crate::envcfg::flag("EHYP_ARM_IRQ_TRACE") && self.pc >= 0xffff_0000_0000_0000 {
                    static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
                    let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if n < 120 { eprintln!("[irq-tr] WR {}_CTL={:#x} pc={:#x} now={:#x} daif={:#x}", if k==0 {"CNTP"} else {"CNTV"}, v, self.pc, bus.clint.mtime, self.daif); }
                }
                self.update_timers(bus);
            }
            SYS_CNTP_CVAL | SYS_CNTV_CVAL => {
                self.timer[(key == SYS_CNTV_CVAL) as usize].1 = v;
                self.update_timers(bus);
            }
            SYS_CNTP_TVAL | SYS_CNTV_TVAL => {
                self.timer[(key == SYS_CNTV_TVAL) as usize].1 = now.wrapping_add(v as u32 as i32 as i64 as u64);
                self.update_timers(bus);
            }
            sr if sr == sr_cntkctl() => self.cntkctl = v,
            SYS_SCTLR_EL1 => {
                self.sctlr = v;
                self.flush_tlb_impl();
            }
            SYS_TCR_EL1 => {
                // Windows winload writes TCR_EL1=0x580110011 (IRGN0=ORGN0=0, non-cacheable table
                // walks) before it maps physical pages; it then requires UC (EFI_MEMORY_UC) free
                // memory and fails with 0xc0000017 because AAVMF's Conventional memory is WB.
                // The TCG MMU does not model cacheability (IRGN0/ORGN0) at all, so force the
                // IRGN0/ORGN0 bits (0x500) on whenever winload writes this exact value: winload then
                // picks WB (attr 8) and the boot continues past the Recovery screen.
                // Diagnostic override: EHYP_ARM_FORCE_TCR=orig:new (hex).
                let v = if let Some(spec) = crate::envcfg::get("EHYP_ARM_FORCE_TCR") {
                    let mut it = spec.split(':');
                    let orig = it.next().and_then(|x| u64::from_str_radix(x.trim().trim_start_matches("0x"), 16).ok());
                    let newv = it.next().and_then(|x| u64::from_str_radix(x.trim().trim_start_matches("0x"), 16).ok());
                    match (orig, newv) { (Some(o), Some(n)) if v == o => n, _ => v }
                } else if v == 0x580110011 {
                    0x580110511
                } else { v };
                self.tcr = v;
                if crate::envcfg::flag("EHYP_ARM_TCR_TRACE") {
                    eprintln!("[arm-tcr] tcr={:#x} pc={:#x} x8={:#x} el={}", v, self.pc, self.x[8], self.el);
                }
                self.update_asid();
                self.flush_tlb_impl();
            }
            SYS_TTBR0_EL1 => {
                self.ttbr0 = v;
                self.update_asid();
            }
            SYS_TTBR1_EL1 => {
                self.ttbr1 = v;
                self.update_asid();
            }
            // Diagnostic: EHYP_ARM_FORCE_MAIR=0x... replaces every MAIR_EL1 write (probe whether
            // winload's (MAIR & 0x500)==0x500 WB/UC branch is the 0xc0000017 trigger).
            k if k == SYS_MAIR_EL1 => {
                if let Some(f) = crate::envcfg::get("EHYP_ARM_FORCE_MAIR")
                    .and_then(|s| u64::from_str_radix(s.trim().trim_start_matches("0x"), 16).ok())
                {
                    self.set_sysreg(k, f);
                } else {
                    self.set_sysreg(k, v);
                }
            }
            SYS_FPCR => self.fpcr = v as u32 & 0x07ff_9f00,
            SYS_FPSR => self.fpsr = v as u32 & 0xf800_009f,
            _ => {
                self.set_sysreg(key, v);
            }
        }
    }

    /// SYS instruction (DC / IC / TLBI / AT): cache maintenance is a no-op (the emulated
    /// memory is always coherent); TLB maintenance flushes the TLB.
    fn sys_insn(&mut self, bus: &mut Bus, i: u32) -> Result<(), Ex> {
        let (op1, crn, crm, op2, rt) = ((i >> 16) & 7, (i >> 12) & 15, (i >> 8) & 15, (i >> 5) & 7, (i & 31) as usize);
        match (op1, crn, crm, op2) {
            (3, 7, 4, 1) => {
                let a = self.rz(rt);
                self.dc_zva(bus, a)?;
            }
            // CCSIDR_EL1 (op1=3, CRn=0, CRm=0, op2=0) and CSSELR_EL1 (op1=3, CRn=0, CRm=0, op2=2):
            // report a synthetic 32 KiB 4-way 64-byte-line L1 (both I and D identical).
            (3, 0, 0, 0) => {
                // LineSize=6 (64B), Associativity=3 (4-way), NumSets=127 (32KiB)
                self.wz(rt, 0x701_fe01a, true);
            }
            (3, 0, 0, 2) => self.wz(rt, 0, true),
            (_, 8, _, _) | (_, 7, 5, _) | (_, 7, 1, _) => {
                if crn == 8 {
                    // TLBI: flush this CPU and (inner-shareable broadcast) every other CPU
                    self.flush_tlb_impl();
                    for o in 0..bus.ncpus {
                        if o != self.id {
                            bus.ctl[o].flush_tlb = true;
                        }
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// `decode_bitmasks` through a small direct-mapped cache (logical immediates and
    /// bitfield moves decode the same few patterns over and over).
    #[inline(always)]
    fn cached_bitmasks(&mut self, n: u32, imms: u32, immr: u32, immediate: bool, datasize: u32) -> Option<(u64, u64)> {
        bitmasks_cached(n, imms, immr, immediate, datasize)
    }

    fn undef(&self, _i: u32) -> Ex {
        Ex::sync(EC_UNKNOWN, 0, None, false)
    }

    /// SPSR value describing the current PSTATE.
    pub fn pstate(&self) -> u64 {
        self.nzcv() | (self.daif as u64) << 6 | (self.el as u64) << 2 | self.spsel as u64
    }

    /// Which SP is in use for (el, spsel): true = SP_EL1.
    fn uses_sp1(el: u32, spsel: bool) -> bool {
        el == 1 && spsel
    }

    /// Change EL / SPSel, swapping the banked stack pointers as needed.
    fn set_mode(&mut self, el: u32, spsel: bool) {
        if Self::uses_sp1(self.el, self.spsel) != Self::uses_sp1(el, spsel) {
            std::mem::swap(&mut self.sp, &mut self.sp_other);
        }
        self.el = el;
        self.spsel = spsel;
    }

    fn sp_el0(&self) -> u64 {
        if Self::uses_sp1(self.el, self.spsel) { self.sp_other } else { self.sp }
    }

    fn set_sp_el0(&mut self, v: u64) {
        if Self::uses_sp1(self.el, self.spsel) { self.sp_other = v } else { self.sp = v }
    }

    #[inline(always)]
    fn sysreg(&self, key: u32) -> u64 {
        self.sysregs[(key as usize) & 0x7fff]
    }
    #[inline(always)]
    fn set_sysreg(&mut self, key: u32, v: u64) {
        self.sysregs[(key as usize) & 0x7fff] = v;
    }

    /// Take an IRQ exception to EL1 (the return address is the interrupted instruction).
    fn irq_exception(&mut self) {
        let offset = match (self.el, self.spsel) {
            (1, false) => 0x080,
            (1, true) => 0x280,
            _ => 0x480,
        };
        self.set_sysreg(SYS_SPSR_EL1, self.pstate());
        self.set_sysreg(SYS_ELR_EL1, self.pc);
        self.excl = None;
        self.daif = 0xf;
        self.set_mode(1, true);
        self.pc = self.sysreg(SYS_VBAR_EL1).wrapping_add(offset);
    }

    /// Take a synchronous exception to EL1.
    fn exception(&mut self, ec: u32, iss: u32, far: Option<u64>, ret: u64) {
        // aborts taken from EL1 use the "same EL" class (lower-EL class + 1)
        let ec = if (ec == EC_IABORT_LOWER || ec == EC_DABORT_LOWER) && self.el == 1 { ec + 1 } else { ec };
        let offset = match (self.el, self.spsel) {
            (1, false) => 0x000,
            (1, true) => 0x200,
            _ => 0x400,
        };
        self.set_sysreg(SYS_SPSR_EL1, self.pstate());
        self.set_sysreg(SYS_ELR_EL1, ret);
        self.set_sysreg(SYS_ESR_EL1, (ec as u64) << 26 | 1 << 25 | iss as u64);
        if let Some(a) = far {
            self.set_sysreg(SYS_FAR_EL1, a);
        }
        self.excl = None;
        self.daif = 0xf;
        self.set_mode(1, true);
        self.pc = self.sysreg(SYS_VBAR_EL1).wrapping_add(offset);
    }

    #[allow(clippy::too_many_arguments)]
    #[inline(always)]
    fn addsub(&mut self, rd: usize, a: u64, b: u64, sub: bool, s: bool, sf: bool, rd_sp: bool) {
        let (res, fl) = if sub { awc(a, !b, true, sf) } else { awc(a, b, false, sf) };
        if s {
            self.set_flags(fl);
        }
        if rd_sp { self.ws(rd, res, sf) } else { self.wz(rd, res, sf) }
    }

    /// Single-register load/store; `opc`/`size` come from the instruction word.
    #[inline(always)]
    fn ldst(&mut self, bus: &mut Bus, i: u32, addr: u64) -> Result<(), Ex> {
        let size = i >> 30;
        let opc = (i >> 22) & 3;
        let rt = (i & 31) as usize;
        let n = 1usize << size;
        match opc {
            0 => {
                let v = self.rz(rt);
                self.wr(bus, addr, n, v)
            }
            1 => {
                let v = self.rd(bus, addr, n)?;
                self.wz(rt, v, true);
                Ok(())
            }
            2 if size == 3 => Ok(()), // PRFM
            2 => {
                let v = sext(self.rd(bus, addr, n)?, n as u32 * 8);
                self.wz(rt, v, true);
                Ok(())
            }
            _ if size < 2 => {
                let v = sext(self.rd(bus, addr, n)?, n as u32 * 8);
                self.wz(rt, v, false);
                Ok(())
            }
            _ => Err(self.undef(i)),
        }
    }

    /// LDXR/STXR (+acquire/release forms), LDXP/STXP, LDAR/STLR, CAS.
    fn exclusive(&mut self, bus: &mut Bus, i: u32) -> Result<(), Ex> {
        let n = 1usize << (i >> 30);
        let (o2, l, o1) = ((i >> 23) & 1, (i >> 22) & 1, (i >> 21) & 1);
        let rs = ((i >> 16) & 31) as usize;
        let rt2 = ((i >> 10) & 31) as usize;
        let rt = (i & 31) as usize;
        let addr = self.rs(((i >> 5) & 31) as usize);
        let mask = if n == 8 { !0 } else { (1u64 << (8 * n)) - 1 };
        match (o2, o1, l) {
            (0, 0, 1) => {
                // LDXR / LDAXR
                let v = self.rd(bus, addr, n)?;
                self.excl = Some((addr, n));
                self.wz(rt, v, true);
            }
            (0, 0, 0) => {
                // STXR / STLXR: Ws = 0 on success
                let ok = self.excl == Some((addr, n));
                if ok {
                    self.wr(bus, addr, n, self.rz(rt))?;
                }
                self.excl = None;
                self.wz(rs, !ok as u64, false);
            }
            (0, 1, _) if n >= 4 => {
                // LDXP / STXP (and acquire/release forms)
                if l == 1 {
                    let v1 = self.rd(bus, addr, n)?;
                    let v2 = self.rd(bus, addr.wrapping_add(n as u64), n)?;
                    self.excl = Some((addr, 2 * n));
                    self.wz(rt, v1, true);
                    self.wz(rt2, v2, true);
                } else {
                    let ok = self.excl == Some((addr, 2 * n));
                    if ok {
                        self.wr(bus, addr, n, self.rz(rt))?;
                        self.wr(bus, addr.wrapping_add(n as u64), n, self.rz(rt2))?;
                    }
                    self.excl = None;
                    self.wz(rs, !ok as u64, false);
                }
            }
            (0, 1, _) if n < 4 && rt2 == 31 => {
                // CASP / CASPA / CASPL / CASPAL: compare-and-swap pair of 32- or 64-bit values
                let eb = 4usize << ((i >> 30) & 1);
                if rs & 1 == 1 || rt & 1 == 1 {
                    return Err(self.undef(i));
                }
                let wide = eb == 8;
                let m = if wide { !0u64 } else { 0xffff_ffff };
                let (o1, o2) = (self.rd(bus, addr, eb)?, self.rd(bus, addr.wrapping_add(eb as u64), eb)?);
                let (c1, c2) = (self.rz(rs) & m, self.rz((rs + 1) & 31) & m);
                if o1 == c1 && o2 == c2 {
                    let (n1, n2) = (self.rz(rt), self.rz((rt + 1) & 31));
                    self.wr(bus, addr, eb, n1)?;
                    self.wr(bus, addr.wrapping_add(eb as u64), eb, n2)?;
                }
                self.wz(rs, o1, wide);
                self.wz((rs + 1) & 31, o2, wide);
            }
            (1, 0, 1) => {
                // LDAR / LDLAR
                let v = self.rd(bus, addr, n)?;
                self.wz(rt, v, true);
            }
            (1, 0, 0) => self.wr(bus, addr, n, self.rz(rt))?, // STLR / STLLR
            (1, 1, _) if rt2 == 31 => {
                // CAS / CASA / CASL / CASAL
                let old = self.rd(bus, addr, n)?;
                if old == self.rz(rs) & mask {
                    self.wr(bus, addr, n, self.rz(rt))?;
                }
                self.wz(rs, old, true);
            }
            _ => return Err(self.undef(i)),
        }
        Ok(())
    }

    /// LSE: LDADD LDCLR LDEOR LDSET LDSMAX LDSMIN LDUMAX LDUMIN SWP (all ordering
    /// variants; ST* aliases have Rt = XZR), plus LDAPR.
    fn atomic(&mut self, bus: &mut Bus, i: u32) -> Result<(), Ex> {
        let n = 1usize << (i >> 30);
        let rs = ((i >> 16) & 31) as usize;
        let rt = (i & 31) as usize;
        let (o3, opc) = ((i >> 15) & 1, (i >> 12) & 7);
        let addr = self.rs(((i >> 5) & 31) as usize);
        // LSE "ST*" forms (STADD/STCLR/STSET/STSMAX/...): A=1, R=0, and Rt == 31 (31 encodes
        // "no result register"). They store the new value without returning the old one.
        let is_store = o3 == 0 && rt == 31;
        if o3 == 1 && opc == 4 {
            let v = self.rd(bus, addr, n)?; // LDAPR
            self.wz(rt, v, true);
            return Ok(());
        }
        if o3 == 1 && opc != 0 {
            return Err(self.undef(i));
        }
        let bits = 8 * n as u32;
        let mask = if n == 8 { !0 } else { (1u64 << bits) - 1 };
        let old = self.rd(bus, addr, n)?;
        let src = self.rz(rs) & mask;
        let sx = |v: u64| sext(v, bits) as i64;
        let new = if o3 == 1 {
            src // SWP
        } else {
            match opc {
                0 => old.wrapping_add(src),
                1 => old & !src,
                2 => old ^ src,
                3 => old | src,
                4 => if sx(old) >= sx(src) { old } else { src },
                5 => if sx(old) <= sx(src) { old } else { src },
                6 => old.max(src),
                _ => old.min(src),
            }
        };
        // Diagnostic: EHYP_ARM_ATOMIC_TRACE=1 logs LSE atomic transitions of the top bit of the
        // element (byte bit7 / qword bit63 — the PFN page-lock bit Windows uses in
        // MiChangePageAttribute), to see who sets and who clears it.
        let topbit = 1u64 << (bits - 1);
        // EHYP_ARM_ATOMIC_TRACE_PC: restrict trace to these low-16-bit PCs (e.g. Windows'
        // MiChangePageAttribute PFN-lock ldsetab/ldclrl and MiUnlockPageInline ldclrl), and log
        // every transition of the element's top bit (byte bit7 / qword bit63 = the PFN lock).
        // EHYP_ARM_ATOMIC_TRACE_ALL=1 logs all LSE atomics (regardless of the top bit).
        // EHYP_ARM_ATOMIC_TRACE_SET=1 logs only top-bit 0->1 (lock acquire) transitions for any PC.
        let top_changed = ((old as u64 ^ (new & mask)) & topbit) != 0;
        let top_set = ((old as u64) & topbit) == 0 && ((new & mask) & topbit) != 0;
        let pc_match = crate::envcfg::get("EHYP_ARM_ATOMIC_TRACE_PC").map(|pcs| {
            pcs.split(',').filter_map(|x| u64::from_str_radix(x.trim().trim_start_matches("0x"), 16).ok())
                .any(|v| (self.pc & 0xffff) == v || self.pc == v)
        }).unwrap_or(true);
        // EHYP_ARM_ATOMIC_TRACE_PFN=1: page-lock word trace. Windows' _MMPFN u2 lock word is at
        // PFN+0x18 (qword; ldclr 8-byte) or PFN+0x1f byte (ldsetab 1-byte with 0x80). Log every
        // top-bit transition on such addresses regardless of PC.
        // MMPFN is 0x30 bytes so the u2 lock qword (entry+0x18) lands at 0x08 or 0x18 mod 0x20;
        // the byte-form (entry+0x1f) lands at 0x0f or 0x1f mod 0x20. Match both alignments.
        let pfn_word = crate::envcfg::flag("EHYP_ARM_ATOMIC_TRACE_PFN")
            && ((n == 8 && (addr & 0xf) == 0x8) || (n == 1 && (addr & 0xf) == 0xf));
        let want = crate::envcfg::flag("EHYP_ARM_ATOMIC_TRACE_ALL")
            || (crate::envcfg::flag("EHYP_ARM_ATOMIC_TRACE_SET") && top_set)
            || (pfn_word && top_changed)
            || (pc_match && top_changed);
        if crate::envcfg::flag("EHYP_ARM_ATOMIC_TRACE") && want {
            static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let k = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            if k < 400000 {
                eprintln!("[atom] #{} pc={:#x} addr={:#x} n={} insn={:#08x} old={:#x} new={:#x} opc={} rs={} rt={}",
                    k, self.pc, addr, n, i, old, new & mask, opc, rs, rt);
            }
        }
        self.wr(bus, addr, n, new & mask)?;
        if !is_store {
            self.wz(rt, old, true);
        } else if crate::envcfg::flag("EHYP_ARM_IRQ_TRACE") {
            static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let n2 = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            if n2 < 20 {
                eprintln!("[atom-st] pc={:#x} insn={:#08x} addr={:#x} old={:#x} new={:#x} opc={} n={}", self.pc, i, addr, old, new & mask, opc, n);
            }
        }
        Ok(())
    }

    #[inline(never)]
    fn exec(&mut self, bus: &mut Bus) -> Result<(), Ex> {
        if let Some(pts) = trace_pcs() {
            if pts.contains(&self.pc) {
                eprintln!("[arm-trace] pc={:#x} x0={:#x} x1={:#x} x2={:#x} x3={:#x} x4={:#x} x5={:#x} x6={:#x} x7={:#x} x19={:#x} x20={:#x} x21={:#x} x22={:#x} sp={:#x} x30={:#x}",
                    self.pc, self.x[0], self.x[1], self.x[2], self.x[3], self.x[4], self.x[5], self.x[6], self.x[7], self.x[19], self.x[20], self.x[21], self.x[22], self.sp, self.x[30]);
            }
        }
        if crate::envcfg::get("EHYP_ARM_PC_RING").is_some() {
            let mut g = PC_RING.lock().unwrap_or_else(|e| e.into_inner());
            let q = g.get_or_insert_with(|| std::collections::VecDeque::with_capacity(256));
            if q.len() >= 256 { q.pop_front(); }
            q.push_back((self.pc, self.x[30], self.x[0], self.x[1], self.x[2], self.x[3]));
            // EHYP_ARM_PC_RING_KERNEL=<addr>: dump+exit once pc reaches the given address (e.g. a
            // bugcheck halt loop), showing the last 256 interpreter PCs with x0/x2/x3/x30.
            if let Some(k) = crate::envcfg::get("EHYP_ARM_PC_RING_KERNEL") {
                // `b .` (0x14000000) at the current PC with DAIF masked = panic/halt tight loop.
                let self_loop = self.daif & 0x7 == 0x7 && self.last_insn == 0x1400_0000;
                let want = u64::from_str_radix(k.trim().trim_start_matches("0x"), 16).ok();
                if (want == Some(self.pc) || (want.is_none() && self_loop)) && !q.is_empty() {
                    static DONE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
                    if !DONE.swap(true, std::sync::atomic::Ordering::Relaxed) {
                        eprintln!("[pc-ring] hit kernel halt {:#x}; last {} pcs:", self.pc, q.len());
                        for (i, e) in q.iter().enumerate() {
                            eprintln!("[pc-ring] {:3} pc={:#x} x0={:#x} x30={:#x} x1={:#x} x2={:#x} x3={:#x}", i, e.0, e.2, e.1, e.3, e.4, e.5);
                        }
                        std::process::exit(0);
                    }
                }
            }
        }
        let pc = self.pc;
        LAST_PC.store(pc, std::sync::atomic::Ordering::Relaxed);
        if hist_enabled() { HIST_ON.with(|c| c.set(true)); hist_push(pc, self.x[8], self.x[9], 0); }
        let i = self.fetch(bus)?;
        self.last_insn = i;
        // Interpreter equivalent of the try_jit() COPY_ATTR_FIX: when running without the JIT
        // (EH_NO_JIT) the batch loop does not call try_jit, so apply the same fix here when the
        // instruction is MiCopyPage+0xc8 (0x40f6b0, word 0xb9402348).
        if pc & 0xfff == 0x6b0
            && pc >= 0xffff_0000_0000_0000
            && i == 0xb940_2348
            && !crate::envcfg::flag("EHYP_ARM_NO_COPY_ATTR_FIX")
        {
            let src = self.x[26];
            let dst = self.x[19];
            if pc_is_kernel(src) && pc_is_kernel(dst) {
                if let (Some(sw), Some(dw)) = (self.debug_read_va(bus, src.wrapping_add(0x20)), self.debug_read_va(bus, dst.wrapping_add(0x20))) {
                    let sattr = (sw >> 22) & 3;
                    let newd = (dw & !0x00c0_0000) | (sattr << 22);
                    if newd != dw {
                        if let Ok(pa) = self.translate(bus, dst.wrapping_add(0x20), super::cpu::mmu::Access::Write, false) {
                            let _ = bus.write(pa, 4, newd as u64);
                        }
                    }
                }
            }
        }
        if let Some(t) = crate::envcfg::get("EHYP_ARM_TRAP_PC_DEBUG") {
            let _ = t;
            if let Some(m) = crate::envcfg::get("EHYP_ARM_TRAP_PC_MOD") {
                let mask = crate::envcfg::get("EHYP_ARM_TRAP_PC_MASK")
                    .and_then(|m| u64::from_str_radix(m.trim().trim_start_matches("0x"), 16).ok()).unwrap_or(0xffff);
                let val = u64::from_str_radix(m.trim().trim_start_matches("0x"), 16).unwrap_or(0);
                if pc >= 0xffff_0000_0000_0000 && pc & mask == val {
                    eprintln!("[trap-dbg] pc={:#x} insn={:#08x}", pc, i);
                }
            }
        }
        let mut next = pc.wrapping_add(4);

        let sf = i >> 31 == 1;
        let rd = (i & 31) as usize;
        let rn = ((i >> 5) & 31) as usize;
        let rm = ((i >> 16) & 31) as usize;

        let class = (i >> 25) & 0xf;
        if class >> 1 == 0b100 {
        if (i >> 23) & 0x3f == 0b100101 {
            // ---- MOVN / MOVZ / MOVK
            let opc = (i >> 29) & 3;
            let hw = (i >> 21) & 3;
            if !sf && hw > 1 {
                return Err(self.undef(i));
            }
            let sh = hw * 16;
            let imm = ((i >> 5) & 0xffff) as u64;
            let res = match opc {
                0 => !(imm << sh),
                2 => imm << sh,
                3 => (self.rz(rd) & !(0xffffu64 << sh)) | (imm << sh),
                _ => return Err(self.undef(i)),
            };
            self.wz(rd, res, sf);
        } else if (i >> 24) & 0x1f == 0b10001 {
            // ---- ADD/SUB (immediate)
            let sub = (i >> 30) & 1 == 1;
            let s = (i >> 29) & 1 == 1;
            let mut imm = ((i >> 10) & 0xfff) as u64;
            if (i >> 22) & 1 == 1 {
                imm <<= 12;
            }
            // Rn=31 is always SP for add/sub (immediate), even when S=1 (CMP SP,#imm).
            let a = self.rs(rn);
            self.addsub(rd, a, imm, sub, s, sf, !s);
        } else if (i >> 24) & 0x1f == 0b10000 {
            // ---- ADR / ADRP
            let immlo = ((i >> 29) & 3) as u64;
            let immhi = ((i >> 5) & 0x7ffff) as u64;
            let imm = sext((immhi << 2) | immlo, 21);
            let res = if sf { (pc & !0xfff).wrapping_add(imm << 12) } else { pc.wrapping_add(imm) };
            self.wz(rd, res, true);
        } else if (i >> 23) & 0x3f == 0b100100 {
            // ---- AND/ORR/EOR/ANDS (immediate)
            let opc = (i >> 29) & 3;
            let n = (i >> 22) & 1;
            if !sf && n == 1 {
                return Err(self.undef(i));
            }
            let (wmask, _) = self.cached_bitmasks(n, (i >> 10) & 0x3f, (i >> 16) & 0x3f, true, if sf { 64 } else { 32 })
                .ok_or_else(|| self.undef(i))?;
            let a = self.rz(rn);
            let res = match opc {
                0 | 3 => a & wmask,
                1 => a | wmask,
                _ => a ^ wmask,
            };
            let res = if sf { res } else { res as u32 as u64 };
            if opc == 3 {
                self.set_flags((res >> (if sf { 63 } else { 31 }) & 1 == 1, res == 0, false, false));
                self.wz(rd, res, sf);
            } else {
                self.ws(rd, res, sf);
            }
        } else if (i >> 23) & 0x3f == 0b100110 {
            // ---- SBFM / BFM / UBFM
            let opc = (i >> 29) & 3;
            let (n, immr, imms) = ((i >> 22) & 1, (i >> 16) & 0x3f, (i >> 10) & 0x3f);
            let ds = if sf { 64 } else { 32 };
            if (sf as u32) != n || (!sf && (immr >= 32 || imms >= 32)) {
                return Err(self.undef(i));
            }
            let (wmask, tmask) = self.cached_bitmasks(n, imms, immr, false, ds).ok_or_else(|| self.undef(i))?;
            let src = if sf { self.rz(rn) } else { self.rz(rn) as u32 as u64 };
            let rot = ror(src, immr, ds);
            let res = match opc {
                0 => {
                    let top = if (src >> imms) & 1 == 1 { !0u64 } else { 0 };
                    (top & !tmask) | (rot & wmask & tmask)
                }
                1 => {
                    let dst = self.rz(rd);
                    let bot = (dst & !wmask) | (rot & wmask);
                    (dst & !tmask) | (bot & tmask)
                }
                2 => rot & wmask & tmask,
                _ => return Err(self.undef(i)),
            };
            self.wz(rd, res, sf);
        } else if (i >> 23) & 0x3f == 0b100111 {
            // ---- EXTR (ROR immediate when Rn == Rm)
            // bits 30:29 = 00, bit 22 (N) = sf, bit 21 = 0, bit 15 (o0) = 0.
            if (i >> 29) & 3 != 0
                || (i >> 22) & 1 != (sf as u32)
                || (i >> 21) & 1 != 0
                || (!sf && ((i >> 10) & 0x3f) >= 32)
            {
                return Err(self.undef(i));
            }
            let lsb = (i >> 10) & 0x3f;
            let res = if sf {
                (((self.rz(rn) as u128) << 64 | self.rz(rm) as u128) >> lsb) as u64
            } else {
                (((self.rz(rn) as u32 as u64) << 32 | self.rz(rm) as u32 as u64) >> (lsb & 31)) as u32 as u64
            };
            self.wz(rd, res, sf);
        } else {
            return Err(self.undef(i));
        }
        } else if class >> 1 == 0b101 {
        if i >> 26 == 0b000101 || i >> 26 == 0b100101 {
            // ---- B / BL
            if i >> 31 == 1 {
                self.x[30] = next;
            }
            next = pc.wrapping_add(sext((i & 0x03ff_ffff) as u64, 26) << 2);
        } else if i >> 24 == 0x54 && i & 0x10 == 0 {
            // ---- B.cond
            if self.cond(i & 0xf) {
                next = pc.wrapping_add(sext(((i >> 5) & 0x7ffff) as u64, 19) << 2);
            }
        } else if (i >> 25) & 0x3f == 0b011010 {
            // ---- CBZ / CBNZ
            let v = self.rz(rd);
            let v = if sf { v } else { v as u32 as u64 };
            if (v == 0) != ((i >> 24) & 1 == 1) {
                next = pc.wrapping_add(sext(((i >> 5) & 0x7ffff) as u64, 19) << 2);
            }
        } else if (i >> 25) & 0x3f == 0b011011 {
            // ---- TBZ / TBNZ
            let bit = ((i >> 31) << 5) | ((i >> 19) & 0x1f);
            let set = (self.rz(rd) >> bit) & 1 == 1;
            if set == ((i >> 24) & 1 == 1) {
                next = pc.wrapping_add(sext(((i >> 5) & 0x3fff) as u64, 14) << 2);
            }
        } else if matches!(i & 0xffff_fc1f, 0xd61f_0000 | 0xd63f_0000 | 0xd65f_0000) {
            // ---- BR / BLR / RET
            let target = self.rz(rn);
            if i & 0xffff_fc1f == 0xd63f_0000 {
                self.x[30] = next;
            }
            next = target;
        } else if i & 0xffff_f0ff == 0xd503_305f {
            self.excl = None; // CLREX
        } else if i == 0xd503_207f {
            // ---- WFI: sleep until the next interrupt or timer deadline
            if !bus.gic.irq_line[self.id] {
                // the scheduler skips this CPU until an interrupt (or its timer) wakes it
                bus.ctl[self.id].waiting = true;
                self.recheck = true;
            }
        } else if i & 0xfffff01f == 0xd503201f || i & 0xfffff01f == 0xd503301f {
            // ---- NOP / hints (WFE, YIELD...) / barriers; WFE and YIELD hand the board to the next CPU
            if i == 0xd503_205f || i == 0xd503_203f {
                self.recheck = true;
            }
        } else if i & 0xfff8f01f == 0xd500401f {
            // ---- MSR (immediate): DAIFSet / DAIFClr / SPSel; others (PAN, UAO...) ignored
            self.recheck = true;
            let (op1, op2, crm) = ((i >> 16) & 7, (i >> 5) & 7, (i >> 8) & 15);
            match (op1, op2) {
                (3, 6) | (3, 7) | (0, 5) if self.el == 0 => return Err(self.undef(i)),
                (3, 6) => self.daif |= crm,
                (3, 7) => self.daif &= !crm,
                (0, 5) => self.set_mode(self.el, crm & 1 == 1),
                _ => {}
            }
        } else if i & 0xfff8_0000 == 0xd508_0000 {
            self.sys_insn(bus, i)?;
        } else if i & 0xffd0_0000 == 0xd510_0000 {
            // ---- MRS / MSR (register)
            let key = (i >> 5) & 0x7fff;
            if crate::envcfg::flag("EHYP_ARM_SYSREG_TRACE") && self.el == 1 && self.pc < 0xffff_8000_0000_0000 && self.pc > 0x4000_0000 {
                let rdv = self.rz(rd);
                eprintln!("[arm-sysreg] {} key={:#x} rt={} val={:#x} pc={:#x}", if (i>>21)&1==1 {"MRS"} else {"MSR"}, key, rd, rdv, self.pc);
            }
            if self.el == 0 && (key >> 11) & 7 != 3 {
                return Err(self.undef(i)); // only op1 = 3 (EL0-accessible) registers
            }
            if (i >> 21) & 1 == 1 {
                let v = self.sysreg_read(bus, key);
                self.wz(rd, v, true);
            } else {
                let v = self.rz(rd);
                self.sysreg_write(bus, key, v);
            }
        } else if i == 0xd69f_03e0 {
            // ---- ERET
            if self.el == 0 {
                return Err(self.undef(i));
            }
            let spsr = self.sysreg(SYS_SPSR_EL1);
            self.set_flags((spsr >> 31 & 1 == 1, spsr >> 30 & 1 == 1, spsr >> 29 & 1 == 1, spsr >> 28 & 1 == 1));
            self.daif = (spsr >> 6) as u32 & 0xf;
            self.set_mode(((spsr >> 2) & 3).min(1) as u32, spsr & 1 == 1);
            self.excl = None;
            self.recheck = true;
            next = self.sysreg(SYS_ELR_EL1);
        } else if i & 0xffe0_001f == 0xd400_0001 {
            // ---- SVC: exception to EL1 (EL0 -> EL1 syscall)
            if self.sysreg(SYS_VBAR_EL1) != 0 || self.el == 1 {
                return Err(Ex::sync(EC_SVC64, (i >> 5) & 0xffff, None, true));
            }
            return Err(Stop::Halt(self.x[8] as i32).into());
        } else if i & 0xffe0_001f == 0xd400_0002 || i & 0xffe0_001f == 0xd400_0003 {
            // ---- HVC / SMC: PSCI
            if self.el == 0 {
                return Err(self.undef(i));
            }
            match super::psci::call(bus, self.id, [self.x[0], self.x[1], self.x[2], self.x[3]]) {
                Psci::Ret(v) => self.x[0] = v,
                Psci::Off => {
                    self.x[0] = 0;
                    self.recheck = true;
                }
                Psci::Stop(s) => return Err(s.into()),
            }
        } else if i & 0xffe0_001f == 0xd440_0000 {
            // ---- HLT: stop the VM, exit code = x0
            return Err(Stop::Halt(self.x[0] as i32).into());
        } else if i & 0xffe0_001f == 0xd420_0000 {
            // ---- BRK
            return Err(Ex::sync(EC_BRK, (i >> 5) & 0xffff, None, false));
        } else {
            return Err(self.undef(i));
        }
        } else if class & 0b0101 == 0b0100 {
        if i & 0x3f20_0c00 == 0x3820_0000 {
            // ---- LSE atomics: LDADD/LDCLR/LDEOR/LDSET/LD{S,U}{MAX,MIN}, SWP, LDAPR
            self.atomic(bus, i)?;
        } else if i & 0x3a00_0000 == 0x3800_0000 {
            // ---- LDR/STR family (single register, integer or SIMD&FP)
            let fp = (i >> 26) & 1 == 1;
            // SIMD&FP 128-bit accesses are scaled by 16
            let size = if fp && (i >> 23) & 1 == 1 && i >> 30 == 0 { 4 } else { i >> 30 };
            let base = self.rs(rn);
            if (i >> 24) & 1 == 1 {
                let addr = base.wrapping_add((((i >> 10) & 0xfff) as u64) << size);
                if fp { self.fp_ldst(bus, i, addr)? } else { self.ldst(bus, i, addr)? };
            } else if (i >> 21) & 1 == 0 {
                let imm9 = sext(((i >> 12) & 0x1ff) as u64, 9);
                let (addr, wb) = match (i >> 10) & 3 {
                    0 => (base.wrapping_add(imm9), None),
                    1 => (base, Some(base.wrapping_add(imm9))),
                    3 => (base.wrapping_add(imm9), Some(base.wrapping_add(imm9))),
                    _ => (base.wrapping_add(imm9), None), // LDTR / STTR: EL0 permissions
                };
                self.unpriv = (i >> 10) & 3 == 2;
                let r = if fp { self.fp_ldst(bus, i, addr) } else { self.ldst(bus, i, addr) };
                self.unpriv = false;
                r?;
                if let Some(w) = wb {
                    self.ws(rn, w, true);
                }
            } else if (i >> 10) & 3 == 2 {
                let mut off = extend(self.rz(rm), (i >> 13) & 7);
                if (i >> 12) & 1 == 1 {
                    off <<= size;
                }
                let addr = base.wrapping_add(off);
                if fp { self.fp_ldst(bus, i, addr)? } else { self.ldst(bus, i, addr)? };
            } else {
                return Err(self.undef(i));
            }
        } else if i & 0x3f00_0000 == 0x0800_0000 {
            // ---- load/store exclusive, acquire/release, CAS
            self.exclusive(bus, i)?;
        } else if i & 0x3e00_0000 == 0x2c00_0000 {
            self.fp_pair(bus, i)?; // LDP / STP (SIMD&FP)
        } else if i & 0xbf00_0000 == 0x0c00_0000 || i & 0xbf00_0000 == 0x0d00_0000 {
            self.simd_structure(bus, i)?; // LD1-LD4 / ST1-ST4
        } else if i & 0x3f00_0000 == 0x1c00_0000 {
            self.fp_literal(bus, i)?; // LDR (literal), SIMD&FP
        } else if i & 0x3e00_0000 == 0x2800_0000 {
            // ---- LDP / STP / LDPSW
            let opc = i >> 30;
            if opc == 3 {
                return Err(self.undef(i));
            }
            let load = (i >> 22) & 1 == 1;
            let scale = if opc == 2 { 3 } else { 2 };
            let off = sext(((i >> 15) & 0x7f) as u64, 7) << scale;
            let rt2 = ((i >> 10) & 31) as usize;
            let base = self.rs(rn);
            let (addr, wb) = match (i >> 23) & 3 {
                1 => (base, Some(base.wrapping_add(off))),
                0 | 2 => (base.wrapping_add(off), None), // 0 = STNP / LDNP (non-temporal hint ignored)
                _ => (base.wrapping_add(off), Some(base.wrapping_add(off))),
            };
            let n = 1usize << scale;
            if load {
                let (mut v1, mut v2) = (self.rd(bus, addr, n)?, self.rd(bus, addr.wrapping_add(n as u64), n)?);
                if opc == 1 {
                    v1 = sext(v1, 32);
                    v2 = sext(v2, 32);
                }
                self.wz(rd, v1, true);
                self.wz(rt2, v2, true);
            } else {
                let (v1, v2) = (self.rz(rd), self.rz(rt2));
                self.wr(bus, addr, n, v1)?;
                self.wr(bus, addr.wrapping_add(n as u64), n, v2)?;
            }
            if let Some(w) = wb {
                self.ws(rn, w, true);
            }
        } else if i & 0x3f00_0000 == 0x1800_0000 {
            // ---- LDR (literal)
            let opc = i >> 30;
            let addr = pc.wrapping_add(sext(((i >> 5) & 0x7ffff) as u64, 19) << 2);
            let v = match opc {
                0 => self.rd(bus, addr, 4)?,
                1 => self.rd(bus, addr, 8)?,
                2 => sext(self.rd(bus, addr, 4)?, 32),
                _ => 0, // PRFM
            };
            if opc != 3 {
                self.wz(rd, v, true);
            }
        } else {
            return Err(self.undef(i));
        }
        } else if class & 7 == 0b101 {
        if (i >> 24) & 0x1f == 0b01011 {
            // ---- ADD/SUB (shifted or extended register)
            let sub = (i >> 30) & 1 == 1;
            let s = (i >> 29) & 1 == 1;
            if (i >> 21) & 1 == 0 {
                let sh = (i >> 22) & 3;
                if sh == 3 {
                    return Err(self.undef(i));
                }
                let b = shift_val(self.rz(rm), sh, (i >> 10) & 0x3f, sf);
                let a = self.rz(rn);
                self.addsub(rd, a, b, sub, s, sf, false);
            } else {
                let b = extend(self.rz(rm), (i >> 13) & 7) << ((i >> 10) & 7);
                // Rn=31 is always SP for extended-register add/sub, even when S=1.
                let a = self.rs(rn);
                self.addsub(rd, a, b, sub, s, sf, !s);
            }
        } else if (i >> 24) & 0x1f == 0b01010 {
            // ---- AND/ORR/EOR/ANDS/BIC/ORN/EON/BICS (shifted register)
            let opc = (i >> 29) & 3;
            let mut b = shift_val(self.rz(rm), (i >> 22) & 3, (i >> 10) & 0x3f, sf);
            if (i >> 21) & 1 == 1 {
                b = !b;
            }
            let a = self.rz(rn);
            let res = match opc {
                0 | 3 => a & b,
                1 => a | b,
                _ => a ^ b,
            };
            let res = if sf { res } else { res as u32 as u64 };
            if opc == 3 {
                self.set_flags((res >> (if sf { 63 } else { 31 }) & 1 == 1, res == 0, false, false));
            }
            self.wz(rd, res, sf);
        } else if (i >> 21) & 0xff == 0b11010000 {
            // ---- ADC / ADCS / SBC / SBCS
            let sub = (i >> 30) & 1 == 1;
            let s = (i >> 29) & 1 == 1;
            let mut b = self.rz(rm);
            if sub {
                b = !b;
            }
            let (res, fl) = awc(self.rz(rn), b, self.c != 0, sf);
            if s {
                self.set_flags(fl);
            }
            self.wz(rd, res, sf);
        } else if (i >> 21) & 0xff == 0b11010010 && (i >> 29) & 1 == 1 {
            // ---- CCMP / CCMN
            let sub = (i >> 30) & 1 == 1;
            if self.cond((i >> 12) & 0xf) {
                let b = if (i >> 11) & 1 == 1 { rm as u64 } else { self.rz(rm) };
                let a = self.rz(rn);
                let (_, fl) = if sub { awc(a, !b, true, sf) } else { awc(a, b, false, sf) };
                self.set_flags(fl);
            } else {
                let f = i & 0xf;
                self.set_flags((f & 8 != 0, f & 4 != 0, f & 2 != 0, f & 1 != 0));
            }
        } else if (i >> 21) & 0xff == 0b11010100 && (i >> 29) & 1 == 0 {
            // ---- CSEL / CSINC / CSINV / CSNEG
            let op = (i >> 30) & 1;
            let o2 = (i >> 10) & 1;
            let res = if self.cond((i >> 12) & 0xf) {
                self.rz(rn)
            } else {
                let m = self.rz(rm);
                match (op, o2) {
                    (0, 0) => m,
                    (0, _) => m.wrapping_add(1),
                    (_, 0) => !m,
                    _ => m.wrapping_neg(),
                }
            };
            self.wz(rd, res, sf);
        } else if (i >> 21) & 0xff == 0b11010110 && (i >> 29) & 1 == 0 {
            let opcode = (i >> 10) & 0x3f;
            let a = self.rz(rn);
            if (i >> 30) & 1 == 0 {
                // ---- UDIV / SDIV / LSLV / LSRV / ASRV / RORV
                let b = self.rz(rm);
                let res = match opcode {
                    2 if sf => if b == 0 { 0 } else { a / b },
                    2 => { let (x, y) = (a as u32, b as u32); if y == 0 { 0 } else { (x / y) as u64 } }
                    3 if sf => if b == 0 { 0 } else { (a as i64).wrapping_div(b as i64) as u64 },
                    3 => { let (x, y) = (a as i32, b as i32); if y == 0 { 0 } else { x.wrapping_div(y) as u32 as u64 } }
                    8..=11 => shift_val(a, opcode - 8, b as u32, sf),
                    16..=23 => self.crc32_insn(i, sf)?, // CRC32 / CRC32C
                    _ => return Err(self.undef(i)),
                };
                self.wz(rd, res, sf);
            } else {
                // ---- RBIT / REV / CLZ
                let res = match (opcode, sf) {
                    (0, true) => a.reverse_bits(),
                    (0, false) => (a as u32).reverse_bits() as u64,
                    // REV16: swap the bytes of each halfword
                    (1, true) => ((a & 0x00ff_00ff_00ff_00ff) << 8) | ((a >> 8) & 0x00ff_00ff_00ff_00ff),
                    (1, false) => ((a as u32 & 0x00ff_00ff) << 8 | (a as u32 >> 8) & 0x00ff_00ff) as u64,
                    (2, false) => (a as u32).swap_bytes() as u64,
                    // REV32 (64-bit form): swap bytes within each word
                    (2, true) => ((a as u32).swap_bytes() as u64) | (((a >> 32) as u32).swap_bytes() as u64) << 32,
                    (3, true) => a.swap_bytes(),
                    (4, true) => a.leading_zeros() as u64,
                    (4, false) => (a as u32).leading_zeros() as u64,
                    // CLS: leading bits equal to the sign bit (not counting the sign bit itself)
                    (5, true) => ((a ^ (a >> 1)).leading_zeros() as u64).saturating_sub(1).min(63),
                    (5, false) => (((a as u32) ^ ((a as u32) >> 1)).leading_zeros() as u64).saturating_sub(1).min(31),
                    _ => return Err(self.undef(i)),
                };
                self.wz(rd, res, sf);
            }
        } else if (i >> 24) & 0x1f == 0b11011 {
            // ---- MADD / MSUB / SMADDL / UMADDL / SMULH / UMULH ...
            let o0 = (i >> 15) & 1;
            let (a, b, c) = (self.rz(rn), self.rz(rm), self.rz(((i >> 10) & 31) as usize));
            let acc = |p: u64| if o0 == 0 { c.wrapping_add(p) } else { c.wrapping_sub(p) };
            let res = match (i >> 21) & 7 {
                0 => acc(a.wrapping_mul(b)),
                1 if sf => acc((a as i32 as i64).wrapping_mul(b as i32 as i64) as u64),
                2 if sf && o0 == 0 => (((a as i64 as i128) * (b as i64 as i128)) >> 64) as u64,
                5 if sf => acc((a as u32 as u64).wrapping_mul(b as u32 as u64)),
                6 if sf && o0 == 0 => (((a as u128) * (b as u128)) >> 64) as u64,
                _ => return Err(self.undef(i)),
            };
            self.wz(rd, res, sf);
        } else {
            return Err(self.undef(i));
        }
        } else if class & 7 == 7 {
            self.fpsimd(bus, i)?; // scalar FP and Advanced SIMD data processing
        } else {
            return Err(self.undef(i));
        }

        self.pc = next;
        Ok(())
    }
}

impl Default for Aarch64 {
    fn default() -> Self {
        Self::new(0)
    }
}

impl Cpu for Aarch64 {
    fn as_any(&mut self) -> &mut dyn std::any::Any {
        self
    }
    fn name(&self) -> &'static str {
        "aarch64"
    }
    fn pc(&self) -> u64 {
        self.pc
    }
    fn set_pc(&mut self, pc: u64) {
        self.pc = pc;
    }
    fn step(&mut self, bus: &mut Bus) -> Result<(), Stop> {
        if self.pre(bus) {
            return Ok(());
        }
        match self.exec(bus) {
            Ok(()) => Ok(()),
            Err(e) => self.handle_ex(bus, e),
        }
    }

    /// Batched execution: the per-instruction bookkeeping (board clock, timers, interrupt
    /// line, halt flag) is done once per batch of up to `BATCH` instructions.
    fn wake_deadline(&self, _bus: &Bus) -> u64 {
        self.timer_deadline
    }

    fn run(&mut self, bus: &mut Bus, n: u64) -> (u64, Option<Stop>) {
        const BATCH: u64 = 512;
        bus.cur_cpu = self.id;
        self.service_ctl(bus);
        if bus.ctl[self.id].parked {
            return (0, None);
        }
        if bus.ctl[self.id].waiting {
            if bus.clint.mtime >= self.timer_deadline {
                self.update_timers(bus);
            }
            if !bus.gic.irq_line[self.id] {
                return (0, None); // still asleep
            }
            bus.ctl[self.id].waiting = false;
        }
        let mut done = 0;
        while done < n {
            let k = (n - done).min(BATCH);
            bus.clint.mtime += bus.ticks(k);
            if self.pre(bus) {
                done += 1;
                continue;
            }
            let mut j = 0;
            while j < k {
                j += 1;
                if let Err(e) = self.exec(bus) {
                    if let Err(s) = self.handle_ex(bus, e) {
                        return (done + j, Some(s));
                    }
                }
                if self.recheck | bus.irq_dirty {
                    break;
                }
            }
            self.recheck = false;
            bus.irq_dirty = false;
            bus.clint.mtime -= bus.ticks(k) - bus.ticks(j); // give back the unused part of the batch
            done += j;
            if let Some(code) = bus.halt {
                return (done, Some(Stop::Halt(code)));
            }
            if bus.reset || bus.ctl[self.id].waiting || bus.ctl[self.id].parked {
                break;
            }
        }
        // never hand the board to another CPU in the middle of an exclusive sequence
        let mut extra = 0;
        while self.excl.is_some() && extra < 64 {
            extra += 1;
            if let Err(e) = self.exec(bus) {
                if let Err(s) = self.handle_ex(bus, e) {
                    return (done + extra, Some(s));
                }
            }
        }
        (done + extra, None)
    }
    fn dump(&self) -> String {
        let mut s = format!("pc  = {:#018x}\n", self.pc);
        for r in 0..31 {
            s += &format!(" x{:<2} = {:#018x}", r, self.x[r]);
            s += if r % 2 == 1 { "\n" } else { "  " };
        }
        s += &format!("\n  sp = {:#018x}\n", self.sp);
        s += &format!(
            "nzcv = {}{}{}{}  EL{}  SPSel={}  DAIF={:#x}\n",
            self.n as u8, self.z as u8, self.c as u8, self.v as u8, self.el, self.spsel as u8, self.daif
        );
        s += &format!(
            "ELR_EL1={:#x} SPSR_EL1={:#x} ESR_EL1={:#x} FAR_EL1={:#x} VBAR_EL1={:#x}\n",
            self.sysreg(SYS_ELR_EL1), self.sysreg(SYS_SPSR_EL1), self.sysreg(SYS_ESR_EL1),
            self.sysreg(SYS_FAR_EL1), self.sysreg(SYS_VBAR_EL1)
        );
        s
    }
}

#[cfg(unix)]
impl Aarch64 {
    /// `EH_NO_JIT` forces the interpreter path (used by correctness tests to compare both).
    fn jit_disabled(&self) -> bool {
        match self.jit_forced {
            Some(on) => !on,
            None => {
                static OFF: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
                *OFF.get_or_init(|| crate::envcfg::get("EH_NO_JIT").is_some())
            }
        }
    }

    /// Test hook: force the x86-64 JIT on (`true`) or the interpreter (`false`) for this CPU.
    pub fn set_jit_enabled(&mut self, on: bool) {
        self.jit_forced = Some(on);
    }

    fn jit_prepare(&mut self, bus: &Bus) {
        let pages = (bus.ram_size() as usize) >> 12;
        if self.code_map.len() != pages {
            self.code_map.clear();
            self.code_map.resize(pages, 0);
            self.tbs.clear();
        }
    }

    /// Ensure a translation block exists for `self.pc`; returns false if the first instruction
    /// cannot be translated (the caller runs it in the interpreter).
    fn jit_block(&mut self, bus: &mut Bus) -> bool {
        use super::{trans, jit};
        let key = (self.pc, self.el);
        let cur_ppage = self.code_page(bus, self.pc).unwrap_or(u64::MAX);
        if let Some(tb) = self.tbs.get(&key) {
            // A TB is only valid for the physical page it was translated from: Windows (and any
            // OS) reuses virtual addresses for different modules/pages after unmapping, and
            // TLBI does not clear the TB cache here (for speed).  If the VA now maps to a
            // different PA, the cached block is stale code from the old page — rebuild it.
            if tb.ppage == cur_ppage {
                return true;
            }
        }
        let page_start = self.pc & !0xfff;
        let page_end = page_start + 0x1000;
        let mut words = Vec::with_capacity(trans::MAX_BLOCK);
        let mut p = self.pc;
        while p < page_end && words.len() < trans::MAX_BLOCK {
            let Some(w) = self.code_word(bus, p) else { break };
            let end = trans::is_block_end_ext(w);
            words.push((p, w));
            if end {
                break;
            }
            p += 4;
        }
        if words.is_empty() {
            return false;
        }
        let Some(build) = trans::translate_block(&words, self.el) else {
            return false;
        };
        let ppage = cur_ppage;
        let Some(tb) = jit::alloc_exec(self.pc, self.el, ppage, &build.code, build.ninstr) else {
            return false;
        };
        if ppage != u64::MAX {
            let off = ppage.wrapping_mul(0x1000).wrapping_sub(bus.ram_base());
            let idx = (off >> 12) as usize;
            if idx < self.code_map.len() {
                self.code_map[idx] = 1;
            }
        }
        self.tbs.insert(key, tb);
        true
    }

    /// Run generated code at `self.pc`. Returns the number of guest instructions completed
    /// (0 if no block could be run and the caller should use the interpreter).
    fn try_jit(&mut self, bus: &mut Bus, budget: u64) -> Option<u64> {
        use super::jit::{JitCtx, EXIT_INTERP};
        if self.jit_disabled() || self.pc & 3 != 0 {
            return None;
        }
        LAST_PC.store(self.pc, std::sync::atomic::Ordering::Relaxed);
        if hist_enabled() { HIST_ON.with(|c| c.set(true)); hist_push(self.pc, self.x[8], self.x[9], 1); }
        // Workaround: at MiCopyPage+0xc8 (0x40f6b0: ldr w8,[x26,#0x20] — the src/dst
        // CacheAttribute compare) make the destination PFN's CacheAttribute equal to the
        // source's so the compare does not branch to MiChangePageAttribute(dst), which is
        // called while the caller (MiTradeBootImagePage) already holds dst's PFN lock
        // (self-deadlock). Done at JIT block starts (and batch boundaries in pre()).
        if self.pc & 0xfff == 0x6b0
            && self.pc >= 0xffff_0000_0000_0000
            && !crate::envcfg::flag("EHYP_ARM_NO_COPY_ATTR_FIX")
            && self.code_word(bus, self.pc) == Some(0xb940_2348)
        {
            let src = self.x[26];
            let dst = self.x[19];
            if pc_is_kernel(src) && pc_is_kernel(dst) {
                if let (Some(sw), Some(dw)) = (self.debug_read_va(bus, src.wrapping_add(0x20)), self.debug_read_va(bus, dst.wrapping_add(0x20))) {
                    let sattr = (sw >> 22) & 3;
                    let newd = (dw & !0x00c0_0000) | (sattr << 22);
                    if newd != dw {
                        if let Ok(pa) = self.translate(bus, dst.wrapping_add(0x20), super::cpu::mmu::Access::Write, false) {
                            let _ = bus.write(pa, 4, newd as u64);
                        }
                    }
                }
            }
        }
        // Diagnostic: EHYP_ARM_TRAP_PC_MOD/MASK/WORD/MAX — breakpoint at a KASLR-independent
        // kernel function entry (checked at every JIT block start, i.e. every taken branch).
        if let Some(t) = crate::envcfg::get("EHYP_ARM_TRAP_PC_MOD") {
            let pcm = self.pc;
            let mask = crate::envcfg::get("EHYP_ARM_TRAP_PC_MASK")
                .and_then(|m| u64::from_str_radix(m.trim().trim_start_matches("0x"), 16).ok())
                .unwrap_or(0xfff);
            let vals: Vec<u64> = t.split(',').filter_map(|x| u64::from_str_radix(x.trim().trim_start_matches("0x"), 16).ok()).collect();
            if pcm >= 0xffff_0000_0000_0000 && vals.iter().any(|&v| pcm & mask == v) {
                let word_ok = match crate::envcfg::get("EHYP_ARM_TRAP_PC_WORD") {
                    Some(w) => u64::from_str_radix(w.trim().trim_start_matches("0x"), 16).ok()
                        .map(|want| self.debug_read_va(bus, pcm) == Some(want as u32)).unwrap_or(false),
                    None => true,
                };
                if word_ok {
                    static HITS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
                    let n = HITS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let max = crate::envcfg::get("EHYP_ARM_TRAP_PC_MAX").and_then(|v| v.parse::<u64>().ok()).unwrap_or(8);
                    let _ = &bus;
                    eprintln!("[trap-jit] #{} pc={:#x} x0={:#x} x1={:#x} x2={:#x} x3={:#x} x4={:#x} x5={:#x} x6={:#x} x7={:#x} x8={:#x} x9={:#x} x10={:#x} x11={:#x} x12={:#x} x13={:#x} x14={:#x} x15={:#x} x19={:#x} x20={:#x} x21={:#x} x22={:#x} x23={:#x} x24={:#x} x25={:#x} x26={:#x} x27={:#x} sp={:#x} x30={:#x} daif={:#x} esr={:#x} far={:#x} elr={:#x} spsr={:#x}",
                        n, pcm, self.x[0], self.x[1], self.x[2], self.x[3], self.x[4], self.x[5], self.x[6], self.x[7], self.x[8], self.x[9], self.x[10], self.x[11], self.x[12], self.x[13], self.x[14], self.x[15], self.x[19], self.x[20], self.x[21], self.x[22], self.x[23], self.x[24], self.x[25], self.x[26], self.x[27], self.sp, self.x[30], self.daif,
                        self.sysreg(sr(3, 0, 5, 2, 0)), self.sysreg(sr(3, 0, 6, 0, 0)), self.sysreg(sr(3, 0, 4, 0, 1)), self.sysreg(sr(3, 0, 4, 0, 0)));
                    // walk the x29 frame-pointer chain (fp -> saved fp, lr)
                    {
                        let mut fp = self.x[29];
                        for f in 0..10 {
                            if !pc_is_kernel(fp) || fp & 7 != 0 { break; }
                            let p_lo = self.debug_read_va(bus, fp);
                            let p_hi = self.debug_read_va(bus, fp + 4);
                            let l_lo = self.debug_read_va(bus, fp + 8);
                            let l_hi = self.debug_read_va(bus, fp + 12);
                            let (Some(plo), Some(phi), Some(llo), Some(lhi)) = (p_lo, p_hi, l_lo, l_hi) else { break };
                            let prev = (plo as u64) | ((phi as u64) << 32);
                            let lr = (llo as u64) | ((lhi as u64) << 32);
                            eprintln!("[trap-bt] f{} fp={:#x} lr={:#x}", f, fp, lr);
                            if prev <= fp || !pc_is_kernel(prev) { break; }
                            fp = prev;
                        }
                    }
                    // dump memory around x19 (0x30 bytes) and x20 for diagnostics
                    for &r in &[19usize, 20, 21, 26, 27] {
                        let base = self.x[r];
                        if pc_is_kernel(base) {
                            let mut w = Vec::new();
                            for i in 0..12u64 {
                                match self.debug_read_va(bus, base + i * 4) {
                                    Some(v) => w.push(v),
                                    None => break,
                                }
                            }
                            eprintln!("[trap-mem] x{}= {:#x}: {:08x?}", r, base, w);
                        }
                    }
                    if n + 1 >= max && !crate::envcfg::flag("EHYP_ARM_TRAP_NO_EXIT") { std::process::exit(0); }
                }
            }
        }

        if !self.jit_block(bus) {
            return None;
        }
        let key = (self.pc, self.el);
        let code = self.tbs.get(&key)?.code;
        let mut ctx = JitCtx {
            budget,
            insns: 0,
            exit_code: 0,
            ram_host: bus.ram().as_ptr() as u64,
            ram_len: bus.ram_size(),
            ram_base: bus.ram_base(),
            code_map: if self.code_map.is_empty() { 0 } else { self.code_map.as_ptr() as u64 },
            code_map_len: self.code_map.len() as u64,
        };
        // EHYP_ARM_TRACE_DUMP_DELAY_MS: dump EHYP_ARM_TRACE_DUMP_RANGE (or 2 MiB around pc)
        // after a wall-clock delay (to capture memory at a late boot stage, e.g. the Windows
        // recovery screen).
        if let Some(delay) = crate::envcfg::get("EHYP_ARM_TRACE_DUMP_DELAY_MS").and_then(|v| v.parse::<u64>().ok()) {
            use std::sync::atomic::{AtomicBool, Ordering};
            static T0: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
            static DUMPED: AtomicBool = AtomicBool::new(false);
            let t0 = *T0.get_or_init(std::time::Instant::now);
            if !DUMPED.load(Ordering::Relaxed) && t0.elapsed().as_millis() as u64 >= delay {
                DUMPED.store(true, Ordering::Relaxed);
                if let Some(path) = crate::envcfg::get("EHYP_ARM_TRACE_DUMP") {
                    let (start, len) = match crate::envcfg::get("EHYP_ARM_TRACE_DUMP_RANGE") {
                        Some(r) => {
                            let (a, b) = r.split_once('-').unwrap_or((r.as_str(), ""));
                            let a = u64::from_str_radix(a.trim().trim_start_matches("0x"), 16).unwrap_or(0);
                            let b = u64::from_str_radix(b.trim().trim_start_matches("0x"), 16).unwrap_or(a);
                            (a & !0xfff, b.saturating_sub(a & !0xfff))
                        }
                        None => ((self.pc & !0xfff).saturating_sub(0x40000), 0x80000u64),
                    };
                    let mut out = Vec::with_capacity(len as usize);
                    let mut k = 0u64;
                    while k < len {
                        if let Some(sl) = bus.guest_bytes_mut(start + k, 0x1000) {
                            out.extend_from_slice(sl);
                        } else {
                            out.extend(std::iter::repeat(0u8).take(0x1000));
                        }
                        k += 0x1000;
                    }
                    let _ = std::fs::write(&path, &out);
                    eprintln!("[jit-trace] delayed dump 0x{:x}..0x{:x} to {}", start, start + len, path);
                }
                // EHYP_ARM_MEM_SEARCH_UTF16=<text>: scan all guest RAM for UTF-16LE `text`,
                // print the physical addresses found (diagnostic: locate images by strings).
                if let Some(needle) = crate::envcfg::get("EHYP_ARM_MEM_SEARCH_UTF16") {
                    let pat: Vec<u8> = needle.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
                    let rb = bus.ram_base();
                    let rl = bus.ram_size();
                    let mut k = 0u64;
                    let mut hits = 0;
                    while k + 0x1000 <= rl {
                        if let Some(sl) = bus.guest_bytes_mut(rb + k, 0x1000) {
                            if let Some(p) = sl.windows(pat.len()).position(|w| w == &pat[..]) {
                                let a = rb + k + p as u64;
                                let mut min_a = a;
                                if p < 0x40 { // include previous page tail? approximate: report string start only
                                    let _ = &mut min_a;
                                }
                                eprintln!("[jit-trace] mem search {:?}: at {:#x} (page {:#x})", needle, a, rb + k);
                                hits += 1;
                            }
                        }
                        k += 0x1000;
                    }
                    eprintln!("[jit-trace] mem search done, {} hits", hits);
                }
            }
        }
        if let Some(pts) = trace_pcs() {
            if pts.contains(&self.pc) {
                static HITS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
                let n = HITS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if n < 200 {
                    let insn = bus.read(self.pc, 4).unwrap_or(0) as u32;
                    eprintln!("[jit-trace] pc={:#x} insn={:#010x} x0={:#x} x1={:#x} x2={:#x} x3={:#x} x4={:#x} x5={:#x} x6={:#x} x7={:#x} x8={:#x} x9={:#x} x10={:#x} x11={:#x} x12={:#x} x13={:#x} x14={:#x} x15={:#x} x16={:#x} x17={:#x} x19={:#x} x20={:#x} x21={:#x} x22={:#x} x23={:#x} x24={:#x} x25={:#x} x26={:#x} x27={:#x} sp={:#x} x30={:#x}",
                        self.pc, insn, self.x[0], self.x[1], self.x[2], self.x[3], self.x[4], self.x[5], self.x[6], self.x[7], self.x[8], self.x[9], self.x[10], self.x[11], self.x[12], self.x[13], self.x[14], self.x[15], self.x[16], self.x[17], self.x[19], self.x[20], self.x[21], self.x[22], self.x[23], self.x[24], self.x[25], self.x[26], self.x[27], self.sp, self.x[30]);
                    // EHYP_ARM_TRACE_DUMP=<file>: once, write 2 MiB around pc to a file for offline
                    // analysis; EHYP_ARM_TRACE_DUMP_RANGE=0xSTART-0xEND overrides the dumped range.
                    if n == 0 {
                        if let Some(path) = crate::envcfg::get("EHYP_ARM_TRACE_DUMP") {
                            let (start, len) = match crate::envcfg::get("EHYP_ARM_TRACE_DUMP_RANGE") {
                                Some(r) => {
                                    let (a, b) = r.split_once('-').unwrap_or((r.as_str(), ""));
                                    let a = u64::from_str_radix(a.trim().trim_start_matches("0x"), 16).unwrap_or(0);
                                    let b = u64::from_str_radix(b.trim().trim_start_matches("0x"), 16).unwrap_or(a);
                                    (a & !0xfff, b.saturating_sub(a & !0xfff))
                                }
                                None => {
                                    let s = (self.pc & !0xfff).saturating_sub(0x40000);
                                    (s, 0x80000u64)
                                }
                            };
                            let mut out = Vec::with_capacity(len as usize);
                            let mut k = 0u64;
                            while k < len {
                                if let Some(sl) = bus.guest_bytes_mut(start + k, 0x1000) {
                                    out.extend_from_slice(sl);
                                } else {
                                    out.extend(std::iter::repeat(0u8).take(0x1000));
                                }
                                k += 0x1000;
                            }
                            let _ = std::fs::write(&path, &out);
                            eprintln!("[jit-trace] dumped 0x{:x}..0x{:x} to {}", start, start + len, path);
                        }
                    }
                }
            }
        }
        let f: extern "C" fn(*mut Aarch64, *mut JitCtx) = unsafe { std::mem::transmute(code) };
        f(self as *mut Aarch64, &mut ctx as *mut JitCtx);
        if ctx.exit_code == EXIT_INTERP {
            // Run the unsupported / slow instruction in the interpreter. The interpreter may
            // write code (self-modifying code), which clears the TB cache if needed.
            let ran = ctx.insns;
            if let Err(e) = self.exec(bus) {
                if let Err(s) = self.handle_ex(bus, e) {
                    self.jit_stop = Some(s);
                }
            }
            return Some(ran + 1);
        }
        Some(ctx.insns)
    }
}

impl Aarch64 {
    /// Execute a quantum of instructions for the VMM's TCG driver. Unlike [`Cpu::run`] this does
    /// not consult the bus's own per-CPU control block (the VMM owns start/park state); it stops
    /// when the interpreter raises a device-MMIO fault (`bus.mmio_exit`), hits a fatal/halt
    /// condition, or the quantum expires.
    pub fn run_tcg(&mut self, bus: &mut Bus, n: u64) -> (u64, Option<Stop>) {
        const BATCH: u64 = 512;
        bus.cur_cpu = self.id;
        self.fetch_vpn = 0; // re-derive the code-page host pointer for this bus
        // One tick per instruction for a single vCPU (avoids a div-ceil in the inner batch loop,
        // QEMU's icount/clock fast path when ncpus == 1).
        let single_cpu = bus.ncpus == 1;
        // WFI: stay parked until an interrupt is pending on this CPU; then resume.
        if bus.ctl[self.id].waiting {
            if bus.clint.mtime >= self.timer_deadline {
                self.update_timers(bus);
            }
            if !bus.gic.irq_line[self.id] {
                return (0, None);
            }
            bus.ctl[self.id].waiting = false;
        }
        #[cfg(unix)]
        self.jit_prepare(bus);
        let mut done = 0;
        while done < n {
            let k = (n - done).min(BATCH);
            if single_cpu { bus.clint.mtime += k; } else { bus.clint.mtime += bus.ticks(k); }
            if self.pre(bus) {
                done += 1;
                continue;
            }
            let mut j = 0;
            while j < k {
                #[cfg(unix)]
                if let Some(ran) = self.try_jit(bus, k - j) {
                    j += ran as u64;
                    if let Some(s) = self.jit_stop.take() {
                        return (done + j, Some(s));
                    }
                    if ran == 0 || bus.mmio_exit.is_some() || self.recheck || bus.irq_dirty {
                        break;
                    }
                    continue;
                }
                j += 1;
                if let Err(e) = self.exec(bus) {
                    if let Err(s) = self.handle_ex(bus, e) {
                        return (done + j, Some(s));
                    }
                }
                if bus.mmio_exit.is_some() {
                    break;
                }
                if self.recheck | bus.irq_dirty {
                    break;
                }
            }
            self.recheck = false;
            bus.irq_dirty = false;
            if bus.mmio_exit.is_some() {
                return (done + j, None);
            }
            if single_cpu { bus.clint.mtime -= k - j; } else { bus.clint.mtime -= bus.ticks(k) - bus.ticks(j); }
            done += j;
            if let Some(code) = bus.halt {
                return (done, Some(Stop::Halt(code)));
            }
            if bus.reset || bus.ctl[self.id].waiting {
                if bus.ctl[self.id].waiting {
                    return (done, None);
                }
                break;
            }
            // WFI parks the CPU: report it to the VMM so it yields.
            if bus.ctl[self.id].waiting {
                return (done, None);
            }
        }
        (done, None)
    }
}
#[inline(always)]
fn pc_is_kernel(pc: u64) -> bool {
    pc >= 0xffff_0000_0000_0000
}

/// `EHYP_ARM_TRACE_PC=0xADDR[,0xADDR...]` — print registers when executing those PCs.
fn trace_pcs() -> Option<&'static std::collections::HashSet<u64>> {
    use std::sync::OnceLock;
    static T: OnceLock<Option<std::collections::HashSet<u64>>> = OnceLock::new();
    T.get_or_init(|| {
        let mut v = std::collections::HashSet::new();
        if let Some(s) = crate::envcfg::get("EHYP_ARM_TRACE_PC") {
            for tok in s.split(',') {
                let t = tok.trim().trim_start_matches("0x");
                if let Ok(a) = u64::from_str_radix(t, 16) { v.insert(a); }
            }
        }
        // EHYP_ARM_TRACE_PC_FILE: file with whitespace/comma separated hex addresses (a large watch
        // set is awkward in the environment).
        if let Some(path) = crate::envcfg::get("EHYP_ARM_TRACE_PC_FILE") {
            if let Ok(txt) = std::fs::read_to_string(path) {
                for tok in txt.split(|c: char| c == ',' || c.is_whitespace()) {
                    let t = tok.trim().trim_start_matches("0x");
                    if let Ok(a) = u64::from_str_radix(t, 16) { v.insert(a); }
                }
            }
        }
        // EHYP_ARM_TRACE_RANGE=lo-hi[,lo-hi...] (hex): print when pc is inside one of the ranges.
        if let Some(r) = crate::envcfg::get("EHYP_ARM_TRACE_RANGE") {
            for tok in r.split(',') {
                let tok = tok.trim();
                if let Some((a, b)) = tok.split_once('-') {
                    let a = u64::from_str_radix(a.trim().trim_start_matches("0x"), 16).unwrap_or(1);
                    let b = u64::from_str_radix(b.trim().trim_start_matches("0x"), 16).unwrap_or(0);
                    if a <= b {
                        let mut x = a;
                        while x <= b {
                            v.insert(x);
                            match x.checked_add(4) { Some(n) => x = n, None => break }
                        }
                    }
                }
            }
        }
        if v.is_empty() { None } else { Some(v) }
    }).as_ref()
}
