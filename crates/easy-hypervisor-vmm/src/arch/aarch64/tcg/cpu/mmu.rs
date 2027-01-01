//! AArch64 stage-1 address translation for the EL1&0 regime, 4 KiB granule,
//! up to 48-bit VA / PA, with a small ASID-tagged TLB.
//!
//! Faults are reported the way Linux expects: translation / access-flag / permission
//! faults with the level encoded in DFSC/IFSC; bus errors on the final access are
//! synchronous external aborts. Hardware A/D updates (FEAT_HAFDBS) are not
//! implemented (the ID registers say so), so the kernel manages AF/DBM in software.

use super::{Aarch64, Ex, EC_DABORT_LOWER, EC_IABORT_LOWER};
use super::super::bus::Bus;

pub const TLB_SIZE: usize = 1024;

/// Field offsets of [`TlbEntry`] used by the x86-64 JIT memory helpers.
pub(super) mod entry_off {
    pub const VPN: usize = std::mem::offset_of!(super::TlbEntry, vpn);
    pub const PPN: usize = std::mem::offset_of!(super::TlbEntry, ppn);
    pub const GEN: usize = std::mem::offset_of!(super::TlbEntry, gen);
    pub const ASID: usize = std::mem::offset_of!(super::TlbEntry, asid);
    pub const NG: usize = std::mem::offset_of!(super::TlbEntry, ng);
    pub const PERM: usize = std::mem::offset_of!(super::TlbEntry, perm);
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Access {
    Fetch = 0,
    Read = 1,
    Write = 2,
}

#[derive(Clone, Copy, Default)]
#[repr(C)]
pub struct TlbEntry {
    /// VA >> 12 (full, so TTBR0 / TTBR1 regions never alias).
    pub(crate) vpn: u64,
    /// Physical page number (PA >> 12).
    pub(crate) ppn: u64,
    pub(crate) gen: u32,
    pub(crate) asid: u16,
    pub(crate) ng: u8,
    /// Effective AP[2:1] after hierarchical APTable, UXN, PXN, and the leaf level.
    pub(crate) ap: u8,
    pub(crate) uxn: u8,
    pub(crate) pxn: u8,
    pub(crate) level: u8,
    /// Precomputed permissions: bit `el0 * 3 + access` (Fetch = 0, Read = 1, Write = 2).
    pub(crate) perm: u8,
}

// SCTLR_EL1 bits
pub const SCTLR_M: u64 = 1;
pub const SCTLR_WXN: u64 = 1 << 19;
pub const SCTLR_UWXN: u64 = 1 << 20;

impl Aarch64 {
    /// Invalidate every translation.
    pub(super) fn flush_tlb_impl(&mut self) {
        self.tlb_gen = self.tlb_gen.wrapping_add(1);
        self.fetch_vpn = 0;
        // Compiled blocks are keyed by guest VA and do not bake in any translation: every memory
        // access re-checks the software TLB inline (and exits to the interpreter on a miss). A
        // guest TLBI therefore only invalidates the TLB, NOT the translation-block cache. Clearing
        // TBs here made every kernel TLBI (context switches, page-table updates) re-translate the
        // whole working set and dropped throughput by >50x.
    }

    /// ASID currently in effect (TCR_EL1.A1 picks which TTBR holds it).
    pub(super) fn update_asid(&mut self) {
        let src = if self.tcr >> 22 & 1 == 1 { self.ttbr1 } else { self.ttbr0 };
        self.asid = (src >> 48) as u16;
        self.fetch_vpn = 0;
    }

    fn fault(&self, acc: Access, va: u64, fsc: u32) -> Ex {
        match acc {
            Access::Fetch => Ex::sync(EC_IABORT_LOWER, fsc, Some(va), false),
            Access::Read => Ex::sync(EC_DABORT_LOWER, fsc, Some(va), false),
            Access::Write => Ex::sync(EC_DABORT_LOWER, fsc | 1 << 6, Some(va), false),
        }
    }

    fn perm_ok(&self, e: &TlbEntry, el0: bool, acc: Access) -> bool {
        let (ap_el0, ap_ro) = (e.ap & 1 == 1, e.ap & 2 == 2);
        let writable = !ap_ro;
        // Diagnostic: EHYP_ARM_IGNORE_PXN=1 treats PXN as 0 (ELF1 fetch allowed from PXN pages).
        static IGNORE_PXN: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        let ignore_pxn = *IGNORE_PXN.get_or_init(|| crate::envcfg::flag("EHYP_ARM_IGNORE_PXN"));
        match acc {
            Access::Fetch => {
                // QEMU's get_S1prot() for AArch64 (target/arm/ptw.c):
                //   EL1 fetch allowed iff !(pxn || (user_rw & PAGE_WRITE))  -- and then WXN
                //   is also honoured (if SCTLR_WXN && writable -> no exec).
                // SCTLR_UWXN is an AArch32-only bit (QEMU: "v7 onward, AArch32 only") and must
                // NOT deny EL1 fetch on AArch64; our old check applied it (SCTLR bit28/20 set by
                // Windows) and rejected legitimate kernel executions of EL0-accessible read-only
                // image pages.  EHYP_ARM_IGNORE_PXN=1 additionally ignores PXN/UXN.
                if ignore_pxn {
                    if el0 { ap_el0 } else { true }
                } else if el0 {
                    ap_el0 && e.uxn == 0
                } else {
                    // pxn, or an EL0-writable page (user_rw & PAGE_WRITE), denies EL1 fetch
                    e.pxn == 0
                        && !(ap_el0 && writable)
                        && !(self.sctlr & SCTLR_WXN != 0 && writable)
                }
            }
            Access::Read => !el0 || ap_el0,
            Access::Write => writable && (!el0 || ap_el0),
        }
    }

    /// Translate `va` for an access performed at the current EL (or as EL0 when `el0`).
    #[inline(always)]
    pub(super) fn translate(&mut self, bus: &mut Bus, va: u64, acc: Access, el0: bool) -> Result<u64, Ex> {
        if self.sctlr & SCTLR_M == 0 {
            return Ok(va & 0x0000_ffff_ffff_ffff);
        }
        let el0 = el0 || self.el == 0;
        let vpn = va >> 12;
        let e = &self.tlb[(vpn as usize) & (TLB_SIZE - 1)];
        if e.vpn == vpn && e.gen == self.tlb_gen && (e.ng == 0 || e.asid == self.asid) {
            if e.perm >> (el0 as u8 * 3 + acc as u8) & 1 != 0 {
                return Ok(e.ppn << 12 | (va & 0xfff));
            }
            let level = e.level;
            if crate::envcfg::flag("EHYP_ARM_MMU_TRACE") {
                eprintln!("[arm-mmu] cached perm deny va={:#x} acc={:?} el0={} el={} perm={:#x} level={}",
                    va, acc, el0, self.el, e.perm, level);
            }
            return Err(self.fault(acc, va, 0x0c + level as u32));
        }
        self.walk(bus, va, acc, el0)
    }

    #[cold]
    #[inline(never)]
    fn walk(&mut self, bus: &mut Bus, va: u64, acc: Access, el0: bool) -> Result<u64, Ex> {
        let tcr = self.tcr;
        // select the translation table by VA[55] (top-byte-ignore aware)
        let hi = (va >> 55) & 1 == 1;
        let tbi = if hi { tcr >> 38 & 1 == 1 } else { tcr >> 37 & 1 == 1 };
        let top = if tbi { 55 } else { 63 };
        let (tsz, epd, tg, ttbr) = if hi {
            ((tcr >> 16) & 63, tcr >> 23 & 1 == 1, (tcr >> 30) & 3, self.ttbr1)
        } else {
            (tcr & 63, tcr >> 7 & 1 == 1, (tcr >> 14) & 3, self.ttbr0)
        };
        // VA size from TnSZ (16..=48 bits for the 4 KiB granule; T0SZ=24 is 40-bit VA and still
        // needs a level-0 table, so the clamp must be at 48, not 39).
        let iasize = 64 - tsz.clamp(16, 48) as u32; // 16..=48
        // bits [top:iasize] must all equal the region select bit
        let ext = (va << (63 - top)) as i64 >> (63 - top); // sign-extend from `top`
        let want = if hi { u64::MAX } else { 0 };
        let upper_ok = (ext as u64 >> iasize) == (want >> iasize);
        let granule_ok = if hi { tg == 2 } else { tg == 0 };
        if !upper_ok || epd || !granule_ok {
            return Err(self.fault(acc, va, 0x04));
        }
        // the VA with the tag byte replaced by the region's sign bits
        let canon = if hi { va | (0xffu64 << 56) } else { va & 0x00ff_ffff_ffff_ffff };

        // Initial lookup level: 4 KiB granule, 9 index bits per level, 12 offset bits.
        // levels = ceil((iasize - 12) / 9), start = 4 - levels (48-bit -> 0, 39-bit -> 1).
        let levels = (iasize - 12 + 8) / 9;
        let start = 4 - levels.min(4);
        let mut level = start;
        let start_shift = 12 + 9 * (3 - start);
        let tbl_bits = (iasize.saturating_sub(start_shift)).max(3); // log2(entries of the first-level table)
        let mut table = ttbr & 0x0000_ffff_ffff_ffff & !((1u64 << tbl_bits) - 1);
        let (mut aptable, mut uxnt, mut pxnt) = (0u8, false, false);
        let mut leaf_pa: Option<u64> = None;
        let leaf = loop {
            let shift = 12 + 9 * (3 - level);
            let mask = if level == start { (1u64 << (iasize - shift)) - 1 } else { 0x1ff };
            let idx = (canon >> shift) & mask;
            let entry_pa = table + idx * 8;
            leaf_pa = Some(entry_pa);
            let desc = bus
                .read(entry_pa, 8)
                .map_err(|_| self.fault(acc, va, 0x14 + level as u32))?; // external abort on walk
            if desc & 1 == 0 {
                return Err(self.fault(acc, va, 0x04 + level as u32));
            }
            let is_table = desc & 2 != 0;
            if level == 3 {
                if !is_table {
                    return Err(self.fault(acc, va, 0x04 + level as u32));
                }
                break (desc, level);
            }
            if is_table {
                aptable |= (desc >> 61 & 3) as u8;
                uxnt |= desc >> 60 & 1 == 1;
                pxnt |= desc >> 59 & 1 == 1;
                table = desc & 0x0000_ffff_ffff_f000;
                level += 1;
                continue;
            }
            if level == 0 {
                return Err(self.fault(acc, va, 0x04)); // no level-0 blocks with 4K
            }
            break (desc, level);
        };
        let (desc, level) = leaf;
        if desc >> 10 & 1 == 0 {
            // Hardware access-flag update is not advertised (ID_AA64MMFR1_EL1.HAFDBS=0), so a
            // software AF fault is the architecturally expected behavior. But Windows' image
            // pages are created with AF=0 by winload and its system-fault path treats a fault on
            // a PXN=UXN=1 leaf as an NX execution violation -> bugcheck 0xFC (MiCheckSystemNxFault)
            // before ever retrying with AF.  Set the AF bit in memory and continue instead, like
            // a CPU that performs hardware AF updates.
            if !crate::envcfg::flag("EHYP_ARM_NO_AF_FIX") {
                if let Some(pa) = leaf_pa {
                    let _ = bus.write(pa, 8, desc | (1u64 << 10));
                }
            } else {
                return Err(self.fault(acc, va, 0x08 + level as u32)); // access flag
            }
        }
        let shift = 12 + 9 * (3 - level);
        let pa_base = desc & 0x0000_ffff_ffff_f000 & !((1u64 << shift) - 1);
        let pa = pa_base | (canon & ((1u64 << shift) - 1));
        let mut ap = (desc >> 6 & 3) as u8;
        if aptable & 1 == 1 {
            ap &= !1; // APTable[0]: no EL0 access
        }
        if aptable & 2 == 2 {
            ap |= 2; // APTable[1]: read-only
        }
        let e = TlbEntry {
            vpn: canon >> 12,
            gen: self.tlb_gen,
            ppn: pa >> 12,
            asid: self.asid,
            ng: (desc >> 11 & 1 == 1) as u8,
            ap,
            uxn: (desc >> 54 & 1 == 1 || uxnt) as u8,
            pxn: (desc >> 53 & 1 == 1 || pxnt) as u8,
            level: level as u8,
            perm: 0,
        };
        let mut e = e;
        for (k, a) in [Access::Fetch, Access::Read, Access::Write].into_iter().enumerate() {
            e.perm |= (self.perm_ok(&e, false, a) as u8) << k | (self.perm_ok(&e, true, a) as u8) << (3 + k);
        }
        if !self.perm_ok(&e, el0, acc) {
            if crate::envcfg::flag("EHYP_ARM_MMU_TRACE") {
                eprintln!("[arm-mmu] perm deny va={:#x} acc={:?} el0={} el={} ap={} uxn={} pxn={} level={} sctlr={:#x} desc={:#x} aptable={}",
                    va, acc, el0, self.el, e.ap, e.uxn, e.pxn, level, self.sctlr, desc, aptable);
                // dump the descriptor hierarchy for this VA: table entries and the leaf's raw bits
                let mut t = self.ttbr0 & 0x0000_ffff_ffff_f000;
                let mut lv = 0;
                while lv < 3 {
                    let shift = 12 + 9 * (3 - lv);
                    let idx = (va >> shift) & 0x1ff;
                    let d = bus.read(t + idx * 8, 8).unwrap_or(0);
                    eprintln!("[arm-mmu]   L{} idx={:#x} desc={:#x} bits[63:52]={:#x} ap[7:6]={} sh[9:8]={} af={}", lv, idx, d, d >> 52, (d >> 6) & 3, (d >> 8) & 3, (d >> 10) & 1);
                    if d & 3 == 3 { t = d & 0x0000_ffff_ffff_f000; lv += 1; } else { break; }
                }
            }
            return Err(self.fault(acc, va, 0x0c + level as u32));
        }
        let slot = (e.vpn as usize) & (TLB_SIZE - 1);
        self.tlb[slot] = e;
        Ok(pa)
    }

    /// Data read of `n` bytes (1/2/4/8) at virtual address `va`.
    pub(super) fn rd(&mut self, bus: &mut Bus, va: u64, n: usize) -> Result<u64, Ex> {
        if self.sctlr & SCTLR_M == 0 {
            return bus.read(va & 0x0000_ffff_ffff_ffff, n).map_err(|_| self.abort(va, false));
        }
        if (va & 0xfff) as usize + n > 0x1000 {
            let mut v = 0;
            for k in 0..n {
                v |= self.rd(bus, va.wrapping_add(k as u64), 1)? << (8 * k);
            }
            return Ok(v);
        }
        let pa = self.translate(bus, va, Access::Read, self.unpriv)?;
        bus.read(pa, n).map_err(|_| self.abort(va, false))
    }

    /// Data write of `n` bytes (1/2/4/8) at virtual address `va`.
    pub(super) fn wr(&mut self, bus: &mut Bus, va: u64, n: usize, v: u64) -> Result<(), Ex> {
        if let Some(w) = watch_wr() {
            for &(a, l) in w {
                if va >= a && va < a + l {
                    eprintln!("[arm-watch] wr va={:#x} n={} v={:#x} pc={:#x} x30={:#x}", va, n, v, self.pc, self.x[30]);
                }
            }
        }
        if self.sctlr & SCTLR_M == 0 {
            return bus.write(va & 0x0000_ffff_ffff_ffff, n, v).map_err(|_| self.abort(va, true));
        }
        if (va & 0xfff) as usize + n > 0x1000 {
            // translate every byte first so a fault leaves memory untouched
            let mut pas = [0u64; 8];
            for (k, pa) in pas.iter_mut().enumerate().take(n) {
                *pa = self.translate(bus, va.wrapping_add(k as u64), Access::Write, self.unpriv)?;
            }
            for (k, pa) in pas.iter().enumerate().take(n) {
                bus.write(*pa, 1, v >> (8 * k)).map_err(|_| self.abort(va, true))?;
                #[cfg(unix)]
                self.check_code_write(bus, *pa);
            }
            return Ok(());
        }
        let pa = self.translate(bus, va, Access::Write, self.unpriv)?;
        bus.write(pa, n, v).map_err(|_| self.abort(va, true))?;
        #[cfg(unix)]
        self.check_code_write(bus, pa & !0xfff);
        Ok(())
    }

    /// Fetch the instruction word at pc.
    ///
    /// Fast path: one unaligned 32-bit load through `fetch_ptr` (host address of the current guest
    /// code page), like QEMU's direct host-pointer instruction fetch. The page is re-derived only
    /// when the virtual page or EL changes (or `run_tcg` resets the cache).
    #[inline(always)]
    pub(super) fn fetch(&mut self, bus: &mut Bus) -> Result<u32, Ex> {
        let pc = self.pc;
        if self.fetch_vpn == (pc >> 12) + 1 && self.fetch_el == self.el {
            let po = (pc & 0xfff) as usize;
            // SAFETY: `fetch_ptr` is the host address of a 4 KiB guest code page inside the
            // bus's RAM (which never moves during a vCPU run); `po` is within that page.
            let w = unsafe { std::ptr::read_unaligned((self.fetch_ptr as *const u8).add(po) as *const u32) };
            return Ok(u32::from_le(w));
        }
        self.fetch_slow(bus)
    }

    #[cold]
    #[inline(never)]
    fn fetch_slow(&mut self, bus: &mut Bus) -> Result<u32, Ex> {
        let pc = self.pc;
        let pa = self.translate(bus, pc, Access::Fetch, false)?;
        let w = bus.read(pa, 4).map_err(|_| Ex::sync(EC_IABORT_LOWER, 0x10, Some(pc), false))?;
        if let Some(off) = bus.ram_off(pa & !0xfff, 0x1000) {
            // SAFETY: `off` is inside the bus's RAM slice, which outlives the vCPU run.
            self.fetch_ptr = unsafe { bus.ram().as_ptr().add(off) } as usize;
            self.fetch_vpn = (pc >> 12) + 1;
            self.fetch_el = self.el;
        }
        Ok(w as u32)
    }

    /// DC ZVA: zero the 64-byte block containing `va`.
    pub(super) fn dc_zva(&mut self, bus: &mut Bus, va: u64) -> Result<(), Ex> {
        let base = va & !63;
        let pa = self.translate(bus, base, Access::Write, false)?;
        for k in 0..8 {
            bus.write(pa + 8 * k, 8, 0).map_err(|_| self.abort(base, true))?;
        }
        #[cfg(unix)]
        self.check_code_write(bus, pa & !0xfff);
        Ok(())
    }
}
/// `EHYP_ARM_WATCH_WR=0xADDR[,0xADDR...]` — log guest stores to those addresses (diagnostic).
fn watch_wr() -> Option<&'static [(u64, u64)]> {
    use std::sync::OnceLock;
    static W: OnceLock<Option<Vec<(u64, u64)>>> = OnceLock::new();
    W.get_or_init(|| {
        let s = crate::envcfg::get("EHYP_ARM_WATCH_WR")?;
        let mut v = Vec::new();
        for tok in s.split(',') {
            let t = tok.trim().trim_start_matches("0x");
            if let Ok(a) = u64::from_str_radix(t, 16) {
                v.push((a, 8));
            }
        }
        if v.is_empty() { None } else { Some(v) }
    }).as_deref()
}
