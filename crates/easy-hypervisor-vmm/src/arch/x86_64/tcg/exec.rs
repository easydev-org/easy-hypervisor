//! x86-64 instruction interpreter for the TCG backend.
//!
//! Decodes and executes one instruction per `step()`. Supports the common integer instructions
//! (MOV/ALU/shift/bit ops/string ops/stack/branches/calls/returns), the system instructions a
//! Linux kernel needs (CPUID, RDMSR/WRMSR, CR accesses, IN/OUT, HLT, SYSCALL/SYSRET, IRET, CLI/STI,
//! LGDT/LIDT, MOV to/from segments), and x87/SSE as NOPs where the kernel only probes for them.

use super::cpu::*;

thread_local! {
    /// Start RIP of the instruction currently being executed (diagnostics: undo-watch).
    pub static LAST_START_RIP: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// Recent RIP ring (diagnostics under EHYP_X86_TCG_TRACE).
pub static RIP_RING: std::sync::Mutex<Option<std::collections::VecDeque<(u64, u64)>>> =
    std::sync::Mutex::new(None);

fn ring_push(rip: u64, rsp: u64) {
    let mut g = RIP_RING.lock().unwrap_or_else(|e| e.into_inner());
    let q = g.get_or_insert_with(|| std::collections::VecDeque::with_capacity(1024));
    if q.len() >= 1024 {
        q.pop_front();
    }
    q.push_back((rip, rsp));
}

pub fn ring_dump() -> String {
    let g = RIP_RING.lock().unwrap_or_else(|e| e.into_inner());
    match g.as_ref() {
        Some(q) => q.iter().rev().take(1024).rev().map(|x| format!("{:#x}:{:#x}", x.0, x.1)).collect::<Vec<_>>().join(" "),
        None => String::new(),
    }
}

/// What one `step` produced.
pub enum StepDone {
    /// One instruction completed (RIP advanced).
    Done,
    /// HLT executed.
    Halt,
    /// Shutdown / triple fault.
    Shutdown,
}

/// Operand size in bytes for the current instruction.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Sz {
    B = 1,
    W = 2,
    D = 4,
    Q = 8,
}

impl Sz {
    fn bytes(self) -> usize {
        self as usize
    }
}

pub struct Exec<'a> {
    pub cpu: &'a mut X86Cpu,
    pub bus: &'a mut Bus,
    pub now_ns: u64,
    /// Deferred RIP-relative base (segment base + disp) for the current instruction's memory
    /// operand. Resolved against the RIP *after* any immediate bytes have been fetched.
    riprel: Option<u64>,
}

struct Prefix {
    p66: bool,
    p67: bool,
    rep: u8, // 0, 0xf2 (repne), 0xf3 (rep)
    seg: Option<usize>,
    rex: u8,
    lock: bool,
}

impl<'a> Exec<'a> {
    pub fn new(cpu: &'a mut X86Cpu, bus: &'a mut Bus, now_ns: u64) -> Self {
        Exec { cpu, bus, now_ns, riprel: None }
    }

    fn long(&self) -> bool {
        self.cpu.long_mode()
    }

    fn default_sz(&self, p: &Prefix) -> Sz {
        if p.rex & 8 != 0 {
            Sz::Q
        } else if self.long() {
            if p.p66 { Sz::W } else { Sz::D }
        } else if self.cpu.code_mode16() {
            // 16-bit code: default operand size is 16 bits; 0x66 selects 32 bits.
            if p.p66 { Sz::D } else { Sz::W }
        } else if p.p66 {
            Sz::W
        } else {
            Sz::D
        }
    }

    fn fetch8(&mut self) -> Result<u8, Stop> {
        // RIP/EIP is the offset inside CS; the linear address the CPU fetches from is
        // CS.base + RIP outside long mode. In long mode CS.base is ignored (flat 64-bit /
        // compatibility code). Without adding CS.base the AP brought up via SIPI in real
        // mode (CS.base = vector<<12, EIP = 0) executed from linear 0 instead of the
        // trampoline page (UD op=0x6 at rip=0x1 and "CPU1 failed to report alive state").
        let va = if self.cpu.long_mode() {
            self.cpu.rip
        } else {
            self.cpu.cs.base.wrapping_add(self.cpu.rip)
        };
        let lo = self.cpu.rip;
        let b = self.cpu.fetch8(self.bus, va)?;
        self.cpu.rip = lo.wrapping_add(1);
        Ok(b)
    }

    fn fetch(&mut self, n: usize) -> Result<u64, Stop> {
        let mut v = 0u64;
        for i in 0..n {
            v |= (self.fetch8()? as u64) << (8 * i);
        }
        Ok(v)
    }

    fn s8(&mut self) -> Result<i64, Stop> {
        Ok(self.fetch8()? as i8 as i64)
    }

    fn s32(&mut self) -> Result<i64, Stop> {
        Ok(self.fetch(4)? as u32 as i32 as i64)
    }

    /// Fetch an immediate of the given size (sign-extended when `sext`).
    fn imm(&mut self, sz: Sz, sext: bool) -> Result<u64, Stop> {
        let n = if sext && sz == Sz::Q { 4 } else { sz.bytes() };
        let v = self.fetch(n.min(8))?;
        if sext && n < 8 {
            let sign = 1u64 << (n * 8 - 1);
            let mask = if n == 4 { !0u32 as u64 } else { (1u64 << (n * 8)) - 1 };
            if v & sign != 0 {
                return Ok((v | !mask) & mask_or_all(sz));
            }
            return Ok(v & mask_or_all(sz));
        }
        Ok(v & mask_or_all(sz))
    }

    fn zx(v: u64, sz: Sz) -> u64 {
        v & mask_or_all(sz)
    }

    fn reg(&self, r: u8, sz: Sz) -> u64 {
        self.cpu.regs[(r & 15) as usize] & mask_or_all(sz)
    }

    fn set_reg(&mut self, r: u8, sz: Sz, v: u64) {
        let idx = (r & 15) as usize;
        let v = v & mask_or_all(sz);
        match sz {
            Sz::Q => self.cpu.regs[idx] = v,
            Sz::D => self.cpu.regs[idx] = v,
            Sz::W => self.cpu.regs[idx] = (self.cpu.regs[idx] & !0xffff) | v,
            Sz::B => self.cpu.regs[idx] = (self.cpu.regs[idx] & !0xff) | v,
        }
    }

    fn read_gpr_byte(&self, r: u8, has_rex: bool) -> u64 {
        // Without REX: 0..3 = AL/CL/DL/BL, 4..7 = AH/CH/DH/BH. With REX, 4..7 mean SPL/BPL/SIL/DIL.
        if !has_rex && (4..8).contains(&r) {
            (self.cpu.regs[(r - 4) as usize] >> 8) & 0xff
        } else {
            self.cpu.regs[(r & 15) as usize] & 0xff
        }
    }

    fn write_gpr_byte(&mut self, r: u8, has_rex: bool, v: u64) {
        if !has_rex && (4..8).contains(&r) {
            let idx = (r - 4) as usize;
            self.cpu.regs[idx] = (self.cpu.regs[idx] & !0xff00) | ((v & 0xff) << 8);
        } else {
            let idx = (r & 15) as usize;
            self.cpu.regs[idx] = (self.cpu.regs[idx] & !0xff) | (v & 0xff);
        }
    }

    fn get_r(&self, r: u8, sz: Sz, has_rex: bool) -> u64 {
        if sz == Sz::B {
            self.read_gpr_byte(r, has_rex)
        } else {
            self.reg(r, sz)
        }
    }

    fn put_r(&mut self, r: u8, sz: Sz, v: u64, has_rex: bool) {
        if sz == Sz::B {
            self.write_gpr_byte(r, has_rex, v)
        } else {
            self.set_reg(r, sz, v)
        }
    }

    fn flags(&self) -> u64 {
        self.cpu.rflags
    }
    fn setf(&mut self, mask: u64, on: bool) {
        if on {
            self.cpu.rflags |= mask;
        } else {
            self.cpu.rflags &= !mask;
        }
    }

    fn seg_base(&self, p: &Prefix) -> Result<u64, Stop> {
        // Real mode: the segment base is selector<<4 too (load_seg sets it there). Returning 0
        // would make the AP trampoline's absolute 16-bit references hit low memory instead of the
        // trampoline page.
        if !self.cpu.protected_mode() {
            let s = p.seg.unwrap_or(DS);
            return Ok(match s {
                ES => self.cpu.es.base,
                CS => self.cpu.cs.base,
                SS => self.cpu.ss.base,
                DS => self.cpu.ds.base,
                FS => self.cpu.fs.base,
                GS => self.cpu.gs.base,
                _ => 0,
            });
        }
        let s = p.seg.unwrap_or(DS);
        if self.long() {
            match s {
                FS => return Ok(self.cpu.msr.fs_base),
                GS => return Ok(self.cpu.msr.gs_base),
                _ => return Ok(0),
            }
        }
        Ok(match s {
            ES => self.cpu.es.base,
            CS => self.cpu.cs.base,
            SS => self.cpu.ss.base,
            DS => self.cpu.ds.base,
            FS => self.cpu.fs.base,
            GS => self.cpu.gs.base,
            _ => 0,
        })
    }

    fn fetch_ea_rm_index(&mut self, p: &Prefix) -> Result<(Option<u64>, u8, bool, u8), Stop> {
        // ea() returns (addr, reg, is_mem); recompute rm index from the last ModRM byte is
        // awkward, so this helper duplicates the fetch and returns rm too.
        let m = self.fetch8()?;
        let md = m >> 6;
        let reg = ((m >> 3) & 7) | if p.rex & 4 != 0 { 8 } else { 0 };
        let rm_low = m & 7;
        let rm = rm_low | if p.rex & 1 != 0 { 8 } else { 0 };
        if md == 3 {
            return Ok((None, reg, false, rm));
        }
        let mut base: Option<u8> = None;
        let mut index: Option<(u8, u8)> = None;
        let mut disp: i64 = 0;
        let mut riprel = false;
        let addr_sz_long = self.long() && !p.p67;
        // 16-bit addressing mode (real mode, 16-bit protected-mode code, or 32-bit code with a
        // 67 prefix): the ModRM r/m field selects a 16-bit base (BX/BP/SI/DI), NOT SIB. Without
        // this the AP trampoline's `lock bts dword [0x5018], 0` (which uses mod=00 r/m=110 =>
        // disp16) was decoded as [BP] and the decoder ran off the rails (#GP at the next
        // instruction; "CPU1 failed to report alive state").
        let addr16 = !self.long() && !addr_sz_long && (self.cpu.code_mode16() != p.p67);
        if addr16 {
            // 16-bit addressing: rm=6 is [BP] with disp or direct disp16 when mod=0.
            let rm16 = rm_low;
            if md == 0 && rm16 == 6 {
                disp = self.fetch(2)? as u16 as i64;
            } else {
                // base register per Intel table: 0=[BX+SI],1=[BX+DI],2=[BP+SI],3=[BP+DI],
                // 4=[SI],5=[DI],6=[BP],7=[BX].
                base = Some(match rm16 {
                    0 | 1 | 7 => 3, // BX
                    2 | 3 | 6 => 5, // BP
                    _ => 6,         // SI/DI: no base reg, handled via index below
                });
                if rm16 == 0 || rm16 == 1 || rm16 == 2 || rm16 == 3 {
                    index = Some((if rm16 & 1 == 0 { 6 } else { 7 }, 0)); // SI/DI
                }
                if rm16 == 4 || rm16 == 5 {
                    base = None;
                    index = Some((if rm16 == 4 { 6 } else { 7 }, 0));
                }
                if md == 1 {
                    disp = self.s8()?;
                } else if md == 2 {
                    disp = self.fetch(2)? as u16 as i64;
                }
            }
            let sb = self.seg_base(p)?;
            let mut a: u64 = 0;
            if let Some(b) = base {
                a = a.wrapping_add(self.reg(b, Sz::D) & 0xffff);
            }
            if let Some((idx, _scale)) = index {
                a = a.wrapping_add(self.reg(idx, Sz::D) & 0xffff);
            }
            a = a.wrapping_add(disp as u64) & 0xffff;
            // The segment base is part of the linear address right here: do NOT leave it out
            // for read_linear/write_linear (which would add DS again or use a flat address).
            return Ok((Some(sb.wrapping_add(a)), reg, true, rm));
        }
        if rm_low == 4 {
            let sib = self.fetch8()?;
            let scale = sib >> 6;
            let idx = ((sib >> 3) & 7) | if p.rex & 2 != 0 { 8 } else { 0 };
            let b = (sib & 7) | if p.rex & 1 != 0 { 8 } else { 0 };
            if idx != 4 {
                index = Some((idx, scale));
            }
            if md == 0 && (sib & 7) == 5 {
                disp = self.s32()?;
            } else {
                base = Some(b);
            }
        } else if md == 0 && rm_low == 5 {
            if addr_sz_long {
                riprel = true;
                disp = self.s32()?;
            } else {
                disp = self.fetch(4)? as u32 as i64;
            }
        } else {
            base = Some(rm);
        }
        if md == 1 && !riprel {
            disp = self.s8()?;
        } else if md == 2 && !riprel {
            disp = self.s32()?;
        }
        let sb = self.seg_base(p)?;
        if self.long() && !p.p67 {
            if riprel {
                self.riprel = Some(sb.wrapping_add(disp as u64));
                return Ok((Some(0), reg, true, rm));
            }
            let mut a = base.map(|b| self.reg(b, Sz::Q)).unwrap_or(0);
            if let Some((idx, scale)) = index {
                a = a.wrapping_add(self.reg(idx, Sz::Q).wrapping_shl(scale as u32));
            }
            a = a.wrapping_add(disp as u64);
            return Ok((Some(a.wrapping_add(sb)), reg, true, rm));
        }
        let mut a: u64 = 0;
        if let Some(b) = base {
            a = a.wrapping_add(self.reg(b, Sz::D));
        }
        if let Some((idx, scale)) = index {
            a = a.wrapping_add((self.reg(idx, Sz::D) as u32 as u64).wrapping_shl(scale as u32));
        }
        a = a.wrapping_add(disp as u64);
        if !self.long() {
            a &= 0xffff_ffff;
        }
        Ok((Some(a.wrapping_add(sb)), reg, true, rm))
    }

    /// Resolve a deferred RIP-relative address now that all immediate bytes are fetched.
    fn fix_va(&mut self, va: Option<u64>) -> Option<u64> {
        // Idempotent: a read-then-write instruction resolves the same deferred RIP-relative
        // address twice; `riprel` is cleared at the start of the next instruction.
        if let Some(base) = self.riprel {
            return Some(self.cpu.rip.wrapping_add(base));
        }
        va
    }

    fn read_operand(&mut self, va: Option<u64>, rm: u8, sz: Sz, has_rex: bool) -> Result<u64, Stop> {
        let va = self.fix_va(va);
        match va {
            Some(a) => self.cpu.read_linear(self.bus, a, sz.bytes()),
            None => Ok(self.get_r(rm, sz, has_rex)),
        }
    }

    fn write_operand(&mut self, va: Option<u64>, rm: u8, sz: Sz, v: u64, has_rex: bool) -> Result<(), Stop> {
        let va = self.fix_va(va);
        match va {
            Some(a) => self.cpu.write_linear(self.bus, a, sz.bytes(), v),
            None => {
                self.put_r(rm, sz, v, has_rex);
                Ok(())
            }
        }
    }

    // ---- flag helpers -------------------------------------------------------------------

    fn parity(b: u8) -> bool {
        (b.count_ones() & 1) == 0
    }

    fn set_szp(&mut self, r: u64, sz: Sz) {
        let bits = sz.bytes() * 8;
        let m = mask_or_all(sz);
        let r = r & m;
        let sign = 1u64 << (bits - 1);
        self.setf(PF, Self::parity(r as u8));
        self.setf(ZF, r == 0);
        self.setf(SF, r & sign != 0);
        let _ = m;
    }

    fn alu(&mut self, op: u8, a: u64, b: u64, sz: Sz) -> u64 {
        let bits = sz.bytes() as u32 * 8;
        let m = mask_or_all(sz);
        let a = a & m;
        let b = b & m;
        let sign = 1u64 << (bits - 1);
        let carry_in = if self.flags() & CF != 0 { 1u64 } else { 0 };
        let (r, cf, of, af) = match op {
            0 => {
                // ADD
                let r = a.wrapping_add(b) & m;
                let cf = (a as u128 + b as u128) >> bits != 0;
                let of = ((a ^ r) & (b ^ r) & sign) != 0;
                let af = ((a ^ b ^ r) & 0x10) != 0;
                (r, cf, of, af)
            }
            1 => {
                // OR
                let r = (a | b) & m;
                (r, false, false, false)
            }
            2 => {
                // ADC
                let r = a.wrapping_add(b).wrapping_add(carry_in) & m;
                let cf = (a as u128 + b as u128 + carry_in as u128) >> bits != 0;
                let of = ((a ^ r) & (b ^ r) & sign) != 0;
                let af = ((a ^ b ^ r) & 0x10) != 0;
                (r, cf, of, af)
            }
            3 => {
                // SBB
                let sub = b.wrapping_add(carry_in);
                let r = a.wrapping_sub(sub) & m;
                let cf = (a as u128) < (b as u128 + carry_in as u128);
                let of = ((a ^ b) & (a ^ r) & sign) != 0;
                let af = ((a ^ b ^ r) & 0x10) != 0;
                (r, cf, of, af)
            }
            4 => {
                // AND
                let r = (a & b) & m;
                (r, false, false, false)
            }
            5 | 7 => {
                // SUB / CMP
                let r = a.wrapping_sub(b) & m;
                let cf = (a & m) < (b & m);
                let of = ((a ^ b) & (a ^ r) & sign) != 0;
                let af = ((a ^ b ^ r) & 0x10) != 0;
                (r, cf, of, af)
            }
            6 => {
                // XOR
                let r = (a ^ b) & m;
                (r, false, false, false)
            }
            _ => (a, false, false, false),
        };
        self.setf(CF, cf);
        self.setf(OF, of);
        self.setf(AF, af);
        self.set_szp(r, sz);
        r
    }

    fn cond(&self, cc: u8) -> bool {
        let f = self.flags();
        let cf = f & CF != 0;
        let zf = f & ZF != 0;
        let sf = f & SF != 0;
        let of = f & OF != 0;
        let pf = f & PF != 0;
        match cc & 15 {
            0 => of,
            1 => !of,
            2 => cf,
            3 => !cf,
            4 => zf,
            5 => !zf,
            6 => cf || zf,
            7 => !cf && !zf,
            8 => sf,
            9 => !sf,
            10 => pf,
            11 => !pf,
            12 => sf != of,
            13 => sf == of,
            14 => zf || sf != of,
            _ => !zf && sf == of,
        }
    }

    fn jmp_rel(&mut self, rel: i64) {
        if self.long() {
            self.cpu.rip = self.cpu.rip.wrapping_add(rel as u64);
        } else if self.cpu.code_mode16() {
            // 16-bit IP wraps at 0xffff. Do not add `rel` twice (the old code added rel once to
            // form rip and then again in the wrap expression: the AP trampoline's `jnc` / back
            // `jmp` landed at 0x1000 instead of 0x100e/0x101e, re-entering the spinlock and
            // spinning in `pause` forever -> "CPU1 failed to report alive state").
            self.cpu.rip = ((self.cpu.rip as u32).wrapping_add(rel as u32)) as u64 & 0xffff;
        } else {
            self.cpu.rip = (self.cpu.rip as u32).wrapping_add(rel as u32) as u64 & 0xffff_ffff;
        }
    }

    fn shift(&mut self, op: u8, val: u64, count: u64, sz: Sz) -> u64 {
        let bits = sz.bytes() as u32 * 8;
        let m = mask_or_all(sz);
        let c = (count & 0x3f) as u32;
        let masked_count = if sz == Sz::Q { c } else { c & 31 };
        let val = val & m;
        if masked_count == 0 {
            return val;
        }
        let sign = 1u64 << (bits - 1);
        // Group-2 encodings: /0 ROL, /1 ROR, /2 RCL, /3 RCR, /4 SHL, /5 SHR, /6 SAL (== SHL),
        // /7 SAR.
        let (r, cf) = match op {
            0 => {
                // ROL
                let s = masked_count % bits;
                let r = ((val << s) | (val >> (bits - s))) & m;
                (r, r & 1 != 0)
            }
            1 => {
                // ROR
                let s = masked_count % bits;
                let r = ((val >> s) | (val << (bits - s))) & m;
                (r, (r & sign) != 0)
            }
            2 => {
                // RCL
                let s = masked_count % bits;
                let cin = if self.flags() & CF != 0 { 1u64 } else { 0 };
                let r = if s == 0 {
                    val
                } else {
                    ((val << s) | (cin << (s - 1)) | (val >> (bits - s + 1))) & m
                };
                let cf = if s == 0 { cin != 0 } else { (val >> (bits - s)) & 1 != 0 };
                (r, cf)
            }
            3 => {
                // RCR
                let s = masked_count % bits;
                let cin = if self.flags() & CF != 0 { 1u64 } else { 0 };
                let r = if s == 0 {
                    val
                } else {
                    ((val >> s) | (cin << (bits - s)) | (val << (bits - s + 1))) & m
                };
                let cf = if s == 0 { cin != 0 } else { (val >> (s - 1)) & 1 != 0 };
                (r, cf)
            }
            4 | 6 => {
                // SHL / SAL
                let cf = if masked_count <= bits { (val >> (bits - masked_count)) & 1 != 0 } else { false };
                (val.wrapping_shl(masked_count) & m, cf)
            }
            5 => {
                // SHR
                let cf = if masked_count <= bits { (val >> (masked_count - 1)) & 1 != 0 } else { false };
                (((val & m) >> masked_count.min(63)) & m, cf)
            }
            7 => {
                // SAR
                let cf = if masked_count <= bits { (val >> (masked_count - 1)) & 1 != 0 } else { (val & sign) != 0 };
                let sv = sign_extend(val, bits);
                ((sv >> masked_count.min(63)) as u64 & m, cf)
            }
            _ => (val, false),
        };
        self.setf(CF, cf);
        if op == 4 || op == 5 || op == 6 || op == 7 {
            if op == 7 {
                let sv = sign_extend(val, bits);
                let full = (sv >> masked_count.min(63)) as u64;
                self.set_szp(full, sz);
            } else {
                self.set_szp(r, sz);
            }
            self.setf(OF, false);
        }
        r
    }

    // ---- main step ----------------------------------------------------------------------

    pub fn step(&mut self) -> Result<StepDone, Stop> {
        self.bus.req = None;
        let start_rip = self.cpu.rip;
        LAST_START_RIP.with(|c| c.set(start_rip));
        if crate::envcfg::flag("EHYP_X86_TCG_TRACE") {
            ring_push(start_rip, self.cpu.regs[RSP]);
            use std::sync::atomic::{AtomicU64, Ordering};
            static N: AtomicU64 = AtomicU64::new(0);
            let n = N.fetch_add(1, Ordering::Relaxed);
            if n % 40_000_000 == 0 {
                let rsp = self.cpu.regs[RSP];
                let mut st = String::new();
                for i in 0..12u64 {
                    let v = self.cpu.read_linear(self.bus, rsp.wrapping_add(i * 8), 8).unwrap_or(0);
                    st.push_str(&format!(" {:#x}", v));
                }
                eprintln!("[x86-tcg] sample n={} apic={} rip={:#x} rsp={:#x} rax={:#x} rcx={:#x} rdx={:#x} rsi={:#x} rdi={:#x} r8={:#x} stack:{}",
                    n, self.cpu.lapic.id, start_rip, rsp, self.cpu.regs[RAX], self.cpu.regs[RCX], self.cpu.regs[RDX], self.cpu.regs[RSI], self.cpu.regs[RDI], self.cpu.regs[R8], st);
            }
        }
        if crate::envcfg::flag("EHYP_X86_TCG_TRACE") && start_rip < 0x10000 && !self.cpu.long_mode() {
            use std::sync::atomic::{AtomicU32, Ordering};
            static N: AtomicU32 = AtomicU32::new(0);
            if N.fetch_add(1, Ordering::Relaxed) < 400 {
                let mut b = [0u8; 12];
                for i in 0..12 {
                    b[i] = self.cpu.read_linear(self.bus, self.cpu.cs.base.wrapping_add(start_rip).wrapping_add(i as u64), 1).unwrap_or(0) as u8;
                }
                eprintln!("[x86-tcg] low rip={:#x} cs={:#x} cr0={:#x} rflags={:#x} ax={:#x} sp={:#x} bytes={:02x?}",
                    start_rip, self.cpu.cs.base, self.cpu.cr0, self.cpu.rflags, self.cpu.regs[RAX] & 0xffff, self.cpu.regs[RSP] & 0xffff, b);
            }
        }
        // Check pending interrupts before executing (only at instruction boundaries).
        if self.cpu.try_interrupt(self.bus, self.now_ns)? {
            return Ok(StepDone::Done);
        }
        let mut p = Prefix { p66: false, p67: false, rep: 0, seg: None, rex: 0, lock: false };
        let op = loop {
            let b = match self.fetch8() {
                Ok(b) => b,
                Err(Stop::Exception { vector: EX_PF, error_code }) => {
                    // Instruction fetch fault -> translate to #PF; if no handler -> shutdown.
                    return self.cpu.deliver(self.bus, EX_PF, error_code, false).map(|_| StepDone::Done);
                }
                Err(e) => return Err(e),
            };
            match b {
                0x66 => p.p66 = true,
                0x67 => p.p67 = true,
                0xf2 | 0xf3 => p.rep = b,
                0xf0 => p.lock = true,
                0x26 => p.seg = Some(ES),
                0x2e => p.seg = Some(CS),
                0x36 => p.seg = Some(SS),
                0x3e => p.seg = Some(DS),
                0x64 => p.seg = Some(FS),
                0x65 => p.seg = Some(GS),
                0x40..=0x4f if self.cpu.is_64() => p.rex = b,
                _ => break b,
            }
        };
        self.riprel = None;
        let res = self.exec_op(op, &mut p);
        match res {
            Ok(done) => Ok(done),
            Err(Stop::Io(req)) => {
                // I/O access: rewind RIP to the start of the instruction so the replay re-executes
                // it once the device has serviced the access.
                self.cpu.rip = start_rip;
                Err(Stop::Io(req))
            }
            Err(Stop::Exception { vector, error_code }) => {
                self.cpu.rip = start_rip;
                // Retry semantics: an exception raised while an I/O is in flight must not lose it.
                self.cpu.deliver(self.bus, vector, error_code, false)?;
                Ok(StepDone::Done)
            }
            Err(e) => {
                self.cpu.rip = start_rip;
                Err(e)
            }
        }
    }

    fn exec_op(&mut self, op: u8, p: &mut Prefix) -> Result<StepDone, Stop> {
        let sz = self.default_sz(p);
        let has_rex = p.rex != 0;
        match op {
            // ---- ALU r/m,r and r,r/m forms (00..3D) ----
            0x00..=0x3d if (op & 7) <= 5 => {
                let opn = op >> 3;
                let form = op & 7;
                if form <= 3 {
                    let (va, reg, _is_mem, rm) = self.fetch_ea_rm_index(p)?;
                    if form <= 1 {
                        // r/m, r
                        let osz = if form == 1 { sz } else { Sz::B };
                        let a = self.read_operand(va, rm, osz, has_rex)?;
                        let b = self.get_r(reg, osz, has_rex);
                        let r = self.alu(opn, a, b, osz);
                        if opn != 7 {
                            self.write_operand(va, rm, osz, r, has_rex)?;
                        }
                    } else {
                        // r, r/m
                        let osz = if form == 3 { sz } else { Sz::B };
                        let a = self.get_r(reg, osz, has_rex);
                        let b = self.read_operand(va, rm, osz, has_rex)?;
                        let r = self.alu(opn, a, b, osz);
                        if opn != 7 {
                            self.put_r(reg, osz, r, has_rex);
                        }
                    }
                } else {
                    // AL, imm8 (form 4) / rAX, imm (form 5): no ModRM byte
                    let osz = if form == 4 { Sz::B } else { sz };
                    let b = self.imm(osz, true)?;
                    let a = if form == 4 { self.get_r(0, Sz::B, has_rex) } else { self.reg(0, osz) };
                    let r = self.alu(opn, a, b, osz);
                    if opn != 7 {
                        if form == 4 {
                            self.put_r(0, Sz::B, r, has_rex);
                        } else {
                            self.set_reg(0, osz, r);
                        }
                    }
                }
                Ok(StepDone::Done)
            }
            // ---- PUSH/POP reg ----
            0x50..=0x57 => {
                let r = (op - 0x50) | if p.rex & 1 != 0 { 8 } else { 0 };
                // In 64-bit mode PUSH/POP r64 always uses the full 64-bit register (16-bit with
                // 0x66); there is no 32-bit form that zero-extends. Using `sz` (D without REX.W)
                // truncated `push %rbp` etc. and broke the 64-bit kernel boot.
                let osz = if self.long() { if p.p66 { Sz::W } else { Sz::Q } } else { sz };
                let v = self.reg(r, osz);
                self.cpu.push_p(self.bus, v, p.p66)?;
                Ok(StepDone::Done)
            }
            0x58..=0x5f => {
                let r = (op - 0x58) | if p.rex & 1 != 0 { 8 } else { 0 };
                let osz = if self.long() { if p.p66 { Sz::W } else { Sz::Q } } else { sz };
                let v = self.cpu.pop_p(self.bus, p.p66)?;
                self.set_reg(r, osz, v);
                Ok(StepDone::Done)
            }
            // ---- PUSH imm ----
            0x68 => {
                let v = if self.long() && !p.p66 {
                    // In 64-bit mode PUSH imm32 sign-extends to 64 bits.
                    self.fetch(4)? as u32 as i32 as i64 as u64
                } else if sz == Sz::W {
                    self.fetch(2)?
                } else {
                    self.fetch(4)? as u32 as u64
                };
                self.cpu.push_p(self.bus, v, p.p66)?;
                Ok(StepDone::Done)
            }
            0x6a => {
                let v = if self.long() && p.p66 {
                    self.fetch(1)? as i8 as i16 as u16 as u64
                } else {
                    self.fetch(1)? as i8 as i64 as u64
                };
                self.cpu.push_p(self.bus, v, p.p66)?;
                Ok(StepDone::Done)
            }
            // ---- IMUL r, r/m, imm (0x69 imm32/16, 0x6b imm8) ----
            0x69 | 0x6b => {
                let (va, reg, _m, rm) = self.fetch_ea_rm_index(p)?;
                let imm = if op == 0x6b {
                    self.s8()? as i64 as u64 & mask_or_all(sz)
                } else {
                    self.imm(sz, true)?
                };
                let a = self.read_operand(va, rm, sz, has_rex)?;
                let (hi, lo) = self.mul_signed(a, imm, sz);
                let ov = !self.mul_fits(a, imm, sz);
                self.setf(CF, ov);
                self.setf(OF, ov);
                let _ = hi;
                self.set_reg(reg, sz, lo);
                Ok(StepDone::Done)
            }
            // ---- 0x0f two-byte ----
            0x0f => self.exec_0f(p),
            // ---- MOV r/m, r and r, r/m ----
            0x88 | 0x89 => {
                let osz = if op == 0x88 { Sz::B } else { sz };
                let (va, reg, _m, rm) = self.fetch_ea_rm_index(p)?;
                let v = self.get_r(reg, osz, has_rex);
                self.write_operand(va, rm, osz, v, has_rex)?;
                Ok(StepDone::Done)
            }
            0x8a | 0x8b => {
                let osz = if op == 0x8a { Sz::B } else { sz };
                let (va, reg, _m, rm) = self.fetch_ea_rm_index(p)?;
                let v = self.read_operand(va, rm, osz, has_rex)?;
                self.put_r(reg, osz, v, has_rex);
                Ok(StepDone::Done)
            }
            // ---- LEA ----
            0x8d => {
                let (va, reg, _m, _rm) = self.fetch_ea_rm_index(p)?;
                let va = self.fix_va(va);
                let v = va.ok_or(Stop::Exception { vector: EX_UD, error_code: None })?;
                self.set_reg(reg, sz, v);
                Ok(StepDone::Done)
            }
            // ---- MOVSXD r64, r/m32 (64-bit mode; ARPL in legacy mode -> NOP) ----
            0x63 => {
                if self.long() && p.rex & 8 != 0 {
                    let (va, reg, _m, rm) = self.fetch_ea_rm_index(p)?;
                    let v = self.read_operand(va, rm, Sz::D, has_rex)?;
                    let sv = (v as u32 as i32 as i64) as u64;
                    self.set_reg(reg, Sz::Q, sv);
                    Ok(StepDone::Done)
                } else {
                    // ARPL r/m16, r16 (legacy): read both, leave unchanged.
                    let (va, _reg, _m, rm) = self.fetch_ea_rm_index(p)?;
                    let _ = self.read_operand(va, rm, Sz::W, has_rex)?;
                    Ok(StepDone::Done)
                }
            }
            // ---- MOV Sreg ----
            0x8c => {
                let (va, reg, _m, rm) = self.fetch_ea_rm_index(p)?;
                let s = (reg & 7) as usize;
                let (_, sel) = self.cpu.seg_sel_of(s);
                self.write_operand(va, rm, if self.long() { Sz::W } else { Sz::W }, sel as u64, has_rex)?;
                Ok(StepDone::Done)
            }
            0x8e => {
                let (va, reg, _m, rm) = self.fetch_ea_rm_index(p)?;
                let sel = self.read_operand(va, rm, Sz::W, has_rex)? as u16;
                let s = (reg & 7) as usize;
                if s >= 6 {
                    return Err(Stop::Exception { vector: EX_UD, error_code: None });
                }
                self.cpu.load_seg(self.bus, s, sel)?;
                Ok(StepDone::Done)
            }
            // ---- POP r/m ----
            0x8f => {
                let (va, _reg, _m, rm) = self.fetch_ea_rm_index(p)?;
                let osz = if self.long() { if p.p66 { Sz::W } else { Sz::Q } } else { sz };
                let v = self.cpu.pop_p(self.bus, p.p66)?;
                self.write_operand(va, rm, osz, v, has_rex)?;
                Ok(StepDone::Done)
            }
            // ---- NOP / XCHG rAX, r ----
            0x90 => {
                if p.rex & 1 != 0 {
                    // XCHG rAX, r8
                    let r = 8;
                    let a = self.reg(0, sz);
                    let b = self.reg(r, sz);
                    self.set_reg(0, sz, b);
                    self.set_reg(r, sz, a);
                }
                Ok(StepDone::Done)
            }
            0x91..=0x97 => {
                let r = (op - 0x90) | if p.rex & 1 != 0 { 8 } else { 0 };
                let a = self.reg(0, sz);
                let b = self.reg(r, sz);
                self.set_reg(0, sz, b);
                self.set_reg(r, sz, a);
                Ok(StepDone::Done)
            }
            // ---- CBW/CWDE/CDQE ----
            0x98 => {
                match sz {
                    Sz::W => {
                        let v = self.reg(0, Sz::B) as i8 as i16 as u16 as u64;
                        self.set_reg(0, Sz::W, v);
                    }
                    Sz::D => {
                        let v = self.reg(0, Sz::W) as i16 as i32 as u32 as u64;
                        self.set_reg(0, Sz::D, v);
                    }
                    Sz::Q => {
                        self.set_reg(0, Sz::Q, self.reg(0, Sz::D) as i32 as i64 as u64);
                    }
                    Sz::B => {}
                }
                Ok(StepDone::Done)
            }
            0x99 => {
                // CWD/CDQ/CQO
                match sz {
                    Sz::W => {
                        let v = if (self.reg(0, Sz::W) as i16) < 0 { 0xffff } else { 0 };
                        self.set_reg(2, Sz::W, v);
                    }
                    Sz::D => {
                        let v = if (self.reg(0, Sz::D) as i32) < 0 { 0xffff_ffff } else { 0 };
                        self.set_reg(2, Sz::D, v);
                    }
                    Sz::Q => {
                        let v = if (self.reg(0, Sz::Q) as i64) < 0 { u64::MAX } else { 0 };
                        self.set_reg(2, Sz::Q, v);
                    }
                    Sz::B => {}
                }
                Ok(StepDone::Done)
            }
            // ---- PUSHF/POPF ----
            0x9c => {
                let f = self.cpu.rflags | 0x2;
                self.cpu.push_p(self.bus, f, p.p66)?;
                Ok(StepDone::Done)
            }
            0x9d => {
                let f = self.cpu.pop_p(self.bus, p.p66)?;
                let was_if = self.cpu.rflags & IF != 0;
                // Privilege-sensitive bits are forced.
                self.cpu.rflags = (f & !(IOPL | VM | RF)) | 0x2 | (self.cpu.rflags & 0x3000 & 0); // IOPL cleared (ring 0)
                // POPF that enables IF is followed by one-instruction interrupt shadow.
                if !was_if && self.cpu.rflags & IF != 0 {
                    self.cpu.inhibit_irq = true;
                }
                Ok(StepDone::Done)
            }
            // ---- SAHF/LAHF ----
            0x9e => {
                let ah = (self.cpu.regs[0] >> 8) & 0xff;
                let mut f = self.cpu.rflags & !(CF | PF | AF | ZF | SF);
                if ah & 1 != 0 { f |= CF; }
                if ah & 4 != 0 { f |= PF; }
                if ah & 0x10 != 0 { f |= AF; }
                if ah & 0x40 != 0 { f |= ZF; }
                if ah & 0x80 != 0 { f |= SF; }
                self.cpu.rflags = f;
                Ok(StepDone::Done)
            }
            0x9f => {
                let mut ah = 0u64;
                let f = self.cpu.rflags;
                if f & CF != 0 { ah |= 1; }
                if f & PF != 0 { ah |= 4; }
                if f & AF != 0 { ah |= 0x10; }
                if f & ZF != 0 { ah |= 0x40; }
                if f & SF != 0 { ah |= 0x80; }
                ah |= 0x2;
                self.cpu.regs[0] = (self.cpu.regs[0] & !0xff00) | (ah << 8);
                Ok(StepDone::Done)
            }
            // ---- MOV r8, imm8 / MOV r, imm ----
            0xb0..=0xb7 => {
                let r = (op - 0xb0) | if p.rex & 1 != 0 { 8 } else { 0 };
                let v = self.fetch8()? as u64;
                self.put_r(r, Sz::B, v, has_rex);
                Ok(StepDone::Done)
            }
            0xb8..=0xbf => {
                let r = (op - 0xb8) | if p.rex & 1 != 0 { 8 } else { 0 };
                let imm_sz = if sz == Sz::Q { 8 } else if sz == Sz::W { 2 } else { 4 };
                let v = self.fetch(imm_sz)?;
                self.set_reg(r, sz, v);
                Ok(StepDone::Done)
            }
            // ---- MOV r/m, imm ----
            0xc6 | 0xc7 => {
                let osz = if op == 0xc6 { Sz::B } else { sz };
                let (va, _reg, _m, rm) = self.fetch_ea_rm_index(p)?;
                let v = self.imm(osz, true)?;
                self.write_operand(va, rm, osz, v, has_rex)?;
                Ok(StepDone::Done)
            }
            // ---- shifts by immediate ----
            0xc0 | 0xc1 => {
                let osz = if op == 0xc0 { Sz::B } else { sz };
                let (va, reg, _m, rm) = self.fetch_ea_rm_index(p)?;
                let cnt = self.fetch8()? as u64;
                let v = self.read_operand(va, rm, osz, has_rex)?;
                let r = self.shift(reg & 7, v, cnt, osz);
                self.write_operand(va, rm, osz, r, has_rex)?;
                Ok(StepDone::Done)
            }
            0xd0 | 0xd1 | 0xd2 | 0xd3 => {
                let osz = if op == 0xd0 || op == 0xd2 { Sz::B } else { sz };
                let (va, reg, _m, rm) = self.fetch_ea_rm_index(p)?;
                let cnt = if op == 0xd0 || op == 0xd1 { 1 } else { self.reg(1, Sz::B) };
                let v = self.read_operand(va, rm, osz, has_rex)?;
                let r = self.shift(reg & 7, v, cnt, osz);
                self.write_operand(va, rm, osz, r, has_rex)?;
                Ok(StepDone::Done)
            }
            // ---- RET / RET imm16 ----
            0xc2 | 0xc3 => {
                let imm = if op == 0xc2 { self.fetch(2)? } else { 0 };
                let target = self.cpu.pop_p(self.bus, p.p66)?;
                if self.long() {
                    self.cpu.rip = target;
                } else if self.cpu.code_mode16() {
                    self.cpu.rip = target & 0xffff;
                } else {
                    self.cpu.rip = target & 0xffff_ffff;
                }
                if imm != 0 {
                    if self.long() {
                        self.cpu.regs[RSP] = self.cpu.regs[RSP].wrapping_add(imm);
                    } else if self.cpu.code_mode16() {
                        self.cpu.regs[RSP] = (self.cpu.regs[RSP] & !0xffff) | (((self.cpu.regs[RSP] as u32).wrapping_add(imm as u32) & 0xffff) as u64);
                    } else {
                        self.cpu.regs[RSP] = (self.cpu.regs[RSP] as u32).wrapping_add(imm as u32) as u64;
                    }
                }
                self.check_ret_irq_shadow();
                Ok(StepDone::Done)
            }
            // ---- RETF / RETFQ ----
            0xca | 0xcb => {
                let imm = if op == 0xca { self.fetch(2)? } else { 0 };
                if self.long() {
                    // 64-bit far return: pop RIP (8), CS (8), load CS descriptor, set L bit.
                    let rsp = self.cpu.regs[RSP];
                    let target = self.cpu.read_seg(self.bus, SS, rsp, 8)?;
                    let sel = self.cpu.read_seg(self.bus, SS, rsp + 8, 8)? as u16;
                    self.cpu.regs[RSP] = rsp.wrapping_add(16);
                    self.cpu.load_seg(self.bus, CS, sel)?;
                    self.cpu.rip = target;
                    if imm != 0 {
                        self.cpu.regs[RSP] = self.cpu.regs[RSP].wrapping_add(imm);
                    }
                } else {
                    let target = self.cpu.pop(self.bus)?;
                    let sel = self.cpu.pop(self.bus)? as u16;
                    self.cpu.rip = target & 0xffff_ffff;
                    self.cpu.load_seg(self.bus, CS, sel)?;
                    if imm != 0 {
                        self.cpu.regs[RSP] = self.cpu.regs[RSP].wrapping_add(imm);
                    }
                }
                Ok(StepDone::Done)
            }
            // ---- INT imm8 / INT3 / INTO ----
            0xcc => {
                self.cpu.deliver(self.bus, EX_BP, None, false)?;
                Ok(StepDone::Done)
            }
            0xcd => {
                let v = self.fetch8()?;
                self.cpu.deliver(self.bus, v, None, false)?;
                Ok(StepDone::Done)
            }
            0xce => {
                if self.cpu.rflags & OF != 0 {
                    self.cpu.deliver(self.bus, EX_OF, None, false)?;
                }
                Ok(StepDone::Done)
            }
            0xcf => {
                // IRET / IRETQ. In 64-bit mode the hardware interrupt frame always contains
                // SS:RSP in addition to RFLAGS:CS:RIP, and IRETQ pops all five words.
                let is64 = self.long();
                let rip = self.cpu.pop(self.bus)?;
                let cs = self.cpu.pop(self.bus)? as u16;
                let f = self.cpu.pop(self.bus)?;
                if is64 {
                    let rsp = self.cpu.pop(self.bus)?;
                    let ss = self.cpu.pop(self.bus)? as u16;
                    self.cpu.regs[RSP] = rsp;
                    self.cpu.load_seg(self.bus, SS, ss)?;
                }
                if self.cpu.protected_mode() {
                    self.cpu.load_seg(self.bus, CS, cs)?;
                } else {
                    self.cpu.cs_sel = cs;
                    self.cpu.cs.base = (cs as u64) << 4;
                }
                self.cpu.rip = if is64 { rip } else { rip & 0xffff_ffff };
                self.cpu.rflags = (f & !(VM | RF)) | 0x2;
                Ok(StepDone::Done)
            }
            // ---- Far JMP/CALL ptr (0xEA / 0x9A) ----
            // Linux's AP boot trampoline (arch/x86/realmode/rm/trampoline_64.S) enables PE and
            // then uses `ljmp $__KERNEL_CS, $target` to enter protected mode; without these the
            // AP executed the 0xea opcode and got #UD, so CPU1 never came online (SIPI + INIT
            // were sent but "CPU1 failed to report alive state").
            0xea | 0x9a => {
                // Offset is 16-bit in 16-bit code (real / 16-bit protected) unless p66.
                let off_sz = if self.cpu.code_mode16() && !p.p66 { Sz::W } else { Sz::D };
                let off = self.fetch(off_sz.bytes())?;
                let sel = self.fetch(2)? as u16;
                if op == 0x9a {
                    // Push return CS:offset (16- or 32-bit per operand size).
                    let next = self.cpu.rip;
                    self.cpu.push_p(self.bus, self.cpu.cs_sel as u64, p.p66)?;
                    self.cpu.push_p(self.bus, (next & mask_or_all(off_sz)), p.p66)?;
                }
                if self.cpu.protected_mode() {
                    self.cpu.load_seg(self.bus, CS, sel)?;
                    self.cpu.rip = off & if off_sz == Sz::W { 0xffff } else { 0xffff_ffff };
                } else {
                    self.cpu.cs_sel = sel;
                    self.cpu.cs.base = (sel as u64) << 4;
                    self.cpu.rip = off & 0xffff;
                }
                Ok(StepDone::Done)
            }
            // ---- CALL rel32 ----
            0xe8 => {
                let rel = if sz == Sz::W && !self.long() { self.s16()? } else { self.s32()? };
                let next = self.cpu.rip;
                self.cpu.push_p(self.bus, next, p.p66)?;
                self.jmp_rel(rel);
                Ok(StepDone::Done)
            }
            // ---- JMP rel ----
            0xe9 => {
                let rel = if sz == Sz::W && !self.long() { self.s16()? } else { self.s32()? };
                self.jmp_rel(rel);
                Ok(StepDone::Done)
            }
            0xeb => {
                let rel = self.s8()?;
                self.jmp_rel(rel);
                Ok(StepDone::Done)
            }
            // ---- Jcc rel8 ----
            0x70..=0x7f => {
                let rel = self.s8()?;
                if self.cond(op & 15) {
                    self.jmp_rel(rel);
                }
                Ok(StepDone::Done)
            }
            // ---- Jcc rel32 (0F 8x handled in exec_0f) ----
            // ---- LOOP/JRCXZ ----
            0xe0..=0xe3 => {
                let rel = self.s8()?;
                let taken = match op {
                    0xe0 => {
                        let c = self.counter_add(-1);
                        c != 0 && self.cpu.rflags & ZF == 0
                    }
                    0xe1 => {
                        let c = self.counter_add(-1);
                        c != 0 && self.cpu.rflags & ZF != 0
                    }
                    0xe2 => {
                        let c = self.counter_add(-1);
                        c != 0
                    }
                    _ => self.counter_get() == 0,
                };
                if taken {
                    self.jmp_rel(rel);
                }
                Ok(StepDone::Done)
            }
            // ---- Group 1 ALU r/m, imm ----
            0x80 | 0x81 | 0x83 => {
                let osz = if op == 0x80 { Sz::B } else { sz };
                let (va, reg, _m, rm) = self.fetch_ea_rm_index(p)?;
                let imm = if op == 0x83 {
                    (self.s8()? as u64) & mask_or_all(osz)
                } else if op == 0x81 && osz == Sz::Q {
                    self.fetch(4)? as u32 as i32 as i64 as u64
                } else {
                    self.imm(osz, false)?
                };
                let a = self.read_operand(va, rm, osz, has_rex)?;
                let opn = reg & 7;
                let r = self.alu(opn, a, imm, osz);
                if opn != 7 {
                    self.write_operand(va, rm, osz, r, has_rex)?;
                }
                Ok(StepDone::Done)
            }
            // ---- TEST r/m, r and r/m, imm ----
            0x84 | 0x85 => {
                let osz = if op == 0x84 { Sz::B } else { sz };
                let (va, reg, _m, rm) = self.fetch_ea_rm_index(p)?;
                let a = self.read_operand(va, rm, osz, has_rex)?;
                let b = self.get_r(reg, osz, has_rex);
                self.alu(4, a, b, osz);
                Ok(StepDone::Done)
            }
            0xf6 | 0xf7 => {
                let osz = if op == 0xf6 { Sz::B } else { sz };
                let (va, reg, _m, rm) = self.fetch_ea_rm_index(p)?;
                let opn = reg & 7;
                // TEST r/m, imm: the immediate is sign-extended to the operand size, so a 64-bit
                // operand still encodes only imm32 (imm(Sz::Q, true) reads 4 bytes).
                let imm = if opn == 0 || opn == 1 { Some(self.imm(osz, true)?) } else { None };
                let a = self.read_operand(va, rm, osz, has_rex)?;
                match opn {
                    0 | 1 => {
                        let imm = imm.unwrap_or(0);
                        self.alu(4, a, imm, osz);
                    }
                    2 => {
                        let r = Self::zx(!a, osz);
                        self.write_operand(va, rm, osz, r, has_rex)?;
                    }
                    3 => {
                        let r = self.alu(5, 0, a, osz);
                        self.write_operand(va, rm, osz, r, has_rex)?;
                    }
                    4 => {
                        // MUL
                        let (hi, lo) = self.mul_unsigned(a, self.reg(0, osz), osz);
                        self.setf(CF, hi != 0);
                        self.setf(OF, hi != 0);
                        self.set_rm(0, osz, lo);
                        if osz != Sz::B {
                            self.set_reg(2, osz, hi);
                        } else {
                            self.regs_set_ah(hi as u8);
                        }
                    }
                    5 => {
                        // IMUL
                        let (hi, lo) = self.mul_signed(a, self.reg(0, osz), osz);
                        let ov = hi != (if (lo as i64) < 0 { !0u64 } else { 0 }) & if osz == Sz::Q { u64::MAX } else { mask_or_all(Sz::D) };
                        self.setf(CF, ov);
                        self.setf(OF, ov);
                        self.set_rm(0, osz, lo);
                        if osz != Sz::B {
                            self.set_reg(2, osz, hi);
                        } else {
                            self.regs_set_ah(hi as u8);
                        }
                    }
                    6 => {
                        // DIV
                        self.div(a, self.reg(0, osz), osz, false)?;
                    }
                    7 => {
                        // IDIV
                        self.div(a, self.reg(0, osz), osz, true)?;
                    }
                    _ => return Err(Stop::Exception { vector: EX_UD, error_code: None }),
                }
                Ok(StepDone::Done)
            }
            // ---- INC/DEC r/m8 ----
            0xfe | 0xff => {
                let osz = if op == 0xfe { Sz::B } else { sz };
                let (va, reg, _m, rm) = self.fetch_ea_rm_index(p)?;
                match reg & 7 {
                    0 => {
                        let a = self.read_operand(va, rm, osz, has_rex)?;
                        let cf = self.cpu.rflags & CF;
                        let r = self.alu(0, a, 1, osz);
                        self.cpu.rflags = (self.cpu.rflags & !CF) | cf;
                        self.write_operand(va, rm, osz, r, has_rex)?;
                        Ok(StepDone::Done)
                    }
                    1 => {
                        let a = self.read_operand(va, rm, osz, has_rex)?;
                        let cf = self.cpu.rflags & CF;
                        let r = self.alu(5, a, 1, osz);
                        self.cpu.rflags = (self.cpu.rflags & !CF) | cf;
                        self.write_operand(va, rm, osz, r, has_rex)?;
                        Ok(StepDone::Done)
                    }
                    2 => {
                        // CALL r/m64
                        let target = self.read_operand(va, rm, if self.long() { Sz::Q } else { Sz::D }, has_rex)?;
                        let next = self.cpu.rip;
                        self.cpu.push(self.bus, next)?;
                        self.cpu.rip = if self.long() { target } else { target & 0xffff_ffff };
                        Ok(StepDone::Done)
                    }
                    4 => {
                        // JMP r/m
                        let target = self.read_operand(va, rm, if self.long() { Sz::Q } else { Sz::D }, has_rex)?;
                        self.cpu.rip = if self.long() { target } else { target & 0xffff_ffff };
                        Ok(StepDone::Done)
                    }
                    6 => {
                        // PUSH r/m: 64-bit in long mode (16 with 0x66), else per operand size.
                        let osz = if self.long() { if p.p66 { Sz::W } else { Sz::Q } } else { sz };
                        let v = self.read_operand(va, rm, osz, has_rex)?;
                        self.cpu.push_p(self.bus, v, p.p66)?;
                        Ok(StepDone::Done)
                    }
                    _ => Err(Stop::Exception { vector: EX_UD, error_code: None }),
                }
            }
            // ---- IN/OUT ----
            0xe4 | 0xe5 => {
                let port = self.fetch8()? as u16;
                let osz = if op == 0xe4 { Sz::B } else { sz };
                let v = self.bus.pio_in(port, osz.bytes())?;
                self.set_rm(0, osz, v);
                Ok(StepDone::Done)
            }
            0xec | 0xed => {
                let port = self.reg(2, Sz::W) as u16;
                let osz = if op == 0xec { Sz::B } else { sz };
                let v = self.bus.pio_in(port, osz.bytes())?;
                self.set_rm(0, osz, v);
                Ok(StepDone::Done)
            }
            0xe6 | 0xe7 => {
                let port = self.fetch8()? as u16;
                let osz = if op == 0xe6 { Sz::B } else { sz };
                let v = self.reg(0, osz);
                self.bus.pio_out(port, osz.bytes(), v)?;
                Ok(StepDone::Done)
            }
            0xee | 0xef => {
                let port = self.reg(2, Sz::W) as u16;
                let osz = if op == 0xee { Sz::B } else { sz };
                let v = self.reg(0, osz);
                self.bus.pio_out(port, osz.bytes(), v)?;
                Ok(StepDone::Done)
            }
            // ---- INSB/INSW/INSD and OUTSB/OUTSW/OUTSD ----
            0x6c | 0x6d => {
                let osz = if op == 0x6c { Sz::B } else { sz };
                let port = self.reg(2, Sz::W) as u16;
                let cnt = self.rep_count(p);
                self.rep_io(p, cnt, |this, _| {
                    let v = this.bus.pio_in(port, osz.bytes())?;
                    let rdi = this.addr_reg(RDI, p);
                    this.cpu.write_seg(this.bus, ES, rdi, osz.bytes(), v)?;
                    let step = osz.bytes() as i64 * this.dir();
                    this.set_addr_reg(RDI, p, rdi.wrapping_add(step as u64));
                    Ok(())
                })?;
                Ok(StepDone::Done)
            }
            0x6e | 0x6f => {
                let osz = if op == 0x6e { Sz::B } else { sz };
                let port = self.reg(2, Sz::W) as u16;
                let cnt = self.rep_count(p);
                self.rep_io(p, cnt, |this, _| {
                    let rsi = this.addr_reg(RSI, p);
                    let v = this.cpu.read_seg(this.bus, DS, rsi, osz.bytes())?;
                    this.bus.pio_out(port, osz.bytes(), v)?;
                    let step = osz.bytes() as i64 * this.dir();
                    this.set_addr_reg(RSI, p, rsi.wrapping_add(step as u64));
                    Ok(())
                })?;
                Ok(StepDone::Done)
            }
            // ---- TEST AL, imm8 / TEST rAX, imm ----
            0xa8 | 0xa9 => {
                let osz = if op == 0xa8 { Sz::B } else { sz };
                // TEST rAX, imm sign-extends the immediate, so a 64-bit operand still encodes imm32.
                let imm = self.imm(osz, true)?;
                let a = if op == 0xa8 { self.get_r(0, Sz::B, has_rex) } else { self.reg(0, osz) };
                self.alu(4, a, imm, osz);
                Ok(StepDone::Done)
            }
            // ---- MOV AL/rAX, moffs and reverse ----
            0xa0..=0xa3 => {
                // MOV AL/rAX, moffs and reverse
                let addr_sz = if self.long() { 8 } else { 4 };
                let moffs = self.fetch(addr_sz)?;
                let va = moffs.wrapping_add(self.seg_base(p)?);
                let osz = if op == 0xa0 || op == 0xa2 { Sz::B } else { sz };
                if op == 0xa0 || op == 0xa1 {
                    let v = self.cpu.read_linear(self.bus, va, osz.bytes())?;
                    self.set_rm(0, osz, v);
                } else {
                    let v = self.reg(0, osz);
                    self.cpu.write_linear(self.bus, va, osz.bytes(), v)?;
                }
                Ok(StepDone::Done)
            }
            0xa4 | 0xa5 => {
                let osz = if op == 0xa4 { Sz::B } else { sz };
                let cnt = self.rep_count(p);
                self.rep_io(p, cnt, |this, _| {
                    let rsi = this.addr_reg(RSI, p);
                    let rdi = this.addr_reg(RDI, p);
                    let v = this.cpu.read_seg(this.bus, DS, rsi, osz.bytes())?;
                    this.cpu.write_seg(this.bus, ES, rdi, osz.bytes(), v)?;
                    let step = osz.bytes() as i64 * this.dir();
                    this.set_addr_reg(RSI, p, rsi.wrapping_add(step as u64));
                    this.set_addr_reg(RDI, p, rdi.wrapping_add(step as u64));
                    Ok(())
                })?;
                Ok(StepDone::Done)
            }
            0xa6 | 0xa7 => {
                let osz = if op == 0xa6 { Sz::B } else { sz };
                let cnt = self.rep_count(p);
                self.rep_io(p, cnt, |this, _| {
                    let rsi = this.addr_reg(RSI, p);
                    let rdi = this.addr_reg(RDI, p);
                    let a = this.cpu.read_seg(this.bus, DS, rsi, osz.bytes())?;
                    let b = this.cpu.read_seg(this.bus, ES, rdi, osz.bytes())?;
                    this.alu(7, a, b, osz);
                    let step = osz.bytes() as i64 * this.dir();
                    this.set_addr_reg(RSI, p, rsi.wrapping_add(step as u64));
                    this.set_addr_reg(RDI, p, rdi.wrapping_add(step as u64));
                    Ok(())
                })?;
                Ok(StepDone::Done)
            }
            0xaa | 0xab => {
                let osz = if op == 0xaa { Sz::B } else { sz };
                let cnt = self.rep_count(p);
                let v = self.reg(0, osz);
                self.rep_io(p, cnt, |this, _| {
                    let rdi = this.addr_reg(RDI, p);
                    this.cpu.write_seg(this.bus, ES, rdi, osz.bytes(), v)?;
                    let step = osz.bytes() as i64 * this.dir();
                    this.set_addr_reg(RDI, p, rdi.wrapping_add(step as u64));
                    Ok(())
                })?;
                Ok(StepDone::Done)
            }
            0xac | 0xad => {
                let osz = if op == 0xac { Sz::B } else { sz };
                let cnt = self.rep_count(p);
                self.rep_io(p, cnt, |this, _| {
                    let rsi = this.addr_reg(RSI, p);
                    let v = this.cpu.read_seg(this.bus, DS, rsi, osz.bytes())?;
                    this.set_rm(0, osz, v);
                    let step = osz.bytes() as i64 * this.dir();
                    this.set_addr_reg(RSI, p, rsi.wrapping_add(step as u64));
                    Ok(())
                })?;
                Ok(StepDone::Done)
            }
            0xae | 0xaf => {
                let osz = if op == 0xae { Sz::B } else { sz };
                let cnt = self.rep_count(p);
                let a = self.reg(0, osz);
                self.rep_io(p, cnt, |this, _| {
                    let rdi = this.addr_reg(RDI, p);
                    let b = this.cpu.read_seg(this.bus, ES, rdi, osz.bytes())?;
                    this.alu(7, a, b, osz);
                    let step = osz.bytes() as i64 * this.dir();
                    this.set_addr_reg(RDI, p, rdi.wrapping_add(step as u64));
                    Ok(())
                })?;
                Ok(StepDone::Done)
            }
            // ---- LEAVE ----
            0xc9 => {
                let rsp = if self.long() { self.cpu.regs[RBP] } else { self.cpu.regs[RBP] as u32 as u64 };
                if self.long() {
                    self.cpu.regs[RSP] = rsp;
                    let v = self.cpu.pop(self.bus)?;
                    self.cpu.regs[RBP] = v;
                } else {
                    self.cpu.regs[RSP] = rsp;
                    let osz = if p.p66 { Sz::W } else { Sz::D };
                    let v = self.cpu.pop(self.bus)?;
                    self.set_reg(RBP as u8, osz, v);
                }
                Ok(StepDone::Done)
            }
            // ---- ENTER ----
            0xc8 => {
                let frame = self.fetch(2)?;
                let level = self.fetch8()? & 0x1f;
                self.cpu.push(self.bus, self.cpu.regs[RBP])?;
                let mut frame_ptr = if self.long() { self.cpu.regs[RSP] } else { self.cpu.regs[RSP] as u32 as u64 };
                for _ in 0..level {
                    let rbp = if self.long() { self.cpu.regs[RBP] } else { self.cpu.regs[RBP] as u32 as u64 };
                    frame_ptr = frame_ptr.wrapping_sub(if self.long() { 8 } else { 4 });
                    let v = self.cpu.read_seg(self.bus, SS, frame_ptr, if self.long() { 8 } else { 4 })?;
                    let _ = rbp;
                    self.cpu.write_seg(self.bus, SS, frame_ptr, if self.long() { 8 } else { 4 }, v)?;
                }
                self.cpu.push(self.bus, frame_ptr)?;
                if self.long() {
                    self.cpu.regs[RBP] = self.cpu.regs[RSP];
                    self.cpu.regs[RSP] = self.cpu.regs[RSP].wrapping_sub(frame);
                } else {
                    let osz = if p.p66 { Sz::W } else { Sz::D };
                    let rbp_new = self.cpu.regs[RSP] as u32 as u64;
                    self.set_reg(RBP as u8, osz, rbp_new);
                    let sp = self.cpu.regs[RSP] as u32 as u64;
                    self.cpu.regs[RSP] = (sp.wrapping_sub(frame)) & 0xffff_ffff;
                }
                Ok(StepDone::Done)
            }
            // ---- XCHG r/m, r ----
            0x86 | 0x87 => {
                let osz = if op == 0x86 { Sz::B } else { sz };
                let (va, reg, _m, rm) = self.fetch_ea_rm_index(p)?;
                let a = self.read_operand(va, rm, osz, has_rex)?;
                let b = self.get_r(reg, osz, has_rex);
                self.write_operand(va, rm, osz, b, has_rex)?;
                self.put_r(reg, osz, a, has_rex);
                Ok(StepDone::Done)
            }
            // ---- Flag manipulation ----
            0xf8 => {
                self.setf(CF, false);
                Ok(StepDone::Done)
            }
            0xf9 => {
                self.setf(CF, true);
                Ok(StepDone::Done)
            }
            0xf5 => {
                self.setf(CF, self.cpu.rflags & CF == 0);
                Ok(StepDone::Done)
            }
            0xfc => {
                self.setf(DF, false);
                Ok(StepDone::Done)
            }
            0xfd => {
                self.setf(DF, true);
                Ok(StepDone::Done)
            }
            // ---- CLI/STI ----
            0xfa => {
                self.setf(IF, false);
                Ok(StepDone::Done)
            }
            0xfb => {
                self.setf(IF, true);
                self.cpu.inhibit_irq = true;
                Ok(StepDone::Done)
            }
            // ---- VEX prefixes (C4 = 3-byte, C5 = 2-byte): BMI1/BMI2 and a few VEX ops ----
            0xc4 | 0xc5 if self.long() || self.cpu.protected_mode() => self.exec_vex(op, p),
            // ---- x87 escapes (D8..DF): kernel only needs fninit/fxsave-style state; treat the
            // arithmetic/stack ops as NOPs and consume the ModRM operand. ----
            0xd8..=0xdf => {
                let (va, reg, _m, _rm) = self.fetch_ea_rm_index(p)?;
                let _ = (va, reg);
                if op == 0xdb {
                    // DB E3 = FNINIT: reset x87 + MXCSR to the architectural defaults.
                    self.cpu.fpu.fcw = 0x37f;
                    self.cpu.fpu.fsw = 0;
                    self.cpu.fpu.ftwx = 0;
                    self.cpu.fpu.mxcsr = 0x1f80;
                }
                Ok(StepDone::Done)
            }
            // ---- HLT ----
            0xf4 => {
                self.cpu.halted = true;
                self.cpu.mp_state = crate::hv::MP_STATE_HALTED;
                Ok(StepDone::Halt)
            }
            // ---- CMC/CLC/STC/CLD/STD done; WAIT/NOP ----
            0x9b => Ok(StepDone::Done),
            _ => {
                // Unsupported instruction: #UD at the current RIP.
                if crate::envcfg::flag("EHYP_X86_TCG_TRACE") {
                    eprintln!("[x86-tcg] UD op={:#x} rip={:#x} rex={:#x} p66={} rep={:#x} cs_sel={:#x} cs_attr={:#x} efer={:#x} cr0={:#x}", op, self.cpu.rip, p.rex, p.p66, p.rep, self.cpu.cs_sel, self.cpu.cs.attr, self.cpu.efer, self.cpu.cr0);
                    let mut bytes = String::new();
                    for i in -24i64..24 {
                        let a = self.cpu.rip.wrapping_add(i as u64);
                        match self.cpu.translate(self.bus, a, false, false).ok().and_then(|pa| {
                            if pa + 1 <= self.bus.len as u64 { Some(unsafe { *self.bus.ram.add(pa as usize) }) } else { None }
                        }) {
                            Some(b) => bytes.push_str(&format!("{:02x} ", b)),
                            None => bytes.push_str("?? "),
                        }
                    }
                    eprintln!("[x86-tcg] UD bytes {}", bytes);
                    eprintln!("[x86-tcg] ring {}", ring_dump());
                }
                Err(Stop::Exception { vector: EX_UD, error_code: None })
            }
        }
    }

    fn s16(&mut self) -> Result<i64, Stop> {
        Ok(self.fetch(2)? as u16 as i16 as i64)
    }

    fn dir(&self) -> i64 {
        if self.cpu.rflags & DF != 0 {
            -1
        } else {
            1
        }
    }

    fn rep_count(&self, p: &Prefix) -> u64 {
        if p.rep == 0 {
            1
        } else if self.long() {
            self.cpu.regs[RCX]
        } else {
            self.cpu.regs[RCX] & 0xffff_ffff
        }
    }

    fn rep_io(&mut self, p: &Prefix, cnt: u64, mut f: impl FnMut(&mut Self, u64) -> Result<(), Stop>) -> Result<(), Stop> {
        if p.rep == 0 {
            return f(self, 0);
        }
        let mut c = cnt;
        while c > 0 {
            if let Err(e) = f(self, c) {
                // Save the remaining count so the replay resumes correctly. This must happen for
                // ANY early exit (I/O replay *and* exceptions): a REP instruction that takes a
                // #PF part-way (e.g. memcpy crossing into a not-yet-touched anonymous page) has
                // already advanced RSI/RDI for the completed iterations. step() rewinds RIP and
                // re-executes the instruction after the fault handler returns; if RCX still held
                // the original count it would copy/store MORE than the requested length and
                // overwrite adjacent memory (musl mallocng heap corruption: chunk header zeroed,
                // segfault in free()).
                if crate::envcfg::flag("EHYP_X86_TCG_TRACE") && self.cpu.cs_sel & 3 == 0 && c < cnt {
                    eprintln!("[x86-tcg] rep_io early exit c={c} cnt={cnt} rcx={:#x} rsi={:#x} rdi={:#x} rip={:#x}", self.cpu.regs[RCX], self.cpu.regs[RSI], self.cpu.regs[RDI], self.cpu.rip);
                }
                if self.long() {
                    self.cpu.regs[RCX] = c;
                } else {
                    self.cpu.regs[RCX] = (self.cpu.regs[RCX] & !0xffff_ffff) | (c & 0xffff_ffff);
                }
                self.cpu.rip = self.cpu.rip.wrapping_sub(0); // rip already advanced past prefixes+opcode
                // The instruction was decoded with prefixes; resetting RIP must be done by caller.
                return Err(e);
            }
            if p.rep == 0xf3 && (0xa6..=0xa7).contains(&0) {
                // handled elsewhere
            }
            c -= 1;
            if p.rep == 0xf2 || p.rep == 0xf3 {
                // For SCAS/CMPS the repeat condition depends on ZF; handled in caller-specific way.
            }
        }
        if self.long() {
            self.cpu.regs[RCX] = 0;
        } else {
            self.cpu.regs[RCX] &= !0xffff_ffff;
        }
        Ok(())
    }

    fn addr_reg(&self, r: usize, p: &Prefix) -> u64 {
        if self.long() && !p.p67 {
            self.cpu.regs[r]
        } else {
            self.cpu.regs[r] & 0xffff_ffff
        }
    }

    fn set_addr_reg(&mut self, r: usize, p: &Prefix, v: u64) {
        if self.long() && !p.p67 {
            self.cpu.regs[r] = v;
        } else {
            self.cpu.regs[r] = (self.cpu.regs[r] & !0xffff_ffff) | (v & 0xffff_ffff);
        }
    }

    fn counter_get(&self) -> u64 {
        if self.long() {
            self.cpu.regs[RCX]
        } else {
            self.cpu.regs[RCX] & 0xffff_ffff
        }
    }

    fn counter_add(&mut self, d: i64) -> u64 {
        if self.long() {
            self.cpu.regs[RCX] = self.cpu.regs[RCX].wrapping_add(d as u64);
            self.cpu.regs[RCX]
        } else {
            let v = (self.cpu.regs[RCX] as u32).wrapping_add(d as u32);
            self.cpu.regs[RCX] = v as u64;
            v as u64
        }
    }

    fn set_rm(&mut self, r: usize, sz: Sz, v: u64) {
        match sz {
            Sz::Q => self.cpu.regs[r] = v,
            Sz::D => self.cpu.regs[r] = v & 0xffff_ffff,
            Sz::W => self.cpu.regs[r] = (self.cpu.regs[r] & !0xffff) | (v & 0xffff),
            Sz::B => self.cpu.regs[r] = (self.cpu.regs[r] & !0xff) | (v & 0xff),
        }
    }

    fn regs_set_ah(&mut self, v: u8) {
        self.cpu.regs[0] = (self.cpu.regs[0] & !0xff00) | ((v as u64) << 8);
    }

    fn mul_unsigned(&self, a: u64, b: u64, sz: Sz) -> (u64, u64) {
        match sz {
            Sz::B => {
                let r = (a as u8 as u16) * (b as u8 as u16);
                ((r >> 8) as u64, (r & 0xff) as u64)
            }
            Sz::W => {
                let r = (a as u16 as u32) * (b as u16 as u32);
                ((r >> 16) as u64, (r & 0xffff) as u64)
            }
            Sz::D => {
                let r = (a as u32 as u64) * (b as u32 as u64);
                (r >> 32, r & 0xffff_ffff)
            }
            Sz::Q => {
                let r = (a as u128) * (b as u128);
                ((r >> 64) as u64, r as u64)
            }
        }
    }

    fn mul_signed(&self, a: u64, b: u64, sz: Sz) -> (u64, u64) {
        match sz {
            Sz::B => {
                let r = (a as i8 as i16) * (b as i8 as i16);
                ((r >> 8) as u8 as u64, (r & 0xff) as u64)
            }
            Sz::W => {
                let r = (a as i16 as i32) * (b as i16 as i32);
                ((r >> 16) as u16 as u64, (r & 0xffff) as u64)
            }
            Sz::D => {
                let r = (a as i32 as i64) * (b as i32 as i64);
                ((r >> 32) as u32 as u64, (r & 0xffff_ffff) as u64)
            }
            Sz::Q => {
                let r = (a as i64 as i128) * (b as i64 as i128);
                ((r >> 64) as u64, r as u64)
            }
        }
    }

    fn div(&mut self, divisor: u64, dividend: u64, sz: Sz, signed: bool) -> Result<(), Stop> {
        if divisor == 0 {
            return Err(Stop::Exception { vector: EX_DE, error_code: None });
        }
        let hi = self.reg(2, sz);
        match sz {
            Sz::B => {
                let num = ((hi as u16) << 8) | (dividend as u8 as u16);
                let (q, r) = if signed {
                    let n = num as i16;
                    let d = divisor as i8 as i16;
                    let q = n / d;
                    let r = n % d;
                    if q > 127 || q < -128 {
                        return Err(Stop::Exception { vector: EX_DE, error_code: None });
                    }
                    (q as u16, r as u16)
                } else {
                    if num / divisor as u16 > 0xff {
                        return Err(Stop::Exception { vector: EX_DE, error_code: None });
                    }
                    (num / divisor as u16, num % divisor as u16)
                };
                self.cpu.regs[0] = (self.cpu.regs[0] & !0xffff) | ((r as u64) << 8) | (q as u64 & 0xff);
            }
            Sz::W => {
                let num = ((hi as u32) << 16) | (dividend as u16 as u32);
                let (q, r) = if signed {
                    let n = num as i32;
                    let d = divisor as i16 as i32;
                    let q = n / d;
                    let r = n % d;
                    if q > 0x7fff || q < -0x8000 {
                        return Err(Stop::Exception { vector: EX_DE, error_code: None });
                    }
                    (q as u32, r as u32)
                } else {
                    if num / divisor as u32 > 0xffff {
                        return Err(Stop::Exception { vector: EX_DE, error_code: None });
                    }
                    (num / divisor as u32, num % divisor as u32)
                };
                self.set_reg(0, Sz::W, q as u64);
                self.set_reg(2, Sz::W, r as u64);
            }
            Sz::D => {
                let num = ((hi as u64) << 32) | (dividend as u32 as u64);
                let (q, r) = if signed {
                    let n = num as i64;
                    let d = divisor as i32 as i64;
                    let q = n.checked_div(d).ok_or(Stop::Exception { vector: EX_DE, error_code: None })?;
                    let r = n % d;
                    if q > i32::MAX as i64 || q < i32::MIN as i64 {
                        return Err(Stop::Exception { vector: EX_DE, error_code: None });
                    }
                    (q as u64, r as u64)
                } else {
                    if (num as u128) / (divisor as u32 as u128) > u32::MAX as u128 {
                        return Err(Stop::Exception { vector: EX_DE, error_code: None });
                    }
                    ((num as u128 / divisor as u32 as u128) as u64, (num as u128 % divisor as u32 as u128) as u64)
                };
                self.set_reg(0, Sz::D, q);
                self.set_reg(2, Sz::D, r);
            }
            Sz::Q => {
                let (q, r) = if signed {
                    if dividend == i64::MIN as u64 && divisor == (-1i64) as u64 {
                        return Err(Stop::Exception { vector: EX_DE, error_code: None });
                    }
                    let n = dividend as i64 as i128;
                    let d = divisor as i64 as i128;
                    let q = n / d;
                    let r = n % d;
                    if q > i64::MAX as i128 || q < i64::MIN as i128 {
                        return Err(Stop::Exception { vector: EX_DE, error_code: None });
                    }
                    (q as i64 as u64, r as i64 as u64)
                } else {
                    let num = ((hi as u128) << 64) | (dividend as u128);
                    let d = divisor as u128;
                    if num / d > u64::MAX as u128 {
                        return Err(Stop::Exception { vector: EX_DE, error_code: None });
                    }
                    ((num / d) as u64, (num % d) as u64)
                };
                self.cpu.regs[0] = q;
                self.cpu.regs[2] = r;
            }
        }
        Ok(())
    }

    fn check_ret_irq_shadow(&mut self) {
        self.cpu.inhibit_irq = false;
    }

    // ---- VEX-encoded instructions (BMI1/BMI2, RORX) ------------------------------------

    fn exec_vex(&mut self, lead: u8, p: &mut Prefix) -> Result<StepDone, Stop> {
        // Parse the VEX prefix; translate it into the legacy Prefix fields (REX bits, implied
        // 66/F2/F3) so ModRM decoding works unchanged, and keep vvvv separate.
        let (r, x, b, w, vvvv, map, pp);
        if lead == 0xc5 {
            let b1 = self.fetch8()?;
            r = (b1 >> 7) & 1 == 0;
            x = false;
            b = false;
            vvvv = (!b1 >> 3) & 0xf;
            w = false;
            map = 1; // 0F
            pp = b1 & 3;
        } else {
            let b1 = self.fetch8()?;
            let b2 = self.fetch8()?;
            r = (b1 >> 7) & 1 == 0;
            x = (b1 >> 6) & 1 == 0;
            b = (b1 >> 5) & 1 == 0;
            map = b1 & 0x1f;
            w = (b2 >> 7) & 1 != 0;
            vvvv = (!b2 >> 3) & 0xf;
            pp = b2 & 3;
        }
        let saved_rex = p.rex;
        let saved_p66 = p.p66;
        let saved_rep = p.rep;
        p.rex = (if w { 8 } else { 0 })
            | (if r { 4 } else { 0 })
            | (if x { 2 } else { 0 })
            | (if b { 1 } else { 0 });
        p.p66 = pp == 1;
        p.rep = match pp {
            2 => 0xf3,
            3 => 0xf2,
            _ => 0,
        };
        let op = self.fetch8()?;
        let res = self.exec_vex_op(map, op, vvvv as u8, p);
        p.rex = saved_rex;
        p.p66 = saved_p66;
        p.rep = saved_rep;
        res
    }

    fn exec_vex_op(&mut self, map: u8, op: u8, vvvv: u8, p: &mut Prefix) -> Result<StepDone, Stop> {
        let osz = if p.rex & 8 != 0 { Sz::Q } else { Sz::D };
        let has_rex = true;
        let m = mask_or_all(osz);
        match (map, op) {
            // VEX 0F 38:
            (2, 0xf2) => {
                // ANDN r, vvvv, r/m
                let (va, reg, _m, rm) = self.fetch_ea_rm_index(p)?;
                let src2 = self.read_operand(va, rm, osz, has_rex)? & m;
                let src1 = self.reg(vvvv, osz) & m;
                let r = (!src1) & src2 & m;
                self.setf(CF, false);
                self.setf(OF, false);
                self.set_szp(r, osz);
                self.set_reg(reg, osz, r);
                Ok(StepDone::Done)
            }
            (2, 0xf3) => {
                // BLSR (/1), BLSMSK (/2), BLSI (/3): dest = VEX.vvvv, src = r/m
                let (va, reg, _m, rm) = self.fetch_ea_rm_index(p)?;
                let src = self.read_operand(va, rm, osz, has_rex)? & m;
                let sub = reg & 7;
                let (r, cf) = match sub {
                    1 => (src & src.wrapping_sub(1), src == 0),
                    2 => (src ^ src.wrapping_sub(1), src == 0),
                    3 => (src & src.wrapping_neg(), src == 0),
                    _ => return Err(Stop::Exception { vector: EX_UD, error_code: None }),
                };
                self.setf(CF, cf);
                self.setf(OF, false);
                self.set_szp(r & m, osz);
                self.set_reg(vvvv, osz, r & m);
                Ok(StepDone::Done)
            }
            (2, 0xf5) if p.rep == 0 => {
                // BZHI r, r/m, vvvv
                let (va, reg, _m, rm) = self.fetch_ea_rm_index(p)?;
                let src = self.read_operand(va, rm, osz, has_rex)? & m;
                let idx = self.reg(vvvv, Sz::B) as u32;
                let bits = osz.bytes() as u32 * 8;
                let r = if idx >= bits { src } else { src & ((1u64 << idx) - 1) };
                self.setf(CF, idx >= bits);
                self.setf(OF, false);
                self.set_szp(r, osz);
                self.set_reg(reg, osz, r);
                Ok(StepDone::Done)
            }
            (2, 0xf5) if p.rep == 0xf3 => {
                // PEXT r, vvvv, r/m: dest = ModRM.reg, src = r/m, mask = vvvv
                let (va, reg, _m, rm) = self.fetch_ea_rm_index(p)?;
                let src = self.read_operand(va, rm, osz, has_rex)? & m;
                let mask = self.reg(vvvv, osz) & m;
                let mut out = 0u64;
                let mut k = 0u32;
                for i in 0..(osz.bytes() * 8) {
                    if (mask >> i) & 1 != 0 {
                        if (src >> i) & 1 != 0 {
                            out |= 1 << k;
                        }
                        k += 1;
                    }
                }
                self.set_reg(reg, osz, out);
                Ok(StepDone::Done)
            }
            (2, 0xf5) if p.rep == 0xf2 => {
                // PDEP r, vvvv, r/m: dest = ModRM.reg, src = r/m, mask = vvvv
                let (va, reg, _m, rm) = self.fetch_ea_rm_index(p)?;
                let src = self.read_operand(va, rm, osz, has_rex)? & m;
                let mask = self.reg(vvvv, osz) & m;
                let mut out = 0u64;
                let mut k = 0u32;
                for i in 0..(osz.bytes() * 8) {
                    if (mask >> i) & 1 != 0 {
                        if (src >> k) & 1 != 0 {
                            out |= 1 << i;
                        }
                        k += 1;
                    }
                }
                self.set_reg(reg, osz, out);
                Ok(StepDone::Done)
            }
            (2, 0xf6) => {
                // MULX r_hi(ModRM.reg), r_lo(vvvv), r/m (unsigned, implicit RDX)
                let (va, reg, _m, rm) = self.fetch_ea_rm_index(p)?;
                let b = self.read_operand(va, rm, osz, has_rex)? & m;
                let a = self.reg(2, osz) & m;
                let (hi, lo) = self.mul_unsigned(a, b, osz);
                self.set_reg(reg, osz, hi);
                self.set_reg(vvvv, osz, lo);
                Ok(StepDone::Done)
            }
            (2, 0xf7) => {
                // SHLX (66), SARX (F3), SHRX (F2): dest = ModRM.reg, src = r/m, count = vvvv
                let (va, reg, _m, rm) = self.fetch_ea_rm_index(p)?;
                let src = self.read_operand(va, rm, osz, has_rex)? & m;
                let count = self.reg(vvvv, Sz::B) as u32;
                let bits = osz.bytes() as u32 * 8;
                let c = count & (bits - 1);
                let r = match p.rep {
                    0xf3 => {
                        // SARX
                        let sv = sign_extend(src, bits);
                        ((sv >> c) as u64) & m
                    }
                    0xf2 => (src & m) >> c,
                    _ => (src << c) & m,
                };
                self.set_reg(reg, osz, r);
                Ok(StepDone::Done)
            }
            (2, 0xf0) => {
                // BEXTR r, r/m, vvvv (control in vvvv: start = bits 7:0, len = bits 15:8)
                let (va, reg, _m, rm) = self.fetch_ea_rm_index(p)?;
                let src = self.read_operand(va, rm, osz, has_rex)? & m;
                let ctl = self.reg(vvvv, osz);
                let start = (ctl & 0xff) as u32;
                let len = ((ctl >> 8) & 0xff) as u32;
                let bits = osz.bytes() as u32 * 8;
                let r = if start >= bits || len == 0 {
                    0
                } else {
                    let l = len.min(bits - start);
                    let mask = if l >= 64 { u64::MAX } else { (1u64 << l) - 1 };
                    (src >> start) & mask
                };
                self.setf(ZF, r == 0);
                self.setf(CF, false);
                self.setf(OF, false);
                self.set_szp(r, osz);
                self.set_reg(reg, osz, r);
                Ok(StepDone::Done)
            }
            (3, 0xf0) if p.rep == 0xf2 => {
                // RORX r, r/m, imm8 (VEX.LZ.F2.0F3A)
                let (va, reg, _m, rm) = self.fetch_ea_rm_index(p)?;
                let imm = self.fetch8()? as u32;
                let src = self.read_operand(va, rm, osz, has_rex)? & m;
                let bits = osz.bytes() as u32 * 8;
                let c = imm & (bits - 1);
                let r = if c == 0 { src } else { ((src >> c) | (src << (bits - c))) & m };
                self.set_reg(reg, osz, r);
                Ok(StepDone::Done)
            }
            _ => {
                if crate::envcfg::flag("EHYP_X86_TCG_TRACE") {
                    eprintln!("[x86-tcg] UD VEX map={:#x} op={:#x} pp={:#x} W={} rip={:#x}", map, op, p.rep, p.rex & 8 != 0, self.cpu.rip);
                }
                Err(Stop::Exception { vector: EX_UD, error_code: None })
            }
        }
    }

    // ---- 0F opcodes ---------------------------------------------------------------------

    fn exec_0f(&mut self, p: &mut Prefix) -> Result<StepDone, Stop> {
        let op2 = self.fetch8()?;
        let sz = self.default_sz(p);
        let has_rex = p.rex != 0;
        match op2 {
            // SYSCALL
            0x05 => {
                self.do_syscall();
                Ok(StepDone::Done)
            }
            // SYSRET
            0x07 => {
                self.do_sysret();
                Ok(StepDone::Done)
            }
            // CLTS
            0x06 => {
                self.cpu.cr0 &= !CR0_TS;
                Ok(StepDone::Done)
            }
            // WRMSR / RDMSR
            0x30 => {
                let idx = self.reg(1, Sz::D) as u32;
                let val = (self.reg(2, Sz::D) << 32) | self.reg(0, Sz::D);
                self.cpu.set_msr(idx, val, self.now_ns).map_err(|_| Stop::Exception { vector: EX_GP, error_code: None })?;
                Ok(StepDone::Done)
            }
            0x32 => {
                let idx = self.reg(1, Sz::D) as u32;
                match self.cpu.get_msr(idx, self.now_ns) {
                    Some(v) => {
                        self.set_reg(0, Sz::D, v & 0xffff_ffff);
                        self.set_reg(2, Sz::D, v >> 32);
                    }
                    None => {
                        self.set_reg(0, Sz::D, 0);
                        self.set_reg(2, Sz::D, 0);
                    }
                }
                Ok(StepDone::Done)
            }
            // RDTSC
            0x31 => {
                let t = self.cpu.now_tsc(self.now_ns);
                self.set_reg(0, Sz::D, t & 0xffff_ffff);
                self.set_reg(2, Sz::D, t >> 32);
                Ok(StepDone::Done)
            }
            // CPUID
            0xa2 => {
                let leaf = self.reg(0, Sz::D) as u32;
                let sub = self.reg(1, Sz::D) as u32;
                let [eax, ebx, ecx, edx] = self.cpu.cpuid(leaf, sub);
                if crate::envcfg::flag("EHYP_X86_TCG_TRACE") && self.cpu.cpuid.is_empty() {
                    eprintln!("[x86-tcg] CPUID with EMPTY table leaf={leaf:#x}");
                }
                self.set_reg(0, Sz::D, eax as u64);
                self.set_reg(3, Sz::D, ebx as u64);
                self.set_reg(1, Sz::D, ecx as u64);
                self.set_reg(2, Sz::D, edx as u64);
                Ok(StepDone::Done)
            }
            // Jcc rel16/rel32: displacement size follows the operand size in 16-bit code (rel16
            // without 0x66). In long mode and 32-bit code the displacement is always rel32, even
            // with a 0x66 prefix (GCC emits 66-prefixed Jcc for padding; decoding those as rel16
            // misaligned user-space decode under TCG).
            0x80..=0x8f => {
                let rel = if sz == Sz::W && !self.long() { self.s16()? } else { self.s32()? };
                if self.cond(op2 & 15) {
                    self.jmp_rel(rel);
                }
                Ok(StepDone::Done)
            }
            // SETcc r/m8
            0x90..=0x9f => {
                let (va, _reg, _m, rm) = self.fetch_ea_rm_index(p)?;
                let v = if self.cond(op2 & 15) { 1 } else { 0 };
                self.write_operand(va, rm, Sz::B, v, has_rex)?;
                Ok(StepDone::Done)
            }
            // CMOVcc r, r/m
            0x40..=0x4f => {
                let (va, reg, _m, rm) = self.fetch_ea_rm_index(p)?;
                let v = self.read_operand(va, rm, sz, has_rex)?;
                if self.cond(op2 & 15) {
                    self.set_reg(reg, sz, v);
                }
                Ok(StepDone::Done)
            }
            // MOVZX r, r/m8 and r/m16
            0xb6 | 0xb7 => {
                let src_sz = if op2 == 0xb6 { Sz::B } else { Sz::W };
                let (va, reg, _m, rm) = self.fetch_ea_rm_index(p)?;
                let v = self.read_operand(va, rm, src_sz, has_rex)?;
                self.set_reg(reg, sz, v & mask_or_all(src_sz));
                Ok(StepDone::Done)
            }
            // MOVSX r, r/m8 and r/m16
            0xbe | 0xbf => {
                let (src_sz, bits) = if op2 == 0xbe { (Sz::B, 8u32) } else { (Sz::W, 16) };
                let (va, reg, _m, rm) = self.fetch_ea_rm_index(p)?;
                let v = self.read_operand(va, rm, src_sz, has_rex)?;
                let sv = sign_extend(v, bits) as u64 & mask_or_all(sz);
                self.set_reg(reg, sz, sv);
                Ok(StepDone::Done)
            }
            // IMUL r, r/m (0F AF)
            0xaf => {
                let (va, reg, _m, rm) = self.fetch_ea_rm_index(p)?;
                let b = self.read_operand(va, rm, sz, has_rex)?;
                let a = self.reg(reg, sz);
                let (hi, lo) = self.mul_signed(a, b, sz);
                let ov = if sz == Sz::B { hi != 0 } else {
                    let sign = if (lo as i128) < 0 { true } else { false };
                    let _ = sign;
                    !self.mul_fits(a, b, sz)
                };
                self.setf(CF, ov);
                self.setf(OF, ov);
                self.set_reg(reg, sz, lo);
                Ok(StepDone::Done)
            }
            // POPCNT r, r/m (F3 0F B8 /r)
            0xb8 => {
                if p.rep != 0xf3 {
                    return Err(Stop::Exception { vector: EX_UD, error_code: None });
                }
                let (va, reg, _m, rm) = self.fetch_ea_rm_index(p)?;
                let v = self.read_operand(va, rm, sz, has_rex)? & mask_or_all(sz);
                let c = match sz {
                    Sz::W => (v as u16).count_ones(),
                    Sz::D => (v as u32).count_ones(),
                    _ => v.count_ones(),
                };
                self.setf(ZF, v == 0);
                self.setf(CF, false);
                self.setf(OF, false);
                self.setf(SF, false);
                self.setf(AF, false);
                self.setf(PF, false);
                self.set_reg(reg, sz, c as u64);
                Ok(StepDone::Done)
            }
            // BSF/BSR (0F BC/BD) and TZCNT/LZCNT (F3-prefixed forms)
            0xbc | 0xbd => {
                let (va, reg, _m, rm) = self.fetch_ea_rm_index(p)?;
                let v = self.read_operand(va, rm, sz, has_rex)? & mask_or_all(sz);
                let bits = sz.bytes() as u32 * 8;
                if p.rep == 0xf3 {
                    // TZCNT/LZCNT: count in the full operand width when the input is zero; CF set
                    // when the input is zero, ZF set when the result is zero (input != 0).
                    let (tz, lz) = match sz {
                        Sz::B => ((v as u8).trailing_zeros(), (v as u8).leading_zeros()),
                        Sz::W => ((v as u16).trailing_zeros(), (v as u16).leading_zeros()),
                        Sz::D => ((v as u32).trailing_zeros(), (v as u32).leading_zeros()),
                        Sz::Q => (v.trailing_zeros(), v.leading_zeros()),
                    };
                    let r = if op2 == 0xbc { tz } else { lz };
                    self.setf(CF, v == 0);
                    self.setf(ZF, r == 0);
                    self.set_reg(reg, sz, r as u64);
                    return Ok(StepDone::Done);
                }
                if v == 0 {
                    self.setf(ZF, true);
                } else {
                    self.setf(ZF, false);
                    // BSF/BSR index is within the *operand* width: a 32-bit operand must not be
                    // counted with u64::leading_zeros (which would underflow to a huge index).
                    let (tz, lz) = match sz {
                        Sz::B => ((v as u8).trailing_zeros(), (v as u8).leading_zeros()),
                        Sz::W => ((v as u16).trailing_zeros(), (v as u16).leading_zeros()),
                        Sz::D => ((v as u32).trailing_zeros(), (v as u32).leading_zeros()),
                        Sz::Q => (v.trailing_zeros(), v.leading_zeros()),
                    };
                    let r = if op2 == 0xbc { tz } else { bits - 1 - lz };
                    self.set_reg(reg, sz, r as u64);
                }
                Ok(StepDone::Done)
            }
            // SHLD/SHRD r/m, r, imm8 (0F A4 / 0F AC) and r/m, r, CL (0F A5 / 0F AD)
            0xa4 | 0xa5 | 0xac | 0xad => {
                let osz = sz;
                let (va, reg, _m, rm) = self.fetch_ea_rm_index(p)?;
                let count: u64 = if op2 == 0xa4 || op2 == 0xac { self.fetch8()? as u64 } else { self.reg(1, Sz::B) };
                let dst = self.read_operand(va, rm, osz, has_rex)?;
                let src = self.reg(reg, osz);
                let bits = osz.bytes() as u32 * 8;
                let m = mask_or_all(osz);
                let c = (count as u32) & if osz == Sz::Q { 0x3f } else { 0x1f };
                let left = op2 == 0xa4 || op2 == 0xa5;
                if c == 0 {
                    Ok(StepDone::Done)
                } else if c as u32 >= bits {
                    // Result comes entirely from the other operand (count is masked to 31/63).
                    let r = if left {
                        (src.wrapping_shl(c)) & m
                    } else {
                        (src & m) >> c
                    };
                    self.write_operand(va, rm, osz, r, has_rex)?;
                    Ok(StepDone::Done)
                } else {
                    let r = if left {
                        ((dst << c) | (src >> (bits - c))) & m
                    } else {
                        ((dst & m) >> c) | ((src << (bits - c)) & m)
                    };
                    self.write_operand(va, rm, osz, r, has_rex)?;
                    Ok(StepDone::Done)
                }
            }
            // BT/BTS/BTR/BTC r/m, r (0F A3/AB/B3/BB) and r/m, imm8 (0F BA /4..7).
            // For a MEMORY operand the bit index is NOT masked to the operand size: the CPU treats
            // the operand as a bit string and advances the effective address by
            // (bit >> (3|4)) * (2|4|8) bytes, then selects the bit within the addressed element.
            // Linux relies on this for sched_find_first_bit()/__set_bit() over 100-bit RT
            // bitmaps: masking the index (old `bit % bits`) wrote prio>=64 bits back into word 0
            // and left word 1 zero -> "bitmap non-empty but list_empty(queue)" WARN in
            // pick_next_rt_entity.
            0xa3 | 0xab | 0xb3 | 0xbb => {
                let kind = match op2 {
                    0xa3 => 0,
                    0xab => 1,
                    0xb3 => 2,
                    _ => 3,
                };
                let (va, reg, _m, rm) = self.fetch_ea_rm_index(p)?;
                let bit = self.reg(reg, sz) as i64;
                self.bit_test_mem(va, rm, sz, bit, has_rex, kind)?;
                Ok(StepDone::Done)
            }
            0xba => {
                let (va, reg, _m, rm) = self.fetch_ea_rm_index(p)?;
                let bit = self.fetch8()? as i64;
                let opn = reg & 7;
                match opn {
                    // BT / BTS / BTR / BTC r/m, imm8
                    4 => self.bit_test_mem(va, rm, sz, bit, has_rex, 0)?,
                    5 => self.bit_test_mem(va, rm, sz, bit, has_rex, 1)?,
                    6 => self.bit_test_mem(va, rm, sz, bit, has_rex, 2)?,
                    7 => self.bit_test_mem(va, rm, sz, bit, has_rex, 3)?,
                    _ => return Err(Stop::Exception { vector: EX_UD, error_code: None }),
                }
                Ok(StepDone::Done)
            }
            // CMPXCHG8B (no REX.W) / CMPXCHG16B (REX.W) — 0F C7 /1.
            // Compares RDX:RAX (or EDX:EAX) with the 16-byte (or 8-byte) memory operand; on equality
            // stores RCX:RBX (or ECX:EBX) and sets ZF, otherwise loads RDX:RAX and clears ZF.
            0xc7 => {
                let (va, reg, _m, rm) = self.fetch_ea_rm_index(p)?;
                // 0F C7 /4 = XSAVEC, /5 = XRSTORS, /6 = XSAVES (with REX.W; without it /6 is RDRAND).
                // The CPUID leaf 0xD/1 we advertise (XSAVEOPT|XSAVEC|XGETBV1) makes Linux's
                // alternatives replace XSAVE with XSAVEC/XSAVES in the FPU context switch path
                // (e.g. `xsavec64 0x40(%rdi)` at 0xffffffff8123bcab). Treat them like XSAVE/XRSTOR.
                if matches!(reg & 7, 4 | 5 | 6) && p.rex & 8 != 0 {
                    let addr = self.fix_va(va).ok_or(Stop::Exception { vector: EX_UD, error_code: None })?;
                    if reg & 7 == 5 {
                        let mut buf = [0u8; 576];
                        for i in 0..72u64 {
                            let v = self.cpu.read_linear(self.bus, addr.wrapping_add(i * 8), 8)?;
                            buf[i as usize * 8..i as usize * 8 + 8].copy_from_slice(&v.to_le_bytes());
                        }
                        let xbv = u64::from_le_bytes(buf[512..520].try_into().unwrap());
                        self.read_fxsave(&buf[..512], xbv);
                    } else {
                        let mut buf = [0u8; 576];
                        self.write_fxsave(&mut buf[..512]);
                        let xbv = self.cpu.xcr0 & 0x3;
                        buf[512..520].copy_from_slice(&xbv.to_le_bytes());
                        for (i, chunk) in buf.chunks(8).enumerate() {
                            self.cpu.write_linear(self.bus, addr.wrapping_add(i as u64 * 8), 8, u64::from_le_bytes(chunk.try_into().unwrap()))?;
                        }
                    }
                    return Ok(StepDone::Done);
                }
                if reg & 7 != 1 {
                    return Err(Stop::Exception { vector: EX_UD, error_code: None });
                }
                let addr = va.ok_or(Stop::Exception { vector: EX_UD, error_code: None })?;
                let wide = p.rex & 8 != 0;
                let lo = self.cpu.read_linear(self.bus, addr, 8)?;
                if wide {
                    let hi = self.cpu.read_linear(self.bus, addr.wrapping_add(8), 8)?;
                    if lo == self.cpu.regs[RAX] && hi == self.cpu.regs[RDX] {
                        self.setf(ZF, true);
                        self.cpu.write_linear(self.bus, addr, 8, self.cpu.regs[RBX])?;
                        self.cpu.write_linear(self.bus, addr.wrapping_add(8), 8, self.cpu.regs[RCX])?;
                    } else {
                        self.setf(ZF, false);
                        self.cpu.regs[RAX] = lo;
                        self.cpu.regs[RDX] = hi;
                    }
                } else {
                    let m64 = lo;
                    let cmp = ((self.cpu.regs[RDX] as u32 as u64) << 32) | (self.cpu.regs[RAX] as u32 as u64);
                    if m64 == cmp {
                        self.setf(ZF, true);
                        let nv = ((self.cpu.regs[RCX] as u32 as u64) << 32) | (self.cpu.regs[RBX] as u32 as u64);
                        self.cpu.write_linear(self.bus, addr, 8, nv)?;
                    } else {
                        self.setf(ZF, false);
                        self.cpu.regs[RAX] = (self.cpu.regs[RAX] & !0xffff_ffff) | (m64 & 0xffff_ffff);
                        self.cpu.regs[RDX] = (self.cpu.regs[RDX] & !0xffff_ffff) | (m64 >> 32);
                    }
                }
                let _ = rm;
                Ok(StepDone::Done)
            }
            // BSWAP
            0xc8..=0xcf => {
                let r = (op2 - 0xc8) | if p.rex & 1 != 0 { 8 } else { 0 };
                if sz == Sz::Q {
                    let v = self.reg(r, Sz::Q).swap_bytes();
                    self.set_reg(r, Sz::Q, v);
                } else {
                    let v = (self.reg(r, Sz::D) as u32).swap_bytes() as u64;
                    self.set_reg(r, Sz::D, v);
                }
                Ok(StepDone::Done)
            }
            // XADD
            0xc0 | 0xc1 => {
                let osz = if op2 == 0xc0 { Sz::B } else { sz };
                let (va, reg, _m, rm) = self.fetch_ea_rm_index(p)?;
                let a = self.read_operand(va, rm, osz, has_rex)?;
                let b = self.get_r(reg, osz, has_rex);
                let r = self.alu(0, a, b, osz);
                self.write_operand(va, rm, osz, r, has_rex)?;
                self.put_r(reg, osz, a, has_rex);
                Ok(StepDone::Done)
            }
            // CMPXCHG
            0xb0 | 0xb1 => {
                let osz = if op2 == 0xb0 { Sz::B } else { sz };
                let (va, reg, _m, rm) = self.fetch_ea_rm_index(p)?;
                let acc = self.reg(0, osz);
                let a = self.read_operand(va, rm, osz, has_rex)?;
                let _ = self.alu(7, acc, a, osz);
                if acc == a {
                    let b = self.get_r(reg, osz, has_rex);
                    self.write_operand(va, rm, osz, b, has_rex)?;
                } else {
                    self.set_reg(0, osz, a);
                }
                Ok(StepDone::Done)
            }
            // SYSENTER
            0x34 => {
                self.do_syscall();
                Ok(StepDone::Done)
            }
            // LGDT/LIDT/LMSW/SMSW, plus RDTSCP (0F 01 F9) and SWAPGS (0F 01 F8)
            0x01 => {
                let m = self.fetch8()?;
                if m == 0xf9 {
                    let t = self.cpu.now_tsc(self.now_ns);
                    self.set_reg(0, Sz::D, t & 0xffff_ffff);
                    self.set_reg(2, Sz::D, t >> 32);
                    self.set_reg(1, Sz::D, self.cpu.msr.tsc_aux);
                    return Ok(StepDone::Done);
                }
                if m == 0xf8 {
                    std::mem::swap(&mut self.cpu.msr.gs_base, &mut self.cpu.msr.kernel_gs_base);
                    self.cpu.gs.base = self.cpu.msr.gs_base;
                    return Ok(StepDone::Done);
                }
                if m == 0xd0 {
                    // XGETBV: EDX:EAX = XCR[ECX].
                    let xcr = self.reg(1, Sz::D) as u32;
                    let v = match xcr {
                        0 => self.cpu.xcr0,
                        _ => 0,
                    };
                    self.set_reg(0, Sz::D, v & 0xffff_ffff);
                    self.set_reg(2, Sz::D, v >> 32);
                    return Ok(StepDone::Done);
                }
                if m == 0xd1 {
                    // XSETBV: XCR[ECX] = EDX:EAX (XCR0 only; keep x87 bit 0 set).
                    let xcr = self.reg(1, Sz::D) as u32;
                    if xcr == 0 {
                        let v = (self.reg(2, Sz::D) << 32) | self.reg(0, Sz::D);
                        self.cpu.xcr0 = v | 1;
                    }
                    return Ok(StepDone::Done);
                }
                let md = m >> 6;
                let reg = (m >> 3) & 7;
                let rm = m & 7;
                let base = self.modrm_rest(md, rm, p)?;
                match reg {
                    2 => {
                        // LGDT: 2-byte limit followed by an 8-byte base (64-bit descriptor table).
                        let limit = self.cpu.read_linear(self.bus, base, 2)? as u16;
                        let b = self.cpu.read_linear(self.bus, base + 2, 8)?;
                        self.cpu.gdtr.base = b;
                        self.cpu.gdtr.limit = limit;
                    }
                    3 => {
                        // LIDT: same 2-byte limit + 8-byte base layout.
                        let limit = self.cpu.read_linear(self.bus, base, 2)? as u16;
                        let b = self.cpu.read_linear(self.bus, base + 2, 8)?;
                        self.cpu.idtr.base = b;
                        self.cpu.idtr.limit = limit;
                    }
                    6 => {
                        // LMSW
                        let v = self.cpu.read_linear(self.bus, base, 2)?;
                        let cur = self.cpu.cr0 & !0xffff;
                        self.cpu.cr0 = cur | ((cur & 0) | (v & 0x000f) | 0x10 | (if v & 1 != 0 { CR0_PE } else { 0 }));
                    }
                    7 => {
                        // INVLPG
                    }
                    _ => {}
                }
                Ok(StepDone::Done)
            }
            // MOV to/from CR: 0F 20 /r = MOV r64, CRn; 0F 22 /r = MOV CRn, r64.
            // The ModRM reg field selects the control register, rm selects the GPR.
            0x20 | 0x22 => {
                let m = self.fetch8()?;
                let cr = ((m >> 3) & 7) | if p.rex & 4 != 0 { 8 } else { 0 };
                let gpr = (m & 7) | if p.rex & 1 != 0 { 8 } else { 0 };
                if op2 == 0x22 {
                    let v = self.reg(gpr, Sz::Q);
                    self.cpu.write_cr(cr as u8, v)?;
                } else {
                    let v = self.cpu.read_cr(cr as u8)?;
                    self.set_reg(gpr, Sz::Q, v);
                }
                Ok(StepDone::Done)
            }
            // MOV to/from DR: reg selects the debug register, rm the GPR (DRs read as 0).
            0x21 | 0x23 => {
                let m = self.fetch8()?;
                let gpr = (m & 7) | if p.rex & 1 != 0 { 8 } else { 0 };
                if op2 == 0x23 {
                    let v = self.reg(gpr, Sz::Q);
                    let _ = v;
                } else {
                    self.set_reg(gpr, Sz::Q, 0);
                }
                Ok(StepDone::Done)
            }
            // 0F 00 /r: SLDT, STR, LLDT, LTR, VERR, VERW
            0x00 => {
                let (va, reg, _m, rm) = self.fetch_ea_rm_index(p)?;
                let opn = reg & 7;
                match opn {
                    0 => {
                        // SLDT r/m16
                        let v = self.cpu.ldt_sel as u64;
                        self.write_operand(va, rm, Sz::W, v, has_rex)?;
                    }
                    1 => {
                        // STR r/m16
                        let v = self.cpu.tr_sel as u64;
                        self.write_operand(va, rm, Sz::W, v, has_rex)?;
                    }
                    2 => {
                        // LLDT r/m16
                        let sel = self.read_operand(va, rm, Sz::W, has_rex)? as u16;
                        if sel == 0 {
                            self.cpu.ldt_sel = 0;
                        } else {
                            self.cpu.load_seg(self.bus, LDTR, sel)?;
                        }
                    }
                    3 => {
                        // LTR r/m16
                        let sel = self.read_operand(va, rm, Sz::W, has_rex)? as u16;
                        self.cpu.tr_sel = sel;
                        if sel != 0 {
                            let _ = self.cpu.load_seg(self.bus, TR, sel);
                        }
                    }
                    4 | 5 => {
                        // VERR / VERW: set ZF from the descriptor's present/type.
                        let sel = self.read_operand(va, rm, Sz::W, has_rex)? as u16;
                        let ok = sel != 0 && (sel & 3) <= 3;
                        self.setf(ZF, ok);
                    }
                    _ => return Err(Stop::Exception { vector: EX_UD, error_code: None }),
                }
                Ok(StepDone::Done)
            }
            // LSL/LAR (return 0)
            0x02 | 0x03 => {
                let (va, reg, _m, rm) = self.fetch_ea_rm_index(p)?;
                let _ = self.read_operand(va, rm, Sz::W, has_rex)?;
                self.set_reg(reg, sz, 0);
                self.setf(ZF, true);
                Ok(StepDone::Done)
            }
            // PREFETCH (0F 18 /0..3) and PREFETCHW (0F 0D /1): architectural NOPs (only consume the
            // ModRM address). Linux's __alloc_skb and other hot paths use them routinely.
            0x18 => {
                let _ = self.fetch_ea_rm_index(p)?;
                Ok(StepDone::Done)
            }
            0x0d => {
                let _ = self.fetch_ea_rm_index(p)?;
                Ok(StepDone::Done)
            }
            // NOP with prefix (0F 1F /0), and CET ENDBR64/ENDBR32 (0F 1E FA/FB) as NOP.
            0x1f => {
                let _ = self.fetch_ea_rm_index(p)?;
                Ok(StepDone::Done)
            }
            0x1e => {
                let m = self.fetch8()?;
                if m == 0xfa || m == 0xfb {
                    Ok(StepDone::Done)
                } else {
                    Err(Stop::Exception { vector: EX_UD, error_code: None })
                }
            }
            // 0F AE /r: LFENCE/MFENCE/SFENCE, LDMXCSR/STMXCSR, FXSAVE/FXRSTOR, XSAVE/XRSTOR/XSAVEOPT,
            // CLFLUSH. The FPU/XSAVE state is kept in `cpu.fpu` / `cpu.xcr0` and serialized in the
            // standard 512-byte FXSAVE layout.
            0xae => {
                let (va, reg, is_mem, _rm) = self.fetch_ea_rm_index(p)?;
                if !is_mem {
                    // mod == 3: fences / clflush / ldmxcsr / stmxcsr are not used on registers.
                    return Ok(StepDone::Done);
                }
                let va = self.fix_va(va).ok_or(Stop::Exception { vector: EX_UD, error_code: None })?;
                match reg & 7 {
                    0 | 1 => {
                        // LDMXCSR / STMXCSR
                        if reg & 7 == 0 {
                            let v = self.cpu.read_linear(self.bus, va, 4)? as u32;
                            self.cpu.fpu.mxcsr = v & 0xffff;
                        } else {
                            let v = self.cpu.fpu.mxcsr as u64;
                            self.cpu.write_linear(self.bus, va, 4, v)?;
                        }
                    }
                    2 | 3 => {
                        // XSAVE (0F AE /4) and XSAVEOPT (0F AE /6) are reg 4/6; FXSAVE is 0F AE /0.
                        // (reg 2/3 are LDMXCSR/STMXCSR above.)
                    }
                    4 | 6 => {
                        // FXSAVE/XSAVE: write the legacy 512-byte region + XSAVE header.
                        let mut buf = [0u8; 576];
                        self.write_fxsave(&mut buf[..512]);
                        if reg & 7 == 4 {
                            // XSAVE header: xstate_bv = x87|SSE (bits 0,1) enabled by XCR0.
                            let xbv = self.cpu.xcr0 & 0x3;
                            buf[512..520].copy_from_slice(&xbv.to_le_bytes());
                        }
                        for (i, chunk) in buf.chunks(8).enumerate() {
                            self.cpu.write_linear(self.bus, va.wrapping_add(i as u64 * 8), 8, u64::from_le_bytes(chunk.try_into().unwrap()))?;
                        }
                    }
                    5 => {
                        // XRSTOR (0F AE /5) or FXRSTOR (0F AE /1 with mod != 3 — see reg 1 above).
                        let mut buf = [0u8; 576];
                        for i in 0..72u64 {
                            let v = self.cpu.read_linear(self.bus, va.wrapping_add(i * 8), 8)?;
                            buf[i as usize * 8..i as usize * 8 + 8].copy_from_slice(&v.to_le_bytes());
                        }
                        let xbv = u64::from_le_bytes(buf[512..520].try_into().unwrap());
                        self.read_fxsave(&buf[..512], xbv);
                    }
                    _ => {}
                }
                Ok(StepDone::Done)
            }
            // CLFLUSH / WBINVD
            0x09 => Ok(StepDone::Done),
            // UD2
            0x0b => Err(Stop::Exception { vector: EX_UD, error_code: None }),
            // SSE: MOVAPS/MOVUPS/MOVDQA/MOVDQU/MOVQ etc. (minimal support: load/store + reg copies)
            // PXOR, XORPS, MOVSS/MOVSD, ADDSS/SUBSS/MULSS/DIVSS, CVTSI2SS, CVTTSS2SI, UCOMISS
            0x10 | 0x11 | 0x28 | 0x29 | 0x6f | 0x7f => self.exec_sse_move(op2, p),
            0x57 => {
                // XORPS/XORPD
                let (va, reg, _m, rm) = self.fetch_ea_rm_index(p)?;
                let src = self.read_xmm(va, rm)?;
                let dst = self.xmm_get(reg);
                self.xmm_set(reg, dst ^ src);
                Ok(StepDone::Done)
            }
            0xef => {
                // PXOR
                let (va, reg, _m, rm) = self.fetch_ea_rm_index(p)?;
                let _ = va;
                let src = self.read_xmm(va, rm)?;
                let dst = self.xmm_get(reg);
                self.xmm_set(reg, dst ^ src);
                Ok(StepDone::Done)
            }
            0x6e | 0x7e => {
                // MOVD/MOVQ xmm, r/m (66 0F 6E / 66 0F 7E) and F3 0F 7E xmm, xmm/m64.
                // 66 here is a mandatory opcode prefix, NOT an operand-size override: the width is
                // 4 bytes (MOVD) unless REX.W is present (MOVQ, 8 bytes). Treating every 66 0F 6E/7E
                // as 8 bytes made regcomp's `movd 0x10(%r15),%xmm0` / `movd %xmm0,0x10(%rsp)`
                // read/write 8 bytes, clobbering the adjacent 4-byte field/stack slot (this is what
                // corrupted the regcomp table slot that later crashed ld-musl under ACPI-mode TCG).
                let (va, reg, _m, rm) = self.fetch_ea_rm_index(p)?;
                if op2 == 0x6e {
                    let sz = if p.rex & 8 != 0 { Sz::Q } else { Sz::D };
                    let v = self.read_operand(va, rm, sz, has_rex)?;
                    self.xmm_set(reg, v as u128);
                } else if p.rep == 0xf3 {
                    // F3 0F 7E xmm1, xmm2/m64: load low qword, zero upper (both memory and
                    // register source).
                    let v = match self.fix_va(va) {
                        Some(a) => self.cpu.read_linear(self.bus, a, 8)? as u128,
                        None => self.xmm_get(rm) & u64::MAX as u128,
                    };
                    self.xmm_set(reg, v);
                } else {
                    // 66 0F 7E /r: MOVD/MOVQ r/m64 (or r/m32), xmm — 4 bytes unless REX.W.
                    let sz = if p.rex & 8 != 0 { Sz::Q } else { Sz::D };
                    let v = self.xmm_get(reg);
                    self.write_operand(va, rm, sz, v as u64, has_rex)?;
                }
                Ok(StepDone::Done)
            }
            0xd6 => {
                // 66 0F D6: MOVQ xmm/m64, xmm
                let (va, reg, _m, rm) = self.fetch_ea_rm_index(p)?;
                let v = self.xmm_get(reg) as u64;
                self.write_operand(va, rm, Sz::Q, v, has_rex)?;
                Ok(StepDone::Done)
            }
            0x12 | 0x13 | 0x16 | 0x17 => {
                // MOVLPS/MOVHPS/MOVLPD/MOVHPD (0F 12/13/16/17) and MOVHLPS/MOVLHPS (reg form of
                // 0F 12/16): 64-bit half-register moves musl's memcpy/memset use.
                let (va, reg, _m, rm) = self.fetch_ea_rm_index(p)?;
                let is_load = op2 == 0x12 || op2 == 0x16;
                let high = op2 == 0x16 || op2 == 0x17;
                if is_load {
                    if va.is_none() {
                        // MOVHLPS (0F 12): dst.low = src.high. MOVLHPS (0F 16): dst.high = src.low.
                        let src = self.xmm_get(rm);
                        let dst = self.xmm_get(reg);
                        if high {
                            self.xmm_set(reg, (dst & u64::MAX as u128) | ((src & u64::MAX as u128) << 64));
                        } else {
                            self.xmm_set(reg, ((dst >> 64) & u64::MAX as u128) | ((src >> 64) << 64));
                        }
                    } else {
                        let m = self.read_operand(va, rm, Sz::Q, has_rex)?;
                        let dst = self.xmm_get(reg);
                        if high {
                            self.xmm_set(reg, (dst & u64::MAX as u128) | ((m as u128) << 64));
                        } else {
                            self.xmm_set(reg, (dst & !(u64::MAX as u128)) | (m as u128));
                        }
                    }
                } else {
                    let dst = self.xmm_get(reg);
                    let m = if high { dst >> 64 } else { dst & u64::MAX as u128 };
                    self.write_operand(va, rm, Sz::Q, m as u64, has_rex)?;
                }
                Ok(StepDone::Done)
            }
            0xc6 => {
                // SHUFPS (no prefix) / SHUFPD (66 prefix): shuffle dwords (or qwords).
                let (va, reg, _m, rm) = self.fetch_ea_rm_index(p)?;
                let imm = self.fetch8()?;
                let src = self.read_xmm(va, rm)?;
                let dst = self.xmm_get(reg);
                let out = if p.p66 {
                    let lo = if imm & 1 == 0 { dst & u64::MAX as u128 } else { (dst >> 64) & u64::MAX as u128 };
                    let hi = if imm & 2 == 0 { (src & u64::MAX as u128) << 64 } else { (src >> 64) << 64 };
                    lo | hi
                } else {
                    let mut o = 0u128;
                    for i in 0..2 {
                        let sel = (imm >> (2 * i)) & 3;
                        let v = (dst >> (32 * sel)) & 0xffff_ffff;
                        o |= v << (32 * i);
                    }
                    for i in 0..2 {
                        let sel = (imm >> (2 * (i + 2))) & 3;
                        let v = (src >> (32 * sel)) & 0xffff_ffff;
                        o |= v << (32 * (i + 2));
                    }
                    o
                };
                self.xmm_set(reg, out);
                Ok(StepDone::Done)
            }
            0x14 | 0x15 => {
                // UNPCKLPS (0F 14) / UNPCKLPD (66 0F 14) / UNPCKHPS (0F 15) / UNPCKHPD (66 0F 15)
                let (va, reg, _m, rm) = self.fetch_ea_rm_index(p)?;
                let src = self.read_xmm(va, rm)?;
                let dst = self.xmm_get(reg);
                let out = if p.p66 {
                    if op2 == 0x14 {
                        (dst & u64::MAX as u128) | ((src & u64::MAX as u128) << 64)
                    } else {
                        ((dst >> 64) & u64::MAX as u128) | (((src >> 64) & u64::MAX as u128) << 64)
                    }
                } else {
                    let mut o = 0u128;
                    let base = if op2 == 0x14 { 0 } else { 2 };
                    for i in 0..2 {
                        o |= ((dst >> (32 * (base + i))) & 0xffff_ffff) << (64 * i);
                        o |= ((src >> (32 * (base + i))) & 0xffff_ffff) << (64 * i + 32);
                    }
                    o
                };
                self.xmm_set(reg, out);
                Ok(StepDone::Done)
            }
            // SSE2 integer unpack/shuffle: 66 0F 60..6F and 66 0F 70..76.
            // musl's memcpy/string routines use PUNPCKLQDQ (66 0F 6C), PUNPCKHQDQ (6D),
            // PUNPCKLBW/WD/DQ, PUNPCKHBW/WD/DQ, PSHUFD (70), PCMPEQ*/PSRLDQ/PSLLDQ.
            0x60..=0x6d => {
                let (va, reg, _m, rm) = self.fetch_ea_rm_index(p)?;
                let src = self.read_xmm(va, rm)?;
                let dst = self.xmm_get(reg);
                let r = match op2 {
                    0x60 => { // PUNPCKLBW
                        let mut out = 0u128;
                        for i in 0..8 {
                            out |= ((dst >> (8 * i)) & 0xff) << (16 * i);
                            out |= ((src >> (8 * i)) & 0xff) << (16 * i + 8);
                        }
                        out
                    }
                    0x61 => { // PUNPCKLWD
                        let mut out = 0u128;
                        for i in 0..4 {
                            out |= ((dst >> (16 * i)) & 0xffff) << (32 * i);
                            out |= ((src >> (16 * i)) & 0xffff) << (32 * i + 16);
                        }
                        out
                    }
                    0x62 => { // PUNPCKLDQ
                        ((dst & 0xffff_ffff) as u128) | (((src & 0xffff_ffff) as u128) << 32)
                            | (((dst >> 32) & 0xffff_ffff) as u128) << 64
                            | (((src >> 32) & 0xffff_ffff) as u128) << 96
                    }
                    0x63 => { // PACKSSWB (rare; approximate with packuswb semantics for signed)
                        let mut out = 0u128;
                        for i in 0..8 {
                            let a = ((dst >> (16 * i)) & 0xffff) as i16;
                            let b = ((src >> (16 * i)) & 0xffff) as i16;
                            out |= ((a.clamp(-128, 127) as i8 as u8) as u128) << (8 * i);
                            out |= ((b.clamp(-128, 127) as i8 as u8) as u128) << (8 * (i + 8));
                        }
                        out
                    }
                    0x64 => { // PCMPGTB
                        let mut out = 0u128;
                        for i in 0..16 {
                            let a = ((dst >> (8 * i)) & 0xff) as i8;
                            let b = ((src >> (8 * i)) & 0xff) as i8;
                            if a > b { out |= 0xffu128 << (8 * i); }
                        }
                        out
                    }
                    0x65 => { // PCMPGTW
                        let mut out = 0u128;
                        for i in 0..8 {
                            let a = ((dst >> (16 * i)) & 0xffff) as i16;
                            let b = ((src >> (16 * i)) & 0xffff) as i16;
                            if a > b { out |= 0xffffu128 << (16 * i); }
                        }
                        out
                    }
                    0x66 => { // PCMPGTD
                        let mut out = 0u128;
                        for i in 0..4 {
                            let a = ((dst >> (32 * i)) & 0xffff_ffff) as i32;
                            let b = ((src >> (32 * i)) & 0xffff_ffff) as i32;
                            if a > b { out |= 0xffff_ffffu128 << (32 * i); }
                        }
                        out
                    }
                    0x67 => { // PACKUSWB
                        let mut out = 0u128;
                        for i in 0..8 {
                            let a = ((dst >> (16 * i)) & 0xffff) as i16;
                            let b = ((src >> (16 * i)) & 0xffff) as i16;
                            out |= ((a.clamp(0, 255) as u8) as u128) << (8 * i);
                            out |= ((b.clamp(0, 255) as u8) as u128) << (8 * (i + 8));
                        }
                        out
                    }
                    0x68 => { // PUNPCKHBW
                        let mut out = 0u128;
                        for i in 0..8 {
                            out |= ((dst >> (8 * (i + 8))) & 0xff) << (16 * i);
                            out |= ((src >> (8 * (i + 8))) & 0xff) << (16 * i + 8);
                        }
                        out
                    }
                    0x69 => { // PUNPCKHWD
                        let mut out = 0u128;
                        for i in 0..4 {
                            out |= ((dst >> (16 * (i + 4))) & 0xffff) << (32 * i);
                            out |= ((src >> (16 * (i + 4))) & 0xffff) << (32 * i + 16);
                        }
                        out
                    }
                    0x6a => { // PUNPCKHDQ
                        let mut out = 0u128;
                        for i in 0..2 {
                            out |= ((dst >> (32 * (i + 2))) & 0xffff_ffff) << (64 * i);
                            out |= ((src >> (32 * (i + 2))) & 0xffff_ffff) << (64 * i + 32);
                        }
                        out
                    }
                    0x6b => { // PACKSSDW
                        let mut out = 0u128;
                        for i in 0..4 {
                            let a = ((dst >> (32 * i)) & 0xffff_ffff) as i32;
                            let b = ((src >> (32 * i)) & 0xffff_ffff) as i32;
                            out |= ((a.clamp(-32768, 32767) as i16 as u16) as u128) << (16 * i);
                            out |= ((b.clamp(-32768, 32767) as i16 as u16) as u128) << (16 * (i + 4));
                        }
                        out
                    }
                    0x6c => { // PUNPCKLQDQ
                        (dst & u64::MAX as u128) | ((src & u64::MAX as u128) << 64)
                    }
                    0x6d => { // PUNPCKHQDQ
                        ((dst >> 64) & u64::MAX as u128) | (((src >> 64) & u64::MAX as u128) << 64)
                    }
                    _ => dst,
                };
                self.xmm_set(reg, r);
                Ok(StepDone::Done)
            }
            0x70 => {
                // 66 0F 70: PSHUFD xmm, xmm/m128, imm8
                let (va, reg, _m, rm) = self.fetch_ea_rm_index(p)?;
                let imm = self.fetch8()?;
                let src = self.read_xmm(va, rm)?;
                let mut out = 0u128;
                for i in 0..4 {
                    let sel = ((imm >> (2 * i)) & 3) as u32;
                    out |= (((src >> (32 * sel)) & 0xffff_ffff) as u128) << (32 * i);
                }
                self.xmm_set(reg, out);
                Ok(StepDone::Done)
            }
            0x71 | 0x72 | 0x73 => {
                // 66 0F 71/72/73: PSRLW/PSRAW/PSLLW/D/Q/DQ xmm, imm8 (reg field selects op).
                let (va, reg, _m, rm) = self.fetch_ea_rm_index(p)?;
                let _ = va;
                let imm = self.fetch8()? as u32;
                let v = self.xmm_get(rm);
                let r = match (op2, reg & 7) {
                    (0x71, 2) => { // PSRLW
                        let n = imm.min(16);
                        let mut o = 0u128;
                        for i in 0..8 { o |= (((v >> (16 * i)) as u16 >> n) as u128) << (16 * i); }
                        o
                    }
                    (0x71, 4) => { // PSRAW
                        let n = imm.min(16);
                        let mut o = 0u128;
                        for i in 0..8 { o |= ((((v >> (16 * i)) as u16 as i16) >> n) as u16 as u128) << (16 * i); }
                        o
                    }
                    (0x71, 6) => { // PSLLW
                        let n = imm.min(16);
                        let mut o = 0u128;
                        for i in 0..8 { let x = ((v >> (16 * i)) as u16) << n; o |= (x as u128) << (16 * i); }
                        o
                    }
                    (0x72, 2) => { // PSRLD
                        let n = imm.min(32);
                        let mut o = 0u128;
                        for i in 0..4 { o |= (((v >> (32 * i)) as u32 >> n) as u128) << (32 * i); }
                        o
                    }
                    (0x72, 4) => { // PSRAD
                        let n = imm.min(32);
                        let mut o = 0u128;
                        for i in 0..4 { o |= ((((v >> (32 * i)) as u32 as i32) >> n) as u32 as u128) << (32 * i); }
                        o
                    }
                    (0x72, 6) => { // PSLLD
                        let n = imm.min(32);
                        let mut o = 0u128;
                        for i in 0..4 { let x = ((v >> (32 * i)) as u32) << n; o |= (x as u128) << (32 * i); }
                        o
                    }
                    (0x73, 2) => { // PSRLQ
                        let n = imm.min(64);
                        let mut o = 0u128;
                        for i in 0..2 { o |= (((v >> (64 * i)) as u64 >> n) as u128) << (64 * i); }
                        o
                    }
                    (0x73, 3) => { // PSRLDQ
                        let n = (imm.min(16) * 8) as u32;
                        if n >= 128 { 0 } else { v >> n }
                    }
                    (0x73, 6) => { // PSLLQ
                        let n = imm.min(64);
                        let mut o = 0u128;
                        for i in 0..2 { let x = ((v >> (64 * i)) as u64) << n; o |= (x as u128) << (64 * i); }
                        o
                    }
                    (0x73, 7) => { // PSLLDQ
                        let n = (imm.min(16) * 8) as u32;
                        if n >= 128 { 0 } else { v << n }
                    }
                    _ => v,
                };
                self.xmm_set(rm, r);
                Ok(StepDone::Done)
            }
            // 66 0F 74/75/76: PCMPEQB/W/D; 66 0F DB: PAND; 66 0F DF: PANDN; 66 0F EB: POR.
            0x74 | 0x75 | 0x76 => {
                let (va, reg, _m, rm) = self.fetch_ea_rm_index(p)?;
                let src = self.read_xmm(va, rm)?;
                let dst = self.xmm_get(reg);
                let mut out = 0u128;
                let width = match op2 { 0x74 => 8, 0x75 => 16, _ => 32 };
                let count = 128 / width;
                let mask = if width == 32 { 0xffff_ffffu128 } else { (1u128 << width) - 1 };
                for i in 0..count {
                    let a = (dst >> (width * i)) & mask;
                    let b = (src >> (width * i)) & mask;
                    if a == b { out |= mask << (width * i); }
                }
                self.xmm_set(reg, out);
                Ok(StepDone::Done)
            }
            0xdb | 0xdf | 0xeb => {
                let (va, reg, _m, rm) = self.fetch_ea_rm_index(p)?;
                let src = self.read_xmm(va, rm)?;
                let dst = self.xmm_get(reg);
                let r = match op2 {
                    0xdb => dst & src,
                    0xdf => !dst & src,
                    _ => dst | src,
                };
                self.xmm_set(reg, r);
                Ok(StepDone::Done)
            }
            // ---- SSE scalar float arithmetic (F3=SS, F2=SD, none=PS, 66=PD) ----
            // ADD/SUB/MUL/DIV/MIN/MAX/SQRT (58/5C/59/5E/5D/5F), CVTSI2SS/SD (2A), CVTTSS2SI/SD (2C),
            // CVTSS2SI/SD (2D), COMISS/UCOMISS (2E/2F), CVTSS2SD/SD2SS (5A), ROUNDSS/SD (3A 0A/0B).
            // The interpreter's FPU model stores scalar floats in the low lane of the XMM regs.
            0x51 | 0x54 | 0x55 | 0x56 => {
                // sqrtps/pd, andps/andpd, andnps/andnpd, orps/orpd (bitwise on the full vector)
                let (va, reg, _m, rm) = self.fetch_ea_rm_index(p)?;
                let src = self.read_xmm(va, rm)?;
                let dst = self.xmm_get(reg);
                let r = match op2 {
                    0x54 => dst & src,
                    0x55 => !dst & src,
                    0x56 => dst | src,
                    _ => {
                        // sqrt: scalar/vector sqrt of f32/f64 lanes
                        let dbl = p.p66;
                        let mut o = 0u128;
                        if dbl {
                            for i in 0..2 {
                                let x = f64::from_bits(((src >> (64 * i)) & u64::MAX as u128) as u64).sqrt();
                                o |= (x.to_bits() as u128) << (64 * i);
                            }
                        } else {
                            for i in 0..4 {
                                let x = f32::from_bits(((src >> (32 * i)) & 0xffff_ffff) as u32).sqrt();
                                o |= (x.to_bits() as u128) << (32 * i);
                            }
                        }
                        o
                    }
                };
                self.xmm_set(reg, r);
                Ok(StepDone::Done)
            }
            0x58 | 0x59 | 0x5c | 0x5d | 0x5e | 0x5f => {
                let (va, reg, _m, rm) = self.fetch_ea_rm_index(p)?;
                let src = self.read_xmm(va, rm)?;
                let dst = self.xmm_get(reg);
                let out = if p.rep == 0xf3 || p.rep == 0xf2 {
                    // scalar: SS (f32, F3) or SD (f64, F2)
                    if p.rep == 0xf3 {
                        let a = f32::from_bits((dst & 0xffff_ffff) as u32);
                        let b = f32::from_bits((src & 0xffff_ffff) as u32);
                        let r = match op2 {
                            0x58 => a + b,
                            0x59 => a * b,
                            0x5c => a - b,
                            0x5d => if a < b { a } else { b },
                            0x5e => a / b,
                            _ => if a > b { a } else { b },
                        };
                        (dst & !0xffff_ffffu128) | r.to_bits() as u128
                    } else {
                        let a = f64::from_bits((dst & u64::MAX as u128) as u64);
                        let b = f64::from_bits((src & u64::MAX as u128) as u64);
                        let r = match op2 {
                            0x58 => a + b,
                            0x59 => a * b,
                            0x5c => a - b,
                            0x5d => if a < b { a } else { b },
                            0x5e => a / b,
                            _ => if a > b { a } else { b },
                        };
                        (dst & !(u64::MAX as u128)) | r.to_bits() as u128
                    }
                } else if p.p66 {
                    let mut o = 0u128;
                    for i in 0..2 {
                        let a = f64::from_bits(((dst >> (64 * i)) & u64::MAX as u128) as u64);
                        let b = f64::from_bits(((src >> (64 * i)) & u64::MAX as u128) as u64);
                        let r = match op2 {
                            0x58 => a + b,
                            0x59 => a * b,
                            0x5c => a - b,
                            0x5d => if a < b { a } else { b },
                            0x5e => a / b,
                            _ => if a > b { a } else { b },
                        };
                        o |= (r.to_bits() as u128) << (64 * i);
                    }
                    o
                } else {
                    let mut o = 0u128;
                    for i in 0..4 {
                        let a = f32::from_bits(((dst >> (32 * i)) & 0xffff_ffff) as u32);
                        let b = f32::from_bits(((src >> (32 * i)) & 0xffff_ffff) as u32);
                        let r = match op2 {
                            0x58 => a + b,
                            0x59 => a * b,
                            0x5c => a - b,
                            0x5d => if a < b { a } else { b },
                            0x5e => a / b,
                            _ => if a > b { a } else { b },
                        };
                        o |= (r.to_bits() as u128) << (32 * i);
                    }
                    o
                };
                self.xmm_set(reg, out);
                Ok(StepDone::Done)
            }
            0x2a => {
                // CVTSI2SS (F3) / CVTSI2SD (F2): convert r/m32 or r/m64 integer to scalar float.
                let (va, reg, _m, rm) = self.fetch_ea_rm_index(p)?;
                let dbl = p.rep == 0xf2;
                let sz = if p.rex & 8 != 0 { Sz::Q } else { Sz::D };
                let v = self.read_operand(va, rm, sz, has_rex)?;
                let dst = self.xmm_get(reg);
                let (is_signed, iv) = if sz == Sz::Q { (true, v as i64 as f64) } else { (true, v as u32 as i32 as f64) };
                let _ = is_signed;
                let out = if dbl {
                    (dst & !(u64::MAX as u128)) | (iv.to_bits() as u128)
                } else {
                    (dst & !0xffff_ffffu128) | (iv as f32).to_bits() as u128
                };
                self.xmm_set(reg, out);
                Ok(StepDone::Done)
            }
            0x2c | 0x2d => {
                // CVTTSS2SI/CVTTSD2SI (2C, truncate) and CVTSS2SI/CVTSD2SI (2D, round-to-even);
                // F3 = f32 source, F2 = f64 source.
                let (va, reg, _m, rm) = self.fetch_ea_rm_index(p)?;
                let src = self.read_xmm(va, rm)?;
                let dbl = p.rep == 0xf2;
                let val = if dbl {
                    f64::from_bits((src & u64::MAX as u128) as u64)
                } else {
                    f32::from_bits((src & 0xffff_ffff) as u32) as f64
                };
                let rounded = if op2 == 0x2c { val.trunc() } else { val.round_ties_even() };
                if p.rex & 8 != 0 {
                    self.set_reg(reg, Sz::Q, (rounded as i64) as u64);
                } else {
                    self.set_reg(reg, Sz::D, (rounded as i32) as u32 as u64);
                }
                Ok(StepDone::Done)
            }
            0x2e | 0x2f => {
                // COMISS/UCOMISS (no prefix f32) and COMISD/UCOMISD (66 f64): set ZF/PF/CF.
                let (va, reg, _m, rm) = self.fetch_ea_rm_index(p)?;
                let src = self.read_xmm(va, rm)?;
                let dst = self.xmm_get(reg);
                let (eq, lt, unord) = if p.p66 {
                    let a = f64::from_bits((dst & u64::MAX as u128) as u64);
                    let b = f64::from_bits((src & u64::MAX as u128) as u64);
                    (a == b, a < b, a.is_nan() || b.is_nan())
                } else {
                    let a = f32::from_bits((dst & 0xffff_ffff) as u32);
                    let b = f32::from_bits((src & 0xffff_ffff) as u32);
                    (a == b, a < b, a.is_nan() || b.is_nan())
                };
                self.setf(ZF, eq || unord);
                self.setf(PF, unord);
                self.setf(CF, lt || unord);
                self.setf(OF, false);
                self.setf(SF, false);
                self.setf(AF, false);
                Ok(StepDone::Done)
            }
            0x5a => {
                // CVTSS2SD (F3) / CVTSD2SS (F2): scalar float precision conversion.
                let (va, reg, _m, rm) = self.fetch_ea_rm_index(p)?;
                let src = self.read_xmm(va, rm)?;
                let dst = self.xmm_get(reg);
                let out = if p.rep == 0xf3 {
                    let s = f32::from_bits((src & 0xffff_ffff) as u32) as f64;
                    (dst & !(u64::MAX as u128)) | s.to_bits() as u128
                } else {
                    let s = f64::from_bits((src & u64::MAX as u128) as u64) as f32;
                    (dst & !0xffff_ffffu128) | s.to_bits() as u128
                };
                self.xmm_set(reg, out);
                Ok(StepDone::Done)
            }
            // Unsupported 0F opcode: #UD
            _ => {
                if crate::envcfg::flag("EHYP_X86_TCG_TRACE") {
                    eprintln!("[x86-tcg] UD 0F op2={:#x} rip={:#x}", op2, self.cpu.rip);
                    eprintln!("[x86-tcg] ring {}", ring_dump());
                }
                Err(Stop::Exception { vector: EX_UD, error_code: None })
            }
        }
    }

    fn modrm_rest(&mut self, md: u8, rm_low: u8, p: &Prefix) -> Result<u64, Stop> {
        // Used only by 0F 01 (already consumed ModRM byte): compute the operand address.
        let mut base: Option<u8> = None;
        let mut index: Option<(u8, u8)> = None;
        let mut disp: i64 = 0;
        let mut riprel = false;
        let rm = rm_low | if p.rex & 1 != 0 { 8 } else { 0 };
        let addr_sz_long = self.long() && !p.p67;
        // 16-bit addressing mode (real mode / 16-bit protected code): rm=6 with mod=00 is a direct
        // disp16 (not RIP-relative disp32). The AP trampoline's `lgdtl tr_gdt` (66 0F 01 16 30 00)
        // uses exactly that; decoding it as disp32 ate the following bytes and caused #UD.
        let addr16 = !self.long() && !addr_sz_long && (self.cpu.code_mode16() != p.p67);
        if addr16 {
            let rm16 = rm_low;
            if md == 0 && rm16 == 6 {
                disp = self.fetch(2)? as u16 as i64;
            } else {
                base = Some(match rm16 {
                    0 | 1 | 7 => 3, // BX
                    2 | 3 | 6 => 5, // BP
                    _ => 0xff,      // SI/DI: no base, index only
                });
                if rm16 == 0 || rm16 == 1 || rm16 == 2 || rm16 == 3 {
                    index = Some((if rm16 & 1 == 0 { 6 } else { 7 }, 0));
                }
                if rm16 == 4 || rm16 == 5 {
                    base = None;
                    index = Some((if rm16 == 4 { 6 } else { 7 }, 0));
                }
                if md == 1 {
                    disp = self.s8()?;
                } else if md == 2 {
                    disp = self.fetch(2)? as u16 as i64;
                }
            }
            let sb = self.seg_base(p)?;
            let mut a: u64 = 0;
            if let Some(b) = base {
                if b != 0xff {
                    a = a.wrapping_add(self.reg(b, Sz::D) & 0xffff);
                }
            }
            if let Some((idx, _)) = index {
                a = a.wrapping_add(self.reg(idx, Sz::D) & 0xffff);
            }
            a = a.wrapping_add(disp as u64) & 0xffff;
            return Ok(sb.wrapping_add(a));
        }
        if rm_low == 4 {
            let sib = self.fetch8()?;
            let scale = sib >> 6;
            let idx = ((sib >> 3) & 7) | if p.rex & 2 != 0 { 8 } else { 0 };
            let b = (sib & 7) | if p.rex & 1 != 0 { 8 } else { 0 };
            if idx != 4 {
                index = Some((idx, scale));
            }
            if md == 0 && (sib & 7) == 5 {
                disp = self.s32()?;
            } else {
                base = Some(b);
            }
        } else if md == 0 && rm_low == 5 {
            riprel = true;
            disp = self.s32()?;
        } else {
            base = Some(rm);
        }
        if md == 1 && !riprel {
            disp = self.s8()?;
        } else if md == 2 && !riprel {
            disp = self.s32()?;
        }
        let sb = self.seg_base(p)?;
        let a = if riprel {
            self.cpu.rip.wrapping_add(disp as u64)
        } else {
            let mut a = base.map(|b| self.reg(b, if addr_sz_long { Sz::Q } else { Sz::D })).unwrap_or(0);
            if let Some((idx, scale)) = index {
                a = a.wrapping_add(self.reg(idx, if addr_sz_long { Sz::Q } else { Sz::D }).wrapping_shl(scale as u32));
            }
            a.wrapping_add(disp as u64)
        };
        Ok(a.wrapping_add(sb))
    }

    fn bit_test_mem(&mut self, va: Option<u64>, rm: u8, sz: Sz, bit: i64, has_rex: bool, kind: u8) -> Result<(), Stop> {
        // Register operand: the bit index is taken modulo the operand width (architectural).
        // Memory operand: the bit string address is advanced by (bit >> (3|4)) * size bytes
        // (arithmetic shift: negative bit indices address before the base), and the bit within
        // the addressed element is (bit & (bits-1)).
        let bits = sz.bytes() as u32 * 8;
        let shift = match sz {
            Sz::B => 3,
            Sz::W => 4,
            Sz::D => 5,
            Sz::Q => 6,
        };
        let (eff_va, b) = match self.fix_va(va) {
            Some(addr) => {
                let word = bit >> shift;
                let byte_off = word.wrapping_mul(sz.bytes() as i64);
                (Some((addr as i64).wrapping_add(byte_off) as u64), (bit & (bits as i64 - 1)) as u32)
            }
            None => (None, (bit & (bits as i64 - 1)) as u32),
        };
        // The RIP-relative base was consumed above; clear it so read_operand/write_operand use
        // the adjusted effective address verbatim instead of re-resolving the original one.
        let saved_riprel = self.riprel.take();
        let a = self.read_operand(eff_va, rm, sz, has_rex)?;
        let mask = 1u64 << b;
        let isset = a & mask != 0;
        self.setf(CF, isset);
        let res = match kind {
            1 => self.write_operand(eff_va, rm, sz, a | mask, has_rex),
            2 => self.write_operand(eff_va, rm, sz, a & !mask, has_rex),
            3 => self.write_operand(eff_va, rm, sz, a ^ mask, has_rex),
            _ => Ok(()),
        };
        self.riprel = saved_riprel;
        res?;
        Ok(())
    }

    fn mul_fits(&self, a: u64, b: u64, sz: Sz) -> bool {
        let (hi, lo) = self.mul_signed(a, b, sz);
        match sz {
            Sz::W => hi == (if (lo as i16) < 0 { 0xffff } else { 0 }),
            Sz::D => hi == (if (lo as i32) < 0 { 0xffff_ffff } else { 0 }),
            Sz::Q => hi == (if (lo as i64) < 0 { u64::MAX } else { 0 }),
            Sz::B => true,
        }
    }

    /// Serialize the architectural FPU/SSE state into the 512-byte FXSAVE layout.
    fn write_fxsave(&self, out: &mut [u8]) {
        let f = &self.cpu.fpu;
        out[0..2].copy_from_slice(&f.fcw.to_le_bytes());
        out[2..4].copy_from_slice(&f.fsw.to_le_bytes());
        out[4] = f.ftwx;
        out[6..8].copy_from_slice(&f.last_opcode.to_le_bytes());
        out[8..16].copy_from_slice(&f.last_ip.to_le_bytes());
        out[16..24].copy_from_slice(&f.last_dp.to_le_bytes());
        out[24..28].copy_from_slice(&f.mxcsr.to_le_bytes());
        out[28..32].copy_from_slice(&0xffffu32.to_le_bytes());
        for i in 0..8 {
            out[32 + i * 16..48 + i * 16].copy_from_slice(&f.fpr[i]);
        }
        for i in 0..16 {
            out[160 + i * 16..176 + i * 16].copy_from_slice(&f.xmm[i]);
        }
    }

    /// Restore FPU/SSE state from the 512-byte FXSAVE layout (masked by the XSAVE `xstate_bv`).
    fn read_fxsave(&mut self, inp: &[u8], xstate_bv: u64) {
        let f = &mut self.cpu.fpu;
        if xstate_bv & 1 != 0 {
            f.fcw = u16::from_le_bytes(inp[0..2].try_into().unwrap());
            f.fsw = u16::from_le_bytes(inp[2..4].try_into().unwrap());
            f.ftwx = inp[4];
            f.last_opcode = u16::from_le_bytes(inp[6..8].try_into().unwrap());
            f.last_ip = u64::from_le_bytes(inp[8..16].try_into().unwrap());
            f.last_dp = u64::from_le_bytes(inp[16..24].try_into().unwrap());
            for i in 0..8 {
                f.fpr[i].copy_from_slice(&inp[32 + i * 16..48 + i * 16]);
            }
        }
        if xstate_bv & 2 != 0 || xstate_bv == 0 {
            f.mxcsr = u32::from_le_bytes(inp[24..28].try_into().unwrap()) & 0xffff;
            for i in 0..16 {
                f.xmm[i].copy_from_slice(&inp[160 + i * 16..176 + i * 16]);
            }
        }
    }

    fn xmm_get(&self, r: u8) -> u128 {
        let idx = (r & 15) as usize;
        u128::from_le_bytes(self.cpu.fpu.xmm[idx])
    }

    fn xmm_set(&mut self, r: u8, v: u128) {
        let idx = (r & 15) as usize;
        self.cpu.fpu.xmm[idx] = v.to_le_bytes();
    }

    fn read_xmm(&mut self, va: Option<u64>, rm: u8) -> Result<u128, Stop> {
        let va = self.fix_va(va);
        match va {
            None => Ok(self.xmm_get(rm)),
            Some(a) => {
                let lo = self.cpu.read_linear(self.bus, a, 8)?;
                let hi = self.cpu.read_linear(self.bus, a.wrapping_add(8), 8)?;
                Ok(((hi as u128) << 64) | lo as u128)
            }
        }
    }

    fn write_xmm(&mut self, va: Option<u64>, rm: u8, v: u128) -> Result<(), Stop> {
        let va = self.fix_va(va);
        match va {
            None => {
                self.xmm_set(rm, v);
                Ok(())
            }
            Some(a) => {
                self.cpu.write_linear(self.bus, a, 8, v as u64)?;
                self.cpu.write_linear(self.bus, a.wrapping_add(8), 8, (v >> 64) as u64)
            }
        }
    }

    fn exec_sse_move(&mut self, op2: u8, p: &mut Prefix) -> Result<StepDone, Stop> {
        let (va, reg, _m, rm) = self.fetch_ea_rm_index(p)?;
        let load = matches!(op2, 0x10 | 0x28 | 0x6f);
        let va = self.fix_va(va);
        // Scalar MOVSS/MOVSD only exist for 0F 10/11; with 66 they are MOVUPD, and the F3 forms of
        // 0F 6F/7F are MOVDQU (full 128-bit unaligned load/store) — treating those as MOVSS merged
        // only the low 32 bits and corrupted every memcpy/memset musl did with MOVDQU.
        let scalar = matches!(op2, 0x10 | 0x11) && matches!(p.rep, 0xf2 | 0xf3);
        if load {
            let v = match if scalar { p.rep } else { 0 } {
                // F3 0F 10: MOVSS xmm, xmm/m32 — load 4 bytes, zero the upper 96 bits.
                0xf3 => match va {
                    Some(a) => self.cpu.read_linear(self.bus, a, 4)? as u128,
                    None => self.xmm_get(rm) & 0xffff_ffff,
                },
                // F2 0F 10: MOVSD xmm, xmm/m64 — load 8 bytes, zero the upper 64 bits.
                0xf2 => match va {
                    Some(a) => self.cpu.read_linear(self.bus, a, 8)? as u128,
                    None => self.xmm_get(rm) & u64::MAX as u128,
                },
                _ => self.read_xmm(va, rm)?,
            };
            self.xmm_set(reg, v);
        } else if va.is_some() {
            match if scalar { p.rep } else { 0 } {
                // F3 0F 11: MOVSS xmm/m32, xmm — write ONLY 4 bytes. write_xmm wrote 16 bytes,
                // clobbering 12 bytes after the float (kernel/user stack spills, tty buffers).
                0xf3 => {
                    let v = self.xmm_get(reg) & 0xffff_ffff;
                    self.cpu.write_linear(self.bus, va.unwrap(), 4, v as u64)?;
                }
                // F2 0F 11: MOVSD xmm/m64, xmm — write ONLY 8 bytes.
                0xf2 => {
                    let v = self.xmm_get(reg) & u64::MAX as u128;
                    self.cpu.write_linear(self.bus, va.unwrap(), 8, v as u64)?;
                }
                _ => {
                    let v = self.xmm_get(reg);
                    self.write_xmm(va, rm, v)?;
                }
            }
        } else {
            // Register-register store forms: MOVSS/MOVSD merge the low lane into the destination
            // and preserve its upper bits; MOVAPS/MOVUPS/MOVDQA/MOVDQU copy all 128 bits.
            match if scalar { p.rep } else { 0 } {
                0xf3 => {
                    let src = self.xmm_get(rm) & 0xffff_ffff;
                    let dst = self.xmm_get(reg);
                    self.xmm_set(reg, (dst & !0xffff_ffffu128) | src);
                }
                0xf2 => {
                    let src = self.xmm_get(rm) & u64::MAX as u128;
                    let dst = self.xmm_get(reg);
                    self.xmm_set(reg, (dst & !(u64::MAX as u128)) | src);
                }
                _ => {
                    let v = self.xmm_get(rm);
                    self.xmm_set(reg, v);
                }
            }
        }
        Ok(StepDone::Done)
    }

    fn do_syscall(&mut self) {
        // SYSCALL: RCX = next RIP, R11 = RFLAGS, RIP = LSTAR, CS/SS from STAR.
        self.cpu.regs[RCX] = self.cpu.rip;
        self.cpu.regs[R11] = self.cpu.rflags;
        let star = self.cpu.msr.star;
        let cs_sel = ((star >> 32) & 0xffff) as u16 & !3;
        let ss_sel = (cs_sel + 8) & !3;
        self.cpu.cs_sel = cs_sel;
        self.cpu.cs.base = 0;
        self.cpu.cs.limit = 0xffff;
        // 64-bit code segment: access 0x9b | 0x100 (present flag) | L bit (1<<13 = 0x2000).
        // Without L, is_64() is false after SYSCALL: the prefix decoder stops treating 0x40..0x4F
        // as REX and the first REX-prefixed instruction of entry_SYSCALL_64 raises #UD.
        self.cpu.cs.attr = 0x2a9b;
        self.cpu.ss_sel = ss_sel;
        self.cpu.ss.base = 0;
        self.cpu.ss.limit = 0xffff;
        self.cpu.ss.attr = 0x0c93;
        self.cpu.rflags &= !(VM | IF | TF | RF | AC);
        self.cpu.rip = self.cpu.msr.lstar;
        self.cpu.efer |= EFER_LMA;
    }

    fn do_sysret(&mut self) {
        let star = self.cpu.msr.star;
        let is64 = self.long();
        // Architectural SYSRET selector arithmetic (Intel SDM): in 64-bit mode
        //   CS = (STAR[63:48] + 16) | 3,  SS = (STAR[63:48] + 8) | 3
        // Linux puts __USER32_CS (0x23) in STAR[63:48], so this yields CS=0x33, SS=0x2b
        // (the 64-bit user code/data selectors). The old code used STAR[63:48] | 3 directly,
        // i.e. returned to selector 0x23 (32-bit compatibility code segment): after SYSRET the
        // CPU was in compat mode, the interpreter's REX-prefix check (is_64) failed, and the
        // first `48 ...` instruction in musl raised #UD.
        let base = ((star >> 48) & 0xffff) as u16;
        let (cs_sel, ss_sel) = if is64 {
            (base.wrapping_add(16) | 3, base.wrapping_add(8) | 3)
        } else {
            (base | 3, base)
        };
        self.cpu.cs_sel = cs_sel;
        // 64-bit user CS: access 0xfb (DPL3 code) + L bit (1<<13 = 0x2000) -> 0x2afb.
        self.cpu.cs.attr = if is64 { 0x2afb } else { 0x0cfb };
        self.cpu.cs.base = 0;
        self.cpu.cs.limit = 0xffff;
        self.cpu.ss_sel = ss_sel;
        self.cpu.ss.attr = 0x0cf3;
        self.cpu.ss.base = 0;
        self.cpu.ss.limit = 0xffff;
        self.cpu.rflags = (self.cpu.regs[R11] & !(VM | RF)) | 0x2;
        self.cpu.rip = self.cpu.regs[RCX];
        self.cpu.inhibit_irq = true;
    }
}

fn mask_or_all(sz: Sz) -> u64 {
    match sz {
        Sz::B => 0xff,
        Sz::W => 0xffff,
        Sz::D => 0xffff_ffff,
        Sz::Q => u64::MAX,
    }
}

fn sign_extend(v: u64, bits: u32) -> i64 {
    let shift = 64 - bits;
    ((v << shift) as i64) >> shift
}
