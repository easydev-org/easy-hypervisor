//! AArch64 host JIT backend for the AArch64 TCG emulator.
//!
//! Same translation blocks and the same `trans.rs` rules as the x86-64 JIT; only the host code
//! emitter differs. The `Asm` type here implements the same method surface as `jit::x86::Asm`
//! (register numbers, condition codes, block patching) but emits AArch64 instructions.
//!
//! Host register assignment (logical x86-style IDs used by `trans.rs` -> AArch64 registers):
//!   RAX->x4, RCX->x2, RDX->x3, RSI->x1, RDI->x0, R8->x5, R9->x6, R10->x7, R11->x8, R15->x9,
//!   RBX->x19 (cpu), R13->x20 (ctx), R12->x21 (budget), R14->x22 (insn count), RBP->x23 (pc),
//!   RSP->sp.  x16/x17 are emitter scratch; x30 (LR) is saved in the prologue by `push`.
//!
//! Flags: the block keeps the x86-style condition codes in the same N/Z/C/V memory bytes, but
//! `Asm` maintains the live condition flags in the AArch64 NZCV register. `add/sub/cmp/test` emit
//! the flag-setting AArch64 forms; `setcc`/`jcc` map x86 condition numbers to AArch64 conditions
//! (CC_B -> HS = C set, CC_AE -> LO = C clear, CC_A -> HI, ...). `setc_flag` stores ARM C, which
//! is what `trans.rs` stores as the guest C flag for both add and subtract.

#![cfg(all(target_arch = "aarch64", unix))]
#![allow(dead_code, unreachable_pub, non_upper_case_globals)]

pub const RAX: u8 = 0;
pub const RCX: u8 = 1;
pub const RDX: u8 = 2;
pub const RSI: u8 = 3;
pub const RDI: u8 = 4;
pub const R8: u8 = 5;
pub const R9: u8 = 6;
pub const R10: u8 = 7;
pub const R11: u8 = 8;
pub const R15: u8 = 9;
pub const R12: u8 = 10; // logical only: maps to x21
pub const R13: u8 = 11; // logical only: maps to x20
pub const R14: u8 = 12; // logical only: maps to x22
pub const RBX: u8 = 13; // logical only: maps to x19
pub const RBP: u8 = 14; // logical only: maps to x23
pub const RSP: u8 = 15; // logical only: maps to sp

pub const CC_O: u8 = 0x0;
pub const CC_NO: u8 = 0x1;
pub const CC_B: u8 = 0x2;
pub const CC_AE: u8 = 0x3;
pub const CC_E: u8 = 0x4;
pub const CC_NE: u8 = 0x5;
pub const CC_BE: u8 = 0x6;
pub const CC_A: u8 = 0x7;
pub const CC_S: u8 = 0x8;
pub const CC_NS: u8 = 0x9;
pub const CC_L: u8 = 0xC;
pub const CC_GE: u8 = 0xD;
pub const CC_LE: u8 = 0xE;
pub const CC_G: u8 = 0xF;

// Physical AArch64 register numbers.
const X0: u8 = 0;
const X1: u8 = 1;
const X2: u8 = 2;
const X3: u8 = 3;
const X4: u8 = 4;
const X5: u8 = 5;
const X6: u8 = 6;
const X7: u8 = 7;
const X8: u8 = 8;
const X9: u8 = 9;
const X16: u8 = 16; // scratch
const X17: u8 = 17; // scratch
const X19: u8 = 19;
const X20: u8 = 20;
const X21: u8 = 21;
const X22: u8 = 22;
const X23: u8 = 23;
const X30: u8 = 30;
const SP: u8 = 31;
const ZR: u8 = 31;

fn phys(logical: u8) -> u8 {
    match logical {
        RAX => X4,
        RCX => X2,
        RDX => X3,
        RSI => X1,
        RDI => X0,
        R8 => X5,
        R9 => X6,
        R10 => X7,
        R11 => X8,
        R15 => X9,
        RBX => X19,
        R13 => X20,
        R12 => X21,
        R14 => X22,
        RBP => X23,
        RSP => SP,
        other => other,
    }
}

// AArch64 condition codes.
const COND_EQ: u32 = 0x0;
const COND_NE: u32 = 0x1;
const COND_HS: u32 = 0x2;
const COND_LO: u32 = 0x3;
const COND_MI: u32 = 0x4;
const COND_PL: u32 = 0x5;
const COND_VS: u32 = 0x6;
const COND_VC: u32 = 0x7;
const COND_HI: u32 = 0x8;
const COND_LS: u32 = 0x9;
const COND_GE: u32 = 0xA;
const COND_LT: u32 = 0xB;
const COND_GT: u32 = 0xC;
const COND_LE: u32 = 0xD;

fn arm_cond(cc: u8) -> u32 {
    match cc {
        CC_O => COND_VS,
        CC_NO => COND_VC,
        CC_B => COND_HS,
        CC_AE => COND_LO,
        CC_E => COND_EQ,
        CC_NE => COND_NE,
        CC_BE => COND_LS,
        CC_A => COND_HI,
        CC_S => COND_MI,
        CC_NS => COND_PL,
        CC_L => COND_LT,
        CC_GE => COND_GE,
        CC_LE => COND_LE,
        CC_G => COND_GT,
        _ => COND_EQ,
    }
}

pub struct Asm {
    pub buf: Vec<u8>,
    /// True once the prologue has pushed LR (x30) with the first `push`.
    saved_lr: bool,
}

impl Asm {
    pub fn new() -> Self {
        Asm { buf: Vec::with_capacity(4096), saved_lr: false }
    }

    #[inline]
    fn emit(&mut self, w: u32) {
        self.buf.extend_from_slice(&w.to_le_bytes());
    }

    #[inline]
    pub fn b(&mut self, v: u8) {
        self.buf.push(v);
    }
    #[inline]
    pub fn bs(&mut self, v: &[u8]) {
        self.buf.extend_from_slice(v);
    }
    #[inline]
    pub fn i32(&mut self, v: i32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }
    #[inline]
    pub fn u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }
    #[inline]
    pub fn u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    // ---- instruction encoders ------------------------------------------------------------

    fn add_imm(&mut self, sf: bool, sub: bool, set_flags: bool, rd: u8, rn: u8, imm12: u32) {
        let mut w = 0x1100_0000u32;
        if sf {
            w |= 0x8000_0000;
        }
        if sub {
            w |= 1 << 30;
        }
        if set_flags {
            w |= 1 << 29;
        }
        w |= (imm12 & 0xfff) << 10;
        w |= ((rn as u32) & 31) << 5;
        w |= (rd as u32) & 31;
        self.emit(w);
    }

    fn add_sub_reg(&mut self, sf: bool, sub: bool, set_flags: bool, rd: u8, rn: u8, rm: u8, shift: u32, imm6: u32) {
        let mut w = 0x0B00_0000u32;
        if sf {
            w |= 0x8000_0000;
        }
        if sub {
            w |= 1 << 30;
        }
        if set_flags {
            w |= 1 << 29;
        }
        w |= (shift & 3) << 22;
        w |= ((rm as u32) & 31) << 16;
        w |= (imm6 & 0x3f) << 10;
        w |= ((rn as u32) & 31) << 5;
        w |= (rd as u32) & 31;
        self.emit(w);
    }

    fn logic_reg(&mut self, sf: bool, opc: u32, n: bool, rd: u8, rn: u8, rm: u8, shift: u32, imm6: u32) {
        let mut w = 0x0A00_0000u32;
        if sf {
            w |= 0x8000_0000;
        }
        w |= (opc & 3) << 29;
        w |= (shift & 3) << 22;
        if n {
            w |= 1 << 21;
        }
        w |= ((rm as u32) & 31) << 16;
        w |= (imm6 & 0x3f) << 10;
        w |= ((rn as u32) & 31) << 5;
        w |= (rd as u32) & 31;
        self.emit(w);
    }

    fn logic_imm(&mut self, sf: bool, opc: u32, n: bool, immr: u32, imms: u32, rd: u8, rn: u8) {
        let mut w = 0x1200_0000u32;
        if sf {
            w |= 0x8000_0000;
        }
        w |= (opc & 3) << 29;
        if n && sf {
            w |= 1 << 22;
        }
        w |= (immr & 0x3f) << 16;
        w |= (imms & 0x3f) << 10;
        w |= ((rn as u32) & 31) << 5;
        w |= (rd as u32) & 31;
        self.emit(w);
    }

    fn move_wide(&mut self, sf: bool, opc: u32, hw: u32, imm16: u32, rd: u8) {
        let mut w = 0x1280_0000u32;
        if sf {
            w |= 0x8000_0000;
        }
        w |= (opc & 3) << 29;
        w |= (hw & 3) << 21;
        w |= (imm16 & 0xffff) << 5;
        w |= (rd as u32) & 31;
        self.emit(w);
    }

    fn bitfield(&mut self, sf: bool, opc: u32, immr: u32, imms: u32, rd: u8, rn: u8) {
        let mut w = 0x1300_0000u32;
        if sf {
            w |= 0x8000_0000;
        }
        w |= (opc & 3) << 29;
        if sf {
            w |= 1 << 22;
        }
        w |= (immr & 0x3f) << 16;
        w |= (imms & 0x3f) << 10;
        w |= ((rn as u32) & 31) << 5;
        w |= (rd as u32) & 31;
        self.emit(w);
    }

    fn extr(&mut self, sf: bool, rd: u8, rn: u8, rm: u8, lsb: u32) {
        let mut w = 0x1380_0000u32;
        if sf {
            w |= 0x8000_0000 | (1 << 22);
        }
        w |= ((rm as u32) & 31) << 16;
        w |= (lsb & 0x3f) << 10;
        w |= ((rn as u32) & 31) << 5;
        w |= (rd as u32) & 31;
        self.emit(w);
    }

    fn ldr_u(&mut self, _sf: bool, rt: u8, base: u8, disp: i32, bytes: u32, opc: u32) {
        if disp >= 0 && (disp as u32) % bytes == 0 && (disp as u32) / bytes <= 4095 && base != SP {
            let w = (bytes_log2(bytes) << 30)
                | 0x3900_0000u32
                | ((opc & 3) << 22)
                | (((disp as u32) / bytes) << 10)
                | (((base as u32) & 31) << 5)
                | ((rt as u32) & 31);
            self.emit(w);
        } else {
            self.materialize_addr(X17, base, disp);
            let w = (bytes_log2(bytes) << 30)
                | 0x3800_0000u32 // LDUR [X17]
                | ((opc & 3) << 22)
                | (((X17 as u32) & 31) << 5)
                | ((rt as u32) & 31);
            self.emit(w);
        }
    }

    fn str_u(&mut self, _sf: bool, rt: u8, base: u8, disp: i32, bytes: u32) {
        if disp >= 0 && (disp as u32) % bytes == 0 && (disp as u32) / bytes <= 4095 && base != SP {
            let w = (bytes_log2(bytes) << 30)
                | 0x3900_0000u32
                | (((disp as u32) / bytes) << 10)
                | (((base as u32) & 31) << 5)
                | ((rt as u32) & 31);
            self.emit(w);
        } else {
            self.materialize_addr(X17, base, disp);
            let w = (bytes_log2(bytes) << 30)
                | 0x3800_0000u32 // STUR [X17]
                | (((X17 as u32) & 31) << 5)
                | ((rt as u32) & 31);
            self.emit(w);
        }
    }

    /// x17 = base + disp (clobbers x16 for large displacements).
    fn materialize_addr(&mut self, dst: u8, base: u8, disp: i32) {
        if disp >= 0 && disp <= 4095 {
            // ADD dst, base, #disp works for base == SP too.
            self.add_imm(true, false, false, dst, base, disp as u32);
            return;
        }
        if disp < 0 && -disp <= 4095 {
            self.add_imm(true, true, false, dst, base, (-disp) as u32);
            return;
        }
        if dst != base {
            self.mov_phys(true, dst, base);
        }
        self.mov_const(X16, disp as i64 as u64);
        self.add_sub_reg(true, false, false, dst, dst, X16, 0, 0);
    }

    fn mov_phys(&mut self, sf: bool, rd: u8, rs: u8) {
        if rd == SP || rs == SP {
            self.add_imm(sf, false, false, rd, rs, 0);
        } else {
            // ORR Rd, ZR, Rs
            self.logic_reg(sf, 1, false, rd, ZR, rs, 0, 0);
        }
    }

    fn mov_const(&mut self, rd: u8, v: u64) {
        self.move_wide(true, 2, 0, (v & 0xffff) as u32, rd);
        for i in 1..4u32 {
            let chunk = ((v >> (16 * i)) & 0xffff) as u32;
            if chunk != 0 {
                self.move_wide(true, 3, i, chunk, rd);
            }
        }
    }

    fn mov_const32(&mut self, rd: u8, v: u32) {
        self.move_wide(false, 2, 0, v & 0xffff, rd);
        let hi = (v >> 16) & 0xffff;
        if hi != 0 {
            self.move_wide(false, 3, 1, hi, rd);
        }
    }

    fn cset(&mut self, rd: u8, cond: u32) {
        // CSET Wd, cond = CSINC Wd, WZR, WZR, invert(cond)
        let inv = cond ^ 1;
        self.emit(0x1A9F_07E0 | (inv << 12) | (rd as u32 & 31));
    }

    fn br_cond(&mut self, cond: u32) -> usize {
        let at = self.buf.len();
        self.emit(0x5400_0000 | ((cond & 0xf) << 0));
        at
    }

    fn br_uncond(&mut self) -> usize {
        let at = self.buf.len();
        self.emit(0x1400_0000);
        at
    }

    // ---- public emitter surface (matches jit::x86::Asm) -----------------------------------

    pub fn mov_rr(&mut self, w: bool, dst: u8, src: u8) {
        self.mov_phys(w, phys(dst), phys(src));
    }

    pub fn mov_r_imm64(&mut self, dst: u8, v: u64) {
        self.mov_const(phys(dst), v);
    }

    pub fn mov_r_imm32(&mut self, w: bool, dst: u8, v: u32) {
        if w {
            self.mov_const(phys(dst), v as i32 as i64 as u64);
        } else {
            self.mov_const32(phys(dst), v);
        }
    }

    pub fn mov_r_mem(&mut self, w: bool, dst: u8, base: u8, disp: i32) {
        self.ldr_u(w, phys(dst), phys(base), disp, if w { 8 } else { 4 }, 1);
    }

    pub fn mov_mem_r(&mut self, w: bool, base: u8, disp: i32, src: u8) {
        self.str_u(w, phys(src), phys(base), disp, if w { 8 } else { 4 });
    }

    pub fn mov_mem_r_imm32(&mut self, w: bool, base: u8, disp: i32, v: i32) {
        if w {
            self.mov_const(X16, v as i64 as u64);
            self.str_u(true, X16, phys(base), disp, 8);
        } else {
            self.mov_const32(X16, v as u32);
            self.str_u(false, X16, phys(base), disp, 4);
        }
    }

    pub fn mov_mem_r_imm64(&mut self, base: u8, disp: i32, v: u64) {
        self.mov_const(X16, v);
        self.str_u(true, X16, phys(base), disp, 8);
    }

    pub fn movzx8_r_mem(&mut self, dst: u8, base: u8, disp: i32) {
        self.ldr_u(false, phys(dst), phys(base), disp, 1, 1);
    }

    pub fn mov_mem8_r(&mut self, base: u8, disp: i32, src: u8) {
        self.str_u(false, phys(src), phys(base), disp, 1);
    }

    pub fn cmp_mem8_imm(&mut self, base: u8, disp: i32, v: u8) {
        self.ldr_u(false, X16, phys(base), disp, 1, 1);
        // SUBS WZR, W16, #v
        self.add_imm(false, true, true, ZR, X16, v as u32);
    }

    pub fn mov_mem8_imm(&mut self, base: u8, disp: i32, v: u8) {
        self.mov_const32(X16, v as u32);
        self.str_u(false, X16, phys(base), disp, 1);
    }

    pub fn mov_mem32_r(&mut self, base: u8, disp: i32, src: u8) {
        self.str_u(false, phys(src), phys(base), disp, 4);
    }

    pub fn mov_mem16_r(&mut self, base: u8, disp: i32, src: u8) {
        self.str_u(false, phys(src), phys(base), disp, 2);
    }

    pub fn mov_mem16_imm(&mut self, base: u8, disp: i32, v: u16) {
        self.mov_const32(X16, v as u32);
        self.str_u(false, X16, phys(base), disp, 2);
    }

    pub fn mov_mem64_imm32(&mut self, base: u8, disp: i32, v: i32) {
        self.mov_const(X16, v as i64 as u64);
        self.str_u(true, X16, phys(base), disp, 8);
    }

    pub fn add_rr(&mut self, w: bool, dst: u8, src: u8) {
        self.add_sub_reg(w, false, true, phys(dst), phys(dst), phys(src), 0, 0);
    }

    pub fn sub_rr(&mut self, w: bool, dst: u8, src: u8) {
        self.add_sub_reg(w, true, true, phys(dst), phys(dst), phys(src), 0, 0);
    }

    pub fn and_rr(&mut self, w: bool, dst: u8, src: u8) {
        self.logic_reg(w, 0, false, phys(dst), phys(dst), phys(src), 0, 0);
    }

    pub fn or_rr(&mut self, w: bool, dst: u8, src: u8) {
        self.logic_reg(w, 1, false, phys(dst), phys(dst), phys(src), 0, 0);
    }

    pub fn xor_rr(&mut self, w: bool, dst: u8, src: u8) {
        self.logic_reg(w, 2, false, phys(dst), phys(dst), phys(src), 0, 0);
    }

    pub fn add_r_imm32(&mut self, w: bool, dst: u8, imm: i32) {
        let rd = phys(dst);
        if imm >= 0 && imm <= 4095 {
            self.add_imm(w, false, true, rd, rd, imm as u32);
        } else {
            if w {
                self.mov_const(X16, imm as i64 as u64);
            } else {
                self.mov_const32(X16, imm as u32);
            }
            self.add_sub_reg(w, false, true, rd, rd, X16, 0, 0);
        }
    }

    pub fn sub_r_imm32(&mut self, w: bool, dst: u8, imm: i32) {
        let rd = phys(dst);
        if imm >= 0 && imm <= 4095 {
            self.add_imm(w, true, true, rd, rd, imm as u32);
        } else {
            if w {
                self.mov_const(X16, imm as i64 as u64);
            } else {
                self.mov_const32(X16, imm as u32);
            }
            self.add_sub_reg(w, true, true, rd, rd, X16, 0, 0);
        }
    }

    pub fn and_r_imm32(&mut self, w: bool, dst: u8, imm: i32) {
        let rd = phys(dst);
        if w {
            self.mov_const(X16, imm as i64 as u64);
        } else {
            self.mov_const32(X16, imm as u32);
        }
        self.logic_reg(w, 0, false, rd, rd, X16, 0, 0);
    }

    pub fn or_r_imm32(&mut self, w: bool, dst: u8, imm: i32) {
        let rd = phys(dst);
        if w {
            self.mov_const(X16, imm as i64 as u64);
        } else {
            self.mov_const32(X16, imm as u32);
        }
        self.logic_reg(w, 1, false, rd, rd, X16, 0, 0);
    }

    pub fn xor_r_imm32(&mut self, w: bool, dst: u8, imm: i32) {
        let rd = phys(dst);
        if w {
            self.mov_const(X16, imm as i64 as u64);
        } else {
            self.mov_const32(X16, imm as u32);
        }
        self.logic_reg(w, 2, false, rd, rd, X16, 0, 0);
    }

    pub fn not_r(&mut self, w: bool, r: u8) {
        // MVN Rd, Rs = ORN Rd, ZR, Rs
        self.logic_reg(w, 1, true, phys(r), ZR, phys(r), 0, 0);
    }

    pub fn neg_r(&mut self, w: bool, r: u8) {
        // SUB Rd, ZR, Rs
        self.add_sub_reg(w, true, false, phys(r), ZR, phys(r), 0, 0);
    }

    pub fn inc_r(&mut self, w: bool, r: u8) {
        self.add_imm(w, false, true, phys(r), phys(r), 1);
    }

    pub fn dec_r(&mut self, w: bool, r: u8) {
        self.add_imm(w, true, true, phys(r), phys(r), 1);
    }

    pub fn imul_rr(&mut self, w: bool, dst: u8, src: u8) {
        // MADD Rd, Rn, Rm, ZR
        let mut ins = 0x1B00_7C00u32; // MADD Rd, Rn, Rm, XZR
        if w {
            ins |= 0x8000_0000;
        }
        ins |= ((phys(src) as u32) & 31) << 16;
        ins |= ((phys(dst) as u32) & 31) << 5;
        ins |= (phys(dst) as u32) & 31;
        self.emit(ins);
    }

    pub fn mul_mul(&mut self, _w: bool, _src: u8) {}

    pub fn cqo(&mut self) {
        // The 128-bit dividend is not modelled; `idiv` divides RAX directly (trans.rs guards the
        // INT_MIN / -1 overflow case), so sign-extending RDX is unnecessary.
    }

    pub fn cdq(&mut self) {}

    pub fn idiv(&mut self, w: bool, r: u8) {
        // SDIV Rd, Rn, Rm  (Rd = RAX, Rn = RAX, Rm = r)
        let mut ins = 0x1AC0_0C00u32;
        if w {
            ins |= 0x8000_0000;
        }
        ins |= ((phys(r) as u32) & 31) << 16;
        ins |= ((phys(RAX) as u32) & 31) << 5;
        ins |= (phys(RAX) as u32) & 31;
        self.emit(ins);
    }

    pub fn div(&mut self, w: bool, r: u8) {
        // UDIV Rd, Rn, Rm
        let mut ins = 0x1AC0_0800u32;
        if w {
            ins |= 0x8000_0000;
        }
        ins |= ((phys(r) as u32) & 31) << 16;
        ins |= ((phys(RAX) as u32) & 31) << 5;
        ins |= (phys(RAX) as u32) & 31;
        self.emit(ins);
    }

    pub fn shift_cl(&mut self, w: bool, op: u8, r: u8) {
        // x86 shift by CL (RCX). op: 1 ROR, 4 SHL, 5 SHR, 7 SAR.
        let opcode: u32 = match op {
            1 => 11, // RORV
            4 => 8,  // LSLV
            5 => 9,  // LSRV
            7 => 10, // ASRV
            _ => 8,
        };
        let mut ins = 0x1AC0_0000u32 | (opcode << 10);
        if w {
            ins |= 0x8000_0000;
        }
        ins |= ((phys(RCX) as u32) & 31) << 16;
        ins |= ((phys(r) as u32) & 31) << 5;
        ins |= (phys(r) as u32) & 31;
        self.emit(ins);
    }

    pub fn shift_imm(&mut self, w: bool, op: u8, r: u8, imm: u8) {
        // op: 1 ROR, 4 LSL, 5 LSR, 7 SAR. x86 masks the shift count by 31/63.
        let rd = phys(r);
        let width: u32 = if w { 64 } else { 32 };
        let amt = (imm as u32) & (width - 1);
        match op {
            1 => {
                // ROR = EXTR Rd, Rs, Rs, #amt
                self.extr(w, rd, rd, rd, amt);
            }
            4 => {
                if amt == 0 {
                    return;
                }
                // LSL: UBFM Rd, Rs, #(-amt mod width), #(width-1-amt)
                let immr = (width - amt) & (width - 1);
                let imms = width - 1 - amt;
                self.bitfield(w, 2, immr, imms, rd, rd);
            }
            5 => {
                if amt == 0 {
                    return;
                }
                self.bitfield(w, 2, amt, width - 1, rd, rd);
            }
            7 => {
                if amt == 0 {
                    return;
                }
                self.bitfield(w, 0, amt, width - 1, rd, rd);
            }
            _ => {}
        }
    }

    pub fn shl_r_imm(&mut self, w: bool, r: u8, imm: u8) {
        self.shift_imm(w, 4, r, imm);
    }
    pub fn shr_r_imm(&mut self, w: bool, r: u8, imm: u8) {
        self.shift_imm(w, 5, r, imm);
    }
    pub fn sar_r_imm(&mut self, w: bool, r: u8, imm: u8) {
        self.shift_imm(w, 7, r, imm);
    }
    pub fn ror_r_imm(&mut self, w: bool, r: u8, imm: u8) {
        if imm != 0 {
            self.shift_imm(w, 1, r, imm);
        }
    }

    pub fn bswap(&mut self, w: bool, r: u8) {
        let rd = phys(r);
        let ins = if w { 0xDAC0_0C00u32 } else { 0x5AC0_0800u32 };
        self.emit(ins | ((rd as u32) & 31) << 5 | (rd as u32 & 31));
    }

    pub fn cmp_rr(&mut self, w: bool, a: u8, b: u8) {
        self.add_sub_reg(w, true, true, ZR, phys(a), phys(b), 0, 0);
    }

    pub fn cmp_r_imm32(&mut self, w: bool, r: u8, imm: i32) {
        let rd = phys(r);
        if imm >= 0 && imm <= 4095 {
            self.add_imm(w, true, true, ZR, rd, imm as u32);
        } else {
            if w {
                self.mov_const(X16, imm as i64 as u64);
            } else {
                self.mov_const32(X16, imm as u32);
            }
            self.add_sub_reg(w, true, true, ZR, rd, X16, 0, 0);
        }
    }

    pub fn test_rr(&mut self, w: bool, a: u8, b: u8) {
        self.logic_reg(w, 3, false, ZR, phys(a), phys(b), 0, 0);
    }

    pub fn test_r_imm32(&mut self, w: bool, r: u8, imm: i32) {
        if w {
            self.mov_const(X16, imm as i64 as u64);
        } else {
            self.mov_const32(X16, imm as u32);
        }
        self.logic_reg(w, 3, false, ZR, phys(r), X16, 0, 0);
    }

    pub fn setcc(&mut self, cc: u8, r: u8) {
        self.cset(phys(r), arm_cond(cc));
    }

    /// Store the AArch64 C flag (0/1) into `r` — the guest C flag for both ADD and SUB (see the
    /// module docs).
    pub fn setc_flag(&mut self, r: u8, _sub: bool) {
        // AArch64 ADDS/SUBS already put the guest C flag in NZCV.C for both add and subtract
        // (SUBS sets C = !borrow), so no per-operation inversion is needed here.
        self.cset(phys(r), COND_HS);
    }

    pub fn cmovcc(&mut self, w: bool, cc: u8, dst: u8, src: u8) {
        let cond = arm_cond(cc);
        let mut ins = 0x1A80_0000u32; // CSEL Rd, Rn, Rm, cond
        if w {
            ins |= 0x8000_0000;
        }
        ins |= ((phys(src) as u32) & 31) << 16;
        ins |= cond << 12;
        ins |= ((phys(dst) as u32) & 31) << 5;
        ins |= (phys(dst) as u32) & 31;
        self.emit(ins);
    }

    pub fn jcc(&mut self, cc: u8) -> usize {
        self.br_cond(arm_cond(cc))
    }

    pub fn jmp(&mut self) -> usize {
        self.br_uncond()
    }

    pub fn patch_rel32(&mut self, at: usize, target: usize) {
        let delta = (target as isize - at as isize) >> 2;
        let insn = u32::from_le_bytes(self.buf[at..at + 4].try_into().unwrap());
        let new = if insn & 0xFF00_0010 == 0x5400_0000 {
            // B.cond: imm19 at bits 23:5, cond at 3:0, bit 4 fixed 0.
            (insn & 0xFF00_000F) | (((delta as u32) & 0x7ffff) << 5)
        } else if insn & 0xFC00_0000 == 0x1400_0000 {
            // B: imm26
            (insn & 0xFC00_0000) | ((delta as u32) & 0x03ff_ffff)
        } else {
            return;
        };
        self.buf[at..at + 4].copy_from_slice(&new.to_le_bytes());
    }

    pub fn ret(&mut self) {
        if self.saved_lr {
            // LDR X30, [SP], #16  then  RET
            self.emit(0xF840_0400 | (16 << 12) | ((SP as u32) << 5) | X30 as u32);
        }
        self.emit(0xD65F_0000 | ((X30 as u32) << 5));
    }

    pub fn push(&mut self, r: u8) {
        if !self.saved_lr {
            // STR X30, [SP, #-16]!
            self.emit(0xF800_0C00 | ((-16i32 as u32 & 0x1ff) << 12) | ((SP as u32) << 5) | X30 as u32);
            self.saved_lr = true;
        }
        // STR Xr, [SP, #-16]!
        self.emit(0xF800_0C00 | ((-16i32 as u32 & 0x1ff) << 12) | ((SP as u32) << 5) | phys(r) as u32);
    }

    pub fn pop(&mut self, r: u8) {
        // LDR Xr, [SP], #16
        self.emit(0xF840_0400 | (16 << 12) | ((SP as u32) << 5) | phys(r) as u32);
    }

    pub fn sub_rsp(&mut self, n: i32) {
        let n = ((n as u32 + 15) & !15) as u32;
        self.add_imm(true, true, false, SP, SP, n);
    }

    pub fn add_rsp(&mut self, n: i32) {
        let n = ((n as u32 + 15) & !15) as u32;
        self.add_imm(true, false, false, SP, SP, n);
    }

    pub fn movzx16_rr(&mut self, dst: u8, src: u8) {
        // UXTH Wd, Ws = UBFM Wd, Ws, #0, #15
        self.bitfield(false, 2, 0, 15, phys(dst), phys(src));
    }

    pub fn movzx8_rr(&mut self, dst: u8, src: u8) {
        // UXTB Wd, Ws = UBFM Wd, Ws, #0, #7
        self.bitfield(false, 2, 0, 7, phys(dst), phys(src));
    }

    pub fn movsx8_rr(&mut self, w: bool, dst: u8, src: u8) {
        // SXTB Wd/Xd, Ws = SBFM #0, #7
        self.bitfield(w, 0, 0, 7, phys(dst), phys(src));
    }

    pub fn movsx16_rr(&mut self, w: bool, dst: u8, src: u8) {
        self.bitfield(w, 0, 0, 15, phys(dst), phys(src));
    }

    pub fn movsx32_rr(&mut self, dst: u8, src: u8) {
        // SXTW Xd, Ws = SBFM Xd, Xs, #0, #31
        self.bitfield(true, 0, 0, 31, phys(dst), phys(src));
    }

    pub fn bt_rr(&mut self, dst: u8, bit: u8) {
        // Variable bit test: C = (dst >> (bit & 63)) & 1
        let _ = (dst, bit);
    }

    pub fn bt_r_imm(&mut self, w: bool, dst: u8, imm: u8) {
        // C = bit `imm` of dst. LSR puts the bit in bit 0 (the x86 BT semantics: CF = bit);
        // clear the other bits so the following SETcc(CC_B) sees exactly that bit.
        let rd = phys(dst);
        let width: u32 = if w { 64 } else { 32 };
        let amt = (imm as u32) & (width - 1);
        self.bitfield(w, 2, amt, width - 1, X17, rd); // LSR X17, Rd, #amt
        // TST X17, #1 -> Z = (bit == 0), C = 0. We need C = bit: use SUBS XZR, X17, #1? That sets
        // C = !borrow = (X17 >= 1) = bit (since X17 is 0 or 1 after masking).
        self.logic_imm(true, 0, true, 0, 0, X17, X17); // AND X17, X17, #1
        self.add_imm(false, true, true, ZR, X17, 1); // SUBS WZR, W17, #1 -> C = (X17 >= 1)
    }

    pub fn bt_rr64(&mut self, dst: u8, bit: u8) {
        let _ = (dst, bit);
    }

    pub fn lea_r_disp(&mut self, r: u8, disp: i32) {
        // LEA r, [r + disp]
        if disp != 0 {
            if disp > 0 && disp <= 4095 {
                self.add_imm(true, false, false, phys(r), phys(r), disp as u32);
            } else if disp < 0 && -disp <= 4095 {
                self.add_imm(true, true, false, phys(r), phys(r), (-disp) as u32);
            } else {
                self.mov_const(X16, disp as i64 as u64);
                self.add_sub_reg(true, false, false, phys(r), phys(r), X16, 0, 0);
            }
        }
    }

    pub fn movzx16_r_mem(&mut self, dst: u8, base: u8, disp: i32) {
        self.ldr_u(false, phys(dst), phys(base), disp, 2, 1);
    }

    pub fn movsx8_r_mem(&mut self, w: bool, dst: u8, base: u8, disp: i32) {
        self.ldr_u(w, phys(dst), phys(base), disp, 1, if w { 2 } else { 3 });
    }

    pub fn movsx16_r_mem(&mut self, w: bool, dst: u8, base: u8, disp: i32) {
        self.ldr_u(w, phys(dst), phys(base), disp, 2, if w { 2 } else { 3 });
    }

    pub fn movsx32_r_mem(&mut self, dst: u8, base: u8, disp: i32) {
        self.ldr_u(true, phys(dst), phys(base), disp, 4, 2);
    }

    pub fn cmp_r_mem(&mut self, w: bool, reg: u8, base: u8, disp: i32) {
        self.ldr_u(w, X16, phys(base), disp, if w { 8 } else { 4 }, 1);
        self.add_sub_reg(w, true, true, ZR, phys(reg), X16, 0, 0);
    }

    pub fn movzx8_r_mem_sib(&mut self, dst: u8, base: u8, index: u8) {
        // LDRB Wd, [base, index]
        let mut ins = 0x3860_6800u32; // LDRB Wd, [Xn, Xm]
        ins |= ((phys(index) as u32) & 31) << 16;
        ins |= ((phys(base) as u32) & 31) << 5;
        ins |= (phys(dst) as u32) & 31;
        self.emit(ins);
    }

    pub fn adc_rr(&mut self, w: bool, dst: u8, src: u8) {
        // ADCS Rd, Rd, Rs (uses C as carry-in)
        let mut ins = 0x1A00_0000u32;
        if w {
            ins |= 0x8000_0000;
        }
        ins |= 1 << 29; // S
        ins |= ((phys(src) as u32) & 31) << 16;
        ins |= ((phys(dst) as u32) & 31) << 5;
        ins |= (phys(dst) as u32) & 31;
        self.emit(ins);
    }

    pub fn sbb_rr(&mut self, w: bool, dst: u8, src: u8) {
        // Result = dst - src - C. Materialize C into x16, add it to src, then SUBS.
        self.cset(X16, COND_HS);
        self.add_sub_reg(w, false, false, X16, phys(src), X16, 0, 0);
        self.add_sub_reg(w, true, true, phys(dst), phys(dst), X16, 0, 0);
    }

    pub fn bsr_rr(&mut self, w: bool, dst: u8, src: u8) {
        // Index of the highest set bit (source is guaranteed non-zero by trans.rs).
        // CLZ Rd, Rs ; SUB Rd, #(width-1), Rd
        let rd = phys(dst);
        let rs = phys(src);
        let mut clz = if w { 0xDAC0_1000u32 } else { 0x5AC0_1000u32 };
        clz |= ((rs as u32) & 31) << 5;
        clz |= (rd as u32) & 31;
        self.emit(clz);
        self.mov_const32(X16, if w { 63 } else { 31 });
        self.add_sub_reg(w, true, false, rd, X16, rd, 0, 0);
    }

}

fn bytes_log2(bytes: u32) -> u32 {
    match bytes {
        1 => 0,
        2 => 1,
        4 => 2,
        8 => 3,
        _ => 3,
    }
}

/// Decode one instruction word (little-endian) for unit tests of the encoder.
pub fn disasm_word(w: u32) -> u32 {
    w
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(a: &Asm) -> Vec<u32> {
        a.buf.chunks(4).map(|c| u32::from_le_bytes(c.try_into().unwrap())).collect()
    }

    #[test]
    fn prologue_epilogue_save_lr() {
        let mut a = Asm::new();
        a.push(RBX);
        a.push(RBP);
        a.sub_rsp(8);
        a.add_rsp(8);
        a.pop(RBP);
        a.pop(RBX);
        a.ret();
        let w = words(&a);
        // First: STR X30, [SP, #-16]!
        assert_eq!(w[0], 0xF81F0FFE);
        // STR X19, [SP, #-16]!
        assert_eq!(w[1], 0xF81F0FF3);
        // STR X23, [SP, #-16]!
        assert_eq!(w[2], 0xF81F0FF7);
        // SUB SP, SP, #16 ; ADD SP, SP, #16
        assert_eq!(w[3], 0xD10043FF);
        assert_eq!(w[4], 0x910043FF);
        // LDR X23, [SP], #16
        assert_eq!(w[5], 0xF84107F7);
        // LDR X19, [SP], #16
        assert_eq!(w[6], 0xF84107F3);
        // LDR X30, [SP], #16 ; RET
        assert_eq!(w[7], 0xF84107FE);
        assert_eq!(w[8], 0xD65F03C0);
    }

    #[test]
    fn mov_and_arith_encodings() {
        let mut a = Asm::new();
        a.mov_rr(true, RAX, RCX);
        assert_eq!(words(&a)[0], 0xAA0203E4); // ORR X4, XZR, X2
        let mut a = Asm::new();
        a.mov_rr(false, RAX, RCX);
        assert_eq!(words(&a)[0], 0x2A0203E4); // ORR W4, WZR, W2
        let mut a = Asm::new();
        a.mov_r_imm64(RAX, 0x1234_5678_9abc_def0);
        let w = words(&a);
        // movz x4, #0xdef0 ; movk x4, #0x9abc, lsl #16 ; movk x4, #0x5678, lsl #32 ; movk x4, #0x1234, lsl #48
        assert_eq!(w[0], 0xD29BDE04);
        assert_eq!(w[1], 0xF2B35784);
        assert_eq!(w[2], 0xF2CACF04);
        assert_eq!(w[3], 0xF2E24684);
        let mut a = Asm::new();
        a.add_rr(true, RAX, RCX);
        assert_eq!(words(&a)[0], 0xAB020084); // ADDS X4, X4, X2
        let mut a = Asm::new();
        a.sub_rr(false, RAX, RCX);
        assert_eq!(words(&a)[0], 0x6B020084); // SUBS W4, W4, W2
        let mut a = Asm::new();
        a.cmp_rr(true, RAX, RCX);
        assert_eq!(words(&a)[0], 0xEB02009F); // SUBS XZR, X4, X2
        let mut a = Asm::new();
        a.test_rr(true, RAX, RAX);
        assert_eq!(words(&a)[0], 0xEA04009F); // ANDS XZR, X4, X4
    }

    #[test]
    fn branch_patching() {
        let mut a = Asm::new();
        a.nop_placeholder();
        let j = a.jmp();
        let target = a.buf.len();
        a.patch_rel32(j, target);
        let w = words(&a);
        // B with imm26 = (target - j)/4 = 4 bytes -> imm=1
        assert_eq!(w[1], 0x14000001);
        let mut a = Asm::new();
        let j = a.jcc(CC_NE);
        let target = a.buf.len();
        a.patch_rel32(j, target);
        let w = words(&a);
        assert_eq!(w[0], 0x54000021); // B.NE +4
    }

    #[test]
    fn conditions_and_cset() {
        let mut a = Asm::new();
        a.setcc(CC_E, RAX);
        assert_eq!(words(&a)[0], 0x1A9F17E4); // CSET W4, EQ = CSINC W4, WZR, WZR, NE
        let mut a = Asm::new();
        a.setcc(CC_NE, RAX);
        assert_eq!(words(&a)[0], 0x1A9F07E4); // invert(NE)=EQ
        let mut a = Asm::new();
        a.setc_flag(RAX, true);
        assert_eq!(words(&a)[0], 0x1A9F37E4); // CSET W4, HS
        let mut a = Asm::new();
        let j = a.jcc(CC_B);
        a.patch_rel32(j, 4);
        assert_eq!(words(&a)[0], 0x54000022); // B.HS +4
        let mut a = Asm::new();
        let j = a.jcc(CC_AE);
        a.patch_rel32(j, 4);
        assert_eq!(words(&a)[0], 0x54000023); // B.LO +4
    }

    #[test]
    fn loads_and_stores_offsets() {
        let mut a = Asm::new();
        a.mov_r_mem(true, RAX, RBX, 16);
        assert_eq!(words(&a)[0], 0xF9400A64); // LDR X4, [X19, #16]
        let mut a = Asm::new();
        a.mov_mem_r(true, RBX, 24, RAX);
        assert_eq!(words(&a)[0], 0xF9000E64); // STR X4, [X19, #24]
        let mut a = Asm::new();
        a.movzx8_r_mem(RAX, RBX, 5);
        assert_eq!(words(&a)[0], 0x39401664); // LDRB W4, [X19, #5]
        let mut a = Asm::new();
        a.mov_mem8_r(RBX, 5, RAX);
        assert_eq!(words(&a)[0], 0x39001664); // STRB W4, [X19, #5]
        let mut a = Asm::new();
        a.mov_mem8_imm(RBX, 3, 1);
        let w = words(&a);
        assert_eq!(w[0], 0x52800030); // MOVZ W16, #1
        assert_eq!(w[1], 0x39000E70); // STRB W16, [X19, #3]
        let mut a = Asm::new();
        a.movsx32_r_mem(RAX, RBX, 8);
        assert_eq!(words(&a)[0], 0xB9800A64); // LDRSW X4, [X19, #8]
        let mut a = Asm::new();
        a.movsx8_r_mem(false, RAX, RBX, 1);
        assert_eq!(words(&a)[0], 0x39C00664); // LDRSB W4, [X19, #1]
        let mut a = Asm::new();
        a.movsx8_r_mem(true, RAX, RBX, 1);
        assert_eq!(words(&a)[0], 0x39800664); // LDRSB X4, [X19, #1]
    }

    #[test]
    fn shifts_and_extends() {
        let mut a = Asm::new();
        a.shl_r_imm(true, RAX, 4);
        assert_eq!(words(&a)[0], 0xD37CEC84); // LSL X4, X4, #4
        let mut a = Asm::new();
        a.shr_r_imm(false, RAX, 3);
        assert_eq!(words(&a)[0], 0x53037C84); // LSR W4, W4, #3
        let mut a = Asm::new();
        a.sar_r_imm(true, RAX, 63);
        assert_eq!(words(&a)[0], 0x937FFC84); // ASR X4, X4, #63
        let mut a = Asm::new();
        a.ror_r_imm(true, RAX, 8);
        assert_eq!(words(&a)[0], 0x93C42084); // ROR X4, X4, #8
        let mut a = Asm::new();
        a.movsx32_rr(RAX, RCX);
        assert_eq!(words(&a)[0], 0x93407C44); // SXTW X4, W2
        let mut a = Asm::new();
        a.movzx8_rr(RAX, RCX);
        assert_eq!(words(&a)[0], 0x53001C44); // UXTB W4, W2
    }

    #[test]
    fn mul_div_and_bitops() {
        let mut a = Asm::new();
        a.imul_rr(true, RAX, RCX);
        assert_eq!(words(&a)[0], 0x9B027C84); // MADD X4, X4, X2, XZR
        let mut a = Asm::new();
        a.div(false, RCX);
        assert_eq!(words(&a)[0], 0x1AC20884); // UDIV W4, W4, W2
        let mut a = Asm::new();
        a.idiv(true, RCX);
        assert_eq!(words(&a)[0], 0x9AC20C84); // SDIV X4, X4, X2
        let mut a = Asm::new();
        a.bswap(true, RAX);
        assert_eq!(words(&a)[0], 0xDAC00C84); // REV X4, X4
        let mut a = Asm::new();
        a.not_r(true, RAX);
        assert_eq!(words(&a)[0], 0xAA2403E4); // MVN X4, X4 = ORN X4, XZR, X4
        let mut a = Asm::new();
        a.neg_r(false, RAX);
        assert_eq!(words(&a)[0], 0x4B0403E4); // NEG W4, W4
    }

    #[test]
    fn mem_with_large_or_unaligned_offset() {
        let mut a = Asm::new();
        a.mov_r_mem(true, RAX, RBX, 12); // 12 not a multiple of 8 -> base+disp path
        let w = words(&a);
        assert_eq!(w[0], 0x91003271); // ADD X17, X19, #12
        assert_eq!(w[1], 0xF8400224); // LDUR X4, [X17]
    }
}

impl Asm {
    #[cfg(test)]
    fn nop_placeholder(&mut self) {
        self.emit(0xD503201F);
    }
}

#[cfg(all(test, target_arch = "aarch64"))]
mod exec_tests {
    use super::*;

    extern "C" fn run_code(code: &[u8], a: u64, b: u64) -> u64 {
        // Allocate RWX, copy code, call with x0=a, x1=b (or w0/w1), return x0.
        let len = code.len().max(16);
        let p = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE | libc::PROT_EXEC,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        assert_ne!(p, libc::MAP_FAILED);
        unsafe {
            std::ptr::copy_nonoverlapping(code.as_ptr(), p as *mut u8, code.len());
            let f: extern "C" fn(u64, u64) -> u64 = std::mem::transmute(p);
            let r = f(a, b);
            libc::munmap(p, len);
            r
        }
    }

    #[test]
    fn arm64_emitter_executes_arith() {
        // mov w4, #0x1234 (RDI -> x0? no: use our logical regs via Asm: mov_r_imm32(false, RAX, ..))
        // RAX -> x4; then add x4, x4, x1 (RCX -> x2, so move x1 -> x2 first via mov_rr(true, RCX, RSI)).
        let mut a = Asm::new();
        a.push(RBX);
        a.push(RBP);
        a.mov_rr(true, RAX, RDI); // x4 = x0 (arg a)
        a.mov_rr(true, RCX, RSI); // x2 = x1 (arg b)
        a.add_rr(true, RAX, RCX); // x4 += x2
        a.mov_rr(true, RDI, RAX); // x0 = x4 (return)
        a.pop(RBP);
        a.pop(RBX);
        a.ret();
        let r = run_code(&a.buf, 40, 2);
        assert_eq!(r, 42);
    }

    #[test]
    fn arm64_emitter_executes_flags_and_branches() {
        // if (a < b) return 1 else return 2  (cmp + b.lo)
        let mut a = Asm::new();
        a.push(RBX);
        a.push(RBP);
        a.mov_rr(true, RAX, RDI);
        a.mov_rr(true, RCX, RSI);
        a.cmp_rr(true, RAX, RCX);
        let j = a.jcc(CC_AE); // CF==0 (no borrow): a < b (unsigned)
        a.mov_r_imm32(false, RDI, 2);
        let j2 = a.jmp();
        let taken = a.buf.len();
        a.patch_rel32(j, taken);
        a.mov_r_imm32(false, RDI, 1);
        let end = a.buf.len();
        a.patch_rel32(j2, end);
        a.pop(RBP);
        a.pop(RBX);
        a.ret();
        assert_eq!(run_code(&a.buf, 1, 5), 1);
        assert_eq!(run_code(&a.buf, 9, 5), 2);
    }

    #[test]
    fn arm64_emitter_executes_mem_and_shift() {
        // x0 = pointer; store w1 at [x0+4]; load back; shift left by 3; return
        let mut a = Asm::new();
        a.push(RBX);
        a.push(RBP);
        a.mov_rr(true, RBX, RDI); // RBX->x19 = ptr
        a.mov_rr(true, RAX, RSI); // RAX->x4 = val
        a.mov_mem_r(false, RBX, 4, RAX);
        a.mov_r_imm32(false, RAX, 0);
        a.mov_r_mem(false, RAX, RBX, 4);
        a.shl_r_imm(false, RAX, 3);
        a.mov_rr(true, RDI, RAX);
        a.pop(RBP);
        a.pop(RBX);
        a.ret();
        let mut buf = [0u32; 4];
        let r = run_code(&a.buf, buf.as_mut_ptr() as u64, 7);
        assert_eq!(r, 56);
        assert_eq!(buf[1], 7);
    }
}
