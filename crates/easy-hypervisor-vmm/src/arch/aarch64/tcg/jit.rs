//! x86-64 JIT backend for the AArch64 TCG emulator.
//!
//! The design mirrors QEMU TCG's structure (translation blocks + inline softmmu TLB fast path +
//! interpreter fallback for MMIO/exceptions), written from scratch:
//!
//!  * A **translation block** is a run of guest instructions on one page, translated once to
//!    x86-64 machine code and cached in `Aarch64::tbs`.
//!  * Generated code signature: `extern "C" fn(cpu: *mut Aarch64, ctx: *mut JitCtx)`. The host
//!    keeps `rbx = cpu`, `r13 = ctx`, `r14 = instructions executed in this block`, `r12 = bus`
//!    (currently unused inside blocks; memory accesses use the precomputed RAM pointer in ctx).
//!  * Memory accesses do an inline TLB check (`Aarch64::tlb`, indexed by VPN) and then a direct
//!    host load/store when the page is guest RAM. Any miss (MMU off, TLB miss, permission fault,
//!    MMIO address, or a store into a translated code page) ends the block with
//!    `EXIT_INTERP` at the instruction's PC; the dispatcher runs that instruction in the
//!    interpreter, which walks page tables / services MMIO / refills the TLB, and flushes the TB
//!    cache (interpreter execution is rare, so this is cheap and keeps self-modifying code safe).
//!  * Unsupported instructions end the block before themselves (`EXIT_INTERP`) so the interpreter
//!    handles them and the dispatcher re-enters at the next PC.
//!  * Conditional branches whose target is the block start are emitted as host branches back into
//!    the block (tight loops run entirely in generated code); other branches end the block with
//!    `EXIT_GOTO` at the next PC.
//!
//! Host registers: rax, rcx, rdx, rsi, rdi, r8-r11, r15 scratch (r15 kept unused by the encoder);
//! rbx/rbp/r12/r13/r14 callee-saved (saved in the block prologue).

#![cfg(unix)]
#![allow(dead_code, unreachable_pub)]

use super::cpu::Aarch64;

macro_rules! foff {
    ($f:ident) => {
        std::mem::offset_of!(Aarch64, $f)
    };
}
pub(crate) const O_X: usize = foff!(x);
pub(crate) const O_SP: usize = foff!(sp);
pub(crate) const O_PC: usize = foff!(pc);
pub(crate) const O_N: usize = foff!(n);
pub(crate) const O_Z: usize = foff!(z);
pub(crate) const O_C: usize = foff!(c);
pub(crate) const O_V: usize = foff!(v);
pub(crate) const O_SCTLR: usize = foff!(sctlr);
pub(crate) const O_TLB: usize = foff!(tlb);
pub(crate) const O_TLB_GEN: usize = foff!(tlb_gen);
pub(crate) const O_ASID: usize = foff!(asid);
pub(crate) const O_EL: usize = foff!(el);
pub(crate) const O_TLB_PTR: usize = foff!(tlb_ptr);
pub(crate) const O_CODE_MAP: usize = foff!(code_map);

pub(crate) const TLB_ENTRY: usize = std::mem::size_of::<super::cpu::mmu::TlbEntry>();
pub(crate) const TLB_VPN: usize = std::mem::offset_of!(super::cpu::mmu::TlbEntry, vpn);
pub(crate) const TLB_PPN: usize = std::mem::offset_of!(super::cpu::mmu::TlbEntry, ppn);
pub(crate) const TLB_GEN: usize = std::mem::offset_of!(super::cpu::mmu::TlbEntry, gen);
pub(crate) const TLB_ASID: usize = std::mem::offset_of!(super::cpu::mmu::TlbEntry, asid);
pub(crate) const TLB_NG: usize = std::mem::offset_of!(super::cpu::mmu::TlbEntry, ng);
pub(crate) const TLB_PERM: usize = std::mem::offset_of!(super::cpu::mmu::TlbEntry, perm);
pub(crate) const TLB_SIZE: usize = super::cpu::mmu::TLB_SIZE;

pub const EXIT_GOTO: u64 = 0;
pub const EXIT_INTERP: u64 = 1;
pub const EXIT_BATCH: u64 = 2;

/// Context passed to generated blocks (lives on the dispatcher's stack).
#[repr(C)]
pub struct JitCtx {
    pub budget: u64,
    pub insns: u64,
    pub exit_code: u64,
    pub ram_host: u64,
    pub ram_len: u64,
    pub ram_base: u64,
    /// Pointer to `Aarch64::code_map` bytes (one byte per 4 KiB page of guest RAM) and its length.
    pub code_map: u64,
    pub code_map_len: u64,
}

pub(crate) const fn off_ctx_budget() -> usize { std::mem::offset_of!(JitCtx, budget) }
pub(crate) const fn off_ctx_insns() -> usize { std::mem::offset_of!(JitCtx, insns) }
pub(crate) const fn off_ctx_exit() -> usize { std::mem::offset_of!(JitCtx, exit_code) }
pub(crate) const fn off_ctx_ram_host() -> usize { std::mem::offset_of!(JitCtx, ram_host) }
pub(crate) const fn off_ctx_ram_len() -> usize { std::mem::offset_of!(JitCtx, ram_len) }
pub(crate) const fn off_ctx_ram_base() -> usize { std::mem::offset_of!(JitCtx, ram_base) }
pub(crate) const fn off_ctx_code_map() -> usize { std::mem::offset_of!(JitCtx, code_map) }
pub(crate) const fn off_ctx_code_map_len() -> usize { std::mem::offset_of!(JitCtx, code_map_len) }

// ===== x86-64 encoder =======================================================================
#[cfg(target_arch = "x86_64")]
pub mod x86 {
    pub const RAX: u8 = 0;
    pub const RCX: u8 = 1;
    pub const RDX: u8 = 2;
    pub const RBX: u8 = 3;
    pub const RSP: u8 = 4;
    pub const RBP: u8 = 5;
    pub const RSI: u8 = 6;
    pub const RDI: u8 = 7;
    pub const R8: u8 = 8;
    pub const R9: u8 = 9;
    pub const R10: u8 = 10;
    pub const R11: u8 = 11;
    pub const R12: u8 = 12;
    pub const R13: u8 = 13;
    pub const R14: u8 = 14;
    pub const R15: u8 = 15;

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

    pub struct Asm {
        pub buf: Vec<u8>,
    }

    impl Asm {
        pub fn new() -> Self {
            Asm { buf: Vec::with_capacity(4096) }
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
        fn rex(&mut self, w: bool, r: u8, x: u8, b: u8) {
            let v = 0x40 | ((w as u8) << 3) | (((r >= 8) as u8) << 2) | (((x >= 8) as u8) << 1) | ((b >= 8) as u8);
            if v != 0x40 {
                self.b(v);
            }
        }
        fn rex_w(&mut self, w: bool, r: u8, x: u8, b: u8) {
            let v = 0x40 | ((w as u8) << 3) | (((r >= 8) as u8) << 2) | (((x >= 8) as u8) << 1) | ((b >= 8) as u8);
            self.b(v);
        }
        fn modrm_rr(&mut self, reg: u8, rm: u8) {
            self.b(0xC0 | ((reg & 7) << 3) | (rm & 7));
        }
        fn modrm_mem(&mut self, reg: u8, base: u8, disp: i32) {
            self.b(0x80 | ((reg & 7) << 3) | (base & 7));
            if base & 7 == 4 {
                self.b(0x24);
            }
            self.i32(disp);
        }
        fn modrm_sib(&mut self, reg: u8, base: u8, index: u8, scale: u8, disp: i32) {
            self.b(0x80 | ((reg & 7) << 3) | 4);
            self.b((scale << 6) | ((index & 7) << 3) | (base & 7));
            self.i32(disp);
        }

        pub fn mov_rr(&mut self, w: bool, dst: u8, src: u8) {
            self.rex(w, src, 0, dst);
            self.b(0x89);
            self.modrm_rr(src, dst);
        }
        pub fn mov_r_imm64(&mut self, dst: u8, v: u64) {
            self.rex_w(true, 0, 0, dst);
            self.b(0xB8 + (dst & 7));
            self.u64(v);
        }
        pub fn mov_r_imm32(&mut self, w: bool, dst: u8, v: u32) {
            if w {
                self.rex(true, 0, 0, dst);
                self.b(0xC7);
                self.modrm_rr(0, dst);
                self.u32(v);
            } else {
                self.rex_w(false, 0, 0, dst);
                self.b(0xB8 + (dst & 7));
                self.u32(v);
            }
        }
        pub fn mov_r_mem(&mut self, w: bool, dst: u8, base: u8, disp: i32) {
            self.rex(w, dst, 0, base);
            self.b(0x8B);
            self.modrm_mem(dst, base, disp);
        }
        pub fn mov_r_mem_sib(&mut self, w: bool, dst: u8, base: u8, index: u8, scale: u8, disp: i32) {
            self.rex(w, dst, index, base);
            self.b(0x8B);
            self.modrm_sib(dst, base, index, scale, disp);
        }
        pub fn mov_mem_r(&mut self, w: bool, base: u8, disp: i32, src: u8) {
            self.rex(w, src, 0, base);
            self.b(0x89);
            self.modrm_mem(src, base, disp);
        }
        pub fn mov_mem_r_imm32(&mut self, w: bool, base: u8, disp: i32, v: i32) {
            self.rex(w, 0, 0, base);
            self.b(0xC7);
            self.modrm_mem(0, base, disp);
            self.i32(v);
        }
        pub fn movzx8_r_mem(&mut self, dst: u8, base: u8, disp: i32) {
            self.rex(false, dst, 0, base);
            self.b(0x0F);
            self.b(0xB6);
            self.modrm_mem(dst, base, disp);
        }
        pub fn mov_mem8_r(&mut self, base: u8, disp: i32, src: u8) {
            self.rex(false, src, 0, base);
            self.b(0x88);
            self.modrm_mem(src, base, disp);
        }
        pub fn mov_mem_r_off32(&mut self, base: u8, disp: i32, src: u8) {
            self.mov_mem32_r(base, disp, src);
        }
        pub fn cmp_mem8_imm(&mut self, base: u8, disp: i32, v: u8) {
            self.rex(false, 0, 0, base);
            self.b(0x80);
            self.modrm_mem(7, base, disp);
            self.b(v);
        }
        pub fn mov_mem8_imm(&mut self, base: u8, disp: i32, v: u8) {
            self.rex(false, 0, 0, base);
            self.b(0xC6);
            self.modrm_mem(0, base, disp);
            self.b(v);
        }
        pub fn mov_mem32_r(&mut self, base: u8, disp: i32, src: u8) {
            self.rex(false, src, 0, base);
            self.b(0x89);
            self.modrm_mem(src, base, disp);
        }
        pub fn mov_mem16_r(&mut self, base: u8, disp: i32, src: u8) {
            self.b(0x66);
            self.rex(false, src, 0, base);
            self.b(0x89);
            self.modrm_mem(src, base, disp);
        }
        pub fn mov_mem16_imm(&mut self, base: u8, disp: i32, v: u16) {
            self.b(0x66);
            self.rex(false, 0, 0, base);
            self.b(0xC7);
            self.modrm_mem(0, base, disp);
            self.buf.extend_from_slice(&v.to_le_bytes());
        }
        pub fn mov_mem64_imm32(&mut self, base: u8, disp: i32, v: i32) {
            self.rex(true, 0, 0, base);
            self.b(0xC7);
            self.modrm_mem(0, base, disp);
            self.i32(v);
        }

        pub fn add_rr(&mut self, w: bool, dst: u8, src: u8) {
            self.rex(w, src, 0, dst);
            self.b(0x01);
            self.modrm_rr(src, dst);
        }
        pub fn sub_rr(&mut self, w: bool, dst: u8, src: u8) {
            self.rex(w, src, 0, dst);
            self.b(0x29);
            self.modrm_rr(src, dst);
        }
        pub fn and_rr(&mut self, w: bool, dst: u8, src: u8) {
            self.rex(w, src, 0, dst);
            self.b(0x21);
            self.modrm_rr(src, dst);
        }
        pub fn or_rr(&mut self, w: bool, dst: u8, src: u8) {
            self.rex(w, src, 0, dst);
            self.b(0x09);
            self.modrm_rr(src, dst);
        }
        pub fn xor_rr(&mut self, w: bool, dst: u8, src: u8) {
            self.rex(w, src, 0, dst);
            self.b(0x31);
            self.modrm_rr(src, dst);
        }
        pub fn add_r_imm32(&mut self, w: bool, dst: u8, imm: i32) {
            self.rex(w, 0, 0, dst);
            self.b(0x81);
            self.modrm_rr(0, dst);
            self.i32(imm);
        }
        pub fn sub_r_imm32(&mut self, w: bool, dst: u8, imm: i32) {
            self.rex(w, 0, 0, dst);
            self.b(0x81);
            self.modrm_rr(5, dst);
            self.i32(imm);
        }
        pub fn and_r_imm32(&mut self, w: bool, dst: u8, imm: i32) {
            self.rex(w, 0, 0, dst);
            self.b(0x81);
            self.modrm_rr(4, dst);
            self.i32(imm);
        }
        pub fn or_r_imm32(&mut self, w: bool, dst: u8, imm: i32) {
            self.rex(w, 0, 0, dst);
            self.b(0x81);
            self.modrm_rr(1, dst);
            self.i32(imm);
        }
        pub fn xor_r_imm32(&mut self, w: bool, dst: u8, imm: i32) {
            self.rex(w, 0, 0, dst);
            self.b(0x81);
            self.modrm_rr(6, dst);
            self.i32(imm);
        }
        pub fn not_r(&mut self, w: bool, r: u8) {
            self.rex(w, 0, 0, r);
            self.b(0xF7);
            self.modrm_rr(2, r);
        }
        pub fn neg_r(&mut self, w: bool, r: u8) {
            self.rex(w, 0, 0, r);
            self.b(0xF7);
            self.modrm_rr(3, r);
        }
        pub fn inc_r(&mut self, w: bool, r: u8) {
            self.rex(w, 0, 0, r);
            self.b(0xFF);
            self.modrm_rr(0, r);
        }
        pub fn dec_r(&mut self, w: bool, r: u8) {
            self.rex(w, 0, 0, r);
            self.b(0xFF);
            self.modrm_rr(1, r);
        }
        pub fn imul_rr(&mut self, w: bool, dst: u8, src: u8) {
            self.rex(w, dst, 0, src);
            self.b(0x0F);
            self.b(0xAF);
            self.modrm_rr(dst, src);
        }
        pub fn imul_mul(&mut self, w: bool, src: u8) {
            self.rex(w, 0, 0, src);
            self.b(0xF7);
            self.modrm_rr(5, src);
        }
        pub fn mul_mul(&mut self, w: bool, src: u8) {
            self.rex(w, 0, 0, src);
            self.b(0xF7);
            self.modrm_rr(4, src);
        }
        pub fn cqo(&mut self) {
            self.bs(&[0x48, 0x99]);
        }
        pub fn cdq(&mut self) {
            self.b(0x99);
        }
        pub fn idiv(&mut self, w: bool, r: u8) {
            self.rex(w, 0, 0, r);
            self.b(0xF7);
            self.modrm_rr(7, r);
        }
        pub fn div(&mut self, w: bool, r: u8) {
            self.rex(w, 0, 0, r);
            self.b(0xF7);
            self.modrm_rr(6, r);
        }
        /// shift by CL: op 4=shl 5=shr 7=sar 1=ror
        pub fn shift_cl(&mut self, w: bool, op: u8, r: u8) {
            self.rex(w, 0, 0, r);
            self.b(0xD3);
            self.modrm_rr(op, r);
        }
        pub fn shift_imm(&mut self, w: bool, op: u8, r: u8, imm: u8) {
            self.rex(w, 0, 0, r);
            self.b(0xC1);
            self.modrm_rr(op, r);
            self.b(imm);
        }
        pub fn bswap(&mut self, w: bool, r: u8) {
            self.rex(w, 0, 0, r);
            self.b(0x0F);
            self.b(0xC8 + (r & 7));
        }
        pub fn cmp_rr(&mut self, w: bool, a: u8, b: u8) {
            self.rex(w, b, 0, a);
            self.b(0x39);
            self.modrm_rr(b, a);
        }
        pub fn cmp_r_imm32(&mut self, w: bool, r: u8, imm: i32) {
            self.rex(w, 0, 0, r);
            self.b(0x81);
            self.modrm_rr(7, r);
            self.i32(imm);
        }
        pub fn test_rr(&mut self, w: bool, a: u8, b: u8) {
            self.rex(w, b, 0, a);
            self.b(0x85);
            self.modrm_rr(b, a);
        }
        pub fn test_r_imm32(&mut self, w: bool, r: u8, imm: i32) {
            self.rex(w, 0, 0, r);
            self.b(0xF7);
            self.modrm_rr(0, r);
            self.i32(imm);
        }
        /// Store the guest C flag after an add/sub into `r`. On x86 the host CF is a borrow for
        /// `sub`, so the ARM carry is CF inverted; on AArch64 the emitter overrides this.
        pub fn setc_flag(&mut self, r: u8, sub: bool) {
            self.setcc(if sub { CC_AE } else { CC_B }, r);
        }
        pub fn setcc(&mut self, cc: u8, r: u8) {
            self.rex_w(false, 0, 0, r);
            self.b(0x0F);
            self.b(0x90 + cc);
            self.modrm_rr(0, r);
        }
        pub fn cmovcc(&mut self, w: bool, cc: u8, dst: u8, src: u8) {
            self.rex(w, dst, 0, src);
            self.b(0x0F);
            self.b(0x40 + cc);
            self.modrm_rr(dst, src);
        }
        pub fn jcc(&mut self, cc: u8) -> usize {
            self.b(0x0F);
            self.b(0x80 + cc);
            let at = self.buf.len();
            self.i32(0);
            at
        }
        pub fn jmp(&mut self) -> usize {
            self.b(0xE9);
            let at = self.buf.len();
            self.i32(0);
            at
        }
        pub fn patch_rel32(&mut self, at: usize, target: usize) {
            let rel = (target as i64 - (at as i64 + 4)) as i32;
            self.buf[at..at + 4].copy_from_slice(&rel.to_le_bytes());
        }
        pub fn ret(&mut self) {
            self.b(0xC3);
        }
        pub fn push(&mut self, r: u8) {
            if r >= 8 {
                self.b(0x41);
            }
            self.b(0x50 + (r & 7));
        }
        pub fn pop(&mut self, r: u8) {
            if r >= 8 {
                self.b(0x41);
            }
            self.b(0x58 + (r & 7));
        }
        pub fn sub_rsp(&mut self, n: i32) {
            self.bs(&[0x48, 0x81, 0xEC]);
            self.i32(n);
        }
        pub fn add_rsp(&mut self, n: i32) {
            self.bs(&[0x48, 0x81, 0xC4]);
            self.i32(n);
        }
        pub fn movzx16_rr(&mut self, dst: u8, src: u8) {
            self.rex_w(false, dst, 0, src);
            self.b(0x0F);
            self.b(0xB7);
            self.modrm_rr(dst, src);
        }
        pub fn movzx8_rr(&mut self, dst: u8, src: u8) {
            self.rex_w(false, dst, 0, src);
            self.b(0x0F);
            self.b(0xB6);
            self.modrm_rr(dst, src);
        }
        pub fn movsx8_rr(&mut self, w: bool, dst: u8, src: u8) {
            self.rex(w, dst, 0, src);
            self.b(0x0F);
            self.b(0xBE);
            self.modrm_rr(dst, src);
        }
        pub fn movsx16_rr(&mut self, w: bool, dst: u8, src: u8) {
            self.rex(w, dst, 0, src);
            self.b(0x0F);
            self.b(0xBF);
            self.modrm_rr(dst, src);
        }
        pub fn movsx32_rr(&mut self, dst: u8, src: u8) {
            self.rex(true, dst, 0, src);
            self.b(0x63);
            self.modrm_rr(dst, src);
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
        pub fn bt_rr(&mut self, dst: u8, bit: u8) {
            self.rex(false, bit, 0, dst);
            self.b(0x0F);
            self.b(0xA3);
            self.modrm_rr(bit, dst);
        }
        pub fn bt_r_imm(&mut self, w: bool, dst: u8, imm: u8) {
            self.rex(w, 0, 0, dst);
            self.b(0x0F);
            self.b(0xBA);
            self.modrm_rr(4, dst);
            self.b(imm);
        }
        pub fn lea_r_disp(&mut self, r: u8, disp: i32) {
            self.rex(true, r, 0, r);
            self.b(0x8D);
            self.modrm_mem(r, r, disp);
        }
        pub fn mov_mem_r_imm64(&mut self, base: u8, disp: i32, v: u64) {
            self.mov_r_imm64(R11, v);
            self.mov_mem_r(true, base, disp, R11);
        }
        pub fn bt_rr64(&mut self, dst: u8, bit: u8) {
            self.rex(true, bit, 0, dst);
            self.b(0x0F);
            self.b(0xA3);
            self.modrm_rr(bit, dst);
        }
        pub fn movzx16_r_mem(&mut self, dst: u8, base: u8, disp: i32) {
            self.rex(false, dst, 0, base);
            self.b(0x0F);
            self.b(0xB7);
            self.modrm_mem(dst, base, disp);
        }
        pub fn movsx8_r_mem(&mut self, w: bool, dst: u8, base: u8, disp: i32) {
            self.rex(w, dst, 0, base);
            self.b(0x0F);
            self.b(0xBE);
            self.modrm_mem(dst, base, disp);
        }
        pub fn movsx16_r_mem(&mut self, w: bool, dst: u8, base: u8, disp: i32) {
            self.rex(w, dst, 0, base);
            self.b(0x0F);
            self.b(0xBF);
            self.modrm_mem(dst, base, disp);
        }
        pub fn movsx32_r_mem(&mut self, dst: u8, base: u8, disp: i32) {
            self.rex(true, dst, 0, base);
            self.b(0x63);
            self.modrm_mem(dst, base, disp);
        }
        pub fn cmp_r_mem(&mut self, w: bool, reg: u8, base: u8, disp: i32) {
            self.rex(w, reg, 0, base);
            self.b(0x3B);
            self.modrm_mem(reg, base, disp);
        }
        pub fn movzx8_r_mem_sib(&mut self, dst: u8, base: u8, index: u8) {
            self.rex(false, dst, index, base);
            self.b(0x0F);
            self.b(0xB6);
            self.b(0x04); // mod=00 reg=dst rm=100 (SIB)
            self.b(((index & 7) << 3) | (base & 7));
        }
        pub fn adc_rr(&mut self, w: bool, dst: u8, src: u8) {
            self.rex(w, src, 0, dst);
            self.b(0x11);
            self.modrm_rr(src, dst);
        }
        pub fn sbb_rr(&mut self, w: bool, dst: u8, src: u8) {
            self.rex(w, src, 0, dst);
            self.b(0x19);
            self.modrm_rr(src, dst);
        }
        pub fn bsr_rr(&mut self, w: bool, dst: u8, src: u8) {
            self.rex(w, dst, 0, src);
            self.b(0x0F);
            self.b(0xBD);
            self.modrm_rr(dst, src);
        }
    }
}

// ===== translation block ====================================================================
/// One compiled translation block: executable memory mapped at `code`.
pub struct Tb {
    pub pc: u64,
    pub el: u32,
    /// Guest physical page backing the code (for self-modifying-code invalidation).
    pub ppage: u64,
    pub code: *mut u8,
    pub len: usize,
    pub ninstr: u32,
}

unsafe impl Send for Tb {}

impl Drop for Tb {
    fn drop(&mut self) {
        if !self.code.is_null() && self.len > 0 {
            // SAFETY: the mapping was created by `jit::alloc_exec` with these exact parameters.
            unsafe {
                libc::munmap(self.code as *mut libc::c_void, self.len);
            }
        }
    }
}

/// Allocate an executable mapping, copy `code` into it and make it read-only executable.
#[cfg(unix)]
pub fn alloc_exec(pc: u64, el: u32, ppage: u64, code: &[u8], ninstr: u32) -> Option<Tb> {
    let len = code.len().max(1);
    // SAFETY: anonymous private mapping; we copy `code` and then flip it to RX.
    let p = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            len,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    if p == libc::MAP_FAILED {
        return None;
    }
    unsafe {
        std::ptr::copy_nonoverlapping(code.as_ptr(), p as *mut u8, code.len());
        if libc::mprotect(p, len, libc::PROT_READ | libc::PROT_EXEC) != 0 {
            libc::munmap(p, len);
            return None;
        }
    }
    Some(Tb { pc, el, ppage, code: p as *mut u8, len, ninstr })
}
