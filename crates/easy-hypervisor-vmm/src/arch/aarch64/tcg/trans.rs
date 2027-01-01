//! A64 → x86-64 translation blocks (TB) for the TCG backend.
//!
//! One block starts at `cpu.pc` and covers sequential instructions on one guest page. The emitted
//! code runs until:
//!   * it reaches an instruction the translator does not handle (the dispatcher runs that one in
//!     the interpreter and re-enters);
//!   * a memory access misses the software TLB, hits MMIO / a non-RAM page, or stores into a page
//!     with translated code → `EXIT_INTERP` at that instruction;
//!   * a branch leaves the translated run (`EXIT_GOTO` with the target PC in `cpu.pc`);
//!   * the instruction budget is exhausted (`EXIT_BATCH`).
//!
//! Host register convention inside generated code:
//!   rbx = &mut Aarch64, r13 = &mut JitCtx, r12 = instruction budget remaining,
//!   rbp = current guest PC. rax/rcx/rdx/rsi/rdi/r8-r11 scratch, r14/r15 persistent temporaries.
//!   Guest state lives in `Aarch64::{x, sp, n, z, c, v}`.
#![cfg(unix)]
#![allow(dead_code, unreachable_pub)]

use super::cpu::bitmasks_cached;
use super::jit::*;
pub use super::jit::Tb;
#[cfg(target_arch = "x86_64")]
use super::jit::x86::*;
#[cfg(target_arch = "aarch64")]
use super::jit_arm64::*;

pub const MAX_BLOCK: usize = 128;

pub struct BlockBuild {
    pub code: Vec<u8>,
    pub ninstr: u32,
    pub ppage: u64,
}

struct Tr {
    a: Asm,
    pc0: u64,
    el: u32,
    /// (guest pc, code offset) of each translated instruction (start of its budget check).
    labels: Vec<(u64, usize)>,
    /// Forward intra-block jumps: (patch offset, target pc).
    branch_fixups: Vec<(usize, u64)>,
    interp_jumps: Vec<usize>,
    batch_jumps: Vec<usize>,
    goto_jumps: Vec<usize>,
    cur_pc: u64,
}

/// x86 condition-code inverse (all standard Jcc conditions invert by XOR 1).
fn invert_cc(cc: u8) -> u8 {
    cc ^ 1
}

impl Tr {
    fn new(pc0: u64, el: u32) -> Self {
        let mut a = Asm::new();
        // Save every callee-saved host register the block uses (R14 is the instruction counter).
        for r in [RBX, RBP, R12, R13, R14, R15] {
            a.push(r);
        }
        a.sub_rsp(8);
        a.mov_rr(true, RBX, RDI);
        a.mov_rr(true, R13, RSI);
        a.mov_r_imm32(false, R14, 0);
        // r12 = remaining instruction budget.
        a.mov_r_mem(true, R12, R13, off_ctx_budget() as i32);
        a.mov_r_imm64(RBP, pc0);
        Tr { a, pc0, el, labels: Vec::new(), branch_fixups: Vec::new(), interp_jumps: Vec::new(), batch_jumps: Vec::new(), goto_jumps: Vec::new(), cur_pc: pc0 }
    }

    fn jcc_interp(&mut self, cc: u8) {
        let skip = self.a.jcc(invert_cc(cc));
        self.a.mov_r_imm64(RBP, self.cur_pc);
        let j = self.a.jmp();
        self.interp_jumps.push(j);
        let here = self.a.buf.len();
        self.a.patch_rel32(skip, here);
    }
    fn jmp_interp(&mut self) {
        self.a.mov_r_imm64(RBP, self.cur_pc);
        let j = self.a.jmp();
        self.interp_jumps.push(j);
    }
    fn jcc_goto(&mut self, cc: u8) {
        let j = self.a.jcc(cc);
        self.goto_jumps.push(j);
    }
    fn jmp_goto(&mut self) {
        let j = self.a.jmp();
        self.goto_jumps.push(j);
    }
    fn jmp_label(&mut self, target: u64) {
        let j = self.a.jmp();
        self.branch_fixups.push((j, target));
    }

    // ---- guest register access -----------------------------------------------------------
    fn ld_zr(&mut self, host: u8, r: u32) {
        if r == 31 {
            self.a.mov_r_imm32(true, host, 0);
        } else {
            self.a.mov_r_mem(true, host, RBX, (O_X + r as usize * 8) as i32);
        }
    }
    fn ld_sp(&mut self, host: u8, r: u32) {
        if r == 31 {
            self.a.mov_r_mem(true, host, RBX, O_SP as i32);
        } else {
            self.a.mov_r_mem(true, host, RBX, (O_X + r as usize * 8) as i32);
        }
    }
    fn st_zr(&mut self, r: u32, host: u8, w: bool) {
        if r == 31 {
            return;
        }
        if !w {
            self.a.mov_rr(false, host, host);
        }
        self.a.mov_mem_r(true, RBX, (O_X + r as usize * 8) as i32, host);
    }
    fn st_sp(&mut self, r: u32, host: u8, w: bool) {
        if !w {
            self.a.mov_rr(false, host, host);
        }
        let off = if r == 31 { O_SP } else { O_X + r as usize * 8 };
        self.a.mov_mem_r(true, RBX, off as i32, host);
    }
    /// Load guest X/SP value (`r == 31` = SP) into a host register without clobbering others.
    fn rd(&mut self, host: u8, r: u32) -> bool {
        self.ld_zr(host, r);
        true
    }

    // ---- condition flags -----------------------------------------------------------------
    /// Evaluate ARM condition `cond` into AL (0/1). Clobbers rax, rcx.
    fn emit_cond(&mut self, cond: u32) {
        if cond == 14 || cond == 15 {
            self.a.mov_r_imm32(false, RAX, 1);
            return;
        }
        match cond >> 1 {
            0 => self.a.movzx8_r_mem(RAX, RBX, O_Z as i32),
            1 => self.a.movzx8_r_mem(RAX, RBX, O_C as i32),
            2 => self.a.movzx8_r_mem(RAX, RBX, O_N as i32),
            3 => self.a.movzx8_r_mem(RAX, RBX, O_V as i32),
            4 => {
                self.a.movzx8_r_mem(RAX, RBX, O_C as i32);
                self.a.movzx8_r_mem(RCX, RBX, O_Z as i32);
                self.a.xor_r_imm32(false, RCX, 1);
                self.a.and_rr(false, RAX, RCX);
            }
            5 => {
                self.a.movzx8_r_mem(RAX, RBX, O_N as i32);
                self.a.movzx8_r_mem(RCX, RBX, O_V as i32);
                self.a.xor_rr(false, RAX, RCX);
                self.a.xor_r_imm32(false, RAX, 1);
            }
            6 => {
                self.a.movzx8_r_mem(RAX, RBX, O_N as i32);
                self.a.movzx8_r_mem(RCX, RBX, O_V as i32);
                self.a.xor_rr(false, RAX, RCX);
                self.a.xor_r_imm32(false, RAX, 1);
                self.a.movzx8_r_mem(RCX, RBX, O_Z as i32);
                self.a.xor_r_imm32(false, RCX, 1);
                self.a.and_rr(false, RAX, RCX);
            }
            _ => self.a.mov_r_imm32(false, RAX, 1),
        }
        if cond & 1 == 1 {
            self.a.xor_r_imm32(false, RAX, 1);
        }
    }

    /// Store N/Z/C/V from host flags after add/sub/cmp/adc/sbb. `sub` flips CF into ARM C.
    fn store_flags_arith(&mut self, sub: bool) {
        self.a.setcc(CC_S, R8);
        self.a.mov_mem8_r(RBX, O_N as i32, R8);
        self.a.setcc(CC_E, R8);
        self.a.mov_mem8_r(RBX, O_Z as i32, R8);
        self.a.setcc(CC_O, R8);
        self.a.mov_mem8_r(RBX, O_V as i32, R8);
        self.a.setc_flag(R8, sub);
        self.a.mov_mem8_r(RBX, O_C as i32, R8);
    }
    fn store_flags_logic(&mut self) {
        self.a.setcc(CC_S, R8);
        self.a.mov_mem8_r(RBX, O_N as i32, R8);
        self.a.setcc(CC_E, R8);
        self.a.mov_mem8_r(RBX, O_Z as i32, R8);
        self.a.mov_mem8_imm(RBX, O_C as i32, 0);
        self.a.mov_mem8_imm(RBX, O_V as i32, 0);
    }
}

impl Tr {
    /// Translate the guest VA in RAX to a host pointer in RAX. On any condition the inline fast
    /// path does not cover (MMU off with non-RAM, TLB miss, permission fault, cross-page, MMIO,
    /// code-page store) jumps to the interpreter at the current instruction.
    /// `acc`: 0 = fetch, 1 = read, 2 = write.
    fn mem_addr(&mut self, size: usize, acc: u8, write: bool) {
        let entry_shift = TLB_ENTRY.trailing_zeros() as u8;
        // MMU enabled?
        self.a.mov_r_mem(true, RCX, RBX, O_SCTLR as i32);
        self.a.test_r_imm32(true, RCX, 1);
        let j_mmu_off = self.a.jcc(CC_E);
        // Reject accesses crossing a page boundary.
        if size > 1 {
            self.a.mov_rr(false, RSI, RAX);
            self.a.and_r_imm32(false, RSI, 0xfff);
            self.a.cmp_r_imm32(false, RSI, (4096 - size) as i32);
            self.jcc_interp(CC_A);
        }
        // TLB slot: ((va >> 12) as usize) & (TLB_SIZE - 1)
        self.a.mov_rr(true, R8, RAX);
        self.a.shr_r_imm(true, R8, 12); // vpn
        self.a.mov_rr(true, R10, R8);
        self.a.and_r_imm32(true, R10, (TLB_SIZE - 1) as i32);
        self.a.shl_r_imm(true, R10, entry_shift);
        self.a.mov_r_mem(true, R9, RBX, O_TLB_PTR as i32);
        self.a.add_rr(true, R9, R10);
        self.a.cmp_r_mem(true, R8, R9, TLB_VPN as i32);
        self.jcc_interp(CC_NE);
        self.a.mov_r_mem(false, RCX, R9, TLB_GEN as i32);
        self.a.cmp_r_mem(false, RCX, RBX, O_TLB_GEN as i32);
        self.jcc_interp(CC_NE);
        self.a.movzx8_r_mem(RCX, R9, TLB_NG as i32);
        self.a.test_rr(false, RCX, RCX);
        let j_nong = self.a.jcc(CC_E);
        self.a.movzx16_r_mem(RCX, R9, TLB_ASID as i32);
        self.a.movzx16_r_mem(RDX, RBX, O_ASID as i32);
        self.a.cmp_rr(false, RCX, RDX);
        self.jcc_interp(CC_NE);
        let skip = self.a.buf.len();
        self.a.patch_rel32(j_nong, skip);
        let bit = if self.el == 0 { 3 + acc } else { acc };
        self.a.movzx8_r_mem(RCX, R9, TLB_PERM as i32);
        self.a.test_r_imm32(false, RCX, 1 << bit);
        self.jcc_interp(CC_E);
        // PA = (ppn << 12) | (va & 0xfff)
        self.a.mov_r_mem(true, RDX, R9, TLB_PPN as i32);
        self.a.shl_r_imm(true, RDX, 12);
        self.a.mov_rr(false, RSI, RAX);
        self.a.and_r_imm32(false, RSI, 0xfff);
        self.a.or_rr(true, RDX, RSI);
        let j_to_host = self.a.jmp();

        // MMU off: PA = va & 0x0000_ffff_ffff_ffff
        let here = self.a.buf.len();
        self.a.patch_rel32(j_mmu_off, here);
        self.a.mov_rr(true, RDX, RAX);
        self.a.mov_r_imm64(RSI, 0x0000_ffff_ffff_ffff);
        self.a.and_rr(true, RDX, RSI);

        // Common: RDX = PA. Compute RAM offset.
        let here = self.a.buf.len();
        self.a.patch_rel32(j_to_host, here);
        self.a.mov_r_mem(true, RSI, R13, off_ctx_ram_base() as i32);
        self.a.sub_rr(true, RDX, RSI);
        self.a.mov_r_mem(true, RSI, R13, off_ctx_ram_len() as i32);
        if size > 1 {
            self.a.sub_r_imm32(true, RSI, size as i32);
        }
        // unsigned RDX <= RSI
        self.a.cmp_rr(true, RDX, RSI);
        self.jcc_interp(CC_A);
        if write {
            // Self-modifying-code / code-page check: if code_map[off >> 12] != 0 -> interpreter.
            self.a.mov_r_mem(true, RDI, R13, off_ctx_code_map() as i32);
            self.a.test_rr(true, RDI, RDI);
            let j_nocm = self.a.jcc(CC_E);
            self.a.mov_rr(true, R11, RDX);
            self.a.shr_r_imm(true, R11, 12);
            self.a.mov_r_imm64(R10, 0);
            self.a.mov_rr(true, R9, R10);
            self.a.movzx8_r_mem_sib(R10, RDI, R11);
            self.a.test_rr(false, R10, R10);
            self.jcc_interp(CC_NE);
            let skip = self.a.buf.len();
            self.a.patch_rel32(j_nocm, skip);
        }
        self.a.mov_r_mem(true, RSI, R13, off_ctx_ram_host() as i32);
        self.a.add_rr(true, RDX, RSI);
        self.a.mov_rr(true, RAX, RDX);
    }

    fn mem_load_off(&mut self, size: usize, sign: bool, dst: u8, disp: i32) {
        match (size, sign) {
            (4, false) => self.a.mov_r_mem(false, dst, RAX, disp),
            (8, false) => self.a.mov_r_mem(true, dst, RAX, disp),
            (4, true) => self.a.movsx32_r_mem(dst, RAX, disp),
            _ => {
                self.a.add_r_imm32(true, RAX, disp);
                self.mem_load(size, sign, dst);
                self.a.sub_r_imm32(true, RAX, disp);
            }
        }
    }
    fn mem_load(&mut self, size: usize, sign: bool, dst: u8) {
        match (size, sign) {
            (1, false) => self.a.movzx8_r_mem(dst, RAX, 0),
            (2, false) => self.a.movzx16_r_mem(dst, RAX, 0),
            (4, false) => self.a.mov_r_mem(false, dst, RAX, 0),
            (8, false) => self.a.mov_r_mem(true, dst, RAX, 0),
            (1, true) => self.a.movsx8_r_mem(true, dst, RAX, 0),
            (2, true) => self.a.movsx16_r_mem(true, dst, RAX, 0),
            (4, true) => self.a.movsx32_r_mem(dst, RAX, 0),
            _ => unreachable!(),
        }
    }
    fn mem_store_off(&mut self, size: usize, src: u8, disp: i32) {
        match size {
            1 => self.a.mov_mem8_r(RAX, disp, src),
            2 => self.a.mov_mem16_r(RAX, disp, src),
            4 => self.a.mov_mem32_r(RAX, disp, src),
            8 => self.a.mov_mem_r(true, RAX, disp, src),
            _ => unreachable!(),
        }
    }
    fn mem_store(&mut self, size: usize, src: u8) {
        match size {
            1 => self.a.mov_mem8_r(RAX, 0, src),
            2 => self.a.mov_mem16_r(RAX, 0, src),
            4 => self.a.mov_mem32_r(RAX, 0, src),
            8 => self.a.mov_mem_r(true, RAX, 0, src),
            _ => unreachable!(),
        }
    }

    /// Single register load/store with the guest address already in RAX.
    fn do_ldst(&mut self, size: usize, opc: u32, rt: u32) -> bool {
        match opc {
            0 => {
                self.ld_zr(R15, rt);
                self.mem_addr(size, 2, true);
                self.mem_store(size, R15);
            }
            1 => {
                self.mem_addr(size, 1, false);
                self.mem_load(size, false, R15);
                self.st_zr(rt, R15, true);
            }
            2 if size == 8 => return true, // PRFM
            2 => {
                self.mem_addr(size, 1, false);
                self.mem_load(size, true, R15);
                self.st_zr(rt, R15, true);
            }
            3 if size < 4 => {
                self.mem_addr(size, 1, false);
                self.mem_load(size, true, R15);
                self.st_zr(rt, R15, false);
            }
            _ => return false,
        }
        true
    }

    fn emit_ldst_unsigned_imm(&mut self, i: u32) -> bool {
        let size = 1usize << (i >> 30);
        let opc = (i >> 22) & 3;
        let rt = i & 31;
        let rn = (i >> 5) & 31;
        let imm = (((i >> 10) & 0xfff) as u64) << (i >> 30);
        self.ld_sp(RAX, rn);
        if imm != 0 {
            self.a.mov_r_imm64(RCX, imm);
            self.a.add_rr(true, RAX, RCX);
        }
        self.do_ldst(size, opc, rt)
    }

    fn emit_ldst_imm9(&mut self, i: u32) -> bool {
        let mode = (i >> 10) & 3;
        if mode == 2 {
            return false; // LDTR/STTR: full interpreter path
        }
        let size = 1usize << (i >> 30);
        let opc = (i >> 22) & 3;
        let rt = i & 31;
        let rn = (i >> 5) & 31;
        let imm9 = super::sext(((i >> 12) & 0x1ff) as u64, 9) as i64;
        let is_load = opc == 1 || opc == 2 || (opc == 3 && size < 4);
        self.ld_sp(RAX, rn);
        if mode != 1 {
            self.a.mov_r_imm64(RCX, imm9 as u64);
            self.a.add_rr(true, RAX, RCX);
        }
        // For a pre/post-index LOAD, writeback must use the ORIGINAL base, not the value just
        // loaded into Rt (Rt == Rn is legal and the writeback wins). Compute the new base into
        // RDI (mem_addr's load path does not touch RDI) before the load overwrites Rn.
        if is_load && (mode == 1 || mode == 3) {
            self.a.mov_rr(true, RDI, RAX);
            if mode == 1 {
                self.a.mov_r_imm64(RCX, imm9 as u64);
                self.a.add_rr(true, RDI, RCX);
            }
        }
        if !self.do_ldst(size, opc, rt) {
            return false;
        }
        if mode == 1 || mode == 3 {
            if is_load {
                self.st_sp(rn, RDI, true);
            } else {
                // writeback: base = base + imm9 (re-read base from guest state)
                self.ld_sp(RAX, rn);
                self.a.mov_r_imm64(RCX, imm9 as u64);
                self.a.add_rr(true, RAX, RCX);
                self.st_sp(rn, RAX, true);
            }
        }
        true
    }

    /// Extend the register offset in RCX according to `opt`.
    fn emit_extend_rcx(&mut self, opt: u32) {
        match opt {
            0 => self.a.and_r_imm32(false, RCX, 0xff),
            1 => self.a.and_r_imm32(false, RCX, 0xffff),
            2 => self.a.mov_rr(false, RCX, RCX),
            4 => {
                self.a.movsx8_rr(false, RCX, RCX);
                self.a.movsx32_rr(RCX, RCX);
            }
            5 => {
                self.a.movsx16_rr(false, RCX, RCX);
                self.a.movsx32_rr(RCX, RCX);
            }
            6 => self.a.movsx32_rr(RCX, RCX),
            _ => {}
        }
    }

    fn emit_ldst_reg(&mut self, i: u32) -> bool {
        let size = 1usize << (i >> 30);
        let opc = (i >> 22) & 3;
        let rt = i & 31;
        let rn = (i >> 5) & 31;
        let rm = (i >> 16) & 31;
        self.ld_sp(RAX, rn);
        self.ld_zr(RCX, rm);
        self.emit_extend_rcx((i >> 13) & 7);
        // For 32-bit (W) register offsets the extended value is truncated to 32 bits.
        if i >> 31 == 0 {
            self.a.mov_rr(false, RCX, RCX);
        }
        if (i >> 12) & 1 == 1 {
            let sh = i >> 30;
            if sh != 0 {
                self.a.shift_imm(true, 4, RCX, sh as u8);
            }
        }
        self.a.add_rr(true, RAX, RCX);
        self.do_ldst(size, opc, rt)
    }
}

impl Tr {
    /// LDP / STP / LDPSW.
    fn emit_pair(&mut self, i: u32) -> bool {
        let opc = i >> 30;
        if opc == 3 {
            return false;
        }
        let load = (i >> 22) & 1 == 1;
        // opc 0 = 32-bit pair, 1 = LDPSW (two sign-extended 32-bit words), 2 = 64-bit pair.
        let scale = if opc == 2 { 3 } else { 2 };
        let size = 1usize << scale;
        let off = (super::sext(((i >> 15) & 0x7f) as u64, 7) as i64) << scale;
        let rt = i & 31;
        let rn = (i >> 5) & 31;
        let rt2 = (i >> 10) & 31;
        let mode = (i >> 23) & 3; // 0=no-alloc, 1=post-index, 2=signed-offset, 3=pre-index
        let off1 = if mode == 1 { 0 } else { off };
        self.ld_sp(RAX, rn);
        if off1 != 0 {
            self.a.mov_r_imm64(RCX, off1 as u64);
            self.a.add_rr(true, RAX, RCX);
        }
        // Both elements must lie in the same guest page for the single-lookup fast path.
        if size > 1 {
            self.a.mov_rr(false, RSI, RAX);
            self.a.and_r_imm32(false, RSI, 0xfff);
            self.a.cmp_r_imm32(false, RSI, (4096 - 2 * size) as i32);
            self.jcc_interp(CC_A);
        }
        if load {
            self.mem_addr(size, 1, false);
            self.mem_load(size, opc == 1, R15);
            self.st_zr(rt, R15, true);
            self.mem_load_off(size, opc == 1, R15, size as i32);
            self.st_zr(rt2, R15, true);
        } else {
            self.ld_zr(R15, rt);
            self.mem_addr(size, 2, true);
            self.mem_store(size, R15);
            self.ld_zr(R15, rt2);
            self.mem_store_off(size, R15, size as i32);
        }
        if mode == 1 || mode == 3 {
            self.ld_sp(RAX, rn);
            self.a.mov_r_imm64(RCX, off as u64);
            self.a.add_rr(true, RAX, RCX);
            self.st_sp(rn, RAX, true);
        }
        true
    }

    fn emit_ldr_literal(&mut self, i: u32, pc: u64) -> bool {
        let opc = i >> 30;
        if opc == 3 {
            return true; // PRFM
        }
        let rt = i & 31;
        let imm = (super::sext(((i >> 5) & 0x7ffff) as u64, 19) as i64) * 4;
        let size = if opc == 0 { 4 } else { 8 };
        self.a.mov_r_imm64(RAX, pc.wrapping_add(imm as u64));
        self.mem_addr(size, 1, false);
        if opc == 2 {
            self.mem_load(4, true, R15);
        } else {
            self.mem_load(size, false, R15);
        }
        self.st_zr(rt, R15, true);
        true
    }

    fn emit_adr(&mut self, i: u32, pc: u64) -> bool {
        let sf = i >> 31 == 1;
        let rd = i & 31;
        let immlo = ((i >> 29) & 3) as u64;
        let immhi = ((i >> 5) & 0x7ffff) as u64;
        let imm = super::sext((immhi << 2) | immlo, 21) as i64;
        let res = if sf { (pc & !0xfff).wrapping_add((imm << 12) as u64) } else { pc.wrapping_add(imm as u64) };
        self.a.mov_r_imm64(RAX, res);
        self.st_zr(rd, RAX, true);
        true
    }

    fn emit_addsub_imm(&mut self, i: u32) -> bool {
        let sf = i >> 31 == 1;
        let sub = (i >> 30) & 1 == 1;
        let s = (i >> 29) & 1 == 1;
        let rd = i & 31;
        let rn = (i >> 5) & 31;
        let mut imm = ((i >> 10) & 0xfff) as u64;
        if (i >> 22) & 1 == 1 {
            imm <<= 12;
        }
        // Rn=31 is always SP (even for CMP SP,#imm with S=1).
        self.ld_sp(RAX, rn);
        // x86 add/sub r/m64, imm32 sign-extends the immediate, so values in (0x7fff_ffff, 0xffff_ffff]
        // cannot be encoded as a 32-bit immediate (e.g. `add x, x, #0x80000000` would become -0x80000000).
        // Only use the 32-bit form when sf is false or the value fits in a positive i32.
        let fits_imm32 = if sf { imm <= 0x7fff_ffff } else { true };
        if fits_imm32 {
            if sub { self.a.sub_r_imm32(sf, RAX, imm as i32) } else { self.a.add_r_imm32(sf, RAX, imm as i32) }
        } else {
            self.a.mov_r_imm64(RCX, imm);
            if sub { self.a.sub_rr(sf, RAX, RCX) } else { self.a.add_rr(sf, RAX, RCX) }
        }
        if s {
            self.store_flags_arith(sub);
            self.st_zr(rd, RAX, sf);
        } else {
            self.st_sp(rd, RAX, sf);
        }
        true
    }

    fn emit_movewide(&mut self, i: u32) -> bool {
        let sf = i >> 31 == 1;
        let opc = (i >> 29) & 3;
        let hw = (i >> 21) & 3;
        let rd = i & 31;
        let sh = hw * 16;
        if !sf && hw > 1 {
            return false;
        }
        let imm = ((i >> 5) & 0xffff) as u64;
        match opc {
            0 => {
                let v = !(imm << sh);
                self.a.mov_r_imm64(RAX, if sf { v } else { v as u32 as u64 });
            }
            2 => {
                let v = imm << sh;
                self.a.mov_r_imm64(RAX, v);
            }
            3 => {
                // clear field then insert
                self.ld_zr(RAX, rd);
                self.a.mov_r_imm64(RCX, 0xffffu64 << sh);
                self.a.not_r(true, RCX);
                self.a.and_rr(true, RAX, RCX);
                self.a.mov_r_imm64(RCX, imm << sh);
                self.a.or_rr(true, RAX, RCX);
            }
            _ => return false,
        }
        self.st_zr(rd, RAX, sf);
        true
    }

    fn emit_logic_imm(&mut self, i: u32) -> bool {
        let sf = i >> 31 == 1;
        let opc = (i >> 29) & 3;
        let n = (i >> 22) & 1;
        let rd = i & 31;
        let rn = (i >> 5) & 31;
        if !sf && n == 1 {
            return false;
        }
        let Some((wmask, _)) = bitmasks_cached(n, (i >> 10) & 0x3f, (i >> 16) & 0x3f, true, if sf { 64 } else { 32 }) else {
            return false;
        };
        self.ld_zr(RAX, rn);
        self.a.mov_r_imm64(RCX, wmask);
        match opc {
            0 | 3 => self.a.and_rr(sf, RAX, RCX),
            1 => self.a.or_rr(sf, RAX, RCX),
            _ => self.a.xor_rr(sf, RAX, RCX),
        }
        if opc == 3 {
            self.a.test_rr(sf, RAX, RAX);
            self.store_flags_logic();
            self.st_zr(rd, RAX, sf);
        } else {
            self.st_sp(rd, RAX, sf);
        }
        true
    }

    fn emit_bitfield(&mut self, i: u32) -> bool {
        let sf = i >> 31 == 1;
        let opc = (i >> 29) & 3;
        let n = (i >> 22) & 1;
        let rd = i & 31;
        let rn = (i >> 5) & 31;
        let (immr, imms) = ((i >> 16) & 0x3f, (i >> 10) & 0x3f);
        let ds = if sf { 64 } else { 32 };
        if (sf as u32) != n || opc == 3 {
            return false;
        }
        // 32-bit forms require immr<32 and imms<32 (ARM ARM: otherwise UNDEFINED).
        if !sf && (immr >= 32 || imms >= 32) {
            return false;
        }
        let Some((wmask, tmask)) = bitmasks_cached(n, imms, immr, false, ds) else {
            return false;
        };
        // rot = ROR(src, immr); bits [s..0] of rotated source fill the field.
        self.ld_zr(R15, rn);
        if !sf {
            self.a.mov_rr(false, R15, R15);
        }
        let amt = (immr & if sf { 63 } else { 31 }) as u8;
        if amt != 0 {
            self.a.mov_r_imm32(false, RCX, amt as u32);
            self.a.mov_rr(true, RAX, R15);
            self.a.shift_cl(sf, 1, RAX); // ror by cl
        } else {
            self.a.mov_rr(true, RAX, R15);
        }
        // field = rot & wmask, then masked by tmask
        self.a.mov_r_imm64(RCX, wmask & tmask);
        self.a.and_rr(sf, RAX, RCX);
        match opc {
            2 => {
                // UBFM
                self.st_zr(rd, RAX, sf);
            }
            0 => {
                // SBFM: top bits from sign of src (=(orig_src >> imms) & 1)
                self.a.mov_r_imm32(false, RCX, (imms & if sf { 63 } else { 31 }) as u32);
                self.a.shift_cl(sf, 5, R15); // r14 = src >> imms (logical)
                self.a.mov_r_imm64(RCX, 1);
                self.a.and_rr(sf, R15, RCX);
                self.a.neg_r(sf, R15); // 0 or all-ones
                self.a.mov_r_imm64(RCX, !tmask);
                self.a.and_rr(sf, R15, RCX);
                self.a.or_rr(sf, RAX, R15);
                self.st_zr(rd, RAX, sf);
            }
            _ => {
                // BFM: bot = (dst & !wmask) | (rot & wmask); res = (dst & !tmask) | (bot & tmask).
                // RAX currently holds rot & (wmask & tmask); add the dst bits that fill the
                // tmask-selected positions outside wmask.
                self.ld_zr(RDX, rd);
                if !sf {
                    self.a.mov_rr(false, RDX, RDX);
                }
                self.a.mov_rr(true, RSI, RDX);
                self.a.mov_r_imm64(RCX, !wmask);
                self.a.and_rr(sf, RSI, RCX); // dst & !wmask
                self.a.mov_r_imm64(RCX, tmask);
                self.a.and_rr(sf, RSI, RCX); // (dst & !wmask) & tmask
                self.a.or_rr(sf, RAX, RSI); // bot & tmask
                self.a.mov_r_imm64(RCX, !tmask);
                self.a.and_rr(sf, RDX, RCX); // dst & !tmask
                self.a.or_rr(sf, RAX, RDX);
                self.st_zr(rd, RAX, sf);
            }
        }
        true
    }

    fn emit_extr(&mut self, i: u32) -> bool {
        let sf = i >> 31 == 1;
        let rm = (i >> 16) & 31;
        let rn = (i >> 5) & 31;
        let rd = i & 31;
        let lsb = (i >> 10) & 0x3f;
        self.ld_zr(R15, rn);
        self.ld_zr(RDI, rm);
        if !sf {
            self.a.mov_rr(false, R15, R15);
            self.a.mov_rr(false, RDI, RDI);
            // ((rn as u64) << 32 | rm) >> (lsb & 31)
            self.a.mov_r_imm32(false, RCX, lsb & 31);
            // build 64-bit: (rn << 32) | rm, then >> (lsb & 31)
            self.a.mov_rr(true, RAX, RDI);
            self.a.shl_r_imm(true, R15, 32);
            self.a.or_rr(true, RAX, R15);
            self.a.shift_cl(true, 5, RAX);
            self.st_zr(rd, RAX, false);
        } else {
            if lsb == 0 {
                // bits [63:0] of Rn:Rm = Rm
                self.st_zr(rd, RDI, true);
                return true;
            }
            // EXTR Rd, Rn, Rm, lsb = bits [lsb+64 : lsb] of the concatenation Rn:Rm
            //   = (Rn << (64 - lsb)) | (Rm >> lsb)
            self.a.mov_r_imm32(false, RCX, (64 - lsb) as u32);
            self.a.mov_rr(true, RAX, R15);
            self.a.shift_cl(true, 4, RAX); // rn << (64-lsb)
            self.a.mov_rr(true, RDX, RDI);
            self.a.mov_r_imm32(false, RCX, lsb as u32);
            self.a.shift_cl(true, 5, RDX); // rm >> lsb
            self.a.or_rr(true, RAX, RDX);
            self.st_zr(rd, RAX, true);
        }
        true
    }
}

impl Tr {
    /// Shift the 64/32-bit value in RSI by the amount in RCX (mod width) by `kind` (0 LSL,1 LSR,2 ASR,3 ROR).
    /// Shift the value in RAX by the amount in RSI (low bits), writing the result to RAX.
    /// `kind`: 0 LSL, 1 LSR, 2 ASR, 3 ROR.
    fn shift_rax_by_rsi(&mut self, sf: bool, kind: u32) {
        self.a.mov_rr(true, RCX, RSI);
        let m = if sf { 63 } else { 31 };
        self.a.and_r_imm32(false, RCX, m);
        match kind {
            0 => self.a.shift_cl(sf, 4, RAX),
            1 => self.a.shift_cl(sf, 5, RAX),
            2 => self.a.shift_cl(sf, 7, RAX),
            _ => self.a.shift_cl(sf, 1, RAX),
        }
    }

    fn emit_addsub_reg(&mut self, i: u32) -> bool {
        let sf = i >> 31 == 1;
        let sub = (i >> 30) & 1 == 1;
        let s = (i >> 29) & 1 == 1;
        let rd = i & 31;
        let rn = (i >> 5) & 31;
        let rm = (i >> 16) & 31;
        if (i >> 21) & 1 == 0 {
            // shifted register
            let sh = (i >> 22) & 3;
            if sh == 3 {
                return false;
            }
            let amt = (i >> 10) & 0x3f;
            self.ld_zr(RSI, rm);
            if amt != 0 {
                match (sh, sf) {
                    (0, true) => self.a.shl_r_imm(true, RSI, amt as u8),
                    (0, false) => self.a.shift_imm(false, 4, RSI, (amt & 31) as u8),
                    (1, true) => self.a.shr_r_imm(true, RSI, amt as u8),
                    (1, false) => self.a.shift_imm(false, 5, RSI, (amt & 31) as u8),
                    (2, true) => self.a.sar_r_imm(true, RSI, amt as u8),
                    (2, false) => self.a.shift_imm(false, 7, RSI, (amt & 31) as u8),
                    _ => return false,
                }
            }
            // rsi holds operand B (already 32-bit truncated by 32-bit shift/mov when !sf? we need mov rsi32,rsi32)
            if !sf {
                self.a.mov_rr(false, RSI, RSI);
            }
            self.ld_zr(RAX, rn);
            if sub { self.a.sub_rr(sf, RAX, RSI) } else { self.a.add_rr(sf, RAX, RSI) }
            if s {
                self.store_flags_arith(sub);
                self.st_zr(rd, RAX, sf);
            } else {
                self.st_zr(rd, RAX, sf);
            }
            return true;
        }
        // extended register (Rd/Rn SP semantics when !S)
        let opt = (i >> 13) & 7;
        if opt == 3 || opt == 7 {
            return false;
        }
        let amt = (i >> 10) & 7;
        self.ld_zr(RSI, rm);
        self.a.mov_rr(true, RCX, RSI);
        self.emit_extend_rcx(opt);
        // For 32-bit variants the extended value is truncated to 32 bits.
        if !sf {
            self.a.mov_rr(false, RCX, RCX);
        }
        self.a.mov_rr(true, RSI, RCX);
        if amt != 0 {
            self.a.shift_imm(sf, 4, RSI, amt as u8);
        }
        self.ld_sp(RAX, rn);
        if sub { self.a.sub_rr(sf, RAX, RSI) } else { self.a.add_rr(sf, RAX, RSI) }
        if s {
            self.store_flags_arith(sub);
            self.st_zr(rd, RAX, sf);
        } else {
            self.st_sp(rd, RAX, sf);
        }
        true
    }

    fn emit_logic_reg(&mut self, i: u32) -> bool {
        let sf = i >> 31 == 1;
        let opc = (i >> 29) & 3;
        let invert = (i >> 21) & 1 == 1;
        let rd = i & 31;
        let rn = (i >> 5) & 31;
        let rm = (i >> 16) & 31;
        let kind = (i >> 22) & 3;
        let amt = (i >> 10) & 0x3f;
        self.ld_zr(RSI, rm);
        if !sf {
            self.a.mov_rr(false, RSI, RSI);
        }
        if amt != 0 {
            let a = (amt & if sf { 63 } else { 31 }) as u8;
            let op = match kind {
                0 => 4,
                1 => 5,
                2 => 7,
                _ => 1,
            };
            self.a.shift_imm(sf, op, RSI, a);
        }
        if invert {
            self.a.not_r(sf, RSI);
        }
        self.ld_zr(RAX, rn);
        match opc {
            0 | 3 => self.a.and_rr(sf, RAX, RSI),
            1 => self.a.or_rr(sf, RAX, RSI),
            _ => self.a.xor_rr(sf, RAX, RSI),
        }
        if opc == 3 {
            self.a.test_rr(sf, RAX, RAX);
            self.store_flags_logic();
        }
        self.st_zr(rd, RAX, sf);
        true
    }

    fn emit_adcsbc(&mut self, i: u32) -> bool {
        let sf = i >> 31 == 1;
        let sub = (i >> 30) & 1 == 1;
        let s = (i >> 29) & 1 == 1;
        let rd = i & 31;
        let rn = (i >> 5) & 31;
        let rm = (i >> 16) & 31;
        self.ld_zr(RAX, rn);
        self.ld_zr(RSI, rm);
        if !sf {
            self.a.mov_rr(false, RAX, RAX);
            self.a.mov_rr(false, RSI, RSI);
        }
        // ARM ADC: a + b + C -> x86 adc with CF=C.
        // ARM SBC: a - b - (1-C) -> x86 sbb with CF=(1-C) and the original b.
        self.a.movzx8_r_mem(RCX, RBX, O_C as i32);
        if sub {
            self.a.xor_r_imm32(false, RCX, 1);
        }
        self.a.bt_r_imm(false, RCX, 0);
        if sub {
            self.a.sbb_rr(sf, RAX, RSI);
        } else {
            self.a.adc_rr(sf, RAX, RSI);
        }
        if s {
            // adc/sbb leave CF as the ARM carry out; for sub this is the inverted borrow, so
            // store C = !CF for sub, C = CF for add.
            self.store_flags_arith(sub);
            self.st_zr(rd, RAX, sf);
        } else {
            self.st_zr(rd, RAX, sf);
        }
        true
    }

    fn emit_ccmp(&mut self, i: u32) -> bool {
        let sf = i >> 31 == 1;
        let sub = (i >> 30) & 1 == 1;
        let rn = (i >> 5) & 31;
        let rm = (i >> 16) & 31;
        let cond = (i >> 12) & 0xf;
        let imm = (i >> 11) & 1 == 1;
        let nzcv = i & 0xf;
        // If cond holds: do the compare; else set flags from nzcv.
        self.emit_cond(cond);
        self.a.test_rr(false, RAX, RAX);
        let j_false = self.a.jcc(CC_E);
        self.ld_zr(RAX, rn);
        if imm {
            self.a.mov_r_imm32(false, RSI, rm);
        } else {
            self.ld_zr(RSI, rm);
        }
        if !sf {
            self.a.mov_rr(false, RAX, RAX);
            self.a.mov_rr(false, RSI, RSI);
        }
        if sub {
            self.a.cmp_rr(sf, RAX, RSI);
            self.store_flags_arith(true);
        } else {
            self.a.add_rr(sf, RAX, RSI);
            self.store_flags_arith(false);
        }
        let j_done = self.a.jmp();
        let here = self.a.buf.len();
        self.a.patch_rel32(j_false, here);
        self.a.mov_mem8_imm(RBX, O_N as i32, ((nzcv >> 3) & 1) as u8);
        self.a.mov_mem8_imm(RBX, O_Z as i32, ((nzcv >> 2) & 1) as u8);
        self.a.mov_mem8_imm(RBX, O_C as i32, ((nzcv >> 1) & 1) as u8);
        self.a.mov_mem8_imm(RBX, O_V as i32, (nzcv & 1) as u8);
        let end = self.a.buf.len();
        self.a.patch_rel32(j_done, end);
        true
    }

    fn emit_csel(&mut self, i: u32) -> bool {
        let sf = i >> 31 == 1;
        let op = (i >> 30) & 1;
        let o2 = (i >> 10) & 1;
        let rd = i & 31;
        let rn = (i >> 5) & 31;
        let rm = (i >> 16) & 31;
        let cond = (i >> 12) & 0xf;
        self.emit_cond(cond);
        self.a.test_rr(false, RAX, RAX);
        // RAX = result; default = rn; if false compute rm variant.
        self.ld_zr(RAX, rn);
        if !sf {
            self.a.mov_rr(false, RAX, RAX);
        }
        let j_false = self.a.jcc(CC_E);
        let j_done = self.a.jmp();
        let here = self.a.buf.len();
        self.a.patch_rel32(j_false, here);
        self.ld_zr(RSI, rm);
        if !sf {
            self.a.mov_rr(false, RSI, RSI);
        }
        match (op, o2) {
            (0, 0) => self.a.mov_rr(sf, RAX, RSI),
            (0, _) => {
                self.a.mov_rr(sf, RAX, RSI);
                self.a.add_r_imm32(sf, RAX, 1);
            }
            (_, 0) => {
                self.a.not_r(sf, RSI);
                self.a.mov_rr(sf, RAX, RSI);
            }
            _ => {
                self.a.neg_r(sf, RSI);
                self.a.mov_rr(sf, RAX, RSI);
            }
        }
        let end = self.a.buf.len();
        self.a.patch_rel32(j_done, end);
        self.st_zr(rd, RAX, sf);
        true
    }

    fn emit_div_shift(&mut self, i: u32) -> bool {
        let sf = i >> 31 == 1;
        let opcode = (i >> 10) & 0x3f;
        let op1 = (i >> 30) & 1;
        let rd = i & 31;
        let rn = (i >> 5) & 31;
        let rm = (i >> 16) & 31;
        let a = {
            self.ld_zr(RAX, rn);
            self.ld_zr(RSI, rm);
            if !sf {
                self.a.mov_rr(false, RAX, RAX);
                self.a.mov_rr(false, RSI, RSI);
            }
            (RAX, RSI)
        };
        let _ = a;
        if op1 == 0 {
            match opcode {
                2 => {
                    // UDIV: if divisor 0 -> 0 ; x86 #DE on divide by zero, so guard.
                    self.a.test_rr(sf, RSI, RSI);
                    let j_zero = self.a.jcc(CC_E);
                    self.a.mov_r_imm32(false, RDX, 0);
                    self.a.div(sf, RSI); // RAX = quotient
                    let j_done = self.a.jmp();
                    let here = self.a.buf.len();
                    self.a.patch_rel32(j_zero, here);
                    self.a.mov_r_imm32(false, RAX, 0);
                    let end = self.a.buf.len();
                    self.a.patch_rel32(j_done, end);
                    self.st_zr(rd, RAX, sf);
                    return true;
                }
                3 => {
                    // SDIV: divisor 0 -> 0; INT_MIN / -1 -> INT_MIN (x86 traps).
                    self.a.test_rr(sf, RSI, RSI);
                    let j_zero = self.a.jcc(CC_E);
                    // INT_MIN check: rn == 1<<(bits-1) && rm == -1
                    self.a.cmp_r_imm32(sf, RSI, -1);
                    let j_notm1 = self.a.jcc(CC_NE);
                    // compare rn with INT_MIN
                    if sf {
                        self.a.mov_r_imm64(RDX, 0x8000_0000_0000_0000);
                    } else {
                        self.a.mov_r_imm32(false, RDX, 0x8000_0000);
                    }
                    self.a.cmp_rr(sf, RAX, RDX);
                    let j_min = self.a.jcc(CC_E);
                    let here = self.a.buf.len();
                    self.a.patch_rel32(j_notm1, here);
                    if sf { self.a.cqo() } else { self.a.cdq() }
                    self.a.idiv(sf, RSI);
                    let j_done = self.a.jmp();
                    let here = self.a.buf.len();
                    self.a.patch_rel32(j_zero, here);
                    self.a.patch_rel32(j_min, here);
                    self.a.mov_r_imm32(false, RAX, 0);
                    let here = self.a.buf.len();
                    self.a.patch_rel32(j_done, here);
                    self.st_zr(rd, RAX, sf);
                    return true;
                }
                8..=11 => {
                    let kind = opcode - 8;
                    self.shift_rax_by_rsi(sf, kind);
                    self.st_zr(rd, RAX, sf);
                    return true;
                }
                _ => return false,
            }
        }
        // op1 == 1: RBIT/REV/CLZ etc.
        match (opcode, sf) {
            (0, _) => {
                // RBIT: bit-reverse via table-free loop is too big; leave to interpreter.
                return false;
            }
            (1, _) => {
                // REV16
                if sf {
                    // swap bytes within each halfword: ((a & 0x00ff00ff00ff00ff) << 8) | ((a >> 8) & ...)
                    self.a.mov_r_imm64(RDX, 0x00ff_00ff_00ff_00ff);
                    self.a.mov_rr(true, RCX, RAX);
                    self.a.and_rr(true, RCX, RDX);
                    self.a.shl_r_imm(true, RCX, 8);
                    self.a.shr_r_imm(true, RAX, 8);
                    self.a.and_rr(true, RAX, RDX);
                    self.a.or_rr(true, RAX, RCX);
                } else {
                    self.a.mov_r_imm32(false, RDX, 0x00ff_00ff);
                    self.a.mov_rr(false, RCX, RAX);
                    self.a.and_rr(false, RCX, RDX);
                    self.a.shift_imm(false, 4, RCX, 8);
                    self.a.shift_imm(false, 5, RAX, 8);
                    self.a.and_rr(false, RAX, RDX);
                    self.a.or_rr(false, RAX, RCX);
                }
                self.st_zr(rd, RAX, sf);
                return true;
            }
            (2, false) | (3, true) => {
                // REV (32-bit) / REV (64-bit)
                self.a.bswap(sf, RAX);
                self.st_zr(rd, RAX, sf);
                return true;
            }
            (4, _) => {
                // CLZ
                if sf {
                    self.a.mov_r_imm64(RDX, 64);
                    self.a.test_rr(true, RAX, RAX);
                    let jz = self.a.jcc(CC_E);
                    self.a.mov_rr(true, RCX, RAX);
                    self.a.bsr_rr(true, RCX, RCX);
                    self.a.mov_r_imm32(false, RDX, 63);
                    self.a.sub_rr(false, RDX, RCX);
                    let end = self.a.buf.len();
                    self.a.patch_rel32(jz, end);
                } else {
                    self.a.mov_r_imm32(false, RDX, 32);
                    self.a.test_rr(false, RAX, RAX);
                    let jz = self.a.jcc(CC_E);
                    self.a.mov_rr(false, RCX, RAX);
                    self.a.bsr_rr(false, RCX, RCX);
                    self.a.mov_r_imm32(false, RDX, 31);
                    self.a.sub_rr(false, RDX, RCX);
                    let end = self.a.buf.len();
                    self.a.patch_rel32(jz, end);
                }
                self.st_zr(rd, RDX, sf);
                return true;
            }
            _ => return false,
        }
    }

    fn emit_madd(&mut self, i: u32) -> bool {
        let sf = i >> 31 == 1;
        let o0 = (i >> 15) & 1;
        let rd = i & 31;
        let rn = (i >> 5) & 31;
        let rm = (i >> 16) & 31;
        let ra = (i >> 10) & 31;
        let kind = (i >> 21) & 7;
        self.ld_zr(RAX, rn);
        self.ld_zr(RSI, rm);
        if !sf {
            self.a.mov_rr(false, RAX, RAX);
            self.a.mov_rr(false, RSI, RSI);
        }
        match kind {
            0 => {
                if !sf {
                    // 32-bit multiply: compute in 64-bit and truncate (0xffffffff * 0xffffffff must
                    // wrap to the low 32 bits, not the sign-extended imm32 of imul r32,r32).
                    self.a.mov_rr(true, RAX, RAX);
                    self.a.mov_rr(true, RSI, RSI);
                    self.a.imul_rr(true, RAX, RSI);
                    self.a.mov_rr(false, RAX, RAX);
                } else {
                    self.a.imul_rr(true, RAX, RSI);
                }
            }
            1 if sf => {
                // SMADDL / SMSUBL: sign-extend w* w* -> 64, add/sub x
                self.a.movsx32_rr(RSI, RSI);
                self.a.movsx32_rr(RAX, RAX);
                self.a.imul_rr(true, RAX, RSI);
            }
            5 if sf => {
                // UMADDL / UMSUBL
                self.a.mov_rr(false, RAX, RAX);
                self.a.mov_rr(false, RSI, RSI);
                self.a.imul_rr(true, RAX, RSI);
            }
            _ => return false,
        }
        if kind == 0 && !sf {
            self.a.mov_rr(false, RAX, RAX);
        }
        if ra != 31 {
            // MSUB/MSUBL: Ra - Rn*Rm (the accumulator is subtracted FROM), MADD: Ra + Rn*Rm.
            self.ld_zr(RSI, ra);
            if o0 == 0 {
                self.a.add_rr(sf, RAX, RSI);
            } else {
                self.a.mov_rr(sf, RDX, RSI);
                self.a.sub_rr(sf, RDX, RAX);
                self.a.mov_rr(sf, RAX, RDX);
            }
        } else if o0 == 1 {
            self.a.neg_r(sf, RAX);
        }
        if !sf {
            self.a.mov_rr(false, RAX, RAX);
        }
        self.st_zr(rd, RAX, sf);
        true
    }
}

impl Tr {
    /// Conditional branch: taken jumps to an in-block label (backward/forward to a translated
    /// instruction) or out of the block via EXIT_GOTO; not-taken falls through (rbp = next).
    /// Emit a conditional branch to `target` taken when ARM `cond` holds, returning the list of
    /// patch sites (rel32) that must jump to the taken path. Clobbers rax/rcx.
    fn jcc_arm(&mut self, cond: u32) -> Vec<usize> {
        // inverted condition number -> we emit "jump to taken" when cond true.
        let mut out = Vec::new();
        match cond {
            0 | 1 => {
                // EQ: Z; NE: !Z
                self.a.cmp_mem8_imm(RBX, O_Z as i32, 0);
                out.push(self.a.jcc(if cond == 0 { CC_NE } else { CC_E }));
            }
            2 | 3 => {
                // CS: C; CC: !C
                self.a.cmp_mem8_imm(RBX, O_C as i32, 0);
                out.push(self.a.jcc(if cond == 2 { CC_NE } else { CC_E }));
            }
            4 | 5 => {
                // MI: N; PL: !N
                self.a.cmp_mem8_imm(RBX, O_N as i32, 0);
                out.push(self.a.jcc(if cond == 4 { CC_NE } else { CC_E }));
            }
            6 | 7 => {
                // VS: V; VC: !V
                self.a.cmp_mem8_imm(RBX, O_V as i32, 0);
                out.push(self.a.jcc(if cond == 6 { CC_NE } else { CC_E }));
            }
            8 | 9 => {
                // HI: C && !Z ; LS: !(C && !Z)
                self.a.movzx8_r_mem(RAX, RBX, O_C as i32);
                self.a.movzx8_r_mem(RCX, RBX, O_Z as i32);
                self.a.xor_r_imm32(false, RCX, 1);
                self.a.and_rr(false, RAX, RCX);
                self.a.test_rr(false, RAX, RAX);
                out.push(self.a.jcc(if cond == 8 { CC_NE } else { CC_E }));
            }
            10 | 11 => {
                // GE: N == V ; LT: N != V
                self.a.movzx8_r_mem(RAX, RBX, O_N as i32);
                self.a.movzx8_r_mem(RCX, RBX, O_V as i32);
                self.a.xor_rr(false, RAX, RCX);
                self.a.test_rr(false, RAX, RAX);
                out.push(self.a.jcc(if cond == 10 { CC_E } else { CC_NE }));
            }
            12 | 13 => {
                // GT: Z==0 && N==V ; LE: !GT
                self.a.movzx8_r_mem(RAX, RBX, O_N as i32);
                self.a.movzx8_r_mem(RCX, RBX, O_V as i32);
                self.a.xor_rr(false, RAX, RCX);
                self.a.movzx8_r_mem(RCX, RBX, O_Z as i32);
                self.a.or_rr(false, RAX, RCX);
                self.a.test_rr(false, RAX, RAX);
                out.push(self.a.jcc(if cond == 12 { CC_E } else { CC_NE }));
            }
            14 | 15 => {
                // AL / NV both mean "always" in A64 conditional branches.
                let j = self.a.jmp();
                out.push(j);
            }
            _ => {}
        }
        out
    }

    fn emit_branch_cond(&mut self, cond: u32, target: u64, next: u64, pc: u64) {
        let in_block = (target & !0xfff) == (self.pc0 & !0xfff);
        if cond == 14 || cond == 15 {
            // b.al / b.nv: unconditional
            self.a.mov_r_imm64(RBP, target);
            self.jmp_goto();
            return;
        }
        let taken = self.jcc_arm(cond);
        // Not-taken path: if target is in this block page, continue in block only if the next
        // instruction belongs to this translation; we conservatively exit through the goto stub.
        self.a.mov_r_imm64(RBP, next);
        self.jmp_goto();
        let here = self.a.buf.len();
        for j in taken {
            self.a.patch_rel32(j, here);
        }
        if target == self.pc0 {
            // Tight loop back to the block entry (budget check is skipped only for the
            // instruction counter; the loop head re-checks the budget).
            self.jmp_label(target);
        } else {
            self.a.mov_r_imm64(RBP, target);
            self.jmp_goto();
        }
        let _ = (in_block, pc);
    }

    fn emit_branch_imm(&mut self, i: u32, pc: u64, link: bool) {
        let next = pc.wrapping_add(4);
        if link {
            self.a.mov_r_imm64(RAX, next);
            self.a.mov_mem_r(true, RBX, (O_X + 30 * 8) as i32, RAX);
        }
        let t = pc.wrapping_add(super::sext((i & 0x03ff_ffff) as u64, 26) << 2);
        self.a.mov_r_imm64(RBP, t);
        self.jmp_goto();
    }

    /// End a block at an unconditional transfer whose target is already in RBP.
    fn end_with_goto(&mut self) {
        self.jmp_goto();
    }

    fn emit_indirect(&mut self, i: u32, pc: u64) {
        let rn = (i >> 5) & 31;
        let next = pc.wrapping_add(4);
        if i & 0xffff_fc1f == 0xd63f_0000 {
            // BLR
            self.a.mov_r_imm64(RAX, next);
            self.a.mov_mem_r(true, RBX, (O_X + 30 * 8) as i32, RAX);
        }
        self.ld_zr(RAX, rn);
        self.a.mov_rr(true, RBP, RAX);
        self.jmp_goto();
    }
}

fn off_unused() -> u64 {
    0
}

impl Tr {
    /// Translates one instruction word at `pc`; returns false if unsupported (no code emitted).
    fn emit_one(&mut self, i: u32, pc: u64) -> bool {
        let start_len = self.a.buf.len();
        let sf = i >> 31 == 1;
        let rd = i & 31;
        let class = (i >> 25) & 0xf;
        let ok = if class >> 1 == 0b100 {
            if (i >> 23) & 0x3f == 0b100101 {
                self.emit_movewide(i)
            } else if (i >> 24) & 0x1f == 0b10001 {
                self.emit_addsub_imm(i)
            } else if (i >> 24) & 0x1f == 0b10000 {
                self.emit_adr(i, pc)
            } else if (i >> 23) & 0x3f == 0b100100 {
                self.emit_logic_imm(i)
            } else if (i >> 23) & 0x3f == 0b100110 {
                self.emit_bitfield(i)
            } else if (i >> 23) & 0x3f == 0b100111 {
                // EXTR: bits 30:29 = 00, N = sf, bit 21 = 0, o0 = 0, and 32-bit lsb<32.
                if (i >> 29) & 3 != 0
                    || (i >> 22) & 1 != (i >> 31)
                    || (i >> 21) & 1 != 0
                    || ((i >> 31) == 0 && ((i >> 10) & 0x3f) >= 32)
                {
                    false
                } else {
                    self.emit_extr(i)
                }
            } else {
                false
            }
        } else if class >> 1 == 0b101 {
            if i >> 26 == 0b000101 || i >> 26 == 0b100101 {
                self.emit_branch_imm(i, pc, i >> 31 == 1);
                true
            } else if i >> 24 == 0x54 && i & 0x10 == 0 {
                let t = pc.wrapping_add(super::sext(((i >> 5) & 0x7ffff) as u64, 19) << 2);
                self.emit_branch_cond(i & 0xf, t, pc.wrapping_add(4), pc);
                true
            } else if (i >> 25) & 0x3f == 0b011010 {
                // CBZ / CBNZ
                let nz = (i >> 24) & 1 == 1;
                self.ld_zr(RAX, rd);
                if !sf {
                    self.a.mov_rr(false, RAX, RAX);
                }
                self.a.test_rr(sf, RAX, RAX);
                let cc = if nz { CC_NE } else { CC_E };
                let j_not = self.a.jcc(if nz { CC_E } else { CC_NE });
                let t = pc.wrapping_add(super::sext(((i >> 5) & 0x7ffff) as u64, 19) << 2);
                let in_block = (t & !0xfff) == (self.pc0 & !0xfff) && t < pc;
                self.a.mov_r_imm64(RBP, t);
                if in_block {
                    let j = self.a.jmp();
                    self.branch_fixups.push((j, t));
                } else {
                    self.jmp_goto();
                }
                let here = self.a.buf.len();
                self.a.patch_rel32(j_not, here);
                self.a.mov_r_imm64(RBP, pc.wrapping_add(4));
                self.jmp_goto();
                let _ = cc;
                true
            } else if (i >> 25) & 0x3f == 0b011011 {
                // TBZ / TBNZ
                let nz = (i >> 24) & 1 == 1;
                let bit = ((i >> 31) << 5) | ((i >> 19) & 0x1f);
                self.ld_zr(RAX, rd);
                self.a.bt_r_imm(true, RAX, bit as u8);
                let j_cond = self.a.jcc(if nz { CC_B } else { CC_AE });
                self.a.mov_r_imm64(RBP, pc.wrapping_add(4));
                self.jmp_goto();
                let here = self.a.buf.len();
                self.a.patch_rel32(j_cond, here);
                let t = pc.wrapping_add(super::sext(((i >> 5) & 0x3fff) as u64, 14) << 2);
                self.a.mov_r_imm64(RBP, t);
                let in_block = (t & !0xfff) == (self.pc0 & !0xfff) && t < pc;
                if in_block {
                    let j = self.a.jmp();
                    self.branch_fixups.push((j, t));
                } else {
                    self.jmp_goto();
                }
                let _ = here;
                true
            } else if matches!(i & 0xffff_fc1f, 0xd61f_0000 | 0xd63f_0000 | 0xd65f_0000) {
                self.emit_indirect(i, pc);
                true
            } else if i == 0xd69f_03e0 {
                false // ERET -> interpreter
            } else if i & 0xffff_f0ff == 0xd503_305f {
                true // CLREX: exclusives run in the interpreter, so this is a no-op here
            } else if i == 0xd503_20df || i == 0xd503_205f || i == 0xd503_203f {
                false // WFI / WFE / YIELD: interpreter parks/yields
            } else if i & 0xfffff01f == 0xd503201f || i & 0xfffff01f == 0xd503301f {
                true // NOP / hints / barriers
            } else if i & 0xffff_f0ff == 0xd503_305f {
                true // CLREX: exclusives run in the interpreter, so this is a no-op here
            } else if i & 0xfffff01f == 0xd503201f || i & 0xfffff01f == 0xd503301f {
                true // NOP / hints / barriers
            } else if i & 0xfff8f01f == 0xd500401f || i & 0xfff8_0000 == 0xd508_0000 || i & 0xffd0_0000 == 0xd510_0000 {
                false // MSR imm, SYS, MRS/MSR: interpreter
            } else if i & 0xffe0_001f == 0xd440_0000 || i & 0xffe0_001f == 0xd420_0000 || i & 0xffe0_001f == 0xd400_0001 || i & 0xffe0_001f == 0xd400_0002 || i & 0xffe0_001f == 0xd400_0003 {
                false // HLT/BRK/SVC/HVC/SMC: interpreter
            } else {
                false
            }
        } else if class & 0b0101 == 0b0100 {
            if i & 0x3f20_0c00 == 0x3820_0000 {
                // LSE atomic (LDADD/LDSET/SWP/CAS/...): must run in the interpreter. Treating
                // these as plain LDR/STR (as the old combined test did) broke atomic RMW:
                // e.g. `ldsetab w9, w8, [x8]` (set a lock bit) would only load and never set
                // the bit, leaving Windows spinning forever in the Mi PFN/share-count loops
                // (0x14040d9d0 `tbnz x8,#0x3f`).
                false
            } else if i & 0x3a00_0000 == 0x3800_0000 {
                // LDR/STR family (integer only; FP/SIMD goes to interpreter)
                let fp = (i >> 26) & 1 == 1;
                if fp {
                    false
                } else if (i >> 24) & 1 == 1 {
                    self.emit_ldst_unsigned_imm(i)
                } else if (i >> 21) & 1 == 0 {
                    self.emit_ldst_imm9(i)
                } else if (i >> 10) & 3 == 2 {
                    self.emit_ldst_reg(i)
                } else {
                    false
                }
            } else if i & 0x3f00_0000 == 0x0800_0000 {
                false // exclusives/atomics -> interpreter
            } else if i & 0x3e00_0000 == 0x2800_0000 {
                let load = (i >> 22) & 1 == 1;
                // Pair load writing the base register is defined to use the old base for both
                // accesses; our translator re-reads rn for element 2, so reject that case.
                let rn = (i >> 5) & 31;
                if load && (i & 31 == rn || (i >> 10) & 31 == rn) {
                    false
                } else {
                    self.emit_pair(i)
                }
            } else if i & 0x3f00_0000 == 0x1800_0000 {
                self.emit_ldr_literal(i, pc)
            } else {
                false
            }
        } else if class & 7 == 0b101 {
            if (i >> 24) & 0x1f == 0b01011 {
                self.emit_addsub_reg(i)
            } else if (i >> 24) & 0x1f == 0b01010 {
                self.emit_logic_reg(i)
            } else if (i >> 21) & 0xff == 0b11010000 {
                self.emit_adcsbc(i)
            } else if (i >> 21) & 0xff == 0b11010010 && (i >> 29) & 1 == 1 {
                self.emit_ccmp(i)
            } else if (i >> 21) & 0xff == 0b11010100 && (i >> 29) & 1 == 0 {
                self.emit_csel(i)
            } else if (i >> 21) & 0xff == 0b11010110 && (i >> 29) & 1 == 0 {
                self.emit_div_shift(i)
            } else if (i >> 24) & 0x1f == 0b11011 {
                self.emit_madd(i)
            } else {
                false
            }
        } else {
            false
        };
        if !ok {
            self.a.buf.truncate(start_len);
        }
        ok
    }
}

impl Tr {
    fn finish(mut self) -> BlockBuild {
        // Interpreter-exit stub: cpu.pc = rbp; exit_code = EXIT_INTERP.
        // The budget/counter were decremented/incremented before the instruction was emitted, but
        // a mem_addr slow-path exit happens before any guest state changed: undo both so the
        // interpreter executes this instruction and the caller counts it exactly once.
        let interp = self.a.buf.len();
        self.a.dec_r(true, R14);
        self.a.inc_r(true, R12);
        self.a.mov_mem_r(true, RBX, O_PC as i32, RBP);
        self.a.mov_mem_r_imm32(true, R13, off_ctx_exit() as i32, EXIT_INTERP as i32);
        let j = self.a.jmp();
        let finish_jumps = vec![j];
        // Goto stub: cpu.pc = rbp; exit_code = EXIT_GOTO.
        let goto = self.a.buf.len();
        self.a.mov_mem_r(true, RBX, O_PC as i32, RBP);
        self.a.mov_mem_r_imm32(true, R13, off_ctx_exit() as i32, EXIT_GOTO as i32);
        let j = self.a.jmp();
        let mut epilogue_jumps = finish_jumps;
        epilogue_jumps.push(j);
        // Batch stub: cpu.pc = rbp; exit_code = EXIT_BATCH.
        let batch = self.a.buf.len();
        self.a.mov_mem_r(true, RBX, O_PC as i32, RBP);
        self.a.mov_mem_r_imm32(true, R13, off_ctx_exit() as i32, EXIT_BATCH as i32);
        let j = self.a.jmp();
        epilogue_jumps.push(j);
        let epi = self.a.buf.len();
        // Epilogue: budget -= r14; ctx.insns += r14; restore; ret.
        // r12 holds remaining budget (decremented per instruction).
        self.a.mov_mem_r(true, R13, off_ctx_budget() as i32, R12);
        self.a.mov_r_mem(true, RAX, R13, off_ctx_insns() as i32);
        self.a.add_rr(true, RAX, R14);
        self.a.mov_mem_r(true, R13, off_ctx_insns() as i32, RAX);
        self.a.add_rsp(8);
        for r in [RBX, RBP, R12, R13, R14, R15].iter().rev() {
            self.a.pop(*r);
        }
        self.a.ret();
        for j in &self.interp_jumps {
            self.a.patch_rel32(*j, interp);
        }
        for j in &self.goto_jumps {
            self.a.patch_rel32(*j, goto);
        }
        for j in &self.batch_jumps {
            self.a.patch_rel32(*j, batch);
        }
        for j in epilogue_jumps {
            self.a.patch_rel32(j, epi);
        }
        for (j, target) in &self.branch_fixups {
            let Some(&(_, off)) = self.labels.iter().find(|(p, _)| p == target) else {
                // Unresolved in-block jump: leave pointing at the goto stub (never expected).
                self.a.patch_rel32(*j, goto);
                continue;
            };
            self.a.patch_rel32(*j, off);
        }
        BlockBuild { code: self.a.buf, ninstr: self.labels.len() as u32, ppage: 0 }
    }
}

/// Translate the block starting at `pc` (first instruction word `first`). Returns `None` when
/// even the first instruction cannot be translated (the caller runs the interpreter then).
pub fn translate_block(code_words: &[(u64, u32)], el: u32) -> Option<BlockBuild> {
    let &(pc0, _) = code_words.first()?;
    let mut t = Tr::new(pc0, el);
    let mut n = 0usize;
    for &(pc, w) in code_words.iter().take(MAX_BLOCK) {
        // Label at the start of the instruction (before its budget check).
        let lbl = t.a.buf.len();
        t.labels.push((pc, lbl));
        t.cur_pc = pc;
        // Budget is kept as a deadline in r12 (set in the prologue): exit when r14 == deadline.
        // Budget: r12 holds remaining instructions; when 0, exit_batch with rbp = pc.
        t.a.test_rr(true, R12, R12);
        let skip = t.a.jcc(CC_NE);
        t.a.mov_r_imm64(RBP, pc);
        let j_batch = t.a.jmp();
        t.batch_jumps.push(j_batch);
        let here = t.a.buf.len();
        t.a.patch_rel32(skip, here);
        t.a.dec_r(true, R12);
        t.a.inc_r(true, R14);
        if !t.emit_one(w, pc) {
            // Roll back this instruction's label and prologue bytes.
            t.labels.pop();
            t.batch_jumps.pop();
            t.a.buf.truncate(lbl);
            break;
        }
        n += 1;
        if is_block_end(w) {
            break;
        }
    }
    if n == 0 {
        return None;
    }
    // Fallthrough: the next instruction is not in this block; exit via goto stub with
    // rbp = pc of next instruction (set by the last emitted instruction or here).
    let last_pc = t.labels.last().unwrap().0;
    if !is_block_end(code_words[n - 1].1) {
        // emit fallthrough pc
        t.a.mov_r_imm64(RBP, last_pc.wrapping_add(4));
        t.jmp_goto();
    }
    Some(t.finish())
}

pub fn is_block_end_ext(i: u32) -> bool {
    is_block_end(i)
}

fn is_block_end(i: u32) -> bool {
    let class = (i >> 25) & 0xf;
    if class >> 1 == 0b101 {
        if i >> 26 == 0b000101 || i >> 26 == 0b100101 {
            return true;
        }
        if matches!(i & 0xffff_fc1f, 0xd61f_0000 | 0xd63f_0000 | 0xd65f_0000) {
            return true;
        }
    }
    false
}
