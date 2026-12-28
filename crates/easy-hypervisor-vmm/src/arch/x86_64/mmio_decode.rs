//! x86-64 instruction decoding for MMIO exits on backends that report the faulting GPA but not the
//! decoded access (HVF; WHPX has its own copy behind `cfg(windows)`).
//!
//! A backend without hardware instruction emulation sees an EPT/MMIO fault with the guest-physical
//! address and the instruction bytes at RIP. This module decodes the subset of x86-64 instructions
//! the VMM device model needs: MOV loads/stores, MOVZX/MOVSX, MOV r/m,imm, ALU read-modify-write
//! ops (ADD/OR/ADC/SBB/AND/SUB/XOR/CMP/TEST/NOT/NEG/INC/DEC), and REP MOVS. Anything else returns
//! `None` so the caller can report an unsupported instruction instead of guessing.
//!
//! Pure functions over a byte slice: unit-tested on any host, no hypervisor required.

/// ALU operation for a memory-operand instruction.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AluOp {
    Add,
    Or,
    Adc,
    Sbb,
    And,
    Sub,
    Xor,
    Cmp,
    Not,
    Neg,
    Inc,
    Dec,
}

/// Right-hand operand of an ALU memory instruction.
#[derive(Clone, Copy, Debug)]
pub enum AluRhs {
    Imm(u64),
    Reg(u8),
    Mem,
}

/// Destination of an ALU memory instruction.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AluDst {
    Flags,
    Reg(u8),
    Mem,
}

/// Decoded MMIO access shape.
#[derive(Clone, Copy, Debug)]
pub enum MmioKind {
    /// `MOV r, r/m`: read `size` bytes into GPR `reg`.
    Read { reg: u8, size: u8 },
    /// `MOVZX r, r/m`: zero-extend `size` bytes into GPR `reg`.
    ReadZx { reg: u8, size: u8, dst: u8 },
    /// `MOVSX r, r/m`: sign-extend `size` bytes into GPR `reg`.
    ReadSx { reg: u8, size: u8, dst: u8 },
    /// `MOV r/m, r` or `MOV r/m, imm`: write `size` bytes from GPR `reg` or `imm`.
    Write { reg: u8, size: u8, imm: Option<i64> },
    /// `REP MOVS`: the memory operand is the source (DS:RSI) or destination (ES:RDI).
    Movs { size: u8 },
    /// ALU read-modify-write (or read-only for CMP/TEST) with a memory operand.
    Alu {
        op: AluOp,
        size: u8,
        lhs_mem: bool,
        lhs_reg: Option<u8>,
        rhs: AluRhs,
        dst: AluDst,
        is_test: bool,
    },
}

#[derive(Clone, Copy, Debug)]
pub struct MmioDecode {
    pub kind: MmioKind,
    pub len: u8,
}

fn alu_of(n: u8) -> Option<AluOp> {
    Some(match n {
        0 => AluOp::Add,
        1 => AluOp::Or,
        2 => AluOp::Adc,
        3 => AluOp::Sbb,
        4 => AluOp::And,
        5 => AluOp::Sub,
        6 => AluOp::Xor,
        7 => AluOp::Cmp,
        _ => return None,
    })
}

/// Extra bytes after the ModRM byte: SIB (if rm==4), displacement (mod==1 => 1 byte, mod==2 =>
/// 4 bytes, mod==0 with rm==5 => 4 bytes; mod==0 with SIB and base==5 => 4 bytes).
pub fn modrm_tail_len(modrm: u8, sib: u8) -> Option<usize> {
    let mod_bits = (modrm >> 6) & 3;
    let rm = modrm & 7;
    if mod_bits == 3 {
        return Some(0);
    }
    let mut n = 0usize;
    let mut base = rm;
    if rm == 4 {
        n += 1;
        base = sib & 7;
    }
    match mod_bits {
        0 => {
            if base == 5 {
                n += 4;
            }
        }
        1 => n += 1,
        2 => n += 4,
        _ => return None,
    }
    Some(n)
}

/// Decode the instruction at the start of `bytes`. Returns `None` when the instruction is not one of
/// the supported memory-operand forms or the buffer is too short.
pub fn decode(bytes: &[u8]) -> Option<MmioDecode> {
    let mut i = 0usize;
    let mut rex: u8 = 0;
    let mut p66 = false;
    while i < bytes.len() {
        match bytes[i] {
            0x66 => {
                p66 = true;
                i += 1;
            }
            0x67 | 0xf0 | 0xf2 | 0xf3 | 0x2e | 0x36 | 0x3e | 0x26 | 0x64 | 0x65 => {
                i += 1;
            }
            0x40..=0x4f => {
                rex = bytes[i];
                i += 1;
            }
            _ => break,
        }
    }
    if i >= bytes.len() {
        return None;
    }
    let op = bytes[i];
    i += 1;
    let rex_w = rex & 0x08 != 0;
    let op_size = |default: u8| -> u8 {
        if rex_w {
            8
        } else if p66 {
            2
        } else {
            default
        }
    };
    if op == 0xa4 || op == 0xa5 {
        let size = if op == 0xa4 { 1u8 } else { op_size(4) };
        return Some(MmioDecode {
            kind: MmioKind::Movs { size },
            len: i as u8,
        });
    }
    // MOV r/m, imm (0xC6 /0, 0xC7 /0)
    if op == 0xc6 || op == 0xc7 {
        if i >= bytes.len() {
            return None;
        }
        let modrm = bytes[i];
        if ((modrm >> 3) & 7) != 0 {
            return None;
        }
        i += 1;
        i += modrm_tail_len(modrm, bytes.get(i).copied().unwrap_or(0))?;
        let sz = if op == 0xc6 {
            1usize
        } else if rex_w {
            8
        } else if p66 {
            2
        } else {
            4
        };
        if i + sz > bytes.len() {
            return None;
        }
        let mut v: u64 = 0;
        for (k, b) in bytes[i..i + sz].iter().enumerate() {
            v |= (*b as u64) << (8 * k);
        }
        i += sz;
        return Some(MmioDecode {
            kind: MmioKind::Write {
                reg: 0,
                size: sz as u8,
                imm: Some(v as i64),
            },
            len: i as u8,
        });
    }
    // ALU r/m,r and r,r/m forms: 0x00..0x3D with (op & 7) <= 3
    if op <= 0x3d && (op & 0x07) <= 3 {
        let opn = (op >> 3) & 7;
        let form = op & 0x03;
        let aop = alu_of(opn)?;
        if i >= bytes.len() {
            return None;
        }
        let modrm = bytes[i];
        i += 1;
        i += modrm_tail_len(
            modrm,
            if (modrm & 7) == 4 {
                bytes.get(i).copied().unwrap_or(0)
            } else {
                0
            },
        )?;
        if i > bytes.len() {
            return None;
        }
        let reg = (((modrm >> 3) & 7) | if rex & 0x04 != 0 { 8 } else { 0 }) & 15;
        let size = if form == 0 || form == 2 {
            1u8
        } else {
            op_size(4)
        };
        let (lhs_mem, rhs, dst) = match form {
            0 | 1 => (
                true,
                AluRhs::Reg(reg),
                if opn == 7 {
                    AluDst::Flags
                } else {
                    AluDst::Mem
                },
            ),
            _ => (false, AluRhs::Mem, AluDst::Reg(reg)),
        };
        return Some(MmioDecode {
            kind: MmioKind::Alu {
                op: aop,
                size,
                lhs_mem,
                lhs_reg: Some(reg),
                rhs,
                dst,
                is_test: false,
            },
            len: i as u8,
        });
    }
    // ALU r/m, imm (0x80/81/83), TEST (0x84/85), group 3 (0xF6/F7), INC/DEC (0xFE/FF)
    if matches!(
        op,
        0x80 | 0x81 | 0x83 | 0xf6 | 0xf7 | 0xfe | 0xff | 0x84 | 0x85
    ) {
        if i >= bytes.len() {
            return None;
        }
        let modrm = bytes[i];
        i += 1;
        let sub = (modrm >> 3) & 7;
        let reg = (((modrm >> 3) & 7) | if rex & 0x04 != 0 { 8 } else { 0 }) & 15;
        i += modrm_tail_len(
            modrm,
            if (modrm & 7) == 4 {
                bytes.get(i).copied().unwrap_or(0)
            } else {
                0
            },
        )?;
        if i > bytes.len() {
            return None;
        }
        let sz_for = |b1: bool| -> u8 {
            if b1 {
                1
            } else if rex_w {
                8
            } else if p66 {
                2
            } else {
                4
            }
        };
        let (aop, size, rhs, dst, is_test) = match op {
            0x80 | 0x81 | 0x83 => {
                let aop = alu_of(sub)?;
                let size = if op == 0x80 { 1 } else { sz_for(false) };
                let imm_len = if op == 0x83 { 1 } else { size as usize };
                if i + imm_len > bytes.len() {
                    return None;
                }
                let mut v: u64 = 0;
                for (k, b) in bytes[i..i + imm_len].iter().enumerate() {
                    v |= (*b as u64) << (8 * k);
                }
                i += imm_len;
                if op == 0x83 {
                    v = (v as u8 as i8) as i64 as u64;
                }
                let dst = if aop == AluOp::Cmp {
                    AluDst::Flags
                } else {
                    AluDst::Mem
                };
                (aop, size, AluRhs::Imm(v), dst, false)
            }
            0x84 | 0x85 => {
                let size = if op == 0x84 { 1 } else { sz_for(false) };
                (AluOp::And, size, AluRhs::Reg(reg), AluDst::Flags, true)
            }
            0xf6 | 0xf7 => {
                let size = sz_for(op == 0xf6);
                match sub {
                    0 | 1 => {
                        let imm_len = size as usize;
                        if i + imm_len > bytes.len() {
                            return None;
                        }
                        let mut v: u64 = 0;
                        for (k, b) in bytes[i..i + imm_len].iter().enumerate() {
                            v |= (*b as u64) << (8 * k);
                        }
                        i += imm_len;
                        (AluOp::And, size, AluRhs::Imm(v), AluDst::Flags, true)
                    }
                    2 => (AluOp::Not, size, AluRhs::Imm(0), AluDst::Mem, false),
                    3 => (AluOp::Neg, size, AluRhs::Imm(0), AluDst::Mem, false),
                    _ => return None,
                }
            }
            0xfe | 0xff => {
                let size = if op == 0xfe { 1 } else { sz_for(false) };
                match sub {
                    0 => (AluOp::Inc, size, AluRhs::Imm(1), AluDst::Mem, false),
                    1 => (AluOp::Dec, size, AluRhs::Imm(1), AluDst::Mem, false),
                    _ => return None,
                }
            }
            _ => return None,
        };
        return Some(MmioDecode {
            kind: MmioKind::Alu {
                op: aop,
                size,
                lhs_mem: true,
                lhs_reg: None,
                rhs,
                dst,
                is_test,
            },
            len: i as u8,
        });
    }
    // Two-byte opcode 0F xx (MOVZX/MOVSX)
    let op2 = if op == 0x0f {
        if i >= bytes.len() {
            return None;
        }
        let b = bytes[i];
        i += 1;
        Some(b)
    } else {
        None
    };
    if i >= bytes.len() {
        return None;
    }
    let modrm = bytes[i];
    i += 1;
    let tail = modrm_tail_len(
        modrm,
        if (modrm & 7) == 4 {
            bytes.get(i).copied().unwrap_or(0)
        } else {
            0
        },
    )?;
    i += tail;
    if i > bytes.len() {
        return None;
    }
    let reg_bits = ((modrm >> 3) & 7) | if rex & 0x04 != 0 { 8 } else { 0 };
    let reg = reg_bits & 15;
    let kind = if let Some(op2) = op2 {
        match op2 {
            0xb6 => MmioKind::ReadZx {
                reg,
                size: 1,
                dst: op_size(4),
            },
            0xb7 => MmioKind::ReadZx {
                reg,
                size: 2,
                dst: if rex_w { 8 } else { 4 },
            },
            0xbe => MmioKind::ReadSx {
                reg,
                size: 1,
                dst: op_size(4),
            },
            0xbf => MmioKind::ReadSx {
                reg,
                size: 2,
                dst: op_size(4),
            },
            _ => return None,
        }
    } else {
        match op {
            0x8a => MmioKind::Read { reg, size: 1 },
            0x8b => MmioKind::Read {
                reg,
                size: op_size(4),
            },
            0x88 => MmioKind::Write {
                reg,
                size: 1,
                imm: None,
            },
            0x89 => MmioKind::Write {
                reg,
                size: op_size(4),
                imm: None,
            },
            _ => return None,
        }
    };
    Some(MmioDecode {
        kind,
        len: i as u8,
    })
}

/// Compute `(result, CF, OF)` for one ALU operation at `size` bytes (result masked to size).
pub fn alu_result(op: AluOp, lhs: u64, rhs: u64, size: u8, is_test: bool) -> (u64, bool, bool) {
    let bits = size as u32 * 8;
    let mask: u64 = if bits >= 64 {
        u64::MAX
    } else {
        (1u64 << bits) - 1
    };
    let sign = 1u64 << (bits - 1);
    let add_of = |a: u64, b: u64, r: u64| -> bool { ((a ^ r) & (b ^ r) & sign) != 0 };
    let sub_of = |a: u64, b: u64, r: u64| -> bool { ((a ^ b) & (a ^ r) & sign) != 0 };
    let (r, cf, of) = match op {
        AluOp::Add => {
            let r = lhs.wrapping_add(rhs) & mask;
            (r, r < (lhs & mask), add_of(lhs, rhs, r))
        }
        AluOp::Or => ((lhs | rhs) & mask, false, false),
        AluOp::And => ((lhs & rhs) & mask, false, false),
        AluOp::Sub | AluOp::Cmp => {
            let r = lhs.wrapping_sub(rhs) & mask;
            (r, (lhs & mask) < (rhs & mask), sub_of(lhs, rhs, r))
        }
        AluOp::Xor => ((lhs ^ rhs) & mask, false, false),
        AluOp::Adc => {
            let r = lhs.wrapping_add(rhs) & mask;
            (r, r < (lhs & mask), false)
        }
        AluOp::Sbb => {
            let r = lhs.wrapping_sub(rhs) & mask;
            (r, (lhs & mask) < (rhs & mask), false)
        }
        AluOp::Not => (!lhs & mask, false, false),
        AluOp::Neg => {
            let r = (0u64.wrapping_sub(lhs)) & mask;
            (r, lhs != 0, lhs == sign)
        }
        AluOp::Inc => {
            let r = lhs.wrapping_add(1) & mask;
            (r, false, lhs == sign - 1)
        }
        AluOp::Dec => {
            let r = lhs.wrapping_sub(1) & mask;
            (r, false, lhs == sign)
        }
    };
    if is_test {
        (r, false, false)
    } else {
        (r, cf, of)
    }
}

/// Merge a partial register result into the current GPR value. A 32-bit write always clears the
/// upper 32 bits; MOVZX/MOVSX zero/sign-extend the full destination.
pub fn merge_partial(cur: u64, data: &[u8], size: u8, zx: bool) -> u64 {
    let v = match size {
        1 => data[0] as u64,
        2 => u16::from_le_bytes([data[0], data[1]]) as u64,
        4 => u32::from_le_bytes([data[0], data[1], data[2], data[3]]) as u64,
        8 => u64::from_le_bytes([
            data[0], data[1], data[2], data[3], data[4], data[5], data[6], data[7],
        ]),
        _ => return cur,
    };
    if zx || size == 4 {
        v
    } else {
        let mask: u64 = if size == 1 { !0xff } else { !0xffff };
        (cur & mask) | v
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mov_load_and_store() {
        // mov (%rax), %eax : 8b 00
        let d = decode(&[0x8b, 0x00]).unwrap();
        assert_eq!(d.len, 2);
        assert!(matches!(d.kind, MmioKind::Read { reg: 0, size: 4 }));
        // mov %ebx, 0x10(%rax) : 89 58 10
        let d = decode(&[0x89, 0x58, 0x10]).unwrap();
        assert_eq!(d.len, 3);
        assert!(matches!(
            d.kind,
            MmioKind::Write {
                reg: 3,
                size: 4,
                imm: None
            }
        ));
        // movq %rax, (%rcx) : 48 89 01
        let d = decode(&[0x48, 0x89, 0x01]).unwrap();
        assert!(matches!(
            d.kind,
            MmioKind::Write {
                reg: 0,
                size: 8,
                imm: None
            }
        ));
        // mov %r8b, (%rax) : 44 88 00
        let d = decode(&[0x44, 0x88, 0x00]).unwrap();
        assert!(matches!(
            d.kind,
            MmioKind::Write {
                reg: 8,
                size: 1,
                imm: None
            }
        ));
    }

    #[test]
    fn movzx_movsx_and_imm_store() {
        // movzwl 0x30(%rdi), %eax : 0f b7 47 30
        let d = decode(&[0x0f, 0xb7, 0x47, 0x30]).unwrap();
        assert_eq!(d.len, 4);
        assert!(matches!(
            d.kind,
            MmioKind::ReadZx {
                reg: 0,
                size: 2,
                dst: 4
            }
        ));
        // movslq (%rax), %rax : 48 63 00 (not supported: 0x63 is not MOVSX here)
        // movsbl (%rax), %edx : 0f be 10
        let d = decode(&[0x0f, 0xbe, 0x10]).unwrap();
        assert!(matches!(
            d.kind,
            MmioKind::ReadSx {
                reg: 2,
                size: 1,
                dst: 4
            }
        ));
        // movl $0x12345678, (%rax) : c7 00 78 56 34 12
        let d = decode(&[0xc7, 0x00, 0x78, 0x56, 0x34, 0x12]).unwrap();
        assert_eq!(d.len, 6);
        match d.kind {
            MmioKind::Write {
                size,
                imm: Some(v),
                ..
            } => {
                assert_eq!(size, 4);
                assert_eq!(v as u32, 0x12345678);
            }
            _ => panic!("expected imm write"),
        }
        // movb $1, (%rax) : c6 00 01
        let d = decode(&[0xc6, 0x00, 0x01]).unwrap();
        assert!(matches!(
            d.kind,
            MmioKind::Write {
                size: 1,
                imm: Some(1),
                ..
            }
        ));
    }

    #[test]
    fn alu_forms() {
        // orl $0x100, 0xf0(%rax) : 81 88 f0 00 00 00 00 01 00 00
        let d = decode(&[0x81, 0x88, 0xf0, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00]).unwrap();
        assert_eq!(d.len, 10);
        match d.kind {
            MmioKind::Alu {
                op: AluOp::Or,
                size: 4,
                lhs_mem: true,
                rhs: AluRhs::Imm(0x100),
                dst: AluDst::Mem,
                ..
            } => {}
            other => panic!("unexpected {other:?}"),
        }
        // addl %eax, (%rdx) : 01 02
        let d = decode(&[0x01, 0x02]).unwrap();
        match d.kind {
            MmioKind::Alu {
                op: AluOp::Add,
                size: 4,
                lhs_mem: true,
                rhs: AluRhs::Reg(0),
                dst: AluDst::Mem,
                ..
            } => {}
            other => panic!("unexpected {other:?}"),
        }
        // cmpb $0, (%rax) : 80 38 00
        let d = decode(&[0x80, 0x38, 0x00]).unwrap();
        assert_eq!(d.len, 3);
        assert!(matches!(
            d.kind,
            MmioKind::Alu {
                op: AluOp::Cmp,
                size: 1,
                dst: AluDst::Flags,
                ..
            }
        ));
        // testl %eax, (%rax) : 85 00
        let d = decode(&[0x85, 0x00]).unwrap();
        assert!(matches!(
            d.kind,
            MmioKind::Alu {
                op: AluOp::And,
                is_test: true,
                ..
            }
        ));
        // incl (%rax) : ff 00
        let d = decode(&[0xff, 0x00]).unwrap();
        assert!(matches!(
            d.kind,
            MmioKind::Alu {
                op: AluOp::Inc,
                size: 4,
                ..
            }
        ));
        // movslq (0x63) unsupported
        assert!(decode(&[0x48, 0x63, 0x00]).is_none());
        // rep movsb : f3 a4
        let d = decode(&[0xf3, 0xa4]).unwrap();
        assert!(matches!(d.kind, MmioKind::Movs { size: 1 }));
    }

    #[test]
    fn sib_and_displacement_lengths() {
        // mov %eax, 0x1000(%rax,%rcx,4) : 89 84 88 00 10 00 00
        let d = decode(&[0x89, 0x84, 0x88, 0x00, 0x10, 0x00, 0x00]).unwrap();
        assert_eq!(d.len, 7);
        assert!(matches!(d.kind, MmioKind::Write { reg: 0, size: 4, .. }));
        // mov (%rip), %eax : 8b 05 10 00 00 00
        let d = decode(&[0x8b, 0x05, 0x10, 0x00, 0x00, 0x00]).unwrap();
        assert_eq!(d.len, 6);
        assert!(matches!(d.kind, MmioKind::Read { reg: 0, size: 4 }));
        // 16-bit mov with operand-size prefix: 66 8b 00
        let d = decode(&[0x66, 0x8b, 0x00]).unwrap();
        assert!(matches!(d.kind, MmioKind::Read { reg: 0, size: 2 }));
    }

    #[test]
    fn alu_result_flags() {
        // 32-bit add overflow/carry
        let (r, cf, of) = alu_result(AluOp::Add, 0xffff_ffff, 1, 4, false);
        assert_eq!(r, 0);
        assert!(cf);
        assert!(!of);
        let (r, cf, of) = alu_result(AluOp::Add, 0x7fff_ffff, 1, 4, false);
        assert_eq!(r, 0x8000_0000);
        assert!(!cf);
        assert!(of);
        let (r, cf, _) = alu_result(AluOp::Sub, 1, 2, 4, false);
        assert_eq!(r, 0xffff_ffff);
        assert!(cf);
        let (r, cf, _) = alu_result(AluOp::And, 0x1234, 0, 4, true);
        assert_eq!(r, 0);
        assert!(!cf);
        let (r, _, _) = alu_result(AluOp::Neg, 0x80, 0, 1, false);
        assert_eq!(r, 0x80);
    }

    #[test]
    fn merge_partial_zero_extends_32bit() {
        assert_eq!(merge_partial(0xdead_beef_0000_0000, &[1, 2, 3, 4], 4, false), 0x0403_0201);
        assert_eq!(merge_partial(0x1122_3344_5566_7788, &[0xaa], 1, false), 0x1122_3344_5566_77aa);
        assert_eq!(merge_partial(0x1122_3344_5566_7788, &[0xaa], 1, true), 0xaa);
        assert_eq!(merge_partial(0x1122_3344_5566_7788, &[0xbb, 0xaa], 2, false), 0x1122_3344_5566_aabb);
    }
}
