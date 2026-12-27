//! Differential correctness tests: run a small A64 program with the x86-64 JIT and with the
//! interpreter only (`set_jit_enabled(false)`), and require identical architectural state.

#![cfg(all(target_arch = "x86_64", unix))]

use easy_hypervisor_vmm::arch::aarch64::tcg::{bus::Bus, cpu::Aarch64, Cpu};

fn run_case(code: &[u32], setup: &[(usize, u64)], n: u64, jit: bool) -> (Vec<u64>, u64, u64, String) {
    let mut bytes = Vec::new();
    for w in code {
        bytes.extend_from_slice(&w.to_le_bytes());
    }
    let mut bus = Bus::new(0x4000_0000, 1 << 20);
    bus.load(0x4000_0000, &bytes).unwrap();
    let mut cpu = Aarch64::new(0);
    cpu.set_jit_enabled(jit);
    cpu.set_pc(0x4000_0000);
    for &(r, v) in setup {
        if r < 31 {
            cpu.set_reg(r, v);
        } else {
            cpu.set_sp(v);
        }
    }
    let (ran, stop) = cpu.run_tcg(&mut bus, n);
    let regs = (0..31).map(|r| cpu.reg(r)).collect();
    (regs, cpu.sp(), cpu.pc(), format!("{ran} {stop:?}"))
}

fn check(name: &str, code: &[u32], setup: &[(usize, u64)], n: u64) {
    let (rj, spj, pcj, sj) = run_case(code, setup, n, true);
    let (ri, spi, pci, si) = run_case(code, setup, n, false);
    assert_eq!(sj, si, "{name}: ran/stop differ (jit={sj}, interp={si})");
    assert_eq!((rj.as_slice(), spj, pcj), (ri.as_slice(), spi, pci), "{name}: state differs");
}

#[test]
fn jit_matches_interpreter() {
    // add x2,x2,#1 ; subs x3,x3,#1 ; b.ne -8
    check("int-loop", &[0x91000442, 0xf1000463, 0x54ffffe1], &[(2, 0), (3, 5_000_000)], 15_000_000);
    // ldp x4,x5,[x6] ; stp x4,x5,[x6] ; subs x3,x3,#1 ; b.ne -12
    check("ldp-stp", &[0xa94014c4, 0xa90014c4, 0xf1000463, 0x54ffffc1], &[(3, 50), (6, 0x4000_2000)], 200);
    // ldr x4,[x5] ; add x2,x2,#1 ; str x4,[x5] ; subs x3,x3,#1 ; b.ne -16
    check("ldst", &[0xf94000a4, 0x91000442, 0xf90000a4, 0xf1000463, 0x54ffff81], &[(2, 0), (3, 5), (5, 0x4000_2000)], 25);
    check("ldp-only", &[0xa94014c4, 0xd503201f, 0xf1000463, 0x54ffffc1], &[(3, 5), (6, 0x4000_2000)], 30);
    check("str-only", &[0xf90000a4, 0xf1000463, 0x54ffffc1], &[(3, 5), (4, 0x1234), (5, 0x4000_2000)], 30);
    // movz/movk, add/sub shifted reg, logic imm, ubfm/sbfm/extr
    check("alu1", &[0xd2800123, 0x91004463, 0x92401064, 0xaa030084, 0xd3401c65, 0x93407c66, 0x9a8400c7, 0x9a8414c8], &[(0, 0x1234_5678_9abc_def0)], 8);
    // ldr/str variants: pre/post index, register offset, pair writeback
    check("mem1", &[0xf85f8ca4, 0xf90004a4, 0xf90000a4, 0xf86668a7, 0xa9bf1ca8, 0xa8c11ca8], &[(5, 0x4000_2000), (6, 8), (7, 0x99), (8, 0x88), (9, 0x77)], 6);
    // cbz/b.cond forward, unconditional b
    check("br1", &[0xf100047f, 0x54000040, 0x91000442, 0xd503201f], &[(3, 0), (2, 0)], 4);
    // mul, madd, udiv, sdiv, lslv, rorv, clz, rev
    check("mul1", &[0x9b067ca4, 0x9b061ca5, 0x9ac608c6, 0x9ac60cc7, 0x9ac620c8, 0x9ac62cc9, 0xdac010ca, 0xdac00ccb], &[(4, 7), (5, 3), (6, 100), (7, -9i64 as u64), (8, 3)], 8);
    // stp x29, x30, [sp, #16] ; add x29, sp, #16
    check("stp-x29", &[0xa9017bfd, 0x910043fd], &[(31, 0x4000_8000), (29, 0x4455_cfa0), (30, 0x1111)], 2);
    // msub w1, w1, w4, w2 ; cmp x1, #0x64 ; b.cs ; adrp x5 ; add x5, x5, #0x230 ; ldrh w0, [x5, x1, lsl #1]
    // (the exact sequence that faulted in the kernel: x1 = 0xffffffcb - 100*2 ... check the
    // 32-bit MSUB and the 32-bit truncation feeding the 64-bit unsigned compare.)
    check("msub", &[0x1b048821, 0xf101903f], &[(1, 0x64), (2, 0x1234_5678_9abc_def0), (4, 0x0000_0000_0000_0002)], 2);
    check("msub2", &[0x1b048821, 0xf101903f], &[(1, 0x64), (2, 0x0000_0002_0000_0002), (4, 0x0000_0000_0000_0002)], 2);
    check("msub3", &[0x1b048821], &[(1, 5), (2, 0), (4, 0)], 1);
    check("msub4", &[0x1b048821], &[(1, 1), (2, 0x9abc_def0), (4, 2)], 1);
    // adc x4,x5,x6 ; sbc x7,x5,x6 (with C=0 and C=1 via msr-free: use subs to set flags)
    check("adc", &[0xf10004a5, 0x9a0600a4, 0xda0600a7, 0x9a0600a4], &[(5, 5), (6, 3)], 4);
    check("adc2", &[0xf10004a5, 0x9a0600a4, 0x9a0600a7], &[(5, 5), (6, 0x8000_0000_0000_0000)], 3);
    check("sbc2", &[0xf10004a5, 0xda0600a4, 0xda0600a7], &[(5, 5), (6, 7)], 3);
    // cmp sp, #16 ; adds x0, sp, #16 ; subs x1, sp, #4  (Rn=SP even when S=1)
    check("cmp-sp", &[0xf10043ff, 0xb10043e0, 0xf10013e1], &[(0, 0), (1, 0)], 3);
    // ldr literal + adr
    check("lit1", &[0x58000044, 0x10000063, 0xd503201f, 0xd503201f, 0x11223344, 0x55667788], &[], 5);
}
