#![cfg(unix)]
use easy_hypervisor_vmm::arch::aarch64::tcg::{bus::Bus, cpu::Aarch64, Cpu};

fn run(jit: bool, start: u64) -> (u64, u64, String) {
    // code:
    //   0x3050: cmp x8, #0        (f100011f)
    //   0x3054: b.eq 0x306c       (540000c0)
    //   0x3058: mov w9, #0x111    (52802229)  (fallthrough marker)
    //   0x305c: b 0x3074          (14000006)
    //   0x306c: mov w0, #6        (528000c0)
    //   0x3070: brk #0xf003       (d43e0060)
    //   0x3074: mov w9, #0x222    (52804449)
    //   0x3078: ret               (d65f03c0)
    let code_addr = 0x4000_3050u64;
    let insns: Vec<u32> = vec![
        0xf100011f, // cmp x8,#0
        0x540000c0, // b.eq +0xc -> 0x306c
        0x52800000 | (0x111 << 5) | 9, // mov w9,#0x111  (0x52800000 | imm16<<5 | rd)
        0x14000006, // b 0x3074
        0x528000c0, // 0x306c: mov w0,#6
        0xd43e0060, // brk
        0x52800000 | (0x222 << 5) | 9, // 0x3074: mov w9,#0x222
        0xd65f03c0, // ret
    ];
    let mut bus = Bus::new(0x4000_0000, 1 << 20);
    let mut bytes = Vec::new();
    for w in &insns { bytes.extend_from_slice(&w.to_le_bytes()); }
    bus.load(code_addr, &bytes).unwrap();
    let mut cpu = Aarch64::new(0);
    cpu.set_jit_enabled(jit);
    cpu.set_pc(start);
    cpu.set_reg(8, 0xfb0327b3156c);
    // preset flags: set N=0,Z=1,C=1,V=0 by running a subs that yields zero? just set via set_pstate
    let (ran, stop) = cpu.run_tcg(&mut bus, 20);
    (cpu.reg(9), cpu.pc(), format!("{stop:?} ran={ran}"))
}

#[test]
fn flag_repro() {
    let j = run(true, 0x4000_3050); let i = run(false, 0x4000_3050);
    eprintln!("jit    x9={:#x} pc={:#x} {}", j.0, j.1, j.2);
    eprintln!("interp x9={:#x} pc={:#x} {}", i.0, i.1, i.2);
    assert_eq!(j, i);
}
