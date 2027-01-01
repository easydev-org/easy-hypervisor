#![cfg(unix)]
use easy_hypervisor_vmm::arch::aarch64::tcg::{bus::Bus, cpu::Aarch64, Cpu};

fn run(jit: bool) -> (u64, u64, u64, String) {
    // exact code as wshhyperv at rva 0x3048.. with code page at 0x4000_3000
    let code_addr = 0x4000_3048u64;
    let insns: Vec<u32> = vec![
        0xf0000028, // adrp x8, 0x4000a000
        0xf9400108, // ldr x8,[x8]
        0xf100011f, // cmp x8,#0
        0x540000c0, // b.eq fail
        0x580001c9, // ldr x9, +0x38 -> 0x4000_3090
        0xf0000028, // adrp x8
        0xf9400108, // ldr x8,[x8]
        0xeb09011f, // cmp x8,x9
        0x54000061, // b.ne main
        0x528000c0, // mov w0,#6
        0xd43e0060, // brk #0xf003
        0xf0000028, // main:
        0xf9400108,
        0xaa2803e8,
        0xf0000029,
        0xf9000528,
        0xd65f03c0,
    ];
    let mut bus = Bus::new(0x4000_0000, 1 << 20);
    let mut bytes = Vec::new();
    for w in &insns { bytes.extend_from_slice(&w.to_le_bytes()); }
    bus.load(code_addr, &bytes).unwrap();
    bus.write(0x4000_3090, 8, 0x2b992ddfa232).unwrap();
    bus.write(0x4000_a000, 8, 0x1122334455667788).unwrap();
    let mut cpu = Aarch64::new(0);
    cpu.set_jit_enabled(jit);
    cpu.set_pc(code_addr);
    let (ran, stop) = cpu.run_tcg(&mut bus, 30);
    (cpu.reg(8), cpu.reg(9), cpu.pc(), format!("{stop:?} ran={ran}"))
}

#[test]
fn fastfail_repro() {
    let j = run(true); let i = run(false);
    eprintln!("jit    x8={:#x} x9={:#x} pc={:#x} {}", j.0, j.1, j.2, j.3);
    eprintln!("interp x8={:#x} x9={:#x} pc={:#x} {}", i.0, i.1, i.2, i.3);
    assert_eq!(j, i);
}
