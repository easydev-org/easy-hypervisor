#![cfg(unix)]
use easy_hypervisor_vmm::arch::aarch64::tcg::{bus::Bus, cpu::Aarch64, Cpu};

fn run(jit: bool, cookie: u64) -> (u64, u64, u64, u64, String) {
    // exact GS-cookie-init sequence from the failing module (code at rva 0x3048..0x3088,
    // base 0x7fff0000_0000-like; use 0x4000_3000):
    //   0x3048 adrp x8, 0x4000_a000
    //   0x304c ldr x8,[x8]
    //   0x3050 cmp x8,#0
    //   0x3054 b.eq 0x306c
    //   0x3058 ldr x9, [pc+0x38]   (0x4000_3090 = 0x2b992ddfa232)
    //   0x305c adrp x8, 0x4000_a000
    //   0x3060 ldr x8,[x8]
    //   0x3064 cmp x8,x9
    //   0x3068 b.ne 0x3074
    //   0x306c mov w0,#6
    //   0x3070 brk #0xf003
    //   0x3074 ... main path: ret (we put ret)
    let code_addr = 0x4000_3048u64;
    let insns: Vec<u32> = vec![
        0xf0000028, // adrp x8, 0x4000a000
        0xf9400108, // ldr x8,[x8]
        0xf100011f, // cmp x8,#0
        0x540000c0, // b.eq 0x306c
        0x580001c9, // ldr x9, 0x3090
        0xf0000028, // adrp x8
        0xf9400108, // ldr x8,[x8]
        0xeb09011f, // cmp x8,x9
        0x54000061, // b.ne 0x3074
        0x528000c0, // mov w0,#6
        0xd43e0060, // brk #0xf003
        0xd65f03c0, // ret (main path)
    ];
    // Put code at the right offsets: the instruction at file offset 0x10 must be at 0x3058..
    // code_addr = 0x3048 so offsets match naturally.
    let mut bus = Bus::new(0x4000_0000, 1 << 20);
    let mut bytes = Vec::new();
    for w in &insns { bytes.extend_from_slice(&w.to_le_bytes()); }
    // pad to 0x48 so literal lands at 0x3090 (0x3048+0x48 = 0x3090)
    while bytes.len() < 0x48 { bytes.push(0); }
    bytes.extend_from_slice(&0x2b992ddfa232u64.to_le_bytes());
    bus.load(code_addr, &bytes).unwrap();
    bus.write(0x4000_a000, 8, cookie).unwrap();
    let mut cpu = Aarch64::new(0);
    cpu.set_jit_enabled(jit);
    cpu.set_pc(code_addr);
    let (ran, stop) = cpu.run_tcg(&mut bus, 30);
    (cpu.reg(8), cpu.reg(9), cpu.reg(0), cpu.pc(), format!("{stop:?} ran={ran}"))
}

#[test]
fn fastfail_repro() {
    let j = run(true, 0xfb0327b3156c); let i = run(false, 0xfb0327b3156c);
    eprintln!("jit    x8={:#x} x9={:#x} x0={:#x} pc={:#x} {}", j.0, j.1, j.2, j.3, j.4);
    eprintln!("interp x8={:#x} x9={:#x} x0={:#x} pc={:#x} {}", i.0, i.1, i.2, i.3, i.4);
    assert_eq!(j, i);
}
