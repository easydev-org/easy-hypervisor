//! TCG interpreter throughput benchmark (run with `cargo test --release -p easy-hypervisor-vmm
//! --test tcg_bench -- --ignored --nocapture`). Host-native: measures the AArch64 interpreter
//! itself, independent of any outer emulation, so numbers compare directly with QEMU's TCG MIPS.

use easy_hypervisor_vmm::arch::aarch64::tcg::{bus::Bus, cpu::Aarch64, Cpu};
use std::time::Instant;

fn bench(name: &str, code: &[u32], x: &[(usize, u64)], n: u64) {
    let mut bytes = Vec::new();
    for w in code {
        bytes.extend_from_slice(&w.to_le_bytes());
    }
    let mut bus = Bus::new(0x4000_0000, 1 << 20);
    bus.load(0x4000_0000, &bytes).unwrap();
    let mut cpu = Aarch64::new(0);
    cpu.set_pc(0x4000_0000);
    for &(r, v) in x {
        cpu.set_reg(r, v);
    }
    let t = Instant::now();
    let (ran, _) = cpu.run_tcg(&mut bus, n);
    let dt = t.elapsed().as_secs_f64();
    println!("{name:16} {ran:>10} insns  {:8.1} MIPS", ran as f64 / dt / 1e6);
}

#[test]
#[ignore]
fn tcg_mips() {
    // add x2,x2,#1; subs x3,x3,#1; b.ne -8
    bench("int-loop", &[0x91000442, 0xf1000463, 0x54ffffe1], &[(2, 0), (3, 5_000_000)], 15_000_000);
    // ldr x4,[x5]; add x2,x2,#1; str x4,[x5]; subs x3,x3,#1; b.ne -16
    bench(
        "ldst-loop",
        &[0xf94000a4, 0x91000442, 0xf90000a4, 0xf1000463, 0x54ffff81],
        &[(2, 0), (3, 5_000_000), (5, 0x4000_2000)],
        25_000_000,
    );
    // nop; subs x3,x3,#1; b.ne -8
    bench("nop-loop", &[0xd503201f, 0xf1000463, 0x54ffffc1], &[(3, 5_000_000)], 15_000_000);
    // ldp x4,x5,[x6]; stp x4,x5,[x6]; subs x3,x3,#1; b.ne -12
    bench(
        "ldp-stp-loop",
        &[0xa94014c4, 0xa90014c4, 0xf1000463, 0x54ffffc1],
        &[(3, 5_000_000), (6, 0x4000_2000)],
        15_000_000,
    );
}
