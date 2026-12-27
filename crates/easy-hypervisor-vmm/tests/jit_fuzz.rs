//! Randomized differential test: generate A64 integer instructions, run each one in the JIT and
//! in the interpreter from identical random registers, and compare the resulting full state.
#![cfg(all(target_arch = "x86_64", unix))]

use easy_hypervisor_vmm::arch::aarch64::tcg::{bus::Bus, cpu::Aarch64, Cpu};

fn state(cpu: &Aarch64) -> (Vec<u64>, u64, u64) {
    ((0..31).map(|r| cpu.reg(r)).collect(), cpu.sp(), cpu.pc())
}

fn run(word: u32, regs: &[u64], jit: bool) -> (Vec<u64>, u64, u64) {
    let bytes = word.to_le_bytes();
    let mut bus = Bus::new(0x4000_0000, 1 << 20);
    bus.load(0x4000_0000, &bytes).unwrap();
    let mut cpu = Aarch64::new(0);
    cpu.set_jit_enabled(jit);
    cpu.set_pc(0x4000_0000);
    for (i, &v) in regs.iter().enumerate() {
        cpu.set_reg(i, v);
    }
    cpu.set_sp(0x4000_8000);
    let _ = cpu.run_tcg(&mut bus, 1);
    state(&cpu)
}

fn xorshift(s: &mut u64) -> u64 {
    *s ^= *s << 13;
    *s ^= *s >> 7;
    *s ^= *s << 17;
    *s
}

#[test]
#[ignore]
fn jit_fuzz_integer() {
    let mut seed: u64 = std::env::var("EH_FUZZ_SEED").ok().and_then(|v| v.parse().ok()).unwrap_or(0x1234_5678);
    let iters: u64 = std::env::var("EH_FUZZ_N").ok().and_then(|v| v.parse().ok()).unwrap_or(20000);
    // Register operands mostly small/safe values so memory ops stay in RAM if generated.
    let mut regs = vec![0u64; 31];
    for (i, r) in regs.iter_mut().enumerate() {
        *r = match i % 5 {
            0 => 0,
            1 => 1,
            2 => 0xffff_ffff,
            3 => 0x8000_0000_0000_0000,
            _ => xorshift(&mut seed) & 0xffff,
        };
    }
    regs[2] = 0x4000_8000; // x2 = a valid RAM pointer for loads
    let mut tested = 0u64;
    for _ in 0..iters {
        // Pick a random instruction word from a set of known-safe integer families by masking a
        // random base with random fields; only test words the translator accepts (unsupported
        // words fall back to the interpreter on both sides, which is still a valid comparison).
        let raw = xorshift(&mut seed);
        let w = raw as u32;
        // Restrict to data-processing (class 0x8/0x9/0xa/0xb) and branch-without-link / system
        // NOP-like words, to avoid random memory accesses / undefined faults during fuzzing.
        let cls = (w >> 25) & 0xf;
        if !(0x8..=0xb).contains(&cls) {
            continue;
        }
        let a = run(w, &regs, true);
        let b = run(w, &regs, false);
        if a != b {
            eprintln!("MISMATCH word={w:#010x} (class={:#x})", (w >> 25) & 0xf);
            for r in 0..31 {
                if a.0[r] != b.0[r] {
                    eprintln!("  x{r}: jit={:#x} interp={:#x}", a.0[r], b.0[r]);
                }
            }
            if a.1 != b.1 { eprintln!("  sp jit={:#x} interp={:#x}", a.1, b.1); }
            if a.2 != b.2 { eprintln!("  pc jit={:#x} interp={:#x}", a.2, b.2); }
            panic!("fuzz mismatch");
        }
        tested += 1;
    }
    eprintln!("{tested} random words matched");
}
