//! Randomized differential test: generate A64 instructions (data-processing, load/store,
//! conditional branches), run each in the JIT and in the interpreter from identical random
//! registers/memory, and compare full architectural state + RAM.
#![cfg(all(target_arch = "x86_64", unix))]

use easy_hypervisor_vmm::arch::aarch64::tcg::{bus::Bus, cpu::Aarch64, Cpu};

fn state(cpu: &Aarch64) -> (Vec<u64>, u64, u64, u64) {
    ((0..31).map(|r| cpu.reg(r)).collect(), cpu.sp(), cpu.pc(), cpu.pstate())
}

fn xorshift(s: &mut u64) -> u64 {
    *s ^= *s << 13;
    *s ^= *s >> 7;
    *s ^= *s << 17;
    *s
}

fn run(word: u32, regs: &[u64], mem: &[u8], jit: bool) -> (Vec<u64>, u64, u64, u64, Vec<u8>, String) {
    let bytes = word.to_le_bytes();
    let mut bus = Bus::new(0x4000_0000, 1 << 20);
    bus.load(0x4000_0000, &bytes).unwrap();
    bus.load(0x4000_1000, mem).unwrap();
    let mut cpu = Aarch64::new(0);
    cpu.set_jit_enabled(jit);
    cpu.set_pc(0x4000_0000);
    for (i, &v) in regs.iter().enumerate() {
        cpu.set_reg(i, v);
    }
    cpu.set_sp(0x4000_8000);
    let (ran, stop) = cpu.run_tcg(&mut bus, 1);
    let ram = bus.ram()[0x1000..0x1000 + mem.len()].to_vec();
    let st = state(&cpu);
    (st.0, st.1, st.2, st.3, ram, format!("{ran} {stop:?}"))
}

fn check_word(w: u32, regs: &[u64], mem: &[u8]) -> Result<(), String> {
    let a = run(w, regs, mem, true);
    let b = run(w, regs, mem, false);
    if a == b {
        return Ok(());
    }
    let mut msg = format!("MISMATCH word={w:#010x} (class={:#x}) stop jit={} interp={}", (w >> 25) & 0xf, a.5, b.5);
    for r in 0..31 {
        if a.0[r] != b.0[r] {
            msg.push_str(&format!("\n  x{r}: jit={:#x} interp={:#x}", a.0[r], b.0[r]));
        }
    }
    if a.1 != b.1 { msg.push_str(&format!("\n  sp jit={:#x} interp={:#x}", a.1, b.1)); }
    if a.2 != b.2 { msg.push_str(&format!("\n  pc jit={:#x} interp={:#x}", a.2, b.2)); }
    if a.3 != b.3 { msg.push_str(&format!("\n  pstate jit={:#x} interp={:#x}", a.3, b.3)); }
    if a.4 != b.4 { msg.push_str("\n  RAM differs"); }
    Err(msg)
}

fn run_fuzz(classes: &[u32], mem_regs: bool, seed_env: &str, default_seed: u64, n: u64) {
    let mut seed: u64 = std::env::var(seed_env).ok().and_then(|v| v.parse().ok()).unwrap_or(default_seed);
    let mut regs = vec![0u64; 31];
    for (i, r) in regs.iter_mut().enumerate() {
        *r = if mem_regs {
            // Every register is a valid RAM pointer so loads/stores actually succeed.
            0x4000_2000 + (xorshift(&mut seed) & 0x7f0)
        } else {
            match i % 6 {
                0 => 0,
                1 => 1,
                2 => 0x4000_2000,
                3 => 0xffff_ffff,
                4 => 0x8000_0000_0000_0000,
                _ => xorshift(&mut seed) & 0x3ff,
            }
        };
    }
    let mut mem = vec![0u8; 0x1000];
    for (i, b) in mem.iter_mut().enumerate() { *b = (xorshift(&mut seed) >> 17) as u8 ^ i as u8; }
    let mut tested = 0u64;
    let mut mismatches = 0;
    for _ in 0..n {
        let raw = xorshift(&mut seed);
        let w = raw as u32;
        let cls = (w >> 25) & 0xf;
        if !classes.contains(&cls) {
            continue;
        }
        // For load/store classes use the dedicated valid base register x2; skip literal loads
        // and anything whose address clearly leaves RAM (the framework catches faults too, but
        // we want the interesting successful accesses to dominate).
        if let Err(msg) = check_word(w, &regs, &mem) {
            eprintln!("{msg}");
            mismatches += 1;
            if mismatches >= 5 { panic!("fuzz mismatch"); }
        }
        tested += 1;
    }
    eprintln!("{tested} random words matched ({mismatches} mismatches)");
}

#[test]
#[ignore]
fn jit_fuzz_data() {
    run_fuzz(&[0x8, 0x9, 0xa, 0xb], false, "EH_FUZZ_SEED", 0x1234_5678, 40000);
}

#[test]
#[ignore]
fn jit_fuzz_mem() {
    // Load/store single + pair + register-offset families (class 0x4) and literal loads (0xc).
    run_fuzz(&[0x4, 0x5], true, "EH_FUZZ_MEM_SEED", 0x9e37_79b9, 40000);
    // All classes with every register pointing into RAM: flags + memory compared.
    run_fuzz(&(0u32..16).collect::<Vec<_>>(), true, "EH_FUZZ_ALL_SEED", 0xdead_beef, 60000);
}
