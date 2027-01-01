//! Differential test of our AArch64 FP/SIMD/NEON interpretation against qemu-aarch64 outputs.
#![cfg(unix)]
use easy_hypervisor_vmm::arch::aarch64::tcg::{bus::Bus, cpu::Aarch64, Cpu};

#[test]
#[ignore]
fn neon_vs_qemu() {
    let dir = std::env::var("EHYP_NEON_DIR").unwrap_or_else(|_| "/home/easy-hyp-main/work/armtcg/neontest".into());
    let base = std::env::var("EHYP_NEON_BASE").unwrap_or_else(|_| "gen".into());
    let img = std::fs::read(format!("{dir}/{base}.bin")).expect("bin");
    let exp = std::fs::read(format!("{dir}/qemu{}_out.bin", if base=="gen" {""} else {"2"})).expect("qemu out");
    let cases: Vec<String> = std::fs::read_to_string(format!("{dir}/cases{}.txt", if base=="gen" {""} else {"2"})).unwrap().split_whitespace().map(|s| s.to_string()).collect();
    let out_addr: u64 = std::env::var("EHYP_NEON_OUT").ok().and_then(|v| u64::from_str_radix(v.trim_start_matches("0x"), 16).ok()).unwrap_or(0x4000_3e00);
    let mut bus = Bus::new(0x4000_0000, 1 << 20);
    bus.load(0x4000_0000, &img).unwrap();
    let mut cpu = Aarch64::new(0);
    cpu.set_jit_enabled(false);
    cpu.set_pc(0x4000_0000);
    // run until SVC (write syscall) — run many instructions until stop
    let (ran, stop) = cpu.run_tcg(&mut bus, 20_000_000);
    eprintln!("ran={ran} stop={stop:?} pc={:#x}", cpu.pc());
    let mut mism = 0;
    let n = cases.len();
    let mut ram_ok = Vec::new();
    for (i, name) in cases.iter().enumerate() {
        let off = (out_addr + (i as u64) * 128 - 0x4000_0000) as usize;
        let got = &bus.ram()[off..off+128];
        let want = &exp[i*128..(i+1)*128];
        if got != want {
            mism += 1;
            if mism <= 20 {
                eprintln!("MISMATCH case {i} {name}");
                for j in 0..4 {
                    let g = u64::from_le_bytes(got[j*8..j*8+8].try_into().unwrap());
                    let w = u64::from_le_bytes(want[j*8..j*8+8].try_into().unwrap());
                    if g != w { eprintln!("  x{j}: got={g:#x} want={w:#x}"); }
                }
                for j in 0..4 {
                    let g0 = u64::from_le_bytes(got[32+j*16..32+j*16+8].try_into().unwrap());
                    let g1 = u64::from_le_bytes(got[32+j*16+8..32+j*16+16].try_into().unwrap());
                    let w0 = u64::from_le_bytes(want[32+j*16..32+j*16+8].try_into().unwrap());
                    let w1 = u64::from_le_bytes(want[32+j*16+8..32+j*16+16].try_into().unwrap());
                    if g0 != w0 || g1 != w1 { eprintln!("  q{j}: got={g0:016x}{g1:016x} want={w0:016x}{w1:016x}"); }
                }
            }
        } else { ram_ok.push(name.clone()); }
    }
    eprintln!("matched {}/{}, mismatches {mism}", ram_ok.len(), n);
    assert_eq!(mism, 0, "NEON mismatches");
}
