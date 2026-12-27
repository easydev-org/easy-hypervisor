//! Differential check on the real arm64 kernel Image: run a fixed budget with JIT and with the
//! interpreter and compare architectural state (registers, PC, stop). Ignored unless the image is
//! present at EHYP_ARM64_IMAGE (or /tmp/ubboot/Image).

#![cfg(all(target_arch = "x86_64", unix))]

use easy_hypervisor_vmm::arch::aarch64::tcg::{bus::Bus, cpu::Aarch64, Cpu};

#[test]
#[ignore]
fn kernel_boot_jit_vs_interp() {
    let path = std::env::var("EHYP_ARM64_IMAGE").unwrap_or_else(|_| "/tmp/ubboot/Image".into());
    let Ok(image) = std::fs::read(&path) else { eprintln!("skip: no image at {path}"); return; };
    let n: u64 = std::env::var("EHYP_DIFF_N").ok().and_then(|v| v.parse().ok()).unwrap_or(2_000_000);
    let mut results = Vec::new();
    for jit in [true, false] {
        let mut bus = Bus::new(0x4000_0000, 2048 << 20);
        bus.load(0x4000_0000, &image).unwrap();
        let mut cpu = Aarch64::new(0);
        cpu.set_jit_enabled(jit);
        cpu.set_pc(0x4000_0000);
        cpu.set_reg(0, 0x4000_1000);
        let (ran, stop) = cpu.run_tcg(&mut bus, n);
        let regs: Vec<u64> = (0..31).map(|r| cpu.reg(r)).collect();
        results.push((regs, cpu.sp(), cpu.pc(), ran, format!("{stop:?}")));
    }
    let (rj, spj, pcj, ranj, sj) = &results[0];
    let (ri, spi, pci, rani, si) = &results[1];
    if (rj, spj, pcj) != (ri, spi, pci) || sj != si {
        for r in 0..31 {
            if rj[r] != ri[r] {
                eprintln!("x{r}: jit={:#x} interp={:#x}", rj[r], ri[r]);
            }
        }
        panic!("kernel diff mismatch: jit ran={ranj} pc={pcj:#x} stop={sj}; interp ran={rani} pc={pci:#x} stop={si}; sp jit={spj:#x} interp={spi:#x}");
    }
    eprintln!("kernel {path}: {n} instructions identical (pc={pcj:#x}, ran={ranj})");
}
