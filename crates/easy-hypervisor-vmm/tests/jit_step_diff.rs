//! Fine-grained JIT-vs-interpreter differential check on the real arm64 kernel Image: run both
//! with the same chunked budget, and on divergence bisect down to the exact instruction.

#![cfg(all(target_arch = "x86_64", unix))]

use easy_hypervisor_vmm::arch::aarch64::tcg::{bus::Bus, cpu::Aarch64, Cpu};

fn state(cpu: &Aarch64) -> (Vec<u64>, u64, u64) {
    ((0..31).map(|r| cpu.reg(r)).collect(), cpu.sp(), cpu.pc())
}

#[test]
#[ignore]
fn kernel_step_diff() {
    let path = std::env::var("EHYP_ARM64_IMAGE").unwrap_or_else(|_| "/tmp/ubboot/Image".into());
    let Ok(image) = std::fs::read(&path) else { eprintln!("skip: no image at {path}"); return; };
    let n: u64 = std::env::var("EHYP_DIFF_N").ok().and_then(|v| v.parse().ok()).unwrap_or(100_000);
    let chunk: u64 = std::env::var("EHYP_CHUNK").ok().and_then(|v| v.parse().ok()).unwrap_or(50);
    // Mirror the virt machine's load_image_and_dtb: Image at 0x4000_0000, initrd 2 MiB-aligned
    // after image_size, DTB after initrd, x0 = DTB.
    let initrd = std::env::var("EHYP_INITRD").ok().and_then(|p| std::fs::read(&p).ok());
    let image_size = u64::from_le_bytes(image[0x10..0x18].try_into().unwrap()).max(image.len() as u64);
    let mem_size: u64 = (std::env::var("EHYP_MEM_MIB").ok().and_then(|v| v.parse::<u64>().ok()).unwrap_or(2048)) << 20;
    let mut next_free = (0x4000_0000u64 + image_size + 0xfff) & !0xfff;
    let mut initrd_range = None;
    if let Some(rd) = initrd.as_ref() {
        let start = (0x4000_0000u64 + image_size + 0x1f_ffff) & !0x1f_ffff;
        initrd_range = Some((start, start + rd.len() as u64));
        next_free = (start + rd.len() as u64 + 0xfff) & !0xfff;
    }
    let dtb_addr = next_free;
    let cmdline = std::env::var("EHYP_CMDLINE").unwrap_or_else(|_| "console=ttyAMA0 earlycon=pl011,0x09000000 rdinit=/sbin/init".into());
    let dtb = easy_hypervisor_vmm::arch::aarch64::boot::build_virt_dtb(1, mem_size, &cmdline, &[], initrd_range, dtb_addr, 0x10000, false);
    let fresh = || {
        let mut bus = Bus::new(0x4000_0000, mem_size as usize);
        bus.load(0x4000_0000, &image).unwrap();
        if let Some(rd) = initrd.as_ref() {
            bus.load(initrd_range.unwrap().0, rd).unwrap();
        }
        bus.load(dtb_addr, &dtb).unwrap();
        let mut c = Aarch64::new(0);
        c.set_pc(0x4000_0000);
        c.set_reg(0, dtb_addr);
        (bus, c)
    };
    let (mut bj, mut cj) = fresh();
    let (mut bi, mut ci) = fresh();
    cj.set_jit_enabled(true);
    ci.set_jit_enabled(false);
    let mut total = 0u64;
    while total < n {
        let (rj, sj) = cj.run_tcg(&mut bj, chunk);
        let (ri, si) = ci.run_tcg(&mut bi, chunk);
        total += chunk;
        let pj = state(&cj);
        let pi = state(&ci);
        if rj != ri {
            eprintln!("instruction COUNT differs in chunk ending at {total}: jit={rj} interp={ri} (budget {chunk}); interp pc={:#x} jit pc={:#x}", pi.2, pj.2);
        }
        if pj != pi || sj != si {
            if rj == ri && pj != pi {
                eprintln!("same count, state diff at total={total}: pc jit={:#x} interp={:#x}",
                    pj.2, pi.2);
                for r in 0..31 { if pj.0[r] != pi.0[r] { eprintln!("  end x{r}: jit={:#x} interp={:#x}", pj.0[r], pi.0[r]); } }
                if pj.1 != pi.1 { eprintln!("  end sp: jit={:#x} interp={:#x}", pj.1, pi.1); }
            }
            // Replay the same prefix with the same chunk size (chunk-1 chunks, then a 1-insn chunk).
            let (mut bj2, mut cj2) = fresh();
            let (mut bi2, mut ci2) = fresh();
            cj2.set_jit_enabled(true);
            ci2.set_jit_enabled(false);
            let mut t = 0u64;
            while t + 1 < total - chunk {
                let step = chunk.min(total - chunk - t);
                let _ = cj2.run_tcg(&mut bj2, step);
                let _ = ci2.run_tcg(&mut bi2, step);
                t += step;
                if state(&cj2) != state(&ci2) {
                    eprintln!("replay diverged at t={t} (chunk {step})");
                    break;
                }
            }
            eprintln!("replay up to {} ok, pre-chunk pc jit={:#x} interp={:#x}", total - chunk, cj2.pc(), ci2.pc());
            eprintln!("main run pre-chunk state would be compared; main chunk budget={chunk}");
            {
                let (mut bj3, mut cj3) = fresh();
                let (mut bi3, mut ci3) = fresh();
                cj3.set_jit_enabled(true);
                ci3.set_jit_enabled(false);
                let mut t3 = 0u64;
                while t3 + chunk <= total - chunk {
                    let _ = cj3.run_tcg(&mut bj3, chunk);
                    let _ = ci3.run_tcg(&mut bi3, chunk);
                    t3 += chunk;
                }
                eprintln!("main-prefix replay at t3={t3}: jit pc={:#x} interp pc={:#x} equal={}", cj3.pc(), ci3.pc(), state(&cj3)==state(&ci3));
            }
            let a0 = state(&cj2);
            let b0 = state(&ci2);
            if a0 != b0 {
                for r in 0..31 { if a0.0[r] != b0.0[r] { eprintln!("pre x{r}: jit={:#x} interp={:#x}", a0.0[r], b0.0[r]); } }
                panic!("prefix replay divergence");
            }
            for k in 0..chunk {
                let prev_pc = ci2.pc();
                let _ = cj2.run_tcg(&mut bj2, 1);
                let _ = ci2.run_tcg(&mut bi2, 1);
                let a = state(&cj2);
                let b = state(&ci2);
                if a != b {
                    let pc = b.2;
                    let word = if pc >= 0x4000_0000 && ((pc - 0x4000_0000) as usize + 4) <= image.len() {
                        u32::from_le_bytes(image[(pc - 0x4000_0000) as usize..][..4].try_into().unwrap())
                    } else { 0 };
                    let ew = if prev_pc >= 0x4000_0000 && ((prev_pc - 0x4000_0000) as usize + 4) <= image.len() {
                        u32::from_le_bytes(image[(prev_pc - 0x4000_0000) as usize..][..4].try_into().unwrap())
                    } else { 0 };
                    eprintln!("first divergence at instruction {} after executing pc={:#x} insn={:#010x} (next pc interp={:#x} insn={:#010x}, jit pc={:#x})", total - chunk + k + 1, prev_pc, ew, pc, word, a.2);
                    for r in 0..31 {
                        if a.0[r] != b.0[r] { eprintln!("  x{r}: jit={:#x} interp={:#x}", a.0[r], b.0[r]); }
                    }
                    if a.1 != b.1 { eprintln!("  sp: jit={:#x} interp={:#x}", a.1, b.1); }
                    panic!("first divergence");
                }
            }
            eprintln!("chunk-local replay showed no per-insn divergence (state only differs after the run?!)");
            panic!("chunk diff");
        }
    }
    eprintln!("{total} insns identical in {chunk}-insn chunks");
}
