//! BSP run loop (MicroVm::run), split out of lib.rs.

#![allow(unused_imports)]
use crate::*;

/// Translate a guest virtual address to guest physical via the x86-64 4-level page tables rooted at
/// `cr3` (physical base). Returns None if any level is not present. Reads page tables straight from
/// guest RAM.
fn virt_to_phys(mem: &vm_memory::GuestMemoryMmap, cr3: u64, va: u64) -> Option<u64> {
    let cr3_base = cr3 & 0x000f_ffff_ffff_f000;
    let pml4e = read8(mem, cr3_base + (((va >> 39) & 0x1ff) * 8))?;
    if pml4e & 1 == 0 {
        return None;
    }
    let pdpt = pml4e & 0x000f_ffff_ffff_f000;
    let pdpte = read8(mem, pdpt + (((va >> 30) & 0x1ff) * 8))?;
    if pdpte & 1 == 0 {
        return None;
    }
    if pdpte & 0x80 != 0 {
        // 1 GiB page
        return Some((pdpte & 0x000f_ffff_c000_0000) | (va & 0x3fff_ffff));
    }
    let pd = pdpte & 0x000f_ffff_ffff_f000;
    let pde = read8(mem, pd + (((va >> 21) & 0x1ff) * 8))?;
    if pde & 1 == 0 {
        return None;
    }
    if pde & 0x80 != 0 {
        // 2 MiB page
        return Some((pde & 0x000f_ffff_ffe0_0000) | (va & 0x1f_ffff));
    }
    let pt = pde & 0x000f_ffff_ffff_f000;
    let pte = read8(mem, pt + (((va >> 12) & 0x1ff) * 8))?;
    if pte & 1 == 0 {
        return None;
    }
    Some((pte & 0x000f_ffff_ffff_f000) | (va & 0xfff))
}

/// Resolve a virtual address through classic i386 two-level paging (32-bit, non-PAE).
///
/// `virt_to_phys` above walks 4-level x86_64 tables, so it can never resolve an i386 kernel or loader.
/// MEASURED with ReactOS: RIP samples at `0x8049_4ed2`, `0x8058_36xx` and `0x8092_f9xx` with a valid
/// `CR3=0x331e000` all reported NOT-MAPPED through the 4-level walk, which is why several earlier
/// rounds concluded the addresses were "stale" and could not disassemble them. With this walk they
/// resolve to physical `0x49_4ed2`, `0x58_36xx`, `0x92_f9xx` (identity mapped) and the code at each is
/// real kernel/loader code. Any i386 guest needs this to be debuggable at all.
fn virt_to_phys32(mem: &vm_memory::GuestMemoryMmap, cr3: u64, va: u64) -> Option<u64> {
    if va > 0xffff_ffff {
        return None;
    }
    let cr3_base = cr3 & 0x000f_ffff_ffff_f000;
    // Page directory entry: covers a 4 MiB region.
    let pde = read4u32(mem, cr3_base + (((va >> 22) & 0x3ff) * 4))?;
    if pde & 1 == 0 {
        return None;
    }
    if pde & 0x80 != 0 {
        // 4 MiB page (PSE).
        return Some(u64::from((pde & 0xffc0_0000) | ((va as u32) & 0x003f_ffff)));
    }
    let pt = u64::from(pde & 0xffff_f000);
    let pte = read4u32(mem, pt + (((va >> 12) & 0x3ff) * 4))?;
    if pte & 1 == 0 {
        return None;
    }
    Some(u64::from((pte & 0xffff_f000) | ((va as u32) & 0xfff)))
}

/// Read 4 bytes of guest physical memory (best-effort; None on error).
fn read4u32(mem: &vm_memory::GuestMemoryMmap, addr: u64) -> Option<u32> {
    let mut b = [0u8; 4];
    mem.read_slice(&mut b, vm_memory::GuestAddress(addr)).ok()?;
    Some(u32::from_le_bytes(b))
}

fn read8(mem: &vm_memory::GuestMemoryMmap, addr: u64) -> Option<u64> {
    let mut b = [0u8; 8];
    mem.read_slice(&mut b, vm_memory::GuestAddress(addr)).ok()?;
    Some(u64::from_le_bytes(b))
}

/// Read 4 bytes of guest physical memory (best-effort; None on error).
fn read4(mem: &vm_memory::GuestMemoryMmap, addr: u64) -> Option<[u8; 4]> {
    let mut b = [0u8; 4];
    mem.read_slice(&mut b, vm_memory::GuestAddress(addr)).ok()?;
    Some(b)
}

/// Write 4 bytes of guest physical memory (best-effort).
fn write4(mem: &vm_memory::GuestMemoryMmap, addr: u64, b: [u8; 4]) -> Option<()> {
    mem.write_slice(&b, vm_memory::GuestAddress(addr)).ok()
}

impl MicroVm {
    pub fn run(&mut self) -> Result<(), VmmError> {
        self.ctl.shutdown.store(false, std::sync::atomic::Ordering::SeqCst);
        self.ctl.vm_stop.store(false, std::sync::atomic::Ordering::SeqCst);
        self.ctl.bsp_entered_guest.store(false, std::sync::atomic::Ordering::SeqCst);
        crate::control::register_active(&self.ctl);
        // Startup restore (`run --restore <snap>`): pause the loop, let it load the snapshot on the
        // BSP thread (which owns the vCPU fd), then resume. The watcher thread polls the result.
        if let Some(rp) = crate::snapshot::take_startup_restore() {
            let (host, len) = self.ram_region();
            if host != 0 {
                self.ctl.pause_vm();
                crate::snapshot::request_load(&rp, (host, len));
                tracing::info!(snapshot = %rp, "startup restore requested; VM paused until loaded");
                std::thread::spawn(|| {
                    let mut waited = 0;
                    loop {
                        if let Some(r) = crate::snapshot::take_result() {
                            match r {
                                Ok(()) => tracing::info!("startup restore complete; resuming"),
                                Err(e) => tracing::error!(err = %e, "startup restore failed; resuming"),
                            }
                            crate::resume_vm();
                            return;
                        }
                        if waited >= 15000 {
                            tracing::error!("startup restore timed out; resuming");
                            crate::resume_vm();
                            return;
                        }
                        std::thread::sleep(std::time::Duration::from_millis(10));
                        waited += 10;
                    }
                });
            }
        }
        {
            use std::os::unix::io::AsRawFd;
        }
        if crate::envcfg::flag("EHYP_DUMP_IRQCHIP") {
            // DIAGNOSTIC: dump the in-kernel IOAPIC/PIC state periodically so we can see whether the
            // guest actually programmed the GSI (e.g. AHCI INTx 11) and whether the LAPIC has pending
            // IRR bits.
            let vm = self.vm.clone();
            std::thread::spawn(move || {
                for round in 0..30 {
                    std::thread::sleep(std::time::Duration::from_secs(2));
                    let mut chip: kvm_bindings::kvm_irqchip = Default::default();
                    chip.chip_id = kvm_bindings::KVM_IRQCHIP_IOAPIC;
                    match vm.get_irqchip(&mut chip) {
                        Ok(()) => {
                            // SAFETY: chip_id selects the ioapic union member.
                            let io = unsafe { &chip.chip.ioapic };
                            let mut out = format!("IRQCHIP round={} ioapic id={} sel={:#x}\n", round, io.id, io.ioregsel);
                            for i in 0..24usize {
                                let bits = unsafe { io.redirtbl[i].bits };
                                out.push_str(&format!("  rte[{:2}]={:#018x}\n", i, bits));
                            }
                            out.push_str(&format!("  irr={:#x}\n", io.irr));
                            eprint!("{}", out);
                        }
                        Err(e) => eprintln!("IRQCHIP get_ioapic err={}", e),
                    }
                    for (name, id) in [("pic0", kvm_bindings::KVM_IRQCHIP_PIC_MASTER), ("pic1", kvm_bindings::KVM_IRQCHIP_PIC_SLAVE)] {
                        let mut c2: kvm_bindings::kvm_irqchip = Default::default();
                        c2.chip_id = id;
                        if vm.get_irqchip(&mut c2).is_ok() {
                            let p = unsafe { &c2.chip.pic };
                            eprintln!("IRQCHIP {} irr={:#x} imr={:#x} isr={:#x} elcr={:#x} base={:#x}", name, p.irr, p.imr, p.isr, p.elcr, p.irq_base);
                        }
                    }
                }
            });
        }
        if crate::envcfg::flag("EHYP_DUMP_RIP") {
            let mem = self.memory.clone();
            let ctl_dbg = self.ctl.clone();
            std::thread::spawn(move || {
                // Wait for the guest to reach its steady spin, then sample & dump code around RIP.
                std::thread::sleep(std::time::Duration::from_secs(60));
                for round in 0..20 {
                    let rip = ctl_dbg.sample_rip.load(std::sync::atomic::Ordering::Relaxed);
                    let cr3 = ctl_dbg.sample_cr3.load(std::sync::atomic::Ordering::Relaxed);
                    if rip != 0 {
                        if let Some(pa) = virt_to_phys(&mem, cr3, rip) {
                            let base = pa & !0x3f;
                            let mut buf = vec![0u8; 256];
                            let _ = mem.read_slice(&mut buf, vm_memory::GuestAddress(base));
                            let path = format!("/tmp/ehyp_rip_{}.bin", round);
                            let mut out = format!("rip={:#x} cr3={:#x} phys={:#x} base={:#x}\n", rip, cr3, pa, base);
                            for (i, chunk) in buf.chunks(16).enumerate() {
                                out.push_str(&format!("{:016x}: ", base + (i * 16) as u64));
                                for b in chunk { out.push_str(&format!("{:02x} ", b)); }
                                out.push('\n');
                            }
                            let _ = std::fs::write(&path, out);
                            eprintln!("DUMP_RIP round={} rip={:#x} pa={:#x} -> {}", round, rip, pa, path);
                        } else {
                            eprintln!("DUMP_RIP round={} rip={:#x} cr3={:#x} NOT-MAPPED", round, rip, cr3);
                        }
                    }
                    std::thread::sleep(std::time::Duration::from_secs(3));
                }
            });
        }
        // DIAGNOSTIC: walk the guest's i386 page directory and dump every present PDE with its
        // RW / PS bits, plus the physical base it maps. `EHYP_WALK_PD=1`.
        //
        // WHY: ReactOS asserts `PointerPte->Write` in two places (cpu.c KiI386PentiumLockErrataFixup
        // and kiinit.c KiMarkPageAsReadOnly) right after KiInitMachineDependent /
        // Ki386CreateIdentityMap build identity-map pages. A 4 MiB PSE entry that is Present but not
        // Writable (PS=1, RW=0) is exactly the shape that would fail those asserts, and nothing else
        // we have can see it: virt_to_phys32 resolves a single address, it cannot enumerate the PD.
        if crate::envcfg::flag("EHYP_WALK_PD") {
            let mem = self.memory.clone();
            let ctl_dbg = self.ctl.clone();
            std::thread::spawn(move || {
                std::thread::sleep(std::time::Duration::from_secs(50));
                for round in 0..3 {
                    let cr3 = ctl_dbg.sample_cr3.load(std::sync::atomic::Ordering::Relaxed);
                    if cr3 == 0 {
                        eprintln!("WALK_PD round={} cr3=0 (paging off)", round);
                        std::thread::sleep(std::time::Duration::from_secs(3));
                        continue;
                    }
                    let base = cr3 & 0xffff_f000;
                    let mut out = format!("cr3={:#x} pd_base={:#x}\n", cr3, base);
                    let mut present = 0usize;
                    let mut large = 0usize;
                    let mut large_ro = 0usize;
                    let mut small_ro = 0usize;
                    for i in 0..1024u64 {
                        let pde = match read4u32(&mem, base + i * 4) {
                            Some(v) => v,
                            None => break,
                        };
                        if pde & 1 == 0 {
                            continue;
                        }
                        present += 1;
                        let rw = (pde >> 1) & 1;
                        let ps = (pde >> 7) & 1;
                        if ps == 1 {
                            large += 1;
                            if rw == 0 {
                                large_ro += 1;
                            }
                        } else if rw == 0 {
                            small_ro += 1;
                        }
                        // va = i << 22
                        out.push_str(&format!(
                            "  pde[{:4}] va={:#010x} val={:#010x} P=1 RW={} US={} PS={} base={:#x}\n",
                            i, i << 22, pde, rw, (pde >> 2) & 1, ps,
                            if ps == 1 { pde & 0xffc0_0000 } else { pde & 0xffff_f000 }
                        ));
                    }
                    out.push_str(&format!(
                        "SUMMARY present={} large={} large_ro={} small_ro={}\n",
                        present, large, large_ro, small_ro
                    ));
                    let _ = std::fs::write(format!("/tmp/ehyp_pd_{}.txt", round), &out);
                    eprintln!("WALK_PD round={} present={} large={} large_ro={} small_ro={}",
                        round, present, large, large_ro, small_ro);
                    std::thread::sleep(std::time::Duration::from_secs(3));
                }
            });
        }
        // DIAGNOSTIC: dump guest PHYSICAL memory directly. `EHYP_DUMP_PA=<hex>` (+ EHYP_DUMP_LEN),
        // repeated every 12 s. Unlike EHYP_DUMP_VA this needs no page tables, so it works before the
        // guest has built them - which is the case for the kernel's data segment early in boot
        // (MEASURED: KiBugCheckData at 0x8062a4f4 walked to "<unmapped>" right when it mattered).
        if let Some(pa) = crate::envcfg::get("EHYP_DUMP_PA").and_then(|v| {
            let t = v.trim();
            u64::from_str_radix(t.trim_start_matches("0x"), 16).ok()
        }) {
            let len: u64 = crate::envcfg::get("EHYP_DUMP_LEN")
                .and_then(|v| v.parse().ok())
                .unwrap_or(0x40);
            let mem = self.memory.clone();
            std::thread::spawn(move || {
                for round in 0..8 {
                    std::thread::sleep(std::time::Duration::from_secs(12));
                    let mut out = String::new();
                    out.push_str(&format!("DUMP_PA round={} pa={:#x} len={:#x}\n", round, pa, len));
                    let mut off = 0u64;
                    while off < len {
                        let a = pa + off;
                        let mut b = [0u8; 16];
                        let n = ((len - off).min(16)) as usize;
                        match mem.read_slice(&mut b[..n], vm_memory::GuestAddress(a)) {
                            Ok(()) => {
                                let hex: Vec<String> =
                                    b[..n].iter().map(|x| format!("{:02x}", x)).collect();
                                let asc: String = b[..n]
                                    .iter()
                                    .map(|&c| if (0x20..0x7f).contains(&c) { c as char } else { '.' })
                                    .collect();
                                out.push_str(&format!("  {:#010x}: {}  {}\n", a, hex.join(" "), asc));
                            }
                            Err(_) => out.push_str(&format!("  {:#010x}: <out of RAM>\n", a)),
                        }
                        off += 16;
                    }
                    eprintln!("{}", out);
                }
            });
        }
        // DIAGNOSTIC: search guest RAM for an ASCII needle. `EHYP_SEARCH_MEM=<text>`.
        //
        // WHY: the kernel prints "Command Line: ..." from LoaderBlock->LoadOptions, and whether that
        // string contains "DEBUG" decides EnableKd in KdInitSystem. Reading the string the kernel
        // actually received settles that without guessing at loader behaviour.
        if let Some(needle) = crate::envcfg::get("EHYP_SEARCH_MEM") {
            let mem = self.memory.clone();
            std::thread::spawn(move || {
                std::thread::sleep(std::time::Duration::from_secs(30));
                let pat = needle.as_bytes().to_vec();
                let mut buf = vec![0u8; 1 << 20];
                let mut addr = 0u64;
                let limit = 0x4000_0000u64;
                let mut hits = 0;
                while addr < limit {
                    let n = buf.len();
                    if mem.read_slice(&mut buf, vm_memory::GuestAddress(addr)).is_err() {
                        break;
                    }
                    let mut i = 0usize;
                    while i + pat.len() <= n {
                        if &buf[i..i + pat.len()] == pat.as_slice() {
                            let pa = addr + i as u64;
                            // print the surrounding printable run
                            let start = i.saturating_sub(16);
                            let end = (i + 120).min(n);
                            let run: String = buf[start..end]
                                .iter()
                                .map(|&c| if (0x20..0x7f).contains(&c) { c as char } else { '.' })
                                .collect();
                            eprintln!("SEARCH pa={:#x} ctx={:?}", pa, run);
                            hits += 1;
                            if hits >= 12 {
                                eprintln!("SEARCH done");
                                return;
                            }
                        }
                        i += 1;
                    }
                    addr += n as u64;
                }
                eprintln!("SEARCH done hits={}", hits);
            });
        }
        // DIAGNOSTIC: find every loaded PE image in guest RAM. `EHYP_SCAN_PE=1`.
        //
        // Kernel-mode images are identity mapped with offset 0x80000000 (MEASURED: virt
        // 0x80494ed2 -> phys 0x494ed2), so an image whose physical start is X runs at
        // 0x80000000 + X. That lets a sampled RIP be attributed to the right module instead of
        // being guessed from two known bases.
        // DIAGNOSTIC: dump guest *virtual* memory at a fixed address, translated through the live
        // CR3. `EHYP_DUMP_VA=<hex>` (e.g. 0xaf779340) with optional `EHYP_DUMP_LEN` (default 0x100).
        //
        // WHY: a stall or exception loop can only be explained from the structures the kernel is
        // looking at. MEASURED need on ReactOS: the ring showed a repeating
        // KdpReport -> KiDispatchException -> KdExitDebugger -> KiRestoreProcessorControlState cycle,
        // and telling which exception it was required reading the KTRAP_FRAME / EXCEPTION_RECORD that
        // live on that stack, which a guest-physical dump cannot locate without the page walk.
        if let Some(va) = crate::envcfg::get("EHYP_DUMP_VA").and_then(|v| {
            let t = v.trim();
            u64::from_str_radix(t.trim_start_matches("0x"), 16).ok()
        }) {
            let len: u64 = crate::envcfg::get("EHYP_DUMP_LEN")
                .and_then(|v| v.parse().ok())
                .unwrap_or(0x100);
            let mem = self.memory.clone();
            let ctl_dbg = self.ctl.clone();
            std::thread::spawn(move || {
                for round in 0..6 {
                    std::thread::sleep(std::time::Duration::from_secs(12));
                    // The vCPU's CR3 is published by the sampler when enabled; otherwise use the one
                    // captured here (EHYP_DUMP_CR3) so the dump works without the sampler on.
                    let cr3 = crate::envcfg::get("EHYP_DUMP_CR3")
                        .and_then(|v| u64::from_str_radix(v.trim().trim_start_matches("0x"), 16).ok())
                        .unwrap_or_else(|| {
                            ctl_dbg.sample_cr3.load(std::sync::atomic::Ordering::Relaxed)
                        });
                    if cr3 == 0 {
                        eprintln!("DUMP_VA round={} cr3=0 (no paging?)", round);
                        continue;
                    }
                    let mut out = String::new();
                    out.push_str(&format!("DUMP_VA round={} va={:#x} cr3={:#x} len={:#x}\n", round, va, cr3, len));
                    let mut off = 0u64;
                    while off < len {
                        let a = va + off;
                        match virt_to_phys(&mem, cr3, a)
                            .or_else(|| virt_to_phys32(&mem, cr3, a))
                        {
                            Some(pa) => {
                                let mut b = [0u8; 16];
                                let n = ((len - off).min(16)) as usize;
                                if mem.read_slice(&mut b[..n], vm_memory::GuestAddress(pa)).is_ok() {
                                    let hex: Vec<String> =
                                        b[..n].iter().map(|x| format!("{:02x}", x)).collect();
                                    let asc: String = b[..n]
                                        .iter()
                                        .map(|&c| if (0x20..0x7f).contains(&c) { c as char } else { '.' })
                                        .collect();
                                    out.push_str(&format!("  {:#010x} (pa {:#x}): {}  {}\n", a, pa, hex.join(" "), asc));
                                }
                            }
                            None => {
                                out.push_str(&format!("  {:#010x}: <unmapped>\n", a));
                            }
                        }
                        off += 16;
                    }
                    eprintln!("{}", out);
                }
            });
        }
        if crate::envcfg::flag("EHYP_SCAN_PE") {
            let mem = self.memory.clone();
            std::thread::spawn(move || {
                std::thread::sleep(std::time::Duration::from_secs(45));
                let mut buf = vec![0u8; 0x1000];
                let mut addr = 0u64;
                let limit = 0x1000_0000u64;
                while addr < limit {
                    if mem.read_slice(&mut buf, vm_memory::GuestAddress(addr)).is_err() {
                        break;
                    }
                    let mut off = 0usize;
                    while off + 0x100 < buf.len() {
                        if &buf[off..off + 2] == b"MZ" {
                            let e = u32::from_le_bytes([
                                buf[off + 0x3c],
                                buf[off + 0x3d],
                                buf[off + 0x3e],
                                buf[off + 0x3f],
                            ]) as usize;
                            let pe = off + e;
                            if e > 0 && pe + 0x60 < buf.len() && &buf[pe..pe + 4] == b"PE\0\0" {
                                let opt = pe + 0x18;
                                let magic =
                                    u16::from_le_bytes([buf[opt], buf[opt + 1]]);
                                if magic == 0x10b || magic == 0x20b {
                                    let ib = u32::from_le_bytes([
                                        buf[opt + 0x1c],
                                        buf[opt + 0x1d],
                                        buf[opt + 0x1e],
                                        buf[opt + 0x1f],
                                    ]);
                                    let sz = u32::from_le_bytes([
                                        buf[opt + 0x38],
                                        buf[opt + 0x39],
                                        buf[opt + 0x3a],
                                        buf[opt + 0x3b],
                                    ]);
                                    let phys = addr + off as u64;
                                    eprintln!(
                                        "PE phys={:#x} runtime_base={:#x} declared_ib={:#x} size={:#x}",
                                        phys,
                                        phys | 0x8000_0000,
                                        ib,
                                        sz
                                    );
                                }
                            }
                        }
                        off += 0x100;
                    }
                    addr += 0x1000;
                }
                eprintln!("PE scan done");
            });
        }
        let mut vcpu = self
            .vm
            .create_vcpu(0)
            .map_err(|e| VmmError::Kvm(format!("create_vcpu(0): {e}")))?;
        // Match qemu: pin the TSC frequency to the host's so the guest's TSC-deadline timer arms
        // against a correct rate. MEASURED: qemu does KVM_GET_TSC_KHZ/KVM_SET_TSC_KHZ; without a
        // sane TSC rate the deadline timer mis-arms. Remember it so CPUID 0x15/0x16 (the guest's own
        // TSC-rate derivation, used when there is no in-kernel PIT to calibrate against — i.e. in
        // split-irqchip) reports the SAME frequency; a mismatch makes every TSC-deadline arm late and
        // the idle vCPU never wakes.
        let tsc_khz = vcpu.get_tsc_khz().ok().filter(|k| *k > 0);
        // = KVM_SET_CPUID2 IS MANDATORY, AND ITS ABSENCE IS WHY THE KERNEL HALTED ==============
        // MEASURED: without it the decompressor ran fine but the booted kernel executed `hlt` at
        // its very first instructions - Linux probes CPUID immediately on entry and a vCPU with no
        // CPUID model faults. We take the host-supported CPUID and hand it to the vCPU before the
        // first KVM_RUN. (The CPU model is the host's; pinning a specific model is a later concern.)
        let mut cpuid = self
            ._kvm
            .get_supported_cpuid(256usize)
            .map_err(|e| VmmError::Kvm(format!("get_supported_cpuid: {e}")))?;
        // Detect the HOST cpu vendor from the supported CPUID leaf 0 BEFORE we overwrite it with the
        // forced Skylake model. Several boot MSRs we mirror from qemu (IA32_ARCH_CAPABILITIES 0x10a,
        // IA32_BIOS_SIGN_ID 0x8b, PERF_CTL 0x345, MTRRcap 0xFE) are Intel-specific; on an AMD host
        // KVM_SET_MSRS rejects them, and a batched write aborts at the first failure so later MSRs
        // (MTRRdefType 0x2ff!) never apply — which makes FreeBSD log "inconsistent MTRRdefType" and
        // fail SMP AP bring-up ("AP #1 failed!"). We set MSRs individually and gate the Intel-only
        // ones on vendor so an AMD host gets a consistent MTRRdefType on every CPU.
        let host_is_intel = {
            let mut leaf0 = [0u8; 12];
            for e in cpuid.as_slice() {
                if e.function == 0 {
                    leaf0[0..4].copy_from_slice(&e.ebx.to_le_bytes());
                    leaf0[4..8].copy_from_slice(&e.edx.to_le_bytes());
                    leaf0[8..12].copy_from_slice(&e.ecx.to_le_bytes());
                    break;
                }
            }
            &leaf0 == b"GenuineIntel"
        };
        tracing::info!(host_is_intel, "host CPU vendor detected");
        // = KVM_CLOCK: THE GUEST'S TIME ONLY ADVANCES IF IT CAN SEE IT ======================
        // MEASURED: without kvm-clock the boot STALLS at 'Coldplug All udev Devices' with kernel time
        // frozen - the guest falls back to `tsc-early`, which cannot be a stable clocksource on this
        // host, and no timer IRQ wakes the idle vCPU. QEMU's microvm calls `kvmclock_create(true)`;
        // the guest half is discovering KVM_FEATURE_CLOCKSOURCE2 in CPUID leaf 0x40000001. We OR the
        // KVM-clock feature bits into that leaf so the guest arms MSR_KVM_SYSTEM_TIME and reads host
        // time directly - no interrupt needed for the clock to tick.
        //   bit 0  KVM_FEATURE_CLOCKSOURCE      (legacy MSR 0x11)
        //   bit 3  KVM_FEATURE_CLOCKSOURCE2      (MSR_KVM_SYSTEM_TIME_NEW)
        //   bit 24 KVM_FEATURE_CLOCKSOURCE_STABLE_BIT
        let entries = cpuid.as_mut_slice();
        // Always present the hypervisor bit (leaf1 ECX bit31); KVM's supported cpuid already sets it
        // for -cpu host, but be explicit so kvm-clock never silently disables.
        for e in entries.iter_mut() {
            if e.function == 1 && e.index == 0 {
                e.ecx |= 1 << 31;
            }
        }
        // Apply the configured CPU model (skylake-client-v4 | x86-64-v3 | epyc-rome-v3 | host).
        // `host` passes KVM's supported CPUID through unchanged.
        if self.cpu_model != easy_hypervisor_config::CpuModel::Host {
            // Build the guest CPUID from the closed model spec. The host KVM table is consulted
            // ONLY for KVM capability masks, the hardware XSAVE layout (leaf 0xD) and KVM's own
            // hypervisor leaves; identity/topology/cache/legacy leaves are model-defined so two
            // hosts of different vendors produce the same guest CPUID (see build_cpu_model).
            let v = cpumodel::build_cpu_model(
                cpuid.as_slice(),
                self.ctl.tsc_deadline_ok.load(std::sync::atomic::Ordering::Relaxed),
                0,
                self.vcpus as u32,
                tsc_khz.unwrap_or(0),
                self.cpu_model,
                self.acpi_flags.madt_xapic && !self.acpi_flags.madt_both,
                &self.cpu_features,
            );
            if let Ok(mut cpuid2) = kvm_bindings::CpuId::new(v.len()) {
                for (slot, ent) in cpuid2.as_mut_slice().iter_mut().zip(v.iter()) {
                    *slot = *ent;
                }
                cpuid = cpuid2;
            }
        }
        // = KVM PV TIMING INFO (CPUID 0x40000010): TSC + local-APIC bus frequency ==========
        // MEASURED/参照 CH (arch/src/x86_64/mod.rs): the host's KVM supported-CPUID does NOT include
        // 0x40000010; Cloud Hypervisor APPENDS it explicitly with EAX=tsc_khz, EBX=1000000 (KVM's
        // hardcoded 1GHz APIC bus). A Linux KVM guest reads THIS leaf to learn the exact TSC rate
        // instead of calibrating. WITHOUT it (and with no in-kernel PIT to calibrate against, i.e.
        // split-irqchip) the guest derives the wrong TSC frequency, arms MSR_IA32_TSC_DEADLINE too late,
        // and the idle vCPU never wakes — the hard freeze at "clk: Disabling unused clocks". This is
        // the split-irqchip-only bug that FC (full irqchip + PIT) and CH (this leaf) never hit.
        if let Some(khz) = tsc_khz {
            let mut v: Vec<kvm_bindings::kvm_cpuid_entry2> = cpuid.as_slice().to_vec();
            cpumodel::add_tsc_timing_leaf(&mut v, khz);
            if let Ok(mut cpuid2) = kvm_bindings::CpuId::new(v.len()) {
                for (slot, ent) in cpuid2.as_mut_slice().iter_mut().zip(v.iter()) {
                    *slot = *ent;
                }
                cpuid = cpuid2;
            }
        }
        // DIAGNOSTIC: `EHYP_CPUID_OVERRIDE=<file>` replaces the final CPUID table with entries
        // parsed from a previous EHYP_CPUID_DUMP output. Lets us replay another host's guest-visible
        // CPUID (e.g. an AMD CI runner) on this host to bisect host-dependent guest failures.
        if let Some(path) = crate::envcfg::get("EHYP_CPUID_OVERRIDE") {
            if let Ok(text) = std::fs::read_to_string(&path) {
                let mut v: Vec<kvm_bindings::kvm_cpuid_entry2> = Vec::new();
                for line in text.lines() {
                    let line = line.trim();
                    if !line.starts_with("CPUID ") {
                        continue;
                    }
                    let mut e: kvm_bindings::kvm_cpuid_entry2 = Default::default();
                    let mut ok = true;
                    for tok in line.split_whitespace().skip(1) {
                        let Some((k, val)) = tok.split_once('=') else { continue; };
                        let x = match u32::from_str_radix(val.trim_start_matches("0x"), 16) {
                            Ok(x) => x,
                            Err(_) => { ok = false; break; }
                        };
                        match k {
                            "fn" => e.function = x,
                            "idx" => e.index = x,
                            "flags" => e.flags = x,
                            "eax" => e.eax = x,
                            "ebx" => e.ebx = x,
                            "ecx" => e.ecx = x,
                            "edx" => e.edx = x,
                            _ => {}
                        }
                    }
                    if ok {
                        v.push(e);
                    }
                }
                if !v.is_empty() {
                    if let Ok(mut c) = kvm_bindings::CpuId::new(v.len()) {
                        for (slot, ent) in c.as_mut_slice().iter_mut().zip(v.iter()) {
                            *slot = *ent;
                        }
                        cpuid = c;
                        eprintln!("CPUID_OVERRIDE loaded {} entries from {}", v.len(), path);
                    }
                }
            }
        }
        // DIAGNOSTIC: `EHYP_CPUID_DUMP=1` prints the final CPUID table handed to KVM (one line per
        // entry) to stderr/serve.log so guest-visible CPUID can be compared across hosts (e.g.
        // Intel vs AMD CI runners) without attaching a debugger.
        if crate::envcfg::flag("EHYP_CPUID_DUMP") {
            let mut ents: Vec<&kvm_bindings::kvm_cpuid_entry2> = cpuid.as_slice().iter().collect();
            ents.sort_by_key(|e| (e.function, e.index));
            for e in ents {
                eprintln!(
                    "CPUID fn={:#010x} idx={:#x} flags={:#x} eax={:#010x} ebx={:#010x} ecx={:#010x} edx={:#010x}",
                    e.function, e.index, e.flags, e.eax, e.ebx, e.ecx, e.edx
                );
            }
        }
        vcpu.set_cpuid2(&cpuid)
            .map_err(|e| VmmError::Kvm(format!("set_cpuid2: {e}")))?;
        // qemu sets KVM_SET_TSC_KHZ AFTER KVM_SET_CPUID2 (strace order). We used to do it before
        // SET_CPUID2 in setup_irqchip-adjacent code; KVM reads the TSC rate when priming the
        // TSC-deadline, so match qemu's ordering: pin the vCPU TSC rate right after CPUID.
        if let Some(khz) = tsc_khz {
            let _ = vcpu.set_tsc_khz(khz);
        }
        // = INITIALIZE FPU / XSAVE / XCRS LIKE FIRECRACKER + QEMU ==========================
        // Firecracker setup_fpu() sets a specific control word + MXCSR (fcw=0x37f, mxcsr=0x1f80);
        // without it the guest can start with a KVM-default FPU state that userspace doing FP
        // (systemd, hashing) trips over. Set it explicitly.
        {
            let fpu = kvm_bindings::kvm_fpu {
                fcw: 0x37f,
                mxcsr: 0x1f80,
                ..Default::default()
            };
            let _ = vcpu.set_fpu(&fpu);
        }
        // LINT0 = ExtINT (route the 8259 PIC through the LAPIC), LINT1 = NMI — exactly Firecracker's
        // set_lint() / qemu. Without LINT0=ExtINT the guest's legacy PIC interrupts are not delivered
        // through the LAPIC, and a guest that (re)programs the PIC (systemd/rc) can wedge waiting for
        // an IRQ that never arrives.
        {
            // (KVM_SET_LAPIC moved to AFTER set_sregs/set_regs below — see the note there.)
        }
        // qemu issues KVM_SET_VCPU_EVENTS + KVM_SET_MP_STATE after SET_LAPIC (strace-confirmed). The
        // vCPU_EVENTS reset clears the pending interrupt/NMI/SMI shadow state; MP_STATE=RUNNABLE lets
        // the vCPU run. Skipping these leaves KVM's vCPU in whatever reset state and can keep an idle
        // (HLT) vCPU from being woken by the LAPIC timer. Match qemu.
        {
            let events = kvm_bindings::kvm_vcpu_events::default();
            let _ = vcpu.set_vcpu_events(&events);
            let mp = kvm_bindings::kvm_mp_state {
                mp_state: kvm_bindings::KVM_MP_STATE_RUNNABLE,
            };
            let _ = vcpu.set_mp_state(mp);
            // Reset debug registers (qemu KVM_SET_DEBUGREGS): a stale DR6/DR7 can raise #DB and wedge
            // the vCPU. Default = all zero is the architectural reset.
            let dr = kvm_bindings::kvm_debugregs::default();
            let _ = vcpu.set_debug_regs(&dr);
        }

        // MEASURED (ioctl dump): qemu issues KVM_SET_XSAVE twice before RUN and we never do. A vCPU
        // whose XSAVE/XCR0 is unset can fault the guest's early FPU/AVX init. We round-trip the reset
        // state and set XCR0 to the architectural x87|SSE|AVX set the CPUID advertises, so FPU init
        // never faults.
        {
            if let Ok(xsave) = vcpu.get_xsave() {
                // SAFETY: `xsave` was just produced by get_xsave() for this same vcpu; set_xsave only reads it.
                let _ = unsafe { vcpu.set_xsave(&xsave) };
            }
            if let Ok(mut xcrs) = vcpu.get_xcrs() {
                // XCR0 bit0 x87 | bit1 SSE | bit2 AVX (the kernel enables more from CPUID later).
                if let Some(xcr0) = xcrs.xcrs.iter_mut().find(|x| x.xcr == 0) {
                    xcr0.value = 0x7; // x87 | SSE | AVX
                }
                let _ = vcpu.set_xcrs(&xcrs);
            }
        }
        // = BOOT MSRs mirroring qemu's direct-boot (acpi=off) MSR set ========================
        // Set each MSR INDIVIDUALLY (not in one batch): KVM_SET_MSRS stops at the first entry it
        // rejects, so a batched array with a read-only/Intel-only MSR first (MTRRcap 0xFE,
        // IA32_BIOS_SIGN_ID) would silently skip MTRRdefType 0x2ff on hosts that reject those — the
        // exact cause of the FreeBSD "inconsistent MTRRdefType" AP bring-up failure on AMD. Intel-only
        // MSRs are gated on `host_is_intel`.
        {
            let set_msr = |vcpu: &kvm_ioctls::VcpuFd, idx: u32, data: u64| {
                use kvm_bindings::{kvm_msr_entry, Msrs};
                if let Ok(mut m) = Msrs::new(1) {
                    m.as_mut_slice()[0] = kvm_msr_entry { index: idx, reserved: 0, data };
                    let _ = vcpu.set_msrs(&m);
                }
            };
            // MTRRdefType ENABLED + write-back on EVERY host (needed for consistent SMP MTRR).
            set_msr(&vcpu, 0x2ff, (1 << 11) | 0x6);
            set_msr(&vcpu, 0x1a0, 1); // MISC_ENABLE fast-string (portable boot hint)
            set_msr(&vcpu, 0x10, 0);  // IA32_TSC = 0 (CH parity)
            set_msr(&vcpu, 0x6e0, 0); // TSC_DEADLINE cleared
            // Per-entry writes are individually ignored if KVM on this host rejects an MSR, so
            // attempt the qemu boot MSRs on EVERY host vendor: gating them on host_is_intel left
            // AMD hosts without whatever KVM does accept (e.g. ARCH_CAPABILITIES is emulated by
            // KVM on AMD too and qemu writes it for -cpu host/Skylake).
            set_msr(&vcpu, 0xFE, 0x508);              // MTRRcap (read-only, Intel)
            set_msr(&vcpu, 0x8b, 0xd00042100000000);  // IA32_BIOS_SIGN_ID (Intel)
            set_msr(&vcpu, 0x10a, 0xc02a0eb);         // IA32_ARCH_CAPABILITIES (Intel-only)
            set_msr(&vcpu, 0x345, 0x2000);            // PERF_CTL (Intel)
            tracing::info!(host_is_intel, "boot MSRs applied (per-entry)");
        }
        // qemu additionally round-trips EVERY supported MSR, but that writes back the live host
        // IA32_TSC and can perturb TSC-deadline priming; ehyp follows Cloud Hypervisor and sets only
        // the explicit boot MSRs above.
        match self.kernel_format {
            #[cfg(feature = "boot-bzimage")]
            KernelFormat::BzImage => self.setup_long_mode(&mut vcpu, self.memory.as_ref(), self.entry_rip)?,
            #[cfg(not(feature = "boot-bzimage"))]
            KernelFormat::BzImage => {
                return Err(crate::device_support::missing("boot-bzimage", "a bzImage kernel"));
            }
            KernelFormat::Pvh => self.setup_pvh_boot(&mut vcpu, self.memory.as_ref(), self.entry_rip, false)?,
            #[cfg(feature = "boot-multiboot")]
            KernelFormat::Multiboot => self.setup_pvh_boot(&mut vcpu, self.memory.as_ref(), self.entry_rip, true)?,
            #[cfg(not(feature = "boot-multiboot"))]
            KernelFormat::Multiboot => {
                return Err(crate::device_support::missing("boot-multiboot", "a Multiboot kernel"));
            }
            KernelFormat::Uefi => self.setup_uefi_reset(&mut vcpu)?,
        }
        // = KVM_SET_LAPIC MUST COME AFTER SET_SREGS/SET_REGS (Cloud Hypervisor ordering) =====
        // CH set_state() does set_sregs BEFORE set_lapic because "SET_LAPIC must come after SET_SREGS,
        // because the latter restores the apic base msr". We used to set LAPIC BEFORE setup_long_mode()
        // (which does set_sregs), so the SREGS write of the APIC base MSR ran after and could reset the
        // LAPIC we configured -> the in-kernel LAPIC timer never arms. In full-irqchip the PIT masks
        // this; in split-irqchip (no PIT) the guest freezes at "clk: Disabling unused clocks".
        {
            if let Ok(mut lapic) = vcpu.get_lapic() {
                let get = |l: &kvm_bindings::kvm_lapic_state, o: usize| -> u32 {
                    u32::from_le_bytes([
                        l.regs[o] as u8,
                        l.regs[o + 1] as u8,
                        l.regs[o + 2] as u8,
                        l.regs[o + 3] as u8,
                    ])
                };
                let set = |l: &mut kvm_bindings::kvm_lapic_state, o: usize, v: u32| {
                    for (i, b) in v.to_le_bytes().iter().enumerate() {
                        l.regs[o + i] = *b as i8;
                    }
                };
                // APIC_LVT0=0x350 (delivery mode bits 8-10: 0b111=ExtINT), APIC_LVT1=0x360 (NMI=0b100).
                let l0 = get(&lapic, 0x350) & !0x700 | (0x7 << 8);
                let l1 = get(&lapic, 0x360) & !0x700 | (0x4 << 8);
                set(&mut lapic, 0x350, l0);
                set(&mut lapic, 0x360, l1);
                let _ = vcpu.set_lapic(&lapic);
            }
            // split-irqchip + qemu parity: qemu issues KVM_SET_VAPIC_ADDR on each vCPU (strace #38),
            // we never did. With split-irqchip KVM keeps an in-kernel LAPIC; wiring a vAPIC page is
            // what qemu (and CH) do. Give it a scratch page in the low reserved area. Gated so we can
            // A/B it. KVM_SET_VAPIC_ADDR = _IO(KVMIO, 0x93) = 0xae93; arg is a u64 guest-physical addr.
            if self.split_irqchip && dbg_env("EASY_HYPERVISOR_VAPIC") {
                use std::os::unix::io::AsRawFd;
                const KVM_SET_VAPIC_ADDR: libc::c_ulong = 0xae93;
                let vapic_addr: u64 = 0xfffbc000; // reuse the identity-map page qemu/CH reserve
                                                  // SAFETY: vcpu fd is valid; arg is a pointer to a u64 (kvm_vapic_addr) that lives for
                                                  // the duration of this ioctl, which reads it.
                let _ = unsafe {
                    libc::ioctl(
                        vcpu.as_raw_fd(),
                        KVM_SET_VAPIC_ADDR as _,
                        &vapic_addr as *const u64,
                    )
                };
            }
        }
        // DIAG: read MSR_IA32_APICBASE (0x1B) back to confirm the LAPIC is enabled (bit 11) and in
        // x2apic mode (bit 10). If bit 11 is clear, no APIC timer can fire.
        {
            use kvm_bindings::{kvm_msr_entry, Msrs};
            if let Ok(mut m) = Msrs::new(1) {
                m.as_mut_slice()[0] = kvm_msr_entry {
                    index: 0x1B,
                    reserved: 0,
                    data: 0,
                };
                if vcpu.get_msrs(&mut m).is_ok() {
                    let v = m.as_slice()[0].data;
                    tracing::info!(
                        apicbase = format!("{:#x}", v),
                        enabled = v & (1 << 11) != 0,
                        x2apic = v & (1 << 10) != 0,
                        "APICBASE readback"
                    );
                }
            }
        }
        // = INTERRUPT DELIVERY VIA KVM_IRQFD (Firecracker's model, the modern one) ============
        // MEASURED: KVM_IRQ_LINE (and its STATUS variant) did not wake a vCPU parked in KVM_RUN on
        // this in-kernel irqchip. KVM_IRQFD registers an eventfd on a GSI: any thread that writes the
        // eventfd makes KVM raise that GSI and wake the parked vCPU - decoupled from the vCPU thread,
        // which is exactly our architecture (vCPU in KVM_RUN, devices in other threads). We register
        // eventfds for the ISA timer line (GSI0), the COM1 line (GSI4) and the virtio line, and drive
        // them from background threads.
        {
            use vmm_sys_util::eventfd::EventFd;
            let mk = |gsi: u32| -> Option<EventFd> {
                match EventFd::new(libc::EFD_NONBLOCK) {
                    Ok(efd) => match self.vm.register_irqfd(&efd, gsi) {
                        Ok(()) => {
                            tracing::info!(gsi, "irqfd registered");
                            Some(efd)
                        }
                        Err(e) => {
                            tracing::warn!(gsi, "register_irqfd failed: {e}");
                            None
                        }
                    },
                    Err(e) => {
                        tracing::warn!("eventfd: {e}");
                        None
                    }
                }
            };
            // Timer tick on GSI0. Wait until systemd is up (guest IDT ready) before writing, so we
            // never inject IRQ0 into an unready guest; then tick ~1kHz so the timer wheel advances.
            // For the UEFI/pc machine there is no systemd console text to wait for (OVMF doesn't write
            // our serial log), but the firmware DOES use the PIT/IRQ0 for delays and its event loop,
            // so tick right away.
            let uefi_tick = self.kernel_format == KernelFormat::Uefi;
            // split-irqchip: GSI0 IRQFD routing is skipped (PIC/IOAPIC are userspace), so the paced-PIT
            // tick below cannot reach the guest. Provide the timer tick by injecting the guest's LAPIC
            // timer vector (0xec, from its LVT timer) to the BSP LAPIC via KVM_SIGNAL_MSI ~1kHz, so a
            // parked idle vCPU is woken to service the clock event. Without this, under split the guest
            // goes fully idle at systemd startup and never wakes (MEASURED: 295 -> 420 lines).
            // split-irqchip keeps the LAPIC IN-KERNEL (only PIC/IOAPIC are userspace). So KVM itself
            // arms each vCPU's LAPIC timer from MSR_IA32_TSCDEADLINE (the guest's clockevent) and delivers
            // it on time — exactly as qemu's split mode does. The old 1kHz fake injection of vector 0xec
            // to both CPUs was WRONG: it injected the timer vector even when the guest had NOT armed its
            // timer, so every vCPU saw "Spurious LAPIC timer interrupt" and the AP's interrupt/APIC state
            // was corrupted — a prime suspect for the 2-vCPU stall. We no longer inject a synthetic timer;
            // the in-kernel LAPIC handles the real TSC-deadline. (If a guest chooses PIT/periodic instead,
            // it programs IOAPIC0 GSI2, which the userspace IOAPIC tick below services.)
            // Paced PIT tick on GSI0: ONLY needed in kernel-irqchip mode (in-kernel PIC/PIT). Under
            // split there is no in-kernel PIT/IOAPIC0, so the irqfd on GSI0 is a no-op and KVM's
            // in-kernel LAPIC timer (armed from the guest's own MSR_IA32_TSC_DEADLINE) is the timer
            // source — spawning a 1 kHz tick thread there would just burn CPU forever. Skip it.
            if !self.split_irqchip {
                let mem_for_tick = self.memory.clone();
                let vm_for_tick = self.vm.clone();
                if let (Some(tickfd), Some(cpath)) = (mk(0), self.serial_path_for_tick.clone()) {
                    std::thread::spawn(move || {
                        // Start the PIT tick immediately. It used to wait for the guest's console log to
                        // show "Coldplug"/"Reached target" (systemd), to avoid injecting IRQ0 before the
                        // guest had an IDT. But that gate means any guest whose boot messages never
                        // contain those exact systemd strings — e.g. Haiku's boot loader — NEVER gets a
                        // timer tick, and a loader that polls the PIT/IRQ0 for a delay/timeout (Haiku
                        // does this right after switching to its graphics mode, to time its splash and
                        // device probes) spins forever: observed as Haiku frozen on its splash with ~1
                        // I/O read/second and no disk access. Ticking at 1 kHz from the start is what
                        // qemu effectively provides and is harmless to a guest that has not yet armed
                        // its IDT (IRQ0 is simply a pending PIC bit serviced once interrupts are on).
                        // (uefi_tick still bypasses this; it already ticked immediately.)
                        let _ = &cpath;
                        let _ = uefi_tick;
                        // BDA BIOS tick counter (linear 0x46C, i.e. 0040:006C). The Intel/BIOS timer
                        // tick that a BIOS INT 8 handler increments on every IRQ0. Our IRQ0 is injected
                        // via a KVM_IRQFD on GSI0, but under the in-kernel PIC that edge does not reach a
                        // real-mode guest's INT 8 handler reliably (Haiku's loader runs in real mode,
                        // reads 0x46C directly for timing, and busy-waits on it — MEASURED: 0x46C stayed
                        // constant across 30s while the loader spun at 100% CPU with no I/O). So we also
                        // advance 0x46C ourselves every PIT period. This mirrors what a hardware 8254 +
                        // INT 8 would produce and unblocks any loader that polls it. (At the 1.193 MHz
                        // PIT rate, 0x46C wraps at 2^32; guest only cares that it advances.)
                        let mem = mem_for_tick.clone();
                        let mut tick_count: u32 = u32::from_le_bytes(
                            read4(&mem, 0x46C).unwrap_or([0, 0, 0, 0]));
                        // WAIT FOR THE GUEST TO PROGRAM THE 8259 PIC (irq_base != 0) BEFORE RAISING
                        // GSI0. MEASURED (7.0 microvm, Intel and AMD hosts): injecting GSI0 while the
                        // in-kernel PIC still has its power-on irq_base=0 makes KVM deliver the
                        // pending PIC pin as INT 0 (the #DE vector) the moment the guest runs
                        // local_irq_enable() -> "Oops: divide error" in native_irq_enable's ret with
                        // start_kernel+0x379 on the stack. QEMU never does this: its PIT only fires
                        // after the guest programs it, and qemu's GSI routing skips the cascade pin.
                        // Probe KVM_GET_IRQCHIP(PIC_MASTER) until the guest has set the ICW2 vector
                        // base (Linux PIC init writes 0x20, BIOS/SeaBIOS 0x08), then tick normally.
                        let pic_ready = || -> bool {
                            let mut c: kvm_bindings::kvm_irqchip = Default::default();
                            c.chip_id = kvm_bindings::KVM_IRQCHIP_PIC_MASTER;
                            vm_for_tick.get_irqchip(&mut c).is_ok()
                                && unsafe { c.chip.pic.irq_base != 0 }
                        };
                        loop {
                            if !pic_ready() {
                                // Still advance the BDA tick counter so real-mode/firmware
                                // loaders that poll 0x46C keep counting, but do not inject IRQ0.
                                tick_count = tick_count.wrapping_add(1);
                                let _ = write4(&mem, 0x46C, tick_count.to_le_bytes());
                                std::thread::sleep(std::time::Duration::from_micros(1000));
                                continue;
                            }
                            let _ = tickfd.write(1);
                            tick_count = tick_count.wrapping_add(1);
                            let _ = write4(&mem, 0x46C, tick_count.to_le_bytes());
                            std::thread::sleep(std::time::Duration::from_micros(1000));
                        }
                    });
                }
            }
            // COM1 RX on GSI4: no poll thread. The serial-in reader thread calls notify_wake() when
            // bytes arrive; the run loop then drains them into the UART's RX FIFO, and drive_irq_lines
            // raises GSI4 from the UART model's own irq flag. (The irqfd is still registered so a
            // guest-triggered WANT path can raise GSI4 directly.)
            let _ = mk(4);
            // virtio completion on its GSI. In the acpi=off layout virtio sits on GSI 5..7 (within
            // in-kernel IOAPIC0) and uses irqfd; in the ACPI/ioapic2 layout it is on GSI 24+ and is
            // delivered via KVM_SIGNAL_MSI (drive_irq_lines) instead. Only register an irqfd when the
            // GSI is within IOAPIC0's range (GSI < 24).
            let blk_gsi = self.virtio_irq_base;
            let net_gsi = self.virtio_irq_base + 1;
            let gpu_gsi = self.virtio_irq_base + 2;
            {
                let mut d = self.devices.lock().unwrap_or_else(|e| e.into_inner());
                if blk_gsi < 24 {
                    if let Some(vfd) = mk(blk_gsi) {
                        d.blk_irqfd = Some(vfd);
                    }
                }
                // virtio-net completion on its own GSI (only when a NIC is configured).
                if d.virtio_has(1) && net_gsi < 24 {
                    if let Some(vfd) = mk(net_gsi) {
                        d.net_irqfd = Some(vfd);
                    }
                }
                if d.virtio_has(16) && gpu_gsi < 24 {
                    if let Some(vfd) = mk(gpu_gsi) {
                        d.gpu_irqfd = Some(vfd);
                    }
                }
                if d.pci.is_some() {
                    if let Some(vfd) = mk(PCI_BLK_GSI) {
                        d.pci_irqfd = Some(vfd);
                    }
                }
                // GSI 2 = i8254 PIT IRQ0 (in-kernel IOAPIC0). Register an irqfd so advance_pit can WAKE
                // a HLT-parked guest with the timer tick. KVM_IRQ_LINE does not wake a vCPU parked in
                // KVM_RUN; Haiku's kernel idles in `hlt` and never received IRQ0, so its scheduler
                // never advanced to userland. An irqfd write is edge-triggered and wakes the vCPU.
                if self.split_irqchip == false {
                    if let Some(vfd) = mk(2) {
                        d.pit_irqfd = Some(vfd);
                    }
                    // GSI4 = COM1 serial IRQ. Hurd's console/syslogd block on the serial IRQ while the
                    // vCPU idles; KVM_IRQ_LINE cannot wake a HLT-parked vCPU, so register an irqfd so
                    // the UART's TX-ready/RX IRQ actually wakes the idle guest (fixes Hurd's
                    // "console: Connection timed out" at runlevel 2).
                    if let Some(vfd) = mk(4) {
                        d.serial_irqfd = Some(vfd);
                    }
                    // GSI1 = PS/2 keyboard. A guest parked in HLT waiting for a keystroke (KolibriOS's
                    // boot menu, a BIOS boot menu, Haiku's KDL) is only woken by an irqfd write, so the
                    // line must be edge-deliverable rather than relying on KVM_IRQ_LINE.
                    if let Some(vfd) = mk(1) {
                        d.kbd_irqfd = Some(vfd);
                    }
                }
                // Register a KVM_IRQFD for EVERY PCI device's INTx GSI below 24 (in-kernel IOAPIC0).
                // KVM_IRQ_LINE cannot wake a vCPU parked in HLT; only an irqfd write does. The AHCI
                // controller's completion IRQ (Hurd/NetBSD rumpdisk 'wd0: IDENTIFY failed' after a
                // 3s x2 timeout) and any other PCI INTx were being injected via KVM_IRQ_LINE and lost
                // while the guest blocked in its driver. Collect (gsi, eventfd) first, then install.
                let mut want: Vec<u32> = Vec::new();
                if let Some(br) = d.pci.as_ref() {
                    for slot in &br.slots {
                        if let Some(g) = slot.dev_obj.gsi() {
                            if g < 24 && !want.contains(&g) {
                                want.push(g);
                            }
                        }
                    }
                }
                for g in want {
                    if d.pci_irqfds.contains_key(&g) {
                        continue;
                    }
                    if let Some(vfd) = mk(g) {
                        d.pci_irqfds.insert(g, vfd);
                    }
                }
            }
        }
        // = HOST PIT TICK THREAD (split-irqchip only, program-driven) ====================
        // Under split there is no in-kernel PIT, so our userspace i8254 must be advanced from THIS
        // thread on wall-clock time: the run loop also advances it on every vCPU exit, but a guest
        // that fully idles (HLT) waiting for IRQ0 produces no exits. It only touches Devices under
        // the shared mutex, so it is safe alongside the run loop and AP threads.
        // qemu's model is a timerfd armed for the next PIT expiry (hw/timer/i8254.c): we sleep until
        // the guest-programmed count elapses instead of polling at a fixed 1 kHz. When channel 0 is
        // NOT programmed (pre-IDT guest, firmware idle), there is nothing to advance: wait for a
        // change in the PIT state (the vCPU exit path notifies this thread via WAKE_FD when the guest
        // programs the PIT / enables IRQ0) instead of kicking the BSP every millisecond.
        if self.split_irqchip {
            let ctl_tick = self.ctl.clone();
            let _ = ctl_tick.init_pit_wake_fd();
            let devs_tick = self.devices.clone();
            let ctx_tick = self.ctx.clone();
            std::thread::Builder::new()
                .name("ehyp-pit-timer".into())
                .spawn(move || loop {
                    if ctl_tick.shutdown.load(std::sync::atomic::Ordering::SeqCst)
                        || ctl_tick.vm_stop.load(std::sync::atomic::Ordering::SeqCst)
                    {
                        break;
                    }
                    // Ask the PIT when the next expiry is (ns). None = channel 0 unprogrammed.
                    let (wait_us, armed) = {
                        let d = devs_tick.lock().unwrap_or_else(|e| e.into_inner());
                        let armed = d.pit_pic.ch0_programmed();
                        let wait = d.pit_pic.next_tick_ns().map(|ns| (ns / 1000).max(50));
                        (wait, armed)
                    };
                    match (armed, wait_us) {
                        (true, Some(us)) => {
                            // Sleep exactly until the next expiry, then advance + wake the vCPU.
                            std::thread::sleep(std::time::Duration::from_micros(us.min(100_000)));
                            let fired = {
                                let mut d = devs_tick.lock().unwrap_or_else(|e| e.into_inner());
                                d.advance_pit(&ctx_tick);
                                d.pit_pic.ch0_programmed()
                            };
                            if fired {
                                ctl_tick.wake_bsp();
                            }
                        }
                        _ => {
                            // Unprogrammed: block on the wake eventfd until the guest reprograms the
                            // PIT (device_io calls notify_wake() after a PIT write) or shutdown.
                            ctl_tick.wait_pit_wake_or_timeout(std::time::Duration::from_millis(50));
                        }
                    }
                })
                .ok();
        }
        // virtio-blk runs on a dedicated I/O thread by default (the same model qemu/Firecracker/CH use:
        // one thread waits for completions, reaps them, and injects the IRQ via KVM_IRQFD — no reactor
        // round-trip, no completion-notify race). This is the correct async path for raw disks. Opt out
        // with EASY_HYPERVISOR_BLK_SYNC=1 (forces the synchronous inline path, e.g. for debugging).
        #[cfg(feature = "dev-virtio-blk")]
        if !crate::envcfg::flag("EASY_HYPERVISOR_BLK_SYNC") {
            let mut d = self.devices.lock().unwrap_or_else(|e| e.into_inner());
            let fds = d.virtio.iter().find(|(_,x)| x.device_id()==2).and_then(|(_,b)| b.worker_fds());
            if let Some((fd_buf, fd_dir)) = fds {
                use std::os::unix::io::AsRawFd;
                use vmm_sys_util::eventfd::EventFd;
                let shared = std::sync::Arc::new(crate::virtio_blk_worker::Shared {
                    geom: std::sync::Mutex::new(Default::default()),
                    used_seq: std::sync::atomic::AtomicU32::new(0),
                    acked_seq: std::sync::atomic::AtomicU32::new(0),
                });
                if let Ok(notify) = EventFd::new(libc::EFD_NONBLOCK) {
                    let addr = VIRTIO_MMIO_ADDR + 0x50;
                    if self.vm.register_ioevent(&notify, &kvm_ioctls::IoEventAddress::Mmio(addr), 0u32).is_ok() {
                        // Give the worker a dup of the virtio GSI's irqfd so it can wake a HLT-parked
                        // vCPU directly at completion (the run loop may never iterate while the guest
                        // waits). -1 means no irqfd (fall back to the run loop's inject_irq path).
                        let irq_fd = {
                            use std::os::unix::io::AsRawFd;
                            let mut fd = -1i32;
                            if let Some(ifd) = d.blk_irqfd.as_ref() {
                                // SAFETY: dup of a live eventfd; the worker owns its copy.
                                fd = unsafe { libc::dup(ifd.as_raw_fd()) };
                            }
                            fd
                        };
                        match crate::virtio_blk_worker::spawn(self.memory.clone(), fd_buf, fd_dir, notify.as_raw_fd(), shared.clone(), irq_fd) {
                            Ok(w) => {
                                if let Some(b) = d.virtio_find_mut(2) { b.install_worker(w); }
                                std::mem::forget(notify);
                            }
                            Err(e) => tracing::warn!(err = %e, "blk worker spawn failed"),
                        }
                    } else { tracing::warn!("blk ioeventfd(datamatch=0) register failed"); }
                }
            }
        }
        // = VIRTIO-NET I/OEVENTFD (event-driven TX/control queues) =================================
        // Register one KVM ioeventfd per transmit/control queue at the virtio-mmio QUEUE_NOTIFY
        // register (datamatch = queue index, length 4, matching the guest's 32-bit write). The
        // eventfds are awaited by a small tokio reactor thread which services the queue and injects
        // the completion IRQ, so a guest's TX notify does not exit to the vCPU thread at all.
        #[cfg(feature = "dev-virtio-net")]
        {
            let net_queues = {
                let d = self.devices.lock().unwrap_or_else(|e| e.into_inner());
                d.virtio
                    .iter()
                    .find(|(_, x)| x.device_id() == 1)
                    .map(|(_, x)| x.notify_queues())
                    .unwrap_or_default()
            };
            let mut net_efds: Vec<(u32, vmm_sys_util::eventfd::EventFd)> = Vec::new();
            for q in net_queues {
                if let Ok(efd) = vmm_sys_util::eventfd::EventFd::new(libc::EFD_NONBLOCK) {
                    if self
                        .vm
                        .register_ioevent(&efd, &kvm_ioctls::IoEventAddress::Mmio(VIRTIO_NET_ADDR + 0x50), q)
                        .is_ok()
                    {
                        // Keep the EventFd alive in Devices (KVM holds its own reference via
                        // eventfd_ctx_fdget, but keeping it avoids fd-number reuse surprises), and
                        // give the reactor thread a dup'd File.
                        use std::os::unix::io::AsRawFd;
                        // SAFETY: dup of a live eventfd.
                        let fd = unsafe { libc::dup(efd.as_raw_fd()) };
                        if fd >= 0 {
                            net_efds.push((q, efd));
                            // SAFETY: fd was just dup'd and is >= 0; File takes ownership.
                            let file = unsafe { <std::fs::File as std::os::unix::io::FromRawFd>::from_raw_fd(fd) };
                            let devs = self.devices.clone();
                            let ctx = self.ctx.clone();
                            std::thread::Builder::new()
                                .name(format!("ehyp-net-ioevent-{q}"))
                                .spawn(move || {
                                    let rt = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
                                        Ok(r) => r,
                                        Err(_) => return,
                                    };
                                    rt.block_on(async move {
                                        use tokio::io::unix::AsyncFd;
                                        // SAFETY: `file` owns a live eventfd for the duration of this task; register takes ownership.
                                        let afd = match unsafe { AsyncFd::register(file) } { Ok(a) => a, Err(_) => return };
                                        loop {
                                            let mut guard = match afd.readable().await { Ok(g) => g, Err(_) => return };
                                            guard.clear_ready();
                                            let mut d = devs.lock().unwrap_or_else(|e| e.into_inner());
                                            if let Some((_, dev)) = d.virtio.iter_mut().find(|(_, x)| x.device_id() == 1) {
                                                let mem = ctx.memory.clone();
                                                dev.notify_queue(q, &mem);
                                                d.drive_irq_lines(&ctx);
                                            }
                                        }
                                    });
                                })
                                .ok();
                        }
                    }
                }
            }
            if !net_efds.is_empty() {
                tracing::info!(queues = ?net_efds.iter().map(|(q, _)| *q).collect::<Vec<_>>(), "virtio-net ioeventfd registered");
            }
            let mut d = self.devices.lock().unwrap_or_else(|e| e.into_inner());
            d.net_ioeventfds = net_efds;
        }
        // = VHOST-USER MMIO KICK I/OEVENTFDS ===================================================
        // A vhost-user front-end on virtio-mmio exposes its per-queue kick eventfds; register them
        // at QUEUE_NOTIFY (+0x50) with datamatch = queue index so a guest notify signals the
        // backend directly (no vmexit, no reactor round-trip).
        {
            let mut todo: Vec<(u64, u32, std::os::unix::io::RawFd)> = Vec::new();
            {
                let d = self.devices.lock().unwrap_or_else(|e| e.into_inner());
                for (base, dev) in d.virtio.iter() {
                    for (q, fd) in dev.kick_fds() {
                        todo.push((*base + 0x50, q, fd));
                    }
                }
            }
            let mut registered: Vec<((u8, u8, u64, u32), vmm_sys_util::eventfd::EventFd)> = Vec::new();
            for (addr, q, fd) in todo {
                // SAFETY: fd is a live eventfd owned by the front-end device.
                let dup = unsafe { libc::dup(fd) };
                if dup < 0 {
                    continue;
                }
                // SAFETY: dup is a fresh owned fd; EventFd takes ownership.
                let efd = unsafe { <vmm_sys_util::eventfd::EventFd as std::os::unix::io::FromRawFd>::from_raw_fd(dup) };
                if self
                    .vm
                    .register_ioevent(&efd, &kvm_ioctls::IoEventAddress::Mmio(addr), q as u16)
                    .is_ok()
                {
                    tracing::info!(addr = format!("{addr:#x}"), q, "vhost-user mmio ioeventfd registered");
                    registered.push(((0xff, 0, addr, q), efd));
                }
            }
            if !registered.is_empty() {
                let mut d = self.devices.lock().unwrap_or_else(|e| e.into_inner());
                for (key, efd) in registered {
                    d.vhost_ioevent_done.insert(key);
                    d.vhost_ioeventfds.push((key, efd));
                }
            }
        }
        // Snapshot v3: publish the host-side context (VM fd for in-kernel irqchip/PIT, the control
        // context with AP vCPU fds, the shared device set and guest RAM) so the paused loop's
        // `snapshot::service` can capture/restore every vCPU and device, not just the BSP registers.
        crate::set_active_devices(self.devices.clone());
        crate::snapshot::install_host_ctx(crate::snapshot::HostCtx {
            vm: self.vm.clone(),
            ctl: self.ctl.clone(),
            devices: Some(self.devices.clone()),
            memory: Some(self.memory.clone()),
        });
        self.spawn_ap_vcpus(&cpuid, host_is_intel);
        // = INPUT WAKE PATH =========================================================================
        // The vCPU parks in KVM_RUN on HLT when the guest is idle (a desktop sitting at the login
        // prompt is exactly this). VNC pushes key/mouse events from its own thread; without a wake the
        // run loop never reaches drive_irq_lines() to drain them into the virtio-input queue, so the
        // guest sees nothing. Install a benign SIGUSR1 handler, remember our thread id, and spawn a
        // watcher that sends SIGUSR1 to us whenever the input queue is non-empty. KVM_RUN then returns
        // EINTR, the loop drains + fills the event buffers + raises the input IRQ, and re-enters.
        {
            // SAFETY: `sa` is a zeroed, fully-initialized sigaction for SIGUSR1; sigaction reads it for the call only.
            unsafe {
                let mut sa: libc::sigaction = std::mem::zeroed();
                sa.sa_sigaction = sigusr1_noop as *const () as usize;
                sa.sa_flags = 0; // no SA_RESTART: we WANT KVM_RUN to return EINTR
                libc::sigemptyset(&mut sa.sa_mask);
                libc::sigaction(libc::SIGUSR1, &sa, std::ptr::null_mut());
            }
            // SAFETY: pthread_self() takes no arguments and cannot fail.
            let bsp_tid = unsafe { libc::pthread_self() } as u64;
            self.ctl.bsp_tid.store(bsp_tid, std::sync::atomic::Ordering::Relaxed);
            // NOTE: there is deliberately NO periodic heartbeat/kick of the BSP. Cloud Hypervisor and
            // qemu leave each vCPU blocked in vcpu.run() and wake it only on real events (an interrupt
            // becoming injectable, an exit/reset/debug eventfd, or a pause/kick). A blind periodic
            // kick burns CPU and is not what the reference VMMs do; the split-irqchip interrupt
            // routing (virtio + serial via the userspace IOAPIC0) is what actually keeps the guest
            // moving. If a host-specific HLT-wake bug ever needs a workaround, it is opt-in only.
            // EVENT-DRIVEN WAKE: create the eventfd, publish it, and run ONE epoll thread that blocks on
            // it. Any producer (VNC input, tap RX, serial RX) calls notify_wake(); this thread wakes,
            // immediately kicks the BSP out of KVM_RUN, and the run loop drains the queues. No 5ms poll.
            // SAFETY: eventfd(2) with valid flags returns a new fd or -1.
            let efd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
            if efd >= 0 {
                let _ = self.ctl.wake_fd.set(efd);
                // Tokio reactor: one task awaits readiness on the wake eventfd AND the virtio-blk
                // completion eventfd (registered with io_uring) via tokio::io::unix::AsyncFd, then
                // kicks the BSP out of KVM_RUN. Replaces the hand-written epoll loop with tokio; the
                // wake is still a signal because KVM_RUN is a blocking ioctl on the vCPU thread.
                let blk_fd = {
                    let mut d = self.devices.lock().unwrap_or_else(|e| e.into_inner());
                    d.virtio_find_mut(2).and_then(|b| {
                        b.init_async();
                        b.wake_fd()
                    })
                };
                let wake_efd = efd;
                let ctl_reactor = self.ctl.clone();
                // vhost-user completion (call) eventfds: the backend writes one on queue completion.
                // Watch them on the same reactor so an idle/HLT-parked vCPU is kicked and the run
                // loop's poll_net raises the queue's MSI-X vector.
                let call_watches = {
                    let d = self.devices.lock().unwrap_or_else(|e| e.into_inner());
                    d.pci_completion_watch_fds()
                };
                std::thread::Builder::new()
                    .name("easy-hypervisor-reactor".into())
                    .spawn(move || {
                        let rt = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
                            Ok(r) => r,
                            Err(_) => return,
                        };
                        let handle = rt.handle().clone();
                        for (q, fd, pending, direct) in call_watches {
                            // SAFETY: fd is a live eventfd owned by the front-end device.
                            let dup = unsafe { libc::dup(fd) };
                            if dup < 0 {
                                continue;
                            }
                            // SAFETY: dup is a fresh owned fd; File takes ownership.
                            let file = unsafe { <std::fs::File as std::os::unix::io::FromRawFd>::from_raw_fd(dup) };
                            let ctl_wake = ctl_reactor.clone();
                            handle.spawn(async move {
                                use std::os::unix::io::AsRawFd;
                                use tokio::io::unix::AsyncFd;
                                // SAFETY: `file` owns a live eventfd for the task lifetime.
                                let afd = match unsafe { AsyncFd::register(file) } {
                                    Ok(a) => a,
                                    Err(_) => return,
                                };
                                loop {
                                    let mut guard = match afd.readable().await {
                                        Ok(g) => g,
                                        Err(_) => return,
                                    };
                                    guard.clear_ready();
                                    let mut buf = [0u8; 8];
                                    // SAFETY: draining the eventfd counter (nonblocking).
                                    let n = unsafe {
                                        libc::read(
                                            afd.get_ref().as_raw_fd(),
                                            buf.as_mut_ptr() as *mut libc::c_void,
                                            8,
                                        )
                                    };
                                    if n == 8 {
                                        // A queue switched to direct KVM_IRQFD delivery has its
                                        // interrupt injected by KVM from the dedicated call eventfd;
                                        // the reactor only drains its old (reactor) call fd so a
                                        // stale event does not leave the vCPU kicked forever.
                                        if direct.load(std::sync::atomic::Ordering::Relaxed) & (1u64 << q) == 0 {
                                            pending.fetch_or(1u64 << q, std::sync::atomic::Ordering::Relaxed);
                                            ctl_wake.kick_bsp();
                                        }
                                    }
                                }
                            });
                        }
                        rt.block_on(async move {
                            use tokio::io::unix::AsyncFd;
                            // SAFETY: wake_efd is our eventfd (valid for the process lifetime).
                            let wfile = unsafe { <std::fs::File as std::os::unix::io::FromRawFd>::from_raw_fd(wake_efd) };
                            // SAFETY: `wfile` owns the live wake eventfd for the reactor lifetime.
                            let wafd = match unsafe { AsyncFd::register(wfile) } { Ok(a) => a, Err(_) => return };
                            let bafd = blk_fd.and_then(|fd| {
                                // SAFETY: blk_fd is the io_uring completion eventfd (process lifetime).
                                let f = unsafe { <std::fs::File as std::os::unix::io::FromRawFd>::from_raw_fd(fd) };
                                unsafe { AsyncFd::register(f) }.ok()
                            });
                            // Event-driven reactor: no fixed-cadence fallback kick. The loop wakes on
                            // the shared wake eventfd or the io_uring completion eventfd and then kicks
                            // the BSP. (The completion-reap path is also safe on EINTR: on_interrupt()
                            // services devices, so a coalesced/missed eventfd is handled the next time
                            // the vCPU is kicked for any reason.) The periodic kick for kernel-irqchip
                            // guests lives in the separate `timer_tick_us` thread below and is opt-in.
                            loop {
                                if let Some(b) = &bafd {
                                    // Event-driven: wake on the shared wake eventfd or an io_uring
                                    // completion. The completion-reap correctness no longer depends on
                                    // this notification: on EINTR the run loop's on_interrupt() services
                                    // devices (drive_irq_lines -> blk.poll) so a missed/coalesced eventfd
                                    // is still handled the next time the vCPU is kicked for any reason.
                                    tokio::select! {
                                        r = wafd.readable() => { let _ = r.map(|mut g| g.clear_ready()); }
                                        r = b.readable() => { let _ = r.map(|mut g| g.clear_ready()); }
                                    }
                                } else {
                                    let _ = wafd.readable().await.map(|mut g| g.clear_ready());
                                }
                                ctl_reactor.kick_bsp();
                            }
                        });
                    })
                    .ok();
            // Keep the input queue handle alive for the VNC path (VNC calls `notify_wake` after pushing;
            // we also expose the queue itself). No polling thread — the epoll thread above handles wake.
            let _ = &self.devices;
        }
        }
        // = KERNEL-IRQCHIP TIMER KICK (`timer_tick_us`, 0 = off) ======================
        // With the in-kernel irqchip KVM delivers the guest's timer interrupts itself, but some guests
        // (MEASURED: ReactOS, which stopped right after "ARC Paths" on the smoke runner) rely on the
        // userspace run loop iterating periodically while parked in HLT to advance clock calibration.
        // `timer_tick_us` is that opt-in periodic kick (config `timer_tick_us = 1000` on aros / hurd /
        // kolibri / ninefront / reactos / toaru; 0 elsewhere). It is deliberately NOT a general
        // fallback: the split-irqchip path is driven by the guest-programmed PIT expiry, and the
        // virtio reactor is fully event-driven (no 1 ms safety kick).
        if !self.split_irqchip && self.timer_tick_us > 0 {
            let us = self.timer_tick_us.min(100_000);
            let ctl_kick = self.ctl.clone();
            std::thread::Builder::new()
                .name("ehyp-timer-kick".into())
                .spawn(move || loop {
                    if ctl_kick.shutdown.load(std::sync::atomic::Ordering::SeqCst)
                        || ctl_kick.vm_stop.load(std::sync::atomic::Ordering::SeqCst)
                    {
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_micros(us));
                    ctl_kick.kick_bsp();
                })
                .ok();
        }
        self.ctl.bsp_entered_guest.store(true, std::sync::atomic::Ordering::SeqCst);
        // EXIT PROFILE is a debug-only per-second exit-reason histogram (RUST_LOG=debug).
        // The BSP drives its vCPU through the SAME generic loop as the AP (vp::run_vp_with): the loop
        // only knows hv::Vcpu and the neutral hv::Exit. before_run = pause/snapshot/IRQ-drive/idle-timer
        // publish; on_exit = metrics+profile; dispatch = neutral device service + bottom IRQ drive.
        let profile = tracing::enabled!(tracing::Level::DEBUG);
        let mut cnt = [0u64; 8];
        let mut last_report = std::time::Instant::now();
        let mpstate = String::new();
        let bsp_yield = self.vp_yield.clone();
        #[cfg(feature = "dev-pflash")]
        let fw_vars_path = self.fw_vars_path.clone();
        #[cfg(feature = "dev-pflash")]
        let flush_devices = self.devices.clone();
        let bsp_devices2 = self.devices.clone();
        let bsp_ctx2 = self.ctx.clone();
        let bsp_ctl = self.ctl.clone();
        // Used inside the pause loop (before_run) to pump queued device frames (e.g. post-restore RST)
        // and raise their IRQ deterministically before the vCPU re-enters KVM_RUN.
        let pause_devices = self.devices.clone();
        let pause_ctx = self.ctx.clone();
        // Separate handles for on_interrupt (EINTR wake) so it can service devices/poll io_uring
        // without competing with the dispatch closure for ownership.
        let int_devices = self.devices.clone();
        let int_ctx = self.ctx.clone();
        let mut bsp_hv = crate::hv_kvm::KvmVcpu::from_vcpu_fd(vcpu, self.ctl.clone());
        // Optional GDB stub (`debug-gdbstub`): EASY_HYPERVISOR_GDB=<addr> binds an RSP listener so
        // gdb/WinDbg can attach and read guest registers/memory. No-op when the feature is absent.
        #[cfg(feature = "debug-gdbstub")]
        if let Some(gaddr) = self.gdb_addr.clone() {
            if let Some(local) = crate::gdbstub::spawn(&gaddr) {
                tracing::info!(addr = %local, "gdbstub listening (attach with gdb `target remote`)");
            } else {
                tracing::warn!(addr = %gaddr, "gdbstub bind failed");
            }
        }
        let gdb_mem = self.ctx.memory.clone();
        // EHYP_SINGLESTEP ring: last single-stepped RIPs, dumped on Shutdown from on_exit (the
        // in-loop dumper below only fires when RIP leaves the range, and a triple fault happens
        // inside it). Module-scope so both closures can reach it.
        static STEP_RING: std::sync::OnceLock<
            std::sync::Mutex<std::collections::VecDeque<(u64, u64, u64, u64, u64, u64, u64, u64, u64)>>,
        > = std::sync::OnceLock::new();
        static RIP_RING: std::sync::OnceLock<
            std::sync::Mutex<std::collections::VecDeque<(u64, u64, u64, u64, u64, u64, u64)>>,
        > = std::sync::OnceLock::new();
        // DIAGNOSTIC: EHYP_KICK_US=<microseconds> spawns a thread that sends SIGUSR1 to the BSP
        // every N us. Combined with EHYP_RIP_SAMPLE this samples the guest even when it runs a
        // pure CPU loop or sits halted with no I/O exits (which is exactly when the RIP ring goes
        // silent). Diagnostic only; default off.
        if let Some(v) = crate::envcfg::get("EHYP_KICK_US") {
            if let Ok(us) = v.parse::<u64>() {
                if us > 0 {
                    let ctl_dbg = self.ctl.clone();
                    std::thread::spawn(move || loop {
                        std::thread::sleep(std::time::Duration::from_micros(us));
                        ctl_dbg.kick_bsp();
                    });
                }
            }
        }
        let _ = crate::exec::block_on(crate::vp::run_vp_async_borrowed(
            &mut bsp_hv,
            // before_run: cooperative yield, stop, pause + snapshot, top-of-loop IRQ drive, timer publish.
            move |v| {
                // RIP sampler for the daemon/BSP path (diagnostic). A guest spinning in a pure CPU
                // loop emits no exits, so the only way to observe it is to land back here after an
                // external SIGUSR1 kicks KVM_RUN. Gated on EHYP_RIP_SAMPLE; prints the guest's
                // RIP/RSP/CR3 so a stall can be symbolised offline (page-table-walk its phys addr and
                // disassemble). This was the tool that pinned Haiku's stall to a kernel scheduler loop
                // (RIP 0xffffffff81559d6f: `and r13d,[rdi+0x34]; bt r13d,ebx; call ...` iterating a
                // thread/bitmap list) with zero I/O and zero MMIO — i.e. an in-kernel spin, not a
                // device wait. Cheap (reads regs only when the env is set).
                // EHYP_RIP_RING: keep the tail of the real execution sequence instead of sampling it.
                //
                // WHY: sampling loses the transition that matters. MEASURED on ReactOS, sampling put
                // nearly every sample either in cr3=0 BIOS/loader code or on the one context-restore
                // path, and never at the interrupt-entry/-return addresses; a per-exit ring of the last
                // 64k RIPs dumped after the guest goes quiet showed exactly which instructions ran in
                // the final seconds. It is what distinguished "we reach 0x8092f910 and leave" from
                // qemu's "we reach 0x8092f357 (interrupt return) over and over".
                // EHYP_SINGLESTEP=<from>-<to> (hex): single-step the guest once RIP is inside the
                // range, printing every step's RIP and the last instruction bytes. Needed because a
                // fault in a guest that has no IDT becomes a triple fault, and KVM resets RIP before
                // delivering KVM_EXIT_SHUTDOWN - so ordinary sampling can only show "it was at X and
                // then it was gone". MEASURED need: Sculpt's bender reaches 0x219a22 in long mode and
                // then triple-faults; the exact faulting instruction is unreachable any other way.
                // EHYP_HWBP=<hex addr>: hardware execute breakpoint (KVM_GUESTDBG_USE_HW_BP).
                // On each hit the breakpoint is temporarily replaced by a single-step so execution
                // advances past the instruction, then the breakpoint is re-armed once RIP moves on.
                // Without the single-step step KVM re-delivers the same hit forever (the guest
                // stays parked on the breakpoint instruction).
                if let Some(spec) = crate::envcfg::get("EHYP_HWBP") {
                    if let Some(addr) =
                        u64::from_str_radix(spec.trim().trim_start_matches("0x"), 16).ok()
                    {
                        use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
                        static HW_ARMED: AtomicBool = AtomicBool::new(false);
                        static HW_STEPPING: AtomicBool = AtomicBool::new(false);
                        static HW_COUNT: AtomicU64 = AtomicU64::new(0);
                        let armed = HW_ARMED.load(Ordering::Relaxed);
                        let stepping = HW_STEPPING.load(Ordering::Relaxed);
                        if !armed {
                            HW_ARMED.store(true, Ordering::Relaxed);
                            let dbg = kvm_bindings::kvm_guest_debug {
                                control: kvm_bindings::KVM_GUESTDBG_ENABLE
                                    | kvm_bindings::KVM_GUESTDBG_USE_HW_BP,
                                pad: 0,
                                arch: kvm_bindings::kvm_guest_debug_arch {
                                    debugreg: [addr, 0, 0, 0, 0, 0, 0, 0x1],
                                },
                            };
                            let _ = v.vcpu_fd().set_guest_debug(&dbg);
                            eprintln!("HWBP armed at {:#x}", addr);
                        } else if let Ok(r) = v.vcpu_fd().get_regs() {
                            if stepping && r.rip != addr {
                                // instruction completed: re-arm the breakpoint
                                HW_STEPPING.store(false, Ordering::Relaxed);
                                let dbg = kvm_bindings::kvm_guest_debug {
                                    control: kvm_bindings::KVM_GUESTDBG_ENABLE
                                        | kvm_bindings::KVM_GUESTDBG_USE_HW_BP,
                                    pad: 0,
                                    arch: kvm_bindings::kvm_guest_debug_arch {
                                        debugreg: [addr, 0, 0, 0, 0, 0, 0, 0x1],
                                    },
                                };
                                let _ = v.vcpu_fd().set_guest_debug(&dbg);
                            } else if !stepping && r.rip == addr {
                                let n = HW_COUNT.fetch_add(1, Ordering::Relaxed);
                                if n < 64 {
                                    eprintln!(
                                        "HWBP hit#{} rip={:#x} rsi={:#x} rdx={:#x} rcx={:#x} rdi={:#x} r8={:#x} rsp={:#x} rbp={:#x} rbx={:#x} r12={:#x} r13={:#x} r14={:#x} r15={:#x} rax={:#x}",
                                        n, r.rip, r.rsi, r.rdx, r.rcx, r.rdi, r.r8, r.rsp,
                                        r.rbp, r.rbx, r.r12, r.r13, r.r14, r.r15, r.rax
                                    );
                                    // EHYP_HWBP_STACK: dump the first words at RSP so the CALLER's
                                    // return address is visible (needed to find which code builds
                                    // the (virt, phys, len) list handed to the mapper: the hit
                                    // registers alone do not say who called). Read through the live
                                    // CR3, falling back to the raw address when the identity map is
                                    // in effect.
                                    if crate::envcfg::flag("EHYP_HWBP_STACK") {
                                        let cr3 = v.vcpu_fd().get_sregs().map(|x| x.cr3).unwrap_or(0);
                                        let mut stack = String::new();
                                        for i in 0..8u64 {
                                            let va = r.rsp.wrapping_add(i * 8);
                                            let pa = if cr3 == 0 {
                                                Some(va)
                                            } else {
                                                virt_to_phys(&self.memory, cr3, va)
                                                    .or_else(|| virt_to_phys32(&self.memory, cr3, va))
                                            };
                                            let val = pa.and_then(|p| {
                                                let mut b = [0u8; 8];
                                                self.memory
                                                    .read_slice(&mut b, vm_memory::GuestAddress(p))
                                                    .ok()
                                                    .map(|_| u64::from_le_bytes(b))
                                            });
                                            stack.push_str(&format!(
                                                " [{}]={:#x}",
                                                i,
                                                val.unwrap_or(0)
                                            ));
                                        }
                                        eprintln!("HWBP_STACK{}", stack);
                                    }
                                }
                                // switch to single-step for one instruction
                                HW_STEPPING.store(true, Ordering::Relaxed);
                                let dbg = kvm_bindings::kvm_guest_debug {
                                    control: kvm_bindings::KVM_GUESTDBG_ENABLE
                                        | kvm_bindings::KVM_GUESTDBG_SINGLESTEP,
                                    pad: 0,
                                    arch: kvm_bindings::kvm_guest_debug_arch {
                                        debugreg: [0; 8],
                                    },
                                };
                                let _ = v.vcpu_fd().set_guest_debug(&dbg);
                            }
                        }
                    }
                }
                if let Some(spec) = crate::envcfg::get("EHYP_SINGLESTEP") {
                    let (lo, hi) = match spec.split_once('-') {
                        Some((a, b)) => (
                            u64::from_str_radix(a.trim().trim_start_matches("0x"), 16).unwrap_or(0),
                            u64::from_str_radix(b.trim().trim_start_matches("0x"), 16).unwrap_or(0),
                        ),
                        None => (0, 0),
                    };
                    if lo != 0 && hi > lo {
                        if let Ok(r) = v.vcpu_fd().get_regs() {
                            static ARMED: std::sync::atomic::AtomicBool =
                                std::sync::atomic::AtomicBool::new(false);
                            let armed_now = ARMED.load(std::sync::atomic::Ordering::Relaxed);
                            if r.rip >= lo && r.rip < hi && !armed_now {
                                if ARMED.swap(true, std::sync::atomic::Ordering::Relaxed) == false {
                                    let mut dbg = kvm_bindings::kvm_guest_debug {
                                        control: kvm_bindings::KVM_GUESTDBG_ENABLE
                                            | kvm_bindings::KVM_GUESTDBG_SINGLESTEP
                                            // EHYP_SINGLESTEP_BLOCKIRQ: also mask interrupt
                                            // injection. DIAGNOSTIC: Sculpt's bender does
                                            // `call kernel_entry` where the first instruction is
                                            // `sti; cpuid` while IDT is still the reset one, so a
                                            // pending interrupt delivered at that `sti` would fault
                                            // with no IDT -> triple fault. Blocking IRQs here tests
                                            // exactly that.
                                            | if crate::envcfg::flag("EHYP_SINGLESTEP_BLOCKIRQ") {
                                                kvm_bindings::KVM_GUESTDBG_BLOCKIRQ
                                            } else {
                                                0
                                            },
                                        pad: 0,
                                        arch: kvm_bindings::kvm_guest_debug_arch {
                                            debugreg: [0; 8],
                                        },
                                    };
                                    dbg.pad = 0;
                                    match v.vcpu_fd().set_guest_debug(&dbg) {
                                        Ok(()) => eprintln!(
                                            "SINGLESTEP armed at rip={:#x}",
                                            r.rip
                                        ),
                                        Err(e) => eprintln!("SINGLESTEP set_guest_debug failed: {e}"),
                                    }
                                }
                            }
                            // Record on EVERY loop iteration while single-stepping, wherever RIP is:
                            // the arming range is in bender, but the step that faults is the first
                            // instruction of Genode kernel (0xffffffc000054e31), so gating the record
                            // on the range silently drops it.
                            if ARMED.load(std::sync::atomic::Ordering::Relaxed) {
                                static LEFT: std::sync::atomic::AtomicBool =
                                    std::sync::atomic::AtomicBool::new(false);
                                let ring = STEP_RING.get_or_init(|| {
                                    std::sync::Mutex::new(std::collections::VecDeque::new())
                                });
                                if let Ok(mut q) = ring.lock() {
                                    if q.len() >= 200000 {
                                        q.pop_front();
                                    }
                                    let cr3 = v.vcpu_fd().get_sregs().map(|s| s.cr3).unwrap_or(0);
                                    q.push_back((r.rip, r.rsp, r.rflags, r.rcx, r.rax, cr3, r.rbp, r.r8, r.rsi));
                                    // EHYP_SINGLESTEP stops and dumps the first time RIP leaves the
                                    // arming range, so the interesting window is not pushed out of
                                    // the 400-entry ring by a later kernel entry. (Measured need:
                                    // arming on 0x215700..0x216000 to catch the page-table loop, then
                                    // the kernel entry at 0xffffffc0... overwrote the ring.)
                                    let left = r.rip < lo || r.rip >= hi;
                                    if left && !LEFT.swap(true, std::sync::atomic::Ordering::Relaxed) {
                                        eprintln!(
                                            "SINGLESTEP left range at rip={:#x}, {} steps:",
                                            r.rip,
                                            q.len()
                                        );
                                        for (rip, rsp, fl, rcx, rax, cr3, rbp, r8, rsi) in q.iter() {
                                            eprintln!(
                                                "  STEP rip={:#x} rsp={:#x} rflags={:#x} rcx={:#x} rax={:#x} cr3={:#x} rbp={:#x} r8={:#x} rsi={:#x}",
                                                rip, rsp, fl, rcx, rax, cr3, rbp, r8, rsi
                                            );
                                        }
                                        q.clear();
                                        let off = kvm_bindings::kvm_guest_debug {
                                            control: 0,
                                            pad: 0,
                                            arch: kvm_bindings::kvm_guest_debug_arch {
                                                debugreg: [0; 8],
                                            },
                                        };
                                        let _ = v.vcpu_fd().set_guest_debug(&off);
                                    }
                                }
                            }
                        }
                    }
                }
                if crate::envcfg::flag("EHYP_RIP_RING") {
                    if let Ok(r) = v.vcpu_fd().get_regs() {
                        let sg = v.vcpu_fd().get_sregs().ok();
                        let cr3 = sg.as_ref().map(|s| s.cr3).unwrap_or(0);
                        let (cs_sel, cs_base) = sg.as_ref().map(|s| (s.cs.selector, s.cs.base)).unwrap_or((0, 0));
                        let ring = RIP_RING.get_or_init(|| {
                            std::sync::Mutex::new(std::collections::VecDeque::with_capacity(1 << 16))
                        });
                        // microseconds since process start, so a ring dump can distinguish "one long
                        // BIOS loop" from "the guest rebooted N times" without a second run.
                        let now_us = {
                            use std::sync::OnceLock;
                            static T0: OnceLock<std::time::Instant> = OnceLock::new();
                            T0.get_or_init(std::time::Instant::now).elapsed().as_micros() as u64
                        };
                        if let Ok(mut q) = ring.lock() {
                            // Record only when the RIP CHANGES. A guest parked in a poll loop emits
                            // ~172k exits per second (MEASURED on ReactOS: port 0x64 read 690,308
                            // times in 4 s, with zero port writes), so a per-exit ring of 64k entries
                            // covers only the last ~0.1 s - enough to see the spin but useless for
                            // how we got there. Deduplicating on RIP makes the same ring span the
                            // whole boot.
                            if q.back().map(|b: &(u64, u64, u64, u64, u64, u64, u64)| b.0) != Some(r.rip) {
                                if q.len() >= (1 << 16) {
                                    q.pop_front();
                                }
                                q.push_back((r.rip, cr3, r.rsp, now_us, r.rflags, cs_sel as u64, cs_base));
                            }
                        }
                        static DUMPED: std::sync::atomic::AtomicBool =
                            std::sync::atomic::AtomicBool::new(false);
                        if !DUMPED.swap(true, std::sync::atomic::Ordering::Relaxed) {
                            // EHYP_RIP_RING_EVERY=<secs>: re-dump every N seconds (overwriting
                            // /tmp/ehyp_rip_ring.txt) instead of once at 90 s. Needed to see what the
                            // guest is doing BETWEEN debugger entries: the guest only reaches the
                            // debugger ~1x/second, so a single dump almost always lands inside the
                            // debugger's own poll loop.
                            let every: u64 = crate::envcfg::get("EHYP_RIP_RING_EVERY")
                                .and_then(|v| v.parse().ok())
                                .unwrap_or(0);
                            let first: u64 = if every > 0 { every } else { 90 };
                            std::thread::spawn(move || {
                                let mut t = first;
                                loop {
                                    std::thread::sleep(std::time::Duration::from_secs(t));
                                    if let Some(ring) = RIP_RING.get() {
                                        if let Ok(q) = ring.lock() {
                                            let mut out = String::with_capacity(q.len() * 32);
                                            for (rip, cr3, rsp, t, rf, cs, cb) in q.iter() {
                                                out.push_str(&format!(
                                                    "rip={:#x} cr3={:#x} rsp={:#x} t={}us rf={:#x} cs={:#x} csbase={:#x}\n",
                                                    rip, cr3, rsp, t, rf, cs, cb
                                                ));
                                            }
                                            let _ = std::fs::write("/tmp/ehyp_rip_ring.txt", out);
                                            eprintln!("RIP_RING dumped {} entries", q.len());
                                        }
                                    }
                                    if every == 0 {
                                        break;
                                    }
                                    t = every;
                                }
                            });
                        }
                    }
                }
                if crate::envcfg::flag("EHYP_DUMP_LAPIC") {
                    // DIAGNOSTIC: periodically dump the BSP LAPIC registers relevant to legacy-PIC
                    // delivery (LVT0 ExtINT, SVR, TPR/PPR, IRR/ISR) while the guest runs.
                    static LAST_LAPIC: std::sync::OnceLock<
                        std::sync::Mutex<std::time::Instant>,
                    > = std::sync::OnceLock::new();
                    let lm = LAST_LAPIC.get_or_init(|| std::sync::Mutex::new(std::time::Instant::now()));
                    let due = lm
                        .lock()
                        .map(|mut g| {
                            if g.elapsed().as_secs() >= 2 {
                                *g = std::time::Instant::now();
                                true
                            } else {
                                false
                            }
                        })
                        .unwrap_or(false);
                    if due {
                        if let Ok(l) = v.vcpu_fd().get_lapic() {
                            let rb = |off: usize| -> u32 { (l.regs[off] as u8) as u32 };
                            let rd = |off: usize| -> u32 {
                                rb(off) | (rb(off + 1) << 8) | (rb(off + 2) << 16) | (rb(off + 3) << 24)
                            };
                            let irr: u32 = (0..8).map(|i| rb(0x200 + i) << (8 * i)).fold(0, |a, b| a | b);
                            let isr: u32 = (0..8).map(|i| rb(0x100 + i) << (8 * i)).fold(0, |a, b| a | b);
                            eprintln!(
                                "LAPIC lvt0={:#010x} lvt1={:#010x} lvtt={:#010x} svr={:#010x} tpr={:#010x} ppr={:#010x} apr={:#010x} irr={:#010x} isr={:#010x} id={:#010x}",
                                rd(0x350), rd(0x360), rd(0x320), rd(0xf0), rd(0x80), rd(0xa0),
                                rd(0x90), irr, isr, rd(0x20)
                            );
                        }
                    }
                }
                if crate::envcfg::flag("EHYP_RIP_SAMPLE") {
                    if let Ok(r) = v.vcpu_fd().get_regs() {
                        let sregs = v.vcpu_fd().get_sregs().ok();
                        let cr3 = sregs.as_ref().map(|s| s.cr3).unwrap_or(0);
                        // With paging off, RIP is not a flat address: real mode executes at
                        // CS.base + EIP, and a 16-bit segment base can put that anywhere in the low
                        // 1 MiB (BIOS at 0xF0000, vgabios at 0xC0000, loader at 0x0). MEASURED on
                        // ReactOS, sampling RIP without CS made 56k samples of SeaBIOS ROM code at
                        // CS.base=0xF0000 look like a flat address and produced a string of wrong
                        // conclusions about where the guest was. Report CS so a real-mode point can be
                        // disassembled at CS.base+IP instead.
                        let (cs_sel, cs_base) = match sregs.as_ref() {
                            Some(s) => (s.cs.selector, s.cs.base),
                            None => (0, 0),
                        };
                        bsp_ctl.sample_rip.store(r.rip, std::sync::atomic::Ordering::Relaxed);
                        bsp_ctl.sample_cr3.store(cr3, std::sync::atomic::Ordering::Relaxed);
                        // Resolve RIP to a physical address inline, trying 4-level x86_64 paging and then
                        // i386 two-level paging. Reported in the sample so a spin can be disassembled
                        // straight from the log, without a second reproduction run. With CR3=0 the CPU
                        // is unpaged, so the RIP is already physical.
                        let phys = if cr3 == 0 {
                            Some(r.rip)
                        } else {
                            virt_to_phys(&self.memory, cr3, r.rip)
                                .or_else(|| virt_to_phys32(&self.memory, cr3, r.rip))
                        };
                        // Report the general registers a stall's operands are addressed through.
                        // MEASURED need: ReactOS stops at `cmpl $0x0,0x20(%ebp)` / `mov 0x2dc(%edx),%eax`,
                        // where the object under test is reached through EBP or EDX. Without those
                        // registers in the sample no address can be formed from a log, which forces a
                        // guest debugger for what 40 bytes of output settle.
                        match phys {
                            Some(pa) => eprintln!(
                                "RIP_SAMPLE rip={:#x} rsp={:#x} rbp={:#x} rax={:#x} rbx={:#x} rcx={:#x} rdx={:#x} rsi={:#x} rdi={:#x} cr3={:#x} rflags={:#x} cs={:#x} csbase={:#x} phys={:#x}",
                                r.rip, r.rsp, r.rbp, r.rax, r.rbx, r.rcx, r.rdx, r.rsi, r.rdi,
                                cr3, r.rflags, cs_sel, cs_base, pa
                            ),
                            None => eprintln!(
                                "RIP_SAMPLE rip={:#x} rsp={:#x} rbp={:#x} rax={:#x} rbx={:#x} rcx={:#x} rdx={:#x} rsi={:#x} rdi={:#x} cr3={:#x} rflags={:#x} cs={:#x} csbase={:#x} phys=-",
                                r.rip, r.rsp, r.rbp, r.rax, r.rbx, r.rcx, r.rdx, r.rsi, r.rdi,
                                cr3, r.rflags, cs_sel, cs_base
                            ),
                        }
                    }
                }
                let _ = bsp_yield.take(); // cooperative yield (async loop already yields via yield_now)
                if bsp_ctl.shutdown.load(std::sync::atomic::Ordering::SeqCst)
                    || bsp_ctl.vm_stop.load(std::sync::atomic::Ordering::SeqCst)
                {
                    tracing::info!("stop requested; stopping VM cleanly");
                    return crate::vp::Dispatch::Stop;
                }
                #[cfg(feature = "debug-gdbstub")]
                while bsp_ctl.paused.load(std::sync::atomic::Ordering::SeqCst)
                    || crate::gdbstub::GDB_ACTIVE.load(std::sync::atomic::Ordering::SeqCst)
                {
                    if bsp_ctl.shutdown.load(std::sync::atomic::Ordering::SeqCst) {
                        return crate::vp::Dispatch::Stop;
                    }
                    snapshot::wait_aps_parked(&bsp_ctl);
                    snapshot::service(v.vcpu_fd());
                    // A restore may have queued frames (RST for restored TCP connections). Pump them
                    // and raise their IRQ now, while still paused, so the guest sees them right after
                    // resume instead of waiting for its next exit.
                    {
                        let mut d = pause_devices.lock().unwrap_or_else(|e| e.into_inner());
                        d.drive_irq_lines(&pause_ctx);
                    }
                    if crate::gdbstub::GDB_ACTIVE.load(std::sync::atomic::Ordering::SeqCst) {
                        crate::gdbstub::service(v.vcpu_fd(), &gdb_mem);
                    }
                    // Event-driven wait: woken by resume_vm / a new snapshot request / a short
                    // timeout (for shutdown/gdb flags), instead of a fixed 5 ms sleep spin.
                    bsp_ctl.wait_paused(std::time::Duration::from_millis(20));
                }
                #[cfg(not(feature = "debug-gdbstub"))]
                while bsp_ctl.paused.load(std::sync::atomic::Ordering::SeqCst) {
                    if bsp_ctl.shutdown.load(std::sync::atomic::Ordering::SeqCst) {
                        return crate::vp::Dispatch::Stop;
                    }
                    // Snapshot/restore touches AP vCPU state through its dup'd fd, so wait until every
                    // AP has left KVM_RUN and parked on the pause flag before servicing the request.
                    snapshot::wait_aps_parked(&bsp_ctl);
                    snapshot::service(v.vcpu_fd());
                    {
                        let mut d = pause_devices.lock().unwrap_or_else(|e| e.into_inner());
                        d.drive_irq_lines(&pause_ctx);
                    }
                    bsp_ctl.wait_paused(std::time::Duration::from_millis(20));
                }
                // NOTE: drive_irq_lines runs once per exit in the dispatch closure below (right after
                // servicing the exit). It used to ALSO run here at the top of the loop — double the
                // per-exit IRQ-drive cost (locks + io_uring reap + PCI MSI scan) for no benefit, since
                // nothing changes between the top of one iteration and the dispatch of the previous
                // one. Removed; the dispatch-time drive is the correct single point.
                // Publish the guest's LVT-timer vector for the host TIMER_TICK thread (split mode wake).
                // Cache the env lookup: this runs on EVERY vCPU exit; std::env::var_os takes the env
                // lock / walks the environment each time (same hot-path trap as EASY_HYPERVISOR_NO_UART).
                // Deliver a host-scheduled LVT-timer interrupt by raising its IRR bit. The guest is
                // parked in `sti; hlt` (AROS reaches exactly that) and only an IRR-visible interrupt
                // wakes it; KVM_SIGNAL_MSI does not deliver this synthetic vector (MEASURED rc=1).
                crate::vp::Dispatch::Continue
            },
            // on_interrupt: a signal (reactor kick / wake) interrupted KVM_RUN. This is the ONLY point
            // that runs after an EINTR — dispatch is skipped on Interrupted (see vp.rs), so without
            // doing device work here a completion that arrived while the vCPU was HLT-parked (io_uring
            // async block I/O) is never reaped and the completion IRQ never fires: MEASURED as a vCPU
            // frozen in kvm_vcpu_block forever waiting for its root-fs read. Reap io_uring completions
            // and drive IRQ lines so the guest is woken with the interrupt it is waiting for.
            move || {
                let mut d = int_devices.lock().unwrap_or_else(|e| e.into_inner());
                d.drive_irq_lines(&int_ctx);
            },
            // on_exit: metrics + debug exit profile.
            |ex| {
                if matches!(ex, crate::hv::Exit::Shutdown) {
                    if let Some(ring) = RIP_RING.get() {
                        if let Ok(q) = ring.lock() {
                            if !q.is_empty() {
                                eprintln!("RIP_RING shutdown: last {} entries:", q.len());
                                let start = q.len().saturating_sub(400);
                                for (rip, cr3, rsp, t, rf, cs, cb) in q.iter().skip(start) {
                                    eprintln!(
                                        "  RING rip={:#x} cr3={:#x} rsp={:#x} rf={:#x} cs={:#x} csbase={:#x} t={}us",
                                        rip, cr3, rsp, rf, cs, cb, t
                                    );
                                }
                            }
                        }
                    }
                    if let Some(ring) = STEP_RING.get() {
                        if let Ok(q) = ring.lock() {
                            if !q.is_empty() {
                                eprintln!("SINGLESTEP fault: last {} single-stepped RIPs:", q.len());
                                for (rip, rsp, fl, rcx, rax, cr3, rbp, r8, rsi) in q.iter() {
                                    eprintln!("  STEP rip={:#x} rsp={:#x} rflags={:#x} rcx={:#x} rax={:#x} cr3={:#x} rbp={:#x} r8={:#x} rsi={:#x}", rip, rsp, fl, rcx, rax, cr3, rbp, r8, rsi);
                                }
                            }
                        }
                    }
                }
                metrics::global().record_exit(match ex {
                    crate::hv::Exit::Io(crate::hv::IoAccess::PioIn { .. }) => metrics::ExitKind::IoIn,
                    crate::hv::Exit::Io(crate::hv::IoAccess::PioOut { .. }) => metrics::ExitKind::IoOut,
                    crate::hv::Exit::Io(crate::hv::IoAccess::MmioRead { .. }) => metrics::ExitKind::MmioRead,
                    crate::hv::Exit::Io(crate::hv::IoAccess::MmioWrite { .. }) => metrics::ExitKind::MmioWrite,
                    crate::hv::Exit::Hlt => metrics::ExitKind::Hlt,
                    crate::hv::Exit::Shutdown => metrics::ExitKind::Shutdown,
                    crate::hv::Exit::Yield => metrics::ExitKind::Intr,
                    _ => metrics::ExitKind::Other,
                });
                if profile {
                    let idx = match ex {
                        crate::hv::Exit::Io(crate::hv::IoAccess::PioOut { .. }) => 0,
                        crate::hv::Exit::Io(crate::hv::IoAccess::PioIn { .. }) => {
                            if crate::envcfg::flag("EHYP_PORT_HOT") {
                                if let crate::hv::Exit::Io(crate::hv::IoAccess::PioIn { port, .. }) = ex {
                                    static H: std::sync::OnceLock<std::sync::Mutex<std::collections::HashMap<u16, u64>>> =
                                        std::sync::OnceLock::new();
                                    static L: std::sync::OnceLock<std::sync::Mutex<std::time::Instant>> =
                                        std::sync::OnceLock::new();
                                    let h = H.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()));
                                    let mut g = h.lock().unwrap_or_else(|e| e.into_inner());
                                    *g.entry(*port).or_insert(0) += 1;
                                    let l = L.get_or_init(|| std::sync::Mutex::new(std::time::Instant::now()));
                                    let mut lg = l.lock().unwrap_or_else(|e| e.into_inner());
                                    if lg.elapsed().as_secs() >= 4 {
                                        let mut t: Vec<(u16, u64)> = g.drain().collect();
                                        t.sort_by(|a, b| b.1.cmp(&a.1));
                                        t.truncate(6);
                                        tracing::warn!(ports = ?t.iter().map(|(p, n)| (format!("{:#06x}", p), n)).collect::<Vec<_>>(), "PORT_HOT");
                                        *lg = std::time::Instant::now();
                                    }
                                }
                            }
                            1
                        }
                        crate::hv::Exit::Io(crate::hv::IoAccess::MmioRead { addr, .. }) => {
                            // EHYP_MMIO_HOT: top MMIO read addresses per 4 s. A guest that stops doing
                            // port I/O but keeps reading one MMIO page is polling a device register
                            // (typically the LAPIC), which is a different stall from a port spin.
                            if crate::envcfg::flag("EHYP_MMIO_HOT") {
                                static H: std::sync::OnceLock<
                                    std::sync::Mutex<std::collections::HashMap<u64, u64>>,
                                > = std::sync::OnceLock::new();
                                static L: std::sync::OnceLock<std::sync::Mutex<std::time::Instant>> =
                                    std::sync::OnceLock::new();
                                let h = H.get_or_init(|| {
                                    std::sync::Mutex::new(std::collections::HashMap::new())
                                });
                                if let Ok(mut g) = h.lock() {
                                    // Exact address, not just the page: a LAPIC poll is almost always
                                    // one register (ICR/IRR/ISR/EOI), and the page-level view cannot
                                    // tell those apart.
                                    *g.entry(*addr).or_insert(0) += 1;
                                    let l = L.get_or_init(|| {
                                        std::sync::Mutex::new(std::time::Instant::now())
                                    });
                                    if let Ok(mut lg) = l.lock() {
                                        if lg.elapsed().as_secs() >= 4 {
                                            let mut t: Vec<(u64, u64)> = g.drain().collect();
                                            t.sort_by(|a, b| b.1.cmp(&a.1));
                                            t.truncate(6);
                                            tracing::warn!(
                                                pages = ?t.iter().map(|(p, n)| (format!("{:#x}", p), n)).collect::<Vec<_>>(),
                                                "MMIO_HOT"
                                            );
                                            *lg = std::time::Instant::now();
                                        }
                                    }
                                }
                            }
                            2
                        }
                        crate::hv::Exit::Io(crate::hv::IoAccess::MmioWrite { .. }) => 3,
                        crate::hv::Exit::Hlt => 4,
                        crate::hv::Exit::Shutdown => 5,
                        crate::hv::Exit::Yield => 6,
                        _ => 7,
                    };
                    cnt[idx] += 1;
                    if last_report.elapsed().as_secs() >= 1 {
                        let _ = &mpstate;
                        tracing::debug!(
                            ioout = cnt[0], ioin = cnt[1], mmior = cnt[2], mmiow = cnt[3],
                            hlt = cnt[4], shutdown = cnt[5], intr = cnt[6], other = cnt[7],
                            "EXIT PROFILE"
                        );
                        cnt = [0u64; 8];
                        last_report = std::time::Instant::now();
                    }
                }
            },
            // dispatch: neutral device service + bottom-of-loop IRQ drive.
            |ex| {
                // One lock for both the exit service and the IRQ drive (both operate on the same
                // `Devices`; taking the mutex twice per exit just doubled the lock traffic).
                let mut d = bsp_devices2.lock().unwrap_or_else(|e| e.into_inner());
                let action = d.handle_exit(ex, &bsp_ctx2);
                d.drive_irq_lines(&bsp_ctx2);
                drop(d);
                crate::vp::dispatch_from_action(action)
            },
        ));
        // Flush the OVMF CFI pflash variable store back to the vars file so SetVariable persists
        // across boots (qemu parity). Only at a clean exit; an in-memory NVRAM still works within
        // a single boot, which covers OVMF's BootOrder writes + bootmgr's read-back.
        #[cfg(feature = "dev-pflash")]
        if let Some(path) = fw_vars_path {
            if let Ok(d) = flush_devices.lock() {
                if let Some(pf) = d.pflash.as_ref() {
                    if let Err(e) = std::fs::write(&path, pf.storage()) {
                        tracing::warn!(path = %path, err = %e, "flushing OVMF variable store failed");
                    } else {
                        tracing::info!(path = %path, "flushed OVMF variable store");
                    }
                }
            }
        }
        Ok(())
    }
}
