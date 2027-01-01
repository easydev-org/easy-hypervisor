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


/// Resolves when ANY of `signals` has a pending completion (or never, when empty). Used by the
/// run-loop reactor so the virtual CPU is woken through the same `tokio::select!` as its eventfds.
#[cfg_attr(not(unix), allow(dead_code))]
async fn blk_any_signal(signals: &[crate::defer::EventSignal]) {
    if signals.is_empty() {
        std::future::pending::<()>().await;
        return;
    }
    std::future::poll_fn(|cx| {
        for s in signals {
            if s.poll_ready() {
                return std::task::Poll::Ready(());
            }
        }
        // Register this waker on every signal via one wait_once poll.
        for s in signals {
            let mut fut = std::pin::pin!(s.wait_once());
            if let std::task::Poll::Ready(()) = std::future::Future::poll(fut.as_mut(), cx) {
                return std::task::Poll::Ready(());
            }
        }
        std::task::Poll::Pending
    })
    .await
}

impl MicroVm {
    pub fn run(&mut self) -> Result<(), VmmError> {
        self.ctl.shutdown.store(false, std::sync::atomic::Ordering::SeqCst);
        self.ctl.vm_stop.store(false, std::sync::atomic::Ordering::SeqCst);
        self.ctl.bsp_entered_guest.store(false, std::sync::atomic::Ordering::SeqCst);
        // Signal handlers for this VM (SIGTERM/SIGINT set its shutdown flag + kick its BSP).
        self.ctl.install_signal_handlers();
        // Startup restore (`run --restore <snap>`): pause the loop, let it load the snapshot on the
        // BSP thread, then resume. The watcher thread polls this VM's result slot.
        if let Some(rp) = crate::snapshot::take_startup_restore() {
            self.ctl.pause_vm();
            crate::snapshot::request_load(&self.ctl, &rp);
            tracing::info!(snapshot = %rp, "startup restore requested; VM paused until loaded");
            let ctl_restore = self.ctl.clone();
            std::thread::spawn(move || {
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
                loop {
                    if let Some(r) = crate::snapshot::take_result(&ctl_restore) {
                        match r {
                            Ok(()) => tracing::info!("startup restore complete; resuming"),
                            Err(e) => tracing::error!(err = %e, "startup restore failed; resuming"),
                        }
                        ctl_restore.resume_vm();
                        return;
                    }
                    if std::time::Instant::now() >= deadline {
                        tracing::error!("startup restore timed out; resuming");
                        ctl_restore.resume_vm();
                        return;
                    }
                    ctl_restore.wait_paused(std::time::Duration::from_millis(20));
                }
            });
        }
        // Live migration destination (`--migration-listen`): start paused, accept the page stream
        // + meta snapshot from the source, load them, then resume. `receive_startup` calls
        // `resume_vm` itself after the meta load completes.
        if let Some(ep) = crate::migration::take_startup_listen() {
            self.ctl.pause_vm();
            crate::migration::receive_startup(self.ctl.clone(), self.memory.clone(), ep);
        }
        if crate::envcfg::flag("EHYP_DUMP_IRQCHIP") {
            // DIAGNOSTIC: dump the in-kernel IOAPIC/PIC state periodically so we can see whether the
            // guest actually programmed the GSI (e.g. AHCI INTx 11) and whether the LAPIC has pending
            // IRR bits.
            let vm = self.vm.clone();
            std::thread::spawn(move || {
                for round in 0..30 {
                    std::thread::sleep(std::time::Duration::from_secs(2));
                    for (name, kind) in [
                        ("pic0", crate::hv::IRQCHIP_KIND_PIC_MASTER),
                        ("pic1", crate::hv::IRQCHIP_KIND_PIC_SLAVE),
                        ("ioapic", crate::hv::IRQCHIP_KIND_IOAPIC),
                    ] {
                        match vm.get_irqchip_state(kind) {
                            Ok(b) => eprintln!("IRQCHIP round={} {} bytes={} head={:02x?}", round, name, b.len(), &b[..b.len().min(16)]),
                            Err(e) => eprintln!("IRQCHIP {} err={}", name, e),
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
                    let mut rip = ctl_dbg.sample_rip.load(std::sync::atomic::Ordering::Relaxed);
                    let mut cr3 = ctl_dbg.sample_cr3.load(std::sync::atomic::Ordering::Relaxed);
                    if rip == 0 {
                        rip = crate::vp::LAST_SAMPLE_RIP.load(std::sync::atomic::Ordering::Relaxed);
                        cr3 = crate::vp::LAST_SAMPLE_CR3.load(std::sync::atomic::Ordering::Relaxed);
                    }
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
                            let _ = std::fs::write(&path, &out);
                            // Also print the hex dump to stderr: CI runners collect the process log,
                            // not /tmp files (used to diagnose the OVMF early-hang RIP).
                            eprintln!("DUMP_RIP round={} rip={:#x} pa={:#x} -> {}", round, rip, pa, path);
                            eprintln!("DUMP_RIP_CODE_BEGIN\n{}\nDUMP_RIP_CODE_END", out);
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
        if let Some(pa) = crate::envcfg::get("EHYP_DUMP_PA2").and_then(|v| {
            let t = v.trim();
            u64::from_str_radix(t.trim_start_matches("0x"), 16).ok()
        }) {
            let len: u64 = crate::envcfg::get("EHYP_DUMP_LEN")
                .and_then(|v| v.parse().ok())
                .unwrap_or(0x40);
            let mem = self.memory.clone();
            std::thread::spawn(move || {
                for round in 0..4 {
                    std::thread::sleep(std::time::Duration::from_secs(12));
                    let mut out = String::new();
                    out.push_str(&format!("DUMP_PA2 round={} pa={:#x} len={:#x}\n", round, pa, len));
                    let mut off = 0u64;
                    while off < len {
                        let a = pa + off;
                        let mut b = [0u8; 16];
                        let n = ((len - off).min(16)) as usize;
                        if mem.read_slice(&mut b[..n], vm_memory::GuestAddress(a)).is_ok() {
                            let hex: Vec<String> = b[..n].iter().map(|x| format!("{:02x}", x)).collect();
                            out.push_str(&format!("  {:#010x}: {}\n", a, hex.join(" ")));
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
        // Attach this VM's control context for warm-reset coordination.
        vcpu.set_control(&self.ctl);
        // = KVM_SET_CPUID2 IS MANDATORY, AND ITS ABSENCE IS WHY THE KERNEL HALTED ==============
        // MEASURED: without it the decompressor ran fine but the booted kernel executed `hlt` at
        // its very first instructions - Linux probes CPUID immediately on entry and a vCPU with no
        // CPUID model faults. We take the host-supported CPUID and hand it to the vCPU before the
        // first KVM_RUN. (The CPU model is the host's; pinning a specific model is a later concern.)
        let mut cpuid = self
            .hv
            .supported_cpuid()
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
            cpuid = v;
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
            let mut v: Vec<crate::hv::CpuidEntry> = cpuid.as_slice().to_vec();
            cpumodel::add_tsc_timing_leaf(&mut v, khz);
            cpuid = v;
        }
        // DIAGNOSTIC: `EHYP_CPUID_OVERRIDE=<file>` replaces the final CPUID table with entries
        // parsed from a previous EHYP_CPUID_DUMP output. Lets us replay another host's guest-visible
        // CPUID (e.g. an AMD CI runner) on this host to bisect host-dependent guest failures.
        if let Some(path) = crate::envcfg::get("EHYP_CPUID_OVERRIDE") {
            if let Ok(text) = std::fs::read_to_string(&path) {
                let mut v: Vec<crate::hv::CpuidEntry> = Vec::new();
                for line in text.lines() {
                    let line = line.trim();
                    if !line.starts_with("CPUID ") {
                        continue;
                    }
                    let mut e: crate::hv::CpuidEntry = Default::default();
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
                    eprintln!("CPUID_OVERRIDE loaded {} entries from {}", v.len(), path);
                    cpuid = v;
                }
            }
        }
        // DIAGNOSTIC: `EHYP_CPUID_DUMP=1` prints the final CPUID table handed to KVM (one line per
        // entry) to stderr/serve.log so guest-visible CPUID can be compared across hosts (e.g.
        // Intel vs AMD CI runners) without attaching a debugger.
        if crate::envcfg::flag("EHYP_CPUID_DUMP") {
            let mut ents: Vec<&crate::hv::CpuidEntry> = cpuid.as_slice().iter().collect();
            ents.sort_by_key(|e| (e.function, e.index));
            for e in ents {
                eprintln!(
                    "CPUID fn={:#010x} idx={:#x} flags={:#x} eax={:#010x} ebx={:#010x} ecx={:#010x} edx={:#010x}",
                    e.function, e.index, e.flags, e.eax, e.ebx, e.ecx, e.edx
                );
            }
        }
        vcpu.set_cpuid(cpuid.as_slice())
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
            let mut fpu = crate::hv_regs::Fpu::default();
            fpu.fcw = 0x37f;
            fpu.mxcsr = 0x1f80;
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
            let _ = vcpu.reset_vcpu_events();
            let _ = vcpu.set_mp_state(crate::hv::MP_STATE_RUNNABLE);
            // Reset debug registers (qemu KVM_SET_DEBUGREGS): a stale DR6/DR7 can raise #DB and wedge
            // the vCPU. Default = all zero is the architectural reset.
            let _ = vcpu.reset_debug_regs();
        }

        // MEASURED (ioctl dump): qemu issues KVM_SET_XSAVE twice before RUN and we never do. A vCPU
        // whose XSAVE/XCR0 is unset can fault the guest's early FPU/AVX init. We round-trip the reset
        // state and set XCR0 to the architectural x87|SSE|AVX set the CPUID advertises, so FPU init
        // never faults.
        {
            if let Ok(xsave) = vcpu.get_xsave() {
                let _ = vcpu.set_xsave(&xsave);
            }
            // XCR0 bit0 x87 | bit1 SSE | bit2 AVX (the kernel enables more from CPUID later).
            let _ = vcpu.set_xcr0(0x7);
        }
        // = BOOT MSRs mirroring qemu's direct-boot (acpi=off) MSR set ========================
        // Set each MSR INDIVIDUALLY (not in one batch): KVM_SET_MSRS stops at the first entry it
        // rejects, so a batched array with a read-only/Intel-only MSR first (MTRRcap 0xFE,
        // IA32_BIOS_SIGN_ID) would silently skip MTRRdefType 0x2ff on hosts that reject those — the
        // exact cause of the FreeBSD "inconsistent MTRRdefType" AP bring-up failure on AMD. Intel-only
        // MSRs are gated on `host_is_intel`.
        {
            let set_msr = |vcpu: &mut dyn crate::hv::VcpuState, idx: u32, data: u64| {
                let mut m = crate::hv_regs::Msrs::new(1);
                m.as_mut_slice()[0] = crate::hv_regs::MsrEntry { index: idx, reserved: 0, data };
                let _ = vcpu.set_msrs(&m);
            };
            // MTRRdefType ENABLED + write-back on EVERY host (needed for consistent SMP MTRR).
            set_msr(vcpu.as_mut(), 0x2ff, (1 << 11) | 0x6);
            set_msr(vcpu.as_mut(), 0x1a0, 1); // MISC_ENABLE fast-string (portable boot hint)
            set_msr(vcpu.as_mut(), 0x10, 0);  // IA32_TSC = 0 (CH parity)
            set_msr(vcpu.as_mut(), 0x6e0, 0); // TSC_DEADLINE cleared
            // Per-entry writes are individually ignored if KVM on this host rejects an MSR, so
            // attempt the qemu boot MSRs on EVERY host vendor: gating them on host_is_intel left
            // AMD hosts without whatever KVM does accept (e.g. ARCH_CAPABILITIES is emulated by
            // KVM on AMD too and qemu writes it for -cpu host/Skylake).
            set_msr(vcpu.as_mut(), 0xFE, 0x508);              // MTRRcap (read-only, Intel)
            set_msr(vcpu.as_mut(), 0x8b, 0xd00042100000000);  // IA32_BIOS_SIGN_ID (Intel)
            set_msr(vcpu.as_mut(), 0x10a, 0xc02a0eb);         // IA32_ARCH_CAPABILITIES (Intel-only)
            set_msr(vcpu.as_mut(), 0x345, 0x2000);            // PERF_CTL (Intel)
            tracing::info!(host_is_intel, "boot MSRs applied (per-entry)");
        }
        // qemu additionally round-trips EVERY supported MSR, but that writes back the live host
        // IA32_TSC and can perturb TSC-deadline priming; ehyp follows Cloud Hypervisor and sets only
        // the explicit boot MSRs above.
        match self.kernel_format {
            #[cfg(feature = "boot-bzimage")]
            KernelFormat::BzImage => self.setup_long_mode(vcpu.as_mut(), self.memory.as_ref(), self.entry_rip)?,
            #[cfg(not(feature = "boot-bzimage"))]
            KernelFormat::BzImage => {
                return Err(crate::device_support::missing("boot-bzimage", "a bzImage kernel"));
            }
            KernelFormat::Pvh => self.setup_pvh_boot(vcpu.as_mut(), self.memory.as_ref(), self.entry_rip, false)?,
            #[cfg(feature = "boot-multiboot")]
            KernelFormat::Multiboot => self.setup_pvh_boot(vcpu.as_mut(), self.memory.as_ref(), self.entry_rip, true)?,
            #[cfg(not(feature = "boot-multiboot"))]
            KernelFormat::Multiboot => {
                return Err(crate::device_support::missing("boot-multiboot", "a Multiboot kernel"));
            }
            KernelFormat::Uefi => self.setup_uefi_reset(vcpu.as_mut())?,
        }
        // = KVM_SET_LAPIC MUST COME AFTER SET_SREGS/SET_REGS (Cloud Hypervisor ordering) =====
        // CH set_state() does set_sregs BEFORE set_lapic because "SET_LAPIC must come after SET_SREGS,
        // because the latter restores the apic base msr". We used to set LAPIC BEFORE setup_long_mode()
        // (which does set_sregs), so the SREGS write of the APIC base MSR ran after and could reset the
        // LAPIC we configured -> the in-kernel LAPIC timer never arms. In full-irqchip the PIT masks
        // this; in split-irqchip (no PIT) the guest freezes at "clk: Disabling unused clocks".
        {
            if let Ok(mut lapic) = vcpu.get_lapic() {
                let get = |l: &crate::hv_regs::LapicState, o: usize| -> u32 {
                    u32::from_le_bytes([
                        l.regs[o],
                        l.regs[o + 1],
                        l.regs[o + 2],
                        l.regs[o + 3],
                    ])
                };
                let set = |l: &mut crate::hv_regs::LapicState, o: usize, v: u32| {
                    for (i, b) in v.to_le_bytes().iter().enumerate() {
                        l.regs[o + i] = *b;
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
                let _ = vcpu.set_vapic_addr(0xfffb_c000); // reuse the identity-map page qemu/CH reserve
            }
        }
        // DIAG: read MSR_IA32_APICBASE (0x1B) back to confirm the LAPIC is enabled (bit 11) and in
        // x2apic mode (bit 10). If bit 11 is clear, no APIC timer can fire.
        {
            let mut m = crate::hv_regs::Msrs::new(1);
            m.as_mut_slice()[0] = crate::hv_regs::MsrEntry {
                index: 0x1B,
                reserved: 0,
                data: 0,
            };
            {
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
        #[cfg(unix)]
        {
        // = INTERRUPT DELIVERY VIA KVM_IRQFD (Firecracker's model, the modern one) ============
        // MEASURED: KVM_IRQ_LINE (and its STATUS variant) did not wake a vCPU parked in KVM_RUN on
        // this in-kernel irqchip. KVM_IRQFD registers an eventfd on a GSI: any thread that writes the
        // eventfd makes KVM raise that GSI and wake the parked vCPU - decoupled from the vCPU thread,
        // which is exactly our architecture (vCPU in KVM_RUN, devices in other threads). We register
        // eventfds for the ISA timer line (GSI0), the COM1 line (GSI4) and the virtio line, and drive
        // them from background threads.
        {
            use crate::sys::EventFd;
            let mk = |gsi: u32| -> Option<EventFd> {
                let efd = match EventFd::new(crate::sys::EFD_NONBLOCK) {
                    Ok(e) => e,
                    Err(e) => { tracing::warn!("eventfd: {e}"); return None; }
                };
                use std::os::unix::io::AsRawFd;
                match self.vm.register_irqfd(efd.as_raw_fd(), gsi) {
                    Ok(()) => {
                        tracing::info!(gsi, "irqfd registered");
                        Some(efd)
                    }
                    Err(e) => {
                        tracing::warn!(gsi, "register_irqfd failed: {e}");
                        None
                    }
                }
            };
            // GSI0 (ISA timer) is driven by the in-kernel PIT under kernel-irqchip; qemu does not
            // inject a synthetic 1 kHz IRQ0 or touch the BDA tick counter (0x46C) from the VMM.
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
                    // GSI 0 = the routed 8254 IRQ0 -> IOAPIC pin 2 (GSI 2 is the unrouted PIC
                    // cascade pin, so an irqfd on GSI 2 never fired).
                    if let Some(vfd) = mk(0) {
                        d.pit_irqfd = Some(vfd);
                    }
                    // GSI4 = COM1 serial IRQ. Hurd's console/syslogd block on the serial IRQ while the
                    // vCPU idles; KVM_IRQ_LINE cannot wake a HLT-parked vCPU, so register an irqfd so
                    // the UART's TX-ready/RX IRQ actually wakes the idle guest (fixes Hurd's
                    // "console: Connection timed out" at runlevel 2).
                    if let Some(vfd) = mk(4) {
                        d.serial_irqfd = Some(vfd);
                    }
                }
                // Register a KVM_IRQFD for EVERY PCI device's INTx GSI below 24 (in-kernel IOAPIC0).
                // KVM_IRQ_LINE cannot wake a vCPU parked in HLT; only an irqfd write does. The AHCI
                // controller's completion IRQ (Hurd/NetBSD rumpdisk 'wd0: IDENTIFY failed' after a
                // 3s x2 timeout) and any other PCI INTx were being injected via KVM_IRQ_LINE and lost
                // while the guest blocked in its driver. Collect (gsi, eventfd) first, then install.
                let mut want: Vec<u32> = Vec::new();
                if let Some(br) = d.pci.as_ref() {
                    if br.pirq_scheme == Some(crate::pirq::Scheme::Ich9) {
                        // ICH9 (q35) PIRQ model: each private PIRQ line reaches the IOAPIC as
                        // fixed GSI 16+pirq (16..23). Register an irqfd for every line a planned
                        // INTx device uses so a HLT-parked vCPU can be woken through it.
                        for (_, pri) in br.slot_pirqs() {
                            let g = crate::pirq::PirqRegs::apic_gsi(pri as usize);
                            if g < 24 && !want.contains(&g) {
                                want.push(g);
                            }
                        }
                    } else if br.pirq_scheme == Some(crate::pirq::Scheme::Piix) {
                        // PIIX (i440fx): PIRQ lines map to ISA IRQs via PIRQx_ROUT; register the
                        // ISA IRQs the firmware/OS has programmed so far (typically 10/11).
                        if let Some(regs) = br.pirq_regs() {
                            for pri in 0..4usize {
                                if let Some(irq) = regs.pic_irq(pri) {
                                    if (irq as u32) < 24 && !want.contains(&(irq as u32)) {
                                        want.push(irq as u32);
                                    }
                                }
                            }
                        }
                    } else {
                        for slot in &br.slots {
                            if let Some(g) = slot.dev_obj.gsi() {
                                if g < 24 && !want.contains(&g) {
                                    want.push(g);
                                }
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
        // Host RTC periodic timer (qemu: mc146818 has its own timer independent of the PIT).
        // Advances the periodic phase even while the guest is parked in HLT waiting for IRQ8.
        {
            let ctl_rtc = self.ctl.clone();
            let devs_rtc = self.devices.clone();
            let ctx_rtc = self.ctx.clone();
            std::thread::Builder::new()
                .name("ehyp-rtc-timer".into())
                .spawn(move || loop {
                    if ctl_rtc.shutdown.load(std::sync::atomic::Ordering::SeqCst)
                        || ctl_rtc.vm_stop.load(std::sync::atomic::Ordering::SeqCst)
                    {
                        break;
                    }
                    let wait_ns = {
                        let d = devs_rtc.lock().unwrap_or_else(|e| e.into_inner());
                        let rtc = d.cmos.next_periodic_ns();
                        let hpet = if d.hpet_enabled { d.hpet.next_event_ns() } else { None };
                        match (rtc, hpet) {
                            (Some(a), Some(b)) => Some(a.min(b)),
                            (a, b) => a.or(b),
                        }
                    };
                    match wait_ns {
                        Some(ns) => {
                            let dur = std::time::Duration::from_nanos(ns.min(100_000_000));
                            std::thread::sleep(dur);
                            let fired = {
                                let mut d = devs_rtc.lock().unwrap_or_else(|e| e.into_inner());
                                let rtc = d.advance_rtc(&ctx_rtc);
                                let hpet = d.advance_hpet(&ctx_rtc);
                                rtc || hpet
                            };
                            if fired {
                                ctl_rtc.wake_bsp();
                            }
                        }
                        None => ctl_rtc.wait_pit_wake_or_timeout(std::time::Duration::from_millis(50)),
                    }
                })
                .ok();
        }
        #[cfg(unix)] {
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
                use crate::sys::EventFd;
                let shared = std::sync::Arc::new(crate::virtio_blk_worker::Shared {
                    event_idx: std::sync::atomic::AtomicBool::new(false),
                    geom: std::sync::Mutex::new(Default::default()),
                    used_seq: std::sync::atomic::AtomicU32::new(0),
                    acked_seq: std::sync::atomic::AtomicU32::new(0),
                    direct_irq_fd: std::sync::atomic::AtomicI32::new(-1),
                    wake: Some(self.ctl.wake_callback()),
                    completion: crate::defer::EventSignal::new(),
                    hold: std::sync::atomic::AtomicBool::new(false),
                    parked: std::sync::atomic::AtomicBool::new(false),
                    parked_cursors: std::sync::Mutex::new((0, true, 0, true)),
                    vols: std::sync::Mutex::new(Vec::new()),
                    evio: std::sync::atomic::AtomicBool::new(false),
                });
                if let Ok(notify) = EventFd::new(crate::sys::EFD_NONBLOCK) {
                    let notify_raw = notify.as_raw_fd();
                    let addr = VIRTIO_MMIO_ADDR + 0x50;
                    if self.vm.register_ioevent(notify_raw, crate::hv::IoEventAddr::Mmio(addr), 0u32, 4).is_ok() {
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
                        // P5 device process isolation: run the io_uring backend in a child process
                        // when `[sandbox] device_process = true` and the guest RAM has memfd backing.
                        #[cfg(unix)]
                        let proc_spawned = if self.device_process {
                            let regions: Vec<(u64, u64, u64, crate::RawFd, u64)> = self
                                .memory_map
                                .regions()
                                .iter()
                                .filter_map(|r| r.fd.map(|fd| (r.gpa, r.len, r.host, fd, r.fd_offset)))
                                .collect();
                            if regions.len() == self.memory_map.regions().len() && !regions.is_empty() {
                                match crate::virtio_blk_worker::spawn_process(
                                    self.memory.clone(),
                                    &regions,
                                    fd_buf,
                                    fd_dir,
                                    notify_raw,
                                    shared.clone(),
                                    irq_fd,
                                ) {
                                    Ok(p) => {
                                        tracing::info!(pid = p.pid, "blk backend running in isolated child process");
                                        if let Some(b) = d.virtio_find_mut(2) { b.install_blk_proc(p); }
                                        true
                                    }
                                    Err(e) => {
                                        tracing::warn!(err = %e, "blk backend process spawn failed; using thread worker");
                                        false
                                    }
                                }
                            } else {
                                tracing::warn!("device_process: guest RAM is not memfd-backed; using thread worker for blk");
                                false
                            }
                        } else {
                            false
                        };
                        #[cfg(not(unix))]
                        let proc_spawned = false;
                        if !proc_spawned {
                            match crate::virtio_blk_worker::spawn(self.memory.clone(), fd_buf, fd_dir, notify_raw, shared.clone(), irq_fd) {
                                Ok(w) => {
                                    if let Some(b) = d.virtio_find_mut(2) { b.install_worker(w); }
                                }
                                Err(e) => tracing::warn!(err = %e, "blk worker spawn failed"),
                            }
                        }
                        std::mem::forget(notify);
                    } else { tracing::warn!("blk ioeventfd(datamatch=0) register failed"); }
                }
            }
        }
}
        #[cfg(unix)] {
        // PCI virtio-blk on q35/i440fx: same dedicated io_uring worker as the mmio path (the PCI
        // device otherwise services each request synchronously inside the MMIO exit, blocking the
        // vCPU; MEASURED q35 blk 1.9x slower than qemu). The worker is handed the buffered fd; the
        // kick ioeventfd is registered lazily once the guest programs the BAR (register_vhost_ioevents).
        #[cfg(feature = "dev-virtio-blk")]
        if !crate::envcfg::flag("EASY_HYPERVISOR_BLK_SYNC") {
            let mut d = self.devices.lock().unwrap_or_else(|e| e.into_inner());
            let (fds, dma_binding) = d.pci.as_ref().and_then(|br| {
                br.slots.iter().find_map(|sl| {
                    let info = sl.dev_obj.device_id();
                    if info == 0x1042 || info == 0x1001 {
                        sl.dev_obj.blk_worker_fds().map(|f| (f, sl.dev_obj.iommu_binding()))
                    } else {
                        None
                    }
                })
            }).map(|(f, b)| (Some(f), b)).unwrap_or((None, None));
            if let Some((fd_buf, fd_dir)) = fds {
                let nq = d.pci.as_ref().and_then(|br| {
                    br.slots.iter().find_map(|sl| {
                        let info = sl.dev_obj.device_id();
                        if info == 0x1042 || info == 0x1001 { Some(sl.dev_obj.blk_queue_count()) } else { None }
                    })
                }).unwrap_or(1).max(1);
                for qi in 0..nq {
                let shared = std::sync::Arc::new(crate::virtio_blk_worker::Shared {
                    event_idx: std::sync::atomic::AtomicBool::new(false),
                    geom: std::sync::Mutex::new(Default::default()),
                    used_seq: std::sync::atomic::AtomicU32::new(0),
                    acked_seq: std::sync::atomic::AtomicU32::new(0),
                    direct_irq_fd: std::sync::atomic::AtomicI32::new(-1),
                    wake: Some(self.ctl.wake_callback()),
                    completion: crate::defer::EventSignal::new(),
                    hold: std::sync::atomic::AtomicBool::new(false),
                    parked: std::sync::atomic::AtomicBool::new(false),
                    parked_cursors: std::sync::Mutex::new((0, true, 0, true)),
                    vols: std::sync::Mutex::new(Vec::new()),
                    evio: std::sync::atomic::AtomicBool::new(false),
                });
                if let Ok(notify) = crate::sys::EventFd::new(crate::sys::EFD_NONBLOCK) {
                    let notify_raw = notify.as_raw_fd();
                    // No GSI irqfd here: PCI virtio-blk delivers via MSI-X message (the run loop's
                    // drain_pci_msi) or INTx line; the worker's notify_wake fallback wakes the loop.
                    use std::os::unix::io::AsRawFd;
                    // Behind a virtio-iommu the worker gets an IommuView over the same guest RAM so
                    // every ring/descriptor/data DMA goes through the guest-programmed IOVA mappings.
                    let has_dma = dma_binding.is_some();
                    // P5 device process isolation for the PCI virtio-blk backend (no IOMMU view:
                    // the child maps raw guest RAM, so an IOMMU-attached disk keeps the thread worker).
                    #[cfg(unix)]
                    let proc_spawned = if self.device_process && !has_dma {
                        let regions: Vec<(u64, u64, u64, crate::RawFd, u64)> = self
                            .memory_map
                            .regions()
                            .iter()
                            .filter_map(|r| r.fd.map(|fd| (r.gpa, r.len, r.host, fd, r.fd_offset)))
                            .collect();
                        if regions.len() == self.memory_map.regions().len() && !regions.is_empty() {
                            match crate::virtio_blk_worker::spawn_process(
                                self.memory.clone(),
                                &regions,
                                fd_buf,
                                fd_dir,
                                notify_raw,
                                shared.clone(),
                                -1,
                            ) {
                                Ok(p) => {
                                    tracing::info!(pid = p.pid, "pci blk backend running in isolated child process");
                                    if let Some(br) = d.pci.as_mut() {
                                        for sl in br.slots.iter_mut() {
                                            let info = sl.dev_obj.device_id();
                                            if info == 0x1042 || info == 0x1001 {
                                                sl.dev_obj.install_blk_proc(p);
                                                break;
                                            }
                                        }
                                    }
                                    true
                                }
                                Err(e) => {
                                    tracing::warn!(err = %e, "pci blk backend process spawn failed; using thread worker");
                                    false
                                }
                            }
                        } else {
                            false
                        }
                    } else {
                        false
                    };
                    #[cfg(not(unix))]
                    let proc_spawned = false;
                    if !proc_spawned {
                        let dma_view = dma_binding.clone().map(|(ep, st)| {
                            crate::virtio_iommu::IommuView::new(self.memory.clone(), ep, st)
                        });
                        match crate::virtio_blk_worker::spawn_with_dma(self.memory.clone(), fd_buf, fd_dir, notify_raw, shared.clone(), -1, dma_view) {
                            Ok(w) => {
                                if let Some(br) = d.pci.as_mut() {
                                    for sl in br.slots.iter_mut() {
                                        let info = sl.dev_obj.device_id();
                                        if info == 0x1042 || info == 0x1001 {
                                            sl.dev_obj.install_blk_worker(qi, w);
                                            break;
                                        }
                                    }
                                }
                            }
                            Err(e) => tracing::warn!(err = %e, "pci blk worker spawn failed"),
                        }
                    }
                    std::mem::forget(notify);
                }
                }
            }
        }
}
        #[cfg(unix)] {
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
            use std::os::unix::io::AsRawFd;
            let mut net_efds: Vec<(u32, crate::sys::EventFd)> = Vec::new();
            for q in net_queues {
                if let Ok(efd) = crate::sys::EventFd::new(crate::sys::EFD_NONBLOCK) {
                    if self
                        .vm
                        .register_ioevent(efd.as_raw_fd(), crate::hv::IoEventAddr::Mmio(VIRTIO_NET_ADDR + 0x50), q, 4)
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
        // = PCI VIRTIO-NET I/OEVENTFD WORKER (q35 virtio-net-pci TX/control queues) ===============
        // The PCI net device exposes one kick eventfd per TX/control queue; the machine registers
        // them lazily as KVM ioeventfds (pci_ioevent_specs -> register_vhost_ioevents once the
        // guest programs the BAR). Here we start one worker thread per kick fd that waits on the
        // eventfd and services the queue (TX/control) off the vCPU thread, then raises the
        // completion MSI through the run loop's drain_pci_msi path.
        #[cfg(unix)] {
            let todo: Vec<(u32, crate::RawFd)> = {
                let d = self.devices.lock().unwrap_or_else(|e| e.into_inner());
                let mut out = Vec::new();
                if let Some(br) = d.pci.as_ref() {
                    for slot in br.slots.iter() {
                        let id = slot.dev_obj.device_id();
                        if id != 0x1041 && id != 0x1000 {
                            continue;
                        }
                        out.extend(slot.dev_obj.kick_fds());
                    }
                }
                out
            };
            for (q, fd) in todo {
                let dup = unsafe { libc::dup(fd) };
                if dup < 0 {
                    continue;
                }
                // Non-blocking: the worker uses poll() then drains all accumulated kicks.
                unsafe {
                    let fl = libc::fcntl(dup, libc::F_GETFL);
                    if fl >= 0 { libc::fcntl(dup, libc::F_SETFL, fl | libc::O_NONBLOCK); }
                }
                let devs = self.devices.clone();
                let ctx = self.ctx.clone();
                std::thread::Builder::new()
                    .name(format!("ehyp-netpci-{q}"))
                    .spawn(move || {
                        // Eventfd kick loop with a short busy-poll after each kick: a burst of
                        // packets (each AF_PACKET send is one TX kick) is then drained without a
                        // futex sleep/wake per packet; when the queue goes quiet we fall back to a
                        // blocking read. This is the same "poll then sleep" pattern used by
                        // io_uring/vhost workers.
                        let mut buf = [0u8; 8];
                        let fd = dup;
                        // Optional CPU pinning for the net worker (EHYP_NET_PIN=<cpu>): with the
                        // busy-poll (EHYP_NET_SPIN_US) the worker competes with the vCPU for a
                        // core; pinning it to a different core lets the spin run without stealing
                        // vCPU time. Off by default.
                        if let Some(cpu) = crate::envcfg::get("EHYP_NET_PIN")
                            .and_then(|v| v.parse::<usize>().ok())
                        {
                            #[cfg(target_os = "linux")]
                            unsafe {
                                let mut set: libc::cpu_set_t = std::mem::zeroed();
                                libc::CPU_ZERO(&mut set);
                                libc::CPU_SET(cpu, &mut set);
                                let _ = libc::sched_setaffinity(
                                    0,
                                    std::mem::size_of::<libc::cpu_set_t>(),
                                    &set,
                                );
                            }
                            #[cfg(not(target_os = "linux"))]
                            let _ = cpu;
                        }
                        let timing = crate::envcfg::flag("EHYP_NET_TIMING");
                        let mut tt = [0u64; 5]; // kicks, wait_ns, lock_ns, svc_ns, drain_ns
                        let mut t_last = std::time::Instant::now();
                        // Set when the busy-poll below already consumed a kick from the eventfd;
                        // the next iteration must service it without polling again.
                        let mut kick_ready = false;
                        const POLL_MAX_NS: u64 = 32_768;
                        let poll_max_ns = crate::envcfg::get("EHYP_NET_POLL_MAX_NS")
                            .and_then(|v| v.parse::<u64>().ok())
                            .unwrap_or(POLL_MAX_NS);
                        let mut poll_ns: u64 = 0;
                        loop {
                            // Wait for the kick eventfd, then drain every accumulated kick with a
                            // non-blocking read loop before servicing ONCE. The eventfd counter
                            // accumulates (one per guest queue notify), so a burst collapses into
                            // one process_tx pass (which drains the whole avail ring) instead of
                            // one lock + pass per kick.
                            let mut n: isize;
                            if kick_ready {
                                kick_ready = false;
                                n = 1; // already drained the eventfd in the busy-poll
                            } else {
                                // QEMU iothread adaptive polling (util/aio-posix.c
                                // adjust_polling_time; iothread.c IOTHREAD_POLL_MAX_NS_DEFAULT
                                // = 32768): poll for up to poll_ns (start 4us, double on
                                // progress, cap poll_max_ns, reset to 0 when a blocking wait
                                // exceeded poll_max_ns). QEMU iothreads run this by default,
                                // which is why qemu's net TX reaches ~1.5M pps on an idle
                                // runner while ehyp's worker slept in poll(-1) between frames.
                                // QEMU aio_poll iteration accounting: `iter_start` is taken at
                                // the top of the iteration (like ctx->start in aio_poll); block_ns
                                // is the whole iteration time and drives adjust_polling_time.
                                let iter_start = std::time::Instant::now();
                                let mut polled = false;
                                if poll_max_ns > 0 && poll_ns > 0 {
                                    // QEMU parity (virtio_queue_host_notifier_aio_poll):
                                    // while polling, check the guest TX avail ring directly
                                    // (`vq->vring.desc && !virtio_queue_empty(vq)`) instead of
                                    // reading the kick eventfd. The device publishes the TX
                                    // ring GPA and its next_avail in NET_TX_POLL; a guest avail
                                    // index different from next_avail means there is work.
                                    let deadline = std::time::Instant::now()
                                        + std::time::Duration::from_nanos(poll_ns);
                                    let mem = ctx.memory.clone();
                                    loop {
                                        let v = crate::virtio_pci_net::NET_TX_POLL
                                            .load(std::sync::atomic::Ordering::Acquire);
                                        if v != 0 {
                                            let avail = ((v >> 16) & 0xFFFF_FFFF_FFFF) as u64;
                                            let next_avail = (v & 0xFFFF) as u16;
                                            let mut b = [0u8; 2];
                                            if crate::hv::GuestMem::read_bytes(mem.as_ref(), avail + 2, &mut b).is_ok() {
                                                let idx = u16::from_le_bytes(b);
                                                if idx != next_avail { kick_ready = true; break; }
                                            }
                                        }
                                        if std::time::Instant::now() >= deadline { break; }
                                        std::hint::spin_loop();
                                    }
                                    polled = kick_ready;
                                    if kick_ready {
                                        // drain the eventfd so the next blocking poll does not
                                        // spin on a stale kick
                                        let mut b = [0u8; 8];
                                        unsafe { libc::read(fd, b.as_mut_ptr() as *mut libc::c_void, 8) };
                                    }
                                }
                                if kick_ready {
                                    kick_ready = false;
                                    n = 1;
                                    // QEMU adjust_polling_time: progress in poll mode -> grow
                                    // the window (4us -> *2 -> max) if block_ns <= max.
                                    if poll_max_ns > 0 {
                                        let block_ns = iter_start.elapsed().as_nanos() as u64;
                                        if block_ns <= poll_ns {
                                            // sweet spot: keep
                                        } else if block_ns > poll_max_ns {
                                            poll_ns = 0;
                                        } else if poll_ns < poll_max_ns {
                                            poll_ns = if poll_ns == 0 { 4_000 } else { (poll_ns * 2).min(poll_max_ns) };
                                        }
                                    }
                                } else {
                                    // With TX-irq coalescing enabled the worker also polls with a
                                    // short timeout so a deferred completion interrupt fires for
                                    // an idle guest (the queue drained and no further kick).
                                    let coalesce_us = crate::envcfg::get("EHYP_NET_COALESCE_US")
                                        .and_then(|v| v.parse::<u64>().ok())
                                        .unwrap_or(0);
                                    let mut pfd = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
                                    let poll_ms: i32 = if coalesce_us > 0 {
                                        ((coalesce_us + 999) / 1000).max(1) as i32
                                    } else {
                                        -1
                                    };
                                    let t_blk0 = std::time::Instant::now();
                                    let pr = unsafe { libc::poll(&mut pfd, 1, poll_ms) };
                                    let block_ns = t_blk0.elapsed().as_nanos() as u64;
                                    if pr < 0 {
                                        if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted { continue; }
                                        break;
                                    }
                                    if pr == 0 {
                                        if coalesce_us > 0 {
                                            let mut d = devs.lock().unwrap_or_else(|e| e.into_inner());
                                            if let Some(br) = d.pci.as_mut() {
                                                for slot in br.slots.iter_mut() {
                                                    let id = slot.dev_obj.device_id();
                                                    if id != 0x1041 && id != 0x1000 { continue; }
                                                    slot.dev_obj.flush_due_tx_irq();
                                                    break;
                                                }
                                            }
                                            d.drain_pci_msi(&ctx);
                                        }
                                        continue;
                                    }
                                    n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, 8) };
                                    if n < 0 {
                                        if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted { continue; }
                                        break;
                                    }
                                    // QEMU adjust_polling_time after a blocking wait: block_ns is
                                    // the whole iteration (poll window + wait). Shrink to 0 when
                                    // it exceeded poll_max_ns, grow when there is room, keep the
                                    // sweet spot when block_ns <= poll_ns.
                                    if poll_max_ns > 0 {
                                        let block_ns = iter_start.elapsed().as_nanos() as u64;
                                        if block_ns <= poll_ns {
                                            // sweet spot
                                        } else if block_ns > poll_max_ns {
                                            poll_ns = 0;
                                        } else if poll_ns < poll_max_ns {
                                            poll_ns = if poll_ns == 0 { 4_000 } else { (poll_ns * 2).min(poll_max_ns) };
                                        }
                                    }
                                    let _ = block_ns;
                                }
                            }
                            let t_wake = std::time::Instant::now();
                            if timing {
                                tt[1] += t_wake.duration_since(t_last).as_nanos() as u64;
                            }
                            while n > 0 {
                                n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, 8) };
                            }
                            let t_lock0 = std::time::Instant::now();
                            let mut d = devs.lock().unwrap_or_else(|e| e.into_inner());
                            let t_lock1 = std::time::Instant::now();
                            let mem = ctx.memory.clone();
                            if let Some(br) = d.pci.as_mut() {
                                for slot in br.slots.iter_mut() {
                                    let id = slot.dev_obj.device_id();
                                    if id != 0x1041 && id != 0x1000 {
                                        continue;
                                    }
                                    let view = crate::virtio_iommu::DmaView::Plain(mem.as_ref());
                                    slot.dev_obj.service_kick(q, &view);
                                    break;
                                }
                            }
                            let t_svc = std::time::Instant::now();
                            d.drain_pci_msi(&ctx);
                            let t_drain = std::time::Instant::now();
                            if timing {
                                tt[0] += 1;
                                tt[2] += t_lock1.duration_since(t_lock0).as_nanos() as u64;
                                tt[3] += t_svc.duration_since(t_lock1).as_nanos() as u64;
                                tt[4] += t_drain.duration_since(t_svc).as_nanos() as u64;
                                t_last = t_drain;
                                if tt[0] >= 200 {
                                    eprintln!("NET_TIMING kicks={} wait_ns={} lock_ns={} svc_ns={} drain_ns={}",
                                        tt[0], tt[1] / tt[0], tt[2] / tt[0], tt[3] / tt[0], tt[4] / tt[0]);
                                    tt = [0; 5];
                                }
                            }
                            drop(d);
                            // ADAPTIVE BUSY-POLL (qemu iothread-style): the guest's per-frame
                            // send->completion->next-kick round trip wakes this worker once per
                            // frame. Under nested KVM that wake (eventfd + futex + vCPU kick)
                            // costs ~10+ us, which is the whole net TX gap in CI (ehyp 150-900k
                            // vs qemu 1.5M pps; qemu's iothread spins while the queue is busy).
                            // Stay hot for a short window after each kick: poll(fd, 0) then
                            // poll(fd, SPIN_US) for a few rounds; if the queue stays quiet,
                            // fall back to the blocking poll(-1) above. The window is
                            // bounded so an idle NIC still sleeps (no 100% CPU spin).
                            // Default OFF: measured locally net TX 510k -> 193k with the
                            // busy-poll (it competes with the vCPU core and, with the drained
                            // flush, raises one IRQ per frame). Kept as an env knob to test in
                            // nested-KVM CI where wake latency dominates.
                            let spin_us = crate::envcfg::get("EHYP_NET_SPIN_US")
                                .and_then(|v| v.parse::<u64>().ok())
                                .unwrap_or(0);
                            if spin_us > 0 {
                                // True busy-poll: non-blocking read() until the next kick or the
                                // window expires. (poll(fd, timeout>0) would sleep in the kernel
                                // and pay the same wake latency we are trying to avoid.)
                                let deadline = std::time::Instant::now()
                                    + std::time::Duration::from_micros(spin_us);
                                loop {
                                    let n = unsafe {
                                        libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, 8)
                                    };
                                    if n > 0 { kick_ready = true; break; }
                                    if n < 0 {
                                        let e = std::io::Error::last_os_error();
                                        if e.kind() != std::io::ErrorKind::WouldBlock
                                            && e.kind() != std::io::ErrorKind::Interrupted
                                        {
                                            break;
                                        }
                                    }
                                    if std::time::Instant::now() >= deadline { break; }
                                    std::hint::spin_loop();
                                }
                            }
                        }
                    })
                    .ok();
            }
        }
}
        #[cfg(unix)] {
        // = VHOST-USER MMIO KICK I/OEVENTFDS ===================================================
        // A vhost-user front-end on virtio-mmio exposes its per-queue kick eventfds; register them
        // at QUEUE_NOTIFY (+0x50) with datamatch = queue index so a guest notify signals the
        // backend directly (no vmexit, no reactor round-trip).
        {
            let mut todo: Vec<(u64, u32, crate::RawFd)> = Vec::new();
            {
                let d = self.devices.lock().unwrap_or_else(|e| e.into_inner());
                for (base, dev) in d.virtio.iter() {
                    for (q, fd) in dev.kick_fds() {
                        todo.push((*base + 0x50, q, fd));
                    }
                }
            }
            let mut registered: Vec<((u8, u8, u64, u32), crate::sys::EventFd)> = Vec::new();
            for (addr, q, fd) in todo {
                // SAFETY: fd is a live eventfd owned by the front-end device.
                let dup = unsafe { libc::dup(fd) };
                if dup < 0 {
                    continue;
                }
                // SAFETY: dup is a fresh owned fd; EventFd takes ownership.
                let Ok(efd) = crate::sys::event_from_raw(dup) else { continue; };
                if self
                    .vm
                    .register_ioevent(efd.as_raw_fd(), crate::hv::IoEventAddr::Mmio(addr), q as u32, 2)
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
}
        // Snapshot v3: publish the host-side context (VM fd for in-kernel irqchip/PIT, the control
        // context with AP vCPU fds, the shared device set and guest RAM) so the paused loop's
        // `snapshot::service` can capture/restore every vCPU and device, not just the BSP registers.
        crate::snapshot::install_host_ctx(&self.ctl, crate::snapshot::HostCtx {
            vm: self.vm.clone(),
            ctl: self.ctl.clone(),
            devices: Some(self.devices.clone()),
            memory: Some(self.memory.clone()),
        });
        self.spawn_ap_vcpus(&cpuid, host_is_intel);
        // = INPUT WAKE PATH =========================================================================
        // The vCPU parks in the guest run on HLT when the guest is idle. Producers (VNC input, tap
        // RX, serial RX, device workers) call `notify_wake()`; a reactor thread blocks on the wake
        // event and kicks the BSP out of the run so the loop drains the queues and injects IRQs.
        // Unix: eventfd + tokio AsyncFd + SIGUSR1 (interrupts KVM_RUN). Windows: Win32 events +
        // WHvCancelRunVirtualProcessor (the backend kick callback installed by the vCPU's
        // set_control), with a plain blocking wait thread in place of AsyncFd.
        {
            #[cfg(unix)]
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
            }
            #[cfg(not(unix))]
            {
                // Windows: no signals; the backend kick callback cancels the run.
                let tid = crate::sys::current_thread_id();
                self.ctl.bsp_tid.store(tid, std::sync::atomic::Ordering::Relaxed);
            }
            if let Ok(wake_ev) = crate::sys::EventFd::new(crate::sys::EFD_NONBLOCK) {
                let wake_raw = wake_ev.as_raw_fd();
                let _ = self.ctl.wake_fd.set(wake_ev);
                // Virtio-blk async completion fd (io_uring on Unix; none on Windows).
                let blk_fd = {
                    let mut d = self.devices.lock().unwrap_or_else(|e| e.into_inner());
                    d.virtio_find_mut(2).and_then(|b| {
                        b.init_async();
                        b.wake_fd()
                    })
                };
                let ctl_reactor = self.ctl.clone();
                // Future-based device-completion signal: host producer threads signal this
                // EventSignal from notify_wake(); the reactor awaits it alongside the wake event.
                let host_work_sig = ctl_reactor.host_work_signal();
                // vhost-user completion (call) eventfds (Unix only).
                let call_watches = {
                    let d = self.devices.lock().unwrap_or_else(|e| e.into_inner());
                    d.completion_watch_fds()
                };
                // Future-based completion signals of dedicated async workers (virtio-blk io_uring):
                // the reactor awaits these alongside the eventfds so a worker completion wakes the
                // parked vCPU through the same select! path (P1-3).
                #[cfg(unix)]
                let blk_signals: Vec<crate::defer::EventSignal> = {
                    let d = self.devices.lock().unwrap_or_else(|e| e.into_inner());
                    let mut v: Vec<crate::defer::EventSignal> = d.virtio.iter()
                        .filter_map(|(_, dev)| dev.completion_signal()).collect();
                    if let Some(br) = d.pci.as_ref() {
                        for sl in br.slots.iter() {
                            if let Some(sig) = sl.dev_obj.completion_signal() { v.push(sig); }
                        }
                    }
                    v
                };
                std::thread::Builder::new()
                    .name("easy-hypervisor-reactor".into())
                    .spawn(move || {
                        #[cfg(unix)]
                        {
                            let rt = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
                                Ok(r) => r,
                                Err(_) => return,
                            };
                            let handle = rt.handle().clone();
                            for (q, fd, pending, direct) in call_watches {
                                let dup = unsafe { libc::dup(fd) };
                                if dup < 0 {
                                    continue;
                                }
                                let file = unsafe { <std::fs::File as std::os::unix::io::FromRawFd>::from_raw_fd(dup) };
                                let ctl_wake = ctl_reactor.clone();
                                handle.spawn(async move {
                                    use std::os::unix::io::AsRawFd;
                                    use tokio::io::unix::AsyncFd;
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
                                        let n = unsafe {
                                            libc::read(
                                                afd.get_ref().as_raw_fd(),
                                                buf.as_mut_ptr() as *mut libc::c_void,
                                                8,
                                            )
                                        };
                                        if n == 8 {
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
                                let wfile = unsafe { <std::fs::File as std::os::unix::io::FromRawFd>::from_raw_fd(wake_raw) };
                                let wafd = match unsafe { AsyncFd::register(wfile) } { Ok(a) => a, Err(_) => return };
                                let host_sig = host_work_sig;
                                let bafd = blk_fd.and_then(|fd| {
                                    let f = unsafe { <std::fs::File as std::os::unix::io::FromRawFd>::from_raw_fd(fd) };
                                    unsafe { AsyncFd::register(f) }.ok()
                                });
                                loop {
                                    // Await the wake eventfd, the optional io_uring wake fd, the
                                    // generic host-work signal, and every async-worker completion
                                    // future (virtio-blk io_uring). Any of them wakes the vCPU.
                                    let blk_any = blk_any_signal(&blk_signals);
                                    tokio::pin!(blk_any);
                                    if let Some(b) = &bafd {
                                        tokio::select! {
                                            r = wafd.readable() => { let _ = r.map(|mut g| g.clear_ready()); }
                                            r = b.readable() => { let _ = r.map(|mut g| g.clear_ready()); }
                                            _ = host_sig.wait_once() => { host_sig.take_pending(); }
                                            _ = &mut blk_any => { for s in &blk_signals { s.take_pending(); } }
                                        }
                                    } else {
                                        tokio::select! {
                                            r = wafd.readable() => { let _ = r.map(|mut g| g.clear_ready()); }
                                            _ = host_sig.wait_once() => { host_sig.take_pending(); }
                                            _ = &mut blk_any => { for s in &blk_signals { s.take_pending(); } }
                                        }
                                    }
                                    ctl_reactor.kick_bsp();
                                }
                            });
                        }
                        #[cfg(not(unix))]
                        {
                            // Windows: block on the wake event with a bounded timeout; kick the BSP
                            // when it fires. A timeout bounds the worst-case wait for a coalesced
                            // event to a few milliseconds (no AsyncFd / no poll reactor here).
                            let _ = (blk_fd, host_work_sig, call_watches);
                            loop {
                                let fired = crate::sys::wait_event_timeout(
                                    wake_raw,
                                    std::time::Duration::from_millis(10),
                                );
                                if fired {
                                    ctl_reactor.kick_bsp();
                                } else if ctl_reactor.is_shutdown() || ctl_reactor.vm_stop.load(std::sync::atomic::Ordering::SeqCst) {
                                    // Keep sleeping cheaply when idle; the timeout also lets a
                                    // shutdown propagate promptly.
                                    std::thread::sleep(std::time::Duration::from_millis(5));
                                }
                            }
                        }
                    })
                    .ok();
                let _ = &self.devices;
            }
        }
        // No periodic vCPU kick: qemu leaves each vCPU blocked in KVM_RUN and wakes it only on
        // real events (injectable interrupt, device completion, pause/reset/debug).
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
        let mut bsp_hv = vcpu;
        // Optional GDB stub (`debug-gdbstub`): EASY_HYPERVISOR_GDB=<addr> binds an RSP listener so
        // gdb/WinDbg can attach and read guest registers/memory. No-op when the feature is absent.
        #[cfg(feature = "debug-gdbstub")]
        if let Some(gaddr) = self.gdb_addr.clone() {
            let c = self.ctl.clone();
            if let Some(local) = crate::gdbstub::spawn(&gaddr, Some(std::sync::Arc::new(move || c.wake_bsp()))) {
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
        // Diagnostic env switches were read INSIDE the per-exit `before_run` closure. `envcfg::get`
        // takes a global Mutex and clones the String, and `envcfg::flag` borrows the thread-local
        // flag table, so every vCPU exit paid for 7 lookups even with every diagnostic off. Hoist
        // them once here; the closure then does a handful of already-resident Option/bool checks
        // (and skips the whole diagnostic block when none is configured).
        let dbg_hwbp_spec = crate::envcfg::get("EHYP_HWBP");
        let dbg_hwbp_stack = crate::envcfg::flag("EHYP_HWBP_STACK");
        let dbg_singlestep_spec = crate::envcfg::get("EHYP_SINGLESTEP");
        let dbg_singlestep_blockirq = crate::envcfg::flag("EHYP_SINGLESTEP_BLOCKIRQ");
        let dbg_rip_ring = crate::envcfg::flag("EHYP_RIP_RING");
        let dbg_rip_ring_every = crate::envcfg::get("EHYP_RIP_RING_EVERY")
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0);
        let dbg_dump_lapic = crate::envcfg::flag("EHYP_DUMP_LAPIC");
        let dbg_rip_sample = crate::envcfg::flag("EHYP_RIP_SAMPLE");
        let dbg_any = dbg_hwbp_spec.is_some()
            || dbg_singlestep_spec.is_some()
            || dbg_rip_ring
            || dbg_dump_lapic
            || dbg_rip_sample;
        let dbg_memory = self.memory.clone();
        let _ = crate::exec::block_on(crate::vp::run_vp_async_borrowed(
            bsp_hv.as_mut(),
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
                if dbg_any {
                if let Some(spec) = dbg_hwbp_spec.as_deref() {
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
                            let _ = v.set_debug(1, addr, false);
                            eprintln!("HWBP armed at {:#x}", addr);
                        } else if let Ok(r) = v.get_regs() {
                            if stepping && r.rip != addr {
                                // instruction completed: re-arm the breakpoint
                                HW_STEPPING.store(false, Ordering::Relaxed);
                                let _ = v.set_debug(1, addr, false);
                            } else if !stepping && r.rip == addr {
                                let n = HW_COUNT.fetch_add(1, Ordering::Relaxed);
                                if n < 64 {
                                    eprintln!(
                                        "HWBP hit#{} rip={:#x} rsi={:#x} rdx={:#x} rcx={:#x} rdi={:#x} r8={:#x} rsp={:#x} rbp={:#x} rbx={:#x} r12={:#x} r13={:#x} r14={:#x} r15={:#x} rax={:#x}",
                                        n, r.rip, r.rsi, r.rdx, r.rcx, r.rdi, r.r8, r.rsp,
                                        r.rbp, r.rbx, r.r12, r.r13, r.r14, r.r15, r.rax
                                    );
                                    if dbg_hwbp_stack {
                                        let cr3 = v.get_sregs().map(|x| x.cr3).unwrap_or(0);
                                        let mut stack = String::new();
                                        for i in 0..8u64 {
                                            let va = r.rsp.wrapping_add(i * 8);
                                            let pa = if cr3 == 0 {
                                                Some(va)
                                            } else {
                                                virt_to_phys(&dbg_memory, cr3, va)
                                                    .or_else(|| virt_to_phys32(&dbg_memory, cr3, va))
                                            };
                                            let val = pa.and_then(|p| {
                                                let mut b = [0u8; 8];
                                                dbg_memory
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
                                let _ = v.set_debug(2, 0, false);
                            }
                        }
                    }
                }
                if let Some(spec) = dbg_singlestep_spec.as_deref() {
                    let (lo, hi) = match spec.split_once('-') {
                        Some((a, b)) => (
                            u64::from_str_radix(a.trim().trim_start_matches("0x"), 16).unwrap_or(0),
                            u64::from_str_radix(b.trim().trim_start_matches("0x"), 16).unwrap_or(0),
                        ),
                        None => (0, 0),
                    };
                    if lo != 0 && hi > lo {
                        if let Ok(r) = v.get_regs() {
                            static ARMED: std::sync::atomic::AtomicBool =
                                std::sync::atomic::AtomicBool::new(false);
                            let armed_now = ARMED.load(std::sync::atomic::Ordering::Relaxed);
                            if r.rip >= lo && r.rip < hi && !armed_now {
                                if !ARMED.swap(true, std::sync::atomic::Ordering::Relaxed) {
                                    match v.set_debug(2, 0, dbg_singlestep_blockirq) {
                                        Ok(()) => eprintln!("SINGLESTEP armed at rip={:#x}", r.rip),
                                        Err(e) => eprintln!("SINGLESTEP set_debug failed: {e}"),
                                    }
                                }
                            }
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
                                    let cr3 = v.get_sregs().map(|s| s.cr3).unwrap_or(0);
                                    q.push_back((r.rip, r.rsp, r.rflags, r.rcx, r.rax, cr3, r.rbp, r.r8, r.rsi));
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
                                        let _ = v.set_debug(0, 0, false);
                                    }
                                }
                            }
                        }
                    }
                }
                if dbg_rip_ring {
                    if let Ok(r) = v.get_regs() {
                        let sg = v.get_sregs().ok();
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
                            let every: u64 = dbg_rip_ring_every;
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
                } // if dbg_any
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
                    {
                        let mut handle = v.state_handle();
                        match handle.as_mut() {
                            Some(h) => snapshot::service(h.as_mut(), &bsp_ctl),
                            None => {}
                        }
                    }
                    // A restore may have queued frames (RST for restored TCP connections). Pump them
                    // and raise their IRQ now, while still paused, so the guest sees them right after
                    // resume instead of waiting for its next exit.
                    {
                        let mut d = pause_devices.lock().unwrap_or_else(|e| e.into_inner());
                        d.drive_irq_lines(&pause_ctx);
                    }
                    if crate::gdbstub::GDB_ACTIVE.load(std::sync::atomic::Ordering::SeqCst) {
                        if let Some(mut h) = v.state_handle() { crate::gdbstub::service(h.as_mut(), &gdb_mem); }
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
                    if let Some(mut h) = v.state_handle() {
                        snapshot::service(h.as_mut(), &bsp_ctl);
                    }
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
                        crate::hv::Exit::Io(crate::hv::IoAccess::MmioWrite { .. }) => {
                            if crate::envcfg::flag("EHYP_MMIO_HOT") {
                                if let crate::hv::Exit::Io(crate::hv::IoAccess::MmioWrite { addr, .. }) = ex {
                                    static HW: std::sync::OnceLock<std::sync::Mutex<std::collections::HashMap<u64, u64>>> = std::sync::OnceLock::new();
                                    static LW: std::sync::OnceLock<std::sync::Mutex<std::time::Instant>> = std::sync::OnceLock::new();
                                    let h = HW.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()));
                                    if let Ok(mut g) = h.lock() {
                                        *g.entry(*addr).or_insert(0) += 1;
                                        let l = LW.get_or_init(|| std::sync::Mutex::new(std::time::Instant::now()));
                                        if let Ok(mut lg) = l.lock() {
                                            if lg.elapsed().as_secs() >= 4 {
                                                let mut t: Vec<(u64, u64)> = g.drain().collect();
                                                t.sort_by(|a, b| b.1.cmp(&a.1));
                                                t.truncate(6);
                                                tracing::warn!(wpages = ?t.iter().map(|(p, n)| (format!("{:#x}", p), n)).collect::<Vec<_>>(), "MMIO_W_HOT");
                                                *lg = std::time::Instant::now();
                                            }
                                        }
                                    }
                                }
                            }
                            3
                        }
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

#[cfg(test)]
mod reactor_signal_tests {
    use super::blk_any_signal;
    use crate::defer::EventSignal;
    use std::future::Future;
    use std::task::{Context, Poll};

    #[test]
    fn any_signal_resolves_when_any_signal_fires() {
        let a = EventSignal::new();
        let b = EventSignal::new();
        let sigs = vec![a.clone(), b.clone()];
        let b2 = b.clone();
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(20));
            b2.signal();
        });
        crate::exec::block_on(blk_any_signal(&sigs));
        assert!(b.poll_ready(), "the signalled completion is observed");
        assert!(!a.poll_ready(), "other signals stay untouched");
    }

    #[test]
    fn empty_signal_set_stays_pending() {
        let noop = std::task::Waker::noop();
        let mut cx = Context::from_waker(&noop);
        let mut fut = std::pin::pin!(blk_any_signal(&[]));
        assert_eq!(fut.as_mut().poll(&mut cx), Poll::Pending);
    }

    #[test]
    fn already_pending_signal_resolves_immediately() {
        let s = EventSignal::new();
        s.signal();
        let sigs = vec![s.clone()];
        // One poll must complete without any waker firing.
        let noop = std::task::Waker::noop();
        let mut cx = Context::from_waker(&noop);
        let mut fut = std::pin::pin!(blk_any_signal(&sigs));
        assert_eq!(fut.as_mut().poll(&mut cx), Poll::Ready(()));
    }
}
