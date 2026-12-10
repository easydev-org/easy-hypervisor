//! BSP run loop (MicroVm::run), split out of lib.rs.

#![allow(unused_imports)]
use crate::*;

impl MicroVm {
    pub fn run(&mut self) -> Result<(), VmmError> {
        SHUTDOWN.store(false, std::sync::atomic::Ordering::SeqCst);
        VM_STOP.store(false, std::sync::atomic::Ordering::SeqCst);
        BSP_ENTERED_GUEST.store(false, std::sync::atomic::Ordering::SeqCst);
        {
            use std::os::unix::io::AsRawFd;
        }
        let mut vcpu = self.vm.create_vcpu(0)?;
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
        const KVM_CPUID_SIGNATURE: u32 = 0x4000_0000;
        const KVM_CPUID_FEATURES: u32 = 0x4000_0001;
        let entries = cpuid.as_mut_slice();
        // Always present the hypervisor bit (leaf1 ECX bit31); KVM's supported cpuid already sets it
        // for -cpu host, but be explicit so kvm-clock never silently disables.
        for e in entries.iter_mut() {
            if e.function == 1 && e.index == 0 {
                e.ecx |= 1 << 31;
            }
        }
        // DIAG: EASYEMU_HOST_CPU skips the forced Skylake model and passes the host-supported CPUID
        // straight through (qemu `-cpu host` equivalent), to A/B whether the forced model breaks the
        // guest. Only the hypervisor bit is kept (set above).
        if std::env::var_os("EASYEMU_HOST_CPU").is_none() {
            cpumodel::apply_cpu_model_n(
                entries,
                TSC_DEADLINE_OK.load(std::sync::atomic::Ordering::Relaxed),
                0,
                self.vcpus as u32,
                tsc_khz.unwrap_or(0),
            );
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
            if std::env::var_os("EASYEMU_NO_TSCLEAF").is_none() {
            let mut v: Vec<kvm_bindings::kvm_cpuid_entry2> = cpuid.as_slice().to_vec();
            cpumodel::add_tsc_timing_leaf(&mut v, khz);
            if let Ok(mut cpuid2) = kvm_bindings::CpuId::new(v.len()) {
                for (slot, ent) in cpuid2.as_mut_slice().iter_mut().zip(v.iter()) {
                    *slot = *ent;
                }
                cpuid = cpuid2;
            }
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
            if host_is_intel {
                set_msr(&vcpu, 0xFE, 0x508);              // MTRRcap (read-only, Intel)
                set_msr(&vcpu, 0x8b, 0xd00042100000000);  // IA32_BIOS_SIGN_ID (Intel)
                set_msr(&vcpu, 0x10a, 0xc02a0eb);         // IA32_ARCH_CAPABILITIES (Intel-only)
                set_msr(&vcpu, 0x345, 0x2000);            // PERF_CTL (Intel)
            }
            tracing::info!(host_is_intel, "boot MSRs applied (per-entry)");
        }
        // qemu additionally round-trips EVERY supported MSR (GET+SET of all ~135). Cloud Hypervisor
        // does NOT — it sets only boot_msr_entries. The full round-trip reads each MSR then writes it
        // back (including IA32_TSC = the live host value), which can perturb the TSC-deadline priming.
        // Default OFF (CH parity); opt in with EASYEMU_MSR_RT.
        if dbg_env("EASYEMU_MSR_RT") {
            use kvm_bindings::{kvm_msr_entry, Msrs};
            if let Ok(list) = self._kvm.get_msr_index_list() {
                let n = list.as_slice().len();
                if n > 0 {
                    if let Ok(mut msrs) = Msrs::new(n) {
                        for (slot, idx) in
                            msrs.as_mut_slice().iter_mut().zip(list.as_slice().iter())
                        {
                            *slot = kvm_msr_entry {
                                index: *idx,
                                reserved: 0,
                                data: 0,
                            };
                        }
                        let got = vcpu.get_msrs(&mut msrs).unwrap_or(0);
                        if got > 0 {
                            let _ = vcpu.set_msrs(&msrs);
                        }
                        tracing::info!(n, got, "MSR round-trip (qemu parity)");
                    }
                }
            }
        }
        match self.kernel_format {
            KernelFormat::BzImage => self.setup_long_mode(&vcpu, self.entry_rip)?,
            KernelFormat::Pvh => self.setup_pvh_boot(&vcpu, self.entry_rip, false)?,
            KernelFormat::Multiboot => self.setup_pvh_boot(&vcpu, self.entry_rip, true)?,
            KernelFormat::Uefi => self.setup_uefi_reset(&vcpu)?,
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
                if !dbg_env("EASYEMU_NO_LVT_FORCE") {
                    let l0 = get(&lapic, 0x350) & !0x700 | (0x7 << 8);
                    let l1 = get(&lapic, 0x360) & !0x700 | (0x4 << 8);
                    set(&mut lapic, 0x350, l0);
                    set(&mut lapic, 0x360, l1);
                }
                let _ = vcpu.set_lapic(&lapic);
            }
            // split-irqchip + qemu parity: qemu issues KVM_SET_VAPIC_ADDR on each vCPU (strace #38),
            // we never did. With split-irqchip KVM keeps an in-kernel LAPIC; wiring a vAPIC page is
            // what qemu (and CH) do. Give it a scratch page in the low reserved area. Gated so we can
            // A/B it. KVM_SET_VAPIC_ADDR = _IO(KVMIO, 0x93) = 0xae93; arg is a u64 guest-physical addr.
            if self.split_irqchip && dbg_env("EASYEMU_VAPIC") {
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
                if let (Some(tickfd), Some(cpath)) = (mk(0), self.serial_path_for_tick.clone()) {
                    std::thread::spawn(move || {
                        if !uefi_tick {
                            loop {
                                if let Ok(t) = std::fs::read_to_string(&cpath) {
                                    if t.contains("Coldplug") || t.contains("Reached target") {
                                        break;
                                    }
                                }
                                std::thread::sleep(std::time::Duration::from_millis(50));
                            }
                        }
                        let _ = &cpath;
                        loop {
                            let _ = tickfd.write(1);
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
                if d.net.is_some() && net_gsi < 24 {
                    if let Some(vfd) = mk(net_gsi) {
                        d.net_irqfd = Some(vfd);
                    }
                }
                if d.gpu.is_some() && gpu_gsi < 24 {
                    if let Some(vfd) = mk(gpu_gsi) {
                        d.gpu_irqfd = Some(vfd);
                    }
                }
                if d.pci.is_some() {
                    if let Some(vfd) = mk(PCI_BLK_GSI) {
                        d.pci_irqfd = Some(vfd);
                    }
                }
            }
        }
        // = HOST PIT TICK THREAD (split-irqchip only) ==================================
        // Under split there is no in-kernel PIT, so our userspace i8254 must be advanced from THIS
        // thread on wall-clock time. The run loop also advances it on every vCPU exit, but a guest
        // that fully idles (HLT) waiting for IRQ0 produces no exits, so without an independent ticker
        // the PIT never fires and the halted vCPU sleeps forever. Linux avoids this via the in-kernel
        // LAPIC TSC-deadline timer; FreeBSD picks the i8254 (attimer0, quality 100) and stalls at the
        // init/rc handoff without this thread. It only touches Devices under the shared mutex, so it
        // is safe alongside the run loop and AP threads.
        if self.split_irqchip {
            let devs_tick = self.devices.clone();
            let ctx_tick = self.ctx.clone();
            std::thread::spawn(move || loop {
                if SHUTDOWN.load(std::sync::atomic::Ordering::SeqCst)
                    || VM_STOP.load(std::sync::atomic::Ordering::SeqCst)
                {
                    break;
                }
                {
                    let mut d = devs_tick.lock().unwrap_or_else(|e| e.into_inner());
                    d.advance_pit(&ctx_tick);
                }
                // ~1 ms cadence: the PIT itself decides when a programmed count elapses; sampling at
                // 1 kHz keeps IRQ0 edge timing accurate to within a tick without busy-spinning.
                std::thread::sleep(std::time::Duration::from_micros(800));
            });
        }
        if std::env::var_os("EASYEMU_BLK_WORKER").is_some() {
            let mut d = self.devices.lock().unwrap_or_else(|e| e.into_inner());
            let fds = d.blk.as_ref().and_then(|b| b.worker_fds());
            if let Some((fd_buf, fd_dir)) = fds {
                use std::os::unix::io::AsRawFd;
                use vmm_sys_util::eventfd::EventFd;
                let shared = std::sync::Arc::new(crate::virtio_blk_worker::Shared {
                    geom: std::sync::Mutex::new(Default::default()),
                    irq_req: std::sync::atomic::AtomicBool::new(false),
                });
                if let Ok(notify) = EventFd::new(libc::EFD_NONBLOCK) {
                    let addr = VIRTIO_MMIO_ADDR + 0x50;
                    if self.vm.register_ioevent(&notify, &kvm_ioctls::IoEventAddress::Mmio(addr), 0u32).is_ok() {
                        match crate::virtio_blk_worker::spawn(self.memory.clone(), fd_buf, fd_dir, notify.as_raw_fd(), shared.clone()) {
                            Ok(w) => {
                                if let Some(b) = d.blk.as_mut() { b.install_worker(w); }
                                tracing::info!(addr = format!("{:#x}", addr), gsi = self.virtio_irq_base, "virtio-blk worker active");
                                std::mem::forget(notify);
                            }
                            Err(e) => tracing::warn!(err = %e, "blk worker spawn failed"),
                        }
                    } else { tracing::warn!("blk ioeventfd(datamatch=0) register failed"); }
                }
            }
        }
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
                sa.sa_sigaction = sigusr1_noop as usize;
                sa.sa_flags = 0; // no SA_RESTART: we WANT KVM_RUN to return EINTR
                libc::sigemptyset(&mut sa.sa_mask);
                libc::sigaction(libc::SIGUSR1, &sa, std::ptr::null_mut());
            }
            // SAFETY: pthread_self() takes no arguments and cannot fail.
            let bsp_tid = unsafe { libc::pthread_self() } as u64;
            BSP_TID.store(bsp_tid, std::sync::atomic::Ordering::Relaxed);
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
                let _ = WAKE_FD.set(efd);
                // SAFETY: epoll_create1 takes only a flags word and returns a new fd (or -1).
                let ep = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
                if ep >= 0 {
                    let mut ev = libc::epoll_event {
                        events: libc::EPOLLIN as u32,
                        u64: efd as u64,
                    };
                    // SAFETY: registering `efd` on the epoll fd; `ev` is a valid event on the stack.
                    unsafe {
                        libc::epoll_ctl(ep, libc::EPOLL_CTL_ADD, efd, &mut ev);
                    }
                    // Register the virtio-blk io_uring COMPLETION eventfd too: a finished read/write
                    // wakes this thread so it kicks the vCPU out of KVM_RUN and `poll()` posts the used
                    // entry + IRQ. Without this an I/O-bound guest parked in HLT would wait for its
                    // timer tick instead of waking the instant its I/O completed.
                    let blk_fd = {
                        let mut d = self.devices.lock().unwrap_or_else(|e| e.into_inner());
                        d.blk.as_mut().and_then(|b| {
                            b.init_async();
                            b.wake_fd()
                        })
                    };
                    if let Some(bfd) = blk_fd {
                        let mut bev = libc::epoll_event {
                            events: libc::EPOLLIN as u32,
                            u64: bfd as u64,
                        };
                        // SAFETY: registering the blk completion eventfd on the same epoll fd.
                        unsafe {
                            libc::epoll_ctl(ep, libc::EPOLL_CTL_ADD, bfd, &mut bev);
                        }
                    }
                    std::thread::spawn(move || {
                        let mut events = [libc::epoll_event { events: 0, u64: 0 }; 8];
                        loop {
                            // Block indefinitely until a producer notifies; no CPU while idle.
                            // SAFETY: `events` is an 8-element array on the stack; epoll_wait writes at
                            // most that many events and blocks for -1 ms (forever).
                            let n = unsafe { libc::epoll_wait(ep, events.as_mut_ptr(), 8, -1) };
                            if n <= 0 {
                                continue;
                            }
                            // Drain EVERY fd that fired (wake eventfd and/or blk completion eventfd).
                            // Eventfds are level-triggered on epoll, so a retained counter keeps firing:
                            // read each one back to zero.
                            for evf in events.iter().take(n as usize) {
                                let fd = evf.u64 as libc::c_int;
                                let mut buf = [0u8; 8];
                                // SAFETY: `buf` is 8 bytes and `fd` is a registered eventfd.
                                unsafe {
                                    libc::read(fd, buf.as_mut_ptr() as *mut _, 8);
                                }
                            }
                            let t = BSP_TID.load(std::sync::atomic::Ordering::Relaxed);
                            if t != 0 {
                                // SAFETY: `t` is a pthread_t from BSP_TID (pthread_self); pthread_kill only signals it.
                                unsafe {
                                    libc::pthread_kill(t as libc::pthread_t, libc::SIGUSR1);
                                }
                            }
                        }
                    });
                }
            }
            // Keep the input queue handle alive for the VNC path (VNC calls `notify_wake` after pushing;
            // we also expose the queue itself). No polling thread — the epoll thread above handles wake.
            let _ = &self.devices;
        }
        // = HOST TIMER THREAD (qemu/CH-parity): a dedicated thread delivers the guest's LAPIC-timer
        // interrupt to an idle (HLT) vCPU. WHY A THREAD: when the guest goes tickless the vCPU parks
        // inside KVM_RUN (kvm_vcpu_block) and the run loop does NOT iterate, so injecting from the loop
        // never happens. qemu/CH deliver timer IRQs from their host event-loop thread instead. We dup
        // the VM fd and, ~1kHz, KVM_SIGNAL_MSI the guest's own LVT-timer vector (read from LAPIC 0x320
        // by the run loop into BSP_TIMER_VEC) to the BSP LAPIC — KVM posts it to the IRR and kicks the
        // vCPU awake. This is the split-mode timer source; harmless in full mode (the in-kernel PIT
        // also ticks; the guest ignores the extra vector since it re-arms its own timer).
        {
            use std::os::unix::io::AsRawFd;
            let split_mode = self.split_irqchip;
            let vm_fd = self.vm.as_raw_fd();
            // SAFETY: dup of a valid fd; the copy is independently owned by the timer thread.
            let dup_fd = unsafe { libc::dup(vm_fd) };
            if dup_fd >= 0 {
                // EASYEMU_TIMER_TICK (microseconds): how often the host thread wakes a PARKED vCPU so
                // the run loop iterates and advances the userspace 8254 PIT (advance_pit -> IRQ0/GSI2).
                // WHY THIS MATTERS FOR OVMF: OVMF's DXE timer events (used by the boot manager's
                // WaitForEvent / systemd-boot's auto-select) advance on the 8254 IRQ0. Our PIT is a
                // USERSPACE model advanced in the run loop; when the guest HLTs waiting for that very
                // timer, the loop never iterates and the PIT never ticks -> the timer event never fires
                // -> the boot manager hangs (0 disk reads, vCPU parked). Default to a 1 kHz KICK (wake
                // only; the loop injects the real GSI2) in split mode so a parked firmware vCPU is driven.
                let mut us: u64 = std::env::var("EASYEMU_TIMER_TICK")
                    .ok()
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(0);
                if us == 0 && split_mode {
                    us = 1000; // 1 kHz default kick in split mode (userspace PIT needs host-time advance)
                }
                if us > 0 {
                    std::thread::spawn(move || {
                        const KVM_SIGNAL_MSI: libc::c_ulong = 0x4020_aea5; // _IOW(0xAE, 0xa5, struct kvm_msi[32])
                        loop {
                            std::thread::sleep(std::time::Duration::from_micros(us));
                            // Kick the BSP out of KVM_RUN so the run loop iterates and PUBLISHES the
                            // guest's current LVT vector (BSP_TIMER_VEC). Without an iteration the loop
                            // is parked and we never learn the vector. This kick is the equivalent of
                            // qemu's host-loop wakeup; the real interrupt is the SIGNAL_MSI below.
                            let bt = BSP_TID.load(std::sync::atomic::Ordering::Relaxed);
                            // SAFETY: bt came from BSP_TID (a pthread_self); pthread_kill only signals it.
                            if bt != 0 {
                                // SAFETY: bt came from BSP_TID (a pthread_self); pthread_kill only signals it.
                                unsafe {
                                    libc::pthread_kill(bt as libc::pthread_t, libc::SIGUSR1);
                                }
                            }
                            // Default: KICK ONLY (wake the vCPU); the run loop's advance_pit then
                            // injects the real 8254 IRQ0 via IOAPIC0 GSI2. Injecting a synthetic guest
                            // LVT vector here is unsafe (it does not update LAPIC timer state). Opt
                            // INTO the synthetic injection only with EASYEMU_TICK_MSI.
                            if std::env::var_os("EASYEMU_TICK_MSI").is_none() {
                                continue;
                            }
                            let vec = BSP_TIMER_VEC.load(std::sync::atomic::Ordering::Relaxed);
                            if vec < 0x20 {
                                continue;
                            }
                            // struct kvm_msi { __u32 address_lo, address_hi, data, flags, devid; __u8 pad[12]; }
                            // = 4*5 + 12 = 32 bytes.
                            #[repr(C)]
                            struct Msi {
                                alo: u32,
                                ahi: u32,
                                data: u32,
                                flags: u32,
                                devid: u32,
                                pad: [u8; 12],
                            }
                            let msi = Msi {
                                alo: 0xFEE0_0000,
                                ahi: 0,
                                data: vec as u32,
                                flags: 0,
                                devid: 0,
                                pad: [0; 12],
                            };
                            // SAFETY: dup_fd is a valid vm fd owned by this thread; KVM_SIGNAL_MSI reads the struct.
                            let rc = unsafe {
                                libc::ioctl(dup_fd, KVM_SIGNAL_MSI as _, &msi as *const Msi)
                            };
                            static LOGGED: std::sync::atomic::AtomicBool =
                                std::sync::atomic::AtomicBool::new(false);
                            if !LOGGED.swap(true, std::sync::atomic::Ordering::Relaxed) {
                                tracing::warn!(
                                    vec = format!("{:#x}", vec),
                                    rc = rc,
                                    errno =
                                        std::io::Error::last_os_error().raw_os_error().unwrap_or(0),
                                    "SPLIT TIMER MSI inject"
                                );
                            }
                        }
                    });
                }
            }
        }
        BSP_ENTERED_GUEST.store(true, std::sync::atomic::Ordering::SeqCst);
        // EXIT PROFILE is a debug-only per-second exit-reason histogram (RUST_LOG=debug).
        let profile = tracing::enabled!(tracing::Level::DEBUG);
        let mut cnt = [0u64; 8];
        let mut last_report = std::time::Instant::now();
        let mut mpstate = String::new();
        loop {
            // = COOPERATIVE YIELD POINT (OpenVMM pattern) ==============================
            // At the top of every VP iteration the run loop offers a yield point, exactly like
            // OpenVMM's `run_vp` (`self.inner.needs_yield.maybe_yield().await;`). Today nothing
            // requests it except pause/stop, but it is the *cooperative* control edge that replaces
            // "kill a thread parked in KVM_RUN": a requester flips the flag and this loop returns
            // Pending once, so the executor can run other work (snapshot servicing, device tasks).
            // The existing SIGUSR1 wake still covers the case where the vCPU is parked *inside* KVM_RUN
            //; `maybe_yield` only fires between runs, and its Pending/self-wake still lets pause and
            // stop take effect promptly when the loop is busy. `block_on` drives it to completion.
            exec::block_on(self.vp_yield.maybe_yield());
            // Drive the level-triggered virtio IRQ lines BEFORE entering the guest. Doing this at the
            // TOP of the iteration is essential: an MMIO ISR read acks the interrupt and marks the line
            // for deassert, but the MMIO arms `continue` straight back to vcpu.run(), skipping any
            // bottom-of-loop drive. With the drive only at the bottom, the still-high level INTx was
            // re-injected on the very next KVM_RUN before we ever dropped it -> an endless spurious
            // interrupt storm (~100k ISR reads, 99.9% isr=0, for a few hundred real notifications), and
            // guests crashed at random kernel addresses. Drive here so the deassert lands first.
            // Graceful stop: an external supervisor's SIGTERM/SIGINT set SHUTDOWN. Return Ok so the
            // MicroVm drops, running destructors (fds close, overlay flushes) — a clean stop, not a
            // SIGABRT that skips cleanup.
            if SHUTDOWN.load(std::sync::atomic::Ordering::SeqCst)
                || VM_STOP.load(std::sync::atomic::Ordering::SeqCst)
            {
                tracing::info!("stop requested; stopping VM cleanly");
                return Ok(());
            }
            // PAUSE: hold here (OUTSIDE KVM_RUN) so the full vCPU state is stable and readable. The
            // state setter for `PAUSED_BY` is written by pause_vm(); we simply spin-sleep until resumed.
            while PAUSED.load(std::sync::atomic::Ordering::SeqCst) {
                if SHUTDOWN.load(std::sync::atomic::Ordering::SeqCst) {
                    return Ok(());
                }
                // Service a pending snapshot op HERE: this thread owns `vcpu`, and we are outside
                // KVM_RUN, so its full state is stable for KVM_GET_*/SET_*.
                snapshot::service(&vcpu);
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            LAST_EXIT_MS.store(now_millis(), std::sync::atomic::Ordering::Relaxed);
            self.devices
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .drive_irq_lines(&self.ctx);
            // (No per-iteration get_lapic here: KVM_GET_LAPIC can mutate LAPIC state, and reading it
            // every loop iteration stole/clobbered the pending timer interrupt. The optional host
            // timer thread is disabled by default; split relies on the in-kernel LAPIC timer.)
            if tracing::enabled!(tracing::Level::DEBUG) {
                static SD: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
                let n = SD.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if n % 4000 == 0 {
                    if let (Ok(r), Ok(sr)) = (vcpu.get_regs(), vcpu.get_sregs()) {
                        tracing::info!(
                            n,
                            rip = format!("{:#x}", r.rip),
                            cr0 = format!("{:#x}", sr.cr0),
                            cr4 = format!("{:#x}", sr.cr4),
                            efer = format!("{:#x}", sr.efer),
                            rflags = format!("{:#x}", r.rflags),
                            "STATE"
                        );
                    }
                }
            }
            // OWNFREEZE probe: when EASYEMU_OWNFREEZE is set, every ~60000 loop exits print the BSP
            // RIP/CR0/CR4/EFER so we can see where firmware/loader code is stuck (e.g. OVMF Bm hang).
            // Publish the guest's current LAPIC LVT-timer vector into BSP_TIMER_VEC so the host
            // TIMER_TICK thread can re-inject it to wake a parked (HLT) idle vCPU. Needed because the
            // RIPBYTES: sample the BSP RIP + the raw instruction bytes at RIP (via page-table walk)
            // every ~200k iterations. Used to identify an unknown guest kernel spin (e.g. macOS XNU,
            // Windows ntoskrnl) by its machine code when no symbol table is available.
            if std::env::var_os("EASYEMU_TIMER_TICK").is_some() {
                if let Ok(l) = vcpu.get_lapic() {
                    let lvt = u32::from_le_bytes([
                        l.regs[0x320] as u8, l.regs[0x321] as u8, l.regs[0x322] as u8, l.regs[0x323] as u8,
                    ]);
                    let vec = (lvt & 0xff) as u8;
                    if vec >= 0x20 {
                        BSP_TIMER_VEC.store(vec, std::sync::atomic::Ordering::Relaxed);
                    }
                }
            }
            // DEADLINE-AWARE HOST TIMER INJECTION (EASYEMU_TSD_INJECT): bypass APICv's undelivered
            // virtual-APIC timer by injecting the guest's own LVT-timer vector via KVM_SIGNAL_MSI once
            // its TSC-deadline has actually elapsed. MEASURED: with APICv on, KVM accepts the timer
            // vector into the virtual-APIC IRR but never injects it to the guest. Only fires when the
            // deadline genuinely passed (tsc >= tscdl) and is still armed (tscdl != 0), once per arming.
            // LAPIC/TIMER SNAPSHOT (EASYEMU_LAPICLOG): dump the BSP LVT-timer / initial / current count
            // and TSC-deadline MSR every ~2000 iterations, to compare LAPIC timer programming between a
            // working boot (illumos) and a stalled one (FreeBSD: idle cpu0 waiting for a tick).
            let run_result = vcpu.run();
            if let Err(e) = &run_result {
                if e.errno() == libc::EINTR {
                    continue;
                }
            }
            let ex = run_result?;
            let is_internal_err = matches!(&ex, VcpuExit::InternalError);
            // Always-on exit accounting (one relaxed atomic bump; negligible on the exit path).
            metrics::global().record_exit(match &ex {
                VcpuExit::IoIn(..) => metrics::ExitKind::IoIn,
                VcpuExit::IoOut(..) => metrics::ExitKind::IoOut,
                VcpuExit::MmioRead(..) => metrics::ExitKind::MmioRead,
                VcpuExit::MmioWrite(..) => metrics::ExitKind::MmioWrite,
                VcpuExit::Hlt => metrics::ExitKind::Hlt,
                VcpuExit::Shutdown => metrics::ExitKind::Shutdown,
                VcpuExit::Intr => metrics::ExitKind::Intr,
                _ => metrics::ExitKind::Other,
            });
            let kind = if profile {
                Some(match &ex {
                    VcpuExit::IoOut(..) => 0,
                    VcpuExit::IoIn(..) => 1,
                    VcpuExit::MmioRead(..) => 2,
                    VcpuExit::MmioWrite(..) => 3,
                    VcpuExit::Hlt => 4,
                    VcpuExit::Shutdown => 5,
                    VcpuExit::Intr => 6,
                    _ => 7,
                })
            } else {
                None
            };
            // = HYPERVISOR-NEUTRAL DEVICE-I/O BOUNDARY ===================================
            // The loop no longer names KVM types at the device boundary: the KVM exit is mapped to the
            // neutral `hv::Exit` and dispatched through `service_devices_neutral`. The existing
            // dispatcher is reused behind the adapter, so behaviour is identical — but the calling
            // convention here is backend-agnostic (a second VMX backend supplies its own Exit).
            let hv_exit = hv_kvm::from_kvm(ex);
            let action = {
                let mut d = self.devices.lock().unwrap_or_else(|e| e.into_inner());
                exec::block_on(cpuio::service_devices_neutral(&mut d, hv_exit, &self.ctx))
            };
            if action == ExitAction::Stop {
                return Ok(());
            }
            if is_internal_err {
                static IE_LOGGED: std::sync::atomic::AtomicU64 =
                    std::sync::atomic::AtomicU64::new(0);
                let n = IE_LOGGED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if n < 8 {
                    // Read the raw kvm_run.internal fields: suberror names the failure class
                    // (1=EMULATION, 2=UNSUPPORTED, 3=HYPERV, 4=IRQ_WINDOW...), ndata+data carry detail.
                    let (suberror, ndata, d0, d1) = {
                        let kr = vcpu.get_kvm_run();
                        // SAFETY: `kr` is the vcpu's own kvm_run mmap; reading its `internal` union is
                        // valid when exit_reason == KVM_EXIT_INTERNAL_ERROR (which we are handling).
                        unsafe {
                            let int = &kr.__bindgen_anon_1.internal;
                            (int.suberror, int.ndata, int.data[0], int.data[1])
                        }
                    };
                    if let Ok(r) = vcpu.get_regs() {
                        let sr = vcpu.get_sregs().ok();
                        tracing::warn!(
                            rip = format!("{:#x}", r.rip),
                            rsp = format!("{:#x}", r.rsp),
                            rax = format!("{:#x}", r.rax),
                            rbx = format!("{:#x}", r.rbx),
                            rdx = format!("{:#x}", r.rdx),
                            suberror,
                            ndata,
                            d0 = format!("{:#x}", d0),
                            d1 = format!("{:#x}", d1),
                            cr0 = sr
                                .as_ref()
                                .map(|s| format!("{:#x}", s.cr0))
                                .unwrap_or_default(),
                            cr3 = sr
                                .as_ref()
                                .map(|s| format!("{:#x}", s.cr3))
                                .unwrap_or_default(),
                            cr4 = sr
                                .as_ref()
                                .map(|s| format!("{:#x}", s.cr4))
                                .unwrap_or_default(),
                            efer = sr
                                .as_ref()
                                .map(|s| format!("{:#x}", s.efer))
                                .unwrap_or_default(),
                            cs = sr.as_ref().map(|s| format!("sel={:#x} base={:#x} l={} db={} type={:#x}", s.cs.selector, s.cs.base, s.cs.l, s.cs.db, s.cs.type_)).unwrap_or_default(),
                            ss = sr.as_ref().map(|s| format!("sel={:#x} base={:#x}", s.ss.selector, s.ss.base)).unwrap_or_default(),
                            ds = sr.as_ref().map(|s| format!("sel={:#x}", s.ds.selector)).unwrap_or_default(),
                            tr = sr.as_ref().map(|s| format!("sel={:#x} type={:#x}", s.tr.selector, s.tr.type_)).unwrap_or_default(),
                            idt = sr.as_ref().map(|s| format!("base={:#x} lim={:#x}", s.idt.base, s.idt.limit)).unwrap_or_default(),
                            gdt = sr.as_ref().map(|s| format!("base={:#x} lim={:#x}", s.gdt.base, s.gdt.limit)).unwrap_or_default(),
                            cr2 = sr.as_ref().map(|s| format!("{:#x}", s.cr2)).unwrap_or_default(),
                            "KVM_EXIT_INTERNAL_ERROR"
                        );
                    }
                }
            }
            if let Some(idx) = kind {
                cnt[idx] += 1;
                if last_report.elapsed().as_secs() >= 1 {
                    if let Ok(s) = vcpu.get_mp_state() {
                        mpstate = format!("{:?}", s.mp_state);
                    }
                    tracing::debug!(
                        ioout=cnt[0], ioin=cnt[1], mmior=cnt[2], mmiow=cnt[3],
                        hlt=cnt[4], shutdown=cnt[5], intr=cnt[6], other=cnt[7],
                        mp = %mpstate, "EXIT PROFILE"
                    );
                    cnt = [0u64; 8];
                    last_report = std::time::Instant::now();
                }
            }
            // Also drive at the bottom so device work done during this exit (e.g. a queue notify that
            // raised a new interrupt) is asserted before the next iteration's top-of-loop drive.
            self.devices
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .drive_irq_lines(&self.ctx);
        }
    }
}
