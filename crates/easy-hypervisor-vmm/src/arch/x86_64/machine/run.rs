//! x86_64 BSP (vCPU 0) setup: CPUID model, TSC rate, FPU/XSAVE/XCR0, boot MSRs, boot protocol
//! entry state (bzImage/PVH/UEFI/multiboot), LAPIC LVT wiring and the APICBASE readback.
//!
//! Extracted from `machine_run.rs` so the shared run loop only calls
//! [`MicroVm::setup_x86_bsp`] on x86_64 builds; AArch64 boots through `arch::aarch64` instead.

use crate::hv::{CpuidEntry, Vcpu};
use crate::{cpumodel, dbg_env, KernelFormat, MicroVm, VmmError};

impl MicroVm {
    /// Configure the x86_64 BSP before the first `KVM_RUN`: build and install the guest CPUID table,
    /// pin the TSC rate, initialize FPU/XSAVE/XCR0, apply the boot MSRs, enter the kernel through its
    /// boot protocol, and wire the LAPIC LVT delivery modes. Returns the final CPUID table and
    /// whether the host CPU is Intel (used to gate Intel-only MSRs on APs).
    pub(crate) fn setup_x86_bsp(
        &mut self,
        vcpu: &mut Box<dyn Vcpu>,
    ) -> Result<(Vec<CpuidEntry>, bool), VmmError> {
        let x86_bsp = crate::hv::x86_state(vcpu.as_mut())
            .map_err(|e| VmmError::Kvm(format!("x86_64 vCPU state unavailable: {e}")))?;
        let tsc_khz = x86_bsp.get_tsc_khz().ok().filter(|k| *k > 0);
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
                (self.acpi_flags.madt_xapic && !self.acpi_flags.madt_both) || self.hv.wants_xapic(),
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
        x86_bsp.set_cpuid(cpuid.as_slice())
            .map_err(|e| VmmError::Kvm(format!("set_cpuid2: {e}")))?;
        // qemu sets KVM_SET_TSC_KHZ AFTER KVM_SET_CPUID2 (strace order). We used to do it before
        // SET_CPUID2 in setup_irqchip-adjacent code; KVM reads the TSC rate when priming the
        // TSC-deadline, so match qemu's ordering: pin the vCPU TSC rate right after CPUID.
        if let Some(khz) = tsc_khz {
            let _ = x86_bsp.set_tsc_khz(khz);
        }
        // = INITIALIZE FPU / XSAVE / XCRS LIKE FIRECRACKER + QEMU ==========================
        // Firecracker setup_fpu() sets a specific control word + MXCSR (fcw=0x37f, mxcsr=0x1f80);
        // without it the guest can start with a KVM-default FPU state that userspace doing FP
        // (systemd, hashing) trips over. Set it explicitly.
        {
            let mut fpu = crate::arch::x86_64::regs::Fpu::default();
            fpu.fcw = 0x37f;
            fpu.mxcsr = 0x1f80;
            let _ = x86_bsp.set_fpu(&fpu);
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
            let _ = x86_bsp.reset_vcpu_events();
            let _ = x86_bsp.set_mp_state(crate::hv::MP_STATE_RUNNABLE);
            // Reset debug registers (qemu KVM_SET_DEBUGREGS): a stale DR6/DR7 can raise #DB and wedge
            // the vCPU. Default = all zero is the architectural reset.
            let _ = x86_bsp.reset_debug_regs();
        }

        // MEASURED (ioctl dump): qemu issues KVM_SET_XSAVE twice before RUN and we never do. A vCPU
        // whose XSAVE/XCR0 is unset can fault the guest's early FPU/AVX init. We round-trip the reset
        // state and set XCR0 to the architectural x87|SSE|AVX set the CPUID advertises, so FPU init
        // never faults.
        {
            if let Ok(xsave) = x86_bsp.get_xsave() {
                let _ = x86_bsp.set_xsave(&xsave);
            }
            // XCR0 bit0 x87 | bit1 SSE | bit2 AVX (the kernel enables more from CPUID later).
            let _ = x86_bsp.set_xcr0(0x7);
        }
        // = BOOT MSRs mirroring qemu's direct-boot (acpi=off) MSR set ========================
        // Set each MSR INDIVIDUALLY (not in one batch): KVM_SET_MSRS stops at the first entry it
        // rejects, so a batched array with a read-only/Intel-only MSR first (MTRRcap 0xFE,
        // IA32_BIOS_SIGN_ID) would silently skip MTRRdefType 0x2ff on hosts that reject those — the
        // exact cause of the FreeBSD "inconsistent MTRRdefType" AP bring-up failure on AMD. Intel-only
        // MSRs are gated on `host_is_intel`.
        {
            fn set_msr(vcpu: &mut dyn crate::hv::X86VcpuState, idx: u32, data: u64) {
                let mut m = crate::arch::x86_64::regs::Msrs::new(1);
                m.as_mut_slice()[0] = crate::arch::x86_64::regs::MsrEntry { index: idx, reserved: 0, data };
                let _ = vcpu.set_msrs(&m);
            }
            // MTRRdefType ENABLED + write-back on EVERY host (needed for consistent SMP MTRR).
            set_msr(&mut *x86_bsp, 0x2ff, (1 << 11) | 0x6);
            set_msr(&mut *x86_bsp, 0x1a0, 1); // MISC_ENABLE fast-string (portable boot hint)
            set_msr(&mut *x86_bsp, 0x10, 0);  // IA32_TSC = 0 (CH parity)
            set_msr(&mut *x86_bsp, 0x6e0, 0); // TSC_DEADLINE cleared
            // Per-entry writes are individually ignored if KVM on this host rejects an MSR, so
            // attempt the qemu boot MSRs on EVERY host vendor: gating them on host_is_intel left
            // AMD hosts without whatever KVM does accept (e.g. ARCH_CAPABILITIES is emulated by
            // KVM on AMD too and qemu writes it for -cpu host/Skylake).
            set_msr(&mut *x86_bsp, 0xFE, 0x508);              // MTRRcap (read-only, Intel)
            set_msr(&mut *x86_bsp, 0x8b, 0xd00042100000000);  // IA32_BIOS_SIGN_ID (Intel)
            set_msr(&mut *x86_bsp, 0x10a, 0xc02a0eb);         // IA32_ARCH_CAPABILITIES (Intel-only)
            set_msr(&mut *x86_bsp, 0x345, 0x2000);            // PERF_CTL (Intel)
            tracing::info!(host_is_intel, "boot MSRs applied (per-entry)");
        }
        // qemu additionally round-trips EVERY supported MSR, but that writes back the live host
        // IA32_TSC and can perturb TSC-deadline priming; ehyp follows Cloud Hypervisor and sets only
        // the explicit boot MSRs above.
        match self.kernel_format {
            #[cfg(feature = "boot-bzimage")]
            KernelFormat::BzImage => crate::arch::x86_64::boot::setup_long_mode(&mut *x86_bsp, self.memory.as_ref(), self.entry_rip)?,
            #[cfg(not(feature = "boot-bzimage"))]
            KernelFormat::BzImage => {
                return Err(crate::device_support::missing("boot-bzimage", "a bzImage kernel"));
            }
            KernelFormat::Pvh => crate::arch::x86_64::boot::setup_pvh_boot(&mut *x86_bsp, self.memory.as_ref(), self.entry_rip, false)?,
            #[cfg(feature = "boot-multiboot")]
            KernelFormat::Multiboot => crate::arch::x86_64::boot::setup_pvh_boot(&mut *x86_bsp, self.memory.as_ref(), self.entry_rip, true)?,
            #[cfg(not(feature = "boot-multiboot"))]
            KernelFormat::Multiboot => {
                return Err(crate::device_support::missing("boot-multiboot", "a Multiboot kernel"));
            }
            KernelFormat::Uefi => crate::arch::x86_64::boot::setup_uefi_reset(&mut *x86_bsp)?,
            KernelFormat::Image => {
                return Err(VmmError::Load("arm64 Image boot is only supported on aarch64 builds".into()));
            }
        }
        // = KVM_SET_LAPIC MUST COME AFTER SET_SREGS/SET_REGS (Cloud Hypervisor ordering) =====
        // CH set_state() does set_sregs BEFORE set_lapic because "SET_LAPIC must come after SET_SREGS,
        // because the latter restores the apic base msr". We used to set LAPIC BEFORE setup_long_mode()
        // (which does set_sregs), so the SREGS write of the APIC base MSR ran after and could reset the
        // LAPIC we configured -> the in-kernel LAPIC timer never arms. In full-irqchip the PIT masks
        // this; in split-irqchip (no PIT) the guest freezes at "clk: Disabling unused clocks".
        {
            if let Ok(mut lapic) = x86_bsp.get_lapic() {
                let get = |l: &crate::arch::x86_64::regs::LapicState, o: usize| -> u32 {
                    u32::from_le_bytes([
                        l.regs[o],
                        l.regs[o + 1],
                        l.regs[o + 2],
                        l.regs[o + 3],
                    ])
                };
                let set = |l: &mut crate::arch::x86_64::regs::LapicState, o: usize, v: u32| {
                    for (i, b) in v.to_le_bytes().iter().enumerate() {
                        l.regs[o + i] = *b;
                    }
                };
                // APIC_LVT0=0x350 (delivery mode bits 8-10: 0b111=ExtINT), APIC_LVT1=0x360 (NMI=0b100).
                let l0 = get(&lapic, 0x350) & !0x700 | (0x7 << 8);
                let l1 = get(&lapic, 0x360) & !0x700 | (0x4 << 8);
                set(&mut lapic, 0x350, l0);
                set(&mut lapic, 0x360, l1);
                let _ = x86_bsp.set_lapic(&lapic);
            }
            // split-irqchip + qemu parity: qemu issues KVM_SET_VAPIC_ADDR on each vCPU (strace #38),
            // we never did. With split-irqchip KVM keeps an in-kernel LAPIC; wiring a vAPIC page is
            // what qemu (and CH) do. Give it a scratch page in the low reserved area. Gated so we can
            // A/B it. KVM_SET_VAPIC_ADDR = _IO(KVMIO, 0x93) = 0xae93; arg is a u64 guest-physical addr.
            if self.split_irqchip && dbg_env("EASY_HYPERVISOR_VAPIC") {
                let _ = x86_bsp.set_vapic_addr(0xfffb_c000); // reuse the identity-map page qemu/CH reserve
            }
        }
        // DIAG: read MSR_IA32_APICBASE (0x1B) back to confirm the LAPIC is enabled (bit 11) and in
        // x2apic mode (bit 10). If bit 11 is clear, no APIC timer can fire.
        {
            let mut m = crate::arch::x86_64::regs::Msrs::new(1);
            m.as_mut_slice()[0] = crate::arch::x86_64::regs::MsrEntry {
                index: 0x1B,
                reserved: 0,
                data: 0,
            };
            {
                if crate::hv::x86_state(vcpu.as_mut()).and_then(|x| x.get_msrs(&mut m)).is_ok() {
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
        Ok((cpuid, host_is_intel))
    }
}
