//! AP (secondary vCPU) bring-up, split out of machine_run.rs.

#![allow(unused_imports)]
use crate::*;

/// Last observed AP vCPU RIP/CR3 (published by the AP loop's before_run via debug_snapshot).
pub static AP_RIP: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
pub static AP_CR3: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

impl MicroVm {
    /// Spawn the secondary vCPUs (INIT/SIPI + per-AP setup), each driving the generic loop.
    pub(crate) fn spawn_ap_vcpus(&self, cpuid: &[crate::hv::CpuidEntry], _host_is_intel: bool) {
        // = AP vCPUs (SMP) — OPT-IN (EASY_HYPERVISOR_SMP=1) ===========================================
        // run() historically created/ran only vCPU 0, so >1 vCPU produced "CPU1 failed to report
        // alive state". The AP bring-up below now DOES create the AP vCPUs and gets them through
        // INIT/SIPI (guest reports "smp: Brought up N CPUs"), which fixes that specific symptom.
        // HOWEVER: on this host's in-kernel LAPIC, both the BSP and the AP then park in KVM_RUN at
        // smp_init and the guest never reaches userspace — the IPI/timer wakeup for the parked AP is
        // not delivered (qemu sidesteps this with split-irqchip / a userspace LAPIC). Because that is
        // not yet resolved, SMP is left OFF by default so multi-vCPU configs still boot (as a single
        // active CPU). Set EASY_HYPERVISOR_SMP=1 to exercise the real AP bring-up for further debugging.
        let smp_enabled = self.smp;
        if self.vcpus > 1 && smp_enabled {
            let cpuid_for_ap: Vec<crate::hv::CpuidEntry> = cpuid.to_vec();
            // Give APs their own handle to the serial log so console output printed from an AP (e.g. an
            // AP-side panic or early printk) is captured instead of silently dropped. `serial` is now a
            // shared Arc<Mutex<File>>; dup its raw fd into an independent File for the AP thread.
            let ap_serial: Option<std::fs::File> = {
                let serial_sink = self
                    .devices
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .serial
                    .clone();
                serial_sink.as_ref().and_then(|arc| {
                    #[cfg(unix)]
                    {
                        use std::os::unix::io::AsRawFd;
                        let f = arc.lock().ok()?;
                        // SAFETY: `f` is a live File behind an acquired lock; dup() takes no user pointer.
                        let fd = unsafe { libc::dup(f.as_raw_fd()) };
                        if fd >= 0 {
                            // SAFETY: `fd` was just dup()'d and is >= 0; wrapping it in File takes exclusive ownership (no double close).
                            Some(unsafe {
                                <std::fs::File as std::os::unix::io::FromRawFd>::from_raw_fd(fd)
                            })
                        } else {
                            None
                        }
                    }
                    #[cfg(not(unix))]
                    {
                        let _ = arc;
                        None
                    }
                })
            };
            let ap_msr_indices: Vec<u32> = self.hv.msr_index_list();
            for ap in 1..self.vcpus {
                let ap_msr_indices = ap_msr_indices.clone();
                let mut ap_vcpu = match self.vm.create_vcpu(ap as u32) {
                    Ok(v) => v,
                    Err(e) => {
                        tracing::warn!(ap, err = %e, "create AP vcpu failed");
                        break;
                    }
                };
                ap_vcpu.set_control(&self.ctl);
                // Snapshot support: keep a state handle for the AP vCPU (a backend-specific second
                // handle to the same vCPU, used only while the AP thread is parked outside `run`).
                if let Some(h) = ap_vcpu.state_handle() {
                    self.ctl.ap_states.lock().unwrap_or_else(|e| e.into_inner()).push(h);
                }
                // Start each AP in KVM_MP_STATE_UNINITIALIZED, exactly like qemu's
                // kvm_arch_reset_vcpu (mp_state = BSP ? RUNNABLE : UNINITIALIZED). A freshly
                // created vCPU defaults to RUNNABLE in KVM, so without this the AP immediately
                // ran from the reset vector before any INIT/SIPI -> triple fault, leaving
                // Windows Setup with 1 online CPU ("The processor needs to have two or more
                // cores"). With UNINITIALIZED, KVM_RUN blocks (EAGAIN) until the BSP's
                // INIT/SIPI moves the AP to RUNNABLE at the SIPI vector.
                if let Ok(x) = crate::hv::x86_state(ap_vcpu.as_mut()) {
                    if let Err(e) = x.set_mp_state(crate::hv::MP_STATE_UNINITIALIZED) {
                        tracing::warn!(ap, err = %e, "AP set_mp_state(UNINITIALIZED) failed");
                    }
                }
                let ap_msr_indices = ap_msr_indices;
                let cpuid_for_ap = cpuid_for_ap.clone();
                let ap_serial = ap_serial.as_ref().map(|f| {
                    #[cfg(unix)]
                    {
                        use std::os::unix::io::AsRawFd;
                        // SAFETY: f is a live File; dup() takes no user pointer.
                        unsafe { libc::dup(f.as_raw_fd()) }
                    }
                    #[cfg(not(unix))]
                    {
                        let _ = f;
                        -1
                    }
                });
                let _smem_ap = self.memory.clone();
                let devs_ap = self.devices.clone();
                let ctx_ap = self.ctx.clone();
                let ctl_ap = self.ctl.clone();
                let ncpu = self.vcpus as u32;
                std::thread::spawn(move || {
                    let ap_tid = crate::sys::current_thread_id();
                    ctl_ap.ap_tids.lock().unwrap().push(ap_tid);
                    // Wait until the BSP has entered the guest, so APs do not race the BSP's guest setup
                    // with repeated KVM_RUN attempts during early bring-up.
                    // Materialize the per-AP serial File from the dup'd fd inside the thread.
                    #[cfg(unix)]
                    let ap_serial: Option<std::fs::File> = ap_serial.and_then(|fd| {
                        if fd >= 0 {
                            // SAFETY: fd was just dup()'d and is >= 0; exclusive ownership (no double close).
                            Some(unsafe { <std::fs::File as std::os::unix::io::FromRawFd>::from_raw_fd(fd) })
                        } else { None }
                    });
                    #[cfg(not(unix))]
                    let ap_serial: Option<std::fs::File> = { let _ = ap_serial; None };
                    while !ctl_ap.bsp_entered_guest.load(std::sync::atomic::Ordering::SeqCst) {
                        ctl_ap.wait_until(std::time::Duration::from_millis(50), || {
                            ctl_ap.bsp_entered_guest.load(std::sync::atomic::Ordering::SeqCst)
                        });
                    }
                    // x86_64 register/state view of this AP vCPU (the shared machine code is
                    // arch-neutral; AArch64 APs use the PSCI/SBI path instead of these calls).
                    // Scoped so the borrow ends before the run loop takes `&mut *ap_vcpu`.
                    {
                    let ap_x86 = match crate::hv::x86_state(ap_vcpu.as_mut()) {
                        Ok(x) => x,
                        Err(e) => {
                            tracing::warn!(ap, err = %e, "AP x86_64 state unavailable");
                            return;
                        }
                    };
                    // Patch the x2APIC topology leaf so THIS AP reports its own apic id (ap) and the total
                    // cpu count. Otherwise every AP claims apic id 0 (colliding with the BSP) and IPIs
                    // misroute, deadlocking smp_init.
                    let mut ap_cpuid = cpuid_for_ap.clone();
                    let aleaf = ap_cpuid.as_mut_slice();
                    // ncpu captured from the loop scope before spawn.
                    for e in aleaf.iter_mut() {
                        if e.function == 0x1 {
                            // Leaf 1 EBX[31:24] = initial APIC ID. Without patching this, every AP reports
                            // APIC ID 0 (same as the BSP); the kernel then programs IPIs for "cpu 1" to the
                            // BSP's LAPIC and logs "clocksource: Watchdog remote CPU 1 read timed out",
                            // never waking the real AP. Patch it to this AP's id.
                            e.ebx = (e.ebx & 0x00ff_ffff) | ((ap as u32) << 24);
                        } else if (e.function == 0xb || e.function == 0x1f) && e.index == 0 {
                            // SMT level: 1 thread/core (matches the BSP path above), id = this AP.
                            e.eax = 0;
                            e.ebx = 1;
                            e.ecx = (1 << 8) | 0;
                            e.edx = ap as u32;
                        } else if (e.function == 0xb || e.function == 0x1f) && e.index == 1 && ncpu > 1
                        {
                            e.ebx = ncpu.max(1);
                            e.ecx = (2 << 8) | 0;
                            e.edx = ap as u32;
                        }
                    }
                    if let Err(e) = ap_x86.set_cpuid(ap_cpuid.as_slice()) {
                        tracing::warn!(ap, err = %e, "AP set_cpuid2 failed");
                        return;
                    }
                    // TSC frequency parity (qemu does KVM_GET_TSC_KHZ then KVM_SET_TSC_KHZ on EVERY vCPU
                    // fd, not just the BSP). Without a matching TSC rate on the AP, its TSC-deadline timer
                    // is armed against the wrong frequency, never fires on time, and the AP stays HLT — so
                    // the BSP's cross-CPU call hangs and the guest freezes at "clk: Disabling unused clocks".
                    if let Ok(khz) = ap_x86.get_tsc_khz() {
                        if khz > 0 {
                            let _ = ap_x86.set_tsc_khz(khz);
                        }
                    }
                    {
                        if let Ok(xsave) = ap_x86.get_xsave() {
                            let _ = ap_x86.set_xsave(&xsave);
                        }
                        let _ = ap_x86.set_xcr0(0x7);
                        // Initialize the AP's LAPIC to a clean reset state (qemu does KVM_GET/SET_LAPIC per
                        // vCPU). MEASURED: without a valid LAPIC state the AP never received the BSP's
                        // smp_call_function IPI, so smp_init blocked forever. Round-tripping the LAPIC makes
                        // the in-kernel LAPIC deliver IPIs/timer to the AP.
                        // CRITICAL: force the AP's LAPIC ID (reg 0x20 bits 24-31) to its own vCPU id. If left
                        // at 0 (the reset value we read back), the AP shares the BSP's APIC ID 0, so an IPI
                        // the BSP sends to "CPU 1" (APIC ID 1) targets a non-existent LAPIC and is dropped —
                        // the AP never wakes ("Watchdog remote CPU 1 read timed out"). This is the SMP root cause.
                        if let Ok(mut lapic) = ap_x86.get_lapic() {
                            let o = 0x20usize;
                            for (i, b) in ((ap as u32) << 24).to_le_bytes().iter().enumerate() {
                                lapic.regs[o + i] = *b;
                            }
                            let _ = ap_x86.set_lapic(&lapic);
                        }
                        // PER-AP MSR ROUND-TRIP (qemu parity): qemu does KVM_GET_MSR_INDEX_LIST +
                        // GET/SET of EVERY supported MSR on EACH vCPU, not just the BSP. This forces KVM to
                        // materialize every per-vCPU MSR — including the LAPIC TSC-deadline/timer MSRs — so
                        // the AP's idle timer is actually armed. MEASURED: without it the AP's TSC-deadline is
                        // written by the guest but KVM never fires it, so the AP stays halted forever (both
                        // vCPUs park in the idle loop and PID1's async work never runs).
                        // Per-AP full MSR round-trip (qemu parity), using the index list captured once before
                        // spawning the AP threads (see `ap_msr_indices`).
                        if !ap_msr_indices.is_empty() {
                            let mut msrs = crate::arch::x86_64::regs::Msrs::new(ap_msr_indices.len());
                            for (slot, idx) in
                                msrs.as_mut_slice().iter_mut().zip(ap_msr_indices.iter())
                            {
                                *slot = crate::arch::x86_64::regs::MsrEntry {
                                    index: *idx,
                                    reserved: 0,
                                    data: 0,
                                };
                            }
                            let got = ap_x86.get_msrs(&mut msrs).unwrap_or(0);
                            if got > 0 {
                                let _ = ap_x86.set_msrs(&msrs);
                            }
                            tracing::info!(ap, n = ap_msr_indices.len(), got, "AP MSR round-trip");
                        }
                        // Mirror the BSP's MTRR/MSR boot setup on each AP. MEASURED: with only the BSP
                        // configured, the kernel logged "mtrr: your CPUs had inconsistent MTRRdefType
                        // settings ... corrected configuration" and then STALLED at ~0.2s — the corrected
                        // MTRR reprogram on SMP needs every CPU to agree. Setting the same MTRRdefType (and
                        // related boot MSRs) on the APs removes the inconsistency.
                        {
                            // Per-entry MSR set (never batched: KVM_SET_MSRS stops at the first rejected
                            // entry, which would skip MTRRdefType 0x2ff on hosts that reject a read-only
                            // or Intel-only MSR — the AMD "inconsistent MTRRdefType" AP-bringup failure).
                            let set_msr = |vcpu: &mut dyn crate::hv::X86VcpuState, idx: u32, data: u64| {
                                let mut m = crate::arch::x86_64::regs::Msrs::new(1);
                                m.as_mut_slice()[0] = crate::arch::x86_64::regs::MsrEntry { index: idx, reserved: 0, data };
                                let _ = vcpu.set_msrs(&m);
                            };
                            // MTRRdefType MUST match the BSP on every CPU (else "inconsistent MTRRdefType").
                            set_msr(&mut *ap_x86, 0x2ff, (1 << 11) | 0x6);
                            set_msr(&mut *ap_x86, 0x1a0, 1); // MISC_ENABLE fast-string
                            set_msr(&mut *ap_x86, 0x6e0, 0); // TSC_DEADLINE cleared
                            // Per-entry, errors ignored: attempt on every host (see BSP comment).
                            set_msr(&mut *ap_x86, 0xFE, 0x508);       // MTRRcap (Intel)
                            set_msr(&mut *ap_x86, 0x10a, 0xc02a0eb);  // IA32_ARCH_CAPABILITIES (Intel-only)
                        }
                        // Do NOT pre-enable the AP's LAPIC here: a matching qemu/KVM AP starts in
                        // KVM_MP_STATE_UNINITIALIZED and KVM_RUN blocks (EAGAIN) until the BSP's INIT/SIPI
                        // moves it to RUNNABLE at the SIPI vector. Forcing APICBASE/LAPIC on from reset made
                        // the AP execute at the firmware reset vector (0xF0000:0xFFF0) -> triple fault.
                    }
                    }
                    let _ = &ap_serial;
                    // Run the AP through the SAME generic loop as the BSP (vp::run_vp_with): the
                    // borrowed-exit form (no copy-back), so IO reads write straight into kvm_run.
                    let devs = devs_ap.clone();
                    let ctx = ctx_ap.clone();
                    let ctl_pause = ctl_ap.clone();
                    ctl_ap.ap_expected.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let _ = crate::exec::block_on(crate::vp::run_vp_async_borrowed(
                        &mut *ap_vcpu,
                        move |_v| {
                            // Park while the VM is paused (snapshot save/restore runs on the BSP
                            // thread and accesses this vCPU's state through the dup'd fd). Publish
                            // that we are parked so the BSP can wait for a consistent stop-the-world.
                            if ctl_pause.paused.load(std::sync::atomic::Ordering::SeqCst) {
                                ctl_pause.ap_parked.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                                ctl_pause.wake_aps();
                                while ctl_pause.paused.load(std::sync::atomic::Ordering::SeqCst) {
                                    if ctl_pause.shutdown.load(std::sync::atomic::Ordering::SeqCst)
                                        || ctl_pause.vm_stop.load(std::sync::atomic::Ordering::SeqCst)
                                    {
                                        ctl_pause.ap_parked.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
                                ctl_pause.wake_aps();
                                        return crate::vp::Dispatch::Stop;
                                    }
                                    ctl_pause.wait_paused(std::time::Duration::from_millis(2));
                                }
                                ctl_pause.ap_parked.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
                                ctl_pause.wake_aps();
                            }
                            if ctl_pause.shutdown.load(std::sync::atomic::Ordering::SeqCst)
                                || ctl_pause.vm_stop.load(std::sync::atomic::Ordering::SeqCst)
                            {
                                return crate::vp::Dispatch::Stop;
                            }
                            crate::vp::Dispatch::Continue
                        },
                        || {},
                        |_ex| {},
                        move |ex| {
                            // One lock for exit service + IRQ drive (same `Devices`).
                            let mut d = devs.lock().unwrap_or_else(|e| e.into_inner());
                            let action = d.handle_exit(ex, &ctx);
                            d.drive_irq_lines(&ctx);
                            drop(d);
                            crate::vp::dispatch_from_action(action)
                        },
                    ));
                });
                tracing::info!(ap, "AP vCPU thread started");
            }
        }
    }
}
