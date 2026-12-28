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
                    // x86_64 AP setup (CPUID topology, TSC, LAPIC ID, MSR round-trip) lives in
                    // arch/x86_64/machine/ap.rs; AArch64 APs are started via PSCI after the run loop begins.
                    // x86_64 guest AP setup also runs on aarch64 hosts under TCG (guest ISA != host).
                    if ap_vcpu.as_x86().is_some() {
                        if !crate::arch::x86_64::machine::ap::setup_x86_ap(
                            ap,
                            &mut ap_vcpu,
                            &cpuid_for_ap,
                            &ap_msr_indices,
                            ncpu,
                        ) {
                            return;
                        }
                    } else {
                        let _ = (&cpuid_for_ap, &ap_msr_indices, ncpu);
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
