//! x86_64 AP (secondary vCPU) bring-up: per-AP CPUID topology patch, TSC rate parity, LAPIC ID
//! assignment, full MSR round-trip and boot-MSR mirroring. Extracted from `machine_ap.rs` so the
//! shared AP loop only calls this on x86_64 builds (AArch64 APs are brought up by PSCI CPU_ON).

use crate::hv::{CpuidEntry, Vcpu};

/// Configure one x86_64 AP vCPU before its run loop starts. `ap` is the vCPU id (1..N).
/// Returns false when the AP should not run (state handle unavailable or CPUID write failed).
pub(crate) fn setup_x86_ap(
    ap: u8,
    ap_vcpu: &mut Box<dyn Vcpu>,
    cpuid_for_ap: &[CpuidEntry],
    ap_msr_indices: &[u32],
    ncpu: u32,
) -> bool {
    let ap = ap as usize;
    let ap_x86 = match crate::hv::x86_state(ap_vcpu.as_mut()) {
        Ok(x) => x,
        Err(e) => {
            tracing::warn!(ap, err = %e, "AP x86_64 state unavailable");
            return false;
        }
    };
// Patch the x2APIC topology leaf so THIS AP reports its own apic id (ap) and the total
// cpu count. Otherwise every AP claims apic id 0 (colliding with the BSP) and IPIs
// misroute, deadlocking smp_init.
let mut ap_cpuid = cpuid_for_ap.to_vec();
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
    return false;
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
    true
}
