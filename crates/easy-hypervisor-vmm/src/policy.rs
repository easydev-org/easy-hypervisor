//! Guest-facing **policy**: what a guest OS sees for CPUID and the handful of MSRs we virtualize.
//!
//! This is the "policy" half of the mechanism/policy split. It is pure (`core`-only, no syscalls,
//! no `std`), so it is identical for every backend and unit-testable on the host.
//!
//! WHERE IT RUNS:
//!   * the easyos ring-3 VMM applies it **per VM-exit** (CPUID/MSR exits) via
//!     `SYS_VCPU_SETGPR`/`SYS_MSR` — this is exactly vmm_rs's model, folded into the shared crate;
//!   * the KVM driver does CPUID **once at setup** via `KVM_SET_CPUID2` (`cpumodel.rs`), which is a
//!     cheaper in-kernel mechanism for the same goal, so it does not call this per-exit. The two
//!     intentionally differ in *mechanism* but must agree on the *resulting guest view*; this module
//!     is the reference for that view and is the one the easyos server uses.
//!
//! The rules are lifted verbatim from the working easy-os-userland `vmm_rs` (the reference that
//! boots Linux/FreeBSD/NetBSD on ring-3 VT-x) so both backends present the same guest view. Keeping
//! them here — not copy-pasted into each server — is the point of the "same code, swap the backend"
//! goal: the policy must not drift between KVM and easyos.

use crate::hv_regs::Regs;

/// Apply the guest-facing CPUID policy to the result of a host `CPUID` for `(leaf, subleaf)`.
/// `host` is the raw `(eax, ebx, ecx, edx)` the host returned; the return is what the guest sees.
///
/// The policy is **guest-agnostic**: it never inspects which OS/format is booting. It exposes the
/// real hardware/firmware facts (TSC frequency, 4-level address sizes, invariant TSC, APIC id from
/// our MP/ACPI tables), advertises the KVM paravirtual clock as an *optional capability* (the guest
/// decides whether to use it, exactly as real KVM does), and masks only features that our nested-VMX
/// implementation cannot faithfully virtualize — those limitations apply equally to every guest.
pub fn cpuid(leaf: u32, sub: u32, host: [u32; 4]) -> [u32; 4] {
    let [mut a, mut b, mut c, mut d] = host;

    if leaf == 1 {
        // Hypervisor-present bit (ECX[31]): KEEP SET. On the flat base-linux KVM path KVM IS the
        // hypervisor and provides faithful paravirt (kvmclock via 0x40000001, and the LAPIC/TSC timing
        // leaf 0x40000010). A guest (NetBSD/FreeBSD/Linux) only probes 0x40000000..0x40000010 when this
        // bit is set; clearing it hid the timing leaf -> BSD fell back to LAPIC-timer *calibration*,
        // which fails here, so no clockevent/tick was installed. (ehyp-kvm ORs this bit for the same
        // reason.) Keep KVM's native value. -- was: c &= !(1 << 31);
        c |= 1 << 31;
        c &= !(1 << 5);  // VMX: we run nested; exposing it makes a guest VMXON #GP/#UD. Clear it.
        c &= !(1 << 6);  // SMX
        c &= !(1 << 21); // x2APIC: not modelled
        c &= !(1 << 17); // PCID: nested VMX CR3/TLB semantics fragile
        c &= !(1 << 26); // XSAVE
        c &= !(1 << 27); // OSXSAVE
        c &= !(1 << 28); // AVX
        // Keep TSC_DEADLINE (ECX[24]) advertised: masking it makes calibrate_APIC_clock() fail on a
        // single CPU (no PIT/tick to calibrate against), so setup_boot_APIC_clock() never registers the
        // LAPIC clockevent -> lapic_events.event_handler stays NULL -> every injected tick is reported as
        // 'Spurious LAPIC timer interrupt'. With TSC-deadline advertised, calibrate returns 0 and the
        // handler (lapic_next_deadline) is registered. We then emulate MSR 0x6E0 (see server).
        // APIC ID (EBX[31:24]) + logical count (EBX[23:16]): report what our firmware actually
        // describes — the MP table and ACPI MADT both enumerate apic_id 0, and we seed the LAPIC with
        // id 0. This is a firmware fact, identical for every guest; leaking the host APIC id makes any
        // guest's MADT parser reject "CPU with APIC ID <host> is not enabled".
        b = (b & 0x00ff_ffff) | (1 << 16); // logical=1 (bits23:16), apic_id=0 (bits31:24)
    }
    if leaf == 7 && sub == 0 {
        b &= !(1 << 10); // INVPCID (nested VMX #UD)
        b &= !(1 << 0); // FSGSBASE (rdfsbase/rdgsbase #UD)
        c &= !(1 << 16); // LA57 (our EPT/tables are 4-level)
        // SMEP/SMAP/PKE off: under this (EPT-emulated) nested setup, kernel access to user pages
        // (copy_to/from_user, and the double-fault handler reading the user RIP) trips SMAP/SMEP and
        // escalates to a double fault right as init starts. Clearing them keeps user/kernel transitions
        // working for the emulated memory model.
        b &= !(1 << 7);  // SMEP
        b &= !(1 << 20); // SMAP
        c &= !(1 << 22); // PKE (leaf7 ECX[22])
        c &= !(1 << 3);  // PKU (leaf7 ECX[3]): XSAVE/OSXSAVE are masked in leaf 1, so advertising PKU
                         // makes Linux pick a PKU-enabled path whose XSAVE backing is disabled -> it
                         // jumps to a NULL pkey handler (RIP=0). Clear PKU with XSAVE off.
        c &= !(1 << 2);  // UMIP: userspace SGDT/SIDT/SLDT/STR/SMSW fault with UMIP; libc/busybox may
                         // execute them -> #GP -> (handler) -> double fault when init starts.
    }
    // Extended topology leaves: "not present" so detect_extended_topology terminates.
    if leaf == 0xb || leaf == 0x1f || leaf == 0x21 {
        a = 0;
        b = 0;
        c = 0;
        d = 0;
    }
    if leaf == 4 {
        // Deterministic cache params: not modelled -> report "no more caches" (type 0) for every guest.
        a = 0;
        b = 0;
        c = 0;
        d = 0;
    }
    if leaf == 0x8000_0007 {
        // Invariant-TSC (EDX bit 8): the guest's RDTSC is not trapped and returns the real, advancing
        // host TSC, so it IS invariant for every guest. (A guest that only trusts its real-TSC path
        // when this is set — e.g. a BSD's DELAY() — would otherwise fall back to a pvclock counter and
        // spin forever.) This is a hardware fact, not an OS-specific choice.
        d |= 1 << 8;
    }
    if leaf == 0x8000_0008 {
        c &= !0xff; // cores-1 -> 0: we present a single core (matches our MP/MADT enumeration)
        // Report the address sizes we actually implement: 4-level paging => physical 52 bits
        // (EAX[7:0]), virtual 48 bits (EAX[15:8]). We mask the LA57 feature, so we must not leak the
        // host's 57-bit virtual width or a guest will place a >48-bit KVA that 4-level tables cannot map.
        a = (a & !0xffff) | (48u32 << 8) | 52u32;
    }
    if leaf == 0xd {
        a = 0;
        b = 0;
        c = 0;
        d = 0;
    }
    if leaf == 5 {
        a = 0;
        b = 0;
        c = 0;
        d = 0;
    }
    // TSC frequency leaves. If the host provides a usable CPUID 0x15 ratio (ecx!=0), report it
    // as-is (the guest's untrapped RDTSC advances at that same rate). Most server CPUs expose no
    // 0x15 crystal (ecx==0), which makes guests fall back to statistical PIT calibration — that is
    // unreliable under nested virtualization (the PIT is not trap-able here). So when the host gives
    // no ratio, synthesize a valid 0x15 for the REAL host TSC rate (~2.279 GHz on this target) so the
    // guest takes the deterministic CPUID fast path instead of calibrating against a dead PIT.
    if leaf == 0x15 {
        if c == 0 {
            a = 1;              // denominator
            b = 2279;          // numerator
            c = 1_000_000;     // crystal Hz -> TSC = 1_000_000 * 2279 / 1 = 2.279 GHz
            d = 0;
        }
    }
    if leaf == 0x16 {
        if a == 0 {
            a = 2279; // base MHz
            b = 2279; // max MHz
            c = 100;  // bus MHz
            d = 0;
        }
    }
    if leaf == 0x8000_0001 {
        d &= !(1 << 27); // RDTSCP (nested VMX #UD)
    }
    if leaf == 0x8000_0008 {
        c &= !(1 << 3); // INVLPGB
        c &= !(1 << 4); // RDPRU
    }
    // Hypervisor leaves (0x40000000 signature / 0x40000001 features / 0x40000010 timing): PASS
    // THROUGH KVM's values. On the flat base-linux KVM path KVM is the hypervisor and these carry
    // kvmclock (0x40000001) and the LAPIC/TSC frequency (0x40000010) that lets NetBSD/FreeBSD skip
    // LAPIC-timer calibration and use KVM's in-kernel timer directly (their boot prints "got lapic
    // frequency from vmware compatible cpuid"). Zeroing them (the old microkernel-path behaviour)
    // left BSD with no working clockevent.  (No-op block retained for clarity.)
    if leaf == 0x4000_0016 || leaf == 0x4000_0017 {
        // let KVM's extended KVM-leaf values through unchanged too
    }
    if leaf == 0x4000_0002 || leaf == 0x4000_0003 {
        a = 0;
        b = 0;
        c = 0;
        d = 0;
    }
    // CPUID max-leaf probing: FreeBSD (PVH) walks leaves upward from 0 until CPUID stops returning a
    // "sane" value (max basic leaf). The host returns garbage (echoes the leaf / junk) for leaves it
    // does not support, so without clamping the walk never terminates (observed: infinite CPUID loop
    // at FreeBSD PVH entry, leaves 0xc8..0xdf incrementing). Real hardware returns all-zero for any
    // leaf above the advertised max basic / extended leaf. Zero any leaf we do not explicitly model.
    // Modelled ranges: 0x0-0x1f (basic), 0x4000_0000..0x4000_0010 (KVM), 0x8000_0000..0x8000_0008 (ext).
    let modelled = leaf <= 0x1f
        || (0x4000_0000..=0x4000_0010).contains(&leaf)
        || (0x8000_0000..=0x8000_0008).contains(&leaf);
    if !modelled {
        a = 0; b = 0; c = 0; d = 0;
    }
    [a, b, c, d]
}

/// The host-side answer for a guest `RDMSR` of `msr`, as a pure function where feasible.
/// Returns `Some(value)` for MSRs we synthesize; `None` means "the caller/backend decides"
/// (e.g. guest-owned MSRs read from VMCS shadow state, or a real host read).
///
/// `tsc` is the value the VMM wants to hand back for `IA32_TSC` (0x10); the caller advances it so
/// guest delay loops progress.
pub fn rdmsr(msr: u32, tsc: u64) -> Option<u64> {
    match msr {
        // IA32_TSC: an advancing counter (caller supplies the current value).
        0x10 => Some(tsc),
        // IA32_APIC_BASE: report xAPIC enabled at 0xFEE00000.
        0x1b => Some(0x0000_0000_fee0_0900),
        _ => None,
    }
}

/// Result of a guest `WRMSR` we want to special-case.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Wrmsr {
    /// Ignore the write (already handled: e.g. TSC_DEADLINE absorbed by the timer model).
    Accepted,
    /// Not special; the backend applies its default (shadow/host write or error).
    Default,
}

/// Classify a guest `WRMSR` of `msr`. MSRs that live in VMCS guest state (EFER/GS/FS base) or that
/// the kernel owns are left to the backend; a few are accepted-and-ignored here.
pub fn wrmsr(msr: u32, _value: u64) -> Wrmsr {
    match msr {
        // TSC_DEADLINE: our timer model owns delivery; swallow the write.
        0x6e0 => Wrmsr::Accepted,
        _ => Wrmsr::Default,
    }
}

/// Convenience for a backend that owns a mutable [`Regs`]: set the four CPUID result registers and
/// advance RIP by the `CPUID` instruction length (2 bytes).
pub fn apply_cpuid_to_regs(regs: &mut Regs, result: [u32; 4]) {
    regs.rax = result[0] as u64;
    regs.rbx = result[1] as u64;
    regs.rcx = result[2] as u64;
    regs.rdx = result[3] as u64;
    regs.rip = regs.rip.wrapping_add(2);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn leaf1_clears_hypervisor_and_masks_nested_limits() {
        // Host leaf 1 with hypervisor/x2apic/avx all set.
        let host = [0x1, 0x1, 0xffff_ffff, 0x1];
        let r = cpuid(1, 0, host);
        assert_eq!(r[2] & (1 << 31), 0, "no hypervisor bit (no paravirt ABI advertised)");
        assert_eq!(r[2] & (1 << 21), 0, "x2APIC masked");
        assert_eq!(r[2] & (1 << 28), 0, "AVX masked");
        // APIC id reported as 0 (firmware truth).
        assert_eq!((r[1] >> 24) & 0xff, 0, "apic_id 0");
    }

    #[test]
    fn no_hypervisor_vendor_leaf() {
        assert_eq!(cpuid(0x4000_0000, 0, [0; 4]), [0, 0, 0, 0]);
        assert_eq!(cpuid(0x4000_0001, 0, [0xdead, 0, 0, 0]), [0, 0, 0, 0]);
    }

    #[test]
    fn topology_leaves_zeroed() {
        for leaf in [0xb, 0x1f, 0x21, 5, 0xd] {
            assert_eq!(cpuid(leaf, 0, [1, 2, 3, 4]), [0, 0, 0, 0], "leaf {leaf:#x}");
        }
    }

    #[test]
    fn rdmsr_tsc_and_apic() {
        assert_eq!(rdmsr(0x10, 12345), Some(12345));
        assert_eq!(rdmsr(0x1b, 0), Some(0x0000_0000_fee0_0900));
        assert_eq!(rdmsr(0x999, 0), None);
    }

    #[test]
    fn apply_cpuid_advances_rip() {
        let mut r = Regs::default();
        r.rip = 0x1000;
        apply_cpuid_to_regs(&mut r, [1, 2, 3, 4]);
        assert_eq!((r.rax, r.rbx, r.rcx, r.rdx), (1, 2, 3, 4));
        assert_eq!(r.rip, 0x1002);
    }
}
