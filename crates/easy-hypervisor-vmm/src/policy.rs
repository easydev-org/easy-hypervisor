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

/// Which guest family is booting. A couple of CPUID rules differ for BSD/PVH guests (which use a
/// KVM hypervisor signature for clock calibration) vs Linux (which keeps the plain path).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum GuestKind {
    Linux,
    /// PVH/ELF guests (FreeBSD/NetBSD): advertise KVM+kvmclock so their TSC/LAPIC calibration takes
    /// the fast path instead of statistical calibration that spins forever under emulation.
    Pvh,
}

/// Apply the guest-facing CPUID policy to the result of a host `CPUID` for `(leaf, subleaf)`.
/// `host` is the raw `(eax, ebx, ecx, edx)` the host returned; the return is what the guest sees.
///
/// This mirrors `vmm_rs`'s CPUID exit handler exactly (feature masks + synthetic leaves).
pub fn cpuid(leaf: u32, sub: u32, host: [u32; 4], kind: GuestKind) -> [u32; 4] {
    let [mut a, mut b, mut c, mut d] = host;
    let pvh = kind == GuestKind::Pvh;

    if leaf == 1 {
        // Hypervisor-present bit (ECX[31]): set for PVH so BSDs read the KVM vendor leaf; clear for
        // Linux (plain boot path, no kvmclock dependency).
        if pvh {
            c |= 1 << 31;
        } else {
            c &= !(1 << 31);
        }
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
        if pvh {
            // Report APIC ID 0 (EBX[31:24]) to match the MADT Local APIC entry (apic_id 0) and the
            // seeded LAPIC ID. Leaking the host APIC ID made FreeBSD's madt parser panic
            // "CPU with APIC ID <host> is not enabled".
            b = (b & 0x00ff_ffff) | (1 << 16); // logical=1 (bits23:16), apic_id=0 (bits31:24)
        }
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
    if leaf == 4 && pvh {
        a = 0;
        b = 0;
        c = 0;
        d = 0;
    }
    if leaf == 0x8000_0007 && pvh {
        // Invariant-TSC (EDX bit 8): the guest's RDTSC is not trapped and returns the real, advancing
        // host TSC, so it is invariant. FreeBSD's DELAY() only takes its real-TSC busy-wait path when
        // `tsc_is_invariant` is set; otherwise it falls back to the pvclock timecounter, which our VMM
        // never advances, and DELAY() spins forever (observed: hanging right after `uart0` attaches via
        // ACPI, inside DELAY+0xf0). Advertise it so boot/tty setup can make timeouts.
        d |= 1 << 8;
    }
    if leaf == 0x8000_0008 && pvh {
        c &= !0xff; // cores-1 -> 0 (single core view)
        // Report 4-level paging address sizes: physical 52 bits (EAX[7:0]), virtual 48 bits
        // (EAX[15:8]). Leaking the host's 57-bit virtual width (LA57 host) while we CLEAR the LA57
        // feature made FreeBSD place its kernel arena at a >48-bit KVA that 4-level page tables
        // cannot map -> PTE not-present -> page fault in kthread_add.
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
    if leaf == 0x15 {
        a = 1;
        b = 100;
        c = 29_000_000; // TSC = 29 MHz * 100 = 2.9 GHz
        d = 0;
    }
    if leaf == 0x16 {
        a = 2900;
        b = 2900;
        c = 100;
        d = 0;
    }
    if leaf == 0x8000_0001 {
        d &= !(1 << 27); // RDTSCP (nested VMX #UD)
    }
    if leaf == 0x8000_0008 {
        c &= !(1 << 3); // INVLPGB
        c &= !(1 << 4); // RDPRU
    }
    if leaf == 0x4000_0000 {
        if pvh {
            a = 0x4000_0010; // max leaf >= 0x40000010 for the TSC-frequency fast path
            b = 0x4b4d_564b; // "KVMK"
            c = 0x564b_4d56; // "VMKV"
            d = 0x0000_004d; // "M"
        } else {
            a = 0;
            b = 0;
            c = 0;
            d = 0;
        }
    }
    if leaf == 0x4000_0010 {
        if pvh {
            a = 2_900_000; // TSC 2.9 GHz (kHz)
            b = 100_000; // LAPIC bus 100 MHz (kHz)
        } else {
            a = 0;
            b = 0;
        }
        c = 0;
        d = 0;
    }
    if leaf == 0x4000_0001 {
        a = if pvh { 0x3 } else { 0 }; // KVM_FEATURE_CLOCKSOURCE | CLOCKSOURCE2
        b = 0;
        c = 0;
        d = 0;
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
    fn linux_clears_hypervisor_and_avx() {
        // Host leaf 1 with hypervisor/x2apic/avx all set.
        let host = [0x1, 0x1, 0xffff_ffff, 0x1];
        let r = cpuid(1, 0, host, GuestKind::Linux);
        assert_eq!(r[2] & (1 << 31), 0, "no hypervisor bit for Linux");
        assert_eq!(r[2] & (1 << 21), 0, "x2APIC masked");
        assert_eq!(r[2] & (1 << 28), 0, "AVX masked");
    }

    #[test]
    fn pvh_sets_kvm_signature_and_clock() {
        let r = cpuid(0x4000_0000, 0, [0; 4], GuestKind::Pvh);
        assert_eq!(r[0], 0x4000_0010);
        assert_eq!(r[1], 0x4b4d_564b); // KVMK
        let t = cpuid(0x4000_0010, 0, [0; 4], GuestKind::Pvh);
        assert_eq!(t[0], 2_900_000);
        assert_eq!(t[1], 100_000);
        let f = cpuid(0x4000_0001, 0, [0; 4], GuestKind::Pvh);
        assert_eq!(f[0], 0x3);
    }

    #[test]
    fn topology_leaves_zeroed() {
        for leaf in [0xb, 0x1f, 0x21, 5, 0xd] {
            assert_eq!(cpuid(leaf, 0, [1, 2, 3, 4], GuestKind::Linux), [0, 0, 0, 0], "leaf {leaf:#x}");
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
