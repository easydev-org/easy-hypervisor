//! CPU model + CPUID construction (extracted from lib.rs). Presenting a CLOSED, declared CPU model
//! (qemu's Skylake-Client-v4) rather than the host passthrough is what keeps guest bugs deterministic
//! and host-independent. The KVM PV timing leaf (0x40000010) is what lets a split-irqchip guest learn
//! the exact TSC rate without an in-kernel PIT to calibrate against.

use easy_hypervisor_config::CpuModel;
use kvm_bindings::kvm_cpuid_entry2;

pub(crate) fn add_tsc_timing_leaf(entries: &mut Vec<kvm_bindings::kvm_cpuid_entry2>, tsc_khz: u32) {
    let mut found = false;
    for e in entries.iter_mut() {
        if e.function == 0x4000_0010 && e.index == 0 {
            e.eax = tsc_khz;
            e.ebx = 1_000_000; // KVM's hardcoded 1GHz APIC bus (APIC_BUS_CYCLE_NS = 1ns)
            e.ecx = 0;
            e.edx = 0;
            found = true;
        }
    }
    if !found {
        let mut e: kvm_bindings::kvm_cpuid_entry2 = Default::default();
        e.function = 0x4000_0010;
        e.index = 0;
        e.eax = tsc_khz;
        e.ebx = 1_000_000;
        entries.push(e);
    }
    for e in entries.iter_mut() {
        if e.function == 0x4000_0000 && e.index == 0 && e.eax < 0x4000_0010 {
            e.eax = 0x4000_0010;
        }
    }
}

/// Ensure the x2APIC topology leaf 0xB carries every subleaf it must: KVM's supported-CPUID
/// table only returns subleaf 0 (SMT, EBX=1), so `apply_cpu_model_m`'s `index == 1` branch never
/// ran and the guest saw leaf 1 EBX = ncpus (logical processors) but leaf 0xB claiming 1 CPU.
/// MEASURED: OVMF's MpInitLib enumerates CPUs from leaf 0xB and built a 1-entry CpuMpData table
/// (APIC ID 0 only) while still starting AP 1; the AP trampoline scanned that table for its APIC
/// id, ran off the end into code, loaded a garbage stack pointer and triple-faulted (BlissOS
/// vcpus=2). Emit subleaf 1 (Core level, EBX=ncpus) plus the all-zero terminator subleaf 2, the
/// same shape qemu exposes for `-smp N,cores=N,threads=1`.
pub(crate) fn ensure_topology_subleaves(
    entries: &mut Vec<kvm_bindings::kvm_cpuid_entry2>,
    apic_id: u32,
    ncpus: u32,
) {
    if ncpus <= 1 {
        return;
    }
    for leaf in [0xbu32, 0x1fu32] {
        if !entries.iter().any(|e| e.function == leaf) {
            continue;
        }
        if !entries.iter().any(|e| e.function == leaf && e.index == 1) {
            let mut e: kvm_bindings::kvm_cpuid_entry2 = Default::default();
            e.function = leaf;
            e.index = 1;
            // KVM's cpuid_entry2_find() only matches by index when this flag is set; without it
            // every CPUID leaf 0xB/0x1F query (subleaf 0, 1, 2...) returns the FIRST entry
            // (subleaf 0), so guests saw EBX=1 (SMT only) while leaf1/MADT advertised vcpus CPUs.
            // MEASURED: Linux brought CPU1 up from MADT then hung ("Offline CPU 1 blocking
            // current GP") and OVMF's WaitApWakeup never saw the AP check in.
            e.flags = 1; // KVM_CPUID_FLAG_SIGNIFCANT_INDEX
            // EAX = number of bits to shift the x2APIC ID to get the NEXT level's
            // (package) id: for N cores that is ceil(log2(N)). MEASURED: leaving it 0
            // (the SMT-level value) made Linux's topology parser (topology_parse_cpuid)
            // spin forever on leaf 0xB subleaf 1 ("Topology domain shift 0 != 1"), because
            // 2 logical processors were advertised with a 0-bit core field.
            e.eax = ncpus.max(1).next_power_of_two().trailing_zeros();
            e.ebx = ncpus.max(1); // logical processors at Core level
            e.ecx = (2 << 8) | 1; // level type = 2 (Core), level number 1 (qemu)
            e.edx = apic_id;
            entries.push(e);
        }
        if !entries.iter().any(|e| e.function == leaf && e.index == 2) {
            let mut e: kvm_bindings::kvm_cpuid_entry2 = Default::default();
            e.function = leaf;
            e.index = 2; // terminator: all zero
            e.flags = 1; // KVM_CPUID_FLAG_SIGNIFCANT_INDEX
            entries.push(e);
        }
    }
}

/// Add zero/placeholder leaf 0x15 (TSC/crystal ratio) and 0x16 (processor frequency) when the
/// declared model supports them (`max_basic >= 0x16`) but the host's KVM supported-CPUID table does
/// not carry them. openVMM builds the guest CPUID from a model/topology leaf set rather than only
/// mutating KVM's host-shaped table, so the model is self-consistent on every host.
/// MEASURED on an AMD CI runner (`host_is_intel=false`): KVM's supported CPUID on Zen lacks
/// 0x15/0x16, so the Skylake model advertised max leaf 0x16 while queries for 0x15/0x16 returned
/// all-zero (TSC ratio 0/0, frequency 0 MHz).
pub(crate) fn add_missing_tsc_leaves(entries: &mut Vec<kvm_bindings::kvm_cpuid_entry2>, model: CpuModel) {
    if model == CpuModel::Host {
        return;
    }
    let spec = model_spec(model);
    for leaf in [0x15u32, 0x16u32] {
        if leaf > spec.max_basic {
            continue;
        }
        if !entries.iter().any(|e| e.function == leaf) {
            let mut e: kvm_bindings::kvm_cpuid_entry2 = Default::default();
            e.function = leaf;
            entries.push(e);
        }
    }
}

#[cfg(test)]
fn apply_cpu_model(entries: &mut [kvm_bindings::kvm_cpuid_entry2], tsc_deadline: bool) {
    apply_cpu_model_m(entries, tsc_deadline, 0, 1, 0, CpuModel::SkylakeClientV4, false)
}

/// Per-model CPUID identity + feature masks. Only the four declared models exist; feature bits are
/// always AND'd with what KVM actually supports.
#[derive(Clone, Copy)]
struct ModelSpec {
    max_basic: u32,
    max_ext: u32,
    vendor: [u32; 3],
    leaf1_eax: u32,
    leaf1_ecx_mask: u32,
    leaf1_edx_mask: u32,
    leaf7_ebx_mask: u32,
    xlevel: u32,
    ext1_ecx_mask: u32,
    ext1_edx_mask: u32,
    brand: Option<&'static [u8]>,
}

fn model_spec(m: CpuModel) -> ModelSpec {
    match m {
        // qemu Skylake-Client-v4: family 6 model 0x5e stepping 3, max leaf 0x16, xlevel 0x80000008.
        CpuModel::SkylakeClientV4 => ModelSpec {
            max_basic: 0x16,
            max_ext: 0x8000_0008,
            vendor: [0x756e_6547, 0x6c65_746e, 0x4965_6e69], // GenuineIntel
            leaf1_eax: 0x0005_06e3,
            leaf1_ecx_mask: 0x7ffa_3203,
            leaf1_edx_mask: 0x078b_fbff,
            leaf7_ebx_mask: 0x001c_07a9,
            xlevel: 0x8000_0008,
            ext1_ecx_mask: 0x0000_0121,
            ext1_edx_mask: 0x2810_0800,
            brand: None,
        },
        // x86-64-v3 baseline (Haswell-class): family 6 model 0x3c stepping 1, no TSX, no AVX-512.
        CpuModel::X8664V3 => ModelSpec {
            max_basic: 0x16,
            max_ext: 0x8000_0008,
            vendor: [0x756e_6547, 0x6c65_746e, 0x4965_6e69],
            leaf1_eax: 0x0003_06c1,
            leaf1_ecx_mask: 0x77fa_3203,
            leaf1_edx_mask: 0x078b_fbff,
            leaf7_ebx_mask: 0x0000_03e9,
            xlevel: 0x8000_0008,
            ext1_ecx_mask: 0x0000_0021,
            ext1_edx_mask: 0x2810_0800,
            brand: Some(b"Intel Core Processor (Haswell, no TSX, IBRS)"),
        },
        // AMD EPYC-Rome-v3: AuthenticAMD, family 0x17, model 0x31, stepping 0, xlevel 0x8000001e.
        CpuModel::EpycRomeV3 => ModelSpec {
            max_basic: 0xd,
            max_ext: 0x8000_001e,
            vendor: [0x6874_7541, 0x444d_4163, 0x6974_6e65], // AuthenticAMD
            leaf1_eax: 0x0083_0f10,
            leaf1_ecx_mask: 0x76d8_320b,
            leaf1_edx_mask: 0x078b_fbff,
            leaf7_ebx_mask: 0x219c_00e9,
            xlevel: 0x8000_001e,
            ext1_ecx_mask: 0x00c0_03e5,
            ext1_edx_mask: 0x2810_0800,
            brand: Some(b"AMD EPYC-Rome-v3 Processor"),
        },
        // Host passthrough: the caller skips this module entirely.
        CpuModel::Host => ModelSpec {
            max_basic: 0,
            max_ext: 0,
            vendor: [0; 3],
            leaf1_eax: 0,
            leaf1_ecx_mask: u32::MAX,
            leaf1_edx_mask: u32::MAX,
            leaf7_ebx_mask: u32::MAX,
            xlevel: 0,
            ext1_ecx_mask: u32::MAX,
            ext1_edx_mask: u32::MAX,
            brand: None,
        },
    }
}

/// `apply_cpu_model` with SMP topology: `apic_id` is this vCPU's x2APIC id, `ncpus` the total logical
/// processors. Leaf 0x0B/0x1F must report every CPU's real x2APIC id or the guest computes all APs' ids
/// as 0 (colliding with the BSP) and IPIs misroute — which deadlocks SMP bring-up.
/// `tsc_khz` is the vCPU's real KVM TSC frequency (0 if unknown): leaf 0x15/0x16 must report it so a
/// guest that derives its TSC rate from CPUID (no in-kernel PIT to calibrate — split-irqchip) arms its
/// TSC-deadline against the true frequency instead of a fictional one.
pub(crate) fn apply_cpu_model_n(
    entries: &mut [kvm_bindings::kvm_cpuid_entry2],
    tsc_deadline: bool,
    apic_id: u32,
    ncpus: u32,
    tsc_khz: u32,
    model: CpuModel,
    madt_xapic: bool,
) {
    apply_cpu_model_m(entries, tsc_deadline, apic_id, ncpus, tsc_khz, model, madt_xapic)
}

pub(crate) fn apply_cpu_model_m(
    entries: &mut [kvm_bindings::kvm_cpuid_entry2],
    tsc_deadline: bool,
    apic_id: u32,
    ncpus: u32,
    tsc_khz: u32,
    model: CpuModel,
    madt_xapic: bool,
) {
    if model == CpuModel::Host {
        return; // passthrough: KVM's supported CPUID as-is
    }
    let spec = model_spec(model);
    const KVM_CPUID_SIGNATURE: u32 = 0x4000_0000;
    const KVM_CPUID_FEATURES: u32 = 0x4000_0001;
    // = FIXED Skylake-Client-v4 CPU MODEL (qemu target/i386/cpu.c, version 4) ==============
    // We do NOT pass the host CPU through. The host reports 128 logical processors and a cache /
    // topology that NetBSD's x86_cpu_topology() turns into a divide-by-zero (a triple fault we
    // measured at its `div %ecx`). We present a stable, well-defined Skylake-Client-v4 with a
    // SINGLE vCPU topology, which is what this VMM actually runs. Feature bits are masked to the
    // qemu model's set (v4 = IBRS + XSAVES, no TSX), so a guest sees exactly one known CPU.
    //
    // A KVM guest must still only advertise features KVM can actually emulate, so we start from
    // the host-supported CPUID and AND the model bits with what KVM left enabled. The identity,
    // topology and hypervisor leaves are set explicitly.
    let mut have_sig = false;
    let mut have_max = false;
    let mut have_ext_max = false;
    let mut have_tsc_leaf = false;
    // = MODEL BOUNDS + HOST-LEAK GUARD ====================================================
    // A Skylake-Client implements basic leaves up to 0x16 and extended leaves up to 0x80000008.
    // The KVM "supported CPUID" set mirrors the HOST, which may expose leaves ABOVE these bounds
    // (a newer host CPU). Passing such a leaf through would advertise a feature this model does
    // not claim - exactly how the LA57 (leaf 7 ECX bit16) leak happened. So any leaf outside the
    // declared bounds is zeroed, except the KVM hypervisor range 0x40000000..0x400000FF (kvm-clock
    // and friends) which KVM owns. This makes "the model is a closed set" an invariant.
    let max_basic_leaf: u32 = spec.max_basic;
    let max_ext_leaf: u32 = spec.max_ext;
    // NOTE: leaf 0xD (XSAVE) is intentionally NOT overridden - it describes the vCPU's real FPU
    // state layout and must stay exactly consistent with the XSAVE area KVM actually uses. MEASURED:
    // hand-writing 0xD (EBX=0x340) caused Linux "XSAVE consistency problem: size 576 != 832" and
    // disabled XSAVE (which broke root-mount). KVM's supported-CPUID 0xD is self-consistent, so we
    // pass it through untouched; the leaf-7 feature mask still bounds which states a guest may use.
    let is_hv_leaf = |f: u32| (0x4000_0000..=0x4000_00FF).contains(&f);
    for e in entries.iter_mut() {
        let f = e.function;
        if !is_hv_leaf(f) && ((f > max_basic_leaf && f < 0x8000_0000) || f > max_ext_leaf) {
            if e.eax | e.ebx | e.ecx | e.edx != 0 {
                tracing::warn!(
                    leaf = format!("{:#x}", f),
                    "zeroing CPUID leaf above the Skylake model bounds (host leak guard)"
                );
            }
            e.eax = 0;
            e.ebx = 0;
            e.ecx = 0;
            e.edx = 0;
            continue;
        }
        match e.function {
            // LEAF 0xD (XSAVE): pass KVM's layout through (it must match the real XSAVE area), BUT mask
            // subleaf 1 (EAX = supported XCR0 bits / feature bitmap) to drop XSAVES (bit3). qemu's
            // Skylake-Client model reports XSAVE Features=0x7 (XSAVEOPT|XSAVEC|XINUSE); the raw host
            // (Xeon Ice Lake) reports 0xf (+XSAVES). FreeBSD sees XSAVES and uses the supervisor
            // XSAVES/XRSTORS path, which faults (#UD -> SIGILL) because our vCPU's XCR0/XSS config does
            // not actually enable it. MEASURED: every early rc binary (kenv, sysctl, dumpon) exited on
            // signal 4 with the host's 0xf; qemu with the masked 0x7 boots to login on the same disk.
            0xd if e.index == 1 => {
                if std::env::var_os("EASY_HYPERVISOR_RAW_XSAVE").is_none() {
                    e.eax &= !(1 << 3); // clear XSAVES
                }
            }
            // LEAF 0xA (ARCHITECTURAL PERFORMANCE MONITORING): zero it so the guest does not think it
            // has a PMU. MEASURED (macOS XNU): with leaf 0xA passed through from the host (which has
            // perfmon), XNU issues RDPMC, but KVM is not actually delivering PMU counters (no
            // KVM_CAP_PMU/enable_pmu), so EVERY RDPMC is a VM exit that we do not handle -> the vCPU
            // re-runs the same RDPMC forever (kvm_exit trace: reason RDPMC rip 0x...74c6cb repeated),
            // which is the real 'waiting for root device' spin. Zeroing arch-perfmon makes XNU use its
            // TSC/HPET clocksource path instead (as qemu does without a PMU). EASY_HYPERVISOR_RAW_PMU keeps the
            // host value for A/B.
            0xa if e.index == 0 => {
                if std::env::var_os("EASY_HYPERVISOR_RAW_PMU").is_none() {
                    e.eax = 0;
                    e.ebx = 0;
                    e.ecx = 0;
                    e.edx = 0;
                }
            }
            // Leaf 0xD subleaf 0: EDX:EAX = XCR0 bits the CPU supports (x87/SSE/AVX/AVX-512/...). The
            // Xeon host advertises AVX-512 state (opmask/ZMM/etc) beyond what our XCR0=0x7 actually
            // backs, so a UEFI app (e.g. NetBSD's bootx64.efi) that enables those in XCR0 and then runs
            // XSAVE/XRSTOR faults #UD. Clamp to exactly x87|SSE|AVX (bits 0,1,2), matching XCR0=0x7.
            0xd if e.index == 0 => {
                if std::env::var_os("EASY_HYPERVISOR_RAW_XSAVE").is_none() {
                    e.eax &= 0x7; // supported XCR0 low: x87|SSE|AVX only
                    e.edx = 0;    // high XCR0 bits (incl. AVX-512) unsupported
                }
            }
            0x0 => {
                have_max = true;
                e.eax = spec.max_basic;
                e.ebx = spec.vendor[0];
                e.ecx = spec.vendor[1];
                e.edx = spec.vendor[2];
            }
            0x1 => {
                e.eax = spec.leaf1_eax;
                // EBX: brand=0, CLFLUSH=8, logical processors = ncpus (bits 23:16), initial APIC
                // id = this vCPU (bits 31:24). MEASURED: hardcoding logical=1/APIC=0 while leaf 0xB
                // reports ncpus CPUs makes the SMP kernel see an inconsistent topology and wedge
                // during secondary bringup; the two leaves must agree.
                e.ebx = 0x0000_0800 | ((ncpus.max(1) & 0xff) << 16) | ((apic_id & 0xff) << 24);
                // ECX: Skylake-Client set, AND'd with KVM's, plus OSXSAVE + (gated) TSC_DEADLINE.
                let mut model_ecx: u32 = spec.leaf1_ecx_mask & !(if tsc_deadline { 0 } else { 1 << 24 });
                // DIAG: EASY_HYPERVISOR_NO_AVX2 also clears AVX(28)/FMA(12)/F16C(29)/XSAVE(26)/OSXSAVE(27)
                // to drop the guest to an SSE2 baseline, testing whether the early-rc SIGILLs are
                // AVX/YMM-state related (KVM XCR0/leaf-0xD mismatch under our Skylake model).
                if std::env::var_os("EASY_HYPERVISOR_NO_AVX2").is_some() {
                    model_ecx &= !((1 << 28) | (1 << 12) | (1 << 29) | (1 << 26) | (1 << 27));
                }
                // Hide x2APIC (ECX bit 21) so the guest stays on xAPIC (MMIO LAPIC).
                // MEASURED (Haiku): the MADT we publish with EASY_HYPERVISOR_MADT_XAPIC carries only a
                // type-0 xAPIC processor entry. If CPUID STILL advertises x2APIC (bit 21), Haiku picks
                // x2APIC mode (CPUID wins) and drives the LAPIC timer through the x2APIC MSRs, but with
                // no type-9 MADT entry KVM's x2APIC timer setup is inconsistent, the timer IRQ never
                // arrives, and the kernel busy-spins after package_daemon (vCPU 100%, no I/O). Clearing
                // bit 21 makes CPUID agree with the xAPIC MADT: Haiku then uses the MMIO LAPIC path and
                // its APIC timer fires ("arch_init_timer: using APIC timer", matching qemu). So the two
                // must be consistent: a type-0 xAPIC MADT implies x2APIC must not be advertised.
                // EASY_HYPERVISOR_NO_X2APIC_CPUID forces it explicitly; otherwise it follows MADT_XAPIC.
                if madt_xapic {
                    model_ecx &= !(1 << 21);
                }
                e.ecx = (e.ecx & model_ecx) | (1 << 31) /* hypervisor present */;
                if tsc_deadline {
                    e.ecx |= 1 << 24;
                }
                // EDX: model set, AND'd with KVM's.
                e.edx &= spec.leaf1_edx_mask;
                // HTT (bit 28) advertises that the package has more than one logical processor.
                // qemu's Skylake-Client-v4 does this dynamically: EDX=0x078bfbff for -smp 1
                // (HTT=0) and 0x178bfbff for -smp 2 (HTT=1). MEASURED: keeping the -smp 1 mask
                // for vcpus=2 made Linux bring CPU1 up from MADT but treat it as the only CPU of
                // its package (HTT=0), so CPU1 never reported online ("Offline CPU 1 blocking
                // current GP"); with HTT set (or host CPUID) Linux logs "Brought up 2 CPUs".
                if ncpus > 1 {
                    e.edx |= 1 << 28;
                } else {
                    e.edx &= !(1 << 28);
                }
            }
            0x4 => {
                // Deterministic cache topology. MEASURED: NetBSD's x86_cpu_topology() reads
                // EAX[31:26] ("maximum addressable IDs for logical processors sharing this cache
                // - 1") and EAX[25:14] ("logical processors sharing this cache - 1"); the host's
                // 32-core values (0x3f / >0) made it compute a zero divisor and triple-fault in
                // `div`. Present every cache as shared by ONE logical processor (both fields 0)
                // so a single-vCPU guest derives a topology of exactly 1. Clear EAX entirely for
                // the terminating subleaf (cache type 0).
                if e.eax & 0x1f == 0 {
                    e.eax = 0;
                    e.ebx = 0;
                    e.ecx = 0;
                    e.edx = 0;
                } else {
                    e.eax &= 0x0000_3fff; // keep type[4:0], level[7:5], self-init[8], fully-assoc[9], 0x3fff reserved bits 13:10; zero 31:14
                    // EASY_HYPERVISOR_CPU_CACHE_QEMU: report the caches exactly as qemu's
                    // `-cpu Skylake-Client-v4` does, instead of the host's own descriptors.
                    //
                    // MEASURED (ReactOS bootcd-dbg, COM1): the host reports an L2 of ways=20 x
                    // line=64 x sets=1024 = 1,310,720 bytes with associativity 20, where qemu
                    // reports 4,194,304 bytes with associativity 16. Both are architecturally legal
                    // CPUID (leaf 4) descriptions, but ReactOS stops on an ASSERT right after it
                    // prints those numbers when it sees ours, while qemu continues and boots. This
                    // switch lets the descriptor set be tested as the cause without touching the
                    // identity/feature leaves (which every other guest depends on).
                    if std::env::var_os("EASY_HYPERVISOR_CPU_CACHE_QEMU").is_some() {
                        // qemu Skylake-Client-v4 cache descriptors, indexed by leaf-4 subleaf.
                        // (eax, ebx, ecx) are the documented values for L1D/L1I/L2/L3.
                        let lvl = (e.eax >> 5) & 0x7;
                        let typ = e.eax & 0x1f;
                        let (eax, ebx, ecx) = match (lvl, typ) {
                            (1, 1) => (0x0000_0121, 0x00c0_003f, 0x0000_003f), // L1D 32K 8-way 64B
                            (1, 2) => (0x0000_0122, 0x00c0_003f, 0x0000_003f), // L1I
                            (2, 3) => (0x0000_0143, 0x01c0_003f, 0x0000_0fff), // L2 4M 16-way
                            (3, 3) => (0x0000_0163, 0x00c0_0fff, 0x0000_3fff), // L3
                            _ => (e.eax, e.ebx, e.ecx),
                        };
                        e.eax = eax;
                        e.ebx = ebx;
                        e.ecx = ecx;
                    }
                }
            }
            0x15 => {
                have_tsc_leaf = true;
                // TSC/crystal ratio: TSC_Hz = ECX * EBX / EAX, where ECX is the crystal clock in **Hz**
                // (CPUID.15H ECX is Hertz per Intel SDM — NOT MHz). Report the vCPU's REAL TSC frequency
                // (tsc_khz) when known: in split-irqchip there is no in-kernel PIT to calibrate against, so
                // the guest derives its TSC rate from THIS leaf, and a wrong value makes every TSC-deadline
                // arm late so the idle vCPU never wakes. MEASURED: with ECX=1 (MHz) DragonFly computed
                // TSC = 1*2294/1 = 2294 Hz and stalled ("hardclock missed > 1 sec"); ECX must be 1_000_000
                // Hz so TSC = 1e6 * (tsc_khz/1000) = tsc_khz*1000 Hz, i.e. the true rate.
                if tsc_khz > 0 {
                    e.eax = 1; // denominator
                    e.ebx = tsc_khz / 1000; // numerator: 1e6 Hz * (tsc_khz/1e3) = tsc_khz*1e3 Hz
                    e.ecx = 1_000_000; // crystal clock in Hz (1 MHz)
                    e.edx = 0;
                } else {
                    e.eax = 2; // denominator
                    e.ebx = 192; // numerator -> 24e6 * 192/2 = 2.304e9 Hz = 2304 MHz
                    e.ecx = 24_000_000; // nominal crystal clock in Hz (24 MHz)
                    e.edx = 0;
                }
            }
            0x16 => {
                // Processor frequency info: base/max/bus MHz. Report the real TSC MHz when known.
                let mhz = if tsc_khz > 0 { tsc_khz / 1000 } else { 2300 };
                e.eax = mhz; // base MHz
                e.ebx = mhz; // max MHz
                e.ecx = 100; // bus MHz
                e.edx = 0;
            }
            0x6 => {
                // Thermal & power leaf: qemu Skylake-Client sets CPUID_6_EAX_ARAT (bit 2, "always
                // running APIC timer"). This is what lets a guest print "TSC: P-state invariant" and
                // trust the LAPIC timer as a stable clocksource. Clear EBX/ECX/EDX (no digital thermal
                // sensor / power reporting modeled), matching the reference model.
                e.eax = 0x04; // ARAT
                e.ebx = 0;
                e.ecx = 0;
                e.edx = 0;
            }
            0x7 => {
                if e.index != 0 {
                    // Subleaves 1+ (SGX, etc.) are not part of this model; zero them.
                    e.eax = 0;
                    e.ebx = 0;
                    e.ecx = 0;
                    e.edx = 0;
                    continue;
                }
                if e.index == 0 {
                    // EBX: Skylake-Client v4 (no HLE/RTM), AND'd with KVM's. DIAG: EASY_HYPERVISOR_NO_AVX2
                    // also clears AVX2(bit5)/BMI1(bit3)/BMI2(bit8) to test whether the guest's SIGILL
                    // in early rc binaries (kenv, dumpon) is due to an AVX2/BMI instruction faulting.
                    let mut mask = spec.leaf7_ebx_mask;
                    if std::env::var_os("EASY_HYPERVISOR_NO_AVX2").is_some() {
                        mask &= !((1 << 5) | (1 << 3) | (1 << 8));
                    }
                    // DIAG: EASY_HYPERVISOR_NO_FSGSBASE clears FSGSBASE (bit0) — FreeBSD libc may use
                    // RDFSBASE/WRFSBASE for TLS; if the vCPU advertises it but KVM can't execute it,
                    // every dynamic binary faults with SIGILL.
                    if std::env::var_os("EASY_HYPERVISOR_NO_FSGSBASE").is_some() {
                        mask &= !(1 << 0);
                    }
                    // DIAG: EASY_HYPERVISOR_SAFE_CPU drops leaf7 EBX to 0 (no BMI/AVX2/SMEP/SMAP/INVPCID/
                    // RDSEED/ADX/FSGSBASE) to reach a baseline where a SIGILLing rc binary can be
                    // bisected against.
                    if std::env::var_os("EASY_HYPERVISOR_SAFE_CPU").is_some() {
                        mask = 0;
                    }
                    e.ebx &= mask;
                    // ECX/EDX: Skylake-Client has almost nothing here. MEASURED: the host's
                    // leaf 7 ECX carries LA57 (bit 16, 5-level paging), which a Skylake does NOT
                    // have. FreeBSD saw LA57, set CR4.LA57 and CR3 to a 5-level table, and KVM
                    // raised KVM_EXIT_INTERNAL_ERROR on the mode switch. Zero ECX/EDX so no guest
                    // believes in 5-level paging.
                    e.ecx = 0;
                    e.edx = 0;
                }
            }
            0xb | 0x1f => {
                // x2APIC topology. Model each vCPU as its own core with 1 SMT thread (qemu's default
                // topology for -smp N,cores=N,threads=1). Leaf 0xB semantics:
                //   subleaf 0 (level type 1 = SMT): ebx = threads per core = 1, shift = log2(1) = 0
                //   subleaf 1 (level type 2 = Core): ebx = total logical processors = ncpus, shift = 0
                // Previously subleaf 0 reported ebx=ncpus (i.e. "N threads per core"), which Linux
                // flagged as "[Firmware Bug]: CPUID leaf 0xb subleaf 0 has shift level 0 but N CPUs"
                // and patched up — qemu never emits this. edx = this vCPU's x2APIC id.
                e.flags |= 1; // KVM_CPUID_FLAG_SIGNIFCANT_INDEX (KVM matches subleaves by index)
                if e.index == 0 {
                    e.eax = 0; // shift 0 (1 thread/core)
                    e.ebx = 1; // logical processors at SMT level
                    e.ecx = (1 << 8) | 0; // level type = 1 (SMT), level number 0
                    e.edx = apic_id; // this vCPU's x2APIC id
                } else if e.index == 1 && ncpus > 1 {
                    e.eax = ncpus.max(1).next_power_of_two().trailing_zeros(); // next-level shift
                    e.ebx = ncpus.max(1); // logical processors at Core level
                    e.ecx = (2 << 8) | 1; // level type = 2 (Core), level number 1 (qemu)
                    e.edx = apic_id;
                } else {
                    e.eax = 0;
                    e.ebx = 0;
                    e.ecx = 0;
                    e.edx = 0;
                }
            }
            KVM_CPUID_SIGNATURE => {
                have_sig = true;
                if e.eax < KVM_CPUID_FEATURES {
                    e.eax = KVM_CPUID_FEATURES;
                }
            }
            KVM_CPUID_FEATURES => {
                e.eax |= (1 << 0) | (1 << 3) | (1 << 24);
                // KVM_FEATURE_PV_SEND_IPI (bit 11) / PV_SEND_IPI_NOPV (bit 17): the guest then sends
                // IPIs via KVM's paravirt MSR instead of the LAPIC ICR. If our MSR plumbing mishandles
                // that, the AP never sees the IPI ("Watchdog remote CPU 1 read timed out"). Gate it off
                // to test falling back to the plain ICR path.
                // DIAGNOSTIC (debug builds only): disable PV IPI with EASY_HYPERVISOR_NO_PV_IPI.
                #[cfg(debug_assertions)]
                let no_pv_ipi = std::env::var("EASY_HYPERVISOR_NO_PV_IPI").is_ok();
                #[cfg(not(debug_assertions))]
                let no_pv_ipi = false;
                if no_pv_ipi {
                    e.eax &= !(1 << 11) & !(1 << 17);
                }
            }
            0x8000_0000 => {
                have_ext_max = true;
                e.eax = spec.xlevel;
                e.ebx = 0;
                e.ecx = 0;
                e.edx = 0;
            }
            0x8000_0001 => {
                // EDX: LM | RDTSCP | NX | SYSCALL (AND'd with KVM's).
                e.edx &= spec.ext1_edx_mask;
                // ECX: model-specific extended feature set (AND'd with KVM's).
                e.ecx &= spec.ext1_ecx_mask;
            }
            0x8000_0002 | 0x8000_0003 | 0x8000_0004 => {
                if let Some(brand) = spec.brand {
                    let mut b = [0x20u8; 48];
                    let n = brand.len().min(48);
                    b[..n].copy_from_slice(&brand[..n]);
                    let off = ((e.function - 0x8000_0002) as usize) * 16;
                    e.eax = u32::from_le_bytes(b[off..off + 4].try_into().unwrap());
                    e.ebx = u32::from_le_bytes(b[off + 4..off + 8].try_into().unwrap());
                    e.ecx = u32::from_le_bytes(b[off + 8..off + 12].try_into().unwrap());
                    e.edx = u32::from_le_bytes(b[off + 12..off + 16].try_into().unwrap());
                }
            }
            0x8000_0005 | 0x8000_0006 | 0x8000_0007 => {
                // AMD-style L1/L2/L3 cache + TLB (0x80000005/06) and APM (0x80000007). These are AMD
                // leaves; a Skylake-Client does not define them with the host's values. Passing the
                // host's through would advertise the HOST's cache/TLB geometry (often an AMD or a
                // different core) under an Intel Skylake identity - the same class of inconsistency
                // as the LA57 leak. Zero them so the model is self-consistent; guests that need cache
                // geometry use leaf 4 (deterministic cache), which we model.
                e.eax = 0;
                e.ebx = 0;
                e.ecx = 0;
                // EDX = features. Only leaf 0x80000007 defines EDX (APM); its bit 8 = Invariant TSC.
                // FreeBSD's lapic refuses the TSC-deadline timer unless the TSC is invariant; without
                // it FreeBSD falls back to periodic/one-shot LAPIC, whose interrupt did not reach the
                // idle (HLT) vCPU on this split-irqchip VMM. Leaps 0x80000005/06 (cache/TLB) keep EDX=0.
                e.edx = if e.function == 0x8000_0007 { 1 << 8 } else { 0 };
            }
            0x8000_0008 => {
                // Physical/virtual address bits: 46 phys / 48 virt (4-level paging, no LA57). This
                // matches what qemu passes on this host (KVM guest-usable width, not the host's raw
                // 52). Hardcoding 39 made OVMF report PhysMemAddressWidth=36 and Windows mis-size
                // its page tables/PFN database (hang in MiComputeImagePteIndex / PFN lock spin).
                e.eax = (48 << 8) | 46;
                // EBX (threads-per-core / APIC id size) and EDX are AMD-only on Intel models;
                // MEASURED on AMD CI hosts: KVM's supported 0x80000008 carries EBX=0x0100d200,
                // which leaked into the Skylake guest as an "AMD topology layout" mismatch.
                if !matches!(model, CpuModel::EpycRomeV3) {
                    e.ebx = 0;
                }
                e.ecx = 0;
                if !matches!(model, CpuModel::EpycRomeV3) {
                    e.edx = 0;
                }
            }
            0x8000_001e => {
                if matches!(model, CpuModel::EpycRomeV3) {
                    // AMD topology leaf: extended APIC id = apic_id, core id 0, 1 thread per core
                    // (ecx = threads_per_core - 1 = 0), node id 0.
                    e.eax = apic_id;
                    e.ebx = 0;
                    e.ecx = 0;
                    e.edx = 0;
                } else {
                    // Not an AMD CPU -> all zero (core id 0).
                    e.eax = 0;
                    e.ebx = 0;
                    e.ecx = 0;
                    e.edx = 0;
                }
            }
            _ => {}
        }
    }
    // Topology leaf 0xB/0x1F cpu count must match ncpus (already set in match above).
    if !have_max {
        tracing::warn!("CPUID leaf 0 missing; CPU model may be incomplete");
    }
    if !have_ext_max {
        tracing::warn!("CPUID ext leaf 0x80000000 missing");
    }
    if !have_sig {
        tracing::warn!("KVM signature CPUID leaf missing; kvm-clock may not arm");
    }
    if !have_tsc_leaf {
        // The model cannot synthesize leaves the host does not expose; if this fires, a guest that
        // derives its TSC rate from CPUID 0x15/0x16 (FreeBSD) will misbehave. Observability, not a
        // silent gap.
        tracing::warn!("host CPUID lacks leaf 0x15 (TSC); FreeBSD may panic 'TSC not initialized'");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    // ---- CPU model contract (qemu Skylake-Client-v4) ----------------------------------------
    // These pin the model against qemu target/i386/cpu.c so a regression in the CPUID transform is a
    // red test, not a guest-specific runtime discovery.

    fn ent(
        f: u32,
        i: u32,
        eax: u32,
        ebx: u32,
        ecx: u32,
        edx: u32,
    ) -> kvm_bindings::kvm_cpuid_entry2 {
        kvm_bindings::kvm_cpuid_entry2 {
            function: f,
            index: i,
            flags: 0,
            eax,
            ebx,
            ecx,
            edx,
            padding: [0; 3],
        }
    }
    fn find(
        es: &[kvm_bindings::kvm_cpuid_entry2],
        f: u32,
        i: u32,
    ) -> kvm_bindings::kvm_cpuid_entry2 {
        *es.iter()
            .find(|e| e.function == f && e.index == i)
            .expect("leaf present")
    }

    fn host_like() -> Vec<kvm_bindings::kvm_cpuid_entry2> {
        // A host that reports LA57, a 32-core topology, and leaves above the model.
        vec![
            ent(0x0, 0, 0x1f, 0x756e6547, 0x6c65746e, 0x49656e69),
            ent(0x1, 0, 0x000a0655, 0x80080000, 0x7ffafbff, 0xbfebfbff),
            ent(0x4, 0, 0xfc004121, 0x02c0003f, 0x0000003f, 0),
            ent(0x6, 0, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff),
            ent(
                0x7, 0, 0x00000000, 0xffffffff, 0x00000010, /*LA57*/
                0xffffffff,
            ),
            ent(0x7, 1, 0x00000001, 0, 0, 0), // SGX subleaf
            ent(0xb, 0, 0x10, 0x7f, 0x00000101, 0x0),
            ent(0x1f, 0, 0x10, 0x7f, 0x00000101, 0x0),
            // KVM exposes the TSC leaves on this host (FreeBSD read them); the fixture includes them.
            ent(0x15, 0, 0x02, 0x00c0, 0x18, 0x0),
            ent(0x16, 0, 0x08fc, 0x08fc, 0x64, 0x0),
            ent(0x80000000, 0, 0x8000001f, 0, 0, 0),
            ent(
                0x80000005, 0, 0x11111111, 0x22222222, 0x33333333, 0x44444444,
            ),
            ent(
                0x80000006, 0, 0x55555555, 0x66666666, 0x77777777, 0x88888888,
            ),
            ent(
                0x80000007, 0, 0x99999999, 0xaaaaaaaa, 0xbbbbbbbb, 0xcccccccc,
            ),
            ent(0x80000008, 0, 0x00003030, 0, 0, 0),
            ent(0x8000001e, 0, 1, 2, 3, 4),
            ent(0x40000000, 0, 0x40000001, 0, 0, 0), // KVM signature
            ent(0x40000001, 0, 0, 0, 0, 0),          // KVM features
            // A leaf ABOVE the model bounds that the host might expose (must be zeroed).
            ent(0x1a, 0, 0xdeadbeef, 0xdeadbeef, 0xdeadbeef, 0xdeadbeef),
            ent(0x80000020, 0, 9, 9, 9, 9),
        ]
    }

    #[test]
    fn cpu_model_identity_is_skylake_client_v4() {
        let mut es = host_like();
        apply_cpu_model(&mut es, true);
        let l1 = find(&es, 1, 0);
        assert_eq!(l1.eax, 0x0005_06e3, "family6/model0x5e/stepping3");
        // EBX: logical processors = 1, initial APIC id = 0.
        assert_eq!((l1.ebx >> 16) & 0xff, 1, "1 logical processor");
        assert_eq!((l1.ebx >> 24) & 0xff, 0, "APIC id 0");
    }

    /// Reproduce KVM's `cpuid_entry2_find()` semantics (arch/x86/kvm/cpuid.c): an entry without
    /// `KVM_CPUID_FLAG_SIGNIFCANT_INDEX` matches EVERY subleaf query, and the first matching entry
    /// wins. A subleaf-specific entry must therefore carry flag bit 0, or KVM hands the guest
    /// subleaf 0's data for every subleaf.
    fn kvm_lookup(
        es: &[kvm_bindings::kvm_cpuid_entry2],
        function: u32,
        index: u32,
    ) -> Option<kvm_bindings::kvm_cpuid_entry2> {
        es.iter()
            .find(|e| {
                e.function == function
                    && ((e.flags & 1) == 0 || e.index == index)
            })
            .copied()
    }

    #[test]
    fn kvm_lookup_fixture_semantics_show_missing_flag_returns_subleaf_0() {
        // Sanity check of the simulator itself: an un-flagged subleaf 1 is unreachable, which is
        // exactly the bug that broke vcpus=2 SMP before ensure_topology_subleaves set the flag.
        let flagged0 = ent(0xb, 0, 0, 1, 0x100, 0);
        let mut un_flagged1 = ent(0xb, 1, 1, 2, 0x200, 0);
        un_flagged1.flags = 0;
        let es = vec![flagged0, un_flagged1];
        assert_eq!(kvm_lookup(&es, 0xb, 1).unwrap().ecx, 0x100, "falls back to subleaf 0");
    }

    #[test]
    fn topology_subleaf_1_is_added_when_kvm_only_gives_subleaf_0() {
        let mut es = host_like();
        // KVM's supported CPUID for this host has only leaf 0xB subleaf 0; drop 0x1F and the
        // extra 0xB entries the fixture carries, then emulate that shape (including KVM's flag on
        // the supported subleaf-0 entry).
        es.retain(|e| !(e.function == 0x1f || (e.function == 0xb && e.index != 0)));
        for e in es.iter_mut() {
            if e.function == 0xb {
                e.flags = 1;
            }
        }
        apply_cpu_model(&mut es, true);
        let mut v = es;
        ensure_topology_subleaves(&mut v, 0, 2);
        let b1 = find(&v, 0xb, 1);
        assert_eq!(b1.flags & 1, 1, "subleaf 1 must set KVM_CPUID_FLAG_SIGNIFCANT_INDEX");
        assert_eq!(b1.ebx, 2, "Core level reports both logical processors");
        assert_eq!(b1.ecx, 0x201, "Core level type + level number");
        assert_eq!(b1.eax, 1, "2 cores -> next level at shift 1");
        let b2 = find(&v, 0xb, 2);
        assert_eq!(b2.flags & 1, 1, "terminator subleaf must be indexed too");
        assert_eq!(b2.ebx, 0, "terminator subleaf");
        // Through KVM's lookup semantics, subleaf 1 must resolve to the Core level, not subleaf 0.
        let got = kvm_lookup(&v, 0xb, 1).unwrap();
        assert_eq!(got.index, 1, "KVM returns subleaf 1");
        assert_eq!(got.ebx, 2, "EBX = 2 logical processors");
        assert_eq!(got.ecx, 0x201, "Core level");
        let term = kvm_lookup(&v, 0xb, 2).unwrap();
        assert_eq!(term.index, 2, "KVM returns terminator subleaf");
        assert_eq!(term.ebx, 0, "terminator reports 0 logical processors");
        // Subleaf 0 still resolves to the SMT level.
        let smt = kvm_lookup(&v, 0xb, 0).unwrap();
        assert_eq!(smt.index, 0);
        assert_eq!(smt.ebx, 1);
        assert_eq!(smt.ecx, 0x100);
    }

    #[test]
    fn leaf0xb_model_entries_are_indexed_for_subleaves() {
        // If KVM's supported table already has subleaf 1 (e.g. host exposes 0xB/1), the model
        // transform must keep the index-significant flag on every subleaf and put the core-level
        // shift/level number there.
        let mut es = host_like();
        es.push(ent(0xb, 1, 0, 2, 0x200, 0)); // KVM table variant that already carries subleaf 1
        apply_cpu_model_m(&mut es, true, 0, 2, 0, CpuModel::SkylakeClientV4, false);
        // Leaf 0x1F is above the Skylake model's max basic leaf (0x16) and is zeroed by the
        // host-leak guard, so only 0xB carries live subleaves for this model.
        for e in es.iter().filter(|e| e.function == 0xb) {
            assert_eq!(e.flags & 1, 1, "leaf 0xb subleaf {} must be indexed", e.index);
        }
        let b1 = find(&es, 0xb, 1);
        assert_eq!(b1.eax, 1);
        assert_eq!(b1.ebx, 2);
        assert_eq!(b1.ecx, 0x201);
        let got = kvm_lookup(&es, 0xb, 1).unwrap();
        assert_eq!(got.index, 1);
        assert_eq!(kvm_lookup(&es, 0xb, 0).unwrap().index, 0);
    }

    #[test]
    fn leaf1_htt_follows_ncpus_like_qemu() {
        // qemu -cpu Skylake-Client-v4: EDX=0x078bfbff (HTT=0) for -smp 1 and 0x178bfbff (HTT=1)
        // for -smp 2. Linux with HTT=0 treats a multi-CPU package as single-threaded and never
        // brings CPU1 online ("Offline CPU 1 blocking current GP").
        let mut one = host_like();
        apply_cpu_model_m(&mut one, true, 0, 1, 0, CpuModel::SkylakeClientV4, false);
        let l1 = find(&one, 1, 0);
        assert_eq!(l1.edx & (1 << 28), 0, "HTT clear for 1 vCPU");
        assert_eq!(l1.edx, 0x078b_fbff, "matches qemu -smp 1");

        let mut two = host_like();
        apply_cpu_model_m(&mut two, true, 1, 2, 0, CpuModel::SkylakeClientV4, false);
        let l2 = find(&two, 1, 0);
        assert_eq!(l2.edx & (1 << 28), 1 << 28, "HTT set for 2 vCPUs");
        assert_eq!(l2.edx, 0x178b_fbff, "matches qemu -smp 2");
        assert_eq!((l2.ebx >> 16) & 0xff, 2, "logical processors = vcpus");
        assert_eq!((l2.ebx >> 24) & 0xff, 1, "APIC id of this vCPU");
    }

    #[test]
    fn cpu_model_max_leaf_is_0x16() {
        let mut es = host_like();
        apply_cpu_model(&mut es, true);
        assert_eq!(find(&es, 0x0, 0).eax, 0x16);
    }

    #[test]
    fn cpu_model_zeroes_la57_and_leaf7_upper() {
        let mut es = host_like();
        apply_cpu_model(&mut es, true);
        let l7 = find(&es, 7, 0);
        assert_eq!(l7.ecx & (1 << 16), 0, "LA57 must be cleared");
        assert_eq!(l7.ecx, 0, "leaf7 ECX fully zeroed");
        assert_eq!(l7.edx, 0, "leaf7 EDX fully zeroed");
        // EBX masked to the Skylake v4 set (no HLE bit4 / RTM bit11).
        assert_eq!(l7.ebx & (1 << 4), 0, "no HLE");
        assert_eq!(l7.ebx & (1 << 11), 0, "no RTM");
        // subleaf 1 (SGX) zeroed.
        let l7s1 = find(&es, 7, 1);
        assert_eq!(l7s1.eax | l7s1.ebx | l7s1.ecx | l7s1.edx, 0);
    }

    #[test]
    fn cpu_model_topology_is_single_cpu() {
        let mut es = host_like();
        apply_cpu_model(&mut es, true);
        // leaf 4: sharing fields zero (one logical processor per cache).
        let l4 = find(&es, 4, 0);
        assert_eq!((l4.eax >> 14) & 0xfff, 0, "sharing-1 = 0");
        assert_eq!((l4.eax >> 26) & 0x3f, 0, "cores-1 = 0");
        // leaf 0xb/0x1f: single level, 1 logical processor.
        let lb = find(&es, 0xb, 0);
        assert_eq!(lb.ebx, 1, "1 logical processor at the SMT level");
        // 0x80000008: NC=0 (no extra cores).
        let l8 = find(&es, 0x8000_0008, 0);
        assert_eq!(l8.ecx, 0, "NC=0");
        // AMD topology leaf zeroed.
        let l1e = find(&es, 0x8000_001e, 0);
        assert_eq!(l1e.eax | l1e.ebx | l1e.ecx | l1e.edx, 0);
    }

    #[test]
    fn missing_host_tsc_leaves_are_synthesized_for_declared_model() {
        // AMD hosts: KVM's supported CPUID lacks 0x15/0x16 while the Skylake model declares
        // max basic leaf 0x16. add_missing_tsc_leaves must synth them before the model transform
        // so leaf 0x15/0x16 are populated instead of returning all-zero.
        let mut es = host_like();
        es.retain(|e| e.function != 0x15 && e.function != 0x16);
        add_missing_tsc_leaves(&mut es, CpuModel::SkylakeClientV4);
        assert!(es.iter().any(|e| e.function == 0x15), "0x15 synthesized");
        assert!(es.iter().any(|e| e.function == 0x16), "0x16 synthesized");
        apply_cpu_model_m(&mut es, true, 0, 1, 2_300_000, CpuModel::SkylakeClientV4, false);
        let l15 = find(&es, 0x15, 0);
        assert_eq!(l15.eax, 1);
        assert_eq!(l15.ebx, 2300);
        assert_eq!(l15.ecx, 1_000_000);
        let l16 = find(&es, 0x16, 0);
        assert_eq!(l16.eax, 2300, "base MHz from real TSC");
        // Host model passthrough never synthesizes.
        let mut host = vec![ent(0x0, 0, 0xd, 0x756e6547, 0x6c65746e, 0x49656e69)];
        add_missing_tsc_leaves(&mut host, CpuModel::Host);
        assert!(!host.iter().any(|e| e.function == 0x15));
    }

    #[test]
    fn leaf_80000008_clears_amd_only_ebx_on_intel_model() {
        // AMD hosts return 0x80000008 EBX with thread/APIC-id fields; the Intel model must not
        // leak those into the guest.
        let mut es = host_like();
        for e in es.iter_mut().filter(|e| e.function == 0x8000_0008) {
            *e = ent(0x8000_0008, 0, 0x3934, 0x0100_d200, 0, 0);
        }
        apply_cpu_model_m(&mut es, true, 0, 1, 0, CpuModel::SkylakeClientV4, false);
        let l8 = find(&es, 0x8000_0008, 0);
        assert_eq!(l8.eax, (48 << 8) | 46);
        assert_eq!(l8.ebx, 0, "AMD-only EBX must not leak into Intel model");
        assert_eq!(l8.ecx, 0);
        assert_eq!(l8.edx, 0);

        let mut epyc = host_like();
        for e in epyc.iter_mut().filter(|e| e.function == 0x8000_0008) {
            *e = ent(0x8000_0008, 0, 0x3934, 0x0100_d200, 0, 0);
        }
        apply_cpu_model_m(&mut epyc, true, 0, 1, 0, CpuModel::EpycRomeV3, false);
        let e = find(&epyc, 0x8000_0008, 0);
        assert_eq!(e.ebx, 0x0100_d200, "EpycRome model keeps AMD EBX");
    }

    #[test]
    fn cpu_model_supplies_tsc_leaves() {
        let mut es = host_like();
        apply_cpu_model(&mut es, true);
        let l15 = find(&es, 0x15, 0);
        assert!(
            l15.eax != 0 && l15.ebx != 0,
            "leaf 0x15 numerator/denominator present"
        );
        let l16 = find(&es, 0x16, 0);
        assert!(l16.eax != 0, "leaf 0x16 base MHz present");
    }

    #[test]
    fn cpu_model_host_leak_guard_zeroes_out_of_bounds() {
        let mut es = host_like();
        apply_cpu_model(&mut es, true);
        // 0x1a is within basic bounds? No - model max basic is 0x16, so 0x1a must be zeroed.
        let above = find(&es, 0x1a, 0);
        assert_eq!(
            above.eax | above.ebx | above.ecx | above.edx,
            0,
            "leaf above 0x16 zeroed"
        );
        // 0x80000020 is above ext max 0x80000008 -> zeroed.
        let ext = find(&es, 0x8000_0020, 0);
        assert_eq!(
            ext.eax | ext.ebx | ext.ecx | ext.edx,
            0,
            "ext leaf above 0x80000008 zeroed"
        );
        // KVM hypervisor leaves are preserved (still present / non-crashing).
        let _ = find(&es, 0x4000_0000, 0);
    }

    #[test]
    fn cpu_model_sets_arat_and_clears_thermal() {
        let mut es = host_like();
        apply_cpu_model(&mut es, true);
        let l6 = find(&es, 6, 0);
        assert_eq!(l6.eax & 0x04, 0x04, "ARAT (always-running APIC timer) set");
        assert_eq!(
            l6.ebx | l6.ecx | l6.edx,
            0,
            "no digital thermal / power fields"
        );
        assert_eq!(l6.eax, 0x04, "exactly ARAT, nothing else");
    }

    #[test]
    fn cpu_model_zeroes_amd_cache_leaves() {
        let mut es = host_like();
        apply_cpu_model(&mut es, true);
        for f in [0x8000_0005u32, 0x8000_0006] {
            let e = find(&es, f, 0);
            assert_eq!(
                e.eax | e.ebx | e.ecx | e.edx,
                0,
                "AMD cache leaf {f:#x} must be zeroed"
            );
        }
        // Leaf 0x80000007: all zero EXCEPT EDX bit8 = Invariant TSC (needed for FreeBSD's
        // TSC-deadline timer).
        let e7 = find(&es, 0x8000_0007, 0);
        assert_eq!(e7.eax | e7.ebx | e7.ecx, 0, "0x80000007 EAX/EBX/ECX zeroed");
        assert_eq!(e7.edx, 1 << 8, "0x80000007 EDX = InvariantTSC");
    }

    #[test]
    fn cpu_model_clears_tsc_deadline_when_unavailable() {
        let mut es = host_like();
        apply_cpu_model(&mut es, false); // cap unavailable
        let l1 = find(&es, 1, 0);
        assert_eq!(
            l1.ecx & (1 << 24),
            0,
            "TSC_DEADLINE bit must be clear when cap unavailable"
        );
        let mut es2 = host_like();
        apply_cpu_model(&mut es2, true);
        assert_ne!(find(&es2, 1, 0).ecx & (1 << 24), 0, "set when available");
    }

    #[test]
    fn tsc_timing_leaf_added_with_tsc_khz_and_bus() {
        let mut es = host_like();
        // The fixture's KVM signature leaf reports only 0x40000001.
        assert_eq!(find(&es, 0x4000_0000, 0).eax, 0x4000_0001);
        add_tsc_timing_leaf(&mut es, 2_700_000);
        // Leaf 0x40000010 exists with EAX=TSC kHz, EBX=APIC bus (1GHz).
        let t = find(&es, 0x4000_0010, 0);
        assert_eq!(t.eax, 2_700_000, "EAX = TSC kHz");
        assert_eq!(t.ebx, 1_000_000, "EBX = APIC bus 1GHz");
        // Signature max raised so the guest probes it.
        assert!(find(&es, 0x4000_0000, 0).eax >= 0x4000_0010);
        // Idempotent: a second call updates in place, does not duplicate.
        let before = es.len();
        add_tsc_timing_leaf(&mut es, 2_800_000);
        assert_eq!(es.len(), before, "no duplicate leaf");
        assert_eq!(find(&es, 0x4000_0010, 0).eax, 2_800_000, "updated in place");
    }
}
