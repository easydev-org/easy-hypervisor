//! CPU model + CPUID construction (extracted from lib.rs). Presenting a CLOSED, declared CPU model
//! (qemu's Skylake-Client-v4) rather than the host passthrough is what keeps guest bugs deterministic
//! and host-independent. The KVM PV timing leaf (0x40000010) is what lets a split-irqchip guest learn
//! the exact TSC rate without an in-kernel PIT to calibrate against.

use easy_hypervisor_config::CpuModel;

pub(crate) fn add_tsc_timing_leaf(entries: &mut Vec<crate::hv::CpuidEntry>, tsc_khz: u32) {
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
        let mut e: crate::hv::CpuidEntry = Default::default();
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

/// Ensure the x2APIC topology leaf 0xB carries every subleaf it must: subleaf 0 (SMT) is emitted
/// by `build_cpu_model`; add subleaf 1 (Core level, EBX = ncpus) plus the all-zero terminator
/// subleaf 2 whenever the model advertises more than one logical processor.
/// MEASURED: OVMF's MpInitLib enumerates CPUs from leaf 0xB and built a 1-entry CpuMpData table
/// (APIC ID 0 only) while still starting AP 1; the AP trampoline scanned that table for its APIC
/// id, ran off the end into code, loaded a garbage stack pointer and triple-faulted (BlissOS
/// vcpus=2). Emit subleaf 1 (Core level, EBX=ncpus) plus the all-zero terminator subleaf 2, the
/// same shape qemu exposes for `-smp N,cores=N,threads=1`.
pub(crate) fn ensure_topology_subleaves(
    entries: &mut Vec<crate::hv::CpuidEntry>,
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
            let mut e: crate::hv::CpuidEntry = Default::default();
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
            let mut e: crate::hv::CpuidEntry = Default::default();
            e.function = leaf;
            e.index = 2; // terminator: all zero
            e.flags = 1; // KVM_CPUID_FLAG_SIGNIFCANT_INDEX
            entries.push(e);
        }
    }
}

/// Closed CPU model builder: construct the guest CPUID table FROM the model specification.
///
/// The host KVM table (`host`, from KVM_GET_SUPPORTED_CPUID) is consulted ONLY for:
///   1. KVM capability feature masks (leaf 1, leaf 7, 0x80000001): model feature bits are AND'd
///      with what KVM on this host can actually emulate (OpenVMM does the same: capability bits
///      come from the supported CPUID, identity/topology/model content from the model).
///   2. Leaf 0xD (XSAVE): the hardware xstate layout/offsets must match KVM's real FPU state;
///      the model only masks unsupported states.
///   3. KVM hypervisor leaves 0x40000000..0x400000FF (kvm-clock etc.), owned by KVM.
/// Everything else - identity, leaf 2, cache tables (leaf 4 / 0x8000001d), MONITOR/MWAIT,
/// frequency/TSC, brand string, topology, AMD leaves - comes from the model spec, so two hosts
/// with different vendors produce the SAME guest-visible CPUID.
pub(crate) fn build_cpu_model(
    host: &[crate::hv::CpuidEntry],
    tsc_deadline: bool,
    apic_id: u32,
    ncpus: u32,
    tsc_khz: u32,
    model: CpuModel,
    madt_xapic: bool,
    feat: &easy_hypervisor_config::CpuFeatures,
) -> Vec<crate::hv::CpuidEntry> {
    if model == CpuModel::Host {
        return host.to_vec();
    }
    let spec = model_spec(model);
    let host_reg = |f: u32, i: u32| -> [u32; 4] {
        host.iter()
            .find(|e| e.function == f && e.index == i)
            .map(|e| [e.eax, e.ebx, e.ecx, e.edx])
            .unwrap_or([0; 4])
    };
    let ent = |f: u32, i: u32, r: [u32; 4], flags: u32| -> crate::hv::CpuidEntry {
        let mut e: crate::hv::CpuidEntry = Default::default();
        e.function = f;
        e.index = i;
        e.flags = flags;
        e.eax = r[0];
        e.ebx = r[1];
        e.ecx = r[2];
        e.edx = r[3];
        e
    };
    let is_amd = matches!(model, CpuModel::EpycRomeV3);
    // qemu encodes the topology into leaf 4 EAX: bits 31:26 = max cores per package - 1,
    // bits 25:14 = logical processors sharing the cache - 1 (each vCPU is its own core, no SMT,
    // so both are ncpus-1; qemu -smp 1 -> 0x00000121, -smp 2 -> 0x04000121). The cached table
    // below stores the -smp 2 shape; patch the topology fields for the actual vcpu count.
    let topo = (ncpus.max(1) - 1).min(63);
    let caches: Vec<[u32; 4]> = spec
        .caches
        .iter()
        .map(|c| {
            let level = (c[0] >> 5) & 0x7;
            let share = if level == 3 { topo } else { 0 }; // L3 is shared package-wide
            let eax = (c[0] & !0xFC00_0000 & !0x03FF_C000) | (topo << 26) | (share << 14);
            [eax, c[1], c[2], c[3]]
        })
        .collect();
    let mut out: Vec<crate::hv::CpuidEntry> = Vec::new();

    // ---- Leaf 0: max basic leaf + vendor ------------------------------------------------
    // The vendor string follows the REAL HOST CPU, not the model spec, exactly like qemu on
    // KVM: kvm_cpu_instance_init() -> host_cpu_instance_init() overwrites the CPU model's
    // "vendor" property with the host CPUID.0 vendor for EVERY named model (MEASURED: qemu
    // -cpu Skylake-Client-v4 on the AMD CI runner boots a guest that prints
    // "CPU0: AMD Intel Core Processor (Skylake, IBRS, no TSX)" -- vendor AMD, family/model
    // Skylake). Linux keys vendor-specific workarounds off this string: on AMD hardware the
    // kernel must enter early_init_amd() to set X86_BUG_SYSRET_SS_ATTRS (SYSRET does not clear
    // the cached SS descriptor on AMD), the swapgs fence, etc. Advertising GenuineIntel on an
    // AMD host made the kernel skip those AMD fixups, which broke 32-bit compat processes on
    // SYSRET (vdso32 __kernel_vsyscall landing at pop %ebp -> #SS "trap stack segment") and
    // diverged from qemu on the same host. Only the vendor string follows the host; family,
    // model, features, caches, brand and topology stay model-defined (closed set).
    let host_vendor = {
        let h0 = host_reg(0, 0);
        if [h0[1], h0[2], h0[3]] != [0, 0, 0] {
            [h0[1], h0[2], h0[3]]
        } else {
            spec.vendor
        }
    };
    // Explicit vendor override (qemu's `-cpu <model>,vendor=...`): a guest that keys off the
    // vendor string (macOS XNU requires GenuineIntel; the qemu macOS recipe forces it) can pin it
    // on any host. The string is the 12-byte CPUID.0 EBX/EDX/ECX triple, rejected unless ASCII.
    let vendor = match feat.cpu_vendor.as_deref() {
        Some(v) if v.len() == 12 && v.is_ascii() => {
            let b = v.as_bytes();
            // CPUID.0 order is EBX = chars 0..4, EDX = chars 4..8, ECX = chars 8..12.
            [
                u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
                u32::from_le_bytes([b[8], b[9], b[10], b[11]]),
                u32::from_le_bytes([b[4], b[5], b[6], b[7]]),
            ]
        }
        _ => host_vendor,
    };
    out.push(ent(0x0, 0, [spec.max_basic, vendor[0], vendor[1], vendor[2]], 0));

    // ---- Leaf 1: identity + feature caps (capability AND) --------------------------------
    let h1 = host_reg(1, 0);
    let mut ecx = h1[2] & spec.leaf1_ecx_mask;
    if !tsc_deadline {
        ecx &= !(1 << 24);
    } else {
        ecx |= 1 << 24;
    }
    if madt_xapic {
        // Hide x2APIC when the MADT only describes xAPIC processors (Haiku measured: otherwise it
        // switches to x2APIC MSRs and its timer never fires).
        ecx &= !(1 << 21);
    }
    ecx |= 1 << 31; // hypervisor present
    let mut edx = h1[3] & spec.leaf1_edx_mask;
    if ncpus > 1 {
        edx |= 1 << 28; // HTT: package has >1 logical processor (qemu dynamic with -smp)
    } else {
        edx &= !(1 << 28);
    }
    let ebx = 0x0000_0800 | ((ncpus.max(1) & 0xff) << 16) | ((apic_id & 0xff) << 24);
    out.push(ent(0x1, 0, [spec.leaf1_eax, ebx, ecx, edx], 0));

    // ---- Leaf 2: legacy cache/TLB descriptor marker (qemu: EAX=1, EDX=0xFF) -------------
    out.push(ent(0x2, 0, [1, 0, 0, 0xFF], 0));

    // ---- Leaf 4: deterministic cache descriptors (model table, not host) ----------------
    for (i, c) in caches.iter().enumerate() {
        out.push(ent(0x4, i as u32, *c, 1));
    }
    // terminating subleaf
    out.push(ent(0x4, caches.len() as u32, [0, 0, 0, 0], 1));

    // ---- Leaf 5 (MONITOR/MWAIT): not part of these models ------------------------------
    out.push(ent(0x5, 0, [0, 0, 0, 0], 0));

    // ---- Leaf 6: ARAT (always-running APIC timer), no thermal/power fields --------------
    out.push(ent(0x6, 0, [0x04, 0, 0, 0], 0));

    // ---- Leaf 7: structured extended features (EBX capability-AND, ECX/EDX model = 0) --
    let h7 = host_reg(7, 0);
    let mut ebx7 = h7[1] & spec.leaf7_ebx_mask;
    if feat.no_avx2 {
        ebx7 &= !((1 << 5) | (1 << 3) | (1 << 8));
    }
    if feat.no_fsgsbase {
        ebx7 &= !(1 << 0);
    }
    if feat.safe_cpu {
        ebx7 = 0;
    }
    // EDX: security features (SPEC_CTRL / SSBD / MD_CLEAR ...), capability-ANDed with the host
    // (KVM only lets the guest use these MSRs when the host CPU supports them) and the model mask.
    let edx7 = h7[3] & spec.leaf7_edx_mask;
    out.push(ent(0x7, 0, [0, ebx7, 0, edx7], 1));

    // ---- Leaf 0xA: no arch perfmon ------------------------------------------------------
    out.push(ent(0xa, 0, [0, 0, 0, 0], 0));

    // ---- Leaf 0xB: x2APIC topology (subleaf 0 here; subleaf 1/2 via ensure) -------------
    out.push(ent(0xb, 0, [0, 1, 0x100, apic_id], 1));
    ensure_topology_subleaves(&mut out, apic_id, ncpus);

    // ---- Leaf 0xD: XSAVE state layout ---------------------------------------------------
    // For the closed models we advertise XCR0 = x87|SSE|AVX (0x7), and machine_run.rs programs
    // XCR0=0x7 on every vCPU. Passing the host's leaf 0xD through after only masking EAX leaks
    // an inconsistent layout: on an AVX-512 host the guest still sees the host's EBX/ECX maximum
    // XSAVE size (0xa88 vs 0x340) plus subleaves 5/6/7/9 for AVX-512/PKRU states that XCR0 has
    // disabled. MEASURED (OpenIndiana 2026.10 illumosfb_drv.so): it sized its FPU save area and
    // XSTATE masks from that inconsistent leaf and took SIGILL in ilfb_stream_copy_avx2 even
    // though AVX2 itself worked. Emit qemu Skylake-Client-v4's self-consistent XCR0=0x7 layout:
    //   0xD/0: EAX=0x7 (x87|SSE|AVX), EBX=0x340 (max size), ECX=0x340 (size with XCR0=7)
    //   0xD/1: EAX=0xf, EBX=0x340 (XSAVEOPT/XSAVEC/XGETBV1/XSAVES feature bits qemu reports)
    //   0xD/2: EAX=0x100 (YMM size), EBX=0x240 (YMM offset)
    // raw_xsave keeps the host table verbatim (explicit opt-in for debugging).
    if feat.raw_xsave {
        for e in host.iter().filter(|e| e.function == 0xd) {
            out.push(*e);
        }
    } else if host.iter().any(|e| e.function == 0xd) {
        // Capability-AND the 0xD/1 feature word with the host, and keep the known workaround:
        // clear XSAVES (bit 3) because guests (FreeBSD/NetBSD) take #UD when XSAVES is advertised
        // with the model's fixed XCR0=0x7 and no supervisor-state support. Keep
        // XSAVEOPT|XSAVEC|XGETBV1 (0x7); XFD (bit 4) is excluded too (no dynamic xfeatures).
        let d1_eax = host_reg(0xd, 1)[0] & 0x7;
        out.push(ent(0xd, 0, [0x7, 0x340, 0x340, 0], 1));
        out.push(ent(0xd, 1, [d1_eax, 0x340, 0, 0], 1));
        out.push(ent(0xd, 2, [0x100, 0x240, 0, 0], 1));
        out.push(ent(0xd, 3, [0, 0, 0, 0], 1));
    }

    // ---- Leaf 0x15/0x16: TSC ratio and frequency (model-computed; only if in model range) --
    if spec.max_basic >= 0x15 {
        let (eax15, ebx15, ecx15) = if tsc_khz > 0 {
            (1u32, tsc_khz / 1000, 1_000_000u32)
        } else {
            (2, 192, 24_000_000)
        };
        out.push(ent(0x15, 0, [eax15, ebx15, ecx15, 0], 0));
        let mhz = if tsc_khz > 0 { tsc_khz / 1000 } else { 2300 };
        out.push(ent(0x16, 0, [mhz, mhz, 100, 0], 0));
    }

    // ---- KVM hypervisor leaves 0x40000000..0x400000FF: KVM-owned, model-filtered --------
    // The KVM feature word (leaf 0x40000001 EAX) is NOT copied verbatim from the host: qemu
    // builds it from the CPU model's feature set, and the generic Skylake/EPYC models only
    // advertise the classic KVM paravirt features (kvmclock bits 0+3, nopiodelay bit 1, asyncpf
    // bit 4, steal-time bit 5, pv-eoi bit 6, kvmclock-stable bit 24 => 0x0100007b). They do NOT
    // advertise PV_UNHALT (bit 7), PV_TLB_FLUSH (bit 9), ASYNC_PF_VMEXIT (bit 10), PV_SEND_IPI
    // (bit 11), POLL_CONTROL (bit 12), PV_SCHED_YIELD (bit 13) or ASYNC_PF_INT (bit 14).
    // MEASURED (QMP query-cpu-model-expansion on the same KVM): qemu Skylake-Client-v4 and
    // EPYC-Rome-v3 both report kvm-pv-ipi=False / kvm-pv-unhalt=False / kvm-pv-sched-yield=False,
    // while the host model reports them True. Passing the host's 0x01007efb through made the
    // guest enable PV spinlocks + PV IPIs; on an AMD CI runner that led to a kernel oops in
    // __send_ipi_mask's KVM_HC_SEND_IPI vmcall path (and a boatload of PV-spinlock corruption
    // symptoms in userspace) whereas qemu on the SAME host booted fine.
    const KVM_FEATURE_MODEL_MASK: u32 = 0x0100_007b;
    for e in host.iter().filter(|e| (0x4000_0000..=0x4000_00FF).contains(&e.function)) {
        let mut e = *e;
        if e.function == 0x4000_0001 && e.index == 0 {
            e.eax &= KVM_FEATURE_MODEL_MASK;
            e.edx = 0;
        }
        out.push(e);
    }

    // ---- Extended leaves ----------------------------------------------------------------
    out.push(ent(0x8000_0000, 0, [spec.xlevel, 0, 0, 0], 0));
    let h8 = host_reg(0x8000_0001, 0);
    let mut e_ecx = h8[2] & spec.ext1_ecx_mask;
    if is_amd {
        // AMD-only SVM bit is never enabled by this VMM (nested virt off).
        e_ecx &= !(1 << 2);
    }
    let e_edx = h8[3] & spec.ext1_edx_mask;
    out.push(ent(0x8000_0001, 0, [spec.leaf1_eax, 0, e_ecx, e_edx], 0));
    // Brand string (always model-defined; never the host brand)
    let mut brand = [0x20u8; 48];
    let n = spec.brand.len().min(48);
    brand[..n].copy_from_slice(&spec.brand[..n]);
    for k in 0..3u32 {
        let off = (k as usize) * 16;
        out.push(ent(
            0x8000_0002 + k,
            0,
            [
                u32::from_le_bytes(brand[off..off + 4].try_into().unwrap()),
                u32::from_le_bytes(brand[off + 4..off + 8].try_into().unwrap()),
                u32::from_le_bytes(brand[off + 8..off + 12].try_into().unwrap()),
                u32::from_le_bytes(brand[off + 12..off + 16].try_into().unwrap()),
            ],
            0,
        ));
    }
    // AMD cache/TLB leaves: not implemented by the model -> zero.
    out.push(ent(0x8000_0005, 0, [0, 0, 0, 0], 0));
    out.push(ent(0x8000_0006, 0, [0, 0, 0, 0], 0));
    // APM leaf 0x80000007: zero. Bit 8 (Invariant TSC / CONSTANT_TSC+NONSTOP_TSC) MUST stay
    // clear: qemu's -cpu Skylake-Client-v4 and -cpu host both report EDX=0 here (invtsc=False is
    // qemu's default; verified via QMP query-cpu-model-expansion on the same KVM), and Linux's
    // early_init_intel turns bit 8 into X86_FEATURE_CONSTANT_TSC, which makes unsynchronized_tsc()
    // return 0 and the kernel switch its clocksource to raw TSC. On AMD hosts the KVM vCPU TSCs
    // are not synchronized across CPUs, so a guest that trusts TSC (ehyp) ends up with a corrupt
    // clocksource and Android init wedges (MEASURED: AMD CI runner, ehyp serial log printed
    // "Switched to clocksource tsc"; qemu on the SAME host printed "tsc: Marking TSC unstable due
    // to TSCs unsynchronized" and stayed on kvm-clock, reaching the Bliss lock screen).
    out.push(ent(0x8000_0007, 0, [0, 0, 0, 0], 0));
    out.push(ent(
        0x8000_0008,
        0,
        // ECX[7:0] = NC (cores per package - 1); qemu sets this from the topology.
        [(48 << 8) | 46, spec.leaf_80000008_ebx, ncpus.max(1) - 1, 0],
        0,
    ));
    if is_amd {
        // 0x8000001D: AMD cache topology, same descriptors as leaf 4.
        for (i, c) in caches.iter().enumerate() {
            out.push(ent(0x8000_001d, i as u32, *c, 1));
        }
        out.push(ent(0x8000_001d, caches.len() as u32, [0, 0, 0, 0], 1));
        // 0x8000001E: AMD topology — extended APIC id = apic_id, 1 thread/core, node 0.
        out.push(ent(0x8000_001e, 0, [apic_id, 0, 0, 0], 0));
    }
    out.sort_by_key(|e| (e.function, e.index));
    out
}


struct ModelSpec {
    max_basic: u32,
    #[allow(dead_code)]
    max_ext: u32,
    vendor: [u32; 3],
    leaf1_eax: u32,
    leaf1_ecx_mask: u32,
    leaf1_edx_mask: u32,
    leaf7_ebx_mask: u32,
    /// leaf 7 subleaf 0 EDX mask (security-relevant features: SPEC_CTRL bit 26, SSBD bit 31,
    /// MD_CLEAR bit 10, ...). qemu exposes these via the model's `spec-ctrl` / `ssbd` / `md-clear`
    /// properties (Skylake-Client-v4 -> spec-ctrl=on -> EDX bit 26), which makes Linux use IBRS
    /// instead of Retpolines. Leaving EDX zero (the old behaviour) degraded the guest to
    /// Retpolines / RETBleed-vulnerable, measured ~20% slower on qd1 block I/O.
    leaf7_edx_mask: u32,
    xlevel: u32,
    ext1_ecx_mask: u32,
    ext1_edx_mask: u32,
    brand: &'static [u8],
    /// leaf 4 (deterministic cache) descriptors: (eax, ebx, ecx, edx), qemu Skylake/EPYC order:
    /// L1D, L1I, L2, L3. Each entry is the FULL descriptor (not host-dependent).
    caches: &'static [[u32; 4]],
    /// leaf 0x80000008 EBX (AMD thread-count/APIC-id layout; 0 on Intel models).
    leaf_80000008_ebx: u32,
}

// qemu -cpu Skylake-Client-v4 -smp 2 leaf 4 (from a real qemu boot): L1D 32K 8-way,
// L1I 32K 8-way, L2 256K 4-way, L3 8M 16-way sharing.
// Topology fields (EAX bits 31:26 cores-1, bits 25:14 sharing-1) are patched per vcpu count
// in build_cpu_model (qemu: -smp 1 -> 0x00000121, -smp 2 -> 0x04000121; L3 shares the package).
const SKYLAKE_CACHES: &[[u32; 4]] = &[
    [0x0000_0121, 0x01c0_003f, 0x0000_003f, 1],
    [0x0000_0122, 0x01c0_003f, 0x0000_003f, 1],
    [0x0000_0143, 0x03c0_003f, 0x0000_0fff, 1],
    [0x0000_0163, 0x03c0_003f, 0x0000_3fff, 6],
];
// qemu -cpu EPYC-Rome-v3 leaf 4.
const EPYC_CACHES: &[[u32; 4]] = &[
    [0x0000_0121, 0x01c0_003f, 0x0000_003f, 1],
    [0x0000_0122, 0x01c0_003f, 0x0000_003f, 1],
    [0x0000_0043, 0x01c0_003f, 0x0000_03ff, 0],
    [0x0000_0163, 0x03c0_003f, 0x0000_3fff, 2],
];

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
            // qemu -cpu Skylake-Client-v4 reports leaf7 EDX = 0x04000000 (SPEC_CTRL bit 26 only;
            // measured with a guest cpuid probe under qemu 10.2). SSBD/MD_CLEAR are NOT set by
            // that model (qemu props ssb-no=false, mds-no=false).
            leaf7_edx_mask: 1 << 26,
            xlevel: 0x8000_0008,
            ext1_ecx_mask: 0x0000_0121,
            ext1_edx_mask: 0x2810_0800,
            brand: b"Intel Core Processor (Skylake)",
            caches: SKYLAKE_CACHES,
            leaf_80000008_ebx: 0,
        },
        // x86-64-v3 psABI baseline (Haswell-class): family 6 model 0x3c stepping 1, no TSX, no
        // AVX-512. Contract: on ANY Intel/AMD host that supports x86-64-v3, this model exposes the
        // complete v3 feature set (leaf1 ECX/EDX, leaf7 EBX incl. INVPCID, leaf 0x80000001) and the
        // self-consistent XCR0=0x7 XSAVE layout, capability-ANDed with KVM so no advertised feature
        // can be missing. `cpu = "host"` remains available but is host-specific (not for baked images).
        CpuModel::X8664V3 => ModelSpec {
            max_basic: 0x16,
            max_ext: 0x8000_0008,
            vendor: [0x756e_6547, 0x6c65_746e, 0x4965_6e69],
            leaf1_eax: 0x0003_06c1,
            leaf1_ecx_mask: 0x77fa_3203,
            leaf1_edx_mask: 0x078b_fbff,
            // FSGSBASE|BMI1|AVX2|SMEP|BMI2|ERMS|INVPCID: the complete x86-64-v3 leaf 7 EBX set.
            // MEASURED bug: the old 0x3e9 mask omitted INVPCID (bit 10), so a v3 guest saw a
            // non-conforming baseline and software compiled for x86-64-v3 could take #UD on
            // INVPCID (glibc/kernel TLB shootdown paths) despite CPUID claiming v3.
            leaf7_ebx_mask: 0x0000_07e9,
            // Haswell-class model: qemu's Haswell reports leaf7 EDX = 0.
            leaf7_edx_mask: 0,
            xlevel: 0x8000_0008,
            ext1_ecx_mask: 0x0000_0021,
            ext1_edx_mask: 0x2810_0800,
            brand: b"Intel Core Processor (Haswell, no TSX, IBRS)",
            caches: SKYLAKE_CACHES,
            leaf_80000008_ebx: 0,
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
            // qemu EPYC-Rome-v3 has leaf7 EDX = 0 (AMD uses 0x80000008 EBX/ECX MSRs instead).
            leaf7_edx_mask: 0,
            xlevel: 0x8000_001e,
            ext1_ecx_mask: 0x00c0_03e5,
            ext1_edx_mask: 0x2810_0800,
            brand: b"AMD EPYC-Rome-v3 Processor",
            caches: EPYC_CACHES,
            leaf_80000008_ebx: 0x0100_d200,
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
            leaf7_edx_mask: u32::MAX,
            xlevel: 0,
            ext1_ecx_mask: u32::MAX,
            ext1_edx_mask: u32::MAX,
            brand: b"",
            caches: &[],
            leaf_80000008_ebx: 0,
        },
    }
}

/// Closed CPU model builder: construct the guest CPUID table FROM the model specification.
///
/// The host KVM table (`host`, from KVM_GET_SUPPORTED_CPUID) is consulted ONLY for:
///   1. KVM capability feature masks (leaf 1, leaf 7, 0x80000001): model feature bits are AND'd
///      with what KVM on this host can actually emulate (OpenVMM does the same: capability bits
///      come from the supported CPUID, identity/topology/model content from the model).
///   2. Leaf 0xD (XSAVE): the hardware xstate layout/offsets must match KVM's real FPU state;
///      the model only masks unsupported states.
///   3. KVM hypervisor leaves 0x40000000..0x400000FF (kvm-clock etc.), owned by KVM.
/// Everything else - identity, leaf 2, cache tables (leaf 4 / 0x8000001d), MONITOR/MWAIT,
/// frequency/TSC, brand string, topology, AMD leaves - comes from the model spec, so two hosts
/// with different vendors produce the SAME guest-visible CPUID.

#[cfg(test)]
mod tests {
    use super::*;

    fn ent(
        f: u32,
        i: u32,
        eax: u32,
        ebx: u32,
        ecx: u32,
        edx: u32,
    ) -> crate::hv::CpuidEntry {
        crate::hv::CpuidEntry {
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
        es: &[crate::hv::CpuidEntry],
        f: u32,
        i: u32,
    ) -> crate::hv::CpuidEntry {
        *es.iter()
            .find(|e| e.function == f && e.index == i)
            .expect("leaf present")
    }

    /// Replay KVM's `cpuid_entry2_find()` (arch/x86/kvm/cpuid.c): an entry without
    /// KVM_CPUID_FLAG_SIGNIFCANT_INDEX (bit 0) matches every subleaf query, first match wins.
    fn kvm_lookup(
        es: &[crate::hv::CpuidEntry],
        function: u32,
        index: u32,
    ) -> Option<crate::hv::CpuidEntry> {
        es.iter()
            .find(|e| e.function == function && ((e.flags & 1) == 0 || e.index == index))
            .copied()
    }

    /// An Intel host table shaped like a real KVM_GET_SUPPORTED_CPUID result.
    fn intel_host() -> Vec<crate::hv::CpuidEntry> {
        vec![
            ent(0x0, 0, 0x1f, 0x756e6547, 0x6c65746e, 0x49656e69),
            ent(0x1, 0, 0x000a0655, 0x80080000, 0x7ffafbff, 0xbfebfbff),
            ent(0x2, 0, 0x00fe_ff01, 0x0000_00f0, 0, 0),
            ent(0x4, 0, 0xfc004121, 0x02c0003f, 0x0000003f, 0),
            ent(0x4, 1, 0xfc004122, 0x01c0003f, 0x0000003f, 0),
            ent(0x4, 2, 0xfc004143, 0x04c0003f, 0x000003ff, 0),
            ent(0x4, 3, 0xfc1fc163, 0x02c0003f, 0x00011fff, 4),
            ent(0x6, 0, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff),
            ent(0x7, 0, 0x00000002, 0xffffffff, 0x00000010, 0xffffffff),
            ent(0x7, 1, 0x00000001, 0, 0, 0),
            ent(0xa, 0, 0x12345678, 0x87654321, 0, 0),
            ent(0xb, 0, 0x10, 0x7f, 0x00000101, 0x0),
            ent(0x1f, 0, 0x10, 0x7f, 0x00000101, 0x0),
            ent(0xd, 0, 0x2e7, 0x240, 0xa88, 0),
            ent(0xd, 1, 0xf, 0x240, 0, 0),
            ent(0x15, 0, 0x02, 0x00c0, 0x18, 0x0),
            ent(0x16, 0, 0x08fc, 0x08fc, 0x64, 0x0),
            ent(0x80000000, 0, 0x8000001f, 0, 0, 0),
            ent(0x80000001, 0, 0x000a0655, 0, 0x00000121, 0x2c100800),
            ent(0x80000005, 0, 0x11111111, 0x22222222, 0x33333333, 0x44444444),
            ent(0x80000006, 0, 0x55555555, 0x66666666, 0x77777777, 0x88888888),
            ent(0x80000007, 0, 0x99999999, 0xaaaaaaaa, 0xbbbbbbbb, 0xcccccccc),
            ent(0x80000008, 0, 0x00003030, 0, 0, 0),
            ent(0x8000001e, 0, 1, 2, 3, 4),
            ent(0x40000000, 0, 0x40000001, 0x4b4d564b, 0x564b4d56, 0x4d),
            ent(0x40000001, 0, 0x0100_7efb, 0, 0, 0),
            ent(0x1a, 0, 0xdeadbeef, 0xdeadbeef, 0xdeadbeef, 0xdeadbeef),
            ent(0x80000020, 0, 9, 9, 9, 9),
        ]
    }

    /// An AMD host table shaped like the real AMD CI runner (captured from an actual run):
    /// lacks 0x15/0x16, leaf 2 all zero, AMD 0x80000001 signature, AMD 0x8000001d cache leaves,
    /// AMD 0x80000008 EBX, AMD 0x8000000a..0x80000021 leaves.
    fn amd_host() -> Vec<crate::hv::CpuidEntry> {
        let mut v = vec![
            // Real AMD host leaf 0: max leaf 0x1b + AuthenticAMD.
            ent(0x0, 0, 0x1b, 0x6874_7541, 0x444d_4163, 0x6974_6e65),
            ent(0x1, 0, 0x00a10f11, 0x00000000, 0xf6fab227, 0x0fabfbff),
            ent(0x2, 0, 0, 0, 0, 0),
            ent(0x4, 0, 0, 0, 0, 0),
            ent(0x6, 0, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff),
            ent(0x7, 0, 0x00000001, 0xffffffff, 0x00415f4e, 0xbc000410),
            ent(0xa, 0, 0x08300802, 0, 0, 0x00008603),
            ent(0xb, 0, 0x0, 0x1, 0x100, 0x0),
            ent(0xd, 0, 0x2e7, 0x240, 0x980, 0),
            ent(0xd, 1, 0xf, 0x240, 0, 0),
            ent(0x80000000, 0, 0x80000008, 0, 0, 0),
            ent(0x80000001, 0, 0x00a10f11, 0x40000000, 0x00000121, 0x2c100800),
            ent(0x80000007, 0, 0, 0, 0, 0),
            ent(0x80000008, 0, 0x00003934, 0x0100_d200, 0, 0),
            ent(0x8000001d, 0, 0, 0, 0, 0),
            ent(0x8000001d, 1, 0, 0, 0, 0),
            ent(0x8000001e, 0, 0, 0, 0, 0),
            ent(0x40000000, 0, 0x40000001, 0x4b4d564b, 0x564b4d56, 0x4d),
            ent(0x40000001, 0, 0x0100_7efb, 0, 0, 0),
            ent(0x40000010, 0, 0, 0, 0, 0),
        ];
        for f in [0x8000000a, 0x8000000b, 0x8000000c, 0x8000001a, 0x8000001f, 0x80000021] {
            v.push(ent(f, 0, 0, 0, 0, 0));
        }
        v
    }

    fn build(host: &[crate::hv::CpuidEntry], model: CpuModel) -> Vec<crate::hv::CpuidEntry> {
        build_cpu_model(host, true, 0, 1, 2_300_000, model, false, &Default::default())
    }

    #[test]
    fn kvm_lookup_fixture_semantics_show_missing_flag_returns_subleaf_0() {
        // Sanity check of the simulator: an un-flagged subleaf 1 is unreachable, which is exactly
        // the bug that broke vcpus=2 SMP before ensure_topology_subleaves set the flag.
        let flagged0 = ent(0xb, 0, 0, 1, 0x100, 0);
        let mut un_flagged1 = ent(0xb, 1, 1, 2, 0x200, 0);
        un_flagged1.flags = 0;
        let es = vec![flagged0, un_flagged1];
        assert_eq!(kvm_lookup(&es, 0xb, 1).unwrap().ecx, 0x100, "falls back to subleaf 0");
    }

    #[test]
    fn topology_subleaf_1_is_added_for_smp_and_indexed() {
        for host in [intel_host(), amd_host()] {
            let v = build_cpu_model(&host, true, 1, 2, 2_300_000, CpuModel::SkylakeClientV4, false, &Default::default());
            for e in v.iter().filter(|e| e.function == 0xb) {
                assert_eq!(e.flags & 1, 1, "leaf 0xb subleaf {} must be indexed", e.index);
            }
            let b1 = find(&v, 0xb, 1);
            assert_eq!(b1.eax, 1, "2 cores -> next level at shift 1");
            assert_eq!(b1.ebx, 2, "Core level reports both logical processors");
            assert_eq!(b1.ecx, 0x201, "Core level type + level number");
            let b2 = find(&v, 0xb, 2);
            assert_eq!(b2.ebx, 0, "terminator subleaf");
            // Through KVM's lookup semantics subleaf 1 resolves to the Core level.
            assert_eq!(kvm_lookup(&v, 0xb, 1).unwrap().ecx, 0x201);
            assert_eq!(kvm_lookup(&v, 0xb, 0).unwrap().ebx, 1);
        }
    }

    #[test]
    fn leaf1_htt_follows_ncpus_like_qemu() {
        // qemu -cpu Skylake-Client-v4: EDX=0x078bfbff (HTT=0) for -smp 1, 0x178bfbff (HTT=1)
        // for -smp 2. Linux with HTT=0 never brings CPU1 online.
        let host = intel_host();
        let one = build_cpu_model(&host, true, 0, 1, 0, CpuModel::SkylakeClientV4, false, &Default::default());
        let l1 = find(&one, 1, 0);
        assert_eq!(l1.edx & (1 << 28), 0, "HTT clear for 1 vCPU");
        assert_eq!(l1.edx, 0x078b_fbff, "matches qemu -smp 1");
        let two = build_cpu_model(&host, true, 1, 2, 0, CpuModel::SkylakeClientV4, false, &Default::default());
        let l2 = find(&two, 1, 0);
        assert_eq!(l2.edx, 0x178b_fbff, "matches qemu -smp 2");
        assert_eq!((l2.ebx >> 16) & 0xff, 2, "logical processors = vcpus");
        assert_eq!((l2.ebx >> 24) & 0xff, 1, "APIC id of this vCPU");
    }

    #[test]
    fn cpu_model_identity_is_skylake_client_v4() {
        let es = build(&intel_host(), CpuModel::SkylakeClientV4);
        let l0 = find(&es, 0, 0);
        assert_eq!(l0.eax, 0x16, "max basic leaf");
        assert_eq!([l0.ebx, l0.ecx, l0.edx], [0x756e_6547, 0x6c65_746e, 0x4965_6e69], "GenuineIntel");
        let l1 = find(&es, 1, 0);
        assert_eq!(l1.eax, 0x0005_06e3, "family6/model0x5e/stepping3");
        assert_eq!((l1.ebx >> 16) & 0xff, 1, "1 logical processor");
        assert_eq!((l1.ebx >> 24) & 0xff, 0, "APIC id 0");
    }

    #[test]
    fn leaf2_is_the_qemu_legacy_cache_descriptor_marker() {
        // qemu reports leaf 2 as EAX=1, EBX=0, ECX=0, EDX=0xFF. Hosts differ (Intel descriptor
        // bytes, AMD all-zero); MEASURED: ReactOS hangs on a black screen when leaf 2 is all-zero.
        let intel = build(&intel_host(), CpuModel::SkylakeClientV4);
        let l2 = find(&intel, 2, 0);
        assert_eq!((l2.eax, l2.ebx, l2.ecx, l2.edx), (1, 0, 0, 0xFF));
        let amd = build(&amd_host(), CpuModel::SkylakeClientV4);
        let l2 = find(&amd, 2, 0);
        assert_eq!((l2.eax, l2.ebx, l2.ecx, l2.edx), (1, 0, 0, 0xFF));
    }

    #[test]
    fn cpu_model_is_host_independent_for_non_host_models() {
        // The closed model must present the same guest CPUID on an Intel host and an AMD host.
        // The ONLY host-dependent fields allowed are the ones documented in build_cpu_model:
        //   - KVM hypervisor leaves 0x400000xx (owned by KVM),
        //   - leaf 1 ECX feature bits (model bits AND'd with what KVM on this host can emulate),
        //   - leaf 0xD (hardware XSAVE state layout must match KVM's real FPU state),
        //   - leaf 7 EBX (model bits AND'd with KVM capability), already identical for the fixtures.
        // Everything else - identity, leaf 2, cache tables, brand, topology, TSC, AMD leaves -
        // must be byte-identical between the two hosts.
        for model in [CpuModel::SkylakeClientV4, CpuModel::X8664V3, CpuModel::EpycRomeV3] {
            let i = build_cpu_model(&intel_host(), true, 1, 2, 2_300_000, model, false, &Default::default());
            let a = build_cpu_model(&amd_host(), true, 1, 2, 2_300_000, model, false, &Default::default());
            let norm = |es: &[crate::hv::CpuidEntry]| -> Vec<(u32, u32, u32, u32, u32, u32, u32)> {
                es.iter()
                    .filter(|e| {
                        !(0x4000_0000..=0x4000_00ff).contains(&e.function)
                            && e.function != 0xd
                    })
                    .map(|e| {
                        let ecx = if e.function == 1 { 0 } else { e.ecx }; // capability AND allowed
                        // Leaf 0 vendor string follows the real host CPU (qemu kvm parity:
                        // host_cpu_instance_init overwrites the model's vendor property).
                        let (ebx, ecx, edx) = if e.function == 0 && e.index == 0 {
                            (0, 0, 0)
                        } else {
                            (e.ebx, ecx, e.edx)
                        };
                        (e.function, e.index, e.flags, e.eax, ebx, ecx, edx)
                    })
                    .collect()
            };
            assert_eq!(norm(&i), norm(&a), "non-host model must not depend on host vendor ({model:?})");
            // Leaf 0 vendor must equal the host's REAL vendor (qemu KVM behaviour).
            assert_eq!(
                [find(&i, 0, 0).ebx, find(&i, 0, 0).ecx, find(&i, 0, 0).edx],
                [0x756e_6547, 0x6c65_746e, 0x4965_6e69],
                "intel host -> GenuineIntel"
            );
            assert_eq!(
                [find(&a, 0, 0).ebx, find(&a, 0, 0).ecx, find(&a, 0, 0).edx],
                [0x6874_7541, 0x444d_4163, 0x6974_6e65],
                "amd host -> AuthenticAMD (Linux needs AMD fixups)"
            );
            // Leaf 0xD still must be present and carry the masked XCR0 bits (not host leak).
            let d0i = find(&i, 0xd, 0);
            let d0a = find(&a, 0xd, 0);
            assert_eq!(d0i.eax & !7, 0, "XCR0 clamped to x87|SSE|AVX");
            assert_eq!(d0a.eax & !7, 0, "XCR0 clamped on AMD host too");
        }
    }

    #[test]
    fn cpu_vendor_override_pins_leaf0_on_any_host() {
        // qemu parity: `-cpu Skylake-Client-v4,vendor=GenuineIntel` on an AMD host still presents
        // GenuineIntel (macOS XNU refuses AuthenticAMD early in boot).
        let feat = easy_hypervisor_config::CpuFeatures {
            cpu_vendor: Some("GenuineIntel".to_string()),
            ..Default::default()
        };
        let v = build_cpu_model(&amd_host(), true, 0, 1, 2_300_000, CpuModel::SkylakeClientV4, false, &feat);
        let l0 = find(&v, 0, 0);
        assert_eq!([l0.ebx, l0.ecx, l0.edx], [0x756e_6547, 0x6c65_746e, 0x4965_6e69], "override wins over AMD host");
        // No override: still the real host vendor.
        let host = build(&amd_host(), CpuModel::SkylakeClientV4);
        let l0 = find(&host, 0, 0);
        assert_eq!([l0.ebx, l0.ecx, l0.edx], [0x6874_7541, 0x444d_4163, 0x6974_6e65]);
        // Invalid vendor string (wrong length) is ignored, not a panic.
        let bad = easy_hypervisor_config::CpuFeatures {
            cpu_vendor: Some("Genuine".to_string()),
            ..Default::default()
        };
        let v = build_cpu_model(&amd_host(), true, 0, 1, 2_300_000, CpuModel::SkylakeClientV4, false, &bad);
        let l0 = find(&v, 0, 0);
        assert_eq!([l0.ebx, l0.ecx, l0.edx], [0x6874_7541, 0x444d_4163, 0x6974_6e65]);
    }

    #[test]
    fn no_host_identity_or_amd_only_leaks_into_skylake_model() {
        // AMD host table has AMD 0x80000001 EAX/EBX signature, 0x8000001d leaves, 0x8000000a+.
        // None of these may appear in the Skylake guest.
        let es = build(&amd_host(), CpuModel::SkylakeClientV4);
        let e1 = find(&es, 0x8000_0001, 0);
        assert_eq!(e1.eax, 0x0005_06e3, "CPU signature = Skylake model, not host AMD 0x00a10f11");
        assert_eq!(e1.ebx, 0, "no host brand/core id in EBX");
        assert!(!es.iter().any(|e| e.function == 0x8000_001d), "no AMD cache leaf");
        assert!(!es.iter().any(|e| e.function == 0x8000_001e), "no AMD topology leaf on Intel model");
        assert!(!es.iter().any(|e| e.function == 0x8000_000a), "out-of-model AMD leaf absent");
        assert!(!es.iter().any(|e| e.function == 0x8000_0021), "out-of-model AMD leaf absent");
        assert_eq!(find(&es, 0x8000_0008, 0).ebx, 0, "no AMD EBX leak");
        // Brand string is model-defined, not host-defined.
        let brand_word = ["Intel Core", "AMD EPYC"];
        let mut brand = Vec::new();
        for k in 2..=4u32 {
            let e = find(&es, 0x8000_0000 + k, 0);
            brand.extend_from_slice(&e.eax.to_le_bytes());
            brand.extend_from_slice(&e.ebx.to_le_bytes());
            brand.extend_from_slice(&e.ecx.to_le_bytes());
            brand.extend_from_slice(&e.edx.to_le_bytes());
        }
        let bs = String::from_utf8_lossy(&brand).to_string();
        assert!(bs.starts_with(brand_word[0]), "Skylake brand: {bs:?}");
    }

    #[test]
    fn cache_leaves_are_model_defined() {
        // Intel host's leaf 4 (L1D/L1I/L2 1M/L3 1.5M) must not leak: the Skylake model reports
        // its own qemu-matched cache table, including new subleaves that are absent from the AMD host.
        let intel = build(&intel_host(), CpuModel::SkylakeClientV4); // ncpus=1
        let l4 = find(&intel, 4, 0);
        assert_eq!(l4.eax, 0x0000_0121, "qemu -smp 1 L1D descriptor (topology fields 0)");
        assert_eq!(find(&intel, 4, 2).eax, 0x0000_0143, "L2 descriptor");
        assert_eq!(find(&intel, 4, 3).eax, 0x0000_0163, "L3 descriptor");
        assert_eq!(find(&intel, 4, 4).eax, 0, "term");
        let amd = build(&amd_host(), CpuModel::SkylakeClientV4);
        assert_eq!(find(&amd, 4, 0).eax, 0x0000_0121, "same on AMD host");
        // 2 vCPUs: qemu -smp 2 shape (bits 31:26 = bits 25:14 = ncpus-1 = 1).
        let two = build_cpu_model(&intel_host(), true, 0, 2, 2_300_000, CpuModel::SkylakeClientV4, false, &Default::default());
        assert_eq!(find(&two, 4, 0).eax, 0x0400_0121, "qemu -smp 2 L1D");
        assert_eq!(find(&two, 4, 3).eax, 0x0400_4163, "qemu -smp 2 L3");
        // EpycRome model uses the AMD cache table and AMD 0x8000001d leaf.
        let epyc = build(&amd_host(), CpuModel::EpycRomeV3);
        assert_eq!(find(&epyc, 4, 2).eax, 0x0000_0043, "EPYC L2");
        assert_eq!(find(&epyc, 0x8000_001d, 2).eax, 0x0000_0043, "EPYC 0x8000001d L2");
    }

    #[test]
    fn leaf7_controls_and_unknown_leaves_are_zeroed() {
        // Host leaf 7 EAX=2 (Intel) or 1 (AMD) must not leak; ECX (LA57 bit 16) zeroed. EDX
        // carries only the model's security-feature mask (Skylake: SPEC_CTRL bit 26, matching
        // qemu -cpu Skylake-Client-v4 leaf7 EDX=0x04000000, capability-ANDed with the host) so
        // Linux can use IBRS like qemu; every other host bit stays clear.
        let model_edx: u32 = 1 << 26;
        for host in [intel_host(), amd_host()] {
            let es = build(&host, CpuModel::SkylakeClientV4);
            let l7 = find(&es, 7, 0);
            let host_edx = find(&host, 7, 0).edx;
            assert_eq!(l7.eax, 0, "leaf7 EAX zeroed");
            assert_eq!(l7.ecx, 0, "leaf7 ECX (no LA57) zeroed");
            assert_eq!(l7.edx, host_edx & model_edx, "leaf7 EDX = host & model security mask");
            assert_eq!(l7.edx & !model_edx, 0, "no other leaf7 EDX bits leak");
            assert_eq!(l7.ebx & (1 << 4), 0, "no HLE");
            assert_eq!(l7.ebx & (1 << 11), 0, "no RTM");
            // Above the model bounds: absent entirely, not just zeroed.
            assert!(!es.iter().any(|e| e.function == 0x1a), "leaf above 0x16 absent");
            assert!(!es.iter().any(|e| e.function == 0x8000_0020), "ext leaf above max absent");
        }
    }

    #[test]
    fn cpu_model_topology_is_single_cpu() {
        let es = build(&intel_host(), CpuModel::SkylakeClientV4);
        let lb = find(&es, 0xb, 0);
        assert_eq!(lb.ebx, 1, "1 logical processor at the SMT level");
        let l8 = find(&es, 0x8000_0008, 0);
        assert_eq!(l8.ecx, 0, "NC=0");
        assert_eq!(l8.eax, (48 << 8) | 46, "46 phys / 48 virt");
        // AMD topology leaf absent on Intel model.
        assert!(!es.iter().any(|e| e.function == 0x8000_001e));
    }

    #[test]
    fn cpu_model_tsc_leaves_from_model_and_real_tsc() {
        // Present even on an AMD host table that lacks 0x15/0x16 in its supported CPUID.
        for host in [intel_host(), amd_host()] {
            let es = build_cpu_model(&host, true, 0, 1, 2_300_000, CpuModel::SkylakeClientV4, false, &Default::default());
            let l15 = find(&es, 0x15, 0);
            assert_eq!((l15.eax, l15.ebx, l15.ecx), (1, 2300, 1_000_000));
            let l16 = find(&es, 0x16, 0);
            assert_eq!((l16.eax, l16.ebx, l16.ecx), (2300, 2300, 100));
        }
        let es = build_cpu_model(&intel_host(), true, 0, 1, 0, CpuModel::SkylakeClientV4, false, &Default::default());
        let l15 = find(&es, 0x15, 0);
        assert_eq!((l15.eax, l15.ebx, l15.ecx), (2, 192, 24_000_000), "nominal 2.304 GHz");
    }

    #[test]
    fn amd_model_has_epyc_layout_and_no_intel_leaves() {
        let es = build(&amd_host(), CpuModel::EpycRomeV3);
        let l0 = find(&es, 0, 0);
        assert_eq!([l0.ebx, l0.ecx, l0.edx], [0x6874_7541, 0x444d_4163, 0x6974_6e65], "AuthenticAMD");
        assert_eq!(l0.eax, 0xd, "EPYC max basic leaf");
        assert_eq!(find(&es, 0x8000_0000, 0).eax, 0x8000_001e, "EPYC xlevel");
        assert_eq!(find(&es, 0x8000_0008, 0).ebx, 0x0100_d200, "EPYC 0x80000008 EBX");
        let e1e = find(&es, 0x8000_001e, 0);
        assert_eq!(e1e.eax, 0, "extended APIC id = apic_id (0 for BSP)");
        // No Skylake leaf 0x16 on a model whose max basic leaf is 0xd.
        assert!(!es.iter().any(|e| e.function == 0x15));
        assert!(!es.iter().any(|e| e.function == 0x16));
    }

    #[test]
    fn cpu_model_sets_arat_and_clears_thermal() {
        let es = build(&intel_host(), CpuModel::SkylakeClientV4);
        let l6 = find(&es, 6, 0);
        assert_eq!(l6.eax, 0x04, "exactly ARAT, nothing else");
        assert_eq!(l6.ebx | l6.ecx | l6.edx, 0, "no digital thermal / power fields");
    }

    #[test]
    fn cpu_model_zeroes_amd_cache_leaves_and_keeps_invtsc_off() {
        let es = build(&intel_host(), CpuModel::SkylakeClientV4);
        for f in [0x8000_0005u32, 0x8000_0006] {
            let e = find(&es, f, 0);
            assert_eq!(e.eax | e.ebx | e.ecx | e.edx, 0, "AMD cache leaf {f:#x} zeroed");
        }
        // Leaf 0x80000007 must be all zero: qemu's Skylake-Client-v4/host models report EDX=0
        // (invtsc=False). Setting bit 8 makes Linux mark TSC CONSTANT_TSC and switch to raw TSC,
        // which is not synchronized on AMD hosts.
        let e7 = find(&es, 0x8000_0007, 0);
        assert_eq!(e7.eax | e7.ebx | e7.ecx | e7.edx, 0, "0x80000007 all zero (invtsc off)");
    }

    #[test]
    fn cpu_model_clears_tsc_deadline_when_unavailable() {
        let es = build_cpu_model(&intel_host(), false, 0, 1, 0, CpuModel::SkylakeClientV4, false, &Default::default());
        assert_eq!(find(&es, 1, 0).ecx & (1 << 24), 0, "TSC_DEADLINE clear when cap unavailable");
        let es2 = build_cpu_model(&intel_host(), true, 0, 1, 0, CpuModel::SkylakeClientV4, false, &Default::default());
        assert_ne!(find(&es2, 1, 0).ecx & (1 << 24), 0, "set when available");
    }

    #[test]
    fn host_model_passthrough_is_verbatim() {
        let host = amd_host();
        let es = build_cpu_model(&host, true, 0, 2, 2_300_000, CpuModel::Host, false, &Default::default());
        assert_eq!(es.len(), host.len(), "host model passes the host table through");
        assert_eq!(find(&es, 2, 0).eax, 0, "no model transformation for host");
        assert_eq!(find(&es, 1, 0).eax, 0x00a10f11);
    }

    #[test]
    fn cpu_features_policy_is_driven_by_config_not_env() {
        use easy_hypervisor_config::CpuFeatures;
        let host = intel_host();
        let base = build_cpu_model(&host, true, 0, 1, 2_300_000, CpuModel::SkylakeClientV4, false, &CpuFeatures::default());
        let no_avx2 = build_cpu_model(&host, true, 0, 1, 2_300_000, CpuModel::SkylakeClientV4, false,
            &CpuFeatures { no_avx2: true, ..Default::default() });
        assert_ne!(find(&base, 7, 0).ebx & (1 << 5), 0, "AVX2 on by default");
        assert_eq!(find(&no_avx2, 7, 0).ebx & ((1 << 5) | (1 << 3) | (1 << 8)), 0, "no_avx2 masks AVX2/BMI1/BMI2");
        let no_fsgs = build_cpu_model(&host, true, 0, 1, 2_300_000, CpuModel::SkylakeClientV4, false,
            &CpuFeatures { no_fsgsbase: true, ..Default::default() });
        assert_eq!(find(&no_fsgs, 7, 0).ebx & 1, 0, "no_fsgsbase masks bit 0");
        let safe = build_cpu_model(&host, true, 0, 1, 2_300_000, CpuModel::SkylakeClientV4, false,
            &CpuFeatures { safe_cpu: true, ..Default::default() });
        assert_eq!(find(&safe, 7, 0).ebx, 0, "safe_cpu blanks leaf 7 EBX");
        // Closed models expose qemu's self-consistent XCR0=0x7 XSAVE layout, never the host's
        // AVX-512/PKRU subleaves or its larger max size.
        let d0 = find(&base, 0xd, 0);
        assert_eq!((d0.eax, d0.ebx, d0.ecx, d0.edx), (0x7, 0x340, 0x340, 0), "XCR0=7 layout");
        let d1 = find(&base, 0xd, 1);
        assert_eq!((d1.eax, d1.ebx), (0x7, 0x340), "XSAVEOPT/XSAVEC/XGETBV1, XSAVES cleared");
        let d2 = find(&base, 0xd, 2);
        assert_eq!((d2.eax, d2.ebx), (0x100, 0x240), "YMM component size/offset");
        assert!(base.iter().all(|e| e.function != 0xd || e.index <= 3),
            "no host AVX-512/PKRU subleaves leak through");
        let raw = build_cpu_model(&host, true, 0, 1, 2_300_000, CpuModel::SkylakeClientV4, false,
            &CpuFeatures { raw_xsave: true, ..Default::default() });
        assert_ne!(find(&raw, 0xd, 0).eax & !7, 0, "raw_xsave passes the host XCR0 layout");
    }

    #[test]
    fn x86_64_v3_baseline_is_complete_on_intel_and_amd_hosts() {
        // x86-64-v3 psABI baseline: the exact feature bits a v3 guest (or a v3 binary it runs)
        // may rely on. On ANY v3-capable Intel or AMD host the closed x86-64-v3 model must expose
        // every one of them, plus the self-consistent XCR0=7 XSAVE layout, and must never leak
        // AVX-512 or TSX.
        use easy_hypervisor_config::CpuFeatures;
        for (name, host) in [("intel", intel_host()), ("amd", amd_host())] {
            let es = build_cpu_model(&host, true, 0, 1, 2_300_000, CpuModel::X8664V3, false,
                &CpuFeatures::default());
            let l1 = find(&es, 1, 0);
            // leaf 1 ECX: SSE3, PCLMUL, SSSE3, FMA, CX16, SSE4.1, SSE4.2, MOVBE, POPCNT, XSAVE,
            // AVX, F16C. (OSXSAVE bit 27 is dynamic: KVM/WHPX mirror CR4.OSXSAVE.)
            for (bit, feat) in [(0, "SSE3"), (1, "PCLMUL"), (9, "SSSE3"), (12, "FMA"),
                                (13, "CX16"), (19, "SSE4.1"), (20, "SSE4.2"), (22, "MOVBE"),
                                (23, "POPCNT"), (26, "XSAVE"), (28, "AVX"), (29, "F16C")] {
                assert_ne!(l1.ecx & (1 << bit), 0, "{name}: v3 requires leaf1.ecx {feat}");
            }
            assert_eq!(l1.ecx & (1 << 27), 0, "{name}: OSXSAVE stays dynamic");
            // leaf 7 EBX: FSGSBASE, BMI1, AVX2, SMEP, BMI2, ERMS, INVPCID; no HLE/RTM/AVX-512.
            let l7 = find(&es, 7, 0);
            for (bit, feat) in [(0, "FSGSBASE"), (3, "BMI1"), (5, "AVX2"), (7, "SMEP"),
                                (8, "BMI2"), (9, "ERMS"), (10, "INVPCID")] {
                assert_ne!(l7.ebx & (1 << bit), 0, "{name}: v3 requires leaf7.ebx {feat}");
            }
            assert_eq!(l7.ebx & ((1 << 4) | (1 << 11)), 0, "{name}: no TSX (HLE/RTM)");
            assert_eq!(l7.ebx & 0x7fff_0000, 0, "{name}: no AVX-512 in leaf7.ebx");
            // leaf 0x80000001: LAHF_LM + LZCNT/ABM, SYSCALL/NX/RDTSCP/LM.
            let e1 = find(&es, 0x8000_0001, 0);
            assert_ne!(e1.ecx & ((1 << 0) | (1 << 5)), 0, "{name}: LAHF_LM + ABM");
            assert_ne!(e1.edx & ((1 << 11) | (1 << 20) | (1 << 27) | (1 << 29)), 0,
                "{name}: SYSCALL/NX/RDTSCP/LM");
            // XSAVE layout: fixed XCR0=0x7, no host AVX-512/PKRU subleaves.
            let d0 = find(&es, 0xd, 0);
            assert_eq!((d0.eax, d0.ebx, d0.ecx, d0.edx), (0x7, 0x340, 0x340, 0),
                "{name}: XCR0=7 layout");
            let d1 = find(&es, 0xd, 1);
            assert_eq!(d1.eax & 0xf, 0x7, "{name}: XSAVEOPT/XSAVEC/XGETBV1, XSAVES cleared");
            assert_eq!(d1.eax & !0xf, 0, "{name}: no XFD leak");
            assert!(es.iter().all(|e| e.function != 0xd || e.index <= 3),
                "{name}: no host AVX-512/PKRU subleaves leak through");
        }
        // A host lacking XSAVES/XSAVEC (early AMD Zen) must not be told it has them.
        let mut old_amd = amd_host();
        for e in old_amd.iter_mut() {
            if e.function == 0xd && e.index == 1 {
                e.eax = 0x3; // XSAVEOPT | XSAVEC only
            }
        }
        let es = build_cpu_model(&old_amd, true, 0, 1, 2_300_000, CpuModel::X8664V3, false,
            &CpuFeatures::default());
        assert_eq!(find(&es, 0xd, 1).eax, 0x3, "0xD/1 feature word is capability-ANDed");
        // XSAVES stays cleared even on hosts that support it (FreeBSD/NetBSD #UD path).
        let full = build(&intel_host(), CpuModel::X8664V3);
        assert_eq!(find(&full, 0xd, 1).eax & (1 << 3), 0, "XSAVES cleared");
    }

    #[test]
    fn kvm_feature_leaf_is_model_filtered_not_host_passthrough() {
        // qemu Skylake-Client-v4 reports only kvmclock/nopiodelay/asyncpf/steal-time/pv-eoi/
        // kvmclock-stable-bit (0x0100007b); PV_SEND_IPI/PV_UNHALT/etc. are host-passthrough-only.
        for host in [intel_host(), amd_host()] {
            let es = build(&host, CpuModel::SkylakeClientV4);
            let k = find(&es, 0x4000_0001, 0);
            assert_eq!(k.eax, 0x0100_007b, "model filters KVM feature word");
            assert_eq!(k.eax & (1 << 11), 0, "PV_SEND_IPI not advertised");
            assert_eq!(k.eax & (1 << 7), 0, "PV_UNHALT not advertised");
            assert_ne!(k.eax & (1 << 0), 0, "kvmclock kept");
            assert_ne!(k.eax & (1 << 3), 0, "kvmclock2 kept");
            assert_ne!(k.eax & (1 << 24), 0, "kvmclock stable bit kept");
        }
        // host model passes it through verbatim
        let es = build(&amd_host(), CpuModel::Host);
        assert_eq!(find(&es, 0x4000_0001, 0).eax, 0x0100_7efb);
    }

    #[test]
    fn tsc_timing_leaf_added_with_tsc_khz_and_bus() {
        let mut es = build(&intel_host(), CpuModel::SkylakeClientV4);
        assert_eq!(find(&es, 0x4000_0000, 0).eax, 0x4000_0001);
        add_tsc_timing_leaf(&mut es, 2_700_000);
        let t = find(&es, 0x4000_0010, 0);
        assert_eq!(t.eax, 2_700_000, "EAX = TSC kHz");
        assert_eq!(t.ebx, 1_000_000, "EBX = APIC bus 1GHz");
        assert!(find(&es, 0x4000_0000, 0).eax >= 0x4000_0010);
        let before = es.len();
        add_tsc_timing_leaf(&mut es, 2_800_000);
        assert_eq!(es.len(), before, "no duplicate leaf");
        assert_eq!(find(&es, 0x4000_0010, 0).eax, 2_800_000, "updated in place");
    }
}
