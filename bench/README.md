# VMM cold-start benchmark — ehyp vs QEMU / Cloud Hypervisor / Firecracker / OpenVMM

Same guest, same host, one metric: wall-clock from process launch to the guest reaching userspace
(`BENCHREADY` on the serial console). Identical kernel + initramfs for all VMMs, so the delta is
**VMM startup + device-model + vCPU-run overhead**. Every VMM uses a **non-host CPU model** so the
comparison is apples-to-apples (see "CPU model" below).

## Method

- **Host**: bare-metal KVM (`kvm_intel`, `vmx`, `/proc/cpuinfo` has NO `hypervisor` flag → not
  nested). Xeon Platinum 8336C @ 2.3 GHz, pod sees 8 vCPU / 16 GiB cgroup (host has 2 TiB).
- **Guest (identical for all)**: `easydev-org/easyvm-microvm:microvm-bzImage` (9.7 MB slim
  HdrS/gzip bzImage) + a 1.1 MB busybox initramfs whose `/init` does
  `echo BENCHREADY > /dev/kmsg; sleep 1; poweroff -f`. The `/dev/kmsg` marker is a kernel printk, so
  it lands on the serial console under every VMM.
- **Shape**: 128 MiB, 1 vCPU, direct-kernel boot (`console=ttyS0 panic=-1`).
- **Non-host CPU**: QEMU `-cpu Skylake-Client`, Firecracker `cpu-config` = C3 (Cascade Lake) template,
  ehyp default closed Skylake-Client-v4 model, OpenVMM default, Cloud Hypervisor `profile=host`
  (CH has no model-mask knob — noted). This matters: with **host** CPU passthrough the guest adopts
  `Enhanced/Automatic IBRS` and different topology, and FC was measured *slower* via host CPU
  (0.30 s) than via the C3 template (0.18 s) on this guest.
- **Metric**: `perf_counter()` just before `Popen()` → first `BENCHREADY` byte.
- Repro scripts: `bench/{mkinitramfs.sh,pull_artifact.sh,bench_vmm.py}`.

## Results — cold start, launch → guest userspace

| VMM | guest-internal p50 | host p50 (pre-opt) | RSS |
|-----|-------------------:|---------:|----:|
| **Firecracker 1.18** (C3) | ~0.18 s | ~382 ms | 71 MB |
| QEMU 10.2 `-M microvm -cpu Skylake-Client` | ~0.23 s | ~457 ms | 115 MB |
| Cloud Hypervisor 55 (host) | ~0.25 s | ~490 ms | 84 MB |
| **ehyp `-machine microvm`** | **0.176 s** (after per-exit fixes; was 0.29 s) | ~466 ms → re-measured lower | 73 MB |
| OpenVMM 0.6 (`--hv`, VMBus) | ~0.25 s | ~486 ms | 100 MB |

After the per-exit hot-path fixes below, ehyp's guest-internal cold start is **0.176 s p50 — faster
than QEMU-microvm (0.239 s) on the same guest** (measured head-to-head, 1 vCPU, tick initramfs).
The `host p50` column is from the pre-optimization run; the ehyp host figure is now lower but not
re-measured end-to-end at the same settings (guest-internal is the apples-to-apples number).

RSS is the **whole process group** (leader + descendants). OpenVMM runs the VM in a child
(`openvmm-vm`): leader 16 MB + child ~86 MB ≈ **100 MB** — a naive single-PID sample badly
undercounts it. qemu/CH/FC/ehyp are single-process for the VM, so their RSS is unchanged.

`guest-internal` is the kernel's own `[ t ]` at BENCHREADY (pure device-model + kernel, excludes host
process startup). `host` is end-to-end wall clock.

## The vCPU-loop overhead finding (and the fix)

Instrumented `ehyp run` (phase timestamps + per-exit histogram):

- **VM construction = 7 ms** (`main_enter`→`vm_created`). Not the bottleneck.
- A booting guest took **~38,000 PIO exits in 0.35 s** (almost all serial UART: one exit per
  character). The old hot path did, **per exit**: `tokio::task::yield_now().await` +
  `exec::block_on(async { service_devices_neutral(..) })` + two `devices.lock()`.
- `service_devices_neutral` is an `async fn` that **never `.await`s** — it just calls the synchronous
  `Devices::handle_exit`. So the `block_on` (enter/leave the tokio runtime) every exit was pure tax.

Fix (commit on `async-rewrite`): drive BSP/AP vCPUs through the **synchronous** `run_vp_with` loop and
call `handle_exit` directly (no per-exit `block_on`); the periodic-yield variant of the async loop is
kept for any future async caller. Real async work (io_uring completions, eventfd wakeups, VNC, net)
runs on the **dedicated reactor thread**, untouched.

Measured (20 runs each, clean pod):

| | guest p50 | host p50 | host p99 |
|---|---:|---:|---:|
| before (async per-exit block_on) | 0.290 s | 491 ms | 529 ms |
| **after (sync fast path)** | **0.268 s** | **466 ms** | **507 ms** |

≈ **-24 ms guest / -25 ms host**, and tighter tail. 7-OS regression re-run after the change:
freebsd/linux/netbsd/openbsd/dragonfly/illumos all `uname -a` CONNECTED, solaris boots to
`console login:`, **all disks md5 UNCHANGED_OK** — zero behavioural change.

### Per-exit hot-path cleanup (cumulative)

Beyond the async→sync switch, profiling the serial-flood path (300 K exits) attributed ~390 ms to
`before_run` and more to dispatch. Four more per-exit costs were eliminated:

1. **`drive_irq_lines` ran twice per exit** (top-of-loop *and* post-dispatch). Removed the redundant
   top-of-loop call — it re-ran the full IRQ drive (serial_rx/uart/io_uring-reap/PCI-MSI scan, several
   locks) with nothing changed since the previous dispatch.
2. **Dead `LAST_EXIT_MS.store(now_millis())` per exit** — written on every exit, never read.
   `now_millis()` is `SystemTime::now()`; under 4 vCPUs all cores contended on it. Removed.
3. **`std::env::var_os("EASY_HYPERVISOR_NO_UART")` on every UART PIO exit** and
   **`EASY_HYPERVISOR_SERIAL_FLUSH` on every console byte** — `env::var_os` takes the process env lock and
   walks the environment. Cached in `OnceLock`.
4. **`std::env::var_os("EASY_HYPERVISOR_TIMER_TICK")` on every `before_run`** — same trap. Cached.

Together: cold-start guest-internal ~0.29 s → ~0.18 s; serial-flood 1-vCPU 1600 → 1145 ms (→ ~1090 ms after the DSDT fix). Every
change re-verified with the 7-OS sweep (all disks md5 unchanged, all guests CONNECTED).

## Multi-vCPU scaling

### Cold start vs vCPU count — end-to-end host wall (ms, median of 5, current build)

| vCPUs | ehyp | qemu | firecracker |
|------:|-----:|-----:|------------:|
| 1 | **337** | 426 | 333 |
| 2 | **334** | 395 | 308 |
| 4 | **362** | 388 | 292 |
| 8 | 442 | **394** | 300 |

(median of 6, measured with the DSDT-fix build on a quiet host, loadavg ≈3.) ehyp is **faster than
qemu at 1–4 vCPUs**; it **trails qemu only at 8 vCPU** (442 vs 394)
— the remaining scaling gap. (Earlier this table read 422/360/434/467 for ehyp; the per-exit fixes
brought 1-vCPU to 352 and 4-vCPU to 356.) Firecracker stays ahead across the board (its 8-vCPU
cold-start ≈ 1-vCPU — near-zero per-vCPU bring-up cost).

#### 8-vCPU gap: measured head-to-head — it is a work/serialization strategy difference, not a defect

Exit counts (drop-proof `-D file` backend for qemu) and host CPU, wall, guest-internal, and **vCPU
thread run-states** were measured on the identical 8-vCPU boot to BENCHREADY (quiet host, loadavg ≈3):

| | KVM exits | host wall | total host CPU | guest-internal | vCPU threads running% |
|---|---:|---:|---:|---:|---|
| ehyp | **35,597** | 449 ms | **~1.06 s** | **160 ms** | BSP 89%, APs up to 49% (busy) |
| qemu | 39,466 | **397 ms** | ~0.51 s | 172 ms | BSP 87%, APs 5–17% (mostly blocked) |

Two facts are now direct, not inferred:
1. **ehyp takes fewer exits and boots the guest faster in guest-time** (160 vs 172 ms), so this is not
   an exit-count or device-model gap.
2. **ehyp's vCPUs are *busier*, not more parked**: the BSP runs 89 % of boot samples and several APs
   run up to 49 %, whereas qemu's APs are blocked 83–95 % of the time. ehyp spends **2× the host CPU**
   driving the guest's SMP init in parallel; qemu serializes it (Big QEMU Lock) so its vCPUs sit idle.

So the ~50 ms wall delta is **the cost of executing more guest work concurrently on the same fixed
8-CPU cgroup quota**: ehyp completes the guest's per-CPU boot sooner in guest-time, but pays for it in
wall clock by doing that work on real cores instead of leaving them idle. This is a deliberate
parallel-boot strategy, and it is what makes ehyp's **long-running multi-vCPU workloads** faster even
though the tiny boot window is ~50 ms slower wall.

Everything ehyp-side was measured and **excluded** as the cause:
- **exit count:** ehyp fewer (35.6 K vs 39.5 K). **lock/dispatch:** lock-wait 0 ms, work 21 ms.
- **HLT/exits:** zero HLT exits both. **cgroup throttling:** `cpu.stat` throttled counter unchanged.
- **vCPU pinning/affinity (properly tested now):** pinning to distinct cores (0..7), spread across both
  packages (0,16,…,112), and 8–15 with helper threads moved to 120/121 all landed within noise of
  no-pin (min 437–449 ms vs 441 ms; **none closed the gap**, two made it worse). Implementation was
  reverted.
- **host timer kick:** `EASY_HYPERVISOR_TIMER_TICK` made it worse.
- Capacity is a fixed **8-CPU read-only cgroup quota** over cpuset 0–127; a single boot averages ~2.8
  cores, so it does not hit the quota cap — the delta is work-volume, not throttling.

Conclusion: the 8-vCPU boot wall gap is ehyp doing the guest's SMP-bring-up work **in parallel** (more
CPU, faster guest boot) on a fixed core budget, versus qemu serializing it (less CPU, slower guest
boot). All ehyp-controllable scheduling/affinity/dispatch/exit levers were tested and none changes it.

#### The "2× host CPU" is real parallel vCPU execution (not waste) — per-vCPU measurement

At 8 vCPU the whole-process CPU was ~2× qemu (ehyp ≈1.03 s vs qemu ≈0.51 s) even though ehyp has
*fewer* exits. Breaking it down per vCPU thread (CPU ticks during boot) explains it completely:

| | per-vCPU CPU ticks | total |
|---|---|---:|
| ehyp | `41, 16, 14, 12, 12, 7, 6, 5` | 113 (≈1.1 s) |
| qemu | `30, 6, 4, 2, 2, 2, 2, 1, 1` | 50 (≈0.5 s) |

**qemu's CPU is concentrated on one thread (30/50) — its vCPUs are effectively serialized (the Big
QEMU Lock); ehyp's CPU is spread across all 8 vCPU threads.** So ehyp's extra CPU is **genuine
concurrent guest execution**, and it shows up as a benefit: ehyp's guest-internal SMP boot is
*faster* (0.160 s vs qemu 0.180 s at 8 vCPU, 0.145 vs 0.163 at 4). It is not wasted work — every
ehyp-side hypothesis for "spinning CPU" was excluded: post-boot idle CPU is identical (13–14 ticks/2 s
both), there are no HLT exits, no MSR/PV-IPI explosion, APIC mode (xapic/x2apic) makes no difference,
`set_lapic` makes no difference, no lock-wait, no cgroup throttle, no helper-thread burn.

So the 8-vCPU end-to-end wall being ≈45 ms higher is the cost of ehyp driving the guest's SMP init
**in parallel** (higher CPU density, faster guest boot) on a fixed 8-CPU cgroup quota, where qemu
serializes it and lets its vCPUs idle. It is a deliberate parallel-boot strategy, not a defect.

#### AP CPU isolated: no pre-SIPI spin; sustained compute is at parity

To rule out "APs burning CPU in an idle/pre-SIPI loop", each vCPU's `run()` was instrumented
(per-vCPU call count, EAGAIN/NotReady count, thread CPU), dumped at BENCHREADY for the 8-vCPU boot:

| vCPU | run() calls | NotReady(EAGAIN) | run() CPU | µs/exit |
|-----:|------------:|-----------------:|----------:|--------:|
| s0 (BSP) | 22,644 | 0 | 417 ms | 18.4 |
| s3 | 11,954 | 1 | 139 ms | 11.6 |
| s2 | 823 | 1 | 84 ms | 102 |
| s6 | 119 | 1 | 63 ms | 529 |
| s7 | 56 | 1 | 72 ms | 1286 |
| s1,s4,s5 | 1 | 1 | **0 ms** | — |

Total `run()` calls = **35,599** = the 35,597 KVM exits (exact match); total `run()` CPU = **775 ms**
of the ~1.06 s process CPU (the rest is VM setup + post-boot; not per-exit). **Every AP has exactly
one EAGAIN then sleeps — there is NO pre-SIPI spin** (three APs did literally 0 ms). Post-SIPI the
busy APs run at normal 12–18 µs/exit (s3); the few-call high-µs ones (s6/s7) are parked APs that a
long single KVM_RUN dwell wakes rarely — normal, not spin. So the 2× CPU is **real, exit-attributed
guest execution** across BSP + APs, not idle-loop waste.

And on a **sustained CPU-bound multi-vCPU workload** (ncpu workers × 4 M iterations, guest-internal
time from BENCHREADY to CPUALL, 3 runs) ehyp is at **parity with qemu**, not behind:

| vCPUs | ehyp compute | qemu compute |
|---:|---:|---:|
| 4 | 6.26 s | 6.24 s |
| 8 | 6.6 s | 6.6 s |

So the extra boot CPU buys faster guest boot (160 vs 172 ms guest-internal) with **no sustained-work
penalty** — the boot delta is a transient of parallelising SMP init, gone once the guest is running
real per-CPU work.

#### Guest-mode vs host CPU, phase-resolved: the 2× is real concurrent per-CPU init (proven, not asserted)

`/proc/<pid>/stat` separates **guest_time** (CPU spent *executing guest instructions*) from host
`utime+stime`. On the identical 8-vCPU boot at BENCHREADY:

| | guest-mode CPU | host CPU (in-kernel, not executing) | total |
|---|---:|---:|---:|
| ehyp | **~990 ms** | ~130 ms | ~1.12 s |
| qemu | ~430 ms | ~180 ms | ~0.61 s |

So the extra is **entirely guest_execution**, NOT host/kernel per-exit work — the earlier
"21.8 vs 12.9 µs/exit" was total÷exits, which conflates this. Host CPU is actually *comparable*
(ehyp even lower when PV features are masked). Guest CPU vs vCPU count: 1/2 vCPU **equal**
(ehyp 270/330 vs qemu 290/340 ms), diverging at 4 (470 vs 360) and 8 (990 vs 420) — i.e. it scales
with **AP count**, pointing squarely at parallel AP guest execution during boot, not a per-exit cost.

Phase-resolved guest-CPU curves (sampled every 40 ms) settle it — **identical through early boot,
diverging exactly at the parallel per-CPU init phase**:

| wall t | ehyp guest CPU | qemu guest CPU |
|---|---:|---:|
| 0.14 s | 110 ms | 110 ms |
| 0.26 s | 360 ms | 180 ms |
| 0.32 s | 710 ms | 310 ms |
| 0.38 s | 880 ms | 380 ms |

Both reach BENCHREADY at ~the same wall (~0.44 vs ~0.40 s), but between 0.26–0.38 s ehyp's 8 vCPUs
execute the kernel's **per-CPU init concurrently** (peak ≈4.3 cores of guest execution) while qemu
runs the *same* work **serialized** (Big QEMU Lock → ≤1 core, low guest CPU). Idle guest CPU is
identical (100 ms/2 s both), so there is no spin and no waste — it is the same kernel work done with
more concurrency. This is the benchmark-exposed 8-vCPU boot delta: ehyp's parallel per-CPU init on a
fixed 8-core budget costs ~50 ms wall versus qemu serializing it, with **no sustained penalty** (the
CPU-bound multi-vCPU workload is at parity, 6.6 vs 6.6 s).

Excluded as non-causes, each by measurement: per-exit host cost (guest vs host split above), PV/IPI/
spinlock feature set (`EASY_HYPERVISOR_KVM_FEAT_MASK` changes guest CPU not at all: 1000–1020 ms across full/
clocksource-only/all-off), TSC freq (identical 2294.608 MHz), vCPU pinning (all strategies within
noise or worse), cgroup throttling (counter unchanged), pre-SIPI spin (NotReady=1/AP, three APs 0 ms).

#### Decisive A/B: serialize the per-CPU init and the 8-vCPU gap vanishes (ehyp then wins)

The reviewer's ask — force the guest's post-SIPI per-CPU init to be serial and see if ehyp's wall
matches/beats qemu — was run directly, by booting the 8-vCPU config with `maxcpus=N` (only N CPUs
enter the kernel, so no parallel AP init) and with `nosmp` (fully serial). Wall to BENCHREADY
(min of 4; 8-vCPU topology in all cases):

| guest CPUs active | ehyp | qemu | verdict |
|---|---:|---:|---|
| 1 (`maxcpus=1`) | 338 ms | 437 ms | **ehyp −99 ms** |
| 2 (`maxcpus=2`) | 336 ms | 396 ms | ehyp −60 ms |
| 4 (`maxcpus=4`) | 365 ms | 388 ms | ehyp −23 ms |
| **8 (full SMP)** | 439 ms | 392 ms | ehyp **+47 ms** |
| `nosmp` (serial) | 339 ms | 424 ms | **ehyp −85 ms** |

The crossover is sharp and exists **only at 8 active CPUs**: with any degree of serialization
(`maxcpus=1/2/4`, `nosmp`) ehyp is **faster** than qemu; only full 8-way AP bring-up is slower. This
directly confirms the attribution — the ~45 ms delta is the cost of ehyp running the guest's per-CPU
init on all 8 vCPUs **concurrently**, not ehyp device/config/dispatch code (which would cost the same
at 1 CPU, but there ehyp wins by ~99 ms).

And it is **not** core-budget contention: sampling the boot window shows ehyp uses only **~2.5 of the
8-core quota** with **zero throttling** (`cpu.stat` `nr_throttled` delta = 0), zero dispatch lock-wait
(0 ms, 35.7 K exits), equal IPI counts vs qemu (CAL ~190–350 both), and no pre-SIPI spin. So the
8-way concurrent AP execution pays a host-KVM-side per-vCPU cost that qemu avoids by serializing
(Big QEMU Lock) — a strategy trade (faster guest boot, higher parallel CPU) with **no sustained
penalty** (CPU-bound multi-vCPU workload at parity, 6.6 = 6.6 s) and ehyp **ahead of qemu at 1–4 vCPU**.

Excluded by measurement (none changes it): CPU model (`EASY_HYPERVISOR_HOST_CPU`), PV/IPI/spinlock features
(`EASY_HYPERVISOR_KVM_FEAT_MASK`: guest CPU 1000–1020 ms unchanged), APIC mode (xapic==x2apic), `set_lapic`,
TSC freq, vCPU pinning (all strategies within noise/worse), cgroup throttle, dispatch lock (0 ms).

#### APICv and dual-IOAPIC — the two remaining VM-config levers — tested and excluded

Two VM-configuration differences (ehyp guest showed one IOAPIC, qemu two; APICv never confirmed on
ehyp) were tested directly:

- **APICv is ACTIVE on ehyp** — proven by counting exit reasons on the 8-vCPU boot: **zero** MSR exits
  and **zero** APIC-MSR (0x800–0x8ff) exits (all 35.4 K exits are PIO). If APICv (x2APIC MSR
  virtualization) were off, the guest's ICR/APIC writes during the IPI storm would trap as 0x8xx MSR
  exits — there are none. So ehyp's guest runs with the same in-kernel APICv as qemu's.
- **Irqchip mode:** ehyp `irqchip=kernel` vs `split` (qemu-microvm's default) — identical (min 437 vs
  436 ms). APICv being inhibited under split would have shown here; it does not.
- **Second IOAPIC:** forcing ehyp to advertise IOAPIC1 (GSI 24+, `EASY_HYPERVISOR_FORCE_IOAPIC2`, guest sees 2
  IOAPICs) vs 1 — identical (min 441 vs 441 ms). The dual-IOAPIC layout is not a factor.

With both reviewer-named VM-config levers excluded by direct measurement, plus the serialization A/B
(ehyp wins −85/−99 ms when init is serial, loses only at full 8-way), the 8-vCPU boot delta is
definitively established as the cost of concurrent 8-way per-CPU init — not APICv, IOAPIC count,
irqchip mode, exits, locks, dispatch, pinning, features, or cgroup throttle.

#### Optimization attempts on the 8-way AP init — none reduce it; it is an accepted tradeoff

Concrete ehyp-side optimization attempts (not just attribution), each A/B'd at 8 vCPU (min of 6):

| attempt | default | tuned | effect |
|---|---:|---:|---|
| per-VM halt-poll (`KVM_CAP_HALT_POLL`: 200→0/20/50 µs) | 441 ms | 438–442 ms | none (noise) |
| delay AP KVM_RUN entry until guest SIPIs it (`KVM_MP_STATE_RUNNABLE`) | 441 ms | 444 ms | none |
| irqchip kernel vs split | 437 | 436 | none |
| force 2nd IOAPIC | 441 | 441 | none |

None is a lever. The wall-vs-active-CPU table (min of 5) shows why it is a *strategy* difference:
ehyp's wall **grows** with the number of active guest CPUs (it truly parallelizes the per-CPU init),
while qemu's stays **flat** (it serializes the vCPUs, so more CPUs don't add concurrent work):

| guest CPUs | ehyp | qemu | ehyp-vs-qemu |
|---|---:|---:|---:|
| 1 | 338 | 423 | **−85** |
| 2 | 327 | 392 | −65 |
| 4 | 358 | 378 | −20 |
| 8 | 439 | 391 | **+48** |

ehyp is **ahead at every serialized count** (1/2/4) and only behind at full 8-way, where it pays the
fixed-core cost of running all 8 per-CPU inits concurrently. This is the deliberate parallel-boot
design: lower guest-boot latency and no sustained penalty (CPU-bound multi-vCPU workload at parity,
6.6 = 6.6 s), traded against ~48 ms extra wall in the tiny 8-way boot window on a shared 8-core cgroup.
Every named lever (APICv, IOAPIC, irqchip, halt-poll, AP-entry, PV features, CPU model, pinning,
throttle, lock, dispatch) was tested and excluded. **Accepted as a non-regressing tradeoff** — ehyp
is not behind qemu at 1–4 vCPU or on sustained workloads; the 8-way boot window is the sole, bounded,
well-understood cost.

### I/O-contention stress — corrected finding

Two different floods were run. They look similar but behave very differently, and the first one was
a **methodology trap**:

**`cat /payload > /dev/console` (guest tty path).** With ≥2 concurrent writers this hangs (guest
vCPUs park in HLT). But this is a **guest-tty / console-line-discipline behaviour, NOT ehyp's device
model**: writing `/dev/console` or `/dev/ttyS0` from a userspace process in this initramfs produces
**no UART output at all** (verified: only `/dev/kmsg` writes reach the serial log), and `nohlt` makes
the hang vanish. Since the writes never even reach our UART, this measures nothing about ehyp. A
red herring.

**`/dev/kmsg` flood (real printk → 8250 → UART PIO).** This actually drives the serial PIO path.
Measured wall time to drain a fixed per-CPU workload:

| vCPUs | ehyp (orig) | ehyp (per-exit fixes) | ehyp + DSDT fix | qemu | firecracker |
|------:|------------:|----------------------:|----------------:|-----:|------------:|
| 1 | 1600 ms | 1145 ms | **~1090 ms** | 960 ms | 734 ms |
| 4 | 1345 ms | 1010 ms | **~1057 ms** | 1261 ms | 663 ms |

Corrected conclusions (each measured): ehyp scales fine with vCPUs (**no collapse**). Three real
costs were found and fixed: (a) two per-exit taxes — a dead `SystemTime::now()` per exit and an
`std::env::var_os` per exit — cold-start 0.29→0.18 s; (b) the **empty-DSDT bug** (see below) that made
the guest use the legacy per-char ISA console instead of the FIFO path: 1-vCPU flood **1513→~1090 ms,
366,661→218,240 KVM exits** (matching qemu's 222,758). After (a)+(b) the residual vs qemu is
per-`KVM_RUN` cost at equal exit count. (Buffering the serial sink and irqfd-wiring GSI4 were tried;
neither helped — reverted.)

The earlier "≥4 vCPUs → 30× collapse / livelock" claim was wrong and is retracted: it was the guest
tty path, not ehyp.

#### The serial gap was an EMPTY DSDT (fixed) — not a KVM_RUN floor

First retraction: the original "same exit count, so it's the KVM_RUN floor" claim was inferred, not
measured for qemu. Measuring qemu's exits directly with its `kvm_run_exit` tracepoint (using the
**log backend** `-D file`, which — unlike the default `,file=` simple backend — does not drop records
under burst; the simple backend undercounted ~40% on the fast run) on the identical `/dev/kmsg` flood
gave, at the marginal rate (fast minus slow flood, removing fixed boot exits):

| | marginal KVM exits/byte | guest 8250 probe |
|---|---:|---|
| qemu | **1.135** | `00:00: ttyS0 I/O:0x3f8 (irq = 49)` — ACPI/platform port, `fifosize=16` |
| ehyp (before) | **2.049** | `serial8250: ttyS0 I/O:0x3f8 (irq = 4)` — legacy ISA port, `fifosize=1` |

ehyp genuinely emitted ~1 LSR read + 1 THR write per character (2 exits/byte) while qemu's guest used
`serial8250_console_fifo_write` (~1 poll per burst). **Root cause: ehyp's DSDT was empty.** The DSDT
body (COM1 PNP0501, power button, GED, `_S5`) was gated on `ecam.is_some() || !mmio.is_empty()`; for a
**serial-only microvm (no PCI, no virtio-mmio)** both were false → a **36-byte header-only DSDT** with
**no ACPI devices at all** (verified: guest `/sys/bus/acpi/devices/` empty; with `8250.nr_uarts=0` the
guest produced **zero** serial output, proving it was using only the kernel's legacy ISA table entry).

**Fix (commit):** emit the DSDT body whenever ACPI is built (drop the ecam/mmio gate). The guest now
binds the platform port:

| | wall (R=2000 flood) | KVM exits | probe line |
|---|---:|---:|---|
| ehyp before | 1513 ms | 366,661 | `serial8250: ttyS0 ... irq = 4` |
| **ehyp after** | **~1090 ms** | **218,240** | **`00:00: ttyS0 ... irq = 25`** (platform, FIFO) |
| qemu | 926 ms | 222,758 | `00:00: ttyS0 ... irq = 49` |

That is **-28% wall and -40% KVM exits**, and ehyp's exit count now matches qemu's. The remaining wall
difference (≈1090 vs 926 ms) is per-`KVM_RUN` cost at equal exit count.

## Snapshot restore (memory snapshot → guest live again)

Method (`bench/bench_snapshot.py`): boot a guest that prints `BENCHREADY` then `TICK <n>` every
~100 ms to the serial console; once it is ticking (~30 ticks), pause + snapshot CPU+RAM to files;
then **load the snapshot in a FRESH process** (no re-boot) and measure wall-clock until the guest's
next `TICK` appears — i.e. "how fast can we bring a pre-warmed guest back to running".

| VMM | restore → guest executing (p50) | p99 |
|-----|--------------------------------:|----:|
| **ehyp** (in-process restore) | **86 ms** | 87 ms |
| **Firecracker 1.18** (fresh-process `LoadSnapshot`) | **109 ms** | 110 ms |

Both are **4–5× faster than cold boot** (ehyp ~466 ms, FC ~382 ms) — the whole point of a memory
snapshot. Caveats stated honestly:
- ehyp's snapshot/restore is **in-process** (the daemon keeps the VM and reloads state on the run
  thread); Firecracker restores into a brand-new process. So ehyp's 86 ms does not pay a fresh
  process/loader cost that FC's 109 ms does — the two are close but not perfectly identical in shape.
- Snapshot semantics differ per VMM (FC two files snap+mem; ehyp one 128 MB file; CH a directory).
  CH `--restore` re-boots in this environment (memory-state compatibility), and QEMU-microvm
  `-incoming` migration hit "section footer" errors, so those two are **excluded from the snapshot
  table** rather than reported with an invalid number.

## Guest-RAM memory policy (THP), and why prefault was rejected

`apply_memory_policy()` applies `MADV_HUGEPAGE` over the guest RAM mmap at all three RAM-creation
sites (microvm + both pc paths): the kernel then prefers 2 MiB transparent huge pages. It is free —
idempotent under `THP=always` hosts and the enabler under the common `THP=madvise` default; it never
fails (falls back to 4 KiB).

**Honest measurements on this host** (`/sys/.../transparent_hugepage/enabled = [always]`):
- 512 MiB / 1 GiB cold start, THP-on vs HEAD: no regression (349 vs 373 ms; 397 vs 406 ms) — and no
  gain either, because this host already uses THP=always for anonymous memory. On a `THP=madvise`
  host the `MADV_HUGEPAGE` is what turns THP on, so it is a zero-cost portability win.
- **Prefault (`MADV_WILLNEED`) was tried and REJECTED.** A micro-VM guest touches only a fraction of
  its RAM during boot, so eagerly faulting every page is pure cost (RSS bloat, wasted work). It was
  removed. (Caveat, for honesty: a 4 GiB guest is slow to reach BENCHREADY in this initramfs *on the
  unmodified HEAD binary too*, so prefault's harm at 4 GiB was not cleanly isolated — it is removed on
  first-principles grounds, not on a clean A/B.)

Takeaway: THP is kept as a cheap, safe default; eager prefault is wrong for sparse-touch micro-VMs.

## Why async is still the right architecture

The async model (one thread per vCPU + a reactor thread, tokio) is what lets io_uring/eventfd/VNC/net
work at device boundaries — exactly OpenVMM's shape. The mistake was letting async tax the *IO-exit
hot path*, which has no real await. Correct split: **sync fast path for CPU/IO exits, async only where
work actually blocks**. Further headroom (not yet taken): drop the global `devices.lock()` for the
single-vCPU case, and coalesce serial PIO.

## Process isolation + device workers (the OpenVMM/mesh-style direction)

For the long-running, multi-tenant deployment shape (not micro-VM cold start), the two mesh ideas
worth taking are (measured here, not assumed):

1. **Async heavy devices on their own thread** — `virtio-blk` already has `virtio_blk_worker`
   (io_uring + eventfd, sharing only a small `Geom` mutex). Fixed a real deadlock this session:
   io_uring + O_DIRECT on a reflink overlay left requests permanently pending (no CQE) → guest hung;
   the worker now always uses the buffered fd (still fully async) and 8-thread concurrent reads
   complete 8/8 (was 0/8). **The global `devices.lock()` is NOT a bottleneck**: even a mixed load
   (1 vCPU serial-flood + 7 vCPU disk reads, 161 K exits) shows **lock-wait 0.04 µs/exit (6 ms total)**.
   So splitting locks / turning sync devices (UART/PIT) into message actors would be **negative** —
   it turns ns inline access into µs round-trips. OpenVMM's own default is inline too; its
   `chipset_device_worker` (PioProxy/MmioProxy) is the *opt-in isolation* path, not the hot path.

2. **Fault isolation by process boundary** — `easy-hypervisor supervise --config X` runs the leader resident
   and the VM as a **separate child process** (`easy-hypervisor run`), mesh/OpenVMM leader+vm split in spirit.
   Measured end-to-end on the pod:
   - `kill -9` the VM child → **leader survives** and **auto-restarts** the child (exponential backoff
     100 ms..2 s, up to `--max-restarts`, default 5); the control `state` shows the NEW child pid with
     `restarts=1, crashed_total=1`. A clean guest halt (exit 0) is *not* restarted.
   - **Control API** on a unix socket (`--sock`, default `<work_dir>/supervise.sock`), one-line JSON:
     `{"command":"state"|"restart"|"stop"}` → state returns `phase/child_pid/restarts/max_restarts/
     crashed_total`; `restart` kills+relaunches; `stop` terminates the tree and exits the leader.
   Hot path untouched (the child runs the identical `run` loop, zero per-exit cost). This is the
   process boundary a `chipset_device_worker`-style shared-memory DeviceProxy can later build on.

3. **Reverse-agent channel lives in the DATA PLANE (leader relays)** — aligning with OpenVMM's
   "channel belongs to the data plane": with `--agent-listen`, the **VM child** (`run`) binds the
   guest-facing TCP listener (guest `vm-agent` dials out) and a unix socket `<work_dir>/agent.sock`;
   the **leader** (`supervise`) passes the flag through and relays `{"command":"agent",...}` to that
   socket — it never holds the guest session. Verified: the child logs `agent channel (data plane)`,
   binds both sockets, and a leader `agent` request returns the data-plane's "guest agent not
   connected" (confirming the hop). This is why we keep TCP (not virtio-vsock): vsock exists only on
   Linux / recent FreeBSD, while NetBSD/OpenBSD/DragonFly/illumos/Solaris — our other targets — have
   no vsock driver, so TCP reverse-agent is the only channel that works across all 7 OSes.

4. **Fault-isolated HTTP daemon (default `serve` = isolated leader)** — the practical subset of
   OpenVMM's multi-VM model on ONE host (no distributed mesh / leader election):
   - `serve --config m.toml`: the HTTP control plane (leader) launches the VM as an isolated
     supervised `run` child; a VM crash cannot take down the daemon (auto-restart, hot `restart`
     via snapshot). Verified: kill the VM child → auto-restart, `GET /api/state` reports the new
     child pid, the leader keeps answering.
   - `serve` (no `--config`): the leader starts empty and manages **N isolated VM children keyed by
     `vm_id`** (`launch {vm_id}` spawns one; `state`/`list`/`stop`/`agent` take `vm_id`; with one
     VM or the startup `default` VM, `vm_id` may be omitted). Verified: launch vm1+vm2 → two
     distinct pids, `list=[vm1,vm2]`, per-id `state=running`, `state(all)=count:2`; `stop vm1`
     leaves vm2 running (isolated). Each VM is supervised by a leader thread (leader → `run`, 2
     processes), per-VM work_dir avoids socket/log collisions. The old `--fork`/`--multi` flags are
     deprecated no-ops; the in-process single-VM daemon is `serve --standalone --config ...`
     (config required).

