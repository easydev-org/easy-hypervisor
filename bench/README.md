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
3. **`std::env::var_os("EASYEMU_NO_UART")` on every UART PIO exit** and
   **`EASYEMU_SERIAL_FLUSH` on every console byte** — `env::var_os` takes the process env lock and
   walks the environment. Cached in `OnceLock`.
4. **`std::env::var_os("EASYEMU_TIMER_TICK")` on every `before_run`** — same trap. Cached.

Together: cold-start guest-internal ~0.29 s → ~0.18 s; serial-flood 1-vCPU 1600 → 1145 ms. Every
change re-verified with the 7-OS sweep (all disks md5 unchanged, all guests CONNECTED).

## Multi-vCPU scaling

### Cold start vs vCPU count — end-to-end host wall (ms, median of 5, current build)

| vCPUs | ehyp | qemu | firecracker |
|------:|-----:|-----:|------------:|
| 1 | **351** | 414 | 329 |
| 2 | **322** | 403 | 308 |
| 4 | 355 | 376 | 294 |
| 8 | **434** | 388 | 298 |

(median of 6, measured with the final parallel-AP build.) ehyp is **faster than qemu at 1–2 vCPUs**
and level at 4; it **trails qemu at 8 vCPU** (434 vs 388)
— the remaining scaling gap. (Earlier this table read 422/360/434/467 for ehyp; the per-exit fixes
brought 1-vCPU to 352 and 4-vCPU to 356.) Firecracker stays ahead across the board (its 8-vCPU
cold-start ≈ 1-vCPU — near-zero per-vCPU bring-up cost).

#### 8-vCPU gap: measured per-vCPU — it is KVM_RUN-bound (not AP setup)

Two separate measurements rule out AP setup and pin it on KVM_RUN:

**(a) Parallel-AP experiment.** `spawn_ap_vcpus` measured **51 ms** at 8 vCPU (47 ms of it per-AP
CPUID/TSC/XSAVE/LAPIC/MSR programming in the main thread). Moving that setup into the spawned AP
threads cut the spawn loop to **3 ms** — yet the 8-vCPU end-to-end cold start did **not** move
(449 → 444 ms). Phase timing: `pre_ap`/`post_ap`/`bsp_loop_start` all ≤**9 ms** at 8 vCPU, so AP setup
was never on the critical path. (Refactor kept — correctness-neutral, 8 CPUs up, 191 tests, 7-OS ok.)

**(b) Per-vCPU KVM_RUN accounting** (`KvmVcpu::run` instrumented per vCPU id, dumped at BENCHREADY),
8 vCPU, one boot:

| vCPU | exits | KVM_RUN time | per-exit |
|-----:|------:|-------------:|---------:|
| v0 (BSP) | 22,639 | **370 ms** | 16.4 µs |
| v4 | 12,345 | 422 ms | 34 µs |
| v1,v2 | 100–800 | 364–406 ms | parked (long waits) |
| v3,v5,v6,v7 | ~1 | 193–424 ms | parked in KVM_RUN the whole boot |

Host wall = 460 ms; **the BSP alone is 370 ms inside `KVM_RUN`** (80% of wall), and the APs are
parked in `KVM_RUN` (1 exit = the entire SIPI wait). Guest-internal is 152 ms — the wall >> virtual
clock precisely because vCPUs block in `KVM_RUN` on SMP IPI/timer exits, and per-exit cost at 8 vCPU
(BSP 16.4 µs) is ~1.7× the 1-vCPU figure (9.5 µs) because each SMP exit does more in-kernel work.
**So the 8-vCPU gap is KVM_RUN-bound** (same floor as the serial flood), not ehyp device or AP-setup
work. At 1 vCPU the same probe gives BSP 34,664 exits / 331 ms / 9.5 µs — matching the standalone
serial measurement.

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

| vCPUs | ehyp (before) | ehyp (after fixes) | qemu | firecracker |
|------:|--------------:|-------------------:|-----:|------------:|
| 1 | 1600 ms | 1145 ms | 960 ms | 734 ms |
| 4 | 1024 ms | 1010 ms | 832 ms | 663 ms |

Corrected conclusion: ehyp scales fine with vCPUs (**no collapse**) but is slower than qemu/FC on a
serial-heavy workload. Two real per-exit costs were found and fixed (see the "per-exit hot-path"
section): a dead `SystemTime::now()` per exit and an `std::env::var_os` per exit — together they
took 1-vCPU serial flood from **1600 → 1145 ms** (~1.65× → ~1.19× qemu). The residual is per-exit
profile (300 K exits, 1 vCPU): `before_run` ≈ 8 ms (was 390 ms), `handle_exit`+`drive` ≈ 193 ms, and
**`vcpu.run()` (KVM_RUN) ≈ 1091 ms** — the guest emits ~2 PIO exits per character (LSR read + THR
write) and each is a full VM exit, so the rest is exit-rate-bound and mostly inherent. Buffering the
serial sink did not help (cost is the exits, not the file syscall); wiring GSI4 through an irqfd
regressed the 4-vCPU case.

The earlier "≥4 vCPUs → 30× collapse / livelock" claim was wrong and is retracted: it was the guest
tty path, not ehyp.

#### Is the remaining gap the KVM_RUN floor? Directly measured — NO, ehyp takes more exits

Initial per-VMM timing (instrumented `KvmVcpu::run`) showed ehyp wall linear in its KVM-exit count
(R=500: 95,166 exits/306 ms; R=2000: 366,661/1148 ms ≈ 3.2 µs/exit). To settle whether qemu pays the
same exit count, qemu's exit count was measured **directly** with its own `kvm_run_exit` tracepoint
(`-trace kvm_run_exit,file=...`), on the **identical** guest:

| | chars written | total KVM exits | exits/char | LSR (0x3fd) reads | THR (0x3f8) writes |
|---|---:|---:|---:|---:|---:|
| **qemu** | 128,034 | **222,761** | **1.74** | ~111 K | ~111 K |
| **ehyp** | 128,034 | **366,661** | **2.86** | **180,990** | **178,736** |

**The earlier "same exit count, so it's the KVM_RUN floor" conclusion was wrong and is retracted.**
Same guest, same 128,034 bytes, but ehyp takes **1.65× more KVM exits**. The port histogram shows why:
ehyp generates **~1 LSR read + 1 THR write per character (≈2 exits/char)** — it does *not* use the
16550 FIFO path the Linux console driver uses for bulk TX — whereas qemu's guest runs the
`serial8250_console_fifo_write` path (~1 LSR poll per ~16 bytes), giving ~1.74 exits/char. The excess
is therefore **real, ehyp-side behaviour, and reducible**: the guest must take the
`serial8250_console_fifo_write` path (write a burst per one LSR poll) instead of per-char polling.

**Root cause, pinned from the guest boot log:**

| | guest 8250 probe line | port path |
|---|---|---|
| qemu | `00:00: ttyS0 I/O:0x3f8 (irq = 49)` | **ACPI/platform-probed** → `serial8250_config_port` → `fifosize=16` → FIFO console write |
| ehyp | `serial8250: ttyS0 I/O:0x3f8 (irq = 4)` | **legacy ISA fallback** → `fifosize=1` → per-char `serial8250_console_putchar` |

Both detect a 16550A, and ehyp's IIR read returns the FIFO bits (0xC1/0xC2, verified), but the guest
still uses the legacy ISA port (`serial8250:` prefix, `irq = 4`) rather than the ACPI platform device
(`00:00:`, `irq = 49` as qemu's DSDT gives COM1 a high GSI). The platform-probe path is what runs the
FIFO autoconfig and sets `fifosize=16`. So the fix is a **firmware/ACPI change** on ehyp: present
COM1 as a platform device whose `_CRS` IRQ is a non-ISA/virtual GSI (qemu uses 49), with the UART IRQ
routed to that GSI (MADT interrupt-source-override / IOAPIC2), so Linux's `serial8250_acpi` probes it
and enables the FIFO console write. That touches ACPI `_CRS` + MADT ISO + IRQ routing together and
must be validated against all 7 OSes (a wrong ISO hangs every guest's serial), so it is a **larger
firmware change, not implemented in this step** — this note records the exact cause and target so it
can be done safely next.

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

## Why async is still the right architecture

The async model (one thread per vCPU + a reactor thread, tokio) is what lets io_uring/eventfd/VNC/net
work at device boundaries — exactly OpenVMM's shape. The mistake was letting async tax the *IO-exit
hot path*, which has no real await. Correct split: **sync fast path for CPU/IO exits, async only where
work actually blocks**. Further headroom (not yet taken): drop the global `devices.lock()` for the
single-vCPU case, and coalesce serial PIO.
