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

## Results — cold start, launch → guest userspace (p50 / p99, 20 runs)

| VMM | guest-internal p50 | host p50 | host p99 | RSS |
|-----|-------------------:|---------:|---------:|----:|
| **Firecracker 1.18** (C3) | ~0.18 s | **~382 ms** | ~388 ms | 71 MB |
| QEMU 10.2 `-M microvm -cpu Skylake-Client` | ~0.23 s | ~457 ms | ~460 ms | 115 MB |
| Cloud Hypervisor 55 (host) | ~0.25 s | ~490 ms | ~500 ms | 84 MB |
| **ehyp `-machine microvm`** | ~0.27 s | **~466 ms** | ~507 ms | 73 MB |
| OpenVMM 0.6 (`--hv`, VMBus) | ~0.25 s | ~486 ms | ~564 ms | 100 MB |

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

## Multi-vCPU scaling (and the one real killer)

### Cold start vs vCPU count (ms, host wall, 512 MiB)

| vCPUs | ehyp | qemu | firecracker |
|------:|-----:|-----:|------------:|
| 1 | 422 | 440 | 327 |
| 2 | 360 | 383 | 356 |
| 4 | **434** | 378 | 294 |
| 8 | **467** | 394 | 295 |

Cold start is fine up to 2 vCPUs; at 4–8 ehyp starts to trail (the kernel does per-CPU init in
parallel, so all VMMs get *faster* with more cores — except ehyp stops improving, a first hint of
contention).

### I/O-contention stress — the real problem

An initramfs that spawns `ncpu` workers all writing to COM1 concurrently (one PIO exit per byte)
through the shared device model. Metric: wall time to drain the flood.

| vCPUs | ehyp | qemu | firecracker |
|------:|-----:|-----:|------------:|
| 1 | 26 ms | 316 ms | 241 ms |
| 2 | 26 ms | 413 ms | 318 ms |
| 4 | **>40 s (hangs)** | 1.65 s | 1.18 s |

**This is a genuine architectural defect, not noise.** With ≥4 vCPUs doing sustained PIO, ehyp's
throughput collapses by ~30× and the run effectively livelocks (the serial flood stops advancing),
while qemu and Firecracker just slow down gracefully. Root cause: **every vCPU takes the single
`Mutex<Devices>` twice per exit** (once to service the exit, once to drive IRQ lines) — and
`std::sync::Mutex` is unfair, so under sustained 4-way contention the vCPUs convoy/starve each other.
Single-vCPU guests (all 7 OS we test) never hit it, which is why it went unnoticed.

Fix (planned, larger refactor): split the device lock — a dedicated `Arc<Mutex<Uart>>`/serial sink
locked on its own for the COM1 hot path, separate locks for virtio/fw_cfg/etc., and drive IRQ lines
from one designated thread rather than every vCPU. Validate against an SMP guest.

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
