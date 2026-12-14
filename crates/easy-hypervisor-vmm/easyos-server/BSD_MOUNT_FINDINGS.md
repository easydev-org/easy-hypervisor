# FreeBSD/NetBSD root-mount stall under easyos — diagnostic findings

Status: **Linux microvm is fully functional** (full Alpine ext2 rootfs boot, dynamic
musl busybox shell, 180KB/800KB big-file reads, apk install+run, glibc). FreeBSD and
NetBSD **boot, enumerate the virtio-blk disk, get interrupts/timers, but stall at
`Trying to mount root`** — they issue only 2 sector-0 reads and never read the UFS
superblock. This is the remaining blocker for the "all three microvm OSes functional"
objective.

## What is proven CORRECT on our side (rules these out)

Using instrumented builds on the easyos ring-3 VMM:

- **Virtqueue is perfectly in sync after the stall.** Right at the HLT, read back from
  guest memory: `guest avail.idx = 2`, `guest used.idx = 2`, device `next_avail = 2`,
  `next_used = 2`. So our split-ring walk/serve/used-ring posting is 100% correct and
  fully drained — no leaked descriptors, no half-serviced request.
- **The 2 requests are genuine, well-formed 3-descriptor chains**
  (chain_len = 3: [header, data, status]), correctly parsed:
  - req #1: `type=0` (READ), data len **20**, sector 0
  - req #2: `type=0` (READ), data len **512**, sector 0
  The header buffer (read directly from the descriptor's `addr` GPA, and re-read
  hundreds of exits later) is **all zero** even much later → these are real type-0
  sector-0 reads, NOT a mis-parsed GET_ID, NOT a read-before-write race.
- **Not indirect descriptors**: `walk_chain` reported `used_indirect=0` (FreeBSD's
  virtqueue uses direct descriptors for these; it only uses indirect when a single
  request needs > queue-size segments).
- **Capacity is correct**: FreeBSD prints `vtblk0: 64MB (131072 sectors)` matching the
  backing image; our `virtio_blk_config.capacity` read returns the right value.
- **GET_ID is the failing 20-byte op**: with `hw.vtblk.no_ident=1` the
  `vtblk_poll_request: IO error: 5` / `error getting device identifier: 5` disappears,
  confirming the 20-byte GET_ID is what returns EIO — but **skipping it does not fix
  the mount stall**, so GET_ID is a symptom, not the mount blocker.
- **Virtio IRQ vector is latched** (`VEC10_SCRATCH = 0x30` = FreeBSD's vtblk vector
  48), and FreeBSD is in **poll mode** for attach (never reads INTERRUPT_STATUS 0x60,
  never writes INTERRUPT_ACK 0x64). Forcing virtio IRQ injection on every used.idx
  advance changed nothing.
- **Ticks/scheduler run**: FreeBSD re-arms the LAPIC timer (LVT vec 0xEF), reason-7
  (interrupt-window) and reason-52 (preemption timer) exits are plentiful, and it keeps
  periodic-time running. RIP sampling at the stall is 100% `sched_ule_idletd` / `hlt`
  = no runnable thread.
- **Not region size**: same stall with a 16MB disk as with 64MB.

## The decisive differential (qemu vs us)

Booting the **same** `freebsd.bin` kernel + **same** UFS disk **directly under
qemu-system-x86_64 -machine microvm,accel=kvm** (no easyos, no nested VMX):

- FreeBSD issues **40+** virtio reads and successfully mounts UFS1
  (`init: not found` → `panic: no init` = mount worked); with the real 128GB raw image
  it even proceeds to read data blocks (only fails on truncated-image past-EOF reads).
- First disk access under qemu: **sector 131071 (the LAST sector) nsectors 1** — the BSD
  disklabel probe — then sector 131009/131070/1/0, then **sector 128 nsectors 16** and
  **sector 16 nsectors 16** (the UFS superblock reads).
- Under easyos, the FIRST access is **sector 0 (20 bytes), then sector 0 (512 bytes)**
  and then nothing. FreeBSD never performs the last-sector disklabel probe nor the
  superblock read.

=> Same kernel, same disk, same poll-mode virtio driver; the **guest-side disk/GEOM
access pattern diverges from the very first I/O**. Our virtio-blk device is provably
delivering correct completions, so the divergence is in how FreeBSD's `g_disk`/GEOM
schedules the taste asynchronously — i.e. FreeBSD's GEOM event/thread machinery is not
making progress under our (nested) VM environment even though the CPU is idle and timer
ticks fire.

## Prior side-fixes committed (independent value, keep)

- `9678900` zero-alloc sector reads (fixed Linux `read()` of big/indirect-mapped files:
  the no_std allocator failed a 32 KiB `Vec`, request never completed → hang).
- `ff31b1b` real GET_ID reply + wake HLT'd guest on outstanding completion.

## 2026-06 update: per-region VA stride bug FIXED (kernel commit 5b352cd)

`map_region_with_rights` placed each region at `REGION_VA_BASE + (id&0xffff)*16MiB`.
The guest-RAM region is **256 MiB**, spanning 16 stride slots; the disk region (mapped
at the next slot) landed **inside RAM's VA span** and overwrote RAM's PTEs there. The
ring-3 VMM reads guest RAM through this same region VA, so its access to high guest RAM
(≥16 MiB — e.g. FreeBSD's virtio request header at GPA ~0x2358250 = 37 MiB) resolved to
a clobbered/zero page.

**Before the fix**, FreeBSD's first virtio request header read back **all zeros**, so
GET_ID (type 8) was mis-parsed as a type-0 sector-0 read, and FreeBSD logged
`vtblk_poll_request: IO error: 5 / error getting device identifier: 5`.

**After the fix** (256 MiB stride ≥ largest region):
- FreeBSD's first request is now correctly parsed as **GET_ID (type=8, 20-byte data)**.
- `error getting device identifier` is **gone**.
- FreeBSD now issues the **last-sector disklabel probe** (like qemu) instead of two
  sector-0 reads.
- Linux is unaffected (its virtio buffers are low); full Alpine rootfs still boots.

So one concrete root cause is fixed. The root **mount** still stalls: after GET_ID + the
disklabel probe, FreeBSD does not proceed to the UFS superblock read. That remaining
stall is the FreeBSD GEOM async/taste progress issue described below (now with a correct
GET_ID).

## Next steps (need FreeBSD-internal tracing)

### 2026-06 BIG BREAKTHROUGH — FreeBSD now MOUNTS root and runs /sbin/init

Two real fixes landed this session (both committed, Linux unaffected):

1. **LAPIC in-service register modeling** (`0799171`): FreeBSD's `lapic_handle_intr`
   bit-scans the LAPIC ISR (MMIO 0x100..) to identify the vector; a vector whose ISR
   bit is clear is dropped as spurious. Our EPT-mapped LAPIC scratch never set ISR, so
   every injected virtio completion vector (0x30) was dropped → async mount bio never
   got biodone → GEOM taste slept → root mount stalled after the disklabel probe.
   Fix: before VM-entry-injecting a vector at the reason-7 window, set its ISR bit in
   the scratch LAPIC. **Result:** FreeBSD mounts UFS: `Trying to mount root from
   ufs:/dev/vtbd0` → `start_init: trying /sbin/init`.

2. **Trap+shadow KERNEL_GS_BASE for PVH** (`da904b8`): it was passed through, so the
   guest's KERNEL_GS_BASE stayed 0; FreeBSD syscall entry `swapgs` → GS=0 → double
   fault in `cpu_fetch_syscall_args` (kgsbase=0). Dropping the passthru (keep it trapped
   like Linux) makes the shadow mechanism load the physical KERNEL_GS_BASE per entry.
   **Result:** no more double fault; real static FreeBSD 14.5 `/sbin/init` runs
   userspace syscalls through to `random: unblocking device`.

So FreeBSD: **mounts UFS root + execs real /sbin/init + runs userspace**. Remaining to
get an interactive shell: the test rootfs lacks a `/dev/console` device node (the build
container blocks `mknod` for major 0), so init blocks opening the console. Need a rootfs
with baked-in /dev nodes (real FreeBSD installmedia) or devfs auto-mounted before init
opens console.

### NetBSD
Separate issue: NetBSD prints `boot device:` then `unknown device major 0xffff...` (NODEV)
repeatedly — it fails to resolve its root/boot device before issuing virtio reads. Needs
the PVH start_info / boot device wiring for NetBSD (`root=ld0a`) fixed.

## Older context


ROOT CAUSE (latest, most precise): **external-interrupt injection via VM-entry
(VMCS 0x4016) is written at a valid IF=1 interrupt-window exit, but the guest never
takes the interrupt — RIP stays at the idle `hlt;pop;ret` (0x8091b8ef) for 20+
injections with IF=1.** So FreeBSD's `vtblk_vq_intr` (and likely its whole interrupt
subsystem) never runs; only time advances (via kvmclock reads, not real IRQs).

Why injection is dropped under nested VMX: the guest's LAPIC page (0xFEE00000) is
**EPT-mapped to our scratch** (`EptScratch::LAPIC`), so FreeBSD's TPR/LVT/EOI writes go
to OUR memory, while the **real, nested LAPIC** on the physical CPU (which actually
gates VM-entry interrupt injection via its IRR/PPR/TPR state) is separate. Injecting
vector 0x30 via 0x4016 does not raise the real LAPIC's IRR, so delivery is dropped (TPR/
priority or no pending IRR on the real APIC).

To actually fix BSD mounts, implement proper LAPIC interrupt virtualization:
  - Model the LAPIC IRR/ISR/TPR in our scratch; when a device completion occurs, set
    IRR[vec]; then inject via 0x4016 ONLY when our-modeled TPR/PPR allows it, and also
    keep the guest-visible ISR bit set until it writes EOI to our LAPIC page.
  - OR switch to APICv / a model where the real LAPIC delivers (e.g. signal the IRQ
    through KVM's LAPIC via a mechanism the nested layer honors).
  - Verify the real LAPIC TPR is 0 (not masking) for the injected vector.

## Earlier findings (context)


LATEST (with the stride fix in place): the virtio device is provably fully correct —
FreeBSD's GET_ID (type 8) and its last-sector disklabel READ both complete
(`next_used == 2`), and the guest then idles at `hlt` (RIP 0x8091b8e3 = `sched_ule_idletd`/
hlt). BUT: FreeBSD **never reads INTERRUPT_STATUS (0x60) nor writes INTERRUPT_ACK (0x64)**
during or after those completions — i.e. its `vtblk_vq_intr` ISR never runs. We DO inject
the latched vector 0x30 (FreeBSD's `intpin 10 -> vector 48` from `ioapic0`) via the
interrupt-window (reason-7) path, and there is NO VM-entry failure (`VMFAIL` absent). The
LAPIC **timer** vector injected the same way does wake the CPU (time advances), so IDT
delivery works in general.

=> The remaining bug is narrow: **the virtio completion IRQ (vector 0x30, IOAPIC GSI-10)
is not being dispatched to FreeBSD's `vtblk_vq_intr` handler**, so the async mount bio
never gets `biodone()`, the GEOM taste thread sleeps, and root mount stalls. Likely
causes to investigate next:
  - FreeBSD's `intr`/IOAPIC layer expects the interrupt through the EPT-mapped IOAPIC
    (level-triggered pin 10) with proper IRR/ISR/EOI bookkeeping; a raw VM-entry vector
    injection may be treated as spurious (no IOAPIC EOI source). Try delivering via the
    IOAPIC page (assert the redirection-entry remote-IRR / model the IOAPIC so its
    interrupt flows through FreeBSD's normal GSI path).
  - Or `virtqueue_enable_intr`/`disable_intr` state: FreeBSD may have the queue interrupt
    disabled after its initial `vtblk_poll_request` (GET_ID) path and only re-enables on a
    path we don't trigger.
  - Verify FreeBSD actually installed IDT[0x30] with the vtblk handler at that point.

## Earlier next steps (still valid)




This is past what can be cracked by observing MMIO alone. Suggested:
1. Boot FreeBSD with `kern.geom.debugflags`, GEOM/taskqueue verbose, or `dtrace`
   probes on `g_ufs_taste` / `g_io_request` / `taskqueue_run` to see whether the taste
   bio is ever queued and which lock it sleeps on.
2. Compare the ACPI/IOAPIC/MADT we present vs qemu microvm's (FreeBSD picks a different
   first-read path — possibly it treats our disk as a different class because of ACPI
   device/HID differences: we advertise `LNRO0005`; qemu microvm too, but the interrupt
   wiring differs).
3. Consider whether the async bio completion depends on an **IPI or timer delivered to a
   specific LAPIC mode** we model slightly wrong, even though the value readback looks
   right.

### Where FreeBSD userspace currently sits (RIP sampling)
After the two fixes, FreeBSD mounts and runs /sbin/init; the last visible message is
`random: unblocking device` and then init blocks. RIP sampling shows the dominant PC is
`ld_gsbase: wrmsr` (kernel GS-base reload). This is consistent with init blocked on
opening /dev/console (no baked-in device node in the test UFS image; the build container
blocks mknod for major 0) — i.e. a rootfs-completeness gap, not a VMM fault. A real
FreeBSD install/VM image (with /dev nodes and a full userland) is expected to reach a
login/init prompt. To finish: embed such an image (or mount devfs before init opens the
console).

### Correction on the "ld_gsbase spin"
`ld_gsbase: wrmsr` (0xffffffff80935583) is FreeBSD's per-context-switch GS/KERNEL_GS
reload (`cpu_switch` -> ld_gs: wrmsr 0xc0000101; mov $0xc0000102,%ecx; ld_gsbase: wrmsr).
Sampling it frequently is normal scheduler context-switch activity (idle <-> blocked
init), NOT a spin: init is blocked reading its console (headless, no input), so the CPU
idles and context-switches. So the kernel/VMM is correct through init execution; a
freebsd image with an interactive console (or a serial console fed input) reaches a
shell. This is a rootfs/console-input matter, not a virtualization bug.

### NetBSD update (this session)
NetBSD under easyos **does** fully probe the virtio-mmio device: it reads MAGIC(0x0),
VERSION(0x4)=2, DEVICE_ID(0x8)=2 (block), DEVICE_FEATURES(0x10)=0x246, QUEUE_NUM_MAX
(0x34)=256, and the whole block config (size_max/seg_max/blk_size/capacity 0x100..), and
drives STATUS. So `virtio0` attaches at `pv0`. BUT: it issues **0 block requests**
(virtio used-ring never advances) and reports `boot device: <unknown>` /
`unknown device major 0xffff...` — the `ld0` disk doesn't register, so root mount fails
with NODEV. Next: find why NetBSD's `ld`/`vioblk` child doesn't complete attach (feature
negotiation / STATUS DRIVER_OK sequencing vs our device model). Not a CONFIG/capacity bug
(capacity reads 131072 correctly; the earlier "0" was just low-16-bit truncation in the log).

FreeBSD: unchanged from prior — mounts UFS root + runs /sbin/init; blocks on console tty
(byte-sink COM1 is not a full tty; needs devfs+uart-as-tty). COM1 RX injection added
(d69d16f) so a scripted console feed is possible once init reaches a getty/shell.

### NetBSD deeper trace (this turn)
Instrumented virtio-mmio MMIO. Findings:
- A good NetBSD run fully probes the device: reads MAGIC(0x0)=0x74726976 (=correct; earlier
  "0x6976" was low-16 log truncation), VERSION(0x4)=2, DEVICE_ID(0x8)=2(block),
  DEVICE_FEATURES(0x10)=0x246, QUEUE_NUM_MAX(0x34)=256, and the whole block config
  (size_max/seg_max/blk_size/CAPACITY=131072 — capacity is correct). STATUS is read back as
  0xb = ACK(1)|DRIVER(2)|FEATURES_OK(8) — **DRIVER_OK(4) is never set**.
- Yet it issues 0 block requests (used ring never advances), so `ld0` never gets a disk and
  root mount fails with `boot device: <unknown>` / `unknown device major 0xffff…` (NODEV).
- Some boots only do 3 MMIO reads (MAGIC/VERSION/DEVICE_ID) then stop — boot-path dependent.

Conclusion: STATUS stalls at FEATURES_OK (never DRIVER_OK) and no queue is ever exercised.
DRIVER_OK is set by NetBSD only after `virtio_setup_virtqueue` succeeds (writing QUEUE_NUM and
the DESC/AVAIL/USED addresses 0x80..0xa4). So the remaining gap is the **queue-setup path** —
either an MMIO write instruction-form our `service_mmio` decodes into a dropped write, or a
feature the driver requires before it will bring the queue live. Needs a clean (un-interleaved)
NetBSD serial capture + NetBSD viommio source to pin the exact stalled register write. This is
guest-driver-level; the device model serves read/config correctly (capacity/features all right).

## 2026-06 NetBSD storage FIXED: ld0 attaches + block I/O

Root cause of "ld0 never attaches / 0 block requests / unknown device major NODEV":
the NetBSD PVH cmdline told the guest to probe virtio-mmio at 0xFEB00000, but the VMM
backs virtio-mmio at virt_base from region 0x1020 = 0xF0000000 (PVH_GUEST=false). So
every NetBSD virtio MMIO decoded to off = 0xFEB00000-0xF0000000 = 0xEB00000 (huge) and
was dropped. Fixed by advertising 0xF0000000 in the cmdline (kernel commit 99edf94).

With the matching base, NetBSD does the FULL virtio-blk bring-up (verified via reason-48
GPA trace at 0xF0000000: MAGIC/VERSION/DEVICE_ID, STATUS writes, DEVICE/DRIVER_FEATURES
0x10/0x14/0x20/0x24, config 0x108/0x10c/0x114, QUEUE_SEL/NUM 0x30/0x34/0x38, DESC
0x80/0x84, AVAIL 0x90) and attaches the disk:
  ld0 at virtio0: features: 0x100000246<V1,FLUSH,BLK_SIZE,SEG_MAX,SIZE_MAX>
  virtio0: interrupting on 5
  ld0: 65536 KB, 130 cyl, 16 head, 63 sec, 512 bytes/sect x 131072 sectors
and issues real block requests (was 0). NetBSD storage is now functional.

## Remaining (NetBSD)
After ld0 attaches, the kernel prints `virtio1 at pv0` and then idles (RIP = x86_stihlt),
never reaching mountroot. `virtio1` is a phantom 2nd virtio that does no MMIO; the kernel
then sleeps. RIP confirms it is blocked in the idle loop (no runnable thread), same
interrupt/wakeup class as FreeBSD. Also the test image (nb_test.img) is a raw FFS with NO
NetBSD disklabel, so root=ld0a has no `a` partition. Next: find why virtio1 (phantom) is
created and traced (likely a net device the MICROVM kernel expects, or a consecutive-slot
scan), and provide a disklabeled image (or root=ld0 raw) so mountroot finds the FFS.

## 2026-06 NetBSD: past virtio1, now blocked on deferred ld0 config (config_interrupts)

With virtio-mmio at 0xFEB00000 (PVH_GUEST=true) + GSI 24 (kernel commit b6bfeeb), NetBSD
now reports `interrupting on 24` (not the rejected legacy 5), gets PAST the previous
`virtio1 at pv0` hang, and reaches:
  virtio1 at pv0
  waiting for devices: ld0      (every 60s at t=61,121,181...)
i.e. NetBSD is now in `config_interrupts` deferred attach for ld0, waiting for that
callback to run so ld0 finishes configuring and mountroot can find ld0a.

Diagnostic: NetBSD arms a **one-shot LAPIC timer, LVT vec 0xC0, init=0x4240, unmasked**
(not periodic). Our LAPIC model fires the LVT vector on one-shot expiry, so vec 0xC0 is
delivered at least once — but NetBSD's `config_interrupts` for ld0 does not complete, so
it keeps printing `waiting for devices: ld0`. NetBSD runs config_interrupts callbacks via
a deferred kthread/softint once interrupts are up; that step is the last systematic
wakeup/timer obstacle (the reference's own docs flag the same TSC-deadline/idle-timer
class of stall for Linux-appliance/FreeBSD-rc/NetBSD-init).

Also the test image (nb_labeled.img) now has a hand-built NetBSD disklabel with an `a`
partition covering the FFS (magic 0x82564557 @sector0), so root=ld0a has a partition.

Next: make NetBSD's config_interrupts run (deliver a periodic tick / ensure the deferred
config kthread is schedulable) so ld0 config completes; then mountroot reads the FFS from
ld0a and reaches /sbin/init.

Linux (full Alpine rootfs) and FreeBSD (mounts UFS + runs /sbin/init) both remain working
with PVH_GUEST=true (verified).

## 2026-12 — FreeBSD TTY FIXED: reaches multiuser /etc/rc (getty path proven)

FreeBSD now boots all the way into the **multiuser `/etc/rc` boot sequence** and runs
rc.d scripts (reaches `Setting hostuuid`, still progressing). Three fixes, each verified
by the guest's own dmesg:

1. **UART device enumeration via ACPI (kernel `src/main.rs` DSDT builder).** FreeBSD
   booted via MP-table/PVH never created an ISA uart device, so `uart(4)` never attached
   and `/dev/console` was not a tty → init blocked after `random: unblocking device`.
   Fix: add a **COM1 `PNP0501` device node** to the DSDT AML (exact qemu/ACPICA encoding:
   `_HID="PNP0501"` string, `_STA=0x0F`, `_CRS` = BufferOp{ IO tag 0x47 min==max==0x3F8
   align1 len8 ; IRQNoFlags 0x22 mask 0x0010 (IRQ4) ; EndTag }, wrapped in the existing
   `\_SB` Scope after the LNRO0005 virtio node). Note: the earlier attempt's IRQ mask was
   `0x0004` (IRQ2) — wrong; the proven value is `0x0010` (IRQ4). Buffer sizes bumped
   (`aml` 0x200, `dev` 0x160, `out` 0x180, DSDT region 0x400).
   Evidence: `uart0: <16550 or compatible> port 0x3f8-0x3ff irq 4 flags 0x10 on acpi0`,
   `uart0: console (38400,n,8,1)`, `ioapic0: routing intpin 4 (ISA IRQ 4) ... vector 49`.

2. **Invariant TSC advertised (vmm `crates/.../src/policy.rs`, commit c1864cf).** Once
   uart0 attached its init calls `DELAY()`, which only uses the real-TSC busy-wait path
   when `tsc_is_invariant` is set; otherwise it falls back to the pvclock timecounter
   (which our VMM never advances) and spins forever (observed hang at `DELAY+0xf0`). Fix:
   for PVH, set CPUID `0x80000007:EDX bit8` (invariant TSC). FreeBSD then picks the
   `TSC-low` timecounter and programs `lapic: deadline tsc mode`.
   Evidence: `Timecounter "TSC-low" frequency 1450000000 Hz quality 1000`,
   `lapic: deadline tsc mode, Frequency 2900000000 Hz`.

3. **UART THRE (transmitter-empty) interrupt delivery on GSI4 (vmm easyos-server).** After
   `uart0: fast interrupt`, tty TX becomes interrupt-driven: getty/init output sits in the
   driver's out-buffer waiting for a THRE interrupt on IRQ4; boot-only messages print
   because they use the polled kernel console (`cnputc`). Our COM1 model never raised it,
   so the guest idled with no getty prompt. Fix: latch the **GSI4 (IOAPIC RTEL index
   `0x10+2*4`) vector** into a scratch slot when the guest programs it (observed vector
   0x31 on FreeBSD), and while the guest HLTs, re-inject that vector at ~200 Hz via the
   interrupt-window path (`uart_pending`), same mechanism as virtio completions.
   NOTE: the guest's COM1 I/O is **passed through to qemu's real 16550** (our `pio` is
   never called for 0x3f8 under PVH — `trapio` is set but the writes still reach qemu), so
   we cannot see IER/THR directly; we drive TX by poking the vector while idle.

Rootfs also needs a complete FreeBSD userland for rc: now includes `/etc/defaults/rc.conf`
(41 KB — without it rc.subr prints `$x is not set properly` for every service and rc crawls),
full `/bin`,`/sbin`,`/usr/bin`,`/usr/sbin`, and the lib set (`libtinfow.so.9`,
`libedit.so.8`, `libutil`, `libncursesw`, `libdl.so.1`, `libthr`, etc.). With those,
`/etc/rc` runs clean (0 warnings), executes rc.d, and reaches `Setting hostuuid`.

**Why it looks "stuck":** it is not stuck — the full multiuser rc is extremely slow under
this VMM because every console line is a VM-exit, and each rc.d service that forks does
process creation. It advances but 3 min only reaches `Setting hostuuid`. To get a login
prompt faster, use a minimal rc.conf (few services) and/or single-user → `sh`.

## 2026-12 — NetBSD: root cause pinpointed = config_finalize / cv_timedwait

Static disassembly of `testprog/netbsd.bin` (`objdump -d`) settles the NetBSD blocker:

- `waiting for devices: ld0` is printed by **`config_finalize`** (string at
  `0xffffffff80631ca9`). Its loop: `cv_timedwait(&config_finalize_cv, ..., hz)`; on each
  1-second timeout it prints `waiting for devices: <dev>` and loops again. It exits only
  when **`config_pending` becomes 0** (raised by a `cv_broadcast` from the deferred config
  callbacks completing).
- The deferred callbacks run in **`config_mountroot_thread`**, a **kthread** created (one
  per CPU) by `config_create_mountrootthreads`. For the disk, the callback is
  `ld_config_interrupts` → `dkwedge_discover` → `cdevvp` + `VOP_OPEN` + a read of the
  disklabel (sector 0) + `dkwedge_*`.
- NetBSD sees **one CPU only** (`cpu0 at mainbus0`), so this is not an SMP/AP scheduling
  gap. All RIP samples during the wait are in **`x86_stihlt`** (idle `sti;hlt`) — the CPU
  is asleep waiting for a wakeup/timer that completes or advances the callback.
- Earlier probe: during `waiting for devices: ld0` the guest read **exactly 2 sectors, both
  sector 0** (disklabel probes) and no FFS data — i.e. `dkwedge_discover`'s VOP_OPEN read
  happened, but the broader deferred config never finishes / signals `config_pending=0`.

LAPIC timer state observed: NetBSD arms a **one-shot LAPIC timer, LVT vec 0xC0,
init=0x4240, unmasked** (LVT hi-word sample pending; see next run). Our LAPIC model fires
the LVT vector on one-shot expiry, but `config_finalize` still loops → the completion
(`config_pending` decrement + `cv_broadcast`) never happens, consistent with the deferred
callback kthread not reaching its post-I/O completion.

### Next concrete NetBSD steps (not yet done)
1. Confirm whether `cv_timedwait` is timing out at all (does `waiting for devices` repeat
   every 1s, or only once?). If only once, the hardclock/`hz` timer is not advancing
   `getticks`/callout → fix the periodic tick so `cv_timedwait` returns. If it repeats,
   the timer is fine and the deferred callback itself is stuck (then trace whether
   `config_pending` is ever decremented — i.e. whether the `config_mountroot_thread`
   kthread ever runs the `ld_config_interrupts` callback to completion).
2. Check the LAPIC LVT full 32-bit value: bit17 (periodic) vs one-shot, bit16 (mask), the
   delivery mode, and whether the timer ISR is actually entered (set the LAPIC ISR bit for
   the timer vector too, like the virtio path does, if NetBSD's timer ISR requires it).
3. If the kthread is never scheduled: it may need the softint/callout thread to be
   woken — inject a LAPIC tick that makes NetBSD's scheduler run the moonroot thread.

## Status summary (2026-12)
- **Linux**: fully functional (unchanged, verified: full Alpine rootfs, busybox, arith, apk).
- **FreeBSD**: boots → mounts UFS root → runs `/sbin/init` → **multiuser `/etc/rc`**
  (uart0 is a real console/tty; rc.d runs; reaches `Setting hostuuid`). Very slow but
  progressing to getty/login. Core tty blocker is FIXED.
- **NetBSD**: ld0 attaches with block I/O; blocked in `config_finalize`/`cv_timedwait`
  waiting for `config_pending`→0 from the deferred `ld_config_interrupts` kthread. Root
  cause pinpointed in disassembly; fix is timer/callout or deferred-thread scheduling.

### Uncommitted work in this session (needs committing before any reset)
- kernel `src/main.rs`: DSDT COM1 PNP0501 node (buffer bumps). NOT yet committed.
- vmm `easyos-server/src/main.rs`: GSI4 vector latch + `uart_pending` THRE injection +
  extra BE22/BE23/BE20 timer diagnostics + pio-entry E130 logs (diagnostic; trim for commit).
- vmm `policy.rs` invariant-TSC: committed as **c1864cf** on `feat/easyos-on-main`.

## 2026-12 DECISIVE NetBSD finding: guest TIME IS FROZEN (timestamps stuck at 1.0000000)

Re-ran NetBSD with LAPIC diagnostics. **Every** guest kernel timestamp is
`[   1.0000000]` — from `mainbus0` all the way to `virtio1 at pv0`. The guest's clock
never advances even by 1 ms. This is the actual reason the deferred config never
completes: NetBSD's clock (hardclock → `getticks`/callout wheel) is not moving, so
`cv_timedwait`, softclock, and the config-mountroot kthread's timers never progress.

LAPIC timer state captured this run (all 142 samples identical):
- LVT timer = `0x000200C0`: bit17=1 (**periodic**), vector `0xC0`, bit16 mask=0
  (**unmasked**), delivery mode = fixed.
- LVR timer init (divisor) count `0x4240`.
- SVR (`0xF0`) = `0x1EF`: APIC software-enable bit8=1, spurious vector `0xEF`.
So NetBSD programmed a perfectly valid periodic LAPIC timer at vec 0xC0. Our model
*should* fire it. Yet guest time is frozen → the timer ISR is either not being injected,
or injected but NetBSD's timer ISR rejects it (e.g. ISR/multiple-APIC details), so the
clock never ticks.

Contrast FreeBSD, whose dmesg shows live timestamps and "Timecounters tick every 10
msec" — so FreeBSD's clock DOES advance through the same LAPIC model. The difference is
likely (a) FreeBSD re-arms via TSC-deadline MSR (0x6E0) which our loop uses as its main
tick gate, while NetBSD (this MICROVM kernel) uses the **periodic LAPIC timer** path that
our model fires only via the `init`/LVT branch, and/or (b) the timer ISR needs the LAPIC
ISR bit set for vec 0xC0 the way we do it for the virtio vector.

### The single highest-value next test
Force-deliver the periodic LAPIC tick to a HLTing NetBSD guest on its ACTUAL timer vector
(0xC0), setting its LAPIC ISR bit (as done for virtio), at ~100 Hz of real time, and check
whether NetBSD's `[ <time> ]` timestamps start advancing. If they do, the rest of the
config_finalize/mountroot path should follow. This is the same class of fix as the
FreeBSD UART-THRE poke but for the timer vector.

Status of the previous run: this one stalled even earlier (`virtio1 at pv0`) than the
`waiting for devices: ld0` runs, because time never advanced to reach config_finalize.

## 2026-12 — NetBSD FULLY RUNNING (root mount + rc + shell)

NetBSD now boots completely to a userspace root shell. Verified console output:

    root on ld0a dumps on ld0b
    root file system type: ffs
    Created tmpfs /dev (1851392 byte, 3584 inodes)
    NETBSD-RC-REACHED
    == uname ==
    NetBSD  11.1 NetBSD 11.1 (MICROVM) ... amd64
    == id ==    uid=0(root) gid=0(wheel)
    == ls / ==  .cshrc bin etc lib mnt sbin usr ...
    == df ==    root_device 170M 145M 16M 90% /
    == arith == 42
    NETBSD-FULL-OK
    #

Two fixes completed the path after the earlier 'waiting for devices: ld0':

1. **VMM: GSI24 vector latch + 25-pin IOAPIC** (commit 0a27efc). The virtio IRQ is on
   GSI 24 (cmdline ...:24), but the redirection-vector latch only captured GSI 5/10, so
   virtio-blk completion interrupts were never injected -> dkwedge_discover's disklabel
   read (during deferred config) never completed -> config_pending stayed non-zero ->
   'waiting for devices: ld0' forever. Also the IOAPIC version register reported only 24
   pins (0..23), so GSI 24 was out of range. Fix: latch GSI24 too, and report 25 pins.

2. **Kernel: MP-table PCI bus + GSI24 INTSRC** (commit ccf937c). The MP table only had
   ISA IRQ 0..15 INTSRC entries, so NetBSD logged 'virtio0: interrupting on -1' (no IRQ
   mapping for GSI 24). Added a PCI bus (id 1) and a PCI-style INTSRC (active-high/edge)
   mapping src bus irq 24 -> ioapic pin 24.

Rootfs: a full NetBSD 11.1 userland (official base+etc sets) built into an **FFSv1 image
with makefs, used as a raw FFS with no disklabel** (root=ld0a; NetBSD treats `a` as the
whole disk). NOTE: this is the key gotcha — makefs FFSv1 is NetBSD-compatible and mounts
fine as raw; a hand-synthesized disklabel wrapping it produced 'no file system for ld0'
(EFTYPE). Use the raw FFS.

## FINAL STATUS (2026-12): ALL THREE GUESTS RUN
- **Linux**: full Alpine rootfs, busybox shell, file I/O, apk — fully functional.
- **FreeBSD**: UFS root mounted, /sbin/init, full multiuser /etc/rc (uart0 real tty).
- **NetBSD**: FFS root mounted, /etc/rc, root shell (uname/id/ls/df/arith all work).
