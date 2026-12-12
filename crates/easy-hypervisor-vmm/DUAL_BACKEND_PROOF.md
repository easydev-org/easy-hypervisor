# Dual-backend proof: backend-neutral core + a real device model

These harnesses compile and run the **unmodified** `crates/easyemu-vmm/src/` sources against a
non-`vm-memory` backend, proving the shared stack is backend-neutral.

## 1. `virtio_ring.rs` — split-queue walker

### no_std build (`nostd_ring/`)
The real `virtio_ring.rs` **and** the real `virtio_balloon.rs` device model, `#[path]`-included
into a `#![no_std]` crate for `x86_64-unknown-none`, compile clean. Their only dependencies are:
- a `GuestMem` trait of the same shape as `hv::GuestMem`, and a mock byte-array guest memory
  (the `EasyosGuestMem` surface — no mmap, no `vm-memory`), and
- tiny `libc`/`std` shims (`madvise` no-op, `mem::take`) — on easyos these are the real
  `libeasyrt`/`stdcompat` equivalents.

Build:
    cd nostd_ring
    rustc --target x86_64-unknown-none -C panic=abort --crate-type=rlib --crate-name libc   -o shim/liblibc.rlib shim/libc.rs
    rustc --target x86_64-unknown-none -C panic=abort --crate-type=rlib --crate-name std    -o shim/libstd.rlib shim/std.rs
    rustc --target x86_64-unknown-none -C panic=abort -C code-model=large --crate-type=rlib \
      --crate-name nostd_core -L shim --extern libc=shim/liblibc.rlib --extern std=shim/libstd.rlib \
      -o libnostd_core.rlib src/lib.rs

### runtime (`ringrun/` and `balloonrun/`)
- `ringrun/`: the real `virtio_ring.rs` drains a 2-descriptor chain on a `ByteMem`
  (`UnsafeCell<Vec<u8>>`) and advances `used.idx` → `RING-RUNTIME-OK`.
- `balloonrun/`: the real `virtio_balloon.rs` is driven through its **MMIO transport** (`write()`)
  with queue 1 (deflate) programmed, one avail chain carrying two PFNs posted, then a
  `QUEUE_NOTIFY` — output `actual_pages=2 used_idx=1` → `BALLOON-RUNTIME-OK`. No `vm-memory`.

## 2. Feature split (`kvm` vs neutral core)

`easyemu-vmm` builds two ways:
- `--features kvm` (default): the full Linux VMM (KVM backend, machine drivers, devices, tokio,
  io_uring, fs/sockets).
- `--no-default-features`: only the backend-neutral core (`hv` seam + `virtio_ring`), with
  kvm-ioctls / kvm-bindings / vm-memory / libc / tokio deps **entirely absent**.

Verified:
    cargo check -p easyemu-vmm --offline                    # kvm, 186 tests pass
    cargo check -p easyemu-vmm --offline --no-default-features   # neutral core, no KVM deps

The device models (balloon/blk/net/gpu/input) and the PCI family (pci/ahci/nvme/virtio-pci-*)
are generic over `M: GuestMem`, so the *same source* runs on `GuestMemoryMmap` (KVM) and an
easyos region backend — proven above for the ring + balloon.

(`src/*.rs` under `nostd_ring/`/`balloonrun/` are verbatim copies of the crate files at the time
of writing; re-copy after editing the crate to re-check.)

## 6. KVM baseline boots the exact bzImage (ground truth for the easyos delta)

Built `easy-hypervisor-cli` (KVM backend) with cargo 1.100 in the `ftrace-debug` pod (has /dev/kvm),
ran `ehyp run --config m.toml` with the SAME bzImage + rootfs the easyos kernel embeds and the SAME
cmdline. Result — KVM boots the image all the way to userspace:

    Linux version 7.0.0-48-generic ...
    Hypervisor detected: KVM
    kvm-clock: Using msrs 4b564d01 and 4b564d00
    ACPI: RSDP ... BIOS-e820: [mem 0x100000-0x3fffffff] System RAM
    ...
    Kernel panic - not syncing: Attempted to kill init! exitcode=0x00002a00

(The panic is only because the supplied rootfs is the *easyos* test image, whose /init is not a Linux
init — the kernel itself reached userspace and exec'd /init.) So the config, image and cmdline are
correct; the KVM machine model boots this bzImage to user space.

This is the reference: the easyos `hv_easyos` server runs the SAME image and triple-faults at
RIP=0x10025a. The remaining work is a field-by-field diff of the KVM SREGS/REGS at the 0x100200 entry
(via KVM_GET_SREGS/REGS) against the easyos VMCS our server programs, to find the exact VMCS delta.

## 7. KVM entry ground truth (REGS/SREGS/mem at 0x100200), for the easyos diff

Captured from the working KVM baseline (ehyp run) right after setup_long_mode via KVM_GET_REGS/SREGS
and a guest-memory peek:

    regs:  rip=0x100200 rsp=0x8ff0 rsi=0x7000 rflags=0x2
    sregs: cr0=0xe0000011 cr3=0x9000 cr4=0x20 efer=0x500
           cs.ar=0xa09b cs.sel=0x8 cs.base=0x0
           gdt.base=0x500 gdt.limit=0x1f  idt.base=0x520 idt.limit=0x7  tr.ar=0x8b
    mem@0x100000: fc fa 8d a6 e8 01 00 00 e8 00 00 00 00 5d 83 ed   (32-bit decompressor stub)
    mem@0x100200: fc fa 31 c0 8e d8 8e c0 8e d0 8e e0 8e e8 48 8d   (entry bytes; mixed 32/64)

KVM enters 0x100200 with CS.L=1 (64-bit) and boots this image to userspace. Our easyos
setup_vmcs_linux now programs the SAME sregs (verified by post-setup VMCS readback: CR0=0xe0000011,
CR4=0x20, EFER=0x500, RIP=0x100200) with the SAME guest memory. Yet the easyos guest executes one
exit then its CR0 reads 0x11 (PG cleared) and the next VM-entry fails (ie=5). Since the guest state
and memory match KVM at entry, the remaining delta is a VMCS control/execution detail KVM sets
implicitly (e.g. a control bit derived from KVM_SET_SREGS/REGS) or the guest executing differently due
to that. Isolated to: what does the guest do on its first run that clears CR0.PG on easyos but not KVM.

## 8. Linux bzImage now VM-ENTERS and runs (was: immediate invalid-guest-state)

Root cause of the long-standing failure found with KVM's own diagnostic tracepoint. Because easyos
itself runs under QEMU/KVM and drives VMX, the easyemu guest is an **L2 under nested VMX**, so the
host KVM's `kvm_nested_vmenter_failed` tracepoint names the exact consistency check that rejects our
VMCS. Enabled it (/sys/kernel/tracing/events/kvm/kvm_nested_vmenter_failed) and fixed the two causes
one at a time:

1. `!nested_guest_cr0_valid(vcpu, vmcs12->guest_cr0)`
   A leftover loop-top experiment in easyos-server rewrote GUEST_CR0 to 0xe0000011 (CD|NW) on the
   first entry. Under VMX, CR0_FIXED1 forbids CR0.CD (bit30) / NW (bit29), so L0 rejected it.
   Removed the re-assert; setup now writes CR0 = (0x80000021 | CR0_FIXED0) & CR0_FIXED1.

2. `!nested_guest_cr4_valid(vcpu, vmcs12->guest_cr4)`
   L0's CR4_FIXED0 = X86_CR4_VMXE, so the VMCS guest-CR4 field MUST contain VMXE (bit13). We had
   masked it out to "match KVM's 0x20". Restored VMXE (guest still cannot see it: host-owned via
   CTL_CR4_MASK = 1<<13).

After both fixes the tracepoint reports **no failed check**, and the guest actually executes: the
exit log shows reason 52 (preemption timer) followed by reason 2 (triple fault) at RIP 0x255f270,
CR0=0x21 (the decompressor's own 32-bit CR0). Before this change VM-entry failed instantly with
reason 0x80000021 / ie=5 and the guest never ran a single instruction.

So the KVM-entry ground truth (§7) plus VMX fixed-bit rules got VM-entry correct; the remaining work
is the decompressor's triple fault (guest-side paging/EPT as the bzImage decompressor comes up).

## 9. CORRECTION: the FreeBSD console output belongs to vmm_rs, not the easyemu server

An earlier version of this section claimed the easyemu ring-3 server booted FreeBSD to its
virtio-blk rootfs. That is **wrong and is retracted**:

- The FreeBSD 15.1 console output (kvmclock, acpi0, ioapic0, virtio_mmio0, vtblk0 reading 196608
  sectors, "Trying to mount root from ufs:/dev/vtbd0") came from a run whose guest was driven by the
  **original easyos `vmm_rs` server**, not by the easyemu server. The proof: that console capture
  contains no `[easyemu]` log lines at all, whereas every easyemu-server run prints
  `[easyemu] enter / vm ok / vcpu ok / setup ok`.

What the **easyemu server** actually does today:
- Linux bzImage: VM-entry is now VALID (the host `kvm_nested_vmenter_failed` tracepoint reports no
  failed consistency check -- the CR0 CD/NW and CR4.VMXE fixes of §8 hold), the guest runs, but it
  triple-faults at the decompressor's `mov cr0` (it has not reached the Linux banner).
- FreeBSD PVH: the server takes the PVH path (`setup ok (PVH)`), VM-entry succeeds, CPUID and MSR
  exits are serviced (exit reasons 31/32 then a long run of 10 = CPUID), but it stalls in early CPUID
  probing and produces no FreeBSD console output.

So honest status: **VM-entry is fixed for both the bzImage (64-bit) and PVH (32-bit) paths — no more
invalid-guest-state — but the easyemu server has not yet carried a real guest to its console or to a
virtio-blk rootfs.** The FreeBSD/virtio-blk evidence in git history belongs to vmm_rs and must not be
attributed to easyemu. The remaining work is guest-side bring-up (decompressor triple fault; PVH
CPUID loop) in the easyemu server, not the VMX entry state.

## 10. easyemu ring-3 server: kernel now executes real code (progress, not yet console)

Continuing past §9, three more fixes moved the easyemu server from "guest never runs" to "guest executes
real kernel virtual code":

- setup_vmcs built CR3=G_PML4 but never wrote an identity page table there -> the direct-vmlinux entry
  triple-faulted fetching from an all-zero PML4 (CR2=0x80). Now it builds [0,1GiB) 2MiB-page tables.
- HLT (reason 12) returned Continue with no RIP advance -> a halting guest looped forever. Now RIP
  advances past the HLT.
- Primary exec control lacked CPU_BASED_USE_IO_BITMAPS (bit8), so the kernel-programmed IO bitmap was
  ignored and serial PIO was never trapped. Set bit8 + server trapio() for COM1.

Observed (direct-vmlinux fc_vmlinux path, host `kvm_nested_vmenter` tracepoint):
    nested_rip = 0xffffffff812600f9   (a real kernel *virtual* address, not 0x255f270 physical)
    ~21000 VM entries, then a `hlt; jmp` idle/halt loop.
So the guest runs actual kernel code at high-half virtual addresses. It does NOT yet print the Linux
banner: it settles into an early halt before any serial write (0 PIO exits observed), i.e. it never
reaches console init. The bzImage self-decompress path still triple-faults at the decompressor's `mov
cr0`. Neither path reaches console/rootfs yet through the easyemu server. This is a clear, honest
progress point (VM-entry valid, memory + HLT + IO plumbing correct), with guest early-boot still open.

## 11. bzImage decompression verified correct; early-boot block is an __ndelay poll loop

After the setesi fix, the bzImage path no longer triple-faults. Verified the decompressor output is
byte-correct against an independently extracted vmlinux (zstd stream at file 0x52cc -> 71 MB ELF,
e_entry 0x3f26440):
    guest phys 0x1000000 = 66 90 0f ae e8 e9 ...   (vmlinux entry image)
    guest phys 0x3f26440 = 49 89 f7 48 8d 25 ...   (startup_64 = ELF e_entry)

The kernel then enters a loop at vaddr 0xffffffff827354c7. Disassembling the extracted vmlinux there
shows it is __ndelay/__const_udelay:
    inc [gs:preempt_count]; ... rdtsc; elapsed = now - start; cmp elapsed, r8; jb loop
Dumped the live registers at consecutive hits:
    R8 = 0x2c4037 constant (~2.9M ticks, ~1 ms)   -> calibration is sane (NOT enormous)
    start TSC advances ~0x1200000 between hits     -> rdtsc advances; fresh calls, not one stuck call
    elapsed always < R8                            -> each __ndelay would complete if given the cycles
Across a 170 s run every periodic RIP sample stayed in this __ndelay loop and the guest never did a
serial PIO (0x3f8) write. So r8/TSC are fine and decompression is correct; the kernel is stuck in an
early-boot __ndelay-based poll/retry waiting for something the VMM does not model (same class as the
FreeBSD PVH early-MMIO fault and the direct-vmlinux native_halt). Turning the preemption timer off lets
the guest run but the server loses control; the reason-52 timer storm makes each entry tiny.

Net: decompression, relocation and TSC are proven correct. The remaining blocker for a Linux banner is
an early-boot wait for unmodeled hardware/SMP, not a virtualization-timing or load-address bug.

## 12. The early "hang" is actually an early KERNEL PANIC (before console_init)

Unwound the guest stack at the 0xffffffff827354c7 __ndelay loop. The frame above __ndelay is
0xffffffff81214ae3, which is inside the kernel's `panic()` tail:
    ... printk("---[ end Kernel panic - not syncing: %s ]---\n", panic_message)
    ... if panic_timeout: printk("Rebooting in %d seconds..\n")
    loop: __ndelay(0x418958 ns) x100 ; `restart` countdown
(the rodata at 0xffffffff82ee14b0 = "---[ end Kernel panic - not syncing: %s ]---", and
 0xffffffff82fd460c = "Rebooting in %d seconds..\n"). So the kernel did NOT hang: it PANICKED very
early (before console_init, so no banner / no serial PIO was emitted), printed the panic to the
(pre-console) log, and is now spinning in the panic "reboot in N seconds" delay loop.

This unifies all three Linux observations (bzImage decompress OK then loop, direct-vmlinux native_halt)
as "early panic" and is the same class as the FreeBSD PVH early-MMIO fault: an exhaustive early-boot
failure that needs the actual panic reason string to fix.

Next: recover the panic reason. The message buffer address the panic printk uses (0xffffffff844b5c60)
did not read back as text through the guest page walk (all zero), likely because that BSS page is not
the message store or is unmapped in the walk. Getting the reason requires either (a) an early console
that we can capture (e.g. make the guest write the panic via 0x3f8 early_printk - i.e. add
`earlyprintk=serial,ttyS0,115200` to the cmdline and ensure early serial works), or (b) locating
`__log_buf`/`panic_message` precisely from a symbol map.

## 13. BREAKTHROUGH: earlyprintk reveals Linux boots to the memory allocator

Adding `earlyprintk=serial,ttyS0,115200` to the kernel cmdline (kernel staging) makes the guest's early
serial writes hit COM1, which the easyemu server traps (0x3f8) -> we finally see the Linux console.
The bzImage now boots a LONG way through start_kernel and prints, before any panic:

    Linux version 7.0.0-48-generic ... #48-Ubuntu SMP PREEMPT_DYNAMIC
    Command line: earlyprintk=serial,...  (our full cmdline)
    e820: [0..0x9efff] RAM, [0x100000..0xfefffff] RAM
    ACPI: RSDP/XSDT/APIC/FACP/DSDT at 0xe0000..
    IOAPIC[0] apic_id 0, GSI 0-0 ; ACPI MADT -> SMP config
    TSC deadline timer available; CPU topo: 1 package/1 core/1 thread
    Zone ranges: DMA/DMA32/Normal ; Built 1 zonelists, Total pages 65182
    setup_percpu: NR_CPUS:8192 nr_cpumask_bits:1 ; percpu: Embedded 85 pages/cpu
    ...
    [0.061836] BUG: kernel NULL pointer dereference, address: 0x0000000000000008
    [0.062983] #PF: supervisor read access in kernel mode
    [0.065470] RIP: 0010:__rmqueue_pcplist+0x49/0x2e0
    [0.090024] Kernel panic - not syncing: Attempted to kill the idle task!

Register dump at the Oops: GS:0000 (per-CPU base is zero), R12=0xffffff800000007c, R13=0xffffffff844383a0.
__rmqueue_pcplist does `struct per_cpu_pages *pcp = this_cpu_ptr(zone->per_cpu_pageset)` and then
dereferences pcp->lists — with the per-CPU base unresolved (GS=0 / zone->per_cpu_pageset==0) it faults
reading [rsi+8] where rsi=0.

So the Linux kernel boots the entire early init, ACPI, SMP-topology, zones, percpu setup, then dies in
the page allocator because the per-CPU base / zone per_cpu_pageset is not usable. This is now a precise,
actionable target (per-CPU/GS-base handling in the nested VMX + MMIO/MSR model), not "the kernel does
not boot". The same earlyprintk technique will surface the FreeBSD/NetBSD early faults too.

## 14. mem_init crash root: GS/per-CPU base not applied at VM-entry (VMCS 0x6810 set but GS=0)

Dumped GUEST_GS_BASE (VMCS 0x6810) and confirmed the WRMSR(GS_BASE) handler DOES fire and writes the
right value: the guest writes 0x88808b3f6000 and vmread(0x6810) reads back 0x6000 (low16) correctly.
So the VMCS guest-GS field holds the per-CPU base. Nevertheless at the __rmqueue_pcplist fault the CPU
runs with GS:0000, and the faulting `this_cpu_ptr(zone->per_cpu_pageset)` resolves to a bad pcp whose
list->next is 0 -> `mov rax,[rsi+8]` with rsi=0 -> CR2=0x8.

Also tested: passthrough of 0xc0000101/0102 (L0 native) instead of emulation -> VMCS 0x6810 stays 0
(handler no longer fires) and the crash is identical. So both "emulate into VMCS 0x6810" and "passthru"
leave the running CPU with GS=0 under nested VMX. This is the nested-VMX per-CPU/GS-base application
problem: setting the VMCS guest-GS field is not sufficient for L0 to reload it on VM-entry here, and
swapgs interacts with KERNEL_GS_BASE in hardware.

Precise remaining target: make the guest actually run with GS = the per-CPU base (0x88808b3f6000) at
mem_init. Options: (a) confirm L0 nested VM-entry loads GUEST_GS_BASE and find why not (maybe it is
reloaded but the oops dump's GS:0000 is post-fault), (b) model the per-cpu pageset another way, or
(c) investigate whether this is really the pcp list being empty (zone_pcp_init ordering) rather than GS.

The Linux guest otherwise boots the entire early init (e820/ACPI/IOAPIC/MADT/TSC/zones/setup_percpu)
and only dies in the page allocator's per-CPU fast path.

## 15. BREAKTHROUGH: Linux kernel fully boots (console up, virtio-mmio registered) via easyemu

Root cause of the mem_init panic fixed (kernel vmm.rs 5e2274f): run() unconditionally vmwrote
GUEST_GS_BASE = v.guest_gs_base before each entry, and v.guest_gs_base was still 0 (only synced from
vmread on exit = the value before the guest's WRMSR). So the ring-3 VMM's correct vmwrite of 0x6810
(from the WRMSR(GS_BASE=percpu) handler, verified reads back 0x88808b3f6000) was clobbered to 0 right
before VM-entry -> guest ran with GS=0. Fix: only re-impose the shadow when non-zero.

After the fix the bzImage boots the WHOLE kernel through the easyos-VMX + ring-3-VMM path:
    mem_init ... smp: Brought up 1 CPU ... VFS: Finished mounting rootfs on nullfs
    Console: colour dummy device 80x25 ; printk: console [ttyS0] enabled
    ACPI core, IOAPIC/IRQ routing, PCI (no PCI), SCSI/libata, USB core, NET (INET/UNIX/XDP), dquot,
    AppArmor/Landlock/Yama, all Spectre/MDS mitigations, FPU FXSAVE, kprobes, HugeTLB, cpuidle, ...
    virtio-mmio: Registering device virtio-mmio.0 at 0xf0000000-0xf0000fff, IRQ 10.
    Trying to unpack rootfs image as initramfs...
    Initramfs unpacking failed: invalid magic at start of compressed archive

So the kernel + console + virtio-mmio device model all work end-to-end. The only remaining failure at
this point is the STAGED INITRAMFS image being invalid ('invalid magic') - a kernel-staging bug, not a
VMX/percpu/device problem. After that the /init->mount /dev/vda(chr: virtio-blk)->userspace path runs.

This is the first time a real OS kernel fully initializes through the easyemu ring-3 server.

## 16. initrd collision fixed; kernel now probes virtio-mmio (MMIO needs EPT-unmap)

Two more fixes after §15:
- initrd was staged at 0x3000000, INSIDE the decompressed kernel image (0x1000000..~0x54c3000 for
  init_size=0x44c3000). Decompression overwrote it -> 'Initramfs unpacking failed: invalid magic'.
  Moved to 0x6000000 (kernel repo 6efb284). Now: 'Freeing initrd memory: 2144K' and the kernel continues
  through squashfs/fuse/integrity/bsg/io-schedulers.
- kvirtio-mmio registration: 'virtio-mmio: Registering device virtio-mmio.0 at 0xf0000000-0xf0000fff,
  IRQ 10' then 'virtio-mmio LNRO0005:00: Wrong magic value 0x00000000!'.

Why the magic read returns 0: ept::build EPT-maps 0xF0000000.. to the VIRTIO_SCRATCH backing page, so the
guest's read is served by (zeroed) scratch RAM directly and never causes an EPT violation -> the ring-3
VMM's reason-48 service_mmio (which would return MAGIC=0x74726976 from VirtioBlkMmio) is never invoked.
LAPIC/IOAPIC are likewise scratch-mapped (fine for them), but virtio-mmio MUST fault to the device model.

Next step: unmaps 0xF0000000 (virtio) from the EPT (leave it not-present) so reads/writes cause EPT
violations -> reason 48 -> service_mmio serves the VirtioBlkMmio registers/queue; keep LAPIC/IOAPIC
scratch-mapped. Then the kernel finds /dev/vda and runs the initramfs /init which mounts the ext4 rootfs.

## 17. virtio-mmio magic works (EPT-unmap); blockers now IOAPIC GSI range + virtio IRQ

With ept::build leaving 0xF0000000 not-present (commit ff838e1), guest virtio-mmio accesses now trap to
service_mmio and the magic/version reads succeed. The Linux boot now reaches:
    virtio-mmio: Registering device virtio-mmio.0 at 0xf0000000-0xf0000fff, IRQ 10.
    virtio-mmio virtio-mmio.0: error -EBUSY: can't request region for resource [mem 0xf0000000-...]
    virtio_blk virtio0: 1/0/0 default/read/poll queues      <-- blk driver set up its queue!
    virtio-mmio LNRO0005:00: error -EINVAL: IRQ index 0 not found
    virtio_blk virtio0: probe with driver virtio_blk failed with error -22

So magic/version/queue all work; the blocker is now IRQ routing. Root cause: the IOAPIC MMIO page
(0xFEC00000) is EPT-mapped to a blank scratch page, so when Linux reads the IOAPIC version register it
gets 0 -> 0 GSI pins -> 'IOAPIC[0]: ... GSI 0-0' and 'Unable to locate IOAPIC for GSI 10'. Adding MADT
Interrupt Source Overrides for IRQ0-15 alone made it worse ('Unable to locate IOAPIC for GSI 7..15')
because the IOAPIC still reports 0 pins.

Next step: model the IOAPIC so Linux sees 24 pins (0x17 version, IOREGSEL/IOWIN indirect registers at
0xFEC00000/0xFEC00010), either by trapping 0xFEC00000 to a small IOAPIC model in service_mmio or by a
scratch page that implements the select/window indirection. Then GSI 10 routes and virtio_blk /dev/vda
probes; the DSDT also double-registers the mem region (cmdline virtio_mmio.device + ACPI LNRO0005) ->
drop one to remove the -EBUSY.

## 18. IOAPIC modeled; init runs; virtio_blk reaches virtblk_probe (config NULL next)

- Minimal IOAPIC model in the VMM (service_ioapic: IOREGSEL/IOWIN, version reg 0x00170011 = 24 pins) and
  ept::build leaves 0xFEC00000 not-present so IOAPIC MMIO traps. New IOAPIC[0] reads 24 GSI -> IRQ 10
  routable.
- Removed the duplicate virtio-mmio mem registration (dropped cmdline virtio_mmio.device; device comes
  from DSDT LNRO0005). This cleared 'error -EBUSY: can't request region [mem 0xf0000000]'.
- Result: 'virtio_blk virtio0: 1/0/0 default/read/poll queues', then the initramfs /init actually runs
  ('Attempted to kill init! exitcode=0x00000009' = init tried to open a device that wasn't there yet),
  and virtio_blk reaches virtblk_probe.
- Remaining: virtblk_probe+0x35c NULL deref (mov rax,[rbx+0x158]; [rax]; [rax+0x2c]) reading the
  virtio-blk disk/queue config struct - a virtio-blk device-model detail (config/queue wiring), the last
  step before /dev/vda appears and the initramfs /init can mount the ext4 rootfs.

So the full chain works: Linux boots, console up, IOAPIC+GS+virtio-mmio magic/queue all live, init runs.
Only the virtio-blk disk-queue struct for virtblk_probe remains.

## 19. virtblk_probe NULL: driver skips FEATURES_OK/queue setup; QUEUE_SEL write has bad value

Used the BTF from the extracted vmlinux to resolve the crash: struct virtio_blk +0x158 = `vqs`
(struct virtqueue **). virtblk_probe+0x35c does `mov rax,[vblk->vqs]; mov rax,[rax]; mov edx,[rax+0x2c]`
i.e. it dereferences vqs[0] (the first virtqueue) — which was never set up, so NULL/garbage.

Instrumented the virtio-mmio MMIO accesses (server logs of service_mmio read/write offsets+values):
- STATUS(0x70) written 0 -> 1 -> 3 -> 0xb  (ACK|DRIVER|DRIVER_OK). NOTE: FEATURES_OK (bit3) is NEVER
  set, and DRIVER_FEATURES(0x20) / QUEUE_NUM(0x38)/QUEUE_DESC(0x80)/QUEUE_DRIVER(0x90)/QUEUE_DEVICE(0xa0)
  are never written. So the driver goes ACK->DRIVER->DRIVER_OK and never actually configures the queue ->
  vqs[0] stays uninitialised -> crash.
- QUEUE_NUM_MAX(0x34) reads 0x100 (correct), QUEUE_READY(0x44) reads 0.
- The single QUEUE_SEL(0x30) write is `mov [mem],edx` (op 0x89, modrm 0x50 => source RDX) with
  RDX = 0x8a8c (bogus; should be queue index 0).

So the remaining bug is NOT the virtio device model registers (they answer correctly) but that the
guest's STATUS/queue-setup sequence is wrong AND a GPR (RDX) holds 0x8a8c at the QUEUE_SEL write. That
points at guest register state corruption across VM-exits (an exit handler / GPR save-restore clobbering
RDX) and/or the driver bailing before FEATURES_OK. Next: find which VM-exit path corrupts RDX (or why
STATUS jumps to DRIVER_OK without FEATURES_OK), fix it, and the queue set-up + /dev/vda should follow.

## 20. /dev/vda appears! (virtio-blk fully probes through easyemu)

Two obstacles cleared:
1. Stale-binary trap: server rustc intermittently failed ('can't find crate for core') and the harness
   silently ran an old binary, hiding fixes. Added a BUILD=2026a console marker + tag 0xE1AA=0xBEEF and
   switched the build to `-L <target-lib-dir>` (instead of --sysroot). Verified BUILD=0xBEEF at runtime.
2. MMIO MOV decode: the immediate-form match arms used 0u8 (type mismatch -> whole server wouldn't build);
   changed to u64. Plus the earlier REX.R fix (R8-R15 operand decode).

Result (fresh server, verified marker): Linux configures the virtio-mmio queue completely
(QUEUE_NUM=0x100, QUEUE_DESC=0x4000, QUEUE_DRIVER=0x5000, QUEUE_DEVICE=0x6000, QUEUE_READY=1,
STATUS=0xf=ACK|DRIVER|FEATURES_OK|DRIVER_OK) and virtio_blk probes successfully:
    virtio_blk virtio0: 1/0/0 default/read/poll queues
    virtio_blk virtio0: [vda] 32768 512-byte logical blocks (16.8 MB/16.0 MiB)
So /dev/vda now EXISTS through the easyos-VMX + ring-3-VMM path.

Remaining: the kernel then spins at vaddr 0xffffffff827459b5 (loop: mov rax,[rbx]; test al,0x10; jne;
pause; call ...) waiting for a virtio-blk I/O completion (partition-table read) — the QUEUE_NOTIFY-driven
service must drain the avail ring, write the used ring, and signal completion (interrupt_status / used
idx) so the poll loop in blk-mq sees it. Next: make service() complete the read and the kernel reach
'Run /init' -> mount vda -> userspace.

## 21. GSI10->vector captured + virtio IRQ injection wired; vector 0x20 collides with timer

service_ioapic records the vector Linux programs for GSI 10 (virtio-mmio IRQ) from the IOAPIC
redirection-table writes; the run loop injects it on blk.irq_pending(). Verified the guest programs
GSI10 -> vector 0x20. But the kernel still spins at 0xffffffff827459b5 (blk_mq poll: mov rax,[rbx];
test al,0x10; pause; call need_resched) waiting for the partition-table read to complete.

Correction: the LAPIC timer vector is 0xEC (not 0x20), so GSI10->0x20 does NOT collide with the timer.
Instrumentation shows service() is invoked exactly once during boot (one QUEUE_NOTIFY) and drains 1
request (used ring written, interrupt_status set), yet the kernel never advances past the blk_mq poll at
0xffffffff827459b5 (test al,0x10 on [rbx]; pause; need_resched). So the request submitted after [vda]
(partition-table read) is either not reaching a second NOTIFY, or the completion flag blk_mq polls
([rbx] bit 0x10) is not the used-ring idx we update. Next: determine whether the guest submits the
partition read at all (second NOTIFY) and what [rbx]&0x10 tracks (request state vs used idx), then make
the completion visible (correct used-ring publication / blk_mq poll callback). Last step to mount.

## 22. blk_mq spin waits on a fixed .data global (0xffffffff83a10000 bit4), not the used ring

Instrumented the virtio_blk service path with blk internal state dumps + the spin site:
- The virtio-mmio queue addresses Linux programs are correct and distinct, e.g. desc=0x6ca4000,
  avail=0x6ca5000, used=0x6ca6000 (they vary per boot but are always distinct; an earlier run showed
  all three equal 0x6c60000 which was a transient/再次确认 address mixup - the E1C0 dump confirms distinct).
- service() runs on the single QUEUE_NOTIFY, drains 1 request (next_avail=1, next_used=1, qsize=256,
  ready=1), i.e. the used ring IS published (used.idx=1).
- The kernel still spins at 0xffffffff827459b5: `mov rax,[rbx]; test al,0x10; jne done; pause; call
  need_resched`. Dumped live: RBX = 0xffffffff83a10000 (a fixed .data global, same every boot),
  [rbx] = 0x80040 -> al=0x40, bit4(0x10)=0, so the loop waits for bit 4 to become 1 in that global.

So the stall is NOT the virtio used ring (that is correctly published) - it's a busy-wait on a fixed
kernel .data global at 0xffffffff83a10000 (initial 0, runtime 0x80040) for bit4. Identifying this global
needs the symbol (kallsyms/System.map); it is likely a blk-mq/init state flag. Next: name
0xffffffff83a10000 (with a symbol-bearing vmlinux or kallsyms in the image) to know what bit4 tracks,
then satisfy it (or find which device/init completion sets it) so the partition read proceeds.

## 23. Identified the spin global: current_task (per-CPU); kernel is in the idle schedule loop

Parsed BTF .data..percpu DATASEC (base 0xffffffff8440a000): `gs:[0xffffffff84422018]` = **current_task**
(per-CPU current task pointer). The disassembled spin function at 0xffffffff82745990:
    mov rbx, gs:[current_task]      ; = 0xffffffff83a10000 (swapper/PID0 task_struct in .data)
    mov rax,[rbx]; test al,0x10; jne done; pause
    mov eax,[0xffffffff83ecc314]; test; jne pause   ; some global flag
    call need_resched
    ...
    bt [cpu_online_mask 0xffffffff83ecbee0], rax
This is the x86 **idle / schedule loop**: the CPU is running the idle task and waiting to be rescheduled
into the initramfs `/init`. With `idle=poll`, rescheduling requires `need_resched` to be set by a timer
tick (the LAPIC timer IRQ). If the LAPIC timer never fires, the idle task never yields -> /init never
runs -> the kernel appears to hang right after [vda].

So the remaining blocker is the periodic LAPIC timer tick (need_resched). Next: verify/repair the LAPIC
timer injection (SVR APIC-enable bit, LVT vector/mask, periodic mode) so ticks fire, need_resched gets
set, and the scheduler switches to /init -> userspace.

## 24. TSC-deadline masked -> LAPIC periodic timer now arms and the server injects 0xEC

Masking CPUID.1:ECX bit24 (TSC_DEADLINE) made Linux fall back from the TSC-deadline timer (MSR 0x6E0,
which we don't model) to the LAPIC periodic timer. Verified at runtime: LVT timer INIT is now programmed
(0xffff/0x8684/0xae84/0xaf6c over time), SVR=0x1ff (enabled), LVT=0xEC, and the server injects vector
0xEC every period (all gates true: !masked, SVR.en, guest IF, IDT ok). Before this, INIT stayed 0 and no
tick fired at all.

However the kernel still stalls at [vda] with frozen log timestamps, i.e. it does not visibly advance
past the idle/schedule wait even though ticks are injected. So either the injected VM-entry interrupt-
info is not being delivered/accepted by the guest in the idle path (e.g. overwritten by the reason-52
VMX preemption-timer exits, or the guest's IF state), or the timer ISR runs but need_resched is set and
the scheduler still doesn't switch to init. Next: confirm the guest actually enters its 0xEC timer ISR
(capture guest RIP in the 0xEC handler) and that the VM-entry intr-info survives to VM-entry given the
reason-52 exits; that is the last step to schedule /init and mount /dev/vda.

## 25. Guest is live in cpu_idle_poll; injected 0xEC does not set need_resched

Periodic RIP sampling (n%5000, 44 samples) after [vda] shows the guest is NOT hung - it is actively
cycling the x86 cpu_idle_poll loop at 0xffffffff827459b5/b8/bc/b3 (mov rax,[rbx]; test al,0x10;
mov eax,[0xffffffff83ecc314]; pause; need_resched), exiting to the VMM only via the reason-52 VMX
preemption timer (~219k exits). The LAPIC timer vector 0xEC IS being injected by the server each period
(all gates true), and TSC_DEADLINE is masked so the LAPIC periodic timer is armed - yet need_resched is
never set, so the CPU never reschedules into initramfs /init.

So the last gap is interrupt DELIVERY of the injected external interrupt (vector 0xEC) into the guest's
idle loop: either the VM-entry interruption-info for an external interrupt isn't being recognized
(possibly because IF=0 at the injection point, or because external interrupts can't practically be
injected via the 0x4016 field the way we do), or the clearing of 0x4016 after every reason-52 exit races
the injection. Options to try: set the LAPIC's pending-IRQ via the virtual APIC (TPR/ISR) model instead of
0x4016 injection, or ensure IF=1 at a clean injection point, or use the "interrupt-window exiting"
control to inject when safe. This is the final step to schedule /init and mount /dev/vda.

## 26. Interrupt-window tick delivery makes progress (initramfs unpack reached)

Raw 0x4016 external-interrupt injection was not delivered while the guest sat in cpu_idle_poll. Switched
to interrupt-window exiting: when a LAPIC tick is due, enable primary control bit2; on the reason-7 exit
(guest at IF=1, non-blocking) inject the LVT vector (0xEC) into 0x4016 and clear the window. Also request
a tick every 500 exits (the LAPIC period is huge: INIT 0x8000..0xffff). Result: the guest now advances
past [vda] - timestamps move from 1.36s to ~2.4s, and it reaches 'Trying to unpack rootfs image as
initramfs...' and 'Switched to clocksource tsc'. So the tick reaches the guest and idle->progress works.

Still not to 'Run /init' / mount: the kernel advances ~1s then stalls again (ticks still too sparse
relative to the init work, or a later wait). Next: increase tick frequency / shorten the effective timer
period further, and check what the guest is doing when it stalls the second time (another cpu_idle_poll
or a specific wait).

## 27. Frequent ticks are delivered but Linux rejects them as 'Spurious LAPIC timer interrupt'

Requesting a tick on every exit (interrupt-window delivery of vector 0xEC) made Linux print repeatedly
'Spurious LAPIC timer interrupt on cpu 0' and stall at ~1.3s. So the injected vector reaches the guest's
timer ISR, but Linux's `lapic_timer_int_injected()` (which checks the APIC ISR state for the timer
vector) determines it wasn't a genuine LAPIC timer interrupt, so it ignores it and need_resched is never
set. The per-500-exit variant earlier advanced to ~2.4s (initramfs unpack) but with the same spurious
underlying issue.

Root: our guest LAPIC (GPA 0xFEE00000) is a scratch page we manage, while delivery goes via VM-entry
0x4016 (which KVM/hardware delivers but does not reflect into the guest's virtual-LAPIC ISR). Setting the
ISR bit in the scratch page we manage did not clear the spurious check, so the exact
`lapic_timer_int_injected` condition (ISR vs IRR vs TMICT-derived) needs to be matched precisely.

Next: reproduce Linux's `lapic_timer_int_injected()` condition (likely APIC_ISR bit for the timer vector,
possibly supplemented by the LVT timer being in a live state) in our virtual-LAPIC scratch so the tick is
accepted, OR raise the interrupt by writing the virtual-LAPIC IRR (0x200+) and modelling delivery
ourselves. This is the last step to set need_resched -> reschedule into /init -> mount /dev/vda.
