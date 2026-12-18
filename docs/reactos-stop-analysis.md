# ReactOS on ehyp: where it stops, and why

Status: **not booting.** ReactOS reaches late kernel init and then stops on a
`DbgBreakPoint()` that the guest triggers on itself. This note records what was
measured, so the next person does not have to re-derive it.

## Symptom

Screen stays at 0 px. Serial (Debug build, `reactos-bootcd-0.4.17-dev-1465-x86-gcc-lin-dbg.iso`)
ends with:

```
(ntoskrnl/ke/i386/cpu.c:438) Prefetch Cache: 64 bytes  L2 Cache: 1310720 bytes ...
Entered debugger on embedded INT3 at 0x0008:0x805C0444.
kdb:>
```

`cont` at the prompt resumes and immediately hits the same INT3 again, so this is a
deterministic stop, not a transient one.

## What the stop actually is

`0x805C0444` is the `int3` of `DbgBreakPoint` (`sdk/lib/rtl/i386/debug_asm.S`,
symbol at RVA `0x1C0445`; the `int3` byte itself is `0x1C0444`). Confirmed by cutting
ntoskrnl out of the ISO (ISO9660 walk to `/i386/system32/ntoskrnl.exe`, LBA 54241) and
matching its `.rossym` records at exact RVAs — nearest-symbol lookup gives wrong
answers here because `RtlQueueApcWow64Thread` sits at RVA `0x1C0440`, six bytes earlier.

The guest is a **Debug (`#if DBG`) build**, so several diagnostics are compiled in that a
release build does not have. One of them is the cause (next section).

## Root cause: the Debug-only DPC watchdog

`ntoskrnl/ke/time.c`, `KeUpdateRunTime()`:

```c
#if DBG
    Prcb->DebugDpcTime++;
    if (Prcb->DebugDpcTime == KiDPCTimeout)
    {
        DbgPrint("*** DPC routine > 1 sec --- This is not a break in KeUpdateSystemTime\n");
        if (KdDebuggerEnabled) DbgBreakPoint();
        Prcb->DebugDpcTime = 0;
    }
#endif
```

with `KiDPCTimeout = 110` (`ntoskrnl/ke/dpc.c`) — about 1.1 s of consecutive timer ticks
spent inside a DPC. So the guest does not fault: **a deferred procedure call is taking
longer than a second, and the Debug build's watchdog fires `DbgBreakPoint()` on purpose.**

That also explains the earlier observations that looked like a hang:

* `EXIT PROFILE ... intr=0 hlt=0` — the vCPU is not parked, it is running the long DPC.
* `IF=0` in every sample — DPCs run at `DISPATCH_LEVEL` with interrupts masked.
* Only a handful of samples land in kernel code — the sampler fires between exits, and a
  busy DPC produces few.

The exact caller list into `DbgBreakPoint`/`RtlpBreakWithStatusInstruction` was obtained by
scanning ntoskrnl's code sections for `E8/E9 rel32` whose target falls in RVA
`0x1C0440..0x1C044B` (98 hits). The ones that matter here are `KeUpdateRunTime`
`ke/time.c`, `KeUpdateSystemTime` `ke/time.c`, `KiCheckTimerTable` `ke/dpc.c`.

## What is NOT the cause (each measured)

These were all tested and ruled out; do not re-investigate them.

| Hypothesis | How it was ruled out |
|---|---|
| CD/ATAPI read broken | 871 ATAPI READ(10) packets, 0 errors, LBAs up to 0x2B98D |
| CMOS/RTC wrong | Status C = 0x00, Status D = 0x80, same as qemu |
| LAPIC timer missing | qemu with the same image also has LVTT `0x00010000` masked |
| South-bridge topology | pure PIIX3 vs q35 gives byte-identical FreeLoader output |
| ACPI tables | `[acpi] tables = false` changes nothing |
| RAM size | 512 / 1024 / 2048 MiB all stop at the same place |
| Page-table shape | full PD walk: 30 PDEs present, 0 large, 0 read-only |
| hal.dll ASSERT | hal imports RtlAssert but has 0 call-through-IAT sites to it |
| GETCAPS / VBE maxima / LFB base | aligned to qemu; no effect |
| `kdb>` itself | release build (`reactos.iso`) never enters it and still stops |

## Tooling that now exists (and works)

* **`EHYP_RIP_SAMPLE`** prints `rip rsp rbp rax..rdi cr3 rflags cs csbase phys`. `phys` comes
  from a 4-level walk with an i386 2-level fallback (`virt_to_phys32`), so i386 guests are
  resolvable — without it every ReactOS RIP looked NOT-MAPPED.
* **`EHYP_WALK_PD`** dumps the page directory (Present/RW/US/PS + base) from the sampled CR3.
* **`kdb>` is interactive.** The debugger reads its commands from the **PS/2 controller**
  (kdps2kbd.c polls 0x64/0x60), *not* from COM1 — `serial_in` can never drive it. Inject with
  `POST /api/command {"command":"key","key":"b"}`. `bt`, `regs`, `x 0xADDR` all work.
  `x` needs the `0x` prefix, and the `L` count argument needs an uppercase L that the current
  key injection cannot produce.

## Two real bugs found while building that tooling (both fixed)

* `51ae7b8` — the COM1 THR write path wrote every byte twice (the 16550A model already
  forwards THR to the sink). Every console line was doubled, which read as "the debugger
  echoes each key twice" and sent several rounds after a non-existent keyboard bug.
* `9d56753` — `i8042::push_key` must queue the break code as well as the make code. With
  make-only, ReactOS's debugger (which clears its auto-repeat state on a released code)
  dropped every doubled character: `x 0xffdff000` arrived as `x 0xfdf0`.

## Where to go next

The remaining question is **which DPC runs >1 s on ehyp but not on qemu**. Candidate: the
AHCI/CD path, since it is the one device ehyp drives itself and the guest spends its boot
doing CD reads. Compare the same Debug ISO under qemu: if qemu also fires the watchdog, the
watchdog is a red herring and attention should move to why the screen never leaves text
mode; if it does not, instrument the DPC path (`HalRequestSoftwareInterrupt` /
`Prcb->DpcData`) to find the long one.
