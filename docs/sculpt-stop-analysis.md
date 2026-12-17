# Sculpt (Genode 26.10) on ehyp — where it stops, and what it is not

QEMU baseline (works): `-machine q35 -accel kvm -cpu Skylake-Client -m 1024
-drive format=raw,file=sculpt.img -netdev user,id=net0 -device e1000,netdev=net0`
→ 1024x768 desktop, 785,770 non-black pixels.

Third-party-confirmed baseline facts:
- `/disks/osimages/sculpt.img` is byte-identical (md5 `1e2a7d74…`) to the current official
  `https://genode.org/files/sculpt/sculpt-26-10.img`.
- GPT: BIOSBOOT (LBA 40), GRUB2 FAT (141), GENODE ext2 (5552, 76,800 sectors).
  `/boot/grub/grub.cfg` loads multiboot2 `/boot/bender intel_hwp_performance` + module2
  `/boot/image-hw.elf.gz image-hw.elf`.
- `image-hw.elf.gz` is 38 MB → 95 MiB ELF, x86-64, entry 0x200078; 3 PT_LOADs:
  0x200000 (r-x, 0x2a1d4), 0x22b000 (rw, 0x219000), 0x444000 (r, 0x5ee6000 → ends 0x632a000).

## ehyp state

With SeaBIOS + q35 + AHCI + e1000, `EASY_HYPERVISOR_SEABIOS_FSEG_RSDP` **unset**:

1. GRUB runs, reads the whole disk (82392 sectors), commits VBE mode 0x142.
2. bender (relocated by GRUB to 0x200000) runs in long mode and loads the kernel image.
3. The kernel entry (at 0xffffffc000054e31, phys 0x499e31) runs:
   ```
   sti ; cpuid (eax=1)  -> eax=0x506e3
   ebx>>24 & 0xff = APIC id (0)
   rax = apic_id * 0x100000 + 0xffffffe070000000 + 0x10000 - 8
   mov rsp, rax        -> rsp = 0xffffffe07000fff8
   jmp 0x50ef90        -> movabs r11,0x759b0 ; push r15
   ```
4. `push r15` at 0x50ef9a → **#PF** (stack page `0xffffffe070000000` is unmapped in the
   page table in use, cr3=0x100000) → no valid IDT → **triple fault**.

The page-table walk for 0xffffffe07000fff8 under cr3=0x100000 (read out of guest RAM
with EHYP_DUMP_PA):
```
PML4[0x1ff] = 0x632a027  present
PDPT[0x181] = 0x6335027  present
PD[0x180]   = 0          NOT PRESENT
```
QEMU, after its kernel has booted (cr3=0x6dcb00a), has PD[0x180] present
(0x6332027 → 4K page 0x11000). So on ehyp the kernel is handed a page table that does not
map the per-CPU stack area the kernel entry immediately switches to.

## Multiboot2 memory map ehyp gives GRUB/bender vs QEMU

Read out of guest RAM at 0x1010c8 (the multiboot2 info pointer; total_size 0x648 on ehyp,
0x680 on qemu). Type-6 memory map entries:

| # | ehyp base / len / type | qemu base / len / type |
|---|---|---|
| 0 | 0x0 / 0x9fc00 / 1 | same |
| 1 | 0x9fc00 / 0x400 / 2 | same |
| 2 | 0xf0000 / 0x10000 / 2 | same |
| 3 | 0x100000 / **0x3feff000** / 1 | 0x100000 / **0x3fedf000** / 1 |
| 4 | 0x3ffff000 / 0x1000 / 2 | 0x3ffdf000 / 0x21000 / 2 |
| 5 | 0xb0000000 / 0x10000000 / 2 | same |
| 6 | 0xfed1c000 / 0x4000 / 2 | same |
| 7 | 0xffc00000 / 0x400000 / 2 | 0xfeffc000 / 0x4000 / 2 |
| 8 | — | 0xfffc0000 / 0x40000 / 2 |

So ehyp's usable RAM ends 0x21000 higher and it lacks the two high reserved windows
(0xfeffc000, 0xfffc0000); it has one reserved entry (0xffc00000, 4 MiB) where qemu has two
smaller ones. This is the prime suspect for why bender builds different page tables (the
PD[0x180] entry is missing) and is the next thing to reconcile — ehyp's `fw.is_bios()`
`fwc.set_e820` in machine_pc.rs uses:
```
(0, mem_size, 1)
(0xE000_0000, 0x1000_0000, 2)
(0xFD00_0000, 0x0100_0000, 2)
(0xFEC0_0000, 0x0140_0000, 2)
(0xFFC0_0000, 0x0040_0000, 2)
```
and SeaBIOS derives the rest.

## Environment switches measured

- `EASY_HYPERVISOR_SEABIOS_FSEG_RSDP=1` (a Hurd-only ACPI layout) makes Sculpt fail EARLIER:
  bender faults at `0x21a5a3: mov eax,[rcx]` with rcx=0xffc10000 (the HURD_ACPI_TABLES
  window). Sculpt must be run WITHOUT it.
- `EASY_HYPERVISOR_NO_AVX2=1`, `EASY_HYPERVISOR_SAFE_CPU=1`, `EASY_HYPERVISOR_RAW_XSAVE=1`:
  all still triple-fault.
- `EHYP_SINGLESTEP_BLOCKIRQ=1` (KVM_GUESTDBG_BLOCKIRQ): unchanged → not a pending-interrupt-at-sti
  problem.
- qemu with `-cpu Skylake-Client-v4` (the model ehyp mirrors) boots Sculpt to 785,770 px,
  and qemu with `-machine q35 + ich9-ahci + ide-hd` also does → not CPU model, not AHCI.

## Instrument used

`EHYP_SINGLESTEP=<lo>-<hi>` (hex) arms KVM single-step once RIP is in range and dumps the
last 400 (rip,rsp,rflags,rcx,rax,cr3) on Shutdown. Only way to see the faulting instruction
because KVM resets RIP before delivering KVM_EXIT_SHUTDOWN.

## bender mapping loop: call list comparison (measured)

The mapper is at 0x215580 (and a variant at 0x215600); it takes
  rdi = page-table page, rsi = base (physical), rcx = length, rdx = flags.
It is entered via an indirect call at 0x215d1f (inside the function starting at 0x215c00), whose
caller chain on the stack is 0x215d21 -> 0x21d30e.

qemu gdbstub (hbreak 0x215600, all 14 calls in order):
  rdi=0x632b000 rsi=0x10000000 rcx=0x1000
  rdi=0x632b000 rsi=0x10001000 rcx=0x203000
  rdi=0x632f000 rsi=0x200000   rcx=0x244000
  rdi=0x6331000 rsi=0x30000000 rcx=0x10000     <-- builds PD[0x180]
  rdi=0x6331000 rsi=0x30020000 rcx=0x8000
  rdi=0x632b000 rsi=0x30000000 rcx=0x1000
  ... (0x30002000, 0x30004000, 0x30006000, 0x30008000, each rcx=0x1000)
  rdi=0x6334000 rsi=0            rcx=0x12c000
  rdi=0x6334000 rsi=0            rcx=0x1000
  rdi=0x6334000 rsi=0x12c000     rcx=0x26c000
  rdi=0x6331000 rsi=0            rcx=0x1000

ehyp (EHYP_SINGLESTEP 0x215000-0x216000, 20545 steps):
  first step rbp=0x10001000 r8=0x74, then one 0x215660 hit with rbp=0x10200000 r8=0x81,
  and one 0x215898 hit with rbp=0x12c000 r8=0x0.
  No step has rbp/rsi = 0x30000000; the 0x30000000 group never happens.

So on qemu bender maps an extra region at physical 0x30000000..0x30030000 (which fills
PD[0x180]) that ehyp never maps. That group still has to be traced back to the structure the
caller at 0x215c00 iterates.

### PDPT-level mapper 0x215c00 call list (qemu gdbstub)

  0x215c00 rdi=0x632a000 rsi=0x6010000000 rdx=0x100000   rcx=0x1000
  0x215c00 rdi=0x632a000 rsi=0x6010001000 rdx=0x632a000  rcx=0x203000
  0x215c00 rdi=0x632e000 rsi=0x200000     rdx=0x200000   rcx=0x244000
  0x215c00 rdi=0x632a000 rsi=0x6070000000 rdx=0x2000     rcx=0x10000   <-- PD[0x180]
  0x215c00 rdi=0x632a000 rsi=0x6070020000 rdx=0x12000    rcx=0x8000
  0x215c00 rdi=0x632a000 rsi=0x6030000000 rdx=0          rcx=0x1000
  0x215c00 rdi=0x632a000 rsi=0x6030002000 rdx=0xfee00000 rcx=0x1000
  0x215c00 rdi=0x632a000 rsi=0x6030004000 rdx=0xfec00000 rcx=0x1000
  0x215c00 rdi=0x632a000 rsi=0x6030006000 rdx=0x101000   rcx=0x1000
  0x215c00 rdi=0x632a000 rsi=0x6030008000 rdx=0x3ffe2000 rcx=0x1000
  0x215c00 rdi=0x632a000 rsi=0x4000000000 rdx=0x445000   rcx=0x12c000
  0x215c00 rdi=0x632a000 rsi=0x4000000000 rdx=0x445000   rcx=0x1000
  0x215c00 rdi=0x632a000 rsi=0x400012c000 rdx=0x652d000  rcx=0x26c000
  0x215c00 rdi=0x632a000 rsi=0x6040000000 rdx=0x1a000    rcx=0x1000

rsi is a virtual address whose PDPT/PD indices are (rsi>>30)&0x1ff / (rsi>>21)&0x1ff:
0x6070000000 -> PDPT 0x181, PD 0x180. So the range that builds PD[0x180] is
"virtual 0x6070000000 <- physical 0x2000, len 0x10000" plus 0x6070020000 <- phys 0x12000,
len 0x8000. On ehyp the 0x215c00 trace (and therefore this range) never occurs; what feeds
these (rsi, rdx, rcx) triples is the next thing to identify.

### 0x216160 (per-VA-base mapping entry) call list, qemu gdbstub

  rsi (virtual base)                rdx  rcx          ret
  0xffffffe010000000                 1    0x200000000  0x216929
  0xffffffe010001000                 2    0x200000000  0x21697c
  0x200000                           3    0x200000000  0x21732f
  0x4                                0    0x23c508     0x2179ca
  0x1                                0    0x10000      0x217a3a
  0xffffffe030000000                 4    0x1          0x217460
  0xffffffe030002000                 5    0x1          0x217460
  0xffffffe030004000                 6    0x1          0x217460
  0xffffffe030006000                 7    0x1          0x217460
  0xffffffe030008000                 8    0x1          0x217460
  0xffffffc000000000                 9    0x200000000  0x216d02
  0xffffffc000000000                 10   0x200000000  0x216e87
  0xffffffc00012c000                 11   0x200000000  0x216d02
  0xffffffe040000000                 12   0x200000000  0x217577

The last call is the one whose mapping covers 0xffffffe070000000 (rsi=0xffffffe040000000 with
0x200000000 length). ehyp EHYP_SINGLESTEP run over 0x215000-0x217000 never hit 0x216160 itself
(it hit the body 0x2167e8..0x2168b7 and the small helper 0x220d50 which returns
0xffffffe010000000), so the list of VA regions it iterates differs.

### Which 0x215c00 mappings ehyp lacks (EHYP_HWBP measurement)

  qemu has, right before its last call:
    rsi=0x6030008000 rdx=0x3ffe2000 rcx=0x1000   (phys 0x3ffe2000 = ACPI DSDT, starts "PIRQ")
    rsi=0x6070000000 rdx=0x2000    rcx=0x10000  (PDPT 0x181 / PD 0x180 -> PD[0x180])
    rsi=0x6070020000 rdx=0x12000   rcx=0x8000
    rsi=0x6040000000 rdx=0x1a000   rcx=0x1000
  ehyp has only:
    rsi=0x6040000000 rdx=0x2000    rcx=0x1000   (then triple fault)

The physical 0x3ffe2000 is inside qemu top-of-RAM reserved ACPI window (0x3ffdf000 / 0x21000).
ehyp puts its ACPI tables at 0x7F000000 instead and its e820 has a different top-of-RAM window.

Tried and did not add the missing calls (still 11 hits, still triple fault):
  * EASY_HYPERVISOR_E820_QEMU=1
  * EHYP_BIOS_RSDP_LOADER=1 + EASY_HYPERVISOR_ACPI_V1_RSDP=1
  * all three together

### After the BIOS_ACPI_TABLES fix: ACPI tables present, 0x2178b0 still never called

Confirmed the ACPI tables are now written: EHYP_DUMP_PA 0x07e00000 shows XSDT at 0x7e00000,
RSDT 0x7e00044, FACP 0x7e00078, APIC 0x7e0018c, DSDT 0x7e00206, FACS 0x7e00387, MCFG 0x7e003c7,
HPET 0x7e00403. But "RSD PTR " is still absent from RAM (the RSDP at 0xE0000 is overwritten by
SeaBIOS shadow), and the mapping list at 0x215c00 is unchanged (11 hits; no ACPI DSDT mapping,
no 0x6070000000/0x2000).

Adding EHYP_BIOS_RSDP_LOADER=1 (table-loader, so SeaBIOS copies etc/acpi/rsdp into F-segment)
does not change the 0x215c00 list either, and the boot still triple-faults with 0 px.

Hardware breakpoints on the two spots qemu uses to build the missing mappings show ehyp never
reaches either of them even with the ACPI fix + RSDP loader:
  0x2178b0 (qemu: called from 0x219621 with rcx=0x3ffe2375, ACPI DSDT byte)  -> 0 hits
  0x2195cc (qemu: the ACPI table walker loop)                                -> 0 hits
So on ehyp the ACPI DSDT is present at 0x07e00206 but bender does not walk it the same way as
qemu walks the table at 0x3ffe2000.

## After the ACPI base fix: Genode kernel + userland run, screen still black

With EHYP_BIOS_RSDP_LOADER=1 (RSDP published into the F-segment) and the unified ACPI blob base:
  * triple fault is GONE; bender maps all 14 ranges (same as qemu), including
    0x6070000000 <- 0x2000 and 0x6030008000 <- 0x7e00000.
  * the Genode kernel reaches its idle loop at 0xffffffc000054e2e (cr3=0x728501f / 0x70ba01b).
  * RIP sampling over 140 s shows genuine userland execution: ~17.8k samples with cs=0x1b,
    rips like 0x844ef/0x8465a/0x84533/0xd5fc2 (many distinct user CR3s: 0x137001, 0x16d002,
    0x67ba004, 0x6873008, 0x6f9f00f, 0x8b6d02c ...). Userland runs for the first ~1-2 s
    then the machine idles (kernel idle loop) for the rest of the run.
  * the framebuffer mode is set twice by GRUB via Bochs dispi (640x480x32; VBE mode 0x142).
  * /api/screen.png is still all black (0 non-black px): Genode never paints the LFB, or
    paints somewhere else. There are NO PIO/MMIO exits after boot (PORT_HOT=0), and Genode
    does not re-read the disk after GRUB's initial 39,276,032 bytes (same as qemu blockstats
    at t=8s and t=58s: 39,339,520 bytes total read, unchanged).
  * the LFB KVM region IS mapped at 0xfd000000 (16 MiB) - log line present.

Multiboot2 framebuffer tag ehyp vs qemu (same sculpt.img, same vgabios-stdvga.bin):
  ehyp: addr=0xfd000000 pitch=2560 640x480 bpp=32  (tag size 0x26)
  qemu: addr=0xfd000000 pitch=5120 1280x800 bpp=32 (tag size 0x26)
So GRUB picks / vgabios program a smaller mode on ehyp. The VBE emulation trace shows the
GETCAPS probe answered, then XRES=0x280 YRES=0x1e0 BPP=0x20 ENABLE=0x41. Whether the 640x480
mode is why Genode's VESA/platform driver does not paint (or whether another userland service
fails) is the open question.

## Follow-up: forced-resolution test, and the ACPI walker now runs after the base fix

1. Forced-mode test on qemu: patched the image's grub.cfg with
   `set gfxmode=640x480x32 ; set gfxpayload=640x480x32` (and also just `gfxpayload`).
   qemu still booted at 1024x768 and painted the desktop (785,770 px), so the
   gfxpayload directive did not force 640x480 there; this experiment did NOT isolate
   resolution as a cause. (Separately: on ehyp, forcing `gfxmode/gfxpayload=1280x800x32`
   made the VBE mode become 1280x800x32 and the screenshot showed 3205 non-black px -
   the GRUB boot.png GENODE logo - so GRUB's mode set works, but Genode still never
   writes the LFB.)

2. With EHYP_BIOS_RSDP_LOADER=1 after the ACPI base fix, HWBP on the two ACPI-walk
   addresses shows the walker DOES now run on ehyp:
     0x2178b0: 1 hit, rcx=0x7e00024 (the XSDT phys address) - it was 0 hits before.
     0x2195cc: still 0 hits (qemu hits this loop; ehyp's small DSDT has no PIRQ/LNKA
     link devices so that particular loop is not taken).

3. On ehyp the only VBE mode writes come from GRUB (two `Bochs VBE mode set`s;
   EHYP_TRACE_VGA shows 65 VGA_W all during GRUB). On qemu, after Genode boots the
   active mode becomes 1024x768 that GRUB never set - i.e. Genode's own VESA/platform
   driver re-programs the VGA mode there. On ehyp no third mode set ever happens: the
   Genode VESA/platform driver never programs the mode, which is why the screen keeps
   whatever GRUB left (black, or the boot.png after a 1280x800 force).

4. ACPI blob checksum verification on ehyp (0x7e00000): XSDT/RSDT/FACP/APIC/DSDT/MCFG/HPET
   all checksum OK; FACS is a 64-byte stub with a bad checksum (probably harmless).
   XSDT points to FACP 0x7e00078, APIC 0x7e0018c, MCFG 0x7e003c7, HPET 0x7e00403; DSDT is
   reached via FADT at 0x7e00206. The ehyp DSDT has a _PRT with direct GSIs
   (0x0b,0x10,0x12) and no LNKA/PIRQ link devices; qemu's DSDT has the LNKA..LNKD/PIRQ
   link devices and an 8.4 KB body.

## Follow-up 2: qemu re-programs VGA from userland; ehyp never touches PCI config from Genode

1. qemu screendump sequence on the stock image:
   t=1s 1280x800 (GRUB's mode), t=2s 1024x768 (!!), t=3s 1024x768 with 785,770 px desktop.
   So on qemu Genode's userland (vesa_fb/platform) DOES change the VGA mode (1280x800 ->
   1024x768) and then paints. On ehyp the only `Bochs VBE mode set` lines are GRUB's two
   (640x480 by default; 1280x800 or 1024x768 when forced via grub gfxmode/gfxpayload, in
   which case the screen shows only GRUB's boot.png = 3205 px). Genode never re-sets the mode.

2. qemu after full boot is mostly idle too (300 `info registers` samples: 293 at the kernel
   idle loop 0xffffffc000054e2e, only 1 userland sample) - so "settles in idle" is NOT the
   difference; qemu's userland had already painted by then.

3. PCI config-space accesses on ehyp (RUST_LOG=device_io=debug):
   ALL CF8/CFC and ECAM accesses (185 CF8 + 255 ECAM) happen in the first ~33 ms after reset
   (11:34:31.441..11:34:31.475) = SeaBIOS probing. Genode's runtime makes ZERO PCI config
   accesses - it never enumerates PCI. qemu's Genode does (it configures the VGA).

4. ACPI table diff (FADT, after 36-byte header):
   qemu  FADT len 244 rev 3: firmware_ctrl=0x3ffe0000, dsdt=0x3ffe0040,
        smi_cmd=0x30200, acpi_enable=2, acpi_disable=3, gpe0_blk_len=0x10,
        flags=0x84a50000, ...
   ehyp  FADT len 276 rev 3: firmware_ctrl=0x7e00387, dsdt=0x7e00206,
        smi_cmd=0xf0f100, acpi_enable=0xf1, acpi_disable=0xf0, gpe0_blk_len=4,
        flags=0x04670000, ...
   qemu  MCFG: ECAM base 0xB0000000 seg 0 bus 0..255; ehyp MCFG: ECAM base 0xE0000000.
   ehyp XSDT entries: FACP 0x7e00078, APIC 0x7e0018c, MCFG 0x7e003c7, HPET 0x7e00403;
   DSDT 0x7e00206 via FADT. ehyp DSDT is 385 bytes, has _PRT with direct GSIs
   (0x0b,0x10,0x12) and no LNKA/PIRQ link devices; qemu DSDT is 8457 bytes with
   LNKA..LNKD/PIRQ links. ehyp FACS has a bad checksum (stub).

5. Multiboot2 VBE tags (type 7) are 784 bytes identically on both; the only differences are
   in the mode-info block (mode 0x142 on ehyp = 640x480, mode 0x17a on qemu = 1280x800);
   the VBE controller info (VESA 3.0) is byte-identical.

Hypothesis for next step: Genode's platform driver never starts/enumerates PCI on ehyp
(possibly because it reads the q35 MCFG at 0xB0000000 or because of the FADT/DSDT shape), so
vesa_fb never gets a VGA platform session and never re-programs the mode.

## After EHYP_ACPI_RESERVED_PAGE: ACPI survives, bender maps all 14 ranges, still no PCI enumeration

With EHYP_ACPI_RESERVED_PAGE=1 + EHYP_BIOS_RSDP_LOADER=1 (tables at 0x3ffff000, the page SeaBIOS
already marks reserved in its e820):

  * EHYP_HWBP is taken at 0x2178b0 once:
        rcx=0x3ffff024 (XSDT phys), rsi=0, rdx=0x245750, rsp=0x245688
        return address 0x21995f
    i.e. Genode's ACPI walker DOES run on ehyp now and sees the real XSDT.
  * 0x2195cc: 0 hits on ehyp.
  * qemu gdbstub: 0x2178b0 is taken once too, but from a DIFFERENT call site:
        rcx=0x3ffe2375, ret=0x219621
    and 0x2195cc is iterated with r13 = 0x3ffe2269, 0x3ffe2271, 0x3ffe227d, ... while
    r14 = 0x3ffe223d = the APIC (MADT) table base. So 0x2195cc is the MADT-structure walk; qemu
    reaches it from 0x219621 and ehyp does not (ehyp takes the 0x21995f path instead, which only
    sees the XSDT).
  * With the tables surviving, Genode still makes ZERO PCI config accesses at runtime: with
    RUST_LOG=device_io=debug the counts are exactly SeaBIOS's burst in the first ~27 ms
    (CF8 WR 185, CFC RD 179, ECAM WR 128, ECAM RD 127) and nothing afterwards. VBE mode is still
    only GRUB's two 640x480 sets; 0 px.
  * Combinations tried on top of the surviving tables (none change the outcome):
      - EHYP_ECAM_Q35=1 (MCFG/e820 at 0xB0000000)
      - EHYP_ACPI_EISA_HID=1 (PCI0._HID = 0x080AD041 DWord + _CID 0x030AD041)
      - EASY_HYPERVISOR_ACPI_V1_RSDP=1 (RSDP rev 0, ACPI_OLD tag like qemu)
      - EASY_HYPERVISOR_MADT_XAPIC=1 (MADT type-0 LAPIC)
      - EASY_HYPERVISOR_E820_QEMU=1 (9-entry e820)
      - forced 1024x768x32 grub mode (screen then shows the 3205 px boot.png only)
  * qemu, by contrast, after boot also sits in the kernel idle loop mostly (300 info-register
    samples: 293 idle), and its Genode makes runtime pci_cfg reads of VGA 00:02.0 (id
    0x1234:0x1111, BAR0 0xfd000008) and the AHCI MSI registers right before re-setting VBE
    to 0x400x0x300 and painting.

## SCULPT FIXED: HPET table was 4 bytes short (52 vs 56)

The Genode component log lives in guest RAM (found with EHYP_SEARCH_MEM / EHYP_DUMP_PA):
  EHYP_DUMP_PA=0x7a00000 EHYP_DUMP_LEN=32768  shows the `0.0 [platform] ...` transcript, incl.
  [platform -> acpi] Found MADT / MADT IRQ 0 -> GSI 2 ... / Found MCFG / MCFG BASE 0xe0000000
  [platform -> acpi] Error: MMIO range is unexpectedly too small
  [platform -> acpi] Error: Uncaught exception of type 'Genode::Mmio<56ul>::Range_violation'

56 bytes is the ACPI HPET table size (36 header + 20 body). Our HPET table was 52 bytes (missing
hpet_number/minimum_tick/page_protection), so Genode's acpi component threw and the whole
platform driver died -> no PCI enumeration, no VBE re-programme, 0 px.

FIX: append the 3 trailing fields (hpet_number u8=0, minimum_tick u16=0, page_protection u8=0).

RESULT (EHYP_BIOS_RSDP_LOADER=1 + EHYP_ACPI_RESERVED_PAGE=1; no other switches needed):
  * Genode re-programs VBE to 1024x768; /api/screen.png = 1024x768, 785,770 px = Sculpt desktop
    (Components graph: Hardware/platform/vesa_fb/ps2/ahci, gui/pointer/event_filter/global_keys/
    leitzentrale, font, clipboard, network, ...) - identical to qemu's baseline.
  * no triple fault.
Minimum required switches for Sculpt on ehyp: EHYP_BIOS_RSDP_LOADER=1 (RSDP into F-segment)
and EHYP_ACPI_RESERVED_PAGE=1 (tables in the reserved last page). EASY_HYPERVISOR_ACPI_V1_RSDP=1
and EHYP_MADT_QEMU=1 are NOT required for the desktop (tested: without them still 785,770 px).
