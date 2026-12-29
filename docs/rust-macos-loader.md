# Rust macOS loader — replacing OpenCore

> Branch: `feat/rust-macos-loader` (research). Goal: boot x86_64 macOS without the prebuilt
> OpenCore `boot.img` (and ideally without external kext binaries), using Rust code that lives in
> easy-hypervisor. Research first; no production behaviour changes on this branch yet.

## 1. What OpenCore is (and is not)

OpenCore is **not** a hardware emulation and **not** a VMM device. It is a **UEFI application/driver
suite** (a chainloader) that runs *inside the guest*, started by OVMF as if it were an OS. It does
not provide CPU, memory, PCI, SMC or display hardware — the VMM/QEMU/OVMF already do that.

In the published `macos-firmware-15` assets (`boot.img`, 256 MiB ESP; `config.plist` measured on
2026-12-24), OpenCore is configured to do these jobs:

| Job | Mechanism in `config.plist` / EFI tree | In ehyp today |
|---|---|---|
| Load the OS | UEFI drivers + `apfs.efi` (from Recovery) + boot `boot.efi` from APFS Preboot | guest-side (unchanged) |
| Platform identity | `PlatformInfo/Generic`: `iMac19,1`, serial, MLB, UUID, ROM, `SpoofVendor`, `UpdateSMBIOS` | `smbios.rs` generic only (no Apple identity) |
| CPUID / CPU quirks | `Kernel/Emulate` (`Cpuid1Data/Mask`), `Kernel/Quirks` (`ProvideCurrentCpuInfo`, `DisableLinkeditJettison`, `ForceSecureBootScheme`), `DummyPowerManagement` | `cpumodel.rs` has `cpu_vendor=GenuineIntel`; no Apple CPUID mask |
| ACPI | `ACPI/Add`: `SSDT-EC.aml`, `SSDT-USBX.aml`; `ACPI/Patch`/`Delete` (disabled here) | `acpi.rs`/`acpi_aml.rs` build generic q35 tables; no Apple SSDTs |
| NVRAM | `NVRAM/Add`: `boot-args`, `csr-active-config`, `prev-lang:kbd`, `SystemAudioVolume`, `run-efi-updater` | OVMF NVRAM only (`macos.vars`) |
| Device properties | `DeviceProperties/Add`: `built-in` on NVMe/display/audio, `layout-id=1`, `AAPL,ig-platform-id` | none |
| Kext injection | `Kernel/Add`: `Lilu.kext`, `VirtualSMC.kext`, `WhateverGreen.kext`, `VoodooPS2Controller.kext(+Keyboard)`, `AppleMCEReporterDisabler.kext` | none (external binaries) |
| Kernel patches | `Kernel/Patch`: `IOAHCIBlockStorage` TRIM patch (others disabled) | none |
| Runtime services / memory map | `OpenRuntime.efi`, `Booter/Quirks` (`AvoidRuntimeDefrag`, `EnableWriteUnprotector`) | OVMF runtime |
| Display mode | `UEFI/Output/Resolution = 1920x1080@32` | ehyp display size |
| Boot policy | `Misc/Boot`: no picker, `Timeout=0`; `Security`: SecureBootModel Disabled, DmgLoading Signed, ScanPolicy 0 | — |

AppleSMC itself is **not** provided by OpenCore: ehyp already emulates the ISA device
(`crates/easy-hypervisor-vmm/src/applesmc.rs`, I/O 0x300, OSK/REV/NATJ/MSSP/MSSD). The
`VirtualSMC.kext` OpenCore injects is the guest-side software SMC that fills in the many SMC keys
XNU/`AppleSMC` expect; it is a kext, not hardware.

**Conclusion:** OpenCore ≈ *a piece of firmware/bootloader software with a patch database*. It is
closer to GRUB + a firmware-compat shim than to a device model. Replacing it means splitting its
jobs between (a) VMM/firmware responsibilities (SMBIOS, ACPI, NVRAM, CPUID, SMC) and (b) a loader
that finds the kernel on APFS, applies patches/kexts and enters XNU (what OpenCore's `boot.efi`
handoff + kernel injection does).

## 2. Two replacement shapes

### Shape A — Rust UEFI loader (still OVMF, drop OpenCore binaries)
A `no_std` Rust UEFI application loaded as `\EFI\BOOT\BOOTX64.EFI` instead of `BOOTx64.efi` +
`OpenCore.efi` + drivers. It would:
- read a small config (TOML, not plist);
- publish SMBIOS/ACPI/NVRAM/DeviceProperties via UEFI protocols;
- read APFS (needs a Rust APFS read-only driver) or pre-extract kernelcache;
- parse/prelinked kernel + inject kexts, apply find/replace patches, build `boot_args`, jump to XNU.

Pros: retains OVMF's complete UEFI runtime (ACPI tables, GOP, boot services, variable store).
Cons: still ships OVMF, still needs kexts unless VMM supplies equivalent hardware, and reimplements
the same firmware-interception tricks. Only partially "no external binary".

### Shape B — VMM direct XNU boot (no OpenCore, no OVMF needed)
The VMM itself is the loader (same idea as Linux bzImage/PVH direct boot, and as `ambrosia` on
arm64): Rust parses the kernel collection from the disk image, patches it, builds x86 `boot_args`
(`pexpert/i386/boot.h`: revision 2, MemoryMap, Video, deviceTreeP, kaddr/ksize, kslide, csrActiveConfig,
PhysicalMemorySize, FSBFrequency, ...), sets CPU state, and enters `start.s`/XNU entry directly.

Everything OpenCore currently does through UEFI becomes either VMM config or loader code:
- SMBIOS → `smbios.rs` emits Apple model/board-id/serial/ROM/UUID (or SMBIOS is replaced by the
  platform info XNU reads through `boot_args`/device tree — must be measured on x86 macOS).
- ACPI → `acpi.rs` generates Apple-compatible DSDT/SSDTs directly (SSDT-EC/USBX equivalents).
- NVRAM → `boot_args.CommandLine` + a small emulated NVRAM store.
- CPUID/patches/kexts → offline in the bake (patch kernelcache once) and/or Rust patch engine at load.

Pros: truly no OpenCore/OVMF/plist, full control, debuggable in Rust. Cons: largest effort —
Rust APFS reader, Mach-O/prelinked-kernel + kernel-collection parsing, `boot_args` + XNU x86_64
entry (32-bit protected mode → long mode), kext story, and hardware compatibility (GPU/SMC).

## 3. Work breakdown / research checklist

Phase 0 — measure what is actually load-bearing
- [ ] A/B on the existing macOS disk: which of OpenCore's config entries are required?
      Disable kexts/patch/ACPI one at a time on qemu or ehyp, capture serial.
- [ ] Confirm what GPU/display path works: macOS has no virtio-gpu driver; OpenCore template sets
      `AAPL,ig-platform-id` and injects WhateverGreen. Determine which display device can be
      supported natively (VMware SVGA? stdvga + VESA?) and whether WhateverGreen can be dropped.
- [ ] Identify the exact `boot.efi` / kernelcache path on the installed APFS volume and which APFS
      features are needed to read it (fuse/case-insensitive, snapshots, Fusion?).
- [ ] Record ehyp's stall point with a serial log and check whether SMC key coverage (VirtualSMC)
      is the cause.

Phase 1 — VMM-side Apple platform (smallest, useful for both shapes)
- [ ] `Applesmc`: extend keys beyond OSK/REV/NATJ/MSSP/MSSD, add `#KEY` enumeration, event queue,
      `SMCReadKey`/`SMCWriteKey` semantics measured from a real macOS guest.
- [ ] `smbios.rs`: Apple system identity (product name/board-id/serial/MLB/UUID/ROM) from a typed
      `[apple]` config section; keep generic SMBIOS for other guests.
- [ ] `acpi.rs`: Apple-specific SSDT injection (EC, USBX, optional AWAC/RTC0) via the same AML
      builder; no external `.aml` files.
- [ ] `cpumodel.rs`: Apple CPUID mask (`Cpuid1Data/Mask`) and Apple-relevant feature quirks.
- [ ] `fw_cfg`/pflash: Apple NVRAM variables (`boot-args`, `csr-active-config`, `prev-lang:kbd`).

Phase 2 — kernelcache loader (Shape A first, then Shape B)
- [ ] Rust read-only APFS (GPT → APFS container → volume → Preboot/kernelcache) or offline
      extraction in the bake. Prefer reading the raw image to avoid mounting.
- [ ] `prelinkedkernel` (fat → `PrelinkedKernelHeader` → LZSS/LZVN/zlib → Mach-O) and newer
      `KernelCollections` (`.kc` / immovablekernel) parser.
- [ ] Patch engine: find/replace with mask, kext ID scoping (TRIM patch first), kext injection /
      AuxKC building (later).
- [ ] x86 `boot_args` builder + ELF/Mach-O load + entry state; test entry into XNU under KVM with
      minimal args.
- [ ] Optional Rust UEFI `BOOTX64.EFI` wrapper for Shape A.

Phase 3 — drop external binaries
- [ ] Determine if VirtualSMC / VoodooPS2 / WhateverGreen / Lilu are avoidable once the VMM
      provides SMC, USB HID (xHCI already), and a compatible display.
- [ ] AppleMCEReporterDisabler: avoid by CPUID/ACPI instead of kext if possible.
- [ ] Then update `macos-*-ehyp` images (bake without `boot.img`, or keep `boot.img` only as a
      fallback asset).

## 4. Non-goals / constraints
- x86_64 only; no arm64 work in this branch (Apple Silicon boot is iBoot/ADT/AuxKC, see the QEMU
  `vmapple` + `ambrosia` route — different ABI and no AppleSMC/OSK).
- No change to the published `systems/macos/*` manifests until a replacement disk passes the same
  smoke.
- Licensing: macOS guest use is subject to Apple's EULA; this is research on the loader, not a
  distribution of macOS.

## 5. Shape A prototype status (2026-12-24, measured)

Prototype lives in `loader/macos-xnu/` (a fork of PureDarwin/xnu-loader, C + GNU-EFI, built to
`xnu-loader.efi` and placed on the ESP as `\EFI\BOOT\BOOTX64.EFI`, with the Preboot
`BootKernelExtensions.kc` at `\EFI\BOOT\kernel` and boot args in `\EFI\BOOT\boot-args.txt`).

What was needed beyond the upstream loader to boot the `macos14-slim` kernel collection:

1. **`MH_FILESET` is not `MH_DYLIB_IN_CACHE`.** The slim KC header has flags `0` and filetype
   `MH_FILESET (0xc)`; `boot_args->KC_hdrs_vaddr` must be set for fileset KCs too, otherwise XNU
   skips `i386_slide_and_rebase_image()` and `kalloc_type_view_parse` panics
   (`kc_format = 2`).
2. **CPU model / leaf 0x15.** With `-cpu host` XNU's `tsc_init` divides by zero on the host CPU's
   ART leaf; it boots when the guest CPUID matches the qemu macOS recipe
   (`Skylake-Client-v4,vendor=GenuineIntel,vmx=off,vmware-cpuid-freq=on,-pdpe1gb,+invtsc,...`).
   ehyp's `cpumodel.rs` already pins vendor + Skylake model.
3. **ACPI/SMBIOS must be copied into kernel-image RAM.** OVMF keeps ACPI tables in
   `EfiRuntimeServicesData`/`ACPIReclaim`, which XNU does not map in the physmap (runtime pages are
   remapped at SVAM VAs). The loader now copies RSDP, RSDT/XSDT and every ACPI table plus SMBIOS
   into the boot-info window (`0x4020000..0x4200000`, inside the inflated `ksize`), rewrites the
   configuration table + `/efi/configuration-table` DT nodes to point at the copies, and recomputes
   the RSDP/XSDT/RSDT checksums.
4. **DT node names are UPPERCASE GUIDs.** AppleACPIPlatform looks up
   `/efi/configuration-table/8868E871-...` (upper case); the upstream loader emitted lower-case
   names, so ACPI was never found.
5. **`/chosen/memory-map/DeviceTree` entry.** Several kexts log
   `unable to find chosen/memory-map in the device tree: -1` without it.
6. **`root-matching` only for explicit `root-uuid`.** Emitting a `root-matching` dict makes
   IOKitBSDInit match on the IOMedia UUID (GPT partition GUID) instead of `/chosen/boot-uuid`;
   for APFS boots leave `root-matching` out and set `boot-uuid` + `apfs-preboot-uuid`.

## 6. Root causes found and fixed (2026-12-25)

The earlier "GPT/partition probe" theory was wrong: `IOGUIDPartitionScheme::scan()` succeeds and
`probe` returns `this`; the storage stack only stalls because the kernel bootstrap thread is dead.

1. **`/options` must not be pre-created in the device tree.** `AppleEFINVRAM::start()` fails if
   `IORegistryEntry::fromPath("/options")` already exists (it creates and registers `/options`
   itself). Without `AppleEFINVRAM`, `IOPlatformExpert::registerNVRAMController()` never runs,
   `publishPlatformUUIDAndSerial()` never publishes `IOPlatformUUID`, and
   `KLDBootstrap::~KLDBootstrap()` blocks forever in `waitForService()` during
   `OSKext::removeKextBootstrap()`. That stalled `machine_lockdown`/`bsd_init`, so `IOBSD` was
   never published and `IOMediaBSDClient` stalled in `checkResources()` forever. Remove the
   `/options` node from `dt_build()` (platform UUID comes from `/efi/platform/system-id`).
2. **`/chosen/root-snapshot-name`.** APFS on macOS 14 mounts a sealed snapshot named
   `com.apple.os.update-<hash>`; `boot.efi` reads it from the Preboot volume. The loader accepts
   `root-snapshot-name=<name>` in boot-args and emits it on `/chosen` (full Preboot parsing TODO).
3. **ARV root hash + manifest.** APFS `authenticate_efi_forwarded_roothash` needs
   `boot_args->arvRootHashStart/Size` and `arvManifestStart/Size`. The loader reads
   `\EFI\BOOT\arv_root_hash` and `\EFI\BOOT\arv_manifest` (extracted from Preboot
   `usr/standalone/OS.dmg.root_hash` and `OS.dmg.root_hash.x86legacyap.im4m`) and fills the
   `boot_args` fields.
4. **Apple Secure Boot NVRAM variables.** AppleImage4 evaluates the image4 manifest against
   `94B73556-2197-4702-82A8-3E1337DAFBFB:ApBoardID`, `ApChipID`, `ApECID`, `CertificateEpoch`,
   `ApSecurityDomain`, `ApProductionStatus`, `ApSecurityMode`, `EffectiveProductionStatus`,
   `EffectiveSecurityMode`, `MixNMatchPreventionStatus`, `CryptoDigestMethod`,
   `HardwareModel`, `InternalUseOnlyUnit`. The loader's `nvram_sb.c` bootstraps the generic x86
   (`x86legacy`) values exactly like `boot.efi` (ECID from the Apple vendor `system-id` variable).
5. **`ForceSecureBootScheme`.** The AppleImage4 chip-select function must return `__img4_chip_x86`
   (OpenCore's `ForceSecureBootScheme=True`). Without it macOS picks
   `CHIP_CRYPTEX1_BOOT_X86`, whose CPRO odometer query fails (`CPRO: 2`) and cryptex grafting is
   rejected with `MACH Reboot`. Patch `_img4_chip_select_effective_ap` to
   `lea rax,[rip+__img4_chip_x86]; ret` (KC file offset `0x1840b7a`, 8 bytes
   `48 8d 05 37 33 02 00 c3`).
6. **EFI runtime services must be callable from XNU.** `SetVirtualAddressMap` must be invoked via
   `uefi_call_wrapper` (ms_abi), the runtime `VirtualStart` values must be kernel VAs
   (`0xFFFFFF8000000000 | va`), the conventional-memory copy of `EFI_RUNTIME_SERVICES` must be
   refreshed after SVAM (the firmware patches the original table in place and rewrites
   `gST->RuntimeServices`), its function pointers translated and its header CRC32 recomputed.
   Otherwise every runtime service fails (`AppleEFINVRAM` cannot enumerate/read variables,
   `Bad EFI runtime table checksum`, or a page fault in `getNextVariableName`).

With these fixes the slim KC boots **without OpenCore and without any KC patch other than the
AppleImage4 chip-select byte patch** to `launchd` (`Early boot complete. Continuing system boot.`),
APFS mounts the sealed root snapshot, cryptexes graft successfully and no panic occurs. The
remaining gap for a desktop is display/GPU: with `-display none` + OVMF the Bochs VGA framebuffer
is probed (`AppleBochVGAFB::start`), but no `WindowServer`/`loginWindow`/`IOConsoleUsers` session
appears on the serial log (the same is true of the OpenCore reference run in qemu). Next: a
graphics device/driver combination that gives `WindowServer` a display (virtio-gpu, stdvga with
QEMU display, or ehyp's GPU), then Shape B (in-VMM loader, no OVMF).

Result: the slim KC boots to XNU **without OpenCore** and gets as far as ACPI setup, NVMe/virtio-blk
enumeration and kext loading (AppleKeyStore, AppleSSE, AppleCredentialManager, CoreAnalyticsHub,
AppleLockdownMode, IONVMeFamily, APFS module). The remaining gap is the storage stack: both the
virtio-blk and NVMe paths enumerate the media (`Apple Inc. VirtIO Block Media` / `QEMU NVMe Ctrl
Media`) and attach `IOBlockStorageDriver`, but `IOGUIDPartitionScheme::probe` fails and never
reaches `IOGUIDPartitionScheme::start`/`IOApplePartitionScheme`/`AppleAPFSContainerScheme::start`
(the same disk, under OpenCore in qemu, reaches `Got boot device` / `BSD root: disk2s4`). The
partition-scheme probe is the next thing to debug (it reads LBA 1 via the block storage driver's
DMA path — likely a memory-map / DMA-window or `IOBufferMemoryDescriptor` issue rather than ACPI).

## 7. Desktop reached without OpenCore (2026-12-25)

The remaining blocker was not GPU/display at all: **`Dont_Steal_Mac_OS_X` needs an Apple SMC
device to install the DSMOS page-decrypt hook**, and QEMU only exposes one when explicitly asked.

7. **Add `-device isa-applesmc,osk="ourhardworkbythesewordsguardedpleasedontsteal(c)AppleComputerInc"`.**
   Without it `AppleSMC::probe` never matches (the ACPI DSDT has no `SMC`/`APP0001` node on
   `-machine q35`), `Dont_Steal_Mac_OS_X::start` returns before reading SMC keys `K0`/`K1`,
   `dsmos_page_transform_hook` is never called and every encrypted page faults into
   `Waiting for DSMOS...`. With it:
   - `AppleSMC::start(SMC) <1>`, `SMCWatchDogTimer`, `KextAudit::start(AppleSMC)` start normally
   - `Dont_Steal_Mac_OS_X::start(IOResources) <1>` -> `DSMOS has arrived`
   - `IOConsoleUsers: gIOScreenLockState 1` and a full WindowServer/loginwindow session appear
   - qemu screendump is a 1280x800 macOS desktop (Finder menu bar, Dock); no panic, no
     `busy timeout`, `launchd` boot tasks complete and `gui/501` session is created.

The same `-vga std` (Bochs VGA) device that OpenCore uses is enough; no virtio-gpu, no kext
injection (Lilu/VirtualSMC/WhateverGreen), no SSDT-EC/SSDT-USBX and no SMBIOS injection are
required for the desktop to come up. The `-vga virtio` experiment only confused the picture: the
virtio-gpu PCI function is not driven by any in-box kext, so the console stayed at the VGA text
framebuffer (serial text) and `WindowServer` never got a display.

Reproducible Shape A recipe (pod `/work/macos14/pdtest`):

```
qemu-system-x86_64 -machine q35,accel=kvm,vmport=off -m 4096 \
  -cpu "Skylake-Client-v4,vendor=GenuineIntel,vmx=off,vmware-cpuid-freq=on,-pdpe1gb,+invtsc,..." \
  -smp 2 -device isa-applesmc,osk="ourhardworkbythesewordsguardedpleasedontsteal(c)AppleComputerInc" \
  -drive if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.fd \
  -drive if=pflash,format=raw,file=vars.fd \
  -drive file=gptesp.img,format=raw,if=none,id=esp -device virtio-blk-pci,drive=esp,bootindex=0 \
  -drive file=/work/macos14/macos14-slim.raw,if=none,format=raw,id=target,snapshot=on \
  -device virtio-blk-pci,drive=target,bootindex=1 \
  -serial file:serial.log -display none -no-reboot -no-shutdown \
  -monitor unix:/work/macos14/pdtest/mon.sock,server,nowait
```

Evidence: `/work/macos14/pdtest/sb20.txt` (serial log) and `shot6.ppm` (1280x800 desktop,
`nonblack=1.000`, `uniq=181`). Note for the smoke gate: a mostly-white macOS desktop has
`colorful` ~0.005 (same for the OpenCore reference, 0.004), so the generic `colorful>=0.02`
smoke threshold must be relaxed or adapted for macOS.

Next (Shape B): move the loader into ehyp's VMM (read APFS Preboot KC, build `boot_args` + device
tree, skip OVMF), emulate the Apple SMC key store (or expose an SMC device) in the VMM, and build
the AppleImage4 chip-select patch into the loader so the KC file is never hand-edited.

### Built-in AppleImage4 chip-select patch

The loader now applies the `ForceSecureBootScheme` equivalent itself in
`macho_patch_image4_chip_select()` (`loader/macos-xnu/src/macho.c`): for an
in-memory `MH_FILESET` KC it walks `LC_FILESET_ENTRY`, finds
`com.apple.security.AppleImage4`, reads its `LC_SYMTAB` (absolute offsets into
the KC file in a fileset), resolves `_img4_chip_select_effective_ap` and
`__img4_chip_x86` by symbol name, and overwrites the function entry with
`lea rax, [rip+disp32]; ret` pointing at `__img4_chip_x86`. The KC on disk no
longer needs to be hand-edited: booting the unmodified
`/work/macos14/BootKernelExtensions.kc` (md5 `2ab1c3ac3db747642bf4cd6ac73e12f5`)
reaches the same desktop (`/work/macos14/pdtest/sb21.txt`, `shot7.ppm`).

## 8. ehyp + xnu-loader end-to-end (2026-12-29, measured on macos14-slim)

Shape A runs on easy-hypervisor itself (no OpenCore, no Lilu/VirtualSMC/WhateverGreen), from
vcpus=1 up to vcpus=4.  The whole chain is three scripts:

1. **Extract the boot inputs from the disk** (`easyvm-macos` `scripts/extract-macos-boot.py`,
   needs `python3-fsapfs`; reads the raw disk without mounting it):
   ```sh
   scripts/extract-macos-boot.py macos14-slim.raw --out extracted/
   # -> extracted/{BootKernelExtensions.kc, arv_root_hash, arv_manifest, boot-args.txt, volumes.json}
   ```
   It reads the APFS `Preboot` volume and emits:
   `root-snapshot-name=<com.apple.os.update-…> boot-uuid=<volgroup> apfs-preboot-uuid=<volgroup>
   associated-volume-group=<volgroup>`.
   **The UUIDs must be UPPERCASE** (XNU's `lookup_boot_device` compares the `/chosen` strings
   case-sensitively; lowercase gives `apfs_boot_util` SIGABRT / `mount-phase-1` panic), and
   `<volgroup>` is the APFS **volume-group** UUID (= the `Macintosh HD - Data` volume UUID,
   `75DBA82B-…` on macos14-slim) — not the system volume UUID and not the Preboot UUID.
2. **Build the loader** (this repo, `loader/macos-xnu`, needs `gnu-efi` + `cmake`):
   ```sh
   cd loader/macos-xnu && mkdir -p build && cd build
   cmake .. -DGNU_EFI_DIR=/usr && make      # -> xnu-loader.efi (136,506 B PE32+ EFI app)
   ```
   (objcopy is invoked as `-I elf64-x86-64 -O efi-app-x86_64`; `--target=efi-app-x86_64` alone
   fails on Ubuntu binutils 2.46 because it would also parse the input as EFI.)
3. **Build the ESP** (this repo, `scripts/mk-macos-ocless-esp.py`, needs `mtools`):
   ```sh
   scripts/mk-macos-ocless-esp.py macos-firmware-15-boot.img loader/macos-xnu/build/xnu-loader.efi \
       extracted/ esp.img
   ```
   Writes `\EFI\BOOT\{BOOTX64.EFI=xnu-loader.efi, kernel=BootKC, arv_root_hash, arv_manifest,
   boot-args.txt}` into the OpenCore `boot.img` (kept only as a FAT32 ESP container).

Then boot `esp.img` + the macOS disk on ehyp:

```toml
machine = "q35"
memory_mib = 12288
memory_low_mib = 2048
vcpus = 4
mperf_fix = true
[cpu_features]
cpu_vendor = "GenuineIntel"
[display]
device = "virtio-vga"
ramfb = true
sercon = true
[firmware]
code = "macos.rom"          # OVMF code from macos-firmware-15-rom
vars = "macos.vars"         # copy of macos-firmware-15-vars
[[disks]]
path = "esp.img"
overlay = false
[[disks]]
path = "macos14-slim.raw"
overlay = false
[storage]
controller = "virtio-blk"
second_disk = "virtio-blk"
[input]
xhci = true
xhci_ports = 8
applesmc = true
[acpi]
madt_both = true
cpus = true
```

Measured with ehyp `feat/win-mac-on-main` @ `57e97c9`:

| vcpus | result | screenshot |
|---|---|---|
| 1 | desktop 1280x800, mean 200.8 | `~/tmp/mac/desktop-no-opencore.png` |
| 2 | desktop, mean 240.0, nonblack 1,023,644 | `~/tmp/mac/desktop-smp2.png` |
| 4 | desktop, mean 238.7 / 240.0, nonblack 1,023,644 | `~/tmp/mac/desktop-smp4.png` |

Serial log landmarks: 4 × `AppleACPICPU: ProcessorId=N … Enabled`, `DSMOS has arrived`,
`Matched against SMC (started)`, `Early boot complete. Continuing system boot.`,
`IOConsoleUsers: gIOScreenLockState 1`.

**SMP prerequisite in the VMM** (commit `2392c37`): XNU derives its topology from
`MSR_CORE_THREAD_COUNT (0x35)`, which KVM does not emulate (reads 0 → `core_count =
thread_count = 1` → `x86_validate_topology() 1 threads but N registered from MADT` panic with
vcpus > 1).  ehyp now enables `KVM_CAP_X86_USER_SPACE_MSR` with `KVM_MSR_EXIT_REASON_FILTER`,
installs a READ filter on 0x35 with an **8-byte** bitmap (KVM copies `BITS_TO_LONGS(1)*8` bytes),
and answers `vcpus | (vcpus << 16)` in `KvmVcpu::run()/run_owned()` — the same shape qemu's
`kvm_rdmsr_core_thread_count` returns.

### CI: `ehyp-smoke-macos14diag` with `ocless=true` (2026-12-29)

`easyvm-macos` `.github/workflows/ehyp-smoke-macos14diag.yml` has an `ocless` input (default
false). With `ocless=true` the `ehyp-smoke` action builds `loader/macos-xnu` from
`easy-hypervisor@ehyp_ref` (cmake + gnu-efi), fetches the self-contained PyPI `libfsapfs-python`
wheel (`scripts/fetch-pyfsapfs-wheel.py`; Ubuntu 24.04's `python3-fsapfs 20201107` cannot
decrypt APFS key bags on OpenSSL 3.0), runs `scripts/extract-macos-boot.py` and
`scripts/mk-macos-ocless-esp.py`, then boots with the macOS recipe (vcpus=4, AppleSMC,
virtio-vga, mperf_fix, MADT both+cpus) and gates on the desktop screenshot.

Measured: run `52472683083` (macos14-slim, `ocless=true`, `ehyp_ref=feat/win-mac-on-main`) —
**success**: 3 `AppleACPICPU`, `DSMOS has arrived`, `Early boot complete`,
`IOConsoleUsers: gIOScreenLockState 1`, 1280x800 Finder desktop (`pixels_nonblack=1,023,644`,
`mean=145.3`, 41.2 s).  `wait_agent` defaults to false there because ehyp removed the reverse
easyvm-agent channel (EVRP over evio-channel replaces it).

Boot-threshold gotcha: `boot.py` must not accept the verbose-boot text frame (`-v` prints the XNU
boot log to the framebuffer: ~88k non-black pixels, mean ~13) as "booted" — only the desktop
(> 200k non-black) or the dark login window (mean <= 6) count.

Next (Shape B): move the loader into ehyp's VMM (read APFS Preboot KC, build `boot_args` + device
tree, skip OVMF), so neither OpenCore nor a UEFI loader application is needed.
