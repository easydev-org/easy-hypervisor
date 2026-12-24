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

Result: the slim KC boots to XNU **without OpenCore** and gets as far as ACPI setup, NVMe/virtio-blk
enumeration and kext loading (AppleKeyStore, AppleSSE, AppleCredentialManager, CoreAnalyticsHub,
AppleLockdownMode, IONVMeFamily, APFS module). The remaining gap is the storage stack: both the
virtio-blk and NVMe paths enumerate the media (`Apple Inc. VirtIO Block Media` / `QEMU NVMe Ctrl
Media`) and attach `IOBlockStorageDriver`, but `IOGUIDPartitionScheme::probe` fails and never
reaches `IOGUIDPartitionScheme::start`/`IOApplePartitionScheme`/`AppleAPFSContainerScheme::start`
(the same disk, under OpenCore in qemu, reaches `Got boot device` / `BSD root: disk2s4`). The
partition-scheme probe is the next thing to debug (it reads LBA 1 via the block storage driver's
DMA path — likely a memory-map / DMA-window or `IOBufferMemoryDescriptor` issue rather than ACPI).
