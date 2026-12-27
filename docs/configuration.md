# Machine configuration (TOML)

Every VM is described by one TOML file (`ehyp run --config file.toml`, `ehyp serve --config file.toml`, `ehyp serve --standalone --config file.toml`,
`ehyp supervise --config file.toml`, or the daemon `{"command":"launch","config":"..."}` field). There
are **no legacy aliases**: unknown/old keys are rejected at parse time (`deny_unknown_fields`), so a
stale config fails loudly instead of silently changing the machine.

The same file the machine runs from can be round-tripped with `MachineConfig::to_toml()` (used by the
multi-VM `supervise` leader to hand a per-VM config to its child).

## From simplest to most complex

### 0. Machine presets (`machine`)

`machine` is the single machine dimension (qemu `-machine` parity). It is a **preset**: it fills the
fields you leave unset, and every switch in the full reference below can still be overridden
explicitly. Explicit > preset. `validate()` rejects only semantically impossible combinations.

| `machine` | firmware | pci | acpi.tables | irqchip | shape |
|---|---|---|---|---|---|
| `q35` (default) | OVMF | true | true | kernel | 82Q35 host bridge (8086:29c0) + ICH9 LPC (0:1f.0), PCIe ECAM, PAM 0x80..0x97 |
| `i440fx` | SeaBIOS | true | true | kernel | 440FX host bridge (8086:1237) + PIIX3/PIIX4 south bridge (ISA 0:1.0, IDE 0:1.1, ACPI 0:1.3), CF8/CFC + PAM 0x58..0x5F |
| `microvm` | none | false | true | split | direct kernel; `pci = false` = qemu-microvm virtio-mmio, `pci = true` = Cloud-Hypervisor style virtio-pci + ACPI |
| `firecracker` | none | false (forced) | false (forced) | kernel | Firecracker ABI: no PCI/ACPI, MP table, virtio-mmio on GSI 5, auto `virtio_mmio.device=` cmdline hints |

There is no `pc` machine and no `chipset` key: old configs fail at parse time (`deny_unknown_fields`).


### 1. Minimal — UEFI disk boot

```toml
machine = "q35"
disk = "/disks/foo.raw"
work_dir = "/tmp/ehyp/foo"
```

Defaults filled in for you: OVMF (`/usr/share/OVMF/OVMF_CODE_4M.fd` + `OVMF_VARS_4M.fd`), 1536 MiB
RAM, 1 vCPU, `cpu = "skylake-client-v4"`, PCI bus on, in-kernel irqchip, ACPI tables, virtio-blk
(modern, `0x1042`), virtio-net (loopback DHCP/ARP), no display device, `serial_log =
<work_dir>/serial.log`, `disk` overlay = true.

### 2. BIOS + graphics

```toml
machine = "q35"
firmware = "bios"
memory_mib = 2048
disk = "/disks/foo.img"
work_dir = "/tmp/ehyp/foo"

[storage]
controller = "ahci"

[display]
device = "stdvga"
vnc = "127.0.0.1:5900"
# ehctrl cloud-desktop channel (WebSocket /ctrl + browser UI /ctrl-ui; preferred over VNC):
ctrl = "127.0.0.1:18080"
# ctrl_token = "secret"            # CONTROL token; omit = auth off (everyone CONTROL)
```

`ehctrl` (protocol: `docs/ctrl-protocol.md`) streams the VM's framebuffer as H.264 (OpenH264,
WebCodecs in the browser), virtio-snd playback as Opus (WebAudio) and forwards keyboard/mouse to
xHCI HID + virtio-input. It is served for `run`, `supervise` (per-VM child), the default isolated
`serve` (each VM child starts its own listener from its config, or from `ctrl_listen`/`ctrl_token`
in a `launch` request) and `serve --standalone` (in-process). VNC (`[display] vnc`) remains as a
compatibility fallback.

### 3. ACPI quirks + timer tick

```toml
machine = "q35"
firmware = "bios"
memory_mib = 2048
disk = "/disks/hurd.img"
work_dir = "/tmp/ehyp/hurd"

[acpi]
layout = "hurd"            # default | qemu-q35 | hurd | sculpt

[storage]
controller = "ahci"

[display]
device = "stdvga"
```

### 4. Full reference (all fields)

```toml
# ---- machine ----
machine = "q35"                  # "q35" (default) | "i440fx" | "microvm" | "firecracker"
memory_mib = 2048
# memory_low_mib = 2048          # max RAM below the 4 GiB PCI hole (default 3072); rest goes above 4 GiB
mperf_fix = false                # answer forwarded IA32_MPERF/APERF RDMSR (macOS XNU clock)
vcpus = 1                        # >1 implies smp = true
cpu = "skylake-client-v4"        # skylake-client-v4 | x86-64-v3 | epyc-rome-v3 | host
irqchip = "kernel"               # pc default "kernel"; microvm default "split"
mptable = true
pit = true
legacy_pci_config = false        # answer CF8 read-back (BlissOS/Android-x86)
smp = false                      # inferred true when vcpus > 1
balloon = false                  # virtio-balloon (microvm, virtio-mmio)
tpm = false                      # TPM 2.0 TIS MMIO backed by <work_dir>/swtpm.sock
hotplug = false                  # reserve virtio-mmio hotplug slot (microvm)
work_dir = "/tmp/ehyp/foo"
serial_log = "/tmp/ehyp/foo/serial.log"   # default <work_dir>/serial.log
serial_in = ""                   # optional COM1 input fifo/file

# ---- firmware ----
firmware = "bios"                # shorthand: "bios" | "ovmf" (pc default is OVMF)
# or the full table:
# [firmware]
# kind = "bios"                  # "bios" | absent/"uefi"
# code = "/usr/share/seabios/bios.bin"
# vars = "/usr/share/OVMF/OVMF_VARS_4M.fd"
# debug_level = 0                # SeaBIOS etc/debuglevel (0 = off)
# smbios_qemu = false            # qemu SMBIOS type-1/2 identity

# ---- storage ----
disk = "/disks/foo.raw"          # primary disk shorthand (overlay = true)
cdroms = []                      # SATAPI CD-ROMs on AHCI (any count; AHCI added automatically)
# sata_disks = []                # extra SATA disks on AHCI (ports before the CD-ROMs)
# usb_cdroms = []                # CD-ROMs as USB mass-storage on xHCI (qemu usb-storage; needs [input] xhci)
# usb_disks = []                 # raw disks as USB mass-storage on xHCI (512B sectors, read-only; e.g. macOS Recovery)
# [[disks]]                      # extra disks (after `disk` if both are set)
# path = "/disks/second.raw"
# overlay = true

[storage]
controller = "virtio-blk"        # virtio-blk | virtio-blk-legacy | ahci | nvme
second_disk = "nvme"             # nvme | virtio-blk | virtio-blk-legacy (slot 5)

# ---- display ----
# ---- hypervisor backend ----
# hypervisor = "kvm"              # kvm (default) | easyos (needs an easyos-real-sys build)

[display]
device = "virtio-gpu"            # virtio-gpu | virtio-vga | stdvga | none
                                 # virtio-gpu and virtio-vga are the same device (qemu virtio-vga
                                 # memory map: 8 MiB VRAM BAR0, modern windows + DISPI/legacy VGA on
                                 # BAR2, MSI-X BAR4, VGA option ROM). Only the PCI class differs:
                                 # 0x0380 by default (OVMF Virtio10Dxe GOP), 0x0300 for virtio-vga /
                                 # vga_compat=true / BIOS firmware (SeaBIOS vgabios, Android, macOS).
vnc = "127.0.0.1:5900"           # omit for headless / screen.png only
# ctrl = "127.0.0.1:18080"       # ehctrl WebSocket /ctrl + /ctrl-ui (replaces VNC as the preferred channel)
# ctrl_token = ""                # ehctrl CONTROL token; empty = auth disabled
width = 1024
height = 768
vga_compat = false               # force virtio-gpu class 0x0300 (BlissOS/Android, macOS)
vgabios = "/usr/share/seabios/vgabios-stdvga.bin"   # optional stdvga ROM override
ramfb = false                    # stdvga only: back the linear framebuffer with KVM RAM (virtio-gpu/virtio-vga do this by default, like qemu)
sercon = false                   # also add the OVMF serial console next to graphics

# ---- network ----
[network]
device = "virtio-net"            # virtio-net | none
queue_pairs = 1                  # virtio-net queue pairs 1..8 (MQ when > 1)
slot = 3
mac = ""                         # empty = derived from tap name
tap = ""                         # real host TAP interface (empty = loopback)
up = false                       # attach the real TAP when tap is set

# ---- input / platform devices ----
[input]
xhci = false                     # qemu-xhci + HID keyboard/tablet (Windows/macOS)
xhci_ports = 2                   # 2 (compact) | 8 (qemu-xhci root-port layout; macOS recipe)
# usb_cdroms = []                # (top-level) read-only ISO media behind xHCI as USB mass storage
virtio_input = false             # virtio-input over virtio-mmio
applesmc = false                 # AppleSMC at I/O 0x300 (macOS)

# ---- ACPI ----
[acpi]
tables = true                    # false = acpi=off layout (MP table, virtio GSI 5..)
layout = "default"               # default | qemu-q35 | hurd | sculpt
# per-field overrides (layout presets set these; rarely set by hand)
eisa_hid = false
v1_rsdp = false
madt_xapic = false
madt_both = false
madt_qemu = false
fseg_rsdp = false
bios_rsdp_loader = false
reserved_page = false
top_reserved = false
e820_qemu = false
cpus = false                     # qemu \_SB.CPUS ACPI0010 container + CPLK (macOS AP bring-up)

# ---- interrupt fallback policy ----
[irq]
allow_msi = false                # false (default): devices expose/use MSI-X only
allow_intx_fallback = false      # false (default): no INTx pin/GSI, no ACPI _PRT row, no INTx line

# ---- debug ----
[debug]
gdb = ""                         # e.g. "127.0.0.1:1234" (needs debug-gdbstub feature)

# ---- reverse-agent forwarder ----
[agent]
# Where the guest's slirp forwarder (guest dials 10.0.2.2:47590) delivers the connection on the
# host. Default tcp:127.0.0.1:47590 (single-VM --agent-listen). For multiple VMs point each at its
# own control-daemon ingress: unix:/run/ehyp/agent/<vm_id>.sock (or tcp:127.0.0.1:<port>).
forward = "tcp:127.0.0.1:47590"

# ---- control daemon (default `serve` mode: isolated leader) ----
# `ehyp serve --listen 127.0.0.1:8080` is a control daemon: one leader manages N isolated VM
# children keyed by vm_id. `--config machine.toml` launches one VM at startup (id `default`, or
# `--vm-id ID`); without `--config` the leader starts empty. Add VMs with
# `POST /api/command {"command":"launch","vm_id":"vm1","config":"..."}`; each child binds its OWN
# unix ingress socket (<base>/<vm_id>/ingress.sock) and its config's [agent] forward is set to it
# automatically, so guests never share host port 47590. A launch request may also carry
# `"agent_listen"`, `"ctrl_listen"` and `"ctrl_token"`. `{"command":"agent","vm_id":"vm1",...}`
# routes to that VM's session; `{"command":"list"}` lists VMs; with one VM (or `default`) `vm_id`
# may be omitted, otherwise `state` without vm_id returns a summary. `stop`/`restart` take vm_id.
# The bare in-process single-VM daemon is `ehyp serve --standalone --config machine.toml` (a
# startup config is required; fault isolation is lost). `--fork`/`--multi` are deprecated no-ops.
# HTTP control-plane auth: `--api-token TOKEN` (or env EHYP_API_TOKEN) makes every path except
# /healthz require `Authorization: Bearer <t>`, `X-Ehyp-Token: <t>` or `?token=<t>`; unset = open
# (bind to loopback). The local `control.sock` is unauthenticated (filesystem permissions).
# Per-VM ehctrl endpoints: a launch's `ctrl_listen`/`ctrl_token`, a startup `--ctrl-listen`, or
# `[display] ctrl`/`ctrl_token`; non-default VMs sharing a fixed [display] ctrl port get a free
# loopback port allocated at launch, and `list`/`state` report each VM's `ctrl` + `ctrl_auth`.

# ---- optional services ----
[share]
listen = "172.30.1.1:8080"
dir = "/root/shared"

[metrics]
listen = "127.0.0.1:9100"
# metrics_interval_secs = 10
# cloud_seed = "/path/to/nocloud"
```

### Microvm direct-kernel boot

```toml
machine = "microvm"
memory_mib = 1024
kernel = "/disks/microvm-bzImage"
cmdline = "console=ttyS0 root=/dev/vda rw"
disk = "/disks/rootfs.raw"
work_dir = "/tmp/ehyp/microvm"
[storage]
controller = "virtio-blk"
[acpi]
tables = true            # false for the BSD acpi=off MP-table layout
```

`microvm` defaults to `irqchip = "split"` (qemu `-M microvm` parity); `q35`/`i440fx` default to
`"kernel"`. `microvm` + `pci = true` gives the Cloud-Hypervisor-style virtio-pci + ACPI layout.
`firecracker` is the constrained Firecracker layout: `pci` must be false, `[acpi]
tables` must be false, GSI base is 5, and the kernel cmdline gets `virtio_mmio.device=` hints
automatically; conflicting explicit values are rejected at parse time.

### macOS (OpenCore) recipe

```toml
machine = "q35"
memory_mib = 12288
memory_low_mib = 2048            # 2 GiB low + 10 GiB above 4 GiB (XNU DMA stays < 2 GiB)
vcpus = 4
irqchip = "kernel"
mperf_fix = true                 # IA32_MPERF/APERF RDMSR fix-up
work_dir = "/tmp/ehyp/macos"
[display]
device = "virtio-vga"            # unified virtio-gpu device with class 0x0300 + VGA option ROM
ramfb = true                     # RAM-backed 8 MiB BAR0 VRAM (already the default for virtio-vga; kept explicit here)
sercon = true
width = 1920
height = 1080
[firmware]
code = "/path/to/macos.rom"
vars = "/tmp/ehyp/macos/macos.vars"
[[disks]]
path = "/path/to/boot.img"
overlay = false
[[disks]]
path = "/path/to/macos.raw"
overlay = false
[storage]
controller = "virtio-blk"
second_disk = "virtio-blk"       # OpenCore disk + data disk both on virtio-blk
[network]
device = "none"
[input]
xhci = true
xhci_ports = 8
applesmc = true
[acpi]
madt_both = true
cpus = true
```

Windows 10/11/LTSC use `device = "stdvga"`, `[input] xhci = true` with the default MSI-X-only
`[irq]` policy. Windows Server 2025 also needs `[storage] controller = "nvme"`
(only the inbox NVMe driver is present) and the legacy interrupt fallbacks enabled — ``[irq]
allow_msi = true`` and ``allow_intx_fallback = true`` — because the NVMe model is MSI-capable
(no MSI-X) and NetKVM may use the legacy IRQ path.

## Interrupt fallback policy (`[irq]`)

Interrupt delivery is a strict three-tier fallback: **MSI-X -> MSI -> INTx**. Only the first tier
is enabled by default.

| field | default | effect |
|---|---|---|
| `allow_msi` | `false` | Expose the PCI MSI capability and let a device deliver via MSI when MSI-X is unavailable or not enabled by the guest. |
| `allow_intx_fallback` | `false` | Expose the legacy INTx pin/GSI (`_PRT` row, config 0x3c/0x3d) and let a device assert INTx when neither MSI-X nor MSI is in use. |

With both `false` (the default) every PCI device is **MSI-X only**: no MSI capability is advertised,
no INTx pin/GSI and no `_PRT` rows are emitted, and a device never drives an INTx line. Devices that
have no MSI-X capability at all (e.g. `ahci` which is MSI-capable) therefore
cannot interrupt the guest unless the corresponding fallback is explicitly enabled:

```toml
# legacy guests that need MSI or INTx (e.g. Haiku on AHCI, an old virtio driver)
[irq]
allow_msi = true
allow_intx_fallback = true
```

## CPU models

`cpu` selects one of four closed models. Feature bits are always AND'd with what the running KVM
supports, so a model can never advertise a feature the host cannot emulate.

| value | identity | notes |
|---|---|---|
| `skylake-client-v4` (default) | `GenuineIntel`, family 6 model 0x5e stepping 3, xlevel `0x80000008` | established default; XSAVES, no TSX |
| `x86-64-v3` | `GenuineIntel`, family 6 model 0x3c stepping 4, xlevel `0x80000008` | x86-64-v3 psABI baseline: complete feature set (incl. INVPCID, OSXSAVE dynamic, XCR0=0x7 layout) on any v3-capable Intel or AMD host; no TSX/AVX-512. Use this for portable/baked images (`cpu = "host"` is intentionally not portable) |
| `epyc-rome-v3` | `AuthenticAMD`, family 0x17 model 0x31 stepping 0, xlevel `0x8000001e` | AMD extended leaves + brand string |
| `host` | KVM's supported CPUID passed through | qemu `-cpu host` equivalent |

### Guest RAM backend (`[memory]`)

Matches qemu's `memory-backend-*` choice:

```toml
[memory]
backend = "anonymous"   # anonymous | memfd | hugetlbfs
hugepage_2m = false     # request 2 MiB hugepages (MADV_HUGEPAGE / hugetlbfs)
prealloc = false        # touch every page at startup instead of faulting on first guest access
```

- `anonymous` (default): private mmap with best-effort `MADV_HUGEPAGE`.
- `memfd`: `memfd_create` + `MAP_SHARED` (shared-memory semantics, CLOEXEC).
- `hugetlbfs`: mapping from `/dev/hugepages` (or `EHYP_HUGETLBFS`); fails loudly when no hugepages are reserved.

### CPU feature policy (`[cpu_features]`)

Per-model guest-visible CPUID overrides (moved out of process environment variables; they are
declared per OS manifest in `easy-hypervisor-vm`'s `os/*.toml`):

```toml
[cpu_features]
no_avx2 = false        # mask AVX2/BMI1/BMI2 out of leaf 7 EBX
no_fsgsbase = false    # mask FSGSBASE out of leaf 7 EBX
safe_cpu = false       # blank leaf 7 EBX entirely (conservative CPU)
raw_xsave = false      # pass the host XSAVE layout through (no XCR0/XSAVES masking; debugging)
```

## ACPI layout presets

Each preset bundles the switches a guest needed (all also available as individual booleans):

| layout | flags | guest |
|---|---|---|
| `default` | none | most guests |
| `qemu-q35` | `madt_qemu` + `madt_xapic` + `eisa_hid` | qemu-q35 MADT shape (Sculpt/Genode) |
| `hurd` | `fseg_rsdp` + `v1_rsdp` + `madt_xapic` | GNU/Hurd (FSEG RSDP, ACPI 1.0 RSDP, xAPIC MADT) |
| `sculpt` | `bios_rsdp_loader` + `reserved_page` + `madt_qemu` | Sculpt/Genode BIOS boot |

## Old environment switches → config

| old env / field | new config |
|---|---|
| `EASY_HYPERVISOR_VGA=1` | `[display] device = "stdvga"` (default `virtio-gpu`) |
| `EASY_HYPERVISOR_GPU_CLASS_VGA=1` | `[display] vga_compat = true` |
| `EASY_HYPERVISOR_NIC`, `NO_NIC` | `[network] device = "virtio-net" / "none"` |
| `EASY_HYPERVISOR_NIC_DEV` | `[network] slot` |
| `EASY_HYPERVISOR_NIC_MAC` | `[network] mac` |
| `EASY_HYPERVISOR_DISK0_NVME` | `[storage] controller = "nvme"` |
| `EASY_HYPERVISOR_BLK_LEGACY` / `BLK_TRANSITIONAL` | `[storage] controller = "virtio-blk-legacy"` |
| `EASY_HYPERVISOR_DISK2_VIRTIO` | `[storage] second_disk = "virtio-blk"` |
| `EASY_HYPERVISOR_SEABIOS_FSEG_RSDP` + `ACPI_V1_RSDP` + `MADT_XAPIC` | `[acpi] layout = "hurd"` |
| `EHYP_BIOS_RSDP_LOADER` + `EHYP_ACPI_RESERVED_PAGE` + `EHYP_MADT_QEMU` | `[acpi] layout = "sculpt"` |
| `EASY_HYPERVISOR_XHCI` | `[input] xhci = true` |
| `EASY_HYPERVISOR_APPLESMC` | `[input] applesmc = true` |
| `EASY_HYPERVISOR_INPUT` / old `input = true` | `[input] virtio_input = true` |
| `EASY_HYPERVISOR_HOST_CPU` | `cpu = "host"` |
| `EASY_HYPERVISOR_SMBIOS_QEMU` | `[firmware] smbios_qemu = true` |
| `EASY_HYPERVISOR_SEABIOS_DEBUG` | `[firmware] debug_level = N` |
| `EASY_HYPERVISOR_VGABIOS` | `[display] vgabios = "..."` |
| `EASY_HYPERVISOR_GDB` | `[debug] gdb = "addr:port"` |
| (new) interrupt fallbacks | `[irq] allow_msi` / `allow_intx_fallback` (both default `false`) |
| old `[net]` table | `[network]` |
| old `firmware.kind = "bios"` table | `firmware = "bios"` shorthand or `[firmware]` table |
| old `acpi = false` | `[acpi] tables = false` |
| old `ahci = true` / `nvme = true` | `[storage] controller = "ahci"` / `"nvme"` |
| old `[[disks]] path/overlay` | `disk = "..."` shorthand or `[[disks]]` |

## Example: 10 OS regression configs

`/tmp/osboot/new/*.toml` on the development pod:

```toml
# redox.toml
machine = "q35"
firmware = "bios"
memory_mib = 2048
vcpus = 1
disk = "/tmp/osboot/redox.img"
work_dir = "/tmp/osboot/final/w-redox"
serial_log = "/tmp/osboot/final/ser-redox.log"
[storage]
controller = "ahci"
[display]
device = "virtio-gpu"
vnc = "127.0.0.1:5901"
width = 1024
height = 768
```

```toml
# hurd.toml
machine = "q35"
firmware = "bios"
memory_mib = 2048
vcpus = 1
disk = "/disks/fileos/debian-hurd-amd64-20260314.img"
work_dir = "/tmp/osboot/final/w-hurd"
serial_log = "/tmp/osboot/final/ser-hurd.log"
[acpi]
layout = "hurd"
[storage]
controller = "ahci"
[display]
device = "stdvga"
vnc = "127.0.0.1:5904"
width = 1024
height = 768
```

```toml
# bliss.toml (UEFI + virtio-gpu VGA-compat class)
machine = "q35"
firmware = "ovmf"
memory_mib = 3072
vcpus = 2
legacy_pci_config = true
disk = "/disks/work/bl.raw"
work_dir = "/disks/work/w-bliss-final"
serial_log = "/tmp/bliss-final-serial.log"
[display]
device = "virtio-gpu"
vga_compat = true
vnc = "127.0.0.1:22963"
width = 1920
height = 1080
```

The remaining six (9front, Haiku, Kolibri, Toaru, Sculpt, AROS, ReactOS) follow the same shape:
`firmware = "bios"`, `[storage] controller = "ahci"`, `[display] device = "stdvga"`, with
`machine = "i440fx"` for Haiku, `[acpi] layout = "sculpt"` for Sculpt, `cdroms = [...]` for
Kolibri/AROS/ReactOS.
