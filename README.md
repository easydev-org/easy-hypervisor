# easy-hypervisor

A KVM-backed virtual machine monitor for **x86_64 on x86_64, Linux only** — built on the
[rust-vmm](https://github.com/rust-vmm) ecosystem, with **desktop interaction as a first-class
citizen**.

Unlike bhyve and Firecracker, which are headless, easy-hypervisor is built to *show* and *drive* a desktop:
a `virtio-gpu` framebuffer served over noVNC, and keyboard/mouse/pointer input injected into the
guest. It also boots the **UEFI** guests that a Linux `-kernel` microvm cannot: **Windows** (OVMF +
q35 + TPM) and **macOS** (OpenCore + AppleSMC).

## Status

The `microvm` machine **boots real guests on KVM with no firmware**: a bzImage kernel via the Linux
64-bit boot protocol, and ELF/PVH kernels (NetBSD, FreeBSD) via the x86/HVM direct boot ABI. It
serves a `virtio-mmio` block device, synthesizes its own ACPI (RSDP/XSDT/FADT/MADT/DSDT) for Linux
and an Intel MP table for the non-ACPI BSD kernels, and presents a fixed **Skylake-Client-v4** CPU
model.

**Multi-vCPU (SMP):** 1 vCPU boots fully to `login:`. 2 vCPUs now also boot to `login:` reliably
(virtio completions are delivered via KVM irqfd on GSI<24, the Firecracker/CH model, plus a tiny 2 ms
BSP heartbeat so a HLT-ed vCPU re-checks due events). Measured 2-vCPU 20/20 and 1-vCPU 3/3 against the
published `microvm-bzImage` + Debian rootfs. See `docs/architecture.md` § "SMP 已稳定".

## Machine configuration

Every VM is described by one typed TOML file — there are no `EASY_HYPERVISOR_*` environment switches
and no legacy field aliases (unknown keys are rejected at parse time). The full reference, from the
minimal two-line config to every field, is in [`docs/configuration.md`](docs/configuration.md).

```toml
machine = "q35"
disk = "/disks/foo.raw"
work_dir = "/tmp/ehyp/foo"
```

`machine` is a **preset** of the underlying switches: `q35` (default PC: 82Q35 + ICH9 LPC, OVMF),
`i440fx` (classic PC: 440FX + PIIX3/PIIX4, SeaBIOS), `microvm` (no firmware, direct kernel; `pci =
false` = qemu-microvm virtio-mmio, `pci = true` = Cloud-Hypervisor style virtio-pci), and
`firecracker` (alias `fc`: no PCI/ACPI, MP table + GSI 5 + cmdline virtio-mmio hints). Every field
below can be overridden explicitly; explicit always beats the preset, and only contradictory
combinations (e.g. `firecracker` + `pci = true`) are rejected. Old `machine = "pc"` and the
`chipset` key were removed and now fail to parse.

Defaults for `q35`: OVMF firmware, 1536 MiB RAM, 1 vCPU, `cpu = "skylake-client-v4"`, PCI bus, in-kernel
irqchip, ACPI tables, modern virtio-blk, virtio-net, no display, `serial_log = <work_dir>/serial.log`.

| key | default | meaning |
|---|---|---|
| `machine` | `"q35"` | `q35`, `i440fx`, `microvm`, or `firecracker` (alias `fc`) — a preset, all switches below stay overridable |
| `cpu` | `"skylake-client-v4"` | `skylake-client-v4`, `x86-64-v3`, `epyc-rome-v3`, or `host` |
| `firmware` | `"ovmf"` | shorthand `"bios"`/`"ovmf"`, or a `[firmware]` table with `code`/`vars` |
| `irqchip` | pc `"kernel"`, microvm `"split"` | `"kernel"` (in-kernel PIC/IOAPIC/PIT) or `"split"` |
| `disk` / `[[disks]]` | — | primary disk shorthand, or a list of disks with `path`/`overlay` |
| `[storage] controller` | `"virtio-blk"` | `virtio-blk`, `virtio-blk-legacy`, `ahci`, or `nvme` |
| `[storage] second_disk` | `"nvme"` | controller for the second disk (slot 5) |
| `[display] device` | `"virtio-gpu"` | `virtio-gpu`, `stdvga`, or `none`; `vga_compat` for the 0x0300 class |
| `[network] device` | `"virtio-net"` | `virtio-net`, `e1000`, `e1000e`, or `none`; `tap`/`up`/`mac`/`slot` |
| `[input]` | all off | `xhci` (USB HID keyboard/tablet), `virtio_input`, `applesmc` |
| `[acpi]` | `tables = true`, `layout = "default"` | `layout` = `default`, `qemu-q35`, `hurd`, `sculpt` |
| `[irq]` | both `false` | `allow_msi` / `allow_intx_fallback`: the MSI-X -> MSI -> INTx fallback is opt-in; default is MSI-X only |
| `[debug] gdb` | off | GDB RSP listen address |

`microvm` direct-kernel boot uses `kernel` / `initrd` / `cmdline` instead of `firmware`; see
`examples/microvm/`. `[share]` / `[metrics]` describe the host HTTP share and metrics endpoint; see
`docs/network.md`.

## It is one static binary (no apt package, no libc dependency)

```sh
scripts/build-static.sh        # -> dist/easy-hypervisor  (~1.8 MiB, static-pie, stripped)
scp dist/easy-hypervisor host:/usr/local/bin/easy-hypervisor   # copy to ANY x86_64 Linux, run it
```

`dist/easy-hypervisor` is **statically linked against musl** — a `static-pie` ELF with **zero shared-library
dependencies** (no `libc.so.6`, no `libgcc_s`, no dynamic loader). The same file runs on Debian,
Arch, Alpine, a distroless container, etc. There is no `.deb`/apt package and nothing to install.

What it *does* need is **kernel** interfaces, checked at runtime with a clear error, not libraries:

| needs | when | error if missing |
|---|---|---|
| `/dev/kvm` | always (it is a KVM VMM) | "KVM is not available (/dev/kvm missing)" |
| `/dev/net/tun` | `[network].up = true` (a real TAP) | names `/dev/net/tun` and the fix |
| `CAP_NET_ADMIN` | the TAP / `scripts/net-up.sh` | names `CAP_NET_ADMIN` |

You also supply the guest artifacts (a kernel `bzImage`, a root disk, and for the pc machine OVMF) —
easy-hypervisor is the VMM, not the images. The static binary is the whole program: machine model, ACPI/MP
tables, virtio-blk/net/gpu/input, NVMe/AHCI, the built-in VNC server, the host HTTP share and the
guest-agent client all live in it.

## Reference parity

easy-hypervisor follows **qemu as the reference implementation**. The rule that keeps it honest: the device
and CPU surfaces a guest sees are a **closed, declared model**, not the host passed through, and any
gap is either modeled or *loud* (a throttled warning), never a silent constant.

What is pinned by unit tests (`cargo test`, 30 tests):

- **CPU (Skylake-Client-v4)** — identity (family 6 / model 0x5e / stepping 3, 1 logical processor),
  max basic leaf 0x16, feature masks (leaf 1/7), leaf 4 single-CPU cache topology, leaf 0x6 ARAT,
  TSC leaves 0x15/0x16, AMD leaves zeroed, and a **host-leak guard** that zeroes any CPUID leaf above
  the model bounds (the class of bug that leaked LA57 to FreeBSD). Leaf 0xD is passed through
  because it must match KVM's real XSAVE area.
- **UART (16550A)** — reset state copied value-for-value from `qemu hw/char/serial.c`
  (IIR=0x01, LSR=0x60, MSR=0xB0, MCR=0x04, divider 0x0C), DLAB banking, FIFO/IIR, loopback MSR bit
  math, THR=console. Replaces the old "0xFF for the whole bank" that made FreeBSD's probe spin.
- **virtio-mmio** — magic/version(2)/device-id, `VIRTIO_F_VERSION_1`, `QueueReady=0` full queue
  reset (spec 4.2.3.4), `STATUS=0` device reset, `INTERRUPT_ACK`.

These bugs were each only discoverable by a guest that *probes* the chip (FreeBSD), which is exactly
why the model is tested against the reference instead of "works for Linux".

## Machine families

| Machine | Boot | For |
|---|---|---|
| `microvm` | `-kernel` + virtio-MMIO | Linux desktops, minimal guests (the fast path) |
| `q35` | OVMF (UEFI) + PCIe + ACPI | Windows, macOS (via OpenCore) |

## Workspace

| crate | what it is |
|---|---|
| `easy-hypervisor-protocol` | the `Request`/`Response`/`State` JSON contract — a drop-in for the Go daemon's `internal/protocol` |
| `easy-hypervisor-vmm` | the KVM machine: memory, vCPU threads, `microvm`/`q35` machine types |
| `easy-hypervisor-cli` | the daemon binary: `easy-hypervisor serve --work DIR --http :8080` |

## Build

```sh
cargo build
cargo test
```

## License

Apache-2.0.
