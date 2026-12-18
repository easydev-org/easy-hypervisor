# microvm direct-kernel boot: verified configs (Linux / FreeBSD / NetBSD)

These three configs **boot to `login:` on real KVM** with easy-hypervisor (verified 2026-12-11 on
`kerneldev-ubuntu`, Xeon + /dev/kvm). They are the reference the easyos `hv_easyos` backend must
reproduce: same guest kernels, same machine shape, same cmdlines.

Guest artifacts are the published `ghcr.io/easydev-org/easyvm-microvm` layers:

| guest   | kernel tag        | rootfs tag                     |
|---------|-------------------|--------------------------------|
| Linux   | `microvm-bzImage` | `rootfs-debian-minimal-disk`   |
| FreeBSD | `freebsd-kern.bin`| `rootfs-freebsd-minimal-disk`  |
| NetBSD  | `netbsd-MICROVM`  | `rootfs-netbsd-minimal-disk`   |

Pull with `crane blob <repo>@<layer-digest>`; the disk layers are zstd (`zstd -d`).

## Verified console evidence

```
Linux   -> Debian GNU/Linux 13 easyvm-debian ttyS0   /   easyvm-debian login:
FreeBSD -> FreeBSD/amd64 (easyvm-freebsd) (ttyu0)    /   login:
NetBSD  -> NetBSD/amd64 (easyvm-netbsd) (console)    /   login:
```

## Key knobs that matter (each MEASURED, not guessed)

- **irqchip = "kernel"** for Linux and FreeBSD. FreeBSD produces **zero** console with the
  userspace "split" irqchip; the in-kernel irqchip path boots it. NetBSD needs **"split"**.
- **FreeBSD root**: pass `vfs.root.mountfrom=ufs:/dev/vtbd0` on the cmdline, else it stops at
  `mountroot>`. The virtio-blk disk is `vtblk0` (UFS1 rootfs).
- **FreeBSD console**: `-h` is not required once the kernel boots; uart0 (0x3f8) is the console
  once the kernel runs with the in-kernel irqchip. Zero bytes with split is the tell.
- **NetBSD console**: `console=com` (not `com0`), `root=ld0a`.
- **Linux**: standard `console=ttyS0 root=/dev/vda rw`, acpi=true, in-kernel irqchip.
- Disk `overlay = false` avoids a 128 GiB overlay copy; boot read-only is fine for a smoke test. The
BSD kernels run with `[acpi] tables = false` (the acpi=off MP-table layout); they set `mptable = true`.

## Reproduce

```
crane manifest ghcr.io/easydev-org/easyvm-microvm:microvm-bzImage   # get layer digest
crane blob   ghcr.io/easydev-org/easyvm-microvm@sha256:...  > microvm-bzImage
# ...same for the disk/rootfs layers (zstd -d) and the BSD kernels...
easy-hypervisor run --config examples/microvm/linux.toml   # -> login:
easy-hypervisor run --config examples/microvm/fbsd.toml     # -> login:
easy-hypervisor run --config examples/microvm/nbsd.toml     # -> login:
```

## Why this is the target for the easyos port

This is the exact surface the `feat/easyos` branch's `hv_easyos` backend must drive on the easyos
microkernel: `SYS_VCPU_*` for the CPU, and easy-hypervisor's device model (virtio-mmio blk, uart, PIT,
ioapic) for the rest. The remaining gap is the device model's dependence on Linux mmap-backed
`GuestMemoryMmap` (see the branch notes) — the CPU/VMCS/EPT path and the `VcpuSetup`/`GuestMem`
seams are already in place.
