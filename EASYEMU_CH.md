# easyemu-ch

Cloud Hypervisor, forked as the base for **easyemu**'s desktop capabilities.

- Upstream: cloud-hypervisor/cloud-hypervisor, base commit `5d05b97` (v56.0.0).
- Licensing unchanged (Apache-2.0 OR BSD-3-Clause) — see `LICENSES/`.

## Why a fork
easyemu (github.com/easydev-org/easyemu) is a KVM-only, desktop-first VMM. It already boots
linux/unikraft/wasm3/freebsd/netbsd over virtio-mmio, but virtio-mmio's completion ACK round-trip caps
throughput (~6 GiB/s vs CH's ~19 GiB/s single-vCPU) and re-implementing MSI-X/io_uring correctly is a
large effort. This fork keeps CH's mature KVM / virtio-pci / MSI-X / io_uring backend and adds only
what CH lacks: **virtio-gpu, input, and VNC** (CH has none of these). easyemu remains the long-term
standalone target; this repo is where the desktop capabilities are proven out first.

## Status
- [x] Base imports and builds (`cargo build --release --bin cloud-hypervisor`).
- [x] Boots a real guest to login on the kvmdev host (Debian 13, `-cpus boot=2`, virtio-blk, serial):
      515 serial lines, reached `login:`.
- [ ] Add virtio-gpu (2D scanout, virtio-gpu control + cursor queues).
- [ ] Add virtio-input (keyboard + tablet).
- [ ] VNC backend (reuse easyemu's `vnc.rs` rendering).
- [ ] easyemu daemon/CLI/config adapter on top.

## Build
```
cargo build --release --bin cloud-hypervisor
```

## Run (example)
```
cloud-hypervisor \
  --kernel microvm-bzImage \
  --disk path=disk.raw,image_type=raw \
  --cmdline "console=ttyS0 root=/dev/vda rw" \
  --cpus boot=2 --memory size=1024M \
  --serial file=console.log --console off
```
