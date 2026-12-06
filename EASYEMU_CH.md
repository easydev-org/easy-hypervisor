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

## Progress log
- 2026-12-06: **virtio-gpu works.** Added `virtio-devices/src/gpu.rs` (2D subset: control queue
  GET_DISPLAY_INFO / RESOURCE_CREATE_2D / ATTACH_BACKING / TRANSFER_TO_HOST_2D / SET_SCANOUT /
  RESOURCE_FLUSH, cursor queue drained), a `--gpu` flag, and wired it through `device_manager`
  (`make_virtio_gpu_device`). Verified in-guest: `[drm] number of scanouts: 1`, `[drm] Initialized
  virtio_gpu 0.1.0 ... on minor 0`, `Console: switching to colour frame buffer device 128x48`, guest
  reaches login with no crash. The device exposes a shared BGRA framebuffer for a future VNC backend.
- 2026-12-06: **VNC + virtio-input work.** Added `virtio-devices/src/vnc.rs` (RFB 3.8 server, Raw
  encoding, reads the gpu SharedFb; key/pointer events go onto a shared input queue), `--vnc` flag,
  and `virtio-devices/src/input.rs` (virtio-input keyboard + absolute tablet, event queue filled from
  the VNC input queue on an eventfd wake). Verified in-guest: `input: easyemu-keyboard ... input0`,
  `input: easyemu-tablet ... input1`; a VNC client receives a full 1024x768 frame; RFB key events are
  delivered into the guest's virtio-input event buffers. Guest reaches login, no BUG/panic.
