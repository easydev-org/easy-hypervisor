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

## Migration status (easy-hypervisor replaces easyemu)
- CI: `.github/workflows/build.yml` publishes `easy-hypervisor` + `easyvm-daemon` artifacts;
  guest-easy-hypervisor.yml in easyvm-microvm fetches them and drives a recipe through
  `.github/easyemu_launch.py` unchanged (EASYEMU_BIN=easyvm-daemon, EASY_HYPERVISOR_BIN=easy-hypervisor).
- arch-i3 (real Arch desktop rootfs) boots fully on easy-hypervisor: systemd, sshd, `easyvm-arch login:`,
  virtio-gpu/virtio-input active.
- Remaining gap to a live desktop: the guest's `easyvm-bootstrap` curls a host-served bootstrap payload
  and gets `code=000` (no host HTTP/agent service in easyvm-daemon yet). This is the easyvm host-side
  bootstrap/agent surface (serve a payload HTTP endpoint the guest fetches, and the reverse agent),
  not a VMM capability. Next: implement that in easyvm-daemon.

## MILESTONE: arch-i3 desktop runs on easy-hypervisor (2026-12-06)

`guest-easy-hypervisor.yml -f recipe=arch-i3` PASSED end to end: the published `rootfs-arch-i3-disk`
boots on easy-hypervisor via easyvm-daemon, the i3 session starts, and the VNC frame is a real
desktop — `screen (mean 43.7, spread 55.8)`, against 0.2/0.4 for a black frame.

The blockers that took it from "black frame" to "i3 painted" were all in OUR devices/wiring, not in
Cloud Hypervisor core:

1. **PCI class** — VirtioPciDevice reported the GPU as `PciClassCode::Other` (0xff), so the device
   enumerated as `0xffff00`. Xorg's modeset opened the DRM fd but failed `drmSetMaster: Permission
   denied` / `AddScreen/ScreenInit failed`. qemu reports virtio-gpu as `0x030000` (DisplayController),
   which is why the SAME disk worked on qemu and not here. Fixed: `VirtioDeviceType::Gpu ->
   PciClassCode::DisplayController` + `PciDisplaySubclass::VgaController`. The GPU now shows class
   `0x030000` and Xorg runs as vmuser.
2. **RESOURCE_UNREF** was `0x0109` (GET_CAPSET) instead of `0x0102`; every X start logged
   `[drm] *ERROR* response 0x1200 (command 0x102)`. Fixed the constant.
3. **PNG CRC** was double-inverted, so Pillow (the walks' frame maths) rejected the screenshot. Fixed.
4. **Wrong asset** — the guest workflow pulled `rootfs-arch-minimal-disk` for every arch recipe;
   now pulls `rootfs-arch-<recipe>-disk`, and the puller maps any `rootfs-arch-*-disk` to `arch.raw.zst`.
5. **Host share** — easyvm-daemon now serves `<work>/shared` on 172.30.0.1:8080 (a missing file
   answers 404, not a refused connect), and `screenshot`/`qga` are real on `/api/command`.

Remaining for full parity: recording (mp4) is a no-op (still frame works), reverse agent/`qga exec`
is stubbed, and EDID is not advertised (qemu does; not required for X11 to paint). Next: the other 23
Arch desktop recipes and the non-Arch legs, same path.
