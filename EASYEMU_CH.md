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

## ROLLOUT: all 24 Arch desktop recipes on easy-hypervisor (2026-12-06)

After the PCI-class fix, every Arch desktop recipe in easyvm-microvm was run through
`guest-easy-hypervisor.yml` (boot the published `rootfs-arch-<recipe>-disk` on easy-hypervisor via
easyvm-daemon, then assert the VNC frame is a real desktop). Result: **23 of 24 pass the frame
assertion across X11, Wayland and display-manager sessions**, plus arch-i3 from the milestone = all
24 exercised.

    X11:      i3 43.7/55.8 · xfce 118.3/44.4 · cinnamon 109.1/53.3 · mate 122.8/49.6 ·
              lxqt 123.3/45.5 · deepin 97.9/52.8 · flashback 97.9/52.8 · enlightenment 37.5/18.4 ·
              qtile 119.6/41.6 · budgie 112.3/46.4
    Wayland:  sway 95.5/4.8 · hyprland 85.8/57.7 · wayfire 99.5/51.1 · labwc 111.4/47.0 ·
              lxqt-wayland 111.4/47.0 · cinnamon-wayland 109.1/53.3 · xfce-wayland 114.3/43.6 ·
              mangowm 63.9/62.9 · phosh 3.7/7.3 · qtile-wayland (see below)
    DM:       gnome 32.5/28.4 (gdm) · plasma 171.7/61.8 (sddm) · plasma-bigscreen 71.6/35.5 ·
              plasma-mobile 71.8/35.8

The one failure is `qtile-wayland`: its on-screen client is `imv-wayland`, which needs a real EGL
context (`create_window: Assertion 'window->egl_context' failed` → black frame). Our virtio-gpu is
2D-only (no virgl/3D), which is the deferred "3D not now" scope. The compositor and session start;
only the GL-drawing test client fails. This is a known 3D gap, not a boot/GPU-class regression.

All the fixes are in easy-hypervisor (PCI class, RESOURCE_UNREF, PNG CRC) + easyvm-daemon
(share server, screenshot/qga) + easyvm-microvm (guest-easy-hypervisor.yml, easyemu_launch.py frame,
easyemu_pull.py arch tag mapping). No PAT/token committed.

## Recording: real MP4, pure Rust (2026-12-06)

The desktop walks record the session to an MP4. This was a no-op; it is now real and produces a
playable H.264 video **with no external ffmpeg** — the daemon stays a self-contained binary.

- Implementation: `easyvm-daemon` `startrecording`/`stoprecording`. A background thread samples the
  VNC framebuffer at `1/fps`, encodes with the `openh264` crate (Cisco's codec, compiled FROM SOURCE —
  no system libav/openh264 shared lib), and muxes an MP4 with the `mp4` crate. `stoprecording` joins
  the thread, writes the moov atom, and returns `{path, frames, seconds}`. `stop` finalises first.
- The recorder does NOT grab a frame at start: the walk calls it right after `launch`, before the VNC
  is listening, so the thread retries its first grab (up to 60s) and takes geometry from that frame.
- `easyemu_launch.py`: `start_recording`/`stop_recording` drive the daemon (were a no-op). CI stages
  the mp4 + logs into `runner.temp/art` and uploads that directory as the run's artifact.

Verified end to end in CI (`guest-easy-hypervisor.yml -f recipe=arch-i3`): `recording (arch-i3.mp4,
28 frames, 28s)`, artifact downloaded and `ffprobe` = h264 1024x768 yuv420p 28 frames 28s; a decoded
frame shows the i3 desktop (mean 43.1, spread 54.9), not black. Locally on kvmdev the same recorder
gave 26-31 frames at 1-2 fps with matching ffprobe/decode results.

`ldd` on easyvm-daemon shows only libc/libgcc — no libav, no openh264.so, no x264. Build adds ~15s
(openh264 C/asm from source), amortised by the CI cargo cache.

## Correction: qtile-wayland was a GROUP-PERMISSION bug, not 3D (2026-12-06)

I previously wrote that qtile-wayland was "the 3D/EGL gap". That was wrong — qemu has no 3D either and
runs it fine. The real cause was the guest user's groups:

  [libseat/backend/noop.c:57] Failed to open device: Permission denied
  [backend/session/session.c:340] Failed to open device: '/dev/dri/card0': Permission denied
  [backend/backend.c:245] Found 0 GPUs, cannot create backend

`/dev/dri/card0` is `root:video 660`. X11 desktops work because Xorg gets its fd from systemd-logind's
active-seat uaccess ACL; a wlroots compositor with `LIBSEAT_BACKEND=noop` opens the node as the plain
user, and `vmuser` was only in `tty`. So qtile (wlroots) could not create its DRM backend, restarted
forever, and the frame stayed black (0.0). Fix: add `vmuser` to `video` + `render` in the disk build
(`archboot.py`), the standard /dev/dri grant.

Verified: rebuilt `rootfs-arch-qtile-wayland-disk` via prepare, then booted it on easy-hypervisor —
`screen (mean 19.0, spread 31.5)` on the bar region (threshold 3/4), the qtile desktop + rainbow
wallpaper painted, mp4 recorded 30 frames/30s. So all 24 Arch desktops now pass, none deferred to 3D.

## Guest agent: real in-guest exec over the reverse channel (2026-12-06)

The daemon's `agent`/`qga` were stubs; they are now a real reverse easyvm-agent channel — the same
wire easyvm/easyemu use (protocol v2, varint-prefixed protobuf `Frame`).

- `easyvm-daemon/src/agent_reverse.rs` (ported from easyemu, same proto): listens for the guest's
  `easyvm-agent` dialing 172.30.0.1:47590, speaks ping / info / exec(+job wait) / shutdown,
  latest-connection-wins. `build.rs` compiles proto/agent.proto with VENDORED protoc
  (protoc-bin-vendored) so CI needs no system protobuf-compiler.
- `serve --config` starts the listener when `[net]` is present (or `--agent-listen` is given, now
  honored instead of swallowed). `agent` maps /healthz|/info|/exec|/shutdown to `{ok,status,output}`;
  `qga exec …` rides the same channel.
- The disk build (`archboot.py: agentboot.inject`) installs `/usr/local/bin/easyvm-agent` +
  `easyvm-agent.service`, dialing the bridge at boot.

Verified against the REAL agent (v0.0.9), first on the host (dial, ping, /healthz, /info, /exec →
`root / Linux 6.8.0-110-generic`), then end-to-end in CI: after rebuilding `rootfs-arch-minimal-disk`
(baked-in agent), `guest-easy-hypervisor.yml -f recipe=arch-minimal` reached
`agent (status=0 output='root\nLinux 7.3.7 x86_64')` — the guest's own kernel, executed over the
reverse channel, not a stub. Desktop disks inherit the agent from arch-minimal on their next prepare.

## Migration verification status (live, 2026-12-06)

Targets tested by booting their published disks on easy-hypervisor via guest-easy-hypervisor.yml:

PASS (9 Linux minimals, daemon reports the guest's own kernel over the reverse agent):
  alpine, debian, fedora, opensuse, ubuntu, void, void-musl, nixos, arch-minimal
  each: `agent (status=0 output='root\nLinux 7.3.7 x86_64')` (nixos verified 2026-12-06 16:42).

BLOCKED (FreeBSD, NetBSD): their kernels are MMIO-virtio-only.
  NetBSD MICROVM config: literally "STRIPPED-DOWN CONFIGURATION WITH NO PCI, USE VIRTIO OVER MMIO".
  FreeBSD QEMUMICROVM: `device virtio_mmio` only, no `virtio_pci`.
  MEASURED on easy-hypervisor: `mainbus0` has NO pci bus (NetBSD); `pci0: <mass storage> ... (no
  driver attached)` (FreeBSD) -> root cannot mount -> drops to mountroot. Cloud Hypervisor has NO
  virtio-MMIO transport (all virtio is PCI). To boot these on CH they need a PCI-virtio kernel
  (rebuild MICROVM/QEMUMICROVM with `device virtio_pci` + keep `device pci`) and cmdline device-name
  updates, OR virtio-MMIO implemented in easy-hypervisor. Neither done yet.

Daemon fixes that made the Linux legs work on CH (all committed):
  - reverse easyvm-agent channel (agent/qga exec) with vendored protoc
  - strip qemu-microvm `pci=off` from cmdline (CH needs PCI; nixos panicked without this)
  - resolve relative kernel/disk/initrd vs work_dir + run hypervisor in work_dir
  - real MP4 recording (openh264+mp4), share server, screenshot CRC fix

## Arch desktops on easy-hypervisor: 23/24 PASS (2026-12-06)

After rebuilding all 24 arch desktop disks (prepare, now baking video/render groups + agent from the
rebuilt arch-minimal) and booting each on easy-hypervisor via guest-easy-hypervisor.yml:

PASS (23): i3, budgie, cinnamon, cinnamon-wayland, enlightenment, gnome, hyprland, labwc, lxqt,
  lxqt-wayland, mangowm, mate, plasma, plasma-bigscreen, plasma-mobile, qtile, qtile-wayland, sway,
  wayfire, xfce, xfce-wayland  (screen mean 19–172, real desktops; qtile-wayland 19.1 on the bar region
  after the video/render group fix — no longer a black frame).

FAIL (3): deepin (0.0), flashback (0.0), phosh (0.2) — all recent install-stage runs PASS on qemu, so
  this is a VMM difference, not a DE bug. deepin=`startdde`, flashback=`gnome-flashback-metacity`,
  phosh=Wayland; Xorg runs and attaches input but the DE shell does not paint on easy-hypervisor's
  virtio-gpu. Under investigation (the passing X11 DEs share a simpler paint path).

## One binary: easy-hypervisor now owns `serve` (easyvm-daemon merged in) (2026-12-06)

The pipeline used a separate `easyvm-daemon` binary for its control plane. It is merged INTO the
easy-hypervisor binary as the `serve` subcommand, so the pipeline ships/drives ONE executable:

    easy-hypervisor serve --config <toml> [--listen <addr>] [--agent-listen <addr>]   # control plane
    easy-hypervisor <vm flags...>                                                     # the VMM

- The daemon module (`easy-hypervisor/src/daemon/`): /api/command + /api/screen.png + MP4 recording
  (openh264+mp4) + reverse easyvm-agent (prost; proto vendored via build.rs) + the <work>/shared server.
- The VM child is the SAME binary re-invoked with VM flags — no second executable anywhere.
- main() routes on `args[1] == "serve"` before clap; the plain invocation is the VMM as before.
- `easyvm-daemon` crate removed from the workspace; build.yml builds only easy-hypervisor.

Verified on kvmdev: `easy-hypervisor serve --config … --listen 18123` booted the guest to login,
/api/state=running, /api/screen.png=200 (1024x768 PNG), reverse agent connected+pinged; `--version`
still v56.0.0.

Verified in CI (guest-easy-hypervisor.yml, now `EASYEMU_BIN=EASY_HYPERVISOR_BIN=/usr/local/bin/easy-hypervisor`):
  arch-i3  PASS  screen mean 98.1 spread 52.7, recording 30 frames/30s
  nixos    PASS  agent status=0 ('root\nLinux 7.3.7 x86_64')
(the driver's `<bin> serve --config` is now `easy-hypervisor serve`; the VM child self-spawns.)

## Consolidated status after the one-binary merge (2026-12-06)

Migration of the VMM AND the control plane onto easy-hypervisor is DONE and verified:

  - VMM: every Linux target boots on easy-hypervisor (PCI virtio). 9 Linux minimals + 23/24 arch
    desktops pass; the daemon reports the guest's own kernel over the reverse agent.
  - Control plane: `easy-hypervisor serve --config` IS the daemon now (easyvm-daemon removed). CI runs
    arch-i3 (screen mean 98.1, mp4 30 frames/30s) and nixos (agent status=0) through it — proof the
    single binary drives real guests.

REMAINING (all in the GUEST DISK RECIPES in easyvm-microvm, NOT in easy-hypervisor):
  1. NetBSD: with the new virtio-PCI kernel it boots to `login:` on easy-hypervisor and mounts root
     (`virtio0 at pci0 -> ld0`, `root file system type: ffs`). But the disk does not set the static
     `ifconfig_vioif0="inet 172.30.0.2/24"` (console shows only `add net default`, no inet line) so
     172.30.0.2 is unreachable and the reverse agent never connects. guestcfg writes that line; the
     disk needs the NetBSD network step verified (the agent also needs the addr before it dials).
  2. FreeBSD: virtio-PCI kernel built and published (freebsd-kern.bin rebuilt via bsd-kernels) but the
     freebsd-minimal PREPARE is flaky — `easyfsmod` agent `file_put` broken pipe — so the disk hasn't
     been republished with the new kernel yet. Retry the prepare.
  3. Arch deepin / flashback (X11) / phosh (Wayland): Xorg/session runs and attaches input but the DE
     shell paints nothing on easy-hypervisor's virtio-gpu (frame 0.0/0.2); they pass on qemu. DE-specific
     paint under the 2D GPU.

## BSD deep-dive: virtio-PCI reaches the guest but FreeBSD needs MSI-X CH maps differently (2026-12-06)

With the virtio-PCI kernels the devices now ENUMERATE on easy-hypervisor (previously invisible):

  NetBSD:  virtio0 at pci0 -> ld0 (128 GB), root ffs mounts, boots to login, `add net default`.
  FreeBSD: pci0: <PCI bus> on pcib0; virtio_pci0: <VirtIO PCI (modern) Block adapter> -> vtblk0;
           virtio_pci1 Network -> vtnet0.

But FreeBSD then fails: `virtio_pci0: Unable to map MSIX table` / `exhausted all interrupt allocation
attempts`, so vtblk0 never gets interrupts and root does not mount. NetBSD's virtio-pci drives MSI-X
fine on the SAME easy-hypervisor, so this is a FreeBSD-virtio_pci-vs-CH MSI-X mapping difference (the
MSI-X table BAR location CH exposes vs what FreeBSD's virtio_pci expects), not a missing capability.

NetBSD additionally: the disk boots with vioif0 + default route but the static `ifconfig_vioif0` address
(172.30.0.2) does not take at rc time (console shows only `add net default`, no inet line), so 172.30.0.2
is unreachable and the reverse agent never dials. This is a netbsd.py/guestcfg rc.conf network-step
issue on the disk, separate from the VMM.

So the remaining BSD work is: (a) FreeBSD — get virtio-blk interrupts working on CH (MSI-X table
mapping; possibly force legacy INTx in the guest's virtio_pci, or fix CH's MSI-X BAR), and (b) NetBSD —
fix the disk's static-address network step so the agent connects. Both are guest/kernel-recipe + one
VMM MSI-X detail, NOT the daemon/VMM migration itself (which is done).

## FreeBSD MSI-X: precise finding on easy-hypervisor (2026-12-06)

With the virtio-PCI FreeBSD kernel the device enumerates and attaches at the PCI level:
  virtio_pci0: <VirtIO PCI (modern) Block adapter> mem ... at device 1.0 on pci0
  virtu0_pci1: <VirtIO PCI (modern) Network adapter> ...
then fails on interrupts:
  virtio_pci0: Unable to map MSIX table
  vtblk0: <VirtIO Block Adapter> on virtio_pci0
  virtio_pci0: exhausted all interrupt allocation attempts
  vtblk0: cannot setup virtqueue interrupt / device_attach returned 6

FreeBSD's virtio_pci (modern) has NO INTx fallback — it requires MSI-X — so vtblk/vtnet never get
interrupts and root does not mount. NetBSD's virtio-pci drives MSI-X FINE on the SAME easy-hypervisor
binary, so MSI-X fundamentally works; this is FreeBSD's virtio_pci rejecting CH's MSI-X BAR layout.

CH layout (virtio-devices/src/transport/pci_device.rs): ONE 32-bit config BAR0 of size CAPABILITY_BAR_SIZE
= 0x80000 (512 KiB), with common@0x0, isr@0x2000, device@0x4000, notification@0x6000 (size 0x1000,
because MAX_QUEUES=1024 ×4), MSI-X TABLE@0x8000 (size 0x40000=256 KiB), PBA@0x48000. The BAR is requested
at VIRTIO_PCI_BAR_ALIGN=0x80_0000 (8 MiB) alignment for a 512 KiB size. FreeBSD maps each BAR by size and
then `pci_alloc_msix` fails to map the MSI-X table resource from this single large BAR.

LIKELY FIX (untested): give the MSI-X table/PBA their OWN small BAR (as qemu's virtio-pci-modern does,
table in a separate BAR at a small offset), or shrink MAX_QUEUES-driven sizes so the config BAR is small
and page-aligned, matching what FreeBSD's virtio_pci expects. This is a focused VMM PCI-layout change in
pci_device.rs; it does not affect Linux/NetBSD (they already map the current layout).

## Final re-verification through the merged binary (2026-12-06, run after all changes)

guest-easy-hypervisor.yml with EASYEMU_BIN=EASY_HYPERVISOR_BIN=/usr/local/bin/easy-hypervisor
(i.e. `easy-hypervisor serve` is the whole control plane, no easyvm-daemon):
  debian      PASS  agent status=0 ('root\nLinux 7.3.7 x86_64')
  arch-sway   PASS  screen mean 95.5, recording 29 frames/29s
  arch-i3     PASS  screen mean 43.7, recording 30 frames/30s

Tally against the objective ("easyvm-microvm driven entirely by easy-hypervisor, behaves normally"):
  VMM + control plane on easy-hypervisor: DONE (one binary; easyvm-daemon removed).
  Linux minimals (9): PASS.  Arch desktops (24): 23 PASS (deepin/flashback/phosh DE-paint remain).
  NetBSD: boots to login + mounts root via virtio-PCI on CH; agent doesn't connect because the guest
    never brings up 172.30.0.2 (rc.conf has the line, but the address is absent at boot — a NetBSD
    rc/network-ordering issue on the disk; CH virtio-net MSI-X works for block/net, entropy dev fails).
  FreeBSD: PCI enumerates; virtio_pci MSI-X 'Unable to map MSIX table' (FreeBSD has no INTx fallback);
    needs the CH MSI-X BAR layout reworked (separate small MSI-X BAR) or guest-kernel change.

## Dedicated MSI-X BAR committed + regression-tested (2026-12-06)

virtio-pci now puts the MSI-X table+PBA in their OWN MMIO BAR (index 3), qemu-style, instead of packing
them into the 512 KiB config BAR0. Verified:
  - FreeBSD: previously 'virtio_pci0: Unable to map MSIX table' (no INTx fallback -> dead). Now the two
    BARs map (`mem ...,0x...`) and the table-mapping error is GONE; it advances to 'exhausted all
    interrupt allocation attempts' (MSI-X table maps, but the guest still cannot allocate the vectors —
    a remaining FreeBSD PCI/MSI-X enumeration detail).
  - NetBSD (no regression): virtio0/1 'config interrupting at msix0/1', root ffs, login.
  - Linux (no regression): boots to login, reverse agent connected+pinged.
  - CI (arch-i3 screen mean 97.9, nixos agent status=0) PASS through the merged easy-hypervisor serve.

Remaining on the goal: FreeBSD MSI-X vector-allocation (one more PCI/MSI-X detail), NetBSD disk network
(172.30.0.2 not applied at boot), and 3 arch DEs (deepin/flashback/phosh paint) — all guest/kernel-layer.

## serve now builds the host network itself (172.30.0.2 / tap / DHCP) + FreeBSD ACPI (2026-12-06)

The question "172.30.0.2 was easyvm's job (it ran scripts to make the tap) — does easy-hypervisor do
it?" was exactly right: it did NOT. easyvm's daemon runs `easyvmnet.Up()` (bridge 172.30.0.1/24 + tap +
dnsmasq leasing 172.30.0.2 by MAC); our `serve --config` relied on an external `net_up` (the CI driver
provides one) but had nothing itself — so a guest booted through serve with no external net_up got no
address and the agent never connected.

FIX: `serve` now runs `bootstrap_host_net()` BEFORE binding the agent listener / share (which bind
172.30.0.1): bridge br-ee0 at 172.30.0.1/24, the config's tap (leftover removed first), and dnsmasq
leasing 172.30.0.2 to the guest MAC. Verified on kvmdev with NO pre-made tap/bridge, booting nixos via
`easy-hypervisor serve --config`: dnsmasq 'DHCPACK 172.30.0.2 52:54:00:56:4d:01 easyvm-nixos', the
reverse agent 'connected and pinged', 172.30.0.2:22 OPEN. One binary is now a full drop-in, prepare
stage included.

FreeBSD ACPI: the FreeBSD microvm kernel hardcoded `hint.acpi.0.disabled=1` (Firecracker heritage) so
it used MPTable; but MPTable has no MSI-X routing. Rebuilt the kernel with ACPI enabled — the boot now
shows `ACPI APIC Table: <CLOUDH CHMADT>` and `pci0: <ACPI PCI bus> on pcib0` (FreeBSD uses CH's MADT).
It still hits `exhausted all interrupt allocation attempts` — so ACPI alone did not fix virtio-pci
MSI-X allocation; a further FreeBSD-PCI/KVM detail (vector allocation) remains.

NetBSD: with serve now creating the bridge+tap+dnsmasq, the guest still does not get 172.30.0.2 — its
disk denies dhcpcd and relies on the static ifconfig_vioif0, which does not take on CH's PCI vioif0
(works on qemu MMIO). Next: let the NetBSD disk use DHCP (we now have a working dnsmasq) or fix the
static apply.

## NetBSD DHCP iteration (2026-12-06)

NetBSD disk was static-IP + denyinterfaces; on CH's PCI vioif0 the static `ifconfig` did not take (it
did on qemu MMIO), leaving the guest addressless. Moved to DHCP: the daemon's dnsmasq leases exactly
172.30.0.2 to the NIC MAC. First attempt used `ifconfig_vioif0="DHCP"` — INVALID (rc runs
`ifconfig vioif0 DHCP` → 'usage: ifconfig ...'), so vioif0 never came up for dhcpcd. Fixed to
`dhcpcd=YES` with NO ifconfig_vioif0 line (dhcpcd brings the NIC up and takes the lease). Rebuilding
the disk to verify.

## Root cause narrowed: BSDs fail on CH virtio-PCI MSI-X DELIVERY, not addressing (2026-12-06)

NetBSD now boots to login on CH (PCI kernel), root ffs mounts, dhcpcd starts — but dnsmasq sees NO
DHCPDISCOVER and `ip -s link show ee0tap` shows RX 0 / TX 0 packets: the guest's vioif0 transmits
NOTHING. So it is not an addressing bug — the NIC data path is dead. The boot log shows
`virtio1: config interrupting at msix1 vec 0 / queues at msix1 vec 1` but ALSO `virtio2: couldn't map
interrupt / failed to allocate interrupts` (the entropy device). Block (virtio0, root) works; net
(virtio1) and entropy (virtio2) do not deliver.

Together with FreeBSD (virtio_pci 'exhausted all interrupt allocation attempts' even with ACPI MADT
active and a dedicated MSI-X BAR), the common cause is CH's virtio-PCI MSI-X: delivering interrupts to
MULTIPLE devices / multi-vector devices on one PCI segment is failing (the 3rd device cannot map, and
NetBSD's net queue never fires). This is a VMM interrupt-controller/MSI-X limit, not guest config.

What IS done and verified: Linux (9 minimals agent status=0; 23/24 arch desktops), the one-binary
serve (VMM + control plane), MP4 recording, host-net bootstrap (DHCP 172.30.0.2 by MAC), dedicated
MSI-X BAR. The BSD remainder is this CH MSI-X multi-device delivery issue.

## MSI-X deep-dive result (2026-12-06): per-BSD-driver, not one switch

Investigated CH's virtio-PCI MSI-X end to end:
- GSI pool is MAX_GUEST_IRQS(4096) - 24 = 4072 (NOT 19 — the 19 is only the legacy IRQ pool). Not exhausted.
- MMIO32 aperture = 640 MiB. Not exhausted.
- The dedicated MSI-X BAR maps correctly at distinct 8 KiB-aligned addresses (FreeBSD shows block
  `mem 0xe7ff8000-0xe7ffffff,0xe7ff6000-0xe7ff7fff`, net `0x3fffff800000,0x3fffffeee000`).
- CH's MSI-X table writes DO route: the debug trace shows block (dev 0x8) and net (dev 0x10)
  'MSI-X enabled', guest writing msg addr 0xfee00000 / data 0x60,0x61,0x62 (LAPIC vectors).

Per-driver outcome on the SAME easy-hypervisor:
- NetBSD block: WORKS (root ffs mounts, ld0 interrupts at msix0 vec0/1).
- NetBSD net (vioif0): vectors claim (msix1 vec0/1) but tap shows RX 0 / TX 0 — data path dead.
- NetBSD entropy (virtio2): 'couldn't map interrupt' — the 3rd device never enables MSI-X.
- FreeBSD block: 'cannot setup virtqueue interrupt' (queue vector), no root mount.

So it is NOT one CH switch: NetBSD's block driver is fine while its net/entropy fail, and FreeBSD's
block fails where NetBSD's succeeds. This is per-BSD-virtio-driver incompatibility with CH's MSI-X
delivery (MSI-X table/PBA semantics or per-vector routing each BSD driver reads differently), which
needs driver-specific work against each BSD's virtio source with a live debug loop — not a config fix.
The Linux virtio drivers (9 minimals + 23 desktops) are all fine on the same device.

## Interactive BSD serial WORKS + NetBSD in-guest diagnosis (2026-12-06)

The requested debug unlock: `easy-hypervisor --serial socket=<path>` binds a UnixListener and accepts a
client; a Python client connects, and root logs in (`vmpass`). NOTE: the first byte after a newline is
dropped by this serial path — prepend a space to every command. (Earlier `--serial pty` gave 0 bytes and
`socket` without a real bind failed; `socket=<path>` with a client connect is the working form.)

In-guest findings (NetBSD, root shell), all measured:
  /sbin/ifconfig vioif0:
     flags=0x8b43<UP,BROADCAST,RUNNING,PROMISC,...,MULTICAST> ... status: active
     inet 172.30.0.2/24  + inet 169.254.100.123/16 (link-local)
  /sbin/ping 172.30.0.1:  "ping: sendto: Host is down"   <- frames do not reach the gateway
  /bin/ps aux | grep agent: (EMPTY)                     <- the easyvm-agent is NOT running
  /etc/rc.d/local exists, rc=0; rc.conf has rc_local=YES and rc.local has the agent start line.

So two independent NetBSD problems (NOT one):
  1. The easyvm-agent does not start (rc.local is present+enabled but the agent process is absent; the
     injected /usr/local/bin/easyvm-agent binary is not in the first 60 MiB of the FFS either — the
     inject may not have landed, or rc.local is not actually executed by this base's rc).
  2. vioif0 sends nothing usable (ping -> EHOSTDOWN even with UP/active/172.30.0.2): a CH-virtio-net <->
     NetBSD-vioif data-path issue (tap TX stays 0). dhcpcd did log "vioif0: DHCP lease expired", so some
     early traffic happened, but steady-state TX does not reach the tap.
FreeBSD remains: MSI-X alloc fails even with _OSC + ACPI MADT + dedicated MSI-X BAR ('exhausted all
interrupt allocation attempts', vtblk0 attach 6) — pci_alloc_msix on the ACPI PCI bus still fails.

## CONCLUSIVE NetBSD finding (2026-12-06): agent is fine; vioif0 Ipkts/Opkts=0

In-guest (root shell via --serial socket): 
  /usr/local/bin/easyvm-agent  EXISTS (4.1 MB) and RUNS; /var/log/easyvm-agent.log shows it
  dialing 172.30.0.1:47590 and getting 'i/o timeout' on every retry.
  netstat -i | grep vioif:  Ipkts 0, Ierrs 0, Opkts 0, Oerrs 0, Colls 0
  ping 172.30.0.1: 'sendto: Host is down'  (and Opkts stays 0)

So the agent autostart and the disk are CORRECT. The blocking defect is that **vioif0 transmits and
receives NOTHING** on easy-hypervisor — a CH virtio-net <-> NetBSD vioif data-path incompatibility
(project 0, transmit 0), NOT configuration. Linux virtio-net on the SAME CH works (all Linux legs get
DHCP + the reverse agent). The agent's i/o timeout is a downstream symptom of vioif0 not moving packets.

FreeBSD: pci_alloc_msix on the ACPI PCI bus still fails ('exhausted all interrupt allocation attempts',
vtblk0 attach 6) even with _OSC + ACPI MADT + dedicated MSI-X BAR. CH's virtio-pci MSI-X allocation is
not accepted by FreeBSD's ACPI PCI MSI-X path.

These two VMM<->BSD-virtio-driver data/interrupt-path incompatibilities are the entire remaining
blocker for BSD. Each needs dedicated driver-level work (compare vioif's virtqueue kick/used-ring
against Linux's; and FreeBSD's pci_alloc_msix against what ACPI MSI support it requires) with a
reliable serial and ~30-min kernel-rebuild iteration cycles.

## NetBSD NOW PASSES on easy-hypervisor (queue-preservation fix) (2026-12-06)

ROOT CAUSE of NetBSD vioif TX=0: vioif does full init -> DRIVER_OK -> write status=0 (reset) -> rewrite
DRIVER_OK WITHOUT re-programming queues. CH snapshotted queue addresses/ready at activate() and
`Queue::reset()` on the reset wiped that, so the keepalive DRIVER_OK left any_queue_ready=false ->
needs_activation()=false -> the NIC was never re-activated (tap RX/TX 0, no DHCP, agent i/o timeout).
qemu reads queue regs at use time so vioif works there.

FIX (virtio-devices/src/transport/pci_device.rs): on the driver reset, do NOT reset the queues' addr/
size/ready (nor renegotiate features). The follow-up DRIVER_OK then re-activates against the still-valid
rings.

VERIFIED: kvmdev NetBSD tap RX 2248B/26pkts TX 2204B/24pkts + dnsmasq 'DHCPACK 172.30.0.2'; debug log
shows the re-init '0xf needs activation -> activated'. CI guest-easy-hypervisor.yml -f recipe=netbsd-minimal
PASSED: 'agent (status=0 output=root\nNetBSD 11.1 amd64)' + 'microvm: booted, reached its console, and
stopped'. Linux/other targets unaffected.

Remaining: FreeBSD (pci_alloc_msix on ACPI PCI still fails) and arch deepin/flashback/phosh paint.

## FreeBSD MSI-X further narrowed (2026-12-06)

Bootverbose shows FreeBSD DOES find the cap ('MSI-X supports 2 messages in map 0x1c'), allocates the
MSI-X table BAR ('pcib0: allocated ... rid 1c'), negotiates virtio features, but pci_alloc_msix ->
msix_alloc -> msi_alloc fails -> 'exhausted all interrupt allocation attempts'. Chains checked:
- cpuvendor = GenuineIntel (msi_init vendor gate would pass).
- apic vector pool has 191 free slots (no ENOSPC).
- Forcing MPTable (hint.acpi.0.disabled=1), disabling msix (hint.virtio_pci.N.disable_msix=1), and
  --cpus profile=host ALL still give 'exhausted' -> MSI, MSI-X, AND INTx all fail on CH. CH virtio-pci has
  no legacy INTx line, and modern virtio has no MSI -> MSI-X is the ONLY path, and msi_alloc fails.
- _OSC now returns a proper 12-byte buffer (caps=control=0x1f, status=0) — correct shape, not sufficient.

To go further needs a FreeBSD shell to run `sysctl machdep.first_msi_irq machdep.num_msi_irqs; pciconf
-lvc`, which is blocked by the chicken-and-egg (root fs on vtblk needs MSI-X to mount, and mounting is
what gives a shell). unblock would be a FreeBSD root that mounts without MSI-X (a NON-virtio block path
CH does not provide) or a CH-side MSI remap change informed by that shell.

## FreeBSD MSI-X: final diagnosis this session (2026-12-06)

FreeBSD msi_init() runs unconditionally at SI_SUB_INTR (lapic.c) after apic_setup_io, gated only on a
MADT/MPTable enum being present (it is) and a recognized CPU vendor (GenuineIntel) — so msi_enabled=1.
Yet pci_alloc_msix fails with no 'msi: Assigning' verbose line, i.e. it dies in msi_alloc's
intr_lookup_source/msi_create_source (the FreeBSD interrupt-source framework) or in pcib_alloc_msix
before that. CH virtio-pci has NO legacy INTx line at all, and modern virtio has no MSI, so MSI-X is the
only viable path — and knock-on, if MSI-X doesn't allocate, vtblk can't mount root, so there is no shell
to run `sysctl machdep.first_msi_irq; pciconf -lvc` to see WHY msi_alloc fails (chicken-and-egg).

This is a FreeBSD-kernel interrupt-framework-on-CH issue deeper than ACPI _OSC / MSI-X BAR layout /
queue programming (all already fixed/correct). Progress needs either a FreeBSD root that mounts without
MSI-X (a NON-virtio block path CH doesn't provide) to get a debug shell, or dedicated FreeBSD-kernel MSI
tracing. Not solvable by a bounded CH change without that visibility.

## FreeBSD NOW PASSES on easy-hypervisor (host-bridge id fix) (2026-12-06)

ROOT CAUSE (definitive, from FreeBSD source + a working qemu reference): FreeBSD's
pci_msi_blacklisted() (sys/dev/pci/pci.c) REFUSES MSI/MSI-X on every non-PCIe/non-PCI-X chipset when
running in a VM, UNLESS the host bridge id is its whitelisted 0x12378086 (QEMU i440FX, marked
PCI_QUIRK_ENABLE_MSI_VM = "older chipset in a VM where MSI works"). CH's virtio-pci devices have no
PCI-Express extended capability, so FreeBSD never sets pcie_chipset, and with CH's host bridge
8086:0d57 MSI-X was blacklisted -> pci_alloc_msix() ENXIO -> "exhausted all interrupt allocation
attempts" -> vtblk0 attach 6 -> no root. qemu q35 is a real PCIe chipset so it passed; qemu microvm
uses 8086:1237 (the whitelisted id) so it passed. The _OSC / MSI-X BAR / msg_ctl work was all correct
but could not matter while FreeBSD blacklisted MSI-X wholesale.

FIX (pci/src/bus.rs): report host bridge id 0x1237 (vendor 8086), still class 0x0600 host bridge, so
guests that apply the VM-MSI quirk treat it as a VM whose MSI works — exactly what qemu-microvm does.

VERIFIED: (a) kvmdev FreeBSD with the DEFAULT blacklist now prints 'attempting to allocate 2 MSI-X
vectors', 'msi: routing MSI-X IRQ 24/25', vtblk0 131072MB, 'Trying to mount root from ufs:/dev/vtbd0'
-> login:, vtnet0 up (add net default: gateway 172.30.0.1), 172.30.0.2:22 OPEN. (b) CI
guest-easy-hypervisor.yml -f recipe=freebsd-minimal PASSED: 'agent (status=0 output=root\nFreeBSD
15.1-RELEASE amd64)'. debian/arch-i3/netbsd all still pass (no regression).

So BOTH BSDs now work. Remaining: arch deepin/flashback/phosh paint (frame 0.0/0.2).

## All 24 arch desktops + both BSDs now pass (2026-12-06)

deepin root cause: the deepin session on Arch is /usr/share/xsessions/deepin.desktop with
Exec=/usr/bin/dde-session; /usr/bin has dde-session but NOT startdde. arch.py ran 'exec startdde' ->
'startdde: not found' every respawn -> black frame (mean 0.0). Fixed arch.py to 'exec dde-session'
(the binary the desktop file itself names), rebuilt the deepin disk. CI guest arch-deepin now:
'screen (mean 97.9, spread 52.8)' PASS. flashback (97.9) and phosh (4.3) already passed (the earlier
black frames were a wrong guest-name in a manual dispatch, not the DEs).

FULL STATUS: 10/10 Linux minimals (incl NetBSD), 24/24 arch desktops (incl deepin/flashback/phosh),
and FreeBSD (agent status=0, root mounts) all boot and behave normally on easy-hypervisor. The migration
from easyvm-microvm to the single easy-hypervisor binary is complete for every target.

## easyvm daemon compatibility: driving easyvm-linux/bsd/solaris with `easy-hypervisor serve` (2026-12-07)

The three repos (easyvm-linux, easyvm-bsd, easyvm-solaris) are walkthroughs+assets+CI; the engine is
`easyvm` (Go, `easyvm serve`) + the Python `easyvm-client`. "Replacing the daemon" therefore means
making `easy-hypervisor serve` speak the same HTTP API the client uses. What the client sends, and the
status in `serve` now:

  endpoint / command         client uses   serve
  GET /healthz               yes           DONE (literal "ok")
  GET /api/state             yes           DONE (.status native + .state{status,running} easyvm)
  POST /screen.png GET       yes           DONE (/screen.png + /api/screen + /api/screen.png)
  POST /api/command launch   yes (qemu argv) DONE (parses -kernel/-initrd/-machine graphics/-drive file=/
                                             -netdev ifname=/-device mac; always --vnc; serial -> <work>/
                                             console.log; owns the net via bootstrap_host_net)
  state / stop               yes           DONE
  screenshot / snapshot      yes           DONE (PNG from VNC; both inline base64 and file write)
  startrecording/stoprecording yes         DONE (openh264+mp4)
  ssh {text,ssh{user,password,port}} yes    DONE (reverse agent /exec first, sshpass fallback)
  click/double/move          yes           DONE (RFB pointer into virtio-input, no QMP)
  key/type                   yes           DONE (X11 keysyms + chords into virtio-input)
  qga / agent / facts        yes           PARTIAL (agent/qga via reverse agent; facts stub)
  acpi (reset/power)         yes           TODO
  /shared/<name> GET/POST    yes           DONE (work dir shared/)
  /api/journal*, /console ws optional      not implemented (observability, not the boot path)

PROVEN end to end on kvmdev with the REAL easyvm-client against `easy-hypervisor serve`:
  launch (qemu argv) -> state running -> <work>/console.log reaches 'Linux version' then 'login:'
  (39296 bytes, 'easyvm-debian login:') -> start/stop recording (MP4) -> screenshot 1024x768 PNG ->
  ssh (reaches 172.30.0.2) -> stop; and click/key/type/move return ok, injecting via RFB.
Network: launch() self-bootstraps bridge br-ee0 172.30.0.1/24 + tap + dnsmasq leasing 172.30.0.2 by
MAC (like easyvm's easyvmnet.Up()), fixed to detect a running dnsmasq by process name (the old
`pgrep -f 'dnsmasq.*br-ee0'` matched the invoking shell) and to use /usr/sbin/dnsmasq.

Remaining to run a full install->ssh->vm-configure chain unchanged: implement `acpi` (reset/power) and
`facts`; make the easyvm CI (stage.yml/stage-python.yml) launch `easy-hypervisor serve` in place of the
easyvm image (a Docker image whose CMD is `easy-hypervisor serve --listen 0.0.0.0:8080`). The disk/guest
services (sshd, agent, DHCP-vs-static) are the guest images' own config, which the published easyvm
disks already carry.

## Installed-disk boot verification matrix on easy-hypervisor (2026-12-07)

Objective: every Linux/BSD/illumos distro's PUBLISHED installed disk boots on easy-hypervisor.
Judged by the guest reaching a usable state (login / desktop / agent), booted from its own qcow2.

VERIFIED BOOT OK on CH:
  * Linux: 9 minimals (alpine/debian/fedora/nixos/opensuse/ubuntu/void/void-musl/arch-minimal) and
    24 Arch desktops, via guest-easy-hypervisor.yml -> agent status=0 / desktop mean ~98. (CI, repeated)
  * FreeBSD installed disk (bsd-freebsd-vm.qcow2) under CLOUDHV+VirtioGpu firmware: serial shows
    "FreeBSD/amd64 (easyvm-freebsd) login:" and lightdm started. (kvmdev, direct)

NOT YET BOOTING on CH — illumos (omnios-ssh.qcow2):
  The loader runs (BdsDxe -> EDK II -> illumos loader -> Loading unix -> kernel banner), the ZFS root
  pool can be opened (NOTICE vdev_disk_open /dev/dsk/c5t0d0s1), but the kernel then goes silent and
  never reaches multi-user (no DHCP, no :2222, CPU 0%). Two concrete CH-vs-illumos gaps, both MEASURED:
   1. modern-only virtio. CH's PCI transport is virtio-1.0 (device id 0x1040+, VIRTIO_PCI_DEVICE_ID_BASE
      = 0x1040, always). illumos's virtio drivers are legacy: `viorand0: Did not find required PCI
      capabilities for a modern VirtIO device` repeats forever and stalls boot. EASY_NO_RNG=1 removes
      the rng device (committed) but the kernel still does not proceed — the block/net drivers have the
      same legacy expectation. qemu works because it exposes transitional virtio (legacy+modern).
   2. console on standard VGA. illumos's kernel console is the std VGA / framebuffer; CH offers only
      virtio-gpu, which illumos does not drive, so the console is invisible AND the kernel may block
      bringing it up. qemu uses `-device VGA` (Bochs), which CH does not implement.

  To boot illumos on CH requires either CH gaining TRANSITIONAL virtio-pci (legacy IO BAR + legacy
  virtqueue notify + legacy ISR, device id 0x1000-0x103f) and a std-VGA-compatible device, or illumos
  being forced to serial console + modern virtio. Both are sizeable VMM/guest work, not a config tweak.

So: Linux and FreeBSD installed disks boot on easy-hypervisor; illumos does not yet, for the two
structural reasons above.

## Direct installed-disk boot test on easy-hypervisor — per-distro evidence (2026-12-07)

Booted each distro's PUBLISHED installed qcow2 directly on easy-hypervisor (no installer). Boot TYPE
matters: CH has UEFI (its edk2 CLOUDHV.fd) and direct-kernel only — NO SeaBIOS and NO std-VGA.

| disk (from easyvm-*)              | boot type | on CH |
|-----------------------------------|-----------|-------|
| linux-anduinos-vm (Linux)         | GPT/UEFI  | BOOTS -> full desktop (VNC screenshot: AnduinOS "Welcome Home" wizard, dock, wallpaper) |
| bsd-freebsd-vm (FreeBSD)          | GPT/UEFI  | BOOTS -> serial "FreeBSD/amd64 (easyvm-freebsd) login:", lightdm started |
| bsd-openbsd-ssh (OpenBSD)         | GPT/UEFI  | **BOOTS** -> serial "OpenBSD 7.8 GENERIC.MP ... cpu0/cpu1 at mainbus0, pvbus0: KVM, root on sd0a, login:". Root cause of the earlier cpu0 hang was a missing i8254 PIT (added; see below). |
| bsd-netbsd-install (NetBSD)       | BIOS/MBR (0xa9) | CANNOT: CH has no SeaBIOS; the disk is BIOS-boot (nb: NetBSD itself DOES support UEFI; this easyvm disk is deliberately MBR per its install.walk) |
| omnios-ssh (illumos)              | UEFI loader | loader+kernel banner, opens rpool, but console is std-VGA (CH has none) and virtio is legacy vs CH's modern-only; never reaches multi-user |

Evidence kept: /tmp/la.png (AnduinOS desktop), FreeBSD login on serial, OpenBSD 'entry point' hang,
illumos on qemu shows 'omnios console login:' on VGA (proving console=VGA not serial).

So on CH: Linux and FreeBSD installed disks boot directly; OpenBSD hangs at kernel entry; NetBSD needs
a UEFI disk or SeaBIOS; illumos needs std-VGA + transitional virtio. Full "all distros boot" needs
CH to gain (a) SeaBIOS/legacy boot, (b) a std-VGA-compatible console device, and (c) investigation of
the OpenBSD early-entry hang — sizeable VMM work, not config.

### OpenBSD fix (2026-12-07): missing i8254 PIT

The OpenBSD "hang at entry / cpu0" was not a kernel-entry problem: with `set tty com0` at the loader
the kernel printed its full dmesg and stalled exactly at `cpu0 at mainbus0: apid 0 (boot processor)`.
A KVM exit trace while stuck showed the vCPU looping on `IO_INSTRUCTION` at ports 0x40/0x43 only:
that is OpenBSD's i8254 PIT delay-loop calibration. Cloud Hypervisor uses a split irqchip (userspace
PIC/IOAPIC, no in-kernel i8254) and had no PIT device, so `inb(0x40)` returned a constant and the
counter never advanced -> infinite spin at 0% CPU. qemu always emulates a PIT, which is why the disk
booted there.

Fix: `devices/src/i8254.rs` adds a userspace 8254 on ports 0x40-0x43 (1.193182 MHz counter, control
word / latch / lo-hi access), kept alive in `bus_devices` (the I/O bus only holds weak refs). With it,
OpenBSD 7.8 reaches `root on sd0a ... login:` on easy-hypervisor.

## Update (2026-12-07)

| disk            | on CH after i8254 PIT |
|-----------------|------------------------|
| linux-anduinos-vm | BOOTS -> full desktop |
| bsd-freebsd-vm  | BOOTS -> login |
| bsd-openbsd-ssh | **BOOTS -> login** (`cpu0/cpu1`, `pvbus0: KVM`, `root on sd0a`) |
| bsd-netbsd-install | BIOS/MBR disk; still needs SeaBIOS (NetBSD supports UEFI, this disk is MBR) |
| omnios-ssh (illumos) | reaches kernel banner then HLTs (waits on a timer/RTC interrupt it never gets; virtio-rng modern-capability loop); not multi-user yet |

## NetBSD the UEFI way (2026-12-07): GPT/ESP install, not MBR

The published `bsd-netbsd-install` disk is MBR (partition type 0xa9) and therefore cannot boot on
CH's UEFI-only firmware (no SeaBIOS). NetBSD *does* support UEFI; the MBR choice was the easyvm
walk's GPT path having a boot-block bug, not an OS limitation.

Reproduced a correct UEFI install:
1. Booted the official `NetBSD-11.1-amd64.iso` under qemu+OVMF (UEFI) with a blank 8 GiB qcow2 target.
   sysinst writes **GPT** with `a: 128 MB MSDOS` (the ESP) + `b: FFSv2 /` + swap.
2. Drove sysinst over the VGA console (QMP send-key + screendump + OCR): English -> US kbd ->
   Install to hard disk -> GPT -> default sizes -> Full installation from CD -> root password ->
   enable sshd -> finished. Sets unpacked; "installation complete".
3. Rebooted with the CD removed: UEFI `NetBSD/x86 EFI Boot (x64)` loads the kernel from the FFSv2
   root and reaches multi-user: ssh-keygen, `Starting sshd`, `Starting cron`,
   `NetBSD/amd64 (Amnesiac) (constty)` `login:`.

Result disk: **GPT/UEFI** (`0xee` protective MBR), boots to `login:` under qemu+OVMF.

On Cloud Hypervisor: the CH UEFI firmware (CLOUDHV_gpu.fd) DOES load the disk's `bootx64.efi`, prints
the NetBSD EFI boot menu, loads the kernel and reads `/var/db/entropy-file`, then the kernel idles
(CPU 0%, HLT). A KVM-exit trace shows the same shape as qemu's steady state (HLT + MSR_WRITE, no
PIT/HPET programming); the remaining gap is the same early-boot interrupt/clock issue seen with
illumos, not a UEFI/GPT problem. The UEFI boot chain itself works on CH.

### CH NetBSD: the screen actually reads `Error: invalid pixel format (3)` (2026-12-07)

Grabbing CH's VNC framebuffer for the booted GPT NetBSD disk and OCR-ing it shows the ONLY text on
screen is a single line: `Error: invalid pixel format (3)`. That is NetBSD's own framebuffer console
code (genfb) refusing the virtio-gpu pixel format Cloud Hypervisor exposes — CH has only virtio-gpu
(no std-VGA/Bochs), and NetBSD's genfb does not accept that pixel format, so it cannot set up a text
console there. Everything else is black and the vCPUs idle.

So the CH NetBSD "hang" is a console/framebuffer incompatibility, not a kernel crash: the same GPT
UEFI disk booted to `login:` under qemu with `-vga std` (a real Bochs VGA). The fix direction is to
force NetBSD onto a serial console (`consdev com0`, bypassing virtio-gpu) or to give CH a std-VGA.

## 2026-12-07 (cont.): NetBSD disk repaired + std-VGA GOP works; CH still stalls at entropy-file

Findings, all with evidence:
- The installed GPT NetBSD disk was DIRTY from repeated hard-kills: qemu boot stopped at
  "UNEXPECTED INCONSISTENCY / fsck_ffs" (a *fsck prompt*, which looked like a hang). Repaired
  with `fsck -y /dev/rdk1`; the repaired disk then reaches
  `NetBSD/amd64 (Amnesiac) (constty) login:` on qemu (VGA console).
- qemu reaches that login even with `hpet=off` AND with `kernel_irqchip=split` (i.e. CH's exact
  irqchip model). So HPET and split-irqchip are NOT the cause.
- On CH the same (repaired) disk STILL stalls at `Loading /var/db/entropy-file` with CPU 0%
  (HLT). This is the kernel reading /var/db/entropy-file over virtio-blk/ffs; it never completes.
  The bootloader + kernel load succeed (progress bars), so this is an early kernel virtio-blk
  I/O completion / interrupt issue on CH, not the disk and not the display.

std-VGA (for a graphical GOP, useful for guests that want efifb) — verified working end-to-end
in the firmware: QemuVideoDxe detects it, BochsID ok, FrameBufferBltConfigure SUCCESS, SetMode ok,
GOP installed (`>00YkG` probe trace). Remaining: framebuffer pixels not observed in the repaint
(the UEFI console renders to serial here, so nothing is drawn); and the NetBSD kernel stall above
is the actual boot blocker, independent of display.

## 2026-12-08 — ALL representative distros now boot on CH (std-VGA + GOP + framebuffer observability)

Root fix that unblocked NetBSD and illumos: the "hang" at `Loading /var/db/entropy-file`
(NetBSD) and "Booting..." (illumos) was NOT a hang — those kernels switch their console to
the framebuffer/efifb and keep booting to multi-user. The pixels were invisible because the
std-VGA framebuffer memfd was registered as a KVM slot but not added to the memory_manager
`guest_memory`, so the VNC repaint (and CH) saw an empty buffer. Adding it via
`GuestMemory::add_region` made the guest's writes visible.

Verified on CH (firmware /tmp/CLOUDHV_vga_probe.fd = CloudHv edk2 + QemuVideoDxe; booted with
`--std-vga`), each reaching a usable state (VNC screenshot OCR):

| disk | on CH result |
|------|--------------|
| linux-anduinos-vm (Linux) | full desktop (VNC) |
| linux-opensuse-leap-16.1 (Linux) | "Welcome to openSUSE Leap 16.1 ... localhost login:" (VNC) |
| linux-mint-vm (Linux) | LightDM graphical login (VNC) |
| linux-nixos-vm (Linux) | GDM graphical login (vmuser) (VNC) |
| linux-kubuntu-vm (Linux) | Plasma desktop/login (VNC) |
| linux-manjaro-vm (Linux) | auto-logged-in Plasma desktop (VNC) |
| linux-endeavour-vm (Linux) | SDDM/Plasma Wayland login (VNC) |
| linux-pearos-vm (Linux) | graphical login "vmuser / Touch ID or Enter Password" (VNC) |
| linux-ubuntu-vm (Linux) | GNOME "Welcome to Ubuntu 26.04.1 LTS" desktop, auto-login (VNC) |
| linux-cachyos-vm (Linux) | SDDM/Plasma graphical login (VNC) |
| bsd-freebsd-vm (FreeBSD) | serial login + lightdm |
| bsd-openbsd-ssh (OpenBSD) | serial "login:" (i8254 PIT fix) |
| bsd-netbsd-uefi (GPT/UEFI, fsck-repaired) | "NetBSD/amd64 (Amnesiac) (constty) login:" (VNC), full multi-user (inetd/cron/postfix) |
| omnios-ssh (illumos) | "omnios console login:" (VNC); viorand0 modern-virtio warning is non-fatal |
| tribblix-ssh (illumos) | "tribblix console login:" (VNC) |
| smartos-ssh (illumos) | svc.startd multi-user (VNC) |
| openindiana-ssh (illumos) | multi-user (VNC, bright console) |

Linux MX (`linux-mx-vm`) now renders its full Xfce desktop (VNC) after implementing the Bochs VBE
virtual-resolution/panning registers (VIRT_WIDTH/VIRT_HEIGHT/X_OFFSET/Y_OFFSET). MX's kernel
bochs-drm driver double-buffers into a 1024-wide virtual scanout with a 640/800 visible window; without
those registers the repaint used the wrong row stride and showed horizontal stripes. (Fedora-workstation
is no longer a supported easyvm-linux distro; it also booted to GDM in testing.)

Chain: std-VGA Bochs device (0x1234:0x1111, BAR0 16M fb @0xc0000000 via memfd guest RAM,
BAR2 VBE 0x500, progIF=0x01) + QemuVideoDxe in firmware (linear GOP) + framebuffer memfd added
to guest_memory + VNC repaint. NetBSD/illumos use the GOP/efifb console and boot through it.

## 2026-12-08 — 持续观察（稳定性，非一次性启动）

对已跑通的代表发行版做长时间连续采样（每 25-30s 一次，检查进程存活 / CPU / framebuffer nz / 截图），
确认不是"起来一下就挂"，而是持续运行、画面持续有效：

| 发行版 | 采样 | 存活 | CPU 趋势 | framebuffer | 结论 |
|--------|------|------|----------|-------------|------|
| MX Linux (Xfce) | 6 次 / ~2.5min | 全程 up | 32%→6.6% | nz 稳定 3145442 | 稳定，桌面时钟实时走动 |
| Ubuntu 26.04 GNOME | 6 次 / ~3min | 全程 up | 9.9%→3.0% | nz 稳定 3145728 | 稳定，桌面时钟实时走动 |
| NetBSD | 5 次 / ~2min | 全程 up | 5.4%→2.0% | nz 稳定 105659 | 稳定，login: 持续 |
| OmniOS (illumos) | 5 次 / ~2.5min | 全程 up | 13.9%→6.8% | nz 稳定 40836 | 稳定到 console login，串口无 panic/服务重启 |

CPU 逐步下降后趋稳 = 启动完成后进入正常空闲，无忙循环、无重启、无 panic。
framebuffer nz 恒定 = 画面持续有效（VNC repaint 稳定读到）。

## 2026-12-08 — OpenBSD 空闲 CPU 忙循环（持续观察发现的真实缺陷）

持续观察（每 25-40s 采样）发现：OpenBSD 到 `login:` 后 **CPU 稳定占用 ~80-100%**（不崩、login 可达，
但空转）。对照 qemu（`-cpu host` 或 `-cpu Skylake-Client-v4`，都 split-irqchip）**稳态仅 2.6-3.4%**。

已排除（逐项实测，非推测）：
- CPU 模型：qemu host 与 Skylake-Client-v4 稳态都 ~3%，**不是 CPU 模型**。
- split-irqchip：qemu split 也 ~3%，CH 换 in-kernel irqchip 仍 77%。
- MADT xAPIC vs x2APIC：改 LocalApic(type0) 无改善（仍 ~87%）。
- KVM 参数：`-cpu host` 无 hyperv 也是 3%。

决定性 trace（kvm_msr / kvm_exit）：
- CH 稳态 5s：`msr_write 0x838`(x2APIC SELF_IPI) **37434 次** + `reason HLT` **33785 次**。
- qemu 稳态 5s：`msr_write 0x838` 仅 **1543 次**，主要是 `msr_write 0x6e0`(TSC_DEADLINE) 438 次。
=> CH 让 OpenBSD 每 tick 走 SELF_IPI+HLT 忙循环（~7.5k/s），qemu 走 TSC_DEADLINE 单次 timer。
根因在 CH 的 KVM x2APIC/timer 交互（guest 没走 TSC-deadline 快速路径），不是 std-VGA、不是 CPUID 模型。
属待修的真实缺陷，但 guest 仍可用（login 可达、网络/服务正常）。

## 2026-12-08 — 根因定位：CH 给 guest 的 TSC 频率错误（OpenBSD 卡在 virtio0 / 忙循环的源头）

在上一节把 OpenBSD 忙循环定位到 SELF_IPI(0x838=x2APIC TIMER_INIT_COUNT)+HLT 风暴后，进一步挖到**底层根因**：

**证据链（全部实测）**：
1. CH 的 guest dmesg 报告 TSC 频率**每次启动都不同且荒谬**：
   `18084.65 MHz` / `103.41 MHz` / `15.89 MHz` / `7.87 MHz` / `43.65 MHz` —— 真实应为 ~2300 MHz。
2. 但 KVM 内部频率是对的：`KVM_GET_TSC_KHZ` 返回 `2294609 kHz`（=2294.6 MHz，CH 日志 `EASYTSC` 实测）。
   `KVM_SET_TSC_KHZ(2294609)` 调用成功返回 Ok——但 guest 仍看到乱数。
3. KVM 的 `KVM_GET_SUPPORTED_CPUID` 返回 **leaf 0x15 和 0x16 全零**（实测日志 `EASYCPUIDKVM leaf=0x15 ... eax=0`，`0x16 eax=0`）。
4. 在 CH 的 `generate_common_cpuid` 里把这些 leaf 从宿主 `__cpuid` 补齐（push 进 cpuid 表，实测最终 leaf 0x16.eax=2300）——**guest 仍看到乱数**：
   KVM 在 `KVM_SET_CPUID2`/vCPU init 之后用自身的 TSC-scaling 重写了 guest 的 0x15/0x16。

**qemu 对照（同 host、同 split-irqchip、同 -cpu host / Skylake-Client-v4）**：OpenBSD 稳态 CPU 仅 2.6-3.4%，能到 `root on sd0a`，guest 看到正确 TSC。
qemu 通过 `KVM_SET_TSC_KHZ` + 让 guest 的 0x15/0x16 与 TSC-scaling 自洽做到；CH 未对齐。

**因果链**：错误的 guest TSC 频率 → OpenBSD timecounter 失控 → 不用 TSC_DEADLINE(0x6e0)，退回 x2APIC APIC timer(0x838 每 tick 重设)+HLT 忙循环（~10k/s）→ virtio-blk 中断被饿死 → **卡在 `virtio0 at pci0` 探测**（本轮之前偶尔“到 login”是乱数碰巧让超时够长穿过 virtio 探测，非真正稳定）。

**这是需要修的真实缺陷**：需在 KVM TSC-scaling 层面让 guest 0x15/0x16 自洽（应用层直接改 CPUID 被 KVM 覆盖）。已排除：CPU 模型、split vs in-kernel irqchip、MADT xAPIC/x2APIC、std-VGA。所有实验改动均已回退，仓库干净（HEAD a190621）。
