# Running three OSes (Linux / FreeBSD / NetBSD) on the flat-KVM backend

This documents the **verified** procedure for booting all three guests to userspace with the
`easyos-server` flat-KVM backend (`easyrt::linux_kvm` over `/dev/kvm`), as an ordinary native Linux
process — no microkernel, no easyos VMM, no qemu.

## Prerequisites

- Linux host with `/dev/kvm` (nested virtualization OK).
- Rust toolchain + `x86_64-unknown-linux-gnu` target.
- Guest images (see layout below).

## Build

    # easyrt (linux-gnu, provides easyrt::linux_kvm)
    (cd easy-os-easyrt && cargo build --release --target x86_64-unknown-linux-gnu)

    # this crate with the real-sys feature
    (cd easy-hypervisor && cargo build -p easy-hypervisor-vmm --release \
        --no-default-features --features easyos-real-sys --target x86_64-unknown-linux-gnu)

    # link the freestanding server
    rustc --edition 2021 --target x86_64-unknown-linux-gnu \
        -C panic=abort -C opt-level=2 -C relocation-model=pic \
        -C link-arg=-nostartfiles -C link-arg=-nostdlib -C link-arg=-static \
        -L easy-os-easyrt/target/x86_64-unknown-linux-gnu/release/deps \
        -L easy-hypervisor/target/x86_64-unknown-linux-gnu/release/deps \
        --extern easy_hypervisor_vmm=easy-hypervisor/target/x86_64-unknown-linux-gnu/release/libeasy_hypervisor_vmm.rlib \
        --extern easyrt=easy-os-easyrt/target/x86_64-unknown-linux-gnu/release/libeasyrt.rlib \
        -o easyos-server-linux \
        crates/easy-hypervisor-vmm/easyos-server/src/main.rs

## Guest image layout

The server self-loads the guest from a `guest/` directory next to the working dir (route-B):

    guest/
      linux.bzImage      # Linux bzImage (PVH / linux boot protocol)
      linux.elf          # optional ELF form
      rootfs.img         # disk image handed to virtio-blk
      netbsd.elf         # NetBSD kernel
      bsd.elf            # FreeBSD kernel

For NetBSD the disk is the FFS root image; for FreeBSD the UFS root image; for Linux the ext4/init
rootfs. The build is a no-op re-link once both rlibs exist; only `src/main.rs` changes need a
re-link.

## Run

    mkdir -p /tmp/run/guest
    cp <linux.bzImage> <rootfs.img> /tmp/run/guest/    # Linux
    # or: cp <netbsd.elf> <netbsd-ffs.img as rootfs.img> /tmp/run/guest/   # NetBSD
    # or: cp <bsd.elf> <freebsd-ufs.img as rootfs.img> /tmp/run/guest/     # FreeBSD
    (cd /tmp/run && timeout 90 /path/to/easyos-server-linux 1>out.log 2>err.log)

`out.log` is clean guest serial (the server routes its own `[mk]`/`SYS_LOG` chatter to stderr/fd2).
`err.log` holds boot diagnostics as `K<tag> a b` lines.

## Expected serial output (verified)

Linux — init runs and forks a shell:

    === FULLSH-UP ===
    UID:0
    UNAME:Linux 7.0.0-48-generic
    ARITH:56
    FULLSH-DONE

NetBSD — mounts root, rc completes, single-user `#` prompt:

    === NETBSD-UP ===
    NB-SH:-r-xr-xr-x  1 root  wheel  250456 ... /bin/sh
    NB-ARITH:42
    === NETBSD-DONE ===
    #

FreeBSD — mounts root, rc completes, `#` prompt:

    === FREEBSD-UP ===
    FB-SH:-r-xr-xr-x  1 root wheel 170088 ... /bin/sh
    FB-UNAME:
    FB-ARITH:42
    === FREEBSD-DONE ===

All three reach **userspace** (`#` shell / `FULLSH-DONE`). These are the specific fixes this branch
carries to get there (all in `main.rs` + `easyrt::linux_kvm`):

- **16550 THRE interrupt** on COM1/G1 (GSI4): an interrupt-driven console (NetBSD `com0`, FreeBSD
  `uart0`, both 16-byte FIFO) filled one FIFO (16 bytes) then slept forever without a THR-empty
  interrupt. Fixed in the UART model (`IIR` reports `0x02`, THRE raised via `irq_line(GSI4)`).
- **`irq_line` honours the level arg**: an irqfd is edge-per-signal; writing the eventfd on a
  deassert re-pulsed the line (FreeBSD virtio `InterruptACK` storm). Deassert is now a no-op.
- **SIGALRM idle-wake ticker for any PVH BSD** (not just NetBSD): FreeBSD also parks in HLT inside
  `KVM_RUN`; without the ticker the run loop never regains control.
- **NetBSD**: 2nd IOAPIC model (ioapic2 @0xFED00000, version 0x20, 24 pins) + virtio-mmio @
  0xFEB00000 on GSI 24.

## Notes / limits

- Guest RAM is 254 MiB (region top holds EPT/scratch). Sufficient for all three to reach userspace.
- This is the **flat** shape. The microkernel shape (this server copied into `easyemu_vmm_rs` and
  driven via the easyos `SYS_VCPU_*` ABI) is a separate integration (see the tracking issues in
  easy-os-servers / easy-os-userland for the userland build wiring).
