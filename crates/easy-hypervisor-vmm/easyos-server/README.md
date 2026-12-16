# easyos ring-3 VMM server (easyemu as the backend)

`src/main.rs` is the thin easyos-side server that links the `easy-hypervisor-vmm` library and
drives it from an easyos user program — the analogue of the thin `easyemu-cli` on the KVM side. It
contains only platform glue: entry, a static bump allocator, `ExitCtx` over `SYS_VCPU_*`, the
flat virtio-mmio device models (blk + net over the shared `virtio_blk_dev` / `virtio_net_core`),
and the run loop. All guest-facing policy (CPUID/MSR) and exit dispatch live in the shared crate
(`easy_hypervisor_vmm::policy` / `easy_hypervisor_vmm::dispatch`), not here.

## Two run shapes for the same server

There are two ways this server runs, depending on which `easyrt` backend it links:

1. **base-linux / flat KVM (`x86_64-unknown-linux-gnu`)** — this branch's primary, verified shape.
   `easyrt::linux_kvm` implements the `SYS_VCPU_*` mechanism on top of real `/dev/kvm` ioctls
   (`VCPU_CREATE`→`KVM_CREATE_VM`/`KVM_CREATE_VCPU`, `VCPU_RUN`→`KVM_RUN`, `VCPU_VMWRITE/VMREAD`
   → the matching ioctls, MSR/IOAPIC/LAPIC helpers, irqfd/MSI delivery, a SIGALRM idle-wake
   ticker). The server runs as an ordinary native Linux process — no microkernel, no easyos VMM —
   and boots Linux / FreeBSD / NetBSD guests straight out of `/dev/kvm`. This is the shape the
   three-OS verification in `RUN-3OS.md` uses.

2. **Microkernel (`x86_64-unknown-none`)** — the historical shape, where the bare-metal easyos
   kernel exposes ring-0 VT-x and this server is copied into the easy-os-servers repo as
   `easyemu_vmm_rs/src/main.rs`. See "Copy into userland" below.

The guest-facing code is identical across both: only the `easyrt` backend (its `linux_kvm` module
vs the `int 0x80` microkernel ABI) differs, selected by the build target. All device models and
exit dispatch are shared.

## Build — base-linux / flat KVM (verified, this branch)

Prerequisites: a Rust toolchain, the `x86_64-unknown-linux-gnu` target, and access to `/dev/kvm`.

    # 1) easyrt (provides easyrt::linux_kvm) for linux-gnu
    (cd easy-os-easyrt && cargo build --release --target x86_64-unknown-linux-gnu)

    # 2) this crate, easyos-real-sys feature, linux-gnu
    (cd easy-hypervisor && cargo build -p easy-hypervisor-vmm --release \
        --no-default-features --features easyos-real-sys --target x86_64-unknown-linux-gnu)

    # 3) the server (freestanding, -nostdlib, static) against the two rlibs
    rustc --edition 2021 --target x86_64-unknown-linux-gnu \
        -C panic=abort -C opt-level=2 -C relocation-model=pic \
        -C link-arg=-nostartfiles -C link-arg=-nostdlib -C link-arg=-static \
        -L easy-os-easyrt/target/x86_64-unknown-linux-gnu/release/deps \
        -L easy-hypervisor/target/x86_64-unknown-linux-gnu/release/deps \
        --extern easy_hypervisor_vmm=easy-hypervisor/target/x86_64-unknown-linux-gnu/release/libeasy_hypervisor_vmm.rlib \
        --extern easyrt=easy-os-easyrt/target/x86_64-unknown-linux-gnu/release/libeasyrt.rlib \
        -o easyos-server-linux src/main.rs

Note: the crate is `easyrt` (sourced from `easy-os-easyrt`). Earlier revisions of this README said
`libeasyrt`; that repository was renamed and is now `easy-os-easyrt`, and the package/`extern name`
is `easyrt`. See `RUN-3OS.md` for the full three-OS run procedure and expected serial output.

## Build — microkernel (x86_64-unknown-none, historical shape)

    rustc --edition 2021 --target x86_64-unknown-none -C panic=abort \
      -C relocation-model=pic -C opt-level=2 -C debuginfo=0 \
      -C link-arg=-nostdlib -C link-arg=-static -C link-arg=-no-pie \
      -C link-arg=--image-base=0x8000000000 -C link-arg=--build-id=none \
      --extern easy_hypervisor_vmm=<.../target/x86_64-unknown-none/debug/libeasy_hypervisor_vmm.rlib> \
      --extern easyrt=<.../target/x86_64-unknown-none/release/libeasyrt.rlib> \
      -o vmm_rs_elf src/main.rs
    ld -r -b binary -o vmm_rs_elf.o vmm_rs_elf   # embed into the kernel as the VMM image

## Copy into userland (microkernel shape only)

Copy `src/main.rs` into the easy-os-servers repo as `easyemu_vmm_rs/src/main.rs` for the normal
userland build; the kernel embeds the resulting ELF in place of `vmm_rs`. This path needs an
external `easy_hypervisor_vmm` rlib built for `x86_64-unknown-none`, so the userland `build.sh`
currently skips `easyemu_vmm_rs` (see the tracking issue for wiring this into the userland build).
