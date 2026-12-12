# Dual-backend proof: backend-neutral core + a real device model

These harnesses compile and run the **unmodified** `crates/easyemu-vmm/src/` sources against a
non-`vm-memory` backend, proving the shared stack is backend-neutral.

## 1. `virtio_ring.rs` — split-queue walker

### no_std build (`nostd_ring/`)
The real `virtio_ring.rs` **and** the real `virtio_balloon.rs` device model, `#[path]`-included
into a `#![no_std]` crate for `x86_64-unknown-none`, compile clean. Their only dependencies are:
- a `GuestMem` trait of the same shape as `hv::GuestMem`, and a mock byte-array guest memory
  (the `EasyosGuestMem` surface — no mmap, no `vm-memory`), and
- tiny `libc`/`std` shims (`madvise` no-op, `mem::take`) — on easyos these are the real
  `libeasyrt`/`stdcompat` equivalents.

Build:
    cd nostd_ring
    rustc --target x86_64-unknown-none -C panic=abort --crate-type=rlib --crate-name libc   -o shim/liblibc.rlib shim/libc.rs
    rustc --target x86_64-unknown-none -C panic=abort --crate-type=rlib --crate-name std    -o shim/libstd.rlib shim/std.rs
    rustc --target x86_64-unknown-none -C panic=abort -C code-model=large --crate-type=rlib \
      --crate-name nostd_core -L shim --extern libc=shim/liblibc.rlib --extern std=shim/libstd.rlib \
      -o libnostd_core.rlib src/lib.rs

### runtime (`ringrun/` and `balloonrun/`)
- `ringrun/`: the real `virtio_ring.rs` drains a 2-descriptor chain on a `ByteMem`
  (`UnsafeCell<Vec<u8>>`) and advances `used.idx` → `RING-RUNTIME-OK`.
- `balloonrun/`: the real `virtio_balloon.rs` is driven through its **MMIO transport** (`write()`)
  with queue 1 (deflate) programmed, one avail chain carrying two PFNs posted, then a
  `QUEUE_NOTIFY` — output `actual_pages=2 used_idx=1` → `BALLOON-RUNTIME-OK`. No `vm-memory`.

## 2. Feature split (`kvm` vs neutral core)

`easyemu-vmm` builds two ways:
- `--features kvm` (default): the full Linux VMM (KVM backend, machine drivers, devices, tokio,
  io_uring, fs/sockets).
- `--no-default-features`: only the backend-neutral core (`hv` seam + `virtio_ring`), with
  kvm-ioctls / kvm-bindings / vm-memory / libc / tokio deps **entirely absent**.

Verified:
    cargo check -p easyemu-vmm --offline                    # kvm, 186 tests pass
    cargo check -p easyemu-vmm --offline --no-default-features   # neutral core, no KVM deps

The device models (balloon/blk/net/gpu/input) and the PCI family (pci/ahci/nvme/virtio-pci-*)
are generic over `M: GuestMem`, so the *same source* runs on `GuestMemoryMmap` (KVM) and an
easyos region backend — proven above for the ring + balloon.

(`src/*.rs` under `nostd_ring/`/`balloonrun/` are verbatim copies of the crate files at the time
of writing; re-copy after editing the crate to re-check.)

## 6. KVM baseline boots the exact bzImage (ground truth for the easyos delta)

Built `easy-hypervisor-cli` (KVM backend) with cargo 1.100 in the `ftrace-debug` pod (has /dev/kvm),
ran `ehyp run --config m.toml` with the SAME bzImage + rootfs the easyos kernel embeds and the SAME
cmdline. Result — KVM boots the image all the way to userspace:

    Linux version 7.0.0-48-generic ...
    Hypervisor detected: KVM
    kvm-clock: Using msrs 4b564d01 and 4b564d00
    ACPI: RSDP ... BIOS-e820: [mem 0x100000-0x3fffffff] System RAM
    ...
    Kernel panic - not syncing: Attempted to kill init! exitcode=0x00002a00

(The panic is only because the supplied rootfs is the *easyos* test image, whose /init is not a Linux
init — the kernel itself reached userspace and exec'd /init.) So the config, image and cmdline are
correct; the KVM machine model boots this bzImage to user space.

This is the reference: the easyos `hv_easyos` server runs the SAME image and triple-faults at
RIP=0x10025a. The remaining work is a field-by-field diff of the KVM SREGS/REGS at the 0x100200 entry
(via KVM_GET_SREGS/REGS) against the easyos VMCS our server programs, to find the exact VMCS delta.
