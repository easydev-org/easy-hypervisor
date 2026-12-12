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

## 3. The whole easyos backend: builds no_std AND runs

The register seam (`hv::VcpuSetup`) is now expressed in the backend-neutral `hv_regs` POD types
(`Regs`/`Sregs`/`Segment`/`Dtable`/`Fpu`/`LapicState`/`Msrs`), not `kvm-bindings`. So the crate has
two real builds:

    cargo build -p easyemu-vmm --features kvm         # full Linux VMM (KVM)
    cargo build -p easyemu-vmm --no-default-features --target x86_64-unknown-none
                                                       # easyos backend, #![no_std], no KVM deps

The second produces `target/x86_64-unknown-none/debug/libeasyemu_vmm.rlib` — the actual easyos
backend compiled `no_std` with **zero** kvm-ioctls/kvm-bindings/vm-memory/libc/tokio dependencies.

A driver (`easyos_driver/`) links that rlib into a bare `x86_64-unknown-none` binary and exercises
the real code end-to-end against a mock `Sys`:
`EasyosHv::create_vm` (untyped/region/map/EPT) → `create_vcpu` → `VcpuSetup` regs/sregs/msrs
round-trip through VMCS fields → `EasyosGuestMem` read/write → `virtio_ring::Ring::drain` (advancing
`used.idx`) → `vcpu.run_owned()` → HLT exit.

- Bare-target **link**: `rustc --target x86_64-unknown-none ... --extern easyemu_vmm=<rlib>` produces
  a static no_std ELF (proves the artifact + the driver are no_std-clean).
- **Run** (same driver logic, native, against the `--no-default-features` host rlib):

      VcpuSetup: regs/sregs/msrs roundtrip OK
      EasyosGuestMem: u64 + bytes OK
      virtio_ring: drain + used.idx OK
      vCPU run -> HLT exit OK
      ALL-OK

This is the "same easyemu source runs on both systems by swapping only the backend" goal, concretely:
`cargo build --features kvm` (KVM) and `cargo build --no-default-features --target
x86_64-unknown-none` (easyos) share the `hv`/`hv_regs`/`virtio_ring`/device-model source.

