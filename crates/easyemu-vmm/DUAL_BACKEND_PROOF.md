# Dual-backend proof for `virtio_ring.rs`

These harnesses compile and run the **unmodified** `crates/easyemu-vmm/src/virtio_ring.rs`
against a non-`vm-memory` backend, proving the split-queue code is backend-neutral.

## What is proven

1. **no_std build** (`nostd_ring/`): the real `virtio_ring.rs`, `#[path]`-included into a
   `#![no_std]` crate (`x86_64-unknown-none`), compiles clean. Its only dependency is a
   `GuestMem` trait of the same shape as `hv::GuestMem` (read/write + size + host_slice
   defaults + read_obj/write_obj defaults) and a mock byte-array guest memory — exactly the
   surface `EasyosGuestMem` provides. No `std`, no `vm-memory`, no mmap.

2. **runtime correctness** (`ringrun/`): the same real `virtio_ring.rs` drains a 2-descriptor
   chain (u16 addresses, NEXT→1) against a `ByteMem` (an `UnsafeCell<Vec<u8>>`, i.e. a plain
   region like easyos), advances `used.idx` to 1, and `read_desc`/`write_desc` work. Output:
   `serviced=1 chains=1 descs=2 used_idx=1 rd_len=8 wb=[170,170,170,170]` → `RING-RUNTIME-OK`.

## Why it matters

The easyos backend cannot implement `vm_memory::GuestMemory` (that crate is std-heavy), so it
implements our own `hv::GuestMem` over a mapped region. Because the ring (and the device
models blk/net/gpu/input/balloon) are generic over `M: GuestMem` — a static type parameter,
never `dyn` — the *same source* builds for KVM (`GuestMemoryMmap`) and easyos (`EasyosGuestMem`).

## Reproduce

    # no_std compile
    cd nostd_ring
    rustc --edition 2021 --target x86_64-unknown-none -C panic=abort -C opt-level=2 \
      -C code-model=large --crate-type=rlib --crate-name nostd_ring -o libnostd_ring.rlib src/lib.rs

    # runtime
    cd ringrun
    rustc --edition 2021 -O main.rs -o ringrun && ./ringrun   # prints RING-RUNTIME-OK

(`src/virtio_ring.rs` and `virtio_ring.rs` are verbatim copies of the crate file at the time of
writing; re-copy after editing the crate to re-check.)
