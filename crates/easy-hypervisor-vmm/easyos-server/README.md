# easyos ring-3 VMM server (easyemu as the backend)

`src/main.rs` is the thin easyos-side server that links the `easyemu-vmm` library (built
`--no-default-features --features easyos-real-sys --target x86_64-unknown-none`) and drives it from
an easyos user program — the analogue of the thin `easyemu-cli` on the KVM side. It contains only
platform glue: entry (`_start`), a static bump allocator, `ExitCtx` over `SYS_VCPU_*`, and the
run loop. All guest-facing policy (CPUID/MSR) and exit dispatch live in the shared crate
(`easyemu_vmm::policy` / `easyemu_vmm::dispatch`), not here.

## Build (easyos userland flags)

    rustc --edition 2021 --target x86_64-unknown-none -C panic=abort \
      -C relocation-model=pic -C opt-level=2 -C debuginfo=0 \
      -C link-arg=-nostdlib -C link-arg=-static -C link-arg=-no-pie \
      -C link-arg=--image-base=0x8000000000 -C link-arg=--build-id=none \
      --extern easyemu_vmm=<.../target/x86_64-unknown-none/debug/libeasyemu_vmm.rlib> \
      --extern libeasyrt=<.../easy-os-userland/build/libeasyrt.rlib> \
      -o vmm_rs_elf src/main.rs
    ld -r -b binary -o vmm_rs_elf.o vmm_rs_elf   # embed into the kernel as the VMM image

Copy into the easy-os-servers repo as `easyemu_vmm_rs/src/main.rs` for the normal userland build;
the kernel embeds the resulting ELF in place of `vmm_rs`. Verified: passes the kernel's VMM checks
(`vmm mech=1 entered=1 hlt=1`, VM-entry + CPUID exit-dispatch loop).
