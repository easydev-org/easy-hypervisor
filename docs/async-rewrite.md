# Async rewrite (parallel to `main`)

This branch (`async-rewrite`) of `easydev-org/easy-hypervisor` starts from easy-hypervisor's standalone
source and incrementally adopts **OpenVMM's async architecture**. `main` keeps the Cloud Hypervisor
v56 fork; this branch is the "rewrite easy-hypervisor with the modern model" track.

## Why OpenVMM's model (verified from its source)

OpenVMM (microsoft/openvmm) drives the VMM as ordinary `async fn`s on its *own* runtime (`pal_async`,
built on `async-task`/`io_uring`/`epoll` — **not tokio**). The properties worth copying, each read
directly from the source:

1. **Device I/O is a `Future`.** `virt/src/io.rs`:
   `fn read_mmio(.., data: &mut [u8]) -> impl Future<Output = ()>` (same for `write_mmio`, `read_io`,
   `write_io`). A slow device returns `Pending`; the vCPU task keeps making progress.
2. **The per-VP loop is `async fn run_vp`.** `virt_kvm/src/arch/x86_64/mod.rs`:
   ```rust
   loop {
       self.inner.needs_yield.maybe_yield().await;   // cooperative yield
       match self.runner.run() {                      // KVM_RUN
           kvm::Exit::IoIn { port, data, .. } => dev.read_io(self.vpindex, port, data).await,
           kvm::Exit::MmioWrite { address, data } => dev.write_mmio(self.vpindex, address, data).await,
           ...
       }
   }
   ```
3. **Cooperative pause/stop.** `virt/src/generic.rs` `NeedsYield` (an `AtomicBool` + `poll_fn` that
   returns `Pending` once after a request), so pause/snapshot/stop flip a flag instead of killing a
   thread parked in `KVM_RUN`. A separate signal (`CANCEL_KVM_RUN`) covers the parked case.

## What we do here (easy-hypervisor-specific constraints)

- easy-hypervisor is a **single static binary with no async deps and no tokio**. Rather than pull tokio, we
  implement the same *shape* in `crates/easy-hypervisor-vmm/src/exec.rs` (`block_on`, ~100 lines, condvar-park)
  and `crates/easy-hypervisor-vmm/src/cpuio.rs` (`CpuIo` trait + `NeedsYield`).
- **KVM_RUN stays blocking** (it is an ioctl). Async's value here is the IO boundary and cooperative
  control, not merging vCPU threads — OpenVMM also runs one thread per VP.

## Phase 1 (this commit): the async interface is the real loop path

- Added `exec::block_on` (single-future executor, condvar park, cross-thread wake) and
  `cpuio::{CpuIo, DevicesCpuIo, NeedsYield, classify, service_exit}`.
- The BSP loop now:
  - calls `exec::block_on(self.vp_yield.maybe_yield())` at the top of each iteration, and
  - services every exit through `exec::block_on(cpuio::service_exit(&mut io, ex, &ctx))`
    where `DevicesCpuIo` wraps the existing synchronous `Devices::handle_exit`.
- `DevicesCpuIo` returns immediately-ready futures (it runs the same handler), so **behaviour is
  identical** — but the loop is now written the way the final async version will be.
- Tests: `exec` (immediate ready, yield-once, cross-thread wake) and `cpuio`
  (classify, `NeedsYield` edge semantics, `maybe_yield` under `block_on`). 161 lib tests pass.

## Progress (2026-12-24)

- BSP/AP loops are on `vp::run_vp_async_borrowed`; the reactor is fully event-driven (`tokio::select!`
  over the wake eventfd + io_uring completion fd + `defer::EventSignal` host-work/completion futures,
  no 1 ms fallback tick).
- `defer::EventSignal` is the reusable completion future; `virtio-blk`'s io_uring worker now signals it
  on every posted used batch and the reactor awaits it alongside its eventfds (`blk_any_signal`).
- `pause`/`snapshot` sleep-spins were replaced with `VmContext::pause_cv` condvar (20 ms shutdown check).

## Next phases

1. Extend the same completion-future await to virtio-net (TAP RX / slirp forwarder) and virtio-gpu.
2. Drive the remaining control paths through `vp_yield` if a non-condvar pause is ever needed.
3. Verify the boot matrix (Linux/BSD/illumos/Windows/macOS) after each step.
