# Single-event-loop / vCPU-direct-submit design for virtio-blk and virtio-net (WIP, branch feat/single-event-loop)

Goal: close the remaining same-load interleaved gaps vs QEMU (Skylake-Client-v4):
- blk single-vCPU 4K rand r qd8: ehyp ~91-95k vs QEMU ~97-102k (0.89-0.95x)
- net TX 64B: ehyp ~380-430k vs QEMU ~430-450k (0.84-1.15x, load-dependent)

Root cause (measured):
- iobench 4K qd8 keeps only ~2 requests in flight in Linux blk-mq; throughput is bound by the
  completion -> guest re-submit round trip. Today every IO pays: guest notify (ioeventfd) ->
  futex wake of the blk worker thread -> service_ring (reap + collect + push SQE) -> ring.submit()
  -> ... -> CQE -> poll wake -> reap -> direct irqfd write -> guest ISR -> next submit.
- net TX pays one ioeventfd wake of the net worker per driver kick (EVENT_IDX batches ~4 frames
  per kick); worker handle_notify is only ~0.8us/frame, the rest is wake/irqfd/ISR latency.

Proposed change (virtio-blk):
1. Extract the per-queue engine (IoUring, Ring, Inflight, chains, fd) into a shared
   `Arc<Mutex<Engine>>` stored in `virtio_blk_worker::Shared`.
2. vCPU path: `VirtioPciBlk`'s MMIO notify (no KICK ioeventfd) locks the engine, collects avail
   chains, pushes SQEs and calls `ring.submit()` (non-blocking), then returns to the guest.
   This removes the kick -> worker futex wake and the notify eventfd read from the round trip.
3. Worker thread: only waits on the completion eventfd (cq_fd) / wake / hold, reaps CQEs under
   the same mutex, posts used entries and writes the direct irqfd (EVENT_IDX used_event gated).
4. Races to handle: hold/quiesce (snapshot), device reset (geometry dirty), P5 blk child process
   path (must stay on the current model or get the same engine), packed ring cursors
   (parked_cursors), evio volumes table.
5. Fallback: keep the old worker-submit model behind `EASY_HYPERVISOR_BLK_WORKER_SUBMIT=1` until
   the new path passes the 21-OS boot regression.

Proposed change (virtio-net TX):
- Handle the TX notify on the vCPU exit path when the ring already has >= N pending frames (the
  driver's EVENT_IDX batch), writing the direct irqfd from there; keep the worker for RX/slirp
  and for small single-frame kicks. Interrupt throttle: keep the TX_IRQ_EVERY=4 cap added in
  5e1803e.

Status: branch created from 5e1803e; implementation not started. This needs a dedicated session
with full regression (21 OS images + same-load interleaved 5-round comparison).

## Implementation checklist (for the dedicated session)

Code (branch feat/single-event-loop):
1. `virtio_blk_worker.rs`: add `pub struct Engine { ring: io_uring::IoUring, q: Ring, inflight: Inflight,
   chains: Vec<(u16, Vec<Desc>)>, fd_buf: RawFd, fd_dir: Option<RawFd>, cq_fd: RawFd, cq_efd: Option<EventFd> }`
   and `pub engine: Mutex<Engine>` in `Shared`. Split `service_ring` into `reap_cqes(eng, mem)` and
   `submit_new(eng, mem, shared, evio)` (both take `&mut Engine`); keep the combined wrapper for
   the P5 child process path.
2. `BlkWorker::submit_from_vcpu(&self, mem: &WorkerMem)` (or `shared.engine.lock()` in
   `VirtioPciBlk::mmio_write_impl` Notify arm): lock, `submit_new`, `ring.submit()` (non-blocking),
   unlock. Do NOT register the KICK ioeventfd for queue q when `EASY_HYPERVISOR_BLK_WORKER_SUBMIT`
   is unset (`ioevent_specs` returns empty for that queue).
3. `worker_main`: only wait on `cq_fd`/wake/hold; on wake lock engine, `reap_cqes`, post used,
   write direct irqfd (EVENT_IDX `used_event` gated), then if avail pending and the vCPU did not
   submit (fallback mode) call `submit_new`+`submit`.
4. Keep the old model behind `EASY_HYPERVISOR_BLK_WORKER_SUBMIT=1` (ioeventfd + worker submit).
5. Races: `hold` (skip vCPU submit, let worker drain), reset (geom dirty resets engine ring
   cursors), P5 child (unchanged path), packed cursors (parked_cursors from engine.q), evio
   volumes (vols table already a Mutex inside Shared).

Tests:
- `cargo test -p easy-hypervisor-vmm --release --lib virtio_blk` (14 passed, 1 known failure
  `mq_reports_num_queues_and_mq_feature`).
- Boot the 21-OS regression (t_full_all.py) with both modes.
- Same-load interleaved 5 rounds: `python3 t_blk_same_load.py 5` (ehyp vs QEMU Skylake-Client-v4)
  — target blk 4K qd8 >= 1.0x, 64K qd8 stable >= 1.0x.
- net TX: `t_blk_same_load.py` NETBENCH column (or t_bench_median.py 3 native) — target >= 1.0x.
