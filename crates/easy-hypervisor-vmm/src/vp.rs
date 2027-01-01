//! The generic per-VP execution loop (`Processor::run_vp` in OpenVMM terms), written against the
//! hypervisor-neutral [`hv::Vcpu`] trait.
//!
//! This is the single place a vCPU is driven: `run()` → classify the neutral [`hv::Exit`] → hand an
//! I/O exit to the device boundary (the caller's `dispatch` closure) → stop on shutdown. Because it
//! only knows `hv::Vcpu`, the *same* loop runs a KVM vCPU today and would run any future VMX backend's
//! vCPU unchanged — the last piece needed for "swap the backend, keep the loop".
//!
//! Diagnostics that are genuinely backend-specific (RIP/CR3 dumps, per-MSR timers) stay in the KVM
//! driver, surfaced through [`hv::Vcpu::debug_snapshot`] and the caller's per-exit hook, rather than
//! leaking into this loop.

use crate::hv::{Exit, HvError, Vcpu};
use crate::ExitAction;

/// Why [`run_vp`] returned.
#[derive(Debug, PartialEq, Eq)]
pub enum VpExit {
    /// The guest shut down (triple fault / poweroff).
    Shutdown,
    /// A backend error ended the loop (the string is diagnostic).
    Failed,
}

/// Outcome of dispatching one exit via the caller's device boundary.
pub enum Dispatch {
    /// Keep running.
    Continue,
    /// Stop the whole VM (the loop returns [`VpExit::Shutdown`]).
    Stop,
}

/// Drive one vCPU to completion.
///
/// * `vcpu` — the backend vCPU.
/// * `on_exit` — called once per exit *before* dispatch, with the neutral exit; the caller uses it for
///   per-exit diagnostics and to capture things it must handle out-of-band (e.g. an MSR write it will
///   replay). It must not consume the exit (it borrows).
/// * `dispatch` — the device boundary: services I/O exits (typically `service_devices_neutral`).
/// Last sampled guest RIP/CR3 from the EINTR (`EHYP_RIP_SAMPLE`) path, read by the
/// `EHYP_DUMP_RIP` thread in machine_run to dump the code bytes around a stuck RIP.
pub static LAST_SAMPLE_RIP: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
pub static LAST_SAMPLE_CR3: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

pub fn run_vp<V, F, D>(vcpu: &mut V, mut on_exit: F, mut dispatch: D) -> VpExit
where
    V: Vcpu + ?Sized,
    F: FnMut(&Exit<'_>),
    D: FnMut(Exit<'_>) -> Dispatch,
{
    loop {
        let ex = match vcpu.run() {
            Ok(ex) => ex,
            Err(HvError::NotReady) => {
                // KVM returns -EAGAIN for an UNINITIALIZED vCPU only after kvm_vcpu_block() has
                // already waited for INIT/SIPI; qemu retries immediately without an artificial sleep.
                continue;
            }
            Err(HvError::Interrupted) => {
                // Signal-interrupted run (wake/pause/kick): re-enter immediately.
                continue;
            }
            Err(HvError::Unavailable(msg)) => {
                tracing::warn!(%msg, "run_vp: backend unavailable");
                return VpExit::Failed;
            }
            Err(HvError::Backend(msg)) => {
                tracing::warn!(%msg, "run_vp: backend error");
                return VpExit::Failed;
            }
        };
        // Per-exit observation (diagnostics, MSR capture) — does not consume the exit.
        on_exit(&ex);
        let should_stop = matches!(&ex, Exit::Shutdown);
        match dispatch(ex) {
            Dispatch::Stop => return VpExit::Shutdown,
            Dispatch::Continue => {}
        }
        if should_stop {
            return VpExit::Shutdown;
        }
    }
}

/// Convenience: translate an [`ExitAction`] into a [`Dispatch`].
pub fn dispatch_from_action(a: ExitAction) -> Dispatch {
    match a {
        ExitAction::Continue => Dispatch::Continue,
        ExitAction::Stop => Dispatch::Stop,
    }
}

/// Borrowed-exit variant of [`run_vp`] with a `before_run` hook (top of each iteration; returns
/// [`Dispatch::Stop`] to end the loop) and an `on_interrupt` hook (called when `run` was
/// signal-interrupted, before re-entering). Unlike [`run_vp_hooked`], it does NOT pass `&mut V` to the
/// callbacks: the exit stays borrowed from `vcpu` exactly like the classic loop, and the IO read data
/// is written straight into `kvm_run` by the device handler (no `commit_read` copy-back). This is the
/// form the BSP loop uses — it needs `before_run` (pause/snapshot/IRQ-drive/idle-timer publish) but no
/// per-exit vCPU access, so the borrowed path is both correct and zero-copy.
pub fn run_vp_with<V, B, I, F, D>(
    vcpu: &mut V,
    mut before_run: B,
    mut on_interrupt: I,
    mut on_exit: F,
    mut dispatch: D,
) -> VpExit
where
    V: Vcpu + ?Sized,
    B: FnMut(&V) -> Dispatch,
    I: FnMut(),
    F: FnMut(&Exit<'_>),
    D: FnMut(Exit<'_>) -> Dispatch,
{
    loop {
        if let Dispatch::Stop = before_run(&*vcpu) {
            return VpExit::Shutdown;
        }
        let ex = match vcpu.run() {
            Ok(ex) => ex,
            Err(HvError::NotReady) => {
                continue;
            }
            Err(HvError::Interrupted) => {
                // RIP sampling diagnostic: an EINTR wake (reactor kick / signal) interrupted KVM_RUN.
                // If the guest is spinning in a CPU-bound loop with no I/O exits, this is the only
                // place we can observe where it is executing. Gated on EHYP_RIP_SAMPLE.
                if crate::envcfg::flag("EHYP_RIP_SAMPLE") {
                    if let Some(d) = vcpu.debug_snapshot() {
                        eprintln!("RIP_SAMPLE rip={:#x} rsp={:#x} cr3={:#x} rflags={:#x}",
                            d.rip, d.rsp, d.cr3, d.rflags);
                        static LAST_STUCK: std::sync::atomic::AtomicU64 =
                            std::sync::atomic::AtomicU64::new(0);
                        static STUCK_N: std::sync::atomic::AtomicU32 =
                            std::sync::atomic::AtomicU32::new(0);
                        if LAST_STUCK.load(std::sync::atomic::Ordering::Relaxed) == d.rip {
                            let n = STUCK_N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            if n == 3 {
                                #[cfg(windows)]
                                {
                                    let ring = crate::hv_whpx::dump_exit_ring();
                                    if !ring.is_empty() {
                                        eprintln!("WHPX_RING ({} entries, tail):", ring.len());
                                        for e in ring.iter().rev().take(24).collect::<Vec<_>>().iter().rev() {
                                            eprintln!("  {e}");
                                        }
                                    }
                                }
                            }
                        } else {
                            LAST_STUCK.store(d.rip, std::sync::atomic::Ordering::Relaxed);
                            STUCK_N.store(0, std::sync::atomic::Ordering::Relaxed);
                        }
                    }
                }
                on_interrupt();
                continue;
            }
            Err(HvError::Unavailable(msg)) => {
                tracing::warn!(%msg, "run_vp: backend unavailable");
                return VpExit::Failed;
            }
            Err(HvError::Backend(msg)) => {
                tracing::warn!(%msg, "run_vp: backend error");
                return VpExit::Failed;
            }
        };
        on_exit(&ex);
        let is_shutdown = matches!(&ex, Exit::Shutdown);
        match dispatch(ex) {
            Dispatch::Stop => return VpExit::Shutdown,
            Dispatch::Continue => {}
        }
        if is_shutdown {
            return VpExit::Shutdown;
        }
    }
}

/// **Truly async** per-VP loop using the **borrowed** exit (no copy-back): the exit is borrowed only
/// for the synchronous `dispatch(ex)` call (device handler writes IO read data straight into kvm_run),
/// and the loop `await`s between iterations (`yield_now`) so other tokio tasks run. This is the shape
/// the BSP/AP loops use: fully async control flow (`async fn`, `.await` in the loop) with the proven
/// zero-copy device path. `dispatch` may itself be an async closure; it is awaited with the exit moved
/// in (so it can hold the I/O to completion while the loop yields), then we re-borrow vcpu.
pub async fn run_vp_async_borrowed<V, B, I, F, D>(
    vcpu: &mut V,
    mut before_run: B,
    mut on_interrupt: I,
    mut on_exit: F,
    mut dispatch: D,
) -> VpExit
where
    V: Vcpu + ?Sized,
    B: FnMut(&mut V) -> Dispatch,
    I: FnMut(),
    F: FnMut(&Exit<'_>),
    D: for<'e> FnMut(Exit<'e>) -> Dispatch,
{
    // Yield to the tokio runtime periodically, NOT on every exit. A booting/mostly-idle guest can take
    // tens of thousands of I/O exits per second (a serial console is one exit per character); a
    // `yield_now().await` after each one is pure scheduler overhead on the hot path. Yielding every
    // YIELD_EVERY exits keeps the runtime live (timers, io_uring completions on this thread) while
    // removing the per-exit tax. The device dispatch itself is synchronous (see BSP/AP callers), so
    // nothing here actually needs to await on a per-exit basis.
    const YIELD_EVERY: u32 = 64;
    let mut since_yield: u32 = 0;
    loop {
        if let Dispatch::Stop = before_run(&mut *vcpu) {
            return VpExit::Shutdown;
        }
        since_yield += 1;
        if since_yield >= YIELD_EVERY {
            since_yield = 0;
            tokio::task::yield_now().await;
        }
        let ex = match vcpu.run() {
            Ok(ex) => ex,
            Err(HvError::NotReady) => {
                continue;
            }
            Err(HvError::Interrupted) => {
                // Same detection as the synchronous loop: an EINTR wake (reactor kick / signal)
                // interrupted KVM_RUN; record the guest RIP/CR3 when the diagnostic is on.
                if crate::envcfg::flag("EHYP_RIP_SAMPLE") {
                    if let Some(d) = vcpu.debug_snapshot() {
                        LAST_SAMPLE_RIP.store(d.rip, std::sync::atomic::Ordering::Relaxed);
                        LAST_SAMPLE_CR3.store(d.cr3, std::sync::atomic::Ordering::Relaxed);
                        eprintln!("RIP_SAMPLE rip={:#x} rsp={:#x} cr3={:#x} rflags={:#x}",
                            d.rip, d.rsp, d.cr3, d.rflags);
                        // When the guest looks stuck at the same RIP, dump the recent exit ring
                        // once (EHYP_WHPX_RING) so the path that led there is visible.
                        static LAST_STUCK: std::sync::atomic::AtomicU64 =
                            std::sync::atomic::AtomicU64::new(0);
                        static STUCK_N: std::sync::atomic::AtomicU32 =
                            std::sync::atomic::AtomicU32::new(0);
                        if LAST_STUCK.load(std::sync::atomic::Ordering::Relaxed) == d.rip {
                            let n = STUCK_N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            if n == 3 {
                                #[cfg(windows)]
                                {
                                    let ring = crate::hv_whpx::dump_exit_ring();
                                    if !ring.is_empty() {
                                        eprintln!("WHPX_RING ({} entries, tail):", ring.len());
                                        for e in ring.iter().rev().take(24).collect::<Vec<_>>().iter().rev() {
                                            eprintln!("  {e}");
                                        }
                                    }
                                }
                            }
                        } else {
                            LAST_STUCK.store(d.rip, std::sync::atomic::Ordering::Relaxed);
                            STUCK_N.store(0, std::sync::atomic::Ordering::Relaxed);
                        }
                    }
                }
                on_interrupt();
                continue;
            }
            Err(HvError::Unavailable(msg)) => { tracing::warn!(%msg, "run_vp_async: unavailable"); return VpExit::Failed; }
            Err(HvError::Backend(msg)) => { tracing::warn!(%msg, "run_vp_async: backend error"); return VpExit::Failed; }
        };
        on_exit(&ex);
        let is_shutdown = matches!(&ex, Exit::Shutdown);
        let act = dispatch(ex);
        if is_shutdown {
            // DIAGNOSTIC: what did the vCPU look like at the triple fault? KVM resets RIP on
            // shutdown, so this often shows the reset state - but the *sregs* (CR0/CR3/CR4) are
            // still informative, and it is the only place after the fault where the vCPU object is
            // reachable from the run loop. Printed BEFORE the Stop return: device_io answers a
            // shutdown exit with Stop, which would otherwise short-circuit this block.
            if crate::envcfg::flag("EHYP_SHUTDOWN_REGS") {
                match vcpu.debug_snapshot() {
                    Some(d) => eprintln!(
                        "SHUTDOWN_REGS rip={:#x} rsp={:#x} cr3={:#x} rflags={:#x}",
                        d.rip, d.rsp, d.cr3, d.rflags
                    ),
                    None => eprintln!("SHUTDOWN_REGS (no debug_snapshot)"),
                }
            }
            return VpExit::Shutdown;
        }
        match act {
            Dispatch::Stop => return VpExit::Shutdown,
            Dispatch::Continue => {}
        }
    }
}

/// Commit a serviced **owned** I/O read back to the guest. Returned by `dispatch` when it filled read
/// data. The loop forwards it to [`Vcpu::commit_read`] after the dispatch closure returns (when the
/// exit's borrow is no longer needed). Only meaningful for `PioIn`/`MmioRead`.
pub struct ServicedRead {
    pub data: Vec<u8>,
}

/// **Truly async** per-VP loop (OpenVMM `Processor::run_vp` shape): an `async fn` whose per-exit
/// `dispatch_async(ex).await` may return `Pending` (real device I/O on tokio), yielding the vCPU
/// thread to other tasks running on the same runtime between exits. `before_run`/`dispatch` return
/// futures so the loop body genuinely awaits device work instead of running it synchronously.
///
/// `vcpu.run()` itself is a blocking ioctl and is NOT awaited (it cannot be); the async value is at the
/// device boundary — exactly OpenVMM, where `run()` is sync but `dev.read_io(..).await` lets a slow
/// device yield. The caller drives this with `exec::block_on(...)` on the vCPU's own thread.
pub async fn run_vp_async<V, B, I, F, DFut>(
    vcpu: &mut V,
    mut before_run: B,
    mut on_interrupt: I,
    mut on_exit: F,
    mut dispatch: impl FnMut(crate::hv::OwnedExit) -> DFut,
) -> VpExit
where
    V: Vcpu + ?Sized,
    B: FnMut(&V) -> Dispatch,
    I: FnMut(),
    F: FnMut(&crate::hv::OwnedExit),
    DFut: std::future::Future<Output = (Dispatch, Option<ServicedRead>)>,
{
    loop {
        if let Dispatch::Stop = before_run(&*vcpu) {
            return VpExit::Shutdown;
        }
        tokio::task::yield_now().await;
        let ex = match vcpu.run_owned() {
            Ok(ex) => ex,
            Err(HvError::NotReady) => {
                continue;
            }
            Err(HvError::Interrupted) => {
                on_interrupt();
                continue;
            }
            Err(HvError::Unavailable(msg)) => {
                tracing::warn!(%msg, "run_vp_async: backend unavailable");
                return VpExit::Failed;
            }
            Err(HvError::Backend(msg)) => {
                tracing::warn!(%msg, "run_vp_async: backend error");
                return VpExit::Failed;
            }
        };
        on_exit(&ex);
        let is_shutdown = matches!(&ex, crate::hv::OwnedExit::Shutdown);
        let (d, serviced) = dispatch(ex).await;
        if let Some(sr) = serviced {
            vcpu.commit_read(&sr.data);
        }
        match d {
            Dispatch::Stop => return VpExit::Shutdown,
            Dispatch::Continue => {}
        }
        if is_shutdown {
            return VpExit::Shutdown;
        }
    }
}

/// Like [`run_vp`], but uses [`Vcpu::run_owned`] and passes `&mut V` to the callbacks — so a caller can
/// run *backend-specific* per-exit work (read KVM regs/MSRs, inject MSRs) *inside* the loop without
/// the vCPU borrow conflict `run()`'s borrowed exit creates. This is the form that lets the BSP loop's
/// diagnostics live in a callback while the loop itself stays generic.
///
/// `on_exit(&mut V, &OwnedExit)` runs before dispatch and may read the vCPU (e.g. debug regs).
/// `dispatch(&mut V, OwnedExit) -> (Dispatch, Option<ServicedRead>)` services the exit.
pub fn run_vp_owned<V, F, D>(vcpu: &mut V, on_exit: F, dispatch: D) -> VpExit
where
    V: Vcpu + ?Sized,
    F: FnMut(&mut V, &crate::hv::OwnedExit),
    D: FnMut(&mut V, crate::hv::OwnedExit) -> (Dispatch, Option<ServicedRead>),
{
    run_vp_owned_with(vcpu, |_v| Dispatch::Continue, on_exit, dispatch)
}

/// [`run_vp_owned`] with a `before_run(&mut V)` hook called at the top of each iteration (before the
/// next `run()`), used by the BSP loop for pause/snapshot/timer-publication and top-of-loop IRQ drive.
/// `before_run` returns [`Dispatch::Stop`] to end the loop (shutdown/pause requested).
pub fn run_vp_owned_with<V, B, F, D>(
    vcpu: &mut V,
    before_run: B,
    on_exit: F,
    dispatch: D,
) -> VpExit
where
    V: Vcpu + ?Sized,
    B: FnMut(&mut V) -> Dispatch,
    F: FnMut(&mut V, &crate::hv::OwnedExit),
    D: FnMut(&mut V, crate::hv::OwnedExit) -> (Dispatch, Option<ServicedRead>),
{
    run_vp_hooked(vcpu, before_run, |_v| {}, on_exit, dispatch)
}

/// Full-featured generic loop: `before_run` (may stop), `on_interrupt` (called when `run` was
/// signal-interrupted, before re-entering), `on_exit` (per-exit observe),
/// and `dispatch` (service + optional read write-back).
pub fn run_vp_hooked<V, B, I, F, D>(
    vcpu: &mut V,
    mut before_run: B,
    mut on_interrupt: I,
    mut on_exit: F,
    mut dispatch: D,
) -> VpExit
where
    V: Vcpu + ?Sized,
    B: FnMut(&mut V) -> Dispatch,
    I: FnMut(&mut V),
    F: FnMut(&mut V, &crate::hv::OwnedExit),
    D: FnMut(&mut V, crate::hv::OwnedExit) -> (Dispatch, Option<ServicedRead>),
{
    use crate::hv::OwnedExit;
    loop {
        if let Dispatch::Stop = before_run(vcpu) {
            return VpExit::Shutdown;
        }
        let ex = match vcpu.run_owned() {
            Ok(ex) => ex,
            Err(HvError::NotReady) => {
                continue;
            }
            Err(HvError::Interrupted) => {
                on_interrupt(vcpu);
                continue;
            }
            Err(HvError::Unavailable(msg)) => {
                tracing::warn!(%msg, "run_vp: backend unavailable");
                return VpExit::Failed;
            }
            Err(HvError::Backend(msg)) => {
                tracing::warn!(%msg, "run_vp: backend error");
                return VpExit::Failed;
            }
        };
        on_exit(vcpu, &ex);
        let stop_now = matches!(ex, OwnedExit::Shutdown | OwnedExit::InternalError);
        let (d, serviced) = dispatch(vcpu, ex);
        if let Some(sr) = serviced {
            vcpu.commit_read(&sr.data);
        }
        if let Dispatch::Stop = d {
            return VpExit::Shutdown;
        }
        if stop_now {
            return VpExit::Shutdown;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hv::{Exit, HvError, Hypervisor, Vcpu, Vm};
    use std::cell::RefCell;

    // A scripted backend vCPU that returns a fixed sequence of exits, then HLT forever.
    struct ScriptVcpu {
        script: std::collections::VecDeque<Exit<'static>>,
        runs: u32,
    }
    impl crate::hv::VcpuState for ScriptVcpu {}
    impl Vcpu for ScriptVcpu {
        fn run(&mut self) -> Result<Exit<'_>, HvError> {
            self.runs += 1;
            Ok(self.script.pop_front().unwrap_or(Exit::Hlt))
        }
    }

    #[test]
    fn run_vp_dispatches_then_stops_on_shutdown() {
        // Two yields, then a shutdown: run_vp must dispatch each and return Shutdown.
        let mut vcpu = ScriptVcpu {
            script: std::collections::VecDeque::from(vec![
                Exit::Yield,
                Exit::Yield,
                Exit::Shutdown,
            ]),
            runs: 0,
        };
        let seen = RefCell::new(Vec::new());
        let rc = run_vp(
            &mut vcpu,
            |_ex| {}
            ,
            |ex| {
                seen.borrow_mut().push(matches!(ex, Exit::Shutdown));
                Dispatch::Continue
            },
        );
        assert_eq!(rc, VpExit::Shutdown);
        assert_eq!(*seen.borrow(), vec![false, false, true]);
        assert_eq!(vcpu.runs, 3);
    }

    #[test]
    fn run_vp_retries_not_ready_and_interrupted() {
        // A backend that returns NotReady, then Interrupted, then Shutdown must not fail; it retries.
        struct Flaky {
            step: u32,
        }
        impl crate::hv::VcpuState for Flaky {}
        impl Vcpu for Flaky {
            fn run(&mut self) -> Result<Exit<'_>, HvError> {
                self.step += 1;
                match self.step {
                    1 => Err(HvError::NotReady),
                    2 => Err(HvError::Interrupted),
                    _ => Ok(Exit::Shutdown),
                }
            }
        }
        let mut v = Flaky { step: 0 };
        let rc = run_vp(&mut v, |_| {}, |_| Dispatch::Continue);
        assert_eq!(rc, VpExit::Shutdown);
        assert_eq!(v.step, 3);
    }

    #[test]
    fn run_vp_generic_over_any_hypervisor() {
        // The loop is generic over hv::Vcpu; a non-KVM backend (Null) drives it identically.
        struct NullVcpu;
        impl crate::hv::VcpuState for NullVcpu {}
        impl Vcpu for NullVcpu {
            fn run(&mut self) -> Result<Exit<'_>, HvError> {
                Ok(Exit::Shutdown)
            }
        }
        let mut v = NullVcpu;
        assert_eq!(run_vp(&mut v, |_| {}, |_| Dispatch::Continue), VpExit::Shutdown);
        // The below just exercises the Hypervisor/Vm imports with a non-KVM backend.
        struct Nv;
        struct Nm;
        impl Hypervisor for Nv {
            fn name(&self) -> &'static str {
                "null"
            }
            fn create_vm(&self, _: u64) -> Result<Box<dyn Vm>, HvError> {
                Ok(Box::new(Nm))
            }
        }
        impl Vm for Nm {
            fn create_vcpu(&self, _: u32) -> Result<Box<dyn Vcpu>, HvError> {
                Ok(Box::new(NullVcpu))
            }
        }
        let _ = Nv.name();
    }

    #[test]
    fn run_vp_owned_dispatch_and_commit() {
        use crate::hv::{OwnedExit, Vcpu};
        // Backend: one MmioRead then Shutdown. Records that commit_read received the serviced bytes.
        struct RdVcpu {
            step: u32,
            committed: std::sync::Arc<std::sync::Mutex<Vec<u8>>>,
        }
        impl crate::hv::VcpuState for RdVcpu {}
        impl Vcpu for RdVcpu {
            fn run(&mut self) -> Result<Exit<'_>, HvError> {
                unreachable!("owned path only")
            }
            fn run_owned(&mut self) -> Result<OwnedExit, HvError> {
                self.step += 1;
                Ok(match self.step {
                    1 => OwnedExit::MmioRead { addr: 0x1000, data: vec![0, 0, 0, 0] },
                    _ => OwnedExit::Shutdown,
                })
            }
            fn commit_read(&mut self, data: &[u8]) {
                *self.committed.lock().unwrap() = data.to_vec();
            }
        }
        let committed = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut v = RdVcpu {
            step: 0,
            committed: committed.clone(),
        };
        let rc = run_vp_owned(
            &mut v,
            |_v, _ex| {},
            |_v, ex| {
                if let OwnedExit::MmioRead { .. } = ex {
                    (Dispatch::Continue, Some(ServicedRead { data: vec![1, 2, 3, 4] }))
                } else {
                    (Dispatch::Continue, None)
                }
            },
        );
        assert_eq!(rc, VpExit::Shutdown);
        assert_eq!(*committed.lock().unwrap(), vec![1, 2, 3, 4]);
    }

    #[test]
    fn async_loop_awaits_device_defer() {
        // OpenVMM pattern: the device defers an I/O (returns a PollToken), and run_vp_async's dispatch
        // future AWAITS that token inside the loop before the guest re-enters. Prove the defer is
        // honoured: the loop must not finish until the token completes (from another thread).
        use crate::defer::PollToken;
        use crate::hv::{OwnedExit, Vcpu};
        use std::future::poll_fn;
        use std::sync::atomic::{AtomicBool, Ordering};

        struct DeferVcpu {
            step: u32,
        }
        impl crate::hv::VcpuState for DeferVcpu {}
        impl Vcpu for DeferVcpu {
            fn run(&mut self) -> Result<Exit<'_>, HvError> {
                unreachable!()
            }
            fn run_owned(&mut self) -> Result<OwnedExit, HvError> {
                self.step += 1;
                Ok(match self.step {
                    1 => OwnedExit::MmioRead { addr: 0x1000, data: vec![0; 4] },
                    _ => OwnedExit::Shutdown,
                })
            }
            fn commit_read(&mut self, _d: &[u8]) {}
        }

        let tok = PollToken::new();
        let completed_before_resume = std::sync::Arc::new(AtomicBool::new(false));
        let cb = completed_before_resume.clone();
        // Complete the token from another thread after a short delay.
        let t2 = tok.clone();
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(30));
            t2.complete_read(vec![9, 9, 9, 9]);
        });

        let mut v = DeferVcpu { step: 0 };
        let rc = crate::exec::block_on(run_vp_async(
            &mut v,
            |_v| Dispatch::Continue,
            || {},
            |_ex| {},
            move |ex| {
                let waiter = tok.waiter();
                let cb = cb.clone();
                async move {
                    if let OwnedExit::MmioRead { .. } = ex {
                        let mut buf = [0u8; 4];
                        // Await the device completion inside the loop, exactly like OpenVMM's
                        // `poll_fn(|cx| token.poll_read(cx, bytes)).await`.
                        let _ = poll_fn(|cx| waiter.poll_read(cx, &mut buf)).await;
                        cb.store(true, Ordering::SeqCst);
                    }
                    (Dispatch::Continue, None)
                }
            },
        ));
        assert_eq!(rc, VpExit::Shutdown);
        assert!(completed_before_resume.load(Ordering::SeqCst));
    }
}
