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
pub fn run_vp<V, F, D>(vcpu: &mut V, mut on_exit: F, mut dispatch: D) -> VpExit
where
    V: Vcpu,
    F: FnMut(&Exit<'_>),
    D: FnMut(Exit<'_>) -> Dispatch,
{
    loop {
        let ex = match vcpu.run() {
            Ok(ex) => ex,
            Err(HvError::NotReady) => {
                // vCPU not runnable yet (AP before INIT/SIPI): back off briefly and retry.
                std::thread::sleep(std::time::Duration::from_micros(200));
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
            type Vm = Nm;
            fn name(&self) -> &'static str {
                "null"
            }
            fn create_vm(&self, _: u64) -> Result<Nm, HvError> {
                Ok(Nm)
            }
        }
        impl Vm for Nm {
            type Vcpu = NullVcpu;
            fn create_vcpu(&self, _: u32) -> Result<NullVcpu, HvError> {
                Ok(NullVcpu)
            }
        }
        let _ = Nv.name();
    }
}
