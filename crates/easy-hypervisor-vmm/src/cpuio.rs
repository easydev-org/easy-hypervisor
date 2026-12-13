//! Cooperative yield primitive shared between the vCPU run loop and any thread that wants the vCPU
//! task to come up for air (pause, snapshot, stop, a new device notification).
//!
//! This is the easy-hypervisor equivalent of OpenVMM's `virt::generic::NeedsYield`. A requester calls
//! [`NeedsYield::request_yield`]; the VP loop calls [`NeedsYield::maybe_yield`] at the top of each
//! iteration, which returns `Pending` exactly once after a request, so the executor can run other
//! tasks before the VP resumes. This replaces "hold the thread in a sleep-spin while PAUSED" with a
//! clean, testable edge — while the existing `SIGUSR1` wake still covers the case where the vCPU is
//! parked *inside* `KVM_RUN` (that signal is unchanged; `maybe_yield` only fires between runs).
//!
//! The device model itself no longer lives behind this module: `Devices::handle_exit` takes the
//! hypervisor-neutral [`crate::hv::Exit`] directly (no `VcpuExit` round-trip), so the only thing the
//! loops need from here is the yield edge.

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};

/// A cooperative yield request, shared between the run loop and any thread that wants the vCPU task to
/// come up for air.
#[derive(Debug, Default)]
pub struct NeedsYield {
    requested: AtomicBool,
}

impl NeedsYield {
    pub fn new() -> Self {
        Self::default()
    }

    /// Ask the VP task to yield at its next opportunity. Idempotent.
    pub fn request_yield(&self) {
        self.requested.store(true, Ordering::Release);
    }

    /// Awaitable: completes immediately unless a yield was requested, in which case it returns
    /// `Pending` once (with a self-wake) and clears the request.
    pub async fn maybe_yield(&self) {
        YieldIfRequested { ny: self }.await
    }

    /// Non-async check used by tests and by callers that cannot await.
    pub fn take(&self) -> bool {
        self.requested.swap(false, Ordering::AcqRel)
    }
}

struct YieldIfRequested<'a> {
    ny: &'a NeedsYield,
}

impl Future for YieldIfRequested<'_> {
    type Output = ();
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if self.ny.take() {
            // We consumed the request; wake ourselves so the executor re-polls us promptly and we
            // complete. Returning Pending here is what lets other tasks run in between.
            cx.waker().wake_by_ref();
            Poll::Pending
        } else {
            Poll::Ready(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn needs_yield_is_edge_triggered_once() {
        let ny = NeedsYield::new();
        // No request -> take() is false.
        assert!(!ny.take());
        ny.request_yield();
        // First take consumes it.
        assert!(ny.take());
        // Second take sees nothing (edge, not level).
        assert!(!ny.take());
        // Requesting again re-arms.
        ny.request_yield();
        assert!(ny.take());
    }

    #[test]
    fn maybe_yield_completes_via_block_on() {
        // maybe_yield must not hang the executor whether or not a yield was requested.
        crate::exec::block_on(async {
            let ny = NeedsYield::new();
            ny.maybe_yield().await; // no request: completes immediately
            ny.request_yield();
            ny.maybe_yield().await; // requested: Pending once, then Ready
        });
    }
}
