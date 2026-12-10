//! A minimal, single-threaded async executor for the easyemu run loop.
//!
//! WHY THIS EXISTS (design note, adopted from OpenVMM):
//! OpenVMM models the VMM as plain `async fn`s driven by its *own* runtime (`pal_async`, built on
//! `async-task` + `io_uring` + `epoll`) rather than tokio. The value is not "async magic" but three
//! concrete properties:
//!   1. Device I/O is a `Future` (see [`crate::cpuio::CpuIo`]), so a slow device can return
//!      `Poll::Pending` and let the executor do other work instead of blocking the vCPU thread.
//!   2. The per-VP loop is an `async fn run_vp(..)`, so pause/snapshot/stop become *cooperative*: a
//!      request just flips a flag and wakes the task (see [`crate::cpuio::NeedsYield`]) instead of
//!      killing a thread parked in `KVM_RUN`.
//!   3. Everything stays on one explicitly-owned thread — no hidden thread pool, no global reactor.
//!
//! easyemu builds with no async dependencies today (single static binary, no tokio). Rather than pull
//! in tokio, we implement the same *shape* here in ~100 lines: a [`block_on`] that drives one future
//! to completion on the calling thread, parking on a [`Condvar`] when the future reports
//! `Poll::Pending` and waking when its [`Waker`] fires (from this thread or any other — e.g. the
//! epoll wake thread or a `SIGUSR1`-driven flag flip).
//!
//! This is deliberately small. In phase 1 every device future completes immediately (the existing
//! synchronous `Devices::handle_exit` is wrapped in `async { .. }`), so `block_on` mostly runs straight
//! through — but the *interface* is already the OpenVMM one, which is the whole point: later phases
//! move real I/O (io_uring block/net, GPU frame copy) onto these futures with no further restructuring.

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Condvar, Mutex};
use std::task::{Context, Poll, Wake, Waker};

/// A park/unpark latch shared between the executor and any [`Waker`] handed to the future.
///
/// `signaled` is set by `wake()` (possibly on another thread) and consumed by the executor's park
/// loop. Waking is idempotent and never lost: if a wake arrives between a `Poll::Pending` return and
/// the park, the flag is already set and the next park returns immediately.
#[derive(Default)]
struct Parker {
    signaled: std::sync::atomic::AtomicBool,
    lock: Mutex<()>,
    cv: Condvar,
}

impl Parker {
    fn new() -> Self {
        Parker::default()
    }

    /// Mark a wake pending and unblock any thread parked in [`Parker::park`].
    fn unpark(&self) {
        self.signaled
            .store(true, std::sync::atomic::Ordering::SeqCst);
        // Acquire the mutex before notifying so we cannot race a parker that checked the flag, decided
        // to sleep, but has not yet called `wait` (the classic condvar lost-wakeup): the parker holds
        // the lock across check+wait, so under this lock ordering the notify is never dropped.
        let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        self.cv.notify_one();
    }

    /// Block until a wake is pending, consuming it. Returns immediately if one is already set.
    fn park(&self) {
        if self.signaled.swap(false, std::sync::atomic::Ordering::SeqCst) {
            return;
        }
        let mut g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        while !self.signaled.swap(false, std::sync::atomic::Ordering::SeqCst) {
            g = self.cv.wait(g).unwrap_or_else(|e| e.into_inner());
        }
    }
}

/// The [`Wake`] glue: turning a parked executor's [`Waker`] into a [`Parker::unpark`].
struct ParkerWaker(Arc<Parker>);

impl Wake for ParkerWaker {
    fn wake(self: Arc<Self>) {
        self.0.unpark();
    }
    fn wake_by_ref(self: &Arc<Self>) {
        self.0.unpark();
    }
}

/// Drive `fut` to completion on the calling thread, parking on a condvar whenever it returns
/// `Poll::Pending`. This is the executor's only entry point; it owns no threads and spawns nothing.
///
/// A future that never completes blocks the calling thread forever (as with `futures::executor::
/// block_on`); the run loop guarantees termination because the vCPU task returns on stop/shutdown.
pub fn block_on<F: Future>(fut: F) -> F::Output {
    let parker = Arc::new(Parker::new());
    let waker = Waker::from(Arc::new(ParkerWaker(parker.clone())));
    let mut cx = Context::from_waker(&waker);
    let mut fut = std::pin::pin!(fut);
    loop {
        match fut.as_mut().poll(&mut cx) {
            Poll::Ready(out) => return out,
            Poll::Pending => {
                // SAFETY: `fut` is a `Pin<&mut F>` from `pin!`; `poll` already ran with it.
                let _ = unsafe { Pin::new_unchecked(&mut fut) };
                parker.park();
            }
        }
    }
}

/// A helper future that yields exactly once: the first poll returns `Pending` after scheduling its own
/// wake, the second returns `Ready`. Used to give other work a chance between vCPU iterations and to
/// make the cooperative-yield path testable without a real device.
pub struct YieldNow {
    yielded: bool,
}

impl YieldNow {
    pub fn new() -> Self {
        YieldNow { yielded: false }
    }
}

impl Default for YieldNow {
    fn default() -> Self {
        Self::new()
    }
}

impl Future for YieldNow {
    type Output = ();
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if self.yielded {
            Poll::Ready(())
        } else {
            self.yielded = true;
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn block_on_immediate_ready() {
        assert_eq!(block_on(async { 41 + 1 }), 42);
    }

    #[test]
    fn block_on_drives_yield_now() {
        // A future that yields once must still complete (the executor re-polls after the self-wake).
        let v = block_on(async {
            YieldNow::new().await;
            7
        });
        assert_eq!(v, 7);
    }

    #[test]
    fn block_on_wakes_from_other_thread() {
        // The future returns Pending until another thread sets a flag and wakes it: this is the pattern
        // the epoll/SIGUSR1 wake paths use, so it must not deadlock.
        let flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let waker_slot: Arc<Mutex<Option<Waker>>> = Arc::new(Mutex::new(None));

        // Wake from a helper thread after the first Pending stores the waker.
        let f = flag.clone();
        let ws = waker_slot.clone();
        std::thread::spawn(move || {
            for _ in 0..2000 {
                if f.load(Ordering::SeqCst) {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_micros(100));
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
            if let Some(w) = ws.lock().unwrap_or_else(|e| e.into_inner()).take() {
                w.wake();
            }
        });

        let polls = Arc::new(AtomicUsize::new(0));
        let p2 = polls.clone();
        block_on(async move {
            std::future::poll_fn(|cx| {
                let n = p2.fetch_add(1, Ordering::SeqCst);
                if n == 0 {
                    *waker_slot.lock().unwrap_or_else(|e| e.into_inner()) =
                        Some(cx.waker().clone());
                    Poll::Pending
                } else {
                    Poll::Ready(())
                }
            })
            .await;
        });
        assert!(polls.load(Ordering::SeqCst) >= 2);
    }
}
