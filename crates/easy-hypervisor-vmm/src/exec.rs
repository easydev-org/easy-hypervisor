//! Async executor shim backed by **tokio** (single-threaded `current_thread` runtime).
//!
//! This replaces the earlier hand-written condvar executor. The public surface is unchanged
//! ([`block_on`], [`YieldNow`]), so callers don't change — but the runtime driving the VMM's async
//! futures is now tokio, the same family OpenVMM uses (`pal_async` is a tokio-style reactor).
//!
//! Why `current_thread` + `block_on`: `KVM_RUN` is a *blocking* ioctl that tokio cannot await, so
//! each vCPU owns a thread that runs `block_on(async run_vp)` — exactly OpenVMM's model (one thread
//! per VP, a reactor on that thread). The asynchrony we gain is at device/event/timer boundaries
//! (virtio completion eventfds awaited as tokio tasks), not in running the vCPU itself.

use std::future::Future;

/// Drive `fut` to completion on a fresh single-threaded tokio runtime on the calling thread.
///
/// Nested `block_on` (a `block_on` called from inside an already-running tokio task) would panic with
/// tokio's default runtime; we never do that (the VMM calls `block_on` only from plain vCPU/service
/// threads), but to be robust we fall back to driving the future with a minimal inline poller if a
/// tokio runtime is already active on this thread.
/// Drive `fut` to completion on a **cached thread-local** single-threaded tokio runtime.
///
/// A runtime per call would be catastrophic (this is hit on every vCPU exit), so each thread keeps
/// one `current_thread` runtime and reuses it via `block_on`. Nested `block_on` (called from inside a
/// tokio task on the same thread) would panic with tokio; we detect that and use the inline poller.
pub fn block_on<F: Future>(fut: F) -> F::Output {
    if tokio::runtime::Handle::try_current().is_ok() {
        return inline_block_on(fut);
    }
    thread_local! {
        static RT: tokio::runtime::Runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("build tokio current_thread runtime");
    }
    RT.with(|rt| rt.block_on(fut))
}

/// Minimal single-future poller used only when called from within an existing tokio context (avoids
/// tokio's "cannot block_on within a runtime" panic). Parks the thread on a condvar when Pending.
fn inline_block_on<F: Future>(fut: F) -> F::Output {
    use std::sync::{Arc, Condvar, Mutex};
    use std::task::{Context, Poll, Wake, Waker};
    struct P {
        sig: std::sync::atomic::AtomicBool,
        m: Mutex<()>,
        cv: Condvar,
    }
    struct W(Arc<P>);
    impl Wake for W {
        fn wake(self: Arc<Self>) {
            self.0.sig.store(true, std::sync::atomic::Ordering::SeqCst);
            let _g = self.0.m.lock().unwrap_or_else(|e| e.into_inner());
            self.0.cv.notify_one();
        }
        fn wake_by_ref(self: &Arc<Self>) {
            self.0.sig.store(true, std::sync::atomic::Ordering::SeqCst);
            let _g = self.0.m.lock().unwrap_or_else(|e| e.into_inner());
            self.0.cv.notify_one();
        }
    }
    let p = Arc::new(P {
        sig: std::sync::atomic::AtomicBool::new(false),
        m: Mutex::new(()),
        cv: Condvar::new(),
    });
    let waker = Waker::from(Arc::new(W(p.clone())));
    let mut cx = Context::from_waker(&waker);
    let mut fut = std::pin::pin!(fut);
    loop {
        match fut.as_mut().poll(&mut cx) {
            Poll::Ready(out) => return out,
            Poll::Pending => {
                if p.sig.swap(false, std::sync::atomic::Ordering::SeqCst) {
                    continue;
                }
                let mut g = p.m.lock().unwrap_or_else(|e| e.into_inner());
                while !p.sig.swap(false, std::sync::atomic::Ordering::SeqCst) {
                    g = p.cv.wait(g).unwrap_or_else(|e| e.into_inner());
                }
            }
        }
    }
}

/// A future that yields exactly once, giving other tasks a chance to run. Thin wrapper over
/// `tokio::task::yield_now()` so the semantics match tokio's scheduler.
pub struct YieldNow {
    inner: std::pin::Pin<Box<dyn Future<Output = ()> + Send>>,
}

impl YieldNow {
    pub fn new() -> Self {
        YieldNow {
            inner: Box::pin(tokio::task::yield_now()),
        }
    }
}

impl Default for YieldNow {
    fn default() -> Self {
        Self::new()
    }
}

impl Future for YieldNow {
    type Output = ();
    fn poll(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<()> {
        self.inner.as_mut().poll(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn block_on_immediate_ready() {
        assert_eq!(block_on(async { 41 + 1 }), 42);
    }

    #[test]
    fn block_on_drives_yield_now() {
        let v = block_on(async {
            YieldNow::new().await;
            7
        });
        assert_eq!(v, 7);
    }

    #[test]
    fn block_on_nested_falls_back_to_inline() {
        // Calling block_on from within a tokio runtime must not panic; it uses the inline poller.
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let out = rt.block_on(async { block_on(async { 5 }) });
        assert_eq!(out, 5);
    }
}
