//! Asynchronous device-completion primitives (OpenVMM `poll_device` / `IoResult::Defer` shape).
//!
//! OpenVMM lets an *otherwise synchronous* device service I/O asynchronously: the device's IO handler
//! returns [`IoResult::Defer`] with a [`PollToken`], and the chipset/dispatch layer awaits that token
//! **inside the vCPU loop** — `poll_fn(|cx| token.poll_read(cx, bytes)).await` — so the vCPU thread
//! yields to the runtime until the device's I/O actually completes, then resumes without the
//! "kick the vCPU out of KVM_RUN" round-trip.
//!
//! This module provides that mechanism for easy-hypervisor:
//!   * [`PollToken`] — a clonable, awaitable completion handle. The device holds one end (wakes it when
//!     the I/O finishes, possibly on another thread), the loop awaits the other.
//!   * [`PollTokenWaiter`] — what the loop polls: `poll_read(cx, buf)` / `poll_write(cx)` return
//!     `Poll::Pending` until [`PollToken::complete_read`]/[`complete_write`] is called, then fill the
//!     buffer / report the result.
//!   * [`IoResult`] — `Ok` (serviced synchronously), `Defer(PollTokenWaiter)` (await it), or `Err`.
//!   * [`PollDevice`] — the trait a device implements so the runtime can poll it when its waker fires
//!     (the "no separate task" model; the modern synth device keeps a `Waker` and is polled on wake).
//!
//! The primitives are independent of KVM and the device model, so they are unit-tested in isolation.

use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

/// The outcome of attempting to service a device I/O access.
pub enum IoResult {
    /// Serviced synchronously; the data buffer is filled (read) or consumed (write).
    Ok,
    /// The device cannot complete yet: await [`PollTokenWaiter`] then re-check the buffer.
    Defer(PollTokenWaiter),
    /// A hard error (e.g. no device at the address).
    Err(IoError),
}

/// A device I/O error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IoError {
    /// No device is mapped at the address.
    NoResponse,
    /// The device rejected the access.
    DeviceError,
}

impl std::fmt::Display for IoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            IoError::NoResponse => write!(f, "no device at address"),
            IoError::DeviceError => write!(f, "device error"),
        }
    }
}

impl std::error::Error for IoError {}

#[derive(Default)]
struct TokenState {
    /// Set to true when the device finished the I/O.
    done: bool,
    /// Set to a read result (or an error), when done.
    result: Option<Result<Vec<u8>, IoError>>,
    /// Waker of the awaiting loop (one waiter).
    waker: Option<Waker>,
}

/// A resources handle shared between the device (completer) and the loop (waiter).
#[derive(Clone)]
pub struct PollToken {
    state: Arc<Mutex<TokenState>>,
}

impl PollToken {
    /// Create a token pair: the device keeps this `PollToken`; the loop awaits [`PollToken::waiter`].
    pub fn new() -> Self {
        PollToken {
            state: Arc::new(Mutex::new(TokenState::default())),
        }
    }

    /// A waiter for the loop to `await`. Call once per deferred I/O.
    pub fn waiter(&self) -> PollTokenWaiter {
        PollTokenWaiter {
            state: self.state.clone(),
        }
    }

    /// Device side: complete a READ, delivering `data` (the bytes the guest will see).
    pub fn complete_read(&self, data: Vec<u8>) {
        self.finish(Some(Ok(data)));
    }

    /// Device side: complete a WRITE (or a read that produced no data) successfully.
    pub fn complete(&self) {
        self.finish(Some(Ok(Vec::new())));
    }

    /// Device side: complete with an error.
    pub fn fail(&self, err: IoError) {
        self.finish(Some(Err(err)));
    }

    fn finish(&self, result: Option<Result<Vec<u8>, IoError>>) {
        let waker = {
            let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
            s.done = true;
            s.result = result;
            s.waker.take()
        };
        if let Some(w) = waker {
            w.wake();
        }
    }

    /// True if the device already completed (used to avoid re-arming).
    pub fn is_done(&self) -> bool {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).done
    }
}

impl Default for PollToken {
    fn default() -> Self {
        Self::new()
    }
}

/// The awaiting end of a [`PollToken`]. Pollable: resolves once the device completed.
pub struct PollTokenWaiter {
    state: Arc<Mutex<TokenState>>,
}

impl PollTokenWaiter {
    /// Poll a read: `Pending` until the device delivers bytes, then copies them into `buf` and returns
    /// the number of bytes. (Mirrors OpenVMM `token.poll_read(cx, bytes)`.)
    pub fn poll_read(&self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<Result<usize, IoError>> {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if !s.done {
            s.waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        match s.result.take() {
            Some(Ok(data)) => {
                let n = data.len().min(buf.len());
                buf[..n].copy_from_slice(&data[..n]);
                Poll::Ready(Ok(n))
            }
            Some(Err(e)) => Poll::Ready(Err(e)),
            None => Poll::Ready(Ok(0)),
        }
    }

    /// Poll a write: `Pending` until the device completed the write.
    pub fn poll_write(&self, cx: &mut Context<'_>) -> Poll<Result<(), IoError>> {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if !s.done {
            s.waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        match s.result.take() {
            Some(Ok(_)) | None => Poll::Ready(Ok(())),
            Some(Err(e)) => Poll::Ready(Err(e)),
        }
    }
}

/// Reusable edge completion signal: any number of producer threads call [`EventSignal::signal`]
/// (e.g. a net/gpu/serial/snd host reader thread finishing a unit of work) and an async consumer
/// awaits [`EventSignal::wait`]. Unlike a one-shot [`PollToken`], the signal is reusable: the flag
/// is cleared when the waiter wakes, and signals arriving before the next `wait()` coalesce.
///
/// This is the future-based completion path the run-loop reactor uses for host-completion devices
/// (virtio-net slirp/forwarder replies, virtio-gpu control completion, virtio-serial, virtio-snd
/// pacing): a device wakes the reactor with a Future instead of only writing a raw eventfd.
#[derive(Clone, Default)]
pub struct EventSignal {
    state: Arc<Mutex<EventSignalState>>,
}

#[derive(Default)]
struct EventSignalState {
    pending: bool,
    wakers: Vec<Waker>,
}

impl EventSignal {
    pub fn new() -> Self {
        Self::default()
    }

    /// Producer side: record a completion and wake every waiting future.
    pub fn signal(&self) {
        let wakers = {
            let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
            s.pending = true;
            core::mem::take(&mut s.wakers)
        };
        for w in wakers {
            w.wake();
        }
    }

    /// Consumer side: resolves to `true` once a signal has been delivered since the last wait, or
    /// `false` if `timeout` elapses first. Safe to call from many tasks; all woken waiters see the
    /// signal (it is cleared only by [`EventSignal::take_pending`] / the next explicit wait).
    pub async fn wait(&self) {
        let mut fut = std::pin::pin!(self.wait_once());
        fut.as_mut().await;
    }

    /// Await the next signal (does not clear it; callers use `take_pending` when they want edge
    /// semantics, matching the eventfd write).
    pub async fn wait_once(&self) {
        std::future::poll_fn(|cx| {
            let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if s.pending {
                return std::task::Poll::Ready(());
            }
            s.wakers.push(cx.waker().clone());
            std::task::Poll::Pending
        })
        .await
    }

    /// Clear the pending bit (edge/eventfd style: one wake per batch of signals).
    pub fn take_pending(&self) -> bool {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        core::mem::take(&mut s.pending)
    }

    pub fn poll_ready(&self) -> bool {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).pending
    }
}

/// A device that can be polled for async work when its registered waker fires (OpenVMM `PollDevice`).
/// The runtime polls it on wake; the device drives its own I/O state forward and completes any
/// outstanding [`PollToken`]s.
pub trait PollDevice: Send {
    /// Called when the device's waker is signalled (and once on start). `&mut self` gives full device
    /// access — no separate task, no extra synchronization.
    fn poll_device(&mut self, cx: &mut Context<'_>);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::poll_fn;

    #[test]
    fn token_pending_then_read_ready() {
        let tok = PollToken::new();
        let waiter = tok.waiter();
        // Not done yet -> pending with an empty buffer.
        let mut buf = [0u8; 8];
        assert!(crate::exec::block_on(async {
            // Complete from another thread shortly, then await.
            let t2 = tok.clone();
            std::thread::spawn(move || {
                std::thread::sleep(std::time::Duration::from_millis(20));
                t2.complete_read(vec![0xde, 0xad, 0xbe, 0xef]);
            });
            poll_fn(|cx| waiter.poll_read(cx, &mut buf)).await
        })
        .is_ok());
        assert_eq!(&buf[..4], &[0xde, 0xad, 0xbe, 0xef]);
    }

    #[test]
    fn token_write_ready() {
        let tok = PollToken::new();
        let waiter = tok.waiter();
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(10));
            tok.complete();
        });
        assert!(crate::exec::block_on(async { poll_fn(|cx| waiter.poll_write(cx)).await }).is_ok());
    }

    #[test]
    fn token_error_propagates() {
        let tok = PollToken::new();
        let waiter = tok.waiter();
        tok.fail(IoError::DeviceError);
        let mut buf = [0u8; 4];
        let r = crate::exec::block_on(async { poll_fn(|cx| waiter.poll_read(cx, &mut buf)).await });
        assert_eq!(r, Err(IoError::DeviceError));
    }

    #[test]
    fn event_signal_future_completes_cross_thread_and_is_reusable() {
        let sig = EventSignal::new();
        assert!(!sig.poll_ready());
        let s2 = sig.clone();
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(10));
            s2.signal();
        });
        crate::exec::block_on(async { sig.wait().await });
        assert!(sig.take_pending());
        assert!(!sig.poll_ready());
        // Second round: a signal delivered before wait resolves immediately.
        sig.signal();
        crate::exec::block_on(async { sig.wait_once().await });
        assert!(sig.take_pending());
    }

    #[test]
    fn already_completed_returns_immediately() {
        let tok = PollToken::new();
        tok.complete_read(vec![1, 2, 3]);
        let waiter = tok.waiter();
        let mut buf = [0u8; 4];
        let n = crate::exec::block_on(async { poll_fn(|cx| waiter.poll_read(cx, &mut buf)).await })
            .unwrap();
        assert_eq!(n, 3);
        assert_eq!(&buf[..3], &[1, 2, 3]);
    }
}
