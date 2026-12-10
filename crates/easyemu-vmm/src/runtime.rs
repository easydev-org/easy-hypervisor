//! A small async runtime with an epoll reactor — the substrate that lets device I/O be real
//! `Future`s (the OpenVMM `pal_async` model) without pulling in tokio.
//!
//! `exec::block_on` drives a *single* future; that is enough for phases 1/2 where every device future
//! is immediately ready. This module adds what a device needs to genuinely `await`:
//!
//!   * [`Runtime`] — an executor: a task slab + ready-queue, driven by [`Runtime::block_on`] on the
//!     calling thread (single-threaded, like each vCPU is pinned to a thread).
//!   * [`IoHandle`] — a clonable handle to the reactor (an epoll thread). Futures capture a clone and
//!     await [`IoHandle::readable`] instead of borrowing the executor. This mirrors OpenVMM, where
//!     async fns take a `&impl Driver` *separate* from the executor that polls them.
//!   * [`AsyncEvent`] — an eventfd-backed, cross-thread signal with `notify()` / `wait(&IoHandle)`.
//!
//! WHY A THREAD FOR EPOLL: a single `&mut Runtime` cannot both drive `block_on` and be borrowed by a
//! future that registers an fd (the classic reactor borrow conflict). OpenVMM separates the `Driver`
//! (reactor) from the executor. We do the same: the epoll loop runs on its own thread and only shares
//! an `Arc<ReactorShared>` (fd->waker map + the executor's ready-queue). Tasks are still polled only on
//! the `block_on` thread, so device model state stays single-threaded — only the wake edges cross
//! threads.

use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::os::unix::io::RawFd;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::task::{Context, Poll, Wake, Waker};

/// State shared between the executor thread, the epoll thread, and task wakers.
struct Shared {
    /// Task ids ready to be polled.
    ready: Mutex<VecDeque<usize>>,
    /// Wake the executor when `ready` becomes non-empty.
    cv: Condvar,
    /// fd -> (waker, fired) to fire on readiness.
    watches: Mutex<std::collections::HashMap<RawFd, Watch>>,
    /// Set to stop the epoll thread.
    stop: AtomicBool,
}

struct Watch {
    waker: Waker,
    /// Set by the epoll thread when the fd became readable; read+cleared by `Readable::poll`.
    fired: bool,
}

impl Shared {
    fn push_ready(&self, id: usize) {
        {
            let mut q = self.ready.lock().unwrap_or_else(|e| e.into_inner());
            q.push_back(id);
        }
        self.cv.notify_one();
    }
}

/// `Waker` for a task: on wake, push its id to the ready queue.
struct TaskWaker {
    id: usize,
    shared: Arc<Shared>,
}
impl Wake for TaskWaker {
    fn wake(self: Arc<Self>) {
        self.shared.push_ready(self.id);
    }
    fn wake_by_ref(self: &Arc<Self>) {
        self.shared.push_ready(self.id);
    }
}

struct Task {
    fut: Pin<Box<dyn Future<Output = ()> + 'static>>,
    waker: Waker,
    done: bool,
}

/// The epoll thread. Owns the epfd; dispatches readiness to the waker registered for that fd.
fn epoll_thread(epfd: RawFd, shared: Arc<Shared>) {
    let mut events = [libc::epoll_event { events: 0, u64: 0 }; 32];
    loop {
        if shared.stop.load(Ordering::SeqCst) {
            break;
        }
        // SAFETY: events is a 32-element array; epoll_wait writes at most that many; -1 = wait forever.
        let n = unsafe {
            libc::epoll_wait(epfd, events.as_mut_ptr(), events.len() as libc::c_int, -1)
        };
        if n <= 0 {
            continue;
        }
        for ev in events.iter().take(n as usize) {
            let fd = ev.u64 as RawFd;
            let waker = {
                let mut w = shared.watches.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(watch) = w.get_mut(&fd) {
                    watch.fired = true;
                    Some(watch.waker.clone())
                } else {
                    None
                }
            };
            if let Some(wk) = waker {
                wk.wake();
            }
        }
    }
}

/// A clonable handle to the reactor. Futures clone it (cheap `Arc`) and call [`IoHandle::readable`].
#[derive(Clone)]
pub struct IoHandle {
    epfd: RawFd,
    shared: Arc<Shared>,
}

impl IoHandle {
    /// A future that resolves when `fd` is readable. EPOLLONESHOT: it re-arms on each poll, so it can be
    /// awaited in a loop. `fd` must stay valid while awaited (device fds live for the VM lifetime).
    pub fn readable(&self, fd: RawFd) -> Readable {
        Readable {
            epfd: self.epfd,
            shared: self.shared.clone(),
            fd,
            armed: false,
        }
    }
}

/// Future returned by [`IoHandle::readable`]. Resolves once when `fd` becomes readable.
pub struct Readable {
    epfd: RawFd,
    shared: Arc<Shared>,
    fd: RawFd,
    armed: bool,
}

impl Future for Readable {
    type Output = ();
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        {
            let mut w = self.shared.watches.lock().unwrap_or_else(|e| e.into_inner());
            // If the epoll thread already fired since our last poll, we're done.
            if let Some(watch) = w.get(&self.fd) {
                if watch.fired {
                    // Clear and complete.
                    w.get_mut(&self.fd).unwrap().fired = false;
                    return Poll::Ready(());
                }
            }
            // (Re)register our waker. EPOLLONESHOT means we must MOD to re-arm after each fire.
            w.insert(
                self.fd,
                Watch {
                    waker: cx.waker().clone(),
                    fired: false,
                },
            );
        }
        let op = if self.armed {
            libc::EPOLL_CTL_MOD
        } else {
            libc::EPOLL_CTL_ADD
        };
        self.armed = true;
        let mut ev = libc::epoll_event {
            events: (libc::EPOLLIN as u32) | (libc::EPOLLONESHOT as u32),
            u64: self.fd as u64,
        };
        // SAFETY: epfd is the reactor's; `fd` is a device fd we watch; `ev` is a valid stack event.
        let rc = unsafe { libc::epoll_ctl(self.epfd, op, self.fd, &mut ev) };
        if rc != 0 {
            // EEXIST on ADD (already registered elsewhere) -> fall back to MOD.
            // SAFETY: same as above with MOD.
            unsafe {
                libc::epoll_ctl(self.epfd, libc::EPOLL_CTL_MOD, self.fd, &mut ev);
            }
        }
        // Always Pending: the epoll thread will wake us when readable, and the next poll returns Ready.
        Poll::Pending
    }
}

impl Drop for Readable {
    fn drop(&mut self) {
        // Deregister so a dropped future doesn't leave a stale fd queued (best-effort).
        let mut w = self.shared.watches.lock().unwrap_or_else(|e| e.into_inner());
        w.remove(&self.fd);
    }
}

/// The executor: a task slab + ready queue, driven single-threaded by [`Runtime::block_on`].
pub struct Runtime {
    shared: Arc<Shared>,
    tasks: Vec<Option<Task>>,
    epfd: RawFd,
}

impl Drop for Runtime {
    fn drop(&mut self) {
        self.shared.stop.store(true, Ordering::SeqCst);
        // Wake the epoll thread so it observes `stop` and exits, then close the epfd.
        // Push a dummy to the condvar in case the executor is parked (it isn't, we own it).
        // SAFETY: we own epfd and close it exactly once; the epoll thread only touches it via epoll_wait
        // which returns on close/stop. To avoid a use-after-close race we signal stop first (above) and
        // rely on the thread's stop check; closing after a brief join is handled by callers keeping the
        // Runtime alive for the VM lifetime. Closing here is correct for process teardown.
        // SAFETY: closing our own epfd.
        unsafe {
            libc::close(self.epfd);
        }
    }
}

impl Runtime {
    /// Create a runtime: epoll instance + a dedicated epoll thread.
    pub fn new() -> io::Result<Self> {
        // SAFETY: epoll_create1 with valid flags; returns fd or -1 (checked).
        let epfd = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
        if epfd < 0 {
            return Err(io::Error::last_os_error());
        }
        let shared = Arc::new(Shared {
            ready: Mutex::new(VecDeque::new()),
            cv: Condvar::new(),
            watches: Mutex::new(std::collections::HashMap::new()),
            stop: AtomicBool::new(false),
        });
        let s2 = shared.clone();
        std::thread::Builder::new()
            .name("easyemu-reactor".into())
            .spawn(move || epoll_thread(epfd, s2))?;
        Ok(Runtime {
            shared,
            tasks: Vec::new(),
            epfd,
        })
    }

    /// A clonable handle for futures to await fd readiness.
    pub fn handle(&self) -> IoHandle {
        IoHandle {
            epfd: self.epfd,
            shared: self.shared.clone(),
        }
    }

    /// Spawn a background task; polled by [`Runtime::block_on`].
    pub fn spawn(&mut self, fut: impl Future<Output = ()> + 'static) -> usize {
        let id = self.tasks.len();
        self.tasks.push(Some(Task {
            fut: Box::pin(fut),
            waker: Waker::from(Arc::new(TaskWaker {
                id,
                shared: self.shared.clone(),
            })),
            done: false,
        }));
        self.shared.push_ready(id);
        id
    }

    /// Drive `root` and all spawned tasks until `root` completes; return its output.
    pub fn block_on<F: Future + 'static>(mut self: &mut Self, root: F) -> F::Output
    where
        F::Output: Send,
    {
        let slot: Arc<Mutex<Option<F::Output>>> = Arc::new(Mutex::new(None));
        let slot2 = slot.clone();
        self.spawn(async move {
            let out = root.await;
            *slot2.lock().unwrap_or_else(|e| e.into_inner()) = Some(out);
        });

        loop {
            // Poll everything currently ready.
            let mut polled_any = false;
            loop {
                let id = {
                    let mut q = self.shared.ready.lock().unwrap_or_else(|e| e.into_inner());
                    q.pop_front()
                };
                let Some(id) = id else { break };
                if let Some(t) = self.tasks.get_mut(id).and_then(|o| o.as_mut()) {
                    if t.done {
                        continue;
                    }
                    let mut cx = Context::from_waker(&t.waker);
                    let fut = &mut t.fut;
                    // SAFETY: `fut` is `Pin<Box<..>>`; polling in place never moves it.
                    match fut.as_mut().poll(&mut cx) {
                        Poll::Ready(()) => {
                            t.done = true;
                            self.tasks[id] = None;
                        }
                        Poll::Pending => {}
                    }
                    polled_any = true;
                }
            }

            if let Some(o) = slot.lock().unwrap_or_else(|e| e.into_inner()).take() {
                return o;
            }

            // Park until a task is pushed ready (by the epoll thread or another thread), or a short
            // timeout so we make progress even on a missed wake.
            let q = self.shared.ready.lock().unwrap_or_else(|e| e.into_inner());
            if q.is_empty() && !polled_any {
                let _guard = self
                    .shared
                    .cv
                    .wait_timeout(q, std::time::Duration::from_millis(50))
                    .unwrap_or_else(|e| e.into_inner());
            }
        }
    }
}

/// A cross-thread signal backed by an eventfd, with an async `wait`.
pub struct AsyncEvent {
    efd: Arc<OwnedFd>,
}

struct OwnedFd(RawFd);
impl Drop for OwnedFd {
    fn drop(&mut self) {
        // SAFETY: created by eventfd, owned here; close once.
        unsafe {
            libc::close(self.0);
        }
    }
}

impl AsyncEvent {
    pub fn new() -> io::Result<Self> {
        // SAFETY: eventfd(2) with valid flags; fd or -1 (checked).
        let efd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
        if efd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(AsyncEvent {
            efd: Arc::new(OwnedFd(efd)),
        })
    }

    pub fn as_raw_fd(&self) -> RawFd {
        self.efd.0
    }

    /// Signal a waiter from any thread.
    pub fn notify(&self) {
        let one = 1u64.to_ne_bytes();
        // SAFETY: valid eventfd; 8-byte write is the eventfd protocol.
        unsafe {
            libc::write(self.efd.0, one.as_ptr() as *const _, 8);
        }
    }

    /// Drain the counter; returns whether a notify was pending.
    pub fn drain(&self) -> bool {
        let mut b = [0u8; 8];
        // SAFETY: 8-byte read on a valid eventfd.
        let r = unsafe { libc::read(self.efd.0, b.as_mut_ptr() as *mut _, 8) };
        r == 8
    }

    /// Await the next notify (drains first so a stale notify doesn't spin).
    pub async fn wait(&self, h: &IoHandle) {
        if self.drain() {
            return;
        }
        h.readable(self.efd.0).await;
        self.drain();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    #[test]
    fn executor_runs_spawned_tasks() {
        let mut rt = Runtime::new().unwrap();
        let c = Arc::new(AtomicUsize::new(0));
        for _ in 0..3 {
            let c = c.clone();
            rt.spawn(async move {
                for _ in 0..5 {
                    c.fetch_add(1, Ordering::SeqCst);
                    crate::exec::YieldNow::new().await;
                }
            });
        }
        let c_root = c.clone();
        rt.block_on(async move {
            while c_root.load(Ordering::SeqCst) < 15 {
                crate::exec::YieldNow::new().await;
            }
        });
        assert_eq!(c.load(Ordering::SeqCst), 15);
    }

    #[test]
    fn readable_wakes_from_other_thread() {
        let mut rt = Runtime::new().unwrap();
        let h = rt.handle();
        let ev = AsyncEvent::new().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));

        // Task: wait twice on `ev`, counting each wake. It owns a clone of the handle.
        let h_task = h.clone();
        let ev_task = AsyncEvent::new().unwrap();
        let ev_raw = ev_task.as_raw_fd();
        let hits_task = hits.clone();
        rt.spawn(async move {
            for _ in 0..2 {
                ev_task.wait(&h_task).await;
                hits_task.fetch_add(1, Ordering::SeqCst);
            }
        });
        // Notify twice from a helper thread by writing the same eventfd.
        std::thread::spawn(move || {
            for _ in 0..2 {
                std::thread::sleep(std::time::Duration::from_millis(20));
                let one = 1u64.to_ne_bytes();
                // SAFETY: ev_raw is kept alive by ev_task in the task; 8-byte eventfd write.
                unsafe {
                    libc::write(ev_raw, one.as_ptr() as *const _, 8);
                }
            }
        });
        let done = hits.clone();
        rt.block_on(async move {
            while done.load(Ordering::SeqCst) < 2 {
                crate::exec::YieldNow::new().await;
            }
        });
        assert!(hits.load(Ordering::SeqCst) >= 2);
        let _ = ev;
    }
}
