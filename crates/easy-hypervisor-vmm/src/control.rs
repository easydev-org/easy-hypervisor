//! Per-VM control plane: stop/pause/resume/wake signalling and signal-handler installation.
//!
//! Every piece of mutable VM control state lives in a [`VmContext`] instance owned by the VM (an
//! `Arc<VmContext>` on `MicroVm`, shared with its `DevCtx`, vCPUs and worker threads). There are no
//! process-global control *flags* or "active VM" lookups: a second VM in the same process has its own
//! independent stop, pause, reset, wake, hotplug and snapshot state, and callers act on the context
//! they own.
//!
//! The only process-global state left is the pointer used by the async-signal-safe SIGTERM/SIGINT
//! handler (a signal handler cannot carry user data); it is installed per VM via
//! [`VmContext::install_signal_handlers`] and only stores a shutdown flag + ticks the registered BSP.

use std::sync::atomic::AtomicPtr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};

/// Per-VM control state. One instance per running VM; all fields are interior-mutable so the
/// control API works through `Arc<VmContext>` without a lock.
pub struct VmContext {
    /// The BSP vCPU's pthread id (set by the run loop from its own `pthread_self()`). `0` = not yet running.
    pub(crate) bsp_tid: AtomicU64,
    /// Whether the backend supports an x86 TSC-deadline timer (set once at VM creation).
    pub(crate) tsc_deadline_ok: AtomicBool,
    /// The guest's current LAPIC-timer vector (diagnostic; from LAPIC reg 0x320).
    #[allow(dead_code)]
    pub(crate) bsp_timer_vec: AtomicU8,
    /// Set by the HTTP `key` handler when a keystroke is queued for the guest.
    pub ps2_inject_armed: AtomicBool,
    /// Last sampled guest RIP / CR3 / CS (diagnostic; `EHYP_RIP_SAMPLE`).
    pub(crate) sample_rip: AtomicU64,
    pub(crate) sample_cr3: AtomicU64,
    #[allow(dead_code)]
    pub(crate) sample_cs: AtomicU64,
    /// AP vCPU thread ids (warm-reset broadcast + stall watchdog).
    pub(crate) ap_tids: Mutex<Vec<u64>>,
    /// State handles of the AP vCPUs (each a backend handle for the SAME vCPU, usable only while the
    /// AP thread is parked outside `run`). Snapshots capture/restore through these.
    pub(crate) ap_states: Mutex<Vec<Box<dyn crate::hv::VcpuState + Send>>>,
    /// Number of AP threads currently parked outside `run` because `paused` is set. The BSP
    /// waits for this to reach `ap_expected` before snapshotting/restoring AP state.
    pub(crate) ap_parked: AtomicUsize,
    /// Number of APs that have entered their run loop (so we know how many must park).
    pub(crate) ap_expected: AtomicUsize,
    /// Set by the BSP just before it first enters the guest.
    pub(crate) bsp_entered_guest: AtomicBool,
    /// Set by the SIGTERM/SIGINT handler or `request_stop()`: stop the process/VM cleanly.
    pub(crate) shutdown: AtomicBool,
    /// Set by `request_vm_stop()`: stop the current guest without ending the daemon.
    pub(crate) vm_stop: AtomicBool,
    /// Set by a guest write to the reset port 0xCF9.
    pub(crate) reset_requested: AtomicBool,
    /// Monotonic warm-reset generation (BSP + APs compare it).
    pub(crate) reset_gen: AtomicU64,
    /// Set when a guest-requested reset moved the vCPU to the reset vector; the BSP resets devices.
    pub(crate) device_reset_pending: AtomicBool,
    /// Set by `pause_vm()`; the run loop holds outside KVM_RUN until cleared.
    pub(crate) paused: AtomicBool,
    /// Edge wake for a paused run loop: notified by `resume_vm()` and by a snapshot request so the
    /// BSP services it immediately instead of polling on a sleep timer.
    pub(crate) pause_cv: Condvar,
    pub(crate) pause_lock: Mutex<u64>,
    /// Pending hotplug request serviced by the run loop.
    pub(crate) hotplug_req: Mutex<Option<String>>,
    /// Set together with `hotplug_req`; lets the per-exit IRQ drive skip locking the mutex when idle.
    pub(crate) hotplug_req_pending: AtomicBool,
    /// Pending balloon target (`num_pages`) serviced by the run loop.
    pub(crate) balloon_req: Mutex<Option<u32>>,
    /// Set together with `balloon_req`; lets the per-exit IRQ drive skip locking the mutex when idle.
    pub(crate) balloon_req_pending: AtomicBool,
    /// Set by `request_free_page_hint`; the run loop asks the balloon guest for free-page reports.
    pub(crate) balloon_hint_pending: AtomicBool,
    /// Last observed balloon `actual` page count (read back by the daemon).
    pub(crate) balloon_actual: std::sync::atomic::AtomicU32,
    /// Pending virtio-mem requested size in bytes (`None` = no request).
    pub(crate) mem_req: Mutex<Option<u64>>,
    /// Set together with `mem_req`; lets the per-exit IRQ drive skip locking when idle.
    pub(crate) mem_req_pending: AtomicBool,
    /// Last observed virtio-mem status: `(region, block, plugged, requested)` bytes.
    pub(crate) mem_status: Mutex<Option<(u64, u64, u64, u64)>>,
    /// Future-based host-completion signal (OpenVMM-style device completion future): host producer
    /// threads (net/serial/vsock/snd pacing/blk worker) call `notify_wake()`, which signals this
    /// object; the run-loop reactor awaits it in its `tokio::select!` alongside the wake eventfds.
    pub(crate) host_work: OnceLock<crate::defer::EventSignal>,
    /// Event-driven wake event (input/net/serial producers write, the reactor reads).
    pub(crate) wake_fd: OnceLock<crate::sys::EventFd>,
    /// Dedicated wake event for the split-mode PIT timer thread (separate from `wake_fd`).
    pub(crate) pit_wake_fd: OnceLock<crate::sys::EventFd>,
    /// Backend-provided "kick all vCPUs out of the guest run" callback (WHPX: WHvCancelRunVirtualProcessor;
    /// KVM keeps using the direct signal path below). Installed by the vCPU run loop via `set_kick`.
    pub(crate) kick_cb: OnceLock<Arc<dyn Fn() + Send + Sync>>,
    /// Per-VM snapshot request / result slot (requested from the control thread, serviced by the
    /// BSP loop which owns the vCPU handles).
    pub(crate) snap: Mutex<Option<SnapSlot>>,
    /// Host-side snapshot context, installed once by the run loop.
    pub(crate) snap_host: Mutex<Option<crate::snapshot::HostCtx>>,
    /// Guest-RAM KVM memory slots (`(slot, gpa, size)`), recorded at VM creation so live migration
    /// can toggle `MEM_LOG_DIRTY_PAGES` and read the dirty bitmap per slot.
    pub(crate) ram_slots: Mutex<Vec<(u32, u64, u64)>>,
    /// macOS MPERF/APERF RDMSR fix-up: copied into each vCPU by the run loop.
    pub(crate) mperf_fix: AtomicBool,
}

/// A pending snapshot request (or its completed result) for one VM.
pub(crate) struct SnapSlot {
    pub(crate) req: Option<crate::snapshot::SnapReq>,
    pub(crate) result: Option<Result<(), String>>,
}

impl Default for VmContext {
    fn default() -> Self {
        Self::new()
    }
}

impl VmContext {
    pub fn new() -> Self {
        VmContext {
            bsp_tid: AtomicU64::new(0),
            tsc_deadline_ok: AtomicBool::new(false),
            bsp_timer_vec: AtomicU8::new(0),
            ps2_inject_armed: AtomicBool::new(false),
            sample_rip: AtomicU64::new(0),
            sample_cr3: AtomicU64::new(0),
            sample_cs: AtomicU64::new(0),
            ap_tids: Mutex::new(Vec::new()),
            ap_states: Mutex::new(Vec::new()),
            ap_parked: AtomicUsize::new(0),
            ap_expected: AtomicUsize::new(0),
            bsp_entered_guest: AtomicBool::new(false),
            shutdown: AtomicBool::new(false),
            vm_stop: AtomicBool::new(false),
            reset_requested: AtomicBool::new(false),
            reset_gen: AtomicU64::new(0),
            device_reset_pending: AtomicBool::new(false),
            paused: AtomicBool::new(false),
            pause_cv: Condvar::new(),
            pause_lock: Mutex::new(0),
            hotplug_req: Mutex::new(None),
            hotplug_req_pending: AtomicBool::new(false),
            balloon_req: Mutex::new(None),
            balloon_req_pending: AtomicBool::new(false),
            balloon_hint_pending: AtomicBool::new(false),
            balloon_actual: std::sync::atomic::AtomicU32::new(0),
            mem_req: Mutex::new(None),
            mem_req_pending: AtomicBool::new(false),
            mem_status: Mutex::new(None),
            host_work: OnceLock::new(),
            wake_fd: OnceLock::new(),
            pit_wake_fd: OnceLock::new(),
            kick_cb: OnceLock::new(),
            snap: Mutex::new(None),
            snap_host: Mutex::new(None),
            ram_slots: Mutex::new(Vec::new()),
            mperf_fix: AtomicBool::new(false),
        }
    }

    /// Install the backend's "kick every vCPU out of the guest run" callback (WHPX cancellation /
    /// KVM signal). Idempotent.
    pub fn set_kick(&self, cb: Arc<dyn Fn() + Send + Sync>) {
        let _ = self.kick_cb.set(cb);
    }

    /// Kick one vCPU thread out of the guest run.
    fn kick_tid(&self, t: u64) {
        if t == 0 {
            return;
        }
        if let Some(cb) = self.kick_cb.get() {
            cb();
            return;
        }
        #[cfg(unix)]
        unsafe {
            // SAFETY: `t` came from the run loop's pthread_self(); pthread_kill only signals that thread.
            libc::pthread_kill(t as libc::pthread_t, libc::SIGUSR1);
        }
    }

    /// Kick the BSP out of the backend run loop. No-op before the run loop records its tid.
    pub fn kick_bsp(&self) {
        let t = self.bsp_tid.load(Ordering::Relaxed);
        self.kick_tid(t);
    }

    /// Kick every registered AP vCPU thread.
    pub fn kick_aps(&self) {
        let tids: Vec<u64> = self
            .ap_tids
            .lock()
            .map(|g| g.iter().copied().collect())
            .unwrap_or_default();
        for t in tids {
            self.kick_tid(t);
        }
    }

    /// The future-based host-completion signal (created on first access).
    pub fn host_work_signal(&self) -> crate::defer::EventSignal {
        self.host_work.get_or_init(crate::defer::EventSignal::new).clone()
    }

    /// Notify the VMM that an input/net/serial event is pending (completion future + wake event).
    pub fn notify_wake(&self) {
        if let Some(sig) = self.host_work.get() {
            sig.signal();
        }
        if let Some(ev) = self.wake_fd.get() {
            crate::sys::write_event(ev.as_raw_fd());
        }
    }

    /// Wake the BSP: via the wake eventfd when the reactor is up, else a direct signal.
    pub fn wake_bsp(&self) {
        if self.wake_fd.get().is_some() {
            self.notify_wake();
        } else {
            self.kick_bsp();
        }
    }

    /// A `'static` closure that notifies this VM's wake path (for host producer threads).
    pub fn wake_callback(self: &Arc<Self>) -> Arc<dyn Fn() + Send + Sync> {
        let c = self.clone();
        Arc::new(move || c.notify_wake())
    }

    /// Create the dedicated split-mode PIT wake event (idempotent).
    pub fn init_pit_wake_fd(&self) -> Option<crate::RawFd> {
        if let Some(ev) = self.pit_wake_fd.get() {
            return Some(ev.as_raw_fd());
        }
        let ev = crate::sys::EventFd::new(crate::sys::EFD_NONBLOCK).ok()?;
        let raw = ev.as_raw_fd();
        let _ = self.pit_wake_fd.set(ev);
        Some(raw)
    }

    /// Wake the split-mode PIT timer thread (guest wrote a PIT port so the channel may be armed).
    pub fn notify_pit_wake(&self) {
        if let Some(ev) = self.pit_wake_fd.get() {
            crate::sys::write_event(ev.as_raw_fd());
        }
    }

    /// Block the PIT timer thread until notified via `pit_wake_fd`, timeout, or shutdown.
    pub fn wait_pit_wake_or_timeout(&self, timeout: std::time::Duration) {
        let Some(ev) = self.pit_wake_fd.get() else {
            std::thread::sleep(timeout);
            return;
        };
        crate::sys::wait_event_timeout(ev.as_raw_fd(), timeout);
    }

    /// Guest requested a system reset (0xCF9): bump the generation and wake every AP.
    pub fn request_reset(&self) {
        self.reset_requested.store(true, Ordering::SeqCst);
        self.reset_gen.fetch_add(1, Ordering::SeqCst);
        self.kick_aps();
        // ALSO kick the BSP: the 0xCF9 write can come from an AP while the BSP spins in the old
        // kernel with interrupts disabled; without a wake the BSP never leaves the guest run, never
        // sees reset_requested, and the VM hangs with half the CPUs reset.
        self.kick_bsp();
    }

    /// Consume a pending one-shot reset request (BSP).
    pub fn take_reset(&self) -> bool {
        self.reset_requested.swap(false, Ordering::SeqCst)
    }

    /// Ask the running VM to stop cleanly (sets shutdown and wakes the BSP).
    pub fn request_stop(&self) {
        self.shutdown.store(true, Ordering::SeqCst);
        self.wake_paused();
        self.kick_bsp();
    }

    /// Stop the current guest without stopping the daemon.
    pub fn request_vm_stop(&self) {
        self.vm_stop.store(true, Ordering::SeqCst);
        self.wake_paused();
        self.kick_bsp();
    }

    /// Pause the running VM (vCPU holds outside KVM_RUN until `resume_vm`).
    pub fn pause_vm(&self) {
        self.paused.store(true, Ordering::SeqCst);
        self.kick_bsp();
        // Also interrupt parked APs so they leave the guest run and see the pause flag.
        self.kick_aps();
    }

    /// Wake a paused BSP loop (new snapshot request arrived).
    pub fn wake_paused(&self) {
        let _g = self.pause_lock.lock().unwrap_or_else(|e| e.into_inner());
        self.pause_cv.notify_all();
    }

    /// Notify waiters that an AP parked/unparked (used by snapshot::wait_aps_parked).
    pub fn wake_aps(&self) {
        let _g = self.pause_lock.lock().unwrap_or_else(|e| e.into_inner());
        self.pause_cv.notify_all();
    }

    /// Wait until `pred` is true or `timeout` elapses, woken by pause_cv (AP park/unpark, resume).
    pub fn wait_until(&self, timeout: std::time::Duration, pred: impl Fn() -> bool) -> bool {
        let deadline = std::time::Instant::now() + timeout;
        let mut g = self.pause_lock.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if pred() {
                return true;
            }
            let now = std::time::Instant::now();
            if now >= deadline {
                return pred();
            }
            let (ng, _) = self.pause_cv.wait_timeout(g, deadline - now).unwrap_or_else(|e| e.into_inner());
            g = ng;
        }
    }

    /// Wait while paused, with a timeout (so shutdown/stop flags are still observed).
    pub fn wait_paused(&self, timeout: std::time::Duration) {
        let g = self.pause_lock.lock().unwrap_or_else(|e| e.into_inner());
        if self.paused.load(Ordering::SeqCst) {
            let _ = self.pause_cv.wait_timeout(g, timeout);
        }
    }

    /// Resume after `pause_vm`.
    pub fn resume_vm(&self) {
        self.paused.store(false, Ordering::SeqCst);
        self.wake_paused();
        // Kick the BSP out of the guest run once so the loop runs `on_interrupt` -> `drive_irq_lines`
        // (pumps queued RX frames such as the post-restore RST and raises their IRQ).
        self.kick_bsp();
        self.kick_aps();
    }

    /// Last sampled guest RIP/CR3 (diagnostic; populated when EHYP_RIP_SAMPLE is on, else 0).
    pub fn sampled_pc(&self) -> (u64, u64) {
        (
            self.sample_rip.load(Ordering::Relaxed),
            self.sample_cr3.load(Ordering::Relaxed),
        )
    }

    pub fn is_paused(&self) -> bool {
        self.paused.load(Ordering::SeqCst)
    }

    pub fn is_shutdown(&self) -> bool {
        self.shutdown.load(Ordering::SeqCst)
    }

    /// Ask the run loop to hot-add a disk at the spare slot (empty path = hot-remove).
    pub fn request_hotplug(&self, path: &str) {
        *self.hotplug_req.lock().unwrap_or_else(|e| e.into_inner()) = Some(path.to_string());
        self.hotplug_req_pending.store(true, Ordering::Release);
    }

    /// Ask the balloon device to inflate to `pages` (config `num_pages`), serviced by the run loop.
    pub fn request_balloon(&self, pages: u32) {
        *self.balloon_req.lock().unwrap_or_else(|e| e.into_inner()) = Some(pages);
        self.balloon_req_pending.store(true, Ordering::Release);
        self.kick_bsp();
    }

    /// Ask the balloon guest to report free pages via FREE_PAGE_HINT (queue 3).
    pub fn request_free_page_hint(&self) {
        self.balloon_hint_pending.store(true, Ordering::Release);
        self.kick_bsp();
    }

    /// Last observed balloon `actual` page count.
    pub fn balloon_actual(&self) -> u32 {
        self.balloon_actual.load(Ordering::SeqCst)
    }

    /// Ask virtio-mem to set its requested size to `size` bytes (0 = unplug everything).
    pub fn request_mem_size(&self, size: u64) {
        *self.mem_req.lock().unwrap_or_else(|e| e.into_inner()) = Some(size);
        self.mem_req_pending.store(true, Ordering::Release);
        self.kick_bsp();
    }

    /// Last observed virtio-mem status: `(region, block, plugged, requested)` bytes.
    pub fn mem_status(&self) -> Option<(u64, u64, u64, u64)> {
        *self.mem_status.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Install the SIGTERM/SIGINT handler for this VM. Safe to call more than once.
    pub fn install_signal_handlers(self: &Arc<Self>) {
        install_signal_handlers(self);
    }
}

// ---- signal handler registry -----------------------------------------------------------------
//
// A signal handler cannot take user data, so the handler resolves the VM through this single
// atomic pointer. It is written only by `install_signal_handlers` (one VM per process in the
// supervised/CLI shapes) and holds a leaked Arc so the pointer is valid for the process lifetime.

static SIG_CTX: AtomicPtr<VmContext> = AtomicPtr::new(std::ptr::null_mut());
/// Process-wide shutdown flag set by SIGTERM/SIGINT (the CLI's own `serve`/`supervise` loops check
/// it; VM state itself stays per-`VmContext`).
static PROCESS_SHUTDOWN: AtomicBool = AtomicBool::new(false);

/// True once the process received SIGTERM/SIGINT (or `mark_process_shutdown`).
pub fn process_shutdown() -> bool {
    PROCESS_SHUTDOWN.load(Ordering::SeqCst)
}

/// Mark the process for shutdown (used by the supervisor's `stop` command).
pub fn mark_process_shutdown() {
    PROCESS_SHUTDOWN.store(true, Ordering::SeqCst);
}

/// SIGTERM/SIGINT handler: mark shutdown and kick the VM's BSP out of KVM_RUN.
/// Async-signal-safe: atomic store + pthread_kill on the registered context.
#[cfg(unix)]
extern "C" fn sigterm_handler(_sig: libc::c_int) {
    PROCESS_SHUTDOWN.store(true, Ordering::SeqCst);
    let p = SIG_CTX.load(Ordering::SeqCst);
    if !p.is_null() {
        // SAFETY: the pointer holds a leaked Arc<ArcInner>; valid for the process lifetime.
        let ctx = unsafe { &*p };
        ctx.shutdown.store(true, Ordering::SeqCst);
        let t = ctx.bsp_tid.load(Ordering::Relaxed);
        if t != 0 {
            // SAFETY: `t` is a pthread_t stored from the run loop's pthread_self().
            unsafe {
                libc::pthread_kill(t as libc::pthread_t, libc::SIGUSR1);
            }
        }
    }
}

/// A no-op SIGUSR1 handler (interrupts KVM_RUN).
#[cfg(unix)]
pub(crate) extern "C" fn sigusr1_noop(_sig: libc::c_int) {}

/// Install the SIGTERM/SIGINT handler for `ctx`. Safe to call more than once.
#[cfg(unix)]
pub fn install_signal_handlers(ctx: &Arc<VmContext>) {
    let prev = SIG_CTX.swap(Arc::into_raw(ctx.clone()) as *mut VmContext, Ordering::SeqCst);
    if !prev.is_null() && prev as *const VmContext != Arc::as_ptr(ctx) {
        // SAFETY: `prev` was produced by Arc::into_raw in a previous call.
        drop(unsafe { Arc::from_raw(prev) });
    }
    // SAFETY: `sa` is a zeroed, fully-initialized sigaction for SIGTERM/SIGINT; sigaction reads it for
    // the duration of the call only. The handler is async-signal-safe (atomic store + pthread_kill).
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = sigterm_handler as *const () as usize;
        sa.sa_flags = 0;
        libc::sigemptyset(&mut sa.sa_mask);
        libc::sigaction(libc::SIGTERM, &sa, std::ptr::null_mut());
        libc::sigaction(libc::SIGINT, &sa, std::ptr::null_mut());
    }
}

/// Windows: Ctrl+C / Ctrl+Break (and console close) set the process shutdown flag so `serve`'s loop
/// and the vCPU reactor notice a stop request. The handler only uses atomics (async-safe enough for
/// a console control handler).
#[cfg(windows)]
unsafe extern "system" fn console_ctrl_handler(_ctrl_type: u32) -> i32 {
    // CTRL_C_EVENT=0, CTRL_BREAK_EVENT=1, CTRL_CLOSE_EVENT=2, CTRL_LOGOFF_EVENT=5, CTRL_SHUTDOWN_EVENT=6
    PROCESS_SHUTDOWN.store(true, Ordering::SeqCst);
    let p = SIG_CTX.load(Ordering::SeqCst);
    if !p.is_null() {
        let ctx = unsafe { &*p };
        ctx.shutdown.store(true, Ordering::SeqCst);
    }
    1 // handled
}

#[cfg(windows)]
pub fn install_signal_handlers(ctx: &Arc<VmContext>) {
    use windows_sys::Win32::System::Console::SetConsoleCtrlHandler;
    // Keep the latest context pinned for the console handler; previous leaked pointers are tiny
    // and only exist across repeated installs (one per process in practice).
    let prev = SIG_CTX.swap(Arc::into_raw(ctx.clone()) as *mut VmContext, Ordering::SeqCst);
    if !prev.is_null() && prev as *const VmContext != Arc::as_ptr(ctx) {
        drop(unsafe { Arc::from_raw(prev) });
    }
    // SAFETY: the handler is a valid extern "system" fn; registering it is idempotent.
    unsafe {
        SetConsoleCtrlHandler(Some(console_ctrl_handler), 1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vm_context_state_is_per_instance() {
        let a = VmContext::new();
        let b = VmContext::new();
        a.pause_vm();
        a.request_vm_stop();
        a.request_reset();
        assert!(a.is_paused());
        assert!(a.vm_stop.load(Ordering::SeqCst));
        assert!(a.take_reset());
        assert!(!a.take_reset());
        assert!(!b.is_paused());
        assert!(!b.vm_stop.load(Ordering::SeqCst));
        assert!(!b.take_reset());
        assert_eq!(b.reset_gen.load(Ordering::SeqCst), 0);
        assert_eq!(a.reset_gen.load(Ordering::SeqCst), 1);
        a.resume_vm();
        assert!(!a.is_paused());
    }

    #[test]
    fn two_contexts_have_independent_requests() {
        let a = Arc::new(VmContext::new());
        let b = Arc::new(VmContext::new());
        a.request_hotplug("/tmp/x.raw");
        a.request_balloon(64);
        assert_eq!(a.hotplug_req.lock().unwrap().as_deref(), Some("/tmp/x.raw"));
        assert!(b.hotplug_req.lock().unwrap().is_none());
        assert_eq!(*a.balloon_req.lock().unwrap(), Some(64));
        assert!(b.balloon_req.lock().unwrap().is_none());
        assert!(!b.hotplug_req_pending.load(Ordering::SeqCst));
    }
}
