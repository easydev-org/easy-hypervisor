//! Process-wide VM control: stop/pause/resume/wake signalling and signal-handler installation.
//!
//! These are the "control plane" of a running VM. They intentionally live behind process-global
//! statics (single-VM-per-process model): a supervisor or the daemon's control API flips a flag and
//! kicks the BSP vCPU out of `KVM_RUN` (SIGUSR1) so the run loop notices promptly. `lib.rs` re-exports
//! everything here (`pub use control::*`) so existing callers (`crate::request_stop`, ...) are
//! unchanged — this module is a pure move, not a behaviour change.
//!
//! Split out of `lib.rs` so the god-module stops carrying the control plane inline. When/if the VMM
//! grows multi-VM support, this state moves into a per-VM handle; until then it stays process-global.

use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};

// ---- shared signalling state ----------------------------------------------------------------

/// The BSP vCPU's pthread id (set by the run loop from its own `pthread_self()`). `0` = not yet running.
/// Control functions below signal it to leave `KVM_RUN`.
pub(crate) static BSP_TID: AtomicU64 = AtomicU64::new(0);
/// Whether KVM_CAP_TSC_DEADLINE_TIMER is usable (set once at VM creation).
pub(crate) static TSC_DEADLINE_OK: AtomicBool = AtomicBool::new(false);
/// The guest's current LAPIC-timer vector (from LAPIC reg 0x320), published by the run loop for the
/// host timer thread to inject. 0 = not yet programmed.
pub(crate) static BSP_TIMER_VEC: AtomicU8 = AtomicU8::new(0);
/// Set by the host timer thread when the guest owes one LVT-timer interrupt. The run loop consumes
/// it in `before_run` (where it owns a fresh LAPIC state) and raises the IRR bit for
/// `BSP_TIMER_VEC`. This is the delivery path that actually wakes a guest parked in `sti; hlt`
/// waiting on its LAPIC timer — MEASURED: KVM_SIGNAL_MSI answers 1 (not delivered) for the same
/// vector, so AROS idled forever at rip=0x17ce198 while never touching the PIT.
pub(crate) static TIMER_IRQ_PENDING: AtomicBool = AtomicBool::new(false);
/// Set by the HTTP `key` handler the moment a keystroke is queued for the guest. The i8042 trace
/// only starts recording after this flips, so a boot-time burst of controller polls (which exhausts
/// any fixed log budget long before a prompt appears) cannot hide the window that matters.
pub static PS2_INJECT_ARMED: AtomicBool = AtomicBool::new(false);
/// Last sampled guest RIP and CR3 (diagnostic; set by the EHYP_RIP_SAMPLE hook in vp.rs). Used to
/// page-table-walk to physical memory and dump the code a spinning guest is executing.
pub(crate) static SAMPLE_RIP: AtomicU64 = AtomicU64::new(0);
pub(crate) static SAMPLE_CR3: AtomicU64 = AtomicU64::new(0);
pub(crate) static SAMPLE_CS: AtomicU64 = AtomicU64::new(0);
/// vCPU thread ids for the stall watchdog (diagnostic).
pub(crate) static AP_TIDS: std::sync::Mutex<Vec<u64>> = std::sync::Mutex::new(Vec::new());
/// Set by the BSP just before it first enters the guest (KVM_RUN). AP threads wait for it so they do
/// not hammer KVM_RUN during the BSP's guest setup, which was one source of an early-boot race.
pub(crate) static BSP_ENTERED_GUEST: AtomicBool = AtomicBool::new(false);

/// Set by the SIGTERM/SIGINT handler. The run loop checks it each iteration and exits cleanly so the
/// MicroVm's destructors run (fds close, the disk overlay flushes) — this is what lets an external
/// supervisor stop a VM without a dirty overlay or a half-serviced virtio queue.
pub static SHUTDOWN: AtomicBool = AtomicBool::new(false);
/// Set by `request_vm_stop()`: stops the CURRENT VM only, WITHOUT marking the whole process as shutting
/// down. The daemon uses this for its `stop` command (tear down the guest, keep serving); SIGTERM uses
/// `SHUTDOWN` instead, which also ends `easy-hypervisor serve`'s loop.
pub static VM_STOP: AtomicBool = AtomicBool::new(false);
/// Set by a guest write to the reset port 0xCF9 (FADT RESET_REG). The BSP vCPU run loop checks it
/// at the top of `run()` and resets the vCPU to the firmware reset vector (a real warm reboot,
/// like qemu). Without it a guest that finishes first-boot setup and requests a reboot (Windows
/// OOBE, OVMF ResetSystem2) stays stuck because the reset write is swallowed.
pub static RESET_REQUESTED: AtomicBool = AtomicBool::new(false);
/// Monotonic warm-reset generation. Every vCPU (BSP and AP threads) reads it in its own run loop:
/// when it changes, the BSP jumps to the firmware reset vector and each AP enters
/// KVM_MP_STATE_UNINITIALIZED and waits for the BSP's INIT/SIPI (qemu machine reset semantics).
/// A single one-shot `take_reset()` flag was WRONG for SMP: only the vCPU that consumed it reset,
/// while the other vCPU kept executing the old kernel concurrently with the re-booted firmware.
pub static RESET_GEN: AtomicU64 = AtomicU64::new(0);
pub fn request_reset() {
    RESET_REQUESTED.store(true, Ordering::SeqCst);
    RESET_GEN.fetch_add(1, Ordering::SeqCst);
    // Wake every AP out of KVM_RUN so its loop re-enters run() and sees the new RESET_GEN (a vCPU
    // parked in HLT inside KVM_RUN would otherwise never check it, and would keep running the old
    // kernel alongside the re-booted firmware).
    if let Ok(tids) = AP_TIDS.lock() {
        for &t in tids.iter() {
            if t != 0 {
                // SAFETY: t came from an AP thread's pthread_self(); pthread_kill only signals it.
                unsafe {
                    libc::pthread_kill(t as libc::pthread_t, libc::SIGUSR1);
                }
            }
        }
    }
}
pub fn take_reset() -> bool {
    RESET_REQUESTED.swap(false, Ordering::SeqCst)
}
/// Set when the guest requested a system reset and the vCPU was moved to the reset vector: the BSP
/// loop consumes it to reset the device model to power-on state (virtio queues/ISR/MSI, PIT, IOAPIC,
/// i8042), the equivalent of qemu's machine reset.
pub static DEVICE_RESET_PENDING: AtomicBool = AtomicBool::new(false);

/// Set by `pause_vm()`; the run loop stops entering KVM_RUN and spin-holds (sleeping) until cleared.
/// Snapshot, and the daemon's pause, use this: the vCPU must be OUTSIDE KVM_RUN so its full state can be
/// read/restored consistently.
pub static PAUSED: AtomicBool = AtomicBool::new(false);

/// A pending hotplug request, serviced by the run loop (which holds `&mut MicroVm`). `Some(path)` = add,
/// `Some("")` = remove. The daemon sets it; the loop applies it in `drive_irq_lines` and clears it.
pub static HOTPLUG_REQ: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

/// Event-driven wake: an eventfd that any producer thread (VNC input, tap RX, serial RX) writes to.
/// A single epoll thread waits on it (blocking, no polling sleep) and kicks the BSP out of KVM_RUN so
/// the run loop drains the queues. This replaces the old `sleep(5ms)` watcher loops.
pub static WAKE_FD: std::sync::OnceLock<std::os::unix::io::RawFd> = std::sync::OnceLock::new();
/// The host-side wake eventfd AND the reactor thread that turns one write into a vCPU kick. This is
/// the single wake primitive: producers call [`wake_bsp`] (or [`notify_wake`]); they never signal a
/// thread directly, and there is no per-call SIGUSR1 on the hot path. KVM_RUN is interrupted by the
/// reactor's kick (SIGUSR1, required because KVM_RUN is a blocking ioctl and has no fd to epoll on);
/// the signal is an implementation detail of the reactor, not something device code knows about.
pub(crate) static WAKE_KICK: std::sync::OnceLock<Box<dyn Fn() + Send + Sync>> = std::sync::OnceLock::new();

/// Install the reactor's kick action (called once from the run loop when it has a BSP thread id).
pub fn install_wake_kick(f: Box<dyn Fn() + Send + Sync>) {
    let _ = WAKE_KICK.set(f);
}

/// Wake the BSP vCPU: write the event-driven wake fd (the reactor turns it into a kick). Falls back
/// to a direct signal only before the run loop has published its thread id.
pub(crate) fn wake_bsp() {
    if WAKE_FD.get().is_some() {
        notify_wake();
    } else {
        kick_bsp();
    }
}

// ---- accessors used elsewhere in the crate -------------------------------------------------

// ---- wake / hotplug ------------------------------------------------------------------------

/// Notify the VMM that an input/net/serial event is pending. Cheap: one 8-byte write to the eventfd.
pub fn notify_wake() {
    if let Some(&fd) = WAKE_FD.get() {
        let one = 1u64.to_ne_bytes();
        // SAFETY: fd is a valid eventfd owned by the process; write of 8 bytes is the eventfd protocol.
        unsafe {
            libc::write(fd, one.as_ptr() as *const _, 8);
        }
    }
}

/// Block until the wake eventfd becomes readable, a short timeout elapses, or shutdown is requested.
/// Used by the PIT timer thread while channel 0 is unprogrammed so it does not poll or kick the
/// vCPU: a guest PIT write calls `notify_wake()`, which wakes this wait immediately.
pub(crate) fn wait_wake_or_timeout(timeout: std::time::Duration) {
    let Some(&fd) = WAKE_FD.get() else {
        std::thread::sleep(timeout);
        return;
    };
    let mut pfd = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
    let ms = timeout.as_millis().min(i32::MAX as u128) as i32;
    // SAFETY: pfd is a valid pollfd for the lifetime of the call; poll(2) only reads/writes it.
    let rc = unsafe { libc::poll(&mut pfd, 1, ms) };
    if rc > 0 && (pfd.revents & libc::POLLIN) != 0 {
        let mut buf = [0u8; 8];
        // SAFETY: read from our own eventfd into a local 8-byte buffer (drains the counter).
        unsafe { libc::read(fd, buf.as_mut_ptr() as *mut _, 8) };
    }
}

/// Dedicated wake eventfd for the split-mode PIT timer thread. Kept SEPARATE from `WAKE_FD`: the
/// vCPU reactor is the only consumer of `WAKE_FD`, and sharing it meant the PIT thread's poll/read
/// could drain a notification before the reactor saw it, losing the BSP kick (MEASURED: FreeBSD
/// microvm hung at "Trying to mount root" after the PIT thread started waiting on WAKE_FD).
pub(crate) static PIT_WAKE_FD: std::sync::OnceLock<std::os::unix::io::RawFd> = std::sync::OnceLock::new();

/// Create the PIT wake eventfd (called once from the split-mode PIT timer thread setup).
pub(crate) fn init_pit_wake_fd() -> Option<std::os::unix::io::RawFd> {
    // SAFETY: eventfd(2) with valid flags returns a new fd or -1.
    let fd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
    if fd < 0 {
        return None;
    }
    let _ = PIT_WAKE_FD.set(fd);
    Some(fd)
}

/// Wake the split-mode PIT timer thread (guest wrote a PIT port so the channel may be armed).
pub(crate) fn notify_pit_wake() {
    if let Some(&fd) = PIT_WAKE_FD.get() {
        let one = 1u64.to_ne_bytes();
        // SAFETY: fd is our valid eventfd; 8-byte write is the eventfd protocol.
        unsafe {
            libc::write(fd, one.as_ptr() as *const _, 8);
        }
    }
}

/// Block the PIT timer thread until notified via `PIT_WAKE_FD`, timeout, or shutdown.
pub(crate) fn wait_pit_wake_or_timeout(timeout: std::time::Duration) {
    let Some(&fd) = PIT_WAKE_FD.get() else {
        std::thread::sleep(timeout);
        return;
    };
    let mut pfd = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
    let ms = timeout.as_millis().min(i32::MAX as u128) as i32;
    // SAFETY: pfd is a valid pollfd for the lifetime of the call; poll(2) only reads/writes it.
    let rc = unsafe { libc::poll(&mut pfd, 1, ms) };
    if rc > 0 && (pfd.revents & libc::POLLIN) != 0 {
        let mut buf = [0u8; 8];
        // SAFETY: read from our own eventfd into a local 8-byte buffer (drains the counter).
        unsafe { libc::read(fd, buf.as_mut_ptr() as *mut _, 8) };
    }
}

/// Dispatch to notify_wake (used by the input queue from VNC etc.).
pub fn wake() {
    notify_wake();
}

/// Ask the run loop to hot-add a disk at the spare slot (empty path = hot-remove).
pub fn request_hotplug(path: &str) {
    *HOTPLUG_REQ.lock().unwrap_or_else(|e| e.into_inner()) = Some(path.to_string());
}

// ---- signals -------------------------------------------------------------------------------

/// A no-op SIGUSR1 handler. Installed by the run loop so the `pthread_kill(SIGUSR1)` wakes used to kick
/// the vCPU out of `KVM_RUN` do not take the default action (terminate); the signal's only job is to
/// interrupt `KVM_RUN` (EINTR).
#[cfg(unix)]
pub(crate) extern "C" fn sigusr1_noop(_sig: libc::c_int) {}

/// SIGTERM/SIGINT handler: mark shutdown and kick the BSP out of KVM_RUN (same SIGUSR1 wake the
/// input watcher uses) so a HLT-parked vCPU notices promptly. Async-signal-safe: only an atomic store
/// and pthread_kill.
#[cfg(unix)]
extern "C" fn sigterm_handler(_sig: libc::c_int) {
    SHUTDOWN.store(true, Ordering::SeqCst);
    let t = BSP_TID.load(Ordering::Relaxed);
    if t != 0 {
        // SAFETY: `t` is a pthread_t the run loop stored from its own pthread_self(); pthread_kill only
        // sends a signal to that thread and takes no user pointer.
        unsafe {
            libc::pthread_kill(t as libc::pthread_t, libc::SIGUSR1);
        }
    }
}

// ---- control API ---------------------------------------------------------------------------

/// Kick the BSP out of KVM_RUN with a direct SIGUSR1 so it re-enters the run loop (reaps devices,
/// injects pending IRQs). Unlike the shared wake eventfd (which coalesces and whose reactor thread can
/// miss the edge), this is a per-call signal to the BSP thread: the worker's virtio-blk completion path
/// uses it so a HLT-parked vCPU is woken for EVERY completion, not just when the coalesced eventfd
/// happens to fire. No-op before the run loop records its tid.
pub fn kick_bsp() {
    let t = BSP_TID.load(Ordering::Relaxed);
    if t != 0 {
        // SAFETY: `t` came from the run loop's pthread_self(); pthread_kill only signals that thread.
        unsafe {
            libc::pthread_kill(t as libc::pthread_t, libc::SIGUSR1);
        }
    }
}

/// Ask a running `MicroVm::run()` to stop cleanly (same flag SIGTERM sets). Used by the daemon's
/// `stop` command. The run loop returns Ok and destructors flush the overlay.
pub fn request_stop() {
    SHUTDOWN.store(true, Ordering::SeqCst);
    let t = BSP_TID.load(Ordering::Relaxed);
    if t != 0 {
        // SAFETY: `t` came from the run loop's pthread_self(); pthread_kill only signals that thread.
        unsafe {
            libc::pthread_kill(t as libc::pthread_t, libc::SIGUSR1);
        }
    }
}

/// Ask the running VM to stop WITHOUT stopping the daemon process. Used by the daemon `stop` command:
/// the current guest is torn down (destructors flush the overlay) but `easy-hypervisor serve` keeps accepting
/// requests, so the slot returns to `not_started` and a later `launch` can start a new guest.
pub fn request_vm_stop() {
    VM_STOP.store(true, Ordering::SeqCst);
    let t = BSP_TID.load(Ordering::Relaxed);
    if t != 0 {
        // SAFETY: `t` came from the run loop's pthread_self(); pthread_kill only signals that thread.
        unsafe {
            libc::pthread_kill(t as libc::pthread_t, libc::SIGUSR1);
        }
    }
}

/// Pause the running VM: the run loop stops re-entering KVM_RUN and holds until `resume_vm()`. The
/// vCPU is kicked out of KVM_RUN (SIGUSR1) so the pause takes effect promptly. Used by snapshot and the
/// daemon's pause; the caller should poll `is_paused()` (or sleep briefly) before reading vCPU state.
pub fn pause_vm() {
    PAUSED.store(true, Ordering::SeqCst);
    let t = BSP_TID.load(Ordering::Relaxed);
    if t != 0 {
        // SAFETY: `t` came from the run loop's pthread_self(); pthread_kill only signals that thread.
        unsafe {
            libc::pthread_kill(t as libc::pthread_t, libc::SIGUSR1);
        }
    }
}

/// Resume after `pause_vm()`.
pub fn resume_vm() {
    PAUSED.store(false, Ordering::SeqCst);
}

/// Whether the VM is currently paused (the run loop is holding outside KVM_RUN).
pub fn is_paused() -> bool {
    PAUSED.load(Ordering::SeqCst)
}

/// Whether a SIGTERM/SIGINT has requested shutdown (used by the daemon's serve loop).
pub fn is_shutdown() -> bool {
    SHUTDOWN.load(Ordering::SeqCst)
}

/// Install the SIGTERM/SIGINT handler early (before VM creation), so a supervisor's stop request during
/// setup is not the default terminate action but sets `SHUTDOWN`: the run loop then sees it and returns
/// Ok, letting destructors flush the overlay and close fds. Safe to call more than once.
pub fn install_signal_handlers() {
    SHUTDOWN.store(false, Ordering::SeqCst);
    PAUSED.store(false, Ordering::SeqCst);
    // SAFETY: `sa` is a zeroed, fully-initialized sigaction for SIGTERM/SIGINT; sigaction reads it for
    // the duration of the call only. The handler is async-signal-safe (atomic store + pthread_kill).
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = sigterm_handler as usize;
        sa.sa_flags = 0;
        libc::sigemptyset(&mut sa.sa_mask);
        libc::sigaction(libc::SIGTERM, &sa, std::ptr::null_mut());
        libc::sigaction(libc::SIGINT, &sa, std::ptr::null_mut());
    }
}
