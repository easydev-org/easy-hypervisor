//! Per-VM control plane: stop/pause/resume/wake signalling and signal-handler installation.
//!
//! Every piece of mutable VM control state lives in a [`VmContext`] instance owned by the VM (an
//! `Arc<VmContext>` on `MicroVm`, shared with its `DevCtx`, vCPUs and worker threads). There are no
//! process-global control *flags*: a second VM in the same process has its own independent stop,
//! pause, reset, wake and hotplug state.
//!
//! Because the CLI and diagnostics still call free functions (`request_vm_stop`, `notify_wake`,
//! ...), the module keeps a process-level registry of the *currently active* VM context. The free
//! functions are thin delegates to that registered instance; the SIGTERM/SIGINT handler also acts
//! on it. Registering is done by `MicroVm::run` (and by the daemon before spawning the run thread)
//! so the handler always targets the live VM.

use std::sync::atomic::{AtomicBool, AtomicPtr, AtomicU64, AtomicU8, AtomicUsize, Ordering};

/// Whether the KVM vCPU should answer forwarded IA32_MPERF/APERF RDMSR (macOS recipe).
pub static MPERF_FIX: AtomicBool = AtomicBool::new(false);
use std::sync::{Arc, Condvar, Mutex, OnceLock};

/// Per-VM control state. One instance per running VM; all fields are interior-mutable so the
/// control API works through `Arc<VmContext>` without a lock.
pub struct VmContext {
    /// The BSP vCPU's pthread id (set by the run loop from its own `pthread_self()`). `0` = not yet running.
    pub(crate) bsp_tid: AtomicU64,
    /// Whether KVM_CAP_TSC_DEADLINE_TIMER is usable (set once at VM creation).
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
    /// Dup'd RAWFDS of the AP vCPU fds, in vCPU-id order (index 0 = vCPU 1). Snapshot save/restore
    /// builds a temporary `VcpuFd` from each dup and uses GET/SET_REGS etc. while the APs are parked
    /// outside KVM_RUN by the pause flag. Never call `run()` on them.
    pub(crate) ap_vcpu_fds: Mutex<Vec<std::os::unix::io::RawFd>>,
    /// Number of AP threads currently parked outside KVM_RUN because `paused` is set. The BSP
    /// waits for this to reach `ap_expected` before snapshotting/restoring AP state.
    pub(crate) ap_parked: AtomicUsize,
    /// Number of APs that have entered their run loop (so we know how many must park).
    pub(crate) ap_expected: AtomicUsize,
    /// Set by the BSP just before it first enters the guest (KVM_RUN).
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
    /// Edge wake for a paused run loop: notified by `resume_vm()` and by `snapshot::request_save/load`
    /// so the BSP services a pending snapshot immediately instead of polling on a sleep timer.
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
    /// This is the device-completion-future path: the reactor task is notified by a waker, not
    /// only by an eventfd write.
    pub(crate) host_work: OnceLock<crate::defer::EventSignal>,
    /// Event-driven wake eventfd (input/net/serial producers write, the reactor reads).
    pub(crate) wake_fd: OnceLock<std::os::unix::io::RawFd>,
    /// The reactor's kick action (called with the BSP tid).
    pub(crate) wake_kick: OnceLock<Box<dyn Fn() + Send + Sync>>,
    /// Dedicated wake eventfd for the split-mode PIT timer thread (separate from `wake_fd`).
    pub(crate) pit_wake_fd: OnceLock<std::os::unix::io::RawFd>,
    /// Base GSI routing table installed at VM creation (kept so dynamic routes can be added without
    /// losing the IRQCHIP/PIC/MSI reservations). Serialized by `routes_lock`.
    pub(crate) base_routes: Mutex<Vec<kvm_bindings::kvm_irq_routing_entry>>,
    /// Extra MSI routes added at runtime for direct irqfd vhost-user queues: GSI -> route entry.
    pub(crate) dyn_routes: Mutex<std::collections::BTreeMap<u32, kvm_bindings::kvm_irq_routing_entry>>,
    /// Serializes `KVM_SET_GSI_ROUTING` updates from the BSP and the reactor thread.
    pub(crate) routes_lock: Mutex<()>,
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
            ap_vcpu_fds: Mutex::new(Vec::new()),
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
            wake_kick: OnceLock::new(),
            pit_wake_fd: OnceLock::new(),
            base_routes: Mutex::new(Vec::new()),
            dyn_routes: Mutex::new(std::collections::BTreeMap::new()),
            routes_lock: Mutex::new(()),
        }
    }

    /// Remember the base GSI routing table (called right after it is installed at VM creation).
    pub(crate) fn set_base_routes(&self, entries: Vec<kvm_bindings::kvm_irq_routing_entry>) {
        *self.base_routes.lock().unwrap_or_else(|e| e.into_inner()) = entries;
    }

    /// Add or replace a dynamic MSI route for `gsi` and push the combined table to KVM.
    pub(crate) fn add_msi_route(
        &self,
        vm: &kvm_ioctls::VmFd,
        gsi: u32,
        addr: u64,
        data: u32,
    ) -> Result<(), kvm_ioctls::Error> {
        let mut entry: kvm_bindings::kvm_irq_routing_entry = Default::default();
        entry.gsi = gsi;
        entry.type_ = kvm_bindings::KVM_IRQ_ROUTING_MSI;
        entry.u.msi = kvm_bindings::kvm_irq_routing_msi {
            address_lo: (addr & 0xffff_ffff) as u32,
            address_hi: (addr >> 32) as u32,
            data,
            ..Default::default()
        };
        self.dyn_routes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(gsi, entry);
        self.install_routes(vm)
    }

    /// Remove a dynamic MSI route (keeps the base table intact).
    pub(crate) fn remove_msi_route(&self, vm: &kvm_ioctls::VmFd, gsi: u32) -> Result<(), kvm_ioctls::Error> {
        self.dyn_routes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&gsi);
        self.install_routes(vm)
    }

    /// Push `base_routes + dyn_routes` to KVM. `base_routes` may be empty (split-irqchip machines
    /// populate it from the 24 reservation routes installed at creation).
    pub(crate) fn install_routes(&self, vm: &kvm_ioctls::VmFd) -> Result<(), kvm_ioctls::Error> {
        let _g = self.routes_lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut all: Vec<kvm_bindings::kvm_irq_routing_entry> =
            self.base_routes.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let dynr = self.dyn_routes.lock().unwrap_or_else(|e| e.into_inner());
        for e in dynr.values() {
            // Replace an existing entry with the same GSI (e.g. the split reservation route).
            if let Some(slot) = all.iter_mut().find(|x| x.gsi == e.gsi) {
                *slot = *e;
            } else {
                all.push(*e);
            }
        }
        if all.is_empty() {
            return Ok(());
        }
        let mut routing = kvm_bindings::KvmIrqRouting::new(all.len())
            .map_err(|_| kvm_ioctls::Error::new(libc::EINVAL))?;
        for (slot, ent) in routing.as_mut_slice().iter_mut().zip(all.iter()) {
            *slot = *ent;
        }
        vm.set_gsi_routing(&routing)
    }

    /// Kick the BSP out of KVM_RUN with a direct SIGUSR1. No-op before the run loop records its tid.
    pub fn kick_bsp(&self) {
        let t = self.bsp_tid.load(Ordering::Relaxed);
        if t != 0 {
            // SAFETY: `t` came from the run loop's pthread_self(); pthread_kill only signals that thread.
            unsafe {
                libc::pthread_kill(t as libc::pthread_t, libc::SIGUSR1);
            }
        }
    }

    /// The future-based host-completion signal (created on first access).
    pub fn host_work_signal(&self) -> crate::defer::EventSignal {
        self.host_work.get_or_init(crate::defer::EventSignal::new).clone()
    }

    /// Notify the VMM that an input/net/serial event is pending (completion future + eventfd).
    pub fn notify_wake(&self) {
        if let Some(sig) = self.host_work.get() {
            sig.signal();
        }
        if let Some(&fd) = self.wake_fd.get() {
            let one = 1u64.to_ne_bytes();
            // SAFETY: fd is a valid eventfd owned by the VM; write of 8 bytes is the eventfd protocol.
            unsafe {
                libc::write(fd, one.as_ptr() as *const _, 8);
            }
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

    /// Create the dedicated split-mode PIT wake eventfd (idempotent).
    pub fn init_pit_wake_fd(&self) -> Option<std::os::unix::io::RawFd> {
        if let Some(&fd) = self.pit_wake_fd.get() {
            return Some(fd);
        }
        // SAFETY: eventfd(2) with valid flags returns a new fd or -1.
        let fd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
        if fd < 0 {
            return None;
        }
        let _ = self.pit_wake_fd.set(fd);
        Some(fd)
    }

    /// Wake the split-mode PIT timer thread (guest wrote a PIT port so the channel may be armed).
    pub fn notify_pit_wake(&self) {
        if let Some(&fd) = self.pit_wake_fd.get() {
            let one = 1u64.to_ne_bytes();
            // SAFETY: fd is our valid eventfd; 8-byte write is the eventfd protocol.
            unsafe {
                libc::write(fd, one.as_ptr() as *const _, 8);
            }
        }
    }

    /// Block the PIT timer thread until notified via `pit_wake_fd`, timeout, or shutdown.
    pub fn wait_pit_wake_or_timeout(&self, timeout: std::time::Duration) {
        let Some(&fd) = self.pit_wake_fd.get() else {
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

    /// Guest requested a system reset (0xCF9): bump the generation and wake every AP.
    pub fn request_reset(&self) {
        self.reset_requested.store(true, Ordering::SeqCst);
        self.reset_gen.fetch_add(1, Ordering::SeqCst);
        if let Ok(tids) = self.ap_tids.lock() {
            for &t in tids.iter() {
                if t != 0 {
                    // SAFETY: t came from an AP thread's pthread_self(); pthread_kill only signals it.
                    unsafe {
                        libc::pthread_kill(t as libc::pthread_t, libc::SIGUSR1);
                    }
                }
            }
        }
        // ALSO kick the BSP. MEASURED (macOS 15 installer reboot): the 0xCF9 write can come from an AP
        // while the BSP spins in the old kernel with interrupts disabled; without a signal the BSP
        // never leaves KVM_RUN, never sees reset_requested, and the VM hangs with half the CPUs reset
        // (RIP ring showed the BSP still in the old kernel at 0xffffff80117938d8). SIGUSR1 makes
        // KVM_RUN return EINTR so the BSP loop runs maybe_warm_reset().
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
        // Also interrupt parked APs so they leave KVM_RUN and see the pause flag.
        if let Ok(tids) = self.ap_tids.lock() {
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

    /// Wake a paused BSP loop (new snapshot request arrived). Called by `snapshot::request_*`.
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

    /// Wait while paused, with a timeout (so shutdown/stop flags are still observed). Returns true
    /// when the pause was cleared (or timeout elapsed and caller should re-check).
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
        // Kick the BSP out of KVM_RUN once so the loop runs `on_interrupt` -> `drive_irq_lines`
        // (pumps queued RX frames such as the post-restore RST and raises their IRQ). Without this
        // an idle guest stays parked in KVM_RUN and never sees the queued frames until its next exit.
        self.kick_bsp();
        if let Ok(tids) = self.ap_tids.lock() {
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

    /// Ask virtio-mem to set its requested size to `size` bytes (0 = unplug everything). Serviced
    /// by the run loop, which raises the device's config-change interrupt.
    pub fn request_mem_size(&self, size: u64) {
        *self.mem_req.lock().unwrap_or_else(|e| e.into_inner()) = Some(size);
        self.mem_req_pending.store(true, Ordering::Release);
        self.kick_bsp();
    }

    /// Last observed virtio-mem status: `(region, block, plugged, requested)` bytes.
    pub fn mem_status(&self) -> Option<(u64, u64, u64, u64)> {
        *self.mem_status.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Install the reactor's kick action.
    pub fn install_wake_kick(&self, f: Box<dyn Fn() + Send + Sync>) {
        let _ = self.wake_kick.set(f);
    }
}

// ---- process-level "active VM" registry (CLI / signal handler delegate) --------------------

static ACTIVE: AtomicPtr<VmContext> = AtomicPtr::new(std::ptr::null_mut());
/// Keeps the registered context alive for the process lifetime (signal handler safety).
static REGISTERED: Mutex<Vec<Arc<VmContext>>> = Mutex::new(Vec::new());
/// Fallback context used before any VM registers (unit tests, early CLI calls).
static FALLBACK: OnceLock<Arc<VmContext>> = OnceLock::new();

fn fallback() -> &'static Arc<VmContext> {
    FALLBACK.get_or_init(|| Arc::new(VmContext::new()))
}

/// Make `ctx` the active VM context (the one the free functions and SIGTERM handler act on).
pub fn register_active(ctx: &Arc<VmContext>) {
    // Keep an owned reference so the raw pointer stays valid even if the caller drops its Arc.
    if let Ok(mut g) = REGISTERED.lock() {
        if !g.iter().any(|c| Arc::ptr_eq(c, ctx)) {
            g.push(ctx.clone());
        }
    }
    ACTIVE.store(Arc::as_ptr(ctx) as *mut VmContext, Ordering::SeqCst);
}

/// The currently registered VM context, or the process fallback if none was registered yet.
pub fn active() -> Arc<VmContext> {
    let p = ACTIVE.load(Ordering::SeqCst);
    if !p.is_null() {
        // SAFETY: `register_active` keeps every registered Arc alive in REGISTERED for the process
        // lifetime, so the pointer is always valid and points to a live VmContext.
        return unsafe { Arc::increment_strong_count(p); Arc::from_raw(p) };
    }
    fallback().clone()
}

/// Reset the active registry (tests only).
pub fn clear_active() {
    ACTIVE.store(std::ptr::null_mut(), Ordering::SeqCst);
}

// ---- free-function compatibility shims (delegate to the active context) ---------------------

/// Kick the BSP out of KVM_RUN (active VM).
pub fn kick_bsp() {
    active().kick_bsp();
}
/// Notify the VMM that an input/net/serial event is pending (active VM).
pub fn notify_wake() {
    active().notify_wake();
}
/// Alias for [`notify_wake`].
pub fn wake() {
    notify_wake();
}
/// Ask the active VM to stop cleanly.
pub fn request_stop() {
    active().request_stop();
}
/// Stop the active guest without ending the daemon.
pub fn request_vm_stop() {
    active().request_vm_stop();
}
/// Pause the active VM.
pub fn pause_vm() {
    active().pause_vm();
}
/// Resume the active VM.
pub fn resume_vm() {
    active().resume_vm();
}
/// Whether the active VM is paused.
pub fn is_paused() -> bool {
    active().is_paused()
}
/// Whether shutdown was requested.
pub fn is_shutdown() -> bool {
    active().is_shutdown()
}
/// Ask the active VM to hotplug a disk.
pub fn request_hotplug(path: &str) {
    active().request_hotplug(path);
}
/// Ask the active VM's balloon to inflate to `pages` pages.
pub fn request_balloon(pages: u32) {
    active().request_balloon(pages);
}
/// Ask the active VM's balloon guest to report free pages (FREE_PAGE_HINT).
pub fn request_free_page_hint() {
    active().request_free_page_hint();
}
/// Last observed balloon actual page count on the active VM.
pub fn balloon_actual() -> u32 {
    active().balloon_actual()
}
/// Ask the active VM's virtio-mem to set its requested size (bytes).
pub fn request_mem_size(size: u64) {
    active().request_mem_size(size);
}
/// Last observed virtio-mem status on the active VM.
pub fn mem_status() -> Option<(u64, u64, u64, u64)> {
    active().mem_status()
}
/// Install the reactor kick on the active VM.
pub fn install_wake_kick(f: Box<dyn Fn() + Send + Sync>) {
    active().install_wake_kick(f);
}
/// Compatibility alias: the old global `SHUTDOWN` flag, now backed by the active context.
pub struct ActiveFlag;
impl ActiveFlag {
    pub fn load(&self, _ord: Ordering) -> bool {
        active().shutdown.load(Ordering::SeqCst)
    }
    pub fn store(&self, v: bool, _ord: Ordering) {
        active().shutdown.store(v, Ordering::SeqCst);
    }
}

// ---- signals -------------------------------------------------------------------------------

/// A no-op SIGUSR1 handler (interrupts KVM_RUN).
#[cfg(unix)]
pub(crate) extern "C" fn sigusr1_noop(_sig: libc::c_int) {}

/// SIGTERM/SIGINT handler: mark shutdown and kick the active VM's BSP out of KVM_RUN.
/// Async-signal-safe: atomic store + pthread_kill on the registered context.
#[cfg(unix)]
extern "C" fn sigterm_handler(_sig: libc::c_int) {
    let p = ACTIVE.load(Ordering::SeqCst);
    if !p.is_null() {
        // SAFETY: registered contexts live for the process lifetime (see `register_active`).
        let ctx = unsafe { &*p };
        ctx.shutdown.store(true, Ordering::SeqCst);
        let t = ctx.bsp_tid.load(Ordering::Relaxed);
        if t != 0 {
            // SAFETY: `t` is a pthread_t stored from the run loop's pthread_self().
            unsafe {
                libc::pthread_kill(t as libc::pthread_t, libc::SIGUSR1);
            }
        }
    } else {
        // Before any VM exists: record shutdown on the fallback context so `is_shutdown` sees it.
        fallback().shutdown.store(true, Ordering::SeqCst);
    }
}

/// Install the SIGTERM/SIGINT handler early (before VM creation). Safe to call more than once.
pub fn install_signal_handlers() {
    fallback().shutdown.store(false, Ordering::SeqCst);
    fallback().paused.store(false, Ordering::SeqCst);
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
    fn register_active_routes_free_functions() {
        let ctx = Arc::new(VmContext::new());
        register_active(&ctx);
        pause_vm();
        assert!(ctx.is_paused());
        assert!(is_paused());
        resume_vm();
        assert!(!ctx.is_paused());
        request_hotplug("/tmp/x.raw");
        assert_eq!(
            ctx.hotplug_req.lock().unwrap().as_deref(),
            Some("/tmp/x.raw")
        );
        ctx.hotplug_req.lock().unwrap().take();
        clear_active();
    }
}
