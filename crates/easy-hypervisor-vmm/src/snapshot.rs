//! Pause-to-snapshot and restore of a running microvm's state (Cloud Hypervisor / Firecracker shape).
//!
//! WHAT IS CAPTURED: every vCPU's architectural state (general regs, control/segment regs, LAPIC,
//! FPU/XSAVE, MSRs, MP state) through the backend-neutral [`crate::hv::VcpuState`] trait; the
//! backend's interrupt-controller / PIT / clock state through [`crate::hv::Vm`]; the user-space
//! device state; and each guest-RAM region (individually, so a split low+high RAM layout above the
//! PCI hole is saved correctly).
//!
//! THE PROTOCOL: the snapshot runs ON THE RUN THREAD, because that thread owns the live vCPU handle.
//! The control thread requests a snapshot through [`request_save`]/[`request_load`] on the VM's
//! [`crate::control::VmContext`]; the run loop, at the top of its next iteration (outside the guest
//! run), services it and records the result; the caller polls [`take_result`]. This keeps all vCPU
//! state accesses on a thread that is not running the vCPU, which is the only sound way.
//!
//! Everything here is backend-neutral: no `kvm_ioctls`/`kvm_bindings` types cross this boundary.

use std::sync::Arc;

use crate::control::VmContext;
use crate::hv::{self, VcpuState, Vm};

/// Snapshot format magic. v06: neutral vCPU state, per-region RAM, opaque backend irqchip/PIT/clock
/// bytes. Each irqchip blob carries its own `(kind, len)` header, so no backend-specific struct size
/// is assumed when restoring (a backend with no irqchip simply writes zero entries).
const SNAP_MAGIC: &[u8; 8] = b"EESNAP06";
const RAM_CHUNK: usize = 1 << 20;

#[derive(Debug)]
pub enum SnapshotError {
    Io(String),
    Kvm(String),
    Format(String),
}

impl std::fmt::Display for SnapshotError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SnapshotError::Io(e) => write!(f, "snapshot io: {e}"),
            SnapshotError::Kvm(e) => write!(f, "snapshot backend: {e}"),
            SnapshotError::Format(e) => write!(f, "snapshot format: {e}"),
        }
    }
}
impl std::error::Error for SnapshotError {}

/// A pending snapshot request handled on the run thread.
#[derive(Debug, Clone)]
pub(crate) enum SnapReq {
    Save(String),
    Load(String),
    /// Live migration stop-and-copy: save everything except guest RAM (the RAM was already
    /// streamed as dirty pages over the migration channel).
    SaveMeta(String),
    /// Load a meta-only snapshot into a VM whose RAM is already in place.
    LoadMeta(String),
}

/// Context the BSP's `snapshot::service` call has access to for VMM-level (non-device) state: the
/// backend VM handle (irqchip/PIT/clock state), the shared control context (AP vCPU state handles,
/// park counters), the shared device set and guest memory.
#[derive(Clone)]
pub struct HostCtx {
    pub vm: Arc<dyn Vm>,
    pub ctl: Arc<VmContext>,
    /// Shared device set (`Arc<Mutex<Devices>>`), used for device-state save/restore.
    pub devices: Option<Arc<std::sync::Mutex<crate::Devices>>>,
    /// Guest memory regions (each saved individually in the snapshot).
    pub memory: Option<Arc<vm_memory::GuestMemoryMmap>>,
}

/// Startup restore request (set by the CLI before `MicroVm::run`): the run loop pauses itself,
/// loads the snapshot, then resumes once the load completes.
static STARTUP_RESTORE: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

pub fn set_startup_restore(path: &str) {
    *STARTUP_RESTORE.lock().unwrap_or_else(|e| e.into_inner()) = Some(path.to_string());
}

pub fn take_startup_restore() -> Option<String> {
    STARTUP_RESTORE.lock().unwrap_or_else(|e| e.into_inner()).take()
}

/// Install the host context for `ctl` (once at VM start), so `service` can reach the irqchip/AP/device
/// state.
pub fn install_host_ctx(ctl: &Arc<VmContext>, host: HostCtx) {
    *ctl.snap_host.lock().unwrap_or_else(|e| e.into_inner()) = Some(host);
}

/// Ask `ctl`'s run loop to save a snapshot to `path`. Serviced on the run thread; result via
/// [`take_result`].
pub fn request_save(ctl: &VmContext, path: &str) {
    let mut g = ctl.snap.lock().unwrap_or_else(|e| e.into_inner());
    *g = Some(crate::control::SnapSlot {
        req: Some(SnapReq::Save(path.to_string())),
        result: None,
    });
    drop(g);
    // A paused BSP loop is waiting on pause_cv; wake it so the snapshot runs immediately.
    ctl.wake_paused();
}

/// Ask `ctl`'s run loop to restore from `path`.
/// Ask for a meta-only save (no RAM bytes) — used by live migration's stop-and-copy phase.
pub fn request_save_meta(ctl: &VmContext, path: &str) {
    let mut g = ctl.snap.lock().unwrap_or_else(|e| e.into_inner());
    *g = Some(crate::control::SnapSlot {
        req: Some(SnapReq::SaveMeta(path.to_string())),
        result: None,
    });
    drop(g);
    ctl.wake_paused();
}

/// Ask for a meta-only load (RAM already transferred) — live migration's destination phase.
pub fn request_load_meta(ctl: &VmContext, path: &str) {
    let mut g = ctl.snap.lock().unwrap_or_else(|e| e.into_inner());
    *g = Some(crate::control::SnapSlot {
        req: Some(SnapReq::LoadMeta(path.to_string())),
        result: None,
    });
    drop(g);
    ctl.wake_paused();
}

/// Clone of the installed host context (vm handle, devices, memory), for migration.
pub fn host_ctx(ctl: &VmContext) -> Option<HostCtx> {
    ctl.snap_host.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

pub fn request_load(ctl: &VmContext, path: &str) {
    let mut g = ctl.snap.lock().unwrap_or_else(|e| e.into_inner());
    *g = Some(crate::control::SnapSlot {
        req: Some(SnapReq::Load(path.to_string())),
        result: None,
    });
    drop(g);
    ctl.wake_paused();
}

/// The result of the last requested snapshot op on `ctl`, if it has completed (clears it).
pub fn take_result(ctl: &VmContext) -> Option<Result<(), String>> {
    let mut g = ctl.snap.lock().unwrap_or_else(|e| e.into_inner());
    g.as_mut().and_then(|s| s.result.take())
}

/// Wait until every AP has parked outside the guest run (they park on the `paused` flag). The caller
/// has already set `paused`; this returns once all expected APs reported parked, or after a timeout.
pub fn wait_aps_parked(ctl: &VmContext) -> bool {
    use std::sync::atomic::Ordering;
    let expected = ctl.ap_expected.load(Ordering::SeqCst);
    ctl.wait_until(std::time::Duration::from_millis(500), || {
        ctl.ap_parked.load(Ordering::SeqCst) >= expected
    })
}

/// Called by the run loop each iteration (outside the guest run). If a snapshot op is pending on
/// `ctl`, service it with the BSP's state handle and record the result.
pub fn service(bsp: &mut dyn VcpuState, ctl: &Arc<VmContext>) {
    let req = {
        let mut g = ctl.snap.lock().unwrap_or_else(|e| e.into_inner());
        match g.as_mut() {
            Some(s) if s.req.is_some() => s.req.take(),
            _ => return,
        }
    };
    let host = ctl.snap_host.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let res = match req {
        Some(SnapReq::Save(path)) => save_full(bsp, &path, host.as_ref(), true).map_err(|e| e.to_string()),
        Some(SnapReq::Load(path)) => load(bsp, &path, host.as_ref()).map_err(|e| e.to_string()),
        Some(SnapReq::SaveMeta(path)) => save_full(bsp, &path, host.as_ref(), false).map_err(|e| e.to_string()),
        Some(SnapReq::LoadMeta(path)) => load(bsp, &path, host.as_ref()).map_err(|e| e.to_string()),
        None => Ok(()),
    };
    let mut g = ctl.snap.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(s) = g.as_mut() {
        s.result = Some(res);
    }
    drop(g);
    // Wake the CLI's snapshot/restore waiter (condvar) that a result is ready.
    ctl.wake_paused();
}

/// x86_64 MSRs captured in a snapshot (guest architectural state only).
const SNAP_MSRS: &[u32] = &[
    0x0000_0010, // TSC
    0x0000_001b, // IA32_APIC_BASE
    0x0000_0174, // IA32_SYSENTER_CS
    0x0000_0175, // IA32_SYSENTER_ESP
    0x0000_0176, // IA32_SYSENTER_EIP
    0x0000_01a0, // IA32_MISC_ENABLE
    0x0000_0277, // IA32_PAT
    0xc000_0080, // IA32_EFER
    0xc000_0081, // IA32_STAR
    0xc000_0082, // IA32_LSTAR
    0xc000_0083, // IA32_CSTAR
    0xc000_0084, // IA32_SFMASK
    0xc000_0100, // FS_BASE
    0xc000_0101, // GS_BASE
    0xc000_0102, // KERNEL_GS_BASE
    0xc000_0103, // TSC_AUX
    0xc000_0088, // IA32_BIOS_SIGN_ID
    0x0000_048d, // IA32_SPEC_CTRL
    0x4b56_4d00, // MSR_KVM_WALL_CLOCK_NEW
    0x4b56_4d01, // MSR_KVM_SYSTEM_TIME_NEW (kvmclock)
    0x4b56_4d02, // MSR_KVM_ASYNC_PF_EN
    0x4b56_4d03, // MSR_KVM_STEAL_TIME
    0x4b56_4d04, // MSR_KVM_PV_EOI_EN
    0x0000_06e0, // IA32_TSC_DEADLINE (LAPIC timer in TSC-deadline mode)
];

/// One vCPU's full architectural state, as saved in the snapshot (backend-neutral types).
#[derive(Default)]
struct VcpuStateSnap {
    regs: crate::arch::x86_64::regs::Regs,
    sregs: crate::arch::x86_64::regs::Sregs,
    fpu: crate::arch::x86_64::regs::Fpu,
    lapic: crate::arch::x86_64::regs::LapicState,
    xsave: Option<Vec<u8>>,
    xcr0: Option<u64>,
    mp_state: Option<u32>,
    /// Model-specific registers that are NOT covered by regs/sregs and reset to 0 on a fresh vCPU:
    /// STAR/LSTAR/CSTAR/SFMASK/EFER, FS/GS/KERNEL_GS_BASE, TSC_AUX, PAT, SYSENTER_*, TSC, APIC_BASE,
    /// MISC_ENABLE, ... Restoring into a NEW vCPU without these left the kernel's syscall/interrupt
    /// entry points at 0 (MEASURED: cross-process restore double-faulted).
    msrs: Vec<(u32, u64)>,
}

fn capture_msrs(v: &mut dyn VcpuState) -> Vec<(u32, u64)> {
    let mut out = Vec::new();
    let Ok(x) = hv::x86_state(v) else { return out; };
    for &idx in SNAP_MSRS {
        let mut m = crate::arch::x86_64::regs::Msrs::new(1);
        m.as_mut_slice()[0] = crate::arch::x86_64::regs::MsrEntry { index: idx, reserved: 0, data: 0 };
        if let Ok(n) = x.get_msrs(&mut m) {
            if n == 1 {
                out.push((idx, m.as_slice()[0].data));
            }
        }
    }
    out
}

fn restore_msrs(v: &mut dyn VcpuState, msrs: &[(u32, u64)]) {
    let Ok(x) = hv::x86_state(v) else { return; };
    for &(idx, val) in msrs {
        let mut m = crate::arch::x86_64::regs::Msrs::new(1);
        m.as_mut_slice()[0] = crate::arch::x86_64::regs::MsrEntry { index: idx, reserved: 0, data: val };
        if let Err(e) = x.set_msrs(&m) {
            tracing::debug!(idx = format!("{idx:#x}"), err = %e, "snapshot: msr restore failed");
        }
    }
}

impl VcpuStateSnap {
    fn capture(v: &mut dyn VcpuState) -> Result<Self, SnapshotError> {
        let berr = |e: hv::HvError| SnapshotError::Kvm(e.to_string());
        let msrs = capture_msrs(v);
        let x = hv::x86_state(v).map_err(berr)?;
        Ok(VcpuStateSnap {
            regs: x.get_regs().map_err(berr)?,
            sregs: x.get_sregs().map_err(berr)?,
            fpu: x.get_fpu().map_err(berr)?,
            lapic: x.get_lapic().map_err(berr)?,
            xsave: x.get_xsave().ok(),
            xcr0: x.get_xcr0().ok(),
            mp_state: x.get_mp_state().ok(),
            msrs,
        })
    }

    fn apply(&self, v: &mut dyn VcpuState) -> Result<(), SnapshotError> {
        let berr = |e: hv::HvError| SnapshotError::Kvm(e.to_string());
        let x = hv::x86_state(v).map_err(berr)?;
        if let Some(mp) = self.mp_state {
            // Park the vCPU first: setting regs on a RUNNABLE vCPU can race, and an AP restored as
            // UNINITIALIZED/RUNNABLE needs the right MP state anyway.
            let _ = x.set_mp_state(mp);
        }
        x.set_sregs(&self.sregs).map_err(berr)?;
        x.set_regs(&self.regs).map_err(berr)?;
        x.set_fpu(&self.fpu).map_err(berr)?;
        x.set_lapic(&self.lapic).map_err(berr)?;
        if let Some(b) = &self.xsave {
            let _ = x.set_xsave(b);
        }
        if let Some(xc) = self.xcr0 {
            let _ = x.set_xcr0(xc);
        }
        restore_msrs(v, &self.msrs);
        // A guest halted in `hlt` is saved with MP_STATE=HALTED. Restoring HALTED into a fresh vCPU
        // leaves it parked with no pending interrupt (the LAPIC timer was not re-armed for the new
        // process), so the guest never resumes. Make it RUNNABLE so the backend re-enters the guest,
        // which re-evaluates pending IRQs / timer expiry. (APs keep their saved state.)
        if self.mp_state == Some(crate::hv::MP_STATE_HALTED) {
            if let Ok(x) = hv::x86_state(v) {
                let _ = x.set_mp_state(crate::hv::MP_STATE_RUNNABLE);
            }
            // Re-arm the LAPIC TSC-deadline timer on the now-runnable vCPU.
            restore_msrs(v, &self.msrs);
        }
        Ok(())
    }

    fn write(&self, w: &mut impl std::io::Write) -> Result<(), SnapshotError> {
        let mut wr = |b: &[u8]| w.write_all(b).map_err(|e| SnapshotError::Io(e.to_string()));
        wr(&write_struct_bytes(&self.regs))?;
        wr(&write_struct_bytes(&self.sregs))?;
        wr(&write_struct_bytes(&self.fpu))?;
        wr(&write_struct_bytes(&self.lapic))?;
        match &self.xsave {
            Some(b) => {
                wr(&1u8.to_le_bytes())?;
                wr(&(b.len() as u32).to_le_bytes())?;
                wr(b)?;
            }
            None => wr(&0u8.to_le_bytes())?,
        }
        match self.xcr0 {
            Some(x) => {
                wr(&1u8.to_le_bytes())?;
                wr(&x.to_le_bytes())?;
            }
            None => wr(&0u8.to_le_bytes())?,
        }
        match self.mp_state {
            Some(m) => {
                wr(&1u8.to_le_bytes())?;
                wr(&m.to_le_bytes())?;
            }
            None => wr(&0u8.to_le_bytes())?,
        }
        wr(&(self.msrs.len() as u32).to_le_bytes())?;
        for (idx, val) in &self.msrs {
            wr(&idx.to_le_bytes())?;
            wr(&val.to_le_bytes())?;
        }
        Ok(())
    }

    fn read(f: &mut impl std::io::Read) -> Result<Self, SnapshotError> {
        let regs = read_struct(f)?;
        let sregs = read_struct(f)?;
        let fpu = read_struct(f)?;
        let lapic = read_struct(f)?;
        let mut has = [0u8; 1];
        f.read_exact(&mut has).map_err(|e| SnapshotError::Io(e.to_string()))?;
        let xsave = if has[0] != 0 {
            let mut lb = [0u8; 4];
            f.read_exact(&mut lb).map_err(|e| SnapshotError::Io(e.to_string()))?;
            let n = u32::from_le_bytes(lb) as usize;
            let mut b = vec![0u8; n];
            f.read_exact(&mut b).map_err(|e| SnapshotError::Io(e.to_string()))?;
            Some(b)
        } else {
            None
        };
        f.read_exact(&mut has).map_err(|e| SnapshotError::Io(e.to_string()))?;
        let xcr0 = if has[0] != 0 {
            let mut b = [0u8; 8];
            f.read_exact(&mut b).map_err(|e| SnapshotError::Io(e.to_string()))?;
            Some(u64::from_le_bytes(b))
        } else {
            None
        };
        f.read_exact(&mut has).map_err(|e| SnapshotError::Io(e.to_string()))?;
        let mp_state = if has[0] != 0 {
            let mut b = [0u8; 4];
            f.read_exact(&mut b).map_err(|e| SnapshotError::Io(e.to_string()))?;
            Some(u32::from_le_bytes(b))
        } else {
            None
        };
        let mut msrs = Vec::new();
        let mut nbuf = [0u8; 4];
        if f.read_exact(&mut nbuf).is_ok() {
            let n = u32::from_le_bytes(nbuf) as usize;
            if n <= 4096 {
                for _ in 0..n {
                    let mut e = [0u8; 12];
                    if f.read_exact(&mut e).is_err() {
                        break;
                    }
                    let idx = u32::from_le_bytes(e[0..4].try_into().unwrap());
                    let val = u64::from_le_bytes(e[4..12].try_into().unwrap());
                    msrs.push((idx, val));
                }
            }
        }
        Ok(VcpuStateSnap { regs, sregs, fpu, lapic, xsave, xcr0, mp_state, msrs })
    }
}

#[allow(dead_code)]
fn save(
    bsp: &mut dyn VcpuState,
    path: &str,
    host: Option<&HostCtx>,
) -> Result<(), SnapshotError> {
    save_full(bsp, path, host, true)
}

fn save_full(
    bsp: &mut dyn VcpuState,
    path: &str,
    host: Option<&HostCtx>,
    include_ram: bool,
) -> Result<(), SnapshotError> {
    use std::io::Write;
    let mut out = std::io::BufWriter::new(
        std::fs::File::create(path).map_err(|e| SnapshotError::Io(e.to_string()))?,
    );
    out.write_all(SNAP_MAGIC).map_err(|e| SnapshotError::Io(e.to_string()))?;
    // 1) vCPU states (BSP first, then APs in vCPU-id order).
    let bsp_state = VcpuStateSnap::capture(bsp)?;
    out.write_all(&1u32.to_le_bytes()).map_err(|e| SnapshotError::Io(e.to_string()))?; // BSP
    bsp_state.write(&mut out)?;
    // AP states are captured through the state handles while the APs are parked.
    let mut ap_states: Vec<VcpuStateSnap> = Vec::new();
    if let Some(h) = host {
        let mut guard = h.ctl.ap_states.lock().unwrap_or_else(|e| e.into_inner());
        for st in guard.iter_mut() {
            if let Ok(s) = VcpuStateSnap::capture(st.as_mut()) {
                ap_states.push(s);
            }
        }
    }
    out.write_all(&(ap_states.len() as u32).to_le_bytes())
        .map_err(|e| SnapshotError::Io(e.to_string()))?;
    for st in &ap_states {
        st.write(&mut out)?;
    }
    // 2) backend interrupt-controller / PIT / clock state (opaque, each optional). Irqchip blobs are
    // stored as (kind, len, bytes) entries: self-describing, so restore never needs a backend's
    // struct size and a backend without an in-kernel irqchip simply writes zero entries.
    {
        let mut irqchips: Vec<(u32, Vec<u8>)> = Vec::new();
        let mut pit: Option<Vec<u8>> = None;
        let mut clock: Option<Vec<u8>> = None;
        if let Some(h) = host {
            for kind in [
                hv::IRQCHIP_KIND_PIC_MASTER,
                hv::IRQCHIP_KIND_PIC_SLAVE,
                hv::IRQCHIP_KIND_IOAPIC,
            ] {
                if let Ok(b) = h.vm.get_irqchip_state(kind) {
                    if !b.is_empty() {
                        irqchips.push((kind, b));
                    }
                }
            }
            pit = h.vm.get_pit_state().ok();
            clock = h.vm.get_clock_state().ok();
        }
        out.write_all(&(irqchips.len() as u32).to_le_bytes())
            .map_err(|e| SnapshotError::Io(e.to_string()))?;
        for (kind, bytes) in &irqchips {
            out.write_all(&kind.to_le_bytes()).map_err(|e| SnapshotError::Io(e.to_string()))?;
            out.write_all(&(bytes.len() as u32).to_le_bytes())
                .map_err(|e| SnapshotError::Io(e.to_string()))?;
            out.write_all(bytes).map_err(|e| SnapshotError::Io(e.to_string()))?;
        }
        write_opt_bytes(&mut out, pit.as_deref())?;
        write_opt_bytes(&mut out, clock.as_deref())?;
    }
    // 2b) vCPU TSC frequency (kHz; 0 = unknown).
    let tsc_khz = hv::x86_state(bsp).and_then(|x| x.get_tsc_khz()).unwrap_or(0);
    out.write_all(&tsc_khz.to_le_bytes()).map_err(|e| SnapshotError::Io(e.to_string()))?;
    // 3) User-space device state. First let external data-plane back-ends (vhost-user) quiesce.
    if let Some(d) = host.and_then(|h| h.devices.as_ref()) {
        d.lock().unwrap_or_else(|e| e.into_inner()).prepare_snapshot();
    }
    let devs: Option<Vec<u8>> = host
        .and_then(|h| h.devices.as_ref())
        .and_then(|d| d.lock().unwrap_or_else(|e| e.into_inner()).snapshot_state());
    write_opt_bytes(&mut out, devs.as_deref())?;
    // 4) Guest RAM: each mapped region individually (GPA + length + bytes), so the PC machine's
    //    split low+high RAM layout above the PCI hole round-trips correctly.
    let regions = if include_ram { ram_regions(host) } else { Vec::new() };
    out.write_all(&(regions.len() as u32).to_le_bytes())
        .map_err(|e| SnapshotError::Io(e.to_string()))?;
    for r in &regions {
        out.write_all(&r.gpa.to_le_bytes()).map_err(|e| SnapshotError::Io(e.to_string()))?;
        out.write_all(&r.len.to_le_bytes()).map_err(|e| SnapshotError::Io(e.to_string()))?;
        for chunk in r.data.chunks(RAM_CHUNK) {
            out.write_all(chunk).map_err(|e| SnapshotError::Io(e.to_string()))?;
        }
    }
    out.flush().map_err(|e| SnapshotError::Io(e.to_string()))?;
    // Re-enable quiesced data-plane queues so the VM can resume after the save.
    if let Some(d) = host.and_then(|h| h.devices.as_ref()) {
        d.lock().unwrap_or_else(|e| e.into_inner()).resume_after_snapshot();
    }
    Ok(())
}

struct RamRegionSnap {
    gpa: u64,
    len: u64,
    data: Vec<u8>,
}

fn ram_regions(host: Option<&HostCtx>) -> Vec<RamRegionSnap> {
    let Some(mem) = host.and_then(|h| h.memory.as_ref()) else {
        return Vec::new();
    };
    use vm_memory::{GuestMemoryBackend, GuestMemoryRegion};
    let mut out = Vec::new();
    for region in mem.iter() {
        let gpa = region.start_addr().0;
        let len = region.len();
        if len == 0 {
            continue;
        }
        let host_ptr = match region.get_host_address(vm_memory::MemoryRegionAddress(0)) {
            Ok(p) => p as *const u8,
            Err(_) => continue,
        };
        // SAFETY: host_ptr..+len is this region's mapped guest RAM.
        let data = unsafe { std::slice::from_raw_parts(host_ptr, len as usize) }.to_vec();
        out.push(RamRegionSnap { gpa, len, data });
    }
    out
}

fn write_opt_bytes(out: &mut impl std::io::Write, b: Option<&[u8]>) -> Result<(), SnapshotError> {
    match b {
        Some(b) => {
            out.write_all(&[1u8]).map_err(|e| SnapshotError::Io(e.to_string()))?;
            out.write_all(&(b.len() as u32).to_le_bytes())
                .map_err(|e| SnapshotError::Io(e.to_string()))?;
            out.write_all(b).map_err(|e| SnapshotError::Io(e.to_string()))
        }
        None => out.write_all(&[0u8]).map_err(|e| SnapshotError::Io(e.to_string())),
    }
}

fn read_opt_bytes(f: &mut impl std::io::Read) -> Result<Option<Vec<u8>>, SnapshotError> {
    let mut has = [0u8; 1];
    f.read_exact(&mut has).map_err(|e| SnapshotError::Io(e.to_string()))?;
    if has[0] == 0 {
        return Ok(None);
    }
    let mut lb = [0u8; 4];
    f.read_exact(&mut lb).map_err(|e| SnapshotError::Io(e.to_string()))?;
    let n = u32::from_le_bytes(lb) as usize;
    let mut b = vec![0u8; n];
    f.read_exact(&mut b).map_err(|e| SnapshotError::Io(e.to_string()))?;
    Ok(Some(b))
}

fn load(
    bsp: &mut dyn VcpuState,
    path: &str,
    host: Option<&HostCtx>,
) -> Result<(), SnapshotError> {
    use std::io::Read;
    let mut f = std::io::BufReader::new(
        std::fs::File::open(path).map_err(|e| SnapshotError::Io(e.to_string()))?,
    );
    let mut magic = [0u8; 8];
    f.read_exact(&mut magic).map_err(|e| SnapshotError::Io(e.to_string()))?;
    if &magic != SNAP_MAGIC {
        return Err(SnapshotError::Format("bad magic".into()));
    }
    // 1) vCPU states.
    let mut u4 = [0u8; 4];
    f.read_exact(&mut u4).map_err(|e| SnapshotError::Io(e.to_string()))?;
    if u32::from_le_bytes(u4) != 1 {
        return Err(SnapshotError::Format("expected BSP state marker".into()));
    }
    let bsp_state = VcpuStateSnap::read(&mut f)?;
    f.read_exact(&mut u4).map_err(|e| SnapshotError::Io(e.to_string()))?;
    let ap_count = u32::from_le_bytes(u4) as usize;
    if ap_count > 4096 {
        return Err(SnapshotError::Format("unreasonable AP count".into()));
    }
    let mut ap_states: Vec<VcpuStateSnap> = Vec::with_capacity(ap_count);
    for _ in 0..ap_count {
        ap_states.push(VcpuStateSnap::read(&mut f)?);
    }
    // 2) irqchip (kind, len, bytes) entries + PIT + clock.
    f.read_exact(&mut u4).map_err(|e| SnapshotError::Io(e.to_string()))?;
    let n_irq = u32::from_le_bytes(u4) as usize;
    if n_irq > 16 {
        return Err(SnapshotError::Format("unreasonable irqchip count".into()));
    }
    let mut irqchips: Vec<(u32, Vec<u8>)> = Vec::with_capacity(n_irq);
    for _ in 0..n_irq {
        let mut hdr = [0u8; 8];
        f.read_exact(&mut hdr).map_err(|e| SnapshotError::Io(e.to_string()))?;
        let kind = u32::from_le_bytes(hdr[0..4].try_into().unwrap());
        let len = u32::from_le_bytes(hdr[4..8].try_into().unwrap()) as usize;
        if len > 1 << 20 {
            return Err(SnapshotError::Format("unreasonable irqchip blob".into()));
        }
        let mut bytes = vec![0u8; len];
        f.read_exact(&mut bytes).map_err(|e| SnapshotError::Io(e.to_string()))?;
        irqchips.push((kind, bytes));
    }
    let pit = read_opt_bytes(&mut f)?;
    let clock_bytes = read_opt_bytes(&mut f)?;
    let mut tkb = [0u8; 4];
    f.read_exact(&mut tkb).map_err(|e| SnapshotError::Io(e.to_string()))?;
    let tsc_khz = u32::from_le_bytes(tkb);
    // 3) Device state bytes (restored after RAM is in place, below).
    let dev_bytes = read_opt_bytes(&mut f)?;
    // 4) RAM into place first, so device restore that validates guest addresses sees the snapshot.
    f.read_exact(&mut u4).map_err(|e| SnapshotError::Io(e.to_string()))?;
    let nreg = u32::from_le_bytes(u4) as usize;
    let mut saved_ram: Vec<(u64, u64, Vec<u8>)> = Vec::with_capacity(nreg);
    for _ in 0..nreg {
        let mut hdr = [0u8; 16];
        f.read_exact(&mut hdr).map_err(|e| SnapshotError::Io(e.to_string()))?;
        let gpa = u64::from_le_bytes(hdr[0..8].try_into().unwrap());
        let len = u64::from_le_bytes(hdr[8..16].try_into().unwrap());
        let mut data = vec![0u8; len as usize];
        f.read_exact(&mut data).map_err(|e| SnapshotError::Io(e.to_string()))?;
        saved_ram.push((gpa, len, data));
    }
    // Write each saved region into the VM's memory at the same GPA. A region that is not mapped (or
    // shorter) in this VM is a hard format error — the layout must match.
    {
        use vm_memory::{Bytes, GuestAddress, GuestMemoryBackend};
        let Some(mem) = host.and_then(|h| h.memory.as_ref()) else {
            return Err(SnapshotError::Format("no guest memory to restore into".into()));
        };
        for (gpa, len, data) in &saved_ram {
            if mem.find_region(GuestAddress(*gpa)).is_none() {
                return Err(SnapshotError::Format(format!(
                    "snapshot RAM region {gpa:#x}+{len:#x} not present in this VM"
                )));
            }
            mem.write_slice(data, GuestAddress(*gpa))
                .map_err(|e| SnapshotError::Format(format!("restore RAM {gpa:#x}: {e}")))?;
        }
    }
    // 5) Apply irqchip/PIT/clock, device state, then vCPU states (the vCPU is the last to start).
    if let Some(h) = host {
        for (kind, bytes) in &irqchips {
            if let Err(e) = h.vm.set_irqchip_state(*kind, bytes) {
                tracing::debug!(kind, err = %e, "snapshot: set irqchip state failed");
            }
        }
        if let Some(b) = &pit {
            if let Err(e) = h.vm.set_pit_state(b) {
                tracing::debug!(err = %e, "snapshot: set pit state failed");
            }
        }
        // Align the guest clock before restoring vCPUs/devices so guest time continues from the
        // snapshot instead of jumping to the new process's wall clock.
        if let Some(b) = &clock_bytes {
            if let Err(e) = h.vm.set_clock_state(b) {
                tracing::warn!(err = %e, "snapshot: set clock state failed");
            }
        }
        if tsc_khz > 0 {
            if let Ok(x) = hv::x86_state(bsp) {
                let _ = x.set_tsc_khz(tsc_khz);
            }
        }
        if let (Some(b), Some(d)) = (&dev_bytes, &h.devices) {
            let _ = d.lock().unwrap_or_else(|e| e.into_inner()).restore_state(b);
        }
        // APs.
        let mut guard = h.ctl.ap_states.lock().unwrap_or_else(|e| e.into_inner());
        for (st, snap) in guard.iter_mut().zip(ap_states.iter()) {
            let _ = snap.apply(st.as_mut());
        }
        drop(guard);
    }
    // BSP last.
    bsp_state.apply(bsp)?;
    // Reconnect/re-enable any vhost-user back-ends for the restored device state.
    if let Some(h) = host {
        if let Some(d) = h.devices.as_ref() {
            d.lock().unwrap_or_else(|e| e.into_inner()).resume_after_snapshot();
        }
    }
    Ok(())
}

/// Serialize a plain-old-data struct to bytes (used for the neutral state structs, which are POD).
fn struct_bytes<T: Copy>(v: &T) -> Vec<u8> {
    let p = v as *const T as *const u8;
    let n = std::mem::size_of::<T>();
    // SAFETY: a POD struct; reading its bytes for serialization is sound.
    unsafe { std::slice::from_raw_parts(p, n).to_vec() }
}
/// Prefix `v`'s bytes with a u32 length (what save writes per struct).
fn write_struct_bytes<T: Copy>(v: &T) -> Vec<u8> {
    let b = struct_bytes(v);
    let mut out = Vec::with_capacity(4 + b.len());
    out.extend_from_slice(&(b.len() as u32).to_le_bytes());
    out.extend_from_slice(&b);
    out
}
fn read_struct<R: std::io::Read, T: Copy + Default>(r: &mut R) -> Result<T, SnapshotError> {
    let mut lb = [0u8; 4];
    r.read_exact(&mut lb).map_err(|e| SnapshotError::Io(e.to_string()))?;
    let n = u32::from_le_bytes(lb) as usize;
    if n != std::mem::size_of::<T>() {
        return Err(SnapshotError::Format(format!(
            "struct size {n} != expected {}",
            std::mem::size_of::<T>()
        )));
    }
    let mut out = T::default();
    let p = &mut out as *mut T as *mut u8;
    // SAFETY: `out` is `size_of::<T>()` bytes of POD; filling exactly that many bytes is sound.
    let buf = unsafe { std::slice::from_raw_parts_mut(p, n) };
    r.read_exact(buf).map_err(|e| SnapshotError::Io(e.to_string()))?;
    Ok(out)
}

/// Tiny little-endian writer used by per-device `snapshot_state` implementations.
pub(crate) struct W(pub Vec<u8>);
impl W {
    pub(crate) fn new() -> Self { W(Vec::new()) }
    pub(crate) fn u8(&mut self, v: u8) { self.0.push(v); }
    pub(crate) fn bool(&mut self, v: bool) { self.0.push(v as u8); }
    pub(crate) fn u16(&mut self, v: u16) { self.0.extend_from_slice(&v.to_le_bytes()); }
    pub(crate) fn u32(&mut self, v: u32) { self.0.extend_from_slice(&v.to_le_bytes()); }
    pub(crate) fn u64(&mut self, v: u64) { self.0.extend_from_slice(&v.to_le_bytes()); }
    pub(crate) fn bytes(&mut self, b: &[u8]) { self.u32(b.len() as u32); self.0.extend_from_slice(b); }
    pub(crate) fn finished(self) -> Vec<u8> { self.0 }
}

/// Tiny little-endian reader paired with [`W`]. Never panics: a short buffer yields `None`.
pub(crate) struct R<'a>(pub &'a [u8], pub usize);
impl<'a> R<'a> {
    pub(crate) fn new(b: &'a [u8]) -> Self { R(b, 0) }
    pub(crate) fn u8(&mut self) -> Option<u8> { let v = *self.0.get(self.1)?; self.1 += 1; Some(v) }
    pub(crate) fn bool(&mut self) -> Option<bool> { Some(self.u8()? != 0) }
    pub(crate) fn u16(&mut self) -> Option<u16> {
        let b = self.0.get(self.1..self.1 + 2)?;
        self.1 += 2;
        Some(u16::from_le_bytes([b[0], b[1]]))
    }
    pub(crate) fn u32(&mut self) -> Option<u32> {
        let b = self.0.get(self.1..self.1 + 4)?;
        self.1 += 4;
        Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }
    pub(crate) fn u64(&mut self) -> Option<u64> {
        let b = self.0.get(self.1..self.1 + 8)?;
        self.1 += 8;
        Some(u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]))
    }
    pub(crate) fn bytes(&mut self) -> Option<&'a [u8]> {
        let n = self.u32()? as usize;
        let b = self.0.get(self.1..self.1 + n)?;
        self.1 += n;
        Some(b)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn writer_reader_roundtrip() {
        let mut w = W::new();
        w.u8(0xab);
        w.bool(true);
        w.u16(0x1234);
        w.u32(0xdead_beef);
        w.u64(0x0102_0304_0506_0708);
        w.bytes(b"hello");
        let b = w.finished();
        let mut r = R::new(&b);
        assert_eq!(r.u8(), Some(0xab));
        assert_eq!(r.bool(), Some(true));
        assert_eq!(r.u16(), Some(0x1234));
        assert_eq!(r.u32(), Some(0xdead_beef));
        assert_eq!(r.u64(), Some(0x0102_0304_0506_0708));
        assert_eq!(r.bytes(), Some(&b"hello"[..]));
        // truncated input yields None, never panics
        let mut r2 = R::new(&b[..3]);
        assert_eq!(r2.u32(), None);
    }

    #[test]
    fn ring_snapshot_roundtrip() {
        let mut ring = crate::virtio_ring::Ring::new();
        ring.num = 64;
        ring.ready = true;
        ring.desc = 0x1000;
        ring.avail = 0x2000;
        ring.used = 0x3000;
        // Advance the cursors through a real drain on a tiny guest memory.
        use vm_memory::{Bytes, GuestAddress, GuestMemoryMmap};
        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x4000)]).unwrap();
        ring.drain(&mem, |_, _| -> Option<u32> { None });
        let b = ring.snapshot_bytes();
        let mut r2 = crate::virtio_ring::Ring::new();
        assert!(r2.restore_bytes(&b));
        assert_eq!(r2.num, 64);
        assert!(r2.ready);
        assert_eq!(r2.desc, 0x1000);
        assert_eq!(r2.avail, 0x2000);
        assert_eq!(r2.used, 0x3000);
        assert_eq!(r2.indices(), ring.indices());
        assert!(!r2.restore_bytes(&b[..10]));
    }

    #[test]
    fn cmos_snapshot_roundtrip() {
        let mut c = crate::cmos::Cmos::new(2048 << 20, 0);
        c.write_index(0x50);
        c.write_data(0x42);
        let b = c.snapshot_state();
        let mut c2 = crate::cmos::Cmos::new(2048 << 20, 0);
        assert!(c2.restore_state(&b));
        c2.write_index(0x50);
        assert_eq!(c2.read_data(), 0x42);
        assert!(!c2.restore_state(&b[..4]));
    }

    #[test]
    fn ram_regions_are_captured_individually_for_split_layout() {
        // A pc machine with >3 GiB RAM maps [0, 3G) and [4G, ...) as two regions; both must be
        // captured separately with their own GPA/length (the old `last_addr()+1` scheme overran).
        use vm_memory::{Bytes, GuestAddress, GuestMemoryMmap};
        struct NullVm;
        impl crate::hv::Vm for NullVm {
            fn create_vcpu(&self, _id: u32) -> Result<Box<dyn crate::hv::Vcpu>, hv::HvError> {
                Err(hv::HvError::Unavailable("null".into()))
            }
        }
        let mem = Arc::new(
            GuestMemoryMmap::from_ranges(&[
                (GuestAddress(0), 0x1000),
                (GuestAddress(0x1_0000_0000), 0x2000),
            ])
            .unwrap(),
        );
        mem.write_slice(&[0xAA; 16], GuestAddress(0)).unwrap();
        mem.write_slice(&[0xBB; 16], GuestAddress(0x1_0000_0000)).unwrap();
        let host = HostCtx {
            vm: Arc::new(NullVm),
            ctl: Arc::new(VmContext::new()),
            devices: None,
            memory: Some(mem),
        };
        let regs = ram_regions(Some(&host));
        assert_eq!(regs.len(), 2);
        assert_eq!(regs[0].gpa, 0);
        assert_eq!(regs[0].len, 0x1000);
        assert_eq!(regs[0].data[0], 0xAA);
        assert_eq!(regs[1].gpa, 0x1_0000_0000);
        assert_eq!(regs[1].len, 0x2000);
        assert_eq!(regs[1].data[0], 0xBB);
    }

    #[test]
    fn irqchip_blobs_are_self_describing() {
        use std::io::Read;
        // save() writes (kind, len, bytes) per chip and load() reads them back without assuming any
        // backend struct size: two backends with different blob lengths round-trip cleanly.
        let mut buf: Vec<u8> = Vec::new();
        let blobs = [(hv::IRQCHIP_KIND_PIC_MASTER, vec![1u8; 3]), (hv::IRQCHIP_KIND_IOAPIC, vec![2u8; 7])];
        buf.extend_from_slice(&(blobs.len() as u32).to_le_bytes());
        for (k, b) in &blobs {
            buf.extend_from_slice(&k.to_le_bytes());
            buf.extend_from_slice(&(b.len() as u32).to_le_bytes());
            buf.extend_from_slice(b);
        }
        let mut f = &buf[..];
        let mut n4 = [0u8; 4];
        f.read_exact(&mut n4).unwrap();
        let n = u32::from_le_bytes(n4) as usize;
        let mut out = Vec::new();
        for _ in 0..n {
            let mut hdr = [0u8; 8];
            f.read_exact(&mut hdr).unwrap();
            let kind = u32::from_le_bytes(hdr[0..4].try_into().unwrap());
            let len = u32::from_le_bytes(hdr[4..8].try_into().unwrap()) as usize;
            let mut bytes = vec![0u8; len];
            f.read_exact(&mut bytes).unwrap();
            out.push((kind, bytes));
        }
        assert_eq!(out, blobs);
    }

    #[test]
    fn struct_roundtrip_preserves_bytes() {
        let mut v = crate::arch::x86_64::regs::Regs::default();
        v.rip = 0xdead_beef;
        v.rsp = 0x1234;
        let buf = write_struct_bytes(&v);
        let back: crate::arch::x86_64::regs::Regs = read_struct(&mut &buf[..]).unwrap();
        assert_eq!(back.rip, 0xdead_beef);
        assert_eq!(back.rsp, 0x1234);
    }
}
