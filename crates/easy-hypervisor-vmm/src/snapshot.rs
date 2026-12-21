//! Pause-to-snapshot and restore of a running microvm's state (Cloud Hypervisor / Firecracker shape).
//!
//! WHAT IS CAPTURED: the BSP vCPU's architectural state (general regs, control/segment regs, LAPIC,
//! FPU/XSAVE) plus the guest RAM. Restored into a freshly-created VMM, this reproduces the paused machine.
//!
//! THE PROTOCOL: the snapshot runs ON THE RUN THREAD, because that thread owns the `VcpuFd` (a VcpuFd
//! cannot be reconstructed from a dup'd raw fd — it owns the kvm_run mmap). The daemon requests a
//! snapshot through [`request_save`]; the run loop, at the top of its next iteration (outside KVM_RUN),
//! services it and writes the file; the caller polls [`take_result`]. This keeps all vCPU ioctls on the
//! owning thread, which is the only sound way to use `get_regs()`/`get_lapic()` etc.
//!
//! The ioctl/struct handling uses kvm-ioctls' typed `VcpuFd` methods, so request numbers and sizes are
//! always correct — no hand-computed `_IO` encodings.

use std::sync::Mutex;

use kvm_ioctls::VcpuFd;

/// Snapshot format magic. v03 adds: every vCPU's state (BSP + APs), the in-kernel interrupt
/// controller state (PIC master/slave + IOAPIC + PIT), and user-space device state.
const SNAP_MAGIC: &[u8; 8] = b"EESNAP03";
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
            SnapshotError::Kvm(e) => write!(f, "snapshot kvm: {e}"),
            SnapshotError::Format(e) => write!(f, "snapshot format: {e}"),
        }
    }
}
impl std::error::Error for SnapshotError {}

/// A pending snapshot request handled on the run thread.
enum Req {
    Save(String),
    Load(String),
}

/// Context the BSP's `snapshot::service` call has access to for VMM-level (non-device) state:
/// the VM fd (in-kernel irqchip/PIT) and the shared control context (AP vCPU fds, park counters).
#[derive(Clone)]
pub struct HostCtx {
    pub vm: std::sync::Arc<kvm_ioctls::VmFd>,
    pub ctl: std::sync::Arc<crate::control::VmContext>,
    /// Shared device set (`Arc<Mutex<Devices>>`), used for device-state save/restore.
    pub devices: Option<std::sync::Arc<std::sync::Mutex<crate::Devices>>>,
    pub memory: Option<std::sync::Arc<vm_memory::GuestMemoryMmap>>,
}

struct Slot {
    req: Option<Req>,
    result: Option<Result<(), String>>,
    ram: (usize, u64),
    host: Option<HostCtx>,
}
static SLOT: Mutex<Option<Slot>> = Mutex::new(None);

/// Ask the run loop to save a snapshot to `path`. Services on the run thread; result via `take_result`.
pub fn request_save(path: &str, ram: (usize, u64)) {
    let mut g = SLOT.lock().unwrap_or_else(|e| e.into_inner());
    let host = g.as_ref().and_then(|s| s.host.clone());
    *g = Some(Slot {
        req: Some(Req::Save(path.to_string())),
        result: None,
        ram,
        host,
    });
    drop(g);
    // A paused BSP loop is waiting on pause_cv; wake it so the snapshot runs immediately.
    crate::control::active().wake_paused();
}

/// Startup restore request (set by the CLI before `MicroVm::run`): the run loop pauses itself,
/// loads the snapshot, then resumes once the load completes.
static STARTUP_RESTORE: Mutex<Option<String>> = Mutex::new(None);

pub fn set_startup_restore(path: &str) {
    *STARTUP_RESTORE.lock().unwrap_or_else(|e| e.into_inner()) = Some(path.to_string());
}

pub fn take_startup_restore() -> Option<String> {
    STARTUP_RESTORE.lock().unwrap_or_else(|e| e.into_inner()).take()
}

/// Ask the run loop to restore from `path`.
pub fn request_load(path: &str, ram: (usize, u64)) {
    let mut g = SLOT.lock().unwrap_or_else(|e| e.into_inner());
    let host = g.as_ref().and_then(|s| s.host.clone());
    *g = Some(Slot {
        req: Some(Req::Load(path.to_string())),
        result: None,
        ram,
        host,
    });
    drop(g);
    crate::control::active().wake_paused();
}

/// Install the host context (once at VM start), so `service` can reach the irqchip/AP/device state.
pub fn install_host_ctx(host: HostCtx) {
    let mut g = SLOT.lock().unwrap_or_else(|e| e.into_inner());
    match g.as_mut() {
        Some(s) => s.host = Some(host),
        None => {
            *g = Some(Slot { req: None, result: None, ram: (0, 0), host: Some(host) });
        }
    }
}

/// The result of the last requested snapshot op, if it has completed (clears it).
pub fn take_result() -> Option<Result<(), String>> {
    let mut g = SLOT.lock().unwrap_or_else(|e| e.into_inner());
    g.as_mut().and_then(|s| s.result.take())
}

/// Wait until every AP has parked outside KVM_RUN (they park on the `paused` flag). The caller has
/// already set `paused`; this returns once all expected APs reported parked, or after a timeout.
pub fn wait_aps_parked(ctl: &crate::control::VmContext) -> bool {
    use std::sync::atomic::Ordering;
    let expected = ctl.ap_expected.load(Ordering::SeqCst);
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(500);
    while std::time::Instant::now() < deadline {
        if ctl.ap_parked.load(Ordering::SeqCst) >= expected {
            return true;
        }
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
    ctl.ap_parked.load(Ordering::SeqCst) >= expected
}

/// Called by the run loop each iteration (outside KVM_RUN). If a snapshot op is pending, service it with
/// this thread's `vcpu` and record the result.
pub fn service(vcpu: &VcpuFd) {
    let (req, ram, host) = {
        let mut g = SLOT.lock().unwrap_or_else(|e| e.into_inner());
        match g.as_mut() {
            Some(s) if s.req.is_some() => (s.req.take(), s.ram, s.host.clone()),
            _ => return,
        }
    };
    let res = match req {
        Some(Req::Save(path)) => save(vcpu, &path, ram, host.as_ref()).map_err(|e| e.to_string()),
        Some(Req::Load(path)) => load(vcpu, &path, ram, host.as_ref()).map_err(|e| e.to_string()),
        None => Ok(()),
    };
    let mut g = SLOT.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(s) = g.as_mut() {
        s.result = Some(res);
    }
}

/// One vCPU's full architectural state, as saved in the snapshot.
#[derive(Default)]
struct VcpuState {
    regs: kvm_bindings::kvm_regs,
    sregs: kvm_bindings::kvm_sregs,
    fpu: kvm_bindings::kvm_fpu,
    lapic: kvm_bindings::kvm_lapic_state,
    xsave: Option<Vec<u8>>,
    mp_state: Option<kvm_bindings::kvm_mp_state>,
    /// Model-specific registers that are NOT covered by regs/sregs and reset to 0 on a fresh vCPU:
    /// STAR/LSTAR/CSTAR/SFMASK/EFER, FS/GS/KERNEL_GS_BASE, TSC_AUX, PAT, SYSENTER_*, TSC, APIC_BASE,
    /// MISC_ENABLE, ... Restoring a snapshot into a NEW process without these left the kernel's
    /// syscall/interrupt entry points at 0, so the first interrupt after restore double-faulted
    /// (MEASURED: RIP=0 exc_double_fault on cross-process restore; same-process restore worked only
    /// because the vCPU was the same KVM object with its MSRs intact).
    msrs: Vec<(u32, u64)>,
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

impl VcpuState {
    fn capture(vcpu: &VcpuFd) -> Result<Self, SnapshotError> {
        Ok(VcpuState {
            regs: vcpu.get_regs().map_err(|e| SnapshotError::Kvm(e.to_string()))?,
            sregs: vcpu.get_sregs().map_err(|e| SnapshotError::Kvm(e.to_string()))?,
            fpu: vcpu.get_fpu().map_err(|e| SnapshotError::Kvm(e.to_string()))?,
            lapic: vcpu.get_lapic().map_err(|e| SnapshotError::Kvm(e.to_string()))?,
            xsave: vcpu.get_xsave().ok().map(|x| {
                // SAFETY: kvm_xsave is a POD struct; reading its bytes for serialization is sound.
                let n = std::mem::size_of::<kvm_bindings::kvm_xsave>();
                // SAFETY: kvm_xsave is a POD struct; reading its bytes for serialization is sound.
                unsafe { std::slice::from_raw_parts(&x as *const _ as *const u8, n) }.to_vec()
            }),
            mp_state: vcpu.get_mp_state().ok(),
            msrs: capture_msrs(vcpu),
        })
    }

    fn apply(&self, vcpu: &VcpuFd) -> Result<(), SnapshotError> {
        if let Some(mp) = &self.mp_state {
            // Park the vCPU first: setting regs on a RUNNABLE vCPU that the kernel is about to run
            // can race, and an AP restored as UNINITIALIZED/RUNNABLE needs the right MP state anyway.
            let _ = vcpu.set_mp_state(*mp);
        }
        vcpu.set_sregs(&self.sregs).map_err(|e| SnapshotError::Kvm(e.to_string()))?;
        vcpu.set_regs(&self.regs).map_err(|e| SnapshotError::Kvm(e.to_string()))?;
        vcpu.set_fpu(&self.fpu).map_err(|e| SnapshotError::Kvm(e.to_string()))?;
        vcpu.set_lapic(&self.lapic).map_err(|e| SnapshotError::Kvm(e.to_string()))?;
        if let Some(b) = &self.xsave {
            if b.len() == std::mem::size_of::<kvm_bindings::kvm_xsave>() {
                // SAFETY: `b` is exactly kvm_xsave-sized (checked) and initialized from the file.
                let xs: &kvm_bindings::kvm_xsave = unsafe { &*(b.as_ptr() as *const _) };
                // SAFETY: `xs` is a kvm_xsave read back from a matching KVM_GET_XSAVE; set_xsave only reads it.
                let _ = unsafe { vcpu.set_xsave(xs) };
            }
        }
        restore_msrs(vcpu, &self.msrs);
        // A guest halted in `hlt` (or idle in the idle loop with a timer armed) is saved with
        // MP_STATE=HALTED. Restoring HALTED into a fresh process leaves the vCPU parked in
        // kvm_vcpu_block with no pending interrupt (the LAPIC timer was not re-armed for the new
        // process), so the guest never resumes. Make it RUNNABLE so KVM re-enters the guest, which
        // re-evaluates pending IRQs / timer expiry. (APs keep their saved state.)
        let is_halted = self
            .mp_state
            .map(|m| m.mp_state == kvm_bindings::KVM_MP_STATE_HALTED)
            .unwrap_or(false);
        if is_halted {
            let mp = kvm_bindings::kvm_mp_state {
                mp_state: kvm_bindings::KVM_MP_STATE_RUNNABLE,
            };
            let _ = vcpu.set_mp_state(mp);
            // Re-arm the LAPIC TSC-deadline timer on the now-runnable vCPU: the earlier set_msrs
            // happened while HALTED, and KVM only (re)programs the hrtimer for a runnable vCPU.
            restore_msrs(vcpu, &self.msrs);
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
                wr(&(b.len() as u32).to_le_bytes())?;
                wr(b)?;
            }
            None => wr(&0u32.to_le_bytes())?,
        }
        match &self.mp_state {
            Some(m) => {
                wr(&1u8.to_le_bytes())?;
                wr(&write_struct_bytes(m))?;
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
        let mut xl = [0u8; 4];
        f.read_exact(&mut xl).map_err(|e| SnapshotError::Io(e.to_string()))?;
        let xn = u32::from_le_bytes(xl) as usize;
        let xsave = if xn > 0 {
            let mut b = vec![0u8; xn];
            f.read_exact(&mut b).map_err(|e| SnapshotError::Io(e.to_string()))?;
            Some(b)
        } else {
            None
        };
        let mut has = [0u8; 1];
        f.read_exact(&mut has).map_err(|e| SnapshotError::Io(e.to_string()))?;
        let mp_state = if has[0] != 0 { Some(read_struct(f)?) } else { None };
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
        Ok(VcpuState { regs, sregs, fpu, lapic, xsave, mp_state, msrs })
    }
}

/// Read the architectural MSRs in [`SNAP_MSRS`], one at a time so an unsupported/read-only index
/// is simply skipped (KVM_GET_MSRS reports per-entry errors).
fn capture_msrs(vcpu: &VcpuFd) -> Vec<(u32, u64)> {
    use kvm_bindings::{kvm_msr_entry, Msrs};
    let mut out = Vec::new();
    for &idx in SNAP_MSRS {
        let Ok(mut m) = Msrs::new(1) else { continue };
        m.as_mut_slice()[0] = kvm_msr_entry { index: idx, reserved: 0, data: 0 };
        if let Ok(n) = vcpu.get_msrs(&mut m) {
            if n == 1 {
                out.push((idx, m.as_slice()[0].data));
            }
        }
    }
    out
}

/// Write back MSRs captured by [`capture_msrs`]. Failures are ignored per entry (some MSRs are
/// read-only or model-specific); the ones that matter (LSTAR/STAR/EFER/GS/FS bases) always accept.
fn restore_msrs(vcpu: &VcpuFd, msrs: &[(u32, u64)]) {
    use kvm_bindings::{kvm_msr_entry, Msrs};
    for &(idx, val) in msrs {
        let Ok(mut m) = Msrs::new(1) else { continue };
        m.as_mut_slice()[0] = kvm_msr_entry { index: idx, reserved: 0, data: val };
        if let Err(e) = vcpu.set_msrs(&m) {
            tracing::debug!(idx = format!("{idx:#x}"), err = %e, "snapshot: msr restore failed");
        }
    }
}

fn save(vcpu: &VcpuFd, path: &str, (ram_host, ram_len): (usize, u64), host: Option<&HostCtx>) -> Result<(), SnapshotError> {
    use std::io::Write;
    let mut out = std::io::BufWriter::new(
        std::fs::File::create(path).map_err(|e| SnapshotError::Io(e.to_string()))?,
    );
    out.write_all(SNAP_MAGIC).map_err(|e| SnapshotError::Io(e.to_string()))?;
    out.write_all(&(ram_len).to_le_bytes()).map_err(|e| SnapshotError::Io(e.to_string()))?;
    // 1) vCPU states (BSP first, then APs in vCPU-id order).
    let bsp = VcpuState::capture(vcpu)?;
    out.write_all(&(1u32).to_le_bytes()).map_err(|e| SnapshotError::Io(e.to_string()))?; // BSP
    bsp.write(&mut out)?;
    let mut _ap_count = 0u32;
    let mut ap_fds: Vec<std::os::unix::io::RawFd> = Vec::new();
    if let Some(h) = host {
        ap_fds = h.ctl.ap_vcpu_fds.lock().unwrap_or_else(|e| e.into_inner()).clone();
    }
    // Capture AP states through the VM fd's raw-fd constructor (each call takes a dup).
    let mut ap_states: Vec<VcpuState> = Vec::new();
    if let Some(h) = host {
        for raw in ap_fds.iter().copied() {
            use std::os::unix::io::AsRawFd;
            let d = unsafe { libc::dup(raw) };
            if d < 0 {
                continue;
            }
            // SAFETY: d is a dup of a live vcpu fd; create_vcpu_from_rawfd takes ownership.
            match unsafe { h.vm.create_vcpu_from_rawfd(d) } {
                Ok(vf) => {
                    if let Ok(st) = VcpuState::capture(&vf) {
                        ap_states.push(st);
                    }
                    let _ = vf.as_raw_fd();
                }
                Err(_) => {
                    // Ownership of d was consumed only on Ok; on Err close it.
                    unsafe { libc::close(d) };
                }
            }
        }
    }
    _ap_count = ap_states.len() as u32;
    out.write_all(&_ap_count.to_le_bytes()).map_err(|e| SnapshotError::Io(e.to_string()))?;
    for st in &ap_states {
        st.write(&mut out)?;
    }
    // 2) In-kernel irqchip state (PIC master/slave + IOAPIC) and PIT (best effort: under
    // split-irqchip the in-kernel PIT does not exist).
    let mut irqchips: Vec<u8> = Vec::new();
    let mut pit: Option<Vec<u8>> = None;
    if let Some(h) = host {
        for chip_id in [kvm_bindings::KVM_IRQCHIP_PIC_MASTER, kvm_bindings::KVM_IRQCHIP_PIC_SLAVE, kvm_bindings::KVM_IRQCHIP_IOAPIC] {
            let mut c: kvm_bindings::kvm_irqchip = Default::default();
            c.chip_id = chip_id;
            if h.vm.get_irqchip(&mut c).is_ok() {
                // SAFETY: kvm_irqchip is a plain-old-data struct; serialize its raw bytes.
                let n = std::mem::size_of::<kvm_bindings::kvm_irqchip>();
                let b = unsafe { std::slice::from_raw_parts(&c as *const _ as *const u8, n) };
                irqchips.extend_from_slice(b);
            }
        }
        if let Ok(p) = h.vm.get_pit2() {
            pit = Some(struct_bytes(&p));
        }
    }
    out.write_all(&(irqchips.len() as u32).to_le_bytes()).map_err(|e| SnapshotError::Io(e.to_string()))?;
    out.write_all(&irqchips).map_err(|e| SnapshotError::Io(e.to_string()))?;
    match &pit {
        Some(b) => {
            out.write_all(&[1u8]).map_err(|e| SnapshotError::Io(e.to_string()))?;
            out.write_all(&(b.len() as u32).to_le_bytes()).map_err(|e| SnapshotError::Io(e.to_string()))?;
            out.write_all(b).map_err(|e| SnapshotError::Io(e.to_string()))?;
        }
        None => out.write_all(&[0u8]).map_err(|e| SnapshotError::Io(e.to_string()))?,
    }
    // 2b) KVM clock (struct kvm_clock_data: clock/flags/realtime) + vCPU TSC frequency. Restoring
    // these keeps guest time monotonic across a cross-process restore (QEMU uses KVM_GET_CLOCK /
    // KVM_SET_CLOCK during migration); without them the guest's kvmclock jumps and `sleep` stalls.
    let (mut clock_ok, mut clock_bytes): (bool, Vec<u8>) = (false, Vec::new());
    if let Some(h) = host {
        if let Ok(c) = h.vm.get_clock() {
            // SAFETY: kvm_clock_data is a POD struct captured from KVM_GET_CLOCK.
            let n = std::mem::size_of::<kvm_bindings::kvm_clock_data>();
            clock_bytes = unsafe { std::slice::from_raw_parts(&c as *const _ as *const u8, n) }.to_vec();
            clock_ok = true;
        }
    }
    out.write_all(&[if clock_ok { 1u8 } else { 0u8 }]).map_err(|e| SnapshotError::Io(e.to_string()))?;
    if clock_ok {
        out.write_all(&(clock_bytes.len() as u32).to_le_bytes()).map_err(|e| SnapshotError::Io(e.to_string()))?;
        out.write_all(&clock_bytes).map_err(|e| SnapshotError::Io(e.to_string()))?;
    }
    let tsc_khz = vcpu.get_tsc_khz().unwrap_or(0);
    out.write_all(&tsc_khz.to_le_bytes()).map_err(|e| SnapshotError::Io(e.to_string()))?;
    // 3) User-space device state (virtio transports/queues, chipset devices, PCI BAR/command).
    // First let external data-plane back-ends (vhost-user) quiesce their queues.
    if let Some(d) = host.and_then(|h| h.devices.as_ref()) {
        d.lock().unwrap_or_else(|e| e.into_inner()).prepare_snapshot();
    }
    let devs: Option<Vec<u8>> = host
        .and_then(|h| h.devices.as_ref())
        .and_then(|d| d.lock().unwrap_or_else(|e| e.into_inner()).snapshot_state());
    match &devs {
        Some(b) => {
            out.write_all(&[1u8]).map_err(|e| SnapshotError::Io(e.to_string()))?;
            out.write_all(&(b.len() as u32).to_le_bytes()).map_err(|e| SnapshotError::Io(e.to_string()))?;
            out.write_all(b).map_err(|e| SnapshotError::Io(e.to_string()))?;
        }
        None => out.write_all(&[0u8]).map_err(|e| SnapshotError::Io(e.to_string()))?,
    }
    // 4) RAM.
    if ram_host != 0 && ram_len > 0 {
        let base = ram_host as *const u8;
        let mut off = 0u64;
        while off < ram_len {
            let n = ((ram_len - off) as usize).min(RAM_CHUNK);
            // SAFETY: base+off..+n inside the owned guest-RAM mapping.
            let s = unsafe { std::slice::from_raw_parts(base.add(off as usize), n) };
            out.write_all(s).map_err(|e| SnapshotError::Io(e.to_string()))?;
            off += n as u64;
        }
    }
    out.flush().map_err(|e| SnapshotError::Io(e.to_string()))?;
    // Re-enable quiesced data-plane queues so the VM can resume after the save.
    if let Some(d) = host.and_then(|h| h.devices.as_ref()) {
        d.lock().unwrap_or_else(|e| e.into_inner()).resume_after_snapshot();
    }
    Ok(())
}

fn load(vcpu: &VcpuFd, path: &str, (ram_host, ram_len): (usize, u64), host: Option<&HostCtx>) -> Result<(), SnapshotError> {
    use std::io::Read;
    let mut f = std::io::BufReader::new(
        std::fs::File::open(path).map_err(|e| SnapshotError::Io(e.to_string()))?,
    );
    let mut magic = [0u8; 8];
    f.read_exact(&mut magic)
        .map_err(|e| SnapshotError::Io(e.to_string()))?;
    if &magic != SNAP_MAGIC {
        return Err(SnapshotError::Format("bad magic".into()));
    }
    let mut lb = [0u8; 8];
    f.read_exact(&mut lb)
        .map_err(|e| SnapshotError::Io(e.to_string()))?;
    if u64::from_le_bytes(lb) != ram_len {
        return Err(SnapshotError::Format("RAM size mismatch".into()));
    }
    // 1) vCPU states.
    let mut u4 = [0u8; 4];
    f.read_exact(&mut u4).map_err(|e| SnapshotError::Io(e.to_string()))?;
    if u32::from_le_bytes(u4) != 1 {
        return Err(SnapshotError::Format("expected BSP state marker".into()));
    }
    let bsp = VcpuState::read(&mut f)?;
    f.read_exact(&mut u4).map_err(|e| SnapshotError::Io(e.to_string()))?;
    let ap_count = u32::from_le_bytes(u4) as usize;
    let mut ap_states: Vec<VcpuState> = Vec::with_capacity(ap_count);
    for _ in 0..ap_count {
        ap_states.push(VcpuState::read(&mut f)?);
    }
    // 2) irqchip + PIT.
    f.read_exact(&mut u4).map_err(|e| SnapshotError::Io(e.to_string()))?;
    let irq_len = u32::from_le_bytes(u4) as usize;
    let mut irq_bytes = vec![0u8; irq_len];
    f.read_exact(&mut irq_bytes).map_err(|e| SnapshotError::Io(e.to_string()))?;
    let mut has_pit = [0u8; 1];
    f.read_exact(&mut has_pit).map_err(|e| SnapshotError::Io(e.to_string()))?;
    let pit: Option<Vec<u8>> = if has_pit[0] != 0 {
        f.read_exact(&mut u4).map_err(|e| SnapshotError::Io(e.to_string()))?;
        let n = u32::from_le_bytes(u4) as usize;
        let mut b = vec![0u8; n];
        f.read_exact(&mut b).map_err(|e| SnapshotError::Io(e.to_string()))?;
        Some(b)
    } else {
        None
    };
    // 2b) KVM clock + TSC frequency.
    let mut has_clock = [0u8; 1];
    f.read_exact(&mut has_clock).map_err(|e| SnapshotError::Io(e.to_string()))?;
    let clock_bytes: Option<Vec<u8>> = if has_clock[0] != 0 {
        f.read_exact(&mut u4).map_err(|e| SnapshotError::Io(e.to_string()))?;
        let n = u32::from_le_bytes(u4) as usize;
        let mut b = vec![0u8; n];
        f.read_exact(&mut b).map_err(|e| SnapshotError::Io(e.to_string()))?;
        Some(b)
    } else {
        None
    };
    let mut tkb = [0u8; 4];
    f.read_exact(&mut tkb).map_err(|e| SnapshotError::Io(e.to_string()))?;
    let tsc_khz = u32::from_le_bytes(tkb);
    // 3) Device state bytes (restored after RAM is in place, below).
    let mut has_devs = [0u8; 1];
    f.read_exact(&mut has_devs).map_err(|e| SnapshotError::Io(e.to_string()))?;
    let dev_bytes: Option<Vec<u8>> = if has_devs[0] != 0 {
        f.read_exact(&mut u4).map_err(|e| SnapshotError::Io(e.to_string()))?;
        let n = u32::from_le_bytes(u4) as usize;
        let mut b = vec![0u8; n];
        f.read_exact(&mut b).map_err(|e| SnapshotError::Io(e.to_string()))?;
        Some(b)
    } else {
        None
    };
    // 4) RAM into place first, so device restore that validates guest addresses sees the snapshot.
    if ram_host != 0 && ram_len > 0 {
        let base = ram_host as *mut u8;
        let mut off = 0u64;
        while off < ram_len {
            let m = ((ram_len - off) as usize).min(RAM_CHUNK);
            // SAFETY: base+off..+m inside the owned guest-RAM mapping.
            let s = unsafe { std::slice::from_raw_parts_mut(base.add(off as usize), m) };
            f.read_exact(s)
                .map_err(|e| SnapshotError::Io(e.to_string()))?;
            off += m as u64;
        }
    }
    // 5) Apply irqchip/PIT, device state, then vCPU states (the vCPU is the last to start running).
    if let Some(h) = host {
        let chip_sz = std::mem::size_of::<kvm_bindings::kvm_irqchip>();
        for chunk in irq_bytes.chunks_exact(chip_sz) {
            // SAFETY: chunk is exactly kvm_irqchip-sized POD bytes captured from KVM_GET_IRQCHIP.
            let c: kvm_bindings::kvm_irqchip = unsafe { std::ptr::read_unaligned(chunk.as_ptr() as *const _) };
            let _ = h.vm.set_irqchip(&c);
        }
        if let Some(b) = &pit {
            if b.len() == std::mem::size_of::<kvm_bindings::kvm_pit_state2>() {
                // SAFETY: exact-size POD captured from KVM_GET_PIT2.
                let p: kvm_bindings::kvm_pit_state2 = unsafe { std::ptr::read_unaligned(b.as_ptr() as *const _) };
                let _ = h.vm.set_pit2(&p);
            }
        }
        // Align the KVM clock before restoring vCPUs/devices so guest time continues from the
        // snapshot instead of jumping to the new process's wall clock.
        if let Some(b) = &clock_bytes {
            if b.len() == std::mem::size_of::<kvm_bindings::kvm_clock_data>() {
                // SAFETY: exact-size POD captured from KVM_GET_CLOCK.
                let c: kvm_bindings::kvm_clock_data = unsafe { std::ptr::read_unaligned(b.as_ptr() as *const _) };
                if let Err(e) = h.vm.set_clock(&c) {
                    tracing::warn!(err = %e, "snapshot: KVM_SET_CLOCK failed");
                }
            }
        }
        if tsc_khz > 0 {
            let _ = vcpu.set_tsc_khz(tsc_khz);
        }
        if let (Some(b), Some(d)) = (&dev_bytes, &h.devices) {
            let _ = d.lock().unwrap_or_else(|e| e.into_inner()).restore_state(b);
        }
        // APs.
        let ap_fds = h.ctl.ap_vcpu_fds.lock().unwrap_or_else(|e| e.into_inner()).clone();
        for (raw, st) in ap_fds.iter().copied().zip(ap_states.iter()) {
            use std::os::unix::io::AsRawFd;
            let d = unsafe { libc::dup(raw) };
            if d < 0 {
                continue;
            }
            // SAFETY: d is a dup of a live vcpu fd; create_vcpu_from_rawfd takes ownership on Ok.
            match unsafe { h.vm.create_vcpu_from_rawfd(d) } {
                Ok(vf) => {
                    let _ = st.apply(&vf);
                    let _ = vf.as_raw_fd();
                }
                Err(_) => { unsafe { libc::close(d) }; },
            }
        }
    }
    // BSP last.
    bsp.apply(vcpu)?;
    // Reconnect/re-enable any vhost-user back-ends for the restored device state (the saved front-end
    // bookkeeping still holds the ring geometry; the back-end may have gone away while paused).
    if let Some(h) = host {
        if let Some(d) = h.devices.as_ref() {
            d.lock().unwrap_or_else(|e| e.into_inner()).resume_after_snapshot();
        }
    }
    Ok(())
}

/// Serialize a plain-old-data KVM struct to bytes.
fn struct_bytes<T: Copy>(v: &T) -> Vec<u8> {
    let p = v as *const T as *const u8;
    let n = std::mem::size_of::<T>();
    // SAFETY: a POD KVM struct; reading its bytes for serialization is sound.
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
    r.read_exact(&mut lb)
        .map_err(|e| SnapshotError::Io(e.to_string()))?;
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
    r.read_exact(buf)
        .map_err(|e| SnapshotError::Io(e.to_string()))?;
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
    fn struct_roundtrip_preserves_bytes() {
        let mut v: kvm_bindings::kvm_regs = Default::default();
        v.rip = 0xdead_beef;
        v.rsp = 0x1234;
        let buf = write_struct_bytes(&v);
        let back: kvm_bindings::kvm_regs = read_struct(&mut &buf[..]).unwrap();
        assert_eq!(back.rip, 0xdead_beef);
        assert_eq!(back.rsp, 0x1234);
    }
}
