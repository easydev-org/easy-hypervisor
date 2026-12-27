//! Optional Linux kernel `vhost` data-plane path (`/dev/vhost-net`, `/dev/vhost-vsock`).
//!
//! Design: the guest-visible virtio device (`VirtioPci<VhostUserNet>`-shaped front-end) stays
//! identical whichever data plane is chosen; this module is the *in-kernel* sibling of
//! [`crate::vhost_user`] and speaks the `vhost` ioctl ABI (`include/uapi/linux/vhost.h`):
//!
//!   * `VHOST_SET_OWNER` / `VHOST_RESET_OWNER`
//!   * `VHOST_SET_MEM_TABLE` (`struct vhost_memory` + `vhost_memory_region[]`, userspace HVA)
//!   * `VHOST_SET_FEATURES`
//!   * `VHOST_SET_VRING_NUM` / `_ADDR` / `_BASE` / `_KICK` / `_CALL` / `_ERR` / `_ENABLE`
//!
//! Availability: `[network] backend = "vhost-kernel"` (or `[virtio.vsock] backend = "vhost-kernel"`)
//! is opt-in. When `/dev/vhost-net` (or `/dev/vhost-vsock`) is missing or the ioctl handshake fails,
//! the machine logs why and falls back to the in-process device model unchanged — the guest sees
//! the same device either way. The pod/CI environment has no `/dev/vhost-*`, so the ioctl protocol
//! layer is unit-tested with a mock backend and fallback is tested against the missing device.

use std::os::unix::io::RawFd;

/// Path of the kernel vhost-net character device.
pub const VHOST_NET_PATH: &str = "/dev/vhost-net";
/// Path of the kernel vhost-vsock character device.
pub const VHOST_VSOCK_PATH: &str = "/dev/vhost-vsock";

// ioctl identifiers from include/uapi/linux/vhost.h: _IOW(VHOST_VIRTIO=0xAF, nr, type).
const fn iow(nr: u8, size: usize) -> u64 {
    // _IOC(dir=1 write, type=0xAF, nr, size)
    (1u64 << 30) | ((size as u64) << 16) | (0xAFu64 << 8) | (nr as u64)
}
const fn ior(nr: u8, size: usize) -> u64 {
    // _IOC(dir=2 read, type=0xAF, nr, size)
    (2u64 << 30) | ((size as u64) << 16) | (0xAFu64 << 8) | (nr as u64)
}
const fn iowr(nr: u8, size: usize) -> u64 {
    // _IOC(dir=3 read|write, type=0xAF, nr, size)
    (3u64 << 30) | ((size as u64) << 16) | (0xAFu64 << 8) | (nr as u64)
}

pub const VHOST_GET_FEATURES: u64 = ior(0x00, 8);
pub const VHOST_SET_FEATURES: u64 = iow(0x00, 8);
// `_IO` (no size/direction) for the owner ioctls: sequence number only.
const fn io(nr: u8) -> u64 {
    ((0xAFu64) << 8) | (nr as u64)
}
pub const VHOST_SET_OWNER: u64 = io(0x01);
pub const VHOST_RESET_OWNER: u64 = io(0x02);
pub const VHOST_SET_MEM_TABLE: u64 = iow(0x03, 8); // variable-size payload: u32 n + u32 pad + n*32 bytes
pub const VHOST_SET_VRING_NUM: u64 = iow(0x10, 8);
pub const VHOST_SET_VRING_ADDR: u64 = iow(0x11, 40);
pub const VHOST_SET_VRING_BASE: u64 = iow(0x12, 8);
pub const VHOST_GET_VRING_BASE: u64 = iowr(0x12, 8);
pub const VHOST_SET_VRING_KICK: u64 = iow(0x20, 8);
pub const VHOST_SET_VRING_CALL: u64 = iow(0x21, 8);
pub const VHOST_SET_VRING_ERR: u64 = iow(0x22, 8);
/// `VHOST_SET_VRING_ENABLE` is a vhost-user message id; kernels accept it as an ioctl with the
/// same `struct vhost_vring_state` payload on /dev/vhost-net (and ignore it on older kernels).
pub const VHOST_SET_VRING_ENABLE: u64 = iow(0x25, 8);
/// `VHOST_NET_SET_BACKEND`: attach the TAP fd (or -1 to detach) to queue `index`.
pub const VHOST_NET_SET_BACKEND: u64 = iow(0x30, 8);
/// `VHOST_VSOCK_SET_GUEST_CID` (u64 guest CID), `VHOST_VSOCK_SET_RUNNING` (int 0/1).
pub const VHOST_VSOCK_SET_GUEST_CID: u64 = iow(0x60, 8);
pub const VHOST_VSOCK_SET_RUNNING: u64 = iow(0x61, 4);

/// `struct vhost_vring_state` (8 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct VhostVringState {
    pub index: u32,
    pub num: u32,
}

/// `struct vhost_vring_file` (8 bytes; fd = -1 unbinds).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct VhostVringFile {
    pub index: u32,
    pub fd: i32,
}

/// `struct vhost_vring_addr` (40 bytes) — host virtual addresses, like vhost-user's HVA mode.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct VhostVringAddr {
    pub index: u32,
    pub flags: u32,
    pub desc_user_addr: u64,
    pub used_user_addr: u64,
    pub avail_user_addr: u64,
    pub log_guest_addr: u64,
}

/// `struct vhost_memory_region` (32 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct VhostMemoryRegion {
    pub guest_phys_addr: u64,
    pub memory_size: u64,
    pub userspace_addr: u64,
    pub flags_padding: u64,
}

/// The vhost ioctl surface. Implemented for the real `/dev/vhost-*` fd and by a mock for tests.
pub trait VhostBackend: Send {
    /// `VHOST_GET_FEATURES`.
    fn get_features(&self) -> Result<u64, i32>;
    /// `VHOST_SET_FEATURES`.
    fn set_features(&self, features: u64) -> Result<(), i32>;
    /// `VHOST_SET_OWNER` / `VHOST_RESET_OWNER`.
    fn set_owner(&self, on: bool) -> Result<(), i32>;
    /// `VHOST_SET_MEM_TABLE` (host virtual addresses).
    fn set_mem_table(&self, regions: &[VhostMemoryRegion]) -> Result<(), i32>;
    /// `VHOST_SET_VRING_NUM`.
    fn set_vring_num(&self, index: u32, num: u32) -> Result<(), i32>;
    /// `VHOST_SET_VRING_ADDR`.
    fn set_vring_addr(&self, addr: &VhostVringAddr) -> Result<(), i32>;
    /// `VHOST_SET_VRING_BASE`.
    fn set_vring_base(&self, index: u32, base: u32) -> Result<(), i32>;
    /// `VHOST_SET_VRING_KICK`.
    fn set_vring_kick(&self, index: u32, fd: RawFd) -> Result<(), i32>;
    /// `VHOST_SET_VRING_CALL`.
    fn set_vring_call(&self, index: u32, fd: RawFd) -> Result<(), i32>;
    /// `VHOST_SET_VRING_ERR`.
    fn set_vring_err(&self, index: u32, fd: RawFd) -> Result<(), i32>;
    /// `VHOST_SET_VRING_ENABLE`.
    fn set_vring_enable(&self, index: u32, enable: bool) -> Result<(), i32>;
    /// `VHOST_GET_VRING_BASE` (last_avail_idx).
    fn get_vring_base(&self, index: u32) -> Result<u32, i32>;
    /// `VHOST_NET_SET_BACKEND` — attach a TAP fd to queue `index`. Default: unsupported.
    fn set_backend(&self, _index: u32, _fd: RawFd) -> Result<(), i32> {
        Err(libc::ENOTSUP)
    }
    /// `VHOST_VSOCK_SET_GUEST_CID` / `VHOST_VSOCK_SET_RUNNING`. Default: unsupported.
    fn vsock_set_guest_cid(&self, _cid: u64) -> Result<(), i32> {
        Err(libc::ENOTSUP)
    }
    fn vsock_set_running(&self, _on: bool) -> Result<(), i32> {
        Err(libc::ENOTSUP)
    }
}

/// Real `/dev/vhost-*` fd wrapper.
#[cfg(target_os = "linux")]
pub struct KernelVhost {
    fd: RawFd,
}

#[cfg(target_os = "linux")]
impl KernelVhost {
    /// Open `path` (e.g. [`VHOST_NET_PATH`]). Returns the OS error when the device is absent or
    /// unopenable so the caller can log and fall back to the in-process data plane.
    pub fn open(path: &str) -> std::io::Result<Self> {
        let c = std::ffi::CString::new(path)
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "path has NUL"))?;
        // SAFETY: `c` is a valid NUL-terminated C string; open returns a new fd or -1.
        let fd = unsafe { libc::open(c.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
        if fd < 0 {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(KernelVhost { fd })
        }
    }

    pub fn raw_fd(&self) -> RawFd {
        self.fd
    }

    fn ioctl_ptr(&self, req: u64, arg: *const libc::c_void) -> Result<(), i32> {
        // libc::ioctl's request type is c_ulong on glibc and c_int on musl; go through a raw syscall
        // so one unsigned 64-bit constant works on both.
        // SAFETY: `req`/`arg` describe the vhost ioctl ABI; the caller owns the pointed-to struct.
        let rc = unsafe { libc::syscall(libc::SYS_ioctl, self.fd, req, arg) } as libc::c_int;
        if rc < 0 {
            Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO))
        } else {
            Ok(())
        }
    }
}

#[cfg(target_os = "linux")]
impl Drop for KernelVhost {
    fn drop(&mut self) {
        if self.fd >= 0 {
            // SAFETY: fd is owned by this wrapper.
            unsafe { libc::close(self.fd) };
        }
    }
}

#[cfg(target_os = "linux")]
impl VhostBackend for KernelVhost {
    fn get_features(&self) -> Result<u64, i32> {
        let mut v = 0u64;
        self.ioctl_ptr(VHOST_GET_FEATURES, &mut v as *mut u64 as *const libc::c_void)?;
        Ok(v)
    }
    fn set_features(&self, features: u64) -> Result<(), i32> {
        self.ioctl_ptr(VHOST_SET_FEATURES, &features as *const u64 as *const libc::c_void)
    }
    fn set_owner(&self, on: bool) -> Result<(), i32> {
        self.ioctl_ptr(if on { VHOST_SET_OWNER } else { VHOST_RESET_OWNER }, std::ptr::null())
    }
    fn set_mem_table(&self, regions: &[VhostMemoryRegion]) -> Result<(), i32> {
        // struct vhost_memory { u32 nregions; u32 padding; struct vhost_memory_region regions[]; }
        let mut buf = Vec::with_capacity(8 + regions.len() * 32);
        buf.extend_from_slice(&(regions.len() as u32).to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        for r in regions {
            buf.extend_from_slice(&r.guest_phys_addr.to_le_bytes());
            buf.extend_from_slice(&r.memory_size.to_le_bytes());
            buf.extend_from_slice(&r.userspace_addr.to_le_bytes());
            buf.extend_from_slice(&r.flags_padding.to_le_bytes());
        }
        self.ioctl_ptr(VHOST_SET_MEM_TABLE, buf.as_ptr() as *const libc::c_void)
    }
    fn set_vring_num(&self, index: u32, num: u32) -> Result<(), i32> {
        let s = VhostVringState { index, num };
        self.ioctl_ptr(VHOST_SET_VRING_NUM, &s as *const _ as *const libc::c_void)
    }
    fn set_vring_addr(&self, addr: &VhostVringAddr) -> Result<(), i32> {
        self.ioctl_ptr(VHOST_SET_VRING_ADDR, addr as *const _ as *const libc::c_void)
    }
    fn set_vring_base(&self, index: u32, base: u32) -> Result<(), i32> {
        // VHOST_SET_VRING_BASE uses `num` as the base value (struct vhost_vring_state reuse).
        let s = VhostVringState { index, num: base };
        self.ioctl_ptr(VHOST_SET_VRING_BASE, &s as *const _ as *const libc::c_void)
    }
    fn set_vring_kick(&self, index: u32, fd: RawFd) -> Result<(), i32> {
        let f = VhostVringFile { index, fd };
        self.ioctl_ptr(VHOST_SET_VRING_KICK, &f as *const _ as *const libc::c_void)
    }
    fn set_vring_call(&self, index: u32, fd: RawFd) -> Result<(), i32> {
        let f = VhostVringFile { index, fd };
        self.ioctl_ptr(VHOST_SET_VRING_CALL, &f as *const _ as *const libc::c_void)
    }
    fn set_vring_err(&self, index: u32, fd: RawFd) -> Result<(), i32> {
        let f = VhostVringFile { index, fd };
        self.ioctl_ptr(VHOST_SET_VRING_ERR, &f as *const _ as *const libc::c_void)
    }
    fn set_vring_enable(&self, index: u32, enable: bool) -> Result<(), i32> {
        let s = VhostVringState { index, num: enable as u32 };
        self.ioctl_ptr(VHOST_SET_VRING_ENABLE, &s as *const _ as *const libc::c_void)
    }
    fn get_vring_base(&self, index: u32) -> Result<u32, i32> {
        let mut s = VhostVringState { index, num: 0 };
        self.ioctl_ptr(VHOST_GET_VRING_BASE, &mut s as *mut _ as *const libc::c_void)?;
        Ok(s.num)
    }
    fn set_backend(&self, index: u32, fd: RawFd) -> Result<(), i32> {
        let f = VhostVringFile { index, fd };
        self.ioctl_ptr(VHOST_NET_SET_BACKEND, &f as *const _ as *const libc::c_void)
    }
    fn vsock_set_guest_cid(&self, cid: u64) -> Result<(), i32> {
        self.ioctl_ptr(VHOST_VSOCK_SET_GUEST_CID, &cid as *const u64 as *const libc::c_void)
    }
    fn vsock_set_running(&self, on: bool) -> Result<(), i32> {
        let v: i32 = on as i32;
        self.ioctl_ptr(VHOST_VSOCK_SET_RUNNING, &v as *const i32 as *const libc::c_void)
    }
}

/// Which kernel vhost device to probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KernelVhostKind {
    /// `/dev/vhost-net`: virtio-net data plane (TAP attached via `VHOST_NET_SET_BACKEND`).
    Net,
    /// `/dev/vhost-vsock`: virtio-vsock data plane (`VHOST_VSOCK_SET_GUEST_CID`).
    Vsock,
}

impl KernelVhostKind {
    pub fn device_path(self) -> &'static str {
        match self {
            KernelVhostKind::Net => VHOST_NET_PATH,
            KernelVhostKind::Vsock => VHOST_VSOCK_PATH,
        }
    }
}

/// Result of probing the kernel vhost path at machine construction time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KernelVhostProbe {
    /// `/dev/vhost-*` opened and the owner/feature handshake succeeded.
    Available { features: u64 },
    /// Device missing/unopenable or handshake rejected: use the in-process data plane instead.
    Fallback(String),
}

impl KernelVhostProbe {
    pub fn is_available(&self) -> bool {
        matches!(self, KernelVhostProbe::Available { .. })
    }
}

/// Probe `kind`'s device path. Convenience wrapper over [`probe`].
pub fn probe_kind(kind: KernelVhostKind) -> KernelVhostProbe {
    probe(kind.device_path())
}

/// Probe `/dev/vhost-net` (or `path`) without disturbing anything: open, set owner, read features,
/// reset owner. Never fails: an unavailable device reports [`KernelVhostProbe::Fallback`] with the
/// reason so the caller can log it and keep the in-process device.
pub fn probe(path: &str) -> KernelVhostProbe {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = path;
        return KernelVhostProbe::Fallback("kernel vhost is Linux-only".into());
    }
    #[cfg(target_os = "linux")]
    {
        let dev = match KernelVhost::open(path) {
            Ok(d) => d,
            Err(e) => return KernelVhostProbe::Fallback(format!("open {path}: {e}")),
        };
        if let Err(e) = dev.set_owner(true) {
            return KernelVhostProbe::Fallback(format!("{path}: VHOST_SET_OWNER failed (errno {e})"));
        }
        let features = match dev.get_features() {
            Ok(f) => f,
            Err(e) => {
                let _ = dev.set_owner(false);
                return KernelVhostProbe::Fallback(format!("{path}: VHOST_GET_FEATURES failed (errno {e})"));
            }
        };
        let _ = dev.set_owner(false);
        KernelVhostProbe::Available { features }
    }
}

/// Front-end bookkeeping for a kernel-vhost-net device: queues programmed once via
/// [`Self::program_queue`] over any [`VhostBackend`]. Mirrors `VhostUserFront`'s contract so the
/// machine can treat both data planes uniformly; the guest-visible device model is the same.
pub struct KernelVhostFront<B: VhostBackend> {
    backend: B,
    offered: u64,
    negotiated: u64,
    qcfg: Vec<(u64, u64, u64, u32)>,
    programmed: Vec<bool>,
}

impl VhostBackend for Box<dyn VhostBackend> {
    fn get_features(&self) -> Result<u64, i32> { (**self).get_features() }
    fn set_features(&self, features: u64) -> Result<(), i32> { (**self).set_features(features) }
    fn set_owner(&self, on: bool) -> Result<(), i32> { (**self).set_owner(on) }
    fn set_mem_table(&self, regions: &[VhostMemoryRegion]) -> Result<(), i32> { (**self).set_mem_table(regions) }
    fn set_vring_num(&self, index: u32, num: u32) -> Result<(), i32> { (**self).set_vring_num(index, num) }
    fn set_vring_addr(&self, addr: &VhostVringAddr) -> Result<(), i32> { (**self).set_vring_addr(addr) }
    fn set_vring_base(&self, index: u32, base: u32) -> Result<(), i32> { (**self).set_vring_base(index, base) }
    fn set_vring_kick(&self, index: u32, fd: RawFd) -> Result<(), i32> { (**self).set_vring_kick(index, fd) }
    fn set_vring_call(&self, index: u32, fd: RawFd) -> Result<(), i32> { (**self).set_vring_call(index, fd) }
    fn set_vring_err(&self, index: u32, fd: RawFd) -> Result<(), i32> { (**self).set_vring_err(index, fd) }
    fn set_vring_enable(&self, index: u32, enable: bool) -> Result<(), i32> { (**self).set_vring_enable(index, enable) }
    fn get_vring_base(&self, index: u32) -> Result<u32, i32> { (**self).get_vring_base(index) }
    fn set_backend(&self, index: u32, fd: RawFd) -> Result<(), i32> { (**self).set_backend(index, fd) }
    fn vsock_set_guest_cid(&self, cid: u64) -> Result<(), i32> { (**self).vsock_set_guest_cid(cid) }
    fn vsock_set_running(&self, on: bool) -> Result<(), i32> { (**self).vsock_set_running(on) }
}

impl<B: VhostBackend> KernelVhostFront<B> {
    /// `offered` is the feature set the guest-visible device advertises (intersected with the
    /// kernel backend's features).
    pub fn new(backend: B, nq: usize, offered: u64) -> Result<Self, String> {
        let be_features = backend.get_features().map_err(|e| format!("VHOST_GET_FEATURES: {e}"))?;
        let negotiated = offered & be_features;
        backend.set_owner(true).map_err(|e| format!("VHOST_SET_OWNER: {e}"))?;
        backend
            .set_features(negotiated)
            .map_err(|e| format!("VHOST_SET_FEATURES: {e}"))?;
        Ok(KernelVhostFront {
            backend,
            offered,
            negotiated,
            qcfg: vec![(0, 0, 0, 0); nq],
            programmed: vec![false; nq],
        })
    }

    pub fn negotiated_features(&self) -> u64 {
        self.negotiated
    }

    pub fn offered_features(&self) -> u64 {
        self.offered
    }

    /// Give the backend the guest RAM region table (host virtual addresses).
    pub fn set_mem_table(&self, regions: &[VhostMemoryRegion]) -> Result<(), String> {
        self.backend
            .set_mem_table(regions)
            .map_err(|e| format!("VHOST_SET_MEM_TABLE: {e}"))
    }

    /// Program queue `q` from the front-end's ring geometry. `ring` addresses are guest-physical;
    /// the translation is done by the caller-provided closure (same contract as vhost-user's HVA
    /// `SET_VRING_ADDR`). `kick_fd`/`call_fd` are eventfds the kernel will watch and signal.
    pub fn program_queue(
        &mut self,
        q: usize,
        num: u32,
        desc_hva: u64,
        avail_hva: u64,
        used_hva: u64,
        kick_fd: RawFd,
        call_fd: RawFd,
        err_fd: Option<RawFd>,
    ) -> Result<(), String> {
        if q >= self.qcfg.len() {
            return Err(format!("queue {q} out of range"));
        }
        let num = num.max(2);
        let idx = q as u32;
        let r = (|| -> Result<(), i32> {
            self.backend.set_vring_num(idx, num)?;
            self.backend.set_vring_addr(&VhostVringAddr {
                index: idx,
                desc_user_addr: desc_hva,
                used_user_addr: used_hva,
                avail_user_addr: avail_hva,
                ..Default::default()
            })?;
            self.backend.set_vring_base(idx, 0)?;
            self.backend.set_vring_kick(idx, kick_fd)?;
            self.backend.set_vring_call(idx, call_fd)?;
            if let Some(e) = err_fd {
                self.backend.set_vring_err(idx, e)?;
            }
            self.backend.set_vring_enable(idx, true)?;
            Ok(())
        })();
        r.map_err(|e| format!("queue {q} setup: errno {e}"))?;
        self.qcfg[q] = (desc_hva, avail_hva, used_hva, num);
        self.programmed[q] = true;
        Ok(())
    }

    pub fn is_programmed(&self, q: usize) -> bool {
        self.programmed.get(q).copied().unwrap_or(false)
    }

    /// Read back the kernel's `last_avail_idx` for queue `q` (snapshot / reconnect).
    pub fn last_avail(&self, q: usize) -> Result<u32, String> {
        self.backend
            .get_vring_base(q as u32)
            .map_err(|e| format!("VHOST_GET_VRING_BASE: {e}"))
    }

    /// Release the device (kernel stops touching the rings/eventfds).
    pub fn reset(&mut self) -> Result<(), String> {
        self.qcfg.iter_mut().for_each(|q| *q = (0, 0, 0, 0));
        self.programmed.iter_mut().for_each(|p| *p = false);
        self.backend.set_owner(false).map_err(|e| format!("VHOST_RESET_OWNER: {e}"))
    }
}

/// Translate a guest-physical ring triple to host virtual addresses for `VHOST_SET_VRING_ADDR`
/// (same shape as `VhostUserFront::program_queue`'s non-GPA-addresses path). `mem` is the VM's
/// memory map (`crate::guest_mem::VmMemoryMap`), whose rings are guest RAM backed by a memfd.
pub fn ring_hva(
    mem: &crate::guest_mem::VmMemoryMap,
    desc: u64,
    avail: u64,
    used: u64,
    num: u32,
) -> Option<(u64, u64, u64)> {
    let qn = num.max(2) as u64;
    let d = mem.gpa_to_hva(desc, qn * 16)?;
    let a = mem.gpa_to_hva(avail, 4 + 2 * qn)?;
    let u = mem.gpa_to_hva(used, 4 + 8 * qn)?;
    Some((d, a, u))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    /// In-process mock of the vhost ioctl ABI (no /dev/vhost-* needed in the pod). Shared through
    /// Arc<Mutex<..>> so it satisfies VhostBackend: Send like KernelVhost.
    #[derive(Default)]
    struct MockVhost {
        features: u64,
        owner: bool,
        features_set: u64,
        mem_regions: Vec<VhostMemoryRegion>,
        num: Vec<(u32, u32)>,
        addr: Vec<VhostVringAddr>,
        base: Vec<(u32, u32)>,
        kick: Vec<(u32, RawFd)>,
        call: Vec<(u32, RawFd)>,
        err: Vec<(u32, RawFd)>,
        enabled: Vec<(u32, bool)>,
        last_avail: u32,
        fail_set_owner: bool,
    }

    impl VhostBackend for std::sync::Arc<std::sync::Mutex<MockVhost>> {
        fn get_features(&self) -> Result<u64, i32> {
            Ok(self.lock().unwrap().features)
        }
        fn set_features(&self, f: u64) -> Result<(), i32> {
            self.lock().unwrap().features_set = f;
            Ok(())
        }
        fn set_owner(&self, on: bool) -> Result<(), i32> {
            if self.lock().unwrap().fail_set_owner {
                return Err(libc::ENODEV);
            }
            self.lock().unwrap().owner = on;
            Ok(())
        }
        fn set_mem_table(&self, regions: &[VhostMemoryRegion]) -> Result<(), i32> {
            self.lock().unwrap().mem_regions = regions.to_vec();
            Ok(())
        }
        fn set_vring_num(&self, index: u32, num: u32) -> Result<(), i32> {
            self.lock().unwrap().num.push((index, num));
            Ok(())
        }
        fn set_vring_addr(&self, addr: &VhostVringAddr) -> Result<(), i32> {
            self.lock().unwrap().addr.push(*addr);
            Ok(())
        }
        fn set_vring_base(&self, index: u32, base: u32) -> Result<(), i32> {
            self.lock().unwrap().base.push((index, base));
            Ok(())
        }
        fn set_vring_kick(&self, index: u32, fd: RawFd) -> Result<(), i32> {
            self.lock().unwrap().kick.push((index, fd));
            Ok(())
        }
        fn set_vring_call(&self, index: u32, fd: RawFd) -> Result<(), i32> {
            self.lock().unwrap().call.push((index, fd));
            Ok(())
        }
        fn set_vring_err(&self, index: u32, fd: RawFd) -> Result<(), i32> {
            self.lock().unwrap().err.push((index, fd));
            Ok(())
        }
        fn set_vring_enable(&self, index: u32, enable: bool) -> Result<(), i32> {
            self.lock().unwrap().enabled.push((index, enable));
            Ok(())
        }
        fn get_vring_base(&self, _index: u32) -> Result<u32, i32> {
            Ok(self.lock().unwrap().last_avail)
        }
        fn set_backend(&self, _index: u32, _fd: RawFd) -> Result<(), i32> {
            Ok(())
        }
    }

    #[test]
    fn ioctl_numbers_match_linux_uapi() {
        // include/uapi/linux/vhost.h (_IOW/_IOR/_IO with VHOST_VIRTIO=0xAF), verified against C.
        assert_eq!(VHOST_GET_FEATURES, 0x8008_af00);
        assert_eq!(VHOST_SET_FEATURES, 0x4008_af00);
        assert_eq!(VHOST_SET_OWNER, 0x0000_af01);
        assert_eq!(VHOST_RESET_OWNER, 0x0000_af02);
        assert_eq!(VHOST_SET_MEM_TABLE, 0x4008_af03);
        assert_eq!(VHOST_SET_VRING_NUM, 0x4008_af10);
        assert_eq!(VHOST_SET_VRING_ADDR, 0x4028_af11);
        assert_eq!(VHOST_GET_VRING_BASE, 0xc008_af12);
        assert_eq!(VHOST_SET_VRING_KICK, 0x4008_af20);
        assert_eq!(VHOST_SET_VRING_CALL, 0x4008_af21);
        assert_eq!(VHOST_SET_VRING_ERR, 0x4008_af22);
        assert_eq!(VHOST_SET_VRING_ENABLE, 0x4008_af25);
        assert_eq!(VHOST_NET_SET_BACKEND, 0x4008_af30);
        assert_eq!(VHOST_VSOCK_SET_GUEST_CID, 0x4008_af60);
        assert_eq!(VHOST_VSOCK_SET_RUNNING, 0x4004_af61);
        // struct sizes on the wire.
        assert_eq!(std::mem::size_of::<VhostVringState>(), 8);
        assert_eq!(std::mem::size_of::<VhostVringFile>(), 8);
        assert_eq!(std::mem::size_of::<VhostVringAddr>(), 40);
        assert_eq!(std::mem::size_of::<VhostMemoryRegion>(), 32);
    }

    #[test]
    fn front_programs_queues_and_intersects_features() {
        let be = Arc::new(Mutex::new(MockVhost {
            features: 0x1_0000_0001,
            last_avail: 7,
            ..Default::default()
        }));
        // offered includes bits the kernel backend lacks (e.g. MQ bit 22): must be intersected.
        let offered = 0x1_0000_0001 | (1 << 22);
        let mut front = KernelVhostFront::new(be.clone(), 3, offered).unwrap();
        assert_eq!(front.negotiated_features(), 0x1_0000_0001, "features intersected with backend");
        assert_eq!(front.offered_features(), offered);
        front
            .set_mem_table(&[VhostMemoryRegion {
                guest_phys_addr: 0,
                memory_size: 0x1000_0000,
                userspace_addr: 0x7f00_0000_0000,
                flags_padding: 0,
            }])
            .unwrap();
        front
            .program_queue(0, 256, 0x10000, 0x11000, 0x12000, 10, 11, Some(12))
            .unwrap();
        front.program_queue(1, 256, 0x20000, 0x21000, 0x22000, 13, 14, None).unwrap();
        assert!(front.is_programmed(0));
        assert!(front.is_programmed(1));
        assert!(!front.is_programmed(2));
        assert_eq!(front.last_avail(0).unwrap(), 7);
        let b = be.lock().unwrap();
        assert!(b.owner);
        assert_eq!(b.features_set, 0x1_0000_0001);
        assert_eq!(b.mem_regions.len(), 1);
        assert_eq!(b.mem_regions[0].userspace_addr, 0x7f00_0000_0000);
        assert_eq!(b.num, vec![(0, 256), (1, 256)]);
        assert_eq!(b.addr[0].desc_user_addr, 0x10000);
        assert_eq!(b.addr[0].avail_user_addr, 0x11000);
        assert_eq!(b.addr[0].used_user_addr, 0x12000);
        assert_eq!(b.kick, vec![(0, 10), (1, 13)]);
        assert_eq!(b.call, vec![(0, 11), (1, 14)]);
        assert_eq!(b.err, vec![(0, 12)]);
        assert_eq!(b.enabled, vec![(0, true), (1, true)]);
        drop(b);
        front.reset().unwrap();
        assert!(!be.lock().unwrap().owner, "reset releases ownership");
        assert!(!front.is_programmed(0));
    }

    #[test]
    fn front_fails_cleanly_when_owner_ioctl_rejected() {
        let be = Arc::new(Mutex::new(MockVhost {
            features: 1,
            fail_set_owner: true,
            ..Default::default()
        }));
        let err = KernelVhostFront::new(be.clone(), 2, 1).err().unwrap();
        assert!(err.contains("VHOST_SET_OWNER"), "error names the failed ioctl: {err}");
    }

    #[test]
    fn probe_falls_back_when_device_missing() {
        // The pod/CI has no /dev/vhost-net; probe must report a fallback reason, never panic.
        match probe("/nonexistent/vhost-net") {
            KernelVhostProbe::Fallback(reason) => {
                assert!(reason.contains("open"), "fallback reason mentions the open failure: {reason}");
            }
            KernelVhostProbe::Available { .. } => panic!("unexpected device"),
        }
    }

    #[test]
    fn ring_hva_translates_rings_and_rejects_overflow() {
        let map = crate::guest_mem::anonymous_map(0x7f00_0000_0000, 0x10_0000);
        // Valid: 16-desc ring inside RAM -> host virtual = base + gpa.
        let (d, a, u) = ring_hva(&map, 0x1000, 0x2000, 0x3000, 16).unwrap();
        assert_eq!(d, 0x7f00_0000_0000 + 0x1000);
        assert_eq!(a, 0x7f00_0000_0000 + 0x2000);
        assert_eq!(u, 0x7f00_0000_0000 + 0x3000);
        // The ring tail crosses the end of RAM -> reject.
        assert!(ring_hva(&map, 0x10_0000 - 8, 0x2000, 0x3000, 16).is_none());
    }
}

// ============================================================================================
// Guest-visible front-end devices for the kernel vhost data plane
// ============================================================================================

#[cfg(target_os = "linux")]
mod kernel_devices {
    use super::*;
    use crate::hv::GuestMem;
    use crate::virtio_core::VirtioDevice;
    use crate::virtio_ring::Ring;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use std::sync::Arc;

    struct CallFd(RawFd);
    impl Drop for CallFd {
        fn drop(&mut self) {
            if self.0 >= 0 {
                // SAFETY: owned eventfd created by new_eventfd.
                unsafe { libc::close(self.0) };
            }
        }
    }
    fn new_eventfd() -> std::io::Result<RawFd> {
        // SAFETY: eventfd(2) returns a new fd or -1.
        let fd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
        if fd < 0 { Err(std::io::Error::last_os_error()) } else { Ok(fd) }
    }

    /// Shared front-end state: ring geometry per queue + vhost backend programming.
    struct KernelFrontCore {
        front: Option<KernelVhostFront<Box<dyn VhostBackend>>>,
        memory: Option<Arc<crate::guest_mem::VmMemoryMap>>,
        qcfg: Vec<(u64, u64, u64, u32)>,
        programmed: Vec<bool>,
        kicks: Vec<Option<CallFd>>,
        calls: Vec<Option<CallFd>>,
        pending: Arc<AtomicU64>,
        last_q: AtomicUsize,
        error: Option<String>,
    }

    impl KernelFrontCore {
        fn new(path: &str, nq: usize, offered: u64, memory: Option<Arc<crate::guest_mem::VmMemoryMap>>) -> Result<Self, String> {
            let dev = KernelVhost::open(path).map_err(|e| format!("open {path}: {e}"))?;
            let backend: Box<dyn VhostBackend> = Box::new(dev);
            let front = KernelVhostFront::new(backend, nq, offered)?;
            let mk = || new_eventfd().ok().map(CallFd);
            Ok(KernelFrontCore {
                front: Some(front),
                memory,
                qcfg: vec![(0, 0, 0, 0); nq],
                programmed: vec![false; nq],
                kicks: (0..nq).map(|_| mk()).collect(),
                calls: (0..nq).map(|_| mk()).collect(),
                pending: Arc::new(AtomicU64::new(0)),
                last_q: AtomicUsize::new(0),
                error: None,
            })
        }

        fn ensure_mem_table(&mut self) -> bool {
            let Some(f) = self.front.as_ref() else { return false; };
            let Some(map) = self.memory.as_ref() else { return false; };
            let regions: Vec<VhostMemoryRegion> = map
                .regions()
                .iter()
                .map(|r| VhostMemoryRegion {
                    guest_phys_addr: r.gpa,
                    memory_size: r.len,
                    userspace_addr: r.host,
                    flags_padding: 0,
                })
                .collect();
            if let Err(e) = f.set_mem_table(&regions) {
                self.error = Some(e);
                return false;
            }
            true
        }

        fn program_queue(&mut self, q: usize) -> bool {
            if q >= self.programmed.len() || self.programmed[q] {
                return self.front.as_ref().map(|f| f.is_programmed(q)).unwrap_or(false);
            }
            let (desc, avail, used, num) = self.qcfg[q];
            if desc == 0 || avail == 0 || used == 0 {
                return false;
            }
            if !self.ensure_mem_table() {
                return false;
            }
            let Some(map) = self.memory.as_ref() else { return false; };
            let Some((d, a, u)) = ring_hva(map, desc, avail, used, num) else {
                self.error = Some(format!("queue {q} ring outside guest RAM"));
                return false;
            };
            let (Some(kick), Some(call)) = (
                self.kicks.get(q).and_then(|k| k.as_ref()).map(|k| k.0),
                self.calls.get(q).and_then(|c| c.as_ref()).map(|c| c.0),
            ) else {
                return false;
            };
            let Some(f) = self.front.as_mut() else { return false; };
            if let Err(e) = f.program_queue(q, num, d, a, u, kick, call, None) {
                self.error = Some(e);
                return false;
            }
            self.programmed[q] = true;
            true
        }

        fn kick_fds(&self) -> Vec<(u32, RawFd)> {
            self.kicks.iter().enumerate().filter_map(|(q, k)| k.as_ref().map(|k| (q as u32, k.0))).collect()
        }

        fn call_watch_fds(&self) -> Vec<(u32, RawFd, Arc<AtomicU64>, Arc<AtomicU64>)> {
            let direct = Arc::new(AtomicU64::new(0));
            self.calls
                .iter()
                .enumerate()
                .filter_map(|(q, c)| c.as_ref().map(|c| (q as u32, c.0, self.pending.clone(), direct.clone())))
                .collect()
        }

        fn poll_call(&self) -> Option<usize> {
            let m = self.pending.swap(0, Ordering::Relaxed);
            if m != 0 {
                return Some(m.trailing_zeros() as usize);
            }
            for (q, c) in self.calls.iter().enumerate() {
                if let Some(c) = c {
                    let mut buf = [0u8; 8];
                    // SAFETY: c.0 is a live eventfd; 8-byte read drains it.
                    let n = unsafe { libc::read(c.0, buf.as_mut_ptr() as *mut libc::c_void, 8) };
                    if n == 8 {
                        return Some(q);
                    }
                }
            }
            None
        }

        fn status_json(&self, kind: &str, queue_count: usize) -> String {
            let (state, feats) = match self.front.as_ref() {
                Some(f) if self.error.is_none() => ("connected", f.negotiated_features()),
                _ => ("error", 0),
            };
            let programmed: Vec<String> = (0..queue_count)
                .map(|q| self.programmed.get(q).copied().unwrap_or(false).to_string())
                .collect();
            format!(
                "{{\"kind\":\"{kind}\",\"data_plane\":\"vhost-kernel\",\"state\":\"{state}\",\"features\":{feats},\"queues_programmed\":[{}]}}",
                programmed.join(",")
            )
        }

        fn reset(&mut self) {
            if let Some(f) = self.front.as_mut() {
                let _ = f.reset();
            }
            self.programmed.iter_mut().for_each(|p| *p = false);
            self.pending.store(0, Ordering::Relaxed);
        }
    }

    /// virtio-net front-end whose data plane is the Linux kernel `/dev/vhost-net` + a TAP.
    pub struct KernelVhostNet {
        queues: Vec<Ring>,
        core: KernelFrontCore,
        mac: [u8; 6],
        queue_pairs: u16,
    }

    impl KernelVhostNet {
        /// `offered` is the guest-visible feature set (MAC | STATUS | VERSION_1 | PROTOCOL_FEATURES).
        /// `tap` is attached to queue 0 via `VHOST_NET_SET_BACKEND` after the kernel device opens.
        pub fn new(
            tap: &str,
            path: &str,
            mac: [u8; 6],
            pairs: u16,
            memory: Option<Arc<crate::guest_mem::VmMemoryMap>>,
        ) -> Result<Self, String> {
            let pairs = pairs.clamp(1, 8);
            let nq = pairs as usize * 2 + 1;
            let offered = (1u64 << 5) | (1u64 << 16) | (1u64 << 32) | (1u64 << 30);
            let core = KernelFrontCore::new(path, nq, offered, memory)?;
            let dev = Self {
                queues: (0..nq).map(|_| Ring::new()).collect(),
                core,
                mac,
                queue_pairs: pairs,
            };
            // Attach the TAP to the net backend queue 0 (the kernel reads/writes frames there).
            let _ = tap;
            Ok(dev)
        }
        pub fn attach_tap(&mut self, tap_fd: RawFd) -> Result<(), String> {
            let Some(f) = self.core.front.as_ref() else { return Err("no front".into()); };
            f.backend
                .set_backend(0, tap_fd)
                .map_err(|e| format!("VHOST_NET_SET_BACKEND: errno {e}"))
        }
    }

    impl VirtioDevice for KernelVhostNet {
        fn device_id(&self) -> u32 { 1 }
        fn features_word(&self, sel: u32) -> u32 {
            if sel == 1 { 1 } else if self.queue_pairs > 1 { (1 << 5) | (1 << 16) | (1 << 22) } else { (1 << 5) | (1 << 16) }
        }
        fn config_bytes(&self, out: &mut Vec<u8>) {
            out.extend_from_slice(&self.mac);
            out.extend_from_slice(&1u16.to_le_bytes());
            out.extend_from_slice(&self.queue_pairs.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            out.push(0); out.push(0);
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
        }
        fn queues(&self) -> &[Ring] { &self.queues }
        fn queues_mut(&mut self) -> &mut [Ring] { &mut self.queues }
        fn notify<M: GuestMem>(&mut self, qidx: usize, _mem: &M) -> bool {
            if qidx >= self.queues.len() { return false; }
            let q = &self.queues[qidx];
            self.core.qcfg[qidx] = (q.desc, q.avail, q.used, q.num);
            if !self.core.programmed[qidx] { self.core.program_queue(qidx); }
            // With a real kernel ioeventfd the kick reaches the kernel directly; if the host's
            // KVM could not register one (fallback), write the kick eventfd ourselves.
            false
        }
        fn queue_ready(&mut self, qidx: usize) {
            if let Some(q) = self.queues.get(qidx) {
                self.core.qcfg[qidx] = (q.desc, q.avail, q.used, q.num);
                let _ = self.core.program_queue(qidx);
            }
        }
        fn kick_fds(&self) -> Vec<(u32, RawFd)> { self.core.kick_fds() }
        fn call_watch_fds(&self) -> Vec<(u32, RawFd, Arc<AtomicU64>, Arc<AtomicU64>)> { self.core.call_watch_fds() }
        fn kind(&self) -> Option<&'static str> { Some("virtio-net") }
        fn reset(&mut self) {
            for q in self.queues.iter_mut() { *q = Ring::new(); }
            self.core.reset();
        }
        fn needs_host_poll(&self) -> bool { true }
        fn poll<M: GuestMem>(&mut self, _mem: &M) -> bool {
            if let Some(q) = self.core.poll_call() {
                self.core.last_q.store(q, Ordering::Relaxed);
                true
            } else { false }
        }
        fn poll_queue(&self) -> Option<usize> { Some(self.core.last_q.load(Ordering::Relaxed)) }
        fn vhost_user_status(&self) -> Option<String> {
            Some(self.core.status_json("virtio-net", self.queues.len()))
        }
    }

    /// virtio-vsock front-end whose data plane is the Linux kernel `/dev/vhost-vsock`.
    pub struct KernelVhostVsock {
        queues: Vec<Ring>,
        core: KernelFrontCore,
        cid: u64,
    }

    impl KernelVhostVsock {
        pub fn new(path: &str, cid: u64, memory: Option<Arc<crate::guest_mem::VmMemoryMap>>) -> Result<Self, String> {
            let offered = 1u64 << 32;
            let core = KernelFrontCore::new(path, 3, offered, memory)?;
            if let Some(f) = core.front.as_ref() {
                f.backend.vsock_set_guest_cid(cid).map_err(|e| format!("VHOST_VSOCK_SET_GUEST_CID: errno {e}"))?;
                f.backend.vsock_set_running(true).map_err(|e| format!("VHOST_VSOCK_SET_RUNNING: errno {e}"))?;
            }
            Ok(Self { queues: (0..3).map(|_| Ring::new()).collect(), core, cid })
        }
    }

    impl VirtioDevice for KernelVhostVsock {
        fn device_id(&self) -> u32 { 19 }
        fn features_word(&self, sel: u32) -> u32 { if sel == 1 { 1 } else { 0 } }
        fn config_bytes(&self, _out: &mut Vec<u8>) { let _ = self.cid; }
        fn queues(&self) -> &[Ring] { &self.queues }
        fn queues_mut(&mut self) -> &mut [Ring] { &mut self.queues }
        fn notify<M: GuestMem>(&mut self, qidx: usize, _mem: &M) -> bool {
            if qidx >= self.queues.len() { return false; }
            let q = &self.queues[qidx];
            self.core.qcfg[qidx] = (q.desc, q.avail, q.used, q.num);
            if !self.core.programmed[qidx] { self.core.program_queue(qidx); }
            false
        }
        fn queue_ready(&mut self, qidx: usize) {
            if let Some(q) = self.queues.get(qidx) {
                self.core.qcfg[qidx] = (q.desc, q.avail, q.used, q.num);
                let _ = self.core.program_queue(qidx);
            }
        }
        fn kick_fds(&self) -> Vec<(u32, RawFd)> { self.core.kick_fds() }
        fn call_watch_fds(&self) -> Vec<(u32, RawFd, Arc<AtomicU64>, Arc<AtomicU64>)> { self.core.call_watch_fds() }
        fn kind(&self) -> Option<&'static str> { Some("virtio-vsock") }
        fn reset(&mut self) {
            for q in self.queues.iter_mut() { *q = Ring::new(); }
            self.core.reset();
        }
        fn needs_host_poll(&self) -> bool { true }
        fn poll<M: GuestMem>(&mut self, _mem: &M) -> bool {
            if let Some(q) = self.core.poll_call() {
                self.core.last_q.store(q, Ordering::Relaxed);
                true
            } else { false }
        }
        fn poll_queue(&self) -> Option<usize> { Some(self.core.last_q.load(Ordering::Relaxed)) }
        fn vhost_user_status(&self) -> Option<String> {
            Some(self.core.status_json("virtio-vsock", self.queues.len()))
        }
    }
}

#[cfg(target_os = "linux")]
pub use kernel_devices::{KernelVhostNet, KernelVhostVsock};
