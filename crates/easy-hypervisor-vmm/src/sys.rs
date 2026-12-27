//! Small platform-abstraction shims for the handful of host primitives the VMM needs across
//! Unix/Linux (KVM) and Windows (WHPX):
//!
//!   * [`EventFd`] — an edge/counter event object with the same surface the Linux code used from
//!     `vmm_sys_util::eventfd::EventFd` (`new`, `as_raw_fd`, `write`, `read`). On Unix it wraps the
//!     real eventfd; on Windows it wraps a manual-reset Win32 event (write = SetEvent, read =
//!     try-wait + ResetEvent), so the device/irq code stays identical.
//!   * [`wake`] — signal/wait helpers used by the control plane's wake objects.
//!   * [`EventWait`] — a cross-platform waitable event used for the reactor's wake/PIT channels.
//!
//! WHY: none of this is hypervisor logic. It exists so the same device model, control plane and
//! vCPU loop compile unchanged on both backends; only the primitive underneath changes.

#[cfg(windows)]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(windows)]
use std::sync::Arc;

pub use crate::RawFd;

/// Flags accepted by [`EventFd::new`]. On Unix these are passed to `eventfd(2)`; on Windows the
/// event object is always non-blocking on read (try-read) and close-on-exec is implicit.
#[cfg(target_os = "linux")]
pub const EFD_NONBLOCK: i32 = libc::EFD_NONBLOCK;
#[cfg(target_os = "macos")]
pub const EFD_NONBLOCK: i32 = 2;
#[cfg(windows)]
pub const EFD_NONBLOCK: i32 = 0;

// ---- Linux: real eventfd (via vmm-sys-util) ------------------------------------------------
#[cfg(target_os = "linux")]
pub struct EventFd {
    inner: vmm_sys_util::eventfd::EventFd,
}

#[cfg(target_os = "linux")]
impl EventFd {
    pub fn new(flags: i32) -> std::io::Result<Self> {
        Ok(EventFd {
            inner: vmm_sys_util::eventfd::EventFd::new(flags)?,
        })
    }
    pub fn as_raw_fd(&self) -> RawFd {
        use std::os::unix::io::AsRawFd;
        self.inner.as_raw_fd()
    }
    pub fn write(&self, v: u64) -> std::io::Result<()> {
        self.inner.write(v)
    }
    pub fn read(&self) -> std::io::Result<u64> {
        self.inner.read()
    }
    pub fn try_clone(&self) -> std::io::Result<Self> {
        let d = unsafe { libc::dup(self.as_raw_fd()) };
        if d < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: d is a fresh owned fd returned by dup().
        let inner = unsafe {
            <vmm_sys_util::eventfd::EventFd as std::os::unix::io::FromRawFd>::from_raw_fd(d)
        };
        Ok(EventFd { inner })
    }
}

// ---- macOS: pipe-backed event (eventfd is Linux-only) --------------------------------------
// Same surface as the Linux EventFd: write() writes an 8-byte counter to the write end and read()
// drains the 8-byte counter from the read end; `as_raw_fd` returns the readable end so tokio's
// AsyncFd / poll can await it. Semantics are edge/counter-like (coalesced wakeups), matching the
// eventfd contract the device model relies on.
#[cfg(target_os = "macos")]
pub struct EventFd {
    r: RawFd,
    w: RawFd,
}

#[cfg(target_os = "macos")]
impl EventFd {
    pub fn new(_flags: i32) -> std::io::Result<Self> {
        let mut fds = [-1 as libc::c_int; 2];
        // SAFETY: fds is a valid 2-element array; pipe fills it or returns -1.
        if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        for fd in fds {
            // SAFETY: fd is a fresh pipe end; fcntl sets non-blocking + close-on-exec.
            unsafe {
                let fl = libc::fcntl(fd, libc::F_GETFL);
                libc::fcntl(fd, libc::F_SETFL, fl | libc::O_NONBLOCK);
                let fdfl = libc::fcntl(fd, libc::F_GETFD);
                libc::fcntl(fd, libc::F_SETFD, fdfl | libc::FD_CLOEXEC);
            }
        }
        Ok(EventFd { r: fds[0], w: fds[1] })
    }
    pub fn as_raw_fd(&self) -> RawFd {
        self.r
    }
    pub fn write(&self, v: u64) -> std::io::Result<()> {
        if v == 0 {
            return Ok(());
        }
        let buf = v.to_ne_bytes();
        // SAFETY: w is our owned write end; 8-byte write fits the pipe buffer.
        let n = unsafe { libc::write(self.w, buf.as_ptr() as *const _, 8) };
        if n == 8 {
            Ok(())
        } else if n < 0 && std::io::Error::last_os_error().kind() == std::io::ErrorKind::WouldBlock {
            Ok(()) // coalesced wakeup, like a saturated eventfd
        } else {
            Err(std::io::Error::last_os_error())
        }
    }
    pub fn try_read(&self) -> std::io::Result<u64> {
        let mut buf = [0u8; 8];
        // SAFETY: r is our owned read end; 8-byte read into a local buffer.
        let n = unsafe { libc::read(self.r, buf.as_mut_ptr() as *mut _, 8) };
        if n == 8 {
            Ok(u64::from_ne_bytes(buf))
        } else if n < 0 && std::io::Error::last_os_error().kind() == std::io::ErrorKind::WouldBlock {
            Ok(0)
        } else if n == 0 {
            Ok(0)
        } else {
            Err(std::io::Error::last_os_error())
        }
    }
    pub fn read(&self) -> std::io::Result<u64> {
        loop {
            match self.try_read() {
                Ok(0) => {
                    // Wait for readability (poll), then retry; handles spurious wakeups.
                    let mut pfd = libc::pollfd { fd: self.r, events: libc::POLLIN, revents: 0 };
                    // SAFETY: pfd is valid for the call; poll only reads/writes it.
                    unsafe { libc::poll(&mut pfd, 1, -1) };
                }
                other => return other,
            }
        }
    }
    pub fn try_clone(&self) -> std::io::Result<Self> {
        // SAFETY: r/w are live fds; dup returns new owned fds.
        let r = unsafe { libc::dup(self.r) };
        let w = unsafe { libc::dup(self.w) };
        if r < 0 || w < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(EventFd { r, w })
    }
}

#[cfg(target_os = "macos")]
impl Drop for EventFd {
    fn drop(&mut self) {
        // SAFETY: r/w are owned fds; close them (avoid double close if they alias).
        unsafe {
            if self.r >= 0 {
                libc::close(self.r);
            }
            if self.w >= 0 && self.w != self.r {
                libc::close(self.w);
            }
        }
    }
}

// ---- Windows: manual-reset Win32 event -----------------------------------------------------
#[cfg(windows)]
pub struct EventFd {
    handle: Arc<std::sync::Mutex<isize>>,
    pending: Arc<AtomicBool>,
}

#[cfg(windows)]
unsafe impl Send for EventFd {}
#[cfg(windows)]
unsafe impl Sync for EventFd {}

#[cfg(windows)]
impl EventFd {
    pub fn new(_flags: i32) -> std::io::Result<Self> {
        use windows_sys::Win32::System::Threading::CreateEventW;
        // Manual-reset + initially nonsignaled.
        let h = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
        if h.is_null() {
            return Err(std::io::Error::last_os_error());
        }
        Ok(EventFd {
            handle: Arc::new(std::sync::Mutex::new(h as isize)),
            pending: Arc::new(AtomicBool::new(false)),
        })
    }
    pub fn as_raw_fd(&self) -> RawFd {
        *self.handle.lock().unwrap_or_else(|e| e.into_inner())
    }
    pub fn write(&self, v: u64) -> std::io::Result<()> {
        use windows_sys::Win32::System::Threading::SetEvent;
        if v == 0 {
            return Ok(());
        }
        self.pending.store(true, Ordering::Release);
        let h = self.as_raw_fd() as *mut core::ffi::c_void;
        unsafe {
            SetEvent(h);
        }
        Ok(())
    }
    pub fn read(&self) -> std::io::Result<u64> {
        // Blocks until the event is set, then resets it (eventfd-like drain).
        self.wait(u32::MAX)?;
        Ok(1)
    }
    /// Wait up to `timeout_ms` (0 = poll now). Returns true if the event fired; the caller's read
    /// semantics reset it.
    pub fn wait(&self, timeout_ms: u32) -> std::io::Result<bool> {
        use windows_sys::Win32::Foundation::WAIT_OBJECT_0;
        use windows_sys::Win32::System::Threading::WaitForSingleObject;
        let h = self.as_raw_fd() as *mut core::ffi::c_void;
        let r = unsafe { WaitForSingleObject(h, timeout_ms) };
        if r == WAIT_OBJECT_0 {
            self.pending.store(false, Ordering::Release);
            // Manual-reset event: reset it so the next wait blocks until the next signal.
            use windows_sys::Win32::System::Threading::ResetEvent;
            unsafe {
                ResetEvent(h);
            }
            Ok(true)
        } else {
            Ok(false)
        }
    }
    /// Non-blocking drain (eventfd read with EFD_NONBLOCK semantics).
    pub fn try_read(&self) -> std::io::Result<u64> {
        Ok(if self.wait(0)? { 1 } else { 0 })
    }
    pub fn clear(&self) {
        use windows_sys::Win32::System::Threading::ResetEvent;
        self.pending.store(false, Ordering::Release);
        let h = self.as_raw_fd() as *mut core::ffi::c_void;
        unsafe {
            ResetEvent(h);
        }
    }
    pub fn try_clone(&self) -> std::io::Result<Self> {
        // A clone shares the same underlying event object.
        Ok(EventFd {
            handle: self.handle.clone(),
            pending: self.pending.clone(),
        })
    }
}

#[cfg(windows)]
impl Drop for EventFd {
    fn drop(&mut self) {
        use windows_sys::Win32::Foundation::CloseHandle;
        // Only close when the last Arc reference goes away: try_unwrap on the Arc is not possible
        // through the Mutex<isize>, so use the strong count.
        if Arc::strong_count(&self.handle) == 1 {
            let h = *self.handle.lock().unwrap_or_else(|e| e.into_inner());
            if h != 0 {
                unsafe {
                    CloseHandle(h as *mut core::ffi::c_void);
                }
            }
        }
    }
}

// ---- raw-fd wake helpers used by the control plane -----------------------------------------

/// Write `1` to an eventfd / set a Windows event handle. No-op on invalid/zero handles.
#[cfg(unix)]
pub fn write_event(raw: RawFd) {
    if raw < 0 {
        return;
    }
    let one = 1u64.to_ne_bytes();
    // SAFETY: `raw` is a live eventfd owned by the caller; 8-byte write is the eventfd protocol.
    unsafe {
        libc::write(raw, one.as_ptr() as *const _, 8);
    }
}

#[cfg(windows)]
pub fn write_event(raw: RawFd) {
    if raw == 0 {
        return;
    }
    use windows_sys::Win32::System::Threading::SetEvent;
    unsafe {
        SetEvent(raw as *mut core::ffi::c_void);
    }
}

/// Wait until `raw` is readable/set or `timeout` elapses; returns true if it fired (draining it).
#[cfg(unix)]
pub fn wait_event_timeout(raw: RawFd, timeout: std::time::Duration) -> bool {
    if raw < 0 {
        std::thread::sleep(timeout);
        return false;
    }
    let mut pfd = libc::pollfd {
        fd: raw,
        events: libc::POLLIN,
        revents: 0,
    };
    let ms = timeout.as_millis().min(i32::MAX as u128) as i32;
    // SAFETY: pfd is valid for the call; poll only reads/writes it.
    let rc = unsafe { libc::poll(&mut pfd, 1, ms) };
    if rc > 0 && (pfd.revents & libc::POLLIN) != 0 {
        let mut buf = [0u8; 8];
        // SAFETY: drain our own eventfd into a local buffer.
        unsafe {
            libc::read(raw, buf.as_mut_ptr() as *mut _, 8);
        }
        true
    } else {
        false
    }
}

#[cfg(windows)]
pub fn wait_event_timeout(raw: RawFd, timeout: std::time::Duration) -> bool {
    if raw == 0 {
        std::thread::sleep(timeout);
        return false;
    }
    use windows_sys::Win32::Foundation::WAIT_OBJECT_0;
    use windows_sys::Win32::System::Threading::WaitForSingleObject;
    let ms = timeout.as_millis().min(u32::MAX as u128) as u32;
    let rc = unsafe { WaitForSingleObject(raw as *mut core::ffi::c_void, ms) };
    if rc == WAIT_OBJECT_0 {
        use windows_sys::Win32::System::Threading::ResetEvent;
        unsafe {
            ResetEvent(raw as *mut core::ffi::c_void);
        }
        true
    } else {
        false
    }
}

/// Duplicate a raw descriptor/handle so the caller owns an independent copy.
#[cfg(unix)]
pub fn dup_raw(raw: RawFd) -> RawFd {
    // SAFETY: raw is a live fd owned by the caller.
    unsafe { libc::dup(raw) }
}

#[cfg(windows)]
pub fn dup_raw(raw: RawFd) -> RawFd {
    use windows_sys::Win32::Foundation::{DuplicateHandle, DUPLICATE_SAME_ACCESS};
    use windows_sys::Win32::System::Threading::GetCurrentProcess;
    let cur = unsafe { GetCurrentProcess() };
    let mut out: *mut core::ffi::c_void = std::ptr::null_mut();
    let ok = unsafe {
        DuplicateHandle(
            cur,
            raw as *mut core::ffi::c_void,
            cur,
            &mut out,
            0,
            0,
            DUPLICATE_SAME_ACCESS,
        )
    };
    if ok != 0 {
        out as isize
    } else {
        0
    }
}

/// Close a raw descriptor/handle.
#[cfg(unix)]
pub fn close_raw(raw: RawFd) {
    if raw >= 0 {
        // SAFETY: caller hands over an owned fd.
        unsafe { libc::close(raw) };
    }
}

#[cfg(windows)]
pub fn close_raw(raw: RawFd) {
    if raw != 0 {
        use windows_sys::Win32::Foundation::CloseHandle;
        unsafe {
            CloseHandle(raw as *mut core::ffi::c_void);
        }
    }
}

// ---- positional file I/O (pread/pwrite) ----------------------------------------------------

/// Read exactly `buf.len()` bytes at `offset` without moving the file cursor.
#[cfg(unix)]
pub fn read_exact_at(file: &std::fs::File, buf: &mut [u8], offset: u64) -> std::io::Result<()> {
    use std::os::unix::fs::FileExt;
    file.read_exact_at(buf, offset)
}

/// Read exactly `buf.len()` bytes at `offset` without moving the file cursor.
#[cfg(windows)]
pub fn read_exact_at(file: &std::fs::File, mut buf: &mut [u8], mut offset: u64) -> std::io::Result<()> {
    use std::os::windows::fs::FileExt;
    while !buf.is_empty() {
        let n = file.seek_read(buf, offset)?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "failed to fill whole buffer",
            ));
        }
        buf = &mut buf[n..];
        offset += n as u64;
    }
    Ok(())
}

/// Write all of `buf` at `offset` without moving the file cursor.
#[cfg(unix)]
pub fn write_all_at(file: &std::fs::File, buf: &[u8], offset: u64) -> std::io::Result<()> {
    use std::os::unix::fs::FileExt;
    file.write_all_at(buf, offset)
}

/// Write all of `buf` at `offset` without moving the file cursor.
#[cfg(windows)]
pub fn write_all_at(file: &std::fs::File, mut buf: &[u8], mut offset: u64) -> std::io::Result<()> {
    use std::os::windows::fs::FileExt;
    while !buf.is_empty() {
        let n = file.seek_write(buf, offset)?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "failed to write whole buffer",
            ));
        }
        buf = &buf[n..];
        offset += n as u64;
    }
    Ok(())
}

/// Drop host pages in `[addr, addr+len)` (balloon/virtio-mem reclaim). No-op on Windows where the
/// equivalent needs allocation-granularity VirtualFree/DiscardVirtualMemory on reserved memory.
#[cfg(unix)]
pub fn discard_host_pages(addr: usize, len: usize) {
    if addr == 0 || len == 0 {
        return;
    }
    // SAFETY: addr/len describe a live guest RAM mapping owned by the VM.
    unsafe {
        libc::madvise(addr as *mut libc::c_void, len, libc::MADV_DONTNEED);
    }
}

/// Drop host pages in `[addr, addr+len)`. Windows: `DiscardVirtualMemory` (Win8+), if available.
#[cfg(windows)]
pub fn discard_host_pages(addr: usize, len: usize) {
    if addr == 0 || len == 0 {
        return;
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn DiscardVirtualMemory(virtualaddress: *mut core::ffi::c_void, size: usize) -> u32;
    }
    let page = 4096usize;
    let start = addr & !(page - 1);
    let end = (addr + len + page - 1) & !(page - 1);
    let range = end.saturating_sub(start);
    if range == 0 {
        return;
    }
    // Prefetch/discard only within the allocation: the guest RAM is one VirtualAlloc reservation,
    // so a page-aligned subrange is valid for these APIs.
    unsafe {
        let r = DiscardVirtualMemory(start as *mut core::ffi::c_void, range);
        let _ = r;
    }
}

/// Re-fault host pages in `[addr, addr+len)` (balloon WILLNEED).
#[cfg(unix)]
pub fn willneed_host_pages(addr: usize, len: usize) {
    if addr == 0 || len == 0 {
        return;
    }
    // SAFETY: addr/len describe a live guest RAM mapping owned by the VM.
    unsafe {
        libc::madvise(addr as *mut libc::c_void, len, libc::MADV_WILLNEED);
    }
}

/// Re-fault host pages in `[addr, addr+len)`.
#[cfg(windows)]
pub fn willneed_host_pages(addr: usize, len: usize) {
    if addr == 0 || len == 0 {
        return;
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn PrefetchVirtualMemory(
            processhandle: *mut core::ffi::c_void,
            numberofentries: usize,
            virtualaddresses: *const VirtualMemoryRange,
            flags: u32,
        ) -> i32;
        fn GetCurrentProcess() -> *mut core::ffi::c_void;
    }
    #[repr(C)]
    struct VirtualMemoryRange {
        virtualaddress: *mut core::ffi::c_void,
        sizeinbytes: usize,
    }
    let range = VirtualMemoryRange {
        virtualaddress: addr as *mut core::ffi::c_void,
        sizeinbytes: len,
    };
    unsafe {
        let _ = PrefetchVirtualMemory(GetCurrentProcess(), 1, &range, 0);
    }
}

/// Flush a mapped file range to backing storage (virtio-pmem FLUSH).
#[cfg(unix)]
pub fn sync_mapped_range(addr: usize, len: usize) {
    if addr == 0 || len == 0 {
        return;
    }
    // SAFETY: addr/len describe the live mapping owned by the device.
    unsafe {
        libc::msync(addr as *mut libc::c_void, len, libc::MS_SYNC);
    }
}

/// Flush a mapped file range to backing storage (virtio-pmem FLUSH).
#[cfg(windows)]
pub fn sync_mapped_range(addr: usize, len: usize) {
    if addr == 0 || len == 0 {
        return;
    }
    use windows_sys::Win32::System::Memory::FlushViewOfFile;
    // SAFETY: addr/len describe the live mapping owned by the device.
    unsafe {
        FlushViewOfFile(addr as *const core::ffi::c_void, len);
    }
}

/// Fill `buf` with OS randomness.
#[cfg(target_os = "linux")]
pub fn fill_random(buf: &mut [u8]) -> bool {
    // SAFETY: buf is a valid writable slice for the call.
    let n = unsafe { libc::getrandom(buf.as_mut_ptr() as *mut _, buf.len(), 0) };
    n == buf.len() as isize
}

/// Fill `buf` with OS randomness (macOS arc4random_buf never fails).
#[cfg(target_os = "macos")]
pub fn fill_random(buf: &mut [u8]) -> bool {
    // SAFETY: buf is a valid writable slice for the call.
    unsafe { libc::arc4random_buf(buf.as_mut_ptr() as *mut _, buf.len()) };
    true
}

/// Fill `buf` with OS randomness (BCryptGenRandom, system-preferred RNG).
#[cfg(windows)]
pub fn fill_random(buf: &mut [u8]) -> bool {
    #[link(name = "bcrypt")]
    extern "system" {
        fn BCryptGenRandom(
            halgorithm: *mut core::ffi::c_void,
            pbuffer: *mut u8,
            cbuffer: u32,
            dwflags: u32,
        ) -> i32;
    }
    const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;
    // SAFETY: buf is a valid writable slice; null algorithm + system-preferred RNG is documented.
    let rc = unsafe {
        BCryptGenRandom(
            core::ptr::null_mut(),
            buf.as_mut_ptr(),
            buf.len() as u32,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    rc == 0
}

/// Current OS thread id, usable as an opaque per-thread token.
#[cfg(unix)]
pub fn current_thread_id() -> u64 {
    // SAFETY: pthread_self takes no arguments.
    unsafe { libc::pthread_self() as u64 }
}

/// Current OS thread id, usable as an opaque per-thread token.
#[cfg(windows)]
pub fn current_thread_id() -> u64 {
    use windows_sys::Win32::System::Threading::GetCurrentThreadId;
    // SAFETY: GetCurrentThreadId takes no arguments and always succeeds.
    unsafe { GetCurrentThreadId() as u64 }
}


// ---- volatile file reader for the shared kernel loaders -------------------------------------

/// A `std::fs::File` wrapper that also implements `vm_memory::ReadVolatile`. The rust-vmm kernel
/// loaders require `ReadVolatile`; `vm-memory` only implements it for `File` behind the Unix-only
/// `rawfd` feature, so Windows needs this adapter. `read_volatile` fills the slice exactly (the
/// loaders only ever ask for exact sizes).
pub struct FileVolatile {
    file: std::fs::File,
}

impl FileVolatile {
    pub fn open(path: impl AsRef<std::path::Path>) -> std::io::Result<Self> {
        Ok(FileVolatile { file: std::fs::File::open(path)? })
    }
    pub fn from_std(file: std::fs::File) -> Self {
        FileVolatile { file }
    }
    pub fn into_std(self) -> std::fs::File {
        self.file
    }
}

impl std::io::Read for FileVolatile {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        std::io::Read::read(&mut self.file, buf)
    }
}

impl std::io::Seek for FileVolatile {
    fn seek(&mut self, pos: std::io::SeekFrom) -> std::io::Result<u64> {
        std::io::Seek::seek(&mut self.file, pos)
    }
}

impl vm_memory::ReadVolatile for FileVolatile {
    fn read_volatile<B: vm_memory::bitmap::BitmapSlice>(
        &mut self,
        buf: &mut vm_memory::VolatileSlice<'_, B>,
    ) -> Result<usize, vm_memory::VolatileMemoryError> {
        let len = buf.len() as usize;
        let mut tmp = vec![0u8; len];
        let n = std::io::Read::read(&mut self.file, &mut tmp).map_err(vm_memory::VolatileMemoryError::IOError)?;
        // `VolatileSlice::copy_from` copies min(src.len(), self.len()) bytes.
        buf.copy_from(&tmp[..n]);
        Ok(n)
    }
}

// ---- EventFd ownership from a raw descriptor/handle ----------------------------------------

/// Wrap a freshly duplicated/owned raw event descriptor as an [`EventFd`] (takes ownership).
#[cfg(target_os = "linux")]
pub fn event_from_raw(raw: RawFd) -> std::io::Result<EventFd> {
    if raw < 0 {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid fd"));
    }
    // SAFETY: raw is an owned eventfd fd (a dup or a freshly created one).
    let inner = unsafe {
        <vmm_sys_util::eventfd::EventFd as std::os::unix::io::FromRawFd>::from_raw_fd(raw)
    };
    Ok(EventFd { inner })
}

/// macOS: wrap a raw fd. `raw` is the readable end; the write end is a dup of it (a pipe created
/// by `EventFd::new` is normally used directly; this path exists for the vhost-user/kvm-key
/// registration sites, which are inert on macOS since there is no KVM ioeventfd).
#[cfg(target_os = "macos")]
pub fn event_from_raw(raw: RawFd) -> std::io::Result<EventFd> {
    if raw < 0 {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid fd"));
    }
    // SAFETY: raw is a live fd; dup gives an owned second descriptor.
    let w = unsafe { libc::dup(raw) };
    if w < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(EventFd { r: raw, w })
}

/// Wrap a freshly duplicated/owned raw event handle as an [`EventFd`] (takes ownership).
#[cfg(windows)]
pub fn event_from_raw(raw: RawFd) -> std::io::Result<EventFd> {
    if raw == 0 {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid handle"));
    }
    Ok(EventFd {
        handle: Arc::new(std::sync::Mutex::new(raw)),
        pending: Arc::new(AtomicBool::new(false)),
    })
}

/// Duplicate an EventFd's underlying descriptor/handle into a new owned EventFd.
pub fn dup_event(ev: &EventFd) -> std::io::Result<EventFd> {
    let d = dup_raw(ev.as_raw_fd());
    event_from_raw(d)
}
