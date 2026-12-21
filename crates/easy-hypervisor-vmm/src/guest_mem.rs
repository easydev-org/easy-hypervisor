//! Per-VM guest memory map for vhost-user back-ends (and any other data-plane offload).
//!
//! vhost-user `SET_MEM_TABLE` needs, for every guest RAM region, the guest-physical base, the host
//! virtual base (front-end mmap address) and a backing fd (memfd / hugetlbfs). `SET_VRING_ADDR`
//! then takes host virtual addresses, so the front-end must translate the device's guest-physical
//! ring pointers. Previously this information lived in two process-global `OnceLock`s
//! (`GUEST_MEMFD` / `GUEST_RAM_REGION`), which are wrong for more than one VM in a process and
//! silently sent a null fd when the RAM was anonymous. This module replaces them with a value owned
//! by each VM and handed to its vhost-user front-ends at construction.

use std::os::unix::io::{AsRawFd, RawFd};
use std::sync::Arc;

use vm_memory::{Address, GuestAddress, GuestMemoryBackend, GuestMemoryMmap};

use crate::vhost_user::MemRegion;
use crate::VmmError;

/// One contiguous guest RAM region.
#[derive(Debug)]
pub struct RamRegion {
    /// Guest-physical base address.
    pub gpa: u64,
    /// Region length in bytes.
    pub len: u64,
    /// Host virtual base (the address the VMM mapped the region at).
    pub host: u64,
    /// Backing fd (memfd / hugetlbfs file), or None for anonymous RAM. Owned by the map (closed on
    /// drop) when present.
    pub fd: Option<RawFd>,
    /// Offset of `gpa` within the backing fd.
    pub fd_offset: u64,
}

impl Drop for RamRegion {
    fn drop(&mut self) {
        if let Some(fd) = self.fd.take() {
            if fd >= 0 {
                // SAFETY: fd is an owned dup stored in this region.
                unsafe { libc::close(fd) };
            }
        }
    }
}

/// All guest RAM regions of one VM, sorted by guest-physical address.
#[derive(Debug, Default)]
pub struct VmMemoryMap {
    regions: Vec<RamRegion>,
}

impl VmMemoryMap {
    /// Build from explicit regions. Takes ownership of the fds in `regions`.
    pub fn new(mut regions: Vec<RamRegion>) -> Self {
        regions.sort_by_key(|r| r.gpa);
        VmMemoryMap { regions }
    }

    /// Build the single-region map for a freshly allocated guest RAM mmap.
    pub fn from_single(
        mem: &GuestMemoryMmap,
        gpa: u64,
        len: u64,
        fd: Option<RawFd>,
    ) -> Result<Self, VmmError> {
        let host = mem
            .get_host_address(GuestAddress(gpa))
            .map_err(|e| VmmError::Memory(format!("guest RAM host address: {e}")))? as u64;
        Ok(VmMemoryMap::new(vec![RamRegion {
            gpa,
            len,
            host,
            fd,
            fd_offset: 0,
        }]))
    }

    pub fn regions(&self) -> &[RamRegion] {
        &self.regions
    }

    /// Translate a guest-physical range `[gpa, gpa+len)` to its host virtual address. Returns None
    /// when the range is not fully inside one RAM region (vhost-user cannot map a vring that spans
    /// two regions).
    pub fn gpa_to_hva(&self, gpa: u64, len: u64) -> Option<u64> {
        for r in &self.regions {
            if gpa >= r.gpa && gpa - r.gpa <= r.len && len <= r.len - (gpa - r.gpa) {
                return Some(r.host + (gpa - r.gpa));
            }
        }
        None
    }

    /// Translate a host virtual address back to guest-physical.
    pub fn hva_to_gpa(&self, hva: u64) -> Option<u64> {
        for r in &self.regions {
            if hva >= r.host && hva - r.host < r.len {
                return Some(r.gpa + (hva - r.host));
            }
        }
        None
    }

    /// Regions in the vhost-user `SET_MEM_TABLE` shape. Each entry carries a fresh dup of the
    /// region's fd (so the caller can send it and close its copy); `None` when the region has no
    /// backing fd (anonymous RAM — the protocol requires a fd, so the front-end rejects this).
    pub fn vhost_mem_regions(&self) -> Vec<MemRegion> {
        self.regions
            .iter()
            .map(|r| MemRegion {
                guest_phys_addr: r.gpa,
                memory_size: r.len,
                userspace_addr: r.host,
                fd: r.fd.and_then(|fd| {
                    // SAFETY: fd is a live fd owned by this map.
                    let d = unsafe { libc::dup(fd) };
                    if d >= 0 {
                        Some(d)
                    } else {
                        None
                    }
                }),
            })
            .collect()
    }

    /// True when every region has a backing fd (required by `SET_MEM_TABLE`).
    pub fn all_regions_have_fd(&self) -> bool {
        !self.regions.is_empty() && self.regions.iter().all(|r| r.fd.is_some())
    }
}

/// The guest RAM region of the VM currently being constructed, used to inject a [`VmMemoryMap`]
/// into vhost-user front-ends at their construction site. Kept as an `Arc` so the map is per-VM and
/// the global slot is only a construction-time handoff (cleared/overwritten by the next VM).
static CURRENT: std::sync::Mutex<Option<Arc<VmMemoryMap>>> = std::sync::Mutex::new(None);

/// Publish the VM's memory map for construction-time lookups (front-ends built before `MicroVm`
/// exists). Returns the previous value.
pub fn set_current(map: Arc<VmMemoryMap>) -> Option<Arc<VmMemoryMap>> {
    let mut g = CURRENT.lock().unwrap_or_else(|e| e.into_inner());
    g.replace(map)
}

/// The most recently published memory map, if any.
pub fn current() -> Option<Arc<VmMemoryMap>> {
    CURRENT.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

/// Test/diagnostic helper: a map over a single anonymous region (no fd).
pub fn anonymous_map(host: u64, len: u64) -> Arc<VmMemoryMap> {
    Arc::new(VmMemoryMap::new(vec![RamRegion {
        gpa: 0,
        len,
        host,
        fd: None,
        fd_offset: 0,
    }]))
}

/// A memfd-backed map for tests: creates a memfd of `len` bytes at a fake host base `host`.
pub fn memfd_map_for_test(host: u64, len: u64) -> Arc<VmMemoryMap> {
    // SAFETY: memfd_create returns a new fd or -1.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_memfd_create,
            b"ehyp-vm-mem\0".as_ptr() as *const libc::c_char,
            0u32,
        )
    };
    let fd = fd as RawFd;
    assert!(fd >= 0, "memfd_create failed");
    Arc::new(VmMemoryMap::new(vec![RamRegion {
        gpa: 0,
        len,
        host,
        fd: Some(fd),
        fd_offset: 0,
    }]))
}

/// A dup of the map's first region fd (compat shim for callers that only need one memfd).
pub fn first_fd_dup(map: &VmMemoryMap) -> Option<RawFd> {
    let fd = map.regions.first()?.fd?;
    // SAFETY: fd is a live fd owned by the map.
    let d = unsafe { libc::dup(fd) };
    if d >= 0 {
        Some(d)
    } else {
        None
    }
}

/// Silence unused-import warnings on platforms/tests that only use some helpers.
#[allow(dead_code)]
fn _touch(f: &std::fs::File) -> RawFd {
    f.as_raw_fd()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gpa_hva_roundtrip_and_bounds() {
        let map = VmMemoryMap::new(vec![RamRegion {
            gpa: 0,
            len: 0x1000,
            host: 0x7f00_0000_0000,
            fd: None,
            fd_offset: 0,
        }]);
        assert_eq!(map.gpa_to_hva(0x100, 0x10), Some(0x7f00_0000_0100));
        assert_eq!(map.gpa_to_hva(0xff0, 0x20), None, "range crosses end");
        assert_eq!(map.gpa_to_hva(0x2000, 1), None, "outside");
        assert_eq!(map.hva_to_gpa(0x7f00_0000_0200), Some(0x200));
    }

    #[test]
    fn multiple_regions_sorted_and_translated() {
        let map = VmMemoryMap::new(vec![
            RamRegion { gpa: 0x1_0000_0000, len: 0x1000, host: 0x7f10_0000_0000, fd: None, fd_offset: 0 },
            RamRegion { gpa: 0, len: 0x1000, host: 0x7f00_0000_0000, fd: None, fd_offset: 0 },
        ]);
        assert_eq!(map.regions()[0].gpa, 0);
        assert_eq!(map.gpa_to_hva(0x1_0000_0010, 8), Some(0x7f10_0000_0010));
        assert!(!map.all_regions_have_fd());
    }

    #[test]
    fn memfd_map_has_fds_and_vhost_regions() {
        let map = memfd_map_for_test(0x7f00_0000_0000, 0x2000);
        assert!(map.all_regions_have_fd());
        let regs = map.vhost_mem_regions();
        assert_eq!(regs.len(), 1);
        assert_eq!(regs[0].memory_size, 0x2000);
        assert_eq!(regs[0].userspace_addr, 0x7f00_0000_0000);
        assert!(regs[0].fd.is_some());
        // The returned dup is independent from the map's fd.
        assert!(first_fd_dup(&map).is_some());
        // SAFETY: regs[0].fd is an owned dup returned by vhost_mem_regions.
        unsafe { libc::close(regs[0].fd.unwrap()) };
    }
}
