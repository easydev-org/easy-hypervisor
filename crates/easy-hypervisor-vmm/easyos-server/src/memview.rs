//! A `GuestMem` over an already-mapped guest-RAM region (base VA + length), for the easyos server.
//! This is the same surface as `hv_easyos::EasyosGuestMem` but built from an arbitrary base/len, so
//! the shared virtio-blk device can read/write guest descriptors directly through the region.

use core::sync::atomic::{AtomicBool, Ordering};

static BOUNDS_ERR: AtomicBool = AtomicBool::new(false);

pub struct RegionMem {
    pub base: u64,
    pub len: u64,
}

impl RegionMem {
    #[inline]
    fn ok(&self, gpa: u64, n: usize) -> bool {
        if gpa.saturating_add(n as u64) > self.len {
            BOUNDS_ERR.store(true, Ordering::Relaxed);
            false
        } else {
            true
        }
    }
}

impl easy_hypervisor_vmm::hv::GuestMem for RegionMem {
    fn write_u64(&self, gpa: u64, value: u64) -> Result<(), easy_hypervisor_vmm::hv::HvError> {
        self.write_bytes(gpa, &value.to_le_bytes())
    }
    fn write_bytes(&self, gpa: u64, bytes: &[u8]) -> Result<(), easy_hypervisor_vmm::hv::HvError> {
        if !self.ok(gpa, bytes.len()) {
            return Err(easy_hypervisor_vmm::hv::HvError::Unavailable("oob".into()));
        }
        let dst = (self.base + gpa) as *mut u8;
        for (i, b) in bytes.iter().enumerate() {
            // SAFETY: bounds-checked above; the region is guest RAM the VMM owns.
            unsafe { core::ptr::write_volatile(dst.add(i), *b) };
        }
        Ok(())
    }
    fn write_u8(&self, gpa: u64, b: u8) -> Result<(), easy_hypervisor_vmm::hv::HvError> {
        self.write_bytes(gpa, &[b])
    }
    fn read_bytes(&self, gpa: u64, buf: &mut [u8]) -> Result<(), easy_hypervisor_vmm::hv::HvError> {
        if !self.ok(gpa, buf.len()) {
            return Err(easy_hypervisor_vmm::hv::HvError::Unavailable("oob".into()));
        }
        let src = (self.base + gpa) as *const u8;
        for (i, b) in buf.iter_mut().enumerate() {
            // SAFETY: bounds-checked; volatile to observe guest writes.
            *b = unsafe { core::ptr::read_volatile(src.add(i)) };
        }
        Ok(())
    }
    fn read_u8(&self, gpa: u64) -> Result<u8, easy_hypervisor_vmm::hv::HvError> {
        if !self.ok(gpa, 1) {
            return Err(easy_hypervisor_vmm::hv::HvError::Unavailable("oob".into()));
        }
        Ok(unsafe { core::ptr::read_volatile((self.base + gpa) as *const u8) })
    }
    fn size(&self) -> u64 {
        self.len
    }
}
