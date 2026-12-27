//! A shared access contract for the fixed-address legacy MMIO devices (HPET, IOAPIC0/2, GED, TPM).
//!
//! `mmio_map::route` already turns the address map into one declarative table, but the four read arms
//! and four write arms in `device_io` still called each device with a *different* argument convention:
//! the IOAPICs and GED take the ABSOLUTE guest address, while the HPET and TPM take an offset from
//! their own base (`self.x86.hpet.read(addr - HPET_BASE, ..)`, `t.read(addr - TPM_TIS_ADDR, ..)`). That
//! mix is the remaining per-device inconsistency in an otherwise-table-driven dispatch.
//!
//! [`MmioDevice`] gives every one of them the SAME `read(addr, ..)` / `write(addr, ..)` surface taking
//! the ABSOLUTE guest address; each impl subtracts its own base. The dispatcher then reads uniformly
//! (`self.<dev>.dev_read(addr, data)`), and a new fixed device just implements this trait. The devices
//! keep their concrete inherent methods (used by their own tests / the IRQ path); these impls are thin
//! absolute-address adapters over them.

use crate::ged::{self, Ged};
use crate::hpet::{self, Hpet};
use crate::ioapic::{self, IoApic2};
#[cfg(all(feature = "dev-tpm", target_os = "linux"))]
use crate::tpm_tis::TpmTis;

/// A fixed guest-physical MMIO device addressed by ABSOLUTE guest address.
pub trait MmioDevice {
    /// Read `data.len()` bytes at absolute guest address `addr`.
    fn dev_read(&mut self, addr: u64, data: &mut [u8]);
    /// Write `data` at absolute guest address `addr`.
    fn dev_write(&mut self, addr: u64, data: &[u8]);
}

impl MmioDevice for Hpet {
    fn dev_read(&mut self, addr: u64, data: &mut [u8]) {
        self.read(addr.wrapping_sub(hpet::HPET_BASE), data);
    }
    fn dev_write(&mut self, addr: u64, data: &[u8]) {
        self.write(addr.wrapping_sub(hpet::HPET_BASE), data);
    }
}

impl MmioDevice for IoApic2 {
    fn dev_read(&mut self, addr: u64, data: &mut [u8]) {
        self.read(addr, data);
    }
    fn dev_write(&mut self, addr: u64, data: &[u8]) {
        self.write(addr, data);
    }
}

impl MmioDevice for Ged {
    fn dev_read(&mut self, addr: u64, data: &mut [u8]) {
        self.read(addr, data);
    }
    fn dev_write(&mut self, addr: u64, data: &[u8]) {
        self.write(addr, data);
    }
}

#[cfg(all(feature = "dev-tpm", target_os = "linux"))]
impl MmioDevice for TpmTis {
    fn dev_read(&mut self, addr: u64, data: &mut [u8]) {
        self.read(addr.wrapping_sub(crate::TPM_TIS_ADDR), data);
    }
    fn dev_write(&mut self, addr: u64, data: &[u8]) {
        self.write(addr.wrapping_sub(crate::TPM_TIS_ADDR), data);
    }
}

// Keep the per-address-range owners referenced so a device rename surfaces here (compile-time link).
#[allow(dead_code)]
fn _owns_symbols(a: u64) -> bool {
    hpet::Hpet::owns(a)
        || ioapic::IoApic2::owns(a)
        || ged::Ged::owns(a)
        || {
            #[cfg(all(feature = "dev-tpm", target_os = "linux"))]
            {
                (crate::TPM_TIS_ADDR..crate::TPM_TIS_ADDR + crate::TPM_TIS_LEN).contains(&a)
            }
            #[cfg(not(all(feature = "dev-tpm", target_os = "linux")))]
            {
                let _ = a;
                false
            }
        }
}
