//! Declarative address map for the fixed-MMIO devices serviced in `device_io`.
//!
//! `handle_exit`'s MMIO paths used to be a long, ORDER-SENSITIVE if-chain:
//!   `if hpet_owns(addr) {..} if ioapic2_owns(addr) {..} if ged_owns(addr) {..} ...`
//! The ordering was load-bearing (HPET and IOAPIC2 both live at 0xFED00000; the first `if` that
//! matched won, and a stray reorder would silently misroute one to the other). That is exactly the
//! kind of implicit contract that rots.
//!
//! This module turns the map into one table. Each device is a fixed `[base, base+len)` range; a lookup
//! returns which device owns `addr` (or `None`), applying an EXPLICIT precedence where two devices
//! share an address (HPET vs IOAPIC2 are mutually exclusive by machine, resolved by `hpet_enabled`).
//! The caller matches on the enum — the compiler now guarantees every device is handled, and adding a
//! device is one map entry + one match arm, not "insert an if at the right position".
//!
//! Pure data + pure functions: unit-tested without any device state.

use crate::ged;
use crate::hpet;
use crate::ioapic;

/// A fixed-MMIO device routable through [`route`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MmioDev {
    /// ACPI HPET (pc machine), at 0xFED00000 (see `hpet::HPET_BASE`).
    Hpet,
    /// Userspace IOAPIC2 (microvm), at 0xFED00000 (see `ioapic::IOAPIC2_BASE`).
    IoApic2,
    /// Userspace IOAPIC0 (split irqchip), at 0xFEC00000 (see `ioapic::IOAPIC0_BASE`).
    IoApic0,
    /// ACPI GED (microvm), at 0xFEA00000 (see `ged::GED_BASE`).
    Ged,
    /// TPM 2.0 TIS, at 0xFED40000 (see `crate::TPM_TIS_ADDR`, `TPM_TIS_LEN`).
    Tpm,
}

/// Resolve `addr` to the device that owns it, with an explicit precedence. `hpet_enabled` selects
/// HPET (pc machine) vs IOAPIC2 (microvm) at the shared 0xFED00000; `split_irqchip` gates IOAPIC0 (it
/// only exists when KVM's in-kernel IOAPIC is off). Returns `None` if no fixed device owns `addr`.
pub fn route(addr: u64, hpet_enabled: bool, split_irqchip: bool) -> Option<MmioDev> {
    // 0xFED00000 is claimed by exactly one of HPET / IOAPIC2 depending on the machine; the flag makes
    // that explicit here instead of relying on if-chain order.
    if hpet_enabled {
        if hpet::Hpet::owns(addr) {
            return Some(MmioDev::Hpet);
        }
    } else if ioapic::IoApic2::owns(addr) {
        return Some(MmioDev::IoApic2);
    }
    if split_irqchip && (ioapic::IOAPIC0_BASE..ioapic::IOAPIC0_BASE + ioapic::IOAPIC2_SIZE).contains(&addr) {
        return Some(MmioDev::IoApic0);
    }
    if ged::Ged::owns(addr) {
        return Some(MmioDev::Ged);
    }
    if (crate::TPM_TIS_ADDR..crate::TPM_TIS_ADDR + crate::TPM_TIS_LEN).contains(&addr) {
        return Some(MmioDev::Tpm);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hpet_and_ioapic2_share_0xfed00000_disambiguated_by_flag() {
        let a = hpet::HPET_BASE;
        assert_eq!(route(a, true, false), Some(MmioDev::Hpet));
        assert_eq!(route(a, false, false), Some(MmioDev::IoApic2));
    }

    #[test]
    fn ioapic0_only_under_split() {
        let a = ioapic::IOAPIC0_BASE;
        assert_eq!(route(a, false, true), Some(MmioDev::IoApic0));
        assert_eq!(route(a, false, false), None);
    }

    #[test]
    fn ged_and_tpm_route() {
        assert_eq!(route(ged::GED_BASE, false, false), Some(MmioDev::Ged));
        assert_eq!(route(crate::TPM_TIS_ADDR, false, false), Some(MmioDev::Tpm));
        // Just past the TPM window -> not TPM.
        assert_ne!(
            route(crate::TPM_TIS_ADDR + crate::TPM_TIS_LEN, false, false),
            Some(MmioDev::Tpm)
        );
        // A virtio-mmio address is NOT one of these fixed devices.
        assert_eq!(route(0xFEB0_0000, false, false), None);
    }
}
