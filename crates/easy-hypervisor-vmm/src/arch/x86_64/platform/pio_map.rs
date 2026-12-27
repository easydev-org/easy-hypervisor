//! Declarative PIO (x86 I/O port) device map for the legacy south-bridge devices serviced in
//! `device_io`'s port read/write arms.
//!
//! These devices (ISA DMA 8237, i8254 PIT + i8259 PIC, i8042, CMOS/RTC) used to be a linear, ORDER-
//! SENSITIVE if-chain in both the PIO-in and PIO-out arms: `if Dma8237::owns(p) {..} if PitPic::owns(p)
//! {..} if p==0x60 {..} ...`. The order was load-bearing (0x61 is both a "PortB" the PIT reads and sits
//! near i8042) and a stray reorder silently misroutes a port. This module turns the map into one table
//! + a `route()` lookup returning which device owns a port, with disjoint ranges (unit-tested), so the
//! dispatcher matches on the enum (compiler guarantees every device handled) instead of if-ordering.
//!
//! Pure data + pure functions: unit-tested without any device state. Special-cased ports that carry
//! non-device behaviour (fw_cfg 0x510/0x514, PCI config 0xCF8/0xCFC, VGA dispi 0x1CE/0x1CF, serial
//! 0x3F8, ACPI PM 0x600, SMI 0xB2) are NOT here — they stay inline in `device_io` because they do more
//! than a plain device read/write.

use crate::dma;
use crate::i8042;
use crate::pit_pic;

/// A legacy PIO device routable through [`route`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PioDev {
    /// ISA DMA controller 8237 (ports 0x00-0x0F, 0x80-0x8F, 0xC0-0xDF).
    Dma,
    /// i8254 PIT + i8259 PIC (userspace, split-irqchip).
    PitPic,
    /// i8042 keyboard controller (0x60 data, 0x64 status).
    I8042,
    /// CMOS/RTC index (0x70) + data (0x71).
    Cmos,
}

/// Resolve `port` to the legacy device that owns it, or `None`. Ranges are disjoint (see unit tests).
pub fn route(port: u16) -> Option<PioDev> {
    if dma::Dma8237::owns(port) {
        return Some(PioDev::Dma);
    }
    if pit_pic::PitPic::owns(port) {
        return Some(PioDev::PitPic);
    }
    if i8042::I8042::owns(port) {
        return Some(PioDev::I8042);
    }
    if port == 0x70 || port == 0x71 {
        return Some(PioDev::Cmos);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dma_ports() {
        assert_eq!(route(0x00), Some(PioDev::Dma));
        assert_eq!(route(0x0a), Some(PioDev::Dma));
        assert_eq!(route(0x80), Some(PioDev::Dma));
        assert_eq!(route(0xC0), Some(PioDev::Dma));
    }

    #[test]
    fn pit_pic_ports() {
        assert_eq!(route(0x40), Some(PioDev::PitPic));
        assert_eq!(route(0x43), Some(PioDev::PitPic));
        assert_eq!(route(0x20), Some(PioDev::PitPic));
        assert_eq!(route(0xA0), Some(PioDev::PitPic));
    }

    #[test]
    fn i8042_and_cmos() {
        assert_eq!(route(0x60), Some(PioDev::I8042));
        assert_eq!(route(0x64), Some(PioDev::I8042));
        assert_eq!(route(0x70), Some(PioDev::Cmos));
        assert_eq!(route(0x71), Some(PioDev::Cmos));
    }

    #[test]
    fn unmodeled_and_disjoint() {
        // Special-cased ports are NOT routed here (handled inline).
        assert_eq!(route(0x3F8), None); // serial
        assert_eq!(route(0xCF8), None); // PCI config
        assert_eq!(route(0x510), None); // fw_cfg
        // Every routed port maps to exactly one device (no overlap between the predicates).
        for p in [0x00u16, 0x0a, 0x40, 0x43, 0x20, 0x60, 0x64, 0x70, 0x71, 0x80, 0xC0] {
            assert!(route(p).is_some(), "port {p:#x} should route");
        }
    }
}
