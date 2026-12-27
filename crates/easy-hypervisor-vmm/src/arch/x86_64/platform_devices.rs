//! x86_64 PC platform state owned by [`crate::Devices`].
//!
//! The chipset models (CMOS/RTC, DMA, PIT/PIC, IOAPIC0/2, HPET, ACPI PM, GED, CPU hotplug, i8042,
//! fw_cfg) and the 16550A UART pair are x86_64-only; grouping them in one struct keeps the shared
//! [`crate::Devices`] architecture-neutral.

use crate::{acpi_pm, cmos, cpu_hotplug, dma, fw_cfg, ged, hpet, i8042, ioapic, pit_pic, uart8250};

/// x86_64 PC platform state owned by [`Devices`]: the chipset models (CMOS/RTC, DMA, PIT/PIC,
/// IOAPIC0/2, HPET, ACPI PM, GED, CPU hotplug, i8042, fw_cfg) and the 16550A UART pair.
pub struct X86Platform {
    pub(crate) fw_cfg: Option<fw_cfg::FwCfg>,
    pub(crate) port92: u8,
    pub(crate) cmos: cmos::Cmos,
    pub(crate) dma: dma::Dma8237,
    pub(crate) acpi_pm: acpi_pm::AcpiPm,
    pub(crate) cpu_hotplug: cpu_hotplug::CpuHotplug,
    pub(crate) ged: ged::Ged,
    pub(crate) ioapic2: ioapic::IoApic2,
    pub(crate) hpet: hpet::Hpet,
    pub(crate) hpet_enabled: bool,
    pub(crate) legacy_pci_config: bool,
    pub(crate) ioapic0: ioapic::IoApic2,
    pub(crate) split_last_tick: std::time::Instant,
    pub(crate) rtc_last_tick: std::time::Instant,
    pub(crate) pit_pic: pit_pic::PitPic,
    pub(crate) uart: uart8250::Uart8250,
    pub(crate) uart2: uart8250::Uart8250,
    pub(crate) uart_irq: std::sync::Arc<std::sync::atomic::AtomicBool>,
    pub(crate) i8042: i8042::I8042,
}
