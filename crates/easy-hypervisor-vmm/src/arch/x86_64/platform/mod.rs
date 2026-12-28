//! x86_64 platform models: the PC chipset and firmware-visible devices (ACPI, CMOS/RTC, DMA,
//! HPET, i8042, IOAPIC, PIT/PIC, MP table, PIRQ, fw_cfg, SMBIOS, q35 layout, PVH/Multiboot boot
//! structures, AppleSMC, CFI pflash). None of these exist on AArch64; the shared machine code
//! reaches them through this module so an AArch64 build can omit the whole tree.

// Pure-data x86 models that the shared seam names on every target (CPUID table, PIRQ routing).
pub mod cpumodel;
pub mod pirq;

// The PC chipset / firmware-visible device models: x86_64 only.
pub mod acpi;
pub mod acpi_aml;
pub mod acpi_pm;
#[cfg(feature = "dev-applesmc")]
pub mod applesmc;
pub mod cmos;
pub mod cpu_hotplug;
pub mod dma;
pub mod fw_cfg;
pub mod ged;
pub mod hpet;
pub mod i8042;
pub mod ioapic;
pub mod lapic;
pub mod mmio_device;
pub mod mmio_map;
pub mod mptable;
#[cfg(feature = "boot-multiboot")]
pub mod multiboot;
#[cfg(feature = "dev-pflash")]
pub mod pflash;
pub mod pit_pic;
pub mod pio_map;
pub mod pvh;
pub mod q35_plan;
pub mod smbios;
