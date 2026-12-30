//! AArch64 `virt` machine virtio-mmio device construction.
//!
//! The virt machine has 32 virtio-mmio transports at 0x0a00_0000 + i*0x200, each with a GIC SPI
//! (SPI 32+i). Unlike the x86 microvm (which hardcodes its transport bases in `lib.rs`), the bases
//! and IRQ numbers are passed in explicitly so the device list matches the DTB.

use std::sync::Arc;

use easy_hypervisor_config::MachineConfig;
use vm_memory::GuestMemoryMmap;

use crate::VmmError;

/// Build the virtio-mmio devices requested by `config` and return `(base, Box<dyn MmioVirtio>)`
/// entries plus their GIC SPIs. `transports` maps each slot to `(base, spi)`.
pub(crate) fn build_arm_virtio(
    config: &MachineConfig,
    _mem: &GuestMemoryMmap,
    transports: &[(u64, u32)],
) -> Result<Vec<(u64, Box<dyn crate::virtio_dev::MmioVirtio>)>, VmmError> {
    let mut out: Vec<(u64, Box<dyn crate::virtio_dev::MmioVirtio>)> = Vec::new();
    let mut next = 0usize;
    let mut slot = |out: &mut Vec<(u64, Box<dyn crate::virtio_dev::MmioVirtio>)>| -> Option<(u64, u32)> {
        let t = transports.get(next).copied();
        next += 1;
        if let Some((base, spi)) = t {
            return Some((base, spi));
        }
        let _ = out;
        None
    };

    // Slot 0: virtio-blk over the first configured disk.
    #[cfg(feature = "dev-virtio-blk")]
    if let Some(d) = config.resolved_disks().first().cloned() {
        if let Some((base, spi)) = slot(&mut out) {
            let file = crate::diskfile::open_disk(&d.path, d.overlay, &config.work_dir)
                .map_err(|e| VmmError::Load(format!("open disk {}: {e}", d.path)))?;
            let dev = crate::virtio_blk::VirtioBlkMmio::new(file, spi)
                .map_err(|e| VmmError::Load(format!("virtio-blk: {e}")))?;
            out.push((base, Box::new(dev)));
            let _ = &mut out;
        }
    }

    // Slot 1: virtio-net when a network device is configured.
    #[cfg(feature = "dev-virtio-net")]
    if config.network.is_some() {
        if let Some((base, spi)) = slot(&mut out) {
            out.push((base, Box::new(crate::virtio_net::VirtioNetMmio::new(spi))));
        }
    }

    // Slot 2: virtio-rng when configured.
    #[cfg(feature = "dev-virtio-rng")]
    if config.virtio.rng.enabled {
        if let Some((base, spi)) = slot(&mut out) {
            out.push((base, Box::new(crate::virtio_core::VirtioMmio::new(
                crate::virtio_rng::VirtioRngCore::new(),
                spi,
            ))));
        }
    }

    // Slot 3: virtio-gpu when a display is configured and not disabled. Skipped with `ramfb`
    // (arm UEFI): the firmware then uses QemuRamfbDxe (etc/ramfb fw_cfg) as the GOP instead.
    #[cfg(feature = "dev-virtio-gpu")]
    if let Some(d) = config.display.as_ref() {
        if !matches!(d.device, easy_hypervisor_config::DisplayDevice::None) && !d.ramfb {
            if let Some((base, spi)) = slot(&mut out) {
                out.push((base, Box::new(crate::virtio_gpu::VirtioGpuMmio::new(spi))));
            }
        }
    }

    let _ = (Arc::new(()), _mem, slot);
    Ok(out)
}
