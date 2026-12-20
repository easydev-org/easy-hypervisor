//! Builder for the extra `[virtio.*]` devices (rng, serial, vsock, 9p, scsi, fs, iommu, pmem, mem)
//! on the PCI transport. Each device implements `VirtioDevice` and is wrapped in the generic
//! `VirtioPci<D>` transport; this module maps a config name to the concrete device.

use crate::pci::PciDevice;
use crate::VmmError;
use easy_hypervisor_config::MachineConfig;

/// Build the PCI device for `name` (one of `config.virtio.enabled_names()`), using `gsi` as its
/// legacy INTx line. Returns a loud error when the device model is not compiled in or not yet
/// implemented on this transport.
pub(crate) fn build_pci_extra(
    name: &str,
    gsi: u32,
    config: &MachineConfig,
) -> Result<Box<dyn PciDevice>, VmmError> {
    match name {
        #[cfg(feature = "dev-virtio-rng")]
        "virtio-rng" => Ok(Box::new(crate::virtio_core::VirtioPci::new(
            crate::virtio_rng::VirtioRngCore::new(),
            gsi,
        ))),
        #[cfg(not(feature = "dev-virtio-rng"))]
        "virtio-rng" => Err(crate::device_support::missing("dev-virtio-rng", "virtio-rng")),
        other => {
            let _ = (gsi, config);
            Err(VmmError::Load(format!(
                "[virtio] {other} is not implemented on the virtio-pci transport yet"
            )))
        }
    }
}
