//! Builder for the extra `[virtio.*]` devices (rng, serial, vsock, 9p, scsi, fs, iommu, pmem, mem)
//! on the PCI transport. Each device implements `VirtioDevice` and is wrapped in the generic
//! `VirtioPci<D>` transport; this module maps a config name to the concrete device.

use crate::pci::PciDevice;
use crate::VmmError;
use easy_hypervisor_config::MachineConfig;

/// Build the virtio-serial core from `[virtio.serial]` (shared by the PCI and MMIO transports).
#[cfg(feature = "dev-virtio-serial")]
pub(crate) fn build_serial_core(
    config: &MachineConfig,
) -> Result<crate::virtio_serial::VirtioSerialCore, VmmError> {
    use std::collections::VecDeque;
    use std::sync::{Arc, Mutex};
    let sc = &config.virtio.serial;
    let mut ports = Vec::new();
    let defs: Vec<(String, String)> = if sc.port.is_empty() {
        vec![("console".into(), "console".into())]
    } else {
        sc.port.iter().map(|p| (p.name.clone(), p.backend.clone())).collect()
    };
    for (i, (name, backend)) in defs.into_iter().enumerate() {
        let is_console = name == "console" || backend == "console";
        let be = if backend == "console" {
            let sink: Arc<Mutex<std::fs::File>> = match &config.serial_log {
                Some(p) => Arc::new(Mutex::new(
                    std::fs::OpenOptions::new()
                        .create(true)
                        .append(true)
                        .open(p)
                        .map_err(|e| VmmError::Load(format!("virtio-serial console log {p}: {e}")))?,
                )),
                None => Arc::new(Mutex::new(
                    std::fs::File::create(format!(
                        "{}/virtio-serial-{}.log",
                        config.work_dir.trim_end_matches('/'),
                        i
                    ))
                    .map_err(|e| VmmError::Load(format!("virtio-serial console log: {e}")))?,
                )),
            };
            crate::virtio_serial::SerialBackend::Console(sink)
        } else if let Some(path) = backend.strip_prefix("file:") {
            crate::virtio_serial::SerialBackend::File(
                std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(path)
                    .map_err(|e| VmmError::Load(format!("virtio-serial file {path}: {e}")))?,
            )
        } else if let Some(path) = backend.strip_prefix("unix:") {
            crate::virtio_serial::unix_serial_backend(path)
                .map_err(|e| VmmError::Load(format!("virtio-serial unix {path}: {e}")))?
        } else {
            return Err(VmmError::Load(format!(
                "[virtio.serial] unknown backend {backend:?}"
            )));
        };
        ports.push(crate::virtio_serial::SerialPort {
            name,
            is_console,
            backend: be,
            rx_pending: VecDeque::new(),
            guest_open: false,
            port_ready: false,
        });
    }
    Ok(crate::virtio_serial::VirtioSerialCore::new(ports, 80, 24))
}

/// Build the virtio-scsi core from the machine's `disks`/`cdroms` (one LUN per disk; CD-ROMs are
/// read-only SCSI CD-ROM LUNs). Shared by the PCI and MMIO transports.
#[cfg(feature = "dev-virtio-scsi")]
pub(crate) fn build_scsi_core(
    config: &MachineConfig,
) -> Result<crate::virtio_scsi::VirtioScsiCore, VmmError> {
    let mut luns = Vec::new();
    for d in config.resolved_disks() {
        let disk = crate::diskfile::open_disk(&d.path, d.overlay, &config.work_dir)
            .map_err(|e| VmmError::Load(format!("open disk (virtio-scsi) {}: {e}", d.path)))?;
        luns.push(crate::virtio_scsi::ScsiLun { disk, cdrom: false });
    }
    for cd in &config.cdroms {
        let disk = crate::diskfile::open_disk(cd, true, &config.work_dir)
            .map_err(|e| VmmError::Load(format!("open cdrom (virtio-scsi) {cd}: {e}")))?;
        luns.push(crate::virtio_scsi::ScsiLun { disk, cdrom: true });
    }
    Ok(crate::virtio_scsi::VirtioScsiCore::new(
        luns,
        config.virtio.scsi.queues,
    ))
}

/// Build the virtio-9p core from `[virtio.9p]` (shared by the PCI and MMIO transports).
#[cfg(feature = "dev-virtio-9p")]
pub(crate) fn build_9p_core(
    config: &MachineConfig,
) -> Result<crate::virtio_9p::Virtio9pCore, VmmError> {
    let c = &config.virtio.ninep;
    crate::virtio_9p::Virtio9pCore::new(c.tag.clone(), std::path::PathBuf::from(&c.share), c.readonly)
        .map_err(|e| VmmError::Load(format!("[virtio.9p] share {}: {e}", c.share)))
}

/// Build the virtio-fs core from `[virtio.fs]` (shared by the PCI and MMIO transports).
#[cfg(feature = "dev-virtio-fs")]
pub(crate) fn build_fs_core(
    config: &MachineConfig,
) -> Result<crate::virtio_fs::VirtioFsCore, VmmError> {
    let c = &config.virtio.fs;
    crate::virtio_fs::VirtioFsCore::new(
        c.tag.clone(),
        std::path::PathBuf::from(&c.share),
        c.readonly,
        c.queues,
    )
    .map_err(|e| VmmError::Load(format!("[virtio.fs] share {}: {e}", c.share)))
}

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
        #[cfg(feature = "dev-virtio-serial")]
        "virtio-serial" => Ok(Box::new(crate::virtio_core::VirtioPci::new(
            build_serial_core(config)?,
            gsi,
        ))),
        #[cfg(not(feature = "dev-virtio-serial"))]
        "virtio-serial" => Err(crate::device_support::missing("dev-virtio-serial", "virtio-serial")),
        #[cfg(feature = "dev-virtio-vsock")]
        "virtio-vsock" => {
            let vc = &config.virtio.vsock;
            let target = crate::net_forward::ForwardTarget::parse(&vc.listen)
                .map_err(|e| VmmError::Load(format!("[virtio.vsock] {e}")))?;
            Ok(Box::new(crate::virtio_core::VirtioPci::new(
                crate::virtio_vsock::VirtioVsockCore::new(vc.cid as u64, target),
                gsi,
            )))
        }
        #[cfg(not(feature = "dev-virtio-vsock"))]
        "virtio-vsock" => Err(crate::device_support::missing("dev-virtio-vsock", "virtio-vsock")),
        #[cfg(feature = "dev-virtio-scsi")]
        "virtio-scsi" => Ok(Box::new(crate::virtio_core::VirtioPci::new(
            build_scsi_core(config)?,
            gsi,
        ))),
        #[cfg(not(feature = "dev-virtio-scsi"))]
        "virtio-scsi" => Err(crate::device_support::missing("dev-virtio-scsi", "virtio-scsi")),
        #[cfg(feature = "dev-virtio-9p")]
        "virtio-9p" => Ok(Box::new(crate::virtio_core::VirtioPci::new(
            build_9p_core(config)?,
            gsi,
        ))),
        #[cfg(not(feature = "dev-virtio-9p"))]
        "virtio-9p" => Err(crate::device_support::missing("dev-virtio-9p", "virtio-9p")),
        #[cfg(feature = "dev-virtio-fs")]
        "virtio-fs" => Ok(Box::new(crate::virtio_core::VirtioPci::new(
            build_fs_core(config)?,
            gsi,
        ))),
        #[cfg(not(feature = "dev-virtio-fs"))]
        "virtio-fs" => Err(crate::device_support::missing("dev-virtio-fs", "virtio-fs")),
        other => {
            let _ = (gsi, config);
            Err(VmmError::Load(format!(
                "[virtio] {other} is not implemented on the virtio-pci transport yet"
            )))
        }
    }
}
