//! Build-time device support checks for the machine constructors.
//!
//! A machine config may ask for a device model that this binary was compiled without (feature
//! pruning: see `Cargo.toml`). The constructors must fail LOUDLY with a sentence naming the
//! feature, never silently boot a guest that is missing the hardware it asked for. These helpers
//! are the one place that sentence is produced.

use crate::VmmError;

/// Return an error naming the missing feature. Callers use this from an `#[cfg(not(feature))]
/// branch of the device construction site, so the device model itself is not compiled in.
pub fn missing(feature: &str, what: &str) -> VmmError {
    VmmError::Load(format!(
        "{what} requested but this build lacks the `{feature}` feature"
    ))
}

/// True when this binary was compiled with `feature`.
pub fn compiled(feature: &str) -> bool {
    // `cfg!` is compile-time; the string form is only used for diagnostics/`--features` listings.
    match feature {
        "dev-virtio-blk" => cfg!(feature = "dev-virtio-blk"),
        "dev-virtio-blk-legacy" => cfg!(feature = "dev-virtio-blk-legacy"),
        "dev-virtio-net" => cfg!(feature = "dev-virtio-net"),
        "dev-virtio-gpu" => cfg!(feature = "dev-virtio-gpu"),
        "dev-virtio-input" => cfg!(feature = "dev-virtio-input"),
        "dev-virtio-balloon" => cfg!(feature = "dev-virtio-balloon"),
        "dev-virtio-rng" => cfg!(feature = "dev-virtio-rng"),
        "dev-virtio-serial" => cfg!(feature = "dev-virtio-serial"),
        "dev-virtio-vsock" => cfg!(feature = "dev-virtio-vsock"),
        "dev-virtio-9p" => cfg!(feature = "dev-virtio-9p"),
        "dev-virtio-scsi" => cfg!(feature = "dev-virtio-scsi"),
        "dev-virtio-fs" => cfg!(feature = "dev-virtio-fs"),
        "dev-virtio-iommu" => cfg!(feature = "dev-virtio-iommu"),
        "dev-virtio-pmem" => cfg!(feature = "dev-virtio-pmem"),
        "dev-virtio-mem" => cfg!(feature = "dev-virtio-mem"),
        "dev-virtio-snd" => cfg!(feature = "dev-virtio-snd"),
        "dev-evio" => cfg!(feature = "dev-evio"),
        "dev-vga" => cfg!(feature = "dev-vga"),
        "dev-ahci" => cfg!(feature = "dev-ahci"),
        "dev-nvme" => cfg!(feature = "dev-nvme"),
        "dev-tpm" => cfg!(feature = "dev-tpm"),
        "dev-xhci" => cfg!(feature = "dev-xhci"),
        "dev-pflash" => cfg!(feature = "dev-pflash"),
        "dev-applesmc" => cfg!(feature = "dev-applesmc"),
        "debug-gdbstub" => cfg!(feature = "debug-gdbstub"),
        _ => false,
    }
}

/// The list of device-model features this binary was built with, for logs/`--version`.
pub fn compiled_features() -> Vec<&'static str> {
    [
        "dev-virtio-blk",
        "dev-virtio-blk-legacy",
        "dev-virtio-net",
        "dev-virtio-gpu",
        "dev-virtio-input",
        "dev-virtio-balloon",
        "dev-virtio-rng",
        "dev-virtio-serial",
        "dev-virtio-vsock",
        "dev-virtio-9p",
        "dev-virtio-scsi",
        "dev-virtio-fs",
        "dev-virtio-iommu",
        "dev-virtio-pmem",
        "dev-virtio-mem",
        "dev-virtio-snd",
        "dev-evio",
        "dev-vga",
        "dev-ahci",
        "dev-nvme",
        "dev-tpm",
        "dev-xhci",
        "dev-pflash",
        "dev-applesmc",
        "debug-gdbstub",
    ]
    .into_iter()
    .filter(|f| compiled(f))
    .collect()
}
