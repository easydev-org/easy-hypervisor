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
            let f = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
                .map_err(|e| VmmError::Load(format!("virtio-serial file {path}: {e}")))?;
            // Async writer thread: guest serial writes must not block on host file I/O.
            crate::virtio_serial::SerialBackend::FileAsync(crate::virtio_serial::FileSink::spawn(f))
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
#[cfg(unix)]
pub(crate) fn build_9p_core(
    config: &MachineConfig,
) -> Result<crate::virtio_9p::Virtio9pCore, VmmError> {
    let c = &config.virtio.ninep;
    crate::virtio_9p::Virtio9pCore::new(c.tag.clone(), std::path::PathBuf::from(&c.share), c.readonly)
        .map_err(|e| VmmError::Load(format!("[virtio.9p] share {}: {e}", c.share)))
}



/// Build the virtio-snd core from `[virtio.snd]` (shared by the PCI and MMIO transports).
#[cfg(feature = "dev-virtio-snd")]
pub(crate) fn build_snd_core(
    config: &MachineConfig,
    tap: Option<std::sync::Arc<std::sync::Mutex<crate::virtio_snd::PcmTap>>>,
) -> Result<crate::virtio_snd::VirtioSndCore, VmmError> {
    let c = &config.virtio.snd;
    let sink_spec = c.sink.trim();
    let sink = if sink_spec == "dummy" {
        crate::virtio_snd::SndSink::Dummy
    } else if let Some(path) = sink_spec.strip_prefix("file:") {
        let f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .map_err(|e| VmmError::Load(format!("[virtio.snd] sink file {path}: {e}")))?;
        crate::virtio_snd::SndSink::File(f)
    } else {
        return Err(VmmError::Load(format!(
            "[virtio.snd] sink {sink_spec:?}: expected \"dummy\" or \"file:<path>\""
        )));
    };
    let mut core = crate::virtio_snd::VirtioSndCore::new(sink, c.capture);
    if let Some(t) = tap {
        core.set_tap(t);
    }
    Ok(core)
}

/// Build the virtio-fs core from `[virtio.fs]` (shared by the PCI and MMIO transports).
#[cfg(feature = "dev-virtio-fs")]
#[cfg(unix)]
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



/// Base guest-physical address for the pmem/mem windows: placed just below the PCI ECAM window
/// (q35/i440fx ECAM at 0xE000_0000 -> windows from 0xD000_0000 downward; microvm ECAM at
/// 0xB000_0000 -> from 0xA000_0000 downward). This is above the PCI BAR allocation area (which
/// Linux assigns upward from the host bridge _CRS start) so BAR MMIO can never overlap the
/// window; the range is outside e820 RAM so the kernel never treats it as RAM.
#[allow(dead_code)]
pub(crate) fn extra_mem_window(config: &MachineConfig, size: u64) -> Result<u64, VmmError> {
    // RAM below the PCI hole is capped at LOW_RAM_MAX (3 GiB) and, when memory_low_mib is set,
    // at that value: the rest lives above 4 GiB. The window sits just below ECAM, so only the
    // low RAM block can collide with it.
    const LOW_RAM_MAX: u64 = 0xC000_0000;
    let low_ram = match config.memory_low_mib {
        Some(mib) => ((mib as u64) << 20).min(LOW_RAM_MAX),
        None => ((config.memory_mib as u64) << 20).min(LOW_RAM_MAX),
    };
    let ecam = if config.machine.is_pc() { 0xE000_0000u64 } else { 0xB000_0000u64 };
    let top = (ecam - 0x1000_0000) & !0x1F_FFFF; // 256 MiB below ECAM, 2 MiB aligned
    if size > top || top - size < low_ram {
        return Err(VmmError::Load(format!(
            "[virtio.pmem/mem] window {size:#x} does not fit below the PCI ECAM area (top {top:#x}, low RAM top {low_ram:#x})"
        )));
    }
    Ok(top - size)
}

/// Build the virtio-pmem core and map its backing file as a KVM memory region.
#[cfg(feature = "dev-virtio-pmem")]
#[cfg(unix)]
pub(crate) fn build_pmem_pci(
    config: &MachineConfig,
    vm: &std::sync::Arc<dyn crate::hv::Vm>,
    gsi: u32,
) -> Result<Box<dyn PciDevice>, VmmError> {
    let c = &config.virtio.pmem;
    let size = c.size_mib << 20;
    let start = extra_mem_window(config, size)?;
    if start + size > 0xE000_0000 {
        return Err(VmmError::Load(format!(
            "[virtio.pmem] {size:#x} bytes at {start:#x} would overlap the PCI ECAM window (0xE0000000)"
        )));
    }
    let f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .open(&c.path)
        .map_err(|e| VmmError::Load(format!("[virtio.pmem] open {}: {e}", c.path)))?;
    if f.metadata().map(|m| m.len()).unwrap_or(0) < size {
        f.set_len(size)
            .map_err(|e| VmmError::Load(format!("[virtio.pmem] truncate {}: {e}", c.path)))?;
    }
    use std::os::unix::io::AsRawFd;
    // SAFETY: f is a live file fd; mmap with MAP_SHARED maps `size` bytes of it.
    let ptr = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            size as usize,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED,
            f.as_raw_fd(),
            0,
        )
    };
    if ptr == libc::MAP_FAILED {
        return Err(VmmError::Load(format!(
            "[virtio.pmem] mmap {}: {}",
            c.path,
            std::io::Error::last_os_error()
        )));
    }
    vm.set_memory_slot(crate::hv::MemorySlot {
        slot: 31,
        guest_phys_addr: start,
        memory_size: size,
        userspace_addr: ptr as u64,
        flags: 0,
    })
    .map_err(|e| VmmError::Kvm(format!("[virtio.pmem] memory slot: {e}")))?;
    // Keep the file open for the lifetime of the mapping (leak the File handle; mapping holds it).
    std::mem::forget(f);
    let backing = std::sync::Arc::new(std::sync::Mutex::new((ptr as usize, size as usize)));
    Ok(Box::new(crate::virtio_core::VirtioPci::new(
        crate::virtio_pmem::VirtioPmemCore::new(start, size, Some(backing)),
        gsi,
    )))
}

#[cfg(not(unix))]
pub(crate) fn build_pmem_pci(_config: &MachineConfig, _vm: &std::sync::Arc<dyn crate::hv::Vm>, _gsi: u32) -> Result<Box<dyn PciDevice>, VmmError> {
    Err(VmmError::Load("[virtio.pmem] is Linux-only (file mmap into guest memory)".into()))
}


/// Build the virtio-mem core with its own mmap'd region and KVM slot plug/unplug callback.
#[cfg(feature = "dev-virtio-mem")]
#[cfg(unix)]
pub(crate) fn build_mem_pci(
    config: &MachineConfig,
    vm: &std::sync::Arc<dyn crate::hv::Vm>,
    gsi: u32,
) -> Result<Box<dyn PciDevice>, VmmError> {
    let c = &config.virtio.mem;
    let size = c.size_mib << 20;
    let block = c.block_size_mib << 20;
    let start = extra_mem_window(config, size)?;
    if start + size > 0xE000_0000 {
        return Err(VmmError::Load(format!(
            "[virtio.mem] {size:#x} bytes at {start:#x} would overlap the PCI ECAM window (0xE0000000)"
        )));
    }
    // Anonymous, zero-filled region reserved up front; blocks are mapped into KVM on demand.
    // SAFETY: mmap(NULL, size, PROT_READ|WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0) returns a fresh mapping.
    let ptr = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            size as usize,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    if ptr == libc::MAP_FAILED {
        return Err(VmmError::Load(format!(
            "[virtio.mem] mmap: {}",
            std::io::Error::last_os_error()
        )));
    }
    let base = ptr as u64;
    let region_start = start;
    let mut core = crate::virtio_mem::VirtioMemCore::new(start, size, block, size, base as usize);
    let vm_cb = vm.clone();
    // One KVM slot per virtio-mem block (33 + block index) so non-contiguous plugged blocks can
    // coexist: KVM_SET_USER_MEMORY_REGION on a single slot would replace the previous range.
    // The callback receives the absolute guest-physical range; convert to region-relative offsets.
    core.set_callback(Box::new(move |addr: u64, len: u64, plug: bool| {
        let bs = block.max(1);
        let rel = addr.saturating_sub(region_start);
        let first = rel / bs;
        let count = len / bs;
        for i in 0..count {
            let brel = (first + i) * bs;
            let slot = 33 + (first + i) as u32;
            // KVM_SET_USER_MEMORY_REGION via raw ioctl on the VM fd (the VmFd isn't cloneable).
            let (gpa, msize, uaddr) = if plug {
                (region_start + brel, bs, base + brel)
            } else {
                (region_start + brel, 0u64, 0u64)
            };
            let r = crate::hv::MemorySlot {
                slot,
                guest_phys_addr: gpa,
                memory_size: msize,
                userspace_addr: uaddr,
                flags: 0,
            };
            let _ = vm_cb.set_memory_slot(r);
        }
    }));
    Ok(Box::new(crate::virtio_core::VirtioPci::new(core, gsi)))
}

#[cfg(not(unix))]
pub(crate) fn build_mem_pci(_config: &MachineConfig, _vm: &std::sync::Arc<dyn crate::hv::Vm>, _gsi: u32) -> Result<Box<dyn PciDevice>, VmmError> {
    Err(VmmError::Load("[virtio.mem] is Linux-only (anonymous mmap + memory-slot plug/unplug)".into()))
}


/// Allocate the shared window for evio-shmem and map it as KVM memory slot 32.
/// Returns `(guest_phys_base, size, window)`.
#[cfg(feature = "dev-evio")]
pub(crate) fn build_evio_shmem_window(
    config: &MachineConfig,
    vm: &std::sync::Arc<dyn crate::hv::Vm>,
) -> Result<(u64, u64, std::sync::Arc<std::sync::Mutex<crate::virtio_evio_shmem::ShmemWindow>>), VmmError> {
    let c = &config.virtio.evio_shmem;
    let size = c.size_mib << 20;
    if size == 0 || size > (4096u64 << 20) {
        return Err(VmmError::Load(format!("[virtio.evio-shmem] invalid size_mib {}", c.size_mib)));
    }
    let start = extra_mem_window(config, size)?;
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        let (ptr, file_backed, file): (*mut libc::c_void, bool, Option<std::fs::File>) = if c.path.is_empty() {
            // SAFETY: anonymous MAP_SHARED mapping of `size` bytes; fd = -1.
            let p = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    size as usize,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_SHARED | libc::MAP_ANONYMOUS,
                    -1,
                    0,
                )
            };
            (p, false, None)
        } else {
            let f = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .open(&c.path)
                .map_err(|e| VmmError::Load(format!("[virtio.evio-shmem] open {}: {e}", c.path)))?;
            if f.metadata().map(|m| m.len()).unwrap_or(0) < size {
                f.set_len(size)
                    .map_err(|e| VmmError::Load(format!("[virtio.evio-shmem] truncate {}: {e}", c.path)))?;
            }
            // SAFETY: f is a live file fd; mmap maps `size` bytes of it shared read-write.
            let p = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    size as usize,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_SHARED,
                    f.as_raw_fd(),
                    0,
                )
            };
            (p, true, Some(f))
        };
        if ptr == libc::MAP_FAILED {
            return Err(VmmError::Load(format!(
                "[virtio.evio-shmem] mmap: {}",
                std::io::Error::last_os_error()
            )));
        }
        // Zero the window so the guest starts from a known state.
        // SAFETY: ptr is a valid mapping of `size` bytes just created above.
        unsafe { std::ptr::write_bytes(ptr as *mut u8, 0, size as usize) };
        vm.set_memory_slot(crate::hv::MemorySlot {
            slot: 32,
            guest_phys_addr: start,
            memory_size: size,
            userspace_addr: ptr as u64,
            flags: 0,
        })
        .map_err(|e| VmmError::Kvm(format!("[virtio.evio-shmem] memory slot: {e}")))?;
        if let Some(f) = file {
            // Keep the file open for the lifetime of the mapping.
            std::mem::forget(f);
        }
        let win = std::sync::Arc::new(std::sync::Mutex::new(crate::virtio_evio_shmem::ShmemWindow {
            ptr: ptr as usize,
            len: size,
            file_backed,
        }));
        // Publish the frozen v1 window header (or keep an existing valid one for a shared
        // file-backed window) and mark HOST_READY before the guest can map the window.
        let mut probe = crate::virtio_evio_shmem::VirtioEvioShmemCore::new(start, size, Some(win.clone()));
        probe
            .init_window()
            .map_err(|e| VmmError::Load(format!("[virtio.evio-shmem] window header init: {e}")))?;
        Ok((start, size, win))
    }
    #[cfg(not(unix))]
    {
        let _ = (vm, size, start);
        Err(VmmError::Load(
            "[virtio.evio-shmem] is Unix-only (anonymous mmap + KVM memory slot)".into(),
        ))
    }
}

/// Build the evio-shmem PCI device (allocates the shared window + KVM slot 32).
#[cfg(feature = "dev-evio")]
pub(crate) fn build_evio_shmem_pci(
    config: &MachineConfig,
    vm: &std::sync::Arc<dyn crate::hv::Vm>,
    gsi: u32,
) -> Result<Box<dyn PciDevice>, VmmError> {
    let (start, size, win) = build_evio_shmem_window(config, vm)?;
    Ok(Box::new(crate::virtio_core::VirtioPci::new(
        crate::virtio_evio_shmem::VirtioEvioShmemCore::new(start, size, Some(win)),
        gsi,
    ).without_intx()))
}

/// Build the evio-channel PCI device.
#[cfg(feature = "dev-evio")]
pub(crate) fn build_evio_channel_pci(
    config: &MachineConfig,
    gsi: u32,
    wake: std::sync::Arc<dyn Fn() + Send + Sync>,
) -> Result<Box<dyn PciDevice>, VmmError> {
    let c = &config.virtio.evio_channel;
    // `listen = "evrp:"` starts the in-process EVRP bridge that replaces easyvm-agent: the guest's
    // evcore connects on this channel and EVRP requests (PING/INFO/FS_*/EXEC/SHUTDOWN/SET_DISPLAY)
    // ride that stream. Explicit `unix:`/`tcp:` targets keep dialing out as before.
    let target = crate::evio_evrp::prepare_target(&config.work_dir, &c.listen)
        .map_err(|e| VmmError::Load(format!("[virtio.evio-channel] {e}")))?;
    let mut core = crate::virtio_evio_channel::VirtioEvioChannelCore::new(target);
    core.set_wake(wake);
    Ok(Box::new(crate::virtio_core::VirtioPci::new(core, gsi).without_intx()))
}

/// Build a generic vhost-user device (`[virtio.vhost-user]`) as a PCI device.
#[cfg(unix)]
pub(crate) fn build_vhost_user_generic_pci(
    config: &MachineConfig,
    gsi: u32,
    memory_map: std::sync::Arc<crate::guest_mem::VmMemoryMap>,
) -> Result<Box<dyn PciDevice>, VmmError> {
    let vh = config
        .virtio
        .vhost_user
        .as_ref()
        .ok_or_else(|| VmmError::Load("[virtio.vhost-user] is not configured".into()))?;
    let cfg = parse_hex(&vh.config_hex);
    let mut fw0 = 0u32;
    for f in &vh.features {
        let f = f.trim();
        if let Ok(bit) = f.parse::<u32>() {
            if bit < 32 {
                fw0 |= 1 << bit;
            }
        }
    }
    let fe = crate::virtio_vhost_user::VhostUserGeneric::new(
        &vh.socket,
        vh.device_id,
        vh.num_queues,
        vh.config_size,
        cfg,
        fw0,
        Some(memory_map.clone()),
    );
    Ok(Box::new(crate::virtio_core::VirtioPci::new(fe, gsi)))
}

#[cfg(not(unix))]
pub(crate) fn build_vhost_user_generic_pci(_config: &MachineConfig, _gsi: u32, _memory_map: std::sync::Arc<crate::guest_mem::VmMemoryMap>) -> Result<Box<dyn PciDevice>, VmmError> {
    Err(VmmError::Load("[virtio.vhost-user] requires Unix domain sockets + fd passing; not available on Windows".into()))
}


/// Build a generic vhost-user device (`[virtio.vhost-user]`) as an MMIO device.
#[cfg(unix)]
pub(crate) fn build_vhost_user_generic_mmio(
    config: &MachineConfig,
    gsi: u32,
    memory_map: std::sync::Arc<crate::guest_mem::VmMemoryMap>,
) -> Result<Box<dyn crate::virtio_dev::MmioVirtio>, VmmError> {
    let vh = config
        .virtio
        .vhost_user
        .as_ref()
        .ok_or_else(|| VmmError::Load("[virtio.vhost-user] is not configured".into()))?;
    let cfg = parse_hex(&vh.config_hex);
    let mut fw0 = 0u32;
    for f in &vh.features {
        let f = f.trim();
        if let Ok(bit) = f.parse::<u32>() {
            if bit < 32 {
                fw0 |= 1 << bit;
            }
        }
    }
    let fe = crate::virtio_vhost_user::VhostUserGeneric::new(
        &vh.socket,
        vh.device_id,
        vh.num_queues,
        vh.config_size,
        cfg,
        fw0,
        Some(memory_map.clone()),
    );
    Ok(Box::new(crate::virtio_core::VirtioMmio::new(fe, gsi)))
}

#[cfg(not(unix))]
pub(crate) fn build_vhost_user_generic_mmio(_config: &MachineConfig, _gsi: u32, _memory_map: std::sync::Arc<crate::guest_mem::VmMemoryMap>) -> Result<Box<dyn crate::virtio_dev::MmioVirtio>, VmmError> {
    Err(VmmError::Load("[virtio.vhost-user] requires Unix domain sockets + fd passing; not available on Windows".into()))
}


/// Parse an even-length hex string into bytes (empty -> empty).
#[allow(dead_code)]
pub(crate) fn parse_hex(h: &str) -> Vec<u8> {
    let h = h.trim();
    let mut out = Vec::with_capacity(h.len() / 2);
    let b = h.as_bytes();
    let mut i = 0;
    while i + 1 < b.len() {
        let hi = (b[i] as char).to_digit(16).unwrap_or(0) as u8;
        let lo = (b[i + 1] as char).to_digit(16).unwrap_or(0) as u8;
        out.push((hi << 4) | lo);
        i += 2;
    }
    out
}

/// Build the PCI device for `name` (one of `config.virtio.enabled_names()`), using `gsi` as its
/// legacy INTx line. Returns a loud error when the device model is not compiled in or not yet
/// implemented on this transport.
#[allow(dead_code)]
pub(crate) fn build_pci_extra(
    name: &str,
    gsi: u32,
    config: &MachineConfig,
    memory_map: std::sync::Arc<crate::guest_mem::VmMemoryMap>,
    wake: std::sync::Arc<dyn Fn() + Send + Sync>,
) -> Result<Box<dyn PciDevice>, VmmError> {
    build_pci_extra_iommu(name, gsi, config, None, memory_map, wake)
}

/// Like [`build_pci_extra`] but with an optional shared virtio-iommu state for the iommu device.
pub(crate) fn build_pci_extra_iommu(
    name: &str,
    gsi: u32,
    config: &MachineConfig,
    iommu: Option<std::sync::Arc<std::sync::Mutex<crate::virtio_iommu::IommuState>>>,
    memory_map: std::sync::Arc<crate::guest_mem::VmMemoryMap>,
    wake: std::sync::Arc<dyn Fn() + Send + Sync>,
) -> Result<Box<dyn PciDevice>, VmmError> {
    build_pci_extra_with_tap(name, gsi, config, iommu, memory_map, wake, None)
}

/// Like [`build_pci_extra_iommu`] but also installs the shared PCM tap on virtio-snd.
pub(crate) fn build_pci_extra_with_tap(
    name: &str,
    gsi: u32,
    config: &MachineConfig,
    iommu: Option<std::sync::Arc<std::sync::Mutex<crate::virtio_iommu::IommuState>>>,
    memory_map: std::sync::Arc<crate::guest_mem::VmMemoryMap>,
    wake: std::sync::Arc<dyn Fn() + Send + Sync>,
    snd_tap: Option<std::sync::Arc<std::sync::Mutex<crate::virtio_snd::PcmTap>>>,
) -> Result<Box<dyn PciDevice>, VmmError> {
    match name {
        #[cfg(feature = "dev-virtio-balloon")]
        "virtio-balloon" => {
            // The balloon needs the host base of guest RAM for madvise. Resolve it from the
            // first RAM region of the memory map (gpa 0).
            let (ram_host, ram_len) = memory_map
                .regions()
                .first()
                .map(|r| (r.host as usize, r.len))
                .unwrap_or((0, 0));
            let _ = &wake;
            Ok(Box::new(crate::virtio_core::VirtioPci::new(
                crate::virtio_balloon::VirtioBalloonMmio::new(gsi, ram_host, ram_len),
                gsi,
            )))
        }
        #[cfg(not(feature = "dev-virtio-balloon"))]
        "virtio-balloon" => Err(crate::device_support::missing("dev-virtio-balloon", "virtio-balloon")),
        #[cfg(feature = "dev-virtio-input")]
        "virtio-input" => Ok(Box::new(crate::virtio_core::VirtioPci::new(
            crate::virtio_input::VirtioInput::new(crate::virtio_input::InputKind::Keyboard, gsi),
            gsi,
        ))),
        #[cfg(not(feature = "dev-virtio-input"))]
        "virtio-input" => Err(crate::device_support::missing("dev-virtio-input", "virtio-input")),
        #[cfg(feature = "dev-virtio-input")]
        "virtio-input-tab" => Ok(Box::new(crate::virtio_core::VirtioPci::new(
            crate::virtio_input::VirtioInput::new(crate::virtio_input::InputKind::Tablet, gsi),
            gsi,
        ))),
        #[cfg(not(feature = "dev-virtio-input"))]
        "virtio-input-tab" => Err(crate::device_support::missing("dev-virtio-input", "virtio-input")),
        #[cfg(feature = "dev-virtio-rng")]
        "virtio-rng" => Ok(Box::new(crate::virtio_core::VirtioPci::new(
            crate::virtio_rng::VirtioRngCore::new(),
            gsi,
        ))),
        #[cfg(not(feature = "dev-virtio-rng"))]
        "virtio-rng" => Err(crate::device_support::missing("dev-virtio-rng", "virtio-rng")),
        #[cfg(feature = "dev-virtio-serial")]
        "virtio-serial" => {
            let mut sc = build_serial_core(config)?;
            sc.set_wake(wake.clone());
            Ok(Box::new(crate::virtio_core::VirtioPci::new(sc, gsi)))
        }
        #[cfg(not(feature = "dev-virtio-serial"))]
        "virtio-serial" => Err(crate::device_support::missing("dev-virtio-serial", "virtio-serial")),
        #[cfg(feature = "dev-virtio-vsock")]
        "virtio-vsock" => {
            let vc = &config.virtio.vsock;
            if vc.backend == "vhost-user" {
                #[cfg(unix)]
                {
                    let sock = vc.socket.clone().unwrap_or_default();
                    return Ok(Box::new(crate::virtio_core::VirtioPci::new(
                        crate::virtio_vhost_user::VhostUserVsock::with_memory(&sock, vc.cid as u64, Some(memory_map.clone())),
                        gsi,
                    )));
                }
                #[cfg(not(unix))]
                {
                    return Err(VmmError::Load("[virtio.vsock] backend = \"vhost-user\" requires Unix; use in-process tcp on Windows".into()));
                }
            }
            let target = crate::net_forward::ForwardTarget::parse(&vc.listen)
                .map_err(|e| VmmError::Load(format!("[virtio.vsock] {e}")))?;
            let mut vc_core = crate::virtio_vsock::VirtioVsockCore::new(vc.cid as u64, target);
            vc_core.set_wake(wake.clone());
            Ok(Box::new(crate::virtio_core::VirtioPci::new(vc_core, gsi)))
        }
        #[cfg(not(feature = "dev-virtio-vsock"))]
        "virtio-vsock" => Err(crate::device_support::missing("dev-virtio-vsock", "virtio-vsock")),
        #[cfg(feature = "dev-virtio-scsi")]
        "virtio-scsi" => {
            if config.virtio.scsi.backend == "vhost-user" {
                #[cfg(unix)]
                {
                    let sock = config.virtio.scsi.socket.clone().unwrap_or_default();
                    return Ok(Box::new(crate::virtio_core::VirtioPci::new(
                        crate::virtio_vhost_user::VhostUserScsi::with_memory(
                            &sock,
                            config.virtio.scsi.queues,
                            Some(memory_map.clone()),
                        ),
                        gsi,
                    )));
                }
                #[cfg(not(unix))]
                {
                    return Err(VmmError::Load("[virtio.scsi] backend = \"vhost-user\" requires Unix; use in-process on Windows".into()));
                }
            }
            Ok(Box::new(crate::virtio_core::VirtioPci::new(
                build_scsi_core(config)?,
                gsi,
            )))
        }
        #[cfg(not(feature = "dev-virtio-scsi"))]
        "virtio-scsi" => Err(crate::device_support::missing("dev-virtio-scsi", "virtio-scsi")),
        #[cfg(feature = "dev-virtio-9p")]
        "virtio-9p" => {
            #[cfg(unix)]
            {
                Ok(Box::new(crate::virtio_core::VirtioPci::new(
                    build_9p_core(config)?,
                    gsi,
                )))
            }
            #[cfg(not(unix))]
            {
                let _ = (config, gsi);
                Err(VmmError::Load("[virtio.9p] is Unix-only; not available on Windows".into()))
            }
        }
        #[cfg(not(feature = "dev-virtio-9p"))]
        "virtio-9p" => Err(crate::device_support::missing("dev-virtio-9p", "virtio-9p")),
        #[cfg(feature = "dev-virtio-fs")]
        "virtio-fs" => {
            if config.virtio.fs.backend == "vhost-user" {
                #[cfg(unix)]
                {
                    let sock = config.virtio.fs.socket.clone().unwrap_or_default();
                    return Ok(Box::new(crate::virtio_core::VirtioPci::new(
                        crate::virtio_vhost_user::VhostUserFs::with_dax(
                            &sock,
                            &config.virtio.fs.tag,
                            config.virtio.fs.queues,
                            Some(memory_map.clone()),
                            (config.virtio.fs.dax_mib as u64) << 20,
                        ),
                        gsi,
                    )));
                }
                #[cfg(not(unix))]
                {
                    return Err(VmmError::Load("[virtio.fs] backend = \"vhost-user\" requires Unix; not available on Windows".into()));
                }
            }
            #[cfg(unix)]
            {
                Ok(Box::new(crate::virtio_core::VirtioPci::new(
                    build_fs_core(config)?,
                    gsi,
                )))
            }
            #[cfg(not(unix))]
            {
                let _ = config;
                Err(VmmError::Load("[virtio.fs] in-process backend is Unix-only; not available on Windows".into()))
            }
        }
        #[cfg(not(feature = "dev-virtio-fs"))]
        "virtio-fs" => Err(crate::device_support::missing("dev-virtio-fs", "virtio-fs")),
        #[cfg(feature = "dev-evio")]
        "evio-channel" => build_evio_channel_pci(config, gsi, wake.clone()),
        #[cfg(not(feature = "dev-evio"))]
        "evio-channel" => Err(crate::device_support::missing("dev-evio", "evio-channel")),
        #[cfg(feature = "dev-evio")]
        "evio-shmem" => {
            // The shared window needs a KVM memory slot; callers with a `vm` handle use
            // `build_evio_shmem_pci`. This fallback path has no vm handle.
            let _ = (config, gsi, memory_map, wake);
            Err(VmmError::Load("[virtio.evio-shmem] needs the VM handle (built via build_evio_shmem_pci)".into()))
        }
        #[cfg(not(feature = "dev-evio"))]
        "evio-shmem" => Err(crate::device_support::missing("dev-evio", "evio-shmem")),
        "virtio-vhost-user" => build_vhost_user_generic_pci(config, gsi, memory_map),
        #[cfg(feature = "dev-virtio-snd")]
        "virtio-snd" => {
            let mut sc = build_snd_core(config, snd_tap.clone())?;
            sc.set_wake(wake.clone());
            Ok(Box::new(crate::virtio_core::VirtioPci::new(sc, gsi)))
        }
        #[cfg(not(feature = "dev-virtio-snd"))]
        "virtio-snd" => Err(crate::device_support::missing("dev-virtio-snd", "virtio-snd")),
        #[cfg(feature = "dev-virtio-iommu")]
        "virtio-iommu" => Ok(Box::new(crate::virtio_core::VirtioPci::new(
            match iommu {
                Some(st) => crate::virtio_iommu::VirtioIommuCore::with_state(st),
                None => crate::virtio_iommu::VirtioIommuCore::new(),
            },
            gsi,
        ))),
        #[cfg(not(feature = "dev-virtio-iommu"))]
        "virtio-iommu" => Err(crate::device_support::missing("dev-virtio-iommu", "virtio-iommu")),
        other => {
            let _ = (gsi, config, memory_map, wake, snd_tap);
            Err(VmmError::Load(format!(
                "[virtio] {other} is not implemented on the virtio-pci transport yet"
            )))
        }
    }
}
