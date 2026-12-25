//! Named build steps extracted from `MicroVm::create()` so the microvm constructor reads as a sequence
//! of steps: build the PCI host bridge, build the virtio-mmio devices + TPM, and load/detect the kernel.
//! Kept in their own submodule so `machine_create.rs` stays under the file-size budget.

use crate::*;

/// Assemble the q35 PCI host bridge from `config` (machine.pci): a modern virtio-pci-blk on 0:2.0, plus
/// optional AHCI (0:3.0) and NVMe (0:4.0). Returns `None` when `machine.pci` is off. Extracted from
/// `create` so the constructor reads as named steps.
pub(crate) fn build_pci_bridge(config: &MachineConfig) -> Result<Option<pci::PciBridge>, VmmError> {
    if !config.pci {
        return Ok(None);
    }
    let mut br = pci::PciBridge::with_irq_policy(pci::IrqPolicy {
        allow_msi: config.irq.allow_msi,
        allow_intx: config.irq.allow_intx(),
    });
    let disks = config.resolved_disks();
    if let Some(d) = disks.first() {
        tracing::info!(path = %d.path, overlay = d.overlay, "opening disk (overlay setup may copy)");
        let file = diskfile::open_disk(&d.path, d.overlay, &config.work_dir)
            .map_err(|e| VmmError::Load(format!("open disk {}: {e}", d.path)))?;
        #[cfg(feature = "dev-virtio-blk")]
        {
            let legacy = config.storage.controller
                == easy_hypervisor_config::StorageController::VirtioBlkLegacy;
            let dev = crate::make_virtio_blk(file, PCI_BLK_GSI, legacy)
                .map_err(|e| VmmError::Load(format!("virtio-pci-blk: {e}")))?;
            br.add(0, 2, 0, dev);
        }
        #[cfg(not(feature = "dev-virtio-blk"))]
        {
            let _ = file;
            return Err(VmmError::Load(
                "machine.pci disk requested but this build lacks the `dev-virtio-blk` feature".into(),
            ));
        }
    }
    if config.storage.controller == easy_hypervisor_config::StorageController::Ahci || !config.cdroms.is_empty() {
        #[cfg(feature = "dev-ahci")]
        br.add(0, 3, 0, Box::new(ahci::Ahci::new_empty(16)));
        #[cfg(not(feature = "dev-ahci"))]
        return Err(VmmError::Load(
            "machine.ahci requested but this build lacks the `dev-ahci` feature".into(),
        ));
    }
    Ok(Some(br))
}

/// The virtio-mmio devices + TPM built in `create`, plus the ACPI MMIO descriptor list advertising them.
pub(crate) struct VdevBundle {
    #[cfg(feature = "dev-virtio-blk")]
    pub(crate) blk: Option<VirtioBlkMmio>,
    /// virtio-blk front-end backed by a vhost-user-blk process.
    #[cfg(feature = "dev-virtio-blk")]
    pub(crate) blk_vhost_user: Option<Box<dyn crate::virtio_dev::MmioVirtio>>,
    #[cfg(feature = "dev-virtio-net")]
    pub(crate) net: Option<VirtioNetMmio>,
    /// virtio-net front-end backed by a vhost-user process (when `[network] backend = "vhost-user"`).
    #[cfg(feature = "dev-virtio-net")]
    pub(crate) net_vhost_user: Option<Box<dyn crate::virtio_dev::MmioVirtio>>,
    #[cfg(feature = "dev-virtio-gpu")]
    pub(crate) gpu_dev: Option<VirtioGpuMmio>,
    #[cfg(feature = "dev-virtio-input")]
    pub(crate) input_kbd: Option<virtio_input::VirtioInput>,
    #[cfg(feature = "dev-virtio-input")]
    pub(crate) input_tab: Option<virtio_input::VirtioInput>,
    #[cfg(feature = "dev-virtio-balloon")]
    pub(crate) balloon: Option<virtio_balloon::VirtioBalloonMmio>,
    #[cfg(all(feature = "dev-tpm", unix))]
    pub(crate) tpm: Option<tpm_tis::TpmTis>,
    pub(crate) mmio_devs: Vec<acpi::MmioDev>,
    /// Extra `[virtio.*]` devices on the MMIO transport (base address, device object).
    pub(crate) extra_mmio: Vec<(u64, Box<dyn crate::virtio_dev::MmioVirtio>)>,
    pub(crate) pci_bridge: Option<pci::PciBridge>}

/// Build every virtio-mmio device (blk/gpu/input/balloon/net) and the TPM from `config`, together with
/// the ACPI MMIO descriptors that advertise them (and the reserved hotplug slot). Extracted from
/// `create()` so the constructor reads as named steps and this cohesive ~145-line device-wiring block
/// lives on its own.
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_virtio_devices(
    config: &MachineConfig,
    mem: &std::sync::Arc<GuestMemoryMmap>,
    mem_size: u64,
    virtio_irq_base: u32,
    blk_gsi: u32,
    net_gsi: u32,
    gpu_gsi: u32,
    wake_bsp: impl Fn() + Send + Sync + 'static,
    #[allow(unused_variables)] vm: std::sync::Arc<dyn crate::hv::Vm>,
    memory_map: std::sync::Arc<crate::guest_mem::VmMemoryMap>,
    snd_tap: Option<std::sync::Arc<std::sync::Mutex<crate::virtio_snd::PcmTap>>>,
) -> Result<VdevBundle, VmmError> {
        let wake_arc: std::sync::Arc<dyn Fn() + Send + Sync> = std::sync::Arc::new(wake_bsp);
        // virtio-blk over the first disk, described in ACPI so the guest finds it (no CMDLINE_DEVICES).
        #[cfg(feature = "dev-virtio-blk")]
        let mut blk: Option<VirtioBlkMmio> = None;
        #[cfg(feature = "dev-virtio-blk")]
        #[allow(unused_mut)]
        let mut blk_vhost_user: Option<Box<dyn crate::virtio_dev::MmioVirtio>> = None;
        let mut mmio_devs: Vec<acpi::MmioDev> = Vec::new();
        if let Some(d) = config.resolved_disks().first().cloned() {
            tracing::info!(path = %d.path, overlay = d.overlay, "opening disk (overlay setup may copy)");
            let file = diskfile::open_disk(&d.path, d.overlay, &config.work_dir)
                .map_err(|e| VmmError::Load(format!("open disk {}: {e}", d.path)))?;
            #[cfg(feature = "dev-virtio-blk")]
            {
                if config.storage.backend == "vhost-user" {
                    #[cfg(unix)]
                    {
                        let _ = file;
                        let sock = config.storage.socket.clone().unwrap_or_default();
                        let fe = crate::virtio_vhost_user::VhostUserBlk::with_memory_queues(
                            &sock,
                            Some(memory_map.clone()),
                            config.storage.queues,
                        );
                        tracing::info!(socket = %sock, "microvm: virtio-blk backed by vhost-user");
                        blk_vhost_user = Some(Box::new(crate::virtio_core::VirtioMmio::new(fe, blk_gsi)));
                    }
                    #[cfg(not(unix))]
                    {
                        let _ = (file, memory_map.clone());
                        return Err(VmmError::Load(
                            "storage.backend = \"vhost-user\" requires Unix domain sockets; use the in-process backend on Windows".into(),
                        ));
                    }
                } else {
                    blk = Some(
                        if config.storage.queues > 1 {
                            VirtioBlkMmio::new_mq(file, blk_gsi, config.storage.queues)
                        } else {
                            VirtioBlkMmio::new(file, blk_gsi)
                        }
                        .map_err(|e| VmmError::Load(format!("virtio-blk: {e}")))?,
                    );
                }
                mmio_devs.push(acpi::MmioDev {
                    uid: 0,
                    addr: VIRTIO_MMIO_ADDR,
                    len: VIRTIO_MMIO_LEN,
                    gsi: blk_gsi,
                });
            }
            #[cfg(not(feature = "dev-virtio-blk"))]
            {
                let _ = (file, blk_gsi);
                return Err(VmmError::Load(
                    "a disk was requested but this build lacks the `dev-virtio-blk` feature".into(),
                ));
            }
        }
        // = PCI host bridge (q35 prerequisite) — one named step; see build_pci_bridge(). =====
        let pci_bridge: Option<pci::PciBridge> = build_pci_bridge(config)?;
        // virtio-net over a second virtio-mmio transport, if the config asks for a NIC.
        #[cfg(feature = "dev-virtio-gpu")]
        let mut gpu_dev: Option<VirtioGpuMmio> = None;
        #[cfg(feature = "dev-virtio-gpu")]
        let mut gpu_vhost_user: Option<Box<dyn crate::virtio_dev::MmioVirtio>> = None;
        let display_on = matches!(
            config.display.as_ref().map(|d| d.device),
            Some(easy_hypervisor_config::DisplayDevice::VirtioGpu)
                | Some(easy_hypervisor_config::DisplayDevice::Stdvga)
        );
        if config.display.as_ref().map(|d| d.device) == Some(easy_hypervisor_config::DisplayDevice::VirtioGpu) {
            #[cfg(feature = "dev-virtio-gpu")]
            {
                let (dw, dh) = config.display.as_ref().map(|d| (d.width, d.height)).unwrap_or((0, 0));
                let vh_sock = config
                    .display
                    .as_ref()
                    .filter(|d| d.backend == "vhost-user")
                    .and_then(|d| d.socket.clone());
                if let Some(sock) = vh_sock {
                    #[cfg(unix)]
                    {
                        let fe = crate::virtio_vhost_user::VhostUserGpu::with_memory(
                            &sock,
                            1,
                            Some(memory_map.clone()),
                        );
                        gpu_vhost_user = Some(Box::new(crate::virtio_core::VirtioMmio::new(fe, gpu_gsi)));
                        tracing::info!(socket = %sock, "microvm: virtio-gpu backed by vhost-user");
                    }
                    #[cfg(not(unix))]
                    {
                        let _ = sock;
                        return Err(VmmError::Load(
                            "display.backend = \"vhost-user\" requires Unix domain sockets; use the in-process virtio-gpu on Windows".into(),
                        ));
                    }
                } else {
                    gpu_dev = Some(VirtioGpuMmio::with_size(gpu_gsi, dw, dh));
                }
                mmio_devs.push(acpi::MmioDev {
                    uid: 2,
                    addr: VIRTIO_GPU_ADDR,
                    len: VIRTIO_MMIO_LEN,
                    gsi: gpu_gsi,
                });
            }
            #[cfg(not(feature = "dev-virtio-gpu"))]
            {
                let _ = gpu_gsi;
                return Err(VmmError::Load(
                    "machine.display requested but this build lacks the `dev-virtio-gpu` feature".into(),
                ));
            }
        }
        // Optional virtio-input (keyboard + tablet) as extra virtio-mmio slots, only when a display is
        // configured AND `machine.input` is set (the guest kernel needs CONFIG_VIRTIO_INPUT to bind them).
        #[cfg(feature = "dev-virtio-input")]
        let mut input_kbd: Option<virtio_input::VirtioInput> = None;
        #[cfg(feature = "dev-virtio-input")]
        let mut input_tab: Option<virtio_input::VirtioInput> = None;
        #[cfg(not(feature = "dev-virtio-input"))]
        if display_on && config.input.virtio_input {
            return Err(VmmError::Load(
                "machine.input requested but this build lacks the `dev-virtio-input` feature".into(),
            ));
        }
        #[cfg(feature = "dev-virtio-input")]
        if display_on && config.input.virtio_input {
            let kbd = virtio_input::VirtioInput::new(
                virtio_input::InputKind::Keyboard,
                virtio_irq_base + 3,
            );
            let tab = virtio_input::VirtioInput::new(
                virtio_input::InputKind::Tablet,
                virtio_irq_base + 4,
            );
            mmio_devs.push(acpi::MmioDev {
                uid: 3,
                addr: VIRTIO_INPUT_KBD_ADDR,
                len: VIRTIO_MMIO_LEN,
                gsi: virtio_irq_base + 3,
            });
            mmio_devs.push(acpi::MmioDev {
                uid: 4,
                addr: VIRTIO_INPUT_TAB_ADDR,
                len: VIRTIO_MMIO_LEN,
                gsi: virtio_irq_base + 4,
            });
            input_kbd = Some(kbd);
            input_tab = Some(tab);
        }
        // virtio-balloon over slot 5, when requested. Needs the RAM host base (for madvise) and len.
        #[cfg(feature = "dev-virtio-balloon")]
        let mut balloon: Option<virtio_balloon::VirtioBalloonMmio> = None;
        #[cfg(not(feature = "dev-virtio-balloon"))]
        if config.balloon {
            return Err(VmmError::Load(
                "machine.balloon requested but this build lacks the `dev-virtio-balloon` feature".into(),
            ));
        }
        #[cfg(feature = "dev-virtio-balloon")]
        if config.balloon {
            let ram_host = mem
                .get_host_address(GuestAddress(0))
                .map(|p| p as usize)
                .unwrap_or(0);
            let dev =
                virtio_balloon::VirtioBalloonMmio::new(virtio_irq_base + 5, ram_host, mem_size);
            mmio_devs.push(acpi::MmioDev {
                uid: 5,
                addr: VIRTIO_BALLOON_ADDR,
                len: VIRTIO_MMIO_LEN,
                gsi: virtio_irq_base + 5,
            });
            balloon = Some(dev);
        }
        // TPM 2.0 TIS over MMIO, when requested. The TPM implementation is external (swtpm); the VMM
        // connects to its unix socket at <work_dir>/swtpm.sock. The guest's tpm_tis driver binds the
        // MMIO region at 0xFED40000 (described in the DSDT) and drives commands through the FIFO.
        #[cfg(all(feature = "dev-tpm", unix))]
        let mut tpm: Option<tpm_tis::TpmTis> = None;
        #[cfg(not(all(feature = "dev-tpm", unix)))]
        if config.tpm {
            return Err(VmmError::Load(
                if cfg!(feature = "dev-tpm") {
                    "machine.tpm requires a Unix socket to swtpm; not available on Windows".into()
                } else {
                    "machine.tpm requested but this build lacks the `dev-tpm` feature".into()
                },
            ));
        }
        #[cfg(all(feature = "dev-tpm", unix))]
        if config.tpm {
            let sock = format!("{}/swtpm.sock", config.work_dir.trim_end_matches('/'));
            tpm = Some(
                tpm_tis::TpmTis::connect(&sock, TPM_TIS_GSI)
                    .map_err(|e| VmmError::Load(format!("tpm: {e}")))?,
            );
            mmio_devs.push(acpi::MmioDev {
                uid: 7,
                addr: TPM_TIS_ADDR,
                len: TPM_TIS_LEN,
                gsi: TPM_TIS_GSI,
            });
            tracing::info!(sock = %sock, "TPM 2.0 TIS attached (swtpm backend)");
        }
        // Reserve slot 6 in the DSDT for a runtime hot-added block device (no device attached yet).
        if config.hotplug {
            mmio_devs.push(acpi::MmioDev {
                uid: 6,
                addr: VIRTIO_HOTPLUG_ADDR,
                len: VIRTIO_MMIO_LEN,
                gsi: virtio_irq_base + 6,
            });
        }
        #[cfg(feature = "dev-virtio-net")]
        let mut net: Option<VirtioNetMmio> = None;
        #[cfg(feature = "dev-virtio-net")]
        #[allow(unused_mut)]
        let mut net_vhost_user: Option<Box<dyn crate::virtio_dev::MmioVirtio>> = None;
        let net_cfg = config.network.as_ref();
        let want_net = net_cfg
            .map(|n| n.device != easy_hypervisor_config::NicDevice::None)
            .unwrap_or(true);
        #[cfg(not(feature = "dev-virtio-net"))]
        if want_net {
            return Err(VmmError::Load(
                "network requested but this build lacks the `dev-virtio-net` feature".into(),
            ));
        }
        #[cfg(feature = "dev-virtio-net")]
        if let Some(ncfg) = net_cfg.filter(|_| want_net) {
            if ncfg.backend == "vhost-kernel" {
                // Optional kernel vhost-net data plane. /dev/vhost-net + the configured TAP are
                // required; when the device is absent (pod/CI) or the TAP cannot be opened we log
                // the reason and fall through to the in-process virtio-net model unchanged.
                #[cfg(unix)]
                {
                    let mac = if !ncfg.mac.is_empty() {
                        parse_mac(&ncfg.mac).unwrap_or([0x52, 0x54, 0x00, 0x12, 0x34, 0x56])
                    } else {
                        [0x52, 0x54, 0x00, 0x12, 0x34, 0x56]
                    };
                    let probe = crate::vhost_kernel::probe_kind(crate::vhost_kernel::KernelVhostKind::Net);
                    match probe {
                        crate::vhost_kernel::KernelVhostProbe::Available { .. } => {
                            match crate::vhost_kernel::KernelVhostNet::new(
                                &ncfg.tap,
                                crate::vhost_kernel::VHOST_NET_PATH,
                                mac,
                                ncfg.queue_pairs,
                                Some(memory_map.clone()),
                            ) {
                                Ok(mut kd) => {
                                    match tap::Tap::open(&ncfg.tap) {
                                        Ok(t) => match kd.attach_tap(t.raw_fd()) {
                                            Ok(()) => {
                                                tracing::info!(tap = %ncfg.tap, "microvm: virtio-net backed by kernel vhost-net");
                                                net_vhost_user = Some(Box::new(crate::virtio_core::VirtioMmio::new(kd, net_gsi)));
                                                mmio_devs.push(acpi::MmioDev {
                                                    uid: 1,
                                                    addr: VIRTIO_NET_ADDR,
                                                    len: VIRTIO_MMIO_LEN,
                                                    gsi: net_gsi,
                                                });
                                                std::mem::forget(t);
                                            }
                                            Err(e) => tracing::warn!(tap = %ncfg.tap, err = %e, "vhost-kernel: attaching TAP failed; falling back to the in-process virtio-net"),
                                        },
                                        Err(e) => tracing::warn!(tap = %ncfg.tap, err = %e, "vhost-kernel: opening TAP failed; falling back to the in-process virtio-net"),
                                    }
                                }
                                Err(e) => tracing::warn!(err = %e, "vhost-kernel: net device setup failed; falling back to the in-process virtio-net"),
                            }
                        }
                        crate::vhost_kernel::KernelVhostProbe::Fallback(reason) => {
                            tracing::info!(reason = %reason, "vhost-kernel: /dev/vhost-net unavailable; using the in-process virtio-net");
                        }
                    }
                }
                #[cfg(not(unix))]
                {
                    let _ = (memory_map.clone(), net_gsi);
                    tracing::warn!("vhost-kernel is Linux-only; using the in-process virtio-net");
                }
            }
            if ncfg.backend == "vhost-user" {
                #[cfg(unix)]
                {
                    let sock = ncfg.socket.clone().unwrap_or_default();
                    let mac = if !ncfg.mac.is_empty() {
                        parse_mac(&ncfg.mac).unwrap_or([0x52, 0x54, 0x00, 0x12, 0x34, 0x56])
                    } else {
                        [0x52, 0x54, 0x00, 0x12, 0x34, 0x56]
                    };
                    let fe = crate::virtio_vhost_user::VhostUserNet::with_memory_pairs(
                        &sock,
                        mac,
                        Some(memory_map.clone()),
                        ncfg.queue_pairs,
                    );
                    tracing::info!(socket = %sock, "microvm: virtio-net backed by vhost-user");
                    net_vhost_user = Some(Box::new(crate::virtio_core::VirtioMmio::new(fe, net_gsi)));
                    mmio_devs.push(acpi::MmioDev {
                        uid: 1,
                        addr: VIRTIO_NET_ADDR,
                        len: VIRTIO_MMIO_LEN,
                        gsi: net_gsi,
                    });
                }
                #[cfg(not(unix))]
                {
                    let _ = (memory_map.clone(), net_gsi);
                    return Err(VmmError::Load(
                        "network.backend = \"vhost-user\" requires Unix domain sockets; use the in-process backend on Windows".into(),
                    ));
                }
            } else if net_vhost_user.is_none() {
            let mut nd = VirtioNetMmio::new_with_pairs(net_gsi, ncfg.queue_pairs);
            // MAC: from config if set, else derive deterministically from the tap name so two instances
            // never share a MAC by accident (the fixed default would collide on a shared L2 segment).
            let mac = if !ncfg.mac.is_empty() {
                parse_mac(&ncfg.mac).unwrap_or_else(|| {
                    tracing::warn!(mac = %ncfg.mac, "invalid MAC in config; deriving from tap name");
                    derive_mac(&ncfg.tap)
                })
            } else {
                derive_mac(&ncfg.tap)
            };
            nd.set_mac(mac);
            // Guest->host TCP forwarding (slirp gateway 10.0.2.2): the reverse-agent port plus any
            // configured `[network] forward = \"tcp:...\"`. MEASURED: without this on the microvm
            // path, guest connect() to 10.0.2.2:47590 got no SYN-ACK (the PC path enables it, the
            // microvm build forgot), so net benchmarks and the agent bridge timed out.
            match crate::net_forward::ForwardTarget::from_config_spec(&config.agent.forward) {
                Ok(Some(t)) => nd.enable_forwarder_to(crate::net_forward::DEFAULT_REVERSE_PORT, t),
                _ => nd.enable_forwarder(crate::net_forward::DEFAULT_REVERSE_PORT),
            }
            {
                let fwds: Vec<crate::slirp::PortForward> = ncfg.forward.iter().filter_map(|f| crate::slirp::PortForward::parse(f).ok()).collect();
                let dns = ncfg.dns.as_ref().and_then(|d| d.parse::<std::net::Ipv4Addr>().ok()).map(|ip| std::net::SocketAddr::from((ip, 53)));
                nd.configure_slirp(&fwds, dns);
            }
            nd.set_wake(wake_arc.clone());
            // P5 device process isolation: when `[sandbox] device_process = true`, the host-side
            // network backend (slirp + TCP forwarder + optional TAP) runs in a child process; the
            // in-process slirp/forwarder/tap configured above is then unused.
            #[cfg(unix)]
            if config.sandbox.device_process && !(ncfg.up && !ncfg.tap.is_empty() && false) {
                match crate::net_forward::ForwardTarget::from_config_spec(&config.agent.forward) {
                    Ok(ft) => {
                        let primary = ft;
                        let cfg_nb = crate::net_backend::NetBackendConfig {
                            mac,
                            forward: primary.clone(),
                            forward_port: crate::net_forward::DEFAULT_REVERSE_PORT,
                            extras: Vec::new(),
                            slirp_forwards: ncfg.forward.iter().filter_map(|f| crate::slirp::PortForward::parse(f).ok()).collect(),
                            dns: ncfg.dns.as_ref().and_then(|d| d.parse::<std::net::Ipv4Addr>().ok()).map(|ip| std::net::SocketAddr::from((ip, 53))),
                            tap: if ncfg.up && !ncfg.tap.is_empty() { Some(ncfg.tap.clone()) } else { None },
                        };
                        match crate::net_backend::spawn_process(&cfg_nb, wake_arc.clone()) {
                            Ok(p) => {
                                tracing::info!(pid = p.pid, "net backend running in isolated child process");
                                nd.set_net_process(p);
                            }
                            Err(e) => tracing::warn!(err = %e, "net backend process spawn failed; using in-process backend"),
                        }
                    }
                    Err(e) => tracing::warn!(err = %e, "net backend process: bad agent forward; using in-process backend"),
                }
            }
            tracing::info!(mac = %format_mac(&mac), tap = %ncfg.tap, "virtio-net MAC");
            if ncfg.up && !ncfg.tap.is_empty() && !(cfg!(unix) && config.sandbox.device_process) {
                // REAL TAP: open the host interface and start the RX reader thread. The reader pushes
                // frames into an inbox and wakes the vCPU; the run loop drains it in drive_irq_lines.
                #[cfg(unix)]
                match tap::Tap::open(&ncfg.tap) {
                    Ok(t) => {
                        tracing::info!(tap = %ncfg.tap, "virtio-net: attached real TAP backend");
                        nd.attach_tap(t);
                        let inbox = nd.rx_inbox.clone().unwrap();
                        let w = wake_arc.clone();
                        nd.tap.as_ref().unwrap().spawn_reader(inbox, move || w());
                    }
                    Err(e) => {
                        // LOUD, not silent: a guest that boots with an unopened tap has no network and
                        // the reason must be in the log, not a hang later.
                        tracing::warn!(tap = %ncfg.tap, err = %e, "virtio-net: could not open TAP; falling back to loopback (no connectivity)");
                    }
                }
                #[cfg(not(unix))]
                {
                    // TAP (Linux /dev/net/tun) is unavailable; the slirp + TCP forwarder backend
                    // above already gives the guest the 10.0.2.x network and host services.
                    tracing::warn!(tap = %ncfg.tap, "virtio-net: TAP is Linux-only; using the in-process slirp backend");
                }
            }
            net = Some(nd);
            mmio_devs.push(acpi::MmioDev {
                uid: 1,
                addr: VIRTIO_NET_ADDR,
                len: VIRTIO_MMIO_LEN,
                gsi: net_gsi,
            });
            }
        }
        // Extra `[virtio.*]` devices on the MMIO transport. Fixed slots 0..=6 are the built-in
        // devices (blk/net/gpu/input x2/balloon/hotplug); extra devices start at slot 7 (or their
        // configured `slot`), with GSI = virtio_irq_base + slot (must stay < 48 for ioapic2).
        let mut extra_mmio: Vec<(u64, Box<dyn crate::virtio_dev::MmioVirtio>)> = Vec::new();
        #[cfg(feature = "dev-virtio-gpu")]
        if let Some(g) = gpu_vhost_user.take() {
            extra_mmio.push((VIRTIO_GPU_ADDR, g));
        }
        {
            let mut next_slot: u8 = 7;
            for name in config.virtio.enabled_names() {
                let use_mmio = matches!(
                    config.virtio.transport_of(name),
                    easy_hypervisor_config::VirtioTransport::Auto
                        | easy_hypervisor_config::VirtioTransport::Mmio
                ) && config.machine.is_direct();
                if !use_mmio {
                    continue;
                }
                let slot = config.virtio.slot_of(name).unwrap_or_else(|| {
                    let s = next_slot;
                    next_slot += 1;
                    s
                });
                let gsi = virtio_irq_base + slot as u32;
                if gsi >= 48 {
                    return Err(VmmError::Load(format!(
                        "virtio-mmio {name} at slot {slot} needs GSI {gsi} but the microvm IOAPIC2 covers 24..=47"
                    )));
                }
                let base = VIRTIO_MMIO_BASE + slot as u64 * VIRTIO_MMIO_LEN;
                let dev: Box<dyn crate::virtio_dev::MmioVirtio> = match name {
                    #[cfg(feature = "dev-virtio-rng")]
                    "virtio-rng" => Box::new(crate::virtio_core::VirtioMmio::new(
                        crate::virtio_rng::VirtioRngCore::new(),
                        gsi,
                    )),
                    #[cfg(not(feature = "dev-virtio-rng"))]
                    "virtio-rng" => return Err(crate::device_support::missing("dev-virtio-rng", "virtio-rng")),
                    #[cfg(feature = "dev-virtio-serial")]
                    "virtio-serial" => {
                        let mut sc = crate::virtio_extra::build_serial_core(config)?;
                        sc.set_wake(wake_arc.clone());
                        Box::new(crate::virtio_core::VirtioMmio::new(sc, gsi))
                    }
                    #[cfg(not(feature = "dev-virtio-serial"))]
                    "virtio-serial" => return Err(crate::device_support::missing("dev-virtio-serial", "virtio-serial")),
                    #[cfg(feature = "dev-virtio-vsock")]
                    "virtio-vsock" => {
                        let vc = &config.virtio.vsock;
                        if vc.backend == "vhost-kernel" {
                            #[cfg(unix)]
                            {
                                let probe = crate::vhost_kernel::probe_kind(crate::vhost_kernel::KernelVhostKind::Vsock);
                                match probe {
                                    crate::vhost_kernel::KernelVhostProbe::Available { .. } => {
                                        match crate::vhost_kernel::KernelVhostVsock::new(
                                            crate::vhost_kernel::VHOST_VSOCK_PATH,
                                            vc.cid as u64,
                                            Some(memory_map.clone()),
                                        ) {
                                            Ok(kd) => {
                                                tracing::info!("microvm: virtio-vsock backed by kernel vhost-vsock");
                                                Box::new(crate::virtio_core::VirtioMmio::new(kd, gsi))
                                            }
                                            Err(e) => {
                                                tracing::warn!(err = %e, "vhost-kernel: vsock setup failed; falling back to the in-process virtio-vsock");
                                                let target = crate::net_forward::ForwardTarget::parse(&vc.listen)
                                                    .map_err(|e| VmmError::Load(format!("[virtio.vsock] {e}")))?;
                                                let mut vc_core = crate::virtio_vsock::VirtioVsockCore::new(vc.cid as u64, target);
                                                vc_core.set_wake(wake_arc.clone());
                                                Box::new(crate::virtio_core::VirtioMmio::new(vc_core, gsi))
                                            }
                                        }
                                    }
                                    crate::vhost_kernel::KernelVhostProbe::Fallback(reason) => {
                                        tracing::info!(reason = %reason, "vhost-kernel: /dev/vhost-vsock unavailable; using the in-process virtio-vsock");
                                        let target = crate::net_forward::ForwardTarget::parse(&vc.listen)
                                            .map_err(|e| VmmError::Load(format!("[virtio.vsock] {e}")))?;
                                        let mut vc_core = crate::virtio_vsock::VirtioVsockCore::new(vc.cid as u64, target);
                                        vc_core.set_wake(wake_arc.clone());
                                        Box::new(crate::virtio_core::VirtioMmio::new(vc_core, gsi))
                                    }
                                }
                            }
                            #[cfg(not(unix))]
                            {
                                tracing::warn!("vhost-kernel is Linux-only; using the in-process virtio-vsock");
                                let target = crate::net_forward::ForwardTarget::parse(&vc.listen)
                                    .map_err(|e| VmmError::Load(format!("[virtio.vsock] {e}")))?;
                                let mut vc_core = crate::virtio_vsock::VirtioVsockCore::new(vc.cid as u64, target);
                                vc_core.set_wake(wake_arc.clone());
                                Box::new(crate::virtio_core::VirtioMmio::new(vc_core, gsi))
                            }
                        } else if vc.backend == "vhost-user" {
                            #[cfg(unix)]
                            {
                                let sock = vc.socket.clone().unwrap_or_default();
                                Box::new(crate::virtio_core::VirtioMmio::new(
                                    crate::virtio_vhost_user::VhostUserVsock::with_memory(&sock, vc.cid as u64, Some(memory_map.clone())),
                                    gsi,
                                ))
                            }
                            #[cfg(not(unix))]
                            {
                                return Err(VmmError::Load(
                                    "[virtio.vsock] backend = \"vhost-user\" requires Unix; use the in-process tcp backend on Windows".into(),
                                ));
                            }
                        } else {
                            let target = crate::net_forward::ForwardTarget::parse(&vc.listen)
                                .map_err(|e| VmmError::Load(format!("[virtio.vsock] {e}")))?;
                            let mut vc_core = crate::virtio_vsock::VirtioVsockCore::new(vc.cid as u64, target);
                            vc_core.set_wake(wake_arc.clone());
                            Box::new(crate::virtio_core::VirtioMmio::new(vc_core, gsi))
                        }
                    }
                    #[cfg(not(feature = "dev-virtio-vsock"))]
                    "virtio-vsock" => return Err(crate::device_support::missing("dev-virtio-vsock", "virtio-vsock")),
                    #[cfg(feature = "dev-virtio-scsi")]
                    "virtio-scsi" => {
                        if config.virtio.scsi.backend == "vhost-user" {
                            #[cfg(unix)]
                            {
                                let sock = config.virtio.scsi.socket.clone().unwrap_or_default();
                                Box::new(crate::virtio_core::VirtioMmio::new(
                                    crate::virtio_vhost_user::VhostUserScsi::with_memory(
                                        &sock,
                                        config.virtio.scsi.queues,
                                        Some(memory_map.clone()),
                                    ),
                                    gsi,
                                ))
                            }
                            #[cfg(not(unix))]
                            {
                                return Err(VmmError::Load(
                                    "[virtio.scsi] backend = \"vhost-user\" requires Unix; use the in-process backend on Windows".into(),
                                ));
                            }
                        } else {
                            Box::new(crate::virtio_core::VirtioMmio::new(
                                crate::virtio_extra::build_scsi_core(config)?,
                                gsi,
                            ))
                        }
                    }
                    #[cfg(not(feature = "dev-virtio-scsi"))]
                    "virtio-scsi" => return Err(crate::device_support::missing("dev-virtio-scsi", "virtio-scsi")),
                    #[cfg(all(feature = "dev-virtio-9p", unix))]
                    "virtio-9p" => Box::new(crate::virtio_core::VirtioMmio::new(
                        crate::virtio_extra::build_9p_core(config)?,
                        gsi,
                    )),
                    #[cfg(all(feature = "dev-virtio-9p", not(unix)))]
                    "virtio-9p" => return Err(VmmError::Load("[virtio.9p] is Unix-only (POSIX metadata); not available on Windows".into())),
                    #[cfg(not(feature = "dev-virtio-9p"))]
                    "virtio-9p" => return Err(crate::device_support::missing("dev-virtio-9p", "virtio-9p")),
                    "virtio-vhost-user" => crate::virtio_extra::build_vhost_user_generic_mmio(config, gsi, memory_map.clone())?,
                    #[cfg(feature = "dev-virtio-fs")]
                    "virtio-fs" => {
                        if config.virtio.fs.backend == "vhost-user" {
                            #[cfg(unix)]
                            {
                                let sock = config.virtio.fs.socket.clone().unwrap_or_default();
                                Box::new(crate::virtio_core::VirtioMmio::new(
                                    crate::virtio_vhost_user::VhostUserFs::with_dax(
                                        &sock,
                                        &config.virtio.fs.tag,
                                        config.virtio.fs.queues,
                                        Some(memory_map.clone()),
                                        (config.virtio.fs.dax_mib as u64) << 20,
                                    ),
                                    gsi,
                                ))
                            }
                            #[cfg(not(unix))]
                            {
                                return Err(VmmError::Load(
                                    "[virtio.fs] backend = \"vhost-user\" requires Unix; not available on Windows".into(),
                                ));
                            }
                        } else {
                            #[cfg(unix)]
                            {
                                Box::new(crate::virtio_core::VirtioMmio::new(
                                    crate::virtio_extra::build_fs_core(config)?,
                                    gsi,
                                ))
                            }
                            #[cfg(not(unix))]
                            {
                                return Err(VmmError::Load("[virtio.fs] in-process backend is Unix-only; use a platform share on Windows".into()));
                            }
                        }
                    }
                    #[cfg(not(feature = "dev-virtio-fs"))]
                    "virtio-fs" => return Err(crate::device_support::missing("dev-virtio-fs", "virtio-fs")),
                    #[cfg(feature = "dev-virtio-pmem")]
                    "virtio-pmem" => {
                        #[cfg(not(unix))]
                        { return Err(VmmError::Load("[virtio.pmem] is Linux-only (mmap of a file); not available on Windows".into())); }
                        #[cfg(unix)]
                        {
                        let pc = &config.virtio.pmem;
                        let size = pc.size_mib << 20;
                        // microvm ECAM is at 0xB000_0000: place the window just below it.
                        let top = (0xB000_0000u64 - 0x1000_0000) & !0x1F_FFFF;
                        if size > top || top - size < mem_size.max(0x4000_0000) {
                            return Err(VmmError::Load(format!(
                                "[virtio.pmem] window {size:#x} does not fit below the microvm ECAM area"
                            )));
                        }
                        let start = top - size;
                        if start + size > 0xE000_0000 {
                            return Err(VmmError::Load(format!(
                                "[virtio.pmem] window {size:#x} at {start:#x} overlaps PCI ECAM (0xE0000000)"
                            )));
                        }
                        let f = std::fs::OpenOptions::new().read(true).write(true).create(true).open(&pc.path)
                            .map_err(|e| VmmError::Load(format!("[virtio.pmem] open {}: {e}", pc.path)))?;
                        if f.metadata().map(|m| m.len()).unwrap_or(0) < size {
                            f.set_len(size).map_err(|e| VmmError::Load(format!("[virtio.pmem] truncate: {e}")))?;
                        }
                        use std::os::unix::io::AsRawFd;
                        // SAFETY: f is a live file fd; mmap MAP_SHARED maps `size` bytes of it.
                        let ptr = unsafe {
                            libc::mmap(std::ptr::null_mut(), size as usize, libc::PROT_READ | libc::PROT_WRITE, libc::MAP_SHARED, f.as_raw_fd(), 0)
                        };
                        if ptr == libc::MAP_FAILED {
                            return Err(VmmError::Load(format!("[virtio.pmem] mmap: {}", std::io::Error::last_os_error())));
                        }
                        // Register the window as a guest-memory slot through the backend.
                        vm.set_memory_slot(crate::hv::MemorySlot {
                            slot: 31,
                            guest_phys_addr: start,
                            memory_size: size,
                            userspace_addr: ptr as u64,
                            flags: 0,
                        })
                        .map_err(|e| VmmError::Kvm(format!("[virtio.pmem] memory slot: {e}")))?;
                        std::mem::forget(f);
                        let backing = std::sync::Arc::new(std::sync::Mutex::new((ptr as usize, size as usize)));
                        Box::new(crate::virtio_core::VirtioMmio::new(
                            crate::virtio_pmem::VirtioPmemCore::new(start, size, Some(backing)),
                            gsi,
                        ))
                    }
                        }
                    #[cfg(not(feature = "dev-virtio-pmem"))]
                    "virtio-pmem" => return Err(crate::device_support::missing("dev-virtio-pmem", "virtio-pmem")),
                    #[cfg(feature = "dev-virtio-mem")]
                    "virtio-mem" => {
                        #[cfg(not(unix))]
                        { return Err(VmmError::Load("[virtio.mem] is Linux-only (mmap); not available on Windows".into())); }
                        #[cfg(unix)]
                        {
                        let mc = &config.virtio.mem;
                        let size = mc.size_mib << 20;
                        let block = mc.block_size_mib << 20;
                        let top = (0xB000_0000u64 - 0x1000_0000) & !0x1F_FFFF;
                        if size > top || top - size < mem_size.max(0x4000_0000) {
                            return Err(VmmError::Load(format!(
                                "[virtio.mem] region {size:#x} does not fit below the microvm ECAM area"
                            )));
                        }
                        let start = top - size;
                        if start + size > 0xE000_0000 {
                            return Err(VmmError::Load(format!(
                                "[virtio.mem] region {size:#x} at {start:#x} overlaps PCI ECAM (0xE0000000)"
                            )));
                        }
                        // SAFETY: anonymous mmap of `size` bytes.
                        let ptr = unsafe {
                            libc::mmap(std::ptr::null_mut(), size as usize, libc::PROT_READ | libc::PROT_WRITE, libc::MAP_PRIVATE | libc::MAP_ANONYMOUS, -1, 0)
                        };
                        if ptr == libc::MAP_FAILED {
                            return Err(VmmError::Load(format!("[virtio.mem] mmap: {}", std::io::Error::last_os_error())));
                        }
                        let base = ptr as u64;
                        let mut core = crate::virtio_mem::VirtioMemCore::new(start, size, block, size, base as usize);
                        let vm_cb = vm.clone();
                        let blk = block.max(1);
                        core.set_callback(Box::new(move |addr: u64, len: u64, plug: bool| {
                            // One KVM slot per block (33 + index) so non-contiguous ranges coexist.
                            // The callback receives an absolute GPA; use region-relative offsets.
                            let rel = addr.saturating_sub(start);
                            let first = rel / blk;
                            let count = len / blk;
                            for i in 0..count {
                                let brel = (first + i) * blk;
                                let slot = 33 + (first + i) as u32;
                                let (gpa, msize, uaddr) = if plug {
                                    (start + brel, blk, base + brel)
                                } else {
                                    (start + brel, 0u64, 0u64)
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
                        Box::new(crate::virtio_core::VirtioMmio::new(core, gsi))
                    }
                        }
                    #[cfg(not(feature = "dev-virtio-mem"))]
                    "virtio-mem" => return Err(crate::device_support::missing("dev-virtio-mem", "virtio-mem")),
                    #[cfg(feature = "dev-virtio-snd")]
                    "virtio-snd" => {
                        let mut sc = crate::virtio_extra::build_snd_core(config, snd_tap.clone())?;
                        sc.set_wake(wake_arc.clone());
                        Box::new(crate::virtio_core::VirtioMmio::new(sc, gsi))
                    }
                    #[cfg(not(feature = "dev-virtio-snd"))]
                    "virtio-snd" => return Err(crate::device_support::missing("dev-virtio-snd", "virtio-snd")),
                    #[cfg(feature = "dev-virtio-iommu")]
                    "virtio-iommu" => Box::new(crate::virtio_core::VirtioMmio::new(
                        crate::virtio_iommu::VirtioIommuCore::new(),
                        gsi,
                    )),
                    #[cfg(not(feature = "dev-virtio-iommu"))]
                    "virtio-iommu" => return Err(crate::device_support::missing("dev-virtio-iommu", "virtio-iommu")),
                    #[cfg(feature = "dev-evio")]
                    "evio-channel" => {
                        let c = &config.virtio.evio_channel;
                        let target = crate::evio_evrp::prepare_target(&config.work_dir, &c.listen)
                            .map_err(|e| VmmError::Load(format!("[virtio.evio-channel] {e}")))?;
                        let mut core = crate::virtio_evio_channel::VirtioEvioChannelCore::new(target);
                        core.set_wake(wake_arc.clone());
                        Box::new(crate::virtio_core::VirtioMmio::new(core, gsi))
                    }
                    #[cfg(not(feature = "dev-evio"))]
                    "evio-channel" => return Err(crate::device_support::missing("dev-evio", "evio-channel")),
                    #[cfg(feature = "dev-evio")]
                    "evio-shmem" => {
                        let (start, size, win) = crate::virtio_extra::build_evio_shmem_window(config, &vm)?;
                        Box::new(crate::virtio_core::VirtioMmio::new(
                            crate::virtio_evio_shmem::VirtioEvioShmemCore::new(start, size, Some(win)),
                            gsi,
                        ))
                    }
                    #[cfg(not(feature = "dev-evio"))]
                    "evio-shmem" => return Err(crate::device_support::missing("dev-evio", "evio-shmem")),
                    other => {
                        return Err(VmmError::Load(format!(
                            "[virtio] {other} is not implemented on the virtio-mmio transport yet"
                        )))
                    }
                };
                mmio_devs.push(acpi::MmioDev {
                    uid: 8 + slot,
                    addr: base,
                    len: VIRTIO_MMIO_LEN,
                    gsi,
                });
                extra_mmio.push((base, dev));
            }
        }
        tracing::info!(mmio = mmio_devs.len(), uids = ?mmio_devs.iter().map(|d| d.uid).collect::<Vec<_>>(), "create: mmio devices");
    Ok(VdevBundle {
        #[cfg(feature = "dev-virtio-blk")]
        blk_vhost_user,
        #[cfg(feature = "dev-virtio-net")]
        net_vhost_user,
        #[cfg(feature = "dev-virtio-blk")]
        blk,
        #[cfg(feature = "dev-virtio-net")]
        net,
        #[cfg(feature = "dev-virtio-gpu")]
        gpu_dev,
        #[cfg(feature = "dev-virtio-input")]
        input_kbd,
        #[cfg(feature = "dev-virtio-input")]
        input_tab,
        #[cfg(feature = "dev-virtio-balloon")]
        balloon,
        #[cfg(all(feature = "dev-tpm", unix))]
        tpm,
        mmio_devs,
        extra_mmio,
        pci_bridge,
    })
}

/// Load the guest kernel into `mem`, detecting its format (Linux bzImage / ELF PVH [+ Multiboot /
/// ELF32-PVH]) and returning the format plus the loader outputs the caller needs (the bzImage setup
/// header, or the PVH/multiboot 32-bit entry point). Extracted from `create()` so the constructor reads
/// as named steps; this is a self-contained ~190-line format-detection + load routine.
pub(crate) fn load_kernel(
    config: &MachineConfig,
    kernel: &str,
    mem: &GuestMemoryMmap,
    mem_size: u64,
) -> Result<(KernelFormat, Option<linux_loader::loader::bootparam::setup_header>, Option<u64>), VmmError> {
        // 1. DETECT THE KERNEL FORMAT AND LOAD IT ============================================
        // Linux publishes a bzImage (MZ header) entered per the 64-bit Linux boot protocol. NetBSD and
        // FreeBSD publish an ELF kernel with a PVH note (XEN_ELFNOTE_PHYS32_ENTRY) entered per the PVH
        // x86/HVM direct boot ABI. Both are firmware-free; we pick by magic number.
        use linux_loader::loader::KernelLoader;
        let mut image = crate::sys::FileVolatile::open(kernel)
            .map_err(|e| VmmError::Load(format!("open {kernel}: {e}")))?;
        let mut magic = [0u8; 4];
        {
            use std::io::Read;
            image
                .read_exact(&mut magic)
                .map_err(|e| VmmError::Load(format!("read {kernel} magic: {e}")))?;
        }
        // Rewind so the loader reads the whole file from the start.
        {
            use std::io::Seek;
            image
                .seek(std::io::SeekFrom::Start(0))
                .map_err(|e| VmmError::Load(format!("seek {kernel}: {e}")))?;
        }
        let is_elf = magic == [0x7f, b'E', b'L', b'F'];
        // An ELF may be a PVH kernel (NetBSD/FreeBSD) or a Multiboot kernel (Unikraft). Multiboot is
        // detected by its header magic+checksum in the first 8 KiB; it is checked FIRST because
        // linux-loader's Elf::load rejects a multiboot ELF32 (`InvalidProgramHeaderSize`). The whole
        // multiboot branch is compiled out unless `boot-multiboot` is on, so a PVH-only build cannot
        // silently boot a unikernel image through that ABI.
        #[cfg(feature = "boot-multiboot")]
        let mb_header = if is_elf {
            use std::io::{Read, Seek};
            let mut all = Vec::new();
            let _ = image.seek(std::io::SeekFrom::Start(0));
            let _ = image.read_to_end(&mut all);
            let _ = image.seek(std::io::SeekFrom::Start(0));
            if multiboot::find_header(&all).is_ok() {
                Some(all)
            } else {
                None
            }
        } else {
            None
        };
        #[cfg(not(feature = "boot-multiboot"))]
        let mb_header: Option<Vec<u8>> = None;

        #[cfg(feature = "boot-multiboot")]
        let (kernel_format, setup_header, pvh_entry) = if is_elf && mb_header.is_some() {
            // MULTIBOOT: load PT_LOAD segments (ELF32/64) and build multiboot_info.
            let all = mb_header.as_ref().unwrap();
            // Load the initrd high in RAM (page-aligned, below 4G) and pass it as mods[0], because
            // Unikraft's CONFIG_KVM_BOOT_PROTO_MULTIBOOT expects its .cpio initrd as a multiboot module.
            let mut initrd_loc: Option<(u64, u64)> = None;
            if let Some(ipath) = &config.initrd {
                let initrd = std::fs::read(ipath)
                    .map_err(|e| VmmError::Load(format!("initrd {ipath}: {e}")))?;
                let size = initrd.len() as u64;
                if size > 0 {
                    let addr = ((mem_size.saturating_sub(size).saturating_sub(0x10_0000))
                        & !0xFFFu64)
                        & 0xFFFF_FFFFu64;
                    mem.write_slice(&initrd, GuestAddress(addr))
                        .map_err(|e| VmmError::Memory(e.to_string()))?;
                    tracing::info!(
                        addr = format!("{:#x}", addr),
                        size,
                        "loaded multiboot initrd module"
                    );
                    initrd_loc = Some((addr, size));
                }
            }
            // qemu multiboot parity (hw/i386/multiboot.c): the multiboot cmdline is
            // "<kernel_filename> <kernel_cmdline>" — the kernel path becomes argv[0], and the user
            // cmdline tokens follow. Unikraft's ukboot/uk_argnparse treats argv[0] as the program
            // name and passes argv[1..] to the app; without the kernel-name prefix a single-token
            // cmdline like "/main.wasm" would land in argv[0] and the WAMR iwasm app sees argc==0
            // (prints usage). Prepending the kernel path restores qemu behavior.
            let user_cmdline = config.cmdline.as_deref().unwrap_or("");
            let mb_cmdline = format!("{} {}", kernel, user_cmdline);
            let entry = multiboot::load(
                &mem,
                all,
                &mb_cmdline,
                mem_size,
                initrd_loc,
            )
            .map_err(|e| VmmError::Load(format!("multiboot: {e}")))?;
            tracing::info!(
                entry = format!("{:#x}", entry),
                info = format!("{:#x}", multiboot::MB_INFO_ADDR),
                mods = initrd_loc.is_some(),
                "loaded Multiboot kernel"
            );
            (KernelFormat::Multiboot, None, Some(entry))
        } else if is_elf {
            // Detect ELFCLASS32 up front: linux-loader's Elf::load requires ELF64 and rejects ELF32
            // (`InvalidProgramHeaderSize`), but qemu boots a 32-bit PVH kernel (e.g. a `gcc -m32`
            // unikernel with a Xen PHYS32_ENTRY note). Handle ELF32 ourselves via multiboot::load_pvh32.
            let elf32 = {
                use std::io::{Read, Seek, SeekFrom};
                let _ = image.seek(SeekFrom::Start(0));
                let mut h = [0u8; 6];
                let r = image.read_exact(&mut h).is_ok();
                let _ = image.seek(SeekFrom::Start(0));
                r && h[4] == 1
            };
            let entry = if elf32 {
                use std::io::{Read, Seek, SeekFrom};
                let _ = image.seek(SeekFrom::Start(0));
                let mut all = Vec::new();
                let _ = image.read_to_end(&mut all);
                let e = crate::pvh::load_pvh32(&mem, &all)
                    .map_err(|e| VmmError::Load(format!("PVH32 load: {e}")))?;
                tracing::info!(pvh_entry = format!("{:#x}", e), "loaded ELF32/PVH kernel");
                e
            } else {
                // PVH/ELF: the loader copies each PT_LOAD segment to its p_paddr and reports the PVH
                // 32-bit entry point parsed from the ELF note.
                let loaded = linux_loader::loader::Elf::load(&*mem, None, &mut image, None)
                    .map_err(|e| VmmError::Load(format!("Elf::load: {e:?}")))?;
                let entry = match loaded.pvh_boot_cap {
                linux_loader::loader::elf::PvhBootCapability::PvhEntryPresent(addr) => addr.0,
                other => return Err(VmmError::Load(format!(
                    "ELF kernel has no PVH entry point ({other}); easy-hypervisor requires PVH for ELF kernels"))),
            };
                tracing::info!(
                    pvh_entry = format!("{:#x}", entry),
                    kernel_load = format!("{:#x}", loaded.kernel_load.0),
                    "loaded ELF/PVH kernel"
                );
                // = ZERO THE .bss TAIL OF EVERY PT_LOAD ==========================================
                // linux-loader copies only p_filesz bytes per segment; the trailing p_memsz-p_filesz
                // region (.bss) is left as whatever was in guest RAM. MEASURED on FreeBSD: its global
                // `kenvp` (char **) lives in .bss; a non-zero garbage value made kenv_acquire() walk an
                // unterminated environment array and strtoq() spin parsing garbage digits forever - the
                // "100% CPU, no exits" hang. A real loader zeroes BSS; we must too.
                {
                    use std::io::{Read, Seek, SeekFrom};
                    let _ = image.seek(SeekFrom::Start(0));
                    let mut hdr = [0u8; 64];
                    if image.read_exact(&mut hdr).is_ok() && hdr[4] == 2
                    /* ELFCLASS64 */
                    {
                        let e_phoff = virtio_ring::le_u64(&hdr, 32).unwrap_or(0);
                        let e_phentsize = virtio_ring::le_u16(&hdr, 54).unwrap_or(0) as u64;
                        let e_phnum = virtio_ring::le_u16(&hdr, 56).unwrap_or(0) as u64;
                        for i in 0..e_phnum {
                            let mut ph = [0u8; 56];
                            if image
                                .seek(SeekFrom::Start(e_phoff + i * e_phentsize))
                                .is_err()
                            {
                                break;
                            }
                            if image.read_exact(&mut ph).is_err() {
                                break;
                            }
                            let p_type = virtio_ring::le_u32(&ph, 0).unwrap_or(0);
                            if p_type != 1 {
                                continue;
                            } // PT_LOAD
                            let p_offset = virtio_ring::le_u64(&ph, 8).unwrap_or(0);
                            let p_paddr = virtio_ring::le_u64(&ph, 24).unwrap_or(0);
                            let p_filesz = virtio_ring::le_u64(&ph, 32).unwrap_or(0);
                            let p_memsz = virtio_ring::le_u64(&ph, 40).unwrap_or(0);
                            if p_memsz > p_filesz {
                                let start = p_paddr + p_filesz;
                                let len = p_memsz - p_filesz;
                                let _ =
                                    mem.write_slice(&vec![0u8; len as usize], GuestAddress(start));
                            }
                            let _ = p_offset;
                        }
                        tracing::info!("zeroed ELF .bss tails");
                    }
                }
                entry // value of the 64-bit (else) branch
            }; // end elf32/elf64 split; `entry` is now the PVH entry either way
            (KernelFormat::Pvh, None, Some(entry))
        } else {
            #[cfg(feature = "boot-bzimage")]
            {
                // bzImage (MZ). Load per the Linux boot protocol at 1 MiB.
                let loaded = linux_loader::loader::BzImage::load(
                    &*mem,
                    Some(GuestAddress(KERNEL_LOAD_ADDR)),
                    &mut image,
                    Some(GuestAddress(0)),
                )
                .map_err(|e| VmmError::Load(format!("BzImage::load: {e:?}")))?;
                let sh = loaded
                    .setup_header
                    .ok_or_else(|| VmmError::Load("bzImage did not return a setup header".into()))?;
                tracing::info!("loaded bzImage kernel");
                (KernelFormat::BzImage, Some(sh), None)
            }
            #[cfg(not(feature = "boot-bzimage"))]
            {
                let _ = &mut image;
                return Err(crate::device_support::missing("boot-bzimage", "a bzImage kernel"));
            }
        };
    #[cfg(not(feature = "boot-multiboot"))]
    let (kernel_format, setup_header, pvh_entry) = {
        if !is_elf {
            #[cfg(feature = "boot-bzimage")]
            {
                let loaded = linux_loader::loader::BzImage::load(
                    &*mem,
                    Some(GuestAddress(KERNEL_LOAD_ADDR)),
                    &mut image,
                    Some(GuestAddress(0)),
                )
                .map_err(|e| VmmError::Load(format!("BzImage::load: {e:?}")))?;
                let sh = loaded
                    .setup_header
                    .ok_or_else(|| VmmError::Load("bzImage did not return a setup header".into()))?;
                tracing::info!("loaded bzImage kernel");
                return Ok((KernelFormat::BzImage, Some(sh), None));
            }
            #[cfg(not(feature = "boot-bzimage"))]
            {
                return Err(crate::device_support::missing("boot-bzimage", "a bzImage kernel"));
            }
        }
        // ELF: PVH only (multiboot is compiled out in this build). A Multiboot image carries the
        // 0x1BADB002 header magic in its first 8 KiB; reject it by name rather than boot it through
        // the PVH entry ABI (wrong registers -> kernel sees no multiboot_info).
        {
            use std::io::{Read, Seek, SeekFrom};
            let _ = image.seek(SeekFrom::Start(0));
            let mut head = [0u8; 8192];
            let n = image.read(&mut head).unwrap_or(0);
            let _ = image.seek(SeekFrom::Start(0));
            let magic = u32::from_le_bytes([0x02, 0xB0, 0xAD, 0x1B]);
            if head[..n].chunks_exact(4).any(|w| u32::from_le_bytes([w[0], w[1], w[2], w[3]]) == magic) {
                return Err(crate::device_support::missing("boot-multiboot", "a Multiboot kernel"));
            }
        }
        let elf32 = {
            use std::io::{Read, Seek, SeekFrom};
            let _ = image.seek(SeekFrom::Start(0));
            let mut h = [0u8; 6];
            let r = image.read_exact(&mut h).is_ok();
            let _ = image.seek(SeekFrom::Start(0));
            r && h[4] == 1
        };
        let entry = if elf32 {
            use std::io::{Read, Seek, SeekFrom};
            let _ = image.seek(SeekFrom::Start(0));
            let mut all = Vec::new();
            let _ = image.read_to_end(&mut all);
            let e = crate::pvh::load_pvh32(&mem, &all)
                .map_err(|e| VmmError::Load(format!("PVH32 load: {e}")))?;
            tracing::info!(pvh_entry = format!("{:#x}", e), "loaded ELF32/PVH kernel");
            e
        } else {
            let loaded = linux_loader::loader::Elf::load(&*mem, None, &mut image, None)
                .map_err(|e| VmmError::Load(format!("Elf::load: {e:?}")))?;
            let entry = match loaded.pvh_boot_cap {
                linux_loader::loader::elf::PvhBootCapability::PvhEntryPresent(addr) => addr.0,
                other => {
                    return Err(VmmError::Load(format!(
                        "ELF kernel has no PVH entry point ({other}); easy-hypervisor requires PVH for ELF kernels"
                    )))
                }
            };
            tracing::info!(
                pvh_entry = format!("{:#x}", entry),
                kernel_load = format!("{:#x}", loaded.kernel_load.0),
                "loaded ELF/PVH kernel"
            );
            entry
        };
        (KernelFormat::Pvh, None, Some(entry))
    };

    Ok((kernel_format, setup_header, pvh_entry))
}
