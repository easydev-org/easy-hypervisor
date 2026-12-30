//! The emulated device set (`Devices`) and `DevCtx`, split out of lib.rs.

#![allow(unused_imports)]
use crate::*;

/// One direct-irqfd registration: the back-end's call eventfd is bound to a dedicated GSI via
/// KVM_IRQFD, and that GSI has an MSI route pointing at the guest's MSI-X vector.
pub struct DirectIrq {
    pub dev: u8,
    pub q: u32,
    pub gsi: u32,
    pub efd: crate::sys::EventFd,
    pub addr: u64,
    pub data: u32,
    pub gen: u64,
}

/// The set of emulated devices plus their transient state. Everything an MMIO/PIO exit can touch
/// lives here, behind the `MicroVm::devices` mutex, so ALL vCPUs (BSP and APs) service their own exits
/// against the same instance — Cloud Hypervisor's shared-`Bus` model, without cross-vCPU forwarding.
pub struct Devices {
    /// QEMU fw_cfg (firmware config) for the pc/UEFI machine; None for microvm.
    /// System control port 0x92 (A20 gate + fast-reset latch); latched and returned on read.
    /// CMOS/RTC at 0x70/0x71 (memory-size regs that UEFI/SeaBIOS read at boot).
    /// ISA DMA controller (8237 master+slave) at 0x00-0x0F / 0xC0-0xDF / page regs.
    /// ACPI fixed-hardware PM block (PM1a_EVT 0x600, PM1a_CNT 0x604); pc machine's ACPI init uses it.
    /// q35 CPU hotplug I/O block at 0x0CD8 (CPU present bitmap / modern selector+flags).
    /// ACPI Generic Event Device (microvm): poweroff/reset via the hw-reduced ACPI path.
    /// Second IOAPIC (microvm): userspace-emulated at 0xfed00000; its RTEs deliver GSI 24+ as MSI.
    /// ACPI HPET at 0xfed00000 (pc machine), matching qemu q35. Shares the address with ioapic2, which
    /// is only instantiated for the microvm, so the two never coexist.
    /// True when the pc machine should service HPET at 0xfed00000 (microvm uses ioapic2 there instead).
    /// Answer legacy PCI CF8 reads (opt-in; see MachineConfig::legacy_pci_config).
    /// Userspace IOAPIC0 at 0xfec00000 for split-irqchip (KVM drops the in-kernel one). Serviced via
    /// MMIO below; drives GSI 0-23 (PIT timer GSI2, GED GSI9, ...). Always present but only read/written
    /// when split is enabled (otherwise KVM's in-kernel IOAPIC handles it).
    /// Last time we injected a split-mode GSI2 (8254) tick via IOAPIC0's RTE.
    /// Last time the MC146818 periodic-interrupt phase was advanced.
    /// Userspace i8254 PIT + i8259 PIC for split-irqchip mode (KVM's are not in the kernel under
    /// split). The run loop advances it and injects its IRQ0 to the in-kernel LAPIC.
    /// Per-virtio-device MSI edge latches (blk, net, gpu): a level assert injects one MSI; cleared when
    /// the guest acks (device deasserts).
    /// Per-GSI MSI edge latch: a level assert injects one MSI; cleared when the device deasserts.
    /// Keyed by GSI (0..48) so the single delivery primitive can guard every MSI-routed line.
    pub(crate) virtio_msi_latch: [bool; 48],
    pub(crate) serial: Option<uart8250::SharedSink>,
    /// The virtio-blk device behind the mmio transport, if a disk was given.
    /// virtio-mmio device registry: (guest-physical base, device). One uniform path dispatches MMIO,
    /// drives IRQs (iterate), and polls async completions for every virtio-mmio device. Adding one is
    /// `virtio.push((base, Box::new(dev)))`; see virtio_dev::MmioVirtio.
    pub(crate) virtio: Vec<(u64, Box<dyn crate::virtio_dev::MmioVirtio>)>,
    /// virtio-net over a second virtio-mmio transport, if config.net is set.
    /// virtio-gpu over a third virtio-mmio transport, if config.display is set.
    /// Optional virtio-input devices (keyboard + tablet) over extra virtio-mmio slots, fed from VNC.
    /// Gated behind EASY_HYPERVISOR_INPUT because the guest kernel must have CONFIG_VIRTIO_INPUT to bind them.
    /// virtio-balloon, when machine.balloon. Holds the RAM host base for madvise.
    /// TPM 2.0 TIS over MMIO, when machine.tpm. Relays TPM commands to an external swtpm socket.
    #[cfg(all(feature = "dev-tpm", target_os = "linux"))]
    pub(crate) tpm: Option<super::tpm_tis::TpmTis>,
    /// A block device hot-added at runtime on slot 6 (machine.hotplug reserves the ACPI slot).
    /// Shared queue of VNC input events (key/pointer) drained into the input devices each loop.
    pub(crate) input_events:
        std::sync::Arc<std::sync::Mutex<std::collections::VecDeque<crate::input::InputEvent>>>,
    /// Shared framebuffer of the display device (mmio or pci), for the built-in VNC backend.
    pub(crate) display_fb: Option<crate::framebuffer::SharedFb>,
    /// arm UEFI ramfb state: (guest phys addr, width, height, stride, last copy time) parsed from
    /// the writable fw_cfg file `etc/ramfb` (QemuRamfbDxe).
    pub(crate) arm_ramfb: Option<(u64, u32, u32, u32, std::time::Instant)>,
    /// Shared PCM tap of the virtio-snd playback stream (installed when the device is built).
    pub(crate) snd_tap: Option<std::sync::Arc<std::sync::Mutex<crate::virtio_snd::PcmTap>>>,
    /// PCI host bridge (q35 prerequisite), with legacy config ports + ECAM. Present when EASY_HYPERVISOR_PCI.
    pub(crate) pci: Option<pci::PciBridge>,
    /// The eventfd registered on the virtio GSI; writing it raises the virtio IRQ (KVM_IRQFD).
    pub(crate) blk_irqfd: Option<crate::sys::EventFd>,
    pub(crate) net_irqfd: Option<crate::sys::EventFd>,
    pub(crate) gpu_irqfd: Option<crate::sys::EventFd>,
    pub(crate) pci_irqfd: Option<crate::sys::EventFd>,
    /// KVM_IRQFD registered on GSI 2 (the i8254 PIT's IRQ0 route). A guest that fully HLTs waiting
    /// for its timer (Haiku's kernel idles in `hlt`) is only woken by an irqfd write, not by
    /// KVM_IRQ_LINE, so advance_pit must raise IRQ0 through this fd in kernel-irqchip mode.
    pub(crate) pit_irqfd: Option<crate::sys::EventFd>,
    /// COM1 serial IRQ (GSI4) irqfd. KVM_IRQ_LINE cannot wake a HLT-parked vCPU, and Hurd's console/
    /// syslogd block waiting on the serial IRQ while idle -> we must wake via an irqfd edge, exactly
    /// like the PIT (GSI2). Without this, Hurd's console server RPCs time out at runlevel 2.
    pub(crate) serial_irqfd: Option<crate::sys::EventFd>,
    /// Keeps the virtio-net ioeventfd EventFd objects alive (one per TX/control queue).
    #[allow(dead_code)]
    pub(crate) net_ioeventfds: Vec<(u32, crate::sys::EventFd)>,
    /// Keeps the vhost-user PCI ioeventfd EventFd objects alive, keyed by (dev, bar, offset,
    /// datamatch): a guest notify write to the BAR's NOTIFY register signals the backend's kick fd
    /// without a vmexit. Registered lazily once the guest programs the BAR and enables the queue.
    pub(crate) vhost_ioeventfds: Vec<((u8, u8, u64, u32), crate::sys::EventFd)>,
    /// (dev, bar, offset, datamatch) keys whose KVM ioeventfd has already been registered.
    pub(crate) vhost_ioevent_done: std::collections::HashSet<(u8, u8, u64, u32)>,
    /// Direct KVM_IRQFD registrations for vhost-user queues (zero-vmexit completion path):
    /// device slot, queue, dedicated GSI, irqfd, MSI addr/data, device irq generation at install.
    pub(crate) direct_irqfds: Vec<DirectIrq>,
    /// Last observed MSI-X generation per direct-capable PCI slot (dev, gen). Lets the per-exit
    /// sync skip the full scan when the guest has not touched MSI-X configuration.
    pub(crate) direct_irq_gen_seen: Vec<(u8, u64)>,
    /// Keeps dup'd vhost-user call eventfds alive for the reactor / completion drain.
    #[allow(dead_code)]
    pub(crate) vhost_call_fds: Vec<(u8, u8, crate::RawFd)>,
    /// Per-GSI KVM_IRQFD eventfds for PCI devices whose INTx is routed onto a GSI < 24 (in-kernel
    /// IOAPIC0). Keyed by GSI. MEASURED: KVM_IRQ_LINE does NOT wake a vCPU parked in KVM_RUN on HLT,
    /// but a KVM_IRQFD write does. Every PCI device that can assert an interrupt while the guest is
    /// idle (AHCI completion while gnumach/rump blocks in ata_wait_cmd, etc.) therefore needs an irqfd
    /// or its completion IRQ is lost and the driver times out (Hurd rump: "wd0: IDENTIFY failed" after
    /// a 3s x2 timeout). Registered in run() from each slot's gsi().
    pub(crate) pci_irqfds: std::collections::HashMap<u32, crate::sys::EventFd>,
    /// Per PCI slot (bridge slot index) INTx line level latch updated from `irq_actions()`.
    /// PIRQ lines are the OR of their slots' latches; non-PIRQ layouts ignore this and use the
    /// device's static gsi() directly.
    pub(crate) pci_intx_level: Vec<bool>,
    /// Per-GSI level-line asserted latch for the resample-based irqfd path.
    pub(crate) level_asserted: [bool; 48],
    /// KVM_IRQFD registrations for userspace-IOAPIC2-routed GSIs (GSI >= 24): the eventfd plus
    /// the MSI (addr, data) currently programmed in KVM's GSI routing table. Signalling the
    /// eventfd delivers the completion directly from the kernel's eventfd wakeup path, avoiding
    /// one KVM_SIGNAL_MSI ioctl per virtio-mmio completion (rng: one per 32-byte request).
    pub(crate) ioapic2_irqfds: std::collections::HashMap<u32, (crate::sys::EventFd, u64, u32)>,
    /// Bytes typed into COM1 (a fifo/file read by a background thread). Guest reads RBR (0x3F8) from it.
    pub(crate) serial_rx: Arc<std::sync::Mutex<std::collections::VecDeque<u8>>>,
    /// Set by the serial_in reader thread after pushing bytes; the per-exit IRQ drive only takes the
    /// `serial_rx` mutex when this is set (an idle console no longer locks it on every vCPU exit).
    pub(crate) serial_rx_pending: Arc<std::sync::atomic::AtomicBool>,
    /// The 16550A model behind COM1 (full register set, so probing guests see a sane chip).
    /// Owned directly (no `Arc<Mutex<...>>`): every access to `Devices` already holds the run-loop
    /// mutex, and the register file is never touched outside `Devices` (the only external handle is
    /// the `uart_irq` atomic mirror). This removes two mutex lock/unlock pairs per console byte.
    /// The 16550A model behind COM2 (0x2F8..0x2FF), a SEPARATE register file sharing COM1's log
    /// sink. Not an alias of COM1: a probing guest (ReactOS HAL) needs scratch to round-trip, while
    /// a guest that trusts the probe (illumos) would attach a phantom asy1 and hang if COM2's
    /// registers were COM1's (measured: illumos stops right after `ISA-device: asy1`).
    /// Lock-free mirror of the COM1 UART's IRQ flag (same Arc as `uart.irq`), so the per-exit IRQ
    /// drive can read it without taking the UART register mutex on every vCPU exit.
    /// Minimal i8042 keyboard controller (ports 0x64 status / 0x60 data) so atkbdc/atkbd and the
    /// kernel's status-poll DELAY loops both terminate promptly.
    /// CFI pflash emulation for the OVMF variable store (the VARS half of the firmware region).
    /// Trapped as MMIO so OVMF's QemuFlashDetected() sees writable flash; a plain RAM mapping makes
    /// OVMF run with a read-only store (SetVariable cannot persist BootOrder). `dev-pflash`.
    #[cfg(feature = "dev-pflash")]
    pub(crate) pflash: Option<crate::pflash::PFlash>,
    /// AppleSMC (macOS) at I/O 0x300: the XNU platform expert needs it or the boot parks after
    /// HANDOFF TO XNU. Present only when EASY_HYPERVISOR_APPLESMC is set. `dev-applesmc`.
    #[cfg(feature = "dev-applesmc")]
    pub(crate) applesmc: Option<applesmc::AppleSmc>,
    /// x86_64 PC platform state (chipset models + legacy PIO devices). `None` on AArch64, which has
    /// no PC chipset; the shared device set stays architecture-neutral.
    pub(crate) x86: Option<crate::arch::x86_64::platform_devices::X86Platform>,
    /// AArch64 PL011 UART (MMIO at 0x0900_0000). `None` on x86_64, which uses the 16550 models in
    /// `x86.uart`/`x86.uart2`.
    #[allow(dead_code)]
    pub(crate) arm_uart: Option<crate::arch::aarch64::pl011::Pl011>,
    /// Last level driven to the PL011's GIC SPI line (edge detection for `set_arm_irq_line`).
    #[allow(dead_code)]
    pub(crate) arm_uart_irq_latched: bool,
}


/// Immutable context a device-manager method needs. Cheap to `Clone` (two `Arc` bumps) so an AP
/// thread can own its own copy.
#[derive(Clone)]
pub struct DevCtx {
    pub vm: std::sync::Arc<dyn crate::hv::Vm>,
    pub memory: std::sync::Arc<GuestMemoryMmap>,
    pub split_irqchip: bool,
    pub virtio_irq_base: u32,
    pub ecam_base: u64,
    pub serial_path_for_tick: Option<String>,
    /// Per-VM control state (stop/pause/reset/wake/hotplug). Shared with the run loop and vCPUs.
    pub ctl: std::sync::Arc<crate::control::VmContext>,
}

impl Devices {
    /// x86_64 PC platform state. On an AArch64 build `x86` is always `None` and any accidental
    /// call is a programming error (the shared device paths are cfg-gated before reaching here).
    #[inline]
    pub(crate) fn x86_ref(&self) -> &crate::arch::x86_64::platform_devices::X86Platform {
        self.x86.as_ref().expect("x86 platform state is absent on this arch")
    }
    /// Mutable x86_64 PC platform state (see [`Devices::x86_ref`]).
    #[inline]
    pub(crate) fn x86_mut(&mut self) -> &mut crate::arch::x86_64::platform_devices::X86Platform {
        self.x86.as_mut().expect("x86 platform state is absent on this arch")
    }
    /// Serialize user-space device state that lives outside guest RAM: the chipset models (CMOS,
    /// DMA, PIC/PIT, IOAPIC2, HPET, ACPI PM, GED, i8042), the two 16550A UARTs, the virtio-mmio
    /// devices (transport registers + queue cursors) and the PCI bridge (BARs/command + each
    /// device's transport state). Guest memory (the rings/buffers themselves) is saved separately.
    pub(crate) fn snapshot_state(&self) -> Option<Vec<u8>> {
        if self.x86.is_none() {
            return None;
        }
        let mut w = crate::snapshot::W::new();
        w.u8(self.x86_ref().port92);
        w.bytes(&self.x86_ref().cmos.snapshot_state());
        w.bytes(&self.x86_ref().dma.snapshot_state());
        w.bytes(&self.x86_ref().acpi_pm.snapshot_state());
        w.bytes(&self.x86_ref().ged.snapshot_state());
        w.bytes(&self.x86_ref().ioapic2.snapshot_state());
        w.bytes(&self.x86_ref().ioapic0.snapshot_state());
        w.bytes(&self.x86_ref().hpet.snapshot_state());
        w.bytes(&self.x86_ref().pit_pic.snapshot_state());
        w.bytes(&self.x86_ref().i8042.snapshot_state());
        w.bool(self.x86_ref().hpet_enabled);
        w.u32(self.pci_intx_level.len() as u32);
        for b in self.pci_intx_level.iter() { w.bool(*b); }
        for b in self.virtio_msi_latch { w.bool(b); }
        w.bytes(&self.x86_ref().uart.snapshot_state());
        w.bytes(&self.x86_ref().uart2.snapshot_state());
        w.u32(self.virtio.len() as u32);
        for (base, dev) in self.virtio.iter() {
            w.u64(*base);
            match dev.snapshot_state() {
                Some(b) => { w.u8(1); w.bytes(&b); }
                None => w.u8(0),
            }
        }
        match &self.pci {
            Some(br) => { w.u8(1); w.bytes(&br.snapshot_state()); }
            None => w.u8(0),
        }
        Some(w.finished())
    }

    /// Quiesce external data-plane back-ends before a snapshot (called with the VM paused).
    pub(crate) fn prepare_snapshot(&mut self) {
        for (_, dev) in self.virtio.iter_mut() {
            dev.prepare_snapshot();
        }
        if let Some(br) = self.pci.as_mut() {
            br.prepare_snapshot();
        }
    }

    /// Resume/reconnect external data-plane back-ends after a snapshot save or restore.
    pub(crate) fn resume_after_snapshot(&mut self) {
        for (_, dev) in self.virtio.iter_mut() {
            dev.resume_after_snapshot();
        }
        if let Some(br) = self.pci.as_mut() {
            br.resume_after_snapshot();
        }
    }

    /// Device inventory for `inspect`: JSON array of {kind, id, ...} entries covering the virtio-mmio
    /// devices and every PCI slot (vendor/device id, class, function).
    pub fn devices_json(&self) -> String {
        let mut items: Vec<String> = Vec::new();
        for (base, dev) in self.virtio.iter() {
            let kind = match dev.device_id() {
                1 => "virtio-net",
                2 => "virtio-blk",
                3 => "virtio-console",
                4 => "virtio-rng",
                5 => "virtio-balloon",
                16 => "virtio-gpu",
                18 => "virtio-input",
                _ => "virtio",
            };
            items.push(format!(
                "{{\"transport\":\"mmio\",\"base\":\"{:#x}\",\"kind\":\"{}\",\"device_id\":{}}}",
                base, kind, dev.device_id()
            ));
        }
        if let Some(br) = self.pci.as_ref() {
            for s in br.slots.iter() {
                let (cl, sub, prog) = s.dev_obj.class();
                items.push(format!(
                    "{{\"transport\":\"pci\",\"bus\":{},\"dev\":{},\"func\":{},\"vendor\":\"{:#06x}\",\"device\":\"{:#06x}\",\"class\":\"{:02x}{:02x}{:02x}\",\"revision\":{}}}",
                    s.bus,
                    s.dev,
                    s.func,
                    s.dev_obj.vendor_id(),
                    s.dev_obj.device_id(),
                    cl,
                    sub,
                    prog,
                    s.dev_obj.revision(),
                ));
            }
        }
        format!("[{}]", items.join(","))
    }

    /// JSON array of vhost-user device status objects (for the daemon's `vhost_user_status`).
    pub fn vhost_user_status_json(&self) -> String {
        let mut items: Vec<String> = Vec::new();
        for (_, dev) in self.virtio.iter() {
            if let Some(s) = dev.vhost_user_status() {
                items.push(s);
            }
        }
        if let Some(br) = self.pci.as_ref() {
            items.extend(br.vhost_user_status());
        }
        format!("[{}]", items.join(","))
    }

    /// Restore state written by [`Devices::snapshot_state`]. Every section must decode cleanly; a
    /// mismatched topology (different device count) returns false without half-applying.
    pub(crate) fn restore_state(&mut self, bytes: &[u8]) -> bool {
        if self.x86.is_none() {
            return false;
        }
        let mut r = crate::snapshot::R::new(bytes);
        let Some(port92) = r.u8() else { return false; };
        self.x86_mut().port92 = port92;
        macro_rules! restore_blob {
            ($dst:expr) => {{
                let Some(b) = r.bytes() else { return false; };
                if !$dst.restore_state(b) { return false; }
            }};
        }
        restore_blob!(self.x86_mut().cmos);
        restore_blob!(self.x86_mut().dma);
        restore_blob!(self.x86_mut().acpi_pm);
        restore_blob!(self.x86_mut().ged);
        restore_blob!(self.x86_mut().ioapic2);
        restore_blob!(self.x86_mut().ioapic0);
        restore_blob!(self.x86_mut().hpet);
        restore_blob!(self.x86_mut().pit_pic);
        restore_blob!(self.x86_mut().i8042);
        let Some(he) = r.bool() else { return false; };
        self.x86_mut().hpet_enabled = he;
        let Some(niv) = r.u32() else { return false; };
        self.pci_intx_level.clear();
        for _ in 0..niv {
            let Some(v) = r.bool() else { return false; };
            self.pci_intx_level.push(v);
        }
        for b in self.virtio_msi_latch.iter_mut() {
            let Some(v) = r.bool() else { return false; };
            *b = v;
        }
        {
            let Some(b) = r.bytes() else { return false; };
            if !self.x86_mut().uart.restore_state(b) { return false; }
        }
        {
            let Some(b) = r.bytes() else { return false; };
            if !self.x86_mut().uart2.restore_state(b) { return false; }
        }
        let Some(nv) = r.u32() else { return false; };
        if nv as usize != self.virtio.len() { return false; }
        for (base, dev) in self.virtio.iter_mut() {
            let Some(b2) = r.u64() else { return false; };
            if b2 != *base { return false; }
            let Some(has) = r.u8() else { return false; };
            if has != 0 {
                let Some(b) = r.bytes() else { return false; };
                if !dev.restore_state(b) { return false; }
            }
        }
        let Some(has_pci) = r.u8() else { return false; };
        if has_pci != 0 {
            let Some(b) = r.bytes() else { return false; };
            let Some(br) = self.pci.as_mut() else { return false; };
            if !br.restore_state(b) { return false; }
        }
        true
    }
    /// Deliver any MSI a PCI device raised (e.g. NVMe completing a command) by injecting it into the
    /// guest via KVM's signal_msi. This models the device's MSI interrupt without needing ACPI _PRT or
    /// a level-triggered GSI wire: the driver programmed the MSI address (LAPIC) + data (vector) into
    /// the device's MSI capability, and we reproduce exactly that message.
    pub(crate) fn drain_pci_msi(&mut self, ctx: &DevCtx) {
        let mut msgs: Vec<(u32, u64, u32)> = Vec::new();
        if let Some(br) = self.pci.as_mut() {
            for slot in br.slots.iter_mut() {
                let devid = ((slot.bus as u32) << 8) | ((slot.dev as u32) << 3) | slot.func as u32;
                while let Some((addr, data)) = slot.dev_obj.take_pending_msi() {
                    msgs.push((devid, addr, data));
                }
            }
        }
        for (devid, addr, data) in msgs {
            if let Err(e) = ctx.vm.signal_msi_dev(devid, addr, data) {
                tracing::warn!(err = %e, "signal_msi failed");
            } else {
                // An asynchronous completion (e.g. PCI virtio-blk io_uring worker) may have been
                // raised while the vCPU was parked in HLT inside KVM_RUN; KVM_SIGNAL_MSI delivers the
                // vector but does not by itself break the vCPU out of the HLT halt, so kick it out to
                // re-enter with the pending interrupt. Cheap (a pthread_kill to the BSP thread) and
                // only on the completion path, not per exit.
                ctx.ctl.kick_bsp();
            }
        }
    }

    /// Register KVM ioeventfds for any PCI device that exposes kick fds at a notify register
    /// (vhost-user net/vsock). The eventfd registered with KVM is a dup of the device's kick fd,
    /// the same eventfd object handed to the backend via SET_VRING_KICK, so a guest notify write
    /// signals the backend directly with no vmexit. Runs lazily from the MMIO write path because
    /// the guest assigns the BAR base before enabling queues.
    #[allow(unreachable_code)]
    pub(crate) fn register_vhost_ioevents(&mut self, ctx: &DevCtx) {
        #[cfg(not(unix))]
        { let _ = ctx; return; }
        let Some(br) = self.pci.as_ref() else { return };
        let mut todo: Vec<((u8, u8, u64, u32), u64, u32, crate::RawFd)> = Vec::new();
        for slot in br.slots.iter() {
            let dev = slot.dev;
            let mut specs = slot.dev_obj.ioevent_specs();
            specs.extend(slot.dev_obj.pci_ioevent_specs());
            for (bar, off, datamatch, fd) in specs {
                let Some(b) = slot.bars.get(bar as usize) else { continue };
                if b.base == 0 || b.size == 0 {
                    continue;
                }
                let key = (dev, bar, off, datamatch);
                if self.vhost_ioevent_done.contains(&key) {
                    continue;
                }
                todo.push((key, b.base + off, datamatch, fd));
            }
        }
        for (key, addr, datamatch, fd) in todo {
            let dup = crate::sys::dup_raw(fd);
            if dup <= 0 {
                continue;
            }
            let Ok(efd) = crate::sys::event_from_raw(dup) else { continue; };
            let r = ctx.vm.register_ioevent(efd.as_raw_fd(), crate::hv::IoEventAddr::Mmio(addr), datamatch, 2);
            match r {
                Ok(()) => {
                    tracing::info!(dev = key.0, addr = format!("{addr:#x}"), datamatch, "vhost-user ioeventfd registered");
                    self.vhost_ioeventfds.push((key, efd));
                }
                Err(e) => {
                    tracing::warn!(dev = key.0, addr = format!("{addr:#x}"), err = %e, "vhost-user ioeventfd register failed");
                    drop(efd);
                }
            }
            self.vhost_ioevent_done.insert(key);
        }
    }

    /// Unregister every KVM ioeventfd this bridge registered for vhost-user kick fds (call when the
    /// BAR layout changes or a device resets, so a stale mapping cannot signal a dead queue).
    #[allow(unreachable_code)]
    pub(crate) fn unregister_vhost_ioevents(&mut self, ctx: &DevCtx) {
        #[cfg(not(unix))]
        { let _ = ctx; for (key, _efd) in self.vhost_ioeventfds.drain(..) { let _ = key; } self.vhost_ioevent_done.clear(); return; }
        for (key, efd) in self.vhost_ioeventfds.drain(..) {
            let addr = key.2;
            let _ = ctx.vm.unregister_ioevent(efd.as_raw_fd(), crate::hv::IoEventAddr::Mmio(addr), key.3, 2);
            tracing::info!(dev = key.0, addr = format!("{addr:#x}"), "vhost-user ioeventfd unregistered");
        }
        self.vhost_ioevent_done.clear();
    }

    /// Reconcile the direct-irqfd state of every vhost-user PCI device with its current MSI-X
    /// configuration: for each queue with a valid MSI-X target, switch the back-end's SET_VRING_CALL
    /// to a dedicated eventfd, install an MSI route on a dedicated GSI and register KVM_IRQFD. When
    /// the guest changes MSI-X (generation bump), disables MSI-X or resets, update/unregister.
    #[allow(unreachable_code)]
    pub(crate) fn sync_vhost_direct_irqs(&mut self, ctx: &DevCtx) {
        #[cfg(not(unix))]
        { let _ = ctx; return; }
        const DIRECT_GSI_BASE: u32 = 64;
        const DIRECT_GSI_MAX: u32 = 192;
        if self.pci.is_none() {
            return;
        }
        // Fast path: with no direct-capable device in the bridge at all (no vhost-user backend),
        // skip the per-exit scan entirely — it iterated every PCI slot on every vCPU exit.
        if self.direct_irqfds.is_empty() && self.direct_irq_gen_seen.is_empty() {
            let any = self.pci.as_ref().map(|br| br.slots.iter().any(|s| s.dev_obj.supports_direct_irq())).unwrap_or(false);
            if !any {
                return;
            }
        }
        // Fast path: only rescan when some direct-capable device bumped its MSI-X generation
        // (enable, table write, queue vector) or when no registrations exist yet for a pending queue.
        let mut gen_changed = false;
        let mut seen_now: Vec<(u8, u64)> = Vec::new();
        if let Some(br) = self.pci.as_ref() {
            for slot in br.slots.iter() {
                if !slot.dev_obj.supports_direct_irq() {
                    continue;
                }
                let gen = slot.dev_obj.direct_irq_generation();
                let prev = self.direct_irq_gen_seen.iter().find(|(d, _)| *d == slot.dev).map(|(_, g)| *g);
                if prev != Some(gen) {
                    gen_changed = true;
                }
                seen_now.push((slot.dev, gen));
            }
        }
        if !gen_changed && self.direct_irq_gen_seen == seen_now {
            return;
        }
        self.direct_irq_gen_seen = seen_now;
        let mut want: Vec<(u8, u32, Option<(u64, u32)>, u64)> = Vec::new();
        if let Some(br) = self.pci.as_ref() {
            for slot in br.slots.iter() {
                if !slot.dev_obj.supports_direct_irq() {
                    continue;
                }
                let targets = slot.dev_obj.direct_irq_targets();
                let gen = slot.dev_obj.direct_irq_generation();
                for (q, t) in targets.iter().enumerate() {
                    want.push((slot.dev, q as u32, *t, gen));
                }
            }
        }
        // Drop entries whose device/queue is gone or no longer wants a direct irq.
        let mut i = 0;
        while i < self.direct_irqfds.len() {
            let (dev, q) = (self.direct_irqfds[i].dev, self.direct_irqfds[i].q);
            let keep = want.iter().any(|(d, qq, t, _)| *d == dev && *qq == q && t.is_some());
            if !keep {
                let ent = self.direct_irqfds.remove(i);
                let _ = ctx.vm.unregister_irqfd(ent.efd.as_raw_fd(), ent.gsi);
                let _ = ctx.vm.remove_msi_route(ent.gsi);
                if let Some(slot) = self.pci.as_mut().and_then(|b| b.slots.iter_mut().find(|s| s.dev == dev)) {
                    slot.dev_obj.set_direct_irq(q as usize, false);
                    slot.dev_obj.set_irq_offloaded(q as usize, false);
                }
                tracing::info!(dev, q, gsi = ent.gsi, "vhost-user direct irqfd unregistered");
            } else {
                i += 1;
            }
        }
        // Add/update entries.
        for (dev, q, target, gen) in want {
            let Some((addr, data)) = target else { continue };
            let existing = self.direct_irqfds.iter().position(|e| e.dev == dev && e.q == q);
            if let Some(pos) = existing {
                let (old_addr, old_data, _old_gen) =
                    (self.direct_irqfds[pos].addr, self.direct_irqfds[pos].data, self.direct_irqfds[pos].gen);
                if old_addr == addr && old_data == data {
                    // Target unchanged: just record the generation, no ioctl needed.
                    self.direct_irqfds[pos].gen = gen;
                    continue;
                }
                let gsi = self.direct_irqfds[pos].gsi;
                match ctx.vm.set_msi_route(gsi, addr, data) {
                    Ok(()) => {
                        self.direct_irqfds[pos].addr = addr;
                        self.direct_irqfds[pos].data = data;
                        self.direct_irqfds[pos].gen = gen;
                        tracing::info!(dev, q, gsi, "vhost-user direct irqfd route updated");
                    }
                    Err(e) => tracing::warn!(dev, q, gsi, err = %e, "direct irqfd route update failed"),
                }
                continue;
            }
            let used: std::collections::HashSet<u32> = self.direct_irqfds.iter().map(|e| e.gsi).collect();
            let Some(gsi) = (DIRECT_GSI_BASE..DIRECT_GSI_MAX).find(|g| !used.contains(g)) else {
                tracing::warn!(dev, q, "no free GSI for direct irqfd");
                continue;
            };
            let Some(fd) = self
                .pci
                .as_mut()
                .and_then(|b| b.slots.iter_mut().find(|s| s.dev == dev))
                .and_then(|s| s.dev_obj.set_direct_irq(q as usize, true))
            else {
                continue;
            };
            let dup = crate::sys::dup_raw(fd);
            if dup <= 0 {
                continue;
            }
            let Ok(efd) = crate::sys::event_from_raw(dup) else { continue; };
            if let Err(e) = ctx.vm.set_msi_route(gsi, addr, data) {
                tracing::warn!(dev, q, gsi, err = %e, "direct irqfd: add_msi_route failed");
                if let Some(slot) = self.pci.as_mut().and_then(|b| b.slots.iter_mut().find(|s| s.dev == dev)) {
                    slot.dev_obj.set_direct_irq(q as usize, false);
                }
                continue;
            }
            if let Err(e) = ctx.vm.register_irqfd(efd.as_raw_fd(), gsi) {
                tracing::warn!(dev, q, gsi, err = %e, "direct irqfd: register_irqfd failed");
                let _ = ctx.vm.remove_msi_route(gsi);
                if let Some(slot) = self.pci.as_mut().and_then(|b| b.slots.iter_mut().find(|s| s.dev == dev)) {
                    slot.dev_obj.set_direct_irq(q as usize, false);
                }
                continue;
            }
            if let Some(slot) = self.pci.as_mut().and_then(|b| b.slots.iter_mut().find(|s| s.dev == dev)) {
                slot.dev_obj.set_irq_offloaded(q as usize, true);
            }
            self.direct_irqfds.push(DirectIrq { dev, q, gsi, efd, addr, data, gen });
            tracing::info!(dev, q, gsi, addr = format!("{addr:#x}"), data, "vhost-user direct irqfd registered");
        }
    }

    /// Tear down every direct irqfd (device reset / shutdown).
    #[allow(unreachable_code)]
    pub(crate) fn clear_direct_irqs(&mut self, ctx: &DevCtx) {
        #[cfg(not(unix))]
        { let _ = ctx; self.direct_irqfds.clear(); self.direct_irq_gen_seen.clear(); return; }
        self.direct_irq_gen_seen.clear();
        for ent in self.direct_irqfds.drain(..) {
            let _ = ctx.vm.unregister_irqfd(ent.efd.as_raw_fd(), ent.gsi);
            let _ = ctx.vm.remove_msi_route(ent.gsi);
            if let Some(slot) = self.pci.as_mut().and_then(|b| b.slots.iter_mut().find(|s| s.dev == ent.dev)) {
                slot.dev_obj.set_direct_irq(ent.q as usize, false);
                slot.dev_obj.set_irq_offloaded(ent.q as usize, false);
            }
        }
    }

    /// Completion (call) eventfds of PCI vhost-user devices, for the run-loop reactor to watch so
    /// a backend completion wakes a HLT-parked vCPU.
    pub(crate) fn pci_completion_watch_fds(
        &self,
    ) -> Vec<(
        u32,
        crate::RawFd,
        std::sync::Arc<std::sync::atomic::AtomicU64>,
        std::sync::Arc<std::sync::atomic::AtomicU64>,
    )> {
        let mut out = Vec::new();
        if let Some(br) = self.pci.as_ref() {
            for slot in br.slots.iter() {
                out.extend(slot.dev_obj.completion_watch_fds());
            }
        }
        out
    }

    /// Completion (call) eventfds of every vhost-user device, both PCI transports and virtio-mmio
    /// (microvm) devices, so a back-end completion wakes a HLT-parked vCPU on either machine type.
    pub(crate) fn completion_watch_fds(
        &self,
    ) -> Vec<(
        u32,
        crate::RawFd,
        std::sync::Arc<std::sync::atomic::AtomicU64>,
        std::sync::Arc<std::sync::atomic::AtomicU64>,
    )> {
        let mut out = self.pci_completion_watch_fds();
        for (_, dev) in self.virtio.iter() {
            out.extend(dev.completion_watch_fds());
        }
        out
    }

    /// Build the DMA view for PCI slot index `si` from the slot's IOMMU binding (if any).
    /// The returned view borrows `mem`; callers use it within the same statement.
    pub(crate) fn pci_slot_dma_view<'a>(
        br: &pci::PciBridge,
        si: usize,
        mem: &'a GuestMemoryMmap,
    ) -> crate::virtio_iommu::DmaView<'a> {
        match br.slots.get(si).and_then(|s| s.dev_obj.iommu_binding()) {
            Some((ep, st)) => crate::virtio_iommu::DmaView::Iommu(crate::virtio_iommu::IommuMem::new(
                mem,
                ep,
                st.clone(),
            )),
            None => crate::virtio_iommu::DmaView::Plain(mem),
        }
    }

    /// Shared framebuffer of the display device (if a display is configured), for a VNC backend.
    pub fn display_fb(&self) -> Option<crate::framebuffer::SharedFb> {
        self.display_fb.clone()
    }

    /// Shared PCM tap of the virtio-snd playback stream, if the VM has virtio-snd.
    pub fn snd_tap(&self) -> Option<std::sync::Arc<std::sync::Mutex<crate::virtio_snd::PcmTap>>> {
        self.snd_tap.clone()
    }

    /// Re-blit every RAM-backed display device's guest-written framebuffer into its shared
    /// screenshot buffer (called before encoding `/api/screen.png`).
    pub fn refresh_display(&self) {
        if let Some(br) = self.pci.as_ref() {
            for slot in br.slots.iter() {
                slot.dev_obj.refresh_display();
            }
        }
    }

    /// True if a virtio-mmio device with this id (blk=2, net=1, gpu=16, input=18, balloon=5) exists.
    pub fn virtio_has(&self, device_id: u32) -> bool {
        self.virtio.iter().any(|(_, d)| d.device_id() == device_id)
    }

    /// The first virtio-mmio device with this id (mutable), for run-loop wiring (e.g. blk async setup).
    pub fn virtio_find_mut(&mut self, device_id: u32) -> Option<&mut (dyn crate::virtio_dev::MmioVirtio + 'static)> {
        self.virtio
            .iter_mut()
            .find(|(_, d)| d.device_id() == device_id)
            .map(|(_, d)| d.as_mut())
    }

    /// Ask the guest to give back `pages` pages via virtio-balloon (no-op if balloon is disabled).
    /// This writes config `num_pages` and raises a config interrupt; the guest's balloon driver then
    /// inflates on its own. Drive it from a host loop / metrics threshold for memory overcommit.
    pub fn request_balloon(&mut self, pages: u32) {
        for (_, d) in self.virtio.iter_mut() {
            d.request_inflate(pages);
        }
    }

    /// Ask the virtio-balloon guest to report free pages on the FREE_PAGE_HINT queue.
    pub fn request_free_page_hint(&mut self) {
        for (_, d) in self.virtio.iter_mut() {
            d.request_free_page_hint();
        }
    }

    /// Pages the guest has currently ballooned (returned to the host).
    pub fn balloon_actual(&self) -> u32 {
        self.virtio.iter().map(|(_, d)| d.balloon_actual()).sum()
    }

    /// Ask every virtio-mem device (MMIO or PCI) to set its requested size to `size` bytes.
    pub fn request_mem_size(&mut self, size: u64) {
        for (_, d) in self.virtio.iter_mut() {
            d.request_mem_size(size);
        }
        if let Some(br) = self.pci.as_mut() {
            for slot in br.slots.iter_mut() {
                slot.dev_obj.request_mem_size(size);
            }
        }
    }

    /// Status of the first virtio-mem device: `(region, block, plugged, requested)` bytes.
    pub fn mem_status(&self) -> Option<(u64, u64, u64, u64)> {
        for (_, d) in self.virtio.iter() {
            if let Some(st) = d.mem_status() {
                return Some(st);
            }
        }
        if let Some(br) = self.pci.as_ref() {
            for slot in br.slots.iter() {
                if let Some(st) = slot.dev_obj.mem_status() {
                    return Some(st);
                }
            }
        }
        None
    }

    /// HOT-ADD a block device at the spare slot 6 (requires `machine.hotplug` so the ACPI node exists).
    /// The guest's virtio-mmio driver discovers the new device on its next bus scan / GED event. Returns
    /// an error if hotplug wasn't reserved at boot or a device is already attached.
    #[cfg(feature = "dev-virtio-blk")]
    pub fn hotplug_disk(
        &mut self,
        ctx: &DevCtx,
        path: &str,
        work_dir: &str,
    ) -> Result<(), VmmError> {
        const HOT_BASE: u64 = crate::VIRTIO_MMIO_BASE + 6 * crate::virtio_dev::VIRTIO_MMIO_WINDOW;
        if self.virtio.iter().any(|(b, _)| *b == HOT_BASE) {
            return Err(VmmError::Load("hotplug slot 6 already occupied".into()));
        }
        let file = diskfile::open_disk(path, false, work_dir)
            .map_err(|e| VmmError::Load(format!("hotplug open {path}: {e}")))?;
        let dev = VirtioBlkMmio::new(file, ctx.virtio_irq_base + 6)
            .map_err(|e| VmmError::Load(format!("hotplug blk: {e}")))?;
        self.virtio.push((HOT_BASE, Box::new(dev)));
        // Nudge the guest to rescan the virtio-mmio bus: raise a GED device-hotplug event (bit 2) and
        // IRQ9, matching qemu's ACPI hotplug notify. The guest's acpi_ged handler reads it.
        if let Some(x) = self.x86.as_mut() { x.ged.set_event(1 << 2); }
        let _ = ctx.vm.set_irq_line(9, true);
        tracing::info!(path = %path, "hotplug: virtio-blk attached at slot 6");
        Ok(())
    }
    #[cfg(not(feature = "dev-virtio-blk"))]
    pub fn hotplug_disk(
        &mut self,
        _ctx: &DevCtx,
        _path: &str,
        _work_dir: &str,
    ) -> Result<(), VmmError> {
        Err(VmmError::Load("hotplug: this build has no virtio-blk (dev-virtio-blk)".into()))
    }

    /// HOT-REMOVE the slot-6 block device (the guest should unmount first; we detach the device and the
    /// next MMIO access to the slot returns all-ones as an absent device would).
    pub fn hotunplug_disk(&mut self, ctx: &DevCtx) -> bool {
        let hot_base = crate::VIRTIO_MMIO_BASE + 6 * crate::virtio_dev::VIRTIO_MMIO_WINDOW;
        if let Some(pos) = self.virtio.iter().position(|(b, _)| *b == hot_base) {
            self.virtio.remove(pos);
            if let Some(x) = self.x86.as_mut() { x.ged.set_event(1 << 2); }
            let _ = ctx.vm.set_irq_line(9, true);
            tracing::info!("hotplug: virtio-blk at slot 6 removed");
            true
        } else {
            false
        }
    }

    /// Shared queue that the VNC backend pushes keyboard/pointer events into; the run loop drains it
    /// into the virtio-input devices. Returned even when input is disabled (pushes are then ignored).
    pub fn input_queue(
        &self,
    ) -> std::sync::Arc<std::sync::Mutex<std::collections::VecDeque<crate::input::InputEvent>>>
    {
        self.input_events.clone()
    }

    /// Single IRQ-delivery primitive (the `InterruptManager` of this VMM). Given a GSI and its
    /// desired level, pick the one transport that can reach the guest:
    ///  * GSI >= 24  -> userspace IOAPIC2 RTE -> KVM_SIGNAL_MSI (in-kernel irqchip has no route)
    ///  * split       -> userspace IOAPIC0 RTE -> KVM_SIGNAL_MSI (no in-kernel IOAPIC0)
    ///  * otherwise   -> KVM_IRQ_LINE (in-kernel IOAPIC0/PIC)
    /// MSI-routed lines are edge latched (a level that stays high injects one MSI; the guest ACKs and
    /// the device deasserts), so a level re-asserted every loop does not storm the guest. This replaces
    /// the four hand-written copies of the same logic that used to live at each device site.
    pub(crate) fn inject_irq(&mut self, gsi: u32, level: bool, ctx: &DevCtx) {
        // AArch64 `virt`: a device line number is a GIC SPI (PL011 = 1, virtio slot i = 16+i).
        // Checked at runtime so an x86_64 host can run an arm64 guest under TCG.
        if self.x86.is_none() {
            let _ = ctx.vm.set_arm_irq_line(0, crate::hv::ARM_IRQ_TYPE_SPI, gsi, level);
            return;
        }
        {
        // EHYP_IRQ_STATS diagnostic (unchanged).
        if level && crate::envcfg::irq_stats() {
            use std::sync::{Mutex, OnceLock};
            static COUNTS: OnceLock<Mutex<[u64; 48]>> = OnceLock::new();
            static LAST: OnceLock<Mutex<std::time::Instant>> = OnceLock::new();
            let c = COUNTS.get_or_init(|| Mutex::new([0u64; 48]));
            if let Ok(mut g) = c.lock() {
                if (gsi as usize) < g.len() {
                    g[gsi as usize] += 1;
                }
                let l = LAST.get_or_init(|| Mutex::new(std::time::Instant::now()));
                if let Ok(mut lg) = l.lock() {
                    if lg.elapsed().as_secs() >= 4 {
                        let mut v: Vec<String> = Vec::new();
                        for (i, n) in g.iter().enumerate() {
                            if *n > 0 {
                                v.push(format!("{}:{}", i, n));
                            }
                        }
                        eprintln!("IRQ_STATS {}", v.join(" "));
                        *lg = std::time::Instant::now();
                        for n in g.iter_mut() {
                            *n = 0;
                        }
                    }
                }
            }
        }
        let idx = gsi as usize;
        // ISA IRQs (gsi < 16) under split-irqchip: qemu fans an ISA line out to BOTH the 8259 PIC
        // and the IOAPIC. Our userspace IOAPIC0 route only exists once the guest programs its RTE;
        // a PIC-mode guest (`acpi=off` / "No local APIC present") never does, so `msi_for_gsi`
        // returns None and the old code returned without delivering anything. Serial IRQ4 (and
        // i8042 IRQ1, ...) were therefore never delivered: a userspace tty write waiting for THRE
        // hung forever and /dev/console output from /init never appeared. Drive the userspace PIC
        // line directly; it stays in the PIC IRR until the guest's EOI (0x20/0x60).
        if ctx.split_irqchip && gsi < 16 && gsi != 2 {
            self.x86_mut().pit_pic.set_line(gsi as u8, level);
            if level {
                ctx.ctl.kick_bsp();
            }
        }
        // MSI-routed lines (GSI >= 24 via userspace IOAPIC2, or any line under split-irqchip via
        // userspace IOAPIC0): KVM_SIGNAL_MSI is edge-delivered, so latch the level and inject one
        // MSI per assertion; clear the latch when the device deasserts.
        let routed_msi = if gsi >= 24 {
            Some(self.x86_mut().ioapic2.msi_for_gsi(gsi, true))
        } else if ctx.split_irqchip {
            Some(self.x86_mut().ioapic0.msi_for_gsi(gsi, true))
        } else {
            None
        };
        if let Some(msi) = routed_msi {
            if level {
                if let Some((addr, data)) = msi {
                    if idx < self.virtio_msi_latch.len() && !self.virtio_msi_latch[idx] {
                        // The irqfd+MSI-route path is only used with the in-kernel irqchip
                        // (`!split_irqchip`). Under split-irqchip the LAPIC-only KVM irqfd does
                        // not deliver the userspace-IOAPIC2 level assert (MEASURED: FreeBSD
                        // microvm ELF/split smoke hung at vtblk0 probe); KVM_SIGNAL_MSI works
                        // there and split guests are not on the per-32B-request rng path.
                        let delivered = if gsi >= 24 && !ctx.split_irqchip {
                            self.signal_ioapic2_irqfd(gsi, addr, data, ctx)
                        } else {
                            false
                        };
                        if delivered || ctx.vm.signal_msi(addr, data).is_ok() {
                            self.virtio_msi_latch[idx] = true;
                        }
                    }
                }
            } else if idx < self.virtio_msi_latch.len() && self.virtio_msi_latch[idx] {
                self.virtio_msi_latch[idx] = false;
            }
            return;
        }
        // In-kernel IOAPIC/PIC (gsi < 24, kernel-irqchip). This is qemu's level-INTx model: a true
        // level line driven with KVM_IRQ_LINE, which sets the level on BOTH the in-kernel 8259 PIC
        // and the IOAPIC (kvm/irqchip.c: "set the bit in both"). KVM's own edge/level logic then
        // re-delivers a level-triggered pin after EOI while the line stays high, and the guest
        // lowers it when it acknowledges the device. A plain KVM_IRQFD without resample pulses the
        // line 1->0 (see kvm eventfd.c irqfd_inject), which drops a true level before the vCPU
        // even runs; the resample irqfd path only works for level-triggered IOAPIC entries, while
        // ISA IRQs (serial/PS2) are edge entries on the PIC/IOAPIC and need the explicit level.
        // We therefore drive KVM_IRQ_LINE here (and kick the vCPU so a HLT-parked guest wakes).
        if level {
            let latched = idx < self.level_asserted.len() && self.level_asserted[idx];
            if !latched {
                if ctx.vm.set_irq_line(gsi, true).is_ok() && idx < self.level_asserted.len() {
                    self.level_asserted[idx] = true;
                    ctx.ctl.kick_bsp();
                }
            }
        } else if idx < self.level_asserted.len() && self.level_asserted[idx] {
            self.level_asserted[idx] = false;
            let _ = ctx.vm.set_irq_line(gsi, false);
        }
        }
    }

    /// Deliver an ioapic2-routed (GSI >= 24) interrupt through a KVM_IRQFD + MSI route instead of a
    /// `KVM_SIGNAL_MSI` ioctl. The route mirrors the guest-programmed ioapic2 RTE; if the guest
    /// reprogrammed the RTE (new vector/destination), the route is refreshed first (KVM's
    /// `KVM_SET_GSI_ROUTING` updates the irqfd's cached routing entry). Returns true if the eventfd
    /// was signalled; false lets the caller fall back to `signal_msi_raw`.
    #[allow(unreachable_code)]
    fn signal_ioapic2_irqfd(&mut self, gsi: u32, addr: u64, data: u32, ctx: &DevCtx) -> bool {
        #[cfg(not(unix))]
        { let _ = (gsi, addr, data, ctx); return false; }
                let mut need_route = true;
        let mut need_register = false;
        match self.ioapic2_irqfds.get(&gsi) {
            Some((_, a, d)) => {
                if *a == addr && *d == data {
                    need_route = false;
                }
            }
            None => need_register = true,
        }
        if need_route {
            if let Err(e) = ctx.vm.set_msi_route(gsi, addr, data) {
                tracing::warn!(gsi, err = %e, "ioapic2 msi route failed");
                return false;
            }
            if let Some((_, a, d)) = self.ioapic2_irqfds.get_mut(&gsi) {
                *a = addr;
                *d = data;
            }
        }
        if need_register {
            let efd = match crate::sys::EventFd::new(crate::sys::EFD_NONBLOCK) {
                Ok(e) => e,
                Err(_) => return false,
            };
            if let Err(e) = ctx.vm.register_irqfd(efd.as_raw_fd(), gsi) {
                tracing::warn!(gsi, err = %e, "ioapic2 irqfd register failed");
                return false;
            }
            tracing::info!(gsi, addr = format!("{addr:#x}"), data = format!("{data:#x}"), "ioapic2 irqfd registered");
            self.ioapic2_irqfds.insert(gsi, (efd, addr, data));
        }
        let Some((efd, _, _)) = self.ioapic2_irqfds.get(&gsi) else { return false };
        crate::sys::write_event(efd.as_raw_fd());
        true
    }

    /// Raise `gsi` by writing its registered KVM_IRQFD (which also wakes a HLT-parked vCPU). Returns
    /// true if an eventfd is registered for this GSI and was written; false means "no irqfd, caller
    /// should use KVM_IRQ_LINE". An irqfd write delivers an EDGE on that GSI, which is what a virtio
    /// completion needs.
    #[allow(dead_code)]
    #[allow(unreachable_code)]
    fn raise_via_irqfd(&mut self, gsi: u32, ctx: &DevCtx) -> bool {
        #[cfg(not(unix))]
        { let _ = (gsi, ctx); return false; }
        let base = ctx.virtio_irq_base;
        let fd = if gsi == base {
            self.blk_irqfd.as_ref()
        } else if gsi == base + 1 {
            self.net_irqfd.as_ref()
        } else if gsi == base + 2 {
            self.gpu_irqfd.as_ref()
        } else if gsi == PCI_BLK_GSI && self.pci.is_some() {
            self.pci_irqfd.as_ref()
        } else if gsi == 2 {
            self.pit_irqfd.as_ref()
        } else if gsi == 4 {
            self.serial_irqfd.as_ref()
        } else if let Some(fd) = self.pci_irqfds.get(&gsi) {
            Some(fd)
        } else {
            None
        };
        match fd {
            Some(efd) => {
                crate::sys::write_event(efd.as_raw_fd());
                true
            }
            None => false,
        }
    }

    /// Apply pending assert/deassert actions for every interrupt-capable device to the KVM irq lines.
    /// Called both at the top of the run loop (so an ack/deassert from the previous exit is applied
    /// before KVM_RUN) and at the bottom (so newly raised interrupts are asserted promptly).
    /// Advance the userspace i8254 PIT by the wall-clock elapsed since the last call and, if IRQ0
    /// fired, deliver it as the guest's timer interrupt (GSI2 via IOAPIC0 under split). This is called
    /// from BOTH the vCPU run loop (on every exit) AND a dedicated host tick thread: the run-loop call
    /// alone starves a guest that fully HLTs on the i8254 (FreeBSD's attimer0), because with no vCPU
    /// exit the PIT would never advance and IRQ0 would never fire, leaving the halted vCPU asleep
    /// forever. Linux masks this with the in-kernel LAPIC TSC-deadline timer; FreeBSD's i8254 does not.
    /// Advance the userspace i8254 PIT by the wall-clock elapsed since the last call and, if IRQ0
    /// fired, deliver it as the guest's timer interrupt. Called from BOTH the vCPU run loop (on every
    /// exit) AND a dedicated host tick thread (split-irqchip): the run-loop call alone starves a guest
    /// that fully HLTs on the i8254 (FreeBSD's attimer0), because with no vCPU exit the PIT would never
    /// advance and IRQ0 would never fire. Linux masks this with the in-kernel LAPIC TSC-deadline timer;
    /// a PIC-routed i8254 has no such backstop.
    pub fn advance_pit(&mut self, ctx: &DevCtx) {
        // Userspace i8254 only exists under split-irqchip: with the in-kernel irqchip KVM owns the
        // PIT and intercepts ports 0x40..0x43, so advancing a second userspace PIT would inject a
        // duplicate, unprogrammed 18.2 Hz timer on GSI2 (qemu never does this).
        if !ctx.split_irqchip {
            return;
        }
        let now = std::time::Instant::now();
        let ns = now.duration_since(self.x86_mut().split_last_tick).as_nanos() as u64;
        self.x86_mut().split_last_tick = now;
        if ns == 0 {
            return;
        }
        self.x86_mut().pit_pic.strict = true;
        let ticks = self.x86_mut().pit_pic.advance(ns);
        if crate::envcfg::flag("EHYP_X86_TCG_TRACE") {
            static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
            if N.fetch_add(1, std::sync::atomic::Ordering::Relaxed) % 400 == 0 {
                let (ch0, init, imr, irr, isr, nxt, strict) = self.x86_mut().pit_pic.debug_state();
                eprintln!("[x86-tcg] advance_pit ns={ns} ticks={ticks} ch0={ch0} pic_init={init} imr={imr:#x} irr={irr:#x} isr={isr:#x} next={nxt:?} strict={strict}");
            }
        }
        if ctx.split_irqchip {
            // Userspace 8259 is the only PIC: drain every pending vector (timer IRQ0, keyboard IRQ1,
            // RTC IRQ8, ...) into the in-kernel LAPIC via KVM_SIGNAL_MSI.
            while let Some(vec) = self.x86_mut().pit_pic.pending_vector() {
                if crate::envcfg::flag("EHYP_X86_TCG_TRACE") {
                    eprintln!("[x86-tcg] advance_pit -> signal_msi vec={vec:#x}");
                }
                let _ = ctx.vm.signal_msi(0xFEE0_0000u64, vec as u32);
            }
        }
        let _ = ticks;
    }

    /// Advance the MC146818 periodic-interrupt phase and raise IRQ8 when PIE elapsed a period.
    /// qemu's mc146818 has its own timer independent of the PIT, so this runs in both irqchip
    /// modes (the BDA tick at 0x46C is the guest's INT 8 handler's job, never the VMM's).
    pub fn advance_rtc(&mut self, ctx: &DevCtx) -> bool {
        // Fast path: when PIE is disabled (and no periodic rate is armed), there is nothing to
        // advance. Skips an Instant::now() syscall (vDSO) on EVERY vCPU exit, which is a measurable
        // per-exit tax on serial/device-exit floods.
        if !self.x86_mut().cmos.periodic_enabled() {
            return false;
        }
        let now = std::time::Instant::now();
        let ns = now.duration_since(self.x86_mut().rtc_last_tick).as_nanos() as u64;
        self.x86_mut().rtc_last_tick = now;
        if ns == 0 {
            return false;
        }
        let hpet_legacy = self.x86_mut().hpet_enabled && self.x86_mut().hpet.legacy_mode();
        let fired = self.x86_mut().cmos.advance_periodic(ns) && !hpet_legacy;
        if fired {
            if ctx.split_irqchip {
                self.x86_mut().pit_pic.set_line(8, true);
                while let Some(vec) = self.x86_mut().pit_pic.pending_vector() {
                    let _ = ctx.vm.signal_msi(0xFEE0_0000u64, vec as u32);
                }
            } else {
                // In-kernel IOAPIC owns GSI8; drive it as a short level pulse.
                self.inject_irq(8, true, ctx);
                self.inject_irq(8, false, ctx);
            }
        }
        fired
    }

    /// Advance the HPET comparators and deliver any FSB (MSI) interrupts. Returns true if an
    /// interrupt was delivered. Called from the run loop and the host timer thread so an idle guest
    /// waiting on an HPET comparator is woken.
    pub fn advance_hpet(&mut self, ctx: &DevCtx) -> bool {
        if !self.x86_mut().hpet_enabled {
            return false;
        }
        // Fast path: no comparator interrupt enabled -> nothing can fire, and no busy work needed.
        if !self.x86_mut().hpet.any_interrupt_enabled() {
            return false;
        }
        self.x86_mut().hpet.advance();
        let pend = self.x86_mut().hpet.take_pending_fsb();
        let mut fired = false;
        for (addr, data) in pend {
            let _ = ctx.vm.signal_msi(addr, data as u32);
            fired = true;
        }
        // Legacy-route / GSI-field comparator interrupts (Windows' HPET HAL): timer0 -> IRQ0.
        // Legacy-route HPET timer0 is IRQ0 -> IOAPIC pin 2, which in kernel-irqchip mode is
        // routed as GSI 0 (GSI 2 is the unrouted PIC cascade pin). Map it like the PIT tick.
        let gsis = self.x86_mut().hpet.take_pending_gsi();
        for gsi in gsis {
            let g = if !ctx.split_irqchip && gsi == 2 { 0 } else { gsi };
            self.inject_irq(g, true, ctx);
            self.inject_irq(g, false, ctx);
            fired = true;
        }
        fired
    }

    /// Reset the device model to power-on state after a guest-requested system reset (0xCF9), so
    /// the post-reboot boot starts clean like qemu's machine reset (stale virtio queue indices and
    /// pending interrupts otherwise make the second boot hang).
    pub(crate) fn reset_devices(&mut self) {
        if let Some(br) = self.pci.as_mut() {
            for slot in br.slots.iter_mut() {
                slot.dev_obj.reset();
            }
        }
        self.pci_intx_level.iter_mut().for_each(|b| *b = false);
        if let Some(br) = self.pci.as_mut() {
            br.pirq_level = [false; crate::pirq::MAX_PIRQS];
            br.pic_irq_level = [false; 16];
        }
        if let Some(x) = self.x86.as_mut() {
            x.pit_pic = pit_pic::PitPic::new();
            x.ioapic0 = ioapic::IoApic2::new();
            x.ioapic2 = ioapic::IoApic2::new();
            x.i8042 = i8042::I8042::new();
        }
        self.virtio_msi_latch.iter_mut().for_each(|b| *b = false);
        self.level_asserted.iter_mut().for_each(|b| *b = false);
        tracing::info!("device reset: PCI devices + PIT + IOAPIC + i8042 reset to power-on state");
    }

    /// Drive the 8259 PIC ISA IRQ line `irq` to `high` (already OR-ed over every PIRQ mapped to it by
    /// `PIRQx_ROUT`). qemu's ich9_lpc_update_pic/piix_set_irq_pic; in kernel-irqchip mode the KVM
    /// GSI route `(i, PIC_MASTER/SLAVE, i)` puts the level on the PIC as well as the IOAPIC (GSI 2 is
    /// the unrouted cascade pin and is skipped). Under split-irqchip the userspace PIC owns it.
    fn drive_pic_isa_irq(&mut self, irq: u8, high: bool, ctx: &DevCtx) {
        if self.x86.is_none() {
            return;
        }
        if ctx.split_irqchip {
            self.x86_mut().pit_pic.set_line(irq, high);
            while let Some(vec) = self.x86_mut().pit_pic.pending_vector() {
                let _ = ctx.vm.signal_msi(0xFEE0_0000u64, vec as u32);
            }
        } else if irq != 2 {
            let _ = ctx.vm.set_irq_line(irq as u32, high);
        }
        if high {
            ctx.ctl.kick_bsp();
        }
    }

    pub(crate) fn drive_irq_lines(&mut self, ctx: &DevCtx) {
        // If the guest performed a system reset (0xCF9), reset the device model to power-on state
        // (virtio queues/ISR/MSI, PIT, IOAPIC, i8042) exactly once so the post-reboot boot is clean.
        if ctx.ctl.device_reset_pending.swap(false, std::sync::atomic::Ordering::SeqCst) {
            self.reset_devices();
            self.unregister_vhost_ioevents(ctx);
            self.clear_direct_irqs(ctx);
        }
        // Keep vhost-user direct-irqfd routes in sync with the guest's MSI-X table (cheap: only
        // does work when a generation/target changed or a queue became ready).
        self.sync_vhost_direct_irqs(ctx);
        // ramfb (arm UEFI): QemuRamfbDxe publishes its RAMFB_CONFIG through the writable fw_cfg
        // file `etc/ramfb`; mirror that guest framebuffer into the shared display buffer.
        if let Some((name, data)) = ctx.vm.arm_fwcfg_take_write() {
            if name == "etc/ramfb" && data.len() >= 28 {
                let be32 = |o: usize| u32::from_be_bytes([data[o], data[o+1], data[o+2], data[o+3]]);
                let addr = u64::from_be_bytes([data[0], data[1], data[2], data[3], data[4], data[5], data[6], data[7]]);
                let w = be32(16);
                let h = be32(20);
                let stride = be32(24);
                if addr != 0 && w > 0 && h > 0 && w <= 4096 && h <= 4096 && stride >= w * 4 {
                    self.arm_ramfb = Some((addr, w, h, stride, std::time::Instant::now() - std::time::Duration::from_millis(500)));
                }
            }
        }
        if let (Some((addr, w, h, stride, last)), Some(fb)) = (self.arm_ramfb, self.display_fb.clone()) {
            if last.elapsed() >= std::time::Duration::from_millis(150) {
                let ww = w as usize;
                let hh = h as usize;
                let st = stride as usize;
                let mut pixels = vec![0u8; ww * hh * 4];
                for y in 0..hh {
                    let _ = vm_memory::Bytes::read_slice(
                        &*ctx.memory,
                        &mut pixels[y * ww * 4..(y + 1) * ww * 4],
                        vm_memory::GuestAddress(addr + (y * st) as u64),
                    );
                }
                for px in pixels.chunks_exact_mut(4) {
                    px[3] = 0xff;
                }
                let mut f = fb.lock().unwrap_or_else(|e| e.into_inner());
                if f.pixels != pixels || f.width != w || f.height != h {
                    f.publish(&pixels, w, h);
                    if let Some(path) = crate::envcfg::get("EHYP_RAMFB_DUMP") {
                        // Write a binary PPM (P6) for offline inspection.
                        let mut out = Vec::with_capacity(pixels.len() / 4 * 3 + 32);
                        out.extend_from_slice(format!("P6\n{} {}\n255\n", w, h).as_bytes());
                        for px in pixels.chunks_exact(4) {
                            out.push(px[2]); out.push(px[1]); out.push(px[0]);
                        }
                        let _ = std::fs::write(&path, &out);
                    }
                }
                drop(f);
                self.arm_ramfb = Some((addr, w, h, stride, std::time::Instant::now()));
            }
        }
        // Pump typed serial input into the UART RX FIFO every loop (not only when the guest happens to
        // read the UART). A getty blocked in read() waits for the RX-data-available interrupt; if we
        // only fed bytes on a guest read, the guest would be asleep and never read -> deadlock, so
        // typing into a serial console login never worked. Draining here raises LSR.DR + the IRQ so a
        // parked vCPU wakes, reads the byte, and the console receives keystrokes.
        // Optional scripted serial key: EHYP_SERIAL_KEY=<hex bytes> injected once, EHYP_SERIAL_KEY_MS
        // milliseconds after the first drive_irq_lines call (default 3000). Used to answer firmware
        // "Press any key to boot from CD or DVD" prompts (AAVMF) on the serial console.
        {
            use std::sync::OnceLock;
            static T0: OnceLock<std::time::Instant> = OnceLock::new();
            static SENT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
            let t0 = *T0.get_or_init(std::time::Instant::now);
            if let Some(hex) = crate::envcfg::get("EHYP_SERIAL_KEY") {
                let ms: u64 = crate::envcfg::get("EHYP_SERIAL_KEY_MS")
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(3000);
                let every: u64 = crate::envcfg::get("EHYP_SERIAL_KEY_EVERY_MS")
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(0);
                let until: u64 = crate::envcfg::get("EHYP_SERIAL_KEY_UNTIL_MS")
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(ms + 1);
                static LAST: std::sync::Mutex<Option<std::time::Instant>> = std::sync::Mutex::new(None);
                let el = t0.elapsed().as_millis() as u64;
                let due = if every == 0 {
                    !SENT.load(std::sync::atomic::Ordering::Relaxed) && el >= ms
                } else {
                    el >= ms && el <= until && LAST.lock().map(|l| l.map(|t| t.elapsed().as_millis() as u64 >= every).unwrap_or(true)).unwrap_or(true)
                };
                if due {
                    let bytes: Vec<u8> = (0..hex.len() / 2)
                        .filter_map(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok())
                        .collect();
                    if !bytes.is_empty() {
                        self.serial_rx.lock().unwrap_or_else(|e| e.into_inner()).extend(bytes);
                        self.serial_rx_pending.store(true, std::sync::atomic::Ordering::Release);
                    }
                    SENT.store(true, std::sync::atomic::Ordering::Relaxed);
                    *LAST.lock().unwrap_or_else(|e| e.into_inner()) = Some(std::time::Instant::now());
                }
            }
        }
        if self.serial_rx_pending.swap(false, std::sync::atomic::Ordering::AcqRel) {
            let incoming: Vec<u8> = {
                let mut q = self.serial_rx.lock().unwrap_or_else(|e| e.into_inner());
                q.drain(..).collect()
            };
            if !incoming.is_empty() {
                if let Some(x) = self.x86.as_mut() {
                    x.uart.enqueue_input(&incoming);
                } else if let Some(u) = self.arm_uart.as_mut() {
                    u.enqueue_input(&incoming);
                }
            }
        }
        // ASYNC virtio-blk: reap any io_uring completions that finished since the last loop, post their
        // used entries, and submit any requests the guest queued while we were in KVM_RUN. This is what
        // lets queue depth form; doing it before KVM_RUN means a completed read raises its IRQ and
        // wakes the guest on the very next entry. Cheap and non-blocking when nothing is pending.
        for (_, d) in self.virtio.iter_mut() {
            if d.wants_poll() {
                d.poll(&ctx.memory);
            }
        }
        // Advance the userspace i8254 PIT by the wall-clock elapsed since the last call, so its
        // counters actually decrement and IRQ0 fires. NetBSD's `delay()` polls the PIT counter; if
        // the counter never decreases (because we never advanced it), delay() spins forever writing
        // to the PIT control port (0x43) — the observed NetBSD freeze. Linux/FreeBSD use TSC/LAPIC
        // for delay and are unaffected. Under split there is no in-kernel PIT, so this userspace
        // model is the only source of IRQ0.
        if self.x86.is_some() {
            self.advance_pit(ctx);
            self.advance_rtc(ctx);
            self.advance_hpet(ctx);
        }
        // TPM 2.0 TIS interrupt: on GSI 8 (in-kernel IOAPIC0, both ACPI-on and acpi=off).
        #[cfg(all(feature = "dev-tpm", target_os = "linux"))]
        if let Some(t) = self.tpm.as_mut() {
            if std::mem::take(&mut t.deassert) {
                self.inject_irq(TPM_TIS_GSI, false, ctx);
            } else if t.irq_pending {
                self.inject_irq(TPM_TIS_GSI, true, ctx);
            }
        }
        // Service a pending balloon request and publish `actual` for the daemon status query.
        // The mutexes are only touched when the control API set the atomic pending flag: every
        // vCPU exit would otherwise pay two uncontended-but-cached-bouncing mutex lock/unlocks.
        if ctx.ctl.balloon_req_pending.load(std::sync::atomic::Ordering::Acquire)
            && ctx.ctl.balloon_req_pending.swap(false, std::sync::atomic::Ordering::AcqRel)
        {
            if let Some(pages) = ctx.ctl.balloon_req.lock().unwrap_or_else(|e| e.into_inner()).take() {
                self.request_balloon(pages);
            }
        }
        if ctx.ctl.balloon_hint_pending.swap(false, std::sync::atomic::Ordering::AcqRel) {
            self.request_free_page_hint();
        }
        // Service a pending virtio-mem requested-size change and publish status for the daemon.
        // Only locks when the control API set the pending flag (zero per-exit cost otherwise).
        if ctx.ctl.mem_req_pending.load(std::sync::atomic::Ordering::Acquire)
            && ctx.ctl.mem_req_pending.swap(false, std::sync::atomic::Ordering::AcqRel)
        {
            if let Some(size) = ctx.ctl.mem_req.lock().unwrap_or_else(|e| e.into_inner()).take() {
                self.request_mem_size(size);
            }
        }
        if let Some(st) = self.mem_status() {
            *ctx.ctl.mem_status.lock().unwrap_or_else(|e| e.into_inner()) = Some(st);
        }
        // Only publish `actual` when a balloon exists (skips a per-exit atomic RMW on every VM
        // that has no balloon device), and only on the loops where it can have changed.
        if self.virtio.iter().any(|(_, d)| d.device_id() == 5) {
            ctx.ctl
                .balloon_actual
                .store(self.balloon_actual(), std::sync::atomic::Ordering::SeqCst);
        }
        // Service a pending hotplug request (the daemon can't touch `&mut MicroVm`; the run loop can).
        if ctx.ctl.hotplug_req_pending.load(std::sync::atomic::Ordering::Acquire)
            && ctx.ctl.hotplug_req_pending.swap(false, std::sync::atomic::Ordering::AcqRel)
        {
        if let Some(path) = ctx.ctl.hotplug_req.lock().unwrap_or_else(|e| e.into_inner()).take() {
            let wd = ctx
                .serial_path_for_tick
                .clone()
                .and_then(|p| {
                    std::path::Path::new(&p)
                        .parent()
                        .map(|d| d.to_string_lossy().into_owned())
                })
                .unwrap_or_else(|| "/tmp".into());
            if path.is_empty() {
                self.hotunplug_disk(ctx);
            } else if let Err(e) = self.hotplug_disk(ctx, &path, &wd) {
                tracing::warn!(err = %e, "hotplug failed");
            }
        }
        }
        // Pump frames the TAP reader thread received into the guest RX queue. This must run before the
        // net IRQ delivery below so a freshly-queued frame asserts the line in the same pass. When
        // there is no tap backend this is a cheap no-op.
        for (_, d) in self.virtio.iter_mut() {
            if d.wants_pump_rx() {
                d.pump_rx(&ctx.memory);
            }
        }
        // Pump the PCI virtio-net's slirp TCP forwarder (pc machine): deliver host->guest data even
        // when the guest is idle, so the reverse agent's replies reach it.
        // Fast path (q35 blk/seed/serial floods): only devices that declare a background poll
        // need the DMA view built for them. A q35 machine with just virtio-blk + NVMe was building
        // an IommuView/DMA context and dispatching 3 virtual polls per slot per exit.
        if let Some(br) = self.pci.as_mut() {
            let mem = ctx.memory.clone();
            for si in 0..br.slots.len() {
                if !br.slots[si].dev_obj.wants_pci_poll() {
                    continue;
                }
                let view = Self::pci_slot_dma_view(br, si, &mem);
                let net = br.slots[si].dev_obj.poll_net_dma(&view);
                let hid = br.slots[si].dev_obj.poll_hid_dma(&view);
                let blk = br.slots[si].dev_obj.poll_pci_dma(&view);
                let _ = (net, hid, blk);
                // frame queued / TRB completed: the PCI MSI/INTx path raises the IRQ via drain_pci_msi.
            }
        }
        // Drain VNC input events into the virtio-input devices and deliver them to the guest.
        // Skip the whole block (including the per-device flush_input pass) when the queue is empty:
        // input events are rare compared to serial/rng exits.
        {
            let evs: Vec<crate::input::InputEvent> = {
                let mut q = self.input_events.lock().unwrap_or_else(|e| e.into_inner());
                if q.is_empty() {
                    Vec::new()
                } else {
                    q.drain(..).collect()
                }
            };
            let have_input = !evs.is_empty();
            for ev in evs {
                let _ = &ev;
                // The xHCI USB HID controller is the only keyboard/pointer path (no PS/2 injection).
                #[cfg(feature = "dev-virtio-input")]
                for (_, d) in self.virtio.iter_mut() {
                    d.push_input(ev.clone());
                }
            }
            #[cfg(feature = "dev-virtio-input")]
            if have_input {
                for (_, d) in self.virtio.iter_mut() {
                    d.flush_input(&ctx.memory);
                }
            }
            #[cfg(not(feature = "dev-virtio-input"))]
            let _ = have_input;
        }
        // COM1 serial IRQ (GSI4): level line driven by the UART model's irq flag; lowered when the
        // guest reads IIR. inject_irq is idempotent on a steady level.
        if let Some(x) = self.x86.as_ref() {
            let want = x.uart_irq.load(std::sync::atomic::Ordering::Relaxed);
            self.inject_irq(4, want, ctx);
        }
        // AArch64 PL011 serial IRQ (GIC SPI 1): drive its GIC line when the UART's masked interrupt
        // status changes. `set_arm_irq_line` maps SPI n -> GIC line 32+n.
        if let Some(u) = self.arm_uart.as_ref() {
            let want = u.irq_level();
            if want != self.arm_uart_irq_latched {
                self.arm_uart_irq_latched = want;
                let _ = ctx.vm.set_arm_irq_line(0, crate::hv::ARM_IRQ_TYPE_SPI, u.irq, want);
            }
        }

        // (The userspace i8254 PIT / i8259 PIC tick is serviced in the run loop, not here, so it can
        // inject a real IRQ0 via signal_msi and wake an idle vCPU — see the PIT block before vcpu.run().)

        // = VIRTIO-mmio IRQ DELIVERY (ONE path for all three layouts) ===================
        // Every virtio-mmio device signals its completion through the single `inject_irq` primitive,
        // which picks the transport (IOAPIC2 MSI for GSI>=24, IOAPIC0 MSI under split, else
        // KVM_IRQ_LINE) and edge-latches MSI lines. The old code had a separate hand-written block for
        // each layout, which is exactly how a completion path went missing under split before.
        // = VIRTIO-mmio IRQ DELIVERY (ONE path for every device and every layout) =========
        // Each device reports its completion edge (pending, deassert) and any async-worker IRQ; convert
        // its base to a slot -> GSI (virtio_irq_base + slot) and inject via the single primitive.
        let vbase = ctx.virtio_irq_base;
        let mmio_base = crate::VIRTIO_MMIO_BASE;
        // On the arm `virt` machine the transports sit at 0x0a00_0000 + slot*0x200 and the GIC id
        // is 48 + slot (== vbase + slot with vbase = 48). Compute the slot from the arm window
        // when the transport is not in the x86 microvm window, so both machines share this path.
        let arm_irq0 = 48u32;
        let slot0 = |_base: u64| 0u32;
        let _ = slot0;
        let slot_of = |base: u64| {
            if self.x86.is_some() && base >= crate::VIRTIO_MMIO_BASE {
                ((base.wrapping_sub(mmio_base)) / crate::virtio_dev::VIRTIO_MMIO_WINDOW) as u32
            } else {
                // arm virt window: 0x0a00_0000, gic id 48 + slot (encoded directly as vbase+slot)
                ((base.wrapping_sub(crate::arch::aarch64::boot::VIRT_VIRTIO_MMIO))
                    / crate::virtio_dev::VIRTIO_MMIO_WINDOW) as u32
            }
        };
        let _ = arm_irq0;
        // No per-exit heap allocation: collect into a stack array (bounded by the device count)
        // instead of a fresh Vec every exit. With <=16 virtio-mmio devices this is fully inline;
        // the rare overflow falls back to applying immediately.
        let mut edges = [(0u32, false, false); 24];
        let mut nedges = 0usize;
        let mut spill: Vec<(u32, bool, bool)> = Vec::new();
        let is_x86 = self.x86.is_some();
        for (slot, (base, d)) in self.virtio.iter_mut().enumerate() {
            let gsi = if is_x86 { vbase + slot_of(*base) } else { vbase + slot as u32 };
            if d.take_worker_irq() {
                if nedges < edges.len() {
                    edges[nedges] = (gsi, true, false);
                    nedges += 1;
                } else {
                    spill.push((gsi, true, false));
                }
            }
            let (pending, deassert) = d.irq_state();
            if pending || deassert {
                if nedges < edges.len() {
                    edges[nedges] = (gsi, pending, deassert);
                    nedges += 1;
                } else {
                    spill.push((gsi, pending, deassert));
                }
            }
        }
        for &(gsi, pending, deassert) in edges[..nedges].iter().chain(spill.iter()) {
            if deassert {
                self.inject_irq(gsi, false, ctx);
            } else if pending {
                self.inject_irq(gsi, true, ctx);
            }
        }

        // ---- AArch64 virt PCI INTx delivery: each device's static gsi() is a GIC SPI --------
        if self.x86.is_none() {
            let mut edges: Vec<(u32, bool, bool)> = Vec::new();
            if let Some(br) = self.pci.as_mut() {
                for slot in br.slots.iter_mut() {
                    let (assert, deassert) = slot.dev_obj.irq_actions();
                    if !assert && !deassert {
                        continue;
                    }
                    if let Some(gsi) = slot.dev_obj.gsi() {
                        edges.push((gsi, assert, deassert));
                    }
                }
            }
            for &(gsi, assert, deassert) in &edges {
                if deassert {
                    self.inject_irq(gsi, false, ctx);
                } else if assert {
                    self.inject_irq(gsi, true, ctx);
                }
            }
        }
        // PCI INTx/PIRQ delivery (x86 machines only; runtime test so an aarch64 host running an
        // x86 guest under TCG takes this path too).
        if self.x86.is_some() && self.arm_uart.is_none() {
        // ---- PCI INTx delivery -------------------------------------------------------
        // Two models, one dispatch:
        //   * PIRQ (pc machines): each device's INTx pin swizzles onto a south-bridge PIRQ line
        //     (ICH9: PIRQ E-H for slots 0..24, PIRQ A-D for 25..31; PIIX3: A-D). Slots sharing a
        //     wire OR their levels. The line drives the APIC as fixed GSI 16+pirq (all modes) AND,
        //     when the south-bridge PIRQx_ROUT byte enables it (bit7=0), the 8259 PIC as its ISA
        //     IRQ. This is qemu's ich9_lpc_set_irq / piix_set_pci_irq.
        //   * no PIRQ scheme (microvm/tests): keep the device's static gsi().
        let scheme = self.pci.as_ref().and_then(|br| br.pirq_scheme);
        if scheme.is_some() {
            let nslots = self.pci.as_ref().map(|br| br.slots.len()).unwrap_or(0);
            if self.pci_intx_level.len() != nslots {
                self.pci_intx_level.resize(nslots, false);
            }
            let mut new_pirq = [false; crate::pirq::MAX_PIRQS];
            if let Some(br) = self.pci.as_mut() {
                for (si, slot) in br.slots.iter_mut().enumerate() {
                    // Let the device update its ack/deassert state (ISR reads, NVMe INTMC, ...).
                    let _ = slot.dev_obj.irq_actions();
                    let pin = slot.dev_obj.interrupt_pin();
                    // Gate on the pin (device INTx wiring) only; `intx_level()` already accounts
                    // for the IRQ policy, MSI/MSI-X state and the line's level.
                    let lvl = pin != 0 && slot.dev_obj.intx_level();
                    self.pci_intx_level[si] = lvl;
                    if lvl {
                        let pri = crate::pirq::pirq_for(scheme.unwrap(), slot.dev, pin - 1);
                        new_pirq[pri as usize] = true;
                    }
                }
            }
            // Remember the previous bus levels so we only touch the interrupt controller on a real
            // edge or the first time a line is seen high (an idle machine stays quiet).
            let old_pirq = self.pci.as_ref().map(|br| br.pirq_level).unwrap_or([false; crate::pirq::MAX_PIRQS]);
            let old_pic = self.pci.as_ref().map(|br| br.pic_irq_level).unwrap_or([false; 16]);
            // Per-ISA-IRQ level is the OR of every PIRQ mapped to it (qemu ich9_lpc_update_pic).
            let mut new_pic = [false; 16];
            if let Some(regs) = self.pci.as_ref().and_then(|br| br.pirq_regs()) {
                for pri in 0..crate::pirq::MAX_PIRQS {
                    if let Some(irq) = regs.pic_irq(pri) {
                        if (irq as usize) < 16 && new_pirq[pri] {
                            new_pic[irq as usize] = true;
                        }
                    }
                }
            }
            if let Some(br) = self.pci.as_mut() {
                br.pirq_level = new_pirq;
                br.pic_irq_level = new_pic;
            }
            // ICH9 (q35): every PIRQ always reaches the IOAPIC as fixed GSI 16+pirq, independent
            // of the PIC route byte; the PIC gets it only when PIRQx_ROUT bit7 = 0. PIIX3/PIIX4
            // (i440fx) has no APIC 16+pirq wiring (qemu piix_set_pci_irq only drives the 8259
            // line, which the IOAPIC sees identity-mapped via the MADT ISA overrides), so the
            // PIC/ISA IRQ is the only route there.
            if scheme == Some(crate::pirq::Scheme::Ich9) {
                for pri in 0..crate::pirq::MAX_PIRQS {
                    let high = new_pirq[pri];
                    if high == old_pirq[pri] {
                        // Lines are level-triggered; no transition means nothing new to deliver.
                        continue;
                    }
                    let apic_gsi = crate::pirq::PirqRegs::apic_gsi(pri);
                    self.inject_irq(apic_gsi, high, ctx);
                }
            }
            for irq in 0..16usize {
                if new_pic[irq] != old_pic[irq] {
                    self.drive_pic_isa_irq(irq as u8, new_pic[irq], ctx);
                }
            }
        } else {
            let mut pci_irqs = [(0u32, false, false); 16];
            let mut np = 0usize;
            let mut pci_spill: Vec<(u32, bool, bool)> = Vec::new();
            if let Some(br) = self.pci.as_mut() {
                for slot in br.slots.iter_mut() {
                    let (assert, deassert) = slot.dev_obj.irq_actions();
                    if !assert && !deassert {
                        continue;
                    }
                    // A device with no INTx line (MSI-X-only, or INTx fallback disabled) must
                    // not have its line-driven state mapped onto a default GSI.
                    let Some(gsi) = slot.dev_obj.gsi() else { continue };
                    if np < pci_irqs.len() {
                        pci_irqs[np] = (gsi, assert, deassert);
                        np += 1;
                    } else {
                        pci_spill.push((gsi, assert, deassert));
                    }
                }
            }
            for &(gsi, assert, deassert) in pci_irqs[..np].iter().chain(pci_spill.iter()) {
                if deassert {
                    self.inject_irq(gsi, false, ctx);
                } else if assert {
                    self.inject_irq(gsi, true, ctx);
                }
            }
        }
        // Deliver any MSI-X a PCI device raised DURING THIS LOOP (not from a BAR-write exit). The
        // per-loop `poll_net` flushes a DHCP OFFER / forwarder reply and raises the RX queue's MSI-X
        // vector while the guest may be parked in HLT with no BAR write in flight; without draining
        // here that MSI sat in pending_msi until the guest's NEXT MMIO exit, so an idle guest never
        // saw its RX completion (OpenBSD's dhcpleased ignored ~7/8 OFFERs and re-DISCOVERed).
        }
        self.drain_pci_msi(ctx);
    }
}
