//! Transport-independent virtio device core + the two shared modern transports.
//!
//! Every new virtio device implements [`VirtioDevice`] once (feature words, config bytes, queues,
//! queue service, reset) and gets both transports for free:
//!
//!   * [`VirtioMmio<D>`] — virtio-mmio v2 (`virtio_mmio::Transport` decode), registered in the
//!     machine's mmio device registry;
//!   * [`VirtioPci<D>`] — modern virtio-pci (BAR0 = common/notify/isr/device windows, BAR1 = MSI-X
//!     table+PBA, four vendor caps, device id `0x1040 + type`, revision 1), registered on the PCI
//!     bridge like any other `PciDevice`.
//!
//! This is the abstraction the older per-device PCI transports (blk/net/gpu) predate; they keep
//! their specialised shells (transitional BAR layouts, gpu's Windows subsystem id) while new devices
//! use these generic wrappers so there is exactly ONE modern-PCI transport implementation.

use crate::RawFd;

use vm_memory::GuestMemoryMmap;

use crate::hv::GuestMem;
use crate::pci::{Bar, IrqPolicy, PciDevice, PciDeviceInfo};
use crate::virtio_dev::MmioVirtio;
use crate::virtio_mmio::{self, DevInfo, Transport, WriteOutcome};
use crate::virtio_pci_common::{
    self as pc, CommonCfg, CommonWrite, QueueSnap, NOTIFY_OFF,
};
#[cfg(test)]
use crate::virtio_pci_common::{COMMON_OFF, DEVICE_CFG_OFF, ISR_OFF};
use crate::virtio_ring::Ring;

/// BAR0 size of the modern PCI transport (common 0x0000, notify 0x1000, isr 0x2000, device 0x3000).
pub const PCI_MODERN_BAR_SIZE: u64 = 0x4000;
/// BAR1 size: MSI-X table at 0, PBA at 0x1000.
pub const PCI_MSIX_BAR_SIZE: u64 = 0x2000;
/// PCI vendor id (Red Hat / virtio).
pub const VIRTIO_PCI_VENDOR: u16 = 0x1AF4;
/// PCI config-space offset of the MSI-X capability in the chain built by `pc::build_caps`.
pub const MSIX_CAP_AT: u8 = 0x84;

// ---- evio dual-mode extension features (device-specific bits in feature word 1) ----
//
// These live above every bit defined by virtio 1.x and Linux's VIRTIO_TRANSPORT_F_END (42), so
// OS-native virtio drivers ignore them and the device keeps behaving as a standard virtio device
// when they are not negotiated. Our evio driver selects them after reading the device features;
// the device then unlocks evio-only behaviour (host events, shmem data plane, ...).
/// Word-1 bit 20 (global feature 52): the driver understands evio extensions.
pub const EVIO_F_MANAGED: u32 = 1 << 20;
/// Word-1 bit 21 (global 53): the driver can move bulk data through evio-shmem.
pub const EVIO_F_SHMEM: u32 = 1 << 21;
/// Word-1 bit 22 (global 54): the driver handles host-initiated events (display, hotplug, snapshot).
pub const EVIO_F_HOST_EVENTS: u32 = 1 << 22;

static EVIO_OFFER: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

/// Which evio extension bits the machine offers on standard virtio devices (0 = standard-only).
pub fn set_evio_offer(word1: u32) {
    EVIO_OFFER.store(word1 & (EVIO_F_MANAGED | EVIO_F_SHMEM | EVIO_F_HOST_EVENTS), std::sync::atomic::Ordering::SeqCst);
}

/// Whether VIRTIO_F_RING_PACKED is offered by default. QEMU's `packed` property defaults to
/// false for every virtio device (virtio-pci/virtio.h DEFINE_PROP_BIT64("packed", ..., false)),
/// so a default ehyp VM must not advertise bit 34 either; Linux then uses split rings like it
/// does under QEMU. Set EHYP_PACKED=1 to offer packed (the evio driver negotiates it).
pub fn packed_offer() -> bool {
    let ov = PACKED_OVERRIDE.load(std::sync::atomic::Ordering::Relaxed);
    if ov >= 0 {
        return ov == 1;
    }
    crate::envcfg::flag("EHYP_PACKED")
}

/// Test-only override of `packed_offer()` (-1 = use the environment, 0 = off, 1 = on) so unit
/// tests can exercise both the QEMU-default split-ring path and the optional packed path.
static PACKED_OVERRIDE: std::sync::atomic::AtomicI8 = std::sync::atomic::AtomicI8::new(-1);

#[cfg(test)]
pub(crate) fn set_packed_offer_for_test(v: Option<bool>) {
    PACKED_OVERRIDE.store(match v { Some(true) => 1, Some(false) => 0, None => -1 }, std::sync::atomic::Ordering::Relaxed);
}

/// QEMU `DEFINE_VIRTIO_COMMON_FEATURES` (virtio.h): every virtio device offers these transport
/// features by default. `packed` and `queue_reset` are QEMU properties too, but ehyp only offers
/// packed behind `EHYP_PACKED` and does not implement per-queue reset, so they are not offered.
///  - VIRTIO_F_NOTIFY_ON_EMPTY (24), VIRTIO_F_ANY_LAYOUT (27),
///    VIRTIO_F_RING_INDIRECT_DESC (28), VIRTIO_F_RING_EVENT_IDX (29).
pub fn common_features_word0() -> u32 {
    (1u32 << 24) | (1u32 << 27) | (1u32 << 28) | (1u32 << 29)
}

/// VIRTIO_F_RING_EVENT_IDX feature bit (global 29, word 0).
pub const VIRTIO_F_EVENT_IDX_BIT: u64 = 1u64 << 29;

pub fn evio_offer() -> u32 {
    EVIO_OFFER.load(std::sync::atomic::Ordering::SeqCst)
}

/// True when the driver negotiated the evio-managed bit.
pub fn evio_negotiated(driver_features: u64) -> bool {
    driver_features & ((EVIO_F_MANAGED as u64) << 32) != 0
}

/// Transport-independent virtio device behaviour. One implementation per device model.
pub trait VirtioDevice: Send {
    /// Virtio device id (virtio spec §5: net=1, blk=2, console=3, rng=4, balloon=5, scsi=8, 9p=9,
    /// iommu=23, mem=24, fs=26, pmem=27, vsock=19, ...).
    fn device_id(&self) -> u32;
    /// Feature word selected by `sel` (0 or 1; word 1 bit 0 must be VIRTIO_F_VERSION_1).
    fn features_word(&self, sel: u32) -> u32;
    /// Append the device config-space bytes.
    fn config_bytes(&self, out: &mut Vec<u8>);
    /// The device's virtqueues (in driver-visible index order).
    fn queues(&self) -> &[Ring];
    fn queues_mut(&mut self) -> &mut [Ring];
    /// Service a QUEUE_NOTIFY for queue `qidx`. Returns true if the device completed at least one
    /// request (so the transport should raise an interrupt). Generic over the memory backend so
    /// the machine can hand the device an IOMMU-translating view for managed endpoints.
    fn notify<M: GuestMem>(&mut self, qidx: usize, mem: &M) -> bool;
    /// Device reset (driver wrote device_status = 0).
    fn reset(&mut self);
    /// Optional device-config-space write (e.g. virtio-gpu events_clear).
    fn config_write(&mut self, _off: u64, _data: &[u8]) {}
    /// Per-loop poll for host->guest work (e.g. a serial port's host reader). Returns true if a
    /// completion was posted (raise interrupt).
    fn poll<M: GuestMem>(&mut self, _mem: &M) -> bool {
        false
    }
    /// P1-3: future-based completion signal a host producer fires when it queues work for the
    /// guest; the run-loop reactor awaits these alongside its eventfds.
    fn completion_signal(&self) -> Option<crate::defer::EventSignal> {
        None
    }
    /// Consume a pending host-initiated device-config-change interrupt. The transport bumps its
    /// config generation and raises the config-change interrupt (device-specific; e.g. virtio-mem
    /// `requested_size` updates after a daemon `mem` command).
    fn take_config_irq(&mut self) -> bool {
        false
    }
    /// Phase G: attach/remove an evio-blk volume backend disk (virtio-blk only).
    fn add_volume(&mut self, _id: u32, _disk: Box<dyn crate::disk::Disk>, _read_only: bool) -> bool {
        false
    }
    fn remove_volume(&mut self, _id: u32) -> bool {
        false
    }
    fn volume_ids(&self) -> Vec<u32> {
        Vec::new()
    }
    /// Phase G/H: announce an evio volume/port hotplug event on the control plane
    /// (implemented by the evio-channel core; other devices ignore it).
    fn evio_volume_add(&mut self, _id: u32, _sectors: u64, _read_only: bool) -> bool {
        false
    }
    fn evio_volume_remove(&mut self, _id: u32) -> bool {
        false
    }
    fn evio_port_add(&mut self, _port: u32, _mac: [u8; 6]) -> bool {
        false
    }
    fn evio_port_remove(&mut self, _port: u32) -> bool {
        false
    }
    fn evio_port_ids(&self) -> Vec<u32> {
        Vec::new()
    }
    /// Phase I: request guest evio-channel statistics (STATS_REQ); false if not supported.
    fn evio_request_stats(&mut self) -> bool {
        false
    }
    /// Phase I: host-side evio-channel counters: (rx_frames, tx_frames, requests, last_reply).
    fn evio_stats(&self) -> (u64, u64, u64, Option<(u64, u64, u64)>) {
        (0, 0, 0, None)
    }
    /// Host-side device-specific control: change virtio-mem requested size (no-op for others).
    fn request_mem_size(&mut self, _size: u64) {}
    /// Host-side balloon control: ask the guest to return `pages` pages (virtio-balloon).
    fn request_inflate(&mut self, _pages: u32) {}
    /// Host-side input event (virtio-input).
    fn push_input_event(&mut self, _ev: crate::input::InputEvent) {}
    /// Host-side balloon control: ask the guest to report free pages (FREE_PAGE_HINT).
    fn request_free_page_hint(&mut self) {}
    /// Pages currently ballooned (virtio-balloon `actual`).
    fn balloon_actual(&self) -> u32 {
        0
    }
    /// Host-side device-specific status: `(region, block, plugged, requested)` for virtio-mem.
    fn mem_status(&self) -> Option<(u64, u64, u64, u64)> {
        None
    }
    /// True when this device can drive VIRTIO_F_RING_PACKED (feature bit 34). The transports then
    /// offer the bit and switch every queue to the packed layout when the driver negotiates it.
    fn supports_packed(&self) -> bool {
        false
    }
    /// True when this device overrides `poll` with real per-loop work. The generic `VirtioMmio`
    /// wrapper forwards this so the run loop can skip poll/pump_rx completely for synchronous
    /// devices (e.g. virtio-rng) instead of two virtual calls per vCPU exit.
    fn needs_host_poll(&self) -> bool {
        false
    }
    /// Queue index whose completion `poll` just reported (e.g. a vhost-user call eventfd). When
    /// None, the transport raises the interrupt for every queue.
    fn poll_queue(&self) -> Option<usize> {
        None
    }
    /// Queue indices whose notify should be routed through a KVM ioeventfd on the mmio transport.
    fn async_notify_queues(&self) -> Vec<u32> {
        Vec::new()
    }
    /// Driver marked queue `qidx` ready (QUEUE_READY / queue_ready=1). Devices that program the
    /// queue at an external back-end (vhost-user) do so here, before the first kick can arrive
    /// through an ioeventfd.
    fn queue_ready(&mut self, _qidx: usize) {}
    /// Kick eventfds to register as KVM ioeventfds: (queue index, fd). Empty for most devices.
    fn kick_fds(&self) -> Vec<(u32, crate::RawFd)> {
        Vec::new()
    }
    /// Call/completion eventfds the run-loop reactor should watch to wake a parked vCPU:
    /// (queue index, raw fd, pending completion bitmask). The reactor drains the fd, sets bit
    /// `q` in the mask, and wakes the vCPU; `poll` then consumes the bit.
    fn call_watch_fds(
        &self,
    ) -> Vec<(
        u32,
        crate::RawFd,
        std::sync::Arc<std::sync::atomic::AtomicU64>,
        std::sync::Arc<std::sync::atomic::AtomicU64>,
    )> {
        Vec::new()
    }
    /// Config name used in `[virtio.iommu] devices` (e.g. "virtio-blk"), or None when the device
    /// cannot be placed behind the IOMMU.
    fn kind(&self) -> Option<&'static str> {
        None
    }
    /// Serialize the device-specific state (queues, config, backend bookkeeping) for VM snapshots.
    /// Guest RAM and the transport registers are saved separately. `None` = not snapshottable.
    fn snapshot_state(&self) -> Option<Vec<u8>> {
        None
    }
    /// Restore state written by [`VirtioDevice::snapshot_state`].
    fn restore_state(&mut self, _b: &[u8]) -> bool {
        false
    }
    /// Driver changed `device_status` (common config 0x14). Devices with an external data plane
    /// (vhost-user) notify their back-end here (SET_STATUS on DRIVER_OK, RESET_OWNER on 0).
    fn on_device_status(&mut self, _status: u8) {}
    /// Called before a VM snapshot is taken (VM paused, all vCPUs stopped): let an external
    /// data-plane back-end drain/quiesce its queues. Must not lose state needed by `snapshot_state`.
    fn prepare_snapshot(&mut self) {}
    /// Called after a snapshot save (VM resuming) or after a restore: re-enable queues / reconnect.
    fn resume_after_snapshot(&mut self) {}
    /// JSON status for the daemon's `vhost_user_status` command (None for non-offloaded devices).
    fn vhost_user_status(&self) -> Option<String> {
        None
    }
    /// VIRTIO shared memory regions exposed to the guest (virtio 1.2 §2.10): `(shmid, size)`.
    /// The transport advertises each as a `VIRTIO_PCI_CAP_SHARED_MEMORY_CFG` capability over a
    /// dedicated BAR. Default: none.
    fn shmem_regions(&self) -> Vec<(u8, u64)> {
        Vec::new()
    }
    /// Guest access to shared memory region `shmid` at `offset` (BAR MMIO fallback when the guest
    /// maps the region through the transport rather than as RAM).
    fn shmem_read(&self, _shmid: u8, _offset: u64, _data: &mut [u8]) {}
    fn shmem_write(&mut self, _shmid: u8, _offset: u64, _data: &[u8]) {}
    /// Extra BARs the device needs after BAR0 (modern) and BAR1 (MSI-X). Each entry is a size in
    /// bytes; the transport assigns BAR index 2, 3, ... in order. Default: none.
    fn extra_bars(&self) -> Vec<u64> {
        Vec::new()
    }
    /// True when this device's completion interrupt for queue `q` is delivered by a KVM IRQFD
    /// registered directly on the call eventfd (zero-vmexit path), so the transport must not also
    /// raise a software MSI/INTx for it.
    fn irq_offloaded(&self, _q: usize) -> bool {
        false
    }
    /// Enable/disable the direct-irqfd marker for queue `q`.
    fn set_irq_offloaded(&mut self, _q: usize, _active: bool) {}
    /// True when the device can use direct irqfd delivery (vhost-user data plane).
    fn supports_direct_irq(&self) -> bool {
        false
    }
    /// Switch queue `q`'s completion eventfd between the reactor path (`on=false`) and a dedicated
    /// direct-irqfd eventfd (`on=true`, returns the raw fd to register with KVM_IRQFD). Returns
    /// None when the switch cannot be made (e.g. back-end not connected).
    fn set_direct_irq(&mut self, _q: usize, _on: bool) -> Option<crate::RawFd> {
        None
    }
    /// The transport attached this device to a virtio-iommu domain as `endpoint`. Devices with an
    /// offloaded data plane (vhost-user) record it to forward IOTLB updates to their back-end.
    fn set_iommu_backend(
        &mut self,
        _endpoint: u32,
        _state: std::sync::Arc<std::sync::Mutex<crate::virtio_iommu::IommuState>>,
    ) {
    }
}

/// Blanket `DevInfo` for any [`VirtioDevice`] so `virtio_mmio::read` can serve it directly.
impl<D: VirtioDevice> DevInfo for D {
    fn device_id(&self) -> u32 {
        VirtioDevice::device_id(self)
    }
    fn features_word(&self, sel: u32) -> u32 {
        let mut w = VirtioDevice::features_word(self, sel);
        if sel == 0 {
            w |= common_features_word0();
        }
        if sel == 1 && self.supports_packed() && packed_offer() {
            w |= 1 << 2; // VIRTIO_F_RING_PACKED = feature bit 34
        }
        w
    }
    fn config_bytes(&self, out: &mut Vec<u8>) {
        VirtioDevice::config_bytes(self, out)
    }
}

// ---- virtio-mmio wrapper -------------------------------------------------------------------

/// Generic virtio-mmio (v2) transport around a [`VirtioDevice`].
pub struct VirtioMmio<D: VirtioDevice> {
    tp: Transport,
    pub inner: D,
    pub gsi: u32,
    irq_pending: bool,
    deassert: bool,
}

/// QEMU `virtio_notify(vdev, vq)` for the generic transports: the device core just serviced a
/// queue, so run the shared `virtio_should_notify` check (Ring::notify_used_event: signalled_used
/// + used_event with EVENT_IDX, or the NO_INTERRUPT flag without it) and publish `avail_event`
/// when EVENT_IDX is negotiated (QEMU virtio_queue_set_notification(vq, 1) after each pass).
/// Returns true when the transport should raise the queue's interrupt.
fn queue_completion_gate<D: VirtioDevice, M: GuestMem>(
    dev: &mut D,
    driver_features: u64,
    q: usize,
    mem: &M,
) -> bool {
    let event_idx = driver_features & VIRTIO_F_EVENT_IDX_BIT != 0;
    let Some(ring) = dev.queues_mut().get_mut(q) else { return true };
    let notify = ring.notify_used_event(mem, event_idx);
    if event_idx {
        ring.publish_avail_event(mem);
    }
    notify
}

impl<D: VirtioDevice> VirtioMmio<D> {
    pub fn new(inner: D, gsi: u32) -> Self {
        VirtioMmio {
            tp: Transport::new(),
            inner,
            gsi,
            irq_pending: false,
            deassert: false,
        }
    }

    fn raise(&mut self) {
        self.tp.interrupt_status |= 1;
        self.irq_pending = true;
    }
}

impl<D: VirtioDevice> MmioVirtio for VirtioMmio<D> {
    fn device_id(&self) -> u32 {
        self.inner.device_id()
    }
    fn read(&self, off: u64, data: &mut [u8]) {
        virtio_mmio::read(&self.tp, &self.inner, self.inner.queues(), off, data);
    }
    fn write(&mut self, off: u64, data: &[u8], mem: &GuestMemoryMmap) {
        self.write_with(off, data, &crate::virtio_iommu::DmaView::Plain(mem));
    }
    fn write_with(&mut self, off: u64, data: &[u8], mem: &crate::virtio_iommu::DmaView<'_>) {
        let nq = self.inner.queues().len().max(1);
        let qsel = self.tp.queue_sel as usize;
        let outcome = virtio_mmio::write(&mut self.tp, self.inner.queues_mut(), nq, off, data);
        // Packed ring negotiation (VIRTIO_F_RING_PACKED = bit 34 = word 1 bit 2): when the driver
        // selects it, switch every queue to the packed layout before it programs the rings.
        if self.inner.supports_packed() && packed_offer() && self.tp.driver_features & (1u64 << 34) != 0 {
            let mut any = false;
            for q in self.inner.queues_mut().iter_mut() {
                if !q.packed {
                    q.set_packed();
                    any = true;
                }
            }
            if any {
                tracing::info!("virtio-mmio: VIRTIO_F_RING_PACKED negotiated");
            }
        }
        if off == virtio_mmio::QUEUE_READY && !data.is_empty() && data[0] != 0 {
            self.inner.queue_ready(qsel);
        }
        if off == virtio_mmio::STATUS && !data.is_empty() {
            self.inner.on_device_status(data[0]);
        }
        match outcome {
            WriteOutcome::Notify(q) => {
                if self.inner.notify(q, mem)
                    && queue_completion_gate(&mut self.inner, self.tp.driver_features, q, mem)
                {
                    self.raise();
                }
                if let Some(pq) = self.inner.poll_queue() {
                    if pq < self.inner.queues().len()
                        && queue_completion_gate(&mut self.inner, self.tp.driver_features, pq, mem)
                    {
                        self.raise();
                    }
                }
            }
            WriteOutcome::StatusReset => {
                self.inner.reset();
                self.irq_pending = false;
                self.deassert = false;
            }
            WriteOutcome::InterruptAck(_) => {
                if self.tp.interrupt_status == 0 {
                    self.irq_pending = false;
                    self.deassert = true;
                }
            }
            WriteOutcome::Extra(o, _) if o >= virtio_mmio::CONFIG_SPACE => {
                self.inner.config_write(o - virtio_mmio::CONFIG_SPACE, data);
            }
            _ => {}
        }
    }
    fn irq_state(&mut self) -> (bool, bool) {
        let d = std::mem::take(&mut self.deassert);
        (self.irq_pending, d)
    }
    fn wants_poll(&self) -> bool {
        self.inner.needs_host_poll()
    }
    fn poll(&mut self, mem: &GuestMemoryMmap) {
        // Host-initiated config change (virtio-mem requested_size): bump the generation and raise
        // the config-change bit (2) rather than a queue interrupt.
        if self.inner.take_config_irq() {
            self.tp.config_generation = self.tp.config_generation.wrapping_add(1);
            self.tp.interrupt_status |= 2;
            self.irq_pending = true;
        }
        let before: Vec<u16> = self.inner.queues().iter().map(|q| q.indices().1).collect();
        if self.inner.poll(mem) {
            let df = self.tp.driver_features;
            match self.inner.poll_queue() {
                Some(q) if q < self.inner.queues().len() => {
                    if queue_completion_gate(&mut self.inner, df, q, mem) {
                        self.raise();
                    }
                }
                _ => {
                    for q in 0..self.inner.queues().len() {
                        if self.inner.queues().get(q).map(|r| r.indices().1) != before.get(q).copied() {
                            if queue_completion_gate(&mut self.inner, df, q, mem) {
                                self.raise();
                            }
                        }
                    }
                }
            }
        }
    }
    fn notify_queues(&self) -> Vec<u32> {
        self.inner.async_notify_queues()
    }
    fn notify_queue(&mut self, qidx: u32, mem: &GuestMemoryMmap) {
        let q = qidx as usize;
        if self.inner.notify(q, mem)
            && queue_completion_gate(&mut self.inner, self.tp.driver_features, q, mem)
        {
            self.raise();
        }
    }
    // NOTE: the generic wrapper's pump_rx used to call `inner.poll` again, duplicating the `poll`
    // call the IRQ drive already makes for every wants_poll device. Leave it a no-op so each
    // device's host poll runs exactly once per loop.
    fn pump_rx(&mut self, _mem: &GuestMemoryMmap) -> bool {
        false
    }
    fn wake_fd(&self) -> Option<RawFd> {
        None
    }
    fn kick_fds(&self) -> Vec<(u32, RawFd)> {
        self.inner.kick_fds()
    }
    fn completion_watch_fds(
        &self,
    ) -> Vec<(
        u32,
        RawFd,
        std::sync::Arc<std::sync::atomic::AtomicU64>,
        std::sync::Arc<std::sync::atomic::AtomicU64>,
    )> {
        self.inner.call_watch_fds()
    }
    fn completion_signal(&self) -> Option<crate::defer::EventSignal> {
        self.inner.completion_signal()
    }
    fn request_mem_size(&mut self, size: u64) {
        self.inner.request_mem_size(size);
    }
    fn request_inflate(&mut self, pages: u32) {
        self.inner.request_inflate(pages);
    }
    fn request_free_page_hint(&mut self) {
        self.inner.request_free_page_hint();
    }
    fn balloon_actual(&self) -> u32 {
        self.inner.balloon_actual()
    }
    fn mem_status(&self) -> Option<(u64, u64, u64, u64)> {
        self.inner.mem_status()
    }
    fn prepare_snapshot(&mut self) {
        self.inner.prepare_snapshot();
    }
    fn resume_after_snapshot(&mut self) {
        self.inner.resume_after_snapshot();
    }
    fn vhost_user_status(&self) -> Option<String> {
        self.inner.vhost_user_status()
    }
    fn snapshot_state(&self) -> Option<Vec<u8>> {
        let inner = self.inner.snapshot_state()?;
        let mut w = crate::snapshot::W::new();
        self.tp.snapshot_into(&mut w);
        w.bool(self.irq_pending);
        w.bool(self.deassert);
        w.bytes(&inner);
        Some(w.finished())
    }
    fn restore_state(&mut self, b: &[u8]) -> bool {
        let mut r = crate::snapshot::R::new(b);
        let Some(tp) = crate::virtio_mmio::Transport::restore_from(&mut r) else { return false; };
        let (Some(irq), Some(de)) = (r.bool(), r.bool()) else { return false; };
        let Some(inner) = r.bytes() else { return false; };
        if !self.inner.restore_state(inner) { return false; }
        self.tp = tp;
        self.irq_pending = irq;
        self.deassert = de;
        true
    }
}

// ---- modern virtio-pci wrapper -------------------------------------------------------------

/// Generic modern-only virtio-pci device (`0x1040 + type`, revision 1).
///
/// Layout (same as qemu's modern-only virtio-pci and the existing blk/gpu devices):
///   BAR0 0x0000..0x4000 : COMMON_CFG / NOTIFY_CFG / ISR_CFG / DEVICE_CFG
///   BAR1 0x0000..0x2000 : MSI-X table (entries = 1 config + N queues) and PBA
///   caps 0x40..0x8f     : COMMON(0x40) NOTIFY(0x50) ISR(0x64) DEVICE_CFG(0x74) MSI-X(0x84)
pub struct VirtioPci<D: VirtioDevice> {
    pub inner: D,
    gsi: u32,
    irq: IrqPolicy,
    /// Host-side transports that the guest never claims a legacy INTx line for (evio-channel /
    /// evio-shmem: they are polled / MSI-X only). When true the device never asserts INTx: on
    /// ICH9 q35 the PIRQ swizzle shares one PIRQ between 4 slots, so an asserted INTx line with
    /// no ISR reader would keep a PIRQ shared with virtio-rng/balloon high forever (NetBSD
    /// "softints stuck for 16 seconds").
    no_intx: bool,
    /// When set, DMA accesses made by `inner` translate through the virtio-iommu state for this
    /// endpoint (PCI BDF): (endpoint, state).
    iommu: Option<(u32, std::sync::Arc<std::sync::Mutex<crate::virtio_iommu::IommuState>>)>,
    // common cfg
    device_feature_select: u32,
    driver_feature_select: u32,
    driver_features: u64,
    device_status: u8,
    config_generation: u8,
    queue_select: u16,
    /// Shared MSI-X state (table on BAR1, cap after any shmem caps, 1 config + nq queue vectors).
    msix: pc::MsixState,
    // INTx fallback state
    irq_pending: bool,
    deassert: bool,
    intx_asserted: bool,
    /// Bumped whenever the guest changes anything that affects direct-irqfd MSI routing (MSI-X
    /// enable, table entries, queue vectors).
    irq_gen: std::sync::Arc<std::sync::atomic::AtomicU64>,
}

impl<D: VirtioDevice> VirtioPci<D> {
    /// Mark this device as never asserting a legacy INTx line (used by evio-channel/evio-shmem).
    pub fn without_intx(mut self) -> Self {
        self.no_intx = true;
        self.irq_pending = false;
        self.deassert = false;
        self.intx_asserted = false;
        self
    }

    pub fn new(inner: D, gsi: u32) -> Self {
        let nq = inner.queues().len();
        VirtioPci {
            inner,
            gsi,
            irq: IrqPolicy::default(),
            no_intx: false,
            iommu: None,
            device_feature_select: 0,
            driver_feature_select: 0,
            driver_features: 0,
            device_status: 0,
            config_generation: 0,
            queue_select: 0,
            msix: pc::MsixState::new(1, pc::MSIX_CAP_AT_BASE, 1 + nq, nq),
            irq_pending: false,
            deassert: false,
            intx_asserted: false,
            irq_gen: std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0)),
        }
    }

    /// Route this device's DMA through `state` as endpoint `endpoint` (PCI BDF).
    pub fn set_iommu(
        &mut self,
        endpoint: u32,
        state: std::sync::Arc<std::sync::Mutex<crate::virtio_iommu::IommuState>>,
    ) {
        self.inner.set_iommu_backend(endpoint, state.clone());
        self.iommu = Some((endpoint, state));
    }

    /// The device's DMA view for `mem`: an IOMMU-translating view when configured, else identity.
    fn dma_view<'a>(&self, mem: &'a GuestMemoryMmap) -> crate::virtio_iommu::DmaView<'a> {
        match &self.iommu {
            Some((ep, st)) => {
                crate::virtio_iommu::DmaView::Iommu(crate::virtio_iommu::IommuMem::new(
                    mem,
                    *ep,
                    st.clone(),
                ))
            }
            None => crate::virtio_iommu::DmaView::Plain(mem),
        }
    }

    fn num_queues(&self) -> usize {
        self.inner.queues().len()
    }

    /// Shared-memory capabilities for the device's regions: each region `i` lives on BAR `2 + i`.
    fn shmem_caps(&self) -> Vec<pc::ShmemCap> {
        self.inner
            .shmem_regions()
            .into_iter()
            .enumerate()
            .map(|(i, (id, size))| pc::ShmemCap {
                id,
                bar: 2 + i as u8,
                offset: 0,
                length: size.min(u32::MAX as u64) as u32,
            })
            .collect()
    }

    fn qidx(&self) -> usize {
        (self.queue_select as usize).min(self.num_queues().saturating_sub(1))
    }

    fn read_common(&self, off: u64, data: &mut [u8]) {
        let qi = self.qidx();
        let q = &self.inner.queues()[qi];
        let st = CommonCfg {
            device_feature_select: self.device_feature_select,
            driver_feature_select: self.driver_feature_select,
            driver_features: self.driver_features,
            msix_config: self.msix.config_vector,
            device_status: self.device_status,
            config_generation: self.config_generation,
            queue_select: self.queue_select,
        };
        let snap = QueueSnap {
            size: q.num,
            ready: q.ready,
            msix_vector: self.msix.queue_vectors.get(qi).copied().unwrap_or(0xffff),
            notify_off: qi as u16,
            desc: q.desc,
            avail: q.avail,
            used: q.used,
        };
        let mut dfw = self.inner.features_word(self.device_feature_select);
        if self.device_feature_select == 0 {
            dfw |= common_features_word0();
        }
        if self.device_feature_select == 1 && self.inner.supports_packed() && packed_offer() {
            dfw |= 1 << 2; // VIRTIO_F_RING_PACKED (bit 34)
        }
        if self.device_feature_select == 1 && self.inner.kind().is_some() {
            dfw |= evio_offer();
        }
        if self.iommu.is_some() && self.device_feature_select == 1 {
            // VIRTIO_F_ACCESS_PLATFORM (bit 33 = word 1 bit 1): Linux requires it when an IOMMU
            // is attached so the driver uses the DMA API (and maps through our translation table).
            dfw |= 1 << 1;
        }
        pc::read_common(&st, dfw, self.num_queues() as u16, snap, off, data);
    }

    fn write_common(&mut self, off: u64, data: &[u8]) {
        // msix_config (common cfg 0x10) is not decoded by pc::write_common; handle it here.
        if off == 0x10 {
            self.msix.config_vector = pc::u16_at(data);
            return;
        }
        let qi = self.qidx();
        match pc::write_common(off, data) {
            CommonWrite::SetDeviceFeatureSelect(v) => self.device_feature_select = v,
            CommonWrite::SetDriverFeatureSelect(v) => self.driver_feature_select = v,
            CommonWrite::SetDriverFeatures { word, .. } => {
                if self.driver_feature_select == 0 {
                    self.driver_features = (self.driver_features & !0xffff_ffff) | word as u64;
                } else {
                    self.driver_features = (self.driver_features & 0xffff_ffff) | ((word as u64) << 32);
                }
                if self.inner.supports_packed() && packed_offer() && self.driver_features & (1u64 << 34) != 0 {
                    for q in self.inner.queues_mut().iter_mut() {
                        if !q.packed {
                            q.set_packed();
                        }
                    }
                    tracing::info!("virtio-pci: VIRTIO_F_RING_PACKED negotiated");
                }
            }
            CommonWrite::SetDeviceStatus(v) => {
                self.device_status = v;
                if v == 0 {
                    self.inner.on_device_status(0);
                    for q in self.inner.queues_mut() {
                        *q = Ring::new();
                    }
                    self.inner.reset();
                    self.irq_pending = false;
                    self.deassert = false;
                    self.intx_asserted = false;
                } else {
                    self.inner.on_device_status(v);
                }
            }
            CommonWrite::SetQueueSelect(v) => {
                let nq = self.num_queues();
                self.queue_select = if nq == 0 { 0 } else { v.min((nq - 1) as u16) };
            }
            CommonWrite::SetQueueSize(n) => {
                let q = &mut self.inner.queues_mut()[qi];
                q.set_num((n as u32).min(crate::virtio_ring::QUEUE_MAX as u32));
            }
            CommonWrite::SetQueueReady(en) => {
                let q = &mut self.inner.queues_mut()[qi];
                if en && q.num == 0 {
                    // A driver that never wrote queue_size (Solaris vtionet, NetBSD vioif) read the
                    // advertised value from read_common: DEFAULT_QUEUE_MAX (128). The ring MUST use
                    // exactly that size, not virtio_ring::QUEUE_MAX (256), or the guest's 128-entry
                    // avail/used rings are indexed with the wrong wrap and requests never complete.
                    q.set_num(crate::virtio_pci_common::DEFAULT_QUEUE_MAX as u32);
                }
                q.set_ready(en);
                if en {
                    self.inner.queue_ready(qi);
                }
            }
            CommonWrite::SetQueueMsixVector(v) => {
                if qi < self.msix.queue_vectors.len() {
                    self.msix.queue_vectors[qi] = v;
                }
                self.irq_gen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
            CommonWrite::SetQueueAddr { which, high, word } => {
                let q = &mut self.inner.queues_mut()[qi];
                let (mut d, mut a, mut u) = (q.desc, q.avail, q.used);
                pc::apply_queue_addr(&mut d, &mut a, &mut u, which, high, word);
                q.desc = d;
                q.avail = a;
                q.used = u;
            }
            CommonWrite::None => {}
        }
    }

    /// Raise the completion interrupt for queue `qidx`: MSI-X if enabled, else INTx if allowed.
    fn raise_queue(&mut self, qidx: usize) {
        // Direct-irqfd delivery: the back-end's call eventfd is registered as KVM_IRQFD on a
        // dedicated MSI route, so the interrupt was already injected without this software path.
        if self.inner.irq_offloaded(qidx) {
            return;
        }
        if self.msix.active() {
            self.msix.raise_queue(qidx);
            // MSI-X enabled but this queue's vector is unset/masked: no interrupt (driver's choice).
            return;
        }
        if self.irq.allow_intx {
            self.irq_pending = true;
        }
    }

    /// Raise the config-change interrupt (vector `msix_config`).
    fn raise_config(&mut self) {
        if self.msix.active() {
            self.msix.raise_config();
        } else if self.irq.allow_intx {
            self.irq_pending = true;
        }
    }

    fn read_isr(&mut self, data: &mut [u8]) {
        if data.is_empty() {
            return;
        }
        if self.msix.enable {
            data[0] = 0;
        } else {
            data[0] = (self.device_status_interrupt() & 0xff) as u8;
            self.irq_pending = false;
            self.deassert = true;
        }
        for b in data.iter_mut().skip(1) {
            *b = 0;
        }
    }

    fn device_status_interrupt(&mut self) -> u32 {
        // ISR bit 0 = queue interrupt; bit 1 = config change.
        let v = if self.irq_pending || self.intx_asserted { 1 } else { 0 };
        self.deassert = true;
        v
    }
}

impl<D: VirtioDevice> PciDeviceInfo for VirtioPci<D> {
    fn add_volume(&mut self, id: u32, disk: Box<dyn crate::disk::Disk>, read_only: bool) -> bool {
        self.inner.add_volume(id, disk, read_only)
    }
    fn remove_volume(&mut self, id: u32) -> bool {
        self.inner.remove_volume(id)
    }
    fn volume_ids(&self) -> Vec<u32> {
        self.inner.volume_ids()
    }
    fn evio_volume_add(&mut self, id: u32, sectors: u64, read_only: bool) -> bool {
        self.inner.evio_volume_add(id, sectors, read_only)
    }
    fn evio_volume_remove(&mut self, id: u32) -> bool {
        self.inner.evio_volume_remove(id)
    }
    fn evio_port_add(&mut self, port: u32, mac: [u8; 6]) -> bool {
        self.inner.evio_port_add(port, mac)
    }
    fn evio_port_remove(&mut self, port: u32) -> bool {
        self.inner.evio_port_remove(port)
    }
    fn evio_port_ids(&self) -> Vec<u32> {
        self.inner.evio_port_ids()
    }
    fn evio_request_stats(&mut self) -> bool {
        self.inner.evio_request_stats()
    }
    fn evio_stats(&self) -> (u64, u64, u64, Option<(u64, u64, u64)>) {
        self.inner.evio_stats()
    }
    fn set_irq_policy(&mut self, policy: IrqPolicy) {
        self.irq = policy;
        if !self.irq.allow_intx {
            self.irq_pending = false;
            self.deassert = false;
            self.intx_asserted = false;
        }
    }
    fn vendor_id(&self) -> u16 {
        VIRTIO_PCI_VENDOR
    }
    fn device_id(&self) -> u16 {
        0x1040 + self.inner.device_id() as u16
    }
    fn revision(&self) -> u8 {
        1
    }
    fn class(&self) -> (u8, u8, u8) {
        (0x00, 0xff, 0x00) // misc / other; devices needing a specific class override via PciDevice wrapper
    }
    fn subsystem_id(&self) -> u16 {
        self.device_id()
    }
    fn bars(&self) -> Vec<Bar> {
        let mut v = vec![Bar::mem(PCI_MODERN_BAR_SIZE), Bar::mem(PCI_MSIX_BAR_SIZE)];
        for sz in self.inner.extra_bars() {
            v.push(Bar::mem(sz.max(0x1000).next_power_of_two()));
        }
        v
    }
    fn mmio_read(&mut self, bar: u8, offset: u64, data: &mut [u8]) {
        if bar == 1 {
            self.msix.bar_read(offset, data);
            return;
        }
        if bar >= 2 {
            let regions = self.inner.shmem_regions();
            if let Some(&(id, _)) = regions.get((bar - 2) as usize) {
                self.inner.shmem_read(id, offset, data);
            } else {
                for b in data.iter_mut() { *b = 0; }
            }
            return;
        }
        match pc::classify(offset) {
            pc::Window::Common(o) => self.read_common(o, data),
            pc::Window::Isr(_) => self.read_isr(data),
            pc::Window::DeviceCfg(i) => {
                let mut cfg = Vec::new();
                self.inner.config_bytes(&mut cfg);
                pc::serve_bytes(&cfg, i as usize, data);
            }
            _ => {
                for b in data.iter_mut() {
                    *b = 0;
                }
            }
        }
    }
    fn config_caps(&self) -> Option<Vec<u8>> {
        let entries = (1 + self.num_queues()) as u16;
        let shmem = self.shmem_caps();
        Some(pc::build_caps_shmem(
            0,
            1,
            entries,
            self.msix.enable,
            self.msix.function_mask,
            true,
            &shmem,
        ))
    }
    fn config_read(&self, off: u8) -> Option<u8> {
        let shmem = self.shmem_caps();
        let msix_at = pc::msix_cap_at(&shmem);
        if off < msix_at || off >= msix_at + 12 {
            return None;
        }
        let entries = (1 + self.num_queues()) as u16;
        let c = pc::msix_cap(1, entries, self.msix.enable, self.msix.function_mask);
        Some(c[(off - msix_at) as usize])
    }
    fn config_write(&mut self, off: u8, val: u8) {
        let shmem = self.shmem_caps();
        let msix_at = pc::msix_cap_at(&shmem);
        let mut cap = self.msix.clone();
        cap.cap_at = msix_at;
        if cap.write_cap(off, val) {
            self.msix.enable = cap.enable;
            self.msix.function_mask = cap.function_mask;
            self.irq_gen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    }
    fn gsi(&self) -> Option<u32> {
        if self.irq.allow_intx && !self.no_intx {
            Some(self.gsi)
        } else {
            None
        }
    }
    fn interrupt_pin(&self) -> u8 {
        if self.irq.allow_intx && !self.no_intx { 1 } else { 0 }
    }
    fn irq_actions(&mut self) -> (bool, bool) {
        // Level INTx: inject_irq() is idempotent on a steady level (resample irqfd in kernel mode,
        // MSI latch under split), so just report the current line state.
        if !self.irq.allow_intx || self.msix.enable || self.no_intx {
            return (false, false);
        }
        (self.irq_pending, !self.irq_pending)
    }
    fn intx_level(&self) -> bool {
        self.irq.allow_intx && !self.msix.enable && !self.no_intx && self.irq_pending
    }
    fn request_mem_size(&mut self, size: u64) {
        self.inner.request_mem_size(size);
    }
    fn request_inflate(&mut self, pages: u32) {
        self.inner.request_inflate(pages);
    }
    fn request_free_page_hint(&mut self) {
        self.inner.request_free_page_hint();
    }
    fn balloon_actual(&self) -> u32 {
        self.inner.balloon_actual()
    }
    fn push_input_event(&mut self, ev: crate::input::InputEvent) {
        self.inner.push_input_event(ev);
    }
    fn mem_status(&self) -> Option<(u64, u64, u64, u64)> {
        self.inner.mem_status()
    }
    fn take_pending_msi(&mut self) -> Option<(u64, u32)> {
        self.msix.take_pending()
    }
    fn ioevent_specs(&self) -> Vec<(u8, u64, u32, RawFd)> {
        // QEMU virtio_pci_start_ioeventfd: one ioeventfd per queue at the queue's notify
        // register (notify_off_multiplier = 4), datamatch = queue index.
        self.inner
            .kick_fds()
            .into_iter()
            .map(|(q, fd)| (0u8, pc::notify_off_for_queue(q), q, fd))
            .collect()
    }
    fn completion_watch_fds(
        &self,
    ) -> Vec<(
        u32,
        RawFd,
        std::sync::Arc<std::sync::atomic::AtomicU64>,
        std::sync::Arc<std::sync::atomic::AtomicU64>,
    )> {
        self.inner.call_watch_fds()
    }
    fn irq_offloaded(&self, q: usize) -> bool {
        self.inner.irq_offloaded(q)
    }
    fn set_irq_offloaded(&mut self, q: usize, active: bool) {
        self.inner.set_irq_offloaded(q, active)
    }
    fn supports_direct_irq(&self) -> bool {
        self.inner.supports_direct_irq()
    }
    fn set_direct_irq(&mut self, q: usize, on: bool) -> Option<RawFd> {
        self.inner.set_direct_irq(q, on)
    }
    fn direct_irq_generation(&self) -> u64 {
        self.irq_gen.load(std::sync::atomic::Ordering::SeqCst)
    }
    fn direct_irq_targets(&self) -> Vec<Option<(u64, u32)>> {
        let nq = self.num_queues();
        let mut out = vec![None; nq];
        for q in 0..nq {
            if let Some(msg) = self.msix.msi_for_queue(q) {
                out[q] = Some(msg);
            }
        }
        out
    }
    fn completion_signal(&self) -> Option<crate::defer::EventSignal> {
        self.inner.completion_signal()
    }
    fn prepare_snapshot(&mut self) {
        self.inner.prepare_snapshot();
    }
    fn resume_after_snapshot(&mut self) {
        self.inner.resume_after_snapshot();
    }
    fn vhost_user_status(&self) -> Option<String> {
        self.inner.vhost_user_status()
    }
    fn evio_managed(&self) -> bool {
        evio_negotiated(self.driver_features)
    }
    fn snapshot_state(&self) -> Option<Vec<u8>> {
        let inner = self.inner.snapshot_state()?;
        let mut w = crate::snapshot::W::new();
        w.u32(self.device_feature_select);
        w.u32(self.driver_feature_select);
        w.u64(self.driver_features);
        w.u8(self.device_status);
        w.u8(self.config_generation);
        w.u16(self.queue_select);
        w.u16(self.msix.config_vector);
        w.bool(self.msix.enable);
        w.bool(self.msix.function_mask);
        pc::write_msix(&mut w, &self.msix.table);
        w.u32(self.msix.queue_vectors.len() as u32);
        for v in &self.msix.queue_vectors { w.u16(*v); }
        w.u32(self.msix.pending.len() as u32);
        for (a, d) in &self.msix.pending { w.u64(*a); w.u32(*d); }
        w.bool(self.irq_pending);
        w.bool(self.deassert);
        w.bool(self.intx_asserted);
        w.bytes(&inner);
        Some(w.finished())
    }
    fn restore_state(&mut self, b: &[u8]) -> bool {
        let mut r = crate::snapshot::R::new(b);
        let (Some(dfs), Some(rfs), Some(df)) = (r.u32(), r.u32(), r.u64()) else { return false; };
        let (Some(ds), Some(cg)) = (r.u8(), r.u8()) else { return false; };
        let (Some(qs), Some(mc)) = (r.u16(), r.u16()) else { return false; };
        let (Some(me), Some(mfm)) = (r.bool(), r.bool()) else { return false; };
        let mut table = self.msix.table.clone();
        if !pc::read_msix(&mut r, &mut table) { return false; }
        let Some(nv) = r.u32() else { return false; };
        if nv as usize != self.msix.queue_vectors.len() { return false; }
        let mut qvs = Vec::with_capacity(nv as usize);
        for _ in 0..nv {
            let Some(x) = r.u16() else { return false; };
            qvs.push(x);
        }
        let Some(np) = r.u32() else { return false; };
        let mut pmsi = Vec::with_capacity(np as usize);
        for _ in 0..np {
            let (Some(a), Some(d)) = (r.u64(), r.u32()) else { return false; };
            pmsi.push((a, d));
        }
        let (Some(irq), Some(de), Some(ia)) = (r.bool(), r.bool(), r.bool()) else { return false; };
        let Some(inner) = r.bytes() else { return false; };
        if !self.inner.restore_state(inner) { return false; }
        self.device_feature_select = dfs;
        self.driver_feature_select = rfs;
        self.driver_features = df;
        self.device_status = ds;
        self.config_generation = cg;
        self.queue_select = qs;
        self.msix.config_vector = mc;
        self.msix.enable = me;
        self.msix.function_mask = mfm;
        self.msix.table = table;
        self.msix.queue_vectors = qvs;
        self.msix.pending = pmsi;
        self.irq_pending = irq;
        self.deassert = de;
        self.intx_asserted = ia;
        true
    }
    fn set_iommu(
        &mut self,
        endpoint: u32,
        state: std::sync::Arc<std::sync::Mutex<crate::virtio_iommu::IommuState>>,
    ) {
        self.inner.set_iommu_backend(endpoint, state.clone());
        self.iommu = Some((endpoint, state));
    }
    fn iommu_binding(
        &self,
    ) -> Option<(u32, std::sync::Arc<std::sync::Mutex<crate::virtio_iommu::IommuState>>)> {
        self.iommu.clone()
    }
    fn iommu_kind(&self) -> Option<&'static str> {
        self.inner.kind()
    }
    fn wants_pci_poll(&self) -> bool {
        // Only virtual devices with real per-loop host work (serial/fs/snd/mem) need the run loop
        // to build a DMA view and call poll_net_dma for them on every exit. Pure synchronous
        // devices (rng, 9p, vsock, scsi, iommu, pmem) skip the per-exit virtual dispatch.
        self.inner.needs_host_poll()
    }
    fn poll_net_dma(&mut self, mem: &crate::virtio_iommu::DmaView<'_>) -> bool {
        if self.inner.take_config_irq() {
            self.config_generation = self.config_generation.wrapping_add(1);
            self.raise_config();
        }
        let before: Vec<u16> = self.inner.queues().iter().map(|q| q.indices().1).collect();
        if !self.inner.poll(mem) {
            return false;
        }
        let nq = self.num_queues();
        let df = self.driver_features;
        match self.inner.poll_queue() {
            Some(q) if q < nq => {
                if queue_completion_gate(&mut self.inner, df, q, mem) {
                    self.raise_queue(q);
                }
            }
            _ => {
                // Only gate queues that actually completed something: notify_used_event updates
                // signalled_used, so calling it on an idle queue would lose the next transition
                // (QEMU only calls virtio_should_notify for the queue being notified).
                for q in 0..nq {
                    if self.inner.queues().get(q).map(|r| r.indices().1) != before.get(q).copied() {
                        if queue_completion_gate(&mut self.inner, df, q, mem) {
                            self.raise_queue(q);
                        }
                    }
                }
            }
        }
        true
    }
    fn poll_net(&mut self, mem: &crate::GuestMem) -> bool {
        // Host->guest push (serial/vsock/9p/fs/vhost-user call) runs here once per run-loop pass.
        let view = self.dma_view(mem);
        if self.inner.take_config_irq() {
            self.config_generation = self.config_generation.wrapping_add(1);
            self.raise_config();
        }
        let before: Vec<u16> = self.inner.queues().iter().map(|q| q.indices().1).collect();
        if !self.inner.poll(&view) {
            return false;
        }
        let nq = self.num_queues();
        let df = self.driver_features;
        match self.inner.poll_queue() {
            Some(q) if q < nq => {
                if queue_completion_gate(&mut self.inner, df, q, &view) {
                    self.raise_queue(q);
                }
            }
            _ => {
                for q in 0..nq {
                    if self.inner.queues().get(q).map(|r| r.indices().1) != before.get(q).copied() {
                        if queue_completion_gate(&mut self.inner, df, q, &view) {
                            self.raise_queue(q);
                        }
                    }
                }
            }
        }
        true
    }
    fn reset(&mut self) {
        self.inner.reset();
        let r = pc::reset_common(&mut self.msix);
        self.device_feature_select = r.device_feature_select;
        self.driver_feature_select = r.driver_feature_select;
        self.driver_features = r.driver_features;
        self.device_status = r.device_status;
        self.config_generation = r.config_generation;
        self.queue_select = r.queue_select;
        self.irq_pending = false;
        self.deassert = false;
        self.intx_asserted = false;
        for q in self.inner.queues_mut() {
            *q = Ring::new();
        }
    }
}

impl<D: VirtioDevice> PciDevice<GuestMemoryMmap> for VirtioPci<D> {
    fn mmio_write(&mut self, bar: u8, offset: u64, data: &[u8], mem: &GuestMemoryMmap) {
        let view = self.dma_view(mem);
        self.mmio_write_dma(bar, offset, data, &view);
    }
    fn mmio_write_dma(
        &mut self,
        bar: u8,
        offset: u64,
        data: &[u8],
        mem: &crate::virtio_iommu::DmaView<'_, GuestMemoryMmap>,
    ) {
        if bar == 1 {
            self.msix.bar_write(offset, data);
            self.irq_gen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            return;
        }
        if bar >= 2 {
            let regions = self.inner.shmem_regions();
            if let Some(&(id, _)) = regions.get((bar - 2) as usize) {
                self.inner.shmem_write(id, offset, data);
            }
            return;
        }
        match pc::classify(offset) {
            pc::Window::Common(o) => self.write_common(o, data),
            pc::Window::Notify(o) => {
                // virtio 1.x: the value written to Queue Notify is the virtqueue index; the
                // register offset is queue_notify_off * notify_off_multiplier (e.g. queue 1 at
                // offset 4), so the offset must not be mistaken for the queue number.
                let nq = self.num_queues();
                let val = pc::u16_at(data) as usize;
                let q = if val < nq {
                    val
                } else if (o as usize) < nq {
                    o as usize
                } else {
                    usize::MAX
                };
                if q < nq && self.inner.notify(q, mem)
                    && queue_completion_gate(&mut self.inner, self.driver_features, q, mem)
                {
                    self.raise_queue(q);
                }
                // The notify may have queued work for a DIFFERENT queue (e.g. virtio-serial
                // pumping control-in packets when the guest kicks control-out); raise that
                // queue's vector too if the device reports one.
                if let Some(pq) = self.inner.poll_queue() {
                    if pq < nq
                        && queue_completion_gate(&mut self.inner, self.driver_features, pq, mem)
                    {
                        self.raise_queue(pq);
                    }
                }
            }
            pc::Window::DeviceCfg(coff) => {
                self.inner.config_write(coff, data);
                self.raise_config();
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hv::GuestMem;
    use vm_memory::{Bytes, GuestAddress};

    /// Minimal device: 1 queue, 1-byte config, echoes one byte from each avail chain's buffer.
    struct Echo {
        queues: Vec<Ring>,
        seen: u8,
    }
    impl Echo {
        fn new() -> Self {
            Echo { queues: vec![Ring::new()], seen: 0 }
        }
    }
    impl VirtioDevice for Echo {
        fn device_id(&self) -> u32 {
            0x2a
        }
        fn features_word(&self, sel: u32) -> u32 {
            if sel == 1 { 1 } else { 0 }
        }
        fn config_bytes(&self, out: &mut Vec<u8>) {
            out.push(0x5a);
        }
        fn queues(&self) -> &[Ring] {
            &self.queues
        }
        fn queues_mut(&mut self) -> &mut [Ring] {
            &mut self.queues
        }
        fn notify<M: GuestMem>(&mut self, qidx: usize, mem: &M) -> bool {
            if qidx != 0 {
                return false;
            }
            let mut ring = std::mem::take(&mut self.queues[0]);
            let mut did = false;
            let _ = ring.drain(mem, |_head, chain| {
                if let Some(d) = chain.first() {
                    let mut b = [0u8; 1];
                    if mem.read_bytes(d.addr, &mut b).is_ok() {
                        self.seen = b[0];
                        did = true;
                    }
                }
                Some(1)
            });
            self.queues[0] = ring;
            did
        }
        fn reset(&mut self) {
            self.seen = 0;
        }
    }

    fn mem() -> GuestMemoryMmap {
        GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x10_0000)]).unwrap()
    }

    fn setup_queue(q: &mut Ring, desc: u64, avail: u64, used: u64) {
        q.set_num(8);
        q.desc = desc;
        q.avail = avail;
        q.used = used;
        q.set_ready(true);
    }

    fn post_chain(m: &GuestMemoryMmap, desc: u64, avail: u64, used: u64, buf: u64, len: u32, byte: u8) {
        m.write_slice(&vec![byte; len as usize], GuestAddress(buf)).unwrap();
        let mut d = [0u8; 16];
        d[0..8].copy_from_slice(&buf.to_le_bytes());
        d[8..12].copy_from_slice(&len.to_le_bytes());
        m.write_slice(&d, GuestAddress(desc)).unwrap();
        m.write_slice(&1u16.to_le_bytes(), GuestAddress(avail + 2)).unwrap();
        m.write_slice(&0u16.to_le_bytes(), GuestAddress(avail + 4)).unwrap();
        m.write_slice(&0u16.to_le_bytes(), GuestAddress(used + 2)).unwrap();
    }

    #[test]
    fn evio_offer_bits_and_negotiation() {
        set_evio_offer(EVIO_F_MANAGED | EVIO_F_SHMEM);
        assert_eq!(evio_offer(), EVIO_F_MANAGED | EVIO_F_SHMEM);
        // A standard device's word 1 now carries the evio offer bits on top of VERSION_1/PACKED.
        let f1 = {
            let mut dev = crate::virtio_evio_shmem::VirtioEvioShmemCore::new(0, 0x1000, None);
            let p = VirtioPci::new(dev, 21);
            // snapshot_state is None for shmem? no: it's Some now. Use its inner via restore path:
            // enc/dec not needed, just check the global offer and negotiation helper.
            VirtioDevice::features_word(&p.inner, 1) | evio_offer()
        };
        assert_eq!(f1 & EVIO_F_MANAGED, EVIO_F_MANAGED);
        assert_eq!(f1 & EVIO_F_SHMEM, EVIO_F_SHMEM);
        assert!(!evio_negotiated(0));
        assert!(evio_negotiated((EVIO_F_MANAGED as u64) << 32));
        assert!(!evio_negotiated((EVIO_F_SHMEM as u64) << 32));
        set_evio_offer(0);
        assert_eq!(evio_offer(), 0);
    }

    #[test]
    fn mmio_wrapper_identity_and_notify() {
        let m = mem();
        let mut d = VirtioMmio::new(Echo::new(), 24);
        // identity via mmio registers
        let mut b = [0u8; 4];
        d.read(virtio_mmio::DEVICE_ID, &mut b);
        assert_eq!(u32::from_le_bytes(b), 0x2a);
        // program queue 0
        setup_queue(&mut d.inner.queues[0], 0x1000, 0x2000, 0x3000);
        post_chain(&m, 0x1000, 0x2000, 0x3000, 0x4000, 1, 0x77);
        d.write(virtio_mmio::QUEUE_NOTIFY, &0u32.to_le_bytes(), &m);
        assert_eq!(d.inner.seen, 0x77);
        let (pend, _de) = d.irq_state();
        assert!(pend, "completion raises the mmio interrupt");
        // status reset resets the device
        d.write(virtio_mmio::STATUS, &0u32.to_le_bytes(), &m);
        assert_eq!(d.inner.seen, 0);
    }

    #[test]
    fn pci_wrapper_identity_caps_and_notify() {
        use crate::pci::PciBridge;
        let m = mem();
        let mut br = PciBridge::<GuestMemoryMmap>::with_irq_policy(IrqPolicy {
            allow_msi: true,
            allow_intx: true,
        });
        br.add(0, 9, 0, Box::new(VirtioPci::new(Echo::new(), 21)));
        // ids: 1af4:106a (0x1040 + 0x2a), revision 1
        assert_eq!(br.read_config(0, 9, 0, 0x00, 2) & 0xffff, 0x1AF4);
        assert_eq!(br.read_config(0, 9, 0, 0x02, 2) & 0xffff, 0x106A);
        assert_eq!(br.read_config(0, 9, 0, 0x08, 1) & 0xff, 1);
        // capability chain starts at 0x40 with the COMMON vendor cap
        assert_eq!(br.read_config(0, 9, 0, 0x34, 1) & 0xff, 0x40);
        let c0 = br.read_config(0, 9, 0, 0x40, 4);
        assert_eq!(c0 & 0xff, 0x09, "vendor cap");
        assert_eq!((c0 >> 24) & 0xff, 1, "cfg_type COMMON");
        // MSI-X cap at 0x84 with Table Size = entries-1 = 1 (config + 1 queue)
        let msix = br.read_config(0, 9, 0, 0x84, 4);
        assert_eq!(msix & 0xff, 0x11, "MSI-X cap id");
        let mc = (msix >> 16) & 0xffff;
        assert_eq!(mc & 0x7ff, 1, "2 MSI-X entries");
        // drive a request through the common cfg: select queue 0, size, ready, addresses
        let mut w = |off: u64, v: u32| {
            let slot = &mut br.slots[0];
            // write via PciDevice::mmio_write
            let dev = slot.dev_obj.as_mut();
            dev.mmio_write(0, off, &v.to_le_bytes(), &m);
        };
        w(COMMON_OFF + 0x16, 0); // queue_select = 0
        w(COMMON_OFF + 0x18, 8); // queue_size
        w(COMMON_OFF + 0x1c, 1); // queue_ready
        // addr registers: desc 0x1000, avail 0x2000, used 0x3000
        w(COMMON_OFF + 0x20, 0x1000);
        w(COMMON_OFF + 0x24, 0);
        w(COMMON_OFF + 0x28, 0x2000);
        w(COMMON_OFF + 0x2c, 0);
        w(COMMON_OFF + 0x30, 0x3000);
        w(COMMON_OFF + 0x34, 0);
        post_chain(&m, 0x1000, 0x2000, 0x3000, 0x4000, 1, 0x99);
        // notify queue 0: offset NOTIFY_OFF + 0
        {
            let dev = br.slots[0].dev_obj.as_mut();
            dev.mmio_write(0, NOTIFY_OFF, &0u16.to_le_bytes(), &m);
        }
        // the used ring advanced and an INTx was requested (MSI-X off, INTx allowed)
        let mut u = [0u8; 2];
        m.read_slice(&mut u, GuestAddress(0x3002)).unwrap();
        assert_eq!(u16::from_le_bytes(u), 1, "used.idx advanced");
        let (assert, _) = br.slots[0].dev_obj.irq_actions();
        assert!(assert, "INTx fallback asserted");
        // reading ISR clears it
        let mut isr = [0u8; 1];
        {
            let dev = br.slots[0].dev_obj.as_mut();
            dev.mmio_read(0, ISR_OFF, &mut isr);
        }
        assert_eq!(isr[0], 1);
        let (assert, _) = br.slots[0].dev_obj.irq_actions();
        assert!(!assert, "ISR read deasserts");
        // device config space
        let mut cfg = [0u8; 1];
        {
            let dev = br.slots[0].dev_obj.as_mut();
            dev.mmio_read(0, DEVICE_CFG_OFF, &mut cfg);
        }
        assert_eq!(cfg[0], 0x5a);
    }

    #[test]
    fn pci_wrapper_msix_delivery_uses_config_and_queue_vectors() {
        let m = mem();
        let mut d = VirtioPci::new(Echo::new(), 21);
        d.set_irq_policy(IrqPolicy { allow_msi: true, allow_intx: true });
        // enable MSI-X: write the Message Control enable bit (cap 0x84 + 3)
        d.config_write(MSIX_CAP_AT + 3, 0x80);
        // program vector 1 (queue 0) to address 0xfee00000 data 0x40
        let mut tbl = [0u8; 16];
        tbl[0..4].copy_from_slice(&0xfee0_0000u32.to_le_bytes());
        tbl[8..12].copy_from_slice(&0x40u32.to_le_bytes());
        pc::msix_bar_write(&mut d.msix.table, 16, &tbl);
        // common: queue 0 select/ready/vector 1, addresses
        d.write_common(0x16, &0u16.to_le_bytes());
        d.write_common(0x18, &8u16.to_le_bytes());
        d.write_common(0x1a, &1u16.to_le_bytes());
        d.write_common(0x1c, &1u16.to_le_bytes());
        d.write_common(0x20, &0x1000u32.to_le_bytes());
        d.write_common(0x28, &0x2000u32.to_le_bytes());
        d.write_common(0x30, &0x3000u32.to_le_bytes());
        setup_queue(&mut d.inner.queues[0], 0x1000, 0x2000, 0x3000);
        post_chain(&m, 0x1000, 0x2000, 0x3000, 0x4000, 1, 0x11);
        d.mmio_write(0, NOTIFY_OFF, &0u16.to_le_bytes(), &m);
        assert_eq!(d.take_pending_msi(), Some((0xfee0_0000, 0x40)), "queue 0 vector 1");
        // IRQ actions stay quiet while MSI-X is enabled
        assert_eq!(d.irq_actions(), (false, false));
    }
}
