//! A modern virtio-pci transport for virtio-gpu, wrapping the shared [`GpuCore`].
//!
//! WHY: the pc/UEFI machine exposes virtio-gpu over PCIe so OVMF's `VirtioGpuDxe` can bind it and
//! produce a GOP framebuffer (then the OS's virtio-gpu DRM driver takes over). Layout is byte-for-byte
//! the same modern transport as `virtio_pci_blk`: BAR0 holds CAP_COMMON_CFG / CAP_NOTIFY_CFG /
//! CAP_ISR_CFG / CAP_DEVICE_CFG windows, with four PCI vendor capabilities in config space starting at
//! 0x40. virtio-gpu has TWO virtqueues (controlq 0 + cursorq 1), so num_queues = 2.

use vm_memory::GuestAddress;

use crate::pci::{Bar, PciDevice, PciDeviceInfo};
use crate::virtio_pci_common::{
    self as pc, CommonCfg, CommonWrite, MsixEntry, QueueSnap, COMMON_OFF, DEVICE_CFG_OFF, ISR_OFF,
    NOTIFY_OFF,
};
use crate::virtio_gpu::{GpuCore, Queue, QUEUE_MAX};
use crate::hv::GuestMem;

// BAR0 layout (same silicon as the blk transport).
const BAR0_SIZE: u64 = 0x4000;
const MSIX_BAR_SIZE: u64 = 0x2000;
const MSIX_ENTRIES: usize = 2;

const NUM_QUEUES: u16 = 2;

pub struct VirtioPciGpu {
    core: GpuCore,
    queue_select: u16,
    gsi: u32,
    /// MSI-X vector table (2 entries), served from BAR1 (like virtio-blk, which OVMF's modern virtio
    /// driver binds). A single-BAR, MSI-X-less GPU was enumerated but never bound by OVMF's
    /// VirtioGpuDxe; virtio-blk (with MSI-X) binds fine, so mirror that shape.
    msix_table: [MsixEntry; MSIX_ENTRIES],
    /// Message Control enable / function-mask bits the guest sets (live, unlike the static config_caps).
    msix_enable: bool,
    msix_function_mask: bool,
    /// Vector the guest selected for each virtqueue (queue_msix_vector). 0xffff = none.
    queue_msix_vector: [u16; 2],
    /// A completion MSI armed for the run loop to inject via KVM's signal_msi.
    pending_msi: Option<(u64, u32)>,
    /// Advertise the VGA-compatible class 0x0300 (BlissOS/Android-x86 DRM driver requires it).
    vga_compat: bool,
    /// Interrupt fallback policy (`[irq]`): INTx is exposed/driven only when allow_intx is set.
    irq: crate::pci::IrqPolicy,
    /// virtio-iommu translation for this device (endpoint = PCI BDF, shared state).
    iommu: Option<(u32, std::sync::Arc<std::sync::Mutex<crate::virtio_iommu::IommuState>>)>,
}

impl VirtioPciGpu {
    pub fn new(gsi: u32) -> Self { Self::with_size(gsi, crate::virtio_gpu::DEFAULT_W, crate::virtio_gpu::DEFAULT_H) }
    pub fn with_size(gsi: u32, w: u32, h: u32) -> Self { Self::with_size_mode(gsi, w, h, false) }
    /// `vga_compat` advertises the VGA-compatible class 0x0300.
    pub fn with_size_mode(gsi: u32, w: u32, h: u32, vga_compat: bool) -> Self {
        VirtioPciGpu {
            core: GpuCore::with_size(w, h),
            queue_select: 0,
            gsi,
            msix_table: [MsixEntry::default(); MSIX_ENTRIES],
            msix_enable: false,
            msix_function_mask: false,
            queue_msix_vector: [0xffff; 2],
            pending_msi: None,
            vga_compat,
            irq: crate::pci::IrqPolicy::default(),
            iommu: None,
        }
    }

    /// Deliver the virtqueue-completion MSI-X for `qidx`, if MSI-X is enabled and a vector is mapped.
    /// MEASURED (qemu baseline): Windows' virtio-gpu driver enables MSI-X and blocks on the
    /// completion interrupt after each control command. Without this the driver hung after the first
    /// few commands (20 commands then a black screen, 100% CPU spin).
    fn raise_queue_msix(&mut self, qidx: usize) {
        if let Some(msg) = pc::msi_for(
            &self.msix_table,
            &self.queue_msix_vector,
            qidx,
            self.msix_enable,
            self.msix_function_mask,
        ) {
            self.pending_msi = Some(msg);
        }
    }

    /// Share the framebuffer with a display backend (VNC).
    pub fn shared_fb(&self) -> crate::virtio_gpu::SharedFb {
        self.core.shared_fb()
    }


    fn read_common(&self, off: u64, data: &mut [u8]) {
        let st = CommonCfg {
            device_feature_select: self.core.tp.device_features_sel,
            driver_feature_select: self.core.tp.driver_features_sel,
            driver_features: self.core.tp.driver_features,
            msix_config: 0,
            device_status: self.core.tp.status as u8,
            config_generation: self.core.tp.config_generation as u8,
            queue_select: self.queue_select,
        };
        let qi = (self.queue_select as usize).min(1);
        let q = &self.core.queues[qi];
        let snap = QueueSnap {
            size: q.num,
            ready: q.ready,
            msix_vector: self.queue_msix_vector[qi],
            notify_off: self.queue_select,
            desc: q.desc,
            avail: q.avail,
            used: q.used,
        };
        let dfw = self.core.device_features(self.core.tp.device_features_sel);
        pc::read_common(&st, dfw, NUM_QUEUES, snap, off, data);
    }

    fn write_common(&mut self, off: u64, data: &[u8]) {
        let qi = (self.queue_select as usize).min(1);
        match pc::write_common(off, data) {
            CommonWrite::SetDeviceFeatureSelect(v) => self.core.tp.device_features_sel = v,
            CommonWrite::SetDriverFeatureSelect(v) => self.core.tp.driver_features_sel = v,
            CommonWrite::SetDriverFeatures { word, .. } => self
                .core
                .set_driver_features(self.core.tp.driver_features_sel, word),
            CommonWrite::SetDeviceStatus(v) => self.core.set_status(v as u32),
            CommonWrite::SetQueueSelect(v) => self.queue_select = v.min(NUM_QUEUES - 1),
            CommonWrite::SetQueueSize(n) => {
                self.core.queues[qi].set_num((n as u32).min(QUEUE_MAX));
            }
            CommonWrite::SetQueueReady(en) => {
                if en && self.core.queues[qi].num == 0 {
                    self.core.queues[qi].set_num(QUEUE_MAX);
                }
                self.core.queues[qi].set_ready(en);
            }
            CommonWrite::SetQueueMsixVector(v) => {
                if qi < 2 {
                    self.queue_msix_vector[qi] = v;
                }
            }
            CommonWrite::SetQueueAddr { which, high, word } => {
                let q = &mut self.core.queues[qi];
                let (mut d, mut a, mut u) = (q.desc, q.avail, q.used);
                pc::apply_queue_addr(&mut d, &mut a, &mut u, which, high, word);
                q.desc = d;
                q.avail = a;
                q.used = u;
            }
            CommonWrite::None => {}
        }
    }
}

impl PciDeviceInfo for VirtioPciGpu {
    fn set_iommu(
        &mut self,
        endpoint: u32,
        state: std::sync::Arc<std::sync::Mutex<crate::virtio_iommu::IommuState>>,
    ) {
        self.iommu = Some((endpoint, state));
    }
    fn iommu_binding(
        &self,
    ) -> Option<(u32, std::sync::Arc<std::sync::Mutex<crate::virtio_iommu::IommuState>>)> {
        self.iommu.clone()
    }
    fn iommu_kind(&self) -> Option<&'static str> {
        Some("virtio-gpu")
    }
    fn set_irq_policy(&mut self, policy: crate::pci::IrqPolicy) {
        self.irq = policy;
    }
    fn vendor_id(&self) -> u16 {
        0x1AF4
    }
    fn device_id(&self) -> u16 {
        0x1050
    } // virtio-gpu modern (0x1040 + 0x10)
    fn revision(&self) -> u8 {
        // Modern-only virtio-pci (device id >= 0x1040) MUST report revision 1; 0 marks a
        // transitional/legacy device. OVMF's Virtio10Dxe/VirtioGpuDxe binds modern virtio by
        // revision 1 and skipped our GPU entirely (zero BAR0 MMIO) while virtio-blk bound fine.
        1
    }
    fn subsystem_id(&self) -> u16 {
        // The Windows viogpudo.sys WDDM driver matches PCI\VEN_1AF4&DEV_1050&SUBSYS_11001AF4&REV_01
        // (i.e. subsystem device id 0x1100, virtio's transitional "gpu" subsystem code). Reporting
        // 0x1050 here meant Windows never bound the GPU driver and stayed on a black screen while
        // spinning. OVMF binds regardless of subsystem id, but Windows' driver requires 0x1100.
        0x1100
    }
    fn class(&self) -> (u8, u8, u8) {
        // Default is qemu virtio-gpu-pci's 0x0380 ("display, other"): EDK2 Virtio10Dxe refuses a
        // 0x1050 device that IS_PCI_VGA, so the UEFI GOP (Windows/macOS) needs 0x0380.
        // EASY_HYPERVISOR_GPU_CLASS_VGA advertises the VGA-compatible class 0x0300 instead, like
        // qemu's virtio-vga. MEASURED with BlissOS 16.9.7 (Android 13, q35+OVMF): with 0x0380 the
        // Android-x86 kernel enumerates 00:01.0 [1af4:1050] but never binds a virtio-gpu driver
        // (black screen, no GPU commands); with 0x0300 it binds the DRM driver and renders the
        // lockscreen (1.1M px).
        if self.vga_compat {
            (0x03, 0x00, 0x00)
        } else {
            (0x03, 0x80, 0x00)
        }
    } // display, other
    fn bars(&self) -> Vec<Bar> {
        // BAR0 = modern virtio windows; BAR1 = dedicated MSI-X table+PBA (mirrors virtio-blk).
        vec![Bar::mem(BAR0_SIZE), Bar::mem(MSIX_BAR_SIZE)]
    }

    fn mmio_read(&mut self, bar: u8, offset: u64, data: &mut [u8]) {
        if bar == 1 {
            pc::msix_bar_read(&self.msix_table, offset, data);
            return;
        }
        if tracing::enabled!(tracing::Level::DEBUG) {
            tracing::debug!(off = format!("{:#x}", offset), len = data.len(), "VRD RAW");
        }
        match pc::classify(offset) {
            pc::Window::Common(o) => {
                self.read_common(o, data);
                return;
            }
            pc::Window::Notify(_) => {
                for b in data.iter_mut() {
                    *b = 0;
                }
                return;
            }
            pc::Window::Isr(_) => {
                if !data.is_empty() {
                    // Reading ISR is the interrupt-acknowledge: clear the status AND deassert the level
                    // INTx. MEASURED: only clearing interrupt_status here left irq_pending set, so
                    // irq_actions() kept re-asserting GSI16 forever (100k+ ISR reads = an interrupt
                    // storm that corrupted timing and crashed guests at random kernel addresses).
                    let v = self.core.tp.interrupt_status;
                    self.core.ack_interrupt(v);
                    data[0] = v as u8;
                    for b in data.iter_mut().skip(1) {
                        *b = 0;
                    }
                }
                return;
            }
            pc::Window::DeviceCfg(i) => {
                let cfg = self.core.config_bytes();
                pc::serve_bytes(&cfg, i as usize, data);
                return;
            }
            _ => {}
        }
        for b in data.iter_mut() {
            *b = 0;
        }
    }



    fn config_caps(&self) -> Option<Vec<u8>> {
        // Chain laid out exactly like virtio-blk: COMMON@0x40 -> NOTIFY@0x50 -> ISR@0x64 ->
        // DEVICE_CFG@0x74 -> MSI-X@0x84, all vendor caps in BAR0, MSI-X table+PBA in BAR1.
        Some(pc::build_caps(0, 1, MSIX_ENTRIES as u16, false, false, true))
    }

    fn gsi(&self) -> Option<u32> {
        if self.irq.allow_intx { Some(self.gsi) } else { None }
    }
    fn interrupt_pin(&self) -> u8 {
        if self.irq.allow_intx { 1 } else { 0 }
    } // INTA -> routed to the GPU GSI via ACPI _PRT

    /// Live MSI-X capability bytes (the Message Control enable/function-mask bits the OS writes).
    /// config_caps() returns a static chain; the guest's enable/mask writes must persist and be
    /// readable, or the driver's MSI-X setup never completes. Mirrors virtio-blk.
    fn config_read(&self, off: u8) -> Option<u8> {
        let msix_at: u8 = 0x84;
        if off >= msix_at && off < msix_at + 12 {
            // MSI-X table+PBA live in BAR1 (offset 0 / 0x1000), matching build_caps.
            let c = pc::msix_cap(1, MSIX_ENTRIES as u16, self.msix_enable, self.msix_function_mask);
            return Some(c[(off - msix_at) as usize]);
        }
        None
    }
    fn config_write(&mut self, off: u8, val: u8) {
        let msix_at: u8 = 0x84;
        if off == msix_at + 3 {
            self.msix_enable = val & 0x80 != 0;
            self.msix_function_mask = val & 0x40 != 0;
        }
    }
    fn take_pending_msi(&mut self) -> Option<(u64, u32)> {
        self.pending_msi.take()
    }

    fn irq_actions(&mut self) -> (bool, bool) {
        if !self.irq.allow_intx {
            return (false, false);
        }
        // When the guest has enabled MSI-X we deliver completions as MSIs (raise_queue_msix) and must
        // NOT also drive the legacy INTx line: an MSI-X driver never reads the ISR to clear
        // core.irq_pending, so asserting the GSI would storm forever (and can break Windows bootmgr).
        // Only fall back to INTx when MSI-X is off (e.g. OVMF before it sets up MSI-X).
        if self.msix_enable {
            self.core.irq_pending = false;
            self.core.deassert = false;
            return (false, false);
        }
        let assert = self.core.irq_pending && !self.core.deassert;
        let deassert = std::mem::take(&mut self.core.deassert);
        if deassert {
            self.core.irq_pending = false;
        }
        (assert, deassert)
    }

    fn snapshot_state(&self) -> Option<Vec<u8>> {
        let mut w = crate::snapshot::W::new();
        w.bytes(&self.core.snapshot_bytes());
        w.u16(self.queue_select);
        w.u32(self.gsi);
        pc::write_msix(&mut w, &self.msix_table);
        w.bool(self.msix_enable);
        w.bool(self.msix_function_mask);
        for v in &self.queue_msix_vector { w.u16(*v); }
        match self.pending_msi {
            Some((a, d)) => { w.u8(1); w.u64(a); w.u32(d); }
            None => w.u8(0),
        }
        w.bool(self.vga_compat);
        Some(w.finished())
    }
    fn restore_state(&mut self, b: &[u8]) -> bool {
        let mut r = crate::snapshot::R::new(b);
        let Some(core) = r.bytes() else { return false; };
        if !self.core.restore_bytes(core) { return false; }
        let Some(qs) = r.u16() else { return false; };
        let Some(gsi) = r.u32() else { return false; };
        let mut table = self.msix_table;
        if !pc::read_msix(&mut r, &mut table) { return false; }
        let (Some(me), Some(mfm)) = (r.bool(), r.bool()) else { return false; };
        let (Some(v0), Some(v1)) = (r.u16(), r.u16()) else { return false; };
        let Some(ph) = r.u8() else { return false; };
        let pending_msi = if ph != 0 {
            let (Some(a), Some(d)) = (r.u64(), r.u32()) else { return false; };
            Some((a, d))
        } else { None };
        let Some(vc) = r.bool() else { return false; };
        self.queue_select = qs;
        self.gsi = gsi;
        self.msix_table = table;
        self.msix_enable = me;
        self.msix_function_mask = mfm;
        self.queue_msix_vector = [v0, v1];
        self.pending_msi = pending_msi;
        self.vga_compat = vc;
        true
    }

}

impl<M: GuestMem> PciDevice<M> for VirtioPciGpu {
    fn mmio_write(&mut self, bar: u8, offset: u64, data: &[u8], mem: &M) {
        self.mmio_write_impl(bar, offset, data, mem);
    }
    fn mmio_write_dma(
        &mut self,
        bar: u8,
        offset: u64,
        data: &[u8],
        mem: &crate::virtio_iommu::DmaView<'_, M>,
    ) {
        self.mmio_write_impl(bar, offset, data, mem);
    }
}

impl VirtioPciGpu {
    fn mmio_write_impl<M: GuestMem>(&mut self, bar: u8, offset: u64, data: &[u8], mem: &M) {
        if bar == 1 {
            pc::msix_bar_write(&mut self.msix_table, offset, data);
            return;
        }
        if tracing::enabled!(tracing::Level::DEBUG) {
            let v = data.iter().rev().fold(0u64, |a, &b| (a << 8) | b as u64);
            tracing::debug!(
                off = format!("{:#x}", offset),
                val = format!("{:#x}", v),
                len = data.len(),
                "VWR RAW"
            );
        }
        match pc::classify(offset) {
            pc::Window::Common(o) => {
                self.write_common(o, data)
            }
            pc::Window::Notify(_) => {
                // Queue notify: the written u16 value is the virtqueue index. Service the ring, then
                // deliver the completion MSI-X (Windows' virtio-gpu driver blocks on it).
                let idx = pc::u16_at(data) as u32;
                self.core.notify(idx, mem);
                if (idx as usize) < 2 {
                    self.raise_queue_msix(idx as usize);
                }
            }
            pc::Window::DeviceCfg(coff) => {
                if coff == 4 {
                    // events_clear
                    if let Some(&b) = data.first() {
                        self.core.clear_events(b as u32);
                    }
                }
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pci::PciBridge;

    #[test]
    fn ids_and_caps() {
        let mut br = PciBridge::<vm_memory::GuestMemoryMmap>::new();
        br.add(0, 5, 0, Box::new(VirtioPciGpu::new(16)));
        let id = br.read_config(0, 5, 0, 0x00, 4);
        assert_eq!(id & 0xffff, 0x1AF4);
        assert_eq!((id >> 16) & 0xffff, 0x1050, "virtio-gpu modern");
        // class = display(0x03), subclass other(0x80)
        let cls = br.read_config(0, 5, 0, 0x0a, 2);
        assert_eq!(cls & 0xff, 0x80, "subclass");
        assert_eq!((cls >> 8) & 0xff, 0x03, "class display");
        // cap pointer + first cap type COMMON
        assert_eq!(br.read_config(0, 5, 0, 0x34, 1) & 0xff, 0x40);
        let c0 = br.read_config(0, 5, 0, 0x40, 4);
        assert_eq!(c0 & 0xff, 0x09);
        assert_eq!((c0 >> 24) & 0xff, 1, "COMMON_CFG");
    }
}
