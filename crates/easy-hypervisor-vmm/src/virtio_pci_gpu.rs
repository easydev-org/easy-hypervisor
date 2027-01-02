//! A modern virtio-pci transport for virtio-gpu, wrapping the shared [`GpuCore`].
//!
//! ONE device shape for both `virtio-gpu` and `virtio-vga`: the qemu `-device virtio-vga` memory map
//! (BAR0 = 8 MiB VGA VRAM, BAR2 = modern virtio windows + Bochs DISPI / legacy VGA registers,
//! BAR4 = MSI-X, VGA option ROM in config 0x30). The only difference between the two config names is
//! the PCI class: 0x0380 (`display, other`, what EDK2's Virtio10Dxe requires for the UEFI GOP) or
//! 0x0300 (`display, VGA`, what Android-x86's DRM driver and macOS's IONDRVFramebuffer bind).
//! Firmware option ROMs (SeaBIOS) drive the same device through the legacy VGA ports, so the BIOS
//! and UEFI boot paths no longer need a separate device model.
//!
//! virtio-gpu has TWO virtqueues (controlq 0 + cursorq 1), so num_queues = 2.


use crate::pci::{Bar, PciDevice, PciDeviceInfo};
use crate::virtio_pci_common::{
    self as pc, CommonCfg, CommonWrite, MsixState, QueueSnap,
};
use crate::virtio_gpu::{GpuCore, QUEUE_MAX};
use crate::hv::GuestMem;
use std::sync::Arc;

// BAR0 layout (same silicon as the blk transport).
const BAR0_SIZE: u64 = 0x4000;
const MSIX_BAR_SIZE: u64 = 0x2000;
const MSIX_ENTRIES: usize = 2;

const NUM_QUEUES: u16 = 2;

/// qemu virtio-vga: BAR0 is an 8 MiB VGA VRAM BAR, BAR2 the modern virtio windows, BAR4 MSI-X.
const VGA_VRAM_SIZE: u64 = 8 * 1024 * 1024;
const VGA_DUMMY_BAR: u64 = 0x1000;

pub struct VirtioPciGpu {
    core: GpuCore,
    queue_select: u16,
    gsi: u32,
    /// Shared MSI-X state (table on BAR4, cap at 0x84, 1 config + 2 queue vectors).
    msix: MsixState,
    /// Advertise the VGA-compatible class 0x0300 (BlissOS/Android-x86 DRM driver, macOS, SeaBIOS).
    /// false keeps 0x0380, which OVMF's Virtio10Dxe requires for a 0x1050 device.
    vga_compat: bool,
    /// Interrupt fallback policy (`[irq]`): INTx is exposed/driven only when allow_intx is set.
    irq: crate::pci::IrqPolicy,
    /// virtio-iommu translation for this device (endpoint = PCI BDF, shared state).
    iommu: Option<(u32, std::sync::Arc<std::sync::Mutex<crate::virtio_iommu::IommuState>>)>,
    vram_mem: Option<Arc<vm_memory::GuestMemoryMmap>>,
    vram_base: u64,
    vram_alt: Option<(Arc<vm_memory::GuestMemoryMmap>, u64)>,
    vram: Vec<u8>,
    /// Bochs VBE DISPI register file (shared with stdvga; the VGA BIOS ROM sets a linear mode here).
    dispi: crate::vga::BochsDispi,
    /// Legacy VGA register file (CRTC / sequencer / graphics / attribute / DAC / misc) shared with
    /// stdvga; firmware option ROMs and OS loaders program it to finish a VBE mode.
    regs: crate::vga::VgaRegs,
}


impl VirtioPciGpu {
    pub fn new(gsi: u32) -> Self { Self::with_size(gsi, crate::virtio_gpu::DEFAULT_W, crate::virtio_gpu::DEFAULT_H) }
    pub fn with_size(gsi: u32, w: u32, h: u32) -> Self { Self::with_size_mode(gsi, w, h, false) }
    /// `vga_compat` advertises the VGA-compatible class 0x0300; otherwise 0x0380 (UEFI GOP).
    pub fn with_size_mode(gsi: u32, w: u32, h: u32, vga_compat: bool) -> Self {
        VirtioPciGpu {
            core: GpuCore::with_size(w, h),
            queue_select: 0,
            gsi,
            msix: MsixState::new(4, 0x84, MSIX_ENTRIES, 2),
            vga_compat,
            irq: crate::pci::IrqPolicy::default(),
            iommu: None,
            vram_mem: None,
            vram_base: 0,
            vram_alt: None,
            vram: vec![0u8; VGA_VRAM_SIZE as usize],
            dispi: crate::vga::BochsDispi::with_size(w, h, 0x41),
            regs: crate::vga::VgaRegs::default(),
        }
    }

    /// Build the same device with a RAM-backed 8 MiB BAR0 VRAM (macOS WindowServer / qemu
    /// `-device virtio-vga,ramfb` shape): pixel writes become plain guest-RAM stores.
    pub fn with_vga(
        gsi: u32,
        w: u32,
        h: u32,
        mem: Option<Arc<vm_memory::GuestMemoryMmap>>,
        base: u64,
        alt: Option<(Arc<vm_memory::GuestMemoryMmap>, u64)>,
    ) -> Self {
        Self::with_vga_class(gsi, w, h, mem, base, alt, true)
    }

    /// Unified device with a RAM-backed BAR0 and an explicit PCI class choice
    /// (`vga_class=true` -> 0x0300, else 0x0380).
    pub fn with_vga_class(
        gsi: u32,
        w: u32,
        h: u32,
        mem: Option<Arc<vm_memory::GuestMemoryMmap>>,
        base: u64,
        alt: Option<(Arc<vm_memory::GuestMemoryMmap>, u64)>,
        vga_class: bool,
    ) -> Self {
        let mut g = Self::with_size_mode(gsi, w, h, vga_class);
        g.vram_mem = mem;
        g.vram_base = base;
        g.vram_alt = alt;
        if g.vram_mem.is_some() {
            g.vram = Vec::new();
        }
        g
    }

    fn vga_vram(&self, off: u64, len: usize) -> Vec<u8> {
        if let Some(m) = &self.vram_mem {
            use vm_memory::{Bytes, GuestAddress};
            let mut buf = vec![0u8; len];
            let gpa = self.vram_base + off;
            let primary = m.read_slice(&mut buf, GuestAddress(gpa)).is_ok();
            if let Some((am, ab)) = &self.vram_alt {
                let mut alt_buf = vec![0u8; len];
                if am.read_slice(&mut alt_buf, GuestAddress(ab + off)).is_ok() {
                    let nz_a = alt_buf.iter().filter(|&&b| b != 0).count();
                    let nz_p = buf.iter().filter(|&&b| b != 0).count();
                    if nz_a > nz_p {
                        return alt_buf;
                    }
                }
            }
            if primary { return buf; }
            return vec![0u8; len];
        }
        let o = off as usize;
        self.vram.get(o..o.saturating_add(len)).map(|s| s.to_vec())
            .unwrap_or_else(|| vec![0u8; len])
    }

    fn vga_vram_write(&mut self, off: u64, data: &[u8]) {
        if let Some(m) = &self.vram_mem {
            use vm_memory::{Bytes, GuestAddress};
            let gpa = self.vram_base + off;
            let _ = m.write_slice(data, GuestAddress(gpa));
            return;
        }
        let o = off as usize;
        if let Some(dst) = self.vram.get_mut(o..o.saturating_add(data.len())) {
            dst.copy_from_slice(data);
        }
    }

    /// Window classification in virtio-vga mode: the modern windows live at the end of BAR2 so the
    /// first 0x1000 bytes stay free for stdvga MMIO (DISPI at 0x500, legacy ports at 0x400).
    fn classify_win(&self, offset: u64) -> pc::Window {
        let win = |base: u64, len: u64| -> Option<u64> {
            if offset >= base && offset < base + len { Some(offset - base) } else { None }
        };
        if let Some(o) = win(0x1000, 0x800) { pc::Window::Common(o) }
        else if let Some(o) = win(0x3000, 0x1000) { pc::Window::Notify(o) }
        else if let Some(o) = win(0x1800, 0x800) { pc::Window::Isr(o) }
        else if let Some(o) = win(0x2000, 0x1000) { pc::Window::DeviceCfg(o) }
        else { pc::Window::Other }
    }

    /// Deliver the virtqueue-completion MSI-X for `qidx`, if MSI-X is enabled and a vector is mapped.
    /// MEASURED (qemu baseline): Windows' virtio-gpu driver enables MSI-X and blocks on the
    /// completion interrupt after each control command. Without this the driver hung after the first
    /// few commands (20 commands then a black screen, 100% CPU spin).
    fn raise_queue_msix(&mut self, qidx: usize) {
        self.msix.raise_queue(qidx);
    }

    /// Share the framebuffer with a display backend (VNC).
    pub fn shared_fb(&self) -> crate::virtio_gpu::SharedFb {
        self.core.shared_fb()
    }


    /// Republish the virtio-vga BAR0 VRAM into the shared framebuffer (BGRA, W x H from DISPI).
    /// Called by the daemon's screen API through `PciDeviceInfo::refresh_display`.
    fn refresh_vga_display(&self) {
        let w = self.dispi.regs[1] as u32;
        let h = self.dispi.regs[2] as u32;
        let bpp = self.dispi.regs[3] as u32;
        if w == 0 || h == 0 || bpp == 0 {
            return;
        }
        let need = (w as usize) * (h as usize) * (bpp as usize / 8);
        let mut src = vec![0u8; need];
        let mut have = false;
        if let Some(mem) = &self.vram_mem {
            use vm_memory::{Bytes, GuestAddress};
            if mem.read_slice(&mut src, GuestAddress(self.vram_base)).is_ok() {
                have = true;
                if let Some((am, ab)) = &self.vram_alt {
                    let mut alt = vec![0u8; need];
                    if am.read_slice(&mut alt, GuestAddress(*ab)).is_ok() {
                        let nz_a = alt.iter().filter(|&&b| b != 0).count();
                        let nz_p = src.iter().filter(|&&b| b != 0).count();
                        if nz_a > nz_p {
                            src = alt;
                        }
                    }
                }
            }
        } else {
            let n = need.min(self.vram.len());
            src[..n].copy_from_slice(&self.vram[..n]);
            have = true;
        }
        if !have {
            return;
        }
        // A guest driving the virtio-gpu driver (virtqueue TRANSFER_TO_HOST_2D) never writes the VGA
        // VRAM window: its pixels are already published to the shared framebuffer by GpuCore. Only
        // overwrite the shared framebuffer from VRAM when the VGA window actually holds a frame.
        if src.iter().all(|&b| b == 0) {
            return;
        }
        if crate::envcfg::flag("EASY_HYPERVISOR_VGA_DUMP") {
            let nz = src.iter().filter(|&&b| b != 0).count();
            tracing::info!(w, h, bpp, nz, base = format!("{:#x}", self.vram_base), "virtio-vga: refresh_vga window stats");
        }
        let fb = self.core.shared_fb();
        let mut fb = match fb.lock() {
            Ok(g) => g,
            Err(e) => e.into_inner(),
        };
        if fb.pixels.len() != (w * h * 4) as usize {
            fb.pixels.resize((w * h * 4) as usize, 0);
        }
        fb.width = w;
        fb.height = h;
        match bpp {
            32 => {
                let n = ((w * h * 4) as usize).min(src.len());
                fb.pixels[..n].copy_from_slice(&src[..n]);
            }
            24 => {
                for i in 0..(w * h) as usize {
                    let s = i * 3;
                    if s + 2 >= src.len() { break; }
                    let d = i * 4;
                    fb.pixels[d] = src[s + 2];
                    fb.pixels[d + 1] = src[s + 1];
                    fb.pixels[d + 2] = src[s];
                    fb.pixels[d + 3] = 0xff;
                }
            }
            _ => {}
        }
        fb.generation = fb.generation.wrapping_add(1);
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
            size: if q.num == 0 { QUEUE_MAX } else { q.num },
            ready: q.ready,
            msix_vector: self.msix.queue_vectors.get(qi).copied().unwrap_or(0xffff),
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
                    if qi < self.msix.queue_vectors.len() { self.msix.queue_vectors[qi] = v; }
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
    fn refresh_display(&self) {
        self.refresh_vga_display();
    }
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
    /// Warm reset (0xCF9): return the virtio transport to power-on state.
    fn reset(&mut self) {
        self.core.set_status(0);
        self.core.tp = crate::virtio_mmio::Transport::new();
        self.core.irq_pending = false;
        self.core.deassert = false;
        let _ = crate::virtio_pci_common::reset_common(&mut self.msix);
        self.queue_select = 0;
    }
    fn set_irq_policy(&mut self, policy: crate::pci::IrqPolicy) {
        self.irq = policy;
    }
    fn vga_dispi(&mut self, is_index: bool, write: bool, val: u16) -> Option<u16> {
        if is_index {
            if write {
                self.dispi.index = val;
            }
            return Some(0);
        }
        if write {
            if let Some((w, h, bpp)) = self.dispi.write(val) {
                self.apply_vga_mode(w, h, bpp);
            }
            Some(0)
        } else {
            Some(self.dispi.read())
        }
    }

    fn vga_io(&mut self, port: u16, write: bool, val: u8) -> Option<u8> {
        self.regs.legacy_io(port, write, val)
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
    fn expansion_rom(&self) -> Option<&'static [u8]> {
        // VGA option ROM with a VBE mode table (SeaVGABIOS). Exposed only in the VGA-compatible
        // shape (class 0x0300, qemu `-device virtio-vga`): the UEFI-GOP shape (0x0380, qemu
        // `virtio-gpu-pci`) has no ROM so OVMF never runs vgabios against it.
        if self.vga_compat {
            Some(include_bytes!("../res/vgabios-virtio.bin"))
        } else {
            None
        }
    }
    fn rom_bar(&self) -> u32 {
        // High staging copy of the vgabios (see VGA_ROM_STAGE_ADDR), required by SeaBIOS's
        // map_pcirom() (it rejects ROM BARs below 20 MiB).
        if self.vga_compat { crate::vga::VGA_ROM_STAGE_ADDR as u32 } else { 0 }
    }
    fn bars(&self) -> Vec<Bar> {
        // qemu virtio-vga: BAR0 = 8 MiB VGA VRAM, BAR2 = modern virtio windows + DISPI/legacy VGA,
        // BAR4 = MSI-X (BAR1/BAR3 placeholders keep the indices; ROM is config 0x30).
        let mut b0 = Bar::mem(VGA_VRAM_SIZE);
        if self.vram_mem.is_some() {
            b0.base = self.vram_base;
        }
        vec![
            b0,
            Bar::mem(VGA_DUMMY_BAR),
            Bar::mem(BAR0_SIZE),
            Bar::mem(VGA_DUMMY_BAR),
            Bar::mem(MSIX_BAR_SIZE),
        ]
    }

    fn mmio_read(&mut self, bar: u8, offset: u64, data: &mut [u8]) {
        let (modern_bar, msix_bar) = (2u8, 4u8);
        if bar == 0 {
            let bytes = self.vga_vram(offset, data.len());
            data.copy_from_slice(&bytes);
            return;
        }
        if bar == msix_bar {
            self.msix.bar_read(offset, data);
            return;
        }
        if bar == 2 && (0x400..0x4e0).contains(&offset) {
            // qemu pci_std_vga_mmio_region_init: 0x400 = VGA ports 0x3C0.. remapped.
            let base = (offset - 0x400) as u16 + 0x3c0;
            for (k, b) in data.iter_mut().enumerate() {
                *b = self.regs.legacy_io(base + k as u16, false, 0).unwrap_or(0xff);
            }
            return;
        }
        if bar == 2 && offset >= 0x500 && offset < 0x1000 {
            // qemu virtio-vga stdvga MMIO window: DISPI register at 0x500 + (reg<<1).
            for (i, b) in data.iter_mut().enumerate() {
                let off = offset + i as u64;
                let reg = ((off - 0x500) >> 1) as u16;
                self.dispi.index = reg;
                let v = self.dispi.read();
                *b = if off & 1 == 0 { (v & 0xff) as u8 } else { (v >> 8) as u8 };
            }
            return;
        }
        if bar != modern_bar {
            for b in data.iter_mut() { *b = 0; }
            return;
        }
        if tracing::enabled!(tracing::Level::DEBUG) {
            tracing::debug!(off = format!("{:#x}", offset), len = data.len(), "VRD RAW");
        }
        match self.classify_win(offset) {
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
        // DEVICE_CFG@0x74 -> MSI-X@0x84. In virtio-vga mode the modern windows live at the END of
        // BAR2 (common 0x1000, isr 0x1800, device 0x2000, notify 0x3000, multiplier 4) so the first
        // 0x1000 bytes hold the stdvga MMIO registers (DISPI at 0x500); MSI-X is on BAR4.
        Some(pc::build_caps_at(
            2, 4, MSIX_ENTRIES as u16, false, false, true,
            0x1000, 0x3000, 0x1800, 0x2000, 4, 0x40, 0x800, &[],
        ))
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
        self.msix.read_cap(off)
    }
    fn config_write(&mut self, off: u8, val: u8) {
        self.msix.write_cap(off, val);
    }
    fn take_pending_msi(&mut self) -> Option<(u64, u32)> {
        self.msix.take_pending()
    }

    fn irq_actions(&mut self) -> (bool, bool) {
        if !self.irq.allow_intx {
            return (false, false);
        }
        // When the guest has enabled MSI-X we deliver completions as MSIs (raise_queue_msix) and must
        // NOT also drive the legacy INTx line: an MSI-X driver never reads the ISR to clear
        // core.irq_pending, so asserting the GSI would storm forever (and can break Windows bootmgr).
        // Only fall back to INTx when MSI-X is off (e.g. OVMF before it sets up MSI-X).
        if self.msix.enable {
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
    fn intx_level(&self) -> bool {
        self.irq.allow_intx && !self.msix.enable && self.core.irq_pending
    }

    fn snapshot_state(&self) -> Option<Vec<u8>> {
        let mut w = crate::snapshot::W::new();
        w.bytes(&self.core.snapshot_bytes());
        w.u16(self.queue_select);
        w.u32(self.gsi);
        // Shared MSI-X snapshot state (virtio_pci_common::write_msix_state), same helper as the
        // generic VirtioPci and virtio-net shells.
        pc::write_msix_state(&mut w, &self.msix);
        w.bool(self.vga_compat);
        // vga-compat state (unified device): DISPI + legacy VGA registers.
        self.dispi.snapshot_into(&mut w);
        self.regs.snapshot_into(&mut w);
        Some(w.finished())
    }
    fn restore_state(&mut self, b: &[u8]) -> bool {
        let mut r = crate::snapshot::R::new(b);
        let Some(core) = r.bytes() else { return false; };
        if !self.core.restore_bytes(core) { return false; }
        let Some(qs) = r.u16() else { return false; };
        let Some(gsi) = r.u32() else { return false; };
        // Try the shared MSI-X state format first; if it does not parse (legacy EESNAP06 blob
        // that wrote the table first without a config vector / vector count), re-parse the
        // legacy layout from the same offset.
        let msix_pos = r.1;
        let parsed = pc::read_msix_state(&mut r, self.msix.table.len())
            .filter(|(_, _, _, _, qv, _)| qv.len() == self.msix.queue_vectors.len());
        let (mc, me, mfm, table, qvs, pending_msi, vc) = match parsed {
            Some((mc, me, mfm, table, qv, pmsi)) => {
                let Some(vc) = r.bool() else { return false; };
                (mc, me, mfm, table, qv, pmsi, vc)
            }
            None => {
                let mut r = crate::snapshot::R::new(&b[msix_pos..]);
                let mut table = self.msix.table.clone();
                if !pc::read_msix(&mut r, &mut table) { return false; }
                let (Some(me), Some(mfm)) = (r.bool(), r.bool()) else { return false; };
                let (Some(v0), Some(v1)) = (r.u16(), r.u16()) else { return false; };
                let Some(ph) = r.u8() else { return false; };
                let pmsi = if ph != 0 {
                    let (Some(a), Some(d)) = (r.u64(), r.u32()) else { return false; };
                    vec![(a, d)]
                } else { Vec::new() };
                let Some(vc) = r.bool() else { return false; };
                // Legacy restore: also parse the trailing VGA state from this reader.
                let mut dispi = self.dispi.clone();
                let mut regs = self.regs.clone();
                if let Some(d) = crate::vga::BochsDispi::restore_from(&mut r) {
                    dispi = d;
                    match crate::vga::VgaRegs::restore_from(&mut r) {
                        Some(g) => regs = g,
                        None => return false,
                    }
                }
                self.dispi = dispi;
                self.regs = regs;
                self.queue_select = qs;
                self.gsi = gsi;
                self.msix.table = table;
                self.msix.enable = me;
                self.msix.function_mask = mfm;
                self.msix.queue_vectors = vec![v0, v1];
                self.msix.pending = pmsi;
                self.vga_compat = vc;
                return true;
            }
        };
        // Optional trailing vga-compat state (kept optional so older EESNAP06 device blobs restore).
        let mut dispi = self.dispi.clone();
        let mut regs = self.regs.clone();
        if let Some(d) = crate::vga::BochsDispi::restore_from(&mut r) {
            dispi = d;
            match crate::vga::VgaRegs::restore_from(&mut r) {
                Some(g) => regs = g,
                None => return false,
            }
        }
        self.dispi = dispi;
        self.regs = regs;
        self.queue_select = qs;
        self.gsi = gsi;
        self.msix.config_vector = mc;
        self.msix.table = table;
        self.msix.enable = me;
        self.msix.function_mask = mfm;
        self.msix.queue_vectors = qvs;
        self.msix.pending = pending_msi;
        self.vga_compat = vc;
        true
    }

}

impl VirtioPciGpu {
    /// Commit a VGA mode set (DISPI ENABLE): resize/clear the shared framebuffer so the next
    /// `refresh_display()` publishes the new geometry, and make sure the legacy VGA regs / GpuCore
    /// still see a sane surface.
    fn apply_vga_mode(&mut self, w: u32, h: u32, bpp: u32) {
        tracing::info!(w, h, bpp, "virtio-vga: DISPI mode set");
        let fb = self.core.shared_fb();
        let mut fb = match fb.lock() {
            Ok(g) => g,
            Err(e) => e.into_inner(),
        };
        fb.width = w;
        fb.height = h;
        fb.pixels = vec![0u8; (w * h * 4) as usize];
        fb.generation = fb.generation.wrapping_add(1);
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
        let (modern_bar, msix_bar) = (2u8, 4u8);
        if bar == 0 {
            self.vga_vram_write(offset, data);
            return;
        }
        if bar == msix_bar {
            self.msix.bar_write(offset, data);
            return;
        }
        if bar == 2 && (0x400..0x4e0).contains(&offset) {
            let base = (offset - 0x400) as u16 + 0x3c0;
            for (k, b) in data.iter().enumerate() {
                let _ = self.regs.legacy_io(base + k as u16, true, *b);
            }
            return;
        }
        if bar == 2 && offset >= 0x500 && offset < 0x1000 {
            // qemu virtio-vga stdvga MMIO window: DISPI register at 0x500 + (reg<<1).
            let mut i = 0usize;
            while i < data.len() {
                let off = offset + i as u64;
                if off >= 0x500 && off & 1 == 0 {
                    let reg = ((off - 0x500) >> 1) as u16;
                    let hi = if i + 1 < data.len() { data[i + 1] as u16 } else { 0 };
                    let v = (data[i] as u16) | (hi << 8);
                    self.dispi.index = reg;
                    if let Some((w, h, bpp)) = self.dispi.write(v) {
                        self.apply_vga_mode(w, h, bpp);
                    }
                    i += 2;
                } else {
                    i += 1;
                }
            }
            return;
        }
        if bar != modern_bar {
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
        match self.classify_win(offset) {
            pc::Window::Common(o) => {
                self.write_common(o, data)
            }
            pc::Window::Notify(_) => {
                // Queue notify: the written u16 value is the virtqueue index. Service the ring, then
                // deliver the completion MSI-X (Windows' virtio-gpu driver blocks on it).
                let idx = pc::u16_at(data) as u32;
                self.core.notify(idx, mem);
                // The core's notify_queue already applied the shared virtio_should_notify gate
                // (Ring::notify_used_event) and set irq_pending only when the driver wants an
                // interrupt; deliver the MSI-X for that queue now.
                if (idx as usize) < 2 && self.core.irq_pending {
                    self.raise_queue_msix(idx as usize);
                    self.core.irq_pending = false;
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
    fn unified_vga_shape_and_class_switch() {
        // One device shape: qemu virtio-vga's 5 BARs (8 MiB VRAM BAR0, modern windows on BAR2,
        // MSI-X on BAR4). The class is the only difference: 0x0380 for UEFI GOP, 0x0300 + VGA ROM
        // for BIOS/Android/macOS.
        let uefi = VirtioPciGpu::new(16);
        assert_eq!(uefi.class(), (0x03, 0x80, 0x00));
        assert!(uefi.expansion_rom().is_none(), "no ROM in the UEFI-GOP shape");
        let bars = uefi.bars();
        assert_eq!(bars.len(), 5, "virtio-vga BAR layout");
        assert_eq!(bars[0].size, VGA_VRAM_SIZE);
        assert_eq!(bars[2].size, BAR0_SIZE);
        assert_eq!(bars[4].size, MSIX_BAR_SIZE);

        let mut vga = VirtioPciGpu::with_size_mode(16, 640, 480, true);
        assert_eq!(vga.class(), (0x03, 0x00, 0x00));
        assert!(vga.expansion_rom().is_some(), "VGA-compat shape exposes the option ROM");
        assert_eq!(vga.rom_bar(), crate::vga::VGA_ROM_STAGE_ADDR as u32);

        // Legacy VGA registers + DISPI are decoded on the unified device.
        assert_eq!(vga.vga_dispi(true, true, 1), Some(0)); // select XRES
        assert_eq!(vga.vga_dispi(false, true, 1024), Some(0));
        assert_eq!(vga.vga_dispi(true, true, 2), Some(0)); // select YRES
        assert_eq!(vga.vga_dispi(false, true, 768), Some(0));
        assert_eq!(vga.vga_dispi(true, true, 3), Some(0)); // select BPP
        assert_eq!(vga.vga_dispi(false, true, 32), Some(0));
        assert_eq!(vga.vga_dispi(true, true, 4), Some(0)); // ENABLE
        assert_eq!(vga.vga_dispi(false, true, 0x41), Some(0));
        assert_eq!(vga.vga_dispi(true, true, 1), Some(0)); // re-select XRES
        assert_eq!(vga.vga_dispi(false, false, 0), Some(1024), "XRES committed");
        // CRTC index/data through the legacy port hook (0x3D4/0x3D5).
        assert_eq!(vga.vga_io(0x3D4, true, 0x0C), Some(0));
        assert_eq!(vga.vga_io(0x3D5, true, 0x55), Some(0));
        assert_eq!(vga.vga_io(0x3D4, true, 0x0C), Some(0));
        assert_eq!(vga.vga_io(0x3D5, false, 0), Some(0x55));
    }

    #[test]
    fn snapshot_roundtrip_keeps_dispi_and_legacy_regs() {
        let mut d = VirtioPciGpu::with_size_mode(16, 800, 600, true);
        assert_eq!(d.vga_dispi(true, true, 1), Some(0));
        assert_eq!(d.vga_dispi(false, true, 800), Some(0));
        assert_eq!(d.vga_dispi(true, true, 4), Some(0));
        assert_eq!(d.vga_dispi(false, true, 0x41), Some(0));
        assert_eq!(d.vga_io(0x3D4, true, 0x0D), Some(0));
        assert_eq!(d.vga_io(0x3D5, true, 0x42), Some(0));
        let b = d.snapshot_state().unwrap();
        let mut d2 = VirtioPciGpu::with_size_mode(16, 640, 480, true);
        assert!(d2.restore_state(&b));
        assert_eq!(d2.vga_dispi(true, true, 1), Some(0));
        assert_eq!(d2.vga_dispi(false, false, 0), Some(800));
        assert_eq!(d2.vga_io(0x3D4, true, 0x0D), Some(0));
        assert_eq!(d2.vga_io(0x3D5, false, 0), Some(0x42));
    }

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
