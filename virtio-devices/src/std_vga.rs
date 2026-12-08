// Copyright © 2026 Intel Corporation
//
// SPDX-License-Identifier: Apache-2.0
//

//! A Bochs-compatible standard VGA PCI device (vendor 0x1234, device 0x1111),
//! laid out to match what `OvmfPkg/QemuVideoDxe` expects for the
//! `QEMU_VIDEO_BOCHS_MMIO` variant, so that UEFI firmware can drive it and
//! publish a linear GOP framebuffer. Guests such as NetBSD (efifb) and illumos
//! then display through the firmware GOP, exactly as they do under qemu with
//! `-device virtio-vga` / `-vga std`.
//!
//! PCI BAR layout (matches QemuVideoDxe QEMU_VIDEO_BOCHS_MMIO):
//!   BAR1: framebuffer VRAM (guest writes pixels; = GOP FrameBufferBase)
//!   BAR2: MMIO register window:
//!           0x500 + (reg<<1)  : Bochs VBE registers (16-bit)
//!           0x400..0x41f      : legacy VGA ports 0x3c0-0x3df (byte)
//!
//! The framebuffer lives in a guest-owned memfd region (registered as a KVM
//! memory slot, like virtio-pmem) placed at the BAR1 address, so guest writes
//! hit RAM with no exit. A repaint thread copies it to the shared VNC
//! framebuffer.

use std::any::Any;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::thread;
use std::time::Duration;

use pci::{
    PciBarConfiguration, PciBarPrefetchable, PciBarRegionType, PciClassCode, PciConfiguration,
    PciDevice, PciDeviceError, PciDisplaySubclass, PciHeaderType, PciProgrammingInterface,
};
use vm_allocator::{AddressAllocator, SystemAllocator};
use vm_device::BusDevice;

use crate::gpu::SharedFb;

/// Programming interface value 0x01 (non "VGA-compatible" IF) so that
/// QemuVideoDxe's `IS_PCI_VGA` check (which requires VGA legacy I/O, absent
/// here) does not reject the device before it uses the MMIO interface.
struct StdVgaProgrammingInterface;
impl PciProgrammingInterface for StdVgaProgrammingInterface {
    fn get_register_value(&self) -> u8 {
        0x01
    }
}

pub const STD_VGA_VENDOR_ID: u16 = 0x1234;
pub const STD_VGA_DEVICE_ID: u16 = 0x1111;

/// BAR indices matching QemuVideoDxe's QEMU_VIDEO_BOCHS_MMIO.
pub const PCI_VGA_FB_BAR: usize = 0; // BAR0: framebuffer VRAM (matches qemu -vga std)
pub const PCI_VGA_MMIO_BAR: usize = 2; // BAR2: VBE + VGA port MMIO window
pub const PCI_VGA_FB_SIZE: u64 = 16 * 1024 * 1024; // 16 MiB VRAM
pub const PCI_VGA_MMIO_SIZE: u64 = 4096;

/// VBE register offsets inside the MMIO window (BAR2).
const VBE_MMIO_BASE: u64 = 0x500;
/// Legacy VGA port 0x3c0 is exposed at BAR2 offset 0x400.
const VGA_PORT_BASE: u64 = 0x400;
const VGA_PORT_3C0: u64 = 0x3c0;

const VBE_DISPI_INDEX_ID: u16 = 0;
const VBE_DISPI_INDEX_XRES: u16 = 1;
const VBE_DISPI_INDEX_YRES: u16 = 2;
const VBE_DISPI_INDEX_BPP: u16 = 3;
const VBE_DISPI_INDEX_ENABLE: u16 = 4;
const VBE_DISPI_INDEX_VIRT_WIDTH: u16 = 6;
const VBE_DISPI_INDEX_VIRT_HEIGHT: u16 = 7;
const VBE_DISPI_INDEX_X_OFFSET: u16 = 8;
const VBE_DISPI_INDEX_Y_OFFSET: u16 = 9;
const VBE_DISPI_INDEX_VIDEO_MEMORY_64K: u16 = 0x0a;
const VBE_DISPI_ENABLED: u16 = 0x01;
const VBE_DISPI_ID5: u16 = 0xb0c5;

#[derive(Default)]
pub struct VgaRegs {
    misc_output: u8,
    seq_index: u8,
    seq: [u8; 8],
    crtc_index: u8,
    crtc: [u8; 32],
    gfx_index: u8,
    gfx: [u8; 16],
    attr_index: u8,
    attr: [u8; 32],
    dac_mask: u8,
    vbe_index: u16,
    vbe_xres: u16,
    vbe_yres: u16,
    vbe_bpp: u16,
    vbe_enable: u16,
    vbe_virt_width: u16,
    vbe_virt_height: u16,
    vbe_x_offset: u16,
    vbe_y_offset: u16,
}

impl VgaRegs {
    fn vga_read(&self, port: u16) -> u8 {
        match port {
            0x3c0 => self.attr_index,
            0x3c1 => self.attr[self.attr_index as usize & 31],
            0x3c2 => self.misc_output,
            0x3c4 => self.seq_index,
            0x3c5 => self.seq[self.seq_index as usize & 7],
            0x3c7 | 0x3c8 | 0x3c9 => 0,
            0x3ca => self.misc_output,
            0x3cc => self.misc_output,
            0x3ce => self.gfx_index,
            0x3cf => self.gfx[self.gfx_index as usize & 15],
            0x3d4 => self.crtc_index,
            0x3d5 => self.crtc[self.crtc_index as usize & 31],
            0x3da => 0x09,
            _ => 0xff,
        }
    }

    fn vga_write(&mut self, port: u16, v: u8) {
        match port {
            0x3c0 => self.attr_index = v & 31,
            0x3c1 => self.attr[self.attr_index as usize & 31] = v,
            0x3c2 | 0x3ca | 0x3cc => self.misc_output = v,
            0x3c4 => self.seq_index = v & 7,
            0x3c5 => self.seq[self.seq_index as usize & 7] = v,
            0x3ce => self.gfx_index = v & 15,
            0x3cf => self.gfx[self.gfx_index as usize & 15] = v,
            0x3d4 => self.crtc_index = v & 31,
            0x3d5 => self.crtc[self.crtc_index as usize & 31] = v,
            _ => {}
        }
    }
}

pub struct StdVga {
    config: PciConfiguration,
    pub vga: Arc<Mutex<VgaRegs>>,
    fb: SharedFb,
    vram: Arc<Mutex<Vec<u8>>>,
    running: Arc<AtomicBool>,
    bdf: pci::PciBdf,
    fb_bar_base: Option<u64>,
    mmio_bar_base: Option<u64>,
}

impl StdVga {
    pub fn new(bdf: pci::PciBdf, fb: SharedFb) -> Self {
        let mut config = PciConfiguration::new(
            STD_VGA_VENDOR_ID,
            STD_VGA_DEVICE_ID,
            0,
            PciClassCode::DisplayController,
            &PciDisplaySubclass::VgaCompatible,
            Some(&StdVgaProgrammingInterface),
            PciHeaderType::Device,
            STD_VGA_VENDOR_ID,
            STD_VGA_DEVICE_ID,
            None,
            None,
        );

        StdVga {
            config,
            vga: Arc::new(Mutex::new(VgaRegs::default())),
            fb,
            vram: Arc::new(Mutex::new(vec![0u8; PCI_VGA_FB_SIZE as usize])),
            running: Arc::new(AtomicBool::new(true)),
            bdf,
            fb_bar_base: None,
            mmio_bar_base: None,
        }
    }

    pub fn set_bar_bases(&mut self, fb_base: u64, mmio_base: u64) {
        self.fb_bar_base = Some(fb_base);
        self.mmio_bar_base = Some(mmio_base);
    }

    /// Repaint thread: copy the VRAM backing into the shared VNC framebuffer.
    pub fn spawn_repaint(&self) {
        let fb = self.fb.clone();
        let vga = self.vga.clone();
        let vram = self.vram.clone();
        let running = self.running.clone();
        thread::Builder::new()
            .name("std-vga-repaint".into())
            .spawn(move || {
                while running.load(Ordering::Relaxed) {
                    thread::sleep(Duration::from_millis(33));
                    let (w, h, stride) = {
                        let r = vga.lock().unwrap_or_else(|e| e.into_inner());
                        let w = r.vbe_xres as usize;
                        let h = r.vbe_yres as usize;
                        let sw = if r.vbe_virt_width as usize > w { r.vbe_virt_width as usize } else { w };
                        (w, h, sw)
                    };
                    if w == 0 || h == 0 { continue; }
                    let need = w * h * 4;
                    let src_len = stride * h * 4;
                    let v = vram.lock().unwrap_or_else(|e| e.into_inner());
                    if need > v.len() || src_len > v.len() { continue; }
                    let mut f = fb.lock().unwrap_or_else(|e| e.into_inner());
                    if f.width as usize != w || f.height as usize != h {
                        f.width = w as u32; f.height = h as u32;
                    }
                    // Copy row by row honouring the VBE virtual stride.
                    let row_bytes = w * 4;
                    let stride_bytes = stride * 4;
                    if f.pixels.len() != need {
                        f.pixels.resize(need, 0);
                    }
                    let mut changed = false;
                    for y in 0..h {
                        let s0 = y * stride_bytes;
                        let d0 = y * row_bytes;
                        if f.pixels[d0..d0 + row_bytes] != v[s0..s0 + row_bytes] {
                            f.pixels[d0..d0 + row_bytes].copy_from_slice(&v[s0..s0 + row_bytes]);
                            changed = true;
                        }
                    }
                    if changed { f.generation = f.generation.wrapping_add(1); }
                }
            })
            .expect("spawn std-vga repaint");
    }

    /// Repaint from a memfd-backed framebuffer (BAR0 is KVM RAM).
    pub fn spawn_repaint_memfd(&self, file: std::fs::File, size: u64) {
        let fb = self.fb.clone();
        let vga = self.vga.clone();
        let running = self.running.clone();
        thread::Builder::new().name("std-vga-repaint".into()).spawn(move || {
            let ptr = unsafe { libc::mmap(std::ptr::null_mut(), size as usize, libc::PROT_READ,
                libc::MAP_SHARED, std::os::fd::AsRawFd::as_raw_fd(&file), 0) };
            if ptr == libc::MAP_FAILED { return; }
            let base = ptr as *const u8;
            while running.load(Ordering::Relaxed) {
                thread::sleep(Duration::from_millis(33));
                let (w, h, stride, xoff, yoff) = { let r = vga.lock().unwrap_or_else(|e| e.into_inner());
                    let w = r.vbe_xres as usize; let h = r.vbe_yres as usize;
                    let sw = if r.vbe_virt_width as usize > w { r.vbe_virt_width as usize } else { w };
                    (w, h, sw, r.vbe_x_offset as usize, r.vbe_y_offset as usize) };
                if w == 0 || h == 0 { continue; }
                let row_bytes = w * 4;
                let stride_bytes = stride * 4;
                let need = row_bytes * h;
                let src_len = (stride_bytes * (yoff + h)).max(stride_bytes * h);
                if (src_len as u64) > size { continue; }
                let slice = unsafe { std::slice::from_raw_parts(base, src_len) };
                let row0 = yoff * stride_bytes + xoff * 4;
                static RC: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
                let rc = RC.fetch_add(1, Ordering::Relaxed);
                if rc % 90 == 0 { let nz = slice.iter().filter(|&&b| b!=0).count();
                    eprintln!("EASYSTDVGA repaint nz={nz} {w}x{h} stride={stride}"); }
                let mut f = fb.lock().unwrap_or_else(|e| e.into_inner());
                if f.width as usize != w || f.height as usize != h { f.width=w as u32; f.height=h as u32; }
                if f.pixels.len() != need { f.pixels.resize(need, 0); }
                let mut changed = false;
                for y in 0..h {
                    let s0 = row0 + y * stride_bytes; let d0 = y * row_bytes;
                    if s0 + row_bytes <= slice.len() && f.pixels[d0..d0+row_bytes] != slice[s0..s0+row_bytes] {
                        f.pixels[d0..d0+row_bytes].copy_from_slice(&slice[s0..s0+row_bytes]); changed = true;
                    }
                }
                if changed { f.generation = f.generation.wrapping_add(1); }
            }
            unsafe { libc::munmap(ptr, size as usize); }
        }).expect("spawn std-vga repaint");
    }
}

impl Drop for StdVga {
    fn drop(&mut self) {
        self.running.store(false, Ordering::Relaxed);
    }
}

impl PciDevice for StdVga {
    fn allocate_bars(
        &mut self,
        _allocator: &mut SystemAllocator,
        mmio32_allocator: &mut AddressAllocator,
        _mmio64_allocator: &mut AddressAllocator,
        _resources: Option<Vec<vm_device::Resource>>,
    ) -> Result<Vec<PciBarConfiguration>, PciDeviceError> {
        let fb_addr = match self.fb_bar_base {
            Some(b) => b,
            None => mmio32_allocator
                .allocate(None, PCI_VGA_FB_SIZE, Some(0x0100_0000))
                .ok_or(PciDeviceError::IoAllocationFailed(PCI_VGA_FB_SIZE))?
                .0,
        };
        let mmio_addr = match self.mmio_bar_base {
            Some(b) => b,
            None => mmio32_allocator
                .allocate(None, PCI_VGA_MMIO_SIZE, Some(PCI_VGA_MMIO_SIZE))
                .ok_or(PciDeviceError::IoAllocationFailed(PCI_VGA_MMIO_SIZE))?
                .0,
        };
        let bar1 = PciBarConfiguration::new(
            PCI_VGA_FB_BAR,
            PCI_VGA_FB_SIZE,
            PciBarRegionType::Memory32BitRegion,
            PciBarPrefetchable::Prefetchable,
        )
        .set_address(fb_addr);
        let bar2 = PciBarConfiguration::new(
            PCI_VGA_MMIO_BAR,
            PCI_VGA_MMIO_SIZE,
            PciBarRegionType::Memory32BitRegion,
            PciBarPrefetchable::NotPrefetchable,
        )
        .set_address(mmio_addr);
        // Register the BARs with their final addresses so the config space and
        // the guest-visible values stay in sync (avoids spurious reprogramming).
        self.config
            .add_pci_bar(&bar1)
            .map_err(|_| PciDeviceError::IoAllocationFailed(PCI_VGA_FB_SIZE))?;
        self.config
            .add_pci_bar(&bar2)
            .map_err(|_| PciDeviceError::IoAllocationFailed(PCI_VGA_MMIO_SIZE))?;
        Ok(vec![bar1, bar2])
    }

    fn write_config_register(
        &mut self,
        reg_idx: usize,
        offset: u64,
        data: &[u8],
    ) -> (Vec<pci::BarReprogrammingParams>, Option<Arc<Barrier>>) {
        static WCL: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let wcl = WCL.fetch_add(1, Ordering::Relaxed);
        if wcl < 400 {
            eprintln!("EASYSTDVGA write_cfg reg{reg_idx} off{offset} len{} data={:02x?}", data.len(), data);
        }
        let params = self.config.write_config_register(reg_idx, offset, data);
        if !params.is_empty() {
            eprintln!("EASYSTDVGA write_cfg reg{reg_idx} off{offset} len{} -> {} reprogram params", data.len(), params.len());
        }
        (params, None)
    }

    fn read_config_register(&mut self, reg_idx: usize) -> u32 {
        let v = self.config.read_reg(reg_idx);
        if reg_idx == 4 || reg_idx == 5 || reg_idx == 6 || reg_idx == 7 {
            eprintln!("EASYSTDVGA cfg reg{reg_idx} -> {v:#x}");
        }
        v
    }

    fn read_bar(&mut self, bar_idx: usize, offset: u64, data: &mut [u8]) {
        static RC: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let rc = RC.fetch_add(1, Ordering::Relaxed);
        if rc < 30 && bar_idx == 0 {
            eprintln!("EASYSTDVGA read_bar ENTRY bar={bar_idx} off={offset:#x} len={}", data.len());
        }
        if bar_idx == PCI_VGA_FB_BAR {
            static R0: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
            let c=R0.fetch_add(1,Ordering::Relaxed); if c%500==0 { eprintln!("EASYSTDVGA read_bar0 count={c}"); }
            let v = self.vram.lock().unwrap_or_else(|e| e.into_inner());
            let off = offset as usize;
            for (i, b) in data.iter_mut().enumerate() {
                *b = v.get(off + i).copied().unwrap_or(0);
            }
            return;
        }
        if bar_idx != PCI_VGA_MMIO_BAR {
            return;
        }
        // BAR2 supports byte (VGA ports) and 16-bit (VBE) accesses.
        let mut r = self.vga.lock().unwrap_or_else(|e| e.into_inner());
        let _ = &mut r;
        if offset >= VBE_MMIO_BASE && offset < VBE_MMIO_BASE + 0x100 {
            if data.len() == 2 {
                let reg = ((offset - VBE_MMIO_BASE) >> 1) as u16;
                let val = match reg {
                    VBE_DISPI_INDEX_ID => VBE_DISPI_ID5,
                    VBE_DISPI_INDEX_XRES => r.vbe_xres,
                    VBE_DISPI_INDEX_YRES => r.vbe_yres,
                    VBE_DISPI_INDEX_BPP => r.vbe_bpp,
                    VBE_DISPI_INDEX_ENABLE => r.vbe_enable,
                    VBE_DISPI_INDEX_VIRT_WIDTH => r.vbe_virt_width,
                    VBE_DISPI_INDEX_VIRT_HEIGHT => r.vbe_virt_height,
                    VBE_DISPI_INDEX_X_OFFSET => r.vbe_x_offset,
                    VBE_DISPI_INDEX_Y_OFFSET => r.vbe_y_offset,
                    // Report available VRAM in 64 KiB units (16 MiB => 256).
                    VBE_DISPI_INDEX_VIDEO_MEMORY_64K => (PCI_VGA_FB_SIZE / 65536) as u16,
                    _ => 0,
                };
                data.copy_from_slice(&val.to_le_bytes());
            }
        } else if offset >= VGA_PORT_BASE && offset < VGA_PORT_BASE + 0x20 {
            // Legacy VGA ports, byte access at 0x400 + (port - 0x3c0).
            let port = VGA_PORT_3C0 + (offset - VGA_PORT_BASE);
            let v = r.vga_read(port as u16);
            for b in data.iter_mut() {
                *b = v;
            }
        }
    }

    fn write_bar(&mut self, bar_idx: usize, offset: u64, data: &[u8]) -> Option<Arc<Barrier>> {
        static WC: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let wc = WC.fetch_add(1, Ordering::Relaxed);
        if wc < 30 {
            eprintln!("EASYSTDVGA write_bar ENTRY bar={bar_idx} off={offset:#x} len={}", data.len());
        }
        if bar_idx != PCI_VGA_MMIO_BAR {
            return None;
        }
        let mut r = self.vga.lock().unwrap_or_else(|e| e.into_inner());
        let _ = &mut r;
        if offset >= VBE_MMIO_BASE && offset < VBE_MMIO_BASE + 0x100 {
            if data.len() == 2 {
                let reg = ((offset - VBE_MMIO_BASE) >> 1) as u16;
                let val = u16::from_le_bytes([data[0], data[1]]);
                match reg {
                    VBE_DISPI_INDEX_XRES => r.vbe_xres = val,
                    VBE_DISPI_INDEX_YRES => r.vbe_yres = val,
                    VBE_DISPI_INDEX_BPP => r.vbe_bpp = val,
                    VBE_DISPI_INDEX_ENABLE => r.vbe_enable = val,
                    VBE_DISPI_INDEX_VIRT_WIDTH => r.vbe_virt_width = val,
                    VBE_DISPI_INDEX_VIRT_HEIGHT => r.vbe_virt_height = val,
                    VBE_DISPI_INDEX_X_OFFSET => r.vbe_x_offset = val,
                    VBE_DISPI_INDEX_Y_OFFSET => r.vbe_y_offset = val,
                    _ => {}
                }
                let _ = VBE_DISPI_ENABLED;
            }
        } else if offset >= VGA_PORT_BASE && offset < VGA_PORT_BASE + 0x20 {
            let port = (VGA_PORT_3C0 + (offset - VGA_PORT_BASE)) as u16;
            r.vga_write(port, data[0]);
        }
        None
    }

    fn as_any_mut(&mut self) -> &mut dyn Any {
        self
    }

    fn id(&self) -> Option<String> {
        Some("__std_vga".to_string())
    }

    fn bdf(&self) -> pci::PciBdf {
        self.bdf
    }

    fn move_bar(&mut self, bar_idx: usize, new_base: u64) -> std::io::Result<()> {
        eprintln!("EASYSTDVGA move_bar bar={bar_idx} -> {new_base:#x}");
        Ok(())
    }

    fn is_removable(&self) -> bool {
        false
    }
}