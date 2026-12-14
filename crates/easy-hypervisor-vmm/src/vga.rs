//! A minimal Bochs-VBE-compatible stdvga, enough for a Solaris/illumos console.
//!
//! WHY: Solaris 11.4 and illumos put their console on a VGA framebuffer (not serial), so their
//! `e1000g`/network-service diagnostics are invisible. qemu exposes a stdvga (Bochs VBE) whose linear
//! framebuffer the guest draws into. This device provides:
//!   * a PCI VGA function (vendor 0x1234 device 0x1111, class 0x0300) with a linear-framebuffer BAR0;
//!   * the Bochs dispi register interface (index port 0x1CE, data port 0x1CF) so the guest can query
//!     and set the video mode / resolution / bits-per-pixel and find the LFB address + pitch;
//!   * a host-side framebuffer that the built-in screenshot/VNC backend can read (BGRA/RGBX).
//!
//! Scope: just the dispi ID/mode registers and a plain linear framebuffer. We do NOT emulate the
//! legacy planar VGA registers pixel-perfectly; if the guest uses a linear VBE mode (what Solaris and
//! illumos do) everything works. Text mode (0xB8000, guest RAM) is also readable via the daemon's
//! /api/text. This is a diagnostic-console device, not a gaming VGA.


use crate::pci::{Bar, PciDevice, PciDeviceInfo};

pub const VGA_DISPI_INDEX: u16 = 0x1CE;
pub const VGA_DISPI_DATA: u16 = 0x1CF;

// Bochs dispi register indices we model.
const DISPI_ID: u16 = 0x0;
const DISPI_XRES: u16 = 0x1;
const DISPI_YRES: u16 = 0x2;
const DISPI_BPP: u16 = 0x3;
const DISPI_ENABLE: u16 = 0x4;
const DISPI_BANK: u16 = 0x5;
const DISPI_LFB_WIDTH: u16 = 0x0A;

// Bochs VBE interface signature read from DISPI_ID (low 16 bits = 0xB0C0..0xB0C5 for VBE 1.0..2.0).
const BOCHS_ID: u16 = 0xB0C5;

/// Max LFB we back: 1280x1024x32 = 5 MiB, rounded to 8 MiB. The guest may request less.
const LFB_SIZE: usize = 8 * 1024 * 1024;

/// Where the machine stages the vgabios option-ROM image in guest RAM so its ROM BAR points above
/// the low 16 MiB that SeaBIOS's map_pcirom() refuses. 240 MiB: inside the default 2 GiB RAM, well
/// above the 20 MiB floor, and below any firmware/ACPI regions. SeaBIOS copies it down to 0xC0000.
pub const VGA_ROM_STAGE_ADDR: u64 = 0x0F00_0000;

pub struct Vga {
    fb: crate::virtio_gpu::SharedFb,
    /// Bochs dispi register file (index + data latches).
    dispi_index: u16,
    dispi: [u16; 0x10],
    /// Current linear framebuffer: a host Vec the guest writes via BAR0 MMIO, in the guest's BPP.
    lfb: Vec<u8>,
    /// Current mode: width, height, bpp (bytes per pixel = bpp/8).
    width: u32,
    height: u32,
    bpp: u32,
}

impl Vga {
    pub fn new() -> Self {
        let mut dispi = [0u16; 0x10];
        dispi[DISPI_ID as usize] = BOCHS_ID;
        dispi[DISPI_XRES as usize] = 640;
        dispi[DISPI_YRES as usize] = 480;
        dispi[DISPI_BPP as usize] = 32;
        dispi[DISPI_ENABLE as usize] = 0;
        dispi[DISPI_LFB_WIDTH as usize] = 640;
        Vga {
            fb: std::sync::Arc::new(std::sync::Mutex::new(crate::virtio_gpu::Framebuffer {
                pixels: vec![0u8; 640 * 480 * 4],
                width: 640,
                height: 480,
                generation: 0,
            })),
            dispi_index: 0,
            dispi,
            lfb: vec![0u8; LFB_SIZE],
            width: 640,
            height: 480,
            bpp: 32,
        }
    }

    pub fn fb(&self) -> crate::virtio_gpu::SharedFb {
        self.fb.clone()
    }

    /// Bochs dispi index-port write (0x1CE): select a register.
    pub fn dispi_write_index(&mut self, val: u16) {
        self.dispi_index = val;
    }

    /// Bochs dispi data-port read (0x1CF): current register value.
    pub fn dispi_read(&self) -> u16 {
        self.dispi.get(self.dispi_index as usize).copied().unwrap_or(0)
    }

    /// Bochs dispi data-port write (0x1CF): set a register (mode set on DISPI_ENABLE).
    pub fn dispi_write(&mut self, val: u16) {
        let idx = self.dispi_index as usize;
        if idx >= self.dispi.len() {
            return;
        }
        self.dispi[idx] = val;
        if self.dispi_index == DISPI_ENABLE && val & 1 != 0 {
            self.apply_mode();
        }
    }

    fn apply_mode(&mut self) {
        let w = self.dispi[DISPI_XRES as usize] as u32;
        let h = self.dispi[DISPI_YRES as usize] as u32;
        let bpp = self.dispi[DISPI_BPP as usize] as u32;
        if w == 0 || h == 0 || bpp == 0 {
            return;
        }
        self.width = w;
        self.height = h;
        self.bpp = bpp;
        self.dispi[DISPI_LFB_WIDTH as usize] = w as u16;
        if let Ok(mut f) = self.fb.lock() {
            f.width = w;
            f.height = h;
            f.pixels = vec![0u8; (w * h * 4) as usize];
            f.generation = f.generation.wrapping_add(1);
        }
        tracing::info!(w, h, bpp, "VGA: Bochs VBE mode set");
    }

    /// Copy the guest-written LFB into the readable framebuffer (BGRA), converting from the guest BPP.
    fn sync_fb(&self) {
        let (w, h, bpp) = (self.width, self.height, self.bpp);
        if w == 0 || h == 0 {
            return;
        }
        let mut guard = match self.fb.lock() {
            Ok(g) => g,
            Err(e) => e.into_inner(),
        };
        let need = (w * h * 4) as usize;
        if guard.pixels.len() != need {
            guard.pixels.resize(need, 0);
        }
        guard.width = w;
        guard.height = h;
        let px = &mut guard.pixels;
        match bpp {
            32 => {
                // Native 32-bit RGBX/BGRX in the LFB; copy as-is (assume XRGB -> BGRA order ok).
                let n = need.min(self.lfb.len());
                px[..n].copy_from_slice(&self.lfb[..n]);
            }
            24 => {
                for i in 0..(w * h) as usize {
                    let s = i * 3;
                    if s + 2 >= self.lfb.len() {
                        break;
                    }
                    let d = i * 4;
                    px[d] = self.lfb[s + 2]; // B
                    px[d + 1] = self.lfb[s + 1]; // G
                    px[d + 2] = self.lfb[s]; // R
                    px[d + 3] = 0xff;
                }
            }
            16 => {
                for i in 0..(w * h) as usize {
                    let s = i * 2;
                    if s + 1 >= self.lfb.len() {
                        break;
                    }
                    let v = u16::from_le_bytes([self.lfb[s], self.lfb[s + 1]]);
                    let r = ((v >> 11) & 0x1f) as u8;
                    let g = ((v >> 5) & 0x3f) as u8;
                    let b = (v & 0x1f) as u8;
                    let d = i * 4;
                    px[d] = (b << 3) | (b >> 2);
                    px[d + 1] = (g << 2) | (g >> 4);
                    px[d + 2] = (r << 3) | (r >> 2);
                    px[d + 3] = 0xff;
                }
            }
            _ => {}
        }
        guard.generation = guard.generation.wrapping_add(1);
    }
}

impl Default for Vga {
    fn default() -> Self {
        Self::new()
    }
}

impl PciDeviceInfo for Vga {

    fn vendor_id(&self) -> u16 {
        0x1234 // qemu stdvga vendor
    }
    fn device_id(&self) -> u16 {
        0x1111 // qemu stdvga device
    }
    fn class(&self) -> (u8, u8, u8) {
        (0x03, 0x00, 0x00) // display, VGA
    }
    fn revision(&self) -> u8 {
        0x02
    }
    fn rom_bar(&self) -> u32 {
        // Point the ROM BAR at the HIGH staging copy of the vgabios (see VGA_ROM_STAGE_ADDR). SeaBIOS's
        // map_pcirom() reads this, copies the ROM down to 0xC0000, and runs it to install int10/VBE.
        // It must NOT be in the low 16 MiB: map_pcirom() explicitly rejects ROM BARs whose
        // (base+4MiB) < 20MiB, which is exactly why pointing at 0xC0000 never worked.
        VGA_ROM_STAGE_ADDR as u32
    }
    fn bars(&self) -> Vec<Bar> {
        // BAR0 = linear framebuffer (prefetchable memory in reality; a plain mem BAR works). BAR2 =
        // the legacy I/O register window (Bochs uses 0x1CE/0x1CF, which are NOT here — those are
        // handled by the machine's port dispatcher; this BAR is a placeholder for drivers that map it).
        vec![Bar::mem(LFB_SIZE as u64)]
    }
    fn mmio_read(&mut self, _bar: u8, offset: u64, data: &mut [u8]) {
        let o = offset as usize;
        for (k, b) in data.iter_mut().enumerate() {
            *b = self.lfb.get(o + k).copied().unwrap_or(0);
        }
    }
    fn vga_dispi(&mut self, is_index: bool, write: bool, val: u16) -> Option<u16> {
        if is_index {
            if write {
                self.dispi_write_index(val);
            }
            return Some(0);
        }
        // data port
        if write {
            self.dispi_write(val);
            Some(0)
        } else {
            Some(self.dispi_read())
        }
    }
}

impl PciDevice for Vga {
    fn mmio_write(&mut self, _bar: u8, offset: u64, data: &[u8], _mem: &crate::GuestMem) {
        let o = offset as usize;
        for (k, b) in data.iter().enumerate() {
            if let Some(s) = self.lfb.get_mut(o + k) {
                *s = *b;
            }
        }
        // Reflect LFB writes into the readable framebuffer so /api/screen.png shows the console.
        self.sync_fb();
    }
}

