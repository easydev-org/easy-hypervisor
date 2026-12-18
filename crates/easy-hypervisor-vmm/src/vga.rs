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

/// Global mirror of the RAM-backed framebuffer, so a screenshot handler can call `refresh()` without
/// a handle to the `Vga` device (which lives boxed inside the PCI bridge behind a lock).
static RAMFB: std::sync::Mutex<Option<RamFbMirror>> = std::sync::Mutex::new(None);

struct RamFbMirror {
    fb: crate::framebuffer::SharedFb,
    mem: std::sync::Arc<vm_memory::GuestMemoryMmap>,
    base: u64,
    alt_mem: Option<std::sync::Arc<vm_memory::GuestMemoryMmap>>,
    alt_base: u64,
    width: u32,
    height: u32,
    bpp: u32,
}

/// Re-blit the live guest framebuffer into the shared screenshot framebuffer. No-op unless a
/// RAM-backed VGA is registered. Called by the daemon before encoding screen.png (the guest writes
/// RAM-backed pixels with no device callback, so nothing else triggers a sync).
pub fn refresh() {
    let guard = match RAMFB.lock() {
        Ok(g) => g,
        Err(e) => e.into_inner(),
    };
    let m = match guard.as_ref() {
        Some(m) => m,
        None => return,
    };
    if m.width == 0 || m.height == 0 || m.bpp == 0 {
        return;
    }
    let (w, h, bpp) = (m.width, m.height, m.bpp);
    let row = w as usize * (bpp / 8).max(1) as usize;
    let need = row * h as usize;
    use vm_memory::{Bytes, GuestAddress};
    let mut src = vec![0u8; need];
    if m.mem.read_slice(&mut src, GuestAddress(m.base)).is_err() {
        return;
    }
    // OpenCore programs BAR0 first to 0x80000000 (XNU console), then 0xC0000000 (WindowServer).
    // Read both windows and use whichever holds a real frame.
    if let Some(alt) = &m.alt_mem {
        let nz_primary = src.iter().filter(|&&b| b != 0).count();
        let mut alt_src = vec![0u8; need];
        if alt.read_slice(&mut alt_src, GuestAddress(m.alt_base)).is_ok() {
            let nz_alt = alt_src.iter().filter(|&&b| b != 0).count();
            if nz_alt > nz_primary {
                src = alt_src;
            }
        }
    }
    let mut fb = match m.fb.lock() {
        Ok(g) => g,
        Err(e) => e.into_inner(),
    };
    let need32 = (w * h * 4) as usize;
    if fb.pixels.len() != need32 {
        fb.pixels.resize(need32, 0);
    }
    fb.width = w;
    fb.height = h;
    for i in 0..(w * h) as usize {
        let d = i * 4;
        if bpp == 32 {
            if d + 4 <= src.len() && d + 4 <= need32 {
                fb.pixels[d..d + 4].copy_from_slice(&src[d..d + 4]);
            }
        } else if bpp == 16 {
            let so = i * 2;
            if so + 2 <= src.len() && d + 4 <= need32 {
                let v = u16::from_le_bytes([src[so], src[so + 1]]);
                let r = ((v >> 11) & 0x1f) as u8;
                let g = ((v >> 5) & 0x3f) as u8;
                let b = (v & 0x1f) as u8;
                fb.pixels[d] = (b << 3) | (b >> 2);
                fb.pixels[d + 1] = (g << 2) | (g >> 4);
                fb.pixels[d + 2] = (r << 3) | (r >> 2);
                fb.pixels[d + 3] = 0xff;
            }
        }
    }
    fb.generation = fb.generation.wrapping_add(1);
}

// Bochs dispi register indices we model.
const DISPI_ID: u16 = 0x0;
const DISPI_XRES: u16 = 0x1;
const DISPI_YRES: u16 = 0x2;
const DISPI_BPP: u16 = 0x3;
const DISPI_ENABLE: u16 = 0x4;
const DISPI_BANK: u16 = 0x5;

// VBE_DISPI_ENABLE bits (Bochs/QEMU vbe.h). GETCAPS is set by SeaBIOS's bochsvga_init to probe the
// card's maximum XRES/YRES/BPP before it validates (and prunes) its VBE mode table: any mode whose
// width exceeds the reported max, or whose depth exceeds the reported max BPP, is removed from the
// int10 mode list. If we echo back the *current* mode (e.g. 640) for those reads, vgabios deletes
// every larger mode (0x143..0x14c), Haiku's loader finds no usable framebuffer mode, and its vesa
// driver never publishes /dev/graphics/vesa -> app_server paints nothing.
// SeaBIOS (vgasrc/bochsvga.h) uses 0x02 for VBE_DISPI_GETCAPS, unlike QEMU where 0x20 is the
// 8-bit-DAC bit and 0x02 is unused. We emulate for vgabios, so match SeaBIOS.
const DISPI_GETCAPS: u16 = 0x02;
// VBE_DISPI_MAX_* values QEMU/bochs report for the stdvga (hw/display + bochs vgabios vbe.h).
// Bochs/QEMU's own limits (include/hw/display/bochs-vbe.h). They are NOT cosmetic: vgabios reads
// these through the VBE_DISPI_GETCAPS probe and uses them to validate and scale its mode table.
// MEASURED: with the old 2560x1600 limits, Sculpt OS's request for VBE mode 0x142 (1024x768x16) made
// vgabios program XRES/YRES = 0x280/0x1e0 (640x480), while the identical vgabios binary under qemu —
// whose probe answers 16000x12000 — programmed 0x400/0x300 (1024x768) for the same mode. Fixing the
// maxima to qemu's values made the mode table resolve the way the guest expects.
const DISPI_MAX_XRES: u16 = 16000;
const DISPI_MAX_YRES: u16 = 12000;
const DISPI_MAX_BPP: u16 = 32;
// Per SeaBIOS vgasrc/bochsvga.h: 0x6 = VIRT_WIDTH, 0x7 = VIRT_HEIGHT, 0xA = VIDEO_MEMORY_64K.
// We previously mislabelled 0xA as "LFB width" and left 0x6/0x7 unimplemented (read 0), so vgabios
// computed a zero virtual pitch/size and FILTERED OUT the larger VBE modes (0x143/0x144/...), which is
// why 9front reported "vesa@1024x768x16 not in vesa bios" and Haiku's loader/kernel-vesa path never
// got a usable framebuffer boot item. Implemented correctly below.
const DISPI_VIRT_WIDTH: u16 = 0x6;
const DISPI_VIRT_HEIGHT: u16 = 0x7;
const DISPI_VIDEO_MEMORY_64K: u16 = 0x0A;

// Bochs VBE interface signature read from DISPI_ID (low 16 bits = 0xB0C0..0xB0C5 for VBE 1.0..2.0).
const BOCHS_ID: u16 = 0xB0C5;

/// Max LFB we back: enough for 1280x1024x32 (5 MiB) with headroom, rounded to 8 MiB. SeaBIOS still
/// assigns this BAR dynamically inside the PCI hole; keeping it at 8 MiB means the base lands at
/// 0xFE000000 (the top of the hole), which the e820 map below already reserves. The GETCAPS fix (see
/// DISPI_GETCAPS) is what stops vgabios pruning the 1024x768x32 / 1280x1024x32 VBE modes, so 8 MiB is
/// sufficient for Haiku's loader to pick a usable framebuffer mode.
/// 16 MiB, like qemu's `-device VGA,vgamem_mb=16` reference. The size is load-bearing: vgabios picks
/// which VBE modes to publish from `totalmem`, and a 8 MiB aperture made it publish a mode table in
/// which the mode Sculpt OS asks for resolves to 640x480 instead of 1024x768 — MEASURED: qemu with
/// `vgamem_mb=8` also stops at Genode's logo (3,189 px) while `vgamem_mb=16` reaches the Leitzentrale
/// (785,770 px). The aperture must therefore live at 0xFD000000 so that 16 MiB ends at 0xFE000000,
/// *below* the IOAPIC hole; at the old 0xFE000000 base a 16 MiB aperture runs to 0xFF000000 and
/// swallows LAPIC 0xFEE00000 / IOAPIC 0xFEC00000 / HPET / ICH9-RCBA, which makes KVM refuse to map
/// the vCPU's LAPIC page (create_vcpu(0) -> EEXIST).
const LFB_SIZE: usize = 16 * 1024 * 1024;

/// Where the machine stages the vgabios option-ROM image in guest RAM so its ROM BAR points above
/// the low 16 MiB that SeaBIOS's map_pcirom() refuses. 240 MiB: inside the default 2 GiB RAM, well
/// above the 20 MiB floor, and below any firmware/ACPI regions. SeaBIOS copies it down to 0xC0000.
pub const VGA_ROM_STAGE_ADDR: u64 = 0x0F00_0000;

/// A page-aligned byte buffer for the linear framebuffer. KVM's user-memory-region requires
/// `userspace_addr` to be page aligned, but `Vec<u8>` only guarantees the element alignment (1 byte,
/// in practice 16 from the allocator). This allocates LFB_SIZE bytes aligned to 4096 so the LFB can be
/// mapped directly as guest RAM (zero pixel-write exits).
struct AlignedLfb {
    ptr: *mut u8,
    len: usize,
}

impl AlignedLfb {
    fn new(len: usize) -> Self {
        let layout = std::alloc::Layout::from_size_align(len, 4096).expect("LFB layout");
        // SAFETY: len > 0 and align is a power of two; alloc returns a valid pointer or null.
        let ptr = unsafe { std::alloc::alloc_zeroed(layout) };
        if ptr.is_null() {
            std::alloc::handle_alloc_error(layout);
        }
        AlignedLfb { ptr, len }
    }
}

impl std::ops::Deref for AlignedLfb {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        // SAFETY: ptr/len describe an allocation we own for self's lifetime.
        unsafe { std::slice::from_raw_parts(self.ptr, self.len) }
    }
}

impl std::ops::DerefMut for AlignedLfb {
    fn deref_mut(&mut self) -> &mut [u8] {
        // SAFETY: exclusive borrow of the owned allocation.
        unsafe { std::slice::from_raw_parts_mut(self.ptr, self.len) }
    }
}

// SAFETY: the buffer is uniquely owned by this struct (no aliasing across threads); moving the
// owner to another thread is sound, exactly like Vec<u8>.
unsafe impl Send for AlignedLfb {}
// SAFETY: only shared read-only with the sync thread; mutation stays on the owning Vga/vCPU thread.
unsafe impl Sync for AlignedLfb {}

impl Drop for AlignedLfb {
    fn drop(&mut self) {
        // SAFETY: ptr/len are exactly the layout passed to alloc_zeroed in new().
        unsafe {
            let layout = std::alloc::Layout::from_size_align(self.len, 4096).unwrap();
            std::alloc::dealloc(self.ptr, layout);
        }
    }
}

pub struct Vga {
    fb: crate::framebuffer::SharedFb,
    /// Bochs dispi register file (index + data latches).
    dispi_index: u16,
    dispi: [u16; 0x10],
    /// Current linear framebuffer: a host Vec the guest writes via BAR0 MMIO, in the guest's BPP.
    lfb: std::sync::Arc<std::sync::Mutex<AlignedLfb>>,
    /// Current mode: width, height, bpp (bytes per pixel = bpp/8).
    width: u32,
    height: u32,
    bpp: u32,
    sync_mode: std::sync::Arc<std::sync::Mutex<(u32, u32, u32)>>,
    // ==== VGA legacy register set (CRTC / sequencer / graphics / attribute / DAC / misc) ====
    // Haiku's loader (and many OS loaders) program the VGA CRTC/DAC/sequencer directly to finish
    // bringing up a VBE graphics mode -- the Bochs dispi alone is not enough. It writes 0x3C8/0x3C9
    // (DAC palette), 0x3D4/0x3D5 (CRTC), 0x3C0/0x3C1 (attribute), 0x3C4/0x3C5 (sequencer),
    // 0x3CE/0x3CF (graphics). Without these the loader's mode setup fails and it stalls after picking
    // the mode (observed: Haiku sits on its boot splash, 0 disk reads). We model them as a plain
    // indexed register file: reads return what was last written where the guest reads back, and the
    // few status bits the guest polls (0x3DA vertical-retrace, 0x3C2 misc) are synthesized.
    crtc_index: u8,
    crtc: [u8; 0x19],
    seq_index: u8,
    seq: [u8; 0x05],
    gfx_index: u8,
    gfx: [u8; 0x09],
    attr_index: u8,
    /// Attribute controller index/data flip-flop (0x3C0 is index then data, toggling).
    attr_flipflop: bool,
    attr: [u8; 0x15],
    /// DAC (palette) register: 0x3C8 index, 0x3C9 data, 6 bits per channel, 3 bytes/entry.
    dac_index: u8,
    dac_read_index: u8,
    dac_state: u8, // 0..2 = which of R/G/B is next on 0x3C9 reads
    dac: [[u8; 3]; 256],
    misc_out: u8,
    /// Feature-control latch (0x3DA/0x3BA high bits toggling): emulated via a counter so a guest that
    /// polls bit3 (vertical retrace) to synchronize palette writes eventually sees both states.
    retrace_toggle: bool,
    /// RAM-backed linear framebuffer (macOS WindowServer): BAR0 pre-based at `ramfb_base` and backed
    /// by a KVM guest-RAM slot, so pixel writes are plain RAM stores with no MMIO trap.
    fb_mem: Option<std::sync::Arc<vm_memory::GuestMemoryMmap>>,
    ramfb_base: u64,
    alt_mem: Option<std::sync::Arc<vm_memory::GuestMemoryMmap>>,
    alt_base: u64,
}

impl Vga {
    pub fn new() -> Self {
        Vga::with_size(640, 480)
    }

    /// Build the stdvga with an initial mode of `w` x `h` (bpp 32). qemu's `-device VGA,xres=..,yres=..`
    /// does exactly this: it seeds `vbe_regs[XRES/YRES]`, and vgabios can observe that seed. MEASURED
    /// (Sculpt OS, VBE mode 0x142): with a 640x480 seed vgabios programmed XRES/YRES = 0x280/0x1e0,
    /// while qemu (which seeds from its xres/yres options) programmed 0x400/0x300 for the same mode,
    /// same vgabios binary, same 16 MiB aperture. The machine therefore passes the display's requested
    /// size in here instead of hardcoding 640x480.
    pub fn with_size(w: u32, h: u32) -> Self {
        let (w, h) = (w.max(640), h.max(480));
        let mut dispi = [0u16; 0x10];
        dispi[DISPI_ID as usize] = BOCHS_ID;
        dispi[DISPI_XRES as usize] = w as u16;
        dispi[DISPI_YRES as usize] = h as u16;
        dispi[DISPI_BPP as usize] = 32;
        dispi[DISPI_ENABLE as usize] = 0;
        dispi[DISPI_VIRT_WIDTH as usize] = w as u16;
        dispi[DISPI_VIRT_HEIGHT as usize] = h as u16;
        dispi[DISPI_VIDEO_MEMORY_64K as usize] = (LFB_SIZE / (64 * 1024)) as u16; // 8 MiB -> 128
        let vga = Vga {            fb: std::sync::Arc::new(std::sync::Mutex::new(
                crate::framebuffer::Framebuffer::blank(w, h),
            )),
            dispi_index: 0,
            dispi,
            lfb: std::sync::Arc::new(std::sync::Mutex::new(AlignedLfb::new(LFB_SIZE))),
            width: w,
            height: h,
            bpp: 32,
            crtc_index: 0,
            crtc: [0u8; 0x19],
            seq_index: 0,
            seq: [0u8; 0x05],
            gfx_index: 0,
            gfx: [0u8; 0x09],
            attr_index: 0,
            attr_flipflop: false,
            attr: [0u8; 0x15],
            dac_index: 0,
            dac_read_index: 0,
            dac_state: 0,
            dac: [[0u8; 3]; 256],
            misc_out: 0,
            retrace_toggle: false,
            fb_mem: None,
            ramfb_base: 0,
            alt_mem: None,
            alt_base: 0,
            sync_mode: std::sync::Arc::new(std::sync::Mutex::new((w, h, 32))),
        };

        // Periodic screenshot sync: the LFB is now KVM RAM (guest writes it with no exits), so nothing
        // copies pixels into the readable framebuffer. A light 100ms thread mirrors LFB -> fb so
        // /api/screen.png shows the live screen.
        {
            let fb = vga.fb.clone();
            let mode = vga.sync_mode.clone();
            // HOLD THE LFB ALIVE: this thread used to capture a raw (ptr, len) and dereference it
            // forever. The pointer belongs to the Vga's AlignedLfb, so as soon as the Vga is dropped
            // (VM teardown, a failed boot) the thread kept reading and writing through a freed
            // allocation — MEASURED as a SIGSEGV inside memcpy with dst == the framebuffer vector and
            // src == the vanished LFB, ~16 MiB apart (exactly LFB_SIZE). Cloning the AlignedLfb's
            // Arc means the bytes live at least as long as this thread does.
            let lfb_owner = vga.lfb_shared();
            std::thread::Builder::new().name("vga-fb-sync".into()).spawn(move || loop {
                std::thread::sleep(std::time::Duration::from_millis(100));
                let (w, h, bpp) = *mode.lock().unwrap_or_else(|e| e.into_inner());
                if w == 0 || h == 0 { continue; }
                // SNAPSHOT THE PIXELS UNDER A SHORT LOCK, then convert from the copy. Holding the LFB
                // lock for the whole 8 MiB copy made the vCPU block on it for tens of milliseconds
                // every 100 ms (guest pixel writes take the same lock), which starved the guest.
                let need = (w * h * 4) as usize;
                let snap: Vec<u8> = {
                    let lg = lfb_owner.lock().unwrap_or_else(|e| e.into_inner());
                    let full: &[u8] = &lg;
                    // bpp 32 reads `need` bytes; 24/16 read fewer, and the loops below bound
                    // themselves against this snapshot's length.
                    let bytes = need.min(full.len());
                    full[..bytes].to_vec()
                };
                let lfb: &[u8] = &snap;
                let mut g = fb.lock().unwrap_or_else(|e| e.into_inner());
                let need = (w * h * 4) as usize;
                if g.pixels.len() != need { g.pixels.resize(need, 0); }
                g.width = w; g.height = h;
                let px = &mut g.pixels;
                match bpp {
                    32 => { let n = need.min(lfb.len()); px[..n].copy_from_slice(&lfb[..n]); }
                    24 => { for i in 0..(w*h) as usize { let so=i*3; if so+2>=lfb.len(){break;} let d=i*4; px[d]=lfb[so+2]; px[d+1]=lfb[so+1]; px[d+2]=lfb[so]; px[d+3]=0xff; } }
                    16 => { for i in 0..(w*h) as usize { let so=i*2; if so+1>=lfb.len(){break;} let v=u16::from_le_bytes([lfb[so],lfb[so+1]]); let r=((v>>11)&0x1f) as u8; let gg=((v>>5)&0x3f) as u8; let b=(v&0x1f) as u8; let d=i*4; px[d]=(b<<3)|(b>>2); px[d+1]=(gg<<2)|(gg>>4); px[d+2]=(r<<3)|(r>>2); px[d+3]=0xff; } }
                    _ => {}
                }
            }).ok();
        }
        vga
    }

    /// Legacy VGA I/O port access for ports 0x3B0..=0x3DF (VGA standard register set). Returns Some(v)
    /// for a read, or Some(0) for a write that was consumed, or None if this device does not decode
    /// the port (so the machine falls through to the next device / default). This is what lets an OS
    /// loader (e.g. Haiku) finish programming a VBE mode via the CRTC/DAC/sequencer/graphics/attr
    /// registers after selecting it through int10/VBE.
    pub fn legacy_io(&mut self, port: u16, write: bool, val: u8) -> Option<u8> {
        // A VGA I/O BAR is a relocate-able window onto 0x3B0..0x3DF: offset 0 == 0x3B0.
        let port = if (0x00..0x40).contains(&port) { 0x3B0 + port } else { port };
        match port {
            // Misc output write (0x3C2) / read (0x3CC).
            0x3C2 if write => {
                self.misc_out = val;
                Some(0)
            }
            0x3CC if !write => Some(self.misc_out),
            // Feature control / input status 0 (0x3DA mono, 0x3BA color): synthesized toggling bits.
            0x3DA | 0x3BA if !write => {
                self.retrace_toggle = !self.retrace_toggle;
                // bit0 = display enable (off during retrace), bit3 = vertical retrace. Alternate so a
                // palette-sync poll loop terminates in both directions.
                Some(if self.retrace_toggle { 0x09 } else { 0x00 })
            }
            // Sequencer: index 0x3C4, data 0x3C5.
            0x3C4 if write => {
                self.seq_index = val;
                Some(0)
            }
            0x3C5 => {
                if write {
                    if (self.seq_index as usize) < self.seq.len() {
                        self.seq[self.seq_index as usize] = val;
                    }
                    Some(0)
                } else {
                    Some(self.seq.get(self.seq_index as usize).copied().unwrap_or(0))
                }
            }
            // Graphics controller: index 0x3CE, data 0x3CF.
            0x3CE if write => {
                self.gfx_index = val;
                Some(0)
            }
            0x3CF => {
                if write {
                    if (self.gfx_index as usize) < self.gfx.len() {
                        self.gfx[self.gfx_index as usize] = val;
                    }
                    Some(0)
                } else {
                    Some(self.gfx.get(self.gfx_index as usize).copied().unwrap_or(0))
                }
            }
            // CRTC: index 0x3D4 (or 0x3B4 mono), data 0x3D5 (or 0x3B5).
            0x3D4 | 0x3B4 if write => {
                self.crtc_index = val;
                Some(0)
            }
            0x3D5 | 0x3B5 => {
                if write {
                    if (self.crtc_index as usize) < self.crtc.len() {
                        self.crtc[self.crtc_index as usize] = val;
                    }
                    Some(0)
                } else {
                    Some(self.crtc.get(self.crtc_index as usize).copied().unwrap_or(0))
                }
            }
            // Attribute controller: 0x3C0 toggles index/data; 0x3C1 data read.
            0x3C0 => {
                if self.attr_flipflop {
                    // Second access = data write.
                    if (self.attr_index as usize) < self.attr.len() {
                        self.attr[self.attr_index as usize] = val;
                    }
                    self.attr_flipflop = false;
                    Some(0)
                } else {
                    // First access = index write; bit5 = palette-address-source.
                    self.attr_index = val & 0x1f;
                    self.attr_flipflop = true;
                    Some(0)
                }
            }
            0x3C1 if !write => Some(self.attr.get(self.attr_index as usize).copied().unwrap_or(0)),
            // DAC: 0x3C6 pixel mask, 0x3C7 write index, 0x3C8 read index, 0x3C9 data.
            0x3C6 => Some(0xFF), // pixel mask always 0xFF
            0x3C7 if write => {
                self.dac_index = val;
                self.dac_state = 0;
                Some(0)
            }
            0x3C8 => {
                // 3C8 is "read index" on write, but writers usually use 3C8 too; treat writes as
                // read-index select for read-back compatibility.
                if write {
                    self.dac_read_index = val;
                    self.dac_index = val;
                    self.dac_state = 0;
                }
                Some(0)
            }
            0x3C9 => {
                if write {
                    // Write one of R/G/B (6-bit scaled to 8-bit storage).
                    let idx = self.dac_index as usize;
                    let ch = self.dac_state as usize;
                    self.dac[idx][ch] = val & 0x3f;
                    self.dac_state += 1;
                    if self.dac_state == 3 {
                        self.dac_state = 0;
                        self.dac_index = self.dac_index.wrapping_add(1);
                    }
                    Some(0)
                } else {
                    let idx = self.dac_read_index as usize;
                    let ch = self.dac_state as usize;
                    let v = self.dac[idx][ch];
                    self.dac_state += 1;
                    if self.dac_state == 3 {
                        self.dac_state = 0;
                        self.dac_read_index = self.dac_read_index.wrapping_add(1);
                    }
                    Some(v)
                }
            }
            _ => None,
        }
    }

    /// Build a VGA whose linear framebuffer BAR0 lives in a RAM-backed KVM slot at `fb_base`
    /// (and an optional alternate BAR0 window), with the screenshot mirror registered.
    pub fn new_ram_backed2(
        fb_mem: std::sync::Arc<vm_memory::GuestMemoryMmap>,
        fb_base: u64,
        alt_mem: Option<std::sync::Arc<vm_memory::GuestMemoryMmap>>,
        alt_base: u64,
    ) -> Self {
        let mut v = Self::new();
        v.fb_mem = Some(fb_mem.clone());
        v.ramfb_base = fb_base;
        v.alt_mem = alt_mem.clone();
        v.alt_base = alt_base;
        if let Ok(mut g) = RAMFB.lock() {
            *g = Some(RamFbMirror {
                fb: v.fb.clone(),
                mem: fb_mem,
                base: fb_base,
                alt_mem,
                alt_base,
                width: v.width,
                height: v.height,
                bpp: v.bpp,
            });
        }
        v
    }

    fn is_ram_backed(&self) -> bool {
        self.fb_mem.is_some()
    }

    fn publish_mode(&self) {
        if !self.is_ram_backed() {
            return;
        }
        if let Ok(mut g) = RAMFB.lock() {
            if let Some(m) = g.as_mut() {
                m.width = self.width;
                m.height = self.height;
                m.bpp = self.bpp;
            }
        }
    }

    /// Read `len` bytes of the current framebuffer at `off` (BAR0 offset). When RAM-backed this reads
    /// the guest RAM slot; otherwise the trapped host LFB.
    fn fb_bytes(&self, off: usize, len: usize) -> Vec<u8> {
        if let Some(mem) = &self.fb_mem {
            use vm_memory::{Bytes, GuestAddress};
            let mut buf = vec![0u8; len];
            if mem.read_slice(&mut buf, GuestAddress(self.ramfb_base + off as u64)).is_err() {
                return vec![0u8; len];
            }
            if let Some(alt) = &self.alt_mem {
                let mut alt_buf = vec![0u8; len];
                if alt.read_slice(&mut alt_buf, GuestAddress(self.alt_base + off as u64)).is_ok() {
                    let nz_a = alt_buf.iter().filter(|&&b| b != 0).count();
                    let nz_p = buf.iter().filter(|&&b| b != 0).count();
                    if nz_a > nz_p {
                        return alt_buf;
                    }
                }
            }
            return buf;
        }
        let lg = self.lfb.lock().unwrap_or_else(|e| e.into_inner());
        lg.get(off..off.saturating_add(len)).map(|s| s.to_vec())
            .unwrap_or_else(|| vec![0u8; len])
    }

    pub fn fb(&self) -> crate::framebuffer::SharedFb {
        self.fb.clone()
    }

    /// Host pointer + length of the linear framebuffer (LFB) backing store. The machine maps THIS
    /// memory directly as a KVM user-memory-region at the LFB BAR (0xFE000000), so the guest's pixel
    /// writes land in host RAM with zero VM exits. MEASURED: without this every pixel write was an
    /// MMIO exit that also re-copied the whole 8 MiB LFB into the screenshot buffer via sync_fb(),
    /// so drawing the splash/desktop took thousands of exits/sec (EXIT PROFILE mmiow≈5250/s) and the
    /// guest appeared to hang after package_daemon. The Vec's heap buffer does not move when the Vga
    /// is boxed, so the pointer stays valid for the VM's lifetime.
    pub fn lfb_region(&self) -> (u64, u64) {
        let g = self.lfb.lock().unwrap_or_else(|e| e.into_inner());
        (g.ptr as u64, g.len as u64)
    }

    /// A clone of the LFB owner, so a background thread can keep the framebuffer allocation alive by
    /// ownership instead of dereferencing a raw pointer that dies with the Vga.
    pub fn lfb_shared(&self) -> std::sync::Arc<std::sync::Mutex<AlignedLfb>> {
        self.lfb.clone()
    }

    /// Re-copy the guest-written LFB into the readable screenshot framebuffer. Called on demand by
    /// the daemon's screen API (no longer on every guest pixel write, which was the perf disaster).
    pub fn refresh_screenshot(&self) {
        self.sync_fb();
    }

    /// Bochs dispi index-port write (0x1CE): select a register.
    pub fn dispi_write_index(&mut self, val: u16) {
        self.dispi_index = val;
    }

    /// Bochs dispi data-port read (0x1CF): current register value.
    pub fn dispi_read(&self) -> u16 {
        // When the guest sets VBE_DISPI_GETCAPS in the ENABLE register, reads of XRES/YRES/BPP must
        // report the card's *maxima*, not the current mode (this is exactly what QEMU does in
        // vbe_ioport_read_data). SeaBIOS relies on it to decide which VBE modes to keep; echoing the
        // current mode back would make it prune every larger mode (see DISPI_GETCAPS above).
        let enable = self
            .dispi
            .get(DISPI_ENABLE as usize)
            .copied()
            .unwrap_or(0);
        if enable & DISPI_GETCAPS != 0 {
            match self.dispi_index {
                DISPI_XRES => return DISPI_MAX_XRES,
                DISPI_YRES => return DISPI_MAX_YRES,
                DISPI_BPP => return DISPI_MAX_BPP,
                _ => {}
            }
        }
        self.dispi.get(self.dispi_index as usize).copied().unwrap_or(0)
    }

    /// Bochs dispi data-port write (0x1CF): set a register (mode set on DISPI_ENABLE).
    pub fn dispi_write(&mut self, val: u16) {
        let idx = self.dispi_index as usize;
        if idx >= self.dispi.len() {
            return;
        }
        self.dispi[idx] = val;
        if self.dispi_index == DISPI_ENABLE {
            // VBE_DISPI_ENABLED (0x01) = commit the current XRES/YRES/BPP.
            // VBE_DISPI_GETCAPS  (0x02) = a READ-ONLY probe: vgabios writes
            //   `ENABLE = read(ENABLE) | GETCAPS`, reads XRES/BPP to learn the maxima, then writes the
            // original value back (bochsvga.c `stdvga_init`). Committing a mode on that write is wrong:
            // at that moment XRES/YRES still hold the *previous* mode (640x480), so it clobbers whatever
            // the guest is about to set, and the mode the guest then believes it has is not the one the
            // framebuffer holds. MEASURED on Sculpt OS: it set VBE mode 0x142 (1024x768x16) and ehyp
            // logged `Bochs VBE mode set w=640 h=480 bpp=32`, i.e. the GETCAPS probe had already
            // overwritten the resolution; the guest then painted nothing.
            //
            // GETCAPS is also not state: it must not persist, or every later XRES/YRES/BPP read answers
            // with the maxima instead of the live mode.
            let commit = val & 0x01 != 0;
            let probing = val & DISPI_GETCAPS != 0;
            if commit && !probing {
                // Keep the committed value, minus the transient probe bit.
                self.dispi[idx] = val & !DISPI_GETCAPS;
                self.apply_mode();
            } else if probing {
                // Store the probe bits so dispi_read can answer with the maxima, but do NOT commit.
                self.dispi[idx] = val;
            }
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
        self.dispi[DISPI_VIRT_WIDTH as usize] = w as u16;
        self.dispi[DISPI_VIRT_HEIGHT as usize] = h as u16;
        self.dispi[DISPI_VIDEO_MEMORY_64K as usize] = (LFB_SIZE / (64 * 1024)) as u16;
        if let Ok(mut f) = self.fb.lock() {
            f.width = w;
            f.height = h;
            f.pixels = vec![0u8; (w * h * 4) as usize];
            f.generation = f.generation.wrapping_add(1);
        }
        if let Ok(mut m) = self.sync_mode.lock() { *m = (w, h, bpp); }
        self.publish_mode();
        tracing::info!(w, h, bpp, "VGA: Bochs VBE mode set");
    }

    /// Copy the guest-written LFB into the readable framebuffer (BGRA), converting from the guest BPP.
    fn sync_fb(&self) {
        let (w, h, bpp) = (self.width, self.height, self.bpp);
        if w == 0 || h == 0 {
            return;
        }
        // Copy the guest-written LFB (RAM slot when RAM-backed, else the trapped host Vec).
        let src_len = (w * h * (bpp / 8).max(1)) as usize;
        let src = self.fb_bytes(0, src_len);
        let lfb: &[u8] = &src;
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
                let n = need.min(lfb.len());
                px[..n].copy_from_slice(&lfb[..n]);
            }
            24 => {
                for i in 0..(w * h) as usize {
                    let s = i * 3;
                    if s + 2 >= lfb.len() {
                        break;
                    }
                    let d = i * 4;
                    px[d] = lfb[s + 2]; // B
                    px[d + 1] = lfb[s + 1]; // G
                    px[d + 2] = lfb[s]; // R
                    px[d + 3] = 0xff;
                }
            }
            16 => {
                for i in 0..(w * h) as usize {
                    let s = i * 2;
                    if s + 1 >= lfb.len() {
                        break;
                    }
                    let v = u16::from_le_bytes([lfb[s], lfb[s + 1]]);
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
            8 => {
                // 8-bit indexed: each LFB byte is a DAC palette index. Resolve through the 6-bit DAC
                // table (0..63 scaled to 8-bit) that the guest programs via 0x3C8/0x3C9. Without this
                // the 640x480x8 mode that 9front's rio selects renders black.
                for i in 0..(w * h) as usize {
                    if i >= lfb.len() {
                        break;
                    }
                    let idx = lfb[i] as usize;
                    let e = &self.dac[idx & 0xff];
                    let d = i * 4;
                    // DAC channels are 6-bit; replicate high bits to fill 8 bits.
                    px[d] = (e[2] << 2) | (e[2] >> 4); // B
                    px[d + 1] = (e[1] << 2) | (e[1] >> 4); // G
                    px[d + 2] = (e[0] << 2) | (e[0] >> 4); // R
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
    /// MEASURED against qemu q35 + `-device VGA`: its PCI subsystem is 1af4:1100
    /// (SUBSYS_11001AF4). ReactOS's vbemp/framebuf VBE driver matches that subsystem id; with our
    /// default 1234:1111 it rejected the adapter (videoprt HwFindAdapter vpStatus=0x37) and loaded
    /// the legacy vgaddi text driver instead, leaving the screen black.
    fn subsystem_vendor_id(&self) -> u16 {
        0x1af4
    }
    fn subsystem_id(&self) -> u16 {
        0x1100
    }
    fn class(&self) -> (u8, u8, u8) {
        (0x03, 0x00, 0x00) // display, VGA
    }
    fn revision(&self) -> u8 {
        0x02
    }
    fn expansion_rom(&self) -> Option<&'static [u8]> {
        // VGA option ROM with a VBE mode table (SeaVGABIOS stdvga), exposed via config 0x30 so
        // firmware/OpenCore can run it and obtain a real VBE linear framebuffer.
        Some(include_bytes!("../res/vgabios-stdvga.bin"))
    }
    fn rom_bar(&self) -> u32 {
        // Point the ROM BAR at the HIGH staging copy of the vgabios (see VGA_ROM_STAGE_ADDR). SeaBIOS's
        // map_pcirom() reads this, copies the ROM down to 0xC0000, and runs it to install int10/VBE.
        // It must NOT be in the low 16 MiB: map_pcirom() explicitly rejects ROM BARs whose
        // (base+4MiB) < 20MiB, which is exactly why pointing at 0xC0000 never worked.
        VGA_ROM_STAGE_ADDR as u32
    }
    fn bars(&self) -> Vec<Bar> {
        // Match qemu's `-device VGA` (stdvga) PCI layout exactly (MEASURED with `info pci`):
        //   BAR0: 16 MiB linear framebuffer
        //   BAR1: absent (size 0)
        //   BAR2: 0x1000-byte MMIO window: 0x400 = legacy VGA ports remapped (port 0x3C0 + off),
        //         0x500 = Bochs dispi registers (index = (off-0x500)>>1, 16-bit data)
        // ReactOS's bochsmp.sys miniport REQUIRES the second access range to be a 0x1000 memory BAR
        // and drives the dispi registers through mapped+0x500 (and the attribute controller at
        // mapped+0x400); with the old 0x40-byte I/O BAR it logged "Bochs: invalid access ranges
        // (size 0x40)" and the display stayed black.
        let mut bar0 = Bar::mem(LFB_SIZE as u64);
        if self.is_ram_backed() {
            // Pre-base BAR0 at the KVM RAM slot so the guest's linear framebuffer IS that slot.
            bar0.base = self.ramfb_base;
        }
        vec![bar0, Bar::mem(0), Bar::mem(0x1000)]
    }
    fn mmio_read(&mut self, bar: u8, offset: u64, data: &mut [u8]) {
        if bar == 1 {
            // Legacy I/O-window behaviour (kept for any guest that still addresses it as BAR1):
            // offset 0 == port 0x3B0.
            for (k, b) in data.iter_mut().enumerate() {
                *b = self.legacy_io((offset as u16) + k as u16, false, 0).unwrap_or(0xff);
            }
            return;
        }
        if bar == 2 {
            // qemu pci_std_vga_mmio_region_init: subregions at 0x400 (VGA ports 0x3C0..) and
            // 0x500 (Bochs dispi, index = (addr)>>1).
            let off = offset as usize;
            if (0x400..0x4e0).contains(&off) {
                let base = (off - 0x400) as u16 + 0x3c0;
                let mut val = 0u16;
                for k in 0..data.len().min(2) {
                    let v = self.legacy_io(base + k as u16, false, 0).unwrap_or(0xff) as u16;
                    val |= v << (8 * k);
                    if data.len() == 1 || k == 0 {
                        // handled below for single bytes
                    }
                }
                if data.len() == 1 {
                    data[0] = val as u8;
                } else {
                    for (k, b) in data.iter_mut().enumerate() {
                        *b = if k < 2 { (val >> (8 * k)) as u8 } else { 0 };
                    }
                }
                return;
            }
            if (0x500..0x600).contains(&off) {
                let index = ((off - 0x500) >> 1) as u16;
                self.dispi_write_index(index);
                let v = self.dispi_read();
                let bytes = v.to_le_bytes();
                for (k, b) in data.iter_mut().enumerate() {
                    *b = bytes.get(k).copied().unwrap_or(0);
                }
                return;
            }
            for b in data.iter_mut() {
                *b = 0xff;
            }
            return;
        }
        let o = offset as usize;
        let bytes = self.fb_bytes(o, data.len());
        data.copy_from_slice(&bytes);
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

    fn vga_io(&mut self, port: u16, write: bool, val: u8) -> Option<u8> {
        self.legacy_io(port, write, val)
    }
}

impl PciDevice for Vga {
    fn mmio_write(&mut self, bar: u8, offset: u64, data: &[u8], _mem: &crate::GuestMem) {
        if bar == 1 {
            for (k, b) in data.iter().enumerate() {
                let _ = self.legacy_io((offset as u16) + k as u16, true, *b);
            }
            return;
        }
        if bar == 2 {
            let off = offset as usize;
            if (0x400..0x4e0).contains(&off) {
                let base = (off - 0x400) as u16 + 0x3c0;
                for (k, b) in data.iter().enumerate() {
                    if k < 2 {
                        let _ = self.legacy_io(base + k as u16, true, *b);
                    }
                }
                return;
            }
            if (0x500..0x600).contains(&off) {
                let index = ((off - 0x500) >> 1) as u16;
                let mut v = [0u8; 2];
                for (i, b) in data.iter().take(2).enumerate() {
                    v[i] = *b;
                }
                self.dispi_write_index(index);
                self.dispi_write(u16::from_le_bytes(v));
                return;
            }
            return;
        }
        let o = offset as usize;
        for (k, b) in data.iter().enumerate() {
            let mut lg = self.lfb.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(s) = lg.get_mut(o + k) {
                *s = *b;
            }
        }
        // NOTE: do NOT sync_fb() here. Once the machine maps the LFB as KVM RAM this path is not
        // reached at all; if it is (no KVM mapping), syncing the whole 8 MiB framebuffer per write is
        // ruinous. The screenshot path calls refresh_screenshot() on demand instead.
    }
}

