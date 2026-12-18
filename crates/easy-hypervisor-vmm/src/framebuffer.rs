//! The display framebuffer: the one type every display device publishes and every backend reads.
//!
//! WHY THIS IS ITS OWN MODULE (and not part of `virtio_gpu`): the built-in VNC server, the
//! `/api/screen.png` route and the Bochs-VBE stdvga all read this buffer, but none of them are
//! virtio-gpu. When the type lived in `virtio_gpu`, `vnc.rs`, `vga.rs` and the CLI's `daemon.rs`
//! all had to compile `virtio_gpu` — so "build a display-less or VGA-only hypervisor" could not
//! avoid pulling in the virtio-gpu device model. Owning the type here keeps the dependency arrow
//! pointing one way: devices depend on this module, backends depend on this module, and neither
//! needs the other.
//!
//! Pixel layout is BGRA, `width * height * 4`, exactly what the RFB backend sends and what
//! `/api/screen.png` encodes.

/// A snapshot of the guest's visible framebuffer (BGRA, `width * height * 4`).
#[derive(Clone, Default)]
pub struct Framebuffer {
    pub pixels: Vec<u8>,
    pub width: u32,
    pub height: u32,
    /// Bumped whenever the pixels change, so a backend can decide when to resend.
    pub generation: u64,
}

/// The framebuffer shared between a display device (writer) and a display backend (reader).
pub type SharedFb = std::sync::Arc<std::sync::Mutex<Framebuffer>>;

impl Framebuffer {
    /// An empty buffer of `w` x `h`.
    pub fn blank(w: u32, h: u32) -> Self {
        Framebuffer {
            pixels: vec![0u8; (w as usize).saturating_mul(h as usize).saturating_mul(4)],
            width: w,
            height: h,
            generation: 0,
        }
    }

    /// Replace the contents with `pixels` and mark the buffer changed.
    ///
    /// `pixels` is copied verbatim; a caller that publishes a different length than
    /// `w * h * 4` still gets a consistent buffer, because `width`/`height` follow the caller's
    /// declared geometry (the RFB backend bounds every read by `pixels.len()`).
    pub fn publish(&mut self, pixels: &[u8], w: u32, h: u32) {
        self.pixels.clear();
        self.pixels.extend_from_slice(pixels);
        self.width = w;
        self.height = h;
        self.generation = self.generation.wrapping_add(1);
    }

    /// Resize/replace the buffer in place (used by the stdvga sync thread).
    pub fn resize(&mut self, w: u32, h: u32) {
        let need = (w as usize).saturating_mul(h as usize).saturating_mul(4);
        self.pixels.resize(need, 0);
        self.width = w;
        self.height = h;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blank_has_the_declared_geometry() {
        let fb = Framebuffer::blank(4, 3);
        assert_eq!(fb.width, 4);
        assert_eq!(fb.height, 3);
        assert_eq!(fb.pixels.len(), 4 * 3 * 4);
        assert_eq!(fb.generation, 0);
    }

    #[test]
    fn publish_bumps_generation_and_sets_geometry() {
        let mut fb = Framebuffer::blank(1, 1);
        let px = vec![0xABu8; 4 * 2 * 2 * 4];
        fb.publish(&px, 2, 2);
        assert_eq!(fb.width, 2);
        assert_eq!(fb.height, 2);
        assert_eq!(fb.pixels.len(), px.len());
        assert_eq!(fb.generation, 1);
        fb.publish(&px, 2, 2);
        assert_eq!(fb.generation, 2);
    }

    #[test]
    fn resize_keeps_a_well_sized_buffer() {
        let mut fb = Framebuffer::blank(1, 1);
        fb.resize(8, 8);
        assert_eq!(fb.pixels.len(), 8 * 8 * 4);
        assert_eq!((fb.width, fb.height), (8, 8));
    }
}
