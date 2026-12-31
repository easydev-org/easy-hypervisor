//! A modern virtio-input device over virtio-mmio (keyboard + tablet), with events fed from the VNC
//! input path. This is transport-agnostic — virtio-input works over MMIO exactly like virtio-gpu, so a
//! microvm can have keyboard/mouse (it is NOT PC-only).
//!
//! THE MODEL (virtio 1.2 §5.8): the guest driver posts EMPTY buffers on the event virtqueue (queue 0).
//! The device fills each buffer with one or more `struct virtio_input_event { u16 type; u16 code;
//! u32 value; }` (8 bytes, little-endian) and puts it on the used ring — but ONLY when it has events.
//! Empty buffers stay pending in the avail ring, so the device keeps its own `last_avail` cursor and
//! advances it only for buffers it actually fills. (This is why we drive the split ring by hand here
//! instead of `virtio_ring::drain`, which would consume every posted buffer.)
//!
//! The guest binds it via the DSDT (LNRO0005 UID) + its normal virtio-mmio discovery; the kernel's
//! `virtio_input` driver then creates /dev/input/eventN. NOTE: that requires CONFIG_VIRTIO_INPUT in the
//! guest kernel — a kernel-side prerequisite tracked separately.

use crate::hv::GuestMem;

use crate::virtio_ring::{self, Ring, QUEUE_MAX};
use crate::virtio_mmio;
// ---- generic virtio-pci device (VirtioDevice) ---------------------------------------------

impl crate::virtio_core::VirtioDevice for VirtioInput {
    fn device_id(&self) -> u32 {
        DEVICE_ID_INPUT
    }
    fn features_word(&self, sel: u32) -> u32 {
        self.device_features(sel)
    }
    fn config_bytes(&self, out: &mut Vec<u8>) {
        *out = self.config_bytes_inner();
    }
    fn config_write(&mut self, off: u64, data: &[u8]) {
        match off {
            0 => {
                if let Some(b) = data.first() {
                    self.cfg_select = *b;
                }
            }
            1 => {
                if let Some(b) = data.first() {
                    self.cfg_subsel = *b;
                }
            }
            _ => {}
        }
    }
    fn queues(&self) -> &[crate::virtio_ring::Ring] {
        &self.rings
    }
    fn queues_mut(&mut self) -> &mut [crate::virtio_ring::Ring] {
        &mut self.rings
    }
    fn notify<M: GuestMem>(&mut self, qidx: usize, mem: &M) -> bool {
        if qidx == 0 {
            self.flush_events(mem)
        } else {
            false
        }
    }
    fn reset(&mut self) {
        self.rings = [crate::virtio_ring::Ring::new(), crate::virtio_ring::Ring::new()];
        self.last_avail = 0;
        self.cfg_select = 0;
        self.cfg_subsel = 0;
    }
    fn push_input_event(&mut self, ev: crate::virtio_input::InputEvent) {
        self.pending.push_back(ev);
    }
    fn needs_host_poll(&self) -> bool {
        true
    }
    fn poll<M: GuestMem>(&mut self, mem: &M) -> bool {
        self.flush_events(mem)
    }
    fn snapshot_state(&self) -> Option<Vec<u8>> {
        let mut w = crate::snapshot::W::new();
        w.bytes(&self.rings[0].snapshot_bytes());
        w.bytes(&self.rings[1].snapshot_bytes());
        w.u8(self.cfg_select);
        w.u8(self.cfg_subsel);
        w.u16(self.last_avail);
        w.bool(self.irq_pending);
        w.bool(self.deassert);
        Some(w.finished())
    }
    fn restore_state(&mut self, b: &[u8]) -> bool {
        let mut r = crate::snapshot::R::new(b);
        let Some(qb) = r.bytes() else { return false; };
        if !self.rings[0].restore_bytes(qb) { return false; }
        let Some(sb) = r.bytes() else { return false; };
        if !self.rings[1].restore_bytes(sb) { return false; }
        let (Some(cs), Some(csub), Some(la), Some(irq), Some(de)) =
            (r.u8(), r.u8(), r.u16(), r.bool(), r.bool()) else { return false; };
        self.cfg_select = cs;
        self.cfg_subsel = csub;
        self.last_avail = la;
        self.irq_pending = irq;
        self.deassert = de;
        true
    }
}

#[cfg(test)]
use crate::virtio_mmio::{CONFIG_SPACE, QUEUE_DESC_LOW, QUEUE_DEVICE_LOW, QUEUE_DRIVER_LOW, QUEUE_NUM, QUEUE_READY, QUEUE_SEL, STATUS};
use crate::virtio_dev::MmioVirtio;

pub const MAGIC_VIRT: u32 = 0x7472_6976;
pub const DEVICE_ID_INPUT: u32 = 18;
const VENDOR: u32 = 0x1af4;

// MMIO transport register offsets (virtio 1.2 §4.2.2).
#[cfg(test)]
const MAGIC: u64 = 0x000;
#[cfg(test)]
const VERSION: u64 = 0x004;
#[cfg(test)]
const DEVICE_FEATURES: u64 = 0x010;
#[cfg(test)]
const DEVICE_FEATURES_SEL: u64 = 0x014;
#[cfg(test)]
const QUEUE_NOTIFY: u64 = 0x050;
#[cfg(test)]
const INTERRUPT_STATUS: u64 = 0x060;
#[cfg(test)]
const INTERRUPT_ACK: u64 = 0x064;
#[cfg(test)]
const QUEUE_DESC_HIGH: u64 = 0x084;

// virtio_input_config selectors (include/uapi/linux/virtio_input.h). NOTE: the ONLY selectors are
// UN/ID_NAME/ID_SERIAL/ID_DEVIDS/PROP_BITS/EV_BITS/ABS_INFO. There is no KEY_BITS/REL_BITS/ABS_BITS:
// per-type bitmaps are requested through EV_BITS with `subsel` = the EV_* type, and per-axis range
// through ABS_INFO with `subsel` = the ABS_* code. Getting this wrong (e.g. answering EV_BITS with a
// fixed type bitmap) makes the driver register no keys and the tablet report `min==max` on ABS_X.
const CFG_ID_NAME: u8 = 0x01;
const CFG_ID_SERIAL: u8 = 0x02;
const CFG_ID_DEVIDS: u8 = 0x03;
const CFG_PROP_BITS: u8 = 0x10;
const CFG_EV_BITS: u8 = 0x11;
const CFG_ABS_INFO: u8 = 0x12;

// Linux input event types/codes (uapi/linux/input-event-codes.h).
#[allow(dead_code)]
const EV_SYN: u16 = 0x00;
const EV_KEY: u16 = 0x01;
const EV_REL: u16 = 0x02;
const EV_ABS: u16 = 0x03;
const EV_REP: u16 = 0x14;
#[allow(dead_code)]
const SYN_REPORT: u16 = 0;
const ABS_X: u16 = 0x00;
const ABS_Y: u16 = 0x01;
const REL_X: u16 = 0x00;
const REL_Y: u16 = 0x01;
/// Axis range the tablet reports for ABS_X/ABS_Y (and the range VNC maps pixel coords into). 0..0x7fff
/// is the conventional absolute-pointer range; fuzz/flat/res are 0 (a tablet does not need them).
const ABS_MAX: i32 = 0x7fff;

pub use crate::input::InputEvent;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum InputKind {
    Keyboard,
    Tablet,
    Mouse,
}

pub struct VirtioInput {
    kind: InputKind,
    /// Shared virtio-mmio transport state (feature negotiation, queue select, status, IRQ status).
    tp: virtio_mmio::Transport,
    /// Queue 0 = event queue, queue 1 = status queue. Both are modelled: Linux's
    /// virtio_input driver posts status buffers on queue 1 and fails probe (-EINVAL) when
    /// the device offers fewer than 2 queues.
    pub rings: [Ring; 2],
    /// The driver-written config selector/subsel (virtio_input_config.select/subsel).
    cfg_select: u8,
    cfg_subsel: u8,
    /// Pending events to deliver to the guest (filled from VNC).
    pub pending: std::collections::VecDeque<InputEvent>,
    /// Our own avail cursor — advanced only when we actually fill a buffer (buffers stay pending).
    last_avail: u16,
    pub gsi: u32,
    pub irq_pending: bool,
    pub deassert: bool,
}

impl VirtioInput {
    pub fn new(kind: InputKind, gsi: u32) -> Self {
        VirtioInput {
            kind,
            tp: virtio_mmio::Transport::new(),
            rings: [Ring::new(), Ring::new()],
            cfg_select: 0,
            cfg_subsel: 0,
            pending: std::collections::VecDeque::new(),
            last_avail: 0,
            gsi,
            irq_pending: false,
            deassert: false,
        }
    }

    pub fn read(&self, offset: u64, data: &mut [u8]) {
        virtio_mmio::read(&self.tp, self, &self.rings, offset, data);
    }

    pub fn write<M: GuestMem>(&mut self, offset: u64, data: &[u8], mem: &M) -> bool {
        // virtio-input advertises two queues (events=0, status=1) but models only the event queue; the
        // generic transport indexes rings by QUEUE_SEL, so passing a single ring makes every register
        // write for queue 1 a no-op (the old per-device code enforced the same with `if queue_sel==0`).
        let outcome = virtio_mmio::write(
            &mut self.tp,
            &mut self.rings,
            2,
            offset,
            data,
        );
        match outcome {
            virtio_mmio::WriteOutcome::Notify(q) => {
                if q == 0 {
                    self.flush_events(mem);
                    return true;
                }
                // queue 1 (status): the guest posts status buffers; nothing to complete now.
                false
            }
            virtio_mmio::WriteOutcome::InterruptAck(_) => {
                if self.tp.interrupt_status == 0 {
                    self.irq_pending = false;
                    self.deassert = true;
                }
                false
            }
            virtio_mmio::WriteOutcome::StatusReset => {
                self.rings = [Ring::new(), Ring::new()];
                self.last_avail = 0;
                false
            }
            virtio_mmio::WriteOutcome::Extra(off, val) => {
                // Driver writes select (byte 0) and subsel (byte 1) of virtio_input_config.
                if off >= virtio_mmio::CONFIG_SPACE {
                    let coff = (off - virtio_mmio::CONFIG_SPACE) as usize;
                    match coff {
                        0 => self.cfg_select = val as u8,
                        1 => self.cfg_subsel = val as u8,
                        _ => {}
                    }
                }
                false
            }
            virtio_mmio::WriteOutcome::None => false,
        }
    }

    fn device_features(&self, sel: u32) -> u32 {
        match sel {
            0 => 0,
            // word 1: VIRTIO_F_VERSION_1 (bit 32 overall = bit 0 here). virtio-input requires virtio 1.0.
            1 => 1 << 0,
            _ => 0,
        }
    }

    /// Build the 136-byte virtio_input_config for the current (select, subsel).
    fn config_bytes_inner(&self) -> Vec<u8> {
        let mut c = vec![0u8; 136];
        // select/subsel/size are returned from the *device's* copy of what the driver selected; the
        // driver writes select/subsel to config space (handled in `write`), then reads this.
        c[0] = self.cfg_select;
        c[1] = self.cfg_subsel;
        // Fill the union (starting at byte 8).
        let u = &mut c[8..];
        match self.cfg_select {
            CFG_ID_NAME => {
                let name = match self.kind {
                    InputKind::Keyboard => b"easy-hypervisor-keyboard".as_slice(),
                    InputKind::Tablet => b"easy-hypervisor-tablet".as_slice(),
                    InputKind::Mouse => b"easy-hypervisor-mouse".as_slice(),
                };
                let n = name.len().min(127);
                u[..n].copy_from_slice(&name[..n]);
                c[2] = (n + 1) as u8; // size includes NUL
            }
            CFG_ID_SERIAL => {
                let s = b"easy-hypervisor";
                u[..s.len()].copy_from_slice(s);
                c[2] = (s.len() + 1) as u8;
            }
            CFG_ID_DEVIDS => {
                // struct virtio_input_devids { le16 bustype, vendor, product, version } = 8 bytes.
                // bustype 0x06 = BUS_VIRTIO (the driver also falls back to BUS_VIRTUAL if size < 8).
                let ids: [u8; 8] = [0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
                u[..8].copy_from_slice(&ids);
                c[2] = 8;
            }
            CFG_PROP_BITS => {
                // NO INPUT_PROP bits. MEASURED against qemu's virtio-tablet (hw/input/virtio-input-hid.c):
                // it does not advertise PROP_BITS at all. Setting INPUT_PROP_DIRECT makes libinput treat
                // the device as an internal DIRECT tablet that MUST supply a resolution, and it then
                // rejects ours ("missing tablet capabilities: resolution"). An ordinary absolute
                // pointer (no prop bits) is what qemu presents and what libinput/Xorg accept.
                c[2] = 0;
            }
            CFG_EV_BITS => {
                // `subsel` is the EV_* type whose code bitmap the driver wants. The bitmap is a byte
                // stream: byte b, bit k => code b*8+k. Return 0 (size 0) for a type we do not emit.
                let mut bm = [0u8; 128];
                let nbytes: u8 = match self.cfg_subsel as u16 {
                    // Keyboard: report EV_KEY (all keys) and EV_REP. Tablet: EV_KEY for the buttons
                    // plus EV_ABS. Mouse: EV_KEY + EV_REL. Some SYNs are always implied by EV_SYN
                    // support, which the driver sets itself; it never asks for EV_SYN here.
                    EV_KEY => match self.kind {
                        InputKind::Keyboard => {
                            // All key codes present. The kernel's evdev only cares that the codes we
                            // send are declared; declaring the full range is simplest and harmless
                            // for a KEYBOARD (it has no BTN_TOOL_* ambiguity).
                            for b in bm.iter_mut() {
                                *b = 0xff;
                            }
                            128
                        }
                        _ => {
                            // A POINTER (tablet/mouse) must declare ONLY its button codes. Declaring
                            // the full key range includes BTN_TOOL_PEN/BTN_STYLUS, so libinput
                            // classifies it as a DRAWING TABLET and then rejects it for "missing
                            // tablet capabilities: resolution". MEASURED against qemu's virtio-tablet,
                            // which declares exactly these buttons (hw/input/virtio-input-hid.c
                            // keymap_button): LEFT/RIGHT/MIDDLE, GEAR_UP/DOWN (wheel), SIDE, EXTRA,
                            // TOUCH. We send LEFT/MIDDLE/RIGHT; declaring the wheel/extra here too is
                            // what makes libinput a pointer, not a stylus.
                            let mut set = |code: u16| {
                                bm[(code / 8) as usize] |= 1u8 << (code % 8);
                            };
                            for &c in &[
                                0x110u16, /*BTN_LEFT*/
                                0x111,    /*BTN_RIGHT*/
                                0x112,    /*BTN_MIDDLE*/
                                0x115,    /*BTN_GEAR_UP*/
                                0x116,    /*BTN_GEAR_DOWN*/
                                0x113,    /*BTN_SIDE*/
                                0x114,    /*BTN_EXTRA*/
                                0x14a,    /*BTN_TOUCH*/
                            ] {
                                set(c);
                            }
                            // Highest code is BTN_TOUCH (0x14a = 330) -> byte 41, so 42 bytes.
                            42
                        }
                    },
                    EV_REP => 1, // size 1 with no bits set: just "EV_REP supported"
                    EV_ABS if self.kind == InputKind::Tablet => {
                        bm[(ABS_X / 8) as usize] |= 1 << (ABS_X % 8);
                        bm[(ABS_Y / 8) as usize] |= 1 << (ABS_Y % 8);
                        8 // ABS codes fit in one byte (0..7); no need to ship 128
                    }
                    EV_REL if self.kind == InputKind::Mouse => {
                        bm[(REL_X / 8) as usize] |= 1 << (REL_X % 8);
                        bm[(REL_Y / 8) as usize] |= 1 << (REL_Y % 8);
                        8
                    }
                    _ => 0,
                };
                if nbytes > 0 {
                    u[..128].copy_from_slice(&bm);
                }
                c[2] = nbytes;
            }
            CFG_ABS_INFO if self.kind == InputKind::Tablet => {
                // struct virtio_input_absinfo { le32 min, max, fuzz, flat, res } for axis `subsel`.
                if self.cfg_subsel == ABS_X as u8 || self.cfg_subsel == ABS_Y as u8 {
                    let min = 0i32;
                    let max = ABS_MAX;
                    let (fuzz, flat, res) = (0i32, 0i32, 0i32);
                    u[0..4].copy_from_slice(&min.to_le_bytes());
                    u[4..8].copy_from_slice(&max.to_le_bytes());
                    u[8..12].copy_from_slice(&fuzz.to_le_bytes());
                    u[12..16].copy_from_slice(&flat.to_le_bytes());
                    u[16..20].copy_from_slice(&res.to_le_bytes());
                    c[2] = 20;
                } else {
                    c[2] = 0;
                }
            }
            _ => {
                c[2] = 0;
            }
        }
        c
    }

    /// Deliver pending events into guest-posted event buffers. Advances `last_avail` only for buffers
    /// we fill. Leftover empty buffers stay pending. Returns true if any used entry was posted.
    pub fn flush_events<M: GuestMem>(&mut self, mem: &M) -> bool {
        if !self.rings[0].ready || self.rings[0].num == 0 || self.pending.is_empty() {
            return false;
        }
        let num = self.rings[0].num as u16;
        // Read avail idx.
        let mut b = [0u8; 2];
        mem.read_bytes(self.rings[0].avail + 2, &mut b).ok();
        let avail_idx = u16::from_le_bytes(b);
        let mut posted = false;
        while self.last_avail != avail_idx && !self.pending.is_empty() {
            let slot = (self.last_avail % num) as u64;
            let mut hb = [0u8; 2];
            mem.read_bytes(self.rings[0].avail + 4 + slot * 2, &mut hb).ok();
            let head = u16::from_le_bytes(hb);
            // Collect the writable descriptors of this chain.
            let chain = self.collect_chain(mem, head);
            if chain.is_empty() {
                self.last_avail = self.last_avail.wrapping_add(1);
                continue;
            }
            // Fill buffers with as many events (8 bytes each) as fit. `written` is the TOTAL over the
            // chain (reported in the used entry); each descriptor's own write offset starts at 0, so a
            // multi-descriptor chain is filled correctly (the old code added the cumulative total to
            // every descriptor's base, corrupting all but the first).
            let mut written: u32 = 0;
            let mut wrote_events = false;
            let mut last_was_syn = true;
            // The descriptor we most recently wrote into, and how many bytes we put in it. Needed to
            // place an appended SYN_REPORT correctly in a multi-descriptor chain.
            let mut last_desc: Option<(u64, u32, u32)> = None; // (addr, bytes_written_in_desc, cap_bytes)
            'fill: for d in &chain {
                // `cap` is the descriptor's capacity in BYTES (rounded down to whole 8-byte events),
                // and `off` is the byte offset we have written within THIS descriptor. Both are bytes
                // so the multi-descriptor arithmetic stays consistent.
                let cap = (d.len / 8) * 8;
                let mut off = 0u32;
                while off + 8 <= cap {
                    if self.pending.is_empty() {
                        break 'fill;
                    }
                    let ev = self.pending.pop_front().unwrap();
                    let rec = event_bytes(&ev);
                    if mem.write_bytes(d.addr + off as u64, &rec).is_err() {
                        break 'fill;
                    }
                    off += 8;
                    written += 8;
                    wrote_events = true;
                    last_was_syn = ev.type_ == 0x00 && ev.code == 0; // EV_SYN / SYN_REPORT
                    last_desc = Some((d.addr, off, cap));
                }
            }
            if wrote_events {
                // If the batch does not already end on a SYN_REPORT, append one so the guest input
                // core dispatches it — but only if the last descriptor we wrote into has room, so we
                // never overrun a guest buffer.
                if !last_was_syn {
                    if let Some((addr, off, cap)) = last_desc {
                        if off < cap {
                            let syn = event_bytes(&InputEvent::syn());
                            let _ = mem.write_bytes(addr + off as u64, &syn);
                            written += 8;
                        }
                    }
                }
                self.post_used(mem, head, written);
                posted = true;
            }
            self.last_avail = self.last_avail.wrapping_add(1);
        }
        if posted {
            self.tp.interrupt_status |= 1;
            self.irq_pending = true;
        }
        posted
    }

    fn collect_chain<M: GuestMem>(&self, mem: &M, head: u16) -> Vec<Desc> {
        let mut out = Vec::new();
        let mut idx = head;
        for _ in 0..QUEUE_MAX {
            let mut b = [0u8; 16];
            if mem.read_bytes(self.rings[0].desc + (idx as u64) * 16, &mut b).is_err() {
                break;
            }
            let Some(addr) = virtio_ring::le_u64(&b, 0) else {
                break;
            };
            let Some(len) = virtio_ring::le_u32(&b, 8) else {
                break;
            };
            let Some(flags) = virtio_ring::le_u16(&b, 12) else {
                break;
            };
            let Some(next) = virtio_ring::le_u16(&b, 14) else {
                break;
            };
            out.push(Desc { addr, len });
            if flags & 0x1 == 0 {
                break;
            } // no VIRTQ_DESC_F_NEXT
            idx = next;
        }
        out
    }

    fn post_used<M: GuestMem>(&mut self, mem: &M, head: u16, len: u32) {
        let mut b = [0u8; 2];
        mem.read_bytes(self.rings[0].used + 2, &mut b).ok();
        let used_idx = u16::from_le_bytes(b);
        let entry = self.rings[0].used + 4 + (used_idx as u64 % self.rings[0].num as u64) * 8;
        let _ = mem.write_obj(head as u32, entry);
        let _ = mem.write_obj(len, entry + 4);
        let _ = mem.write_obj(used_idx.wrapping_add(1), self.rings[0].used + 2);
    }
}

#[derive(Clone, Copy)]
struct Desc {
    addr: u64,
    len: u32,
}

fn event_bytes(e: &InputEvent) -> [u8; 8] {
    let mut b = [0u8; 8];
    b[0..2].copy_from_slice(&e.type_.to_le_bytes());
    b[2..4].copy_from_slice(&e.code.to_le_bytes());
    b[4..8].copy_from_slice(&e.value.to_le_bytes());
    b
}


impl MmioVirtio for VirtioInput {
    fn device_id(&self) -> u32 { 18 }
    fn read(&self, off: u64, data: &mut [u8]) { VirtioInput::read(self, off, data) }
    fn write(&mut self, off: u64, data: &[u8], mem: &vm_memory::GuestMemoryMmap) { VirtioInput::write(self, off, data, mem); }
    fn irq_state(&mut self) -> (bool, bool) { let d = std::mem::take(&mut self.deassert); (self.irq_pending, d) }
    fn push_input(&mut self, ev: crate::virtio_input::InputEvent) { self.pending.push_back(ev); }
    fn flush_input(&mut self, mem: &vm_memory::GuestMemoryMmap) -> bool { self.flush_events(mem) }
    fn snapshot_state(&self) -> Option<Vec<u8>> {
        let mut w = crate::snapshot::W::new();
        self.tp.snapshot_into(&mut w);
        w.bytes(&self.rings[0].snapshot_bytes());
        w.bytes(&self.rings[1].snapshot_bytes());
        w.u8(self.cfg_select);
        w.u8(self.cfg_subsel);
        w.u16(self.last_avail);
        w.bool(self.irq_pending);
        w.bool(self.deassert);
        Some(w.finished())
    }
    fn restore_state(&mut self, b: &[u8]) -> bool {
        let mut r = crate::snapshot::R::new(b);
        let Some(tp) = crate::virtio_mmio::Transport::restore_from(&mut r) else { return false; };
        let Some(qb) = r.bytes() else { return false; };
        if !self.rings[0].restore_bytes(qb) { return false; }
        let Some(sb) = r.bytes() else { return false; };
        if !self.rings[1].restore_bytes(sb) { return false; }
        let (Some(cs), Some(csub), Some(la), Some(irq), Some(de)) =
            (r.u8(), r.u8(), r.u16(), r.bool(), r.bool()) else { return false; };
        self.tp = tp; self.cfg_select = cs; self.cfg_subsel = csub; self.last_avail = la;
        self.irq_pending = irq; self.deassert = de;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vm_memory::{Bytes, GuestAddress, GuestMemoryMmap};

    const DESC: u64 = 0x1000; // descriptor table (16 bytes each)
    const AVAIL: u64 = 0x4000; // avail ring
    const USED: u64 = 0x5000; // used ring
    const BUF: u64 = 0x8000; // guest event buffer

    /// A GuestMemory with a driver-programmed split ring and `heads` buffers of `buflen` bytes each,
    /// chained via 2 descriptors when `two_desc` is set (to exercise multi-desc fill offsets).
    fn setup(dev: &mut VirtioInput, heads: &[u16], buflen: u32, two_desc: bool) -> GuestMemoryMmap {
        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x20000)]).unwrap();
        dev.rings[0].num = 8;
        dev.rings[0].ready = true;
        dev.rings[0].desc = DESC;
        dev.rings[0].avail = AVAIL;
        dev.rings[0].used = USED;

        // descriptor 0 -> BUF[0..], optionally split: desc0 -> first half, desc1 -> second half.
        let half = buflen / 2;
        let write_desc = |idx: u64, addr: u64, len: u32, next: Option<u16>| {
            let mut b = [0u8; 16];
            b[0..8].copy_from_slice(&addr.to_le_bytes());
            b[8..12].copy_from_slice(&len.to_le_bytes());
            let flags: u16 = if next.is_some() {
                0x1 /* NEXT */
            } else {
                0x2 /* WRITE */
            };
            b[12..14].copy_from_slice(&flags.to_le_bytes());
            b[14..16].copy_from_slice(&next.unwrap_or(0).to_le_bytes());
            mem.write_slice(&b, GuestAddress(DESC + idx * 16)).unwrap();
        };
        if two_desc {
            write_desc(0, BUF, half, Some(1));
            write_desc(1, BUF + half as u64, buflen - half, None);
        } else {
            // flags: WRITE only
            let mut b = [0u8; 16];
            b[0..8].copy_from_slice(&BUF.to_le_bytes());
            b[8..12].copy_from_slice(&buflen.to_le_bytes());
            b[12..14].copy_from_slice(&0x2u16.to_le_bytes());
            mem.write_slice(&b, GuestAddress(DESC)).unwrap();
        }

        // avail ring: flags(2) idx(2) ring[](2 each). Post `heads.len()` buffers (all head index 0).
        let mut idx = [0u8; 2];
        idx.copy_from_slice(&(heads.len() as u16).to_le_bytes());
        mem.write_slice(&idx, GuestAddress(AVAIL + 2)).unwrap();
        for (i, h) in heads.iter().enumerate() {
            mem.write_slice(&h.to_le_bytes(), GuestAddress(AVAIL + 4 + (i as u64) * 2))
                .unwrap();
        }
        // used ring idx = 0
        mem.write_slice(&0u16.to_le_bytes(), GuestAddress(USED + 2))
            .unwrap();
        mem
    }

    fn read_event(mem: &GuestMemoryMmap, off: u64) -> InputEvent {
        let mut b = [0u8; 8];
        mem.read_slice(&mut b, GuestAddress(BUF + off)).unwrap();
        InputEvent {
            type_: u16::from_le_bytes([b[0], b[1]]),
            code: u16::from_le_bytes([b[2], b[3]]),
            value: u32::from_le_bytes([b[4], b[5], b[6], b[7]]),
        }
    }

    fn used_idx(mem: &GuestMemoryMmap) -> u16 {
        let mut b = [0u8; 2];
        mem.read_slice(&mut b, GuestAddress(USED + 2)).unwrap();
        u16::from_le_bytes(b)
    }

    #[test]
    fn empty_buffers_are_not_consumed_without_events() {
        let mut dev = VirtioInput::new(InputKind::Keyboard, 27);
        let mem = setup(&mut dev, &[0, 0, 0], 64, false);
        // No pending events: flush must do nothing and NOT advance the avail cursor.
        assert!(!dev.flush_events(&mem));
        assert_eq!(used_idx(&mem), 0);
        assert_eq!(dev.last_avail, 0);
        // Now push a key; exactly ONE buffer is filled, one used entry posted, one avail consumed.
        dev.pending.push_back(InputEvent::key(30, true));
        dev.pending.push_back(InputEvent::syn());
        assert!(dev.flush_events(&mem));
        assert_eq!(used_idx(&mem), 1);
        assert_eq!(dev.last_avail, 1);
        assert_eq!(read_event(&mem, 0).type_, EV_KEY);
        assert_eq!(read_event(&mem, 0).code, 30);
        assert_eq!(read_event(&mem, 8).type_, EV_SYN);
    }

    #[test]
    fn multi_descriptor_chain_fills_at_correct_offsets() {
        let mut dev = VirtioInput::new(InputKind::Keyboard, 27);
        let mem = setup(&mut dev, &[0], 32, true); // two descriptors of 16 bytes = 2 events each
                                                   // Push 4 events (fills both halves) — offset math must place events 2,3 in the SECOND desc.
        dev.pending.push_back(InputEvent::key(30, true));
        dev.pending.push_back(InputEvent::syn());
        dev.pending.push_back(InputEvent::key(30, false));
        dev.pending.push_back(InputEvent::syn());
        assert!(dev.flush_events(&mem));
        // Event 0/1 in desc0 (BUF+0, BUF+8), events 2/3 in desc1 (BUF+16, BUF+24).
        assert_eq!(read_event(&mem, 0).code, 30);
        assert_eq!(read_event(&mem, 0).value, 1);
        assert_eq!(read_event(&mem, 16).code, 30);
        assert_eq!(read_event(&mem, 16).value, 0);
        assert_eq!(read_event(&mem, 24).type_, EV_SYN);
    }

    /// Read a virtio_input_config field through the MMIO transport, the way the driver does: write
    /// `select`/`subsel` into config space, then read the 136-byte config and index into it.
    fn cfg(dev: &mut VirtioInput, select: u8, subsel: u8) -> Vec<u8> {
        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x1000)]).unwrap();
        dev.write(CONFIG_SPACE, &[select], &mem);
        dev.write(CONFIG_SPACE + 1, &[subsel], &mem);
        let mut buf = vec![0u8; 136];
        dev.read(CONFIG_SPACE, &mut buf);
        buf
    }

    #[test]
    fn ev_bits_are_per_type_via_subsel() {
        let mut dev = VirtioInput::new(InputKind::Tablet, 27);
        // EV_KEY for a POINTER: declares pointer buttons (BTN_LEFT etc.) but NOT BTN_TOOL_PEN —
        // otherwise libinput classifies the tablet as a stylus and rejects it for missing resolution.
        let k = cfg(&mut dev, CFG_EV_BITS, EV_KEY as u8);
        assert_eq!(k[2], 42, "EV_KEY bitmap covers up to BTN_TOUCH (byte 41)");
        let get = |bm: &[u8], code: u16| bm[8 + (code / 8) as usize] & (1 << (code % 8)) != 0;
        assert!(get(&k, 0x110), "BTN_LEFT declared");
        assert!(get(&k, 0x14a), "BTN_TOUCH declared");
        assert!(
            !get(&k, 0x140),
            "BTN_TOOL_PEN must NOT be declared (would be a stylus)"
        );
        // EV_ABS: only ABS_X and ABS_Y bits set, size 8.
        let a = cfg(&mut dev, CFG_EV_BITS, EV_ABS as u8);
        assert_eq!(a[2], 8, "EV_ABS bitmap size");
        assert_eq!(a[8] & 0b11, 0b11, "ABS_X|ABS_Y bits set");
        // EV_REL: not emitted by a tablet -> size 0.
        let r = cfg(&mut dev, CFG_EV_BITS, EV_REL as u8);
        assert_eq!(r[2], 0, "tablet has no EV_REL");
    }

    #[test]
    fn abs_info_reports_min_max_so_xorg_accepts_the_axis() {
        let mut dev = VirtioInput::new(InputKind::Tablet, 27);
        let x = cfg(&mut dev, CFG_ABS_INFO, ABS_X as u8);
        assert_eq!(x[2], 20, "absinfo size");
        let min = i32::from_le_bytes([x[8], x[9], x[10], x[11]]);
        let max = i32::from_le_bytes([x[12], x[13], x[14], x[15]]);
        assert_eq!(min, 0);
        assert_eq!(max, ABS_MAX);
        assert!(max > min, "min must be < max or Xorg rejects the axis");
        // An axis we do not have -> size 0.
        let z = cfg(&mut dev, CFG_ABS_INFO, 0x2); // ABS_Z
        assert_eq!(z[2], 0);
    }

    #[test]
    fn keyboard_reports_key_and_rep_but_no_abs() {
        let mut dev = VirtioInput::new(InputKind::Keyboard, 27);
        assert_eq!(cfg(&mut dev, CFG_EV_BITS, EV_KEY as u8)[2], 128);
        assert_eq!(cfg(&mut dev, CFG_EV_BITS, EV_REP as u8)[2], 1);
        assert_eq!(cfg(&mut dev, CFG_EV_BITS, EV_ABS as u8)[2], 0);
        // ID_DEVIDS is an 8-byte struct so the driver sets bUSTYPE (not the BUS_VIRTUAL fallback).
        let ids = cfg(&mut dev, CFG_ID_DEVIDS, 0);
        assert_eq!(ids[2], 8);
    }

    #[test]
    fn status_queue_writes_do_not_clobber_the_event_ring() {
        // Program the EVENT queue (queue 0), then program the STATUS queue (queue 1). The status
        // queue's register writes must not touch the event ring, or the event queue loses its
        // descriptors/QueueReady and the driver never receives an event.
        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x1000)]).unwrap();
        let mut dev = VirtioInput::new(InputKind::Keyboard, 27);
        let w = |dev: &mut VirtioInput, off: u64, v: u32| dev.write(off, &v.to_le_bytes(), &mem);
        // queue 0 (events): num=8, ready, desc/avail/used addresses.
        w(&mut dev, QUEUE_SEL, 0);
        w(&mut dev, QUEUE_NUM, 8);
        w(&mut dev, QUEUE_DESC_LOW, 0x2000);
        w(&mut dev, QUEUE_DRIVER_LOW, 0x3000);
        w(&mut dev, QUEUE_DEVICE_LOW, 0x4000);
        w(&mut dev, QUEUE_READY, 1);
        assert!(
            dev.rings[0].ready && dev.rings[0].num == 8 && dev.rings[0].desc == 0x2000,
            "event queue programmed"
        );
        // queue 1 (status): different addrs + ready. Must be ignored by the event ring.
        w(&mut dev, QUEUE_SEL, 1);
        w(&mut dev, QUEUE_NUM, 16);
        w(&mut dev, QUEUE_DESC_LOW, 0x9000);
        w(&mut dev, QUEUE_READY, 1);
        assert_eq!(
            dev.rings[0].num, 8,
            "status queue num must not change event num"
        );
        assert_eq!(
            dev.rings[0].desc, 0x2000,
            "status queue desc must not change event desc"
        );
        assert!(dev.rings[0].ready, "event queue still ready");
    }

    #[test]
    fn appended_syn_only_when_batch_does_not_end_on_syn() {
        let mut dev = VirtioInput::new(InputKind::Keyboard, 27);
        let mem = setup(&mut dev, &[0], 64, false);
        dev.pending.push_back(InputEvent::key(30, true)); // no SYN queued
        assert!(dev.flush_events(&mem));
        assert_eq!(read_event(&mem, 0).type_, EV_KEY);
        assert_eq!(read_event(&mem, 8).type_, EV_SYN); // appended
    }
}
