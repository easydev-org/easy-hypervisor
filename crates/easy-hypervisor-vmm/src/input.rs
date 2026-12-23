//! The input event shared by every input path: VNC, `/api/command key/click`, the PS/2
//! controller and virtio-input.
//!
//! WHY ITS OWN MODULE: the VNC server, the CLI's input map, the i8042 bridge and virtio-input all
//! speak this type, but they are independent devices. Putting it in `virtio_input` forced the
//! display/input backend to compile the virtio-input device model even in a build that has no
//! virtio-input (or no virtio at all). The wire layout is the Linux evdev `input_event` fields the
//! guest expects: `type: u16, code: u16, value: u32`.

/// One input event for the xHCI USB HID devices (boot keyboard + absolute tablet).
///
/// WHY HERE: the daemon's `/api/command key/type/click/move` must feed whichever input device the
/// guest actually binds (virtio-input, xHCI HID, ...) without the CLI depending on the xHCI module
/// or its feature. The queue lives in this neutral module; the xHCI device publishes it on creation
/// and drains it from its `poll_hid` hook.
#[derive(Clone, Copy, Debug)]
pub enum HidEvent {
    /// A printable key press (ASCII), for the boot keyboard.
    Key { ch: char, down: bool },
    /// A raw HID boot-protocol key code with modifier bits (for named keys — Esc, Delete,
    /// arrows, F-keys — and combos like Ctrl+Alt+Del that are not printable ASCII). `code` is the
    /// HID usage ID (0 = modifier-only event); `mods` are the modifier bits to press on `down`
    /// and release on `!down` (bit0 LCtrl, bit1 LShift, bit2 LAlt, bit3 LGui).
    RawKey { code: u8, mods: u8, down: bool },
    /// Absolute pointer position in [0, 0x7fff] plus the button mask, for the tablet.
    Pointer { x: u16, y: u16, buttons: u8 },
}

/// A per-VM HID event queue: the xHCI controller drains it, input sources push to it.
pub type HidQueue = std::sync::Arc<std::sync::Mutex<std::collections::VecDeque<HidEvent>>>;

/// Push an event onto a VM's HID queue and wake that VM (no-op for a VM without xHCI).
pub fn inject_hid_event_into(q: &HidQueue, wake: &dyn Fn(), ev: HidEvent) {
    if let Ok(mut g) = q.lock() {
        g.push_back(ev);
    }
    wake();
}

pub const EV_SYN: u16 = 0x00;
pub const EV_KEY: u16 = 0x01;
pub const EV_REL: u16 = 0x02;
pub const EV_ABS: u16 = 0x03;
/// EV_SYN/SYN_REPORT terminates one input packet (Linux input-event-codes.h).
pub const SYN_REPORT: u16 = 0x00;

/// One input event (8 bytes on the wire in virtio-input's `virtio_input_event`).
#[derive(Clone, Copy, Debug)]
pub struct InputEvent {
    pub type_: u16,
    pub code: u16,
    pub value: u32,
}

impl InputEvent {
    pub fn key(code: u16, down: bool) -> Self {
        InputEvent {
            type_: EV_KEY,
            code,
            value: if down { 1 } else { 0 },
        }
    }
    pub fn syn() -> Self {
        InputEvent {
            type_: EV_SYN,
            code: SYN_REPORT,
            value: 0,
        }
    }
    pub fn abs(code: u16, v: u32) -> Self {
        InputEvent {
            type_: EV_ABS,
            code,
            value: v,
        }
    }
    pub fn rel(code: u16, v: u32) -> Self {
        InputEvent {
            type_: EV_REL,
            code,
            value: v,
        }
    }
}
