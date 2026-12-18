//! The input event shared by every input path: VNC, `/api/command key/click`, the PS/2
//! controller and virtio-input.
//!
//! WHY ITS OWN MODULE: the VNC server, the CLI's input map, the i8042 bridge and virtio-input all
//! speak this type, but they are independent devices. Putting it in `virtio_input` forced the
//! display/input backend to compile the virtio-input device model even in a build that has no
//! virtio-input (or no virtio at all). The wire layout is the Linux evdev `input_event` fields the
//! guest expects: `type: u16, code: u16, value: u32`.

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
