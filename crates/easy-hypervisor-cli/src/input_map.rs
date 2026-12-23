//! Keyboard/mouse input mapping helpers, split out of daemon.rs.

use std::sync::Arc;
use easy_hypervisor_vmm::input::InputEvent;
use crate::daemon::*;

pub(crate) fn key_to_keysym(spec: &str) -> Option<Vec<(u16, bool)>> {
    let mut mods: Vec<u16> = Vec::new();
    let mut key: Option<u16> = None;
    for part in spec.split('+') {
        let p = part.trim().to_ascii_lowercase();
        let m = match p.as_str() {
            "ctrl" | "control" => Some(29u16),
            "shift" => Some(42),
            "alt" => Some(56),
            "super" | "meta" | "win" => Some(125),
            _ => None,
        };
        if let Some(mc) = m {
            mods.push(mc);
        } else {
            key = token_to_keycode(&p);
        }
    }
    let kc = key?;
    let mut out: Vec<(u16, bool)> = Vec::new();
    for mc in &mods {
        out.push((*mc, true));
    }
    out.push((kc, true));
    out.push((kc, false));
    for mc in mods.iter().rev() {
        out.push((*mc, false));
    }
    Some(out)
}

/// A single key token -> Linux KEY code (a small table; letters/digits via the same layout as VNC).
pub(crate) fn token_to_keycode(tok: &str) -> Option<u16> {
    let one = |c: char| -> Option<u16> {
        match c {
            'a'..='z' => Some(match c {
                'a' => 30,
                'b' => 48,
                'c' => 46,
                'd' => 32,
                'e' => 18,
                'f' => 33,
                'g' => 34,
                'h' => 35,
                'i' => 23,
                'j' => 36,
                'k' => 37,
                'l' => 38,
                'm' => 50,
                'n' => 49,
                'o' => 24,
                'p' => 25,
                'q' => 16,
                'r' => 19,
                's' => 31,
                't' => 20,
                'u' => 22,
                'v' => 47,
                'w' => 17,
                'x' => 45,
                'y' => 21,
                'z' => 44,
                _ => return None,
            }),
            '1'..='9' => Some(2 + (c as u16 - '1' as u16)),
            '0' => Some(11),
            ' ' => Some(57),
            _ => None,
        }
    };
    match tok {
        "ret" | "return" | "enter" => Some(28),
        "esc" | "escape" => Some(1),
        "tab" => Some(15),
        "space" => Some(57),
        "backspace" | "bs" => Some(14),
        "del" | "delete" => Some(111),
        "up" => Some(103),
        "down" => Some(108),
        "left" => Some(105),
        "right" => Some(106),
        "home" => Some(102),
        "end" => Some(107),
        "pageup" | "pgup" => Some(104),
        "pagedown" | "pgdn" => Some(109),
        _ if tok.chars().count() == 1 => one(tok.chars().next().unwrap()),
        _ => None,
    }
}

pub(crate) fn type_text(ctl: &Arc<VmControl>, text: &str, _gap_ms: u64) {
    // xHCI USB boot keyboard (Windows/macOS bind USB HID, not PS/2): push each char as a
    // key-down + key-up HID event. No-op when the machine has no xHCI device.
    if let Some(hq) = &ctl.hid {
        for ch in text.chars() {
            easy_hypervisor_vmm::input::inject_hid_event_into(
                hq, &|| ctl.ctl.notify_wake(), easy_hypervisor_vmm::input::HidEvent::Key { ch, down: true },
            );
            easy_hypervisor_vmm::input::inject_hid_event_into(
                hq, &|| ctl.ctl.notify_wake(), easy_hypervisor_vmm::input::HidEvent::Key { ch, down: false },
            );
        }
    }
    let mut q = ctl.input.lock().unwrap_or_else(|e| e.into_inner());
    for ch in text.chars() {
        // Uppercase letters need Shift held.
        let (code, shift) = if ch.is_ascii_uppercase() {
            (token_to_keycode(&ch.to_ascii_lowercase().to_string()), true)
        } else {
            (token_to_keycode(&ch.to_string()), false)
        };
        let Some(code) = code else { continue };
        if shift {
            q.push_back(InputEvent::key(42, true));
        }
        q.push_back(InputEvent::key(code, true));
        q.push_back(InputEvent::key(code, false));
        if shift {
            q.push_back(InputEvent::key(42, false));
        }
        q.push_back(InputEvent::syn());
    }
    drop(q);
    // A guest parked in HLT only wakes on an eventfd/SIGUSR1 kick; see the `key` command.
    ctl.ctl.notify_wake();
}

pub(crate) fn click(ctl: &Arc<VmControl>, x: i64, y: i64, times: usize) {
    let (w, h) = fb_dims(ctl);
    // xHCI absolute tablet: move to (x,y) scaled to 0..0x7fff, then press/release.
    let (sw, sh) = (w.max(1) as i64, h.max(1) as i64);
    let hx = ((x.clamp(0, sw) * 0x7fff) / sw) as u16;
    let hy = ((y.clamp(0, sh) * 0x7fff) / sh) as u16;
    if let Some(hq) = &ctl.hid {
        for _ in 0..times {
            for b in [0u8, 1, 0] {
                easy_hypervisor_vmm::input::inject_hid_event_into(
                    hq, &|| ctl.ctl.notify_wake(),
                    easy_hypervisor_vmm::input::HidEvent::Pointer { x: hx, y: hy, buttons: b },
                );
            }
        }
    }
    let mut q = ctl.input.lock().unwrap_or_else(|e| e.into_inner());
    let ax = scale(x, w);
    let ay = scale(y, h);
    for _ in 0..times {
        q.push_back(InputEvent::abs(0x00, ax));
        q.push_back(InputEvent::abs(0x01, ay));
        q.push_back(InputEvent::key(0x110, true)); // BTN_LEFT
        q.push_back(InputEvent::syn());
        q.push_back(InputEvent::key(0x110, false));
        q.push_back(InputEvent::syn());
    }
    drop(q);
    ctl.ctl.notify_wake();
}

pub(crate) fn move_to(ctl: &Arc<VmControl>, x: i64, y: i64) {
    let (w, h) = fb_dims(ctl);
    let (sw, sh) = (w.max(1) as i64, h.max(1) as i64);
    if let Some(hq) = &ctl.hid {
        easy_hypervisor_vmm::input::inject_hid_event_into(
            hq, &|| ctl.ctl.notify_wake(),
            easy_hypervisor_vmm::input::HidEvent::Pointer {
                x: ((x.clamp(0, sw) * 0x7fff) / sw) as u16,
                y: ((y.clamp(0, sh) * 0x7fff) / sh) as u16,
                buttons: 0,
            },
        );
    }
    let mut q = ctl.input.lock().unwrap_or_else(|e| e.into_inner());
    q.push_back(InputEvent::abs(0x00, scale(x, w)));
    q.push_back(InputEvent::abs(0x01, scale(y, h)));
    q.push_back(InputEvent::syn());
    drop(q);
    ctl.ctl.notify_wake();
}

pub(crate) fn scale(v: i64, dim: u32) -> u32 {
    let d = dim.max(1) as i64;
    ((v.clamp(0, d - 1) as i64) * 32767 / (d - 1).max(1)) as u32
}
