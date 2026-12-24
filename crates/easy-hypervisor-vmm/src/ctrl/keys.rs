//! Browser key names (W3C `KeyboardEvent.key` values and single characters) mapped to the two
//! guest input backends: Linux input keycodes (VIRTIO-INPUT) and USB HID boot-keyboard usages
//! (xHCI). Modifier bit layouts shared with `ehctrl` Key frames:
//!   bit0 Ctrl, bit1 Shift, bit2 Alt, bit3 Meta
//! which is also the HID boot report modifier byte layout (LCtrl/LShift/LAlt/LGui).

/// Linux input keycodes (`input-event-codes.h`, `KEY_*`).
pub fn key_to_linux(name: &str) -> Option<u16> {
    let t = name.trim();
    if t.is_empty() {
        return None;
    }
    // Single character (printable ASCII).
    let chars: Vec<char> = t.chars().collect();
    if chars.len() == 1 {
        let c = chars[0];
        let base = c.to_ascii_lowercase();
        return match base {
            'a' => Some(30), 'b' => Some(48), 'c' => Some(46), 'd' => Some(32), 'e' => Some(18),
            'f' => Some(33), 'g' => Some(34), 'h' => Some(35), 'i' => Some(23), 'j' => Some(36),
            'k' => Some(37), 'l' => Some(38), 'm' => Some(50), 'n' => Some(49), 'o' => Some(24),
            'p' => Some(25), 'q' => Some(16), 'r' => Some(19), 's' => Some(31), 't' => Some(20),
            'u' => Some(22), 'v' => Some(47), 'w' => Some(17), 'x' => Some(45), 'y' => Some(21),
            'z' => Some(44),
            '1' => Some(2), '2' => Some(3), '3' => Some(4), '4' => Some(5), '5' => Some(6),
            '6' => Some(7), '7' => Some(8), '8' => Some(9), '9' => Some(10), '0' => Some(11),
            '-' => Some(12), '=' => Some(13), '[' => Some(26), ']' => Some(27), '\\' => Some(43),
            ';' => Some(39), '\'' => Some(40), '`' => Some(41), ',' => Some(51), '.' => Some(52),
            '/' => Some(53), ' ' => Some(57),
            // US-layout shifted symbols map to their physical key; the frame's `mods` carries Shift.
            '!' => Some(2), '@' => Some(3), '#' => Some(4), '$' => Some(5), '%' => Some(6),
            '^' => Some(7), '&' => Some(8), '*' => Some(9), '(' => Some(10), ')' => Some(11),
            '_' => Some(12), '+' => Some(13), '{' => Some(26), '}' => Some(27), '|' => Some(43),
            ':' => Some(39), '"' => Some(40), '~' => Some(41), '<' => Some(51), '>' => Some(52),
            '?' => Some(53),
            _ => None,
        };
    }
    let lower = t.to_ascii_lowercase();
    let code = match lower.as_str() {
        "enter" | "return" => 28,
        "escape" | "esc" => 1,
        "backspace" => 14,
        "tab" => 15,
        "capslock" | "caps_lock" => 58,
        "space" | "spacebar" => 57,
        "delete" | "del" => 111,
        "insert" => 110,
        "home" => 102,
        "end" => 107,
        "pageup" | "page_up" => 104,
        "pagedown" | "page_down" => 109,
        "arrowleft" | "left" => 105,
        "arrowright" | "right" => 106,
        "arrowup" | "up" => 103,
        "arrowdown" | "down" => 108,
        "shift" | "shiftleft" | "shiftright" => 42,
        "control" | "ctrl" | "controlleft" | "controlright" => 29,
        "alt" | "altleft" | "altright" => 56,
        "meta" | "os" | "super" | "win" | "metaleft" | "metaright" => 125,
        "printscreen" => 99,
        "scrolllock" => 70,
        "pause" => 119,
        "contextmenu" => 127,
        "f1" => 59, "f2" => 60, "f3" => 61, "f4" => 62, "f5" => 63, "f6" => 64,
        "f7" => 65, "f8" => 66, "f9" => 67, "f10" => 68, "f11" => 87, "f12" => 88,
        _ => return None,
    };
    Some(code)
}

/// USB HID boot-keyboard usage + implicit modifier bits for a key name.
pub fn key_to_hid(name: &str) -> Option<(u8, u8)> {
    // Modifier bits: bit0 LCtrl, bit1 LShift, bit2 LAlt, bit3 LGui.
    let t = name.trim().to_ascii_lowercase();
    if t.is_empty() {
        return None;
    }
    let named: Option<(u8, u8)> = match t.as_str() {
        "control" | "ctrl" | "controlleft" | "controlright" => Some((0xe0, 0x01)),
        "shift" | "shiftleft" | "shiftright" => Some((0xe1, 0x02)),
        "alt" | "altleft" | "altright" => Some((0xe2, 0x04)),
        "meta" | "os" | "super" | "win" | "metaleft" | "metaright" => Some((0xe3, 0x08)),
        "enter" | "return" => Some((0x28, 0)),
        "escape" | "esc" => Some((0x29, 0)),
        "backspace" => Some((0x2a, 0)),
        "tab" => Some((0x2b, 0)),
        "space" | "spacebar" => Some((0x2c, 0)),
        "delete" | "del" => Some((0x4c, 0)),
        "insert" => Some((0x49, 0)),
        "home" => Some((0x4a, 0)),
        "end" => Some((0x4d, 0)),
        "pageup" | "page_up" => Some((0x4b, 0)),
        "pagedown" | "page_down" => Some((0x4e, 0)),
        "arrowright" | "right" => Some((0x4f, 0)),
        "arrowleft" | "left" => Some((0x50, 0)),
        "arrowdown" | "down" => Some((0x51, 0)),
        "arrowup" | "up" => Some((0x52, 0)),
        "f1" => Some((0x3a, 0)), "f2" => Some((0x3b, 0)), "f3" => Some((0x3c, 0)),
        "f4" => Some((0x3d, 0)), "f5" => Some((0x3e, 0)), "f6" => Some((0x3f, 0)),
        "f7" => Some((0x40, 0)), "f8" => Some((0x41, 0)), "f9" => Some((0x42, 0)),
        "f10" => Some((0x43, 0)), "f11" => Some((0x44, 0)), "f12" => Some((0x45, 0)),
        _ => None,
    };
    if let Some(v) = named {
        return Some(v);
    }
    let chars: Vec<char> = name.chars().collect();
    if chars.len() == 1 {
        let c = chars[0];
        let (b, implicit_mods) = if c.is_ascii_uppercase() {
            (c.to_ascii_lowercase(), 0x02u8) // Shift
        } else {
            (c, 0u8)
        };
        let code = match b {
            'a'..='z' => 0x04 + (b as u8 - b'a'),
            '1'..='9' => 0x1e + (b as u8 - b'1'),
            '0' => 0x27,
            '-' => 0x2d, '=' => 0x2e, '[' => 0x2f, ']' => 0x30, '\\' => 0x31,
            ';' => 0x33, '\'' => 0x34, '`' => 0x35, ',' => 0x36, '.' => 0x37, '/' => 0x38,
            ' ' => 0x2c,
            // US-layout shifted symbols map to their physical key; Shift is in the frame's mods.
            '!' => 0x1e, '@' => 0x1f, '#' => 0x20, '$' => 0x21, '%' => 0x22, '^' => 0x23,
            '&' => 0x24, '*' => 0x25, '(' => 0x26, ')' => 0x27, '_' => 0x2d, '+' => 0x2e,
            '{' => 0x2f, '}' => 0x30, '|' => 0x31, ':' => 0x33, '"' => 0x34, '~' => 0x35,
            '<' => 0x36, '>' => 0x37, '?' => 0x38,
            _ => return None,
        };
        return Some((code, implicit_mods));
    }
    None
}

/// Linux keycode for typing `c` as text (uppercase/symbols report the shifted base key).
/// Returns `(keycode, needs_shift)`.
pub fn char_to_linux(c: char) -> Option<(u16, bool)> {
    if c.is_ascii_uppercase() {
        return key_to_linux(&c.to_ascii_lowercase().to_string()).map(|k| (k, true));
    }
    let shifted = matches!(c, '!' | '@' | '#' | '$' | '%' | '^' | '&' | '*' | '(' | ')' | '_' | '+'
        | '{' | '}' | '|' | ':' | '"' | '~' | '<' | '>' | '?');
    key_to_linux(&c.to_string()).map(|k| (k, shifted))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn common_names_map_to_linux_and_hid() {
        assert_eq!(key_to_linux("a"), Some(30));
        assert_eq!(key_to_linux("A"), Some(30));
        assert_eq!(key_to_linux("Enter"), Some(28));
        assert_eq!(key_to_linux("ArrowLeft"), Some(105));
        assert_eq!(key_to_linux("F5"), Some(63));
        assert_eq!(key_to_linux("Control"), Some(29));
        assert_eq!(key_to_linux("bogus_key"), None);

        assert_eq!(key_to_hid("a"), Some((0x04, 0)));
        assert_eq!(key_to_hid("A"), Some((0x04, 0x02)));
        assert_eq!(key_to_hid("Enter"), Some((0x28, 0)));
        assert_eq!(key_to_hid("Shift"), Some((0xe1, 0x02)));
        assert_eq!(key_to_hid("ArrowUp"), Some((0x52, 0)));
        assert_eq!(key_to_hid("F12"), Some((0x45, 0)));
        assert_eq!(key_to_hid("bogus_key"), None);
    }

    #[test]
    fn char_to_linux_marks_shift_for_uppercase() {
        assert_eq!(char_to_linux('a'), Some((30, false)));
        assert_eq!(char_to_linux('A'), Some((30, true)));
        assert_eq!(char_to_linux('1'), Some((2, false)));
        assert_eq!(char_to_linux('?'), Some((53, true)));
        assert_eq!(char_to_linux('!'), Some((2, true)));
    }
}
