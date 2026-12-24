//! VIEW / CONTROL access control for `ehctrl` (same model as easystream's `auth.rs`).
//!
//! * No token configured            -> auth off, every connection is CONTROL (dev mode; logged).
//! * control token configured       -> presenting it upgrades from VIEW to CONTROL; anything else
//!                                     (missing / wrong token) stays VIEW.
//! * VIEW is the default: video, audio opt-in, screenshots, ping, KeyFrameReq and clipboard reads
//!   are allowed; input, ConfigSet and clipboard writes are dropped.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Read-only.
    View,
    /// Full control (input + configuration).
    Control,
}

impl Mode {
    pub fn as_u8(self) -> u8 {
        match self {
            Mode::View => 0,
            Mode::Control => 1,
        }
    }
}

/// Constant-time byte comparison (avoids leaking the token length/prefix via timing).
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut d = 0u8;
    for i in 0..a.len() {
        d |= a[i] ^ b[i];
    }
    d == 0
}

/// Authorization policy for a control session.
#[derive(Clone, Debug, Default)]
pub struct Auth {
    /// Token that grants CONTROL; empty = auth disabled (open).
    control_token: String,
}

impl Auth {
    pub fn new(control_token: impl Into<String>) -> Self {
        Auth { control_token: control_token.into() }
    }

    /// True when no token is configured (every connection is CONTROL).
    pub fn is_open(&self) -> bool {
        self.control_token.is_empty()
    }

    /// Map a presented token to a mode. Never fails: a missing or wrong token is VIEW.
    pub fn authorize(&self, token: &[u8]) -> Mode {
        if self.is_open() {
            return Mode::Control;
        }
        if ct_eq(token, self.control_token.as_bytes()) {
            Mode::Control
        } else {
            Mode::View
        }
    }

    /// A fresh connection's initial mode: CONTROL only when auth is disabled.
    pub fn initial_mode(&self) -> Mode {
        if self.is_open() { Mode::Control } else { Mode::View }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn open_auth_allows_everything_but_tagged_token_denies_wrong() {
        let open = Auth::new("");
        assert!(open.is_open());
        assert_eq!(open.initial_mode(), Mode::Control);
        assert_eq!(open.authorize(b"anything"), Mode::Control);

        let a = Auth::new("secret-token");
        assert!(!a.is_open());
        assert_eq!(a.initial_mode(), Mode::View);
        assert_eq!(a.authorize(b"secret-token"), Mode::Control);
        assert_eq!(a.authorize(b""), Mode::View);
        assert_eq!(a.authorize(b"secret-toke"), Mode::View);
        assert_eq!(a.authorize(b"secret-tokens"), Mode::View);
        assert_eq!(a.authorize(b"wrong"), Mode::View);
    }
}
