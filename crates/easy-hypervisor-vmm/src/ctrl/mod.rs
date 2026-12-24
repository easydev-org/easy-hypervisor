//! `ehctrl` — the easy-hypervisor cloud-desktop control protocol (`docs/ctrl-protocol.md`).
//!
//! Data sources are **VMM devices** (same layer as VNC): the display framebuffer published by the
//! machine (`framebuffer::SharedFb`), the guest input queues (`input::HidQueue` /
//! `VecDeque<InputEvent>`) and, from M4, a PCM tap on virtio-snd playback. Nothing runs inside the
//! guest.
//!
//! Module layout:
//!   * `protocol` — wire frames, Hello/config/input serialization, fragment reassembly, auth modes
//!     (pure; unit-tested and fuzzed).
//!   * `auth` — VIEW/CONTROL token policy.
//!   * `keys` — browser key names -> Linux keycodes / USB HID usages.
//!   * `session` — transport-neutral per-connection state machine + [`CtrlBackend`] device
//!     abstraction, so the protocol can be driven and unit-tested without KVM.
//!   * `ws` — a minimal RFC 6455 WebSocket server transport (handshake + frame read/write).
//!   * `server` — runs sessions over WebSocket connections for a [`CtrlBackend`] (one or many VMs).
//!     Lives in the CLI (`daemon`) for the in-process VM; the session logic here is shared.

pub mod auth;
#[cfg(feature = "ctrl-opus")]
pub mod audio;
#[cfg(feature = "ctrl-h264")]
pub mod h264;
#[cfg(all(feature = "ctrl-h264", target_env = "musl"))]
pub mod cxx_shim;
#[cfg(test)]
pub mod fuzz;
pub mod keys;
pub mod png;
pub mod protocol;
pub mod session;
pub mod ws;

pub use auth::{Auth, Mode};
pub use protocol::{
    AudioBlock, ConfigSet, DisplayInfo, Hello, HelloAck, InputBlock, VideoBlock,
};
pub use session::{CtrlBackend, CtrlConfig, CtrlLink, CtrlSession, NullBackend, TilePump};
