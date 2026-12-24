//! Per-connection `ehctrl` session state machine (transport-neutral).
//!
//! A [`CtrlSession`] consumes client frames (`on_client_frame`) and produces server frames through
//! a [`CtrlLink`] sink. Device access goes through the [`CtrlBackend`] trait, so the same session
//! drives a real VM (see `easy-hypervisor-cli`'s `ctrl` glue) or a test double without KVM.
//!
//! Responsibilities:
//!   * Hello / HelloAck / Auth / AuthOk handshake; VIEW vs CONTROL gating.
//!   * Input translation: normalized coordinates + key names -> `HidEvent` (xHCI) and/or
//!     `InputEvent` (VIRTIO-INPUT), plus key-release-all on disconnect.
//!   * ConfigSet validation + Ack, KeyFrameReq, Ping/Pong, ShotReq, ClipGet/ClipSet.
//!   * Video pump helpers: dirty-tile diff of the shared framebuffer into `VideoRaw` frames.
//!
//! The video pump is driven by `pump_video` (called from the transport loop); budgeting to
//! `ConfigSet.fps` and tile sizing lives here so it is testable.

use std::collections::VecDeque;
use std::sync::Arc;

use crate::framebuffer::SharedFb;
use crate::input::{HidEvent, HidQueue, InputEvent};
use crate::ctrl::auth::{Auth, Mode};
use crate::ctrl::keys;
use crate::ctrl::protocol::*;

/// What the backend exposes to a control session. All data comes from VMM devices.
pub trait CtrlBackend: Send + Sync {
    /// The shared framebuffer (`Devices::display_fb()`), if the VM has a display device.
    fn framebuffer(&self) -> Option<SharedFb>;
    /// Re-blit RAM-backed framebuffer devices into the shared framebuffer (call before reading).
    fn refresh_display(&self);
    /// xHCI HID queue (keyboard + absolute tablet), if the VM has xHCI.
    fn hid_queue(&self) -> Option<HidQueue>;
    /// VIRTIO-INPUT event queue (absolute pointer + keys), always present in Machines that
    /// registered the input queue; pushing events is harmless when no virtio-input is attached.
    fn input_queue(&self) -> Arc<std::sync::Mutex<VecDeque<InputEvent>>>;
    /// Wake a HLT-parked vCPU after injecting input.
    fn wake(&self);
    /// Shared PCM tap of the VM's virtio-snd playback stream (ehctrl audio source), if any.
    fn snd_tap(&self) -> Option<Arc<std::sync::Mutex<crate::virtio_snd::PcmTap>>> {
        None
    }
    /// Human-readable VM name for the Hello ServerBlock.
    fn name(&self) -> String {
        "easy-hypervisor".to_string()
    }
}

/// Frame sink (one call per outbound frame; the WebSocket transport turns it into a WS binary frame).
pub trait CtrlLink {
    fn send_frame(&mut self, typ: u8, flags: u8, payload: &[u8]);
    /// A request for an IDR on every subscriber (not used in raw-only M1).
    fn request_keyframe(&mut self) {}
}

/// A simple in-memory link used by tests: records every (type, flags, payload).
#[derive(Default, Debug)]
pub struct CaptureLink {
    pub frames: Vec<(u8, u8, Vec<u8>)>,
}
impl CtrlLink for CaptureLink {
    fn send_frame(&mut self, typ: u8, flags: u8, payload: &[u8]) {
        self.frames.push((typ, flags, payload.to_vec()));
    }
}

/// Configuration of a session (from the daemon CLI/config).
#[derive(Clone, Debug, Default)]
pub struct CtrlConfig {
    /// Token that grants CONTROL; empty = auth disabled (everyone CONTROL).
    pub control_token: String,
    /// Server name in Hello's ServerBlock.
    pub server_name: String,
    /// Maximum video tile edge (pixels). 64 matches the protocol doc; full-frame raw = 0.
    pub tile: u32,
    /// Default frame rate when the client has not sent a ConfigSet.
    pub default_fps: u8,
    /// Default bitrate advertised in Hello (and used by the H.264 rate controller).
    pub default_bitrate: u32,
    /// Preferred video codec: 0 = auto (H.264 when built with `ctrl-h264`, else raw BGRA),
    /// or an explicit `CODEC_*` value (e.g. `CODEC_RAW_BGRA`).
    pub codec: u8,
    /// H.264 IDR interval in frames (0 = default 60).
    pub keyint: u8,
}

/// Per-connection session.
pub struct CtrlSession {
    pub auth: Auth,
    pub mode: Mode,
    pub client_name: String,
    pub backend: Arc<dyn CtrlBackend>,
    pub config: CtrlConfig,
    /// The display geometry last announced in Hello (width, height).
    pub announced: (u16, u16),
    /// Per-connection video config (M1: raw BGRA tiles; width/height/fps/bitrate).
    pub width: Option<u16>,
    pub height: Option<u16>,
    pub fps: u8,
    pub bitrate: u32,
    /// Active video codec (`CODEC_H264` or `CODEC_RAW_BGRA`).
    pub codec: u8,
    /// H.264 IDR interval (frames).
    pub keyint: u8,
    /// Per-session H.264 encoder (lazily (re)created on geometry/config change).
    #[cfg(feature = "ctrl-h264")]
    h264: Option<crate::ctrl::h264::H264Encoder>,
    /// (width, height, fps, bitrate, keyint) the H.264 encoder was built for.
    #[cfg(feature = "ctrl-h264")]
    h264_params: (u32, u32, u8, u32, u8),
    /// Even-padded BGRA scratch used only when the output size has an odd dimension.
    #[cfg(feature = "ctrl-h264")]
    h264_pad: Option<Vec<u8>>,
    pub audio_on: bool,
    /// Per-session Opus encoder (created lazily when the client sends AudioReq).
    #[cfg(feature = "ctrl-opus")]
    audio_enc: Option<crate::ctrl::audio::AudioEncoder>,
    pub hello_acked: bool,
    /// Video seq counter.
    pub seq: u64,
    /// Audio packet sequence counter (Audio frame header).
    pub audio_seq: u32,
    pub start: std::time::Instant,
    /// Previous full frame (BGRA at tile resolution = announced w*h) for dirty detection.
    prev: Option<Vec<u8>>,
    /// Previous announced/encoder geometry for change detection.
    prev_geom: (u16, u16),
    /// Frame timing.
    pub last_frame: Option<std::time::Instant>,
    /// Key state tracking (`name`, implicit mods) so KeyReleaseAll can lift held keys.
    held_keys: Vec<(u8, u8)>,
    /// Pointer position (normalized 0..0x7fff) + button mask for the tablet.
    ptr: (u16, u16, u8),
    /// SCRATCH frame assembled from the shared framebuffer.
    scratch: Vec<u8>,
    /// Fragment reassembler for client frames.
    reasm: Reassembler,
    /// Counters for Stats.
    pub frames_sent: u64,
    pub dropped: u64,
}

impl CtrlSession {
    pub fn new(backend: Arc<dyn CtrlBackend>, cfg: CtrlConfig) -> Self {
        let auth = Auth::new(cfg.control_token.clone());
        let mode = auth.initial_mode();
        let fps = cfg.default_fps.max(1);
        let bitrate = cfg.default_bitrate;
        let keyint = if cfg.keyint == 0 { 60 } else { cfg.keyint };
        // With `ctrl-h264` compiled in, video is H.264 only: raw BGRA is never used as a fallback
        // (an encode failure drops the frame instead of sending raw). Without the feature the
        // build has no encoder and serves raw BGRA only.
        #[cfg(feature = "ctrl-h264")]
        let codec = CODEC_H264;
        #[cfg(not(feature = "ctrl-h264"))]
        let codec = CODEC_RAW_BGRA;
        CtrlSession {
            auth,
            mode,
            client_name: String::new(),
            backend,
            config: cfg,
            announced: (0, 0),
            width: None,
            height: None,
            fps,
            bitrate,
            codec,
            keyint,
            #[cfg(feature = "ctrl-h264")]
            h264: None,
            #[cfg(feature = "ctrl-h264")]
            h264_params: (0, 0, 0, 0, 0),
            #[cfg(feature = "ctrl-h264")]
            h264_pad: None,
            audio_on: false,
            #[cfg(feature = "ctrl-opus")]
            audio_enc: None,
            hello_acked: false,
            seq: 0,
            audio_seq: 0,
            start: std::time::Instant::now(),
            prev: None,
            prev_geom: (0, 0),
            last_frame: None,
            held_keys: Vec::new(),
            ptr: (0, 0, 0),
            scratch: Vec::new(),
            reasm: Reassembler::new(),
            frames_sent: 0,
            dropped: 0,
        }
    }

    /// Current display size from the backend framebuffer (w, h), or (0, 0).
    fn display_size(&self) -> (u16, u16) {
        if let Some(fb) = self.backend.framebuffer() {
            let g = fb.lock().unwrap_or_else(|e| e.into_inner());
            return (g.width.min(u16::MAX as u32) as u16, g.height.min(u16::MAX as u32) as u16);
        }
        (0, 0)
    }

    /// Build the Hello frame payload for the current device state (display geometry, codecs,
    /// input capabilities). `fps` is the connection fps.
    pub fn build_hello(&self) -> Hello {
        let (fw, fh) = self.display_size();
        let (prod_w, prod_h) = if self.width.is_some() && self.height.is_some() {
            (self.width.unwrap(), self.height.unwrap())
        } else {
            (fw, fh)
        };
        let input = InputBlock {
            abs_pointer: true,
            multi_touch: false,
            keyboard: true,
            clipboard: false,
            key_layout: 0,
        };
        let h264 = self.codec == CODEC_H264;
        // Advertise only the codec this build actually serves (H.264 when `ctrl-h264`, else raw).
        let codec_mask = if h264 {
            (1 << (CODEC_H264 - 1)) | (1 << (CODEC_PNG - 1))
        } else {
            (1 << (CODEC_RAW_BGRA - 1)) | (1 << (CODEC_PNG - 1))
        };
        let (enc_w, enc_h) = if h264 { ((prod_w + 1) & !1, (prod_h + 1) & !1) } else { (prod_w, prod_h) };
        let video = VideoBlock {
            codec_mask,
            active_codec: self.codec,
            encoder: if h264 { ENC_OPENH264 } else { ENC_RAW },
            flags: 1 << 1, // runtime-configurable
            bitrate: self.bitrate,
            keyint: if h264 { self.keyint } else { 0 },
            enc_width: enc_w,
            enc_height: enc_h,
        };
        let has_audio = self.audio_available();
        let mut caps = CAP_VIDEO | CAP_INPUT | CAP_CONFIG | CAP_SCREENSHOT;
        if fw > 0 && fh > 0 {
            caps |= CAP_VIDEO;
        }
        if has_audio {
            caps |= CAP_AUDIO;
        }
        Hello {
            version: PROTOCOL_VERSION,
            caps,
            displays: vec![DisplayInfo { id: 0, width: prod_w, height: prod_h, fps: self.fps, rotation: 0 }],
            video: Some(video),
            audio: Some(AudioBlock {
                has_audio,
                codec: AUDIO_OPUS,
                sample_rate: 48_000,
                channels: 2,
                frame_ms: 20,
            }),
            input: Some(input),
            server: Some(ServerBlock {
                name: if self.config.server_name.is_empty() { self.backend.name() } else { self.config.server_name.clone() },
                protocol_min: 1,
                protocol_max: 1,
            }),
        }
    }

    /// True when this build can encode Opus and the VM has a virtio-snd PCM tap with a playback
    /// stream the guest has programmed (a device without a stream still reports hasAudio=1 so a
    /// viewer can opt in before the guest starts playing; the tap just has no data yet).
    pub fn audio_available(&self) -> bool {
        #[cfg(feature = "ctrl-opus")]
        {
            self.backend.snd_tap().is_some()
        }
        #[cfg(not(feature = "ctrl-opus"))]
        {
            false
        }
    }

    /// Geometry the current Hello announces (ConfigSet override, else the source framebuffer).
    fn announced_geom(&self) -> (u16, u16) {
        let (fw, fh) = self.display_size();
        (self.width.unwrap_or(fw), self.height.unwrap_or(fh))
    }

    /// Send the initial Hello (immediately after accept; does not wait for devices).
    pub fn send_hello(&mut self, link: &mut dyn CtrlLink) {
        let hello = self.build_hello();
        link.send_frame(T_HELLO, 0, &hello.encode());
        self.announced = self.announced_geom();
    }

    /// Handle one decoded link frame from the client. Returns false when the session should close.
    pub fn on_client_frame(&mut self, typ: u8, flags: u8, payload: &[u8], link: &mut dyn CtrlLink) -> bool {
        // Fragment reassembly first.
        let Some((typ, flags, payload)) = self.reasm.push(typ, flags, payload) else {
            return true;
        };
        let _ = flags;
        match typ {
            T_AUTH => {
                let m = self.auth.authorize(&payload);
                self.mode = m;
                link.send_frame(T_AUTH_OK, 0, &[m.as_u8(), 1]);
                true
            }
            T_HELLO_ACK => {
                if let Some(ack) = HelloAck::decode(&payload) {
                    self.client_name = ack.client_name;
                    self.hello_acked = true;
                    // No runtime codec switching and no raw fallback: the server's codec is fixed
                    // at build time (H.264 with `ctrl-h264`, raw BGRA otherwise). A client that
                    // asks for the other codec is simply ignored; if it cannot decode, it gets no
                    // picture (frames are dropped rather than downgraded).
                    //
                    // A client that just completed the handshake must start from a keyframe (its
                    // decoder may have missed anything sent before HelloAck).
                    self.prev = None;
                    #[cfg(feature = "ctrl-h264")]
                    if let Some(enc) = self.h264.as_mut() {
                        enc.force_idr();
                    }
                }
                true
            }
            T_PING => {
                link.send_frame(T_PONG, 0, &payload);
                true
            }
            T_CLOSE => false,
            T_KEYFRAME_REQ => {
                // Not a mutation: VIEW may ask for a fresh frame (H.264: forced IDR; raw: full frame).
                self.force_full(link);
                true
            }
            T_AUDIO_REQ => {
                if self.audio_available() {
                    self.audio_on = true;
                    #[cfg(feature = "ctrl-opus")]
                    {
                        if self.audio_enc.is_none() {
                            match crate::ctrl::audio::AudioEncoder::new(crate::ctrl::audio::DEFAULT_BITRATE) {
                                Ok(enc) => self.audio_enc = Some(enc),
                                Err(e) => tracing::warn!(err = %e, "ctrl: opus encoder init failed"),
                            }
                        }
                        // Start from a fresh tap buffer (no stale backlog from before opt-in).
                        if let Some(tap) = self.backend.snd_tap() {
                            tap.lock().unwrap_or_else(|e| e.into_inner()).clear();
                        }
                    }
                }
                true
            }
            T_AUDIO_OFF => {
                self.audio_on = false;
                #[cfg(feature = "ctrl-opus")]
                {
                    self.audio_enc = None;
                }
                true
            }
            T_POINTER_MOVE => {
                if !self.is_control() { return true; }
                let mut r = R::new(&payload);
                let display = r.u8().unwrap_or(0);
                let x = r.u16().unwrap_or(0);
                let y = r.u16().unwrap_or(0);
                let _ = display;
                self.pointer_move(x, y);
                self.backend.wake();
                true
            }
            T_POINTER_BUTTON => {
                if !self.is_control() { return true; }
                let mut r = R::new(&payload);
                let _display = r.u8().unwrap_or(0);
                let button = r.u8().unwrap_or(0);
                let down = r.u8().unwrap_or(0) != 0;
                self.pointer_button(button, down);
                self.backend.wake();
                true
            }
            T_POINTER_SCROLL => {
                if !self.is_control() { return true; }
                let mut r = R::new(&payload);
                let _display = r.u8().unwrap_or(0);
                let dx = r.i16().unwrap_or(0);
                let dy = r.i16().unwrap_or(0);
                self.pointer_scroll(dx, dy);
                self.backend.wake();
                true
            }
            T_KEY => {
                if !self.is_control() { return true; }
                let mut r = R::new(&payload);
                let name_len = r.u8().unwrap_or(0) as usize;
                let name = r.take(name_len).map(|b| String::from_utf8_lossy(b).into_owned()).unwrap_or_default();
                let down = r.u8().unwrap_or(0) != 0;
                let mods = r.u8().unwrap_or(0);
                self.key_event(&name, down, mods);
                self.backend.wake();
                true
            }
            T_TEXT => {
                if !self.is_control() { return true; }
                let text = String::from_utf8_lossy(&payload).into_owned();
                self.type_text(&text);
                self.backend.wake();
                true
            }
            T_KEY_RELEASE_ALL => {
                if self.is_control() { self.release_all_keys(); self.backend.wake(); }
                true
            }
            T_CONFIG_SET => {
                if !self.is_control() {
                    // VIEW cannot reconfigure; answer honestly with a refusal.
                    let ack = encode_config_ack(false, "control token required");
                    link.send_frame(T_CONFIG_ACK, 0, &ack);
                    return true;
                }
                match self.apply_config(&payload) {
                    Ok(()) => {
                        // Order: new Hello first (authoritative geometry), then ConfigAck.
                        let hello = self.build_hello();
                        link.send_frame(T_HELLO, 0, &hello.encode());
                        self.announced = self.announced_geom();
                        self.prev = None; // force full frame at new geometry
                        let ack = encode_config_ack(true, "");
                        link.send_frame(T_CONFIG_ACK, 0, &ack);
                        self.force_full(link);
                    }
                    Err(e) => {
                        let ack = encode_config_ack(false, &e);
                        link.send_frame(T_CONFIG_ACK, 0, &ack);
                    }
                }
                true
            }
            T_SHOT_REQ => {
                if let Some(req) = ShotReq::decode(&payload) {
                    match self.capture_png(&req.region) {
                        Some(png) => {
                            let resp = encode_shot_resp(req.id, ST_OK, req.format, &png);
                            for f in encode_fragmented(T_SHOT_RESP, 0, &resp) {
                                if let Some((fr, _)) = decode_frame(&f) { link.send_frame(fr.typ, fr.flags, fr.payload); }
                            }
                        }
                        None => {
                            let resp = encode_shot_resp(req.id, 1, req.format, &[]);
                            link.send_frame(T_SHOT_RESP, 0, &resp);
                        }
                    }
                }
                true
            }
            T_CLIP_GET => {
                let id = R::new(&payload).u32().unwrap_or(0);
                let mut w = W::new();
                w.u32(id);
                w.u8(ST_OK);
                w.blob32(b"");
                link.send_frame(T_CLIP_DATA, 0, &w.b);
                true
            }
            T_CLIP_SET => {
                if self.is_control() {
                    // No guest clipboard channel in M1: accept and ignore.
                }
                true
            }
            _ => true, // unknown type: skip
        }
    }

    fn is_control(&self) -> bool {
        self.mode == Mode::Control
    }

    /// Connection closed: release whatever keys/buttons are held so the guest is not stuck.
    pub fn on_close(&mut self) {
        if self.is_control() {
            self.release_all_keys();
            self.backend.wake();
        }
    }

    // ---- input translation ---------------------------------------------------------------

    fn pointer_move(&mut self, x: u16, y: u16) {
        let ax = x.min(0x7fff);
        let ay = y.min(0x7fff);
        self.ptr.0 = ax;
        self.ptr.1 = ay;
        if let Some(hq) = self.backend.hid_queue() {
            crate::input::inject_hid_event_into(&hq, &|| {}, HidEvent::Pointer { x: ax, y: ay, buttons: self.ptr.2 });
        }
        let q = self.backend.input_queue();
        let mut g = q.lock().unwrap_or_else(|e| e.into_inner());
        g.push_back(InputEvent::abs(0x00, ax as u32)); // ABS_X
        g.push_back(InputEvent::abs(0x01, ay as u32)); // ABS_Y
        g.push_back(InputEvent::syn());
    }

    fn pointer_button(&mut self, button: u8, down: bool) {
        let bit = match button {
            0 => 0x01,
            1 => 0x04,
            2 => 0x02,
            3 => 0x08,
            4 => 0x10,
            _ => return,
        };
        if down { self.ptr.2 |= bit; } else { self.ptr.2 &= !bit; }
        if let Some(hq) = self.backend.hid_queue() {
            crate::input::inject_hid_event_into(&hq, &|| {}, HidEvent::Pointer { x: self.ptr.0, y: self.ptr.1, buttons: self.ptr.2 });
        }
        // Linux button codes: BTN_LEFT=0x110, BTN_RIGHT=0x111, BTN_MIDDLE=0x112, SIDE=0x113, EXTRA=0x114
        let code = match button {
            0 => 0x110,
            2 => 0x111,
            1 => 0x112,
            3 => 0x113,
            4 => 0x114,
            _ => return,
        };
        let q = self.backend.input_queue();
        let mut g = q.lock().unwrap_or_else(|e| e.into_inner());
        g.push_back(InputEvent::key(code, down));
        g.push_back(InputEvent::syn());
    }

    fn pointer_scroll(&mut self, dx: i16, dy: i16) {
        // Relative scroll: emit REL_WHEEL (0x08) / REL_HWHEEL (0x06) plus button 4/5 steps for HID.
        let q = self.backend.input_queue();
        let mut g = q.lock().unwrap_or_else(|e| e.into_inner());
        if dy != 0 {
            let v = dy.clamp(-10, 10) as u32;
            g.push_back(InputEvent::rel(0x08, v));
            g.push_back(InputEvent::syn());
        }
        if dx != 0 {
            let v = dx.clamp(-10, 10) as u32;
            g.push_back(InputEvent::rel(0x06, v));
            g.push_back(InputEvent::syn());
        }
    }

    fn key_event(&mut self, name: &str, down: bool, mods: u8) {
        // xHCI HID keyboard path.
        if let Some(hq) = self.backend.hid_queue() {
            if let Some((code, mut implicit)) = keys::key_to_hid(name) {
                implicit |= mods_to_hid_mods(mods);
                let ev = HidEvent::RawKey { code, mods: implicit, down };
                crate::input::inject_hid_event_into(&hq, &|| self.backend.wake(), ev);
                if down {
                    self.held_keys.push((code, implicit));
                } else if !self.held_keys.is_empty() {
                    self.held_keys.retain(|(c, m)| !(*c == code && *m == implicit));
                }
            }
        }
        // VIRTIO-INPUT path.
        let q = self.backend.input_queue();
        let mut g = q.lock().unwrap_or_else(|e| e.into_inner());
        // Explicit modifiers from the frame first.
        for (bit, lcode) in [(1u8, 29u16), (2, 42), (4, 56), (8, 125)] {
            if mods & bit != 0 {
                g.push_back(InputEvent::key(lcode, down));
            }
        }
        if let Some(lcode) = keys::key_to_linux(name) {
            g.push_back(InputEvent::key(lcode, down));
        }
        g.push_back(InputEvent::syn());
    }

    fn type_text(&mut self, text: &str) {
        for ch in text.chars() {
            if ch == '\n' || ch == '\r' {
                // Enter: key down/up.
                let q = self.backend.input_queue();
                {
                    let mut g = q.lock().unwrap_or_else(|e| e.into_inner());
                    g.push_back(InputEvent::key(28, true));
                    g.push_back(InputEvent::key(28, false));
                    g.push_back(InputEvent::syn());
                }
                if let Some(hq) = self.backend.hid_queue() {
                    crate::input::inject_hid_event_into(&hq, &|| {}, HidEvent::RawKey { code: 0x28, mods: 0, down: true });
                    crate::input::inject_hid_event_into(&hq, &|| {}, HidEvent::RawKey { code: 0x28, mods: 0, down: false });
                }
                continue;
            }
            if let Some(hq) = self.backend.hid_queue() {
                crate::input::inject_hid_event_into(&hq, &|| {}, HidEvent::Key { ch, down: true });
                crate::input::inject_hid_event_into(&hq, &|| {}, HidEvent::Key { ch, down: false });
            }
            let q = self.backend.input_queue();
            if let Some((code, shift)) = keys::char_to_linux(ch) {
                let mut g = q.lock().unwrap_or_else(|e| e.into_inner());
                if shift { g.push_back(InputEvent::key(42, true)); }
                g.push_back(InputEvent::key(code, true));
                g.push_back(InputEvent::key(code, false));
                if shift { g.push_back(InputEvent::key(42, false)); }
                g.push_back(InputEvent::syn());
            }
        }
    }

    fn release_all_keys(&mut self) {
        let held: Vec<(u8, u8)> = self.held_keys.drain(..).collect();
        if let Some(hq) = self.backend.hid_queue() {
            for (code, mods) in held {
                crate::input::inject_hid_event_into(&hq, &|| {}, HidEvent::RawKey { code, mods, down: false });
            }
        }
        let q = self.backend.input_queue();
        let mut g = q.lock().unwrap_or_else(|e| e.into_inner());
        for code in [29u16, 42, 56, 125] {
            g.push_back(InputEvent::key(code, false));
        }
        g.push_back(InputEvent::syn());
    }

    // ---- configuration -------------------------------------------------------------------

    /// True when this build serves `codec`. H.264 builds serve H.264 only; no-h264 builds serve
    /// raw BGRA only. There is no runtime raw fallback in an H.264 build.
    fn codec_supported(&self, codec: u8) -> bool {
        #[cfg(feature = "ctrl-h264")]
        {
            codec == CODEC_H264
        }
        #[cfg(not(feature = "ctrl-h264"))]
        {
            codec == CODEC_RAW_BGRA
        }
    }

    fn apply_config(&mut self, payload: &[u8]) -> Result<(), String> {
        let c = ConfigSet::decode(payload)?;
        if let Some(w) = c.width {
            if w < 64 || w > 7680 { return Err(format!("width {w} out of range (64..7680)")); }
        }
        if let Some(h) = c.height {
            if h < 64 || h > 7680 { return Err(format!("height {h} out of range (64..7680)")); }
        }
        if let Some(f) = c.fps {
            if f == 0 || f > 120 { return Err(format!("fps {f} out of range (1..120)")); }
        }
        if let Some(b) = c.bitrate {
            if b < 100_000 || b > 50_000_000 { return Err(format!("bitrate {b} out of range")); }
        }
        if let Some(enc) = c.encoder {
            #[cfg(feature = "ctrl-h264")]
            let ok = enc == ENC_UNKNOWN || enc == ENC_OPENH264;
            #[cfg(not(feature = "ctrl-h264"))]
            let ok = enc == ENC_UNKNOWN || enc == ENC_RAW;
            if !ok {
                return Err(format!("encoder {enc} not available"));
            }
        }
        if let Some(codec) = c.codec {
            if !self.codec_supported(codec) {
                return Err(format!("codec {codec} not available"));
            }
        }
        if let Some(w) = c.width { self.width = Some(w); }
        if let Some(h) = c.height { self.height = Some(h); }
        if let Some(f) = c.fps { self.fps = f; }
        if let Some(b) = c.bitrate { self.bitrate = b; }
        Ok(())
    }

    // ---- screenshot ----------------------------------------------------------------------

    /// Capture current framebuffer as PNG (optionally a region "x,y,w,h"), via the shared
    /// framebuffer after `refresh_display()`.
    pub fn capture_png(&self, region: &str) -> Option<Vec<u8>> {
        self.backend.refresh_display();
        let fb = self.backend.framebuffer()?;
        let (px, w, h) = {
            let g = fb.lock().unwrap_or_else(|e| e.into_inner());
            (g.pixels.clone(), g.width, g.height)
        };
        if w == 0 || h == 0 || px.len() < (w as usize * h as usize * 4) { return None; }
        if region.is_empty() {
            return Some(crate::ctrl::png::encode_png_rgb(&px, w, h));
        }
        let n: Vec<i64> = region.split(',').filter_map(|p| p.trim().parse().ok()).collect();
        if n.len() != 4 { return None; }
        let (x, y) = (n[0].max(0) as u32, n[1].max(0) as u32);
        let rw = (n[2].max(1) as u32).min(w.saturating_sub(x));
        let rh = (n[3].max(1) as u32).min(h.saturating_sub(y));
        if rw == 0 || rh == 0 { return None; }
        let mut crop = Vec::with_capacity((rw * rh * 4) as usize);
        for row in 0..rh {
            let start = (((y + row) * w + x) * 4) as usize;
            let end = start + (rw * 4) as usize;
            if end <= px.len() { crop.extend_from_slice(&px[start..end]); }
        }
        Some(crate::ctrl::png::encode_png_rgb(&crop, rw, rh))
    }

    // ---- video pump ----------------------------------------------------------------------

    /// True when enough time passed since the last frame to send another (fps budget).
    pub fn frame_due(&self) -> bool {
        let period = std::time::Duration::from_micros(1_000_000 / (self.fps.max(1) as u64));
        match self.last_frame {
            None => true,
            Some(t) => t.elapsed() >= period,
        }
    }

    /// Force a full frame on the next pump (KeyFrameReq / ConfigSet).
    pub fn force_full(&mut self, link: &mut dyn CtrlLink) {
        self.prev = None;
        self.emit_frame(link, true);
    }

    /// One pump step: read the framebuffer, and if due + changed, send dirty tiles or a full frame.
    /// Returns true if a frame was sent.
    pub fn pump_video(&mut self, link: &mut dyn CtrlLink) -> bool {
        if !self.hello_acked {
            // Still allow frames before HelloAck (some clients just read); but only if a client
            // has not explicitly asked to wait. M1: send anyway once timing allows.
        }
        if !self.frame_due() {
            return false;
        }
        self.emit_frame(link, false)
    }

    /// Drain the virtio-snd PCM tap and send Opus `Audio` (0x20) frames when audio is enabled.
    /// Returns true when at least one Audio frame was sent.
    pub fn pump_audio(&mut self, link: &mut dyn CtrlLink) -> bool {
        #[cfg(feature = "ctrl-opus")]
        {
            if !self.audio_on {
                return false;
            }
            let Some(tap) = self.backend.snd_tap() else { return false };
            let samples = {
                let mut t = tap.lock().unwrap_or_else(|e| e.into_inner());
                if t.buffered_frames() == 0 {
                    return false;
                }
                t.drain()
            };
            if self.audio_enc.is_none() {
                match crate::ctrl::audio::AudioEncoder::new(crate::ctrl::audio::DEFAULT_BITRATE) {
                    Ok(enc) => self.audio_enc = Some(enc),
                    Err(e) => {
                        tracing::warn!(err = %e, "ctrl: opus encoder init failed");
                        return false;
                    }
                }
            }
            let packets = match self.audio_enc.as_mut().unwrap().push(&samples) {
                Ok(p) => p,
                Err(e) => {
                    tracing::warn!(err = %e, "ctrl: opus encode failed");
                    return false;
                }
            };
            let mut sent = false;
            let pts_us = self.start.elapsed().as_micros() as u64;
            for p in packets {
                let hdr = encode_audio_header(self.audio_seq, pts_us);
                let mut payload = Vec::with_capacity(hdr.len() + p.data.len());
                payload.extend_from_slice(&hdr);
                payload.extend_from_slice(&p.data);
                self.audio_seq = self.audio_seq.wrapping_add(1);
                link.send_frame(T_AUDIO, 0, &payload);
                sent = true;
            }
            sent
        }
        #[cfg(not(feature = "ctrl-opus"))]
        {
            let _ = link;
            false
        }
    }

    fn emit_frame(&mut self, link: &mut dyn CtrlLink, force_full: bool) -> bool {
        self.backend.refresh_display();
        let Some(fb) = self.backend.framebuffer() else { return false; };
        let (src_w, src_h, src_len) = {
            let g = fb.lock().unwrap_or_else(|e| e.into_inner());
            (g.width, g.height, g.pixels.len())
        };
        if src_w == 0 || src_h == 0 { return false; }
        // Output geometry: ConfigSet override or source size; scale nearest-neighbour to output.
        let w = self.width.map(|v| v as u32).unwrap_or(src_w).max(1);
        let h = self.height.map(|v| v as u32).unwrap_or(src_h).max(1);
        let need = (w * h * 4) as usize;
        // Copy source pixels out under the lock, then scale.
        let src: Vec<u8> = {
            let g = fb.lock().unwrap_or_else(|e| e.into_inner());
            let n = (src_w * src_h * 4) as usize;
            if g.pixels.len() < n { return false; }
            let _ = src_len;
            g.pixels[..n].to_vec()
        };
        self.scratch.resize(need, 0);
        if (w, h) == (src_w, src_h) {
            self.scratch.copy_from_slice(&src);
        } else {
            scale_bgra(&src, src_w, src_h, &mut self.scratch, w, h);
        }
        let geom_changed = self.prev_geom != (w as u16, h as u16);
        let full = force_full || geom_changed || self.prev.is_none() || self.prev.as_ref().map(|p| p.len() != need).unwrap_or(true);
        // Determine dirty tiles against the previous frame.
        let tile = if self.config.tile == 0 { w.max(1) } else { self.config.tile.max(16) };
        let mut rects: Vec<(u32, u32, u32, u32)> = Vec::new();
        if full {
            rects.push((0, 0, w, h));
        } else if let Some(prev) = &self.prev {
            let mut ty = 0;
            while ty < h {
                let th = tile.min(h - ty);
                let mut tx = 0;
                while tx < w {
                    let tw = tile.min(w - tx);
                    if tile_changed(prev, &self.scratch, w, tx, ty, tw, th) {
                        rects.push((tx, ty, tw, th));
                    }
                    tx += tile;
                }
                ty += tile;
            }
            if rects.is_empty() {
                // Static screen: periodic keepalive every ~15 skipped intervals (~0.5s at 30fps).
                self.last_frame = Some(std::time::Instant::now());
                return false;
            }
        }
        let geom = (w as u16, h as u16);
        // A geometry change must be announced BEFORE the first frame at the new size (Hello is
        // the only authoritative statement of geometry).
        if self.announced != geom {
            let hello = self.build_hello();
            link.send_frame(T_HELLO, 0, &hello.encode());
            self.announced = geom;
        }
        let pts_us = self.start.elapsed().as_micros() as u64;
        #[cfg(feature = "ctrl-h264")]
        {
            // H.264-only build: no raw path at all. `rects` was only used for change detection
            // above (a static screen sends nothing); an encode failure drops the frame.
            let _ = &rects;
            self.emit_h264(link, &full, w, h, pts_us)
        }
        #[cfg(not(feature = "ctrl-h264"))]
        {
            // Raw BGRA path (no-h264 builds only): each dirty rect is its own VideoRaw frame.
            for (rx, ry, rw, rh) in rects {
                let hdr = encode_video_raw_header(
                    0,
                    self.seq,
                    pts_us,
                    if full { 1 } else { 0 },
                    rx as u16,
                    ry as u16,
                    rw as u16,
                    rh as u16,
                    4,
                );
                let mut payload = Vec::with_capacity(hdr.len() + (rw * rh * 4) as usize);
                payload.extend_from_slice(&hdr);
                for row in 0..rh {
                    let off = (((ry + row) * w + rx) * 4) as usize;
                    let end = off + (rw * 4) as usize;
                    payload.extend_from_slice(&self.scratch[off..end]);
                }
                self.seq += 1;
                self.frames_sent += 1;
                link.send_frame(T_VIDEO_RAW, 0, &payload);
            }
            self.prev = Some(self.scratch.clone());
            self.prev_geom = (w as u16, h as u16);
            self.last_frame = Some(std::time::Instant::now());
            true
        }
    }

    /// Encode the current `scratch` BGRA frame as one H.264 Annex-B access unit and send it as a
    /// `Video` frame (0x10). Full frames only (no tiles); `full` forces an IDR.
    #[cfg(feature = "ctrl-h264")]
    fn emit_h264(&mut self, link: &mut dyn CtrlLink, full: &bool, w: u32, h: u32, pts_us: u64) -> bool {
        // H.264 4:2:0 needs even dimensions: encode at the even-rounded-up geometry and crop on
        // the decoder side? No — the browser draws into the canvas at the negotiated size, so we
        // round the *output* geometry to even before scaling (the Hello announces the same size).
        // Here w/h are already even when the source size is even; for odd sources the caller's
        // scratch is padded by one pixel and the extra row/column is clipped by the canvas.
        let ew = (w + 1) & !1;
        let eh = (h + 1) & !1;
        let need = (ew * eh * 4) as usize;
        if self.scratch.len() < (w * h * 4) as usize {
            return false;
        }
        // Rebuild the padded frame only when w/h is odd.
        let frame: &[u8] = if (ew, eh) == (w, h) {
            &self.scratch
        } else {
            let padded = self.h264_pad.get_or_insert_with(|| Vec::new());
            padded.resize(need, 0);
            for y in 0..eh {
                let sy = y.min(h - 1);
                for x in 0..ew {
                    let sx = x.min(w - 1);
                    let si = ((sy * w + sx) * 4) as usize;
                    let di = ((y * ew + x) * 4) as usize;
                    padded[di..di + 4].copy_from_slice(&self.scratch[si..si + 4]);
                }
            }
            padded
        };
        let params = (ew, eh, self.fps, self.bitrate, self.keyint);
        let recreate = self.h264.is_none() || self.h264_params != params;
        if recreate {
            match crate::ctrl::h264::H264Encoder::new(ew, eh, self.fps, self.bitrate, self.keyint) {
                Ok(enc) => {
                    self.h264 = Some(enc);
                    self.h264_params = params;
                }
                Err(e) => {
                    // No raw fallback: drop the frame and report the failure.
                    tracing::warn!(err = %e, "ctrl: h264 encoder init failed; dropping frame");
                    self.last_frame = Some(std::time::Instant::now());
                    return false;
                }
            }
        }
        let enc = match self.h264.as_mut() {
            Some(e) => e,
            None => return false,
        };
        if *full {
            enc.force_idr();
        }
        match enc.encode(frame) {
            Ok(Some(au)) => {
                let flags = if au.keyframe { F_KEYFRAME } else { 0 };
                let hdr = encode_video_header(0, CODEC_H264, self.seq, pts_us);
                let mut payload = Vec::with_capacity(hdr.len() + au.data.len());
                payload.extend_from_slice(&hdr);
                payload.extend_from_slice(&au.data);
                self.seq += 1;
                self.frames_sent += 1;
                link.send_frame(T_VIDEO, flags, &payload);
            }
            Ok(None) => {} // rate control skipped this frame
            Err(e) => {
                // No raw fallback: drop the frame.
                tracing::warn!(err = %e, "ctrl: h264 encode failed; dropping frame");
                self.last_frame = Some(std::time::Instant::now());
                return false;
            }
        }
        self.prev = Some(self.scratch.clone());
        self.prev_geom = (w as u16, h as u16);
        self.last_frame = Some(std::time::Instant::now());
        true
    }
}

fn mods_to_hid_mods(mods: u8) -> u8 {
    // ehctrl mods: bit0 Ctrl, bit1 Shift, bit2 Alt, bit3 Meta == HID boot modifier layout.
    mods & 0x0f
}

fn tile_changed(prev: &[u8], cur: &[u8], stride_w: u32, tx: u32, ty: u32, tw: u32, th: u32) -> bool {
    for row in 0..th {
        let y = ty + row;
        let start = (((y * stride_w) + tx) * 4) as usize;
        let end = start + (tw * 4) as usize;
        if start + (tw * 4) as usize > prev.len() || end > cur.len() { return true; }
        // Compare B,G,R bytes (the X/A byte is ignored).
        if prev[start..end] != cur[start..end] {
            // Ignore alpha-only differences by scanning.
            for i in (start..end).step_by(4) {
                if prev[i] != cur[i] || prev[i + 1] != cur[i + 1] || prev[i + 2] != cur[i + 2] {
                    return true;
                }
            }
        }
    }
    false
}

/// Nearest-neighbour BGRA scale.
fn scale_bgra(src: &[u8], sw: u32, sh: u32, dst: &mut [u8], dw: u32, dh: u32) {
    if sw == 0 || sh == 0 || dw == 0 || dh == 0 { return; }
    for y in 0..dh {
        let sy = ((y as u64 * sh as u64) / dh as u64) as u32;
        for x in 0..dw {
            let sx = ((x as u64 * sw as u64) / dw as u64) as u32;
            let si = ((sy * sw + sx) * 4) as usize;
            let di = ((y * dw + x) * 4) as usize;
            if si + 3 < src.len() && di + 3 < dst.len() {
                dst[di..di + 4].copy_from_slice(&src[si..si + 4]);
            }
        }
    }
}

/// A backend with no devices (handy for unit tests / a VM without a display).
#[derive(Default)]
pub struct NullBackend;
impl CtrlBackend for NullBackend {
    fn framebuffer(&self) -> Option<SharedFb> { None }
    fn refresh_display(&self) {}
    fn hid_queue(&self) -> Option<HidQueue> { None }
    fn input_queue(&self) -> Arc<std::sync::Mutex<VecDeque<InputEvent>>> { Arc::new(std::sync::Mutex::new(VecDeque::new())) }
    fn wake(&self) {}
}

// Re-export alias for docs/ctrl-protocol naming.
pub type TilePump = CtrlSession;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::framebuffer::Framebuffer;

    /// Test backend with a fake framebuffer + queues we can inspect.
    struct TestBackend {
        fb: SharedFb,
        hid: Option<HidQueue>,
        input: Arc<std::sync::Mutex<VecDeque<InputEvent>>>,
        wakes: std::sync::atomic::AtomicU32,
        tap: Option<Arc<std::sync::Mutex<crate::virtio_snd::PcmTap>>>,
    }
    impl TestBackend {
        fn new(w: u32, h: u32, with_hid: bool) -> Self {
            TestBackend {
                fb: Arc::new(std::sync::Mutex::new(Framebuffer::blank(w, h))),
                hid: if with_hid { Some(Arc::new(std::sync::Mutex::new(VecDeque::new()))) } else { None },
                input: Arc::new(std::sync::Mutex::new(VecDeque::new())),
                wakes: std::sync::atomic::AtomicU32::new(0),
                tap: None,
            }
        }
        fn with_tap(mut self) -> Self {
            self.tap = Some(Arc::new(std::sync::Mutex::new(crate::virtio_snd::PcmTap::new())));
            self
        }
    }
    impl CtrlBackend for TestBackend {
        fn framebuffer(&self) -> Option<SharedFb> { Some(self.fb.clone()) }
        fn refresh_display(&self) {}
        fn hid_queue(&self) -> Option<HidQueue> { self.hid.clone() }
        fn input_queue(&self) -> Arc<std::sync::Mutex<VecDeque<InputEvent>>> { self.input.clone() }
        fn wake(&self) { self.wakes.fetch_add(1, std::sync::atomic::Ordering::SeqCst); }
        fn snd_tap(&self) -> Option<Arc<std::sync::Mutex<crate::virtio_snd::PcmTap>>> { self.tap.clone() }
        fn name(&self) -> String { "test-vm".into() }
    }

    fn cfg(token: &str) -> CtrlConfig {
        CtrlConfig { control_token: token.into(), server_name: "ehyp-test".into(), tile: 64, default_fps: 30, default_bitrate: 8_000_000, codec: 0, keyint: 60 }
    }

    #[test]
    fn hello_is_sent_with_geometry_and_active_codec() {
        let be = Arc::new(TestBackend::new(1024, 768, true));
        let mut s = CtrlSession::new(be, cfg(""));
        let mut link = CaptureLink::default();
        s.send_hello(&mut link);
        let (typ, _, payload) = &link.frames[0];
        assert_eq!(*typ, T_HELLO);
        let h = Hello::decode(payload).unwrap();
        assert_eq!(h.version, 1);
        assert_eq!(h.displays[0].width, 1024);
        assert_eq!(h.displays[0].height, 768);
        assert!(h.caps & CAP_VIDEO != 0 && h.caps & CAP_INPUT != 0 && h.caps & CAP_CONFIG != 0);
        let v = h.video.unwrap();
        #[cfg(feature = "ctrl-h264")]
        {
            assert_eq!(v.active_codec, CODEC_H264);
            assert_eq!(v.encoder, ENC_OPENH264);
            assert_ne!(v.codec_mask & (1 << (CODEC_H264 - 1)), 0);
            assert_eq!(v.codec_mask & (1 << (CODEC_RAW_BGRA - 1)), 0, "H.264 build must not advertise raw");
        }
        #[cfg(not(feature = "ctrl-h264"))]
        {
            assert_eq!(v.active_codec, CODEC_RAW_BGRA);
            assert_eq!(v.encoder, ENC_RAW);
            assert_ne!(v.codec_mask & (1 << (CODEC_RAW_BGRA - 1)), 0);
        }
        let inp = h.input.unwrap();
        assert!(inp.keyboard && inp.abs_pointer);
    }

    #[test]
    fn auth_view_drops_mutations_control_allows_them() {
        let be = Arc::new(TestBackend::new(640, 480, true));
        let mut s = CtrlSession::new(be.clone(), cfg("tok"));
        let mut link = CaptureLink::default();
        s.send_hello(&mut link);
        // Default without token: VIEW. Pointer + key are dropped.
        let mut mv = W::new(); mv.u8(0); mv.u16(1000); mv.u16(2000);
        assert!(s.on_client_frame(T_POINTER_MOVE, 0, &mv.b, &mut link));
        assert_eq!(be.wakes.load(std::sync::atomic::Ordering::SeqCst), 0, "VIEW drops pointer");
        // Auth with the right token -> CONTROL.
        assert!(s.on_client_frame(T_AUTH, 0, b"tok", &mut link));
        let auth_ok = link.frames.iter().rev().find(|(t, _, _)| *t == T_AUTH_OK).unwrap();
        assert_eq!(auth_ok.2, vec![MODE_CONTROL, 1]);
        assert!(s.on_client_frame(T_POINTER_MOVE, 0, &mv.b, &mut link));
        assert_eq!(be.wakes.load(std::sync::atomic::Ordering::SeqCst), 1, "CONTROL pointer wakes");
        // ConfigSet is refused in VIEW, accepted in CONTROL.
        let mut s2 = CtrlSession::new(be.clone(), cfg("tok"));
        let mut link2 = CaptureLink::default();
        let cs = ConfigSet { display: 0, width: Some(800), height: Some(600), ..Default::default() };
        assert!(s2.on_client_frame(T_CONFIG_SET, 0, &cs.encode(), &mut link2));
        let (_, _, p) = link2.frames.iter().rev().find(|(t, _, _)| *t == T_CONFIG_ACK).unwrap();
        assert!(!decode_config_ack(p).unwrap().0, "VIEW cannot ConfigSet");
        // Right token then succeeds: Hello + ConfigAck + full frame.
        assert!(s2.on_client_frame(T_AUTH, 0, b"tok", &mut link2));
        assert!(s2.on_client_frame(T_CONFIG_SET, 0, &cs.encode(), &mut link2));
        let idx = link2.frames.iter().rposition(|(t, _, _)| *t == T_CONFIG_ACK).unwrap();
        assert!(decode_config_ack(&link2.frames[idx].2).unwrap().0);
        assert_eq!(link2.frames[idx - 1].0, T_HELLO, "Hello precedes ConfigAck");
        assert_eq!(s2.width, Some(800));
    }

    #[test]
    fn input_frames_reach_hid_and_virtio_input() {
        let be = Arc::new(TestBackend::new(800, 600, true));
        let mut s = CtrlSession::new(be.clone(), cfg("")); // open auth -> CONTROL
        let mut link = CaptureLink::default();
        // Move (normalized coords).
        let mut mv = W::new(); mv.u8(0); mv.u16(16384); mv.u16(8192);
        assert!(s.on_client_frame(T_POINTER_MOVE, 0, &mv.b, &mut link));
        {
            let hq = be.hid.as_ref().unwrap().lock().unwrap();
            assert!(matches!(hq.back(), Some(HidEvent::Pointer { x: 16384, y: 8192, .. })));
        }
        // Key 'a' down/up with Ctrl modifier.
        let mut k = W::new(); k.u8(1); k.bytes(b"a"); k.u8(1); k.u8(1);
        assert!(s.on_client_frame(T_KEY, 0, &k.b, &mut link));
        {
            let hq = be.hid.as_ref().unwrap().lock().unwrap();
            assert!(matches!(hq.back(), Some(HidEvent::RawKey { code: 0x04, mods: 0x01, down: true })));
        }
        let mut k2 = W::new(); k2.u8(1); k2.bytes(b"a"); k2.u8(0); k2.u8(0);
        assert!(s.on_client_frame(T_KEY, 0, &k2.b, &mut link));
        // virtio-input got the Linux keycode 30 (a) and Ctrl 29.
        let inp = be.input.lock().unwrap();
        let codes: Vec<(u16, u32)> = inp.iter().map(|e| (e.code, e.value)).collect();
        assert!(codes.contains(&(29, 1)), "ctrl down");
        assert!(codes.contains(&(30, 1)), "a down");
        assert!(codes.contains(&(30, 0)), "a up");
        drop(inp);
        // Button + text + release-all.
        let mut bt = W::new(); bt.u8(0); bt.u8(0); bt.u8(1);
        assert!(s.on_client_frame(T_POINTER_BUTTON, 0, &bt.b, &mut link));
        assert!(s.on_client_frame(T_TEXT, 0, b"Hi\n", &mut link));
        assert!(s.on_client_frame(T_KEY_RELEASE_ALL, 0, &[], &mut link));
        assert!(!s.on_client_frame(T_CLOSE, 0, &[], &mut link), "Close ends the session");
    }

    #[cfg(not(feature = "ctrl-h264"))]
    #[test]
    fn raw_video_sends_full_then_dirty_tile_and_geometry_change() {
        let be = Arc::new(TestBackend::new(128, 64, false));
        let mut s = CtrlSession::new(be.clone(), CtrlConfig { tile: 64, ..cfg("") });
        let mut link = CaptureLink::default();
        s.send_hello(&mut link);
        link.frames.clear();
        // First frame: one full-frame VideoRaw at the source geometry.
        assert!(s.pump_video(&mut link));
        assert_eq!(link.frames.len(), 1, "full frame is one VideoRaw");
        for (typ, _, payload) in &link.frames {
            assert_eq!(*typ, T_VIDEO_RAW);
            let (h, px) = VideoRawHeader::decode(payload).unwrap();
            assert_eq!(h.flags & 1, 1, "full frame");
            assert_eq!((h.w, h.h, h.bpp), (128, 64, 4));
            assert_eq!(px.len(), 128 * 64 * 4);
        }
        // No change -> no frame (static screen costs nothing).
        link.frames.clear();
        s.last_frame = None;
        assert!(!s.pump_video(&mut link));
        assert!(link.frames.is_empty());
        // Paint one pixel in the second tile -> only that tile is sent.
        {
            let mut g = be.fb.lock().unwrap();
            let i = ((10 * 128) + 100) * 4;
            g.pixels[i] = 0xff; g.pixels[i + 1] = 0x80; g.pixels[i + 2] = 0x40;
        }
        s.last_frame = None;
        assert!(s.pump_video(&mut link));
        assert_eq!(link.frames.len(), 1);
        let (h, _) = VideoRawHeader::decode(&link.frames[0].2).unwrap();
        assert_eq!(h.flags & 1, 0, "partial tile");
        assert_eq!((h.x, h.y, h.w, h.h), (64, 0, 64, 64));
        // KeyFrameReq forces a full frame even when static.
        link.frames.clear();
        s.last_frame = None;
        assert!(s.on_client_frame(T_KEYFRAME_REQ, 0, &[], &mut link));
        assert_eq!(link.frames.len(), 1, "KeyFrameReq sends one full frame");
        // Resize the source -> geometry change triggers Hello + full frame at the new size.
        {
            let mut g = be.fb.lock().unwrap();
            g.width = 96; g.height = 48; g.pixels = vec![0x10u8; 96 * 48 * 4];
        }
        link.frames.clear();
        s.last_frame = None;
        s.config.tile = 0; // full-frame mode
        assert!(s.pump_video(&mut link));
        assert!(link.frames.iter().any(|(t, _, _)| *t == T_VIDEO_RAW));
        assert!(link.frames.iter().any(|(t, _, _)| *t == T_HELLO), "geometry change re-announces Hello");
    }

    #[test]
    fn config_set_scaling_and_validation() {
        let be = Arc::new(TestBackend::new(100, 50, false));
        let mut s = CtrlSession::new(be, cfg(""));
        let mut link = CaptureLink::default();
        // Invalid values are refused and leave the config untouched.
        for bad in [
            ConfigSet { width: Some(10), ..Default::default() },
            ConfigSet { height: Some(0), ..Default::default() },
            ConfigSet { fps: Some(0), ..Default::default() },
            ConfigSet { bitrate: Some(1), ..Default::default() },
            ConfigSet { encoder: Some(ENC_X264), ..Default::default() },
            ConfigSet { codec: Some(CODEC_VP9), ..Default::default() },
        ] {
            link.frames.clear();
            assert!(s.on_client_frame(T_CONFIG_SET, 0, &bad.encode(), &mut link));
            let (_, _, p) = link.frames.iter().find(|(t, _, _)| *t == T_CONFIG_ACK).unwrap();
            assert!(!decode_config_ack(p).unwrap().0, "must refuse {bad:?}");
        }
        assert_eq!((s.width, s.height, s.fps), (None, None, 30));
        // Valid scale to 200x100.
        let good = ConfigSet { width: Some(200), height: Some(100), fps: Some(15), bitrate: Some(2_000_000), ..Default::default() };
        link.frames.clear();
        assert!(s.on_client_frame(T_CONFIG_SET, 0, &good.encode(), &mut link));
        let idx = link.frames.iter().position(|(t, _, _)| *t == T_CONFIG_ACK).unwrap();
        assert!(decode_config_ack(&link.frames[idx].2).unwrap().0);
        assert_eq!((s.width, s.height, s.fps, s.bitrate), (Some(200), Some(100), 15, 2_000_000));
        // The attached full frame is at the scaled size.
        #[cfg(not(feature = "ctrl-h264"))]
        {
            let vr = link.frames.iter().find(|(t, _, _)| *t == T_VIDEO_RAW).unwrap();
            let (h, px) = VideoRawHeader::decode(&vr.2).unwrap();
            assert_eq!((h.w, h.h), (200, 100));
            assert_eq!(px.len(), 200 * 100 * 4);
        }
        #[cfg(feature = "ctrl-h264")]
        {
            let vr = link.frames.iter().find(|(t, _, _)| *t == T_VIDEO).unwrap();
            let (vh, au) = VideoHeader::decode(&vr.2).unwrap();
            assert_eq!(vh.codec, CODEC_H264);
            assert!(!au.is_empty());
            let h = Hello::decode(&link.frames.iter().find(|(t, _, _)| *t == T_HELLO).unwrap().2).unwrap();
            let v = h.video.unwrap();
            assert_eq!((v.enc_width, v.enc_height), (200, 100));
        }
    }

    #[test]
    fn ping_pong_and_screenshot_png() {
        let be = Arc::new(TestBackend::new(32, 16, false));
        // Paint a non-zero pixel so PNG is non-trivial.
        {
            let mut g = be.fb.lock().unwrap();
            g.pixels[0] = 1; g.pixels[1] = 2; g.pixels[2] = 3; g.pixels[3] = 0xff;
        }
        let mut s = CtrlSession::new(be, cfg(""));
        let mut link = CaptureLink::default();
        assert!(s.on_client_frame(T_PING, 0, b"abc", &mut link));
        let (t, _, p) = link.frames.iter().find(|(x, _, _)| *x == T_PONG).unwrap();
        assert_eq!(t, &T_PONG);
        assert_eq!(p, b"abc");
        // Screenshot request (VIEW allowed).
        let req = ShotReq { id: 9, display: 0, format: 0, region: String::new() };
        assert!(s.on_client_frame(T_SHOT_REQ, 0, &req.encode(), &mut link));
        let (_, _, p) = link.frames.iter().find(|(x, _, _)| *x == T_SHOT_RESP).unwrap();
        let (id, st, fmt, data) = decode_shot_resp(p).unwrap();
        assert_eq!((id, st, fmt), (9, 0, 0));
        assert_eq!(&data[..8], b"\x89PNG\r\n\x1a\n");
        // Response carries 32x16 IHDR.
        assert_eq!(&data[16..20], &32u32.to_be_bytes());
        assert_eq!(&data[20..24], &16u32.to_be_bytes());
        // Region crop 8x4.
        let req2 = ShotReq { id: 10, display: 0, format: 0, region: "4,4,8,4".into() };
        link.frames.clear();
        assert!(s.on_client_frame(T_SHOT_REQ, 0, &req2.encode(), &mut link));
        let (_, _, p) = link.frames.iter().find(|(x, _, _)| *x == T_SHOT_RESP).unwrap();
        let (_, st, _, data) = decode_shot_resp(p).unwrap();
        assert_eq!(st, 0);
        assert_eq!(&data[16..20], &8u32.to_be_bytes());
        assert_eq!(&data[20..24], &4u32.to_be_bytes());
    }

    #[cfg(feature = "ctrl-h264")]
    #[test]
    fn h264_session_sends_video_frames_with_sps_pps_and_idr_on_request() {
        let be = Arc::new(TestBackend::new(128, 64, false));
        let mut s = CtrlSession::new(be.clone(), CtrlConfig { codec: CODEC_H264, ..cfg("") });
        let mut link = CaptureLink::default();
        s.send_hello(&mut link);
        let h = Hello::decode(&link.frames[0].2).unwrap();
        let v = h.video.unwrap();
        assert_eq!(v.active_codec, CODEC_H264);
        assert_eq!(v.encoder, ENC_OPENH264);
        assert_ne!(v.codec_mask & (1 << (CODEC_H264 - 1)), 0);
        link.frames.clear();
        // First pump: one Video frame (0x10), KEYFRAME flag, Annex-B with SPS+PPS+IDR.
        assert!(s.pump_video(&mut link));
        let (typ, flags, payload) = link.frames.iter().find(|(t, _, _)| *t == T_VIDEO).expect("Video frame");
        assert_eq!(*typ, T_VIDEO);
        assert_ne!(*flags & F_KEYFRAME, 0, "first AU is an IDR");
        let (vh, au) = VideoHeader::decode(payload).unwrap();
        assert_eq!((vh.display, vh.codec), (0, CODEC_H264));
        assert_eq!(&au[..4], &[0, 0, 0, 1]);
        let has_nal = |t: u8| au.windows(5).any(|w| w[0] == 0 && w[1] == 0 && w[2] == 0 && w[3] == 1 && (w[4] & 0x1f) == t);
        assert!(has_nal(7) && has_nal(8) && has_nal(5), "SPS+PPS+IDR");
        // Static screen -> no frames.
        link.frames.clear();
        s.last_frame = None;
        assert!(!s.pump_video(&mut link));
        assert!(link.frames.is_empty());
        // Paint a pixel -> a delta Video frame (no KEYFRAME).
        {
            let mut g = be.fb.lock().unwrap();
            let i = ((10 * 128) + 50) * 4;
            g.pixels[i] = 0xee; g.pixels[i + 1] = 0x11; g.pixels[i + 2] = 0x22;
        }
        s.last_frame = None;
        assert!(s.pump_video(&mut link));
        let (typ, flags, payload) = link.frames.iter().find(|(t, _, _)| *t == T_VIDEO).unwrap();
        assert_eq!(*typ, T_VIDEO);
        assert_eq!(*flags & F_KEYFRAME, 0, "delta frame");
        let (_, au) = VideoHeader::decode(payload).unwrap();
        assert!(!au.is_empty());
        // KeyFrameReq -> forced IDR.
        link.frames.clear();
        assert!(s.on_client_frame(T_KEYFRAME_REQ, 0, &[], &mut link));
        let (_, flags, _) = link.frames.iter().find(|(t, _, _)| *t == T_VIDEO).unwrap();
        assert_ne!(*flags & F_KEYFRAME, 0, "KeyFrameReq forces IDR");
        // No raw fallback: a ConfigSet asking for raw BGRA is refused and config is unchanged.
        link.frames.clear();
        let cs = ConfigSet { codec: Some(CODEC_RAW_BGRA), ..Default::default() };
        assert!(s.on_client_frame(T_CONFIG_SET, 0, &cs.encode(), &mut link));
        let (_, _, p) = link.frames.iter().find(|(t, _, _)| *t == T_CONFIG_ACK).unwrap();
        assert!(!decode_config_ack(p).unwrap().0, "raw codec refused in H.264 build");
        assert_eq!(s.codec, CODEC_H264);
        // A client that says it can only do raw is ignored: still H.264, no raw frames ever.
        link.frames.clear();
        let ack = HelloAck { version: 1, client_name: "raw-only".into(), codec: CODEC_RAW_BGRA, flags: 0 };
        assert!(s.on_client_frame(T_HELLO_ACK, 0, &ack.encode(), &mut link));
        assert_eq!(s.codec, CODEC_H264);
        s.last_frame = None;
        s.pump_video(&mut link);
        assert!(link.frames.iter().all(|(t, _, _)| *t != T_VIDEO_RAW), "no raw fallback");
        assert!(link.frames.iter().any(|(t, _, _)| *t == T_VIDEO), "still H.264");
    }

    #[cfg(feature = "ctrl-h264")]
    #[test]
    fn encode_failure_drops_frame_without_raw_fallback() {
        // 16x16 is the smallest H.264 size; make the framebuffer too small to encode (8x8) so the
        // encoder cannot be created: the pump must send no frame at all (never raw).
        let be = Arc::new(TestBackend::new(8, 8, false));
        let mut s = CtrlSession::new(be, cfg(""));
        let mut link = CaptureLink::default();
        s.send_hello(&mut link);
        link.frames.clear();
        assert!(!s.pump_video(&mut link), "no frame when encoder init fails");
        assert!(link.frames.iter().all(|(t, _, _)| *t != T_VIDEO_RAW && *t != T_VIDEO));
        assert_eq!(s.codec, CODEC_H264, "codec never downgrades to raw");
    }

    #[cfg(feature = "ctrl-opus")]
    #[test]
    fn audio_req_streams_opus_frames_from_the_snd_tap() {
        let be = Arc::new(TestBackend::new(64, 64, false).with_tap());
        // Program the tap like the guest's SET_PARAMS would: S16 stereo 48 kHz.
        {
            let tap = be.tap.as_ref().unwrap();
            let mut t = tap.lock().unwrap();
            t.set_params(crate::virtio_snd::TapParams { format: 5, channels: 2, rate: 7 });
        }
        let mut s = CtrlSession::new(be.clone(), cfg(""));
        let mut link = CaptureLink::default();
        s.send_hello(&mut link);
        let h = Hello::decode(&link.frames[0].2).unwrap();
        assert!(h.caps & CAP_AUDIO != 0, "CAP_AUDIO advertised with tap+opus");
        assert!(h.audio.unwrap().has_audio);
        // Audio is opt-in: no Audio frames before AudioReq.
        link.frames.clear();
        assert!(!s.pump_audio(&mut link));
        assert!(link.frames.is_empty());
        // AudioReq -> opt in (the tap is cleared of stale backlog); the guest then plays 100 ms
        // of a 440 Hz tone -> five 20 ms Opus packets.
        assert!(s.on_client_frame(T_AUDIO_REQ, 0, &[], &mut link));
        assert!(s.audio_on);
        {
            let tap = be.tap.as_ref().unwrap();
            let mut t = tap.lock().unwrap();
            let mut pcm = Vec::new();
            for i in 0..4800 {
                let v = ((i as f64 * 2.0 * std::f64::consts::PI * 440.0 / 48000.0).sin() * 0.4 * i16::MAX as f64) as i16;
                pcm.extend_from_slice(&v.to_le_bytes());
                pcm.extend_from_slice(&v.to_le_bytes());
            }
            t.push_bytes(&pcm);
        }
        link.frames.clear();
        assert!(s.pump_audio(&mut link));
        let audio: Vec<_> = link.frames.iter().filter(|(t, _, _)| *t == T_AUDIO).collect();
        assert_eq!(audio.len(), 5, "100 ms -> five 20 ms Opus frames");
        for (_, _, p) in &audio {
            let (ah, opus) = AudioHeader::decode(p).unwrap();
            assert!(opus.len() > 5 && opus.len() < 4000, "opus packet size {}", opus.len());
            let _ = ah.pts_us; // session-relative microseconds
        }
        // seq increments per packet.
        let (h0, _) = AudioHeader::decode(&audio[0].2).unwrap();
        let (h1, _) = AudioHeader::decode(&audio[1].2).unwrap();
        assert_eq!(h1.seq, h0.seq + 1);
        // AudioOff stops frames.
        assert!(s.on_client_frame(T_AUDIO_OFF, 0, &[], &mut link));
        assert!(!s.audio_on);
        link.frames.clear();
        assert!(!s.pump_audio(&mut link));
        assert!(link.frames.is_empty());
    }

    #[test]
    fn no_audio_when_build_or_vm_lacks_audio() {
        // No tap on the backend: hasAudio=0 and CAP_AUDIO clear even in a ctrl-opus build.
        let be = Arc::new(TestBackend::new(64, 64, false));
        let mut s = CtrlSession::new(be, cfg(""));
        let mut link = CaptureLink::default();
        s.send_hello(&mut link);
        let h = Hello::decode(&link.frames[0].2).unwrap();
        assert_eq!(h.caps & CAP_AUDIO, 0);
        assert!(!h.audio.unwrap().has_audio);
        // AudioReq is ignored without a tap.
        assert!(s.on_client_frame(T_AUDIO_REQ, 0, &[], &mut link));
        assert!(!s.audio_on);
    }

    #[test]
    fn fragmented_client_frame_reaches_handler_after_reassembly() {
        let be = Arc::new(TestBackend::new(10, 10, false));
        let mut s = CtrlSession::new(be, cfg(""));
        let mut link = CaptureLink::default();
        // Ping split into two fragments; the first yields no Pong, the second does.
        assert!(s.on_client_frame(T_PING, F_MORE, b"he", &mut link));
        assert!(link.frames.is_empty());
        assert!(s.on_client_frame(T_PING, 0, b"llo", &mut link));
        let (_, _, p) = link.frames.iter().find(|(x, _, _)| *x == T_PONG).unwrap();
        assert_eq!(p, b"hello");
    }
}
