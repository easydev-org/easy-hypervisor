//! `ehctrl.v1` wire protocol: frame encoding/decoding, Hello/config/input serialization.
//!
//! See `docs/ctrl-protocol.md`. Everything here is pure (no I/O, no runtime state) so it can be
//! unit-tested and fuzzed; the session state machine lives in `session.rs` and the WebSocket
//! transport in `ws.rs`.
//!
//! Frame layout (big-endian):
//! ```text
//! 0      type u8
//! 1      flags u8   (bit0 MORE=more fragments, bit1 COMPRESSED=zstd, bit2 KEYFRAME)
//! 2..6   length u32 (payload bytes)
//! 6..    payload
//! ```
//! A receiver MUST skip unknown frame types (by `length`), reassemble `MORE` fragments by
//! concatenating same-type payloads, and ignore unknown flag bits.

use std::collections::HashMap;

pub const PROTOCOL_VERSION: u8 = 1;
pub const MAX_FRAME_LEN: usize = 16 * 1024 * 1024;
pub const MAX_FRAGMENT_LEN: usize = 1 * 1024 * 1024;

// ---- frame type ids -----------------------------------------------------------------------
// Session / handshake
pub const T_HELLO: u8 = 0x01;
pub const T_HELLO_ACK: u8 = 0x02;
pub const T_AUTH: u8 = 0x03;
pub const T_AUTH_OK: u8 = 0x04;
pub const T_PING: u8 = 0x50;
pub const T_PONG: u8 = 0x51;
pub const T_CLOSE: u8 = 0x7f;
// Video
pub const T_VIDEO: u8 = 0x10;
pub const T_VIDEO_RAW: u8 = 0x11;
// Audio
pub const T_AUDIO: u8 = 0x20;
pub const T_AUDIO_REQ: u8 = 0x21;
pub const T_AUDIO_OFF: u8 = 0x22;
// Input
pub const T_POINTER_MOVE: u8 = 0x30;
pub const T_POINTER_BUTTON: u8 = 0x31;
pub const T_POINTER_SCROLL: u8 = 0x32;
pub const T_KEY: u8 = 0x33;
pub const T_TEXT: u8 = 0x34;
pub const T_KEY_RELEASE_ALL: u8 = 0x35;
// Config / quality
pub const T_CONFIG_SET: u8 = 0x40;
pub const T_CONFIG_ACK: u8 = 0x41;
pub const T_KEYFRAME_REQ: u8 = 0x42;
pub const T_STATS: u8 = 0x43;
// Requests with id
pub const T_SHOT_REQ: u8 = 0x60;
pub const T_SHOT_RESP: u8 = 0x61;
pub const T_CLIP_GET: u8 = 0x62;
pub const T_CLIP_DATA: u8 = 0x63;
pub const T_CLIP_SET: u8 = 0x64;
pub const T_CURSOR_SET: u8 = 0x65;
pub const T_BELL: u8 = 0x66;
// Reserved for future in-session VM control (not in v1)
pub const T_CTRL_BASE: u8 = 0x70;

// ---- flags --------------------------------------------------------------------------------
pub const F_MORE: u8 = 1 << 0;
pub const F_COMPRESSED: u8 = 1 << 1;
pub const F_KEYFRAME: u8 = 1 << 2;
pub const F_DISPLAY: u8 = 1 << 3;

// ---- capabilities (Hello) -----------------------------------------------------------------
pub const CAP_VIDEO: u32 = 1 << 0;
pub const CAP_AUDIO: u32 = 1 << 1;
pub const CAP_INPUT: u32 = 1 << 2;
pub const CAP_CONFIG: u32 = 1 << 3;
pub const CAP_SCREENSHOT: u32 = 1 << 4;
pub const CAP_CLIPBOARD: u32 = 1 << 5;
pub const CAP_MULTI_DISPLAY: u32 = 1 << 6;

// ---- codecs -------------------------------------------------------------------------------
pub const CODEC_H264: u8 = 1;
pub const CODEC_VP9: u8 = 2;
pub const CODEC_AV1: u8 = 3;
pub const CODEC_RAW_BGRA: u8 = 4;
pub const CODEC_PNG: u8 = 5;
pub const CODEC_WEBP: u8 = 6;

pub const ENC_UNKNOWN: u8 = 0;
pub const ENC_X264: u8 = 1;
pub const ENC_VAAPI: u8 = 2;
pub const ENC_MFT: u8 = 3;
pub const ENC_VIDEOTOOLBOX: u8 = 4;
pub const ENC_MEDIACODEC: u8 = 5;
pub const ENC_RAW: u8 = 6;
pub const ENC_OPENH264: u8 = 7;

pub const AUDIO_OPUS: u8 = 1;

// ---- Hello block tags ---------------------------------------------------------------------
pub const BLK_VIDEO: u8 = 0x01;
pub const BLK_AUDIO: u8 = 0x02;
pub const BLK_INPUT: u8 = 0x03;
pub const BLK_SERVER: u8 = 0x04;

// ---- auth modes ---------------------------------------------------------------------------
pub const MODE_VIEW: u8 = 0;
pub const MODE_CONTROL: u8 = 1;

// ---- errors / status ----------------------------------------------------------------------
pub const ST_OK: u8 = 0;

// ---- helpers ------------------------------------------------------------------------------

/// A decoded frame (payload borrowed from the caller's buffer).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Frame<'a> {
    pub typ: u8,
    pub flags: u8,
    pub payload: &'a [u8],
}

/// Encode a frame header (6 big-endian bytes) into a fresh Vec, followed by `payload`.
pub fn encode_frame(typ: u8, flags: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(6 + payload.len());
    out.push(typ);
    out.push(flags);
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// Try to split one frame off the front of `buf`. Returns `None` when more bytes are needed (or
/// the length would exceed `MAX_FRAME_LEN`, which the caller should treat as a protocol error via
/// [`frame_len_ok`]).
pub fn decode_frame(buf: &[u8]) -> Option<(Frame<'_>, usize)> {
    if buf.len() < 6 {
        return None;
    }
    let typ = buf[0];
    let flags = buf[1];
    let len = u32::from_be_bytes([buf[2], buf[3], buf[4], buf[5]]) as usize;
    if len > MAX_FRAME_LEN {
        return None;
    }
    let total = 6 + len;
    if buf.len() < total {
        return None;
    }
    Some((Frame { typ, flags, payload: &buf[6..total] }, total))
}

/// True when the declared length is within protocol limits (used to reject oversized frames
/// instead of just waiting forever for more bytes).
pub fn frame_len_ok(buf: &[u8]) -> bool {
    if buf.len() < 6 {
        return true;
    }
    let len = u32::from_be_bytes([buf[2], buf[3], buf[4], buf[5]]) as usize;
    len <= MAX_FRAME_LEN
}

/// A small big-endian writer.
#[derive(Default, Debug, Clone)]
pub struct W {
    pub b: Vec<u8>,
}
impl W {
    pub fn new() -> Self { W { b: Vec::new() } }
    pub fn u8(&mut self, v: u8) { self.b.push(v); }
    pub fn u16(&mut self, v: u16) { self.b.extend_from_slice(&v.to_be_bytes()); }
    pub fn i16(&mut self, v: i16) { self.b.extend_from_slice(&v.to_be_bytes()); }
    pub fn u32(&mut self, v: u32) { self.b.extend_from_slice(&v.to_be_bytes()); }
    pub fn u64(&mut self, v: u64) { self.b.extend_from_slice(&v.to_be_bytes()); }
    pub fn bytes(&mut self, v: &[u8]) { self.b.extend_from_slice(v); }
    pub fn blob8(&mut self, v: &[u8]) {
        self.u8(v.len().min(255) as u8);
        self.b.extend_from_slice(&v[..v.len().min(255)]);
    }
    pub fn blob32(&mut self, v: &[u8]) { self.u32(v.len() as u32); self.b.extend_from_slice(v); }
    pub fn into_vec(self) -> Vec<u8> { self.b }
}

/// A small big-endian reader; every accessor returns `None` on truncation (never panics).
#[derive(Clone, Copy)]
pub struct R<'a> {
    b: &'a [u8],
    pub pos: usize,
}
impl<'a> R<'a> {
    pub fn new(b: &'a [u8]) -> Self { R { b, pos: 0 } }
    pub fn remaining(&self) -> usize { self.b.len().saturating_sub(self.pos) }
    pub fn at_end(&self) -> bool { self.pos >= self.b.len() }
    pub fn u8(&mut self) -> Option<u8> { let v = *self.b.get(self.pos)?; self.pos += 1; Some(v) }
    pub fn u16(&mut self) -> Option<u16> { let s = self.take(2)?; Some(u16::from_be_bytes([s[0], s[1]])) }
    pub fn i16(&mut self) -> Option<i16> { let s = self.take(2)?; Some(i16::from_be_bytes([s[0], s[1]])) }
    pub fn u32(&mut self) -> Option<u32> { let s = self.take(4)?; Some(u32::from_be_bytes([s[0], s[1], s[2], s[3]])) }
    pub fn u64(&mut self) -> Option<u64> {
        let s = self.take(8)?;
        Some(u64::from_be_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]))
    }
    pub fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(n)?;
        let s = self.b.get(self.pos..end)?;
        self.pos = end;
        Some(s)
    }
    pub fn blob8(&mut self) -> Option<&'a [u8]> { let n = self.u8()? as usize; self.take(n) }
    pub fn blob32(&mut self) -> Option<&'a [u8]> { let n = self.u32()? as usize; self.take(n) }
    pub fn rest(&mut self) -> &'a [u8] { let s = &self.b[self.pos..]; self.pos = self.b.len(); s }
}

// ---- Hello --------------------------------------------------------------------------------

/// One display in Hello.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DisplayInfo {
    pub id: u8,
    pub width: u16,
    pub height: u16,
    pub fps: u8,
    pub rotation: u8,
}

/// Decoded Hello (fixed part + recognized optional blocks).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hello {
    pub version: u8,
    pub caps: u32,
    pub displays: Vec<DisplayInfo>,
    pub video: Option<VideoBlock>,
    pub audio: Option<AudioBlock>,
    pub input: Option<InputBlock>,
    pub server: Option<ServerBlock>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VideoBlock {
    pub codec_mask: u16,
    pub active_codec: u8,
    pub encoder: u8,
    pub flags: u8,
    pub bitrate: u32,
    pub keyint: u8,
    pub enc_width: u16,
    pub enc_height: u16,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AudioBlock {
    pub has_audio: bool,
    pub codec: u8,
    pub sample_rate: u32,
    pub channels: u8,
    pub frame_ms: u8,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InputBlock {
    pub abs_pointer: bool,
    pub multi_touch: bool,
    pub keyboard: bool,
    pub clipboard: bool,
    pub key_layout: u8,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ServerBlock {
    pub name: String,
    pub protocol_min: u8,
    pub protocol_max: u8,
}

impl Hello {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = W::new();
        w.u8(self.version);
        w.u32(self.caps);
        w.u8(self.displays.len().min(255) as u8);
        for d in self.displays.iter().take(255) {
            w.u8(d.id);
            w.u16(d.width);
            w.u16(d.height);
            w.u8(d.fps);
            w.u8(d.rotation);
        }
        if let Some(v) = &self.video {
            let mut b = W::new();
            b.u16(v.codec_mask);
            b.u8(v.active_codec);
            b.u8(v.encoder);
            b.u8(v.flags);
            b.u32(v.bitrate);
            b.u8(v.keyint);
            b.u16(v.enc_width);
            b.u16(v.enc_height);
            push_block(&mut w, BLK_VIDEO, &b.b);
        }
        if let Some(a) = &self.audio {
            let mut b = W::new();
            b.u8(a.has_audio as u8);
            b.u8(a.codec);
            b.u32(a.sample_rate);
            b.u8(a.channels);
            b.u8(a.frame_ms);
            push_block(&mut w, BLK_AUDIO, &b.b);
        }
        if let Some(i) = &self.input {
            let mut b = W::new();
            b.u8(i.abs_pointer as u8);
            b.u8(i.multi_touch as u8);
            b.u8(i.keyboard as u8);
            b.u8(i.clipboard as u8);
            b.u8(i.key_layout);
            push_block(&mut w, BLK_INPUT, &b.b);
        }
        if let Some(s) = &self.server {
            let mut b = W::new();
            b.blob8(s.name.as_bytes());
            b.u8(s.protocol_min);
            b.u8(s.protocol_max);
            push_block(&mut w, BLK_SERVER, &b.b);
        }
        w.into_vec()
    }

    pub fn decode(payload: &[u8]) -> Option<Hello> {
        let mut r = R::new(payload);
        let version = r.u8()?;
        let caps = r.u32()?;
        let n = r.u8()? as usize;
        let mut displays = Vec::with_capacity(n.min(64));
        for _ in 0..n {
            displays.push(DisplayInfo {
                id: r.u8()?,
                width: r.u16()?,
                height: r.u16()?,
                fps: r.u8()?,
                rotation: r.u8()?,
            });
        }
        let mut hello = Hello {
            version,
            caps,
            displays,
            video: None,
            audio: None,
            input: None,
            server: None,
        };
        // Optional trailing blocks; an unknown tag is skipped by its length (forward compatible).
        while !r.at_end() {
            let tag = match r.u8() { Some(t) => t, None => break };
            let len = match r.u16() { Some(l) => l as usize, None => break };
            let Some(body) = r.take(len) else { break };
            let mut br = R::new(body);
            match tag {
                BLK_VIDEO => {
                    if let Some(v) = decode_video_block(&mut br) {
                        hello.video = Some(v);
                    }
                }
                BLK_AUDIO => {
                    let has_audio = br.u8().map(|v| v != 0);
                    let codec = br.u8();
                    let sample_rate = br.u32();
                    let channels = br.u8();
                    let frame_ms = br.u8();
                    if let (Some(has_audio), Some(codec), Some(sample_rate), Some(channels), Some(frame_ms)) =
                        (has_audio, codec, sample_rate, channels, frame_ms)
                    {
                        hello.audio = Some(AudioBlock { has_audio, codec, sample_rate, channels, frame_ms });
                    }
                }
                BLK_INPUT => {
                    if let (Some(ap), Some(mt), Some(kb), Some(cb), Some(kl)) =
                        (br.u8(), br.u8(), br.u8(), br.u8(), br.u8())
                    {
                        hello.input = Some(InputBlock {
                            abs_pointer: ap != 0,
                            multi_touch: mt != 0,
                            keyboard: kb != 0,
                            clipboard: cb != 0,
                            key_layout: kl,
                        });
                    }
                }
                BLK_SERVER => {
                    if let (Some(name), Some(pmin), Some(pmax)) = (br.blob8(), br.u8(), br.u8()) {
                        hello.server = Some(ServerBlock {
                            name: String::from_utf8_lossy(name).into_owned(),
                            protocol_min: pmin,
                            protocol_max: pmax,
                        });
                    }
                }
                _ => {} // unknown block: skipped
            }
        }
        Some(hello)
    }
}

fn decode_video_block(r: &mut R<'_>) -> Option<VideoBlock> {
    Some(VideoBlock {
        codec_mask: r.u16()?,
        active_codec: r.u8()?,
        encoder: r.u8()?,
        flags: r.u8()?,
        bitrate: r.u32()?,
        keyint: r.u8()?,
        enc_width: r.u16()?,
        enc_height: r.u16()?,
    })
}

fn push_block(w: &mut W, tag: u8, body: &[u8]) {
    w.u8(tag);
    w.u16(body.len().min(u16::MAX as usize) as u16);
    w.bytes(&body[..body.len().min(u16::MAX as usize)]);
}

// ---- HelloAck -----------------------------------------------------------------------------

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HelloAck {
    pub version: u8,
    pub client_name: String,
    pub codec: u8,
    pub flags: u32,
}
impl HelloAck {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = W::new();
        w.u8(self.version);
        w.blob8(self.client_name.as_bytes());
        w.u8(self.codec);
        w.u32(self.flags);
        w.into_vec()
    }
    pub fn decode(b: &[u8]) -> Option<HelloAck> {
        let mut r = R::new(b);
        let version = r.u8()?;
        let name = r.blob8()?;
        let codec = r.u8()?;
        let flags = r.u32()?;
        Some(HelloAck { version, client_name: String::from_utf8_lossy(name).into_owned(), codec, flags })
    }
}

// ---- input frames -------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PointerMove { pub display: u8, pub x: u16, pub y: u16 }
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PointerButton { pub display: u8, pub button: u8, pub down: bool }
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PointerScroll { pub display: u8, pub dx: i16, pub dy: i16 }
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyEvent { pub name: String, pub down: bool, pub mods: u8 }
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ConfigSet {
    pub display: u8,
    pub width: Option<u16>,
    pub height: Option<u16>,
    pub fps: Option<u8>,
    pub bitrate: Option<u32>,
    pub encoder: Option<u8>,
    pub codec: Option<u8>,
    pub quality: Option<u8>,
}

impl ConfigSet {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = W::new();
        w.u8(self.display);
        w.u8(self.width.is_some() as u8);
        if let Some(v) = self.width { w.u16(v); }
        w.u8(self.height.is_some() as u8);
        if let Some(v) = self.height { w.u16(v); }
        w.u8(self.fps.is_some() as u8);
        if let Some(v) = self.fps { w.u8(v); }
        w.u8(self.bitrate.is_some() as u8);
        if let Some(v) = self.bitrate { w.u32(v); }
        w.u8(self.encoder.is_some() as u8);
        if let Some(v) = self.encoder { w.u8(v); }
        w.u8(self.codec.is_some() as u8);
        if let Some(v) = self.codec { w.u8(v); }
        w.u8(self.quality.is_some() as u8);
        if let Some(v) = self.quality { w.u8(v); }
        w.into_vec()
    }

    /// Strict parse: a truncated frame is an error (never a partial patch).
    pub fn decode(b: &[u8]) -> Result<ConfigSet, String> {
        let mut r = R::new(b);
        let mut c = ConfigSet::default();
        c.display = r.u8().ok_or("truncated: display")?;
        if r.u8().ok_or("truncated: hasWidth")? != 0 {
            c.width = Some(r.u16().ok_or("truncated: width")?);
        }
        if r.u8().ok_or("truncated: hasHeight")? != 0 {
            c.height = Some(r.u16().ok_or("truncated: height")?);
        }
        if r.u8().ok_or("truncated: hasFps")? != 0 {
            c.fps = Some(r.u8().ok_or("truncated: fps")?);
        }
        if r.u8().ok_or("truncated: hasBitrate")? != 0 {
            c.bitrate = Some(r.u32().ok_or("truncated: bitrate")?);
        }
        if r.u8().ok_or("truncated: hasEncoder")? != 0 {
            c.encoder = Some(r.u8().ok_or("truncated: encoder")?);
        }
        if r.u8().ok_or("truncated: hasCodec")? != 0 {
            c.codec = Some(r.u8().ok_or("truncated: codec")?);
        }
        if r.u8().ok_or("truncated: hasQuality")? != 0 {
            c.quality = Some(r.u8().ok_or("truncated: quality")?);
        }
        Ok(c)
    }
}

pub fn encode_config_ack(ok: bool, msg: &str) -> Vec<u8> {
    let m = msg.as_bytes();
    let n = m.len().min(255);
    let mut w = W::new();
    w.u8(ok as u8);
    w.u8(n as u8);
    w.bytes(&m[..n]);
    w.into_vec()
}

pub fn decode_config_ack(b: &[u8]) -> Option<(bool, String)> {
    let mut r = R::new(b);
    let ok = r.u8()? != 0;
    let n = r.u8()? as usize;
    let m = r.take(n)?;
    Some((ok, String::from_utf8_lossy(m).into_owned()))
}

pub fn encode_video_raw_header(display: u8, seq: u64, pts_us: u64, flags: u8, x: u16, y: u16, w: u16, h: u16, bpp: u8) -> Vec<u8> {
    let mut o = W::new();
    o.u8(display);
    o.u64(seq);
    o.u64(pts_us);
    o.u8(flags);
    o.u16(x);
    o.u16(y);
    o.u16(w);
    o.u16(h);
    o.u8(bpp);
    o.into_vec()
}
pub const VIDEO_RAW_HEADER_LEN: usize = 1 + 8 + 8 + 1 + 2 + 2 + 2 + 2 + 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VideoRawHeader {
    pub display: u8,
    pub seq: u64,
    pub pts_us: u64,
    pub flags: u8,
    pub x: u16,
    pub y: u16,
    pub w: u16,
    pub h: u16,
    pub bpp: u8,
}
impl VideoRawHeader {
    pub fn decode(b: &[u8]) -> Option<(VideoRawHeader, &[u8])> {
        let mut r = R::new(b);
        let h = VideoRawHeader {
            display: r.u8()?,
            seq: r.u64()?,
            pts_us: r.u64()?,
            flags: r.u8()?,
            x: r.u16()?,
            y: r.u16()?,
            w: r.u16()?,
            h: r.u16()?,
            bpp: r.u8()?,
        };
        Some((h, r.rest()))
    }
}

/// `Video` (0x10) payload header: display_id u8, codec u8, seq u64, pts_us u64; then the codec
/// bitstream (H.264 Annex-B AU). Flags.KEYFRAME marks an AU that starts with SPS/PPS + IDR.
pub fn encode_video_header(display: u8, codec: u8, seq: u64, pts_us: u64) -> Vec<u8> {
    let mut o = W::new();
    o.u8(display);
    o.u8(codec);
    o.u64(seq);
    o.u64(pts_us);
    o.into_vec()
}
pub const VIDEO_HEADER_LEN: usize = 1 + 1 + 8 + 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VideoHeader {
    pub display: u8,
    pub codec: u8,
    pub seq: u64,
    pub pts_us: u64,
}
impl VideoHeader {
    pub fn decode(b: &[u8]) -> Option<(VideoHeader, &[u8])> {
        let mut r = R::new(b);
        let h = VideoHeader {
            display: r.u8()?,
            codec: r.u8()?,
            seq: r.u64()?,
            pts_us: r.u64()?,
        };
        Some((h, r.rest()))
    }
}

/// `Audio` (0x20) payload header: seq u32, pts_us u64; then the Opus packet.
pub fn encode_audio_header(seq: u32, pts_us: u64) -> Vec<u8> {
    let mut o = W::new();
    o.u32(seq);
    o.u64(pts_us);
    o.into_vec()
}
pub const AUDIO_HEADER_LEN: usize = 4 + 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AudioHeader {
    pub seq: u32,
    pub pts_us: u64,
}
impl AudioHeader {
    pub fn decode(b: &[u8]) -> Option<(AudioHeader, &[u8])> {
        let mut r = R::new(b);
        let h = AudioHeader { seq: r.u32()?, pts_us: r.u64()? };
        Some((h, r.rest()))
    }
}

/// Shot request: id u32, display u8, format u8, region (u8 len + utf8).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShotReq { pub id: u32, pub display: u8, pub format: u8, pub region: String }
impl ShotReq {
    pub fn decode(b: &[u8]) -> Option<ShotReq> {
        let mut r = R::new(b);
        let id = r.u32()?;
        let display = r.u8()?;
        let format = r.u8()?;
        let reg = r.blob8().unwrap_or(&[]);
        Some(ShotReq { id, display, format, region: String::from_utf8_lossy(reg).into_owned() })
    }
    pub fn encode(&self) -> Vec<u8> {
        let mut w = W::new();
        w.u32(self.id);
        w.u8(self.display);
        w.u8(self.format);
        w.blob8(self.region.as_bytes());
        w.into_vec()
    }
}

pub fn encode_shot_resp(id: u32, status: u8, format: u8, data: &[u8]) -> Vec<u8> {
    let mut w = W::new();
    w.u32(id);
    w.u8(status);
    w.u8(format);
    w.blob32(data);
    w.into_vec()
}
pub fn decode_shot_resp(b: &[u8]) -> Option<(u32, u8, u8, &[u8])> {
    let mut r = R::new(b);
    let id = r.u32()?;
    let status = r.u8()?;
    let format = r.u8()?;
    let data = r.blob32()?;
    Some((id, status, format, data))
}

// ---- fragment reassembly ------------------------------------------------------------------

/// Reassembles `MORE` fragments per frame type. A message type can only have one in-flight
/// fragmented message at a time (the protocol never interleaves two fragmented messages of the
/// same type); different types may interleave.
#[derive(Default, Debug)]
pub struct Reassembler {
    partial: HashMap<u8, (u8, Vec<u8>)>,
}
impl Reassembler {
    pub fn new() -> Self { Self::default() }
    /// Feed one decoded frame. Returns `Some((typ, flags, payload))` when a complete message is
    /// available (either unfragmented, or the final fragment just arrived), else `None`.
    pub fn push(&mut self, typ: u8, flags: u8, payload: &[u8]) -> Option<(u8, u8, Vec<u8>)> {
        if flags & F_MORE == 0 {
            if let Some((base_flags, mut first)) = self.partial.remove(&typ) {
                // Final fragment completes an earlier chain; combine base flags (like COMPRESSED)
                // with the final fragment's flags.
                first.extend_from_slice(payload);
                if first.len() > MAX_FRAME_LEN {
                    return None;
                }
                return Some((typ, (base_flags & !F_MORE) | (flags & !F_MORE), first));
            }
            if payload.len() > MAX_FRAME_LEN {
                return None;
            }
            return Some((typ, flags, payload.to_vec()));
        }
        // A fragment.
        if payload.len() > MAX_FRAGMENT_LEN {
            self.partial.remove(&typ);
            return None;
        }
        let e = self.partial.entry(typ).or_insert_with(|| (flags, Vec::new()));
        if e.1.len() + payload.len() > MAX_FRAME_LEN {
            self.partial.remove(&typ);
            return None;
        }
        e.1.extend_from_slice(payload);
        if e.1.is_empty() {
            e.0 = flags;
        }
        None
    }
    pub fn clear(&mut self) { self.partial.clear(); }
}

/// Split a payload into frames with `MORE` on all but the last (used for large VideoRaw/ShotResp).
pub fn encode_fragmented(typ: u8, flags: u8, payload: &[u8]) -> Vec<Vec<u8>> {
    if payload.len() <= MAX_FRAGMENT_LEN {
        return vec![encode_frame(typ, flags, payload)];
    }
    let mut out = Vec::new();
    let mut off = 0;
    while off < payload.len() {
        let end = (off + MAX_FRAGMENT_LEN).min(payload.len());
        let more = end < payload.len();
        let f = if more { flags | F_MORE } else { flags & !F_MORE };
        out.push(encode_frame(typ, f, &payload[off..end]));
        off = end;
    }
    out
}

/// Whether a frame type mutates guest state (forbidden in VIEW mode). Mirrors EST.md's list.
pub fn is_mutation(typ: u8) -> bool {
    matches!(
        typ,
        T_POINTER_MOVE | T_POINTER_BUTTON | T_POINTER_SCROLL | T_KEY | T_TEXT | T_KEY_RELEASE_ALL
            | T_CONFIG_SET | T_CLIP_SET
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn video_header_roundtrip() {
        let h = encode_video_header(0, CODEC_H264, 42, 123_456);
        assert_eq!(h.len(), VIDEO_HEADER_LEN);
        let (v, rest) = VideoHeader::decode(&h).unwrap();
        assert_eq!((v.display, v.codec, v.seq, v.pts_us), (0, CODEC_H264, 42, 123_456));
        assert!(rest.is_empty());
    }

    #[test]
    fn audio_header_roundtrip() {
        let h = encode_audio_header(7, 123_456);
        assert_eq!(h.len(), AUDIO_HEADER_LEN);
        let (v, rest) = AudioHeader::decode(&h).unwrap();
        assert_eq!((v.seq, v.pts_us), (7, 123_456));
        assert!(rest.is_empty());
    }

    #[test]
    fn frame_roundtrip_and_truncation() {
        let f = encode_frame(T_PING, 0, b"hello");
        assert_eq!(f.len(), 6 + 5);
        let (fr, n) = decode_frame(&f).unwrap();
        assert_eq!(n, f.len());
        assert_eq!(fr.typ, T_PING);
        assert_eq!(fr.flags, 0);
        assert_eq!(fr.payload, b"hello");
        for cut in 0..f.len() {
            assert!(decode_frame(&f[..cut]).is_none(), "cut at {cut} must need more bytes");
        }
        // Oversized declared length is rejected by frame_len_ok.
        let bad = [T_PING, 0, 0xff, 0xff, 0xff, 0xff];
        assert!(!frame_len_ok(&bad));
    }

    #[test]
    fn unknown_type_is_skippable() {
        let f = encode_frame(0xee, 0, b"opaque");
        let (fr, _) = decode_frame(&f).unwrap();
        assert_eq!(fr.typ, 0xee);
        let mut r = R::new(fr.payload);
        assert_eq!(r.take(r.remaining()), Some(&b"opaque"[..]));
    }

    #[test]
    fn hello_roundtrip_with_all_blocks_and_forward_compat() {
        let h = Hello {
            version: 1,
            caps: CAP_VIDEO | CAP_INPUT | CAP_CONFIG | CAP_SCREENSHOT,
            displays: vec![DisplayInfo { id: 0, width: 1024, height: 768, fps: 30, rotation: 0 }],
            video: Some(VideoBlock {
                codec_mask: (1 << 3) | (1 << 4),
                active_codec: CODEC_RAW_BGRA,
                encoder: ENC_RAW,
                flags: 1 << 1,
                bitrate: 8_000_000,
                keyint: 60,
                enc_width: 1024,
                enc_height: 768,
            }),
            audio: Some(AudioBlock { has_audio: false, codec: AUDIO_OPUS, sample_rate: 48_000, channels: 2, frame_ms: 20 }),
            input: Some(InputBlock { abs_pointer: true, multi_touch: false, keyboard: true, clipboard: false, key_layout: 0 }),
            server: Some(ServerBlock { name: "ehyp".into(), protocol_min: 1, protocol_max: 1 }),
        };
        let bytes = h.encode();
        let back = Hello::decode(&bytes).unwrap();
        assert_eq!(h, back);
        // Append an unknown block (tag 0x7e) after the known ones: decode must still succeed and
        // skip it.
        let mut ext = bytes.clone();
        ext.push(0x7e);
        ext.extend_from_slice(&2u16.to_be_bytes());
        ext.extend_from_slice(&[9, 9]);
        let back2 = Hello::decode(&ext).unwrap();
        assert_eq!(h, back2);
        // Truncated hello decodes to None (or partial without panicking): never panics.
        for cut in 0..bytes.len() {
            let _ = Hello::decode(&bytes[..cut]);
        }
    }

    #[test]
    fn config_set_strict_parse_and_roundtrip() {
        let c = ConfigSet {
            display: 0,
            width: Some(1280),
            height: Some(720),
            fps: Some(24),
            bitrate: Some(3_000_000),
            encoder: None,
            codec: Some(CODEC_RAW_BGRA),
            quality: None,
        };
        let b = c.encode();
        assert_eq!(ConfigSet::decode(&b).unwrap(), c);
        for cut in 0..b.len() {
            let r = ConfigSet::decode(&b[..cut]);
            assert!(r.is_err(), "truncated config at {cut} must be an error");
        }
    }

    #[test]
    fn reassembler_combines_fragments_and_rejects_oversize() {
        let mut ra = Reassembler::new();
        // Unfragmented passes straight through.
        assert_eq!(ra.push(T_PING, 0, b"x"), Some((T_PING, 0, b"x".to_vec())));
        // A 3-fragment message.
        let mut whole = Vec::new();
        let chunk = 1000usize;
        let mut frames = Vec::new();
        for i in 0..3 {
            let data = vec![i as u8 + 1; chunk];
            whole.extend_from_slice(&data);
            frames.push(encode_frame(T_VIDEO_RAW, if i < 2 { F_MORE | F_COMPRESSED } else { F_COMPRESSED }, &data));
        }
        for (i, f) in frames.iter().enumerate() {
            let (fr, _) = decode_frame(f).unwrap();
            let out = ra.push(fr.typ, fr.flags, fr.payload);
            if i < 2 {
                assert!(out.is_none());
            } else {
                let (t, fl, p) = out.unwrap();
                assert_eq!(t, T_VIDEO_RAW);
                assert_eq!(fl, F_COMPRESSED, "MORE cleared, COMPRESSED preserved");
                assert_eq!(p, whole);
            }
        }
        // Oversized single fragment is dropped.
        let mut ra2 = Reassembler::new();
        let huge = vec![0u8; MAX_FRAGMENT_LEN + 1];
        assert_eq!(ra2.push(T_VIDEO_RAW, F_MORE, &huge), None);
        assert_eq!(ra2.push(T_VIDEO_RAW, 0, b"z"), Some((T_VIDEO_RAW, 0, b"z".to_vec())));
    }

    #[test]
    fn video_raw_header_roundtrip() {
        let hdr = encode_video_raw_header(0, 42, 123456, 3, 16, 32, 64, 48, 4);
        assert_eq!(hdr.len(), VIDEO_RAW_HEADER_LEN);
        let mut b = hdr.clone();
        b.extend_from_slice(b"PIXELS");
        let (h, rest) = VideoRawHeader::decode(&b).unwrap();
        assert_eq!(h, VideoRawHeader { display: 0, seq: 42, pts_us: 123456, flags: 3, x: 16, y: 32, w: 64, h: 48, bpp: 4 });
        assert_eq!(rest, b"PIXELS");
        for cut in 0..hdr.len() {
            assert!(VideoRawHeader::decode(&hdr[..cut]).is_none());
        }
    }

    #[test]
    fn shot_and_config_ack_roundtrip() {
        let req = ShotReq { id: 7, display: 0, format: 0, region: "0,0,10,10".into() };
        let b = req.encode();
        assert_eq!(ShotReq::decode(&b).unwrap(), req);
        let resp = encode_shot_resp(7, 0, 0, b"PNGDATA");
        let (id, st, fmt, data) = decode_shot_resp(&resp).unwrap();
        assert_eq!((id, st, fmt, data), (7, 0, 0, &b"PNGDATA"[..]));
        let ack = encode_config_ack(false, "bad width");
        assert_eq!(decode_config_ack(&ack).unwrap(), (false, "bad width".to_string()));
        let ack2 = encode_config_ack(true, "");
        assert_eq!(decode_config_ack(&ack2).unwrap(), (true, String::new()));
    }
}
