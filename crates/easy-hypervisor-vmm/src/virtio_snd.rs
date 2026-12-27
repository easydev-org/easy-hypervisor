//! virtio-snd (device id 25), following the virtio sound specification v1.0 and qemu's
//! `hw/audio/virtio-snd.c` / Linux `sound/virtio/`.
//!
//! Transport-independent core (used by both `VirtioPci` and `VirtioMmio`). Four virtqueues:
//!
//!   0 control: requests (`virtio_snd_hdr` + payload) and a status response (`virtio_snd_hdr`);
//!              supports PCM_INFO/PCM_SET_PARAMS/PCM_PREPARE/PCM_RELEASE/PCM_START/PCM_STOP and
//!              CHMAP_INFO/JACK_INFO/CTL_INFO (zero jacks / controls, one stereo playback stream);
//!   1 event:   guest-posted device-writable buffers; we deliver `PCM_PERIOD_ELAPSED` events;
//!   2 TX:      playback messages (`virtio_snd_pcm_xfer` + PCM data, status reply); data is
//!              written to the host sink (dummy counter or a file);
//!   3 RX:      capture messages (no capture streams by default; any request gets S_IO_ERR).
//!
//! Config space: `struct virtio_snd_config { u32 jacks; u32 streams; u32 chmaps; u32 controls; }`.
//! Features: VIRTIO_SND_F_CTLS is NOT offered (controls = 0); word 1 is VIRTIO_F_VERSION_1.

use crate::hv::GuestMem;
use crate::virtio_core::VirtioDevice;
use crate::virtio_ring::Ring;
use std::io::Write;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

/// Single long-lived pacing thread for a sound device: the playback stream completes at most one
/// period per `period_duration`, and the vCPU may be parked in HLT with no exits in between. A
/// device with a started stream arms this pacer with the next due time; the thread sleeps until it
/// is due and calls `notify_wake()` so the run loop re-enters the IRQ drive and completes the
/// period. One thread per device (not one per period), replacing the earlier per-period spawn.
struct Pacer {
    slot: Arc<(Mutex<Option<Instant>>, Condvar)>,
    wake: Arc<Mutex<Option<Arc<dyn Fn() + Send + Sync>>>>,
}

impl Pacer {
    fn new() -> Self {
        let slot = Arc::new((Mutex::new(None::<Instant>), Condvar::new()));
        let s = slot.clone();
        let wake: Arc<Mutex<Option<Arc<dyn Fn() + Send + Sync>>>> = Arc::new(Mutex::new(None));
        let wake2 = wake.clone();
        std::thread::Builder::new()
            .name("virtio-snd-pace".into())
            .spawn(move || loop {
                let due = {
                    let (m, cv) = &*s;
                    let mut g = m.lock().unwrap_or_else(|e| e.into_inner());
                    loop {
                        if let Some(d) = *g {
                            break d;
                        }
                        g = cv.wait(g).unwrap_or_else(|e| e.into_inner());
                    }
                };
                let now = Instant::now();
                if due > now {
                    let dur = due - now;
                    let (m, cv) = &*s;
                    let g = m.lock().unwrap_or_else(|e| e.into_inner());
                    let g = cv.wait_timeout(g, dur).unwrap_or_else(|e| e.into_inner()).0;
                    let still_due = g.is_some_and(|d| d <= Instant::now());
                    drop(g);
                    if !still_due {
                        continue;
                    }
                }
                {
                    let (m, _) = &*s;
                    let mut g = m.lock().unwrap_or_else(|e| e.into_inner());
                    if g.is_some_and(|d| d > Instant::now()) {
                        continue;
                    }
                    *g = None;
                }
                if let Some(w) = wake2.lock().unwrap_or_else(|e| e.into_inner()).as_ref() { w(); }
            })
            .ok();
        Pacer { slot, wake }
    }
    fn set_wake(&self, w: Arc<dyn Fn() + Send + Sync>) {
        *self.wake.lock().unwrap_or_else(|e| e.into_inner()) = Some(w);
    }
    fn arm(&self, due: Instant) {
        let (m, cv) = &*self.slot;
        let mut g = m.lock().unwrap_or_else(|e| e.into_inner());
        *g = Some(due);
        cv.notify_all();
    }
}

pub const R_JACK_INFO: u32 = 0x0001;
pub const R_JACK_REMAP: u32 = 0x0002;
pub const R_PCM_INFO: u32 = 0x0100;
pub const R_PCM_SET_PARAMS: u32 = 0x0101;
pub const R_PCM_PREPARE: u32 = 0x0102;
pub const R_PCM_RELEASE: u32 = 0x0103;
pub const R_PCM_START: u32 = 0x0104;
pub const R_PCM_STOP: u32 = 0x0105;
pub const R_CHMAP_INFO: u32 = 0x0200;
pub const R_CTL_INFO: u32 = 0x0300;

pub const S_OK: u32 = 0x8000;
pub const S_BAD_MSG: u32 = 0x8001;
pub const S_NOT_SUPP: u32 = 0x8002;
pub const S_IO_ERR: u32 = 0x8003;

pub const EVT_PCM_PERIOD_ELAPSED: u32 = 0x1100;
pub const EVT_PCM_XRUN: u32 = 0x1101;

/// Supported sample format bits (VIRTIO_SND_PCM_FMT_*): U8, S16, S24_3, S32, FLOAT.
pub const FORMATS: u64 = (1 << 4) | (1 << 5) | (1 << 11) | (1 << 17) | (1 << 19);
/// Supported rate bits (VIRTIO_SND_PCM_RATE_*): 8k, 11.025k, 16k, 22.05k, 32k, 44.1k, 48k, 96k.
pub const RATES: u64 =
    (1 << 1) | (1 << 2) | (1 << 3) | (1 << 4) | (1 << 5) | (1 << 6) | (1 << 7) | (1 << 9);

const Q_CONTROL: usize = 0;
const Q_EVENT: usize = 1;
const Q_TX: usize = 2;
const Q_RX: usize = 3;
const NUM_QUEUES: usize = 4;

/// Host-side PCM output sink.
#[derive(Debug)]
pub enum SndSink {
    /// Count bytes (no external backend).
    Dummy,
    /// Append raw PCM bytes to a file.
    File(std::fs::File),
}

/// Parameters of the guest's playback stream, as last programmed by PCM_SET_PARAMS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TapParams {
    pub format: u8,
    pub channels: u8,
    pub rate: u8,
}

/// Host-side PCM tap: a bounded ring of 48 kHz stereo interleaved `i16` samples fed from the
/// virtio-snd playback path (`write_output`), consumed by `ehctrl` audio sessions (M4). The guest
/// can program any supported format/rate/channels; the tap converts to 48k stereo s16 on the fly.
/// When no viewer is draining it, the ring drops the OLDEST frames (low latency for the next viewer).
pub struct PcmTap {
    ring: std::collections::VecDeque<i16>,
    /// Capacity in stereo frames (2 seconds at 48 kHz).
    max_frames: usize,
    /// Leftover bytes of an incomplete source frame across `write_output` calls.
    pending: Vec<u8>,
    params: Option<TapParams>,
    /// Linear-resampler state (fractional position in source frames + last source frame).
    resample_pos: f64,
    last_l: i16,
    last_r: i16,
    have_last: bool,
    /// Total source frames converted and pushed (diagnostic).
    pub total_frames: u64,
    /// Frames dropped because the ring was full (no viewer draining).
    pub dropped_frames: u64,
    /// Total bytes received from the guest.
    pub pushed_bytes: u64,
}

impl Default for PcmTap {
    fn default() -> Self {
        Self::new()
    }
}

impl PcmTap {
    pub fn new() -> Self {
        PcmTap {
            ring: std::collections::VecDeque::with_capacity(48000),
            max_frames: 48000 * 2,
            pending: Vec::new(),
            params: None,
            resample_pos: 0.0,
            last_l: 0,
            last_r: 0,
            have_last: false,
            total_frames: 0,
            dropped_frames: 0,
            pushed_bytes: 0,
        }
    }

    /// Record the stream parameters (called on SET_PARAMS / each write). Resets conversion state
    /// when the format/rate/channels change.
    pub fn set_params(&mut self, p: TapParams) {
        if self.params != Some(p) {
            self.params = Some(p);
            self.pending.clear();
            self.resample_pos = 0.0;
            self.have_last = false;
        }
    }

    /// Number of stereo frames currently buffered.
    pub fn buffered_frames(&self) -> usize {
        self.ring.len() / 2
    }

    /// Drain all buffered 48 kHz stereo s16 samples (interleaved L,R).
    pub fn drain(&mut self) -> Vec<i16> {
        self.ring.drain(..).collect()
    }

    /// Clear the ring (e.g. when a viewer enables audio: start fresh, no stale backlog).
    pub fn clear(&mut self) {
        self.ring.clear();
    }

    fn push_frame(&mut self, l: i16, r: i16) {
        if self.buffered_frames() >= self.max_frames {
            // Drop the oldest frame to keep latency bounded.
            self.ring.pop_front();
            self.ring.pop_front();
            self.dropped_frames += 1;
        }
        self.ring.push_back(l);
        self.ring.push_back(r);
        self.total_frames += 1;
    }

    /// Push raw guest PCM bytes (format/rate/channels from the current stream params).
    pub fn push_bytes(&mut self, data: &[u8]) {
        let Some(p) = self.params else { return };
        self.pushed_bytes += data.len() as u64;
        let ch = p.channels.max(1) as usize;
        let bps = match p.format {
            3 | 4 => 1,          // S8 / U8
            5 | 6 => 2,          // S16 / U16
            11 | 12 => 3,        // S24_3 / U24_3
            17 | 18 | 19 => 4,   // S32 / U32 / FLOAT
            _ => 2,
        };
        let frame_bytes = bps * ch;
        self.pending.extend_from_slice(data);
        let nframes = self.pending.len() / frame_bytes;
        if nframes == 0 {
            return;
        }
        let src_rate = Self::rate_hz(p.rate) as f64;
        let ratio = src_rate / 48000.0;
        let mut frames: Vec<(i16, i16)> = Vec::with_capacity(nframes);
        for i in 0..nframes {
            let off = i * frame_bytes;
            let s = &self.pending[off..off + frame_bytes];
            let mut vals = [0i16; 2];
            for c in 0..ch.min(2) {
                vals[c] = Self::sample_to_i16(p.format, &s[c * bps..(c + 1) * bps]);
            }
            let (l, r) = if ch == 1 { (vals[0], vals[0]) } else { (vals[0], vals[1]) };
            frames.push((l, r));
        }
        self.pending.drain(..nframes * frame_bytes);
        // Cap leftover partial frame to one frame's worth (malformed stream safety).
        if self.pending.len() >= frame_bytes {
            self.pending.clear();
        }
        if (src_rate - 48000.0).abs() < 0.5 {
            for (l, r) in frames {
                self.push_frame(l, r);
            }
            return;
        }
        // Streaming linear resampler from src_rate to 48 kHz.
        for (l, r) in frames {
            if !self.have_last {
                self.last_l = l;
                self.last_r = r;
                self.have_last = true;
                self.resample_pos = 0.0;
            }
            // Output samples at fractional positions in [0, 1) between the previous and current
            // source frame, then advance by src_rate/48000.
            while self.resample_pos < 1.0 {
                let t = self.resample_pos;
                let ol = (self.last_l as f64 + (l as f64 - self.last_l as f64) * t).round() as i16;
                let or = (self.last_r as f64 + (r as f64 - self.last_r as f64) * t).round() as i16;
                self.push_frame(ol, or);
                self.resample_pos += ratio;
            }
            self.resample_pos -= 1.0;
            self.last_l = l;
            self.last_r = r;
        }
    }

    fn sample_to_i16(format: u8, b: &[u8]) -> i16 {
        match format {
            5 => i16::from_le_bytes([b[0], b[1]]),                       // S16
            6 => (u16::from_le_bytes([b[0], b[1]]) ^ 0x8000) as i16,     // U16
            3 => (b[0] as i8 as i16) << 8,                                // S8
            4 => ((b[0] as i16) - 128) << 8,                              // U8
            11 => {
                let v = (b[0] as i32) | ((b[1] as i32) << 8) | ((b[2] as i8 as i32) << 16);
                (v >> 8) as i16
            }
            12 => {
                let v = (b[0] as i32) | ((b[1] as i32) << 8) | ((b[2] as i32) << 16);
                ((v ^ 0x80_0000) >> 8) as i16
            }
            17 => i32::from_le_bytes([b[0], b[1], b[2], b[3]]) .wrapping_shr(16) as i16, // S32
            18 => ((u32::from_le_bytes([b[0], b[1], b[2], b[3]]) ^ 0x8000_0000) >> 16) as i16, // U32
            19 => {
                let f = f32::from_le_bytes([b[0], b[1], b[2], b[3]]);
                (f.clamp(-1.0, 1.0) * 32767.0).round() as i16 // FLOAT
            }
            _ => 0,
        }
    }

    fn rate_hz(rate: u8) -> u64 {
        match rate {
            0 => 5512, 1 => 8000, 2 => 11025, 3 => 16000, 4 => 22050, 5 => 32000,
            6 => 44100, 7 => 48000, 8 => 64000, 9 => 88200, 10 => 96000,
            11 => 176400, 12 => 192000, 13 => 384000, _ => 48000,
        }
    }
}

/// Per-stream (stream 0 = stereo playback) state.
#[derive(Debug, Clone, Default)]
pub struct PcmStream {
    pub params: Option<PcmParams>,
    pub prepared: bool,
    pub started: bool,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PcmParams {
    pub buffer_bytes: u32,
    pub period_bytes: u32,
    pub features: u32,
    pub channels: u8,
    pub format: u8,
    pub rate: u8,
}

pub struct VirtioSndCore {
    queues: Vec<Ring>,
    sink: SndSink,
    capture: bool,
    pub stream: PcmStream,
    /// Optional host-side PCM tap for `ehctrl` audio (installed by the machine builder when
    /// `ctrl-opus` is enabled).
    tap: Option<Arc<Mutex<PcmTap>>>,
    /// Total PCM bytes written to the sink (also the file offset for `SndSink::File`).
    pub bytes_written: u64,
    /// Events delivered on the event queue.
    pub events_sent: u64,
    /// Pending `PCM_PERIOD_ELAPSED` stream ids (drained to the event queue by `poll`).
    pending_events: Vec<u32>,
    /// Host-side snapshot status: queued frames since last poll.
    config_irq: bool,
    /// When the next playback period may complete (real-time pacing so the guest's hw_ptr
    /// advances one period at a time rather than wrapping within a single interrupt burst).
    next_period_due: Option<Instant>,
    /// Single long-lived pacing thread (created on first use).
    pacer: Option<Pacer>,
    /// Per-VM wake callback (installed by the machine builder).
    wake: Option<Arc<dyn Fn() + Send + Sync>>,
    /// P1-3 completion future fired by the pacing thread when a period is due.
    completion: crate::defer::EventSignal,
}

impl VirtioSndCore {
    /// `sink`: "dummy" or "file:<path>" (already opened/created by the caller for file sinks).
    pub fn new(sink: SndSink, capture: bool) -> Self {
        VirtioSndCore {
            queues: (0..NUM_QUEUES).map(|_| Ring::new()).collect(),
            sink,
            capture,
            stream: PcmStream::default(),
            tap: None,
            bytes_written: 0,
            events_sent: 0,
            pending_events: Vec::new(),
            config_irq: false,
            next_period_due: None,
            pacer: None,
            wake: None,
            completion: crate::defer::EventSignal::new(),
        }
    }
    /// Install the host-side PCM tap (the `ehctrl` audio source).
    pub fn set_tap(&mut self, tap: Arc<Mutex<PcmTap>>) {
        self.tap = Some(tap);
    }

    /// Install the per-VM wake callback (called by the pacing thread when a period is due).
    pub fn set_wake(&mut self, wake: Arc<dyn Fn() + Send + Sync>) {
        let sig = self.completion.clone();
        let wake = Arc::new(move || { sig.signal(); wake(); }) as Arc<dyn Fn() + Send + Sync>;
        if let Some(p) = &self.pacer {
            p.set_wake(wake.clone());
        }
        self.wake = Some(wake);
    }

    /// Completion future fired when the pacing thread wakes the run loop (P1-3).
    pub fn completion_signal(&self) -> crate::defer::EventSignal {
        self.completion.clone()
    }

    pub fn bytes_written(&self) -> u64 {
        self.bytes_written
    }

    fn num_streams(&self) -> u32 {
        if self.capture { 2 } else { 1 }
    }

    fn config(&self) -> [u32; 4] {
        [0, self.num_streams(), 1, 0]
    }

    /// Build the `virtio_snd_pcm_info` (32 bytes) for stream `id`.
    fn pcm_info(&self, id: u32) -> Option<[u8; 32]> {
        if id >= self.num_streams() {
            return None;
        }
        let mut b = [0u8; 32];
        b[0..4].copy_from_slice(&0u32.to_le_bytes()); // hda_fn_nid
        b[4..8].copy_from_slice(&0u32.to_le_bytes()); // features: no special features
        b[8..16].copy_from_slice(&FORMATS.to_le_bytes());
        b[16..24].copy_from_slice(&RATES.to_le_bytes());
        b[24] = if id == 0 { 0 } else { 1 }; // direction: OUTPUT / INPUT
        b[25] = 1; // channels_min
        b[26] = 2; // channels_max
        Some(b)
    }

    /// Build the `virtio_snd_chmap_info` (24 bytes) for the playback stream.
    fn chmap_info(&self, id: u32) -> Option<[u8; 24]> {
        if id != 0 {
            return None;
        }
        let mut b = [0u8; 24];
        b[0..4].copy_from_slice(&0u32.to_le_bytes()); // hda_fn_nid
        b[4] = 0; // direction OUTPUT
        b[5] = 2; // channels
        b[6] = 3; // VIRTIO_SND_CHMAP_FL
        b[7] = 4; // VIRTIO_SND_CHMAP_FR
        Some(b)
    }

    /// Serve one control request. Returns `(status, payload_bytes)`.
    fn handle_ctl(&mut self, req: &[u8]) -> (u32, Vec<u8>) {
        if req.len() < 4 {
            return (S_BAD_MSG, Vec::new());
        }
        let code = u32::from_le_bytes([req[0], req[1], req[2], req[3]]);
        tracing::trace!(code = format!("{code:#x}"), len = req.len(), "virtio-snd ctl req");
        match code {
            R_PCM_INFO | R_JACK_INFO | R_CHMAP_INFO | R_CTL_INFO => {
                if req.len() < 16 {
                    return (S_BAD_MSG, Vec::new());
                }
                let start = u32::from_le_bytes([req[4], req[5], req[6], req[7]]);
                let count = u32::from_le_bytes([req[8], req[9], req[10], req[11]]);
                let size = u32::from_le_bytes([req[12], req[13], req[14], req[15]]) as usize;
                let total = match code {
                    R_PCM_INFO => self.num_streams(),
                    R_CHMAP_INFO => 1,
                    _ => 0,
                };
                if size == 0 && count != 0 {
                    return (S_BAD_MSG, Vec::new());
                }
                let mut out = Vec::with_capacity(count as usize * size);
                for i in start..start.saturating_add(count) {
                    if i >= total {
                        break;
                    }
                    let item: Vec<u8> = match code {
                        R_PCM_INFO => self.pcm_info(i).map(|b| b.to_vec()).unwrap_or_default(),
                        R_CHMAP_INFO => self.chmap_info(i).map(|b| b.to_vec()).unwrap_or_default(),
                        _ => Vec::new(),
                    };
                    let mut ent = vec![0u8; size];
                    let n = item.len().min(size);
                    ent[..n].copy_from_slice(&item[..n]);
                    out.extend_from_slice(&ent);
                }
                (S_OK, out)
            }
            R_PCM_SET_PARAMS => {
                // hdr(8) + buffer_bytes(4) + period_bytes(4) + features(4) + channels/format/rate/pad(4)
                if req.len() < 24 {
                    return (S_BAD_MSG, Vec::new());
                }
                let sid = u32::from_le_bytes([req[4], req[5], req[6], req[7]]);
                let params = PcmParams {
                    buffer_bytes: u32::from_le_bytes([req[8], req[9], req[10], req[11]]),
                    period_bytes: u32::from_le_bytes([req[12], req[13], req[14], req[15]]),
                    features: u32::from_le_bytes([req[16], req[17], req[18], req[19]]),
                    channels: req[20],
                    format: req[21],
                    rate: req[22],
                };
                // Only stream 0 (playback) accepts SET_PARAMS in this core.
                if sid != 0 {
                    return (S_BAD_MSG, Vec::new());
                }
                if params.buffer_bytes == 0
                    || params.period_bytes == 0
                    || params.period_bytes > params.buffer_bytes
                    || params.channels == 0
                    || params.channels > 2
                    || params.format >= 64
                    || params.rate >= 64
                    || (FORMATS & (1u64 << params.format)) == 0
                    || (RATES & (1u64 << params.rate)) == 0
                {
                    return (S_BAD_MSG, Vec::new());
                }
                tracing::trace!(?params, "virtio-snd set_params");
                self.stream.params = Some(params);
                self.stream.prepared = false;
                self.stream.started = false;
                (S_OK, Vec::new())
            }
            R_PCM_PREPARE | R_PCM_RELEASE | R_PCM_START | R_PCM_STOP => {
                if req.len() < 8 {
                    return (S_BAD_MSG, Vec::new());
                }
                let sid = u32::from_le_bytes([req[4], req[5], req[6], req[7]]);
                if sid != 0 {
                    return (S_BAD_MSG, Vec::new());
                }
                match code {
                    R_PCM_PREPARE => {
                        if self.stream.params.is_none() {
                            return (S_BAD_MSG, Vec::new());
                        }
                        self.stream.prepared = true;
                        self.stream.started = false;
                        self.next_period_due = None;
                    }
                    R_PCM_RELEASE => {
                        self.stream.prepared = false;
                        self.stream.started = false;
                        self.next_period_due = None;
                    }
                    R_PCM_START => {
                        if !self.stream.prepared {
                            return (S_BAD_MSG, Vec::new());
                        }
                        self.stream.started = true;
                        self.next_period_due = None;
                    }
                    R_PCM_STOP => {
                        self.stream.started = false;
                    }
                    _ => {}
                }
                (S_OK, Vec::new())
            }
            R_JACK_REMAP => (S_NOT_SUPP, Vec::new()),
            _ => (S_NOT_SUPP, Vec::new()),
        }
    }

    /// Bytes per sample for a VIRTIO_SND_PCM_FMT_* value.
    fn format_bytes(fmt: u8) -> u64 {
        match fmt {
            4 | 3 => 1,   // U8 / S8
            5 | 6 => 2,   // S16 / U16
            11 | 12 => 3, // S24_3 / U24_3
            17 | 18 | 19 => 4, // S32 / U32 / FLOAT
            _ => 2,
        }
    }

    /// Sample rate in Hz for a VIRTIO_SND_PCM_RATE_* value.
    fn rate_hz(rate: u8) -> u64 {
        match rate {
            0 => 5512,
            1 => 8000,
            2 => 11025,
            3 => 16000,
            4 => 22050,
            5 => 32000,
            6 => 44100,
            7 => 48000,
            8 => 64000,
            9 => 88200,
            10 => 96000,
            11 => 176400,
            12 => 192000,
            13 => 384000,
            _ => 48000,
        }
    }

    /// Real-time duration of one period for the configured stream (minimum 1 ms).
    fn period_duration(&self) -> Duration {
        match self.stream.params {
            Some(p) => {
                let bytes_per_frame =
                    Self::format_bytes(p.format).max(1) * (p.channels.max(1) as u64);
                let rate = Self::rate_hz(p.rate).max(1);
                let us = (p.period_bytes as u64).saturating_mul(1_000_000) / (rate * bytes_per_frame);
                Duration::from_micros(us.max(1000))
            }
            None => Duration::from_millis(10),
        }
    }

    fn write_output(&mut self, data: &[u8]) -> bool {
        let ok = match &mut self.sink {
            SndSink::Dummy => {
                self.bytes_written += data.len() as u64;
                true
            }
            SndSink::File(f) => match f.write_all(data) {
                Ok(()) => {
                    self.bytes_written += data.len() as u64;
                    true
                }
                Err(_) => false,
            },
        };
        if ok {
            if let (Some(tap), Some(p)) = (&self.tap, self.stream.params) {
                let mut t = tap.lock().unwrap_or_else(|e| e.into_inner());
                t.set_params(TapParams { format: p.format, channels: p.channels, rate: p.rate });
                t.push_bytes(data);
            }
        }
        ok
    }

    /// Drain a TX chain: first descriptor is `virtio_snd_pcm_xfer`, readable descriptors carry
    /// PCM data, the last writable descriptor receives `virtio_snd_pcm_status`.
    fn process_tx_chain<M: GuestMem>(&mut self, mem: &M, chain: &[crate::virtio_ring::Desc]) -> Option<u32> {
        let mut skip = 4u64; // the xfer header
        let mut status: Option<&crate::virtio_ring::Desc> = None;
        let mut ok = true;
        for d in chain.iter() {
            if d.write_only() {
                if status.is_none() {
                    status = Some(d);
                }
                continue;
            }
            if d.len == 0 {
                continue;
            }
            let mut off = 0u64;
            let mut len = d.len as u64;
            if skip > 0 {
                let s = skip.min(len);
                off += s;
                len -= s;
                skip -= s;
            }
            if len == 0 {
                continue;
            }
            // Chunked copy so large buffers do not allocate a full-size bounce buffer.
            let mut pos = 0u64;
            while pos < len {
                let n = ((len - pos) as usize).min(256 * 1024);
                let mut buf = vec![0u8; n];
                if mem.read_bytes(d.addr + off + pos, &mut buf).is_err() {
                    ok = false;
                    break;
                }
                if !self.write_output(&buf) {
                    ok = false;
                    break;
                }
                pos += n as u64;
            }
            if !ok {
                break;
            }
        }
        let status = status?;
        let mut st = [0u8; 8];
        st[0..4].copy_from_slice(&(if ok { S_OK } else { S_IO_ERR }).to_le_bytes());
        st[4..8].copy_from_slice(&0u32.to_le_bytes()); // latency_bytes
        let n = (status.len as usize).min(8);
        let _ = mem.write_bytes(status.addr, &st[..n]);
        if ok {
            self.pending_events.push(0);
        }
        Some(n as u32)
    }

    /// Deliver pending `PCM_PERIOD_ELAPSED` events to guest-posted event buffers.
    fn flush_events<M: GuestMem>(&mut self, mem: &M) -> bool {
        if self.pending_events.is_empty() {
            return false;
        }
        if !self.queues[Q_EVENT].ready {
            self.pending_events.clear();
            return false;
        }
        let mut pending: std::collections::VecDeque<u32> =
            self.pending_events.drain(..).collect();
        // Only consume as many guest buffers as we have events for: `drain_limited` advances the
        // avail cursor for every chain it takes, so a larger limit would silently drop buffers.
        let limit = pending.len();
        let mut delivered = false;
        let mut ring = std::mem::take(&mut self.queues[Q_EVENT]);
        let _ = ring.drain_limited(mem, limit, |_head, chain| {
            let Some(d) = chain.iter().find(|d| d.write_only()) else {
                return Some(0);
            };
            let Some(sid) = pending.pop_front() else {
                return None;
            };
            let mut ev = [0u8; 8];
            ev[0..4].copy_from_slice(&EVT_PCM_PERIOD_ELAPSED.to_le_bytes());
            ev[4..8].copy_from_slice(&sid.to_le_bytes());
            let n = (d.len as usize).min(8);
            let _ = mem.write_bytes(d.addr, &ev[..n]);
            delivered = true;
            self.events_sent += 1;
            Some(n as u32)
        });
        self.queues[Q_EVENT] = ring;
        self.pending_events = pending.into_iter().collect();
        delivered
    }

    fn process_control<M: GuestMem>(&mut self, mem: &M) -> bool {
        let mut ring = std::mem::take(&mut self.queues[Q_CONTROL]);
        let mut any = false;
        let _ = ring.drain(mem, |_head, chain| {
            let mut req = Vec::new();
            let mut writables: Vec<&crate::virtio_ring::Desc> = Vec::new();
            for d in chain.iter() {
                if d.write_only() {
                    writables.push(d);
                } else if d.len > 0 {
                    let mut b = vec![0u8; d.len as usize];
                    if mem.read_bytes(d.addr, &mut b).is_ok() {
                        req.extend_from_slice(&b);
                    }
                }
            }
            any = true;
            let Some(status_desc) = writables.first() else {
                return Some(0);
            };
            let (status, payload) = self.handle_ctl(&req);
            // The response is `status (4 bytes)` followed by the payload, written into the
            // writable descriptors in order. A driver may post the status and the payload in
            // separate IN descriptors, or a single IN buffer holding both (the shared Rust core
            // and QEMU both accept the combined form), so keep the write cursor across
            // descriptors instead of requiring the payload to start in writables[1].
            let mut written = 0u32;
            let mut off = 0usize;
            let status_bytes = status.to_le_bytes();
            for d in writables.iter() {
                if off >= 4 + payload.len() {
                    break;
                }
                let n = (d.len as usize).min(4 + payload.len() - off);
                let mut chunk = Vec::with_capacity(n);
                for i in 0..n {
                    let pos = off + i;
                    chunk.push(if pos < 4 { status_bytes[pos] } else { payload[pos - 4] });
                }
                let _ = mem.write_bytes(d.addr, &chunk);
                off += n;
                written += n as u32;
            }
            Some(written)
        });
        self.queues[Q_CONTROL] = ring;
        any
    }

    fn process_tx<M: GuestMem>(&mut self, mem: &M) -> bool {
        // The Linux driver can post the first playback message before its PCM_START control
        // request is processed. Completing it that early runs `virtsnd_pcm_msg_complete` while
        // `xfer_enabled` is still false (no period-elapsed wakeup), leaving the next write() waiting
        // forever. Hold completions until the stream is started; `poll` retries once it is.
        if !self.stream.started {
            return false;
        }
        tracing::trace!(bytes = self.bytes_written, "virtio-snd tx notify");
        // Complete at most ONE playback message per call. The Linux driver advances its `hw_ptr`
        // by each message's length modulo the ring size; completing a whole buffer's worth of
        // messages at once wraps `hw_ptr` back to where it started before the driver samples it,
        // so the app never sees space become available (write() then times out with EIO). Pacing
        // one period per interrupt/poll keeps `hw_ptr` advancing, matching a device consuming at
        // the PCM rate; the run loop's poll processes the next queued period.
        // Real-time pacing: the first period completes immediately, each following period no
        // sooner than its playback duration elapsed. Without this, a burst of queued periods would
        // all complete in one interrupt; the Linux driver's `hw_ptr` wraps back to its start and
        // the writer never observes space being freed (write() eventually returns EIO).
        let now = Instant::now();
        if let Some(due) = self.next_period_due {
            if now < due {
                return false;
            }
        }
        let mut ring = std::mem::take(&mut self.queues[Q_TX]);
        let mut any = false;
        let core = &mut *self;
        let _ = ring.drain_limited(mem, 1, |_head, chain| {
            any = true;
            core.process_tx_chain(mem, chain)
        });
        self.queues[Q_TX] = ring;
        if any {
            self.next_period_due = Some(now + self.period_duration());
            tracing::trace!(bytes = self.bytes_written, period_us = self.period_duration().as_micros() as u64, "virtio-snd period completed");
        }
        tracing::trace!(bytes = self.bytes_written, any, "virtio-snd tx done");
        if any {
            let _ = self.flush_events(mem);
        }
        any
    }

    fn process_rx<M: GuestMem>(&mut self, mem: &M) -> bool {
        // No capture stream: complete any posted RX message with S_IO_ERR.
        let mut ring = std::mem::take(&mut self.queues[Q_RX]);
        let mut any = false;
        let _ = ring.drain(mem, |_head, chain| {
            any = true;
            let Some(sd) = chain.iter().find(|d| d.write_only()) else {
                return Some(0);
            };
            let mut st = [0u8; 8];
            st[0..4].copy_from_slice(&S_IO_ERR.to_le_bytes());
            let n = (sd.len as usize).min(8);
            let _ = mem.write_bytes(sd.addr, &st[..n]);
            Some(n as u32)
        });
        self.queues[Q_RX] = ring;
        any
    }
}

impl VirtioDevice for VirtioSndCore {
    fn device_id(&self) -> u32 {
        25
    }
    fn completion_signal(&self) -> Option<crate::defer::EventSignal> {
        Some(self.completion.clone())
    }

    fn features_word(&self, sel: u32) -> u32 {
        // No device-specific features (VIRTIO_SND_F_CTLS not offered); VERSION_1 in word 1.
        if sel == 1 { 1 } else { 0 }
    }

    fn config_bytes(&self, out: &mut Vec<u8>) {
        let c = self.config();
        for v in c {
            out.extend_from_slice(&v.to_le_bytes());
        }
    }

    fn queues(&self) -> &[Ring] {
        &self.queues
    }

    fn queues_mut(&mut self) -> &mut [Ring] {
        &mut self.queues
    }

    fn notify<M: GuestMem>(&mut self, qidx: usize, mem: &M) -> bool {
        match qidx {
            Q_CONTROL => self.process_control(mem),
            Q_EVENT => {
                // The driver posted event buffers; flush any pending events.
                self.flush_events(mem)
            }
            Q_TX => self.process_tx(mem),
            Q_RX => self.process_rx(mem),
            _ => false,
        }
    }

    fn needs_host_poll(&self) -> bool {
        true
    }

    fn poll<M: GuestMem>(&mut self, mem: &M) -> bool {
        let mut did = false;
        if self.stream.started && self.queues[Q_TX].has_avail(mem) {
            match self.next_period_due {
                Some(due) if Instant::now() < due => {
                    // The vCPU may be parked in HLT with no exit: arm the device's long-lived
                    // pacing thread to call notify_wake() when the next period is due.
                    self.pacer
                        .get_or_insert_with(|| {
                            let p = Pacer::new();
                            if let Some(w) = &self.wake { p.set_wake(w.clone()); }
                            p
                        })
                        .arm(due + Duration::from_micros(200));
                }
                _ => {
                    did |= self.process_tx(mem);
                }
            }
        }
        let ev = self.flush_events(mem);
        let ci = std::mem::take(&mut self.config_irq);
        did || ev || ci
    }

    fn supports_packed(&self) -> bool {
        true
    }
    fn kind(&self) -> Option<&'static str> {
        Some("virtio-snd")
    }

    fn snapshot_state(&self) -> Option<Vec<u8>> {
        let mut w = crate::snapshot::W::new();
        for q in &self.queues {
            w.bytes(&q.snapshot_bytes());
        }
        w.bool(self.stream.prepared);
        w.bool(self.stream.started);
        match &self.stream.params {
            Some(p) => {
                w.u8(1);
                w.u32(p.buffer_bytes);
                w.u32(p.period_bytes);
                w.u32(p.features);
                w.u8(p.channels);
                w.u8(p.format);
                w.u8(p.rate);
            }
            None => w.u8(0),
        }
        w.u64(self.bytes_written);
        w.u64(self.events_sent);
        w.u32(self.pending_events.len() as u32);
        for e in &self.pending_events {
            w.u32(*e);
        }
        Some(w.finished())
    }

    fn restore_state(&mut self, b: &[u8]) -> bool {
        let mut r = crate::snapshot::R::new(b);
        for q in self.queues.iter_mut() {
            let Some(qb) = r.bytes() else { return false; };
            if !q.restore_bytes(qb) {
                return false;
            }
        }
        let (Some(prep), Some(start)) = (r.bool(), r.bool()) else { return false; };
        let Some(has) = r.u8() else { return false; };
        let params = if has != 0 {
            let (Some(buffer_bytes), Some(period_bytes), Some(features)) =
                (r.u32(), r.u32(), r.u32())
            else {
                return false;
            };
            let (Some(channels), Some(format), Some(rate)) = (r.u8(), r.u8(), r.u8()) else {
                return false;
            };
            Some(PcmParams { buffer_bytes, period_bytes, features, channels, format, rate })
        } else {
            None
        };
        let (Some(bw), Some(es), Some(np)) = (r.u64(), r.u64(), r.u32()) else { return false; };
        let mut pe = Vec::with_capacity(np as usize);
        for _ in 0..np {
            let Some(e) = r.u32() else { return false; };
            pe.push(e);
        }
        self.stream = PcmStream { params, prepared: prep, started: start };
        self.bytes_written = bw;
        self.events_sent = es;
        self.pending_events = pe;
        true
    }

    fn reset(&mut self) {
        for q in self.queues.iter_mut() {
            *q = Ring::new();
        }
        self.stream = PcmStream::default();
        self.pending_events.clear();
        self.config_irq = false;
        self.next_period_due = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hv::GuestMem;
    use crate::pci::PciDeviceInfo;
    use crate::virtio_core::{VirtioMmio, VirtioPci};
    use crate::virtio_dev::MmioVirtio;
    use vm_memory::{Bytes, GuestAddress, GuestMemoryMmap};

    fn mem() -> GuestMemoryMmap {
        GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x20_0000)]).unwrap()
    }

    fn setup_q(m: &GuestMemoryMmap, d: &mut VirtioSndCore, qi: usize, desc: u64, avail: u64, used: u64) {
        let q = &mut d.queues[qi];
        q.set_num(16);
        q.desc = desc;
        q.avail = avail;
        q.used = used;
        q.set_ready(true);
        let _ = m;
    }

    fn write_desc(m: &GuestMemoryMmap, table: u64, idx: u16, addr: u64, len: u32, flags: u16, next: u16) {
        let mut de = [0u8; 16];
        de[0..8].copy_from_slice(&addr.to_le_bytes());
        de[8..12].copy_from_slice(&len.to_le_bytes());
        de[12..14].copy_from_slice(&flags.to_le_bytes());
        de[14..16].copy_from_slice(&next.to_le_bytes());
        m.write_slice(&de, GuestAddress(table + idx as u64 * 16)).unwrap();
    }

    fn post_avail(m: &GuestMemoryMmap, avail: u64, slot: u16, head: u16) {
        // avail: flags(2) idx(2) ring[slot] (2)
        m.write_slice(&(slot + 1).to_le_bytes(), GuestAddress(avail + 2)).unwrap();
        m.write_slice(&head.to_le_bytes(), GuestAddress(avail + 4 + 2 * slot as u64)).unwrap();
    }

    #[test]
    fn golden_identity_features_config() {
        let d = VirtioSndCore::new(SndSink::Dummy, false);
        assert_eq!(d.device_id(), 25);
        assert_eq!(d.features_word(0), 0);
        assert_eq!(d.features_word(1), 1);
        let mut cfg = Vec::new();
        d.config_bytes(&mut cfg);
        assert_eq!(cfg.len(), 16);
        let words: Vec<u32> = (0..4).map(|i| u32::from_le_bytes(cfg[i * 4..i * 4 + 4].try_into().unwrap())).collect();
        assert_eq!(words, vec![0, 1, 1, 0], "jacks=0 streams=1 chmaps=1 controls=0");
        let p = VirtioPci::new(VirtioSndCore::new(SndSink::Dummy, false), 21);
        assert_eq!(p.device_id(), 0x1059, "0x1040 + 25");
        assert_eq!(p.class(), (0x00, 0xff, 0x00));
    }

    #[test]
    fn pcm_info_query_roundtrip() {
        let m = mem();
        let mut d = VirtioSndCore::new(SndSink::Dummy, false);
        setup_q(&m, &mut d, 0, 0x1000, 0x2000, 0x3000);
        // desc0: query info (code=0x100, start=0, count=1, size=32) -> desc1 status 4B -> desc2 info 32B
        let mut q = [0u8; 16];
        q[0..4].copy_from_slice(&R_PCM_INFO.to_le_bytes());
        q[4..8].copy_from_slice(&0u32.to_le_bytes());
        q[8..12].copy_from_slice(&1u32.to_le_bytes());
        q[12..16].copy_from_slice(&32u32.to_le_bytes());
        m.write_slice(&q, GuestAddress(0x4000)).unwrap();
        write_desc(&m, 0x1000, 0, 0x4000, 16, 1, 1);
        write_desc(&m, 0x1000, 1, 0x5000, 4, 3, 2);
        write_desc(&m, 0x1000, 2, 0x6000, 32, 2, 0);
        post_avail(&m, 0x2000, 0, 0);
        assert!(d.notify(0, &m));
        let mut st = [0u8; 4];
        m.read_slice(&mut st, GuestAddress(0x5000)).unwrap();
        assert_eq!(u32::from_le_bytes(st), S_OK);
        let mut info = [0u8; 32];
        m.read_slice(&mut info, GuestAddress(0x6000)).unwrap();
        assert_eq!(u64::from_le_bytes(info[8..16].try_into().unwrap()), FORMATS);
        assert_eq!(u64::from_le_bytes(info[16..24].try_into().unwrap()), RATES);
        assert_eq!(info[24], 0, "OUTPUT");
        assert_eq!(info[25], 1);
        assert_eq!(info[26], 2);
    }

    #[test]
    fn unknown_control_request_returns_not_supp() {
        let m = mem();
        let mut d = VirtioSndCore::new(SndSink::Dummy, false);
        setup_q(&m, &mut d, 0, 0x1000, 0x2000, 0x3000);
        m.write_slice(&0x7777u32.to_le_bytes(), GuestAddress(0x4000)).unwrap();
        write_desc(&m, 0x1000, 0, 0x4000, 4, 1, 1);
        write_desc(&m, 0x1000, 1, 0x5000, 4, 2, 0);
        post_avail(&m, 0x2000, 0, 0);
        assert!(d.notify(0, &m));
        let mut st = [0u8; 4];
        m.read_slice(&mut st, GuestAddress(0x5000)).unwrap();
        assert_eq!(u32::from_le_bytes(st), S_NOT_SUPP);
        // Too-short request -> BAD_MSG
        let mut d2 = VirtioSndCore::new(SndSink::Dummy, false);
        assert_eq!(d2.handle_ctl(&[0, 0]).0, S_BAD_MSG);
        assert_eq!(d2.handle_ctl(&R_PCM_INFO.to_le_bytes()).0, S_BAD_MSG);
    }

    #[test]
    fn stream_control_state_machine() {
        let mut d = VirtioSndCore::new(SndSink::Dummy, false);
        let mut set = [0u8; 24];
        set[0..4].copy_from_slice(&R_PCM_SET_PARAMS.to_le_bytes());
        set[4..8].copy_from_slice(&0u32.to_le_bytes());
        set[8..12].copy_from_slice(&4096u32.to_le_bytes()); // buffer
        set[12..16].copy_from_slice(&1024u32.to_le_bytes()); // period
        set[20] = 2; // channels
        set[21] = 5; // S16
        set[22] = 7; // 48k
        assert_eq!(d.handle_ctl(&set).0, S_OK);
        // PREPARE without params fails after RELEASE cleared them? params persist until reset.
        let hdr = |code: u32| {
            let mut b = [0u8; 8];
            b[0..4].copy_from_slice(&code.to_le_bytes());
            b
        };
        assert_eq!(d.handle_ctl(&hdr(R_PCM_START)).0, S_BAD_MSG, "START before PREPARE");
        assert_eq!(d.handle_ctl(&hdr(R_PCM_PREPARE)).0, S_OK);
        assert_eq!(d.handle_ctl(&hdr(R_PCM_START)).0, S_OK);
        assert!(d.stream.started);
        assert_eq!(d.handle_ctl(&hdr(R_PCM_STOP)).0, S_OK);
        assert!(!d.stream.started);
        assert_eq!(d.handle_ctl(&hdr(R_PCM_RELEASE)).0, S_OK);
        assert!(!d.stream.prepared);
        // Bad format rejected.
        let mut bad = set;
        bad[21] = 1; // MU_LAW not supported
        assert_eq!(d.handle_ctl(&bad).0, S_BAD_MSG);
        // Unknown stream id rejected.
        let mut bad2 = set;
        bad2[4..8].copy_from_slice(&1u32.to_le_bytes());
        assert_eq!(d.handle_ctl(&bad2).0, S_BAD_MSG);
    }

    #[test]
    fn tx_writes_pcm_to_sink_and_replies_status() {
        let m = mem();
        let mut d = VirtioSndCore::new(SndSink::Dummy, false);
        d.stream.prepared = true;
        d.stream.started = true;
        setup_q(&m, &mut d, Q_TX, 0x1000, 0x2000, 0x3000);
        // desc0 xfer(4B) -> desc1 data(16B) -> desc2 status(8B write)
        m.write_slice(&0u32.to_le_bytes(), GuestAddress(0x4000)).unwrap();
        let data = [1u8, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
        m.write_slice(&data, GuestAddress(0x4100)).unwrap();
        write_desc(&m, 0x1000, 0, 0x4000, 4, 1, 1);
        write_desc(&m, 0x1000, 1, 0x4100, 16, 1, 2);
        write_desc(&m, 0x1000, 2, 0x5000, 8, 2, 0);
        post_avail(&m, 0x2000, 0, 0);
        assert!(d.notify(Q_TX, &m));
        assert_eq!(d.bytes_written, 16);
        let mut st = [0u8; 8];
        m.read_slice(&mut st, GuestAddress(0x5000)).unwrap();
        assert_eq!(u32::from_le_bytes(st[0..4].try_into().unwrap()), S_OK);
        let mut used = [0u8; 8];
        m.read_slice(&mut used, GuestAddress(0x3004)).unwrap();
        assert_eq!(u32::from_le_bytes(used[4..8].try_into().unwrap()), 8);
    }

    #[test]
    fn pcm_tap_converts_s32_stereo_48k_and_resamples() {
        let mut tap = PcmTap::new();
        tap.set_params(TapParams { format: 17, channels: 2, rate: 7 }); // S32 stereo 48k
        // 480 frames of a 440 Hz sine (left = right).
        let mut bytes = Vec::new();
        for i in 0..480 {
            let v = ((i as f64 * 2.0 * std::f64::consts::PI * 440.0 / 48000.0).sin() * 0.5 * i32::MAX as f64) as i32;
            bytes.extend_from_slice(&v.to_le_bytes());
            bytes.extend_from_slice(&v.to_le_bytes());
        }
        tap.push_bytes(&bytes);
        assert_eq!(tap.buffered_frames(), 480);
        let out = tap.drain();
        assert_eq!(out.len(), 960);
        assert!(out.iter().any(|&x| x != 0));
        // Left == right, and peak near half scale.
        assert!(out.chunks(2).all(|p| p[0] == p[1]));
        let peak = out.iter().map(|&x| x.abs()).max().unwrap();
        assert!(peak > 14000 && peak < 18000, "peak {peak}");
        // 24 kHz mono -> 48 kHz stereo doubles the frame count.
        tap.set_params(TapParams { format: 5, channels: 1, rate: 5 }); // S16 mono 32k
        let mut m = Vec::new();
        for i in 0..320i16 {
            m.extend_from_slice(&(i.wrapping_mul(100)).to_le_bytes());
        }
        tap.push_bytes(&m);
        let out = tap.drain();
        assert!((out.len() / 2).abs_diff(480) <= 1, "32k -> 48k gives ~1.5x frames (got {})", out.len() / 2);
        assert!(out.chunks(2).all(|p| p[0] == p[1]), "mono duplicated to stereo");
    }

    #[test]
    fn tx_to_file_sink_and_event_delivery() {
        let m = mem();
        let path = std::env::temp_dir().join(format!("ehyp-snd-test-{}.raw", std::process::id()));
        let f = std::fs::OpenOptions::new().create(true).truncate(true).write(true).open(&path).unwrap();
        let mut d = VirtioSndCore::new(SndSink::File(f), false);
        d.stream.prepared = true;
        d.stream.started = true;
        setup_q(&m, &mut d, Q_EVENT, 0x10000, 0x11000, 0x12000);
        setup_q(&m, &mut d, Q_TX, 0x1000, 0x2000, 0x3000);
        // Event buffer posted first (desc table for event queue).
        write_desc(&m, 0x10000, 0, 0x13000, 8, 2, 0);
        post_avail(&m, 0x11000, 0, 0);
        // TX chain with a 32-byte data buffer.
        m.write_slice(&0u32.to_le_bytes(), GuestAddress(0x4000)).unwrap();
        let data = [0x5Au8; 32];
        m.write_slice(&data, GuestAddress(0x4100)).unwrap();
        write_desc(&m, 0x1000, 0, 0x4000, 4, 1, 1);
        write_desc(&m, 0x1000, 1, 0x4100, 32, 1, 2);
        write_desc(&m, 0x1000, 2, 0x5000, 8, 2, 0);
        post_avail(&m, 0x2000, 0, 0);
        assert!(d.notify(Q_TX, &m));
        assert_eq!(d.bytes_written, 32);
        assert_eq!(d.events_sent, 1);
        let mut ev = [0u8; 8];
        m.read_slice(&mut ev, GuestAddress(0x13000)).unwrap();
        assert_eq!(u32::from_le_bytes(ev[0..4].try_into().unwrap()), EVT_PCM_PERIOD_ELAPSED);
        let content = std::fs::read(&path).unwrap();
        assert_eq!(content, data);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn tx_before_start_is_held_until_start() {
        let m = mem();
        let mut d = VirtioSndCore::new(SndSink::Dummy, false);
        setup_q(&m, &mut d, Q_TX, 0x1000, 0x2000, 0x3000);
        m.write_slice(&0u32.to_le_bytes(), GuestAddress(0x4000)).unwrap();
        m.write_slice(&[7u8; 32], GuestAddress(0x4100)).unwrap();
        write_desc(&m, 0x1000, 0, 0x4000, 4, 1, 1);
        write_desc(&m, 0x1000, 1, 0x4100, 32, 1, 2);
        write_desc(&m, 0x1000, 2, 0x5000, 8, 2, 0);
        post_avail(&m, 0x2000, 0, 0);
        // Driver queued TX before PCM_START was processed: hold the completion.
        assert!(!d.notify(Q_TX, &m));
        assert_eq!(d.bytes_written, 0);
        d.stream.prepared = true;
        d.stream.started = true;
        assert!(d.poll(&m));
        assert_eq!(d.bytes_written, 32);
        let mut st = [0u8; 8];
        m.read_slice(&mut st, GuestAddress(0x5000)).unwrap();
        assert_eq!(u32::from_le_bytes(st[0..4].try_into().unwrap()), S_OK);
    }

    #[test]
    fn snapshot_roundtrip_and_mmio_probe() {
        let m = mem();
        let mut d = VirtioSndCore::new(SndSink::Dummy, false);
        setup_q(&m, &mut d, Q_TX, 0x1000, 0x2000, 0x3000);
        d.bytes_written = 1234;
        d.events_sent = 7;
        d.stream.prepared = true;
        let snap = d.snapshot_state().unwrap();
        let mut d2 = VirtioSndCore::new(SndSink::Dummy, false);
        assert!(d2.restore_state(&snap));
        assert_eq!(d2.bytes_written, 1234);
        assert_eq!(d2.events_sent, 7);
        assert!(d2.stream.prepared);
        assert!(d2.queues[Q_TX].ready);
        assert_eq!(d2.queues[Q_TX].desc, 0x1000);
        assert!(d2.restore_state(&snap));
        // MMIO identity.
        let mm = VirtioMmio::new(VirtioSndCore::new(SndSink::Dummy, false), 31);
        let mut b = [0u8; 4];
        mm.read(crate::virtio_mmio::DEVICE_ID, &mut b);
        assert_eq!(u32::from_le_bytes(b), 25);
        mm.read(crate::virtio_mmio::MAGIC, &mut b);
        assert_eq!(u32::from_le_bytes(b), crate::virtio_mmio::MAGIC_VIRT);
    }
}
