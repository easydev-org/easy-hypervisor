//! `ehctrl` audio (M4): Opus encoding of the virtio-snd playback PCM tap.
//!
//! Feature `ctrl-opus` (libopus via the `opus` crate). The tap (`virtio_snd::PcmTap`) already
//! delivers 48 kHz stereo interleaved `i16`; `AudioEncoder` buffers into 20 ms (960-frame) frames
//! and emits one Opus packet per frame (payload of an `Audio` frame, 0x20).
//!
//! Without `ctrl-opus` the module is not compiled and the session advertises `hasAudio=0`.

use opus::{Application, Bitrate, Channels, Encoder, Signal};

/// 20 ms at 48 kHz.
pub const FRAME_SAMPLES: usize = 960;
/// Stereo channels.
pub const CHANNELS: usize = 2;
/// Default Opus bitrate (per connection); good quality for desktop audio at 20 ms frames.
pub const DEFAULT_BITRATE: i32 = 96_000;

/// One encoded Opus packet ready to send.
pub struct OpusPacket {
    pub data: Vec<u8>,
}

/// Per-session Opus encoder with a 20 ms frame accumulator.
pub struct AudioEncoder {
    enc: Encoder,
    /// Pending interleaved stereo samples (L,R) not yet forming a full 20 ms frame.
    pending: Vec<i16>,
    /// Monotonic packet counter (seq field of Audio frames).
    pub seq: u32,
    /// Total frames encoded (diagnostic).
    pub frames: u64,
}

impl AudioEncoder {
    /// Create an encoder at 48 kHz stereo (Audio application, ~96 kbps).
    pub fn new(bitrate: i32) -> Result<Self, String> {
        let mut enc = Encoder::new(48_000, Channels::Stereo, Application::Audio)
            .map_err(|e| format!("opus: init failed: {e}"))?;
        let _ = enc.set_bitrate(Bitrate::Bits(bitrate.max(16_000)));
        let _ = enc.set_complexity(5);
        let _ = enc.set_signal(Signal::Music);
        Ok(AudioEncoder { enc, pending: Vec::new(), seq: 0, frames: 0 })
    }

    /// Feed 48 kHz stereo interleaved s16 samples; returns zero or more complete Opus packets
    /// (one per 20 ms of input).
    pub fn push(&mut self, samples: &[i16]) -> Result<Vec<OpusPacket>, String> {
        self.pending.extend_from_slice(samples);
        let frame_len = FRAME_SAMPLES * CHANNELS;
        let mut out = Vec::new();
        let mut off = 0;
        while self.pending.len() - off >= frame_len {
            let frame = &self.pending[off..off + frame_len];
            off += frame_len;
            let mut buf = vec![0u8; 4000];
            let n = self
                .enc
                .encode(frame, &mut buf)
                .map_err(|e| format!("opus: encode failed: {e}"))?;
            if n > 0 {
                buf.truncate(n);
                self.seq = self.seq.wrapping_add(1);
                self.frames += 1;
                out.push(OpusPacket { data: buf });
            }
        }
        if off > 0 {
            self.pending.drain(..off);
        }
        // Bound the accumulator if the tap delivers an odd length (never expected for stereo).
        if self.pending.len() > frame_len * 4 {
            let keep = self.pending.len() % frame_len;
            let start = self.pending.len() - keep;
            self.pending.drain(..start);
        }
        Ok(out)
    }

    /// Samples currently buffered (for diagnostics/tests).
    pub fn buffered(&self) -> usize {
        self.pending.len() / CHANNELS
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::virtio_snd::{PcmTap, TapParams};

    #[test]
    fn encodes_20ms_frames_and_roundtrips_with_decoder() {
        let mut enc = AudioEncoder::new(DEFAULT_BITRATE).expect("encoder");
        // 100 ms of 440 Hz stereo.
        let mut pcm = Vec::new();
        for i in 0..4800 {
            let v = ((i as f64 * 2.0 * std::f64::consts::PI * 440.0 / 48000.0).sin() * 0.4 * i16::MAX as f64) as i16;
            pcm.push(v);
            pcm.push(v);
        }
        let packets = enc.push(&pcm).unwrap();
        assert_eq!(packets.len(), 5, "100 ms = five 20 ms frames");
        assert!(packets.iter().all(|p| !p.data.is_empty() && p.data.len() < 4000));
        // Decode with libopus: 960 samples/channel per packet.
        let mut dec = opus::Decoder::new(48_000, Channels::Stereo).expect("decoder");
        let mut out = vec![0i16; FRAME_SAMPLES * CHANNELS];
        let n = dec.decode(&packets[0].data, &mut out, false).unwrap();
        assert_eq!(n, FRAME_SAMPLES);
        assert!(out.iter().any(|&x| x != 0), "decoded audio is non-silent");
    }

    #[test]
    fn partial_frames_stay_buffered_until_complete() {
        let mut enc = AudioEncoder::new(DEFAULT_BITRATE).unwrap();
        let half = vec![0i16; FRAME_SAMPLES]; // 480 stereo frames = 10 ms
        assert!(enc.push(&half).unwrap().is_empty());
        assert_eq!(enc.buffered(), FRAME_SAMPLES / CHANNELS);
        let packets = enc.push(&half).unwrap();
        assert_eq!(packets.len(), 1);
        assert_eq!(enc.buffered(), 0);
    }

    #[test]
    fn tap_s32_guest_stream_encodes_to_opus() {
        // Simulate the guest's virtio-snd (S32 stereo 48k) feeding the tap then the encoder.
        let mut tap = PcmTap::new();
        tap.set_params(TapParams { format: 17, channels: 2, rate: 7 });
        let mut bytes = Vec::new();
        for i in 0..960 {
            let v = ((i as f64 * 2.0 * std::f64::consts::PI * 440.0 / 48000.0).sin() * 0.5 * i32::MAX as f64) as i32;
            bytes.extend_from_slice(&v.to_le_bytes());
            bytes.extend_from_slice(&v.to_le_bytes());
        }
        tap.push_bytes(&bytes);
        let samples = tap.drain();
        assert_eq!(samples.len(), 1920);
        let mut enc = AudioEncoder::new(DEFAULT_BITRATE).unwrap();
        let packets = enc.push(&samples).unwrap();
        assert_eq!(packets.len(), 1);
        assert!(packets[0].data.len() > 10);
    }
}
