//! H.264 Annex-B encoder for `ehctrl` (feature `ctrl-h264`), backed by OpenH264 (BSD-2-Clause,
//! compiled from vendored source — no system codec library at runtime).
//!
//! Design:
//!   * One encoder per session (each viewer is its own encode pipeline, per the protocol doc).
//!   * BGRA framebuffer -> I420 via OpenH264's `YUVBuffer::from_bgra8_source`.
//!   * Screen-content real-time usage + bitrate rate control; `keyint` frames between IDRs, and
//!     `force_idr()` for `KeyFrameReq` / new viewers / config changes.
//!   * The returned bitstream is Annex-B (each NAL prefixed with `00 00 00 01`); the first frame
//!     (IDR) carries SPS+PPS so a viewer can join mid-stream (protocol §5.2).
//!   * Width/height must be even for 4:2:0; callers round up before calling.
//!
//! Without the feature, `session` falls back to `VideoRaw` (BGRA tiles) and `build_hello` advertises
//! only raw codecs.

use openh264::encoder::{
    BitRate, Complexity, Encoder, EncoderConfig, FrameRate, IntraFramePeriod, Profile, QpRange,
    RateControlMode, UsageType,
};
use openh264::formats::{BgraSliceU8, YUVBuffer};
use openh264::OpenH264API;

/// One encoded access unit.
pub struct EncodedAu {
    /// Annex-B bytes (SPS/PPS included on IDR frames).
    pub data: Vec<u8>,
    /// True when the AU starts with an IDR (keyframe).
    pub keyframe: bool,
}

/// Per-session H.264 encoder wrapper.
pub struct H264Encoder {
    inner: Encoder,
    width: u32,
    height: u32,
    /// Cached I420 buffer (reused across frames to avoid a per-frame allocation).
    yuv: YUVBuffer,
    /// Monotonic frame index (for debug/stats only).
    pub frames: u64,
}

impl H264Encoder {
    /// Create an encoder for `width`x`height` (must be even, <= 3840x2160).
    /// `fps` and `bitrate` seed the rate controller; a `ConfigSet` rebuilds the encoder.
    pub fn new(width: u32, height: u32, fps: u8, bitrate: u32, keyint: u8) -> Result<Self, String> {
        let (w, h) = (width & !1, height & !1);
        if w < 16 || h < 16 {
            return Err(format!("h264: invalid size {width}x{height}"));
        }
        if w > 3840 || h > 2160 {
            return Err(format!("h264: size {w}x{h} exceeds 3840x2160"));
        }
        let cfg = EncoderConfig::new()
            .usage_type(UsageType::ScreenContentRealTime)
            .rate_control_mode(RateControlMode::Bitrate)
            .bitrate(BitRate::from_bps(bitrate.max(100_000)))
            .max_frame_rate(FrameRate::from_hz(fps.max(1) as f32))
            .profile(Profile::Baseline)
            .complexity(Complexity::Low)
            .qp(QpRange::new(10, 40))
            .skip_frames(true)
            .scene_change_detect(true)
            .adaptive_quantization(false)
            .background_detection(false)
            .intra_frame_period(IntraFramePeriod::from_num_frames(keyint.max(1) as u32));
        let inner = Encoder::with_api_config(OpenH264API::from_source(), cfg)
            .map_err(|e| format!("h264: init failed: {e}"))?;
        Ok(H264Encoder { inner, width: w, height: h, yuv: YUVBuffer::new(w as usize, h as usize), frames: 0 })
    }

    pub fn width(&self) -> u32 {
        self.width
    }
    pub fn height(&self) -> u32 {
        self.height
    }

    /// Force the next encoded frame to be an IDR.
    pub fn force_idr(&mut self) {
        self.inner.force_intra_frame();
    }

    /// Encode one tightly-packed BGRA frame (`width*height*4` bytes, must match the encoder size).
    /// Returns `None` when the encoder produced no output (frame skipped by rate control).
    pub fn encode(&mut self, bgra: &[u8]) -> Result<Option<EncodedAu>, String> {
        let (w, h) = (self.width as usize, self.height as usize);
        if bgra.len() < w * h * 4 {
            return Err(format!("h264: frame too small ({} < {})", bgra.len(), w * h * 4));
        }
        // BGRA -> I420 (libyuv-style SIMD in OpenH264 when available).
        let src = BgraSliceU8::new(&bgra[..w * h * 4], (w, h));
        self.yuv.read_bgra8(src);
        let stream = self
            .inner
            .encode(&self.yuv)
            .map_err(|e| format!("h264: encode failed: {e}"))?;
        let keyframe = matches!(
            stream.frame_type(),
            openh264::encoder::FrameType::IDR | openh264::encoder::FrameType::I
        );
        let data = stream.to_vec();
        self.frames += 1;
        if data.is_empty() {
            return Ok(None);
        }
        Ok(Some(EncodedAu { data, keyframe }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_idr_then_delta_with_sps_pps() {
        let mut enc = H264Encoder::new(128, 96, 30, 2_000_000, 30).expect("encoder");
        // Solid colour frame (BGRA): blue-ish.
        let mut frame = vec![0u8; 128 * 96 * 4];
        for p in frame.chunks_mut(4) {
            p[0] = 200;
            p[1] = 80;
            p[2] = 20;
            p[3] = 255;
        }
        let first = enc.encode(&frame).unwrap().expect("first AU");
        assert!(first.keyframe, "first frame is an IDR");
        assert_eq!(&first.data[..4], &[0, 0, 0, 1], "Annex-B start code");
        // SPS (nal type 7) and PPS (nal type 8) precede the IDR slice (nal type 5).
        let has_nal = |t: u8| {
            first.data.windows(5).any(|w| {
                w[0] == 0 && w[1] == 0 && w[2] == 0 && w[3] == 1 && (w[4] & 0x1f) == t
            })
        };
        assert!(has_nal(7), "SPS present");
        assert!(has_nal(8), "PPS present");
        assert!(has_nal(5), "IDR slice present");
        // Change the frame slightly -> a delta frame (smaller than the IDR).
        for p in frame.chunks_mut(4).take(128 * 16) {
            p[0] = 30;
        }
        let second = enc.encode(&frame).unwrap().expect("second AU");
        assert!(!second.keyframe, "second frame is a P-frame");
        assert!(second.data.len() < first.data.len(), "delta smaller than IDR");
        // Force IDR -> keyframe again.
        enc.force_idr();
        let third = enc.encode(&frame).unwrap().expect("third AU");
        assert!(third.keyframe, "forced IDR");
    }
}

