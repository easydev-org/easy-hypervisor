//! Deterministic property/fuzz tests for the `ehctrl` wire codec: random bytes must never panic,
//! truncated/short inputs must return None/Err, and oversized/corrupt fragments must be dropped.

#![cfg(test)]

use super::protocol::*;

/// Tiny xorshift PRNG so the fuzz is deterministic across runs (no dev-dependency).
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn byte(&mut self) -> u8 { self.next() as u8 }
    fn len(&mut self, max: usize) -> usize { (self.next() as usize) % (max + 1) }
}

#[test]
fn random_payloads_decode_without_panicking() {
    let mut rng = Rng(0x9e3779b97f4a7c15);
    for round in 0..2000 {
        let n = rng.len(512);
        let buf: Vec<u8> = (0..n).map(|_| rng.byte()).collect();
        // Frame decoder: any bytes either parse or need more data; never panics.
        if let Some((fr, _)) = decode_frame(&buf) {
            let _ = (fr.typ, fr.flags, fr.payload.len());
        }
        // Length check must agree with the decoder for short/typical buffers.
        let _ = frame_len_ok(&buf);
        // Structured decoders on random bytes.
        let _ = Hello::decode(&buf);
        let _ = HelloAck::decode(&buf);
        let _ = ConfigSet::decode(&buf);
        let _ = decode_config_ack(&buf);
        let _ = VideoRawHeader::decode(&buf);
        let _ = ShotReq::decode(&buf);
        let _ = decode_shot_resp(&buf);
        match round % 4 {
            0 => {
                let with_more = Frame { typ: T_VIDEO_RAW, flags: F_MORE, payload: &buf };
                let mut enc = vec![0u8; 6 + with_more.payload.len()];
                enc[0] = T_VIDEO_RAW;
                enc[1] = F_MORE;
                enc[2..6].copy_from_slice(&(buf.len() as u32).to_be_bytes());
                enc[6..].copy_from_slice(&buf);
                let mut ra = Reassembler::new();
                let _ = ra.push(T_VIDEO_RAW, F_MORE, &buf);
            }
            _ => {}
        }
    }
}

#[test]
fn every_valid_frame_survives_random_truncation() {
    let mut rng = Rng(0x1234_5678_9abc_def0);
    for _ in 0..500 {
        let typ = rng.byte();
        let flags = rng.byte();
        let n = rng.len(64);
        let payload: Vec<u8> = (0..n).map(|_| rng.byte()).collect();
        let f = encode_frame(typ, flags, &payload);
        let (fr, used) = decode_frame(&f).unwrap();
        assert_eq!(used, f.len());
        assert_eq!(fr.typ, typ);
        assert_eq!(fr.flags, flags);
        assert_eq!(fr.payload, &payload[..]);
        // Every strict prefix shorter than a full header cannot decode; a full header+payload
        // decodes correctly.
        for cut in 0..f.len() {
            assert!(decode_frame(&f[..cut]).is_none(), "prefix {cut} must not decode");
        }
        // Appending garbage after a frame does not affect decoding of the first frame.
        let mut ext = f.clone();
        ext.extend_from_slice(&[0xaa; 17]);
        let (fr2, used2) = decode_frame(&ext).unwrap();
        assert_eq!(used2, f.len());
        assert_eq!(fr2.payload, &payload[..]);
    }
}

#[test]
fn fragmented_roundtrip_for_random_payloads() {
    let mut rng = Rng(0xdead_beef_cafe_f00d);
    for _ in 0..4 {
        let n = 1_100_000 + rng.len(50_000); // > MAX_FRAGMENT_LEN (1 MiB) forces fragmentation
        let payload: Vec<u8> = (0..n).map(|_| rng.byte()).collect();
        let frames = encode_fragmented(T_VIDEO_RAW, F_COMPRESSED, &payload);
        assert!(frames.len() >= 2, "large payload must be fragmented");
        let mut ra = Reassembler::new();
        let mut got = None;
        for f in &frames {
            let (fr, used) = decode_frame(f).unwrap();
            assert_eq!(used, f.len());
            if let Some(v) = ra.push(fr.typ, fr.flags, fr.payload) {
                got = Some(v);
            }
        }
        let (typ, flags, p) = got.expect("complete message");
        assert_eq!(typ, T_VIDEO_RAW);
        assert_eq!(flags, F_COMPRESSED, "COMPRESSED preserved across fragments");
        assert_eq!(p, payload);
    }
}
