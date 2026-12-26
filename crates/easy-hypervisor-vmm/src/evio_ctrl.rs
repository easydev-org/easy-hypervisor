//! evio control plane protocol (`evio_ctrl`), carried on an `evio-channel` stream.
//!
//! Frozen in easy-hypervisor `docs/evio-devices.md` ("evio 控制通道"). All messages are
//! little-endian, packed after a 4-byte magic (`"ECP1"`) and a 1-byte version + 1-byte opcode +
//! 2-byte reserved header:
//!
//! ```text
//! magic u32 | version u8 | op u8 | rsvd u16 | payload...
//! ```
//!
//! Each device category in the fixed 8+2 set owns one control channel:
//! channel 0 is the host control channel (HELLO/CAPS + STATS), channel 1 is the EVRP stream
//! (existing evio-channel RPC), channel 2..9 are blk/net/serial/rng/balloon/gpu/input/snd.
//! Control messages are only exchanged when the guest negotiated `EVIO_MANAGED`.

pub const CTRL_MAGIC: u32 = 0x3150_4345; // "ECP1" little-endian
pub const CTRL_VERSION: u8 = 1;
pub const CTRL_HDR_LEN: usize = 12;

/// Channel assignments on the evio-channel device.
pub const CH_EVRP: u32 = 1;
pub const CH_CTRL: u32 = 0;
pub const CH_BLK: u32 = 2;
pub const CH_NET: u32 = 3;
pub const CH_SERIAL: u32 = 4;
pub const CH_RNG: u32 = 5;
pub const CH_BALLOON: u32 = 6;
pub const CH_GPU: u32 = 7;
pub const CH_INPUT: u32 = 8;
pub const CH_SND: u32 = 9;

/// Control opcodes (host -> guest unless noted).
pub mod op {
    /// guest -> host: announce driver version and the capability bits it supports.
    pub const HELLO: u8 = 1;
    /// host -> guest: agree on capability set and instance id.
    pub const CAPS: u8 = 2;
    /// host -> guest: resize the display (width, height), guest replies DISPLAY_ACK.
    pub const DISPLAY_SET: u8 = 3;
    /// guest -> host: result of DISPLAY_SET (status, actual width, height).
    pub const DISPLAY_ACK: u8 = 4;
    /// host -> guest: add a block volume (volume id, capacity in sectors, read-only).
    pub const VOLUME_ADD: u8 = 5;
    /// host -> guest: remove a block volume.
    pub const VOLUME_REMOVE: u8 = 6;
    /// guest -> host: volume add/remove completed (volume id, status).
    pub const VOLUME_ACK: u8 = 7;
    /// host -> guest: add a network port (port id, MAC).
    pub const PORT_ADD: u8 = 8;
    /// host -> guest: remove a network port.
    pub const PORT_REMOVE: u8 = 9;
    /// guest -> host: port add/remove completed (port id, status).
    pub const PORT_ACK: u8 = 10;
    /// host -> guest: prepare for snapshot (quiesce, flush), guest replies SNAPSHOT_ACK.
    pub const SNAPSHOT_PREPARE: u8 = 11;
    /// guest -> host: snapshot prepare result (status).
    pub const SNAPSHOT_ACK: u8 = 12;
    /// host -> guest: resume after restore (re-arm queues), guest replies RESUME_ACK.
    pub const SNAPSHOT_RESUME: u8 = 13;
    /// guest -> host: resume result (status).
    pub const RESUME_ACK: u8 = 14;
    /// host -> guest: request statistics; guest replies STATS_REPLY.
    pub const STATS_REQ: u8 = 15;
    /// guest -> host: statistics counters.
    pub const STATS_REPLY: u8 = 16;
    /// host -> guest: link state change for a net port (port id, up).
    pub const LINK_STATE: u8 = 17;
    /// guest -> host: generic error for an unparsable/unsupported request.
    pub const ERROR: u8 = 18;
}

/// Capability bits announced in HELLO/CAPS.
pub mod cap {
    pub const DISPLAY: u32 = 1 << 0;
    pub const VOLUME_HOTPLUG: u32 = 1 << 1;
    pub const PORT_HOTPLUG: u32 = 1 << 2;
    pub const SNAPSHOT: u32 = 1 << 3;
    pub const STATS: u32 = 1 << 4;
    pub const SHMEM: u32 = 1 << 5;
    pub const HOST_EVENTS: u32 = 1 << 6;
    pub const ALL: u32 = DISPLAY
        | VOLUME_HOTPLUG
        | PORT_HOTPLUG
        | SNAPSHOT
        | STATS
        | SHMEM
        | HOST_EVENTS;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CtrlHeader {
    pub magic: u32,
    pub version: u8,
    pub op: u8,
    pub rsvd: u16,
    pub channel: u32,
}

impl CtrlHeader {
    pub fn new(op: u8, channel: u32) -> Self {
        CtrlHeader { magic: CTRL_MAGIC, version: CTRL_VERSION, op, rsvd: 0, channel }
    }

    pub fn encode(&self) -> [u8; CTRL_HDR_LEN] {
        let mut b = [0u8; CTRL_HDR_LEN];
        b[0..4].copy_from_slice(&self.magic.to_le_bytes());
        b[4] = self.version;
        b[5] = self.op;
        b[6..8].copy_from_slice(&self.rsvd.to_le_bytes());
        b[8..12].copy_from_slice(&self.channel.to_le_bytes());
        b
    }

    pub fn decode(b: &[u8]) -> Option<Self> {
        if b.len() < CTRL_HDR_LEN {
            return None;
        }
        let h = CtrlHeader {
            magic: u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
            version: b[4],
            op: b[5],
            rsvd: u16::from_le_bytes([b[6], b[7]]),
            channel: u32::from_le_bytes([b[8], b[9], b[10], b[11]]),
        };
        if h.magic != CTRL_MAGIC || h.version != CTRL_VERSION {
            return None;
        }
        Some(h)
    }
}

/// A decoded control payload. Fixed-layout messages are represented directly.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CtrlMsg {
    Hello { version: u32, caps: u32 },
    Caps { caps: u32, instance: u32 },
    DisplaySet { width: u32, height: u32 },
    DisplayAck { status: i32, width: u32, height: u32 },
    VolumeAdd { volume: u32, sectors: u64, read_only: bool },
    VolumeRemove { volume: u32 },
    VolumeAck { volume: u32, status: i32 },
    PortAdd { port: u32, mac: [u8; 6] },
    PortRemove { port: u32 },
    PortAck { port: u32, status: i32 },
    SnapshotPrepare,
    SnapshotAck { status: i32 },
    SnapshotResume,
    ResumeAck { status: i32 },
    StatsReq,
    StatsReply { rx_bytes: u64, tx_bytes: u64, requests: u64 },
    LinkState { port: u32, up: bool },
    Error { code: i32 },
}

/// Wire length of the fixed-layout payload (not including header + channel).
pub fn payload_len(op: u8) -> usize {
    use op::*;
    match op {
        HELLO => 8,
        CAPS => 8,
        DISPLAY_SET => 8,
        DISPLAY_ACK => 12,
        VOLUME_ADD => 16,
        VOLUME_REMOVE => 4,
        VOLUME_ACK => 8,
        PORT_ADD => 12,
        PORT_REMOVE => 4,
        PORT_ACK => 8,
        SNAPSHOT_PREPARE => 0,
        SNAPSHOT_ACK => 4,
        SNAPSHOT_RESUME => 0,
        RESUME_ACK => 4,
        STATS_REQ => 0,
        STATS_REPLY => 24,
        LINK_STATE => 8,
        ERROR => 4,
        _ => 0,
    }
}

impl CtrlMsg {
    pub fn opcode(&self) -> u8 {
        use op::*;
        match self {
            CtrlMsg::Hello { .. } => HELLO,
            CtrlMsg::Caps { .. } => CAPS,
            CtrlMsg::DisplaySet { .. } => DISPLAY_SET,
            CtrlMsg::DisplayAck { .. } => DISPLAY_ACK,
            CtrlMsg::VolumeAdd { .. } => VOLUME_ADD,
            CtrlMsg::VolumeRemove { .. } => VOLUME_REMOVE,
            CtrlMsg::VolumeAck { .. } => VOLUME_ACK,
            CtrlMsg::PortAdd { .. } => PORT_ADD,
            CtrlMsg::PortRemove { .. } => PORT_REMOVE,
            CtrlMsg::PortAck { .. } => PORT_ACK,
            CtrlMsg::SnapshotPrepare => SNAPSHOT_PREPARE,
            CtrlMsg::SnapshotAck { .. } => SNAPSHOT_ACK,
            CtrlMsg::SnapshotResume => SNAPSHOT_RESUME,
            CtrlMsg::ResumeAck { .. } => RESUME_ACK,
            CtrlMsg::StatsReq => STATS_REQ,
            CtrlMsg::StatsReply { .. } => STATS_REPLY,
            CtrlMsg::LinkState { .. } => LINK_STATE,
            CtrlMsg::Error { .. } => ERROR,
        }
    }

    pub fn payload(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(payload_len(self.opcode()));
        match self {
            CtrlMsg::Hello { version, caps } => {
                v.extend_from_slice(&version.to_le_bytes());
                v.extend_from_slice(&caps.to_le_bytes());
            }
            CtrlMsg::Caps { caps, instance } => {
                v.extend_from_slice(&caps.to_le_bytes());
                v.extend_from_slice(&instance.to_le_bytes());
            }
            CtrlMsg::DisplaySet { width, height } => {
                v.extend_from_slice(&width.to_le_bytes());
                v.extend_from_slice(&height.to_le_bytes());
            }
            CtrlMsg::DisplayAck { status, width, height } => {
                v.extend_from_slice(&status.to_le_bytes());
                v.extend_from_slice(&width.to_le_bytes());
                v.extend_from_slice(&height.to_le_bytes());
            }
            CtrlMsg::VolumeAdd { volume, sectors, read_only } => {
                v.extend_from_slice(&volume.to_le_bytes());
                v.extend_from_slice(&sectors.to_le_bytes());
                v.push(*read_only as u8);
                v.extend_from_slice(&[0, 0, 0]);
            }
            CtrlMsg::VolumeRemove { volume } => v.extend_from_slice(&volume.to_le_bytes()),
            CtrlMsg::VolumeAck { volume, status } => {
                v.extend_from_slice(&volume.to_le_bytes());
                v.extend_from_slice(&status.to_le_bytes());
            }
            CtrlMsg::PortAdd { port, mac } => {
                v.extend_from_slice(&port.to_le_bytes());
                v.extend_from_slice(&mac[..6]);
                v.extend_from_slice(&[0, 0]);
            }
            CtrlMsg::PortRemove { port } => v.extend_from_slice(&port.to_le_bytes()),
            CtrlMsg::PortAck { port, status } => {
                v.extend_from_slice(&port.to_le_bytes());
                v.extend_from_slice(&status.to_le_bytes());
            }
            CtrlMsg::SnapshotPrepare | CtrlMsg::SnapshotResume | CtrlMsg::StatsReq => {}
            CtrlMsg::SnapshotAck { status } | CtrlMsg::ResumeAck { status } => {
                v.extend_from_slice(&status.to_le_bytes());
            }
            CtrlMsg::StatsReply { rx_bytes, tx_bytes, requests } => {
                v.extend_from_slice(&rx_bytes.to_le_bytes());
                v.extend_from_slice(&tx_bytes.to_le_bytes());
                v.extend_from_slice(&requests.to_le_bytes());
            }
            CtrlMsg::LinkState { port, up } => {
                v.extend_from_slice(&port.to_le_bytes());
                v.extend_from_slice(&(*up as u32).to_le_bytes());
            }
            CtrlMsg::Error { code } => v.extend_from_slice(&code.to_le_bytes()),
        }
        v
    }

    /// Decode a payload for `op` (header already validated).
    pub fn decode(op: u8, p: &[u8]) -> Option<CtrlMsg> {
        use op::*;
        let need = payload_len(op);
        if p.len() < need {
            return None;
        }
        let u32_at = |o: usize| u32::from_le_bytes([p[o], p[o + 1], p[o + 2], p[o + 3]]);
        let i32_at = |o: usize| i32::from_le_bytes([p[o], p[o + 1], p[o + 2], p[o + 3]]);
        let u64_at = |o: usize| {
            let mut b = [0u8; 8];
            b.copy_from_slice(&p[o..o + 8]);
            u64::from_le_bytes(b)
        };
        Some(match op {
            HELLO => CtrlMsg::Hello { version: u32_at(0), caps: u32_at(4) },
            CAPS => CtrlMsg::Caps { caps: u32_at(0), instance: u32_at(4) },
            DISPLAY_SET => CtrlMsg::DisplaySet { width: u32_at(0), height: u32_at(4) },
            DISPLAY_ACK => CtrlMsg::DisplayAck { status: i32_at(0), width: u32_at(4), height: u32_at(8) },
            VOLUME_ADD => CtrlMsg::VolumeAdd { volume: u32_at(0), sectors: u64_at(4), read_only: p[12] != 0 },
            VOLUME_REMOVE => CtrlMsg::VolumeRemove { volume: u32_at(0) },
            VOLUME_ACK => CtrlMsg::VolumeAck { volume: u32_at(0), status: i32_at(4) },
            PORT_ADD => {
                let mut mac = [0u8; 6];
                mac.copy_from_slice(&p[4..10]);
                CtrlMsg::PortAdd { port: u32_at(0), mac }
            }
            PORT_REMOVE => CtrlMsg::PortRemove { port: u32_at(0) },
            PORT_ACK => CtrlMsg::PortAck { port: u32_at(0), status: i32_at(4) },
            SNAPSHOT_PREPARE => CtrlMsg::SnapshotPrepare,
            SNAPSHOT_ACK => CtrlMsg::SnapshotAck { status: i32_at(0) },
            SNAPSHOT_RESUME => CtrlMsg::SnapshotResume,
            RESUME_ACK => CtrlMsg::ResumeAck { status: i32_at(0) },
            STATS_REQ => CtrlMsg::StatsReq,
            STATS_REPLY => CtrlMsg::StatsReply {
                rx_bytes: u64_at(0),
                tx_bytes: u64_at(8),
                requests: u64_at(16),
            },
            LINK_STATE => CtrlMsg::LinkState { port: u32_at(0), up: u32_at(4) != 0 },
            ERROR => CtrlMsg::Error { code: i32_at(0) },
            _ => return None,
        })
    }
}

/// Encode a complete control frame: header + channel + payload.
pub fn encode_frame(channel: u32, msg: &CtrlMsg) -> Vec<u8> {
    let h = CtrlHeader::new(msg.opcode(), channel);
    let mut out = Vec::with_capacity(CTRL_HDR_LEN + payload_len(msg.opcode()));
    out.extend_from_slice(&h.encode());
    out.extend_from_slice(&msg.payload());
    out
}

/// Decode a complete control frame into `(channel, msg)`.
pub fn decode_frame(b: &[u8]) -> Option<(u32, CtrlMsg)> {
    let h = CtrlHeader::decode(b)?;
    let msg = CtrlMsg::decode(h.op, &b[CTRL_HDR_LEN..])?;
    Some((h.channel, msg))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip(ch: u32, m: CtrlMsg) {
        let b = encode_frame(ch, &m);
        let (c, d) = decode_frame(&b).expect("decode");
        assert_eq!(c, ch);
        assert_eq!(d, m);
    }

    #[test]
    fn all_messages_roundtrip() {
        roundtrip(CH_CTRL, CtrlMsg::Hello { version: 1, caps: cap::ALL });
        roundtrip(CH_CTRL, CtrlMsg::Caps { caps: cap::ALL, instance: 7 });
        roundtrip(CH_GPU, CtrlMsg::DisplaySet { width: 1920, height: 1080 });
        roundtrip(CH_GPU, CtrlMsg::DisplayAck { status: 0, width: 1920, height: 1080 });
        roundtrip(CH_BLK, CtrlMsg::VolumeAdd { volume: 2, sectors: 1 << 30, read_only: true });
        roundtrip(CH_BLK, CtrlMsg::VolumeRemove { volume: 2 });
        roundtrip(CH_BLK, CtrlMsg::VolumeAck { volume: 2, status: 0 });
        roundtrip(CH_NET, CtrlMsg::PortAdd { port: 1, mac: [0x52, 0x54, 0, 1, 2, 3] });
        roundtrip(CH_NET, CtrlMsg::PortRemove { port: 1 });
        roundtrip(CH_NET, CtrlMsg::PortAck { port: 1, status: -5 });
        roundtrip(CH_CTRL, CtrlMsg::SnapshotPrepare);
        roundtrip(CH_CTRL, CtrlMsg::SnapshotAck { status: 0 });
        roundtrip(CH_CTRL, CtrlMsg::SnapshotResume);
        roundtrip(CH_CTRL, CtrlMsg::ResumeAck { status: -1 });
        roundtrip(CH_CTRL, CtrlMsg::StatsReq);
        roundtrip(CH_CTRL, CtrlMsg::StatsReply { rx_bytes: 1, tx_bytes: 2, requests: 3 });
        roundtrip(CH_NET, CtrlMsg::LinkState { port: 1, up: true });
        roundtrip(CH_BLK, CtrlMsg::Error { code: -22 });
    }

    #[test]
    fn rejects_bad_header_and_short_payload() {
        let b = encode_frame(CH_GPU, &CtrlMsg::DisplaySet { width: 800, height: 600 });
        assert!(decode_frame(&b[..7]).is_none());
        let mut bad = b.clone();
        bad[0] ^= 0xff;
        assert!(decode_frame(&bad).is_none());
        // truncate payload -> decode must fail for fixed-length ops
        assert!(decode_frame(&b[..b.len() - 1]).is_none());
        assert!(CtrlMsg::decode(op::VOLUME_ADD, &[0u8; 8]).is_none());
    }
}
