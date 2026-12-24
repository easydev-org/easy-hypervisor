//! Minimal RFC 6455 WebSocket server transport for `ehctrl` (binary messages only; no external
//! dependency). Handles the HTTP Upgrade handshake (with `Sec-WebSocket-Protocol` echo), masked
//! client frames (binary/text/ping/pong/close, 7/16/64-bit lengths, fragmented WS messages), and
//! unmasked server frames.
//!
//! The caller owns the socket: `handshake(&mut stream, &head)` replies 101 and returns the
//! negotiated `WsConn`, then `read_message`/`write_binary` move bytes.

use std::io::{Read, Write};
use std::net::TcpStream;

const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
pub const PROTO: &str = "ehctrl.v1";

/// SHA-1 (used only for the WebSocket handshake Accept key; ~60 lines, no dependency).
fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let ml = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&ml.to_be_bytes());
    for chunk in msg.chunks(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([chunk[i * 4], chunk[i * 4 + 1], chunk[i * 4 + 2], chunk[i * 4 + 3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
        for (i, wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDC),
                _ => (b ^ c ^ d, 0xCA62C1D6),
            };
            let t = a.rotate_left(5).wrapping_add(f).wrapping_add(e).wrapping_add(k).wrapping_add(*wi);
            e = d; d = c; c = b.rotate_left(30); b = a; a = t;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }
    let mut out = [0u8; 20];
    for i in 0..5 {
        out[i * 4..i * 4 + 4].copy_from_slice(&h[i].to_be_bytes());
    }
    out
}

pub fn base64_encode(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in data.chunks(3) {
        let b0 = c[0] as u32;
        let b1 = c.get(1).copied().unwrap_or(0) as u32;
        let b2 = c.get(2).copied().unwrap_or(0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(T[((n >> 18) & 63) as usize] as char);
        out.push(T[((n >> 12) & 63) as usize] as char);
        out.push(if c.len() > 1 { T[((n >> 6) & 63) as usize] as char } else { '=' });
        out.push(if c.len() > 2 { T[(n & 63) as usize] as char } else { '=' });
    }
    out
}

/// Compute the `Sec-WebSocket-Accept` value for a client `Sec-WebSocket-Key`.
pub fn ws_accept(key: &str) -> String {
    let mut s = key.trim().to_string();
    s.push_str(WS_GUID);
    base64_encode(&sha1(s.as_bytes()))
}

/// What the handshake found in the request head.
#[derive(Debug, Default, Clone)]
pub struct WsRequest {
    pub key: Option<String>,
    pub protocols: Vec<String>,
    pub path: String,
}

/// Parse a request head (`GET /ctrl?... HTTP/1.1\r\n...`) for the WebSocket key and protocols.
pub fn parse_upgrade(head: &str) -> Option<WsRequest> {
    let mut lines = head.split("\r\n");
    let req = lines.next()?;
    let mut parts = req.split(' ');
    if parts.next()? != "GET" {
        return None;
    }
    let path = parts.next()?.split('?').next().unwrap_or("").to_string();
    let mut req = WsRequest { key: None, protocols: Vec::new(), path };
    let mut has_upgrade = false;
    let mut has_conn = false;
    let mut has_ver = false;
    for l in lines {
        let Some((k, v)) = l.split_once(':') else { continue };
        let k = k.trim().to_ascii_lowercase();
        let v = v.trim();
        match k.as_str() {
            "upgrade" => has_upgrade = v.eq_ignore_ascii_case("websocket"),
            "connection" => has_conn = v.to_ascii_lowercase().split(',').any(|t| t.trim() == "upgrade"),
            "sec-websocket-key" => req.key = Some(v.to_string()),
            "sec-websocket-version" => has_ver = v == "13",
            "sec-websocket-protocol" => {
                req.protocols = v.split(',').map(|p| p.trim().to_string()).filter(|p| !p.is_empty()).collect();
            }
            _ => {}
        }
    }
    if has_upgrade && has_conn && has_ver && req.key.is_some() {
        Some(req)
    } else {
        None
    }
}

/// Reply 101 Switching Protocols. If the client offered `ehctrl.v1`, echo it as the selected
/// subprotocol.
pub fn write_handshake_response(s: &mut TcpStream, req: &WsRequest) -> std::io::Result<()> {
    let accept = ws_accept(req.key.as_deref().unwrap_or(""));
    let proto_hdr = if req.protocols.iter().any(|p| p == PROTO) {
        format!("Sec-WebSocket-Protocol: {PROTO}\r\n")
    } else {
        String::new()
    };
    let resp = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n{proto_hdr}\r\n"
    );
    s.write_all(resp.as_bytes())?;
    s.flush()
}

/// One received WebSocket message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WsMessage {
    Binary(Vec<u8>),
    Text(Vec<u8>),
    Ping(Vec<u8>),
    Pong(Vec<u8>),
    Close,
}

/// Read one WebSocket frame (handles continuation frames by concatenating until FIN).
/// Returns None on EOF or protocol error; the caller closes the connection.
pub fn read_message(s: &mut TcpStream) -> Option<WsMessage> {
    let mut msg_opcode: Option<u8> = None;
    let mut data: Vec<u8> = Vec::new();
    loop {
        let mut h = [0u8; 2];
        s.read_exact(&mut h).ok()?;
        let fin = h[0] & 0x80 != 0;
        let opcode = h[0] & 0x0f;
        let masked = h[1] & 0x80 != 0;
        let mut len: u64 = (h[1] & 0x7f) as u64;
        if len == 126 {
            let mut b = [0u8; 2];
            s.read_exact(&mut b).ok()?;
            len = u16::from_be_bytes(b) as u64;
        } else if len == 127 {
            let mut b = [0u8; 8];
            s.read_exact(&mut b).ok()?;
            len = u64::from_be_bytes(b);
        }
        // Cap: 32 MiB per message (reassembly limit is inside the session too).
        if len > 32 * 1024 * 1024 {
            return None;
        }
        let mut mask = [0u8; 4];
        if masked {
            s.read_exact(&mut mask).ok()?;
        }
        let mut payload = vec![0u8; len as usize];
        if len > 0 {
            s.read_exact(&mut payload).ok()?;
        }
        if masked {
            for (i, b) in payload.iter_mut().enumerate() {
                *b ^= mask[i % 4];
            }
        }
        match opcode {
            0x0 => {
                // Continuation
                if msg_opcode.is_none() {
                    return None;
                }
                data.extend_from_slice(&payload);
                if fin {
                    return match msg_opcode.unwrap() {
                        0x1 => Some(WsMessage::Text(data)),
                        0x2 => Some(WsMessage::Binary(data)),
                        _ => None,
                    };
                }
            }
            0x1 | 0x2 => {
                if msg_opcode.is_some() {
                    return None; // new message while fragmenting
                }
                if fin {
                    return Some(if opcode == 0x1 { WsMessage::Text(payload) } else { WsMessage::Binary(payload) });
                }
                msg_opcode = Some(opcode);
                data = payload;
            }
            0x8 => return Some(WsMessage::Close),
            0x9 => return Some(WsMessage::Ping(payload)),
            0xA => return Some(WsMessage::Pong(payload)),
            _ => return None,
        }
    }
}

/// Write one unmasked server frame (FIN set; opcode 0x2 binary, 0x9 ping, 0xA pong, 0x8 close).
pub fn write_frame(s: &mut TcpStream, opcode: u8, payload: &[u8]) -> std::io::Result<()> {
    let mut out = Vec::with_capacity(10 + payload.len());
    out.push(0x80 | (opcode & 0x0f));
    if payload.len() < 126 {
        out.push(payload.len() as u8);
    } else if payload.len() <= 0xffff {
        out.push(126);
        out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    } else {
        out.push(127);
        out.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    }
    out.extend_from_slice(payload);
    s.write_all(&out)?;
    s.flush()
}

pub fn write_binary(s: &mut TcpStream, payload: &[u8]) -> std::io::Result<()> {
    write_frame(s, 0x2, payload)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha1_and_accept_match_rfc6455_example() {
        // RFC 6455 §1.3 example: key "dGhlIHNhbXBsZSBub25jZQ==" -> accept
        // "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=".
        assert_eq!(ws_accept("dGhlIHNhbXBsZSBub25jZQ=="), "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
        assert_eq!(base64_encode(b"abc"), "YWJj");
        assert_eq!(base64_encode(b"ab"), "YWI=");
        assert_eq!(base64_encode(b"a"), "YQ==");
        // SHA-1 of "abc" = a9993e364706816aba3e25717850c26c9cd0d89d.
        let h = sha1(b"abc");
        let hex: String = h.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, "a9993e364706816aba3e25717850c26c9cd0d89d");
    }

    #[test]
    fn parse_upgrade_requires_websocket_headers_and_reads_protocols() {
        let head = "GET /ctrl?x=1 HTTP/1.1\r\nHost: h\r\nUpgrade: websocket\r\nConnection: keep-alive, Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: ehctrl.v1, other\r\n";
        let r = parse_upgrade(head).unwrap();
        assert_eq!(r.path, "/ctrl");
        assert_eq!(r.key.as_deref(), Some("dGhlIHNhbXBsZSBub25jZQ=="));
        assert_eq!(r.protocols, vec!["ehctrl.v1".to_string(), "other".to_string()]);
        // Missing upgrade -> None.
        assert!(parse_upgrade("GET / HTTP/1.1\r\nHost: h\r\n").is_none());
        assert!(parse_upgrade("POST /ctrl HTTP/1.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: k\r\nSec-WebSocket-Version: 13\r\n").is_none());
    }
}
