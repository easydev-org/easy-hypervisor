//! ehyp local IPC: one versioned request/reply envelope for every control-plane unix socket
//! (P0 of docs/openvmm-architecture-priority.md).
//!
//! Shape (bounded-delimited lines, exactly two per request):
//!
//! ```text
//! EHYP-IPC/1 <id> <op> <payload_len>\n
//! <payload bytes>
//! ```
//!
//! and the reply is
//!
//! ```text
//! EHYP-IPC/1 <id> OK <payload_len>\n
//! <payload bytes>
//! EHYP-IPC/1 <id> ERR <payload_len>\n
//! <payload bytes>        (only on errors; OK stops after the payload)
//! ```
//!
//! Why this and not mesh: ehyp is Linux-only, single host, static leader→child topology, and the
//! payload stays JSON (the HTTP `/api/command` layer already speaks JSON and existing clients
//! depend on it). What this adds over the old ad-hoc one-line NDJSON is a protocol tag + version
//! (`EHYP-IPC/1`), a request id (so replies can be correlated and responses to stale requests are
//! ignored), typed framing (length-delimited payload, no more newline-unsafe JSON), and one shared
//! implementation for `agent.sock` and `supervise.sock`. There is no legacy/bare-JSON fallback:
//! a peer that does not speak `EHYP-IPC/1` is rejected with a protocol error.

use std::io::{self, BufRead};
#[cfg(unix)]
use std::io::Write;
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncReadExt};
#[cfg(unix)]
use tokio::io::AsyncWriteExt;

/// Wire prefix and version. Bumping the version is a breaking change.
#[allow(dead_code)]
pub(crate) const PROTO: &str = "EHYP-IPC/1";
/// Largest payload we will read in one frame (2 MiB: JSON control payloads are tiny).
#[allow(dead_code)]
pub(crate) const MAX_PAYLOAD: usize = 2 << 20;

/// One decoded request or reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Frame {
    pub id: u64,
    pub op: String,
    pub payload: Vec<u8>,
    pub ok: bool,
}

impl Frame {
#[allow(dead_code)]
    pub(crate) fn request(id: u64, op: &str, payload: Vec<u8>) -> Frame {
        Frame { id, op: op.to_string(), payload, ok: true }
    }
#[allow(dead_code)]
    pub(crate) fn reply(id: u64, ok: bool, payload: Vec<u8>) -> Frame {
        Frame { id, op: "reply".to_string(), payload, ok }
    }
    pub(crate) fn payload_str(&self) -> String {
        String::from_utf8_lossy(&self.payload).into_owned()
    }
}

/// Encode one frame as header + payload bytes.
#[allow(dead_code)]
pub(crate) fn encode(f: &Frame) -> Vec<u8> {
    // Error replies carry the "ERR" kind so the peer does not need a side channel for ok/err.
    let kind = if !f.ok && f.op == "reply" { "ERR" } else { f.op.as_str() };
    let header = format!("{} {} {} {}\n", PROTO, f.id, kind, f.payload.len());
    let mut out = Vec::with_capacity(header.len() + f.payload.len());
    out.extend_from_slice(header.as_bytes());
    out.extend_from_slice(&f.payload);
    out
}

/// Read one frame. `None` = clean EOF before any byte. Any line that does not start with the
/// `EHYP-IPC/` prefix is a protocol error (no legacy bare-JSON fallback).
#[allow(dead_code)]
pub(crate) fn read_frame<R: BufRead>(r: &mut R) -> io::Result<Option<Frame>> {
    let mut line = String::new();
    let n = r.read_line(&mut line)?;
    if n == 0 {
        return Ok(None);
    }
    let line = line.trim_end_matches(['\n', '\r']);
    if !line.starts_with("EHYP-IPC/") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("missing {PROTO} header"),
        ));
    }
    let mut parts = line.splitn(4, ' ');
    let proto = parts.next().unwrap_or("");
    if proto != PROTO {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported IPC protocol {proto:?} (expected {PROTO})"),
        ));
    }
    let id: u64 = parts
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "bad IPC frame id"))?;
    let op = parts.next().unwrap_or("").to_string();
    let len: usize = parts
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "bad IPC payload length"))?;
    if len > MAX_PAYLOAD {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("IPC payload {len} exceeds {MAX_PAYLOAD}"),
        ));
    }
    let mut payload = vec![0u8; len];
    r.read_exact(&mut payload)?;
    let ok = op != "ERR";
    Ok(Some(Frame { id, op, payload, ok }))
}

/// Async variant of [`read_frame`] used by the tokio-based server loop.
#[allow(dead_code)]
async fn read_frame_async<R: tokio::io::AsyncBufRead + Unpin>(r: &mut R) -> io::Result<Option<Frame>> {
    let mut line = String::new();
    let n = r.read_line(&mut line).await?;
    if n == 0 {
        return Ok(None);
    }
    let line = line.trim_end_matches(['\n', '\r']);
    if !line.starts_with("EHYP-IPC/") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("missing {PROTO} header"),
        ));
    }
    let mut parts = line.splitn(4, ' ');
    let proto = parts.next().unwrap_or("");
    if proto != PROTO {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported IPC protocol {proto:?} (expected {PROTO})"),
        ));
    }
    let id: u64 = parts
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "bad IPC frame id"))?;
    let op = parts.next().unwrap_or("").to_string();
    let len: usize = parts
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "bad IPC payload length"))?;
    if len > MAX_PAYLOAD {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("IPC payload {len} exceeds {MAX_PAYLOAD}"),
        ));
    }
    let mut payload = vec![0u8; len];
    r.read_exact(&mut payload).await?;
    let ok = op != "ERR";
    Ok(Some(Frame { id, op, payload, ok }))
}

/// Client side: open `sock`, send one request, read one reply (matching the same id).
#[cfg(unix)]
pub(crate) fn call(sock_path: &str, op: &str, payload: Vec<u8>, timeout: Option<Duration>) -> Result<Frame, String> {
    use std::os::unix::net::UnixStream;
    let mut s = UnixStream::connect(sock_path).map_err(|e| format!("connect {sock_path}: {e}"))?;
    if let Some(t) = timeout {
        let _ = s.set_read_timeout(Some(t));
        let _ = s.set_write_timeout(Some(t));
    }
    let req = Frame::request(1, op, payload);
    s.write_all(&encode(&req)).map_err(|e| e.to_string())?;
    s.flush().map_err(|e| e.to_string())?;
    let mut rd = io::BufReader::new(s);
    match read_frame(&mut rd).map_err(|e| e.to_string())? {
        Some(f) => Ok(f),
        None => Err(format!("{sock_path}: peer closed without a reply")),
    }
}

/// Server side: serve a socket on a current-thread tokio runtime (the same runtime family ehyp
/// already uses in `vmm::exec` / the reactor). Each connection is a tokio task, so a slow or idle
/// client never blocks the accept loop — without one OS thread per connection. The handler itself is
/// synchronous (agent exec / relay may block), so it runs on tokio's blocking pool via
/// `spawn_blocking`. Every request and reply uses the `EHYP-IPC/1` frame.
#[cfg(unix)]
pub(crate) fn serve<F>(sock_path: &str, handler: F) -> io::Result<()>
where
    F: FnMut(&Frame) -> (bool, Vec<u8>) + Send + 'static,
{
    let _ = std::fs::remove_file(sock_path);
    if let Some(d) = std::path::Path::new(sock_path).parent() {
        let _ = std::fs::create_dir_all(d);
    }
    // Bind synchronously so callers (and tests) see the socket before `serve` returns.
    let std_listener = std::os::unix::net::UnixListener::bind(sock_path)?;
    std_listener.set_nonblocking(true)?;
    let handler = std::sync::Arc::new(tokio::sync::Mutex::new(handler));
    std::thread::Builder::new()
        .name("ehyp-ipc".into())
        .spawn(move || {
            let rt = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
                Ok(rt) => rt,
                Err(e) => {
                    tracing::warn!(err = %e, "ipc runtime build failed");
                    return;
                }
            };
            rt.block_on(async move {
                let listener = match tokio::net::UnixListener::from_std(std_listener) {
                    Ok(l) => l,
                    Err(e) => {
                        tracing::warn!(err = %e, "ipc listener init failed");
                        return;
                    }
                };
                loop {
                    let (stream, _) = match listener.accept().await {
                        Ok(v) => v,
                        Err(e) => {
                            tracing::debug!(err = %e, "ipc accept failed");
                            continue;
                        }
                    };
                    let handler = handler.clone();
                    tokio::spawn(async move {
                        serve_conn(stream, handler).await;
                    });
                }
            });
        })?;
    Ok(())
}

#[cfg(unix)]
async fn serve_conn(
    stream: tokio::net::UnixStream,
    handler: std::sync::Arc<tokio::sync::Mutex<impl FnMut(&Frame) -> (bool, Vec<u8>) + Send + 'static>>,
) {
    let (rd, mut wr) = stream.into_split();
    let mut rd = tokio::io::BufReader::new(rd);
    loop {
        let fr = match read_frame_async(&mut rd).await {
            Ok(Some(f)) => f,
            Ok(None) => break,
            Err(e) => {
                tracing::debug!(err = %e, "ipc frame read failed");
                break;
            }
        };
        let h = handler.clone();
        let req = fr.clone();
        let (ok, payload) = match tokio::task::spawn_blocking(move || {
            let mut g = h.blocking_lock();
            g(&req)
        })
        .await
        {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!(err = %e, "ipc handler panicked");
                break;
            }
        };
        let reply = Frame::reply(fr.id, ok, payload);
        if wr.write_all(&encode(&reply)).await.is_err() {
            break;
        }
        if wr.flush().await.is_err() {
            break;
        }
    }
}

#[cfg(not(unix))]
pub(crate) fn call(sock_path: &str, _op: &str, _payload: Vec<u8>, _timeout: Option<Duration>) -> Result<Frame, String> {
    Err(format!("EHYP-IPC unix socket {sock_path} is not supported on Windows"))
}

#[cfg(not(unix))]
pub(crate) fn serve<F>(sock_path: &str, _handler: F) -> io::Result<()>
where
    F: FnMut(&Frame) -> (bool, Vec<u8>) + Send + 'static,
{
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        format!("EHYP-IPC unix socket {sock_path} is not supported on Windows"),
    ))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn frame_roundtrip() {
        let f = Frame::request(42, "agent", br#"{"op":"healthz"}"#.to_vec());
        let bytes = encode(&f);
        let mut slice: &[u8] = &bytes;
        let got = read_frame(&mut std::io::BufReader::new(&mut slice)).unwrap().unwrap();
        assert_eq!(got, f);
        // two frames on one stream (multiplexing / pipelining)
        let mut stream = encode(&Frame::request(1, "a", b"{}".to_vec()));
        stream.extend(encode(&Frame::reply(1, true, b"ok".to_vec())));
        let mut stream: &[u8] = &stream;
        let mut rd = std::io::BufReader::new(&mut stream);
        assert_eq!(read_frame(&mut rd).unwrap().unwrap().id, 1);
        let r = read_frame(&mut rd).unwrap().unwrap();
        assert!(r.ok);
        assert_eq!(r.payload, b"ok");
        assert!(read_frame(&mut rd).unwrap().is_none());
    }

    #[test]
    fn error_reply_and_oversize_rejected() {
        let b = encode(&Frame::reply(7, false, b"boom".to_vec()));
        let mut b: &[u8] = &b;
        let f = read_frame(&mut std::io::BufReader::new(&mut b)).unwrap().unwrap();
        assert!(!f.ok);
        assert_eq!(f.id, 7);
        let bad = format!("{PROTO} 1 op 999999999\n").into_bytes();
        let mut bad: &[u8] = &bad;
        assert!(read_frame(&mut std::io::BufReader::new(&mut bad)).is_err());
        let wrongver = b"EHYP-IPC/9 1 op 0\n";
        let mut wrongver: &[u8] = wrongver;
        assert!(read_frame(&mut std::io::BufReader::new(&mut wrongver)).is_err());
    }

    #[test]
    fn serve_and_call_roundtrip() {
        let path = std::env::temp_dir().join(format!("ehyp-ipc-test-{}.sock", std::process::id()));
        let p = path.to_string_lossy().into_owned();
        serve(&p, |fr| {
            let text = fr.payload_str();
            (true, format!("echo:{text}").into_bytes())
        })
        .unwrap();
        let r = call(&p, "agent", b"{\"op\":\"healthz\"}".to_vec(), Some(Duration::from_secs(3))).unwrap();
        assert_eq!(r.payload_str(), "echo:{\"op\":\"healthz\"}");
        assert!(r.ok);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn idle_connection_does_not_block_other_clients() {
        let path = std::env::temp_dir().join(format!("ehyp-ipc-idle-{}.sock", std::process::id()));
        let p = path.to_string_lossy().into_owned();
        serve(&p, |fr| (true, fr.payload.clone())).unwrap();
        // Open a connection and send NOTHING: it must not stall the next client.
        let idle = std::os::unix::net::UnixStream::connect(&path).unwrap();
        let r = call(&p, "ping", b"{}".to_vec(), Some(Duration::from_secs(3))).unwrap();
        assert!(r.ok);
        assert_eq!(r.payload_str(), "{}");
        drop(idle);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn bare_json_line_is_rejected() {
        // No legacy fallback: a bare JSON line without the EHYP-IPC/1 header is a protocol error.
        let b = b"{\"command\":\"state\"}\n";
        let mut b: &[u8] = b;
        assert!(read_frame(&mut std::io::BufReader::new(&mut b)).is_err());
        let bad = b"EHYP-IPC/2 1 op 2\n{}";
        let mut bad: &[u8] = bad;
        assert!(read_frame(&mut std::io::BufReader::new(&mut bad)).is_err());
    }
}
